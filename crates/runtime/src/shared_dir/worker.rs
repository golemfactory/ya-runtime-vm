//! Linux filesystem service: same executable, private IPC, one pinned share per child.
use super::{ShareLimits, SharedDir};
use anyhow::Context;
use fuse::{Fuse, ReplySender, Request, Session};
use parking_lot::Mutex;
use std::fs::File;
use std::io::{self, Read, Write};
use std::os::fd::FromRawFd;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::Duration;

const MODE: &str = "--internal-fs-worker";
const MAX_FRAME: usize = super::MAX_IO + 4096;
const TIMEOUT: Duration = Duration::from_secs(30);

struct Worker {
    stream: UnixStream,
    child: Child,
}
impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
        // Reap even an unresponsive worker; never leave it behind after VM teardown.
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

pub(super) struct RemoteShare(Mutex<Option<Worker>>);

fn executable() -> io::Result<PathBuf> {
    let current = std::env::current_exe()?;
    if current
        .file_name()
        .is_some_and(|name| name == "ya-runtime-vm")
    {
        return Ok(current);
    }
    // Cargo examples/tests and library embedders use the packaged runtime sibling.
    let directory = current
        .parent()
        .ok_or_else(|| io::Error::other("missing executable directory"))?;
    let directory = if directory
        .file_name()
        .is_some_and(|name| name == "examples" || name == "deps")
    {
        directory.parent().unwrap_or(directory)
    } else {
        directory
    };
    Ok(directory.join("ya-runtime-vm"))
}

impl RemoteShare {
    pub(super) fn spawn(root: File, limits: ShareLimits) -> anyhow::Result<Self> {
        let (stream, child_stream) = UnixStream::pair()?;
        stream.set_read_timeout(Some(TIMEOUT))?;
        stream.set_write_timeout(Some(TIMEOUT))?;
        let child = Command::new(executable()?)
            .arg(MODE)
            .arg(limits.max_bytes.to_string())
            .arg(limits.max_entries.to_string())
            .env_clear()
            .current_dir("/")
            // Stdio remapping transfers only these two capabilities, without a
            // pre_exec callback or running Rust after fork in a multithreaded parent.
            .stdin(Stdio::from(root))
            .stdout(Stdio::from(std::os::fd::OwnedFd::from(child_stream)))
            .stderr(Stdio::inherit())
            .spawn()
            .context("starting isolated filesystem worker")?;
        let mut worker = Worker { stream, child };
        let mut ready = [0];
        if let Err(error) = worker.stream.read_exact(&mut ready) {
            // A slow initial quota scan can time out before the worker logs anything.
            let error = match error.kind() {
                io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => {
                    anyhow::Error::new(error).context(format!(
                        "filesystem worker did not become ready within {} seconds",
                        TIMEOUT.as_secs()
                    ))
                }
                _ => anyhow::Error::new(error).context(
                    "filesystem worker did not become ready. Check worker stderr for details (the sandbox requires Landlock ABI 3)",
                ),
            };
            // The runtime API reports only the outer OpenVMM launch error.
            log::error!("{error:#}");
            return Err(error);
        }
        anyhow::ensure!(ready == [1], "invalid filesystem worker handshake");
        Ok(Self(Mutex::new(Some(worker))))
    }

    fn call(&self, frame: &[u8]) -> io::Result<Vec<u8>> {
        let mut worker = self.0.lock();
        let result = (|| {
            let worker = worker
                .as_mut()
                .ok_or_else(|| io::Error::other("filesystem worker unavailable"))?;
            write_frame(&mut worker.stream, frame)?;
            read_frame(&mut worker.stream)
        })();
        if result.is_err() {
            worker.take();
        }
        result
    }
}

impl Fuse for RemoteShare {
    fn dispatch_remote(&self, request: &Request) -> Option<io::Result<Vec<u8>>> {
        let result = (|| {
            if request.wire_bytes().is_empty() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid FUSE frame",
                ));
            }
            let reply = self.call(request.wire_bytes())?;
            let no_reply = matches!(
                request.opcode(),
                fuse::protocol::FUSE_FORGET | fuse::protocol::FUSE_BATCH_FORGET
            );
            if no_reply && reply.is_empty() {
                return Ok(reply);
            }
            // Validate untrusted child framing before copying into guest memory.
            if reply.len() < 16
                || u32::from_ne_bytes(reply[0..4].try_into().unwrap()) as usize != reply.len()
                || u64::from_ne_bytes(reply[8..16].try_into().unwrap()) != request.unique()
                || i32::from_ne_bytes(reply[4..8].try_into().unwrap()) > 0
            {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "invalid filesystem worker reply",
                ));
            }
            Ok(reply)
        })();
        if result.is_err() {
            self.0.lock().take();
        }
        Some(result)
    }

    fn destroy(&self) {
        // Zero-length control frame resets the child's FUSE session for remount.
        let _ = self.call(&[]);
    }
}

fn write_frame(stream: &mut UnixStream, frame: &[u8]) -> io::Result<()> {
    if frame.len() > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "filesystem IPC frame too large",
        ));
    }
    stream.write_all(&(frame.len() as u32).to_le_bytes())?;
    stream.write_all(frame)
}

fn read_frame(stream: &mut UnixStream) -> io::Result<Vec<u8>> {
    let mut prefix = [0; 4];
    stream.read_exact(&mut prefix)?;
    let len = u32::from_le_bytes(prefix) as usize;
    if len > MAX_FRAME {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "filesystem IPC frame too large",
        ));
    }
    let mut frame = vec![0; len];
    stream.read_exact(&mut frame)?;
    Ok(frame)
}

#[derive(Default)]
struct Reply(Vec<u8>);
impl ReplySender for Reply {
    fn send(&mut self, buffers: &[io::IoSlice<'_>]) -> io::Result<()> {
        let len = buffers
            .iter()
            .try_fold(self.0.len(), |n, b| n.checked_add(b.len()))
            .filter(|&n| n <= MAX_FRAME)
            .ok_or_else(|| io::Error::other("filesystem reply too large"))?;
        self.0.reserve(len);
        for buffer in buffers {
            self.0.extend_from_slice(buffer);
        }
        Ok(())
    }
}

/// Called by main before Tokio (and any background threads) are created.
pub(crate) fn run_if_requested() -> anyhow::Result<bool> {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() != Some(std::ffi::OsStr::new(MODE)) {
        return Ok(false);
    }
    let limits = ShareLimits {
        max_bytes: args
            .next()
            .context("missing share byte limit")?
            .to_str()
            .context("invalid byte limit")?
            .parse()?,
        max_entries: args
            .next()
            .context("missing share entry limit")?
            .to_str()
            .context("invalid entry limit")?
            .parse()?,
    };
    anyhow::ensure!(
        args.next().is_none(),
        "unexpected filesystem worker argument"
    );
    close_inherited_descriptors()?;
    // SAFETY: this internal mode owns stdin (a pinned directory) and stdout
    // (the IPC socket); no stdio readers/writers or runtime threads are started.
    let root = unsafe { File::from_raw_fd(0) };
    let mut stream = unsafe { UnixStream::from_raw_fd(1) };
    confine_filesystem(&root)?;
    let fs = SharedDir::new(root, limits)?;
    crate::host_platform::harden_process()?;
    let session = Session::new(fs);
    stream.write_all(&[1])?;
    loop {
        let frame = match read_frame(&mut stream) {
            Ok(frame) => frame,
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(error) => return Err(error.into()),
        };
        let mut reply = Reply::default();
        if frame.is_empty() {
            session.destroy();
        } else {
            let request = Request::new(frame.as_slice())?;
            session.dispatch(request, &mut reply, None);
        }
        write_frame(&mut stream, &reply.0)?;
    }
    Ok(true)
}

fn close_inherited_descriptors() -> io::Result<()> {
    // Close inherited descriptors before the worker opens its own files.
    unsafe extern "C" {
        fn syscall(number: std::ffi::c_long, ...) -> std::ffi::c_long;
    }
    // SAFETY: scalar syscall arguments; only the child process's fd >= 3 are closed.
    if unsafe {
        syscall(
            linux_raw_sys::general::__NR_close_range.into(),
            3u32,
            u32::MAX,
            0u32,
        )
    } < 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn confine_filesystem(root: &File) -> anyhow::Result<()> {
    use landlock::{
        ABI, Access, AccessFs, CompatLevel, Compatible, PathBeneath, Ruleset, RulesetAttr,
        RulesetCreatedAttr, RulesetStatus,
    };
    let status = Ruleset::default()
        .set_compatibility(CompatLevel::HardRequirement)
        .handle_access(AccessFs::from_all(ABI::V3))?
        .create()?
        .add_rule(PathBeneath::new(
            root,
            AccessFs::ReadFile
                | AccessFs::ReadDir
                | AccessFs::WriteFile
                | AccessFs::RemoveDir
                | AccessFs::RemoveFile
                | AccessFs::MakeDir
                | AccessFs::MakeReg
                | AccessFs::Refer
                | AccessFs::Truncate,
        ))?
        .restrict_self()?;
    anyhow::ensure!(
        status.ruleset == RulesetStatus::FullyEnforced,
        "filesystem isolation unavailable"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn landlock_denies_access_outside_the_pinned_share() {
        const ROOT_ENV: &str = "YA_VM_LANDLOCK_TEST_ROOT";
        if let Some(path) = std::env::var_os(ROOT_ENV) {
            let path = PathBuf::from(path);
            let root = File::open(path.join("share")).unwrap();
            confine_filesystem(&root).unwrap();
            std::fs::write(path.join("share/allowed"), b"allowed").unwrap();
            assert_eq!(
                std::fs::read(path.join("outside")).unwrap_err().kind(),
                io::ErrorKind::PermissionDenied
            );
            assert_eq!(
                std::fs::write(path.join("outside"), b"denied")
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::PermissionDenied
            );
            return;
        }
        let temp = tempfile::tempdir().unwrap();
        std::fs::create_dir(temp.path().join("share")).unwrap();
        std::fs::write(temp.path().join("outside"), b"secret").unwrap();
        let status = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "shared_dir::worker::tests::landlock_denies_access_outside_the_pinned_share",
            ])
            .env(ROOT_ENV, temp.path())
            .status()
            .unwrap();
        assert!(status.success());
        assert_eq!(
            std::fs::read(temp.path().join("outside")).unwrap(),
            b"secret"
        );
    }

    #[test]
    fn ipc_rejects_oversized_length_before_reading_payload() {
        let (mut host, mut child) = UnixStream::pair().unwrap();
        host.write_all(&u32::MAX.to_le_bytes()).unwrap();
        assert_eq!(
            read_frame(&mut child).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
