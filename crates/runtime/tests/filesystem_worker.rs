#![cfg(target_os = "linux")]
use fuse::protocol::*;
use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::net::UnixStream;
use std::process::{Child, Command, Stdio};
use std::time::Duration;
use zerocopy::{FromBytes, FromZeros, IntoBytes};

struct Worker {
    child: Child,
    stream: UnixStream,
}
impl Worker {
    fn new(root: &std::path::Path) -> Self {
        let (mut stream, peer) = UnixStream::pair().unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_ya-runtime-vm"))
            .args(["--internal-fs-worker", "10485760", "1000"])
            .stdin(File::open(root).unwrap())
            .stdout(Stdio::from(OwnedFd::from(peer)))
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let mut ready = [0];
        stream
            .read_exact(&mut ready)
            .expect("worker sandbox handshake");
        assert_eq!(ready, [1]);
        Self { child, stream }
    }

    fn call(&mut self, opcode: u32, nodeid: u64, payload: &[u8]) -> Vec<u8> {
        let header = fuse_in_header {
            len: (size_of::<fuse_in_header>() + payload.len()) as u32,
            opcode,
            unique: 42,
            nodeid,
            ..FromZeros::new_zeroed()
        };
        let mut frame = header.as_bytes().to_vec();
        frame.extend_from_slice(payload);
        self.stream
            .write_all(&(frame.len() as u32).to_le_bytes())
            .unwrap();
        self.stream.write_all(&frame).unwrap();
        let mut len = [0; 4];
        self.stream.read_exact(&mut len).unwrap();
        let mut reply = vec![0; u32::from_le_bytes(len) as usize];
        self.stream.read_exact(&mut reply).unwrap();
        reply
    }

    fn init(&mut self) {
        let init = fuse_init_in {
            major: 7,
            minor: 31,
            ..FromZeros::new_zeroed()
        };
        let reply = self.call(FUSE_INIT, 0, init.as_bytes());
        assert_eq!(i32::from_ne_bytes(reply[4..8].try_into().unwrap()), 0);
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.stream.shutdown(std::net::Shutdown::Both);
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn isolated_worker_serves_files_and_parent_can_restart_and_use_network() {
    let root = tempfile::tempdir().unwrap();
    let outside = tempfile::tempdir().unwrap();
    std::fs::write(outside.path().join("secret"), b"secret").unwrap();
    std::os::unix::fs::symlink(outside.path(), root.path().join("escape")).unwrap();
    for index in 0..2 {
        let mut worker = Worker::new(root.path());
        worker.init();
        let create = fuse_create_in {
            flags: (lx::O_CREAT | lx::O_RDWR) as u32,
            mode: 0o600,
            ..FromZeros::new_zeroed()
        };
        let mut payload = create.as_bytes().to_vec();
        payload.extend_from_slice(format!("file-{index}\0").as_bytes());
        let reply = worker.call(FUSE_CREATE, FUSE_ROOT_ID, &payload);
        assert_eq!(
            i32::from_ne_bytes(reply[4..8].try_into().unwrap()),
            0,
            "{reply:?}"
        );
        let created = fuse::CreateOut::read_from_bytes(&reply[16..]).unwrap();
        let data = b"written through isolated worker";
        let write = fuse_write_in {
            fh: created.open.fh,
            size: data.len() as u32,
            ..FromZeros::new_zeroed()
        };
        let mut payload = write.as_bytes().to_vec();
        payload.extend_from_slice(data);
        let reply = worker.call(FUSE_WRITE, created.entry.nodeid, &payload);
        assert_eq!(i32::from_ne_bytes(reply[4..8].try_into().unwrap()), 0);
        let read = fuse_read_in {
            fh: created.open.fh,
            size: 4096,
            ..FromZeros::new_zeroed()
        };
        let reply = worker.call(FUSE_READ, created.entry.nodeid, read.as_bytes());
        assert_eq!(&reply[16..], data);
        assert_eq!(
            std::fs::read(root.path().join(format!("file-{index}"))).unwrap(),
            data
        );

        let reply = worker.call(FUSE_LOOKUP, FUSE_ROOT_ID, b"escape\0");
        assert_ne!(i32::from_ne_bytes(reply[4..8].try_into().unwrap()), 0);
        // No TSYNC filter has escaped into the parent.
        std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        std::net::TcpStream::connect(listener.local_addr().unwrap()).unwrap();

        // Reset and reinitialize a session, then EOF must stop and reap the child.
        worker.stream.write_all(&0u32.to_le_bytes()).unwrap();
        let mut empty = [1; 4];
        worker.stream.read_exact(&mut empty).unwrap();
        assert_eq!(empty, [0; 4]);
        worker.init();
        worker.stream.shutdown(std::net::Shutdown::Write).unwrap();
        assert!(worker.child.wait().unwrap().success());
    }
}

#[test]
fn worker_rejects_oversized_ipc_before_allocating_payload() {
    let root = tempfile::tempdir().unwrap();
    let mut worker = Worker::new(root.path());
    worker.stream.write_all(&u32::MAX.to_le_bytes()).unwrap();
    assert!(!worker.child.wait().unwrap().success());
}
