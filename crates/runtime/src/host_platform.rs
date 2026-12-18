use std::{fs::File, io};
use vm_resource::{IntoResource, Resource};

pub(crate) fn stderr_file() -> io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::fd::AsFd;
        Ok(std::io::stderr().as_fd().try_clone_to_owned()?.into())
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsHandle;
        Ok(std::io::stderr().as_handle().try_clone_to_owned()?.into())
    }
}

#[cfg(target_os = "linux")]
const BLOCKED_SYSCALLS_X86_64: &[i64] = &[
    // Socket creation, binding, listening, and outbound connections
    // Only the isolated filesystem worker installs this filter. Its IPC socket
    // is inherited; the VM/SDK process remains unrestricted.
    41, // socket
    42, // connect
    49, // bind
    50, // listen
    53, // socketpair
    // The filesystem worker is single-threaded and never creates children.
    56,  // clone
    435, // clone3
    // Process execution / fork
    57,  // fork
    58,  // vfork
    59,  // execve
    322, // execveat
    // Filesystem links, special nodes, permissions, and ownership
    // (defense-in-depth beneath shared_dir / virtiofs)
    86,  // link
    88,  // symlink
    90,  // chmod
    91,  // fchmod
    92,  // chown
    93,  // fchown
    94,  // lchown
    133, // mknod
    259, // mknodat
    260, // fchownat
    265, // linkat
    266, // symlinkat
    268, // fchmodat
    452, // fchmodat2
    // Mounts, root changes, and file-handle escapes (shingled with cap-std)
    155, // pivot_root
    161, // chroot
    165, // mount
    166, // umount2
    304, // open_by_handle_at
    428, // open_tree
    429, // move_mount
    430, // fsopen
    431, // fsconfig
    432, // fsmount
    433, // fspick
    442, // mount_setattr
    // The synchronous filesystem worker never needs io_uring. Deny its
    // alternate socket/open/connect paths as well as direct syscalls.
    425, // io_uring_setup
    426, // io_uring_enter
    427, // io_uring_register
    // Prevent a compromised worker from signaling its parent or other processes.
    62,  // kill
    129, // rt_sigqueueinfo
    200, // tkill
    234, // tgkill
    297, // rt_tgsigqueueinfo
    424, // pidfd_send_signal
    434, // pidfd_open
    438, // pidfd_getfd
    // Kernel / cross-process attack surface
    101, // ptrace
    163, // acct
    167, // swapon
    168, // swapoff
    169, // reboot
    175, // init_module
    176, // delete_module
    179, // quotactl
    246, // kexec_load
    248, // add_key
    249, // request_key
    250, // keyctl
    272, // unshare
    298, // perf_event_open
    308, // setns
    310, // process_vm_readv
    311, // process_vm_writev
    312, // kcmp
    313, // finit_module
    320, // kexec_file_load
    321, // bpf
    323, // userfaultfd
    443, // quotactl_fd
];

/// x32 calls report the x86-64 architecture with this bit set in the number.
#[cfg(target_os = "linux")]
const X32_SYSCALL_BIT: u32 = 0x4000_0000;

#[cfg(target_os = "linux")]
fn build_seccomp_filter() -> io::Result<seccompiler::BpfProgram> {
    use seccompiler::{
        BpfProgram, SeccompAction, SeccompFilter, SeccompRule, TargetArch, sock_filter,
    };
    use std::collections::BTreeMap;

    let rules: BTreeMap<i64, Vec<SeccompRule>> = BLOCKED_SYSCALLS_X86_64
        .iter()
        .copied()
        .map(|syscall_nr| (syscall_nr, Vec::new()))
        .collect();
    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(rustix::io::Errno::PERM.raw_os_error() as u32),
        TargetArch::x86_64,
    )
    .map_err(io::Error::other)?;
    let mut program = BpfProgram::try_from(filter).map_err(io::Error::other)?;
    // The rules match native numbers only, and the default action allows the
    // rest. Refuse the whole x32 range first: load the number, compare, return.
    let denied = 0x0005_0000 | rustix::io::Errno::PERM.raw_os_error() as u32;
    let instruction = |code, jf, k| sock_filter { code, jt: 0, jf, k };
    program.splice(
        0..0,
        [
            instruction(0x20, 0, 0),
            instruction(0x35, 1, X32_SYSCALL_BIT),
            instruction(0x06, 0, denied),
        ],
    );
    Ok(program)
}

#[cfg(target_os = "linux")]
pub(crate) fn harden_process() -> io::Result<()> {
    rustix::thread::set_no_new_privs(true)?;
    let filter = build_seccomp_filter()?;
    seccompiler::apply_filter_all_threads(&filter).map_err(io::Error::other)?;
    Ok(())
}

pub(crate) fn hypervisor() -> anyhow::Result<Resource<hypervisor_resources::HypervisorKind>> {
    #[cfg(target_os = "linux")]
    {
        use anyhow::Context;
        let kvm = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/kvm")
            .context("opening /dev/kvm for OpenVMM")?;
        Ok(hypervisor_resources::KvmHandle { kvm }.into_resource())
    }
    #[cfg(windows)]
    {
        Ok(hypervisor_resources::WhpHandle::default().into_resource())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn seccomp_filter_compiles_and_blocks_dangerous_syscalls() {
        const CHILD_ENV: &str = "YA_VM_TEST_SECCOMP_CHILD";

        if std::env::var_os(CHILD_ENV).is_some() {
            harden_process().expect("harden_process should succeed in child process");

            let symlink_err = rustix::fs::symlinkat(
                "target",
                rustix::fs::CWD,
                "/tmp/ya-runtime-vm-seccomp-denied-symlink",
            )
            .expect_err("symlinkat must be blocked by seccomp");
            assert_eq!(symlink_err, rustix::io::Errno::PERM);

            let socket_err = std::net::UdpSocket::bind("127.0.0.1:0")
                .expect_err("socket creation must be blocked by seccomp");
            assert_eq!(socket_err.kind(), io::ErrorKind::PermissionDenied);

            unsafe extern "C" {
                fn syscall(number: std::ffi::c_long, ...) -> std::ffi::c_long;
            }
            // SAFETY: clone3 with a null argument must fail; the filter rejects
            // it before argument validation. clone without CLONE_VM is fork-like.
            assert_eq!(unsafe { syscall(435, std::ptr::null::<u8>(), 0usize) }, -1);
            assert_eq!(
                io::Error::last_os_error().kind(),
                io::ErrorKind::PermissionDenied
            );
            let cloned = unsafe { syscall(56, 17usize, 0usize, 0usize, 0usize, 0usize) };
            if cloned == 0 {
                std::process::exit(99);
            }
            assert_eq!(cloned, -1, "clone must not create a child");
            assert_eq!(
                io::Error::last_os_error().kind(),
                io::ErrorKind::PermissionDenied
            );

            // SAFETY: signal zero only checks permission; io_uring's null
            // parameters cannot create a usable ring even without the filter.
            assert_eq!(unsafe { syscall(62, std::process::id(), 0u32) }, -1);
            assert_eq!(
                io::Error::last_os_error().kind(),
                io::ErrorKind::PermissionDenied
            );
            assert_eq!(unsafe { syscall(425, 1u32, std::ptr::null::<u8>()) }, -1);
            assert_eq!(
                io::Error::last_os_error().kind(),
                io::ErrorKind::PermissionDenied
            );

            // The x32 numbering reaches the same kernel calls (socket, execve).
            // A kernel without x32 answers ENOSYS when the filter lets it pass.
            for number in [41, 520] {
                // SAFETY: scalar arguments only; no call here can succeed.
                let result = unsafe {
                    syscall(
                        X32_SYSCALL_BIT as std::ffi::c_long | number,
                        0usize,
                        0usize,
                        0usize,
                    )
                };
                assert_eq!(result, -1, "x32 call {number} must not succeed");
                assert_eq!(
                    io::Error::last_os_error().raw_os_error(),
                    Some(rustix::io::Errno::PERM.raw_os_error()),
                    "x32 call {number} must return EPERM"
                );
            }

            let exec_err = std::process::Command::new("/bin/sh")
                .arg("-c")
                .arg("true")
                .status()
                .expect_err("execve/fork must be blocked by seccomp");
            assert_eq!(exec_err.kind(), io::ErrorKind::PermissionDenied);
            return;
        }

        let filter = build_seccomp_filter().expect("seccomp filter should compile");
        assert!(!filter.is_empty());

        let status = std::process::Command::new(
            std::env::current_exe().expect("resolving current test binary"),
        )
        .env(CHILD_ENV, "1")
        .arg("--exact")
        .arg("host_platform::tests::seccomp_filter_compiles_and_blocks_dangerous_syscalls")
        .arg("--nocapture")
        .status()
        .expect("spawning seccomp child test process");
        assert!(status.success(), "seccomp child test failed: {status}");
    }
}
