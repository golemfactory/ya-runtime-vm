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

// Use the kernel syscall table for the native ABI. AArch64 has no legacy
// fork, link, chmod or mknod calls. Linux x32 remains unsupported.
#[cfg(target_os = "linux")]
use linux_raw_sys::general as nr;

#[cfg(target_os = "linux")]
const BLOCKED_SYSCALLS: &[u32] = &[
    // Socket creation, binding, listening, and outbound connections
    // Only the isolated filesystem worker installs this filter. Its IPC socket
    // is inherited; the VM/SDK process remains unrestricted.
    nr::__NR_socket,
    nr::__NR_connect,
    nr::__NR_bind,
    nr::__NR_listen,
    nr::__NR_socketpair,
    // The filesystem worker is single-threaded and never creates children.
    nr::__NR_clone,
    nr::__NR_clone3,
    // Process execution / fork
    #[cfg(target_arch = "x86_64")]
    nr::__NR_fork,
    #[cfg(target_arch = "x86_64")]
    nr::__NR_vfork,
    nr::__NR_execve,
    nr::__NR_execveat,
    // Filesystem links, special nodes, permissions, and ownership
    // (defense-in-depth beneath shared_dir / virtiofs)
    #[cfg(target_arch = "x86_64")]
    nr::__NR_link,
    #[cfg(target_arch = "x86_64")]
    nr::__NR_symlink,
    #[cfg(target_arch = "x86_64")]
    nr::__NR_chmod,
    nr::__NR_fchmod,
    #[cfg(target_arch = "x86_64")]
    nr::__NR_chown,
    nr::__NR_fchown,
    #[cfg(target_arch = "x86_64")]
    nr::__NR_lchown,
    #[cfg(target_arch = "x86_64")]
    nr::__NR_mknod,
    nr::__NR_mknodat,
    nr::__NR_fchownat,
    nr::__NR_linkat,
    nr::__NR_symlinkat,
    nr::__NR_fchmodat,
    nr::__NR_fchmodat2,
    // Mounts, root changes, and file-handle escapes (shingled with cap-std)
    nr::__NR_pivot_root,
    nr::__NR_chroot,
    nr::__NR_mount,
    nr::__NR_umount2,
    nr::__NR_open_by_handle_at,
    nr::__NR_open_tree,
    nr::__NR_move_mount,
    nr::__NR_fsopen,
    nr::__NR_fsconfig,
    nr::__NR_fsmount,
    nr::__NR_fspick,
    nr::__NR_mount_setattr,
    // The synchronous filesystem worker never needs io_uring. Deny its
    // alternate socket/open/connect paths as well as direct syscalls.
    nr::__NR_io_uring_setup,
    nr::__NR_io_uring_enter,
    nr::__NR_io_uring_register,
    // Prevent a compromised worker from signaling its parent or other processes.
    nr::__NR_kill,
    nr::__NR_rt_sigqueueinfo,
    nr::__NR_tkill,
    nr::__NR_tgkill,
    nr::__NR_rt_tgsigqueueinfo,
    nr::__NR_pidfd_send_signal,
    nr::__NR_pidfd_open,
    nr::__NR_pidfd_getfd,
    // Kernel / cross-process attack surface
    nr::__NR_ptrace,
    nr::__NR_acct,
    nr::__NR_swapon,
    nr::__NR_swapoff,
    nr::__NR_reboot,
    nr::__NR_init_module,
    nr::__NR_delete_module,
    nr::__NR_quotactl,
    nr::__NR_kexec_load,
    nr::__NR_add_key,
    nr::__NR_request_key,
    nr::__NR_keyctl,
    nr::__NR_unshare,
    nr::__NR_perf_event_open,
    nr::__NR_setns,
    nr::__NR_process_vm_readv,
    nr::__NR_process_vm_writev,
    nr::__NR_kcmp,
    nr::__NR_finit_module,
    nr::__NR_kexec_file_load,
    nr::__NR_bpf,
    nr::__NR_userfaultfd,
    nr::__NR_quotactl_fd,
];

#[cfg(target_os = "linux")]
fn build_seccomp_filter() -> io::Result<seccompiler::BpfProgram> {
    use seccompiler::{BpfProgram, SeccompAction, SeccompFilter, SeccompRule, TargetArch};
    use std::collections::BTreeMap;

    let rules: BTreeMap<i64, Vec<SeccompRule>> = BLOCKED_SYSCALLS
        .iter()
        .copied()
        .map(|syscall_nr| (i64::from(syscall_nr), Vec::new()))
        .collect();
    let filter = SeccompFilter::new(
        rules,
        SeccompAction::Allow,
        SeccompAction::Errno(rustix::io::Errno::PERM.raw_os_error() as u32),
        TargetArch::try_from(std::env::consts::ARCH).map_err(io::Error::other)?,
    )
    .map_err(io::Error::other)?;
    BpfProgram::try_from(filter).map_err(io::Error::other)
}

#[cfg(target_os = "linux")]
pub(crate) fn harden_process() -> io::Result<()> {
    rustix::thread::set_no_new_privs(true)?;
    let filter = build_seccomp_filter()?;
    seccompiler::apply_filter_all_threads(&filter).map_err(io::Error::other)?;
    Ok(())
}

pub(crate) fn hypervisor() -> anyhow::Result<Resource<hypervisor_resources::HypervisorKind>> {
    #[cfg(all(target_os = "macos", target_arch = "aarch64"))]
    {
        Ok(hypervisor_resources::HvfHandle.into_resource())
    }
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
            assert_eq!(
                unsafe { syscall(nr::__NR_clone3.into(), std::ptr::null::<u8>(), 0usize) },
                -1
            );
            assert_eq!(
                io::Error::last_os_error().kind(),
                io::ErrorKind::PermissionDenied
            );
            let cloned = unsafe {
                syscall(
                    nr::__NR_clone.into(),
                    17usize,
                    0usize,
                    0usize,
                    0usize,
                    0usize,
                )
            };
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
            assert_eq!(
                unsafe { syscall(nr::__NR_kill.into(), std::process::id(), 0u32) },
                -1
            );
            assert_eq!(
                io::Error::last_os_error().kind(),
                io::ErrorKind::PermissionDenied
            );
            assert_eq!(
                unsafe { syscall(nr::__NR_io_uring_setup.into(), 1u32, std::ptr::null::<u8>()) },
                -1
            );
            assert_eq!(
                io::Error::last_os_error().kind(),
                io::ErrorKind::PermissionDenied
            );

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
