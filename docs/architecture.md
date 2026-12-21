# Architecture

```text
Yagna / exe-unit
       |
       | Yagna runtime API
       v
ya-runtime-vm                         Host: Linux / KVM, Windows / WHP, macOS / HVF
  +-- Rust runtime and embedded OpenVMM
  |     +-- virtio-blk  --> task images and storage disks
  |     +-- virtio-fs   --> dedicated host data directories
  |     +-- virtio-net  --> VPN / INET endpoints
  |     +-- UART       --> guest boot logs
  |
  +----- virtio-vsock -------------------------------+
                                                    |
                                           Rust guest agent (PID 1)
                                                    |
                                           Linux task processes
```

## GVMI image configuration

The runtime accepts up to 1 MiB (1,048,576 bytes) of `ContainerConfig` JSON
at the end of a GVMI image. This limit applies only to the JSON metadata.
The runtime checks the declared length before reading the configuration and
verifies the CRC32 before parsing it.

## Guest agent

The guest agent uses Origin for startup, rustix for Linux syscalls and Talc for
heap allocation backed by `mmap`. Its single epoll loop handles the control
channel, process output and child exits. Nonblocking pipes apply backpressure
independently; `signalfd` delivers SIGCHLD so the agent can reap children,
including orphaned processes.

Boot first mounts the initramfs system filesystems and loads kernel modules so
the agent can connect over virtio-vsock and send READY. The host then sends
`Initialize` with the hostname and typed storage/RAM volume configuration.
The agent prepares the task root and mounts those volumes before acknowledging
initialization; only then does the host mount shared directories and issue
workload commands. Kernel arguments contain only fixed boot options. Protocol
version 4 requires rebuilding the runtime and guest initramfs together.

## Shared-directory isolation on Linux

Each virtio-fs share uses a single-threaded child launched with the same
`ya-runtime-vm` executable in `--internal-fs-worker` mode, before Tokio starts.
The parent transfers a pinned directory as stdin and a private Unix socket as
stdout. The child closes inherited descriptors above stderr, clears ambient
environment via the spawn configuration, applies Landlock to the share, then
installs seccomp. It never creates threads, children, or network endpoints.
The VM and SDK retain normal networking and can start subsequent VMs.

FUSE IPC frames and replies are capped at 1 MiB + 4 KiB; the parent validates
reply lengths and request IDs. IPC operations have a 30-second timeout.
Startup or IPC failure kills and reaps the child; dropping the share also
kills and reaps it. Session reset supports unmount/remount without a new process.
Windows and macOS use the in-process filesystem service.

Landlock ABI 3 (Linux 6.2 or a backport, with Landlock enabled) is required for
Linux shares; startup fails if full enforcement is unavailable. Seccomp is
defense in depth for the filesystem worker, not a sandbox around OpenVMM.
Library embedders must ship `ya-runtime-vm` beside their executable; Cargo
examples and tests locate it in the parent of `examples/` or `deps/`.

## Process exit and entrypoint shutdown

Process exit notifications follow EOF and drained buffers on both stdout and
stderr. Before reporting the exit, the host drains both streams once more, then
queues the terminal status for the client and acknowledges the exit. The SDK
delivers queued statuses in order. With `start --start-entrypoint`, the image
entrypoint runs as the guest's entrypoint process: once its exit is
acknowledged, after all of its output and its exit code have been queued, the
guest powers off. The runtime records the halt. `stop()` then succeeds without
contacting the guest, and later run, kill and network commands return an error
naming the halt. The runtime API offers runtime state events, but the current
exe-unit ignores them, so the end is reported only through the entrypoint's
exit status.

## External components

The Rust implementation still uses external system components: a Linux kernel
and modules, plus a static BusyBox `mkfs.ext2` utility in the guest image. Build
and packaging scripts use Python. The upstream OpenVMM dependency graph also
includes OpenSSL, built from source and linked statically through Cargo's
`vendored` feature. No system OpenSSL installation is required; see
[OpenSSL dependency](building.md#openssl-dependency).

## Repository layout

```text
crates/
  runtime/         # Host runtime, OpenVMM integration and virtio-fs backend
  guest-agent/     # Freestanding Linux PID 1 agent
  agent-protocol/  # Shared messages, framing and protocol validation
guest/mkfs/        # Static BusyBox filesystem formatter build inputs
packaging/         # Yagna plugin descriptor
scripts/           # Guest image, self-test download and packaging tools
docs/              # Detailed documentation
.github/workflows/ # Build and release automation
```
