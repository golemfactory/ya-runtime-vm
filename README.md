# ya-runtime-vm

[![Build](https://github.com/golemfactory/ya-runtime-vm/actions/workflows/build.yml/badge.svg?branch=master)](https://github.com/golemfactory/ya-runtime-vm/actions/workflows/build.yml)
[![Release](https://img.shields.io/github/v/release/golemfactory/ya-runtime-vm?include_prereleases&sort=semver)](https://github.com/golemfactory/ya-runtime-vm/releases)
[![License](https://img.shields.io/github/license/golemfactory/ya-runtime-vm)](LICENSE)

A virtual machine runtime that lets [Golem Network](https://www.golem.network/)
providers run Linux task images in isolated VMs.

- **One self-contained executable:** [OpenVMM](https://github.com/microsoft/openvmm)
  is embedded, so no QEMU, firmware or separate VMM is installed.
- **Native Linux guests:** x86_64 on Linux and Windows, ARM64 on Linux and Apple Silicon.
- **Golem tasks:** GVMI images, stdout/stderr streaming, host directory shares,
  storage and RAM volumes, Yagna VPN and INET networking.

## Supported platforms

| Host | Hypervisor | VM tests in CI | PCI passthrough |
| --- | --- | --- | --- |
| Linux x86_64 | KVM | Yes | Yes (VFIO) |
| Linux ARM64 | KVM | When available on runner | No |
| Windows x86_64 | WHP | Manual ([procedure](docs/windows-whp-test.md)) | No |
| macOS 13+ on Apple Silicon | Hypervisor.framework | When available on runner | No |

### Select a compatible provider

The offer exposes `golem.inf.cpu.architecture`. Set the demand constraint to
`(golem.inf.cpu.architecture=aarch64)` for ARM64 or
`(golem.inf.cpu.architecture=x86_64)` for x86_64.

Set the top-level `arch` field in the GVMI ContainerConfig JSON before computing
the CRC and length. Use `"arch":"aarch64"` or `"arch":"x86_64"`. The runtime also
accepts `arm64` and `amd64`. Legacy images without the field target x86_64.
Deployment rejects unknown or mismatched architectures. Provide Linux binaries
for the selected CPU. The runtime does not translate instructions.

## Install

Download a package from [GitHub Releases](https://github.com/golemfactory/ya-runtime-vm/releases).

On Debian or Ubuntu, install the `.deb`; it places the runtime under
`/usr/lib/yagna/plugins/`:

```sh
sudo apt install ./ya-runtime-vm_*_"$(dpkg --print-architecture)".deb
```

Otherwise, extract the Linux or macOS `.tar.gz` or Windows `.zip` and copy
`ya-runtime-vm.json` and the `ya-runtime-vm/` directory into the provider's
plugin directory. The provider uses the first of `plugins/` beside its
executable, `~/.local/lib/yagna/plugins/` (a `golemsp` installation) and
`/usr/lib/yagna/plugins/`; `EXE_UNIT_PATH` overrides this. Keep the executable
and its `runtime/` directory together.

The host needs hardware virtualization:

- **Linux:** read/write access to `/dev/kvm`, usually through the `kvm` group.
  On x86_64, KVM must support `KVM_CAP_ENFORCE_PV_FEATURE_CPUID` for the
  [enforced PV policy](patches/openvmm/README.md#enforced-pv-policy).
  On ARM64, use a 64-bit OS and a CPU with LSE atomics.
  [Check the CPU before running the ARM64 package](docs/testing.md#linux-arm64).
  Shared directories and the self-test also require Landlock ABI 3 or later
  on the host (Linux 6.2 or a backport with Landlock enabled).
  See [Running in a container](docs/testing.md#running-in-a-container) for Docker and Podman.
- **Windows:** the Windows Hypervisor Platform feature, then a reboot:
  `Enable-WindowsOptionalFeature -Online -FeatureName HypervisorPlatform`.
- **macOS:** Apple Silicon with `sysctl -n kern.hv_support` reporting `1`.
  The executable has an ad-hoc signature with the hypervisor entitlement.
  The archive has no Apple notarization.

Check the installation with the self-test, which boots a VM, runs a bundled
task and prints its JSON result:

```sh
./ya-runtime-vm test
```

## How it works

The exe-unit drives the runtime through the Yagna runtime API. The runtime boots
the Linux kernel directly and controls a Rust guest agent, running as PID 1,
over virtio-vsock. See [Architecture](docs/architecture.md) for details.

```mermaid
flowchart LR
  exe[Yagna exe-unit] -- runtime API --> rt[ya-runtime-vm + OpenVMM]
  rt -- virtio-vsock --> agent[Guest agent, PID 1]
  rt -- virtio-blk / virtio-fs / virtio-net --> guest[Linux guest]
  agent --> tasks[Task processes]
```

## Build from source

Install [mise](https://mise.jdx.dev/) for the pinned toolchain. On a Linux host
with Docker and `build-essential perl musl-tools`:

```sh
mise trust && mise install
mise run build-release
mise run guest-image
mise run fetch-self-test
mise run package
```

Packages are written to `releases/`. Windows and macOS builds, Packslip and Debian
requirements are covered in [Building and packaging](docs/building.md).

## Documentation

- [Building and packaging](docs/building.md)
- [Architecture](docs/architecture.md): guest agent, process lifecycle, repository layout
- [Volumes and host directories](docs/host-directories.md): share policy and limits
- [Networking](docs/networking.md): VPN and INET interfaces and their MTUs
- [Testing and troubleshooting](docs/testing.md)
- [Windows/WHP test procedure](docs/windows-whp-test.md)
- [virtio-fs security review](docs/virtiofs-security-review.md)

## Security

Report vulnerabilities privately through
[GitHub security advisories](https://github.com/golemfactory/ya-runtime-vm/security/advisories/new),
not in public issues.

## License

ya-runtime-vm is licensed under [GPL-3.0](LICENSE). Packages include
`THIRD-PARTY-NOTICES.txt` with the licenses of bundled components and links to
their sources, including the guest Linux kernel and BusyBox.
