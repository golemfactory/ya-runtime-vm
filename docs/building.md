# Building and packaging

The repository pins its tools in [mise.toml](../mise.toml): Rust 1.99.1 with rustfmt,
Clippy and the Linux GNU/musl targets, plus protoc, Python, CMake and GitHub CLI.
Install [mise](https://mise.jdx.dev/) to use the commands below.

| Host | Native build requirements | VM execution requirements |
| --- | --- | --- |
| Linux x86_64 | C/C++ compiler, Make, Perl and a musl C toolchain | Hardware virtualization, read/write access to `/dev/kvm`, and Landlock ABI 3 for shared directories |
| Linux ARM64 | Same tools as Linux x86_64, plus `squashfs-tools` for the self-test | LSE atomics, ARM64 KVM with a virtual GIC, read/write access to `/dev/kvm` and Landlock ABI 3 for shared directories |
| Windows x86_64 | MSVC developer environment and Perl | Windows Hypervisor Platform enabled |
| macOS 13+ ARM64 | Xcode command line tools | Apple Silicon with Hypervisor.framework |

Building the Linux guest image requires a Linux host and Docker, unless you
supply an existing static Linux `mkfs.ext2` binary through `YA_VM_MKFS`. The image
builder runs the guest agent's startup self-check on a Linux host of the same architecture.
Kernel and self-test image downloads require network access.

## OpenVMM source preparation

The build uses OpenVMM 0.4.0 with a small KVM CPUID patch. Mise automatically runs
`openvmm-prepare` before Cargo build and check tasks. This requires Git and network
access on the first run and creates an ignored checkout in `build/openvmm/`.
Subsequent runs reuse the verified checkout offline. When invoking Cargo directly,
run `mise run openvmm-prepare` first. See the
[override instructions](../patches/openvmm/README.md) for updating the patch and
running its tests. The existing FUSE and virtio-net overrides remain local crates.

The same task verifies the crates.io checksum of Origin 0.26.2 and prepares
`build/origin-0.26.2`. The guest and Origin use the version-specific runtime
module in rustix 1.1.6. The [compatibility patch](../scripts/prepare_origin.py)
updates the module name until [Origin #173](https://github.com/sunfishcode/origin/issues/173)
is resolved. The original Cargo registry cache stays unchanged.

## Linux

On Ubuntu, install the native build tools:

```sh
sudo apt install build-essential perl musl-tools squashfs-tools
```

From the repository root, install the pinned tools and build a complete package:

```sh
mise trust
mise install
mise run build-release
mise run guest-image
mise run fetch-self-test
mise run package
```

`guest-image` builds the agent with the Cargo `guest` profile, verifies that it
is a static non-PIE ELF with no dynamic loader or dynamic segment, and runs its
`--self-check` to exercise startup and heap allocation. It then combines the
agent, a checksum-pinned Alpine kernel's modules and the filesystem formatter
into an initramfs. The kernel itself is downloaded rather than compiled locally.

The generated files are:

| Path | Contents |
| --- | --- |
| `target/<arch>-unknown-linux-musl/release/ya-runtime-vm` | Static Linux host executable for `x86_64` or `aarch64` |
| `build/guest/vmlinuz-virt` | Linux guest kernel |
| `build/guest/initramfs.cpio.gz` | Rust `/init`, kernel modules and `mkfs.ext2` |
| `build/guest/self-test.gvmi` | Pinned x86_64 task image or locally built ARM64 test image |
| `build/guest/THIRD-PARTY-NOTICES.txt` | Third-party licenses and source links, shipped in every package |
| `releases/` | Linux `.tar.gz` archive and `.sha256` checksum |

Linux builds select the musl target for the native CPU. Packaging and VM tests
reject executables with a different CPU, an ELF interpreter or shared-library dependencies.
On Linux ARM64, run the Cargo commands through mise. The host build needs
`-Ctarget-feature=+lse,+neon` for the atomic instructions in OpenVMM's
`trycopy` crate. The guest agent keeps the default ARM64 target features.
Cargo output respects `CARGO_TARGET_DIR`. Shared guest assets always go to
`build/guest/`. The packaging task consumes existing build outputs; rerun the
build tasks after changing the runtime or guest agent.

For a Debian package, run the following after building the runtime and guest
assets and fetching the self-test image:

```sh
mise run package-deb
```

The `.deb` is written under the Cargo target directory's
`<arch>-unknown-linux-musl/debian/` directory and
installs the runtime and plugin descriptor under `/usr/lib/yagna/plugins/`.
Mise installs `cargo-deb` with its default features disabled, so the packaging
tool uses Rust gzip compression without the optional system LZMA dependency.

## Windows

Use the [native Windows/WHP test procedure](windows-whp-test.md) to record
execution results; cross-compilation alone does not verify WHP.

Use an MSVC developer shell with Perl available on `PATH`. The Windows tasks
explicitly target `x86_64-pc-windows-msvc` with a static CRT, and packaging checks
DLL imports with `dumpbin /DEPENDENTS`. Cargo builds the
vendored OpenSSL sources; a separate OpenSSL installation is unnecessary.

```powershell
mise trust
mise install
mise run build-release
```

Build the shared guest assets on Linux using `guest-image` and `fetch-self-test`,
then copy `architecture`, `vmlinuz-virt`, `initramfs.cpio.gz`, `self-test.gvmi` and
`THIRD-PARTY-NOTICES.txt` into `build/guest/` in the Windows checkout. Package
them with the native executable:

```powershell
mise run package
```

The Windows package is a `.zip` archive with a `.sha256` checksum in `releases/`.
Linux x86_64 and Windows share the x86_64 guest. PCI device assignment requires Linux x86_64.

## macOS on Apple Silicon

On an ARM64 Linux machine with Docker, a C compiler and `squashfs-tools`, run
`mise run guest-image`, `mise run fetch-self-test` and `mise run vm-probe-build`.
Copy the contents of `build/guest/` to the same directory on the Mac.
Alternatively, extract the `linux-guest-aarch64` CI artifact there.
The guest build unpacks Alpine's EFI zboot payload to a raw Linux Image.
It builds the ARM64 agent, formatter and self-test workload on ARM64 Linux.

On macOS 13 or later with Xcode command line tools, run the following commands.

```sh
export MACOSX_DEPLOYMENT_TARGET=13.0
mise run ci-macos
mise run vm-test
mise run package
```

The test and package steps sign staged binaries with the Hypervisor.framework
entitlement. This local ad-hoc signature does not provide Developer ID trust.
Run `ya-runtime-vm test` from the extracted runtime directory on a Mac with HVF
to check the packaged VM. Use a matching Linux ARM64 GVMI for tasks.

## Packslip

The release workflow verifies the version, checksums, descriptor and required
files in all four archives. It signs `packslip.sigstore.json` with the GitHub
Actions identity and uploads it with the archives before publishing the draft.
Use a `v<semver>` tag for discovery. The Linux and Windows archive names remain
compatible with existing download URLs. Linux ARM64 uses
`ya-runtime-vm-linux-aarch64-v<version>.tar.gz`. Both Linux executables are static.

Each Packslip entry points to the executable inside the complete archive.
Preserve the adjacent `runtime/` assets. The Debian package remains a separate
installer. Pull requests verify all archives with a temporary local test key.
They do not receive release signing permissions.

## OpenSSL dependency

[OpenVMM pulls in OpenSSL for unused VM features (#205)](https://github.com/golemfactory/ya-runtime-vm/issues/205).
The pinned upstream resource registry includes UEFI and guest emulation devices,
and its core enables VMGS encryption support. These dependencies bring OpenSSL
into the Linux host build even though this runtime uses direct Linux boot and
ephemeral VMGS. OpenSSL is built from source and linked statically using its
Cargo `vendored` feature; its source version is recorded in `Cargo.lock`. We retain
upstream OpenVMM rather than maintain a fork or copied core solely to remove
OpenSSL. Revisit this dependency
when upstream provides the necessary configuration options. The embedded runtime
explicitly selects OpenSSL on Linux (including musl) and the native backend on
Windows; the upstream musl fallback to shared SymCrypt is not used. Task storage disks
are separate from VMGS and are unaffected by this decision.
