#!/usr/bin/env python3
"""Build the pinned Linux kernel/initramfs with the static Rust PID 1 agent."""
import gzip
import hashlib
import io
import os
import platform
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import tarfile
import urllib.error
import urllib.request
import zlib

import third_party_notices

ROOT = Path(__file__).resolve().parents[1]
TARGET = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
DEST = ROOT / "build/guest"
KERNEL_RELEASE = "6.18.68-0-virt"
ARCH = platform.machine()
KERNEL_URL = f"https://dl-cdn.alpinelinux.org/alpine/v3.24/main/{ARCH}/linux-virt-6.18.68-r0.apk"
KERNEL_SHA256 = {
    "x86_64": "56f14abc0bc3f3c04596e2728dc4a5492c99baae835c88d2c21fe83f205eae37",
    "aarch64": "07b0c1b74776c15cd8d0c69338e866de864003afef14a431a239c59ef0a0ce8a",
}
# The ARM kernel builds virtio_mmio as a module and uses ext4 for ext2.
ARCH_MODULES = {
    "x86_64": ["fs/ext2/ext2"],
    "aarch64": ["drivers/virtio/virtio_mmio", "lib/crc/crc16", "fs/jbd2/jbd2", "fs/ext4/ext4"],
}
MODULES = [
    "net/core/failover", "drivers/net/net_failover",
    "drivers/net/virtio_net", "drivers/char/hw_random/rng-core", "drivers/char/hw_random/virtio-rng",
    "drivers/block/virtio_blk", "net/vmw_vsock/vsock", "net/vmw_vsock/vmw_vsock_virtio_transport_common",
    "net/vmw_vsock/vmw_vsock_virtio_transport", "fs/mbcache", "fs/squashfs/squashfs",
    "fs/overlayfs/overlay", "net/packet/af_packet", "drivers/net/tun", "fs/fuse/fuse",
    "fs/fuse/virtiofs",
]

def kernel_image(data, arch):
    if arch == "x86_64":
        if data[514:518] != b"HdrS":
            raise SystemExit("Expected an x86 Linux boot image")
        return data
    # Alpine ships the ARM Image inside a gzip EFI zboot wrapper. OpenVMM
    # wants a raw Image for Linux direct boot, without the EFI stub trailer.
    if data[4:8] == b"zimg":
        offset, size = struct.unpack_from("<II", data, 8)
        data = zlib.decompress(data[offset:offset + size], wbits=31)
    if data[56:60] != b"ARM\x64":
        raise SystemExit("Expected an uncompressed AArch64 Linux Image")
    return data

def check_arch(binary, arch, label):
    machine = {"x86_64": 62, "aarch64": 183}[arch]
    if (len(binary) < 64 or binary[:6] != b"\x7fELF\x02\x01"
            or struct.unpack_from("<H", binary, 18)[0] != machine):
        raise SystemExit(f"Expected a {arch} ELF for {label}")

def add_entry(output, name, data, mode, inode):
    name = name.encode() + b"\0"
    values = [inode, mode, 0, 0, 1, 0, len(data), 0, 0, 0, 0, len(name), 0]
    header = b"070701" + b"".join(f"{value:08x}".encode() for value in values)
    output.write(header + name)
    output.write(b"\0" * (-(len(header) + len(name)) % 4))
    output.write(data)
    output.write(b"\0" * (-len(data) % 4))

def formatter(cache):
    override = os.environ.get("YA_VM_MKFS")
    if override:
        return Path(override).read_bytes()
    binary = cache / "mkfs.ext2"
    if not binary.exists():
        subprocess.run(["docker", "build", "-t", "ya-vm-mkfs", str(ROOT / "guest/mkfs")], check=True)
        container = subprocess.check_output(["docker", "create", "ya-vm-mkfs"], text=True).strip()
        try:
            subprocess.run(["docker", "cp", f"{container}:/busybox/busybox_MKFS_EXT2", str(binary)], check=True)
        finally:
            subprocess.run(["docker", "rm", "-f", container], check=True)
    return binary.read_bytes()

def current_kernel():
    """Return the linux-virt version that the pinned Alpine repository now offers."""
    index = KERNEL_URL.rsplit("/", 1)[0] + "/APKINDEX.tar.gz"
    with urllib.request.urlopen(index, timeout=60) as response:
        data = response.read()
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as package:
        text = package.extractfile("APKINDEX").read().decode()
    entries = (dict(line.split(":", 1) for line in block.splitlines()) for block in text.split("\n\n"))
    return next(entry["V"] for entry in entries if entry.get("P") == "linux-virt")

def main():
    DEST.mkdir(parents=True, exist_ok=True)
    cache = TARGET / "guest-image" / ARCH
    cache.mkdir(parents=True, exist_ok=True)
    apk = cache / Path(KERNEL_URL).name
    if not apk.exists():
        try:
            with urllib.request.urlopen(KERNEL_URL, timeout=60) as response:
                apk.write_bytes(response.read())
        except urllib.error.HTTPError as error:
            if error.code != 404:
                raise
            # Alpine deletes the previous build whenever the kernel is updated.
            raise SystemExit(f"Kernel APK not found: {KERNEL_URL}\nThe Alpine index now has linux-virt "
                             f"{current_kernel()}; update KERNEL_RELEASE, KERNEL_URL and KERNEL_SHA256 "
                             "in scripts/build-guest-image.py.") from None
    if hashlib.sha256(apk.read_bytes()).hexdigest() != KERNEL_SHA256[ARCH]:
        apk.unlink()
        raise SystemExit("Kernel APK checksum verification failed")
    agent = TARGET / f"{ARCH}-unknown-linux-musl/guest/ya-vm-guest-agent"
    binary = agent.read_bytes()
    check_arch(binary, ARCH, "guest agent")
    if struct.unpack_from("<H", binary, 16)[0] != 2:
        raise SystemExit("Guest agent must be a static ELF64 executable")
    offset = struct.unpack_from("<Q", binary, 32)[0]
    entry_size, count = struct.unpack_from("<HH", binary, 54)
    for index in range(count):
        kind = struct.unpack_from("<I", binary, offset + index * entry_size)[0]
        if kind in (2, 3):
            raise SystemExit("Freestanding agent must have no dynamic loader or dynamic segment")
    subprocess.run([str(agent), "--self-check"], check=True, timeout=10)
    mkfs = formatter(cache)
    check_arch(mkfs, ARCH, "mkfs.ext2")
    entries = [("init", binary, stat.S_IFREG | 0o755),
               ("mkfs.ext2", mkfs, stat.S_IFREG | 0o755)]
    with tarfile.open(apk, "r:gz") as package:
        members = {member.name.removeprefix("./"): member for member in package.getmembers()}
        pkginfo = package.extractfile(members[".PKGINFO"]).read().decode()
        kernel = package.extractfile(members["boot/vmlinuz-virt"]).read()
        (DEST / "vmlinuz-virt").write_bytes(kernel_image(kernel, ARCH))
        prefix = f"lib/modules/{KERNEL_RELEASE}/kernel/"
        # Test-only privileged probe support. Never include this module in the
        # production initramfs or runtime package.
        if ARCH == "x86_64":
            (DEST / "test-msr.ko").write_bytes(gzip.decompress(
                package.extractfile(members[prefix + "arch/x86/kernel/msr.ko.gz"]).read()
            ))
        # The kernel has no in-kernel module decompression; ship plain .ko files.
        for module in MODULES + ARCH_MODULES[ARCH]:
            data = gzip.decompress(package.extractfile(members[prefix + module + ".ko.gz"]).read())
            check_arch(data, ARCH, module)
            entries.append((Path(module).name + ".ko", data, stat.S_IFREG | 0o644))
    archive = io.BytesIO()
    for inode, (name, data, mode) in enumerate(entries, 1):
        add_entry(archive, name, data, mode, inode)
    add_entry(archive, "TRAILER!!!", b"", 0, len(entries) + 1)
    (DEST / "initramfs.cpio.gz").write_bytes(gzip.compress(archive.getvalue(), mtime=0))
    (DEST / "architecture").write_text(ARCH + "\n")
    print(f"Guest image: {DEST / 'initramfs.cpio.gz'} ({len(entries)} files, Rust /init)")
    third_party_notices.write(DEST / "THIRD-PARTY-NOTICES.txt", pkginfo)

if __name__ == "__main__":
    main()
