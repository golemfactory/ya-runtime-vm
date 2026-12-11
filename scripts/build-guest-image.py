#!/usr/bin/env python3
"""Build the pinned Linux kernel/initramfs with the static Rust PID 1 agent."""
import gzip
import hashlib
import io
import os
from pathlib import Path
import shutil
import stat
import struct
import subprocess
import tarfile
import urllib.error
import urllib.request

import third_party_notices

ROOT = Path(__file__).resolve().parents[1]
TARGET = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
DEST = ROOT / "build/guest"
KERNEL_RELEASE = "6.18.67-0-virt"
KERNEL_URL = "https://dl-cdn.alpinelinux.org/alpine/v3.24/main/x86_64/linux-virt-6.18.67-r0.apk"
KERNEL_SHA256 = "4b03cec8fcfaceab1f1fcae958e0d3b2502318554d2c44b990b012a834c9284f"
# virtio, virtio_pci, virtio_mmio and ipv6 are built into this kernel.
MODULES = [
    "net/core/failover", "drivers/net/net_failover",
    "drivers/net/virtio_net", "drivers/char/hw_random/rng-core", "drivers/char/hw_random/virtio-rng",
    "drivers/block/virtio_blk", "net/vmw_vsock/vsock", "net/vmw_vsock/vmw_vsock_virtio_transport_common",
    "net/vmw_vsock/vmw_vsock_virtio_transport", "fs/mbcache", "fs/ext2/ext2", "fs/squashfs/squashfs",
    "fs/overlayfs/overlay", "net/packet/af_packet", "drivers/net/tun", "fs/fuse/fuse",
    "fs/fuse/virtiofs",
]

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
    cache = TARGET / "guest-image"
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
    if hashlib.sha256(apk.read_bytes()).hexdigest() != KERNEL_SHA256:
        apk.unlink()
        raise SystemExit("Kernel APK checksum verification failed")
    agent = TARGET / "x86_64-unknown-linux-musl/guest/ya-vm-guest-agent"
    binary = agent.read_bytes()
    if binary[:6] != b"\x7fELF\x02\x01" or struct.unpack_from("<H", binary, 16)[0] != 2:
        raise SystemExit("Guest agent must be a static ELF64 executable")
    offset = struct.unpack_from("<Q", binary, 32)[0]
    entry_size, count = struct.unpack_from("<HH", binary, 54)
    for index in range(count):
        kind = struct.unpack_from("<I", binary, offset + index * entry_size)[0]
        if kind in (2, 3):
            raise SystemExit("Freestanding agent must have no dynamic loader or dynamic segment")
    subprocess.run([str(agent), "--self-check"], check=True, timeout=10)
    entries = [("init", binary, stat.S_IFREG | 0o755),
               ("mkfs.ext2", formatter(cache), stat.S_IFREG | 0o755)]
    with tarfile.open(apk, "r:gz") as package:
        members = {member.name.removeprefix("./"): member for member in package.getmembers()}
        pkginfo = package.extractfile(members[".PKGINFO"]).read().decode()
        (DEST / "vmlinuz-virt").write_bytes(package.extractfile(members["boot/vmlinuz-virt"]).read())
        prefix = f"lib/modules/{KERNEL_RELEASE}/kernel/"
        # Test-only privileged probe support. Never include this module in the
        # production initramfs or runtime package.
        (DEST / "test-msr.ko").write_bytes(gzip.decompress(
            package.extractfile(members[prefix + "arch/x86/kernel/msr.ko.gz"]).read()
        ))
        # The kernel has no in-kernel module decompression; ship plain .ko files.
        for module in MODULES:
            data = gzip.decompress(package.extractfile(members[prefix + module + ".ko.gz"]).read())
            entries.append((Path(module).name + ".ko", data, stat.S_IFREG | 0o644))
    archive = io.BytesIO()
    for inode, (name, data, mode) in enumerate(entries, 1):
        add_entry(archive, name, data, mode, inode)
    add_entry(archive, "TRAILER!!!", b"", 0, len(entries) + 1)
    (DEST / "initramfs.cpio.gz").write_bytes(gzip.compress(archive.getvalue(), mtime=0))
    print(f"Guest image: {DEST / 'initramfs.cpio.gz'} ({len(entries)} files, Rust /init)")
    third_party_notices.write(DEST / "THIRD-PARTY-NOTICES.txt", pkginfo)

if __name__ == "__main__":
    main()
