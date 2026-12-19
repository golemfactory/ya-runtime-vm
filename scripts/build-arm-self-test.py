#!/usr/bin/env python3
"""Build a Linux ARM64 SquashFS with the standard GVMI ContainerConfig trailer."""
import json
from pathlib import Path
import struct
import subprocess
import tempfile
import zlib

root = Path(__file__).resolve().parents[1]
image = root / "build/guest/self-test.gvmi"
image.parent.mkdir(parents=True, exist_ok=True)
with tempfile.TemporaryDirectory() as work:
    tree = Path(work)
    (tree / "mnt/out").mkdir(parents=True)
    subprocess.run(["rustc", "--edition=2024", "--target=aarch64-unknown-linux-musl",
                    "-O", "-C", "panic=abort", str(root / "guest/self-test.rs"),
                    "-o", str(tree / "ya-self-test")], check=True)
    subprocess.run(["mksquashfs", work, str(image), "-noappend", "-all-root",
                    "-comp", "gzip", "-all-time", "0", "-mkfs-time", "0"], check=True)

metadata = json.dumps({"arch": "aarch64", "Volumes": {"/mnt/out": {}}},
                      separators=(",", ":")).encode()
with image.open("ab") as stream:
    stream.write(struct.pack("<I", zlib.crc32(metadata)))
    stream.write(metadata)
    stream.write(f"{len(metadata):08}".encode())
