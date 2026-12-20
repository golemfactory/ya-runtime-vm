"""Verify native Linux package selection without executing the packaged runtime."""
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

import runtime_artifacts as artifacts


@patch.object(artifacts.sys, "platform", "linux")
class LinuxPackages(unittest.TestCase):
    def test_native_target_and_label(self):
        for machine, label, arch in [
            ("amd64", "linux", "x86_64"),
            ("x86_64", "linux", "x86_64"),
            ("aarch64", "linux-aarch64", "aarch64"),
            ("arm64", "linux-aarch64", "aarch64"),
        ]:
            with self.subTest(machine=machine), patch.object(artifacts.platform, "machine", return_value=machine):
                self.assertEqual(artifacts.host(), (label, arch, f"{arch}-unknown-linux-musl"))
        with patch.object(artifacts.platform, "machine", return_value="armv7l"):
            with self.assertRaises(SystemExit):
                artifacts.host()

    def test_reject_mismatched_cpu_and_dynamic_loader(self):
        with tempfile.TemporaryDirectory() as directory:
            binary = Path(directory) / "ya-runtime-vm"
            for arch, machine, wrong in [("aarch64", 183, 62), ("x86_64", 62, 183)]:
                with self.subTest(arch=arch), patch.object(artifacts.platform, "machine", return_value=arch):
                    data = bytearray(120)
                    data[:6] = b"\x7fELF\x02\x01"
                    struct.pack_into("<H", data, 18, machine)
                    struct.pack_into("<Q", data, 32, 64)
                    struct.pack_into("<HH", data, 54, 56, 1)
                    struct.pack_into("<I", data, 64, 1)  # PT_LOAD
                    binary.write_bytes(data)
                    artifacts.require_static_linux(binary)
                    struct.pack_into("<I", data, 64, 3)  # PT_INTERP
                    binary.write_bytes(data)
                    with self.assertRaisesRegex(SystemExit, "interpreter"):
                        artifacts.require_static_linux(binary)
                    struct.pack_into("<H", data, 18, wrong)
                    binary.write_bytes(data)
                    with self.assertRaisesRegex(SystemExit, arch):
                        artifacts.require_static_linux(binary)
