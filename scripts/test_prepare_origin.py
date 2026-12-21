"""Verify the guest runtime compatibility patch without fetching or compiling code."""
import hashlib
import io
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import patch

import prepare_origin as origin


class PrepareOriginTests(unittest.TestCase):
    def test_patch_is_repeatable_and_detects_changes(self):
        with tempfile.TemporaryDirectory() as temp:
            build = Path(temp)
            archive = build / f"{origin.PACKAGE}.crate"
            original = b"rustix::runtime::exit_group(status)"
            with tarfile.open(archive, "w:gz") as package:
                member = tarfile.TarInfo(f"{origin.PACKAGE}/src/program/linux_raw.rs")
                member.size = len(original)
                package.addfile(member, io.BytesIO(original))
            with patch.object(origin, "SHA256", hashlib.sha256(archive.read_bytes()).hexdigest()):
                origin.prepare(build)
                origin.prepare(build)
                source = build / origin.PACKAGE / "src/program/linux_raw.rs"
                self.assertEqual(source.read_bytes(), b"rustix::runtime_448b8ad740e2a26f::exit_group(status)")
                source.write_bytes(original)
                with self.assertRaisesRegex(ValueError, "Unexpected files"):
                    origin.prepare(build)
                archive.write_bytes(b"invalid")
                with self.assertRaisesRegex(ValueError, "checksum"):
                    origin.prepare(build)
