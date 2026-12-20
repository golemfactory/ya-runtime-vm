#!/usr/bin/env python3
"""Describe the actual runtime archives, preserving the existing release names."""
import argparse
import json
import os
from pathlib import Path
import tarfile
import tomllib
import zipfile

from runtime_artifacts import HOSTS, require_elf_arch


def describe(directory, version, tag, repository):
    base = f"https://github.com/{repository}/releases/download/{tag}"
    lines = [f'project = "github.com/{repository}"', f'version = "{version}"',
             f'url_base = "{base}"', "", "[source]", f'repo = "https://github.com/{repository}"',
             f'tag = "{tag}"']
    for (system, arch), (label, _) in HOSTS.items():
        windows = system == "win32"
        stem = f"ya-runtime-vm-{label}-v{version}"
        archive = directory / (stem + (".zip" if windows else ".tar.gz"))
        executable = "ya-runtime-vm/ya-runtime-vm" + (".exe" if windows else "")
        binary = f"{stem}/{executable}"
        descriptor = f"{stem}/ya-runtime-vm.json"
        required = {binary, descriptor} | {
            f"{stem}/ya-runtime-vm/runtime/{name}"
            for name in ("vmlinuz-virt", "initramfs.cpio.gz", "self-test.gvmi")
        }
        if windows:
            with zipfile.ZipFile(archive) as package:
                files = {f.filename for f in package.infolist() if f.file_size and not f.is_dir()}
                config = package.read(descriptor)
        else:
            with tarfile.open(archive, "r:gz") as package:
                files = {f.name for f in package if f.isfile() and f.size}
                if not package.getmember(binary).mode & 0o111:
                    raise ValueError(f"{binary} is not executable")
                if system == "linux":
                    require_elf_arch(package.extractfile(binary).read(64), arch, binary)
                config = package.extractfile(descriptor).read()
        if required - files:
            raise ValueError(f"Missing files in {archive}: {sorted(required - files)}")
        vm = next(d for d in json.loads(config) if d["name"] == "vm")
        if vm["version"] != version or vm["runtime-path"] != executable:
            raise ValueError(f"Wrong plugin descriptor in {archive}")
        # A static musl executable also works on GNU/Linux. Leave libc unrestricted.
        lines += ["", "[[artifact]]", f'path = "{archive.as_posix()}"',
                  f'os = "{("windows" if windows else system)}"', f'arch = "{arch}"',
                  f'bin = [{{ name = "ya-runtime-vm", path = "{binary}" }}]']
        if system == "darwin":
            lines.append('requires = { os_min = "13.0" }')
    return "\n".join(lines) + "\n"


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--tag")
    args = parser.parse_args()
    version = tomllib.loads(Path("crates/runtime/Cargo.toml").read_text())["package"]["version"]
    tag = args.tag or f"v{version}"
    if tag.removeprefix("pre-rel-").removeprefix("v") != version:
        raise SystemExit("Tag differs from Cargo version")
    repo = os.environ.get("GITHUB_REPOSITORY", "golemfactory/ya-runtime-vm")
    releases = Path("releases")
    manifest = describe(releases, version, tag, repo)
    (releases / "release.toml").write_text(manifest)
    print(manifest)
