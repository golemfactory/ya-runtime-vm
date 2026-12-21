"""Adapt Origin 0.26.2 to the renamed rustix runtime API until upstream #173 is fixed."""
import hashlib
import io
from pathlib import Path
import tarfile
import tempfile
import urllib.request

BUILD = Path(__file__).resolve().parents[1] / "build"
PACKAGE = "origin-0.26.2"
URL = f"https://static.crates.io/crates/origin/{PACKAGE}.crate"
# Original crates.io checksum from Cargo.lock before switching to a path dependency.
SHA256 = "692d98a33ca8355280e87c3dea4f62e3361c0fb64a76557d8d3988f070cd3c30"


def prepare(build=BUILD):
    build.mkdir(parents=True, exist_ok=True)
    cache = build / f"{PACKAGE}.crate"
    if cache.exists():
        data = cache.read_bytes()
    else:
        with urllib.request.urlopen(URL, timeout=60) as response:
            data = response.read()
    if hashlib.sha256(data).hexdigest() != SHA256:
        raise ValueError(f"Invalid Origin archive checksum: {cache}")
    if not cache.exists():
        cache.write_bytes(data)

    destination = build / PACKAGE
    with tempfile.TemporaryDirectory(dir=build) as temp:
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as archive:
            archive.extractall(temp, filter="data")
        source = Path(temp) / PACKAGE
        # Only the module name changed. Do not edit the Cargo registry cache.
        for path in (source / "src").rglob("*.rs"):
            original = path.read_bytes()
            patched = original.replace(b"rustix::runtime::", b"rustix::runtime_448b8ad740e2a26f::")
            if patched != original:
                path.write_bytes(patched)
        if not destination.exists():
            source.rename(destination)
        elif tree(source) != tree(destination):
            raise ValueError(f"Unexpected files or edits in {destination}. Move it aside and retry.")


def tree(directory):
    return {path.relative_to(directory): path.read_bytes()
            for path in directory.rglob("*") if path.is_file()}


if __name__ == "__main__":
    prepare()
