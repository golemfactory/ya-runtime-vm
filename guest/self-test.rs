// Static Linux workload for the ARM64 self-test GVMI. The guest must be able
// to use both local mounts and send a complete result over the host share.
use std::{env, fs, io};

fn main() -> io::Result<()> {
    let output = env::args_os().nth(1).expect("missing output file");
    for path in ["/golem/storage/check", "/golem/storage2/check"] {
        fs::write(path, b"ya-runtime-vm")?;
        assert_eq!(fs::read(path)?, b"ya-runtime-vm");
        fs::remove_file(path)?;
    }
    fs::write(output, b"{}\n")
}
