use ya_runtime_sdk::run;
use ya_runtime_vm::Runtime;

fn main() -> anyhow::Result<()> {
    if ya_runtime_vm::run_filesystem_worker_if_requested()? {
        return Ok(());
    }
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(async { run::<Runtime>().await })?;
    Ok(())
}
