use ya_runtime_sdk::run;
use ya_runtime_vm::Runtime;

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    // An output buffer size out of bounds stops every command, not only the
    // first process in a guest.
    ya_runtime_vm::output_buffer();
    run::<Runtime>().await?;
    Ok(())
}
