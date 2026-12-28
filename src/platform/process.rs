//! No search path, environment, caller programs or shell interpolation.
use std::{process::Stdio, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::Command,
    time::timeout,
};

pub(crate) enum Failure {
    Finished,
    Unconfirmed,
}

/// Writers must await the result under the same exclusive owner, including
/// timeout cleanup. Only read-only invocations may be cancelled externally.
pub(crate) async fn invoke(
    mut command: Command,
    args: &[&str],
    input: &[u8],
    budget: Duration,
) -> Result<Vec<u8>, Failure> {
    const LIMIT: u64 = 512 * 1024;
    use Failure::{Finished, Unconfirmed};
    let mut child = command
        .args(args)
        .env_clear()
        .current_dir("/")
        .kill_on_drop(true)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| Finished)?;
    let mut writer = child.stdin.take().ok_or(Unconfirmed)?;
    let reader = child.stdout.take().ok_or(Unconfirmed)?;
    let operation = async {
        let mut out = Vec::new();
        let send = async {
            writer.write_all(input).await?;
            drop(writer);
            Ok::<(), std::io::Error>(())
        };
        let mut limited = reader.take(LIMIT + 1);
        let (_, n) = tokio::try_join!(send, limited.read_to_end(&mut out)).map_err(|_| ())?;
        if n > LIMIT as usize || !child.wait().await.map_err(|_| ())?.success() {
            return Err(());
        }
        Ok(out)
    };
    if let Ok(Ok(out)) = timeout(budget, operation).await {
        return Ok(out);
    }
    let _ = child.start_kill();
    match timeout(Duration::from_millis(150), child.wait()).await {
        Ok(Ok(_)) => Err(Finished),
        _ => Err(Unconfirmed),
    }
}
