//! No search path, environment, caller programs or shell interpolation.
use std::{process::Stdio, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    process::Command,
    time::timeout,
};

pub(crate) enum Tool {
    Ip,
    Nft,
}

/// Writers must await the result under the same exclusive owner, including
/// timeout cleanup. Only read-only invocations may be cancelled externally.
pub(crate) async fn invoke(
    tool: Tool,
    args: &[&str],
    input: &[u8],
    budget: Duration,
) -> Result<Vec<u8>, &'static str> {
    const LIMIT: u64 = 512 * 1024;
    const FAILED: &str = "system transaction failed";
    let program = match tool {
        Tool::Ip => "/run/current-system/sw/bin/ip",
        Tool::Nft => "/run/current-system/sw/bin/nft",
    };
    let mut child = Command::new(program)
        .args(args)
        .env_clear()
        .current_dir("/")
        .kill_on_drop(true)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| FAILED)?;
    let mut writer = child.stdin.take().ok_or(FAILED)?;
    let reader = child.stdout.take().ok_or(FAILED)?;
    let operation = async {
        let mut out = Vec::new();
        let send = async {
            writer.write_all(input).await?;
            drop(writer);
            Ok::<(), std::io::Error>(())
        };
        let mut limited = reader.take(LIMIT + 1);
        let (_, n) = tokio::try_join!(send, limited.read_to_end(&mut out)).map_err(|_| FAILED)?;
        if n > LIMIT as usize || !child.wait().await.map_err(|_| FAILED)?.success() {
            return Err(FAILED);
        }
        Ok(out)
    };
    if let Ok(Ok(out)) = timeout(budget, operation).await {
        return Ok(out);
    }
    let _ = child.start_kill();
    let _ = child.wait().await;
    Err(FAILED)
}
