//! Bounded asynchronous host I/O and structured command execution.
use super::HostManager;
use anyhow::{Context, Result, bail};
use futures::{FutureExt, future::BoxFuture};
use serde_json::Value;
use std::{process::Stdio, time::Duration};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[derive(Debug)]
pub(super) struct MissingTable;
impl std::fmt::Display for MissingTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("xgateway nft table is absent")
    }
}
impl std::error::Error for MissingTable {}

#[derive(Clone, Debug)]
pub struct CommandOutput {
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub success: bool,
}
pub trait HostExecutor: Send + Sync {
    fn execute<'a>(
        &'a self,
        program: &'a str,
        args: &'a [String],
        stdin: Option<String>,
    ) -> BoxFuture<'a, Result<CommandOutput>>;
    fn read<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<String>>;
    fn write<'a>(&'a self, path: &'a str, value: &'a str) -> BoxFuture<'a, Result<()>>;
}
async fn read_command_pipe<R: tokio::io::AsyncRead + Unpin>(
    reader: R,
    limit: usize,
) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    reader
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .await?;
    if bytes.len() > limit {
        bail!("host command output exceeds inspection budget")
    }
    Ok(bytes)
}
#[derive(Default)]
pub struct SystemExecutor;
impl HostExecutor for SystemExecutor {
    fn execute<'a>(
        &'a self,
        program: &'a str,
        args: &'a [String],
        stdin: Option<String>,
    ) -> BoxFuture<'a, Result<CommandOutput>> {
        async move {
            let mut child = tokio::process::Command::new(program)
                .args(args)
                .kill_on_drop(true)
                .stdin(if stdin.is_some() {
                    Stdio::piped()
                } else {
                    Stdio::null()
                })
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .with_context(|| format!("execute {program}"))?;
            if let Some(text) = stdin {
                child
                    .stdin
                    .take()
                    .context("command stdin")?
                    .write_all(text.as_bytes())
                    .await?;
            }
            let stdout = child.stdout.take().context("command stdout")?;
            let stderr = child.stderr.take().context("command stderr")?;
            let (stdout, stderr) = tokio::try_join!(
                read_command_pipe(stdout, 4 * 1024 * 1024),
                read_command_pipe(stderr, 64 * 1024)
            )?;
            let status = child.wait().await?;
            Ok(CommandOutput {
                stdout,
                stderr,
                success: status.success(),
            })
        }
        .boxed()
    }
    fn read<'a>(&'a self, path: &'a str) -> BoxFuture<'a, Result<String>> {
        async move { Ok(tokio::fs::read_to_string(path).await?.trim().to_owned()) }.boxed()
    }
    fn write<'a>(&'a self, path: &'a str, value: &'a str) -> BoxFuture<'a, Result<()>> {
        async move { Ok(tokio::fs::write(path, value).await?) }.boxed()
    }
}

impl HostManager {
    pub(super) async fn command_json(&self, program: &str, args: &[&str]) -> Result<Value> {
        let args = args.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let output = tokio::time::timeout(
            Duration::from_secs(5),
            self.executor.execute(program, &args, None),
        )
        .await
        .context("host command timed out")??;
        if !output.success {
            if program == "nft"
                && String::from_utf8_lossy(&output.stderr).contains("No such file or directory")
            {
                return Err(MissingTable.into());
            }
            bail!(
                "{program} inspection failed: {}",
                String::from_utf8_lossy(&output.stderr)
            )
        }
        serde_json::from_slice(&output.stdout).context("invalid host command JSON")
    }
    pub(super) async fn success_command(
        &self,
        program: &str,
        args: &[&str],
        stdin: Option<String>,
    ) -> Result<()> {
        let args = args.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let output = tokio::time::timeout(
            Duration::from_secs(5),
            self.executor.execute(program, &args, stdin),
        )
        .await
        .context("host command timed out")??;
        if !output.success {
            bail!(
                "host command failed: {}",
                String::from_utf8_lossy(&output.stderr)
            )
        };
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::read_command_pipe;
    #[tokio::test]
    async fn command_output_reader_is_bounded() {
        assert_eq!(read_command_pipe(&b"abc"[..], 3).await.unwrap(), b"abc");
        assert!(read_command_pipe(&b"abcd"[..], 3).await.is_err());
    }
}
