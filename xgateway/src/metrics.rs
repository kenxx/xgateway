//! Prometheus text exposition for the metrics specified in the design. No management API.
use crate::resources::{self, Budgeted, FdClass};
use anyhow::{Context, Result, bail};
use std::{future::Future, pin::Pin, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    sync::watch,
    task::JoinSet,
};
pub type MetricsFuture<'a> = Pin<Box<dyn Future<Output = Result<String>> + Send + 'a>>;
pub trait MetricsSource: Send + Sync {
    fn render(&self) -> MetricsFuture<'_>;
}
pub fn escape(value: &str) -> String {
    value
        .replace('\\', "\\\\")
        .replace('\n', "\\n")
        .replace('"', "\\\"")
}
pub fn sample(
    output: &mut String,
    name: &str,
    labels: &[(&str, String)],
    value: impl std::fmt::Display,
) {
    output.push_str(name);
    if !labels.is_empty() {
        output.push('{');
        for (n, (key, value)) in labels.iter().enumerate() {
            if n > 0 {
                output.push(',')
            }
            output.push_str(key);
            output.push_str("=\"");
            output.push_str(&escape(value));
            output.push('"')
        }
        output.push('}')
    }
    use std::fmt::Write;
    let _ = writeln!(output, " {value}");
}
pub async fn serve(
    listener: Budgeted<TcpListener>,
    source: Arc<dyn MetricsSource>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            changed=shutdown.changed()=>{if changed.is_err()||*shutdown.borrow(){break}},
            result=tasks.join_next(),if !tasks.is_empty()=>{if let Some(Err(error))=result{tracing::warn!(%error,"metrics task failed")}},
            accepted=resources::accept_tcp(&listener,FdClass::Control,1),if tasks.len()<64=>{
                let (mut socket,_,_)=accepted?;let source=source.clone();
                tasks.spawn(async move {
                    let result:Result<()>=tokio::time::timeout(Duration::from_secs(5),async {
                        let mut input=Vec::new();let mut buf=[0u8;512];
                        while !input.windows(4).any(|v|v==b"\r\n\r\n") {let n=socket.read(&mut buf).await?;if n==0{bail!("incomplete metrics request")}input.extend_from_slice(&buf[..n]);if input.len()>4096{bail!("metrics request too large")}}
                        let line=input.split(|c|*c==b'\n').next().context("request line")?;
                        let (status,body)=if line.starts_with(b"GET /metrics HTTP/1."){match source.render().await{Ok(body)=>("200 OK",body),Err(error)=>{tracing::warn!(%error,"metrics render failed");("503 Service Unavailable","metrics unavailable\n".into())}}}else{("404 Not Found","not found\n".into())};
                        socket.write_all(format!("HTTP/1.1 {status}\r\nContent-Type: text/plain; version=0.0.4\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",body.len()).as_bytes()).await?;socket.shutdown().await?;Ok(())
                    }).await.unwrap_or_else(|_|Err(anyhow::anyhow!("metrics request timed out")));
                    if let Err(error)=result{tracing::debug!(%error,"metrics request failed")}
                });
            }
        }
    }
    tasks.abort_all();
    while tasks.join_next().await.is_some() {}
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    struct Fixture;
    impl MetricsSource for Fixture {
        fn render(&self) -> MetricsFuture<'_> {
            Box::pin(async { Ok("xgateway_node_up{node=\"test\"} 1\n".into()) })
        }
    }
    #[test]
    fn escapes_labels() {
        let mut text = String::new();
        sample(&mut text, "value", &[("name", "x\"\\\ny".into())], 7);
        assert_eq!(text, "value{name=\"x\\\"\\\\\\ny\"} 7\n");
    }
    #[tokio::test]
    async fn endpoint_and_shutdown() {
        let listener = crate::api::server::bind_tcp("127.0.0.1:0".parse().unwrap())
            .await
            .unwrap();
        let addr = listener.local_addr().unwrap();
        let (tx, rx) = watch::channel(false);
        let task = tokio::spawn(serve(listener, Arc::new(Fixture), rx));
        let text = reqwest::get(format!("http://{addr}/metrics"))
            .await
            .unwrap()
            .text()
            .await
            .unwrap();
        assert!(text.contains("xgateway_node_up"));
        let status = reqwest::get(format!("http://{addr}/groups"))
            .await
            .unwrap()
            .status();
        assert_eq!(status.as_u16(), 404);
        tx.send(true).unwrap();
        task.await.unwrap().unwrap();
    }
}
