//! TCP/UDS ownership, connection deadlines and graceful listener shutdown.
use super::{
    App,
    routing::{metrics_router, router},
};
use crate::resources::{self, Budgeted, FdClass};
use axum::{Router, body::Body};
use std::{
    net::SocketAddr,
    path::Path,
    pin::Pin,
    sync::atomic::Ordering,
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    net::{TcpListener, UnixListener},
    sync::watch,
    task::JoinSet,
};
use tower::ServiceExt;
/// Reset the write deadline on progress; idle SSE connections have no write deadline.
struct DeadlineIo<S> {
    inner: S,
    deadline: Option<Pin<Box<tokio::time::Sleep>>>,
}
impl<S> DeadlineIo<S> {
    fn new(inner: S) -> Self {
        Self {
            inner,
            deadline: None,
        }
    }
    fn pending_write(&mut self, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let sleep = self
            .deadline
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(Duration::from_secs(10))));
        if std::future::Future::poll(sleep.as_mut(), cx).is_ready() {
            Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "management socket write timed out",
            )))
        } else {
            Poll::Pending
        }
    }
}
impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for DeadlineIo<S> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
    }
}
impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for DeadlineIo<S> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_write(cx, buf) {
            Poll::Ready(result) => {
                this.deadline = None;
                Poll::Ready(result)
            }
            Poll::Pending => match this.pending_write(cx) {
                Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                _ => Poll::Pending,
            },
        }
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_flush(cx) {
            Poll::Ready(result) => {
                this.deadline = None;
                Poll::Ready(result)
            }
            Poll::Pending => this.pending_write(cx),
        }
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}
async fn connection<S>(socket: S, router: Router, mut shutdown_rx: watch::Receiver<bool>)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let service =
        hyper::service::service_fn(move |request: hyper::Request<hyper::body::Incoming>| {
            let router = router.clone();
            async move { router.oneshot(request.map(Body::new)).await }
        });
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(Duration::from_secs(5))
        .max_buf_size(16 * 1024);
    let conn = builder.serve_connection(
        hyper_util::rt::TokioIo::new(DeadlineIo::new(socket)),
        service,
    );
    tokio::pin!(conn);
    tokio::select! {
        _=&mut conn=>{},
        _=async{while !*shutdown_rx.borrow(){if shutdown_rx.changed().await.is_err(){break;}}}=>{
            conn.as_mut().graceful_shutdown();
            let _=tokio::time::timeout(Duration::from_secs(2),&mut conn).await;
        }
    }
}
async fn finish_connections(connections: &mut JoinSet<()>) {
    let drained = tokio::time::timeout(Duration::from_secs(3), async {
        while connections.join_next().await.is_some() {}
    })
    .await;
    if drained.is_err() {
        connections.abort_all();
        while connections.join_next().await.is_some() {}
    }
}
/// Reserve before binding so unpublished/replacement listeners share the
/// process budget and keep their reservation until their socket closes.
pub async fn bind_tcp(address: SocketAddr) -> anyhow::Result<Budgeted<TcpListener>> {
    let permit = resources::global().try_acquire(FdClass::Control, 1)?;
    let listener = TcpListener::bind(address).await?;
    Ok(Budgeted::new(listener, permit))
}

pub async fn serve_tcp(
    listener: Budgeted<TcpListener>,
    app: App,
    shutdown_rx: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    serve_tcp_router(listener, app.clone(), router(app, false), shutdown_rx).await
}
pub async fn serve_metrics(
    listener: Budgeted<TcpListener>,
    app: App,
    authenticated: bool,
    shutdown_rx: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    serve_tcp_router(
        listener,
        app.clone(),
        metrics_router(app, authenticated),
        shutdown_rx,
    )
    .await
}
async fn serve_tcp_router(
    listener: Budgeted<TcpListener>,
    app: App,
    router: Router,
    mut shutdown_rx: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let mut connections = JoinSet::new();
    while !*shutdown_rx.borrow() {
        tokio::select! {
            changed=shutdown_rx.changed()=>{if changed.is_err()||*shutdown_rx.borrow(){break;}},
            result=connections.join_next(),if !connections.is_empty()=>{let _=result;},
            accepted=resources::accept_tcp(&listener,FdClass::Control,1),if connections.len()<128=>{
                let(socket,_,_)=accepted?;
                if let Err(error)=socket.set_nodelay(true){
                    tracing::debug!(%error,"discard management socket after TCP setup error");
                    continue;
                }
                connections.spawn(connection(socket,router.clone(),shutdown_rx.clone()));
            }
        }
    }
    app.stopping.store(true, Ordering::Release);
    finish_connections(&mut connections).await;
    Ok(())
}
pub fn bind_unix(path: &Path) -> anyhow::Result<Budgeted<UnixListener>> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use std::os::unix::net::UnixStream;
    anyhow::ensure!(
        unsafe { libc::geteuid() } == 0,
        "Unix management listener requires root ownership"
    );
    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        anyhow::ensure!(
            metadata.file_type().is_socket() && metadata.uid() == 0,
            "UDS path is not an owned socket"
        );
        // Only ECONNREFUSED proves a stale socket. A live or inaccessible owner is preserved.
        let check_permit = resources::global().try_acquire(FdClass::Control, 1)?;
        let check = UnixStream::connect(path).map(|socket| Budgeted::new(socket, check_permit));
        match check {
            Ok(_) => anyhow::bail!("Unix management socket is already active"),
            Err(error) if error.raw_os_error() == Some(libc::ECONNREFUSED) => {}
            Err(error) => return Err(error.into()),
        }
        let rechecked = std::fs::symlink_metadata(path)?;
        anyhow::ensure!(
            rechecked.dev() == metadata.dev() && rechecked.ino() == metadata.ino(),
            "Unix socket changed during stale check"
        );
        std::fs::remove_file(path)?;
    }
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let permit = resources::global().try_acquire(FdClass::Control, 1)?;
    let listener = Budgeted::new(UnixListener::bind(path)?, permit);
    // Filesystem socket ownership is established before callers start serving.
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
    Ok(listener)
}
pub async fn serve_unix(
    listener: Budgeted<UnixListener>,
    app: App,
    mut shutdown_rx: watch::Receiver<bool>,
) -> anyhow::Result<()> {
    let mut connections = JoinSet::new();
    while !*shutdown_rx.borrow() {
        tokio::select! {
            changed=shutdown_rx.changed()=>{if changed.is_err()||*shutdown_rx.borrow(){break;}},
            result=connections.join_next(),if !connections.is_empty()=>{let _=result;},
            accepted=resources::accept_unix(&listener,FdClass::Control),if connections.len()<128=>{
                let(socket,_)=accepted?;
                let credentials=match socket.peer_cred(){
                    Ok(credentials)=>credentials,
                    Err(error)=>{tracing::debug!(%error,"discard Unix management socket without credentials");continue;}
                };
                if super::super::auth::unix_identity(credentials.uid()).is_none(){continue;}
                connections.spawn(connection(socket,router(app.clone(),true),shutdown_rx.clone()));
            }
        }
    }
    app.stopping.store(true, Ordering::Release);
    finish_connections(&mut connections).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn unix_binding_preserves_live_owner_and_replaces_stale_socket() {
        use std::os::unix::fs::PermissionsExt;
        if unsafe { libc::geteuid() } != 0 {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("api.sock");
        let listener = bind_unix(&path).unwrap();
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert!(bind_unix(&path).is_err());
        assert!(path.exists());
        drop(listener);
        assert!(bind_unix(&path).is_ok());
        let file = dir.path().join("ordinary");
        std::fs::write(&file, "preserved").unwrap();
        assert!(bind_unix(&file).is_err());
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "preserved");
    }
    #[tokio::test]
    async fn stalled_socket_write_has_a_deadline() {
        use tokio::io::AsyncWriteExt;
        let (socket, _peer) = tokio::io::duplex(1);
        let mut io = DeadlineIo::new(socket);
        io.write_all(b"x").await.unwrap();
        io.deadline = Some(Box::pin(tokio::time::sleep(Duration::ZERO)));
        let error = tokio::time::timeout(Duration::from_secs(1), io.write_all(b"y"))
            .await
            .unwrap()
            .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::TimedOut);
    }
}
