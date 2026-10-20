use super::{FdBudget, FdClass, FdPermit, global};
use std::{
    future::{Future, poll_fn},
    io,
    net::SocketAddr,
    ops::Deref,
    os::fd::{AsFd, BorrowedFd},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream, UnixListener, UnixStream},
};

/// Field order is deliberate: close the object before returning its budget.
/// No DerefMut/into_inner: callers cannot replace an accounted socket or
/// detach it from its reservation. Arc<Budgeted<_>> owns shared sockets.
#[derive(Debug)]
pub struct Budgeted<T> {
    inner: T,
    _permit: FdPermit,
}
impl<T> Budgeted<T> {
    pub fn new(inner: T, permit: FdPermit) -> Self {
        Self {
            inner,
            _permit: permit,
        }
    }
    pub fn get_ref(&self) -> &T {
        &self.inner
    }
}
impl<T> Deref for Budgeted<T> {
    type Target = T;
    fn deref(&self) -> &T {
        &self.inner
    }
}
impl<T: AsFd> AsFd for Budgeted<T> {
    fn as_fd(&self) -> BorrowedFd<'_> {
        self.inner.as_fd()
    }
}
impl<T: AsyncRead + Unpin> AsyncRead for Budgeted<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}
impl<T: AsyncWrite + Unpin> AsyncWrite for Budgeted<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
    fn is_write_vectored(&self) -> bool {
        self.inner.is_write_vectored()
    }
    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write_vectored(cx, bufs)
    }
}

fn retryable(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(
            libc::EMFILE
                | libc::ENFILE
                | libc::ENOMEM
                | libc::ENOBUFS
                | libc::ECONNABORTED
                | libc::EINTR
                | libc::EPROTO
                | libc::ENETDOWN
                | libc::ENOPROTOOPT
                | libc::EHOSTDOWN
                | libc::ENONET
                | libc::EHOSTUNREACH
                | libc::ENETUNREACH
        )
    ) || matches!(
        error.kind(),
        io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted
    )
}

/// Wait for readiness without letting idle listeners hold descriptor tickets.
/// Once admission succeeds, its Notify registration has been dropped before
/// polling accept. Returning a ticket on Pending therefore cannot self-wake.
async fn accept_with_budget<T>(
    budget: &Arc<FdBudget>,
    class: FdClass,
    units: u32,
    mut poll_accept: impl FnMut(&mut Context<'_>) -> Poll<io::Result<T>>,
) -> io::Result<(T, FdPermit)> {
    loop {
        budget.wait_retry(class).await;
        let admission = budget.acquire(class, units);
        tokio::pin!(admission);
        let result = poll_fn(|cx| {
            let reservation = match admission.as_mut().poll(cx) {
                Poll::Ready(Ok(reservation)) => reservation,
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            };
            admission.set(budget.acquire(class, units));
            match poll_accept(cx) {
                Poll::Ready(Ok(socket)) => Poll::Ready(Ok((socket, reservation))),
                Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                Poll::Pending => Poll::Pending,
            }
        })
        .await;
        match result {
            Ok(accepted) => {
                budget.accepted(class);
                return Ok(accepted);
            }
            Err(error) => {
                if !retryable(&error) {
                    return Err(error);
                }
                budget.retry_accept(class, &error);
            }
        }
    }
}

/// This future is polled inside the caller's select: waiting/backoff never
/// blocks UDP, shutdown, or task reaping in the surrounding listener.
pub async fn accept_tcp(
    listener: &TcpListener,
    class: FdClass,
    units: u32,
) -> io::Result<(Budgeted<TcpStream>, SocketAddr, FdPermit)> {
    accept_tcp_with_budget(listener, class, units, global()).await
}

pub(super) async fn accept_tcp_with_budget(
    listener: &TcpListener,
    class: FdClass,
    units: u32,
    budget: &Arc<FdBudget>,
) -> io::Result<(Budgeted<TcpStream>, SocketAddr, FdPermit)> {
    if units == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "accept needs a descriptor reservation",
        ));
    }
    let ((stream, address), mut reservation) =
        accept_with_budget(budget, class, units, |cx| listener.poll_accept(cx)).await?;
    let accepted = reservation.split_one();
    Ok((Budgeted::new(stream, accepted), address, reservation))
}

pub async fn accept_unix(
    listener: &UnixListener,
    class: FdClass,
) -> io::Result<(Budgeted<UnixStream>, tokio::net::unix::SocketAddr)> {
    let ((stream, address), reservation) =
        accept_with_budget(global(), class, 1, |cx| listener.poll_accept(cx)).await?;
    Ok((Budgeted::new(stream, reservation), address))
}
