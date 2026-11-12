//! Extra receive headroom for bursts, bounded across all SS associations.
use std::{
    ops::Deref,
    os::fd::AsFd,
    sync::{Arc, LazyLock},
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

// Linux accounts twice the requested SO_RCVBUF. At most 32 MiB of additional
// configured capacity; allocation still follows actual queued datagrams.
static BUDGET: LazyLock<Arc<Semaphore>> = LazyLock::new(|| Arc::new(Semaphore::new(16)));
pub(super) struct Buffered<S> {
    socket: S,
    // Close the socket before releasing its capacity. Arc clones of Buffered
    // retain this permit even when the sending association has gone away.
    _permit: Option<OwnedSemaphorePermit>,
}
impl<S: AsFd> Buffered<S> {
    pub(super) fn new(socket: S) -> Self {
        Self::with_budget(socket, BUDGET.clone())
    }
    fn with_budget(socket: S, budget: Arc<Semaphore>) -> Self {
        let permit = budget.try_acquire_owned().ok().filter(|_| {
            let socket = socket2::SockRef::from(&socket);
            // Do not reduce a larger administrator-provided default. Linux
            // doubles SO_RCVBUF on get; this crate targets Linux only.
            socket.recv_buffer_size().is_ok_and(|size| {
                size >= 2 * 1024 * 1024 || socket.set_recv_buffer_size(1024 * 1024).is_ok()
            })
        });
        Self {
            socket,
            _permit: permit,
        }
    }
}
impl<S> Deref for Buffered<S> {
    type Target = S;
    fn deref(&self) -> &S {
        &self.socket
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn capacity_lives_until_last_socket_owner_and_exhaustion_falls_back() {
        let budget = Arc::new(Semaphore::new(1));
        let socket = || std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let first = Arc::new(Buffered::with_budget(socket(), budget.clone()));
        assert_eq!(budget.available_permits(), 0);
        let second = Buffered::with_budget(socket(), budget.clone());
        assert!(second._permit.is_none());
        let receiver = first.clone();
        drop(first);
        assert_eq!(budget.available_permits(), 0);
        drop(receiver);
        assert_eq!(budget.available_permits(), 1);
    }
}
