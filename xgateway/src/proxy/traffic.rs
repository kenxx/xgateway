//! Plaintext application traffic, excluding SS framing, DNS lookups used by
//! the daemon, provider downloads and health probes. Hits count newly selected
//! transparent TCP connections / UDP associations, including failed connects.
use super::{SelectedNode, counter_history::CounterHistory, sessions::SessionHandle};
use std::{
    io,
    pin::Pin,
    sync::{
        Arc, LazyLock, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

#[derive(Default)]
pub(super) struct Traffic {
    hits: AtomicU64,
    from_client: AtomicU64,
    to_client: AtomicU64,
}
type TrafficRegistry = CounterHistory<(String, String), Traffic>;
static REGISTRY: LazyLock<Mutex<TrafficRegistry>> = LazyLock::new(Mutex::default);

#[derive(Clone, Debug)]
pub struct TrafficSnapshot {
    pub group: String,
    pub node: String,
    pub hits: u64,
    pub bytes_from_client: u64,
    pub bytes_to_client: u64,
}

pub struct TrafficScan {
    pub items: Vec<TrafficSnapshot>,
    pub complete: bool,
    pub evictions: u64,
}

pub fn traffic_snapshot() -> TrafficScan {
    let mut registry = REGISTRY.lock().unwrap();
    registry.compact();
    let items = registry
        .entries
        .iter()
        .map(|((group, node), traffic)| TrafficSnapshot {
            group: group.clone(),
            node: node.clone(),
            hits: traffic.hits.load(Ordering::Relaxed),
            bytes_from_client: traffic.from_client.load(Ordering::Relaxed),
            bytes_to_client: traffic.to_client.load(Ordering::Relaxed),
        })
        .collect();
    TrafficScan {
        items,
        complete: registry.evicted == 0,
        evictions: registry.evicted,
    }
}
impl Traffic {
    pub fn selected(group: &str, node: &str) -> Arc<Self> {
        let traffic = REGISTRY
            .lock()
            .unwrap()
            .counter((group.to_owned(), node.to_owned()));
        traffic.hits.fetch_add(1, Ordering::Relaxed);
        traffic
    }
    pub fn record_upload(&self, length: usize) {
        self.from_client.fetch_add(length as u64, Ordering::Relaxed);
    }
    pub fn record_download(&self, length: usize) {
        self.to_client.fetch_add(length as u64, Ordering::Relaxed);
    }
}

pub(super) struct CountingStream<S> {
    io: S,
    traffic: Arc<Traffic>,
    session: Option<SessionHandle>,
    health: Option<SelectedNode>,
}
impl<S> CountingStream<S> {
    #[cfg(test)]
    pub fn new(io: S, traffic: Arc<Traffic>) -> Self {
        Self {
            io,
            traffic,
            session: None,
            health: None,
        }
    }
    pub fn with_session(
        io: S,
        traffic: Arc<Traffic>,
        session: SessionHandle,
        selected: SelectedNode,
    ) -> Self {
        Self {
            io,
            traffic,
            session: Some(session),
            health: Some(selected),
        }
    }
}
impl<S: AsyncRead + Unpin> AsyncRead for CountingStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buffer.filled().len();
        let result = Pin::new(&mut self.io).poll_read(cx, buffer);
        if let Poll::Ready(Ok(())) = result {
            let length = buffer.filled().len() - before;
            // A connected TCP socket and a sent SS header do not prove that
            // the peer accepted our key. Only authenticated upstream plaintext
            // can clear a previous node failure. EOF and downstream errors
            // cannot report success or penalize this shared node.
            if length > 0
                && let Some(selected) = self.health.take()
            {
                selected.passive_success();
            }
            self.traffic.record_download(length);
            if let Some(session) = &self.session {
                session.download(length);
            }
        }
        result
    }
}
impl<S: AsyncWrite + Unpin> AsyncWrite for CountingStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.io).poll_write(cx, buffer);
        if let Poll::Ready(Ok(length)) = result {
            self.traffic.record_upload(length);
            if let Some(session) = &self.session {
                session.upload(length);
            }
        }
        result
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}
