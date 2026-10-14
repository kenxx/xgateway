//! Management HTTP service state and stable entry points.
mod audit;
mod events;
mod listeners;
mod operations;
mod read;
mod request;
mod response;
mod routing;
mod write_validation;

pub use listeners::{bind_unix, serve_metrics, serve_tcp, serve_unix};
pub use routing::{metrics_router, router};

use super::{Backend, auth::TokenSet, persistence::ControlStore, snapshots::SnapshotCache};
use arc_swap::ArcSwap;
use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, atomic::AtomicBool},
};
use tokio::sync::Semaphore;

#[derive(Clone)]
pub struct App {
    pub backend: Arc<dyn Backend>,
    pub control: ControlStore,
    pub tokens: Arc<ArcSwap<TokenSet>>,
    pub snapshots: Arc<SnapshotCache>,
    jobs: Arc<Semaphore>,
    streams: Arc<Mutex<BTreeMap<String, usize>>>,
    stopping: Arc<AtomicBool>,
}
impl App {
    #[cfg(test)]
    pub(super) fn reserve_job_slots(
        &self,
    ) -> Result<tokio::sync::OwnedSemaphorePermit, tokio::sync::TryAcquireError> {
        self.jobs.clone().try_acquire_many_owned(64)
    }
    pub fn new(
        backend: Arc<dyn Backend>,
        control: ControlStore,
        tokens: Arc<ArcSwap<TokenSet>>,
        snapshots: SnapshotCache,
    ) -> Self {
        Self {
            backend,
            control,
            tokens,
            snapshots: Arc::new(snapshots),
            jobs: Arc::new(Semaphore::new(64)),
            streams: Arc::new(Mutex::new(BTreeMap::new())),
            stopping: Arc::new(AtomicBool::new(false)),
        }
    }
}
