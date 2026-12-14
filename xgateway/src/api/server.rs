//! Management HTTP service state and stable entry points.
mod audit;
mod events;
mod listeners;
mod operations;
mod read;
mod request;
mod response;
mod routing;
mod static_ui;
pub(crate) mod write_validation;

pub use listeners::{bind_tcp, bind_unix, serve_metrics, serve_tcp, serve_unix};
pub use routing::{metrics_router, router};

use super::{Backend, auth::TokenSet, persistence::ControlStore, snapshots::SnapshotCache};
use arc_swap::ArcSwap;
use std::{
    collections::BTreeMap,
    path::PathBuf,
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
    pub runner: Arc<super::operation_runner::OperationRunner>,
    streams: Arc<Mutex<BTreeMap<String, usize>>>,
    event_updates: Arc<events::EventUpdates>,
    stopping: Arc<AtomicBool>,
    ui_directory: Option<PathBuf>,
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
            runner: Arc::new(super::operation_runner::OperationRunner::default()),
            streams: Arc::new(Mutex::new(BTreeMap::new())),
            event_updates: Arc::new(events::EventUpdates::default()),
            stopping: Arc::new(AtomicBool::new(false)),
            ui_directory: None,
        }
    }

    #[cfg(test)]
    pub(super) fn event_receiver_count(&self) -> Option<usize> {
        self.event_updates.receiver_count()
    }

    pub fn with_runner(mut self, runner: Arc<super::operation_runner::OperationRunner>) -> Self {
        self.runner = runner;
        self
    }

    /// Static files are exposed only by the TCP management router. The API,
    /// metrics listener and root Unix socket keep their authentication rules.
    pub fn with_ui_directory(mut self, directory: Option<PathBuf>) -> Self {
        self.ui_directory = directory;
        self
    }
}
