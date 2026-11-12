//! Unique I/O ownership, payload accounting, and destruction ordering.
use super::{Entry, SessionProtocol, SessionState, now_ms};
use anyhow::{Context, Result};
use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, atomic::Ordering},
    time::Instant,
};
use tokio::sync::watch;

impl Entry {
    pub(super) fn termination_supported(&self) -> bool {
        match self.tuple.protocol {
            SessionProtocol::Tcp => self.control.tcp_termination_supported(),
            SessionProtocol::Udp => self.control.udp_termination_supported(),
        }
    }
    fn begin_closing(&self) {
        self.lifecycle.lock().unwrap().closing = true;
    }
    pub(super) fn finish_protected_close(&self) -> Result<()> {
        let identity = self
            .identity
            .as_ref()
            .context("flow cookie unavailable during protected close")?;
        self.control.invalidate_flow(identity)?;
        self.control.finish_tcp_termination(identity)?;
        self.termination_complete.store(true, Ordering::Release);
        if let Some(registry) = self.registry.upgrade() {
            registry.release_owner(self);
        }
        Ok(())
    }
    pub(super) fn release_natural_owner(&self) {
        if let Some(identity) = &self.identity {
            match self.tuple.protocol {
                SessionProtocol::Udp => {
                    let _ = self.control.invalidate_flow(identity);
                }
                SessionProtocol::Tcp => {
                    let _ = self.control.release_session(identity);
                }
            }
        }
        if let Some(registry) = self.registry.upgrade() {
            registry.release_owner(self);
        }
    }
}

#[derive(Clone)]
pub(in crate::proxy) struct SessionHandle {
    pub(super) entry: Arc<Entry>,
}
impl SessionHandle {
    pub fn begin_closing(&self) {
        self.entry.begin_closing();
    }
    pub fn active(&self) {
        let mut life = self.entry.lifecycle.lock().unwrap();
        if life.state == SessionState::Connecting {
            life.state = SessionState::Active;
        }
    }
    pub fn accepting(&self) -> bool {
        if *self.entry.cancel.borrow() {
            return false;
        }
        let Some(registry) = self.entry.registry.upgrade() else {
            return false;
        };
        let rows = registry.rows.lock().unwrap();
        rows.owners
            .get(&self.entry.tuple)
            .is_some_and(|id| id == &self.entry.id)
    }
    pub fn accepting_current_flow(&self) -> bool {
        if !self.accepting() {
            return false;
        }
        let current = self.entry.control.flow_cookie(
            self.entry.tuple.protocol,
            self.entry.tuple.client,
            self.entry.tuple.destination,
            self.entry.target,
        );
        match current {
            Ok(cookie) => {
                cookie.filter(|cookie| *cookie != 0)
                    == self.entry.identity.as_ref().map(|identity| identity.cookie)
            }
            Err(_) => false,
        }
    }
    pub fn upload(&self, length: usize) {
        self.record(length, true)
    }
    pub fn download(&self, length: usize) {
        self.record(length, false)
    }
    fn record(&self, length: usize, upload: bool) {
        if let Some(counter) = &self.entry.traffic_counters {
            counter.record(length, upload);
        }
        let now = now_ms();
        // Millisecond precision is unchanged. Most relay callbacks occur in
        // the same millisecond: avoid a locked RMW when it cannot advance time.
        if now > self.entry.last_ms.load(Ordering::Relaxed) {
            self.entry.last_ms.fetch_max(now, Ordering::Relaxed);
        }
        let counter = if upload {
            &self.entry.upload
        } else {
            &self.entry.download
        };
        counter.fetch_add(length as u64, Ordering::Relaxed);
        let counter = if upload {
            &self.entry.attributed_counters.upload
        } else {
            &self.entry.attributed_counters.download
        };
        counter.fetch_add(length as u64, Ordering::Relaxed);
        for counters in &self.entry.named_counters {
            let counter = if upload {
                &counters.upload
            } else {
                &counters.download
            };
            counter.fetch_add(length as u64, Ordering::Relaxed);
        }
        // A standalone counter Arc avoids upgrading the registry Weak on
        // every successful I/O. It cannot keep the registry/entries alive.
        let counter = if upload {
            &self.entry.global_counters.upload
        } else {
            &self.entry.global_counters.download
        };
        counter.fetch_add(length as u64, Ordering::Relaxed);
    }
}
pub(in crate::proxy) struct SessionOwner {
    pub(super) entry: Arc<Entry>,
}
impl SessionOwner {
    pub fn begin_closing(&self) {
        self.entry.begin_closing();
    }
    pub fn handle(&self) -> SessionHandle {
        SessionHandle {
            entry: self.entry.clone(),
        }
    }
    pub fn cancelled(&self) -> watch::Receiver<bool> {
        self.entry.cancel.subscribe()
    }
}
impl Drop for SessionOwner {
    fn drop(&mut self) {
        let mut life = self.entry.lifecycle.lock().unwrap();
        if life.state == SessionState::Closed {
            return;
        }
        life.closing = true;
        life.state = SessionState::Closed;
        life.closed = Some(Instant::now());
        life.closed_ms = Some(now_ms());
        drop(life);
        self.entry
            .attributed_counters
            .closed
            .fetch_add(1, Ordering::Relaxed);
        for counters in &self.entry.named_counters {
            counters.closed.fetch_add(1, Ordering::Relaxed);
        }
        if let Some(registry) = self.entry.registry.upgrade() {
            registry.counters.closed.fetch_add(1, Ordering::Relaxed);
            match self.entry.tuple.protocol {
                SessionProtocol::Tcp => &registry.tcp_open,
                SessionProtocol::Udp => &registry.udp_open,
            }
            .fetch_sub(1, Ordering::Relaxed);
            let mut preparation = self.entry.preparation.lock().unwrap();
            let finalize = preparation.is_some_and(|prep| prep.finalize_on_close);
            let natural =
                !self.entry.termination_started.load(Ordering::Acquire) && preparation.is_none();
            if finalize {
                *preparation = None;
            }
            drop(preparation);
            if finalize {
                if let Err(error) = self.entry.finish_protected_close() {
                    tracing::error!(%error,"reserved TCP closed before cancellation; guard remains protected");
                }
            } else if natural {
                self.entry.release_natural_owner();
            }
        }
        self.entry.closed.notify_waiters();
    }
}

/// Explicit destruction order is essential: JoinSet abort drops pending I/O
/// first and acknowledges owner closure only after every socket/future is gone.
pub(in crate::proxy) struct SessionTask<F> {
    io: Option<Pin<Box<F>>>,
    owner: Option<SessionOwner>,
}
impl<F: Future<Output = Result<()>>> SessionTask<F> {
    pub fn new(owner: SessionOwner, io: F) -> Self {
        Self {
            io: Some(Box::pin(io)),
            owner: Some(owner),
        }
    }
    pub async fn run(mut self) -> Result<()> {
        let mut cancelled = self.owner.as_ref().unwrap().cancelled();
        if *cancelled.borrow() {
            return Ok(());
        }
        tokio::select! { biased;
            _ = cancelled.changed() => Ok(()),
            result = self.io.as_mut().unwrap() => result,
        }
    }
}
impl<F> Drop for SessionTask<F> {
    fn drop(&mut self) {
        if let Some(owner) = &self.owner {
            owner.begin_closing();
        }
        drop(self.io.take());
        drop(self.owner.take());
    }
}
