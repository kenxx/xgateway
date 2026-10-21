//! Serialized termination and rollback of incarnation-specific kernel guards.
use super::{
    Entry, Preparation, SessionProtocol, SessionRegistry, SessionState, TerminationResult,
};
use anyhow::{Result, bail};
use std::{
    collections::BTreeMap,
    sync::{Arc, atomic::Ordering},
};

impl SessionRegistry {
    pub async fn prepare_termination_batch(&self, ids: &[String]) -> Result<BatchReservation> {
        let mut entries = BTreeMap::new();
        for id in ids {
            if entries.insert(id.clone(), self.entry(id)?).is_some() {
                bail!("invalid_request: duplicate session ID")
            }
        }
        let batch = self
            .next_batch
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |next| {
                next.checked_add(1)
            })
            .map_err(|_| anyhow::anyhow!("termination_reservation_id_exhausted"))?;
        // Rollback must run before these locks are released on every error or
        // cancellation path. Otherwise another terminator could observe a
        // reservation whose guard has not yet been installed.
        let mut serial = Vec::with_capacity(entries.len());
        let mut reservation = BatchReservation {
            batch,
            entries: Vec::with_capacity(entries.len()),
        };
        let mut batches: Vec<Vec<Arc<Entry>>> = Vec::new();
        let mut capabilities = BTreeMap::new();
        // A stable ID order prevents overlapping batches from acquiring owner
        // state in incompatible orders. No cancellation happens in this loop.
        for entry in entries.values() {
            serial.push(entry.termination_lock.lock().await);
            if entry.termination_started.load(Ordering::Acquire) {
                continue;
            }
            let life = entry.lifecycle.lock().unwrap();
            if life.state == SessionState::Closed {
                continue;
            }
            let identity = entry
                .identity
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("feature_unavailable: flow cookie unavailable"))?;
            let adapter = Arc::as_ptr(&entry.control) as *const () as usize;
            let protocol = u8::from(entry.tuple.protocol == SessionProtocol::Tcp);
            let supported = *capabilities
                .entry((adapter, protocol))
                .or_insert_with(|| entry.termination_supported());
            if !supported {
                bail!("feature_unavailable: session termination unavailable")
            }
            let mut preparation = entry.preparation.lock().unwrap();
            if let Some(previous) = *preparation {
                if previous.batch != 0 {
                    bail!("termination_reservation_conflict")
                }
                // Adopt a rollback that previously failed. It remains frozen
                // and may only be released by a successful CAS or termination.
                *preparation = Some(Preparation { batch, ..previous });
                reservation.entries.push(entry.clone());
                drop(preparation);
                drop(life);
                continue;
            }
            *preparation = Some(Preparation {
                batch,
                installed_new: false,
                finalize_on_close: false,
            });
            reservation.entries.push(entry.clone());
            drop(preparation);
            drop(life);
            // The kernel metadata claim proves that the session being
            // prepared still owns this incarnation, including after LRU loss.
            entry.control.claim_flow_cookie(
                identity.protocol,
                identity.client,
                identity.destination,
                identity.target,
                Some(identity.cookie),
            )?;
            if entry.tuple.protocol == SessionProtocol::Tcp {
                if let Some(batch) = batches
                    .iter_mut()
                    .find(|batch| Arc::ptr_eq(&batch[0].control, &entry.control))
                {
                    batch.push(entry.clone());
                } else {
                    batches.push(vec![entry.clone()]);
                }
            }
        }
        // Each control adapter preflights its hook/maps once. All owners stay
        // reserved and termination locks remain held through installation.
        for entries in batches {
            let identities: Vec<_> = entries
                .iter()
                .map(|entry| entry.identity.clone().expect("validated identity"))
                .collect();
            let results = entries[0]
                .control
                .prepare_tcp_termination_batch_owned(&identities)?;
            let count = results.len();
            let mut failure = None;
            for (entry, result) in entries.iter().zip(results) {
                match result {
                    Ok(installed) => {
                        if let Some(preparation) = entry.preparation.lock().unwrap().as_mut() {
                            preparation.installed_new = installed;
                        }
                    }
                    Err(error) => {
                        failure.get_or_insert(error);
                    }
                }
            }
            if let Some(error) = failure {
                return Err(error);
            }
            if count != entries.len() {
                bail!("incomplete TCP reservation batch");
            }
        }
        Ok(reservation)
    }

    pub async fn terminate(&self, id: &str) -> Result<TerminationResult> {
        let entry = self.entry(id)?;
        let _serial = entry.termination_lock.lock().await;
        let started = entry.termination_started.load(Ordering::Acquire);
        let complete = entry.termination_complete.load(Ordering::Acquire);
        let closed = entry.lifecycle.lock().unwrap().state == SessionState::Closed;
        if closed && (!started || complete) {
            return Ok(TerminationResult {
                id: id.into(),
                protocol: entry.tuple.protocol,
                state: SessionState::Closed,
                already_closed: true,
                guard_installed: started && entry.tuple.protocol == SessionProtocol::Tcp,
            });
        }
        let identity = entry
            .identity
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("feature_unavailable: flow cookie unavailable"))?;
        if !started {
            let supported = entry.termination_supported();
            if !supported {
                bail!("feature_unavailable: session termination unavailable")
            }
            // This call precedes any cancellation or state change: capacity or
            // stale-incarnation failures leave the live connection untouched.
            let mut preparation = entry.preparation.lock().unwrap();
            if entry.tuple.protocol == SessionProtocol::Tcp && preparation.is_none() {
                entry.control.prepare_tcp_termination(identity)?;
            }
            entry.termination_started.store(true, Ordering::Release);
            // From this point rollback cannot undo the protection, even if
            // the API operation or its batch handle is later dropped.
            *preparation = None;
            drop(preparation);
            {
                let mut life = entry.lifecycle.lock().unwrap();
                if life.state != SessionState::Closed {
                    life.state = SessionState::Terminating;
                }
            }
            entry.cancel.send_replace(true);
        }
        loop {
            let notified = entry.closed.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if entry.lifecycle.lock().unwrap().state == SessionState::Closed {
                break;
            }
            notified.await;
        }
        // The unique owner acknowledges only after its I/O future (including
        // sockets, queued sends and pending callbacks) has been dropped.
        entry.control.invalidate_flow(identity)?;
        if entry.tuple.protocol == SessionProtocol::Tcp {
            entry.control.finish_tcp_termination(identity)?;
        }
        entry.termination_complete.store(true, Ordering::Release);
        self.release_owner(&entry);
        Ok(TerminationResult {
            id: id.into(),
            protocol: entry.tuple.protocol,
            state: SessionState::Closed,
            already_closed: false,
            guard_installed: entry.tuple.protocol == SessionProtocol::Tcp,
        })
    }

    pub async fn terminate_batch(
        &self,
        ids: &[String],
    ) -> Vec<(String, Result<TerminationResult>)> {
        let mut results = Vec::with_capacity(ids.len());
        for id in ids {
            results.push((id.clone(), self.terminate(id).await));
        }
        results
    }
}

/// Owns this batch's newly installed guards until each session begins its
/// termination. Dropping it rolls back unstarted guards; completed guards and
/// reservations belonging to another batch are never weakened.
pub struct BatchReservation {
    batch: u64,
    entries: Vec<Arc<Entry>>,
}
impl BatchReservation {
    pub fn cancel_unstarted(&mut self) -> Result<()> {
        self.rollback(false)
    }
    fn rollback(&mut self, orphan_on_error: bool) -> Result<()> {
        let mut first_error = None;
        for entry in self.entries.iter().rev() {
            let life = entry.lifecycle.lock().unwrap();
            let mut preparation = entry.preparation.lock().unwrap();
            let Some(current) = *preparation else {
                continue;
            };
            if current.batch != self.batch {
                continue;
            }
            if entry.termination_started.load(Ordering::Acquire) {
                *preparation = None;
                continue;
            }
            if current.installed_new && entry.tuple.protocol == SessionProtocol::Tcp {
                if life.closing {
                    // reserve invalidates the cached FLOW cookie. Once socket
                    // closure starts, releasing its guard could expose old
                    // non-SYN packets to DIRECT recovery. Keep protection and
                    // complete CLOSED after the owner acknowledges I/O drop.
                    entry.termination_started.store(true, Ordering::Release);
                    if life.state == SessionState::Closed {
                        *preparation = None;
                        drop(life);
                        drop(preparation);
                        if let Err(error) = entry.finish_protected_close()
                            && first_error.is_none()
                        {
                            first_error = Some(error);
                        }
                    } else {
                        *preparation = Some(Preparation {
                            batch: 0,
                            installed_new: false,
                            finalize_on_close: true,
                        });
                    }
                    continue;
                }
                // begin_closing uses this same lifecycle mutex, so a rollback
                // can only release while the old downstream socket is alive.
                // Kernel rollback restores its original FLOW before release.
                if let Some(identity) = &entry.identity {
                    let cancelled =
                        entry
                            .control
                            .cancel_tcp_reservation(identity)
                            .and_then(|released| {
                                if released {
                                    Ok(())
                                } else {
                                    bail!("reservation rollback did not release its guard")
                                }
                            });
                    if let Err(error) = cancelled {
                        if orphan_on_error {
                            *preparation = Some(Preparation {
                                batch: 0,
                                ..current
                            });
                        }
                        if first_error.is_none() {
                            first_error = Some(error);
                        }
                        continue;
                    }
                }
            }
            *preparation = None;
            drop(preparation);
            let closed = life.state == SessionState::Closed;
            drop(life);
            if closed {
                entry.release_natural_owner();
            }
        }
        match first_error {
            Some(error) => Err(error.context("termination_reservation_rollback_failed")),
            None => Ok(()),
        }
    }
}
impl Drop for BatchReservation {
    fn drop(&mut self) {
        if let Err(error) = self.rollback(true) {
            tracing::error!(%error,"TCP batch reservation rollback failed; protection retained");
        }
    }
}
