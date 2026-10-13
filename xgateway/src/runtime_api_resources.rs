//! Admission and collection for management-owned historical resources.
//!
//! History accounting is an estimate, rather than an RSS measurement. Both
//! in-flight reservations and retained generations count against the budget.
use super::Snapshot;
use crate::{
    api::persistence::{ApiError, ControlStore},
    rules::{Matcher, RuleSet},
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
    time::{Duration, Instant, SystemTime},
};

const COMMITS_PER_WINDOW: usize = 6;
const COMMIT_WINDOW: Duration = Duration::from_secs(60);
const HISTORY_BUDGET: usize = 512 * 1024 * 1024;
const HISTORY_RETENTION: Duration = Duration::from_secs(24 * 60 * 60);
const STAGING_GRACE: Duration = Duration::from_secs(24 * 60 * 60);
const STAGING_SCAN_LIMIT: usize = 1024;
const STAGING_REMOVE_LIMIT: usize = 16;

#[derive(Clone)]
pub(super) struct ResourceLimits {
    shared: Arc<Mutex<State>>,
    budget: usize,
}
#[derive(Default)]
struct State {
    commits: VecDeque<Instant>,
    pending_commits: usize,
    reserved_bytes: usize,
    history: BTreeMap<u32, HistoryEntry>,
}
struct HistoryEntry {
    estimated_bytes: usize,
    inserted_at: Instant,
    // A complete absence observation starts the retention period. An
    // incomplete scan cannot prove absence and resets that observation.
    unreferenced_since: Option<Instant>,
}
impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            shared: Arc::new(Mutex::new(State::default())),
            budget: HISTORY_BUDGET,
        }
    }
}
impl ResourceLimits {
    pub(super) fn track_initial(&self, snapshot: &Snapshot, now: Instant) {
        let mut state = self.shared.lock().expect("resource accounting poisoned");
        state
            .history
            .entry(snapshot.generation)
            .or_insert_with(|| HistoryEntry {
                estimated_bytes: estimate_snapshot(snapshot),
                inserted_at: now,
                unreferenced_since: None,
            });
    }
    pub(super) fn reserve_commit(
        &self,
        snapshot: &Snapshot,
        now: Instant,
    ) -> Result<CommitReservation> {
        self.reserve_estimate(estimate_snapshot(snapshot), now)
    }
    /// Compute the estimate during preparation, then use this cheap admission
    /// check inside the short commit gate.
    pub(super) fn reserve_estimate(
        &self,
        estimated_bytes: usize,
        now: Instant,
    ) -> Result<CommitReservation> {
        let mut state = self
            .shared
            .lock()
            .map_err(|_| anyhow::anyhow!("resource accounting poisoned"))?;
        while state
            .commits
            .front()
            .is_some_and(|time| now.saturating_duration_since(*time) >= COMMIT_WINDOW)
        {
            state.commits.pop_front();
        }
        if state.commits.len().saturating_add(state.pending_commits) >= COMMITS_PER_WINDOW {
            let retry = state.commits.front().map_or(COMMIT_WINDOW, |time| {
                COMMIT_WINDOW.saturating_sub(now.saturating_duration_since(*time))
            });
            return Err(ApiError::new("resource_limit", "configuration commit rate exhausted", 429)
                .with_details(serde_json::json!({"resource":"configuration_commit_rate","limit":COMMITS_PER_WINDOW,"window_seconds":60,
                    "retry_after_seconds":retry.as_secs().saturating_add(u64::from(retry.subsec_nanos()!=0)).max(1)})).into());
        }
        let used = state
            .history
            .values()
            .fold(state.reserved_bytes, |sum, entry| {
                sum.saturating_add(entry.estimated_bytes)
            });
        if estimated_bytes > self.budget.saturating_sub(used) {
            return Err(ApiError::new("resource_limit", "historical configuration budget exhausted", 429)
                .with_details(serde_json::json!({"resource":"configuration_history","budget_bytes":self.budget.to_string(),
                    "retained_and_reserved_bytes":used.to_string(),"requested_estimated_bytes":estimated_bytes.to_string()})).into());
        }
        state.pending_commits += 1;
        state.reserved_bytes = state.reserved_bytes.saturating_add(estimated_bytes);
        Ok(CommitReservation {
            shared: self.shared.clone(),
            reserved_bytes: Some(estimated_bytes),
            pending: true,
        })
    }

    /// The caller supplies generations referenced by authoritative live
    /// sessions and all applicable kernel observations. Scans must be complete
    /// before absent generations can be collected. This does not acquire BPF,
    /// session or publication locks itself.
    pub(super) fn gc_history(
        &self,
        history: &mut BTreeMap<u32, Arc<Snapshot>>,
        current: u32,
        references: &BTreeSet<u32>,
        references_complete: bool,
        now: Instant,
    ) -> usize {
        let mut state = self.shared.lock().expect("resource accounting poisoned");
        for (generation, snapshot) in history.iter() {
            state
                .history
                .entry(*generation)
                .or_insert_with(|| HistoryEntry {
                    estimated_bytes: estimate_snapshot(snapshot),
                    inserted_at: now,
                    unreferenced_since: None,
                });
        }
        // retain_generation runs immediately before inserting into the caller's
        // history map. A concurrent collector can acquire that map first; do
        // not discard the reservation merely because insertion is still
        // waiting for that lock.
        let mut collect = Vec::new();
        for (generation, entry) in &mut state.history {
            if !references_complete || *generation == current || references.contains(generation) {
                entry.unreferenced_since = None;
            } else if let Some(since) = entry.unreferenced_since {
                if now.saturating_duration_since(since) >= HISTORY_RETENTION
                    && now.saturating_duration_since(entry.inserted_at) >= HISTORY_RETENTION
                {
                    collect.push(*generation);
                }
            } else {
                entry.unreferenced_since = Some(now);
            }
        }
        for generation in &collect {
            history.remove(generation);
            state.history.remove(generation);
        }
        collect.len()
    }
}

/// Before a candidate is visible to packets, transfer its reserved bytes into
/// the immutable historical generation. Failed publications may still have
/// observable packets and therefore retain their history. Dropping a failed
/// attempt releases its rate reservation without removing that evidence.
pub(super) struct CommitReservation {
    shared: Arc<Mutex<State>>,
    reserved_bytes: Option<usize>,
    pending: bool,
}
impl CommitReservation {
    pub(super) fn retain_generation(&mut self, generation: u32, now: Instant) {
        if let Some(estimated_bytes) = self.reserved_bytes.take() {
            let mut state = self.shared.lock().expect("resource accounting poisoned");
            state.reserved_bytes = state.reserved_bytes.saturating_sub(estimated_bytes);
            state.history.entry(generation).or_insert(HistoryEntry {
                estimated_bytes,
                inserted_at: now,
                unreferenced_since: None,
            });
        }
    }
    pub(super) fn committed(mut self, now: Instant) {
        let mut state = self.shared.lock().expect("resource accounting poisoned");
        if self.pending {
            state.pending_commits = state.pending_commits.saturating_sub(1);
            state.commits.push_back(now);
            self.pending = false;
        }
    }
}
impl Drop for CommitReservation {
    fn drop(&mut self) {
        let mut state = self.shared.lock().expect("resource accounting poisoned");
        if self.pending {
            state.pending_commits = state.pending_commits.saturating_sub(1);
        }
        if let Some(bytes) = self.reserved_bytes.take() {
            state.reserved_bytes = state.reserved_bytes.saturating_sub(bytes);
        }
    }
}

/// Includes owned configuration/provider strings and an explicit compiled-index
/// allowance. The constants are conservative accounting weights, not a claim
/// to measure every allocator or regex automaton byte.
pub(super) fn estimate_snapshot(snapshot: &Snapshot) -> usize {
    let config = serde_json::to_vec(&snapshot.config).map_or(0, |bytes| bytes.len());
    let providers = snapshot.providers.values().fold(0usize, |sum, set| {
        sum.saturating_add(estimate_provider(set))
    });
    let cidrs = snapshot.rules.cidrs().len().saturating_mul(32 * 32);
    // Rules retain labels separately; domain indexes, group state and registry
    // nodes are charged above their source representation.
    config
        .saturating_mul(8)
        .saturating_add(providers.saturating_mul(4))
        .saturating_add(cidrs)
        .saturating_add(64 * 1024)
}
fn estimate_matcher(matcher: &Matcher) -> usize {
    match matcher {
        Matcher::Domain(value)
        | Matcher::DomainSuffix(value)
        | Matcher::DomainKeyword(value)
        | Matcher::DomainRegex(value) => value.len().saturating_mul(4).saturating_add(256),
        Matcher::IpCidr(_) => 64,
        Matcher::IpNotCidrs(values) => values.len().saturating_mul(32).saturating_add(64),
    }
}
fn estimate_provider(set: &RuleSet) -> usize {
    let mut bytes = set.rules.iter().fold(0usize, |sum, matcher| {
        sum.saturating_add(estimate_matcher(matcher))
    });
    for (name, matchers) in &set.categories {
        bytes = bytes.saturating_add(name.len()).saturating_add(128);
        for matcher in matchers {
            bytes = bytes.saturating_add(estimate_matcher(matcher));
        }
    }
    for (name, entries) in &set.geosite_entries {
        bytes = bytes.saturating_add(name.len()).saturating_add(128);
        for entry in entries {
            bytes = bytes.saturating_add(estimate_matcher(&entry.matcher));
            for attribute in &entry.attributes {
                bytes = bytes.saturating_add(attribute.len()).saturating_add(64);
            }
        }
    }
    bytes
}

/// Retain a stage before attempting to persist an intent. An ambiguous database
/// result must leave it retained for restart reconciliation. A known pre-intent
/// failure can simply drop this guard and erase its private secret copies.
pub(super) struct StagedInputsGuard {
    path: PathBuf,
    retained: bool,
}
impl StagedInputsGuard {
    pub(super) fn new(path: PathBuf) -> Self {
        Self {
            path,
            retained: false,
        }
    }
    pub(super) fn preserve(&mut self) {
        self.retained = true;
    }
    pub(super) fn path(&self) -> &Path {
        &self.path
    }
}
impl Drop for StagedInputsGuard {
    fn drop(&mut self) {
        if !self.retained {
            let _ = std::fs::remove_dir_all(self.path());
        }
    }
}

/// Database paths and live operation stages are protected in one read snapshot.
/// Any malformed durable record fails closed, leaving all stages untouched.
pub(super) async fn gc_staging(
    control: &ControlStore,
    parent: &Path,
    now: SystemTime,
) -> Result<usize> {
    let protected = control.store().with_connection(|connection| {
        let tx = connection.transaction()?;
        let mut protected = BTreeSet::new();
        let has_effective:bool=tx.query_row("SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type='table' AND name='runtime_effective')",[],|row|row.get(0))?;
        if has_effective {
            let mut statement=tx.prepare("SELECT document FROM runtime_effective")?;
            for row in statement.query_map([],|row|row.get::<_,String>(0))? {
                let value:serde_json::Value=serde_json::from_str(&row?)?;
                protected.insert(PathBuf::from(value["staging_path"].as_str().context("invalid effective staging path")?));
            }
        }
        {
            let mut statement=tx.prepare("SELECT document FROM control_intent WHERE state='pending' LIMIT 10001")?;
            for (count,row) in statement.query_map([],|row|row.get::<_,String>(0))?.enumerate() {
                ensure!(count<10000,"staging protection resource_limit");
                let value:serde_json::Value=serde_json::from_str(&row?)?;
                if value["domain"]=="config" {
                    protected.insert(PathBuf::from(value["after"]["staging_path"].as_str().context("invalid pending staging path")?));
                }
            }
        }
        let mut live=Vec::new();
        {
            let mut statement=tx.prepare("SELECT id FROM control_operation WHERE status IN ('pending','running') LIMIT 10001")?;
            for (count,row) in statement.query_map([],|row|row.get::<_,String>(0))?.enumerate() {
                ensure!(count<10000,"staging protection resource_limit");
                let id=row?;
                ensure!(id.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte)),"invalid live staging id");
                live.push(id);
            }
        }
        tx.commit()?;
        Ok((protected,live))
    }).await?;
    let parent = parent.to_owned();
    tokio::task::spawn_blocking(move || {
        let (mut protected, live) = protected;
        for id in live {
            protected.insert(parent.join(id));
        }
        gc_staging_directory(&parent, &protected, now)
    })
    .await
    .context("staging collection task failed")?
}
fn gc_staging_directory(
    parent: &Path,
    protected: &BTreeSet<PathBuf>,
    now: SystemTime,
) -> Result<usize> {
    let metadata = match std::fs::symlink_metadata(parent) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(error) => return Err(error.into()),
    };
    let owner = unsafe { libc::geteuid() };
    ensure!(
        metadata.is_dir()
            && !metadata.file_type().is_symlink()
            && metadata.uid() == owner
            && metadata.mode() & 0o077 == 0,
        "staging parent is not private"
    );
    let mut removed = 0usize;
    for (visited, entry) in std::fs::read_dir(parent)?.enumerate() {
        if visited >= STAGING_SCAN_LIMIT || removed >= STAGING_REMOVE_LIMIT {
            break;
        }
        let entry = entry?;
        let path = entry.path();
        if protected.contains(&path) {
            continue;
        }
        let metadata = match std::fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error.into()),
        };
        if !metadata.is_dir()
            || metadata.file_type().is_symlink()
            || metadata.uid() != owner
            || metadata.mode() & 0o077 != 0
        {
            continue;
        }
        if now.duration_since(metadata.modified()?).unwrap_or_default() < STAGING_GRACE {
            continue;
        }
        match std::fs::remove_dir_all(path) {
            Ok(()) => removed += 1,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(removed)
}

#[cfg(test)]
#[path = "runtime_api_resources_tests.rs"]
mod tests;
