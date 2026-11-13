//! Admission and collection for management-owned historical resources.
//!
//! History accounting is an estimate, rather than an RSS measurement. Both
//! in-flight reservations and retained generations count against the budget.
use super::{HistoricalSnapshot, Snapshot};
use crate::{
    api::persistence::{ApiError, ControlStore},
    rules::RuleSet,
};
use anyhow::{Context, Result, ensure};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, Weak},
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
    grace: Duration,
    prepare_gate: Arc<tokio::sync::Semaphore>,
}
#[derive(Default)]
struct State {
    commits: VecDeque<Instant>,
    pending_commits: usize,
    reserved_bytes: usize,
    history: BTreeMap<u32, HistoryEntry>,
    tracked: Vec<Tracked>,
    scan_pending: bool,
    last_archive_sync: Option<Instant>,
}
enum Tracked {
    Snapshot(u64, Weak<Snapshot>),
    History(u64, Weak<HistoricalSnapshot>),
    Provider(Weak<crate::rules::model::RuleSetData>),
    Rules(Weak<crate::rules::Rules>),
    Metadata(Weak<crate::rules::RuleMetadata>),
    Group(Weak<crate::group::GroupManager>),
    Bytes(u64, Weak<Vec<u8>>),
}
impl State {
    fn track_metadata(&mut self, metadata: &Arc<crate::rules::RuleMetadata>) {
        let weak = Arc::downgrade(metadata);
        if !self
            .tracked
            .iter()
            .any(|entry| matches!(entry, Tracked::Metadata(existing) if existing.ptr_eq(&weak)))
        {
            self.tracked.push(Tracked::Metadata(weak));
        }
    }
    fn track_group(&mut self, group: &Arc<crate::group::GroupManager>) {
        let weak = Arc::downgrade(group);
        if !self
            .tracked
            .iter()
            .any(|entry| matches!(entry, Tracked::Group(existing) if existing.ptr_eq(&weak)))
        {
            self.tracked.push(Tracked::Group(weak));
        }
    }
    fn track_components(&mut self, snapshot: &Snapshot) {
        let weak = Arc::downgrade(&snapshot.rules);
        if !self
            .tracked
            .iter()
            .any(|entry| matches!(entry, Tracked::Rules(existing) if existing.ptr_eq(&weak)))
        {
            self.tracked.push(Tracked::Rules(weak));
        }
        self.track_metadata(&snapshot.rules.metadata());
        for group in std::iter::once(&snapshot.groups).chain(snapshot.retired.values()) {
            self.track_group(group);
        }
        for set in snapshot.providers.values() {
            let weak = Arc::downgrade(&set.0);
            if !self
                .tracked
                .iter()
                .any(|entry| matches!(entry, Tracked::Provider(existing) if existing.ptr_eq(&weak)))
            {
                self.tracked.push(Tracked::Provider(weak));
            }
        }
    }
    fn used(&mut self) -> usize {
        // Weak owners pin allocation identities even after the value is freed.
        // Content IDs are monotonic; temporary pointer keys below are used only
        // while all sampled owners remain strongly pinned in this invocation.
        enum Live {
            Snapshot(u64, Arc<Snapshot>),
            History(u64, Arc<HistoricalSnapshot>),
            Provider(RuleSet),
            Rules(Arc<crate::rules::Rules>),
            Metadata(Arc<crate::rules::RuleMetadata>),
            Group(Arc<crate::group::GroupManager>),
            Bytes(u64, Arc<Vec<u8>>),
        }
        let mut live = Vec::new();
        self.tracked.retain(|entry| {
            let value = match entry {
                Tracked::Snapshot(id, weak) => weak.upgrade().map(|v| Live::Snapshot(*id, v)),
                Tracked::History(id, weak) => weak.upgrade().map(|v| Live::History(*id, v)),
                Tracked::Provider(weak) => weak.upgrade().map(|v| Live::Provider(RuleSet(v))),
                Tracked::Bytes(id, weak) => weak.upgrade().map(|v| Live::Bytes(*id, v)),
                Tracked::Rules(weak) => weak.upgrade().map(Live::Rules),
                Tracked::Metadata(weak) => weak.upgrade().map(Live::Metadata),
                Tracked::Group(weak) => weak.upgrade().map(Live::Group),
            };
            if let Some(value) = value {
                live.push(value);
                true
            } else {
                false
            }
        });
        let mut objects = BTreeMap::<(u8, u64), usize>::new();
        for owner in &live {
            match owner {
                Live::Snapshot(id, snapshot) => {
                    objects.insert((0, *id), metadata_bytes(&snapshot.config));
                }
                Live::History(id, snapshot) => {
                    objects.insert((0, *id), snapshot.metadata_bytes());
                }
                Live::Rules(rules) => {
                    objects.insert((1, rules.content_id()), rules.memory_usage());
                }
                Live::Metadata(metadata) => {
                    objects.insert((2, metadata.content_id()), metadata.memory_usage());
                }
                Live::Group(group) => {
                    objects.insert(
                        (5, Arc::as_ptr(group) as usize as u64),
                        group.memory_usage(),
                    );
                }
                Live::Provider(set) => {
                    objects.insert((3, set.content_id()), set.memory_usage());
                }
                Live::Bytes(id, bytes) => {
                    objects.insert(
                        (4, *id),
                        bytes.capacity() + std::mem::size_of::<Vec<u8>>() + 16,
                    );
                }
            }
        }
        objects
            .values()
            .fold(self.reserved_bytes, |sum, bytes| sum.saturating_add(*bytes))
            .saturating_add(
                self.history
                    .values()
                    .map(|entry| entry.estimated_bytes)
                    .sum::<usize>(),
            )
    }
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
            grace: Duration::from_secs(30),
            prepare_gate: Arc::new(tokio::sync::Semaphore::new(1)),
        }
    }
}
impl ResourceLimits {
    pub(super) fn new(config: &crate::config::RuntimeConfig) -> Self {
        Self {
            budget: config.config_memory_limit_mib * 1024 * 1024,
            grace: config.retired_grace,
            prepare_gate: Arc::new(tokio::sync::Semaphore::new(config.preparation_concurrency)),
            ..Self::default()
        }
    }
    pub(super) async fn prepare(&self) -> Result<tokio::sync::OwnedSemaphorePermit> {
        self.prepare_gate
            .clone()
            .acquire_owned()
            .await
            .context("configuration preparation stopped")
    }
    pub(super) fn track_initial(&self, snapshot: &Arc<Snapshot>, now: Instant) {
        let mut state = self.shared.lock().expect("resource accounting poisoned");
        let weak = Arc::downgrade(snapshot);
        if !state
            .tracked
            .iter()
            .any(|entry| matches!(entry, Tracked::Snapshot(_, existing) if existing.ptr_eq(&weak)))
        {
            state.track_components(snapshot);
            state.tracked.push(Tracked::Snapshot(
                crate::rules::model::next_content_id(),
                weak,
            ));
        }
        state
            .history
            .entry(snapshot.generation)
            .or_insert(HistoryEntry {
                estimated_bytes: 0,
                inserted_at: now,
                unreferenced_since: None,
            });
    }
    pub(super) fn track_history(&self, snapshot: &Arc<HistoricalSnapshot>) {
        let mut state = self.shared.lock().expect("resource accounting poisoned");
        let weak = Arc::downgrade(snapshot);
        if !state
            .tracked
            .iter()
            .any(|entry| matches!(entry, Tracked::History(_, existing) if existing.ptr_eq(&weak)))
        {
            state.track_metadata(&snapshot.rules);
            if let Some(group) = snapshot.groups() {
                state.track_group(&group);
            }
            state.tracked.push(Tracked::History(
                crate::rules::model::next_content_id(),
                weak,
            ));
        }
    }
    pub(super) fn track_inputs(&self, inputs: &crate::api::candidates::Inputs) -> Result<()> {
        let mut state = self
            .shared
            .lock()
            .map_err(|_| anyhow::anyhow!("resource accounting poisoned"))?;
        let before = state.used();
        for set in inputs.providers.values() {
            let weak = Arc::downgrade(&set.0);
            if !state
                .tracked
                .iter()
                .any(|entry| matches!(entry, Tracked::Provider(existing) if existing.ptr_eq(&weak)))
            {
                state.tracked.push(Tracked::Provider(weak));
            }
        }
        for bytes in std::iter::once(&inputs.root.bytes)
            .chain(inputs.local.iter().map(|input| &input.bytes))
            .chain(inputs.provider_bytes.values())
        {
            let weak = Arc::downgrade(bytes);
            if !state
                .tracked
                .iter()
                .any(|entry| matches!(entry, Tracked::Bytes(_, existing) if existing.ptr_eq(&weak)))
            {
                state
                    .tracked
                    .push(Tracked::Bytes(crate::rules::model::next_content_id(), weak));
            }
        }
        let used = state.used();
        if used > self.budget && used > before {
            return Err(memory_error(self.budget, used, 0).into());
        }
        Ok(())
    }
    pub(super) fn track_prepared(&self, snapshot: &Arc<Snapshot>) -> Result<()> {
        let mut state = self
            .shared
            .lock()
            .map_err(|_| anyhow::anyhow!("resource accounting poisoned"))?;
        let before = state.used();
        let weak = Arc::downgrade(snapshot);
        if !state
            .tracked
            .iter()
            .any(|entry| matches!(entry, Tracked::Snapshot(_, existing) if existing.ptr_eq(&weak)))
        {
            state.track_components(snapshot);
            state.tracked.push(Tracked::Snapshot(
                crate::rules::model::next_content_id(),
                weak,
            ));
        }
        let used = state.used();
        if used > self.budget {
            return Err(memory_error(self.budget, before, used.saturating_sub(before)).into());
        }
        Ok(())
    }
    pub(super) fn available(&self) -> usize {
        self.budget
            .saturating_sub(self.shared.lock().unwrap_or_else(|p| p.into_inner()).used())
    }
    pub(super) fn reserve_compilation(&self) -> Result<CompilationReservation> {
        let mut state = self
            .shared
            .lock()
            .map_err(|_| anyhow::anyhow!("resource accounting poisoned"))?;
        let used = state.used();
        let available = self.budget.saturating_sub(used);
        if available < 4096 {
            return Err(memory_error(self.budget, used, 4096).into());
        }
        state.reserved_bytes = state.reserved_bytes.saturating_add(available);
        Ok(CompilationReservation {
            shared: self.shared.clone(),
            budget: self.budget,
            bytes: Some(available),
        })
    }
    pub(super) fn note_reference_scan(&self, complete: bool) {
        self.shared
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .scan_pending = !complete;
    }
    pub(super) fn should_sync_archive(&self) -> bool {
        let mut state = self.shared.lock().unwrap_or_else(|p| p.into_inner());
        if state
            .last_archive_sync
            .is_none_or(|time| time.elapsed() >= Duration::from_secs(60))
        {
            state.last_archive_sync = Some(Instant::now());
            true
        } else {
            false
        }
    }
    pub(super) fn summary(&self) -> serde_json::Value {
        let mut state = self.shared.lock().expect("resource accounting poisoned");
        let used = state.used();
        serde_json::json!({"accounting":"estimated_unique_objects","budget_bytes":self.budget.to_string(),"used_estimated_bytes":used.to_string(),"reserved_bytes":state.reserved_bytes.to_string(),"available_estimated_bytes":self.budget.saturating_sub(used).to_string(),"over_budget":used>self.budget,"reference_scan_pending":state.scan_pending,"retained_generations":state.history.len(),"retired_grace_ms":self.grace.as_millis().to_string(),"preparations_available":self.prepare_gate.available_permits()})
    }
    pub(super) fn reserve_commit(
        &self,
        snapshot: &Arc<Snapshot>,
        now: Instant,
    ) -> Result<CommitReservation> {
        self.track_prepared(snapshot)?;
        self.reserve_estimate(0, now)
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
        let used = state.used();
        if used > self.budget || estimated_bytes > self.budget.saturating_sub(used) {
            return Err(memory_error(self.budget, used, estimated_bytes).into());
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
        history: &mut BTreeMap<u32, Arc<HistoricalSnapshot>>,
        current: u32,
        references: &BTreeSet<u32>,
        references_complete: bool,
        now: Instant,
    ) -> usize {
        let mut state = self.shared.lock().expect("resource accounting poisoned");
        for (generation, snapshot) in history.iter() {
            let weak = Arc::downgrade(snapshot);
            if !state.tracked.iter().any(
                |entry| matches!(entry, Tracked::History(_, existing) if existing.ptr_eq(&weak)),
            ) {
                state.tracked.push(Tracked::History(
                    crate::rules::model::next_content_id(),
                    weak,
                ));
            }
            state
                .history
                .entry(*generation)
                .or_insert_with(|| HistoryEntry {
                    estimated_bytes: 0,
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
                if now.saturating_duration_since(since) >= self.grace
                    && let Some(snapshot) = history.get(generation)
                {
                    snapshot.release_runtime();
                }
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

pub(super) struct CompilationReservation {
    shared: Arc<Mutex<State>>,
    budget: usize,
    bytes: Option<usize>,
}
impl CompilationReservation {
    pub(super) fn limit(&self) -> usize {
        self.bytes.unwrap_or(0)
    }
    pub(super) fn finish(mut self, snapshot: &Arc<Snapshot>) -> Result<()> {
        let mut state = self
            .shared
            .lock()
            .map_err(|_| anyhow::anyhow!("resource accounting poisoned"))?;
        state.reserved_bytes = state
            .reserved_bytes
            .saturating_sub(self.bytes.take().unwrap_or(0));
        state.track_components(snapshot);
        state.tracked.push(Tracked::Snapshot(
            crate::rules::model::next_content_id(),
            Arc::downgrade(snapshot),
        ));
        let used = state.used();
        if used > self.budget {
            return Err(memory_error(self.budget, used, 0).into());
        }
        Ok(())
    }
}
impl Drop for CompilationReservation {
    fn drop(&mut self) {
        if let Some(bytes) = self.bytes.take() {
            let mut state = self.shared.lock().unwrap_or_else(|p| p.into_inner());
            state.reserved_bytes = state.reserved_bytes.saturating_sub(bytes);
        }
    }
}

fn memory_error(budget: usize, used: usize, requested: usize) -> ApiError {
    ApiError::new("resource_limit", "configuration memory budget exhausted", 429).with_details(serde_json::json!({"resource":"configuration_history","accounting":"estimated_unique_objects","budget_bytes":budget.to_string(),"retained_and_reserved_bytes":used.to_string(),"requested_estimated_bytes":requested.to_string()}))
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

/// Per-object capacities. Compiled indexes expose their own storage accounting;
/// shared providers and metadata are deduplicated by stable content identity.
#[cfg(test)]
pub(super) fn estimate_snapshot(snapshot: &Snapshot) -> usize {
    metadata_bytes(&snapshot.config)
        + snapshot.groups.memory_usage()
        + snapshot.rules.memory_usage()
        + snapshot.rules.metadata().memory_usage()
        + snapshot
            .providers
            .values()
            .map(RuleSet::memory_usage)
            .sum::<usize>()
}
fn metadata_bytes(config: &crate::config::Config) -> usize {
    serde_json::to_vec(config)
        .map_or(0, |value| value.len())
        .saturating_mul(2)
        .saturating_add(4096)
}
#[cfg(test)]
fn estimate_provider(provider: &RuleSet) -> usize {
    provider.memory_usage()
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
mod tests;
