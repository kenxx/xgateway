//! Frozen read pages with actor/query/instance-bound authenticated cursors.
use super::views::{CapturedList, Query, ReadMeta, ViewError};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{SecondsFormat, Utc};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::Sha256;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Mutex,
    time::{Duration, Instant},
};

type HmacSha256 = Hmac<Sha256>;
const TTL: Duration = Duration::from_secs(60);
const PER_PRINCIPAL: usize = 4;
const BYTE_LIMIT: usize = 64 * 1024 * 1024;
const ROW_LIMIT: usize = 10_000;
const VISIT_LIMIT: usize = 50_000;
const SCAN_BUDGET: Duration = Duration::from_millis(100);

pub struct SnapshotCache {
    instance: String,
    key: [u8; 32],
    inner: Mutex<Inner>,
}
#[derive(Default)]
struct Inner {
    snapshots: BTreeMap<String, Frozen>,
    bytes: usize,
}
struct Frozen {
    actor: String,
    endpoint: String,
    query: Query,
    items: Vec<Value>,
    meta: ReadMeta,
    extra: Value,
    snapshot: Value,
    deadline: Instant,
    bytes: usize,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Cursor {
    instance: String,
    actor: String,
    endpoint: String,
    query: Query,
    snapshot: String,
    position: usize,
}
impl SnapshotCache {
    pub fn new(instance: impl Into<String>) -> Self {
        Self {
            instance: instance.into(),
            key: rand::random(),
            inner: Mutex::new(Inner::default()),
        }
    }
    /// `captured` is supplied only for the first page. Continuations reuse the
    /// frozen metadata and records, regardless of newer runtime generations.
    #[allow(clippy::too_many_arguments)]
    pub fn page(
        &self,
        principal: &str,
        endpoint: &str,
        query: &Query,
        limit: usize,
        cursor: Option<&str>,
        captured: Option<CapturedList>,
        meta: &ReadMeta,
    ) -> Result<Value, ViewError> {
        self.page_at(
            principal,
            endpoint,
            query,
            limit,
            cursor,
            captured,
            meta,
            Instant::now(),
        )
    }
    /// Continue a signed frozen capture without consulting live runtime state.
    pub fn continue_page(
        &self,
        principal: &str,
        endpoint: &str,
        query: &Query,
        limit: usize,
        cursor: &str,
    ) -> Result<Value, ViewError> {
        self.page_at(
            principal,
            endpoint,
            query,
            limit,
            Some(cursor),
            None,
            None,
            Instant::now(),
        )
    }
    #[allow(clippy::too_many_arguments)]
    fn page_at<'a>(
        &self,
        principal: &str,
        endpoint: &str,
        query: &Query,
        limit: usize,
        cursor: Option<&str>,
        captured: Option<CapturedList>,
        meta: impl Into<Option<&'a ReadMeta>>,
        now: Instant,
    ) -> Result<Value, ViewError> {
        if !(1..=1000).contains(&limit) {
            return Err(ViewError::invalid("limit must be 1..1000"));
        }
        let meta = meta.into();
        let filters = bound_query(query);
        let decoded = cursor.map(|cursor| self.decode(cursor)).transpose()?;
        let initial_page = decoded.is_none();
        if let Some(decoded) = &decoded {
            if decoded.instance != self.instance {
                return Err(ViewError::new(
                    410,
                    "cursor_expired",
                    "cursor belongs to another instance",
                ));
            }
            if decoded.actor != principal
                || decoded.endpoint != endpoint
                || decoded.query != filters
            {
                return Err(ViewError::new(
                    400,
                    "cursor_query_mismatch",
                    "cursor does not match principal, endpoint, or query",
                ));
            }
        }
        let mut inner = self
            .inner
            .lock()
            .map_err(|_| ViewError::new(500, "internal", "snapshot lock unavailable"))?;
        let expired = inner
            .snapshots
            .iter()
            .filter(|(_, snapshot)| snapshot.deadline <= now)
            .map(|(id, _)| id.clone())
            .collect::<Vec<_>>();
        for id in expired {
            if let Some(snapshot) = inner.snapshots.remove(&id) {
                inner.bytes = inner.bytes.saturating_sub(snapshot.bytes);
            }
        }
        let (id, position) = if let Some(cursor) = decoded {
            (cursor.snapshot, cursor.position)
        } else {
            let meta = meta
                .ok_or_else(|| ViewError::new(500, "internal", "initial page requires metadata"))?;
            let captured = captured.ok_or_else(|| {
                ViewError::new(500, "internal", "initial page requires captured records")
            })?;
            let retained = captured.items.len() > limit;
            if retained {
                let mut count = 0;
                let mut earliest = None::<Instant>;
                for snapshot in inner.snapshots.values().filter(|s| s.actor == principal) {
                    count += 1;
                    earliest =
                        Some(earliest.map_or(snapshot.deadline, |old| old.min(snapshot.deadline)));
                }
                if let Some(deadline) = earliest.filter(|_| count >= PER_PRINCIPAL) {
                    let remaining = deadline.saturating_duration_since(now);
                    let retry_after_seconds =
                        remaining.as_secs() + u64::from(remaining.subsec_nanos() != 0);
                    let mut error =
                        ViewError::new(429, "resource_limit", "principal snapshot quota exhausted");
                    error.details = json!({
                        "snapshot_count": count,
                        "snapshot_limit": PER_PRINCIPAL,
                        "retry_after_seconds": retry_after_seconds,
                    });
                    return Err(error);
                }
            }
            let bytes = captured
                .items
                .iter()
                .map(json_memory)
                .fold(0usize, usize::saturating_add)
                .saturating_add(json_memory(&captured.extra))
                .saturating_add(
                    filters
                        .iter()
                        .map(|(key, value)| {
                            key.capacity()
                                .saturating_add(value.capacity())
                                .saturating_add(96)
                        })
                        .fold(0usize, usize::saturating_add),
                )
                .saturating_add(principal.len())
                .saturating_add(endpoint.len())
                .saturating_add(meta.instance_id.capacity())
                .saturating_add(meta.observed_at.capacity())
                .saturating_add(2048);
            let available = if retained {
                BYTE_LIMIT.saturating_sub(inner.bytes)
            } else {
                BYTE_LIMIT
            };
            if bytes > available {
                return Err(ViewError::new(
                    429,
                    "resource_limit",
                    "snapshot memory budget exhausted",
                ));
            }
            let id = format!(
                "snap_{}",
                URL_SAFE_NO_PAD.encode(rand::random::<[u8; 16]>())
            );
            let completed = Utc::now();
            let expires = (completed + chrono::Duration::seconds(60))
                .to_rfc3339_opts(SecondsFormat::Millis, true);
            let snapshot = json!({"id":id,"started_at":meta.observed_at,"completed_at":completed.to_rfc3339_opts(SecondsFormat::Millis,true),
                "expires_at":expires,"complete":captured.complete,"consistency":captured.consistency,
                "captured_count":captured.items.len(),"truncation_reason":captured.truncation_reason});
            inner.bytes = inner.bytes.saturating_add(bytes);
            inner.snapshots.insert(
                id.clone(),
                Frozen {
                    actor: principal.into(),
                    endpoint: endpoint.into(),
                    query: filters.clone(),
                    items: captured.items,
                    meta: meta.clone(),
                    extra: captured.extra,
                    snapshot,
                    deadline: now + TTL,
                    bytes,
                },
            );
            (id, 0)
        };
        let frozen = inner.snapshots.get(&id).ok_or_else(|| {
            ViewError::new(410, "cursor_expired", "snapshot is expired or unavailable")
        })?;
        if frozen.actor != principal || frozen.endpoint != endpoint || frozen.query != filters {
            return Err(ViewError::new(
                400,
                "cursor_query_mismatch",
                "snapshot query does not match",
            ));
        }
        if position > frozen.items.len() {
            return Err(ViewError::invalid("cursor position exceeds snapshot"));
        }
        let end = position.saturating_add(limit).min(frozen.items.len());
        let next = if end < frozen.items.len() {
            Some(self.encode(&Cursor {
                instance: self.instance.clone(),
                actor: principal.into(),
                endpoint: endpoint.into(),
                query: filters,
                snapshot: id.clone(),
                position: end,
            })?)
        } else {
            None
        };
        let mut result = frozen.extra.clone();
        if !result.is_object() {
            result = json!({});
        }
        result["items"] = json!(&frozen.items[position..end]);
        result["next_cursor"] = json!(next);
        result["total"] = if frozen.snapshot["complete"] == true {
            json!(frozen.items.len())
        } else {
            Value::Null
        };
        result["snapshot"] = frozen.snapshot.clone();
        result["meta"] = json!(frozen.meta);
        // No continuation was issued, so a complete first page needs no retained slot.
        // Cursor pages remain frozen until their original TTL for safe retries.
        if initial_page
            && end == frozen.items.len()
            && let Some(snapshot) = inner.snapshots.remove(&id)
        {
            inner.bytes = inner.bytes.saturating_sub(snapshot.bytes);
        }
        Ok(result)
    }
    fn encode(&self, cursor: &Cursor) -> Result<String, ViewError> {
        let bytes = serde_json::to_vec(cursor)
            .map_err(|_| ViewError::new(500, "internal", "cursor encoding failed"))?;
        let mut mac = HmacSha256::new_from_slice(&self.key).expect("valid HMAC key");
        mac.update(&bytes);
        Ok(format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(bytes),
            URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes())
        ))
    }
    fn decode(&self, value: &str) -> Result<Cursor, ViewError> {
        if value.len() > 16_384 {
            return Err(ViewError::invalid("cursor exceeds maximum size"));
        }
        let (body, signature) = value
            .split_once('.')
            .ok_or_else(|| ViewError::invalid("invalid cursor"))?;
        let bytes = URL_SAFE_NO_PAD
            .decode(body)
            .map_err(|_| ViewError::invalid("invalid cursor"))?;
        let decoded: Cursor = serde_json::from_slice(&bytes)
            .map_err(|_| ViewError::invalid("invalid cursor payload"))?;
        // Instance mismatch is a public expiration fact, not authentication of
        // any cursor content. Nothing is looked up or returned before HMAC.
        if decoded.instance != self.instance {
            return Err(ViewError::new(
                410,
                "cursor_expired",
                "cursor belongs to another instance",
            ));
        }
        let signature = URL_SAFE_NO_PAD
            .decode(signature)
            .map_err(|_| ViewError::invalid("invalid cursor"))?;
        let mut mac = HmacSha256::new_from_slice(&self.key).expect("valid HMAC key");
        mac.update(&bytes);
        mac.verify_slice(&signature)
            .map_err(|_| ViewError::invalid("invalid cursor signature"))?;
        Ok(decoded)
    }
}
// Account for owned allocations rather than compact JSON wire bytes. Tree
// node overhead is rounded upward, including spare vector capacity.
fn json_memory(value: &Value) -> usize {
    std::mem::size_of::<Value>().saturating_add(match value {
        Value::String(value) => value.capacity(),
        Value::Array(values) => values
            .iter()
            .map(json_memory)
            .fold(0usize, usize::saturating_add)
            .saturating_add(
                values
                    .capacity()
                    .saturating_sub(values.len())
                    .saturating_mul(std::mem::size_of::<Value>()),
            ),
        Value::Object(values) => values
            .iter()
            .map(|(key, value)| {
                key.capacity()
                    .saturating_add(json_memory(value))
                    .saturating_add(128)
            })
            .fold(0usize, usize::saturating_add),
        _ => 0,
    })
}

fn bound_query(query: &Query) -> Query {
    query
        .iter()
        .filter(|(key, _)| !matches!(key.as_str(), "cursor" | "limit"))
        .map(|(key, value)| (key.clone(), value.clone()))
        .collect()
}

/// An owning bridge can add observations in batches and yield between batches.
/// Every attempted map key counts, including duplicates and removed entries.
/// The public cursor is created only after this bounded collection is frozen.
pub struct BoundedCollector {
    started: Instant,
    visits: usize,
    seen: BTreeSet<String>,
    items: Vec<Value>,
    reason: Option<String>,
}
impl Default for BoundedCollector {
    fn default() -> Self {
        Self::new()
    }
}
impl BoundedCollector {
    pub fn new() -> Self {
        Self {
            started: Instant::now(),
            visits: 0,
            seen: BTreeSet::new(),
            items: vec![],
            reason: None,
        }
    }
    /// Returns false once a budget is consumed. A bridge must stop traversing.
    pub fn visit(&mut self, identity: impl Into<String>, item: Option<Value>) -> bool {
        if self.reason.is_some() {
            return false;
        }
        if self.started.elapsed() >= SCAN_BUDGET {
            self.reason = Some("time_budget".into());
            return false;
        }
        if self.visits >= VISIT_LIMIT {
            self.reason = Some("visit_limit".into());
            return false;
        }
        self.visits += 1;
        if let Some(item) = item {
            let identity = identity.into();
            if self.seen.contains(&identity) {
                return true;
            }
            if self.items.len() >= ROW_LIMIT {
                self.reason = Some("row_limit".into());
                return false;
            }
            if self.seen.insert(identity) {
                self.items.push(item);
            }
        }
        true
    }
    pub fn finish(self, reached_end: bool) -> CapturedList {
        let mut result = CapturedList::new(self.items, "bounded_scan");
        result.complete = reached_end && self.reason.is_none();
        result.truncation_reason = self
            .reason
            .or_else(|| (!reached_end).then(|| "source_incomplete".into()));
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn meta() -> ReadMeta {
        ReadMeta {
            instance_id: "inst_test".into(),
            config_generation: 1,
            control_revision: u64::MAX,
            observed_at: "2026-10-13T00:00:00Z".into(),
            updating: false,
        }
    }
    fn capture() -> CapturedList {
        CapturedList::new(
            (0..3).map(|number| json!({"id":number})).collect(),
            "config_snapshot",
        )
    }
    #[test]
    fn frozen_pages_preserve_metadata_and_bind_query_actor_endpoint() {
        let cache = SnapshotCache::new("inst_test");
        let mut query = Query::from([("target".into(), "proxy".into())]);
        let first = cache
            .page("api:a", "/flows", &query, 1, None, Some(capture()), &meta())
            .unwrap();
        let cursor = first["next_cursor"].as_str().unwrap();
        let mut changed_meta = meta();
        changed_meta.config_generation = 8;
        let second = cache
            .page(
                "api:a",
                "/flows",
                &query,
                2,
                Some(cursor),
                None,
                &changed_meta,
            )
            .unwrap();
        assert_eq!(second["items"][0]["id"], 1);
        assert_eq!(second["meta"]["config_generation"], 1);
        assert_eq!(second["meta"]["control_revision"], u64::MAX.to_string());
        assert!(second["next_cursor"].is_null());
        assert_eq!(
            cache
                .page("api:b", "/flows", &query, 1, Some(cursor), None, &meta())
                .unwrap_err()
                .code,
            "cursor_query_mismatch"
        );
        assert_eq!(
            cache
                .page("api:a", "/rules", &query, 1, Some(cursor), None, &meta())
                .unwrap_err()
                .code,
            "cursor_query_mismatch"
        );
        query.insert("target".into(), "other".into());
        assert_eq!(
            cache
                .page("api:a", "/flows", &query, 1, Some(cursor), None, &meta())
                .unwrap_err()
                .status,
            400
        );
    }
    #[test]
    fn signatures_expiry_quota_and_incomplete_total() {
        let cache = SnapshotCache::new("inst_test");
        let start = Instant::now();
        let query = Query::new();
        let first = cache
            .page_at(
                "a",
                "/flows",
                &query,
                1,
                None,
                Some(capture()),
                &meta(),
                start,
            )
            .unwrap();
        let cursor = first["next_cursor"].as_str().unwrap();
        let mut bad = cursor.as_bytes().to_vec();
        bad[0] = if bad[0] == b'a' { b'b' } else { b'a' };
        assert_eq!(
            cache
                .page(
                    "a",
                    "/flows",
                    &query,
                    1,
                    Some(std::str::from_utf8(&bad).unwrap()),
                    None,
                    &meta()
                )
                .unwrap_err()
                .status,
            400
        );
        for _ in 0..3 {
            cache
                .page_at(
                    "a",
                    "/flows",
                    &query,
                    1,
                    None,
                    Some(capture()),
                    &meta(),
                    start,
                )
                .unwrap();
        }
        assert_eq!(
            cache
                .page_at(
                    "a",
                    "/flows",
                    &query,
                    1,
                    None,
                    Some(capture()),
                    &meta(),
                    start
                )
                .unwrap_err()
                .status,
            429
        );
        assert_eq!(
            cache
                .page_at(
                    "a",
                    "/flows",
                    &query,
                    1,
                    Some(cursor),
                    None,
                    &meta(),
                    start + TTL
                )
                .unwrap_err()
                .status,
            410
        );
        let mut partial = capture();
        partial.complete = false;
        partial.truncation_reason = Some("row_limit".into());
        let result = cache
            .page_at(
                "a",
                "/flows",
                &query,
                2,
                None,
                Some(partial),
                &meta(),
                start + TTL,
            )
            .unwrap();
        assert!(result["total"].is_null());
        assert!(!result["next_cursor"].is_null());
        assert_eq!(result["snapshot"]["complete"], false);
    }
    #[test]
    fn principal_quota_retry_after_rounds_up_to_first_expiry() {
        let cache = SnapshotCache::new("inst_test");
        let query = Query::new();
        let start = Instant::now();
        let capture_at = |time, endpoint| {
            cache.page_at(
                "a",
                endpoint,
                &query,
                1,
                None,
                Some(capture()),
                &meta(),
                time,
            )
        };
        capture_at(start, "/nodes").unwrap();
        for _ in 1..PER_PRINCIPAL {
            capture_at(start + Duration::from_secs(1), "/flows").unwrap();
        }
        let error = capture_at(start + TTL - Duration::from_millis(1200), "/flows").unwrap_err();
        assert_eq!(error.status, 429);
        assert_eq!(error.details["snapshot_count"], PER_PRINCIPAL);
        assert_eq!(error.details["retry_after_seconds"], 2);
        capture_at(start + TTL, "/flows").unwrap();
    }
    #[test]
    fn single_pages_do_not_consume_retained_snapshot_quota() {
        let cache = SnapshotCache::new("inst_test");
        let query = Query::new();
        for items in [vec![], vec![json!({"id": 1})]] {
            for _ in 0..6 {
                let page = cache
                    .page(
                        "a",
                        "/flows",
                        &query,
                        10,
                        None,
                        Some(CapturedList::new(items.clone(), "bounded_scan")),
                        &meta(),
                    )
                    .unwrap();
                assert!(page["next_cursor"].is_null());
                assert_eq!(cache.inner.lock().unwrap().snapshots.len(), 0);
                assert_eq!(cache.inner.lock().unwrap().bytes, 0);
            }
        }
        let mut first_cursor = None;
        for _ in 0..PER_PRINCIPAL {
            let page = cache
                .page("a", "/flows", &query, 1, None, Some(capture()), &meta())
                .unwrap();
            first_cursor.get_or_insert_with(|| page["next_cursor"].as_str().unwrap().to_owned());
        }
        assert_eq!(
            cache
                .page("a", "/flows", &query, 1, None, Some(capture()), &meta())
                .unwrap_err()
                .status,
            429
        );
        // A small fresh read remains available with all four retained slots occupied.
        cache
            .page("a", "/flows", &query, 10, None, Some(capture()), &meta())
            .unwrap();
        assert_eq!(cache.inner.lock().unwrap().snapshots.len(), PER_PRINCIPAL);
        let cursor = first_cursor.unwrap();
        let last = cache
            .page("a", "/flows", &query, 10, Some(&cursor), None, &meta())
            .unwrap();
        assert!(last["next_cursor"].is_null());
        assert_eq!(
            cache
                .page("a", "/flows", &query, 10, Some(&cursor), None, &meta())
                .unwrap(),
            last
        );
    }
    #[test]
    fn collector_deduplicates_and_enforces_visit_and_row_budgets() {
        let mut collector = BoundedCollector::new();
        assert!(collector.visit("same", Some(json!(1))));
        assert!(collector.visit("same", Some(json!(2))));
        assert_eq!(collector.finish(true).items, vec![json!(1)]);
        let mut visits = BoundedCollector::new();
        visits.visits = VISIT_LIMIT;
        assert!(!visits.visit("removed", None));
        assert_eq!(
            visits.finish(true).truncation_reason.as_deref(),
            Some("visit_limit")
        );
        let mut rows = BoundedCollector::new();
        rows.items = vec![Value::Null; ROW_LIMIT];
        assert!(!rows.visit("new", Some(json!(1))));
        let result = rows.finish(true);
        assert!(!result.complete);
        assert_eq!(result.truncation_reason.as_deref(), Some("row_limit"));
    }
    #[test]
    fn restart_cursor_is_never_reused() {
        let cache = SnapshotCache::new("inst_test");
        let cursor = cache
            .encode(&Cursor {
                instance: "old".into(),
                actor: "a".into(),
                endpoint: "/flows".into(),
                query: Query::new(),
                snapshot: "snap".into(),
                position: 0,
            })
            .unwrap();
        assert_eq!(
            cache
                .page(
                    "a",
                    "/flows",
                    &Query::new(),
                    1,
                    Some(&cursor),
                    None,
                    &meta()
                )
                .unwrap_err()
                .code,
            "cursor_expired"
        );
    }
}
