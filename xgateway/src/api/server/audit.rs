//! Bounded durable audit capture and replay-pin lifetime.
use super::super::{
    auth::Identity,
    map_error, now,
    persistence::{ApiError, ControlStore},
    views::{CapturedList, ReadMeta},
};
use super::{
    response::{invalid, response, view_error},
    routing::Transport,
};
use axum::{http::StatusCode, response::Response};
use serde_json::{Value, json};
use std::{collections::BTreeMap, time::Duration};

pub(super) async fn page(
    transport: &Transport,
    identity: &Identity,
    endpoint: &str,
    query: &BTreeMap<String, String>,
    limit: usize,
    cursor: Option<&str>,
    meta: &ReadMeta,
) -> Result<Response, ApiError> {
    let control = &transport.app.control;
    validate_change_query(query)?;
    let captured = if cursor.is_none() {
        let meta = control.metadata().await.map_err(map_error)?;
        let replay = control
            .open_replay(None, Some(meta.pruned_through), Vec::new(), now())
            .await
            .map_err(map_error)?;
        let pin = ReplayLease {
            control: control.clone(),
            pin: Some(replay.pin_id.clone()),
        };
        let started = tokio::time::Instant::now();
        let mut rows = Vec::new();
        let mut position = meta.pruned_through;
        let mut visited = 0usize;
        let mut complete = false;
        let mut reason = None;
        while position < replay.frontier {
            if rows.len() >= 10_000 {
                reason = Some("row_limit".into());
                break;
            }
            if visited >= 50_000 {
                reason = Some("visit_limit".into());
                break;
            }
            let remaining = Duration::from_millis(100).saturating_sub(started.elapsed());
            if remaining.is_zero() {
                reason = Some("time_budget".into());
                break;
            }
            let count = (50_000 - visited).min(1000);
            let page = match tokio::time::timeout(
                remaining,
                control.changes(position, Some(replay.frontier), count),
            )
            .await
            {
                Ok(result) => result.map_err(map_error)?,
                Err(_) => {
                    reason = Some("time_budget".into());
                    break;
                }
            };
            if page.is_empty() {
                complete = true;
                break;
            }
            for row in page {
                visited += 1;
                position = row
                    .id
                    .parse()
                    .map_err(|_| ApiError::new("internal", "invalid audit sequence", 500))?;
                let value = serde_json::to_value(row)
                    .map_err(|_| ApiError::new("internal", "serialize audit", 500))?;
                if change_matches(&value, query)? {
                    rows.push(value);
                }
                if rows.len() >= 10_000 {
                    break;
                }
            }
            if position >= replay.frontier {
                complete = true;
                break;
            }
        }
        if position >= replay.frontier {
            complete = true;
        }
        if !complete && reason.is_none() {
            reason = Some("row_limit".into());
        }
        // All returned pages are now an immutable in-memory snapshot.
        control
            .release_pin(&replay.pin_id)
            .await
            .map_err(map_error)?;
        drop(pin);
        Some(CapturedList {
            items: rows,
            consistency: "database_snapshot",
            complete,
            truncation_reason: reason,
            extra: json!({"high_watermark":replay.frontier.to_string(),"visited_rows":visited}),
        })
    } else {
        None
    };
    let value = transport
        .app
        .snapshots
        .page(
            &identity.actor,
            endpoint,
            query,
            limit,
            cursor,
            captured,
            meta,
        )
        .map_err(view_error)?;
    Ok(response(value, StatusCode::OK))
}
fn validate_change_query(query: &BTreeMap<String, String>) -> Result<(), ApiError> {
    let kinds = [
        "config",
        "selection",
        "provider",
        "node",
        "host",
        "flow",
        "dns",
        "dhcp",
        "operation",
    ];
    for (key, value) in query {
        match key.as_str() {
            "kind" => {
                if !kinds.contains(&value.as_str()) {
                    return Err(invalid("invalid change kind"));
                }
            }
            "actor" | "operation_id" => {
                if value.is_empty() {
                    return Err(invalid("empty change filter"));
                }
            }
            "since" | "until" => {
                chrono::DateTime::parse_from_rfc3339(value)
                    .map_err(|_| invalid("time must be RFC3339"))?;
            }
            _ => return Err(invalid("unknown change filter")),
        }
    }
    if let (Some(since), Some(until)) = (query.get("since"), query.get("until"))
        && chrono::DateTime::parse_from_rfc3339(since).unwrap()
            >= chrono::DateTime::parse_from_rfc3339(until).unwrap()
    {
        return Err(invalid("since must precede until"));
    }
    Ok(())
}
fn change_matches(row: &Value, query: &BTreeMap<String, String>) -> Result<bool, ApiError> {
    for (key, value) in query {
        match key.as_str() {
            "kind" | "actor" | "operation_id" => {
                if row[key] != *value {
                    return Ok(false);
                }
            }
            "since" => {
                if chrono::DateTime::parse_from_rfc3339(row["time"].as_str().unwrap_or(""))
                    .map_err(|_| ApiError::new("internal", "invalid audit time", 500))?
                    < chrono::DateTime::parse_from_rfc3339(value)
                        .map_err(|_| invalid("invalid time"))?
                {
                    return Ok(false);
                }
            }
            "until" => {
                if chrono::DateTime::parse_from_rfc3339(row["time"].as_str().unwrap_or(""))
                    .map_err(|_| ApiError::new("internal", "invalid audit time", 500))?
                    >= chrono::DateTime::parse_from_rfc3339(value)
                        .map_err(|_| invalid("invalid time"))?
                {
                    return Ok(false);
                }
            }
            _ => {
                return Err(ApiError::new(
                    "invalid_argument",
                    "unknown change filter",
                    400,
                ));
            }
        }
    }
    Ok(true)
}

pub(super) struct ReplayLease {
    pub(super) control: ControlStore,
    pub(super) pin: Option<String>,
}
impl Drop for ReplayLease {
    fn drop(&mut self) {
        if let Some(pin) = self.pin.take()
            && let Ok(runtime) = tokio::runtime::Handle::try_current()
        {
            let control = self.control.clone();
            runtime.spawn(async move {
                let _ = control.release_pin(&pin).await;
            });
        }
    }
}
