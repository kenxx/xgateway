//! Ordered event publication, pinned replay snapshots and cursor validation.

use super::{
    ApiError, ControlMetadata, ControlStore, EventCursor, OutboxEvent, ReplayPage, ReplaySnapshot,
    schema::read_metadata,
    util::{random_id, to_sql_id},
};
use anyhow::{Context, Result};
use rusqlite::{OptionalExtension, Transaction, params};

impl ControlStore {
    /// The caller coordinates subscriber registration with its event publisher.
    /// Retention check, frontier capture, pin and replay rows are one transaction.
    pub async fn open_replay(
        &self,
        epoch: Option<&str>,
        last: Option<u64>,
        types: Vec<String>,
        now: i64,
    ) -> Result<ReplaySnapshot> {
        let epoch = epoch.map(str::to_owned);
        self.store
            .with_connection(move |connection| {
                let tx = connection
                    .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                let metadata = read_metadata(&tx)?;
                if epoch
                    .as_deref()
                    .is_some_and(|epoch| epoch != metadata.event_epoch)
                {
                    return Err(ApiError::new(
                        "event_epoch_mismatch",
                        "event database epoch changed",
                        409,
                    )
                    .with_details(serde_json::to_value(&metadata)?)
                    .into());
                }
                let last = last.unwrap_or(metadata.published_frontier);
                check_event_range(&metadata, last)?;
                let pin_id = random_id("pin");
                tx.execute(
                    "INSERT INTO control_history_pin VALUES(?1,?2,?3,?4)",
                    params![
                        pin_id,
                        to_sql_id(last)?,
                        to_sql_id(metadata.published_frontier)?,
                        now.checked_add(60).context("pin expiry overflow")?
                    ],
                )?;
                let page = read_event_page(
                    &tx,
                    &metadata,
                    last,
                    metadata.published_frontier,
                    &types,
                    512,
                )?;
                tx.commit()?;
                Ok(ReplaySnapshot {
                    pin_id,
                    event_epoch: metadata.event_epoch,
                    frontier: metadata.published_frontier,
                    pruned_through: metadata.pruned_through,
                    events: page.events,
                    through: page.through,
                    complete: page.complete,
                })
            })
            .await
    }

    pub async fn release_pin(&self, pin_id: &str) -> Result<()> {
        let pin_id = pin_id.to_owned();
        self.store
            .with_connection(move |connection| {
                connection.execute("DELETE FROM control_history_pin WHERE id=?1", [pin_id])?;
                Ok(())
            })
            .await
    }

    pub async fn events_after(&self, last: u64, types: Vec<String>) -> Result<Vec<OutboxEvent>> {
        self.store
            .with_connection(move |connection| {
                let tx = connection
                    .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                let metadata = read_metadata(&tx)?;
                check_event_range(&metadata, last)?;
                let events = read_event_page(
                    &tx,
                    &metadata,
                    last,
                    metadata.published_frontier,
                    &types,
                    512,
                )?
                .events;
                tx.commit()?;
                Ok(events)
            })
            .await
    }

    pub async fn replay_page(
        &self,
        pin_id: &str,
        after: u64,
        types: Vec<String>,
        limit: usize,
        now: i64,
    ) -> Result<ReplayPage> {
        validate_page_limit(limit)?;
        let pin_id = pin_id.to_owned();
        self.store.with_connection(move|connection|{
            let tx=connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;let metadata=read_metadata(&tx)?;
            let pin=tx.query_row("SELECT lower_id,upper_id,expires_unix FROM control_history_pin WHERE id=?1",[pin_id],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?,r.get::<_,i64>(2)?))).optional()?;
            let (lower,upper,expires)=pin.ok_or_else(||ApiError::new("cursor_expired","replay retention pin expired",410))?;
            if expires<=now{return Err(ApiError::new("cursor_expired","replay retention pin expired",410).into());}
            if after<(lower as u64)||after>(upper as u64){return Err(ApiError::new("invalid_argument","replay cursor outside pinned range",400).into());}
            check_event_range(&metadata,after)?;
            let page=read_event_page(&tx,&metadata,after,upper as u64,&types,limit)?;tx.commit()?;Ok(page)
        }).await
    }

    pub async fn events_page(
        &self,
        last: u64,
        types: Vec<String>,
        limit: usize,
        _now: i64,
    ) -> Result<ReplayPage> {
        validate_page_limit(limit)?;
        self.store
            .with_connection(move |connection| {
                let tx = connection
                    .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                let metadata = read_metadata(&tx)?;
                check_event_range(&metadata, last)?;
                let page = read_event_page(
                    &tx,
                    &metadata,
                    last,
                    metadata.published_frontier,
                    &types,
                    limit,
                )?;
                tx.commit()?;
                Ok(page)
            })
            .await
    }
}

pub(super) fn advance_frontier(tx: &Transaction<'_>) -> Result<()> {
    let metadata = read_metadata(tx)?;
    let current = to_sql_id(metadata.published_frontier)?;
    let first_pending = tx.query_row(
        "SELECT MIN(change_id) FROM control_outbox WHERE state='pending' AND change_id>?1",
        [current],
        |r| r.get::<_, Option<i64>>(0),
    )?;
    let maximum = match first_pending {
        Some(pending) => tx.query_row(
            "SELECT MAX(change_id) FROM control_outbox WHERE change_id>?1 AND change_id<?2",
            params![current, pending],
            |r| r.get::<_, Option<i64>>(0),
        )?,
        None => tx.query_row(
            "SELECT MAX(change_id) FROM control_outbox WHERE change_id>?1",
            [current],
            |r| r.get::<_, Option<i64>>(0),
        )?,
    };
    let frontier = maximum.map_or(metadata.published_frontier, |id| id as u64);
    if frontier != metadata.published_frontier {
        tx.execute(
            "UPDATE control_metadata SET published_frontier=?1 WHERE singleton=1",
            [to_sql_id(frontier)?],
        )?;
    }
    Ok(())
}
pub(super) fn check_event_range(metadata: &ControlMetadata, last: u64) -> Result<()> {
    if last < metadata.pruned_through {
        return Err(ApiError::new(
            "event_history_expired",
            "event history has been pruned",
            409,
        )
        .with_details(serde_json::to_value(metadata)?)
        .into());
    }
    if last > metadata.published_frontier {
        return Err(ApiError::new(
            "invalid_argument",
            "event cursor is beyond published frontier",
            400,
        )
        .into());
    }
    Ok(())
}
fn read_event_page(
    tx: &Transaction<'_>,
    metadata: &ControlMetadata,
    last: u64,
    frontier: u64,
    types: &[String],
    limit: usize,
) -> Result<ReplayPage> {
    let mut statement=tx.prepare("SELECT change_id,event_type,data,state FROM control_outbox WHERE change_id>?1 AND change_id<=?2 ORDER BY change_id LIMIT ?3")?;
    let mut rows = statement
        .query_map(
            params![
                to_sql_id(last)?,
                to_sql_id(frontier)?,
                i64::try_from(limit.checked_add(1).context("event page limit overflow")?)?
            ],
            |r| {
                Ok((
                    r.get::<_, i64>(0)?,
                    r.get::<_, Option<String>>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, String>(3)?,
                ))
            },
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let complete = rows.len() <= limit;
    rows.truncate(limit);
    let through = if complete {
        frontier
    } else {
        rows.last().map_or(last, |row| row.0 as u64)
    };
    let events = rows
        .into_iter()
        .filter_map(|(id, event_type, data, state)| {
            let event_type = event_type?;
            if state != "ready"
                || (!types.is_empty()
                    && !types
                        .iter()
                        .any(|family| event_type.split('.').next() == Some(family.as_str())))
            {
                return None;
            }
            Some(
                serde_json::from_str(&data)
                    .map(|data| OutboxEvent {
                        id: EventCursor {
                            epoch: metadata.event_epoch.clone(),
                            sequence: id as u64,
                        },
                        event_type,
                        data,
                    })
                    .map_err(anyhow::Error::from),
            )
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(ReplayPage {
        events,
        through,
        complete,
        frontier,
    })
}
fn validate_page_limit(limit: usize) -> Result<()> {
    if !(1..=1000).contains(&limit) {
        return Err(ApiError::new("invalid_argument", "limit must be 1..1000", 400).into());
    }
    Ok(())
}
