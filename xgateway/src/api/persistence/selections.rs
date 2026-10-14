//! Published group overrides, retained revisions and pending selection effects.

use super::{
    ApiError, CommitIntent, ControlStore, NewIntent, SelectionMutation, SelectionState,
    intents::prepare_intent_in_transaction, operations::require_operation,
};
use anyhow::{Result, bail};
use rusqlite::{OptionalExtension, Transaction, params};
use serde_json::json;
use std::collections::BTreeMap;

impl ControlStore {
    pub async fn selection(&self, group: &str) -> Result<SelectionState> {
        let group = group.to_owned();
        self.store
            .with_connection(move |connection| read_selection(connection, &group))
            .await
    }

    /// One bounded SQL task for the published override/revision snapshot.
    /// Deleted overrides retain their revision to prevent group-name ABA.
    pub async fn selections(&self) -> Result<BTreeMap<String, SelectionState>> {
        self.store.with_connection(|connection| {
            let mut statement=connection.prepare("SELECT names.group_name,s.member,COALESCE(r.revision,'0') FROM (SELECT group_name FROM group_selection UNION SELECT group_name FROM control_selection_revision) AS names LEFT JOIN group_selection AS s ON s.group_name=names.group_name LEFT JOIN control_selection_revision AS r ON r.group_name=names.group_name ORDER BY names.group_name")?;
            let rows=statement.query_map([],|row|Ok((row.get::<_,String>(0)?,row.get::<_,Option<String>>(1)?,row.get::<_,String>(2)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
            rows.into_iter().map(|(group,member,revision)|Ok((group,SelectionState{member,revision:revision.parse()?}))).collect()
        }).await
    }

    /// Sample current configuration groups without loading all historical names
    /// retained solely to prevent revision reuse.
    pub async fn selections_for(
        &self,
        groups: &[String],
    ) -> Result<BTreeMap<String, SelectionState>> {
        if groups.len() > 1024 {
            return Err(ApiError::new(
                "resource_limit",
                "too many groups in one selection snapshot",
                429,
            )
            .into());
        }
        if groups.is_empty() {
            return Ok(BTreeMap::new());
        }
        let groups = groups.to_vec();
        self.store.with_connection(move|connection|{
            let placeholders=std::iter::repeat_n("(?)",groups.len()).collect::<Vec<_>>().join(",");
            let sql=format!("WITH names(group_name) AS (VALUES {placeholders}) SELECT names.group_name,s.member,COALESCE(r.revision,'0') FROM names LEFT JOIN group_selection AS s ON s.group_name=names.group_name LEFT JOIN control_selection_revision AS r ON r.group_name=names.group_name");
            let mut statement=connection.prepare(&sql)?;
            let rows=statement.query_map(rusqlite::params_from_iter(groups),|row|Ok((row.get::<_,String>(0)?,row.get::<_,Option<String>>(1)?,row.get::<_,String>(2)?)))?.collect::<rusqlite::Result<Vec<_>>>()?;
            rows.into_iter().map(|(group,member,revision)|Ok((group,SelectionState{member,revision:revision.parse()?}))).collect()
        }).await
    }

    pub async fn prepare_selection(&self, mutation: SelectionMutation) -> Result<CommitIntent> {
        if mutation.group.is_empty() || mutation.member.as_deref() == Some("") {
            bail!("group and member names cannot be empty");
        }
        self.store.with_connection(move |connection| {
            let tx=connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let current=read_selection(&tx,&mutation.group)?;
            if current.revision != mutation.expected_revision {
                return Err(ApiError::new("selection_conflict", "selection revision changed",409).with_details(json!({"expected":mutation.expected_revision.to_string(),"actual":current.revision.to_string()})).into());
            }
            let operation=require_operation(&tx,&mutation.operation_id)?;
            let credential_revision=tx.query_row("SELECT credential_revision FROM control_operation WHERE id=?1",[&operation.id],|r|r.get(0))?;
            let request=NewIntent {
                domain:format!("selection:{}",mutation.group), kind:"selection".into(), action:"selection.changed".into(),
                operation_id:Some(operation.id),expected_generation:mutation.expected_generation,target_generation:None,
                advance_revision:current.member != mutation.member,actor:operation.actor,credential_revision,
                request_id:Some(operation.request_id), target:json!({"group":mutation.group}),
                before:json!({"member":current.member,"selection_revision":current.revision.to_string()}),
                after:json!({"group":mutation.group,"member":mutation.member}), event_type:Some("selection.changed".into()),now:mutation.now,
            };
            let intent=prepare_intent_in_transaction(&tx,&request)?;
            tx.execute("INSERT INTO control_selection_pending(intent_id,group_name,member) VALUES(?1,?2,?3)",params![intent.id,mutation.group,mutation.member])?;
            tx.commit()?;
            Ok(intent)
        }).await
    }
}

fn read_selection(connection: &rusqlite::Connection, group: &str) -> Result<SelectionState> {
    let member = connection
        .query_row(
            "SELECT member FROM group_selection WHERE group_name=?1",
            [group],
            |r| r.get(0),
        )
        .optional()?;
    let revision = connection
        .query_row(
            "SELECT revision FROM control_selection_revision WHERE group_name=?1",
            [group],
            |r| r.get::<_, String>(0),
        )
        .optional()?
        .unwrap_or_else(|| "0".into())
        .parse()?;
    Ok(SelectionState { member, revision })
}

/// Join the selection effect to its owner's publication transaction.
pub(super) fn publish_selection(
    tx: &Transaction<'_>,
    intent: &CommitIntent,
    now: i64,
) -> Result<()> {
    let selection = tx
        .query_row(
            "SELECT group_name,member FROM control_selection_pending WHERE intent_id=?1",
            [&intent.id],
            |row| Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?)),
        )
        .optional()?;
    if let Some((group, member)) = selection {
        if let Some(member) = member {
            tx.execute(
                "INSERT INTO group_selection(group_name,member,updated_at) VALUES(?1,?2,?3) ON CONFLICT(group_name) DO UPDATE SET member=excluded.member,updated_at=excluded.updated_at",
                params![group, member, now],
            )?;
        } else {
            tx.execute("DELETE FROM group_selection WHERE group_name=?1", [&group])?;
        }
        if intent.before.get("member") != intent.after.get("member") {
            tx.execute(
                "INSERT INTO control_selection_revision VALUES(?1,?2) ON CONFLICT(group_name) DO UPDATE SET revision=excluded.revision",
                params![group, intent.control_revision.to_string()],
            )?;
        }
        tx.execute(
            "DELETE FROM control_selection_pending WHERE intent_id=?1",
            [&intent.id],
        )?;
    }
    Ok(())
}
