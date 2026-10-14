//! Durable management operations, control intents and an ordered event outbox.
//!
//! All database work shares `Store`'s connection and runs off Tokio workers. An
//! intent records desired state; published revisions advance only after its owner
//! confirms runtime publication. Unresolved event rows block the global frontier.

use crate::store::Store;
use anyhow::{Context, Result, bail};
use rusqlite::{OptionalExtension, Transaction, params};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, fmt};

const RETENTION_SECONDS: i64 = 90 * 24 * 60 * 60;
const MAX_PRUNE_ROWS: usize = 1000;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct ApiError {
    pub code: String,
    pub message: String,
    #[serde(default)]
    pub details: Value,
    pub http_status: u16,
}
impl ApiError {
    pub fn new(code: impl Into<String>, message: impl Into<String>, http_status: u16) -> Self {
        Self {
            code: code.into(),
            message: message.into(),
            details: Value::Null,
            http_status,
        }
    }
    pub fn with_details(mut self, details: Value) -> Self {
        self.details = details;
        self
    }
}
impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {}", self.code, self.message)
    }
}
impl std::error::Error for ApiError {}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OperationStatus {
    Pending,
    Running,
    Succeeded,
    Failed,
}
impl OperationStatus {
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Succeeded | Self::Failed)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Operation {
    pub id: String,
    #[serde(rename = "type")]
    pub operation_type: String,
    pub status: OperationStatus,
    pub phase: String,
    pub actor: String,
    pub request_id: String,
    pub created_at: String,
    pub started_at: Option<String>,
    pub finished_at: Option<String>,
    pub base_generation: u32,
    pub target_generation: Option<u32>,
    pub result: Option<Value>,
    pub error: Option<ApiError>,
}

#[derive(Clone, Debug)]
pub struct NewOperation {
    pub operation_type: String,
    pub actor: String,
    pub credential_revision: Option<String>,
    pub request_id: String,
    pub base_generation: u32,
    pub idempotency_key: Option<String>,
    pub signature: String,
    pub now: i64,
}
#[derive(Clone, Debug)]
pub struct AcceptedOperation {
    pub operation: Operation,
    pub replayed: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Change {
    pub id: String,
    pub time: String,
    pub kind: String,
    pub action: String,
    pub actor: String,
    pub credential_revision: Option<String>,
    pub request_id: Option<String>,
    pub operation_id: Option<String>,
    pub config_generation: u32,
    pub control_revision: String,
    pub target: Value,
    pub before: Value,
    pub after: Value,
    pub outcome: String,
    pub error: Option<ApiError>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ControlMetadata {
    pub config_generation: u32,
    #[serde(with = "decimal")]
    pub control_revision: u64,
    pub event_epoch: String,
    #[serde(with = "decimal")]
    pub published_frontier: u64,
    #[serde(with = "decimal")]
    pub pruned_through: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SelectionState {
    pub member: Option<String>,
    #[serde(with = "decimal")]
    pub revision: u64,
}

#[derive(Clone, Debug)]
pub struct SelectionMutation {
    pub group: String,
    pub member: Option<String>,
    pub expected_generation: u32,
    pub expected_revision: u64,
    pub operation_id: String,
    pub now: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CommitIntent {
    pub id: String,
    pub domain: String,
    pub kind: String,
    pub operation_id: Option<String>,
    pub base_generation: u32,
    pub target_generation: Option<u32>,
    #[serde(with = "decimal")]
    pub control_revision: u64,
    #[serde(with = "decimal")]
    pub change_id: u64,
    pub before: Value,
    pub after: Value,
    pub created_at: String,
}

#[derive(Clone, Debug)]
pub struct NewIntent {
    pub domain: String,
    pub kind: String,
    pub action: String,
    pub operation_id: Option<String>,
    pub expected_generation: u32,
    pub target_generation: Option<u32>,
    pub advance_revision: bool,
    pub actor: String,
    pub credential_revision: Option<String>,
    pub request_id: Option<String>,
    pub target: Value,
    pub before: Value,
    pub after: Value,
    pub event_type: Option<String>,
    pub now: i64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OutboxEvent {
    pub id: String,
    pub event_type: String,
    pub data: Value,
}
#[derive(Clone, Debug)]
pub struct ReplaySnapshot {
    pub pin_id: String,
    pub event_epoch: String,
    pub frontier: u64,
    pub pruned_through: u64,
    pub events: Vec<OutboxEvent>,
    pub through: u64,
    pub complete: bool,
}
#[derive(Clone, Debug)]
pub struct ReplayPage {
    pub events: Vec<OutboxEvent>,
    pub through: u64,
    pub complete: bool,
    pub frontier: u64,
}

#[derive(Clone)]
pub struct ControlStore {
    store: Store,
}

impl ControlStore {
    pub async fn open(store: Store) -> Result<Self> {
        store.with_connection(|connection| {
            // Management intents must reach stable storage before kernel/socket
            // side effects. WAL NORMAL alone permits losing the last committed
            // intent across a machine crash.
            connection.pragma_update(None, "synchronous", "FULL")?;
            let tx = connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            tx.execute_batch("CREATE TABLE IF NOT EXISTS control_schema_version (singleton INTEGER PRIMARY KEY CHECK(singleton=1),version INTEGER NOT NULL)")?;
            match tx.query_row("SELECT version FROM control_schema_version WHERE singleton=1", [], |row|row.get::<_,i64>(0)).optional()? {
                None => { tx.execute("INSERT INTO control_schema_version VALUES(1,2)",[])?; }
                Some(1 | 2) => {}
                Some(version) => bail!("unsupported control SQLite schema version: {version}; expected 2"),
            }
            tx.execute_batch(
                "CREATE TABLE IF NOT EXISTS control_metadata (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1),
                    config_generation INTEGER NOT NULL,
                    control_revision TEXT NOT NULL,
                    allocated_revision TEXT NOT NULL,
                    event_epoch TEXT NOT NULL,
                    published_frontier INTEGER NOT NULL,
                    pruned_through INTEGER NOT NULL
                 );
                 CREATE TABLE IF NOT EXISTS control_operation (
                    id TEXT PRIMARY KEY, actor TEXT NOT NULL, credential_revision TEXT,
                    created_unix INTEGER NOT NULL, finished_unix INTEGER,
                    status TEXT NOT NULL, document TEXT NOT NULL
                 );
                 CREATE INDEX IF NOT EXISTS control_operation_retention ON control_operation(finished_unix);
                 CREATE TABLE IF NOT EXISTS control_idempotency (
                    actor TEXT NOT NULL, idempotency_key TEXT NOT NULL, signature TEXT NOT NULL,
                    operation_id TEXT NOT NULL REFERENCES control_operation(id) ON DELETE CASCADE,
                    PRIMARY KEY(actor,idempotency_key)
                 );
                 CREATE TABLE IF NOT EXISTS control_change (
                    id INTEGER PRIMARY KEY AUTOINCREMENT, created_unix INTEGER NOT NULL,
                    document TEXT NOT NULL
                 );
                 CREATE TABLE IF NOT EXISTS control_outbox (
                    change_id INTEGER PRIMARY KEY REFERENCES control_change(id) ON DELETE CASCADE,
                    state TEXT NOT NULL CHECK(state IN ('pending','ready','suppressed')),
                    event_type TEXT, data TEXT NOT NULL
                 );
                 CREATE INDEX IF NOT EXISTS control_outbox_pending
                    ON control_outbox(change_id) WHERE state='pending';
                 CREATE TABLE IF NOT EXISTS control_intent (
                    id TEXT PRIMARY KEY, domain TEXT NOT NULL, operation_id TEXT,
                    state TEXT NOT NULL CHECK(state IN ('pending','published','failed')),
                    created_unix INTEGER NOT NULL, finished_unix INTEGER, document TEXT NOT NULL
                 );
                 CREATE UNIQUE INDEX IF NOT EXISTS control_intent_domain_pending
                    ON control_intent(domain) WHERE state='pending';
                 CREATE TABLE IF NOT EXISTS control_selection_revision (
                    group_name TEXT PRIMARY KEY, revision TEXT NOT NULL
                 );
                 CREATE TABLE IF NOT EXISTS control_selection_pending (
                    intent_id TEXT PRIMARY KEY REFERENCES control_intent(id),
                    group_name TEXT NOT NULL, member TEXT
                 );
                 CREATE TABLE IF NOT EXISTS control_history_pin (
                    id TEXT PRIMARY KEY, lower_id INTEGER NOT NULL, upper_id INTEGER NOT NULL,
                    expires_unix INTEGER NOT NULL
                 );
                 CREATE TABLE IF NOT EXISTS control_generation_counter (
                    singleton INTEGER PRIMARY KEY CHECK(singleton=1), allocated_generation INTEGER NOT NULL
                 );
                 CREATE TABLE IF NOT EXISTS control_generation_reservation (
                    generation INTEGER PRIMARY KEY, base_generation INTEGER NOT NULL
                 );"
            )?;
            tx.execute(
                "INSERT OR IGNORE INTO control_metadata VALUES(1,1,'0','0',?1,0,0)",
                [random_id("events")],
            )?;
            tx.execute("INSERT OR IGNORE INTO control_generation_counter SELECT 1,MAX(config_generation,COALESCE((SELECT MAX(json_extract(document,'$.target_generation')) FROM control_intent),0)) FROM control_metadata WHERE singleton=1",[])?;
            tx.execute("UPDATE control_schema_version SET version=2 WHERE singleton=1",[])?;
            super::history::migrate_in_transaction(&tx)?;
            tx.commit()?;
            Ok(())
        }).await?;
        Ok(Self { store })
    }

    pub fn store(&self) -> &Store {
        &self.store
    }

    pub async fn metadata(&self) -> Result<ControlMetadata> {
        self.store
            .with_connection(|connection| read_metadata(connection))
            .await
    }

    /// Allocate before any kernel publication. Failed commits permanently spend
    /// their generation so surviving FLOW entries never get a reused identity.
    pub async fn reserve_generation(&self, expected_current: u32) -> Result<u32> {
        self.store.with_connection(move|connection|{
            let tx=connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let metadata=read_metadata(&tx)?;
            if metadata.config_generation!=expected_current{return Err(ApiError::new("generation_conflict","configuration generation changed",409).with_details(json!({"expected":expected_current,"actual":metadata.config_generation})).into());}
            let allocated=tx.query_row("SELECT allocated_generation FROM control_generation_counter WHERE singleton=1",[],|row|row.get::<_,u32>(0))?;
            let generation=allocated.max(metadata.config_generation).checked_add(1).ok_or_else(||ApiError::new("resource_limit","configuration generation exhausted",429))?;
            tx.execute("UPDATE control_generation_counter SET allocated_generation=?1 WHERE singleton=1",[generation])?;
            tx.execute("INSERT INTO control_generation_reservation(generation,base_generation) VALUES(?1,?2)",params![generation,expected_current])?;
            tx.commit()?;Ok(generation)
        }).await
    }

    /// Release an unused token after preparation failure. The allocation high
    /// watermark remains spent, so this generation can never be handed out again.
    pub async fn discard_generation_reservation(&self, generation: u32) -> Result<()> {
        self.store
            .with_connection(move |connection| {
                connection.execute(
                    "DELETE FROM control_generation_reservation WHERE generation=?1",
                    [generation],
                )?;
                Ok(())
            })
            .await
    }

    /// Persist an accepted operation and its idempotency binding atomically.
    /// A replay is returned before resource/version checks performed by callers.
    pub async fn accept_operation(&self, request: NewOperation) -> Result<AcceptedOperation> {
        validate_key(request.idempotency_key.as_deref())?;
        self.store.with_connection(move |connection| {
            let tx = connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            // Principal names survive daemon restarts and credential rotation.
            // A credential revision is audited separately and cannot scope this
            // durable index because auth's HMAC revision may change per process.
            let principal = request.actor.clone();
            if let Some(key) = &request.idempotency_key {
                let existing = tx.query_row(
                    "SELECT operation_id,signature FROM control_idempotency WHERE actor=?1 AND idempotency_key=?2",
                    params![principal, key], |row| Ok((row.get::<_,String>(0)?,row.get::<_,String>(1)?))
                ).optional()?;
                if let Some((id, signature)) = existing {
                    if signature != request.signature {
                        return Err(ApiError::new("idempotency_conflict", "idempotency key was used for a different request", 409).into());
                    }
                    let operation = read_operation(&tx, &id)?.context("idempotency binding has no operation")?;
                    tx.commit()?;
                    return Ok(AcceptedOperation { operation, replayed: true });
                }
            }
            let operation = Operation {
                id: random_id("op"), operation_type: request.operation_type,
                status: OperationStatus::Pending, phase: "queued".into(), actor: request.actor.clone(),
                request_id: request.request_id, created_at: timestamp(request.now)?, started_at: None,
                finished_at: None, base_generation: request.base_generation, target_generation: None,
                result: None, error: None,
            };
            tx.execute("INSERT INTO control_operation(id,actor,credential_revision,created_unix,status,document) VALUES(?1,?2,?3,?4,'pending',?5)",
                params![operation.id, operation.actor, request.credential_revision, request.now, serde_json::to_string(&operation)?])?;
            if let Some(key) = request.idempotency_key {
                tx.execute("INSERT INTO control_idempotency VALUES(?1,?2,?3,?4)", params![principal, key, request.signature, operation.id])?;
            }
            tx.commit()?;
            Ok(AcceptedOperation { operation, replayed: false })
        }).await
    }

    pub async fn operation(&self, id: &str) -> Result<Option<Operation>> {
        let id = id.to_owned();
        self.store
            .with_connection(move |connection| read_operation(connection, &id))
            .await
    }

    /// Lookup a retry before acquiring a new execution-queue slot. Creation must
    /// still use `accept_operation`, whose transaction handles concurrent misses.
    pub async fn replay_operation(
        &self,
        actor: &str,
        key: &str,
        signature: &str,
    ) -> Result<Option<AcceptedOperation>> {
        validate_key(Some(key))?;
        let actor = actor.to_owned();
        let key = key.to_owned();
        let signature = signature.to_owned();
        self.store.with_connection(move |connection| {
            let existing=connection.query_row("SELECT operation_id,signature FROM control_idempotency WHERE actor=?1 AND idempotency_key=?2",params![actor,key],|row|Ok((row.get::<_,String>(0)?,row.get::<_,String>(1)?))).optional()?;
            let Some((id,stored_signature))=existing else{return Ok(None)};
            if stored_signature!=signature {
                return Err(ApiError::new("idempotency_conflict","idempotency key was used for a different request",409).into());
            }
            let operation=read_operation(connection,&id)?.context("idempotency binding has no operation")?;
            Ok(Some(AcceptedOperation{operation,replayed:true}))
        }).await
    }

    pub async fn start_operation(&self, id: &str, phase: &str, now: i64) -> Result<Operation> {
        let id = id.to_owned();
        let phase = phase.to_owned();
        self.store
            .with_connection(move |connection| {
                let tx = connection
                    .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                let mut operation = require_operation(&tx, &id)?;
                if operation.status != OperationStatus::Pending {
                    return Err(ApiError::new(
                        "operation_in_progress",
                        "operation has already started or finished",
                        409,
                    )
                    .into());
                }
                operation.status = OperationStatus::Running;
                operation.phase = phase;
                operation.started_at = Some(timestamp(now)?);
                write_operation(&tx, &operation, None)?;
                tx.commit()?;
                Ok(operation)
            })
            .await
    }

    pub async fn set_phase(&self, id: &str, phase: &str) -> Result<Operation> {
        let id = id.to_owned();
        let phase = phase.to_owned();
        self.store
            .with_connection(move |connection| {
                let tx = connection
                    .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                let mut operation = require_operation(&tx, &id)?;
                if operation.status != OperationStatus::Running {
                    bail!("only a running operation can change phase");
                }
                operation.phase = phase;
                write_operation(&tx, &operation, None)?;
                tx.commit()?;
                Ok(operation)
            })
            .await
    }

    pub async fn finish_operation(
        &self,
        id: &str,
        result: std::result::Result<Value, ApiError>,
        now: i64,
    ) -> Result<Operation> {
        let id = id.to_owned();
        self.store.with_connection(move |connection| {
            let tx=connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            if tx.query_row("SELECT EXISTS(SELECT 1 FROM control_intent WHERE operation_id=?1 AND state='pending')",[&id],|r|r.get::<_,bool>(0))? {
                return Err(ApiError::new("not_ready", "operation has an unresolved publication intent",503).into());
            }
            let operation=finish_operation_in_transaction(&tx,&id,result,now)?;
            advance_frontier(&tx)?; tx.commit()?; Ok(operation)
        }).await
    }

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

    pub async fn prepare_intent(&self, request: NewIntent) -> Result<CommitIntent> {
        self.prepare_intent_with(request, |_| Ok(()))
            .await
            .map(|(intent, ())| intent)
    }

    /// Fast fence check for diagnostics and no-op paths. Actual state mutations
    /// must still prepare their intent transactionally to close the later race.
    pub async fn ensure_domain_ready(&self, domain: &str) -> Result<()> {
        let domain = domain.to_owned();
        self.store.with_connection(move|connection|{
            let blocked=connection.query_row("SELECT EXISTS(SELECT 1 FROM control_intent WHERE state='pending' AND (domain=?1 OR domain='config' OR ?1='config'))",[domain],|row|row.get::<_,bool>(0))?;
            if blocked{return Err(ApiError::new("not_ready","control domain has an unresolved publication intent",503).into());}
            Ok(())
        }).await
    }

    pub async fn prepare_intent_with<T, F>(
        &self,
        request: NewIntent,
        effect: F,
    ) -> Result<(CommitIntent, T)>
    where
        T: Send + 'static,
        F: FnOnce(&Transaction<'_>) -> Result<T> + Send + 'static,
    {
        self.store
            .with_connection(move |connection| {
                let tx = connection
                    .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                let intent = prepare_intent_in_transaction(&tx, &request)?;
                let value = effect(&tx)?;
                tx.commit()?;
                Ok((intent, value))
            })
            .await
    }

    /// Call only after the responsible runtime owner has confirmed publication.
    pub async fn publish_intent(
        &self,
        id: &str,
        result: Value,
        now: i64,
    ) -> Result<Option<Operation>> {
        self.publish_intent_with(id, result, now, |_| Ok(())).await
    }

    /// Durable cleanup joins the revision, operation, audit and ready barrier.
    pub async fn publish_intent_with<F>(
        &self,
        id: &str,
        result: Value,
        now: i64,
        effect: F,
    ) -> Result<Option<Operation>>
    where
        F: FnOnce(&Transaction<'_>) -> Result<()> + Send + 'static,
    {
        let id = id.to_owned();
        self.store.with_connection(move |connection| {
            let tx=connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let intent=require_pending_intent(&tx,&id)?;
            let generation=intent.target_generation.unwrap_or(intent.base_generation);
            if intent.target_generation.is_some() {
                let current=read_metadata(&tx)?.config_generation;
                if current != intent.base_generation {
                    return Err(ApiError::new("generation_conflict","configuration changed before publication confirmation",409).into());
                }
                tx.execute("UPDATE control_metadata SET config_generation=?1 WHERE singleton=1",[generation])?;
                tx.execute("DELETE FROM control_generation_reservation WHERE base_generation<?1",[generation])?;
            }
            let current=read_metadata(&tx)?.control_revision;
            if intent.control_revision > current { tx.execute("UPDATE control_metadata SET control_revision=?1 WHERE singleton=1",[intent.control_revision.to_string()])?; }
            let selection=tx.query_row("SELECT group_name,member FROM control_selection_pending WHERE intent_id=?1",[&id],|r|Ok((r.get::<_,String>(0)?,r.get::<_,Option<String>>(1)?))).optional()?;
            if let Some((group,member))=selection {
                if let Some(member)=member { tx.execute("INSERT INTO group_selection(group_name,member,updated_at) VALUES(?1,?2,?3) ON CONFLICT(group_name) DO UPDATE SET member=excluded.member,updated_at=excluded.updated_at",params![group,member,now])?; }
                else { tx.execute("DELETE FROM group_selection WHERE group_name=?1",[&group])?; }
                if intent.before.get("member") != intent.after.get("member") {
                    tx.execute("INSERT INTO control_selection_revision VALUES(?1,?2) ON CONFLICT(group_name) DO UPDATE SET revision=excluded.revision",params![group,intent.control_revision.to_string()])?;
                }
                tx.execute("DELETE FROM control_selection_pending WHERE intent_id=?1",[&id])?;
            }
            effect(&tx)?;
            tx.execute("UPDATE control_intent SET state='published',finished_unix=?2 WHERE id=?1",params![id,now])?;
            resolve_intent_change(&tx,&intent,"applied",None)?;
            let operation=if let Some(op_id)=intent.operation_id {
                let mut operation=require_operation(&tx,&op_id)?; operation.target_generation=intent.target_generation;
                write_operation(&tx,&operation,None)?;
                Some(finish_operation_in_transaction(&tx,&op_id,Ok(result),now)?)
            } else {None};
            advance_frontier(&tx)?;tx.commit()?;Ok(operation)
        }).await
    }

    /// The owner must undo any persisted desired-state effect before this call,
    /// preferably using `fail_intent_with` to include that rollback atomically.
    pub async fn fail_intent(
        &self,
        id: &str,
        error: ApiError,
        now: i64,
    ) -> Result<Option<Operation>> {
        self.fail_intent_with(id, error, now, |_| Ok(())).await
    }
    pub async fn fail_intent_with<F>(
        &self,
        id: &str,
        error: ApiError,
        now: i64,
        rollback: F,
    ) -> Result<Option<Operation>>
    where
        F: FnOnce(&Transaction<'_>) -> Result<()> + Send + 'static,
    {
        let id = id.to_owned();
        self.store
            .with_connection(move |connection| {
                let tx = connection
                    .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                let intent = require_pending_intent(&tx, &id)?;
                rollback(&tx)?;
                tx.execute(
                    "DELETE FROM control_selection_pending WHERE intent_id=?1",
                    [&id],
                )?;
                tx.execute(
                    "UPDATE control_intent SET state='failed',finished_unix=?2 WHERE id=?1",
                    params![id, now],
                )?;
                resolve_intent_change(&tx, &intent, "failed", Some(error.clone()))?;
                let operation = if let Some(op_id) = intent.operation_id {
                    Some(finish_operation_in_transaction(
                        &tx,
                        &op_id,
                        Err(error),
                        now,
                    )?)
                } else {
                    None
                };
                advance_frontier(&tx)?;
                tx.commit()?;
                Ok(operation)
            })
            .await
    }

    pub async fn pending_intents(&self) -> Result<Vec<CommitIntent>> {
        self.store.with_connection(|connection| {
            let mut statement=connection.prepare("SELECT document FROM control_intent WHERE state='pending' ORDER BY created_unix,id")?;
            let rows=statement.query_map([],|r|r.get::<_,String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
            rows.into_iter().map(|document|Ok(serde_json::from_str(&document)?)).collect()
        }).await
    }

    /// Unowned tasks are interrupted on restart. Recoverable intents remain
    /// fenced until their corresponding runtime owner confirms or rolls back.
    pub async fn recover_interrupted(&self, now: i64) -> Result<Vec<Operation>> {
        self.store.with_connection(move |connection| {
            let tx=connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            let ids={ let mut statement=tx.prepare("SELECT id FROM control_operation WHERE status IN ('pending','running') AND NOT EXISTS(SELECT 1 FROM control_intent WHERE operation_id=control_operation.id AND state='pending')")?;
                statement.query_map([],|r|r.get::<_,String>(0))?.collect::<rusqlite::Result<Vec<_>>>()? };
            let mut operations=Vec::new();
            for id in ids {operations.push(finish_operation_in_transaction(&tx,&id,Err(ApiError::new("interrupted","daemon stopped before operation completion",503).with_details(json!({"confirmed_effects":[],"unknown_effects":["operation completion"]}))),now)?);}
            advance_frontier(&tx)?;tx.commit()?;Ok(operations)
        }).await
    }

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

    pub async fn changes(
        &self,
        after: u64,
        through: Option<u64>,
        limit: usize,
    ) -> Result<Vec<Change>> {
        if !(1..=1000).contains(&limit) {
            return Err(ApiError::new("invalid_argument", "limit must be 1..1000", 400).into());
        }
        self.store.with_connection(move|connection|{
            let tx=connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;let metadata=read_metadata(&tx)?;check_event_range(&metadata,after)?;
            let through=through.unwrap_or(metadata.published_frontier).min(metadata.published_frontier);
            let mut statement=tx.prepare("SELECT document FROM control_change WHERE id>?1 AND id<=?2 ORDER BY id LIMIT ?3")?;
            let documents=statement.query_map(params![to_sql_id(after)?,to_sql_id(through)?,limit],|r|r.get::<_,String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?;
            documents.into_iter().map(|document|Ok(serde_json::from_str(&document)?)).collect()
        }).await
    }

    pub async fn append_change(
        &self,
        request: NewIntent,
        outcome: &str,
        error: Option<ApiError>,
    ) -> Result<Change> {
        let outcome = outcome.to_owned();
        self.store
            .with_connection(move |connection| {
                let tx = connection
                    .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
                let metadata = read_metadata(&tx)?;
                let change = insert_change(
                    &tx,
                    &request,
                    metadata.control_revision,
                    &outcome,
                    error,
                    true,
                )?;
                advance_frontier(&tx)?;
                tx.commit()?;
                Ok(change)
            })
            .await
    }

    /// Bounded retention work. Pending intents and outbox items are never pruned;
    /// active replay/list pins protect their complete remaining range.
    pub async fn prune(&self, now: i64) -> Result<usize> {
        let cutoff = now
            .checked_sub(RETENTION_SECONDS)
            .context("retention timestamp underflow")?;
        self.store.with_connection(move|connection|{
            let tx=connection.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
            tx.execute("DELETE FROM control_history_pin WHERE expires_unix<=?1",[now])?;
            let metadata=read_metadata(&tx)?;
            let pin_lower=tx.query_row("SELECT MIN(lower_id) FROM control_history_pin",[],|r|r.get::<_,Option<i64>>(0))?;
            let upper=pin_lower.map_or(metadata.published_frontier,|lower|metadata.published_frontier.min(lower as u64));
            let candidates={let mut statement=tx.prepare("SELECT id,created_unix FROM control_change WHERE id>?1 AND id<=?2 ORDER BY id LIMIT ?3")?;
                statement.query_map(params![to_sql_id(metadata.pruned_through)?,to_sql_id(upper)?,MAX_PRUNE_ROWS],|r|Ok((r.get::<_,i64>(0)?,r.get::<_,i64>(1)?)))?.collect::<rusqlite::Result<Vec<_>>>()?};
            let mut last=metadata.pruned_through;let mut count=0;
            for (id,created) in candidates {if created>=cutoff{break;}last=id as u64;count+=1;}
            if last>metadata.pruned_through {
                tx.execute("DELETE FROM control_outbox WHERE change_id<=?1",[to_sql_id(last)?])?;
                tx.execute("DELETE FROM control_change WHERE id<=?1",[to_sql_id(last)?])?;
                tx.execute("UPDATE control_metadata SET pruned_through=?1 WHERE singleton=1",[to_sql_id(last)?])?;
            }
            let operation_ids={let mut statement=tx.prepare("SELECT id FROM control_operation WHERE finished_unix<?1 AND NOT EXISTS(SELECT 1 FROM control_intent WHERE operation_id=control_operation.id AND state='pending') LIMIT ?2")?;
                statement.query_map(params![cutoff,MAX_PRUNE_ROWS],|r|r.get::<_,String>(0))?.collect::<rusqlite::Result<Vec<_>>>()?};
            for id in operation_ids {tx.execute("DELETE FROM control_idempotency WHERE operation_id=?1",[&id])?;tx.execute("DELETE FROM control_operation WHERE id=?1",[id])?;count+=1;}
            tx.execute("DELETE FROM control_intent WHERE id IN (SELECT id FROM control_intent WHERE state!='pending' AND finished_unix<?1 LIMIT ?2)",params![cutoff,MAX_PRUNE_ROWS])?;
            tx.commit()?;Ok(count)
        }).await
    }
}

/// Shared by DHCP's owner transaction, so its guard and control audit cannot
/// commit independently. The caller must commit before publishing runtime state.
pub fn prepare_intent_in_transaction(
    tx: &Transaction<'_>,
    request: &NewIntent,
) -> Result<CommitIntent> {
    let metadata = read_metadata(tx)?;
    if metadata.config_generation != request.expected_generation {
        return Err(ApiError::new(
            "generation_conflict",
            "configuration generation changed",
            409,
        )
        .with_details(
            json!({"expected":request.expected_generation,"actual":metadata.config_generation}),
        )
        .into());
    }
    if let Some(target) = request.target_generation {
        let reserved_base = tx
            .query_row(
                "SELECT base_generation FROM control_generation_reservation WHERE generation=?1",
                [target],
                |row| row.get::<_, u32>(0),
            )
            .optional()?;
        if target <= metadata.config_generation
            || reserved_base != Some(request.expected_generation)
        {
            return Err(ApiError::new(
                "generation_conflict",
                "target generation was not reserved for this configuration base",
                409,
            )
            .into());
        }
        tx.execute(
            "DELETE FROM control_generation_reservation WHERE generation=?1",
            [target],
        )?;
    }
    let blocked=tx.query_row("SELECT EXISTS(SELECT 1 FROM control_intent WHERE state='pending' AND (domain=?1 OR domain='config' OR ?1='config'))",[&request.domain],|r|r.get::<_,bool>(0))?;
    if blocked {
        return Err(ApiError::new(
            "not_ready",
            "control domain has an unresolved publication intent",
            503,
        )
        .into());
    }
    if let Some(operation_id) = &request.operation_id {
        let operation = require_operation(tx, operation_id)?;
        if operation.status.is_terminal() {
            return Err(
                ApiError::new("operation_in_progress", "operation already finished", 409).into(),
            );
        }
        if tx.query_row(
            "SELECT EXISTS(SELECT 1 FROM control_intent WHERE operation_id=?1 AND state='pending')",
            [operation_id],
            |r| r.get::<_, bool>(0),
        )? {
            return Err(ApiError::new(
                "not_ready",
                "operation already owns an unresolved intent",
                503,
            )
            .into());
        }
    }
    let allocated: u64 = tx
        .query_row(
            "SELECT allocated_revision FROM control_metadata WHERE singleton=1",
            [],
            |r| r.get::<_, String>(0),
        )?
        .parse()?;
    let revision = if request.advance_revision {
        allocated
            .checked_add(1)
            .context("control revision exhausted")?
    } else {
        metadata.control_revision
    };
    if request.advance_revision {
        tx.execute(
            "UPDATE control_metadata SET allocated_revision=?1 WHERE singleton=1",
            [revision.to_string()],
        )?;
    }
    let change = insert_change(tx, request, revision, "pending", None, false)?;
    let intent = CommitIntent {
        id: random_id("intent"),
        domain: request.domain.clone(),
        kind: request.kind.clone(),
        operation_id: request.operation_id.clone(),
        base_generation: request.expected_generation,
        target_generation: request.target_generation,
        control_revision: revision,
        change_id: change.id.parse()?,
        before: request.before.clone(),
        after: request.after.clone(),
        created_at: timestamp(request.now)?,
    };
    tx.execute("INSERT INTO control_intent(id,domain,operation_id,state,created_unix,document) VALUES(?1,?2,?3,'pending',?4,?5)",params![intent.id,intent.domain,intent.operation_id,request.now,serde_json::to_string(&intent)?])?;
    Ok(intent)
}

fn read_metadata(connection: &rusqlite::Connection) -> Result<ControlMetadata> {
    let (generation,revision,epoch,frontier,pruned)=connection.query_row("SELECT config_generation,control_revision,event_epoch,published_frontier,pruned_through FROM control_metadata WHERE singleton=1",[],|r|Ok((r.get::<_,u32>(0)?,r.get::<_,String>(1)?,r.get::<_,String>(2)?,r.get::<_,i64>(3)?,r.get::<_,i64>(4)?)))?;
    Ok(ControlMetadata {
        config_generation: generation,
        control_revision: revision.parse()?,
        event_epoch: epoch,
        published_frontier: frontier.try_into()?,
        pruned_through: pruned.try_into()?,
    })
}
fn read_operation(connection: &rusqlite::Connection, id: &str) -> Result<Option<Operation>> {
    connection
        .query_row(
            "SELECT document FROM control_operation WHERE id=?1",
            [id],
            |r| r.get::<_, String>(0),
        )
        .optional()?
        .map(|document| Ok(serde_json::from_str(&document)?))
        .transpose()
}
fn require_operation(connection: &rusqlite::Connection, id: &str) -> Result<Operation> {
    read_operation(connection, id)?
        .ok_or_else(|| ApiError::new("not_found", "operation not found", 404).into())
}
fn write_operation(
    tx: &Transaction<'_>,
    operation: &Operation,
    finished_unix: Option<i64>,
) -> Result<()> {
    let status = match operation.status {
        OperationStatus::Pending => "pending",
        OperationStatus::Running => "running",
        OperationStatus::Succeeded => "succeeded",
        OperationStatus::Failed => "failed",
    };
    tx.execute("UPDATE control_operation SET status=?2,finished_unix=COALESCE(?3,finished_unix),document=?4 WHERE id=?1",params![operation.id,status,finished_unix,serde_json::to_string(operation)?])?;
    Ok(())
}
fn finish_operation_in_transaction(
    tx: &Transaction<'_>,
    id: &str,
    result: std::result::Result<Value, ApiError>,
    now: i64,
) -> Result<Operation> {
    let mut operation = require_operation(tx, id)?;
    if operation.status.is_terminal() {
        return Err(
            ApiError::new("operation_in_progress", "operation already finished", 409).into(),
        );
    }
    match result {
        Ok(result) => {
            operation.status = OperationStatus::Succeeded;
            operation.result = Some(result);
        }
        Err(error) => {
            operation.status = OperationStatus::Failed;
            operation.result = error.details.get("partial_result").cloned();
            operation.error = Some(error);
        }
    }
    operation.phase = "done".into();
    operation.finished_at = Some(timestamp(now)?);
    write_operation(tx, &operation, Some(now))?;
    let metadata = read_metadata(tx)?;
    let credential_revision = tx.query_row(
        "SELECT credential_revision FROM control_operation WHERE id=?1",
        [id],
        |r| r.get(0),
    )?;
    insert_change(
        tx,
        &NewIntent {
            domain: "operation".into(),
            kind: "operation".into(),
            action: "operation.finished".into(),
            operation_id: Some(id.to_owned()),
            expected_generation: metadata.config_generation,
            target_generation: None,
            advance_revision: false,
            actor: operation.actor.clone(),
            credential_revision,
            request_id: Some(operation.request_id.clone()),
            target: json!({"operation_id":id}),
            before: Value::Null,
            after: json!({"status":operation.status}),
            event_type: Some("operation.finished".into()),
            now,
        },
        metadata.control_revision,
        if operation.status == OperationStatus::Succeeded {
            "applied"
        } else {
            "failed"
        },
        operation.error.clone(),
        true,
    )?;
    Ok(operation)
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
fn require_pending_intent(connection: &rusqlite::Connection, id: &str) -> Result<CommitIntent> {
    let row = connection
        .query_row(
            "SELECT state,document FROM control_intent WHERE id=?1",
            [id],
            |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)),
        )
        .optional()?;
    let (state, document) =
        row.ok_or_else(|| ApiError::new("not_found", "intent not found", 404))?;
    if state != "pending" {
        return Err(
            ApiError::new("operation_in_progress", "intent is already resolved", 409).into(),
        );
    }
    Ok(serde_json::from_str(&document)?)
}
fn insert_change(
    tx: &Transaction<'_>,
    request: &NewIntent,
    revision: u64,
    outcome: &str,
    error: Option<ApiError>,
    ready: bool,
) -> Result<Change> {
    let mut change = Change {
        id: String::new(),
        time: timestamp(request.now)?,
        kind: request.kind.clone(),
        action: request.action.clone(),
        actor: request.actor.clone(),
        credential_revision: request.credential_revision.clone(),
        request_id: request.request_id.clone(),
        operation_id: request.operation_id.clone(),
        config_generation: request
            .target_generation
            .unwrap_or(request.expected_generation),
        control_revision: revision.to_string(),
        target: request.target.clone(),
        before: request.before.clone(),
        after: request.after.clone(),
        outcome: outcome.to_owned(),
        error,
    };
    tx.execute(
        "INSERT INTO control_change(created_unix,document) VALUES(?1,'')",
        [request.now],
    )?;
    change.id = tx.last_insert_rowid().to_string();
    tx.execute(
        "UPDATE control_change SET document=?2 WHERE id=?1",
        params![change.id, serde_json::to_string(&change)?],
    )?;
    let state = if ready {
        if request.event_type.is_some() {
            "ready"
        } else {
            "suppressed"
        }
    } else {
        "pending"
    };
    tx.execute(
        "INSERT INTO control_outbox VALUES(?1,?2,?3,?4)",
        params![
            change.id,
            state,
            request.event_type,
            serde_json::to_string(&event_data(&change))?
        ],
    )?;
    Ok(change)
}
fn event_data(change: &Change) -> Value {
    json!({"change_id":change.id,"operation_id":change.operation_id,"config_generation":change.config_generation,"control_revision":change.control_revision,"target":change.target,"after":change.after,"outcome":change.outcome,"error":change.error,"time":change.time})
}
fn resolve_intent_change(
    tx: &Transaction<'_>,
    intent: &CommitIntent,
    outcome: &str,
    error: Option<ApiError>,
) -> Result<()> {
    let document = tx.query_row(
        "SELECT document FROM control_change WHERE id=?1",
        [to_sql_id(intent.change_id)?],
        |r| r.get::<_, String>(0),
    )?;
    let mut change: Change = serde_json::from_str(&document)?;
    change.outcome = outcome.to_owned();
    change.error = error;
    if outcome == "failed" {
        let metadata = read_metadata(tx)?;
        change.config_generation = metadata.config_generation;
        change.control_revision = metadata.control_revision.to_string();
    }
    tx.execute(
        "UPDATE control_change SET document=?2 WHERE id=?1",
        params![
            to_sql_id(intent.change_id)?,
            serde_json::to_string(&change)?
        ],
    )?;
    tx.execute("UPDATE control_outbox SET state=CASE WHEN event_type IS NULL THEN 'suppressed' ELSE 'ready' END,data=?2 WHERE change_id=?1",params![to_sql_id(intent.change_id)?,serde_json::to_string(&event_data(&change))?])?;
    Ok(())
}
fn advance_frontier(tx: &Transaction<'_>) -> Result<()> {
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
fn check_event_range(metadata: &ControlMetadata, last: u64) -> Result<()> {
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
            params![to_sql_id(last)?, to_sql_id(frontier)?, limit + 1],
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
                        id: format!("{}:{id}", metadata.event_epoch),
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
fn timestamp(now: i64) -> Result<String> {
    Ok(chrono::DateTime::from_timestamp(now, 0)
        .context("timestamp outside supported UTC range")?
        .to_rfc3339_opts(chrono::SecondsFormat::Secs, true))
}
fn random_id(prefix: &str) -> String {
    format!("{prefix}_{:032x}", rand::random::<u128>())
}
fn to_sql_id(id: u64) -> Result<i64> {
    id.try_into()
        .context("sequence exceeds SQLite integer range")
}
fn validate_key(key: Option<&str>) -> Result<()> {
    if key.is_some_and(|key| {
        key.is_empty() || key.len() > 128 || !key.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
    }) {
        return Err(ApiError::new(
            "invalid_argument",
            "Idempotency-Key must contain 1..128 visible ASCII characters",
            400,
        )
        .into());
    }
    Ok(())
}

/// Hashes a semantic request representation. `wait` and request IDs are excluded;
/// object key order and query order are canonical, while array order is retained.
pub fn canonical_request_signature(
    method: &str,
    path: &str,
    query: &[(String, String)],
    body: &Value,
) -> String {
    let mut query = query
        .iter()
        .filter(|(key, _)| key != "wait")
        .cloned()
        .collect::<Vec<_>>();
    query.sort();
    let canonical = json!({"method":method.to_ascii_uppercase(),"path":path,"query":query,"body":canonical_json(body)});
    format!(
        "{:x}",
        Sha256::digest(
            serde_json::to_vec(&canonical).expect("JSON value serialization cannot fail")
        )
    )
}
fn canonical_json(value: &Value) -> Value {
    match value {
        Value::Object(object) => Value::Object(
            object
                .iter()
                .map(|(key, value)| (key.clone(), canonical_json(value)))
                .collect::<BTreeMap<_, _>>()
                .into_iter()
                .collect(),
        ),
        Value::Array(array) => Value::Array(array.iter().map(canonical_json).collect()),
        _ => value.clone(),
    }
}
mod decimal {
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(value: &u64, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&value.to_string())
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<u64, D::Error> {
        String::deserialize(deserializer)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn memory() -> ControlStore {
        ControlStore::open(Store::open(":memory:").await.unwrap())
            .await
            .unwrap()
    }
    fn operation(key: Option<&str>, now: i64) -> NewOperation {
        NewOperation {
            operation_type: "selection.set".into(),
            actor: "api:admin".into(),
            credential_revision: Some("cred_1".into()),
            request_id: "req_1".into(),
            base_generation: 1,
            idempotency_key: key.map(str::to_owned),
            signature: "signature".into(),
            now,
        }
    }
    async fn pending(store: &ControlStore, key: Option<&str>, now: i64) -> Operation {
        let op = store
            .accept_operation(operation(key, now))
            .await
            .unwrap()
            .operation;
        store
            .start_operation(&op.id, "committing", now)
            .await
            .unwrap()
    }
    fn intent(domain: &str, now: i64) -> NewIntent {
        NewIntent {
            domain: domain.into(),
            kind: "host".into(),
            action: "host.reconciled".into(),
            operation_id: None,
            expected_generation: 1,
            target_generation: None,
            advance_revision: true,
            actor: "system:test".into(),
            credential_revision: None,
            request_id: None,
            target: json!({"host":"test"}),
            before: json!({"in_sync":false}),
            after: json!({"in_sync":true}),
            event_type: Some("host.reconciled".into()),
            now,
        }
    }
    fn code(error: anyhow::Error) -> String {
        error.downcast_ref::<ApiError>().unwrap().code.clone()
    }

    #[test]
    fn canonical_signature_ignores_wait_and_object_order() {
        let a = canonical_request_signature(
            "post",
            "/api/v1/config/reload",
            &[("wait".into(), "30".into()), ("a".into(), "b".into())],
            &json!({"z":1,"a":{"b":2,"a":3}}),
        );
        let b = canonical_request_signature(
            "POST",
            "/api/v1/config/reload",
            &[("a".into(), "b".into())],
            &json!({"a":{"a":3,"b":2},"z":1}),
        );
        assert_eq!(a, b);
        assert_eq!(a.len(), 64);
        assert_ne!(
            a,
            canonical_request_signature("DELETE", "/api/v1/config/reload", &[], &Value::Null)
        );
    }

    #[tokio::test]
    async fn atomic_concurrent_idempotency_has_one_operation() {
        let store = memory().await;
        let mut tasks = Vec::new();
        for _ in 0..32 {
            let store = store.clone();
            tasks.push(tokio::spawn(async move {
                store
                    .accept_operation(operation(Some("key"), 100))
                    .await
                    .unwrap()
            }));
        }
        let mut ids = std::collections::HashSet::new();
        let mut new = 0;
        for task in tasks {
            let result = task.await.unwrap();
            ids.insert(result.operation.id);
            new += usize::from(!result.replayed);
        }
        assert_eq!(ids.len(), 1);
        assert_eq!(new, 1);
    }

    #[tokio::test]
    async fn idempotency_is_actor_scoped_and_signatures_conflict() {
        let store = memory().await;
        let original = store
            .accept_operation(operation(Some("key"), 100))
            .await
            .unwrap();
        let mut conflicting = operation(Some("key"), 101);
        conflicting.signature = "other".into();
        assert_eq!(
            code(store.accept_operation(conflicting).await.unwrap_err()),
            "idempotency_conflict"
        );
        let mut other = operation(Some("key"), 101);
        other.actor = "api:reader".into();
        assert_ne!(
            store.accept_operation(other).await.unwrap().operation.id,
            original.operation.id
        );
    }

    #[tokio::test]
    async fn idempotency_replays_terminal_failure_before_resource_checks() {
        let store = memory().await;
        let op = pending(&store, Some("key"), 100).await;
        let completed = store
            .finish_operation(
                &op.id,
                Err(ApiError::new("not_found", "old session disappeared", 404)),
                101,
            )
            .await
            .unwrap();
        let replay = store
            .accept_operation(operation(Some("key"), 102))
            .await
            .unwrap();
        assert!(replay.replayed);
        assert_eq!(replay.operation, completed);
    }

    #[tokio::test]
    async fn fast_retry_lookup_needs_no_execution_slot_and_preserves_conflicts() {
        let store = memory().await;
        assert!(
            store
                .replay_operation("api:admin", "key", "signature")
                .await
                .unwrap()
                .is_none()
        );
        let first = store
            .accept_operation(operation(Some("key"), 100))
            .await
            .unwrap();
        let replay = store
            .replay_operation("api:admin", "key", "signature")
            .await
            .unwrap()
            .unwrap();
        assert!(replay.replayed);
        assert_eq!(replay.operation.id, first.operation.id);
        assert_eq!(
            code(
                store
                    .replay_operation("api:admin", "key", "different")
                    .await
                    .unwrap_err()
            ),
            "idempotency_conflict"
        );
        assert!(
            store
                .replay_operation("api:other", "key", "signature")
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn operations_enforce_terminal_state_and_final_timestamps() {
        let store = memory().await;
        let op = pending(&store, None, 100).await;
        assert!(
            store
                .start_operation(&op.id, "executing", 101)
                .await
                .is_err()
        );
        let finished = store
            .finish_operation(&op.id, Ok(json!({"done":true})), 102)
            .await
            .unwrap();
        assert_eq!(finished.status, OperationStatus::Succeeded);
        assert_eq!(
            finished.finished_at.as_deref(),
            Some("1970-01-01T00:01:42Z")
        );
        assert!(store.set_phase(&op.id, "executing").await.is_err());
        assert!(
            store
                .finish_operation(&op.id, Ok(Value::Null), 103)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn invalid_key_does_not_create_operation() {
        let store = memory().await;
        for key in ["", "with space", "nonasciié", "\n"] {
            assert_eq!(
                code(
                    store
                        .accept_operation(operation(Some(key), 100))
                        .await
                        .unwrap_err()
                ),
                "invalid_argument"
            );
        }
        assert!(
            store
                .accept_operation(operation(Some(&"a".repeat(129)), 100))
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn selections_publish_revision_audit_and_outbox_together() {
        let store = memory().await;
        let op = pending(&store, None, 100).await;
        let intent = store
            .prepare_selection(SelectionMutation {
                group: "proxy".into(),
                member: Some("hk".into()),
                expected_generation: 1,
                expected_revision: 0,
                operation_id: op.id.clone(),
                now: 101,
            })
            .await
            .unwrap();
        assert_eq!(
            store.selection("proxy").await.unwrap(),
            SelectionState {
                member: None,
                revision: 0
            }
        );
        assert_eq!(store.metadata().await.unwrap().control_revision, 0);
        assert_eq!(store.metadata().await.unwrap().published_frontier, 0);
        assert!(store.events_after(0, vec![]).await.unwrap().is_empty());
        let completed = store
            .publish_intent(&intent.id, json!({"selected":"hk"}), 102)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(completed.status, OperationStatus::Succeeded);
        assert_eq!(
            store.selection("proxy").await.unwrap(),
            SelectionState {
                member: Some("hk".into()),
                revision: 1
            }
        );
        assert_eq!(store.metadata().await.unwrap().control_revision, 1);
        let events = store.events_after(0, vec![]).await.unwrap();
        assert_eq!(events.len(), 2);
        assert_eq!(events[0].event_type, "selection.changed");
        assert_eq!(events[0].data["outcome"], "applied");
    }

    #[tokio::test]
    async fn same_control_domain_is_fenced_but_unrelated_domains_progress() {
        let store = memory().await;
        let first = store.prepare_intent(intent("host:nft", 100)).await.unwrap();
        assert_eq!(
            code(store.ensure_domain_ready("host:nft").await.unwrap_err()),
            "not_ready"
        );
        assert_eq!(
            code(store.ensure_domain_ready("config").await.unwrap_err()),
            "not_ready"
        );
        store.ensure_domain_ready("selection:other").await.unwrap();
        assert_eq!(
            code(
                store
                    .prepare_intent(intent("host:nft", 101))
                    .await
                    .unwrap_err()
            ),
            "not_ready"
        );
        let second = store
            .prepare_intent(intent("selection:other", 101))
            .await
            .unwrap();
        store
            .publish_intent(&second.id, Value::Null, 102)
            .await
            .unwrap();
        assert_eq!(store.metadata().await.unwrap().control_revision, 2);
        assert_eq!(store.metadata().await.unwrap().published_frontier, 0);
        assert!(store.events_after(0, vec![]).await.unwrap().is_empty());
        store
            .publish_intent(&first.id, Value::Null, 103)
            .await
            .unwrap();
        assert_eq!(store.metadata().await.unwrap().control_revision, 2);
        assert_eq!(store.metadata().await.unwrap().published_frontier, 2);
        let events = store.events_after(0, vec![]).await.unwrap();
        assert!(events[0].id.ends_with(":1"));
        assert!(events[1].id.ends_with(":2"));
    }

    #[tokio::test]
    async fn failed_intent_unblocks_frontier_without_publishing_selection() {
        let store = memory().await;
        let op = pending(&store, None, 100).await;
        let intent = store
            .prepare_selection(SelectionMutation {
                group: "proxy".into(),
                member: Some("hk".into()),
                expected_generation: 1,
                expected_revision: 0,
                operation_id: op.id,
                now: 101,
            })
            .await
            .unwrap();
        store
            .fail_intent(
                &intent.id,
                ApiError::new("dependency_unavailable", "publication failed", 503),
                102,
            )
            .await
            .unwrap();
        assert_eq!(store.selection("proxy").await.unwrap().member, None);
        assert_eq!(store.metadata().await.unwrap().control_revision, 0);
        assert_eq!(
            store.events_after(0, vec![]).await.unwrap()[0].data["outcome"],
            "failed"
        );
        let next = store
            .prepare_intent(intent_for_selection(103))
            .await
            .unwrap();
        assert_eq!(next.control_revision, 2);
    }
    fn intent_for_selection(now: i64) -> NewIntent {
        intent("selection:proxy", now)
    }

    #[tokio::test]
    async fn selection_cas_and_delete_preserve_nonreused_revision() {
        let store = memory().await;
        let op = pending(&store, None, 100).await;
        let first = store
            .prepare_selection(SelectionMutation {
                group: "proxy".into(),
                member: Some("hk".into()),
                expected_generation: 1,
                expected_revision: 0,
                operation_id: op.id,
                now: 101,
            })
            .await
            .unwrap();
        store
            .publish_intent(&first.id, Value::Null, 102)
            .await
            .unwrap();
        let op = pending(&store, None, 103).await;
        let request = SelectionMutation {
            group: "proxy".into(),
            member: None,
            expected_generation: 1,
            expected_revision: 0,
            operation_id: op.id.clone(),
            now: 104,
        };
        assert_eq!(
            code(store.prepare_selection(request.clone()).await.unwrap_err()),
            "selection_conflict"
        );
        let deleted = store
            .prepare_selection(SelectionMutation {
                expected_revision: 1,
                ..request
            })
            .await
            .unwrap();
        store
            .publish_intent(&deleted.id, Value::Null, 105)
            .await
            .unwrap();
        assert_eq!(
            store.selection("proxy").await.unwrap(),
            SelectionState {
                member: None,
                revision: 2
            }
        );
        assert!(store.store().load_selections().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn selection_noop_does_not_advance_group_or_global_revision() {
        let store = memory().await;
        let other = store
            .prepare_intent(intent("host:other", 100))
            .await
            .unwrap();
        store
            .publish_intent(&other.id, Value::Null, 101)
            .await
            .unwrap();
        let op = pending(&store, None, 102).await;
        let noop = store
            .prepare_selection(SelectionMutation {
                group: "proxy".into(),
                member: None,
                expected_generation: 1,
                expected_revision: 0,
                operation_id: op.id,
                now: 103,
            })
            .await
            .unwrap();
        store
            .publish_intent(&noop.id, Value::Null, 104)
            .await
            .unwrap();
        assert_eq!(store.metadata().await.unwrap().control_revision, 1);
        assert_eq!(store.selection("proxy").await.unwrap().revision, 0);
    }

    #[tokio::test]
    async fn transaction_effect_failure_leaves_no_intent_revision_or_audit() {
        let store = memory().await;
        assert!(
            store
                .prepare_intent_with(intent("dhcp:client", 100), |tx| -> Result<()> {
                    tx.execute_batch("CREATE TABLE doomed(value TEXT)")?;
                    bail!("effect failed");
                })
                .await
                .is_err()
        );
        assert!(store.pending_intents().await.unwrap().is_empty());
        assert_eq!(store.metadata().await.unwrap().published_frontier, 0);
        let next = store
            .prepare_intent(intent("dhcp:client", 101))
            .await
            .unwrap();
        assert_eq!(next.control_revision, 1);
        assert_eq!(next.change_id, 1);
    }

    #[tokio::test]
    async fn publication_cleanup_is_atomic_with_metadata_and_ready_confirmation() {
        let store = memory().await;
        store
            .store()
            .set_selection("removed", "old", 100)
            .await
            .unwrap();
        let mut request = intent("config", 101);
        request.target_generation = Some(store.reserve_generation(1).await.unwrap());
        let pending = store.prepare_intent(request).await.unwrap();
        assert!(
            store
                .publish_intent_with(&pending.id, Value::Null, 102, |tx| {
                    tx.execute("DELETE FROM group_selection WHERE group_name='removed'", [])?;
                    bail!("cleanup could not complete")
                })
                .await
                .is_err()
        );
        assert_eq!(store.metadata().await.unwrap().config_generation, 1);
        assert_eq!(store.metadata().await.unwrap().published_frontier, 0);
        assert_eq!(
            store
                .store()
                .get_selection("removed")
                .await
                .unwrap()
                .as_deref(),
            Some("old")
        );
        assert_eq!(store.pending_intents().await.unwrap().len(), 1);
        store
            .publish_intent_with(&pending.id, Value::Null, 103, |tx| {
                tx.execute("DELETE FROM group_selection WHERE group_name='removed'", [])?;
                Ok(())
            })
            .await
            .unwrap();
        assert_eq!(store.metadata().await.unwrap().config_generation, 2);
        assert_eq!(store.metadata().await.unwrap().published_frontier, 1);
        assert!(
            store
                .store()
                .get_selection("removed")
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn config_intent_excludes_all_control_publications_and_uses_generation_cas() {
        let store = memory().await;
        let selection = store
            .prepare_intent(intent("selection:a", 100))
            .await
            .unwrap();
        let mut config = intent("config", 101);
        config.kind = "config".into();
        config.target_generation = Some(store.reserve_generation(1).await.unwrap());
        assert_eq!(
            code(store.prepare_intent(config.clone()).await.unwrap_err()),
            "not_ready"
        );
        store
            .publish_intent(&selection.id, Value::Null, 102)
            .await
            .unwrap();
        let config_intent = store.prepare_intent(config).await.unwrap();
        assert_eq!(
            code(
                store
                    .prepare_intent(intent("selection:b", 103))
                    .await
                    .unwrap_err()
            ),
            "not_ready"
        );
        store
            .publish_intent(&config_intent.id, Value::Null, 104)
            .await
            .unwrap();
        assert_eq!(store.metadata().await.unwrap().config_generation, 2);
        assert_eq!(
            code(
                store
                    .prepare_intent(intent("host:nft", 105))
                    .await
                    .unwrap_err()
            ),
            "generation_conflict"
        );
    }

    #[tokio::test]
    async fn persisted_epoch_operations_and_pending_intents_survive_restart() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("control.db");
        let store = ControlStore::open(Store::open(&path).await.unwrap())
            .await
            .unwrap();
        let epoch = store.metadata().await.unwrap().event_epoch;
        let recoverable = pending(&store, Some("recoverable"), 100).await;
        let mut request = intent("selection:a", 101);
        request.operation_id = Some(recoverable.id.clone());
        let saved = store.prepare_intent(request).await.unwrap();
        let interrupted = pending(&store, Some("interrupted"), 100).await;
        drop(store);
        let store = ControlStore::open(Store::open(&path).await.unwrap())
            .await
            .unwrap();
        assert_eq!(store.metadata().await.unwrap().event_epoch, epoch);
        let mut retry = operation(Some("recoverable"), 200);
        retry.credential_revision = Some("cred_after_restart".into());
        let replay = store.accept_operation(retry).await.unwrap();
        assert!(replay.replayed);
        assert_eq!(replay.operation.id, recoverable.id);
        let recovered = store.recover_interrupted(200).await.unwrap();
        assert_eq!(recovered.len(), 1);
        assert_eq!(recovered[0].id, interrupted.id);
        assert_eq!(recovered[0].error.as_ref().unwrap().code, "interrupted");
        assert_eq!(
            store
                .operation(&recoverable.id)
                .await
                .unwrap()
                .unwrap()
                .status,
            OperationStatus::Running
        );
        assert_eq!(store.pending_intents().await.unwrap()[0].id, saved.id);
        store
            .publish_intent(&saved.id, json!({"recovered":true}), 201)
            .await
            .unwrap();
        assert!(store.pending_intents().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn unresolved_intent_forbids_finish_operation() {
        let store = memory().await;
        let op = pending(&store, None, 100).await;
        let mut request = intent("host:nft", 101);
        request.operation_id = Some(op.id.clone());
        store.prepare_intent(request).await.unwrap();
        assert_eq!(
            code(
                store
                    .finish_operation(&op.id, Ok(Value::Null), 102)
                    .await
                    .unwrap_err()
            ),
            "not_ready"
        );
    }

    #[tokio::test]
    async fn replay_epoch_range_filters_and_suppressed_rows_preserve_checkpoint() {
        let store = memory().await;
        let mut request = intent("host:nft", 100);
        request.event_type = None;
        store
            .append_change(request, "observed", None)
            .await
            .unwrap();
        store
            .append_change(intent("host:route", 101), "observed", None)
            .await
            .unwrap();
        let metadata = store.metadata().await.unwrap();
        assert_eq!(metadata.published_frontier, 2);
        let replay = store
            .open_replay(
                Some(&metadata.event_epoch),
                Some(0),
                vec!["selection".into()],
                102,
            )
            .await
            .unwrap();
        assert!(replay.events.is_empty());
        assert_eq!(replay.frontier, 2);
        assert_eq!(
            code(
                store
                    .open_replay(Some("wrong"), Some(0), vec![], 102)
                    .await
                    .unwrap_err()
            ),
            "event_epoch_mismatch"
        );
        assert_eq!(
            code(store.events_after(3, vec![]).await.unwrap_err()),
            "invalid_argument"
        );
    }

    #[tokio::test]
    async fn replay_pin_blocks_pruning_and_exact_pruned_frontier_is_valid() {
        let store = memory().await;
        store
            .append_change(intent("host:nft", 100), "observed", None)
            .await
            .unwrap();
        store
            .append_change(intent("host:route", 101), "observed", None)
            .await
            .unwrap();
        let now = RETENTION_SECONDS + 200;
        let replay = store.open_replay(None, Some(0), vec![], now).await.unwrap();
        assert_eq!(store.prune(now).await.unwrap(), 0);
        store.release_pin(&replay.pin_id).await.unwrap();
        assert_eq!(store.prune(now).await.unwrap(), 2);
        let metadata = store.metadata().await.unwrap();
        assert_eq!(metadata.pruned_through, 2);
        assert_eq!(metadata.published_frontier, 2);
        assert_eq!(
            code(store.events_after(1, vec![]).await.unwrap_err()),
            "event_history_expired"
        );
        assert!(store.events_after(2, vec![]).await.unwrap().is_empty());
        store
            .append_change(intent("host:sysctl", now), "observed", None)
            .await
            .unwrap();
        assert_eq!(store.events_after(2, vec![]).await.unwrap().len(), 1);
    }

    #[tokio::test]
    async fn expired_pins_release_retention_and_pending_records_are_not_pruned() {
        let store = memory().await;
        let old = pending(&store, Some("old"), 100).await;
        store
            .finish_operation(&old.id, Ok(Value::Null), 101)
            .await
            .unwrap();
        let running = pending(&store, Some("running"), 100).await;
        let pending_intent = store
            .prepare_intent(intent("host:pending", 102))
            .await
            .unwrap();
        let now = RETENTION_SECONDS + 200;
        let replay = store.open_replay(None, Some(0), vec![], now).await.unwrap();
        assert!(!replay.pin_id.is_empty());
        store.prune(now + 60).await.unwrap();
        assert!(store.operation(&old.id).await.unwrap().is_none());
        assert!(store.operation(&running.id).await.unwrap().is_some());
        assert_eq!(
            store.pending_intents().await.unwrap()[0].id,
            pending_intent.id
        );
        let replacement = store
            .accept_operation(operation(Some("old"), now + 61))
            .await
            .unwrap();
        assert!(!replacement.replayed);
        assert_ne!(replacement.operation.id, old.id);
    }

    #[tokio::test]
    async fn control_revision_exhaustion_never_wraps_or_changes_state() {
        let store = memory().await;
        store
            .store
            .with_connection(|connection| {
                connection.execute(
                    "UPDATE control_metadata SET allocated_revision=?1 WHERE singleton=1",
                    [u64::MAX.to_string()],
                )?;
                Ok(())
            })
            .await
            .unwrap();
        assert!(store.prepare_intent(intent("host:nft", 100)).await.is_err());
        assert!(store.pending_intents().await.unwrap().is_empty());
        assert_eq!(store.metadata().await.unwrap().control_revision, 0);
    }
}

#[cfg(test)]
mod pagination_tests {
    use super::*;
    async fn memory() -> ControlStore {
        ControlStore::open(Store::open(":memory:").await.unwrap())
            .await
            .unwrap()
    }
    fn change(now: i64, event: Option<&str>) -> NewIntent {
        NewIntent {
            domain: "test".into(),
            kind: "host".into(),
            action: "host.drift".into(),
            operation_id: None,
            expected_generation: 1,
            target_generation: None,
            advance_revision: false,
            actor: "system:test".into(),
            credential_revision: None,
            request_id: None,
            target: Value::Null,
            before: Value::Null,
            after: Value::Null,
            event_type: event.map(str::to_owned),
            now,
        }
    }

    #[tokio::test]
    async fn frozen_replay_pages_do_not_include_later_events_and_filters_advance() {
        let store = memory().await;
        for i in 0..7 {
            store
                .append_change(
                    change(100 + i, if i % 2 == 0 { Some("host.drift") } else { None }),
                    "applied",
                    None,
                )
                .await
                .unwrap();
        }
        let replay = store.open_replay(None, Some(0), vec![], 120).await.unwrap();
        assert_eq!(replay.frontier, 7);
        store
            .append_change(change(121, Some("host.reconciled")), "applied", None)
            .await
            .unwrap();
        let first = store
            .replay_page(&replay.pin_id, 0, vec!["selection".into()], 2, 122)
            .await
            .unwrap();
        assert!(first.events.is_empty());
        assert_eq!(first.through, 2);
        assert_eq!(first.frontier, 7);
        assert!(!first.complete);
        let second = store
            .replay_page(&replay.pin_id, first.through, vec![], 2, 123)
            .await
            .unwrap();
        assert_eq!(second.through, 4);
        assert_eq!(second.events.len(), 1);
        let third = store
            .replay_page(&replay.pin_id, second.through, vec![], 100, 124)
            .await
            .unwrap();
        assert_eq!(third.through, 7);
        assert!(third.complete);
        assert_eq!(third.events.len(), 2);
        let live = store
            .events_page(third.through, vec![], 100, 125)
            .await
            .unwrap();
        assert_eq!(live.events.len(), 1);
        assert_eq!(live.through, 8);
    }

    #[tokio::test]
    async fn expired_replay_and_outside_range_cursors_fail_explicitly() {
        let store = memory().await;
        store
            .append_change(change(100, Some("host.drift")), "applied", None)
            .await
            .unwrap();
        let replay = store.open_replay(None, Some(0), vec![], 101).await.unwrap();
        let error = store
            .replay_page(&replay.pin_id, 2, vec![], 10, 102)
            .await
            .unwrap_err();
        assert_eq!(
            error.downcast_ref::<ApiError>().unwrap().code,
            "invalid_argument"
        );
        let error = store
            .replay_page(&replay.pin_id, 0, vec![], 10, 161)
            .await
            .unwrap_err();
        assert_eq!(
            error.downcast_ref::<ApiError>().unwrap().code,
            "cursor_expired"
        );
        store.release_pin(&replay.pin_id).await.unwrap();
        assert!(
            store
                .replay_page(&replay.pin_id, 0, vec![], 10, 102)
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn changes_are_keyset_ordered_with_a_fixed_high_watermark() {
        let store = memory().await;
        for i in 0..4 {
            store
                .append_change(change(100 + i, Some("host.drift")), "applied", None)
                .await
                .unwrap();
        }
        let watermark = store.metadata().await.unwrap().published_frontier;
        let first = store.changes(0, Some(watermark), 2).await.unwrap();
        assert_eq!(first[0].id, "1");
        assert_eq!(first[1].id, "2");
        store
            .append_change(change(110, Some("host.drift")), "applied", None)
            .await
            .unwrap();
        let second = store.changes(2, Some(watermark), 2).await.unwrap();
        assert_eq!(second[0].id, "3");
        assert_eq!(second[1].id, "4");
        assert!(
            store
                .changes(4, Some(watermark), 2)
                .await
                .unwrap()
                .is_empty()
        );
        assert!(store.changes(0, None, 0).await.is_err());
    }

    #[tokio::test]
    async fn epoch_is_database_specific_and_future_schema_is_rejected() {
        let store = memory().await;
        let other = memory().await;
        assert_ne!(
            store.metadata().await.unwrap().event_epoch,
            other.metadata().await.unwrap().event_epoch
        );
        let raw = store.store().clone();
        raw.with_connection(|connection| {
            connection.execute("UPDATE control_schema_version SET version=3", [])?;
            Ok(())
        })
        .await
        .unwrap();
        assert!(ControlStore::open(raw).await.is_err());
    }

    #[tokio::test]
    async fn token_rotation_retains_the_named_idempotency_principal() {
        let store = memory().await;
        let request = NewOperation {
            operation_type: "test".into(),
            actor: "api:admin".into(),
            credential_revision: Some("cred_1".into()),
            request_id: "req".into(),
            base_generation: 1,
            idempotency_key: Some("key".into()),
            signature: "same".into(),
            now: 100,
        };
        let first = store.accept_operation(request.clone()).await.unwrap();
        let next = store
            .accept_operation(NewOperation {
                credential_revision: Some("cred_2".into()),
                ..request
            })
            .await
            .unwrap();
        assert!(next.replayed);
        assert_eq!(first.operation.id, next.operation.id);
    }
}

#[cfg(test)]
mod multi_connection_tests {
    use super::*;
    #[tokio::test]
    async fn independently_opened_connections_share_atomic_idempotency() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("control.db");
        let mut stores = Vec::new();
        for _ in 0..8 {
            stores.push(
                ControlStore::open(Store::open(&path).await.unwrap())
                    .await
                    .unwrap(),
            );
        }
        let mut tasks = Vec::new();
        for store in stores {
            tasks.push(tokio::spawn(async move {
                store
                    .accept_operation(NewOperation {
                        operation_type: "host.reconcile".into(),
                        actor: "api:admin".into(),
                        credential_revision: None,
                        request_id: "request".into(),
                        base_generation: 1,
                        idempotency_key: Some("shared".into()),
                        signature: "shared signature".into(),
                        now: 100,
                    })
                    .await
                    .unwrap()
            }));
        }
        let mut ids = std::collections::HashSet::new();
        let mut newly_accepted = 0;
        for task in tasks {
            let accepted = task.await.unwrap();
            ids.insert(accepted.operation.id);
            newly_accepted += usize::from(!accepted.replayed);
        }
        assert_eq!(ids.len(), 1);
        assert_eq!(newly_accepted, 1);
    }
}

#[cfg(test)]
mod generation_tests {
    use super::*;
    async fn memory() -> ControlStore {
        ControlStore::open(Store::open(":memory:").await.unwrap())
            .await
            .unwrap()
    }
    fn config(target: u32) -> NewIntent {
        NewIntent {
            domain: "config".into(),
            kind: "config".into(),
            action: "config.reloaded".into(),
            operation_id: None,
            expected_generation: 1,
            target_generation: Some(target),
            advance_revision: true,
            actor: "system:test".into(),
            credential_revision: None,
            request_id: None,
            target: Value::Null,
            before: Value::Null,
            after: Value::Null,
            event_type: Some("config.reloaded".into()),
            now: 100,
        }
    }
    #[tokio::test]
    async fn failed_configuration_generation_is_spent_and_never_reused() {
        let store = memory().await;
        let target = store.reserve_generation(1).await.unwrap();
        assert_eq!(target, 2);
        let failed = store.prepare_intent(config(target)).await.unwrap();
        store
            .fail_intent(
                &failed.id,
                ApiError::new("internal", "rolled back kernel update", 500),
                101,
            )
            .await
            .unwrap();
        assert_eq!(store.metadata().await.unwrap().config_generation, 1);
        assert!(store.prepare_intent(config(target)).await.is_err());
        let next = store.reserve_generation(1).await.unwrap();
        assert_eq!(next, 3);
        let applied = store.prepare_intent(config(next)).await.unwrap();
        store
            .publish_intent(&applied.id, Value::Null, 102)
            .await
            .unwrap();
        assert_eq!(store.metadata().await.unwrap().config_generation, 3);
        assert!(store.reserve_generation(1).await.is_err());
        assert_eq!(store.reserve_generation(3).await.unwrap(), 4);
        store.discard_generation_reservation(4).await.unwrap();
        assert_eq!(store.reserve_generation(3).await.unwrap(), 5);
    }
    #[tokio::test]
    async fn schema_v1_migration_preserves_failed_generation_high_watermark() {
        let store = memory().await;
        let target = store.reserve_generation(1).await.unwrap();
        let pending = store.prepare_intent(config(target)).await.unwrap();
        store
            .fail_intent(&pending.id, ApiError::new("internal", "failed", 500), 101)
            .await
            .unwrap();
        let raw = store.store().clone();
        raw.with_connection(|connection|{connection.execute_batch("DROP TABLE control_generation_counter; DROP TABLE control_generation_reservation; UPDATE control_schema_version SET version=1")?;Ok(())}).await.unwrap();
        let migrated = ControlStore::open(raw).await.unwrap();
        assert_eq!(migrated.reserve_generation(1).await.unwrap(), 3);
    }
    #[tokio::test]
    async fn generation_reservation_is_atomic_under_concurrency_and_exhaustion() {
        let store = memory().await;
        let mut tasks = Vec::new();
        for _ in 0..16 {
            let store = store.clone();
            tasks.push(tokio::spawn(async move {
                store.reserve_generation(1).await.unwrap()
            }));
        }
        let mut generations = std::collections::BTreeSet::new();
        for task in tasks {
            generations.insert(task.await.unwrap());
        }
        assert_eq!(generations.len(), 16);
        assert_eq!(generations.first(), Some(&2));
        assert_eq!(generations.last(), Some(&17));
        store
            .store()
            .with_connection(|connection| {
                connection.execute(
                    "UPDATE control_generation_counter SET allocated_generation=?1",
                    [u32::MAX],
                )?;
                Ok(())
            })
            .await
            .unwrap();
        assert!(store.reserve_generation(1).await.is_err());
        assert_eq!(store.metadata().await.unwrap().config_generation, 1);
    }
    #[tokio::test]
    async fn bounded_selection_snapshot_contains_defaults_and_retained_deleted_revision() {
        let store = memory().await;
        store
            .store()
            .set_selection("present", "node", 100)
            .await
            .unwrap();
        store
            .store()
            .with_connection(|connection| {
                connection.execute(
                    "INSERT INTO control_selection_revision VALUES('deleted','71')",
                    [],
                )?;
                Ok(())
            })
            .await
            .unwrap();
        let rows = store
            .selections_for(&["present".into(), "deleted".into(), "default".into()])
            .await
            .unwrap();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows["present"].member.as_deref(), Some("node"));
        assert_eq!(rows["deleted"].revision, 71);
        assert_eq!(
            rows["default"],
            SelectionState {
                member: None,
                revision: 0
            }
        );
        assert_eq!(store.selections().await.unwrap().len(), 2);
        assert!(
            store
                .selections_for(&vec!["group".into(); 1025])
                .await
                .is_err()
        );
    }
}
