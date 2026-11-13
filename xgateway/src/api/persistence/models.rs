//! Public management documents and transaction requests.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;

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

/// A complete SSE cursor. Encode the epoch and sequence only at the wire boundary.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(try_from = "String", into = "String")]
pub struct EventCursor {
    pub epoch: String,
    pub sequence: u64,
}
impl EventCursor {
    pub fn parse(value: &str) -> Result<Self, ApiError> {
        let invalid = || ApiError::new("invalid_argument", "invalid event ID", 400);
        let (epoch, sequence) = value.split_once(':').ok_or_else(invalid)?;
        if epoch.is_empty() || sequence.is_empty() || !sequence.bytes().all(|c| c.is_ascii_digit())
        {
            return Err(invalid());
        }
        Ok(Self {
            epoch: epoch.into(),
            sequence: sequence.parse().map_err(|_| invalid())?,
        })
    }
}
impl fmt::Display for EventCursor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}:{}", self.epoch, self.sequence)
    }
}
impl From<EventCursor> for String {
    fn from(cursor: EventCursor) -> Self {
        cursor.to_string()
    }
}
impl TryFrom<String> for EventCursor {
    type Error = ApiError;
    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::parse(&value)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OutboxEvent {
    pub id: EventCursor,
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
