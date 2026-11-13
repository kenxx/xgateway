//! Durable management operations, control intents and an ordered event outbox.
//!
//! `ControlStore` owns one shared database handle. Each module owns the SQL and
//! state transitions for its domain; all work runs through `Store` off Tokio
//! workers. Intents persist before runtime publication, and unresolved outbox
//! rows block the global event frontier.

mod audit;
mod events;
mod generations;
mod intents;
mod models;
mod operations;
mod retention;
mod schema;
mod selections;
mod util;

pub use intents::prepare_intent_in_transaction;
pub use models::{
    AcceptedOperation, ApiError, Change, CommitIntent, ControlMetadata, EventCursor, NewIntent,
    NewOperation, Operation, OperationStatus, OutboxEvent, ReplayPage, ReplaySnapshot,
    SelectionMutation, SelectionState,
};
pub use operations::canonical_request_signature;
pub(crate) use retention::prune_for_capacity;

use crate::store::Store;

/// Durable state shared by management owners and their publication transactions.
#[derive(Clone)]
pub struct ControlStore {
    store: Store,
}

#[cfg(test)]
mod tests;
