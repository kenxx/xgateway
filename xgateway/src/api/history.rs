//! Immutable rule identities retained beyond daemon restarts.
//!
//! Schema migration and archive insertion join configuration transactions.
//! Reference tracking uses a boot-aware clock so restarts and UTC jumps cannot
//! shorten the retention period. Archived documents contain no credentials.

mod archive;
mod clock;
mod models;
mod read;
mod references;
mod schema;

pub use archive::archive_in_transaction;
pub use schema::migrate_in_transaction;

#[cfg(test)]
mod tests;
