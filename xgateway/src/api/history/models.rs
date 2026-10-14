//! Compact durable rule metadata, independent of live runtime objects.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Serialize, Deserialize)]
pub(super) struct ArchivedGeneration {
    pub(super) generation: u32,
    pub(super) rule_labels: Vec<String>,
    pub(super) target_names: BTreeMap<u16, String>,
}
