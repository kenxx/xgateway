//! Captured API read models; rendering never mutates live dataplane state.
mod collections;
mod filters;
mod matching;
mod models;
mod nodes;
mod query;
mod rendering;
mod selection;

pub use filters::flow_matches;
pub use matching::MatchQuery;
pub use models::{
    CapturedList, GroupSnapshot, NodeHealthSnapshot, Query, ReadMeta, ReadView, ViewError,
};
pub use query::{domain_suffix, normalize_domain};
pub use rendering::{redacted_config, rule_row, sanitize_url, with_meta};

#[cfg(test)]
mod tests;
