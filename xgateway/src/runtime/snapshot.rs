//! Immutable published configuration and group attribution.

use super::*;

pub(super) struct Snapshot {
    pub(super) config: Config,
    pub(super) rules: Arc<Rules>,
    pub(super) providers: Arc<BTreeMap<String, Arc<RuleSet>>>,
    pub(super) groups: Arc<GroupManager>,
    pub(super) registry: GroupRegistry,
    pub(super) retired: BTreeMap<String, Arc<GroupManager>>,
    pub(super) generation: u32,
}
