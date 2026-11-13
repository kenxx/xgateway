//! Stable group IDs and listener draining during configuration reloads.
//!
//! A candidate registry is prepared without modifying the live registry. The
//! caller opens `added` listeners before committing that candidate, and closes
//! listeners only after `release_drained` returns their entries.

use std::{
    collections::{BTreeMap, BTreeSet},
    time::{Duration, Instant},
};

use anyhow::{Result, bail};
use xgateway_common::{MAX_GROUPS, Target, group_target};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GroupStatus {
    Active,
    Draining { since: Instant },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupEntry {
    pub name: String,
    pub id: u16,
    pub target: Target,
    pub status: GroupStatus,
}

/// Forced release requires the caller to close existing sessions and remove
/// their FLOW entries before allowing this ID to identify another group.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleasedGroup {
    pub name: String,
    pub id: u16,
    pub target: Target,
    pub forced: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct GroupRegistry {
    entries: BTreeMap<String, GroupEntry>,
    /// New IDs allocated by the most recent `prepare` operation.
    pub added: Vec<GroupEntry>,
    /// Groups newly entering draining state in the most recent `prepare`.
    pub removed: Vec<GroupEntry>,
}

pub type Registry = GroupRegistry;

impl GroupRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn from_names(names: &[String], now: Instant) -> Result<Self> {
        Self::new().prepare(names, now)
    }

    /// Restore the encoded target allocation of an already published
    /// generation. Reassigning IDs on restart would change that generation.
    pub fn from_targets(targets: &BTreeMap<String, Target>) -> Result<Self> {
        if targets.len() > MAX_GROUPS as usize {
            bail!("proxy group IDs exhausted");
        }
        let mut registry = Self::new();
        let mut used = BTreeSet::new();
        for (name, target) in targets {
            if name.is_empty()
                || matches!(name.as_str(), "DIRECT" | "REJECT")
                || !used.insert(*target)
            {
                bail!("invalid or duplicate persisted group allocation");
            }
            let id = xgateway_common::target_group(*target)
                .ok_or_else(|| anyhow::anyhow!("invalid persisted group target"))?
                as u16;
            let entry = GroupEntry {
                name: name.clone(),
                id,
                target: *target,
                status: GroupStatus::Active,
            };
            registry.added.push(entry.clone());
            registry.entries.insert(name.clone(), entry);
        }
        Ok(registry)
    }

    /// Preserve all occupied IDs, including groups already draining. Names are
    /// assigned the lowest unused ID in configuration order, only on first use.
    pub fn prepare(&self, names: &[String], now: Instant) -> Result<Self> {
        let mut wanted = BTreeSet::new();
        for name in names {
            if name.is_empty() || matches!(name.as_str(), "DIRECT" | "REJECT") {
                bail!("invalid or reserved proxy group name {name:?}");
            }
            if !wanted.insert(name.as_str()) {
                bail!("duplicate proxy group name {name:?}");
            }
        }
        let new_names = names
            .iter()
            .filter(|name| !self.entries.contains_key(*name))
            .count();
        if self.entries.len() + new_names > MAX_GROUPS as usize {
            bail!(
                "proxy group IDs exhausted: {} occupied (including draining), {} new, capacity {}",
                self.entries.len(),
                new_names,
                MAX_GROUPS,
            );
        }
        let mut candidate = self.clone();
        candidate.added.clear();
        candidate.removed.clear();
        let mut occupied: BTreeSet<u16> = self.entries.values().map(|entry| entry.id).collect();
        for entry in candidate.entries.values_mut() {
            if wanted.contains(entry.name.as_str()) {
                // Reintroduction reuses the still-open listener and its ID.
                entry.status = GroupStatus::Active;
            } else if entry.status == GroupStatus::Active {
                entry.status = GroupStatus::Draining { since: now };
                candidate.removed.push(entry.clone());
            }
            // A group that was already removed retains its original deadline.
        }
        for name in names {
            if candidate.entries.contains_key(name) {
                continue;
            }
            let id = (0..MAX_GROUPS as u16)
                .find(|id| !occupied.contains(id))
                .expect("capacity was checked before constructing registry");
            occupied.insert(id);
            let entry = GroupEntry {
                name: name.clone(),
                id,
                target: group_target(u32::from(id)),
                status: GroupStatus::Active,
            };
            candidate.entries.insert(name.clone(), entry.clone());
            candidate.added.push(entry);
        }
        Ok(candidate)
    }

    /// Only active group names are valid targets for a newly compiled ruleset.
    pub fn target_map(&self) -> BTreeMap<String, Target> {
        self.entries
            .iter()
            .filter(|(_, entry)| entry.status == GroupStatus::Active)
            .map(|(name, entry)| (name.clone(), entry.target))
            .collect()
    }

    /// Borrow one active allocation without constructing the compiler's map.
    pub fn active_target(&self, name: &str) -> Option<Target> {
        self.entries
            .get(name)
            .filter(|entry| entry.status == GroupStatus::Active)
            .map(|entry| entry.target)
    }

    pub fn has_draining(&self) -> bool {
        self.entries
            .values()
            .any(|entry| matches!(entry.status, GroupStatus::Draining { .. }))
    }

    /// Includes draining groups so the caller can retain their listeners and
    /// `GROUP_PORT` map entries. Entries are returned in numeric ID order.
    pub fn all_entries(&self) -> Vec<GroupEntry> {
        let mut entries: Vec<_> = self.entries.values().cloned().collect();
        entries.sort_by_key(|entry| entry.id);
        entries
    }

    pub fn entry(&self, name: &str) -> Option<&GroupEntry> {
        self.entries.get(name)
    }

    pub fn newly_added(&self, previous: &Self) -> Vec<GroupEntry> {
        self.all_entries()
            .into_iter()
            .filter(|entry| {
                previous
                    .entries
                    .get(&entry.name)
                    .is_none_or(|old| old.id != entry.id)
            })
            .collect()
    }

    /// Remove safely drained entries, or entries reaching the maximum drain
    /// duration. Active groups are never released, even when they have no FLOW.
    ///
    /// The caller must perform listener/session/FLOW cleanup for returned
    /// entries before committing another allocation that reuses their IDs.
    pub fn release_drained(
        &mut self,
        active_targets: &BTreeSet<Target>,
        now: Instant,
        maximum: Duration,
    ) -> Vec<ReleasedGroup> {
        let mut released = Vec::new();
        self.entries.retain(|name, entry| {
            let GroupStatus::Draining { since } = entry.status else {
                return true;
            };
            let has_flows = active_targets.contains(&entry.target);
            if has_flows && now.saturating_duration_since(since) < maximum {
                return true;
            }
            released.push(ReleasedGroup {
                name: name.clone(),
                id: entry.id,
                target: entry.target,
                forced: has_flows,
            });
            false
        });
        released.sort_by_key(|entry| entry.id);
        released
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).into()).collect()
    }
    fn maximum() -> Duration {
        Duration::from_secs(24 * 60 * 60)
    }

    #[test]
    fn allocates_lowest_ids_and_preserves_reordered_names() {
        let now = Instant::now();
        let first = Registry::from_names(&names(&["hk", "jp", "auto"]), now).unwrap();
        assert_eq!(
            first.target_map(),
            BTreeMap::from([("hk".into(), 2), ("jp".into(), 3), ("auto".into(), 4)])
        );
        assert_eq!(
            first.added.iter().map(|entry| entry.id).collect::<Vec<_>>(),
            vec![0, 1, 2]
        );
        let next = first
            .prepare(&names(&["auto", "hk", "jp", "new"]), now)
            .unwrap();
        assert_eq!(next.target_map()["hk"], 2);
        assert_eq!(next.target_map()["jp"], 3);
        assert_eq!(next.target_map()["auto"], 4);
        assert_eq!(next.target_map()["new"], 5);
        assert_eq!(next.added.len(), 1);
        assert_eq!(next.newly_added(&first), next.added);
        assert!(next.removed.is_empty());
        assert_eq!(first.all_entries().len(), 3);
    }

    #[test]
    fn removed_ids_and_listeners_remain_reserved_until_no_flows() {
        let now = Instant::now();
        let first = Registry::from_names(&names(&["hk", "jp"]), now).unwrap();
        let mut next = first
            .prepare(&names(&["jp", "new"]), now + Duration::from_secs(10))
            .unwrap();
        assert_eq!(
            next.target_map(),
            BTreeMap::from([("jp".into(), 3), ("new".into(), 4)])
        );
        assert_eq!(next.all_entries().len(), 3);
        assert_eq!(next.removed[0].name, "hk");
        assert_eq!(
            next.removed[0].status,
            GroupStatus::Draining {
                since: now + Duration::from_secs(10)
            }
        );
        assert!(
            next.release_drained(
                &BTreeSet::from([2]),
                now + Duration::from_secs(100),
                maximum()
            )
            .is_empty()
        );
        let released = next.release_drained(
            &BTreeSet::from([3, 4]),
            now + Duration::from_secs(101),
            maximum(),
        );
        assert_eq!(
            released,
            vec![ReleasedGroup {
                name: "hk".into(),
                id: 0,
                target: 2,
                forced: false
            }]
        );
        let after = next
            .prepare(
                &names(&["jp", "new", "reuse"]),
                now + Duration::from_secs(102),
            )
            .unwrap();
        assert_eq!(after.target_map()["reuse"], 2);
        assert_eq!(after.target_map()["jp"], 3);
    }

    #[test]
    fn reintroduced_group_cancels_drain_without_reopening_listener() {
        let now = Instant::now();
        let first = Registry::from_names(&names(&["proxy"]), now).unwrap();
        let removed = first.prepare(&[], now).unwrap();
        assert!(removed.target_map().is_empty());
        assert_eq!(removed.active_target("proxy"), None);
        assert_eq!(first.active_target("proxy"), Some(2));
        assert_eq!(first.active_target("missing"), None);
        assert_eq!(removed.removed.len(), 1);
        let mut restored = removed
            .prepare(&names(&["proxy"]), now + maximum())
            .unwrap();
        assert_eq!(restored.target_map()["proxy"], 2);
        assert!(restored.added.is_empty());
        assert!(restored.newly_added(&removed).is_empty());
        assert!(restored.removed.is_empty());
        assert_eq!(restored.entry("proxy").unwrap().status, GroupStatus::Active);
        assert!(
            restored
                .release_drained(&BTreeSet::new(), now + maximum(), maximum())
                .is_empty()
        );
    }

    #[test]
    fn already_draining_deadline_is_not_extended_by_later_reloads() {
        let now = Instant::now();
        let active = Registry::from_names(&names(&["old", "keep"]), now).unwrap();
        let removed_at = now + Duration::from_secs(1);
        let draining = active.prepare(&names(&["keep"]), removed_at).unwrap();
        let mut updated = draining
            .prepare(&names(&["keep", "new"]), now + Duration::from_secs(500))
            .unwrap();
        assert!(updated.removed.is_empty());
        assert_eq!(
            updated.entry("old").unwrap().status,
            GroupStatus::Draining { since: removed_at }
        );
        assert!(
            updated
                .release_drained(
                    &BTreeSet::from([2]),
                    removed_at + maximum() - Duration::from_nanos(1),
                    maximum()
                )
                .is_empty()
        );
        let released =
            updated.release_drained(&BTreeSet::from([2]), removed_at + maximum(), maximum());
        assert_eq!(
            released,
            vec![ReleasedGroup {
                name: "old".into(),
                id: 0,
                target: 2,
                forced: true
            }]
        );
    }

    #[test]
    fn exhausted_capacity_includes_draining_groups_and_failure_does_not_mutate() {
        let now = Instant::now();
        let all_names: Vec<_> = (0..MAX_GROUPS)
            .map(|index| format!("group-{index}"))
            .collect();
        let full = Registry::from_names(&all_names, now).unwrap();
        assert_eq!(full.all_entries().last().unwrap().id, 63);
        assert_eq!(full.all_entries().last().unwrap().target, 65);
        let before = full.clone();
        assert!(full.prepare(&names(&["new"]), now).is_err());
        assert_eq!(full, before);
        let mut draining = full.prepare(&[], now).unwrap();
        assert!(draining.prepare(&names(&["new"]), now).is_err());
        let occupied: BTreeSet<_> = full.target_map().into_values().collect();
        assert!(
            draining
                .release_drained(&occupied, now, maximum())
                .is_empty()
        );
        let fewer = occupied
            .into_iter()
            .filter(|target| *target != 12)
            .collect();
        let released = draining.release_drained(&fewer, now, maximum());
        assert_eq!(released.len(), 1);
        assert_eq!(released[0].id, 10);
        let new = draining.prepare(&names(&["new"]), now).unwrap();
        assert_eq!(new.target_map()["new"], 12);
        assert_eq!(new.all_entries().len(), 64);
    }

    #[test]
    fn invalid_input_and_over_capacity_are_atomic() {
        let now = Instant::now();
        let current = Registry::from_names(&names(&["keep"]), now).unwrap();
        let prior = current.clone();
        for invalid in [
            names(&["duplicate", "duplicate"]),
            names(&[""]),
            names(&["DIRECT"]),
            names(&["REJECT"]),
        ] {
            assert!(current.prepare(&invalid, now).is_err());
            assert_eq!(current, prior);
        }
        let too_many: Vec<_> = (0..=MAX_GROUPS)
            .map(|index| format!("group-{index}"))
            .collect();
        assert!(Registry::new().prepare(&too_many, now).is_err());
    }

    #[test]
    fn never_releases_active_groups_or_double_releases_and_handles_clock_reversal() {
        let now = Instant::now();
        let initial = Registry::from_names(&names(&["keep", "remove"]), now).unwrap();
        let mut registry = initial
            .prepare(&names(&["keep"]), now + Duration::from_secs(10))
            .unwrap();
        assert!(
            registry
                .release_drained(&BTreeSet::from([3]), now, maximum())
                .is_empty()
        );
        let released = registry.release_drained(&BTreeSet::new(), now, maximum());
        assert_eq!(released.len(), 1);
        assert_eq!(released[0].name, "remove");
        assert!(
            registry
                .release_drained(&BTreeSet::new(), now + maximum(), maximum())
                .is_empty()
        );
        assert_eq!(registry.target_map(), BTreeMap::from([("keep".into(), 2)]));
    }
}
