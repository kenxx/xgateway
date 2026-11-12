use std::{
    collections::{BTreeMap, BTreeSet, HashSet},
    ops::{Deref, DerefMut, Index},
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

static NEXT_CONTENT_ID: AtomicU64 = AtomicU64::new(1);
pub(crate) fn next_content_id() -> u64 {
    NEXT_CONTENT_ID.fetch_add(1, Ordering::Relaxed)
}

use anyhow::{Result, bail};
use ipnet::Ipv4Net;

thread_local! { static PARSE_REMAINING: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) }; }
pub(crate) fn charge_parse(bytes: usize) -> Result<()> {
    PARSE_REMAINING.with(|limit| {
        if let Some(remaining) = limit.get() {
            if bytes > remaining { return Err(crate::api::persistence::ApiError::new("resource_limit", "provider parsing memory budget exhausted", 429).with_details(serde_json::json!({"resource":"configuration_preparation","phase":"parse","requested_estimated_bytes":bytes.to_string(),"available_estimated_bytes":remaining.to_string()})).into()); }
            limit.set(Some(remaining-bytes));
        }
        Ok(())
    })
}
pub(crate) fn with_parse_limit<T>(maximum: usize, parse: impl FnOnce() -> Result<T>) -> Result<T> {
    struct Reset(Option<usize>);
    impl Drop for Reset {
        fn drop(&mut self) {
            PARSE_REMAINING.with(|limit| limit.set(self.0));
        }
    }
    let _reset = Reset(
        PARSE_REMAINING.with(|limit| limit.replace((maximum != usize::MAX).then_some(maximum))),
    );
    parse()
}
pub(crate) fn charge_matcher(matcher: &Matcher) -> Result<()> {
    let payload = match matcher {
        Matcher::Domain(s)
        | Matcher::DomainSuffix(s)
        | Matcher::DomainKeyword(s)
        | Matcher::DomainRegex(s) => s.capacity(),
        Matcher::IpCidr(_) => 0,
        Matcher::IpNotCidrs(values) => values.capacity() * std::mem::size_of::<Ipv4Net>(),
    };
    charge_parse(std::mem::size_of::<Matcher>() + 2 * std::mem::size_of::<usize>() + payload)
}

/// The encoded target is shared with the kernel maps: direct=0, reject=1,
/// and proxy groups start at 2. The rule identifier is its original position.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Decision {
    pub target: u16,
    pub rule_id: u16,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Matcher {
    Domain(String),
    DomainSuffix(String),
    DomainKeyword(String),
    DomainRegex(String),
    IpCidr(Ipv4Net),
    /// v2ray's inverse_match applies to the entire country CIDR union.
    IpNotCidrs(Vec<Ipv4Net>),
}

/// Ordered shared matcher references. Categories and attribute views own only
/// references; matcher payloads remain immutable and are stored once.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct MatcherList(Vec<Arc<Matcher>>);
impl MatcherList {
    pub fn iter(&self) -> impl ExactSizeIterator<Item = &Matcher> {
        self.0.iter().map(Arc::as_ref)
    }
    pub fn shared(&self) -> impl ExactSizeIterator<Item = &Arc<Matcher>> {
        self.0.iter()
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn push(&mut self, matcher: Matcher) {
        self.0.push(Arc::new(matcher));
    }
    pub fn push_shared(&mut self, matcher: Arc<Matcher>) {
        self.0.push(matcher);
    }
    pub fn try_push(&mut self, matcher: Matcher) -> Result<()> {
        charge_matcher(&matcher)?;
        self.try_push_shared(Arc::new(matcher))
    }
    pub fn try_push_shared(&mut self, matcher: Arc<Matcher>) -> Result<()> {
        if self.0.len() == self.0.capacity() {
            charge_parse(self.0.capacity().max(4) * std::mem::size_of::<Arc<Matcher>>())?;
        }
        self.0.push(matcher);
        Ok(())
    }
    pub fn try_from_shared(values: impl IntoIterator<Item = Arc<Matcher>>) -> Result<Self> {
        let values = values.into_iter();
        let minimum = values.size_hint().0;
        charge_parse(minimum.saturating_mul(std::mem::size_of::<Arc<Matcher>>()))?;
        let mut result = Self(Vec::with_capacity(minimum));
        for value in values {
            result.try_push_shared(value)?;
        }
        Ok(result)
    }
    pub fn contains(&self, matcher: &Matcher) -> bool {
        self.iter().any(|value| value == matcher)
    }
    pub fn retain(&mut self, mut keep: impl FnMut(&Matcher) -> bool) {
        self.0.retain(|value| keep(value));
    }
}
impl From<Vec<Matcher>> for MatcherList {
    fn from(values: Vec<Matcher>) -> Self {
        values.into_iter().collect()
    }
}
impl FromIterator<Matcher> for MatcherList {
    fn from_iter<T: IntoIterator<Item = Matcher>>(values: T) -> Self {
        Self(values.into_iter().map(Arc::new).collect())
    }
}
impl FromIterator<Arc<Matcher>> for MatcherList {
    fn from_iter<T: IntoIterator<Item = Arc<Matcher>>>(values: T) -> Self {
        Self(values.into_iter().collect())
    }
}
impl Index<usize> for MatcherList {
    type Output = Matcher;
    fn index(&self, index: usize) -> &Matcher {
        &self.0[index]
    }
}
impl PartialEq<Vec<Matcher>> for MatcherList {
    fn eq(&self, other: &Vec<Matcher>) -> bool {
        self.iter().eq(other.iter())
    }
}

/// Cloning a provider shares its entire immutable content. Mutation during
/// parsing uses copy-on-write; published candidates cannot mutate each other.
#[derive(Clone, Debug, Default)]
pub struct RuleSet(pub(crate) Arc<RuleSetData>);
#[derive(Debug)]
pub struct RuleSetData {
    id: u64,
    measured_bytes: std::sync::OnceLock<usize>,
    pub rules: MatcherList,
    pub categories: BTreeMap<String, MatcherList>,
    pub geosite_entries: BTreeMap<String, Vec<GeositeEntry>>,
}
impl Default for RuleSetData {
    fn default() -> Self {
        Self {
            id: next_content_id(),
            measured_bytes: std::sync::OnceLock::new(),
            rules: MatcherList::default(),
            categories: BTreeMap::new(),
            geosite_entries: BTreeMap::new(),
        }
    }
}
impl Clone for RuleSetData {
    fn clone(&self) -> Self {
        Self {
            id: next_content_id(),
            measured_bytes: std::sync::OnceLock::new(),
            rules: self.rules.clone(),
            categories: self.categories.clone(),
            geosite_entries: self.geosite_entries.clone(),
        }
    }
}
impl Deref for RuleSet {
    type Target = RuleSetData;
    fn deref(&self) -> &RuleSetData {
        &self.0
    }
}
impl DerefMut for RuleSet {
    fn deref_mut(&mut self) -> &mut RuleSetData {
        let data = Arc::make_mut(&mut self.0);
        data.measured_bytes = std::sync::OnceLock::new();
        data
    }
}
impl PartialEq for RuleSet {
    fn eq(&self, other: &Self) -> bool {
        self.rules == other.rules
            && self.categories == other.categories
            && self.geosite_entries == other.geosite_entries
    }
}
impl Eq for RuleSet {}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GeositeEntry {
    pub matcher: Arc<Matcher>,
    pub attributes: BTreeSet<String>,
}

impl RuleSet {
    pub fn from_parts(
        rules: Vec<Matcher>,
        categories: BTreeMap<String, Vec<Matcher>>,
        geosite_entries: BTreeMap<String, Vec<GeositeEntry>>,
    ) -> Self {
        Self(Arc::new(RuleSetData {
            rules: rules.into(),
            categories: categories
                .into_iter()
                .map(|(name, rules)| (name, rules.into()))
                .collect(),
            geosite_entries,
            ..Default::default()
        }))
    }
    pub(crate) fn content_id(&self) -> u64 {
        self.id
    }
    /// Owned capacities plus Arc allocations, with shared matcher payloads
    /// counted once across total, category and attribute views.
    pub fn memory_usage(&self) -> usize {
        *self.measured_bytes.get_or_init(|| self.measure_bytes())
    }
    fn measure_bytes(&self) -> usize {
        let mut seen = HashSet::new();
        let mut bytes = std::mem::size_of::<RuleSetData>() + 2 * std::mem::size_of::<usize>();
        let mut add = |matcher: &Arc<Matcher>| {
            if !seen.insert(Arc::as_ptr(matcher)) {
                return 0;
            }
            std::mem::size_of::<Matcher>()
                + 2 * std::mem::size_of::<usize>()
                + match matcher.as_ref() {
                    Matcher::Domain(value)
                    | Matcher::DomainSuffix(value)
                    | Matcher::DomainKeyword(value)
                    | Matcher::DomainRegex(value) => value.capacity(),
                    Matcher::IpCidr(_) => 0,
                    Matcher::IpNotCidrs(values) => {
                        values.capacity() * std::mem::size_of::<Ipv4Net>()
                    }
                }
        };
        for list in std::iter::once(&self.rules).chain(self.categories.values()) {
            bytes += list.0.capacity() * std::mem::size_of::<Arc<Matcher>>();
            for matcher in list.shared() {
                bytes += add(matcher);
            }
        }
        for name in self.categories.keys() {
            bytes += name.capacity() + 96;
        }
        for (name, entries) in &self.geosite_entries {
            bytes +=
                name.capacity() + 96 + entries.capacity() * std::mem::size_of::<GeositeEntry>();
            for entry in entries {
                bytes += add(&entry.matcher);
                for attr in &entry.attributes {
                    bytes += attr.capacity() + 64;
                }
            }
        }
        bytes
    }

    pub fn clash(text: &str, behavior: &str) -> Result<Self> {
        super::formats::parse_clash(text, behavior)
    }

    pub fn geoip_dat(bytes: &[u8]) -> Result<Self> {
        super::formats::parse_geoip_dat(bytes)
    }

    pub fn geosite_dat(bytes: &[u8]) -> Result<Self> {
        super::formats::parse_geosite_dat(bytes)
    }

    pub fn mmdb(bytes: impl AsRef<[u8]>) -> Result<Self> {
        super::formats::parse_mmdb(bytes)
    }

    /// Attribute filters are conjunctive, matching v2fly: cn@ads@mobile
    /// requires both literal attribute keys. Typed values are irrelevant.
    /// See infra/conf/geodata/attr.go at the pinned proto source revision.
    pub fn category(&self, selector: &str) -> Result<MatcherList> {
        let selector = selector.to_ascii_lowercase();
        let mut parts = selector.split('@');
        let name = parts.next().unwrap_or_default().trim();
        let Some(base) = self.categories.get(name) else {
            bail!("unknown rule-set category {name:?}");
        };
        let filters: Vec<_> = parts.map(str::trim).collect();
        if filters.iter().any(|filter| filter.is_empty()) {
            bail!("empty geosite attribute filter in {selector:?}");
        }
        if let Some(entries) = self.geosite_entries.get(name) {
            return Ok(entries
                .iter()
                .filter(|entry| {
                    filters
                        .iter()
                        .all(|filter| entry.attributes.contains(*filter))
                })
                .map(|entry| entry.matcher.clone())
                .collect());
        }
        let mut selected = base.clone();
        for filter in filters {
            let key = format!("{name}@{filter}");
            let attributed = self.categories.get(&key);
            selected.retain(|matcher| attributed.is_some_and(|items| items.contains(matcher)));
        }
        Ok(selected)
    }
}

#[cfg(test)]
mod sharing_tests {
    use super::*;
    #[test]
    fn provider_clone_is_shared_and_mutation_is_isolated() {
        let original = RuleSet::clash("+.one.example\n+.two.example", "domain").unwrap();
        let original_size = original.memory_usage();
        let mut candidate = original.clone();
        assert_eq!(candidate.content_id(), original.content_id());
        candidate.rules.push(Matcher::Domain("new.example".into()));
        assert_ne!(candidate.content_id(), original.content_id());
        assert_eq!(original.rules.len(), 2);
        assert_eq!(candidate.rules.len(), 3);
        assert_eq!(original.memory_usage(), original_size);
        assert!(candidate.memory_usage() > original_size);
        assert!(Arc::ptr_eq(
            original.rules.shared().next().unwrap(),
            candidate.rules.shared().next().unwrap()
        ));
    }
}
