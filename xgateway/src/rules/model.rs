use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, bail};
use ipnet::Ipv4Net;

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

/// A provider owns each matcher once; categories and attributes index that pool.
/// GeoSite/GeoIP categories never duplicate matcher strings or CIDR vectors.
/// Expanding a provider never changes the enclosing rule's identifier.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct RuleSet {
    pub rules: Vec<Matcher>,
    pub categories: BTreeMap<String, Vec<usize>>,
    pub geosite_entries: BTreeMap<String, Vec<GeositeEntry>>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct GeositeEntry {
    pub rule_index: usize,
    pub attributes: BTreeSet<String>,
}

impl RuleSet {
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
    pub fn category(&self, selector: &str) -> Result<Vec<Matcher>> {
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
                .map(|entry| self.rules[entry.rule_index].clone())
                .collect());
        }
        let mut selected = base.clone();
        for filter in filters {
            let key = format!("{name}@{filter}");
            let attributed = self.categories.get(&key);
            selected.retain(|matcher| attributed.is_some_and(|items| items.contains(matcher)));
        }
        Ok(selected
            .into_iter()
            .map(|index| self.rules[index].clone())
            .collect())
    }
}
