use std::collections::BTreeSet;

use anyhow::{Context, Result, ensure};
use prost::Message;

use crate::rules::{GeositeEntry, Matcher, RuleSet};

use super::proto::{GeoSiteList, domain::Type};

pub fn parse_geosite_dat(bytes: &[u8]) -> Result<RuleSet> {
    let list = GeoSiteList::decode(bytes).context("invalid geosite.dat protobuf")?;
    ensure!(!list.entry.is_empty(), "geosite.dat contains no categories");
    let mut set = RuleSet::default();
    for entry in list.entry {
        let code = entry.country_code.trim().to_ascii_lowercase();
        ensure!(
            !code.is_empty() && !code.contains('@'),
            "invalid GeoSite category"
        );
        ensure!(
            !set.categories.contains_key(&code),
            "duplicate GeoSite category {code}"
        );
        let mut entries = Vec::new();
        for domain in entry.domain {
            ensure!(!domain.value.is_empty(), "empty GeoSite domain value");
            let matcher = match Type::try_from(domain.r#type)
                .context("unknown GeoSite domain type")?
            {
                Type::Plain => Matcher::DomainKeyword(domain.value.to_ascii_lowercase()),
                Type::Regex => {
                    regex::Regex::new(&domain.value).context("invalid GeoSite regex")?;
                    Matcher::DomainRegex(domain.value)
                }
                Type::RootDomain => {
                    Matcher::DomainSuffix(crate::rules::domain::canonical_name(&domain.value)?)
                }
                Type::Full => Matcher::Domain(crate::rules::domain::canonical_name(&domain.value)?),
            };
            // v2fly BooleanMatcher tests the attribute key's presence. The
            // typed bool/int value does not affect @attribute matching.
            let attributes = domain
                .attribute
                .into_iter()
                .map(|attribute| attribute.key.trim().to_ascii_lowercase())
                .collect::<BTreeSet<_>>();
            ensure!(
                attributes
                    .iter()
                    .all(|attr| !attr.is_empty() && !attr.contains('@')),
                "invalid GeoSite attribute key"
            );
            crate::rules::model::charge_matcher(&matcher)?;
            crate::rules::model::charge_parse(
                std::mem::size_of::<GeositeEntry>()
                    + attributes
                        .iter()
                        .map(|attribute| attribute.capacity() + 64)
                        .sum::<usize>(),
            )?;
            entries.push(GeositeEntry {
                matcher: std::sync::Arc::new(matcher),
                attributes,
            });
        }
        let rules = crate::rules::model::MatcherList::try_from_shared(
            entries.iter().map(|entry| entry.matcher.clone()),
        )?;
        for matcher in rules.shared() {
            set.rules.try_push_shared(matcher.clone())?;
        }
        set.categories.insert(code.clone(), rules);
        // Attribute filters are derived lazily from entries, without eager views.
        set.geosite_entries.insert(code, entries);
    }
    Ok(set)
}

#[cfg(test)]
mod tests {
    use super::super::proto::{
        Domain, GeoSite,
        domain::{Attribute, attribute::TypedValue},
    };
    use super::*;

    fn fixture() -> Vec<u8> {
        GeoSiteList {
            entry: vec![GeoSite {
                country_code: "Geolocation-!CN".into(),
                domain: vec![
                    Domain {
                        r#type: Type::Plain as i32,
                        value: "Keyword".into(),
                        ..Default::default()
                    },
                    Domain {
                        r#type: Type::Regex as i32,
                        value: "^www\\..+$".into(),
                        ..Default::default()
                    },
                    Domain {
                        r#type: Type::RootDomain as i32,
                        value: "Example.com".into(),
                        attribute: vec![Attribute {
                            key: "ADS".into(),
                            typed_value: Some(TypedValue::BoolValue(false)),
                        }],
                    },
                    Domain {
                        r#type: Type::Full as i32,
                        value: "full.example".into(),
                        attribute: vec![Attribute {
                            key: "cn".into(),
                            typed_value: Some(TypedValue::IntValue(0)),
                        }],
                    },
                ],
                ..Default::default()
            }],
        }
        .encode_to_vec()
    }

    #[test]
    fn preserves_four_matchers_literal_category_and_attribute_presence() {
        let set = parse_geosite_dat(&fixture()).unwrap();
        let code = "geolocation-!cn";
        assert_eq!(
            set.category(code).unwrap(),
            vec![
                Matcher::DomainKeyword("keyword".into()),
                Matcher::DomainRegex("^www\\..+$".into()),
                Matcher::DomainSuffix("example.com".into()),
                Matcher::Domain("full.example".into())
            ]
        );
        assert_eq!(
            set.category("geolocation-!cn@ads").unwrap(),
            vec![Matcher::DomainSuffix("example.com".into())]
        );
        assert!(set.category("geolocation-!cn@!cn").unwrap().is_empty());
        assert!(set.geosite_entries[code][2].attributes.contains("ads"));
        // Category and attribute metadata reference the sole matcher pool.
        assert_eq!(set.rules.len(), 4);
        assert_eq!(set.categories.len(), 1);
        for (pooled, categorized) in set.rules.shared().zip(set.categories[code].shared()) {
            assert!(std::sync::Arc::ptr_eq(pooled, categorized));
        }
        let selected = set.category("geolocation-!cn@ads").unwrap();
        assert!(std::sync::Arc::ptr_eq(
            selected.shared().next().unwrap(),
            &set.geosite_entries[code][2].matcher,
        ));
    }

    #[test]
    fn invalid_geosite_is_rejected() {
        assert!(parse_geosite_dat(&[]).is_err());
        assert!(parse_geosite_dat(&[0x0a, 0x80]).is_err());
        for (kind, value) in [
            (Type::Regex as i32, "["),
            (99, "example.com"),
            (Type::Full as i32, ""),
            (Type::RootDomain as i32, "a..example"),
        ] {
            let bytes = GeoSiteList {
                entry: vec![GeoSite {
                    country_code: "CN".into(),
                    domain: vec![Domain {
                        r#type: kind,
                        value: value.into(),
                        ..Default::default()
                    }],
                    ..Default::default()
                }],
            }
            .encode_to_vec();
            assert!(parse_geosite_dat(&bytes).is_err());
        }
    }
}
