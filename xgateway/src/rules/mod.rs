//! Ordered IPv4 and domain rules, with provider expansion and offline LPM
//! compilation. Domain and IP matches always compete by original rule id.

pub mod compile;
pub mod domain;
pub mod formats;
pub mod model;

use std::{collections::BTreeMap, net::Ipv4Addr};

use anyhow::{Context, Result, bail};

use compile::{IpMatcher, complement};
use domain::{DomainMatcher, earlier};
pub use model::{Decision, GeositeEntry, Matcher, MatcherList, RuleSet};

pub const DIRECT: u16 = 0;
pub const REJECT: u16 = 1;

#[derive(Debug)]
pub struct Rules {
    id: u64,
    measured_bytes: usize,
    domain: DomainMatcher,
    ip: IpMatcher,
    default: Decision,
    metadata: std::sync::Arc<RuleMetadata>,
}

/// Rule identities without the domain/IP matching machinery.
#[derive(Debug)]
pub struct RuleMetadata {
    id: u64,
    measured_bytes: usize,
    labels: Vec<String>,
}
impl RuleMetadata {
    pub fn rule_labels(&self) -> &[String] {
        &self.labels
    }
    pub(crate) fn content_id(&self) -> u64 {
        self.id
    }
    pub fn memory_usage(&self) -> usize {
        self.measured_bytes
    }
}

impl Rules {
    pub fn compile(
        lines: &[String],
        group_targets: &BTreeMap<String, u16>,
        providers: &BTreeMap<String, RuleSet>,
    ) -> Result<Self> {
        Self::compile_limited(lines, group_targets, providers, usize::MAX)
    }
    pub fn compile_limited(
        lines: &[String],
        group_targets: &BTreeMap<String, u16>,
        providers: &BTreeMap<String, RuleSet>,
        maximum: usize,
    ) -> Result<Self> {
        if lines.is_empty() || lines.len() > u16::MAX as usize + 1 {
            bail!("rules must contain 1..=65536 entries and end with MATCH");
        }
        if group_targets.values().any(|target| *target < 2)
            || group_targets
                .keys()
                .any(|name| matches!(name.as_str(), "DIRECT" | "REJECT"))
        {
            bail!(
                "proxy groups must have unique names distinct from DIRECT/REJECT and targets >= 2"
            );
        }
        let mut targets = std::collections::BTreeSet::new();
        if group_targets.values().any(|target| !targets.insert(target)) {
            bail!("different proxy groups cannot share the same encoded target");
        }
        let mut domain_rules = Vec::new();
        let mut ip_rules = Vec::new();
        let mut default = None;
        for (position, line) in lines.iter().enumerate() {
            let rule_id = position as u16;
            let (kind, argument, target) =
                parse_rule(line).with_context(|| format!("rule {position}: {line}"))?;
            let target = match target {
                "DIRECT" => DIRECT,
                "REJECT" => REJECT,
                crate::config::DHCP_EGRESS_LISTENER => {
                    bail!("rule {position}: unknown target {target:?}")
                }
                name => *group_targets
                    .get(name)
                    .with_context(|| format!("rule {position}: unknown target {name:?}"))?,
            };
            let decision = Decision { target, rule_id };
            if kind == "MATCH" {
                if position + 1 != lines.len() {
                    bail!("MATCH must be the final rule");
                }
                default = Some(decision);
                continue;
            }
            let argument = argument.context("non-MATCH rule requires an argument")?;
            let matchers: MatcherList = match kind {
                "DOMAIN" => vec![Matcher::Domain(argument.into())].into(),
                "DOMAIN-SUFFIX" => vec![Matcher::DomainSuffix(argument.into())].into(),
                "DOMAIN-KEYWORD" => vec![Matcher::DomainKeyword(argument.into())].into(),
                "DOMAIN-REGEX" => vec![Matcher::DomainRegex(argument.into())].into(),
                "IP-CIDR" => {
                    vec![Matcher::IpCidr(argument.parse().with_context(|| {
                        format!("invalid IPv4 CIDR {argument:?}")
                    })?)]
                    .into()
                }
                "GEOSITE" => category_from_providers(providers, argument, false)?,
                "GEOIP" => category_from_providers(providers, argument, true)?,
                "RULE-SET" => providers
                    .get(argument)
                    .with_context(|| format!("unknown rule provider {argument:?}"))?
                    .rules
                    .clone(),
                _ => bail!("unsupported rule type {kind:?}"),
            };
            for matcher in matchers.shared() {
                if domain_rules
                    .len()
                    .saturating_mul(24)
                    .saturating_add(ip_rules.len().saturating_mul(16))
                    > maximum
                {
                    bail!("configuration compilation resource_limit");
                }
                match matcher.as_ref() {
                    Matcher::IpCidr(net) => ip_rules.push((*net, decision)),
                    Matcher::IpNotCidrs(networks) => {
                        ip_rules.extend(complement(networks).into_iter().map(|net| (net, decision)))
                    }
                    _ => domain_rules.push((matcher.clone(), decision)),
                }
            }
        }
        let default = default.context("last rule must be MATCH")?;
        let domain = DomainMatcher::compile_limited(
            domain_rules
                .iter()
                .map(|(matcher, decision)| (matcher.as_ref(), *decision)),
            maximum,
        )?;
        let ip =
            IpMatcher::compile_limited(ip_rules, maximum.saturating_sub(domain.memory_usage()))?;
        if ip.cidrs().len() > 131072 {
            bail!("compiled CIDR rules exceed the kernel map's 131072-entry capacity");
        }
        Ok(Self {
            id: model::next_content_id(),
            measured_bytes: std::mem::size_of::<Self>() + domain.memory_usage() + ip.memory_usage(),
            domain,
            ip,
            default,
            metadata: std::sync::Arc::new(RuleMetadata {
                measured_bytes: std::mem::size_of::<RuleMetadata>()
                    + std::mem::size_of_val(lines)
                    + lines.iter().map(String::len).sum::<usize>(),
                id: model::next_content_id(),
                labels: lines.to_vec(),
            }),
        })
    }

    pub(crate) fn content_id(&self) -> u64 {
        self.id
    }
    pub fn memory_usage(&self) -> usize {
        self.measured_bytes
    }
    pub fn metadata(&self) -> std::sync::Arc<RuleMetadata> {
        self.metadata.clone()
    }
    pub fn decide(&self, domain: Option<&str>, ip: Ipv4Addr) -> Decision {
        let ip = self.ip.decide(ip);
        let domain = domain.and_then(|name| self.domain.decide(name));
        match (domain, ip) {
            (Some(a), Some(b)) => earlier(a, b),
            (Some(decision), None) | (None, Some(decision)) => decision,
            (None, None) => self.default,
        }
    }

    /// Tentative domain-only result; final decisions must also inspect each
    /// resolved IP because an earlier IP rule may take precedence.
    pub fn domain_decision(&self, domain: &str) -> Option<Decision> {
        self.domain.decide(domain)
    }

    pub fn ip_decision(&self, ip: Ipv4Addr) -> Decision {
        self.ip.decide(ip).unwrap_or(self.default)
    }

    pub fn default_decision(&self) -> Decision {
        self.default
    }

    pub fn cidrs(&self) -> &[(ipnet::Ipv4Net, Decision)] {
        self.ip.cidrs()
    }

    pub fn rule_labels(&self) -> &[String] {
        &self.metadata.labels
    }
}

/// Match a nameserver-policy selector without adding any public management
/// API. Plain names match a domain and all its subdomains.
pub fn domain_matches(
    pattern: &str,
    domain: &str,
    providers: &BTreeMap<String, RuleSet>,
) -> Result<bool> {
    Ok(DomainSelector::compile(pattern, providers)?.matches(domain))
}

/// A nameserver-policy selector compiled once, including provider and geosite sets.
/// Only domain matchers participate; IP rules cannot select a DNS upstream.
#[derive(Debug)]
pub struct DomainSelector(DomainMatcher);

impl DomainSelector {
    pub(crate) fn provider_name(pattern: &str) -> Option<&str> {
        pattern
            .strip_prefix("rule-set:")
            .or_else(|| pattern.strip_prefix("RULE-SET:"))
    }

    pub fn compile(pattern: &str, providers: &BTreeMap<String, RuleSet>) -> Result<Self> {
        let rules: MatcherList = if let Some(category) = pattern.strip_prefix("geosite:") {
            category_from_providers(providers, category, false)?
        } else if let Some(name) = Self::provider_name(pattern) {
            if name.is_empty() {
                bail!("DNS policy rule-set provider name cannot be empty");
            }
            providers
                .get(name)
                .with_context(|| format!("DNS policy references unknown rule provider {name:?}"))?
                .rules
                .clone()
        } else if let Some((kind, value)) = pattern.split_once(':') {
            vec![match kind {
                "DOMAIN" | "domain" => Matcher::Domain(value.into()),
                "DOMAIN-SUFFIX" | "domain-suffix" => Matcher::DomainSuffix(value.into()),
                "DOMAIN-KEYWORD" | "domain-keyword" => Matcher::DomainKeyword(value.into()),
                "DOMAIN-REGEX" | "domain-regex" => Matcher::DomainRegex(value.into()),
                _ => bail!("unsupported DNS policy selector {pattern:?}"),
            }]
            .into()
        } else {
            vec![Matcher::DomainSuffix(
                pattern
                    .trim_start_matches("+.")
                    .trim_start_matches('.')
                    .into(),
            )]
            .into()
        };
        Ok(Self(DomainMatcher::compile(rules.iter().map(|matcher| {
            (
                matcher,
                Decision {
                    target: 0,
                    rule_id: 0,
                },
            )
        }))?))
    }

    pub fn matches(&self, domain: &str) -> bool {
        self.0.decide(domain).is_some()
    }
}

fn parse_rule(line: &str) -> Result<(&str, Option<&str>, &str)> {
    let (kind, tail) = line.split_once(',').context("rule requires a target")?;
    let kind = kind.trim();
    if kind == "MATCH" {
        if tail.contains(',') || tail.trim().is_empty() {
            bail!("MATCH syntax is MATCH,target");
        }
        return Ok((kind, None, tail.trim()));
    }
    let (argument, target) = tail
        .rsplit_once(',')
        .context("rule syntax is TYPE,argument,target")?;
    let argument = argument.trim();
    let target = target.trim();
    if argument.is_empty() || target.is_empty() {
        bail!("rule argument and target cannot be empty");
    }
    Ok((kind, Some(argument), target))
}

fn category_from_providers(
    providers: &BTreeMap<String, RuleSet>,
    selector: &str,
    ip: bool,
) -> Result<MatcherList> {
    if ip && selector.contains('@') {
        bail!("attribute filters apply to geosite categories, not geoip");
    }
    let base = selector
        .split('@')
        .next()
        .unwrap_or_default()
        .to_ascii_lowercase();
    let mut candidates = Vec::new();
    for (name, provider) in providers {
        let Some(entries) = provider.categories.get(&base) else {
            continue;
        };
        let contains_ip = entries
            .iter()
            .any(|matcher| matches!(matcher, Matcher::IpCidr(_) | Matcher::IpNotCidrs(_)));
        let contains_domain = entries
            .iter()
            .any(|matcher| !matches!(matcher, Matcher::IpCidr(_) | Matcher::IpNotCidrs(_)));
        if (ip && contains_domain) || (!ip && contains_ip) {
            continue;
        }
        // Empty geosite categories are distinguishable by retained metadata.
        if ip && provider.geosite_entries.contains_key(&base) {
            continue;
        }
        candidates.push((name, provider));
    }
    let preferred_name = if ip { "geoip" } else { "geosite" };
    let provider = if let Some((_, provider)) = candidates
        .iter()
        .find(|(name, _)| name.as_str() == preferred_name)
    {
        *provider
    } else if candidates.len() == 1 {
        candidates[0].1
    } else if candidates.is_empty() {
        bail!(
            "unknown {} category {selector:?}",
            if ip { "geoip" } else { "geosite" }
        );
    } else {
        bail!(
            "ambiguous category {selector:?} in providers; use the canonical {preferred_name:?} provider name"
        );
    };
    provider.category(selector)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;
    use std::collections::BTreeSet;

    fn rules(lines: &[&str]) -> Rules {
        Rules::compile(
            &lines.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
            &BTreeMap::from([("proxy".into(), 2)]),
            &BTreeMap::new(),
        )
        .unwrap()
    }

    #[test]
    fn bounded_compilation_rejects_insufficient_memory_without_changing_rules() {
        let provider = RuleSet::clash("+.budget-a.example\n+.budget-b.example", "domain").unwrap();
        let providers = BTreeMap::from([("domains".into(), provider)]);
        let lines = vec!["RULE-SET,domains,REJECT".into(), "MATCH,DIRECT".into()];
        assert!(
            Rules::compile_limited(&lines, &BTreeMap::new(), &providers, 1)
                .unwrap_err()
                .to_string()
                .contains("resource_limit")
        );
        let compiled = Rules::compile(&lines, &BTreeMap::new(), &providers).unwrap();
        assert_eq!(
            compiled
                .domain_decision("www.budget-a.example")
                .unwrap()
                .target,
            REJECT
        );
        assert!(
            IpMatcher::compile_limited(
                [(
                    "1.2.3.4/32".parse().unwrap(),
                    Decision {
                        target: 1,
                        rule_id: 0
                    }
                )],
                1
            )
            .is_err()
        );
    }
    #[test]
    fn unicode_reject_rules_match_dns_and_api_ascii_names() {
        for (rule, domain) in [
            ("DOMAIN,例子.中国,REJECT", "例子.中国"),
            ("DOMAIN-SUFFIX,例子.中国,REJECT", "www.例子.中国"),
        ] {
            let compiled = rules(&[rule, "MATCH,DIRECT"]);
            let canonical = crate::api::views::normalize_domain(domain).unwrap();
            assert_eq!(
                compiled.decide(Some(&canonical), Ipv4Addr::LOCALHOST),
                Decision {
                    target: REJECT,
                    rule_id: 0,
                }
            );
        }

        let providers = BTreeMap::from([(
            "international".into(),
            formats::parse_clash("*.例子.中国", "domain").unwrap(),
        )]);
        let compiled = Rules::compile(
            &[
                "RULE-SET,international,REJECT".into(),
                "MATCH,DIRECT".into(),
            ],
            &BTreeMap::new(),
            &providers,
        )
        .unwrap();
        let canonical = crate::api::views::normalize_domain("www.例子.中国").unwrap();
        assert_eq!(
            compiled
                .decide(Some(&canonical), Ipv4Addr::LOCALHOST)
                .target,
            REJECT
        );
        assert_eq!(
            compiled
                .decide(Some("例子.中国"), Ipv4Addr::LOCALHOST)
                .target,
            DIRECT,
            "Clash single-label wildcard still excludes the root"
        );
    }

    #[test]
    fn domain_and_ip_matches_compete_in_original_order() {
        let compiled = rules(&[
            "IP-CIDR,10.0.0.0/8,DIRECT",
            "DOMAIN-SUFFIX,example.com,proxy",
            "IP-CIDR,192.0.2.0/24,REJECT",
            "MATCH,REJECT",
        ]);
        assert_eq!(
            compiled.decide(Some("www.example.com"), "10.2.3.4".parse().unwrap()),
            Decision {
                target: 0,
                rule_id: 0
            }
        );
        assert_eq!(
            compiled.decide(Some("www.example.com"), "192.0.2.1".parse().unwrap()),
            Decision {
                target: 2,
                rule_id: 1
            }
        );
        assert_eq!(
            compiled.decide(Some("other.example"), "192.0.2.1".parse().unwrap()),
            Decision {
                target: 1,
                rule_id: 2
            }
        );
        assert_eq!(
            compiled.decide(None, "192.0.2.1".parse().unwrap()),
            Decision {
                target: 1,
                rule_id: 2
            }
        );
        assert_eq!(
            compiled.decide(None, "8.8.8.8".parse().unwrap()),
            Decision {
                target: 1,
                rule_id: 3
            }
        );
    }

    #[test]
    fn provider_expansion_preserves_enclosing_rule_id() {
        let provider = RuleSet::from_parts(
            vec![
                Matcher::DomainSuffix("example.com".into()),
                Matcher::IpCidr("192.0.2.0/24".parse().unwrap()),
            ],
            BTreeMap::new(),
            BTreeMap::new(),
        );
        let compiled = Rules::compile(
            &["RULE-SET,mixed,REJECT".into(), "MATCH,DIRECT".into()],
            &BTreeMap::new(),
            &BTreeMap::from([("mixed".into(), provider)]),
        )
        .unwrap();
        assert_eq!(
            compiled.decide(Some("a.example.com"), "8.8.8.8".parse().unwrap()),
            Decision {
                target: 1,
                rule_id: 0
            }
        );
        assert_eq!(
            compiled.decide(None, "192.0.2.1".parse().unwrap()),
            Decision {
                target: 1,
                rule_id: 0
            }
        );
    }

    #[test]
    fn regex_arguments_can_contain_commas() {
        let compiled = rules(&[r"DOMAIN-REGEX,^x{1,3}\.example$,REJECT", "MATCH,DIRECT"]);
        assert_eq!(
            compiled.domain_decision("xx.example").unwrap().target,
            REJECT
        );
    }

    #[test]
    fn inverse_geoip_compiles_to_correct_lpm() {
        let provider = RuleSet::from_parts(
            vec![],
            BTreeMap::from([(
                "outside".into(),
                vec![Matcher::IpNotCidrs(vec![
                    "10.0.0.0/8".parse().unwrap(),
                    "192.168.0.0/16".parse().unwrap(),
                ])],
            )]),
            BTreeMap::new(),
        );
        let compiled = Rules::compile(
            &["GEOIP,outside,REJECT".into(), "MATCH,DIRECT".into()],
            &BTreeMap::new(),
            &BTreeMap::from([("geoip".into(), provider)]),
        )
        .unwrap();
        assert_eq!(
            compiled.ip_decision("8.8.8.8".parse().unwrap()).target,
            REJECT
        );
        assert_eq!(
            compiled.ip_decision("10.1.2.3".parse().unwrap()).target,
            DIRECT
        );
        assert_eq!(
            compiled.ip_decision("192.168.0.1".parse().unwrap()).target,
            DIRECT
        );
    }

    #[test]
    fn geosite_filters_are_per_entry_and_conjunctive() {
        let matcher = Matcher::Domain("example.com".into());
        let provider = RuleSet::from_parts(
            vec![],
            BTreeMap::from([("cn".into(), vec![matcher.clone(), matcher.clone()])]),
            BTreeMap::from([(
                "cn".into(),
                vec![
                    GeositeEntry {
                        matcher: matcher.clone().into(),
                        attributes: BTreeSet::from(["ads".into(), "!mobile".into()]),
                    },
                    GeositeEntry {
                        matcher: matcher.into(),
                        attributes: BTreeSet::from(["mobile".into()]),
                    },
                ],
            )]),
        );
        assert!(provider.category("cn@ads@mobile").unwrap().is_empty());
        assert_eq!(provider.category("cn@ads@!mobile").unwrap().len(), 1);
        assert!(provider.category("cn@!unknown").unwrap().is_empty());
        assert_eq!(provider.category("cn@!mobile").unwrap().len(), 1);
        assert!(provider.category("cn@unknown").unwrap().is_empty());
        assert!(provider.category("cn@").is_err());
    }

    #[test]
    fn dns_policy_can_use_domain_suffix_or_geosite() {
        let providers = BTreeMap::from([(
            "geosite".into(),
            RuleSet::from_parts(
                vec![],
                BTreeMap::from([("private".into(), vec![Matcher::DomainSuffix("lan".into())])]),
                BTreeMap::new(),
            ),
        )]);
        assert!(domain_matches("geosite:private", "router.lan", &providers).unwrap());
        assert!(domain_matches("example.com", "api.example.com", &providers).unwrap());
        assert!(!domain_matches("example.com", "notexample.com", &providers).unwrap());
        assert!(domain_matches("DOMAIN:example.com", "example.com", &providers).unwrap());
        assert!(!domain_matches("DOMAIN:example.com", "api.example.com", &providers).unwrap());
    }

    #[test]
    fn invalid_or_unreachable_rules_fail() {
        for lines in [
            vec![],
            vec!["DOMAIN,x,DIRECT"],
            vec!["MATCH,DIRECT", "MATCH,REJECT"],
            vec!["IP-CIDR,::/0,DIRECT", "MATCH,DIRECT"],
            vec!["DOMAIN,x,missing", "MATCH,DIRECT"],
            vec!["RULE-SET,missing,DIRECT", "MATCH,DIRECT"],
            vec!["GEOSITE,missing,DIRECT", "MATCH,DIRECT"],
        ] {
            assert!(
                Rules::compile(
                    &lines.iter().map(|s| s.to_string()).collect::<Vec<_>>(),
                    &BTreeMap::new(),
                    &BTreeMap::new()
                )
                .is_err(),
                "{lines:?}"
            );
        }
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(384))]
        #[test]
        fn mixed_domain_and_ip_indexes_match_naive_order(
            entries in prop::collection::vec((0_u8..5, any::<u32>(), 0_u8..=32), 0..80),
            address in any::<u32>(),
            query in prop::sample::select(vec!["example.com", "a.example.com", "notexample.com", "ads.example.com", "ads.other.net", "other.net", "a.b.example.com"]),
        ) {
            let mut lines = Vec::new();
            let mut expected = None;
            let address = Ipv4Addr::from(address);
            let naive_regex = regex::Regex::new(r"^a\..*\.com$").unwrap();
            for (i, (kind, bits, prefix)) in entries.into_iter().enumerate() {
                let target = ["DIRECT", "REJECT", "proxy"][i % 3];
                let (line, matches) = match kind {
                    0 => {
                        let net = ipnet::Ipv4Net::new(Ipv4Addr::from(bits), prefix).unwrap().trunc();
                        (format!("IP-CIDR,{net},{target}"), net.contains(&address))
                    }
                    1 => (format!("DOMAIN,example.com,{target}"), query == "example.com"),
                    2 => (format!("DOMAIN-SUFFIX,example.com,{target}"), query == "example.com" || query.ends_with(".example.com")),
                    3 => (format!("DOMAIN-KEYWORD,ads,{target}"), query.contains("ads")),
                    _ => (format!(r"DOMAIN-REGEX,^a\..*\.com$,{target}"), naive_regex.is_match(query)),
                };
                lines.push(line);
                if matches && expected.is_none() { expected = Some(Decision { target: (i % 3) as u16, rule_id: i as u16 }); }
            }
            let default = Decision { target: DIRECT, rule_id: lines.len() as u16 };
            lines.push("MATCH,DIRECT".into());
            let compiled = Rules::compile(&lines, &BTreeMap::from([("proxy".into(), 2)]), &BTreeMap::new()).unwrap();
            prop_assert_eq!(compiled.decide(Some(query), address), expected.unwrap_or(default));
        }
    }
}
