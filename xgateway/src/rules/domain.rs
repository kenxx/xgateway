use std::collections::HashMap;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder};
use anyhow::{Context, Result, bail};
use regex::{RegexSet, RegexSetBuilder};

use super::{Decision, Matcher};

#[derive(Debug, Default)]
struct SuffixNode {
    rule: Option<Decision>,
    children: HashMap<String, SuffixNode>,
}

fn suffix_bytes(node: &SuffixNode) -> usize {
    node.children.capacity() * (std::mem::size_of::<(String, SuffixNode)>() + 1)
        + node
            .children
            .iter()
            .map(|(label, child)| label.capacity() + suffix_bytes(child))
            .sum::<usize>()
}

/// Each index returns the smallest original rule position. Overlapping
/// keyword matches must all be examined; leftmost-first would lose earlier
/// rules whose keywords occur later in the query name.
#[derive(Debug)]
pub struct DomainMatcher {
    exact: HashMap<String, Decision>,
    suffix: SuffixNode,
    keywords: Option<AhoCorasick>,
    keyword_rules: Vec<Decision>,
    regexes: RegexSet,
    regex_rules: Vec<Decision>,
    regex_estimated_bytes: usize,
}

impl DomainMatcher {
    pub fn compile<'a>(rules: impl IntoIterator<Item = (&'a Matcher, Decision)>) -> Result<Self> {
        Self::compile_limited(rules, usize::MAX)
    }
    pub fn compile_limited<'a>(
        rules: impl IntoIterator<Item = (&'a Matcher, Decision)>,
        maximum: usize,
    ) -> Result<Self> {
        let mut exact = HashMap::new();
        let mut suffix = SuffixNode::default();
        let mut keywords = Vec::new();
        let mut keyword_rules = Vec::new();
        let mut regexes = Vec::new();
        let mut regex_rules = Vec::new();
        for (index, (matcher, decision)) in rules.into_iter().enumerate() {
            if maximum != usize::MAX && index % 256 == 0 {
                let owned = exact.capacity() * (std::mem::size_of::<(String, Decision)>() + 1)
                    + exact.keys().map(String::capacity).sum::<usize>()
                    + suffix_bytes(&suffix)
                    + keywords.iter().map(String::capacity).sum::<usize>()
                    + regexes.iter().map(String::capacity).sum::<usize>();
                anyhow::ensure!(owned <= maximum, "domain compilation resource_limit");
            }
            match matcher {
                Matcher::Domain(name) => {
                    let name = canonical_name(name)?;
                    exact
                        .entry(name)
                        .and_modify(|old: &mut Decision| *old = earlier(*old, decision))
                        .or_insert(decision);
                }
                Matcher::DomainSuffix(name) => {
                    let name = canonical_name(name)?;
                    let mut node = &mut suffix;
                    for label in name.rsplit('.') {
                        node = node.children.entry(label.to_owned()).or_default();
                    }
                    node.rule = Some(node.rule.map_or(decision, |old| earlier(old, decision)));
                }
                Matcher::DomainKeyword(keyword) => {
                    if keyword.is_empty() {
                        bail!("domain keyword cannot be empty");
                    }
                    keywords.push(keyword.to_ascii_lowercase());
                    keyword_rules.push(decision);
                }
                Matcher::DomainRegex(pattern) => {
                    regexes.push(pattern.clone());
                    regex_rules.push(decision);
                }
                Matcher::IpCidr(_) | Matcher::IpNotCidrs(_) => {}
            }
        }
        let keywords = if keywords.is_empty() {
            None
        } else {
            Some(
                AhoCorasickBuilder::new()
                    .build(&keywords)
                    .context("compile domain keywords")?,
            )
        };
        let regex_estimated_bytes = regexes
            .iter()
            .map(|pattern| pattern.len().saturating_mul(128).saturating_add(1024))
            .sum();
        let mut builder = RegexSetBuilder::new(&regexes);
        builder.case_insensitive(true);
        if maximum != usize::MAX {
            builder.size_limit(maximum / 2).dfa_size_limit(maximum / 2);
        }
        let regexes = builder
            .build()
            .context("compile domain regular expressions")?;
        let compiled = Self {
            exact,
            suffix,
            keywords,
            keyword_rules,
            regexes,
            regex_rules,
            regex_estimated_bytes,
        };
        anyhow::ensure!(
            compiled.memory_usage() <= maximum,
            "domain compilation resource_limit"
        );
        Ok(compiled)
    }

    /// Container capacities and automaton storage; regex storage remains an
    /// explicit estimate because RegexSet does not expose its heap size.
    pub fn memory_usage(&self) -> usize {
        self.exact.capacity() * (std::mem::size_of::<(String, Decision)>() + 1)
            + self.exact.keys().map(String::capacity).sum::<usize>()
            + suffix_bytes(&self.suffix)
            + self.keywords.as_ref().map_or(0, AhoCorasick::memory_usage)
            + (self.keyword_rules.capacity() + self.regex_rules.capacity())
                * std::mem::size_of::<Decision>()
            + self.regex_estimated_bytes
    }

    pub fn decide(&self, domain: &str) -> Option<Decision> {
        let domain = canonical_name(domain).ok()?;
        let mut best = self.exact.get(&domain).copied();
        let mut node = &self.suffix;
        for label in domain.rsplit('.') {
            let Some(child) = node.children.get(label) else {
                break;
            };
            node = child;
            if let Some(decision) = node.rule {
                best = minimum(best, decision);
            }
        }
        if let Some(keywords) = &self.keywords {
            for found in keywords.find_overlapping_iter(domain.as_bytes()) {
                best = minimum(best, self.keyword_rules[found.pattern().as_usize()]);
            }
        }
        for index in self.regexes.matches(&domain) {
            best = minimum(best, self.regex_rules[index]);
        }
        best
    }
}

pub(crate) fn canonical_name(name: &str) -> Result<String> {
    crate::domain::normalize_domain(name)
}

pub(crate) fn earlier(a: Decision, b: Decision) -> Decision {
    if a.rule_id <= b.rule_id { a } else { b }
}

fn minimum(a: Option<Decision>, b: Decision) -> Option<Decision> {
    Some(a.map_or(b, |a| earlier(a, b)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decision(rule_id: u16) -> Decision {
        Decision {
            target: rule_id + 2,
            rule_id,
        }
    }

    #[test]
    fn all_indexes_obey_original_order() {
        let patterns = [
            Matcher::DomainKeyword("late".into()),
            Matcher::DomainSuffix("example.com".into()),
            Matcher::Domain("early.late.example.com".into()),
            Matcher::DomainRegex("^early\\..*".into()),
        ];
        let matcher = DomainMatcher::compile(
            patterns
                .iter()
                .enumerate()
                .map(|(i, m)| (m, decision(i as u16))),
        )
        .unwrap();
        assert_eq!(matcher.decide("EARLY.LATE.EXAMPLE.COM."), Some(decision(0)));
        assert_eq!(matcher.decide("www.example.com"), Some(decision(1)));
        assert_eq!(matcher.decide("example.com"), Some(decision(1)));
        assert_eq!(matcher.decide("notexample.com"), None);
    }

    #[test]
    fn overlapping_keywords_keep_smallest_rule_id() {
        let patterns = [
            Matcher::DomainKeyword("abc".into()),
            Matcher::DomainKeyword("a".into()),
            Matcher::DomainKeyword("bc".into()),
        ];
        let matcher = DomainMatcher::compile(
            patterns
                .iter()
                .enumerate()
                .map(|(i, m)| (m, decision(i as u16))),
        )
        .unwrap();
        assert_eq!(matcher.decide("abc.test"), Some(decision(0)));
    }

    #[test]
    fn unicode_exact_suffix_and_api_queries_share_idna_names() {
        let patterns = [
            Matcher::Domain("例子.中国".into()),
            Matcher::DomainSuffix("例子.中国".into()),
        ];
        let matcher = DomainMatcher::compile(
            patterns
                .iter()
                .enumerate()
                .map(|(i, m)| (m, decision(i as u16))),
        )
        .unwrap();
        let ascii = crate::api::views::normalize_domain("例子.中国.").unwrap();
        assert_eq!(matcher.decide(&ascii), Some(decision(0)));
        assert_eq!(matcher.decide("例子.中国"), Some(decision(0)));
        assert_eq!(matcher.decide(&format!("www.{ascii}")), Some(decision(1)));
        assert_eq!(matcher.decide("www.例子.中国"), Some(decision(1)));
    }

    #[test]
    fn shorter_suffix_can_win_over_longer_match() {
        let patterns = [
            Matcher::DomainSuffix("com".into()),
            Matcher::DomainSuffix("example.com".into()),
        ];
        let matcher = DomainMatcher::compile(
            patterns
                .iter()
                .enumerate()
                .map(|(i, m)| (m, decision(i as u16))),
        )
        .unwrap();
        assert_eq!(matcher.decide("a.example.com"), Some(decision(0)));
    }

    #[test]
    fn malformed_domains_keywords_and_regexes_fail() {
        for pattern in [
            Matcher::Domain("a..example".into()),
            Matcher::DomainKeyword("".into()),
            Matcher::DomainRegex("(".into()),
        ] {
            assert!(DomainMatcher::compile([(&pattern, decision(0))]).is_err());
        }
    }
}
