use anyhow::{Context, Result, bail, ensure};
use ipnet::IpNet;
use serde::{
    Deserialize, Deserializer,
    de::{self, Visitor},
};

use crate::rules::{Matcher, RuleSet};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Payload {
    payload: Vec<PayloadString>,
}

struct PayloadString(String);

impl<'de> Deserialize<'de> for PayloadString {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> std::result::Result<Self, D::Error> {
        struct StringVisitor;
        impl Visitor<'_> for StringVisitor {
            type Value = PayloadString;
            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a rule string")
            }
            fn visit_str<E: de::Error>(self, value: &str) -> std::result::Result<Self::Value, E> {
                Ok(PayloadString(value.to_owned()))
            }
            fn visit_string<E: de::Error>(
                self,
                value: String,
            ) -> std::result::Result<Self::Value, E> {
                Ok(PayloadString(value))
            }
        }
        // deserialize_str in serde-saphyr coerces other scalars. Preserve YAML
        // scalar types with deserialize_any and accept only actual strings.
        deserializer.deserialize_any(StringVisitor)
    }
}

/// Parse Clash text or YAML rule-provider payloads without assigning a target.
pub fn parse_clash(text: &str, behavior: &str) -> Result<RuleSet> {
    ensure!(
        matches!(behavior, "domain" | "ipcidr" | "classical"),
        "unsupported Clash behavior {behavior:?}"
    );
    let text = text.trim_start_matches('\u{feff}');
    let first = text
        .lines()
        .map(str::trim)
        .find(|line| !line.is_empty() && !line.starts_with('#'));
    let entries: Vec<String> = if first.is_some_and(|line| {
        line.split_once(':')
            .is_some_and(|(key, _)| key.trim() == "payload")
            || line == "---"
            || line.starts_with('{')
    }) {
        let options = serde_saphyr::options! {
            strict_booleans: true,
            duplicate_keys: serde_saphyr::DuplicateKeyPolicy::Error,
        };
        serde_saphyr::from_str_with_options::<Payload>(text, options)
            .context("invalid Clash YAML payload")?
            .payload
            .into_iter()
            .map(|entry| entry.0)
            .collect()
    } else {
        text.lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#'))
            .map(str::to_owned)
            .collect()
    };
    ensure!(!entries.is_empty(), "Clash payload is empty");
    let mut set = RuleSet::default();
    for (index, entry) in entries.iter().enumerate() {
        let entry = entry.trim();
        ensure!(!entry.is_empty(), "empty Clash entry {}", index + 1);
        let matcher = match behavior {
            "domain" => Some(domain_pattern(entry)?),
            "ipcidr" => ip_network(entry)?,
            "classical" => classical(entry)?,
            _ => unreachable!(),
        };
        if let Some(matcher) = matcher {
            set.rules.try_push(matcher)?;
        }
    }
    Ok(set)
}

fn ip_network(value: &str) -> Result<Option<Matcher>> {
    match value.parse::<IpNet>().context("invalid provider CIDR")? {
        IpNet::V4(net) => Ok(Some(Matcher::IpCidr(net.trunc()))),
        IpNet::V6(_) => Ok(None),
    }
}

fn classical(entry: &str) -> Result<Option<Matcher>> {
    if let Some((kind, pattern)) = entry.split_once(',')
        && kind.trim() == "DOMAIN-REGEX"
    {
        let pattern = pattern.trim();
        ensure!(!pattern.is_empty(), "empty classical regex");
        regex::Regex::new(pattern).context("invalid domain regex")?;
        return Ok(Some(Matcher::DomainRegex(pattern.to_owned())));
    }
    let fields: Vec<_> = entry.split(',').map(str::trim).collect();
    ensure!(fields.len() >= 2, "invalid classical rule {entry:?}");
    let value = fields[1];
    ensure!(!value.is_empty(), "empty classical rule value");
    let is_ip = fields[0] == "IP-CIDR" || fields[0] == "IP-CIDR6";
    ensure!(
        fields.len() == 2 || (is_ip && fields.len() == 3 && fields[2] == "no-resolve"),
        "classical provider rules cannot assign targets or unknown options: {entry:?}"
    );
    Ok(match fields[0] {
        "DOMAIN" => Some(Matcher::Domain(validate_domain(value)?)),
        "DOMAIN-SUFFIX" => Some(Matcher::DomainSuffix(validate_domain(value)?)),
        "DOMAIN-KEYWORD" => {
            ensure!(
                !value.contains(char::is_whitespace),
                "invalid domain keyword"
            );
            Some(Matcher::DomainKeyword(value.to_ascii_lowercase()))
        }
        "DOMAIN-REGEX" => {
            regex::Regex::new(value).context("invalid domain regex")?;
            Some(Matcher::DomainRegex(value.to_owned()))
        }
        "IP-CIDR" | "IP-CIDR6" => ip_network(value)?,
        other => bail!("unsupported classical provider rule {other:?}"),
    })
}

fn validate_domain(value: &str) -> Result<String> {
    ensure!(
        !value.is_empty()
            && !value.starts_with('.')
            && !value.ends_with('.')
            && value.split('.').all(|label| !label.is_empty())
            && !value.contains(['*', '+', '/', ':', ','])
            && !value.contains(char::is_whitespace),
        "invalid provider domain {value:?}"
    );
    crate::rules::domain::canonical_name(value)
}

/// Clash `*` consumes one label, `.` consumes one or more labels, and `+.`
/// includes the root and its subdomains. Preserve those distinctions.
fn domain_pattern(value: &str) -> Result<Matcher> {
    if let Some(suffix) = value.strip_prefix("+.")
        && !suffix.contains('*')
    {
        return Ok(Matcher::DomainSuffix(validate_domain(suffix)?));
    }
    if !value.contains('*') && !value.starts_with('.') {
        return Ok(Matcher::Domain(validate_domain(value)?));
    }
    let (prefix, body) = if let Some(body) = value.strip_prefix("+.") {
        ("(?:[^.]+\\.)*", body)
    } else if let Some(body) = value.strip_prefix('.') {
        ("(?:[^.]+\\.)+", body)
    } else {
        ("", value)
    };
    ensure!(!body.is_empty(), "empty wildcard domain");
    let mut labels = Vec::new();
    for label in body.split('.') {
        labels.push(if label == "*" {
            "[^.]+".to_owned()
        } else {
            regex::escape(&validate_domain(label)?)
        });
    }
    Ok(Matcher::DomainRegex(format!(
        "^{prefix}{}$",
        labels.join("\\.")
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn yaml_and_text_have_identical_semantics() {
        let yaml = "payload:\n  - +.Example.com\n  - exact.example\n  - on\n  - no\n";
        let text = "# heading\n+.Example.com\nexact.example\non\nno\n";
        assert_eq!(
            parse_clash(yaml, "domain").unwrap(),
            parse_clash(text, "domain").unwrap()
        );
        assert_eq!(
            parse_clash(text, "domain").unwrap().rules[0],
            Matcher::DomainSuffix("example.com".into())
        );
    }

    #[test]
    fn wildcard_labels_and_suffixes_are_distinct() {
        let set = parse_clash("*.example.com\n.example.org\n+.example.net", "domain").unwrap();
        let Matcher::DomainRegex(pattern) = &set.rules[0] else {
            panic!()
        };
        let regex = regex::Regex::new(pattern).unwrap();
        assert!(regex.is_match("a.example.com"));
        assert!(!regex.is_match("example.com"));
        assert!(!regex.is_match("a.b.example.com"));
        let Matcher::DomainRegex(pattern) = &set.rules[1] else {
            panic!()
        };
        let regex = regex::Regex::new(pattern).unwrap();
        assert!(regex.is_match("a.b.example.org"));
        assert!(!regex.is_match("example.org"));
        assert_eq!(set.rules[2], Matcher::DomainSuffix("example.net".into()));
    }

    #[test]
    fn classical_preserves_order_and_skips_valid_ipv6() {
        let set = parse_clash("DOMAIN,first.example\nIP-CIDR,10.1.2.3/8,no-resolve\nIP-CIDR6,2001:db8::/32\nDOMAIN-KEYWORD,last", "classical").unwrap();
        assert_eq!(
            set.rules,
            vec![
                Matcher::Domain("first.example".into()),
                Matcher::IpCidr("10.0.0.0/8".parse().unwrap()),
                Matcher::DomainKeyword("last".into())
            ]
        );
    }

    #[test]
    fn regex_commas_are_part_of_the_pattern() {
        let set = parse_clash(r"DOMAIN-REGEX,^x{1,3}\.example$", "classical").unwrap();
        assert_eq!(
            set.rules,
            vec![Matcher::DomainRegex(r"^x{1,3}\.example$".into())]
        );
    }

    #[test]
    fn invalid_payloads_never_silently_lose_rules() {
        for (text, behavior) in [
            ("", "domain"),
            ("payload:\n- 42", "domain"),
            ("payload:\n- true", "domain"),
            ("a..example", "domain"),
            ("a*b.example", "domain"),
            ("10.0.0.0/33", "ipcidr"),
            ("2001:db8::/129", "ipcidr"),
            ("DOMAIN,example.com,proxy", "classical"),
            ("GEOIP,CN", "classical"),
            ("DOMAIN-REGEX,[", "classical"),
            ("example.com", "mrs"),
        ] {
            assert!(parse_clash(text, behavior).is_err(), "{text:?} {behavior}");
        }
    }
}
