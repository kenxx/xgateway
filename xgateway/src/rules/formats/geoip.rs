use std::net::Ipv4Addr;

use anyhow::{Context, Result, bail, ensure};
use ipnet::Ipv4Net;
use prost::Message;

use crate::rules::{Matcher, RuleSet};

use super::proto::GeoIpList;

pub fn parse_geoip_dat(bytes: &[u8]) -> Result<RuleSet> {
    let list = GeoIpList::decode(bytes).context("invalid geoip.dat protobuf")?;
    ensure!(!list.entry.is_empty(), "geoip.dat contains no categories");
    let mut set = RuleSet::default();
    for entry in list.entry {
        let code = entry.country_code.trim().to_ascii_lowercase();
        ensure!(!code.is_empty(), "geoip.dat contains an empty country code");
        ensure!(
            !set.categories.contains_key(&code),
            "duplicate GeoIP category {code}"
        );
        let mut networks = Vec::new();
        for cidr in entry.cidr {
            match cidr.ip.as_slice() {
                &[a, b, c, d] => networks.push(
                    Ipv4Net::new(
                        Ipv4Addr::new(a, b, c, d),
                        u8::try_from(cidr.prefix).context("invalid GeoIP prefix")?,
                    )
                    .context("invalid GeoIP IPv4 CIDR")?
                    .trunc(),
                ),
                bytes if bytes.len() == 16 => {
                    ensure!(cidr.prefix <= 128, "invalid GeoIP IPv6 CIDR");
                }
                _ => bail!("GeoIP CIDR address must contain 4 or 16 bytes"),
            }
        }
        let mut rules = crate::rules::model::MatcherList::default();
        if entry.inverse_match {
            rules.try_push(Matcher::IpNotCidrs(networks))?;
        } else {
            for net in networks {
                rules.try_push(Matcher::IpCidr(net))?;
            }
        }
        for matcher in rules.shared() {
            set.rules.try_push_shared(matcher.clone())?;
        }
        set.categories.insert(code, rules);
    }
    Ok(set)
}

#[cfg(test)]
mod tests {
    use super::super::proto::{Cidr, GeoIp};
    use super::*;

    #[test]
    fn official_schema_retains_country_and_inverse_match() {
        let bytes = GeoIpList {
            entry: vec![GeoIp {
                country_code: "CN".into(),
                cidr: vec![
                    Cidr {
                        ip: vec![10, 1, 2, 3],
                        prefix: 8,
                        ..Default::default()
                    },
                    Cidr {
                        ip: vec![0; 16],
                        prefix: 128,
                        ..Default::default()
                    },
                ],
                inverse_match: true,
                ..Default::default()
            }],
        }
        .encode_to_vec();
        let parsed = parse_geoip_dat(&bytes).unwrap();
        assert_eq!(
            parsed.category("cn").unwrap(),
            vec![Matcher::IpNotCidrs(vec!["10.0.0.0/8".parse().unwrap()])]
        );
    }

    #[test]
    fn corrupt_or_semantically_invalid_dat_is_rejected() {
        assert!(parse_geoip_dat(&[]).is_err());
        assert!(parse_geoip_dat(&[0x0a, 0x80]).is_err());
        for cidr in [
            Cidr {
                ip: vec![1, 2, 3],
                prefix: 8,
                ..Default::default()
            },
            Cidr {
                ip: vec![0; 4],
                prefix: 33,
                ..Default::default()
            },
            Cidr {
                ip: vec![0; 16],
                prefix: 129,
                ..Default::default()
            },
        ] {
            let bytes = GeoIpList {
                entry: vec![GeoIp {
                    country_code: "CN".into(),
                    cidr: vec![cidr],
                    ..Default::default()
                }],
            }
            .encode_to_vec();
            assert!(parse_geoip_dat(&bytes).is_err());
        }
    }
}
