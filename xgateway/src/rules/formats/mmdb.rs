use std::net::IpAddr;
use std::panic::{AssertUnwindSafe, catch_unwind};

use anyhow::{Context, Result, bail, ensure};
use ipnet::Ipv4Net;
use maxminddb::Reader;
use serde::Deserialize;

use crate::rules::{Matcher, RuleSet};

#[derive(Deserialize)]
struct CountryRecord {
    country: Option<Country>,
}

#[derive(Deserialize)]
struct Country {
    iso_code: Option<String>,
}

/// Read every IPv4 network, grouped by the `country.iso_code` country code.
/// The complete database is validated before a replacement RuleSet is returned.
pub fn parse_mmdb(bytes: impl AsRef<[u8]>) -> Result<RuleSet> {
    // Keep decoding panics from untrusted provider bytes as import errors so a
    // bad remote update cannot replace the previous validated rules.
    catch_unwind(AssertUnwindSafe(|| parse_inner(bytes.as_ref())))
        .map_err(|_| anyhow::anyhow!("invalid or truncated MMDB binary structure"))?
}

fn parse_inner(bytes: &[u8]) -> Result<RuleSet> {
    let reader = Reader::from_source(bytes).context("invalid MMDB database")?;
    validate_tree(bytes, reader.metadata())?;
    let mut set = RuleSet::default();
    for network in reader
        .within("0.0.0.0/0".parse()?, Default::default())
        .context("cannot enumerate MMDB IPv4 networks")?
    {
        let network = network.context("invalid MMDB network record")?;
        let record = network
            .decode::<CountryRecord>()
            .context("invalid MMDB country record")?
            .context("MMDB network record has no data")?;
        let Some(code) = record.country.and_then(|country| country.iso_code) else {
            continue;
        };
        ensure!(
            code.len() == 2 && code.bytes().all(|byte| byte.is_ascii_alphabetic()),
            "invalid MMDB country ISO code {code:?}"
        );
        let ip_net = network.network().context("invalid MMDB network prefix")?;
        let IpAddr::V4(address) = ip_net.network() else {
            continue;
        };
        let matcher = std::sync::Arc::new(Matcher::IpCidr(
            Ipv4Net::new(address, ip_net.prefix())?.trunc(),
        ));
        crate::rules::model::charge_matcher(&matcher)?;
        set.rules.try_push_shared(matcher.clone())?;
        set.categories
            .entry(code.to_ascii_lowercase())
            .or_default()
            .try_push_shared(matcher)?;
    }
    ensure!(
        !set.categories.is_empty(),
        "MMDB contains no IPv4 country records"
    );
    Ok(set)
}

/// Check node pointers and graph depth before using maxminddb's iterator.
/// A cyclic search tree would otherwise make that iterator loop indefinitely.
fn validate_tree(bytes: &[u8], metadata: &maxminddb::Metadata) -> Result<()> {
    ensure!(
        matches!(metadata.ip_version, 4 | 6),
        "unsupported MMDB IP version"
    );
    ensure!(
        metadata.binary_format_major_version == 2,
        "unsupported MMDB binary format version"
    );
    let record_bytes = match metadata.record_size {
        24 => 6,
        28 => 7,
        32 => 8,
        _ => bail!("invalid MMDB node record size"),
    };
    let nodes = usize::try_from(metadata.node_count)?;
    ensure!(nodes > 0, "MMDB search tree is empty");
    let tree_end = nodes
        .checked_mul(record_bytes)
        .context("MMDB tree size overflow")?;
    let marker = b"\xab\xcd\xefMaxMind.com";
    let metadata_start = bytes
        .windows(marker.len())
        .rposition(|window| window == marker)
        .context("MMDB metadata marker is absent")?;
    let data_start = tree_end
        .checked_add(16)
        .context("MMDB tree size overflow")?;
    ensure!(data_start <= metadata_start, "truncated MMDB search tree");
    ensure!(
        bytes[tree_end..data_start].iter().all(|byte| *byte == 0),
        "invalid MMDB data separator"
    );
    let mut edges = Vec::with_capacity(nodes);
    for record in bytes[..tree_end].chunks_exact(record_bytes) {
        let int = |bytes: &[u8]| {
            bytes
                .iter()
                .fold(0usize, |value, byte| (value << 8) | usize::from(*byte))
        };
        let pair = match record_bytes {
            6 => [int(&record[..3]), int(&record[3..])],
            7 => [
                int(&record[..3]) | (usize::from(record[3] >> 4) << 24),
                int(&record[4..]) | (usize::from(record[3] & 0xf) << 24),
            ],
            8 => [int(&record[..4]), int(&record[4..])],
            _ => unreachable!(),
        };
        for pointer in pair {
            if pointer > nodes {
                ensure!(
                    pointer >= nodes + 16,
                    "MMDB pointer addresses reserved bytes"
                );
                let offset = pointer - nodes - 16;
                ensure!(
                    offset < metadata_start - data_start,
                    "MMDB data pointer out of range"
                );
            }
        }
        edges.push(pair);
    }
    let mut states = vec![0u8; nodes];
    let mut heights = vec![0usize; nodes];
    let maximum = usize::from(metadata.ip_version == 6) * 96 + 32;
    fn height(
        node: usize,
        edges: &[[usize; 2]],
        states: &mut [u8],
        heights: &mut [usize],
        depth: usize,
        maximum: usize,
    ) -> Result<usize> {
        ensure!(
            depth < maximum,
            "MMDB search tree exceeds its address width"
        );
        ensure!(states[node] != 1, "cyclic MMDB search tree");
        if states[node] == 2 {
            ensure!(
                depth + heights[node] <= maximum,
                "MMDB search tree exceeds its address width"
            );
            return Ok(heights[node]);
        }
        states[node] = 1;
        let mut subtree = 1;
        for child in edges[node] {
            if child < edges.len() {
                subtree =
                    subtree.max(1 + height(child, edges, states, heights, depth + 1, maximum)?);
            }
        }
        ensure!(
            depth + subtree <= maximum,
            "MMDB search tree exceeds its address width"
        );
        states[node] = 2;
        heights[node] = subtree;
        Ok(subtree)
    }
    height(0, &edges, &mut states, &mut heights, 0, maximum)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // An independently encoded MMDB fixture: one binary tree node, two country
    // records. This tests real MMDB bytes without requiring network downloads.
    fn fixture() -> Vec<u8> {
        fn string(value: &str, out: &mut Vec<u8>) {
            assert!(value.len() < 29);
            out.push(0x40 | value.len() as u8);
            out.extend_from_slice(value.as_bytes());
        }
        fn country(code: &str) -> Vec<u8> {
            let mut out = vec![0xe1];
            string("country", &mut out);
            out.push(0xe1);
            string("iso_code", &mut out);
            string(code, &mut out);
            out
        }
        let cn = country("CN");
        let us = country("US");
        let mut out = vec![0, 0, 17, 0, 0, 17 + cn.len() as u8];
        out.extend_from_slice(&[0; 16]);
        out.extend(cn);
        out.extend(us);
        out.extend_from_slice(b"\xab\xcd\xefMaxMind.com");
        out.push(0xe9);
        for (key, value) in [
            ("binary_format_major_version", 2),
            ("binary_format_minor_version", 0),
            ("ip_version", 4),
            ("record_size", 24),
        ] {
            string(key, &mut out);
            out.extend_from_slice(&[0xa1, value]);
        }
        string("build_epoch", &mut out);
        out.extend_from_slice(&[0x00, 2]);
        string("database_type", &mut out);
        string("Country", &mut out);
        string("description", &mut out);
        out.push(0xe0);
        string("languages", &mut out);
        out.extend_from_slice(&[0x00, 4]);
        string("node_count", &mut out);
        out.extend_from_slice(&[0xc1, 1]);
        out
    }

    #[test]
    fn enumerates_country_networks_from_real_binary_encoding() {
        let set = parse_mmdb(fixture()).unwrap();
        assert_eq!(
            set.category("cn").unwrap(),
            vec![Matcher::IpCidr("0.0.0.0/1".parse().unwrap())]
        );
        assert_eq!(
            set.category("us").unwrap(),
            vec![Matcher::IpCidr("128.0.0.0/1".parse().unwrap())]
        );
        assert_eq!(set.rules.len(), 2);
    }

    #[test]
    fn rejects_truncated_metadata_and_cyclic_or_invalid_tree() {
        assert!(parse_mmdb(vec![]).is_err());
        let bytes = fixture();
        assert!(parse_mmdb(&bytes[..bytes.len() - 1]).is_err());
        let mut cyclic = bytes.clone();
        cyclic[..3].fill(0);
        assert!(parse_mmdb(cyclic).is_err());
        let mut reserved = bytes;
        reserved[..3].copy_from_slice(&[0, 0, 2]);
        assert!(parse_mmdb(reserved).is_err());
    }
}
