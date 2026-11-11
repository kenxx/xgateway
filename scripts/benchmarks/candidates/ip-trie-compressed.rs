use std::net::Ipv4Addr;

use ipnet::Ipv4Net;

use super::Decision;

#[derive(Debug, Default)]
struct BuildNode {
    decision: Option<Decision>,
    // Zero is the absent edge; the root is never a child.
    children: [u32; 2],
}

// Unary paths without a decision are compressed after construction. A mask
// validates skipped bits before following the next real branch.
#[derive(Debug)]
struct Node {
    decision: Option<Decision>,
    children: [Option<Box<Node>>; 2],
    network: u32,
    mask: u32,
    branch_bit: u32,
}

/// The trie discards prefixes already covered by an earlier rule. A broader
/// later prefix may remain alongside narrower earlier prefixes, whose longer
/// LPM match preserves their precedence.
#[derive(Debug)]
pub struct IpMatcher {
    root: Node,
    prefixes: Vec<(Ipv4Net, Decision)>,
}

impl Default for IpMatcher {
    fn default() -> Self {
        Self {
            root: Node {
                decision: None,
                children: [None, None],
                network: 0,
                mask: 0,
                branch_bit: 1 << 31,
            },
            prefixes: Vec::new(),
        }
    }
}

impl IpMatcher {
    pub fn compile(rules: impl IntoIterator<Item = (Ipv4Net, Decision)>) -> Self {
        let mut nodes = vec![BuildNode::default()];
        let mut prefixes = Vec::new();
        for (network, decision) in rules {
            let network = network.trunc();
            let address = u32::from(network.network());
            let mut index = 0;
            let mut covered = nodes[index].decision.is_some();
            for depth in 0..network.prefix_len() {
                if covered {
                    break;
                }
                let bit = ((address >> (31 - depth)) & 1) as usize;
                let next = nodes[index].children[bit];
                index = if next == 0 {
                    let next = u32::try_from(nodes.len()).expect("IPv4 trie exceeds u32 arena");
                    nodes.push(BuildNode::default());
                    nodes[index].children[bit] = next;
                    next as usize
                } else {
                    next as usize
                };
                covered = nodes[index].decision.is_some();
            }
            if !covered {
                nodes[index].decision = Some(decision);
                prefixes.push((network, decision));
            }
        }
        Self {
            root: compress(&nodes, 0, 0, 0),
            prefixes,
        }
    }

    pub fn decide(&self, address: Ipv4Addr) -> Option<Decision> {
        let address = u32::from(address);
        let mut node = &self.root;
        let mut decision = None;
        loop {
            if let Some(found) = node.decision {
                if address & node.mask != node.network {
                    return decision;
                }
                decision = Some(found);
            }
            let Some(next) = node.children[usize::from(address & node.branch_bit != 0)].as_deref()
            else {
                return decision;
            };
            node = next;
        }
    }

    pub fn cidrs(&self) -> &[(Ipv4Net, Decision)] {
        &self.prefixes
    }
}

fn compress(build: &[BuildNode], mut index: usize, mut depth: u32, mut network: u32) -> Node {
    while build[index].decision.is_none() {
        let [zero, one] = build[index].children;
        let (next, bit) = match (zero, one) {
            (0, 0) => break,
            (next, 0) => (next, 0),
            (0, next) => (next, 1),
            _ => break,
        };
        network |= bit << (31 - depth);
        depth += 1;
        index = next as usize;
    }
    let mask = if depth == 0 {
        0
    } else {
        u32::MAX << (32 - depth)
    };
    let branch_bit = if depth == 32 { 0 } else { 1 << (31 - depth) };
    let children = std::array::from_fn(|bit| {
        let next = build[index].children[bit];
        (next != 0).then(|| {
            Box::new(compress(
                build,
                next as usize,
                depth + 1,
                network | if bit == 0 { 0 } else { branch_bit },
            ))
        })
    });
    Node {
        decision: build[index].decision,
        children,
        network,
        mask,
        branch_bit,
    }
}

/// Complement the *union*, rather than complementing each CIDR individually.
/// Summarizing intervals avoids exponential splitting for large geoip sets.
pub fn complement(networks: &[Ipv4Net]) -> Vec<Ipv4Net> {
    let mut ranges: Vec<(u64, u64)> = networks
        .iter()
        .map(|net| {
            (
                u32::from(net.network()) as u64,
                u32::from(net.broadcast()) as u64 + 1,
            )
        })
        .collect();
    ranges.sort_unstable();
    let mut cursor = 0;
    let mut result = Vec::new();
    for (start, end) in ranges {
        if start > cursor {
            summarize(cursor, start, &mut result);
        }
        cursor = cursor.max(end);
    }
    if cursor < 1_u64 << 32 {
        summarize(cursor, 1_u64 << 32, &mut result);
    }
    result
}

fn summarize(mut start: u64, end: u64, output: &mut Vec<Ipv4Net>) {
    while start < end {
        let alignment = if start == 0 {
            32
        } else {
            start.trailing_zeros().min(32)
        };
        let fit = 63 - (end - start).leading_zeros();
        let host_bits = alignment.min(fit);
        output.push(
            Ipv4Net::new(Ipv4Addr::from(start as u32), (32 - host_bits) as u8)
                .expect("IPv4 prefix"),
        );
        start += 1_u64 << host_bits;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn decision(rule_id: u16) -> Decision {
        Decision {
            target: rule_id % 3,
            rule_id,
        }
    }

    #[test]
    fn more_specific_later_rules_cannot_override_earlier_cover() {
        let input = [
            ("10.1.0.0/16".parse().unwrap(), decision(0)),
            ("10.0.0.0/8".parse().unwrap(), decision(1)),
            ("10.2.3.4/32".parse().unwrap(), decision(2)),
            ("0.0.0.0/0".parse().unwrap(), decision(3)),
        ];
        let compiled = IpMatcher::compile(input);
        assert_eq!(compiled.cidrs().len(), 3);
        assert_eq!(
            compiled.decide("10.1.2.3".parse().unwrap()),
            Some(decision(0))
        );
        assert_eq!(
            compiled.decide("10.2.3.4".parse().unwrap()),
            Some(decision(1))
        );
        assert_eq!(
            compiled.decide("11.2.3.4".parse().unwrap()),
            Some(decision(3))
        );
    }

    #[test]
    fn inverse_networks_use_union_and_handle_entire_address_space() {
        assert_eq!(complement(&[]), ["0.0.0.0/0".parse::<Ipv4Net>().unwrap()]);
        assert!(complement(&["0.0.0.0/0".parse().unwrap()]).is_empty());
        let ranges = ["0.0.0.0/1".parse().unwrap(), "128.0.0.0/2".parse().unwrap()];
        assert_eq!(
            complement(&ranges),
            ["192.0.0.0/2".parse::<Ipv4Net>().unwrap()]
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(1024))]
        #[test]
        fn lpm_matches_ordered_first_match(input in prop::collection::vec((any::<u32>(), 0_u8..=32), 0..160), addresses in prop::collection::vec(any::<u32>(), 1..64)) {
            let input: Vec<_> = input.into_iter().enumerate().map(|(i, (addr, prefix))| (Ipv4Net::new(addr.into(), prefix).unwrap().trunc(), decision(i as u16))).collect();
            let compiled = IpMatcher::compile(input.iter().copied());
            for address in addresses {
                let address = Ipv4Addr::from(address);
                let expected = input.iter().find(|(net, _)| net.contains(&address)).map(|(_, value)| *value);
                prop_assert_eq!(compiled.decide(address), expected);
            }
        }

        #[test]
        fn complement_matches_negated_union(input in prop::collection::vec((any::<u32>(), 0_u8..=32), 0..80), address in any::<u32>()) {
            let input: Vec<_> = input.into_iter().map(|(addr, prefix)| Ipv4Net::new(addr.into(), prefix).unwrap().trunc()).collect();
            let inverse = complement(&input);
            let address = Ipv4Addr::from(address);
            prop_assert_eq!(inverse.iter().any(|net| net.contains(&address)), !input.iter().any(|net| net.contains(&address)));
        }
    }
}
