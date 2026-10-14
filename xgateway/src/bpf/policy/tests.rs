use super::*;
use xgateway_common::ipv4_key;

#[test]
fn cidr_diff_keeps_unchanged_prefixes_and_orders_upserts_before_removals() {
    let a = CidrPrefix {
        prefix_len: 8,
        address: ipv4_key([10, 0, 0, 0]),
    };
    let b = CidrPrefix {
        prefix_len: 24,
        address: ipv4_key([192, 0, 2, 0]),
    };
    let c = CidrPrefix {
        prefix_len: 16,
        address: ipv4_key([172, 16, 0, 0]),
    };
    let entry = CidrEntry {
        target: DIRECT,
        rule_id: 1,
        generation: 1,
    };
    let changed = CidrEntry {
        target: 2,
        rule_id: 2,
        generation: 2,
    };
    let old = BTreeMap::from([(a, entry), (b, entry)]);
    let next = BTreeMap::from([(a, changed), (c, entry)]);
    let (upserts, removals) = cidr_diff(&old, &next);
    assert_eq!(upserts.len(), 2);
    assert_eq!(removals, [b]);
    assert!(upserts.contains(&(a, changed)));
    assert!(upserts.contains(&(c, entry)));
}
#[test]
fn validate_abi_keys_and_marks() {
    let config = Config {
        dns_port: 53,
        fwmark: 1,
        ..Config::default()
    };
    validate_config(&config).unwrap();
    assert!(
        validate_config(&Config {
            fwmark: group_socket_mark(2),
            ..config
        })
        .is_err()
    );
    let invalid = CidrPrefix {
        prefix_len: 8,
        address: ipv4_key([10, 1, 0, 0]),
    };
    assert!(validate_cidrs(&[(invalid, CidrEntry::default())]).is_err());
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Put(CidrPrefix),
    Delete(CidrPrefix),
}
struct MockCidr {
    entries: BTreeMap<CidrPrefix, CidrEntry>,
    operations: Vec<Op>,
    fail_at: Option<usize>,
}
impl MockCidr {
    fn fail(&mut self, operation: Op) -> Result<()> {
        self.operations.push(operation);
        if self.fail_at == Some(self.operations.len()) {
            anyhow::bail!("injected syscall failure");
        }
        Ok(())
    }
}
impl CidrWriter for MockCidr {
    fn put(&mut self, prefix: CidrPrefix, entry: CidrEntry) -> Result<()> {
        self.fail(Op::Put(prefix))?;
        self.entries.insert(prefix, entry);
        Ok(())
    }
    fn delete(&mut self, prefix: CidrPrefix) -> Result<()> {
        self.fail(Op::Delete(prefix))?;
        self.entries.remove(&prefix);
        Ok(())
    }
}
#[test]
fn map_delta_updates_are_ordered_and_failures_restore_previous_policy() {
    let broad = CidrPrefix {
        prefix_len: 8,
        address: ipv4_key([10, 0, 0, 0]),
    };
    let narrow = CidrPrefix {
        prefix_len: 16,
        address: ipv4_key([10, 20, 0, 0]),
    };
    let extra = CidrPrefix {
        prefix_len: 16,
        address: ipv4_key([172, 16, 0, 0]),
    };
    let entry = CidrEntry {
        target: DIRECT,
        rule_id: 1,
        generation: 1,
    };
    let old = BTreeMap::from([(narrow, entry)]);
    let next = BTreeMap::from([(broad, entry), (extra, entry)]);
    let mut successful = MockCidr {
        entries: old.clone(),
        operations: Vec::new(),
        fail_at: None,
    };
    apply_cidr_update(&mut successful, &old, &next).unwrap();
    assert_eq!(successful.entries, next);
    assert_eq!(
        successful.operations,
        [Op::Put(broad), Op::Put(extra), Op::Delete(narrow)]
    );
    for fail_at in 1..=3 {
        let mut failing = MockCidr {
            entries: old.clone(),
            operations: Vec::new(),
            fail_at: Some(fail_at),
        };
        assert!(apply_cidr_update(&mut failing, &old, &next).is_err());
        assert_eq!(failing.entries, old, "rollback after operation {fail_at}");
    }
}
