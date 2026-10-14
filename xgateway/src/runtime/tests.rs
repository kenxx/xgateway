use super::*;
#[test]
fn monotonic_clock_is_shared_and_increases() {
    let a = monotonic_ns().unwrap();
    let b = monotonic_ns().unwrap();
    assert!(b >= a);
    assert!(b < xgateway_common::CLOSING);
}
#[test]
fn reload_network_fields_reject_before_publication() {
    let old = Config::parse(include_str!("../../../config.example.yaml")).unwrap();
    let mut next = old.clone();
    next.routing.fwmark += 1;
    assert!(reload_compatible(&old, &next).is_err());
    next = old.clone();
    next.rules = vec!["MATCH,DIRECT".into()];
    assert!(reload_compatible(&old, &next).is_ok());
}
#[test]
fn lpm_keys_keep_network_byte_order() {
    let rules = Rules::compile(
        &["IP-CIDR,10.0.0.0/8,DIRECT".into(), "MATCH,REJECT".into()],
        &BTreeMap::new(),
        &BTreeMap::new(),
    )
    .unwrap();
    let entry = cidrs(&rules, 1)[0];
    assert_eq!(entry.0.address.to_ne_bytes(), [10, 0, 0, 0]);
    assert_eq!(entry.0.prefix_len, 8);
}
