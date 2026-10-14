use super::*;
#[test]
fn host_plan_requires_observed_classifier_and_protection_and_repairs_missing_attachment() {
    let mut plan = crate::api::host::HostPlan {
        dry_run: true,
        config_generation: 1,
        in_sync: Some(true),
        planned: vec![],
        applied: vec![],
        failed: vec![],
        change_ids: vec![],
    };
    include_attachment_plan(&mut plan, "lan0", Some((true, false)));
    assert_eq!(plan.in_sync, Some(false));
    assert!(matches!(&plan.planned[0],HostAction::TcAttach{interface} if interface=="lan0"));
    assert_eq!(combine_host_sync(Some(true), None), None);
    assert_eq!(combine_host_sync(Some(false), None), Some(false));
    assert_eq!(combine_host_sync(Some(true), Some(true)), Some(true));
}
#[test]
fn termination_filters_keep_unknown_attribution_unknown_and_accept_only_proxy_kind() {
    let mut session = crate::proxy::SessionSnapshot {
        id: "session".into(),
        protocol: SessionProtocol::Tcp,
        client: "10.88.0.2:1000".parse().unwrap(),
        destination: "203.0.113.2:443".parse().unwrap(),
        target: 2,
        group: "pick".into(),
        node: "leaf".into(),
        attribution: Default::default(),
        state: SessionState::Active,
        created_at_ms: 1,
        last_activity_at_ms: 2,
        closed_at_ms: None,
        payload_from_client_total: 0,
        payload_to_client_total: 0,
        flow_cookie: None,
        can_terminate: false,
        termination_unavailable_reason: Some("unattributed".into()),
    };
    assert!(session_matches(
        &session,
        &json!({"kind":"proxy_session","target":"pick"}),
        2
    ));
    assert!(!session_matches(
        &session,
        &json!({"kind":"flow_observation"}),
        2
    ));
    assert!(!session_matches(&session, &json!({"stale":false}), 2));
    assert!(!session_matches(&session, &json!({"stale":true}), 2));
    session.attribution.config_generation = Some(1);
    assert!(session_matches(
        &session,
        &json!({"stale":true,"config_generation":1}),
        2
    ));
    assert!(!session_matches(
        &session,
        &json!({"config_generation":2}),
        2
    ));
}
