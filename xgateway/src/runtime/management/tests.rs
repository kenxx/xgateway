use super::*;
#[path = "builtin_tests.rs"]
mod builtin_tests;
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

fn multi_lan_config() -> Config {
    let mut config = Config::parse(include_str!("../../../../config.example.yaml")).unwrap();
    config.lans[0].name = "primary".into();
    config.lans[0].interface = "lan-main".into();
    config.lans[0].address = "10.88.0.1/24".parse().unwrap();
    config.lans[0].dhcp.as_mut().unwrap().range = [
        "10.88.0.100".parse().unwrap(),
        "10.88.0.200".parse().unwrap(),
    ];
    config.lans[0].dhcp.as_mut().unwrap().static_leases.clear();
    let mut guest = config.lans[0].clone();
    guest.name = "guest".into();
    guest.interface = "lan-guest".into();
    guest.address = "10.89.0.1/24".parse().unwrap();
    guest.dhcp.as_mut().unwrap().range = [
        "10.89.0.100".parse().unwrap(),
        "10.89.0.200".parse().unwrap(),
    ];
    config.lans.push(guest);
    config.validate().unwrap();
    config
}

#[test]
fn multi_lan_topology_requires_restart_but_reordering_and_dhcp_changes_do_not() {
    let config = multi_lan_config();
    let mut reordered = config.clone();
    reordered.lans.reverse();
    assert!(restart_fields(&config, &reordered).is_empty());

    let mut dhcp = config.clone();
    dhcp.lans[1].dhcp.as_mut().unwrap().range[0] = "10.89.0.150".parse().unwrap();
    dhcp.lans[1].dhcp.as_mut().unwrap().lease = Duration::from_secs(3600);
    dhcp.lans[1]
        .dhcp
        .as_mut()
        .unwrap()
        .static_leases
        .push(crate::config::StaticLease {
            egress: None,
            mac: "02:00:00:00:00:01".into(),
            ip: "10.89.0.50".parse().unwrap(),
        });
    dhcp.validate().unwrap();
    assert!(restart_fields(&config, &dhcp).is_empty());
    let difference = preparation::config_diff(&config, &dhcp);
    assert_eq!(difference["lans"]["changed"], json!(["guest"]));
    assert_eq!(difference["lans"]["added"], json!([]));
    assert_eq!(difference["lans"]["removed"], json!([]));
    assert_eq!(difference["host"]["changed"], false);

    let edits: [fn(&mut Config); 5] = [
        |next| next.lans[0].name = "renamed".into(),
        |next| next.lans[0].interface = "lan-new".into(),
        |next| next.lans[0].address = "10.88.0.2/24".parse().unwrap(),
        |next| {
            next.lans.pop();
        },
        |next| {
            let mut extra = next.lans[1].clone();
            extra.name = "office".into();
            extra.interface = "lan-office".into();
            extra.address = "10.90.0.1/24".parse().unwrap();
            extra.dhcp.as_mut().unwrap().range = [
                "10.90.0.100".parse().unwrap(),
                "10.90.0.200".parse().unwrap(),
            ];
            next.lans.push(extra);
        },
    ];
    for edit in edits {
        let mut next = config.clone();
        edit(&mut next);
        next.validate().unwrap();
        assert_eq!(restart_fields(&config, &next), vec!["lans"]);
        assert_eq!(
            preparation::config_diff(&config, &next)["host"]["changed"],
            true
        );
    }
}

#[test]
fn multi_lan_diff_reports_scope_rename_as_add_remove_and_endpoint_changes_by_name() {
    let config = multi_lan_config();
    let mut next = config.clone();
    next.lans[0].address = "10.88.0.2/24".parse().unwrap();
    next.lans[1].name = "office".into();
    let difference = preparation::config_diff(&config, &next);
    assert_eq!(difference["lans"]["changed"], json!(["primary"]));
    assert_eq!(difference["lans"]["removed"], json!(["guest"]));
    assert_eq!(difference["lans"]["added"], json!(["office"]));
}

#[test]
fn multi_lan_revoke_requires_explicit_valid_scope_and_keeps_single_lan_compatibility() {
    let mut config = multi_lan_config();
    let missing = revoke_lan(&config, &BTreeMap::new()).unwrap_err();
    assert_eq!(missing.code, "invalid_argument");
    assert_eq!(missing.http_status, 400);
    assert_eq!(missing.details["lans"], json!(["primary", "guest"]));
    for name in ["unknown", "", "PRIMARY"] {
        let query = BTreeMap::from([("lan".into(), name.into())]);
        let error = revoke_lan(&config, &query).unwrap_err();
        let mapped = api::map_error(error.into());
        assert_eq!(mapped.code, "invalid_argument");
        assert_eq!(mapped.http_status, 400);
    }
    let query = BTreeMap::from([("lan".into(), "guest".into())]);
    assert_eq!(revoke_lan(&config, &query).unwrap(), "guest");

    config.lans.remove(0);
    assert_eq!(revoke_lan(&config, &BTreeMap::new()).unwrap(), "guest");
    let old_default = BTreeMap::from([("lan".into(), "default".into())]);
    assert_eq!(
        revoke_lan(&config, &old_default).unwrap_err().http_status,
        400
    );
}

#[tokio::test]
async fn multi_lan_revoke_recovery_keeps_persisted_scope_after_restart_or_lan_removal() {
    use crate::api::persistence::{NewOperation, OperationStatus};
    let both = multi_lan_config();
    let mut only_primary = both.clone();
    only_primary.lans.pop();
    let mut only_guest = both.clone();
    only_guest.lans.remove(0);
    let mut only_default = only_primary.clone();
    only_default.lans[0].name = "default".into();
    let cases = [
        (both, Some("guest"), "guest", true),
        (only_primary, Some("guest"), "guest", false),
        (only_guest, None, "default", false),
        (only_default, None, "default", true),
    ];
    for (config, requested_lan, expected_lan, active) in cases {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("control.db");
        let control = ControlStore::open(Store::open(&path).await.unwrap())
            .await
            .unwrap();
        let operation = control
            .accept_operation(NewOperation {
                operation_type: "dhcp.revoke".into(),
                actor: "api:admin".into(),
                credential_revision: Some("credential".into()),
                request_id: "request".into(),
                base_generation: 1,
                idempotency_key: Some("revoke".into()),
                signature: "revoke-signature".into(),
                now: 100,
            })
            .await
            .unwrap()
            .operation;
        control
            .start_operation(&operation.id, "executing", 100)
            .await
            .unwrap();
        let mut after = json!({"lease_id":"lease_same_mac"});
        let mut target = json!({"mac":"02:00:00:00:00:01","lease_id":"lease_same_mac"});
        if let Some(lan) = requested_lan {
            after["lan_id"] = json!(lan);
            target["lan_id"] = json!(lan);
        }
        let request = NewIntent {
            domain: requested_lan.map_or_else(
                || "dhcp:02:00:00:00:00:01".into(),
                |lan| format!("dhcp:{lan}:02:00:00:00:00:01"),
            ),
            kind: "dhcp".into(),
            action: "lease.revoked".into(),
            operation_id: Some(operation.id.clone()),
            expected_generation: 1,
            target_generation: None,
            advance_revision: true,
            actor: "api:admin".into(),
            credential_revision: Some("credential".into()),
            request_id: Some("request".into()),
            target,
            before: Value::Null,
            after,
            event_type: Some("dhcp.lease_revoked".into()),
            now: 100,
        };
        let persisted_lan = expected_lan.to_owned();
        let persisted_ip = if expected_lan == "guest" {
            "10.89.0.100"
        } else {
            "10.88.0.100"
        };
        control
            .prepare_intent_with(request, move |tx| {
                tx.execute(
                    "INSERT INTO dhcp_revocation_guard
                 (lan_id,lease_id,mac,ip,hold_until,boot_id,deadline_ms,lease_duration,degraded)
                 VALUES (?1,'lease_same_mac','02:00:00:00:00:01',?2,1000,'boot',1000000,3600,0)",
                    rusqlite::params![persisted_lan, persisted_ip],
                )?;
                Ok(())
            })
            .await
            .unwrap();
        drop(control);

        let control = ControlStore::open(Store::open(&path).await.unwrap())
            .await
            .unwrap();
        let pending = control.pending_intents().await.unwrap();
        assert_eq!(pending.len(), 1);
        recover_dhcp_intent(&control, &config, &pending[0], 200)
            .await
            .unwrap();
        let result = control.operation(&operation.id).await.unwrap().unwrap();
        assert_eq!(result.status, OperationStatus::Succeeded);
        let recovered = result.result.unwrap();
        assert_eq!(recovered["recovered"], true);
        assert_eq!(recovered["lan_id"], expected_lan);
        assert_eq!(recovered["lan_active"], active);
        assert!(control.pending_intents().await.unwrap().is_empty());
        let guard_lan = control
            .store()
            .with_connection(|connection| {
                Ok(connection.query_row(
                    "SELECT lan_id FROM dhcp_revocation_guard WHERE lease_id='lease_same_mac'",
                    [],
                    |row| row.get::<_, String>(0),
                )?)
            })
            .await
            .unwrap();
        assert_eq!(guard_lan, expected_lan);
    }
}

#[test]
fn enabling_or_disabling_dhcp_requires_restart_on_the_affected_lan() {
    let before = multi_lan_config();
    let mut after = before.clone();
    after.lans[1].dhcp = None;
    after.validate().unwrap();
    assert_eq!(restart_fields(&before, &after), vec!["lans.dhcp"]);
    assert_eq!(restart_fields(&after, &before), vec!["lans.dhcp"]);
    assert_eq!(before.lans[0], after.lans[0]);
}
