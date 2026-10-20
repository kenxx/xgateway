//! Exercise the durable selection protocol used by the management command.
use super::*;
use crate::{
    api::persistence::NewOperation,
    config::{GroupConfig, GroupKind},
    group::GroupManager,
};
use std::net::Ipv4Addr;

fn group(members: &[&str], default: &str) -> GroupConfig {
    GroupConfig {
        name: "proxy".into(),
        kind: GroupKind::Select {
            members: members.iter().map(|name| (*name).into()).collect(),
            default: default.into(),
        },
    }
}

async fn selection_intent(control: &ControlStore, member: Option<&str>, now: i64) -> CommitIntent {
    let current = control.selection("proxy").await.unwrap();
    let operation = control
        .accept_operation(NewOperation {
            operation_type: "selection.set".into(),
            actor: "api:admin".into(),
            credential_revision: Some("credential".into()),
            request_id: format!("request-{now}"),
            base_generation: 1,
            idempotency_key: None,
            signature: format!("selection-{now}"),
            now,
        })
        .await
        .unwrap()
        .operation;
    control
        .start_operation(&operation.id, "committing", now)
        .await
        .unwrap();
    control
        .prepare_selection(SelectionMutation {
            group: "proxy".into(),
            member: member.map(str::to_owned),
            expected_generation: 1,
            expected_revision: current.revision,
            operation_id: operation.id,
            now,
        })
        .await
        .unwrap()
}

#[tokio::test]
async fn builtin_management_selection_publication_survives_restart_and_yaml_default_reload() {
    for builtin in ["DIRECT", "REJECT"] {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("control.db");
        let config = Config::parse(include_str!("../../../../config.example.yaml")).unwrap();
        let node = &config.nodes[0].name;
        let definitions = vec![group(&[node, "DIRECT", "REJECT"], node)];
        let store = Store::open(&path).await.unwrap();
        let control = ControlStore::open(store.clone()).await.unwrap();
        let manager = GroupManager::with_store(&definitions, &config.nodes, store.clone())
            .await
            .unwrap();
        let prepared = selection_intent(&control, Some(builtin), 100).await;
        manager
            .set_selection_in_memory("proxy", Some(builtin))
            .unwrap();
        assert_eq!(control.selection("proxy").await.unwrap().member, None);
        assert!(store.load_selections().await.unwrap().is_empty());
        control
            .publish_intent(&prepared.id, json!({"selected":builtin}), 101)
            .await
            .unwrap();
        assert_eq!(
            control.selection("proxy").await.unwrap().member.as_deref(),
            Some(builtin)
        );
        assert_eq!(
            store.get_selection("proxy").await.unwrap().as_deref(),
            Some(builtin)
        );
        assert_eq!(manager.selected_source("proxy"), "api");
        drop(manager);
        drop(control);
        drop(store);

        let store = Store::open(&path).await.unwrap();
        let control = ControlStore::open(store.clone()).await.unwrap();
        let changed_default = if builtin == "DIRECT" {
            "REJECT"
        } else {
            "DIRECT"
        };
        let definitions = vec![group(&[node, "DIRECT", "REJECT"], changed_default)];
        let manager = GroupManager::with_store(&definitions, &config.nodes, store.clone())
            .await
            .unwrap();
        assert_eq!(manager.selected_member("proxy").as_deref(), Some(builtin));
        assert_eq!(manager.selected_source("proxy"), "api");
        assert_eq!(
            manager
                .select_target("proxy", Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, None)
                .unwrap()
                .name(),
            builtin
        );
        let candidate = manager
            .prepare_reload(&[group(&[node, "DIRECT", "REJECT"], node)], &config.nodes)
            .unwrap();
        assert_eq!(candidate.selected_member("proxy").as_deref(), Some(builtin));
        assert_eq!(candidate.selected_source("proxy"), "api");

        let reset = selection_intent(&control, None, 102).await;
        manager.set_selection_in_memory("proxy", None).unwrap();
        control
            .publish_intent(&reset.id, json!({"selected":changed_default}), 103)
            .await
            .unwrap();
        assert_eq!(control.selection("proxy").await.unwrap().member, None);
        assert_eq!(
            manager.selected_member("proxy").as_deref(),
            Some(changed_default)
        );
        assert_eq!(manager.selected_source("proxy"), "default");
        assert_eq!(
            control.selection("proxy").await.unwrap().revision,
            reset.control_revision
        );
        drop(candidate);
        drop(manager);
        drop(control);
        drop(store);
        let reopened = Store::open(&path).await.unwrap();
        let manager = GroupManager::with_store(&definitions, &config.nodes, reopened.clone())
            .await
            .unwrap();
        assert_eq!(
            manager.selected_member("proxy").as_deref(),
            Some(changed_default)
        );
        assert_eq!(manager.selected_source("proxy"), "default");
        assert!(reopened.load_selections().await.unwrap().is_empty());
    }
}

#[tokio::test]
async fn builtin_management_pending_selection_recovers_original_terminal_effect() {
    for builtin in ["DIRECT", "REJECT"] {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("control.db");
        let store = Store::open(&path).await.unwrap();
        let control = ControlStore::open(store.clone()).await.unwrap();
        let pending = selection_intent(&control, Some(builtin), 200).await;
        assert_eq!(pending.domain, "selection:proxy");
        assert_eq!(pending.after["member"], builtin);
        drop(control);
        drop(store);
        let store = Store::open(&path).await.unwrap();
        let control = ControlStore::open(store.clone()).await.unwrap();
        let manager = GroupManager::with_store(
            &[group(&["DIRECT", "REJECT"], "DIRECT")],
            &[],
            store.clone(),
        )
        .await
        .unwrap();
        let intents = control.pending_intents().await.unwrap();
        assert_eq!(intents.len(), 1);
        let effect = &intents[0];
        assert_eq!(effect.id, pending.id);
        // Recovery repeats the exact named effect before publishing, matching
        // GatewayApi::recover, and does not fabricate an SS node definition.
        manager
            .set_selection_in_memory(
                effect.after["group"].as_str().unwrap(),
                effect.after["member"].as_str(),
            )
            .unwrap();
        control
            .publish_intent(&effect.id, json!({"recovered":true}), 201)
            .await
            .unwrap();
        assert_eq!(
            manager
                .select_target("proxy", Ipv4Addr::LOCALHOST, Ipv4Addr::LOCALHOST, None)
                .unwrap()
                .name(),
            builtin
        );
        assert_eq!(
            store.get_selection("proxy").await.unwrap().as_deref(),
            Some(builtin)
        );
        assert!(control.pending_intents().await.unwrap().is_empty());
        assert_eq!(
            control.selection("proxy").await.unwrap().revision,
            pending.control_revision
        );
    }
}

#[tokio::test]
async fn builtin_management_reload_removes_invalid_override_and_keeps_old_snapshot() {
    for builtin in ["DIRECT", "REJECT"] {
        let store = Store::open(":memory:").await.unwrap();
        let control = ControlStore::open(store.clone()).await.unwrap();
        let manager = GroupManager::with_store(
            &[group(&["DIRECT", "REJECT"], "DIRECT")],
            &[],
            store.clone(),
        )
        .await
        .unwrap();
        let selected = selection_intent(&control, Some(builtin), 300).await;
        manager
            .set_selection_in_memory("proxy", Some(builtin))
            .unwrap();
        control
            .publish_intent(&selected.id, json!({"selected":builtin}), 301)
            .await
            .unwrap();
        let remaining = if builtin == "DIRECT" {
            "REJECT"
        } else {
            "DIRECT"
        };
        let candidate = manager
            .prepare_reload(&[group(&[remaining], remaining)], &[])
            .unwrap();
        assert_eq!(
            candidate.selected_member("proxy").as_deref(),
            Some(remaining)
        );
        assert_eq!(candidate.selected_source("proxy"), "default");
        assert_eq!(manager.selected_member("proxy").as_deref(), Some(builtin));
        // Preparing a reload cannot erase durable overrides until publication.
        assert_eq!(
            store.get_selection("proxy").await.unwrap().as_deref(),
            Some(builtin)
        );
        candidate.persist_choices().await.unwrap();
        assert_eq!(store.get_selection("proxy").await.unwrap(), None);
        assert_eq!(
            control.selection("proxy").await.unwrap().revision,
            selected.control_revision
        );
        assert_eq!(manager.selected_member("proxy").as_deref(), Some(builtin));
    }
}
