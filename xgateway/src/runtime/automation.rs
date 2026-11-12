//! Automatic reloads submitted through the management command path.

use super::*;

pub(super) async fn automatic_command(
    api: Arc<GatewayApi>,
    actor: String,
    path: &str,
    body: Value,
) -> api::ApiResult<Value> {
    automatic_command_selected(api, actor, path, body, None).await
}
async fn automatic_command_selected(
    api: Arc<GatewayApi>,
    actor: String,
    path: &str,
    body: Value,
    selected: Option<BTreeSet<String>>,
) -> api::ApiResult<Value> {
    let mut typed = api::commands::ControlCommand::parse("POST", path, &BTreeMap::new(), &body)?;
    if let api::commands::ControlCommand::UpdateProviders { names, .. } = &mut typed {
        *names = selected;
    }
    let generation = api.selector.snapshot.load_full().generation;
    let request_id = candidates::opaque_id("req");
    let path = path.to_owned();
    let accepted = api
        .runner
        .accept_and_submit(
            api.clone(),
            api.control.clone(),
            NewOperation {
                operation_type: typed.operation_type().into(),
                actor: actor.clone(),
                credential_revision: None,
                request_id,
                base_generation: generation,
                idempotency_key: None,
                signature: api::persistence::canonical_request_signature("POST", &path, &[], &body),
                now: api::now(),
            },
            move |operation| Command {
                control: typed,
                method: "POST".into(),
                path,
                query: BTreeMap::new(),
                body,
                identity: Identity {
                    actor,
                    role: crate::config::ApiRole::Admin,
                    credential_revision: "system".into(),
                },
                operation,
            },
            None,
        )
        .await
        .map_err(|_| ApiError::new("interrupted", "operation acceptance owner stopped", 503))??;
    let completion = accepted.completion.ok_or_else(|| {
        ApiError::new("internal", "automatic operation unexpectedly replayed", 500)
    })?;
    completion
        .await
        .map_err(|_| ApiError::new("interrupted", "operation runner stopped", 503))?
}

pub(super) async fn automatic_reload(
    api: Arc<GatewayApi>,
    actor: String,
    providers_only: bool,
    selected: BTreeSet<String>,
) -> Result<()> {
    if providers_only {
        let generation = api.selector.snapshot.load_full().generation;
        automatic_command_selected(
            api,
            actor,
            "/rule-providers/update",
            json!({"expected_generation":generation}),
            Some(selected),
        )
        .await?;
    } else {
        let validated =
            automatic_command(api.clone(), actor.clone(), "/config/validate", json!({})).await?;
        let id = validated["candidate_id"]
            .as_str()
            .context("automatic validation returned no candidate")?;
        let generation = validated["base_generation"]
            .as_u64()
            .context("automatic validation returned no generation")?;
        automatic_command(
            api,
            actor,
            "/config/reload",
            json!({"candidate_id":id,"expected_generation":generation}),
        )
        .await?;
    }
    Ok(())
}
