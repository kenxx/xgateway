//! Automatic reloads submitted through the management command path.

use super::*;

pub(super) async fn automatic_command(
    api: Arc<GatewayApi>,
    actor: String,
    path: &str,
    body: Value,
) -> api::ApiResult<Value> {
    let generation = api.selector.snapshot.load_full().generation;
    let request_id = candidates::opaque_id("req");
    let accepted = api
        .control
        .accept_operation(NewOperation {
            operation_type: if path.contains("providers") {
                "provider.update"
            } else if path.contains("reload") {
                "config.reload"
            } else {
                "config.validate"
            }
            .into(),
            actor: actor.clone(),
            credential_revision: None,
            request_id: request_id.clone(),
            base_generation: generation,
            idempotency_key: None,
            signature: candidates::sha256(
                &serde_json::to_vec(&(path, &body))
                    .map_err(|error| api::map_error(error.into()))?,
            ),
            now: api::now(),
        })
        .await
        .map_err(api::map_error)?;
    let operation = api
        .control
        .start_operation(&accepted.operation.id, "preparing", api::now())
        .await
        .map_err(api::map_error)?;
    let result = api
        .execute(Command {
            method: "POST".into(),
            path: path.into(),
            query: BTreeMap::new(),
            body,
            identity: Identity {
                actor,
                role: crate::config::ApiRole::Admin,
                credential_revision: "system".into(),
            },
            operation: operation.clone(),
        })
        .await;
    let _ = api
        .control
        .finish_operation(&operation.id, result.clone(), api::now())
        .await;
    result
}

pub(super) async fn automatic_reload(
    api: Arc<GatewayApi>,
    actor: String,
    providers_only: bool,
) -> Result<()> {
    if providers_only {
        let generation = api.selector.snapshot.load_full().generation;
        automatic_command(
            api,
            actor,
            "/rule-providers/update",
            json!({"expected_generation":generation}),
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
