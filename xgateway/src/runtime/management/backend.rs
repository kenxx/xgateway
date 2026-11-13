//! Management backend trait adaptation over the runtime bridge.

use super::*;

impl Backend for GatewayApi {
    fn read_view(
        &self,
        endpoint: String,
        query: BTreeMap<String, String>,
    ) -> BoxFuture<'_, ApiResult<ReadView>> {
        Box::pin(async move { self.view(&endpoint, &query).await.map_err(api::map_error) })
    }
    fn prepare_command(&self, path: String, mut body: Value) -> BoxFuture<'_, ApiResult<Value>> {
        Box::pin(async move {
            if path == "/flows/terminate" && body.get("filter").is_some() {
                let current = self.current();
                if body_u32(&body, "expected_generation").map_err(api::map_error)?
                    != current.generation
                {
                    return Err(ApiError::new(
                        "generation_conflict",
                        "configuration changed",
                        409,
                    ));
                }
                let filter = &body["filter"];
                let limit = body_u32(&body, "max_sessions").map_err(api::map_error)? as usize;
                let include_closed = filter["state"] == "closed";
                let scan = self.selector.sessions.bounded_snapshot_filter(
                    include_closed,
                    limit.saturating_add(1),
                    |session| session_matches(session, filter, current.generation),
                );
                if scan.items.len() > limit {
                    return Err(ApiError::new(
                        "invalid_argument",
                        "matched session count exceeds max_sessions",
                        422,
                    ));
                }
                if !scan.complete {
                    return Err(ApiError::new(
                        "resource_limit",
                        "session filter scan incomplete; submit explicit IDs",
                        429,
                    ));
                }
                let ids = scan.items.into_iter().map(|s| s.id).collect::<Vec<_>>();
                body["accepted_ids"] = json!(ids);
            }
            Ok(body)
        })
    }
    fn execute(&self, command: Command) -> BoxFuture<'_, ApiResult<Value>> {
        Box::pin(async move { self.execute_inner(command).await.map_err(api::map_error) })
    }
    fn resolve_preview(
        &self,
        domain: String,
        expected_generation: u32,
        expected_revision: u64,
    ) -> BoxFuture<'_, ApiResult<crate::dns::DnsPreviewAnswer>> {
        Box::pin(async move {
            let (captured, private) = {
                let _commit = self.commit_gate.lock().await;
                self.control
                    .ensure_domain_ready("config")
                    .await
                    .map_err(api::map_error)?;
                let captured = self.current();
                let metadata = self.control.metadata().await.map_err(api::map_error)?;
                if captured.generation != expected_generation
                    || metadata.control_revision != expected_revision
                {
                    return Err(ApiError::new(
                        "generation_conflict",
                        "diagnostic snapshot changed",
                        409,
                    ));
                }
                let private =
                    isolated_selector(&captured, &captured.config).map_err(api::map_error)?;
                (captured, private)
            };
            let transport = Arc::new(ProxyDnsTransport::new_recording(private));
            let mut answer = match DnsState::resolve_preview_using(
                &domain,
                Arc::new(dns_snapshot(&captured)),
                transport.clone(),
            )
            .await
            {
                Ok(answer) => answer,
                Err(_) => {
                    let (attempts, truncated) = transport.preview_trace();
                    return Err(ApiError::new("dependency_unavailable","diagnostic DNS resolution failed",503)
                        .with_details(json!({"diagnostic":{"transport_attempts":attempts,"transport_attempts_truncated":truncated}})));
                }
            };
            (
                answer.transport_attempts,
                answer.transport_attempts_truncated,
            ) = transport.preview_trace();
            Ok(answer)
        })
    }
    fn metrics(&self) -> BoxFuture<'_, ApiResult<String>> {
        Box::pin(async move {
            GatewayMetrics {
                resources: self.resources.clone(),
                selector: self.selector.clone(),
                bpf: self.bpf.clone(),
                telemetry: self.telemetry.clone(),
                dns: self.dns.clone(),
                store: self.store.clone(),
            }
            .render()
            .await
            .map_err(api::map_error)
        })
    }
}
