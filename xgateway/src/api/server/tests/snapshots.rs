//! Existing snapshots HTTP contract tests.
use super::*;
#[tokio::test]
async fn frozen_pages_hold_generation_and_bind_actor_path_query_and_signature() {
    let fixture = fixture().await;
    let router = router(fixture.app, false);
    let (status, first) = json_response(
        router.clone(),
        request(Method::GET, "/api/v1/flows?limit=1", Some(READ), None, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(first["items"][0]["id"], "session_0");
    let cursor = first["next_cursor"].as_str().unwrap();
    fixture.backend.generation.store(2, Ordering::SeqCst);
    let path = format!("/api/v1/flows?limit=2&cursor={cursor}");
    let (status, second) = json_response(
        router.clone(),
        request(Method::GET, &path, Some(READ), None, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(second["items"].as_array().unwrap().len(), 2);
    assert_eq!(second["meta"]["config_generation"], 1);
    assert!(second["next_cursor"].is_null());
    let (status, _) = json_response(
        router.clone(),
        request(Method::GET, &path, Some(ADMIN), None, None),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let bad_path = format!("/api/v1/nodes?cursor={cursor}");
    let (status, _) = json_response(
        router.clone(),
        request(Method::GET, &bad_path, Some(READ), None, None),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let tampered = format!("/api/v1/flows?cursor={cursor}x");
    let (status, _) = json_response(
        router,
        request(Method::GET, &tampered, Some(READ), None, None),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn snapshot_quota_response_exposes_retry_and_request_id() {
    let fixture = fixture().await;
    let router = router(fixture.app, false);
    let path = "/api/v1/flows?limit=1";
    for _ in 0..4 {
        let (status, _) = json_response(
            router.clone(),
            request(Method::GET, path, Some(READ), None, None),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
    }

    let response = router
        .oneshot(request(Method::GET, path, Some(READ), None, None))
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::TOO_MANY_REQUESTS);
    let retry: u64 = response.headers()["retry-after"]
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!((1..=60).contains(&retry));
    let id = response.headers()["x-request-id"]
        .to_str()
        .unwrap()
        .to_owned();
    let bytes = to_bytes(response.into_body(), 1024 * 1024).await.unwrap();
    let body: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(body["error"]["request_id"], id);
    assert_eq!(body["error"]["details"]["snapshot_count"], 4);
    assert_eq!(body["error"]["details"]["retry_after_seconds"], retry);
}

#[derive(Clone)]
struct DhcpCapture {
    leases: Vec<Value>,
    pools: Vec<Value>,
}

struct DhcpBackend {
    inner: Arc<MockBackend>,
    config: Arc<Config>,
    capture: std::sync::Mutex<DhcpCapture>,
}

impl Backend for DhcpBackend {
    fn read_view(
        &self,
        endpoint: String,
        query: BTreeMap<String, String>,
    ) -> BoxFuture<'_, ApiResult<ReadView>> {
        async move {
            let mut view = self.inner.read_view(endpoint, query).await?;
            let capture = self.capture.lock().unwrap().clone();
            view.config = self.config.clone();
            view.dhcp_leases = capture.leases;
            view.dhcp_pools = capture.pools;
            Ok(view)
        }
        .boxed()
    }

    fn execute(&self, command: Command) -> BoxFuture<'_, ApiResult<Value>> {
        self.inner.execute(command)
    }

    fn resolve_preview(
        &self,
        domain: String,
        expected_generation: u32,
        expected_revision: u64,
    ) -> BoxFuture<'_, ApiResult<crate::dns::DnsPreviewAnswer>> {
        self.inner
            .resolve_preview(domain, expected_generation, expected_revision)
    }

    fn metrics(&self) -> BoxFuture<'_, ApiResult<String>> {
        self.inner.metrics()
    }
}

fn dhcp_pool(lan: &str, subnet: u8, active_dynamic: usize) -> Value {
    json!({
        "lan_id": lan,
        "start": format!("10.{subnet}.0.100"),
        "end": format!("10.{subnet}.0.250"),
        "size": 151,
        "active_dynamic": active_dynamic,
        "active_static_in_pool": 0,
        "offers": 0,
        "held_by_guards": 0,
        "reserved_in_pool": 0,
        "unavailable_unique_ips": active_dynamic,
    })
}

fn dhcp_lease(lan: &str, subnet: u8, host: u8, mac: &str) -> Value {
    json!({
        "lan_id": lan,
        "kind": "lease",
        "lease_id": format!("lease_{lan}_{host}"),
        "mac": mac,
        "ip": format!("10.{subnet}.0.{host}"),
        "hostname": null,
        "static_binding": false,
        "granted_at": "2026-10-13T00:00:00Z",
        "expires_at": "2026-10-13T12:00:00Z",
        "can_revoke": true,
    })
}

async fn dhcp_fixture() -> (Router, Arc<DhcpBackend>) {
    let mut fixture = fixture().await;
    let mut config = fixture.backend.config.as_ref().clone();
    let mut lan_a = config.lans[0].clone();
    lan_a.name = "lan_a".into();
    lan_a.interface = "ens19".into();
    let mut lan_b = lan_a.clone();
    lan_b.name = "lan_b".into();
    lan_b.interface = "ens20".into();
    lan_b.address = "10.89.0.1/24".parse().unwrap();
    lan_b.dhcp.as_mut().unwrap().range = [
        "10.89.0.100".parse().unwrap(),
        "10.89.0.250".parse().unwrap(),
    ];
    lan_b.dhcp.as_mut().unwrap().static_leases.clear();
    config.lans = vec![lan_a, lan_b];
    let backend = Arc::new(DhcpBackend {
        inner: fixture.backend,
        config: Arc::new(config),
        capture: std::sync::Mutex::new(DhcpCapture {
            // Deliberately unordered; the same MAC must survive in both LANs.
            leases: vec![
                dhcp_lease("lan_b", 89, 100, "aa:bb:cc:dd:ee:ff"),
                dhcp_lease("lan_a", 88, 101, "11:22:33:44:55:66"),
                dhcp_lease("lan_a", 88, 100, "aa:bb:cc:dd:ee:ff"),
            ],
            pools: vec![dhcp_pool("lan_a", 88, 2), dhcp_pool("lan_b", 89, 1)],
        }),
    });
    fixture.app.backend = backend.clone();
    (router(fixture.app, false), backend)
}

#[tokio::test]
async fn dhcp_pages_preserve_same_mac_in_each_lan_and_scope_pool_metadata() {
    let (router, _) = dhcp_fixture().await;
    let (status, all) = json_response(
        router.clone(),
        request(Method::GET, "/api/v1/dhcp/leases", Some(READ), None, None),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(all["total"], 3);
    assert_eq!(
        all["items"],
        json!([
            dhcp_lease("lan_a", 88, 100, "aa:bb:cc:dd:ee:ff"),
            dhcp_lease("lan_a", 88, 101, "11:22:33:44:55:66"),
            dhcp_lease("lan_b", 89, 100, "aa:bb:cc:dd:ee:ff"),
        ])
    );
    assert!(all["pool"].is_null());
    assert_eq!(
        all["pools"],
        json!([dhcp_pool("lan_a", 88, 2), dhcp_pool("lan_b", 89, 1)])
    );

    let (status, shared_mac) = json_response(
        router.clone(),
        request(
            Method::GET,
            "/api/v1/dhcp/leases?mac=AA:BB:CC:DD:EE:FF",
            Some(READ),
            None,
            None,
        ),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(shared_mac["total"], 2);
    assert_eq!(shared_mac["items"][0]["lan_id"], "lan_a");
    assert_eq!(shared_mac["items"][1]["lan_id"], "lan_b");
    assert_eq!(shared_mac["pools"], all["pools"]);

    for (lan, subnet, count) in [("lan_a", 88, 2), ("lan_b", 89, 1)] {
        let path = format!("/api/v1/dhcp/leases?lan={lan}");
        let (status, scoped) = json_response(
            router.clone(),
            request(Method::GET, &path, Some(READ), None, None),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(scoped["total"], count);
        assert!(
            scoped["items"]
                .as_array()
                .unwrap()
                .iter()
                .all(|row| row["lan_id"] == lan)
        );
        assert_eq!(scoped["pool"], dhcp_pool(lan, subnet, count));
        assert_eq!(scoped["pools"], json!([dhcp_pool(lan, subnet, count)]));
    }
}

#[tokio::test]
async fn dhcp_cursors_reject_changed_added_and_removed_lan_filters() {
    let (router, _) = dhcp_fixture().await;
    for original_scope in ["&lan=lan_a", ""] {
        let path = format!("/api/v1/dhcp/leases?limit=1{original_scope}");
        let (status, first) = json_response(
            router.clone(),
            request(Method::GET, &path, Some(READ), None, None),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let cursor = first["next_cursor"].as_str().unwrap();
        let changed_scopes: &[&str] = if original_scope.is_empty() {
            &["&lan=lan_a", "&lan=lan_b"]
        } else {
            &["&lan=lan_b", ""]
        };
        for scope in changed_scopes {
            let path = format!("/api/v1/dhcp/leases?cursor={cursor}{scope}");
            let (status, body) = json_response(
                router.clone(),
                request(Method::GET, &path, Some(READ), None, None),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{scope}");
            assert_eq!(body["error"]["code"], "cursor_query_mismatch");
        }
        let path = format!("/api/v1/dhcp/leases?cursor={cursor}{original_scope}");
        let (status, second) = json_response(
            router.clone(),
            request(Method::GET, &path, Some(READ), None, None),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(second["snapshot"], first["snapshot"]);
    }
}

#[tokio::test]
async fn dhcp_continuations_freeze_leases_and_pool_metadata_after_live_updates() {
    for scope in ["", "&lan=lan_a"] {
        let (router, backend) = dhcp_fixture().await;
        let path = format!("/api/v1/dhcp/leases?limit=1{scope}");
        let (status, first) = json_response(
            router.clone(),
            request(Method::GET, &path, Some(READ), None, None),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let cursor = first["next_cursor"].as_str().unwrap();
        {
            let mut capture = backend.capture.lock().unwrap();
            capture.leases.clear();
            capture.pools = vec![dhcp_pool("lan_a", 88, 0), dhcp_pool("lan_b", 89, 0)];
        }
        backend.inner.generation.store(2, Ordering::SeqCst);

        let (status, fresh) = json_response(
            router.clone(),
            request(Method::GET, &path, Some(READ), None, None),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(fresh["items"], json!([]));
        assert_eq!(fresh["meta"]["config_generation"], 2);
        assert_ne!(fresh["pools"], first["pools"]);
        if !scope.is_empty() {
            assert_ne!(fresh["pool"], first["pool"]);
        }

        let path = format!("/api/v1/dhcp/leases?limit=1000&cursor={cursor}{scope}");
        let (status, second) = json_response(
            router.clone(),
            request(Method::GET, &path, Some(READ), None, None),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(second["pool"], first["pool"]);
        assert_eq!(second["pools"], first["pools"]);
        assert_eq!(second["meta"], first["meta"]);
        assert_eq!(second["snapshot"], first["snapshot"]);
        assert_eq!(second["total"], first["total"]);
        assert!(second["next_cursor"].is_null());
        let mut expected = vec![dhcp_lease("lan_a", 88, 101, "11:22:33:44:55:66")];
        if scope.is_empty() {
            expected.push(dhcp_lease("lan_b", 89, 100, "aa:bb:cc:dd:ee:ff"));
        }
        assert_eq!(second["items"], json!(expected));

        // Retried final pages retain the same captured rows and pool metadata.
        let (status, retried) =
            json_response(router, request(Method::GET, &path, Some(READ), None, None)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(retried, second);
    }
}

#[tokio::test]
async fn dhcp_unknown_or_empty_lan_returns_invalid_argument_http_400() {
    let (router, _) = dhcp_fixture().await;
    for scope in ["unknown", "", "LAN_A"] {
        let path = format!("/api/v1/dhcp/leases?lan={scope}");
        let (status, body) = json_response(
            router.clone(),
            request(Method::GET, &path, Some(READ), None, None),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);
        assert_eq!(body["error"]["code"], "invalid_argument");
        assert_eq!(body["error"]["message"], "unknown LAN name");
    }
}
