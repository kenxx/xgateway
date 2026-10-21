//! Existing transport HTTP contract tests.
use super::*;
use crate::api::server::{bind_tcp, bind_unix, serve_tcp, serve_unix};
use tokio::sync::watch;
#[tokio::test]
async fn actual_tcp_listener_serves_authenticated_http_and_shuts_down() {
    let fixture = fixture().await;
    let listener = bind_tcp("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let address = listener.local_addr().unwrap();
    let (tx, rx) = watch::channel(false);
    let task = tokio::spawn(serve_tcp(listener, fixture.app, rx));
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let response = client
        .get(format!("http://{address}/api/v1/system"))
        .bearer_auth(READ)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&response.bytes().await.unwrap()).unwrap()["version"],
        "test"
    );
    tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}
#[tokio::test]
async fn actual_unix_listener_checks_peer_root_and_uses_same_http_contract() {
    if unsafe { libc::geteuid() } != 0 {
        return;
    }
    let fixture = fixture().await;
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("api.sock");
    let listener = bind_unix(&path).unwrap();
    use std::os::unix::fs::PermissionsExt;
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let (tx, rx) = watch::channel(false);
    let task = tokio::spawn(serve_unix(listener, fixture.app, rx));
    let client = reqwest::Client::builder()
        .unix_socket(path.as_path())
        .no_proxy()
        .build()
        .unwrap();
    let response = client
        .get("http://localhost/api/v1/system")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    response.bytes().await.unwrap();
    let response = client
        .post("http://localhost/api/v1/config/validate?wait=1")
        .header("content-type", "application/json")
        .body("{}")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        serde_json::from_slice::<Value>(&response.bytes().await.unwrap()).unwrap()["actor"],
        "unix:0"
    );
    tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}

#[tokio::test]
async fn tcp_shutdown_closes_an_open_sse_stream() {
    let fixture = fixture().await;
    let listener = bind_tcp("127.0.0.1:0".parse().unwrap()).await.unwrap();
    let address = listener.local_addr().unwrap();
    let (tx, rx) = watch::channel(false);
    let task = tokio::spawn(serve_tcp(listener, fixture.app, rx));
    let client = reqwest::Client::builder().no_proxy().build().unwrap();
    let mut response = client
        .get(format!("http://{address}/api/v1/events"))
        .bearer_auth(READ)
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let first = tokio::time::timeout(Duration::from_secs(2), response.chunk())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(
        std::str::from_utf8(&first)
            .unwrap()
            .contains("stream.ready")
    );
    tx.send(true).unwrap();
    tokio::time::timeout(Duration::from_secs(4), task)
        .await
        .unwrap()
        .unwrap()
        .unwrap();
}
