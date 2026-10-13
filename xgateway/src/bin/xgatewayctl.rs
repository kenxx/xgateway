//! A management API client. Commands use the same HTTP contract over TCP or UDS.
use anyhow::{Context, Result, bail};
use clap::Parser;
use reqwest::{Client, Method, Url};
use serde_json::Value;
use std::{path::PathBuf, time::Duration};

#[derive(Debug, Parser)]
#[command(about = "xgateway HTTP/Unix socket management client", version)]
struct Arguments {
    /// TCP API base URL, for example http://127.0.0.1:9091.
    #[arg(long, conflicts_with = "unix_socket")]
    url: Option<String>,
    /// Unix socket path; defaults to /run/xgateway/api.sock.
    #[arg(long, conflicts_with = "url")]
    unix_socket: Option<PathBuf>,
    /// Bearer token file; token values are never printed.
    #[arg(long)]
    token_file: Option<PathBuf>,
    /// JSON request body.
    #[arg(long)]
    data: Option<String>,
    /// Wait for a write operation for 0..30 seconds.
    #[arg(long, value_parser = clap::value_parser!(u8).range(0..=30))]
    wait: Option<u8>,
    #[arg(long)]
    idempotency_key: Option<String>,
    /// GET, POST, PUT, DELETE, or openapi.
    command: String,
    /// Resource path, for example /groups or /api/v1/system.
    path: Option<String>,
}

fn request_url(base: &str, resource: &str, wait: Option<u8>) -> Result<Url> {
    if resource.starts_with("//") || resource.contains("://") {
        bail!("resource must be a path on the configured API host")
    }
    let base = Url::parse(base).context("invalid API URL")?;
    if !matches!(base.scheme(), "http" | "https")
        || base.host_str().is_none()
        || !base.username().is_empty()
        || base.password().is_some()
    {
        bail!("API URL must be HTTP/HTTPS without embedded credentials")
    }
    let path = if resource.starts_with("/api/v1/") || resource == "/metrics" {
        resource.to_owned()
    } else {
        format!("/api/v1/{}", resource.trim_start_matches('/'))
    };
    let mut url = base.join(&path).context("invalid API resource path")?;
    if url.fragment().is_some() {
        bail!("resource path must not contain a fragment")
    }
    if let Some(wait) = wait {
        if url.query_pairs().any(|(key, _)| key == "wait") {
            bail!("wait was supplied both in the path and as an option")
        }
        url.query_pairs_mut().append_pair("wait", &wait.to_string());
    }
    Ok(url)
}
fn response_failed(status: reqwest::StatusCode, value: &Value) -> bool {
    !status.is_success() || value.get("status").and_then(Value::as_str) == Some("failed")
}

async fn run(arguments: Arguments) -> Result<bool> {
    if arguments.command.eq_ignore_ascii_case("openapi") {
        if arguments.path.is_some() || arguments.data.is_some() {
            bail!("openapi takes no path or request body")
        }
        println!(
            "{}",
            serde_json::to_string_pretty(&xgateway::api::openapi::document())?
        );
        return Ok(true);
    }
    let method = Method::from_bytes(arguments.command.to_ascii_uppercase().as_bytes())
        .context("invalid HTTP method")?;
    if !matches!(
        method,
        Method::GET | Method::POST | Method::PUT | Method::DELETE
    ) {
        bail!("supported methods: GET, POST, PUT, DELETE")
    }
    if method == Method::GET
        && (arguments.data.is_some()
            || arguments.wait.is_some()
            || arguments.idempotency_key.is_some())
    {
        bail!("GET does not accept data, wait or an idempotency key")
    }
    let resource = arguments.path.context("resource path required")?;
    let url = request_url(
        arguments.url.as_deref().unwrap_or("http://localhost"),
        &resource,
        arguments.wait,
    )?;
    let mut builder = Client::builder()
        .timeout(Duration::from_secs(40))
        .redirect(reqwest::redirect::Policy::none());
    if url.host_str() == Some("localhost")
        || url
            .host_str()
            .and_then(|host| host.parse::<std::net::IpAddr>().ok())
            .is_some_and(|ip| ip.is_loopback())
    {
        builder = builder.no_proxy();
    }
    if arguments.url.is_none() {
        builder = builder
            .unix_socket(
                arguments
                    .unix_socket
                    .unwrap_or_else(|| PathBuf::from("/run/xgateway/api.sock")),
            )
            .no_proxy();
    }
    let client = builder.build().context("create management HTTP client")?;
    let mut request = client.request(method.clone(), url);
    if let Some(path) = arguments.token_file {
        let token = tokio::fs::read_to_string(path)
            .await
            .context("read Bearer token file")?;
        let token = token.trim_end_matches(['\r', '\n']);
        if token.is_empty()
            || token.len() > 4096
            || !token.bytes().all(|byte| byte.is_ascii_graphic())
        {
            bail!("token file must contain a nonempty ASCII token")
        }
        request = request.bearer_auth(token);
    }
    if let Some(key) = arguments.idempotency_key {
        if key.is_empty()
            || key.len() > 128
            || !key.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
        {
            bail!("idempotency key must contain 1..128 visible ASCII characters")
        }
        request = request.header("idempotency-key", key);
    }
    if let Some(data) = arguments.data {
        let value: Value = serde_json::from_str(&data).context("invalid JSON data")?;
        request = request
            .header("content-type", "application/json")
            .body(serde_json::to_vec(&value)?);
    }
    let response = request.send().await.context("connect to management API")?;
    let status = response.status();
    let bytes = response.bytes().await.context("read API response")?;
    if resource == "/metrics" {
        println!(
            "{}",
            std::str::from_utf8(&bytes).context("metrics response is not UTF-8")?
        );
        return Ok(status.is_success());
    }
    let value: Value = serde_json::from_slice(&bytes).context("API response is not JSON")?;
    println!("{}", serde_json::to_string_pretty(&value)?);
    Ok(!response_failed(status, &value))
}
#[tokio::main]
async fn main() {
    match run(Arguments::parse()).await {
        Ok(true) => {}
        Ok(false) => std::process::exit(1),
        Err(error) => {
            eprintln!("xgatewayctl: {error:#}");
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn url_paths_queries_and_wait_are_preserved() {
        let url = request_url("http://127.0.0.1:9091", "/groups?limit=2", None).unwrap();
        assert_eq!(url.as_str(), "http://127.0.0.1:9091/api/v1/groups?limit=2");
        assert_eq!(
            request_url("http://localhost", "/api/v1/config/reload", Some(30))
                .unwrap()
                .query(),
            Some("wait=30")
        );
        assert!(request_url("http://localhost", "/config/reload?wait=1", Some(2)).is_err());
    }
    #[test]
    fn token_host_cannot_be_redirected_by_resource() {
        for path in [
            "//other.example/system",
            "http://other.example/system",
            "/system#fragment",
        ] {
            assert!(request_url("http://localhost", path, None).is_err());
        }
        assert!(request_url("http://user:secret@localhost", "/system", None).is_err());
    }
    #[test]
    fn terminal_failed_operation_sets_failure_exit_status() {
        assert!(response_failed(
            reqwest::StatusCode::OK,
            &serde_json::json!({"status":"failed"})
        ));
        assert!(response_failed(
            reqwest::StatusCode::FORBIDDEN,
            &Value::Null
        ));
        assert!(!response_failed(
            reqwest::StatusCode::ACCEPTED,
            &serde_json::json!({"status":"running"})
        ));
    }
    #[test]
    fn clap_supports_default_uds_and_rejects_conflicting_transports() {
        let args = Arguments::try_parse_from(["xgatewayctl", "GET", "/system"]).unwrap();
        assert!(args.url.is_none());
        assert!(args.unix_socket.is_none());
        assert!(
            Arguments::try_parse_from([
                "xgatewayctl",
                "--url",
                "http://localhost",
                "--unix-socket",
                "/tmp/api.sock",
                "GET",
                "/system"
            ])
            .is_err()
        );
        assert!(
            Arguments::try_parse_from(["xgatewayctl", "--wait", "31", "POST", "/config/validate"])
                .is_err()
        );
    }
}

#[cfg(test)]
mod http_tests {
    use super::*;
    use axum::{Json, Router, http::HeaderMap, routing::post};
    use serde_json::json;
    #[tokio::test]
    async fn client_sends_token_json_wait_and_idempotency_over_http() {
        async fn handler(
            headers: HeaderMap,
            axum::extract::Query(query): axum::extract::Query<
                std::collections::BTreeMap<String, String>,
            >,
            Json(body): Json<Value>,
        ) -> Json<Value> {
            assert_eq!(
                headers["authorization"],
                "Bearer 0123456789abcdef0123456789abcdef"
            );
            assert_eq!(headers["idempotency-key"], "retry-key");
            assert_eq!(query["wait"], "2");
            assert_eq!(body, json!({}));
            Json(json!({"id":"op_test","status":"succeeded","result":{"validated":true}}))
        }
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(
                listener,
                Router::new().route("/api/v1/config/validate", post(handler)),
            )
            .await
            .unwrap()
        });
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("token");
        std::fs::write(&path, "0123456789abcdef0123456789abcdef\n").unwrap();
        let ok = run(Arguments {
            url: Some(format!("http://{address}")),
            unix_socket: None,
            token_file: Some(path),
            data: Some("{}".into()),
            wait: Some(2),
            idempotency_key: Some("retry-key".into()),
            command: "POST".into(),
            path: Some("/config/validate".into()),
        })
        .await
        .unwrap();
        assert!(ok);
        server.abort();
    }
    #[tokio::test]
    async fn client_detects_failed_operation_with_http_success() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(
                listener,
                Router::new().route(
                    "/api/v1/config/validate",
                    post(|| async {
                        Json(json!({"status":"failed","error":{"code":"config_invalid"}}))
                    }),
                ),
            )
            .await
            .unwrap()
        });
        let ok = run(Arguments {
            url: Some(format!("http://{address}")),
            unix_socket: None,
            token_file: None,
            data: Some("{}".into()),
            wait: None,
            idempotency_key: None,
            command: "POST".into(),
            path: Some("/config/validate".into()),
        })
        .await
        .unwrap();
        assert!(!ok);
        server.abort();
    }
}
