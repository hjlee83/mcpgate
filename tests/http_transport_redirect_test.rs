//! Regression tests verifying that `HttpTransport` does not follow HTTP
//! redirects, does not leak custom route headers to redirect targets, and
//! rejects 3xx responses in both `send` and `health_check`.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::http::header::{CONTENT_TYPE, LOCATION};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::IntoResponse;
use axum::routing::any;
use mcpgate::auth::NoneAuth;
use mcpgate::policy::GlobToolPolicy;
use mcpgate::proxy::{ProxyState, RouteEntry, RouteRegistry, build_router};
use mcpgate::transport::{HttpTransport, JsonRpcRequest, TransportError, UpstreamTransport};
use serde_json::{Value, json};
use tokio::sync::Mutex;

const SINK_BODY_MARKER: &str = "internal-sink-secret-body";
const API_KEY_MARKER: &str = "inert-test-key-marker";

struct SinkState {
    hits: AtomicUsize,
    leaked_keys: Mutex<Vec<String>>,
}

async fn spawn_sink() -> (String, Arc<SinkState>) {
    let state = Arc::new(SinkState {
        hits: AtomicUsize::new(0),
        leaked_keys: Mutex::new(Vec::new()),
    });

    let sink_state = Arc::clone(&state);
    let app = Router::new().fallback(any(move |headers: HeaderMap| {
        let sink_state = Arc::clone(&sink_state);
        async move {
            sink_state.hits.fetch_add(1, Ordering::SeqCst);
            if let Some(value) = headers.get("x-api-key").and_then(|v| v.to_str().ok()) {
                sink_state.leaked_keys.lock().await.push(value.to_string());
            }
            (StatusCode::INTERNAL_SERVER_ERROR, SINK_BODY_MARKER)
        }
    }));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    (format!("http://{address}/internal-sink"), state)
}

async fn spawn_redirect_upstream(status: StatusCode, location: String) -> String {
    let app = Router::new().fallback(any(move || {
        let location = location.clone();
        async move {
            let mut response = (status, format!("redirecting to {location}")).into_response();
            response.headers_mut().insert(
                LOCATION,
                HeaderValue::from_str(&location).expect("valid Location header"),
            );
            response
        }
    }));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    format!("http://{address}/mcp")
}

async fn spawn_ok_upstream() -> String {
    let app = Router::new().route(
        "/mcp",
        axum::routing::post(|| async {
            (
                StatusCode::OK,
                [(CONTENT_TYPE, "application/json")],
                r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}"#,
            )
        })
        .get(|| async { StatusCode::METHOD_NOT_ALLOWED }),
    );

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    format!("http://{address}/mcp")
}

#[tokio::test]
async fn http_transport_rejects_redirects_without_hitting_sink_or_leaking_headers() {
    for status in [
        StatusCode::MOVED_PERMANENTLY,  // 301
        StatusCode::FOUND,              // 302
        StatusCode::TEMPORARY_REDIRECT, // 307
        StatusCode::PERMANENT_REDIRECT, // 308
    ] {
        let (sink_url, sink_state) = spawn_sink().await;
        let upstream_url = spawn_redirect_upstream(status, sink_url.clone()).await;

        let mut headers = BTreeMap::new();
        headers.insert("X-API-Key".to_string(), API_KEY_MARKER.to_string());

        let transport = HttpTransport::new(&upstream_url, 5_000)
            .unwrap()
            .with_headers(headers);

        let send_error = transport
            .send(JsonRpcRequest::new(1, "tools/list"))
            .await
            .expect_err("send must reject 3xx redirect responses");
        match &send_error {
            TransportError::Upstream(message) => {
                assert!(
                    message.contains(&status.as_u16().to_string()),
                    "expected status {} in error message, got: {message}",
                    status.as_u16()
                );
                assert!(
                    !message.contains(&sink_url),
                    "error message must omit redirect target: {message}"
                );
                assert!(
                    !message.contains(SINK_BODY_MARKER),
                    "error message must not contain sink body: {message}"
                );
            }
            other => panic!("expected TransportError::Upstream for {status}, got: {other:?}"),
        }

        let health_error = transport
            .health_check()
            .await
            .expect_err("health_check must reject 3xx redirect responses");
        match &health_error {
            TransportError::Upstream(message) => {
                assert!(
                    message.contains(&status.as_u16().to_string()),
                    "expected status {} in health error message, got: {message}",
                    status.as_u16()
                );
                assert!(
                    !message.contains(&sink_url),
                    "health error message must omit redirect target: {message}"
                );
            }
            other => {
                panic!(
                    "expected TransportError::Upstream from health_check for {status}, got: {other:?}"
                )
            }
        }

        assert_eq!(
            sink_state.hits.load(Ordering::SeqCst),
            0,
            "sink must not receive any requests on {status} redirect"
        );
        assert!(
            sink_state.leaked_keys.lock().await.is_empty(),
            "custom X-API-Key must not be forwarded to redirect target on {status}"
        );
    }
}

#[tokio::test]
async fn gateway_healthz_and_proxy_reject_redirecting_http_upstream() {
    let (sink_url, sink_state) = spawn_sink().await;
    let upstream_url =
        spawn_redirect_upstream(StatusCode::TEMPORARY_REDIRECT, sink_url.clone()).await;

    let mut headers = BTreeMap::new();
    headers.insert("X-API-Key".to_string(), API_KEY_MARKER.to_string());
    let transport = HttpTransport::new(&upstream_url, 5_000)
        .unwrap()
        .with_headers(headers);

    let mut registry = RouteRegistry::new();
    registry.insert(RouteEntry::new(
        "upstream",
        Arc::new(transport),
        Arc::new(GlobToolPolicy::default()),
        false,
    ));

    let state = Arc::new(
        ProxyState::new(Arc::new(NoneAuth), registry).with_health_cache_ttl(Duration::ZERO),
    );
    let app = build_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let client = reqwest::Client::new();

    let healthz = client
        .get(format!("http://{address}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(healthz.status(), StatusCode::SERVICE_UNAVAILABLE);
    let health_body: Value = healthz.json().await.unwrap();
    assert_eq!(health_body["status"], "degraded");
    assert_eq!(health_body["routes"]["upstream"]["healthy"], false);

    let proxy = client
        .post(format!("http://{address}/upstream"))
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(proxy.status(), StatusCode::BAD_GATEWAY);
    let proxy_text = proxy.text().await.unwrap();
    assert!(
        proxy_text.contains("redirect"),
        "expected redirect error in proxy response, got: {proxy_text}"
    );
    assert!(
        !proxy_text.contains(&sink_url),
        "proxy response must not leak redirect target: {proxy_text}"
    );
    assert!(
        !proxy_text.contains(SINK_BODY_MARKER),
        "proxy response must not contain sink body: {proxy_text}"
    );

    assert_eq!(sink_state.hits.load(Ordering::SeqCst), 0);
    assert!(sink_state.leaked_keys.lock().await.is_empty());
}

#[tokio::test]
async fn http_transport_allows_normal_non_redirect_responses() {
    let upstream_url = spawn_ok_upstream().await;
    let transport = HttpTransport::new(&upstream_url, 5_000).unwrap();

    transport
        .health_check()
        .await
        .expect("405 on GET health_check should remain healthy");

    let response = transport
        .send(JsonRpcRequest::new(1, "tools/list"))
        .await
        .expect("200 JSON-RPC response should succeed");
    assert_eq!(response.result, Some(json!({"tools": []})));
}
