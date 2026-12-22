//! End-to-end tests for authentication, policy enforcement, audit routing,
//! health reporting, and SSE upstream parsing.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use mcpgate::auth::{AuthProvider, BearerAuth, NoneAuth};
use mcpgate::policy::GlobToolPolicy;
use mcpgate::proxy::{ProxyState, RouteEntry, RouteRegistry, build_router};
use mcpgate::transport::HttpTransport;
use serde_json::{Value, json};

#[derive(Clone)]
struct MockState {
    calls: Arc<Mutex<Vec<String>>>,
}

async fn mock_handler(State(state): State<MockState>, body: Bytes) -> Response {
    let request: Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(error) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": error.to_string()})),
            )
                .into_response();
        }
    };

    let id = request.get("id").cloned().unwrap_or(Value::Null);
    let method = request["method"].as_str().unwrap_or_default();

    match method {
        "tools/list" => Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {
                "tools": [
                    {"name": "read_file", "description": "read a file"},
                    {"name": "write_file", "description": "write a file"},
                    {"name": "delete_all", "description": "delete everything"},
                ]
            }
        }))
        .into_response(),
        "tools/call" => {
            let name = request["params"]["name"]
                .as_str()
                .unwrap_or_default()
                .to_string();
            state.calls.lock().unwrap().push(name.clone());

            if name == "sse_echo" {
                let payload = json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {"content": [{"type": "text", "text": "sse-ok"}]}
                });
                let body = format!("event: message\ndata: {payload}\n\n");
                ([(header::CONTENT_TYPE, "text/event-stream")], body).into_response()
            } else {
                Json(json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": {
                        "content": [{"type": "text", "text": format!("called {name}")}]
                    }
                }))
                .into_response()
            }
        }
        _ => Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {"code": -32601, "message": "method not found"}
        }))
        .into_response(),
    }
}

async fn spawn_upstream() -> (String, Arc<Mutex<Vec<String>>>) {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let state = MockState {
        calls: Arc::clone(&calls),
    };
    let app = Router::new()
        .route("/mcp", post(mock_handler))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    (format!("http://{address}/mcp"), calls)
}

async fn spawn_gateway(
    auth: Arc<dyn AuthProvider>,
    upstream_url: &str,
    allowed: Option<Vec<String>>,
    denied: Vec<String>,
) -> String {
    let transport = HttpTransport::new(upstream_url, 5_000).unwrap();
    let policy = GlobToolPolicy::new(allowed, denied);

    let mut registry = RouteRegistry::new();
    registry.insert(RouteEntry::new(
        "mock",
        Arc::new(transport),
        Arc::new(policy),
        false,
    ));

    let state = Arc::new(ProxyState::new(auth, registry));
    let app = build_router(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    format!("http://{address}")
}

fn tools_list_request() -> Value {
    json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
}

fn tools_call_request(name: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {"name": name, "arguments": {}}
    })
}

fn tool_names(body: &Value) -> Vec<String> {
    body["result"]["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .map(|tool| tool["name"].as_str().unwrap().to_string())
        .collect()
}

#[tokio::test]
async fn missing_or_wrong_bearer_token_is_unauthorized() {
    let (upstream, _calls) = spawn_upstream().await;
    let gateway = spawn_gateway(Arc::new(BearerAuth::new("secret")), &upstream, None, vec![]).await;
    let client = reqwest::Client::new();
    let url = format!("{gateway}/mock");

    let missing = client
        .post(&url)
        .json(&tools_list_request())
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);

    let wrong = client
        .post(&url)
        .bearer_auth("nope")
        .json(&tools_list_request())
        .send()
        .await
        .unwrap();
    assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);

    let accepted = client
        .post(&url)
        .bearer_auth("secret")
        .json(&tools_list_request())
        .send()
        .await
        .unwrap();
    assert_eq!(accepted.status(), StatusCode::OK);
}

#[tokio::test]
async fn tools_list_exposes_only_allowed_tools() {
    let (upstream, _calls) = spawn_upstream().await;
    let gateway = spawn_gateway(
        Arc::new(BearerAuth::new("secret")),
        &upstream,
        Some(vec!["read_*".to_string()]),
        vec!["read_secret".to_string()],
    )
    .await;

    let response = reqwest::Client::new()
        .post(format!("{gateway}/mock"))
        .bearer_auth("secret")
        .json(&tools_list_request())
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = response.json().await.unwrap();
    assert_eq!(tool_names(&body), vec!["read_file".to_string()]);
}

#[tokio::test]
async fn denied_tool_call_returns_policy_error_and_never_reaches_upstream() {
    let (upstream, calls) = spawn_upstream().await;
    let gateway = spawn_gateway(
        Arc::new(BearerAuth::new("secret")),
        &upstream,
        Some(vec!["read_*".to_string()]),
        vec![],
    )
    .await;

    let response = reqwest::Client::new()
        .post(format!("{gateway}/mock"))
        .bearer_auth("secret")
        .json(&tools_call_request("delete_all"))
        .send()
        .await
        .unwrap();

    let body: Value = response.json().await.unwrap();
    assert_eq!(body["error"]["code"], -32003);
    assert_eq!(
        body["error"]["message"],
        "Tool not permitted by gateway policy"
    );
    assert!(
        calls.lock().unwrap().is_empty(),
        "policy-denied call must not reach upstream"
    );
}

#[tokio::test]
async fn allowed_tool_call_is_forwarded_and_returns_upstream_result() {
    let (upstream, calls) = spawn_upstream().await;
    let gateway = spawn_gateway(
        Arc::new(BearerAuth::new("secret")),
        &upstream,
        Some(vec!["read_*".to_string()]),
        vec![],
    )
    .await;

    let response = reqwest::Client::new()
        .post(format!("{gateway}/mock"))
        .bearer_auth("secret")
        .json(&tools_call_request("read_file"))
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["result"]["content"][0]["text"], "called read_file");
    assert_eq!(calls.lock().unwrap().as_slice(), ["read_file"]);
}

#[tokio::test]
async fn healthz_reports_routes_and_sse_responses_are_parsed() {
    let (upstream, _calls) = spawn_upstream().await;
    let gateway = spawn_gateway(Arc::new(NoneAuth), &upstream, None, vec![]).await;
    let client = reqwest::Client::new();

    let health = client
        .get(format!("{gateway}/healthz"))
        .send()
        .await
        .unwrap();
    assert_eq!(health.status(), StatusCode::OK);
    let health_body: Value = health.json().await.unwrap();
    assert_eq!(health_body["status"], "ok");
    assert_eq!(health_body["routes"]["mock"]["healthy"], true);
    assert_eq!(health_body["routes"]["mock"]["optional"], false);

    let response = client
        .post(format!("{gateway}/mock"))
        .json(&tools_call_request("sse_echo"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    let body: Value = response.json().await.unwrap();
    assert_eq!(body["result"]["content"][0]["text"], "sse-ok");
}

#[tokio::test]
async fn healthz_gates_details_behind_auth_sanitizes_errors_and_caches_probes() {
    let probe_count = Arc::new(AtomicUsize::new(0));
    let probe_counter = Arc::clone(&probe_count);
    let live_app = Router::new().route(
        "/mcp",
        get(move || {
            let probe_counter = Arc::clone(&probe_counter);
            async move {
                probe_counter.fetch_add(1, Ordering::SeqCst);
                StatusCode::OK
            }
        })
        .post(|| async {
            Json(json!({
                "jsonrpc": "2.0",
                "id": 1,
                "result": {"tools": []}
            }))
        }),
    );

    let live_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let live_addr = live_listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(live_listener, live_app).await.unwrap();
    });

    // Reserve and immediately release a local port so connections are refused.
    let closed_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let closed_port = closed_listener.local_addr().unwrap().port();
    drop(closed_listener);

    let canary_path = "internal-canary-secret-path";
    let live_transport = HttpTransport::new(format!("http://{live_addr}/mcp"), 5_000).unwrap();
    let down_transport = HttpTransport::new(
        format!("http://127.0.0.1:{closed_port}/{canary_path}"),
        5_000,
    )
    .unwrap();

    let mut registry = RouteRegistry::new();
    registry.insert(RouteEntry::new(
        "http_live",
        Arc::new(live_transport),
        Arc::new(GlobToolPolicy::default()),
        false,
    ));
    registry.insert(RouteEntry::new(
        "http_down",
        Arc::new(down_transport),
        Arc::new(GlobToolPolicy::default()),
        false,
    ));

    let state = Arc::new(
        ProxyState::new(Arc::new(BearerAuth::new("secret")), registry)
            .with_health_cache_ttl(Duration::from_millis(300)),
    );
    let app = build_router(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    let gateway = format!("http://{addr}");
    let client = reqwest::Client::new();

    // Unauthenticated proxy call is rejected with 401.
    let post_resp = client
        .post(format!("{gateway}/http_live"))
        .json(&tools_list_request())
        .send()
        .await
        .unwrap();
    assert_eq!(post_resp.status(), StatusCode::UNAUTHORIZED);

    // Concurrent + repeated unauthenticated /healthz requests coalesce and cache.
    let health_url = format!("{gateway}/healthz");
    let (r1, r2, r3) = tokio::join!(
        client.get(&health_url).send(),
        client.get(&health_url).send(),
        client.get(&health_url).send(),
    );
    for resp in [r1.unwrap(), r2.unwrap(), r3.unwrap()] {
        assert_eq!(resp.status(), StatusCode::SERVICE_UNAVAILABLE);
        let raw = resp.text().await.unwrap();
        assert!(!raw.contains("http_live"), "leaked route name: {raw}");
        assert!(!raw.contains("http_down"), "leaked route name: {raw}");
        assert!(!raw.contains(canary_path), "leaked internal URL: {raw}");
        let body: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(body, json!({"status": "degraded"}));
    }
    assert_eq!(
        probe_count.load(Ordering::SeqCst),
        1,
        "concurrent healthz calls should coalesce to a single upstream probe"
    );

    // Authenticated /healthz within TTL reuses cache and sanitizes error strings.
    let auth_resp = client
        .get(&health_url)
        .bearer_auth("secret")
        .send()
        .await
        .unwrap();
    assert_eq!(auth_resp.status(), StatusCode::SERVICE_UNAVAILABLE);
    let auth_raw = auth_resp.text().await.unwrap();
    assert!(
        !auth_raw.contains(canary_path),
        "authenticated healthz must not leak upstream URL: {auth_raw}"
    );
    assert!(
        !auth_raw.contains(&closed_port.to_string()),
        "authenticated healthz must not leak upstream port: {auth_raw}"
    );
    let auth_body: Value = serde_json::from_str(&auth_raw).unwrap();
    assert_eq!(auth_body["status"], "degraded");
    assert_eq!(auth_body["routes"]["http_live"]["healthy"], true);
    assert_eq!(auth_body["routes"]["http_live"]["status"], "ok");
    assert!(auth_body["routes"]["http_live"]["error"].is_null());
    assert_eq!(auth_body["routes"]["http_down"]["healthy"], false);
    assert_eq!(auth_body["routes"]["http_down"]["status"], "degraded");
    assert_eq!(
        auth_body["routes"]["http_down"]["error"],
        "upstream unavailable"
    );
    assert_eq!(
        probe_count.load(Ordering::SeqCst),
        1,
        "authenticated healthz within TTL should reuse cached probe"
    );

    // After TTL expires, a subsequent /healthz triggers a fresh probe.
    tokio::time::sleep(Duration::from_millis(350)).await;
    let refreshed = client
        .get(&health_url)
        .bearer_auth("secret")
        .send()
        .await
        .unwrap();
    assert_eq!(refreshed.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(
        probe_count.load(Ordering::SeqCst),
        2,
        "healthz after TTL expiration should re-probe upstream"
    );
}

#[tokio::test]
async fn denied_glob_blocks_slash_delimited_tools_end_to_end() {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let state = MockState {
        calls: Arc::clone(&calls),
    };
    let upstream_app = Router::new()
        .route(
            "/mcp",
            post(
                |State(state): State<MockState>, body: Bytes| async move {
                    let request: Value = serde_json::from_slice(&body).unwrap();
                    let id = request.get("id").cloned().unwrap_or(Value::Null);
                    match request["method"].as_str().unwrap_or_default() {
                        "tools/list" => Json(json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "result": {
                                "tools": [
                                    {"name": "read_file"},
                                    {"name": "delete_file"},
                                    {"name": "admin/delete_file"},
                                    {"name": "admin/list_users"},
                                ]
                            }
                        })),
                        "tools/call" => {
                            let name = request["params"]["name"]
                                .as_str()
                                .unwrap_or_default()
                                .to_string();
                            state.calls.lock().unwrap().push(name.clone());
                            Json(json!({
                                "jsonrpc": "2.0",
                                "id": id,
                                "result": {"content": [{"type": "text", "text": format!("called {name}")}]}
                            }))
                        }
                        _ => Json(json!({
                            "jsonrpc": "2.0",
                            "id": id,
                            "error": {"code": -32601, "message": "method not found"}
                        })),
                    }
                },
            ),
        )
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, upstream_app).await.unwrap();
    });

    let gateway = spawn_gateway(
        Arc::new(NoneAuth),
        &format!("http://{addr}/mcp"),
        None,
        vec!["*delete*".to_string()],
    )
    .await;

    let client = reqwest::Client::new();
    let url = format!("{gateway}/mock");

    // Both delete_file and admin/delete_file must be rejected with -32003.
    for blocked in ["delete_file", "admin/delete_file"] {
        let resp = client
            .post(&url)
            .json(&tools_call_request(blocked))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["error"]["code"], -32003, "expected deny for {blocked}");
        assert_eq!(
            body["error"]["message"],
            "Tool not permitted by gateway policy"
        );
    }

    // Allowed tools (including slash-delimited ones) still succeed.
    let ok_resp = client
        .post(&url)
        .json(&tools_call_request("admin/list_users"))
        .send()
        .await
        .unwrap();
    assert_eq!(ok_resp.status(), StatusCode::OK);
    let ok_body: Value = ok_resp.json().await.unwrap();
    assert_eq!(
        ok_body["result"]["content"][0]["text"],
        "called admin/list_users"
    );
    assert_eq!(calls.lock().unwrap().as_slice(), ["admin/list_users"]);

    // tools/list must omit both delete_file and admin/delete_file.
    let list_resp = client
        .post(&url)
        .json(&tools_list_request())
        .send()
        .await
        .unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list_body: Value = list_resp.json().await.unwrap();
    assert_eq!(
        tool_names(&list_body),
        vec!["read_file".to_string(), "admin/list_users".to_string()]
    );
}

#[tokio::test]
async fn malformed_tools_call_requests_are_rejected_and_never_reach_upstream() {
    let (upstream, calls) = spawn_upstream().await;
    let gateway = spawn_gateway(
        Arc::new(NoneAuth),
        &upstream,
        Some(Vec::new()),
        vec!["blocked_tool".to_string()],
    )
    .await;

    let client = reqwest::Client::new();
    let url = format!("{gateway}/mock");

    // Control: valid blocked tool call is denied with -32003.
    let control_resp = client
        .post(&url)
        .json(&tools_call_request("blocked_tool"))
        .send()
        .await
        .unwrap();
    assert_eq!(control_resp.status(), StatusCode::OK);
    let control_body: Value = control_resp.json().await.unwrap();
    assert_eq!(control_body["error"]["code"], -32003);

    // Malformed payloads: all must fail closed with -32602 and never hit upstream.
    let malformed_payloads = [
        (
            2,
            json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call"}),
        ),
        (
            3,
            json!({"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": ["blocked_tool", {}]}),
        ),
        (
            4,
            json!({"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": ["blocked_tool"]}}),
        ),
        (
            5,
            json!({"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": 123}}),
        ),
        (
            6,
            json!({"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {}}),
        ),
    ];

    for (expected_id, payload) in malformed_payloads {
        let resp = client.post(&url).json(&payload).send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value = resp.json().await.unwrap();
        assert_eq!(body["id"], expected_id);
        assert_eq!(
            body["error"]["code"], -32602,
            "expected -32602 for malformed payload {payload}"
        );
    }

    assert!(
        calls.lock().unwrap().is_empty(),
        "malformed or denied tools/call requests must never reach upstream"
    );
}
