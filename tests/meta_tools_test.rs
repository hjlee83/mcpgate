//! End-to-end tests for the single-connector `/mcp` endpoint: meta tool
//! discovery, forwarding through `call_tool`, and shared authentication.

use std::sync::{Arc, Mutex};

use axum::extract::State;
use axum::http::StatusCode;
use axum::{Json, Router, routing::post};
use mcpgate::auth::{AuthProvider, BearerAuth};
use mcpgate::policy::GlobToolPolicy;
use mcpgate::proxy::{ProxyState, RouteEntry, RouteRegistry, build_router};
use mcpgate::transport::HttpTransport;
use serde_json::{Value, json};

#[derive(Clone)]
struct UpstreamState {
    tools: Vec<Value>,
    /// Parameters of every `tools/call` the upstream received.
    calls: Arc<Mutex<Vec<Value>>>,
}

async fn upstream_handler(
    State(state): State<UpstreamState>,
    Json(request): Json<Value>,
) -> Json<Value> {
    let id = request.get("id").cloned().unwrap_or(Value::Null);
    match request["method"].as_str() {
        Some("tools/list") => Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "result": {"tools": state.tools},
        })),
        Some("tools/call") => {
            state.calls.lock().unwrap().push(request["params"].clone());
            Json(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {"content": [{"type": "text", "text": "ok"}]},
            }))
        }
        _ => Json(json!({
            "jsonrpc": "2.0",
            "id": id,
            "error": {"code": -32601, "message": "method not found"},
        })),
    }
}

/// Start a mock upstream that serves `tools` at `/mcp`.
async fn spawn_upstream(tools: Vec<Value>) -> (String, Arc<Mutex<Vec<Value>>>) {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let state = UpstreamState {
        tools,
        calls: Arc::clone(&calls),
    };
    let app = Router::new()
        .route("/mcp", post(upstream_handler))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    (format!("http://{address}/mcp"), calls)
}

/// A URL where nothing listens: bind a port, then release it.
async fn unreachable_url() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    format!("http://{address}/mcp")
}

fn http_route(name: &str, url: &str, allowed: Option<Vec<String>>) -> RouteEntry {
    let transport = HttpTransport::new(url, 5_000).unwrap();
    RouteEntry::new(
        name,
        Arc::new(transport),
        Arc::new(GlobToolPolicy::new(allowed, Vec::new())),
        true,
    )
}

async fn spawn_gateway(auth: Arc<dyn AuthProvider>, routes: Vec<RouteEntry>) -> String {
    let mut registry = RouteRegistry::new();
    for route in routes {
        registry.insert(route);
    }

    let state = Arc::new(ProxyState::new(auth, registry));
    let app = build_router(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    format!("http://{address}")
}

/// Two upstreams (`alpha` exposes `read_*` only, `beta` exposes everything) and
/// one unreachable route.
async fn spawn_fleet() -> (String, Arc<Mutex<Vec<Value>>>) {
    let (alpha_url, alpha_calls) = spawn_upstream(vec![
        json!({"name": "read_file", "description": "read a file", "inputSchema": {"type": "object"}}),
        json!({"name": "write_file", "description": "write a file"}),
        json!({"name": "delete_all", "description": "delete everything"}),
    ])
    .await;
    let (beta_url, _beta_calls) = spawn_upstream(vec![
        json!({"name": "fetch_file", "description": "fetch over HTTP"}),
    ])
    .await;
    let dead_url = unreachable_url().await;

    let gateway = spawn_gateway(
        Arc::new(BearerAuth::new("secret")),
        vec![
            http_route("alpha", &alpha_url, Some(vec!["read_*".to_string()])),
            http_route("beta", &beta_url, None),
            http_route("dead", &dead_url, None),
        ],
    )
    .await;
    (gateway, alpha_calls)
}

#[tokio::test]
async fn call_tool_inlines_text_resources_but_direct_route_does_not() {
    let resource = json!({"type": "resource", "resource": {"uri": "repo://a", "text": "body"}});
    let upstream = Router::new().route(
        "/mcp",
        post({
            let resource = resource.clone();
            move |Json(request): Json<Value>| async move {
                let result = if request["method"] == "tools/list" {
                    json!({"tools": [{"name": "get"}]})
                } else {
                    json!({"content": [resource]})
                };
                Json(json!({"jsonrpc": "2.0", "id": request["id"], "result": result}))
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}/mcp", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(listener, upstream).await.unwrap();
    });
    let gateway = spawn_gateway(
        Arc::new(BearerAuth::new("secret")),
        vec![http_route("repo", &url, None)],
    )
    .await;

    let call = |path: &str, params: Value| {
        let request = reqwest::Client::new()
            .post(format!("{gateway}/{path}"))
            .bearer_auth("secret")
            .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": params}));
        async move { request.send().await.unwrap().json::<Value>().await.unwrap() }
    };

    let meta = call(
        "mcp",
        json!({"name": "call_tool", "arguments": {"tool_name": "repo__get", "arguments": {}}}),
    )
    .await;
    assert_eq!(
        meta["result"]["content"][0],
        json!({"type": "text", "text": "[resource uri=repo://a]\nbody"})
    );

    let direct = call("repo", json!({"name": "get", "arguments": {}})).await;
    assert_eq!(direct["result"]["content"][0], resource);
}

async fn post_mcp(gateway: &str, token: Option<&str>, body: Value) -> reqwest::Response {
    let mut request = reqwest::Client::new()
        .post(format!("{gateway}/mcp"))
        .json(&body);
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    request.send().await.unwrap()
}

async fn rpc(gateway: &str, method: &str, params: Value) -> Value {
    let response = post_mcp(
        gateway,
        Some("secret"),
        json!({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}),
    )
    .await;
    assert_eq!(response.status(), StatusCode::OK);
    response.json().await.unwrap()
}

async fn call_meta(gateway: &str, name: &str, arguments: Value) -> Value {
    rpc(
        gateway,
        "tools/call",
        json!({"name": name, "arguments": arguments}),
    )
    .await
}

/// Parse the structured payload of a successful meta tool result.
fn structured(response: &Value) -> &Value {
    &response["result"]["structuredContent"]
}

#[tokio::test]
async fn mcp_lists_only_meta_tools_and_search_finds_allowed_tools() {
    let (gateway, _calls) = spawn_fleet().await;

    let listed = rpc(&gateway, "tools/list", json!({})).await;
    let names: Vec<&str> = listed["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|tool| tool["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["search_tools", "call_tool"]);
    assert_eq!(
        listed["result"]["tools"][0]["inputSchema"]["required"],
        json!(["query"])
    );

    let found = call_meta(&gateway, "search_tools", json!({"query": "file"})).await;
    let results: Vec<&str> = structured(&found)["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|result| result["name"].as_str().unwrap())
        .collect();
    assert!(results.contains(&"alpha__read_file"));
    assert!(results.contains(&"beta__fetch_file"));
    assert!(!results.iter().any(|name| name.ends_with("write_file")));
    assert!(!results.iter().any(|name| name.ends_with("delete_all")));

    let degraded = structured(&found)["degraded"].as_array().unwrap();
    assert_eq!(degraded.len(), 1);
    assert_eq!(degraded[0]["service"], "dead");
    assert!(
        degraded[0]["error"]
            .as_str()
            .is_some_and(|error| !error.is_empty())
    );

    let text = found["result"]["content"][0]["text"].as_str().unwrap();
    assert_eq!(
        serde_json::from_str::<Value>(text).unwrap(),
        *structured(&found)
    );
}

#[tokio::test]
async fn call_tool_forwards_allowed_tools_and_rejects_the_rest() {
    let (gateway, alpha_calls) = spawn_fleet().await;

    let forwarded = call_meta(
        &gateway,
        "call_tool",
        json!({"tool_name": "alpha__read_file", "arguments": {"path": "a.txt"}}),
    )
    .await;
    assert_eq!(forwarded["result"]["content"][0]["text"], "ok");
    assert_eq!(
        alpha_calls.lock().unwrap().as_slice(),
        &[json!({"name": "read_file", "arguments": {"path": "a.txt"}})]
    );

    let cases = [
        // Present upstream, outside the allowlist.
        json!({"tool_name": "alpha__write_file"}),
        json!({"tool_name": "alpha__delete_all", "arguments": {}}),
        // Unknown service.
        json!({"tool_name": "nope__read_file"}),
        // Missing separator.
        json!({"tool_name": "read_file"}),
        // Non-object arguments.
        json!({"tool_name": "alpha__read_file", "arguments": "a.txt"}),
        json!({"tool_name": "alpha__read_file", "arguments": ["a.txt"]}),
    ];
    for arguments in cases {
        let response = call_meta(&gateway, "call_tool", arguments.clone()).await;
        assert!(
            response["error"]["code"].is_i64(),
            "expected a JSON-RPC error for {arguments}, got {response}"
        );
    }

    let denied = call_meta(
        &gateway,
        "call_tool",
        json!({"tool_name": "alpha__write_file"}),
    )
    .await;
    assert_eq!(denied["error"]["code"], -32003);
    assert_eq!(
        denied["error"]["message"],
        "Tool not permitted by gateway policy"
    );

    let unknown_service = call_meta(&gateway, "call_tool", json!({"tool_name": "nope__x"})).await;
    assert_eq!(unknown_service["error"]["code"], -32602);

    // Only the first, allowed call reached the upstream.
    assert_eq!(alpha_calls.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn mcp_requires_the_same_bearer_check_as_routes() {
    let (gateway, _calls) = spawn_fleet().await;
    let body = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"});

    let mcp_missing = post_mcp(&gateway, None, body.clone()).await;
    let route_missing = reqwest::Client::new()
        .post(format!("{gateway}/alpha"))
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(mcp_missing.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(route_missing.status(), StatusCode::UNAUTHORIZED);
    assert_eq!(
        mcp_missing.headers().get("www-authenticate"),
        route_missing.headers().get("www-authenticate")
    );
    let mcp_body: Value = mcp_missing.json().await.unwrap();
    let route_body: Value = route_missing.json().await.unwrap();
    assert_eq!(mcp_body, route_body);

    let wrong = post_mcp(&gateway, Some("nope"), body.clone()).await;
    assert_eq!(wrong.status(), StatusCode::UNAUTHORIZED);

    // Existing per-route endpoints keep working with the same token.
    let route_ok = reqwest::Client::new()
        .post(format!("{gateway}/alpha"))
        .bearer_auth("secret")
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(route_ok.status(), StatusCode::OK);
    let route_listed: Value = route_ok.json().await.unwrap();
    assert_eq!(route_listed["result"]["tools"][0]["name"], "read_file");
    assert_eq!(route_listed["result"]["tools"].as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn initialize_ping_notifications_and_unknown_methods() {
    let (gateway, _calls) = spawn_fleet().await;

    let initialized = rpc(
        &gateway,
        "initialize",
        json!({"protocolVersion": "2024-11-05", "capabilities": {}}),
    )
    .await;
    assert_eq!(initialized["result"]["protocolVersion"], "2024-11-05");
    assert!(initialized["result"]["capabilities"]["tools"].is_object());
    assert_eq!(initialized["result"]["serverInfo"]["name"], "mcpgate");
    assert_eq!(
        initialized["result"]["serverInfo"]["version"],
        env!("CARGO_PKG_VERSION")
    );

    let pong = rpc(&gateway, "ping", json!({})).await;
    assert_eq!(pong["result"], json!({}));

    let notification = post_mcp(
        &gateway,
        Some("secret"),
        json!({"jsonrpc": "2.0", "method": "notifications/initialized"}),
    )
    .await;
    assert_eq!(notification.status(), StatusCode::ACCEPTED);

    let unknown = rpc(&gateway, "resources/list", json!({})).await;
    assert_eq!(unknown["error"]["code"], -32601);

    let bad_search = call_meta(&gateway, "search_tools", json!({"query": 5})).await;
    assert_eq!(bad_search["error"]["code"], -32602);

    let unknown_tool = call_meta(&gateway, "delete_everything", json!({})).await;
    assert_eq!(unknown_tool["error"]["code"], -32602);
}
