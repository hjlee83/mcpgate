//! End-to-end tests for the runtime route API under `/admin/*`: token gating,
//! registration and removal, catalog and proxy reload, and validation.

use std::collections::BTreeSet;
use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::extract::State;
use axum::http::StatusCode;
use axum::http::header::CONTENT_TYPE;
use axum::{Json, Router, routing::post};
use http_body_util::Full;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use mcpgate::auth::BearerAuth;
use mcpgate::policy::GlobToolPolicy;
use mcpgate::proxy::{ProxyState, RouteEntry, RouteRegistry, build_router};
use mcpgate::transport::HttpTransport;
use reqwest::Method;
use serde_json::{Value, json};
use tokio::sync::{Notify, watch};

const GATEWAY_TOKEN: &str = "gateway-secret";
const ADMIN_TOKEN: &str = "admin-secret";

/// Holds an upstream's `tools/list` until the test opens it.
#[derive(Clone)]
struct Gate {
    /// Signalled when a `tools/list` arrives and waits at the gate.
    entered: Arc<Notify>,
    open: Arc<watch::Sender<bool>>,
}

impl Gate {
    fn new() -> Self {
        Self {
            entered: Arc::new(Notify::new()),
            open: Arc::new(watch::channel(false).0),
        }
    }

    fn release(&self) {
        self.open.send_replace(true);
    }
}

#[derive(Clone)]
struct UpstreamState {
    tools: Vec<Value>,
    /// Parameters of every `tools/call` the upstream received.
    calls: Arc<Mutex<Vec<Value>>>,
    /// Number of `tools/list` requests the upstream received.
    list_count: Arc<AtomicUsize>,
    gate: Option<Gate>,
}

/// Answers `tools/list` and `tools/call` at `/mcp`, over HTTP or a Unix socket.
async fn upstream_handler(State(state): State<UpstreamState>, body: Bytes) -> Json<Value> {
    let request: Value = serde_json::from_slice(&body).expect("JSON-RPC request");
    let id = request.get("id").cloned().unwrap_or(Value::Null);
    let result = match request["method"].as_str() {
        Some("tools/list") => {
            state.list_count.fetch_add(1, Ordering::SeqCst);
            if let Some(gate) = &state.gate {
                gate.entered.notify_one();
                gate.open
                    .subscribe()
                    .wait_for(|open| *open)
                    .await
                    .expect("gate sender alive");
            }
            json!({"tools": state.tools})
        }
        Some("tools/call") => {
            state.calls.lock().unwrap().push(request["params"].clone());
            json!({"content": [{"type": "text", "text": "ok"}]})
        }
        _ => json!({}),
    };
    Json(json!({"jsonrpc": "2.0", "id": id, "result": result}))
}

fn upstream_app(
    tools: Vec<Value>,
    gate: Option<Gate>,
) -> (Router, Arc<Mutex<Vec<Value>>>, Arc<AtomicUsize>) {
    let calls = Arc::new(Mutex::new(Vec::new()));
    let list_count = Arc::new(AtomicUsize::new(0));
    let state = UpstreamState {
        tools,
        calls: Arc::clone(&calls),
        list_count: Arc::clone(&list_count),
        gate,
    };
    let app = Router::new()
        .route("/mcp", post(upstream_handler))
        .with_state(state);
    (app, calls, list_count)
}

/// Start a mock HTTP upstream serving `tools` at `/mcp`.
async fn spawn_upstream(tools: Vec<Value>) -> (String, Arc<Mutex<Vec<Value>>>) {
    let (url, calls, _list_count) = spawn_http_upstream(tools, None).await;
    (url, calls)
}

/// Start a mock HTTP upstream serving `tools` at `/mcp` and returning its `tools/list` counter.
async fn spawn_counting_upstream(tools: Vec<Value>) -> (String, Arc<AtomicUsize>) {
    let (url, _calls, list_count) = spawn_http_upstream(tools, None).await;
    (url, list_count)
}

/// Start a mock HTTP upstream whose `tools/list` waits at `gate`.
async fn spawn_gated_upstream(tools: Vec<Value>, gate: Gate) -> String {
    spawn_http_upstream(tools, Some(gate)).await.0
}

async fn spawn_http_upstream(
    tools: Vec<Value>,
    gate: Option<Gate>,
) -> (String, Arc<Mutex<Vec<Value>>>, Arc<AtomicUsize>) {
    let (app, calls, list_count) = upstream_app(tools, gate);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://{address}/mcp"), calls, list_count)
}

/// Start a mock upstream on a Unix socket serving `tools` at `/mcp`.
async fn spawn_unix_upstream(tools: Vec<Value>) -> PathBuf {
    let (app, _calls, _list_count) = upstream_app(tools, None);
    let path = unique_socket_path();
    let listener = tokio::net::UnixListener::bind(&path).unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    path
}

fn unique_socket_path() -> PathBuf {
    // The clock alone is not enough: parallel tests can observe the same
    // timestamp and then race to bind the same socket.
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after the epoch")
        .as_nanos();
    let sequence = NEXT.fetch_add(1, Ordering::Relaxed);
    // Keep the name short: AF_UNIX paths are limited to ~104 bytes on macOS.
    std::env::temp_dir().join(format!(
        "mg-admin-{}-{nanos}-{sequence}.sock",
        std::process::id()
    ))
}

/// A URL where nothing listens: bind a port, then release it.
async fn unreachable_url() -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    format!("http://{address}/mcp")
}

/// Start a gateway with no initial routes and the given admin token (or none).
async fn spawn_gateway(admin_token: Option<&str>) -> String {
    let auth = Arc::new(BearerAuth::new(GATEWAY_TOKEN));
    let state = ProxyState::new(auth, RouteRegistry::new())
        .with_admin_auth(admin_token.map(BearerAuth::new));
    let app = build_router(Arc::new(state));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    format!("http://{address}")
}

/// Send one request and return its status code and body text.
async fn send(
    method: Method,
    url: String,
    token: Option<&str>,
    body: Option<&str>,
) -> (u16, String) {
    let mut request = reqwest::Client::new().request(method, url);
    if let Some(token) = token {
        request = request.bearer_auth(token);
    }
    if let Some(body) = body {
        request = request
            .header("content-type", "application/json")
            .body(body.to_string());
    }
    let response = request.send().await.unwrap();
    let status = response.status().as_u16();
    (status, response.text().await.unwrap())
}

fn parse(text: &str) -> Value {
    serde_json::from_str(text).unwrap_or(Value::Null)
}

/// POST a route body to `/admin/routes` and return the status and parsed reply.
async fn admin_post(gateway: &str, body: &Value) -> (u16, Value) {
    let (status, text) = send(
        Method::POST,
        format!("{gateway}/admin/routes"),
        Some(ADMIN_TOKEN),
        Some(&body.to_string()),
    )
    .await;
    (status, parse(&text))
}

async fn admin_list(gateway: &str) -> Value {
    let (status, text) = send(
        Method::GET,
        format!("{gateway}/admin/routes"),
        Some(ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 200, "{text}");
    parse(&text)
}

/// Route names in a `GET /admin/routes` reply, in listing order.
fn route_names(listing: &Value) -> Vec<String> {
    listing["routes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|route| route["name"].as_str().unwrap().to_string())
        .collect()
}

/// Qualified tool names that `search_tools` returns for `query` through `/mcp`.
async fn search(gateway: &str, query: &str) -> Vec<String> {
    let body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {"name": "search_tools", "arguments": {"query": query}},
    });
    let (status, text) = send(
        Method::POST,
        format!("{gateway}/mcp"),
        Some(GATEWAY_TOKEN),
        Some(&body.to_string()),
    )
    .await;
    assert_eq!(status, 200, "{text}");
    parse(&text)["result"]["structuredContent"]["results"]
        .as_array()
        .unwrap()
        .iter()
        .map(|result| result["name"].as_str().unwrap().to_string())
        .collect()
}

fn http_body(name: &str, url: &str) -> Value {
    json!({"name": name, "transport": "http", "url": url})
}

#[tokio::test]
async fn admin_api_is_absent_when_the_token_is_unset() {
    let gateway = spawn_gateway(None).await;

    let requests = [
        (Method::GET, "/admin/routes"),
        (Method::POST, "/admin/routes"),
        (Method::DELETE, "/admin/routes/docs"),
        (Method::GET, "/admin/routes/docs/health"),
    ];
    for (method, path) in requests {
        for token in [Some(ADMIN_TOKEN), Some(GATEWAY_TOKEN), None] {
            let (status, _) = send(method.clone(), format!("{gateway}{path}"), token, None).await;
            assert_eq!(status, 404, "{method} {path}");
        }
    }
}

#[tokio::test]
async fn admin_requests_need_the_admin_token() {
    let gateway = spawn_gateway(Some(ADMIN_TOKEN)).await;
    let url = format!("{gateway}/admin/routes");

    let (status, text) = send(Method::GET, url.clone(), None, None).await;
    assert_eq!(status, 401);
    assert!(!text.contains(ADMIN_TOKEN), "{text}");

    let (status, _) = send(Method::GET, url.clone(), Some("wrong-token"), None).await;
    assert_eq!(status, 401);

    // The gateway token does not grant admin access.
    let (status, _) = send(Method::GET, url.clone(), Some(GATEWAY_TOKEN), None).await;
    assert_eq!(status, 401);

    // Authentication runs before the body is parsed.
    let (status, _) = send(Method::POST, url, Some("wrong-token"), Some("{not json")).await;
    assert_eq!(status, 401);
}

#[tokio::test]
async fn posted_http_route_is_listed_searchable_and_proxied() {
    let (upstream, calls) = spawn_upstream(vec![
        json!({"name": "read_file", "description": "read a file"}),
        json!({"name": "write_file", "description": "write a file"}),
    ])
    .await;
    let gateway = spawn_gateway(Some(ADMIN_TOKEN)).await;

    let mut body = http_body("docs", &upstream);
    body["allowed_tools"] = json!(["read_*"]);
    body["headers"] = json!({"X-Api-Key": "hunter2-secret"});
    let (status, created) = admin_post(&gateway, &body).await;
    assert_eq!(status, 201, "{created}");
    assert_eq!(created["name"], "docs");
    assert_eq!(created["status"], "ok");
    assert_eq!(created["tools"], 1);

    let listing = admin_list(&gateway).await;
    let text = listing.to_string();
    assert!(!text.contains("hunter2"), "{text}");
    assert!(!text.contains(&upstream), "{text}");
    assert_eq!(
        listing["routes"][0],
        json!({
            "name": "docs",
            "transport": "http",
            "optional": false,
            "status": "ok",
            "tools": 1,
        })
    );

    assert_eq!(search(&gateway, "file").await, vec!["docs__read_file"]);

    let call = json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "tools/call",
        "params": {"name": "read_file", "arguments": {"path": "a.txt"}},
    });
    let (status, text) = send(
        Method::POST,
        format!("{gateway}/docs"),
        Some(GATEWAY_TOKEN),
        Some(&call.to_string()),
    )
    .await;
    assert_eq!(status, 200, "{text}");
    assert_eq!(parse(&text)["result"]["content"][0]["text"], "ok");
    assert_eq!(calls.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn duplicate_stdio_and_reserved_names_are_rejected() {
    let gateway = spawn_gateway(Some(ADMIN_TOKEN)).await;
    let url = "http://127.0.0.1:9/mcp";

    let (status, _) = admin_post(&gateway, &http_body("docs", url)).await;
    assert_eq!(status, 201);
    let (status, _) = admin_post(&gateway, &http_body("docs", url)).await;
    assert_eq!(status, 409);

    let stdio = json!({"name": "local", "transport": "stdio", "command": "echo"});
    let (status, reply) = admin_post(&gateway, &stdio).await;
    assert_eq!(status, 400, "{reply}");

    for name in ["mcp", "admin", "healthz", "a__b", "bad/name", ""] {
        let (status, reply) = admin_post(&gateway, &http_body(name, url)).await;
        assert_eq!(status, 400, "name `{name}`: {reply}");
    }

    assert_eq!(route_names(&admin_list(&gateway).await), vec!["docs"]);
}

#[tokio::test]
async fn per_route_health_is_probed_directly() {
    let (upstream, _) = spawn_upstream(Vec::new()).await;
    let gateway = spawn_gateway(Some(ADMIN_TOKEN)).await;
    let dead = unreachable_url().await;

    assert_eq!(
        admin_post(&gateway, &http_body("docs", &upstream)).await.0,
        201
    );
    assert_eq!(admin_post(&gateway, &http_body("down", &dead)).await.0, 201);

    let health = |name: &str| format!("{gateway}/admin/routes/{name}/health");

    let (status, text) = send(Method::GET, health("docs"), Some(ADMIN_TOKEN), None).await;
    assert_eq!(status, 200, "{text}");
    assert_eq!(parse(&text), json!({"name": "docs", "healthy": true}));

    let (status, text) = send(Method::GET, health("down"), Some(ADMIN_TOKEN), None).await;
    assert_eq!(status, 200, "{text}");
    let reply = parse(&text);
    assert_eq!(reply["healthy"], false);
    assert!(reply["error"].is_string(), "{reply}");

    let (status, _) = send(Method::GET, health("nope"), Some(ADMIN_TOKEN), None).await;
    assert_eq!(status, 404);
}

#[tokio::test]
async fn delete_removes_the_route_and_its_tools() {
    let (upstream, _) = spawn_upstream(vec![json!({"name": "read_file"})]).await;
    let gateway = spawn_gateway(Some(ADMIN_TOKEN)).await;
    assert_eq!(
        admin_post(&gateway, &http_body("docs", &upstream)).await.0,
        201
    );
    assert_eq!(search(&gateway, "read").await, vec!["docs__read_file"]);

    let delete = |name: &str| {
        send(
            Method::DELETE,
            format!("{gateway}/admin/routes/{name}"),
            Some(ADMIN_TOKEN),
            None,
        )
    };
    let (status, _) = delete("docs").await;
    assert_eq!(status, 204);
    let (status, _) = delete("docs").await;
    assert_eq!(status, 404);

    let (status, _) = send(
        Method::POST,
        format!("{gateway}/docs"),
        Some(GATEWAY_TOKEN),
        Some(r#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#),
    )
    .await;
    assert_eq!(status, 404);

    assert!(search(&gateway, "read").await.is_empty());
    assert!(route_names(&admin_list(&gateway).await).is_empty());
}

#[tokio::test]
async fn invalid_bodies_leave_routes_and_catalog_untouched() {
    let (upstream, _) = spawn_upstream(vec![json!({"name": "read_file"})]).await;
    let gateway = spawn_gateway(Some(ADMIN_TOKEN)).await;
    assert_eq!(
        admin_post(&gateway, &http_body("docs", &upstream)).await.0,
        201
    );
    let before = admin_list(&gateway).await;

    let bodies = [
        "{not json".to_string(),
        "[]".to_string(),
        json!({"name": "x", "transport": "http", "url": "http://127.0.0.1:9/mcp", "bogus": 1})
            .to_string(),
        json!({"name": "x", "transport": "http", "url": "http://127.0.0.1:9/mcp",
            "allowed_tools": ["[unclosed"]})
        .to_string(),
        json!({"name": "x", "transport": "http", "url": "not a url"}).to_string(),
        json!({"name": "x", "transport": "http", "url": "ftp://example.com/mcp"}).to_string(),
        json!({"name": "x", "transport": "unix", "socket": "files.sock"}).to_string(),
        json!({"transport": "http", "url": "http://127.0.0.1:9/mcp"}).to_string(),
    ];
    for body in &bodies {
        let (status, reply) = send(
            Method::POST,
            format!("{gateway}/admin/routes"),
            Some(ADMIN_TOKEN),
            Some(body),
        )
        .await;
        assert_eq!(status, 400, "body {body}: {reply}");
    }

    // A request without a JSON Content-Type is rejected before parsing.
    let (status, _) = send(
        Method::POST,
        format!("{gateway}/admin/routes"),
        Some(ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 415);

    assert_eq!(admin_list(&gateway).await, before);
    assert_eq!(search(&gateway, "read").await, vec!["docs__read_file"]);
}

#[tokio::test]
async fn unix_socket_route_is_accepted() {
    let socket = spawn_unix_upstream(vec![
        json!({"name": "read_file"}),
        json!({"name": "write_file"}),
    ])
    .await;
    let gateway = spawn_gateway(Some(ADMIN_TOKEN)).await;

    let body = json!({
        "name": "files",
        "transport": "unix",
        "socket": socket.to_str().unwrap(),
    });
    let (status, created) = admin_post(&gateway, &body).await;
    assert_eq!(status, 201, "{created}");
    assert_eq!(created["transport"], "unix");
    assert_eq!(created["tools"], 2);

    assert_eq!(search(&gateway, "read").await, vec!["files__read_file"]);
}

#[tokio::test]
async fn route_removed_during_refresh_does_not_reappear() {
    let gate = Gate::new();
    let slow = spawn_gated_upstream(vec![json!({"name": "read_file"})], gate.clone()).await;
    let gateway = spawn_gateway(Some(ADMIN_TOKEN)).await;

    // The POST inserts `slow`, then its refresh waits at the gate.
    let post = tokio::spawn({
        let gateway = gateway.clone();
        let body = http_body("slow", &slow);
        async move { admin_post(&gateway, &body).await }
    });
    gate.entered.notified().await;

    let (status, _) = send(
        Method::DELETE,
        format!("{gateway}/admin/routes/slow"),
        Some(ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(status, 204);

    // The in-flight pass listed `slow` before the removal; its result must be dropped.
    gate.release();
    assert_eq!(post.await.unwrap().0, 201);

    assert!(search(&gateway, "read").await.is_empty());
    assert!(route_names(&admin_list(&gateway).await).is_empty());
}

#[tokio::test]
async fn route_posted_during_slow_refresh_is_searchable() {
    let gate = Gate::new();
    let slow = spawn_gated_upstream(vec![json!({"name": "slow_tool"})], gate.clone()).await;
    let (fast, _) = spawn_upstream(vec![json!({"name": "read_file"})]).await;
    let gateway = spawn_gateway(Some(ADMIN_TOKEN)).await;

    let first = tokio::spawn({
        let gateway = gateway.clone();
        let body = http_body("slow", &slow);
        async move { admin_post(&gateway, &body).await }
    });
    gate.entered.notified().await;

    let second = tokio::spawn({
        let gateway = gateway.clone();
        let body = http_body("docs", &fast);
        async move { admin_post(&gateway, &body).await }
    });
    // Listing does not take the catalog lock, so it shows `docs` once its
    // insert is done, while its refresh still waits behind the gated pass.
    let mut registered = false;
    for _ in 0..500 {
        if route_names(&admin_list(&gateway).await)
            .iter()
            .any(|n| n == "docs")
        {
            registered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        registered,
        "docs was never inserted during the gated refresh"
    );

    gate.release();
    let (status, reply) = second.await.unwrap();
    assert_eq!(status, 201, "{reply}");
    assert_eq!(first.await.unwrap().0, 201);

    assert_eq!(search(&gateway, "read").await, vec!["docs__read_file"]);
}

/// Spawn a raw HTTP/1.1 keep-alive server that counts every accepted TCP
/// connection and echoes the requested path and connection ID in a JSON-RPC
/// result.
async fn spawn_connection_counting_server() -> (std::net::SocketAddr, Arc<AtomicUsize>) {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind test listener");
    let addr = listener.local_addr().expect("listener addr");
    let accepted = Arc::new(AtomicUsize::new(0));
    let accepted_task = Arc::clone(&accepted);

    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                break;
            };
            let conn_id = accepted_task.fetch_add(1, Ordering::SeqCst) + 1;

            tokio::spawn(async move {
                let io = TokioIo::new(stream);
                let service = service_fn(
                    move |req: hyper::Request<hyper::body::Incoming>| async move {
                        let path = req.uri().path().to_string();
                        let payload = format!(
                            r#"{{"jsonrpc":"2.0","id":1,"result":{{"path":"{path}","conn_id":{conn_id},"tools":[]}}}}"#
                        );
                        let response = hyper::Response::builder()
                            .status(StatusCode::OK)
                            .header(CONTENT_TYPE, "application/json")
                            .body(Full::new(Bytes::from(payload)))
                            .expect("build response");
                        Ok::<_, Infallible>(response)
                    },
                );
                let _ = http1::Builder::new()
                    .keep_alive(true)
                    .serve_connection(io, service)
                    .await;
            });
        }
    });

    (addr, accepted)
}

#[tokio::test]
async fn admin_registered_http_routes_reuse_single_tcp_connection() {
    let (addr, accepted_connections) = spawn_connection_counting_server().await;
    let gateway = spawn_gateway(Some(ADMIN_TOKEN)).await;

    for i in 0..10 {
        let mut body = http_body(&format!("route_{i}"), &format!("http://{addr}/route-{i}"));
        body["timeout_ms"] = json!(5000);
        let (status, created) = admin_post(&gateway, &body).await;
        assert_eq!(status, 201, "route_{i}: {created}");
    }

    let connections_before_proxy = accepted_connections.load(Ordering::SeqCst);
    let mut seen_conn_ids = BTreeSet::new();
    let rpc_body = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}).to_string();

    for i in 0..10 {
        let (status, text) = send(
            Method::POST,
            format!("{gateway}/route_{i}"),
            Some(GATEWAY_TOKEN),
            Some(&rpc_body),
        )
        .await;
        assert_eq!(status, 200, "route_{i}: {text}");
        let reply = parse(&text);
        assert_eq!(reply["result"]["path"], format!("/route-{i}"));
        let conn_id = reply["result"]["conn_id"]
            .as_u64()
            .expect("conn_id in upstream response");
        seen_conn_ids.insert(conn_id);
    }

    assert_eq!(
        seen_conn_ids.len(),
        1,
        "10 sequential proxied requests across 10 same-origin admin HTTP routes should reuse 1 TCP connection, saw conn_ids={seen_conn_ids:?}"
    );
    assert_eq!(
        accepted_connections.load(Ordering::SeqCst),
        connections_before_proxy,
        "10 sequential proxied requests should not open any new TCP connections"
    );
}

#[tokio::test]
async fn admin_post_refreshes_only_the_newly_added_route() {
    let gateway = spawn_gateway(Some(ADMIN_TOKEN)).await;
    let route_count = 5usize;
    let mut counters = Vec::with_capacity(route_count);

    for i in 0..route_count {
        let (url, list_count) =
            spawn_counting_upstream(vec![json!({"name": format!("tool_{i}")})]).await;
        let (status, created) = admin_post(&gateway, &http_body(&format!("svc_{i}"), &url)).await;
        assert_eq!(status, 201, "svc_{i}: {created}");
        assert_eq!(created["status"], "ok");
        assert_eq!(created["tools"], 1);
        counters.push(list_count);

        // Every previously registered route must remain at exactly 1 tools/list call
        // (O(1) per addition, K total instead of K*(K+1)/2).
        for (idx, counter) in counters.iter().enumerate() {
            assert_eq!(
                counter.load(Ordering::SeqCst),
                1,
                "svc_{idx} received unexpected extra tools/list calls after registering svc_{i}"
            );
        }
    }

    let total_lists: usize = counters
        .iter()
        .map(|counter| counter.load(Ordering::SeqCst))
        .sum();
    assert_eq!(total_lists, route_count);
}

#[tokio::test]
async fn fast_route_post_completes_while_slow_route_is_blocked() {
    let gate = Gate::new();
    let slow = spawn_gated_upstream(vec![json!({"name": "slow_tool"})], gate.clone()).await;
    let (fast, _) = spawn_upstream(vec![json!({"name": "fast_tool"})]).await;
    let gateway = spawn_gateway(Some(ADMIN_TOKEN)).await;

    let slow_post = tokio::spawn({
        let gateway = gateway.clone();
        let body = http_body("slow", &slow);
        async move { admin_post(&gateway, &body).await }
    });
    gate.entered.notified().await;

    // Adding an unrelated healthy route must finish before the slow route's gate opens.
    let (status, created) = tokio::time::timeout(
        Duration::from_secs(5),
        admin_post(&gateway, &http_body("fast", &fast)),
    )
    .await
    .expect("fast route registration stalled behind slow route");
    assert_eq!(status, 201, "{created}");
    assert_eq!(created["name"], "fast");
    assert_eq!(created["status"], "ok");
    assert_eq!(created["tools"], 1);

    gate.release();
    let (slow_status, slow_created) = slow_post.await.unwrap();
    assert_eq!(slow_status, 201, "{slow_created}");
    assert_eq!(slow_created["status"], "ok");
    assert_eq!(slow_created["tools"], 1);

    assert_eq!(search(&gateway, "fast_tool").await, vec!["fast__fast_tool"]);
    assert_eq!(search(&gateway, "slow_tool").await, vec!["slow__slow_tool"]);
}

#[tokio::test]
async fn route_replaced_during_refresh_keeps_new_entry_tools() {
    let gate = Gate::new();
    let old_upstream = spawn_gated_upstream(vec![json!({"name": "old_tool"})], gate.clone()).await;
    let (new_upstream, _) = spawn_upstream(vec![json!({"name": "new_tool"})]).await;
    let gateway = spawn_gateway(Some(ADMIN_TOKEN)).await;

    let first_post = tokio::spawn({
        let gateway = gateway.clone();
        let body = http_body("svc", &old_upstream);
        async move { admin_post(&gateway, &body).await }
    });
    gate.entered.notified().await;

    let (delete_status, _) = send(
        Method::DELETE,
        format!("{gateway}/admin/routes/svc"),
        Some(ADMIN_TOKEN),
        None,
    )
    .await;
    assert_eq!(delete_status, 204);

    let (second_status, second_reply) =
        admin_post(&gateway, &http_body("svc", &new_upstream)).await;
    assert_eq!(second_status, 201, "{second_reply}");
    assert_eq!(second_reply["status"], "ok");
    assert_eq!(second_reply["tools"], 1);

    // Releasing the first registration's gate must not overwrite the replacement route's tools.
    gate.release();
    assert_eq!(first_post.await.unwrap().0, 201);

    assert_eq!(search(&gateway, "new_tool").await, vec!["svc__new_tool"]);
    assert!(search(&gateway, "old_tool").await.is_empty());
}

#[tokio::test]
async fn admin_post_before_initial_load_does_not_skip_startup_routes() {
    let (startup_url, startup_lists) =
        spawn_counting_upstream(vec![json!({"name": "startup_tool"})]).await;
    let (runtime_url, runtime_lists) =
        spawn_counting_upstream(vec![json!({"name": "runtime_tool"})]).await;

    let mut routes = RouteRegistry::new();
    routes.insert(RouteEntry::new(
        "startup",
        Arc::new(HttpTransport::new(&startup_url, 5_000).unwrap()),
        Arc::new(GlobToolPolicy::new(None, Vec::new())),
        false,
    ));
    let auth = Arc::new(BearerAuth::new(GATEWAY_TOKEN));
    let state =
        Arc::new(ProxyState::new(auth, routes).with_admin_auth(Some(BearerAuth::new(ADMIN_TOKEN))));
    let app = build_router(Arc::clone(&state));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    let gateway = format!("http://{address}");

    // Register a runtime route before any full catalog load has occurred.
    let (status, created) = admin_post(&gateway, &http_body("runtime", &runtime_url)).await;
    assert_eq!(status, 201, "{created}");
    assert_eq!(created["status"], "ok");
    assert_eq!(created["tools"], 1);

    // Single-route refresh must not probe pre-existing startup routes or mark the catalog loaded.
    assert_eq!(startup_lists.load(Ordering::SeqCst), 0);
    assert_eq!(runtime_lists.load(Ordering::SeqCst), 1);
    assert!(!state.tool_registry.read().await.is_loaded());

    // Calling /mcp search_tools triggers ensure_tools_loaded(), which must still load `startup`.
    assert_eq!(
        search(&gateway, "startup_tool").await,
        vec!["startup__startup_tool"]
    );
    assert_eq!(
        search(&gateway, "runtime_tool").await,
        vec!["runtime__runtime_tool"]
    );
    assert!(state.tool_registry.read().await.is_loaded());
    assert_eq!(startup_lists.load(Ordering::SeqCst), 1);
}
