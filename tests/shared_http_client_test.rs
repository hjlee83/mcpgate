//! Regression tests verifying shared `reqwest::Client` connection reuse,
//! independent per-route timeouts, and `cli::inspect::probe` behavior.

use std::convert::Infallible;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use axum::Router;
use axum::http::header::{CONTENT_TYPE, LOCATION};
use axum::http::{HeaderMap, StatusCode};
use axum::response::IntoResponse;
use axum::routing::post;
use http_body_util::Full;
use hyper::body::Bytes;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use mcpgate::auth::BearerAuth;
use mcpgate::cli::inspect::{RouteState, ToolVerdict, has_failures, probe};
use mcpgate::cli::{build_registry, build_registry_with_http_client};
use mcpgate::config::GatewayConfig;
use mcpgate::proxy::{ProxyState, RouteRegistry, build_router};
use mcpgate::transport::{
    HttpTransport, JsonRpcRequest, TransportError, UpstreamTransport, http_client,
};
use serde_json::{Value, json};
use tokio::net::TcpListener;

/// Spawn a raw HTTP/1.1 keep-alive server that counts every accepted TCP
/// connection and echoes the requested path inside a valid JSON-RPC result.
async fn spawn_connection_counting_server() -> (std::net::SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0")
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
async fn build_registry_reuses_single_tcp_connection_across_ten_same_origin_http_routes() {
    let (addr, accepted_connections) = spawn_connection_counting_server().await;

    let mut toml =
        String::from("[server]\nhost = \"127.0.0.1\"\nport = 0\n\n[auth]\nmode = \"none\"\n\n");
    for i in 0..10 {
        toml.push_str(&format!(
            "[routes.route_{i}]\ntransport = \"http\"\nurl = \"http://{addr}/route-{i}\"\ntimeout_ms = 5000\n\n"
        ));
    }

    let config: GatewayConfig = toml::from_str(&toml).expect("parse gateway config");
    let registry = build_registry(&config).expect("build registry");

    for i in 0..10 {
        let route_name = format!("route_{i}");
        let entry = registry.get(&route_name).expect("route registered");
        let response = entry
            .transport
            .send(JsonRpcRequest::new(1, "tools/list"))
            .await
            .unwrap_or_else(|error| panic!("route_{i} request failed: {error}"));
        let path = response
            .result
            .as_ref()
            .and_then(|result| result.get("path"))
            .and_then(|value| value.as_str());
        assert_eq!(path, Some(format!("/route-{i}").as_str()));
    }

    assert_eq!(
        accepted_connections.load(Ordering::SeqCst),
        1,
        "10 sequential requests across 10 same-origin HTTP routes should reuse 1 TCP connection"
    );
}

async fn spawn_slow_body_server() -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind slow-body server");
    let addr = listener.local_addr().expect("slow-body addr");
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf).await;
                let part1 = br#"{"jsonrpc":"2.0","id":1,"#;
                let part2 = br#""result":{"streamed":true}}"#;
                let total_len = part1.len() + part2.len();
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {total_len}\r\nConnection: close\r\n\r\n"
                );
                let _ = stream.write_all(header.as_bytes()).await;
                let _ = stream.write_all(part1).await;
                let _ = stream.flush().await;
                tokio::time::sleep(Duration::from_millis(250)).await;
                let _ = stream.write_all(part2).await;
                let _ = stream.flush().await;
            });
        }
    });
    format!("http://{addr}/slow-body")
}

#[tokio::test]
async fn shared_client_enforces_independent_per_route_timeouts_on_send_and_health_check() {
    let app = Router::new().route(
        "/slow",
        post(|| async {
            tokio::time::sleep(Duration::from_millis(250)).await;
            (
                StatusCode::OK,
                [(CONTENT_TYPE, "application/json")],
                r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#,
            )
        })
        .get(|| async {
            tokio::time::sleep(Duration::from_millis(250)).await;
            StatusCode::OK
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind server");
    let addr = listener.local_addr().expect("server addr");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve app");
    });

    let client = http_client().expect("build shared client");
    let slow_url = format!("http://{addr}/slow");
    let slow_body_url = spawn_slow_body_server().await;

    // 1. Direct HttpTransport::with_client checks for send() and health_check()
    let short_transport = HttpTransport::with_client(client.clone(), &slow_url, 60);
    let long_transport = HttpTransport::with_client(client.clone(), &slow_url, 2_000);

    let send_err = short_transport
        .send(JsonRpcRequest::new(1, "tools/list"))
        .await
        .expect_err("short timeout should fail send");
    assert!(
        matches!(send_err, TransportError::Timeout(60)),
        "expected Timeout(60), got {send_err:?}"
    );

    let send_ok = long_transport
        .send(JsonRpcRequest::new(1, "tools/list"))
        .await
        .expect("long timeout should succeed on send");
    assert_eq!(send_ok.result, Some(serde_json::json!({"ok": true})));

    let health_err = short_transport
        .health_check()
        .await
        .expect_err("short timeout should fail health_check");
    assert!(
        matches!(health_err, TransportError::Timeout(60)),
        "expected Timeout(60), got {health_err:?}"
    );

    long_transport
        .health_check()
        .await
        .expect("long timeout should succeed on health_check");

    // 2. Body-read timeout enforcement
    let short_body = HttpTransport::with_client(client.clone(), &slow_body_url, 60);
    let long_body = HttpTransport::with_client(client, &slow_body_url, 2_000);

    let body_err = short_body
        .send(JsonRpcRequest::new(1, "tools/list"))
        .await
        .expect_err("short timeout should fail slow body read");
    assert!(
        matches!(body_err, TransportError::Timeout(60)),
        "expected Timeout(60) on body read, got {body_err:?}"
    );

    let body_ok = long_body
        .send(JsonRpcRequest::new(1, "tools/list"))
        .await
        .expect("long timeout should succeed on slow body read");
    assert_eq!(body_ok.result, Some(serde_json::json!({"streamed": true})));

    // 3. Registry-level independent per-route timeouts sharing one client
    let toml = format!(
        r#"
[server]
host = "127.0.0.1"
port = 0

[auth]
mode = "none"

[routes.fast_timeout]
transport = "http"
url = "{slow_url}"
timeout_ms = 60

[routes.slow_timeout]
transport = "http"
url = "{slow_url}"
timeout_ms = 2000
"#
    );
    let config: GatewayConfig = toml::from_str(&toml).expect("parse config");
    let registry = build_registry(&config).expect("build registry");

    let fast_err = registry
        .get("fast_timeout")
        .unwrap()
        .transport
        .send(JsonRpcRequest::new(1, "tools/list"))
        .await
        .expect_err("fast_timeout route should time out");
    assert!(matches!(fast_err, TransportError::Timeout(60)));

    registry
        .get("slow_timeout")
        .unwrap()
        .transport
        .send(JsonRpcRequest::new(1, "tools/list"))
        .await
        .expect("slow_timeout route should succeed");
}

#[tokio::test]
async fn inspect_probe_succeeds_across_multiple_http_routes_and_reports_failures() {
    let app = Router::new()
        .route(
            "/alpha",
            post(|| async {
                (
                    StatusCode::OK,
                    [(CONTENT_TYPE, "application/json")],
                    r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"alpha_read"}]}}"#,
                )
            }),
        )
        .route(
            "/beta",
            post(|| async {
                (
                    StatusCode::OK,
                    [(CONTENT_TYPE, "application/json")],
                    r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"beta_write"}]}}"#,
                )
            }),
        );

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind server");
    let addr = listener.local_addr().expect("server addr");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve app");
    });

    // Reserve and drop a port so connections to it fail immediately.
    let dead_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind dead");
    let dead_addr = dead_listener.local_addr().expect("dead addr");
    drop(dead_listener);

    let toml = format!(
        r#"
[server]
host = "127.0.0.1"
port = 0

[auth]
mode = "none"

[routes.alpha]
transport = "http"
url = "http://{addr}/alpha"
allowed_tools = ["alpha_*"]

[routes.beta]
transport = "http"
url = "http://{addr}/beta"
denied_tools = ["beta_*"]

[routes.optional_down]
transport = "http"
url = "http://{dead_addr}/mcp"
optional = true
timeout_ms = 500

[routes.required_down]
transport = "http"
url = "http://{dead_addr}/mcp"
optional = false
timeout_ms = 500
"#
    );

    let config: GatewayConfig = toml::from_str(&toml).expect("parse config");
    let reports = probe(&config).await;
    assert_eq!(reports.len(), 4);
    assert!(has_failures(&reports));

    let by_name = |name: &str| {
        reports
            .iter()
            .find(|report| report.route == name)
            .unwrap_or_else(|| panic!("missing report for {name}"))
    };

    assert_eq!(
        by_name("alpha").state,
        RouteState::Listed(vec![ToolVerdict {
            name: "alpha_read".to_string(),
            allowed: true,
        }])
    );
    assert_eq!(
        by_name("beta").state,
        RouteState::Listed(vec![ToolVerdict {
            name: "beta_write".to_string(),
            allowed: false,
        }])
    );
    assert!(matches!(
        by_name("optional_down").state,
        RouteState::Offline(_)
    ));
    assert!(!by_name("optional_down").is_failure());
    assert!(matches!(
        by_name("required_down").state,
        RouteState::Failed(_)
    ));
    assert!(by_name("required_down").is_failure());
}

#[tokio::test]
async fn shared_http_client_disables_redirects() {
    let app = Router::new().route(
        "/redirect",
        post(|| async {
            let mut resp = (StatusCode::FOUND, "redirect").into_response();
            resp.headers_mut()
                .insert(LOCATION, "http://127.0.0.1:1/never".parse().unwrap());
            resp
        })
        .get(|| async {
            let mut resp = (StatusCode::FOUND, "redirect").into_response();
            resp.headers_mut()
                .insert(LOCATION, "http://127.0.0.1:1/never".parse().unwrap());
            resp
        }),
    );

    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind server");
    let addr = listener.local_addr().expect("server addr");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve app");
    });

    let client = http_client().expect("build shared client");
    let transport = HttpTransport::with_client(client, format!("http://{addr}/redirect"), 2_000);

    let send_err = transport
        .send(JsonRpcRequest::new(1, "tools/list"))
        .await
        .expect_err("redirect must be rejected on send");
    assert!(matches!(send_err, TransportError::Upstream(_)));

    let health_err = transport
        .health_check()
        .await
        .expect_err("redirect must be rejected on health_check");
    assert!(matches!(health_err, TransportError::Upstream(_)));
}

#[tokio::test]
async fn startup_and_admin_http_routes_share_one_connection_pool() {
    let (addr, accepted_connections) = spawn_connection_counting_server().await;

    let toml = format!(
        r#"
[server]
host = "127.0.0.1"
port = 0

[auth]
mode = "none"

[routes.startup_route]
transport = "http"
url = "http://{addr}/startup"
timeout_ms = 5000
"#
    );
    let config: GatewayConfig = toml::from_str(&toml).expect("parse gateway config");
    let (registry, shared_http_client) =
        build_registry_with_http_client(&config).expect("build registry with shared client");
    let shared_http_client = shared_http_client.expect("startup HTTP route should return client");

    let state = ProxyState::new(Arc::new(BearerAuth::new("gw-token")), registry)
        .with_admin_auth(Some(BearerAuth::new("admin-token")))
        .with_http_client(shared_http_client);
    let app = build_router(Arc::new(state));

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind gateway");
    let gateway_addr = listener.local_addr().expect("gateway addr");
    tokio::spawn(async move {
        axum::serve(listener, app).await.expect("serve gateway");
    });

    let client = reqwest::Client::new();
    let create_resp = client
        .post(format!("http://{gateway_addr}/admin/routes"))
        .bearer_auth("admin-token")
        .json(&json!({
            "name": "admin_route",
            "transport": "http",
            "url": format!("http://{addr}/admin"),
            "timeout_ms": 5000
        }))
        .send()
        .await
        .expect("register admin route");
    assert_eq!(create_resp.status(), StatusCode::CREATED);

    let connections_before_proxy = accepted_connections.load(Ordering::SeqCst);
    let rpc = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"});

    let startup_resp: Value = client
        .post(format!("http://{gateway_addr}/startup_route"))
        .bearer_auth("gw-token")
        .json(&rpc)
        .send()
        .await
        .expect("proxy startup route")
        .json()
        .await
        .expect("parse startup response");
    assert_eq!(startup_resp["result"]["path"], "/startup");

    let admin_resp: Value = client
        .post(format!("http://{gateway_addr}/admin_route"))
        .bearer_auth("gw-token")
        .json(&rpc)
        .send()
        .await
        .expect("proxy admin route")
        .json()
        .await
        .expect("parse admin response");
    assert_eq!(admin_resp["result"]["path"], "/admin");

    assert_eq!(
        startup_resp["result"]["conn_id"], admin_resp["result"]["conn_id"],
        "startup and admin HTTP routes should share one connection pool and reuse the same TCP connection"
    );
    assert_eq!(
        accepted_connections.load(Ordering::SeqCst),
        connections_before_proxy,
        "sequential proxied requests across startup and admin routes should not open new TCP connections"
    );
}

#[tokio::test]
async fn admin_http_routes_sharing_proxy_client_enforce_independent_route_settings() {
    let upstream = Router::new()
        .route(
            "/slow",
            post(|| async {
                tokio::time::sleep(Duration::from_millis(250)).await;
                (
                    StatusCode::OK,
                    [(CONTENT_TYPE, "application/json")],
                    r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}"#,
                )
            }),
        )
        .route(
            "/headers",
            post(|headers: HeaderMap| async move {
                let value = headers
                    .get("x-custom-route")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                let body = json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {"header": value, "tools": []}
                })
                .to_string();
                (StatusCode::OK, [(CONTENT_TYPE, "application/json")], body)
            }),
        )
        .route(
            "/large",
            post(|| async {
                let padding = "x".repeat(256);
                let body = json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {"padding": padding, "tools": []}
                })
                .to_string();
                (StatusCode::OK, [(CONTENT_TYPE, "application/json")], body)
            }),
        )
        .route(
            "/redirect",
            post(|| async {
                let mut resp = (StatusCode::FOUND, "redirect").into_response();
                resp.headers_mut()
                    .insert(LOCATION, "http://127.0.0.1:1/never".parse().unwrap());
                resp
            }),
        );

    let upstream_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind upstream");
    let upstream_addr = upstream_listener.local_addr().expect("upstream addr");
    tokio::spawn(async move {
        axum::serve(upstream_listener, upstream)
            .await
            .expect("serve upstream");
    });

    let state = ProxyState::new(Arc::new(BearerAuth::new("gw-token")), RouteRegistry::new())
        .with_admin_auth(Some(BearerAuth::new("admin-token")));
    let app = build_router(Arc::new(state));
    let gw_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind gateway");
    let gw_addr = gw_listener.local_addr().expect("gateway addr");
    tokio::spawn(async move {
        axum::serve(gw_listener, app).await.expect("serve gateway");
    });

    let client = reqwest::Client::new();
    let routes = [
        json!({
            "name": "fast_timeout",
            "transport": "http",
            "url": format!("http://{upstream_addr}/slow"),
            "timeout_ms": 60
        }),
        json!({
            "name": "slow_timeout",
            "transport": "http",
            "url": format!("http://{upstream_addr}/slow"),
            "timeout_ms": 2000
        }),
        json!({
            "name": "header_a",
            "transport": "http",
            "url": format!("http://{upstream_addr}/headers"),
            "headers": {"X-Custom-Route": "alpha"}
        }),
        json!({
            "name": "header_b",
            "transport": "http",
            "url": format!("http://{upstream_addr}/headers"),
            "headers": {"X-Custom-Route": "beta"}
        }),
        json!({
            "name": "small_limit",
            "transport": "http",
            "url": format!("http://{upstream_addr}/large"),
            "max_response_bytes": 64
        }),
        json!({
            "name": "large_limit",
            "transport": "http",
            "url": format!("http://{upstream_addr}/large"),
            "max_response_bytes": 4096
        }),
        json!({
            "name": "redirect_route",
            "transport": "http",
            "url": format!("http://{upstream_addr}/redirect")
        }),
    ];

    for route in routes {
        let resp = client
            .post(format!("http://{gw_addr}/admin/routes"))
            .bearer_auth("admin-token")
            .json(&route)
            .send()
            .await
            .expect("register route");
        assert_eq!(resp.status(), StatusCode::CREATED, "route={route}");
    }

    let rpc = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"});

    // Independent timeout_ms
    let fast_resp = client
        .post(format!("http://{gw_addr}/fast_timeout"))
        .bearer_auth("gw-token")
        .json(&rpc)
        .send()
        .await
        .expect("call fast_timeout");
    assert_eq!(fast_resp.status(), StatusCode::GATEWAY_TIMEOUT);

    let slow_resp = client
        .post(format!("http://{gw_addr}/slow_timeout"))
        .bearer_auth("gw-token")
        .json(&rpc)
        .send()
        .await
        .expect("call slow_timeout");
    assert_eq!(slow_resp.status(), StatusCode::OK);

    // Independent custom headers
    let header_a_resp: Value = client
        .post(format!("http://{gw_addr}/header_a"))
        .bearer_auth("gw-token")
        .json(&rpc)
        .send()
        .await
        .expect("call header_a")
        .json()
        .await
        .expect("parse header_a");
    assert_eq!(header_a_resp["result"]["header"], "alpha");

    let header_b_resp: Value = client
        .post(format!("http://{gw_addr}/header_b"))
        .bearer_auth("gw-token")
        .json(&rpc)
        .send()
        .await
        .expect("call header_b")
        .json()
        .await
        .expect("parse header_b");
    assert_eq!(header_b_resp["result"]["header"], "beta");

    // Independent max_response_bytes
    let small_resp = client
        .post(format!("http://{gw_addr}/small_limit"))
        .bearer_auth("gw-token")
        .json(&rpc)
        .send()
        .await
        .expect("call small_limit");
    assert_eq!(small_resp.status(), StatusCode::BAD_GATEWAY);
    let small_body = small_resp.text().await.expect("read small_limit body");
    assert!(
        small_body.contains("exceeded limit of 64 bytes"),
        "expected size limit error, got {small_body}"
    );

    let large_resp = client
        .post(format!("http://{gw_addr}/large_limit"))
        .bearer_auth("gw-token")
        .json(&rpc)
        .send()
        .await
        .expect("call large_limit");
    assert_eq!(large_resp.status(), StatusCode::OK);

    // Redirect rejection
    let redirect_resp = client
        .post(format!("http://{gw_addr}/redirect_route"))
        .bearer_auth("gw-token")
        .json(&rpc)
        .send()
        .await
        .expect("call redirect_route");
    assert_eq!(redirect_resp.status(), StatusCode::BAD_GATEWAY);
    let redirect_body = redirect_resp.text().await.expect("read redirect body");
    assert!(
        redirect_body.contains("redirects are disabled"),
        "expected redirect rejection error, got {redirect_body}"
    );
}
