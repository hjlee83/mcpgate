//! Integration tests and release benchmark for raw JSON passthrough.

use std::collections::BTreeMap;
use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use async_trait::async_trait;
use axum::Router;
use axum::http::StatusCode;
use axum::http::header::CONTENT_TYPE;
use axum::routing::post;
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use mcpgate::auth::NoneAuth;
use mcpgate::policy::GlobToolPolicy;
use mcpgate::proxy::{ProxyState, RouteEntry, RouteRegistry, build_router};
use mcpgate::transport::{
    HttpTransport, JsonRpcRequest, JsonRpcResponse, StdioTransport, TransportError, UnixTransport,
    UpstreamTransport,
};
use serde_json::{Value, json};
use tokio::net::{TcpListener, UnixListener};

struct SocketGuard(PathBuf);

impl Drop for SocketGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn unique_socket_path(label: &str) -> SocketGuard {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock after epoch")
        .as_nanos();
    let seq = NEXT.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!(
        "mg-raw-{label}-{}-{nanos}-{seq}.sock",
        std::process::id()
    ));
    let _ = std::fs::remove_file(&path);
    SocketGuard(path)
}

async fn start_axum_server(router: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, router).await.unwrap();
    });
    format!("http://{addr}")
}

/// Build a structured ~98 KB JSON-RPC `tools/call` response payload matching
/// realistic MCP tool outputs (nested objects, arrays, numbers, strings).
fn make_98kb_structured_response() -> String {
    let mut items = Vec::with_capacity(470);
    for i in 0..470 {
        items.push(json!({
            "id": i,
            "name": format!("record_{i:04}"),
            "tags": ["alpha", "beta", "gamma", "delta"],
            "metrics": {
                "score": (i as f64) * 0.125,
                "count": i * 3,
                "active": i % 2 == 0
            },
            "summary": format!("Structured item payload number {i:04} with representative metadata fields.")
        }));
    }
    let payload = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "result": {
            "content": [{
                "type": "text",
                "text": "ok"
            }],
            "structuredContent": {
                "items": items
            }
        }
    })
    .to_string();
    assert!(
        (95_000..=105_000).contains(&payload.len()),
        "expected ~98 KB payload, got {} bytes",
        payload.len()
    );
    payload
}

/// Build a ~98 KB JSON string with unsorted keys (`"z_first"` before `"a_second"`)
/// and non-canonical numeric formatting (`1.00`) so that any round-trip through
/// `serde_json::Value` (which sorts keys and normalizes floats) would alter the bytes.
fn make_98kb_dom_sentinel_object() -> String {
    let pad = "P".repeat(98 * 1024);
    format!(r#"{{"z_first":1.00,"a_second":"{pad}"}}"#)
}

#[tokio::test]
async fn send_raw_default_fallback_delegates_to_send() {
    struct LegacyMockTransport {
        calls: AtomicUsize,
    }

    #[async_trait]
    impl UpstreamTransport for LegacyMockTransport {
        async fn send(&self, request: JsonRpcRequest) -> Result<JsonRpcResponse, TransportError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(JsonRpcResponse::success(
                request.id,
                json!({"method": request.method, "legacy": true}),
            ))
        }

        async fn health_check(&self) -> Result<(), TransportError> {
            Ok(())
        }
    }

    let transport = Arc::new(LegacyMockTransport {
        calls: AtomicUsize::new(0),
    });
    let mut registry = RouteRegistry::new();
    registry.insert(RouteEntry::new(
        "legacy",
        Arc::clone(&transport) as Arc<dyn UpstreamTransport>,
        Arc::new(GlobToolPolicy::default()),
        false,
    ));
    let gateway = start_axum_server(build_router(Arc::new(ProxyState::new(
        Arc::new(NoneAuth),
        registry,
    ))))
    .await;

    let resp = reqwest::Client::new()
        .post(format!("{gateway}/legacy"))
        .json(&json!({"jsonrpc": "2.0", "id": 7, "method": "ping"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["id"], 7);
    assert_eq!(body["result"], json!({"method": "ping", "legacy": true}));
    assert_eq!(transport.calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn http_send_raw_preserves_sse_empty_ack_and_non_2xx_errors() {
    let app = Router::new()
        .route(
            "/sse",
            post(|| async {
                let body = concat!(
                    ": keep-alive\n\n",
                    "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{\"p\":1}}\n\n",
                    "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"z_key\":1.00,\"a_key\":true}}\n\n",
                    "data: [DONE]\n\n"
                );
                ([(CONTENT_TYPE, "text/event-stream")], body)
            }),
        )
        .route(
            "/empty-ok",
            post(|| async { (StatusCode::ACCEPTED, [(CONTENT_TYPE, "application/json")], "") }),
        )
        .route(
            "/empty-500",
            post(|| async { (StatusCode::INTERNAL_SERVER_ERROR, "") }),
        )
        .route(
            "/long-502",
            post(|| async {
                let msg = format!("{}{}", "X".repeat(511), "😀".repeat(10));
                (StatusCode::BAD_GATEWAY, msg)
            }),
        );

    let base = start_axum_server(app).await;

    // SSE response extracts the JSON-RPC payload verbatim without DOM reordering.
    let sse = HttpTransport::new(format!("{base}/sse"), 5_000).unwrap();
    let raw = sse
        .send_raw(Bytes::from_static(
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"echo"}}"#,
        ))
        .await
        .unwrap();
    assert_eq!(
        std::str::from_utf8(&raw).unwrap(),
        r#"{"jsonrpc":"2.0","id":1,"result":{"z_key":1.00,"a_key":true}}"#
    );

    // Empty 202 body for notification synthesizes acknowledgement with null id.
    let empty_ok = HttpTransport::new(format!("{base}/empty-ok"), 5_000).unwrap();
    let ack = empty_ok
        .send_raw(Bytes::from_static(
            br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
        ))
        .await
        .unwrap();
    assert_eq!(
        std::str::from_utf8(&ack).unwrap(),
        r#"{"jsonrpc":"2.0","id":null}"#
    );

    // Empty 202 body for request with id preserves that id.
    let ack_with_id = empty_ok
        .send_raw(Bytes::from_static(
            br#"{"jsonrpc":"2.0","id":"abc","method":"ping"}"#,
        ))
        .await
        .unwrap();
    assert_eq!(
        std::str::from_utf8(&ack_with_id).unwrap(),
        r#"{"jsonrpc":"2.0","id":"abc"}"#
    );

    // Non-2xx empty body returns Upstream error (not fabricated ack).
    let empty_500 = HttpTransport::new(format!("{base}/empty-500"), 5_000).unwrap();
    let err = empty_500
        .send_raw(Bytes::from_static(
            br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
        ))
        .await
        .unwrap_err();
    assert!(matches!(err, TransportError::Upstream(_)), "got {err:?}");

    // Non-2xx long text body is truncated cleanly on UTF-8 char boundaries.
    let long_502 = HttpTransport::new(format!("{base}/long-502"), 5_000).unwrap();
    let err = long_502
        .send_raw(Bytes::from_static(
            br#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
        ))
        .await
        .unwrap_err();
    match err {
        TransportError::Upstream(msg) => {
            assert!(msg.ends_with("..."), "expected truncation: {msg}");
            assert!(!msg.contains('😀'), "should not split emoji: {msg}");
        }
        other => panic!("expected Upstream error, got {other:?}"),
    }
}

#[tokio::test]
async fn unix_send_raw_preserves_sse_empty_ack_and_non_2xx_errors() {
    let guard = unique_socket_path("edge");
    let listener = UnixListener::bind(&guard.0).unwrap();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let service = service_fn(|req: hyper::Request<Incoming>| async move {
                    let body = req.into_body().collect().await.unwrap().to_bytes();
                    let parsed: Value = serde_json::from_slice(&body).unwrap();
                    let method = parsed["method"].as_str().unwrap_or("");
                    let resp = match method {
                        "sse" => hyper::Response::builder()
                            .status(StatusCode::OK)
                            .header(CONTENT_TYPE, "text/event-stream")
                            .body(Full::new(Bytes::from_static(
                                b": ping\n\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"z_u\":1.00,\"a_u\":2}}\n\n",
                            )))
                            .unwrap(),
                        "empty_ok" => hyper::Response::builder()
                            .status(StatusCode::ACCEPTED)
                            .header(CONTENT_TYPE, "application/json")
                            .body(Full::new(Bytes::new()))
                            .unwrap(),
                        "empty_500" => hyper::Response::builder()
                            .status(StatusCode::INTERNAL_SERVER_ERROR)
                            .body(Full::new(Bytes::new()))
                            .unwrap(),
                        _ => hyper::Response::builder()
                            .status(StatusCode::BAD_GATEWAY)
                            .body(Full::new(Bytes::from_static(b"upstream text failure")))
                            .unwrap(),
                    };
                    Ok::<_, Infallible>(resp)
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });

    let transport = UnixTransport::new(&guard.0, "/mcp", 5_000);

    let sse = transport
        .send_raw(Bytes::from_static(
            br#"{"jsonrpc":"2.0","id":1,"method":"sse"}"#,
        ))
        .await
        .unwrap();
    assert_eq!(
        std::str::from_utf8(&sse).unwrap(),
        r#"{"jsonrpc":"2.0","id":1,"result":{"z_u":1.00,"a_u":2}}"#
    );

    let ack = transport
        .send_raw(Bytes::from_static(
            br#"{"jsonrpc":"2.0","method":"empty_ok"}"#,
        ))
        .await
        .unwrap();
    assert_eq!(
        std::str::from_utf8(&ack).unwrap(),
        r#"{"jsonrpc":"2.0","id":null}"#
    );

    let err = transport
        .send_raw(Bytes::from_static(
            br#"{"jsonrpc":"2.0","id":2,"method":"empty_500"}"#,
        ))
        .await
        .unwrap_err();
    assert!(matches!(err, TransportError::Upstream(_)), "got {err:?}");

    let err = transport
        .send_raw(Bytes::from_static(
            br#"{"jsonrpc":"2.0","id":3,"method":"other"}"#,
        ))
        .await
        .unwrap_err();
    assert!(
        matches!(err, TransportError::Upstream(ref msg) if msg.contains("upstream text failure")),
        "got {err:?}"
    );
}

#[tokio::test]
async fn proxy_tools_list_filters_success_and_passes_through_errors() {
    let app = Router::new()
        .route(
            "/ok",
            post(|| async {
                (
                    [(CONTENT_TYPE, "application/json")],
                    r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"read_file"},{"name":"delete_file"}]}}"#,
                )
            }),
        )
        .route(
            "/err",
            post(|| async {
                (
                    [(CONTENT_TYPE, "application/json")],
                    r#"{"jsonrpc":"2.0","id":2,"error":{"code":-32099,"message":"list failed","data":{"z_detail":1.00,"a_detail":true}}}"#,
                )
            }),
        );
    let base = start_axum_server(app).await;

    let mut registry = RouteRegistry::new();
    registry.insert(RouteEntry::new(
        "ok",
        Arc::new(HttpTransport::new(format!("{base}/ok"), 5_000).unwrap()),
        Arc::new(GlobToolPolicy::new(
            Some(vec!["read_*".to_string()]),
            Vec::new(),
        )),
        false,
    ));
    registry.insert(RouteEntry::new(
        "err",
        Arc::new(HttpTransport::new(format!("{base}/err"), 5_000).unwrap()),
        Arc::new(GlobToolPolicy::new(
            Some(vec!["read_*".to_string()]),
            Vec::new(),
        )),
        false,
    ));
    let gateway = start_axum_server(build_router(Arc::new(ProxyState::new(
        Arc::new(NoneAuth),
        registry,
    ))))
    .await;

    let client = reqwest::Client::new();

    // Success tools/list is filtered by policy.
    let resp = client
        .post(format!("{gateway}/ok"))
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = resp.json().await.unwrap();
    assert_eq!(body["result"]["tools"], json!([{"name": "read_file"}]));

    // Error tools/list is passed through verbatim without DOM round-trip.
    let resp = client
        .post(format!("{gateway}/err"))
        .json(&json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers().get(CONTENT_TYPE).unwrap(),
        "application/json"
    );
    let raw_text = resp.text().await.unwrap();
    assert_eq!(
        raw_text,
        r#"{"jsonrpc":"2.0","id":2,"error":{"code":-32099,"message":"list failed","data":{"z_detail":1.00,"a_detail":true}}}"#
    );
}

#[tokio::test]
async fn stdio_send_raw_handles_pretty_printed_requests_and_concurrent_large_payloads() {
    let script = r#"
import json
import sys

for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    req = json.loads(raw)
    req_id = req.get("id")
    if req_id is None:
        continue
    params = req.get("params") or {}
    args = params.get("arguments") or {}
    tag = args.get("tag", "")
    # Emit a ~98 KB response with unsorted keys and 1.00 formatting to verify raw passthrough.
    pad = "S" * (98 * 1024)
    out = (
        '{"jsonrpc":"2.0","id":' + json.dumps(req_id)
        + ',"result":{"z_tag":' + json.dumps(tag)
        + ',"a_num":1.00,"pad":"' + pad + '"}}'
    )
    sys.stdout.write(out + "\n")
    sys.stdout.flush()
"#;

    let transport = Arc::new(StdioTransport::new(
        "python3",
        vec!["-c".to_string(), script.to_string()],
        BTreeMap::new(),
        10_000,
    ));

    // Pretty-printed request with embedded structural newlines and escaped \n in string.
    let pretty_req = Bytes::from(
        "{\n  \"jsonrpc\": \"2.0\",\r\n  \"id\": \"pretty-1\",\n  \"method\": \"tools/call\",\n  \"params\": {\n    \"name\": \"echo\",\n    \"arguments\": {\n      \"tag\": \"line1\\nline2\"\n    }\n  }\n}",
    );
    let pretty_resp = transport.send_raw(pretty_req).await.unwrap();
    let pretty_text = std::str::from_utf8(&pretty_resp).unwrap();
    assert!(
        pretty_text.contains(r#""id":"pretty-1""#),
        "original string id must be restored"
    );
    assert!(
        pretty_text.contains(r#""z_tag":"line1\nline2","a_num":1.00"#),
        "raw result bytes must be preserved without DOM reordering"
    );

    // Concurrent large (98 KB) stdio requests with mixed string & numeric ids.
    let mut handles = Vec::new();
    for i in 0..12usize {
        let t = Arc::clone(&transport);
        handles.push(tokio::spawn(async move {
            let id_json = if i % 2 == 0 {
                format!(r#""caller-{i}""#)
            } else {
                format!("{}", 1000 + i)
            };
            let req = Bytes::from(format!(
                r#"{{"jsonrpc":"2.0","id":{id_json},"method":"tools/call","params":{{"name":"echo","arguments":{{"tag":"req-{i}"}}}}}}"#
            ));
            let resp = t.send_raw(req).await.expect("concurrent large stdio send_raw");
            (i, id_json, resp)
        }));
    }

    for handle in handles {
        let (i, id_json, resp) = handle.await.unwrap();
        let text = std::str::from_utf8(&resp).unwrap();
        assert!(text.len() > 98 * 1024);
        assert!(
            text.contains(&format!(r#""id":{id_json}"#)),
            "expected restored id {id_json}"
        );
        assert!(
            text.contains(&format!(r#""z_tag":"req-{i}","a_num":1.00"#)),
            "expected raw result for req-{i}"
        );
    }
}

#[tokio::test]
async fn proxy_98kb_tools_call_bypasses_value_dom_across_http_unix_and_stdio() {
    let sentinel_obj = Arc::new(make_98kb_dom_sentinel_object());
    let sentinel_params = format!(r#"{{"name":"read_blob","arguments":{sentinel_obj}}}"#);
    let request_body = format!(
        r#"{{"jsonrpc":"2.0","id":"dom-check","method":"tools/call","params":{sentinel_params}}}"#
    );
    let expected_result = Arc::new(format!(
        r#"{{"jsonrpc":"2.0","id":"dom-check","result":{sentinel_obj}}}"#
    ));

    // 1. HTTP upstream verifies raw request params arrived untouched and returns raw sentinel result.
    let http_expected_params = sentinel_params.clone();
    let http_expected_result = Arc::clone(&expected_result);
    let http_app = Router::new().route(
        "/mcp",
        post(move |body: Bytes| {
            let expected_params = http_expected_params.clone();
            let resp_body = Arc::clone(&http_expected_result);
            async move {
                let text = std::str::from_utf8(&body).unwrap();
                assert!(
                    text.contains(&expected_params),
                    "HTTP upstream should receive raw params without Value DOM key reordering"
                );
                ([(CONTENT_TYPE, "application/json")], (*resp_body).clone())
            }
        }),
    );
    let http_base = start_axum_server(http_app).await;

    // 2. Unix upstream verifies raw request params arrived untouched and returns raw sentinel result.
    let unix_guard = unique_socket_path("dom");
    let unix_listener = UnixListener::bind(&unix_guard.0).unwrap();
    let unix_expected_params = Arc::new(sentinel_params.clone());
    let unix_expected_result = Arc::clone(&expected_result);
    tokio::spawn(async move {
        while let Ok((stream, _)) = unix_listener.accept().await {
            let expected_params = Arc::clone(&unix_expected_params);
            let resp_body = Arc::clone(&unix_expected_result);
            tokio::spawn(async move {
                let service = service_fn(move |req: hyper::Request<Incoming>| {
                    let expected_params = Arc::clone(&expected_params);
                    let resp_body = Arc::clone(&resp_body);
                    async move {
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        let text = std::str::from_utf8(&body).unwrap();
                        assert!(
                            text.contains(expected_params.as_str()),
                            "Unix upstream should receive raw params without Value DOM key reordering"
                        );
                        Ok::<_, Infallible>(
                            hyper::Response::builder()
                                .status(StatusCode::OK)
                                .header(CONTENT_TYPE, "application/json")
                                .body(Full::new(Bytes::from((*resp_body).clone())))
                                .unwrap(),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });

    // 3. Stdio upstream verifies raw params arrived untouched and echoes raw sentinel result.
    let stdio_script = r#"
import json
import sys

for raw in sys.stdin:
    raw = raw.strip()
    if not raw:
        continue
    assert '"z_first":1.00,"a_second":"' in raw, "stdio upstream received DOM-reordered params"
    req = json.loads(raw)
    # Extract raw arguments substring directly from the incoming line to avoid Python re-formatting.
    marker = '"arguments":'
    idx = raw.index(marker) + len(marker)
    # Trim the two closing braces for `params` and the outer request object.
    raw_args = raw[idx:-2]
    sys.stdout.write(
        '{"jsonrpc":"2.0","id":' + json.dumps(req["id"]) + ',"result":' + raw_args + '}\n'
    )
    sys.stdout.flush()
"#;

    let mut registry = RouteRegistry::new();
    let policy: Arc<dyn mcpgate::policy::ToolPolicy> = Arc::new(GlobToolPolicy::new(
        Some(vec!["read_*".to_string()]),
        Vec::new(),
    ));
    registry.insert(RouteEntry::new(
        "http",
        Arc::new(HttpTransport::new(format!("{http_base}/mcp"), 5_000).unwrap()),
        Arc::clone(&policy),
        false,
    ));
    registry.insert(RouteEntry::new(
        "unix",
        Arc::new(UnixTransport::new(&unix_guard.0, "/mcp", 5_000)),
        Arc::clone(&policy),
        false,
    ));
    registry.insert(RouteEntry::new(
        "stdio",
        Arc::new(StdioTransport::new(
            "python3",
            vec!["-c".to_string(), stdio_script.to_string()],
            BTreeMap::new(),
            5_000,
        )),
        policy,
        false,
    ));

    let gateway = start_axum_server(build_router(Arc::new(ProxyState::new(
        Arc::new(NoneAuth),
        registry,
    ))))
    .await;
    let client = reqwest::Client::new();

    for route in ["http", "unix", "stdio"] {
        let resp = client
            .post(format!("{gateway}/{route}"))
            .header(CONTENT_TYPE, "application/json")
            .body(request_body.clone())
            .send()
            .await
            .unwrap_or_else(|e| panic!("POST /{route} failed: {e}"));
        assert_eq!(resp.status(), StatusCode::OK, "route /{route}");
        assert_eq!(
            resp.headers().get(CONTENT_TYPE).unwrap(),
            "application/json"
        );
        let text = resp.text().await.unwrap();
        assert_eq!(
            text, *expected_result,
            "route /{route} must preserve raw 98 KB result bytes without Value DOM allocation"
        );
    }
}

#[tokio::test]
#[ignore = "performance benchmark; run with cargo test --release --test raw_passthrough_test benchmark_200x98kb_http_tools_call -- --ignored --nocapture"]
async fn benchmark_200x98kb_http_tools_call() {
    let response_body = Arc::new(make_98kb_structured_response());
    let payload_bytes = response_body.len();

    let upstream_body = Arc::clone(&response_body);
    let upstream_app = Router::new().route(
        "/mcp",
        post(move || {
            let body = Arc::clone(&upstream_body);
            async move { ([(CONTENT_TYPE, "application/json")], (*body).clone()) }
        }),
    );
    let upstream_base = start_axum_server(upstream_app).await;

    let transport = HttpTransport::new(format!("{upstream_base}/mcp"), 10_000).unwrap();
    let mut registry = RouteRegistry::new();
    registry.insert(RouteEntry::new(
        "bench",
        Arc::new(transport),
        Arc::new(GlobToolPolicy::new(
            Some(vec!["read_*".to_string()]),
            Vec::new(),
        )),
        false,
    ));
    let gateway_base = start_axum_server(build_router(Arc::new(ProxyState::new(
        Arc::new(NoneAuth),
        registry,
    ))))
    .await;

    let client = reqwest::Client::new();
    let url = format!("{gateway_base}/bench");
    let request_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "read_records",
            "arguments": { "limit": 470 }
        }
    }))
    .unwrap();

    // Warmup
    for _ in 0..10 {
        let resp = client
            .post(&url)
            .header(CONTENT_TYPE, "application/json")
            .body(request_body.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let bytes = resp.bytes().await.unwrap();
        assert!(bytes.len() > 90_000);
    }

    const ITERATIONS: usize = 200;
    let started = Instant::now();
    for _ in 0..ITERATIONS {
        let resp = client
            .post(&url)
            .header(CONTENT_TYPE, "application/json")
            .body(request_body.clone())
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let bytes = resp.bytes().await.unwrap();
        assert!(bytes.len() > 90_000);
    }
    let elapsed = started.elapsed();
    let elapsed_ms = elapsed.as_secs_f64() * 1000.0;
    eprintln!(
        "benchmark_200x98kb_http_tools_call: {ITERATIONS} x {payload_bytes} bytes = {elapsed_ms:.2} ms ({:.2} ms/req)",
        elapsed_ms / ITERATIONS as f64
    );
}
