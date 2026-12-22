//! Regression tests for configurable upstream response size limits across
//! HTTP, Unix socket, stdio transports, and OAuth OIDC/JWKS fetches.

use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::Router;
use axum::body::Body;
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Frame};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use jsonwebtoken::{Algorithm, EncodingKey, Header};
use mcpgate::auth::oauth::MAX_OIDC_RESPONSE_BYTES;
use mcpgate::auth::{AuthError, AuthProvider, NoneAuth, OAuthProvider};
use mcpgate::cli::build_registry;
use mcpgate::config::GatewayConfig;
use mcpgate::proxy::{ProxyState, build_router};
use mcpgate::transport::{
    HttpTransport, JsonRpcRequest, StdioTransport, TransportError, UnixTransport, UpstreamTransport,
};
use rsa::pkcs8::{EncodePrivateKey, LineEnding};
use serde_json::{Value, json};
use tokio::net::{TcpListener, UnixListener};

struct SocketGuard(PathBuf);

impl Drop for SocketGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

fn unique_socket_path(label: &str) -> SocketGuard {
    static COUNTER: AtomicUsize = AtomicUsize::new(0);
    let id = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let path = std::env::temp_dir().join(format!("mcpgate-limit-{label}-{pid}-{id}.sock"));
    let _ = std::fs::remove_file(&path);
    SocketGuard(path)
}

async fn start_axum_server(router: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback listener");
    let addr = listener.local_addr().expect("local addr");
    tokio::spawn(async move {
        axum::serve(listener, router).await.expect("serve");
    });
    format!("http://{addr}")
}

#[tokio::test]
async fn http_transport_enforces_max_response_bytes_on_content_length_chunked_and_sse() {
    let exact_body = r#"{"jsonrpc":"2.0","id":1,"result":{"ok":true}}"#.to_string();
    let exact_len = exact_body.len();
    let exact_for_route = exact_body.clone();

    let app = Router::new()
        .route(
            "/exact",
            post(move || {
                let body = exact_for_route.clone();
                async move { ([(CONTENT_TYPE, "application/json")], body) }
            }),
        )
        .route(
            "/oversized-cl",
            post(|| async {
                let payload = json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": { "pad": "A".repeat(4096) }
                })
                .to_string();
                ([(CONTENT_TYPE, "application/json")], payload)
            }),
        )
        .route(
            "/oversized-chunked",
            post(|| async {
                // Stream chunks without Content-Length header.
                let body = ChunkedBody::new(vec![
                    Bytes::from_static(br#"{"jsonrpc":"2.0","id":1,"result":{"pad":""#),
                    Bytes::from("B".repeat(512)),
                    Bytes::from("B".repeat(512)),
                    Bytes::from("B".repeat(512)),
                    Bytes::from_static(br#""}}"#),
                ]);
                Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::new(body))
                    .unwrap()
            }),
        )
        .route(
            "/sse-ok",
            post(|| async {
                let sse =
                    ": ping\n\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"sse\":true}}\n\n";
                ([(CONTENT_TYPE, "text/event-stream")], sse)
            }),
        )
        .route(
            "/sse-oversized",
            post(|| async {
                let sse = format!(
                    "data: {{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{{\"pad\":\"{}\"}}}}\n\n",
                    "S".repeat(4096)
                );
                ([(CONTENT_TYPE, "text/event-stream")], sse)
            }),
        );

    let base = start_axum_server(app).await;

    // Exact boundary succeeds.
    let exact_transport = HttpTransport::new(format!("{base}/exact"), 5_000)
        .unwrap()
        .with_max_response_bytes(exact_len);
    let resp = exact_transport
        .send(JsonRpcRequest::new(1, "tools/call"))
        .await
        .expect("exact-size response should succeed");
    assert_eq!(resp.result, Some(json!({"ok": true})));

    // 1 byte smaller rejects via Content-Length.
    let too_small = HttpTransport::new(format!("{base}/exact"), 5_000)
        .unwrap()
        .with_max_response_bytes(exact_len - 1);
    let err = too_small
        .send(JsonRpcRequest::new(1, "tools/call"))
        .await
        .unwrap_err();
    assert!(
        matches!(err, TransportError::ResponseTooLarge(limit) if limit == exact_len - 1),
        "expected ResponseTooLarge, got {err:?}"
    );

    // Oversized Content-Length response is rejected.
    let cl_transport = HttpTransport::new(format!("{base}/oversized-cl"), 5_000)
        .unwrap()
        .with_max_response_bytes(1024);
    let err = cl_transport
        .send(JsonRpcRequest::new(1, "tools/call"))
        .await
        .unwrap_err();
    assert!(
        matches!(err, TransportError::ResponseTooLarge(1024)),
        "{err:?}"
    );

    // Oversized chunked response without Content-Length is rejected while streaming.
    let chunked_transport = HttpTransport::new(format!("{base}/oversized-chunked"), 5_000)
        .unwrap()
        .with_max_response_bytes(1024);
    let err = chunked_transport
        .send(JsonRpcRequest::new(1, "tools/call"))
        .await
        .unwrap_err();
    assert!(
        matches!(err, TransportError::ResponseTooLarge(1024)),
        "{err:?}"
    );

    // SSE within cap succeeds; SSE exceeding cap fails with ResponseTooLarge.
    let sse_ok = HttpTransport::new(format!("{base}/sse-ok"), 5_000)
        .unwrap()
        .with_max_response_bytes(1024);
    let resp = sse_ok
        .send(JsonRpcRequest::new(1, "tools/call"))
        .await
        .expect("SSE within cap should succeed");
    assert_eq!(resp.result, Some(json!({"sse": true})));

    let sse_big = HttpTransport::new(format!("{base}/sse-oversized"), 5_000)
        .unwrap()
        .with_max_response_bytes(1024);
    let err = sse_big
        .send(JsonRpcRequest::new(1, "tools/call"))
        .await
        .unwrap_err();
    assert!(
        matches!(err, TransportError::ResponseTooLarge(1024)),
        "{err:?}"
    );
}

/// A streaming HTTP body with no known upper size hint, forcing chunked
/// transfer encoding (no `Content-Length` header).
struct ChunkedBody {
    chunks: VecDeque<Bytes>,
}

impl ChunkedBody {
    fn new(chunks: Vec<Bytes>) -> Self {
        Self {
            chunks: chunks.into(),
        }
    }
}

impl hyper::body::Body for ChunkedBody {
    type Data = Bytes;
    type Error = std::io::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        Poll::Ready(self.chunks.pop_front().map(|chunk| Ok(Frame::data(chunk))))
    }
}

#[tokio::test]
async fn unix_transport_rejects_oversized_responses_and_does_not_reuse_dirty_connection() {
    let guard = unique_socket_path("reject");
    let listener = UnixListener::bind(&guard.0).expect("bind unix socket");
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_server = Arc::clone(&accepts);

    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            accepts_server.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let service = service_fn(|req: hyper::Request<hyper::body::Incoming>| async move {
                    let body_bytes = req.into_body().collect().await.unwrap().to_bytes();
                    let parsed: Value = serde_json::from_slice(&body_bytes).unwrap();
                    let method = parsed["method"].as_str().unwrap_or("");
                    match method {
                        "oversized_cl" => {
                            let payload = json!({
                                "jsonrpc": "2.0",
                                "id": parsed["id"],
                                "result": { "pad": "U".repeat(4096) }
                            })
                            .to_string();
                            let resp = hyper::Response::builder()
                                .status(StatusCode::OK)
                                .header(CONTENT_TYPE, "application/json")
                                .body(
                                    Full::new(Bytes::from(payload))
                                        .map_err(|never| match never {})
                                        .boxed(),
                                )
                                .unwrap();
                            Ok::<_, hyper::Error>(resp)
                        }
                        "oversized_chunked" => {
                            let body = ChunkedBody::new(vec![
                                Bytes::from_static(br#"{"jsonrpc":"2.0","id":1,"result":{"pad":""#),
                                Bytes::from("C".repeat(1024)),
                                Bytes::from("C".repeat(1024)),
                                Bytes::from_static(br#""}}"#),
                            ])
                            .boxed();
                            let resp = hyper::Response::builder()
                                .status(StatusCode::OK)
                                .header(CONTENT_TYPE, "application/json")
                                .body(body)
                                .unwrap();
                            Ok::<_, hyper::Error>(resp)
                        }
                        "sse_ok" => {
                            let sse = "data: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"sse\":true}}\n\n";
                            let resp = hyper::Response::builder()
                                .status(StatusCode::OK)
                                .header(CONTENT_TYPE, "text/event-stream")
                                .body(
                                    Full::new(Bytes::from_static(sse.as_bytes()))
                                        .map_err(|never| match never {})
                                        .boxed(),
                                )
                                .unwrap();
                            Ok::<_, hyper::Error>(resp)
                        }
                        _ => {
                            let payload = json!({
                                "jsonrpc": "2.0",
                                "id": parsed["id"],
                                "result": { "ok": true }
                            })
                            .to_string();
                            let resp = hyper::Response::builder()
                                .status(StatusCode::OK)
                                .header(CONTENT_TYPE, "application/json")
                                .body(
                                    Full::new(Bytes::from(payload))
                                        .map_err(|never| match never {})
                                        .boxed(),
                                )
                                .unwrap();
                            Ok::<_, hyper::Error>(resp)
                        }
                    }
                });

                let _ = http1::Builder::new()
                    .keep_alive(true)
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });

    let transport = UnixTransport::new(&guard.0, "/mcp", 5_000).with_max_response_bytes(1024);

    // Oversized Content-Length fails and drops connection.
    let err = transport
        .send(JsonRpcRequest::new(1, "oversized_cl"))
        .await
        .unwrap_err();
    assert!(
        matches!(err, TransportError::ResponseTooLarge(1024)),
        "{err:?}"
    );

    // Oversized chunked body fails and drops connection.
    let err = transport
        .send(JsonRpcRequest::new(2, "oversized_chunked"))
        .await
        .unwrap_err();
    assert!(
        matches!(err, TransportError::ResponseTooLarge(1024)),
        "{err:?}"
    );

    // Subsequent normal request succeeds on a fresh connection (not corrupted by unread bytes).
    let resp = transport
        .send(JsonRpcRequest::new(3, "ok"))
        .await
        .expect("normal request after oversized rejection should succeed");
    assert_eq!(resp.result, Some(json!({"ok": true})));

    // SSE within cap succeeds on the pooled connection.
    let sse_resp = transport
        .send(JsonRpcRequest::new(4, "sse_ok"))
        .await
        .expect("SSE within cap should succeed");
    assert_eq!(sse_resp.result, Some(json!({"sse": true})));

    // At least 3 distinct connections: one for oversized_cl, one for oversized_chunked,
    // and one fresh connection for ok (+ reused for sse_ok).
    assert!(
        accepts.load(Ordering::SeqCst) >= 3,
        "expected dropped connections after oversized rejections, got {} accepts",
        accepts.load(Ordering::SeqCst)
    );
}

#[tokio::test]
async fn stdio_transport_rejects_oversized_and_unterminated_stdout_and_recovers() {
    let script = r#"
import json, sys
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    method = req["method"]
    if method == "oversized":
        sys.stdout.write(json.dumps({
            "jsonrpc": "2.0",
            "id": req["id"],
            "result": {"pad": "X" * 4096},
        }) + "\n")
        sys.stdout.flush()
    elif method == "unterminated":
        # Write 4 MiB without a newline to verify bounded reading aborts immediately.
        chunk = "Z" * (64 * 1024)
        for _ in range(64):
            try:
                sys.stdout.write(chunk)
                sys.stdout.flush()
            except BrokenPipeError:
                break
    else:
        sys.stdout.write(json.dumps({
            "jsonrpc": "2.0",
            "id": req["id"],
            "result": {"ok": True},
        }) + "\n")
        sys.stdout.flush()
"#;

    let transport = StdioTransport::new(
        "python3",
        vec!["-c".to_string(), script.to_string()],
        BTreeMap::new(),
        5_000,
    )
    .with_max_response_bytes(1024);

    // Oversized terminated line is rejected with ResponseTooLarge.
    let err = transport
        .send(JsonRpcRequest::new(1, "oversized"))
        .await
        .unwrap_err();
    assert!(
        matches!(err, TransportError::ResponseTooLarge(1024)),
        "{err:?}"
    );

    // Child is respawned cleanly on the next normal request.
    let resp = transport
        .send(JsonRpcRequest::new(2, "ok"))
        .await
        .expect("normal request after oversized stdout should succeed");
    assert_eq!(resp.result, Some(json!({"ok": true})));

    // Unterminated multi-megabyte stdout line is rejected promptly with ResponseTooLarge.
    let err = transport
        .send(JsonRpcRequest::new(3, "unterminated"))
        .await
        .unwrap_err();
    assert!(
        matches!(err, TransportError::ResponseTooLarge(1024)),
        "{err:?}"
    );

    // Route recovers again on next request.
    let resp = transport
        .send(JsonRpcRequest::new(4, "ok"))
        .await
        .expect("normal request after unterminated stdout should succeed");
    assert_eq!(resp.result, Some(json!({"ok": true})));
}

#[tokio::test]
async fn stdio_transport_drains_oversized_stderr_without_failing_requests() {
    let script = r#"
import json, sys
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    # Write a 2 MiB line to stderr before answering on stdout.
    chunk = "E" * (64 * 1024)
    for _ in range(32):
        sys.stderr.write(chunk)
    sys.stderr.write("\n")
    sys.stderr.flush()
    sys.stdout.write(json.dumps({
        "jsonrpc": "2.0",
        "id": req["id"],
        "result": {"stderr_drained": True},
    }) + "\n")
    sys.stdout.flush()
"#;

    let transport = StdioTransport::new(
        "python3",
        vec!["-c".to_string(), script.to_string()],
        BTreeMap::new(),
        10_000,
    )
    .with_max_response_bytes(4096);

    let resp = transport
        .send(JsonRpcRequest::new(1, "ping"))
        .await
        .expect("oversized stderr line should be truncated/drained cleanly");
    assert_eq!(resp.result, Some(json!({"stderr_drained": true})));
}

#[tokio::test]
async fn gateway_rejects_24mib_responses_on_http_unix_stdio_and_honors_per_route_override() {
    const PAYLOAD_BYTES: usize = 24 * 1024 * 1024;
    const OVERRIDE_PAYLOAD_BYTES: usize = 9 * 1024 * 1024;

    // 1. Mock HTTP upstream returning 24 MiB on /mcp and 9 MiB on /large.
    let http_app = Router::new()
        .route(
            "/mcp",
            post(|| async {
                let mut body = String::with_capacity(PAYLOAD_BYTES + 64);
                body.push_str(r#"{"jsonrpc":"2.0","id":1,"result":{"pad":""#);
                body.extend(std::iter::repeat_n('A', PAYLOAD_BYTES));
                body.push_str(r#""}}"#);
                ([(CONTENT_TYPE, "application/json")], body)
            }),
        )
        .route(
            "/large",
            post(|| async {
                let mut body = String::with_capacity(OVERRIDE_PAYLOAD_BYTES + 64);
                body.push_str(r#"{"jsonrpc":"2.0","id":1,"result":{"pad":""#);
                body.extend(std::iter::repeat_n('L', OVERRIDE_PAYLOAD_BYTES));
                body.push_str(r#""}}"#);
                ([(CONTENT_TYPE, "application/json")], body)
            }),
        );
    let http_base = start_axum_server(http_app).await;

    // 2. Mock Unix socket upstream returning 24 MiB.
    let unix_guard = unique_socket_path("e2e24m");
    let unix_listener = UnixListener::bind(&unix_guard.0).expect("bind unix socket");
    tokio::spawn(async move {
        while let Ok((stream, _)) = unix_listener.accept().await {
            tokio::spawn(async move {
                let service =
                    service_fn(|_req: hyper::Request<hyper::body::Incoming>| async move {
                        let mut body = String::with_capacity(PAYLOAD_BYTES + 64);
                        body.push_str(r#"{"jsonrpc":"2.0","id":1,"result":{"pad":""#);
                        body.extend(std::iter::repeat_n('A', PAYLOAD_BYTES));
                        body.push_str(r#""}}"#);
                        let resp = hyper::Response::builder()
                            .status(StatusCode::OK)
                            .header(CONTENT_TYPE, "application/json")
                            .body(Full::new(Bytes::from(body)))
                            .unwrap();
                        Ok::<_, hyper::Error>(resp)
                    });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });

    // 3. Mock stdio upstream returning 24 MiB.
    let stdio_script = format!(
        r#"
import json, sys
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    sys.stdout.write('{{"jsonrpc":"2.0","id":' + json.dumps(req["id"]) + ',"result":{{"pad":"' + ('A' * {PAYLOAD_BYTES}) + '"}}}}\n')
    sys.stdout.flush()
"#
    );

    let toml_cfg = format!(
        r#"
[server]
host = "127.0.0.1"
port = 0

[auth]
mode = "none"

[routes.http_route]
transport = "http"
url = "{http_base}/mcp"

[routes.http_large]
transport = "http"
url = "{http_base}/large"
max_response_bytes = 10485760

[routes.unix_route]
transport = "unix"
socket = "{}"
path = "/mcp"

[routes.stdio_route]
transport = "stdio"
command = "python3"
args = ["-c", {stdio_script:?}]
"#,
        unix_guard.0.display()
    );

    let config = GatewayConfig::from_toml_str(&toml_cfg).expect("parse gateway config");
    config.validate().expect("config should validate");

    let registry = build_registry(&config).expect("build route registry");
    let state = Arc::new(ProxyState::new(Arc::new(NoneAuth), registry));
    let gateway_base = start_axum_server(build_router(state)).await;

    let client = reqwest::Client::new();
    let req_body = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": { "name": "echo", "arguments": {} }
    });

    // All three default-cap routes reject 24 MiB with HTTP 502 Bad Gateway.
    for route in ["http_route", "unix_route", "stdio_route"] {
        let resp = client
            .post(format!("{gateway_base}/{route}"))
            .json(&req_body)
            .send()
            .await
            .unwrap_or_else(|e| panic!("POST /{route} failed: {e}"));
        assert_eq!(
            resp.status(),
            StatusCode::BAD_GATEWAY,
            "expected HTTP 502 on /{route} for 24 MiB response"
        );
        let text = resp.text().await.expect("read error body");
        assert!(
            text.len() < 4096,
            "error body on /{route} should be small, got {} bytes",
            text.len()
        );
        assert!(
            text.contains("exceeded limit"),
            "expected limit message in /{route} error body, got: {text}"
        );
    }

    // Route with per-route max_response_bytes = 10 MiB accepts 9 MiB response.
    let large_resp = client
        .post(format!("{gateway_base}/http_large"))
        .json(&req_body)
        .send()
        .await
        .expect("POST /http_large failed");
    assert_eq!(large_resp.status(), StatusCode::OK);
    let large_body = large_resp.bytes().await.expect("read 9 MiB response");
    assert!(large_body.len() > OVERRIDE_PAYLOAD_BYTES);
}

fn signed_dummy_token(issuer: &str) -> String {
    let private = rsa::RsaPrivateKey::new(&mut rand_core::OsRng, 2048).expect("generate RSA key");
    let pem = private
        .to_pkcs8_pem(LineEnding::LF)
        .expect("encode pem")
        .to_string();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    let claims = json!({
        "iss": issuer,
        "aud": "mcpgate",
        "sub": "user-1",
        "exp": now + 300,
    });
    let mut header = Header::new(Algorithm::RS256);
    header.kid = Some("k1".to_string());
    let key = EncodingKey::from_rsa_pem(pem.as_bytes()).unwrap();
    jsonwebtoken::encode(&header, &claims, &key).unwrap()
}

#[tokio::test]
async fn oauth_provider_rejects_oversized_discovery_and_jwks_documents() {
    let oversized_len = MAX_OIDC_RESPONSE_BYTES + 1024;

    // 1. Oversized OIDC discovery document (> 1 MiB)
    let discovery_app = Router::new().route(
        "/.well-known/openid-configuration",
        get(move || async move {
            let body = format!(
                "{{\"issuer\":\"http://example\",\"jwks_uri\":\"http://example/jwks\",\"pad\":\"{}\"}}",
                "D".repeat(oversized_len)
            );
            ([(CONTENT_TYPE, "application/json")], body).into_response()
        }),
    );
    let discovery_issuer = start_axum_server(discovery_app).await;
    let provider = OAuthProvider::new(
        &discovery_issuer,
        "mcpgate",
        Vec::new(),
        "https://gateway.example.com",
    )
    .expect("build OAuthProvider");

    let mut headers = HeaderMap::new();
    headers.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {}", signed_dummy_token(&discovery_issuer)))
            .unwrap(),
    );
    let err = provider.authenticate(&headers).await.unwrap_err();
    assert!(
        matches!(err, AuthError::Backend(ref msg) if msg.contains("exceeded maximum size")),
        "expected AuthError::Backend for oversized discovery, got {err:?}"
    );

    // 2. Normal discovery, oversized JWKS document (> 1 MiB) streamed without Content-Length
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let jwks_issuer = format!("http://{addr}");
    let issuer_for_disc = jwks_issuer.clone();
    let jwks_app = Router::new()
        .route(
            "/.well-known/openid-configuration",
            get(move || {
                let iss = issuer_for_disc.clone();
                async move {
                    axum::Json(json!({
                        "issuer": iss,
                        "jwks_uri": format!("{iss}/jwks"),
                    }))
                }
            }),
        )
        .route(
            "/jwks",
            get(move || async move {
                let body = ChunkedBody::new(vec![
                    Bytes::from_static(br#"{"keys":[],"pad":""#),
                    Bytes::from("J".repeat(MAX_OIDC_RESPONSE_BYTES / 2 + 1024)),
                    Bytes::from("J".repeat(MAX_OIDC_RESPONSE_BYTES / 2 + 1024)),
                    Bytes::from_static(br#""}"#),
                ]);
                Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, "application/json")
                    .body(Body::new(body))
                    .unwrap()
            }),
        );
    tokio::spawn(async move {
        axum::serve(listener, jwks_app).await.unwrap();
    });

    let provider = OAuthProvider::new(
        &jwks_issuer,
        "mcpgate",
        Vec::new(),
        "https://gateway.example.com",
    )
    .expect("build OAuthProvider");

    let mut headers = HeaderMap::new();
    headers.insert(
        AUTHORIZATION,
        HeaderValue::from_str(&format!("Bearer {}", signed_dummy_token(&jwks_issuer))).unwrap(),
    );
    let err = provider.authenticate(&headers).await.unwrap_err();
    assert!(
        matches!(err, AuthError::Backend(ref msg) if msg.contains("exceeded maximum size")),
        "expected AuthError::Backend for oversized JWKS, got {err:?}"
    );
}
