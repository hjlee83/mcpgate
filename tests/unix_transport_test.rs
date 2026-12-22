//! End-to-end tests for the Unix domain socket upstream transport.
//!
//! A minimal `hyper` HTTP server is bound to a temporary Unix socket and
//! answers JSON-RPC requests. The gateway router is exercised for the error
//! mapping path.

use std::convert::Infallible;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use axum::http::StatusCode;
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use mcpgate::auth::NoneAuth;
use mcpgate::policy::GlobToolPolicy;
use mcpgate::proxy::{ProxyState, RouteEntry, RouteRegistry, build_router};
use mcpgate::transport::{JsonRpcRequest, TransportError, UnixTransport, UpstreamTransport};
use serde_json::{Value, json};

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
    std::env::temp_dir().join(format!("mg-{}-{nanos}-{sequence}.sock", std::process::id()))
}

async fn mock_handler(request: Request<Incoming>) -> Result<Response<Full<Bytes>>, Infallible> {
    let body = request
        .into_body()
        .collect()
        .await
        .expect("collect mock request body")
        .to_bytes();
    let request: JsonRpcRequest = serde_json::from_slice(&body).expect("valid JSON-RPC request");

    // Simulate an upstream failure that sends an error status with no body and
    // no content type.
    if request.method == "tools/call"
        && request
            .params
            .as_ref()
            .and_then(|params| params.get("name"))
            .and_then(Value::as_str)
            == Some("explode")
    {
        return Ok(Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .body(Full::new(Bytes::new()))
            .expect("build empty error response"));
    }

    let result = match request.method.as_str() {
        "tools/list" => json!({
            "tools": [
                {"name": "read_file", "description": "read a file"},
                {"name": "write_file", "description": "write a file"},
            ]
        }),
        "tools/call" => json!({"content": [{"type": "text", "text": "unix-ok"}]}),
        _ => json!({}),
    };

    let payload = serde_json::to_vec(&mcpgate::transport::JsonRpcResponse::success(
        request.id, result,
    ))
    .expect("serialize mock response");

    Ok(Response::builder()
        .header("content-type", "application/json")
        .body(Full::new(Bytes::from(payload)))
        .expect("build mock response"))
}

async fn spawn_mock_server(socket_path: PathBuf) {
    let listener = tokio::net::UnixListener::bind(&socket_path).expect("bind mock socket");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _address)) = listener.accept().await else {
                break;
            };
            tokio::spawn(async move {
                let service = service_fn(mock_handler);
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });
}

async fn spawn_gateway(transport: Arc<dyn UpstreamTransport>, optional: bool) -> String {
    let mut registry = RouteRegistry::new();
    registry.insert(RouteEntry::new(
        "mock",
        transport,
        Arc::new(GlobToolPolicy::default()),
        optional,
    ));

    let state = Arc::new(ProxyState::new(Arc::new(NoneAuth), registry));
    let app = build_router(state);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    format!("http://{address}")
}

#[tokio::test]
async fn unix_transport_forwards_tools_list() {
    let socket_path = unique_socket_path();
    spawn_mock_server(socket_path.clone()).await;

    let transport = UnixTransport::new(socket_path, "/mcp", 5_000);
    let response = transport
        .send(JsonRpcRequest::new(1, "tools/list"))
        .await
        .expect("tools/list should succeed");

    let tools = response.result.unwrap()["tools"]
        .as_array()
        .expect("tools array")
        .iter()
        .map(|tool| tool["name"].as_str().unwrap().to_string())
        .collect::<Vec<_>>();
    assert_eq!(tools, vec!["read_file", "write_file"]);
}

#[tokio::test]
async fn unix_transport_forwards_tools_call() {
    let socket_path = unique_socket_path();
    spawn_mock_server(socket_path.clone()).await;

    let transport = UnixTransport::new(socket_path, "/mcp", 5_000);
    let request = JsonRpcRequest::new(2, "tools/call").with_params(json!({"name": "read_file"}));
    let response = transport
        .send(request)
        .await
        .expect("tools/call should succeed");

    assert_eq!(response.id, Some(json!(2)));
    assert_eq!(response.result.unwrap()["content"][0]["text"], "unix-ok");
    transport
        .health_check()
        .await
        .expect("bound socket should be healthy");
}

#[tokio::test]
async fn missing_socket_reports_unavailable() {
    let socket_path = unique_socket_path();
    let transport = UnixTransport::new(socket_path, "/mcp", 1_000);

    let error = transport
        .send(JsonRpcRequest::new(1, "tools/list"))
        .await
        .unwrap_err();
    assert!(
        matches!(error, TransportError::Unavailable(_)),
        "expected Unavailable, got {error:?}"
    );

    let error = transport.health_check().await.unwrap_err();
    assert!(
        matches!(error, TransportError::Unavailable(_)),
        "expected Unavailable, got {error:?}"
    );
}

#[tokio::test]
async fn gateway_returns_503_when_the_socket_is_missing() {
    let socket_path = unique_socket_path();
    let transport = Arc::new(UnixTransport::new(socket_path, "/mcp", 1_000));
    let gateway = spawn_gateway(transport, false).await;

    let response = reqwest::Client::new()
        .post(format!("{gateway}/mock"))
        .json(&json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"}))
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body: Value = response.json().await.unwrap();
    assert!(
        body["error"]["message"]
            .as_str()
            .unwrap()
            .contains("unavailable"),
        "unexpected body: {body}"
    );

    let health = reqwest::get(format!("{gateway}/healthz")).await.unwrap();
    assert_eq!(health.status(), StatusCode::SERVICE_UNAVAILABLE);
}

#[tokio::test]
async fn upstream_500_with_empty_body_is_an_upstream_error() {
    let socket_path = unique_socket_path();
    spawn_mock_server(socket_path.clone()).await;

    let transport = UnixTransport::new(socket_path, "/mcp", 5_000);
    let request = JsonRpcRequest::new(3, "tools/call").with_params(json!({"name": "explode"}));
    let error = transport.send(request).await.unwrap_err();
    assert!(
        matches!(error, TransportError::Upstream(_)),
        "expected Upstream, got {error:?}"
    );
}

#[tokio::test]
async fn gateway_maps_upstream_500_with_empty_body_to_502() {
    let socket_path = unique_socket_path();
    spawn_mock_server(socket_path.clone()).await;

    let transport = Arc::new(UnixTransport::new(socket_path, "/mcp", 5_000));
    let gateway = spawn_gateway(transport, false).await;

    let response = reqwest::Client::new()
        .post(format!("{gateway}/mock"))
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {"name": "explode"}
        }))
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), StatusCode::BAD_GATEWAY);
}

#[tokio::test]
async fn sequential_requests_reuse_single_unix_socket() {
    use std::sync::atomic::AtomicUsize;

    let socket_path = unique_socket_path();
    let listener = tokio::net::UnixListener::bind(&socket_path).expect("bind mock socket");
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_bg = Arc::clone(&accepts);

    tokio::spawn(async move {
        loop {
            let Ok((stream, _address)) = listener.accept().await else {
                break;
            };
            accepts_bg.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let service = service_fn(mock_handler);
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });

    let transport = UnixTransport::new(socket_path, "/mcp", 5_000);
    let cloned = transport.clone();

    for i in 1..=10u64 {
        let client = if i % 2 == 0 { &cloned } else { &transport };
        let request =
            JsonRpcRequest::new(i, "tools/call").with_params(json!({"name": "read_file"}));
        let response = client
            .send(request)
            .await
            .expect("sequential tools/call should succeed");
        assert_eq!(response.id, Some(json!(i)));
        assert_eq!(response.result.unwrap()["content"][0]["text"], "unix-ok");
    }

    assert_eq!(
        accepts.load(Ordering::SeqCst),
        1,
        "sequential requests should reuse a single Unix socket connection"
    );
}

#[tokio::test]
async fn stale_idle_connection_retries_once_on_fresh_socket() {
    use std::sync::atomic::AtomicUsize;

    let socket_path = unique_socket_path();
    let listener = tokio::net::UnixListener::bind(&socket_path).expect("bind mock socket");
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_bg = Arc::clone(&accepts);

    tokio::spawn(async move {
        loop {
            let Ok((stream, _address)) = listener.accept().await else {
                break;
            };
            let conn_num = accepts_bg.fetch_add(1, Ordering::SeqCst) + 1;
            tokio::spawn(async move {
                let req_count = Arc::new(AtomicUsize::new(0));
                let service = service_fn(move |req: Request<Incoming>| {
                    let count = req_count.fetch_add(1, Ordering::SeqCst) + 1;
                    async move {
                        if conn_num == 1 && count == 2 {
                            // Drop the connection before sending a response on
                            // the second request to simulate a server closing
                            // an idle keep-alive socket right as it is reused.
                            return Err("simulated abrupt close on reused connection");
                        }
                        Ok::<_, &'static str>(mock_handler(req).await.unwrap())
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });

    let transport = UnixTransport::new(socket_path.clone(), "/mcp", 5_000);

    let first = transport
        .send(JsonRpcRequest::new(1, "tools/call").with_params(json!({"name": "read_file"})))
        .await
        .expect("first request should succeed");
    assert_eq!(first.id, Some(json!(1)));
    assert_eq!(accepts.load(Ordering::SeqCst), 1);

    // Second request reuses connection #1, which aborts before replying;
    // UnixTransport must retry once on a fresh socket (connection #2).
    let second = transport
        .send(JsonRpcRequest::new(2, "tools/call").with_params(json!({"name": "read_file"})))
        .await
        .expect("second request should succeed via single retry on fresh socket");
    assert_eq!(second.id, Some(json!(2)));
    assert_eq!(second.result.unwrap()["content"][0]["text"], "unix-ok");
    assert_eq!(accepts.load(Ordering::SeqCst), 2);

    // Third request reuses healthy connection #2.
    let third = transport
        .send(JsonRpcRequest::new(3, "tools/call").with_params(json!({"name": "read_file"})))
        .await
        .expect("third request should reuse healthy connection");
    assert_eq!(third.id, Some(json!(3)));
    assert_eq!(accepts.load(Ordering::SeqCst), 2);
}

#[tokio::test]
async fn server_closing_idle_connection_between_requests_recovers_or_reports_unavailable() {
    use std::sync::atomic::AtomicUsize;

    let socket_path = unique_socket_path();
    let listener = tokio::net::UnixListener::bind(&socket_path).expect("bind mock socket");
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_bg = Arc::clone(&accepts);
    let (close_tx, close_rx) = tokio::sync::oneshot::channel::<()>();
    let close_rx = Arc::new(tokio::sync::Mutex::new(Some(close_rx)));
    let conn_tasks = Arc::new(tokio::sync::Mutex::new(Vec::new()));
    let conn_tasks_bg = Arc::clone(&conn_tasks);

    let server_task = tokio::spawn(async move {
        loop {
            let Ok((stream, _address)) = listener.accept().await else {
                break;
            };
            let conn_num = accepts_bg.fetch_add(1, Ordering::SeqCst) + 1;
            let close_rx = Arc::clone(&close_rx);
            let handle = tokio::spawn(async move {
                let conn = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service_fn(mock_handler));
                if conn_num == 1 {
                    let rx = close_rx.lock().await.take().unwrap();
                    tokio::select! {
                        _ = conn => {}
                        _ = rx => {}
                    }
                } else {
                    let _ = conn.await;
                }
            });
            conn_tasks_bg.lock().await.push(handle);
        }
    });

    let transport = UnixTransport::new(socket_path.clone(), "/mcp", 5_000);

    let first = transport
        .send(JsonRpcRequest::new(1, "tools/list"))
        .await
        .expect("first request should succeed");
    assert_eq!(first.id, Some(json!(1)));
    assert_eq!(accepts.load(Ordering::SeqCst), 1);

    // Close the idle connection on the server side between requests.
    let _ = close_tx.send(());
    tokio::task::yield_now().await;

    // Next request recovers transparently on a fresh socket.
    let second = transport
        .send(JsonRpcRequest::new(2, "tools/list"))
        .await
        .expect("request after idle close should recover on a fresh socket");
    assert_eq!(second.id, Some(json!(2)));
    assert_eq!(accepts.load(Ordering::SeqCst), 2);

    // Now stop the server completely (listener + active connections) and remove
    // the socket; next request must report Unavailable.
    server_task.abort();
    for handle in conn_tasks.lock().await.drain(..) {
        handle.abort();
    }
    let _ = std::fs::remove_file(&socket_path);
    tokio::task::yield_now().await;
    let error = transport
        .send(JsonRpcRequest::new(3, "tools/list"))
        .await
        .unwrap_err();
    assert!(
        matches!(error, TransportError::Unavailable(_)),
        "expected Unavailable when server is down, got {error:?}"
    );
}

#[tokio::test]
async fn concurrent_requests_run_in_parallel_and_respect_idle_cap() {
    use std::sync::atomic::AtomicUsize;

    let socket_path = unique_socket_path();
    let listener = tokio::net::UnixListener::bind(&socket_path).expect("bind mock socket");
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepts_bg = Arc::clone(&accepts);

    let wave1_barrier = Arc::new(tokio::sync::Barrier::new(20));
    let wave2_barrier = Arc::new(tokio::sync::Barrier::new(16));
    let wave3_barrier = Arc::new(tokio::sync::Barrier::new(17));

    let b1 = Arc::clone(&wave1_barrier);
    let b2 = Arc::clone(&wave2_barrier);
    let b3 = Arc::clone(&wave3_barrier);

    tokio::spawn(async move {
        loop {
            let Ok((stream, _address)) = listener.accept().await else {
                break;
            };
            accepts_bg.fetch_add(1, Ordering::SeqCst);
            let b1 = Arc::clone(&b1);
            let b2 = Arc::clone(&b2);
            let b3 = Arc::clone(&b3);
            tokio::spawn(async move {
                let service = service_fn(move |request: Request<Incoming>| {
                    let b1 = Arc::clone(&b1);
                    let b2 = Arc::clone(&b2);
                    let b3 = Arc::clone(&b3);
                    async move {
                        let body = request
                            .into_body()
                            .collect()
                            .await
                            .expect("collect body")
                            .to_bytes();
                        let req: JsonRpcRequest =
                            serde_json::from_slice(&body).expect("valid JSON-RPC request");
                        match req.method.as_str() {
                            "wave1" => {
                                b1.wait().await;
                            }
                            "wave2" => {
                                b2.wait().await;
                            }
                            "wave3" => {
                                b3.wait().await;
                            }
                            _ => {}
                        }
                        let payload =
                            serde_json::to_vec(&mcpgate::transport::JsonRpcResponse::success(
                                req.id,
                                json!({"ok": true}),
                            ))
                            .expect("serialize response");
                        Ok::<_, Infallible>(
                            Response::builder()
                                .header("content-type", "application/json")
                                .body(Full::new(Bytes::from(payload)))
                                .expect("build response"),
                        )
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(stream), service)
                    .await;
            });
        }
    });

    let transport = Arc::new(UnixTransport::new(socket_path, "/mcp", 5_000));

    // Wave 1: 20 concurrent requests require 20 simultaneous connections.
    let mut handles = Vec::new();
    for i in 0..20u64 {
        let t = Arc::clone(&transport);
        handles.push(tokio::spawn(async move {
            t.send(JsonRpcRequest::new(i, "wave1")).await
        }));
    }
    for handle in handles {
        handle.await.unwrap().expect("wave1 request should succeed");
    }
    assert_eq!(accepts.load(Ordering::SeqCst), 20);

    // Wave 2: 16 concurrent requests should all reuse pooled connections
    // without dialing any new sockets.
    let mut handles = Vec::new();
    for i in 0..16u64 {
        let t = Arc::clone(&transport);
        handles.push(tokio::spawn(async move {
            t.send(JsonRpcRequest::new(i, "wave2")).await
        }));
    }
    for handle in handles {
        handle.await.unwrap().expect("wave2 request should succeed");
    }
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        20,
        "16 concurrent requests should reuse the 16 idle pooled connections"
    );

    // Wave 3: 17 concurrent requests exceed the 16-connection idle cap by 1,
    // requiring exactly 1 fresh socket dial.
    let mut handles = Vec::new();
    for i in 0..17u64 {
        let t = Arc::clone(&transport);
        handles.push(tokio::spawn(async move {
            t.send(JsonRpcRequest::new(i, "wave3")).await
        }));
    }
    for handle in handles {
        handle.await.unwrap().expect("wave3 request should succeed");
    }
    assert_eq!(
        accepts.load(Ordering::SeqCst),
        21,
        "pool idle cap of 16 should cause the 17th concurrent request to dial 1 fresh connection"
    );
}
