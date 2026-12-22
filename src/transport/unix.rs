//! Unix domain socket upstream transport.
//!
//! Requests are sent as JSON-RPC `POST`s over pooled `hyper` HTTP/1.1
//! keep-alive connections on the socket. Responses may be plain
//! `application/json` or an SSE stream (`text/event-stream`), matching the HTTP
//! transport semantics.

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;
use std::io::ErrorKind;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::body::Bytes;
use hyper::client::conn::http1::SendRequest;
use hyper::header::{ACCEPT, CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST};
use hyper::{Request, StatusCode};
use hyper_util::rt::TokioIo;

use super::{
    DEFAULT_MAX_RESPONSE_BYTES, JsonRpcRequest, JsonRpcResponse, TransportError, UpstreamTransport,
    validate_http_response_raw,
};

/// Default HTTP path used when a route does not configure one.
pub const DEFAULT_SOCKET_PATH: &str = "/mcp";

/// Maximum number of idle HTTP/1.1 connections retained per transport pool.
const DEFAULT_MAX_IDLE_CONNECTIONS: usize = 16;

/// Maximum duration an idle HTTP/1.1 connection may remain in the pool.
const DEFAULT_IDLE_TIMEOUT: Duration = Duration::from_secs(60);

type Http1Sender = SendRequest<Full<Bytes>>;

struct IdleConnection {
    sender: Http1Sender,
    last_used: Instant,
}

struct ConnectionPool {
    idle: Mutex<Vec<IdleConnection>>,
    max_idle: usize,
    idle_timeout: Duration,
}

impl fmt::Debug for ConnectionPool {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let idle_len = self.idle.lock().map(|idle| idle.len()).unwrap_or(0);
        formatter
            .debug_struct("ConnectionPool")
            .field("idle", &idle_len)
            .field("max_idle", &self.max_idle)
            .field("idle_timeout", &self.idle_timeout)
            .finish()
    }
}

impl ConnectionPool {
    fn new(max_idle: usize, idle_timeout: Duration) -> Self {
        Self {
            idle: Mutex::new(Vec::with_capacity(max_idle)),
            max_idle,
            idle_timeout,
        }
    }

    fn pop(&self) -> Option<Http1Sender> {
        let now = Instant::now();
        let mut idle = self
            .idle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        idle.retain(|conn| {
            !conn.sender.is_closed()
                && now.saturating_duration_since(conn.last_used) < self.idle_timeout
        });
        idle.pop().map(|conn| conn.sender)
    }

    fn push(&self, sender: Http1Sender) {
        if self.max_idle == 0 || sender.is_closed() {
            return;
        }
        let now = Instant::now();
        let dropped = {
            let mut idle = self
                .idle
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            idle.retain(|conn| {
                !conn.sender.is_closed()
                    && now.saturating_duration_since(conn.last_used) < self.idle_timeout
            });
            if idle.len() < self.max_idle {
                idle.push(IdleConnection {
                    sender,
                    last_used: now,
                });
                None
            } else {
                Some(sender)
            }
        };
        drop(dropped);
    }

    #[cfg(test)]
    fn idle_len(&self) -> usize {
        self.idle
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .len()
    }
}

/// Upstream transport that speaks JSON-RPC over an HTTP server bound to a Unix
/// domain socket.
#[derive(Debug, Clone)]
pub struct UnixTransport {
    socket_path: PathBuf,
    path: String,
    timeout_ms: u64,
    max_response_bytes: usize,
    headers: BTreeMap<String, String>,
    pool: Arc<ConnectionPool>,
}

impl UnixTransport {
    /// Create a transport for `socket_path` posting to `path`.
    pub fn new(socket_path: impl Into<PathBuf>, path: impl Into<String>, timeout_ms: u64) -> Self {
        Self {
            socket_path: socket_path.into(),
            path: path.into(),
            timeout_ms,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            headers: BTreeMap::new(),
            pool: Arc::new(ConnectionPool::new(
                DEFAULT_MAX_IDLE_CONNECTIONS,
                DEFAULT_IDLE_TIMEOUT,
            )),
        }
    }

    #[cfg(test)]
    fn with_pool_config(
        socket_path: impl Into<PathBuf>,
        path: impl Into<String>,
        timeout_ms: u64,
        max_idle: usize,
        idle_timeout: Duration,
    ) -> Self {
        Self {
            socket_path: socket_path.into(),
            path: path.into(),
            timeout_ms,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            headers: BTreeMap::new(),
            pool: Arc::new(ConnectionPool::new(max_idle, idle_timeout)),
        }
    }

    /// Override the maximum upstream response size in bytes.
    pub fn with_max_response_bytes(mut self, max_response_bytes: usize) -> Self {
        self.max_response_bytes = max_response_bytes;
        self
    }

    /// Attach extra headers sent with every upstream request.
    pub fn with_headers(mut self, headers: BTreeMap<String, String>) -> Self {
        self.headers = headers;
        self
    }

    /// The socket this transport connects to.
    pub fn socket_path(&self) -> &std::path::Path {
        &self.socket_path
    }

    /// Dial a new Unix socket and complete the HTTP/1.1 client handshake.
    async fn connect(&self) -> Result<Http1Sender, TransportError> {
        let stream = tokio::net::UnixStream::connect(&self.socket_path)
            .await
            .map_err(|error| connect_error(self.timeout_ms, &error))?;

        let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|error| {
                TransportError::Unavailable(format!("unix socket handshake failed: {error}"))
            })?;

        tokio::spawn(async move {
            if let Err(error) = connection.await {
                tracing::debug!(%error, "unix upstream connection closed");
            }
        });

        Ok(sender)
    }

    /// Check out a ready idle connection from the pool, or dial a fresh one.
    ///
    /// Returns `(sender, reused)` where `reused` is `true` if the connection
    /// came from the idle pool.
    async fn acquire_connection(&self) -> Result<(Http1Sender, bool), TransportError> {
        while let Some(mut sender) = self.pool.pop() {
            if sender.ready().await.is_ok() && !sender.is_closed() {
                return Ok((sender, true));
            }
        }

        let sender = self.connect().await?;
        Ok((sender, false))
    }

    fn build_request(&self, body: Bytes) -> Result<Request<Full<Bytes>>, TransportError> {
        let mut builder = Request::builder()
            .method("POST")
            .uri(&self.path)
            .header(HOST, "localhost")
            .header(CONTENT_TYPE, "application/json")
            .header(ACCEPT, "application/json, text/event-stream");

        for (name, value) in &self.headers {
            builder = builder.header(name, value);
        }

        builder
            .body(Full::new(body))
            .map_err(|error| TransportError::Protocol(error.to_string()))
    }

    /// Perform one request/response exchange, returning status, content type,
    /// and raw body bytes.
    async fn exchange(&self, body: Bytes) -> Result<(StatusCode, String, Bytes), TransportError> {
        let (mut sender, reused) = self.acquire_connection().await?;
        let request = self.build_request(body.clone())?;

        let response = match sender.send_request(request).await {
            Ok(response) => response,
            Err(error) if reused && is_retryable_pooled_error(&error) => {
                tracing::debug!(
                    %error,
                    "reused unix upstream connection failed; retrying on fresh socket"
                );
                drop(sender);
                sender = self.connect().await?;
                let retry_request = self.build_request(body)?;
                sender.send_request(retry_request).await.map_err(|error| {
                    TransportError::Unavailable(format!("unix upstream request failed: {error}"))
                })?
            }
            Err(error) => {
                return Err(TransportError::Unavailable(format!(
                    "unix upstream request failed: {error}"
                )));
            }
        };

        let status = response.status();
        if let Some(content_length) = response
            .headers()
            .get(CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.trim().parse::<u64>().ok())
            && content_length > self.max_response_bytes as u64
        {
            // Drop `sender` and `response` instead of returning the connection
            // to the idle pool because unread response bytes remain on the socket.
            return Err(TransportError::ResponseTooLarge(self.max_response_bytes));
        }
        let server_closing = response
            .headers()
            .get_all(CONNECTION)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .any(|value| {
                value
                    .split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("close"))
            });
        let content_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_ascii_lowercase();
        let body = Limited::new(response.into_body(), self.max_response_bytes)
            .collect()
            .await
            .map_err(|error| {
                if error.downcast_ref::<LengthLimitError>().is_some() {
                    TransportError::ResponseTooLarge(self.max_response_bytes)
                } else {
                    TransportError::Io(error.to_string())
                }
            })?
            .to_bytes();

        if !server_closing && !sender.is_closed() {
            self.pool.push(sender);
        }

        Ok((status, content_type, body))
    }
}

#[async_trait]
impl UpstreamTransport for UnixTransport {
    async fn send(&self, request: JsonRpcRequest) -> Result<JsonRpcResponse, TransportError> {
        let body = Bytes::from(
            serde_json::to_vec(&request)
                .map_err(|error| TransportError::Protocol(error.to_string()))?,
        );
        let raw = self.send_raw(body).await?;
        serde_json::from_slice(&raw).map_err(|error| TransportError::Protocol(error.to_string()))
    }

    async fn send_raw(&self, request: Bytes) -> Result<Bytes, TransportError> {
        let timeout = Duration::from_millis(self.timeout_ms);
        match tokio::time::timeout(timeout, self.exchange(request.clone())).await {
            Ok(result) => {
                let (status, content_type, body) = result?;
                validate_http_response_raw(status, &content_type, body, &request, true)
            }
            Err(_) => Err(TransportError::Timeout(self.timeout_ms)),
        }
    }

    async fn health_check(&self) -> Result<(), TransportError> {
        let timeout = Duration::from_millis(self.timeout_ms);
        match tokio::time::timeout(timeout, tokio::net::UnixStream::connect(&self.socket_path))
            .await
        {
            Ok(Ok(_stream)) => Ok(()),
            Ok(Err(error)) => Err(connect_error(self.timeout_ms, &error)),
            Err(_) => Err(TransportError::Timeout(self.timeout_ms)),
        }
    }
}

fn is_retryable_pooled_error(error: &hyper::Error) -> bool {
    if error.is_closed() || error.is_incomplete_message() || error.is_canceled() {
        return true;
    }

    let mut source = error.source();
    while let Some(current) = source {
        if let Some(io_error) = current.downcast_ref::<std::io::Error>() {
            return matches!(
                io_error.kind(),
                ErrorKind::BrokenPipe
                    | ErrorKind::ConnectionReset
                    | ErrorKind::ConnectionAborted
                    | ErrorKind::UnexpectedEof
            );
        }
        source = current.source();
    }

    false
}

fn connect_error(timeout_ms: u64, error: &std::io::Error) -> TransportError {
    match error.kind() {
        ErrorKind::NotFound
        | ErrorKind::ConnectionRefused
        | ErrorKind::ConnectionReset
        | ErrorKind::ConnectionAborted
        | ErrorKind::BrokenPipe
        | ErrorKind::NotConnected
        | ErrorKind::AddrNotAvailable
        | ErrorKind::PermissionDenied => {
            TransportError::Unavailable(format!("unix socket connection failed: {error}"))
        }
        ErrorKind::TimedOut => TransportError::Timeout(timeout_ms),
        _ => TransportError::Io(error.to_string()),
    }
}

/// Interpret an upstream response body as a JSON-RPC response using the shared
/// raw response validator.
#[cfg(test)]
fn parse_response_body(
    status: StatusCode,
    content_type: &str,
    body: &str,
    request_id: Option<serde_json::Value>,
) -> Result<JsonRpcResponse, TransportError> {
    let request_bytes = match request_id {
        Some(id) => serde_json::to_vec(&serde_json::json!({"id": id})).unwrap_or_default(),
        None => Vec::new(),
    };
    let raw = validate_http_response_raw(
        status,
        content_type,
        Bytes::copy_from_slice(body.as_bytes()),
        &request_bytes,
        true,
    )?;
    serde_json::from_slice(&raw).map_err(|error| TransportError::Protocol(error.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::parse_event_stream;
    use serde_json::json;

    #[test]
    fn parses_sse_data_lines() {
        let body =
            ": keep-alive\n\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"ok\":true}}\n\n";
        let response = parse_event_stream(body).unwrap();
        assert_eq!(response.id, Some(json!(1)));
        assert_eq!(response.result, Some(json!({"ok": true})));
    }

    #[test]
    fn success_body_without_result_or_error_is_protocol_error() {
        let body = r#"{"jsonrpc":"2.0","id":1}"#;
        let error = parse_response_body(StatusCode::OK, "application/json", body, Some(json!(1)))
            .unwrap_err();
        assert!(matches!(error, TransportError::Protocol(_)));
    }

    #[test]
    fn empty_body_is_an_acknowledgement() {
        let response =
            parse_response_body(StatusCode::ACCEPTED, "application/json", "", Some(json!(9)))
                .unwrap();
        assert_eq!(response.id, Some(json!(9)));
        assert!(response.result.is_none());
    }

    #[test]
    fn error_status_with_empty_body_is_an_upstream_error() {
        let error = parse_response_body(StatusCode::INTERNAL_SERVER_ERROR, "", "", Some(json!(9)))
            .unwrap_err();
        assert!(
            matches!(error, TransportError::Upstream(_)),
            "expected Upstream, got {error:?}"
        );
    }

    async fn make_live_sender() -> (Http1Sender, tokio::net::UnixStream) {
        let (client, server) = tokio::net::UnixStream::pair().expect("unix stream pair");
        let (sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(client))
            .await
            .expect("http1 handshake");
        tokio::spawn(async move {
            let _ = connection.await;
        });
        (sender, server)
    }

    #[tokio::test]
    async fn pool_enforces_max_idle_capacity() {
        let pool = ConnectionPool::new(2, Duration::from_secs(60));
        let mut servers = Vec::new();
        for _ in 0..4 {
            let (sender, server) = make_live_sender().await;
            servers.push(server);
            pool.push(sender);
        }

        assert_eq!(pool.idle_len(), 2);
        assert!(pool.pop().is_some());
        assert!(pool.pop().is_some());
        assert!(pool.pop().is_none());
    }

    #[tokio::test]
    async fn pool_evicts_expired_idle_connections() {
        let pool = ConnectionPool::new(4, Duration::from_millis(25));
        let (sender, _server) = make_live_sender().await;
        pool.push(sender);
        assert_eq!(pool.idle_len(), 1);

        tokio::time::sleep(Duration::from_millis(40)).await;
        assert!(pool.pop().is_none());
        assert_eq!(pool.idle_len(), 0);
    }

    #[test]
    fn cloned_transport_shares_connection_pool() {
        let transport = UnixTransport::with_pool_config(
            "/tmp/nonexistent.sock",
            "/mcp",
            1_000,
            4,
            Duration::from_secs(30),
        );
        let cloned = transport.clone();
        assert!(Arc::ptr_eq(&transport.pool, &cloned.pool));
    }
}
