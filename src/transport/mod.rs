//! JSON-RPC types and the upstream transport abstraction.

pub mod http;
pub mod stdio;
pub mod unix;

pub use crate::config::DEFAULT_MAX_RESPONSE_BYTES;
pub use http::HttpTransport;
pub use stdio::StdioTransport;
pub use unix::{DEFAULT_SOCKET_PATH, UnixTransport};

use std::borrow::Cow;

use async_trait::async_trait;
use hyper::StatusCode;
use hyper::body::Bytes;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use serde_json::value::RawValue;
use thiserror::Error;

/// The JSON-RPC protocol version used by MCP.
pub const JSONRPC_VERSION: &str = "2.0";

fn default_jsonrpc_version() -> String {
    JSONRPC_VERSION.to_string()
}

pub(crate) fn default_jsonrpc_version_cow() -> Cow<'static, str> {
    Cow::Borrowed(JSONRPC_VERSION)
}

/// Lightweight JSON-RPC request envelope that borrows `id` and `params` as raw
/// JSON without building a `serde_json::Value` DOM tree.
#[derive(Debug, Deserialize)]
pub(crate) struct RawJsonRpcRequest<'a> {
    #[serde(default = "default_jsonrpc_version_cow", borrow)]
    #[allow(dead_code)]
    pub jsonrpc: Cow<'a, str>,
    #[serde(default, borrow)]
    pub id: Option<&'a RawValue>,
    #[serde(borrow)]
    pub method: Cow<'a, str>,
    #[serde(default, borrow)]
    pub params: Option<&'a RawValue>,
}

/// Lightweight JSON-RPC response envelope that validates structure without
/// building a `serde_json::Value` DOM tree for `result` or `error.data`.
#[derive(Debug, Deserialize)]
pub(crate) struct RawJsonRpcResponse<'a> {
    #[serde(default = "default_jsonrpc_version_cow", borrow)]
    #[allow(dead_code)]
    pub jsonrpc: Cow<'a, str>,
    #[serde(default, borrow)]
    pub id: Option<&'a RawValue>,
    #[serde(default, borrow)]
    pub result: Option<&'a RawValue>,
    #[serde(default)]
    pub error: Option<RawJsonRpcError<'a>>,
}

/// Lightweight JSON-RPC error envelope for raw response validation.
#[derive(Debug, Deserialize)]
pub(crate) struct RawJsonRpcError<'a> {
    #[allow(dead_code)]
    pub code: i64,
    #[serde(borrow)]
    #[allow(dead_code)]
    pub message: Cow<'a, str>,
    #[serde(default, borrow)]
    #[allow(dead_code)]
    pub data: Option<&'a RawValue>,
}

/// Kind of upstream connection a route uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransportKind {
    /// Child process speaking JSON-RPC over stdio.
    Stdio,
    /// Streamable HTTP endpoint.
    Http,
    /// Unix domain socket.
    Unix,
}

impl std::fmt::Display for TransportKind {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let name = match self {
            Self::Stdio => "stdio",
            Self::Http => "http",
            Self::Unix => "unix",
        };
        formatter.write_str(name)
    }
}

/// A JSON-RPC request sent to an upstream MCP server.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcRequest {
    /// Protocol version; always serialized as `"2.0"`.
    #[serde(default = "default_jsonrpc_version")]
    pub jsonrpc: String,
    /// Request identifier; absent for notifications.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<Value>,
    /// Method name.
    pub method: String,
    /// Method parameters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<Value>,
}

impl JsonRpcRequest {
    /// Create a request with the given identifier and method.
    pub fn new(id: impl Into<Value>, method: impl Into<String>) -> Self {
        Self {
            jsonrpc: default_jsonrpc_version(),
            id: Some(id.into()),
            method: method.into(),
            params: None,
        }
    }

    /// Create a notification (a request without an identifier).
    pub fn notification(method: impl Into<String>) -> Self {
        Self {
            jsonrpc: default_jsonrpc_version(),
            id: None,
            method: method.into(),
            params: None,
        }
    }

    /// Attach parameters.
    pub fn with_params(mut self, params: Value) -> Self {
        self.params = Some(params);
        self
    }
}

/// A JSON-RPC response from an upstream MCP server.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcResponse {
    /// Protocol version.
    #[serde(default = "default_jsonrpc_version")]
    pub jsonrpc: String,
    /// Identifier copied from the request; `null` when it was unknown.
    #[serde(default)]
    pub id: Option<Value>,
    /// Successful result, mutually exclusive with `error`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    /// Error result, mutually exclusive with `result`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<JsonRpcError>,
}

impl JsonRpcResponse {
    /// Build a successful response.
    pub fn success(id: Option<Value>, result: Value) -> Self {
        Self {
            jsonrpc: default_jsonrpc_version(),
            id,
            result: Some(result),
            error: None,
        }
    }

    /// Build an error response.
    pub fn error(id: Option<Value>, code: i64, message: impl Into<String>) -> Self {
        Self {
            jsonrpc: default_jsonrpc_version(),
            id,
            result: None,
            error: Some(JsonRpcError {
                code,
                message: message.into(),
                data: None,
            }),
        }
    }

    /// Whether this response carries an error.
    pub fn is_error(&self) -> bool {
        self.error.is_some()
    }
}

/// JSON-RPC error object.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct JsonRpcError {
    /// Numeric error code.
    pub code: i64,
    /// Human-readable message.
    pub message: String,
    /// Optional structured detail.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

/// Upstream transport failures.
#[derive(Debug, Error)]
pub enum TransportError {
    /// The transport has not been started or has been shut down.
    #[error("transport is not connected")]
    NotConnected,
    /// The upstream could not be reached or the I/O failed.
    #[error("transport I/O error: {0}")]
    Io(String),
    /// The upstream returned something that is not a valid JSON-RPC message.
    #[error("invalid JSON-RPC response: {0}")]
    Protocol(String),
    /// The request exceeded its route timeout.
    #[error("upstream request timed out after {0} ms")]
    Timeout(u64),
    /// The upstream could not be reached (connection refused, DNS failure...).
    #[error("upstream is unavailable: {0}")]
    Unavailable(String),
    /// The upstream response exceeded the configured byte limit.
    #[error("upstream response exceeded limit of {0} bytes")]
    ResponseTooLarge(usize),
    /// Any other upstream failure.
    #[error("upstream transport error: {0}")]
    Upstream(String),
}

/// Build the shared HTTP client used by HTTP upstream transports.
///
/// TLS is provided by rustls, so no OpenSSL installation is required.
/// Redirects are disabled so upstream responses cannot steer requests to
/// arbitrary hosts or leak custom headers across origins.
pub fn http_client() -> Result<reqwest::Client, TransportError> {
    reqwest::Client::builder()
        .user_agent(concat!("mcpgate/", env!("CARGO_PKG_VERSION")))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|error| TransportError::Upstream(error.to_string()))
}

/// Recover raw JSON-RPC response bytes from an SSE body without building a
/// `serde_json::Value` DOM tree.
pub(crate) fn parse_event_stream_raw(body: &Bytes) -> Result<Bytes, TransportError> {
    match std::str::from_utf8(body) {
        Ok(text) => {
            for line in text.lines() {
                let Some(data) = line.trim().strip_prefix("data:") else {
                    continue;
                };
                let data = data.trim();
                if data.is_empty() || data == "[DONE]" {
                    continue;
                }
                if let Ok(response) = serde_json::from_str::<RawJsonRpcResponse<'_>>(data)
                    && (response.result.is_some()
                        || response.error.is_some()
                        || response.id.is_some())
                {
                    return Ok(body.slice_ref(data.as_bytes()));
                }
            }
        }
        Err(_) => {
            let text = String::from_utf8_lossy(body);
            for line in text.lines() {
                let Some(data) = line.trim().strip_prefix("data:") else {
                    continue;
                };
                let data = data.trim();
                if data.is_empty() || data == "[DONE]" {
                    continue;
                }
                if let Ok(response) = serde_json::from_str::<RawJsonRpcResponse<'_>>(data)
                    && (response.result.is_some()
                        || response.error.is_some()
                        || response.id.is_some())
                {
                    return Ok(Bytes::copy_from_slice(data.as_bytes()));
                }
            }
        }
    }

    Err(TransportError::Protocol(
        "no JSON-RPC payload found in event stream".to_string(),
    ))
}

/// Extract only the raw `id` field from a JSON-RPC request byte slice.
///
/// Only invoked on the rare empty-body notification acknowledgement path.
pub(crate) fn extract_raw_request_id(request_bytes: &[u8]) -> Option<Box<RawValue>> {
    #[derive(Deserialize)]
    struct IdOnly<'a> {
        #[serde(default, borrow)]
        id: Option<&'a RawValue>,
    }

    serde_json::from_slice::<IdOnly<'_>>(request_bytes)
        .ok()
        .and_then(|parsed| parsed.id.map(ToOwned::to_owned))
}

/// Build the JSON bytes for an empty-body notification acknowledgement.
pub(crate) fn empty_ack_bytes(request_id: Option<&RawValue>) -> Result<Bytes, TransportError> {
    let Some(id) = request_id else {
        return Ok(Bytes::from_static(br#"{"jsonrpc":"2.0","id":null}"#));
    };

    #[derive(Serialize)]
    struct EmptyAck<'a> {
        jsonrpc: &'static str,
        id: &'a RawValue,
    }

    serde_json::to_vec(&EmptyAck {
        jsonrpc: JSONRPC_VERSION,
        id,
    })
    .map(Bytes::from)
    .map_err(|error| TransportError::Protocol(error.to_string()))
}

/// Shared HTTP/Unix response validation for raw JSON-RPC passthrough.
///
/// Supports plain JSON bodies, `text/event-stream` payloads, and empty-body
/// notification acknowledgements without building a `serde_json::Value` DOM
/// tree on the hot path.
pub(crate) fn validate_http_response_raw(
    status: StatusCode,
    content_type: &str,
    body: Bytes,
    request_bytes: &[u8],
    reject_empty_non_success: bool,
) -> Result<Bytes, TransportError> {
    let is_empty = body.trim_ascii().is_empty();
    if reject_empty_non_success && !status.is_success() && is_empty {
        return Err(TransportError::Upstream(format!(
            "upstream returned HTTP {status} with an empty body"
        )));
    }

    if content_type.starts_with("text/event-stream") {
        return parse_event_stream_raw(&body);
    }

    if is_empty {
        let request_id = extract_raw_request_id(request_bytes);
        return empty_ack_bytes(request_id.as_deref());
    }

    match serde_json::from_slice::<RawJsonRpcResponse<'_>>(&body) {
        Ok(parsed) if parsed.result.is_some() || parsed.error.is_some() => Ok(body),
        Ok(_) if status.is_success() => Err(TransportError::Protocol(
            "successful response contained neither result nor error".to_string(),
        )),
        Err(error) if status.is_success() => Err(TransportError::Protocol(error.to_string())),
        Ok(_) | Err(_) => {
            let text = String::from_utf8_lossy(&body);
            Err(TransportError::Upstream(format!(
                "upstream returned HTTP {status}: {}",
                truncate(&text)
            )))
        }
    }
}

/// Recover a JSON-RPC response from an SSE body.
#[cfg(test)]
pub(crate) fn parse_event_stream(body: &str) -> Result<JsonRpcResponse, TransportError> {
    let raw = parse_event_stream_raw(&Bytes::copy_from_slice(body.as_bytes()))?;
    serde_json::from_slice(&raw).map_err(|error| TransportError::Protocol(error.to_string()))
}

pub(crate) fn truncate(input: &str) -> String {
    const LIMIT: usize = 512;
    if input.len() <= LIMIT {
        return input.to_string();
    }
    // Do not split a multi-byte character: back off to the nearest boundary.
    let end = (0..=LIMIT)
        .rev()
        .find(|&index| input.is_char_boundary(index))
        .unwrap_or(0);
    format!("{}...", &input[..end])
}

/// A connection to one upstream MCP server.
#[async_trait]
pub trait UpstreamTransport: Send + Sync {
    /// Send a JSON-RPC request and await its response.
    async fn send(&self, request: JsonRpcRequest) -> Result<JsonRpcResponse, TransportError>;

    /// Send raw JSON-RPC request bytes and await raw JSON-RPC response bytes.
    ///
    /// Transports may override this method to validate only the JSON-RPC
    /// envelope and avoid full `serde_json::Value` DOM parsing and
    /// re-serialization on the hot proxy path. The default implementation
    /// delegates to [`UpstreamTransport::send`].
    async fn send_raw(&self, request: Bytes) -> Result<Bytes, TransportError> {
        let parsed: JsonRpcRequest = serde_json::from_slice(&request)
            .map_err(|error| TransportError::Protocol(error.to_string()))?;
        let response = self.send(parsed).await?;
        serde_json::to_vec(&response)
            .map(Bytes::from)
            .map_err(|error| TransportError::Protocol(error.to_string()))
    }

    /// Verify that the upstream is reachable and responsive.
    async fn health_check(&self) -> Result<(), TransportError>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn request_serializes_protocol_version() {
        let request = JsonRpcRequest::new(1, "tools/list");
        let value = serde_json::to_value(&request).unwrap();
        assert_eq!(value["jsonrpc"], "2.0");
        assert_eq!(value["id"], 1);
        assert_eq!(value["method"], "tools/list");
        assert!(value.get("params").is_none());
    }

    #[test]
    fn notification_omits_id() {
        let request = JsonRpcRequest::notification("notifications/initialized");
        let value = serde_json::to_value(&request).unwrap();
        assert!(value.get("id").is_none());
    }

    #[test]
    fn request_round_trips() {
        let request = JsonRpcRequest::new(7, "tools/call").with_params(json!({"name": "echo"}));
        let encoded = serde_json::to_string(&request).unwrap();
        let decoded: JsonRpcRequest = serde_json::from_str(&encoded).unwrap();
        assert_eq!(request, decoded);
    }

    #[test]
    fn response_constructors_set_exclusive_fields() {
        let success = JsonRpcResponse::success(Some(json!(1)), json!({"tools": []}));
        assert!(!success.is_error());
        assert!(success.error.is_none());

        let failure = JsonRpcResponse::error(Some(json!(2)), -32601, "method not found");
        assert!(failure.is_error());
        assert!(failure.result.is_none());
        assert_eq!(failure.error.unwrap().code, -32601);
    }

    #[test]
    fn transport_kind_displays_lowercase() {
        assert_eq!(TransportKind::Stdio.to_string(), "stdio");
        assert_eq!(TransportKind::Http.to_string(), "http");
        assert_eq!(TransportKind::Unix.to_string(), "unix");
    }

    #[test]
    fn non_success_json_without_result_or_error_is_upstream_error() {
        let arbitrary = Bytes::from_static(br#"{"detail":"internal trace"}"#);
        let error = validate_http_response_raw(
            StatusCode::INTERNAL_SERVER_ERROR,
            "application/json",
            arbitrary,
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
            true,
        )
        .unwrap_err();
        assert!(
            matches!(error, TransportError::Upstream(_)),
            "expected Upstream, got {error:?}"
        );

        let jsonrpc_error = Bytes::from_static(
            br#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"boom"}}"#,
        );
        let passed = validate_http_response_raw(
            StatusCode::INTERNAL_SERVER_ERROR,
            "application/json",
            jsonrpc_error.clone(),
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#,
            true,
        )
        .expect("valid JSON-RPC error on non-2xx should pass through");
        assert_eq!(passed, jsonrpc_error);
    }
}
