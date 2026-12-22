//! HTTP upstream transport for the Streamable HTTP MCP transport.
//!
//! Requests are sent as JSON-RPC `POST`s. Responses may be plain
//! `application/json` or an SSE stream (`text/event-stream`), in which case the
//! JSON-RPC payload is recovered from the `data:` lines.

use std::collections::BTreeMap;
use std::time::Duration;

use async_trait::async_trait;
use hyper::body::Bytes;
use reqwest::header::{ACCEPT, CONTENT_TYPE};

use super::{
    DEFAULT_MAX_RESPONSE_BYTES, JsonRpcRequest, JsonRpcResponse, TransportError, UpstreamTransport,
    validate_http_response_raw,
};

/// Upstream transport that speaks JSON-RPC over HTTP.
#[derive(Debug, Clone)]
pub struct HttpTransport {
    client: reqwest::Client,
    url: String,
    timeout_ms: u64,
    max_response_bytes: usize,
    headers: BTreeMap<String, String>,
}

impl HttpTransport {
    /// Create a transport for `url` with a per-request timeout of `timeout_ms`.
    pub fn new(url: impl Into<String>, timeout_ms: u64) -> Result<Self, TransportError> {
        let client = super::http_client()?;
        Ok(Self::with_client(client, url, timeout_ms))
    }

    /// Create a transport for `url` sharing an existing HTTP `client`, with a
    /// per-request timeout of `timeout_ms`.
    pub fn with_client(client: reqwest::Client, url: impl Into<String>, timeout_ms: u64) -> Self {
        Self {
            client,
            url: url.into(),
            timeout_ms,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            headers: BTreeMap::new(),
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

    fn map_error(&self, error: &reqwest::Error) -> TransportError {
        if error.is_timeout() {
            TransportError::Timeout(self.timeout_ms)
        } else if error.is_connect() || error.is_request() {
            TransportError::Unavailable(error.to_string())
        } else {
            TransportError::Upstream(error.to_string())
        }
    }

    /// Send raw JSON-RPC request bytes over HTTP and read the bounded response
    /// body directly into `Bytes`.
    async fn send_bytes(
        &self,
        body: Bytes,
    ) -> Result<(reqwest::StatusCode, String, Bytes), TransportError> {
        let mut builder = self
            .client
            .post(&self.url)
            .timeout(Duration::from_millis(self.timeout_ms))
            .header(CONTENT_TYPE, "application/json")
            .header(ACCEPT, "application/json, text/event-stream")
            .body(body);

        for (name, value) in &self.headers {
            builder = builder.header(name, value);
        }

        let mut response = builder
            .send()
            .await
            .map_err(|error| self.map_error(&error))?;

        let status = response.status();
        if status.is_redirection() {
            return Err(TransportError::Upstream(format!(
                "upstream returned redirect HTTP {status}; redirects are disabled"
            )));
        }

        if let Some(content_length) = response.content_length()
            && content_length > self.max_response_bytes as u64
        {
            return Err(TransportError::ResponseTooLarge(self.max_response_bytes));
        }

        let content_type = response
            .headers()
            .get(CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .unwrap_or_default()
            .to_ascii_lowercase();

        let initial_capacity = response
            .content_length()
            .and_then(|len| usize::try_from(len).ok())
            .map(|len| len.min(self.max_response_bytes))
            .unwrap_or(0)
            .min(64 * 1024);
        let mut bytes = Vec::with_capacity(initial_capacity);

        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|error| self.map_error(&error))?
        {
            if bytes.len().saturating_add(chunk.len()) > self.max_response_bytes {
                return Err(TransportError::ResponseTooLarge(self.max_response_bytes));
            }
            bytes.extend_from_slice(&chunk);
        }

        Ok((status, content_type, Bytes::from(bytes)))
    }
}

#[async_trait]
impl UpstreamTransport for HttpTransport {
    async fn send(&self, request: JsonRpcRequest) -> Result<JsonRpcResponse, TransportError> {
        let body = Bytes::from(
            serde_json::to_vec(&request)
                .map_err(|error| TransportError::Protocol(error.to_string()))?,
        );
        let raw = self.send_raw(body).await?;
        serde_json::from_slice(&raw).map_err(|error| TransportError::Protocol(error.to_string()))
    }

    async fn send_raw(&self, request: Bytes) -> Result<Bytes, TransportError> {
        let (status, content_type, body) = self.send_bytes(request.clone()).await?;
        validate_http_response_raw(status, &content_type, body, &request, true)
    }

    async fn health_check(&self) -> Result<(), TransportError> {
        let mut builder = self
            .client
            .get(&self.url)
            .timeout(Duration::from_millis(self.timeout_ms));
        for (name, value) in &self.headers {
            builder = builder.header(name, value);
        }

        let response = builder
            .send()
            .await
            .map_err(|error| self.map_error(&error))?;

        let status = response.status();
        if status.is_redirection() {
            return Err(TransportError::Upstream(format!(
                "upstream returned redirect HTTP {status}; redirects are disabled"
            )));
        }

        Ok(())
    }
}

/// Interpret an upstream HTTP response body as a JSON-RPC response using the
/// shared raw response validator.
#[cfg(test)]
fn parse_response_body(
    status: reqwest::StatusCode,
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
    use crate::transport::{parse_event_stream, truncate};
    use serde_json::json;

    #[test]
    fn parses_plain_json_body_via_serde() {
        let body = r#"{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}"#;
        let parsed: JsonRpcResponse = serde_json::from_str(body).unwrap();
        assert_eq!(parsed.id, Some(json!(1)));
        assert!(!parsed.is_error());
    }

    #[test]
    fn parses_sse_data_lines() {
        let body = ": keep-alive\n\nevent: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"ok\":true}}\n\n";
        let response = parse_event_stream(body).unwrap();
        assert_eq!(response.id, Some(json!(1)));
        assert_eq!(response.result, Some(json!({"ok": true})));
    }

    #[test]
    fn sse_without_payload_is_protocol_error() {
        let error = parse_event_stream(": ping\n\n").unwrap_err();
        assert!(matches!(error, TransportError::Protocol(_)));
    }

    #[test]
    fn truncate_keeps_char_boundaries() {
        // 511 ASCII bytes followed by 4-byte emoji: byte 512 falls inside the
        // first emoji, so truncation must back off to byte 511.
        let input = format!("{}{}", "a".repeat(511), "😀".repeat(10));
        let truncated = truncate(&input);
        let body = truncated.strip_suffix("...").expect("ellipsis suffix");
        assert_eq!(body.len(), 511);
        assert!(body.chars().all(|c| c == 'a'));
        assert!(input.starts_with(body));
    }

    #[test]
    fn success_body_without_result_or_error_is_protocol_error() {
        let body = r#"{"jsonrpc":"2.0","id":1}"#;
        let error = parse_response_body(
            reqwest::StatusCode::OK,
            "application/json",
            body,
            Some(json!(1)),
        )
        .unwrap_err();
        assert!(matches!(error, TransportError::Protocol(_)));
    }
}
