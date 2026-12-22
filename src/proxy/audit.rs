//! Structured audit events emitted for every proxied request.

use std::borrow::Cow;
use std::fmt::Write;
use std::sync::OnceLock;

use ring::hmac;
use ring::rand::SystemRandom;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json, value::RawValue};

use crate::transport::JsonRpcResponse;

/// Environment variable holding the key for `args_hmac`. When unset, a random
/// key is generated per process, so hashes only compare within one run.
pub const AUDIT_HMAC_KEY_ENV: &str = "MCPGATE_AUDIT_HMAC_KEY";

/// Bytes of the HMAC tag kept in `args_hmac` (16 hex characters).
const ARGS_HMAC_BYTES: usize = 8;

/// A single proxy decision, emitted as a structured tracing event.
#[derive(Debug, Clone, Serialize)]
pub struct AuditEvent {
    /// Route name the request targeted.
    pub route: String,
    /// Authenticated principal subject (or a placeholder on auth failure).
    pub principal: String,
    /// JSON-RPC method name.
    pub method: String,
    /// Tool name for `tools/call` requests.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
    /// `"allow"` or `"deny"`.
    pub decision: &'static str,
    /// HTTP status returned to the caller.
    pub status: u16,
    /// End-to-end latency in milliseconds.
    pub latency_ms: u64,
    /// Size of the JSON-RPC response body returned to the caller.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub response_bytes: Option<u64>,
    /// Whether the response is a JSON-RPC error or an MCP `isError` result.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub is_error: Option<bool>,
    /// Truncated keyed hash of the tool arguments, never the arguments themselves.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub args_hmac: Option<String>,
}

impl AuditEvent {
    /// Start building an `allow` event with status `200` and zero latency.
    pub fn new(
        route: impl Into<String>,
        principal: impl Into<String>,
        method: impl Into<String>,
    ) -> Self {
        Self {
            route: route.into(),
            principal: principal.into(),
            method: method.into(),
            tool_name: None,
            decision: "allow",
            status: 200,
            latency_ms: 0,
            response_bytes: None,
            is_error: None,
            args_hmac: None,
        }
    }

    /// Record the tool name.
    pub fn with_tool_name(mut self, tool_name: Option<String>) -> Self {
        self.tool_name = tool_name;
        self
    }

    /// Mark the decision (`"allow"` or `"deny"`).
    pub fn with_decision(mut self, decision: &'static str) -> Self {
        self.decision = decision;
        self
    }

    /// Record the HTTP status returned to the caller.
    pub fn with_status(mut self, status: u16) -> Self {
        self.status = status;
        self
    }

    /// Record the end-to-end latency.
    pub fn with_latency_ms(mut self, latency_ms: u64) -> Self {
        self.latency_ms = latency_ms;
        self
    }

    /// Record the size and error state of the response.
    pub fn with_response(mut self, bytes: usize, is_error: bool) -> Self {
        self.response_bytes = Some(bytes as u64);
        self.is_error = Some(is_error);
        self
    }

    /// Record the keyed hash of the tool arguments, see [`args_hmac`].
    pub fn with_args_hmac(mut self, args_hmac: Option<String>) -> Self {
        self.args_hmac = args_hmac;
        self
    }

    /// Emit the event as a structured JSON `tracing::info!` record.
    pub fn emit(&self) {
        if !tracing::enabled!(target: "mcpgate::audit", tracing::Level::INFO) {
            return;
        }
        let json = serde_json::to_string(self);
        let audit_json = json
            .as_deref()
            .map(escape_json_control_and_separators)
            .unwrap_or(Cow::Borrowed("{}"));
        let route = sanitize_log_field(&self.route);
        let principal = sanitize_log_field(&self.principal);
        let method = sanitize_log_field(&self.method);
        let tool_name = sanitize_log_field(self.tool_name.as_deref().unwrap_or(""));
        tracing::info!(
            target: "mcpgate::audit",
            audit = %audit_json,
            route = %route,
            principal = %principal,
            method = %method,
            tool_name = tool_name.as_ref(),
            decision = self.decision,
            status = self.status,
            latency_ms = self.latency_ms,
            response_bytes = self.response_bytes,
            is_error = self.is_error,
            args_hmac = self.args_hmac.as_deref(),
            "audit event"
        );
    }
}

/// Hash tool arguments for duplicate measurement. Object keys are sorted, so
/// key order does not change the result; absent arguments count as `{}`.
pub fn args_hmac(arguments: Option<&Value>) -> Option<String> {
    static KEY: OnceLock<Option<hmac::Key>> = OnceLock::new();
    let key = KEY
        .get_or_init(|| {
            match std::env::var_os(AUDIT_HMAC_KEY_ENV).filter(|value| !value.is_empty()) {
                Some(value) => Some(hmac::Key::new(hmac::HMAC_SHA256, value.as_encoded_bytes())),
                None => hmac::Key::generate(hmac::HMAC_SHA256, &SystemRandom::new()).ok(),
            }
        })
        .as_ref()?;
    keyed_hash(key, arguments)
}

fn keyed_hash(key: &hmac::Key, arguments: Option<&Value>) -> Option<String> {
    let empty = json!({});
    // `serde_json::Map` is ordered by key, so this serialization is canonical.
    let canonical = serde_json::to_vec(arguments.unwrap_or(&empty)).ok()?;
    let tag = hmac::sign(key, &canonical);
    Some(
        tag.as_ref()[..ARGS_HMAC_BYTES]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect(),
    )
}

/// Whether a tool result reports failure through MCP's `isError` flag.
fn result_is_error(result: &Value) -> bool {
    result.get("isError").and_then(Value::as_bool) == Some(true)
}

/// Whether `response` is a JSON-RPC error or an MCP error result.
pub(crate) fn response_is_error(response: &JsonRpcResponse) -> bool {
    response.error.is_some() || response.result.as_ref().is_some_and(result_is_error)
}

/// [`response_is_error`] for an unparsed upstream body, without materializing it.
pub(crate) fn raw_response_is_error(body: &[u8]) -> bool {
    #[derive(Deserialize)]
    struct Envelope<'a> {
        error: Option<serde::de::IgnoredAny>,
        #[serde(borrow)]
        result: Option<&'a RawValue>,
    }
    #[derive(Deserialize)]
    struct Outcome {
        #[serde(rename = "isError")]
        is_error: Option<Value>,
    }

    serde_json::from_slice::<Envelope<'_>>(body).is_ok_and(|envelope| {
        envelope.error.is_some()
            || envelope.result.is_some_and(|result| {
                serde_json::from_str::<Outcome>(result.get())
                    .is_ok_and(|outcome| outcome.is_error == Some(Value::Bool(true)))
            })
    })
}

fn needs_log_escape(ch: char) -> bool {
    ch.is_control() || matches!(ch, '\u{2028}' | '\u{2029}')
}

/// Escape any remaining control characters (such as `U+007F` and C1 controls
/// `U+0080..=U+009F`) and Unicode line/paragraph separators (`U+2028`,
/// `U+2029`) in a compact `serde_json` string using standard RFC 8259
/// `\uXXXX` escapes.
fn escape_json_control_and_separators(json: &str) -> Cow<'_, str> {
    if !json.chars().any(needs_log_escape) {
        return Cow::Borrowed(json);
    }

    let mut escaped = String::with_capacity(json.len());
    for ch in json.chars() {
        if needs_log_escape(ch) {
            let _ = write!(escaped, "\\u{:04x}", ch as u32);
        } else {
            escaped.push(ch);
        }
    }
    Cow::Owned(escaped)
}

/// Escape control characters and Unicode line/paragraph separators so log
/// fields remain single-line and cannot inject forged log records or terminal
/// escape sequences, while preserving legitimate non-ASCII Unicode text.
fn sanitize_log_field(value: &str) -> Cow<'_, str> {
    if !value.chars().any(needs_log_escape) {
        return Cow::Borrowed(value);
    }

    let mut sanitized = String::with_capacity(value.len());
    for ch in value.chars() {
        if needs_log_escape(ch) {
            for escaped in ch.escape_default() {
                sanitized.push(escaped);
            }
        } else {
            sanitized.push(ch);
        }
    }
    Cow::Owned(sanitized)
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::sync::{Arc, Mutex};

    use tracing_subscriber::fmt::MakeWriter;

    use super::*;

    #[derive(Clone, Default)]
    struct SharedBuffer(Arc<Mutex<Vec<u8>>>);

    struct BufferWriter(Arc<Mutex<Vec<u8>>>);

    impl io::Write for BufferWriter {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for SharedBuffer {
        type Writer = BufferWriter;

        fn make_writer(&'a self) -> Self::Writer {
            BufferWriter(Arc::clone(&self.0))
        }
    }

    fn capture_audit_emit(event: &AuditEvent) -> String {
        let buf = SharedBuffer::default();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(buf.clone())
            .with_ansi(false)
            .with_target(false)
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            event.emit();
        });
        String::from_utf8(buf.0.lock().unwrap().clone()).unwrap()
    }

    #[test]
    fn sanitize_log_field_borrows_clean_ascii_and_unicode() {
        assert!(matches!(sanitize_log_field(""), Cow::Borrowed("")));
        assert!(matches!(
            sanitize_log_field("tools/call"),
            Cow::Borrowed("tools/call")
        ));
        assert!(matches!(
            sanitize_log_field("café-日本語-🚀"),
            Cow::Borrowed("café-日本語-🚀")
        ));
    }

    #[test]
    fn sanitize_log_field_escapes_control_and_line_separator_chars() {
        let input = "a\nb\rc\td\0e\x1b[31mf\x7fg\u{0085}h\u{2028}i\u{2029}j-café";
        let sanitized = sanitize_log_field(input);
        assert_eq!(
            sanitized,
            r"a\nb\rc\td\u{0}e\u{1b}[31mf\u{7f}g\u{85}h\u{2028}i\u{2029}j-café"
        );
        assert!(!sanitized.chars().any(char::is_control));
    }

    #[test]
    fn escape_json_control_and_separators_borrows_clean_ascii_and_unicode() {
        let clean = r#"{"route":"echo","principal":"café-日本語-🚀"}"#;
        assert!(matches!(
            escape_json_control_and_separators(clean),
            Cow::Borrowed(s) if s == clean
        ));
    }

    #[test]
    fn escape_json_control_and_separators_escapes_del_c1_and_separators() {
        let raw = "{\"v\":\"a\x7fb\u{0085}c\u{009b}0md\u{2028}e\u{2029}\\\\\u{0085}café\"}";
        let escaped = escape_json_control_and_separators(raw);
        assert_eq!(
            escaped,
            r#"{"v":"a\u007fb\u0085c\u009b0md\u2028e\u2029\\\u0085café"}"#
        );
        assert!(!escaped.chars().any(needs_log_escape));

        let parsed: serde_json::Value = serde_json::from_str(&escaped).unwrap();
        assert_eq!(
            parsed["v"],
            "a\x7fb\u{0085}c\u{009b}0md\u{2028}e\u{2029}\\\u{0085}café"
        );
    }

    #[test]
    fn emit_keeps_event_single_line_and_neutralizes_control_bytes() {
        let route_raw = "route\nFORGED_ROUTE\r\x1b[31m\x7f\u{0085}\u{009b}0m\u{2028}\u{2029}";
        let principal_raw = "user\tname\0\nFORGED_PRINCIPAL\x7f\u{0085}\u{009b}\u{2028}\u{2029}";
        let method_raw = "tools/call\r\nFORGED_METHOD\x1b[0m\x7f\u{0085}\u{009b}\u{2028}\u{2029}";
        let tool_raw = "tool\nFORGED_TOOL\r\t\0\x1b[32m\x7f\u{0085}\u{009b}\u{2028}\u{2029}";

        let event = AuditEvent::new(route_raw, principal_raw, method_raw)
            .with_tool_name(Some(tool_raw.to_string()))
            .with_decision("deny")
            .with_status(401)
            .with_latency_ms(7);

        let output = capture_audit_emit(&event);
        let lines: Vec<&str> = output.lines().collect();
        assert_eq!(
            lines.len(),
            1,
            "expected a single log line, got {} lines:\n{output}",
            lines.len()
        );

        let line = lines[0];
        assert!(
            !line.chars().any(needs_log_escape),
            "raw control or separator character present in emitted log line: {line:?}"
        );
        assert!(line.contains("audit event"));
        assert!(line.contains(
            r"route=route\nFORGED_ROUTE\r\u{1b}[31m\u{7f}\u{85}\u{9b}0m\u{2028}\u{2029}"
        ));
        assert!(line.contains(
            r"principal=user\tname\u{0}\nFORGED_PRINCIPAL\u{7f}\u{85}\u{9b}\u{2028}\u{2029}"
        ));
        assert!(line.contains(
            r"method=tools/call\r\nFORGED_METHOD\u{1b}[0m\u{7f}\u{85}\u{9b}\u{2028}\u{2029}"
        ));
        assert!(line.contains(r"FORGED_TOOL"));

        let audit_start = line
            .find("audit=")
            .expect("missing audit= field in log line")
            + "audit=".len();
        let parsed: serde_json::Value = serde_json::Deserializer::from_str(&line[audit_start..])
            .into_iter::<serde_json::Value>()
            .next()
            .expect("missing JSON payload in audit= field")
            .expect("audit= payload is not valid JSON");
        assert_eq!(parsed["route"], route_raw);
        assert_eq!(parsed["principal"], principal_raw);
        assert_eq!(parsed["method"], method_raw);
        assert_eq!(parsed["tool_name"], tool_raw);
        assert_eq!(parsed["decision"], "deny");
        assert_eq!(parsed["status"], 401);
        assert_eq!(parsed["latency_ms"], 7);
    }

    #[test]
    fn emit_preserves_unicode_and_handles_empty_method_and_none_tool_name() {
        let event = AuditEvent::new("echo", "用户@café.example", "")
            .with_tool_name(None)
            .with_decision("deny")
            .with_status(401)
            .with_latency_ms(2);

        let output = capture_audit_emit(&event);
        let lines: Vec<&str> = output.lines().collect();
        assert_eq!(lines.len(), 1);
        assert!(lines[0].contains("principal=用户@café.example"));
        assert!(lines[0].contains("route=echo"));
        assert!(lines[0].contains("method="));
        assert!(lines[0].contains("audit event"));
    }

    fn capture_audit_emit_with_filter(event: &AuditEvent, filter: &str) -> String {
        let buf = SharedBuffer::default();
        let subscriber = tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new(filter))
            .with_writer(buf.clone())
            .with_ansi(false)
            .with_target(false)
            .finish();
        tracing::subscriber::with_default(subscriber, || {
            event.emit();
        });
        String::from_utf8(buf.0.lock().unwrap().clone()).unwrap()
    }

    #[test]
    fn emit_records_all_fields_when_audit_target_is_enabled() {
        let event = AuditEvent::new("github", "alice@example.com", "tools/call")
            .with_tool_name(Some("list_issues".to_string()))
            .with_decision("allow")
            .with_status(200)
            .with_latency_ms(42);

        let output = capture_audit_emit_with_filter(&event, "mcpgate::audit=info");
        let lines: Vec<&str> = output.lines().collect();
        assert_eq!(
            lines.len(),
            1,
            "expected 1 audit event line, got:\n{output}"
        );

        let line = lines[0];
        let expected_json = serde_json::to_string(&event).unwrap();
        assert!(line.contains("audit event"), "missing message: {line}");
        assert!(
            line.contains(&format!("audit={expected_json}")),
            "missing JSON payload: {line}"
        );
        assert!(line.contains("route=github"), "missing route: {line}");
        assert!(
            line.contains("principal=alice@example.com"),
            "missing principal: {line}"
        );
        assert!(line.contains("method=tools/call"), "missing method: {line}");
        assert!(
            line.contains("tool_name=\"list_issues\""),
            "missing tool_name: {line}"
        );
        assert!(
            line.contains("decision=\"allow\""),
            "missing decision: {line}"
        );
        assert!(line.contains("status=200"), "missing status: {line}");
        assert!(line.contains("latency_ms=42"), "missing latency_ms: {line}");
    }

    #[test]
    fn args_hmac_is_keyed_canonical_and_opaque() {
        let key = hmac::Key::new(hmac::HMAC_SHA256, b"test-key");
        let other = hmac::Key::new(hmac::HMAC_SHA256, b"other-key");
        let first: Value = serde_json::from_str(r#"{"a":"s3cret","b":{"d":1,"c":2}}"#).unwrap();
        let reordered: Value = serde_json::from_str(r#"{"b":{"c":2,"d":1},"a":"s3cret"}"#).unwrap();

        let hash = keyed_hash(&key, Some(&first)).unwrap();
        assert_eq!(hash.len(), 16);
        assert!(hash.chars().all(|ch| ch.is_ascii_hexdigit()));
        assert_eq!(keyed_hash(&key, Some(&reordered)).unwrap(), hash);
        assert_ne!(keyed_hash(&other, Some(&first)).unwrap(), hash);
        assert_eq!(keyed_hash(&key, None), keyed_hash(&key, Some(&json!({}))));

        let event = AuditEvent::new("github", "alice@example.com", "tools/call")
            .with_args_hmac(Some(hash.clone()))
            .with_response(12, true);
        let line = capture_audit_emit(&event);
        assert!(line.contains(&format!(r#""args_hmac":"{hash}""#)), "{line}");
        assert!(
            line.contains(r#""response_bytes":12,"is_error":true"#),
            "{line}"
        );
        assert!(!line.contains("s3cret"), "{line}");
    }

    #[test]
    fn raw_response_is_error_detects_both_error_shapes() {
        assert!(raw_response_is_error(br#"{"error":{"code":-1}}"#));
        assert!(raw_response_is_error(br#"{"result":{"isError":true}}"#));
        assert!(!raw_response_is_error(br#"{"result":{"isError":false}}"#));
        assert!(!raw_response_is_error(br#"{"error":null,"result":"ok"}"#));
        assert!(!raw_response_is_error(b""));
    }

    #[test]
    fn emit_emits_nothing_when_audit_target_is_filtered_out() {
        let event = AuditEvent::new("github", "alice@example.com", "tools/call")
            .with_tool_name(Some("list_issues".to_string()))
            .with_decision("allow")
            .with_status(200)
            .with_latency_ms(42);

        let output_off = capture_audit_emit_with_filter(&event, "mcpgate::audit=off");
        assert!(
            output_off.is_empty(),
            "expected no output when mcpgate::audit=off, got:\n{output_off}"
        );

        let output_warn = capture_audit_emit_with_filter(&event, "mcpgate::audit=warn");
        assert!(
            output_warn.is_empty(),
            "expected no output when mcpgate::audit=warn, got:\n{output_warn}"
        );
    }
}
