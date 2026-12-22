//! Stdio upstream transport for line-delimited JSON-RPC MCP servers.
//!
//! The child process is spawned lazily on the first request and restarted
//! automatically after an unexpected exit. Requests are multiplexed over a
//! single stdin/stdout pair: each outbound request is given a synthetic
//! identifier so concurrent callers can share the pipes while responses are
//! routed back to the correct waiter, which restores the caller's original
//! identifier.

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::process::Stdio;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use async_trait::async_trait;
use hyper::body::Bytes;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStderr, ChildStdin, ChildStdout, Command};
use tokio::sync::{Mutex, OwnedSemaphorePermit, Semaphore, mpsc, oneshot};

use super::{
    DEFAULT_MAX_RESPONSE_BYTES, JSONRPC_VERSION, JsonRpcRequest, JsonRpcResponse,
    RawJsonRpcRequest, RawJsonRpcResponse, TransportError, UpstreamTransport,
    default_jsonrpc_version_cow,
};

/// Maximum number of outbound JSON-RPC lines buffered for a child's stdin.
const MAX_PENDING_WRITES: usize = 64;

/// Maximum total bytes buffered across pending outbound writes for a child.
const MAX_PENDING_WRITE_BYTES: usize = 8 * 1024 * 1024;

/// Maximum number of bytes retained per line from a child's stderr.
const MAX_STDERR_LINE_BYTES: usize = 64 * 1024;

/// Maximum time an outbound write waits for queue capacity before failing fast.
const WRITE_ENQUEUE_TIMEOUT: Duration = Duration::from_millis(50);

/// One serialized, newline-terminated JSON-RPC line paired with its byte-budget permit.
struct OutboundWrite {
    line: String,
    _byte_permit: OwnedSemaphorePermit,
}

/// Failure modes when queueing an outbound line for `writer_task`.
#[derive(Debug)]
enum EnqueueError {
    /// The write queue remained full for the backpressure timeout or the payload
    /// exceeded the byte budget.
    Full(String),
    /// The writer task exited and the channel is closed, returning the unsent line.
    Closed(String),
}

/// Bounded handle to the child's stdin writer task.
#[derive(Clone)]
struct WriteQueue {
    sender: mpsc::Sender<OutboundWrite>,
    byte_budget: Arc<Semaphore>,
}

impl WriteQueue {
    fn new(capacity: usize, max_bytes: usize) -> (Self, mpsc::Receiver<OutboundWrite>) {
        let (sender, receiver) = mpsc::channel(capacity);
        let byte_budget = Arc::new(Semaphore::new(max_bytes));
        (
            Self {
                sender,
                byte_budget,
            },
            receiver,
        )
    }

    /// Enqueue a newline-terminated JSON-RPC line onto the bounded writer channel.
    async fn enqueue_line(&self, line: String, timeout: Duration) -> Result<(), EnqueueError> {
        if self.sender.is_closed() {
            return Err(EnqueueError::Closed(line));
        }

        // `line` already includes its trailing newline byte.
        let cost = line.len();
        if cost > MAX_PENDING_WRITE_BYTES {
            return Err(EnqueueError::Full(format!(
                "stdio outbound write queue byte limit exceeded ({cost} > {MAX_PENDING_WRITE_BYTES} bytes)"
            )));
        }
        let permits = u32::try_from(cost).expect("cost validated against MAX_PENDING_WRITE_BYTES");

        let deadline = tokio::time::Instant::now() + timeout;
        let byte_permit = match tokio::time::timeout_at(
            deadline,
            Arc::clone(&self.byte_budget).acquire_many_owned(permits),
        )
        .await
        {
            Ok(Ok(permit)) => permit,
            Ok(Err(_)) => return Err(EnqueueError::Closed(line)),
            Err(_) => {
                return Err(EnqueueError::Full(
                    "stdio upstream write queue byte budget exhausted".to_string(),
                ));
            }
        };

        let outbound = OutboundWrite {
            line,
            _byte_permit: byte_permit,
        };
        match tokio::time::timeout_at(deadline, self.sender.send(outbound)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(err)) => Err(EnqueueError::Closed(err.0.line)),
            Err(_) => Err(EnqueueError::Full(
                "stdio upstream write queue is full".to_string(),
            )),
        }
    }
}

/// A request waiting for its raw response bytes on the shared stdout stream.
struct Pending {
    /// Channel used to wake the caller with the validated raw response line.
    sender: oneshot::Sender<Result<Bytes, TransportError>>,
}

/// Mutable state for the currently running child process.
#[derive(Default)]
struct Session {
    /// The child process, when one is running or presumed running.
    child: Option<Child>,
    /// Bounded queue feeding the stdin writer task.
    writer: Option<WriteQueue>,
    /// In-flight requests keyed by synthetic identifier.
    pending: HashMap<u64, Pending>,
    /// Incremented on every spawn so stale reader/writer tasks stay inert.
    generation: u64,
    /// Last recorded spawn failure or unexpected exit, cleared on a healthy spawn.
    last_error: Option<String>,
}

/// Upstream transport that launches an MCP server and speaks JSON-RPC over its
/// stdin/stdout pipes.
pub struct StdioTransport {
    command: String,
    args: Vec<String>,
    env: BTreeMap<String, String>,
    excluded_env: Option<String>,
    timeout_ms: u64,
    max_response_bytes: usize,
    session: Arc<Mutex<Session>>,
    next_id: AtomicU64,
}

impl StdioTransport {
    /// Create a transport that launches `command` with `args` and `env`.
    ///
    /// Construction never starts the process, so it succeeds even when the
    /// executable is currently unavailable; spawn failures surface on `send`
    /// as [`TransportError::Unavailable`], while `health_check` inspects the
    /// existing child state passively without spawning a new process.
    pub fn new(
        command: impl Into<String>,
        args: Vec<String>,
        env: BTreeMap<String, String>,
        timeout_ms: u64,
    ) -> Self {
        Self {
            command: command.into(),
            args,
            env,
            excluded_env: None,
            timeout_ms,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
            session: Arc::new(Mutex::new(Session::default())),
            next_id: AtomicU64::new(1),
        }
    }

    /// Override the maximum upstream stdout response line size in bytes.
    pub fn with_max_response_bytes(mut self, max_response_bytes: usize) -> Self {
        self.max_response_bytes = max_response_bytes;
        self
    }

    /// Exclude a specific parent environment variable (such as a configured
    /// `auth.token_env`) from the baseline environment forwarded to the child.
    pub fn with_excluded_env(mut self, name: impl Into<String>) -> Self {
        self.excluded_env = Some(name.into());
        self
    }

    /// Start a fresh child process, replacing any previous session.
    fn spawn_locked(&self, session: &mut Session) -> Result<(), TransportError> {
        let mut command = Command::new(&self.command);
        command
            .env_clear()
            .envs(crate::child_env::stdio_env(self.excluded_env.as_deref()))
            .envs(&self.env)
            .args(&self.args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);

        let mut child = command.spawn().map_err(|error| {
            let message = format!("failed to spawn stdio upstream `{}`: {error}", self.command);
            session.last_error = Some(message.clone());
            TransportError::Unavailable(message)
        })?;

        let stdin = child.stdin.take();
        let stdout = child.stdout.take();
        let stderr = child.stderr.take();

        session.generation = session.generation.wrapping_add(1);
        let generation = session.generation;
        session.child = Some(child);
        session.pending.clear();
        session.last_error = None;

        let (writer, lines) = WriteQueue::new(MAX_PENDING_WRITES, MAX_PENDING_WRITE_BYTES);
        let byte_budget = Arc::clone(&writer.byte_budget);
        session.writer = Some(writer);

        if let Some(stdin) = stdin {
            tokio::spawn(writer_task(
                Arc::clone(&self.session),
                stdin,
                lines,
                byte_budget,
                generation,
            ));
        }
        if let Some(stdout) = stdout {
            tokio::spawn(reader_task(
                Arc::clone(&self.session),
                stdout,
                generation,
                self.max_response_bytes,
            ));
        }
        if let Some(stderr) = stderr {
            tokio::spawn(stderr_task(stderr));
        }

        tracing::debug!(
            command = %self.command,
            generation,
            "spawned stdio upstream"
        );
        Ok(())
    }

    fn write_enqueue_timeout(&self) -> Duration {
        Duration::from_millis(self.timeout_ms).min(WRITE_ENQUEUE_TIMEOUT)
    }

    /// Queue one already-serialized, newline-terminated JSON-RPC line for delivery to the child.
    async fn enqueue(&self, mut line: String) -> Result<(), TransportError> {
        let wait_timeout = self.write_enqueue_timeout();

        for attempt in 0..2 {
            let (writer, generation) = {
                let mut session = self.session.lock().await;
                if session.child.is_none() {
                    self.spawn_locked(&mut session)?;
                }
                (session.writer.clone(), session.generation)
            };

            let result = match writer {
                Some(writer) => writer.enqueue_line(line, wait_timeout).await,
                None => Err(EnqueueError::Closed(line)),
            };

            match result {
                Ok(()) => return Ok(()),
                Err(EnqueueError::Full(reason)) => return Err(TransportError::Unavailable(reason)),
                Err(EnqueueError::Closed(returned_line)) => {
                    line = returned_line;
                    let mut session = self.session.lock().await;
                    if session.generation == generation {
                        // The writer task is gone; drop the dead session and retry once.
                        session.writer.take();
                        session.child.take();
                        session.pending.clear();
                    }

                    if attempt == 1 {
                        let message =
                            "stdio upstream session closed before the request could be sent"
                                .to_string();
                        if session.last_error.is_none() {
                            session.last_error = Some(message.clone());
                        }
                        return Err(TransportError::Unavailable(message));
                    }
                }
            }
        }

        unreachable!("the retry loop always returns")
    }

    /// Register a waiter and queue a newline-terminated `line`, retrying once against a fresh child.
    async fn dispatch(
        &self,
        mut line: String,
        id: u64,
    ) -> Result<oneshot::Receiver<Result<Bytes, TransportError>>, TransportError> {
        let wait_timeout = self.write_enqueue_timeout();

        for attempt in 0..2 {
            let (sender, receiver) = oneshot::channel();
            let (writer, generation) = {
                let mut session = self.session.lock().await;
                if session.child.is_none() {
                    self.spawn_locked(&mut session)?;
                }

                session.pending.insert(id, Pending { sender });
                (session.writer.clone(), session.generation)
            };

            let result = match writer {
                Some(writer) => writer.enqueue_line(line, wait_timeout).await,
                None => Err(EnqueueError::Closed(line)),
            };

            match result {
                Ok(()) => return Ok(receiver),
                Err(EnqueueError::Full(reason)) => {
                    let mut session = self.session.lock().await;
                    if session.generation == generation {
                        session.pending.remove(&id);
                    }
                    return Err(TransportError::Unavailable(reason));
                }
                Err(EnqueueError::Closed(returned_line)) => {
                    line = returned_line;
                    let mut session = self.session.lock().await;
                    if session.generation == generation {
                        session.pending.remove(&id);
                        // The writer task is gone; drop the dead session and retry once.
                        session.writer.take();
                        session.child.take();
                        session.pending.clear();
                    }

                    if attempt == 1 {
                        let message =
                            "stdio upstream session closed before the request could be sent"
                                .to_string();
                        if session.last_error.is_none() {
                            session.last_error = Some(message.clone());
                        }
                        return Err(TransportError::Unavailable(message));
                    }
                }
            }
        }

        unreachable!("the retry loop always returns")
    }
}

#[derive(Serialize)]
struct RawOutboundRequest<'a> {
    jsonrpc: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    id: Option<u64>,
    method: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    params: Option<&'a RawValue>,
}

/// Replace any structural `\r` or `\n` whitespace with spaces so
/// line-delimited JSON-RPC framing over child stdin stays intact.
///
/// Unescaped control characters inside JSON strings are already rejected by
/// `serde_json` during envelope parsing, so any remaining `\r` or `\n` bytes
/// are strictly inter-token JSON whitespace.
fn compact_json_line(line: String) -> String {
    if line.as_bytes().iter().any(|&b| b == b'\n' || b == b'\r') {
        line.replace(['\r', '\n'], " ")
    } else {
        line
    }
}

/// Restore the caller's original `id` in a raw JSON-RPC response without
/// parsing `result` or `error` into a `serde_json::Value` DOM tree.
fn rewrite_response_id(
    raw: Bytes,
    synthetic_id: u64,
    original_id: &RawValue,
) -> Result<Bytes, TransportError> {
    if original_id.get().parse::<u64>().ok() == Some(synthetic_id) {
        return Ok(raw);
    }

    #[derive(Deserialize)]
    struct RawResponseParts<'a> {
        #[serde(default = "default_jsonrpc_version_cow", borrow)]
        jsonrpc: Cow<'a, str>,
        #[serde(default, borrow)]
        result: Option<&'a RawValue>,
        #[serde(default, borrow)]
        error: Option<&'a RawValue>,
    }

    #[derive(Serialize)]
    struct RawRewrittenResponse<'a> {
        jsonrpc: &'a str,
        id: &'a RawValue,
        #[serde(skip_serializing_if = "Option::is_none")]
        result: Option<&'a RawValue>,
        #[serde(skip_serializing_if = "Option::is_none")]
        error: Option<&'a RawValue>,
    }

    let parts: RawResponseParts<'_> = serde_json::from_slice(&raw)
        .map_err(|error| TransportError::Protocol(error.to_string()))?;
    serde_json::to_vec(&RawRewrittenResponse {
        jsonrpc: &parts.jsonrpc,
        id: original_id,
        result: parts.result,
        error: parts.error,
    })
    .map(Bytes::from)
    .map_err(|error| TransportError::Protocol(error.to_string()))
}

#[async_trait]
impl UpstreamTransport for StdioTransport {
    async fn send(&self, request: JsonRpcRequest) -> Result<JsonRpcResponse, TransportError> {
        let body = Bytes::from(
            serde_json::to_vec(&request)
                .map_err(|error| TransportError::Protocol(error.to_string()))?,
        );
        let raw = self.send_raw(body).await?;
        serde_json::from_slice(&raw).map_err(|error| TransportError::Protocol(error.to_string()))
    }

    async fn send_raw(&self, request: Bytes) -> Result<Bytes, TransportError> {
        let parsed: RawJsonRpcRequest<'_> = serde_json::from_slice(&request)
            .map_err(|error| TransportError::Protocol(error.to_string()))?;

        // Notifications are fire-and-forget: there is no response to await.
        let Some(original_id) = parsed.id else {
            let line = serde_json::to_string(&RawOutboundRequest {
                jsonrpc: JSONRPC_VERSION,
                id: None,
                method: &parsed.method,
                params: parsed.params,
            })
            .map_err(|error| TransportError::Protocol(error.to_string()))?;
            let mut line = compact_json_line(line);
            line.push('\n');
            self.enqueue(line).await?;
            return Ok(Bytes::from_static(br#"{"jsonrpc":"2.0","id":null}"#));
        };

        let synthetic_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let line = serde_json::to_string(&RawOutboundRequest {
            jsonrpc: JSONRPC_VERSION,
            id: Some(synthetic_id),
            method: &parsed.method,
            params: parsed.params,
        })
        .map_err(|error| TransportError::Protocol(error.to_string()))?;
        let mut line = compact_json_line(line);
        line.push('\n');

        let receiver = self.dispatch(line, synthetic_id).await?;

        match tokio::time::timeout(Duration::from_millis(self.timeout_ms), receiver).await {
            Ok(Ok(Ok(raw_response))) => {
                rewrite_response_id(raw_response, synthetic_id, original_id)
            }
            Ok(Ok(Err(error))) => Err(error),
            Ok(Err(_)) => Err(TransportError::Unavailable(
                "stdio upstream closed before responding".to_string(),
            )),
            Err(_) => {
                let mut session = self.session.lock().await;
                session.pending.remove(&synthetic_id);
                Err(TransportError::Timeout(self.timeout_ms))
            }
        }
    }

    async fn health_check(&self) -> Result<(), TransportError> {
        let mut session = self.session.lock().await;
        if let Some(child) = session.child.as_mut() {
            return match child.try_wait() {
                Ok(None) => Ok(()),
                Ok(Some(status)) => {
                    session.child.take();
                    session.writer.take();
                    session.pending.clear();
                    let message = format!("stdio upstream exited with {status}");
                    session.last_error = Some(message.clone());
                    Err(TransportError::Unavailable(message))
                }
                Err(error) => Err(TransportError::Io(error.to_string())),
            };
        }

        if let Some(error) = &session.last_error {
            return Err(TransportError::Unavailable(error.clone()));
        }

        // Lazy startup: no traffic has arrived yet and no prior failure occurred.
        Ok(())
    }
}

/// Read stdout lines bounded by `max_response_bytes` and hand each response to
/// the matching waiter.
async fn reader_task(
    shared: Arc<Mutex<Session>>,
    stdout: ChildStdout,
    generation: u64,
    max_response_bytes: usize,
) {
    let mut reader = BufReader::new(stdout);
    let mut buf = Vec::new();
    // Allow up to `max_response_bytes` payload bytes plus `\r\n`.
    let read_limit = (max_response_bytes as u64).saturating_add(2);

    loop {
        buf.clear();
        if buf.capacity() > 64 * 1024 {
            buf = Vec::new();
        }

        let bytes_read = match (&mut reader)
            .take(read_limit)
            .read_until(b'\n', &mut buf)
            .await
        {
            Ok(0) => break,
            Ok(n) => n,
            Err(error) => {
                tracing::debug!(%error, "error reading stdio upstream stdout");
                break;
            }
        };

        let ended_with_newline = buf.ends_with(b"\n");
        let hit_limit_without_newline = !ended_with_newline && (bytes_read as u64) >= read_limit;

        if buf.last() == Some(&b'\n') {
            buf.pop();
        }
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }

        if hit_limit_without_newline || buf.len() > max_response_bytes {
            tracing::warn!(
                max_response_bytes,
                "stdio upstream stdout line exceeded max_response_bytes; terminating child session"
            );
            let reason =
                format!("stdio upstream response exceeded limit of {max_response_bytes} bytes");
            cleanup(&shared, generation, &reason, Some(max_response_bytes)).await;
            return;
        }

        let Ok(raw_line) = std::str::from_utf8(&buf) else {
            tracing::debug!("invalid UTF-8 on stdio upstream stdout");
            break;
        };

        let line = raw_line.trim();
        if line.is_empty() {
            continue;
        }

        let Ok(envelope) = serde_json::from_str::<RawJsonRpcResponse<'_>>(line) else {
            tracing::debug!(
                length = line.len(),
                "ignoring non JSON-RPC line from stdio upstream"
            );
            continue;
        };
        let Some(id) = envelope.id.and_then(|raw| raw.get().parse::<u64>().ok()) else {
            tracing::debug!("ignoring stdio response without a numeric id");
            continue;
        };

        let mut session = shared.lock().await;
        if session.generation != generation {
            return;
        }
        let Some(pending) = session.pending.remove(&id) else {
            tracing::debug!(id, "no waiter for stdio response");
            continue;
        };

        let _ = pending
            .sender
            .send(Ok(Bytes::copy_from_slice(line.as_bytes())));
    }

    cleanup(
        &shared,
        generation,
        "stdio upstream closed its stdout",
        None,
    )
    .await;
}

/// Write queued newline-terminated lines to the child's stdin.
async fn writer_task(
    shared: Arc<Mutex<Session>>,
    mut stdin: ChildStdin,
    mut lines: mpsc::Receiver<OutboundWrite>,
    byte_budget: Arc<Semaphore>,
    generation: u64,
) {
    while let Some(outbound) = lines.recv().await {
        let result = async {
            stdin.write_all(outbound.line.as_bytes()).await?;
            stdin.flush().await
        }
        .await;

        drop(outbound);

        if let Err(error) = result {
            tracing::debug!(%error, "error writing to stdio upstream stdin");
            byte_budget.close();
            cleanup(&shared, generation, "stdio upstream closed its stdin", None).await;
            return;
        }
    }

    byte_budget.close();
}

/// Forward the child's stderr to the gateway log, capping each line at
/// `MAX_STDERR_LINE_BYTES` and draining excess bytes without growing memory.
async fn stderr_task(stderr: ChildStderr) {
    let mut reader = BufReader::new(stderr);
    let mut buf = Vec::new();
    let read_limit = (MAX_STDERR_LINE_BYTES as u64).saturating_add(1);

    loop {
        buf.clear();
        let bytes_read = match (&mut reader)
            .take(read_limit)
            .read_until(b'\n', &mut buf)
            .await
        {
            Ok(0) => break,
            Ok(n) => n,
            Err(error) => {
                tracing::debug!(%error, "error reading stdio upstream stderr");
                break;
            }
        };

        let mut truncated = false;
        if !buf.ends_with(b"\n") && (bytes_read as u64) >= read_limit {
            truncated = true;
            // Drain the rest of the oversized line until '\n' or EOF using
            // BufReader's fixed internal buffer with no extra heap allocation.
            loop {
                let chunk = match reader.fill_buf().await {
                    Ok([]) => break,
                    Ok(available) => available,
                    Err(error) => {
                        tracing::debug!(%error, "error draining oversized stdio stderr line");
                        return;
                    }
                };
                if let Some(pos) = chunk.iter().position(|&byte| byte == b'\n') {
                    reader.consume(pos + 1);
                    break;
                }
                let len = chunk.len();
                reader.consume(len);
            }
        }

        if buf.last() == Some(&b'\n') {
            buf.pop();
        }
        if buf.last() == Some(&b'\r') {
            buf.pop();
        }
        if buf.len() > MAX_STDERR_LINE_BYTES {
            buf.truncate(MAX_STDERR_LINE_BYTES);
            truncated = true;
        }

        let line = String::from_utf8_lossy(&buf);
        if truncated {
            tracing::warn!(
                target: "mcpgate::transport::stdio",
                max_bytes = MAX_STDERR_LINE_BYTES,
                "upstream stderr (truncated): {line}..."
            );
        } else {
            tracing::warn!(target: "mcpgate::transport::stdio", "upstream stderr: {line}");
        }
    }
}

/// Discard a dead session and fail every in-flight request.
async fn cleanup(
    shared: &Mutex<Session>,
    generation: u64,
    reason: &str,
    response_too_large_limit: Option<usize>,
) {
    let mut session = shared.lock().await;
    if session.generation != generation {
        return;
    }

    session.child.take();
    session.writer.take();
    if session.last_error.is_none() {
        session.last_error = Some(reason.to_string());
    }
    if !session.pending.is_empty() {
        tracing::debug!(
            pending = session.pending.len(),
            reason,
            "failing in-flight stdio requests"
        );
    }
    if let Some(limit) = response_too_large_limit {
        for (_, pending) in session.pending.drain() {
            let _ = pending
                .sender
                .send(Err(TransportError::ResponseTooLarge(limit)));
        }
    } else {
        session.pending.clear();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn compact_json_line_removes_structural_newlines_preserving_escaped_strings() {
        let pretty = "{\n  \"jsonrpc\": \"2.0\",\r\n  \"params\": {\"text\": \"line1\\nline2\"}\n}"
            .to_string();
        let compacted = compact_json_line(pretty);
        assert!(!compacted.contains('\n'));
        assert!(!compacted.contains('\r'));
        let parsed: serde_json::Value = serde_json::from_str(&compacted).unwrap();
        assert_eq!(parsed["params"]["text"], "line1\nline2");
    }

    #[test]
    fn rewrite_response_id_preserves_raw_result_without_dom_reordering() {
        // Unsorted keys and trailing zero formatting prove `result` was not round-tripped through Value.
        let raw = Bytes::from_static(
            br#"{"jsonrpc":"2.0","id":99,"result":{"z_key":1.00,"a_key":true}}"#,
        );
        let original_id = RawValue::from_string("\"caller-42\"".to_string()).unwrap();
        let rewritten = rewrite_response_id(raw, 99, &original_id).unwrap();
        let text = std::str::from_utf8(&rewritten).unwrap();
        assert_eq!(
            text,
            r#"{"jsonrpc":"2.0","id":"caller-42","result":{"z_key":1.00,"a_key":true}}"#
        );
    }

    #[tokio::test]
    async fn unavailable_command_reports_unavailable() {
        let transport = StdioTransport::new(
            "definitely-not-a-real-mcpgate-command",
            Vec::new(),
            BTreeMap::new(),
            1_000,
        );

        let error = transport
            .send(JsonRpcRequest::new(1, "tools/list"))
            .await
            .unwrap_err();
        assert!(matches!(error, TransportError::Unavailable(_)));

        let error = transport.health_check().await.unwrap_err();
        assert!(matches!(error, TransportError::Unavailable(_)));
    }

    #[tokio::test]
    async fn stalled_child_rejects_excess_notifications_by_count_without_respawn() {
        let transport =
            StdioTransport::new("/bin/sleep", vec!["60".to_string()], BTreeMap::new(), 5_000);

        // 4 KiB payload: fills the ~64 KiB OS pipe buffer in ~16 writes and then
        // fills the 64-slot bounded channel well before hitting the 8 MiB byte budget.
        let pad = "A".repeat(4 * 1024);
        let mut initial_pid = None;
        let mut succeeded = 0usize;
        let mut rejected = 0usize;

        for _ in 0..(MAX_PENDING_WRITES + 48) {
            let req = JsonRpcRequest::notification("notifications/ping")
                .with_params(json!({ "pad": pad }));
            match transport.send(req).await {
                Ok(_) => {
                    succeeded += 1;
                    if initial_pid.is_none() {
                        let session = transport.session.lock().await;
                        initial_pid = session.child.as_ref().and_then(Child::id);
                    }
                }
                Err(TransportError::Unavailable(_)) => {
                    rejected += 1;
                }
                Err(other) => panic!("expected Unavailable on backpressure, got: {other:?}"),
            }
        }

        assert!(succeeded > 0, "some notifications should queue initially");
        assert!(
            rejected > 0,
            "excess notifications must fail fast with Unavailable once queue is full"
        );

        // The live child must not have been killed or respawned due to backpressure.
        let session = transport.session.lock().await;
        let current_pid = session.child.as_ref().and_then(Child::id);
        assert_eq!(current_pid, initial_pid);
        assert_eq!(session.generation, 1);
        assert!(session.pending.is_empty());
    }

    #[tokio::test]
    async fn stalled_child_rejects_excess_large_notifications_by_byte_budget() {
        let transport =
            StdioTransport::new("/bin/sleep", vec!["60".to_string()], BTreeMap::new(), 5_000);

        // 512 KiB payload: 64 messages would be 32 MiB, exceeding MAX_PENDING_WRITE_BYTES (8 MiB)
        // well before hitting MAX_PENDING_WRITES (64).
        let pad = "A".repeat(512 * 1024);
        let mut succeeded = 0usize;
        let mut rejected = 0usize;

        for _ in 0..32 {
            let req = JsonRpcRequest::notification("notifications/ping")
                .with_params(json!({ "pad": pad }));
            match transport.send(req).await {
                Ok(_) => succeeded += 1,
                Err(TransportError::Unavailable(_)) => rejected += 1,
                Err(other) => panic!("expected Unavailable on byte budget limit, got: {other:?}"),
            }
        }

        assert!(succeeded > 0);
        assert!(
            succeeded <= 20,
            "byte budget should bound queued 512 KiB notifications (succeeded={succeeded})"
        );
        assert!(rejected > 0, "excess large notifications must be rejected");
    }

    #[tokio::test]
    async fn stalled_child_cleans_up_pending_entry_when_dispatch_backpressures() {
        let transport =
            StdioTransport::new("/bin/sleep", vec!["60".to_string()], BTreeMap::new(), 5_000);

        // Fill the byte budget with large notifications first.
        let pad = "B".repeat(512 * 1024);
        for _ in 0..24 {
            let _ = transport
                .send(
                    JsonRpcRequest::notification("notifications/ping")
                        .with_params(json!({ "pad": pad })),
                )
                .await;
        }

        // Now send a normal request with an id; it should fail with Unavailable and
        // must not leak an entry in `session.pending`.
        let err = transport
            .send(JsonRpcRequest::new(99, "tools/list").with_params(json!({ "pad": pad })))
            .await
            .unwrap_err();
        assert!(matches!(err, TransportError::Unavailable(_)));

        let session = transport.session.lock().await;
        assert!(
            session.pending.is_empty(),
            "failed dispatch must remove its pending waiter"
        );
    }

    #[tokio::test]
    async fn responsive_child_handles_concurrent_requests_and_notifications() {
        let script = r#"
import json, sys
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    if req.get("id") is None:
        continue
    sys.stdout.write(json.dumps({
        "jsonrpc": "2.0",
        "id": req["id"],
        "result": {"echo": req["method"]},
    }) + "\n")
    sys.stdout.flush()
"#;
        let transport = Arc::new(StdioTransport::new(
            "python3",
            vec!["-c".to_string(), script.to_string()],
            BTreeMap::new(),
            5_000,
        ));

        let mut handles = Vec::new();
        for i in 0..32u64 {
            let t = Arc::clone(&transport);
            handles.push(tokio::spawn(async move {
                // Mix notifications and requests concurrently.
                t.send(JsonRpcRequest::notification("notifications/ping"))
                    .await
                    .expect("notification succeeds");
                let resp = t
                    .send(JsonRpcRequest::new(i, format!("method/{i}")))
                    .await
                    .expect("request succeeds");
                assert_eq!(resp.id, Some(json!(i)));
                assert_eq!(resp.result, Some(json!({"echo": format!("method/{i}")})));
            }));
        }

        for handle in handles {
            handle.await.expect("task completed");
        }
    }

    #[tokio::test]
    async fn enqueue_line_returns_exact_framed_payload_when_closed() {
        let payload = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n";

        // 1. Receiver already dropped -> sender.is_closed() branch.
        let (queue, receiver) = WriteQueue::new(4, MAX_PENDING_WRITE_BYTES);
        drop(receiver);
        let err = queue
            .enqueue_line(payload.to_string(), Duration::from_millis(50))
            .await
            .unwrap_err();
        match err {
            EnqueueError::Closed(returned) => assert_eq!(returned, payload),
            EnqueueError::Full(reason) => panic!("expected Closed, got Full({reason})"),
        }

        // 2. Byte budget closed while receiver is still alive -> semaphore closed branch.
        let (queue, _receiver) = WriteQueue::new(4, MAX_PENDING_WRITE_BYTES);
        queue.byte_budget.close();
        let err = queue
            .enqueue_line(payload.to_string(), Duration::from_millis(50))
            .await
            .unwrap_err();
        match err {
            EnqueueError::Closed(returned) => assert_eq!(returned, payload),
            EnqueueError::Full(reason) => panic!("expected Closed, got Full({reason})"),
        }

        // 3. Queue full and receiver dropped while send is waiting -> sender.send Err branch.
        let (queue, receiver) = WriteQueue::new(1, MAX_PENDING_WRITE_BYTES);
        queue
            .enqueue_line(
                "{\"jsonrpc\":\"2.0\",\"method\":\"fill\"}\n".to_string(),
                Duration::from_millis(50),
            )
            .await
            .unwrap();
        let queue_clone = queue.clone();
        let send_task = tokio::spawn(async move {
            queue_clone
                .enqueue_line(payload.to_string(), Duration::from_secs(1))
                .await
        });
        tokio::task::yield_now().await;
        drop(receiver);
        let err = send_task.await.unwrap().unwrap_err();
        match err {
            EnqueueError::Closed(returned) => assert_eq!(returned, payload),
            EnqueueError::Full(reason) => panic!("expected Closed, got Full({reason})"),
        }
    }

    #[tokio::test]
    async fn enqueue_line_byte_budget_counts_framed_newline_accurately() {
        let (queue, mut receiver) = WriteQueue::new(2, MAX_PENDING_WRITE_BYTES);

        // Exactly MAX_PENDING_WRITE_BYTES including the trailing '\n' is accepted.
        let mut exact = "a".repeat(MAX_PENDING_WRITE_BYTES - 1);
        exact.push('\n');
        assert_eq!(exact.len(), MAX_PENDING_WRITE_BYTES);
        queue
            .enqueue_line(exact, Duration::from_millis(50))
            .await
            .expect("exact byte limit including trailing newline must be accepted");

        // Drop the queued item so permits are released before testing +1 byte.
        let received = receiver.recv().await.expect("queued item");
        assert_eq!(received.line.len(), MAX_PENDING_WRITE_BYTES);
        assert!(received.line.ends_with('\n'));
        drop(received);

        // One byte over MAX_PENDING_WRITE_BYTES including the trailing '\n' is rejected.
        let mut over = "a".repeat(MAX_PENDING_WRITE_BYTES);
        over.push('\n');
        assert_eq!(over.len(), MAX_PENDING_WRITE_BYTES + 1);
        let err = queue
            .enqueue_line(over, Duration::from_millis(50))
            .await
            .unwrap_err();
        assert!(
            matches!(err, EnqueueError::Full(_)),
            "expected Full for MAX_PENDING_WRITE_BYTES + 1, got {err:?}"
        );
    }

    #[tokio::test]
    async fn crash_retry_sends_single_trailing_newline() {
        // The child reads raw bytes from stdin, verifies each JSON-RPC line ends with
        // exactly one '\n' (no extra blank lines / doubled newlines), and echoes the
        // raw line length and newline count back in the response.
        let script = r#"
import json, sys
for raw in sys.stdin.buffer:
    assert raw.endswith(b"\n"), f"missing newline: {raw!r}"
    assert not raw.endswith(b"\n\n"), f"doubled newline: {raw!r}"
    text = raw[:-1].decode("utf-8")
    assert "\n" not in text and "\r" not in text, f"embedded newline: {text!r}"
    req = json.loads(text)
    if req.get("id") is None:
        continue
    sys.stdout.write(json.dumps({
        "jsonrpc": "2.0",
        "id": req["id"],
        "result": {"method": req["method"], "newlines": raw.count(b"\n")},
    }) + "\n")
    sys.stdout.flush()
"#;
        let transport = StdioTransport::new(
            "python3",
            vec!["-c".to_string(), script.to_string()],
            BTreeMap::new(),
            5_000,
        );

        // Seed a closed writer with a dummy child so attempt 0 hits EnqueueError::Closed
        // and attempt 1 retries the exact returned framed String against a fresh child.
        let (closed_writer, receiver) = WriteQueue::new(1, MAX_PENDING_WRITE_BYTES);
        drop(receiver);
        let dummy_child = Command::new("true")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .expect("spawn dummy child");
        {
            let mut session = transport.session.lock().await;
            session.child = Some(dummy_child);
            session.writer = Some(closed_writer);
            session.generation = 1;
        }

        // Dispatch path retry (request with id).
        let resp = transport
            .send(JsonRpcRequest::new(42, "tools/list"))
            .await
            .expect("dispatch retry should succeed against freshly spawned child");
        assert_eq!(resp.id, Some(json!(42)));
        assert_eq!(
            resp.result,
            Some(json!({"method": "tools/list", "newlines": 1}))
        );

        // Enqueue path retry (notification without id) followed by a request to ensure
        // the child received the notification cleanly with a single newline.
        let (closed_writer2, receiver2) = WriteQueue::new(1, MAX_PENDING_WRITE_BYTES);
        drop(receiver2);
        {
            let mut session = transport.session.lock().await;
            session.writer = Some(closed_writer2);
        }
        transport
            .send(JsonRpcRequest::notification("notifications/initialized"))
            .await
            .expect("enqueue retry should succeed against freshly spawned child");
        let resp2 = transport
            .send(JsonRpcRequest::new(43, "tools/call"))
            .await
            .expect("subsequent request after retried notification should succeed");
        assert_eq!(resp2.id, Some(json!(43)));
        assert_eq!(
            resp2.result,
            Some(json!({"method": "tools/call", "newlines": 1}))
        );
    }
}
