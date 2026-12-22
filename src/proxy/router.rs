//! Axum router implementing the gateway HTTP surface.

use std::sync::Arc;
use std::time::Instant;

use axum::body::Bytes;
use axum::extract::{Path, Request, State};
use axum::http::{
    HeaderMap, HeaderValue, Method, StatusCode,
    header::{CONTENT_TYPE, WWW_AUTHENTICATE},
};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde_json::{Value, json};

use crate::auth::{AuthError, Principal};
use crate::policy::{
    self, INVALID_PARAMS_CODE, TOOL_NOT_PERMITTED_CODE, TOOL_NOT_PERMITTED_MESSAGE,
};
use crate::proxy::meta::{self, CALL_TOOL, MCP_ROUTE_NAME, SEARCH_TOOLS};
use crate::proxy::{AuditEvent, ProxyState, RequestSecurityPolicy, admin};
use crate::transport::{
    JsonRpcRequest, JsonRpcResponse, RawJsonRpcRequest, RawJsonRpcResponse, TransportError,
};

/// Protocol version answered when the client does not name one.
const PROTOCOL_VERSION: &str = "2025-06-18";

const METHOD_NOT_FOUND_CODE: i64 = -32601;

/// Build the gateway router.
pub fn build_router(state: Arc<ProxyState>) -> Router {
    let mut router = Router::new()
        .route("/healthz", get(healthz))
        .route(
            "/.well-known/oauth-protected-resource",
            get(protected_resource_metadata),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(authorization_server_metadata),
        )
        .route("/mcp", post(mcp_request))
        .route("/{route}", post(proxy_request));

    // Built-in OAuth 2.1 endpoints are only mounted in `builtin_oauth` mode.
    if state.auth.builtin_oauth().is_some() {
        router = router.merge(crate::auth::builtin_oauth::routes());
    }

    // Without an admin token the admin paths are not registered at all, so
    // every `/admin/*` request falls through to the router's 404.
    if state.admin_auth.is_some() {
        router = router.merge(admin::routes());
    }

    router
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            validate_host_and_origin,
        ))
        .with_state(state)
}

async fn validate_host_and_origin(
    State(state): State<Arc<ProxyState>>,
    request: Request,
    next: Next,
) -> Response {
    let started = Instant::now();
    let latency_ms = || started.elapsed().as_millis() as u64;

    let parsed_host = match state
        .security
        .validate_host(request.headers(), request.uri())
    {
        Ok(host) => host,
        Err(rejection) => {
            emit_security_rejection(&request, rejection.status, latency_ms());
            return error_response(rejection.status, -32000, rejection.message);
        }
    };

    if let Err(rejection) = state
        .security
        .validate_origin(request.headers(), &parsed_host)
    {
        emit_security_rejection(&request, rejection.status, latency_ms());
        return error_response(rejection.status, -32000, rejection.message);
    }

    next.run(request).await
}

fn emit_security_rejection(request: &Request, status: StatusCode, latency_ms: u64) {
    if let Some(route_name) = proxy_route_name(request) {
        AuditEvent::new(route_name, "unauthenticated", "")
            .with_decision("deny")
            .with_status(status.as_u16())
            .with_latency_ms(latency_ms)
            .emit();
    }
}

fn proxy_route_name(request: &Request) -> Option<String> {
    if request.method() != Method::POST {
        return None;
    }
    let trimmed = request.uri().path().trim_start_matches('/');
    if trimmed.is_empty() || trimmed.contains('/') {
        return None;
    }
    Some(trimmed.to_string())
}

/// Run the content-type and authentication checks shared by every POST endpoint.
async fn admit(
    state: &ProxyState,
    headers: &HeaderMap,
    route_name: &str,
    started: Instant,
) -> Result<Principal, Response> {
    let latency_ms = || started.elapsed().as_millis() as u64;

    if let Err(rejection) = RequestSecurityPolicy::validate_content_type(headers) {
        AuditEvent::new(route_name, "unauthenticated", "")
            .with_decision("deny")
            .with_status(rejection.status.as_u16())
            .with_latency_ms(latency_ms())
            .emit();
        return Err(error_response(rejection.status, -32000, rejection.message));
    }

    state.auth.authenticate(headers).await.map_err(|error| {
        let status = match &error {
            AuthError::MissingCredentials | AuthError::InvalidCredentials(_) => {
                StatusCode::UNAUTHORIZED
            }
            AuthError::Forbidden(_) => StatusCode::FORBIDDEN,
            AuthError::Backend(_) => StatusCode::INTERNAL_SERVER_ERROR,
        };

        AuditEvent::new(route_name, "unauthenticated", "")
            .with_decision("deny")
            .with_status(status.as_u16())
            .with_latency_ms(latency_ms())
            .emit();

        auth_error_response(state, status, error)
    })
}

async fn proxy_request(
    State(state): State<Arc<ProxyState>>,
    Path(route_name): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let started = Instant::now();
    let latency_ms = || started.elapsed().as_millis() as u64;

    let principal = match admit(&state, &headers, &route_name, started).await {
        Ok(principal) => principal,
        Err(response) => return response,
    };

    let Some(route) = state.route(&route_name).await else {
        AuditEvent::new(route_name, principal.subject, "")
            .with_decision("deny")
            .with_status(StatusCode::NOT_FOUND.as_u16())
            .with_latency_ms(latency_ms())
            .emit();
        return error_response(StatusCode::NOT_FOUND, -32001, "unknown route");
    };

    let (method, tool_name) = {
        let request: RawJsonRpcRequest<'_> = match serde_json::from_slice(&body) {
            Ok(request) => request,
            Err(error) => {
                AuditEvent::new(route_name, principal.subject, "")
                    .with_decision("deny")
                    .with_status(StatusCode::BAD_REQUEST.as_u16())
                    .with_latency_ms(latency_ms())
                    .emit();
                return error_response(
                    StatusCode::BAD_REQUEST,
                    -32700,
                    &format!("invalid JSON-RPC request: {error}"),
                );
            }
        };

        let check = policy::check_raw_request(&request, route.policy.as_ref());
        let method = request.method.into_owned();
        let tool_name = match check {
            Ok(tool_name) => tool_name,
            Err((denied_tool, policy_error)) => {
                AuditEvent::new(route_name, principal.subject, method)
                    .with_tool_name(denied_tool)
                    .with_decision("deny")
                    .with_status(StatusCode::OK.as_u16())
                    .with_latency_ms(latency_ms())
                    .emit();
                return Json(*policy_error).into_response();
            }
        };

        (method, tool_name)
    };

    let raw_response = match route.transport.send_raw(body).await {
        Ok(response) => response,
        Err(error) => {
            let (status, message) = transport_error(&error);
            AuditEvent::new(route_name, principal.subject, method)
                .with_tool_name(tool_name)
                .with_decision("allow")
                .with_status(status.as_u16())
                .with_latency_ms(latency_ms())
                .emit();
            return error_response(status, -32000, &message);
        }
    };

    let http_response = if method == "tools/list" {
        let is_error = serde_json::from_slice::<RawJsonRpcResponse<'_>>(&raw_response)
            .is_ok_and(|envelope| envelope.error.is_some());
        if is_error {
            raw_json_response(raw_response)
        } else {
            match serde_json::from_slice::<JsonRpcResponse>(&raw_response) {
                Ok(response) => {
                    let filtered =
                        policy::filter_response(&method, response, route.policy.as_ref());
                    Json(filtered).into_response()
                }
                Err(error) => {
                    let message = format!("invalid upstream response: {error}");
                    AuditEvent::new(route_name, principal.subject, method)
                        .with_tool_name(tool_name)
                        .with_decision("allow")
                        .with_status(StatusCode::BAD_GATEWAY.as_u16())
                        .with_latency_ms(latency_ms())
                        .emit();
                    return error_response(StatusCode::BAD_GATEWAY, -32000, &message);
                }
            }
        }
    } else {
        raw_json_response(raw_response)
    };

    AuditEvent::new(route_name, principal.subject, method)
        .with_tool_name(tool_name)
        .with_status(StatusCode::OK.as_u16())
        .with_latency_ms(latency_ms())
        .emit();

    http_response
}

/// Serve `POST /mcp`, the single connector whose methods the gateway answers itself.
async fn mcp_request(
    State(state): State<Arc<ProxyState>>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let started = Instant::now();

    let principal = match admit(&state, &headers, MCP_ROUTE_NAME, started).await {
        Ok(principal) => principal,
        Err(response) => return response,
    };

    let request: JsonRpcRequest = match serde_json::from_slice(&body) {
        Ok(request) => request,
        Err(error) => {
            AuditEvent::new(MCP_ROUTE_NAME, principal.subject, "")
                .with_decision("deny")
                .with_status(StatusCode::BAD_REQUEST.as_u16())
                .with_latency_ms(elapsed_ms(started))
                .emit();
            return error_response(
                StatusCode::BAD_REQUEST,
                -32700,
                &format!("invalid JSON-RPC request: {error}"),
            );
        }
    };

    // Notifications carry no id and receive no JSON-RPC reply.
    let Some(id) = request.id.clone() else {
        AuditEvent::new(MCP_ROUTE_NAME, principal.subject, request.method)
            .with_status(StatusCode::ACCEPTED.as_u16())
            .with_latency_ms(elapsed_ms(started))
            .emit();
        return StatusCode::ACCEPTED.into_response();
    };

    let response = match request.method.as_str() {
        "initialize" => JsonRpcResponse::success(Some(id), initialize_result(&request)),
        "ping" => JsonRpcResponse::success(Some(id), json!({})),
        "tools/list" => {
            state.ensure_tools_loaded().await;
            JsonRpcResponse::success(Some(id), json!({"tools": meta::tool_definitions()}))
        }
        "tools/call" => {
            return call_meta_tool(&state, id, &request, principal.subject, started).await;
        }
        _ => JsonRpcResponse::error(Some(id), METHOD_NOT_FOUND_CODE, "method not found"),
    };

    AuditEvent::new(MCP_ROUTE_NAME, principal.subject, request.method)
        .with_status(StatusCode::OK.as_u16())
        .with_latency_ms(elapsed_ms(started))
        .emit();

    Json(response).into_response()
}

/// Answer `initialize`, echoing the client's protocol version.
fn initialize_result(request: &JsonRpcRequest) -> Value {
    let protocol_version = request
        .params
        .as_ref()
        .and_then(|params| params.get("protocolVersion"))
        .and_then(Value::as_str)
        .unwrap_or(PROTOCOL_VERSION);
    json!({
        "protocolVersion": protocol_version,
        "capabilities": {"tools": {}},
        "serverInfo": {"name": "mcpgate", "version": env!("CARGO_PKG_VERSION")},
    })
}

/// Dispatch `tools/call` to one of the two meta tools.
async fn call_meta_tool(
    state: &ProxyState,
    id: Value,
    request: &JsonRpcRequest,
    subject: String,
    started: Instant,
) -> Response {
    state.ensure_tools_loaded().await;

    let params = request.params.as_ref().and_then(Value::as_object);
    let name = params
        .and_then(|params| params.get("name"))
        .and_then(Value::as_str);
    let arguments = params
        .and_then(|params| params.get("arguments"))
        .cloned()
        .unwrap_or_else(|| json!({}));

    let response = match name {
        Some(SEARCH_TOOLS) => {
            let registry = state.tool_registry.read().await;
            rpc_result(
                id,
                meta::search_tools(&registry, &arguments).map(meta::tool_result),
            )
        }
        Some(CALL_TOOL) => return call_tool(state, id, &arguments, subject, started).await,
        Some(_) => JsonRpcResponse::error(Some(id), INVALID_PARAMS_CODE, "unknown meta tool"),
        None => JsonRpcResponse::error(
            Some(id),
            INVALID_PARAMS_CODE,
            "tools/call requires a string `name`",
        ),
    };

    AuditEvent::new(MCP_ROUTE_NAME, subject, "tools/call")
        .with_tool_name(name.map(str::to_string))
        .with_status(StatusCode::OK.as_u16())
        .with_latency_ms(elapsed_ms(started))
        .emit();

    Json(response).into_response()
}

/// Forward `call_tool` to the owning route after the policy and catalog checks.
async fn call_tool(
    state: &ProxyState,
    id: Value,
    arguments: &Value,
    subject: String,
    started: Instant,
) -> Response {
    let meta::CallTarget {
        qualified,
        service,
        tool,
        arguments,
    } = match meta::parse_call_tool(arguments) {
        Ok(target) => target,
        Err(message) => return Json(rpc_result(id, Err(message))).into_response(),
    };

    let Some(route) = state.route(&service).await else {
        emit_call_audit(&service, subject, &tool, "deny", StatusCode::OK, started);
        return Json(rpc_result(id, Err("unknown service in `tool_name`"))).into_response();
    };

    // Checked again here, not only at catalog load, so a denied tool never reaches the upstream.
    if !route.policy.is_allowed(&tool) {
        emit_call_audit(&service, subject, &tool, "deny", StatusCode::OK, started);
        return Json(JsonRpcResponse::error(
            Some(id),
            TOOL_NOT_PERMITTED_CODE,
            TOOL_NOT_PERMITTED_MESSAGE,
        ))
        .into_response();
    }

    if !state.tool_registry.read().await.contains(&qualified) {
        emit_call_audit(&service, subject, &tool, "deny", StatusCode::OK, started);
        return Json(rpc_result(id, Err("unknown tool"))).into_response();
    }

    let forwarded = JsonRpcRequest::new(id.clone(), "tools/call")
        .with_params(json!({"name": tool, "arguments": arguments}));
    match route.transport.send(forwarded).await {
        Ok(response) => {
            emit_call_audit(&service, subject, &tool, "allow", StatusCode::OK, started);
            Json(response).into_response()
        }
        Err(error) => {
            let (status, message) = transport_error(&error);
            emit_call_audit(&service, subject, &tool, "allow", status, started);
            (
                status,
                Json(JsonRpcResponse::error(Some(id), -32000, message)),
            )
                .into_response()
        }
    }
}

/// Audit one `call_tool` decision against the route that owns the tool.
fn emit_call_audit(
    route: &str,
    subject: String,
    tool: &str,
    decision: &'static str,
    status: StatusCode,
    started: Instant,
) {
    AuditEvent::new(route, subject, "tools/call")
        .with_tool_name(Some(tool.to_string()))
        .with_decision(decision)
        .with_status(status.as_u16())
        .with_latency_ms(elapsed_ms(started))
        .emit();
}

/// Build a JSON-RPC reply, mapping a meta tool's argument error to `-32602`.
fn rpc_result(id: Value, result: Result<Value, &'static str>) -> JsonRpcResponse {
    match result {
        Ok(value) => JsonRpcResponse::success(Some(id), value),
        Err(message) => JsonRpcResponse::error(Some(id), INVALID_PARAMS_CODE, message),
    }
}

fn elapsed_ms(started: Instant) -> u64 {
    started.elapsed().as_millis() as u64
}

async fn healthz(State(state): State<Arc<ProxyState>>, headers: HeaderMap) -> Response {
    let authenticated = state.auth.authenticate(&headers).await.is_ok();
    let snapshot = state.health_snapshot().await;

    let status = if snapshot.all_healthy {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    let overall = if snapshot.all_healthy {
        "ok"
    } else {
        "degraded"
    };

    let body = if authenticated {
        let routes: serde_json::Map<String, serde_json::Value> = snapshot
            .routes
            .into_iter()
            .map(|(name, route)| {
                (
                    name,
                    json!({
                        "healthy": route.healthy,
                        "optional": route.optional,
                        "status": route.status,
                        "error": route.error,
                    }),
                )
            })
            .collect();
        json!({
            "status": overall,
            "routes": routes,
        })
    } else {
        json!({
            "status": overall,
        })
    };

    (status, Json(body)).into_response()
}

/// Serve OAuth 2.0 protected resource metadata (RFC 9728) without auth.
async fn protected_resource_metadata(State(state): State<Arc<ProxyState>>) -> Response {
    match state.auth.protected_resource_metadata() {
        Some(metadata) => Json(metadata).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// Serve OAuth 2.0 authorization server metadata (RFC 8414) without auth.
async fn authorization_server_metadata(State(state): State<Arc<ProxyState>>) -> Response {
    match state.auth.authorization_server_metadata() {
        Some(metadata) => Json(metadata).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

fn raw_json_response(body: Bytes) -> Response {
    (
        StatusCode::OK,
        [(CONTENT_TYPE, HeaderValue::from_static("application/json"))],
        body,
    )
        .into_response()
}

fn auth_error_response(state: &ProxyState, status: StatusCode, error: AuthError) -> Response {
    let mut response = (
        status,
        Json(JsonRpcResponse::error(None, -32001, error.to_string())),
    )
        .into_response();

    if status == StatusCode::UNAUTHORIZED {
        let header = HeaderValue::from_str(&state.auth.www_authenticate_header())
            .unwrap_or_else(|_| HeaderValue::from_static("Bearer"));
        response.headers_mut().insert(WWW_AUTHENTICATE, header);
    }

    response
}

fn error_response(status: StatusCode, code: i64, message: &str) -> Response {
    (status, Json(JsonRpcResponse::error(None, code, message))).into_response()
}

fn transport_error(error: &TransportError) -> (StatusCode, String) {
    match error {
        TransportError::Timeout(ms) => (
            StatusCode::GATEWAY_TIMEOUT,
            format!("upstream timed out after {ms} ms"),
        ),
        TransportError::Unavailable(message) => (
            StatusCode::SERVICE_UNAVAILABLE,
            format!("upstream unavailable: {message}"),
        ),
        TransportError::NotConnected => (
            StatusCode::SERVICE_UNAVAILABLE,
            "upstream is not connected".to_string(),
        ),
        TransportError::Protocol(message) => (
            StatusCode::BAD_GATEWAY,
            format!("invalid upstream response: {message}"),
        ),
        TransportError::Io(message) => (
            StatusCode::BAD_GATEWAY,
            format!("upstream I/O error: {message}"),
        ),
        TransportError::ResponseTooLarge(limit) => (
            StatusCode::BAD_GATEWAY,
            format!("upstream response exceeded limit of {limit} bytes"),
        ),
        TransportError::Upstream(message) => (
            StatusCode::BAD_GATEWAY,
            format!("upstream error: {message}"),
        ),
    }
}
