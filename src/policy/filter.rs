//! Policy helpers used by the proxy request pipeline.

use std::borrow::Cow;

use serde::Deserialize;
use serde_json::Value;
use serde_json::value::RawValue;

use super::ToolPolicy;
use crate::transport::{JsonRpcRequest, JsonRpcResponse, RawJsonRpcRequest};

/// JSON-RPC error code returned when a tool is blocked by policy.
pub const TOOL_NOT_PERMITTED_CODE: i64 = -32003;

/// Message returned when a tool is blocked by policy.
pub const TOOL_NOT_PERMITTED_MESSAGE: &str = "Tool not permitted by gateway policy";

/// JSON-RPC error code returned when a `tools/call` request has invalid parameters.
pub const INVALID_PARAMS_CODE: i64 = -32602;

/// Message returned when a `tools/call` request lacks an object `params` with a string `name`.
pub const INVALID_TOOL_CALL_PARAMS_MESSAGE: &str =
    "Invalid params: tools/call requires an object params with a string \"name\"";

/// Enforce a route's policy against an incoming JSON-RPC request.
///
/// Only `tools/call` requests are inspected. A `tools/call` request must supply
/// a JSON object `params` containing a string `name` field; otherwise it fails
/// closed with [`INVALID_PARAMS_CODE`] (`-32602`). When the requested tool is
/// permitted the tool name is returned. When it is denied, an error response
/// with code [`TOOL_NOT_PERMITTED_CODE`] is returned and the request must not be
/// forwarded upstream.
// A full JSON-RPC response is returned on denial so the router can forward it
// verbatim; it is boxed to keep the `Result` small.
pub fn check_request(
    request: &JsonRpcRequest,
    policy: &dyn ToolPolicy,
) -> Result<Option<String>, Box<JsonRpcResponse>> {
    if request.method != "tools/call" {
        return Ok(None);
    }

    let Some(tool_name) = request
        .params
        .as_ref()
        .and_then(Value::as_object)
        .and_then(|params| params.get("name"))
        .and_then(Value::as_str)
    else {
        return Err(Box::new(JsonRpcResponse::error(
            request.id.clone(),
            INVALID_PARAMS_CODE,
            INVALID_TOOL_CALL_PARAMS_MESSAGE,
        )));
    };

    if policy.is_allowed(tool_name) {
        Ok(Some(tool_name.to_string()))
    } else {
        Err(Box::new(JsonRpcResponse::error(
            request.id.clone(),
            TOOL_NOT_PERMITTED_CODE,
            TOOL_NOT_PERMITTED_MESSAGE,
        )))
    }
}

/// Extract only the `"name"` string field from a `tools/call` JSON object
/// `params` without parsing `arguments` into a `serde_json::Value` DOM tree.
///
/// Uses a map-only `serde::de::Visitor` so non-object `params` (including JSON
/// arrays) and duplicate `"name"` keys fail closed.
fn extract_raw_tool_name(params: Option<&RawValue>) -> Option<String> {
    struct ToolCallParamsVisitor;

    impl<'de> serde::de::Visitor<'de> for ToolCallParamsVisitor {
        type Value = Option<String>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("a JSON object with a string `name` field")
        }

        fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
        where
            A: serde::de::MapAccess<'de>,
        {
            let mut name: Option<String> = None;
            while let Some(key) = map.next_key::<Cow<'de, str>>()? {
                if key == "name" {
                    if name.is_some() {
                        return Err(serde::de::Error::duplicate_field("name"));
                    }
                    let value: Cow<'de, str> = map.next_value()?;
                    name = Some(value.into_owned());
                } else {
                    let _ = map.next_value::<serde::de::IgnoredAny>()?;
                }
            }
            Ok(name)
        }
    }

    struct ToolCallParams(Option<String>);

    impl<'de> Deserialize<'de> for ToolCallParams {
        fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
        where
            D: serde::Deserializer<'de>,
        {
            deserializer
                .deserialize_map(ToolCallParamsVisitor)
                .map(ToolCallParams)
        }
    }

    let raw = params?;
    serde_json::from_str::<ToolCallParams>(raw.get())
        .ok()
        .and_then(|parsed| parsed.0)
}

/// Enforce a route's policy against a raw JSON-RPC request envelope without
/// building a `serde_json::Value` DOM tree for `params.arguments`.
///
/// On denial, returns `(tool_name, error_response)` so the caller can include
/// `tool_name` in audit logs without re-parsing `params`.
pub(crate) fn check_raw_request(
    request: &RawJsonRpcRequest<'_>,
    policy: &dyn ToolPolicy,
) -> Result<Option<String>, (Option<String>, Box<JsonRpcResponse>)> {
    if request.method != "tools/call" {
        return Ok(None);
    }

    let parse_id = || {
        request
            .id
            .and_then(|raw| serde_json::from_str::<Value>(raw.get()).ok())
    };

    let Some(tool_name) = extract_raw_tool_name(request.params) else {
        return Err((
            None,
            Box::new(JsonRpcResponse::error(
                parse_id(),
                INVALID_PARAMS_CODE,
                INVALID_TOOL_CALL_PARAMS_MESSAGE,
            )),
        ));
    };

    if policy.is_allowed(&tool_name) {
        Ok(Some(tool_name))
    } else {
        Err((
            Some(tool_name),
            Box::new(JsonRpcResponse::error(
                parse_id(),
                TOOL_NOT_PERMITTED_CODE,
                TOOL_NOT_PERMITTED_MESSAGE,
            )),
        ))
    }
}

/// Apply response filtering for `method` before returning it to the client.
///
/// `tools/list` results are reduced to the tools permitted by `policy`.
pub fn filter_response(
    method: &str,
    mut response: JsonRpcResponse,
    policy: &dyn ToolPolicy,
) -> JsonRpcResponse {
    if method != "tools/list" || response.is_error() {
        return response;
    }

    if let Some(result) = response.result.as_mut()
        && let Some(tools) = result.get_mut("tools").and_then(Value::as_array_mut)
    {
        let kept = policy.filter_tools_list(std::mem::take(tools));
        *tools = kept;
    }

    response
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::GlobToolPolicy;
    use serde_json::json;

    fn call(name: &str) -> JsonRpcRequest {
        JsonRpcRequest::new(1, "tools/call").with_params(json!({"name": name}))
    }

    #[test]
    fn allowed_call_returns_tool_name() {
        let policy = GlobToolPolicy::new(Some(vec!["read_*".to_string()]), Vec::new());
        assert_eq!(
            check_request(&call("read_file"), &policy).unwrap(),
            Some("read_file".to_string())
        );
    }

    #[test]
    fn denied_call_returns_policy_error() {
        let policy = GlobToolPolicy::new(Some(vec!["read_*".to_string()]), Vec::new());
        let response = check_request(&call("write_file"), &policy).unwrap_err();
        assert_eq!(response.id, Some(json!(1)));
        let error = response.error.expect("error response");
        assert_eq!(error.code, TOOL_NOT_PERMITTED_CODE);
        assert_eq!(error.message, TOOL_NOT_PERMITTED_MESSAGE);
    }

    #[test]
    fn non_call_methods_are_not_inspected() {
        let policy = GlobToolPolicy::new(Some(Vec::new()), Vec::new());
        let request = JsonRpcRequest::new(1, "tools/list");
        assert_eq!(check_request(&request, &policy).unwrap(), None);
    }

    #[test]
    fn tools_list_response_is_filtered() {
        let policy = GlobToolPolicy::new(Some(vec!["read_*".to_string()]), Vec::new());
        let response = JsonRpcResponse::success(
            Some(json!(1)),
            json!({"tools": [{"name": "read_file"}, {"name": "write_file"}]}),
        );
        let filtered = filter_response("tools/list", response, &policy);
        assert_eq!(
            filtered.result,
            Some(json!({"tools": [{"name": "read_file"}]}))
        );
    }

    #[test]
    fn denied_glob_blocks_slash_delimited_tools_in_call_and_list() {
        let policy = GlobToolPolicy::new(None, vec!["*delete*".to_string()]);

        let err_flat = check_request(&call("delete_file"), &policy).unwrap_err();
        assert_eq!(err_flat.error.unwrap().code, TOOL_NOT_PERMITTED_CODE);

        let err_slash = check_request(&call("admin/delete_file"), &policy).unwrap_err();
        assert_eq!(err_slash.error.unwrap().code, TOOL_NOT_PERMITTED_CODE);

        assert_eq!(
            check_request(&call("admin/read_file"), &policy).unwrap(),
            Some("admin/read_file".to_string())
        );

        let response = JsonRpcResponse::success(
            Some(json!(1)),
            json!({
                "tools": [
                    {"name": "read_file"},
                    {"name": "delete_file"},
                    {"name": "admin/delete_file"},
                    {"name": "a/b/c"},
                ]
            }),
        );
        let filtered = filter_response("tools/list", response, &policy);
        assert_eq!(
            filtered.result,
            Some(json!({
                "tools": [
                    {"name": "read_file"},
                    {"name": "a/b/c"},
                ]
            }))
        );
    }

    #[test]
    fn wildcard_deny_and_prefix_allow_match_slash_delimited_tools() {
        let deny_all = GlobToolPolicy::new(None, vec!["*".to_string()]);
        assert!(check_request(&call("admin/delete_file"), &deny_all).is_err());
        assert!(check_request(&call("a/b/c"), &deny_all).is_err());

        let list_resp = JsonRpcResponse::success(
            Some(json!(1)),
            json!({"tools": [{"name": "admin/delete_file"}, {"name": "a/b/c"}]}),
        );
        assert_eq!(
            filter_response("tools/list", list_resp, &deny_all).result,
            Some(json!({"tools": []}))
        );

        let allow_admin = GlobToolPolicy::new(Some(vec!["admin/*".to_string()]), Vec::new());
        assert_eq!(
            check_request(&call("admin/delete_file"), &allow_admin).unwrap(),
            Some("admin/delete_file".to_string())
        );
        assert_eq!(
            check_request(&call("admin/nested/tool"), &allow_admin).unwrap(),
            Some("admin/nested/tool".to_string())
        );
        assert!(check_request(&call("a/b/c"), &allow_admin).is_err());

        let list_resp = JsonRpcResponse::success(
            Some(json!(1)),
            json!({
                "tools": [
                    {"name": "admin/delete_file"},
                    {"name": "admin/nested/tool"},
                    {"name": "a/b/c"},
                ]
            }),
        );
        assert_eq!(
            filter_response("tools/list", list_resp, &allow_admin).result,
            Some(json!({
                "tools": [
                    {"name": "admin/delete_file"},
                    {"name": "admin/nested/tool"},
                ]
            }))
        );
    }

    #[test]
    fn malformed_tools_call_params_fail_closed() {
        let deny_all = GlobToolPolicy::new(Some(Vec::new()), vec!["blocked_tool".to_string()]);
        let allow_all = GlobToolPolicy::default();

        let malformed_requests = vec![
            JsonRpcRequest::new(10, "tools/call"),
            JsonRpcRequest::new(11, "tools/call").with_params(Value::Null),
            JsonRpcRequest::new(12, "tools/call").with_params(json!(["blocked_tool", {}])),
            JsonRpcRequest::new(13, "tools/call").with_params(json!({})),
            JsonRpcRequest::new(14, "tools/call").with_params(json!({"name": ["blocked_tool"]})),
            JsonRpcRequest::new(15, "tools/call").with_params(json!({"name": 123})),
            JsonRpcRequest::new(16, "tools/call").with_params(json!({"name": null})),
        ];

        for policy in [&deny_all, &allow_all] {
            for request in &malformed_requests {
                let response = check_request(request, policy).unwrap_err();
                assert_eq!(response.id, request.id);
                let error = response.error.expect("error response");
                assert_eq!(error.code, INVALID_PARAMS_CODE);
                assert_eq!(error.message, INVALID_TOOL_CALL_PARAMS_MESSAGE);
            }
        }
    }

    #[test]
    fn empty_string_tool_name_and_omitted_arguments_follow_policy() {
        let allow_reads = GlobToolPolicy::new(Some(vec!["read_*".to_string()]), Vec::new());

        // Empty string name is extracted as a string and evaluated against policy.
        let empty_name = JsonRpcRequest::new(20, "tools/call").with_params(json!({"name": ""}));
        let err = check_request(&empty_name, &allow_reads).unwrap_err();
        assert_eq!(
            err.error.expect("error response").code,
            TOOL_NOT_PERMITTED_CODE
        );

        // Valid string name with omitted arguments still passes when allowed.
        let no_args =
            JsonRpcRequest::new(21, "tools/call").with_params(json!({"name": "read_file"}));
        assert_eq!(
            check_request(&no_args, &allow_reads).unwrap(),
            Some("read_file".to_string())
        );
    }

    #[test]
    fn check_raw_request_matches_fail_closed_policy_semantics() {
        use crate::transport::RawJsonRpcRequest;

        let policy = GlobToolPolicy::new(Some(vec!["read_*".to_string()]), Vec::new());

        // Allowed call with large opaque arguments and escaped tool name.
        let ok_bytes = br#"{"jsonrpc":"2.0","id":"req-1","method":"tools/call","params":{"arguments":{"nested":[1,2,3]},"name":"read_file"}}"#;
        let ok_req: RawJsonRpcRequest<'_> = serde_json::from_slice(ok_bytes).unwrap();
        assert_eq!(
            check_raw_request(&ok_req, &policy).unwrap(),
            Some("read_file".to_string())
        );

        // Denied call returns tool name for audit logging and -32003 error.
        let denied_bytes =
            br#"{"jsonrpc":"2.0","id":42,"method":"tools/call","params":{"name":"write_file"}}"#;
        let denied_req: RawJsonRpcRequest<'_> = serde_json::from_slice(denied_bytes).unwrap();
        let (denied_name, err) = check_raw_request(&denied_req, &policy).unwrap_err();
        assert_eq!(denied_name.as_deref(), Some("write_file"));
        assert_eq!(err.id, Some(json!(42)));
        assert_eq!(err.error.unwrap().code, TOOL_NOT_PERMITTED_CODE);

        // Malformed params fail closed with -32602 and None tool_name.
        let malformed_cases: &[&[u8]] = &[
            br#"{"jsonrpc":"2.0","id":1,"method":"tools/call"}"#,
            br#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":null}"#,
            br#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":["read_file"]}"#,
            br#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{}}"#,
            br#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":123}}"#,
            br#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":null}}"#,
            br#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"read_file","name":"write_file"}}"#,
        ];
        for raw in malformed_cases {
            let req: RawJsonRpcRequest<'_> = serde_json::from_slice(raw).unwrap();
            let (name, err) = check_raw_request(&req, &policy).unwrap_err();
            assert_eq!(name, None);
            let rpc_err = err.error.expect("error response");
            assert_eq!(rpc_err.code, INVALID_PARAMS_CODE);
            assert_eq!(rpc_err.message, INVALID_TOOL_CALL_PARAMS_MESSAGE);
        }
    }
}
