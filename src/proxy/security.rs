//! HTTP `Host`, `Origin`, and `Content-Type` validation policy.
//!
//! Protects local and remote gateways against browser-based CSRF (CWE-352) and
//! DNS rebinding while keeping non-browser MCP clients and reverse-proxy
//! deployments working out of the box.

use std::net::IpAddr;
use std::str::FromStr;

use axum::http::header::{CONTENT_TYPE, HOST, ORIGIN};
use axum::http::uri::Authority;
use axum::http::{HeaderMap, StatusCode, Uri};

use crate::config::{ServerConfig, is_loopback_host};

/// Normalized host/port pair extracted from a `Host` header or configuration entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHost {
    /// Canonical lowercase hostname or IP string (without IPv6 brackets).
    pub host: String,
    /// Optional explicit port.
    pub port: Option<u16>,
}

/// Normalized `(scheme, host, effective_port)` tuple for `Origin` matching.
#[derive(Debug, Clone, PartialEq, Eq)]
struct NormalizedOrigin {
    scheme: String,
    host: String,
    port: u16,
}

/// Validation failure returned by [`RequestSecurityPolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rejection {
    /// HTTP status code to return (`421`, `403`, or `415`).
    pub status: StatusCode,
    /// Human-readable error message for the JSON-RPC error payload.
    pub message: &'static str,
}

impl Rejection {
    const fn new(status: StatusCode, message: &'static str) -> Self {
        Self { status, message }
    }
}

/// Policy enforcing `Host`, `Origin`, and `Content-Type` invariants on incoming
/// HTTP requests.
#[derive(Debug, Clone)]
pub struct RequestSecurityPolicy {
    allow_loopback_hosts: bool,
    allow_loopback_same_host_origin: bool,
    allowed_hosts: Vec<ParsedHost>,
    allowed_origins: Vec<NormalizedOrigin>,
}

impl Default for RequestSecurityPolicy {
    fn default() -> Self {
        Self::from_server_config(&ServerConfig::default())
    }
}

impl RequestSecurityPolicy {
    /// Derive the security policy from [`ServerConfig`].
    pub fn from_server_config(server: &ServerConfig) -> Self {
        let is_loopback = is_loopback_host(&server.host);
        let is_unspecified = is_unspecified_host(&server.host);

        let mut allowed_hosts = Vec::new();
        let mut allowed_origins = Vec::new();

        // Specific non-loopback, non-wildcard bind host (e.g. `192.168.1.10` or
        // `gateway.internal`) is allowed as a `Host` value.
        if !is_loopback
            && !is_unspecified
            && let Some(parsed) = parse_config_host(&server.host)
        {
            allowed_hosts.push(parsed);
        }

        // Derive allowed host and origin from `server.public_url`.
        if let Some(public_url) = server
            .public_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            && let Ok(url) = reqwest::Url::parse(public_url)
        {
            if let Some(host_str) = url.host_str() {
                allowed_hosts.push(ParsedHost {
                    host: normalize_host_str(host_str),
                    port: None,
                });
            }
            if let Some(origin) = origin_from_url(&url) {
                allowed_origins.push(origin);
            }
        }

        // Explicit `server.allowed_hosts` overrides.
        for entry in &server.allowed_hosts {
            if let Some(parsed) = parse_config_host(entry) {
                allowed_hosts.push(parsed);
            }
        }

        // Explicit `server.allowed_origins` overrides.
        for entry in &server.allowed_origins {
            if let Some(origin) = parse_origin(entry) {
                allowed_origins.push(origin);
            }
        }

        Self {
            allow_loopback_hosts: is_loopback || is_unspecified,
            allow_loopback_same_host_origin: is_loopback,
            allowed_hosts,
            allowed_origins,
        }
    }

    /// Validate the `Host` header (or HTTP/2 `:authority`) against the policy.
    ///
    /// Returns the parsed request host on success so [`Self::validate_origin`]
    /// can check same-host loopback origins against it.
    pub fn validate_host(&self, headers: &HeaderMap, uri: &Uri) -> Result<ParsedHost, Rejection> {
        let mut host_values = headers.get_all(HOST).iter();
        let first_host = host_values.next();
        if host_values.next().is_some() {
            return Err(Rejection::new(
                StatusCode::MISDIRECTED_REQUEST,
                "multiple Host headers are not permitted",
            ));
        }

        let parsed = match first_host {
            Some(value) => {
                let raw = value.to_str().map_err(|_| {
                    Rejection::new(StatusCode::MISDIRECTED_REQUEST, "invalid Host header")
                })?;
                let host = parse_host_header(raw).ok_or_else(|| {
                    Rejection::new(StatusCode::MISDIRECTED_REQUEST, "invalid Host header")
                })?;

                // If the request line also carried an authority (absolute-form
                // HTTP/1.1 or HTTP/2 with both `:authority` and `Host`), ensure
                // they agree.
                if let Some(authority) = uri.authority() {
                    let uri_host = parse_host_header(authority.as_str()).ok_or_else(|| {
                        Rejection::new(StatusCode::MISDIRECTED_REQUEST, "invalid request authority")
                    })?;
                    if uri_host != host {
                        return Err(Rejection::new(
                            StatusCode::MISDIRECTED_REQUEST,
                            "Host header does not match request authority",
                        ));
                    }
                }
                host
            }
            None => {
                let authority = uri.authority().ok_or_else(|| {
                    Rejection::new(StatusCode::MISDIRECTED_REQUEST, "missing Host header")
                })?;
                parse_host_header(authority.as_str()).ok_or_else(|| {
                    Rejection::new(StatusCode::MISDIRECTED_REQUEST, "invalid Host header")
                })?
            }
        };

        if self.is_host_allowed(&parsed) {
            Ok(parsed)
        } else {
            Err(Rejection::new(
                StatusCode::MISDIRECTED_REQUEST,
                "Host header is not allowed",
            ))
        }
    }

    /// Validate the `Origin` header when present.
    ///
    /// Non-browser MCP clients omit `Origin`, so a missing `Origin` header is
    /// permitted. Any present `Origin` header must match the allowed set.
    pub fn validate_origin(
        &self,
        headers: &HeaderMap,
        request_host: &ParsedHost,
    ) -> Result<(), Rejection> {
        let mut origins = headers.get_all(ORIGIN).iter();
        let Some(first_origin) = origins.next() else {
            return Ok(());
        };
        if origins.next().is_some() {
            return Err(Rejection::new(
                StatusCode::FORBIDDEN,
                "multiple Origin headers are not permitted",
            ));
        }

        let raw = first_origin
            .to_str()
            .map_err(|_| Rejection::new(StatusCode::FORBIDDEN, "invalid Origin header"))?;
        let origin = parse_origin(raw)
            .ok_or_else(|| Rejection::new(StatusCode::FORBIDDEN, "Origin header is not allowed"))?;

        if self.is_origin_allowed(&origin, request_host) {
            Ok(())
        } else {
            Err(Rejection::new(
                StatusCode::FORBIDDEN,
                "Origin header is not allowed",
            ))
        }
    }

    /// Require `Content-Type: application/json` (optionally with standard
    /// parameters such as `charset=utf-8`).
    pub fn validate_content_type(headers: &HeaderMap) -> Result<(), Rejection> {
        let mut values = headers.get_all(CONTENT_TYPE).iter();
        let Some(first) = values.next() else {
            return Err(Rejection::new(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "missing Content-Type header; expected application/json",
            ));
        };
        if values.next().is_some() {
            return Err(Rejection::new(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "multiple Content-Type headers are not permitted",
            ));
        }

        let raw = first.to_str().map_err(|_| {
            Rejection::new(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "invalid Content-Type header; expected application/json",
            )
        })?;

        if is_json_content_type(raw) {
            Ok(())
        } else {
            Err(Rejection::new(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "unsupported Content-Type; expected application/json",
            ))
        }
    }

    fn is_host_allowed(&self, candidate: &ParsedHost) -> bool {
        if self.allow_loopback_hosts && is_loopback_host(&candidate.host) {
            return true;
        }

        self.allowed_hosts.iter().any(|allowed| {
            allowed.host == candidate.host
                && match allowed.port {
                    Some(port) => candidate.port == Some(port),
                    None => true,
                }
        })
    }

    fn is_origin_allowed(&self, origin: &NormalizedOrigin, request_host: &ParsedHost) -> bool {
        if self.allowed_origins.iter().any(|allowed| allowed == origin) {
            return true;
        }

        if self.allow_loopback_same_host_origin
            && is_loopback_host(&origin.host)
            && origin.host == request_host.host
        {
            let expected_port = request_host
                .port
                .unwrap_or_else(|| default_port_for_scheme(&origin.scheme));
            return origin.port == expected_port;
        }

        false
    }
}

fn is_unspecified_host(host: &str) -> bool {
    let trimmed = host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(trimmed);
    unbracketed
        .parse::<IpAddr>()
        .map(|addr| addr.is_unspecified())
        .unwrap_or(false)
}

fn normalize_host_str(host: &str) -> String {
    let trimmed = host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(trimmed);
    if let Ok(ip) = unbracketed.parse::<IpAddr>() {
        ip.to_string()
    } else {
        unbracketed.to_ascii_lowercase()
    }
}

fn parse_host_header(raw: &str) -> Option<ParsedHost> {
    if raw.is_empty()
        || raw.contains('@')
        || raw.ends_with(':')
        || raw
            .chars()
            .any(|c| c.is_ascii_whitespace() || c.is_control())
    {
        return None;
    }

    let authority = Authority::from_str(raw).ok()?;
    let host_part = authority.host();
    if host_part.is_empty() {
        return None;
    }

    Some(ParsedHost {
        host: normalize_host_str(host_part),
        port: authority.port_u16(),
    })
}

fn parse_config_host(raw: &str) -> Option<ParsedHost> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Allow bare IPv6 addresses like `::1` in config fields.
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        return Some(ParsedHost {
            host: ip.to_string(),
            port: None,
        });
    }

    parse_host_header(trimmed)
}

fn default_port_for_scheme(scheme: &str) -> u16 {
    match scheme {
        "https" => 443,
        _ => 80,
    }
}

fn origin_from_url(url: &reqwest::Url) -> Option<NormalizedOrigin> {
    let scheme = url.scheme();
    if scheme != "http" && scheme != "https" {
        return None;
    }
    let host = normalize_host_str(url.host_str()?);
    let port = url.port_or_known_default()?;
    Some(NormalizedOrigin {
        scheme: scheme.to_string(),
        host,
        port,
    })
}

fn parse_origin(raw: &str) -> Option<NormalizedOrigin> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.eq_ignore_ascii_case("null") {
        return None;
    }
    // RFC 6454 serialized origins never contain paths, queries, fragments, or userinfo.
    let scheme_end = trimmed.find("://")?;
    let after_scheme = &trimmed[scheme_end + 3..];
    if after_scheme.contains('/')
        || after_scheme.contains('?')
        || after_scheme.contains('#')
        || after_scheme.contains('@')
    {
        return None;
    }

    let url = reqwest::Url::parse(trimmed).ok()?;
    if !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    if url.query().is_some() || url.fragment().is_some() || url.path() != "/" {
        return None;
    }
    origin_from_url(&url)
}

fn is_json_content_type(raw: &str) -> bool {
    let mut parts = raw.split(';');
    let Some(essence) = parts.next() else {
        return false;
    };
    if !essence.trim().eq_ignore_ascii_case("application/json") {
        return false;
    }
    for param in parts {
        let param = param.trim();
        let Some((key, value)) = param.split_once('=') else {
            return false;
        };
        if key.trim().is_empty() || value.trim().is_empty() {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use axum::http::HeaderValue;

    use super::*;

    fn headers_with(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (k, v) in pairs {
            map.append(
                axum::http::HeaderName::from_str(k).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        map
    }

    fn loopback_policy() -> RequestSecurityPolicy {
        RequestSecurityPolicy::from_server_config(&ServerConfig::default())
    }

    #[test]
    fn loopback_policy_accepts_loopback_hosts_with_and_without_port() {
        let policy = loopback_policy();
        let uri: Uri = "/echo".parse().unwrap();

        for host in [
            "127.0.0.1",
            "127.0.0.1:8787",
            "localhost",
            "LOCALHOST:8787",
            "[::1]",
            "[::1]:8787",
        ] {
            let headers = headers_with(&[("host", host)]);
            assert!(
                policy.validate_host(&headers, &uri).is_ok(),
                "expected loopback host `{host}` to be allowed"
            );
        }
    }

    #[test]
    fn loopback_policy_rejects_untrusted_or_malformed_hosts() {
        let policy = loopback_policy();
        let uri: Uri = "/echo".parse().unwrap();

        for host in [
            "untrusted.example",
            "untrusted.example:8787",
            "127.0.0.1.evil.com",
            "localhost.evil.com:8787",
            "user@127.0.0.1:8787",
            "127.0.0.1:",
            "",
        ] {
            let headers = headers_with(&[("host", host)]);
            let err = policy
                .validate_host(&headers, &uri)
                .expect_err(&format!("expected `{host}` to be rejected"));
            assert_eq!(err.status, StatusCode::MISDIRECTED_REQUEST);
        }

        // Missing Host header with relative URI is rejected.
        let err = policy
            .validate_host(&HeaderMap::new(), &uri)
            .expect_err("missing Host should be rejected");
        assert_eq!(err.status, StatusCode::MISDIRECTED_REQUEST);

        // Multiple Host headers are rejected.
        let dup = headers_with(&[("host", "127.0.0.1:8787"), ("host", "untrusted.example")]);
        let err = policy
            .validate_host(&dup, &uri)
            .expect_err("duplicate Host should be rejected");
        assert_eq!(err.status, StatusCode::MISDIRECTED_REQUEST);
    }

    #[test]
    fn public_url_and_allowed_hosts_extend_host_policy() {
        let config = ServerConfig {
            host: "127.0.0.1".to_string(),
            port: 8787,
            public_url: Some("https://gateway.example.com".to_string()),
            allowed_hosts: vec![
                "proxy.internal".to_string(),
                "pinned.internal:9443".to_string(),
            ],
            allowed_origins: Vec::new(),
            ..ServerConfig::default()
        };
        let policy = RequestSecurityPolicy::from_server_config(&config);
        let uri: Uri = "/echo".parse().unwrap();

        for allowed in [
            "127.0.0.1:8787",
            "gateway.example.com",
            "gateway.example.com:443",
            "proxy.internal",
            "proxy.internal:8443",
            "pinned.internal:9443",
        ] {
            let headers = headers_with(&[("host", allowed)]);
            assert!(
                policy.validate_host(&headers, &uri).is_ok(),
                "expected `{allowed}` to be allowed"
            );
        }

        // Pinned port must match exactly.
        for rejected in [
            "pinned.internal",
            "pinned.internal:8080",
            "untrusted.example",
        ] {
            let headers = headers_with(&[("host", rejected)]);
            assert!(
                policy.validate_host(&headers, &uri).is_err(),
                "expected `{rejected}` to be rejected"
            );
        }
    }

    #[test]
    fn origin_validation_allows_missing_and_same_host_loopback_and_rejects_untrusted() {
        let policy = loopback_policy();
        let host = ParsedHost {
            host: "127.0.0.1".to_string(),
            port: Some(8787),
        };

        // Missing Origin is allowed (non-browser MCP clients).
        assert!(policy.validate_origin(&HeaderMap::new(), &host).is_ok());

        // Same-host loopback origin is allowed.
        let same = headers_with(&[("origin", "http://127.0.0.1:8787")]);
        assert!(policy.validate_origin(&same, &host).is_ok());

        // Cross-origin, different-port loopback, null, and malformed origins are rejected with 403.
        for bad in [
            "https://untrusted.example",
            "http://127.0.0.1:3000",
            "http://localhost:8787",
            "null",
            "http://127.0.0.1:8787/path",
            "javascript:alert(1)",
            "",
        ] {
            let headers = headers_with(&[("origin", bad)]);
            let err = policy
                .validate_origin(&headers, &host)
                .expect_err(&format!("expected Origin `{bad}` to be rejected"));
            assert_eq!(err.status, StatusCode::FORBIDDEN);
        }
    }

    #[test]
    fn public_url_and_allowed_origins_extend_origin_policy() {
        let config = ServerConfig {
            host: "0.0.0.0".to_string(),
            port: 8443,
            public_url: Some("https://gateway.example.com/mcp".to_string()),
            allowed_hosts: Vec::new(),
            allowed_origins: vec!["https://app.example.com".to_string()],
            ..ServerConfig::default()
        };
        let policy = RequestSecurityPolicy::from_server_config(&config);
        let host = ParsedHost {
            host: "gateway.example.com".to_string(),
            port: None,
        };

        for allowed in [
            "https://gateway.example.com",
            "https://gateway.example.com:443",
            "https://app.example.com",
        ] {
            let headers = headers_with(&[("origin", allowed)]);
            assert!(
                policy.validate_origin(&headers, &host).is_ok(),
                "expected Origin `{allowed}` to be allowed"
            );
        }

        for rejected in [
            "http://gateway.example.com",
            "https://untrusted.example",
            "http://127.0.0.1:8443",
        ] {
            let headers = headers_with(&[("origin", rejected)]);
            let err = policy
                .validate_origin(&headers, &host)
                .expect_err(&format!("expected Origin `{rejected}` to be rejected"));
            assert_eq!(err.status, StatusCode::FORBIDDEN);
        }
    }

    #[test]
    fn content_type_validation_enforces_application_json() {
        for valid in [
            "application/json",
            "APPLICATION/JSON",
            "application/json; charset=utf-8",
            "application/json; charset=UTF-8",
            "application/json; charset=\"utf-8\"",
        ] {
            let headers = headers_with(&[("content-type", valid)]);
            assert!(
                RequestSecurityPolicy::validate_content_type(&headers).is_ok(),
                "expected Content-Type `{valid}` to be accepted"
            );
        }

        for invalid in [
            "text/plain",
            "text/plain; charset=utf-8",
            "application/x-www-form-urlencoded",
            "multipart/form-data",
            "application/problem+json",
            "application/json; invalidparam",
            "",
        ] {
            let headers = headers_with(&[("content-type", invalid)]);
            let err = RequestSecurityPolicy::validate_content_type(&headers)
                .expect_err(&format!("expected Content-Type `{invalid}` to be rejected"));
            assert_eq!(err.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
        }

        // Missing Content-Type is rejected with 415.
        let err = RequestSecurityPolicy::validate_content_type(&HeaderMap::new())
            .expect_err("missing Content-Type should be rejected");
        assert_eq!(err.status, StatusCode::UNSUPPORTED_MEDIA_TYPE);
    }
}
