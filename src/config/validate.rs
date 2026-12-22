//! Semantic validation for [`GatewayConfig`].
//!
//! Parsing only guarantees the document is well-formed TOML with the expected
//! shape. These checks enforce the security invariants that cannot be encoded
//! in the type system.

use std::net::IpAddr;

use thiserror::Error;

use super::{AuthConfig, GatewayConfig, RouteConfig};
use crate::auth::builtin_oauth::{is_valid_email_entry, validate_redirect_uri_url};
use crate::proxy::meta::{MCP_ROUTE_NAME, NAMESPACE_SEPARATOR};

/// Configuration loading and validation failures.
#[derive(Debug, Error)]
pub enum ConfigError {
    /// The configuration file could not be read.
    #[error("failed to read configuration file: {0}")]
    Io(#[from] std::io::Error),
    /// The document is not valid TOML or does not match the expected shape.
    #[error("failed to parse configuration: {0}")]
    Parse(#[from] toml::de::Error),
    /// A `${NAME}` reference has no corresponding environment variable.
    #[error("environment variable `{0}` referenced by the configuration is not set")]
    MissingEnvVar(String),
    /// The configuration defines no routes.
    #[error("configuration must define at least one route")]
    EmptyRoutes,
    /// Authentication is disabled on a non-loopback listener.
    #[error(
        "auth mode `none` requires a loopback server host (127.0.0.1, ::1, or localhost); got `{host}`"
    )]
    InsecureNoneAuth { host: String },
    /// Authentication is disabled while exposing the gateway through a public tunnel.
    #[error(
        "auth mode `none` cannot be used with `--tunnel`; configure `bearer`, `oauth`, or `builtin_oauth` authentication"
    )]
    InsecureNoneAuthTunnel,
    /// OAuth mode is configured without a public URL.
    #[error("auth mode `oauth` requires `server.public_url`")]
    MissingPublicUrl,
    /// `server.public_url` is malformed or uses an insecure scheme for built-in OAuth.
    #[error("invalid `server.public_url` `{url}`: {reason}")]
    InvalidPublicUrl { url: String, reason: String },
    /// A `builtin_oauth` configuration parameter is invalid.
    #[error("invalid `builtin_oauth` configuration: {reason}")]
    InvalidOauthConfig { reason: String },
    /// An HTTP route is missing its upstream URL.
    #[error("route `{route}` uses the http transport but has no `url`")]
    MissingRouteUrl { route: String },
    /// An HTTP route has a blank upstream URL.
    #[error("route `{route}` has a blank `url`")]
    BlankRouteUrl { route: String },
    /// A stdio route is missing its command.
    #[error("route `{route}` uses the stdio transport but has no `command`")]
    MissingRouteCommand { route: String },
    /// A stdio route has a blank command.
    #[error("route `{route}` has a blank `command`")]
    BlankRouteCommand { route: String },
    /// A Unix route is missing its socket path.
    #[error("route `{route}` uses the unix transport but has no `socket`")]
    MissingRouteSocket { route: String },
    /// A Unix route has a blank socket path.
    #[error("route `{route}` has a blank `socket`")]
    BlankRouteSocket { route: String },
    /// A route uses the name reserved for the single-connector endpoint.
    #[error("route name `{route}` is reserved for the `/mcp` endpoint")]
    ReservedRouteName { route: String },
    /// A route name contains the separator between route and tool names.
    #[error("route `{route}` must not contain `__`, which separates route and tool names")]
    RouteNameContainsSeparator { route: String },
    /// A route contains a syntactically invalid tool glob pattern.
    #[error("route `{route}` has invalid tool glob pattern `{pattern}`: {reason}")]
    InvalidToolGlob {
        route: String,
        pattern: String,
        reason: String,
    },
    /// A route configured a zero `max_response_bytes` limit.
    #[error("route `{route}` has invalid `max_response_bytes`: must be greater than zero")]
    InvalidMaxResponseBytes { route: String },
}

impl GatewayConfig {
    /// Check security invariants and basic consistency.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.auth.is_none() && !is_loopback_host(&self.server.host) {
            return Err(ConfigError::InsecureNoneAuth {
                host: self.server.host.clone(),
            });
        }

        if self.auth.is_oauth() && !has_public_url(self.server.public_url.as_deref()) {
            return Err(ConfigError::MissingPublicUrl);
        }

        if let AuthConfig::BuiltinOauth {
            client_id,
            client_secret_env,
            google_client_id_env,
            google_client_secret_env,
            allowed_emails,
            signing_secret_env,
            allowed_redirect_uris,
            access_token_ttl_secs,
            refresh_token_ttl_secs,
            registration_enabled,
        } = &self.auth
        {
            let public_url = self
                .server
                .public_url
                .as_deref()
                .ok_or(ConfigError::MissingPublicUrl)?;
            validate_public_url(public_url)?;
            validate_builtin_oauth_fields(
                client_id.as_deref(),
                client_secret_env,
                google_client_id_env,
                google_client_secret_env,
                allowed_emails,
                signing_secret_env,
                allowed_redirect_uris,
                *access_token_ttl_secs,
                *refresh_token_ttl_secs,
                *registration_enabled,
            )?;
        }

        if self.routes.is_empty() {
            return Err(ConfigError::EmptyRoutes);
        }

        for name in self.routes.keys() {
            Self::validate_route_name(name)?;
        }

        for (name, route) in &self.routes {
            Self::validate_route(name, route)?;
        }

        Ok(())
    }

    /// Check that a route name is not reserved and does not contain the
    /// separator between route and tool names.
    pub fn validate_route_name(name: &str) -> Result<(), ConfigError> {
        if name == MCP_ROUTE_NAME {
            return Err(ConfigError::ReservedRouteName {
                route: name.to_string(),
            });
        }
        if name.contains(NAMESPACE_SEPARATOR) {
            return Err(ConfigError::RouteNameContainsSeparator {
                route: name.to_string(),
            });
        }
        Ok(())
    }

    /// Check one route's transport fields and tool globs.
    pub fn validate_route(name: &str, route: &RouteConfig) -> Result<(), ConfigError> {
        match route.transport {
            super::TransportKind::Http => match route.url.as_deref() {
                None => {
                    return Err(ConfigError::MissingRouteUrl {
                        route: name.to_string(),
                    });
                }
                Some(url) if url.trim().is_empty() => {
                    return Err(ConfigError::BlankRouteUrl {
                        route: name.to_string(),
                    });
                }
                Some(_) => {}
            },
            super::TransportKind::Stdio => match route.command.as_deref() {
                None => {
                    return Err(ConfigError::MissingRouteCommand {
                        route: name.to_string(),
                    });
                }
                Some(command) if command.trim().is_empty() => {
                    return Err(ConfigError::BlankRouteCommand {
                        route: name.to_string(),
                    });
                }
                Some(_) => {}
            },
            super::TransportKind::Unix => match route.socket.as_deref() {
                None => {
                    return Err(ConfigError::MissingRouteSocket {
                        route: name.to_string(),
                    });
                }
                Some(socket) if socket.trim().is_empty() => {
                    return Err(ConfigError::BlankRouteSocket {
                        route: name.to_string(),
                    });
                }
                Some(_) => {}
            },
        }

        if route.max_response_bytes == 0 {
            return Err(ConfigError::InvalidMaxResponseBytes {
                route: name.to_string(),
            });
        }

        if let Some(allowed) = &route.allowed_tools {
            for pattern in allowed {
                if let Err(error) = crate::policy::validate_glob_pattern(pattern) {
                    return Err(ConfigError::InvalidToolGlob {
                        route: name.to_string(),
                        pattern: pattern.clone(),
                        reason: error.to_string(),
                    });
                }
            }
        }

        for pattern in &route.denied_tools {
            if let Err(error) = crate::policy::validate_glob_pattern(pattern) {
                return Err(ConfigError::InvalidToolGlob {
                    route: name.to_string(),
                    pattern: pattern.clone(),
                    reason: error.to_string(),
                });
            }
        }

        Ok(())
    }

    /// Check security invariants and basic consistency for `mcpgate serve`,
    /// additionally rejecting `auth.mode = "none"` when a public tunnel is enabled.
    pub fn validate_for_serve(&self, tunnel_enabled: bool) -> Result<(), ConfigError> {
        self.validate()?;

        if tunnel_enabled && self.auth.is_none() {
            return Err(ConfigError::InsecureNoneAuthTunnel);
        }

        Ok(())
    }
}

fn has_public_url(public_url: Option<&str>) -> bool {
    public_url.is_some_and(|url| !url.trim().is_empty())
}

fn validate_public_url(public_url: &str) -> Result<(), ConfigError> {
    let trimmed = public_url.trim();
    let url = reqwest::Url::parse(trimmed).map_err(|error| ConfigError::InvalidPublicUrl {
        url: trimmed.to_string(),
        reason: error.to_string(),
    })?;
    if !url.username().is_empty() || url.password().is_some() {
        return Err(ConfigError::InvalidPublicUrl {
            url: trimmed.to_string(),
            reason: "must not include userinfo".to_string(),
        });
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(ConfigError::InvalidPublicUrl {
            url: trimmed.to_string(),
            reason: "must not include a query or fragment".to_string(),
        });
    }
    let host = url
        .host_str()
        .ok_or_else(|| ConfigError::InvalidPublicUrl {
            url: trimmed.to_string(),
            reason: "must include a host".to_string(),
        })?;
    match url.scheme() {
        "https" => Ok(()),
        "http" if is_loopback_host(host) => Ok(()),
        _ => Err(ConfigError::InvalidPublicUrl {
            url: trimmed.to_string(),
            reason: "must use https (http is only allowed on loopback)".to_string(),
        }),
    }
}

#[allow(clippy::too_many_arguments)]
fn validate_builtin_oauth_fields(
    client_id: Option<&str>,
    client_secret_env: &str,
    google_client_id_env: &str,
    google_client_secret_env: &str,
    allowed_emails: &[String],
    signing_secret_env: &str,
    allowed_redirect_uris: &[String],
    access_token_ttl_secs: u64,
    refresh_token_ttl_secs: u64,
    registration_enabled: bool,
) -> Result<(), ConfigError> {
    let invalid = |reason: String| ConfigError::InvalidOauthConfig { reason };

    match client_id {
        Some(id) => {
            if id.trim().is_empty() {
                return Err(invalid("`client_id` must not be empty".to_string()));
            }
            if client_secret_env.trim().is_empty() {
                return Err(invalid("`client_secret_env` must not be empty".to_string()));
            }
        }
        None => {
            if !registration_enabled {
                return Err(invalid(
                    "must configure either `client_id` or `registration_enabled = true`"
                        .to_string(),
                ));
            }
        }
    }
    if google_client_id_env.trim().is_empty() {
        return Err(invalid(
            "`google_client_id_env` must not be empty".to_string(),
        ));
    }
    if google_client_secret_env.trim().is_empty() {
        return Err(invalid(
            "`google_client_secret_env` must not be empty".to_string(),
        ));
    }
    if allowed_emails.is_empty() {
        return Err(invalid(
            "`allowed_emails` must contain at least one email address".to_string(),
        ));
    }
    for email in allowed_emails {
        if !is_valid_email_entry(email) {
            return Err(invalid(format!(
                "invalid `allowed_emails` entry `{email}`: must be a non-empty email containing `@`"
            )));
        }
    }
    if signing_secret_env.trim().is_empty() {
        return Err(invalid(
            "`signing_secret_env` must not be empty".to_string(),
        ));
    }
    if access_token_ttl_secs == 0 {
        return Err(invalid(
            "`access_token_ttl_secs` must be greater than zero".to_string(),
        ));
    }
    if refresh_token_ttl_secs == 0 {
        return Err(invalid(
            "`refresh_token_ttl_secs` must be greater than zero".to_string(),
        ));
    }
    for uri in allowed_redirect_uris {
        validate_redirect_uri_url(uri).map_err(|reason| {
            invalid(format!(
                "invalid `allowed_redirect_uris` entry `{uri}`: {reason}"
            ))
        })?;
    }
    Ok(())
}

/// Whether `host` refers to the local loopback interface.
///
/// Accepts `localhost` (case-insensitive), any IP address in the loopback
/// range (which includes `127.0.0.1` and `::1`), and bracketed IPv6 literals
/// such as `[::1]`.
pub fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim();
    let unbracketed = trimmed
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(trimmed);

    if unbracketed.eq_ignore_ascii_case("localhost") {
        return true;
    }

    unbracketed
        .parse::<IpAddr>()
        .map(|address| address.is_loopback())
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::GatewayConfig;

    const LOCAL_TOML: &str = r#"
[server]
host = "127.0.0.1"
port = 8787

[auth]
mode = "none"

[routes.echo]
transport = "stdio"
command = "echo-server"

[routes.files]
transport = "unix"
socket = "/run/mcpgate/files.sock"
allowed_tools = ["read_*", "list_*"]
denied_tools = ["write_*"]
optional = true
timeout_ms = 5000
"#;

    const VPS_TOML: &str = r#"
[server]
host = "0.0.0.0"
port = 8443
public_url = "https://gateway.example.com"

[auth]
mode = "oauth"
issuer = "https://auth.example.com"
audience = "mcpgate"
allowed_emails = ["ops@example.com"]

[routes.search]
transport = "http"
url = "https://search.example.com/mcp"
allowed_tools = ["search", "fetch"]
timeout_ms = 30000

[routes.local]
transport = "stdio"
command = "local-mcp"
denied_tools = ["shell_*"]
optional = true
"#;

    const HYBRID_TOML: &str = r#"
[server]
host = "127.0.0.1"
port = 8787
public_url = "https://hybrid.example.com"

[auth]
mode = "bearer"
token_env = "MCPGATE_TOKEN"

[routes.local_fs]
transport = "unix"
socket = "/run/mcpgate/files.sock"
allowed_tools = ["read_*", "list_*"]
denied_tools = ["write_*"]

[routes.remote]
transport = "http"
url = "https://remote.example.com/mcp"
timeout_ms = 45000
"#;

    fn parse(input: &str) -> GatewayConfig {
        GatewayConfig::from_toml_str_with_env(input, |_| None).expect("config should parse")
    }

    fn validate_error(input: &str) -> ConfigError {
        parse(input)
            .validate()
            .expect_err("config should be invalid")
    }

    #[test]
    fn local_sample_is_valid() {
        let config = parse(LOCAL_TOML);
        config.validate().expect("local sample should validate");
        assert_eq!(config.auth.mode(), "none");
        assert_eq!(config.routes.len(), 2);
    }

    #[test]
    fn vps_sample_is_valid() {
        let config = parse(VPS_TOML);
        config.validate().expect("vps sample should validate");
        assert_eq!(config.auth.mode(), "oauth");
        assert_eq!(config.routes["search"].timeout_ms, 30000);
    }

    #[test]
    fn hybrid_sample_is_valid() {
        let config = parse(HYBRID_TOML);
        config.validate().expect("hybrid sample should validate");
        assert_eq!(config.auth.mode(), "bearer");
        assert_eq!(config.auth.token_env(), Some("MCPGATE_TOKEN"));
    }

    #[test]
    fn none_auth_on_loopback_address_is_valid() {
        for host in [
            "127.0.0.1",
            "127.0.0.2",
            "::1",
            "[::1]",
            "localhost",
            "LOCALHOST",
        ] {
            let toml = format!(
                r#"
[server]
host = "{host}"

[auth]
mode = "none"

[routes.echo]
transport = "stdio"
command = "echo-server"
"#
            );
            parse(&toml)
                .validate()
                .unwrap_or_else(|error| panic!("host {host} should be accepted: {error}"));
            parse(&toml)
                .validate_for_serve(false)
                .unwrap_or_else(|error| {
                    panic!("host {host} without tunnel should be accepted: {error}")
                });
        }
    }

    #[test]
    fn none_auth_with_tunnel_is_rejected_on_loopback_hosts() {
        for host in [
            "127.0.0.1",
            "127.0.0.2",
            "::1",
            "[::1]",
            "localhost",
            "LOCALHOST",
        ] {
            let toml = format!(
                r#"
[server]
host = "{host}"

[auth]
mode = "none"

[routes.echo]
transport = "stdio"
command = "echo-server"
"#
            );
            let error = parse(&toml)
                .validate_for_serve(true)
                .expect_err("none auth with tunnel should be rejected");
            assert!(
                matches!(error, ConfigError::InsecureNoneAuthTunnel),
                "unexpected error for host {host}: {error:?}"
            );
            let message = error.to_string();
            assert!(message.contains("none"), "{message}");
            assert!(message.contains("--tunnel"), "{message}");
            assert!(message.contains("bearer"), "{message}");
            assert!(message.contains("oauth"), "{message}");
            assert!(message.contains("builtin_oauth"), "{message}");
        }
    }

    #[test]
    fn bearer_and_oauth_with_tunnel_are_allowed() {
        parse(HYBRID_TOML)
            .validate_for_serve(true)
            .expect("bearer auth should be allowed with tunnel");
        parse(VPS_TOML)
            .validate_for_serve(true)
            .expect("oauth auth should be allowed with tunnel");
    }

    #[test]
    fn none_auth_on_wildcard_host_is_rejected() {
        let toml = r#"
[server]
host = "0.0.0.0"
port = 8787

[auth]
mode = "none"

[routes.echo]
transport = "stdio"
"#;
        let error = validate_error(toml);
        assert!(matches!(
            error,
            ConfigError::InsecureNoneAuth { ref host } if host == "0.0.0.0"
        ));
    }

    #[test]
    fn none_auth_on_public_hostname_is_rejected() {
        let toml = r#"
[server]
host = "gateway.example.com"

[auth]
mode = "none"

[routes.echo]
transport = "stdio"
"#;
        assert!(matches!(
            validate_error(toml),
            ConfigError::InsecureNoneAuth { .. }
        ));
    }

    #[test]
    fn oauth_without_public_url_is_rejected() {
        let toml = r#"
[server]
host = "0.0.0.0"
port = 8443

[auth]
mode = "oauth"
issuer = "https://auth.example.com"
audience = "mcpgate"

[routes.search]
transport = "http"
"#;
        assert!(matches!(
            validate_error(toml),
            ConfigError::MissingPublicUrl
        ));
    }

    #[test]
    fn oauth_with_blank_public_url_is_rejected() {
        let toml = r#"
[server]
host = "0.0.0.0"
public_url = "   "

[auth]
mode = "oauth"
issuer = "https://auth.example.com"
audience = "mcpgate"

[routes.search]
transport = "http"
"#;
        assert!(matches!(
            validate_error(toml),
            ConfigError::MissingPublicUrl
        ));
    }

    #[test]
    fn empty_routes_are_rejected() {
        let toml = r#"
[server]
host = "127.0.0.1"

[auth]
mode = "none"
"#;
        assert!(matches!(validate_error(toml), ConfigError::EmptyRoutes));
    }

    #[test]
    fn route_defaults_are_applied() {
        let route = &parse(LOCAL_TOML).routes["echo"];
        assert_eq!(route.allowed_tools, None);
        assert!(route.denied_tools.is_empty());
        assert!(!route.optional);
        assert_eq!(route.timeout_ms, crate::config::DEFAULT_TIMEOUT_MS);
        assert_eq!(
            route.max_response_bytes,
            crate::config::DEFAULT_MAX_RESPONSE_BYTES
        );
    }

    #[test]
    fn http_route_without_url_is_rejected() {
        let toml = r#"
[server]
host = "127.0.0.1"

[auth]
mode = "none"

[routes.search]
transport = "http"
"#;
        assert!(matches!(
            validate_error(toml),
            ConfigError::MissingRouteUrl { ref route } if route == "search"
        ));
    }

    #[test]
    fn http_route_with_blank_url_is_rejected() {
        let toml = r#"
[server]
host = "127.0.0.1"

[auth]
mode = "none"

[routes.search]
transport = "http"
url = "   "
"#;
        assert!(matches!(
            validate_error(toml),
            ConfigError::BlankRouteUrl { ref route } if route == "search"
        ));
    }

    #[test]
    fn stdio_route_without_command_is_rejected() {
        let toml = r#"
[server]
host = "127.0.0.1"

[auth]
mode = "none"

[routes.local]
transport = "stdio"
"#;
        assert!(matches!(
            validate_error(toml),
            ConfigError::MissingRouteCommand { ref route } if route == "local"
        ));
    }

    #[test]
    fn stdio_route_with_blank_command_is_rejected() {
        let toml = r#"
[server]
host = "127.0.0.1"

[auth]
mode = "none"

[routes.local]
transport = "stdio"
command = "   "
"#;
        assert!(matches!(
            validate_error(toml),
            ConfigError::BlankRouteCommand { ref route } if route == "local"
        ));
    }

    #[test]
    fn unix_route_without_socket_is_rejected() {
        let toml = r#"
[server]
host = "127.0.0.1"

[auth]
mode = "none"

[routes.files]
transport = "unix"
"#;
        assert!(matches!(
            validate_error(toml),
            ConfigError::MissingRouteSocket { ref route } if route == "files"
        ));
    }

    #[test]
    fn unix_route_with_blank_socket_is_rejected() {
        let toml = r#"
[server]
host = "127.0.0.1"

[auth]
mode = "none"

[routes.files]
transport = "unix"
socket = ""
"#;
        assert!(matches!(
            validate_error(toml),
            ConfigError::BlankRouteSocket { ref route } if route == "files"
        ));
    }

    #[test]
    fn stdio_route_args_env_and_unix_path_are_parsed() {
        let toml = r#"
[server]
host = "127.0.0.1"

[auth]
mode = "none"

[routes.local]
transport = "stdio"
command = "mcp-server"
args = ["--stdio", "--verbose"]
env = { LOG_LEVEL = "debug" }

[routes.files]
transport = "unix"
socket = "/run/mcpgate/files.sock"
path = "/custom"
"#;
        let config = parse(toml);
        config.validate().expect("config should validate");
        assert_eq!(
            config.routes["local"].command.as_deref(),
            Some("mcp-server")
        );
        assert_eq!(config.routes["local"].args, vec!["--stdio", "--verbose"]);
        assert_eq!(config.routes["local"].env["LOG_LEVEL"], "debug");
        assert_eq!(config.routes["files"].path.as_deref(), Some("/custom"));
    }

    #[test]
    fn unknown_transport_is_rejected() {
        let toml = r#"
[server]
host = "127.0.0.1"

[auth]
mode = "none"

[routes.bad]
transport = "carrier-pigeon"
"#;
        assert!(matches!(
            GatewayConfig::from_toml_str_with_env(toml, |_| None),
            Err(ConfigError::Parse(_))
        ));
    }

    #[test]
    fn environment_variables_are_resolved() {
        let toml = r#"
[server]
host = "${MCP_HOST}"
public_url = "${MCP_PUBLIC_URL}"

[auth]
mode = "oauth"
issuer = "${MCP_ISSUER}"
audience = "mcpgate"

[routes.search]
transport = "http"
url = "https://search.example.com/mcp"
"#;
        let config = GatewayConfig::from_toml_str_with_env(toml, |name| match name {
            "MCP_HOST" => Some("127.0.0.1".to_string()),
            "MCP_PUBLIC_URL" => Some("https://gateway.example.com".to_string()),
            "MCP_ISSUER" => Some("https://auth.example.com".to_string()),
            _ => None,
        })
        .expect("env references should resolve");

        assert_eq!(config.server.host, "127.0.0.1");
        assert_eq!(
            config.server.public_url.as_deref(),
            Some("https://gateway.example.com")
        );
        config.validate().expect("resolved config should validate");
    }

    #[test]
    fn environment_defaults_are_used_when_unset() {
        let toml = r#"
[server]
host = "${MCP_HOST:-localhost}"

[auth]
mode = "none"

[routes.echo]
transport = "stdio"
command = "echo-server"
"#;
        let config = GatewayConfig::from_toml_str_with_env(toml, |_| None)
            .expect("fallback should be applied");
        assert_eq!(config.server.host, "localhost");
    }

    #[test]
    fn missing_environment_variable_is_reported() {
        let toml = r#"
[server]
host = "${UNSET_HOST}"

[auth]
mode = "none"

[routes.echo]
transport = "stdio"
"#;
        assert!(matches!(
            GatewayConfig::from_toml_str_with_env(toml, |_| None),
            Err(ConfigError::MissingEnvVar(ref name)) if name == "UNSET_HOST"
        ));
    }

    #[test]
    fn loopback_host_detection() {
        assert!(is_loopback_host("127.0.0.1"));
        assert!(is_loopback_host("::1"));
        assert!(is_loopback_host("[::1]"));
        assert!(is_loopback_host("localhost"));
        assert!(!is_loopback_host("0.0.0.0"));
        assert!(!is_loopback_host("192.168.1.10"));
        assert!(!is_loopback_host("example.com"));
    }

    #[test]
    fn invalid_tool_glob_in_allowed_or_denied_tools_is_rejected() {
        let bad_denied = r#"
[server]
host = "127.0.0.1"

[auth]
mode = "none"

[routes.files]
transport = "stdio"
command = "files-mcp"
denied_tools = ["[unclosed"]
"#;
        assert!(matches!(
            validate_error(bad_denied),
            ConfigError::InvalidToolGlob { ref route, ref pattern, .. }
                if route == "files" && pattern == "[unclosed"
        ));

        let bad_allowed = r#"
[server]
host = "127.0.0.1"

[auth]
mode = "none"

[routes.files]
transport = "stdio"
command = "files-mcp"
allowed_tools = ["admin/[z-a]*"]
"#;
        assert!(matches!(
            validate_error(bad_allowed),
            ConfigError::InvalidToolGlob { ref route, ref pattern, .. }
                if route == "files" && pattern == "admin/[z-a]*"
        ));
    }

    #[test]
    fn route_named_mcp_is_rejected_because_mcp_path_shadows_it() {
        let reserved = r#"
[server]
host = "127.0.0.1"

[auth]
mode = "none"

[routes.mcp]
transport = "stdio"
command = "echo-server"
"#;
        assert!(matches!(
            validate_error(reserved),
            ConfigError::ReservedRouteName { ref route } if route == "mcp"
        ));
    }

    #[test]
    fn route_name_containing_double_underscore_is_rejected() {
        let separator = r#"
[server]
host = "127.0.0.1"

[auth]
mode = "none"

[routes."a__b"]
transport = "stdio"
command = "echo-server"
"#;
        assert!(matches!(
            validate_error(separator),
            ConfigError::RouteNameContainsSeparator { ref route } if route == "a__b"
        ));
    }

    #[test]
    fn existing_route_names_stay_valid() {
        let names = [
            "mock",
            "files",
            "route_NN",
            "echo",
            "probe",
            "search",
            "local",
            "local_fs",
            "remote",
            "mcp_tools",
            "my-route",
        ];
        for name in names {
            let input = format!(
                "[server]\nhost = \"127.0.0.1\"\n\n[auth]\nmode = \"none\"\n\n[routes.{name}]\ntransport = \"stdio\"\ncommand = \"echo-server\"\n"
            );
            assert!(
                parse(&input).validate().is_ok(),
                "route name `{name}` should be valid"
            );
        }
    }

    #[test]
    fn builtin_oauth_defaults_and_validation() {
        let toml = r#"
[server]
host = "0.0.0.0"
port = 8443
public_url = "https://gateway.example.com"

[auth]
mode = "builtin_oauth"
client_id = "my-client"
allowed_emails = ["Owner@Example.com"]

[routes.echo]
transport = "stdio"
command = "echo-server"
"#;
        let config = parse(toml);
        config
            .validate()
            .expect("builtin_oauth config should validate");
        assert_eq!(config.auth.mode(), "builtin_oauth");
        assert!(config.auth.is_oauth());
        assert!(config.auth.is_builtin_oauth());
        match &config.auth {
            AuthConfig::BuiltinOauth {
                client_id,
                client_secret_env,
                google_client_id_env,
                google_client_secret_env,
                allowed_emails,
                signing_secret_env,
                allowed_redirect_uris,
                access_token_ttl_secs,
                refresh_token_ttl_secs,
                registration_enabled,
            } => {
                assert_eq!(client_id.as_deref(), Some("my-client"));
                assert_eq!(client_secret_env, "MCPGATE_OAUTH_CLIENT_SECRET");
                assert_eq!(google_client_id_env, "MCPGATE_GOOGLE_CLIENT_ID");
                assert_eq!(google_client_secret_env, "MCPGATE_GOOGLE_CLIENT_SECRET");
                assert_eq!(allowed_emails, &vec!["Owner@Example.com".to_string()]);
                assert_eq!(signing_secret_env, "MCPGATE_OAUTH_SIGNING_SECRET");
                assert!(allowed_redirect_uris.is_empty());
                assert_eq!(*access_token_ttl_secs, 3_600);
                assert_eq!(*refresh_token_ttl_secs, 2_592_000);
                assert!(*registration_enabled);
            }
            other => panic!("expected BuiltinOauth, got {other:?}"),
        }
        config
            .validate_for_serve(true)
            .expect("builtin_oauth should be allowed with tunnel");
    }

    #[test]
    fn builtin_oauth_rejects_missing_or_insecure_public_url() {
        let missing = r#"
[server]
host = "127.0.0.1"

[auth]
mode = "builtin_oauth"
client_id = "my-client"
allowed_emails = ["owner@example.com"]

[routes.echo]
transport = "stdio"
command = "echo-server"
"#;
        assert!(matches!(
            validate_error(missing),
            ConfigError::MissingPublicUrl
        ));

        for bad_url in [
            "http://gateway.example.com",
            "ftp://gateway.example.com",
            "https://user:pass@gateway.example.com",
            "https://gateway.example.com?foo=bar",
            "https://gateway.example.com#frag",
            "not-a-url",
        ] {
            let toml = format!(
                r#"
[server]
host = "0.0.0.0"
public_url = "{bad_url}"

[auth]
mode = "builtin_oauth"
client_id = "my-client"
allowed_emails = ["owner@example.com"]

[routes.echo]
transport = "stdio"
command = "echo-server"
"#
            );
            assert!(
                matches!(validate_error(&toml), ConfigError::InvalidPublicUrl { .. }),
                "expected InvalidPublicUrl for {bad_url}"
            );
        }

        for loopback_url in [
            "http://127.0.0.1:8787",
            "http://localhost:8787",
            "http://[::1]:8787",
        ] {
            let toml = format!(
                r#"
[server]
host = "127.0.0.1"
public_url = "{loopback_url}"

[auth]
mode = "builtin_oauth"
client_id = "my-client"
allowed_emails = ["owner@example.com"]

[routes.echo]
transport = "stdio"
command = "echo-server"
"#
            );
            parse(&toml)
                .validate()
                .unwrap_or_else(|e| panic!("loopback url {loopback_url} should validate: {e}"));
        }
    }

    #[test]
    fn builtin_oauth_rejects_invalid_fields_and_redirect_uris() {
        let base = |auth_extra: &str| {
            format!(
                r#"
[server]
host = "127.0.0.1"
public_url = "https://gateway.example.com"

[auth]
mode = "builtin_oauth"
{auth_extra}

[routes.echo]
transport = "stdio"
command = "echo-server"
"#
            )
        };

        for bad_extra in [
            "client_id = \"  \"\nallowed_emails = [\"owner@example.com\"]",
            "client_id = \"c\"\nclient_secret_env = \"\"\nallowed_emails = [\"owner@example.com\"]",
            "client_id = \"c\"\ngoogle_client_id_env = \"\"\nallowed_emails = [\"owner@example.com\"]",
            "client_id = \"c\"\ngoogle_client_secret_env = \"\"\nallowed_emails = [\"owner@example.com\"]",
            "client_id = \"c\"",
            "client_id = \"c\"\nallowed_emails = []",
            "client_id = \"c\"\nallowed_emails = [\"\"]",
            "client_id = \"c\"\nallowed_emails = [\"   \"]",
            "client_id = \"c\"\nallowed_emails = [\"not-an-email\"]",
            "client_id = \"c\"\nallowed_emails = [\"@example.com\"]",
            "client_id = \"c\"\nallowed_emails = [\"owner@\"]",
            "client_id = \"c\"\nallowed_emails = [\"a@b@c\"]",
            "client_id = \"c\"\nallowed_emails = [\"a b@example.com\"]",
            "client_id = \"c\"\nsigning_secret_env = \"\"\nallowed_emails = [\"owner@example.com\"]",
            "client_id = \"c\"\naccess_token_ttl_secs = 0\nallowed_emails = [\"owner@example.com\"]",
            "client_id = \"c\"\nrefresh_token_ttl_secs = 0\nallowed_emails = [\"owner@example.com\"]",
            "client_id = \"c\"\nallowed_emails = [\"owner@example.com\"]\nallowed_redirect_uris = [\"javascript:alert(1)\"]",
            "client_id = \"c\"\nallowed_emails = [\"owner@example.com\"]\nallowed_redirect_uris = [\"data:text/html,hi\"]",
            "client_id = \"c\"\nallowed_emails = [\"owner@example.com\"]\nallowed_redirect_uris = [\"http://evil.example/cb\"]",
        ] {
            assert!(
                matches!(
                    validate_error(&base(bad_extra)),
                    ConfigError::InvalidOauthConfig { .. }
                ),
                "expected InvalidOauthConfig for:\n{bad_extra}"
            );
        }

        let valid_redirects = base(
            r#"client_id = "c"
allowed_emails = ["owner@example.com", "ops@example.com"]
allowed_redirect_uris = ["https://claude.ai/api/mcp/auth_callback", "http://127.0.0.1:9000/cb"]"#,
        );
        parse(&valid_redirects)
            .validate()
            .expect("valid redirect uris should pass");
    }

    #[test]
    fn builtin_oauth_pure_dcr_config_and_registration_disabled_validation() {
        let base = |auth_extra: &str| {
            format!(
                r#"
[server]
host = "0.0.0.0"
public_url = "https://gateway.example.com"

[auth]
mode = "builtin_oauth"
allowed_emails = ["owner@example.com"]
{auth_extra}

[routes.echo]
transport = "stdio"
command = "echo-server"
"#
            )
        };

        // Pure DCR: client_id omitted, registration_enabled defaults to true.
        let pure_dcr = parse(&base(""));
        pure_dcr
            .validate()
            .expect("pure DCR config should validate");
        match &pure_dcr.auth {
            AuthConfig::BuiltinOauth {
                client_id,
                registration_enabled,
                ..
            } => {
                assert_eq!(*client_id, None);
                assert!(*registration_enabled);
            }
            other => panic!("expected BuiltinOauth, got {other:?}"),
        }

        // Pure DCR does not require client_secret_env.
        let pure_dcr_empty_secret_env = parse(&base("client_secret_env = \"\""));
        pure_dcr_empty_secret_env
            .validate()
            .expect("pure DCR config without client_secret_env should validate");

        // Neither static client_id nor registration_enabled = true is rejected.
        assert!(matches!(
            validate_error(&base("registration_enabled = false")),
            ConfigError::InvalidOauthConfig { .. }
        ));

        // Static client_id with registration_enabled = false is allowed.
        parse(&base(
            "client_id = \"static-c\"\nregistration_enabled = false",
        ))
        .validate()
        .expect("static-only config should validate");
    }

    #[test]
    fn route_max_response_bytes_accepts_positive_and_rejects_zero() {
        let valid_toml = r#"
[server]
host = "127.0.0.1"

[auth]
mode = "none"

[routes.large]
transport = "http"
url = "http://127.0.0.1:9000/mcp"
max_response_bytes = 16777216
"#;
        let cfg = parse(valid_toml);
        cfg.validate()
            .expect("positive max_response_bytes should validate");
        assert_eq!(cfg.routes["large"].max_response_bytes, 16_777_216);

        let zero_toml = r#"
[server]
host = "127.0.0.1"

[auth]
mode = "none"

[routes.zero]
transport = "http"
url = "http://127.0.0.1:9000/mcp"
max_response_bytes = 0
"#;
        let err = validate_error(zero_toml);
        assert!(
            matches!(err, ConfigError::InvalidMaxResponseBytes { ref route } if route == "zero"),
            "expected InvalidMaxResponseBytes, got {err:?}"
        );
    }
}
