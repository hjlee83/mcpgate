//! TOML configuration model for mcpgate.
//!
//! Configuration is deserialized into [`GatewayConfig`] and checked with
//! [`GatewayConfig::validate`]. Every string in the document may reference an
//! environment variable using `${NAME}` syntax; `${NAME:-fallback}` supplies a
//! default when the variable is unset.

use std::collections::BTreeMap;
use std::path::Path;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

pub use crate::transport::TransportKind;
pub use validate::{ConfigError, is_loopback_host};

mod validate;

/// Default per-route request timeout, in milliseconds.
pub const DEFAULT_TIMEOUT_MS: u64 = 15_000;

/// Default per-route maximum upstream response size, in bytes (8 MiB).
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

/// Default environment variable holding the built-in OAuth client secret.
pub const DEFAULT_OAUTH_CLIENT_SECRET_ENV: &str = "MCPGATE_OAUTH_CLIENT_SECRET";

/// Default environment variable holding the Google OAuth 2.0 client ID.
pub const DEFAULT_GOOGLE_CLIENT_ID_ENV: &str = "MCPGATE_GOOGLE_CLIENT_ID";

/// Default environment variable holding the Google OAuth 2.0 client secret.
pub const DEFAULT_GOOGLE_CLIENT_SECRET_ENV: &str = "MCPGATE_GOOGLE_CLIENT_SECRET";

/// Default environment variable holding the built-in OAuth HMAC signing secret.
pub const DEFAULT_OAUTH_SIGNING_SECRET_ENV: &str = "MCPGATE_OAUTH_SIGNING_SECRET";

/// Default built-in OAuth access token TTL, in seconds (1 hour).
pub const DEFAULT_ACCESS_TOKEN_TTL_SECS: u64 = 3_600;

/// Default built-in OAuth refresh token TTL, in seconds (30 days).
pub const DEFAULT_REFRESH_TOKEN_TTL_SECS: u64 = 2_592_000;

fn default_true() -> bool {
    true
}

fn default_host() -> String {
    "127.0.0.1".to_string()
}

fn default_port() -> u16 {
    8787
}

fn default_timeout_ms() -> u64 {
    DEFAULT_TIMEOUT_MS
}

/// Default resource text budget of one `call_tool` result (64 KiB).
pub const DEFAULT_INLINE_RESOURCE_MAX_BYTES: usize = 64 * 1024;

fn default_inline_resource_max_bytes() -> usize {
    DEFAULT_INLINE_RESOURCE_MAX_BYTES
}

fn default_max_response_bytes() -> usize {
    DEFAULT_MAX_RESPONSE_BYTES
}

fn default_oauth_client_secret_env() -> String {
    DEFAULT_OAUTH_CLIENT_SECRET_ENV.to_string()
}

fn default_google_client_id_env() -> String {
    DEFAULT_GOOGLE_CLIENT_ID_ENV.to_string()
}

fn default_google_client_secret_env() -> String {
    DEFAULT_GOOGLE_CLIENT_SECRET_ENV.to_string()
}

fn default_oauth_signing_secret_env() -> String {
    DEFAULT_OAUTH_SIGNING_SECRET_ENV.to_string()
}

fn default_access_token_ttl_secs() -> u64 {
    DEFAULT_ACCESS_TOKEN_TTL_SECS
}

fn default_refresh_token_ttl_secs() -> u64 {
    DEFAULT_REFRESH_TOKEN_TTL_SECS
}

/// Top-level gateway configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GatewayConfig {
    /// Listener settings.
    #[serde(default)]
    pub server: ServerConfig,
    /// Authentication mode and its parameters.
    pub auth: AuthConfig,
    /// Named upstream routes. At least one route is required.
    #[serde(default)]
    pub routes: BTreeMap<String, RouteConfig>,
}

impl GatewayConfig {
    /// Parse configuration from a TOML string, resolving `${NAME}` references
    /// against the process environment.
    pub fn from_toml_str(input: &str) -> Result<Self, ConfigError> {
        Self::from_toml_str_with_env(input, |name| std::env::var(name).ok())
    }

    /// Parse configuration from a TOML string using a caller-supplied
    /// environment lookup. Useful for tests and for callers with a custom
    /// environment source.
    pub fn from_toml_str_with_env<F>(input: &str, lookup: F) -> Result<Self, ConfigError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let mut value: toml::Value = toml::from_str(input)?;
        expand_env_in_value(&mut value, &lookup)?;
        Ok(value.try_into()?)
    }

    /// Read and parse a configuration file, resolving environment references
    /// against the process environment.
    pub fn from_toml_file(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        let contents = std::fs::read_to_string(path)?;
        Self::from_toml_str(&contents)
    }

    /// Load a configuration file. Equivalent to [`GatewayConfig::from_toml_file`].
    pub fn load(path: impl AsRef<Path>) -> Result<Self, ConfigError> {
        Self::from_toml_file(path)
    }
}

impl FromStr for GatewayConfig {
    type Err = ConfigError;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        Self::from_toml_str(input)
    }
}

/// Listener configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerConfig {
    /// Address or hostname to bind. Defaults to `127.0.0.1`.
    #[serde(default = "default_host")]
    pub host: String,
    /// TCP port to bind. Defaults to `8787`.
    #[serde(default = "default_port")]
    pub port: u16,
    /// Public base URL advertised to clients and OAuth metadata consumers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_url: Option<String>,
    /// Additional `Host` header values permitted by the HTTP validation layer.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_hosts: Vec<String>,
    /// Additional `Origin` header values permitted by the HTTP validation layer.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allowed_origins: Vec<String>,
    /// Embedded `resource.text` bytes that `/mcp` `call_tool` results inline as
    /// text blocks before truncating. `0` leaves results untouched.
    #[serde(default = "default_inline_resource_max_bytes")]
    pub inline_resource_max_bytes: usize,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            host: default_host(),
            port: default_port(),
            public_url: None,
            allowed_hosts: Vec::new(),
            allowed_origins: Vec::new(),
            inline_resource_max_bytes: default_inline_resource_max_bytes(),
        }
    }
}

/// Authentication configuration, selected by the `mode` key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "lowercase")]
pub enum AuthConfig {
    /// No authentication. Only permitted on a loopback listener.
    None,
    /// A single static bearer token read from an environment variable.
    Bearer {
        /// Name of the environment variable holding the expected token.
        token_env: String,
    },
    /// OAuth 2.0 bearer tokens validated as JWTs.
    Oauth {
        /// Expected token issuer (`iss` claim).
        issuer: String,
        /// Expected token audience (`aud` claim).
        audience: String,
        /// Optional allow-list of principal email addresses.
        #[serde(default)]
        allowed_emails: Vec<String>,
    },
    /// Self-hosted built-in OAuth 2.1 authorization server and resource server.
    #[serde(rename = "builtin_oauth")]
    BuiltinOauth {
        /// Optional static OAuth client identifier expected from connectors.
        /// May be omitted when `registration_enabled` is `true` (pure DCR mode).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        client_id: Option<String>,
        /// Environment variable holding the static OAuth client secret.
        #[serde(default = "default_oauth_client_secret_env")]
        client_secret_env: String,
        /// Environment variable holding the Google OAuth 2.0 client ID.
        #[serde(default = "default_google_client_id_env")]
        google_client_id_env: String,
        /// Environment variable holding the Google OAuth 2.0 client secret.
        #[serde(default = "default_google_client_secret_env")]
        google_client_secret_env: String,
        /// Required allow-list of Google account email addresses (compared case-insensitively).
        #[serde(default)]
        allowed_emails: Vec<String>,
        /// Environment variable holding the HMAC-SHA256 signing secret.
        #[serde(default = "default_oauth_signing_secret_env")]
        signing_secret_env: String,
        /// Optional allow-list of exact redirect URIs. When empty, any `https://`
        /// URI and loopback `http://` URIs are accepted.
        #[serde(default)]
        allowed_redirect_uris: Vec<String>,
        /// Access token lifetime in seconds. Defaults to `3600`.
        #[serde(default = "default_access_token_ttl_secs")]
        access_token_ttl_secs: u64,
        /// Refresh token lifetime in seconds. Defaults to `2592000` (30 days).
        #[serde(default = "default_refresh_token_ttl_secs")]
        refresh_token_ttl_secs: u64,
        /// Whether stateless RFC 7591 dynamic client registration (`POST /oauth/register`)
        /// is enabled. Defaults to `true`.
        #[serde(default = "default_true")]
        registration_enabled: bool,
    },
}

impl AuthConfig {
    /// The configured mode name as it appears in TOML.
    pub fn mode(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Bearer { .. } => "bearer",
            Self::Oauth { .. } => "oauth",
            Self::BuiltinOauth { .. } => "builtin_oauth",
        }
    }

    /// Whether authentication is disabled.
    pub fn is_none(&self) -> bool {
        matches!(self, Self::None)
    }

    /// Whether OAuth authentication (`oauth` or `builtin_oauth`) is configured.
    pub fn is_oauth(&self) -> bool {
        matches!(self, Self::Oauth { .. } | Self::BuiltinOauth { .. })
    }

    /// Whether self-hosted built-in OAuth 2.1 mode is configured.
    pub fn is_builtin_oauth(&self) -> bool {
        matches!(self, Self::BuiltinOauth { .. })
    }

    /// The environment variable holding the bearer token, if configured.
    pub fn token_env(&self) -> Option<&str> {
        match self {
            Self::Bearer { token_env } => Some(token_env),
            _ => None,
        }
    }
}

/// Configuration for a single named upstream route.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RouteConfig {
    /// Upstream transport kind.
    pub transport: TransportKind,
    /// Optional allow-list of tool name globs. `None` allows every tool that is
    /// not denied; `Some([])` denies everything.
    #[serde(default)]
    pub allowed_tools: Option<Vec<String>>,
    /// Tool name globs that are always rejected, even when allowed.
    #[serde(default)]
    pub denied_tools: Vec<String>,
    /// Whether a failing upstream should be skipped instead of failing the
    /// gateway. Defaults to `false`.
    #[serde(default)]
    pub optional: bool,
    /// Upstream endpoint URL. Required for `http` routes.
    #[serde(default)]
    pub url: Option<String>,
    /// Executable to launch for `stdio` routes.
    #[serde(default)]
    pub command: Option<String>,
    /// Arguments passed to `command`.
    #[serde(default)]
    pub args: Vec<String>,
    /// Extra environment variables set on the `stdio` child process.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Unix domain socket path. Required for `unix` routes.
    #[serde(default)]
    pub socket: Option<String>,
    /// HTTP path used on the Unix domain socket. Defaults to `/mcp` when unset.
    #[serde(default)]
    pub path: Option<String>,
    /// Extra HTTP headers sent with every upstream request (HTTP and Unix routes).
    #[serde(default)]
    pub headers: BTreeMap<String, String>,
    /// Per-route request timeout in milliseconds. Defaults to `15000`.
    #[serde(default = "default_timeout_ms")]
    pub timeout_ms: u64,
    /// Maximum upstream response size in bytes. Defaults to `8388608` (8 MiB).
    #[serde(default = "default_max_response_bytes")]
    pub max_response_bytes: usize,
}

fn expand_env_in_value<F>(value: &mut toml::Value, lookup: &F) -> Result<(), ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    match value {
        toml::Value::String(text) => *text = expand_env_in_str(text, lookup)?,
        toml::Value::Array(items) => {
            for item in items {
                expand_env_in_value(item, lookup)?;
            }
        }
        toml::Value::Table(table) => {
            for (_key, item) in table.iter_mut() {
                expand_env_in_value(item, lookup)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn expand_env_in_str<F>(input: &str, lookup: &F) -> Result<String, ConfigError>
where
    F: Fn(&str) -> Option<String>,
{
    const OPEN: &str = "${";

    if !input.contains(OPEN) {
        return Ok(input.to_string());
    }

    let mut output = String::with_capacity(input.len());
    let mut rest = input;

    while let Some(start) = rest.find(OPEN) {
        output.push_str(&rest[..start]);
        let after = &rest[start + OPEN.len()..];
        let Some(end) = after.find('}') else {
            output.push_str(&rest[start..]);
            return Ok(output);
        };

        let expression = &after[..end];
        let (name, fallback) = match expression.split_once(":-") {
            Some((name, fallback)) => (name, Some(fallback)),
            None => (expression, None),
        };

        if name.is_empty() {
            output.push_str(&rest[start..start + OPEN.len() + end + 1]);
        } else {
            match lookup(name) {
                Some(resolved) => output.push_str(&resolved),
                None => match fallback {
                    Some(fallback) => output.push_str(fallback),
                    None => return Err(ConfigError::MissingEnvVar(name.to_string())),
                },
            }
        }

        rest = &after[end + 1..];
    }

    output.push_str(rest);
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_expansion_covers_route_transport_fields() {
        let toml = r#"
[server]
host = "127.0.0.1"

[auth]
mode = "none"

[routes.local]
transport = "stdio"
command = "${MCP_COMMAND}"
args = ["${MCP_FLAG}", "literal"]
env = { LOG_LEVEL = "${MCP_LOG_LEVEL}" }

[routes.files]
transport = "unix"
socket = "${MCP_SOCKET}"
path = "${MCP_PATH}"
"#;

        let config = GatewayConfig::from_toml_str_with_env(toml, |name| match name {
            "MCP_COMMAND" => Some("mcp-server".to_string()),
            "MCP_FLAG" => Some("--stdio".to_string()),
            "MCP_LOG_LEVEL" => Some("debug".to_string()),
            "MCP_SOCKET" => Some("/run/mcpgate/files.sock".to_string()),
            "MCP_PATH" => Some("/custom".to_string()),
            _ => None,
        })
        .expect("env references should resolve");

        config.validate().expect("resolved config should validate");

        let local = &config.routes["local"];
        assert_eq!(local.command.as_deref(), Some("mcp-server"));
        assert_eq!(
            local.args,
            vec!["--stdio".to_string(), "literal".to_string()]
        );
        assert_eq!(local.env["LOG_LEVEL"], "debug");

        let files = &config.routes["files"];
        assert_eq!(files.socket.as_deref(), Some("/run/mcpgate/files.sock"));
        assert_eq!(files.path.as_deref(), Some("/custom"));
    }

    #[test]
    fn server_allowed_hosts_and_origins_default_empty_and_expand_env() {
        let minimal = r#"
[server]
host = "127.0.0.1"

[auth]
mode = "none"

[routes.echo]
transport = "stdio"
command = "echo-server"
"#;
        let default_cfg = GatewayConfig::from_toml_str_with_env(minimal, |_| None)
            .expect("minimal config should parse");
        assert!(default_cfg.server.allowed_hosts.is_empty());
        assert!(default_cfg.server.allowed_origins.is_empty());

        let with_overrides = r#"
[server]
host = "127.0.0.1"
public_url = "https://gateway.example.com"
allowed_hosts = ["${EXTRA_HOST}", "proxy.internal:8443"]
allowed_origins = ["${EXTRA_ORIGIN}"]

[auth]
mode = "none"

[routes.echo]
transport = "stdio"
command = "echo-server"
"#;
        let cfg = GatewayConfig::from_toml_str_with_env(with_overrides, |name| match name {
            "EXTRA_HOST" => Some("alt.example.com".to_string()),
            "EXTRA_ORIGIN" => Some("https://app.example.com".to_string()),
            _ => None,
        })
        .expect("override config should parse");

        cfg.validate().expect("override config should validate");
        assert_eq!(
            cfg.server.allowed_hosts,
            vec!["alt.example.com", "proxy.internal:8443"]
        );
        assert_eq!(cfg.server.allowed_origins, vec!["https://app.example.com"]);
    }
}
