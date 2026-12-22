//! `mcpgate init`: write a starter configuration from a preset.

use std::path::Path;

use anyhow::Context;
use clap::ValueEnum;
use rand::distr::{Alphanumeric, SampleString};

use crate::config::{
    DEFAULT_GOOGLE_CLIENT_ID_ENV, DEFAULT_GOOGLE_CLIENT_SECRET_ENV,
    DEFAULT_OAUTH_SIGNING_SECRET_ENV,
};

/// Environment variable that holds the Bearer token in bearer presets.
pub const TOKEN_ENV: &str = "MCPGATE_TOKEN";

/// Environment variable that holds the Google OAuth 2.0 client ID.
pub const GOOGLE_CLIENT_ID_ENV: &str = DEFAULT_GOOGLE_CLIENT_ID_ENV;

/// Environment variable that holds the Google OAuth 2.0 client secret.
pub const GOOGLE_CLIENT_SECRET_ENV: &str = DEFAULT_GOOGLE_CLIENT_SECRET_ENV;

/// Environment variable that holds the built-in OAuth signing secret.
pub const OAUTH_SIGNING_SECRET_ENV: &str = DEFAULT_OAUTH_SIGNING_SECRET_ENV;

/// Length of generated Bearer tokens, in characters.
pub const TOKEN_LENGTH: usize = 48;

/// Generated secrets for a `vps-oauth` (`builtin_oauth`) starter configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BuiltinOauthInitSecrets {
    /// Signing secret to export via [`OAUTH_SIGNING_SECRET_ENV`].
    pub signing_secret: String,
}

/// Starter configuration shapes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Preset {
    /// Loopback only, no authentication, one local stdio route.
    Local,
    /// Public listener behind TLS, Bearer auth, one remote HTTP route.
    Vps,
    /// Public listener behind TLS, self-hosted built-in OAuth 2.1 auth.
    VpsOauth,
    /// Loopback listener with a local Unix socket and a remote HTTP route.
    Hybrid,
}

impl Preset {
    /// The TOML document for this preset. It never contains secrets.
    pub fn template(self) -> &'static str {
        match self {
            Self::Local => LOCAL_TEMPLATE,
            Self::Vps => VPS_TEMPLATE,
            Self::VpsOauth => VPS_OAUTH_TEMPLATE,
            Self::Hybrid => HYBRID_TEMPLATE,
        }
    }
}

/// Generate a random alphanumeric Bearer token from the thread-local CSPRNG.
pub fn generate_token() -> String {
    random_alnum(TOKEN_LENGTH)
}

/// Generate fresh signing secret for a built-in OAuth 2.1 gateway.
pub fn generate_builtin_oauth_secrets() -> BuiltinOauthInitSecrets {
    BuiltinOauthInitSecrets {
        signing_secret: random_alnum(64),
    }
}

fn random_alnum(len: usize) -> String {
    Alphanumeric.sample_string(&mut rand::rng(), len)
}

fn ensure_writable_path(path: &Path, force: bool) -> anyhow::Result<()> {
    if path.exists() && !force {
        anyhow::bail!(
            "{} already exists; pass --force to overwrite",
            path.display()
        );
    }

    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .with_context(|| format!("failed to create {}", parent.display()))?;
    }
    Ok(())
}

/// Write the preset to `path` and return the generated token.
///
/// Refuses to overwrite an existing file unless `force` is set. Secrets are
/// not stored on disk; the configuration references them by environment variable name.
pub fn write_preset(path: &Path, preset: Preset, force: bool) -> anyhow::Result<String> {
    if preset == Preset::VpsOauth {
        return Ok(write_builtin_oauth_preset(path, force)?.signing_secret);
    }
    ensure_writable_path(path, force)?;
    std::fs::write(path, preset.template())
        .with_context(|| format!("failed to write {}", path.display()))?;
    Ok(generate_token())
}

/// Write a `vps-oauth` (`builtin_oauth`) pure-DCR Google SSO starter configuration
/// and return the generated signing secret. Only env var names are written to disk.
pub fn write_builtin_oauth_preset(
    path: &Path,
    force: bool,
) -> anyhow::Result<BuiltinOauthInitSecrets> {
    ensure_writable_path(path, force)?;
    let secrets = generate_builtin_oauth_secrets();
    std::fs::write(path, VPS_OAUTH_TEMPLATE)
        .with_context(|| format!("failed to write {}", path.display()))?;
    Ok(secrets)
}

const LOCAL_TEMPLATE: &str = r#"# mcpgate configuration (preset: local)
#
# Loopback only, no authentication. Switch [auth] to mode = "bearer" before
# binding to any other interface.

[server]
host = "127.0.0.1"
port = 8787

[auth]
mode = "none"

[routes.echo]
transport = "stdio"
command = "npx"
args = ["-y", "@modelcontextprotocol/server-everything"]
allowed_tools = ["echo", "ping"]
timeout_ms = 15000
"#;

const VPS_TEMPLATE: &str = r#"# mcpgate configuration (preset: vps)
#
# Public listener. Put a TLS terminating proxy or tunnel in front of it and set
# public_url to the address clients use. Export the token printed by
# `mcpgate init` as MCPGATE_TOKEN. For OIDC instead of a static token, replace
# [auth] with mode = "oauth", issuer, audience, and allowed_emails.

[server]
host = "0.0.0.0"
port = 8443
public_url = "https://gateway.example.com"

[auth]
mode = "bearer"
token_env = "MCPGATE_TOKEN"

[routes.search]
transport = "http"
url = "https://search.example.com/mcp"
allowed_tools = ["search", "fetch"]
timeout_ms = 30000
"#;

const VPS_OAUTH_TEMPLATE: &str = r#"# mcpgate configuration (preset: vps-oauth)
#
# Public listener with built-in self-hosted OAuth 2.1 (PKCE S256), stateless
# RFC 7591 dynamic client registration, and Google SSO login.
# Put a TLS terminating proxy or tunnel in front of it and set public_url to
# the HTTPS URL clients use.
#
# In Google Cloud Console -> APIs & Services -> Credentials -> OAuth 2.0 Client ID
# (Web application), register this Authorized redirect URI:
#   https://<your-domain>/oauth/callback/google
#
# Export MCPGATE_GOOGLE_CLIENT_ID, MCPGATE_GOOGLE_CLIENT_SECRET, and the
# MCPGATE_OAUTH_SIGNING_SECRET printed by `mcpgate init` from a chmod 600 env file.

[server]
host = "0.0.0.0"
port = 8443
public_url = "https://gateway.example.com"

[auth]
mode = "builtin_oauth"
google_client_id_env = "MCPGATE_GOOGLE_CLIENT_ID"
google_client_secret_env = "MCPGATE_GOOGLE_CLIENT_SECRET"
signing_secret_env = "MCPGATE_OAUTH_SIGNING_SECRET"
allowed_emails = ["you@example.com"]
registration_enabled = true
# Optional exact client redirect URI allow-list (empty allows any https:// and loopback http://):
# allowed_redirect_uris = ["https://claude.ai/api/mcp/auth_callback"]
access_token_ttl_secs = 3600
refresh_token_ttl_secs = 2592000

[routes.search]
transport = "http"
url = "https://search.example.com/mcp"
allowed_tools = ["search", "fetch"]
timeout_ms = 30000
"#;

const HYBRID_TEMPLATE: &str = r#"# mcpgate configuration (preset: hybrid)
#
# Loopback listener that fronts a local Unix socket and a remote HTTP upstream.
# Optional routes stay registered when their upstream is offline.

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
path = "/mcp"
allowed_tools = ["read_*", "list_*"]
denied_tools = ["write_*"]
optional = true

[routes.remote]
transport = "http"
url = "https://remote.example.com/mcp"
timeout_ms = 45000
optional = true
"#;
