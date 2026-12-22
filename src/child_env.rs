//! Safe baseline environment filtering for spawned child processes.
//!
//! `mcpgate` reads gateway credentials (such as `MCPGATE_TOKEN`) and per-route
//! secrets from its own process environment. Child processes (stdio MCP
//! servers, tunnel helpers, and shutdown helpers) must not inherit the full
//! parent environment; instead they receive only an explicit allowlist of safe
//! baseline system variables, plus any route-specific variables configured by
//! the operator.

use std::ffi::OsString;

use crate::config::{
    DEFAULT_GOOGLE_CLIENT_ID_ENV, DEFAULT_GOOGLE_CLIENT_SECRET_ENV,
    DEFAULT_OAUTH_CLIENT_SECRET_ENV, DEFAULT_OAUTH_SIGNING_SECRET_ENV,
};
use crate::proxy::admin::ADMIN_TOKEN_ENV;

/// Safe baseline system variables forwarded to spawned child processes when
/// present in the parent environment.
const BASELINE_KEYS: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "LANG",
    "TERM",
    "TMPDIR",
    "TZ",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
];

/// Safe baseline variable prefixes forwarded to spawned child processes.
const BASELINE_PREFIXES: &[&str] = &["LC_", "XDG_"];

/// Additional non-secret runtime variables forwarded to tunnel helpers.
const TUNNEL_EXTRA_KEYS: &[&str] = &["TAILSCALE_SOCKET"];

/// Return safe baseline environment variables for a `stdio` MCP server child.
pub(crate) fn stdio_env(excluded_env: Option<&str>) -> Vec<(OsString, OsString)> {
    stdio_env_from(std::env::vars_os(), excluded_env)
}

/// Return safe baseline environment variables for an external tunnel helper.
pub(crate) fn tunnel_env(excluded_env: Option<&str>) -> Vec<(OsString, OsString)> {
    tunnel_env_from(std::env::vars_os(), excluded_env)
}

fn stdio_env_from<I>(vars: I, excluded_env: Option<&str>) -> Vec<(OsString, OsString)>
where
    I: IntoIterator<Item = (OsString, OsString)>,
{
    filter_env(vars, &[], &always_excluded(excluded_env))
}

fn tunnel_env_from<I>(vars: I, excluded_env: Option<&str>) -> Vec<(OsString, OsString)>
where
    I: IntoIterator<Item = (OsString, OsString)>,
{
    filter_env(vars, TUNNEL_EXTRA_KEYS, &always_excluded(excluded_env))
}

/// Keys that never reach a child, whatever the allowlist admits, plus the
/// route-specific `excluded_env`.
fn always_excluded(excluded_env: Option<&str>) -> Vec<&str> {
    let mut excluded = vec![
        ADMIN_TOKEN_ENV,
        DEFAULT_OAUTH_CLIENT_SECRET_ENV,
        DEFAULT_GOOGLE_CLIENT_ID_ENV,
        DEFAULT_GOOGLE_CLIENT_SECRET_ENV,
        DEFAULT_OAUTH_SIGNING_SECRET_ENV,
    ];
    excluded.extend(excluded_env);
    excluded
}

/// Filter `vars` down to the safe baseline allowlist plus `extra_keys`, while
/// unconditionally excluding any key in `excluded_keys`.
pub(crate) fn filter_env<I>(
    vars: I,
    extra_keys: &[&str],
    excluded_keys: &[&str],
) -> Vec<(OsString, OsString)>
where
    I: IntoIterator<Item = (OsString, OsString)>,
{
    vars.into_iter()
        .filter(|(key, _)| {
            let Some(name) = key.to_str() else {
                return false;
            };
            if excluded_keys.contains(&name) {
                return false;
            }
            is_allowed_baseline_key(name) || extra_keys.contains(&name)
        })
        .collect()
}

fn is_allowed_baseline_key(name: &str) -> bool {
    BASELINE_KEYS.contains(&name)
        || BASELINE_PREFIXES
            .iter()
            .any(|prefix| name.starts_with(prefix))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pairs(items: &[(&str, &str)]) -> Vec<(OsString, OsString)> {
        items
            .iter()
            .map(|(k, v)| (OsString::from(k), OsString::from(v)))
            .collect()
    }

    fn keys(filtered: &[(OsString, OsString)]) -> Vec<String> {
        filtered
            .iter()
            .map(|(k, _)| k.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn baseline_allows_safe_system_vars_and_excludes_secrets() {
        let env = pairs(&[
            ("PATH", "/usr/bin:/bin"),
            ("HOME", "/home/alice"),
            ("USER", "alice"),
            ("LOGNAME", "alice"),
            ("SHELL", "/bin/sh"),
            ("LANG", "en_US.UTF-8"),
            ("LC_ALL", "C.UTF-8"),
            ("LC_CTYPE", "UTF-8"),
            ("TERM", "xterm-256color"),
            ("TMPDIR", "/tmp"),
            ("TZ", "UTC"),
            ("XDG_CONFIG_HOME", "/home/alice/.config"),
            ("XDG_STATE_HOME", "/home/alice/.local/state"),
            ("SSL_CERT_FILE", "/etc/ssl/certs/ca-certificates.crt"),
            ("SSL_CERT_DIR", "/etc/ssl/certs"),
            ("HTTP_PROXY", "http://proxy:8080"),
            ("HTTPS_PROXY", "http://proxy:8443"),
            ("NO_PROXY", "localhost,127.0.0.1"),
            ("http_proxy", "http://proxy:8080"),
            ("https_proxy", "http://proxy:8443"),
            ("no_proxy", "localhost"),
            ("MCPGATE_TOKEN", "secret-gateway-token"),
            ("OTHER_ROUTE_API_KEY", "secret-other-route-key"),
            ("AWS_SECRET_ACCESS_KEY", "secret-aws"),
            ("TAILSCALE_SOCKET", "/var/run/tailscale/tailscaled.sock"),
        ]);

        let stdio_filtered = filter_env(env.clone(), &[], &["MCPGATE_TOKEN"]);
        let stdio_keys = keys(&stdio_filtered);

        for expected in [
            "PATH",
            "HOME",
            "USER",
            "LOGNAME",
            "SHELL",
            "LANG",
            "LC_ALL",
            "LC_CTYPE",
            "TERM",
            "TMPDIR",
            "TZ",
            "XDG_CONFIG_HOME",
            "XDG_STATE_HOME",
            "SSL_CERT_FILE",
            "SSL_CERT_DIR",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "NO_PROXY",
            "http_proxy",
            "https_proxy",
            "no_proxy",
        ] {
            assert!(
                stdio_keys.iter().any(|k| k == expected),
                "expected {expected} in stdio baseline env"
            );
        }

        for forbidden in [
            "MCPGATE_TOKEN",
            "OTHER_ROUTE_API_KEY",
            "AWS_SECRET_ACCESS_KEY",
            "TAILSCALE_SOCKET",
        ] {
            assert!(
                !stdio_keys.iter().any(|k| k == forbidden),
                "unexpected {forbidden} in stdio baseline env"
            );
        }

        let tunnel_filtered = filter_env(env, TUNNEL_EXTRA_KEYS, &["MCPGATE_TOKEN"]);
        let tunnel_keys = keys(&tunnel_filtered);
        assert!(tunnel_keys.iter().any(|k| k == "TAILSCALE_SOCKET"));
        assert!(tunnel_keys.iter().any(|k| k == "XDG_CONFIG_HOME"));
        assert!(tunnel_keys.iter().any(|k| k == "XDG_STATE_HOME"));
        assert!(!tunnel_keys.iter().any(|k| k == "MCPGATE_TOKEN"));
        assert!(!tunnel_keys.iter().any(|k| k == "OTHER_ROUTE_API_KEY"));
    }

    #[test]
    fn admin_token_is_excluded_from_stdio_and_tunnel_children() {
        let env = pairs(&[
            ("PATH", "/usr/bin"),
            ("MCPGATE_ADMIN_TOKEN", "admin-secret"),
            ("MCPGATE_GOOGLE_CLIENT_ID", "google-client-id"),
            ("MCPGATE_GOOGLE_CLIENT_SECRET", "google-client-secret"),
            ("MCPGATE_OAUTH_CLIENT_SECRET", "oauth-client-secret"),
            ("MCPGATE_OAUTH_SIGNING_SECRET", "oauth-signing-secret"),
            ("TAILSCALE_SOCKET", "/var/run/tailscale/tailscaled.sock"),
        ]);

        let stdio_keys = keys(&stdio_env_from(env.clone(), None));
        assert!(stdio_keys.iter().any(|k| k == "PATH"));
        for secret in [
            ADMIN_TOKEN_ENV,
            DEFAULT_GOOGLE_CLIENT_ID_ENV,
            DEFAULT_GOOGLE_CLIENT_SECRET_ENV,
            DEFAULT_OAUTH_CLIENT_SECRET_ENV,
            DEFAULT_OAUTH_SIGNING_SECRET_ENV,
        ] {
            assert!(!stdio_keys.iter().any(|k| k == secret));
        }

        let tunnel_keys = keys(&tunnel_env_from(env.clone(), None));
        assert!(tunnel_keys.iter().any(|k| k == "TAILSCALE_SOCKET"));
        for secret in [
            ADMIN_TOKEN_ENV,
            DEFAULT_GOOGLE_CLIENT_ID_ENV,
            DEFAULT_GOOGLE_CLIENT_SECRET_ENV,
            DEFAULT_OAUTH_CLIENT_SECRET_ENV,
            DEFAULT_OAUTH_SIGNING_SECRET_ENV,
        ] {
            assert!(!tunnel_keys.iter().any(|k| k == secret));
        }

        // Still excluded when the route-specific exclusion is absent or different.
        let stdio_other = keys(&stdio_env_from(env, Some("OTHER_ROUTE_API_KEY")));
        assert!(!stdio_other.iter().any(|k| k == ADMIN_TOKEN_ENV));
    }

    #[test]
    fn explicit_exclusion_overrides_allowlist_prefixes() {
        let env = pairs(&[
            ("PATH", "/usr/bin"),
            ("XDG_CUSTOM_TOKEN", "should-not-leak"),
            ("XDG_CONFIG_HOME", "/home/alice/.config"),
        ]);

        let filtered = filter_env(env, &[], &["XDG_CUSTOM_TOKEN"]);
        let filtered_keys = keys(&filtered);

        assert!(filtered_keys.iter().any(|k| k == "PATH"));
        assert!(filtered_keys.iter().any(|k| k == "XDG_CONFIG_HOME"));
        assert!(!filtered_keys.iter().any(|k| k == "XDG_CUSTOM_TOKEN"));
    }
}
