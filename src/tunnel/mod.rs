//! Optional public tunnel for `mcpgate serve --tunnel`.
//!
//! A tunnel is an external helper process (`tailscale funnel` or
//! `cloudflared tunnel`) that exposes the local listener on a public HTTPS
//! URL. mcpgate only locates the binary, starts it, reports the URL it prints,
//! and stops it on shutdown.

use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use clap::ValueEnum;
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::{Child, Command};

/// How long a tunnel gets to exit after SIGINT before it is killed.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

/// Supported tunnel helpers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum TunnelKind {
    /// Tailscale Funnel: `tailscale funnel <port>`.
    Tailscale,
    /// Cloudflare quick tunnel: `cloudflared tunnel --url http://127.0.0.1:<port>`.
    Cloudflared,
}

/// Failures while starting a tunnel.
#[derive(Debug, thiserror::Error)]
pub enum TunnelError {
    /// The helper binary is not on `PATH`.
    #[error("tunnel binary `{0}` was not found on PATH")]
    MissingBinary(String),
    /// The helper process could not be started.
    #[error("failed to start tunnel `{binary}`: {source}")]
    Spawn {
        binary: String,
        #[source]
        source: std::io::Error,
    },
}

impl TunnelKind {
    /// Executable name looked up on `PATH`.
    pub fn binary(self) -> &'static str {
        match self {
            Self::Tailscale => "tailscale",
            Self::Cloudflared => "cloudflared",
        }
    }

    /// Host suffix of the public URLs this helper hands out. Used to ignore
    /// unrelated links the helper prints, such as its own website.
    pub fn url_suffix(self) -> &'static str {
        match self {
            Self::Tailscale => ".ts.net",
            Self::Cloudflared => ".trycloudflare.com",
        }
    }

    /// Arguments that point the helper at the local listener on `port`.
    pub fn args(self, port: u16) -> Vec<String> {
        match self {
            Self::Tailscale => vec!["funnel".to_string(), port.to_string()],
            Self::Cloudflared => vec![
                "tunnel".to_string(),
                "--url".to_string(),
                format!("http://127.0.0.1:{port}"),
            ],
        }
    }

    /// Locate the helper binary, failing when it is not installed.
    pub fn locate(self) -> Result<PathBuf, TunnelError> {
        find_on_path(self.binary())
            .ok_or_else(|| TunnelError::MissingBinary(self.binary().to_string()))
    }

    /// Start the helper for the listener on `port`, excluding `excluded_env`
    /// (such as a configured `auth.token_env`) from the allowlisted baseline
    /// environment forwarded to the child.
    ///
    /// The helper's output is scanned for a public URL, which is logged as
    /// soon as it appears. The child is killed if the returned [`Tunnel`] is
    /// dropped without calling [`Tunnel::shutdown`].
    pub fn spawn_excluding(
        self,
        port: u16,
        excluded_env: Option<&str>,
    ) -> Result<Tunnel, TunnelError> {
        let binary = self.locate()?;
        let mut child = Command::new(&binary)
            .env_clear()
            .envs(crate::child_env::tunnel_env(excluded_env))
            .args(self.args(port))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .map_err(|source| TunnelError::Spawn {
                binary: self.binary().to_string(),
                source,
            })?;

        if let Some(stdout) = child.stdout.take() {
            tokio::spawn(report_output(self, BufReader::new(stdout)));
        }
        if let Some(stderr) = child.stderr.take() {
            tokio::spawn(report_output(self, BufReader::new(stderr)));
        }

        Ok(Tunnel { child, kind: self })
    }
}

/// A running tunnel helper process.
pub struct Tunnel {
    child: Child,
    kind: TunnelKind,
}

impl Tunnel {
    /// Stop the helper: SIGINT first so it can clean up, then SIGKILL after a
    /// grace period.
    pub async fn shutdown(mut self) {
        if let Some(pid) = self.child.id() {
            // `kill` sends SIGINT without the `unsafe` FFI call the crate forbids.
            let mut kill = Command::new("kill");
            kill.env_clear();
            if let Some(path) = std::env::var_os("PATH") {
                kill.env("PATH", path);
            }
            let _ = kill.arg("-INT").arg(pid.to_string()).status().await;
        }

        if tokio::time::timeout(SHUTDOWN_GRACE, self.child.wait())
            .await
            .is_err()
        {
            tracing::warn!(
                binary = self.kind.binary(),
                "tunnel ignored SIGINT; killing it"
            );
            let _ = self.child.start_kill();
            let _ = self.child.wait().await;
        }
        tracing::info!(binary = self.kind.binary(), "tunnel stopped");
    }
}

/// Forward helper output to the log, announcing any public URL it prints.
async fn report_output<R>(kind: TunnelKind, reader: BufReader<R>)
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut lines = reader.lines();
    while let Ok(Some(line)) = lines.next_line().await {
        match extract_public_url(kind, &line) {
            Some(url) => tracing::info!(public_url = %url, "tunnel is public"),
            None => tracing::debug!(target: "tunnel", "{line}"),
        }
    }
}

/// Return the first `https://` URL in `line` whose host ends with the public
/// suffix of `kind`, without trailing punctuation.
pub fn extract_public_url(kind: TunnelKind, line: &str) -> Option<String> {
    const SCHEME: &str = "https://";
    let suffix = kind.url_suffix();

    let mut rest = line;
    while let Some(start) = rest.find(SCHEME) {
        let candidate: String = rest[start..]
            .chars()
            .take_while(|character| !character.is_whitespace())
            .collect();
        let url = candidate.trim_end_matches(|character: char| {
            matches!(character, '.' | ',' | ';' | ')' | ']' | '"' | '\'')
        });
        let host = url[SCHEME.len()..].split('/').next().unwrap_or_default();
        if host.ends_with(suffix) && host.len() > suffix.len() {
            return Some(url.to_string());
        }
        rest = &rest[start + SCHEME.len()..];
    }
    None
}

/// Search `PATH` for an executable file named `name`.
pub fn find_on_path(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    std::env::split_paths(&path)
        .map(|directory| directory.join(name))
        .find(|candidate| is_executable(candidate))
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;

    path.metadata()
        .is_ok_and(|metadata| metadata.is_file() && metadata.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_executable(path: &Path) -> bool {
    path.is_file()
}
