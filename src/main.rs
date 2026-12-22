//! Command-line entry point for mcpgate.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::Arc;

use clap::{Parser, Subcommand};
use mcpgate::auth::{AuthProvider, BearerAuth, BuiltinOAuthProvider, NoneAuth, OAuthProvider};
use mcpgate::cli::{self, init::Preset};
use mcpgate::config::{AuthConfig, GatewayConfig};
use mcpgate::proxy::admin::ADMIN_TOKEN_ENV;
use mcpgate::proxy::{ProxyState, build_router};
use mcpgate::tunnel::TunnelKind;
use tokio::signal::unix::SignalKind;

#[derive(Debug, Parser)]
#[command(
    name = "mcpgate",
    version,
    about = "Lightweight, security-first MCP gateway"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Write a starter configuration file and print generated credentials.
    Init {
        /// Destination path.
        #[arg(long, short, default_value = "mcpgate.toml")]
        path: PathBuf,
        /// Starter shape to write.
        #[arg(long, value_enum, default_value_t = Preset::Local)]
        preset: Preset,
        /// Overwrite an existing file.
        #[arg(long)]
        force: bool,
    },
    /// Validate the configuration and run the gateway.
    Serve {
        /// Configuration file to load.
        #[arg(long, short, default_value = "mcpgate.toml")]
        config: PathBuf,
        /// Expose the listener on a public URL through a tunnel helper.
        #[arg(long, value_enum)]
        tunnel: Option<TunnelKind>,
    },
    /// Probe each route with `tools/list` and show which tools the policy allows.
    Inspect {
        /// Configuration file to load.
        #[arg(long, short, default_value = "mcpgate.toml")]
        config: PathBuf,
        /// Emit the effective configuration as JSON instead of probing routes.
        #[arg(long)]
        json: bool,
    },
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(false)
        .init();

    match Cli::parse().command {
        Command::Init {
            path,
            preset,
            force,
        } => init(&path, preset, force),
        Command::Serve { config, tunnel } => serve(&config, tunnel).await,
        Command::Inspect { config, json } => inspect(&config, json).await,
    }
}

fn init(path: &Path, preset: Preset, force: bool) -> anyhow::Result<()> {
    if preset == Preset::VpsOauth {
        let secrets = cli::init::write_builtin_oauth_preset(path, force)?;
        println!("wrote starter configuration to {}", path.display());
        println!();
        println!("Google SSO + built-in OAuth 2.1 (pure DCR) setup:");
        println!(
            "  1. Edit `allowed_emails` in {} with authorized Google account email(s).",
            path.display()
        );
        println!("  2. Set `server.public_url` to your HTTPS gateway domain.");
        println!(
            "  3. In Google Cloud Console -> Credentials -> OAuth 2.0 Client ID (Web application),"
        );
        println!("     add Authorized redirect URI: https://<your-domain>/oauth/callback/google");
        println!("  4. Store these variables in a chmod 600 env file (signing secret shown once):");
        println!();
        println!(
            "export {}=<your-google-client-id>",
            cli::init::GOOGLE_CLIENT_ID_ENV
        );
        println!(
            "export {}=<your-google-client-secret>",
            cli::init::GOOGLE_CLIENT_SECRET_ENV
        );
        println!(
            "export {}={}",
            cli::init::OAUTH_SIGNING_SECRET_ENV,
            secrets.signing_secret
        );
        return Ok(());
    }

    let token = cli::init::write_preset(path, preset, force)?;
    println!("wrote starter configuration to {}", path.display());
    println!();
    println!("Bearer token (shown once; the file only references it by name):");
    println!("  {token}");
    println!();
    println!("export {}={token}", cli::init::TOKEN_ENV);
    Ok(())
}

async fn serve(path: &Path, tunnel: Option<TunnelKind>) -> anyhow::Result<()> {
    let config = GatewayConfig::load(path)?;
    config.validate_for_serve(tunnel.is_some())?;

    let auth: Arc<dyn AuthProvider> = match &config.auth {
        AuthConfig::None => Arc::new(NoneAuth),
        AuthConfig::Bearer { token_env } => Arc::new(BearerAuth::from_env(token_env)?),
        AuthConfig::Oauth {
            issuer,
            audience,
            allowed_emails,
        } => {
            let resource = config.server.public_url.clone().unwrap_or_default();
            Arc::new(OAuthProvider::new(
                issuer.as_str(),
                audience.as_str(),
                allowed_emails.clone(),
                resource,
            )?)
        }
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
            let public_url = config.server.public_url.clone().unwrap_or_default();
            Arc::new(BuiltinOAuthProvider::from_env(
                public_url,
                client_id.as_deref(),
                client_secret_env,
                google_client_id_env,
                google_client_secret_env,
                allowed_emails.clone(),
                signing_secret_env,
                allowed_redirect_uris.clone(),
                *access_token_ttl_secs,
                *refresh_token_ttl_secs,
                *registration_enabled,
            )?)
        }
    };

    // Fail before binding if the tunnel helper is missing.
    if let Some(kind) = tunnel {
        kind.locate()?;
    }

    let (registry, shared_http_client) = cli::build_registry_with_http_client(&config)?;
    let admin_auth = admin_auth_from_env();
    if admin_auth.is_some() {
        tracing::info!("admin API enabled under /admin");
    }
    let mut state = ProxyState::new(auth, registry)
        .with_server_config(&config.server)
        .with_admin_auth(admin_auth);
    if let Some(client) = shared_http_client {
        state = state.with_http_client(client);
    }
    let state = Arc::new(state);
    let app = build_router(Arc::clone(&state));

    let listener =
        tokio::net::TcpListener::bind((config.server.host.as_str(), config.server.port)).await?;

    tracing::info!(
        address = %listener.local_addr()?,
        auth = config.auth.mode(),
        routes = config.routes.len(),
        "mcpgate is listening"
    );

    // Load the `/mcp` tool catalog in the background so a slow upstream never delays startup.
    let catalog_state = Arc::clone(&state);
    tokio::spawn(async move {
        catalog_state.refresh_tools().await;
    });

    let tunnel = tunnel
        .map(|kind| kind.spawn_excluding(config.server.port, config.auth.token_env()))
        .transpose()?;

    let served = axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await;

    if let Some(tunnel) = tunnel {
        tunnel.shutdown().await;
    }
    served?;
    Ok(())
}

/// Admin API authenticator from `MCPGATE_ADMIN_TOKEN`. An unset or empty value disables the API.
fn admin_auth_from_env() -> Option<BearerAuth> {
    std::env::var(ADMIN_TOKEN_ENV)
        .ok()
        .filter(|token| !token.is_empty())
        .map(BearerAuth::new)
}

/// Resolve on the first SIGINT (Ctrl-C) or SIGTERM.
async fn shutdown_signal() {
    let terminate = async {
        match tokio::signal::unix::signal(SignalKind::terminate()) {
            Ok(mut stream) => {
                stream.recv().await;
            }
            Err(error) => {
                tracing::warn!(%error, "cannot listen for SIGTERM");
                std::future::pending::<()>().await;
            }
        }
    };

    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = terminate => {}
    }
    tracing::info!("shutdown signal received; stopping");
}

async fn inspect(path: &Path, json: bool) -> anyhow::Result<()> {
    let config = GatewayConfig::load(path)?;
    config.validate()?;

    if json {
        println!("{}", serde_json::to_string_pretty(&config)?);
        return Ok(());
    }

    println!(
        "auth: {}  listen: {}:{}",
        config.auth.mode(),
        config.server.host,
        config.server.port
    );
    let reports = cli::inspect::probe(&config).await;
    print!("{}", cli::inspect::render(&reports));

    if cli::inspect::has_failures(&reports) {
        anyhow::bail!("one or more required routes could not be probed");
    }
    Ok(())
}
