# mcpgate

**English** | [한국어](README.ko.md)

`mcpgate` puts a single MCP endpoint (`/mcp`) in front of multiple MCP servers, so clients connect once instead of managing every upstream separately. It enforces per-route tool filtering (`allowed_tools` and `denied_tools`), provides built-in Google SSO with `allowed_emails` and Dynamic Client Registration (DCR), and ships as a single Rust binary for local, VPS, and hybrid setups.

## Option 1: Set up with an AI Agent (Easiest)

Give [docs/SETUP_FOR_AGENT.md](docs/SETUP_FOR_AGENT.md) to Claude Code, Gemini CLI, or Antigravity. The agent follows the checklist to install `mcpgate`, print your exact Google OAuth Redirect URI, configure `mcpgate.toml`, store credentials in a `chmod 600` env file, and verify `/healthz` and OAuth discovery metadata.

## Option 2: 3-Step Quickstart (Gemini / Claude Custom Connector)

### Step 1: Install the binary

Linux and macOS (`x86_64` or `arm64`). The installer verifies the `.sha256` checksum before installing and writes nothing if verification fails.

```sh
curl -fsSL https://raw.githubusercontent.com/hjlee83/mcpgate/main/scripts/install.sh | sh
```

Optional env overrides: `MCPGATE_VERSION` (default: `latest`) and `MCPGATE_INSTALL_DIR` (default: `/usr/local/bin` when writable, otherwise `$HOME/.local/bin`).

To build from source instead (Rust 1.85+):

```sh
cargo install --path .
```

Docker is optional; see [Docker (optional)](#docker-optional) below.

### Step 2: Configure Google SSO and start `mcpgate`

Generate a `vps-oauth` starter config and a signing secret:

```sh
mcpgate init --preset vps-oauth
```

1. Edit `mcpgate.toml`:
   - Set `server.public_url` to your HTTPS address (for example `https://gateway.example.com`).
   - Set `allowed_emails` to the Google account(s) allowed to connect.
   - If you run behind a TLS proxy such as Caddy, set `server.host = "127.0.0.1"` so the plain HTTP port is not exposed directly.
2. In **Google Cloud Console** -> **APIs & Services** -> **Credentials** -> **OAuth 2.0 Client ID** (**Web application**), add this **Authorized redirect URI**:

   ```text
   https://<your-domain>/oauth/callback/google
   ```

3. Store the credentials in a `chmod 600` env file and load them (never commit or print them):

   ```sh
   export MCPGATE_GOOGLE_CLIENT_ID='<from Google Cloud Console>'
   export MCPGATE_GOOGLE_CLIENT_SECRET='<from Google Cloud Console>'
   export MCPGATE_OAUTH_SIGNING_SECRET='<printed by init>'
   ```

4. Start the gateway:

   ```sh
   mcpgate serve -c mcpgate.toml
   ```

   Without your own domain, pass `--tunnel tailscale` (requires Tailscale with Funnel enabled) to expose `server.port` on an `https://*.ts.net` URL. Set `server.public_url` to the printed URL and restart so OAuth clients receive the matching issuer and redirect URI.

Verify that discovery responds:

```sh
curl -s https://<your-domain>/healthz
curl -s https://<your-domain>/.well-known/oauth-authorization-server
```

### Step 3: Connect from Gemini or Claude

Open your custom MCP connector settings in Gemini (`gemini.google.com`) or Claude and enter only the **MCP Server URL**:

```text
https://<your-domain>/mcp
```

Because DCR is enabled by default (`registration_enabled = true`), you do not need to copy a Client ID or Client Secret into the client. Sign in with an email listed in `allowed_emails` when prompted.

## Adding MCP servers

### Static config (`mcpgate.toml`)

Add `[routes.<name>]` tables using `http`, `stdio`, or `unix` transport. Values support `${NAME}` and `${NAME:-fallback}` environment variable expansion.

```toml
[routes.search]
transport = "http"
url = "https://search.example.com/mcp"
allowed_tools = ["search", "fetch"]   # globs; omit to allow all not denied
denied_tools = ["shell_*"]            # always rejected
timeout_ms = 30000

[routes.local_fs]
transport = "unix"
socket = "/run/mcpgate/files.sock"
path = "/mcp"
allowed_tools = ["read_*", "list_*"]
denied_tools = ["write_*"]
optional = true                       # keep gateway healthy when offline

[routes.echo]
transport = "stdio"
command = "npx"
args = ["-y", "@modelcontextprotocol/server-everything"]
allowed_tools = ["echo", "ping"]
```

Clients can call each route directly at `POST /{route}` or use the single `POST /mcp` endpoint, which exposes `search_tools(query, service?, limit?)` and `call_tool(tool_name, arguments?)` with qualified names such as `local_fs__read_file`. Reserved route names are `mcp`, `admin`, and `healthz`; names may use ASCII letters, digits, `-`, and `_`, and cannot contain `__`.

### Runtime routes (Admin API)

Set `MCPGATE_ADMIN_TOKEN` to enable `/admin/*` (separate from `[auth]`; returns `404` when unset):

```sh
export MCPGATE_ADMIN_TOKEN="$(openssl rand -hex 32)"
ADMIN="Authorization: Bearer $MCPGATE_ADMIN_TOKEN"

curl -s -H "$ADMIN" http://127.0.0.1:8787/admin/routes

curl -s -X POST -H "$ADMIN" -H "Content-Type: application/json" \
  -d '{"name":"docs","transport":"http","url":"https://docs.example.com/mcp","allowed_tools":["read_*"]}' \
  http://127.0.0.1:8787/admin/routes

curl -s -H "$ADMIN" http://127.0.0.1:8787/admin/routes/docs/health
curl -s -X DELETE -H "$ADMIN" http://127.0.0.1:8787/admin/routes/docs
```

Runtime routes accept `http` and `unix` only (`stdio` is refused), take effect immediately, and live in memory only. A restart reloads `mcpgate.toml`. See [skills/mcpgate-setup/SKILL.md](skills/mcpgate-setup/SKILL.md) for the full agent workflow.

## Auth modes

| Mode | Preset / Example | Summary |
|---|---|---|
| `none` | `local` (`examples/local.toml`) | No auth. Loopback only (`127.0.0.1`, `::1`, `localhost`); rejected with `--tunnel`. |
| `bearer` | `vps`, `hybrid` (`examples/hybrid.toml`) | Static Bearer token from `token_env` (presets use `MCPGATE_TOKEN`), compared in constant time. |
| `oauth` | `examples/vps.toml` | External OIDC provider. Validates RS256 tokens via JWKS and optional `allowed_emails`. |
| `builtin_oauth` | `vps-oauth` | Built-in OAuth 2.1 with Google SSO, PKCE S256, RFC 7591 DCR, and required `allowed_emails`. |

## CLI reference

| Command | Purpose |
|---|---|
| `mcpgate init [--preset local\|vps\|vps-oauth\|hybrid] [--path mcpgate.toml] [--force]` | Write a starter config and print generated credentials once (never saved to disk). |
| `mcpgate inspect -c <config> [--json]` | Probe routes with `tools/list` and show `ALLOWED`, `BLOCKED`, or `OFFLINE` per tool (`--json` prints the effective config). |
| `mcpgate serve -c <config> [--tunnel tailscale\|cloudflared]` | Validate config and start the gateway, optionally exposing `server.port` through a tunnel helper. |

In `--tunnel` mode, `tailscale` runs `tailscale funnel <port>` and `cloudflared` runs `cloudflared tunnel --url http://127.0.0.1:<port>`. Because `/admin/*` is exposed along with every other route, leave `MCPGATE_ADMIN_TOKEN` unset unless you need it.

## Security highlights

- **Loopback enforcement**: `auth.mode = "none"` is rejected on non-loopback hosts and whenever `--tunnel` is set.
- **No secrets in TOML**: Tokens, Google OAuth credentials, and signing secrets are read only from environment variables.
- **Verified Google SSO**: Enforces PKCE S256, one-time expiring `state` nonces, `email_verified = true`, and case-insensitive `allowed_emails` matching re-checked on every request.
- **Stateless DCR**: `POST /oauth/register` signs client metadata with a key derived from `MCPGATE_OAUTH_SIGNING_SECRET`. Set `registration_enabled = false` to restrict to a static `client_id`, or set `allowed_redirect_uris` for an exact allow-list.
- **Host, Origin, and tool policy**: Enforces `Host` and `Origin` checks on every path, blocks denied tools before forwarding, logs structured audit events per request, and compiles with `#![forbid(unsafe_code)]`.
- **Out of scope**: OIDC token revocation, token-level rate limiting, and TLS termination (use Caddy or a tunnel).

## Docker (optional)

`docker-compose.yml` builds a multi-stage `distroless/cc-debian12:nonroot` image (UID `65532`, read-only root filesystem, no shell), mounts `./mcpgate.toml`, reads `MCPGATE_TOKEN` from the host, and publishes `127.0.0.1:8443`.

```sh
mcpgate init --preset vps --path ./mcpgate.toml
export MCPGATE_TOKEN='<token printed by init>'
docker compose up --build
```

## Development

```sh
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test
```

## License

Dual-licensed under the [MIT License](LICENSE) or the [Apache License, Version 2.0](LICENSE-APACHE), at your option.
