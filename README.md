# mcpgate

**English** | [한국어](README.ko.md)

Connect all your MCP servers (GitHub, local PC, VPS, internal HTTP/Unix tools) to **Gemini Custom Connectors (`gemini.google.com`)** through **one HTTPS endpoint (`/mcp`)** with **1-click Google login**.

![mcpgate overview](docs/assets/mcpgate-overview.png)

## Why mcpgate?

| Benefit | How it works |
|---|---|
| **Fixed 2-Tool Token Budget** | No matter how many MCP servers or dozens of tools you connect, `/mcp` exposes only `search_tools` and `call_tool` to Gemini — keeping tool-schema token overhead tiny and constant. |
| **Speed (Rust Single Binary)** | No Docker or Node/Python runtime required. Raw JSON passthrough, shared HTTP connection pooling, and precomputed prefix search add minimal overhead. |
| **Scalability & Isolation** | Mix `http`, `unix`, and local `stdio` servers behind one URL, add or remove routes at runtime via `POST /admin/routes` without restarting, and isolate failing upstreams as `degraded` without taking down the rest. |
| **Security by Default** | Google SSO with mandatory `allowed_emails`, stateless DCR with PKCE `S256`, per-route `allowed_tools`/`denied_tools` filtering, and `#![forbid(unsafe_code)]`. |

## 1-Prompt Setup with Your AI Agent (Recommended)

Paste this prompt into **your AI coding agent (such as Gemini CLI)**:

```text
Read https://raw.githubusercontent.com/hjlee83/mcpgate/main/docs/SETUP_FOR_AGENT.md and set up mcpgate on this machine with Google SSO.
```

The agent installs the single binary, configures `mcpgate.toml`, stores credentials in a `chmod 600` env file, verifies `/healthz` and OAuth discovery, and prints your exact Google OAuth Redirect URI.

**All you do manually:**

1. Paste that 1 Redirect URI into **Google Cloud Console**.
2. Enter `https://<your-domain>/mcp` in **Gemini Custom Connectors** (`gemini.google.com`).

## Manual Setup (4 Steps)

1. **Install the single binary** (Linux/macOS, `x86_64` or `arm64`; verifies `.sha256` before installing):

   ```sh
   curl -fsSL https://raw.githubusercontent.com/hjlee83/mcpgate/main/scripts/install.sh | sh
   ```

2. **Generate starter config and expose HTTPS**:

   ```sh
   mcpgate init --preset vps-oauth
   ```

   Put Caddy in front of `127.0.0.1:8443` (with `server.host = "127.0.0.1"`), or pass `--tunnel tailscale` to `mcpgate serve` if you have no domain.

3. **Configure Google SSO and start the gateway**:

   In **Google Cloud Console** -> **Credentials** -> **OAuth 2.0 Client ID** (**Web application**), register:

   ```text
   https://<your-domain>/oauth/callback/google
   ```

   Set `server.public_url = "https://<your-domain>"` and `allowed_emails = ["you@example.com"]` in `mcpgate.toml`, export the credentials (store them in a `chmod 600` env file), and run `mcpgate serve`:

   ```sh
   export MCPGATE_GOOGLE_CLIENT_ID='<from Google Cloud Console>'
   export MCPGATE_GOOGLE_CLIENT_SECRET='<from Google Cloud Console>'
   export MCPGATE_OAUTH_SIGNING_SECRET='<printed by init>'
   mcpgate serve -c mcpgate.toml
   ```

4. **Connect from Gemini (`gemini.google.com`)**:

   Add `https://<your-domain>/mcp` as a Gemini Custom Connector (no Client ID or Secret needed thanks to DCR) and sign in with Google.

## Adding MCP Servers

Add `[routes.<name>]` entries to `mcpgate.toml` (`${NAME}` and `${NAME:-fallback}` env expansion supported):

```toml
[routes.github]
transport = "http"
url = "https://github-mcp.example.com/mcp"
allowed_tools = ["search_*", "get_*", "list_*"]

[routes.local]
transport = "stdio"
command = "npx"
args = ["-y", "@modelcontextprotocol/server-filesystem", "/path/to/workspace"]
denied_tools = ["delete_*", "write_*"]
optional = true
```

Add or remove `http`/`unix` routes at runtime without restarting via `POST /admin/routes` (when `MCPGATE_ADMIN_TOKEN` is set). See [skills/mcpgate-setup/SKILL.md](skills/mcpgate-setup/SKILL.md) for the full agent workflow.

## Deep Dive & Reference

<details>
<summary>Security Model (How mcpgate protects your machine)</summary>

### Authentication & Access Control

- **Verified Google SSO**: Enforces PKCE `S256`, short-lived HMAC-signed `state` nonces, `email_verified == true`, and case-insensitive `allowed_emails` matching re-checked on every request and token refresh.
- **Stateless DCR (RFC 7591)**: `POST /oauth/register` signs client metadata with HMAC-SHA256 derived from `MCPGATE_OAUTH_SIGNING_SECRET`, avoiding database or memory-exhaustion DoS. Set `registration_enabled = false` for a static `client_id`, or `allowed_redirect_uris` for an exact allow-list.
- **Rotating Refresh Tokens & Revocation**: Issues 30-day refresh tokens that rotate atomically on use, rejecting concurrent reuse. Supports RFC 7009 revocation at `POST /oauth/revoke`.
- **Loopback Enforcement**: `auth.mode = "none"` is rejected on non-loopback bind addresses and whenever `--tunnel` is set.

### Tool & Request Guardrails

- **Per-Route Tool Filtering**: `allowed_tools` and `denied_tools` globs are enforced on both `tools/list` and `tools/call` before forwarding to any upstream.
- **Host & Origin Validation**: Checks `Host` (`421`) and `Origin` (`403`) on every path, including `/healthz`, `/mcp`, and `/admin/*`.
- **SSRF & Redirect Protection**: `HttpTransport` blocks 3xx redirects automatically to prevent SSRF and Authorization-header leakage.
- **Response Size Cap**: Upstream responses are capped at `8 MiB` by default (`DEFAULT_MAX_RESPONSE_BYTES`).
- **Audit Log Sanitization**: Structured audit JSON escapes control characters and Unicode line/paragraph separators to keep events single-line and neutralize log injection.
- **Audit Metrics**: Audit events carry `response_bytes`, `is_error`, and `args_hmac` (a truncated HMAC-SHA256 of the tool arguments, never the arguments). Set `MCPGATE_AUDIT_HMAC_KEY` to compare hashes across restarts; otherwise a random key is generated at startup.
- **Embedded Resource Inlining**: `/mcp` `call_tool` results turn `resource` blocks that carry text into `text` blocks, because some connectors ignore resources. One result inlines up to 64 KiB and announces any truncation. Change the budget with `inline_resource_max_bytes` under `[server]`, or set it to `0` to pass results through unchanged. Direct `/{route}` requests are never rewritten.
- **Child Process Env Isolation**: `stdio` child processes start with a cleared environment (`env_clear()`), stripping host secret env vars before passing only safe defaults and explicit route env entries.
- **No Secrets in TOML & Memory Safety**: Credentials are read only from environment variables, and the crate compiles with `#![forbid(unsafe_code)]`.

Out of scope: TLS termination (use Caddy or a tunnel) and token-level rate limiting.

</details>

<details>
<summary>Other Auth Modes, CLI Reference & Optional Docker</summary>

Note: `mcpgate` implements standard MCP Streamable HTTP with OAuth 2.1; setup guides target Gemini Custom Connectors (`gemini.google.com`).

### Auth Modes

| Mode | Preset / Example | Summary |
|---|---|---|
| `builtin_oauth` | `vps-oauth` | Built-in OAuth 2.1 with Google SSO, PKCE `S256`, RFC 7591 DCR, and mandatory `allowed_emails`. |
| `oauth` | `examples/vps.toml` | External OIDC provider validating RS256 JWTs via JWKS and optional `allowed_emails`. |
| `bearer` | `vps`, `hybrid` (`examples/hybrid.toml`) | Static Bearer token from `token_env` (`MCPGATE_TOKEN`), compared in constant time. |
| `none` | `local` (`examples/local.toml`) | No auth; loopback only (`127.0.0.1`, `::1`, `localhost`), rejected with `--tunnel`. |

### CLI Reference

| Command | Purpose |
|---|---|
| `mcpgate init [--preset local\|vps\|vps-oauth\|hybrid] [--path mcpgate.toml] [--force]` | Write a starter config and print generated credentials once (never written to disk). |
| `mcpgate inspect -c <config> [--json]` | Probe routes with `tools/list` and print `ALLOWED`, `BLOCKED`, or `OFFLINE` per tool. |
| `mcpgate serve -c <config> [--tunnel tailscale\|cloudflared]` | Validate config and start the gateway, optionally exposing `server.port` through a tunnel. |

### Runtime Admin API (`/admin/routes`)

Enabled only when `MCPGATE_ADMIN_TOKEN` is set (returns `404` otherwise); send `Authorization: Bearer $MCPGATE_ADMIN_TOKEN`. Changes stay in memory and accept `http` and `unix` only (`stdio` is refused).

- `GET /admin/routes` — list active routes and status
- `POST /admin/routes` — register a route at runtime (`name`, `transport`, `url`/`socket`, optional `allowed_tools`/`denied_tools`)
- `GET /admin/routes/{name}/health` — check one route's health
- `DELETE /admin/routes/{name}` — remove a route at runtime

Note: `--tunnel` exposes `/admin/*` along with every other route; leave `MCPGATE_ADMIN_TOKEN` unset unless needed.

### Docker (optional)

`docker-compose.yml` builds a `distroless/cc-debian12:nonroot` image (UID `65532`, read-only rootfs, no shell), mounts `./mcpgate.toml` read-only, and binds `127.0.0.1:8443`:

```sh
mcpgate init --preset vps --path ./mcpgate.toml
export MCPGATE_TOKEN='<token printed by init>'
docker compose up --build
```

### Build from Source & Development

Requires Rust 1.85+.

```sh
cargo install --path .
cargo fmt --all && cargo clippy --all-targets -- -D warnings && cargo test
```

</details>

## License

Dual-licensed under the [MIT License](LICENSE) or [Apache License, Version 2.0](LICENSE-APACHE), at your option.
