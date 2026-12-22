# mcpgate Setup for AI Agents

> **Created**: 2026-12-22 00:37 KST  
> **Last updated**: 2026-12-22 12:28 KST  
> **Modified by**: Gemini, Antigravity  
> **Version**: 1.1.0  

This document tells an AI agent how to install and run mcpgate on a PC or a VPS, with or without a domain name. Follow the sections in order. Each step gives the command and the check that shows it worked. Section 8 lists the conditions where you stop and report instead of continuing.

Ground rules for the agent:

- Back up any file before you overwrite or edit it.
- Never print a token into logs, chat output, shell history, or a commit. The only exception is the token `mcpgate init` prints once. Move it into the env file right away.
- Do not commit, push, or open a pull request as part of this setup.
- Do not change anything outside the paths this document names unless the operator asks.

## 1. Preflight

Detect the platform and look for an existing install and config:

```sh
uname -s
uname -m
command -v mcpgate
```

- The prebuilt binary supports `Linux` or `Darwin` on `x86_64` (or `amd64`) and `arm64` (or `aarch64`). On anything else, use the source fallback in section 2.3.
- If `mcpgate` is already on `PATH`, run `mcpgate --version` and keep the installed binary unless the operator asked for an upgrade.
- If a config file already exists, such as `mcpgate.toml` or `/etc/mcpgate/mcpgate.toml`, back it up before any change, including `init --force`:

  ```sh
  cp -p mcpgate.toml mcpgate.toml.bak.<YYYYmmdd-HHMMSS>
  ```

`mcpgate init` refuses to overwrite an existing file unless `--force` is passed. Do not use `--force` without a backup.

## 2. Install

### 2.1 Prebuilt binary (default)

```sh
curl -fsSL https://raw.githubusercontent.com/hjlee83/mcpgate/main/scripts/install.sh | sh
```

Optional overrides, set as environment variables:

- `MCPGATE_VERSION`: release tag such as `v0.1.0`. Default: `latest`.
- `MCPGATE_INSTALL_DIR`: destination directory. Default: `/usr/local/bin` when it is writable, otherwise `$HOME/.local/bin`.

```sh
curl -fsSL https://raw.githubusercontent.com/hjlee83/mcpgate/main/scripts/install.sh | MCPGATE_VERSION=v0.1.0 MCPGATE_INSTALL_DIR="$HOME/bin" sh
```

The script downloads `mcpgate-<tag>-<target>.tar.gz` and its `.sha256` file from GitHub Releases, verifies the checksum, and then installs `mcpgate` with mode 755. A failed download or checksum mismatch installs nothing and exits non-zero.

Verify:

```sh
mcpgate --version
mcpgate --help
```

If the script reports that the install directory is not on `PATH`, call the binary by its full path until the operator fixes `PATH`.

### 2.2 Docker (optional)

The compose file builds the image from the repository root, so Docker needs a checkout of this repository:

```sh
git clone https://github.com/hjlee83/mcpgate.git
cd mcpgate
```

Create `./mcpgate.toml` with the `vps` preset (section 3), export `MCPGATE_TOKEN`, then run:

```sh
docker compose up --build
```

What `docker-compose.yml` does:

- Mounts `./mcpgate.toml` read-only at `/etc/mcpgate/mcpgate.toml`.
- Reads `MCPGATE_TOKEN` from the host environment and fails if it is unset.
- Publishes container port `8443` only on `127.0.0.1:8443`. Keep `server.port = 8443` in the config. Put a TLS proxy or tunnel in front of it, as in section 4 or 5.
- Runs as UID 65532 with a read-only root filesystem and no capabilities.

The image has no shell and the compose file defines no health check. Verify from the host with `curl` (section 7), not with `docker exec`.

### 2.3 From source (fallback only)

Use this only when no prebuilt target matches. It needs Rust 1.85 or newer, run from a checkout:

```sh
cargo install --path .
```

## 3. Config and secrets

### 3.1 Choose a preset

| Preset | Listener | Auth | Use for |
|---|---|---|---|
| `vps` | `0.0.0.0:8443` | `bearer` | Domain behind Caddy (section 4), Docker (section 2.2) |
| `vps-oauth` | `0.0.0.0:8443` | `builtin_oauth` | OAuth 2.1 clients (Claude, Gemini) using Google SSO + DCR + `allowed_emails` (section 3.5) |
| `hybrid` | `127.0.0.1:8787` | `bearer` | No domain, Tailscale Funnel (section 5) |
| `local` | `127.0.0.1:8787` | `none` | Local development only. `--tunnel` rejects it. |

```sh
mcpgate init --preset vps --path /etc/mcpgate/mcpgate.toml
```

Use `--path` to choose the destination. `init` prints a 48-character Bearer token once, along with an `export MCPGATE_TOKEN=...` line. The config file stores only the variable name (`token_env = "MCPGATE_TOKEN"`), never the token.

### 3.2 Store the token in an env file

Create the env file with mode 600. Use the file-writing tool, not `echo` or a heredoc, so the token stays out of the shell history:

```sh
mkdir -p ~/.config/mcpgate && chmod 700 ~/.config/mcpgate
```

Write `~/.config/mcpgate/mcpgate.env` with this content:

```text
MCPGATE_TOKEN=<token printed by init>
```

Then restrict it at once, and confirm:

```sh
chmod 600 ~/.config/mcpgate/mcpgate.env
ls -l ~/.config/mcpgate/mcpgate.env
```

The listing must show `-rw-------`. For a system install, use `/etc/mcpgate/mcpgate.env` with the same mode and owner rules.

Load the file into a shell session without printing it:

```sh
set -a; . ~/.config/mcpgate/mcpgate.env; set +a
```

Do not run `env`, `printenv`, or `set -x` while the variables are loaded.

### 3.3 Optional admin token

`MCPGATE_ADMIN_TOKEN` enables the `/admin/*` API. When it is unset or empty, every `/admin/*` path returns 404. Generate a value with `openssl rand -hex 32`, write it into the same env file as a line `MCPGATE_ADMIN_TOKEN=<value>`, and keep the same mode 600. Do not print the value.

The admin API is separate from `[auth]`. Leave it unset unless the operator needs runtime route changes. `--tunnel` exposes `/admin/*` together with every other path.

### 3.4 Check the config

```sh
mcpgate inspect -c mcpgate.toml
```

`inspect` probes each route with `tools/list` and prints one row per tool (`ALLOWED`, `BLOCKED`, or `OFFLINE`). It exits non-zero only when a required route cannot be probed.

### 3.5 Google SSO setup (`vps-oauth`)

Use this preset when connecting OAuth 2.1 MCP clients (such as Claude or Gemini custom connectors) with Google account login instead of a static Bearer token.

1. **Generate config and signing secret** (agent):

   ```sh
   mcpgate init --preset vps-oauth --path /etc/mcpgate/mcpgate.toml
   ```

   Edit `mcpgate.toml` (back it up first if it already existed):
   - Set `server.host = "127.0.0.1"` when running behind Caddy (section 4).
   - Set `server.public_url = "https://<your-domain>"` to the exact HTTPS URL clients use.
   - Set `allowed_emails = ["<owner@example.com>"]` (required; at least one email address, compared case-insensitively).

2. **Share the exact Authorized redirect URI with the operator** (agent):

   Compute it from `server.public_url` without a trailing slash:

   ```text
   https://<your-domain>/oauth/callback/google
   ```

3. **Register the OAuth 2.0 Client in Google Cloud Console** (operator):
   - Open Google Cloud Console -> APIs & Services -> Credentials -> Create Credentials -> OAuth client ID.
   - Application type: **Web application**.
   - Add the exact redirect URI from step 2 under **Authorized redirect URIs**.
   - Supply the generated Client ID and Client Secret to the env file in step 4 without pasting them into logs or chat transcripts.

4. **Write the `chmod 600` env file** (operator/agent):

   Add all three variables to `~/.config/mcpgate/mcpgate.env` (or `/etc/mcpgate/mcpgate.env`) using a file-writing tool, then confirm `chmod 600`:

   ```text
   MCPGATE_GOOGLE_CLIENT_ID=<from Google Cloud Console>
   MCPGATE_GOOGLE_CLIENT_SECRET=<from Google Cloud Console>
   MCPGATE_OAUTH_SIGNING_SECRET=<printed by init>
   ```

   Never run `env`, `printenv`, or `set -x` while these variables are loaded.

5. **Start mcpgate and verify discovery** (agent):

   After loading the env file and starting `mcpgate serve`, check `/healthz`, RFC 8414 discovery metadata, and the unauthenticated `401` challenge:

   ```sh
   curl -s -w '\n%{http_code}\n' https://<your-domain>/healthz
   curl -s https://<your-domain>/.well-known/oauth-authorization-server
   curl -s -o /dev/null -D - -X POST https://<your-domain>/mcp \
     -H 'Content-Type: application/json' \
     -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
   ```

   Expected:
   - `/healthz` returns `200` with `{"status":"ok"}`.
   - `/.well-known/oauth-authorization-server` returns `200` JSON containing `issuer`, `authorization_endpoint` (`/oauth/authorize`), `token_endpoint` (`/oauth/token`), `revocation_endpoint` (`/oauth/revoke`), and `registration_endpoint` (`/oauth/register`).
   - `POST /mcp` without a token returns `401` with `WWW-Authenticate: Bearer resource_metadata="https://<your-domain>/.well-known/oauth-protected-resource"`.

## 4. Branch A: domain with Caddy

Use this when the operator has a domain whose DNS points at this VPS, and ports 80 and 443 are open. Caddy terminates TLS. mcpgate listens on loopback only.

1. Edit `mcpgate.toml` (from the `vps` preset). Back it up first.

   ```toml
   [server]
   host = "127.0.0.1"
   port = 8443
   public_url = "https://gateway.example.com"
   ```

   Replace `gateway.example.com` with the real domain. `public_url` must be the address clients use. Keep `host = "127.0.0.1"`. The `vps` preset binds `0.0.0.0`, which would expose the plain HTTP port to the network and skip TLS.

2. Write a `Caddyfile`:

   ```text
   gateway.example.com {
       reverse_proxy 127.0.0.1:8443
   }
   ```

   Caddy obtains and renews the certificate for the domain automatically. Reload Caddy with the operator's usual service command.

3. Start mcpgate with the env file loaded (section 3.2):

   ```sh
   mcpgate serve -c /etc/mcpgate/mcpgate.toml
   ```

   Look for the `mcpgate is listening` log line. Then run the checks in section 7 against `https://gateway.example.com`.

### Host and Origin rules (as the code enforces them)

These checks apply to every path, including `/healthz`, `/mcp`, and `/admin/*`.

- **Host**: accepted values are:
  - Loopback names (`localhost`, `127.0.0.1`, `::1`) with or without a port, always.
  - The host part of `server.public_url`, with any port.
  - Any entry in `server.allowed_hosts`. A port in an entry must match exactly.
  - A specific non-loopback `server.host` value (not `0.0.0.0` or `::`) is also accepted.

  Any other Host returns `421 Misdirected Request` with `Host header is not allowed`. Duplicate Host headers and Host values that do not parse are also rejected with 421.
- **Origin**: a request without an `Origin` header passes. A present `Origin` must match the `public_url` origin (scheme, host, and port, with 443 for `https`), an entry in `server.allowed_origins`, or a same-host loopback origin. Anything else returns `403`.

With Caddy's default `reverse_proxy`, the client's Host header (the domain) is forwarded, and it matches `public_url`. A proxy that rewrites Host to a loopback name also passes.

## 5. Branch B: no domain, Tailscale Funnel

Use this when the machine has no domain. Tailscale Funnel gives it a public `https://<node>.<tailnet>.ts.net` URL. mcpgate runs `tailscale funnel <port>` as a child process.

### 5.1 Prerequisites

- Tailscale is installed, logged in, and on `PATH`. Confirm with `command -v tailscale` and `tailscale status`. Without the binary, `serve --tunnel tailscale` exits before it binds the port, with an error that names `tailscale`.
- Funnel is enabled for this node in the Tailscale admin console. This document does not verify that setting. If it is missing, `tailscale funnel` reports it.
- Auth is `bearer` or `oauth`. `auth.mode = "none"` is rejected whenever `--tunnel` is set, with an error that names `--tunnel`.

### 5.2 Config

Use the `hybrid` preset. It binds loopback, uses bearer auth, and marks its routes optional, so the gateway keeps running when an upstream is down:

```sh
mcpgate init --preset hybrid --path ~/.config/mcpgate/mcpgate.toml
```

Keep the token in the env file (section 3.2). The config still needs a `[server] public_url` set to the Funnel URL, after you have the URL (step 3 below).

### 5.3 Run

```sh
mcpgate serve -c ~/.config/mcpgate/mcpgate.toml --tunnel tailscale
```

mcpgate checks for the `tailscale` binary, starts the listener, starts the helper, and logs `tunnel is public` with the URL when the helper prints one. On `SIGINT` or `SIGTERM` it stops the listener, sends `SIGINT` to the helper, and kills the helper after five seconds if it has not exited.

Then:

1. Copy the `https://*.ts.net` URL from the log.
2. Set `public_url` in `mcpgate.toml` to that URL (back up the file first) and restart `serve`. The gateway never writes the tunnel URL into the config.
3. Test the public URL with the checks in section 7.

### 5.4 Host rejections through a tunnel

The Host check uses the same rules as in section 4. Funnel's public hostname is not on the allow list unless it is in `public_url` or `server.allowed_hosts`. If a request through the Funnel URL returns `421 Host header is not allowed`, the forwarded Host is not allowed. Add the `*.ts.net` host to `server.public_url`, or to `server.allowed_hosts` if it must differ from `public_url`, then restart. This document does not verify whether Funnel forwards the original Host, so test it instead of assuming.

### 5.5 Exposure warning

With `--tunnel`, the whole gateway is on the public internet. That includes `/admin/*` when `MCPGATE_ADMIN_TOKEN` is set. Leave the admin token unset in tunnel mode unless the operator needs it. Keep the Bearer token secret. Use `--tunnel cloudflared` only if the operator asks for it. It creates a quick tunnel with a random `trycloudflare.com` URL.

## 6. Optional: systemd unit

Run this only if the operator wants a managed service. The unit reads its environment from `EnvironmentFile=`, which must point to the mode 600 env file from section 3.2. Create the service user first (`mcpgate` in this example). Creating a user and running `systemctl` both need the operator's approval.

`/etc/systemd/system/mcpgate.service`:

```ini
[Unit]
Description=mcpgate MCP gateway
After=network-online.target
Wants=network-online.target

[Service]
User=mcpgate
Group=mcpgate
EnvironmentFile=/etc/mcpgate/mcpgate.env
ExecStart=/usr/local/bin/mcpgate serve -c /etc/mcpgate/mcpgate.toml
Restart=on-failure
NoNewPrivileges=yes

[Install]
WantedBy=multi-user.target
```

Then:

```sh
sudo chmod 600 /etc/mcpgate/mcpgate.env
sudo systemctl daemon-reload
sudo systemctl enable --now mcpgate
```

Restart the service after any change to the env file or the config, because `serve` reads them at startup.

## 7. Done criteria

Setup is done only when all four checks pass. Use the port from your config (`8443` for `vps`, `8787` for `hybrid`), or the Caddy or Funnel URL when you are testing through the proxy.

1. **Health**. `/healthz` needs no token:

   ```sh
   curl -s -w '\n%{http_code}\n' http://127.0.0.1:8443/healthz
   ```

   Expected: HTTP `200` and the body `{"status":"ok"}`. A required route that is unhealthy returns `503` with `{"status":"degraded"}`, and that counts as a failure. An optional route that is offline does not change the result. With a valid Bearer token, the body also lists `routes`, each with `healthy`, `optional`, `status`, and `error`.

2. **Routes**. Confirm the expected routes appear and are not `OFFLINE` when they should be online:

   ```sh
   mcpgate inspect -c /etc/mcpgate/mcpgate.toml
   ```

   Expected: exit status `0`, with one row per tool.

3. **Authenticated `tools/list`** succeeds. Replace `<route>` with a route name from the config (`search` in the `vps` preset):

   ```sh
   curl -s -X POST http://127.0.0.1:8443/<route> \
     -H "Authorization: Bearer $MCPGATE_TOKEN" \
     -H 'Content-Type: application/json' \
     -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
   ```

   Expected: HTTP `200` and a JSON-RPC `result.tools` array that contains only tools the policy allows.

4. **Unauthenticated `tools/list`** is rejected. Keep the `Content-Type` header. Without it, the request fails with `415` before authentication runs, and that result proves nothing about auth:

   ```sh
   curl -s -o /dev/null -D - -X POST http://127.0.0.1:8443/<route> \
     -H 'Content-Type: application/json' \
     -d '{"jsonrpc":"2.0","id":1,"method":"tools/list"}'
   ```

   Expected: HTTP `401` with the header `WWW-Authenticate: Bearer`.

Do not paste the token into the URL or the log. Use `$MCPGATE_TOKEN` from the env file, and never echo it.

## 8. Stop and report

Stop and report to the operator when any of these happen. Do not work around them, and do not kill other processes or change system services without approval.

- **Checksum mismatch**: `install.sh` prints `checksum mismatch ...; nothing was installed`. Do not install the archive by hand.
- **Download failure or unsupported platform**: `download failed`, `unsupported OS`, or `unsupported architecture`.
- **Port in use**: `serve` fails to bind its `server.port`, or another process already holds it. Find the owner, and report it.
- **Missing token**: `serve` fails with `environment variable MCPGATE_TOKEN is not set` or `is empty`, or in `vps-oauth` mode with `MCPGATE_GOOGLE_CLIENT_ID`, `MCPGATE_GOOGLE_CLIENT_SECRET`, or `MCPGATE_OAUTH_SIGNING_SECRET` unset/empty. Load the env file (section 3.2 / 3.5) and retry.
- **Invalid tunnel setup**: `auth mode none cannot be used with --tunnel`, or `tunnel binary ... was not found on PATH`.
- **Health failure**: `/healthz` returns `503`, does not respond, or reports a required route as unhealthy.
- **Failed route check**: `inspect` exits non-zero, or an expected route is missing from its output.
- **Auth check failure**: the authenticated `tools/list` does not return `200`, or the unauthenticated request does not return `401`.
- **Host or Origin rejection**: clients get `421` or `403` from a host they should reach. Fix it with a backup of the config and a restart, and report the change.
- **Anything that would overwrite a file without a backup**, or that needs a token rotation, a `sudo` command, or a service stop.
