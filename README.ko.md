# mcpgate

[English](README.md) | **한국어**

`mcpgate`는 여러 MCP 서버 앞단에 단일 MCP 엔드포인트(`/mcp`)를 두는 게이트웨이입니다. 클라이언트가 업스트림 서버를 일일이 등록할 필요 없이 한 번만 연결하면 됩니다. 라우트별 도구 필터링(`allowed_tools`, `denied_tools`), Google SSO, `allowed_emails`, Dynamic Client Registration(DCR)을 내장했으며 단일 Rust 바이너리로 로컬, VPS, 하이브리드 환경에 바로 배포합니다.

## 방법 1: AI 에이전트로 설정 (가장 간편함)

[docs/SETUP_FOR_AGENT.md](docs/SETUP_FOR_AGENT.md)를 Claude Code, Gemini CLI, Antigravity에 전달하면 됩니다. 에이전트가 문서 순서대로 `mcpgate` 설치, Google OAuth Redirect URI 안내, `mcpgate.toml` 설정, `chmod 600` 환경 변수 파일 저장, `/healthz` 및 OAuth 디스커버리 메타데이터 검증까지 마칩니다.

## 방법 2: 3단계 빠른 시작 (Gemini / Claude 커스텀 커넥터)

### 1단계: 단일 바이너리 설치

Linux 및 macOS(`x86_64`, `arm64`)를 지원합니다. 설치 스크립트가 `.sha256` 체크섬을 먼저 검증하므로 다운로드나 검증에 실패하면 아무 파일도 설치하지 않습니다.

```sh
curl -fsSL https://raw.githubusercontent.com/hjlee83/mcpgate/main/scripts/install.sh | sh
```

환경 변수 `MCPGATE_VERSION`(기본값 `latest`)과 `MCPGATE_INSTALL_DIR`(기본값은 쓰기 가능할 때 `/usr/local/bin`, 아니면 `$HOME/.local/bin`)로 설치 버전과 경로를 바꿀 수 있습니다.

소스에서 직접 빌드하려면 Rust 1.85 이상이 필요합니다.

```sh
cargo install --path .
```

Docker는 선택 사항입니다. 자세한 내용은 아래 [Docker (선택 사항)](#docker-선택-사항)을 참고하십시오.

### 2단계: Google SSO 설정 및 `mcpgate` 실행

`vps-oauth` 프리셋으로 기본 설정 파일과 서명 시크릿을 생성합니다.

```sh
mcpgate init --preset vps-oauth
```

1. `mcpgate.toml`을 수정합니다.
   - `server.public_url`을 클라이언트가 접속할 HTTPS 주소(예: `https://gateway.example.com`)로 지정합니다.
   - `allowed_emails`에 접속을 허용할 Google 계정 이메일을 입력합니다.
   - Caddy 같은 TLS 프록시 뒤에서 실행한다면 평문 HTTP 포트가 외부에 노출되지 않도록 `server.host = "127.0.0.1"`로 변경합니다.
2. **Google Cloud Console** -> **APIs & Services** -> **Credentials** -> **OAuth 2.0 Client ID** (**Web application**)에서 아래 **Authorized redirect URI**를 등록합니다.

   ```text
   https://<your-domain>/oauth/callback/google
   ```

3. 발급받은 값과 `init`이 출력한 서명 시크릿을 `chmod 600` 환경 변수 파일에 저장하고 불러옵니다. 커밋하거나 로그에 출력하지 마십시오.

   ```sh
   export MCPGATE_GOOGLE_CLIENT_ID='<Google Cloud Console에서 발급한 값>'
   export MCPGATE_GOOGLE_CLIENT_SECRET='<Google Cloud Console에서 발급한 값>'
   export MCPGATE_OAUTH_SIGNING_SECRET='<init이 출력한 값>'
   ```

4. 게이트웨이를 기동합니다.

   ```sh
   mcpgate serve -c mcpgate.toml
   ```

   도메인이 없다면 `--tunnel tailscale` 옵션을 붙여 실행합니다(Tailscale에 Funnel이 활성화되어 있어야 함). 출력된 `https://*.ts.net` 주소를 `server.public_url`에 지정하고 재시작해야 OAuth 클라이언트가 올바른 issuer와 Redirect URI를 받습니다.

다음 명령으로 정상 응답을 확인합니다.

```sh
curl -s https://<your-domain>/healthz
curl -s https://<your-domain>/.well-known/oauth-authorization-server
```

### 3단계: Gemini 또는 Claude 연결

Gemini(`gemini.google.com`)나 Claude의 커스텀 MCP 커넥터 설정에 **MCP Server URL**만 입력합니다.

```text
https://<your-domain>/mcp
```

DCR이 기본 활성화(`registration_enabled = true`)되어 있으므로 Client ID나 Client Secret을 직접 입력할 필요가 없습니다. 로그인 창이 열리면 `allowed_emails`에 등록한 Google 계정으로 로그인하십시오.

## MCP 서버 추가

### 정적 설정 (`mcpgate.toml`)

`http`, `stdio`, `unix` 중 알맞은 `transport`로 `[routes.<name>]` 테이블을 추가합니다. 설정값에는 `${NAME}` 또는 `${NAME:-fallback}` 형식의 환경 변수를 참조할 수 있습니다.

```toml
[routes.search]
transport = "http"
url = "https://search.example.com/mcp"
allowed_tools = ["search", "fetch"]   # glob 패턴, 생략 시 denied_tools 외 전부 허용
denied_tools = ["shell_*"]            # 항상 거부
timeout_ms = 30000

[routes.local_fs]
transport = "unix"
socket = "/run/mcpgate/files.sock"
path = "/mcp"
allowed_tools = ["read_*", "list_*"]
denied_tools = ["write_*"]
optional = true                       # 업스트림이 오프라인이어도 게이트웨이 정상 유지

[routes.echo]
transport = "stdio"
command = "npx"
args = ["-y", "@modelcontextprotocol/server-everything"]
allowed_tools = ["echo", "ping"]
```

클라이언트는 `POST /{route}`로 라우트를 직접 호출하거나 단일 `POST /mcp` 엔드포인트를 사용할 수 있습니다. `/mcp`는 `search_tools(query, service?, limit?)`와 `call_tool(tool_name, arguments?)` 두 도구만 제공하며, 도구 이름은 `local_fs__read_file` 같은 형식을 씁니다. `mcp`, `admin`, `healthz`는 예약어라 라우트 이름으로 쓸 수 없으며, ASCII 영문자, 숫자, `-`, `_`만 허용하고 `__`는 포함할 수 없습니다.

### 런타임 라우트 등록 (Admin API)

`MCPGATE_ADMIN_TOKEN`을 설정하면 `/admin/*` API가 열립니다. `[auth]`와는 별개이며, 값이 비어 있으면 모든 `/admin/*` 요청에 `404`를 반환합니다.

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

런타임 등록은 `http`와 `unix`만 허용합니다(`stdio`는 거부). 변경 사항은 메모리에서만 유지되므로 재시작하면 `mcpgate.toml` 상태로 돌아갑니다. 에이전트용 상세 절차는 [skills/mcpgate-setup/SKILL.md](skills/mcpgate-setup/SKILL.md)에 정리되어 있습니다.

## 인증 모드

| 모드 | 프리셋 / 예시 | 설명 |
|---|---|---|
| `none` | `local` (`examples/local.toml`) | 인증 없음. `127.0.0.1`, `::1`, `localhost` loopback에서만 허용하며 `--tunnel`과 함께 쓸 수 없습니다. |
| `bearer` | `vps`, `hybrid` (`examples/hybrid.toml`) | `token_env`(프리셋에서는 `MCPGATE_TOKEN`) 환경 변수의 정적 Bearer 토큰을 상수 시간으로 비교합니다. |
| `oauth` | `examples/vps.toml` | 외부 OIDC 공급자 연동. JWKS로 RS256 토큰을 검증하며 선택적으로 `allowed_emails`를 제한합니다. |
| `builtin_oauth` | `vps-oauth` | 내장 OAuth 2.1. Google SSO, PKCE S256, RFC 7591 DCR, 필수 `allowed_emails` 허용 목록을 사용합니다. |

## CLI 요약

| 명령어 | 역할 |
|---|---|
| `mcpgate init [--preset local\|vps\|vps-oauth\|hybrid] [--path mcpgate.toml] [--force]` | 기본 설정 파일을 생성하고 발급된 자격 증명을 한 번만 출력합니다. 시크릿은 파일에 저장하지 않습니다. |
| `mcpgate inspect -c <config> [--json]` | 각 라우트에 `tools/list`를 호출해 도구별 `ALLOWED`, `BLOCKED`, `OFFLINE` 상태를 출력합니다(`--json`은 유효 설정 JSON 출력). |
| `mcpgate serve -c <config> [--tunnel tailscale\|cloudflared]` | 설정을 검증한 뒤 게이트웨이를 기동합니다. `--tunnel` 지정 시 외부 터널로 `server.port`를 공개합니다. |

`--tunnel` 옵션에서 `tailscale`은 `tailscale funnel <port>`를, `cloudflared`는 `cloudflared tunnel --url http://127.0.0.1:<port>`를 실행합니다. 터널을 열면 `/admin/*` 경로도 외부에서 접근할 수 있으므로 필요할 때만 `MCPGATE_ADMIN_TOKEN`을 설정하십시오.

## 보안 특징

- **Loopback 강제**: `auth.mode = "none"`은 loopback 외 주소와 `--tunnel` 사용 시 거부됩니다.
- **설정 파일 내 시크릿 배제**: 토큰, Google OAuth 자격 증명, 서명 시크릿은 환경 변수에서만 읽습니다.
- **Google SSO 검증**: PKCE S256, 만료되는 일회성 `state` nonce, `email_verified = true`, 대소문자를 구분하지 않는 `allowed_emails` 매칭을 강제하며 매 요청마다 허용 목록을 다시 확인합니다.
- **Stateless DCR**: `POST /oauth/register`는 `MCPGATE_OAUTH_SIGNING_SECRET`에서 파생한 키로 클라이언트 메타데이터에 서명합니다. 정적 `client_id`만 허용하려면 `registration_enabled = false`로 두고, 리다이렉트 대상을 고정하려면 `allowed_redirect_uris`를 지정합니다.
- **Host, Origin, 도구 정책**: 모든 경로에 `Host`와 `Origin` 검사를 적용하고, 거부된 도구는 업스트림에 전달하기 전에 차단합니다. 모든 요청에 감사 로그를 남기며 `#![forbid(unsafe_code)]`로 빌드합니다.
- **지원 범위 밖**: 발급된 OIDC 토큰 철회, 토큰 단위 속도 제한, TLS 종단(Caddy나 터널 사용).

## Docker (선택 사항)

`docker-compose.yml`은 멀티 스테이지 `distroless/cc-debian12:nonroot` 이미지(UID `65532`, 읽기 전용 루트 파일시스템, 셸 없음)를 빌드합니다. `./mcpgate.toml`을 읽기 전용으로 마운트하고 호스트의 `MCPGATE_TOKEN`을 받아 `127.0.0.1:8443`에만 바인딩합니다.

```sh
mcpgate init --preset vps --path ./mcpgate.toml
export MCPGATE_TOKEN='<init이 출력한 토큰>'
docker compose up --build
```

## 개발

```sh
cargo fmt --all
cargo clippy --all-targets -- -D warnings
cargo test
```

## 라이선스

[MIT License](LICENSE) 또는 [Apache License, Version 2.0](LICENSE-APACHE) 중 하나를 선택해 사용할 수 있습니다.
