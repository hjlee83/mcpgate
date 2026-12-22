# mcpgate

[English](README.md) | **한국어**

GitHub, 로컬 PC, VPS, 내부 HTTP/Unix 도구의 MCP 서버를 **단일 HTTPS 엔드포인트(`/mcp`)**로 묶어 **Gemini Custom Connectors(`gemini.google.com`)**에 **Google 로그인 한 번**으로 연결하는 게이트웨이입니다.

![mcpgate overview](docs/assets/mcpgate-overview.png)

## 왜 mcpgate인가

| 장점 | 동작 방식 |
|---|---|
| **고정 2-도구 토큰 예산** | 수십 개 MCP 서버와 도구를 연결해도 Gemini에는 `search_tools`와 `call_tool` 두 도구만 노출합니다. 도구 스키마 토큰 비용이 작고 일정합니다. |
| **빠른 단일 Rust 바이너리** | Docker나 Node/Python 런타임이 필요 없습니다. Raw JSON 패스스루, 공용 HTTP 커넥션 풀, 사전 계산된 prefix 검색으로 오버헤드를 최소화합니다. |
| **확장성과 장애 격리** | `http`, `unix`, 로컬 `stdio` 서버를 URL 하나로 묶고 재시작 없이 `POST /admin/routes`로 라우트를 추가하거나 제거합니다. 장애가 발생한 업스트림은 `degraded`로 격리되어 다른 서버에 영향을 주지 않습니다. |
| **기본 내장 보안** | Google SSO와 필수 `allowed_emails`, stateless DCR과 PKCE `S256`, 라우트별 `allowed_tools`/`denied_tools` 필터링, `#![forbid(unsafe_code)]`를 기본 적용합니다. |

## AI 에이전트 1-프롬프트 설정 (권장)

아래 프롬프트를 **사용 중인 AI 코딩 에이전트(예: Gemini CLI)**에 그대로 붙여 넣으십시오.

```text
Read https://raw.githubusercontent.com/hjlee83/mcpgate/main/docs/SETUP_FOR_AGENT.md and set up mcpgate on this machine with Google SSO.
```

에이전트가 단일 바이너리 설치, `mcpgate.toml` 설정, `chmod 600` 환경 변수 파일 저장, `/healthz` 및 OAuth 디스커버리 검증을 마치고 Google OAuth Redirect URI를 출력합니다.

**직접 할 작업은 두 가지뿐입니다.**

1. 출력된 Redirect URI 1개를 **Google Cloud Console**에 붙여 넣습니다.
2. **Gemini Custom Connectors**(`gemini.google.com`)에 `https://<your-domain>/mcp`를 입력합니다.

## 수동 설정 (4단계)

1. **단일 바이너리 설치** (Linux/macOS, `x86_64` 및 `arm64`, 설치 전 `.sha256` 체크섬 검증):

   ```sh
   curl -fsSL https://raw.githubusercontent.com/hjlee83/mcpgate/main/scripts/install.sh | sh
   ```

2. **기본 설정 생성 및 HTTPS 연결**:

   ```sh
   mcpgate init --preset vps-oauth
   ```

   `server.host = "127.0.0.1"`로 바꾼 뒤 Caddy를 `127.0.0.1:8443` 앞에 배치합니다. 도메인이 없다면 실행 시 `--tunnel tailscale` 옵션을 붙입니다.

3. **Google SSO 등록 및 기동**:

   **Google Cloud Console** -> **Credentials** -> **OAuth 2.0 Client ID** (**Web application**)에 아래 Redirect URI를 등록합니다.

   ```text
   https://<your-domain>/oauth/callback/google
   ```

   `mcpgate.toml`에 `server.public_url = "https://<your-domain>"`과 `allowed_emails = ["you@example.com"]`을 지정합니다. 발급 값과 서명 시크릿을 환경 변수로 불러온 뒤(`chmod 600` 파일 저장 권장) 게이트웨이를 기동합니다.

   ```sh
   export MCPGATE_GOOGLE_CLIENT_ID='<Google Cloud Console 발급 값>'
   export MCPGATE_GOOGLE_CLIENT_SECRET='<Google Cloud Console 발급 값>'
   export MCPGATE_OAUTH_SIGNING_SECRET='<init이 출력한 값>'
   mcpgate serve -c mcpgate.toml
   ```

4. **Gemini(`gemini.google.com`) 연결**:

   Gemini Custom Connectors에 `https://<your-domain>/mcp`를 등록합니다. DCR 덕분에 Client ID나 Secret을 입력하지 않아도 되며 Google 계정으로 로그인하면 바로 연결됩니다.

## MCP 서버 추가

`mcpgate.toml`에 `[routes.<name>]` 블록을 추가합니다. 값에는 `${NAME}`과 `${NAME:-fallback}` 환경 변수 치환을 지원합니다.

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

`MCPGATE_ADMIN_TOKEN`을 설정하면 재시작 없이 `POST /admin/routes`로 `http`/`unix` 라우트를 등록하거나 제거합니다. 전체 에이전트 워크플로는 [skills/mcpgate-setup/SKILL.md](skills/mcpgate-setup/SKILL.md)에 있습니다.

## 상세 구조 및 레퍼런스

<details>
<summary>보안 모델 (호스트와 도구를 보호하는 방식)</summary>

### 인증 및 접근 제어

- **Google SSO 검증**: PKCE `S256`, 만료되는 HMAC 서명 `state` nonce, `email_verified == true`를 강제하고 대소문자를 구분하지 않는 `allowed_emails`를 매 요청과 토큰 갱신마다 다시 검사합니다.
- **Stateless DCR (RFC 7591)**: `POST /oauth/register`가 `MCPGATE_OAUTH_SIGNING_SECRET`에서 파생한 키로 클라이언트 메타데이터에 HMAC-SHA256 서명을 남기므로 DB나 메모리 고갈 DoS 위험이 없습니다. 정적 `client_id`만 허용하려면 `registration_enabled = false`, 리다이렉트 대상을 고정하려면 `allowed_redirect_uris`를 지정합니다.
- **회전형 Refresh Token 및 폐기**: 30일 refresh token을 발급하고 갱신 시 원자적으로 회전해 동시 재사용을 차단합니다. RFC 7009 규격의 `POST /oauth/revoke`를 지원합니다.
- **Loopback 강제**: `auth.mode = "none"`은 loopback 외 주소와 `--tunnel` 옵션 사용 시 거부합니다.

### 도구 및 요청 가드레일

- **라우트별 도구 필터링**: `allowed_tools`와 `denied_tools` glob 패턴을 `tools/list`와 `tools/call` 양쪽에서 업스트림 전달 전에 검사합니다.
- **Host 및 Origin 검증**: `/healthz`, `/mcp`, `/admin/*`를 포함한 모든 경로에서 `Host`(`421`)와 `Origin`(`403`)을 확인합니다.
- **SSRF 및 리다이렉트 차단**: `HttpTransport`가 3xx 리다이렉트를 자동 차단해 SSRF와 Authorization 헤더 유출을 막습니다.
- **응답 크기 상한**: 업스트림 응답 크기를 기본 `8 MiB`(`DEFAULT_MAX_RESPONSE_BYTES`)로 제한합니다.
- **감사 로그 이스케이프**: 감사 로그 JSON에서 제어 문자와 Unicode 줄/단락 구분자를 이스케이프해 단일 행 구조를 유지하고 로그 인젝션을 막습니다.
- **감사 측정 필드**: 감사 이벤트에 `response_bytes`, `is_error`, `args_hmac`(도구 인자의 HMAC-SHA256 앞부분이며 인자 원문은 기록하지 않음)을 기록합니다. 재시작 전후의 해시를 비교하려면 `MCPGATE_AUDIT_HMAC_KEY`를 설정합니다. 설정하지 않으면 시작할 때 난수 키를 만듭니다.
- **임베디드 리소스 인라인**: resource를 무시하는 커넥터가 있어, `/mcp`의 `call_tool` 결과에서 텍스트를 가진 `resource` 블록을 `text` 블록으로 바꿉니다. 결과 하나당 64KiB까지 인라인하고 잘린 경우 본문에 표시합니다. `[server]`의 `inline_resource_max_bytes`로 상한을 바꾸며, `0`이면 결과를 그대로 전달합니다. `/{route}` 직접 요청은 바꾸지 않습니다.
- **자식 프로세스 환경 변수 격리**: `stdio` 자식 프로세스를 `env_clear()`로 시작해 호스트 시크릿 환경 변수를 제거하고 기본 필수 값과 라우트에 지정한 값만 전달합니다.
- **TOML 시크릿 배제 및 메모리 안전성**: 자격 증명은 환경 변수에서만 읽고 크레이트는 `#![forbid(unsafe_code)]`로 빌드합니다.

지원 범위 밖 항목은 TLS 종단(Caddy 또는 터널 사용)과 토큰 단위 속도 제한입니다.

</details>

<details>
<summary>기타 인증 모드, CLI 레퍼런스 및 선택적 Docker</summary>

참고: 표준 MCP Streamable HTTP와 OAuth 2.1을 구현하며 설정 안내는 Gemini Custom Connectors(`gemini.google.com`)를 기준으로 작성했습니다.

### 인증 모드

| 모드 | 프리셋 / 예시 | 설명 |
|---|---|---|
| `builtin_oauth` | `vps-oauth` | 내장 OAuth 2.1. Google SSO, PKCE `S256`, RFC 7591 DCR, 필수 `allowed_emails` 허용 목록을 사용합니다. |
| `oauth` | `examples/vps.toml` | 외부 OIDC 공급자 연동. JWKS로 RS256 JWT를 검증하며 선택적으로 `allowed_emails`를 제한합니다. |
| `bearer` | `vps`, `hybrid` (`examples/hybrid.toml`) | `token_env`(`MCPGATE_TOKEN`) 환경 변수의 정적 Bearer 토큰을 상수 시간으로 비교합니다. |
| `none` | `local` (`examples/local.toml`) | 인증 없음. `127.0.0.1`, `::1`, `localhost` loopback에서만 허용하며 `--tunnel`과 함께 쓸 수 없습니다. |

### CLI 레퍼런스

| 명령어 | 역할 |
|---|---|
| `mcpgate init [--preset local\|vps\|vps-oauth\|hybrid] [--path mcpgate.toml] [--force]` | 기본 설정 파일을 생성하고 발급된 자격 증명을 한 번만 출력합니다(디스크에 저장하지 않음). |
| `mcpgate inspect -c <config> [--json]` | 각 라우트에 `tools/list`를 호출해 도구별 `ALLOWED`, `BLOCKED`, `OFFLINE` 상태를 출력합니다. |
| `mcpgate serve -c <config> [--tunnel tailscale\|cloudflared]` | 설정을 검증한 뒤 게이트웨이를 기동합니다. `--tunnel` 지정 시 외부 터널로 `server.port`를 공개합니다. |

### 런타임 Admin API (`/admin/routes`)

`MCPGATE_ADMIN_TOKEN`을 설정한 경우에만 열리며(미설정 시 `404`), `Authorization: Bearer $MCPGATE_ADMIN_TOKEN` 헤더가 필요합니다. 변경 사항은 메모리에만 유지되며 `http`와 `unix`만 허용합니다(`stdio` 거부).

- `GET /admin/routes` — 활성 라우트와 상태 조회
- `POST /admin/routes` — 런타임 라우트 등록 (`name`, `transport`, `url`/`socket`, 선택 `allowed_tools`/`denied_tools`)
- `GET /admin/routes/{name}/health` — 개별 라우트 상태 확인
- `DELETE /admin/routes/{name}` — 런타임 라우트 제거

`--tunnel` 모드에서는 `/admin/*` 경로도 외부에 공개되므로 필요할 때만 `MCPGATE_ADMIN_TOKEN`을 설정하십시오.

### Docker (선택 사항)

`docker-compose.yml`은 `distroless/cc-debian12:nonroot` 이미지(UID `65532`, 읽기 전용 루트 파일시스템, 셸 없음)를 빌드합니다. `./mcpgate.toml`을 읽기 전용으로 마운트하고 `127.0.0.1:8443`에만 바인딩합니다.

```sh
mcpgate init --preset vps --path ./mcpgate.toml
export MCPGATE_TOKEN='<init이 출력한 토큰>'
docker compose up --build
```

### 소스 빌드 및 개발

Rust 1.85 이상이 필요합니다.

```sh
cargo install --path .
cargo fmt --all && cargo clippy --all-targets -- -D warnings && cargo test
```

</details>

## 라이선스

[MIT License](LICENSE) 또는 [Apache License, Version 2.0](LICENSE-APACHE) 중 하나를 선택해 사용할 수 있습니다.
