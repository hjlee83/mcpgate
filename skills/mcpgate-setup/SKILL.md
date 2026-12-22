---
name: mcpgate-setup
description: Use when adding, checking, or removing an mcpgate route at runtime through the Admin API, without editing the config file.
---

# mcpgate-setup

Add, verify, or remove an mcpgate route at runtime through `/admin/*`. Changes take effect at once, but they live in memory only.

## 1. Preconditions

- The gateway is running.
- `MCPGATE_ADMIN_TOKEN` is set on the gateway. When it is unset or empty, every `/admin/*` path returns `404`, so a `404` on `/admin/routes` usually means the token is missing.
- The admin token is independent of `[auth]`.

On the client, set the base URL and the auth header. Never echo, print, or log the token value; reference it only as `$MCPGATE_ADMIN_TOKEN`.

```sh
BASE="${MCPGATE_URL:-http://127.0.0.1:8787}"
ADMIN="Authorization: Bearer $MCPGATE_ADMIN_TOKEN"
```

A missing or wrong token returns `401` without details.

## 2. Duplicate check

List the current routes. Each entry has `name`, `transport`, and `optional`, and may also have `status` and `tools`. Headers, environment variables, URLs, and socket paths are never returned.

```sh
curl -s -H "$ADMIN" "$BASE/admin/routes"
```

If the name already appears, stop. A `POST` with that name returns `409`. Ask the user whether to use the existing route or replace it (`DELETE` first, then register again).

## 3. Validate the name

Check the name before calling the API:

- Use only ASCII letters, digits, `-`, and `_`.
- Do not use the reserved names `mcp`, `admin`, or `healthz`.
- Do not use `__` anywhere in the name, because it is the separator in qualified tool names such as `files__read_file`.

## 4. Register

`POST /admin/routes` accepts a `name` plus the same fields as a `[routes.<name>]` table. Unknown fields are rejected.

- `transport`: `http` or `unix` only. `stdio` is refused because a request must not start a command.
- `url`: required for `http`. Must be `http` or `https`.
- `socket`: required for `unix`. Must be an absolute path. This is the field name used in `examples/hybrid.toml`.
- `allowed_tools`: optional list of glob patterns.

HTTP route:

```sh
curl -s -X POST -H "$ADMIN" -H "Content-Type: application/json" \
  -d '{"name":"docs","transport":"http","url":"https://docs.example.com/mcp","allowed_tools":["read_*"]}' \
  "$BASE/admin/routes"
```

Unix route:

```sh
curl -s -X POST -H "$ADMIN" -H "Content-Type: application/json" \
  -d '{"name":"files","transport":"unix","socket":"/run/mcpgate/files.sock"}' \
  "$BASE/admin/routes"
```

Expected responses:

- `201`: the route summary is returned. Continue to step 5.
- `400`: invalid input, such as a bad name, a reserved name, `stdio`, a non-`http(s)` URL, or a relative socket path, or an unknown field. Fix the body and retry. Do not retry the same body.
- `409`: the name is already registered. Return to step 2.

For any other field the route needs (for example `path`, `timeout_ms`, or `denied_tools`), use the same fields as `[routes.<name>]`.

## 5. Verify

Probe the upstream right away. This bypasses the `/healthz` cache.

```sh
curl -s -H "$ADMIN" "$BASE/admin/routes/docs/health"
```

The reply is `{"name", "healthy", "error"?}`. `404` means the route is unknown.

- `healthy: true`: the route is ready.
- `healthy: false`: report the `error` value to the user, then offer to remove the route (step 6). Do not remove it without the user's answer.

The registration reply waits for the catalog refresh, which is bounded by the upstream `timeout_ms`.

## 6. Remove

```sh
curl -s -X DELETE -H "$ADMIN" "$BASE/admin/routes/docs"
```

`DELETE` removes the route and its tools. It returns `204` on success and `404` for an unknown route. Confirm with the user before removing a route that is in use.

## 7. Persistence

Runtime changes are in memory only. The configuration file is never rewritten, so a restart returns the gateway to the routes in the file. To keep a route, add a `[routes.<name>]` table to the config file (for example `mcpgate.toml`) and restart or reload the gateway as the deployment requires. Tell the user this step is manual.
