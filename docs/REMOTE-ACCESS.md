# Remote Access & Cross-Machine Operator Guide

`agent-bus-mcp` binds **`127.0.0.1:8765` (loopback) by default** and fails closed on
every remote or tunnel configuration. This guide documents the supported, implemented
workflow for exposing a bus over HTTPS via an edge tunnel and connecting remote or
turn-based external agents.

> **Relationship to `agent-bus-server serve` (v0.3 managed profiles):**
> `agent-bus-server serve` binds strictly to a loopback literal (`127.0.0.1:PORT` or
> `[::1]:PORT`) with local listener-proof verification and scrubs inherited
> `AGENT_BUS_*` / proxy environment variables for single-host stdio proxying
> (`agent-bus-server proxy`). For cross-machine HTTPS access behind a tunnel, run the
> unified authenticated Streamable HTTP server **`agent-bus-mcp`** bound to `127.0.0.1`
> in `enforce` mode.

> **Design reference:** Threat model, STRIDE analysis, and the deferred OAuth 2.1
> design live in [`docs/design/v0.2-remote-access.md`](design/v0.2-remote-access.md).

---

## 1. Security Invariants (Non-Negotiable)

1. **Loopback default:** Without overrides, `agent-bus-mcp` binds `127.0.0.1:8765`.
   `AGENT_BUS_ALLOW_NON_LOOPBACK` was removed and causes startup to fail closed if set
   to any non-empty value.
2. **Enforced bearer authentication for any exposed posture:** Any non-loopback bind,
   `--public-host` (`AGENT_BUS_PUBLIC_HOST`), non-loopback `--allowed-host`
   (`AGENT_BUS_ALLOWED_HOSTS`), or `--tunnel-mode` (`AGENT_BUS_TUNNEL_MODE`) requires:
   - `enforce` auth mode (`off`, `shadow`, and `--allow-insecure-override-until` are
     refused);
   - at least one active (non-expired, non-revoked) key in `auth_keys.json`;
   - strict key-file and parent-directory permissions (`0600`/`0700` on POSIX, non-reparse
     owner/SYSTEM/Administrators DACL on Windows).
3. **Auto-`enforce` when active keys exist:** Whenever `auth_keys.json` contains at
   least one active key, `agent-bus-mcp` defaults to `enforce` even if
   `--auth-mode` / `AGENT_BUS_AUTH_MODE` is omitted. Minting the first key transitions a
   running loopback server to `enforce` without a restart.
4. **Never trust edge forwarding headers for identity or peer IP:** `agent-bus-mcp` runs
   with `uvicorn.Config(..., proxy_headers=False, server_header=False)`. `service`-scoped
   keys are refused (`403`) on any exposed instance or non-loopback request.
5. **Preserve ID-only wake design:** `agent-bus-poller` enforces loopback-only `http://`
   URLs (`127.0.0.1`, `localhost`, `::1`) and calls only ID-only tools (`read_inbox_ids`,
   `read_inbox_status`, `read_broadcast_wake_ids`). Local seats on the bus host keep
   using ID-only wakes; remote turn-based clients use the `facade` polling contract.
6. **Never expose bearer tokens:** Keep tokens out of docs, shell history, `auth_keys.json`
   (which stores `SHA-256` hashes only), server logs (`auth-requests.jsonl` and
   `auth-alarms.jsonl` are body-free and strip `Authorization`), and `401` responses
   (which return `WWW-Authenticate: Bearer realm="agent-bus"` and
   `{"ok": false, "error": "unauthorized"}` with no `reason` oracle).

---

## 2. Provision Keys Offline (`agent-bus-admin`)

`agent-bus-admin` (also installed as `agent-bus-auth-admin`) manages `auth_keys.json`
locally on the bus host. `--registry` is required and **must appear before the
subcommand** using an absolute path inside an existing private directory (`0700` on
POSIX, strict owner DACL on Windows). Each `--output-dir` must **not** exist yet.

### 2.1 Choose `bus` vs `facade` Scope

- **`bus` scope (internal trusted seats):** Grants full coordination tools
  (`whoami`, `ping`, `send_message`, `read_inbox`, `read_inbox_ids`,
  `read_inbox_status`, `read_broadcast_headers`, `read_broadcast_wake_ids`,
  `get_message`, `ack_message`, `complete_message`, `read_changelog`, `list_agents`).
  Channel (`channel:<name>`) reads and writes require explicit `--allow-channel` grants.
- **`facade` scope (external or turn-based remote clients):** Requires `--seat ext-<name>`
  and at least one `--allow-channel`. Exposes **7 tools by default**:
  `whoami`, `list_agents`, `publish`, `poll`, `read_item_chunk`, `send_task`,
  `get_result` (with an optional 8th opt-in tool `ack_items`). All internal bus tools
  are hidden from `tools/list` and refused (`forbidden_tool`), `roles` must be empty,
  `machine` is fixed to `"external"`, `poll` enforces `ts >= key.issued_at`, and
  `get_result` is strictly principal-owned.

### 2.2 Mint, List, Rotate, and Revoke

```bash
# 1. Mint an internal worker seat on the bus host
agent-bus-admin --registry "$BUS_DIR/auth_keys.json" mint \
  --seat seat-worker \
  --scope bus \
  --expires-in 90d \
  --output-dir "$CREDS_ROOT/seat-worker-1"

# 2. Mint a restricted facade key for a remote client (default 7 facade tools)
agent-bus-admin --registry "$BUS_DIR/auth_keys.json" mint \
  --seat ext-partner \
  --scope facade \
  --allow-channel partner-sync \
  --allow-recipient seat-worker \
  --expires-in 30d \
  --output-dir "$CREDS_ROOT/ext-partner-1"

# 3. Optional: include ack_items (passing --allow-tool replaces the default 7-tool set,
#    so list every facade tool you want to grant)
agent-bus-admin --registry "$BUS_DIR/auth_keys.json" mint \
  --seat ext-partner-acker \
  --scope facade \
  --allow-channel partner-sync \
  --allow-recipient seat-worker \
  --allow-tool whoami --allow-tool list_agents --allow-tool publish \
  --allow-tool poll --allow-tool read_item_chunk --allow-tool send_task \
  --allow-tool get_result --allow-tool ack_items \
  --expires-in 30d \
  --output-dir "$CREDS_ROOT/ext-partner-acker-1"

# 4. Inspect registered keys (never prints tokens or hashes)
agent-bus-admin --registry "$BUS_DIR/auth_keys.json" list --json

# 5. Rotate a key using a NEW, non-existent --output-dir (max 2 live keys, <= 30d overlap)
agent-bus-admin --registry "$BUS_DIR/auth_keys.json" rotate \
  --seat ext-partner \
  --expires-in 30d \
  --overlap 7d \
  --output-dir "$CREDS_ROOT/ext-partner-2"

# 6. Revoke a key immediately (takes effect on the next HTTP request with no restart)
agent-bus-admin --registry "$BUS_DIR/auth_keys.json" revoke --key-id <KEY_ID>
```

Each `mint` or `rotate` writes `bus.token` (mode `0600` / strict Windows DACL) and
`bus.seat.json` inside `--output-dir`. Transfer only the remote client's `bus.token`
over an encrypted channel; never copy `auth_keys.json` or `bus.db` to remote machines.

---

## 3. Start `agent-bus-mcp` Behind a Tunnel

Keep the local HTTP listener on `127.0.0.1` and declare the tunnel provider and bare
RFC `--public-host`:

```bash
agent-bus-mcp \
  --host 127.0.0.1 \
  --port 8765 \
  --db "$BUS_DIR/bus.db" \
  --auth-keys "$BUS_DIR/auth_keys.json" \
  --log-dir "$BUS_DIR/logs" \
  --tunnel-mode cloudflare \
  --public-host bus.example.com
```

Supported `--tunnel-mode` values: `cloudflare`, `ngrok`, `tailscale`.

Key runtime behaviors:

- **Host validation (`TransportSecuritySettings`):** Adds `<public-host>` (alongside
  loopback entries) to `allowed_hosts`. `--public-host` must be a bare RFC hostname (no
  scheme, port, path, query, fragment, userinfo, or `*`).
- **Browser `Origin` protection:** `https://<public-host>` is **not** added to
  `allowed_origins` automatically. Browser-based callers require explicit opt-in via
  `--allowed-origin` (`AGENT_BUS_ALLOWED_ORIGINS`); non-browser CLI/cloud connectors omit
  `Origin` and authenticate with `Authorization: Bearer`.
- **Clean `401` / `406` handling:** Missing/invalid/expired/revoked bearer tokens return
  HTTP `401` with `WWW-Authenticate: Bearer realm="agent-bus"` and zero SQLite
  `auth_audit` writes (anonymous rejections are aggregated in memory and flushed to
  `auth-alarms.jsonl`). Tokenless non-SSE `GET /mcp` liveness probes return `406`.
- **Undeclared-tunnel tripwire (`off` / `shadow`):** If a bus runs unkeyed in `off` or
  `shadow`, `BusAuthMiddleware` refuses non-loopback peer IPs (`403`), non-loopback or
  duplicate `Host` headers (`421`), and proxy forwarding headers (`403`, including
  `Forwarded`, `X-Forwarded-For`, `X-Forwarded-Host`, `X-Forwarded-Proto`,
  `CF-Connecting-IP`, `CF-Ray`, `CF-Access-Jwt-Assertion`, `Tailscale-Funnel-Request`).
  Never point any tunnel at an `off` or `shadow` bus.

---

## 4. Tunnel Recipes (HTTPS Port 443, Clean `/mcp` URL)

All tunnel adapters MUST:
1. Expose a clean URL on HTTPS port `443`: `https://<public-host>/mcp` (no non-443 port
   suffix, query string, fragment, or userinfo).
2. Proxy locally to `http://127.0.0.1:8765` while **preserving the public `Host` header**
   (do not rewrite `Host` to `127.0.0.1` or `localhost`).

| Provider | Reachability | TLS & Edge Inspection | Best Fit |
|---|---|---|---|
| **Cloudflare Tunnel** | Public HTTPS `443` | TLS terminated at Cloudflare edge (+ optional Access JWT / WAF per-IP rate limiting) | Primary production public endpoint with custom domain |
| **ngrok** | Public HTTPS `443` | TLS terminated at ngrok edge (+ Traffic Policy rate limiting) | Fast developer or demo endpoint with reserved domain |
| **Tailscale Serve** | **Tailnet-private only** | WireGuard + Let's Encrypt cert terminated on node | Private multi-machine fleet (workstation to laptop); **not** reachable by cloud SaaS connectors |
| **Tailscale Funnel** | Public HTTPS `443` | End-to-end TLS terminated on local node daemon (relay cannot decrypt) | Public endpoint without a custom domain (mutually exclusive with Serve on port `443`) |

### 4.1 Cloudflare Tunnel (`--tunnel-mode cloudflare`)

```yaml
tunnel: <TUNNEL_UUID>
credentials-file: <PATH_TO_TUNNEL_CREDENTIALS_JSON>
ingress:
  - hostname: bus.example.com
    service: http://127.0.0.1:8765
    originRequest:
      # Optional: enforce Cloudflare Access JWT validation if using Service Auth tokens.
      # Confirm your client supports CF-Access-Client-Id / CF-Access-Client-Secret headers.
      access:
        required: true
        teamName: <TEAM_NAME>
        audTag:
          - <ACCESS_APPLICATION_AUD>
  - service: http_status:404
```

Leave `httpHostHeader` unset so `cloudflared` forwards `Host: bus.example.com`.

### 4.2 ngrok (`--tunnel-mode ngrok`)

```bash
ngrok http http://127.0.0.1:8765 --url https://bus.example.com
```

Do not add `--host-header=rewrite` or `add-headers` modifying `Host` to `localhost`.

### 4.3 Tailscale Serve vs Funnel (`--tunnel-mode tailscale`)

```bash
# Option A: Tailnet-private HTTPS on 443 (peer machines on your tailnet only)
tailscale serve --https=443 http://127.0.0.1:8765

# Option B: Public HTTPS on 443 (for cloud SaaS connectors; cannot run alongside Serve on 443)
tailscale funnel --https=443 http://127.0.0.1:8765
```

Use your node's MagicDNS hostname (`https://<node>.<tailnet>.ts.net/mcp`) as
`--public-host`.

---

## 5. Remote Client Setup & Cross-Machine Workflow

### 5.1 Configure Client Credentials Without Exposing Tokens

Load the remote bearer token from an owner-only file (`0600` / strict Windows DACL)
into an environment variable so the token never appears in committed configs or logs:

```bash
export AGENT_BUS_TOKEN="$(cat "$REMOTE_CREDS_DIR/bus.token")"
```

Example LibreChat entry (explicit `requiresOAuth: false` prevents startup probe
misclassification on bearer-only `401` challenges):

```yaml
mcpServers:
  agent-bus:
    type: streamable-http
    url: https://bus.example.com/mcp
    requiresOAuth: false
    headers:
      Authorization: "Bearer ${AGENT_BUS_TOKEN}"
```

Example Claude Code remote project entry (single quotes keep `${AGENT_BUS_TOKEN}`
literal in `.mcp.json`):

```bash
claude mcp add --scope project --transport http agent-bus https://bus.example.com/mcp \
  --header 'Authorization: Bearer ${AGENT_BUS_TOKEN}'
```

### 5.2 Turn-Based Facade Workflow & ID-Only Local Wake

1. **Remote client (`ext-partner`) discovers allowed targets and sends a task:**
   - `whoami()` confirms `scope="facade"`, `seat="ext-partner"`, `auth_mode="enforce"`.
   - `list_agents()` returns only allowlisted `allowed_recipients` with coarse status
     (`online`, `recent`, `offline`).
   - `send_task(to_agent="seat-worker", task="...")` appends a message with
     `thread="facade-task:ext-partner"` and returns `{"ok": true, "task_id": N, "status": "pending"}`.
   - `publish(channel="partner-sync", body="...")` writes to `to_agent="channel:partner-sync"`.
   - Payloads are checked by `credential_shape()` before write and bounded by
     `AGENT_BUS_FACADE_MAX_MESSAGES` (`5000` default) and `AGENT_BUS_FACADE_MAX_BYTES`
     (`16777216` / 16 MiB default).
2. **Local host worker (`seat-worker`) wakes via ID-only polling:**
   - `agent-bus-poller` runs strictly on loopback (`http://127.0.0.1:8765/mcp`) using a
     local seat or service token file (`--token-file`), polling `read_inbox_ids` (zero
     message text in wake logs) and waking `agent-bus-exit-wake`.
   - `seat-worker` calls `read_inbox(agent="seat-worker", unread_only=True)`, processes
     the task (`authenticated_from_principal="facade:ext-partner"`), calls
     `ack_message(message_id=N)`, and calls `complete_message(message_id=N, result="...")`.
3. **Remote client (`ext-partner`) retrieves completion or channel updates:**
   - `get_result(task_id=N)` returns `status="done"`, `result`, and `done_ts` (owned
     strictly by `facade:ext-partner`; probing another principal's `task_id` returns
     `{"ok": false, "error": "not_found"}`).
   - `poll(cursor=0, limit=20)` performs a pure read (`readOnlyHint: true`) over
     allowlisted `channel:<name>` destinations and direct `facade-task:<seat>` replies
     at or after `key.issued_at`, returning `items`, `next_cursor`, and `has_more`.
   - If a single large item exceeds `AGENT_BUS_READ_BYTE_BUDGET` (`24000` default),
     `poll` returns a truncated stub (`body_truncated: true`, `body_chars`); recover the
     full body in chunks with `read_item_chunk(message_id, offset=...)`.

---

## 6. Verification, Key Revocation & Rollback

### 6.1 Post-Start Verification

1. **Unauthenticated check returns `401`:**
   `POST https://bus.example.com/mcp` with `{"jsonrpc":"2.0","id":1,"method":"tools/list"}`
   and no `Authorization` header must return HTTP `401` with header
   `WWW-Authenticate: Bearer realm="agent-bus"` and body `{"ok": false, "error": "unauthorized"}`.
2. **Authenticated check returns `200`:**
   Calling `whoami` with `Authorization: Bearer ...` must return `"ok": true` and
   `"auth_mode": "enforce"`.
3. **Log hygiene check:**
   Inspect `$BUS_DIR/logs/auth-requests.jsonl` and `$BUS_DIR/logs/auth-alarms.jsonl`;
   neither file may contain bearer tokens or message bodies.

### 6.2 Immediate Revocation & Emergency Kill Switch

- **Revoke one compromised remote key (zero downtime):**
  ```bash
  agent-bus-admin --registry "$BUS_DIR/auth_keys.json" revoke --key-id <KEY_ID>
  ```
  `AuthKeyStore.maybe_reload()` picks up the updated registry on the next request and
  immediately rejects the revoked token with `401`.
- **Take remote access offline immediately:**
  Stop the tunnel process (`cloudflared` / `ngrok` / `tailscale funnel --https=443 off`)
  and restart `agent-bus-mcp` on `127.0.0.1` without `--tunnel-mode` or `--public-host`.

---

## 7. A2A (Agent-to-Agent) Protocol Evaluation (Docs-Only)

This section evaluates whether `agent-bus-mcp` should add an Agent-to-Agent (A2A)
protocol HTTP adapter alongside its authenticated MCP Streamable HTTP facade.

### 7.1 Semantic Comparison

| Capability | A2A Task Semantics | Current `agent-bus-mcp` Facade (`src/agent_bus_mcp/_bus/tools/facade.py`) |
|---|---|---|
| Discovery & capability metadata | Unauthenticated or protected `/.well-known/agent.json` AgentCard | Authenticated MCP `tools/list` (scope-filtered) + `list_agents` (allowlisted `allowed_recipients` only, coarse online state) |
| Task submission | `tasks/send` (`Task` id, message parts, push/stream metadata) | `send_task(to_agent, task)` -> SQLite `messages` row with `thread="facade-task:<seat>"`, `credential_shape()` check, per-principal byte/count quota, returns `task_id` (`status="pending"`) |
| Status & result retrieval | `tasks/get` (submitted/working/completed/failed states) | `get_result(task_id)` -> `pending \| acked \| done` + `result` + `done_ts`, strictly enforcing `authenticated_from_principal == principal.principal_id` (anti-oracle `not_found`) |
| Incremental feed / broadcast | SSE stream or webhook push notifications | Cursor-based `poll(cursor, limit)` + `read_item_chunk` over reserved `channel:<name>` namespace (`ts >= issued_at` floor) + optional per-principal `ack_items` in `facade_receipts` |
| Transport & auth | HTTP JSON-RPC + Bearer/OAuth + optional webhooks | MCP Streamable HTTP (`/mcp`) + RFC 6750 `Authorization: Bearer` (`proxy_headers=False`, DNS-rebinding `Host`/`Origin` checks) |

### 7.2 Decision: Defer A2A Adapter Code

**Recommendation:** **Defer** implementing an A2A adapter; keep the 8-tool MCP `facade`
over Streamable HTTP + Bearer as the sole supported remote protocol.

**Rationale:**
1. Current cloud and cross-machine clients (Claude connectors, OpenAI remote MCP,
   LibreChat, and CLI harnesses) already speak MCP Streamable HTTP natively.
2. `send_task` / `get_result` / `poll` / `read_item_chunk` already provide durable task
   submission, status/result retrieval, and incremental updates without adding a second
   HTTP/JSON-RPC parser, webhook outbound-SSRF surface (`pushNotification`), or
   public `agent.json` metadata leak.
3. OAuth 2.1 resource-server support (`docs/design/v0.2-remote-access.md` §8) likewise
   remains deferred until a required client refuses static `Authorization: Bearer`.

### 7.3 Mandatory Security Constraints If A2A Is Revisited Later

Any future A2A adapter must preserve every `facade` invariant—no exceptions:
1. Reuse `BusAuthMiddleware` (`enforce` mode, `Authorization: Bearer`, `proxy_headers=False`,
   no anonymous SQLite writes); do **not** expose unauthenticated `agent.json` discovery
   listing internal seat names or capabilities.
2. Map external A2A callers strictly to `scope="facade"` (`ext-*` seats, `machine="external"`,
   empty `roles`), never `bus` or `service`.
3. Route A2A tasks through the same `send_task` / `get_result` backend (`facade-task:<seat>`,
   principal-owned IDOR check, `credential_shape()` refusal, per-principal quotas) and
   never match free-text `thread` strings.
4. Do **not** add outbound webhook/push-notification callbacks (`pushNotification`) without
   a dedicated SSRF egress policy and explicit operator sign-off.
