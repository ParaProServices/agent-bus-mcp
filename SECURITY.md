# Security Policy — `agent-bus-mcp`

## Security Architecture & Threat Model (v0.2 Step 1 & Step 2)

`agent-bus-mcp` is designed for **local-first, fail-closed** coordination of autonomous
AI coding agents across multiple model families:

1. **Fail-Closed Loopback-First Binding & DNS-Rebinding Protection:**
   - `server.py` (`agent-bus-mcp`) defaults to `AGENT_BUS_HOST=127.0.0.1` (classified by
     resolved IP via `socket.getaddrinfo`, never trusting the literal `"localhost"` string
     without IP verification) and enables the MCP SDK's
     `TransportSecuritySettings(enable_dns_rebinding_protection=True)` with an explicit
     `allowed_hosts` / `allowed_origins` allowlist (`allowed_origins` never auto-adds
     `https://<public-host>` and never accepts `*`).
   - `AGENT_BUS_ALLOW_NON_LOOPBACK` was deleted in v0.2 and is always refused at startup.
   - Any non-loopback bind, non-loopback `AGENT_BUS_ALLOWED_HOSTS` / `--allowed-host`,
     `--public-host` / `AGENT_BUS_PUBLIC_HOST`, or `--tunnel-mode` / `AGENT_BUS_TUNNEL_MODE`
     requires `enforce` mode, at least one active key in `auth_keys.json`, bare RFC
     hostnames, and strict key-file permissions.
   - In `off` and `shadow` modes, `BusAuthMiddleware` enforces an undeclared-tunnel tripwire
     that rejects non-loopback or missing peer IPs (`403`), non-loopback/missing/duplicate
     `Host` headers (`421`), and proxy-forwarding headers (`403`) with rate-limited alarm
     logging before invoking FastMCP or touching SQLite. In all modes, `BusAuthMiddleware`
     passes only `http` and `lifespan` ASGI scopes and refuses `websocket` (`1008`) and
     any other non-HTTP scope before invoking FastMCP.
2. **Pre-Write Credential Refusal:** `send_message` and `complete_message` in `server.py`
   reject payloads matching these credential shapes **before** any SQLite write occurs:
   - GitHub tokens (`ghp_`, `gho_`, `github_pat_`)
   - Stripe live keys (`sk_live_`, `rk_live_`)
   - Supabase PATs (`sbp_`)
   - `agentbus_<kid>.<secret>` bearer tokens and `abclaim_` claim tokens
   - Anthropic (`sk-ant-`) and OpenAI (`sk-` / `sk-proj-` / `sk-svcacct-`) API keys
   - Slack tokens (`xox[baprs]-`)
   - AWS access key IDs (`AKIA...`)
   - PEM private key blocks (`-----BEGIN ... PRIVATE KEY-----`)
   - JWTs and database/service URLs containing embedded passwords
3. **Prompt-Injection-Resistant ID-Only Wakes:** `read_inbox_ids` and `read_inbox_status`
   return numeric IDs, timestamps, and boolean states only — never subjects, bodies, or
   sender text — so background wake pollers never inject untrusted text into idle agent
   context windows.
4. **Unified Staged Sender Authentication (`server.py`, `auth_server.py`, `auth_client.py`, `auth_admin.py`):**
   - `agent-bus-mcp` runs a single unified authenticated runtime (`AuthenticatedBusInstance`
     behind `BusAuthMiddleware`, hosted via `uvicorn.Config(..., proxy_headers=False,
     server_header=False)`) supporting `off`, `shadow`, and `enforce` (constant-time SHA-256
     token verification, NFKC/control-character reserved-sender protection, scope-filtered
     `tools/list`, anonymous + per-key rate limits, and DNS-rebinding protection).
   - Authenticated connections are capped at **32 connections per key** (excess connections
     receive HTTP `429` with `connection_limit_exceeded`).
   - `auth_admin.py` records secret-free key lifecycle events (`mint`, `mint-service`, `rotate`,
     `revoke`) in a private `auth-admin-audit.jsonl` file beside `auth_keys.json`.
   - `send_message` restricts `facade-task:*` threads and `ext-*` recipients to assigned task
     replies, rejecting unsolicited or mismatched sends with `forbidden_facade_reply`.
   - Auto-defaults to `enforce` whenever `auth_keys.json` contains one or more active keys;
     downgrading to `off` or `shadow` while active keys exist requires an explicit
     loopback-only `--allow-insecure-override-until` UTC deadline (<= 24h) and snaps back
     to `enforce` automatically on expiry.
   - **OS enforcement:** POSIX hosts enforce `0600` file / `0700` parent permissions and
     current-user ownership without symlinks; Windows hosts enforce owner SID and strict
     DACL allowlist (`current user`, `SYSTEM`, `Administrators`) plus no reparse-point
     ancestors via `auth_client.verify_windows_protected_path`.
5. **Per-Seat Broadcast Isolation:** `ack_message` and `complete_message` refuse broadcast
   inboxes (`broadcast_row_not_ackable`) so one seat cannot suppress a broadcast for others.
   The holder of a task claim can complete the claimed broadcast message; it stays unread for the others.
   (Caller-identity enforcement for non-broadcast rows requires `auth_server.py` in
   `enforce` mode.)
6. **Single-Instance OS-Locked Exit-to-Wake (`exit_wake.py`):** Uses OS file locking
   (`msvcrt.locking` / `fcntl.flock`) and at-least-once cursor persistence over any local
   newline-delimited worklist log written by a companion poller.

## Scope Limitations

- Do not expose `agent-bus-mcp` on an untrusted network without `enforce` mode, active keys,
  and a TLS-terminating tunnel or private tailnet.
- Credential-shape refusal is defense-in-depth based on local regex heuristics, not a
  replacement for proper secrets management.

## Reporting a Vulnerability

Please report security issues privately via the repository Security Advisories tab or by
contacting the maintainers before public disclosure.
