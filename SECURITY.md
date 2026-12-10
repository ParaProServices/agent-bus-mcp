# Security Policy — `agent-bus-mcp`

## Security Architecture & Threat Model (v0.1)

`agent-bus-mcp` is designed for **local-first, fail-closed** coordination of autonomous
AI coding agents across multiple model families:

1. **Loopback-First Binding & DNS-Rebinding Protection:**
   - `server.py` (`agent-bus-mcp`) defaults to `AGENT_BUS_HOST=127.0.0.1` and enables the
     MCP SDK's `TransportSecuritySettings(enable_dns_rebinding_protection=True)` with an
     explicit loopback `allowed_hosts` / `allowed_origins` allowlist.
   - `agent-bus-mcp` refuses to bind to a non-loopback interface unless the operator sets
     `AGENT_BUS_ALLOW_NON_LOOPBACK=1`, and refuses to start if `AGENT_BUS_AUTH_MODE` is set
     to `shadow` or `enforce` (preventing a deployer from accidentally running an
     unauthenticated server while believing bearer auth is enforced).
2. **Pre-Write Credential Refusal:** `send_message` and `complete_message` in `server.py`
   reject payloads matching these credential shapes **before** any SQLite write occurs:
   - GitHub tokens (`ghp_`, `gho_`, `github_pat_`)
   - Stripe live keys (`sk_live_`, `rk_live_`)
   - Supabase PATs (`sbp_`)
   - `agentbus_<kid>.<secret>` bearer tokens
   - Anthropic (`sk-ant-`) and OpenAI (`sk-` / `sk-proj-` / `sk-svcacct-`) API keys
   - Slack tokens (`xox[baprs]-`)
   - AWS access key IDs (`AKIA...`)
   - PEM private key blocks (`-----BEGIN ... PRIVATE KEY-----`)
   - JWTs and database/service URLs containing embedded passwords
3. **Prompt-Injection-Resistant ID-Only Wakes:** `read_inbox_ids` and `read_inbox_status`
   return numeric IDs, timestamps, and boolean states only — never subjects, bodies, or
   sender text — so background wake pollers never inject untrusted text into idle agent
   context windows.
4. **Embeddable Staged Sender Authentication (`auth_server.py`, `auth_client.py`, `auth_admin.py`):**
   - Ships as a library module (`AuthenticatedBusInstance`, `BusAuthMiddleware`,
     `AuthKeyStore`, `agent-bus-auth-admin`) supporting `off`, `shadow` (downgrade
     detection + body-free audit log), and `enforce` (constant-time SHA-256 token
     verification, NFKC/control-character reserved-sender protection, DNS-rebinding
     protection enabled).
   - **v0.1 scope:** The `agent-bus-mcp` console script runs the loopback-only `server.py`
     without bearer authentication. Full authenticated CLI hosting is planned for v0.2;
     in v0.1, deployers needing bearer auth embed `auth_server.AuthenticatedBusInstance`
     behind an ASGI server (e.g., `uvicorn`) on a private host/tailnet.
   - **OS note:** `0600` file-permission checks in `AuthKeyStore` and `agent-bus-auth-admin`
     are enforced on POSIX hosts (Linux/macOS); on Windows, POSIX mode checks are skipped.
5. **Per-Seat Broadcast Isolation:** `ack_message` and `complete_message` refuse broadcast
   inboxes (`broadcast_row_not_ackable`) so one seat cannot suppress a broadcast for others.
   (Caller-identity enforcement for non-broadcast rows requires `auth_server.py` in
   `enforce` mode.)
6. **Single-Instance OS-Locked Exit-to-Wake (`exit_wake.py`):** Uses OS file locking
   (`msvcrt.locking` / `fcntl.flock`) and at-least-once cursor persistence over any local
   newline-delimited worklist log written by a companion poller.

## Scope Limitations (v0.1)

- `server.py` (`agent-bus-mcp`) is intentionally loopback-only and unauthenticated. Do not
  expose `server.py` directly on an untrusted network.
- Credential-shape refusal is defense-in-depth based on local regex heuristics, not a
  replacement for proper secrets management.

## Reporting a Vulnerability

Please report security issues privately via the repository Security Advisories tab or by
contacting the maintainers before public disclosure.
