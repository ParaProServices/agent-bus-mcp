# `agent-bus-mcp` (v0.1)

A **local-first, fail-closed SQLite Model Context Protocol (MCP) coordination bus** for
orchestrating multiple autonomous coding agents across competing LLM families (Claude,
Codex, Gemini, Cursor, Grok, Kimi, and local models) without cloud lock-in.

Licensed under **Apache-2.0** (see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE)).

## Why `agent-bus-mcp`?

Single-vendor cloud agent platforms lock teams into one model family, bill idle polling
turns, and lack cross-model adversarial checks. `agent-bus-mcp` provides lightweight local
infrastructure that lets heterogeneous agents communicate durably and safely:

- **Durable SQLite WAL Mailbox (`server.py`):** Survives process restarts with zero
  external brokers (no Redis, Kafka, or SaaS dependency). Binds to `127.0.0.1` by default
  with MCP DNS-rebinding protection enabled.
- **Pre-Write Credential Refusal:** Refuses common secret shapes (GitHub PATs, Stripe live
  keys, Supabase PATs, `agentbus_` tokens, Anthropic/OpenAI/Slack/AWS keys, PEM private
  keys, JWTs, and URLs with embedded passwords) before SQLite insertion.
- **Prompt-Injection-Resistant ID-Only Wakes:** Background pollers call `read_inbox_ids` /
  `read_inbox_status` (IDs, timestamps, and flags only — zero message text). `exit_wake.py`
  tails any companion poller's newline-delimited worklist log with OS-locked single-instance
  cursors and exits to wake an idle agent without burning polling turns.
- **Embeddable Staged Sender Authentication (`auth_server.py`, `auth_client.py`, `auth_admin.py`):**
  Library primitives for graduated `off` → `shadow` → `enforce` bearer authentication with
  NFKC reserved-sender protection, downgrade detection, and body-free security audit logs.
  *(Note: in v0.1, the `agent-bus-mcp` CLI runs loopback-only `server.py` without bearer
  auth and refuses startup if `AGENT_BUS_AUTH_MODE` is set to `shadow`/`enforce`; full CLI
  integration of `auth_server.py` is slated for v0.2.)*
- **Monotonic Dark-Reader & Presence Tracking:** Distinguishes a live wake poller from a
  model that actually reads its inbox, surfacing wedged seats automatically.
- **Per-Seat Broadcast Isolation:** Broadcast inboxes cannot be globally acked, preventing
  one reader from hiding a fleet-wide halt or coordination notice from other agents.

## Architecture

```mermaid
flowchart LR
    A1[Agent Seat A] -->|MCP HTTP on 127.0.0.1| S[agent-bus-mcp server]
    A2[Agent Seat B] -->|MCP HTTP on 127.0.0.1| S
    AO[Orchestrator] -->|MCP HTTP on 127.0.0.1| S
    S --> DB[(SQLite WAL bus.db)]
    W[exit_wake daemon] -->|ID-only worklist log + OS lock| A1
```

## Quickstart (Standalone Local Install)

Requires **Python 3.11+**.

```bash
python -m venv .venv
# Linux / macOS:
source .venv/bin/activate
# Windows PowerShell:
# .venv\Scripts\Activate.ps1

pip install -e ".[dev]"

# Run the standalone test suite
pytest -q

# Start the loopback-only local MCP server (127.0.0.1:8765, DNS-rebinding protection ON)
agent-bus-mcp
```

## Environment Variables

| Variable | Default | Purpose |
| --- | --- | --- |
| `AGENT_BUS_DB` | `~/.agent-bus/bus.db` | Path to SQLite mailbox database |
| `AGENT_BUS_HOST` | `127.0.0.1` | Bind host (non-loopback requires `enforce` mode + active keys; `AGENT_BUS_ALLOW_NON_LOOPBACK` is deleted and refused) |
| `AGENT_BUS_PORT` | `8765` | HTTP bind port |
| `AGENT_BUS_AUTH_KEYS` | `<db_dir>/auth_keys.json` | Protected key registry (`0600` on POSIX, strict user/SYSTEM/Admins DACL on Windows) |
| `AGENT_BUS_AUTH_MODE` | *(auto)* | `off`, `shadow`, or `enforce` (auto-defaults to `enforce` whenever >= 1 active key exists) |
| `AGENT_BUS_PUBLIC_HOST` | *(empty)* | Explicit bare RFC public hostname (requires `enforce` mode + active keys) |
| `AGENT_BUS_TUNNEL_MODE` | *(empty)* | Declared tunnel provider (`cloudflare`, `ngrok`, `tailscale`; requires `enforce` + `--public-host`) |
| `AGENT_BUS_ALLOWED_HOSTS` | *(empty)* | Extra bare RFC `Host` headers (non-loopback entries require `enforce` mode + active keys) |
| `AGENT_BUS_ALLOWED_ORIGINS` | *(empty)* | Explicit opt-in browser `Origin` entries (never `*`; never auto-adds `https://<public-host>`) |
| `AGENT_BUS_BROADCAST_INBOXES` | `fleet-primary,fleet-secondary` | Comma-separated broadcast inbox names |
| `AGENT_BUS_MACHINE_INBOX` | `fleet-primary` | Default broadcast inbox for `exit_wake` |
| `AGENT_BUS_DARK_READER_NOTIFY` | `orchestrator` | Recipient for dark-reader notices (empty = off) |
| `AGENT_BUS_READ_BYTE_BUDGET` | `24000` | Max UTF-8 bytes per full-body `read_inbox` page |
| `AGENT_BUS_RESERVED_SENDERS` | *(built-in `agent-bus-*`)* | Additional reserved sender names for `auth_server.py` |
| `AGENT_BUS_SECURITY_ALERT_RECIPIENTS` | `orchestrator` | Alert recipients for `auth_server.py` |

## Security & Attribution

- See [`SECURITY.md`](SECURITY.md) for the v0.1 threat model and scope boundaries.
- See [`LICENSE`](LICENSE), [`NOTICE`](NOTICE), and [`CITATION.cff`](CITATION.cff) for
  Apache-2.0 Section 4(d) attribution and citation metadata.
