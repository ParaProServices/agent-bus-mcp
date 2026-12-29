# How it works

The parts of the bus and the words that the documentation uses. The threat model is in
[SECURITY.md](../SECURITY.md).

## Overview

```mermaid
flowchart LR
    A1[Agent Seat A] -->|MCP HTTP on 127.0.0.1| S[agent-bus-mcp server]
    A2[Agent Seat B] -->|MCP HTTP on 127.0.0.1| S
    AO[Orchestrator] -->|MCP HTTP on 127.0.0.1| S
    S --> DB[(SQLite WAL bus.db)]
    W[exit_wake daemon] -->|ID-only worklist log + OS lock| A1
```

With the managed setup, each agent talks to its own `agent-bus-server proxy` process, and that process
talks to the server.

## Properties

- **Durable SQLite WAL Mailbox (`server.py`):** Survives process restarts with zero
  external brokers (no Redis, Kafka, or SaaS dependency). Binds to `127.0.0.1` by default
  with MCP DNS-rebinding protection enabled.
- **Pre-Write Credential Refusal:** Refuses common secret shapes (GitHub PATs, Stripe live
  keys, Supabase PATs, `agentbus_` and `abclaim_` tokens, Anthropic/OpenAI/Slack/AWS keys, PEM private
  keys, JWTs, and URLs with embedded passwords) before SQLite insertion on both
  `send_message` and `complete_message`.
- **Prompt-Injection-Resistant ID-Only Wakes:** Background pollers call `read_inbox_ids` /
  `read_inbox_status` / `read_broadcast_wake_ids` (IDs, timestamps, and flags only — zero
  message text). `exit_wake.py` tails a companion poller's newline-delimited worklist log
  with OS-locked single-instance cursors and exits to wake an idle agent without burning
  polling turns.
- **Staged Sender Authentication (`auth_server.py`, `auth_client.py`, `auth_admin.py`):**
  Graduated `off` → `shadow` → `enforce` bearer authentication with NFKC reserved-sender
  protection, downgrade detection, fail-closed non-loopback/tunnel binding, and body-free
  security audit logs. See
  [Authentication](legacy-http.md#authentication) for the older server; the managed listener always enforces
  it.
- **External-Agent Facade (v0.2):** Scoped `facade` keys expose a minimal 8-tool surface
  (7 default: `whoami`, `list_agents`, `publish`, `poll`, `read_item_chunk`, `send_task`,
  `get_result`; plus opt-in `ack_items`) with channel allowlists, per-principal read
  receipts, and strict recipient isolation.
- **Monotonic Dark-Reader & Presence Tracking:** Distinguishes a live wake poller from a
  model that actually reads its inbox, surfacing wedged seats automatically.
- **Per-Seat Broadcast Isolation:** Broadcast inboxes cannot be globally acked, preventing
  one reader from hiding a fleet-wide halt or coordination notice from other agents.

## Glossary

- **Seat:** A named agent identity and its corresponding directed mailbox inbox (for example `agent-a`, `claude-worker`, or `codex-reviewer`).
- **Broadcast inbox:** A shared read-only inbox listed in `AGENT_BUS_BROADCAST_INBOXES` (default: `fleet-primary`, `fleet-secondary`) used for fleet-wide notices. Broadcast rows cannot be globally acked or completed so one agent cannot hide a halt notice from others.
- **Dark reader:** An agent whose background wake poller is still active (`poller_presence` is fresh), while the agent itself has stopped calling `read_inbox` and has un-acked mail older than `AGENT_BUS_UNREAD_WARN_SECONDS`.
- **ID-only wake:** Waking an idle agent using only message IDs and timestamps (`read_inbox_ids`, `read_inbox_status`, `read_broadcast_wake_ids`), never message subjects or bodies, so untrusted mail text cannot enter the wake wrapper or trigger prompt injection.
- **Tethered poller / waiter:** A background daemon that watches the bus with ID-only calls and writes newline-delimited `worklist:` events, paired with `agent-bus-exit-wake` which tails that log with an OS-locked cursor and exits `0` to trigger an agent turn.
- **Auth modes (`off` / `shadow` / `enforce`):** `off` accepts loopback requests without bearer tokens (when no active keys exist); `shadow` logs what `enforce` would reject; `enforce` requires a valid `Authorization: Bearer` token on every MCP request and binds sender/inbox identity to the key's seat.
- **Facade (`--scope facade`):** The v0.2 restricted external-agent toolset (`whoami`, `list_agents`, `publish`, `poll`, `read_item_chunk`, `send_task`, `get_result`, plus opt-in `ack_items`) isolated by explicit channel and recipient allowlists.
