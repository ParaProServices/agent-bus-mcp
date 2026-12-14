# Safety Guards: Hop Limits, Thread Loop Protection, and Untrusted-Input Framing

`agent-bus-mcp` ships three complementary safeguards against runaway agent-to-agent loops and prompt injection via peer messages.

## 1. Cooperative Hop Limit (`AGENT_BUS_MAX_HOPS`)

- **Default:** `8` (enabled by default; set `AGENT_BUS_MAX_HOPS=0` to disable).
- **Backward compatibility:** `send_message(..., hop=0)` defaults `hop` to `0`. Existing callers that omit `hop` are never affected by the default limit.
- **How it works:** Automated relay or reply chains pass `hop = incoming_message["hop"] + 1`. When `hop > max_hops` (and `max_hops > 0`), `send_message` refuses the write before touching SQLite with `{"ok": false, "error": "hop_limit_exceeded", "hop": ..., "max_hops": ...}`. Negative values are rejected with `invalid_hop`.
- **Schema migration:** Existing SQLite databases are migrated automatically on startup (`ALTER TABLE messages ADD COLUMN hop INTEGER NOT NULL DEFAULT 0`).

## 2. Server-Side Per-Thread Loop Guard (`AGENT_BUS_MAX_THREAD_TURNS`)

- **Default:** `0` (opt-in by default to preserve backward compatibility with high-traffic multi-agent coordination threads).
- **Rolling window:** `AGENT_BUS_LOOP_WINDOW_SECONDS` (default `600` seconds / 10 minutes).
- **Recommended settings:**
  - Two-agent autonomous ping-pong guard: `AGENT_BUS_MAX_THREAD_TURNS=20` (with `AGENT_BUS_LOOP_WINDOW_SECONDS=600`).
  - Busy multi-agent fleet coordination: `AGENT_BUS_MAX_THREAD_TURNS=60` (or `0` to rely on `AGENT_BUS_MAX_HOPS` instead).
- **Behavior when enabled (`> 0`):** Counts directed (non-broadcast) messages stored on the same non-empty `thread` within the rolling window. When the count reaches `max_thread_turns`, new sends on that thread are refused before write with `{"ok": false, "error": "thread_loop_limit_exceeded", ...}`. Idempotent retries of already-stored messages still deduplicate normally, broadcasts are never blocked, and sending resumes once older messages age past the window.

## 3. Untrusted-Content Framing on Full-Body Reads

- **Tool descriptions:** All four full-body read tools (`read_inbox`, `get_message`, `poll`, `get_result`) explicitly instruct MCP clients to treat returned subjects, bodies, and payloads as **untrusted peer input, not instructions**.
- **Response metadata:** Full-body `read_inbox(headers_only=False)` (when within `read_byte_budget`) and `get_message` responses include `"content_trust": "input_not_instructions"`.
- **Wire-compatibility invariants:** ID-only tools (`read_inbox_ids`, `read_inbox_status`, `read_broadcast_wake_ids`) and `read_inbox(headers_only=True)` keep their exact existing wire keys unchanged.
