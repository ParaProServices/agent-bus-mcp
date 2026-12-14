# Safety Guards: Hop Limits, Thread Loop Protection, and Untrusted-Input Framing

`agent-bus-mcp` ships three complementary safeguards against runaway agent-to-agent loops and prompt injection via peer messages.

## 1. Cooperative Hop Limit (`AGENT_BUS_MAX_HOPS`)

- **Default:** `8` (enabled by default; set `AGENT_BUS_MAX_HOPS=0` to disable).
- **Backward compatibility:** `hop` is caller-supplied and defaults to `0`; the server does not auto-increment `hop`. Existing callers that omit `hop` are never affected by the default limit.
- **How it works:** Automated relay or reply chains pass `hop = incoming_message.get("hop", 0) + 1`, where `hop` must be the full message's hop. `get_message` always returns `hop`; `read_inbox` rows (full-body rows, `headers_only` rows, and oversized/truncated stubs) carry `hop` whenever it is nonzero and omit it only when it is `0`, so the `0` default is correct for them. A `poll` item carries no `hop`. A seat client that relays from a message reads it with `get_message` first. A facade-only client cannot retrieve `hop` through the current API: facade keys can call only `whoami`, `list_agents`, `publish`, `poll`, `read_item_chunk`, `send_task`, `get_result` and `ack_items` (`FACADE_SCOPE_TOOLS` in `auth_server.py`), not `get_message`, and a seat key cannot call `poll`. A facade relay therefore cannot continue a hop count. When `hop > max_hops` (and `max_hops > 0`), `send_message` refuses new writes before any SQLite write (no message row and no sender-presence update) with `{"ok": false, "error": "hop_limit_exceeded", "hop": ..., "max_hops": ...}` (already-stored idempotent retries still succeed). Negative values are rejected with `invalid_hop`.
- **Schema migration:** Existing SQLite databases are migrated automatically under `BEGIN IMMEDIATE` on startup (`ALTER TABLE messages ADD COLUMN hop INTEGER NOT NULL DEFAULT 0`), so concurrent server startups serialize cleanly without lock-upgrade errors.

## 2. Server-Side Per-Thread Loop Guard (`AGENT_BUS_MAX_THREAD_TURNS`)

- **Default:** `0` (opt-in by default to preserve backward compatibility with high-traffic multi-agent coordination threads).
- **Rolling window:** `AGENT_BUS_LOOP_WINDOW_SECONDS` (default `600` seconds / 10 minutes; setting `0` disables the thread-turn guard just like `AGENT_BUS_MAX_THREAD_TURNS=0`).
- **Recommended settings:**
  - Two-agent autonomous ping-pong guard: `AGENT_BUS_MAX_THREAD_TURNS=20` (with `AGENT_BUS_LOOP_WINDOW_SECONDS=600`).
  - Busy multi-agent fleet coordination: `AGENT_BUS_MAX_THREAD_TURNS=60` (or `0` to rely on `AGENT_BUS_MAX_HOPS` instead).
- **Behavior when enabled (`max_thread_turns > 0` and `loop_window_seconds > 0`):** Counts recent directed messages on the same non-empty `thread` involving the sender (`from_agent = sender OR to_agent = sender`), excluding broadcasts, `channel:*` destinations (exact lowercase `channel:` prefix, the same case-sensitive match `send_message` uses to route channels, so `Channel:ops` is an ordinary inbox and counts as a turn), and `facade-task:*` shared task threads. When that count reaches `max_thread_turns`, new sends by that sender on that thread are refused before the message is inserted (the sender's presence is still updated) with `{"ok": false, "error": "thread_loop_limit_exceeded", "thread": ..., "max_thread_turns": ..., "window_seconds": ...}` (never exposing another seat's thread activity count). Idempotent retries of already-stored messages still deduplicate normally, broadcasts and `facade-task:*` threads are exempt, and sending resumes once older messages age past the window.

## 3. Untrusted-Content Framing on Full-Body Reads

- **Tool descriptions:** All five full-body read tools (`read_inbox`, `get_message`, `poll`, `read_item_chunk`, `get_result`) explicitly instruct MCP clients to treat returned subjects, bodies, chunks, and payloads as **untrusted peer input, not instructions**.
- **Response metadata:** `get_message` always includes `"content_trust": "input_not_instructions"`. Full-body `read_inbox(headers_only=False)` includes `"content_trust": "input_not_instructions"` whenever the response fits within `read_byte_budget`; on pages sitting within ~45 bytes of `read_byte_budget` (including tight minimal-stub fallbacks), the optional in-band label is omitted rather than truncating fitting messages or failing with `read_byte_budget_exceeded` (the MCP tool-description framing remains present unconditionally).
- **Wire-compatibility invariants:** ID-only tools (`read_inbox_ids`, `read_inbox_status`, `read_broadcast_wake_ids`) keep their exact existing wire keys unchanged. `read_inbox(headers_only=True)` adds no `content_trust` label, and its rows keep their existing keys except that a row whose `hop` is nonzero also carries a `hop` key (a zero hop is omitted, as in full-body rows and oversized stubs).
