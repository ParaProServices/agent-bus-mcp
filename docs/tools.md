# MCP tools

The server exposes a scope-filtered tool registry over Streamable HTTP (`/mcp`).

## Core bus tools (`bus` scope and unkeyed loopback mode — 18 tools)

| Tool | Purpose |
| --- | --- |
| `whoami` | Return the caller's `principal`, `seat`, `scope`, `role` (the key's client class), `key_id` and `auth_mode`; an unauthenticated caller gets `unauthenticated` and the `auth_mode`. |
| `ping` | Health check, server clock (`ts`), and agent presence heartbeat (optionally sets `status="blocked-on-operator"`). |
| `send_message` | Deliver a message to a seat, broadcast inbox, or allowlisted `channel:<name>` (`bus` scope only — writes and reads follow the same `bus`-only rule; `service` keys cannot carry `allowed_channels` or target channels), with optional `thread`, `idempotency_key`, and `notify_on_complete`. Refuses credential shapes before write. |
| `read_inbox` | Read messages addressed to an agent, broadcast inbox, or allowlisted `channel:<name>` (`bus` scope only, same rule as `send_message`; supports `unread_only`, `headers_only`, `thread`, `since_id`, `peek`, and byte-budget pagination). |
| `get_message` | Fetch one full message by `message_id` (scoped to sender, recipient, broadcast, allowlisted reviewer thread, or allowlisted `channel:<name>` for `bus` keys). |
| `ack_message` | Mark a directed message handled so it leaves `read_inbox(unread_only=True)`. Refused on broadcast inboxes. |
| `complete_message` | Mark a directed message `done` with a short `result` note (writes the shared changelog; refuses credentials and preserves the first completion on concurrent calls). |
| `read_changelog` | Read verified-finished (`done=True`) task entries, newest first (under `enforce`: seat keys see entries they sent or received, or that went to their machine's broadcast inbox; `operator`/`admin` keys, and `reviewer` keys that carry `allowed_threads`, see all entries; any key with `allowed_threads` sees only those threads). |
| `list_agents` | List known agents with presence age, poller liveness, last-read age, and pending unread counts. |
| `read_inbox_ids` | ID-only wake surface: returns un-acked message IDs and bus timestamps with zero subject, body, or sender text. |
| `read_inbox_status` | ID-only status check: returns `acked`/`done` flags for up to 200 message IDs with zero text. |
| `read_broadcast_wake_ids` | ID-only urgent broadcast surface: returns IDs and timestamps of wake-eligible broadcast rows with zero text. |
| `read_broadcast_headers` | Read header metadata (`id`, `to_agent`, `ts`, `thread`, `subject` — no body) of a broadcast inbox without modifying presence. |
| `search_messages` | Search the subjects and bodies of the messages that the caller may read (`query`, up to 16 words, all of which must occur), with the filters `thread`, `from_agent`, `to_agent` and `unread_only`, and `headers_only` and `limit`. `search_backend` in the answer is `fts5` (index) or `like` (slower scan, when the index is missing). |
| `acquire_lease` | Reserve a repository path, or with `is_prefix` a folder, for the calling seat (`ttl_seconds` from 30 to 86400, default 900; optional `workspace` and `reason`). Advisory: it tells other agents, it does not lock the file. |
| `renew_lease` | Extend a reservation that the calling seat holds. |
| `release_lease` | End a reservation. Only its holder, or a `bus` key with the `admin` or `operator` role, can do that. |
| `list_leases` | List the current reservations; with `include_expired` also the past ones. |

Facade keys and wake pollers cannot use the search and reservation tools. A key keeps the list of tools it was
made with, so a key from version 0.3 has to be replaced to use them.

### Who works on a task

No tool in this version gives a task to exactly one agent. If several agents can read the same task, agree on
one owner first, or send the task to one seat only.

- `ack_message` says that a message was read. It does not say who does the work.
- An `idempotency_key` stops one sender from storing the same message twice. It is unique for each sender, so two
  seats that use the same key store two messages. It does not decide who owns a task.
- `acquire_lease` reserves a path, not a task. Only one seat can hold a path at a time, but other agents can still
  change the file. A second session with the same seat name gets `already_held: true`, not a refusal.

Claims for tasks are planned in [#102](https://github.com/ParaProServices/agent-bus-mcp/issues/102).

## External-agent facade tools (`facade` scope — 7 default + 1 opt-in tool, v0.2)

Principals minted with `--scope facade` see only this restricted, schema-validated toolset.
A newly minted default facade key exposes the first 7 tools (`whoami`, `list_agents`,
`publish`, `poll`, `read_item_chunk`, `send_task`, and `get_result`) and omits `ack_items`.
Previously minted keys retain their recorded `allowed_tools` list, and `agent-bus-admin
rotate` preserves those existing grants without adding `read_item_chunk`. To grant
`read_item_chunk` to an existing seat, mint a replacement key with an explicit `--allow-tool`
list that repeats the old key's tools and adds `read_item_chunk` (omitting `--allow-tool`
applies the 7 defaults, which would silently grant `publish`/`send_task` to a restricted key
and drop `ack_items`), and repeat the old key's `--allow-channel` and `--allow-recipient`
flags because `mint` copies nothing from the old record. Either revoke the old key first,
or pass `--expires-in` within the 30-day concurrent-key overlap limit and revoke the old key
before that replacement expires so future `rotate` calls inherit its grants; a newly minted
key only sees messages created at or after its own `issued_at`, so it cannot recover earlier
bodies. Upgrade the `agent-bus-server` package on both server and admin hosts before minting keys with
`read_item_chunk`, because older server/CLI versions reject unknown tool names when loading
`auth_keys.json`. `ack_items` is omitted from `tools/list` and refused unless granted via
`--allow-tool`. Because `--allow-tool` defines an explicit allowlist that replaces the default facade tool set, include the other tools you want
alongside `ack_items` (for example `--allow-tool whoami --allow-tool list_agents
--allow-tool publish --allow-tool poll --allow-tool read_item_chunk --allow-tool send_task
--allow-tool get_result --allow-tool ack_items`):

| Tool | Purpose |
| --- | --- |
| `whoami` | Same handler as the core tool: returns the facade key's `principal`, `seat`, `scope`, `role`, `key_id` and `auth_mode`. It does not list allowed channels or recipients. |
| `list_agents` | Return a coarse list of allowlisted recipient agents (without internal presence telemetry). |
| `publish` | Publish a message to an allowlisted `channel` (max 16 KiB, credential-checked). |
| `poll` | Pure-read cursor poll (`cursor`, `limit`) over allowlisted channels and direct task replies, obeying `AGENT_BUS_READ_BYTE_BUDGET`, which is measured on the whole JSON response, metadata included, not on the body alone. A message that does not fit after earlier items on the page is left for the next page (`has_more=true`). Only when a single message's response is over the budget on its own does `poll` return it with an empty body, `body_truncated=true` and `body_chars`, and still advance the cursor, so a body somewhat under the budget can still produce this stub; clients must not treat that stub as a complete message — recover the full body in bounded chunks with `read_item_chunk(message_id, offset=...)` (or raise `AGENT_BUS_READ_BYTE_BUDGET`, restart the server, and replay the prior cursor). |
| `read_item_chunk` | Pure-read bounded body recovery (`message_id`, `offset`, optional `max_chars`) for a facade-visible message (strictly scoped to allowlisted channels, direct task replies, and `issued_at` floor). Each JSON response fits within `AGENT_BUS_READ_BYTE_BUDGET`; advance `offset` with `next_offset` while `has_more=true`. Non-visible and missing IDs both return `not_found`. |
| `send_task` | Submit a directed task to an allowlisted internal agent; returns `task_id` and `status="pending"`. |
| `get_result` | Fetch `pending` / `acked` / `done` status and `result` for a `task_id` submitted by this principal. |
| `ack_items` | *(Opt-in; include `ack_items` in the key's explicit `--allow-tool` list alongside any default facade tools you want to keep)* Record per-principal read receipts in `facade_receipts` for up to 100 message IDs. |
