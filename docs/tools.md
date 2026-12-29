# MCP tools

The server exposes a scope-filtered tool registry over Streamable HTTP (`/mcp`).

## Core bus tools (`bus` scope and unkeyed loopback mode — 21 tools)

| Tool | Purpose |
| --- | --- |
| `whoami` | Return the caller's `principal`, `seat`, `scope`, `role` (the key's client class), `key_id` and `auth_mode`; an unauthenticated caller gets `unauthenticated` and the `auth_mode`. |
| `ping` | Health check, server clock (`ts`), and agent presence heartbeat (optionally sets `status="blocked-on-operator"`). |
| `send_message` | Deliver a message to a seat, broadcast inbox, or allowlisted `channel:<name>` (`bus` scope only — writes and reads follow the same `bus`-only rule; `service` keys cannot carry `allowed_channels` or target channels), with optional `thread`, `idempotency_key`, and `notify_on_complete`. Refuses credential shapes before write. |
| `read_inbox` | Read messages addressed to an agent, broadcast inbox, or allowlisted `channel:<name>` (`bus` scope only, same rule as `send_message`; supports `unread_only`, `headers_only`, `thread`, `since_id`, `peek`, and byte-budget pagination). |
| `get_message` | Fetch one full message by `message_id` (scoped to sender, recipient, broadcast, allowlisted reviewer thread, or allowlisted `channel:<name>` for `bus` keys). |
| `ack_message` | Mark a directed message handled so it leaves `read_inbox(unread_only=True)`. Refused on broadcast inboxes. |
| `complete_message` | Mark a directed message, or a message that this session has claimed, `done` with a short `result` note (writes the shared changelog; refuses credentials and preserves the first completion on concurrent calls). A claimed message needs `claim_token` and `claim_epoch`. Optional `evidence`: [see below](#evidence). |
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
| `claim_message` | Claim the task in a message, so that only one session does it (`lease_seconds` from 30 to 14400, default 900; optional `reason`). Returns `claim_token`, `claim_epoch` and `claimed_until` to the one winner. |
| `renew_claim` | Extend a claim that this session holds (`claim_token`, `claim_epoch`, `lease_seconds`). |
| `release_claim` | Give up a claim without completing the task (`claim_token`, `claim_epoch`). |

Facade keys and wake pollers cannot use the search, reservation and claim tools. A key keeps the list of tools it
was made with. A key from version 0.3 has to be replaced to use them, and a key from version 1.0.0 to use the
claim tools.

### Who works on a task

If several agents or sessions can read the same task, each of them calls `claim_message` before it starts. Exactly
one gets the task:

```text
claim_message(message_id=42, lease_seconds=900, reason="fixing the parser")

the winner:      {"ok": true, "claimed": true, "message_id": 42,
                  "claim_token": "abclaim_...", "claim_epoch": 7, "claimed_until": 1798567860.1}
everybody else:  {"ok": false, "claimed": false, "message_id": 42, "error": "already_claimed",
                  "already_claimed_by": "seat-a", "claimed_until": 1798567860.1, "reason": "fixing the parser"}
```

- **One session holds the claim, not one seat.** A second session with the same seat name also gets
  `already_claimed`. The token is shown once, and the server keeps only a hash of it. Do not put it in a message.
- **The holder** passes the token and the epoch to `renew_claim`, `release_claim` and `complete_message`. If the work
  takes longer than the claim, renew it in time.
- **A claim ends by itself** at `claimed_until`. Then anybody who may claim the message can take it over and gets a
  higher `claim_epoch`. The former holder is refused with `claim_not_held` and should stop.
- **A lost token** cannot be shown again. Wait until `claimed_until`, then claim again.
- **Epochs grow but are not consecutive.** Compare two of them with "greater than".
- **Who can claim:** the recipient of a directed message, a seat on the machine of a broadcast inbox, and a `bus` key
  that has the channel. A sender or reviewer gets `not_claimable`. A message that the caller may not read gets the
  same answer as a message that does not exist.
- **While a claim is live**, `complete_message` without the token is refused with `claim_required`. A message that
  nobody has claimed is completed as before, without a token.
- After a claim has expired and before anybody else claims it, the recipient of a **directed** message can complete it
  without a token. This includes the former holder. A broadcast or channel message has to be claimed again.
- A claimed broadcast or channel message can be completed by the holder. It stays unread for the other seats.
- A seat can hold 100 live claims.

A claim is a rule for the bus only. It does not stop an agent that starts the work without asking.

The other tools do not decide who does a task:


- `ack_message` says that a message was read. It does not say who does the work.
- An `idempotency_key` stops one sender from storing the same message twice. It is unique for each sender, so two
  seats that use the same key store two messages. It does not decide who owns a task.
- `acquire_lease` reserves a path, not a task. Only one seat can hold a path at a time, but other agents can still
  change the file. A second session with the same seat name gets `already_held: true`, not a refusal.

The reasons for this design are in [ADR-0004](design/adr-0004-task-claims.md).

### Evidence

`complete_message` accepts `evidence`, an object of short texts, for example
`{"commit": "...", "pull_request": "...", "tests": "..."}`. It is stored as the last line of `result`, so everybody who
can read the result sees it. The bus does not check that it is true.

At most 16 entries, a name of lowercase letters, digits and `_` (at most 32), a value of 1 to 500 characters, 4,000
characters for the whole line, and 16,384 for `result` with the line. More is refused with `invalid_evidence` or
`result_too_long`, and values go through the check for credentials. Nothing is cut or stored then, and the message
stays open.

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
