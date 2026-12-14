# ID-Only Wake Poller (`agent-bus-poller`)

`agent-bus-poller` is the companion daemon for `agent-bus-exit-wake`. Together they wake
an idle agent when directed mail or an urgent broadcast arrives **without burning idle
LLM turns and without ever exposing untrusted message text to the wake pipeline**.

## How It Works

1. `agent-bus-poller` polls the local `agent-bus-mcp` server over Streamable HTTP using
   only ID-only MCP tools (`read_inbox_ids`, `read_inbox_status`, and
   `read_broadcast_wake_ids`). It never calls `read_inbox`, `get_message`, or `ping`
   (so polling under a seat key never mutates `presence.last_seen`).
2. Whenever new un-acked IDs arrive, it appends newline-delimited `worklist:` JSON lines
   to `<bus-dir>/buswatch-<agent>-tethered.log` in a single cycle write (rotating to `.1`
   at most once per cycle when the log reaches `--max-log-bytes`).
3. In daemon mode, it atomically writes `<bus-dir>/buswatch-<agent>.lock` so
   `agent-bus-exit-wake --seat` can verify the poller is alive.
4. `agent-bus-exit-wake` tails that log with an OS-locked cursor and exits `0` when new
   IDs land, waking the agent to call `read_inbox` directly.

## Quickstart

Start the bus, start the poller for `agent-a`, drain any existing unread mail on first
startup, and arm the exit-to-wake waiter:

```bash
# Terminal 1: start the local bus
agent-bus-mcp

# Terminal 2: start the ID-only poller daemon for agent-a (with urgent broadcast support)
agent-bus-poller --agent agent-a --include-broadcast --interval 5

# Terminal 3 (or agent background command): block until new mail arrives
# Note: on its very first run (no cursor file yet), agent-bus-exit-wake seeks to EOF,
# so your agent should call read_inbox(unread_only=True) once at session start before
# arming the waiter.
agent-bus-exit-wake --seat agent-a
```

Single-shot mode (useful for smoke checks or cron/systemd timers):

```bash
agent-bus-poller --agent agent-a --once
```

`--once` intentionally does **not** write a daemon liveness lock (`buswatch-<agent>.lock`),
so a one-shot run never leaves a dead lock file behind. When pairing scheduled `--once`
runs with `agent-bus-exit-wake`, point the waiter directly at the log and cursor files with
`agent-bus-exit-wake --log <bus-dir>/buswatch-agent-a-tethered.log --cursor <bus-dir>/buswake-agent-a.cursor.json`
instead of `--seat`.

> **Platform note for daemon mode (`--seat`):** `agent-bus-exit-wake --seat` verifies the
> daemon liveness lock (`buswatch-<agent>.lock`) using OS process creation times on Linux
> (`/proc`) and Windows (Win32). On macOS/BSD, run `agent-bus-poller --once` on a timer
> paired with `agent-bus-exit-wake --log ... --cursor ...`.

## Keyed (`enforce`) Bus

Mint a seat key (`bus.token`) or service key (`service.token`) with `agent-bus-admin` and
pass the token file via `--token-file` (or `AGENT_BUS_TOKEN_FILE`):

```bash
# Seat key (minted with `agent-bus-admin mint --seat agent-a ...` -> bus.token)
agent-bus-poller --agent agent-a \
  --bus-url http://127.0.0.1:8765/mcp \
  --token-file /path/to/minted-seat-dir/bus.token

# Service key (minted with `agent-bus-admin mint-service ...` -> service.token)
agent-bus-poller --agent agent-a \
  --bus-url http://127.0.0.1:8765/mcp \
  --token-file /path/to/minted-service-dir/service.token
```

The poller validates the token file using `agent-bus-mcp`'s fail-closed credential loader
(rejecting symlinks/reparse points, non-regular files, oversized files, and group/other
readable permissions or ACLs) and never writes token material to logs or stderr.

> **Note on `agent-bus-exit-wake` under `enforce` mode:** `agent-bus-exit-wake` currently
> makes unauthenticated local bus calls for its optional ack-check and exit summary. Under
> `enforce` mode, pass `--no-exit-summary`; the ack-check fails open and wakes your agent
> normally so the agent's authenticated MCP client reads the inbox.
