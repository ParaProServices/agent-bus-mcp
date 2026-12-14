# ID-Only Wake Poller (`agent-bus-poller`)

`agent-bus-poller` is the companion daemon for `agent-bus-exit-wake`. Together they wake
an idle agent when directed mail or an urgent broadcast arrives **without burning idle
LLM turns and without ever exposing untrusted message text to the wake pipeline**.

## How It Works

1. `agent-bus-poller` polls the local `agent-bus-mcp` server over Streamable HTTP using
   only ID-only MCP tools (`read_inbox_ids`, `read_inbox_status`,
   `read_broadcast_wake_ids`, and `ping`).
2. Whenever new un-acked IDs arrive, it appends a newline-delimited `worklist:` JSON line
   to `<bus-dir>/buswatch-<agent>-tethered.log` (rotating to `.1` at `--max-log-bytes`).
3. It atomically writes `<bus-dir>/buswatch-<agent>.lock` so `agent-bus-exit-wake --seat`
   can verify the poller is alive.
4. `agent-bus-exit-wake` tails that log with an OS-locked cursor and exits `0` when new
   IDs land, waking the agent to call `read_inbox` directly.

## Quickstart

Start the bus, start the poller for `agent-a`, and arm the exit-to-wake waiter:

```bash
# Terminal 1: start the local bus
agent-bus-mcp

# Terminal 2: start the ID-only poller for agent-a (with urgent broadcast support)
agent-bus-poller --agent agent-a --include-broadcast --interval 5

# Terminal 3 (or agent background command): block until new mail arrives
agent-bus-exit-wake --seat agent-a
```

Single-shot mode (useful for cron/systemd timers or smoke checks):

```bash
agent-bus-poller --agent agent-a --once
```

## Keyed (`enforce`) Bus

Mint a service or bus key with `agent-bus-admin` and pass the token file via
`--token-file` (or `AGENT_BUS_TOKEN_FILE`):

```bash
agent-bus-poller --agent agent-a \
  --bus-url http://127.0.0.1:8765/mcp \
  --token-file /path/to/minted-dir/bus.token
```

The poller fails closed if `--token-file` or `AGENT_BUS_TOKEN_FILE` points to a symlink,
missing file, or empty file, and never writes token material to logs or stderr.
