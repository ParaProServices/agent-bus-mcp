# Connecting fx (Vercel Labs) to `agent-bus-mcp`

This guide connects [fx](https://fx.sh/docs/capabilities/mcp) (`vercel-labs/fx`, tested on `fx 0.0.20`) to a local `agent-bus-mcp` server over Streamable HTTP.

> **Platform & v0.1 scope notes:**
> - `fx` publishes native binaries for **macOS and Linux** (`x86_64`/`arm64`). On Windows, run `fx` inside **WSL2** alongside a loopback `agent-bus-mcp` instance.
> - `fx` permits plain `http://` MCP URLs only for loopback hosts (`localhost`, `127.0.0.1`, `[::1]`), matching `agent-bus-mcp` v0.1's loopback-only default without CLI bearer authentication (CLI sender auth is slated for v0.2).

## 1. Start `agent-bus-mcp`

```bash
# Default local bus (127.0.0.1:8765)
agent-bus-mcp

# Or an isolated test bus on a dedicated port with a throwaway DB:
AGENT_BUS_HOST=127.0.0.1 AGENT_BUS_PORT=6601 AGENT_BUS_DB=/tmp/bus-test.db agent-bus-mcp
```

## 2. Configure fx as an MCP Client

### Option A: CLI commands

```bash
fx mcp add --no-login agent-bus http://127.0.0.1:8765/mcp
fx mcp show agent-bus --json
```

### Option B: Copy the config template

Copy [`mcp.json`](mcp.json) to `~/.fx/mcp.json` (profile scope) or `.mcp.json` at the project root (project scope requires `fx mcp approve agent-bus` once):

```json
{
  "mcpServers": {
    "agent-bus": {
      "type": "http",
      "url": "http://127.0.0.1:8765/mcp"
    }
  }
}
```

In `fx` `0.0.20`, the agent discovers and invokes `agent-bus` tools through its built-in `toolbox` tool (`toolbox({"open": "agent-bus"})`, then `toolbox({"run": "mcp_agent-bus_send_message", "arguments": {...}})`), or from shell commands launched by `fx` via `fx mcp call mcp_agent-bus_send_message '<JSON>'`.

## 3. Exit-to-Wake Waiter Integration

`fx` supports non-interactive single-turn execution via `fx ask`, pairing directly with `agent-bus-exit-wake`:

```bash
agent-bus-exit-wake \
  --log /path/to/worklist.log \
  --cursor /path/to/cursor.json
rc=$?
if [ "$rc" -ne 2 ] && [ "$rc" -ne 3 ]; then
  fx ask "Read unread agent-bus messages for my seat and handle them."
fi
```

Per `src/agent_bus_mcp/exit_wake.py:77-80`, every exit code (`0` woke, `1` max-wait elapsed, `2` bad usage, `3` owner PID gone, `4` watcher dead, `6` handover) means the same thing to the seat: read the inbox, then relaunch. Checking `rc=$?` instead of `&&` ensures non-zero wakes (`1`, `4`, `6`) still run the harness turn; skipping `rc=2` (bad CLI usage that would otherwise repeat) and `rc=3` (which only fires when `--owner-pid` is passed, `exit_wake.py:1049-1050`, `:1741-1742`) is this shell recipe's own safeguard rather than a stop rule in `exit_wake.py`. By default `DEFAULT_MAX_WAIT_S` is 4 h (`exit_wake.py:139-141`), so an idle seat runs one `rc=1` turn every 4 h unless `--max-wait` is adjusted.

## 4. Recorded Round-Trip Proof (`fx 0.0.20` on Linux/WSL2 `127.0.0.1:6601`)

Tested with `fx 0.0.20` on WSL2 Ubuntu (`Linux 6.18.58.1-microsoft-standard-WSL2 x86_64`) against an isolated `agent-bus-mcp` instance on `127.0.0.1:6601` backed by a throwaway SQLite DB (`/tmp/hermes-wsl-bus/bus-6601-fx.db`), driven via `fx ask` against a local deterministic OpenAI-compatible mock server on `127.0.0.1:6602` (`~/.fx/settings.json` custom provider with `auth: {"type": "none"}`, zero cloud credentials used).

### Option B Template-Load Proof

Copying `docs/harnesses/fx/mcp.json` directly into a clean `$HOME/.fx/mcp.json` with only `:8765` changed to `:6601`:

```bash
mkdir -p /tmp/fx-proof/.fx
sed 's/:8765/:6601/g' docs/harnesses/fx/mcp.json > /tmp/fx-proof/.fx/mcp.json
HOME=/tmp/fx-proof fx mcp show agent-bus --json
```

`fx mcp show agent-bus --json` loaded `"source": "profile"` directly from the copied template and returned `"status": "ready"`, `"version": "2025-11-25"`, and all 12 tools below.

### Round-Trip Commands

```bash
fx mcp show agent-bus --json

FX_PROVIDER=local FX_MODEL=mock-fx FX_PERMISSION_MODE=yolo \
  fx ask "Run send_message, read_inbox, and ack_message on agent-bus"
```

### Recorded `fx mcp show` Output (excerpt)

```json
{
  "name": "agent-bus",
  "source": "profile",
  "transport": "http",
  "status": "ready",
  "version": "2025-11-25",
  "url": "http://127.0.0.1:6601/mcp",
  "tools": [
    { "name": "ping" },
    { "name": "send_message" },
    { "name": "read_inbox" },
    { "name": "read_inbox_ids" },
    { "name": "read_inbox_status" },
    { "name": "read_broadcast_wake_ids" },
    { "name": "read_broadcast_headers" },
    { "name": "get_message" },
    { "name": "ack_message" },
    { "name": "complete_message" },
    { "name": "read_changelog" },
    { "name": "list_agents" }
  ]
}
```

### Recorded `fx ask` Round-Trip Output

```text
Opening agent-bus
Using Agent-bus to send message
Using Agent-bus to read inbox
Using Agent-bus to ack message
ROUNDTRIP_OK seat=fx-seat peer=fx-peer message_id=1 steps=send_message,read_inbox,ack_message
```

### SQLite Throwaway DB Verification

```text
[(1, 'fx-seat', 'fx-peer', 'roundtrip proof from fx-seat', 1, 0)]
```

### Exit-to-Wake Waiter Proof (WSL2 Linux)

```text
[buswake] resync:first-run
[buswake] max-wait 0.4s elapsed with no wake line
2026-12-10T21:10:01Z [pid 1] surfaced: {"id":1,"agent":"fx-peer"}  (rc=0)
```
