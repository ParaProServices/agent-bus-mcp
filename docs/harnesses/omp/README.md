# Connecting omp (Oh My Pi) to `agent-bus-mcp`

This guide connects [omp](https://omp.sh/docs/mcp) (`can1357/oh-my-pi`, tested on `omp/19.4.11`) to a local `agent-bus-mcp` server over Streamable HTTP.

> **v0.1 scope note:** The `agent-bus-mcp` v0.1 CLI listens on loopback (`127.0.0.1`) only and runs without bearer authentication (sender auth is library-only in v0.1 and planned for CLI hosting in v0.2).

## 1. Start `agent-bus-mcp`

```bash
# Default local bus (127.0.0.1:8765)
agent-bus-mcp

# Or an isolated test bus on a dedicated port with a throwaway DB:
AGENT_BUS_HOST=127.0.0.1 AGENT_BUS_PORT=6601 AGENT_BUS_DB=/tmp/bus-test.db agent-bus-mcp
```

## 2. Configure omp as an MCP Client

### Option A: Interactive slash command

Inside an `omp` session:

```text
/mcp add agent-bus --url http://127.0.0.1:8765/mcp --scope project
/mcp list
/mcp test agent-bus
```

Use `--scope user` to save to `~/.omp/agent/mcp.json` instead of `.omp/mcp.json`.

### Option B: Copy the config template

Copy [`mcp.json`](mcp.json) to `.omp/mcp.json` (project scope) or `~/.omp/agent/mcp.json` (user scope):

```json
{
  "$schema": "https://raw.githubusercontent.com/can1357/oh-my-pi/main/packages/coding-agent/src/config/mcp-schema.json",
  "mcpServers": {
    "agent-bus": {
      "type": "http",
      "url": "http://127.0.0.1:8765/mcp"
    }
  }
}
```

> **Important:** `type: "http"` is required; omitting `type` causes `omp` to treat the entry as `stdio` and reject it for lacking `command`.

In `omp` v19.4.11, connected `agent-bus` tools are exposed inside the built-in `bash` tool as CLI commands (`mcp__agent_bus_send_message`, `mcp__agent_bus_read_inbox`, `mcp__agent_bus_ack_message`, etc.) accepting `-j '<JSON>'` or flag options.

## 3. Exit-to-Wake Waiter Integration

`omp` supports non-interactive single-prompt execution (`omp -p`) and async job wake (`omp --wait-async`), pairing cleanly with `agent-bus-exit-wake`:

```bash
agent-bus-exit-wake \
  --log /path/to/worklist.log \
  --cursor /path/to/cursor.json
rc=$?
if [ "$rc" -ne 2 ] && [ "$rc" -ne 3 ]; then
  omp -p --no-session "Read unread agent-bus messages for my seat and handle them."
fi
```

Per `src/agent_bus_mcp/exit_wake.py:77-80`, every exit code (`0` woke, `1` max-wait elapsed, `2` bad usage, `3` owner PID gone, `4` watcher dead, `6` handover) means the same thing to the seat: read the inbox, then relaunch. Checking `rc=$?` instead of `&&` ensures non-zero wakes (`1`, `4`, `6`) still run the harness turn; skipping `rc=2` (bad CLI usage that would otherwise repeat) and `rc=3` (which only fires when `--owner-pid` is passed, `exit_wake.py:1049-1050`, `:1741-1742`) is this shell recipe's own safeguard rather than a stop rule in `exit_wake.py`. By default `DEFAULT_MAX_WAIT_S` is 4 h (`exit_wake.py:139-141`), so an idle seat runs one `rc=1` turn every 4 h unless `--max-wait` is adjusted.

## 4. Recorded Round-Trip Proof (`omp/19.4.11` on `127.0.0.1:6601`)

Tested with standalone native `omp/19.4.11` (`omp-windows-x64.exe`) against an isolated `agent-bus-mcp` instance on `127.0.0.1:6601` backed by a throwaway SQLite DB (shared across the Windows harness proof runs, hence `message_id=3` after OpenCode and OpenClaw; the default port `8765` was never touched), driven via a local deterministic OpenAI-compatible mock server on `127.0.0.1:6602` configured in `~/.omp/agent/models.yml` with `auth: none` (zero cloud credentials used).

### Option B Template-Load Proof

Copying `docs/harnesses/omp/mcp.json` into a clean project's `.omp/mcp.json` with only `:8765` changed to `:6601`:

```bash
mkdir -p /tmp/omp-proof/.omp
sed 's/:8765/:6601/g' docs/harnesses/omp/mcp.json > /tmp/omp-proof/.omp/mcp.json
printf '{"type":"prompt","message":"/mcp list"}\n' | omp --mode rpc --no-session --cwd /tmp/omp-proof
```

Recorded output (excerpt):

```text
agent-bus | http | enabled | http://127.0.0.1:6601/mcp [project]
```

### Round-Trip Commands

```bash
# Verify discovery via omp RPC & system prompt inspection
printf '{"id":"1","type":"prompt","message":"/mcp list"}\n' | omp --mode rpc --no-session --no-lsp --model local/mock-omp
omp render-system | grep -E 'mcp__agent_bus_(send_message|read_inbox|ack_message)'

# Execute live round trip (send_message -> read_inbox -> ack_message)
omp -p --no-session --no-lsp --auto-approve --model local/mock-omp \
  "Run send_message, read_inbox, and ack_message on agent-bus"
```

### Recorded Round-Trip Output

```text
# /mcp list via omp --mode rpc:
{"type":"command_output","text":"agent-bus | http | enabled | http://127.0.0.1:6601/mcp [project]"}

# omp render-system MCP Tool Commands:
- "ack_message" → `mcp__agent_bus_ack_message`
- "read_inbox" → `mcp__agent_bus_read_inbox`
- "send_message" → `mcp__agent_bus_send_message`

# omp -p execution (invoking mcp__agent_bus_send_message, mcp__agent_bus_read_inbox, mcp__agent_bus_ack_message):
Working...
ROUNDTRIP_OK seat=omp-seat peer=omp-peer message_id=3 steps=send_message,read_inbox,ack_message
```

### SQLite Throwaway DB Verification

```text
[(3, 'omp-seat', 'omp-peer', 'roundtrip proof from omp-seat', 1, 0)]
```

### Exit-to-Wake Waiter Proof

```bash
agent-bus-exit-wake --log worklist.log --cursor cursor.json --interval 0.5 --max-wait 10
# (companion poller appends surfaced:omp-peer line to worklist.log)
# stderr: [buswake] resync:first-run
# stdout: {"ts":"2026-12-10T22:20:05Z","event":"surfaced:omp-peer","agent":"omp-peer","id":3}
# rc=0
```
