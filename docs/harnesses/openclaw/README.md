# Connecting OpenClaw to `agent-bus-mcp`

This guide connects [OpenClaw](https://docs.openclaw.ai/tools/mcp) (`openclaw` CLI / Gateway, tested on `2026.12.7`) to a local `agent-bus-mcp` server over Streamable HTTP.

> **v0.1 scope note:** The `agent-bus-mcp` v0.1 CLI listens on loopback (`127.0.0.1`) only and runs without bearer authentication (sender auth is library-only in v0.1 and planned for CLI hosting in v0.2).

## 1. Start `agent-bus-mcp`

```bash
# Default local bus (127.0.0.1:8765)
agent-bus-mcp

# Or an isolated test bus on a dedicated port with a throwaway DB:
AGENT_BUS_HOST=127.0.0.1 AGENT_BUS_PORT=6601 AGENT_BUS_DB=/tmp/bus-test.db agent-bus-mcp
```

## 2. Configure OpenClaw as an MCP Client

### Option A: CLI commands (recommended)

```bash
openclaw mcp add agent-bus \
  --url http://127.0.0.1:8765/mcp \
  --transport streamable-http

openclaw mcp probe agent-bus --json
```

### Option B: Merge the config template

Merge [`openclaw.json`](openclaw.json) into your OpenClaw configuration (`OPENCLAW_CONFIG_PATH` or `~/.openclaw/openclaw.json`):

```json
{
  "mcp": {
    "servers": {
      "agent-bus": {
        "url": "http://127.0.0.1:8765/mcp",
        "transport": "streamable-http",
        "enabled": true
      }
    }
  }
}
```

OpenClaw registers `agent-bus` tools as `agent-bus__send_message`, `agent-bus__read_inbox`, `agent-bus__ack_message`, etc. By default in OpenClaw `2026.12.7`, MCP tools are deferred behind `tool_search` / `tool_describe` / `dispatch_action` (`id: "agent-bus__<tool>"`, `args: {...}`).

## 3. Exit-to-Wake Waiter Integration

OpenClaw supports single-turn headless invocation via `openclaw agent --local` (or against a running Gateway via `openclaw agent`), which pairs directly with `agent-bus-exit-wake`:

```bash
agent-bus-exit-wake \
  --log /path/to/worklist.log \
  --cursor /path/to/cursor.json
rc=$?
if [ "$rc" -ne 2 ] && [ "$rc" -ne 3 ]; then
  openclaw agent --local --session-id bus-wake \
    --message "Read unread agent-bus messages for my seat and handle them."
fi
```

Per `src/agent_bus_mcp/exit_wake.py:77-80`, every exit code (`0` woke, `1` max-wait elapsed, `2` bad usage, `3` owner PID gone, `4` watcher dead, `6` handover) means the same thing to the seat: read the inbox, then relaunch. Checking `rc=$?` instead of `&&` ensures non-zero wakes (`1`, `4`, `6`) still run the harness turn; skipping `rc=2` (bad CLI usage that would otherwise repeat) and `rc=3` (which only fires when `--owner-pid` is passed, `exit_wake.py:1049-1050`, `:1741-1742`) is this shell recipe's own safeguard rather than a stop rule in `exit_wake.py`. By default `DEFAULT_MAX_WAIT_S` is 4 h (`exit_wake.py:139-141`), so an idle seat runs one `rc=1` turn every 4 h unless `--max-wait` is adjusted.

## 4. Recorded Round-Trip Proof (OpenClaw `2026.12.7` on `127.0.0.1:6601`)

Tested with OpenClaw `2026.12.7 (717efdc)` against an isolated `agent-bus-mcp` instance on `127.0.0.1:6601` backed by a throwaway SQLite DB (shared across the Windows harness proof runs, hence `message_id=2` after OpenCode's `message_id=1`; the default port `8765` was never touched), driven via a local deterministic OpenAI-compatible mock server on `127.0.0.1:6602` with `auth: "none"` (zero cloud credentials used).

### Option B Template-Load Proof

Copying `docs/harnesses/openclaw/openclaw.json` into an isolated config directory with only `:8765` changed to `:6601`:

```bash
sed 's/:8765/:6601/g' docs/harnesses/openclaw/openclaw.json > /tmp/openclaw-proof/openclaw.json
OPENCLAW_CONFIG_PATH=/tmp/openclaw-proof/openclaw.json OPENCLAW_STATE_DIR=/tmp/openclaw-proof/state \
  openclaw mcp list
OPENCLAW_CONFIG_PATH=/tmp/openclaw-proof/openclaw.json OPENCLAW_STATE_DIR=/tmp/openclaw-proof/state \
  openclaw mcp probe agent-bus --json
```

`openclaw mcp list` returned `- agent-bus` and `openclaw mcp probe agent-bus --json` returned the 12-tool payload below with `"diagnostics": []`.

### Round-Trip Commands

```bash
OPENCLAW_STATE_DIR=/path/to/state OPENCLAW_CONFIG_PATH=/path/to/openclaw.json \
  openclaw mcp probe agent-bus --json

OPENCLAW_STATE_DIR=/path/to/state OPENCLAW_CONFIG_PATH=/path/to/openclaw.json \
  openclaw agent --local --session-id proof-openclaw-4 \
    --message "Run send_message, read_inbox, and ack_message on agent-bus" --json
```

### Recorded Probe Output

`servers.agent-bus.tools` reports `12` (the 12 MCP tools exposed by `agent-bus-mcp`), while the top-level `tools` array lists 16 action names because OpenClaw adds 4 built-in wrapper actions (`prompts_get`, `prompts_list`, `resources_list`, `resources_read`) whenever `"prompts": true` and `"resources": true`.

```json
{
  "servers": {
    "agent-bus": {
      "launch": "http://127.0.0.1:6601/mcp",
      "tools": 12,
      "codexApprovalMode": "auto",
      "requestTimeoutMs": 60000,
      "resources": true,
      "prompts": true
    }
  },
  "tools": [
    "agent-bus__ack_message",
    "agent-bus__complete_message",
    "agent-bus__get_message",
    "agent-bus__list_agents",
    "agent-bus__ping",
    "agent-bus__prompts_get",
    "agent-bus__prompts_list",
    "agent-bus__read_broadcast_headers",
    "agent-bus__read_broadcast_wake_ids",
    "agent-bus__read_changelog",
    "agent-bus__read_inbox",
    "agent-bus__read_inbox_ids",
    "agent-bus__read_inbox_status",
    "agent-bus__resources_list",
    "agent-bus__resources_read",
    "agent-bus__send_message"
  ],
  "diagnostics": []
}
```

### Recorded Agent Round-Trip Output

```json
{
  "payloads": [
    {
      "text": "ROUNDTRIP_OK seat=openclaw-seat peer=openclaw-peer message_id=2 steps=send_message,read_inbox,ack_message",
      "mediaUrl": null
    }
  ],
  "meta": {
    "durationMs": 1308,
    "agentMeta": {
      "sessionId": "proof-openclaw-4",
      "provider": "local",
      "model": "mock-openclaw",
      "agentHarnessId": "openclaw",
      "credentialSource": { "kind": "none" }
    }
  }
}
```

### SQLite Throwaway DB Verification

```text
[(2, 'openclaw-seat', 'openclaw-peer', 'roundtrip proof from openclaw-seat', 1, 0)]
```

### Exit-to-Wake Waiter Proof

```bash
agent-bus-exit-wake --log worklist.log --cursor cursor.json --interval 0.5 --max-wait 10
# (companion poller appends surfaced:openclaw-peer line to worklist.log)
# stderr: [buswake] resync:first-run
# stdout: {"ts":"2026-12-10T22:20:01Z","event":"surfaced:openclaw-peer","agent":"openclaw-peer","id":2}
# rc=0
```
