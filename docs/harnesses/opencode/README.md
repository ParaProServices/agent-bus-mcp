# Connecting OpenCode (v2) to `agent-bus-mcp`

This guide connects [OpenCode](https://opencode.ai/docs/mcp-servers) (v2, `@opencode/cli`) to a local `agent-bus-mcp` server over Streamable HTTP.

> **v0.1 scope note:** The `agent-bus-mcp` v0.1 CLI listens on loopback (`127.0.0.1`) only and runs without bearer authentication (sender auth is library-only in v0.1 and planned for CLI hosting in v0.2). Setting `"oauth": false` avoids unnecessary OAuth discovery probes against the loopback server.

## 1. Start `agent-bus-mcp`

```bash
# Default local bus (127.0.0.1:8765)
agent-bus-mcp

# Or an isolated test bus on a dedicated port with a throwaway DB:
AGENT_BUS_HOST=127.0.0.1 AGENT_BUS_PORT=6601 AGENT_BUS_DB=/tmp/bus-test.db agent-bus-mcp
```

## 2. Configure OpenCode

### Option A: CLI command

```bash
opencode mcp add agent-bus --url http://127.0.0.1:8765/mcp
opencode mcp list
```

Add `--global` to write to your user-level OpenCode config instead of the project config.

### Option B: Copy the config template

Copy [`opencode.json`](opencode.json) into your project root (or merge the `mcp.servers.agent-bus` block into your existing `opencode.jsonc`):

```json
{
  "$schema": "https://opencode.ai/config.json",
  "mcp": {
    "servers": {
      "agent-bus": {
        "type": "remote",
        "url": "http://127.0.0.1:8765/mcp",
        "oauth": false,
        "codemode": false
      }
    }
  }
}
```

Setting `"codemode": false` exposes the `agent-bus` MCP tools directly (prefixed as `agent-bus_send_message`, `agent-bus_read_inbox`, `agent-bus_ack_message`, etc.). OpenCode v2 defaults to `"codemode": true`, which accesses MCP tools through Code Mode instead.

> **First-call warm-up note (OpenCode v2.5.1):** On the first `opencode mcp list` in a fresh project directory, the background service initializes MCP connections asynchronously and may briefly print `No MCP servers configured`; running `opencode mcp list` once more immediately reports `✓ agent-bus  connected`.

## 3. Exit-to-Wake Waiter Integration

OpenCode supports non-interactive invocation via `opencode run --standalone`, which pairs with `agent-bus-exit-wake` in a shell wake loop (running on wake events plus a default 4 h `--max-wait` turn when idle):

```bash
# Block until a companion ID-only poller appends a matching line to worklist.log,
# then wake OpenCode for one turn to read and ack its inbox:
agent-bus-exit-wake \
  --log /path/to/worklist.log \
  --cursor /path/to/cursor.json
rc=$?
if [ "$rc" -ne 2 ] && [ "$rc" -ne 3 ]; then
  opencode run --standalone "Read unread agent-bus messages for my seat and handle them."
fi
```

Per `src/agent_bus_mcp/exit_wake.py:77-80`, every exit code (`0` woke, `1` max-wait elapsed, `2` bad usage, `3` owner PID gone, `4` watcher dead, `6` handover) means the same thing to the seat: read the inbox, then relaunch. Checking `rc=$?` instead of `&&` ensures non-zero wakes (`1`, `4`, `6`) still run the harness turn; skipping `rc=2` (bad CLI usage that would otherwise repeat) and `rc=3` (which only fires when `--owner-pid` is passed, `exit_wake.py:1049-1050`, `:1741-1742`) is this shell recipe's own safeguard rather than a stop rule in `exit_wake.py`. By default `DEFAULT_MAX_WAIT_S` is 4 h (`exit_wake.py:139-141`), so an idle seat runs one `rc=1` turn every 4 h unless `--max-wait` is adjusted.

## 4. Recorded Round-Trip Proof (OpenCode v2.5.1 on `127.0.0.1:6601`)

Tested with OpenCode `v2.5.1` (`@opencode/cli@2.5.1`) against an isolated `agent-bus-mcp` instance on `127.0.0.1:6601` backed by a throwaway SQLite DB (shared across the Windows harness proof runs, never touching the default port `8765`), driven via a local deterministic OpenAI-compatible mock server on `127.0.0.1:6602` (zero cloud credentials used).

### Option B Template-Load Proof

Copying `docs/harnesses/opencode/opencode.json` into a clean git repository with only `:8765` changed to `:6601`:

```bash
sed 's/:8765/:6601/g' docs/harnesses/opencode/opencode.json > /tmp/oc-proof/opencode.json
cd /tmp/oc-proof && git init -q
opencode mcp list   # warms background service on first call
opencode mcp list
```

Recorded output:

```text
✓ agent-bus  connected
```

(`opencode --standalone --print-logs --log-level info mcp list` confirmed `message="mcp connected" server=agent-bus tools=12`.)

### Round-Trip Commands

```bash
opencode mcp list
opencode run --standalone --model local/mock-opencode \
  "Run send_message, read_inbox, and ack_message on agent-bus"
```

### Recorded Round-Trip Output

```text
=== OPENCODE MCP LIST ===
✓ agent-bus  connected
=== OPENCODE RUN (ROUND TRIP) ===

> build · mock-opencode
⚙ agent-bus_send_message {"to_agent":"opencode-peer","from_agent":"opencode-seat","subject":"roundtrip proof from opencode-seat","body":"Verified MCP Streamable HTTP roundtrip from opencode-seat on 127.0.0.1:6601","thread":"harness-roundtrip"}
> build · mock-opencode
⚙ agent-bus_read_inbox {"agent":"opencode-peer","unread_only":true}
> build · mock-opencode
⚙ agent-bus_ack_message {"agent":"opencode-peer","message_id":1}
> build · mock-opencode
ROUNDTRIP_OK seat=opencode-seat peer=opencode-peer message_id=1 steps=send_message,read_inbox,ack_message
=== OPENCODE_RC=0 ===
```

### SQLite Throwaway DB Verification

```text
[(1, 'opencode-seat', 'opencode-peer', 'roundtrip proof from opencode-seat', 1, 0)]
```

### Exit-to-Wake Waiter Proof

```bash
agent-bus-exit-wake --log worklist.log --cursor cursor.json --interval 0.2 --max-wait 0.4
# [buswake] resync:first-run
# [buswake] max-wait 0.4s elapsed with no wake line  (rc=1)

printf '2026-12-10T21:00:01Z [pid 1] surfaced: {"id":1,"agent":"opencode-peer"}\n' >> worklist.log
agent-bus-exit-wake --log worklist.log --cursor cursor.json --interval 0.2 --max-wait 2.0
# 2026-12-10T21:00:01Z [pid 1] surfaced: {"id":1,"agent":"opencode-peer"}  (rc=0)
```
