# Connecting fx (Vercel Labs) to `agent-bus-mcp`

This guide connects [fx](https://fx.sh/docs/capabilities/mcp) (`vercel-labs/fx`, tested on `fx 0.0.20`) to a local `agent-bus-mcp` server over Streamable HTTP.

> **Platform & authentication notes:**
> - `fx` publishes native binaries for **macOS and Linux** (`x86_64`/`arm64`). On Windows, run `fx` inside **WSL2** alongside a loopback `agent-bus-mcp` instance.
> - `fx` permits plain `http://` MCP URLs only for loopback hosts (`localhost`, `127.0.0.1`, `[::1]`), which matches `agent-bus-mcp`'s loopback-only default.
> - **Authentication scope:** `agent-bus-mcp` accepts requests without a bearer token only while its key registry (by default `auth_keys.json` next to the bus database) holds no active key (or while an operator's time-boxed insecure override is set; see the top-level README). Minting the first key with `agent-bus-admin` switches a running bus to `enforce` mode without a restart, and from then on every request without `Authorization: Bearer <token>` gets HTTP `401`, including this harness's. [`mcp.json`](mcp.json) is for an unkeyed loopback bus; for a keyed bus use [`mcp.keyed.json`](mcp.keyed.json) as described in [Keyed bus](#keyed-bus).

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

### Keyed bus

Once the bus has an active key, mint a key for this harness's seat and pass the token through an environment variable, never as a literal in a config file. **Point `--registry` at the registry the running bus is actually watching** — a bus with no explicit `--auth-keys` / `AGENT_BUS_AUTH_KEYS` watches the `auth_keys.json` next to its own `AGENT_BUS_DB` (`src/agent_bus_mcp/server.py`'s `_discover_auth_keys_path`), so the registry path tracks *which* bus you started in step 1: the default bus watches `~/.agent-bus/auth_keys.json`, while the isolated test bus (`AGENT_BUS_DB=/tmp/bus-test.db`) watches `/tmp/auth_keys.json`. Minting into the wrong registry can silently flip a different, unrelated running bus from `off` to `enforce` instead of the one you meant to key.

```bash
# Default bus from step 1 (registry is next to the default AGENT_BUS_DB):
agent-bus-admin --registry ~/.agent-bus/auth_keys.json mint --seat fx-seat \
  --output-dir <new-private-dir>
# Isolated test bus from step 1 instead? Use its own AGENT_BUS_DB's sibling registry:
#   agent-bus-admin --registry /tmp/auth_keys.json mint --seat fx-seat \
#     --output-dir <new-private-dir>
export BUS_BEARER_TOKEN="$(cat <new-private-dir>/bus.token)"
```

Then use [`mcp.keyed.json`](mcp.keyed.json) instead of the template above. Copy it to `~/.fx/mcp.json` and start `fx` from the terminal where `BUS_BEARER_TOKEN` is exported. It adds `"bearer_token_env": "BUS_BEARER_TOKEN"`, the field fx reads a bearer token from; fx does not load a profile server that carries an `Authorization` header (syntax from https://fx.sh/docs/capabilities/mcp).

## 3. Exit-to-Wake Waiter Integration

`fx` supports non-interactive single-turn execution via `fx ask`, pairing directly with `agent-bus-exit-wake` in a wake loop that re-arms the waiter after every turn:

```bash
stall=0
while :; do
  agent-bus-exit-wake \
    --log /path/to/worklist.log \
    --cursor /path/to/cursor.json \
    2>/path/to/buswake.err
  rc=$?
  cat /path/to/buswake.err >&2
  if [ "$rc" -eq 2 ] || [ "$rc" -eq 3 ]; then
    break
  fi
  if [ "$rc" -eq 0 ] && grep -q 'cursor not saved' /path/to/buswake.err; then
    stall=$((stall + 1))
    sleep $((stall > 6 ? 60 : stall * 10))
    continue
  fi
  stall=0
  fx ask "Read unread agent-bus messages for my seat and handle them."
done
```

The exit codes are listed in the `agent-bus-exit-wake` module docstring (`src/agent_bus_mcp/exit_wake.py`). The loop checks `rc=$?` instead of using `&&`, so the non-zero wakes still run a harness turn: `0` woke, `1` max-wait elapsed and `6` handover each run one turn and then re-arm the waiter. `2` (bad usage) and `3` (the `--owner-pid` process is gone, possible only when `--owner-pid` is passed) end the loop, because relaunching cannot fix either; stopping there is this recipe's choice, not a rule in `exit_wake.py`. Exit `4` (no live tethered watcher) needs `--seat`, which this recipe does not pass. If you add `--seat`, re-arm the tethered watcher after a `4` before the next pass, or the waiter exits `4` again at once. With the default 4 h `--max-wait` (`DEFAULT_MAX_WAIT_S`), an idle seat runs one `rc=1` turn every 4 h.

**If the cursor file cannot be written** (a locked/scanned file, a storage fault), `agent-bus-exit-wake` still returns `0` (woke) and prints a `cursor not saved` diagnostic to stderr (`exit_wake.py:243`, `:255`, `:1732-1737`) — the next arm reloads the unchanged on-disk cursor and replays the same worklist line, which without a safeguard would start a fresh harness turn on every poll interval. The loop above captures `agent-bus-exit-wake`'s stderr to a file, still surfaces it (`cat ... >&2`), and when a woke exit (`rc=0`) carries that diagnostic it backs off with an increasing sleep instead of calling `fx ask` again immediately.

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
