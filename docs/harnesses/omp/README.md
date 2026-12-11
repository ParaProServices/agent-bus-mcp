# Connecting omp (Oh My Pi) to `agent-bus-mcp`

This guide connects [omp](https://omp.sh/docs/mcp) (`can1357/oh-my-pi`, tested on `omp/19.4.11`) to a local `agent-bus-mcp` server over Streamable HTTP.

> **Authentication scope:** `agent-bus-mcp` accepts requests without a bearer token only while its key registry (by default `auth_keys.json` next to the bus database) holds no active key (or while an operator's time-boxed insecure override is set; see the top-level README). Minting the first key with `agent-bus-admin` switches a running bus to `enforce` mode without a restart, and from then on every request without `Authorization: Bearer <token>` gets HTTP `401`, including this harness's. [`mcp.json`](mcp.json) is for an unkeyed loopback bus; for a keyed bus use [`mcp.keyed.json`](mcp.keyed.json) as described in [Keyed bus](#keyed-bus).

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

### Keyed bus

Once the bus has an active key, mint a key for this harness's seat and pass the token through an environment variable, never as a literal in a config file. **Point `--registry` at the registry the running bus is actually watching** — a bus with no explicit `--auth-keys` / `AGENT_BUS_AUTH_KEYS` watches the `auth_keys.json` next to its own `AGENT_BUS_DB` (`src/agent_bus_mcp/server.py`'s `_discover_auth_keys_path`), so the registry path tracks *which* bus you started in step 1: the default bus watches `~/.agent-bus/auth_keys.json`, while the isolated test bus (`AGENT_BUS_DB=/tmp/bus-test.db`) watches `/tmp/auth_keys.json`. Minting into the wrong registry can silently flip a different, unrelated running bus from `off` to `enforce` instead of the one you meant to key.

```bash
# Default bus from step 1 (registry is next to the default AGENT_BUS_DB):
agent-bus-admin --registry ~/.agent-bus/auth_keys.json mint --seat omp-seat \
  --output-dir <new-private-dir>
# Isolated test bus from step 1 instead? Use its own AGENT_BUS_DB's sibling registry:
#   agent-bus-admin --registry /tmp/auth_keys.json mint --seat omp-seat \
#     --output-dir <new-private-dir>
export BUS_BEARER_TOKEN="$(cat <new-private-dir>/bus.token)"
```

Then use [`mcp.keyed.json`](mcp.keyed.json) instead of the template above. It adds `"headers": { "Authorization": "Bearer ${BUS_BEARER_TOKEN}" }`; omp replaces `${NAME}` anywhere in a server entry with that environment variable (syntax from https://omp.sh/docs/mcp).

## 3. Exit-to-Wake Waiter Integration

`omp` supports non-interactive single-prompt execution (`omp -p`) and async job wake (`omp --wait-async`), pairing cleanly with `agent-bus-exit-wake` in a wake loop that re-arms the waiter after every turn:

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
  omp -p --no-session "Read unread agent-bus messages for my seat and handle them."
done
```

The exit codes are listed in the `agent-bus-exit-wake` module docstring (`src/agent_bus_mcp/exit_wake.py`). The loop checks `rc=$?` instead of using `&&`, so the non-zero wakes still run a harness turn: `0` woke, `1` max-wait elapsed and `6` handover each run one turn and then re-arm the waiter. `2` (bad usage) and `3` (the `--owner-pid` process is gone, possible only when `--owner-pid` is passed) end the loop, because relaunching cannot fix either; stopping there is this recipe's choice, not a rule in `exit_wake.py`. Exit `4` (no live tethered watcher) needs `--seat`, which this recipe does not pass. If you add `--seat`, re-arm the tethered watcher after a `4` before the next pass, or the waiter exits `4` again at once. With the default 4 h `--max-wait` (`DEFAULT_MAX_WAIT_S`), an idle seat runs one `rc=1` turn every 4 h.

**If the cursor file cannot be written** (a locked/scanned file, a storage fault), `agent-bus-exit-wake` still returns `0` (woke) and prints a `cursor not saved` diagnostic to stderr (`exit_wake.py:243`, `:255`, `:1732-1737`) — the next arm reloads the unchanged on-disk cursor and replays the same worklist line, which without a safeguard would start a fresh harness turn on every poll interval. The loop above captures `agent-bus-exit-wake`'s stderr to a file, still surfaces it (`cat ... >&2`), and when a woke exit (`rc=0`) carries that diagnostic it backs off with an increasing sleep instead of calling `omp -p` again immediately.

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
