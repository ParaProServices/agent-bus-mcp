# Connecting OpenCode (v2) to `agent-bus-mcp`

This guide connects [OpenCode](https://opencode.ai/docs/mcp-servers) (v2, `@opencode/cli`) to a local `agent-bus-mcp` server over Streamable HTTP.

> **Authentication scope:** `agent-bus-mcp` accepts requests without a bearer token only while its key registry (by default `auth_keys.json` next to the bus database) holds no active key (or while an operator's time-boxed insecure override is set; see the top-level README). Minting the first key with `agent-bus-admin` switches a running bus to `enforce` mode without a restart, and from then on every request without `Authorization: Bearer <token>` gets HTTP `401`, including this harness's. [`opencode.json`](opencode.json) is for an unkeyed loopback bus; for a keyed bus use [`opencode.keyed.json`](opencode.keyed.json) as described in [Keyed bus](#keyed-bus). Setting `"oauth": false` avoids unnecessary OAuth discovery probes against the loopback server.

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

### Keyed bus

Once the bus has an active key, mint a key for this harness's seat and pass the token through an environment variable, never as a literal in a config file. **Point `--registry` at the registry the running bus is actually watching** — a bus with no explicit `--auth-keys` / `AGENT_BUS_AUTH_KEYS` watches the `auth_keys.json` next to its own `AGENT_BUS_DB` (`src/agent_bus_mcp/server.py`'s `_discover_auth_keys_path`), so the registry path tracks *which* bus you started in step 1: the default bus watches `~/.agent-bus/auth_keys.json`, while the isolated test bus (`AGENT_BUS_DB=/tmp/bus-test.db`) watches `/tmp/auth_keys.json`. Minting into the wrong registry can silently flip a different, unrelated running bus from `off` to `enforce` instead of the one you meant to key.

```bash
# Default bus from step 1 (registry is next to the default AGENT_BUS_DB):
agent-bus-admin --registry ~/.agent-bus/auth_keys.json mint --seat opencode-seat \
  --output-dir <new-private-dir>
# Isolated test bus from step 1 instead? Use its own AGENT_BUS_DB's sibling registry:
#   agent-bus-admin --registry /tmp/auth_keys.json mint --seat opencode-seat \
#     --output-dir <new-private-dir>
export BUS_BEARER_TOKEN="$(cat <new-private-dir>/bus.token)"
```

Then use [`opencode.keyed.json`](opencode.keyed.json) instead of the template above. It adds `"headers": { "Authorization": "Bearer {env:BUS_BEARER_TOKEN}" }`; OpenCode replaces `{env:NAME}` with that environment variable (syntax from https://opencode.ai/docs/mcp-servers).

## 3. Exit-to-Wake Waiter Integration

OpenCode supports non-interactive invocation via `opencode run --standalone`, which pairs with `agent-bus-exit-wake` in a shell wake loop that re-arms the waiter after every turn (running on wake events plus a default 4 h `--max-wait` turn when idle):

```bash
# Block until a companion ID-only poller appends a matching line to worklist.log,
# then wake OpenCode for one turn to read and ack its inbox, and wait again:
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
  opencode run --standalone "Read unread agent-bus messages for my seat and handle them."
done
```

The exit codes are listed in the `agent-bus-exit-wake` module docstring (`src/agent_bus_mcp/exit_wake.py`). The loop checks `rc=$?` instead of using `&&`, so the non-zero wakes still run a harness turn: `0` woke, `1` max-wait elapsed and `6` handover each run one turn and then re-arm the waiter. `2` (bad usage) and `3` (the `--owner-pid` process is gone, possible only when `--owner-pid` is passed) end the loop, because relaunching cannot fix either; stopping there is this recipe's choice, not a rule in `exit_wake.py`. Exit `4` (no live tethered watcher) needs `--seat`, which this recipe does not pass. If you add `--seat`, re-arm the tethered watcher after a `4` before the next pass, or the waiter exits `4` again at once. With the default 4 h `--max-wait` (`DEFAULT_MAX_WAIT_S`), an idle seat runs one `rc=1` turn every 4 h.

**If the cursor file cannot be written** (a locked/scanned file, a storage fault), `agent-bus-exit-wake` still returns `0` (woke) and prints a `cursor not saved` diagnostic to stderr (`exit_wake.py:243`, `:255`, `:1732-1737`) — the next arm reloads the unchanged on-disk cursor and replays the same worklist line, which without a safeguard would start a fresh harness turn on every poll interval. The loop above captures `agent-bus-exit-wake`'s stderr to a file, still surfaces it (`cat ... >&2`), and when a woke exit (`rc=0`) carries that diagnostic it backs off with an increasing sleep instead of calling `opencode run` again immediately.

## 4. Recorded Round-Trip Proof (OpenCode v2.5.1 on `127.0.0.1:6601`)

Tested with OpenCode `v2.5.1` (`@opencode/cli@2.5.1`) against an isolated `agent-bus-mcp` instance on `127.0.0.1:6601` backed by a throwaway SQLite DB (shared across the Windows harness proof runs, never touching the default port `8765`), driven via a local deterministic OpenAI-compatible mock server on `127.0.0.1:6602` (zero cloud credentials used).

### Option B Template-Load Proof

Copying `docs/harnesses/opencode/opencode.json` into a clean git repository with only `:8765` changed to `:6601`:

```bash
mkdir -p /tmp/oc-proof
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
