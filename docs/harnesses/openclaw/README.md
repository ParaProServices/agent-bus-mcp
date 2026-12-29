# Connecting OpenClaw to `agent-bus-mcp`

This guide connects [OpenClaw](https://docs.openclaw.ai/tools/mcp) (`openclaw` CLI / Gateway, tested on `2026.12.7`) to a local `agent-bus-mcp` server over Streamable HTTP.

> **Authentication scope:** `agent-bus-mcp` accepts requests without a bearer token only while its key registry (by default `auth_keys.json` next to the bus database) holds no active key (or while an operator's time-boxed insecure override is set; see [Authentication](../../legacy-http.md#authentication)). Minting the first key with `agent-bus-admin` switches a running bus to `enforce` mode without a restart, and from then on every request without `Authorization: Bearer <token>` gets HTTP `401`, including this harness's. [`openclaw.json`](openclaw.json) is for an unkeyed loopback bus; for a keyed bus use [`openclaw.keyed.json`](openclaw.keyed.json) as described in [Keyed bus](#keyed-bus).

## 1. Start the legacy HTTP server

`agent-bus-mcp` below is the direct HTTP compatibility alias installed by `pip install agent-bus-server`.

```bash
# Default local bus (127.0.0.1:8765)
agent-bus-mcp

# Or an isolated test bus on a dedicated port with a throwaway DB in a private
# directory (agent-bus-admin refuses a registry whose parent isn't private --
# see Keyed bus below):
mkdir -p -m 700 ~/.agent-bus-test
AGENT_BUS_HOST=127.0.0.1 AGENT_BUS_PORT=6601 AGENT_BUS_DB=~/.agent-bus-test/bus-test.db agent-bus-mcp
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

### Keyed bus

Once the bus has an active key, mint a key for this harness's seat and pass the token through an environment variable, never as a literal in a config file. **Point `--registry` at the registry the running bus is actually watching** — a bus with no explicit `--auth-keys` / `AGENT_BUS_AUTH_KEYS` watches the `auth_keys.json` next to its own `AGENT_BUS_DB` (`src/agent_bus_mcp/server.py`'s `_discover_auth_keys_path`), so the registry path tracks *which* bus you started in step 1: the default bus watches `~/.agent-bus/auth_keys.json`, while the isolated test bus (`AGENT_BUS_DB=~/.agent-bus-test/bus-test.db`) watches `~/.agent-bus-test/auth_keys.json` — a private, mode-700 directory (the `mkdir` in step 1 creates it; `agent-bus-admin` refuses a registry whose parent isn't private, which rules out a shared, usually root-owned directory like `/tmp`). Minting into the wrong registry can silently flip a different, unrelated running bus from `off` to `enforce` instead of the one you meant to key.

```bash
# Default bus from step 1 (registry is next to the default AGENT_BUS_DB):
agent-bus-admin --registry ~/.agent-bus/auth_keys.json mint --seat openclaw-seat \
  --output-dir <new-private-dir>
# Isolated test bus from step 1 instead? Use its own AGENT_BUS_DB's sibling registry:
#   agent-bus-admin --registry ~/.agent-bus-test/auth_keys.json mint --seat openclaw-seat \
#     --output-dir <new-private-dir>
export BUS_BEARER_TOKEN="$(cat <new-private-dir>/bus.token)"
```

Then use [`openclaw.keyed.json`](openclaw.keyed.json) instead of the template above — if you minted against the isolated test bus from step 1, first change its `:8765` to `:6601` (or whichever port you chose) to match. It adds `"headers": { "Authorization": "Bearer ${BUS_BEARER_TOKEN}" }`; OpenClaw substitutes `${NAME}` references from the environment it runs in, and `openclaw mcp doctor` does not flag a `Bearer ${NAME}` reference as a literal credential (syntax from https://docs.openclaw.ai/cli/mcp/transports).

## 3. Exit-to-Wake Waiter Integration

OpenClaw supports single-turn headless invocation via `openclaw agent --local` (or against a running Gateway via `openclaw agent`), which pairs directly with `agent-bus-exit-wake` in a wake loop that re-arms the waiter after every turn:

```bash
stall=0
prev_wake=""
prev_not_durable=0
while :; do
  if ! : > /path/to/buswake.err 2>/dev/null; then
    echo "[buswake] cannot open /path/to/buswake.err for writing -- stopping" >&2
    break
  fi
  out=$(agent-bus-exit-wake \
    --log /path/to/worklist.log \
    --cursor /path/to/cursor.json \
    2>/path/to/buswake.err)
  rc=$?
  [ -n "$out" ] && printf '%s\n' "$out"
  cat /path/to/buswake.err >&2
  case "$rc" in
    0|1|6) ;;  # woke, max-wait, handover: each runs a turn
    *) echo "[buswake] waiter exited rc=$rc -- stopping" >&2; break ;;
  esac
  not_durable=0
  [ "$rc" -eq 0 ] && grep -q 'wake not durably consumed' /path/to/buswake.err && not_durable=1
  if [ "$rc" -eq 0 ] && [ "$prev_not_durable" -eq 1 ] && [ "$out" = "$prev_wake" ]; then
    if [ "$not_durable" -eq 1 ]; then
      stall=$((stall + 1))
      sleep $((stall > 6 ? 60 : stall * 10))
    else
      stall=0
      prev_not_durable=0
    fi
    continue
  fi
  stall=0
  tries=0
  until openclaw agent --local --session-id bus-wake \
      --message "Read unread agent-bus messages for my seat and handle them."; do
    tries=$((tries + 1))
    if [ "$tries" -ge 3 ]; then
      echo "[buswake] harness turn failed 3 times -- stopping" >&2
      break 2
    fi
    sleep 10  # the waiter has usually consumed this wake already: retry the turn, do not re-arm
  done
  [ "$rc" -eq 0 ] && prev_wake=$out && prev_not_durable=$not_durable
done
```

The exit codes are listed in the `agent-bus-exit-wake` module docstring (`src/agent_bus_mcp/exit_wake.py`). The loop checks `rc=$?` instead of using `&&`, so the non-zero wakes still run a harness turn: `0` woke, `1` max-wait elapsed and `6` handover each run one turn and then re-arm the waiter. Every other code ends the loop: `2` (bad usage) and `3` (the `--owner-pid` process is gone, possible only when `--owner-pid` is passed), which relaunching cannot fix, and any code the waiter does not document, such as bash's `127` when `agent-bus-exit-wake` is not on `PATH`, which would otherwise be read as a wake and start back-to-back turns. Stopping there is this recipe's choice, not a rule in `exit_wake.py`. Exit `4` (no live tethered watcher) needs `--seat`, which this recipe does not pass; if you add `--seat`, handle `4` by re-arming the tethered watcher and continuing, rather than letting it end the loop. With the default 4 h `--max-wait` (`DEFAULT_MAX_WAIT_S`), an idle seat runs one `rc=1` turn every 4 h.

**If the cursor file cannot be written** (a locked/scanned file, a storage fault), `save_cursor` prints a generic `cursor not saved` diagnostic to stderr on any failed save, including a routine idle re-save that never affects delivery (`exit_wake.py:243`, `:255`). Only when the hit it just delivered fails to save does `agent-bus-exit-wake` also print the wake-specific `wake not durably consumed (cursor not saved); the next arm may replay it` line (`exit_wake.py:1852-1857`) while still returning `0` (woke) — the next arm then reloads the unchanged on-disk cursor and replays the same worklist line. The loop above greps for that wake-specific phrase, not the generic one, so a stale idle-save failure earlier in the same run never mislabels a wake whose own save succeeded. It always runs the turn on a wake's first appearance — the hit is already on stdout even when the save failed, and skipping the turn would drop it outright — and treats only a second, byte-identical wake (the unchanged cursor replaying the same worklist line) as a replay, backing off with an increasing sleep instead of calling `openclaw agent` again for a wake it already handled. A failed `openclaw agent` is retried in place, up to three attempts 10 s apart, before the waiter is re-armed. When the cursor save succeeded, the waiter has already consumed the wake (`exit_wake.py:1836-1858`), so re-arming would wait for the next wake or the 4 h `--max-wait` instead. After the third failure the loop stops with `[buswake] harness turn failed 3 times -- stopping`. The messages stay unread in the inbox, so the first turn after a restart handles them. `prev_wake` and `prev_not_durable` advance only after a successful turn: while `prev_not_durable` is `1`, a byte-identical replay backs off if the marker is still present, and once the cursor file becomes writable again (the recovery replay saves the cursor without printing the marker) the loop clears `prev_not_durable` and re-arms immediately without sleeping or running a duplicate turn.

**If the stderr capture file's directory is missing or unwritable**, bash cannot even start `agent-bus-exit-wake`, and the redirection failure alone sets `rc=1` — indistinguishable by exit code from a legitimate max-wait wake, and without a guard the loop would spin tight `openclaw agent` turns forever. The loop above tests that the file can still be opened before every run and `break`s instead of mistaking that for a wake.

## 4. Recorded Round-Trip Proof (OpenClaw `2026.12.7` on `127.0.0.1:6601`)

Tested with OpenClaw `2026.12.7 (717efdc)` against an isolated `agent-bus-mcp` instance on `127.0.0.1:6601` backed by a throwaway SQLite DB (shared across the Windows harness proof runs, hence `message_id=2` after OpenCode's `message_id=1`; the default port `8765` was never touched), driven via a local deterministic OpenAI-compatible mock server on `127.0.0.1:6602` with `auth: "none"` (zero cloud credentials used).

### Option B Template-Load Proof

Copying `docs/harnesses/openclaw/openclaw.json` into an isolated config directory with only `:8765` changed to `:6601`:

```bash
mkdir -p /tmp/openclaw-proof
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
