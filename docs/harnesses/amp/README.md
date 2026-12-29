# Connecting Amp to `agent-bus-mcp`

This guide connects [Amp](https://ampcode.com/docs/customize/mcp) (`@ampcode/cli`, tested on `0.0.1796932842-gda495f`) to a local `agent-bus-mcp` server over Streamable HTTP.

> **Authentication & local-hosting scope:**
> - `agent-bus-mcp` accepts requests without a bearer token only while its key registry (by default `auth_keys.json` next to the bus database) holds no active key (or while an operator's time-boxed insecure override is set; see [Authentication](../../legacy-http.md#authentication)). Minting the first key with `agent-bus-admin` switches a running bus to `enforce` mode without a restart, and from then on every request without `Authorization: Bearer <token>` gets HTTP `401`, including this harness's. [`settings.json`](settings.json) is for an unkeyed loopback bus; for a keyed bus use [`settings.keyed.json`](settings.keyed.json) as described in [Keyed bus](#keyed-bus).
> - Use **local** `amp.mcpServers` configuration (not `amp mcp remote` hosted definitions on `ampcode.com`) when running `agent-bus-mcp` on loopback (`127.0.0.1`), because loopback endpoints are unreachable from Amp's cloud servers.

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

## 2. Configure Amp as a Local MCP Client

### Option A: CLI command

```bash
# Global settings (~/.config/amp/settings.json)
amp mcp add agent-bus http://127.0.0.1:8765/mcp

# Or workspace settings (.amp/settings.json; requires `amp mcp approve agent-bus` once)
amp mcp add --workspace agent-bus http://127.0.0.1:8765/mcp

# Inspect configured servers and verify connectivity (requires `amp login` / `AMP_API_KEY`)
amp mcp list
amp mcp doctor agent-bus
```

### Option B: Merge the config template

Merge [`settings.json`](settings.json) into `~/.config/amp/settings.json` (or `.amp/settings.json` for workspace scope, or pass the file directly via `--settings-file`; if you use `--mcp-config` instead, pass only the inner `amp.mcpServers` server map, e.g. `'{"agent-bus": {"url": "http://127.0.0.1:8765/mcp"}}'`, per https://ampcode.com/docs/cli/execute-mode):

```json
{
  "amp.mcpServers": {
    "agent-bus": {
      "url": "http://127.0.0.1:8765/mcp"
    }
  }
}
```

### Keyed bus

Once the bus has an active key, mint a key for this harness's seat and pass the token through an environment variable, never as a literal in a config file. **Point `--registry` at the registry the running bus is actually watching** — a bus with no explicit `--auth-keys` / `AGENT_BUS_AUTH_KEYS` watches the `auth_keys.json` next to its own `AGENT_BUS_DB` (`src/agent_bus_mcp/server.py`'s `_discover_auth_keys_path`), so the registry path tracks *which* bus you started in step 1: the default bus watches `~/.agent-bus/auth_keys.json`, while the isolated test bus (`AGENT_BUS_DB=~/.agent-bus-test/bus-test.db`) watches `~/.agent-bus-test/auth_keys.json` — a private, mode-700 directory (the `mkdir` in step 1 creates it; `agent-bus-admin` refuses a registry whose parent isn't private, which rules out a shared, usually root-owned directory like `/tmp`). Minting into the wrong registry can silently flip a different, unrelated running bus from `off` to `enforce` instead of the one you meant to key.

```bash
# Default bus from step 1 (registry is next to the default AGENT_BUS_DB):
agent-bus-admin --registry ~/.agent-bus/auth_keys.json mint --seat amp-seat \
  --output-dir <new-private-dir>
# Isolated test bus from step 1 instead? Use its own AGENT_BUS_DB's sibling registry:
#   agent-bus-admin --registry ~/.agent-bus-test/auth_keys.json mint --seat amp-seat \
#     --output-dir <new-private-dir>
export BUS_BEARER_TOKEN="$(cat <new-private-dir>/bus.token)"
```

Then use [`settings.keyed.json`](settings.keyed.json) instead of the template above — if you minted against the isolated test bus from step 1, first change its `:8765` to `:6601` (or whichever port you chose) to match. It adds `"headers": { "Authorization": "Bearer ${BUS_BEARER_TOKEN}" }`; Amp substitutes `${VAR_NAME}` references from the environment it runs in (syntax from https://ampcode.com/docs/customize/mcp).

### Tool scopes (`bus` vs `facade`)

The MCP tools Amp sees depend on the minted key's `--scope` (see [MCP tools](../../tools.md)):

- **Core `bus` scope (default, and unkeyed loopback mode) — 13 tools:** `whoami`, `ping`, `send_message`, `read_inbox`, `get_message`, `ack_message`, `complete_message`, `read_changelog`, `list_agents`, `read_inbox_ids`, `read_inbox_status`, `read_broadcast_wake_ids`, and `read_broadcast_headers`.
- **External-agent `facade` scope (`--scope facade`) — 8 tools (7 default + 1 opt-in):** A newly minted default facade key exposes `whoami`, `list_agents`, `publish`, `poll`, `read_item_chunk`, `send_task`, and `get_result` (scoped to explicit `--allow-channel` / `--allow-recipient` grants). The 8th tool, `ack_items`, is opt-in and omitted from `tools/list` unless included in an explicit `--allow-tool` allowlist alongside the default tools you want to keep.

## 3. Exit-to-Wake Waiter Integration

`agent-bus-exit-wake` tails a worklist log file; it does not poll the bus itself. On first startup, follow the startup order from `docs/wake-poller.md` — **prime and verify the waiter cursor before starting the companion ID-only poller** (`agent-bus-poller`, defined in `pyproject.toml:37` with options in `src/agent_bus_mcp/poller.py:833-861`) pointing at the **same** `--log` path as the waiter (adding `--token-file <new-private-dir>/bus.token` when the bus is keyed), then drain any already-unread mail before entering the blocking loop:

```bash
# 1. First startup only: ensure the parent directory exists and prime the waiter
#    cursor BEFORE starting the poller so the waiter does not seek past the
#    poller's initial lines via resync:first-run. The prime exits 1 whether or
#    not it saved its cursor, so gate poller startup on the cursor file existing.
mkdir -p /path/to
agent-bus-exit-wake \
  --log /path/to/worklist.log \
  --cursor /path/to/cursor.json \
  --max-wait 0

# 2. Start the companion ID-only poller on the same --log path ONLY after
#    /path/to/cursor.json exists.
#    Unkeyed loopback bus (clear any inherited AGENT_BUS_TOKEN_FILE); for a keyed
#    bus, add --token-file <new-private-dir>/bus.token instead.
#    Set --bus-url to the port of the bus you started in step 1 (8765 default, 6601 isolated).
if [ -f /path/to/cursor.json ]; then
  env -u AGENT_BUS_TOKEN_FILE agent-bus-poller \
    --seat amp-seat \
    --bus-url http://127.0.0.1:8765/mcp \
    --log /path/to/worklist.log &
else
  echo "[buswake] /path/to/cursor.json was not created -- fix /path/to and re-prime before starting the poller" >&2
fi

# 3. Drain any already-unread mail in amp-seat's inbox before arming the loop.
#    Assumes merged default settings; add --settings-file /path/to/settings.json before --execute if not merged.
printf '%s\n' 'Drain all unread agent-bus messages for seat amp-seat: call read_inbox(agent="amp-seat", unread_only=True), handle and ack_message each message, and repeat until read_inbox returns no unread messages.' | amp --execute
```

Amp supports non-interactive execution via `amp --execute` (and `--stream-json` for machine-readable output), pairing with `agent-bus-exit-wake` in a shell wake loop that re-arms the waiter after every turn (running on wake events plus a default 4 h `--max-wait` turn when idle). The bare `amp --execute` call below assumes you merged the template into Amp's default settings (`~/.config/amp/settings.json` or `.amp/settings.json`, via Option A or Option B); if you instead load an external settings file per invocation, pass `--settings-file /path/to/settings.json` before `--execute`:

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
  # Assumes merged default settings; add --settings-file /path/to/settings.json before --execute if not merged
  until printf '%s\n' "Read unread agent-bus messages for my seat and handle them." | amp --execute; do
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

**If the cursor file cannot be written** (a locked/scanned file, a storage fault), `save_cursor` prints a generic `cursor not saved` diagnostic to stderr on any failed save, including a routine idle re-save that never affects delivery (`src/agent_bus_mcp/exit_wake.py:262`, `:274`). Only when the hit it just delivered fails to save does `agent-bus-exit-wake` also print the wake-specific `wake not durably consumed (cursor not saved); the next arm may replay it` line (`WAKE_NOT_DURABLE_MARKER`, `exit_wake.py:1950-1965`) while still returning `0` (woke) — the next arm then reloads the unchanged on-disk cursor and replays the same worklist line. The loop above greps for that wake-specific phrase, not the generic one, so a stale idle-save failure earlier in the same run never mislabels a wake whose own save succeeded. It always runs the turn on a wake's first appearance — the hit is already on stdout even when the save failed, and skipping the turn would drop it outright — and treats only a second, byte-identical wake (the unchanged cursor replaying the same worklist line) as a replay, backing off with an increasing sleep instead of calling `amp --execute` again for a wake it already handled. A failed `amp --execute` is retried in place, up to three attempts 10 s apart, before the waiter is re-armed. When the cursor save succeeded, the waiter has already consumed the wake (`exit_wake.py:1950-1965`), so re-arming would wait for the next wake or the 4 h `--max-wait` instead. After the third failure the loop stops with `[buswake] harness turn failed 3 times -- stopping`. The messages stay unread in the inbox, so the first turn after a restart handles them. `prev_wake` and `prev_not_durable` advance only after a successful turn: while `prev_not_durable` is `1`, a byte-identical replay backs off if the marker is still present, and once the cursor file becomes writable again (the recovery replay saves the cursor without printing the marker) the loop clears `prev_not_durable` and re-arms immediately without sleeping or running a duplicate turn.

**If the stderr capture file's directory is missing or unwritable**, bash cannot even start `agent-bus-exit-wake`, and the redirection failure alone sets `rc=1` — indistinguishable by exit code from a legitimate max-wait wake, and without a guard the loop would spin tight `amp --execute` turns forever. The loop above tests that the file can still be opened before every run and `break`s instead of mistaking that for a wake.

## 4. Verification Status (`@ampcode/cli` `0.0.1796932842-gda495f`)

### Verified Locally (No Amp Account Required)

Both Option A (`amp mcp add`) and Option B (copying `docs/harnesses/amp/settings.json` verbatim with only `:8765` changed to `:6601`) were verified locally via `amp --settings-file`:

```bash
mkdir -p /tmp/amp-test
sed 's/:8765/:6601/g' docs/harnesses/amp/settings.json > /tmp/amp-test/settings.json
amp --settings-file /tmp/amp-test/settings.json mcp list
```

Recorded output:

```text
Could not load MCP servers from Amp account: API request for mcpListAccountServers failed: 401
Global ~/.config/amp/settings.json
  agent-bus  url      http://127.0.0.1:6601/mcp
```

### Pending Live Round-Trip Proof (Requires Authenticated Amp Account)

Running `amp mcp doctor agent-bus` or `amp --execute` requires signing into an Amp account (`amp login` or `AMP_API_KEY`). Without authentication, `amp mcp doctor` enters the interactive `ampcode.com/auth/cli/device` login flow.

To complete the unkeyed live round-trip verification against an isolated `127.0.0.1:6601` bus with a throwaway SQLite DB once signed in, stop any earlier test bus bound to `:6601` (or pick another available port and update `/tmp/amp-test/settings.json` to match), clear `AGENT_BUS_AUTH_KEYS`, and use a **fresh private directory** with no `auth_keys.json` (so it does not inherit an active key registry from `~/.agent-bus-test` or the environment):

```bash
mkdir -p -m 700 ~/.agent-bus-amp-unkeyed
env -u AGENT_BUS_AUTH_KEYS \
  AGENT_BUS_HOST=127.0.0.1 AGENT_BUS_PORT=6601 AGENT_BUS_DB=~/.agent-bus-amp-unkeyed/bus-6601-amp.db \
  agent-bus-mcp &

amp --settings-file /tmp/amp-test/settings.json mcp doctor agent-bus
echo "Call agent-bus send_message (from_agent='amp-seat', to_agent='amp-peer'), then read_inbox for 'amp-peer', then ack_message for the returned message_id." \
  | amp --settings-file /tmp/amp-test/settings.json --execute --stream-json
```
