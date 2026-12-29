# Connecting OpenCode (v2) to `agent-bus-mcp`

This guide connects [OpenCode](https://opencode.ai/docs/mcp-servers) (v2, `@opencode/cli`) to a local `agent-bus-mcp` server over Streamable HTTP.

> **Authentication scope:** `agent-bus-mcp` accepts requests without a bearer token only while its key registry (by default `auth_keys.json` next to the bus database) holds no active key (or while an operator's time-boxed insecure override is set; see [Authentication](../../legacy-http.md#authentication)). Minting the first key with `agent-bus-admin` switches a running bus to `enforce` mode without a restart, and from then on every request without `Authorization: Bearer <token>` gets HTTP `401`, including this harness's. [`opencode.json`](opencode.json) is for an unkeyed loopback bus; for a keyed bus use [`opencode.keyed.json`](opencode.keyed.json) as described in [Keyed bus](#keyed-bus). Setting `"oauth": false` avoids unnecessary OAuth discovery probes against the loopback server.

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

Once the bus has an active key, mint a key for this harness's seat and pass the token through an environment variable, never as a literal in a config file. **Point `--registry` at the registry the running bus is actually watching** — a bus with no explicit `--auth-keys` / `AGENT_BUS_AUTH_KEYS` watches the `auth_keys.json` next to its own `AGENT_BUS_DB` (`src/agent_bus_mcp/server.py`'s `_discover_auth_keys_path`), so the registry path tracks *which* bus you started in step 1: the default bus watches `~/.agent-bus/auth_keys.json`, while the isolated test bus (`AGENT_BUS_DB=~/.agent-bus-test/bus-test.db`) watches `~/.agent-bus-test/auth_keys.json` — a private, mode-700 directory (the `mkdir` in step 1 creates it; `agent-bus-admin` refuses a registry whose parent isn't private, which rules out a shared, usually root-owned directory like `/tmp`). Minting into the wrong registry can silently flip a different, unrelated running bus from `off` to `enforce` instead of the one you meant to key.

```bash
# Default bus from step 1 (registry is next to the default AGENT_BUS_DB):
agent-bus-admin --registry ~/.agent-bus/auth_keys.json mint --seat opencode-seat \
  --output-dir <new-private-dir>
# Isolated test bus from step 1 instead? Use its own AGENT_BUS_DB's sibling registry:
#   agent-bus-admin --registry ~/.agent-bus-test/auth_keys.json mint --seat opencode-seat \
#     --output-dir <new-private-dir>
export BUS_BEARER_TOKEN="$(cat <new-private-dir>/bus.token)"
```

Then use [`opencode.keyed.json`](opencode.keyed.json) instead of the template above — if you minted against the isolated test bus from step 1, first change its `:8765` to `:6601` (or whichever port you chose) to match. It adds `"headers": { "Authorization": "Bearer {env:BUS_BEARER_TOKEN}" }`; OpenCode replaces `{env:NAME}` with that environment variable (syntax from https://opencode.ai/docs/mcp-servers).

## 3. Exit-to-Wake Waiter Integration

OpenCode supports non-interactive invocation via `opencode run --standalone`, which pairs with `agent-bus-exit-wake` in a shell wake loop that re-arms the waiter after every turn (running on wake events plus a default 4 h `--max-wait` turn when idle):

```bash
# Block until a companion ID-only poller appends a matching line to worklist.log,
# then wake OpenCode for one turn to read and ack its inbox, and wait again:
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
  until opencode run --standalone "Read unread agent-bus messages for my seat and handle them."; do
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

**If the cursor file cannot be written** (a locked/scanned file, a storage fault), `save_cursor` prints a generic `cursor not saved` diagnostic to stderr on any failed save, including a routine idle re-save that never affects delivery (`exit_wake.py:243`, `:255`). Only when the hit it just delivered fails to save does `agent-bus-exit-wake` also print the wake-specific `wake not durably consumed (cursor not saved); the next arm may replay it` line (`exit_wake.py:1852-1857`) while still returning `0` (woke) — the next arm then reloads the unchanged on-disk cursor and replays the same worklist line. The loop above greps for that wake-specific phrase, not the generic one, so a stale idle-save failure earlier in the same run never mislabels a wake whose own save succeeded. It always runs the turn on a wake's first appearance — the hit is already on stdout even when the save failed, and skipping the turn would drop it outright — and treats only a second, byte-identical wake (the unchanged cursor replaying the same worklist line) as a replay, backing off with an increasing sleep instead of calling `opencode run` again for a wake it already handled. A failed `opencode run` is retried in place, up to three attempts 10 s apart, before the waiter is re-armed. When the cursor save succeeded, the waiter has already consumed the wake (`exit_wake.py:1836-1858`), so re-arming would wait for the next wake or the 4 h `--max-wait` instead. After the third failure the loop stops with `[buswake] harness turn failed 3 times -- stopping`. The messages stay unread in the inbox, so the first turn after a restart handles them. `prev_wake` and `prev_not_durable` advance only after a successful turn: while `prev_not_durable` is `1`, a byte-identical replay backs off if the marker is still present, and once the cursor file becomes writable again (the recovery replay saves the cursor without printing the marker) the loop clears `prev_not_durable` and re-arms immediately without sleeping or running a duplicate turn.

**If the stderr capture file's directory is missing or unwritable**, bash cannot even start `agent-bus-exit-wake`, and the redirection failure alone sets `rc=1` — indistinguishable by exit code from a legitimate max-wait wake, and without a guard the loop would spin tight `opencode run` turns forever. The loop above tests that the file can still be opened before every run and `break`s instead of mistaking that for a wake.

**On Windows, the same loop in PowerShell.** It runs unchanged under Windows PowerShell 5.1 (`powershell.exe`) and PowerShell 7 (`pwsh`):

```powershell
$wake = (Get-Command agent-bus-exit-wake -ErrorAction Stop).Source
$err = 'C:\path\to\buswake.err'
$stall = 0
$prev = $null
$prevNotDurable = $false
while ($true) {
  try { [IO.File]::WriteAllText($err, '') } catch { Write-Host "[buswake] cannot open $err for writing -- stopping"; break }
  $global:LASTEXITCODE = -1
  $out = & $wake --log 'C:\path\to\worklist.log' --cursor 'C:\path\to\cursor.json' 2> $err
  $rc = $LASTEXITCODE
  $wakeText = $out -join "`n"
  if ($out) { $out }
  Get-Content $err | Write-Host
  if ($rc -notin 0, 1, 6) { Write-Host "[buswake] waiter exited rc=$rc -- stopping"; break }
  $notDurable = ($rc -eq 0) -and [bool](Select-String -Quiet -SimpleMatch 'wake not durably consumed' $err)
  if ($rc -eq 0 -and $prevNotDurable -and $null -ne $prev -and [string]::Equals($wakeText, $prev, [StringComparison]::Ordinal)) {
    if ($notDurable) {
      $stall++
      Start-Sleep -Seconds ([Math]::Min(60, $stall * 10))
    } else {
      $stall = 0
      $prevNotDurable = $false
    }
    continue
  }
  $stall = 0
  $tries = 0
  $ok = $false
  while (-not $ok) {
    $global:LASTEXITCODE = -1
    opencode run --standalone "Read unread agent-bus messages for my seat and handle them."
    if ($LASTEXITCODE -eq 0) { $ok = $true; break }
    $tries++
    if ($tries -ge 3) { break }
    Start-Sleep -Seconds 10
  }
  if (-not $ok) { Write-Host '[buswake] harness turn failed 3 times -- stopping'; break }
  if ($rc -eq 0) { $prev = $wakeText; $prevNotDurable = $notDurable }
}
```

It is the bash loop above, rule for rule: `0`, `1` and `6` run a turn, any other code stops the loop, a failed turn is retried in place up to three attempts 10 s apart, and `$prevNotDurable` tracks whether the previous wake was not durably consumed so a byte-identical replay backs off while the save still fails and clears `$prevNotDurable` without sleeping or running a duplicate turn once the cursor save recovers. "Byte-identical" is literal: the output lines are joined with newlines and compared ordinally with `[string]::Equals(..., [StringComparison]::Ordinal)`. `-eq` ignores case, `-ceq` is a linguistic comparison that treats strings differing only in an ignorable character such as a soft hyphen (U+00AD) as equal, and `"$out"` joins lines with spaces; each of those would let a different wake pass as a replay. The `$null -ne $prev` check keeps the first wake of a run from ever counting as a replay, because PowerShell passes `$null` to a `[string]` parameter as an empty string. The marker it matches is `WAKE_NOT_DURABLE_MARKER` in `src/agent_bus_mcp/exit_wake.py`. Three lines are specific to PowerShell:

- **`$global:LASTEXITCODE = -1` before each native call.** When a command cannot run at all (a missing path, a name not on `PATH`), PowerShell leaves `$LASTEXITCODE` unchanged, so a stale `0` from the previous call would read as a wake. `-1` is not `0`, `1` or `6`, so the loop stops on the waiter and counts a failed attempt on OpenCode.
- **No `$ErrorActionPreference = 'Stop'`.** Windows PowerShell 5.1 turns a native command's redirected stderr into error records, so with `Stop` the first waiter call ends the script before any turn runs. Under 5.1 the waiter's stderr lines therefore print with a `NativeCommandError` wrapper. That is cosmetic: the marker check still matches them.
- **`-ErrorAction Stop` on `Get-Command` only.** If `agent-bus-exit-wake` is not on `PATH`, the script stops there, before the loop.

`tests/test_wake_recipes.py` runs this block under every PowerShell on the test machine, with stub waiter and turn commands.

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
