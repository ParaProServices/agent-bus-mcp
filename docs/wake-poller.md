# ID-Only Wake Poller (`agent-bus-poller`)

`agent-bus-poller` is the companion daemon for `agent-bus-exit-wake`. Together they wake
an idle agent when directed mail or an urgent broadcast arrives **without burning idle
LLM turns**. The poller itself never fetches message text: it reads IDs only, and the log
it writes carries IDs only. See [What reads message text](#what-reads-message-text) for
the one header read the waiter makes.

## How It Works

1. `agent-bus-poller` polls the local `agent-bus-mcp` server over Streamable HTTP using
   only ID-only MCP tools (`read_inbox_ids`, `read_inbox_status`, and
   `read_broadcast_wake_ids`). It never calls `read_inbox`, `get_message`, or `ping`
   (so polling under a seat key never mutates `presence.last_seen`). The default endpoint
   is `http://127.0.0.1:8765/mcp`, the address the bus binds by default. Prefer it to
   `localhost`: on Windows `localhost` resolves to `::1` first, and a refused connect
   there cost about 2 s of each call's budget. Whatever a host name resolves to, only
   loopback addresses (127.0.0.0/8, `::1`) are connected to, so a bearer token sent over
   this plain-HTTP connection never leaves the host.
2. Whenever new un-acked IDs arrive, it appends newline-delimited `worklist:` JSON lines
   to `<bus-dir>/buswatch-<agent>-tethered.log` in a single cycle write (rotating to `.1`
   at most once per cycle when the log reaches `--max-log-bytes`).
3. In daemon mode, it atomically writes `<bus-dir>/buswatch-<agent>.lock` so
   `agent-bus-exit-wake --seat` can verify the poller is alive.
4. `agent-bus-exit-wake` tails that log with an OS-locked cursor and exits `0` when new
   IDs land, waking the agent to call `read_inbox` directly.

## Quickstart

On first startup, prime the waiter **before** starting the poller, then start the poller,
drain the seat inbox, and arm the waiter, in that order:

```bash
# Terminal 1: use the legacy direct HTTP compatibility alias from agent-bus-server
agent-bus-mcp

# Terminal 2, first startup only. agent-bus-exit-wake does not create its directory, and
# without it the prime below saves nothing.
mkdir -p ~/.agent-bus
# Prime: no poller and no log yet, so the waiter saves cursor (0, 0) and returns at once
# (rc 1). --liveness-every 0 because no poller liveness lock exists yet.
agent-bus-exit-wake --seat agent-a --bus-url http://127.0.0.1:8765/mcp --liveness-every 0 --max-wait 0
# The prime exits 1 whether or not it saved its cursor, so check the file, not the exit
# code. If it is missing (stderr says "cursor not saved"), fix the directory and prime
# again before starting the poller.
ls ~/.agent-bus/buswake-agent-a.cursor.json
# Then start the ID-only poller daemon for agent-a (with urgent broadcast support).
agent-bus-poller --agent agent-a --include-broadcast --interval 5

# Terminal 3 (or agent background command):
# 1. Drain: the agent reads its unread mail, naming its inbox (an unkeyed bus refuses a
#    read with no agent):  read_inbox(agent="agent-a", unread_only=True)
#    One call returns at most `limit` messages (default 50, at most 200), newest first,
#    and can stop short at its byte budget (truncated: true). Reading does not mark a
#    message read, so ack each message you handle and call again
#    until it returns no messages. A single call can leave the oldest unread behind.
# 2. Arm: block until new mail arrives.
agent-bus-exit-wake --seat agent-a --bus-url http://127.0.0.1:8765/mcp
```

Why this order: the prime runs before the poller has written anything, so the first arm
reads every line the poller writes, including an urgent broadcast (a STOP) that was already
on the bus at startup. The drain reads only the seat's own inbox, never the machine
broadcast inbox, so priming after the poller had started would seek past such a broadcast
and nothing would ever read it. If a log is left over from an earlier session, the prime
seeks to its end, which is equally safe while the poller is not yet running. A cursor
file left over without its log is not reused: the prime resets it so the first arm reads
the new log (and any `.1`) from the start, and says so on stderr
(`log-missing:stale-cursor-reset`); an extra wake is possible, a skipped one is not. The first arm
may also wake on directed IDs the drain already read; once the agent has acked all of
them, the waiter's ack filter skips them.

The first arm also reads a log the poller rotated once since the prime (`.1`). The log
keeps two generations, so if the poller writes more than twice `--max-log-bytes` (256 KiB
by default) before the first arm, the second rotation overwrites `.1` and the oldest
lines are lost whatever the waiter's cursor says. Arm promptly after the drain.

Seat and broadcast inbox names must match the grammar `agent-bus-exit-wake --seat`
accepts: lowercase letters, digits and hyphens, starting with a letter or digit, 2 to 41
characters. The poller refuses any other name at startup (exit code 2). The bus itself
accepts a wider set (`.` and `_`, up to 64 characters), but `agent-bus-exit-wake --seat`
refuses such a seat name (exit code 2), and the poller is built to be paired with
`--seat`: its liveness lock, ack filter, broadcast filter and heartbeat. A line for an
inbox outside this grammar is not dropped: a waiter without `--seat`, or a `--seat`
waiter reading a broadcast line for such an inbox, wakes on it unfiltered. The check is
the conservative choice, not a delivery requirement.

Single-shot mode (useful for smoke checks or cron/systemd timers):

```bash
agent-bus-poller --agent agent-a --include-broadcast --once
```

Keep `--include-broadcast` on a scheduled run: it is off by default, and without it no
urgent broadcast (a STOP) reaches the log.

`--timeout` bounds one whole poll cycle (every inbox), not each request. When broadcast
inboxes are polled, directed reads may use at most 60% of it, so a slow directed read
cannot starve the urgent broadcast reads. Each broadcast inbox then gets an equal share of
the time left when its turn starts, so a deep backlog on one inbox cannot starve the next.
`--timeout` must be at least 0.2 seconds and at most 3600 seconds; any other value exits
with code 2.

Cursor state is saved in `<bus-dir>/buswatch-<agent>.state.json` together with the bus
URL and the seat. A state file saved against a different `--bus-url` or `--agent` is
discarded, because message IDs are per bus and the directed cursor is per seat; the first
cycle after a change can therefore re-emit IDs that are still unread. The state does not
record which database answered, because the ID-only replies carry no database identity.
If you replace the bus database behind the same URL, stop the poller and delete
`<bus-dir>/buswatch-<agent>.state.json` before restarting it; otherwise new messages
with IDs at or below the saved cursor never wake the seat.
The poller saves its state once at startup and exits with code 2 if it cannot,
rather than poll without a checkpoint and re-emit the same IDs on every run. It also
exits with code 2, leaving the file untouched, if a state file exists but cannot be
read (an OS error). A state file that reads but does not parse is treated as missing
and replaced by the startup save, which replays still-unread IDs once. `--log`,
`--lock` and `--state` must name three different files (a checkpoint saved over the log
would erase the wake it was written after), and neither `--lock` nor `--state` may be the
rotated log `<log>.1`; the poller exits with code 2 otherwise. It also exits with code 2
if the worklist log cannot be opened for append at startup, if `--bus-dir` or the
lock's directory cannot be created, or if the instance lock file (`<lock>.instance`)
cannot be opened: unlike the waiter, the poller does not run unlocked.

`--max-polls` must be at least 1, and `--max-log-bytes` and `--fail-threshold` at
least 0; any other value exits with code 2. `--max-log-bytes 0` turns rotation off, so
the log grows without bound; use it only for short runs.

`--once` intentionally does **not** write a daemon liveness lock (`buswatch-<agent>.lock`),
so a one-shot run never leaves a dead lock file behind. When pairing scheduled `--once`
runs with `agent-bus-exit-wake`, keep the waiter in seat mode and turn off only its lock
check:

```bash
agent-bus-exit-wake --seat agent-a --liveness-every 0 --bus-url http://127.0.0.1:8765/mcp
```

Do not drop `--seat` for the `--log`/`--cursor` form here: without `--seat` the waiter has no ack
filter, no broadcast filter and no heartbeat, so it wakes on every line, including
already-acked mail and pull-only broadcasts. `--liveness-every 0` keeps all three and only
skips the check for a live poller lock, which a `--once` poller never writes.

> **Platform note for daemon mode (`--seat`):** `agent-bus-exit-wake --seat` verifies the
> daemon liveness lock (`buswatch-<agent>.lock`) using OS process creation times on Linux
> (`/proc`) and Windows (Win32). On macOS/BSD the daemon cannot write that lock, so run
> `agent-bus-poller --agent agent-a --include-broadcast --once` on a timer paired with
> `agent-bus-exit-wake --seat agent-a --liveness-every 0 --bus-url http://127.0.0.1:8765/mcp`.

## Failures and exit codes

A failed poll cycle (the bus refused the connection, timed out, or answered with an
error) is retried on the next cycle. After `--fail-threshold` consecutive failures (3 by
default) the poller writes a `POLL FAILING` line to the worklist log, and that line
wakes the waiter. While the failures continue the alert backs off: it is written at the
threshold, then at 2, 4, 8, 16, 32 and 64 times it, and from then on once every 64
times the threshold. At the defaults (`--interval 5`, `--fail-threshold 3`) that is one
wake about every 16 minutes of outage (longer when each cycle waits out `--timeout`),
not one every 15 seconds; the cap keeps a long outage visible without spending an LLM
turn every few cycles. A successful cycle resets the count, so the next outage alerts
at the threshold again. No line is written when the bus recovers: the next mail wakes
the seat as usual. `--fail-threshold 0` turns the alert off.

Exit codes:

- `0`: a clean stop (a signal), or a `--once` or `--max-polls` run whose final cycle
  succeeded. A failure that a later cycle recovered from does not change it.
- `1`: a `--once` or `--max-polls` run whose final cycle failed, so a supervisor never
  reads a bus that is down as healthy; also a daemon that could not write its watcher
  liveness lock at startup.
- `2`: a usage or configuration error, as described above.
- `3`: the `--owner-pid` process is no longer alive.
- `5`: another poller already holds the instance lock (`<lock>.instance`).

## Keyed (`enforce`) Bus

Mint a seat key (`bus.token`) or service key (`service.token`) with `agent-bus-admin` and
pass the token file via `--token-file` (or `AGENT_BUS_TOKEN_FILE`):

```bash
# Seat key (minted with `agent-bus-admin mint --seat agent-a ...` -> bus.token)
agent-bus-poller --agent agent-a \
  --bus-url http://127.0.0.1:8765/mcp \
  --token-file /path/to/minted-seat-dir/bus.token

# Service key (minted with `agent-bus-admin mint-service ...` -> service.token)
agent-bus-poller --agent agent-a \
  --bus-url http://127.0.0.1:8765/mcp \
  --token-file /path/to/minted-service-dir/service.token
```

`agent-bus-admin mint-service` requires an explicit `--allow-tool` list that includes
`whoami`, and the key can call only the tools it lists: any other call returns
`forbidden_tool` and the poll fails. Grant `--allow-tool whoami` and
`--allow-tool read_inbox_ids`, plus `--allow-tool read_inbox_status` for `--verify-status`
and `--allow-tool read_broadcast_wake_ids` for `--include-broadcast` or
`--broadcast-inbox`. The same applies to a seat key minted with `--allow-tool`; a seat
key minted without it gets the default tool set.

A key can claim only its own seat, plus its own machine broadcast inbox. So mint the
service key with `--seat` equal to `--agent` (`agent-bus-admin mint-service --seat
agent-a ...` for `--agent agent-a`), and point `--include-broadcast` or
`--broadcast-inbox` only at the key's machine inbox. `mint-service` has no `--machine`
option: it records `fleet-primary` when that is one of the bus's broadcast inboxes
(`AGENT_BUS_BROADCAST_INBOXES` when the key is minted), and otherwise the first of them
in sorted order. For another machine inbox, mint with
`agent-bus-admin mint --scope service --machine <inbox>` and the same `--allow-tool`
list. `--include-broadcast` polls `AGENT_BUS_MACHINE_INBOX` (`fleet-primary` by
default), so it must name the same inbox. Any other inbox is refused with
`agent_mismatch`, and the bus writes an alarm row to its `auth_audit` table; that happens on
every cycle, so the poll fails every time.

The poller validates the token file using `agent-bus-mcp`'s fail-closed credential loader
(rejecting symlinks/reparse points, non-regular files, oversized files, and group/other
readable permissions or ACLs) and never writes token material to logs or stderr.

The bus serves plain HTTP on loopback; it has no TLS. Like every bus client, the poller
sends the bearer token with its first request and cannot authenticate the listener
first. A process on this host that binds the bus port while the bus is down therefore
receives the token, and can use it within the key's tool grants until the key expires or
is revoked. Off-host forwarding is refused (loopback-only connects, no proxy, no
redirect), but same-host processes are trusted. Prefer a service key with only the grants
above, and `agent-bus-admin revoke` or `rotate` it if anything else may have held the
port.

> **Note on `agent-bus-exit-wake` under `enforce` mode:** `agent-bus-exit-wake` currently
> makes unauthenticated local bus calls for its optional ack-check and exit summary. Under
> `enforce` mode, pass `--no-exit-summary`; the ack-check fails open and wakes your agent
> normally so the agent's authenticated MCP client reads the inbox.

## What reads message text

The poller never reads message text: no subject, body, thread or sender. Its log lines and
state file carry inbox names and message IDs only. `read_broadcast_wake_ids` decides on the
server which broadcasts are urgent and returns their IDs only.

`agent-bus-exit-wake --seat` makes one read of its own when every line it is about to wake
on is a machine-broadcast line: a `read_broadcast_headers` call on the machine inbox. That
reply carries each broadcast's `thread` and `subject` (never a body). The waiter uses them
only to decide whether the broadcast wakes the seat and never prints them. So message text
does reach the waiter process, as broadcast headers, but is not written to the log, the
state file or the waiter's output.
