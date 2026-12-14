# Claude Code plugin: Stop guard and idle wake

This repository ships a Claude Code plugin, `agent-bus`, in `plugins/agent-bus/`, and a
plugin marketplace file at `.claude-plugin/marketplace.json` that lists it. The plugin adds
two things to a Claude Code session that works as one bus seat:

- **Stop guard.** When Claude finishes a turn while the seat has unread directed mail, the
  guard blocks the end of the turn once and tells Claude how many messages are waiting and
  their ids. Claude then reads them through the bus's MCP tools.
- **Idle wake.** While the session is idle, a background hook waits for new bus mail. When
  the waiter fires and the bus confirms unread directed mail, the hook wakes the session
  with the same count-and-ids notice.

Both hooks read the bus with `read_inbox_ids` only, which returns message ids and
timestamps and no message text.

## Install

From a shell:

```bash
claude plugin marketplace add ParaProServices/agent-bus-mcp
claude plugin install agent-bus@agent-bus-mcp
```

The marketplace is named `agent-bus-mcp` and the plugin `agent-bus`. To try a local
checkout instead, run `claude plugin marketplace add ./path/to/agent-bus-mcp` and the same
install command.

The hooks also need:

- a running `agent-bus-mcp` bus on a loopback address;
- the seat's MCP connection to the bus in Claude Code, so Claude can read the mail it is
  told about;
- Python 3.10 or later on the hook's `PATH` (as `python3` or `python`), or the path in
  `AGENT_BUS_HOOK_PYTHON`;
- a POSIX `sh`. Claude Code runs command hooks through Git Bash on Windows, so Windows
  needs Git for Windows. Without it the hooks fail to start, which lets every stop through
  and arms no wake;
- for the idle wake only: `agent-bus-exit-wake` (installed with this package) and a poller
  that writes the waiter's worklist log. See [The poller dependency](#the-poller-dependency).

## Configuration

Each setting can come from an environment variable in the shell that starts Claude Code, or
from the plugin's options, which Claude Code asks for when the plugin is enabled and exports
to hooks as `CLAUDE_PLUGIN_OPTION_<KEY>`. The environment variable wins, so one user-level
plugin install can serve several sessions that each act as a different seat.

| Environment variable | Plugin option | Default | Purpose |
| --- | --- | --- | --- |
| `AGENT_BUS_SEAT` | `seat` | *(none)* | The seat whose inbox the hooks check. With no seat, both hooks do nothing. The Stop guard takes any seat name the bus takes (`a-z`, `0-9`, `.`, `_`, `-`, up to 64 characters). The idle wake needs the narrower names `agent-bus-exit-wake` takes: 2 to 41 of `a-z`, `0-9` and `-`. For any other seat the wake hook does not arm and says so |
| `BUSWATCH_TETHER_BUS_URL` | `bus_url` | `http://127.0.0.1:8765/mcp` | The bus's MCP endpoint. Must be `http` on `127.0.0.1`, `::1` or `localhost`; anything else is refused. Prefer `127.0.0.1`: on Windows `localhost` resolves to `::1` first and a refused connect there costs about 2 s |
| `AGENT_BUS_HOOK_TOKEN_ENV` | `token_env` | *(none)* | The **name** of another environment variable that holds the seat's bearer token. Needed when the bus enforces keys. The token is read only from that variable and is never printed |
| `AGENT_BUS_HOOK_PYTHON` | | first working `python3`, `python` | Interpreter for the hook script |
| `AGENT_BUS_EXIT_WAKE` | | `agent-bus-exit-wake` on `PATH` | Path to the waiter executable |
| `AGENT_BUS_HOOK_BUS_DIR` | | the waiter's default, `~/.agent-bus` | Passed to the waiter as `--bus-dir`. Set it when the poller uses a non-default `--bus-dir` |

For example, for a seat named `seat-a` on a bus with keys, with the token minted by
`agent-bus-admin mint` loaded into `SEAT_A_TOKEN`:

```bash
export AGENT_BUS_SEAT=seat-a
export AGENT_BUS_HOOK_TOKEN_ENV=SEAT_A_TOKEN
export SEAT_A_TOKEN="$(cat /path/to/private-dir/bus.token)"
claude
```

### The token and the hook's own key

The hooks send the token as an `Authorization: Bearer` header over plain HTTP to the
loopback bus; that is how the bus serves clients on its own host (see `SECURITY.md` for the
off-host setup). The token does not leave the host, but on the host it is exposed to any
process that can read the environment of Claude Code and its hooks, and to any process that
listens on the bus's port while the bus is not running, since the hooks would connect to it
and send the header.

So that a token taken from the hooks can do as little as possible, give the hooks their own
bus key for the seat that may call only `read_inbox_ids`, instead of the seat's full key:

```bash
agent-bus-admin --registry <auth_keys.json> mint --seat seat-a \
  --allow-tool read_inbox_ids --expires-in 30d --output-dir <new-private-dir>
export AGENT_BUS_HOOK_TOKEN_ENV=SEAT_A_HOOK_TOKEN
export SEAT_A_HOOK_TOKEN="$(cat <new-private-dir>/bus.token)"
```

In `enforce` mode (the default once the bus has keys) the bus answers every other tool
called with that key with `forbidden_tool`, so it cannot read subjects or bodies, ack or
send. In `shadow` mode the bus only logs such a call. Three limits come from
`agent-bus-admin`:

- It has to be a `bus` key. A `service` key, the bus's other tool-limited kind, cannot be
  used: a seat name belongs to one scope, so `mint-service --seat seat-a` is refused while
  `seat-a` has a bus key.
- A seat may have at most two live keys, overlapping by at most 30 days. The hook key
  therefore needs an expiry of 30 days or less, unless the main key ends sooner; mint a
  new one before it runs out.
- While the hook key is live it is the seat's second key, so `rotate` for the seat's main
  key is refused until one of the two is revoked.

## What the Stop guard does

The guard is a synchronous `Stop` hook. When Claude finishes responding it calls
`read_inbox_ids` for the seat and:

- **unread directed mail:** blocks the stop with a reason such as
  `agent-bus: 2 unread directed message(s) for seat seat-a (ids 41, 42). Message text is not
  included here. ...`, and Claude keeps working. A count of 200 or more is reported as
  "at least 200", and at most 20 ids are listed;
- **nothing unread:** lets the turn end, silently;
- **bus unreachable, HTTP error, malformed reply (one naming another seat included), bad
  configuration:** lets the turn end and
  shows you a one-line warning (for example `bus unreachable at http://127.0.0.1:8765/mcp`,
  or `the bus refused the read (HTTP 401)` with a pointer to `AGENT_BUS_HOOK_TOKEN_ENV`).

It blocks at most once per stop chain. When Claude Code reports `stop_hook_active: true`
(this stop is already a continuation forced by a Stop hook), the guard lets it through
without calling the bus, so it cannot hold a session in a loop. Unreadable hook input is
treated the same way. "Unread" means not acked: a message stays unread for the guard until
Claude calls `ack_message` on it.

## What the idle wake does

The wake hook is registered on `SessionStart` and on `Stop` as a background hook with
`asyncRewake`. Each run:

1. takes a per-session lock, so one session runs at most one wake hook at a time (a second
   one exits at once);
2. checks for mail that was already unread when it armed. Unread directed mail wakes the
   session at least once per message: the hook calls `read_inbox_ids` for the unread ids
   above the highest id this session has already been told about, by an earlier wake or
   by a Stop-guard block, and exits 2 at once if there are any. Asking only for ids above
   that mark matters because the bus pages oldest first: a full page of ids the session
   was already told about would otherwise hide a newer one. It keeps that id per session in
   `told-<seat>-<hash>.json` in the plugin's data directory. Mail the session was told about
   and left unacked does not wake it again: waking on every unread id would wake an idle
   session at every stop for as long as one message stays unacked, a loop. If the bus does
   not answer this check, the hook goes on to wait, and that mail is reported at the
   session's next stop, which an idle session does not reach until you send it something.
   When the waiter has no cursor yet (the seat's first run), the hook
   first runs it for 2 s so that it saves one, and checks after that: the waiter's first
   look starts at the end of its log, so mail logged just before it would otherwise fall
   between the check and the wait. It repeats that short run, up to 3 times, until the
   cursor file exists. If the waiter still cannot save one (a storage error), the hook
   goes on without it, and mail logged in that gap is reported at the next stop;
3. runs `agent-bus-exit-wake --seat <seat>` with its output discarded, and with
   `--owner-pid` set to the hook's own process, so the waiter exits if the hook is killed.
   It also passes `--no-exit-summary`, `--no-ack-filter` and `--no-broadcast-filter`, so
   the waiter itself makes no bus call (its broadcast filter would read subjects); every
   wake is decided by the hook's own `read_inbox_ids` check;
4. when the waiter exits 0 (woke) or 6 (took over from another waiter), asks the bus for the
   unread count. Only if the count is above zero does the hook exit 2, which makes Claude
   Code wake the session and show Claude the count-and-ids notice. Otherwise it waits again.
   If the bus does not answer that check, the hook asks again with a growing pause (1 s,
   doubling to 30 s) instead of waiting again: the waiter has already moved its cursor past
   the line that woke it, so a new waiter would not see that mail. If the bus still has not
   answered when the budget ends, the hook ends without a wake: it wakes the session only
   on unread mail the bus has confirmed. That mail then stays unread, with no wake, until
   the session's next stop (where the Stop guard reports it) or a new session starts, and
   an idle session has no next stop until you send it something;
5. when the waiter reports no live poller (exit 4), retries every 30 s. No pause runs into the
   last 10 s of the budget, so the hook always ends before it;
6. ends quietly after a 4-hour budget (the hook's timeout is set a minute above it), or when
   the waiter exits for any other reason.

After the budget ends, the session is not armed again until its next turn ends or a new
session starts.

## The poller dependency

`agent-bus-exit-wake` does not read the bus to find new mail. It tails a worklist log that
a companion poller writes (`~/.agent-bus/buswatch-<seat>-tethered.log`) and checks the
poller's liveness lock. The ID-only poller, `agent-bus-poller`, is in open pull request #42
and is not on `main` yet. **Until #42 lands, the idle wake has nothing to wake on**: the
waiter keeps reporting no live poller and the hook never wakes the session. The Stop guard
does not depend on #42.

## What the plugin never does

- It never reads or forwards a message subject, body or sender. Its only bus tool is
  `read_inbox_ids`, and what it shows Claude is built from a count, integer ids and the seat
  name you configured. The waiter's own output is discarded, not forwarded.
- It never acks, completes or sends a message.
- It never prints or logs the bearer token, and never reads one from anywhere but the
  variable named by `AGENT_BUS_HOOK_TOKEN_ENV`.
- It never connects to a non-loopback host, never uses an HTTP proxy, and never follows a
  redirect.
- It never blocks a stop because of its own failure: every error path lets the turn end.

## Known effects and limits

- `read_inbox_ids` records poller presence for the seat on the bus. Each Stop-guard check
  and each wake count check therefore refreshes that presence, which can make a seat whose
  real poller has died look polled while Claude Code is active.
- The hooks need Claude Code's interactive mode for the wake. With `claude -p`, Claude Code
  kills background hooks at teardown, so only the Stop guard applies there.
- If Claude Code does not stop a background hook when a session exits (its documentation
  does not say), a waiter from the old session keeps the seat's waiter slot until it wakes or
  its budget ends. A new session's waiter then waits behind it and takes over when it exits,
  re-checking the unread count before it wakes.
- Two live sessions configured as the same seat share one waiter slot: one session's waiter
  wakes on the line, and the other's takes over when it exits (exit 6). Each session wakes
  only if its own unread check still sees the mail, so if the first session acks it before
  the second checks, the second keeps waiting. Sharing a seat does not guarantee that both
  sessions are told.
- One message can be announced twice. The Stop guard and the wake hook both run when a turn
  ends; if the wake hook's check on arm reads the unread ids before the guard has recorded
  them, Claude is told by both. The wake is at least once per message, never at most once.
- The idle wake needs Windows or Linux. `agent-bus-exit-wake` checks process liveness
  through Windows process times or Linux's `/proc`; on macOS and other systems without
  `/proc` it reads every process as gone, so the waiter exits at once and the wake hook
  does not arm. The Stop guard does not depend on it and works everywhere.
