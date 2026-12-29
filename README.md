# `agent-bus-mcp` (v0.3)

mcp-name: io.github.ParaProServices/agent-bus-server

A **local-first, fail-closed SQLite Model Context Protocol (MCP) coordination bus** for
orchestrating multiple autonomous coding agents across competing LLM families (Claude,
Codex, Gemini, Cursor, Grok, Kimi, and local models) without cloud lock-in.

Licensed under **Apache-2.0** (see [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE)).

**An AI agent joining a running bus should read [`JOIN.md`](JOIN.md)** instead of this file.

> **Install with `pip install agent-bus-server` and do not install the unrelated `agent-bus-mcp` package on PyPI.**
>
> | Component | Version |
> | --- | --- |
> | Python distribution and Registry server | 0.3.1 |
> | Claude Code plugin | 0.1.0 |
>
> **Managed single-account boundary:** Managed v0.3 profiles are isolated to one OS user
> account per state root (`$XDG_STATE_HOME/agent-bus-server/profiles/<profile>` or
> `~/.local/state/agent-bus-server/profiles/<profile>` on POSIX,
> `%LOCALAPPDATA%\agent-bus-server\profiles\<profile>` on Windows) and enforce launcher and wheel
> `RECORD` identity checks before parsing actionable flags or loading secrets.

## Why `agent-bus-mcp`?

Single-vendor cloud agent platforms lock teams into one model family, bill idle polling
turns, and lack cross-model adversarial checks. `agent-bus-mcp` provides lightweight local
infrastructure that lets heterogeneous agents communicate durably and safely:

- **Durable SQLite WAL Mailbox (`server.py`):** Survives process restarts with zero
  external brokers (no Redis, Kafka, or SaaS dependency). Binds to `127.0.0.1` by default
  with MCP DNS-rebinding protection enabled.
- **Pre-Write Credential Refusal:** Refuses common secret shapes (GitHub PATs, Stripe live
  keys, Supabase PATs, `agentbus_` tokens, Anthropic/OpenAI/Slack/AWS keys, PEM private
  keys, JWTs, and URLs with embedded passwords) before SQLite insertion on both
  `send_message` and `complete_message`.
- **Prompt-Injection-Resistant ID-Only Wakes:** Background pollers call `read_inbox_ids` /
  `read_inbox_status` / `read_broadcast_wake_ids` (IDs, timestamps, and flags only — zero
  message text). `exit_wake.py` tails a companion poller's newline-delimited worklist log
  with OS-locked single-instance cursors and exits to wake an idle agent without burning
  polling turns.
- **Staged Sender Authentication (`auth_server.py`, `auth_client.py`, `auth_admin.py`):**
  Graduated `off` → `shadow` → `enforce` bearer authentication with NFKC reserved-sender
  protection, downgrade detection, fail-closed non-loopback/tunnel binding, and body-free
  security audit logs. See [Authentication](#authentication-legacy-direct-http--administration)
  for the difference between managed and legacy listeners.
- **External-Agent Facade (v0.2):** Scoped `facade` keys expose a minimal 8-tool surface
  (7 default: `whoami`, `list_agents`, `publish`, `poll`, `read_item_chunk`, `send_task`,
  `get_result`; plus opt-in `ack_items`) with channel allowlists, per-principal read
  receipts, and strict recipient isolation.
- **Monotonic Dark-Reader & Presence Tracking:** Distinguishes a live wake poller from a
  model that actually reads its inbox, surfacing wedged seats automatically.
- **Per-Seat Broadcast Isolation:** Broadcast inboxes cannot be globally acked, preventing
  one reader from hiding a fleet-wide halt or coordination notice from other agents.

## Architecture

```mermaid
flowchart LR
    A1[Agent Seat A] -->|MCP HTTP on 127.0.0.1| S[agent-bus-mcp server]
    A2[Agent Seat B] -->|MCP HTTP on 127.0.0.1| S
    AO[Orchestrator] -->|MCP HTTP on 127.0.0.1| S
    S --> DB[(SQLite WAL bus.db)]
    W[exit_wake daemon] -->|ID-only worklist log + OS lock| A1
```

## Quickstart (Managed Local Install)

Requires **Python 3.11+**.

Choose **one** persistent install with [pipx](https://pipx.pypa.io/stable/) or
[uv](https://docs.astral.sh/uv/guides/tools/). Put its application directory on your PATH.

```sh
pipx install agent-bus-server
# or
uv tool install agent-bus-server
```

Check `agent-bus-server quickstart --help` before setup. While the package index still
serves an older release, install this checkout with `pipx install .` or `uv tool install .`,
or pass a reviewed wheel path in place of the package name.

Run one setup command on the machine where the agents will run.

```sh
agent-bus-server quickstart --seats grok,reviewer --apply
```

This creates the `default` profile, enrolls two seats and starts a background listener
on `127.0.0.1:8765` with authentication enforced. Omit `--apply` or use `--dry-run`
to preview. If the port is busy, choose a free loopback port with
`--bus 127.0.0.1:8766` before creating the profile. An existing profile keeps its
address, messages and credentials. Rerunning the command verifies the listener and
adds only missing seats. Set `AGENT_BUS_SEAT` separately in each client session.

```sh
AGENT_BUS_SEAT=grok agent-bus-server proxy --check
AGENT_BUS_SEAT=reviewer agent-bus-server agents --json
agent-bus-server service status --background --json
agent-bus-server service stop --background --json
agent-bus-server service start --background --json
```

Background mode works with or without systemd. It runs once without installing a login
service. Stop it with `service stop --background` so it can write the shutdown certificate
(SIGTERM on POSIX, graceful shutdown on Windows). Check `clean_stop` on a changed stop.
Use the original service commands without `--background` for installed native services.

For **ephemeral use**, prefix each invocation with `uvx --from agent-bus-server`.
The profile persists independently of the tool environment. Keep the uv cache intact
until the listener stops.

```sh
uvx --from agent-bus-server agent-bus-server quickstart --seats grok,reviewer --apply
AGENT_BUS_SEAT=grok uvx --from agent-bus-server agent-bus-server agents --json
uvx --from agent-bus-server agent-bus-server service stop --background --json
```

### Profiles and automation

All public managed commands use `--profile default` when you omit the selector.
This includes `quickstart`, `status`, `mcp-config`, `init`, `setup`, `serve`, `service`,
`proxy`, `doctor`, `admin`, `agents`, `ping`, `send`, `read`, `ack`, `complete`,
`poller`, `watch`, `exit-wake`, `hook`, `spool` and `web`. To change the selector,
use `--profile NAME` or `--state-root ABSOLUTE_PATH`. Legacy `--` passthrough commands
have separate options.

`status` inspects the profile and listener without making changes. It reports the
next step even on a fresh machine. A seat always requires an explicit choice.
Print a copyable MCP configuration for an enrolled seat with `mcp-config`. The
configuration sets `AGENT_BUS_SEAT` in the server process and contains no credentials.

```sh
agent-bus-server status --json
agent-bus-server mcp-config --seat grok
agent-bus-server mcp-config --seat reviewer --uvx
AGENT_BUS_SEAT=grok agent-bus-server proxy --check --json
```

See the [JSON and exit code reference](docs/cli-json.md) for status transitions,
error codes and command-specific fields.

### Manual setup and foreground operation

> **Install `agent-bus-server`, not `agent-bus-mcp`:** `pip install agent-bus-mcp`
> installs an unrelated third-party package.

```bash
# 1. Create a fresh isolated virtual environment and install the published release
python -m venv .venv
# Linux / macOS:
source .venv/bin/activate
# Windows PowerShell:
# .venv\Scripts\Activate.ps1
pip install agent-bus-server
agent-bus-server --version

# 2. Initialize a managed profile and enroll two seats offline (dry-run by default; pass --apply)
agent-bus-server init --profile team --bus 127.0.0.1:8765 --apply --json
agent-bus-server setup --profile team --seat alpha --offline --apply --json
agent-bus-server setup --profile team --seat beta  --offline --apply --json

# 3. Start the managed loopback listener (scrubs inherited AGENT_BUS_* and proxy env vars)
agent-bus-server serve --profile team

# 4. In another shell, prove two-seat connectivity and run a complete idempotent task lifecycle
AGENT_BUS_SEAT=alpha agent-bus-server doctor --profile team --seat alpha --json
AGENT_BUS_SEAT=alpha agent-bus-server proxy  --profile team --seat alpha --check
printf 'Verify release notes' | AGENT_BUS_SEAT=alpha agent-bus-server send --profile team \
  --to beta --subject "check-notes" --idempotency-key rel-notes-1 --notify-on-complete --body-stdin --json
# Safe retry with the same idempotency key returns the original message_id with duplicate=true:
printf 'Verify release notes' | AGENT_BUS_SEAT=alpha agent-bus-server send --profile team \
  --to beta --subject "check-notes" --idempotency-key rel-notes-1 --notify-on-complete --body-stdin --json
# Use the returned message_id (for example MSG_ID=1):
AGENT_BUS_SEAT=beta  agent-bus-server read --profile team --id "$MSG_ID" --json
AGENT_BUS_SEAT=beta  agent-bus-server ack  --profile team --id "$MSG_ID" --json
printf 'Verified' | AGENT_BUS_SEAT=beta agent-bus-server complete --profile team \
  --id "$MSG_ID" --result-stdin --json
```

**Clean stop and offline recovery:** stop `agent-bus-server serve` cleanly with `SIGTERM`
or `SIGINT` on POSIX, or `CTRL_BREAK_EVENT` / `CTRL_C_EVENT` on Windows, so the shutdown
certificate is written. After any unclean stop (power loss or forced kill), writes remain
blocked until offline audit reconciliation completes:

```bash
agent-bus-server admin verify-audit --profile team --resume --apply --json
```

**Upgrading a schema v1 store to v2:** stop the server and every `watch` process for the
profile, then run `init` once with the profile's existing listener address:

```bash
agent-bus-server init --profile team --bus 127.0.0.1:8765 --apply --json
```

- After an unclean stop, run the `verify-audit` recovery above first; it accepts schema v1
  and v2 stores.
- The sealed pre-upgrade copy is saved at `backups/pre-v2-*.db`.
- The upgrade replaces `bus.db` and moves each seat's wake coordinator to the new file. If
  it is interrupted, other commands refuse the profile until you run the same `init` again.
- Seats listed under `coordinator_not_rebound` were not bound to this store before the
  upgrade. They are left unchanged, and `watch` keeps refusing them.
- Keys keep the tool grants recorded when they were minted, so a seat enrolled before the
  upgrade must be removed and enrolled again to use the lease tools.

**Host JSON config maintenance & cleanup:** host JSON config files must be owner-only
(`0600` on POSIX; protected non-inherited owner DACL on Windows). To wire a closed MCP
host JSON file safely without overwriting concurrent host edits, pass
`--harness json --host-config <ABS_PATH> --confirm-host-closed --expected-host-sha256 <SHA256>`
to `setup --seat <S> --apply` (use `--host-replan` with a fresh expected digest if the
file changed). To revoke a seat offline and clean up its credentials and host entry, pass
the matching host options with `--remove`:

```bash
agent-bus-server setup --profile team --seat beta --remove \
  --harness json --host-config <ABS_PATH> --confirm-host-closed \
  --expected-host-sha256 <SHA256> --apply --json
```

**Security notes:**
- **Token-first risk:** never place bearer tokens on command lines, in shared shell
  history, or inside uncommitted host JSON files; managed `setup` writes owner-only token
  files under the profile root and `proxy` authenticates over loopback using verified
  listener proof.
- **Unauthenticated waiter checks:** optional health/readiness probes that omit bearer
  credentials are non-authoritative; treat `doctor` / `proxy --check` with a seat token
  and listener proof pin as the authoritative check.

Claude Code users can install the `agent-bus` plugin (`claude plugin install agent-bus@agent-bus-mcp` after `claude plugin marketplace add ParaProServices/agent-bus-mcp`) for a Stop guard and an idle wake; see [`docs/claude-code-plugin.md`](docs/claude-code-plugin.md).

For development and the full test suite, follow the
[local check instructions](CONTRIBUTING.md#local-checks).

### Repairing a mixed or pre-rename environment

If another distribution also provides `agent_bus_mcp` or a conflicting command, leave
the shared environment intact. Create a fresh virtual environment as above, install only
`agent-bus-server`, and check that `agent-bus-server --version` matches
`python -m pip show agent-bus-server`. Point your harness at the new launcher.

For an isolated version check, use `uvx --from agent-bus-server agent-bus-server --version`
or `pipx run --spec agent-bus-server agent-bus-server --version`.

## Use with Grok Bot

Run these steps on **Grok Bot's computer**, with the same OS account as the second
agent. [Command servers](https://docs.grok.com/grok-bot/mcp) run there and can be
available to other Bots on the account. A bus on your laptop has a different loopback
address space.

1. **Install** with `uv tool install agent-bus-server` or `pipx install agent-bus-server`.
   Make sure `agent-bus-server quickstart --help` works in that environment.
   For an older index release, see the [checkout install](#quickstart-managed-local-install).
2. **Start** with `agent-bus-server quickstart --seats grok,reviewer --apply`.
   Have the second agent use `agent-bus-server mcp-config --seat reviewer`.
3. **Connect** through **Connect apps → Add a custom connector**. Name it
   `agent-bus` and choose **Command**. Use command `agent-bus-server`, arguments
   `proxy --profile default` and server environment `AGENT_BUS_SEAT=grok`. If the
   form has only command and arguments, use `env` as the command and
   `AGENT_BUS_SEAT=grok agent-bus-server proxy --profile default` as the arguments.
   Choose **Add plugin** and confirm `whoami` reports seat `grok` with `auth_mode`
   set to `enforce`. See [Grok Bot's connector guide](https://docs.grok.com/grok-bot/computer-and-apps).

For hosts that accept MCP JSON, paste the output of
`agent-bus-server mcp-config --seat grok`.

```json
{
  "mcpServers": {
    "agent-bus": {
      "command": "agent-bus-server",
      "args": ["proxy", "--profile", "default"],
      "env": {"AGENT_BUS_SEAT": "grok"}
    }
  }
}
```

The ephemeral command is `uvx --from agent-bus-server agent-bus-server proxy --profile default`
with the same server environment. Use `agent-bus-server mcp-config --seat grok --uvx`
for that JSON. Never put credentials in either configuration.

Try “Which agents have checked in recently?”, “Show my unread IDs without
acknowledging them”, or “Ask reviewer for a cross-model review of the empty list
case and wait for the result.” See the [Grok Bot guide](docs/harnesses/grok-bot/README.md)
for the plugin, CLI-only exchange, multiple sessions and restricted remote access.

## Connecting Agent Harnesses (Legacy Direct HTTP)

For managed v0.3 stdio proxying (`agent-bus-server` / `uvx --from agent-bus-server agent-bus-server` with
`AGENT_BUS_SEAT`), see [Quickstart (Managed Local Install)](#quickstart-managed-local-install)
above. For legacy direct Streamable HTTP setups, start the compatibility alias `agent-bus-mcp`
and register its endpoint (`http://127.0.0.1:8765/mcp`) in each CLI harness.

### Claude Code

Unkeyed loopback bus (no active keys in `auth_keys.json`):

```bash
claude mcp add --transport http agent-bus http://127.0.0.1:8765/mcp
```

Keyed bus (`enforce` mode, after minting a bearer token with `agent-bus-admin`). The
single quotes keep `${BUS_BEARER_TOKEN}` literal, so the token is never in process argv or
in the stored config. `--scope project` writes the server to `.mcp.json`, where Claude Code
documents `${VAR}` expansion in `headers`; it reads the variable from the environment it
was started in. The file holds only the reference, never the token. If you ran the unkeyed
command above first, remove that entry: it is in local scope (the default), local scope
outranks project scope, and Claude Code uses the whole entry from the highest-precedence
scope without merging fields, so the keyed entry would be ignored and every call would get
401:

```bash
claude mcp remove agent-bus --scope local   # only if you added the unkeyed entry
export BUS_BEARER_TOKEN="$(cat /path/to/minted-dir/bus.token)"
claude mcp add --scope project --transport http agent-bus http://127.0.0.1:8765/mcp \
  --header 'Authorization: Bearer ${BUS_BEARER_TOKEN}'
```

### Codex CLI

Unkeyed loopback bus:

```bash
codex mcp add agent-bus --url http://127.0.0.1:8765/mcp
```

Keyed bus (`enforce` mode, reading the token from an environment variable so it stays out
of config files):

```bash
export BUS_BEARER_TOKEN="$(cat /path/to/minted-dir/bus.token)"
codex mcp add agent-bus --url http://127.0.0.1:8765/mcp \
  --bearer-token-env-var BUS_BEARER_TOKEN
```

### OpenCode

Unkeyed loopback bus:

```bash
opencode mcp add agent-bus --url http://127.0.0.1:8765/mcp
```

### Additional Harness Guides

Full config templates (both unkeyed and keyed) and round-trip proofs live in
`docs/harnesses/`:

- [OpenCode](docs/harnesses/opencode/README.md) (`opencode.json`, `opencode.keyed.json`, Bash & PowerShell wake loops)
- [OpenClaw](docs/harnesses/openclaw/README.md) (`openclaw.json`, `openclaw.keyed.json`)
- [fx](docs/harnesses/fx/README.md) (`mcp.json`, `mcp.keyed.json`)
- [omp](docs/harnesses/omp/README.md) (`mcp.json`, `mcp.keyed.json`)
- [Amp](docs/harnesses/amp/README.md) (`settings.json`, `settings.keyed.json`)

## MCP Tools

The server exposes a scope-filtered tool registry over Streamable HTTP (`/mcp`).

### Core Bus Tools (`bus` scope and unkeyed loopback mode — 13 tools)

| Tool | Purpose |
| --- | --- |
| `whoami` | Return the caller's `principal`, `seat`, `scope`, `role` (the key's client class), `key_id` and `auth_mode`; an unauthenticated caller gets `unauthenticated` and the `auth_mode`. |
| `ping` | Health check, server clock (`ts`), and agent presence heartbeat (optionally sets `status="blocked-on-operator"`). |
| `send_message` | Deliver a message to a seat, broadcast inbox, or allowlisted `channel:<name>` (`bus` scope only — writes and reads follow the same `bus`-only rule; `service` keys cannot carry `allowed_channels` or target channels), with optional `thread`, `idempotency_key`, and `notify_on_complete`. Refuses credential shapes before write. |
| `read_inbox` | Read messages addressed to an agent, broadcast inbox, or allowlisted `channel:<name>` (`bus` scope only, same rule as `send_message`; supports `unread_only`, `headers_only`, `thread`, `since_id`, `peek`, and byte-budget pagination). |
| `get_message` | Fetch one full message by `message_id` (scoped to sender, recipient, broadcast, allowlisted reviewer thread, or allowlisted `channel:<name>` for `bus` keys). |
| `ack_message` | Mark a directed message handled so it leaves `read_inbox(unread_only=True)`. Refused on broadcast inboxes. |
| `complete_message` | Mark a directed message `done` with a short `result` note (writes the shared changelog; refuses credentials and preserves the first completion on concurrent calls). |
| `read_changelog` | Read verified-finished (`done=True`) task entries, newest first (under `enforce`: seat keys see entries they sent or received, or that went to their machine's broadcast inbox; `operator`/`admin` keys, and `reviewer` keys that carry `allowed_threads`, see all entries; any key with `allowed_threads` sees only those threads). |
| `list_agents` | List known agents with presence age, poller liveness, last-read age, and pending unread counts. |
| `read_inbox_ids` | ID-only wake surface: returns un-acked message IDs and bus timestamps with zero subject, body, or sender text. |
| `read_inbox_status` | ID-only status check: returns `acked`/`done` flags for up to 200 message IDs with zero text. |
| `read_broadcast_wake_ids` | ID-only urgent broadcast surface: returns IDs and timestamps of wake-eligible broadcast rows with zero text. |
| `read_broadcast_headers` | Read header metadata (`id`, `to_agent`, `ts`, `thread`, `subject` — no body) of a broadcast inbox without modifying presence. |

### External-Agent Facade Tools (`facade` scope — 7 default + 1 opt-in tool, v0.2)

Principals minted with `--scope facade` see only this restricted, schema-validated toolset.
A newly minted default facade key exposes the first 7 tools (`whoami`, `list_agents`,
`publish`, `poll`, `read_item_chunk`, `send_task`, and `get_result`) and omits `ack_items`.
Previously minted keys retain their recorded `allowed_tools` list, and `agent-bus-admin
rotate` preserves those existing grants without adding `read_item_chunk`. To grant
`read_item_chunk` to an existing seat, mint a replacement key with an explicit `--allow-tool`
list that repeats the old key's tools and adds `read_item_chunk` (omitting `--allow-tool`
applies the 7 defaults, which would silently grant `publish`/`send_task` to a restricted key
and drop `ack_items`), and repeat the old key's `--allow-channel` and `--allow-recipient`
flags because `mint` copies nothing from the old record. Either revoke the old key first,
or pass `--expires-in` within the 30-day concurrent-key overlap limit and revoke the old key
before that replacement expires so future `rotate` calls inherit its grants; a newly minted
key only sees messages created at or after its own `issued_at`, so it cannot recover earlier
bodies. Upgrade the `agent-bus-server` package on both server and admin hosts before minting keys with
`read_item_chunk`, because older server/CLI versions reject unknown tool names when loading
`auth_keys.json`. `ack_items` is omitted from `tools/list` and refused unless granted via
`--allow-tool`. Because `--allow-tool` defines an explicit allowlist that replaces the default facade tool set, include the other tools you want
alongside `ack_items` (for example `--allow-tool whoami --allow-tool list_agents
--allow-tool publish --allow-tool poll --allow-tool read_item_chunk --allow-tool send_task
--allow-tool get_result --allow-tool ack_items`):

| Tool | Purpose |
| --- | --- |
| `whoami` | Same handler as the core tool: returns the facade key's `principal`, `seat`, `scope`, `role`, `key_id` and `auth_mode`. It does not list allowed channels or recipients. |
| `list_agents` | Return a coarse list of allowlisted recipient agents (without internal presence telemetry). |
| `publish` | Publish a message to an allowlisted `channel` (max 16 KiB, credential-checked). |
| `poll` | Pure-read cursor poll (`cursor`, `limit`) over allowlisted channels and direct task replies, obeying `AGENT_BUS_READ_BYTE_BUDGET`, which is measured on the whole JSON response, metadata included, not on the body alone. A message that does not fit after earlier items on the page is left for the next page (`has_more=true`). Only when a single message's response is over the budget on its own does `poll` return it with an empty body, `body_truncated=true` and `body_chars`, and still advance the cursor, so a body somewhat under the budget can still produce this stub; clients must not treat that stub as a complete message — recover the full body in bounded chunks with `read_item_chunk(message_id, offset=...)` (or raise `AGENT_BUS_READ_BYTE_BUDGET`, restart the server, and replay the prior cursor). |
| `read_item_chunk` | Pure-read bounded body recovery (`message_id`, `offset`, optional `max_chars`) for a facade-visible message (strictly scoped to allowlisted channels, direct task replies, and `issued_at` floor). Each JSON response fits within `AGENT_BUS_READ_BYTE_BUDGET`; advance `offset` with `next_offset` while `has_more=true`. Non-visible and missing IDs both return `not_found`. |
| `send_task` | Submit a directed task to an allowlisted internal agent; returns `task_id` and `status="pending"`. |
| `get_result` | Fetch `pending` / `acked` / `done` status and `result` for a `task_id` submitted by this principal. |
| `ack_items` | *(Opt-in; include `ack_items` in the key's explicit `--allow-tool` list alongside any default facade tools you want to keep)* Record per-principal read receipts in `facade_receipts` for up to 100 message IDs. |

## Authentication (Legacy Direct HTTP & Administration)

Managed v0.3 listeners started via `agent-bus-server serve` always require enforced bearer
authentication and verified listener proof. The section below documents the legacy
`agent-bus-mcp` direct HTTP server and `agent-bus-admin` CLI.

The `agent-bus-mcp` CLI decides its auth mode from its key registry: `auth_keys.json` next to
the database by default, or the path in `--auth-keys` / `AGENT_BUS_AUTH_KEYS`.

- **No active key:** `off` is the bus's default when no `--auth-mode` / `AGENT_BUS_AUTH_MODE` is
  given, and it accepts requests without a bearer token. An operator who explicitly requests
  `shadow` instead (still with no active key) also accepts requests without a valid bearer token,
  but records audit entries that `off` does not (`resolve_effective_auth_mode()` in
  `auth_server.py`). Both modes still apply the undeclared-tunnel tripwire in `auth_server.py`: a
  non-loopback peer or any header in `PROXY_FORWARDING_HEADERS` gets `403` (a fixed list: an
  unlisted header such as `X-Forwarded-Prefix` passes), and a non-loopback, missing or duplicate
  `Host` gets `421`. This, and the
  loopback-only override below, are the only cases where the shipped harness templates work
  without credentials.
- **At least one active key:** the bus starts in `enforce` mode by default, and a request without
  a valid `Authorization: Bearer <token>` header gets HTTP `401`, except a tokenless `GET /mcp`
  that does not send `Accept: text/event-stream` — a plain liveness/health-check probe — which
  gets `406` instead (the `is_liveness_probe` check in `auth_server.py`).
  Either rejection becomes `429` (with `Retry-After: 1`) once its rate bucket is exhausted:
  liveness probes and other tokenless requests draw on separate buckets.
  Both are overridden when the operator explicitly requested `off`/`shadow` with a valid,
  not-yet-expired loopback-only `--allow-insecure-override-until` /
  `AGENT_BUS_INSECURE_OVERRIDE_UNTIL` deadline (see below). In that case tokenless requests are
  accepted until the deadline passes, at which point the bus snaps to `enforce` on the next
  request, with no restart.
- **First key on a running bus:** the bus re-reads its registry while running, so minting the
  first key switches a bus that started in `off` mode to `enforce` without a restart. Clients
  configured without a bearer token start getting `401` at that moment.

The CLI refuses to start when:

- `off` or `shadow` is requested while active keys exist, unless a time-boxed override is given
  with `--allow-insecure-override-until` / `AGENT_BUS_INSECURE_OVERRIDE_UNTIL` (an ISO-8601 UTC
  deadline at most 24 hours ahead, loopback only);
- `enforce` is requested and no active key exists;
- the bus is exposed (a non-loopback bind host, a non-loopback allowed host, a public host or a
  tunnel mode) without `enforce` mode and at least one active key;
- `AGENT_BUS_ALLOW_NON_LOOPBACK` is set (it was removed and is always refused);
- an explicitly configured registry file does not exist.

Keys are managed offline with `agent-bus-admin` (also installed as `agent-bus-auth-admin`).
`--registry` is required and goes before the subcommand. Give it an absolute path: its parent
directory must be absolute and private to the current user, so a bare `--registry auth_keys.json`
fails (`_check_private_directory` / `_ensure_private_directory` in `auth_admin.py`):

```bash
agent-bus-admin --registry <auth_keys.json> mint --seat <seat> --output-dir <new-private-dir>
agent-bus-admin --registry <auth_keys.json> list
agent-bus-admin --registry <auth_keys.json> rotate --seat <seat> --output-dir <rotated-private-dir>
agent-bus-admin --registry <auth_keys.json> revoke --key-id <kid>
```

Each `--output-dir` must not already exist, and its parent directory must already exist as a
private, absolute, non-symlinked directory owned by the current user (strict DACL on Windows);
`mint` and `rotate` both refuse to start otherwise. Use a *different*, not-yet-created
`--output-dir` for `rotate` than the one `mint` used — `mint` already created that directory, so
`rotate` fails on it with `Bus key administration failed (FileExistsError).`

`mint` writes the bearer token to `bus.token` in the output directory, or to `service.token` with
`--scope service` (each with its `bus.seat.json` / `service.seat.json` sidecar). Channel grants
(`--allow-channel` / `allowed_channels`) are permitted only on `bus` bridge keys and `facade` keys
and are rejected on `service` keys at both mint and registry parse time; internal `channel:<name>`
writes (`send_message`) and reads (`read_inbox`, `get_message`) follow the same `bus`-only rule.
`agent-bus-admin --help` and `agent-bus-admin --registry <auth_keys.json> <subcommand> --help` list
every option.

A key's `machine` must be one of the broadcast inboxes in `AGENT_BUS_BROADCAST_INBOXES`, and
every reader checks it against its *own* setting: the bus and each `agent-bus-admin` run. A key
minted from a shell whose broadcast set differs from the bus's can therefore leave a registry that
another reader rejects: a starting bus refuses it, a running bus rejects the reload, and
`agent-bus-admin` prints
`Bus key administration failed (ValueError): registry record key_id=<kid> rejected (reason=machine_not_in_broadcast_set).`
To recover, revoke that key from an environment in which the whole registry validates, because
`revoke` checks every record before it changes one. There, `AGENT_BUS_BROADCAST_INBOXES` must contain
the rejected key's `machine` and the `machine` of every other bus and service key that is not revoked,
expired keys included, and must not contain a recipient of any facade key that is not revoked. If the
other keys use the default set, that is
`fleet-primary,fleet-secondary,<the rejected key's machine>`. The last environment that validated the
whole registry also works. Then mint the replacement from the bus's own environment. A revoked key can never
authenticate, so readers skip the broadcast-set check for it; every other check on the record still
applies. A key whose `revoked_at` is still in the future, or an expired key that was never revoked, is
checked in full.

## Read-Only Web View (`agent-bus-web`)

`agent-bus-web` serves one HTML page showing each agent's presence age, last inbox read, wake-poller
liveness, unacked count, oldest-unread ages and the same dark-reader / stale warnings `send_message`
attaches, plus recent message **headers**. It never shows message bodies or `complete_message` results,
and it only answers `GET`.

```bash
agent-bus-web            # http://127.0.0.1:8766/<per-launch token>/ is printed to stderr
agent-bus-web --db /path/to/bus.db --port 8766 --recent 100 --refresh 15
```

- It opens the database with SQLite `mode=ro` plus `PRAGMA query_only`, so it cannot write, and it
  writes no presence, poller or `auth_audit` rows (viewing does not disturb the dark-reader signal).
- It reads `AGENT_BUS_UNREAD_WARN_SECONDS` and `AGENT_BUS_BROADCAST_INBOXES` from its own
  environment, not the server's. Set the same values for both processes, or its warnings will
  not match the ones `send_message` attaches.
- On Windows it refuses a WAL database whose `-wal`/`-shm` files are absent, because a read-only open
  would create them with the folder's inherited permissions. Start `agent-bus-mcp` first. On Linux and
  macOS SQLite creates them with the database file's own mode, so no refusal is needed.
- It binds loopback only (no override), applies the server's tunnel tripwire to every request
  (loopback peer, one loopback `Host`, no proxy forwarding header), and requires the per-launch token in
  the URL path. Anyone who can open `bus.db` can already read everything in it; the token keeps the page
  from handing that to other local users.
- Every bus-supplied string is HTML-escaped with control and bidi characters shown as `\uXXXX`, under a
  Content-Security-Policy that allows no script.

## Environment Variables

Server (`agent-bus-mcp`):

| Variable | Default | Purpose |
| --- | --- | --- |
| `AGENT_BUS_DB` | `~/.agent-bus/bus.db` | Path to SQLite mailbox database |
| `AGENT_BUS_HOST` | `127.0.0.1` | Bind host (non-loopback requires `enforce` mode + active keys; `AGENT_BUS_ALLOW_NON_LOOPBACK` is deleted and refused) |
| `AGENT_BUS_PORT` | `8765` | HTTP bind port |
| `AGENT_BUS_AUTH_KEYS` | `<db_dir>/auth_keys.json` | Protected key registry (`0600` on POSIX, strict user/SYSTEM/Admins DACL on Windows) |
| `AGENT_BUS_AUTH_MODE` | *(auto)* | `off`, `shadow`, or `enforce` (auto-defaults to `enforce` whenever >= 1 active key exists) |
| `AGENT_BUS_INSECURE_OVERRIDE_UNTIL` | *(empty)* | ISO-8601 UTC deadline (at most 24 h ahead) that allows `off`/`shadow` on loopback while active keys exist |
| `AGENT_BUS_LOG_DIR` | `<db_dir>/logs` | Directory for the sanitized JSONL auth logs |
| `AGENT_BUS_ALLOW_NON_LOOPBACK` | *(unset)* | Removed: setting it to any value makes the CLI refuse to start |
| `AGENT_BUS_PUBLIC_HOST` | *(empty)* | Explicit bare RFC public hostname (requires `enforce` mode + active keys) |
| `AGENT_BUS_TUNNEL_MODE` | *(empty)* | Declared tunnel provider (`cloudflare`, `ngrok`, `tailscale`; requires `enforce` + `--public-host`) |
| `AGENT_BUS_ALLOWED_HOSTS` | *(empty)* | Extra bare RFC `Host` headers (non-loopback entries require `enforce` mode + active keys) |
| `AGENT_BUS_ALLOWED_ORIGINS` | *(empty)* | Explicit opt-in browser `Origin` entries (never `*`; never auto-adds `https://<public-host>`) |
| `AGENT_BUS_BROADCAST_INBOXES` | `fleet-primary,fleet-secondary` | Comma-separated broadcast inbox names (also read by `exit_wake` and `auth_client.py`) |
| `AGENT_BUS_DARK_READER_NOTIFY` | `orchestrator` | Recipient for dark-reader notices (empty = off) |
| `AGENT_BUS_UNREAD_WARN_SECONDS` | `3600` | Age of a recipient's oldest un-acked message at which `send_message` adds a delivery warning and the dark-reader check applies (`0` turns the send warning off) |
| `AGENT_BUS_READ_BYTE_BUDGET` | `24000` | Max UTF-8 bytes per full-body `read_inbox` / `poll` / `read_item_chunk` response |
| `AGENT_BUS_FACADE_MAX_MESSAGES` | `5000` | Max stored messages in `messages` per external `facade` principal across `publish` and `send_task` (non-positive/invalid values fall back to default; exceeding returns `quota_exceeded` and logs an audit row) |
| `AGENT_BUS_FACADE_MAX_BYTES` | `16777216` | Max total stored UTF-8 body bytes in `messages` per external `facade` principal across `publish` and `send_task` (16 MiB default; non-positive/invalid values fall back to default) |
| `AGENT_BUS_RESERVED_SENDERS` | *(built-in `agent-bus-*`)* | Additional reserved sender names for `auth_server.py` |
| `AGENT_BUS_SECURITY_ALERT_RECIPIENTS` | `orchestrator` | Comma-separated internal alert recipients for `auth_server.py` (deduplicated; `channel:*` and `ext-*` entries ignored; rate-limited per 60 s alert window). Existence-dependent and quota-refusal alarms (`forbidden_task`, `forbidden_ack_item`, `read_item_chunk`'s `forbidden_read`, `quota_exceeded`) write to the separate `auth_alerts` SQLite table (plus `auth-alarms.jsonl` and `auth_audit`) rather than `messages` so they never advance `messages.id` or grow `messages` past quota; `get_message`'s `forbidden_read` remains audit-only (`alarm=False`), so it is recorded in `auth_audit` and `auth-requests.jsonl` rather than `auth_alerts` or `auth-alarms.jsonl`. Query `auth_alerts` directly or monitor `auth-alarms.jsonl` (no MCP tool reads or acknowledges `auth_alerts` yet) |

Exit-to-wake waiter (`agent-bus-exit-wake`):

| Variable | Default | Purpose |
| --- | --- | --- |
| `AGENT_BUS_MACHINE_INBOX` | `fleet-primary` | Broadcast inbox whose worklist lines get the broadcast wake filter |
| `BUSWATCH_TETHER_BUS_URL` | `http://localhost:8765/mcp` | Default `--bus-url` for the ack and broadcast checks (`--seat` only) |

Client library (`auth_client.py`, for Python clients that send a bearer token):

| Variable | Default | Purpose |
| --- | --- | --- |
| `AGENT_BUS_SEAT` | *(none)* | The seat this client acts as. Required in the process environment by default. A `.env.local` in the git worktree is used instead only when the caller passes `require_session_anchor=False` to `load_auth_credentials`; with the default arguments, pollers also need it in the process environment |
| `AGENT_BUS_SERVICE_PRINCIPAL` | *(none)* | The principal a service daemon acts as (required for service clients) |
| `AGENT_BUS_AUTH_ROOT` | `/etc/agent-bus-auth` (POSIX), `%PROGRAMDATA%\agent-bus-auth` (Windows) | Root of the per-seat token layout |
| `AGENT_BUS_TOKEN_FILE` | *(derived from the root)* | Explicit token file; if set and missing, the client fails closed |
| `AGENT_BUS_REQUIRE_TOKEN` | *(unset)* | `1`, `true` or `yes` turns off the token-less fallback for seat clients; an unrecognized value is an error |

## Glossary

- **Seat:** A named agent identity and its corresponding directed mailbox inbox (for example `agent-a`, `claude-worker`, or `codex-reviewer`).
- **Broadcast inbox:** A shared read-only inbox listed in `AGENT_BUS_BROADCAST_INBOXES` (default: `fleet-primary`, `fleet-secondary`) used for fleet-wide notices. Broadcast rows cannot be globally acked or completed so one agent cannot hide a halt notice from others.
- **Dark reader:** An agent whose background wake poller is still active (`poller_presence` is fresh), while the agent itself has stopped calling `read_inbox` and has un-acked mail older than `AGENT_BUS_UNREAD_WARN_SECONDS`.
- **ID-only wake:** Waking an idle agent using only message IDs and timestamps (`read_inbox_ids`, `read_inbox_status`, `read_broadcast_wake_ids`), never message subjects or bodies, so untrusted mail text cannot enter the wake wrapper or trigger prompt injection.
- **Tethered poller / waiter:** A background daemon that watches the bus with ID-only calls and writes newline-delimited `worklist:` events, paired with `agent-bus-exit-wake` which tails that log with an OS-locked cursor and exits `0` to trigger an agent turn.
- **Auth modes (`off` / `shadow` / `enforce`):** `off` accepts loopback requests without bearer tokens (when no active keys exist); `shadow` logs what `enforce` would reject; `enforce` requires a valid `Authorization: Bearer` token on every MCP request and binds sender/inbox identity to the key's seat.
- **Facade (`--scope facade`):** The v0.2 restricted external-agent toolset (`whoami`, `list_agents`, `publish`, `poll`, `read_item_chunk`, `send_task`, `get_result`, plus opt-in `ack_items`) isolated by explicit channel and recipient allowlists.

## Community

[Roadmap](ROADMAP.md) · [Changelog](CHANGELOG.md) · [Discussions](https://github.com/ParaProServices/agent-bus-mcp/discussions) · [Contributor guide](CONTRIBUTING.md)

## Security & Attribution

- See [`SECURITY.md`](SECURITY.md) for the threat model and scope boundaries.
- See [`LICENSE`](LICENSE), [`NOTICE`](NOTICE), and [`CITATION.cff`](CITATION.cff) for
  Apache-2.0 Section 4(d) attribution and citation metadata.
