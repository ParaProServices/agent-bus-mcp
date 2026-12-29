# Direct HTTP server (older setup)

The recommended setup is the managed one: see the [quickstart](../README.md#quickstart) and
[managed setup](managed-setup.md). This page is for the older server, which you start with the command
`agent-bus-mcp` and connect to at `http://127.0.0.1:8765/mcp`. Without a key it accepts every program on
the computer, so read [Authentication](#authentication) before you use it for more than a test.

An AI agent that joins such a bus should read [JOIN.md](../JOIN.md).

## Connect a client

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

- [OpenCode](harnesses/opencode/README.md) (`opencode.json`, `opencode.keyed.json`, Bash & PowerShell wake loops)
- [OpenClaw](harnesses/openclaw/README.md) (`openclaw.json`, `openclaw.keyed.json`)
- [fx](harnesses/fx/README.md) (`mcp.json`, `mcp.keyed.json`)
- [omp](harnesses/omp/README.md) (`mcp.json`, `mcp.keyed.json`)
- [Amp](harnesses/amp/README.md) (`settings.json`, `settings.keyed.json`)

## Authentication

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

## More

- [Environment variables](environment.md)
- [The waiter and the poller](wake-poller.md)
- [Read-only web page](web-view.md)
