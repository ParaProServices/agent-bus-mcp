# Environment variables

The managed setup needs only `AGENT_BUS_SEAT`: `agent-bus-server serve` removes inherited `AGENT_BUS_*` and
proxy variables before it starts. The server and waiter tables below are for the
[direct HTTP server](legacy-http.md).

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

Commands of `agent-bus-server`:

| Variable | Default | Purpose |
| --- | --- | --- |
| `AGENT_BUS_CLAIM_TOKEN` | *(none)* | The `claim_token` from `claim`, for `renew-claim`, `release-claim` and `complete --claim-epoch`. There is no option for it, because other programs can read a command line |

Client library (`auth_client.py`, for Python clients that send a bearer token):

| Variable | Default | Purpose |
| --- | --- | --- |
| `AGENT_BUS_SEAT` | *(none)* | The seat this client acts as. Required in the process environment by default. A `.env.local` in the git worktree is used instead only when the caller passes `require_session_anchor=False` to `load_auth_credentials`; with the default arguments, pollers also need it in the process environment |
| `AGENT_BUS_SERVICE_PRINCIPAL` | *(none)* | The principal a service daemon acts as (required for service clients) |
| `AGENT_BUS_AUTH_ROOT` | `/etc/agent-bus-auth` (POSIX), `%PROGRAMDATA%\agent-bus-auth` (Windows) | Root of the per-seat token layout |
| `AGENT_BUS_TOKEN_FILE` | *(derived from the root)* | Explicit token file; if set and missing, the client fails closed |
| `AGENT_BUS_REQUIRE_TOKEN` | *(unset)* | `1`, `true` or `yes` turns off the token-less fallback for seat clients; an unrecognized value is an error |
