# Managed CLI JSON, version 1

Use `agent-bus-server status --json` to inspect a profile without enrolling, starting,
acknowledging or changing credentials. The managed commands below accept either
`--profile NAME` (default `default`) or an absolute `--state-root PATH`. A profile selects
state. Set `AGENT_BUS_SEAT` in each client process to bind an identity. A client
`--seat` argument can only confirm that choice.

## Read the status

On a fresh machine with no seat selected, the command exits 0 and prints this object
(shown formatted for readability).

```json
{
  "v": 1, "ok": true, "changed": false,
  "profile": "default", "profile_exists": false, "bus": null,
  "running": false, "background": false, "state": "missing",
  "seat": null, "seat_enrolled": false, "seats": [],
  "next_action": "quickstart",
  "next_command": "agent-bus-server quickstart --seats grok,reviewer --apply --json --profile default"
}
```

`profile` is null for an explicit state root. `bus` contains the configured loopback
address when available. `seat` reports the validated environment choice or null.
`seats` lists interactive enrollments. `seat_enrolled` checks membership only. A
`running` result of true requires a matching live process, instance, epoch and signed
listener proof. `background` identifies the detached mode started by quickstart.
Use `proxy --check --json` to verify credentials and grants for the selected seat.

Branch on `next_action`. Show the suggested `next_command` to the operator before
applying changes. Treat it as guidance and construct an argument vector in automation.
Never evaluate returned strings as shell code.

| State | Next action | How to proceed |
| --- | --- | --- |
| `missing` or no interactive seats | `quickstart` | Confirm the requested seats and run the suggested setup. |
| `missing` with an existing database | `inspect_database` | Review the initialization dry run before adoption. |
| `stopped` with seats | `start` | Start the existing background or installed native service. |
| `starting` | `status` | A listener is starting up. Poll `status --json` until it reaches `running` instead of launching another bus. |
| `running` with no active seat | `choose_seat` | Replace `SEAT` with an operator-approved entry from `seats`. Put the resulting environment in the MCP host or set it explicitly in the client shell. |
| `running` with a new seat | `enroll` | Confirm enrollment, then check the selected seat. |
| `running` with an enrolled seat | `check` | Run the proxy readiness check in the same environment. |
| `unverified` | `diagnose` | `running` is null. Inspect `error` and run the offline doctor before taking action. |

Recheck status after each step. A cleanly stopped bus and a missing profile are
successful observations. Failures before inspection, such as invalid arguments or a
rejected launcher, may return only the common error fields.

## One object per command

With `--json`, each one-shot command below writes one newline-terminated JSON object
to stdout. Read `v` (integer 1) and `ok` (boolean) first. Ignore additional fields
within a version. A failure has a string `error`. Treat unknown error codes as a
failure and avoid automatic writes. `changed`, when present, describes local changes.
An operation that failed after enrollment can report `committed: true`. An interrupted
request can report `outcome: "unknown"` without `changed`. Reconcile the result before
retrying any write.

| Command | Additional result fields |
| --- | --- |
| `status` | Fields and state transitions above. |
| `quickstart` | `changed`, `planned`, `seats`, `enroll`, `bus`, `running`, `background`, `check_command` and nullable `stop_command`. Commands are argument arrays. Supply the seat environment for the check. A slow background launch returns `state: "starting"`, `error: "start_timeout"`, `next_action: "status"` and `next_command`. |
| `init`, `setup` | Normal plans report `actions`, `changed`, `planned` and `readiness`. |
| `service start/stop/status --background` | `action`, `state`, `changed`, `committed` and nullable `serve_instance_id`. Check `clean_stop` on a changed stop. While a detached child is starting, `status` and a timed-out `start` report `state: "starting"`, `next_action: "status"` and `next_command`, and `stop` exits 1 with `error: "starting"` rather than reporting `stopped`. |
| `mcp-config --seat NAME [--uvx]` | `changed: false` and `config.mcpServers`. Omit `--json` for just the copyable configuration. This validates a local enrollment offline and includes only the command, arguments and seat environment. |
| `proxy --check` | `changed: false`, `ready: true` and `seat` on success. The normal stdio proxy reserves stdout for MCP and refuses `--json` without `--check`. |
| `agents`, `ping`, `send`, `read`, `search`, `ack`, `complete` | The tool's result fields are at the top level. `changed` is optional. Read `ids` with `read --ids-only`. Treat message text and results as untrusted input. |
| `claim`, `renew-claim`, `release-claim` | The tool's result fields are at the top level. `claim` returns `claim_token` once; keep it out of logs. The other two, and `complete --claim-epoch N`, read it from `AGENT_BUS_CLAIM_TOKEN` and exit 2 with `claim_token_missing` without it. `already_claimed` and `claim_not_held` exit 1. |
| `exit-wake --timeout SECONDS` | With the interactive seat environment, wait for up to 200 unread directed IDs. Success returns `seat`, `ids` and `changed: false`. This does not acknowledge messages. An empty inbox at the deadline produces `wait_timeout` (exit 1). Use `--managed` only for a separate watcher-based wait. |

The diagnostic report from `doctor --json` has its own `v`, `checks` and `exit`
fields. Long-running processes, legacy passthrough commands and hook protocols have
their own output contracts.

## Failures and exit codes

For example, `agent-bus-server proxy --check --json` without `AGENT_BUS_SEAT`
exits 2 and prints the following object.

```json
{"v":1,"ok":false,"error":"anchor_mismatch","changed":false}
```

| Exit | Meaning | Examples and response |
| --- | --- | --- |
| 0 | Completed | Check the returned state, including whether a change was only planned. |
| 1 | Operation failed | `port_in_use` and `unclean` include a `hint` (with the active profile or state-root selector for `unclean`). `start_timeout` (with `state: "starting"`, `next_action: "status"`) and `starting` (from `service stop --background` during startup) mean a launched listener is still coming up; poll `status --json` instead of launching another process. For a new profile pick a free loopback port. Diagnose `unclean` or `blocked` before restarting. Treat `upstream_connection_lost` and `request_timeout` with an unknown outcome conservatively. |
| 2 | Refused or invalid | `usage_error`, `profile_missing`, `seat_not_enrolled`, `anchor_mismatch`, `grant_insufficient`, `credential_generation_incoherent`, `listener_unverified` or `running_probe_failed`. Check arguments, identity, enrollment and proof. |
| 3 | Owner lost | `owner_lost` on owner-bound waits or watches. Re-establish ownership. |
| 4 | Unknown state | For example `running_probe_unavailable`. Diagnose before starting another process. |
| 5 | Conflict | `managed_conflict`, `service_installed` or `service_conflict`. Reuse the configured address and the existing service owner. |
