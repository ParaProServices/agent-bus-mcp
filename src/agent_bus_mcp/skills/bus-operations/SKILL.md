---
name: bus-operations
description: Interpret a redacted Agent Bus diagnostic and recommend operator recovery steps. Use when troubleshooting bus health, storage, audit, or watcher alarms.
---

## Prerequisites

Use an operator-provided redacted diagnostic or run the managed
`agent-bus-server` CLI under the assigned seat's profile.

## Least-Privilege Scope

Read diagnostics for the approved profile and seat. Limit the report to
relevant status and error classes. Keep paths, credentials, and mailbox text
out of shared reports.

## Positive Workflow & Examples

```sh
agent-bus-server doctor --profile default --seat seat-a --json
```

Summarize connectivity and listener proof, available storage and audit alarms,
and watcher progress against its configured cadence. Mark absent fields as
unknown. Explain that a SQLite write-ahead log (WAL) can hold message data,
so it needs the same owner-only protection as the database. For a stalled
watcher, ask the operator to verify its owner and cursor. For audit alarms or
an unclean shutdown, describe the documented reconciliation procedure and
ask the operator to review it before any recovery action.

### Advisory File-Reservation Leases

Seats on the internal `bus` scope coordinate shared file edits with four
lease tools (excluded from the restricted `facade` scope and wake pollers):

- `acquire_lease(agent, path, ttl_seconds=900, workspace="default", is_prefix=False, reason="")`
- `renew_lease(agent, lease_id, ttl_seconds=900)`
- `release_lease(agent, lease_id=None, path="", workspace="default", is_prefix=None, reason="")`
- `list_leases(agent="", workspace="", holder_seat="", path_prefix="", include_expired=False, limit=100)`

Leases expire automatically via server TTL. Only the holder or a `bus`-scoped
`admin`/`operator` role may release another seat's active lease.

### Task Claims

A reservation is for a path. To give one task to one session, use
`claim_message`, `renew_claim` and `release_claim`. Nobody can end the claim of
another session. It ends by itself, after at most four hours without a renewal.

## Required Refusals & Failure Handling

Never auto-enable admin mode, mint, rotate, or revoke keys, alter grants,
or mutate bus state without explicit operator approval. Never clear an alarm
or delete a SQLite WAL to make a diagnostic pass. If the snapshot is partial,
stale, or unsafe to share, request a fresh redacted diagnostic.

## Stop Condition

Stop after reporting observed health, unknowns, and the operator decisions
needed for recovery.
