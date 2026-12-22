---
name: bus-watch
description: Verify a live owner and arm or inspect a tethered bus watcher. Use when setting up idle wake or checking its cursor and cadence.
---

## Prerequisites

Use the managed `agent-bus-server` CLI profile. Verify the live owner PID and
its process birth value independently before arming. Confirm the assigned
seat fits the idle-wake grammar of 2-41 characters drawn from `[a-z0-9-]`.

## Least-Privilege Scope

Watch only the authorized seat under the verified owner. Use ID and cursor
metadata to diagnose delivery, with no mailbox writes.

## Positive Workflow & Examples

Substitute the verified process PID and birth value for the placeholders:

```sh
agent-bus-server watch --profile default --seat seat-a --owner-pid <PID> --owner-start <BIRTH> --interval 5
agent-bus-server watch --profile default --seat seat-a --owner-pid <PID> --owner-start <BIRTH> --once
agent-bus-server doctor --profile default --seat seat-a --observe 30 --json
```

Choose the interval watch or a single pass. Inspect the wake cursor and
observation for progress and cadence without editing watcher state.

## Required Refusals & Failure Handling

Stop on a stale generation, competing writer (exit 5), owner loss (exit 3),
uncertain identity, or a seat outside the idle-wake grammar. Never acknowledge
messages from watcher state. Report the condition without forcing ownership,
resetting a cursor, or reusing a PID after its birth value changes.

## Stop Condition

Stop after confirming that the approved owner has armed the watch, reporting
the single pass or observation, or encountering a refusal.
