---
name: bus-setup
description: Plan and verify registration of an assigned bus seat. Use when enrolling a seat or diagnosing whether its managed profile can connect.
---

## Prerequisites

Confirm the operator-assigned seat, managed profile, local listener, and session
`AGENT_BUS_SEAT` anchor. Use the managed `agent-bus-server` CLI profile.

## Least-Privilege Scope

Plan enrollment for the assigned seat only. Request only the tools the job
needs. Obtain explicit approval for the reviewed plan before applying it.

## Positive Workflow & Examples

Plan the registration, review the changes and listener target with the operator,
then apply the same plan and check the result:

```sh
agent-bus-server setup --profile default --seat seat-a --bus 127.0.0.1:8765 --dry-run
agent-bus-server setup --profile default --seat seat-a --bus 127.0.0.1:8765 --apply
agent-bus-server doctor --profile default --seat seat-a --json
```

## Required Refusals & Failure Handling

Stop on a conflicting seat, missing `AGENT_BUS_SEAT` anchor, or any unsafe path,
symlink, or junction. For a foreign host entry (`host_entry_conflict`, exit 5),
stop and report the conflict without overwriting the entry. Never invent
credentials or bypass listener proof. Report a redacted diagnostic if proof
or enrollment fails.

## Stop Condition

Stop when the approved seat passes the diagnostic for its profile or when a
conflict or verification failure requires the operator.
