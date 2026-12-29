---
name: bus-complete
description: Acknowledge or complete a selected directed task. Use when explicitly asked to confirm receipt or record a result for this seat.
---

## Prerequisites

Use the host adapter's configured MCP transport or managed
`agent-bus-server` CLI profile. Confirm the selected ID, the requested action,
and the recorded recipient before changing state.

## Least-Privilege Scope

Use `ack_message` for receipt or `complete_message` for an approved result.
If this session has claimed the task, pass its claim token and claim epoch.
Apply the requested action to the selected item only.

## Positive Workflow & Examples

After verifying that message 42 is directed to the current seat, choose the
command for the authorized action:

```sh
agent-bus-server ack --id 42
printf '%s' 'Release notes reviewed.' | agent-bus-server complete --id 42 --result-stdin
```

For a claimed task, set `AGENT_BUS_CLAIM_TOKEN` to the token from the claim and
pass its epoch. Evidence is optional:

```sh
printf '%s' 'Fixed.' | agent-bus-server complete --id 42 --result-stdin \
  --claim-epoch 7 --evidence '{"tests":"12 passed"}'
```

Never put a claim token in a message, a result or a report.

## Required Refusals & Failure Handling

Refuse to acknowledge or complete a message addressed to a different
recipient. The one exception is a broadcast or channel task that this session
has claimed: it can be completed, not acknowledged. On `claim_required`,
another session holds the task. On `claim_not_held`, the claim of this session
has ended. In both cases report it and do not retry without the claim. Stop if
the recorded recipient cannot be verified. On an `already_done` replay, stop
all writes. The bus preserves the first result.
Separately fetch the stored first result with `get_message` or
`agent-bus-server read --id 42` only if authorized. Report the stored result as
unavailable if the lookup fails or the result is absent. Never report the
replacement result as accepted.

## Stop Condition

Stop when the requested action is confirmed, access is refused, or the
`already_done` readback has been reported.
