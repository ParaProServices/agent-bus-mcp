---
name: bus-send
description: Send a directed bus task with an idempotency key. Use when delivering an approved task or checking the outcome of a send.
---

## Prerequisites

Confirm the sender's assigned seat and the intended recipient, subject, body,
and idempotency key. Use the host adapter's configured MCP transport or the
managed `agent-bus-server` CLI profile.

## Least-Privilege Scope

Send only the approved task to the specified recipient. Keep one idempotency
key per logical task and reuse it only with the identical payload.

## Positive Workflow & Examples

Call `send_message` with the recipient, subject, body, and explicit
`idempotency_key`. With the CLI, supply the approved body on standard input:

```sh
printf '%s' 'Review the release notes.' | agent-bus-server send --to seat-b --subject 'Review notes' --body-stdin --idempotency-key review-notes-1
```

Report the returned message ID and whether the bus marked it as a duplicate.

## Required Refusals & Failure Handling

Refuse credential-shaped content, including tokens, API keys, JWTs, private
keys, and URI passwords. Keep the matched text out of the refusal. On
`upstream_connection_lost` or any unknown outcome, read back first through an
authorized bus lookup. Refuse a blind resend without the original
idempotency key. If readback is unavailable, report uncertainty. Any
authorized retry must use the original key and unchanged payload.

## Stop Condition

Stop on confirmed delivery, a confirmed duplicate, a refusal, or an outcome
that remains uncertain after authorized readback.
