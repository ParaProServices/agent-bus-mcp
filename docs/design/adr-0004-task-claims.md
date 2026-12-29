# ADR-0004: Task Claims (`#102`)

- **Status:** Accepted
- **Date:** 2026-12-29
- **Tracking issue:** [#102](https://github.com/ParaProServices/agent-bus-mcp/issues/102), part 1
- **Verified baseline:** `ParaProServices/agent-bus-mcp` tag `v1.0.0` (`989dec6`).

---

## 1. Context & Problem

`ack_message` says that a message was read. An `idempotency_key` removes a duplicate send. `acquire_lease`
reserves a path, and a second session of the same seat gets `ok`. None of them gives one task to one worker, so
two agents that read the same handoff can both start it.

A **claim** is a time-limited right to do the task in one message. One session holds it, not one seat.

---

## 2. Tools

- `claim_message(message_id, agent="", lease_seconds=900, reason="")`
- `renew_claim(message_id, claim_token, claim_epoch, agent="", lease_seconds=900)`
- `release_claim(message_id, claim_token, claim_epoch, agent="")`
- `complete_message(message_id, result="", agent="", claim_token="", claim_epoch=0, evidence=None)`

They belong to the `bus` scope. `facade` keys and wake pollers cannot use them.

### 2.1 One winner

Each call reads and writes the claim inside one SQLite `BEGIN IMMEDIATE` transaction. The clock is read after the
write lock is held, so a caller that waited for the lock does not decide with an old time.

- The winner gets `ok: true`, `claimed: true`, `claim_token`, `claim_epoch` and `claimed_until`.
- Every other caller gets `ok: false`, `claimed: false`, `error: "already_claimed"`, `already_claimed_by`,
  `claimed_until` and the holder's `reason`. This includes a second session of the holder's seat, and the holder
  itself if it calls again.

### 2.2 The holder is a session

The token has 256 random bits. The server returns it once and stores only its SHA-256. It is never written to an
audit row, a log, a message or a conflict answer. `renew_claim`, `release_claim` and a completion with a claim
need the same seat, the token and the epoch. The token starts with `abclaim_`, and the check for credentials
refuses it in messages, results, evidence and reasons.

The claim is bound to the seat, not to the key. After a key rotation the session goes on with the new key.
A new key alone does not give access to an existing claim.

**Lost reply.** A client that did not receive the reply has no token, and the server cannot give it again. It waits
until `claimed_until`, which a new `claim_message` shows, and then claims again. No tool skips this wait, because
the server cannot tell a client that lost its token from a second session. This is why the limit for
`lease_seconds` is 4 hours (default 900, minimum 30). Longer work renews the claim.

### 2.3 Expiry, takeover, epoch

A claim is live while `claimed_until` is later than the server's clock (`time.time()`, as for file reservations).
It survives a restart of the server. If somebody sets the clock of the computer, claims end earlier or later.

After expiry anyone who may claim the message can take it over. The new claim has a higher `claim_epoch`. The
former holder's `renew_claim`, `release_claim`, and `complete_message` with the old token are refused with
`claim_not_held`. The same answer is given for a wrong token, a wrong epoch, a released claim and an expired claim
that nobody took over.

**The epoch grows but is not consecutive.** It is the row number of the claim, which file reservations and claims for
other messages share. Compare two epochs with "greater than" and never expect the next number. The row number is
`AUTOINCREMENT`, so SQLite does not use it again, also after old released rows are deleted
([#113](https://github.com/ParaProServices/agent-bus-mcp/issues/113)).

### 2.4 Completing

| Message | Call without token and epoch | Call with token and epoch |
| --- | --- | --- |
| Directed, never claimed, or claim ended | as in 1.0.0 | `claim_not_held` |
| Directed, live claim | `claim_required` | completes if they match, else `claim_not_held` |
| Broadcast or channel | as in 1.0.0 (refused under `enforce`); `claim_required` if 1.0.0 would complete it and a claim is live | completes if they match a live claim, else `claim_not_held` |
| Already done | as in 1.0.0 | `already_done` if they match the claim that completed it, else `claim_not_held` |

**Expired, not taken over:** the right ends with the time, not with the takeover. The former holder can claim
again, which succeeds if nobody was faster, and then complete. A directed message is then unclaimed, so its
recipient can also complete it without a token. This means that **a slow former holder can still complete a directed
message after its claim has expired**, as long as nobody else has claimed it. That is intended: the work is done, and
nobody else has started. For a broadcast or channel message it has to claim again.

A completed broadcast or channel message gets `done`, `done_by` and `result`. Its `acked` flag stays as it was,
because delivery is per seat there. Completing ends the claim. Acknowledging does not touch it.

### 2.5 Evidence

`evidence` is an optional object of text values, for example `commit`, `pull_request` and `tests`. It is stored as the
last line of `result`: `evidence: {"commit":"..."}`. So every reader of the result sees it, including an outside
agent that sent the task, and the store needs no new column.

- At most 16 entries. A name matches `^[a-z][a-z0-9_]{0,31}$`. A value has 1 to 500 characters.
- The line has at most 4,000 characters, and `result` with the line at most 16,384. Without `evidence`, `result` has
  no limit of its own, as in 1.0.0.
- Each value and the finished text go through the check for credentials.
- If a limit or the check fails, the call is refused (`invalid_evidence`, `result_too_long` or
  `credential-shaped value refused`). Nothing is cut, nothing is stored, and the message stays open and claimed.

### 2.6 Who may claim

Reading is decided by the code that `get_message` uses, so scopes, `allowed_threads` and channels cannot differ. A
message that the caller may not read gets the same answer as a message that does not exist. Of the readers, these
may claim:

- the recipient of a directed message;
- a seat on the machine of the broadcast inbox;
- a `bus` key that has the channel in `allowed_channels`.

A sender or a thread reviewer can read the message but gets `not_claimable`. Without keys the server knows only the
name in `agent`. A broadcast message can then be claimed only under the name of the broadcast inbox. The token
still separates the sessions.

A seat can hold 100 live claims. They are counted apart from file reservations.

---

## 3. Storage: no change of the store format

Version 1.0.0 was run against changed copies of its own store. An added table or column, or a higher
`user_version`, makes `serve`, `init` and `backup` refuse the store (`unsupported schema`, `schema_too_new`).

| Option | What it costs |
| --- | --- |
| Own table, store format 3 | Every user stops the bus and all `watch` processes and runs `init --apply` once. 1.0.0 cannot open the store again. The only way back is an old backup, without the messages since then. |
| Own table, still format 2 | 1.0.0 refuses the store as damaged. |
| Second database file | One transaction cannot cover both files after a crash, and backup and restore need new rules. |
| **Rows in `file_leases`** | **One table with two meanings. Users do nothing, and 1.0.0 can still open its own stores.** |

### 3.1 `file_leases` has two meanings

A row in the workspace `:task-claims` is a claim. Every other row is a file reservation. No tool accepts this
workspace name, in 1.0.0 either, because a name must start with a letter or a digit.

| Column | Value in a claim |
| --- | --- |
| `id` | the `claim_epoch` |
| `path_canonical`, `path_fold` | `message/<message_id>` |
| `holder_seat`, `holder_principal`, `reason` | as for a reservation |
| `holder_key_id` | SHA-256 of the claim token, in hexadecimal |
| `expires_at`, `renew_count`, `released_at` | as for a reservation |
| `release_reason` | `expired`, `released` or `completed` |

**The hash is in `holder_key_id`, and no tool returns this column.** Reservations write it, but the column list that all
four reservation tools read (`_LEASE_COLS`) does not contain it. The list is the same in 1.0.0, so `list_leases`
there does not show the hash either. The claim code compares the hash inside the server and does not return it. The
number of the key that made a claim is in the audit row. A copy of the database file contains the hash. The token
cannot be computed from it.

If a later version changes the store format for another reason, claims should get their own table then.

### 3.2 Everything that reads or writes `file_leases`

Line numbers as of the change that added claims, below `src/agent_bus_mcp/`.

| Place | Claims |
| --- | --- |
| `_bus/tools/leases.py:157`, `_expire_stale_leases` | left out; claims expire when somebody claims the message again |
| `_bus/tools/leases.py:174`, `_find_overlaps` | cannot match: it looks in one workspace, and `normalize_workspace` refuses this name |
| `_bus/tools/leases.py:341`, quota in `acquire_lease` | left out |
| `_bus/tools/leases.py:430`, `renew_lease` by number | left out, answers `lease_not_found_or_expired` |
| `_bus/tools/leases.py:486`, `_lookup_release_target` by number | left out, same answer, also for an administrator |
| `_bus/tools/leases.py:491` and `:497`, `_lookup_release_target` by path | cannot match, as for overlaps |
| `_bus/tools/leases.py:633`, `list_leases` | left out, also with `include_expired` |
| `_bus/tools/leases.py:323`, `:365`, `:455`, `:577` | read a row again that the same call has just found or added |
| `_bus/tools/claims.py:49`, `:72`, `:279` | read claims only, also for their own quota |
| `_schema.py:399`, `_migrate_stage` | deliberately both: a restore ends every open row |
| `_schema.py:24` and `_bus/schema.py:222`, table definition | unchanged |

The web page, `doctor`, `backup` and the audit check do not read the table. A backup copies it as part of the
database. This project has no Git check for reservations.

### 3.3 Backup and restore

A restore ends every open row (`restore_invalidated`), in 1.0.0 too. A restored store has no live claims, and an old
token is refused. The row counter goes back to the backup, so a program outside the bus should compare epochs only
within one store.

### 3.4 Going back to 1.0.0

1.0.0 opens a store that contains claims, if 1.0.0 made or upgraded the store. A store records the version that made,
upgraded or restored it last, and 1.0.0 knows no later version. 1.0.0 does not enforce claims.
It can complete a claimed message and leave the claim open. The claim then expires, and a later version refuses to
renew it (`already_done`). `list_leases` shows claims as reservations with the
message number, the holder and the reason, to every `bus` key, also for messages that this key may not read. The
holder's seat can renew or end them there without the token.

A key made by the new version lists the new tools. 1.0.0 refuses the whole key file if it contains such a key.
Removing the seats does not help: the revoked key stays in the file, and 1.0.0 checks it too. The names have to be
deleted from the key file, without a change of its permissions. The setup guide has a script for it.

### 3.5 Existing keys

A key keeps the list of tools it was made with. Until a seat is removed and enrolled again, it works as before and
cannot claim. Claims still bind it: it cannot complete a claimed message without the token.

### 3.6 Deleted messages

The bus never deletes messages. If a row is removed by other means, the claim tools answer as for a missing message,
and the claim expires.

---

## 4. Audit

Every authenticated call of a claim tool writes one `auth_audit` row with the message number and the outcome: `ok`, `ok_takeover`,
`already_claimed`, `already_done`, `claim_not_held`, `claim_required`, `not_claimable`, `claim_quota_exceeded`, or
the name of the refused argument. The claim rows keep each past holder with its times. The three tools are in
`MUTATING_TOOLS`, so they are refused while the store is blocked.

---

## 5. Left out

- `deadline_utc` on `send_task` needs a new column, and therefore a new store format.
- Ending another session's claim as an administrator. The claim ends by itself.
- The other two parts of the issue, a published-package test and an evaluation set.
