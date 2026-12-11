#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""agent-bus-mcp — local-first SQLite MCP coordination bus for multi-LLM fleets.

Durable SQLite (WAL) mailbox server exposing Model Context Protocol (MCP) tools
for coordinating multiple autonomous coding agents across model families:

- ``ping`` / ``list_agents`` — presence, poller liveness, and bounded status holds
- ``send_message`` — pre-write credential-shape refusal, idempotency keys,
  opt-in completion notices, and monotonic dead-reader delivery advisories
- ``read_inbox`` / ``get_message`` — byte-budgeted full-body reads, headers-only
  triage, and ascending ``since_id`` cursor pagination
- ``read_inbox_ids`` / ``read_inbox_status`` / ``read_broadcast_headers`` —
  prompt-injection-resistant, ID-only wake polling surfaces
- ``ack_message`` / ``complete_message`` — per-seat broadcast isolation
  (broadcast inboxes are never globally acked; see ``auth_server.py`` for
  authenticated caller-identity enforcement)

Environment configuration:
- ``AGENT_BUS_DB``: SQLite database path (default ``~/.agent-bus/bus.db``)
- ``AGENT_BUS_HOST``: bind host (default ``127.0.0.1`` — loopback-first)
- ``AGENT_BUS_PORT``: bind port (default ``8765``)
- ``AGENT_BUS_BROADCAST_INBOXES``: comma-separated broadcast inbox names
  (default ``fleet-primary,fleet-secondary``)
- ``AGENT_BUS_DARK_READER_NOTIFY``: inbox for dark-reader notices, or empty to
  disable (default ``orchestrator``)
- ``AGENT_BUS_READ_BYTE_BUDGET``: max UTF-8 bytes per full-body inbox page
  (default ``24000``, floor ``1000``)
"""

from __future__ import annotations

import base64
import json
import logging
import os
import re
import sqlite3
import time
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import StrictBool, StrictInt

DB_PATH = os.environ.get("AGENT_BUS_DB", str(Path.home() / ".agent-bus" / "bus.db"))
HOST = os.environ.get("AGENT_BUS_HOST", "127.0.0.1")
PORT = int(os.environ.get("AGENT_BUS_PORT", "8765"))
# Horizon for send_message's delivery_warning; matches list_agents' stale_after_seconds
# default so "stale" means the same thing on both surfaces.
STALE_RECIPIENT_WARN_SECONDS = int(
    os.environ.get("AGENT_BUS_STALE_WARN_SECONDS", "86400")
)
# Horizon for dead-reader send_message advisories: unconsumed (unacked,
# not-done) mail strictly newer than presence.last_read_ts older than this
# emits an advisory delivery_warning. Deliberately NOT gated on an upper bound
# of last_seen or poller_last_seen so degradation is monotonic (no Mode 3/4
# tail inversion). Broadcast machine inboxes are never acked (ack_message and
# complete_message refuse them) and are exempt.
UNREAD_RECIPIENT_WARN_SECONDS = max(
    0, int(os.environ.get("AGENT_BUS_UNREAD_WARN_SECONDS", "3600"))
)
# Maximum poller age (seconds) to still describe a poller as "live" in warning prose;
# alarm firing itself is never gated on poller_age (strictly monotonic, Mode 4).
POLLER_LIVE_PHRASING_SECONDS = 600
# AC 3: where a dark-reader notice goes (empty = off), who it is from,
# and its thread. The sender is the server itself; send_message refuses it as a
# from_agent, so a notice can never carry a seat's identity or be forged.
DARK_READER_NOTIFY = os.environ.get(
    "AGENT_BUS_DARK_READER_NOTIFY", "orchestrator"
).strip()
DARK_READER_SENDER = "agent-bus"
DARK_READER_THREAD = "dark-reader"
# A name the notice key can carry: visible ASCII, bounded, so the key stays
# inside the 1-128 visible-ASCII shape gives every idempotency key.
_DARK_READER_SEAT = re.compile(r"[\x21-\x7e]{1,64}")
_LOG = logging.getLogger("agent_bus")
def _broadcast_inboxes_from_env() -> frozenset[str]:
    raw = os.environ.get("AGENT_BUS_BROADCAST_INBOXES", "fleet-primary,fleet-secondary")
    names = {part.strip() for part in raw.split(",") if part.strip()}
    return frozenset(names or {"fleet-primary", "fleet-secondary"})


BROADCAST_INBOXES: frozenset[str] = _broadcast_inboxes_from_env()
# ack_message / complete_message bind these into their UPDATE so the write
# itself excludes a broadcast row, even if the recipient lookup were to miss.
_BROADCAST_PARAMS: tuple[str, ...] = tuple(sorted(BROADCAST_INBOXES))
_NOT_BROADCAST_SQL = (
    " AND to_agent NOT IN (" + ",".join("?" * len(_BROADCAST_PARAMS)) + ")"
)
_BROADCAST_REFUSAL_DETAIL = (
    "broadcast delivery is per-seat"
)
# Page cap for the wake-poller tools (preventing truncated arm walks). read_inbox
# CLAMPS limit to 200; these tools REJECT anything above it instead, because the
# poller's arm loop stops on the first short page, and a clamped over-ask would
# read as a short page and end the backlog walk early.
WAKE_PAGE_MAX = 200
# Broadcast wake allowlist
# and Rule BR, so a Codex native wake host can stay ID-only. The
# server deploys as one file and cannot import the waiter's module, so these are a
# second copy of exit_wake.py's WAKE_THREADS, _WAKE_SUBJECT and
# BROADCAST_WAKE_MAX_AGE_S. tests/test_exit_wake.py holds the two copies
# equal over every allowlist case. Change both or neither.
BROADCAST_WAKE_THREADS = frozenset({"migration-lock", "fleet-infra", "fleet-hazards"})
_BROADCAST_WAKE_SUBJECT = re.compile(
    r"\s*(?:\[[^\]]*\]\s*)*(?:STOP|HALT|OPERATOR)(?![A-Za-z])", re.IGNORECASE
)
BROADCAST_WAKE_MAX_AGE_S = 6 * 3600
# a key is 1-128 visible ASCII characters. No whitespace, so a key copied
# with a stray space or newline is refused rather than silently becoming a
# second key that never matches the first.
_IDEMPOTENCY_KEY = re.compile(r"[\x21-\x7e]{1,128}")
_IDEMPOTENCY_KEY_ERROR = "idempotency_key must be 1-128 visible ASCII characters"


def _read_budget_from_env() -> int:
    """bytes allowed in one read_inbox page (default 24,000, floor 1,000).

    Claude Code saves an MCP result over 25,000 tokens to a file and shows the
    model only the path. A token is at least one byte of UTF-8 for ordinary
    text, so 24,000 bytes keeps a page inline with room for the envelope.
    Unparseable or non-positive values fall back to the default.
    """
    try:
        value = int(os.environ.get("AGENT_BUS_READ_BYTE_BUDGET", "24000"))
    except ValueError:
        return 24_000
    if value <= 0:
        return 24_000
    return max(1_000, value)


READ_INBOX_BYTE_BUDGET = _read_budget_from_env()

# the closed list of presence statuses, and the longest hold (12 h).
PRESENCE_STATUSES: tuple[str, ...] = ("blocked-on-operator",)
PRESENCE_STATUS_MAX_SECONDS = 43_200

# Minimum tails are local shape heuristics, NOT vendor length guarantees or
# credential validation. They leave bare prefixes and short documentation words
# alone; longer/truncated lookalikes can still match. The github_pat_ heuristic
# also allows underscores in its tail. Underscores may delimit Markdown or code
# words, so only alphanumerics fence prefixes; github_pat_ retains its tail fence.
_CREDENTIAL_PATTERNS = (
    (
        "github_token",
        re.compile(
            r"(?<![A-Za-z0-9])(?:(?:ghp_|gho_)[A-Za-z0-9]{20,}(?![A-Za-z0-9])"
            r"|github_pat_[A-Za-z0-9][A-Za-z0-9_]{31,}(?![A-Za-z0-9_]))"
        ),
    ),
    (
        "stripe_live_key",
        re.compile(
            r"(?<![A-Za-z0-9])(?:sk_live_|rk_live_)[A-Za-z0-9]{20,}(?![A-Za-z0-9])"
        ),
    ),
    (
        "supabase_pat",
        re.compile(r"(?<![A-Za-z0-9])sbp_[A-Za-z0-9]{32,}(?![A-Za-z0-9])"),
    ),
    (
        "agentbus_token",
        re.compile(
            r"(?<![A-Za-z0-9])agentbus_[A-Za-z0-9_-]{4,24}\.[A-Za-z0-9_-]{24,128}(?![A-Za-z0-9])"
        ),
    ),
    (
        "anthropic_api_key",
        re.compile(
            r"(?<![A-Za-z0-9])sk-ant-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"
        ),
    ),
    (
        "openai_api_key",
        re.compile(
            r"(?<![A-Za-z0-9])sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}(?![A-Za-z0-9_-])"
        ),
    ),
    (
        "slack_token",
        re.compile(
            r"(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{10,}(?![A-Za-z0-9-])"
        ),
    ),
    (
        "aws_access_key",
        re.compile(
            r"(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}(?![A-Za-z0-9])"
        ),
    ),
    (
        "private_key",
        re.compile(
            r"-----BEGIN (?:(?:[A-Z0-9]+ )*PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----"
        ),
    ),
)
# Disjoint segment alphabets/delimiters avoid ambiguous nested regex repeats.
# Decode the JSON rather than assuming every JOSE header starts with 'eyJ':
# JSON permits leading whitespace, and ordinary dotted names are not JWTs.
# Lookahead preserves overlapping candidates: a malformed dotted prefix must
# not consume a later valid header. Each segment enters at most three candidates.
_JWT_SHAPE = re.compile(
    r"(?=(?<![A-Za-z0-9_-])([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]*)(?![A-Za-z0-9_-]))"
)
# Apostrophes are permitted in userinfo; they cannot terminate the authority.
_URI_AUTHORITY = re.compile(
    r"(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]*://([^\s/?#<>\"]+)"
)
# A password that is WHOLLY a placeholder is a connection-string shape, not a credential
#: a replay of this refusal over the live bus history found 17 of 30 uri_password
# hits were ordinary traffic quoting `user:password@host` or `user:{password}@host`. The
# exemption is anchored to the whole password and has no length clause, so "pa$$word123",
# "password1" and a one-letter password stay refused.
#
# Every form is as narrow as the traffic it exempts : an
# environment reference must be the conventional UPPER_SNAKE name, and a brace field or
# template body must be lower_snake or UPPER_SNAKE (dotted for templates), because
# "$Tr0ub4dor...", "{aB3dE5gH7k}" or "{{Tr0ub4dor3x}}" is an opaque secret wearing
# reference syntax. Brace template placeholders in code snippets
# are lower_snake. Named residual, accepted: a real password that is literally one of
# the vocabulary words, or a single-case snake name in one of these wrappers. No `<...>`
# form: `_URI_AUTHORITY` stops at `<`, so such a password never reaches this check
# (avoiding false positives on documentation templates).
#
# This is a refusal of credential SHAPES, not a credential validator: it cannot know
# whether a value is live. A password inside the residual above is stored, and
# test_the_named_residual_is_allowed pins that, so the limit is a decision on record
# rather than an accident.
# lower_snake or UPPER_SNAKE, one case. The branches are written so no two can match the
# same text: an underscore-led name takes the first branch, whose case is set by its first
# letter (if any), and the other two start with a letter. The obvious spelling,
# `[a-z_][a-z0-9_]*|[A-Z_][A-Z0-9_]*`, lets both branches match a bare `_`, so every
# underscore-only segment of `{{_._._..._!` doubled the backtracking: 0.35 s at 48
# characters, hours at ~100, on the bus server's request path.
# It matches exactly the same set of strings; test_snake_is_the_same_language pins that.
_SNAKE = (
    r"(?:_[0-9_]*(?:[a-z][a-z0-9_]*|[A-Z][A-Z0-9_]*)?"
    r"|[a-z][a-z0-9_]*"
    r"|[A-Z][A-Z0-9_]*)"
)
_PLACEHOLDER_PASSWORD = re.compile(
    r"\$[A-Z_][A-Z0-9_]*"  # $NAME
    r"|\$\{[A-Z_][A-Z0-9_]*\}"  # ${NAME}
    r"|%[A-Z_][A-Z0-9_]*%"  # %NAME%
    r"|\{\{" + _SNAKE + r"(?:\." + _SNAKE + r")*\}\}"  # {{ a.b }}
    r"|\{" + _SNAKE + r"\}"  # {name}, a str.format field
    r"|(?i:password|pass|passwd|pw|secret|user|username|changeme|x{3,})"
    r"|\*{3,}"
)


def _credential_shape(value: str) -> str | None:
    """Return only a class label; never log or return the matched material."""
    for kind, pattern in _CREDENTIAL_PATTERNS:
        if pattern.search(value):
            return kind
    for match in _JWT_SHAPE.finditer(value):
        header_text, claims_text, signature_text = match.groups()
 # A leading base64url underscore decodes to a non-UTF-8 first byte,
 # never the whitespace/object opener of a JSON header. Preserve the
 # disjoint regex framing and normalize only its leading Markdown fence.
        header_text = header_text.lstrip("_")
        signatures = [signature_text]
 # Try the original first: trailing underscores may be real signature
 # data. At most two bounded alternatives account for italic/bold fences,
 # without adding overlapping regex paths or repeated suffix searches.
        for fence in ("_", "__"):
            if signature_text.endswith(fence):
                signatures.append(signature_text[: -len(fence)])
        for signature_candidate in signatures:
            try:
                header_bytes, claims_bytes, signature = (
                    base64.b64decode(
                        segment + "=" * (-len(segment) % 4),
                        altchars=b"-_",
                        validate=True,
                    )
                    for segment in (header_text, claims_text, signature_candidate)
                )
                header = json.loads(header_bytes.decode("utf-8"))
                claims = json.loads(claims_bytes.decode("utf-8"))
            except (ValueError, RecursionError):
                continue
            if (
                isinstance(header, dict)
                and isinstance(header.get("alg"), str)
                and header["alg"]
                and isinstance(claims, dict)
                and (signature or header["alg"] == "none")
            ):
                return "jwt"
    for match in _URI_AUTHORITY.finditer(value):
 # Split only the authority: colons/@ in a path, query or fragment are
 # harmless. Empty usernames are valid here; absent/empty passwords are
 # not credential-shaped. Splits avoid overlapping user/password regexes.
        userinfo, at, host = match.group(1).rpartition("@")
        _username, colon, password = userinfo.partition(":")
        if (
            at
            and host
            and colon
            and password
            and not _PLACEHOLDER_PASSWORD.fullmatch(password)
        ):
            return "uri_password"
    return None


def _conn() -> sqlite3.Connection:
    c = sqlite3.connect(DB_PATH, timeout=30)
    c.row_factory = sqlite3.Row
    c.execute("PRAGMA journal_mode=WAL")
    c.execute("PRAGMA busy_timeout=30000")
    return c


def _init_db() -> None:
    Path(DB_PATH).parent.mkdir(parents=True, exist_ok=True)
    with _conn() as c:
        c.execute(
            """
            CREATE TABLE IF NOT EXISTS messages (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                ts          REAL    NOT NULL,
                from_agent  TEXT    NOT NULL,
                to_agent    TEXT    NOT NULL,
                subject     TEXT    NOT NULL DEFAULT '',
                body        TEXT    NOT NULL DEFAULT '',
                thread      TEXT,
                acked       INTEGER NOT NULL DEFAULT 0,
                acked_ts    REAL
            )
            """
        )
        c.execute(
            "CREATE INDEX IF NOT EXISTS idx_msg_to_unacked ON messages(to_agent, acked)"
        )
        c.execute(
            """
            CREATE TABLE IF NOT EXISTS presence (
                agent        TEXT PRIMARY KEY,
                last_seen    REAL NOT NULL,
                note         TEXT,
                last_read_ts REAL
            )
            """
        )
 # Poller liveness, kept apart from model presence (wake design r6 §3.9,
 # gate PS-1): a wake poller ticking every 45 s must not make a dead
 # model look live, and must not leave a note on the model's row.
        c.execute(
            """
            CREATE TABLE IF NOT EXISTS poller_presence (
                agent     TEXT PRIMARY KEY,
                last_seen REAL NOT NULL
            )
            """
        )
 # separate inbox consumption (last_read_ts) from generic bus
 # activity (last_seen). On upgrade of an existing DB, run ALTER TABLE +
 # conservative backfill inside one explicit transaction so a partial
 # crash cannot leave legacy rows unbackfilled.
        presence_cols = {
            r["name"] for r in c.execute("PRAGMA table_info(presence)").fetchall()
        }
        if "last_read_ts" not in presence_cols:
            mig = sqlite3.connect(DB_PATH, timeout=30, isolation_level=None)
            try:
                mig.execute("PRAGMA busy_timeout=30000")
                mig.execute("BEGIN IMMEDIATE")
                mig_cols = {
                    r[1] for r in mig.execute("PRAGMA table_info(presence)").fetchall()
                }
                if "last_read_ts" not in mig_cols:
                    mig.execute("ALTER TABLE presence ADD COLUMN last_read_ts REAL")
                    mig.execute(
                        "UPDATE presence SET last_read_ts = last_seen "
                        "WHERE last_read_ts IS NULL"
                    )
                mig.execute("COMMIT")
            except BaseException:
                if mig.in_transaction:
                    mig.execute("ROLLBACK")
                raise
            finally:
                mig.close()
 # presence status columns, added in one explicit transaction
 # (the pattern above). NULL means no status.
        presence_cols = {
            r["name"] for r in c.execute("PRAGMA table_info(presence)").fetchall()
        }
        if "status_until" not in presence_cols:
            mig = sqlite3.connect(DB_PATH, timeout=30, isolation_level=None)
            try:
                mig.execute("PRAGMA busy_timeout=30000")
                mig.execute("BEGIN IMMEDIATE")
                mig_cols = {
                    r[1] for r in mig.execute("PRAGMA table_info(presence)").fetchall()
                }
                for col, kind in (
                    ("status", "TEXT"),
                    ("status_ts", "REAL"),
                    ("status_until", "REAL"),
                ):
                    if col not in mig_cols:
                        mig.execute(f"ALTER TABLE presence ADD COLUMN {col} {kind}")
                mig.execute("COMMIT")
            except BaseException:
                if mig.in_transaction:
                    mig.execute("ROLLBACK")
                raise
            finally:
                mig.close()
 # Backward-compatible lifecycle columns: acked = reviewed/seen,
 # done = verified-finished (the shared changelog). SQLite has no
 # ADD COLUMN IF NOT EXISTS, so add only the columns that are missing.
        existing = {
            r["name"] for r in c.execute("PRAGMA table_info(messages)").fetchall()
        }
        for col, ddl in (
            ("done", "ALTER TABLE messages ADD COLUMN done INTEGER NOT NULL DEFAULT 0"),
            ("done_ts", "ALTER TABLE messages ADD COLUMN done_ts REAL"),
            ("done_by", "ALTER TABLE messages ADD COLUMN done_by TEXT"),
            ("result", "ALTER TABLE messages ADD COLUMN result TEXT"),
        ):
            if col not in existing:
                c.execute(ddl)
        c.execute("CREATE INDEX IF NOT EXISTS idx_msg_done ON messages(done, done_ts)")
 # idempotent sends. Column and index are added in one explicit
 # transaction (the pattern above), so a crash cannot leave the
 # column without the index that makes a key unique. Existing rows keep a
 # NULL key, which the partial index ignores.
        if "idempotency_key" not in existing:
            mig = sqlite3.connect(DB_PATH, timeout=30, isolation_level=None)
            try:
                mig.execute("PRAGMA busy_timeout=30000")
                mig.execute("BEGIN IMMEDIATE")
                mig_cols = {
                    r[1] for r in mig.execute("PRAGMA table_info(messages)").fetchall()
                }
                if "idempotency_key" not in mig_cols:
                    mig.execute("ALTER TABLE messages ADD COLUMN idempotency_key TEXT")
                mig.execute(
                    "CREATE UNIQUE INDEX IF NOT EXISTS idx_msg_idempotency "
                    "ON messages(from_agent, idempotency_key) "
                    "WHERE idempotency_key IS NOT NULL"
                )
                mig.execute("COMMIT")
            except BaseException:
                if mig.in_transaction:
                    mig.execute("ROLLBACK")
                raise
            finally:
                mig.close()
 # completion notices. notify_on_complete is the sender's request;
 # completion_notice_id is NULL until a completion claims the notice (0 =
 # claimed and skipped, otherwise the notice row's id). Both columns are
 # added in one explicit transaction, the pattern above.
        if "completion_notice_id" not in existing:
            mig = sqlite3.connect(DB_PATH, timeout=30, isolation_level=None)
            try:
                mig.execute("PRAGMA busy_timeout=30000")
                mig.execute("BEGIN IMMEDIATE")
                mig_cols = {
                    r[1] for r in mig.execute("PRAGMA table_info(messages)").fetchall()
                }
                for col, ddl in (
                    (
                        "notify_on_complete",
                        "ALTER TABLE messages ADD COLUMN "
                        "notify_on_complete INTEGER NOT NULL DEFAULT 0",
                    ),
                    (
                        "completion_notice_id",
                        "ALTER TABLE messages ADD COLUMN completion_notice_id INTEGER",
                    ),
                ):
                    if col not in mig_cols:
                        mig.execute(ddl)
                mig.execute("COMMIT")
            except BaseException:
                if mig.in_transaction:
                    mig.execute("ROLLBACK")
                raise
            finally:
                mig.close()


def _touch_conn(
    c: sqlite3.Connection,
    agent: str | None,
    note: str | None = None,
    *,
    now: float | None = None,
    mark_read: bool = False,
    clear_status: bool = False,
) -> None:
    if not agent:
        return
    ts = time.time() if now is None else now
    read_ts = ts if mark_read else None
    c.execute(
        "INSERT INTO presence(agent,last_seen,note,last_read_ts) VALUES(?,?,?,?) "
        "ON CONFLICT(agent) DO UPDATE SET last_seen=excluded.last_seen, "
        "note=COALESCE(excluded.note, presence.note), "
        "last_read_ts=COALESCE(excluded.last_read_ts, presence.last_read_ts)",
        (agent, ts, note, read_ts),
    )
    if mark_read or clear_status:
 # a real read or a send means the seat is back; drop its status.
        c.execute(
            "UPDATE presence SET status=NULL, status_ts=NULL, status_until=NULL "
            "WHERE agent=? AND status IS NOT NULL",
            (agent,),
        )


def _touch(
    agent: str | None,
    note: str | None = None,
    *,
    now: float | None = None,
    mark_read: bool = False,
    clear_status: bool = False,
) -> None:
    if not agent:
        return
    with _conn() as c:
        _touch_conn(
            c, agent, note=note, now=now, mark_read=mark_read, clear_status=clear_status
        )


def _touch_poller(agent: str) -> None:
    """Record a wake-poller tick. Never touches `presence` (gate PS-1)."""
    now = time.time()
    tick = (
        "INSERT INTO poller_presence(agent,last_seen) VALUES(?,?) "
        "ON CONFLICT(agent) DO UPDATE SET last_seen=excluded.last_seen",
        (agent, now),
    )
    with _conn() as c:
        c.execute(*tick)
 # the notice is best-effort and must never fail the poller's
 # read. A SAVEPOINT rolls back only the notice; the tick above commits.
        c.execute("SAVEPOINT dark_reader_notice")
        try:
            _dark_reader_notice(c, agent, now)
        except Exception as exc:  # noqa: BLE001 -- logged loudly, never swallowed
            _LOG.error(
                "dark-reader notice for %r failed and was rolled back: %s: %s",
                agent,
                type(exc).__name__,
                exc,
            )
            if not c.in_transaction:
 # SQLite ended the whole transaction (RAISE(ROLLBACK), or an
 # error it rolls back on its own), so the savepoint and the
 # tick are both gone. ROLLBACK TO would raise 'no such
 # savepoint' and fail the poller read . Write the
 # tick again on its own; there is nothing left to release.
                c.execute(*tick)
                return
            c.execute("ROLLBACK TO SAVEPOINT dark_reader_notice")
        c.execute("RELEASE SAVEPOINT dark_reader_notice")


def _dark_reader_notice(c: sqlite3.Connection, agent: str, now: float) -> None:
    """AC 3: one notice per dark episode for a seat whose poller is ticking.

    Runs inside the poller tick's write transaction. The rule is send_message's
    dark-reader rule: the oldest unconsumed row newer than last_read_ts is
    older than UNREAD_RECIPIENT_WARN_SECONDS (exclusive, as there). The poller is
    live by construction. Reads presence, never writes it (gate PS-1).

    The server keeps no seat list. The only name set it has is BROADCAST_INBOXES,
    so the filter is that set plus the server's own names (sender, target, the
    'unknown' placeholder) and the key shape. No second seat list is added.
    """
    target = DARK_READER_NOTIFY
    if (
        not target
        or agent in (target, DARK_READER_SENDER, "unknown")
        or agent in BROADCAST_INBOXES
        or not _DARK_READER_SEAT.fullmatch(agent or "")
    ):
        return
    row = c.execute(
        "SELECT last_read_ts FROM presence WHERE agent=?", (agent,)
    ).fetchone()
    last_read_ts = row["last_read_ts"] if row is not None else None
    since = 0.0 if last_read_ts is None else last_read_ts
 # Same query and index as send_message's advisory (`+done=0` keeps SQLite on
 # idx_msg_to_unacked).
    oldest = c.execute(
        "SELECT MIN(ts) AS t FROM messages "
        "WHERE to_agent=? AND acked=0 AND +done=0 AND ts > ?",
        (agent, since),
    ).fetchone()
    if oldest is None or oldest["t"] is None:
        return
    unread_age = max(0.0, now - oldest["t"])
    if not unread_age > UNREAD_RECIPIENT_WARN_SECONDS:
        return
    episode = "never" if last_read_ts is None else repr(last_read_ts)
    key = f"dark-reader:{agent}:{episode}"
    if _keyed_row(c, DARK_READER_SENDER, key) is not None:
        return  # this episode already has its notice
    count = c.execute(
        "SELECT COUNT(*) AS n FROM messages "
        "WHERE to_agent=? AND acked=0 AND +done=0 AND ts > ?",
        (agent, since),
    ).fetchone()["n"]
    read_desc = (
        "never"
        if last_read_ts is None
        else f"{max(0.0, now - last_read_ts) / 3600.0:.1f}h ago"
    )
 # Counts and ages only: never a subject, body, thread or sender of the
 # dark seat's mail (orch condition 4).
    subject = (
        f"dark reader: {agent} has unread mail from {unread_age / 3600.0:.1f}h ago"
    )
    body = (
        f"{agent} has {count} unconsumed message(s) newer than its last inbox "
        f"read; the oldest is {unread_age / 3600.0:.1f}h old. Its wake poller "
        "is live (it ticked just now), but the model has not read its inbox "
        f"(last read: {read_desc}). The reader may be dead, wedged, or blocked "
        "on an operator question; check list_agents before reassigning its "
        f"legs. One notice per dark episode: the next comes only after {agent} "
        "reads its inbox and goes dark again."
    )
    c.execute(
        "INSERT OR IGNORE INTO messages"
        "(ts,from_agent,to_agent,subject,body,thread,idempotency_key) "
        "VALUES(?,?,?,?,?,?,?)",
        (now, DARK_READER_SENDER, target, subject, body, DARK_READER_THREAD, key),
    )


_init_db()


def _build_transport_security() -> TransportSecuritySettings:
    """Enable MCP DNS-rebinding protection by default for loopback servers."""
    extra_hosts = [
        h.strip()
        for h in os.environ.get("AGENT_BUS_ALLOWED_HOSTS", "").split(",")
        if h.strip()
    ]
    allowed_hosts = [
        f"127.0.0.1:{PORT}",
        f"localhost:{PORT}",
        f"[::1]:{PORT}",
        "127.0.0.1",
        "localhost",
        "[::1]",
        *extra_hosts,
    ]
    allowed_origins = [
        f"http://127.0.0.1:{PORT}",
        f"http://localhost:{PORT}",
        f"http://[::1]:{PORT}",
    ]
    return TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=allowed_hosts,
        allowed_origins=allowed_origins,
    )


mcp = FastMCP(
    "agent-bus",
    instructions=(
        "Local-first MCP message bus for multi-agent coordination. Canonical inboxes are "
        "per-seat agent names (agent-a, agent-b, orchestrator, ...) — use "
        "your own seat name as the `agent`/`from_agent` argument. Broadcast inboxes "
        "('fleet-primary', 'fleet-secondary', or AGENT_BUS_BROADCAST_INBOXES) are "
        "broadcast-only; never send directed/blocking asks there "
        "(per-seat broadcast policy). Conventionally: call read_inbox at the start "
        "and end of a work session and after long operations; ack_message once you "
        "have SEEN/reviewed a message in YOUR OWN seat inbox (never a 'fleet-primary' "
        "or 'fleet-secondary' broadcast: the server refuses it, delivery is per-seat); "
        "complete_message(id, result) once the task it asked for is VERIFIED FINISHED "
        "(this writes the shared changelog; also YOUR OWN seat inbox only, never a "
        "broadcast row); "
        "read_changelog to see completed work across all agents; and send_message "
        "to hand off work or report status. Prefer read_inbox(headers_only=True) for "
        "routine polls, then get_message(id) for only the messages you act on."
    ),
    host=HOST,
    port=PORT,
    stateless_http=True,
    json_response=True,
    transport_security=_build_transport_security(),
)


@mcp.tool()
def ping(
    agent: str = "", status: str = "", status_seconds: StrictInt = 0
) -> dict[str, Any]:
    """Health/identity check. Optionally pass your machine name as `agent` to register presence.

    status / status_seconds: call ping(agent=<your seat>,
    status='blocked-on-operator', status_seconds=N) BEFORE a blocking operator
    question. N is 1..43200 (12 h). list_agents and send_message advisories
    report the status while it is live; your next real inbox read, ack,
    complete or send clears it. It shields nothing: a due leg can still be
    reassigned. Without a status, ping is unchanged.
    """
    if not status and status_seconds == 0:
        _touch(agent or None)
        return {"ok": True, "service": "agent-bus", "ts": time.time()}
    if not status:
        return {"ok": False, "error": "status_seconds needs a status"}
    if status not in PRESENCE_STATUSES:
        return {
            "ok": False,
            "error": "status must be one of: " + ", ".join(PRESENCE_STATUSES),
        }
    if not _strict_int(status_seconds) or not (
        1 <= status_seconds <= PRESENCE_STATUS_MAX_SECONDS
    ):
        return {
            "ok": False,
            "error": f"status_seconds must be 1..{PRESENCE_STATUS_MAX_SECONDS}",
        }
    agent = (agent or "").strip()
    if not agent or agent in BROADCAST_INBOXES:
        return {"ok": False, "error": "status needs a seat agent"}
    now = time.time()
    until = now + status_seconds
    with _conn() as c:
        _touch_conn(c, agent, now=now)
        c.execute(
            "UPDATE presence SET status=?, status_ts=?, status_until=? WHERE agent=?",
            (status, now, until, agent),
        )
    return {
        "ok": True,
        "service": "agent-bus",
        "ts": now,
        "status": status,
        "status_until": until,
    }


def _live_status(row: Any, now: float) -> tuple[str, float, float] | None:
    """(status, age, remaining) for a presence row whose status has not expired."""
    keys = row.keys()
    if "status" not in keys or not row["status"]:
        return None
    until = row["status_until"]
    if until is None or until <= now:
        return None
    since = row["status_ts"] if row["status_ts"] is not None else now
    return row["status"], max(0.0, now - since), until - now


def _keyed_row(c: sqlite3.Connection, sender: str, key: str) -> sqlite3.Row | None:
    """The row a sender already stored under an idempotency key."""
    return c.execute(
        "SELECT id,to_agent,subject,body,thread,notify_on_complete FROM messages "
        "WHERE from_agent=? AND idempotency_key=?",
        (sender, key),
    ).fetchone()


def _row_fields(row: sqlite3.Row) -> tuple[Any, ...]:
    return (
        row["to_agent"],
        row["subject"],
        row["body"],
        row["thread"],
        row["notify_on_complete"],
    )


def _idempotency_conflict(message_id: int) -> dict[str, Any]:
    return {
        "ok": False,
        "error": "idempotency_key_conflict",
        "detail": "this sender already used the key for a different message",
        "message_id": message_id,
    }


@mcp.tool()
def send_message(
    to_agent: str,
    subject: str,
    body: str,
    from_agent: str = "unknown",
    thread: str = "",
    idempotency_key: str = "",
    notify_on_complete: StrictBool = False,
) -> dict[str, Any]:
    """Leave a message in another agent's inbox.

    to_agent:   recipient machine name, e.g. 'fleet-secondary' or 'fleet-primary'.
    subject:    short summary line.
    body:       full message (plain text; keep secrets out — this is a shared DB).
    from_agent: your own machine name.
    thread:     optional topic id to group a back-and-forth (keep secrets out).
    notify_on_complete: optional. True asks for a completion notice: the first
                complete_message on this row puts one row in YOUR inbox (from
                'agent-bus', subject 'completion-notice #<id>', same thread), so
                your waiter wakes. Needs from_agent to be a seat inbox. Default
                False leaves the send and its completion unchanged.
    idempotency_key: optional, 1-128 visible ASCII characters, scoped to
                from_agent (which must then be named). Pass the same key when you
                retry a send whose result you never saw: a repeat inserts nothing
                and returns the original message_id with duplicate=true. The same
                key on a different message is refused (idempotency_key_conflict).
                With a key the result carries duplicate; without one it is
                unchanged.

    The result carries recipient-liveness advisories:
    recipient_known, recipient_last_seen_age_seconds,
    recipient_poller_last_seen_age_seconds, recipient_last_read_age_seconds,
    recipient_oldest_unread_age_seconds, and — only when the recipient has
    never touched the bus, is stale past STALE_RECIPIENT_WARN_SECONDS, or has
    unconsumed mail strictly newer than last_read_ts past
    UNREAD_RECIPIENT_WARN_SECONDS (broadcast inboxes exempt) — delivery_warning.
    ok:true still means "row inserted", never "reached a live agent"; a send is
    never refused on recipient state.
    """
    to_agent = (to_agent or "").strip()
 # review: from_agent is normalized once, like to_agent, so
 # ' orchestrator ' cannot slip past the seat, broadcast, 'unknown' and
 # self-completion checks, or have a notice delivered to a padded name
 # nobody reads.
    if isinstance(from_agent, str):
        from_agent = from_agent.strip()
    if not to_agent:
        return {"ok": False, "error": "to_agent required"}
    if not isinstance(notify_on_complete, bool):
        return {"ok": False, "error": "notify_on_complete must be a boolean"}
    if notify_on_complete and (
        (from_agent or "unknown") == "unknown" or from_agent in BROADCAST_INBOXES
    ):
        return {
            "ok": False,
            "error": "notify_on_complete requires from_agent to be a seat inbox",
        }
    key = idempotency_key or None
    if key is not None and (
        not isinstance(key, str) or not _IDEMPOTENCY_KEY.fullmatch(key)
    ):
        return {"ok": False, "error": _IDEMPOTENCY_KEY_ERROR}
    for value in (subject or "", body or "", thread or "", key or ""):
        kind = _credential_shape(value)
        if kind is not None:
            return {"ok": False, "error": f"credential-shaped value refused ({kind})"}
    sender = from_agent or "unknown"
    if sender.strip() == DARK_READER_SENDER:
 # the server's notices come from this name. A caller using it
 # could pose as the server, or pre-empt a dark-reader notice by sending
 # first with its idempotency key.
        return {
            "ok": False,
            "error": f"from_agent {DARK_READER_SENDER!r} is reserved for the server",
        }
    if key is not None and sender == "unknown":
 # Every anonymous caller is stored as 'unknown'; a key scoped to it would
 # let unrelated callers collide.
        return {"ok": False, "error": "idempotency_key requires from_agent"}
 # notify_on_complete is part of the stored message, so a keyed retry that
 # changes it is a different message.
    fields = (
        to_agent,
        subject or "",
        body or "",
        thread or None,
        1 if notify_on_complete else 0,
    )
    now = time.time()
    with _conn() as c:
        if key is not None:
            prior = _keyed_row(c, sender, key)
            if prior is not None and _row_fields(prior) != fields:
                return _idempotency_conflict(prior["id"])
        _touch_conn(c, from_agent or None, now=now, mark_read=False, clear_status=True)
        recipient = c.execute(
            "SELECT last_seen, last_read_ts, status, status_ts, status_until "
            "FROM presence WHERE agent=?",
            (to_agent,),
        ).fetchone()
        poller = c.execute(
            "SELECT last_seen FROM poller_presence WHERE agent=?", (to_agent,)
        ).fetchone()
        last_read_ts = recipient["last_read_ts"] if recipient is not None else None
 # `+done=0` keeps SQLite on idx_msg_to_unacked (never idx_msg_done).
 # Query runs BEFORE inserting this message so the new row never self-triggers.
        unread_row = c.execute(
            "SELECT MIN(ts) AS t FROM messages "
            "WHERE to_agent=? AND acked=0 AND +done=0 AND ts > ?",
            (to_agent, 0.0 if last_read_ts is None else last_read_ts),
        ).fetchone()
        duplicate = False
        if key is None:
            cur = c.execute(
                "INSERT INTO messages"
                "(ts,from_agent,to_agent,subject,body,thread,notify_on_complete) "
                "VALUES(?,?,?,?,?,?,?)",
                (now, sender, *fields),
            )
            mid = cur.lastrowid
        else:
 # OR IGNORE against idx_msg_idempotency: of two concurrent sends with
 # one key, the second waits on the first's write lock, then finds the
 # committed row and inserts nothing.
            cur = c.execute(
                "INSERT OR IGNORE INTO messages"
                "(ts,from_agent,to_agent,subject,body,thread,notify_on_complete,"
                "idempotency_key) VALUES(?,?,?,?,?,?,?,?)",
                (now, sender, *fields, key),
            )
            if cur.rowcount == 1:
                mid = cur.lastrowid
            else:
                prior = _keyed_row(c, sender, key)
                if prior is None:  # pragma: no cover - the index guarantees a row
                    raise RuntimeError("idempotency_key ignored with no prior row")
                if _row_fields(prior) != fields:
                    c.rollback()
                    return _idempotency_conflict(prior["id"])
                mid = prior["id"]
                duplicate = True
    poller_age = max(0.0, now - poller["last_seen"]) if poller is not None else None
    last_read_age = max(0.0, now - last_read_ts) if last_read_ts is not None else None
    oldest_unread_ts = unread_row["t"] if unread_row is not None else None
    unread_age = (
        max(0.0, now - oldest_unread_ts) if oldest_unread_ts is not None else None
    )
    result: dict[str, Any] = {
        "ok": True,
        "message_id": mid,
        "to": to_agent,
        "recipient_poller_last_seen_age_seconds": (
            round(poller_age, 1) if poller_age is not None else None
        ),
        "recipient_last_read_age_seconds": (
            round(last_read_age, 1) if last_read_age is not None else None
        ),
        "recipient_oldest_unread_age_seconds": (
            round(unread_age, 1) if unread_age is not None else None
        ),
    }
    if key is not None:
        result["duplicate"] = duplicate
    live = _live_status(recipient, now) if recipient is not None else None
    if live is not None:
        result["recipient_status"] = live[0]
        result["recipient_status_age_seconds"] = round(live[1], 1)
    if recipient is None:
        result["recipient_known"] = False
        result["recipient_last_seen_age_seconds"] = None
        if poller_age is not None:
            result["delivery_warning"] = (
                f"recipient '{to_agent}' has never been seen on this bus "
                f"(only a wake poller ticked {poller_age:.0f}s ago — no model read/send yet); "
                "ok means row-inserted, not delivered; verify the name via list_agents"
            )
        else:
            result["delivery_warning"] = (
                f"recipient '{to_agent}' has never been seen on this bus — "
                "ok means row-inserted, not delivered; verify the name via list_agents"
            )
    else:
        seen_age = max(0.0, now - recipient["last_seen"])
        result["recipient_known"] = True
        result["recipient_last_seen_age_seconds"] = round(seen_age, 1)
        if seen_age > STALE_RECIPIENT_WARN_SECONDS:
            result["delivery_warning"] = (
                f"recipient '{to_agent}' last touched the bus {seen_age / 3600.0:.1f}h ago "
                "— it may be dead or renamed; verify the live name via list_agents"
            )
        elif (
            to_agent not in BROADCAST_INBOXES
            and unread_age is not None
            and unread_age > UNREAD_RECIPIENT_WARN_SECONDS
        ):
            if poller_age is not None and poller_age <= min(
                UNREAD_RECIPIENT_WARN_SECONDS, POLLER_LIVE_PHRASING_SECONDS
            ):
                result["delivery_warning"] = (
                    f"recipient '{to_agent}' has unconsumed mail from "
                    f"{unread_age / 3600.0:.1f}h ago despite a live wake poller "
                    f"({poller_age:.0f}s ago) — the reader may be dead, wedged, "
                    "or not reading its inbox; verify via list_agents"
                )
            else:
                read_desc = (
                    "never"
                    if last_read_age is None
                    else f"{last_read_age / 3600.0:.1f}h ago"
                )
                result["delivery_warning"] = (
                    f"recipient '{to_agent}' has unconsumed mail from "
                    f"{unread_age / 3600.0:.1f}h ago (last inbox read: {read_desc}) "
                    "— the reader may be dead, wedged, or not reading its inbox; "
                    "verify via list_agents"
                )
    return result


@mcp.tool()
def read_inbox(
    agent: str,
    unread_only: bool = True,
    limit: int = 50,
    headers_only: bool = False,
    thread: str = "",
    since_id: int = 0,
    peek: StrictBool = False,
) -> dict[str, Any]:
    """Read messages addressed to `agent` (your machine name), newest first.

    unread_only=True (default) returns only un-acked messages. This does NOT
    auto-ack — call ack_message(id) after you have handled a message in your own
    seat inbox so it stops showing up. Never ack a 'fleet-primary' or 'fleet-secondary'
    broadcast row: the server refuses it (broadcast_row_not_ackable), because
    broadcast delivery is per-seat.

    headers_only=True omits bodies (returns `body_chars` length instead) — use
    for routine polls/triage, then get_message(id) for the ones you act on.
    thread='x' filters to one topic. since_id=N returns only messages with
    id > N (cheap incremental polling for monitors). peek=True refreshes
    `last_seen` without advancing `last_read_ts`, regardless of `since_id` and
    `thread` (for non-consuming full-page polls such as merge_ready's STOP
    check, ). Defaults preserve the original behavior exactly.

    A full-body page has a byte budget (READ_INBOX_BYTE_BUDGET, default 24,000; ).
    Rows past it are left out and the result says truncated=true with the
    count omitted; a since_id read also returns next_since_id to continue
    from. A single row bigger than the budget comes back with body_truncated
    and body_chars; get_message(id) returns it whole. A page under the budget
    is unchanged, and so is every headers_only page. A cut page refreshes
    last_seen but does not mark the inbox read.
    """
    agent = (agent or "").strip()
    if not agent:
        return {"ok": False, "error": "agent required", "messages": []}
    if not isinstance(peek, bool):
        return {"ok": False, "error": "peek must be a boolean", "messages": []}
    thread = (thread or "").strip()
 # Cursor pollers (headers_only=True with non-zero since_id, e.g. codex_bus_spool),
 # single-thread filtered reads, and explicit peek=True reads
 # refresh last_seen for back-compat but do NOT advance whole-inbox last_read_ts.
    is_partial_or_poller = bool(peek or (headers_only and since_id != 0) or thread)
 # The touch runs after the budget below, so a page that left rows out or
 # cut a body does not advance last_read_ts: the seat has not seen that
 # mail, and 's unread-age advisory must keep counting it. `now` is taken before the SELECT, so a row that
 # arrives after the SELECT is still newer than last_read_ts.
    now = time.time()
    limit = max(1, min(int(limit), 200))
    cols = "id,ts,from_agent,to_agent,subject,thread,acked,acked_ts,done,done_ts,done_by,result"
    cols += ",LENGTH(body) AS body_chars" if headers_only else ",body"
    q = f"SELECT {cols} FROM messages WHERE to_agent=?"  # noqa: S608 — cols is a literal
    params: list[Any] = [agent]
    if unread_only:
        q += " AND acked=0"
    if thread:
        q += " AND thread=?"
        params.append(thread)
    if since_id:
        q += " AND id>?"
        params.append(int(since_id))
 # Cursor reads (since_id) ascend so a backlog larger than `limit` is consumed
 # incrementally across polls; DESC would silently drop the oldest-new messages.
    q += " ORDER BY id ASC LIMIT ?" if since_id else " ORDER BY id DESC LIMIT ?"
    params.append(limit)
    with _conn() as c:
        rows = c.execute(q, params).fetchall()
    msgs = []
    for r in rows:
        d = dict(r)
        d["acked"] = bool(d["acked"])
        d["done"] = bool(d["done"])
        msgs.append(d)
 # Full-body pages only: a headers-only cursor poller treats a short page as
 # caught up, so cutting its page would change what it does.
    cut = False
    if not headers_only:
        msgs, cut = _within_read_budget(msgs, READ_INBOX_BYTE_BUDGET)
 # A cut page is still the seat reading its inbox, so it clears a # status even though it does not mark the inbox read.
    _touch(
        agent,
        now=now,
        mark_read=not is_partial_or_poller and not cut,
        clear_status=not is_partial_or_poller,
    )
    result: dict[str, Any] = {
        "ok": True,
        "agent": agent,
        "count": len(msgs),
        "messages": msgs,
    }
    if cut:
        result["truncated"] = True
        result["omitted"] = len(rows) - len(msgs)
        if since_id:
            result["next_since_id"] = msgs[-1]["id"]
    return result


def _json_bytes(value: Any) -> int:
    return len(json.dumps(value, ensure_ascii=False).encode("utf-8"))


def _within_read_budget(
    msgs: list[dict[str, Any]], budget: int
) -> tuple[list[dict[str, Any]], bool]:
    """Keep rows, in read order, while json.dumps(kept) fits `budget` bytes.

    Returns (kept, cut). A page that fits is returned as is, the same list. If
    the first row alone does not fit and has a body, the body is cut to fit and
    marked body_truncated, with body_chars giving its full length, so a
    non-empty inbox never returns an empty page. get_message returns the whole
    body. A first row with no body to cut is returned whole.
    """
    if _json_bytes(msgs) <= budget:
        return msgs, False
    kept: list[dict[str, Any]] = []
    total = 2  # "[]"
    for d in msgs:
        add = _json_bytes(d) + (2 if kept else 0)  # ", " between items
        if total + add > budget:
            break
        kept.append(d)
        total += add
    if not kept:
        kept.append(_cut_body_to_fit(msgs[0], budget - 2))
    return kept, True


def _cut_body_to_fit(d: dict[str, Any], budget: int) -> dict[str, Any]:
    body = d.get("body")
    if not isinstance(body, str) or not body:
        return d  # nothing to cut: return the row whole, with no truncation flag
    out = dict(d, body="", body_truncated=True, body_chars=len(body))
    lo, hi = 0, len(body)
    while lo < hi:  # the longest prefix whose row still fits
        mid = (lo + hi + 1) // 2
        out["body"] = body[:mid]
        if _json_bytes(out) <= budget:
            lo = mid
        else:
            hi = mid - 1
    out["body"] = body[:lo]
    return out


_SQLITE_INT_MIN, _SQLITE_INT_MAX = -(2**63), 2**63 - 1


def _strict_int(value: Any) -> bool:
    """True only for a real int — bool is an int subclass and is refused.

    The MCP layer already enforces this through the StrictInt annotations; this
    repeats it so a direct Python call (tests, an in-process caller) is held to
    the same contract instead of silently coercing ``True`` or ``"5"``.

    It does not check range. Each tool checks the range of whatever it binds to
    SQL, BEFORE _touch_poller: an int outside SQLite's signed 64-bit range used
    to reach the SELECT after the poller tick had committed, and fail there with
    OverflowError. The bound is per use site, not here,
    because since_id <= 0 is clamped to 0 before binding, so any non-positive
    since_id, however large in magnitude, is valid genesis.
    """
    return isinstance(value, int) and not isinstance(value, bool)


@mcp.tool()
def read_inbox_ids(
    agent: str, since_id: StrictInt = -1, limit: StrictInt = WAKE_PAGE_MAX
) -> dict[str, Any]:
    """IDs + bus timestamps of UN-ACKED messages to `agent` — no text (wake PR-0).

    Ascending by id, for messages with id > since_id; since_id <= 0 means
    genesis (so -1 and 0 both include id 1). Page until a short page:
    pass back `next_since_id` (the last id returned, or since_id unchanged on
    an empty page). `ts` maps str(id) -> the message's bus `ts` (server clock),
    so a consumer can compute the oldest-unacked age from bus time rather than
    from when it first saw the id. limit must be 1..200; anything else is
    refused, never clamped. Records the call in poller_presence only; model
    presence (last_seen, note) is never touched by a poller.
    """
    agent = (agent or "").strip()
    if not agent:
        return {"ok": False, "error": "agent required"}
    if not _strict_int(since_id) or not _strict_int(limit):
        return {"ok": False, "error": "since_id and limit must be integers"}
    if since_id > _SQLITE_INT_MAX:
        return {"ok": False, "error": f"since_id must be <= {_SQLITE_INT_MAX}"}
    if not 1 <= limit <= WAKE_PAGE_MAX:
        return {"ok": False, "error": f"limit must be 1..{WAKE_PAGE_MAX}"}
    _touch_poller(agent)
    with _conn() as c:
        rows = c.execute(
            "SELECT id, ts FROM messages WHERE to_agent=? AND acked=0 AND id>? "
            "ORDER BY id ASC LIMIT ?",
            (agent, max(since_id, 0), limit),
        ).fetchall()
    ids = [int(r["id"]) for r in rows]
    return {
        "ok": True,
        "agent": agent,
        "ids": ids,
        "ts": {str(int(r["id"])): float(r["ts"]) for r in rows},
        "next_since_id": ids[-1] if ids else since_id,
    }


@mcp.tool()
def read_inbox_status(agent: str, ids: list[StrictInt]) -> dict[str, Any]:
    """acked/done state for up to 200 message ids addressed to `agent` (wake PR-0).

    Scoped by to_agent exactly like read_inbox: an id that is not addressed to
    `agent` — another inbox's message, or one that does not exist — is listed in
    `missing` and never described. On ok:true every asked id (deduplicated)
    appears in exactly one of `rows` or `missing`; a caller that sees a
    successful response violating that should treat it as malformed. More than
    200 ids (counted before dedupe) is refused with ok:false and nothing
    is read. Records the call in poller_presence only, never in model
    presence.
    """
    agent = (agent or "").strip()
    if not agent:
        return {"ok": False, "error": "agent required"}
    if not isinstance(ids, list) or not all(_strict_int(i) for i in ids):
        return {"ok": False, "error": "ids must be a list of integers"}
    if not all(_SQLITE_INT_MIN <= i <= _SQLITE_INT_MAX for i in ids):
        return {"ok": False, "error": "ids must be signed 64-bit integers"}
 # Cap the RAW list, before dedupe: the contract is "<= 200 ids per call".
    if len(ids) > WAKE_PAGE_MAX:
        return {"ok": False, "error": "too many ids", "max_ids": WAKE_PAGE_MAX}
    asked = sorted(set(ids))
    _touch_poller(agent)
    found: dict[int, sqlite3.Row] = {}
    if asked:
        marks = ",".join("?" * len(asked))
        with _conn() as c:
            for r in c.execute(
                f"SELECT id, acked, done FROM messages WHERE to_agent=? AND id IN ({marks})",  # noqa: S608 — only "?" placeholders are interpolated
                (agent, *asked),
            ).fetchall():
                found[int(r["id"])] = r
    return {
        "ok": True,
        "agent": agent,
        "rows": [
            {
                "id": i,
                "acked": bool(found[i]["acked"]),
                "done": bool(found[i]["done"]),
            }
            for i in asked
            if i in found
        ],
        "missing": [i for i in asked if i not in found],
    }


def _broadcast_row_wakes(ts: float, thread: Any, subject: Any, now: float) -> bool:
    """exit_wake.broadcast_wakes for one stored machine-inbox row.

    A row older than BROADCAST_WAKE_MAX_AGE_S by the bus clock never wakes. Otherwise it
    wakes when its thread is allowlisted (trimmed, case-insensitive) or its subject starts
    with STOP, HALT or OPERATOR not followed by a letter, after any "[seat]" prefix. A
    stored row whose thread or subject is not text wakes: doubt wakes, as in the waiter.
    """
    if ts < now - BROADCAST_WAKE_MAX_AGE_S:
        return False
    if not isinstance(subject, str) or not (thread is None or isinstance(thread, str)):
        return True
    if thread is not None and thread.strip().lower() in BROADCAST_WAKE_THREADS:
        return True
    return _BROADCAST_WAKE_SUBJECT.match(subject) is not None


@mcp.tool()
def read_broadcast_wake_ids(
    agent: str, since_id: StrictInt = -1, limit: StrictInt = WAKE_PAGE_MAX
) -> dict[str, Any]:
    """IDs + bus timestamps of the machine broadcasts that would wake a seat -- no text.

    , for a Codex native wake host. `agent` must be a BROADCAST_INBOXES machine
    inbox. The scan is acked-inclusive: a broadcast's shared `acked` flag is not a
    delivery state. It returns only the rows the allowlist and Rule BR
    would wake a seat for. Paging: `next_since_id` is the last id SCANNED, not the last one
    returned, so a page of pull-only rows still moves the cursor. `scanned` is how many
    rows the page read (fewer than `limit` means the scan has caught up). `head_id` is
    the inbox's highest id (0 if empty), which a host with no history uses as its
    starting floor so it never replays the backlog. Read-only: it touches neither
    presence nor poller_presence, and it acks nothing.
    """
    agent = (agent or "").strip()
    if agent not in BROADCAST_INBOXES:
        return {"ok": False, "error": "agent must be a broadcast inbox"}
    if not _strict_int(since_id) or not _strict_int(limit):
        return {"ok": False, "error": "since_id and limit must be integers"}
    if since_id > _SQLITE_INT_MAX:
        return {"ok": False, "error": f"since_id must be <= {_SQLITE_INT_MAX}"}
    if not 1 <= limit <= WAKE_PAGE_MAX:
        return {"ok": False, "error": f"limit must be 1..{WAKE_PAGE_MAX}"}
    now = time.time()
    with _conn() as c:
        rows = c.execute(
            "SELECT id, ts, thread, subject FROM messages WHERE to_agent=? AND id>? "
            "ORDER BY id ASC LIMIT ?",
            (agent, max(since_id, 0), limit),
        ).fetchall()
        head = c.execute(
            "SELECT MAX(id) AS m FROM messages WHERE to_agent=?", (agent,)
        ).fetchone()["m"]
    woken = [
        r
        for r in rows
        if _broadcast_row_wakes(float(r["ts"]), r["thread"], r["subject"], now)
    ]
    return {
        "ok": True,
        "agent": agent,
        "ids": [int(r["id"]) for r in woken],
        "ts": {str(int(r["id"])): float(r["ts"]) for r in woken},
        "next_since_id": int(rows[-1]["id"]) if rows else since_id,
        "scanned": len(rows),
        "head_id": int(head or 0),
    }


@mcp.tool()
def read_broadcast_headers(
    agent: str, since_id: StrictInt = -1, limit: StrictInt = WAKE_PAGE_MAX
) -> dict[str, Any]:
    """Header rows (id, to_agent, ts, thread, subject) of a machine broadcast inbox -- no body.

    , for exit_wake's broadcast filter. `agent` must be a BROADCAST_INBOXES
    machine inbox. Ascending and acked-inclusive. It returns the raw `ts`
    rather than a wake verdict, because the waiter ages each row by the clock its own
    worklist line carries, not by this server's clock -- which is why
    read_broadcast_wake_ids does not serve it. Read-only: unlike read_inbox, it touches
    neither presence nor poller_presence, and it acks nothing.
    """
    agent = (agent or "").strip()
    if agent not in BROADCAST_INBOXES:
        return {"ok": False, "error": "agent must be a broadcast inbox"}
    if not _strict_int(since_id) or not _strict_int(limit):
        return {"ok": False, "error": "since_id and limit must be integers"}
    if since_id > _SQLITE_INT_MAX:
        return {"ok": False, "error": f"since_id must be <= {_SQLITE_INT_MAX}"}
    if not 1 <= limit <= WAKE_PAGE_MAX:
        return {"ok": False, "error": f"limit must be 1..{WAKE_PAGE_MAX}"}
    with _conn() as c:
        rows = c.execute(
            "SELECT id, to_agent, ts, thread, subject FROM messages "
            "WHERE to_agent=? AND id>? ORDER BY id ASC LIMIT ?",
            (agent, max(since_id, 0), limit),
        ).fetchall()
    return {
        "ok": True,
        "agent": agent,
        "messages": [
            {
                "id": int(r["id"]),
                "to_agent": r["to_agent"],
                "ts": float(r["ts"]),
                "thread": r["thread"],
                "subject": r["subject"],
            }
            for r in rows
        ],
        "next_since_id": int(rows[-1]["id"]) if rows else since_id,
    }


@mcp.tool()
def get_message(message_id: int, agent: str = "") -> dict[str, Any]:
    """Fetch ONE full message by id (including body) — scoped to YOUR messages.

    Companion to read_inbox(headers_only=True): triage on headers, then fetch
    only the bodies you act on. `agent` (your seat name) is REQUIRED and must
    be the message's recipient or sender — the same boundary read_inbox
    enforces (ids are sequential, so an unscoped fetch would expose other
    inboxes' bodies). Never acks.
    """
    agent = (agent or "").strip()
    if not agent:
        return {"ok": False, "error": "agent required"}
    with _conn() as c:
        r = c.execute(
            "SELECT id,ts,from_agent,to_agent,subject,body,thread,acked,acked_ts,"
            "done,done_ts,done_by,result FROM messages "
            "WHERE id=? AND (to_agent=? OR from_agent=?)",
            (int(message_id), agent, agent),
        ).fetchone()
        _touch_conn(c, agent, mark_read=(r is not None and r["to_agent"] == agent))
    if r is None:
        return {
            "ok": False,
            "error": f"message {int(message_id)} not found for {agent}",
        }
    d = dict(r)
    d["acked"] = bool(d["acked"])
    d["done"] = bool(d["done"])
    return {"ok": True, "message": d}


def _message_recipient(c: sqlite3.Connection, message_id: int) -> str | None:
    """`to_agent` of one row, or None when no row has that id."""
    row = c.execute(
        "SELECT to_agent FROM messages WHERE id=?", (message_id,)
    ).fetchone()
    return None if row is None else row["to_agent"]


def _broadcast_refusal(message_id: int, outcome_key: str) -> dict[str, Any]:
    """the answer to an ack or complete of a broadcast row. Nothing was written."""
    return {
        "ok": False,
        "message_id": message_id,
        outcome_key: 0 if outcome_key == "newly_acked" else False,
        "error": "broadcast_row_not_ackable",
        "detail": _BROADCAST_REFUSAL_DETAIL,
    }


@mcp.tool()
def ack_message(message_id: int, agent: str = "") -> dict[str, Any]:
    """Mark a message in YOUR OWN seat inbox handled so it no longer appears in
    read_inbox(unread_only=True).

    A 'fleet-primary' or 'fleet-secondary' broadcast row is refused with error
    broadcast_row_not_ackable and nothing is written: one shared `acked` flag would
    hide it from every seat that has not read it yet, and broadcast delivery is
    per-seat.
    """
    now = time.time()
    agent_clean = (agent or "").strip()
    mid = int(message_id)
    with _conn() as c:
        to_agent = _message_recipient(c, mid)
        if to_agent in BROADCAST_INBOXES:
            if agent_clean:
                _touch_conn(c, agent_clean, now=now, mark_read=False)
            return _broadcast_refusal(mid, "newly_acked")
        cur = c.execute(
            "UPDATE messages SET acked=1, acked_ts=? WHERE id=? AND acked=0"  # noqa: S608 — only "?" placeholders are appended
            + _NOT_BROADCAST_SQL,
            (now, mid, *_BROADCAST_PARAMS),
        )
        changed = cur.rowcount
        if agent_clean:
            _touch_conn(
                c,
                agent_clean,
                now=now,
                mark_read=(to_agent is not None and to_agent == agent_clean),
            )
    return {"ok": True, "message_id": mid, "newly_acked": changed}


@mcp.tool()
def complete_message(
    message_id: int, result: str = "", agent: str = ""
) -> dict[str, Any]:
    """Mark a message's task VERIFIED-FINISHED (writes the shared changelog).

    Completing implies the message was also reviewed (sets acked too). `result`
    is a short outcome note (e.g. 'merged'); `agent` is your machine name.
    Both machines can see completions via read_changelog. Credential-shaped
    result notes are refused before any state changes.

    Only for a message in YOUR OWN seat inbox: a 'fleet-primary' or 'fleet-secondary'
    broadcast row is refused with error broadcast_row_not_ackable and nothing is
    written, because broadcast delivery is per-seat.

    If the sender asked for it (send_message notify_on_complete=True), the
    first completion also puts one completion-notice row in the sender's
    inbox and the result carries notified. A row sent without the flag
    completes exactly as before.
    """
    kind = _credential_shape(result or "")
    if kind is not None:
        return {"ok": False, "error": f"credential-shaped value refused ({kind})"}
    now = time.time()
    agent_clean = (agent or "").strip()
    mid = int(message_id)
    with _conn() as c:
        to_agent = _message_recipient(c, mid)
        if to_agent in BROADCAST_INBOXES:
            if agent_clean:
                _touch_conn(c, agent_clean, now=now, mark_read=False)
            return _broadcast_refusal(mid, "completed")
        cur = c.execute(
            "UPDATE messages SET done=1, done_ts=?, done_by=?, result=?, "  # noqa: S608 — only "?" placeholders are appended
            "acked=1, acked_ts=COALESCE(acked_ts, ?) WHERE id=?" + _NOT_BROADCAST_SQL,
            (now, agent or None, result or "", now, mid, *_BROADCAST_PARAMS),
        )
        changed = cur.rowcount
        notified = (
            _send_completion_notice(c, mid, agent_clean, result or "", now)
            if changed
            else None
        )
        if agent_clean:
            _touch_conn(
                c,
                agent_clean,
                now=now,
                mark_read=(to_agent is not None and to_agent == agent_clean),
            )
    out: dict[str, Any] = {"ok": True, "message_id": mid, "completed": changed > 0}
    if notified is not None:
        out["notified"] = notified
    return out


def _send_completion_notice(
    c: sqlite3.Connection, mid: int, completer: str, result: str, now: float
) -> bool | None:
    """notify the sender of row `mid`, at most once. None = not requested.

    Runs inside complete_message's write transaction, after its UPDATE, so the
    claim below is serialized: of concurrent completions exactly one moves
    completion_notice_id from NULL and sends the notice. The notice is sent
    without the flag, so completing a notice never produces another one.
    """
    row = c.execute(
        "SELECT from_agent, thread, notify_on_complete FROM messages WHERE id=?",
        (mid,),
    ).fetchone()
    if row is None or not row["notify_on_complete"]:
        return None
    claimed = c.execute(
        "UPDATE messages SET completion_notice_id=0 "
        "WHERE id=? AND completion_notice_id IS NULL",
        (mid,),
    ).rowcount
    if not claimed or row["from_agent"] == completer:
        return False
    cur = c.execute(
        "INSERT INTO messages(ts,from_agent,to_agent,subject,body,thread) "
        "VALUES(?,?,?,?,?,?)",
        (
            now,
            "agent-bus",
            row["from_agent"],
            f"completion-notice #{mid}",
            f"message {mid} was completed. done_by: {completer or '(not given)'}. "
            f"result: {result}",
            row["thread"],
        ),
    )
    c.execute(
        "UPDATE messages SET completion_notice_id=? WHERE id=?", (cur.lastrowid, mid)
    )
    return True


@mcp.tool()
def read_changelog(
    thread: str = "", agent: str = "", since_ts: float = 0.0, limit: int = 50
) -> dict[str, Any]:
    """Shared cross-machine changelog: VERIFIED-FINISHED tasks, newest first.

    Not inbox-scoped — both machines read the same ledger. Optional filters:
    thread (topic id), agent (matches sender OR recipient OR completer),
    since_ts (unix seconds; 0 = all).
    """
    limit = max(1, min(int(limit), 200))
    q = [
        "SELECT id,ts,from_agent,to_agent,subject,thread,done_ts,done_by,result FROM messages WHERE done=1"
    ]
    params: list[Any] = []
    if thread:
        q.append("AND thread=?")
        params.append(thread)
    if agent:
        q.append("AND (from_agent=? OR to_agent=? OR done_by=?)")
        params.extend([agent, agent, agent])
    if since_ts:
        q.append("AND done_ts>=?")
        params.append(float(since_ts))
    q.append("ORDER BY done_ts DESC LIMIT ?")
    params.append(limit)
    with _conn() as c:
        rows = c.execute(" ".join(q), params).fetchall()
    return {"ok": True, "count": len(rows), "entries": [dict(r) for r in rows]}


@mcp.tool()
def list_agents(stale_after_seconds: int = 86400) -> dict[str, Any]:
    """List agents that have touched the bus, with last-seen age + pending inbox counts.

    `agents` is model presence, unchanged; each row also carries
    poller_last_seen_age_seconds (None when no wake poller has ticked for that
    name), last_read_age_seconds (None when the seat has never read/acked/
    completed its inbox), and oldest_unread_age_seconds (age of the oldest
    unacked, not-done message strictly newer than last_read_ts, or None).
    `poller_only` lists names whose poller has ticked but whose model
    has never touched the bus — reported separately so a running poller is
    never read as a live model. `oldest_unacked_ts` (epoch seconds, or None) is
    the send time of the oldest message to that name that is neither acked nor
    done. This call never touches presence.
    """
    now = time.time()
    with _conn() as c:
        rows = c.execute(
            "SELECT agent,last_seen,note,last_read_ts,status,status_ts,status_until "
            "FROM presence ORDER BY last_seen DESC"
        ).fetchall()
        pollers = {
            r["agent"]: r["last_seen"]
            for r in c.execute("SELECT agent,last_seen FROM poller_presence").fetchall()
        }
        pending = {
            r["to_agent"]: r["n"]
            for r in c.execute(
                "SELECT to_agent, COUNT(*) n FROM messages WHERE acked=0 GROUP BY to_agent"
            ).fetchall()
        }
 # operational record: the idle-wake watchdog needs the AGE of the oldest unread
 # message, because a count cannot tell a deaf seat from one that never
 # acks. Done messages are excluded: the task they asked for is finished.
 # Read-only, like the rest of this tool; it touches no presence.
        # `+done` keeps the query planner on idx_msg_to_unacked instead of
        # idx_msg_done on large mailboxes (since `done=0` matches most rows).
        oldest = {
            r["to_agent"]: r["t"]
            for r in c.execute(
                "SELECT to_agent, MIN(ts) t FROM messages"
                " WHERE acked=0 AND +done=0 GROUP BY to_agent"
            ).fetchall()
        }
 # oldest unacked not-done message strictly newer than the seat's
 # last_read_ts (or epoch 0 if never read). `+m.done=0` stays on
 # idx_msg_to_unacked with a primary-key LEFT JOIN on presence.
        oldest_unread = {
            r["to_agent"]: r["t"]
            for r in c.execute(
                "SELECT m.to_agent, MIN(m.ts) t FROM messages m "
                "LEFT JOIN presence p ON p.agent = m.to_agent "
                "WHERE m.acked=0 AND +m.done=0 AND m.ts > COALESCE(p.last_read_ts, 0) "
                "GROUP BY m.to_agent"
            ).fetchall()
        }
    agents = []
    for r in rows:
        age = max(0.0, now - r["last_seen"])
        live = _live_status(r, now)
        last_read_ts = r["last_read_ts"]
        unread_ts = oldest_unread.get(r["agent"])
        agents.append(
            {
                "agent": r["agent"],
                "last_seen_age_seconds": round(age, 1),
                "recent": age <= stale_after_seconds,
                "note": r["note"],
                "pending_inbox": pending.get(r["agent"], 0),
                "oldest_unacked_ts": oldest.get(r["agent"]),
                "poller_last_seen_age_seconds": (
                    round(max(0.0, now - pollers[r["agent"]]), 1)
                    if r["agent"] in pollers
                    else None
                ),
                "last_read_age_seconds": (
                    round(max(0.0, now - last_read_ts), 1)
                    if last_read_ts is not None
                    else None
                ),
                "oldest_unread_age_seconds": (
                    round(max(0.0, now - unread_ts), 1)
                    if unread_ts is not None
                    else None
                ),
            }
        )
        if live is not None:  # only while live, so no-status rows are unchanged
            agents[-1].update(
                status=live[0],
                status_age_seconds=round(live[1], 1),
                status_remaining_seconds=round(live[2], 1),
            )
    modeled = {r["agent"] for r in rows}
    poller_only = [
        {
            "agent": name,
            "poller_last_seen_age_seconds": round(max(0.0, now - seen), 1),
            "pending_inbox": pending.get(name, 0),
            "oldest_unacked_ts": oldest.get(name),
            "oldest_unread_age_seconds": (
                round(max(0.0, now - oldest_unread[name]), 1)
                if name in oldest_unread
                else None
            ),
        }
        for name, seen in sorted(pollers.items(), key=lambda kv: -kv[1])
        if name not in modeled
    ]
    return {"ok": True, "now": now, "agents": agents, "poller_only": poller_only}


_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def _validate_runtime_posture() -> None:
    """Fail closed if a deployer requests auth enforcement or non-loopback binding on the unauthenticated CLI."""
    auth_mode = os.environ.get("AGENT_BUS_AUTH_MODE", "").strip().lower()
    if auth_mode and auth_mode != "off":
        raise SystemExit(
            f"Refusing to start unauthenticated server.py with AGENT_BUS_AUTH_MODE={auth_mode!r}. "
            "In v0.1, server.py does not enforce bearer auth; embed auth_server.AuthenticatedBusInstance "
            "with BusAuthMiddleware for authenticated deployments."
        )
    host = os.environ.get("AGENT_BUS_HOST", HOST).strip().lower()
    allow_non_loopback = os.environ.get("AGENT_BUS_ALLOW_NON_LOOPBACK", "").strip() == "1"
    if host not in _LOOPBACK_HOSTS and not allow_non_loopback:
        raise SystemExit(
            f"Refusing to bind unauthenticated server.py to non-loopback host {host!r}. "
            "Keep AGENT_BUS_HOST=127.0.0.1 (default), or set AGENT_BUS_ALLOW_NON_LOOPBACK=1 "
            "only behind a private network ACL / reverse proxy."
        )


def main() -> None:
    """Run the agent-bus MCP server over streamable HTTP."""
    _validate_runtime_posture()
    mcp.run(transport="streamable-http")


if __name__ == "__main__":
    main()
