# SPDX-License-Identifier: Apache-2.0
"""Reader and poller presence, status, and delivery warnings."""

from __future__ import annotations

import contextlib
import sqlite3
from typing import Any

from agent_bus_mcp import _write_admission
from agent_bus_mcp._bus import provider
from agent_bus_mcp._bus.identity import SEAT_NAME_RE
from agent_bus_mcp._bus.storage import BusStorage


def _unread_warn_seconds_from_env() -> int:
    try:
        value = int(provider.environment().get("AGENT_BUS_UNREAD_WARN_SECONDS", "3600"))
    except ValueError:
        return 3600
    return max(0, value)


STALE_RECIPIENT_WARN_SECONDS = 86400


UNREAD_RECIPIENT_WARN_SECONDS = _unread_warn_seconds_from_env()


POLLER_LIVE_PHRASING_SECONDS = 600


PRESENCE_STATUSES: tuple[str, ...] = ("blocked-on-operator",)


PRESENCE_STATUS_MAX_SECONDS = 43_200


DARK_READER_SENDER = "agent-bus"


class BusPresence(BusStorage):
    broadcast_inboxes: frozenset[str]

    def _touch(
        self,
        agent: str | None,
        note: str | None = None,
        *,
        mark_read: bool = False,
        status: str | None = None,
        status_until: float | None = None,
        clear_status: bool = False,
        swallow_errors: bool = False,
    ) -> None:
        if not agent:
            return
        err_name: str | None = None
        try:
            now = provider.auth_server().time.time()
            with self._conn() as c:
                c.execute("BEGIN IMMEDIATE")
                c.execute(
                    "INSERT INTO presence(agent,last_seen,note) VALUES(?,?,?) "
                    "ON CONFLICT(agent) DO UPDATE SET last_seen=excluded.last_seen, "
                    "note=COALESCE(excluded.note, presence.note)",
                    (agent, now, note),
                )
                if mark_read:
                    c.execute(
                        "UPDATE presence SET last_read_ts=? WHERE agent=?",
                        (now, agent),
                    )
                if clear_status:
                    c.execute(
                        "UPDATE presence SET status=NULL, status_ts=NULL, status_until=NULL "
                        "WHERE agent=?",
                        (agent,),
                    )
                elif status is not None:
                    c.execute(
                        "UPDATE presence SET status=?, status_ts=?, status_until=? WHERE agent=?",
                        (status, now, status_until, agent),
                    )
                c.execute("COMMIT")
        except Exception as exc:  # best-effort only for post-commit callers
            if not swallow_errors or _write_admission.transaction(self) is not None:
                raise
            err_name = type(exc).__name__
        if err_name is not None:
            # never fail a committed write on logging error
            with contextlib.suppress(Exception):
                provider.auth_server()._LOGGER.warning(
                    "post-commit presence touch for %r failed (%s)",
                    agent,
                    err_name,
                )

    @staticmethod
    def _live_status(
        status: str | None, status_until: float | None, now: float
    ) -> tuple[str | None, float | None]:
        if not status:
            return None, None
        if status_until is not None and status_until <= now:
            return None, None
        remaining = round(status_until - now, 1) if status_until is not None else None
        return status, remaining

    def _dark_reader_notice(self, c: sqlite3.Connection, agent: str, now: float) -> None:
        """Emit at most one dark-reader advisory per unread episode (best-effort)."""
        target = _write_admission.notice_target(self).strip()
        if (
            not target
            or agent in (target, "agent-bus", "unknown")
            or agent in self.broadcast_inboxes
            or not SEAT_NAME_RE.fullmatch(agent or "")
        ):
            return
        row = c.execute("SELECT last_read_ts FROM presence WHERE agent=?", (agent,)).fetchone()
        last_read_ts = row["last_read_ts"] if row is not None else None
        since = 0.0 if last_read_ts is None else float(last_read_ts)
        oldest = c.execute(
            "SELECT MIN(ts) AS t FROM messages WHERE to_agent=? AND acked=0 AND +done=0 AND ts > ?",
            (agent, since),
        ).fetchone()
        if oldest is None or oldest["t"] is None:
            return
        unread_age = max(0.0, now - float(oldest["t"]))
        if not unread_age > UNREAD_RECIPIENT_WARN_SECONDS:
            return
        episode = "never" if last_read_ts is None else repr(last_read_ts)
        key = f"dark-reader:{agent}:{episode}"
        prior = c.execute(
            "SELECT id FROM messages WHERE from_agent=? AND idempotency_key=?",
            ("agent-bus", key),
        ).fetchone()
        if prior is not None:
            return
        count = c.execute(
            "SELECT COUNT(*) AS n FROM messages "
            "WHERE to_agent=? AND acked=0 AND +done=0 AND ts > ?",
            (agent, since),
        ).fetchone()["n"]
        read_desc = (
            "never"
            if last_read_ts is None
            else f"{max(0.0, now - float(last_read_ts)) / 3600.0:.1f}h ago"
        )
        subject = f"dark reader: {agent} has unread mail from {unread_age / 3600.0:.1f}h ago"
        body = (
            f"{agent} has {count} unconsumed message(s) newer than its last inbox "
            f"read; the oldest is {unread_age / 3600.0:.1f}h old. Its wake poller "
            "is live (it ticked just now), but the model has not read its inbox "
            f"(last read: {read_desc}). Check list_agents before reassigning work."
        )
        c.execute(
            "INSERT OR IGNORE INTO messages"
            "(ts,from_agent,to_agent,subject,body,thread,idempotency_key) "
            "VALUES(?,?,?,?,?,?,?)",
            (now, "agent-bus", target, subject, body, "dark-reader", key),
        )

    def _touch_poller(self, agent: str) -> None:
        now = provider.auth_server().time.time()
        tick_sql = (
            "INSERT INTO poller_presence(agent,last_seen) VALUES(?,?) "
            "ON CONFLICT(agent) DO UPDATE SET last_seen=excluded.last_seen"
        )
        with self._conn() as c:
            c.execute("BEGIN IMMEDIATE")
            c.execute(tick_sql, (agent, now))
            c.execute("SAVEPOINT dark_reader_notice")
            try:
                self._dark_reader_notice(c, agent, now)
            except Exception as exc:  # best-effort notice never breaks poller
                provider.auth_server()._LOGGER.error(
                    "dark-reader notice for %r failed and was rolled back: %s",
                    agent,
                    type(exc).__name__,
                )
                if not c.in_transaction:
                    c.execute("BEGIN IMMEDIATE")
                    c.execute(tick_sql, (agent, now))
                    c.execute("COMMIT")
                    return
                c.execute("ROLLBACK TO SAVEPOINT dark_reader_notice")
            c.execute("RELEASE SAVEPOINT dark_reader_notice")
            c.execute("COMMIT")

    def _add_delivery_presence(
        self,
        result: dict[str, Any],
        to_agent: str,
        now: float,
        recipient: sqlite3.Row | None,
        oldest_unread_row: sqlite3.Row | None,
        poller_row: sqlite3.Row | None,
    ) -> None:
        if recipient is None:
            result["recipient_known"] = False
            result["recipient_last_seen_age_seconds"] = None
            result["delivery_warning"] = (
                f"recipient '{to_agent}' has never been seen on this bus — "
                "ok means row-inserted, not delivered; verify the name via list_agents"
            )
        else:
            age = now - recipient["last_seen"]
            result["recipient_known"] = True
            result["recipient_last_seen_age_seconds"] = round(age, 1)
            last_read_ts = recipient["last_read_ts"]
            result["recipient_last_read_age_seconds"] = (
                round(now - last_read_ts, 1) if last_read_ts is not None else None
            )
            live_st, live_rem = self._live_status(
                recipient["status"], recipient["status_until"], now
            )
            if live_st is not None:
                result["recipient_status"] = live_st
                result["recipient_status_remaining_seconds"] = live_rem
            if age > STALE_RECIPIENT_WARN_SECONDS:
                result["delivery_warning"] = (
                    f"recipient '{to_agent}' last touched the bus {age / 3600.0:.1f}h ago "
                    "— it may be dead or renamed; verify the live name via list_agents"
                )
            elif (
                UNREAD_RECIPIENT_WARN_SECONDS > 0
                and to_agent not in self.broadcast_inboxes
                and oldest_unread_row is not None
                and oldest_unread_row["oldest_ts"] is not None
                and (now - float(oldest_unread_row["oldest_ts"])) >= UNREAD_RECIPIENT_WARN_SECONDS
            ):
                unread_age = now - float(oldest_unread_row["oldest_ts"])
                poller_live = (
                    poller_row is not None
                    and (now - float(poller_row["last_seen"])) <= POLLER_LIVE_PHRASING_SECONDS
                )
                if poller_live:
                    result["delivery_warning"] = (
                        f"recipient '{to_agent}' has a live poller but unacked mail "
                        f"older than {unread_age / 3600.0:.1f}h — check whether it is "
                        "blocked or draining slowly"
                    )
                else:
                    result["delivery_warning"] = (
                        f"recipient '{to_agent}' has unacked mail older than "
                        f"{unread_age / 3600.0:.1f}h without an active poller"
                    )
