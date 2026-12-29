# SPDX-License-Identifier: Apache-2.0
"""Message delivery, acknowledgement, and completion tools."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from agent_bus_mcp._bus.instance import AuthenticatedBusInstance
import re
import sqlite3

from mcp.server.fastmcp import FastMCP
from pydantic import StrictBool, StrictInt

from agent_bus_mcp import _write_admission
from agent_bus_mcp._bus import provider
from agent_bus_mcp._bus.identity import CHANNEL_NAME_RE, FACADE_SEAT_RE
from agent_bus_mcp._bus.presence import DARK_READER_SENDER
from agent_bus_mcp._bus.storage import _SQLITE_INT_MAX
from agent_bus_mcp._bus.tools.inbox import _BROADCAST_REFUSAL_DETAIL
from agent_bus_mcp._credentials import credential_shape

_IDEMPOTENCY_KEY = re.compile(r"[\x21-\x7e]{1,128}")


_IDEMPOTENCY_KEY_ERROR = "idempotency_key must be 1-128 visible ASCII characters"


def _is_facade_reply_target(to_agent: str, thread: str | None) -> bool:
    raw_thread = thread or ""
    return raw_thread.strip().lower().startswith("facade-task:") or to_agent.strip().lower().startswith("ext-")


def _facade_reply_syntax_valid(to_agent: str, thread: str | None) -> bool:
    return bool(FACADE_SEAT_RE.fullmatch(to_agent)) and (thread or "") == f"facade-task:{to_agent}"


def _facade_task_exists(
    c: Any,
    *,
    to_agent: str,
    eff_from: str,
    raw_thread: str,
    authenticated: bool,
) -> bool:
    if authenticated:
        row = c.execute(
            "SELECT 1 FROM messages "
            "WHERE from_agent = ? AND to_agent = ? AND thread = ? "
            "AND authenticated_from_principal = ? LIMIT 1",
            (to_agent, eff_from, raw_thread, f"facade:{to_agent}"),
        ).fetchone()
    else:
        row = c.execute(
            "SELECT 1 FROM messages "
            "WHERE from_agent = ? AND to_agent = ? AND thread = ? LIMIT 1",
            (to_agent, eff_from, raw_thread),
        ).fetchone()
    return row is not None


def _refuse_facade_reply(inst: AuthenticatedBusInstance, ctx: Any, eff_from: str) -> dict[str, Any]:
    inst.record_audit(
        ctx=ctx,
        tool="send_message",
        claimed_agent=eff_from,
        target_message_id=None,
        auth_result="forbidden_facade_reply",
        alarm=True,
    )
    return {"ok": False, "error": "forbidden_facade_reply"}


def _precheck_facade_reply(
    inst: AuthenticatedBusInstance,
    ctx: Any,
    eff_from: str,
    to_agent: str,
    thread: str | None,
) -> tuple[bool, dict[str, Any] | None]:
    if not _is_facade_reply_target(to_agent, thread):
        inst._touch(eff_from or None)
        return False, None
    if not _facade_reply_syntax_valid(to_agent, thread):
        return True, _refuse_facade_reply(inst, ctx, eff_from)
    return True, None


def _verify_facade_reply_in_tx(
    inst: AuthenticatedBusInstance,
    c: Any,
    *,
    ctx: Any,
    eff_from: str,
    to_agent: str,
    thread: str | None,
    principal: Any,
    facade_reply: bool,
) -> dict[str, Any] | None:
    if not facade_reply:
        return None
    if _facade_task_exists(
        c,
        to_agent=to_agent,
        eff_from=eff_from,
        raw_thread=thread or "",
        authenticated=(principal is not None),
    ):
        return None
    c.execute("ROLLBACK")
    return _refuse_facade_reply(inst, ctx, eff_from)


def _touch_after_facade_reply(
    inst: AuthenticatedBusInstance,
    facade_reply: bool,
    eff_from: str,
) -> None:
    if facade_reply:
        inst._touch(eff_from or None, swallow_errors=True)


def _check_channel_target(
    inst: AuthenticatedBusInstance,
    ctx: Any,
    p: Any,
    eff_from: str,
    to_agent: str,
) -> dict[str, Any] | None:
    if not to_agent.startswith("channel:"):
        return None
    ch_name = to_agent[len("channel:") :]
    if p is not None and "send_message" not in p.allowed_tools:
        inst.record_audit(
            ctx=ctx,
            tool="send_message",
            claimed_agent=eff_from,
            target_message_id=None,
            auth_result="forbidden_tool",
            alarm=True,
        )
        return {"ok": False, "error": "forbidden_tool"}
    if p is None or p.scope != "bus":
        inst.record_audit(
            ctx=ctx,
            tool="send_message",
            claimed_agent=eff_from,
            target_message_id=None,
            auth_result="forbidden_channel",
            alarm=True,
        )
        return {"ok": False, "error": "forbidden_channel"}
    if not CHANNEL_NAME_RE.fullmatch(ch_name):
        return {"ok": False, "error": "invalid_channel"}
    if ch_name not in p.allowed_channels:
        inst.record_audit(
            ctx=ctx,
            tool="send_message",
            claimed_agent=eff_from,
            target_message_id=None,
            auth_result="forbidden_channel",
            alarm=True,
        )
        return {"ok": False, "error": "forbidden_channel"}
    return None


def register_send_message(inst: AuthenticatedBusInstance, mcp: FastMCP):
    @mcp.tool()
    def send_message(
        to_agent: str,
        subject: str,
        body: str,
        from_agent: str = "",
        thread: str = "",
        idempotency_key: str = "",
        notify_on_complete: StrictBool = False,
        hop: StrictInt = 0,
    ) -> dict[str, Any]:
        """Send a durable message to an agent inbox, broadcast inbox, or allowed channel."""
        ctx = inst._current_ctx()
        # Mode-independent canonicalized reserved-sender guard (NG-3 + R4-4).
        reserved_err = inst._check_reserved_sender(ctx, from_agent, tool="send_message")
        if reserved_err is not None:
            return reserved_err

        to_agent = (to_agent or "").strip()
        if not to_agent:
            return {"ok": False, "error": "to_agent required"}

        eff_from, err, already_audited = inst._authorize_tool_and_seat(
            ctx,
            tool="send_message",
            claimed_agent=from_agent,
            mismatch_error="from_agent_mismatch",
            default_unauth_agent="unknown",
        )
        if err is not None:
            return err
        assert eff_from is not None

        # Re-check resolved effective sender so empty from_agent="" on a service key
        # lacking send_message in allowed_tools cannot bypass reserved-sender checks in off/shadow.
        eff_reserved_err = inst._check_reserved_sender(ctx, eff_from, tool="send_message")
        if eff_reserved_err is not None:
            return eff_reserved_err

        p = ctx.principal
        channel_err = _check_channel_target(inst, ctx, p, eff_from, to_agent)
        if channel_err is not None:
            return channel_err

        if idempotency_key:
            if not isinstance(idempotency_key, str) or not _IDEMPOTENCY_KEY.fullmatch(
                idempotency_key
            ):
                return {"ok": False, "error": _IDEMPOTENCY_KEY_ERROR}
            if eff_from == "unknown":
                return {"ok": False, "error": "idempotency_key requires from_agent"}
        idem_val: str | None = idempotency_key or None

        if notify_on_complete and (eff_from == "unknown" or eff_from in inst.broadcast_inboxes):
            return {
                "ok": False,
                "error": "notify_on_complete requires from_agent to be a seat inbox",
            }
        if notify_on_complete and to_agent in inst.broadcast_inboxes:
            return {
                "ok": False,
                "error": "notify_on_complete is not allowed for broadcast inboxes",
            }

        for value in (subject or "", body or "", thread or "", idem_val or ""):
            kind = credential_shape(value)
            if kind is not None:
                return {
                    "ok": False,
                    "error": f"credential-shaped value refused ({kind})",
                }

        if not inst._strict_int(hop) or hop < 0 or hop > _SQLITE_INT_MAX:
            return {
                "ok": False,
                "error": "invalid_hop",
                "detail": "hop must be a non-negative integer",
            }
        hop_val = int(hop)
        if inst.max_hops > 0 and hop_val > inst.max_hops:
            # Refuse before any write, including the sender-presence touch below.
            # Only an idempotent retry whose key is already stored proceeds: the
            # transaction then deduplicates it (or reports a conflict) and re-checks
            # the hop under BEGIN IMMEDIATE.
            prior_key_stored = False
            if idem_val is not None:
                with inst._conn() as c:
                    prior_key_stored = (
                        c.execute(
                            "SELECT 1 FROM messages WHERE from_agent=? AND idempotency_key=?",
                            (eff_from, idem_val),
                        ).fetchone()
                        is not None
                    )
            if not prior_key_stored:
                return {
                    "ok": False,
                    "error": "hop_limit_exceeded",
                    "hop": hop_val,
                    "max_hops": inst.max_hops,
                }

        auth_principal = p.principal_id if p is not None else None
        auth_kid = p.key_id if p is not None else None
        client_inst = (
            ctx.effective_client_instance_id if p is not None else ctx.client_instance_header
        )
        corr_id = ctx.correlation_id

        facade_reply, facade_err = _precheck_facade_reply(inst, ctx, eff_from, to_agent, thread)
        if facade_err is not None:
            return facade_err

        now = provider.auth_server().time.time()
        subj_val = subject or ""
        body_val = body or ""
        thread_val = thread or None
        notify_flag = 1 if notify_on_complete else 0
        deduped = False
        conflict_id: int | None = None
        hop_exceeded = False
        loop_exceeded: int | None = None
        stored_hop = hop_val
        with inst._conn() as c:
            c.execute("BEGIN IMMEDIATE")
            tx_facade_err = _verify_facade_reply_in_tx(
                inst,
                c,
                ctx=ctx,
                eff_from=eff_from,
                to_agent=to_agent,
                thread=thread,
                principal=p,
                facade_reply=facade_reply,
            )
            if tx_facade_err is not None:
                return tx_facade_err
            recipient = c.execute(
                "SELECT last_seen, last_read_ts, status, status_until FROM presence WHERE agent=?",
                (to_agent,),
            ).fetchone()
            poller_row = c.execute(
                "SELECT last_seen FROM poller_presence WHERE agent=?",
                (to_agent,),
            ).fetchone()
            last_read_cutoff = (
                float(recipient["last_read_ts"])
                if recipient is not None and recipient["last_read_ts"] is not None
                else 0.0
            )
            oldest_unread_row = c.execute(
                "SELECT MIN(ts) AS oldest_ts FROM messages "
                "WHERE to_agent=? AND acked=0 AND +done=0 AND ts > ?",
                (to_agent, last_read_cutoff),
            ).fetchone()
            mid: int | None = None
            if idem_val is not None:
                prior = c.execute(
                    "SELECT id, to_agent, subject, body, thread, notify_on_complete, hop "
                    "FROM messages WHERE from_agent=? AND idempotency_key=?",
                    (eff_from, idem_val),
                ).fetchone()
                if prior is not None:
                    if (
                        prior["to_agent"] == to_agent
                        and prior["subject"] == subj_val
                        and prior["body"] == body_val
                        and prior["thread"] == thread_val
                        and int(prior["notify_on_complete"]) == notify_flag
                        and int(prior["hop"]) == hop_val
                    ):
                        mid = int(prior["id"])
                        stored_hop = int(prior["hop"])
                        deduped = True
                    else:
                        conflict_id = int(prior["id"])
            if (
                mid is None
                and conflict_id is None
                and inst.max_hops > 0
                and hop_val > inst.max_hops
            ):
                hop_exceeded = True
            if mid is None and conflict_id is None and not hop_exceeded:
                loop_exceeded = inst._thread_turns_over_limit(
                    c, thread_val, eff_from, to_agent, now
                )
            if mid is None and conflict_id is None and not hop_exceeded and loop_exceeded is None:
                cur = c.execute(
                    """
                        INSERT INTO messages(
                            ts, from_agent, to_agent, subject, body, thread,
                            authenticated_from_principal, auth_key_id,
                            client_instance_id, correlation_id, auth_mode,
                            idempotency_key, notify_on_complete, client_class, hop
                        ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                        """,
                    (
                        now,
                        eff_from,
                        to_agent,
                        subj_val,
                        body_val,
                        thread_val,
                        auth_principal,
                        auth_kid,
                        client_inst,
                        corr_id,
                        ctx.auth_mode,
                        idem_val,
                        notify_flag,
                        p.client_class if p is not None else None,
                        hop_val,
                    ),
                )
                mid = int(cur.lastrowid) if cur.lastrowid is not None else None
            send_audit_row: dict[str, Any] | None = None
            if (
                conflict_id is None
                and not hop_exceeded
                and loop_exceeded is None
                and p is not None
                and not already_audited
            ):
                send_audit_row = inst.record_audit(
                    ctx=ctx,
                    tool="send_message",
                    claimed_agent=eff_from,
                    target_message_id=mid,
                    auth_result="ok",
                    alarm=False,
                    conn=c,
                    emit_log=False,
                )
            c.execute("COMMIT")

        _write_admission.conflict_audit(inst, conflict_id, ctx, eff_from, already_audited)
        if conflict_id is not None:
            return {
                "ok": False,
                "error": "idempotency_key_conflict",
                "message_id": conflict_id,
                "existing_message_id": conflict_id,
            }
        if hop_exceeded:
            return {
                "ok": False,
                "error": "hop_limit_exceeded",
                "hop": hop_val,
                "max_hops": inst.max_hops,
            }
        if loop_exceeded is not None:
            return {
                "ok": False,
                "error": "thread_loop_limit_exceeded",
                "thread": thread_val,
                "max_thread_turns": inst.max_thread_turns,
                "window_seconds": inst.loop_window_seconds,
            }

        if send_audit_row is not None:
            inst.emit_audit_log(send_audit_row, ctx=ctx, alarm=False, swallow_errors=True)
        _touch_after_facade_reply(inst, facade_reply, eff_from)

        result: dict[str, Any] = {
            "ok": True,
            "message_id": mid,
            "to": to_agent,
            "hop": stored_hop,
        }
        if idem_val is not None:
            result["duplicate"] = deduped
        inst._add_delivery_presence(result, to_agent, now, recipient, oldest_unread_row, poller_row)
        return result

    return send_message


def register_ack_message(inst: AuthenticatedBusInstance, mcp: FastMCP):
    @mcp.tool()
    def ack_message(message_id: int, agent: str = "") -> dict[str, Any]:
        ctx = inst._current_ctx()
        mid = inst._valid_message_id(message_id)
        if mid is None:
            return {
                "ok": False,
                "error": "message_id must be a signed 64-bit integer",
            }
        reserved_err = inst._check_reserved_sender(ctx, agent, tool="ack_message")
        if reserved_err is not None:
            return reserved_err
        p = ctx.principal

        # Peek target row recipient so Stage 3 claims-only canary catches
        # unauthenticated or cross-seat acks targeting a canary seat's row (T5).
        with inst._conn() as c:
            peek = c.execute("SELECT to_agent, acked FROM messages WHERE id=?", (mid,)).fetchone()
        target_to = peek["to_agent"] if peek is not None else None
        enforced = inst._is_enforced(ctx, claimed_agent=agent or None, target_to_agent=target_to)

        eff, err, already_audited = inst._authorize_tool_and_seat(
            ctx,
            tool="ack_message",
            claimed_agent=agent,
            target_message_id=mid,
            target_to_agent=target_to,
        )
        if err is not None:
            return err
        if eff:
            eff_reserved = inst._check_reserved_sender(ctx, eff, tool="ack_message")
            if eff_reserved is not None:
                return eff_reserved

        if enforced and p is not None:
            outcome = "ok"
            changed = 0
            with inst._conn() as c:
                c.execute("BEGIN IMMEDIATE")
                row = c.execute(
                    "SELECT to_agent, acked FROM messages WHERE id=?", (mid,)
                ).fetchone()
                if row is None:
                    outcome = "not_found"
                elif row["to_agent"] != p.seat or row["to_agent"] in inst.broadcast_inboxes:
                    outcome = "forbidden_mutation"
                elif row["acked"] == 1:
                    outcome = "already_acked"
                else:
                    cur = c.execute(
                        "UPDATE messages SET acked=1, acked_ts=?, "
                        "acked_by_principal=?, acked_correlation_id=?, acked_client_instance_id=? "
                        "WHERE id=? AND to_agent=? AND acked=0",
                        (
                            provider.auth_server().time.time(),
                            p.principal_id,
                            ctx.correlation_id,
                            ctx.effective_client_instance_id,
                            mid,
                            p.seat,
                        ),
                    )
                    changed = cur.rowcount
                    if changed == 0:
                        # Concurrent ack race: re-SELECT confirms already acked -> 0 alarm.
                        c.execute("SELECT acked FROM messages WHERE id=?", (mid,)).fetchone()
                ack_audit_row: dict[str, Any] | None = None
                if outcome in ("ok", "already_acked"):
                    ack_audit_row = inst.record_audit(
                        ctx=ctx,
                        tool="ack_message",
                        claimed_agent=p.seat,
                        target_message_id=mid,
                        auth_result="ok",
                        alarm=False,
                        conn=c,
                        emit_log=False,
                    )
                c.execute("COMMIT")

            if outcome == "not_found":
                inst.record_audit(
                    ctx=ctx,
                    tool="ack_message",
                    claimed_agent=p.seat,
                    target_message_id=mid,
                    auth_result="not_found",
                    alarm=False,
                )
                return {"ok": False, "error": "message not found"}
            if outcome == "forbidden_mutation":
                inst.record_audit(
                    ctx=ctx,
                    tool="ack_message",
                    claimed_agent=p.seat,
                    target_message_id=mid,
                    auth_result="forbidden_mutation",
                    alarm=True,
                )
                return {"ok": False, "error": "forbidden_mutation"}
            if ack_audit_row is not None:
                inst.emit_audit_log(ack_audit_row, ctx=ctx, alarm=False, swallow_errors=True)
            inst._touch(p.seat, swallow_errors=True)
            return {
                "ok": True,
                "message_id": mid,
                "newly_acked": 0 if outcome == "already_acked" else changed,
            }

        # Non-enforced (off or shadow non-canary) path.
        if p is not None and not already_audited and inst.mode == "shadow" and peek is not None:
            if peek["to_agent"] != p.seat or peek["to_agent"] in inst.broadcast_inboxes:
                inst.record_audit(
                    ctx=ctx,
                    tool="ack_message",
                    claimed_agent=p.seat,
                    target_message_id=mid,
                    auth_result="shadow_would_reject:forbidden_mutation",
                    alarm=False,
                )
            else:
                inst.record_audit(
                    ctx=ctx,
                    tool="ack_message",
                    claimed_agent=p.seat,
                    target_message_id=mid,
                    auth_result="ok",
                    alarm=False,
                )
        inst._touch(eff or None)
        refused_broadcast: str | None = None
        with inst._conn() as c:
            c.execute("BEGIN IMMEDIATE")
            row = c.execute("SELECT to_agent FROM messages WHERE id=?", (mid,)).fetchone()
            if row is not None and row["to_agent"] in inst.broadcast_inboxes:
                refused_broadcast = row["to_agent"]
                changed = 0
            else:
                cur = c.execute(
                    "UPDATE messages SET acked=1, acked_ts=?, "
                    "acked_by_principal=COALESCE(acked_by_principal, ?), "
                    "acked_correlation_id=COALESCE(acked_correlation_id, ?), "
                    "acked_client_instance_id=COALESCE(acked_client_instance_id, ?) "
                    "WHERE id=? AND acked=0",
                    (
                        provider.auth_server().time.time(),
                        p.principal_id if p is not None else None,
                        ctx.correlation_id if p is not None else None,
                        ctx.effective_client_instance_id if p is not None else None,
                        mid,
                    ),
                )
                changed = cur.rowcount
            c.execute("COMMIT")
        if refused_broadcast is not None:
            return {
                "ok": False,
                "error": "broadcast_row_not_ackable",
                "message_id": mid,
                "to_agent": refused_broadcast,
                "detail": _BROADCAST_REFUSAL_DETAIL,
            }
        return {"ok": True, "message_id": mid, "newly_acked": changed}

    return ack_message


def register_complete_message(inst: AuthenticatedBusInstance, mcp: FastMCP):
    @mcp.tool()
    def complete_message(message_id: int, result: str = "", agent: str = "") -> dict[str, Any]:
        ctx = inst._current_ctx()
        mid = inst._valid_message_id(message_id)
        if mid is None:
            return {
                "ok": False,
                "error": "message_id must be a signed 64-bit integer",
            }
        reserved_err = inst._check_reserved_sender(ctx, agent, tool="complete_message")
        if reserved_err is not None:
            return reserved_err
        p = ctx.principal

        with inst._conn() as c:
            peek = c.execute("SELECT to_agent, done FROM messages WHERE id=?", (mid,)).fetchone()
        target_to = peek["to_agent"] if peek is not None else None
        enforced = inst._is_enforced(ctx, claimed_agent=agent or None, target_to_agent=target_to)

        eff, err, already_audited = inst._authorize_tool_and_seat(
            ctx,
            tool="complete_message",
            claimed_agent=agent,
            target_message_id=mid,
            target_to_agent=target_to,
        )
        if err is not None:
            return err
        if eff:
            eff_reserved = inst._check_reserved_sender(ctx, eff, tool="complete_message")
            if eff_reserved is not None:
                return eff_reserved

        # BS-10: credential-shape check on `complete_message.result` (after auth).
        kind = credential_shape(result or "")
        if kind is not None:
            return {
                "ok": False,
                "error": f"credential-shaped value refused ({kind})",
            }

        def _maybe_insert_completion_notice(
            conn: sqlite3.Connection,
            row_data: sqlite3.Row,
            completed_by: str | None,
            completed_ts: float,
        ) -> int | None:
            if not int(row_data["notify_on_complete"] or 0):
                return None
            if row_data["completion_notice_id"] is not None:
                return int(row_data["completion_notice_id"])
            sender = (row_data["from_agent"] or "").strip()
            if not sender or sender in (
                row_data["to_agent"],
                DARK_READER_SENDER,
                "unknown",
            ):
                return None
            notice_body = (
                f"Completed message #{mid} by {completed_by or row_data['to_agent']}.\n"
                f"Result: {result or '(no result)'}"
            )
            ncur = conn.execute(
                """
                    INSERT INTO messages(
                        ts, from_agent, to_agent, subject, body, thread,
                        authenticated_from_principal, auth_key_id,
                        client_instance_id, correlation_id, auth_mode
                    ) VALUES(?,?,?,?,?,?,?,?,?,?,?)
                    """,
                (
                    completed_ts,
                    DARK_READER_SENDER,
                    sender,
                    f"completion-notice #{mid}: {row_data['subject'] or ''}".strip(),
                    notice_body,
                    row_data["thread"],
                    "system:agent-bus",
                    "system",
                    "agent-bus:server",
                    ctx.correlation_id,
                    ctx.auth_mode,
                ),
            )
            notice_id = int(ncur.lastrowid) if ncur.lastrowid is not None else None
            if notice_id is not None:
                conn.execute(
                    "UPDATE messages SET completion_notice_id=? WHERE id=?",
                    (notice_id, mid),
                )
            return notice_id

        if enforced and p is not None:
            now = provider.auth_server().time.time()
            outcome = "ok"
            notice_id: int | None = None
            with inst._conn() as c:
                c.execute("BEGIN IMMEDIATE")
                row = c.execute(
                    "SELECT from_agent, to_agent, subject, thread, done, "
                    "notify_on_complete, completion_notice_id "
                    "FROM messages WHERE id=?",
                    (mid,),
                ).fetchone()
                if row is None:
                    outcome = "not_found"
                elif row["to_agent"] != p.seat or row["to_agent"] in inst.broadcast_inboxes:
                    outcome = "forbidden_mutation"
                elif row["done"] == 1:
                    # M-3 / T8: write-once `done=0` preserves historical rows byte-unchanged.
                    outcome = "already_done"
                else:
                    cur = c.execute(
                        "UPDATE messages SET done=1, done_ts=?, done_by=?, result=?, "
                        "acked_ts=CASE WHEN acked=0 THEN ? ELSE acked_ts END, "
                        "acked_by_principal=CASE WHEN acked=0 THEN ? ELSE acked_by_principal END, "
                        "acked_correlation_id=CASE WHEN acked=0 THEN ? ELSE acked_correlation_id END, "
                        "acked_client_instance_id=CASE WHEN acked=0 THEN ? ELSE acked_client_instance_id END, "
                        "acked=1, "
                        "done_auth_principal=?, done_auth_key_id=?, "
                        "done_correlation_id=?, done_client_instance_id=? "
                        "WHERE id=? AND to_agent=? AND done=0",
                        (
                            now,
                            p.seat,
                            result or "",
                            now,
                            p.principal_id,
                            ctx.correlation_id,
                            ctx.effective_client_instance_id,
                            p.principal_id,
                            p.key_id,
                            ctx.correlation_id,
                            ctx.effective_client_instance_id,
                            mid,
                            p.seat,
                        ),
                    )
                    if cur.rowcount == 0:
                        c.execute("SELECT done FROM messages WHERE id=?", (mid,)).fetchone()
                        outcome = "already_done"
                    else:
                        notice_id = _maybe_insert_completion_notice(c, row, p.seat, now)
                complete_audit_row: dict[str, Any] | None = None
                if outcome in ("ok", "already_done"):
                    complete_audit_row = inst.record_audit(
                        ctx=ctx,
                        tool="complete_message",
                        claimed_agent=p.seat,
                        target_message_id=mid,
                        auth_result="ok",
                        alarm=False,
                        conn=c,
                        emit_log=False,
                    )
                c.execute("COMMIT")

            if outcome == "not_found":
                inst.record_audit(
                    ctx=ctx,
                    tool="complete_message",
                    claimed_agent=p.seat,
                    target_message_id=mid,
                    auth_result="not_found",
                    alarm=False,
                )
                return {"ok": False, "error": "message not found"}
            if outcome == "forbidden_mutation":
                inst.record_audit(
                    ctx=ctx,
                    tool="complete_message",
                    claimed_agent=p.seat,
                    target_message_id=mid,
                    auth_result="forbidden_mutation",
                    alarm=True,
                )
                return {"ok": False, "error": "forbidden_mutation"}
            if complete_audit_row is not None:
                inst.emit_audit_log(complete_audit_row, ctx=ctx, alarm=False, swallow_errors=True)
            inst._touch(p.seat, swallow_errors=True)
            if outcome == "already_done":
                return {
                    "ok": True,
                    "message_id": mid,
                    "completed": False,
                    "already_done": True,
                }
            out: dict[str, Any] = {"ok": True, "message_id": mid, "completed": True}
            if notice_id is not None:
                out["notified"] = True
                out["completion_notice_id"] = notice_id
            return out

        # Non-enforced path still preserves write-once `done=0` so historical
        # probe rows are never overwritten.
        if p is not None and not already_audited and inst.mode == "shadow" and peek is not None:
            if peek["to_agent"] != p.seat or peek["to_agent"] in inst.broadcast_inboxes:
                inst.record_audit(
                    ctx=ctx,
                    tool="complete_message",
                    claimed_agent=p.seat,
                    target_message_id=mid,
                    auth_result="shadow_would_reject:forbidden_mutation",
                    alarm=False,
                )
            else:
                inst.record_audit(
                    ctx=ctx,
                    tool="complete_message",
                    claimed_agent=p.seat,
                    target_message_id=mid,
                    auth_result="ok",
                    alarm=False,
                )
        inst._touch(eff or None)
        now = provider.auth_server().time.time()
        refused_broadcast = None
        notice_id = None
        with inst._conn() as c:
            c.execute("BEGIN IMMEDIATE")
            row = c.execute(
                "SELECT from_agent, to_agent, subject, thread, done, "
                "notify_on_complete, completion_notice_id "
                "FROM messages WHERE id=?",
                (mid,),
            ).fetchone()
            if row is not None and row["to_agent"] in inst.broadcast_inboxes:
                refused_broadcast = row["to_agent"]
                c.execute("COMMIT")
            elif row is not None and row["done"] == 1:
                c.execute("COMMIT")
                return {
                    "ok": True,
                    "message_id": mid,
                    "completed": False,
                    "already_done": True,
                }
            else:
                done_by = (p.seat if p is not None else eff) or None
                cur = c.execute(
                    "UPDATE messages SET done=1, done_ts=?, done_by=?, result=?, "
                    "acked_ts=CASE WHEN acked=0 THEN ? ELSE acked_ts END, "
                    "acked_by_principal=CASE WHEN acked=0 THEN ? ELSE acked_by_principal END, "
                    "acked_correlation_id=CASE WHEN acked=0 THEN ? ELSE acked_correlation_id END, "
                    "acked_client_instance_id=CASE WHEN acked=0 THEN ? ELSE acked_client_instance_id END, "
                    "acked=1, "
                    "done_auth_principal=COALESCE(done_auth_principal, ?), "
                    "done_auth_key_id=COALESCE(done_auth_key_id, ?), "
                    "done_correlation_id=COALESCE(done_correlation_id, ?), "
                    "done_client_instance_id=COALESCE(done_client_instance_id, ?) "
                    "WHERE id=? AND done=0",
                    (
                        now,
                        done_by,
                        result or "",
                        now,
                        p.principal_id if p is not None else None,
                        ctx.correlation_id if p is not None else None,
                        ctx.effective_client_instance_id if p is not None else None,
                        p.principal_id if p is not None else None,
                        p.key_id if p is not None else None,
                        ctx.correlation_id if p is not None else None,
                        ctx.effective_client_instance_id if p is not None else None,
                        mid,
                    ),
                )
                changed = cur.rowcount
                if changed > 0 and row is not None:
                    notice_id = _maybe_insert_completion_notice(c, row, done_by, now)
                c.execute("COMMIT")
        if refused_broadcast is not None:
            return {
                "ok": False,
                "error": "broadcast_row_not_ackable",
                "message_id": mid,
                "to_agent": refused_broadcast,
                "detail": _BROADCAST_REFUSAL_DETAIL,
            }
        reply: dict[str, Any] = {
            "ok": True,
            "message_id": mid,
            "completed": changed > 0,
        }
        if notice_id is not None:
            reply["notified"] = True
            reply["completion_notice_id"] = notice_id
        return reply

    return complete_message
