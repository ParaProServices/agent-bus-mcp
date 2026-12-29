# SPDX-License-Identifier: Apache-2.0
"""Message delivery, acknowledgement, and completion tools."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from agent_bus_mcp._bus.instance import AuthenticatedBusInstance
import json
import re
import sqlite3

from mcp.server.fastmcp import FastMCP
from pydantic import StrictBool, StrictInt

from agent_bus_mcp import _write_admission
from agent_bus_mcp._bus import provider
from agent_bus_mcp._bus.identity import CHANNEL_NAME_RE, FACADE_SEAT_RE
from agent_bus_mcp._bus.presence import DARK_READER_SENDER
from agent_bus_mcp._bus.storage import _SQLITE_INT_MAX
from agent_bus_mcp._bus.tools.claims import (
    complete_shared_message,
    completion_claim,
    end_claim,
    held_by,
)
from agent_bus_mcp._bus.tools.inbox import _BROADCAST_REFUSAL_DETAIL
from agent_bus_mcp._credentials import credential_shape

_IDEMPOTENCY_KEY = re.compile(r"[\x21-\x7e]{1,128}")


_IDEMPOTENCY_KEY_ERROR = "idempotency_key must be 1-128 visible ASCII characters"


_EVIDENCE_NAME = re.compile(r"[a-z][a-z0-9_]{0,31}")
EVIDENCE_MAX_ENTRIES = 16
EVIDENCE_MAX_VALUE_LEN = 500
EVIDENCE_MAX_LINE_LEN = 4_000
EVIDENCE_MAX_RESULT_LEN = 16_384


def _evidence_fault(evidence: Any) -> str | None:
    if not isinstance(evidence, dict):
        return "evidence must be an object of text values"
    if len(evidence) > EVIDENCE_MAX_ENTRIES:
        return f"evidence has more than {EVIDENCE_MAX_ENTRIES} entries"
    for name, value in evidence.items():
        if not isinstance(name, str) or not _EVIDENCE_NAME.fullmatch(name):
            return "an evidence name must match ^[a-z][a-z0-9_]{0,31}$"
        if not isinstance(value, str) or not 1 <= len(value) <= EVIDENCE_MAX_VALUE_LEN:
            return f"an evidence value must be text of 1-{EVIDENCE_MAX_VALUE_LEN} characters"
        try:
            value.encode("utf-8")
        except UnicodeEncodeError:
            return "an evidence value must be valid UTF-8"
    return None


def _result_with_evidence(result: str, evidence: Any) -> tuple[str, dict[str, Any] | None]:
    """Return the text to store, or a refusal. Nothing is ever cut."""
    values: list[str] = []
    if evidence is not None and evidence != {}:
        fault = _evidence_fault(evidence)
        line = "" if fault else (
            f"evidence: {json.dumps(evidence, ensure_ascii=False, separators=(',', ':'))}"
        )
        if len(line) > EVIDENCE_MAX_LINE_LEN:
            fault = f"evidence is longer than {EVIDENCE_MAX_LINE_LEN} characters"
        if fault is not None:
            return "", {"ok": False, "error": "invalid_evidence", "detail": fault}
        values = list(evidence.values())
        result = f"{result}\n{line}" if result else line
        if len(result) > EVIDENCE_MAX_RESULT_LEN:
            return "", {
                "ok": False,
                "error": "result_too_long",
                "detail": f"result with evidence is longer than {EVIDENCE_MAX_RESULT_LEN} characters",
            }
    # BS-10: credential-shape check on what `complete_message` stores.
    for value in (*values, result):
        kind = credential_shape(value)
        if kind is not None:
            return "", {"ok": False, "error": f"credential-shaped value refused ({kind})"}
    return result, None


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
    # Nothing is written yet. A managed transaction must stay open for the audit row, so no ROLLBACK here.
    c.execute("COMMIT")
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


def _claim_refusal(error: str, message_id: int, claim: Any) -> dict[str, Any]:
    refusal: dict[str, Any] = {"ok": False, "error": error}
    if claim is not None:
        refusal.update({"message_id": message_id, **held_by(claim)})
    return refusal


def _insert_completion_notice(
    conn: sqlite3.Connection,
    ctx: Any,
    mid: int,
    row_data: sqlite3.Row,
    completed_by: str | None,
    completed_ts: float,
    text: str,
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
        f"Result: {text or '(no result)'}"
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


def _complete_enforced(
    inst: AuthenticatedBusInstance,
    ctx: Any,
    mid: int,
    text: str,
    *,
    claim_token: str,
    claim_epoch: int,
) -> dict[str, Any]:
    p = ctx.principal
    outcome = "ok"
    notice_id: int | None = None
    claim: Any = None
    with inst._conn() as c:
        c.execute("BEGIN IMMEDIATE")
        now = provider.auth_server().time.time()
        row = c.execute(
            "SELECT from_agent, to_agent, subject, thread, done, "
            "notify_on_complete, completion_notice_id "
            "FROM messages WHERE id=?",
            (mid,),
        ).fetchone()
        if row is None:
            outcome = "not_found"
        else:
            own = row["to_agent"] == p.seat and row["to_agent"] not in inst.broadcast_inboxes
            # M-3 / T8: write-once `done=0` preserves historical rows byte-unchanged.
            refused_by, claim = completion_claim(
                c, inst, p, p.seat, row, mid, now,
                token=claim_token, epoch=claim_epoch, allowed=own,
            )
            outcome = refused_by or "ok"
        if outcome == "ok" and not own:
            complete_shared_message(c, ctx, mid, now=now, seat=p.seat, result=text)
            notice_id = _insert_completion_notice(c, ctx, mid, row, p.seat, now, text)
        elif outcome == "ok":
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
                    text,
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
                notice_id = _insert_completion_notice(c, ctx, mid, row, p.seat, now, text)
        if outcome == "ok" and claim is not None:
            end_claim(c, claim["id"], now, "completed")
        complete_audit_row: dict[str, Any] | None = None
        if outcome not in ("not_found", "forbidden_mutation"):
            complete_audit_row = inst.record_audit(
                ctx=ctx,
                tool="complete_message",
                claimed_agent=p.seat,
                target_message_id=mid,
                auth_result="ok" if outcome == "already_done" else outcome,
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
    if outcome in ("claim_required", "claim_not_held"):
        return _claim_refusal(outcome, mid, claim)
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


def register_complete_message(inst: AuthenticatedBusInstance, mcp: FastMCP):
    @mcp.tool()
    def complete_message(
        message_id: int,
        result: str = "",
        agent: str = "",
        claim_token: str = "",
        claim_epoch: StrictInt = 0,
        evidence: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        """Mark the task in a message as done, once, with its result.

        If you claimed the message, pass ``claim_token`` and ``claim_epoch``. ``claim_required`` means that
        another session is doing the task. ``claim_not_held`` means that your claim has ended. ``evidence`` is
        an optional object of short texts, for example commit, pull_request and tests.
        """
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

        text, refusal = _result_with_evidence(result or "", evidence)
        if refusal is not None:
            if p is not None and not already_audited:
                refused_as = refusal["error"]
                inst.record_audit(
                    ctx=ctx,
                    tool="complete_message",
                    claimed_agent=p.seat,
                    target_message_id=mid,
                    auth_result=refused_as if refused_as.isidentifier() else "credential_shape",
                )
            return refusal

        if enforced and p is not None:
            return _complete_enforced(
                inst, ctx, mid, text, claim_token=claim_token, claim_epoch=claim_epoch
            )

        # Non-enforced path still preserves write-once `done=0` so historical
        # probe rows are never overwritten.
        inst._touch(eff or None)
        done_by = (p.seat if p is not None else eff) or None
        refused_by = None
        claim = None
        changed = 0
        notice_id = None
        shadow_audit_row = None
        with inst._conn() as c:
            c.execute("BEGIN IMMEDIATE")
            now = provider.auth_server().time.time()
            row = c.execute(
                "SELECT from_agent, to_agent, subject, thread, done, "
                "notify_on_complete, completion_notice_id "
                "FROM messages WHERE id=?",
                (mid,),
            ).fetchone()
            if row is not None:
                broadcast = row["to_agent"] in inst.broadcast_inboxes
                refused_by, claim = completion_claim(
                    c, inst, p, done_by, row, mid, now,
                    token=claim_token, epoch=claim_epoch, allowed=not broadcast,
                )
                claim_refused = refused_by in ("claim_required", "claim_not_held")
                if p is not None and not already_audited and (inst.mode == "shadow" or claim_refused):
                    audit_result = "ok"
                    if claim_refused:
                        audit_result = str(refused_by)
                    elif claim is None and (broadcast or row["to_agent"] != p.seat):
                        audit_result = "shadow_would_reject:forbidden_mutation"
                    shadow_audit_row = inst.record_audit(
                        ctx=ctx,
                        tool="complete_message",
                        claimed_agent=p.seat,
                        target_message_id=mid,
                        auth_result=audit_result,
                        alarm=False,
                        conn=c,
                        emit_log=False,
                    )
            if (
                row is not None
                and refused_by is None
                and claim is not None
                and (broadcast or row["to_agent"] != done_by)
            ):
                changed = complete_shared_message(c, ctx, mid, now=now, seat=done_by, result=text)
            elif refused_by is None:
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
                        text,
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
                notice_id = _insert_completion_notice(c, ctx, mid, row, done_by, now, text)
                if claim is not None:
                    end_claim(c, claim["id"], now, "completed")
            c.execute("COMMIT")
        if shadow_audit_row is not None:
            inst.emit_audit_log(shadow_audit_row, ctx=ctx, alarm=False, swallow_errors=True)
        if refused_by in ("claim_required", "claim_not_held"):
            return _claim_refusal(refused_by, mid, claim)
        if refused_by == "already_done":
            return {
                "ok": True,
                "message_id": mid,
                "completed": False,
                "already_done": True,
            }
        if refused_by is not None and row is not None:
            return {
                "ok": False,
                "error": "broadcast_row_not_ackable",
                "message_id": mid,
                "to_agent": row["to_agent"],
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
