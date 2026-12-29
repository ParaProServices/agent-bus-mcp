# SPDX-License-Identifier: Apache-2.0
"""Task claims: a time-limited right to do the task in one message (ADR-0004 / #102).

A claim is a ``file_leases`` row in a workspace that no reservation tool accepts. Its row number is the
claim epoch, and ``holder_key_id`` holds the hash of the claim token. No tool returns that column.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from agent_bus_mcp._bus.instance import AuthenticatedBusInstance

from mcp.server.fastmcp import FastMCP
from pydantic import StrictInt

from agent_bus_mcp._bus import provider
from agent_bus_mcp._bus.storage import _SQLITE_INT_MAX
from agent_bus_mcp._bus.tools.inbox import (
    authorize_message_read,
    message_access,
    message_unreadable,
)
from agent_bus_mcp._bus.tools.leases import CLAIM_WORKSPACE, _validate_reason

CLAIM_DEFAULT_SECONDS = 900
CLAIM_MIN_SECONDS = 30
CLAIM_MAX_SECONDS = 4 * 3600
CLAIM_MAX_LIVE_PER_SEAT = 100

_CLAIM_COLS = "id, holder_seat, holder_key_id, reason, expires_at, released_at, release_reason"
_NOT_HELD: dict[str, Any] = {"ok": False, "error": "claim_not_held"}


def _claim_path(message_id: int) -> str:
    return f"message/{message_id}"


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8", "surrogatepass")).hexdigest()


def _open_claim(c: Any, message_id: int) -> Any:
    return c.execute(
        f"SELECT {_CLAIM_COLS} FROM file_leases "
        "WHERE released_at IS NULL AND workspace = ? AND path_fold = ?",
        (CLAIM_WORKSPACE, _claim_path(message_id)),
    ).fetchone()


def live_claim(c: Any, message_id: int, now: float) -> Any:
    """Return the claim that binds a message now, or None."""
    row = _open_claim(c, message_id)
    return row if row is not None and float(row["expires_at"]) > now else None


def shown_claim(c: Any, message_id: int, seat: str | None, token: Any, epoch: Any) -> Any:
    """Return the claim, live or ended, that this seat proves with its token and epoch, or None."""
    if (
        not seat
        or not isinstance(token, str)
        or not isinstance(epoch, int)
        or isinstance(epoch, bool)
        or not 1 <= epoch <= _SQLITE_INT_MAX
    ):
        return None
    row = c.execute(
        f"SELECT {_CLAIM_COLS} FROM file_leases WHERE id = ? AND workspace = ? AND path_fold = ?",
        (epoch, CLAIM_WORKSPACE, _claim_path(message_id)),
    ).fetchone()
    if (
        row is None
        or row["holder_seat"] != seat
        or not hmac.compare_digest(str(row["holder_key_id"]), _token_hash(token))
    ):
        return None
    return row


def is_live(row: Any, now: float) -> bool:
    return row is not None and row["released_at"] is None and float(row["expires_at"]) > now


def end_claim(c: Any, epoch: int, at: float, reason: str) -> None:
    c.execute(
        "UPDATE file_leases SET released_at = ?, updated_at = ?, release_reason = ? WHERE id = ?",
        (at, at, reason, epoch),
    )


def held_by(row: Any) -> dict[str, Any]:
    """Tell another caller who holds a claim and until when, never how the holder proves it."""
    return {"already_claimed_by": row["holder_seat"], "claimed_until": float(row["expires_at"])}


def may_claim(inst: AuthenticatedBusInstance, principal: Any, agent: str | None, to_agent: str) -> bool:
    """Of the seats that can read a message, its recipients can claim it."""
    if principal is None:
        return agent == to_agent and not to_agent.startswith("channel:")
    access = message_access(inst, principal, {"to_agent": to_agent, "from_agent": None, "thread": None})
    return access.channel or access.broadcast or principal.seat == to_agent


def completion_claim(
    c: Any,
    inst: AuthenticatedBusInstance,
    principal: Any,
    seat: str | None,
    message: Any,
    message_id: int,
    now: float,
    *,
    token: Any,
    epoch: Any,
    allowed: bool,
) -> tuple[str | None, Any]:
    """Return ``(refusal_or_none, claim)`` for completing a message, inside the caller's transaction.

    ``allowed`` says if the caller may complete the message without a claim. The claim is the live one that the
    caller has shown, or with ``claim_required`` the one that is in the way.
    """
    shown = bool(token or epoch)
    claimable = may_claim(inst, principal, seat, message["to_agent"])
    claim = shown_claim(c, message_id, seat, token, epoch) if shown and claimable else None
    if message["done"] and (
        claim["release_reason"] == "completed" if claim is not None else allowed and not shown
    ):
        return "already_done", None
    if shown and (allowed or claimable):
        return (None, claim) if is_live(claim, now) else ("claim_not_held", None)
    if not allowed:
        return "forbidden_mutation", None
    in_the_way = live_claim(c, message_id, now)
    return ("claim_required", in_the_way) if in_the_way is not None else (None, None)


def complete_shared_message(
    c: Any, ctx: Any, message_id: int, *, now: float, seat: str | None, result: str
) -> int:
    """Complete a claimed broadcast or channel message. ``acked`` stays: delivery is per seat there."""
    p = ctx.principal
    return c.execute(
        "UPDATE messages SET done=1, done_ts=?, done_by=?, result=?, done_auth_principal=?, "
        "done_auth_key_id=?, done_correlation_id=?, done_client_instance_id=? WHERE id=? AND done=0",
        (
            now, seat, result,
            p.principal_id if p is not None else None,
            p.key_id if p is not None else None,
            ctx.correlation_id if p is not None else None,
            ctx.effective_client_instance_id if p is not None else None,
            message_id,
        ),
    ).rowcount


def _lease_seconds_error(inst: AuthenticatedBusInstance, value: Any) -> dict[str, Any] | None:
    if inst._strict_int(value) and CLAIM_MIN_SECONDS <= value <= CLAIM_MAX_SECONDS:
        return None
    return {
        "ok": False,
        "error": "invalid_lease_seconds",
        "detail": f"lease_seconds must be an integer between {CLAIM_MIN_SECONDS} and {CLAIM_MAX_SECONDS}",
    }


class _Call:
    """One call of a claim tool: who asks, for which message, and its single audit row."""

    def __init__(self, inst: AuthenticatedBusInstance, tool: str) -> None:
        self.inst = inst
        self.tool = tool
        self.ctx = inst._current_ctx()
        self.message_id: int | None = None
        self.seat = ""
        self.audited = False

    def audit(self, outcome: str, conn: Any = None) -> Any:
        """Record the outcome. A managed write needs an audit row even when it changes nothing."""
        if self.ctx.principal is None or self.audited:
            return None
        self.audited = True
        return self.inst.record_audit(
            ctx=self.ctx,
            tool=self.tool,
            claimed_agent=self.seat or None,
            target_message_id=self.message_id,
            auth_result=outcome if outcome.isidentifier() else "credential_shape",
            conn=conn,
            emit_log=conn is None,
        )

    def refuse(self, refusal: dict[str, Any]) -> dict[str, Any]:
        self.audit(refusal["error"])
        return refusal

    def authorize(self, message_id: Any, agent: str) -> dict[str, Any] | None:
        """Return a refusal unless the caller may use the tool and read the message."""
        inst, ctx = self.inst, self.ctx
        reserved = inst._check_reserved_sender(ctx, agent, tool=self.tool)
        if reserved is not None:
            return reserved
        self.message_id = inst._valid_message_id(message_id)
        if self.message_id is None:
            self.seat = ctx.principal.seat if ctx.principal is not None else agent
            self.audit("invalid_message_id")
            return {"ok": False, "error": "message_id must be a signed 64-bit integer"}
        with inst._conn() as c:
            row = c.execute(
                "SELECT to_agent, from_agent, thread FROM messages WHERE id=?", (self.message_id,)
            ).fetchone()
        eff, err, self.audited, _ = authorize_message_read(
            inst, ctx, tool=self.tool, agent=agent, message_id=self.message_id, row=row
        )
        if err is not None:
            return err
        assert eff is not None and row is not None
        self.seat = ctx.principal.seat if ctx.principal is not None else eff
        reserved = inst._check_reserved_sender(ctx, self.seat, tool=self.tool)
        if reserved is not None:
            return reserved
        if not may_claim(inst, ctx.principal, self.seat, row["to_agent"]):
            return self.refuse({"ok": False, "error": "not_claimable", "message_id": self.message_id})
        return None

    def finish(self, audit_row: Any, reply: dict[str, Any]) -> dict[str, Any]:
        if audit_row is not None:
            self.inst.emit_audit_log(audit_row, ctx=self.ctx, alarm=False, swallow_errors=True)
        if reply["ok"]:
            self.inst._touch(self.seat, swallow_errors=True)
        return reply


def register_claim_message(inst: AuthenticatedBusInstance, mcp: FastMCP):
    @mcp.tool()
    def claim_message(
        message_id: int,
        agent: str = "",
        lease_seconds: StrictInt = CLAIM_DEFAULT_SECONDS,
        reason: str = "",
    ) -> dict[str, Any]:
        """Claim the task in a message before you start it, so that only one session does it.

        Only one caller gets ``ok: true`` with ``claim_token``, ``claim_epoch`` and ``claimed_until``. Keep
        the token for this session: it is shown once, and renew_claim, release_claim and complete_message
        need it with the epoch. If another session holds the claim, the answer names the seat
        (``already_claimed_by``) and the end of the claim (``claimed_until``): do not start the task.
        """
        call = _Call(inst, "claim_message")
        err = call.authorize(message_id, agent)
        if err is not None:
            return err
        err = _lease_seconds_error(inst, lease_seconds) or _validate_reason(reason)[1]
        if err is not None:
            return call.refuse(err)
        p, mid = call.ctx.principal, call.message_id
        assert mid is not None
        reply: dict[str, Any] = {"ok": False, "claimed": False, "message_id": mid}

        with inst._conn() as c:
            c.execute("BEGIN IMMEDIATE")
            # Read the clock with the lock held: waiting for it can outlast another session's claim.
            now = provider.auth_server().time.time()
            message = c.execute("SELECT done FROM messages WHERE id=?", (mid,)).fetchone()
            current = _open_claim(c, mid)
            outcome = "ok"
            if message is None:
                outcome = "not_found"
                reply = message_unreadable(call.ctx, mid, call.seat)
            elif message["done"]:
                outcome = "already_done"
                reply["error"] = outcome
            elif is_live(current, now):
                outcome = "already_claimed"
                reply.update({"error": outcome, **held_by(current), "reason": current["reason"]})
            elif (
                c.execute(
                    "SELECT COUNT(*) FROM file_leases WHERE released_at IS NULL AND workspace = ? "
                    "AND holder_seat = ? AND expires_at > ?",
                    (CLAIM_WORKSPACE, call.seat, now),
                ).fetchone()[0]
                >= CLAIM_MAX_LIVE_PER_SEAT
            ):
                outcome = "claim_quota_exceeded"
                reply.update({"error": outcome, "max_live_per_seat": CLAIM_MAX_LIVE_PER_SEAT})
            else:
                if current is not None:
                    outcome = "ok_takeover"
                    end_claim(c, current["id"], float(current["expires_at"]), "expired")
                token = f"abclaim_{secrets.token_urlsafe(32)}"
                path = _claim_path(mid)
                until = now + lease_seconds
                cur = c.execute(
                    "INSERT INTO file_leases "
                    "(workspace, path_canonical, path_fold, is_prefix, holder_seat, "
                    "holder_principal, holder_key_id, reason, acquired_at, updated_at, expires_at) "
                    "VALUES (?, ?, ?, 0, ?, ?, ?, ?, ?, ?, ?)",
                    (
                        CLAIM_WORKSPACE, path, path, call.seat,
                        p.principal_id if p is not None else None,
                        _token_hash(token), reason, now, now, until,
                    ),
                )
                reply.update(
                    ok=True, claimed=True, claim_token=token, claim_epoch=int(cur.lastrowid or 0),
                    claimed_until=until,
                )
            audit_row = call.audit(outcome, c)
            c.execute("COMMIT")
        return call.finish(audit_row, reply)

    return claim_message


def _change_held_claim(call: _Call, token: str, epoch: int, lease_seconds: int | None) -> dict[str, Any]:
    """Renew the caller's live claim, or end it if there is no new lease time."""
    mid = call.message_id
    assert mid is not None
    with call.inst._conn() as c:
        c.execute("BEGIN IMMEDIATE")
        now = provider.auth_server().time.time()
        row = shown_claim(c, mid, call.seat, token, epoch)
        reply = dict(_NOT_HELD)
        message = c.execute("SELECT done FROM messages WHERE id=?", (mid,)).fetchone()
        if is_live(row, now) and lease_seconds is not None and (message is None or message["done"]):
            # Version 1.0.0 completes a message and leaves its claim open.
            end_claim(c, epoch, now, "released")
            reply["error"] = "already_done"
        elif is_live(row, now):
            reply = {"ok": True, "message_id": mid}
            if lease_seconds is None:
                end_claim(c, epoch, now, "released")
                reply["released"] = True
            else:
                reply.update(claim_epoch=epoch, claimed_until=now + lease_seconds)
                c.execute(
                    "UPDATE file_leases SET updated_at = ?, expires_at = ?, "
                    "renew_count = renew_count + 1 WHERE id = ?",
                    (now, now + lease_seconds, epoch),
                )
        audit_row = call.audit(reply.get("error", "ok"), c)
        c.execute("COMMIT")
    return call.finish(audit_row, reply)


def register_renew_claim(inst: AuthenticatedBusInstance, mcp: FastMCP):
    @mcp.tool()
    def renew_claim(
        message_id: int,
        claim_token: str,
        claim_epoch: StrictInt,
        agent: str = "",
        lease_seconds: StrictInt = CLAIM_DEFAULT_SECONDS,
    ) -> dict[str, Any]:
        """Extend your live claim. ``claim_not_held`` means that it is no longer yours: stop the work."""
        call = _Call(inst, "renew_claim")
        err = call.authorize(message_id, agent)
        if err is not None:
            return err
        err = _lease_seconds_error(inst, lease_seconds)
        if err is not None:
            return call.refuse(err)
        return _change_held_claim(call, claim_token, claim_epoch, lease_seconds)

    return renew_claim


def register_release_claim(inst: AuthenticatedBusInstance, mcp: FastMCP):
    @mcp.tool()
    def release_claim(
        message_id: int, claim_token: str, claim_epoch: StrictInt, agent: str = ""
    ) -> dict[str, Any]:
        """Give up your live claim without completing the task, so that another session can claim it."""
        call = _Call(inst, "release_claim")
        err = call.authorize(message_id, agent)
        if err is not None:
            return err
        return _change_held_claim(call, claim_token, claim_epoch, None)

    return release_claim
