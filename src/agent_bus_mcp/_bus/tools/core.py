# SPDX-License-Identifier: Apache-2.0
"""Identity, presence ping, and agent discovery tools."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from agent_bus_mcp._bus.instance import AuthenticatedBusInstance
import math

from mcp.server.fastmcp import FastMCP
from pydantic import StrictFloat, StrictInt

from agent_bus_mcp._bus import provider
from agent_bus_mcp._bus.identity import FACADE_SEAT_RE, _is_forever_reserved
from agent_bus_mcp._bus.presence import PRESENCE_STATUS_MAX_SECONDS, PRESENCE_STATUSES
from agent_bus_mcp._bus.registry import _FACADE_TOOL_ANNOTATIONS


def register_whoami(inst: AuthenticatedBusInstance, mcp: FastMCP):
    @mcp.tool(annotations=_FACADE_TOOL_ANNOTATIONS["whoami"])
    def whoami() -> dict[str, Any]:
        """Return server-attested authenticated principal metadata (0 presence touch)."""
        ctx = inst._current_ctx()
        p = ctx.principal
        if p is None:
            inst.record_audit(
                ctx=ctx,
                tool="whoami",
                claimed_agent=None,
                target_message_id=None,
                auth_result=ctx.auth_status,
                alarm=False,
            )
            return {"ok": False, "error": "unauthenticated", "auth_mode": inst.mode}
        if "whoami" not in p.allowed_tools:
            enforced = inst._is_enforced(ctx)
            if enforced:
                inst.record_audit(
                    ctx=ctx,
                    tool="whoami",
                    claimed_agent=p.seat,
                    target_message_id=None,
                    auth_result="forbidden_tool",
                    alarm=False,
                )
                return {"ok": False, "error": "forbidden_tool"}
            if inst.mode == "shadow":
                inst.record_audit(
                    ctx=ctx,
                    tool="whoami",
                    claimed_agent=p.seat,
                    target_message_id=None,
                    auth_result="shadow_would_reject:forbidden_tool",
                    alarm=False,
                )
        else:
            inst.record_audit(
                ctx=ctx,
                tool="whoami",
                claimed_agent=p.seat,
                target_message_id=None,
                auth_result="ok",
                alarm=False,
            )
        return {
            "ok": True,
            "principal": p.principal_id,
            "seat": p.seat,
            "scope": p.scope,
            "role": p.client_class,
            "key_id": p.key_id,
            "auth_mode": inst.mode,
        }

    return whoami


def register_ping(inst: AuthenticatedBusInstance, mcp: FastMCP):
    @mcp.tool()
    def ping(
        agent: str = "",
        status: str = "",
        status_seconds: StrictInt = 0,
    ) -> dict[str, Any]:
        ctx = inst._current_ctx()
        reserved_err = inst._check_reserved_sender(ctx, agent, tool="ping")
        if reserved_err is not None:
            return reserved_err
        eff, err, already_audited = inst._authorize_tool_and_seat(
            ctx, tool="ping", claimed_agent=agent
        )
        if err is not None:
            return err
        if eff:
            eff_reserved = inst._check_reserved_sender(ctx, eff, tool="ping")
            if eff_reserved is not None:
                return eff_reserved
        raw_status = (status or "").strip()
        if raw_status and raw_status not in ("clear", *PRESENCE_STATUSES):
            return {
                "ok": False,
                "error": f"status must be one of {('clear', *PRESENCE_STATUSES)}",
            }
        if raw_status and not eff:
            return {"ok": False, "error": "agent required when setting status"}
        if not inst._strict_int(status_seconds):
            return {"ok": False, "error": "status_seconds must be an integer"}
        if status_seconds < 0 or status_seconds > PRESENCE_STATUS_MAX_SECONDS:
            return {
                "ok": False,
                "error": f"status_seconds must be 0..{PRESENCE_STATUS_MAX_SECONDS}",
            }
        if raw_status in PRESENCE_STATUSES and status_seconds <= 0:
            return {
                "ok": False,
                "error": "status_seconds must be > 0 when setting a hold status",
            }
        if ctx.principal is not None and not already_audited:
            inst.record_audit(
                ctx=ctx,
                tool="ping",
                claimed_agent=eff,
                target_message_id=None,
                auth_result="ok",
                alarm=False,
            )
        now = provider.auth_server().time.time()
        if raw_status == "clear":
            inst._touch(eff or None, clear_status=True)
        elif raw_status in PRESENCE_STATUSES:
            inst._touch(
                eff or None,
                status=raw_status,
                status_until=now + int(status_seconds),
            )
        else:
            inst._touch(eff or None)
        out: dict[str, Any] = {"ok": True, "service": "agent-bus", "ts": now}
        if raw_status == "clear":
            out["status"] = None
        elif raw_status in PRESENCE_STATUSES:
            out["status"] = raw_status
            out["status_until"] = now + int(status_seconds)
        return out

    return ping


def register_list_agents(inst: AuthenticatedBusInstance, mcp: FastMCP):
    @mcp.tool(annotations=_FACADE_TOOL_ANNOTATIONS["list_agents"])
    def list_agents(
        stale_after_seconds: StrictInt | StrictFloat = 86400,
    ) -> dict[str, Any]:
        ctx = inst._current_ctx()
        p = ctx.principal
        enforced = inst._is_enforced(ctx)
        if p is None and enforced:
            inst.record_audit(
                ctx=ctx,
                tool="list_agents",
                claimed_agent=None,
                target_message_id=None,
                auth_result=ctx.auth_status,
                alarm=False,
            )
            return {"ok": False, "error": "unauthorized"}
        if p is not None and "list_agents" not in p.allowed_tools:
            if enforced:
                inst.record_audit(
                    ctx=ctx,
                    tool="list_agents",
                    claimed_agent=p.seat,
                    target_message_id=None,
                    auth_result="forbidden_tool",
                    alarm=False,
                )
                return {"ok": False, "error": "forbidden_tool"}
            if inst.mode == "shadow":
                inst.record_audit(
                    ctx=ctx,
                    tool="list_agents",
                    claimed_agent=p.seat,
                    target_message_id=None,
                    auth_result="shadow_would_reject:forbidden_tool",
                    alarm=False,
                )
        if isinstance(stale_after_seconds, bool) or not isinstance(
            stale_after_seconds, (int, float)
        ):
            return {
                "ok": False,
                "error": "stale_after_seconds must be a finite number >= 0",
                "agents": [],
            }
        try:
            stale_val = float(stale_after_seconds)
        except (TypeError, ValueError, OverflowError):
            return {
                "ok": False,
                "error": "stale_after_seconds must be a finite number >= 0",
                "agents": [],
            }
        if not math.isfinite(stale_val) or stale_val < 0.0:
            return {
                "ok": False,
                "error": "stale_after_seconds must be a finite number >= 0",
                "agents": [],
            }
        if p is not None and "list_agents" in p.allowed_tools:
            inst.record_audit(
                ctx=ctx,
                tool="list_agents",
                claimed_agent=p.seat,
                target_message_id=None,
                auth_result="ok",
                alarm=False,
            )
        elif p is None and inst.mode == "shadow":
            inst._check_shadow_downgrade(ctx, "list_agents", None, None)

        now = provider.auth_server().time.time()
        if p is not None and p.scope == "facade":
            reserved = inst._reserved_senders()
            visible = sorted(
                name
                for name in p.allowed_recipients
                if name != p.seat
                and not FACADE_SEAT_RE.fullmatch(name)
                and not name.startswith("channel:")
                and name not in inst.broadcast_inboxes
                and not _is_forever_reserved(name)
                and name not in reserved
            )
            seen_map: dict[str, float] = {}
            if visible:
                placeholders = ",".join("?" for _ in visible)
                with inst._conn() as c:
                    for r in c.execute(
                        f"SELECT agent, last_seen FROM presence WHERE agent IN ({placeholders})",
                        tuple(visible),
                    ).fetchall():
                        seen_map[str(r["agent"])] = float(r["last_seen"])
            facade_agents = []
            for name in visible:
                last = seen_map.get(name)
                if last is None:
                    coarse = "offline"
                else:
                    age = max(0.0, now - last)
                    if age <= 300.0:
                        coarse = "online"
                    elif age <= float(stale_after_seconds):
                        coarse = "recent"
                    else:
                        coarse = "offline"
                facade_agents.append({"agent": name, "status": coarse})
            return {"ok": True, "agents": facade_agents}

        with inst._conn() as c:
            rows = c.execute(
                "SELECT agent,last_seen,note,last_read_ts,status,status_until "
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
            oldest = {
                r["to_agent"]: r["t"]
                for r in c.execute(
                    "SELECT to_agent, MIN(ts) t FROM messages "
                    "WHERE acked=0 AND +done=0 GROUP BY to_agent"
                ).fetchall()
            }
        agents = []
        for r in rows:
            age = now - r["last_seen"]
            oldest_ts = oldest.get(r["agent"])
            last_read_ts = r["last_read_ts"]
            live_st, live_rem = inst._live_status(r["status"], r["status_until"], now)
            entry: dict[str, Any] = {
                "agent": r["agent"],
                "last_seen_age_seconds": round(age, 1),
                "recent": age <= stale_after_seconds,
                "note": r["note"],
                "pending_inbox": pending.get(r["agent"], 0),
                "oldest_unacked_ts": oldest_ts,
                "oldest_unread_age_seconds": (
                    round(now - oldest_ts, 1) if oldest_ts is not None else None
                ),
                "last_read_age_seconds": (
                    round(now - last_read_ts, 1) if last_read_ts is not None else None
                ),
                "poller_last_seen_age_seconds": (
                    round(now - pollers[r["agent"]], 1) if r["agent"] in pollers else None
                ),
            }
            if live_st is not None:
                entry["status"] = live_st
                entry["status_remaining_seconds"] = live_rem
            agents.append(entry)
        modeled = {r["agent"] for r in rows}
        poller_only = [
            {
                "agent": name,
                "poller_last_seen_age_seconds": round(now - seen, 1),
                "pending_inbox": pending.get(name, 0),
                "oldest_unacked_ts": oldest.get(name),
            }
            for name, seen in sorted(pollers.items(), key=lambda kv: -kv[1])
            if name not in modeled
        ]
        return {
            "ok": True,
            "now": now,
            "agents": agents,
            "poller_only": poller_only,
        }

    return list_agents
