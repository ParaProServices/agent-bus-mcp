# SPDX-License-Identifier: Apache-2.0
"""Auth mode, sender authorization, and quota policy."""

from __future__ import annotations

import datetime
import math
import sqlite3
from typing import TYPE_CHECKING, Any

from agent_bus_mcp._bus import provider
from agent_bus_mcp._bus.audit import BusAudit
from agent_bus_mcp._bus.identity import (
    CHANNEL_NAME_RE,
    AuthContext,
    Principal,
    _is_forever_reserved,
    canonicalize_sender_name,
)

VALID_AUTH_MODES = frozenset({"off", "shadow", "enforce"})


VALID_SCOPES = frozenset({"bus", "facade", "service"})


VALID_ROLES = frozenset({"reviewer", "operator", "admin"})


VALID_TUNNEL_MODES = frozenset({"cloudflare", "ngrok", "tailscale"})


_MAX_INSECURE_OVERRIDE_SECONDS = 24 * 60 * 60


def _broadcast_inboxes_from_env() -> frozenset[str]:
    raw = provider.environment().get("AGENT_BUS_BROADCAST_INBOXES", "fleet-primary,fleet-secondary")
    names = {part.strip() for part in raw.split(",") if part.strip()}
    return frozenset(names or {"fleet-primary", "fleet-secondary"})


def _read_budget_from_env() -> int:
    try:
        value = int(provider.auth_server().os.environ.get("AGENT_BUS_READ_BYTE_BUDGET", "24000"))
    except ValueError:
        return 24_000
    if value <= 0:
        return 24_000
    return max(1_000, value)


DEFAULT_MAX_HOPS = 8


DEFAULT_MAX_THREAD_TURNS = 0  # opt-in by default; set e.g. 20 (strict) or 60 (busy fleet)


DEFAULT_LOOP_WINDOW_SECONDS = 600.0


DEFAULT_FACADE_MAX_STORED_MESSAGES = 5_000


DEFAULT_FACADE_MAX_STORED_BYTES = 16 * 1024 * 1024  # 16 MiB per facade principal


def _validate_positive_quota(name: str, value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{name} must be a positive integer")
    return value


def _facade_max_stored_messages_from_env() -> int:
    try:
        value = int(
            provider.auth_server().os.environ.get(
                "AGENT_BUS_FACADE_MAX_MESSAGES",
                str(DEFAULT_FACADE_MAX_STORED_MESSAGES),
            )
        )
    except ValueError:
        return DEFAULT_FACADE_MAX_STORED_MESSAGES
    if value <= 0:
        return DEFAULT_FACADE_MAX_STORED_MESSAGES
    return value


def _facade_max_stored_bytes_from_env() -> int:
    try:
        value = int(
            provider.auth_server().os.environ.get(
                "AGENT_BUS_FACADE_MAX_BYTES",
                str(DEFAULT_FACADE_MAX_STORED_BYTES),
            )
        )
    except ValueError:
        return DEFAULT_FACADE_MAX_STORED_BYTES
    if value <= 0:
        return DEFAULT_FACADE_MAX_STORED_BYTES
    return value


def _max_hops_from_env() -> int:
    try:
        value = int(
            provider.auth_server().os.environ.get("AGENT_BUS_MAX_HOPS", str(DEFAULT_MAX_HOPS))
        )
    except ValueError:
        return DEFAULT_MAX_HOPS
    return max(0, value)


def _max_thread_turns_from_env() -> int:
    try:
        value = int(
            provider.auth_server().os.environ.get(
                "AGENT_BUS_MAX_THREAD_TURNS", str(DEFAULT_MAX_THREAD_TURNS)
            )
        )
    except ValueError:
        return DEFAULT_MAX_THREAD_TURNS
    return max(0, value)


def _loop_window_seconds_from_env() -> float:
    try:
        value = float(
            provider.auth_server().os.environ.get(
                "AGENT_BUS_LOOP_WINDOW_SECONDS", str(DEFAULT_LOOP_WINDOW_SECONDS)
            )
        )
    except ValueError:
        return DEFAULT_LOOP_WINDOW_SECONDS
    if not (value >= 0.0 and value < float("inf")):
        return DEFAULT_LOOP_WINDOW_SECONDS
    return value


BROADCAST_INBOXES = _broadcast_inboxes_from_env()


# NG-3: five service principals with zero legitimate unauthenticated senders
# today + server-internal alarm principal. Reserved unconditionally from
# Stage 1 (`mode=off`). `agent-bus-idle-watchdog` is reserved dynamically the instant
# an active service key is minted in `auth_keys.json` (zero env flags).
def _reserved_senders_from_env() -> frozenset[str]:
    defaults = {
        "agent-bus-security",
        "agent-bus-watchdog",
        "agent-bus-reaper",
        "agent-bus-review",
        "agent-bus-digest",
        "agent-bus-bridge",
    }
    extra = {
        part.strip().lower()
        for part in provider.environment().get("AGENT_BUS_RESERVED_SENDERS", "").split(",")
        if part.strip()
    }
    return frozenset(defaults | extra)


STATIC_RESERVED_SENDERS = _reserved_senders_from_env()


def parse_insecure_override_until(raw: str | None, *, now: float | None = None) -> float | None:
    """Parse ISO-8601 UTC deadline for loopback off/shadow override (future, <= 24h)."""
    text = (raw or "").strip()
    if not text:
        return None
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.datetime.fromisoformat(text)
    except ValueError as exc:
        raise ValueError(
            "insecure override deadline must be a valid ISO-8601 UTC timestamp"
        ) from exc
    if dt.tzinfo is None:
        raise ValueError("insecure override deadline must include an explicit UTC timezone offset")
    ts = dt.timestamp()
    cur = provider.auth_server().time.time() if now is None else float(now)
    if ts <= cur:
        raise ValueError("insecure override deadline has already expired")
    if (ts - cur) > _MAX_INSECURE_OVERRIDE_SECONDS:
        raise ValueError("insecure override deadline exceeds the maximum 24-hour window")
    return ts


def resolve_effective_auth_mode(
    *,
    explicit_mode: str | None,
    has_active_keys: bool,
    has_key_history: bool = False,
    is_exposed: bool = False,
    insecure_override_until: str | None = None,
    now: float | None = None,
) -> tuple[str, float | None]:
    """Resolve effective auth mode with fail-closed auto-enforce when keys exist.

    Returns ``(effective_mode, override_deadline_ts_or_none)``.
    """
    cleaned = (explicit_mode or "").strip().lower()
    if cleaned and cleaned not in VALID_AUTH_MODES:
        raise ValueError(
            f"invalid AGENT_BUS_AUTH_MODE={cleaned!r}; expected one of {sorted(VALID_AUTH_MODES)}"
        )

    if is_exposed:
        if cleaned in ("off", "shadow"):
            raise ValueError(
                f"auth mode {cleaned!r} is refused on exposed/non-loopback/tunnel instances; use 'enforce'"
            )
        if not has_active_keys:
            raise ValueError(
                "exposed/non-loopback/tunnel startup requires enforce mode with at least one active key"
            )
        if (insecure_override_until or "").strip():
            raise ValueError(
                "insecure override is never permitted on exposed/non-loopback/tunnel instances"
            )
        return "enforce", None

    if has_active_keys:
        if not cleaned:
            return "enforce", None
        if cleaned == "enforce":
            return "enforce", None
        override_ts = parse_insecure_override_until(insecure_override_until, now=now)
        if override_ts is None:
            raise ValueError(
                f"refusing auth mode {cleaned!r} while active keys exist in auth_keys.json; "
                "use 'enforce' (default) or supply --allow-insecure-override-until <ISO-UTC> (max 24h)"
            )
        return cleaned, override_ts

    if has_key_history:
        if cleaned == "enforce":
            return "enforce", None
        target_mode = cleaned or "off"
        override_ts = parse_insecure_override_until(insecure_override_until, now=now)
        if override_ts is None:
            raise ValueError(
                f"refusing unkeyed startup in auth mode {target_mode!r}: auth_keys.json has key "
                "history but no active keys; mint/rotate an active key or supply "
                "--allow-insecure-override-until <ISO-UTC> (max 24h)"
            )
        return target_mode, override_ts

    if not cleaned:
        return "off", None
    return cleaned, None


class BusPolicy(BusAudit):
    broadcast_inboxes: frozenset[str]
    enforce_seats: frozenset[str]
    facade_max_stored_messages: int
    facade_max_stored_bytes: int
    max_thread_turns: int
    loop_window_seconds: float

    if TYPE_CHECKING:
        @property
        def mode(self) -> str: ...

        @property
        def effective_mode(self) -> str: ...

    def _reserved_senders(self) -> frozenset[str]:
        return (
            provider.auth_server().STATIC_RESERVED_SENDERS | self.key_store.reserved_service_seats()
        )

    def _check_reserved_sender(
        self, ctx: AuthContext, raw_name: str, *, tool: str = "send_message"
    ) -> dict[str, Any] | None:
        """Mode-independent canonicalized reserved-principal guard (NG-3 + R4-4)."""
        if not raw_name:
            return None
        canon, has_disallowed = canonicalize_sender_name(raw_name)
        if _is_forever_reserved(canon):
            self.record_audit(
                ctx=ctx,
                tool=tool,
                claimed_agent=raw_name,
                target_message_id=None,
                auth_result="reserved_principal",
                alarm=True,
            )
            return {"ok": False, "error": "reserved_principal"}
        reserved = self._reserved_senders()
        if canon in reserved:
            p = ctx.principal
            if (
                not has_disallowed
                and raw_name == canon
                and p is not None
                and p.principal_kind == "service"
                and p.seat == canon
                and tool in p.allowed_tools
            ):
                return None
            self.record_audit(
                ctx=ctx,
                tool=tool,
                claimed_agent=raw_name,
                target_message_id=None,
                auth_result="reserved_principal",
                alarm=True,
            )
            return {"ok": False, "error": "reserved_principal"}
        if has_disallowed:
            self.record_audit(
                ctx=ctx,
                tool=tool,
                claimed_agent=raw_name,
                target_message_id=None,
                auth_result="invalid_sender_name",
                alarm=True,
            )
            return {"ok": False, "error": "invalid_sender_name"}
        return None

    def _is_enforced(
        self,
        ctx: AuthContext,
        *,
        claimed_agent: str | None = None,
        target_to_agent: str | None = None,
        target_from_agent: str | None = None,
    ) -> bool:
        if ctx.principal is not None and ctx.principal.scope == "facade":
            return True
        eff_mode = self.effective_mode
        if eff_mode == "enforce":
            return True
        if eff_mode == "shadow" and self.enforce_seats:
            if ctx.principal is not None and ctx.principal.seat in self.enforce_seats:
                return True
            if claimed_agent:
                canon, _ = canonicalize_sender_name(claimed_agent)
                if canon in self.enforce_seats:
                    return True
            if target_to_agent and target_to_agent in self.enforce_seats:
                return True
            if target_from_agent and target_from_agent in self.enforce_seats:
                return True
        return False

    def _check_shadow_downgrade(
        self,
        ctx: AuthContext,
        tool: str,
        claimed_agent: str | None,
        target_mid: int | None,
    ) -> None:
        """Record shadow audit (and R4-3 `downgrade_after_mint` alarm when applicable)."""
        if self.effective_mode != "shadow" or ctx.principal is not None:
            return
        if claimed_agent:
            canon, _ = canonicalize_sender_name(claimed_agent)
            if canon in self.key_store.active_minted_seats():
                self.record_audit(
                    ctx=ctx,
                    tool=tool,
                    claimed_agent=claimed_agent,
                    target_message_id=target_mid,
                    auth_result="shadow_would_reject:downgrade_after_mint",
                    alarm=True,
                )
                return
        self.record_audit(
            ctx=ctx,
            tool=tool,
            claimed_agent=claimed_agent,
            target_message_id=target_mid,
            auth_result=f"shadow_would_reject:{ctx.auth_status}",
            alarm=ctx.auth_status in ("unknown_token", "revoked_token", "wrong_secret"),
        )

    def _authorize_facade_tool(
        self,
        ctx: AuthContext,
        *,
        tool: str,
    ) -> tuple[Principal | None, dict[str, Any] | None]:
        """Fail-closed authorization for facade-only tools in every server mode."""
        p = ctx.principal
        if p is None:
            self.record_audit(
                ctx=ctx,
                tool=tool,
                claimed_agent=None,
                target_message_id=None,
                auth_result=ctx.auth_status,
                alarm=self.mode != "off",
            )
            return None, {"ok": False, "error": "unauthorized"}
        if p.scope != "facade" or tool not in p.allowed_tools:
            self.record_audit(
                ctx=ctx,
                tool=tool,
                claimed_agent=p.seat,
                target_message_id=None,
                auth_result="forbidden_tool",
                alarm=True,
            )
            return None, {"ok": False, "error": "forbidden_tool"}
        return p, None

    @staticmethod
    def _facade_visible_where(p: Principal) -> tuple[str, list[Any]]:
        """Return parameterized SQL predicate for messages visible to facade *p*."""
        if not math.isfinite(p.issued_at) or p.issued_at <= 0.0:
            return "1 = 0", []
        channel_targets = [
            f"channel:{ch}" for ch in sorted(p.allowed_channels) if CHANNEL_NAME_RE.fullmatch(ch)
        ]
        task_thread = f"facade-task:{p.seat}"
        if channel_targets:
            placeholders = ",".join("?" for _ in channel_targets)
            clause = (
                f"((m.to_agent IN ({placeholders}) "
                f"OR (m.to_agent=? AND m.thread=?)) AND m.ts>=? "
                f"AND COALESCE(m.authenticated_from_principal, '') != 'system:agent-bus-security')"
            )
            params: list[Any] = [*channel_targets, p.seat, task_thread, p.issued_at]
        else:
            clause = (
                "((m.to_agent=? AND m.thread=?) AND m.ts>=? "
                "AND COALESCE(m.authenticated_from_principal, '') != 'system:agent-bus-security')"
            )
            params = [p.seat, task_thread, p.issued_at]
        return clause, params

    def _facade_would_exceed_quota(
        self, conn: sqlite3.Connection, principal_id: str, incoming_bytes: int
    ) -> bool:
        """Return True if adding one message of *incoming_bytes* exceeds per-principal quota.

        Checks the covering ``idx_msg_auth_principal`` count first so a principal already
        at or above ``facade_max_stored_messages`` is refused without scanning bodies.
        On legacy non-UTF-8 SQLite databases, streams rows with early exit instead of
        materializing all bodies in memory.
        """
        count_row = conn.execute(
            "SELECT COUNT(*) FROM messages WHERE authenticated_from_principal=?",
            (principal_id,),
        ).fetchone()
        stored_messages = int(count_row[0]) if count_row is not None else 0
        if stored_messages + 1 > self.facade_max_stored_messages:
            return True
        if incoming_bytes > self.facade_max_stored_bytes:
            return True
        if getattr(self, "_db_is_utf8", True):
            bytes_row = conn.execute(
                "SELECT COALESCE(SUM(LENGTH(CAST(body AS BLOB))), 0) "
                "FROM messages WHERE authenticated_from_principal=?",
                (principal_id,),
            ).fetchone()
            stored_bytes = int(bytes_row[0]) if bytes_row is not None else 0
            return stored_bytes + incoming_bytes > self.facade_max_stored_bytes
        # Legacy non-UTF-8 SQLite database (e.g. UTF-16): stream exact UTF-8 byte sum with early exit.
        running_bytes = incoming_bytes
        cur = conn.execute(
            "SELECT body FROM messages WHERE authenticated_from_principal=?",
            (principal_id,),
        )
        for (body_val,) in cur:
            if isinstance(body_val, str):
                running_bytes += len(body_val.encode("utf-8"))
                if running_bytes > self.facade_max_stored_bytes:
                    return True
        return False

    def _authorize_tool_and_seat(
        self,
        ctx: AuthContext,
        *,
        tool: str,
        claimed_agent: str,
        allow_machine_broadcast: bool = False,
        allow_allowed_channels: bool = False,
        mismatch_error: str = "agent_mismatch",
        require_non_empty_unauth: bool = False,
        default_unauth_agent: str = "",
        target_message_id: int | None = None,
        target_to_agent: str | None = None,
        target_from_agent: str | None = None,
        force_enforced: bool = False,
    ) -> tuple[str | None, dict[str, Any] | None, bool]:
        """Resolve effective agent and enforce auth/tool/seat rules when enforced.

        Returns ``(effective_agent, error_response_or_none, already_audited)``.
        """
        enforced = force_enforced or self._is_enforced(
            ctx,
            claimed_agent=claimed_agent or None,
            target_to_agent=target_to_agent,
            target_from_agent=target_from_agent,
        )
        p = ctx.principal
        raw_claimed = (claimed_agent or "").strip()

        # Reserved channel:* namespace is always enforced across off/shadow/enforce.
        if raw_claimed.startswith("channel:"):
            if p is None:
                self.record_audit(
                    ctx=ctx,
                    tool=tool,
                    claimed_agent=raw_claimed,
                    target_message_id=target_message_id,
                    auth_result=ctx.auth_status,
                    alarm=True,
                )
                return None, {"ok": False, "error": "unauthorized"}, True
            ch_name = raw_claimed[len("channel:") :]
            if tool not in p.allowed_tools:
                self.record_audit(
                    ctx=ctx,
                    tool=tool,
                    claimed_agent=raw_claimed,
                    target_message_id=target_message_id,
                    auth_result="forbidden_tool",
                    alarm=True,
                )
                return None, {"ok": False, "error": "forbidden_tool"}, True
            if not (
                allow_allowed_channels
                and p.scope == "bus"
                and bool(CHANNEL_NAME_RE.fullmatch(ch_name))
                and ch_name in p.allowed_channels
            ):
                self.record_audit(
                    ctx=ctx,
                    tool=tool,
                    claimed_agent=raw_claimed,
                    target_message_id=target_message_id,
                    auth_result="forbidden_channel",
                    alarm=True,
                )
                return None, {"ok": False, "error": "forbidden_channel"}, True
            return raw_claimed, None, False

        if p is None:
            if enforced:
                self.record_audit(
                    ctx=ctx,
                    tool=tool,
                    claimed_agent=raw_claimed or None,
                    target_message_id=target_message_id,
                    auth_result=ctx.auth_status,
                    alarm=ctx.auth_status in ("unknown_token", "revoked_token", "wrong_secret"),
                )
                return None, {"ok": False, "error": "unauthorized"}, True
            if self.mode == "shadow":
                self._check_shadow_downgrade(ctx, tool, raw_claimed or None, target_message_id)
                audited = True
            else:
                audited = False
            eff = raw_claimed or default_unauth_agent
            if require_non_empty_unauth and not eff:
                return None, {"ok": False, "error": "agent required"}, audited
            return eff, None, audited

        # Authenticated principal present.
        if tool not in p.allowed_tools:
            if enforced:
                self.record_audit(
                    ctx=ctx,
                    tool=tool,
                    claimed_agent=raw_claimed or None,
                    target_message_id=target_message_id,
                    auth_result="forbidden_tool",
                    alarm=False,
                )
                return None, {"ok": False, "error": "forbidden_tool"}, True
            if self.mode == "shadow":
                self.record_audit(
                    ctx=ctx,
                    tool=tool,
                    claimed_agent=raw_claimed or None,
                    target_message_id=target_message_id,
                    auth_result="shadow_would_reject:forbidden_tool",
                    alarm=False,
                )
                return raw_claimed or p.seat, None, True
            return raw_claimed or p.seat, None, False

        if not raw_claimed:
            return p.seat, None, False

        allowed_match = raw_claimed == p.seat or (
            allow_machine_broadcast
            and raw_claimed == p.machine
            and p.machine in self.broadcast_inboxes
        )
        if not allowed_match:
            if enforced:
                self.record_audit(
                    ctx=ctx,
                    tool=tool,
                    claimed_agent=raw_claimed,
                    target_message_id=target_message_id,
                    auth_result="seat_mismatch",
                    alarm=True,
                )
                return None, {"ok": False, "error": mismatch_error}, True
            if self.mode == "shadow":
                self.record_audit(
                    ctx=ctx,
                    tool=tool,
                    claimed_agent=raw_claimed,
                    target_message_id=target_message_id,
                    auth_result="shadow_would_reject:seat_mismatch",
                    alarm=False,
                )
                return raw_claimed, None, True
            return raw_claimed, None, False

        return raw_claimed, None, False

    def _thread_turns_over_limit(
        self,
        c: sqlite3.Connection,
        thread_val: str | None,
        eff_from: str,
        to_agent: str,
        now: float,
    ) -> int | None:
        if (
            self.max_thread_turns > 0
            and self.loop_window_seconds > 0
            and thread_val is not None
            and not thread_val.startswith("facade-task:")
            and to_agent not in self.broadcast_inboxes
            and not to_agent.startswith("channel:")
            and eff_from != "agent-bus"
        ):
            bcast_list = sorted(self.broadcast_inboxes)
            bcast_clause = (
                f" AND to_agent NOT IN ({','.join('?' for _ in bcast_list)})" if bcast_list else ""
            )
            turn_row = c.execute(
                "SELECT COUNT(*) AS cnt FROM messages "
                "WHERE thread=? AND from_agent != 'agent-bus' "
                "AND (from_agent=? OR to_agent=?) "
                # Exact-case prefix, matching send-time channel routing
                # (to_agent.startswith("channel:")); LIKE is case-insensitive.
                "AND substr(to_agent, 1, 8) != 'channel:'"
                f"{bcast_clause} AND ts >= ?",
                (
                    thread_val,
                    eff_from,
                    eff_from,
                    *bcast_list,
                    now - self.loop_window_seconds,
                ),
            ).fetchone()
            recent_turns = int(turn_row["cnt"]) if turn_row is not None else 0
            if recent_turns >= self.max_thread_turns:
                return recent_turns
        return None
