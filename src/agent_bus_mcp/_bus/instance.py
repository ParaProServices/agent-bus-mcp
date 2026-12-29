# SPDX-License-Identifier: Apache-2.0
"""Authenticated bus lifecycle and composition."""

from __future__ import annotations

import contextlib
import sqlite3
import uuid
from collections.abc import AsyncIterator, Callable, Iterable
from pathlib import Path
from typing import TYPE_CHECKING, Any

from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings

from agent_bus_mcp import _write_admission
from agent_bus_mcp._bus import provider
from agent_bus_mcp._bus.audit import _SanitizedAuditLogger
from agent_bus_mcp._bus.identity import FACADE_SEAT_RE, AuthContext
from agent_bus_mcp._bus.keys import AuthKeyStore
from agent_bus_mcp._bus.limits import _AnonymousRejectionTracker, _PerKeyRateLimiter, _TokenBucket
from agent_bus_mcp._bus.policy import (
    BROADCAST_INBOXES,
    DEFAULT_FACADE_MAX_STORED_BYTES,
    DEFAULT_FACADE_MAX_STORED_MESSAGES,
    DEFAULT_LOOP_WINDOW_SECONDS,
    DEFAULT_MAX_HOPS,
    DEFAULT_MAX_THREAD_TURNS,
    VALID_TUNNEL_MODES,
    BusPolicy,
    _validate_positive_quota,
    resolve_effective_auth_mode,
)
from agent_bus_mcp._bus.presence import BusPresence
from agent_bus_mcp._bus.registry import register_tools
from agent_bus_mcp._bus.schema import BusSchema
from agent_bus_mcp._bus.storage import _SQLITE_INT_MAX, _SQLITE_INT_MIN
from agent_bus_mcp._bus.transport import BusAuthMiddleware, _ScopeFilteredFastMCP

if TYPE_CHECKING:
    from agent_bus_mcp._h11_admission import Admission

_DEFAULT_INSTANCE_BROADCAST_INBOXES = frozenset({"fleet-primary", "fleet-secondary"})


def build_scratch_authenticated_app(
    *,
    db_path: Path,
    auth_keys_path: Path | None = None,
    mode: str | None = None,
    enforce_seats: Iterable[str] = (),
    allowed_seats: Iterable[str] | None = None,
    log_dir: Path | None = None,
    check_key_file_perms: bool = True,
    alarm_window_seconds: float = 60.0,
    **kwargs: Any,
) -> AuthenticatedBusInstance:
    """Create an isolated scratch authenticated bus instance."""
    return AuthenticatedBusInstance(
        db_path=db_path,
        auth_keys_path=auth_keys_path,
        mode=mode,
        enforce_seats=enforce_seats,
        allowed_seats=allowed_seats,
        log_dir=log_dir,
        check_key_file_perms=check_key_file_perms,
        alarm_window_seconds=alarm_window_seconds,
        **kwargs,
    )


class AuthenticatedBusInstance(BusSchema, BusPolicy, BusPresence):
    """Unified authenticated agent-bus instance (used by CLI server and tests)."""

    admission: Admission | None

    def __init__(
        self,
        *,
        db_path: Path,
        auth_keys_path: Path | None = None,
        mode: str | None = None,
        enforce_seats: Iterable[str] = (),
        allowed_seats: Iterable[str] | None = None,
        log_dir: Path | None = None,
        check_key_file_perms: bool = True,
        allow_missing_keys: bool = False,
        alarm_window_seconds: float = 60.0,
        is_exposed_instance: bool = False,
        tunnel_mode: str | None = None,
        insecure_override_until: str | None = None,
        allowed_hosts: Iterable[str] | None = None,
        allowed_origins: Iterable[str] | None = None,
        port: int = 8765,
        broadcast_inboxes: Iterable[str] | None = None,
        read_byte_budget: int | None = None,
        max_hops: int | None = None,
        max_thread_turns: int | None = None,
        loop_window_seconds: float | None = None,
        facade_max_stored_messages: int | None = None,
        facade_max_stored_bytes: int | None = None,
        anon_reject_rate_per_sec: float = 60.0,
        anon_reject_burst: float = 120.0,
        per_key_rate_per_sec: float = 30.0,
        per_key_burst: float = 120.0,
        anon_flush_interval_seconds: float = 10.0,
        anon_flush_threshold: int = 100,
        tripwire_alarm_rate_per_sec: float = 1.0,
        tripwire_alarm_burst: float = 5.0,
        tripwire_alarm_flush_interval_seconds: float = 10.0,
        _env_resolved: bool = False,
    ) -> None:
        if not _env_resolved:
            if (
                mode is None
                and provider.auth_server().os.environ.get("AGENT_BUS_AUTH_MODE", "").strip()
            ):
                raise ValueError(
                    "AuthenticatedBusInstance() does not read AGENT_BUS_AUTH_MODE directly; "
                    "pass mode=... explicitly or construct via server.build_server_instance()"
                )
            if (
                insecure_override_until is None
                and provider.auth_server()
                .os.environ.get("AGENT_BUS_INSECURE_OVERRIDE_UNTIL", "")
                .strip()
            ):
                raise ValueError(
                    "AuthenticatedBusInstance() does not read AGENT_BUS_INSECURE_OVERRIDE_UNTIL directly; "
                    "pass insecure_override_until=... explicitly or construct via server.build_server_instance()"
                )
        self.db_path = Path(db_path)
        cleaned_tunnel = (tunnel_mode or "").strip().lower() or None
        if cleaned_tunnel is not None and cleaned_tunnel not in VALID_TUNNEL_MODES:
            raise ValueError(
                f"invalid tunnel_mode={cleaned_tunnel!r}; expected one of {sorted(VALID_TUNNEL_MODES)}"
            )
        self.tunnel_mode: str | None = cleaned_tunnel
        self.is_exposed_instance = bool(is_exposed_instance) or (self.tunnel_mode is not None)
        if self.is_exposed_instance and not check_key_file_perms:
            raise ValueError(
                "check_key_file_perms=False is forbidden on exposed/non-loopback instances"
            )
        self.port = int(port)
        self._allowed_hosts = (
            list(allowed_hosts)
            if allowed_hosts is not None
            else ["127.0.0.1:*", "localhost:*", "[::1]:*"]
        )
        self._allowed_origins = (
            list(allowed_origins)
            if allowed_origins is not None
            else ["http://127.0.0.1:*", "http://localhost:*", "http://[::1]:*"]
        )
        self.broadcast_inboxes = (
            frozenset(s.strip() for s in broadcast_inboxes if s.strip())
            if broadcast_inboxes is not None
            else _DEFAULT_INSTANCE_BROADCAST_INBOXES
        )
        self.read_byte_budget = (
            max(1_000, int(read_byte_budget)) if read_byte_budget is not None else 24_000
        )
        self.max_hops = max(0, int(max_hops)) if max_hops is not None else DEFAULT_MAX_HOPS
        self.max_thread_turns = (
            max(0, int(max_thread_turns))
            if max_thread_turns is not None
            else DEFAULT_MAX_THREAD_TURNS
        )
        if loop_window_seconds is None:
            self.loop_window_seconds = DEFAULT_LOOP_WINDOW_SECONDS
        else:
            lw = float(loop_window_seconds)
            self.loop_window_seconds = (
                lw if (lw >= 0.0 and lw < float("inf")) else DEFAULT_LOOP_WINDOW_SECONDS
            )
        self.facade_max_stored_messages = (
            _validate_positive_quota("facade_max_stored_messages", facade_max_stored_messages)
            if facade_max_stored_messages is not None
            else DEFAULT_FACADE_MAX_STORED_MESSAGES
        )
        self.facade_max_stored_bytes = (
            _validate_positive_quota("facade_max_stored_bytes", facade_max_stored_bytes)
            if facade_max_stored_bytes is not None
            else DEFAULT_FACADE_MAX_STORED_BYTES
        )
        self.write_admission = _write_admission.bind(self, log_dir, FACADE_SEAT_RE)
        self.audit_logger = _SanitizedAuditLogger(
            log_dir, alarm_window_seconds=alarm_window_seconds
        )
        self.anon_rejections = _AnonymousRejectionTracker(
            self.audit_logger,
            flush_interval_seconds=anon_flush_interval_seconds,
            flush_threshold=anon_flush_threshold,
        )
        self.anon_reject_bucket = _TokenBucket(anon_reject_rate_per_sec, anon_reject_burst)
        self.probe_406_bucket = _TokenBucket(anon_reject_rate_per_sec, anon_reject_burst)
        self.per_key_limiter = _PerKeyRateLimiter(per_key_rate_per_sec, per_key_burst)
        self.key_store = AuthKeyStore(
            auth_keys_path,
            allowed_seats=allowed_seats,
            check_perms=check_key_file_perms,
            allow_missing=allow_missing_keys,
            on_reload_error=self._log_key_reload_failure,
            on_defensive_revocation=self._log_defensive_revocation,
            broadcast_inboxes=self.broadcast_inboxes,
        )
        explicit_mode = mode
        override_raw = insecure_override_until
        now_wall = provider.auth_server().time.time()
        resolved_mode, override_deadline = resolve_effective_auth_mode(
            explicit_mode=explicit_mode,
            has_active_keys=self.key_store.has_active_keys(),
            has_key_history=self.key_store.has_key_history(),
            is_exposed=self.is_exposed_instance,
            insecure_override_until=override_raw,
            now=now_wall,
        )
        self._configured_mode = resolved_mode
        self.insecure_override_until = override_deadline
        self._override_monotonic_deadline: float | None = (
            provider.auth_server().time.monotonic() + max(0.0, override_deadline - now_wall)
            if override_deadline is not None
            else None
        )
        self._override_lock = provider.auth_server().threading.Lock()
        self._override_expired_alarmed = False
        self._wal_anchor_conn: sqlite3.Connection | None = None
        self.enforce_seats = frozenset(s.strip() for s in enforce_seats if s.strip())
        self.tools: dict[str, Callable[..., Any]] = {}
        self.mcp = self._build_mcp()
        if self.mcp.settings.stateless_http is not True:
            raise RuntimeError("agent bus requires stateless HTTP for per-request authentication")
        if self.write_admission is not None:
            self.write_admission.preflight(self.db_path)
            self.write_admission.start(self)
        else:
            self._init_db()
        self.inner_app = self.mcp.streamable_http_app()
        self.middleware = BusAuthMiddleware(
            self.inner_app,
            self,
            tripwire_alarm_rate_per_sec=tripwire_alarm_rate_per_sec,
            tripwire_alarm_burst=tripwire_alarm_burst,
            tripwire_alarm_flush_interval_seconds=tripwire_alarm_flush_interval_seconds,
        )
        self.asgi_app = self.middleware
        if self._configured_mode != "enforce" and self.insecure_override_until is not None:
            self.audit_logger.log_alarm(
                {
                    "event": "insecure_override_active",
                    "mode": self._configured_mode,
                    "override_until": self.insecure_override_until,
                    "active_keys": self.key_store.active_key_count(),
                    "ts": now_wall,
                }
            )

    @property
    def broadcast_inboxes(self) -> frozenset[str]:
        # Direct instances historically use a fixed default. Honor a facade rebind
        # for that default while leaving explicit per-instance routing authoritative.
        if self._broadcast_inboxes is _DEFAULT_INSTANCE_BROADCAST_INBOXES:
            configured = provider.auth_server().BROADCAST_INBOXES
            if configured is not BROADCAST_INBOXES:
                return configured
        return self._broadcast_inboxes

    @broadcast_inboxes.setter
    def broadcast_inboxes(self, value: frozenset[str]) -> None:
        self._broadcast_inboxes = value

    @property
    def mode(self) -> str:
        """Current auth mode: live auto-enforce on active keys + alarmed override snapback."""
        if self.insecure_override_until is not None and self._configured_mode != "enforce":
            now_wall = provider.auth_server().time.time()
            mono_expired = (
                self._override_monotonic_deadline is not None
                and provider.auth_server().time.monotonic() >= self._override_monotonic_deadline
            )
            if now_wall >= self.insecure_override_until or mono_expired:
                emit_alarm = False
                with self._override_lock:
                    if not self._override_expired_alarmed:
                        self._override_expired_alarmed = True
                        emit_alarm = True
                if emit_alarm:
                    self.audit_logger.log_alarm(
                        {
                            "event": "insecure_override_expired",
                            "previous_mode": self._configured_mode,
                            "new_mode": "enforce",
                            "override_until": self.insecure_override_until,
                            "ts": now_wall,
                        }
                    )
                return "enforce"
            return self._configured_mode
        if self._configured_mode != "enforce" and self.key_store.has_active_keys():
            with self._override_lock:
                self._configured_mode = "enforce"
            return "enforce"
        return self._configured_mode

    @property
    def effective_mode(self) -> str:
        """Alias for ``mode``."""
        return self.mode

    @contextlib.asynccontextmanager
    async def lifespan(self) -> AsyncIterator[None]:
        async with self.mcp.session_manager.run():
            yield

    def close(self) -> None:
        try:
            self.middleware.close()
            self.anon_rejections.close()
            if self.write_admission is not None:
                self.write_admission.shutdown(self)
            self.audit_logger.close()
        finally:
            anchor = self._wal_anchor_conn
            self._wal_anchor_conn = None
            if anchor is not None:
                # best-effort shutdown cleanup
                with contextlib.suppress(Exception):
                    anchor.close()

    def __del__(self) -> None:
        anchor = getattr(self, "_wal_anchor_conn", None)
        if anchor is not None:
            # best-effort GC cleanup
            with contextlib.suppress(Exception):
                anchor.close()

    def _current_ctx(self) -> AuthContext:
        ctx = provider.auth_server()._AUTH_CTX.get()
        if ctx is not None:
            return ctx
        return AuthContext(
            correlation_id=str(uuid.uuid4()),
            auth_mode=self.effective_mode,
            auth_status="missing_token",
            principal=None,
            client_instance_header=None,
            peer_ip=None,
            http_method="DIRECT",
            http_path="/mcp",
        )

    @staticmethod
    def _strict_int(value: Any) -> bool:
        return isinstance(value, int) and not isinstance(value, bool)

    @classmethod
    def _valid_message_id(cls, value: Any) -> int | None:
        if not cls._strict_int(value):
            return None
        if not (_SQLITE_INT_MIN <= value <= _SQLITE_INT_MAX):
            return None
        return int(value)

    def _build_mcp(self) -> FastMCP:
        inst = self
        # Stage 0 uses stateless_http=True so each POST /mcp is self-contained and
        # authenticated per request without sticky server-side session state,
        # matching the live streamable-HTTP agent_bus.py request lifecycle.
        mcp = _ScopeFilteredFastMCP(
            "agent-bus",
            bus_instance=inst,
            port=inst.port,
            stateless_http=True,
            json_response=True,
            transport_security=TransportSecuritySettings(
                enable_dns_rebinding_protection=True,
                allowed_hosts=list(inst._allowed_hosts),
                allowed_origins=list(inst._allowed_origins),
            ),
        )
        inst.tools = register_tools(inst, mcp)
        return mcp
