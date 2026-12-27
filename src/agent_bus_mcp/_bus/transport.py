# SPDX-License-Identifier: Apache-2.0
"""ASGI authentication and scope-filtered FastMCP transport."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

from agent_bus_mcp._bus.identity import AuthContext

if TYPE_CHECKING:
    from agent_bus_mcp._bus.instance import AuthenticatedBusInstance
import ipaddress
import json
import threading
import uuid
from collections.abc import Iterable

from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp.exceptions import ToolError
from mcp.types import Tool as MCPTool

from agent_bus_mcp import _write_admission
from agent_bus_mcp._bus import provider
from agent_bus_mcp._bus.identity import CLIENT_INSTANCE_RE
from agent_bus_mcp._bus.limits import _TokenBucket
from agent_bus_mcp._bus.registry import (
    _FACADE_ALLOWED_ARG_KEYS,
    _FACADE_TOOL_ANNOTATIONS,
    _FACADE_TOOL_SCHEMAS,
    FACADE_ONLY_TOOLS,
)

PROXY_FORWARDING_HEADERS = frozenset(
    {
        "forwarded",
        "via",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-port",
        "x-forwarded-proto",
        "cf-connecting-ip",
        "cf-ray",
        "cf-visitor",
        "cf-access-jwt-assertion",
        "cdn-loop",
        "x-real-ip",
        "true-client-ip",
        "tailscale-user-login",
        "tailscale-funnel-request",
    }
)


def _addr_is_loopback(addr: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True if *addr* is loopback (consistent for IPv4-mapped IPv6 across Python 3.11+)."""
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped.is_loopback
    return addr.is_loopback


def _is_loopback_ip(ip_str: str | None) -> bool:
    if not ip_str:
        return False
    cleaned = ip_str.strip()
    bracketed = False
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
        bracketed = True
    if "%" in cleaned:
        addr_part, _zone = cleaned.split("%", 1)
        try:
            addr = ipaddress.ip_address(addr_part)
        except ValueError:
            return False
        return isinstance(addr, ipaddress.IPv6Address) and _addr_is_loopback(addr)
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return False
    if bracketed and not isinstance(addr, ipaddress.IPv6Address):
        return False
    return _addr_is_loopback(addr)


def _is_valid_port_str(port_part: str) -> bool:
    if not port_part or not port_part.isascii() or not port_part.isdigit():
        return False
    return 1 <= int(port_part) <= 65535


def _is_loopback_host_header(host_header: str | None) -> bool:
    if not host_header:
        return False
    raw = host_header.strip().lower()
    if not raw:
        return False
    if raw.startswith("["):
        end = raw.find("]")
        if end == -1:
            return False
        host_part = raw[1:end]
        rest = raw[end + 1 :]
        if rest and not (rest.startswith(":") and _is_valid_port_str(rest[1:])):
            return False
        return _is_loopback_ip(f"[{host_part}]")
    if raw.count(":") == 1:
        host_part, port_part = raw.split(":", 1)
        if not _is_valid_port_str(port_part):
            return False
    elif ":" in raw:
        return False
    else:
        host_part = raw
    if host_part == "localhost":
        return True
    return _is_loopback_ip(host_part)


class _ScopeFilteredFastMCP(FastMCP):
    """FastMCP subclass that filters ``tools/list`` and enforces facade schemas."""

    def __init__(
        self,
        *args: Any,
        bus_instance: AuthenticatedBusInstance | None = None,
        **kwargs: Any,
    ) -> None:
        super().__init__(*args, **kwargs)
        self._bus_instance = bus_instance

    async def list_tools(self) -> list[MCPTool]:
        tools = await super().list_tools()
        ctx = provider.auth_server()._AUTH_CTX.get()
        if ctx is None or ctx.principal is None:
            return [tool for tool in tools if tool.name not in FACADE_ONLY_TOOLS]
        p = ctx.principal
        allowed = p.allowed_tools
        filtered = [tool for tool in tools if tool.name in allowed]
        if p.scope != "facade":
            return filtered
        out: list[MCPTool] = []
        for tool in filtered:
            updates: dict[str, Any] = {}
            if tool.name in _FACADE_TOOL_SCHEMAS:
                updates["inputSchema"] = json.loads(json.dumps(_FACADE_TOOL_SCHEMAS[tool.name]))
            if tool.name in _FACADE_TOOL_ANNOTATIONS:
                updates["annotations"] = _FACADE_TOOL_ANNOTATIONS[tool.name]
            out.append(tool.model_copy(update=updates) if updates else tool)
        return out

    @_write_admission.managed_dispatch
    async def call_tool(self, name: str, arguments: dict[str, Any]) -> Any:
        args_dict = arguments if isinstance(arguments, dict) else {}
        ctx = provider.auth_server()._AUTH_CTX.get()
        p = ctx.principal if ctx is not None else None
        if name in FACADE_ONLY_TOOLS:
            if p is None or p.scope != "facade" or name not in p.allowed_tools:
                if self._bus_instance is not None:
                    eff_ctx = ctx or self._bus_instance._current_ctx()
                    self._bus_instance.record_audit(
                        ctx=eff_ctx,
                        tool=name,
                        claimed_agent=p.seat if p is not None else None,
                        target_message_id=None,
                        auth_result=(eff_ctx.auth_status if p is None else "forbidden_tool"),
                        alarm=(True if p is not None else self._bus_instance.mode != "off"),
                    )
                err = "unauthorized" if p is None else "forbidden_tool"
                return {"ok": False, "error": err}
        if (
            p is not None
            and p.scope == "facade"
            and name in p.allowed_tools
            and name in _FACADE_ALLOWED_ARG_KEYS
        ):
            extra_keys = sorted(set(args_dict.keys()) - _FACADE_ALLOWED_ARG_KEYS[name])
            if extra_keys:
                raise ToolError(f"Unexpected argument(s) for {name}: {', '.join(extra_keys)}")
            if name == "ack_items" and "message_ids" in args_dict:
                if not isinstance(args_dict["message_ids"], list):
                    raise ToolError("ack_items 'message_ids' must be a JSON array of integers")
        return await super().call_tool(name, args_dict)


class BusAuthMiddleware:
    """HTTP-transport ASGI auth wrapper around ``FastMCP.streamable_http_app()``.

    Never parses JSON-RPC bodies. Binds ``AuthContext`` in ``ContextVar`` and
    resets it in ``finally``. In ``enforce`` mode, synthesizes ``GET /mcp`` ->
    ``406`` (only for unauthenticated ``missing_token`` non-SSE probes) or
    ``401`` (with RFC 6750 ``WWW-Authenticate: Bearer`` and zero wire oracle)
    without invoking the inner app or writing to SQLite.
    """

    _MAX_TRIPWIRE_ALARM_KEYS = 64
    _MAX_OVERFLOW_PEER_SAMPLE = 16

    def __init__(
        self,
        inner_app: Any,
        instance: AuthenticatedBusInstance,
        *,
        tripwire_alarm_rate_per_sec: float = 1.0,
        tripwire_alarm_burst: float = 5.0,
        tripwire_alarm_flush_interval_seconds: float = 10.0,
    ) -> None:
        self.inner_app = inner_app
        self.instance = instance
        self.inner_call_count = 0
        self._tripwire_alarm_rate = max(0.0, float(tripwire_alarm_rate_per_sec))
        self._tripwire_alarm_burst = max(1.0, float(tripwire_alarm_burst))
        self._tripwire_flush_interval = max(0.05, float(tripwire_alarm_flush_interval_seconds))
        self._tripwire_last_flush = provider.auth_server().time.monotonic()
        self._tripwire_alarm_lock = provider.auth_server().threading.Lock()
        self._tripwire_flush_done = provider.auth_server().threading.Condition(
            self._tripwire_alarm_lock
        )
        self._tripwire_inflight_flushes = 0
        self._tripwire_alarm_buckets: dict[tuple[str, str], _TokenBucket] = {}
        self._tripwire_alarm_suppressed: dict[tuple[str, str], int] = {}
        self._tripwire_overflow_peers: set[str] = set()
        self._tripwire_flush_timer: threading.Timer | None = None
        self._tripwire_closed = False

    def _arm_tripwire_timer_locked(self) -> None:
        if (
            self._tripwire_closed
            or self._tripwire_flush_timer is not None
            or not self._tripwire_alarm_suppressed
        ):
            return
        timer = provider.auth_server().threading.Timer(
            self._tripwire_flush_interval, self._timer_flush_tripwire_alarms
        )
        timer.daemon = True
        try:
            timer.start()
        except RuntimeError:
            return
        self._tripwire_flush_timer = timer

    def _cancel_tripwire_timer_locked(self) -> threading.Timer | None:
        timer = self._tripwire_flush_timer
        self._tripwire_flush_timer = None
        if timer is not None:
            timer.cancel()
        return timer

    def _emit_tripwire_flush_payload(self, payload: dict[str, Any]) -> None:
        try:
            self.instance.audit_logger.log_alarm(payload)
        finally:
            with self._tripwire_alarm_lock:
                self._tripwire_inflight_flushes -= 1
                if self._tripwire_inflight_flushes <= 0:
                    self._tripwire_flush_done.notify_all()

    def _timer_flush_tripwire_alarms(self) -> None:
        self.flush_tripwire_alarms()

    def _drain_suppressed_tripwire_locked(self, now_mono: float) -> dict[str, Any] | None:
        if not self._tripwire_alarm_suppressed:
            self._tripwire_overflow_peers.clear()
            self._tripwire_last_flush = now_mono
            return None
        by_event: dict[str, int] = {}
        by_peer: dict[str, int] = {}
        total = 0
        for (event, peer), count in self._tripwire_alarm_suppressed.items():
            if count <= 0:
                continue
            by_event[event] = by_event.get(event, 0) + count
            by_peer[peer] = by_peer.get(peer, 0) + count
            total += count
        overflow_sample = sorted(self._tripwire_overflow_peers)
        self._tripwire_alarm_suppressed.clear()
        self._tripwire_overflow_peers.clear()
        self._tripwire_last_flush = now_mono
        if total <= 0:
            return None
        summary: dict[str, Any] = {
            "event": "tripwire_alarms_suppressed_summary",
            "ts": provider.auth_server().time.time(),
            "total_suppressed": total,
            "by_event": by_event,
            "by_peer": by_peer,
        }
        if overflow_sample:
            summary["overflow_peer_sample"] = overflow_sample
        return summary

    def flush_tripwire_alarms(self) -> dict[str, Any] | None:
        """Flush any suppressed tripwire/scope alarm counts to ``auth-alarms.jsonl``."""
        with self._tripwire_alarm_lock:
            self._cancel_tripwire_timer_locked()
            payload = self._drain_suppressed_tripwire_locked(
                provider.auth_server().time.monotonic()
            )
            if payload is not None:
                self._tripwire_inflight_flushes += 1
        if payload is not None:
            self._emit_tripwire_flush_payload(payload)
        return payload

    def close(self) -> dict[str, Any] | None:
        """Stop any pending flush timer, wait for in-flight flushes, and drain suppressed counts."""
        with self._tripwire_alarm_lock:
            self._tripwire_closed = True
            timer = self._cancel_tripwire_timer_locked()
            payload = self._drain_suppressed_tripwire_locked(
                provider.auth_server().time.monotonic()
            )
            if payload is not None:
                self._tripwire_inflight_flushes += 1
        if payload is not None:
            self._emit_tripwire_flush_payload(payload)
        with self._tripwire_alarm_lock:
            self._tripwire_flush_done.wait_for(lambda: self._tripwire_inflight_flushes <= 0)
        if timer is not None and timer is not provider.auth_server().threading.current_thread():
            timer.join(timeout=2.0)
        return payload

    def _emit_tripwire_alarm(self, record: dict[str, Any]) -> bool:
        """Emit a tripwire/scope alarm subject to per-(event, peer_ip) rate limiting.

        Applies to tripwire and unsupported-ASGI-scope alarms (tool-level
        ``record_audit(alarm=True)`` alarms are separate). Never weakens request
        rejection; bounds alarm-log writes across up to ``_MAX_TRIPWIRE_ALARM_KEYS``
        (64) dedicated ``(event, peer_ip)`` buckets so floods from one peer cannot
        silence another peer. Additional peers route to a shared ``_overflow``
        bucket whose summary carries a bounded ``overflow_peer_sample`` (up to 16
        peers). Pending suppressed counts flush on a background timer even without
        follow-up traffic and synchronously on ``AuthenticatedBusInstance.close()``.
        """
        event = str(record.get("event", "tripwire"))
        peer = str(record.get("peer_ip") or "<unknown>")
        key: tuple[str, str] = (event, peer)
        now_mono = provider.auth_server().time.monotonic()
        flush_payload: dict[str, Any] | None = None
        with self._tripwire_alarm_lock:
            bucket = self._tripwire_alarm_buckets.get(key)
            if bucket is None:
                if len(self._tripwire_alarm_buckets) >= self._MAX_TRIPWIRE_ALARM_KEYS:
                    key = (event, "_overflow")
                    bucket = self._tripwire_alarm_buckets.get(key)
                    if (
                        bucket is None
                        and len(self._tripwire_alarm_buckets) >= self._MAX_TRIPWIRE_ALARM_KEYS + 8
                    ):
                        key = ("_overflow", "_overflow")
                        bucket = self._tripwire_alarm_buckets.get(key)
                if bucket is None:
                    bucket = _TokenBucket(self._tripwire_alarm_rate, self._tripwire_alarm_burst)
                    self._tripwire_alarm_buckets[key] = bucket
            if not bucket.allow():
                self._tripwire_alarm_suppressed[key] = (
                    self._tripwire_alarm_suppressed.get(key, 0) + 1
                )
                if (key[0] == "_overflow" or key[1] == "_overflow") and len(
                    self._tripwire_overflow_peers
                ) < self._MAX_OVERFLOW_PEER_SAMPLE:
                    self._tripwire_overflow_peers.add(peer)
                if (now_mono - self._tripwire_last_flush) >= self._tripwire_flush_interval:
                    self._cancel_tripwire_timer_locked()
                    flush_payload = self._drain_suppressed_tripwire_locked(now_mono)
                    if flush_payload is not None:
                        self._tripwire_inflight_flushes += 1
                else:
                    self._arm_tripwire_timer_locked()
                allowed = False
                suppressed = 0
            else:
                allowed = True
                if key[0] == "_overflow" or key[1] == "_overflow":
                    # Never attach a shared overflow bucket's suppressed count to a
                    # specific peer's alarm row; leave it for the aggregate summary.
                    suppressed = 0
                else:
                    suppressed = self._tripwire_alarm_suppressed.pop(key, 0)
                    if not self._tripwire_alarm_suppressed:
                        self._cancel_tripwire_timer_locked()
        if flush_payload is not None:
            self._emit_tripwire_flush_payload(flush_payload)
        if not allowed:
            return False
        payload = dict(record)
        if suppressed > 0:
            payload["suppressed_count"] = suppressed
        self.instance.audit_logger.log_alarm(payload)
        return True

    async def _send_json(
        self,
        send: Any,
        status_code: int,
        payload: dict[str, Any],
        extra_headers: Iterable[tuple[bytes, bytes]] = (),
    ) -> None:
        body = json.dumps(payload).encode("utf-8")
        headers = [
            (b"content-type", b"application/json"),
            (b"content-length", str(len(body)).encode("ascii")),
            (b"cache-control", b"no-store"),
            (b"x-content-type-options", b"nosniff"),
            *extra_headers,
        ]
        await send(
            {
                "type": "http.response.start",
                "status": status_code,
                "headers": headers,
            }
        )
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        scope_type = scope.get("type")
        if scope_type == "lifespan":
            await self.inner_app(scope, receive, send)
            return
        if scope_type != "http":
            raw_client = scope.get("client")
            scope_peer_ip = str(raw_client[0]) if raw_client and len(raw_client) >= 1 else None
            await _write_admission.non_db(
                self.instance,
                self._emit_tripwire_alarm,
                {
                    "event": "unsupported_asgi_scope",
                    "ts": provider.auth_server().time.time(),
                    "scope_type": str(scope_type)[:64],
                    "auth_mode": await _write_admission.non_db(
                        self.instance, lambda: self.instance.effective_mode
                    ),
                    "peer_ip": scope_peer_ip,
                },
            )
            if scope_type == "websocket":
                # Fail closed before accept (RFC 6455 code 1008 = Policy Violation)
                await send({"type": "websocket.close", "code": 1008})
                return
            raise RuntimeError(f"Unsupported ASGI scope type: {scope_type!r}")

        header_lists: dict[str, list[str]] = {}
        for raw_k, raw_v in scope.get("headers", ()):
            k = raw_k.decode("latin-1").lower()
            v = raw_v.decode("latin-1")
            header_lists.setdefault(k, []).append(v)

        method = str(scope.get("method", "GET")).upper()
        path = str(scope.get("path", ""))
        client = scope.get("client")
        peer_ip = str(client[0]) if client and len(client) >= 1 else None
        host_vals = header_lists.get("host", [])
        host_header = host_vals[0].strip() if len(host_vals) == 1 else None
        inst_vals = header_lists.get("x-bus-client-instance", [])
        raw_inst = inst_vals[0].strip() if len(inst_vals) == 1 else ""
        client_inst = raw_inst if raw_inst and CLIENT_INSTANCE_RE.fullmatch(raw_inst) else None
        correlation_id = str(uuid.uuid4())
        mode = await _write_admission.non_db(self.instance, lambda: self.instance.effective_mode)

        # Undeclared-tunnel tripwire (Design §5.2): in off/shadow modes, reject
        # non-loopback peer IPs with 403, non-loopback/missing/duplicate Host
        # headers with 421, and any proxy forwarding header with 403 before
        # invoking FastMCP or touching SQLite.
        if mode in ("off", "shadow"):
            if not peer_ip or not _is_loopback_ip(peer_ip):
                await _write_admission.non_db(
                    self.instance,
                    self._emit_tripwire_alarm,
                    {
                        "event": "undeclared_tunnel_non_loopback_peer",
                        "ts": provider.auth_server().time.time(),
                        "correlation_id": correlation_id,
                        "auth_mode": mode,
                        "peer_ip": peer_ip,
                    },
                )
                await self._send_json(
                    send,
                    403,
                    {"ok": False, "error": "forbidden"},
                )
                return

            if host_header is None or not _is_loopback_host_header(host_header):
                await _write_admission.non_db(
                    self.instance,
                    self._emit_tripwire_alarm,
                    {
                        "event": "undeclared_tunnel_non_loopback_host",
                        "ts": provider.auth_server().time.time(),
                        "correlation_id": correlation_id,
                        "auth_mode": mode,
                        "peer_ip": peer_ip,
                        "host_count": len(host_vals),
                    },
                )
                await self._send_json(
                    send,
                    421,
                    {"ok": False, "error": "misdirected_request"},
                )
                return

            matched_forwarding = sorted(
                hdr for hdr in PROXY_FORWARDING_HEADERS if hdr in header_lists
            )
            if matched_forwarding:
                await _write_admission.non_db(
                    self.instance,
                    self._emit_tripwire_alarm,
                    {
                        "event": "undeclared_tunnel_forwarding_header",
                        "ts": provider.auth_server().time.time(),
                        "correlation_id": correlation_id,
                        "auth_mode": mode,
                        "peer_ip": peer_ip,
                        "headers": matched_forwarding,
                    },
                )
                await self._send_json(
                    send,
                    403,
                    {"ok": False, "error": "forbidden"},
                )
                return

        auth_vals = header_lists.get("authorization", [])
        if len(auth_vals) > 1:
            principal, auth_status = None, "malformed_token"
        else:
            principal, auth_status = await _write_admission.non_db(
                self.instance,
                _write_admission.verify_header,
                self.instance,
                auth_vals[0] if auth_vals else None,
            )
        ctx = AuthContext(
            correlation_id=correlation_id,
            auth_mode=mode,
            auth_status=auth_status,
            principal=principal,
            client_instance_header=client_inst,
            peer_ip=peer_ip,
            http_method=method,
            http_path=path,
        )

        if mode == "enforce" and principal is None:
            accept = ", ".join(header_lists.get("accept", ())).lower()
            is_liveness_probe = (
                method == "GET"
                and path.rstrip("/") == "/mcp"
                and auth_status == "missing_token"
                and "text/event-stream" not in accept
            )
            await _write_admission.non_db(
                self.instance,
                self.instance.anon_rejections.record,
                auth_result="probe_406" if is_liveness_probe else auth_status,
                peer_ip=peer_ip,
            )
            bucket = (
                self.instance.probe_406_bucket
                if is_liveness_probe
                else self.instance.anon_reject_bucket
            )
            if not bucket.allow():
                await self._send_json(
                    send,
                    429,
                    {"ok": False, "error": "rate_limited"},
                    extra_headers=[(b"retry-after", b"1")],
                )
                return

            if is_liveness_probe:
                await self._send_json(
                    send,
                    406,
                    {
                        "jsonrpc": "2.0",
                        "id": "server-error",
                        "error": {
                            "code": -32600,
                            "message": "Not Acceptable: Client must accept text/event-stream",
                        },
                    },
                )
                return

            await self._send_json(
                send,
                401,
                {"ok": False, "error": "unauthorized"},
                extra_headers=[(b"www-authenticate", b'Bearer realm="agent-bus"')],
            )
            return

        if principal is not None:
            if not self.instance.per_key_limiter.allow(principal.key_id):
                await self._send_json(
                    send,
                    429,
                    {"ok": False, "error": "rate_limited"},
                    extra_headers=[(b"retry-after", b"1")],
                )
                return
            if self.instance.admission is not None:
                if not self.instance.admission.admit_authenticated(
                    scope["client"], principal.key_id
                ):
                    await self._send_json(
                        send,
                        429,
                        {"ok": False, "error": "connection_limit_exceeded"},
                        extra_headers=[(b"retry-after", b"1"), (b"connection", b"close")],
                    )
                    return

            if principal.scope == "service" and (
                self.instance.is_exposed_instance
                or not _is_loopback_ip(peer_ip)
                or not _is_loopback_host_header(host_header)
            ):
                await _write_admission.non_db(
                    self.instance,
                    self.instance.audit_logger.log_alarm,
                    {
                        "event": "service_scope_remote_refused",
                        "ts": provider.auth_server().time.time(),
                        "correlation_id": correlation_id,
                        "authenticated_principal": principal.principal_id,
                        "auth_key_id": principal.key_id,
                        "peer_ip": peer_ip,
                        "is_exposed_instance": self.instance.is_exposed_instance,
                    },
                )
                await self._send_json(
                    send,
                    403,
                    {"ok": False, "error": "forbidden"},
                )
                return

        token = provider.auth_server()._AUTH_CTX.set(ctx)
        try:
            self.inner_call_count += 1
            await self.inner_app(scope, receive, send)
        finally:
            provider.auth_server()._AUTH_CTX.reset(token)
