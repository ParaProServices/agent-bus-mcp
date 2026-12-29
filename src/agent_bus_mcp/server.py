#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""agent-bus-mcp — unified authenticated SQLite MCP coordination bus.

Single tool registry backed by :class:`agent_bus_mcp.auth_server.AuthenticatedBusInstance`
behind :class:`agent_bus_mcp.auth_server.BusAuthMiddleware`, served via explicit
``uvicorn.Config(..., proxy_headers=False, server_header=False)``.

Auth mode defaults & fail-closed remote binding (v0.2 Step 1 & Step 2):
- Loopback bind host classification resolves hostnames via ``socket.getaddrinfo``
  and requires every resolved IP to satisfy ``ipaddress.ip_address(...).is_loopback``.
- ``AGENT_BUS_ALLOW_NON_LOOPBACK`` is removed and always refused at startup.
- If an ``auth_keys.json`` registry has one or more active keys, the server
  automatically starts in ``enforce`` mode.
- Starting in ``off`` or ``shadow`` mode while active keys exist is refused
  unless an explicit loopback-only ``--allow-insecure-override-until`` ISO-8601
  UTC deadline (at most 24 hours in the future) is supplied.
- Any non-loopback bind, non-loopback ``AGENT_BUS_ALLOWED_HOSTS`` /
  ``--allowed-host``, ``--public-host`` / ``AGENT_BUS_PUBLIC_HOST``, or
  ``--tunnel-mode`` / ``AGENT_BUS_TUNNEL_MODE`` requires ``enforce`` mode,
  at least one active key, bare RFC hostnames, and strict key-file permissions.
- Environment variables and CLI flags are merged and validated as one
  configuration object (:class:`ServerConfig`), with explicit CLI flags winning
  over environment variables.
"""

from __future__ import annotations

import argparse
import ipaddress
import os
import re
import socket
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

import uvicorn

if TYPE_CHECKING:
    from mcp.server.fastmcp import FastMCP

    from agent_bus_mcp.auth_server import AuthenticatedBusInstance, BusAuthMiddleware

    instance: AuthenticatedBusInstance
    mcp: FastMCP
    asgi_app: BusAuthMiddleware

from agent_bus_mcp._credentials import credential_shape as _credential_shape
from agent_bus_mcp.auth_server import BROADCAST_WAKE_MAX_AGE_S as BROADCAST_WAKE_MAX_AGE_S
from agent_bus_mcp.auth_server import BROADCAST_WAKE_THREADS as BROADCAST_WAKE_THREADS
from agent_bus_mcp.auth_server import (
    DEFAULT_FACADE_MAX_STORED_BYTES,
    DEFAULT_FACADE_MAX_STORED_MESSAGES,
    DEFAULT_LOOP_WINDOW_SECONDS,
    DEFAULT_MAX_HOPS,
    DEFAULT_MAX_THREAD_TURNS,
    AuthenticatedBusInstance,
    _broadcast_inboxes_from_env,
    _facade_max_stored_bytes_from_env,
    _facade_max_stored_messages_from_env,
    _is_loopback_ip,
    _loop_window_seconds_from_env,
    _max_hops_from_env,
    _max_thread_turns_from_env,
    _read_budget_from_env,
    _validate_positive_quota,
    resolve_effective_auth_mode,
)
from agent_bus_mcp.auth_server import PRESENCE_STATUS_MAX_SECONDS as PRESENCE_STATUS_MAX_SECONDS
from agent_bus_mcp.auth_server import PRESENCE_STATUSES as PRESENCE_STATUSES
from agent_bus_mcp.auth_server import PROXY_FORWARDING_HEADERS as PROXY_FORWARDING_HEADERS
from agent_bus_mcp.auth_server import STALE_RECIPIENT_WARN_SECONDS as STALE_RECIPIENT_WARN_SECONDS
from agent_bus_mcp.auth_server import UNREAD_RECIPIENT_WARN_SECONDS as UNREAD_RECIPIENT_WARN_SECONDS
from agent_bus_mcp.auth_server import VALID_TUNNEL_MODES as VALID_TUNNEL_MODES
from agent_bus_mcp.auth_server import WAKE_PAGE_MAX as WAKE_PAGE_MAX
from agent_bus_mcp.auth_server import _broadcast_row_wakes as _broadcast_row_wakes

__all__ = [
    "BROADCAST_INBOXES",
    "BROADCAST_WAKE_MAX_AGE_S",
    "BROADCAST_WAKE_THREADS",
    "DB_PATH",
    "HOST",
    "PORT",
    "PRESENCE_STATUSES",
    "PRESENCE_STATUS_MAX_SECONDS",
    "PROXY_FORWARDING_HEADERS",
    "READ_INBOX_BYTE_BUDGET",
    "STALE_RECIPIENT_WARN_SECONDS",
    "ServerConfig",
    "UNREAD_RECIPIENT_WARN_SECONDS",
    "VALID_TUNNEL_MODES",
    "WAKE_PAGE_MAX",
    "_broadcast_row_wakes",
    "_credential_shape",
    "_validate_runtime_posture",
    "ack_message",
    "asgi_app",
    "build_server_instance",
    "complete_message",
    "get_message",
    "instance",
    "list_agents",
    "main",
    "mcp",
    "ping",
    "read_broadcast_headers",
    "read_broadcast_wake_ids",
    "read_changelog",
    "read_inbox",
    "read_inbox_ids",
    "read_inbox_status",
    "resolve_server_config",
    "search_messages",
    "send_message",
    "validate_bare_hostname",
    "whoami",
]

_DEFAULT_DB_PATH = str(Path.home() / ".agent-bus" / "bus.db")
_DEFAULT_HOST = "127.0.0.1"
_DEFAULT_PORT = 8765


def _initial_port_from_env() -> int:
    raw = os.environ.get("AGENT_BUS_PORT", "").strip()
    if not raw:
        return _DEFAULT_PORT
    try:
        return int(raw)
    except ValueError:
        return _DEFAULT_PORT


DB_PATH = os.environ.get("AGENT_BUS_DB", "").strip() or _DEFAULT_DB_PATH
HOST = os.environ.get("AGENT_BUS_HOST", "").strip() or _DEFAULT_HOST
PORT = _initial_port_from_env()
BROADCAST_INBOXES: frozenset[str] = _broadcast_inboxes_from_env()
READ_INBOX_BYTE_BUDGET = _read_budget_from_env()

_BARE_HOSTNAME_RE = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)


@dataclass(frozen=True)
class ServerConfig:
    """Validated, merged runtime configuration across CLI flags and env vars."""

    host: str
    port: int
    db_path: Path
    auth_keys_path: Path
    is_explicit_keys: bool
    explicit_mode: str | None
    effective_mode: str
    insecure_override_until: str | None
    public_host: str | None
    extra_hosts: tuple[str, ...]
    extra_origins: tuple[str, ...]
    tunnel_mode: str | None
    log_dir: Path
    check_key_file_perms: bool
    is_exposed: bool
    has_active_keys: bool
    broadcast_inboxes: frozenset[str] = frozenset({"fleet-primary", "fleet-secondary"})
    read_byte_budget: int = 24_000
    max_hops: int = DEFAULT_MAX_HOPS
    max_thread_turns: int = DEFAULT_MAX_THREAD_TURNS
    loop_window_seconds: float = DEFAULT_LOOP_WINDOW_SECONDS
    facade_max_stored_messages: int = DEFAULT_FACADE_MAX_STORED_MESSAGES
    facade_max_stored_bytes: int = DEFAULT_FACADE_MAX_STORED_BYTES


def _is_syntactic_loopback_host(host: str) -> bool:
    """Classify a Host/allowed-host entry as loopback strictly syntactically (no DNS).

    Used for ``AGENT_BUS_ALLOWED_HOSTS`` / ``--allowed-host`` and ``--public-host``
    exposure classification so loopback-resolving external domains (e.g. ``lvh.me``
    or DNS-rebinding names) can never bypass exposure checks or trigger startup DNS.
    """
    cleaned = (host or "").strip().lower()
    if not cleaned:
        return False
    if cleaned == "localhost":
        return True
    return _is_loopback_ip(cleaned)


def _is_loopback_bind_host(host: str) -> bool:
    """Classify bind host as loopback strictly by resolved IP address(es).

    Never trusts the literal string ``localhost`` without resolving it via
    ``socket.getaddrinfo`` and confirming every resolved IP is loopback.
    Any resolution error or non-loopback address fails closed (returns False).
    """
    cleaned = (host or "").strip()
    if not cleaned:
        return False
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    candidate_ip = cleaned.split("%", 1)[0]
    try:
        ipaddress.ip_address(candidate_ip)
    except ValueError:
        pass
    else:
        return _is_loopback_ip(cleaned)
    try:
        infos = socket.getaddrinfo(cleaned, None, type=socket.SOCK_STREAM)
    except OSError:
        return False
    if not infos:
        return False
    return all(_is_loopback_ip(str(info[4][0])) for info in infos)


def validate_bare_hostname(raw: str, *, field_name: str) -> str:
    """Validate that *raw* is a bare RFC hostname (no scheme, port, path, query, fragment, userinfo, or ``*``)."""
    cleaned = (raw or "").strip()
    if not cleaned:
        raise ValueError(f"{field_name} must not be empty")
    if len(cleaned) > 253 or not cleaned.isascii():
        raise ValueError(
            f"{field_name} value {raw!r} must be a bare ASCII RFC hostname (max 253 chars)"
        )
    if not _BARE_HOSTNAME_RE.fullmatch(cleaned):
        raise ValueError(
            f"{field_name} value {raw!r} must be a bare RFC hostname "
            "(no scheme, port, path, query, fragment, userinfo, or wildcard '*')"
        )
    return cleaned.lower()


def _validate_origin(raw: str, *, field_name: str) -> str:
    """Validate and canonicalize an explicit opt-in browser Origin (``http(s)://host[:port]``, never ``*``)."""
    cleaned = (raw or "").strip()
    if not cleaned:
        raise ValueError(f"{field_name} must not be empty")
    if not cleaned.isascii() or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned):
        raise ValueError(
            f"{field_name} value {raw!r} must contain only printable ASCII characters"
        )
    if (
        "*" in cleaned
        or "?" in cleaned
        or "#" in cleaned
        or any(ch.isspace() for ch in cleaned)
    ):
        raise ValueError(
            f"{field_name} value {raw!r} must not contain wildcards ('*'), query, fragment, or whitespace"
        )
    parsed = urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(
            f"{field_name} value {raw!r} must use an explicit http:// or https:// origin"
        )
    if (
        not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.path != ""
        or parsed.query
        or parsed.fragment
    ):
        raise ValueError(
            f"{field_name} value {raw!r} must be a bare origin (scheme://host[:port]) "
            "with no path, query, fragment, or userinfo"
        )
    netloc = parsed.netloc
    if netloc.startswith("["):
        end_bracket = netloc.find("]")
        if end_bracket == -1:
            raise ValueError(f"{field_name} value {raw!r} has an unclosed IPv6 bracket")
        host_literal = netloc[1:end_bracket]
        rest = netloc[end_bracket + 1 :]
        try:
            ipv6_addr = ipaddress.IPv6Address(host_literal)
        except ValueError as exc:
            raise ValueError(
                f"{field_name} value {raw!r} has an invalid IPv6 host literal"
            ) from exc
        canonical_host = f"[{ipv6_addr.compressed}]"
    else:
        if ":" in netloc:
            host_literal, port_str = netloc.split(":", 1)
            rest = f":{port_str}"
        else:
            host_literal = netloc
            rest = ""
        try:
            ipv4_addr = ipaddress.IPv4Address(host_literal)
            canonical_host = str(ipv4_addr)
        except ValueError:
            canonical_host = validate_bare_hostname(
                host_literal, field_name=field_name
            )

    if rest:
        if not rest.startswith(":"):
            raise ValueError(f"{field_name} value {raw!r} has invalid netloc syntax")
        port_part = rest[1:]
        if not port_part or not port_part.isdigit():
            raise ValueError(f"{field_name} value {raw!r} has an invalid port")
        port_num = int(port_part)
        if not (1 <= port_num <= 65535):
            raise ValueError(f"{field_name} value {raw!r} port must be 1..65535")
        if (scheme == "https" and port_num == 443) or (
            scheme == "http" and port_num == 80
        ):
            return f"{scheme}://{canonical_host}"
        return f"{scheme}://{canonical_host}:{port_num}"
    return f"{scheme}://{canonical_host}"


def _reject_deleted_allow_non_loopback_env() -> None:
    if os.environ.get("AGENT_BUS_ALLOW_NON_LOOPBACK", ""):
        raise ValueError(
            "AGENT_BUS_ALLOW_NON_LOOPBACK was removed in v0.2 and is always refused. "
            "Unset AGENT_BUS_ALLOW_NON_LOOPBACK, configure auth_keys.json with at least one "
            "active key, and start in 'enforce' mode."
        )


def _split_csv_values(values: list[str] | None, *, env_var: str) -> list[str]:
    """Merge CLI list (winning over env when provided) or CSV env var into stripped entries."""
    if values is not None:
        raw_items = values
    else:
        raw_env = os.environ.get(env_var, "")
        raw_items = [raw_env] if raw_env.strip() else []
    result: list[str] = []
    for item in raw_items:
        for part in str(item).split(","):
            cleaned = part.strip()
            if cleaned:
                result.append(cleaned)
    return result


def _discover_auth_keys_path(
    *, db_path: Path, explicit_auth_keys: str | Path | None = None
) -> tuple[Path, bool]:
    """Return ``(keys_path, is_explicit)``.

    Always watches the default sibling ``<db_dir>/auth_keys.json`` when no
    explicit path is configured (``is_explicit=False``), so minting the first
    key after server startup automatically transitions the bus to ``enforce``.
    """
    if explicit_auth_keys is not None and str(explicit_auth_keys).strip():
        return Path(explicit_auth_keys), True
    env_keys = os.environ.get("AGENT_BUS_AUTH_KEYS", "").strip()
    if env_keys:
        return Path(env_keys), True
    return db_path.parent / "auth_keys.json", False


def _build_allowed_hosts(
    *,
    port: int,
    extra_hosts: tuple[str, ...] | list[str] = (),
    public_host: str | None = None,
    bind_host: str | None = None,
) -> list[str]:
    hosts = [
        f"127.0.0.1:{port}",
        f"localhost:{port}",
        f"[::1]:{port}",
        "127.0.0.1",
        "localhost",
        "[::1]",
    ]
    if bind_host and _is_loopback_bind_host(bind_host):
        raw = bind_host.strip()
        if raw.startswith("[") and raw.endswith("]"):
            raw = raw[1:-1]
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            ip = None
        if ip is not None:
            raw_literal = f"[{raw}]" if ip.version == 6 else raw
            hosts.append(f"{raw_literal}:{port}")
            hosts.append(raw_literal)
            host_literal = f"[{ip}]" if ip.version == 6 else str(ip)
            hosts.append(f"{host_literal}:{port}")
            hosts.append(host_literal)
            if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
                # Python 3.11.9 formats ipv4_mapped as hex (::ffff:7f00:2), whereas
                # 3.11.14+/3.14 format it in dotted-quad form (::ffff:127.0.0.2).
                mapped = ip.ipv4_mapped
                hosts.append(f"[::ffff:{mapped}]:{port}")
                hosts.append(f"[::ffff:{mapped}]")
                hosts.append(f"{mapped}:{port}")
                hosts.append(str(mapped))
    for entry in extra_hosts:
        cleaned = entry.strip()
        if cleaned:
            hosts.append(cleaned)
            if ":" not in cleaned:
                hosts.append(f"{cleaned}:{port}")
    if public_host and public_host.strip():
        pub = public_host.strip()
        hosts.append(pub)
        if ":" not in pub:
            hosts.append(f"{pub}:{port}")
    return list(dict.fromkeys(hosts))


def _build_allowed_origins(
    *,
    port: int,
    extra_origins: tuple[str, ...] | list[str] = (),
) -> list[str]:
    # Per Design §4.4 / §5.1, allowed_origins NEVER auto-adds https://<public-host>;
    # browser origins are strictly opt-in via --allowed-origin / AGENT_BUS_ALLOWED_ORIGINS.
    origins = [
        f"http://127.0.0.1:{port}",
        f"http://localhost:{port}",
        f"http://[::1]:{port}",
        *(o.strip() for o in extra_origins if o.strip()),
    ]
    return list(dict.fromkeys(origins))


def _probe_key_state(
    keys_path: Path,
    *,
    is_explicit: bool,
    check_perms: bool = True,
    broadcast_inboxes: frozenset[str] | None = None,
) -> tuple[bool, bool]:
    """Return ``(has_active_keys, has_key_history)`` for ``keys_path``."""
    from agent_bus_mcp.auth_server import AuthKeyStore

    if os.path.islink(keys_path):
        raise PermissionError(f"refusing symlink key file: {keys_path}")
    if not keys_path.exists():
        if is_explicit:
            raise FileNotFoundError(
                f"Configured auth_keys.json does not exist: {keys_path}"
            )
        return False, False
    store = AuthKeyStore(
        keys_path, check_perms=check_perms, broadcast_inboxes=broadcast_inboxes
    )
    return store.has_active_keys(), store.has_key_history()


def _probe_has_active_keys(
    keys_path: Path,
    *,
    is_explicit: bool,
    check_perms: bool = True,
    broadcast_inboxes: frozenset[str] | None = None,
) -> bool:
    has_active, _ = _probe_key_state(
        keys_path,
        is_explicit=is_explicit,
        check_perms=check_perms,
        broadcast_inboxes=broadcast_inboxes,
    )
    return has_active


def _resolve_db_path(db_path: Path | str | None) -> Path:
    if db_path is not None:
        raw = str(db_path).strip()
        if not raw:
            raise ValueError("--db / db_path must not be empty")
        return Path(raw)
    raw_env = os.environ.get("AGENT_BUS_DB")
    if raw_env is not None:
        cleaned = raw_env.strip()
        if cleaned:
            return Path(cleaned)
        return Path(DB_PATH or _DEFAULT_DB_PATH)
    return Path(DB_PATH or _DEFAULT_DB_PATH)


def resolve_server_config(
    *,
    host: str | None = None,
    port: int | None = None,
    db_path: Path | None = None,
    auth_keys_path: Path | None = None,
    is_explicit_keys: bool | None = None,
    explicit_mode: str | None = None,
    insecure_override_until: str | None = None,
    public_host: str | None = None,
    extra_hosts: list[str] | None = None,
    extra_origins: list[str] | None = None,
    tunnel_mode: str | None = None,
    log_dir: Path | None = None,
    check_key_file_perms: bool = True,
    broadcast_inboxes: Iterable[str] | None = None,
    read_byte_budget: int | None = None,
    max_hops: int | None = None,
    max_thread_turns: int | None = None,
    loop_window_seconds: float | None = None,
    facade_max_stored_messages: int | None = None,
    facade_max_stored_bytes: int | None = None,
) -> ServerConfig:
    """Merge CLI flags over environment variables and validate fail-closed posture."""
    _reject_deleted_allow_non_loopback_env()

    eff_host = (
        os.environ.get("AGENT_BUS_HOST", HOST) if host is None else host
    ).strip()
    if not eff_host:
        raise ValueError("host must not be empty")

    if port is None:
        raw_port = os.environ.get("AGENT_BUS_PORT", str(PORT)).strip()
        try:
            eff_port = int(raw_port)
        except ValueError as exc:
            raise ValueError(f"invalid AGENT_BUS_PORT={raw_port!r}") from exc
    else:
        eff_port = int(port)
    if not (1 <= eff_port <= 65535):
        raise ValueError(f"port must be between 1 and 65535, got {eff_port}")

    eff_db = _resolve_db_path(db_path)

    if auth_keys_path is None:
        eff_keys, inferred_explicit = _discover_auth_keys_path(db_path=eff_db)
        eff_explicit = (
            inferred_explicit if is_explicit_keys is None else bool(is_explicit_keys)
        )
    else:
        eff_keys = Path(auth_keys_path)
        eff_explicit = True if is_explicit_keys is None else bool(is_explicit_keys)

    eff_mode = (
        os.environ.get("AGENT_BUS_AUTH_MODE", "")
        if explicit_mode is None
        else explicit_mode
    ).strip().lower() or None

    eff_override = (
        os.environ.get("AGENT_BUS_INSECURE_OVERRIDE_UNTIL", "")
        if insecure_override_until is None
        else insecure_override_until
    ).strip() or None

    raw_tunnel = (
        os.environ.get("AGENT_BUS_TUNNEL_MODE", "")
        if tunnel_mode is None
        else tunnel_mode
    ).strip().lower()
    if raw_tunnel and raw_tunnel not in VALID_TUNNEL_MODES:
        raise ValueError(
            f"invalid tunnel mode {raw_tunnel!r}; expected one of {sorted(VALID_TUNNEL_MODES)}"
        )
    eff_tunnel: str | None = raw_tunnel or None

    raw_public = (
        os.environ.get("AGENT_BUS_PUBLIC_HOST", "")
        if public_host is None
        else public_host
    ).strip()
    eff_public: str | None = (
        validate_bare_hostname(
            raw_public, field_name="--public-host / AGENT_BUS_PUBLIC_HOST"
        )
        if raw_public
        else None
    )

    if (
        eff_tunnel is not None
        and (eff_public is None or _is_syntactic_loopback_host(eff_public))
    ):
        raise ValueError(
            "--tunnel-mode / AGENT_BUS_TUNNEL_MODE requires a non-loopback "
            "--public-host / AGENT_BUS_PUBLIC_HOST bare RFC hostname"
        )

    raw_extra_hosts = _split_csv_values(extra_hosts, env_var="AGENT_BUS_ALLOWED_HOSTS")
    validated_hosts = tuple(
        validate_bare_hostname(
            entry, field_name="--allowed-host / AGENT_BUS_ALLOWED_HOSTS"
        )
        for entry in raw_extra_hosts
    )

    raw_extra_origins = _split_csv_values(
        extra_origins, env_var="AGENT_BUS_ALLOWED_ORIGINS"
    )
    validated_origins = tuple(
        _validate_origin(
            entry, field_name="--allowed-origin / AGENT_BUS_ALLOWED_ORIGINS"
        )
        for entry in raw_extra_origins
    )

    is_loopback = _is_loopback_bind_host(eff_host)
    has_non_loopback_allowed = any(
        not _is_syntactic_loopback_host(entry) for entry in validated_hosts
    )
    has_non_loopback_origin = any(
        not _is_syntactic_loopback_host(urlsplit(entry).hostname or "")
        for entry in validated_origins
    )
    is_exposed = (
        (not is_loopback)
        or (eff_public is not None)
        or has_non_loopback_allowed
        or has_non_loopback_origin
        or (eff_tunnel is not None)
    )

    if is_exposed and not check_key_file_perms:
        raise ValueError(
            "check_key_file_perms=False is forbidden on exposed/non-loopback/tunnel instances"
        )

    eff_broadcast_inboxes = (
        frozenset(s.strip() for s in broadcast_inboxes if s.strip())
        if broadcast_inboxes is not None
        else _broadcast_inboxes_from_env()
    )
    eff_read_byte_budget = (
        max(1_000, int(read_byte_budget))
        if read_byte_budget is not None
        else _read_budget_from_env()
    )
    eff_max_hops = (
        max(0, int(max_hops)) if max_hops is not None else _max_hops_from_env()
    )
    eff_max_thread_turns = (
        max(0, int(max_thread_turns))
        if max_thread_turns is not None
        else _max_thread_turns_from_env()
    )
    if loop_window_seconds is None:
        eff_loop_window = _loop_window_seconds_from_env()
    else:
        lw = float(loop_window_seconds)
        eff_loop_window = (
            lw if (lw >= 0.0 and lw < float("inf")) else DEFAULT_LOOP_WINDOW_SECONDS
        )
    eff_facade_max_messages = (
        _validate_positive_quota(
            "facade_max_stored_messages", facade_max_stored_messages
        )
        if facade_max_stored_messages is not None
        else _facade_max_stored_messages_from_env()
    )
    eff_facade_max_bytes = (
        _validate_positive_quota("facade_max_stored_bytes", facade_max_stored_bytes)
        if facade_max_stored_bytes is not None
        else _facade_max_stored_bytes_from_env()
    )

    has_active_keys, has_key_history = _probe_key_state(
        eff_keys,
        is_explicit=eff_explicit,
        check_perms=check_key_file_perms,
        broadcast_inboxes=eff_broadcast_inboxes,
    )

    if eff_mode == "enforce" and not has_active_keys:
        raise ValueError(
            "Refusing to start with AGENT_BUS_AUTH_MODE='enforce' when no active keys exist in auth_keys.json."
        )

    effective_mode, _ = resolve_effective_auth_mode(
        explicit_mode=eff_mode,
        has_active_keys=has_active_keys,
        has_key_history=has_key_history,
        is_exposed=is_exposed,
        insecure_override_until=eff_override,
    )

    if log_dir is not None:
        eff_log_dir = Path(log_dir)
    else:
        env_log = os.environ.get("AGENT_BUS_LOG_DIR", "").strip()
        eff_log_dir = Path(env_log) if env_log else (eff_db.parent / "logs")

    return ServerConfig(
        host=eff_host,
        port=eff_port,
        db_path=eff_db,
        auth_keys_path=eff_keys,
        is_explicit_keys=eff_explicit,
        explicit_mode=eff_mode,
        effective_mode=effective_mode,
        insecure_override_until=eff_override,
        public_host=eff_public,
        extra_hosts=validated_hosts,
        extra_origins=validated_origins,
        tunnel_mode=eff_tunnel,
        log_dir=eff_log_dir,
        check_key_file_perms=check_key_file_perms,
        is_exposed=is_exposed,
        has_active_keys=has_active_keys,
        broadcast_inboxes=eff_broadcast_inboxes,
        read_byte_budget=eff_read_byte_budget,
        max_hops=eff_max_hops,
        max_thread_turns=eff_max_thread_turns,
        loop_window_seconds=eff_loop_window,
        facade_max_stored_messages=eff_facade_max_messages,
        facade_max_stored_bytes=eff_facade_max_bytes,
    )


def _validate_runtime_posture(
    *,
    host: str | None = None,
    port: int | None = None,
    db_path: Path | None = None,
    auth_keys_path: Path | None = None,
    is_explicit_keys: bool | None = None,
    explicit_mode: str | None = None,
    insecure_override_until: str | None = None,
    public_host: str | None = None,
    extra_hosts: list[str] | None = None,
    extra_origins: list[str] | None = None,
    tunnel_mode: str | None = None,
    log_dir: Path | None = None,
    check_key_file_perms: bool = True,
) -> ServerConfig:
    """Fail closed on unsafe host/auth/tunnel posture before starting the HTTP server."""
    try:
        return resolve_server_config(
            host=host,
            port=port,
            db_path=db_path,
            auth_keys_path=auth_keys_path,
            is_explicit_keys=is_explicit_keys,
            explicit_mode=explicit_mode,
            insecure_override_until=insecure_override_until,
            public_host=public_host,
            extra_hosts=extra_hosts,
            extra_origins=extra_origins,
            tunnel_mode=tunnel_mode,
            log_dir=log_dir,
            check_key_file_perms=check_key_file_perms,
        )
    except FileNotFoundError as exc:
        raise SystemExit(str(exc)) from exc
    except (ValueError, PermissionError, OSError) as exc:
        raise SystemExit(str(exc)) from exc
    except Exception as exc:
        raise SystemExit(f"Invalid auth_keys.json ({type(exc).__name__}).") from exc


def _build_instance_from_config(cfg: ServerConfig) -> AuthenticatedBusInstance:
    """Construct ``AuthenticatedBusInstance`` from an already-validated ``ServerConfig``.

    Every environment variable is resolved once in :func:`resolve_server_config`,
    so constructing the instance from ``cfg`` performs zero process-env reads.
    """
    return AuthenticatedBusInstance(
        db_path=cfg.db_path,
        auth_keys_path=cfg.auth_keys_path,
        mode=cfg.explicit_mode,
        log_dir=cfg.log_dir,
        check_key_file_perms=cfg.check_key_file_perms,
        allow_missing_keys=not cfg.is_explicit_keys,
        is_exposed_instance=cfg.is_exposed,
        tunnel_mode=cfg.tunnel_mode,
        insecure_override_until=cfg.insecure_override_until,
        allowed_hosts=_build_allowed_hosts(
            port=cfg.port,
            extra_hosts=cfg.extra_hosts,
            public_host=cfg.public_host,
            bind_host=cfg.host,
        ),
        allowed_origins=_build_allowed_origins(
            port=cfg.port,
            extra_origins=cfg.extra_origins,
        ),
        port=cfg.port,
        broadcast_inboxes=cfg.broadcast_inboxes,
        read_byte_budget=cfg.read_byte_budget,
        max_hops=cfg.max_hops,
        max_thread_turns=cfg.max_thread_turns,
        loop_window_seconds=cfg.loop_window_seconds,
        facade_max_stored_messages=cfg.facade_max_stored_messages,
        facade_max_stored_bytes=cfg.facade_max_stored_bytes,
        _env_resolved=True,
    )


def build_server_instance(
    *,
    db_path: Path | None = None,
    auth_keys_path: Path | None = None,
    is_explicit_keys: bool | None = None,
    mode: str | None = None,
    log_dir: Path | None = None,
    host: str | None = None,
    port: int | None = None,
    extra_hosts: list[str] | None = None,
    extra_origins: list[str] | None = None,
    public_host: str | None = None,
    tunnel_mode: str | None = None,
    insecure_override_until: str | None = None,
    check_key_file_perms: bool = True,
    broadcast_inboxes: Iterable[str] | None = None,
    read_byte_budget: int | None = None,
    max_hops: int | None = None,
    max_thread_turns: int | None = None,
    loop_window_seconds: float | None = None,
    facade_max_stored_messages: int | None = None,
    facade_max_stored_bytes: int | None = None,
) -> AuthenticatedBusInstance:
    """Build the unified authenticated bus instance used by CLI and module exports."""
    cfg = resolve_server_config(
        host=host,
        port=port,
        db_path=db_path,
        auth_keys_path=auth_keys_path,
        is_explicit_keys=is_explicit_keys,
        explicit_mode=mode,
        insecure_override_until=insecure_override_until,
        public_host=public_host,
        extra_hosts=extra_hosts,
        extra_origins=extra_origins,
        tunnel_mode=tunnel_mode,
        log_dir=log_dir,
        check_key_file_perms=check_key_file_perms,
        broadcast_inboxes=broadcast_inboxes,
        read_byte_budget=read_byte_budget,
        max_hops=max_hops,
        max_thread_turns=max_thread_turns,
        loop_window_seconds=loop_window_seconds,
        facade_max_stored_messages=facade_max_stored_messages,
        facade_max_stored_bytes=facade_max_stored_bytes,
    )
    return _build_instance_from_config(cfg)


_DEFAULT_INSTANCE: AuthenticatedBusInstance | None = None


def _get_default_instance() -> AuthenticatedBusInstance:
    """Lazily construct the module-level unified instance on first attribute/tool access.

    Deferring construction avoids touching ``~/.agent-bus`` on import and ensures
    CLI arguments are parsed before any instance or DB is opened. Delegates to
    ``build_server_instance()`` so ``asgi_app`` honors all host/exposure env vars.
    """
    global _DEFAULT_INSTANCE
    if _DEFAULT_INSTANCE is None:
        _DEFAULT_INSTANCE = build_server_instance()
    return _DEFAULT_INSTANCE


def __getattr__(name: str) -> Any:
    if name == "instance":
        return _get_default_instance()
    if name == "mcp":
        return _get_default_instance().mcp
    if name == "asgi_app":
        return _get_default_instance().asgi_app
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


def _make_lazy_tool(tool_name: str) -> Any:
    def _dispatch(*args: Any, **kwargs: Any) -> Any:
        return _get_default_instance().tools[tool_name](*args, **kwargs)

    _dispatch.__name__ = tool_name
    _dispatch.__qualname__ = tool_name
    return _dispatch


whoami = _make_lazy_tool("whoami")
ping = _make_lazy_tool("ping")
send_message = _make_lazy_tool("send_message")
read_inbox = _make_lazy_tool("read_inbox")
read_inbox_ids = _make_lazy_tool("read_inbox_ids")
read_inbox_status = _make_lazy_tool("read_inbox_status")
read_broadcast_headers = _make_lazy_tool("read_broadcast_headers")
read_broadcast_wake_ids = _make_lazy_tool("read_broadcast_wake_ids")
get_message = _make_lazy_tool("get_message")
ack_message = _make_lazy_tool("ack_message")
complete_message = _make_lazy_tool("complete_message")
read_changelog = _make_lazy_tool("read_changelog")
list_agents = _make_lazy_tool("list_agents")
search_messages = _make_lazy_tool("search_messages")


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="agent-bus-mcp",
        description="Run the unified authenticated agent-bus MCP server over streamable HTTP.",
    )
    parser.add_argument(
        "--host",
        default=None,
        help="Bind host (overrides AGENT_BUS_HOST; default 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        help="Bind port (overrides AGENT_BUS_PORT; default 8765)",
    )
    parser.add_argument(
        "--db",
        type=Path,
        default=None,
        help="SQLite mailbox path (overrides AGENT_BUS_DB)",
    )
    parser.add_argument(
        "--auth-keys",
        type=Path,
        default=None,
        help="Path to protected auth_keys.json registry (overrides AGENT_BUS_AUTH_KEYS)",
    )
    parser.add_argument(
        "--auth-mode",
        choices=("off", "shadow", "enforce"),
        default=None,
        help="Auth mode override (overrides AGENT_BUS_AUTH_MODE; auto-enforces whenever active keys exist)",
    )
    parser.add_argument(
        "--tunnel-mode",
        choices=tuple(sorted(VALID_TUNNEL_MODES)),
        default=None,
        help="Declared tunnel provider (cloudflare|ngrok|tailscale; requires enforce, active keys, and --public-host)",
    )
    parser.add_argument(
        "--log-dir",
        type=Path,
        default=None,
        help="Directory for sanitized rotating JSONL auth logs (overrides AGENT_BUS_LOG_DIR)",
    )
    parser.add_argument(
        "--allow-insecure-override-until",
        default=None,
        help="ISO-8601 UTC deadline (<= 24h) allowing loopback off/shadow mode while active keys exist",
    )
    parser.add_argument(
        "--public-host",
        default=None,
        help="Explicit bare RFC public hostname (marks instance exposed and adds to DNS-rebinding allowlist)",
    )
    parser.add_argument(
        "--allowed-host",
        action="append",
        default=None,
        help="Additional allowed bare RFC Host header entry (repeatable; overrides AGENT_BUS_ALLOWED_HOSTS)",
    )
    parser.add_argument(
        "--allowed-origin",
        "--allowed-origins",
        action="append",
        dest="allowed_origin",
        default=None,
        help="Additional allowed browser Origin entry (repeatable; opt-in only, never '*'; overrides AGENT_BUS_ALLOWED_ORIGINS)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    """Run the unified authenticated agent-bus MCP server via uvicorn."""
    args = _parse_args(argv)
    eff_db = _resolve_db_path(args.db)
    eff_keys, is_explicit = _discover_auth_keys_path(
        db_path=eff_db, explicit_auth_keys=args.auth_keys
    )
    cfg = _validate_runtime_posture(
        host=args.host,
        port=args.port,
        db_path=eff_db,
        auth_keys_path=eff_keys,
        is_explicit_keys=is_explicit,
        explicit_mode=args.auth_mode,
        insecure_override_until=args.allow_insecure_override_until,
        public_host=args.public_host,
        extra_hosts=args.allowed_host,
        extra_origins=args.allowed_origin,
        tunnel_mode=args.tunnel_mode,
        log_dir=args.log_dir,
    )

    try:
        srv_instance = _build_instance_from_config(cfg)
    except (ValueError, PermissionError, FileNotFoundError, OSError) as exc:
        raise SystemExit(f"ERROR: {exc}") from exc
    config = uvicorn.Config(
        srv_instance.asgi_app,
        host=cfg.host,
        port=cfg.port,
        proxy_headers=False,
        server_header=False,
    )
    try:
        uvicorn.Server(config).run()
    finally:
        srv_instance.close()


if __name__ == "__main__":
    main()
