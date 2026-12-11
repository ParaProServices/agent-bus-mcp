#!/usr/bin/env python3
"""agent-bus-mcp — unified authenticated SQLite MCP coordination bus.

Single tool registry backed by :class:`agent_bus_mcp.auth_server.AuthenticatedBusInstance`
behind :class:`agent_bus_mcp.auth_server.BusAuthMiddleware`, served via explicit
``uvicorn.Config(..., proxy_headers=False, server_header=False)``.

Auth mode defaults:
- If an ``auth_keys.json`` registry has one or more active keys, the server
  automatically starts in ``enforce`` mode.
- Starting in ``off`` or ``shadow`` mode while active keys exist is refused
  unless an explicit loopback-only ``--allow-insecure-override-until`` ISO-8601
  UTC deadline (at most 24 hours in the future) is supplied.
- When no active keys exist on loopback, the server starts in ``off`` mode for
  local unauthenticated development.
"""

from __future__ import annotations

import argparse
import os
from pathlib import Path

import uvicorn

from agent_bus_mcp._credentials import credential_shape as _credential_shape
from agent_bus_mcp.auth_server import BROADCAST_WAKE_MAX_AGE_S as BROADCAST_WAKE_MAX_AGE_S
from agent_bus_mcp.auth_server import BROADCAST_WAKE_THREADS as BROADCAST_WAKE_THREADS
from agent_bus_mcp.auth_server import PRESENCE_STATUS_MAX_SECONDS as PRESENCE_STATUS_MAX_SECONDS
from agent_bus_mcp.auth_server import PRESENCE_STATUSES as PRESENCE_STATUSES
from agent_bus_mcp.auth_server import STALE_RECIPIENT_WARN_SECONDS as STALE_RECIPIENT_WARN_SECONDS
from agent_bus_mcp.auth_server import UNREAD_RECIPIENT_WARN_SECONDS as UNREAD_RECIPIENT_WARN_SECONDS
from agent_bus_mcp.auth_server import WAKE_PAGE_MAX as WAKE_PAGE_MAX
from agent_bus_mcp.auth_server import (
    AuthenticatedBusInstance,
    _broadcast_inboxes_from_env,
    _is_loopback_ip,
    _read_budget_from_env,
    resolve_effective_auth_mode,
)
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
    "READ_INBOX_BYTE_BUDGET",
    "STALE_RECIPIENT_WARN_SECONDS",
    "UNREAD_RECIPIENT_WARN_SECONDS",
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
    "send_message",
    "whoami",
]

DB_PATH = os.environ.get("AGENT_BUS_DB", str(Path.home() / ".agent-bus" / "bus.db"))
HOST = os.environ.get("AGENT_BUS_HOST", "127.0.0.1")
PORT = int(os.environ.get("AGENT_BUS_PORT", "8765"))
BROADCAST_INBOXES: frozenset[str] = _broadcast_inboxes_from_env()
READ_INBOX_BYTE_BUDGET = _read_budget_from_env()

_LOOPBACK_HOSTS = frozenset({"127.0.0.1", "localhost", "::1"})


def _is_loopback_bind_host(host: str) -> bool:
    cleaned = (host or "").strip().lower()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    if cleaned in _LOOPBACK_HOSTS:
        return True
    return _is_loopback_ip(cleaned)


def _discover_auth_keys_path(
    *, db_path: Path, explicit_auth_keys: str | Path | None = None
) -> Path | None:
    if explicit_auth_keys is not None and str(explicit_auth_keys).strip():
        return Path(explicit_auth_keys)
    env_keys = os.environ.get("AGENT_BUS_AUTH_KEYS", "").strip()
    if env_keys:
        return Path(env_keys)
    sibling = db_path.parent / "auth_keys.json"
    if sibling.exists():
        return sibling
    return None


def _build_allowed_hosts(
    *,
    port: int,
    extra_hosts: list[str] | None = None,
    public_host: str | None = None,
) -> list[str]:
    env_extra = [
        h.strip()
        for h in os.environ.get("AGENT_BUS_ALLOWED_HOSTS", "").split(",")
        if h.strip()
    ]
    hosts = [
        f"127.0.0.1:{port}",
        f"localhost:{port}",
        f"[::1]:{port}",
        "127.0.0.1",
        "localhost",
        "[::1]",
        *env_extra,
    ]
    if extra_hosts:
        hosts.extend(h.strip() for h in extra_hosts if h.strip())
    if public_host and public_host.strip():
        pub = public_host.strip()
        hosts.append(pub)
        if ":" not in pub:
            hosts.append(f"{pub}:{port}")
    # Preserve order while deduplicating.
    return list(dict.fromkeys(hosts))


def _strip_host_port(entry: str) -> str:
    raw = entry.strip()
    if raw.startswith("["):
        end = raw.find("]")
        return raw[1:end] if end != -1 else raw
    if raw.count(":") == 1:
        host_part, _port_part = raw.rsplit(":", 1)
        return host_part.strip()
    return raw


def _has_non_loopback_allowed_hosts(extra_hosts: list[str] | None = None) -> bool:
    candidates = [
        h.strip()
        for h in os.environ.get("AGENT_BUS_ALLOWED_HOSTS", "").split(",")
        if h.strip()
    ]
    if extra_hosts:
        candidates.extend(h.strip() for h in extra_hosts if h.strip())
    return any(
        not _is_loopback_bind_host(_strip_host_port(entry)) for entry in candidates
    )


def _build_allowed_origins(
    *,
    port: int,
    extra_origins: list[str] | None = None,
) -> list[str]:
    # Per Design §4.4 / §5.1, allowed_origins NEVER auto-adds https://<public-host>;
    # browser origins are strictly opt-in via --allowed-origin / AGENT_BUS_ALLOWED_ORIGINS.
    env_extra = [
        o.strip()
        for o in os.environ.get("AGENT_BUS_ALLOWED_ORIGINS", "").split(",")
        if o.strip()
    ]
    origins = [
        f"http://127.0.0.1:{port}",
        f"http://localhost:{port}",
        f"http://[::1]:{port}",
        *env_extra,
    ]
    if extra_origins:
        origins.extend(o.strip() for o in extra_origins if o.strip())
    return list(dict.fromkeys(origins))


def _validate_runtime_posture(
    *,
    host: str | None = None,
    auth_keys_path: Path | None = None,
    explicit_mode: str | None = None,
    insecure_override_until: str | None = None,
    public_host: str | None = None,
    extra_hosts: list[str] | None = None,
) -> None:
    """Fail closed on unsafe host/auth posture before starting the HTTP server."""
    eff_host = (
        os.environ.get("AGENT_BUS_HOST", HOST) if host is None else host
    ).strip()
    eff_mode = (
        os.environ.get("AGENT_BUS_AUTH_MODE", "")
        if explicit_mode is None
        else explicit_mode
    ).strip().lower()
    eff_override = (
        os.environ.get("AGENT_BUS_INSECURE_OVERRIDE_UNTIL", "")
        if insecure_override_until is None
        else insecure_override_until
    ).strip()
    eff_public = (
        os.environ.get("AGENT_BUS_PUBLIC_HOST", "")
        if public_host is None
        else public_host
    ).strip()

    eff_keys = auth_keys_path
    if eff_keys is None:
        eff_keys = _discover_auth_keys_path(
            db_path=Path(os.environ.get("AGENT_BUS_DB", DB_PATH))
        )

    has_active_keys = False
    if eff_keys is not None:
        if not eff_keys.exists():
            raise SystemExit(f"Configured auth_keys.json does not exist: {eff_keys}")
        from agent_bus_mcp.auth_server import AuthKeyStore

        try:
            store = AuthKeyStore(eff_keys)
            has_active_keys = store.has_active_keys()
        except Exception as exc:
            raise SystemExit(
                f"Invalid auth_keys.json ({type(exc).__name__})."
            ) from exc

    is_loopback = _is_loopback_bind_host(eff_host)
    non_loopback_hosts = _has_non_loopback_allowed_hosts(extra_hosts)
    allow_non_loopback = (
        os.environ.get("AGENT_BUS_ALLOW_NON_LOOPBACK", "").strip() == "1"
    )
    # Any public host, non-loopback ALLOWED_HOSTS, or non-loopback bind host marks
    # the instance exposed (only legacy AGENT_BUS_ALLOW_NON_LOOPBACK=1 without keys
    # preserves v0.1's unauthenticated non-loopback escape hatch until Step 2 removes it).
    is_exposed = (
        bool(eff_public)
        or non_loopback_hosts
        or (not is_loopback and (has_active_keys or not allow_non_loopback))
    )

    if not is_loopback and not allow_non_loopback and not has_active_keys:
        raise SystemExit(
            f"Refusing to bind server to non-loopback host {eff_host!r} without active auth keys. "
            "Keep AGENT_BUS_HOST=127.0.0.1 (default), or configure auth_keys.json in enforce mode."
        )

    if eff_mode == "enforce" and not has_active_keys:
        raise SystemExit(
            "Refusing to start with AGENT_BUS_AUTH_MODE='enforce' when no active keys exist in auth_keys.json."
        )

    try:
        resolve_effective_auth_mode(
            explicit_mode=eff_mode or None,
            has_active_keys=has_active_keys,
            is_exposed=is_exposed,
            insecure_override_until=eff_override or None,
        )
    except ValueError as exc:
        raise SystemExit(str(exc)) from exc


def build_server_instance(
    *,
    db_path: Path | None = None,
    auth_keys_path: Path | None = None,
    mode: str | None = None,
    log_dir: Path | None = None,
    host: str | None = None,
    port: int | None = None,
    extra_hosts: list[str] | None = None,
    extra_origins: list[str] | None = None,
    public_host: str | None = None,
    insecure_override_until: str | None = None,
    check_key_file_perms: bool = True,
) -> AuthenticatedBusInstance:
    """Build the unified authenticated bus instance used by CLI and module exports."""
    eff_db = (
        Path(os.environ.get("AGENT_BUS_DB", DB_PATH))
        if db_path is None
        else Path(db_path)
    )
    eff_host = (os.environ.get("AGENT_BUS_HOST", HOST) if host is None else host).strip()
    eff_port = (
        int(os.environ.get("AGENT_BUS_PORT", str(PORT))) if port is None else int(port)
    )
    eff_keys = _discover_auth_keys_path(
        db_path=eff_db, explicit_auth_keys=auth_keys_path
    )
    eff_public = (
        os.environ.get("AGENT_BUS_PUBLIC_HOST", "")
        if public_host is None
        else public_host
    ).strip()
    allow_non_loopback = (
        os.environ.get("AGENT_BUS_ALLOW_NON_LOOPBACK", "").strip() == "1"
    )
    non_loopback_hosts = _has_non_loopback_allowed_hosts(extra_hosts)
    is_loopback = _is_loopback_bind_host(eff_host)
    is_exposed = (
        bool(eff_public)
        or non_loopback_hosts
        or (not is_loopback and (eff_keys is not None or not allow_non_loopback))
    )

    eff_log_dir = log_dir
    if eff_log_dir is None:
        env_log = os.environ.get("AGENT_BUS_LOG_DIR", "").strip()
        if env_log:
            eff_log_dir = Path(env_log)

    return AuthenticatedBusInstance(
        db_path=eff_db,
        auth_keys_path=eff_keys,
        mode=mode,
        log_dir=eff_log_dir,
        check_key_file_perms=check_key_file_perms,
        is_exposed_instance=is_exposed,
        insecure_override_until=insecure_override_until,
        allowed_hosts=_build_allowed_hosts(
            port=eff_port, extra_hosts=extra_hosts, public_host=eff_public or None
        ),
        allowed_origins=_build_allowed_origins(
            port=eff_port, extra_origins=extra_origins
        ),
        port=eff_port,
        broadcast_inboxes=_broadcast_inboxes_from_env(),
        read_byte_budget=_read_budget_from_env(),
    )


def _create_default_instance() -> AuthenticatedBusInstance:
    """Create module-level default instance for direct in-process/test imports."""
    eff_db = Path(DB_PATH)
    eff_keys = _discover_auth_keys_path(db_path=eff_db)
    explicit_mode = os.environ.get("AGENT_BUS_AUTH_MODE")
    if explicit_mode is None and eff_keys is None:
        explicit_mode = "off"
    return AuthenticatedBusInstance(
        db_path=eff_db,
        auth_keys_path=eff_keys,
        mode=explicit_mode,
        allowed_hosts=_build_allowed_hosts(port=PORT),
        allowed_origins=_build_allowed_origins(port=PORT),
        port=PORT,
        broadcast_inboxes=BROADCAST_INBOXES,
        read_byte_budget=READ_INBOX_BYTE_BUDGET,
    )


# Module-level unified instance & tool bindings (single source of truth).
instance = _create_default_instance()
mcp = instance.mcp
asgi_app = instance.asgi_app

whoami = instance.tools["whoami"]
ping = instance.tools["ping"]
send_message = instance.tools["send_message"]
read_inbox = instance.tools["read_inbox"]
read_inbox_ids = instance.tools["read_inbox_ids"]
read_inbox_status = instance.tools["read_inbox_status"]
read_broadcast_headers = instance.tools["read_broadcast_headers"]
read_broadcast_wake_ids = instance.tools["read_broadcast_wake_ids"]
get_message = instance.tools["get_message"]
ack_message = instance.tools["ack_message"]
complete_message = instance.tools["complete_message"]
read_changelog = instance.tools["read_changelog"]
list_agents = instance.tools["list_agents"]


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="agent-bus-mcp",
        description="Run the unified authenticated agent-bus MCP server over streamable HTTP.",
    )
    parser.add_argument(
        "--host",
        default=os.environ.get("AGENT_BUS_HOST", HOST),
        help="Bind host (default 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("AGENT_BUS_PORT", str(PORT))),
        help="Bind port (default 8765)",
    )
    parser.add_argument(
        "--db",
        type=Path,
        default=Path(os.environ.get("AGENT_BUS_DB", DB_PATH)),
        help="SQLite mailbox path",
    )
    parser.add_argument(
        "--auth-keys",
        type=Path,
        default=None,
        help="Path to protected auth_keys.json registry",
    )
    parser.add_argument(
        "--auth-mode",
        choices=("off", "shadow", "enforce"),
        default=None,
        help="Auth mode override (auto-enforces whenever active keys exist)",
    )
    parser.add_argument(
        "--log-dir",
        type=Path,
        default=None,
        help="Directory for sanitized rotating JSONL auth logs",
    )
    parser.add_argument(
        "--allow-insecure-override-until",
        default=None,
        help="ISO-8601 UTC deadline (<= 24h) allowing loopback off/shadow mode while active keys exist",
    )
    parser.add_argument(
        "--public-host",
        default=os.environ.get("AGENT_BUS_PUBLIC_HOST", "").strip() or None,
        help="Explicit public hostname (marks instance exposed and adds to DNS-rebinding allowlist)",
    )
    parser.add_argument(
        "--allowed-host",
        action="append",
        default=[],
        help="Additional allowed Host header entry (repeatable)",
    )
    parser.add_argument(
        "--allowed-origin",
        action="append",
        default=[],
        help="Additional allowed browser Origin header entry (repeatable; opt-in only)",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> None:
    """Run the unified authenticated agent-bus MCP server via uvicorn."""
    args = _parse_args(argv)
    eff_keys = _discover_auth_keys_path(
        db_path=args.db, explicit_auth_keys=args.auth_keys
    )
    _validate_runtime_posture(
        host=args.host,
        auth_keys_path=eff_keys,
        explicit_mode=args.auth_mode,
        insecure_override_until=args.allow_insecure_override_until,
        public_host=args.public_host,
        extra_hosts=args.allowed_host,
    )
    log_dir = args.log_dir
    if log_dir is None:
        env_log = os.environ.get("AGENT_BUS_LOG_DIR", "").strip()
        log_dir = Path(env_log) if env_log else (args.db.parent / "logs")

    srv_instance = build_server_instance(
        db_path=args.db,
        auth_keys_path=eff_keys,
        mode=args.auth_mode,
        log_dir=log_dir,
        host=args.host,
        port=args.port,
        extra_hosts=args.allowed_host,
        extra_origins=args.allowed_origin,
        public_host=args.public_host,
        insecure_override_until=args.allow_insecure_override_until,
    )
    config = uvicorn.Config(
        srv_instance.asgi_app,
        host=args.host,
        port=args.port,
        proxy_headers=False,
        server_header=False,
    )
    try:
        uvicorn.Server(config).run()
    finally:
        srv_instance.close()


if __name__ == "__main__":
    main()
