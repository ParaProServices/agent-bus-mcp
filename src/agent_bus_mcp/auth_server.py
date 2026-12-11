#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Stage-0 gated scratch-bus sender authentication & provenance engine.

Implements the staged-auth design (R4 + R4-1..R4-4/R4-6 folds) against an isolated scratch
SQLite database and key registry without modifying the live bus server or live
``bus.db``.

Key guarantees implemented and tested in Stage 0:
- Default-OFF mode (``AGENT_BUS_AUTH_MODE=off|shadow|enforce``, default ``off``).
- Starlette/ASGI ``BusAuthMiddleware`` + ``ContextVar`` (reset in ``finally``),
  never parsing JSON-RPC bodies at the HTTP layer.
- Direct synthesized ``GET /mcp`` -> ``406`` (no ``text/event-stream`` in
  ``Accept``) or ``401`` (SSE requested) in ``enforce`` mode without invoking
  the inner FastMCP app (BS-2 / T6).
- Hot-reloading ``AuthKeyStore`` over ``auth_keys.json`` (non-symlink, POSIX
  ``0600``, ``hmac.compare_digest`` SHA-256 secret check, dual-key overlap,
  expiry & revocation, dynamic service/minted seat derivation).
- Mode-independent canonicalized reserved-sender guard (NG-3 + R4-4): active in
  ALL modes including ``off``; NFKC + strip + casefold + Cf/Cc rejection across
  ``agent-bus-security``, ``system:*``, the 5 static unauthenticated-free
  service principals, and dynamically any active service key in ``auth_keys.json``.
- Shadow downgrade detection (R4-3): ``shadow_would_reject:downgrade_after_mint``
  + sanitized alarm whenever an unauthenticated call in ``shadow`` mode claims
  a seat carrying an active minted key in ``auth_keys.json``.
- Claims-only Stage 3 canary cohort (``enforce_seats``).
- Exact 11-tool authorization matrix (10 bus tools + additive ``whoami()``),
  preserving byte-exact ``read_inbox_ids`` / ``read_inbox_status`` wire shapes
  (BS-3), ``BEGIN IMMEDIATE`` SELECT-then-classify + ``rowcount`` race safety,
  write-once ``done=0`` preserving historical completed rows, audited
  ``reviewer`` role scope (T12), and ``agentbus_`` credential-shape refusal in
  both ``send_message`` and ``complete_message`` (BS-10).
- Body-free ``auth_audit`` table + sanitized rotating JSONL logs + rate-limited
  ``agent-bus-security`` bus alert (zero raw attacker ``claimed_agent`` or body).
"""

from __future__ import annotations

import contextlib
import contextvars
import hashlib
import hmac
import json
import logging
import logging.handlers
import math
import os
import re
import secrets
import sqlite3
import stat
import time
import unicodedata
import uuid
from collections.abc import AsyncIterator, Callable, Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import StrictInt

_LOGGER = logging.getLogger("bus_auth_server")

VALID_AUTH_MODES = frozenset({"off", "shadow", "enforce"})
def _broadcast_inboxes_from_env() -> frozenset[str]:
    raw = os.environ.get("AGENT_BUS_BROADCAST_INBOXES", "fleet-primary,fleet-secondary")
    names = {part.strip() for part in raw.split(",") if part.strip()}
    return frozenset(names or {"fleet-primary", "fleet-secondary"})


BROADCAST_INBOXES = _broadcast_inboxes_from_env()
WAKE_PAGE_MAX = 200
STALE_RECIPIENT_WARN_SECONDS = 86400
_SQLITE_INT_MIN, _SQLITE_INT_MAX = -(2**63), 2**63 - 1

KEY_ID_RE = re.compile(r"^[A-Za-z0-9_-]{4,24}$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
TOKEN_RE = re.compile(r"^agentbus_([A-Za-z0-9_-]{4,24})\.([A-Za-z0-9_-]{24,128})$")
CLIENT_INSTANCE_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
SEAT_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
AGENTBUS_TOKEN_SHAPE = re.compile(
    r"(?<![A-Za-z0-9])agentbus_[A-Za-z0-9_-]{4,24}\.[A-Za-z0-9_-]{24,128}(?![A-Za-z0-9])"
)
_DISALLOWED_NAME_CATEGORIES = frozenset({"Cf", "Cc", "Mn", "Me", "Mc"})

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
        for part in os.environ.get("AGENT_BUS_RESERVED_SENDERS", "").split(",")
        if part.strip()
    }
    return frozenset(defaults | extra)


STATIC_RESERVED_SENDERS = _reserved_senders_from_env()

ALL_SEAT_TOOLS = frozenset(
    {
        "whoami",
        "ping",
        "send_message",
        "read_inbox",
        "read_inbox_ids",
        "read_inbox_status",
        "read_broadcast_headers",
        "get_message",
        "ack_message",
        "complete_message",
        "read_changelog",
        "list_agents",
    }
)

# read_broadcast_headers joins the poller set. A key record carries its own copy
# of this list (mint_token), so a key minted earlier gains it only when the key store is
# updated; the tool itself refuses every agent outside BROADCAST_INBOXES.
POLLER_ALLOWED_TOOLS = frozenset(
    {"whoami", "read_inbox_ids", "read_inbox_status", "read_broadcast_headers"}
)


def is_scoped_service_tools(tools: frozenset[str]) -> bool:
    """Service keys need an explicit subset of tools and the identity check."""
    return "whoami" in tools and tools < ALL_SEAT_TOOLS


_AGENT_BUS_CREDENTIAL_SHAPE = None


def _load_upstream_credential_shape():
    """Reuse `_credential_shape` from sibling `server.py` without touching DB.

    Fails closed (raises RuntimeError) if the helper cannot be loaded, so
    credential-shape refusal never degrades silently to a no-op.
    """
    global _AGENT_BUS_CREDENTIAL_SHAPE
    if _AGENT_BUS_CREDENTIAL_SHAPE is not None:
        return _AGENT_BUS_CREDENTIAL_SHAPE
    server_path = Path(__file__).with_name("server.py")
    source = server_path.read_text(encoding="utf-8")
 # Compile only the regex/credential helper lines to avoid executing `_init_db()` on live DB.
    marker = "def _conn() -> sqlite3.Connection:"
    idx = source.find(marker)
    if idx == -1:
        raise RuntimeError(
            f"failed to locate {marker!r} in {server_path}; refusing to disable credential-shape guard"
        )
    ns: dict[str, Any] = {}
    exec(compile(source[:idx], str(server_path), "exec"), ns)  # noqa: S102 -- loading sibling repo helper
    fn = ns.get("_credential_shape")
    if not callable(fn):
        raise RuntimeError(
            f"failed to load callable _credential_shape from {server_path}; refusing to disable credential-shape guard"
        )
    _AGENT_BUS_CREDENTIAL_SHAPE = fn
    return _AGENT_BUS_CREDENTIAL_SHAPE


def credential_shape(value: str) -> str | None:
    """Detect credential-shaped strings including `agentbus_<kid>.<secret>` (BS-10)."""
    if not value:
        return None
    if AGENTBUS_TOKEN_SHAPE.search(value):
        return "agent_bus_token"
    return _load_upstream_credential_shape()(value)


def canonicalize_sender_name(raw: str) -> tuple[str, bool]:
    """Canonicalize sender name for reserved-principal matching (R4-4).

    Returns ``(canonical_form, has_disallowed_chars)`` where ``canonical_form``
    strips Unicode ``Cf``/``Cc``/``Mn``/``Me``/``Mc`` characters (both before
    and after NFKC normalization), applies NFKC normalization, strips
    leading/trailing whitespace, and casefolds.
    """
    nfkc_raw = unicodedata.normalize("NFKC", raw)
    has_disallowed = any(
        unicodedata.category(ch) in _DISALLOWED_NAME_CATEGORIES for ch in raw
    ) or any(unicodedata.category(ch) in _DISALLOWED_NAME_CATEGORIES for ch in nfkc_raw)
    cleaned = "".join(
        ch
        for ch in nfkc_raw
        if unicodedata.category(ch) not in _DISALLOWED_NAME_CATEGORIES
    )
    canon = unicodedata.normalize("NFKC", cleaned).strip().casefold()
    return canon, has_disallowed


def _is_forever_reserved(canon: str) -> bool:
    """Return True for server-internal principals that NO caller or key may claim."""
    return canon == "agent-bus-security" or canon.startswith("system:")


@dataclass(frozen=True)
class Principal:
    principal_id: str
    seat: str
    principal_kind: str  # "seat" | "service"
    client_class: (
        str  # "interactive" | "poller" | "wake-controller" | "cli" | "service"
    )
    machine: str
    key_id: str
    roles: frozenset[str] = field(default_factory=frozenset)
    allowed_tools: frozenset[str] = field(default_factory=lambda: ALL_SEAT_TOOLS)
    allowed_threads: frozenset[str] | None = None
    issued_at: float = 0.0
    expires_at: float | None = None
    revoked_at: float | None = None


@dataclass(frozen=True)
class _KeyRecord:
    principal: Principal
    secret_sha256: str


@dataclass(frozen=True)
class AuthContext:
    correlation_id: str
    auth_mode: str
    auth_status: str  # "ok" | "missing_token" | "malformed_token" | "unknown_token" | "wrong_secret" | "expired_token" | "revoked_token" | "non_canonical_seat"
    principal: Principal | None
    client_instance_header: str | None
    peer_ip: str | None
    http_method: str
    http_path: str

    @property
    def effective_client_instance_id(self) -> str | None:
        if self.client_instance_header:
            return self.client_instance_header
        if self.principal is not None:
            return f"{self.principal.client_class}:{self.principal.key_id}"
        return None


_AUTH_CTX: contextvars.ContextVar[AuthContext | None] = contextvars.ContextVar(
    "agent_bus_auth_ctx", default=None
)


def mint_token(
    *,
    seat: str,
    principal_kind: str = "seat",
    client_class: str = "interactive",
    machine: str = "fleet-primary",
    roles: Iterable[str] = (),
    allowed_tools: Iterable[str] | None = None,
    allowed_threads: Iterable[str] | None = None,
    key_id: str | None = None,
    issued_at: float | None = None,
    expires_at: float | None = None,
    revoked_at: float | None = None,
    sidecar_role: str | None = None,
) -> tuple[str, dict[str, Any], dict[str, str]]:
    """Mint a scratch bearer token, server key-store record, and client sidecar."""
    kid = key_id or f"k{secrets.token_hex(4)}"
    secret = secrets.token_urlsafe(32)
    raw_token = f"agentbus_{kid}.{secret}"
    secret_hash = hashlib.sha256(secret.encode("utf-8")).hexdigest()
    now = time.time() if issued_at is None else float(issued_at)
    if allowed_tools is None:
        tools = sorted(
            POLLER_ALLOWED_TOOLS
            if client_class in ("poller", "wake-controller")
            else ALL_SEAT_TOOLS
        )
    else:
        tools = sorted(set(allowed_tools))
    record: dict[str, Any] = {
        "key_id": kid,
        "secret_sha256": secret_hash,
        "principal_id": f"{principal_kind}:{seat}",
        "seat": seat,
        "principal_kind": principal_kind,
        "client_class": client_class,
        "machine": machine,
        "roles": sorted(set(roles)),
        "allowed_tools": tools,
        "allowed_threads": (
            sorted(set(allowed_threads)) if allowed_threads is not None else None
        ),
        "issued_at": now,
        "expires_at": expires_at,
        "revoked_at": revoked_at,
    }
    if sidecar_role is None:
        if principal_kind == "service":
            sidecar_role = "service"
        elif client_class in ("poller", "wake-controller"):
            sidecar_role = client_class
        else:
            sidecar_role = "seat"
    sidecar = {"seat": seat, "role": sidecar_role, "kid": kid}
    return raw_token, record, sidecar


class AuthRegistrySyncError(OSError):
    """Registry was replaced, but its directory could not be synced."""


def sync_auth_directory(path: Path) -> None:
    if os.name == "posix":
        fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def write_auth_keys_file(path: Path, records: Iterable[dict[str, Any]]) -> None:
    """Atomically write ``auth_keys.json`` with ``0600`` mode on POSIX (0700 if dir created)."""
    parent_existed = path.parent.exists()
    path.parent.mkdir(parents=True, exist_ok=True)
    if os.name != "nt" and not parent_existed:
        os.chmod(path.parent, 0o700)
    payload = (
        json.dumps({"version": 1, "keys": list(records)}, indent=2) + "\n"
    ).encode("utf-8")
    if len(payload) > 4 * 1024 * 1024:
        raise ValueError("key file exceeds 4 MiB limit")
    tmp = path.with_name(f".{path.name}.{os.getpid()}.{secrets.token_hex(4)}.tmp")
    if os.name != "nt":
        flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
        if hasattr(os, "O_NOFOLLOW"):
            flags |= os.O_NOFOLLOW
        fd = os.open(str(tmp), flags, 0o600)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(payload)
                f.flush()
                os.fsync(f.fileno())
            os.chmod(tmp, 0o600)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
    else:
        tmp.write_bytes(payload)
    try:
        os.replace(tmp, path)
    except OSError:
        tmp.unlink(missing_ok=True)
        raise
    try:
        sync_auth_directory(path.parent)
    except OSError as exc:
        raise AuthRegistrySyncError(
            "registry replaced but directory sync failed"
        ) from exc


class AuthKeyStore:
    """Hot-reloading hash registry over ``auth_keys.json`` (never plaintext secrets)."""

    def __init__(
        self,
        keys_path: Path | None,
        *,
        allowed_seats: Iterable[str] | None = None,
        check_perms: bool = True,
        on_reload_error: Callable[[str], None] | None = None,
    ) -> None:
        self._path = Path(keys_path) if keys_path is not None else None
        self._allowed_seats = (
            frozenset(allowed_seats) if allowed_seats is not None else None
        )
        self._check_perms = check_perms
        self._on_reload_error = on_reload_error
        self._stamp: tuple[int, int, int, int, int] | None = None
        self._records: dict[str, _KeyRecord] = {}
        self._reserved_service_seats: frozenset[str] = frozenset()
        self.last_reload_error: str | None = None
        if self._path is not None:
            self.reload()

    def _check_path_and_parent_security(self, path: Path) -> os.stat_result:
        if ".." in path.parts:
            raise PermissionError(f"refusing key path with '..' traversal: {path}")
        if os.path.islink(path):
            raise PermissionError(f"refusing symlink key file: {path}")
        parent = path.parent
        if os.path.islink(parent):
            raise PermissionError(f"refusing symlink key parent directory: {parent}")
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError(f"key file is not a regular file: {path}")
        if self._check_perms and os.name != "nt":
            if st.st_mode & 0o077:
                raise PermissionError(
                    f"key file {path} mode {oct(stat.S_IMODE(st.st_mode))} permits group/other access"
                )
            if hasattr(os, "getuid") and st.st_uid != os.getuid():
                raise PermissionError(
                    f"key file {path} owner uid={st.st_uid} != current uid={os.getuid()}"
                )
            parent_st = os.lstat(parent)
            if not stat.S_ISDIR(parent_st.st_mode):
                raise PermissionError(f"key parent is not a directory: {parent}")
            if parent_st.st_mode & 0o077:
                raise PermissionError(
                    f"key directory {parent} mode {oct(stat.S_IMODE(parent_st.st_mode))} permits group/other access"
                )
        return st

    def _read_key_bytes_safely(self, path: Path) -> tuple[bytes, os.stat_result]:
        self._check_path_and_parent_security(path)
        if os.name != "nt":
            flags = os.O_RDONLY
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            fd = os.open(str(path), flags)
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise PermissionError(f"key file is not a regular file: {path}")
                if self._check_perms:
                    if st.st_mode & 0o077:
                        raise PermissionError(
                            f"key file {path} mode {oct(stat.S_IMODE(st.st_mode))} permits group/other access"
                        )
                    if hasattr(os, "getuid") and st.st_uid != os.getuid():
                        raise PermissionError(
                            f"key file {path} owner uid={st.st_uid} != current uid={os.getuid()}"
                        )
                chunks: list[bytes] = []
                total = 0
                while True:
                    chunk = os.read(fd, 65536)
                    if not isinstance(chunk, bytes):
                        raise TypeError(
                            f"os.read returned non-bytes: {type(chunk).__name__}"
                        )
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > 4 * 1024 * 1024:
                        raise ValueError(f"key file exceeds 4 MiB limit: {path}")
                    chunks.append(chunk)
                return b"".join(chunks), st
            finally:
                os.close(fd)
        st = self._check_path_and_parent_security(path)
        data = path.read_bytes()
        if len(data) > 4 * 1024 * 1024:
            raise ValueError(f"key file exceeds 4 MiB limit: {path}")
        return data, st

    def reload(self) -> None:
        if self._path is None:
            self._records = {}
            self._stamp = None
            self.last_reload_error = None
            return
        self._load_file(self._path)

    @classmethod
    def read_records(cls, path: Path) -> list[dict[str, Any]]:
        """Read and validate a protected registry snapshot for the admin CLI."""
        return cls(None)._load_file(path)

    def _load_file(self, path: Path) -> list[dict[str, Any]]:
        raw_bytes, st = self._read_key_bytes_safely(path)
        try:
            raw = json.loads(raw_bytes.decode("utf-8"))
        except RecursionError:
            raise ValueError("auth_keys.json nesting limit exceeded") from None
        if not isinstance(raw, dict):
            raise ValueError("auth_keys.json root must be a JSON object")
        entries = raw.get("keys")
        if not isinstance(entries, list):
            raise ValueError("auth_keys.json 'keys' must be a list")
        loaded: dict[str, _KeyRecord] = {}
        service_seats: set[str] = set()
        for item in entries:
            if not isinstance(item, dict):
                raise ValueError("auth_keys.json key entry must be an object")
            kid = str(item["key_id"])
            if not KEY_ID_RE.fullmatch(kid):
                raise ValueError(f"invalid key_id syntax in auth_keys.json: {kid!r}")
            if kid in loaded:
                raise ValueError(f"duplicate key_id in auth_keys.json: {kid!r}")
            secret_hash = str(item["secret_sha256"]).lower()
            if not SHA256_HEX_RE.fullmatch(secret_hash):
                raise ValueError(
                    f"invalid secret_sha256 for key_id={kid!r}: expected 64 hex chars"
                )
            seat = str(item["seat"])
            principal_id = str(item["principal_id"])
            seat_canon, seat_disallowed = canonicalize_sender_name(seat)
            if (
                seat_disallowed
                or _is_forever_reserved(seat_canon)
                or principal_id.strip().casefold().startswith("system:")
            ):
                raise ValueError(
                    f"refusing reserved server-internal principal in auth_keys.json: key_id={kid!r}"
                )
            principal_kind = str(item.get("principal_kind", "seat"))
            client_class = str(item.get("client_class", "interactive"))
            tools = item.get("allowed_tools") or []
            if (principal_kind == "service") != (client_class == "service"):
                raise ValueError(
                    "auth_keys.json has inconsistent principal kind and client class"
                )
            if principal_kind == "service":
                if (
                    not isinstance(tools, list)
                    or not all(isinstance(tool, str) for tool in tools)
                    or not is_scoped_service_tools(frozenset(tools))
                ):
                    raise ValueError(
                        "auth_keys.json service keys must have a scoped tool list"
                    )
                service_seats.add(seat_canon)
            try:
                issued_at = float(item.get("issued_at", 0.0))
                expires_at = (
                    float(item["expires_at"])
                    if item.get("expires_at") is not None
                    else None
                )
                revoked_at = (
                    float(item["revoked_at"])
                    if item.get("revoked_at") is not None
                    else None
                )
            except OverflowError:
                raise ValueError(
                    "auth_keys.json key timestamps must be finite"
                ) from None
            if any(
                timestamp is not None and not math.isfinite(timestamp)
                for timestamp in (issued_at, expires_at, revoked_at)
            ):
                raise ValueError("auth_keys.json key timestamps must be finite")
            principal = Principal(
                principal_id=principal_id,
                seat=seat,
                principal_kind=principal_kind,
                client_class=client_class,
                machine=str(item.get("machine", "fleet-primary")),
                key_id=kid,
                roles=frozenset(item.get("roles") or ()),
                allowed_tools=frozenset(tools),
                allowed_threads=(
                    frozenset(item["allowed_threads"])
                    if item.get("allowed_threads") is not None
                    else None
                ),
                issued_at=issued_at,
                expires_at=expires_at,
                revoked_at=revoked_at,
            )
            loaded[kid] = _KeyRecord(
                principal=principal,
                secret_sha256=secret_hash,
            )
        self._records = loaded
        self._reserved_service_seats |= service_seats
        self._stamp = (
            st.st_ino,
            st.st_mtime_ns,
            st.st_ctime_ns,
            st.st_size,
            st.st_mode,
        )
        self.last_reload_error = None
        return entries

    def maybe_reload(self) -> None:
        """Hot-reload changed key file, retaining last-known-good keyset on corrupt edit."""
        if self._path is None:
            return
        try:
            st = self._check_path_and_parent_security(self._path)
            stamp = (st.st_ino, st.st_mtime_ns, st.st_ctime_ns, st.st_size, st.st_mode)
            if stamp != self._stamp or self.last_reload_error is not None:
                self.reload()
        except (PermissionError, ValueError, KeyError, TypeError, OSError) as exc:
            if isinstance(exc, FileNotFoundError):
 # Loss of the configured registry revokes availability of its keys.
 # Reservations remain in effect independently.
                self._records = {}
                self._stamp = None
            error_type = type(exc).__name__
            if error_type == self.last_reload_error:
                return
            self.last_reload_error = error_type
            _LOGGER.error("auth_keys hot-reload failed (%s)", error_type)
            if self._on_reload_error is not None:
                self._on_reload_error(error_type)

    def _is_active(self, rec: _KeyRecord, now: float) -> bool:
        p = rec.principal
        if p.revoked_at is not None and p.revoked_at <= now:
            return False
        if p.expires_at is not None and p.expires_at <= now:
            return False
        return True

    def reserved_service_seats(self) -> frozenset[str]:
        self.maybe_reload()
        return self._reserved_service_seats

    def active_minted_seats(self, now: float | None = None) -> frozenset[str]:
        self.maybe_reload()
        ts = time.time() if now is None else now
        return frozenset(
            rec.principal.seat
            for rec in self._records.values()
            if self._is_active(rec, ts)
        )

    def known_canonical_names(self) -> frozenset[str]:
        self.maybe_reload()
        names = set(STATIC_RESERVED_SENDERS) | set(BROADCAST_INBOXES)
        names.update(self._reserved_service_seats)
        names.add("agent-bus-idle-watchdog")
        for rec in self._records.values():
            names.add(rec.principal.seat)
        if self._allowed_seats is not None:
            names |= self._allowed_seats
        return frozenset(names)

    def verify_bearer(
        self, auth_header: str | None, *, now: float | None = None
    ) -> tuple[Principal | None, str]:
        self.maybe_reload()
        if not auth_header:
            return None, "missing_token"
        parts = auth_header.strip().split(" ", 1)
        if len(parts) != 2 or parts[0].lower() != "bearer":
            return None, "malformed_token"
        token = parts[1].strip()
        m = TOKEN_RE.fullmatch(token)
        if not m:
            return None, "malformed_token"
        kid, secret = m.group(1), m.group(2)
        rec = self._records.get(kid)
        if rec is None:
            return None, "unknown_token"
        presented_hash = hashlib.sha256(secret.encode("utf-8")).hexdigest()
        if not hmac.compare_digest(presented_hash, rec.secret_sha256):
            return None, "wrong_secret"
        ts = time.time() if now is None else now
        p = rec.principal
        if p.revoked_at is not None and p.revoked_at <= ts:
            return None, "revoked_token"
        if p.expires_at is not None and p.expires_at <= ts:
            return None, "expired_token"
        if not SEAT_NAME_RE.fullmatch(p.seat):
            return None, "non_canonical_seat"
        if (
            self._allowed_seats is not None
            and p.principal_kind == "seat"
            and p.seat not in self._allowed_seats
        ):
            return None, "non_canonical_seat"
        return p, "ok"


class _Mode0600RotatingFileHandler(logging.handlers.RotatingFileHandler):
    """RotatingFileHandler enforcing POSIX 0600 on initial open and every rollover."""

    def _open(self):  # type: ignore[override]
        if os.name != "nt":
            flags = os.O_WRONLY | os.O_CREAT | os.O_APPEND
            if hasattr(os, "O_NOFOLLOW"):
                flags |= os.O_NOFOLLOW
            fd = os.open(self.baseFilename, flags, 0o600)
            try:
                os.chmod(self.baseFilename, 0o600)
            except OSError:
                pass
            return os.fdopen(fd, self.mode, encoding=self.encoding, errors=self.errors)
        return super()._open()


class _SanitizedAuditLogger:
    """Body-free rotating JSONL request & alarm logger + rate-limited bus alert."""

    _MAX_ALERT_KEYS = 4096

    def __init__(
        self,
        log_dir: Path | None,
        *,
        alarm_window_seconds: float = 60.0,
    ) -> None:
        self._alarm_window = alarm_window_seconds
 # Key strictly on (auth_result, authenticated_principal, claimed_canonical) —
 # NEVER on claimed_sha_prefix, so random non-canonical strings cannot evade rate limiting.
        self._last_bus_alert: dict[tuple[str, str | None, str | None], float] = {}
        self._repeat_counts: dict[tuple[str, str | None, str | None], int] = {}
        self._req_logger: logging.Logger | None = None
        self._alarm_logger: logging.Logger | None = None
        self._logger_handlers: list[tuple[logging.Logger, logging.Handler]] = []
        self.request_log_path: Path | None = None
        self.alarm_log_path: Path | None = None
        if log_dir is not None:
            log_dir.mkdir(parents=True, exist_ok=True)
            if os.name != "nt":
                try:
                    os.chmod(log_dir, 0o700)
                except OSError:
                    pass
            self.request_log_path = log_dir / "auth-requests.jsonl"
            self.alarm_log_path = log_dir / "auth-alarms.jsonl"
            uid = secrets.token_hex(6)
            self._req_logger = self._make_jsonl_logger(
                f"bus_auth_req_{uid}", self.request_log_path, 20 * 1024 * 1024, 10
            )
            self._alarm_logger = self._make_jsonl_logger(
                f"bus_auth_alarm_{uid}", self.alarm_log_path, 5 * 1024 * 1024, 10
            )

    def _make_jsonl_logger(
        self, name: str, path: Path, max_bytes: int, backup_count: int
    ) -> logging.Logger:
        logger = logging.getLogger(name)
        logger.setLevel(logging.INFO)
        logger.propagate = False
        handler = _Mode0600RotatingFileHandler(
            path, maxBytes=max_bytes, backupCount=backup_count, encoding="utf-8"
        )
        handler.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(handler)
        self._logger_handlers.append((logger, handler))
        if os.name != "nt" and path.exists():
            os.chmod(path, 0o600)
        return logger

    def close(self) -> None:
        for logger, h in self._logger_handlers:
            try:
                logger.removeHandler(h)
                h.flush()
                h.close()
            except OSError:
                pass
        self._logger_handlers.clear()

    def log_request(self, record: dict[str, Any]) -> None:
        if self._req_logger is not None:
            self._req_logger.info(json.dumps(record, sort_keys=True))

    def log_alarm(self, record: dict[str, Any]) -> None:
        if self._alarm_logger is not None:
            self._alarm_logger.critical(json.dumps(record, sort_keys=True))

    def _evict_if_full(self, now: float) -> None:
        if len(self._last_bus_alert) < self._MAX_ALERT_KEYS:
            return
        expired = [
            k
            for k, ts in self._last_bus_alert.items()
            if (now - ts) >= self._alarm_window
        ]
        for k in expired:
            self._last_bus_alert.pop(k, None)
            self._repeat_counts.pop(k, None)
        if len(self._last_bus_alert) >= self._MAX_ALERT_KEYS:
            oldest = sorted(self._last_bus_alert.items(), key=lambda kv: kv[1])
            drop_n = max(1, len(self._last_bus_alert) - self._MAX_ALERT_KEYS + 1)
            for k, _ in oldest[:drop_n]:
                self._last_bus_alert.pop(k, None)
                self._repeat_counts.pop(k, None)

    def should_emit_bus_alert(
        self,
        *,
        auth_result: str,
        authenticated_principal: str | None,
        claimed_canonical: str | None,
        now: float,
    ) -> tuple[bool, int]:
        key = (auth_result, authenticated_principal, claimed_canonical)
        if key not in self._last_bus_alert:
            self._evict_if_full(now)
        count = self._repeat_counts.get(key, 0) + 1
        self._repeat_counts[key] = count
        last = self._last_bus_alert.get(key)
        if last is None or (now - last) >= self._alarm_window:
            self._last_bus_alert[key] = now
            self._repeat_counts[key] = 0
            return True, count
        return False, count


class BusAuthMiddleware:
    """HTTP-transport ASGI auth wrapper around ``FastMCP.streamable_http_app()``.

    Never parses JSON-RPC bodies. Binds ``AuthContext`` in ``ContextVar`` and
    resets it in ``finally``. In ``enforce`` mode, synthesizes ``GET /mcp`` ->
    ``406`` (only for unauthenticated ``missing_token`` non-SSE probes) or
    ``401`` without invoking the inner app.
    """

    def __init__(self, inner_app: Any, instance: AuthenticatedBusInstance) -> None:
        self.inner_app = inner_app
        self.instance = instance
        self.inner_call_count = 0

    async def _send_json(
        self, send: Any, status_code: int, payload: dict[str, Any]
    ) -> None:
        body = json.dumps(payload).encode("utf-8")
        await send(
            {
                "type": "http.response.start",
                "status": status_code,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(body)).encode("ascii")),
                ],
            }
        )
        await send({"type": "http.response.body", "body": body})

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.inner_app(scope, receive, send)
            return

        header_lists: dict[str, list[str]] = {}
        for raw_k, raw_v in scope.get("headers", ()):
            k = raw_k.decode("latin-1").lower()
            v = raw_v.decode("latin-1")
            header_lists.setdefault(k, []).append(v)

        method = str(scope.get("method", "GET")).upper()
        path = str(scope.get("path", ""))
        client = scope.get("client")
        peer_ip = str(client[0]) if client and len(client) >= 1 else None
        inst_vals = header_lists.get("x-bus-client-instance", [])
        raw_inst = inst_vals[0].strip() if len(inst_vals) == 1 else ""
        client_inst = (
            raw_inst if raw_inst and CLIENT_INSTANCE_RE.fullmatch(raw_inst) else None
        )
        correlation_id = str(uuid.uuid4())
        mode = self.instance.mode

        auth_vals = header_lists.get("authorization", [])
        if len(auth_vals) > 1:
            principal, auth_status = None, "malformed_token"
        else:
            principal, auth_status = self.instance.key_store.verify_bearer(
                auth_vals[0] if auth_vals else None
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
            if (
                method == "GET"
                and path.rstrip("/") == "/mcp"
                and auth_status == "missing_token"
                and "text/event-stream" not in accept
            ):
 # BS-2 / T6: direct synthesized 406 ONLY for unauthenticated non-SSE liveness probes.
                self.instance.record_audit(
                    ctx=ctx,
                    tool="<http_probe>",
                    claimed_agent=None,
                    target_message_id=None,
                    auth_result="probe_406",
                    alarm=False,
                )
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

            self.instance.record_audit(
                ctx=ctx,
                tool="<http>",
                claimed_agent=None,
                target_message_id=None,
                auth_result=auth_status,
                alarm=auth_status in ("unknown_token", "revoked_token", "wrong_secret"),
            )
 # Collapse unknown_token / wrong_secret on wire JSON to prevent key-ID oracle;
 # full granular auth_status is preserved in auth_audit and sanitized JSONL logs.
            wire_reason = (
                "invalid_token"
                if auth_status in ("unknown_token", "wrong_secret")
                else auth_status
            )
            await self._send_json(
                send,
                401,
                {"ok": False, "error": "unauthorized", "reason": wire_reason},
            )
            return

        token = _AUTH_CTX.set(ctx)
        try:
            self.inner_call_count += 1
            await self.inner_app(scope, receive, send)
        finally:
            _AUTH_CTX.reset(token)


class AuthenticatedBusInstance:
    """Self-contained scratch authenticated agent-bus instance (never touches live DB)."""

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
        alarm_window_seconds: float = 60.0,
    ) -> None:
        resolved_mode = (
            (os.environ.get("AGENT_BUS_AUTH_MODE", "off") if mode is None else mode)
            .strip()
            .lower()
        )
        if resolved_mode not in VALID_AUTH_MODES:
            raise ValueError(
                f"invalid AGENT_BUS_AUTH_MODE={resolved_mode!r}; expected one of {sorted(VALID_AUTH_MODES)}"
            )
        self.db_path = Path(db_path)
        self.mode = resolved_mode
        self.enforce_seats = frozenset(s.strip() for s in enforce_seats if s.strip())
        self.key_store = AuthKeyStore(
            auth_keys_path,
            allowed_seats=allowed_seats,
            check_perms=check_key_file_perms,
            on_reload_error=self._log_key_reload_failure,
        )
        self.mcp = self._build_mcp()
        if self.mcp.settings.stateless_http is not True:
            raise RuntimeError(
                "agent bus requires stateless HTTP for per-request authentication"
            )
        self.audit_logger = _SanitizedAuditLogger(
            log_dir, alarm_window_seconds=alarm_window_seconds
        )
        self._init_db()
        self.inner_app = self.mcp.streamable_http_app()
        self.middleware = BusAuthMiddleware(self.inner_app, self)
        self.asgi_app = self.middleware

    @contextlib.asynccontextmanager
    async def lifespan(self) -> AsyncIterator[None]:
        async with self.mcp.session_manager.run():
            yield

    def close(self) -> None:
        self.audit_logger.close()

    def _log_key_reload_failure(self, error_type: str) -> None:
        self.audit_logger.log_alarm(
            {
                "event": "auth_key_reload_failed",
                "error_type": error_type,
                "ts": time.time(),
            }
        )

    @contextlib.contextmanager
    def _conn(self) -> Iterator[sqlite3.Connection]:
        c = sqlite3.connect(str(self.db_path), timeout=30, isolation_level=None)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("PRAGMA busy_timeout=30000")
        try:
            yield c
        except BaseException:
            if c.in_transaction:
                c.execute("ROLLBACK")
            raise
        finally:
            c.close()

    def _init_db(self) -> None:
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with self._conn() as c:
            c.execute("BEGIN")
            c.execute(
                """
                CREATE TABLE IF NOT EXISTS messages (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts          REAL    NOT NULL,
                    from_agent  TEXT    NOT NULL,
                    to_agent    TEXT    NOT NULL,
                    subject     TEXT    NOT NULL DEFAULT '',
                    body        TEXT    NOT NULL DEFAULT '',
                    thread      TEXT,
                    acked       INTEGER NOT NULL DEFAULT 0,
                    acked_ts    REAL,
                    done        INTEGER NOT NULL DEFAULT 0,
                    done_ts     REAL,
                    done_by     TEXT,
                    result      TEXT
                )
                """
            )
            existing = {
                r["name"] for r in c.execute("PRAGMA table_info(messages)").fetchall()
            }
            for col, ddl in (
                (
                    "done",
                    "ALTER TABLE messages ADD COLUMN done INTEGER NOT NULL DEFAULT 0",
                ),
                ("done_ts", "ALTER TABLE messages ADD COLUMN done_ts REAL"),
                ("done_by", "ALTER TABLE messages ADD COLUMN done_by TEXT"),
                ("result", "ALTER TABLE messages ADD COLUMN result TEXT"),
                (
                    "authenticated_from_principal",
                    "ALTER TABLE messages ADD COLUMN authenticated_from_principal TEXT",
                ),
                ("auth_key_id", "ALTER TABLE messages ADD COLUMN auth_key_id TEXT"),
                (
                    "client_instance_id",
                    "ALTER TABLE messages ADD COLUMN client_instance_id TEXT",
                ),
                (
                    "correlation_id",
                    "ALTER TABLE messages ADD COLUMN correlation_id TEXT",
                ),
                ("auth_mode", "ALTER TABLE messages ADD COLUMN auth_mode TEXT"),
                (
                    "done_auth_principal",
                    "ALTER TABLE messages ADD COLUMN done_auth_principal TEXT",
                ),
                (
                    "done_auth_key_id",
                    "ALTER TABLE messages ADD COLUMN done_auth_key_id TEXT",
                ),
                (
                    "done_correlation_id",
                    "ALTER TABLE messages ADD COLUMN done_correlation_id TEXT",
                ),
                (
                    "done_client_instance_id",
                    "ALTER TABLE messages ADD COLUMN done_client_instance_id TEXT",
                ),
                (
                    "acked_by_principal",
                    "ALTER TABLE messages ADD COLUMN acked_by_principal TEXT",
                ),
                (
                    "acked_correlation_id",
                    "ALTER TABLE messages ADD COLUMN acked_correlation_id TEXT",
                ),
                (
                    "acked_client_instance_id",
                    "ALTER TABLE messages ADD COLUMN acked_client_instance_id TEXT",
                ),
            ):
                if col not in existing:
                    c.execute(ddl)
            c.execute(
                "CREATE INDEX IF NOT EXISTS idx_msg_to_unacked ON messages(to_agent, acked)"
            )
            c.execute(
                "CREATE INDEX IF NOT EXISTS idx_msg_done ON messages(done, done_ts)"
            )
            c.execute(
                """
                CREATE TABLE IF NOT EXISTS presence (
                    agent     TEXT PRIMARY KEY,
                    last_seen REAL NOT NULL,
                    note      TEXT
                )
                """
            )
            c.execute(
                """
                CREATE TABLE IF NOT EXISTS poller_presence (
                    agent     TEXT PRIMARY KEY,
                    last_seen REAL NOT NULL
                )
                """
            )
            c.execute(
                """
                CREATE TABLE IF NOT EXISTS auth_audit (
                    id                          INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at                  REAL NOT NULL,
                    correlation_id              TEXT NOT NULL,
                    auth_mode                   TEXT NOT NULL,
                    tool                        TEXT NOT NULL,
                    http_method                 TEXT NOT NULL,
                    peer_ip                     TEXT,
                    authenticated_principal     TEXT,
                    auth_key_id                 TEXT,
                    client_instance_id          TEXT,
                    claimed_agent_canonical     TEXT,
                    claimed_agent_sha256_prefix TEXT,
                    target_message_id           INTEGER,
                    auth_result                 TEXT NOT NULL
                )
                """
            )
            c.execute(
                "CREATE INDEX IF NOT EXISTS idx_auth_audit_created ON auth_audit(created_at)"
            )
            c.execute(
                "CREATE INDEX IF NOT EXISTS idx_auth_audit_result ON auth_audit(auth_result)"
            )
            c.execute("COMMIT")

    def _current_ctx(self) -> AuthContext:
        ctx = _AUTH_CTX.get()
        if ctx is not None:
            return ctx
        return AuthContext(
            correlation_id=str(uuid.uuid4()),
            auth_mode=self.mode,
            auth_status="missing_token",
            principal=None,
            client_instance_header=None,
            peer_ip=None,
            http_method="DIRECT",
            http_path="/mcp",
        )

    def _sanitize_claimed_agent(
        self, claimed_agent: str | None
    ) -> tuple[str | None, str | None]:
        if claimed_agent is None or claimed_agent == "":
            return None, None
        known = self.key_store.known_canonical_names()
        if claimed_agent in known:
            return claimed_agent, None
        digest = hashlib.sha256(claimed_agent.encode("utf-8")).hexdigest()[:12]
        return "<non-canonical>", digest

    def record_audit(
        self,
        *,
        ctx: AuthContext,
        tool: str,
        claimed_agent: str | None,
        target_message_id: int | None,
        auth_result: str,
        alarm: bool = False,
    ) -> None:
        now = time.time()
        claimed_canon, claimed_sha = self._sanitize_claimed_agent(claimed_agent)
        auth_principal = (
            ctx.principal.principal_id if ctx.principal is not None else None
        )
        auth_kid = ctx.principal.key_id if ctx.principal is not None else None
        client_inst = ctx.effective_client_instance_id
        with self._conn() as c:
            c.execute("BEGIN IMMEDIATE")
            c.execute(
                """
                INSERT INTO auth_audit(
                    created_at, correlation_id, auth_mode, tool, http_method, peer_ip,
                    authenticated_principal, auth_key_id, client_instance_id,
                    claimed_agent_canonical, claimed_agent_sha256_prefix,
                    target_message_id, auth_result
                ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
                """,
                (
                    now,
                    ctx.correlation_id,
                    ctx.auth_mode,
                    tool,
                    ctx.http_method,
                    ctx.peer_ip,
                    auth_principal,
                    auth_kid,
                    client_inst,
                    claimed_canon,
                    claimed_sha,
                    target_message_id,
                    auth_result,
                ),
            )
            c.execute("COMMIT")

        log_row = {
            "ts": now,
            "correlation_id": ctx.correlation_id,
            "auth_mode": ctx.auth_mode,
            "tool": tool,
            "http_method": ctx.http_method,
            "peer_ip": ctx.peer_ip,
            "authenticated_principal": auth_principal,
            "auth_key_id": auth_kid,
            "client_instance_id": client_inst,
            "claimed_agent_canonical": claimed_canon,
            "claimed_agent_sha256_prefix": claimed_sha,
            "target_message_id": target_message_id,
            "auth_result": auth_result,
        }
        self.audit_logger.log_request(log_row)
        if alarm:
            self.audit_logger.log_alarm(log_row)
            emit, repeat_count = self.audit_logger.should_emit_bus_alert(
                auth_result=auth_result,
                authenticated_principal=auth_principal,
                claimed_canonical=claimed_canon,
                now=now,
            )
            if emit:
                alert_body = json.dumps(
                    {
                        "auth_result": auth_result,
                        "correlation_id": ctx.correlation_id,
                        "auth_key_id": auth_kid,
                        "authenticated_principal": auth_principal,
                        "claimed_agent_canonical": claimed_canon,
                        "claimed_agent_sha256_prefix": claimed_sha,
                        "repeat_count": repeat_count,
                    },
                    sort_keys=True,
                )
                with self._conn() as c:
                    c.execute("BEGIN IMMEDIATE")
                    for recip in tuple(r.strip() for r in os.environ.get("AGENT_BUS_SECURITY_ALERT_RECIPIENTS", "orchestrator").split(",") if r.strip()):
                        c.execute(
                            """
                            INSERT INTO messages(
                                ts, from_agent, to_agent, subject, body, thread,
                                authenticated_from_principal, auth_key_id,
                                client_instance_id, correlation_id, auth_mode
                            ) VALUES(?,?,?,?,?,?,?,?,?,?,?)
                            """,
                            (
                                now,
                                "agent-bus-security",
                                recip,
                                f"[security-alert] {auth_result}",
                                alert_body,
                                "security-alerts",
                                "system:agent-bus-security",
                                "system",
                                "agent-bus-security:server",
                                ctx.correlation_id,
                                ctx.auth_mode,
                            ),
                        )
                    c.execute("COMMIT")

    def _reserved_senders(self) -> frozenset[str]:
        return STATIC_RESERVED_SENDERS | self.key_store.reserved_service_seats()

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
        if self.mode == "enforce":
            return True
        if self.mode == "shadow" and self.enforce_seats:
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
        if self.mode != "shadow" or ctx.principal is not None:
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

    def _authorize_tool_and_seat(
        self,
        ctx: AuthContext,
        *,
        tool: str,
        claimed_agent: str,
        allow_machine_broadcast: bool = False,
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

        if p is None:
            if enforced:
                self.record_audit(
                    ctx=ctx,
                    tool=tool,
                    claimed_agent=raw_claimed or None,
                    target_message_id=target_message_id,
                    auth_result=ctx.auth_status,
                    alarm=ctx.auth_status
                    in ("unknown_token", "revoked_token", "wrong_secret"),
                )
                return None, {"ok": False, "error": "unauthorized"}, True
            if self.mode == "shadow":
                self._check_shadow_downgrade(
                    ctx, tool, raw_claimed or None, target_message_id
                )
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
            allow_machine_broadcast and raw_claimed == p.machine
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

    def _touch(self, agent: str | None, note: str | None = None) -> None:
        if not agent:
            return
        with self._conn() as c:
            c.execute("BEGIN IMMEDIATE")
            c.execute(
                "INSERT INTO presence(agent,last_seen,note) VALUES(?,?,?) "
                "ON CONFLICT(agent) DO UPDATE SET last_seen=excluded.last_seen, "
                "note=COALESCE(excluded.note, presence.note)",
                (agent, time.time(), note),
            )
            c.execute("COMMIT")

    def _touch_poller(self, agent: str) -> None:
        with self._conn() as c:
            c.execute("BEGIN IMMEDIATE")
            c.execute(
                "INSERT INTO poller_presence(agent,last_seen) VALUES(?,?) "
                "ON CONFLICT(agent) DO UPDATE SET last_seen=excluded.last_seen",
                (agent, time.time()),
            )
            c.execute("COMMIT")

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
        mcp = FastMCP(
            "agent-bus",
            stateless_http=True,
            json_response=True,
            transport_security=TransportSecuritySettings(
                enable_dns_rebinding_protection=True,
                allowed_hosts=[
                    "127.0.0.1:*",
                    "localhost:*",
                    "[::1]:*",
                    "127.0.0.1",
                    "localhost",
                    "[::1]",
                ],
                allowed_origins=[
                    "http://127.0.0.1:*",
                    "http://localhost:*",
                    "http://[::1]:*",
                ],
            ),
        )

        @mcp.tool()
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
                "role": p.client_class,
                "key_id": p.key_id,
                "auth_mode": inst.mode,
            }

        @mcp.tool()
        def ping(agent: str = "") -> dict[str, Any]:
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
            if ctx.principal is not None and not already_audited:
                inst.record_audit(
                    ctx=ctx,
                    tool="ping",
                    claimed_agent=eff,
                    target_message_id=None,
                    auth_result="ok",
                    alarm=False,
                )
            inst._touch(eff or None)
            return {"ok": True, "service": "agent-bus", "ts": time.time()}

        @mcp.tool()
        def send_message(
            to_agent: str,
            subject: str,
            body: str,
            from_agent: str = "",
            thread: str = "",
        ) -> dict[str, Any]:
            ctx = inst._current_ctx()
 # Mode-independent canonicalized reserved-sender guard (NG-3 + R4-4).
            reserved_err = inst._check_reserved_sender(
                ctx, from_agent, tool="send_message"
            )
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
            eff_reserved_err = inst._check_reserved_sender(
                ctx, eff_from, tool="send_message"
            )
            if eff_reserved_err is not None:
                return eff_reserved_err

            for value in (subject or "", body or ""):
                kind = credential_shape(value)
                if kind is not None:
                    return {
                        "ok": False,
                        "error": f"credential-shaped value refused ({kind})",
                    }

            p = ctx.principal
            auth_principal = p.principal_id if p is not None else None
            auth_kid = p.key_id if p is not None else None
            client_inst = (
                ctx.effective_client_instance_id
                if p is not None
                else ctx.client_instance_header
            )
            corr_id = ctx.correlation_id

            inst._touch(eff_from or None)
            with inst._conn() as c:
                c.execute("BEGIN IMMEDIATE")
                recipient = c.execute(
                    "SELECT last_seen FROM presence WHERE agent=?", (to_agent,)
                ).fetchone()
                cur = c.execute(
                    """
                    INSERT INTO messages(
                        ts, from_agent, to_agent, subject, body, thread,
                        authenticated_from_principal, auth_key_id,
                        client_instance_id, correlation_id, auth_mode
                    ) VALUES(?,?,?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        time.time(),
                        eff_from,
                        to_agent,
                        subject or "",
                        body or "",
                        thread or None,
                        auth_principal,
                        auth_kid,
                        client_inst,
                        corr_id,
                        ctx.auth_mode,
                    ),
                )
                mid = cur.lastrowid
                c.execute("COMMIT")

            if p is not None and not already_audited:
                inst.record_audit(
                    ctx=ctx,
                    tool="send_message",
                    claimed_agent=eff_from,
                    target_message_id=mid,
                    auth_result="ok",
                    alarm=False,
                )

            result: dict[str, Any] = {"ok": True, "message_id": mid, "to": to_agent}
            if recipient is None:
                result["recipient_known"] = False
                result["recipient_last_seen_age_seconds"] = None
                result["delivery_warning"] = (
                    f"recipient '{to_agent}' has never been seen on this bus — "
                    "ok means row-inserted, not delivered; verify the name via list_agents"
                )
            else:
                age = time.time() - recipient["last_seen"]
                result["recipient_known"] = True
                result["recipient_last_seen_age_seconds"] = round(age, 1)
                if age > STALE_RECIPIENT_WARN_SECONDS:
                    result["delivery_warning"] = (
                        f"recipient '{to_agent}' last touched the bus {age / 3600.0:.1f}h ago "
                        "— it may be dead or renamed; verify the live name via list_agents"
                    )
            return result

        @mcp.tool()
        def read_inbox(
            agent: str = "",
            unread_only: bool = True,
            limit: int = 50,
            headers_only: bool = False,
            thread: str = "",
            since_id: int = 0,
        ) -> dict[str, Any]:
            ctx = inst._current_ctx()
            reserved_err = inst._check_reserved_sender(ctx, agent, tool="read_inbox")
            if reserved_err is not None:
                return {**reserved_err, "messages": []}
            eff, err, already_audited = inst._authorize_tool_and_seat(
                ctx,
                tool="read_inbox",
                claimed_agent=agent,
                allow_machine_broadcast=True,
                require_non_empty_unauth=True,
            )
            if err is not None:
                return {**err, "messages": []}
            assert eff is not None
            eff_reserved = inst._check_reserved_sender(ctx, eff, tool="read_inbox")
            if eff_reserved is not None:
                return {**eff_reserved, "messages": []}

            if ctx.principal is not None and not already_audited:
                inst.record_audit(
                    ctx=ctx,
                    tool="read_inbox",
                    claimed_agent=eff,
                    target_message_id=None,
                    auth_result="ok",
                    alarm=False,
                )
            inst._touch(ctx.principal.seat if ctx.principal is not None else eff)
            limit = max(1, min(int(limit), 200))
            cols = (
                "id,ts,from_agent,to_agent,subject,thread,acked,acked_ts,"
                "done,done_ts,done_by,result,authenticated_from_principal"
            )
            cols += ",LENGTH(body) AS body_chars" if headers_only else ",body"
            q = f"SELECT {cols} FROM messages WHERE to_agent=?"  # noqa: S608 -- literal column list
            params: list[Any] = [eff]
            if unread_only:
                q += " AND acked=0"
            if thread:
                q += " AND thread=?"
                params.append(thread)
            if since_id:
                q += " AND id>?"
                params.append(int(since_id))
            q += " ORDER BY id ASC LIMIT ?" if since_id else " ORDER BY id DESC LIMIT ?"
            params.append(limit)
            with inst._conn() as c:
                rows = c.execute(q, params).fetchall()
            msgs = []
            for r in rows:
                d = dict(r)
                d["acked"] = bool(d["acked"])
                d["done"] = bool(d["done"])
                msgs.append(d)
            return {"ok": True, "agent": eff, "count": len(msgs), "messages": msgs}

        @mcp.tool()
        def read_inbox_ids(
            agent: str = "", since_id: StrictInt = -1, limit: StrictInt = WAKE_PAGE_MAX
        ) -> dict[str, Any]:
            ctx = inst._current_ctx()
            eff, err, already_audited = inst._authorize_tool_and_seat(
                ctx,
                tool="read_inbox_ids",
                claimed_agent=agent,
                allow_machine_broadcast=True,
                require_non_empty_unauth=True,
            )
            if err is not None:
                return err
            assert eff is not None
            if not inst._strict_int(since_id) or not inst._strict_int(limit):
                return {"ok": False, "error": "since_id and limit must be integers"}
            if since_id > _SQLITE_INT_MAX:
                return {"ok": False, "error": f"since_id must be <= {_SQLITE_INT_MAX}"}
            if not 1 <= limit <= WAKE_PAGE_MAX:
                return {"ok": False, "error": f"limit must be 1..{WAKE_PAGE_MAX}"}
            if ctx.principal is not None and not already_audited:
                inst.record_audit(
                    ctx=ctx,
                    tool="read_inbox_ids",
                    claimed_agent=eff,
                    target_message_id=None,
                    auth_result="ok",
                    alarm=False,
                )
            inst._touch_poller(ctx.principal.seat if ctx.principal is not None else eff)
            with inst._conn() as c:
                rows = c.execute(
                    "SELECT id, ts FROM messages WHERE to_agent=? AND acked=0 AND id>? "
                    "ORDER BY id ASC LIMIT ?",
                    (eff, max(since_id, 0), limit),
                ).fetchall()
            ids = [int(r["id"]) for r in rows]
 # BS-3: wire key set MUST remain byte-exact for codex_native_queue.parse_page.
            return {
                "ok": True,
                "agent": eff,
                "ids": ids,
                "ts": {str(int(r["id"])): float(r["ts"]) for r in rows},
                "next_since_id": ids[-1] if ids else since_id,
            }

        @mcp.tool()
        def read_inbox_status(
            agent: str = "",
            ids: list[StrictInt] = [],  # noqa: B006 -- FastMCP schema default
        ) -> dict[str, Any]:
            ctx = inst._current_ctx()
            eff, err, already_audited = inst._authorize_tool_and_seat(
                ctx,
                tool="read_inbox_status",
                claimed_agent=agent,
                allow_machine_broadcast=True,
                require_non_empty_unauth=True,
            )
            if err is not None:
                return err
            assert eff is not None
            if not isinstance(ids, list) or not all(inst._strict_int(i) for i in ids):
                return {"ok": False, "error": "ids must be a list of integers"}
            if not all(_SQLITE_INT_MIN <= i <= _SQLITE_INT_MAX for i in ids):
                return {"ok": False, "error": "ids must be signed 64-bit integers"}
            if len(ids) > WAKE_PAGE_MAX:
                return {"ok": False, "error": "too many ids", "max_ids": WAKE_PAGE_MAX}
            asked = sorted(set(ids))
            if ctx.principal is not None and not already_audited:
                inst.record_audit(
                    ctx=ctx,
                    tool="read_inbox_status",
                    claimed_agent=eff,
                    target_message_id=None,
                    auth_result="ok",
                    alarm=False,
                )
            inst._touch_poller(ctx.principal.seat if ctx.principal is not None else eff)
            found: dict[int, sqlite3.Row] = {}
            if asked:
                marks = ",".join("?" * len(asked))
                with inst._conn() as c:
                    for r in c.execute(
                        f"SELECT id, acked, done FROM messages WHERE to_agent=? AND id IN ({marks})",  # noqa: S608 -- placeholder marks only
                        (eff, *asked),
                    ).fetchall():
                        found[int(r["id"])] = r
 # BS-3: wire key set MUST remain byte-exact for codex_native_queue.parse_status.
            return {
                "ok": True,
                "agent": eff,
                "rows": [
                    {
                        "id": i,
                        "acked": bool(found[i]["acked"]),
                        "done": bool(found[i]["done"]),
                    }
                    for i in asked
                    if i in found
                ],
                "missing": [i for i in asked if i not in found],
            }

        @mcp.tool()
        def read_broadcast_headers(
            agent: str = "", since_id: StrictInt = -1, limit: StrictInt = WAKE_PAGE_MAX
        ) -> dict[str, Any]:
            """server.read_broadcast_headers, same reply key set.

            Header rows (id, to_agent, ts, thread, subject) of a BROADCAST_INBOXES machine
            inbox, no body, acked-inclusive. Writes no presence and no poller_presence; an
            authenticated call is audited.
            """
            ctx = inst._current_ctx()
            eff, err, already_audited = inst._authorize_tool_and_seat(
                ctx,
                tool="read_broadcast_headers",
                claimed_agent=agent,
                allow_machine_broadcast=True,
                require_non_empty_unauth=True,
            )
            if err is not None:
                return err
            assert eff is not None
 # The guard is on the RESOLVED name and is unconditional. With a principal,
 # agent="" resolves to the token's own seat, and with mode off a tool the key
 # is not allowed still resolves to a name; neither may read a seat inbox.
            eff = eff.strip()
            if eff not in BROADCAST_INBOXES:
                return {"ok": False, "error": "agent must be a broadcast inbox"}
            if not inst._strict_int(since_id) or not inst._strict_int(limit):
                return {"ok": False, "error": "since_id and limit must be integers"}
            if since_id > _SQLITE_INT_MAX:
                return {"ok": False, "error": f"since_id must be <= {_SQLITE_INT_MAX}"}
            if not 1 <= limit <= WAKE_PAGE_MAX:
                return {"ok": False, "error": f"limit must be 1..{WAKE_PAGE_MAX}"}
            if ctx.principal is not None and not already_audited:
                inst.record_audit(
                    ctx=ctx,
                    tool="read_broadcast_headers",
                    claimed_agent=eff,
                    target_message_id=None,
                    auth_result="ok",
                    alarm=False,
                )
            with inst._conn() as c:
                rows = c.execute(
                    "SELECT id, to_agent, ts, thread, subject FROM messages "
                    "WHERE to_agent=? AND id>? ORDER BY id ASC LIMIT ?",
                    (eff, max(since_id, 0), limit),
                ).fetchall()
            return {
                "ok": True,
                "agent": eff,
                "messages": [
                    {
                        "id": int(r["id"]),
                        "to_agent": r["to_agent"],
                        "ts": float(r["ts"]),
                        "thread": r["thread"],
                        "subject": r["subject"],
                    }
                    for r in rows
                ],
                "next_since_id": int(rows[-1]["id"]) if rows else since_id,
            }

        @mcp.tool()
        def get_message(message_id: int, agent: str = "") -> dict[str, Any]:
            ctx = inst._current_ctx()
            mid = inst._valid_message_id(message_id)
            if mid is None:
                return {
                    "ok": False,
                    "error": "message_id must be a signed 64-bit integer",
                }

 # Always resolve the row's participants first (uniform single-query lookup across
 # missing and unauthorized IDs; never returns not-found before authorization).
            with inst._conn() as c:
                row = c.execute(
                    "SELECT id,ts,from_agent,to_agent,subject,body,thread,acked,acked_ts,"
                    "done,done_ts,done_by,result,authenticated_from_principal "
                    "FROM messages WHERE id=?",
                    (mid,),
                ).fetchone()

            p = ctx.principal
            if p is not None:
                is_participant = row is not None and p.seat in (
                    row["to_agent"],
                    row["from_agent"],
                )
                is_broadcast = row is not None and row["to_agent"] == p.machine
                is_reviewer = (
                    row is not None
                    and "reviewer" in p.roles
                    and (
                        p.allowed_threads is None or row["thread"] in p.allowed_threads
                    )
                )
                can_read_row = is_participant or is_broadcast or is_reviewer
            else:
                is_participant = False
                is_broadcast = False
                is_reviewer = False
                can_read_row = False

 # For authenticated callers, pass the row's to/from into _authorize_tool_and_seat
 # so Stage-3 canary enforcement rejects forbidden_tool and seat_mismatch in a single
 # pass (0 duplicate audit rows). When enforce_seats is active in shadow mode and an
 # authenticated caller targets a missing or non-readable row, enforce tool/seat
 # checks identically to a canary row so missing and unauthorized IDs return the same
 # error shape (no existence oracle). For unauthenticated callers (p is None), omit
 # row to/from so unmigrated non-canary recipients reading their own canary-sender
 # messages stay compatible during Stage-3 shadow rollout (claiming a canary seat
 # still enforces via claimed_agent).
            target_to = row["to_agent"] if (p is not None and row is not None) else None
            target_from = (
                row["from_agent"] if (p is not None and row is not None) else None
            )
            force_enforce_auth = (
                p is not None
                and inst.mode == "shadow"
                and bool(inst.enforce_seats)
                and not can_read_row
            )

            eff, err, already_audited = inst._authorize_tool_and_seat(
                ctx,
                tool="get_message",
                claimed_agent=agent,
                require_non_empty_unauth=True,
                target_message_id=mid,
                target_to_agent=target_to,
                target_from_agent=target_from,
                force_enforced=force_enforce_auth,
            )
            if err is not None:
                return err
            assert eff is not None

            enforced = inst._is_enforced(
                ctx,
                claimed_agent=agent or None,
                target_to_agent=target_to,
                target_from_agent=target_from,
            )

            if p is not None:
                if not can_read_row:
                    if not already_audited:
                        if row is None:
                            audit_res: str | None = "not_found"
                        elif enforced:
                            audit_res = "forbidden_read"
                        elif inst.mode == "shadow":
                            audit_res = "shadow_would_reject:forbidden_read"
                        else:
                            audit_res = None
                        if audit_res is not None:
                            inst.record_audit(
                                ctx=ctx,
                                tool="get_message",
                                claimed_agent=eff,
                                target_message_id=mid,
                                auth_result=audit_res,
                                alarm=False,
                            )
 # Uniform error shape across missing and unauthorized IDs (no existence oracle).
                    return {"ok": False, "error": "forbidden_read"}

                if not already_audited:
                    audit_res = (
                        "ok_reviewer_role"
                        if (is_reviewer and not is_participant and not is_broadcast)
                        else "ok"
                    )
                    inst.record_audit(
                        ctx=ctx,
                        tool="get_message",
                        claimed_agent=eff,
                        target_message_id=mid,
                        auth_result=audit_res,
                        alarm=False,
                    )
                inst._touch(p.seat)
            else:
                if row is None or eff not in (row["to_agent"], row["from_agent"]):
                    return {"ok": False, "error": f"message {mid} not found for {eff}"}
                inst._touch(eff)

            assert row is not None
            d = dict(row)
            d["acked"] = bool(d["acked"])
            d["done"] = bool(d["done"])
            return {"ok": True, "message": d}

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
                peek = c.execute(
                    "SELECT to_agent, acked FROM messages WHERE id=?", (mid,)
                ).fetchone()
            target_to = peek["to_agent"] if peek is not None else None
            enforced = inst._is_enforced(
                ctx, claimed_agent=agent or None, target_to_agent=target_to
            )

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
                    elif (
                        row["to_agent"] != p.seat
                        or row["to_agent"] in BROADCAST_INBOXES
                    ):
                        outcome = "forbidden_mutation"
                    elif row["acked"] == 1:
                        outcome = "already_acked"
                    else:
                        cur = c.execute(
                            "UPDATE messages SET acked=1, acked_ts=?, "
                            "acked_by_principal=?, acked_correlation_id=?, acked_client_instance_id=? "
                            "WHERE id=? AND to_agent=? AND acked=0",
                            (
                                time.time(),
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
                            c.execute(
                                "SELECT acked FROM messages WHERE id=?", (mid,)
                            ).fetchone()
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
                inst.record_audit(
                    ctx=ctx,
                    tool="ack_message",
                    claimed_agent=p.seat,
                    target_message_id=mid,
                    auth_result="ok",
                    alarm=False,
                )
                inst._touch(p.seat)
                return {
                    "ok": True,
                    "message_id": mid,
                    "newly_acked": 0 if outcome == "already_acked" else changed,
                }

 # Non-enforced (off or shadow non-canary) path.
            if (
                p is not None
                and not already_audited
                and inst.mode == "shadow"
                and peek is not None
            ):
                if peek["to_agent"] != p.seat or peek["to_agent"] in BROADCAST_INBOXES:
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
            with inst._conn() as c:
                c.execute("BEGIN IMMEDIATE")
                cur = c.execute(
                    "UPDATE messages SET acked=1, acked_ts=?, "
                    "acked_by_principal=COALESCE(acked_by_principal, ?), "
                    "acked_correlation_id=COALESCE(acked_correlation_id, ?), "
                    "acked_client_instance_id=COALESCE(acked_client_instance_id, ?) "
                    "WHERE id=? AND acked=0",
                    (
                        time.time(),
                        p.principal_id if p is not None else None,
                        ctx.correlation_id if p is not None else None,
                        ctx.effective_client_instance_id if p is not None else None,
                        mid,
                    ),
                )
                changed = cur.rowcount
                c.execute("COMMIT")
            return {"ok": True, "message_id": mid, "newly_acked": changed}

        @mcp.tool()
        def complete_message(
            message_id: int, result: str = "", agent: str = ""
        ) -> dict[str, Any]:
            ctx = inst._current_ctx()
            mid = inst._valid_message_id(message_id)
            if mid is None:
                return {
                    "ok": False,
                    "error": "message_id must be a signed 64-bit integer",
                }
            reserved_err = inst._check_reserved_sender(
                ctx, agent, tool="complete_message"
            )
            if reserved_err is not None:
                return reserved_err
            p = ctx.principal

            with inst._conn() as c:
                peek = c.execute(
                    "SELECT to_agent, done FROM messages WHERE id=?", (mid,)
                ).fetchone()
            target_to = peek["to_agent"] if peek is not None else None
            enforced = inst._is_enforced(
                ctx, claimed_agent=agent or None, target_to_agent=target_to
            )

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
                eff_reserved = inst._check_reserved_sender(
                    ctx, eff, tool="complete_message"
                )
                if eff_reserved is not None:
                    return eff_reserved

 # BS-10: credential-shape check on `complete_message.result` (after auth).
            kind = credential_shape(result or "")
            if kind is not None:
                return {
                    "ok": False,
                    "error": f"credential-shaped value refused ({kind})",
                }

            if enforced and p is not None:
                now = time.time()
                outcome = "ok"
                with inst._conn() as c:
                    c.execute("BEGIN IMMEDIATE")
                    row = c.execute(
                        "SELECT to_agent, done FROM messages WHERE id=?", (mid,)
                    ).fetchone()
                    if row is None:
                        outcome = "not_found"
                    elif (
                        row["to_agent"] != p.seat
                        or row["to_agent"] in BROADCAST_INBOXES
                    ):
                        outcome = "forbidden_mutation"
                    elif row["done"] == 1:
 # M-3 / T8: write-once `done=0` preserves historical rows byte-unchanged.
                        outcome = "already_done"
                    else:
                        cur = c.execute(
                            "UPDATE messages SET done=1, done_ts=?, done_by=?, result=?, "
                            "acked=1, acked_ts=COALESCE(acked_ts, ?), "
                            "acked_by_principal=COALESCE(acked_by_principal, ?), "
                            "acked_correlation_id=COALESCE(acked_correlation_id, ?), "
                            "acked_client_instance_id=COALESCE(acked_client_instance_id, ?), "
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
                            c.execute(
                                "SELECT done FROM messages WHERE id=?", (mid,)
                            ).fetchone()
                            outcome = "already_done"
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
                inst.record_audit(
                    ctx=ctx,
                    tool="complete_message",
                    claimed_agent=p.seat,
                    target_message_id=mid,
                    auth_result="ok",
                    alarm=False,
                )
                inst._touch(p.seat)
                if outcome == "already_done":
                    return {
                        "ok": True,
                        "message_id": mid,
                        "completed": False,
                        "already_done": True,
                    }
                return {"ok": True, "message_id": mid, "completed": True}

 # Non-enforced path still preserves write-once `done=0` so historical
 # probe rows are never overwritten.
            if (
                p is not None
                and not already_audited
                and inst.mode == "shadow"
                and peek is not None
            ):
                if peek["to_agent"] != p.seat or peek["to_agent"] in BROADCAST_INBOXES:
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
            now = time.time()
            with inst._conn() as c:
                c.execute("BEGIN IMMEDIATE")
                row = c.execute(
                    "SELECT done FROM messages WHERE id=?", (mid,)
                ).fetchone()
                if row is not None and row["done"] == 1:
                    c.execute("COMMIT")
                    return {
                        "ok": True,
                        "message_id": mid,
                        "completed": False,
                        "already_done": True,
                    }
                cur = c.execute(
                    "UPDATE messages SET done=1, done_ts=?, done_by=?, result=?, "
                    "acked=1, acked_ts=COALESCE(acked_ts, ?), "
                    "acked_by_principal=COALESCE(acked_by_principal, ?), "
                    "acked_correlation_id=COALESCE(acked_correlation_id, ?), "
                    "acked_client_instance_id=COALESCE(acked_client_instance_id, ?), "
                    "done_auth_principal=COALESCE(done_auth_principal, ?), "
                    "done_auth_key_id=COALESCE(done_auth_key_id, ?), "
                    "done_correlation_id=COALESCE(done_correlation_id, ?), "
                    "done_client_instance_id=COALESCE(done_client_instance_id, ?) "
                    "WHERE id=? AND done=0",
                    (
                        now,
                        (p.seat if p is not None else eff) or None,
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
                c.execute("COMMIT")
            return {"ok": True, "message_id": mid, "completed": changed > 0}

        @mcp.tool()
        def read_changelog(
            thread: str = "", agent: str = "", since_ts: float = 0.0, limit: int = 50
        ) -> dict[str, Any]:
            ctx = inst._current_ctx()
            p = ctx.principal
            enforced = inst._is_enforced(ctx)
            if p is None and enforced:
                inst.record_audit(
                    ctx=ctx,
                    tool="read_changelog",
                    claimed_agent=None,
                    target_message_id=None,
                    auth_result=ctx.auth_status,
                    alarm=False,
                )
                return {"ok": False, "error": "unauthorized", "entries": []}
            if p is not None and "read_changelog" not in p.allowed_tools:
                if enforced:
                    inst.record_audit(
                        ctx=ctx,
                        tool="read_changelog",
                        claimed_agent=p.seat,
                        target_message_id=None,
                        auth_result="forbidden_tool",
                        alarm=False,
                    )
                    return {"ok": False, "error": "forbidden_tool", "entries": []}
                if inst.mode == "shadow":
                    inst.record_audit(
                        ctx=ctx,
                        tool="read_changelog",
                        claimed_agent=p.seat,
                        target_message_id=None,
                        auth_result="shadow_would_reject:forbidden_tool",
                        alarm=False,
                    )
            elif p is not None:
                inst.record_audit(
                    ctx=ctx,
                    tool="read_changelog",
                    claimed_agent=p.seat,
                    target_message_id=None,
                    auth_result="ok",
                    alarm=False,
                )
            elif inst.mode == "shadow":
                inst._check_shadow_downgrade(ctx, "read_changelog", None, None)

            limit = max(1, min(int(limit), 200))
            q = [
                "SELECT id,ts,from_agent,to_agent,subject,thread,done_ts,done_by,"
                "result,done_auth_principal FROM messages WHERE done=1"
            ]
            params: list[Any] = []
            if thread:
                q.append("AND thread=?")
                params.append(thread)
            if agent:
                q.append("AND (from_agent=? OR to_agent=? OR done_by=?)")
                params.extend([agent, agent, agent])
            if since_ts:
                q.append("AND done_ts>=?")
                params.append(float(since_ts))
            q.append("ORDER BY done_ts DESC LIMIT ?")
            params.append(limit)
            with inst._conn() as c:
                rows = c.execute(" ".join(q), params).fetchall()
            return {"ok": True, "count": len(rows), "entries": [dict(r) for r in rows]}

        @mcp.tool()
        def list_agents(stale_after_seconds: int = 86400) -> dict[str, Any]:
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
            elif p is not None:
                inst.record_audit(
                    ctx=ctx,
                    tool="list_agents",
                    claimed_agent=p.seat,
                    target_message_id=None,
                    auth_result="ok",
                    alarm=False,
                )
            elif inst.mode == "shadow":
                inst._check_shadow_downgrade(ctx, "list_agents", None, None)

            now = time.time()
            with inst._conn() as c:
                rows = c.execute(
                    "SELECT agent,last_seen,note FROM presence ORDER BY last_seen DESC"
                ).fetchall()
                pollers = {
                    r["agent"]: r["last_seen"]
                    for r in c.execute(
                        "SELECT agent,last_seen FROM poller_presence"
                    ).fetchall()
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
                agents.append(
                    {
                        "agent": r["agent"],
                        "last_seen_age_seconds": round(age, 1),
                        "recent": age <= stale_after_seconds,
                        "note": r["note"],
                        "pending_inbox": pending.get(r["agent"], 0),
                        "oldest_unacked_ts": oldest.get(r["agent"]),
                        "poller_last_seen_age_seconds": (
                            round(now - pollers[r["agent"]], 1)
                            if r["agent"] in pollers
                            else None
                        ),
                    }
                )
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

        return mcp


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
) -> AuthenticatedBusInstance:
    """Create an isolated scratch authenticated bus instance (default mode=off)."""
    return AuthenticatedBusInstance(
        db_path=db_path,
        auth_keys_path=auth_keys_path,
        mode=mode,
        enforce_seats=enforce_seats,
        allowed_seats=allowed_seats,
        log_dir=log_dir,
        check_key_file_perms=check_key_file_perms,
        alarm_window_seconds=alarm_window_seconds,
    )
