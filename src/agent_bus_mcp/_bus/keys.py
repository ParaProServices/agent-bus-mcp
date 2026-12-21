# SPDX-License-Identifier: Apache-2.0
"""Key creation, registry persistence, and bearer verification."""

from __future__ import annotations

import hashlib
import hmac
import json
import math
import os
import secrets
import stat
from collections.abc import Callable, Iterable
from dataclasses import replace
from pathlib import Path
from typing import Any

from agent_bus_mcp import _write_admission, auth_client
from agent_bus_mcp._bus import provider
from agent_bus_mcp._bus.identity import (
    CHANNEL_NAME_RE,
    FACADE_SEAT_RE,
    KEY_ID_RE,
    SEAT_NAME_RE,
    SHA256_HEX_RE,
    TOKEN_RE,
    Principal,
    _is_forever_reserved,
    _is_valid_utf8_str,
    _KeyRecord,
    canonicalize_sender_name,
)
from agent_bus_mcp._bus.policy import VALID_ROLES, VALID_SCOPES, _broadcast_inboxes_from_env
from agent_bus_mcp._bus.registry import (
    _FACADE_MAX_CHANNELS,
    ALL_SEAT_TOOLS,
    BUS_SCOPE_TOOLS,
    FACADE_SCOPE_TOOLS,
    POLLER_ALLOWED_TOOLS,
    is_scoped_service_tools,
)


def _default_machine_from_env() -> str:
    broadcasts = _broadcast_inboxes_from_env()
    return "fleet-primary" if "fleet-primary" in broadcasts else sorted(broadcasts)[0]


def _defensive_timestamp(value: Any, now: float) -> float:
    """Treat malformed non-null timestamps as immediately effective."""
    if isinstance(value, bool):
        return now
    try:
        stamp = float(value)
    except (TypeError, ValueError, OverflowError):
        return now
    return stamp if math.isfinite(stamp) else now


def mint_token(
    *,
    seat: str,
    scope: str | None = None,
    principal_kind: str | None = None,
    client_class: str | None = None,
    machine: str | None = None,
    roles: Iterable[str] = (),
    allowed_tools: Iterable[str] | None = None,
    allowed_threads: Iterable[str] | None = None,
    allowed_channels: Iterable[str] | None = None,
    allowed_recipients: Iterable[str] | None = None,
    key_id: str | None = None,
    issued_at: float | None = None,
    expires_at: float | None = None,
    revoked_at: float | None = None,
    sidecar_role: str | None = None,
) -> tuple[str, dict[str, Any], dict[str, str]]:
    """Mint a bearer token, server key-store record, and client sidecar."""
    resolved_scope = scope
    if resolved_scope is None:
        if principal_kind == "service":
            resolved_scope = "service"
        elif principal_kind == "facade":
            resolved_scope = "facade"
        else:
            resolved_scope = "bus"
    if resolved_scope not in VALID_SCOPES:
        raise ValueError(
            f"invalid scope {resolved_scope!r}; expected one of {sorted(VALID_SCOPES)}"
        )

    roles_list = list(roles)
    if not all(isinstance(r, str) and r in VALID_ROLES for r in roles_list):
        raise ValueError(f"invalid roles {roles_list!r}; expected subset of {sorted(VALID_ROLES)}")
    if allowed_threads is not None:
        threads_list = list(allowed_threads)
        if not all(
            isinstance(t, str) and t.strip() and _is_valid_utf8_str(t) for t in threads_list
        ):
            raise ValueError("allowed_threads must contain non-empty valid UTF-8 strings")
    else:
        threads_list = None

    if resolved_scope == "service":
        resolved_kind = "service" if principal_kind is None else principal_kind
        resolved_class = "service" if client_class is None else client_class
        resolved_machine = _default_machine_from_env() if machine is None else machine
    elif resolved_scope == "facade":
        resolved_kind = "facade" if principal_kind is None else principal_kind
        resolved_class = "facade" if client_class is None else client_class
        resolved_machine = "external" if machine is None else machine
    else:
        resolved_kind = "seat" if principal_kind is None else principal_kind
        resolved_class = "interactive" if client_class is None else client_class
        resolved_machine = _default_machine_from_env() if machine is None else machine

    kid = key_id or f"k{secrets.token_hex(4)}"
    secret = secrets.token_urlsafe(32)
    raw_token = f"agentbus_{kid}.{secret}"
    secret_hash = hashlib.sha256(secret.encode("utf-8")).hexdigest()
    if isinstance(issued_at, bool):
        raise ValueError("issued_at must be a finite numeric timestamp, not bool")
    now = provider.auth_server().time.time() if issued_at is None else float(issued_at)
    if not math.isfinite(now) or (resolved_scope == "facade" and now <= 0.0):
        raise ValueError(
            "facade key requires a positive finite issued_at timestamp"
            if resolved_scope == "facade"
            else "issued_at must be finite"
        )
    if allowed_tools is None:
        if resolved_scope == "facade":
            tools = sorted(FACADE_SCOPE_TOOLS - {"ack_items"})
        elif resolved_class in ("poller", "wake-controller"):
            tools = sorted(POLLER_ALLOWED_TOOLS)
        else:
            tools = sorted(ALL_SEAT_TOOLS)
    else:
        tools = sorted(set(allowed_tools))
    channels_sorted = sorted(set(allowed_channels or ()))
    recipients_sorted = sorted(set(allowed_recipients or ()))
    if resolved_scope == "service" and channels_sorted:
        raise ValueError("service keys must not carry allowed_channels")
    if resolved_scope == "facade" and len(channels_sorted) > _FACADE_MAX_CHANNELS:
        raise ValueError(f"facade allowed_channels cannot exceed {_FACADE_MAX_CHANNELS} entries")
    if resolved_scope == "facade":
        for rec in recipients_sorted:
            if FACADE_SEAT_RE.fullmatch(rec):
                raise ValueError(f"facade allowed_recipients cannot target facade seat {rec!r}")
    record: dict[str, Any] = {
        "key_id": kid,
        "secret_sha256": secret_hash,
        "scope": resolved_scope,
        "principal_id": f"{resolved_scope}:{seat}",
        "seat": seat,
        "principal_kind": resolved_kind,
        "client_class": resolved_class,
        "machine": resolved_machine,
        "roles": sorted(set(roles_list)),
        "allowed_tools": tools,
        "allowed_threads": (sorted(set(threads_list)) if threads_list is not None else None),
        "allowed_channels": channels_sorted,
        "allowed_recipients": recipients_sorted,
        "issued_at": now,
        "expires_at": expires_at,
        "revoked_at": revoked_at,
    }
    if sidecar_role is None:
        if resolved_scope == "service":
            sidecar_role = "service"
        elif resolved_scope == "facade":
            sidecar_role = "facade"
        elif resolved_class in ("poller", "wake-controller"):
            sidecar_role = resolved_class
        else:
            sidecar_role = "seat"
    sidecar = {"seat": seat, "role": sidecar_role, "kid": kid}
    return raw_token, record, sidecar


class AuthRegistrySyncError(OSError):
    """Registry was replaced, but its directory could not be synced."""


def _registry_record_error(message: str, *, key_id: str, reason: str) -> ValueError:
    """Build a registry rejection that the admin CLI can report as key_id plus a code.

    It stays a plain ``ValueError`` so reload alarms keep reporting ``ValueError``.
    ``key_id`` has already matched ``KEY_ID_RE`` and ``reason`` is a fixed code, so
    neither carries a filesystem path or any other record value.
    """
    exc = ValueError(message)
    exc.registry_key_id = key_id  # type: ignore[attr-defined]
    exc.registry_reason = reason  # type: ignore[attr-defined]
    return exc


def sync_auth_directory(path: Path) -> None:
    if provider.auth_server().os.name == "posix":
        fd = provider.auth_server().os.open(
            path,
            provider.auth_server().os.O_RDONLY
            | provider.auth_server().os.O_DIRECTORY
            | provider.auth_server().os.O_NOFOLLOW,
        )
        try:
            provider.auth_server().os.fsync(fd)
        finally:
            provider.auth_server().os.close(fd)


def write_auth_keys_file(
    path: Path,
    records: Iterable[dict[str, Any]],
    *,
    protect_windows_acl: bool = True,
) -> None:
    """Atomically write ``auth_keys.json`` with ``0600`` mode on POSIX or strict DACL on Windows."""
    parent_existed = path.parent.exists()
    path.parent.mkdir(parents=True, exist_ok=True)
    if not parent_existed:
        if provider.auth_server().os.name != "nt":
            provider.auth_server().os.chmod(path.parent, 0o700)
        elif protect_windows_acl:
            auth_client.protect_windows_path(path.parent, is_dir=True)
    payload = (json.dumps({"version": 1, "keys": list(records)}, indent=2) + "\n").encode("utf-8")
    if len(payload) > 4 * 1024 * 1024:
        raise ValueError("key file exceeds 4 MiB limit")
    tmp = path.with_name(
        f".{path.name}.{provider.auth_server().os.getpid()}.{secrets.token_hex(4)}.tmp"
    )
    if provider.auth_server().os.name != "nt":
        flags = (
            provider.auth_server().os.O_WRONLY
            | provider.auth_server().os.O_CREAT
            | provider.auth_server().os.O_EXCL
        )
        if hasattr(provider.auth_server().os, "O_NOFOLLOW"):
            flags |= provider.auth_server().os.O_NOFOLLOW
        fd = provider.auth_server().os.open(str(tmp), flags, 0o600)
        try:
            with provider.auth_server().os.fdopen(fd, "wb") as f:
                f.write(payload)
                f.flush()
                provider.auth_server().os.fsync(f.fileno())
            provider.auth_server().os.chmod(tmp, 0o600)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
    else:
        try:
            tmp.write_bytes(payload)
            if protect_windows_acl:
                auth_client.protect_windows_path(tmp, is_dir=False)
        except BaseException:
            tmp.unlink(missing_ok=True)
            raise
    try:
        provider.auth_server().os.replace(tmp, path)
    except OSError:
        tmp.unlink(missing_ok=True)
        raise
    try:
        provider.auth_server().sync_auth_directory(path.parent)
    except OSError as exc:
        raise AuthRegistrySyncError("registry replaced but directory sync failed") from exc


def _validate_record_scope(
    principal: Principal, broadcast_set: frozenset[str], *, revoked: bool, has_issued_at: bool
) -> None:
    kid = principal.key_id
    if principal.scope == "service":
        if FACADE_SEAT_RE.fullmatch(principal.seat):
            raise ValueError(f"service key {kid!r} cannot use facade-reserved 'ext-*' prefix")
        if not revoked and principal.machine not in broadcast_set:
            raise _registry_record_error(
                f"service key {kid!r} machine {principal.machine!r} must be a configured broadcast inbox",
                key_id=kid,
                reason="machine_not_in_broadcast_set",
            )
        if principal.principal_kind != "service" or principal.client_class != "service":
            raise ValueError(
                "auth_keys.json service scope requires principal_kind='service' and client_class='service'"
            )
        if principal.roles:
            raise ValueError(f"service key {kid!r} must not carry roles")
        if principal.allowed_channels:
            raise ValueError(f"service key {kid!r} must not carry allowed_channels")
        if not is_scoped_service_tools(principal.allowed_tools):
            raise ValueError("auth_keys.json service keys must have a scoped tool list")
    elif principal.scope == "facade":
        if not revoked and (not has_issued_at or principal.issued_at <= 0.0):
            raise _registry_record_error(
                f"facade key {kid!r} requires a positive finite issued_at timestamp",
                key_id=kid,
                reason="facade_missing_issued_at",
            )
        if not revoked and len(principal.allowed_channels) > _FACADE_MAX_CHANNELS:
            raise _registry_record_error(
                f"facade key {kid!r} allowed_channels cannot exceed {_FACADE_MAX_CHANNELS} entries",
                key_id=kid,
                reason="facade_too_many_channels",
            )
        if principal.principal_kind != "facade" or principal.client_class != "facade":
            raise ValueError(
                f"facade key {kid!r} requires principal_kind='facade' and client_class='facade'"
            )
        if not FACADE_SEAT_RE.fullmatch(principal.seat):
            raise ValueError(
                f"facade key {kid!r} seat {principal.seat!r} must use disjoint 'ext-*' prefix"
            )
        if principal.roles:
            raise ValueError(f"facade key {kid!r} must have empty roles")
        if principal.machine != "external" or (not revoked and principal.machine in broadcast_set):
            raise ValueError(f"facade key {kid!r} must have machine='external'")
        if not principal.allowed_tools <= FACADE_SCOPE_TOOLS:
            raise ValueError(f"facade key {kid!r} has tools outside facade scope")
        if not principal.allowed_channels:
            raise ValueError(f"facade key {kid!r} requires non-empty allowed_channels")
        for rec in principal.allowed_recipients:
            rec_canon, _ = canonicalize_sender_name(rec)
            if (
                (not revoked and rec in broadcast_set)
                or rec_canon in provider.auth_server().STATIC_RESERVED_SENDERS
                or _is_forever_reserved(rec_canon)
                or rec.startswith("channel:")
            ):
                raise ValueError(
                    f"facade key {kid!r} allowed_recipients cannot include broadcast/reserved name {rec!r}"
                )
    else:
        if FACADE_SEAT_RE.fullmatch(principal.seat):
            raise ValueError(f"bus key {kid!r} cannot use facade-reserved 'ext-*' prefix")
        if not revoked and principal.machine not in broadcast_set:
            raise _registry_record_error(
                f"bus key {kid!r} machine {principal.machine!r} must be a configured broadcast inbox",
                key_id=kid,
                reason="machine_not_in_broadcast_set",
            )
        if principal.principal_kind != "seat" or principal.client_class in ("service", "facade"):
            raise ValueError(
                f"bus key {kid!r} requires principal_kind='seat' and non-service/facade client_class"
            )
        if not principal.allowed_tools <= BUS_SCOPE_TOOLS:
            raise ValueError(f"bus key {kid!r} has tools outside bus scope")
        if "reviewer" in principal.roles and not principal.allowed_threads:
            raise ValueError(
                f"bus key {kid!r} with 'reviewer' role requires non-empty allowed_threads"
            )


class AuthKeyStore:
    """Hot-reloading hash registry over ``auth_keys.json`` (never plaintext secrets)."""

    def __init__(
        self,
        keys_path: Path | None,
        *,
        allowed_seats: Iterable[str] | None = None,
        check_perms: bool = True,
        allow_missing: bool = False,
        on_reload_error: Callable[[str], None] | None = None,
        on_defensive_revocation: Callable[[list[str], str], None] | None = None,
        broadcast_inboxes: Iterable[str] | None = None,
    ) -> None:
        self._path = Path(keys_path) if keys_path is not None else None
        self._allowed_seats = frozenset(allowed_seats) if allowed_seats is not None else None
        self._check_perms = check_perms
        self._allow_missing = bool(allow_missing)
        self._broadcast_inboxes: frozenset[str] | None = (
            frozenset(s.strip() for s in broadcast_inboxes if s.strip())
            if broadcast_inboxes is not None
            else None
        )
        self._ever_loaded = False
        self._on_reload_error = on_reload_error
        self._on_defensive_revocation = on_defensive_revocation
        self._stamp: tuple[int, int, int, int, int] | None = None
        self._records: dict[str, _KeyRecord] = {}
        if _write_admission.constructing():
            self.live_principal = _write_admission.managed_lookup(self)
        self._reserved_service_seats: frozenset[str] = frozenset()
        self.last_reload_error: str | None = None
        if self._path is not None:
            if provider.auth_server().os.path.islink(self._path):
                raise PermissionError(f"refusing symlink key file: {self._path}")
            if self._allow_missing and not self._path.exists():
                self._records = {}
                self._stamp = None
            else:
                self.reload()

    @staticmethod
    def _verify_posix_key_path_perms(path: Path, st: Any) -> None:
        if st.st_mode & 0o077:
            raise PermissionError(
                f"key file {path} mode {oct(stat.S_IMODE(st.st_mode))} permits group/other access"
            )
        if (
            hasattr(provider.auth_server().os, "getuid")
            and st.st_uid != provider.auth_server().os.getuid()
        ):
            raise PermissionError(
                f"key file {path} owner uid={st.st_uid} != current uid={provider.auth_server().os.getuid()}"
            )
        parent = path.parent
        parent_st = provider.auth_server().os.lstat(parent)
        if not stat.S_ISDIR(parent_st.st_mode):
            raise PermissionError(f"key parent is not a directory: {parent}")
        if (
            hasattr(provider.auth_server().os, "getuid")
            and parent_st.st_uid != provider.auth_server().os.getuid()
        ):
            raise PermissionError(
                f"key directory {parent} owner uid={parent_st.st_uid} != current uid={provider.auth_server().os.getuid()}"
            )
        if parent_st.st_mode & 0o077:
            raise PermissionError(
                f"key directory {parent} mode {oct(stat.S_IMODE(parent_st.st_mode))} permits group/other access"
            )

    def _check_path_and_parent_security(self, path: Path) -> os.stat_result:
        if ".." in path.parts:
            raise PermissionError(f"refusing key path with '..' traversal: {path}")
        if provider.auth_server().os.path.islink(path):
            raise PermissionError(f"refusing symlink key file: {path}")
        parent = path.parent
        if provider.auth_server().os.path.islink(parent):
            raise PermissionError(f"refusing symlink key parent directory: {parent}")
        if provider.auth_server().os.name == "nt":
            try:
                anchored = auth_client._anchor_token_path(path)
                auth_client._check_no_reparse_ancestors(anchored)
            except auth_client.BusAuthConfigError as exc:
                raise PermissionError(str(exc)) from exc
        st = provider.auth_server().os.lstat(path)
        if not stat.S_ISREG(st.st_mode):
            raise PermissionError(f"key file is not a regular file: {path}")
        if self._check_perms:
            if provider.auth_server().os.name != "nt":
                self._verify_posix_key_path_perms(path, st)
            else:
                try:
                    auth_client.verify_windows_protected_path(path, check_parent=True)
                except auth_client.BusAuthConfigError as exc:
                    raise PermissionError(str(exc)) from exc
        return st

    def _read_key_bytes_safely(self, path: Path) -> tuple[bytes, os.stat_result]:
        st = self._check_path_and_parent_security(path)
        if provider.auth_server().os.name != "nt":
            flags = provider.auth_server().os.O_RDONLY
            if hasattr(provider.auth_server().os, "O_NOFOLLOW"):
                flags |= provider.auth_server().os.O_NOFOLLOW
            fd = provider.auth_server().os.open(str(path), flags)
            try:
                st = provider.auth_server().os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise PermissionError(f"key file is not a regular file: {path}")
                if self._check_perms:
                    if st.st_mode & 0o077:
                        raise PermissionError(
                            f"key file {path} mode {oct(stat.S_IMODE(st.st_mode))} permits group/other access"
                        )
                    if (
                        hasattr(provider.auth_server().os, "getuid")
                        and st.st_uid != provider.auth_server().os.getuid()
                    ):
                        raise PermissionError(
                            f"key file {path} owner uid={st.st_uid} != current uid={provider.auth_server().os.getuid()}"
                        )
                chunks: list[bytes] = []
                total = 0
                while True:
                    chunk = provider.auth_server().os.read(fd, 65536)
                    if not isinstance(chunk, bytes):
                        raise TypeError(f"os.read returned non-bytes: {type(chunk).__name__}")
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > 4 * 1024 * 1024:
                        raise ValueError(f"key file exceeds 4 MiB limit: {path}")
                    chunks.append(chunk)
                return b"".join(chunks), st
            finally:
                provider.auth_server().os.close(fd)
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
    def read_records(cls, path: Path, *, check_perms: bool = True) -> list[dict[str, Any]]:
        """Read and validate a protected registry snapshot for the admin CLI."""
        return cls(None, check_perms=check_perms)._load_file(path)

    @classmethod
    def validate_records(cls, entries: list[dict[str, Any]]) -> None:
        """Validate a candidate registry record list in memory without touching disk."""
        cls._parse_entries(entries)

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
        try:
            loaded, service_seats = self._parse_entries(
                entries, broadcast_inboxes=self._broadcast_inboxes
            )
        except (ValueError, KeyError, TypeError) as exc:
            if self._records:
                self._apply_defensive_revocations(entries, error_type=type(exc).__name__)
            raise
        self._records = loaded
        self._reserved_service_seats |= service_seats
        self._stamp = (
            st.st_ino,
            st.st_mtime_ns,
            st.st_ctime_ns,
            st.st_size,
            st.st_mode,
        )
        self._ever_loaded = True
        self.last_reload_error = None
        return [dict(item) for item in entries]

    def _apply_defensive_revocations(self, entries: list[Any], *, error_type: str) -> list[str]:
        """Apply revocations, removals, and expiry tightening from a rejected registry.

        When a rewritten ``auth_keys.json`` passes path/permission checks and JSON
        decoding into a ``{"keys": [...]}`` list but fails full validation (for
        example, another entry carries a ``machine`` outside this server's
        ``broadcast_inboxes``), revocations and key deletions must never fail open.
        Strictly tightens existing in-memory ``self._records`` and never adds keys
        or loosens any revocation or expiry timestamp.
        """
        if not self._records:
            return []
        now = provider.auth_server().time.time()
        by_kid: dict[str, list[dict[str, Any]]] = {}
        for item in entries:
            if isinstance(item, dict):
                kid_raw = item.get("key_id")
                if kid_raw is not None and not isinstance(kid_raw, (bool, dict, list)):
                    kid_str = str(kid_raw)
                    if kid_str:
                        by_kid.setdefault(kid_str, []).append(item)

        new_records = dict(self._records)
        affected: list[str] = []
        for kid, rec in list(new_records.items()):
            matching = by_kid.get(kid)
            p = rec.principal
            if not matching:
                new_records.pop(kid, None)
                if self._is_active(rec, now):
                    affected.append(kid)
                continue

            new_revoked = p.revoked_at
            new_expires = p.expires_at
            broadcast_set = (
                self._broadcast_inboxes
                if self._broadcast_inboxes is not None
                else _broadcast_inboxes_from_env()
            )
            for item in matching:
                raw_secret = item.get("secret_sha256")
                if (
                    not isinstance(raw_secret, str)
                    or not SHA256_HEX_RE.fullmatch(raw_secret.lower())
                    or not hmac.compare_digest(
                        raw_secret.lower().encode("ascii"),
                        rec.secret_sha256.lower().encode("ascii"),
                    )
                ):
                    new_revoked = now if new_revoked is None else min(new_revoked, now)
                # Tighten-only: any change to authorization/scope fields on a known key_id
                # in a rejected registry revokes the key so narrowed authority never fails open.
                # Field normalization mirrors _parse_entries() so unchanged accepted values
                # (such as falsy empty defaults) never cause spurious revocation.
                raw_seat = item.get("seat")
                eff_pk = str(item.get("principal_kind", "seat"))
                eff_client_class = str(item.get("client_class", "interactive"))
                raw_scope = item.get("scope")
                if raw_scope is None:
                    if eff_pk == "service":
                        eff_scope: str = "service"
                    elif eff_pk == "facade":
                        eff_scope = "facade"
                    else:
                        eff_scope = "bus"
                else:
                    eff_scope = str(raw_scope)
                if "machine" in item:
                    eff_machine: str = str(item["machine"])
                elif eff_scope == "facade":
                    eff_machine = "external"
                elif broadcast_set:
                    eff_machine = sorted(broadcast_set)[0]
                else:
                    eff_machine = ""

                raw_roles = item.get("roles") or []
                cand_roles: frozenset[str] | None
                if (
                    isinstance(raw_roles, list)
                    and all(isinstance(r, str) for r in raw_roles)
                    and not (set(raw_roles) - VALID_ROLES)
                ):
                    cand_roles = frozenset(raw_roles)
                else:
                    cand_roles = None

                raw_tools = item.get("allowed_tools")
                cand_tools = (
                    frozenset(raw_tools)
                    if isinstance(raw_tools, list)
                    and raw_tools
                    and all(isinstance(t, str) for t in raw_tools)
                    else None
                )

                raw_threads = item.get("allowed_threads")
                threads_malformed = False
                if raw_threads is None:
                    cand_threads: frozenset[str] | None = None
                elif isinstance(raw_threads, list) and all(
                    isinstance(t, str) and t.strip() and _is_valid_utf8_str(t) for t in raw_threads
                ):
                    cand_threads = frozenset(raw_threads)
                else:
                    cand_threads = None
                    threads_malformed = True

                raw_channels = item.get("allowed_channels") or []
                cand_channels: frozenset[str] | None
                if isinstance(raw_channels, list) and all(
                    isinstance(ch, str) and CHANNEL_NAME_RE.fullmatch(ch) for ch in raw_channels
                ):
                    cand_channels = frozenset(raw_channels)
                else:
                    cand_channels = None

                raw_recipients = item.get("allowed_recipients") or []
                cand_recipients: frozenset[str] | None
                if isinstance(raw_recipients, list) and all(
                    isinstance(rc, str) and SEAT_NAME_RE.fullmatch(rc) for rc in raw_recipients
                ):
                    cand_recipients = frozenset(raw_recipients)
                else:
                    cand_recipients = None

                if (
                    raw_seat != p.seat
                    or eff_pk != p.principal_kind
                    or eff_client_class != p.client_class
                    or eff_scope != p.scope
                    or eff_machine != p.machine
                    or cand_roles != p.roles
                    or cand_tools != p.allowed_tools
                    or threads_malformed
                    or cand_threads != p.allowed_threads
                    or cand_channels != p.allowed_channels
                    or cand_recipients != p.allowed_recipients
                ):
                    new_revoked = now if new_revoked is None else min(new_revoked, now)
                raw_rev = item.get("revoked_at")
                if raw_rev is not None:
                    cand_rev = _defensive_timestamp(raw_rev, now)
                    new_revoked = cand_rev if new_revoked is None else min(new_revoked, cand_rev)
                raw_exp = item.get("expires_at")
                if raw_exp is not None:
                    cand_exp = _defensive_timestamp(raw_exp, now)
                    new_expires = cand_exp if new_expires is None else min(new_expires, cand_exp)
            if new_revoked != p.revoked_at or new_expires != p.expires_at:
                was_active = self._is_active(rec, now)
                updated = _KeyRecord(
                    principal=replace(
                        p,
                        revoked_at=new_revoked,
                        expires_at=new_expires,
                    ),
                    secret_sha256=rec.secret_sha256,
                    revoked_at_parse=rec.revoked_at_parse,
                )
                new_records[kid] = updated
                if was_active and not self._is_active(updated, now):
                    affected.append(kid)
        self._records = new_records
        affected_sorted = sorted(affected)
        if affected_sorted and self._on_defensive_revocation is not None:
            self._on_defensive_revocation(affected_sorted, error_type)
        return affected_sorted

    @classmethod
    def _parse_entries(
        cls,
        entries: list[Any],
        *,
        broadcast_inboxes: frozenset[str] | None = None,
    ) -> tuple[dict[str, _KeyRecord], set[str]]:
        if not isinstance(entries, list):
            raise ValueError("auth_keys.json 'keys' must be a list")
        loaded: dict[str, _KeyRecord] = {}
        service_seats: set[str] = set()
        seen_seat_scope: dict[str, str] = {}
        broadcast_set = (
            broadcast_inboxes if broadcast_inboxes is not None else _broadcast_inboxes_from_env()
        )
        now = provider.auth_server().time.time()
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
                raise ValueError(f"invalid secret_sha256 for key_id={kid!r}: expected 64 hex chars")
            seat = str(item["seat"])
            seat_canon, seat_disallowed = canonicalize_sender_name(seat)
            raw_principal_id = item.get("principal_id")
            if (
                seat_disallowed
                or not SEAT_NAME_RE.fullmatch(seat)
                or seat_canon != seat
                or seat.startswith("channel:")
                or _is_forever_reserved(seat_canon)
                or (
                    raw_principal_id is not None
                    and str(raw_principal_id).strip().casefold().startswith("system:")
                )
            ):
                raise ValueError(
                    f"refusing reserved or non-canonical seat in auth_keys.json: key_id={kid!r}"
                )
            principal_kind = str(item.get("principal_kind", "seat"))
            client_class = str(item.get("client_class", "interactive"))
            raw_scope = item.get("scope")
            if raw_scope is None:
                if principal_kind == "service":
                    scope = "service"
                elif principal_kind == "facade":
                    scope = "facade"
                else:
                    scope = "bus"
            else:
                scope = str(raw_scope)
            if scope not in VALID_SCOPES:
                raise ValueError(
                    f"invalid scope {scope!r} for key_id={kid!r}; admin scope is CLI-only"
                )

            derived_principal_id = f"{scope}:{seat}"
            if raw_principal_id is not None:
                pid_str = str(raw_principal_id)
                legacy_ok = scope == "bus" and pid_str == f"seat:{seat}"
                if pid_str != derived_principal_id and not legacy_ok:
                    raise ValueError(
                        f"principal_id {pid_str!r} disagrees with derived {derived_principal_id!r} for key_id={kid!r}"
                    )

            prev_scope = seen_seat_scope.get(seat_canon)
            if prev_scope is not None and prev_scope != scope:
                raise ValueError(
                    f"cross-scope seat collision for {seat!r}: {prev_scope!r} vs {scope!r}"
                )
            seen_seat_scope[seat_canon] = scope

            raw_roles = item.get("roles") or []
            if not isinstance(raw_roles, list) or not all(isinstance(r, str) for r in raw_roles):
                raise ValueError(f"roles must be a list of strings for key_id={kid!r}")
            unknown_roles = sorted(set(raw_roles) - VALID_ROLES)
            if unknown_roles:
                raise ValueError(
                    f"unknown role(s) {unknown_roles!r} for key_id={kid!r}; "
                    f"expected subset of {sorted(VALID_ROLES)}"
                )
            roles = frozenset(raw_roles)

            tools = item.get("allowed_tools")
            if (
                not isinstance(tools, list)
                or not tools
                or not all(isinstance(tool, str) for tool in tools)
            ):
                raise ValueError(
                    f"allowed_tools must be a non-empty list of strings for key_id={kid!r}"
                )
            tools_set = frozenset(tools)

            raw_threads = item.get("allowed_threads")
            if raw_threads is not None:
                if not isinstance(raw_threads, list) or not all(
                    isinstance(t, str) and t.strip() and _is_valid_utf8_str(t) for t in raw_threads
                ):
                    raise ValueError(
                        f"allowed_threads must be a list of non-empty valid UTF-8 strings for key_id={kid!r}"
                    )
                allowed_threads: frozenset[str] | None = frozenset(raw_threads)
            else:
                allowed_threads = None

            raw_channels = item.get("allowed_channels") or []
            if not isinstance(raw_channels, list) or not all(
                isinstance(ch, str) and CHANNEL_NAME_RE.fullmatch(ch) for ch in raw_channels
            ):
                raise ValueError(
                    f"allowed_channels must be a list of valid channel names for key_id={kid!r}"
                )
            allowed_channels = frozenset(raw_channels)

            raw_recipients = item.get("allowed_recipients") or []
            if not isinstance(raw_recipients, list) or not all(
                isinstance(rec, str) and SEAT_NAME_RE.fullmatch(rec) for rec in raw_recipients
            ):
                raise ValueError(
                    f"allowed_recipients must be a list of valid seat names for key_id={kid!r}"
                )
            allowed_recipients = frozenset(raw_recipients)

            raw_issued_at = item.get("issued_at")
            if isinstance(raw_issued_at, bool):
                raise ValueError("auth_keys.json issued_at must be numeric, not bool")
            try:
                issued_at = 0.0 if raw_issued_at is None else float(raw_issued_at)
                expires_at = (
                    float(item["expires_at"]) if item.get("expires_at") is not None else None
                )
                revoked_at = (
                    float(item["revoked_at"]) if item.get("revoked_at") is not None else None
                )
            except (TypeError, ValueError, OverflowError):
                raise ValueError("auth_keys.json key timestamps must be finite") from None
            if any(
                timestamp is not None and not math.isfinite(timestamp)
                for timestamp in (issued_at, expires_at, revoked_at)
            ):
                raise ValueError("auth_keys.json key timestamps must be finite")
            # A record revoked as of this parse can never authenticate again, so a
            # check that depends only on the reader's broadcast set must not reject
            # the whole registry for it (#34): bus/service ``machine`` and the facade's
            # broadcast-set tests. Structural and reserved-name checks still apply to it.
            revoked = revoked_at is not None and revoked_at <= now

            if "machine" in item:
                machine = str(item["machine"])
            elif scope == "facade":
                machine = "external"
            elif broadcast_set:
                machine = sorted(broadcast_set)[0]
            else:
                machine = ""

            principal = Principal(
                principal_id=derived_principal_id,
                seat=seat,
                principal_kind=principal_kind,
                client_class=client_class,
                machine=machine,
                key_id=kid,
                scope=scope,
                roles=roles,
                allowed_tools=tools_set,
                allowed_threads=allowed_threads,
                allowed_channels=allowed_channels,
                allowed_recipients=allowed_recipients,
                issued_at=issued_at,
                expires_at=expires_at,
                revoked_at=revoked_at,
            )
            _validate_record_scope(
                principal, broadcast_set, revoked=revoked, has_issued_at=raw_issued_at is not None
            )
            if scope == "service":
                service_seats.add(seat_canon)
            loaded[kid] = _KeyRecord(
                principal=principal,
                secret_sha256=secret_hash,
                revoked_at_parse=revoked,
            )
        return loaded, service_seats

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
                # Watching a default sibling path that has not been minted yet is not an error.
                if self._allow_missing and not self._ever_loaded:
                    self._records = {}
                    self._stamp = None
                    return
                # Loss of a previously loaded registry revokes availability of its keys.
                # Reservations remain in effect independently.
                self._records = {}
                self._stamp = None
            error_type = type(exc).__name__
            if error_type == self.last_reload_error:
                return
            self.last_reload_error = error_type
            provider.auth_server()._LOGGER.error("auth_keys hot-reload failed (%s)", error_type)
            if self._on_reload_error is not None:
                self._on_reload_error(error_type)

    def _is_active(self, rec: _KeyRecord, now: float) -> bool:
        p = rec.principal
        if rec.revoked_at_parse:
            return False
        if p.revoked_at is not None and p.revoked_at <= now:
            return False
        if p.expires_at is not None and p.expires_at <= now:
            return False
        return True

    def active_key_count(self, now: float | None = None) -> int:
        self.maybe_reload()
        ts = provider.auth_server().time.time() if now is None else now
        return sum(1 for rec in self._records.values() if self._is_active(rec, ts))

    def has_active_keys(self, now: float | None = None) -> bool:
        return self.active_key_count(now=now) > 0

    def has_key_history(self) -> bool:
        """True if the registry exists and holds at least one key record (active, revoked, or expired)."""
        self.maybe_reload()
        return bool(self._records)

    def reserved_service_seats(self) -> frozenset[str]:
        self.maybe_reload()
        return self._reserved_service_seats

    def active_minted_seats(self, now: float | None = None) -> frozenset[str]:
        self.maybe_reload()
        ts = provider.auth_server().time.time() if now is None else now
        return frozenset(
            rec.principal.seat for rec in self._records.values() if self._is_active(rec, ts)
        )

    def known_canonical_names(self) -> frozenset[str]:
        self.maybe_reload()
        broadcasts = (
            self._broadcast_inboxes
            if self._broadcast_inboxes is not None
            else provider.auth_server().BROADCAST_INBOXES
        )
        names = set(provider.auth_server().STATIC_RESERVED_SENDERS) | set(broadcasts)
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
        ts = provider.auth_server().time.time() if now is None else now
        p = rec.principal
        if rec.revoked_at_parse or (p.revoked_at is not None and p.revoked_at <= ts):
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
