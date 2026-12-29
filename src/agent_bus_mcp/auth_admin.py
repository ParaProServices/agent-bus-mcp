# SPDX-License-Identifier: Apache-2.0
"""Offline key administration for a protected agent-bus registry (POSIX + Windows)."""

from __future__ import annotations

import argparse
import contextlib
import datetime
import getpass
import json
import math
import os
import re
import stat
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from agent_bus_mcp import auth_client
from agent_bus_mcp import auth_server as server

_MAX_ROTATION_OVERLAP = 30 * 24 * 60 * 60
_DURATION_RE = re.compile(r"^(\d+)([smhd])$")
_DURATION_UNITS = {"s": 1, "m": 60, "h": 3600, "d": 86400}


# Portable upper bound across 64-bit POSIX and Windows UCRT (2999-12-31T23:59:59Z).
_MAX_UNIX_TIMESTAMP = 32503679999.0


def parse_expires_in(spec: str) -> float:
    """Parse a positive duration like ``30d``, ``24h``, ``90m``, or ``3600s``."""
    match = _DURATION_RE.fullmatch(spec.strip().lower())
    if not match:
        raise ValueError(
            "duration must match <positive-int>[s|m|h|d] (for example 30d, 24h, 90m)"
        )
    amount_str, unit = match.group(1), match.group(2)
    significant = amount_str.lstrip("0")
    if not significant:
        raise ValueError("duration must be positive")
    if len(significant) > 18:
        raise ValueError("duration exceeds maximum supported range")
    total_seconds = int(significant) * _DURATION_UNITS[unit]
    if total_seconds > int(_MAX_UNIX_TIMESTAMP):
        raise ValueError("duration exceeds maximum supported range")
    return float(total_seconds)


def _resolve_expires_at(
    *,
    expires_at: float | None,
    expires_in: str | None,
    now: float,
    required: bool = False,
) -> float | None:
    if expires_at is not None and expires_in is not None:
        raise ValueError("specify at most one of --expires-at or --expires-in")
    resolved: float | None = None
    if expires_in is not None:
        resolved = now + parse_expires_in(expires_in)
    elif expires_at is not None:
        resolved = float(expires_at)
    if resolved is not None:
        if (
            not math.isfinite(resolved)
            or resolved <= now
            or resolved > _MAX_UNIX_TIMESTAMP
        ):
            raise ValueError(
                "expiration must be a finite future Unix timestamp on or before 2999-12-31T23:59:59Z"
            )
        return resolved
    if required:
        raise ValueError("expiration (--expires-at or --expires-in) is required")
    return None


def _check_private_directory(path: Path) -> None:
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError("use an absolute directory path without traversal")
    if sys.platform == "win32":
        try:
            anchored = auth_client._anchor_token_path(path)
            auth_client._check_no_reparse_ancestors(anchored)
            auth_client._verify_windows_dacl(anchored)
        except auth_client.BusAuthConfigError as exc:
            raise PermissionError(str(exc)) from exc
        if not path.is_dir():
            raise PermissionError("directory must exist and be a directory")
        return
    if path.resolve(strict=True) != path:
        raise ValueError("use an absolute directory path without symlinks or traversal")
    info = path.stat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
    ):
        raise PermissionError("directory must be private and owned by the current user")


def _ensure_private_directory(path: Path) -> None:
    if not path.is_absolute() or ".." in path.parts:
        raise ValueError("use an absolute directory path without traversal")
    if not path.exists():
        path.mkdir(parents=True, exist_ok=True)
        if sys.platform != "win32":
            os.chmod(path, 0o700)
        else:
            auth_client.protect_windows_path(path, is_dir=True)
    else:
        # If an existing directory (such as a default ~/.agent-bus created by the server)
        # is owned by the current user and has no symlink/reparse point, tighten its ACL
        # before verifying so first-time minting succeeds smoothly without adopting another
        # user's directory.
        if sys.platform != "win32":
            if path.resolve(strict=True) != path:
                raise ValueError(
                    "use an absolute directory path without symlinks or traversal"
                )
            info = path.stat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid():
                raise PermissionError(
                    "directory must be private and owned by the current user"
                )
            if info.st_mode & 0o077:
                os.chmod(path, 0o700)
        else:
            try:
                auth_client.verify_windows_owner(path)
            except auth_client.BusAuthConfigError as exc:
                raise PermissionError(str(exc)) from exc
            if not path.is_dir():
                raise PermissionError("directory must exist and be a directory")
            try:
                auth_client._verify_windows_dacl(auth_client._anchor_token_path(path))
            except auth_client.BusAuthConfigError:
                auth_client.protect_windows_path(path, is_dir=True)
    _check_private_directory(path)


@contextlib.contextmanager
def _registry_lock(registry: Path, *, allow_create_parent: bool = False) -> Iterator[None]:
    if allow_create_parent:
        _ensure_private_directory(registry.parent)
    else:
        _check_private_directory(registry.parent)
    lock = registry.with_name(f".{registry.name}.lock")
    if sys.platform != "win32":
        import fcntl

        flags = os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK
        fd = os.open(lock, flags, 0o600)
        try:
            info = os.fstat(fd)
            if (
                not stat.S_ISREG(info.st_mode)
                or info.st_uid != os.getuid()
                or info.st_mode & 0o077
            ):
                raise PermissionError(
                    "registry lock must be a private, user-owned regular file"
                )
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield
        finally:
            os.close(fd)
        return

    import msvcrt

    if lock.exists():
        try:
            auth_client._check_no_reparse_ancestors(lock)
        except auth_client.BusAuthConfigError as exc:
            raise PermissionError(str(exc)) from exc
    fd = os.open(str(lock), os.O_CREAT | os.O_RDWR)
    try:
        auth_client.protect_windows_path(lock, is_dir=False)
        os.lseek(fd, 0, os.SEEK_SET)
        try:
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        except OSError as exc:
            raise PermissionError("registry lock is held by another process") from exc
        try:
            yield
        finally:
            os.lseek(fd, 0, os.SEEK_SET)
            with contextlib.suppress(OSError):
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    finally:
        os.close(fd)


def _write_private_file(path: Path, content: str) -> None:
    if sys.platform != "win32":
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        return
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        auth_client.protect_windows_path(path, is_dir=False)
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def _record_scope(record: dict[str, Any]) -> str:
    raw = record.get("scope")
    if raw:
        return str(raw)
    kind = str(record.get("principal_kind", "seat"))
    if kind == "service":
        return "service"
    if kind == "facade":
        return "facade"
    return "bus"


def _record_active_until(record: dict[str, Any]) -> float:
    expiry = record.get("expires_at")
    revoked = record.get("revoked_at")
    bounds = [math.inf]
    if expiry is not None:
        bounds.append(float(expiry))
    if revoked is not None:
        bounds.append(float(revoked))
    return min(bounds)


def _check_overlap_and_scope(
    *,
    records: list[dict[str, Any]],
    seat: str,
    scope: str,
    now: float,
    new_expires_at: float | None,
    allowed_tools: frozenset[str] | None = None,
) -> list[dict[str, Any]]:
    """Enforce cross-scope uniqueness and <= 2 concurrent active keys with <= 30d overlap."""
    active_records: list[dict[str, Any]] = []
    active_until_list: list[float] = []
    for record in records:
        if record["seat"] != seat:
            continue
        existing_scope = _record_scope(record)
        if existing_scope != scope:
            raise ValueError(
                f"seat {seat!r} already exists under scope {existing_scope!r}; "
                "cross-scope seat reuse is forbidden"
            )
        active_until = _record_active_until(record)
        if active_until > now:
            if (
                scope == "service" and allowed_tools is not None
                and not allowed_tools.issubset(record.get("allowed_tools") or ())
            ):
                raise ValueError(
                    "a replacement service key must stay within the active tool scope"
                )
            active_records.append(record)
            active_until_list.append(active_until)

    if len(active_records) >= 2:
        raise ValueError(
            "only two live keys may overlap for the same principal; revoke one first"
        )
    if active_until_list:
        new_bound = math.inf if new_expires_at is None else float(new_expires_at)
        overlap = min(active_until_list[0], new_bound) - now
        if overlap > _MAX_ROTATION_OVERLAP:
            raise ValueError(
                "concurrent key overlap exceeds the 30-day maximum; "
                "use rotate (which caps overlap) or set a shorter expiration"
            )
    return active_records


def _write_credential_bundle(
    *,
    output: Path,
    token_filename: str,
    sidecar_filename: str,
    token: str,
    sidecar: dict[str, str],
    registry: Path,
    new_records: list[dict[str, Any]],
) -> None:
    _check_private_directory(output.parent)
    if output.name == "..":
        raise ValueError("output directory must be a new child of its protected parent")
    if sys.platform != "win32":
        output.mkdir(mode=0o700)
    else:
        output.mkdir()
    token_path = output / token_filename
    sidecar_path = output / sidecar_filename
    try:
        if sys.platform == "win32":
            auth_client.protect_windows_path(output, is_dir=True)
        _write_private_file(token_path, token + "\n")
        _write_private_file(sidecar_path, json.dumps(sidecar, indent=2) + "\n")
        server.sync_auth_directory(output)
        server.sync_auth_directory(output.parent)
        server.write_auth_keys_file(registry, new_records)
    except server.AuthRegistrySyncError:
        # The registry already points at these credentials. Keep the pair.
        raise
    except Exception:
        token_path.unlink(missing_ok=True)
        sidecar_path.unlink(missing_ok=True)
        with contextlib.suppress(OSError):
            output.rmdir()
        raise


def _cap_rotation_overlap(
    updated_records: list[dict[str, Any]], *, seat: str, scope: str, now: float
) -> None:
    active_for_seat = [
        r
        for r in updated_records
        if r["seat"] == seat and _record_active_until(r) > now
    ]
    if len(active_for_seat) >= 2:
        raise ValueError(
            "only two live keys may overlap for the same principal; revoke one first"
        )
    if len(active_for_seat) == 1:
        old_rec = active_for_seat[0]
        if _record_scope(old_rec) != scope:
            raise ValueError(
                f"seat {seat!r} belongs to scope {_record_scope(old_rec)!r}, not {scope!r}"
            )
        cap_ts = now + _MAX_ROTATION_OVERLAP
        old_exp = old_rec.get("expires_at")
        if old_exp is None or float(old_exp) > cap_ts:
            old_rec["expires_at"] = cap_ts


def _validate_and_mint(
    *,
    registry: Path,
    records: list[dict[str, Any]],
    seat: str,
    scope: str,
    client_class: str | None,
    machine: str | None,
    roles: list[str],
    allowed_tools: list[str] | None,
    allowed_threads: list[str] | None,
    allowed_channels: list[str],
    allowed_recipients: list[str],
    expires_at: float | None,
    output_dir: Path,
    now: float,
    allow_rotation_cap: bool = False,
) -> tuple[str, list[dict[str, Any]]]:
    if scope not in server.VALID_SCOPES:
        raise ValueError(
            f"scope must be one of {sorted(server.VALID_SCOPES)}; admin is CLI-only"
        )
    if not server.SEAT_NAME_RE.fullmatch(seat) or server._is_forever_reserved(seat):
        raise ValueError(
            "use a canonical seat name outside the server-internal namespace"
        )

    if scope == "facade":
        if not server.FACADE_SEAT_RE.fullmatch(seat):
            raise ValueError("facade seats must use the disjoint 'ext-*' prefix")
        if roles:
            raise ValueError("facade keys cannot carry roles")
        if not allowed_channels:
            raise ValueError("facade keys require at least one --allow-channel")
        if len(set(allowed_channels)) > server._FACADE_MAX_CHANNELS:
            raise ValueError(
                f"facade keys cannot exceed {server._FACADE_MAX_CHANNELS} channels"
            )
        for ch in allowed_channels:
            if not server.CHANNEL_NAME_RE.fullmatch(ch):
                raise ValueError(f"invalid channel name: {ch!r}")
        broadcasts = server._broadcast_inboxes_from_env()
        for rec in allowed_recipients:
            if (
                not server.SEAT_NAME_RE.fullmatch(rec)
                or rec == seat
                or server.FACADE_SEAT_RE.fullmatch(rec)
                or rec.startswith("channel:")
                or rec in broadcasts
                or server._is_forever_reserved(rec)
            ):
                raise ValueError(f"invalid recipient name: {rec!r}")
        if allowed_tools is not None:
            tools_set = frozenset(allowed_tools)
            if not tools_set or not tools_set <= server.FACADE_SCOPE_TOOLS:
                raise ValueError("facade allowed_tools must be a subset of facade tools")
        machine = "external"
        client_class = "facade"
        principal_kind = "facade"
    elif scope == "service":
        if server.FACADE_SEAT_RE.fullmatch(seat):
            raise ValueError("service seats cannot use facade-reserved 'ext-*' prefix")
        if roles:
            raise ValueError("service keys cannot carry roles")
        if allowed_channels:
            raise ValueError("service keys cannot carry --allow-channel")
        if not allowed_tools:
            raise ValueError("service keys require explicit --allow-tool flags")
        tools_set = frozenset(allowed_tools)
        if not server.is_scoped_service_tools(tools_set):
            raise ValueError("provide whoami and only the explicitly needed service tools")
        if expires_at is None:
            raise ValueError("service keys require an explicit expiration")
        principal_kind = "service"
        client_class = "service"
        broadcasts = server._broadcast_inboxes_from_env()
        machine = machine or server._default_machine_from_env()
        if machine not in broadcasts:
            raise ValueError(
                f"machine {machine!r} must be one of the configured broadcast inboxes"
            )
    else:
        if server.FACADE_SEAT_RE.fullmatch(seat):
            raise ValueError("bus seats cannot use facade-reserved 'ext-*' prefix")
        principal_kind = "seat"
        client_class = client_class or "interactive"
        broadcasts = server._broadcast_inboxes_from_env()
        machine = machine or server._default_machine_from_env()
        if machine not in broadcasts:
            raise ValueError(
                f"machine {machine!r} must be one of the configured broadcast inboxes"
            )
        unknown_roles = sorted(set(roles) - server.VALID_ROLES)
        if unknown_roles:
            raise ValueError(
                f"unknown role(s) {unknown_roles!r}; expected subset of {sorted(server.VALID_ROLES)}"
            )
        if "reviewer" in roles and not allowed_threads:
            raise ValueError("reviewer role requires at least one --allow-thread")
        for ch in allowed_channels:
            if not server.CHANNEL_NAME_RE.fullmatch(ch):
                raise ValueError(f"invalid channel name: {ch!r}")
        if allowed_tools is not None:
            tools_set = frozenset(allowed_tools)
            if not tools_set or not tools_set <= server.BUS_SCOPE_TOOLS:
                raise ValueError("bus allowed_tools must be a subset of bus tools")

    updated_records = [dict(r) for r in records]
    if allow_rotation_cap:
        _cap_rotation_overlap(updated_records, seat=seat, scope=scope, now=now)
    else:
        _check_overlap_and_scope(
            records=updated_records,
            seat=seat,
            scope=scope,
            now=now,
            new_expires_at=expires_at,
            allowed_tools=frozenset(allowed_tools) if allowed_tools else None,
        )

    token, record, sidecar = server.mint_token(
        seat=seat,
        scope=scope,
        principal_kind=principal_kind,
        client_class=client_class,
        machine=machine,
        roles=roles,
        allowed_tools=allowed_tools,
        allowed_threads=allowed_threads,
        allowed_channels=allowed_channels,
        allowed_recipients=allowed_recipients,
        issued_at=now,
        expires_at=expires_at,
    )
    if any(existing["key_id"] == record["key_id"] for existing in updated_records):
        raise ValueError("generated key ID already exists, retry minting")

    all_records = [*updated_records, record]
    # Validate full registry invariants in memory before creating directories or writing disk.
    server.AuthKeyStore.validate_records(all_records)
    token_file = "service.token" if scope == "service" else "bus.token"
    sidecar_file = "service.seat.json" if scope == "service" else "bus.seat.json"
    _write_credential_bundle(
        output=output_dir,
        token_filename=token_file,
        sidecar_filename=sidecar_file,
        token=token,
        sidecar=sidecar,
        registry=registry,
        new_records=all_records,
    )
    # Re-validate on-disk registry permissions and parse via AuthKeyStore.
    server.AuthKeyStore.read_records(registry)
    return record["key_id"], all_records


class AuthAdminAuditWriteError(OSError):
    """Raised when the registry changed but writing the admin audit row failed."""


def audit_log_path(registry: Path) -> Path:
    """Return the private JSONL audit log path stored alongside a key registry."""
    return registry.parent / "auth-admin-audit.jsonl"


def _current_actor() -> str:
    try:
        raw = getpass.getuser()
    except Exception:
        raw = ""
    cleaned = "".join(ch for ch in (raw or "") if 0x20 <= ord(ch) < 0x7F)[:64]
    return cleaned or "unknown"


@contextlib.contextmanager
def _open_admin_audit_handle(registry: Path) -> Iterator[tuple[Path, int]]:
    """Open and verify the private JSONL audit log BEFORE mutating the registry."""
    log_path = audit_log_path(registry)
    _ensure_private_directory(log_path.parent)
    if log_path.is_symlink():
        raise OSError(f"refusing symlink audit log path: {log_path}")
    flags = os.O_CREAT | os.O_WRONLY | os.O_APPEND
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    fd = os.open(str(log_path), flags, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"audit log path is not a regular file: {log_path}")
        if os.name == "nt":
            auth_client.protect_windows_path(log_path, is_dir=False)
        else:
            os.chmod(log_path, 0o600)
        yield log_path, fd
    finally:
        os.close(fd)


def _write_admin_audit_row(
    fd: int,
    log_path: Path,
    *,
    event: str,
    record: dict[str, Any],
    now: float,
    previous_key_id: str | None = None,
) -> Path:
    """Write and fsync one secret-free JSONL audit row to an already-open handle."""
    row = {
        "ts": now,
        "ts_utc": _format_ts(now),
        "event": event,
        "key_id": record.get("key_id"),
        "previous_key_id": previous_key_id,
        "seat": record.get("seat"),
        "scope": _record_scope(record),
        "principal_id": record.get("principal_id"),
        "principal_kind": record.get("principal_kind"),
        "expires_at": _format_ts(record.get("expires_at")),
        "revoked_at": _format_ts(record.get("revoked_at")),
        "actor": _current_actor(),
    }
    payload = (json.dumps(row, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")
    try:
        view = memoryview(payload)
        written = 0
        while written < len(view):
            chunk = os.write(fd, view[written:])
            if chunk <= 0:
                raise OSError("short write to admin audit log")
            written += chunk
        os.fsync(fd)
    except OSError as exc:
        raise AuthAdminAuditWriteError(f"failed writing admin audit log: {log_path}") from exc
    return log_path


def _mint_service(
    args: argparse.Namespace, records: list[dict[str, Any]], now: float
) -> str:
    expires_at = _resolve_expires_at(
        expires_at=args.expires_at,
        expires_in=args.expires_in,
        now=now,
        required=True,
    )
    with _open_admin_audit_handle(args.registry) as (log_path, audit_fd):
        key_id, all_records = _validate_and_mint(
            registry=args.registry,
            records=records,
            seat=args.seat,
            scope="service",
            client_class="service",
            machine=server._default_machine_from_env(),
            roles=[],
            allowed_tools=list(args.allow_tool),
            allowed_threads=None,
            allowed_channels=[],
            allowed_recipients=[],
            expires_at=expires_at,
            output_dir=args.output_dir,
            now=now,
        )
        _write_admin_audit_row(
            audit_fd, log_path, event="key_mint_service", record=all_records[-1], now=now
        )
    return key_id


def _mint_general(
    args: argparse.Namespace, records: list[dict[str, Any]], now: float
) -> str:
    expires_at = _resolve_expires_at(
        expires_at=args.expires_at,
        expires_in=args.expires_in,
        now=now,
        required=(args.scope == "service"),
    )
    with _open_admin_audit_handle(args.registry) as (log_path, audit_fd):
        key_id, all_records = _validate_and_mint(
            registry=args.registry,
            records=records,
            seat=args.seat,
            scope=args.scope,
            client_class=args.client_class,
            machine=args.machine,
            roles=list(args.role or ()),
            allowed_tools=list(args.allow_tool) if args.allow_tool else None,
            allowed_threads=list(args.allow_thread) if args.allow_thread else None,
            allowed_channels=list(args.allow_channel or ()),
            allowed_recipients=list(args.allow_recipient or ()),
            expires_at=expires_at,
            output_dir=args.output_dir,
            now=now,
        )
        _write_admin_audit_row(
            audit_fd, log_path, event="key_mint", record=all_records[-1], now=now
        )
    return key_id


def _rotate(
    args: argparse.Namespace, records: list[dict[str, Any]], now: float
) -> str:
    existing = [r for r in records if r["seat"] == args.seat]
    if not existing:
        raise ValueError(f"no existing keys found for seat {args.seat!r}")
    active = [r for r in existing if _record_active_until(r) > now]
    if len(active) >= 2:
        raise ValueError(
            "only two live keys may overlap for the same principal; revoke one first"
        )
    template = active[-1] if active else existing[-1]
    scope = _record_scope(template)
    overlap_cap_s = (
        parse_expires_in(args.overlap)
        if args.overlap
        else float(_MAX_ROTATION_OVERLAP)
    )
    if overlap_cap_s > _MAX_ROTATION_OVERLAP:
        raise ValueError("rotation overlap cannot exceed 30d")

    expires_at = _resolve_expires_at(
        expires_at=args.expires_at,
        expires_in=args.expires_in,
        now=now,
        required=(scope == "service"),
    )
    updated_records = [dict(r) for r in records]
    previous_key_id: str | None = None
    if active:
        old_kid = active[0]["key_id"]
        previous_key_id = old_kid
        for rec in updated_records:
            if rec["key_id"] == old_kid:
                cap_ts = now + overlap_cap_s
                old_exp = rec.get("expires_at")
                if old_exp is None or float(old_exp) > cap_ts:
                    rec["expires_at"] = cap_ts

    rotated_recipients = list(template.get("allowed_recipients") or ())
    if scope == "facade":
        seat_canon, _ = server.canonicalize_sender_name(args.seat)
        rotated_recipients = [
            rec
            for rec in rotated_recipients
            if server.canonicalize_sender_name(rec)[0] != seat_canon
            and not server.FACADE_SEAT_RE.fullmatch(rec)
        ]

    with _open_admin_audit_handle(args.registry) as (log_path, audit_fd):
        key_id, all_records = _validate_and_mint(
            registry=args.registry,
            records=updated_records,
            seat=args.seat,
            scope=scope,
            client_class=template.get("client_class"),
            machine=template.get("machine"),
            roles=list(template.get("roles") or ()),
            allowed_tools=list(template.get("allowed_tools") or ()),
            allowed_threads=(
                list(template["allowed_threads"])
                if template.get("allowed_threads") is not None
                else None
            ),
            allowed_channels=list(template.get("allowed_channels") or ()),
            allowed_recipients=rotated_recipients,
            expires_at=expires_at,
            output_dir=args.output_dir,
            now=now,
            allow_rotation_cap=True,
        )
        _write_admin_audit_row(
            audit_fd,
            log_path,
            event="key_rotate",
            record=all_records[-1],
            now=now,
            previous_key_id=previous_key_id,
        )
    return key_id


def _revoke(
    registry: Path, records: list[dict[str, Any]], key_id: str, now: float
) -> None:
    if not server.KEY_ID_RE.fullmatch(key_id):
        raise ValueError("key ID has an invalid format")
    record = next((record for record in records if record["key_id"] == key_id), None)
    if record is None:
        raise ValueError("key ID is absent from the registry")
    with _open_admin_audit_handle(registry) as (log_path, audit_fd):
        revoked_at = record.get("revoked_at")
        if revoked_at is None or float(revoked_at) > now:
            record["revoked_at"] = now
            server.write_auth_keys_file(registry, records)
        else:
            server.sync_auth_directory(registry.parent)
        _write_admin_audit_row(audit_fd, log_path, event="key_revoke", record=record, now=now)


def _format_ts(ts: float | None) -> str | None:
    if ts is None:
        return None
    try:
        val = float(ts)
        if not math.isfinite(val):
            return "<out-of-range>"
        return datetime.datetime.fromtimestamp(
            val, tz=datetime.UTC
        ).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (OverflowError, OSError, ValueError, TypeError):
        return "<out-of-range>"


def _list_records(records: list[dict[str, Any]], now: float) -> list[dict[str, Any]]:
    """Return safe, secret-free key summaries (never includes tokens or secret hashes)."""
    rows: list[dict[str, Any]] = []
    for rec in records:
        exp = rec.get("expires_at")
        rev = rec.get("revoked_at")
        if rev is not None and float(rev) <= now:
            status = "revoked"
        elif exp is not None and float(exp) <= now:
            status = "expired"
        else:
            status = "active"
        rows.append(
            {
                "key_id": rec["key_id"],
                "scope": _record_scope(rec),
                "seat": rec["seat"],
                "principal_id": rec.get("principal_id", f"{_record_scope(rec)}:{rec['seat']}"),
                "client_class": rec.get("client_class", ""),
                "machine": rec.get("machine", ""),
                "status": status,
                "issued_at": _format_ts(rec.get("issued_at")),
                "expires_at": _format_ts(exp),
                "revoked_at": _format_ts(rev),
                "roles": list(rec.get("roles") or ()),
                "allowed_channels": list(rec.get("allowed_channels") or ()),
                "allowed_recipients": list(rec.get("allowed_recipients") or ()),
            }
        )
    return rows


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--registry",
        type=Path,
        required=True,
        help="path to protected auth_keys.json registry",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    mint_cmd = commands.add_parser(
        "mint",
        help="mint a bus, facade, or service key and write credentials to a new private dir",
    )
    mint_cmd.add_argument("--seat", required=True)
    mint_cmd.add_argument(
        "--scope",
        choices=sorted(server.VALID_SCOPES),
        default="bus",
        help="key scope (bus, facade, or service; admin is CLI-only)",
    )
    mint_cmd.add_argument("--client-class", default=None)
    mint_cmd.add_argument("--machine", default=None)
    mint_cmd.add_argument(
        "--role",
        action="append",
        choices=sorted(server.VALID_ROLES),
        default=[],
        help=(
            "bus key role (reviewer: thread-scoped reads via --allow-thread; "
            "operator/admin: full read_changelog visibility when no --allow-thread restriction is set)"
        ),
    )
    mint_cmd.add_argument("--allow-tool", action="append", default=[])
    mint_cmd.add_argument("--allow-thread", action="append", default=None)
    mint_cmd.add_argument(
        "--allow-channel",
        action="append",
        default=[],
        help="channel grant for bus bridge or facade keys (forbidden on service keys)",
    )
    mint_cmd.add_argument("--allow-recipient", action="append", default=[])
    mint_cmd.add_argument("--expires-at", type=float, default=None)
    mint_cmd.add_argument(
        "--expires-in",
        default=None,
        help="relative expiry duration (e.g. 30d, 24h, 90m)",
    )
    mint_cmd.add_argument("--output-dir", type=Path, required=True)

    mint_svc = commands.add_parser(
        "mint-service",
        help="write a scoped service credential to a new private directory",
    )
    mint_svc.add_argument("--seat", required=True)
    mint_svc.add_argument("--allow-tool", action="append", required=True)
    mint_svc.add_argument("--expires-at", type=float, default=None)
    mint_svc.add_argument("--expires-in", default=None)
    mint_svc.add_argument("--output-dir", type=Path, required=True)

    rotate_cmd = commands.add_parser(
        "rotate",
        help="mint a replacement key for an existing seat (max 2 live keys, <=30d overlap)",
    )
    rotate_cmd.add_argument("--seat", required=True)
    rotate_cmd.add_argument("--expires-at", type=float, default=None)
    rotate_cmd.add_argument("--expires-in", default=None)
    rotate_cmd.add_argument(
        "--overlap",
        default="30d",
        help="maximum overlap window for the previous active key (default 30d, max 30d)",
    )
    rotate_cmd.add_argument("--output-dir", type=Path, required=True)

    revoke_cmd = commands.add_parser(
        "revoke", help="revoke a key while keeping its identity record"
    )
    revoke_cmd.add_argument("--key-id", required=True)

    list_cmd = commands.add_parser(
        "list", help="list registered keys without printing secrets or hashes"
    )
    list_cmd.add_argument("--json", action="store_true", dest="as_json")

    args = parser.parse_args(argv)
    allow_init = args.command in ("mint", "mint-service")
    try:
        with _registry_lock(args.registry, allow_create_parent=allow_init):
            if not args.registry.exists():
                if allow_init:
                    records = []
                else:
                    raise FileNotFoundError(f"registry does not exist: {args.registry}")
            else:
                records = server.AuthKeyStore.read_records(args.registry)
            now = time.time()
            if args.command == "mint":
                key_id = _mint_general(args, records, now)
                print(f"Minted {args.scope} key {key_id}.")
            elif args.command == "mint-service":
                key_id = _mint_service(args, records, now)
                print(f"Minted service key {key_id}.")
            elif args.command == "rotate":
                key_id = _rotate(args, records, now)
                print(f"Rotated key for {args.seat}: new key {key_id}.")
            elif args.command == "revoke":
                _revoke(args.registry, records, args.key_id, now)
                print("Key revocation recorded.")
            elif args.command == "list":
                rows = _list_records(records, now)
                if args.as_json:
                    print(json.dumps({"keys": rows}, indent=2))
                else:
                    if not rows:
                        print("(no keys registered)")
                    for r in rows:
                        print(
                            f"{r['key_id']}  {r['status']:7s}  scope={r['scope']:7s}  "
                            f"seat={r['seat']}  expires={r['expires_at'] or 'never'}"
                        )
    except server.AuthRegistrySyncError:
        print(
            "Registry replaced, but directory sync failed. Check the registry before retrying.",
            file=sys.stderr,
        )
        return 1
    except AuthAdminAuditWriteError:
        print(
            "Registry updated, but writing the admin audit log failed. Check the registry before retrying.",
            file=sys.stderr,
        )
        return 1
    except (OSError, ValueError, TypeError, KeyError, auth_client.BusAuthConfigError) as exc:
        # Registry parsing or OS errors may include filesystem paths or record data;
        # emit only the exception class name to stderr, plus the KEY_ID_RE-validated
        # key_id and fixed reason code when the parser attached them.
        rejected_id = getattr(exc, "registry_key_id", None)
        reason = getattr(exc, "registry_reason", None)
        if isinstance(rejected_id, str) and isinstance(reason, str):
            print(
                f"Bus key administration failed ({type(exc).__name__}): "
                f"registry record key_id={rejected_id} rejected (reason={reason}).",
                file=sys.stderr,
            )
        else:
            print(f"Bus key administration failed ({type(exc).__name__}).", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
