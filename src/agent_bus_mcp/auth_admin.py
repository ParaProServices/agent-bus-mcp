# SPDX-License-Identifier: Apache-2.0
"""Offline Stage-1 key administration for a protected POSIX registry."""

from __future__ import annotations

import argparse
import contextlib
import json
import math
import os
import stat
import sys
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from agent_bus_mcp import auth_server as server

_MAX_ROTATION_OVERLAP = 30 * 24 * 60 * 60


def _check_private_directory(path: Path) -> None:
    if (
        not path.is_absolute()
        or ".." in path.parts
        or path.resolve(strict=True) != path
    ):
        raise ValueError("use an absolute directory path without symlinks or traversal")
    info = path.stat()
    if (
        not stat.S_ISDIR(info.st_mode)
        or info.st_uid != os.getuid()
        or info.st_mode & 0o077
    ):
        raise PermissionError("directory must be private and owned by the current user")


@contextlib.contextmanager
def _registry_lock(registry: Path) -> Iterator[None]:
    import fcntl

    _check_private_directory(registry.parent)
    lock = registry.with_name(f".{registry.name}.lock")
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


def _write_private_file(path: Path, content: str) -> None:
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        stream.write(content)
        stream.flush()
        os.fsync(stream.fileno())


def _mint_service(
    args: argparse.Namespace, records: list[dict[str, Any]], now: float
) -> str:
    if not server.SEAT_NAME_RE.fullmatch(args.seat) or server._is_forever_reserved(
        args.seat
    ):
        raise ValueError(
            "use a canonical service name outside the server-internal namespace"
        )
    allowed_tools = frozenset(args.allow_tool)
    if not server.is_scoped_service_tools(allowed_tools):
        raise ValueError("provide whoami and only the explicitly needed service tools")
    if not math.isfinite(args.expires_at) or args.expires_at <= now:
        raise ValueError("expiration must be a finite future Unix timestamp")

    active = []
    for record in records:
        if record["seat"] != args.seat:
            continue
        if record.get("principal_kind") != "service":
            raise ValueError("a seat credential already uses this service name")
        expiry = record.get("expires_at")
        revoked = record.get("revoked_at")
        active_until = min(
            float(value) for value in (expiry, revoked, math.inf) if value is not None
        )
        if active_until > now:
            if not allowed_tools.issubset(record.get("allowed_tools") or ()):
                raise ValueError(
                    "a replacement key must stay within the active service tool scope"
                )
            active.append(active_until)
    if len(active) >= 2 or (
        active and min(active[0], args.expires_at) - now > _MAX_ROTATION_OVERLAP
    ):
        raise ValueError("only two live service keys may overlap, for at most 30 days")

    output = args.output_dir
    _check_private_directory(output.parent)
    if output.name == "..":
        raise ValueError("output directory must be a new child of its protected parent")
    token, record, sidecar = server.mint_token(
        seat=args.seat,
        principal_kind="service",
        client_class="service",
        allowed_tools=allowed_tools,
        issued_at=now,
        expires_at=args.expires_at,
    )
    if any(existing["key_id"] == record["key_id"] for existing in records):
        raise ValueError("generated key ID already exists, retry minting")
    output.mkdir(mode=0o700)
    token_path = output / "service.token"
    sidecar_path = output / "service.seat.json"
    try:
        _write_private_file(token_path, token + "\n")
        _write_private_file(sidecar_path, json.dumps(sidecar) + "\n")
        server.sync_auth_directory(output)
        server.sync_auth_directory(output.parent)
        server.write_auth_keys_file(args.registry, [*records, record])
    except server.AuthRegistrySyncError:
 # The registry already points at these credentials. Keep the pair.
        raise
    except Exception:
        token_path.unlink(missing_ok=True)
        sidecar_path.unlink(missing_ok=True)
        output.rmdir()
        raise
    return record["key_id"]


def _revoke(
    registry: Path, records: list[dict[str, Any]], key_id: str, now: float
) -> None:
    if not server.KEY_ID_RE.fullmatch(key_id):
        raise ValueError("key ID has an invalid format")
    record = next((record for record in records if record["key_id"] == key_id), None)
    if record is None:
        raise ValueError("key ID is absent from the registry")
    revoked_at = record.get("revoked_at")
    if revoked_at is None or float(revoked_at) > now:
        record["revoked_at"] = now
        server.write_auth_keys_file(registry, records)
    else:
        server.sync_auth_directory(registry.parent)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--registry",
        type=Path,
        required=True,
        help="existing protected auth key registry",
    )
    commands = parser.add_subparsers(dest="command", required=True)
    mint = commands.add_parser(
        "mint-service",
        help="write a scoped service credential to a new private directory",
    )
    mint.add_argument("--seat", required=True)
    mint.add_argument("--allow-tool", action="append", required=True)
    mint.add_argument(
        "--expires-at", type=float, required=True, help="UTC Unix timestamp"
    )
    mint.add_argument("--output-dir", type=Path, required=True)
    revoke = commands.add_parser(
        "revoke", help="revoke a key while keeping its identity record"
    )
    revoke.add_argument("--key-id", required=True)
    args = parser.parse_args(argv)
    if os.name != "posix":
        print(
            "Bus key administration requires the protected POSIX registry host.",
            file=sys.stderr,
        )
        return 1
    try:
        with _registry_lock(args.registry):
            records = server.AuthKeyStore.read_records(args.registry)
            now = time.time()
            if args.command == "mint-service":
                key_id = _mint_service(args, records, now)
                print(f"Minted service key {key_id}.")
            else:
                _revoke(args.registry, records, args.key_id, now)
                print("Key revocation recorded.")
    except server.AuthRegistrySyncError:
        print(
            "Registry replaced, but directory sync failed. Check the registry before retrying.",
            file=sys.stderr,
        )
        return 1
    except (OSError, ValueError, TypeError, KeyError) as exc:
 # Registry parsing errors may include filesystem or record data.
        print(f"Bus key administration failed ({type(exc).__name__}).", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
