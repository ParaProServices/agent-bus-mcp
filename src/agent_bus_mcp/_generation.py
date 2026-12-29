# SPDX-License-Identifier: Apache-2.0
"""Journaled listener identity publication. No key or pin bytes in intent records."""

import hmac
import os
import secrets
import time
from contextlib import ExitStack
from functools import lru_cache
from types import MappingProxyType

from . import _journal as journal
from . import _paths as paths
from . import _private_io as io
from . import _proof, _schema
from ._errors import Exit, ManagedError, check, match, require_present
from ._proof import derive_pin

__all__ = [
    "load_generation_view",
    "derive_pin",
    "rotate_listener_key",
    "refresh_pin",
    "retire_listener_key",
]


def _pin(key, kid, generation):
    return io.decode(_proof.encode_pin_document(generation, derive_pin(key, kid)))


def _key(root, g):
    check(type(g) is int and 1 <= g < 2**31, "invalid_generation")
    return root / "listener" / f"bik.{g}"


def _keys(root, profile):
    result = {}
    for g in profile["listener"].values():
        if g is not None:
            data = io.load(_key(root, g))
            check(len(data) == 32, "invalid_listener_key")
            result[g] = data
    return MappingProxyType(result)


def _signature(path):
    info = io.identity(path)
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


@lru_cache(maxsize=1)
def _generations(root, profile_bytes):
    profile = io.decode(profile_bytes)
    check(io.canonical(profile) == profile_bytes)
    paths.validate(profile, root, profile["bus_epoch"])
    return tuple(g for g in profile["listener"].values() if g is not None)


@lru_cache(maxsize=1)
def _cached_view(root, stamp, profile_bytes, pairs):
    # Include the full validated publication in the cache key, even on coarse filesystems.
    check(all(len(key) == 32 for _, key in pairs), "invalid_listener_key")
    return MappingProxyType(dict(pairs))


def _read_view(root):
    path = root / "profile.json"
    raw = io.load(path)
    gens = _generations(root, raw)
    files = [path, *(_key(root, g) for g in gens)]
    stamps = tuple(map(_signature, files))
    values = (raw, *(io.load(p) for p in files[1:]))
    if tuple(map(io.sha, values)) != tuple(map(io.digest, files)) or stamps != tuple(
        map(_signature, files)
    ):
        return None
    return _cached_view(root, stamps, raw, tuple(zip(gens, values[1:], strict=True)))


def load_generation_view(state_root):
    """Read one verified publication without acquiring the writer lease."""
    ticket = state_root / "journal/maintenance.json"
    for attempt in range(5):
        match(not ticket.exists())
        before = _signature(state_root / "profile.json")
        try:
            view = _read_view(state_root)
        except (FileNotFoundError, ManagedError) as exc:
            if before == _signature(state_root / "profile.json") and getattr(
                exc, "code", None
            ) not in ("unstable read", "unstable handle"):
                raise
        else:
            if view is not None and not ticket.exists():
                return view
        time.sleep(0.004 * (attempt + 1))
    raise ManagedError("bus_busy", 1)


def _registry(root, row):
    from .auth_server import AuthKeyStore

    registry = io.decode(io.load(root / "auth/auth_keys.json", limit=4 * 1024**2))
    check(registry["version"] == 1)
    AuthKeyStore.validate_records(registry["keys"])
    record = require_present(next((k for k in registry["keys"] if k["key_id"] == row["key_id"]), None))
    check(record["seat"] == row["seat"])
    now = time.time()
    check(all(record.get(k) is None or record[k] > now for k in ("revoked_at", "expires_at")))
    return record


def _bundle(root, row, key, g):
    from .auth_client import TOKEN_RE, expected_server_roles_for

    role, seat, kid = row["role"], row["seat"], row["key_id"]
    token, side, pin = paths.role_paths(root, seat, role)
    owner = root / "ownership" / f"{seat}.{role}.json"
    doc = io.read(owner)
    check(doc["v"] == 1 and doc["owner"] == paths.owner())
    match(all(doc[k] == row[k] for k in ("role", "seat", "key_id")))
    record = _registry(root, row)
    check(record["client_class"] in expected_server_roles_for(role))
    check(record["scope"] == ("service" if role == "service" else "bus"))
    for path in (token, side):
        match(doc["files"][path.relative_to(root).as_posix()] == io.digest(path))
    parsed = TOKEN_RE.fullmatch(io.load(token).strip().decode("ascii"))
    check(
        parsed
        and parsed[1] == kid
        and hmac.compare_digest(io.sha(parsed[2].encode()), record["secret_sha256"])
    )
    check(io.decode(io.load(side)) == dict(seat=seat, role=role, kid=kid))
    data = _pin(key, kid, g)
    name = pin.relative_to(root).as_posix()
    new = io.sha(io.canonical(data))
    match(io.digest(pin) in (doc["files"][name], new))
    doc["files"][name] = new
    doc["bik_gen"] = g
    return [(pin, data), (owner, doc)]


def _enrollment(profile, seat, role):
    row = next((r for r in profile["seats"] if (r["seat"], r["role"]) == (seat, role)), None)
    check(row, "missing_enrollment")
    return row


def _digest(obj):
    return io.sha(io.canonical(obj))


def _plan(root, profile, kind, g, seat, role, force):
    current = profile["listener"]
    active, old = current["active_gen"], current["retiring_gen"]
    keys = _keys(root, profile)
    key = _key(root, g)
    changes = []
    before = _digest(profile)
    if kind == "rotate":
        if g == active:
            return None
        match(g == active + 1 and old is None and not os.path.lexists(key))
        current.update(active_gen=g, retiring_gen=active)
    elif kind == "retire":
        receipt = root / "journal" / f"retired-{g}.json"
        if old is None and receipt.exists() and not os.path.lexists(key):
            match(io.read(receipt) == dict(v=1, generation=g, epoch=profile["bus_epoch"]))
            return None
        match(g == old and g != active)
        for row in profile["seats"]:
            if row["bik_gen"] == g:
                match(force is True)
                # Keep the stale pin unusable until its owner explicitly refreshes it.
                row["bik_gen"] = active
        current["retiring_gen"] = None
    else:
        row = _enrollment(profile, seat, role)
        for path, obj in _bundle(root, row, keys[g], g):
            changes.append(
                dict(path=path.relative_to(root).as_posix(), old=io.digest(path), new=_digest(obj))
            )
        if row["bik_gen"] == g and all(c["old"] == c["new"] for c in changes):
            return None
        row["bik_gen"] = g
    return journal.intent(
        kind,
        "staging",
        generation=g,
        force=force,
        seat=seat,
        role=role,
        old_sha256=before,
        new_sha256=_digest(profile),
        profile=profile,
        changes=changes,
        owned_paths=[
            "profile.json",
            key.relative_to(root).as_posix(),
            *[c["path"] for c in changes],
        ],
        key_sha256=None if kind == "rotate" else io.digest(key),
        prior_keys={str(n): io.sha(data) for n, data in keys.items()},
        key_id=row["key_id"] if kind == "refresh" else None,
    )


def _stage(root, ticket, entry):
    g = entry["generation"]
    path = _key(root, g)
    if entry["kind"] == "rotate" and not os.path.lexists(path):
        # An absent unpublished key has no consumer. Replace only the intended digest.
        key = secrets.token_bytes(32)
        journal.save(ticket, entry, key_sha256=io.sha(key))
        io.publish(path, [key], overwrite=False)
    match(io.digest(path) == entry["key_sha256"])
    if entry["kind"] == "refresh":
        row = _enrollment(entry["profile"], entry["seat"], entry["role"])
        changes = _bundle(root, row, io.load(path), g)
        for (dest, obj), item in zip(changes, entry["changes"], strict=True):
            match(item["path"] == dest.relative_to(root).as_posix() and item["new"] == _digest(obj))
            actual = io.digest(dest)
            if actual != item["new"]:
                match(actual == item["old"])
                io.persist(dest, obj)
    journal.save(ticket, entry, phase="publishing")


def _publish(root, ticket, entry, actual):
    profile = entry["profile"]
    g = entry["generation"]
    key = _key(root, g)
    match(_digest(profile) == entry["new_sha256"])
    match(actual in (entry["old_sha256"], entry["new_sha256"]))
    for number, digest in entry["prior_keys"].items():
        if entry["phase"] == "complete" and entry["kind"] == "retire" and int(number) == g:
            continue
        match(io.digest(_key(root, int(number))) == digest)
    if entry["phase"] == "staging":
        match(actual == entry["old_sha256"])
        _stage(root, ticket, entry)
    if entry["phase"] == "publishing":
        match(io.digest(key) == entry["key_sha256"])
        if entry["kind"] == "refresh":
            row = _enrollment(profile, entry["seat"], entry["role"])
            match(entry["key_id"] == row["key_id"])
            _bundle(root, row, io.load(key), g)
        for item in entry["changes"]:
            match(io.digest(io.relative(root, item["path"])) == item["new"])
        _keys(root, profile)
        match(io.digest(root / "profile.json") == actual)
        if actual != entry["new_sha256"]:
            io.persist(root / "profile.json", profile)
        journal.save(ticket, entry, phase="complete")
    match(io.digest(root / "profile.json") == entry["new_sha256"])
    if entry["kind"] != "retire":
        match(io.digest(key) == entry["key_sha256"])
    if entry["kind"] == "retire":
        match(g not in profile["listener"].values())
        if os.path.lexists(key):
            match(io.digest(key) == entry["key_sha256"])
            io.remove(key)
        io.persist(
            root / "journal" / f"retired-{g}.json",
            dict(v=1, generation=g, epoch=profile["bus_epoch"]),
        )
    io.remove(ticket)


def _publication_boundary(root, locks):
    # Offline maintenance excludes publication. Live serve consumes the certificate
    # and holds the lease itself. An orphaned active marker is insufficient.
    path = root / ".maintenance.lock"
    if (root / "health/clean_shutdown.json").exists():
        locks.enter_context(io.lease(path))
        return False
    match((root / "health/active.json").exists() and path.exists())
    try:
        lease = io.lease(path)
    except ManagedError as error:
        if error.exit_code != Exit.CONFLICT:
            raise
        return True
    lease.close()
    raise ManagedError("unclean")


def _change(root, kind, g, apply, seat=None, role=None, force=False):
    if (root / "health/clean_shutdown.json").exists():
        check(_schema.preflight(root / "bus.db") == _schema.SCHEMA_VERSION)
    ticket = root / "journal/generation.json"
    with ExitStack() as locks:
        live = not (root / "health/clean_shutdown.json").exists()
        if apply or live:
            live = _publication_boundary(root, locks)
        if apply:
            if kind == "refresh":
                locks.enter_context(io.lease(root / "auth/.auth_keys.json.lock"))
            locks.enter_context(io.lease(root / ".generation.lock"))
        match(not (root / "journal/maintenance.json").exists())
        match(
            not (root / "health/blocked.json").exists()
            and (live or (root / "health/clean_shutdown.json").exists())
        )
        if live:
            epoch = io.read(root / "health/active.json")["bus_epoch"]
        else:
            with _schema.inspect(root / "bus.db") as conn:
                epoch = _schema.epoch_of(conn)
        profile = paths.profile(root, epoch)
        actual = _digest(profile)
        active = profile["listener"]["active_gen"]
        entry = journal.pending(ticket, {kind}, seat=seat, role=role, force=force)
        if g is None:
            g = entry["generation"] if entry else active + int(kind == "rotate")
        _key(root, g)
        io.reserve(root, root / "listener", root / "journal")
        if kind == "refresh":
            io.reserve(root / "ownership", paths.role_paths(root, seat, role)[0].parent)
        if entry:
            match(
                g == entry["generation"] and entry["phase"] in ("staging", "publishing", "complete")
            )
            paths.validate(entry["profile"], root, epoch)
        else:
            entry = _plan(root, profile, kind, g, seat, role, force)
            if apply and entry:
                journal.save(ticket, entry)
        if apply and entry:
            _publish(root, ticket, entry, actual)
        return dict(
            v=1,
            ok=True,
            changed=bool(apply and entry),
            planned=bool(not apply and entry),
            generation=g,
        )


def rotate_listener_key(state_root, *, target_gen=None, apply=False):
    return _change(state_root, "rotate", target_gen, apply)


def refresh_pin(state_root, *, seat, role, apply=False):
    return _change(state_root, "refresh", None, apply, seat, role)


def retire_listener_key(state_root, *, generation, apply=False, force=False):
    check(generation is not None and type(force) is bool)
    return _change(state_root, "retire", generation, apply, force=force)
