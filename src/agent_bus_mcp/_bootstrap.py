# SPDX-License-Identifier: Apache-2.0
"""Shared init/setup entry point. Only a published, verified profile commits setup."""

import json
import secrets
from contextlib import ExitStack, suppress
from dataclasses import dataclass
from pathlib import Path

from . import _audit_health as health
from . import _coordinator as coord
from . import _journal as journal
from . import _paths as paths
from . import _private_io as io
from . import _restore as recovery
from . import _schema as schema
from ._errors import ManagedError, check, match

__all__ = ["Spec", "ensure_initialized"]
DEFAULT_BUS = "127.0.0.1:8765"


@dataclass(frozen=True)
class Spec:
    root: Path
    bus: str | None = None
    audit_checkpoint_dir: Path | None = None
    security_alert_recipients: list[str] | None = None
    dark_reader_notify: str | None = None
    read_byte_budget: int | None = None


def _settings(spec: Spec, profile=None):
    p = profile or dict(
        v=1,
        state_root=str(spec.root),
        owner=paths.owner(),
        bus=DEFAULT_BUS,
        bus_epoch="0" * 32,
        listener=dict(active_gen=1, retiring_gen=None),
        seats=[],
        machine="fleet-primary",
        broadcast_inboxes=["fleet-primary", "fleet-secondary"],
        audit_checkpoint_dir=str(spec.root / "audit"),
        security_alert_recipients=[],
        dark_reader_notify="",
        read_byte_budget=24000,
    )
    if spec.audit_checkpoint_dir is not None:
        value = str(spec.audit_checkpoint_dir)
        match(not profile or profile["audit_checkpoint_dir"] == value)
        p["audit_checkpoint_dir"] = value
    for key in (
        "bus",
        "security_alert_recipients",
        "dark_reader_notify",
        "read_byte_budget",
    ):
        value = getattr(spec, key)
        if value is not None:
            match(not profile or p[key] == value)
            p[key] = value
    return paths.validate(p, spec.root, p["bus_epoch"])


def _plan(spec):
    root = paths.resolve_root(state_root=spec.root)
    db = root / "bus.db"
    version = schema.preflight(db)
    ticket = root / "journal/maintenance.json"
    entry = journal.pending(ticket, {"bootstrap", "adopt", "upgrade"})
    if entry and entry["kind"] != "upgrade":
        profile = _settings(spec, entry["profile"])
        match(
            entry["phase"]
            in {
                "snapshot",
                "archiving_prior_epoch",
                "staging",
                "post_ddl_awaiting_genesis",
                "publishing",
            }
        )
        return profile, entry, "resume"
    if (root / "profile.json").exists():
        check(version in schema.MANAGED_VERSIONS)
        with schema.inspect(db) as conn:
            schema.validate(conn, version)
            profile = _settings(spec, paths.profile(root, schema.epoch_of(conn)))
        check((root / "health/clean_shutdown.json").exists(), "unclean")
        recovery.verify_store(root, profile)
        if entry or version == schema.LEGACY_MANAGED_VERSION:
            return profile, entry, "upgrade"
        return profile, None, None
    check(version not in schema.MANAGED_VERSIONS, "missing profile")
    profile = _settings(spec)
    directory = Path(profile["audit_checkpoint_dir"])
    io.reserve(io.inspect_parent(root), io.inspect_parent(directory))
    check(not (root / "listener/bik.1").exists(), "unowned key")
    if version is None:
        recovery.empty(root, directory)
        check(not (root / "auth/auth_keys.json").exists())
    else:
        with schema.inspect(db) as conn:
            schema.validate(conn, False)
    return profile, None, "bootstrap" if version is None else "adopt"


def _backup(root, ticket, entry):
    dest = root / "backups" / ("pre-v1-" + entry["op_id"] + ".db")
    seal = dest.with_suffix(".json")
    if not seal.exists():
        if dest.exists():
            io.remove(dest)
        manifest = schema.snapshot(root / "bus.db", dest)
        io.persist(seal, manifest)
    check(io.read(seal)["sha256"] == io.digest(dest))
    recovery.plan_archive(root, ticket, entry, None)


def _stage(root, ticket, entry):
    db = root / "bus.db"
    if entry["kind"] == "adopt":
        source = root / "backups" / ("pre-v1-" + entry["op_id"] + ".db")
        check(io.digest(source) == io.read(source.with_suffix(".json"))["sha256"])
        if not db.exists():
            recovery.copy(source, db)
    elif not db.exists():
        stage = root / "journal" / (entry["op_id"] + ".db")
        if stage.exists():
            io.remove(stage)
        schema.stage_fresh_v0_db(stage)
        io.move(stage, db)
    schema.migrate(db, entry["profile"]["bus_epoch"])
    registry = root / "auth/auth_keys.json"
    if not registry.exists():
        io.replace(registry, (json.dumps({"version": 1, "keys": []}, indent=2) + "\n").encode())
    key = root / "listener/bik.1"
    if not key.exists():
        io.publish(key, [secrets.token_bytes(32)], overwrite=False)
    check(len(io.load(key)) == 32)
    journal.save(ticket, entry, phase="post_ddl_awaiting_genesis", bik_sha256=io.digest(key))


def _upgrade(root, profile, entry):
    """Replace bus.db with its migrated copy, then rebind the wake coordinators.

    The ticket names the replaced file, so an interruption after the swap resumes
    here. Every other command refuses the store until the ticket is gone.
    """
    db = root / "bus.db"
    ticket = root / "journal/maintenance.json"
    epoch = profile["bus_epoch"]
    with ExitStack() as locks:
        locks.enter_context(io.lease(root / ".generation.lock"))
        seats = recovery.lock_coordinator(
            locks, root, coord.coordinator_root(root) / coord.epoch16(epoch)
        )
        if schema.preflight(db) == schema.LEGACY_MANAGED_VERSION:
            if any(db.with_name(db.name + s).exists() for s in ("-wal", "-shm")):
                health.settle_wal(db)  # a read-only client leaves these after a clean stop
            if not entry:
                snap = root / "backups" / ("pre-v2-" + secrets.token_hex(6) + ".db")
                io.private(snap.parent)
                io.persist(snap.with_suffix(".json"), schema.snapshot(db, snap))
            entry = journal.intent(
                "upgrade", "staging", prior_bus_db_id=coord.bus_db_identity(root)
            )
            journal.save(ticket, entry)
            try:
                schema.migrate(db, epoch)
            except Exception:
                # Nothing was replaced: leave the store usable by the previous build.
                with suppress(ManagedError, OSError):
                    if schema.preflight(db) == schema.LEGACY_MANAGED_VERSION:
                        io.remove(ticket)
                raise
        refused = coord.rebind_bus_db(root, epoch, seats, entry["prior_bus_db_id"])
        recovery.verify_store(root, profile)
        io.remove(ticket)
    return refused


def _apply(spec):
    root = spec.root
    profile, entry, action = _plan(spec)
    if not action:
        return False, []
    if action == "upgrade":
        return True, _upgrade(root, profile, entry)
    directory = Path(profile["audit_checkpoint_dir"])
    for key in paths.DIRECTORIES:
        io.private(root / key)
    io.private(directory)
    ticket = root / "journal/maintenance.json"
    if not entry:
        profile["bus_epoch"] = secrets.token_hex(16)
        entry = journal.intent(
            action,
            "snapshot" if action == "adopt" else "staging",
            profile=profile,
            owned_paths=["bus.db", "listener/bik.1", "profile.json"],
            new_sha256=io.sha(io.canonical(profile)),
        )
        journal.save(ticket, entry)
    match(entry["new_sha256"] == io.sha(io.canonical(profile)))
    if entry["phase"] == "snapshot":
        _backup(root, ticket, entry)
    if entry["phase"] == "archiving_prior_epoch":
        recovery.archive(root, ticket, entry)
    if entry["phase"] == "staging":
        _stage(root, ticket, entry)
    match(entry["bik_sha256"] == io.digest(root / "listener/bik.1"))
    recovery.publish(root, ticket, entry)
    return True, []


def ensure_initialized(spec, apply=False):
    _, _, action = _plan(spec)
    changed, refused = False, []
    if action and apply:
        root = io.private(spec.root)
        with io.lease(root / ".bootstrap.lock"), io.lease(root / ".maintenance.lock"):
            changed, refused = _apply(spec)
    result = dict(
        v=1,
        ok=True,
        changed=changed,
        planned=bool(action and not apply),
        actions=[action] if action else [],
        host_pre_sha256=None,
        host_post_sha256=None,
        readiness="offline",
    )
    if refused:
        result["coordinator_not_rebound"] = refused
    return result
