# SPDX-License-Identifier: Apache-2.0
"""Verify offline restore's proof of custody, including interrupted publication."""

import os
import shutil
import sqlite3
from contextlib import closing

import pytest
from _v030_fixtures import initialized
from test_v030_restore import export
from test_v031_coordinator import SEAT, create_hot_journal, emit, open_seat

from agent_bus_mcp import _coordinator as coord
from agent_bus_mcp import _journal as journal
from agent_bus_mcp import _private_io as io
from agent_bus_mcp import _restore as restore
from agent_bus_mcp import _schema as schema
from agent_bus_mcp._errors import Exit, ManagedError
from agent_bus_mcp._write_admission import WriteAdmission


def hashes(root, *, exclude=None):
    return {
        p.relative_to(root).as_posix(): io.sha(p.read_bytes())
        for p in root.rglob("*")
        if p.is_file() and (exclude is None or not p.is_relative_to(exclude))
    }


def test_backup_non_destructive_byte_identical(spec):
    initialized(spec)
    _, _, db = open_seat(spec)
    with closing(coord.open_coordinator_rw(db, busy_timeout_ms=150)) as c:
        c.execute("UPDATE coordinator_meta SET value='1:999' WHERE key='bus_db_id'")
    root = spec.root
    out = root / "backups/exports" / "drift"
    before = hashes(root, exclude=out)
    with pytest.raises(ManagedError, match="coordinator_identity_mismatch"):
        restore.backup(root, root / "backups/exports" / "refused", apply=True)
    before = hashes(root, exclude=out)
    manifest = restore.backup(root, out, apply=True, allow_coordinator_device_drift=True)
    assert hashes(root, exclude=out) == before
    assert io.read(manifest)["coordinator_device_drift"] is True
    exported = out / db.relative_to(root)
    with closing(coord.open_coordinator_ro(exported)) as conn:
        assert conn.execute(
            "SELECT value FROM coordinator_meta WHERE key='bus_db_id'"
        ).fetchone() == ("1:999",)


def _export_pair(spec):
    first, last = export(spec, "first"), export(spec, "last")
    return first, last, {p.parent.name: io.digest(p) for p in (first, last)}


def test_restore_and_backup_empty_coordinator_with_lingering_journal(spec):
    initialized(spec)
    root = spec.root
    epoch, sdir, db = open_seat(spec)
    io.remove(db)
    io.create(db)
    rollback = db.with_name(db.name + "-journal")
    raw = b"\x00" * 512
    if os.name == "nt":
        rollback.write_bytes(raw)  # SQLite creates the journal with an inherited DACL.
    else:
        io.create(rollback, raw)

    first, last, authority = _export_pair(spec)
    assert not (last.parent / db.relative_to(root)).exists()
    assert db.stat().st_size == 0 and rollback.read_bytes() == raw
    assert restore.restore(root, first, last, authority, apply=True)["changed"]
    archive = root / "archives" / epoch
    assert io.load(archive / "pre-recovery" / f"{SEAT}-journal.bak") == raw
    assert io.load(archive / "coordinator" / "local" / rollback.relative_to(root / "coordinator")) == raw
    assert not sdir.exists()


@pytest.mark.parametrize("key, rows", [
    ("coordinator_seats", ["seat-a"]),
    ("coordinator_seats", [{"seat": 42, "state": "raw_captured"}]),
    ("services_archive_entries", ["services/managed.json"]),
    ("services_archive_entries", [{"path": 42, "pre_sha256": "a" * 64, "state": "pending"}]),
])
def test_restore_journal_rejects_malformed_archive_rows(tmp_path, key, rows):
    entry = journal.intent("restore", "quarantining_coordinator", **{key: rows})
    with pytest.raises(ManagedError) as caught:
        journal.validate(tmp_path / "journal" / "maintenance.json", entry)
    assert caught.value.exit_code == Exit.CONFLICT


def _disposition(root, evidence):
    path = root / "decision.json"
    io.persist(
        path,
        dict(
            v=1,
            archive_id=evidence["archive_id"],
            old_epoch=evidence["old_epoch"],
            source_export_epoch=evidence["source_export_epoch"],
            unresolved_sha256=io.digest(root / "journal/unresolved-wakes.json"),
            decision="acknowledge_and_re_enumerate_from_zero",
            operator_note="Reviewed custody",
        ),
    )
    return path


def _history(sdir, epoch):
    row = emit(epoch)
    raw = (
        io.canonical(dict(row, intent_id=coord.compute_intent_id(row), classified_at=2.0))
        + b'{"torn":'
    )
    io.create(sdir / "unresolved_emits.jsonl", raw)
    return row, raw


def test_restore_crash_resumable_disposition_and_service_lock(spec, monkeypatch):
    initialized(spec)
    root = spec.root
    epoch, sdir, db = open_seat(spec)
    row, raw = _history(sdir, epoch)
    io.persist(sdir / "emit_intent.json", row)
    first, last, authority = _export_pair(spec)
    snapshots = hashes(last.parent)
    # Leave SQLite's actual hot journal for restore's physical recovery.
    hot = create_hot_journal(db)
    hot_bytes = hot.read_bytes()
    original = restore._commit_quarantine

    def crash(db_path, preimage):
        original(db_path, preimage)
        raise InterruptedError("crash after quarantine commit")

    with monkeypatch.context() as hook:
        hook.setattr(restore, "_commit_quarantine", crash)
        with pytest.raises(InterruptedError):
            restore.restore(root, first, last, authority, apply=True)
    ticket = root / "journal/maintenance.json"
    assert io.read(ticket)["phase"] == "quarantining_coordinator"
    with pytest.raises(ManagedError, match="operator_disposition_required"):
        restore.restore(root, first, last, authority, apply=True)
    assert io.read(ticket)["phase"] == "awaiting_disposition"
    with closing(coord.open_coordinator_ro(db)) as c:
        assert c.execute("SELECT writer_gen,lease_state FROM writer_lease").fetchone() == (
            1,
            "quarantined",
        )
        assert c.execute("SELECT count(*) FROM spill WHERE x=zeroblob(4096)").fetchone() == (70,)
    unresolved = io.read(root / "journal/unresolved-wakes.json")
    (item,) = unresolved["items"]
    assert [source["origin"] for source in item["sources"]] == ["local", "export"]
    assert item["source"] == "both" and item["intent_id"] == coord.compute_intent_id(row)
    disposition = _disposition(root, unresolved)
    publisher = restore._atomic_noclubber_publish

    def crash_disposition(path, data, op_id):
        result = publisher(path, data, op_id)
        if path.name == "disposition.json":
            import os

            os.link(path, path.with_name(f"{path.name}.tmp.{op_id}"))
            raise InterruptedError("crash after linking disposition")
        return result

    with monkeypatch.context() as hook:
        hook.setattr(restore, "_atomic_noclubber_publish", crash_disposition)
        with pytest.raises(InterruptedError):
            restore.restore(root, first, last, authority, apply=True, disposition=disposition)
    assert restore.restore(root, first, last, authority, apply=True)["changed"]
    assert not restore.restore(root, first, last, authority, apply=True)["changed"]
    arc = root / "archives" / epoch
    assert io.load(arc / "pre-recovery" / f"{SEAT}-journal.bak") == hot_bytes
    for origin in ("local", "export"):
        ledger = (
            arc / "coordinator" / origin / coord.epoch16(epoch) / SEAT / "unresolved_emits.jsonl"
        )
        assert io.load(ledger) == raw
    assert not sdir.exists() and hashes(last.parent) == snapshots


def test_export_only_custody_and_complete_invalid_row(spec):
    initialized(spec)
    root = spec.root
    epoch, sdir, _ = open_seat(spec)
    row, raw = _history(sdir, epoch)
    first, last, authority = _export_pair(spec)
    io.replace(sdir / "unresolved_emits.jsonl", b"broken complete row\n" + raw)
    with pytest.raises(ManagedError, match="corrupt_coordinator_seat_state") as caught:
        restore.restore(root, first, last, authority, apply=True)
    assert caught.value.exit_code == Exit.REFUSED
    with closing(coord.open_coordinator_ro(sdir / "coordinator.sqlite3")) as conn:
        assert conn.execute("SELECT writer_gen FROM writer_lease").fetchone() == (0,)
    # Simulate an empty target at the same canonical path using the attested exports.
    io.remove(root / "journal/maintenance.json")
    shutil.rmtree(root / "coordinator")
    for name in ("auth", "listener", "ownership", "audit", "health"):
        shutil.rmtree(root / name)
    io.remove(root / "profile.json")
    io.remove(root / "bus.db")
    shutil.rmtree(spec.audit_checkpoint_dir)
    immutable = hashes(last.parent)
    with pytest.raises(ManagedError, match="operator_disposition_required"):
        restore.restore(root, first, last, authority, apply=True)
    unresolved = io.read(root / "journal/unresolved-wakes.json")
    (item,) = unresolved["items"]
    assert unresolved["old_epoch"] is None and unresolved["source_export_epoch"] == epoch
    assert item["source"] == "export" and item["intent_id"] == coord.compute_intent_id(row)
    assert restore.restore(
        root, first, last, authority, apply=True, disposition=_disposition(root, unresolved)
    )["changed"]
    assert hashes(last.parent) == immutable


def test_restore_service_handoff_and_runtime_lock(spec, monkeypatch):
    initialized(spec)
    root = spec.root
    args = _export_pair(spec)
    with io.lease(root / ".service_runtime.lock"):
        with pytest.raises(ManagedError) as caught:
            restore.restore(root, *args, apply=True)
    assert caught.value.exit_code == Exit.CONFLICT
    services = io.private(root / "services")
    managed = services / "managed.json"
    io.persist(managed, {"v": 1})
    with pytest.raises(ManagedError, match="service_handoff_hook_unregistered") as caught:
        restore.restore(root, *args, apply=True)
    assert caught.value.exit_code == Exit.UNKNOWN

    def stopped(candidate, profile):
        assert candidate == root and profile["bus_epoch"]
        assert io.busy(root / ".service_runtime.lock")
        return [
            {"path": "services/managed.json", "pre_sha256": io.digest(managed), "state": "pending"}
        ]

    monkeypatch.setattr(restore, "_SERVICE_HANDOFF_HOOK", None)
    restore.register_service_handoff_hook(stopped)
    assert restore.restore(root, *args, apply=True)["changed"]
    assert not managed.exists()


def test_continuity_and_startup_marker(spec):
    initialized(spec)
    root = spec.root
    db = root / "bus.db"
    with schema.inspect(db) as conn:
        assert schema.epoch_of(conn) == io.read(root / "profile.json")["bus_epoch"]
    clean = root / "health/clean_shutdown.json"
    original = io.load(clean)
    profile = io.read(root / "profile.json")
    assert len(io.read(clean)) == 8
    assert io.read(clean) == restore.verify_store(root, profile)[1]
    admission = WriteAdmission()
    admission.root = clean.parent
    marker = clean.parent / "blocked.json"
    io.create(marker, b"prior state")
    admission.fail("startup", RuntimeError())
    assert io.load(marker) == b"prior state"
    assert io.load(clean) == original
    with closing(sqlite3.connect(":memory:")) as conn:
        conn.execute(f"PRAGMA user_version={schema.SCHEMA_VERSION}")
        conn.execute("CREATE TABLE bus_meta(key TEXT PRIMARY KEY, value TEXT)")
        meta = schema.metadata(profile["bus_epoch"])
        meta["last_migrated_by"] = "agent-bus-server 0.3.1"
        conn.executemany("INSERT INTO bus_meta VALUES(?,?)", meta.items())
        assert schema.epoch_of(conn) == profile["bus_epoch"]


def test_backup_drift_uses_committed_log_witness_and_disposition(spec):
    initialized(spec)
    root = spec.root
    epoch, sdir, db = open_seat(spec)
    log = sdir / f"buswatch-{SEAT}.log"

    def line(message):
        body = io.canonical(
            dict(v=1, agent=SEAT, bus_epoch=epoch, delivery="directed", inbox=SEAT, message_ids=[message])
        )
        return b"2026-01-01T00:00:00Z [pid 42] worklist: " + body

    old, tail = line(1), line(2)
    io.create(log, old)
    head = io.sha(old)
    original_id = io.identity(log)
    with closing(coord.open_coordinator_rw(db, busy_timeout_ms=150)) as conn:
        conn.execute(
            "UPDATE log_state SET file_dev=?,file_ino=?,committed_size=?,head_len=?,head_sha256=? "
            "WHERE log_role='current_log'",
            (original_id.st_dev, original_id.st_ino, len(old), len(old), head),
        )
    first, last, authority = _export_pair(spec)
    io.replace(log, old + tail)
    with closing(coord.open_coordinator_rw(db, busy_timeout_ms=150)) as conn:
        added = io.identity(log)
        conn.execute(
            "UPDATE log_state SET file_dev=?,file_ino=?,committed_size=? WHERE log_role='current_log'",
            (added.st_dev, added.st_ino, len(old + tail)),
        )
    with pytest.raises(ManagedError, match="operator_disposition_required"):
        restore.restore(root, first, last, authority, apply=True)
    unresolved = io.read(root / "journal/unresolved-wakes.json")
    shared, local = unresolved["items"]
    assert unresolved["old_epoch"] == epoch
    assert shared["source"] == "both" and shared["message_ids"] == [1]
    assert shared["sources"][0]["file_sha256"] != shared["sources"][1]["file_sha256"]
    assert local["source"] == "local" and local["message_ids"] == [2]
    assert restore.restore(
        root, first, last, authority, apply=True, disposition=_disposition(root, unresolved)
    )["changed"]


def test_restore_resume_handoff_checks_destination_profile(spec, monkeypatch):
    initialized(spec)
    root = spec.root
    first, last, authority = _export_pair(spec)
    dest_profile = io.read(root / "profile.json")
    old_epoch = dest_profile["bus_epoch"]

    # Case 1: resume before publish() when export profile differs from live destination profile.
    pre_entry = {
        "old_sha256": io.digest(root / "profile.json"),
        "new_sha256": "0" * 64,
        "dest_old_epoch": old_epoch,
    }
    export_profile = dict(dest_profile, bus_epoch="f" * 32)
    chosen = restore._handoff_profile(root, export_profile, None, pre_entry)
    assert chosen["bus_epoch"] == old_epoch and chosen == dest_profile

    # Case 2: crash after publish() writes new profile.json and before ticket removal.
    real_remove = io.remove
    ticket = root / "journal/maintenance.json"

    def crash_before_ticket_remove(path):
        if path == ticket:
            raise InterruptedError("crash before removing maintenance ticket")
        return real_remove(path)

    with monkeypatch.context() as hook:
        hook.setattr(io, "remove", crash_before_ticket_remove)
        with pytest.raises(InterruptedError):
            restore.restore(root, first, last, authority, apply=True)

    assert ticket.exists()
    live_new_profile = io.read(root / "profile.json")
    assert live_new_profile["bus_epoch"] != old_epoch

    seen = []

    def capture_handoff(candidate, prof, *, archived_marker=None):
        seen.append(prof["bus_epoch"])
        return []

    from agent_bus_mcp import _service

    with monkeypatch.context() as hook:
        hook.setattr(_service, "check_restore_quiescence", capture_handoff)
        assert restore.restore(root, first, last, authority, apply=True)["changed"]
    assert seen == [live_new_profile["bus_epoch"]]
