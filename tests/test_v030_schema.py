# SPDX-License-Identifier: Apache-2.0
import json
import sqlite3
import sys
from contextlib import closing
from pathlib import Path

import pytest
from _v030_fixtures import call, initialized, serve

from agent_bus_mcp import _private_io as io
from agent_bus_mcp import _schema as schema
from agent_bus_mcp import auth_server
from agent_bus_mcp._errors import ManagedError

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import receipts  # noqa: E402


def legacy(spec):
    io.private(spec.root)
    path = spec.root / "bus.db"
    instance = auth_server.AuthenticatedBusInstance(
        db_path=path, mode="enforce", allow_missing_keys=True
    )
    assert instance.write_admission is None
    assert call(instance)["ok"]
    instance.close()
    return path


def rows(path):
    with closing(sqlite3.connect(path)) as c:
        return c.execute("SELECT * FROM sqlite_schema ORDER BY rowid").fetchall()


def test_schema_equality_v022(spec):
    path = legacy(spec)
    other = spec.root / "empty.db"
    schema.stage_fresh_v0_db(other)
    before = rows(path)
    assert rows(other) == before
    initialized(spec)

    def exact():
        current, index_ok = receipts.split_index_rows(rows(path))
        assert index_ok and current[:-2] == before
        assert (
            io.sha(json.dumps(current, separators=(",", ":")).encode())
            == "b4b8110858fe2ce512eb95e398b032dc04032d878412b241e5f9401ea0991299"
        )

    for _ in range(2):
        with serve(spec) as bus:
            exact()
            assert call(bus)["ok"]
            exact()
        exact()


def test_old_online_backup(spec):
    path = legacy(spec)
    initialized(spec)
    (snapshot,) = (spec.root / "backups").glob("pre-v1-*.db")
    manifest = io.read(snapshot.with_suffix(".json"))
    assert io.digest(snapshot) == manifest["sha256"]
    assert schema.preflight(snapshot) == 0 and schema.preflight(path) == schema.SCHEMA_VERSION
    assert manifest["ids"]["messages"] == 1
    assert len(list((spec.root / "archives").glob("pre-v1-*/bus.db"))) == 1


def test_new_idempotent(spec):
    path = initialized(spec)
    value = io.load(path)
    initialized(spec)
    assert value == io.load(path)
    assert not list((spec.root / "backups").glob("*.db"))


def test_migration_race(spec):
    legacy(spec)
    with io.lease(spec.root / ".maintenance.lock"):
        with pytest.raises(ManagedError) as caught:
            initialized(spec)
        assert caught.value.exit_code == 5
    initialized(spec)
    initialized(spec)
    assert len(list((spec.root / "backups").glob("*.db"))) == 1


@pytest.mark.parametrize("wal", [False, True])
def test_header_and_wal(spec, wal):
    io.private(spec.root)
    path = spec.root / "bus.db"
    schema.stage_fresh_v0_db(path)

    def snapshot():
        return {f.name: (f.read_bytes(), f.stat().st_mtime_ns) for f in spec.root.iterdir()}

    with closing(sqlite3.connect(path)) as c:
        if wal:
            io.create(spec.root / "bus.db-wal")
            io.create(spec.root / "bus.db-shm")
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("BEGIN IMMEDIATE")
            c.execute("PRAGMA user_version=8")
            assert schema.preflight(path) == 0
            c.rollback()
        c.execute("PRAGMA user_version=8")
        before = snapshot()
        with pytest.raises(ManagedError, match="schema_too_new") as caught:
            initialized(spec)
        assert caught.value.exit_code == 2
        assert before == snapshot()
        if wal:
            with (spec.root / "bus.db-wal").open("ab") as f:
                f.write(b"x")
            with pytest.raises(ValueError):
                schema.preflight(path)


def test_snapshot_with_committed_wal(spec):
    io.private(spec.root)
    db = spec.root / "bus.db"
    schema.stage_fresh_v0_db(db)
    for suffix in ("-wal", "-shm"):
        io.create(spec.root / ("bus.db" + suffix))
    with closing(sqlite3.connect(db)) as c:
        c.execute("PRAGMA journal_mode=WAL")
        c.execute("INSERT INTO messages(ts,from_agent,to_agent) VALUES(1,'seat-a','seat-b')")
        c.commit()
        assert (spec.root / "bus.db-wal").stat().st_size > 32
        assert schema.snapshot(db, spec.root / "copy.db")["ids"]["messages"] == 1


def test_crash_inside_migration(spec):
    import subprocess
    import sys

    legacy(spec)
    source = """
import os,sys
from pathlib import Path
from agent_bus_mcp import _schema as schema,_bootstrap as boot
original=schema.integrity
def crash(db):
    if db.in_transaction and db.execute("PRAGMA user_version").fetchone()[0]==schema.SCHEMA_VERSION:
        os._exit(9)
    original(db)
schema.integrity=crash
spec=boot.Spec(Path(sys.argv[1]),sys.argv[2],Path(sys.argv[3]),dark_reader_notify="seat-c")
boot.ensure_initialized(spec,True)
"""
    result = subprocess.run(
        [sys.executable, "-c", source, str(spec.root), spec.bus, str(spec.audit_checkpoint_dir)],
        timeout=45,
    )
    assert result.returncode == 9 and list(spec.root.glob(".migration-*-journal"))
    assert schema.preflight(spec.root / "bus.db") == 0
    initialized(spec)
    initialized(spec)
    assert not list(spec.root.glob(".migration-*"))
    with serve(spec) as bus:
        assert call(bus)["message_id"] == 2


def test_bounded_instability(spec, monkeypatch):
    db = initialized(spec)
    attempts = []

    def unstable(path):
        attempts.append(path)
        raise ManagedError("unstable database")

    monkeypatch.setattr(schema, "_preflight", unstable)
    with pytest.raises(ManagedError, match="bus_busy") as exc:
        schema.preflight(db)
    assert len(attempts) == 4 and exc.value.exit_code == 1


def test_invalid_wal_tail_keeps_last_commit(spec):
    from io import BytesIO

    path = initialized(spec)
    wal = spec.root / "bus.db-wal"
    for sidecar in (wal, spec.root / "bus.db-shm"):
        if not sidecar.exists():
            io.create(sidecar)
    with closing(sqlite3.connect(path)) as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA user_version=1")
        offset = wal.stat().st_size
        db.execute("PRAGMA user_version=8")
        data = wal.read_bytes()
        size = int.from_bytes(data[8:12], "big")
        assert schema._wal(BytesIO(data), size, 0) == 8
        assert schema._wal(BytesIO(data[:-1]), size, 0) == 1
        for changed in (offset + 8, offset + 16, offset + 24):
            damaged = bytearray(data)
            damaged[changed] ^= 1
            assert schema._wal(BytesIO(damaged), size, 0) == 1
        damaged = bytearray(data)
        damaged[24] ^= 1
        with pytest.raises(ManagedError, match="header checksum"):
            schema._wal(BytesIO(damaged), size, 0)
