# SPDX-License-Identifier: Apache-2.0
import json
import sqlite3
from contextlib import closing

import pytest
from _v030_fixtures import call, initialized, serve

from agent_bus_mcp import _private_io as io
from agent_bus_mcp import _schema as schema
from agent_bus_mcp import auth_server
from agent_bus_mcp._errors import ManagedError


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
        current = rows(path)
        assert current[:-2] == before
        assert (
            io.sha(json.dumps(current, separators=(",", ":")).encode())
            == "ace75b907f9db5cb36949de99492ea78042cec4a570d5f4ac943d361b4b3ad1c"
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
    assert schema.preflight(snapshot) == 0 and schema.preflight(path) == 1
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
