# SPDX-License-Identifier: Apache-2.0
"""Schema 1 stores written by the previous build: recovery, upgrade and coordinator custody."""

import json
import sqlite3
from contextlib import closing, suppress
from pathlib import Path

import pytest
from _v030_fixtures import call, initialized, serve
from test_v030_restore import export
from test_v031_contract import Historical
from test_v031_coordinator import SEAT, create_hot_journal
from test_v031_watch import cli, live_bus

from agent_bus_mcp import _audit_health as health
from agent_bus_mcp import _bootstrap, _enrollment, _operations, _restore, _schema
from agent_bus_mcp import _coordinator as coord
from agent_bus_mcp import _private_io as io
from agent_bus_mcp._errors import Exit, ManagedError

SCHEMA_1_BUILD = "7fde7bf0542042c5d1309b653d0d27b918d0cb77"
# Runs under the previous build's package: only its own code writes the store.
WRITE_V1 = """
import os, sys
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from _v030_fixtures import call, serve
from agent_bus_mcp import _bootstrap, _restore, _schema
root, checkpoints, mode = Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4]
spec = _bootstrap.Spec(root, "127.0.0.1:8080", checkpoints, dark_reader_notify=sys.argv[5])
_bootstrap.ensure_initialized(spec, True)
with serve(spec) as bus:
    assert call(bus, body="kept")["ok"]
    if mode == "crash":
        os._exit(9)
if mode == "coordinator":
    from test_v031_coordinator import open_seat
    open_seat(spec)
if mode == "exports":
    for name in ("v1-first", "v1-last"):
        _restore.backup(root, root / "backups/exports" / name, apply=True)
assert _schema.preflight(root / "bus.db") == 1
"""


def write_v1(spec, tmp_path, mode="clean"):
    prior = Historical(tmp_path, SCHEMA_1_BUILD)
    result = prior.run(
        WRITE_V1, Path(__file__).parent, spec.root, spec.audit_checkpoint_dir, mode,
        spec.dark_reader_notify, check=False,
    )
    assert result.returncode == (9 if mode == "crash" else 0), result.stderr
    assert _schema.preflight(spec.root / "bus.db") == 1
    return spec.root / "bus.db"


def upgrade(spec):
    return _bootstrap.ensure_initialized(spec, True)


def bodies(db):
    with _schema.inspect(db) as conn:
        return [row[0] for row in conn.execute("SELECT body FROM messages ORDER BY id")]


def seat_db(spec):
    epoch = io.read(spec.root / "profile.json")["bus_epoch"]
    return coord.seat_dir(spec.root, epoch, SEAT) / "coordinator.sqlite3"


def seat_meta(db):
    with closing(coord.open_coordinator_ro(db)) as conn:
        return dict(conn.execute("SELECT key,value FROM coordinator_meta"))


def set_meta(db, **values):
    with closing(coord.open_coordinator_rw(db, busy_timeout_ms=150)) as conn:
        conn.executemany(
            "UPDATE coordinator_meta SET value=? WHERE key=?", [(v, k) for k, v in values.items()]
        )


def verify_seat(spec):
    meta = seat_meta(seat_db(spec))
    coord.verify_coordinator_meta(
        meta, state_root=spec.root, bus_epoch=io.read(spec.root / "profile.json")["bus_epoch"],
        seat=SEAT, bus_db_id=coord.bus_db_identity(spec.root),
    )
    return meta


def test_seats_cannot_be_added_or_removed_before_the_upgrade(spec, tmp_path):
    write_v1(spec, tmp_path)
    keys = spec.root / "auth/auth_keys.json"
    before = io.load(keys) if keys.exists() else None
    for remove in (False, True):
        with pytest.raises(ManagedError, match="schema_invalid"):
            _enrollment.setup(spec, seat=SEAT, offline=True, apply=True, remove=remove)
        assert (io.load(keys) if keys.exists() else None) == before
        assert _schema.preflight(spec.root / "bus.db") == 1
    upgrade(spec)
    assert _enrollment.setup(spec, seat=SEAT, offline=True, apply=True)["ok"]


def test_unclean_v1_store_recovers_upgrades_and_serves(spec, tmp_path):
    db = write_v1(spec, tmp_path, "crash")
    with pytest.raises(ManagedError, match="unclean"):
        upgrade(spec)
    assert _schema.preflight(db) == 1
    code, report = _operations.run_admin(spec.root, "verify-audit", {"resume": True, "apply": True})
    assert code == 0 and report["audit_rows"] == 1
    assert _schema.preflight(db) == 1
    assert upgrade(spec)["actions"] == ["upgrade"]
    assert _schema.preflight(db) == _schema.SCHEMA_VERSION
    with serve(spec) as bus:
        assert call(bus, "acquire_lease")["ok"]
    assert bodies(db) == ["kept"]


@pytest.mark.parametrize("version, code", [(0, "invalid_state"), (3, "schema_too_new")])
def test_recovery_refuses_unknown_schema_versions(spec, version, code):
    db = initialized(spec)
    with closing(sqlite3.connect(db)) as conn:
        conn.execute(f"PRAGMA user_version={version}")
    before = io.load(db)
    with pytest.raises(ManagedError, match=code):
        health.reconcile(
            db, spec.root / "audit", checkpoint_dir=spec.audit_checkpoint_dir, apply=True
        )
    assert io.load(db) == before


def test_upgrade_rebinds_wake_coordinator_then_backup_and_restore(spec, tmp_path):
    db = write_v1(spec, tmp_path, "coordinator")
    before = seat_meta(seat_db(spec))
    upgrade(spec)
    after = verify_seat(spec)
    assert after["bus_db_id"] != before["bus_db_id"]
    assert int(after["state_rev"]) == int(before["state_rev"]) + 1
    changed = {"bus_db_id", "state_rev"}
    assert {k: v for k, v in after.items() if k not in changed} == {
        k: v for k, v in before.items() if k not in changed
    }
    assert not (spec.root / "journal/maintenance.json").exists()
    assert upgrade(spec) == upgrade(spec) and verify_seat(spec) == after
    first, last = export(spec, "first"), export(spec, "last")
    exported = last.parent / seat_db(spec).relative_to(spec.root)
    assert seat_meta(exported)["bus_db_id"] == after["bus_db_id"]
    inventory = {p.parent.name: io.digest(p) for p in (first, last)}
    assert _restore.restore(spec.root, first, last, inventory, apply=True)["changed"]
    assert bodies(db) == ["kept"]


@pytest.mark.parametrize("point", ["ticket", "swap", "rebind"])
def test_upgrade_crash_is_resumable(spec, tmp_path, monkeypatch, point):
    db = write_v1(spec, tmp_path, "coordinator")
    ticket = spec.root / "journal/maintenance.json"
    old = seat_meta(seat_db(spec))["bus_db_id"]
    move, remove = io.move, io.remove

    def stop_move(src, dst, **kwargs):
        move(src, dst, **kwargs)
        if dst == {"ticket": ticket, "swap": db}.get(point):
            raise InterruptedError

    def stop_remove(path):
        if point == "rebind" and path == ticket:
            raise InterruptedError
        remove(path)

    for _ in range(2):
        with monkeypatch.context() as patch:
            patch.setattr(io, "move", stop_move)
            patch.setattr(io, "remove", stop_remove)
            with suppress(InterruptedError):
                upgrade(spec)
        assert _schema.preflight(db) == (1 if point == "ticket" else _schema.SCHEMA_VERSION)
        if point == "ticket":
            assert seat_meta(seat_db(spec))["bus_db_id"] == old
        # Nothing else may use the store while the upgrade is pending.
        with pytest.raises(ManagedError), serve(spec):
            pass
        assert ticket.exists()
        if point == "swap":
            break
    assert upgrade(spec)["changed"]
    verify_seat(spec)
    assert not ticket.exists() and bodies(db) == ["kept"]
    export(spec, "after")
    with serve(spec) as bus:
        assert call(bus)["ok"]


def test_failed_migration_leaves_the_store_to_the_previous_build(spec, tmp_path, monkeypatch):
    db = write_v1(spec, tmp_path, "coordinator")
    before = io.digest(db), seat_meta(seat_db(spec))

    def full(*_):
        raise OSError("disk full")

    with monkeypatch.context() as patch:
        patch.setattr(_schema, "_migrate_stage", full)
        with pytest.raises(OSError, match="disk full"):
            upgrade(spec)
    assert (io.digest(db), seat_meta(seat_db(spec))) == before
    assert not (spec.root / "journal/maintenance.json").exists()
    upgrade(spec)
    verify_seat(spec)


def test_upgrade_accepts_sidecars_left_by_a_reader(spec, tmp_path):
    db = write_v1(spec, tmp_path)
    with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)) as conn:
        assert conn.execute("SELECT count(*) FROM messages").fetchone() == (1,)
    assert db.with_name("bus.db-shm").exists()
    upgrade(spec)
    assert _schema.preflight(db) == _schema.SCHEMA_VERSION


def test_upgrade_recovers_a_hot_coordinator_journal(spec, tmp_path):
    write_v1(spec, tmp_path, "coordinator")
    journal = create_hot_journal(seat_db(spec))
    assert journal.exists()
    upgrade(spec)
    verify_seat(spec)
    assert not journal.exists()


@pytest.mark.parametrize("name", [".writer.lock", ".waiter.lock"])
def test_upgrade_waits_for_live_wake_processes(spec, tmp_path, name):
    db = write_v1(spec, tmp_path, "coordinator")
    before = io.digest(db)
    with io.lease(seat_db(spec).parent / name), pytest.raises(ManagedError) as caught:
        upgrade(spec)
    assert caught.value.exit_code == Exit.CONFLICT
    assert io.digest(db) == before and not (spec.root / "journal/maintenance.json").exists()
    upgrade(spec)
    verify_seat(spec)


@pytest.mark.parametrize(
    "tampered",
    [
        {"bus_db_id": "1:999"},
        {"seat": "seat-z"},
        {"bus_epoch": "f" * 32},
        {"epoch_state": "quarantined"},
        {"schema_version": "9"},
    ],
)
def test_upgrade_never_adopts_a_foreign_coordinator(spec, tmp_path, tampered):
    write_v1(spec, tmp_path, "coordinator")
    set_meta(seat_db(spec), **tampered)
    before = seat_meta(seat_db(spec))
    assert upgrade(spec)["coordinator_not_rebound"] == [SEAT]
    assert seat_meta(seat_db(spec)) == before
    with pytest.raises(ManagedError):
        verify_seat(spec)
    with pytest.raises(ManagedError):
        export(spec, "refused")


def test_watch_runs_after_upgrade(spec, tmp_path, monkeypatch):
    write_v1(spec, tmp_path, "coordinator")

    # The fixture's own initialization performs the upgrade before it enrolls the poller.
    # The listener address is fixed at creation, so publish the fixture's port first.
    original = _bootstrap.ensure_initialized

    def rebound(new, apply=False):
        profile = io.read(spec.root / "profile.json")
        io.persist(spec.root / "profile.json", dict(profile, bus=new.bus, dark_reader_notify=""))
        return original(new, apply)

    monkeypatch.setattr(_bootstrap, "ensure_initialized", rebound)
    with live_bus(spec, monkeypatch):
        once = cli(spec.root, "watch", "--once")
        assert once.returncode == 0, (once.stdout, once.stderr)
        assert json.loads(once.stdout)["writer_gen"] == 1
        assert json.loads(cli(spec.root, "watch", "--status").stdout)["state"] == "idle_once"


def test_v1_store_can_be_backed_up_and_restored_over(spec, tmp_path):
    db = write_v1(spec, tmp_path, "exports")
    assert io.read(export(spec, "by-new-build"))["user_version"] == 1
    # The audit log is beyond repair, so neither recovery nor the upgrade can apply.
    io.replace(spec.root / "audit/auth-requests.jsonl", b"bad\n{}\n")
    with pytest.raises(ValueError):
        upgrade(spec)
    first, last = (spec.root / "backups/exports" / n / "manifest.json" for n in ("v1-first", "v1-last"))
    inventory = {p.parent.name: io.digest(p) for p in (first, last)}
    assert _restore.restore(spec.root, first, last, inventory, apply=True)["changed"]
    assert _schema.preflight(db) == _schema.SCHEMA_VERSION and bodies(db) == ["kept"]
    with serve(spec) as bus:
        assert call(bus)["ok"]
