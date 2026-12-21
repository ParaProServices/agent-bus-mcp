# SPDX-License-Identifier: Apache-2.0
import os
import sqlite3
import subprocess
import sys
from contextlib import closing
from pathlib import Path

import pytest
from _v030_fixtures import call, initialized, serve

from agent_bus_mcp import _private_io as io
from agent_bus_mcp import _restore as recovery


def export(spec, name):
    out = spec.root / "backups/exports" / name
    assert not out.exists()
    recovery.backup(spec.root, out, apply=False)
    assert not out.exists()
    return recovery.backup(spec.root, out, apply=True)


def pair(spec):
    initialized(spec)
    with serve(spec) as bus:
        assert call(bus)["ok"]
    first = export(spec, "first")
    with serve(spec) as bus:
        assert call(bus, body="later")["ok"]
    last = export(spec, "last")
    return first, last, {p.parent.name: io.digest(p) for p in [first, last]}


def test_quiesced_export(spec):
    initialized(spec)
    with serve(spec), pytest.raises(ValueError):
        export(spec, "live")
    with pytest.raises(ValueError):
        recovery.backup(spec.root, spec.root / "outside", apply=True)
    export(spec, "one")
    manifest = export(spec, "two")
    items = io.read(manifest)["files"]
    assert all(not f["path"].startswith(("archives/", "backups/")) for f in items)


def test_reconcile_authority(spec):
    a, b, inventory = pair(spec)
    for args in [(b, a, inventory), (a, b, {})]:
        with pytest.raises(ValueError):
            recovery.restore(spec.root, *args, apply=True)
    io.replace(b.parent / "bus.db", io.load(a.parent / "bus.db"))
    with pytest.raises(ValueError):
        recovery.restore(spec.root, a, b, inventory, apply=True)


@pytest.mark.parametrize("phase", ["archiving_prior_epoch", "post_ddl_awaiting_genesis"])
def test_populated_restore_archive_and_interrupted_genesis(spec, monkeypatch, phase):
    args = pair(spec)
    root = spec.root
    profile = root / "profile.json"
    old = io.read(profile)["bus_epoch"]
    files = [
        profile,
        *(
            p
            for name in ("auth", "listener", "ownership")
            for p in (root / name).rglob("*")
            if p.is_file() and not p.name.endswith(".lock")
        ),
        root / "bus.db",
        *list((root / "health").glob("*.json")),
        *list((root / "audit").glob("*.jsonl")),
    ]
    archive = root / "archives" / old
    expected = {archive / p.relative_to(root): io.digest(p) for p in files}
    cp = spec.audit_checkpoint_dir
    expected[cp / "archives" / old / "checkpoints.jsonl"] = io.digest(cp / "checkpoints.jsonl")

    def run():
        return recovery.restore(root, *args, apply=True)

    move = io.move

    def stop(src, dst, **kwargs):
        if phase == "post_ddl_awaiting_genesis" and dst == root / "health/clean_shutdown.json":
            raise InterruptedError
        move(src, dst, **kwargs)
        if phase == "archiving_prior_epoch" and "archives" in dst.parts:
            raise InterruptedError

    for _ in range(2):
        with monkeypatch.context() as m:
            m.setattr(io, "move", stop)
            with pytest.raises(InterruptedError):
                run()
        assert io.read(root / "journal/maintenance.json")["phase"] == phase
        assert io.read(profile)["bus_epoch"] == old
    assert run()["changed"]
    assert not run()["changed"]
    assert {p: io.digest(p) for p in expected} == expected
    epoch = io.read(profile)["bus_epoch"]
    assert epoch != old and io.read(root / "health/audit-anchor.json")["bus_epoch"] == epoch
    with closing(sqlite3.connect(root / "bus.db")) as c:
        assert c.execute("SELECT body FROM messages ORDER BY id").fetchall() == [
            ("payload",),
            ("later",),
        ]
    with serve(spec) as bus:
        assert call(bus)["ok"]


def test_epoch_last(spec):
    import time

    from agent_bus_mcp import auth_server

    initialized(spec)
    root = spec.root
    registry = root / "auth/auth_keys.json"
    _, record, _ = auth_server.mint_token(seat="seat-d")
    io.persist(registry, dict(version=1, keys=[record]))
    with serve(spec) as bus:
        assert call(bus, notify_on_complete=True)["ok"]
    old = export(spec, "snapshot")
    with serve(spec) as bus:
        for tool in ("ack_message", "complete_message"):
            assert call(bus, tool, caller="seat-b", agent="seat-b")["ok"]
    record["revoked_at"] = time.time()
    io.persist(registry, dict(version=1, keys=[record]))
    final = export(spec, "final")
    approved = {p.parent.name: io.digest(p) for p in (old, final)}
    assert recovery.restore(root, old, final, approved, apply=True)["changed"]
    assert io.read(registry)["keys"][0]["revoked_at"] == record["revoked_at"]
    with closing(sqlite3.connect(root / "bus.db")) as c:
        assert c.execute(
            "SELECT done,acked,result,completion_notice_id FROM messages WHERE id=1"
        ).fetchone() == (1, 1, "done", 2)
        assert c.execute("SELECT count(*) FROM messages").fetchone() == (2,)


def test_resume_twice(spec, monkeypatch):
    args = pair(spec)
    original = io.persist

    def stop(path, obj):
        original(path, obj)
        if path.name == "profile.json":
            raise InterruptedError

    with monkeypatch.context() as m:
        m.setattr(io, "persist", stop)
        with pytest.raises(InterruptedError):
            recovery.restore(spec.root, *args, apply=True)
    with pytest.raises(ValueError), serve(spec):
        pytest.fail("maintenance in progress")
    profile = io.load(spec.root / "profile.json")
    for _ in range(2):
        recovery.restore(spec.root, *args, apply=True)
        assert io.load(spec.root / "profile.json") == profile


def test_two_process_exits(spec):
    first, last, inventory = pair(spec)
    for phase in ("archiving_prior_epoch", "post_ddl_awaiting_genesis"):
        proc = subprocess.run(
            [
                sys.executable,
                __file__,
                str(spec.root),
                str(first),
                str(last),
                inventory["first"],
                inventory["last"],
                phase,
            ],
            timeout=60,
            check=False,
        )
        assert proc.returncode == 23
        assert io.read(spec.root / "journal/maintenance.json")["phase"] == phase
    assert recovery.restore(spec.root, first, last, inventory, apply=True)["changed"]
    assert not recovery.restore(spec.root, first, last, inventory, apply=True)["changed"]
    with serve(spec) as bus:
        assert call(bus)["ok"]


if __name__ == "__main__":
    root, first, last = map(Path, sys.argv[1:4])
    original = io.move

    def interrupt(source, target, **kwargs):
        if (
            sys.argv[6] == "post_ddl_awaiting_genesis"
            and target == root / "health/clean_shutdown.json"
        ):
            os._exit(23)
        original(source, target, **kwargs)
        if sys.argv[6] == "archiving_prior_epoch" and "archives" in target.parts:
            os._exit(23)

    io.move = interrupt
    recovery.restore(root, first, last, {"first": sys.argv[4], "last": sys.argv[5]}, apply=True)


def test_restore_copy_verification(spec, monkeypatch):
    args = pair(spec)
    profile = io.digest(spec.root / "profile.json")
    copy = recovery.copy

    def corrupt(src, dst):
        copy(src, dst)
        if dst == spec.root / "bus.db":
            io.replace(dst, b"bad")

    monkeypatch.setattr(recovery, "copy", corrupt)
    with pytest.raises(ValueError, match="restore digest"):
        recovery.restore(spec.root, *args, apply=True)
    assert io.digest(spec.root / "profile.json") == profile
