# SPDX-License-Identifier: Apache-2.0
import io
import os
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from types import SimpleNamespace

import pytest
from _v030_fixtures import ARGS, BLOCKED, READS, call, initialized, seed, serve

from agent_bus_mcp import _audit, _bootstrap
from agent_bus_mcp import _audit_health as health
from agent_bus_mcp import _private_io as private
from agent_bus_mcp import _segments as seg
from agent_bus_mcp import _write_admission as wa


def recover(spec):
    return health.reconcile(
        spec.root / "bus.db",
        spec.root / "audit",
        checkpoint_dir=spec.audit_checkpoint_dir,
        apply=True,
    )


def snapshot(bus):
    with bus._conn() as c:
        return list(c.iterdump())


@pytest.mark.parametrize("name", ARGS)
def test_required_audit_atomic(spec, name):
    initialized(spec)
    with serve(spec) as bus:
        seed(bus)
        for sql in (
            "SELECT RAISE(ABORT,'audit fault')",
            "UPDATE auth_audit SET tool='bad' WHERE id=NEW.id",
        ):
            with bus._conn() as c:
                c.execute(f"CREATE TRIGGER fault AFTER INSERT ON auth_audit BEGIN {sql}; END")
            before = snapshot(bus)
            with pytest.raises(Exception, match="audit fault|precommit audit mismatch"):
                call(bus, name)
            assert before == snapshot(bus)
            with bus._conn() as c:
                c.execute("DROP TRIGGER fault")
        before = snapshot(bus)
        assert call(bus, name).get("ok", True)
        assert snapshot(bus) != before


def test_latched_matrix(spec):
    initialized(spec)
    with serve(spec) as bus:
        seed(bus)
        bus.write_admission.fail("test", OSError())
        before = snapshot(bus)
        assert set(ARGS) == wa.MUTATING_TOOLS
        for name in ARGS:
            assert call(bus, name) == BLOCKED
        for name in READS:
            before = snapshot(bus)
        assert call(bus, name).get("ok", True)
        assert call(bus, "tools/list")
        assert before == snapshot(bus)


@pytest.mark.parametrize("name", ["read_inbox_ids", "read_inbox_status"])
def test_dark_reader_savepoint(spec, name):
    initialized(spec)
    with serve(spec) as bus:
        seed(bus)
        with bus._conn() as c:
            c.execute("""CREATE TRIGGER notice AFTER INSERT ON messages WHEN NEW.thread='dark-reader'
                      BEGIN SELECT RAISE(FAIL,'notice failed'); END""")
            floor = health.max_id(c)
        call(bus, name)
        with bus._conn() as c:
            assert (
                health.max_id(c) == floor + 1
                and c.execute("SELECT * FROM poller_presence").fetchone()
            )
            assert not c.execute("SELECT * FROM messages WHERE thread='dark-reader'").fetchone()
            c.execute("DROP TRIGGER notice")
            c.execute(
                "CREATE TRIGGER tick BEFORE INSERT ON poller_presence BEGIN SELECT RAISE(ABORT,'tick fault'); END"
            )
        before = snapshot(bus)
        with pytest.raises(Exception, match="tick fault"):
            call(bus, name)
        assert before == snapshot(bus)
        with bus._conn() as c:
            c.execute("DROP TRIGGER tick")
        call(bus, name)
        with bus._conn() as c:
            assert c.execute("SELECT * FROM messages WHERE thread='dark-reader'").fetchone()


def test_bootstrap_and_upgrade_first_serve(spec):
    from test_v030_schema import legacy

    legacy(spec)
    initialized(spec)
    with serve(spec) as bus:
        assert call(bus)["ok"]
    with serve(spec) as bus:
        assert call(bus)["ok"]


def test_reserve_edges(monkeypatch, capsys):
    for free in (0, 2**28 - 1, 2**28, 2**28 + 1, 2**30 - 1, 2**30, 2**30 + 1, None):
        monkeypatch.setattr(private.shutil, "disk_usage", lambda _: SimpleNamespace(free=free))
        if free is None or free <= 2**28:
            with pytest.raises(ValueError):
                private.reserve(Path.cwd())
        else:
            private.reserve(Path.cwd())
            assert ("low_storage" in capsys.readouterr().err) == (free <= 2**30)


def break_sink(bus, kind):
    handler = bus.audit_logger._req_logger.handlers[0]
    if kind == "rotation":
        handler.maxBytes = 1
        Path(handler.baseFilename + ".1").mkdir()
        return
    handler.stream.close()
    raw = (
        io.FileIO("/dev/full", "wb")
        if kind == "full"
        else io.FileIO(os.open(handler.baseFilename, os.O_RDONLY), mode="wb")
    )
    handler.maxBytes = 0
    handler.stream = io.TextIOWrapper(
        io.BufferedWriter(raw) if kind == "flush" else raw, encoding="utf8", write_through=True
    )


def test_postcommit_sink_failure(spec):
    initialized(spec)
    with serve(spec) as bus:
        break_sink(bus, "emit")
        assert call(bus)["ok"] and bus.write_admission.stopped.is_set()
        assert call(bus) == BLOCKED
    assert recover(spec)["audit_rows"] == 1


def crash(spec, kind):
    subprocess.run(
        [sys.executable, __file__, str(spec.root), str(spec.audit_checkpoint_dir), kind],
        check=True,
        timeout=60,
    )


if __name__ == "__main__":
    state = _bootstrap.Spec(Path(sys.argv[1]), audit_checkpoint_dir=Path(sys.argv[2]))
    with serve(state) as live:
        fault = sys.argv[3]
        if fault != "clean_sink":
            marker = state.root / "health/blocked.json"
            marker.mkdir()
            if fault == "rotation":
                call(live, "ping")
            break_sink(live, fault)
            assert call(live)["ok"]
            assert call(live) == BLOCKED
            assert any(stage == "marker" for stage, _, _ in live.write_admission.errors)
            marker.rmdir()
            if fault == "rotation":
                (state.root / "audit/auth-requests.jsonl.1").rmdir()
        else:
            assert call(live)["ok"]
        os._exit(0)


@pytest.mark.parametrize(
    "kind", ["emit", "flush", "rotation"] + (["full"] if Path("/dev/full").exists() else [])
)
def test_postcommit_real_logger_crash_recovery(spec, kind):
    initialized(spec)
    crash(spec, kind)
    for _ in range(2):
        with serve(spec) as bus:
            assert call(bus) == BLOCKED
    assert recover(spec)["audit_rows"] == (2 if kind == "rotation" else 1)
    with serve(spec) as bus:
        with bus._conn() as c:
            assert c.execute("SELECT COUNT(*) FROM messages").fetchone()[0] == 1
        assert call(bus)["ok"]


def test_independent_checkpoint_and_12_rotation_expiry(spec):
    initialized(spec)
    with serve(spec, rotate_bytes=300) as bus:

        def alarm():
            for i in range(13):
                bus.audit_logger.log_alarm(dict(ts=time.time(), index=i, note="A" * 500))

        with ThreadPoolExecutor() as pool:
            future = pool.submit(alarm)
            for _ in range(13):
                assert call(bus, "ping") != BLOCKED
            future.result()
        assert not bus.write_admission.errors
    root = spec.root
    rows, head = seg.history(root / "health", spec.audit_checkpoint_dir)
    assert head["seq"] == len(rows) == 24
    anchor = private.read(root / "health/audit-anchor.json")
    assert len(anchor) == 9 and anchor["anchor_audit_id"] == anchor["expired_alarms"] == 2
    with serve(spec) as bus:
        assert call(bus)["ok"]
    crash(spec, "clean_sink")
    with serve(spec) as bus:
        assert call(bus) == BLOCKED
    recover(spec)
    with serve(spec) as bus:
        assert call(bus)["ok"]
    (root / "audit/auth-requests.jsonl.5").unlink()
    with pytest.raises((OSError, ValueError)):
        recover(spec)


@pytest.mark.parametrize("step", range(1, 5))
def test_checkpoint_before_rename(spec, monkeypatch, step):
    initialized(spec)
    count = 0
    move = private.move

    def interrupt(src, dst, **kwargs):
        nonlocal count
        move(src, dst, **kwargs)
        if src.parent == spec.root / "audit" and src.name.startswith("auth-"):
            count += 1
            if count == step:
                raise InterruptedError

    with serve(spec, rotate_bytes=200, backup_count=4) as bus:
        for _ in range(5):
            call(bus)
        monkeypatch.setattr(private, "move", interrupt)
        assert call(bus)["ok"]
        assert (spec.root / "journal/rotation.json").exists()
        assert private.read(spec.root / "health/checkpoint-head.json")["seq"] == 5
    assert recover(spec) == recover(spec)
    assert not (spec.root / "journal/rotation.json").exists()


def test_corrupt_chain_halts(spec):
    initialized(spec)
    with serve(spec, rotate_bytes=200) as bus:
        call(bus)
        path = spec.root / "audit" / seg.REQUEST
        old = path.read_bytes()
        private.replace(spec.audit_checkpoint_dir / "checkpoints.jsonl", b"bad")
        assert call(bus)["ok"] and call(bus) == BLOCKED
        assert path.read_bytes() == old


@pytest.mark.parametrize("stream", [seg.REQUEST, seg.ALARM])
def test_torn_final_line_and_interior_corrupt(spec, stream):
    initialized(spec)
    crash(spec, "clean_sink")
    path = spec.root / "audit" / stream
    prior = path.read_bytes()
    private.replace(path, prior + b'{"t')
    recover(spec)
    assert path.read_bytes() == prior
    bad = prior + b"bad\n{}\n"
    private.replace(path, bad)
    with pytest.raises(ValueError):
        recover(spec)
    assert path.read_bytes() == bad


def test_drop_saturation(spec):
    initialized(spec)
    drops = _audit.ProofDrops()
    alarms = []
    for name in ("malformed", "rate", "admission", "deadline", "internal"):
        drops.totals[name] = 2**64 - 2
        drops(name)
        drops(name)
    for _ in range(2):
        drops.publish(spec.root / "health", alarms.append)
    assert set(drops.totals.values()) == {2**64 - 1} and drops.saturated
    assert len(alarms) == 1 and private.read(spec.root / "health/proof.json")["saturated"]


@pytest.mark.parametrize(
    "phase", ["checkpoints.jsonl", "checkpoint-head.json", "audit-anchor.json"]
)
def test_rotation_publication_crash(spec, phase, monkeypatch):
    initialized(spec)
    with serve(spec, rotate_bytes=200, backup_count=1) as bus:
        call(bus)
        call(bus)
        move = private.move

        def stop(src, dst, **kwargs):
            move(src, dst, **kwargs)
            if dst.name == phase:
                raise InterruptedError

        with monkeypatch.context() as m:
            m.setattr(private, "move", stop)
            assert call(bus)["ok"] and call(bus) == BLOCKED
        assert (spec.root / "journal/rotation.json").exists()
    assert recover(spec)["seq"] == 2
    with serve(spec) as bus:
        assert call(bus)["ok"]


@pytest.mark.parametrize("name", ARGS)
def test_commit_fault(spec, name, monkeypatch):
    import sqlite3
    from contextlib import contextmanager

    initialized(spec)
    with serve(spec) as bus:
        seed(bus)
        original = bus._conn

        def authorize(code, action, *_):
            if code == sqlite3.SQLITE_TRANSACTION and action == "COMMIT":
                return sqlite3.SQLITE_DENY
            return sqlite3.SQLITE_OK

        @contextmanager
        def failing():
            with original() as conn:
                if isinstance(conn, sqlite3.Connection):
                    conn.set_authorizer(authorize)
                yield conn

        before = snapshot(bus)
        with monkeypatch.context() as m:
            m.setattr(bus, "_conn", failing)
            with pytest.raises(sqlite3.DatabaseError, match="authorized"):
                call(bus, name)
        assert before == snapshot(bus)
