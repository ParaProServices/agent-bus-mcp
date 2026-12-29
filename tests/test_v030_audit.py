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
from agent_bus_mcp._errors import ManagedError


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
        assert before == snapshot(bus)
        for name in READS:
            assert call(bus, name).get("ok", True), name
            assert before == snapshot(bus), name
        assert call(bus, "tools/list")
        assert before == snapshot(bus)


@pytest.mark.parametrize("name", [
    "acquire_lease", "renew_lease", "release_lease", "claim_message", "renew_claim", "release_claim",
])
def test_blocked_store_refuses_lease_writes(spec, name):
    initialized(spec)
    with serve(spec) as bus:
        seed(bus)
        bus.write_admission.fail("test", OSError())
        before = snapshot(bus)
        reply = call(bus, name)
        assert snapshot(bus) == before
        assert reply == BLOCKED


def test_mutating_tools_match_observed_writes(spec):
    """Classify every registered tool by what it writes, not by a hand-kept list."""

    def state(bus):
        return [line for line in snapshot(bus) if "auth_audit" not in line]

    initialized(spec)
    observed = set()
    with serve(spec) as bus:
        assert set(ARGS) | set(READS) == set(bus.tools), "a new tool needs fixture arguments"
        seed(bus)
        # An expired lease makes a read tool that sweeps as a side effect visible here.
        call(bus, "acquire_lease", path="src/expired.py")
        with bus._conn() as conn:
            conn.execute("UPDATE file_leases SET expires_at=1 WHERE path_fold='src/expired.py'")
        for name in [*READS, *ARGS]:
            before = state(bus)
            assert call(bus, name).get("ok", True), name
            if state(bus) != before:
                observed.add(name)
    assert observed <= wa.MUTATING_TOOLS


@pytest.mark.parametrize("name, overrides, error", [
    ("acquire_lease", dict(path="../up"), "invalid_path"),
    ("acquire_lease", dict(ttl_seconds=1), "invalid_ttl"),
    ("acquire_lease", dict(reason="ghp_" + "A" * 36), "credential-shaped"),
    ("acquire_lease", dict(path="src/", agent="seat-b", caller="seat-b"), "lease_conflict"),
    ("renew_lease", dict(lease_id=0), "invalid_lease_id"),
    ("renew_lease", dict(ttl_seconds=1), "invalid_ttl"),
    ("renew_lease", dict(lease_id=99), "lease_not_found_or_expired"),
    ("renew_lease", dict(agent="seat-b", caller="seat-b"), "forbidden_lease_renew"),
    ("release_lease", dict(lease_id=None), "lease_id_or_path_required"),
    ("release_lease", dict(lease_id=0), "invalid_lease_id"),
    ("release_lease", dict(lease_id=None, path="/abs"), "invalid_path"),
    ("release_lease", dict(lease_id=99), "lease_not_found_or_expired"),
    ("release_lease", dict(reason="ghp_" + "A" * 36), "credential-shaped"),
    ("release_lease", dict(agent="seat-b", caller="seat-b"), "forbidden_lease_release"),
    ("claim_message", dict(message_id=2**63), "message_id must be"),
    ("claim_message", dict(lease_seconds=1), "invalid_lease_seconds"),
    ("claim_message", dict(reason="ghp_" + "A" * 36), "credential-shaped"),
    ("claim_message", dict(message_id=4), "already_claimed"),
    ("claim_message", dict(message_id=99), "forbidden_read"),
    ("claim_message", dict(caller="seat-b"), "not_claimable"),
    ("renew_claim", dict(lease_seconds=1), "invalid_lease_seconds"),
    ("renew_claim", dict(claim_epoch=1), "claim_not_held"),
    ("release_claim", dict(message_id=5), "claim_not_held"),
    ("complete_message", dict(message_id=4), "claim_required"),
    ("complete_message", dict(claim_token="x"), "claim_not_held"),
    ("complete_message", dict(evidence={"X": "y"}), "invalid_evidence"),
    ("complete_message", dict(result="ghp_" + "A" * 36), "credential-shaped"),
])
def test_managed_lease_refusals_are_answered_and_audited(spec, name, overrides, error):
    initialized(spec)
    with serve(spec) as bus:
        seed(bus)
        with bus._conn() as conn:
            floor = health.max_id(conn)
        reply = call(bus, name, **overrides)
        assert reply["ok"] is False and error in reply["error"]
        with bus._conn() as conn:
            rows = conn.execute("SELECT tool,auth_result FROM auth_audit WHERE id>?", (floor,)).fetchall()
        assert [row[0] for row in rows] == [name] and rows[0][1] != "ok"
        assert not bus.write_admission.stopped.is_set()


def test_managed_lease_quota_refusal_is_answered_and_audited(spec, monkeypatch):
    from agent_bus_mcp._bus.tools import leases

    initialized(spec)
    monkeypatch.setattr(leases, "LEASE_MAX_ACTIVE_PER_SEAT", 1)
    with serve(spec) as bus:
        seed(bus)
        assert call(bus, "acquire_lease")["error"] == "lease_quota_exceeded"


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
        monkeypatch.setattr(private.shutil, "disk_usage", lambda _, free=free: SimpleNamespace(free=free))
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
        if fault == "wrap":
            with live._conn() as anchor:
                for _ in range(4):
                    assert call(live, body="x" * 60000)["ok"]
                assert anchor.execute("PRAGMA wal_checkpoint(RESTART)").fetchone()[0] == 0
                assert call(live, "ping")["ok"]
                os._exit(9)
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
    if stream == seg.REQUEST:
        assert path.read_bytes() == prior
    else:
        assert list(seg.entries(path))[-1]["event"] == "audit_tail_repaired"
    receipt = next((spec.root / "journal").glob("repaired-*.json"))
    assert private.read(receipt)["tails"][stream]["tail"] == "eyJ0"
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


def test_recover_wrapped_crash(spec):
    initialized(spec)
    proc = subprocess.run(
        [sys.executable, __file__, str(spec.root), str(spec.audit_checkpoint_dir), "wrap"],
        timeout=45,
    )
    assert proc.returncode == 9
    wal = spec.root / "bus.db-wal"
    assert wal.stat().st_size > 60000
    if os.name == "nt":
        for leaf in ("bus.db-wal", "bus.db-shm"):
            path = spec.root / leaf
            data = path.read_bytes()
            path.unlink()
            path.write_bytes(data)
    assert recover(spec)["audit_rows"] == 5
    with serve(spec) as bus:
        assert call(bus)["ok"]
        with bus._conn() as conn:
            assert conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0] == 5


def read_while_replaced(path):
    """Read a file that the server replaces; retry only when a replacement got in between."""
    for _ in range(20):
        try:
            return private.read(path)
        except ManagedError as exc:
            if exc.code not in ("unstable read", "unstable handle"):
                raise
        time.sleep(0.005)
    return private.read(path)


def test_health_refresh_and_alarm_loss(spec, monkeypatch, capsys):
    initialized(spec)
    assert _audit.PROOF_INTERVAL == 60
    monkeypatch.setattr(_audit, "PROOF_INTERVAL", 0.05)
    with serve(spec, admission=SimpleNamespace(by_peer={1: 1})) as bus:
        policy = bus.write_admission
        path = spec.root / "health/proof.json"
        start = read_while_replaced(path)
        assert start["generation"] >= 1 and start["active_connections"] == 1
        policy.proof_drops.record("rate")
        policy.proof_drops("internal")
        policy.admission.by_peer.clear()
        base = read_while_replaced(path)["generation"]
        end = time.monotonic() + 3
        while time.monotonic() < end:
            time.sleep(0.02)
            data = read_while_replaced(path)
            if data["generation"] >= base + 2:
                break
        assert (
            data["active_connections"] == 0
            and data["totals"]["internal"] == data["totals"]["rate"] == 1
        )
        assert len(list(seg.entries(spec.root / "audit" / seg.ALARM))) == 1
        policy.fail("reserve", OSError())
        bus.audit_logger.log_alarm(dict(event="sensitive"))
        assert private.read(spec.root / "health/blocked.json")["dropped_alarms"] == 1
        err = capsys.readouterr().err
        assert "security alarm dropped" in err and "sensitive" not in err


def test_complete_tail_without_newline(spec):
    initialized(spec)
    with serve(spec) as bus:
        assert call(bus)["ok"]
    path = spec.root / "audit" / seg.REQUEST
    raw = private.load(path)
    private.replace(path, raw[:-1])
    recover(spec)
    assert private.load(path) == raw
    for tail in (b'{"k":bogus', b'{"k":1,}', b'{"x":1.0.', b'{"k":false}oops'):
        private.replace(path, raw + tail)
        with pytest.raises(ValueError):
            recover(spec)
        assert private.load(path) == raw + tail


def test_conflict_and_completion_notice(spec):
    initialized(spec)
    with serve(spec) as bus:
        args = dict(idempotency_key="same", notify_on_complete=True)
        mid = call(bus, **args)["message_id"]
        rejected = call(bus, body="different", **args)
        assert rejected["error"] == "idempotency_key_conflict"
        with bus._conn() as conn:
            assert conn.execute("SELECT count(*) FROM messages").fetchone()[0] == 1
            assert conn.execute("SELECT count(*) FROM auth_audit").fetchone()[0] == 2
        recipient = dict(caller="seat-b", agent="seat-b", message_id=mid)
        call(bus, "ack_message", **recipient)
        done = call(bus, "complete_message", **recipient)
        original = call(bus, "get_message", message_id=mid)
        assert original["message"]["completion_notice_id"] == done["completion_notice_id"]
    assert (spec.root / "health/clean_shutdown.json").exists()


def test_shutdown_rejects_replaced_health_directory(spec):
    initialized(spec)
    path = spec.root / "health"
    with serve(spec) as bus:
        path.rename(spec.root / "prior")
        private.private(path)
        for prior in (spec.root / "prior").iterdir():
            if prior.is_file():
                private.create(path / prior.name, private.load(prior))
        assert not bus.write_admission.shutdown()
    assert not (path / "clean_shutdown.json").exists()


def test_latched_start_no_ddl(spec, monkeypatch):
    from agent_bus_mcp import auth_server

    initialized(spec)
    private.persist(spec.root / "health/blocked.json", dict(fault="blocked"))
    calls = []
    monkeypatch.setattr(
        auth_server.AuthenticatedBusInstance, "_init_db", lambda self: calls.append(self)
    )
    with serve(spec) as bus:
        assert not calls and call(bus) == BLOCKED
