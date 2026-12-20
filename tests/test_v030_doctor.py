# SPDX-License-Identifier: Apache-2.0
"""Doctor evidence, precedence and read-only boundaries."""

import itertools
import socket
import sqlite3
import time

import pytest
from test_v030_client import listener
from test_v030_generation import SEAT, setup_state

from agent_bus_mcp import _diagnostics as diag
from agent_bus_mcp import _private_io as io
from agent_bus_mcp import doctor


def observe(spec, offline=True, **kw):
    report = doctor.run(spec.root, SEAT, offline=offline, identity=lambda: True, **kw)
    by_id = {c["id"]: c for c in report["checks"]}
    assert list(by_id) == diag.ORDER
    return report["exit"], by_id


def test_precedence_pairs():
    values = {"pass": 0, "warn": 0, "na": 0, "unknown": 4, "fail": 1, "unsafe": 2}
    for pair in itertools.product(values, repeat=2):
        entries = [dict(status=s, required=True) for s in pair]
        assert diag.exit_code(entries) == max(map(values.get, pair), key=[0, 4, 1, 2].index)


def test_offline_no_io(spec, monkeypatch):
    files = setup_state(spec, monkeypatch)

    def forbidden(*args, **kw):
        pytest.fail("network")

    monkeypatch.setattr(socket, "socket", forbidden)
    monkeypatch.setattr(socket, "getaddrinfo", forbidden)
    code, rows = observe(spec)
    assert code == 4 and rows["proof"]["status"] == "unknown"
    assert rows["lock"]["status"] == "warn"
    files[0].unlink()
    files[2].unlink()
    code, rows = observe(spec)
    assert code == 2 and rows["token"]["evidence"] == "token_file_missing"
    assert rows["pin"]["evidence"] == "blocked_by_token"


@pytest.mark.parametrize(
    "step,expected", [(0.49, "overactive"), (0.5, "healthy"), (2, "healthy"), (2.01, "slow")]
)
def test_cadence_edges(step, expected):
    assert diag.cadence([step * i for i in range(4)], 1, 9)[1] == expected
    assert diag.cadence([1, 1, 1, 1], 1, 3)[1] == "stalled"
    for trace in ([1, 2, 3], [1, 2, 1, 4], [None] * 4):
        assert diag.cadence(trace, 1, 2)[0] == "unknown"


def test_drift_and_birth():
    assert diag.process(99, 1, 1, 1, 7)[0] == "pass"
    for birth, count in [(None, 1), (2, 1), (1, 2)]:
        assert diag.process(99, 1, birth, count, 7)[0] == "fail"
    assert diag.process(99, None, 1, 1, 7)[0] == "unknown"
    assert diag.process(7, 1, 1, 1, 7)[0] == "fail"
    assert diag.drift("old", "new", False)[0] == "fail"
    assert diag.drift(None, "new", False)[0] == "unknown"


def test_freshness_deltas(spec, monkeypatch):
    setup_state(spec, monkeypatch)
    db = spec.root / "bus.db"
    with sqlite3.connect(db) as conn:
        conn.execute("INSERT INTO poller_presence VALUES(?,?)", (SEAT, 123))
    _, rows = observe(spec)
    assert rows["poller_seen"]["status"] == "pass"
    assert rows["server_served_read"]["status"] != "pass"
    assert rows["host_notified"]["status"] == "unknown"

    def distinct(data):
        assert data["server_served_read"]["status"] != "pass"

    with pytest.raises(AssertionError):
        distinct(dict(rows, server_served_read=rows["poller_seen"]))


def test_interrupted_reads(spec, monkeypatch):
    setup_state(spec, monkeypatch)
    with sqlite3.connect(spec.root / "bus.db") as conn:
        conn.execute(
            "INSERT INTO presence(agent,last_seen,last_read_ts) VALUES(?,?,?)", (SEAT, 1, 2)
        )
        conn.rollback()
        assert observe(spec)[1]["server_served_read"]["status"] != "pass"
        conn.execute(
            "INSERT INTO presence(agent,last_seen,last_read_ts) VALUES(?,?,?)", (SEAT, 1, 2)
        )
        conn.commit()
        _, rows = observe(spec)
        assert rows["server_served_read"]["status"] == "pass"
        assert rows["watcher_observed"]["status"] == "unknown"


def test_zero_disk_mutation(spec, monkeypatch):
    setup_state(spec, monkeypatch)

    def inventory():
        return {
            p: (p.stat().st_mtime_ns, io.sha(p.read_bytes()) if p.is_file() else None)
            for p in spec.root.parent.rglob("*")
        }

    before = inventory()
    assert observe(spec)[0] == 4 and inventory() == before
    with sqlite3.connect(spec.root / "bus.db") as db:
        db.execute("pragma journal_mode=wal")
        db.execute("insert into poller_presence values (?,?)", (SEAT, 1))
        db.commit()
        import os

        if os.name == "nt":
            from agent_bus_mcp import auth_client

            before = inventory()
            assert observe(spec)[0] == 4 and inventory() == before
            for path in spec.root.glob("bus.db-*"):
                auth_client.protect_windows_path(path)
        before = inventory()
        assert observe(spec)[1]["poller_seen"]["status"] == "pass"
        assert inventory() == before


def test_checkpoint_alert_and_unclean_stop(spec, monkeypatch):
    from dataclasses import replace

    spec = replace(spec, audit_checkpoint_dir=None)
    setup_state(spec, monkeypatch)
    _, rows = observe(spec)
    assert rows["checkpoint"]["evidence"] == "checkpoint_in_state_root"
    assert rows["alerts"]["status"] == "warn"
    path = spec.root / "profile.json"
    io.persist(path, dict(io.read(path), security_alert_recipients=["seat-b"]))
    assert observe(spec)[1]["alerts"]["evidence"] == "recipient_unenrolled"
    (spec.root / "health/clean_shutdown.json").unlink()
    code, rows = observe(spec)
    assert code == 1 and rows["storage"]["next_action"] == "run_admin_verify_audit_resume"


@pytest.mark.parametrize(
    "age,active,status",
    [(121, 1, "unknown"), (-60, 0, "unknown"), (0, 256, "warn"), (0, 257, "fail"), (0, 12, "pass")],
)
def test_proof_snapshot(spec, monkeypatch, age, active, status):
    setup_state(spec, monkeypatch)
    io.persist(
        spec.root / "health/proof.json",
        _health(time.time() - age, active),
    )
    assert observe(spec)[1]["proof_drops"]["status"] == status


def test_online(spec, monkeypatch):
    with listener(spec, monkeypatch) as (_, peer):
        assert observe(spec, False)[0] == 4
        # Mismatched instance_id between proof.json and live listener cannot pass.
        io.persist(
            spec.root / "health/proof.json",
            _health(time.time(), 1, instance_id="a" * 32),
        )
        code, rows = observe(spec, False, require_tools=["ping"])
        assert code == 4 and rows["proof_drops"]["evidence"] == "proof_instance_mismatch"
        # Even when grants fail after proof verification, mismatched proof.json must not report proof_current.
        code, rows = observe(spec, False, require_tools=["other"])
        assert code == 2 and rows["proof_drops"]["evidence"] == "proof_instance_mismatch"
        io.persist(
            spec.root / "health/proof.json",
            _health(time.time(), 1, instance_id=(b"i" * 16).hex()),
        )
        assert observe(spec, False, require_tools=["ping"])[0] == 0
        assert observe(spec, False, require_tools=["other"])[0] == 2
        peer.fault = "tag"
        assert observe(spec, False)[0] == 2
    assert list(map(len, peer.connections)) == [3, 3, 3, 3, 3, 1]


def test_bus_busy_is_unknown(spec, monkeypatch):
    from agent_bus_mcp import _schema as schema
    from agent_bus_mcp._errors import Exit, ManagedError

    setup_state(spec, monkeypatch)

    def busy(_db):
        raise ManagedError("bus_busy", Exit.OPERATION)

    monkeypatch.setattr(schema, "inspect", busy)
    code, rows = observe(spec)
    assert code == 4 and rows["db"]["status"] == "unknown"


def test_required_missing(spec, monkeypatch):
    setup_state(spec, monkeypatch)
    cfg = dict(required=True, lock_path=spec.root / "poll.lock", interval_s=1)
    assert observe(spec, watcher=cfg)[0] == 1


@pytest.mark.parametrize(
    "birth,count,status",
    [
        (6, 1, "pid_reused"),
        (7, 2, "duplicate_owner"),
        (None, 1, "dead_owner"),
        (7, 1, "live_owner"),
    ],
)
def test_watcher_state(spec, monkeypatch, birth, count, status):
    setup_state(spec, monkeypatch)
    lock = spec.root / "poll.lock"
    io.persist(lock, dict(seat=SEAT, watcher_pid=1234567, watcher_ctime=7))
    cfg = dict(required=True, lock_path=lock, interval_s=1, owners=count)
    monkeypatch.setattr(doctor, "_proc_ctime", lambda pid: birth)
    code, rows = observe(spec, watcher=cfg)
    assert rows["process"]["evidence"] == status
    assert code == (4 if status == "live_owner" else 1)


def test_blocked_marker(spec, monkeypatch):
    setup_state(spec, monkeypatch)
    io.persist(spec.root / "health/blocked.json", dict(v=1))
    code, rows = observe(spec)
    assert code == 1 and rows["storage"]["evidence"] == "storage_blocked"


def _health(ts, active, instance_id="a" * 32):
    return dict(
        v=1,
        ts=ts,
        generation=1,
        instance_id=instance_id,
        active_connections=active,
        report_loss=False,
        saturated=False,
        totals=dict.fromkeys(("rate", "malformed", "internal", "admission", "deadline"), 0),
    )


def test_health_precedence():
    data = dict(v=1, generation=1, instance_id="a" * 32, ts=1)
    assert diag.proof(data, 121)[0] == "unknown"
    data = _health(1, 1)
    data["totals"]["admission"] = 2
    assert diag.proof(data, 121)[0] == "warn"
    data.update(report_loss=True)
    assert diag.proof(data, 121)[0] == "fail"
