# SPDX-License-Identifier: Apache-2.0
"""Wave 3 read-only watcher evidence and service diagnosis."""

import os
import socket
from contextlib import closing
from types import SimpleNamespace

import pytest
from test_v030_generation import SEAT, setup_state
from test_v031_delivery import directed, make_writer

from agent_bus_mcp import _coordinator as coord
from agent_bus_mcp import _private_io as io
from agent_bus_mcp import _service as service
from agent_bus_mcp import doctor

SERVICE_CASES = [
    ({"has_install_evidence": False, "available": False}, False, False, "na", "not_configured", False),
    ({"foreign": True, "journal": {"phase": "mutating"}}, False, False, "unsafe", "service_foreign_conflict", True),
    ({"epoch_mismatch": True}, False, False, "unsafe", "service_epoch_mismatch", True),
    ({"identity_drift": True}, False, False, "unsafe", "service_identity_drift", True),
    ({"journal": {"phase": "mutating"}, "blocked": True}, False, False, "fail", "service_journal_pending", True),
    ({"blocked": True, "available": False}, False, False, "fail", "service_blocked", True),
    ({"available": False}, False, False, "unknown", "service_backend_unavailable", True),
    ({"available": False}, True, False, "unknown", "service_backend_unavailable", False),
    ({"state": "running", "manager_running": True}, False, False, "pass", "service_running", False),
    ({"state": "running", "manager_running": True}, True, False, "warn", "service_running_local_only", False),
    ({"state": "running_probe_unavailable", "manager_running": True}, False, False, "unknown", "service_probe_unavailable", True),
    ({"state": "running_probe_failed", "manager_running": True}, False, False, "fail", "service_probe_failed", True),
    ({"state": "starting_error", "manager_running": True}, False, False, "fail", "service_starting_error", True),
    ({"state": "activating_backoff", "manager_running": True}, False, False, "warn", "service_activating_backoff", False),
    ({"state": "starting", "manager_running": True}, False, False, "warn", "service_starting", False),
    ({"receipt": {"state": "conflict"}, "foreground": True}, False, True, "fail", "service_conflict", True),
    ({"receipt": {"state": "conflict"}}, False, False, "fail", "service_conflict", True),
    ({"receipt": {"state": "stop_uncertain"}}, False, True, "fail", "service_stop_uncertain", True),
    ({"managed": {"verified": False}, "supervisor": None}, False, False, "warn", "service_installed_not_started", False),
    ({"state": "disabled_or_masked"}, False, True, "warn", "service_disabled_or_masked", False),
    ({"foreground": True}, False, True, "warn", "service_stopped_foreground_active", False),
    ({}, False, True, "fail", "service_stopped", True),
    ({}, False, False, "fail", "service_stopped_unclean", True),
]


def test_doctor_candidate_cadence_and_service_matrix(tmp_path, monkeypatch):
    for attrs, offline, clean, status, evidence, required in SERVICE_CASES:
        with monkeypatch.context() as patch:
            check_service_case(tmp_path, patch, attrs, offline, clean, status, evidence, required)


def check_service_case(tmp_path, monkeypatch, attrs, offline, clean, status, evidence, required):
    values = dict(has_install_evidence=True, foreign=False, epoch_mismatch=False, identity_drift=False, journal=None,
                  blocked=False, available=True, state="installed_stopped", manager_running=False, receipt=None,
                  managed={"verified": True}, supervisor={}, foreground=False)
    values.update(attrs)
    monkeypatch.setattr(service, "inspect_state", lambda *_: SimpleNamespace(**values))
    monkeypatch.setattr(service, "is_clean_stop_for_current_attempt", lambda *_: clean)
    findings = []
    doctor._service_check(lambda *row: findings.append(row), tmp_path, {}, offline)
    assert findings == [("service", status, evidence, required)]


def test_watcher_snapshot_correlates_committed_extent_and_optional_mirror(spec, monkeypatch):
    setup_state(spec, monkeypatch)
    root = spec.root
    profile = io.read(root / "profile.json")
    key = profile["seats"][0]["key_id"]
    epoch, sdir, writer = make_writer(spec)
    with closing(writer.db) as db:
        db.execute(
            "UPDATE writer_lease SET lease_state='active', worker_pid=?,worker_birth='123',"
            "interval_s=1,role='seat',key_id=?,authorized_machine='test-machine'",
            (os.getpid() + 100, key),
        )
        coord.bump_state_rev(db)
        assert writer.append(directed(epoch, [21]), "directed", 21, 21)
    monkeypatch.setattr(service, "_process", lambda *_: "live")
    monkeypatch.setattr(socket, "socket", lambda *_: pytest.fail("offline doctor opened network socket"))
    real_busy = io.busy

    def busy(path):
        assert not path.is_relative_to(sdir)
        return real_busy(path)

    monkeypatch.setattr(io, "busy", busy)
    report = doctor.run(root, SEAT, offline=True, identity=lambda: {})
    checks = {row["id"]: row for row in report["checks"]}
    assert checks["lock"]["evidence"] == "mirror_missing" and checks["lock"]["required"] is False
    assert checks["process"]["evidence"] == "live_owner" and checks["process"]["required"] is True
    assert checks["watcher_observed"]["evidence"] == "watcher_observed"
    assert checks["host_notified"]["evidence"] == "no_evidence"
    assert not (sdir / f"buswatch-{SEAT}.lock").exists()
    with closing(coord.open_coordinator_rw(sdir / "coordinator.sqlite3", busy_timeout_ms=200)) as db:
        db.execute("UPDATE stream_cursors SET last_emitted_id=22 WHERE stream_key='directed'")
        db.execute("UPDATE writer_lease SET lease_state='idle_once',active_token=NULL")
        coord.bump_state_rev(db)
    report = doctor.run(root, SEAT, offline=True, identity=lambda: {}, watcher={"required": True})
    checks = {row["id"]: row for row in report["checks"]}
    assert checks["lock"]["evidence"] == "required_watcher_idle"
    assert checks["cadence"]["status"] == "na" and checks["watcher_observed"]["evidence"] == "no_evidence"


def test_enclosing_revision_retries_after_log_scan(spec, monkeypatch):
    setup_state(spec, monkeypatch)
    epoch, sdir, writer = make_writer(spec)
    with closing(writer.db):
        assert writer.append(directed(epoch, [1]), "directed", 1, 1)
    original = doctor._committed_evidence
    scans = []

    def change_revision(*args):
        value = original(*args)
        with closing(coord.open_coordinator_rw(sdir / "coordinator.sqlite3", busy_timeout_ms=200)) as db:
            scans.append(coord.bump_state_rev(db))
        return value

    monkeypatch.setattr(doctor, "_committed_evidence", change_revision)
    findings = {}
    doctor._canonical_watch(lambda key, *value: findings.setdefault(key, value), spec.root,
                            io.read(spec.root / "profile.json"), SEAT, True, 0, {})
    assert len(scans) == 3
    assert findings["lock"] == ("unknown", "watcher_snapshot_inconsistent", True)


@pytest.mark.parametrize(("gap", "expected"), [
    (1.0, ("pass", "healthy", True)), (0.3, ("fail", "cadence_overactive", True)),
    (0, ("fail", "cadence_duplicate", True)), (-1, ("unknown", "clock_regression", True)),
])
def test_forward_cadence_uses_four_distinct_cycle_boundaries(monkeypatch, gap, expected):
    clock = [100.0]

    def sleep(seconds):
        clock[0] += seconds

    def sample(*_):
        count = min(4, int(clock[0] - 100) + 1)
        return [(seq + 1, "ok", 99.0 + seq * gap, 199.0 + seq * gap) for seq in range(count)]

    monkeypatch.setattr(doctor, "time", SimpleNamespace(monotonic=lambda: clock[0], time=lambda: clock[0] + 100,
                                                        sleep=sleep))
    monkeypatch.setattr(doctor, "_cycle_samples", sample)
    lease = dict(interval_s=1, lease_state="active", writer_gen=1)
    assert doctor._watch_cadence(None, lease, 3) == expected
    assert doctor._watch_cadence(None, lease, 0) == ("unknown", "insufficient_samples", False)


def test_service_matrix_runs_when_live_proof_raises(spec, monkeypatch):
    setup_state(spec, monkeypatch)
    monkeypatch.setattr(doctor, "_live", lambda *_: (_ for _ in ()).throw(OSError("offline")))
    called = []

    def inspect(root, profile, offline):
        called.append((root, profile["bus_epoch"], offline))
        return SimpleNamespace(has_install_evidence=False, state="unavailable")

    monkeypatch.setattr(service, "inspect_state", inspect)
    report = doctor.run(spec.root, SEAT, identity=lambda: {})
    check = next(row for row in report["checks"] if row["id"] == "service")
    assert len(called) == 1 and check["evidence"] == "not_configured"


def test_doctor_reports_invalid_service_and_watcher_errors_with_storage_checks(spec, monkeypatch):
    setup_state(spec, monkeypatch)
    service_dir = io.private(spec.root / "services")
    io.persist(service_dir / "supervisor.json", [])

    def watcher_error(*_):
        raise OSError("watcher lock read failed")

    monkeypatch.setattr(doctor, "_watch", watcher_error)
    report = doctor.run(
        spec.root, SEAT, offline=True, identity=lambda: {},
        watcher={"lock_path": spec.root / "watcher.lock", "required": True},
    )
    checks = {row["id"]: row for row in report["checks"]}
    assert checks["service"]["evidence"] == "service_receipt_invalid"
    assert checks["lock"]["status"] == "unknown"
    assert report["sqlite"] and checks["storage"]["status"] != "unknown"


def test_watcher_snapshot_recognizes_broadcast_only_committed_evidence(spec, monkeypatch):
    from agent_bus_mcp import _wake_log as log

    setup_state(spec, monkeypatch)
    root = spec.root
    profile = io.read(root / "profile.json")
    key = profile["seats"][0]["key_id"]
    epoch, sdir, writer = make_writer(spec)
    with closing(writer.db) as db:
        db.execute(
            "UPDATE writer_lease SET lease_state='active', worker_pid=?,worker_birth='123',"
            "interval_s=1,role='seat',key_id=?,authorized_machine='test-machine'",
            (os.getpid() + 100, key),
        )
        coord.bump_state_rev(db)
        bline = log.encode_line(
            log.record(epoch, SEAT, "broadcast", "test-machine", [77], {"77": 1.0}, None)
        )
        assert writer.append(bline, "broadcast", 77, 77)
    monkeypatch.setattr(service, "_process", lambda *_: "live")
    report = doctor.run(root, SEAT, offline=True, identity=lambda: {})
    checks = {row["id"]: row for row in report["checks"]}
    assert checks["watcher_observed"]["status"] == "pass"
    assert checks["watcher_observed"]["evidence"] == "watcher_observed"


def test_watch_drift_matches_armed_launcher_identity(spec, tmp_path, monkeypatch):
    import sys
    import time

    from agent_bus_mcp import _tether as tether
    from agent_bus_mcp import _wake_log as log
    from agent_bus_mcp import _watch as watch
    from agent_bus_mcp import _watch_worker as worker
    from agent_bus_mcp._managed_http import _AbortController
    from agent_bus_mcp._wire import PerfDeadline

    setup_state(spec, monkeypatch)
    root = spec.root
    profile = io.read(root / "profile.json")
    key = profile["seats"][0]["key_id"]
    epoch = profile["bus_epoch"]
    sdir = io.private(coord.seat_dir(root, epoch, SEAT))
    db_path = sdir / "coordinator.sqlite3"
    launcher = tmp_path / "agent-bus-server"
    launcher.write_bytes(b"fake-launcher-binary-v031")
    launcher_sha = service._file_sha(launcher)
    meta = {
        "executable": str(launcher),
        "version": doctor.__version__,
        "installed_sha256": launcher_sha,
    }
    sup = watch._Supervisor(root, {"seat": SEAT}, meta, None)
    sup.epoch = epoch
    sup.owner = SimpleNamespace(pid=1, birth=2)
    argv = sup._arguments(10.0, False)
    assert "--executable" in argv and argv[argv.index("--executable") + 1] == str(launcher)

    registry = io.read(root / "auth/auth_keys.json")
    record = next(row for row in registry["keys"] if row["key_id"] == key)
    client = SimpleNamespace(
        credentials=SimpleNamespace(epoch=epoch, kid=key, machine=record["machine"])
    )
    owner = (os.getpid(), tether.process_birth(os.getpid()))
    with closing(coord.open_coordinator_rw(db_path, busy_timeout_ms=200)) as db:
        worker._arm(
            db,
            root,
            sdir,
            epoch,
            {"seat": SEAT, "role": "seat", "interval": 1},
            owner,
            PerfDeadline(time.perf_counter() + 5),
            _AbortController(),
            "nonce-1",
            client,
            meta,
        )
        lease = log.lease_row(db)
    assert lease["executable"] == str(launcher)
    assert lease["executable"] != sys.executable
    assert doctor._watch_drift(root, lease, meta) == ("pass", "inventory_match")
    launcher.write_bytes(b"mutated-launcher-binary")
    assert doctor._watch_drift(root, lease, meta) == ("fail", "install_drift")
