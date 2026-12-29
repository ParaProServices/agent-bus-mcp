# SPDX-License-Identifier: Apache-2.0
"""Default bootstrap, verified reuse and background service boundaries."""

import json
import os
import signal
import threading
import time
from types import SimpleNamespace

import pytest
from test_v030_operations import _free_port, _run_cli

from agent_bus_mcp import (
    _background,
    _bootstrap,
    _enrollment,
    _identity,
    _listener,
    _quickstart,
    _service,
    _service_process,
)
from agent_bus_mcp import _private_io as io
from agent_bus_mcp._errors import ManagedError

SETUP = ("quickstart", "--seats", "grok,reviewer")


def run(root, *args, expected=0):
    code, raw, err = _run_cli([*args, "--state-root", str(root), "--json"])
    assert code == expected and not err and raw.count("\n") == 1
    payload = json.loads(raw)
    assert payload["v"] == 1 and payload["ok"] == (expected == 0)
    return payload


def test_init_setup_default_and_persisted_bus(spec):
    root = spec.root
    run(root, "init", "--apply")
    assert io.read(root / "profile.json")["bus"] == "127.0.0.1:8765"
    other = root.with_name("other")
    run(other, "setup", "--seat", "grok", "--offline", "--apply")
    assert io.read(other / "profile.json")["bus"] == "127.0.0.1:8765"
    custom = root.with_name("custom")
    run(custom, "init", "--bus", spec.bus, "--apply")
    run(custom, "setup", "--seat", "grok", "--offline", "--apply")
    assert io.read(custom / "profile.json")["bus"] == spec.bus
    assert run(custom, *SETUP, "--bus", "127.0.0.1:8766", expected=5)["error"] == "managed_conflict"


@pytest.mark.parametrize("seats", ["", "a,,b", "grok,grok", "grok,../other", "grok,unknown", "grok,ext-remote"])
def test_refuse_bad_seat_before_first_write(spec, seats):
    run(spec.root, "quickstart", "--seats", seats, "--apply", expected=2)
    assert not spec.root.exists()


def test_port_conflict_and_dry_run_never_publish_state(spec):
    with _listener.open_listener("127.0.0.1", 0) as sock:
        bus = _listener.bound_authority(sock)
        failure = run(spec.root, *SETUP, "--bus", bus, "--apply", expected=1)
        assert failure["error"] == "port_in_use" and "--bus" in failure["hint"]
        assert not failure["changed"] and not spec.root.exists()
        rc, out, err = _run_cli([*SETUP, "--bus", bus, "--state-root", str(spec.root), "--apply"])
        assert rc == 1 and not out and "--bus" in err
    for flags in ([], ["--dry-run"]):
        result = run(spec.root, *SETUP, "--bus", bus, *flags)
        assert result["planned"] and not result["running"] and not spec.root.exists()
        assert result["enroll"] == ["grok", "reviewer"]


def test_reuse_stopped_enrollments_without_extending_or_replacing(spec, monkeypatch):
    def started(root, deadline):
        assert deadline > time.perf_counter()
        return True, {"background_id": "a" * 32}

    monkeypatch.setattr(_background, "start", started)
    root = spec.root
    bus = f"127.0.0.1:{_free_port()}"
    run(root, "setup", "--seat", "grok", "--bus", bus, "--expires-in", "2h", "--offline", "--apply")
    original = io.digest(root / "ownership/grok.seat.json")
    assert run(root, *SETUP, "--apply")["enroll"] == ["reviewer"]
    assert original == io.digest(root / "ownership/grok.seat.json")
    before = {p: io.digest(p) for p in (root / "auth").rglob("*") if p.is_file()}
    again = run(root, *SETUP, "--apply")
    assert again["running"] and not again["enroll"] and again["bus"] == bus
    assert before == {p: io.digest(p) for p in (root / "auth").rglob("*") if p.is_file()}
    io.replace(root / "auth/seats/grok/seat.pin", b"invalid")
    run(root, *SETUP, "--apply", expected=2)
    assert io.load(root / "auth/seats/grok/seat.pin") == b"invalid"


def test_no_implicit_upgrade_of_limited_grants(spec):
    custom = _bootstrap.Spec(spec.root, f"127.0.0.1:{_free_port()}")
    _enrollment.setup(custom, seat="grok", tools=["whoami"], apply=True, offline=True)
    assert run(spec.root, *SETUP, "--apply", expected=2)["error"] == "grant_insufficient"
    assert not (spec.root / "auth/seats/reviewer").exists()


def test_background_refuses_native_service_and_foreground_stop(spec, monkeypatch):
    root = spec.root
    _enrollment.setup(spec, seat="grok", apply=True, offline=True)
    io.private(root / "services")
    io.persist(root / "services/managed.json", {})
    assert run(root, *SETUP, "--apply", expected=5)["error"] == "service_installed"
    assert run(root, "service", "start", "--background", expected=5)["error"] == "service_installed"
    assert run(root, "service", "status", "--background", "--user", expected=2)["error"] == "usage_error"
    monkeypatch.setattr(_background, "observe", lambda *_: {"pid": os.getpid()})
    assert run(root, "service", "stop", "--background", expected=5)["error"] == "service_conflict"
    assert not (root / "health/serve.stop.request").exists()


def test_background_stop_refuses_unproven_receipt(spec, monkeypatch):
    _enrollment.setup(spec, seat="grok", apply=True, offline=True)
    io.persist(spec.root / "health/serve.json", {"background_id": "a" * 32})
    monkeypatch.setattr(_service, "listener_ready", lambda *_: True)
    monkeypatch.setattr(_service, "_signed_probe", lambda *_: "running_probe_failed")
    for action in ("status", "stop"):
        failure = run(spec.root, "service", action, "--background", expected=2)
        assert failure["error"] == "running_probe_failed"
    assert not (spec.root / "health/serve.stop.request").exists()


def test_fast_shutdown_during_stop_request_publication(spec, monkeypatch):
    """Hold the final publication check until the listener has consumed the request."""
    _enrollment.setup(spec, seat="grok", apply=True, offline=True)
    root = spec.root
    request = root / "health/serve.stop.request"
    receipt = {"background_id": "a" * 32, "instance_id": "b" * 32}
    io.persist(root / "health/serve.json", receipt)
    exited = threading.Event()
    digest = io.digest

    def verify_after_signal(path):
        if path == request:
            assert exited.wait(5)
        return digest(path)

    def signal_self(pid, signum):
        assert (pid, signum) == (os.getpid(), signal.SIGTERM)
        io.remove(root / "health/serve.json")
        exited.set()

    server = SimpleNamespace(started=True, handle_exit=lambda sig, frame: signal_self(os.getpid(), sig))
    process = SimpleNamespace(name=os.name, kill=signal_self, getpid=os.getpid)
    monkeypatch.setattr(_service_process, "os", process)
    monkeypatch.setattr(io, "digest", verify_after_signal)
    monkeypatch.setattr(_background, "observe", lambda *_: receipt)
    monkeypatch.setattr(_service, "_process", lambda _: "dead" if exited.is_set() else "live")
    monkeypatch.setattr(_service, "_instance_evidence", lambda *args: True)
    budget = _service.StopBudget(time.perf_counter() + 10, 10)
    with _service_process.child_stop_monitor(root, receipt, server):
        rc, result = _background.stop(root, _background.profile_at(root), budget)
    assert rc == 0 and result["clean_stop"] and not request.exists()


def test_pipx_requires_receipt_and_exact_launcher_bytes(tmp_path, monkeypatch):
    scripts = tmp_path / "bin"
    scripts.mkdir()
    launcher = scripts / ("agent-bus-server.exe" if os.name == "nt" else "agent-bus-server")
    launcher.write_bytes(b"#!/bin/python\npass\n")
    digest, _, size = _identity._file_digests(launcher)
    record = {_identity._norm_path(launcher): ("sha256", digest, size)}
    receipt = tmp_path / "pipx_metadata.json"
    main = dict(package="agent-bus-server", include_apps=True, apps=[launcher.name],
                app_paths=[{"__Path__": str(launcher)}])
    if os.name == "nt":
        alias = tmp_path / launcher.name
        monkeypatch.setenv("PIPX_BIN_DIR", str(tmp_path))
        alias.write_bytes(launcher.read_bytes())
        assert not _identity._pipx_launcher_alias(launcher, record)
        io_path = alias
    else:
        launcher.write_bytes(b"#!/bin/python -E\npass\n")
        with pytest.raises(ManagedError, match="record_mismatch"):
            _identity._verify_launcher(launcher, record)
        io_path = launcher
    receipt.write_text(json.dumps(dict(main_package=main)), encoding="utf-8")
    _identity._verify_launcher(launcher, record)
    if os.name == "nt":
        assert _identity._pipx_launcher_alias(launcher, record)
        # Windows pipx records unsuffixed app names and may use unnormalized path casing.
        unsuffixed = dict(
            main, apps=["agent-bus-server"],
            app_paths=[{"__Path__": str(launcher).lower()}],
        )
        receipt.write_text(json.dumps(dict(main_package=unsuffixed)), encoding="utf-8")
        assert _identity._pipx_owns(launcher)
        assert _identity._pipx_launcher_alias(launcher, record)
    io_path.write_bytes(io_path.read_bytes() + b"pass\n")
    if os.name == "nt":
        assert not _identity._pipx_launcher_alias(launcher, record)
    else:
        with pytest.raises(ManagedError, match="record_mismatch"):
            _identity._verify_launcher(launcher, record)


def test_pipx_owns_matches_unsuffixed_windows_apps_and_normalized_path(tmp_path, monkeypatch):
    scripts = tmp_path / "Scripts"
    scripts.mkdir()
    launcher = (scripts / "agent-bus-server.exe").resolve()
    launcher.write_bytes(b"exe")
    receipt = tmp_path / "pipx_metadata.json"
    non_canonical = str(tmp_path / "Scripts" / "." / ("AGENT-BUS-SERVER.EXE" if os.name == "nt" else "agent-bus-server.exe"))
    receipt.write_text(
        json.dumps(dict(main_package=dict(
            package="agent-bus-server", include_apps=True, apps=["agent-bus-server"],
            app_paths=[{"__Path__": non_canonical}],
        ))),
        encoding="utf-8",
    )
    monkeypatch.setattr(_identity, "_pathext_suffixes", lambda: (".exe", ""))
    assert _identity._pipx_owns(launcher)


def test_background_child_exit_reports_start_failed_not_port_in_use(spec, monkeypatch):
    _enrollment.setup(spec, seat="grok", apply=True, offline=True)
    calls = []

    def fail_preflight(root, bus):
        calls.append(bus)
        if len(calls) > 1:
            raise ManagedError("port_in_use", 1)

    child = SimpleNamespace(pid=4242, poll=lambda: 1)
    monkeypatch.setattr(_background, "preflight", fail_preflight)
    monkeypatch.setattr(_background._service_manager, "launch_background", lambda *_: child)
    failure = run(spec.root, "service", "start", "--background", expected=1)
    assert failure["error"] == "start_failed" and len(calls) == 1 and not failure["changed"]


def _expire_on_launch(monkeypatch, factory):
    now = [0.0]

    def launch(root, launch_id):
        child = factory(root, launch_id)
        now[0] = 2.0
        return child

    monkeypatch.setattr(_background.time, "perf_counter", lambda: now[0])
    monkeypatch.setattr(_background._service_manager, "launch_background", launch)


def test_background_start_timeout_stops_launched_child(spec, monkeypatch):
    _enrollment.setup(spec, seat="grok", apply=True, offline=True)
    events = []

    class SlowChild:
        pid = 4343

        def __init__(self):
            self.code = None

        def poll(self):
            return self.code

        def terminate(self):
            events.append("terminate")
            self.code = -15

        def wait(self, timeout=None):
            events.append("wait")
            return self.code

        def kill(self):
            events.append("kill")
            self.code = -9

    child = SlowChild()
    monkeypatch.setattr(_background, "preflight", lambda *_: None)
    _expire_on_launch(monkeypatch, lambda *_: child)
    rc, payload = _background.run(spec.root, "start", 1.0)
    assert rc == 1 and payload["error"] == "start_timeout" and payload["state"] == "stopped"
    assert payload["changed"] is False and "terminate" in events


def test_background_start_timeout_preserves_starting_state_if_child_survives(spec, monkeypatch):
    _enrollment.setup(spec, seat="grok", apply=True, offline=True)
    events = []

    class StuckChild:
        pid = 4444

        def poll(self):
            return None

        def terminate(self):
            events.append("terminate")

        def kill(self):
            events.append("kill")

        def wait(self, timeout=None):
            raise _background.subprocess.TimeoutExpired(["agent-bus-server"], timeout or 0)

    monkeypatch.setattr(_background, "preflight", lambda *_: None)
    _expire_on_launch(monkeypatch, lambda *_: StuckChild())
    rc, payload = _background.run(spec.root, "start", 1.0)
    assert rc == 1 and payload["error"] == "start_timeout"
    assert payload["state"] == "starting" and payload["changed"] is True
    assert events == ["terminate", "kill"]
    monkeypatch.setattr(_background, "start", lambda *_: (_ for _ in ()).throw(_make_running_timeout()))
    qs_rc, qs_payload = _quickstart.run(spec.root, {"seats": ["grok"], "apply": True})
    assert qs_rc == 1 and qs_payload["error"] == "start_timeout"
    assert qs_payload["changed"] is True and qs_payload["state"] == "starting"


def test_background_start_timeout_prefers_graceful_stop_when_receipt_exists(spec, monkeypatch):
    _enrollment.setup(spec, seat="grok", apply=True, offline=True)
    root = spec.root
    request = root / "health/serve.stop.request"
    events = []

    class ReceiptChild:
        pid = 4545

        def __init__(self, launch_id):
            self.code = None
            self.receipt = {"background_id": launch_id, "pid": self.pid, "instance_id": "c" * 32}
            io.persist(root / "health/serve.json", self.receipt)

        def poll(self):
            return self.code

        def wait(self, timeout=None):
            events.append(("wait", request.exists() and _service._read(request) == self.receipt))
            io.remove(root / "health/serve.json")
            self.code = 0
            return 0

        def terminate(self):
            events.append(("terminate", True))
            self.code = -15

    monkeypatch.setattr(_background, "preflight", lambda *_: None)
    monkeypatch.setattr(_service, "listener_ready", lambda *_: False)
    _expire_on_launch(monkeypatch, lambda r, lid: ReceiptChild(lid))
    rc, payload = _background.run(root, "start", 1.0)
    assert rc == 1 and payload["error"] == "start_timeout" and payload["state"] == "stopped"
    assert payload["changed"] is False and events == [("wait", True)] and not request.exists()


def _make_running_timeout():
    exc = ManagedError("start_timeout", 1)
    exc.add_note("background_still_running")
    return exc
