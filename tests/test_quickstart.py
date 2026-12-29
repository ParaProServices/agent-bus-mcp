# SPDX-License-Identifier: Apache-2.0
"""Default bootstrap, verified reuse and background service boundaries."""

import json
import os
import signal
import site
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from test_v030_operations import _free_port, _run_cli

from agent_bus_mcp import (
    _background,
    _bootstrap,
    _enrollment,
    _identity,
    _listener,
    _local,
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


def test_pipx_alias_expands_tilde_and_checks_invoked_dir(tmp_path, monkeypatch):
    scripts = tmp_path / "venv" / "Scripts"
    scripts.mkdir(parents=True)
    launcher = (scripts / "agent-bus-server.exe").resolve()
    launcher.write_bytes(b"pipx-exe-payload")
    digest, _, size = _identity._file_digests(launcher)
    record = {_identity._norm_path(launcher): ("sha256", digest, size)}
    (tmp_path / "venv" / "pipx_metadata.json").write_text(
        json.dumps(dict(main_package=dict(
            package="agent-bus-server", include_apps=True, apps=["agent-bus-server"],
            app_paths=[{"__Path__": str(launcher)}],
        ))),
        encoding="utf-8",
    )
    fake_home = tmp_path / "home"
    tilde_bin = fake_home / "pipx-bin"
    tilde_bin.mkdir(parents=True)
    tilde_copy = tilde_bin / launcher.name
    tilde_copy.write_bytes(launcher.read_bytes())
    install_only_bin = tmp_path / "install-only-bin"
    install_only_bin.mkdir()
    invoked_copy = install_only_bin / launcher.name
    invoked_copy.write_bytes(launcher.read_bytes())
    monkeypatch.setattr(_identity, "_pathext_suffixes", lambda: (".exe", ""))
    monkeypatch.setattr(Path, "home", classmethod(lambda cls: fake_home))
    monkeypatch.setenv("HOME", str(fake_home))
    monkeypatch.setenv("USERPROFILE", str(fake_home))
    monkeypatch.setenv("PIPX_BIN_DIR", "~/pipx-bin")
    aliases = _identity._pipx_launcher_alias(launcher, record, extra_dirs=(install_only_bin,))
    assert _identity._norm_path(tilde_copy) in aliases
    assert _identity._norm_path(invoked_copy) in aliases
    # Unexpandable tilde user in PIPX_BIN_DIR is skipped instead of raising RuntimeError.
    monkeypatch.setenv("PIPX_BIN_DIR", "~nosuchuser/bin")
    aliases_bad_tilde = _identity._pipx_launcher_alias(launcher, record, extra_dirs=(install_only_bin,))
    assert _identity._norm_path(invoked_copy) in aliases_bad_tilde
    # Tampered copy in install-only dir must still be rejected.
    invoked_copy.write_bytes(b"tampered")
    aliases_after = _identity._pipx_launcher_alias(launcher, record, extra_dirs=(install_only_bin,))
    assert _identity._norm_path(invoked_copy) not in aliases_after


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


def test_real_background_start_timeout_never_leaves_unclean(spec, monkeypatch):
    root = spec.root
    bus = f"127.0.0.1:{_free_port()}"
    _enrollment.setup(_bootstrap.Spec(root, bus), seat="grok", apply=True, offline=True)
    source = Path(_service.__file__).parent.parent
    code = (
        "import sys; sys.path[:0] = [sys.argv.pop(1), sys.argv.pop(1)]; "
        "from agent_bus_mcp.cli import main; sys.exit(main(identity=lambda: {}))"
    )
    children = []
    now = [0.0]

    def spawn_real(state_root, launch_id):
        child = subprocess.Popen(
            [
                sys.executable, "-I", "-c", code, str(source), site.getusersitepackages(),
                "service", "_background", "--state-root", str(state_root), "--launch-id", launch_id,
            ],
            cwd=state_root, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=os.name != "nt",
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        children.append(child)
        now[0] = 2.0
        return child

    monkeypatch.setattr(_background._service_manager, "launch_background", spawn_real)
    real_perf = time.perf_counter
    monkeypatch.setattr(_background.time, "perf_counter", lambda: now[0])
    rc, payload = _background.run(root, "start", 1.0, opts={"state_root": str(root)})
    assert rc == 1 and payload["error"] == "start_timeout"
    assert payload["state"] == "starting" and payload["changed"] is True
    assert payload["next_action"] == "status" and "status" in payload["next_command"]
    monkeypatch.setattr(_background.time, "perf_counter", real_perf)

    seen_states = set()
    try:
        deadline = time.perf_counter() + 20.0
        while time.perf_counter() < deadline:
            s_rc, s_payload = _local.status(root, {"state_root": str(root)})
            assert s_rc == 0 and s_payload["ok"] is True
            assert s_payload.get("error") != "unclean"
            assert s_payload["state"] in ("starting", "running")
            seen_states.add(s_payload["state"])
            if s_payload["state"] == "running":
                break
            time.sleep(0.05)
        assert "running" in seen_states
        assert not (root / "health/serve.starting.json").exists()
        # A second start while running returns changed=False cleanly.
        again_rc, again = _background.run(root, "start", time.perf_counter() + 10, opts={"state_root": str(root)})
        assert again_rc == 0 and again["state"] == "running" and again["changed"] is False
    finally:
        profile = _background.profile_at(root)
        budget = _service.StopBudget(time.perf_counter() + 15, 15)
        stop_rc, stop_payload = _background.stop(root, profile, budget)
        for child in children:
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
        assert stop_rc == 0 and stop_payload.get("clean_stop") is True


def test_slow_launch_before_lock_blocks_false_stop_and_duplicate_start(spec, monkeypatch):
    """During the pre-lock window after launch, status is starting, stop refuses, and start joins."""
    root = spec.root
    bus = f"127.0.0.1:{_free_port()}"
    _enrollment.setup(_bootstrap.Spec(root, bus), seat="grok", apply=True, offline=True)
    source = Path(_service.__file__).parent.parent
    code = (
        "import sys, time; sys.path[:0] = [sys.argv.pop(1), sys.argv.pop(1)]; "
        "time.sleep(0.6); "
        "from agent_bus_mcp.cli import main; sys.exit(main(identity=lambda: {}))"
    )
    children = []
    now = [0.0]

    def spawn_slow(state_root, launch_id):
        child = subprocess.Popen(
            [
                sys.executable, "-I", "-c", code, str(source), site.getusersitepackages(),
                "service", "_background", "--state-root", str(state_root), "--launch-id", launch_id,
            ],
            cwd=state_root, stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            start_new_session=os.name != "nt",
            creationflags=subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0,
        )
        children.append(child)
        now[0] = 2.0
        return child

    monkeypatch.setattr(_background._service_manager, "launch_background", spawn_slow)
    real_perf = time.perf_counter
    monkeypatch.setattr(_background.time, "perf_counter", lambda: now[0])
    rc, payload = _background.run(root, "start", 1.0, opts={"state_root": str(root)})
    assert rc == 1 and payload["error"] == "start_timeout" and payload["state"] == "starting"
    assert payload["changed"] is True and len(children) == 1
    monkeypatch.setattr(_background.time, "perf_counter", real_perf)

    try:
        # Immediately after timeout (while child is still sleeping before acquiring .serve_starting.lock):
        st_rc, st = _local.status(root, {"state_root": str(root)})
        assert st_rc == 0 and st["state"] == "starting" and st["background"] is True
        assert st["next_action"] == "status"
        stop_during_rc, stop_during = _background.stop(
            root, _background.profile_at(root), _service.StopBudget(time.perf_counter() + 5, 5),
            opts={"state_root": str(root)},
        )
        assert stop_during_rc == 1 and stop_during["error"] == "starting"
        assert stop_during["state"] == "starting" and stop_during["next_action"] == "status"
        # A second start must wait for the first child instead of launching a duplicate.
        join_rc, joined = _background.run(root, "start", time.perf_counter() + 20, opts={"state_root": str(root)})
        assert join_rc == 0 and joined["state"] == "running" and joined["changed"] is False
        assert len(children) == 1
        assert not (root / "health/serve.starting.json").exists()
    finally:
        profile = _background.profile_at(root)
        budget = _service.StopBudget(time.perf_counter() + 15, 15)
        stop_rc, stop_payload = _background.stop(root, profile, budget, opts={"state_root": str(root)})
        for child in children:
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
        assert stop_rc == 0 and stop_payload.get("clean_stop") is True


def test_quickstart_timeout_reports_starting_and_next_status(spec, monkeypatch):
    _enrollment.setup(spec, seat="grok", apply=True, offline=True)

    def timeout_after_launch(*_):
        exc = ManagedError("start_timeout", 1)
        exc.add_note("background_starting")
        exc.add_note("background_launched")
        raise exc

    monkeypatch.setattr(_background, "start", timeout_after_launch)
    rc, payload = _quickstart.run(spec.root, {"seats": ["grok"], "apply": True, "state_root": str(spec.root)})
    assert rc == 1 and payload["error"] == "start_timeout"
    assert payload["state"] == "starting" and payload["changed"] is True
    assert payload["next_action"] == "status" and "status" in payload["next_command"]


@pytest.mark.parametrize("damaged", [b"", b'{"v":', b"[]", b"null", b'{ "v": 1 }'])
def test_damaged_start_record_never_blocks_the_bus(spec, damaged):
    root = spec.root
    _enrollment.setup(spec, seat="grok", apply=True, offline=True)
    record = root / "health/serve.starting.json"
    io.create(record, damaged)
    status = run(root, "service", "status", "--background")
    assert status["state"] == "stopped"
    assert not _background.starting(root, _background.profile_at(root))
    _background._cleanup_launched(root, "a" * 32)  # Never raises: the record is only a helper.
    _background._cleanup_launched(root)
    assert not record.exists()


def test_startup_window_reports_starting_and_crash_reports_unclean_with_hint(spec, monkeypatch):
    root = spec.root
    _enrollment.setup(spec, seat="grok", apply=True, offline=True)
    io.remove(root / "health/clean_shutdown.json")
    with io.lease(root / ".serve_starting.lock"):
        st = run(root, "status")
        assert st["state"] == "starting" and st["running"] is False and st["background"] is False
        assert st["next_action"] == "status"
        svc = run(root, "service", "status", "--background")
        assert svc["state"] == "starting" and svc["next_action"] == "status"
        qs = run(root, "quickstart", "--seats", "grok", "--dry-run")
        assert qs["state"] == "starting" and qs["next_action"] == "status"
    # Once the starting process is gone with neither clean_shutdown.json nor serve.json, report unclean.
    crashed = run(root, "status", expected=1)
    assert crashed["error"] == "unclean" and crashed["state"] == "unverified"
    assert "verify-audit" in crashed["hint"] and "--state-root" in crashed["hint"]
    start_err = run(root, "service", "start", "--background", expected=1)
    assert start_err["error"] == "unclean" and "verify-audit" in start_err["hint"]
    assert "--state-root" in start_err["hint"]
    # Named profile selector (--profile work) must appear in the unclean repair hint.
    monkeypatch.setenv("LOCALAPPDATA", str(root.parent))
    monkeypatch.setenv("XDG_STATE_HOME", str(root.parent))
    work_root = root.parent / "agent-bus-server/profiles/work"
    _enrollment.setup(_bootstrap.Spec(work_root, f"127.0.0.1:{_free_port()}"), seat="grok", apply=True, offline=True)
    io.remove(work_root / "health/clean_shutdown.json")
    code, raw, err = _run_cli(["status", "--profile", "work", "--json"])
    assert code == 1 and not err
    work_err = json.loads(raw)
    assert work_err["error"] == "unclean"
    assert "admin verify-audit --profile work --resume --apply" in work_err["hint"]


def test_native_service_stop_hints_background_when_background_bus_is_live(spec, monkeypatch):
    root = spec.root
    _enrollment.setup(spec, seat="grok", apply=True, offline=True)
    profile = _background.profile_at(root)
    receipt = {"background_id": "a" * 32, "pid": os.getpid(), "instance_id": "b" * 32}
    view = SimpleNamespace(
        available=True, foreign=False, state="not_installed",
        manager=SimpleNamespace(objects=[{}]), supervisor=None, serve=receipt,
        manager_running=False, supervisor_live=False, owned_serve_live=False, companions={},
    )
    monkeypatch.setattr(_service, "inspect_state", lambda *a, **k: view)
    monkeypatch.setattr(_service, "_active_companions", lambda *_: [])
    monkeypatch.setattr(_service, "_stop_alive", lambda *_: False)
    monkeypatch.setattr(_service, "_process", lambda *_: "live")
    budget = _service.StopBudget(time.perf_counter() + 10, 10)
    rc, payload = _service._stop_locked(root, profile, budget, opts={"state_root": str(root)})
    assert rc == 0 and payload["state"] == "not_installed"
    assert "service stop --background" in payload["hint"]
