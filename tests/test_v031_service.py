# SPDX-License-Identifier: Apache-2.0
"""Wave 3 supervisor, current-user service, and receipt contracts."""

import io as streams
import json
import os
import shutil
import signal
import site
import socket
import stat
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from contextlib import ExitStack
from pathlib import Path
from types import SimpleNamespace

import pytest
from _v030_fixtures import initialized
from test_v030_distribution import _FakeDist
from test_v030_generation import setup_state
from test_v031_watch import until

from agent_bus_mcp import _identity, _listener, _operations, _restore, _tether, cli, server
from agent_bus_mcp import _private_io as io
from agent_bus_mcp import _service as service
from agent_bus_mcp import _service_manager as native
from agent_bus_mcp import _service_process as process
from agent_bus_mcp._errors import Exit, ManagedError


@pytest.fixture
def store(spec):
    initialized(spec)
    root = spec.root
    io.private(root / "services")
    return root, io.read(root / "profile.json")


def _supervisor(epoch):
    return dict(
        v=1, bus_epoch=epoch, supervisor_attempt_id="a" * 32, supervisor_pid=os.getpid(),
        supervisor_birth=str(_tether.process_birth(os.getpid())),
        started_at=time.time(), last_start_at=time.time(), start_op_id=None,
    )


class _Signals:
    session_deadline = None

    def __init__(self):
        import threading

        self.done = threading.Event()

    def wait(self, _duration):
        return False


def test_supervise_lifecycle_stop_latch_and_conflict(store, monkeypatch):
    root, profile = store
    epoch = profile["bus_epoch"]
    sup = _supervisor(epoch)
    io.persist(root / "services/supervisor.json", sup)
    latch = process.StopLatch(root, sup, _Signals())
    monkeypatch.setattr(process, "_spawn_attempt", lambda *_: pytest.fail("unexpected spawn"))
    foreground = dict(pid=os.getpid(), birth=str(_tether.process_birth(os.getpid())), bus_epoch=epoch)
    io.persist(root / "health/serve.json", foreground)
    assert process._supervise_loop(latch, {}) == 5
    assert io.read(root / "services/supervisor_state.json")["state"] == "conflict"
    io.remove(root / "health/serve.json")

    request = dict(v=1, bus_epoch=epoch, stop_op_id="b" * 32, deadline_at=time.time() + 2,
                   supervisor_pid=sup["supervisor_pid"], supervisor_birth="1")
    path = root / "services/stop.request"
    io.persist(path, request)
    assert latch.request() is None
    io.persist(path, dict(request, supervisor_birth=sup["supervisor_birth"]))

    # Steps 3a, 3b and 3c must finish before the watchdog disarms.
    observed = []
    original = _tether.HardDeadlineWatchdog.disarm

    def disarm(self, gen):
        assert not path.exists()
        assert io.read(root / "services/supervisor_state.json")["state"] == "stopped"
        assert service.is_clean_stop_for_current_attempt(root, profile)
        observed.append(gen)
        return original(self, gen)

    monkeypatch.setattr(_tether.HardDeadlineWatchdog, "disarm", disarm)
    assert process._supervise_loop(latch, {}) == 0
    assert observed and latch.signals.done.is_set()
    receipt = io.read(root / "services/last_stop.json")
    assert receipt["stop_op_id"] == request["stop_op_id"] and receipt["had_live_child"] is False
    commit = root / "services/last_stop.commit.json"
    good = io.read(commit)
    for margin in (False, 0.019, 121, "0.1", 10**1000):
        io.persist(commit, dict(good, body_replace_margin_s=margin))
        assert not service.is_clean_stop_for_current_attempt(root, profile)
    io.persist(commit, good)
    io.persist(root / "services/supervisor.json", dict(sup, supervisor_attempt_id="c" * 32))
    assert not service.is_clean_stop_for_current_attempt(root, profile)


class _Manager:
    platform = "linux"
    executable = sys.executable

    def __init__(self, root):
        self.directory = root / "services"
        self.objects = [native.Object("main.service", "main", None),
                        native.Object("main-health.timer", "companion_timer", None)]
        self.rows = {obj.object_id: native.Readback() for obj in self.objects}
        self.starts = []
        self.stops = []
        self.writes = []

    def snapshots(self):
        return self.rows.copy()

    def digest(self, data):
        return io.sha(data) if data is not None else None

    def definition(self, obj, pins):
        return f"{obj.kind} {pins['interpreter_path']}".encode()

    def write(self, obj, data):
        self.writes.append(obj.object_id)
        self.rows[obj.object_id] = native.Readback(data=data, effective=self.digest(data), present=data is not None)

    def reload(self):
        pass

    def pending_start(self, obj):
        return self.rows[obj.object_id].queued

    def enable(self, obj, enabled):
        self.rows[obj.object_id].enabled = enabled

    def start(self, obj):
        self.starts.append(obj.object_id)

    def stop(self, obj, **_):
        self.stops.append(obj.object_id)
        self.rows[obj.object_id].running = False


def _test_manager(root, profile, monkeypatch):
    mgr = _Manager(root)
    monkeypatch.setattr(service, "_manager", lambda *_: mgr)
    monkeypatch.setattr(service, "_identity_matches", lambda *_: True)
    monkeypatch.setattr(service, "_pins", lambda *_: {
        "bus_epoch": profile["bus_epoch"], "interpreter_path": "persistent", "effective_argv": [],
    })
    return mgr


def test_health_tick_and_startup_share_only_the_publication_lock(store, monkeypatch):
    root, profile = store
    _test_manager(root, profile, monkeypatch)
    io.persist(root / "services/managed.json", {"bus_epoch": profile["bus_epoch"]})
    runtime = root / ".service_runtime.lock"
    monkeypatch.setattr(process, "StopSignals", lambda *_: _Signals())
    identity_checks = []

    def verify(*_):
        identity_checks.append(io.busy(runtime))
        return True

    monkeypatch.setattr(service, "_identity_matches", verify)
    assert process.health_tick(root, {}) == 0
    assert identity_checks == [False]
    tick = root / "services/health-tick.json"
    io.remove(tick)

    lock = io._lock
    with io.lease(runtime) as busy:
        assert process.health_tick(root, {}) == 0
        assert not tick.exists()
        collisions = []

        def release_after_contention(path, **kwargs):
            try:
                return lock(path, **kwargs)
            except ManagedError as exc:
                assert path == runtime and exc.exit_code == 5
                collisions.append(path)
                busy.close()
                raise

        monkeypatch.setattr(service, "_identity_matches", lambda *_: True)
        monkeypatch.setattr(io, "_lock", release_after_contention)
        with ExitStack() as stack:
            assert process._startup(root, {}, stack) is not None
        assert collisions == [runtime]


def test_stop_latch_publishes_while_runtime_lock_is_held(store):
    root, profile = store
    sup = _supervisor(profile["bus_epoch"])
    io.persist(root / "services/supervisor.json", sup)
    latch = process.StopLatch(root, sup, _Signals())
    with io.lease(root / ".service_runtime.lock"):
        assert latch._latch_stop("requested", "b" * 32, time.perf_counter() + 1) == 0
        assert service.is_clean_stop_for_current_attempt(root, profile)
        assert io.read(root / "services/supervisor_state.json")["state"] == "stopped"


def test_ready_child_survives_transient_blip_then_stops_after_three_failed_polls(store, monkeypatch):
    root, profile = store
    latch = process.StopLatch(root, _supervisor(profile["bus_epoch"]), _Signals())
    killed = []
    clock = iter((0, 31, 32, 33, 34, 35, 36))
    now = 0

    def poll_readiness(_):
        nonlocal now
        now = next(clock)
        return False

    def serve():
        if now in {31, 33, 34, 35}:
            raise OSError("readiness read failed")
        return {"instance_id": latch.instance}

    latch.instance = "1" * 32
    latch.child = SimpleNamespace(
        poll=lambda: 1 if killed else None, kill=lambda: killed.append(now),
        wait=lambda **_: 1, close=lambda: None,
    )
    io.persist(root / "health/proof.json", {"instance_id": latch.instance})
    monkeypatch.setattr(process, "time", SimpleNamespace(perf_counter=lambda: now))
    monkeypatch.setattr(latch, "wait", poll_readiness)
    monkeypatch.setattr(latch, "verify_serve", serve)
    assert process._monitor_child(latch) == (1, False)
    assert killed == [35]


@pytest.mark.parametrize("terminal", ["state", "sealed_stop"])
def test_terminal_attempt_allows_restart_after_inaccessible_pid_reuse(store, monkeypatch, terminal):
    root, profile = store
    _test_manager(root, profile, monkeypatch)
    sup = _supervisor(profile["bus_epoch"])
    io.persist(root / "services/supervisor.json", sup)
    io.persist(root / "services/managed.json", {"bus_epoch": profile["bus_epoch"]})
    monkeypatch.setattr(service, "_supervisor_process", lambda doc: "inaccessible" if doc else "dead")
    monkeypatch.setattr(process, "StopSignals", lambda *_: _Signals())
    state = dict(v=1, bus_epoch=profile["bus_epoch"], state="stopped", supervisor_attempt_id="c" * 32)
    io.persist(root / "services/supervisor_state.json", state)
    view = service.inspect_state(root, profile, True)
    assert service._stop_alive(root, profile, view)
    with pytest.raises(ManagedError, match="service_supervisor_running"), ExitStack() as stack:
        process._startup(root, {}, stack)
    if terminal == "state":
        io.persist(root / "services/supervisor_state.json", dict(state, supervisor_attempt_id=sup["supervisor_attempt_id"]))
    else:
        latch = process.StopLatch(root, sup, _Signals())
        assert latch._publish_stop({"clean": True}, False, None, time.perf_counter() + 1, time.time() + 1, "signal")
    view = service.inspect_state(root, profile, True)
    assert not service._stop_alive(root, profile, view)
    with ExitStack() as stack:
        assert process._startup(root, {}, stack).attempt != sup["supervisor_attempt_id"]


def test_posix_venv_pins_are_independent_of_python_alias(tmp_path, monkeypatch):
    prefix = tmp_path / "venv"
    bin_dir = prefix / "bin"
    bin_dir.mkdir(parents=True)
    python = bin_dir / "python"
    python.write_bytes(b"interpreter")
    python3 = bin_dir / "python3"
    python3.write_bytes(b"alias")
    fake_sys = SimpleNamespace(platform="linux", executable=str(python3), prefix=str(prefix), base_prefix=str(tmp_path))
    monkeypatch.setattr(service, "sys", fake_sys)
    monkeypatch.setattr(service, "_is_ephemeral", lambda _: False)
    monkeypatch.setattr(service, "_trusted_executable_path", lambda _: None)
    meta = dict(executable=str(python), version="0.3.1", record_projection_sha256="0" * 64)
    manager = SimpleNamespace(executable=python)
    profile = {"bus_epoch": "a" * 32}
    from_alias = service._pins(tmp_path, profile, manager, meta)
    fake_sys.executable = str(python)
    assert service._pins(tmp_path, profile, manager, meta) == from_alias
    assert from_alias["interpreter_path"] == str(python)


def test_windows_venv_without_pythonw_is_refused(tmp_path, monkeypatch):
    prefix = tmp_path / "venv"
    (prefix / "Scripts").mkdir(parents=True)
    (prefix / "pyvenv.cfg").touch()
    python = prefix / "Scripts/python.exe"
    python.touch()
    monkeypatch.setattr(service, "sys", SimpleNamespace(
        platform="win32", executable=str(python), prefix=str(prefix), base_prefix=str(tmp_path),
    ))
    monkeypatch.setattr(service, "_is_ephemeral", lambda _: False)
    with pytest.raises(ManagedError, match="interpreter_unverified") as caught:
        service._pins(tmp_path, {}, None, {"executable": str(python)})
    assert caught.value.exit_code == Exit.REFUSED


@pytest.mark.parametrize("auth_failure", [True, False])
def test_serve_preserves_startup_error_type(spec, monkeypatch, auth_failure):
    from agent_bus_mcp.auth_client import BusAuthConfigError

    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        bound = f"127.0.0.1:{probe.getsockname()[1]}"
    setup_state(spec, monkeypatch, bus=bound)
    failure = BusAuthConfigError("invalid", "synthetic detail") if auth_failure else OSError("store")

    def fail_build(_config):
        raise failure

    monkeypatch.setattr(_operations, "scrub_serve_env", lambda: None)
    monkeypatch.setattr(_operations, "_configure_serve_logging", lambda: None)
    monkeypatch.setattr(server, "_build_instance_from_config", fail_build)
    if auth_failure:
        with pytest.raises(ManagedError, match="^auth_config_invalid$") as caught:
            _operations.run_serve(spec.root)
        assert caught.value.exit_code == Exit.REFUSED
        assert caught.value.__cause__ is failure
    else:
        with pytest.raises(OSError) as caught:
            _operations.run_serve(spec.root)
        assert caught.value is failure
    assert not (spec.root / "health/serve.json").exists()


def test_serve_cleans_up_bus_and_receipt_after_startup_failure(spec, monkeypatch):
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        bound = f"127.0.0.1:{probe.getsockname()[1]}"
    setup_state(spec, monkeypatch, bus=bound)
    receipt = spec.root / "health/serve.json"
    closed = []
    bus = SimpleNamespace(anon_reject_bucket=None, asgi_app=None, close=lambda: closed.append(True))

    def fail_serve(_app, _admission, sock, **_kwargs):
        assert receipt.exists()
        closed.append(sock)
        raise OSError("startup failed")

    monkeypatch.setattr(_operations, "scrub_serve_env", lambda: None)
    monkeypatch.setattr(_operations, "_configure_serve_logging", lambda: None)
    monkeypatch.setattr(server, "_build_instance_from_config", lambda _: bus)
    monkeypatch.setattr(_listener, "serve_managed", fail_serve)
    with pytest.raises(OSError, match="startup failed"):
        _operations.run_serve(spec.root)
    sock, bus_closed = closed
    assert sock.fileno() == -1 and bus_closed
    assert not receipt.exists()


def test_failed_start_gives_rollback_a_stop_budget_and_reports_failure(store, monkeypatch):
    root, profile = store
    mgr = _test_manager(root, profile, monkeypatch)
    managed = {"bus_epoch": profile["bus_epoch"]}
    pending = {"phase": "installed_unverified", "prior_known_good": managed}
    view = service.Inspection(mgr, managed, pending, None, None, None, {}, state="installed_stopped")
    monkeypatch.setattr(service, "_live_key", lambda *_: "seat-a")
    monkeypatch.setattr(service, "_start_intent", lambda *_: "a" * 32)
    monkeypatch.setattr(service, "_start_native", lambda *_: None)
    monkeypatch.setattr(service, "_wait_start", lambda *_args, **_kwargs: (view, False, "service_conflict"))

    def stop(_root, _profile, budget):
        assert budget.deadline - time.perf_counter() > 4.8
        return 1, service.envelope("stop", error="stop_uncertain", changed=True)

    monkeypatch.setattr(service, "_stop_locked", stop)
    rc, body = service._start(root, profile, view, time.perf_counter(), {})
    assert rc == 1 and body["error"] == "rollback_incomplete:stop_uncertain"
    assert body["next_action"] == "Rerun service start or service uninstall --user --apply"


def test_resumed_install_stops_restarted_service_before_reconciliation(store, monkeypatch):
    root, profile = store
    mgr = _test_manager(root, profile, monkeypatch)
    view = service.inspect_state(root, profile, True)
    pending = service._plan(view, "install", service._pins(root, profile, mgr, {}))
    view.journal = pending
    mgr.rows[mgr.objects[0].object_id].running = True
    operations = []

    def stop(*_):
        operations.append("stop")
        mgr.stop(mgr.objects[0])
        return 0, {}

    def reconcile(*_):
        assert not mgr.rows[mgr.objects[0].object_id].running
        operations.append("reconcile")

    monkeypatch.setattr(service, "_stop_locked", stop)
    monkeypatch.setattr(service, "_reconcile_objects", reconcile)
    monkeypatch.setattr(service, "_reconcile_enablement", lambda *_: None)
    assert service._install(root, profile, view, {}, {}, time.perf_counter() + 2)
    assert operations == ["stop", "reconcile"]


def test_stop_cli_requires_watchdog_generation(tmp_path, monkeypatch):
    stopped = []
    watchdog = SimpleNamespace(
        arm_phase=lambda deadline: ("ACCEPTED", None),
        stop_threads=lambda: stopped.append(True),
    )
    monkeypatch.setattr(_tether, "HardDeadlineWatchdog", lambda: watchdog)
    out = streams.StringIO()
    assert service.stop_cli(tmp_path, {}, time.perf_counter(), out, raw=False) == 1
    assert stopped == [True]
    assert out.getvalue() == ""
    assert not list(tmp_path.iterdir())


@pytest.mark.skipif(sys.platform == "win32", reason="platform=POSIX stop signals")
def test_stop_signal_pipe_wakes_once_and_restores_handlers():
    previous = {sig: signal.getsignal(sig) for sig in (signal.SIGINT, signal.SIGTERM)}
    with ExitStack() as stack:
        signals = process.StopSignals(stack, "a" * 32)
        assert not signals.wait(0)
        signal.getsignal(signal.SIGTERM)(signal.SIGTERM, None)
        assert signals.wait(0)
        assert os.read(signals.read_fd, 1) == b"\x01"
        assert not signals.wait(0)
    assert {sig: signal.getsignal(sig) for sig in previous} == previous


def test_stop_cli_reports_uninstalled_and_honors_json(store, monkeypatch):
    root, profile = store
    _test_manager(root, profile, monkeypatch)
    out, err = streams.StringIO(), streams.StringIO()
    assert service.stop_cli(root, {"json": True}, time.perf_counter(), out, raw=False, error_output=err) == 0
    assert json.loads(out.getvalue())["state"] == "not_installed"
    assert err.getvalue() == ""

    with io.lease(root / ".service.lock"):
        for as_json in (True, False):
            out, err = streams.StringIO(), streams.StringIO()
            assert service.stop_cli(root, {"json": as_json}, time.perf_counter(), out, raw=False, error_output=err) == 5
            if as_json:
                assert json.loads(out.getvalue())["error"] == "service_busy"
                assert err.getvalue() == ""
            else:
                assert out.getvalue() == "" and err.getvalue() == "service_busy\n"


@pytest.fixture
def unavailable_bus():
    # Reserve a loopback port without listening. A service on 8080 would turn a
    # connection failure into a response from an unrelated process.
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        yield f"127.0.0.1:{probe.getsockname()[1]}"


def test_service_readiness_rollback_restore_handoff_and_xml(spec, monkeypatch, unavailable_bus):
    setup_state(spec, monkeypatch, bus=unavailable_bus)
    root = spec.root
    profile = io.read(root / "profile.json")
    mgr = _test_manager(root, profile, monkeypatch)
    opts = {"apply": True, "with_health_check": True}
    def run(action):
        return service.run(root, action, opts, {}, time.perf_counter())

    rc, reply = run("install")
    assert rc == 0 and reply["changed"] and not mgr.starts
    directory = root / "services"
    pending = io.read(directory / "journal.json")
    assert pending["phase"] == "installed_unverified" and len(pending["objects"]) == 2
    assert run("install")[1]["changed"] is False
    assert service._live_key(root, profile) == profile["seats"][0]
    # The developer may already have an unrelated listener on the fixture's port.
    with socket.socket() as reserved:
        reserved.bind(("127.0.0.1", 0))
        offline = dict(profile, bus=f"127.0.0.1:{reserved.getsockname()[1]}")
        assert service._signed_probe(root, offline, {"instance_id": "a" * 32}) == "running_probe_unavailable"

    main = mgr.objects[0]
    mgr.rows[main.object_id].running = True
    mgr.rows[main.object_id].pid = os.getpid()
    sup = _supervisor(profile["bus_epoch"])
    io.persist(directory / "supervisor.json", sup)
    serve = dict(pid=os.getpid(), birth=str(_tether.process_birth(os.getpid())), bound=profile["bus"],
                 bus_epoch=profile["bus_epoch"], instance_id="8" * 32,
                 supervisor_pid=sup["supervisor_pid"], supervisor_birth=sup["supervisor_birth"])
    io.persist(root / "health/serve.json", serve)
    io.persist(root / "health/proof.json", {"instance_id": serve["instance_id"]})
    io.remove(root / "health/clean_shutdown.json")
    monkeypatch.setattr(service, "_signed_probe", lambda *_: "running")
    assert run("status")[1]["state"] == "running"
    assert io.read(directory / "managed.json")["verified"] is False
    assert run("start")[1]["changed"] is True
    assert run("start")[1]["changed"] is False
    assert not (directory / "journal.json").exists() and not mgr.starts
    with pytest.raises(ManagedError, match="service_supervisor_running"):
        _restore._service_handoff_check(root, profile)

    good = io.read(directory / "managed.json")
    stable = service.inspect_state(root, profile, True)
    prior = service._plan(stable, "install", dict(bus_epoch=profile["bus_epoch"], interpreter_path="new"), True)
    mgr.rows[main.object_id].running = False
    io.remove(directory / "supervisor.json")
    io.remove(root / "health/serve.json")
    prior.update(phase="restarting_prior_service", prior_known_good=good, prior_start_op_id="c" * 32)
    service._save(directory, prior)
    view = service.inspect_state(root, profile, True)
    for invoked in (True, False):
        prior["prior_start_invoked"] = invoked
        service._save(directory, prior)
        assert service._restart_prior(root, profile, view, prior, time.perf_counter() + 2, {}) == "rollback_restart_failed"
        assert not mgr.starts
    for obj in mgr.objects:
        mgr.enable(obj, False)
    paths = _restore._service_handoff_check(root, profile)
    assert paths[0]["path"] == "services/managed.json"

    xml = native._task_xml([r"C:\path with space\pythonw.exe", "-I", "--state-root", "space % $"], root, "S-1-5-18", False)
    task = ET.fromstring(xml)
    ns = {"t": native._XML}
    settings = task.find("t:Settings", ns)
    expected = dict(Priority="5", ExecutionTimeLimit="PT0S", MultipleInstancesPolicy="IgnoreNew",
                    DisallowStartIfOnBatteries="false", StopIfGoingOnBatteries="false")
    assert {name: settings.findtext("t:" + name, namespaces=ns) for name in expected} == expected
    assert task.findtext(".//t:RunLevel", namespaces=ns) == "LeastPrivilege"
    assert task.findtext(".//t:WorkingDirectory", namespaces=ns) == str(root)
    settings.find("t:Enabled", ns).text = "false"
    assert native._task_digest(xml) == native._task_digest(ET.tostring(task))
    settings.find("t:Priority", ns).text = "7"
    assert native._task_digest(xml) != native._task_digest(ET.tostring(task))
    assert native._unit_quote('a b\\c"%$') == '"a b\\\\c\\"%%$$"'


def _uv_tool_junction(root, junction):
    wheel = Path(os.environ["MATRIX_CANDIDATE_WHEEL"])
    env = dict(os.environ, UV_TOOL_DIR=str(root / "uv-tools"),
               UV_TOOL_BIN_DIR=str(root / "uv-bin"), UV_CACHE_DIR=str(root / "uv-cache"))
    env.pop("PYTHONPATH", None)
    subprocess.run(
        ["uv", "tool", "install", "--python", str(junction / "python.exe"), str(wheel)],
        env=env, check=True, capture_output=True, timeout=180,
    )
    home = root / "uv-tools" / "agent-bus-server"
    shim = home / "Scripts" / "pythonw.exe"
    launcher = home / "Scripts" / "agent-bus-server.exe"
    assert shim.is_file() and launcher.is_file()
    witness = subprocess.check_output(
        [home / "Scripts" / "python.exe", "-I", "-c",
         "from agent_bus_mcp._identity import installed_record_witness; print(*installed_record_witness())"],
        env=env, text=True, timeout=20,
    )
    projection, size = witness.split()
    assert len(projection) == 64 and int(size) > 0
    return home, shim, launcher, projection


@pytest.mark.skipif(os.name != "nt", reason="Windows venv launcher and junction")
def test_win_uv_tool_junction_install_and_rebind(store, monkeypatch):
    root, profile = store
    config = io.private(root / "venv")
    scripts = io.private(config / "Scripts")
    shim = scripts / "pythonw.exe"
    shim.write_bytes(b"persistent venv shim")
    (config / "pyvenv.cfg").write_text("home = C:\\Python\n", encoding="utf-8")
    versions = io.private(root / "versions")
    one, two = io.private(versions / "python-one"), io.private(versions / "python-two")
    (one / "pythonw.exe").write_bytes(b"base python one")
    (two / "pythonw.exe").write_bytes(b"base python two")
    uv = versions / "python-minor"
    command = os.environ["COMSPEC"]

    def junction(target):
        subprocess.run([command, "/d", "/c", "mklink", "/J", str(uv), str(target)], check=True, capture_output=True)
        is_junction = (
            os.path.isjunction(uv)
            if hasattr(os.path, "isjunction")
            else bool(os.lstat(uv).st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT)
        )
        assert is_junction

    real_tool = os.environ.get("TEST_MODE") == "installed" and os.environ.get("MATRIX_CANDIDATE_WHEEL")
    junction(Path(sys._base_executable).parent if real_tool else one)
    try:
        launcher, projection = shim, "f" * 64
        target = one / "pythonw.exe"
        if real_tool:
            config, shim, launcher, projection = _uv_tool_junction(root, uv)
            target = Path(sys._base_executable).with_name("pythonw.exe").resolve()
            assert target.is_file()
            shutil.copyfile(target, two / "pythonw.exe")
            with (two / "pythonw.exe").open("ab") as file:
                file.write(b"patch fixture")
        monkeypatch.setattr(sys, "prefix", str(config))
        monkeypatch.setattr(sys, "executable", str(shim))
        monkeypatch.setattr(sys, "_base_executable", str(uv / "python.exe"))
        (two / "python.exe").write_bytes(b"patch fixture")
        monkeypatch.setattr(service, "_is_ephemeral", lambda _: False)
        meta = dict(executable=str(launcher), version=service.__version__, record_projection_sha256=projection)
        mgr = _Manager(root)
        mgr.executable = str(shim)
        first = service._pins(root, profile, mgr, meta)
        assert first["effective_argv"][0] == str(shim)
        assert first["interpreter_target_path"] == str(target)
        os.rmdir(uv)
        junction(two)
        assert not service._identity_matches(root, profile, mgr, first, meta)
        rebound = service._pins(root, profile, mgr, meta)
        assert rebound["interpreter_target_sha256"] != first["interpreter_target_sha256"]
        assert rebound["interpreter_shim_sha256"] == first["interpreter_shim_sha256"]
    finally:
        os.rmdir(uv)


@pytest.mark.skipif(os.name != "nt", reason="Windows atomic supervised child")
def test_windows_spawn_two_standard_handles_and_private_event(store):
    root, profile = store
    log = root / "services/serve.log"
    io.create(log)
    child = process._win_spawn(
        ["-c", "import sys; print('output'); print('error', file=sys.stderr)"],
        dict(os.environ), log.parent, log, lambda: False,
    )
    try:
        assert child.wait(timeout=5) == 0
    finally:
        child.close()
    assert set(io.load(log).splitlines()) == {b"output", b"error"}
    name = process.event_name(profile["bus_epoch"], os.getpid(), supervisor=True)
    with process.private_event(name) as handle:
        assert process.kernel.WaitForSingleObject(handle, 0) == 258
        assert process.signal_event(name)
        assert process.kernel.WaitForSingleObject(handle, 0) == 0


def test_stop_companion_only_and_no_maintenance_probe(store, monkeypatch):
    root, profile = store
    mgr = _test_manager(root, profile, monkeypatch)
    rc, _ = service.run(root, "install", {"apply": True, "with_health_check": True}, {}, time.perf_counter())
    assert rc == 0
    orig = io.lease

    def lease(path):
        assert path.name == ".service.lock"
        return orig(path)

    monkeypatch.setattr(io, "lease", lease)
    monkeypatch.setattr(io, "busy", lambda _: pytest.fail("unexpected lock probe"))
    timer = mgr.objects[1].object_id
    mgr.rows[timer].running = True
    for changed in (True, False):
        out = streams.StringIO()
        assert service.stop_cli(root, {}, time.perf_counter(), out, raw=False) == 0
        payload = json.loads(out.getvalue())
        assert payload["changed"] is changed and payload["clean_stop"] is None and len(payload) == 13
    assert mgr.rows[timer].enabled
    assert not (root / "services/stop.request").exists()


def test_supervised_listener_signed_readiness_and_certified_stop(spec, monkeypatch):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        bound = f"127.0.0.1:{sock.getsockname()[1]}"
    setup_state(spec, monkeypatch, bus=bound)
    root = spec.root
    directory = io.private(root / "services")
    profile = io.read(root / "profile.json")
    sup = _supervisor(profile["bus_epoch"])
    io.persist(directory / "supervisor.json", sup)
    latch = process.StopLatch(root, sup, _Signals())
    source = Path(service.__file__).parent.parent
    code = (
        "import sys; sys.path[:0] = [sys.argv.pop(1), sys.argv.pop(1)]; from agent_bus_mcp.cli import main; "
        "sys.exit(main(identity=lambda: {}))"
    )
    args = ["-c", code, str(source), site.getusersitepackages(), "serve", "--state-root", str(root),
            "--supervisor-pid", str(sup["supervisor_pid"]), "--supervisor-birth", sup["supervisor_birth"]]
    log = directory / "serve.log"
    io.create(log)
    latch.child_spawned_at = time.time()
    if os.name == "nt":
        child = process._win_spawn(args, dict(os.environ), directory, log, lambda: False)
    else:
        with io.stream(log, "r+b") as output:
            child = subprocess.Popen([sys.executable, "-I", *args], stdout=output, stderr=output)
    try:
        latch.child = child
        latch.birth = str(_tether.process_birth(child.pid))
        ready = until(latch.verify_serve, timeout=10)
        assert ready["supervisor_pid"] == os.getpid() and ready["supervisor_birth"] == sup["supervisor_birth"]
        assert until(lambda: service._signed_probe(root, profile, ready) == "running", timeout=5)
        op = "b" * 32
        assert latch._latch_stop("requested", op, time.perf_counter() + 8) == 0
        assert service._valid_report(root, profile)
        assert service.is_clean_stop_for_current_attempt(root, profile)
        body = io.read(directory / "last_stop.json")
        assert body["had_live_child"] and body["serve_instance_id"] == ready["instance_id"]
        sidecar = root / "health/clean_shutdown.instance.json"
        original = io.read(sidecar)
        assert set(original) == service._SIDE_KEYS
        assert original["clean_shutdown_sha256"] == io.digest(root / "health/clean_shutdown.json")
        io.persist(sidecar, dict(original, serve_instance_id="0" * 32))
        assert not service.is_clean_stop_for_current_attempt(root, profile)
    finally:
        if os.name != "nt" or latch.child is not None:
            if child.poll() is None:
                child.kill()
            child.wait(timeout=5)
            if os.name == "nt":
                child.close()


@pytest.mark.parametrize("args", [[], ["other"], ["install"], ["start", "--timeout", "0"], ["uninstall", "--with-health-check"]])
def test_service_cli_early_refusal_envelope(args):
    out = streams.StringIO()
    assert cli.main(["service", *args, "--json"], identity=lambda: pytest.fail("unexpected identity probe"),
                    stdout=out) == 2
    doc = json.loads(out.getvalue())
    assert len(doc) == 13 and doc["ok"] is False and doc["committed"] is False
    assert doc["error"] == "usage_error"


def test_record_projection_excludes_installer_rows(tmp_path):
    class Distribution:
        def __init__(self, rows):
            self.rows = rows

        def read_text(self, _):
            return self.rows

        def locate_file(self, name):
            return tmp_path / name

    rows = []
    for name in ("agent_bus_mcp/__init__.py", "agent_bus_server-0.3.1.dist-info/METADATA",
                 "agent_bus_server-0.3.1.dist-info/WHEEL", "agent_bus_server-0.3.1.dist-info/entry_points.txt"):
        path = Path(tmp_path, name)
        path.parent.mkdir(exist_ok=True)
        path.write_bytes(name.encode())
        digest, _, size = _identity._file_digests(path)
        rows.append(f"{name},sha256={digest},{size}")
    a = Distribution("\n".join(rows + ["../../bin/agent-bus-server,sha256=first,12", "agent_bus_mcp/__pycache__/x.pyc,,"]))
    b = Distribution("\n".join(["agent_bus_server-0.3.1.dist-info/INSTALLER,sha256=uv,2", *reversed(rows)]))
    project = _identity._record_projection
    assert project(a, _identity._parse_record(a)) == project(b, _identity._parse_record(b))


def test_service_uv_launcher_copy_requires_receipt_and_record_bytes(tmp_path):
    class Distribution(_FakeDist):
        def read_text(self, filename):
            return "uv\n" if filename == "INSTALLER" else super().read_text(filename)

    venv = tmp_path / "uv-tools/agent-bus-server"
    scripts = venv / "Scripts" if os.name == "nt" else venv / "bin"
    package = venv / "agent_bus_mcp"
    tools = tmp_path / "uv-bin"
    for folder in (scripts, package, tools):
        folder.mkdir(parents=True)
    name = "agent-bus-server.exe" if os.name == "nt" else "agent-bus-server"
    original, alias = scripts / name, tools / name
    entries = {package / "__init__.py": b"package\n", package / "cli.py": b"cli\n", original: b"launcher\n"}
    rows = []
    for path, raw in entries.items():
        path.write_bytes(raw)
        digest, _, size = _identity._file_digests(path)
        rows.append(f"{path.relative_to(venv).as_posix()},sha256={digest},{size}")
    alias.write_bytes(entries[original])
    original.chmod(0o700)
    alias.chmod(0o700)
    receipt = venv / "uv-receipt.toml"
    receipt.write_text(
        '[tool]\nentrypoints = [{name="agent-bus-server", from="agent-bus-server", '
        f'install-path="{alias.as_posix()}"}}]\n', encoding="utf-8",
    )
    dist = Distribution(_identity.DIST_NAME, service.__version__, scripts=_identity.EXPECTED_SCRIPTS,
                        record="\n".join(rows), root=venv)
    options = dict(distributions=[dist], package_file=package / "__init__.py", script_dir=scripts, path_env=str(tools))
    with pytest.raises(ManagedError, match="launcher_unverified"):
        _identity.guard(str(alias), **options)
    assert _identity.guard(str(alias), allow_uv_launcher=True, **options)["executable"] == str(original)
    alias.write_bytes(b"different launcher\n")
    with pytest.raises(ManagedError, match="launcher_unverified"):
        _identity.guard(str(alias), allow_uv_launcher=True, **options)
