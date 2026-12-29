# SPDX-License-Identifier: Apache-2.0
"""Watch CLI and worker lifecycle against an ephemeral managed listener."""

import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time
from contextlib import contextmanager, nullcontext, suppress
from dataclasses import replace
from types import SimpleNamespace

import pytest
from test_v030_generation import SEAT, setup_state

from agent_bus_mcp import _coordinator as coord
from agent_bus_mcp import _listener, auth_server
from agent_bus_mcp import _private_io as io
from agent_bus_mcp import _tether as tether
from agent_bus_mcp import _watch as watch
from agent_bus_mcp import _watch_worker as worker
from agent_bus_mcp import _write_admission as wa
from agent_bus_mcp._errors import Exit, ManagedError
from agent_bus_mcp._managed_http import OwnerLossAborted, _AbortController
from agent_bus_mcp._wire import PerfDeadline


@pytest.mark.parametrize("error", [OwnerLossAborted(), ManagedError("fenced_out", Exit.CONFLICT)])
@pytest.mark.parametrize(
    "cleanup_error", [ManagedError("coordinator_busy", Exit.UNKNOWN), OSError()]
)
def test_daemon_cleanup_preserves_primary_exit(tmp_path, monkeypatch, error, cleanup_error):
    def fail_cycle(*_):
        raise error

    def clear(_):
        raise cleanup_error

    client = SimpleNamespace(credentials=SimpleNamespace(epoch="epoch"))
    writer = SimpleNamespace(clear=clear)
    monkeypatch.setattr(worker, "ManagedClient", lambda *_, **__: nullcontext(client))
    monkeypatch.setattr(worker, "admission", lambda *_, **__: None)
    monkeypatch.setattr(worker, "_lock_writer", lambda *_: (tmp_path, nullcontext()))
    monkeypatch.setattr(worker, "_arm", lambda *_: (writer, {}))
    monkeypatch.setattr(worker, "_poll_daemon", fail_cycle)
    monkeypatch.setattr(worker, "_mirrors", lambda *_: None)
    monkeypatch.setattr(coord, "ensure_coordinator_capacity_before_mkdir", lambda *_: None)
    monkeypatch.setattr(
        coord, "open_coordinator_rw", lambda *_, **__: SimpleNamespace(close=lambda: None)
    )
    monkeypatch.setattr(io, "reserve", lambda *_: None)
    with pytest.raises(ManagedError) as caught:
        worker.run(
            tmp_path,
            {"seat": SEAT},
            (1, 1),
            "epoch",
            PerfDeadline(time.perf_counter() + 2),
            _AbortController(),
            threading.Event(),
            "nonce",
            {},
            acknowledge=lambda _: None,
        )
    assert caught.value is error
    assert caught.value.exit_code in (Exit.OWNER_LOST, Exit.CONFLICT)


@pytest.mark.parametrize("owner_live", [True, False])
def test_windows_ack_eof_reports_owner_loss(tmp_path, monkeypatch, owner_live):
    sup = watch._Supervisor(tmp_path, {"seat": SEAT}, {}, None)
    sup.windows = True
    sup.deadline = time.perf_counter() + 2
    process = SimpleNamespace(direct_pid=42, direct_birth=123, attempt=None, pinned_io=False)
    monkeypatch.setattr(sup, "_arguments", lambda *_: [])
    monkeypatch.setattr(sup, "_owner_live", lambda: owner_live)
    monkeypatch.setattr(tether, "win_spawn_worker", lambda *_, **__: (process, None, "arm_ack_eof"))
    with pytest.raises(ManagedError) as caught:
        sup._spawn(sup.deadline - 0.2, takeover=False)
    assert (caught.value.code, caught.value.exit_code) == (
        ("arm_ack_eof", Exit.OPERATION) if owner_live else ("owner_lost", Exit.OWNER_LOST)
    )


def test_supervisor_graceful_stop_precedes_spawn(tmp_path, monkeypatch):
    sup = watch._Supervisor(tmp_path, {"seat": SEAT}, {}, None)
    sup.windows = False
    sup.wd = SimpleNamespace(arm_phase=lambda _: ("ACCEPTED", 1))
    monkeypatch.setattr(sup, "_owner_live", lambda: True)
    monkeypatch.setattr(sup, "_finish", lambda code: code)
    monkeypatch.setattr(sup, "_spawn", lambda *_, **__: pytest.fail("spawned during stop"))

    def preflight(_):
        sup.graceful.set()
        return "epoch", object()

    monkeypatch.setattr(sup, "_preflight", preflight)
    assert sup.supervise(time.perf_counter()) == 0


def test_supervisor_graceful_wait_covers_cycle_and_cleanup(tmp_path, monkeypatch):
    sup = watch._Supervisor(tmp_path, {"seat": SEAT}, {}, None)
    sup.worker_pid = 42
    sup.graceful.set()
    advances = []
    exited = iter([None, None, 0])
    monkeypatch.setattr(sup, "_owner_live", lambda: True)
    monkeypatch.setattr(sup, "_exited", lambda: next(exited))
    monkeypatch.setattr(sup, "_advance", advances.append)
    monkeypatch.setattr(sup, "_finish", lambda code, *_args, **_kwargs: code)
    monkeypatch.setattr(time, "perf_counter", lambda: 10)
    monkeypatch.setattr(time, "sleep", lambda _: None)
    stops = []
    monkeypatch.setattr(worker, "request_graceful_stop", stops.append)
    assert sup._monitor() == 0
    assert stops == [42]
    assert len(advances) == 1
    assert advances[0] > 10 + worker.DAEMON_CYCLE_S + worker.DAEMON_CLEAR_S


@contextmanager
def live_bus(spec, monkeypatch, notify="", prepare=None, rpc_app=None):
    import uvicorn

    spec = replace(spec, dark_reader_notify=notify)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        root = spec.root
        bound = f"127.0.0.1:{port}"
        setup_state(spec, monkeypatch, role="poller", bus=bound)
        if prepare is not None:
            prepare(spec)
        proof = _listener.ListenerProof(
            bound=bound,
            bus_epoch=bytes.fromhex(io.read(root / "profile.json")["bus_epoch"]),
            generation_key=lambda gen: io.load(root / "listener/bik.1") if gen == 1 else None,
            key_is_live=lambda kid: any(
                r["key_id"] == kid for r in io.read(root / "auth/auth_keys.json")["keys"]
            ),
            admission=SimpleNamespace(proof_admitted=lambda _: True),
        )
        with wa._managed_context(
            wa.WriteAdmission(checkpoint_dir=spec.audit_checkpoint_dir, dark_reader_notify=notify)
        ):
            bus = auth_server.AuthenticatedBusInstance(
                db_path=root / "bus.db",
                auth_keys_path=root / "auth/auth_keys.json",
                log_dir=root / "audit",
                port=port,
                mode="enforce",
            )

        async def app(scope, receive, send):
            if scope.get("path") != "/listener-proof":
                if rpc_app is None:
                    await bus.asgi_app(scope, receive, send)
                else:
                    await rpc_app(bus.asgi_app, scope, receive, send)
                return
            assert b"authorization" not in dict(scope["headers"])
            await proof(scope, receive, send)

        server = uvicorn.Server(
            uvicorn.Config(
                app,
                log_config=None,
                log_level="warning",
                access_log=False,
                proxy_headers=False,
                timeout_keep_alive=10,
            )
        )
        thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        thread.start()
        try:
            until(lambda: server.started, timeout=8)
            yield bus
        finally:
            server.should_exit = True
            thread.join(8)
            bus.close()
            assert not thread.is_alive()


def until(predicate, timeout=5):
    end = time.perf_counter() + timeout
    while time.perf_counter() < end:
        result = predicate()
        if result:
            return result
        time.sleep(0.01)
    pytest.fail("condition did not become true")


def cli_args(root, *args):
    return [
        sys.executable,
        "-c",
        "import sys; from agent_bus_mcp.cli import main; "
        "sys.exit(main(identity=lambda: {'version':'0.3.1','installed_sha256':'0'*64}))",
        *args,
        "--state-root",
        str(root),
        "--seat",
        SEAT,
        "--json",
    ]


def cli(root, *args):
    return subprocess.run(cli_args(root, *args), capture_output=True, timeout=12)


def readframe(pipe, timeout=6):
    frames = []
    thread = threading.Thread(target=lambda: frames.append(pipe.readline()), daemon=True)
    thread.start()
    thread.join(timeout)
    assert frames and frames[0], "missing CLI frame"
    return json.loads(frames[0])


@contextmanager
def daemon(root, owner, *args):
    with subprocess.Popen(
        cli_args(
            root,
            "watch",
            "--owner-pid",
            str(owner.pid),
            "--owner-start",
            str(tether.process_birth(owner.pid)),
            "--interval",
            "1",
            *args,
        ),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as proc:
        try:
            yield proc
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait(5)


def test_watch_cli_once_stale_takeover_and_standby(spec, monkeypatch):
    root = spec.root
    with live_bus(spec, monkeypatch) as bus:
        assert json.loads(cli(root, "watch", "--status").stdout)["state"] == "absent"
        assert not (root / "coordinator").exists()
        once = cli(root, "watch", "--once")
        assert once.returncode == 0, (once.stdout, once.stderr)
        first = json.loads(once.stdout)
        assert first["mode"] == "once" and first["writer_gen"] == 1
        status = json.loads(cli(root, "watch", "--status").stdout)
        assert status["state"] == "idle_once"

        epoch = first["bus_epoch"]
        sdir = coord.seat_dir(root, epoch, SEAT)
        with coord.open_coordinator_rw(sdir / "coordinator.sqlite3", busy_timeout_ms=150) as db:
            db.execute("UPDATE writer_lease SET lease_state='active',active_token=?", ("1" * 32,))
        db.close()
        stale = cli(root, "watch", "--once")
        assert stale.returncode == 0, (stale.stdout, stale.stderr)
        assert json.loads(stale.stdout)["writer_gen"] == 2

        if sys.platform == "darwin":
            refused = cli(
                root,
                "watch",
                "--owner-pid",
                str(os.getpid()),
                "--owner-start",
                str(tether.process_birth(os.getpid())),
            )
            assert refused.returncode == 2
            assert json.loads(refused.stdout)["error"] == "daemon_unsupported_on_platform"
            with bus._conn() as db:
                db.execute(
                    "INSERT INTO messages(ts,from_agent,to_agent,subject,body) VALUES(?,?,?,?,?)",
                    (time.time(), "seat-b", SEAT, "fixture", "message"),
                )
            assert cli(root, "watch", "--once").returncode == 0
            waiter = cli(root, "exit-wake", "--managed", "--timeout", "3")
            assert waiter.returncode == 0, (waiter.stdout, waiter.stderr)
            assert json.loads(waiter.stdout)["records"][0]["message_ids"] == [1]
            return

        with subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"]) as owner:
            try:
                with daemon(root, owner, "--standby-timeout", "8") as contender:
                    armed = readframe(contender.stdout)
                    assert armed.get("armed"), (armed, contender.communicate(timeout=3))
                    assert armed["writer_gen"] == 3
                    with daemon(root, owner, "--standby-timeout", "8") as standby:
                        notice = readframe(standby.stderr)
                        assert notice["state"] == "standby"
                        with io.lease_retry(
                            coord.barrier_lock_path(root),
                            deadline=time.perf_counter() + 1,
                            create_file=False,
                        ):
                            pass
                        contender.kill()
                        contender.wait(5)
                        acquired = readframe(standby.stdout)
                        assert acquired.get("armed"), acquired
                        assert acquired["writer_gen"] == 4
                        assert 0 <= acquired["takeover_probe_free_to_ack_ms"] <= 1800
                        owner.kill()
                        owner.wait(5)
                        assert standby.wait(4) == 3, standby.communicate()
                        assert (
                            tether.inspect_process(acquired["worker_pid"], acquired["worker_birth"])
                            == "dead"
                        )
            finally:
                if owner.poll() is None:
                    owner.kill()


@pytest.mark.skipif(sys.platform != "linux", reason="POSIX worker signal separation")
def test_monitor_separates_graceful_and_abort():
    from agent_bus_mcp._watch_worker import owner_monitor

    abort = _AbortController()
    with owner_monitor(
        os.getpid(), tether.process_birth(os.getpid()), abort, daemon=True
    ) as graceful:
        os.kill(os.getpid(), signal.SIGUSR2)
        assert graceful.wait(1)
        assert not abort.is_set()
        os.kill(os.getpid(), signal.SIGTERM)
        until(abort.is_set, timeout=1)


def test_once_stdout_or_timeout_is_terminal(spec, monkeypatch):
    with live_bus(spec, monkeypatch):
        root = spec.root
        args = cli_args(root, "watch", "--once")
        with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            proc.stdout.close()
            assert proc.wait(8) == 1
            assert json.loads(proc.stderr.readline())["error"] == "stdout_write_failed"


LATE_WRITER = (
    "import threading, time\n"
    "from types import SimpleNamespace\n"
    "from agent_bus_mcp import _tether\n"
    "class Late(threading.Thread):\n"
    "    def run(self):\n"
    "        time.sleep(0.05)\n"
    "        super().run()\n"
    "_tether.threading = SimpleNamespace(**{**vars(threading), 'Thread': Late})\n"
)


def test_once_reports_its_error_when_the_writer_starts_late(spec, monkeypatch):
    with live_bus(spec, monkeypatch):
        args = cli_args(spec.root, "watch", "--once")
        args[2] = LATE_WRITER + args[2]
        with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            proc.stdout.close()
            assert proc.wait(8) == 1
            assert json.loads(proc.stderr.read() or b"{}").get("error") == "stdout_write_failed"


def test_once_reports_a_stdout_that_nobody_reads(spec, monkeypatch):
    larger_than_any_pipe = (
        "from agent_bus_mcp import _tether\n"
        "write = _tether.bounded_raw_write\n"
        "_tether.bounded_raw_write = lambda target, data, *a, **k: write(\n"
        "    target, data + b' ' * (1 << 21) * (target == 'stdout'), *a, **k)\n"
    )
    with live_bus(spec, monkeypatch):
        args = cli_args(spec.root, "watch", "--once", "--timeout", "3")
        args[2] = LATE_WRITER.replace("0.05", "0.15") + larger_than_any_pipe + args[2]
        with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            try:
                assert proc.wait(8) == 1
                assert json.loads(proc.stderr.read() or b"{}").get("error") == "stdout_write_failed"
            finally:
                proc.kill()


PROBE = r"""
import os, sys, time, traceback
from agent_bus_mcp import _tether
begin = time.perf_counter()
out = os.open({path!r}, os.O_CREAT | os.O_APPEND | os.O_WRONLY)
def note(*a):
    os.write(out, (f"{{time.perf_counter() - begin:.3f}} " + " ".join(map(str, a)) + chr(10)).encode())
real_write, real_exit = _tether.bounded_raw_write, os._exit
def write(target, data, deadline, *a, **k):
    data += b" " * ({pad} * (target == "stdout"))
    note("enter", target, len(data), "deadline", round(deadline - begin, 3))
    got = real_write(target, data, deadline, *a, **k)
    note("leave", target, got)
    return got
def leave(code):
    note("exit", code, " | ".join(x.strip().replace(chr(10), " ") for x in traceback.format_stack()[-4:]))
    real_exit(code)
raw = os.write
def traced(fd, data):
    if fd in (1, 2):
        note("os.write begins", fd, len(data))
    n = raw(fd, data)
    if fd in (1, 2):
        note("os.write ends", fd, n)
    return n
os.write = traced
_tether.bounded_raw_write = write
os._exit = leave
_tether.HardDeadlineWatchdog.__init__.__kwdefaults__["on_exit"] = leave
"""

PLAIN = r"""
import os, sys, threading, time
begin = time.perf_counter()
out = os.open({path!r}, os.O_CREAT | os.O_APPEND | os.O_WRONLY)
def note(*a):
    os.write(out, (f"{{time.perf_counter() - begin:.3f}} " + " ".join(map(str, a)) + chr(10)).encode())
def send(fd, size):
    note("begins", fd, size)
    note("ends", fd, os.write(fd, b"x" * size))
threading.Thread(target=send, args=(1, {pad}), daemon=True).start()
time.sleep(0.5)
threading.Thread(target=send, args=(2, 20), daemon=True).start()
time.sleep(1)
note("exit")
os._exit(1)
"""


@pytest.mark.parametrize("pad", [1 << 21, 1 << 17, 0])
@pytest.mark.parametrize("late", [False, True])
@pytest.mark.parametrize("kind", ["plain", "watch"])
def test_probe(spec, monkeypatch, tmp_path, kind, late, pad):
    path = tmp_path / "times.txt"
    with live_bus(spec, monkeypatch):
        if kind == "plain":
            args = [sys.executable, "-c", PLAIN.format(path=str(path), pad=pad or 1)]
        else:
            args = cli_args(spec.root, "watch", "--once", "--timeout", "3")
            args[2] = LATE_WRITER * late + PROBE.format(path=str(path), pad=pad) + args[2]
        started = time.perf_counter()
        with subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE) as proc:
            try:
                code = proc.wait(8)
                lasted = time.perf_counter() - started
                error = proc.stderr.read()
            finally:
                proc.kill()
    raise AssertionError(
        f"PROBE {kind} late={late} pad={pad} code={code} {lasted:.2f}s {error!r}\n{path.read_text()}"
    )


@pytest.mark.skipif(sys.platform == "darwin", reason="Daemon is unavailable on Darwin")
def test_daemon_graceful_exit_clears_active_lease(spec, monkeypatch):
    from agent_bus_mcp._watch_worker import request_graceful_stop

    with (
        live_bus(spec, monkeypatch),
        daemon(spec.root, type("Owner", (), {"pid": os.getpid()})()) as proc,
    ):
        frame = readframe(proc.stdout)
        assert frame.get("armed"), frame
        if os.name == "nt":
            request_graceful_stop(frame["worker_pid"])
        else:
            with suppress(ProcessLookupError):
                proc.send_signal(signal.SIGTERM)
        assert proc.wait(4) == 0, proc.communicate()
        assert json.loads(cli(spec.root, "watch", "--status").stdout)["state"] == "idle"


def test_once_watchdog_reserves_unwind_and_output(spec, monkeypatch):
    monkeypatch.setenv("AGENT_BUS_SEAT", SEAT)
    args = cli_args(spec.root, "watch", "--once", "--timeout", "2")
    args[2] = (
        "import time; from agent_bus_mcp import _watch_worker; "
        "_watch_worker.preflight = lambda *args: time.sleep(10); import os; "
        + args[2].replace(
            "sys.exit(main(",
            "os.write(2, (str(time.perf_counter()) + '\\n').encode()); sys.exit(main(",
        )
    )
    result = subprocess.run(args, capture_output=True, timeout=5)
    started, error = result.stderr.splitlines()
    assert result.returncode == 1 and not result.stdout
    assert json.loads(error)["error"] == "once_timeout"
    assert 1.6 <= time.perf_counter() - float(started) <= 2.4


SLOW_START = {
    "preflight": "ready = w._Supervisor._preflight\n"
    "w._Supervisor._preflight = lambda *a: (time.sleep({delay}), ready(*a))[1]\n",
    "worker": "ready = w._Supervisor._arguments\n"
    "def slow(*a):\n"
    "    args = ready(*a)\n"
    "    args[1] = 'import time; time.sleep({delay}); ' + args[1]\n"
    "    return args\n"
    "w._Supervisor._arguments = slow\n",
}


def start_slowly(root, stage, delay):
    owner = str(os.getpid()), str(tether.process_birth(os.getpid()))
    args = cli_args(root, "watch", "--owner-pid", owner[0], "--owner-start", owner[1])
    patch = SLOW_START[stage].format(delay=delay)
    args[2] = "import time\nfrom agent_bus_mcp import _watch as w\n" + patch + args[2]
    return subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.PIPE)


@pytest.mark.skipif(sys.platform == "darwin", reason="Daemon is unavailable on Darwin")
@pytest.mark.parametrize(("stage", "delay"), [("preflight", 0.8), ("worker", 1.6)])
def test_slow_first_start_still_arms(spec, monkeypatch, stage, delay):
    with live_bus(spec, monkeypatch), start_slowly(spec.root, stage, delay) as proc:
        try:
            line = proc.stdout.readline()
            assert line, proc.communicate(timeout=5)
            assert json.loads(line).get("armed") is True, line
        finally:
            proc.kill()


@pytest.mark.skipif(sys.platform == "darwin", reason="Daemon is unavailable on Darwin")
@pytest.mark.parametrize(
    ("stage", "error"), [("preflight", "preflight_timeout"), ("worker", "arm_timeout")]
)
def test_first_start_that_never_finishes_reports_its_error(spec, monkeypatch, stage, error):
    with live_bus(spec, monkeypatch), start_slowly(spec.root, stage, 60) as proc:
        try:
            out, err = proc.communicate(timeout=10)
        finally:
            proc.kill()
    assert proc.returncode == 1
    assert json.loads(out + err)["error"] == error


def test_takeover_keeps_its_own_start_limit(tmp_path, monkeypatch):
    sup = watch._Supervisor(tmp_path, {"seat": SEAT, "standby_timeout": 8}, {}, None)
    sup.windows = False
    sup.wd = SimpleNamespace(arm_phase=lambda _: ("ACCEPTED", 1))
    limits = []

    def spawn(ack_deadline, *, takeover):
        limits.append((takeover, ack_deadline))
        if takeover:
            raise ManagedError("arm_timeout", Exit.OPERATION)
        return {"armed": False, "state": "standby"}

    monkeypatch.setattr(sup, "_preflight", lambda _: ("epoch", object()))
    monkeypatch.setattr(sup, "_owner_live", lambda: True)
    monkeypatch.setattr(sup, "_contain", lambda _: True)
    monkeypatch.setattr(sup, "_standby", lambda _: 1000.0)
    monkeypatch.setattr(sup, "_spawn", spawn)
    monkeypatch.setattr(sup, "_finish", lambda _code, reason=None, **_: reason)
    monkeypatch.setattr(watch, "_raw", lambda *_, **__: None)
    assert sup.supervise(time.perf_counter()) == "arm_timeout"
    assert [takeover for takeover, _ in limits] == [False, True]
    assert limits[1][1] == 1000.0 + 1.35
