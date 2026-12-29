# SPDX-License-Identifier: Apache-2.0
"""Cross-platform qualification of the supervisor's kernel and deadline primitives."""

import errno
import json
import os
import signal
import subprocess
import sys
import threading
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from agent_bus_mcp import _tether as tether
from agent_bus_mcp import _watch
from agent_bus_mcp._errors import Exit, ManagedError

NONCE = "a" * 32
WINDOWS_ONLY = pytest.mark.skipif(
    sys.platform != "win32", reason="platform=Windows Job and pipe APIs"
)
LINUX_ONLY = pytest.mark.skipif(sys.platform != "linux", reason="platform=Linux procfs and waitid")


def ack(raw, *, windows=False, birth=123):
    return tether.validate_ack_frame(
        raw,
        expected_nonce=NONCE,
        direct_create_pid=42,
        direct_worker_birth=birth,
        is_windows=windows,
    )


def test_linux_armed_worker_upgrades_containment_target(tmp_path, monkeypatch):
    epoch, pid, birth = "b" * 32, 42, 123
    frame = dict(v=1, armed=True, session_nonce=NONCE, active_token=NONCE,
                 bus_epoch=epoch, writer_gen=1, worker_pid=pid, worker_pgid=pid, worker_birth=str(birth))
    killed = []
    monkeypatch.setattr(tether, "_linux_stat", lambda _: (None, None, pid, birth), raising=False)
    monkeypatch.setattr(signal, "SIGKILL", 9, raising=False)
    monkeypatch.setattr(os, "killpg", lambda *args: killed.append(args), raising=False)
    wd = tether.HardDeadlineWatchdog()
    try:
        supervisor = _watch._Supervisor(tmp_path, {"seat": "seat-a", "session_nonce": NONCE}, {}, wd)
        supervisor.windows = False
        supervisor.epoch = epoch
        supervisor.owner = SimpleNamespace(pid=41, birth=100)
        target = tether.AttemptTarget(NONCE, "linux_pre_ack", (pid, birth))
        wd.bind_target(target)
        monkeypatch.setattr(tether, "linux_spawn_worker", lambda *_args, **_kwargs: (SimpleNamespace(pid=pid), birth, target))
        monkeypatch.setattr(supervisor, "_read_ack", lambda *_: json.dumps(frame).encode() + b"\n")
        assert supervisor._spawn(time.perf_counter() + 2, takeover=False) == frame
        tether._contain_attempt(*wd.claim_for_watchdog())
        assert killed == [(pid, signal.SIGKILL)]
    finally:
        wd.stop_threads()


def test_ack_framing_and_identity():
    frame = dict(
        v=1,
        armed=True,
        writer_gen=1,
        active_token=NONCE,
        session_nonce=NONCE,
        worker_pid=42,
        worker_birth="123",
        worker_pgid=42,
    )
    raw = json.dumps(frame).encode()
    padded = raw.ljust(4095) + b"\n"
    assert ack(padded) == frame
    for bad in (
        raw,
        raw.ljust(4096),
        padded + b"\n",
        raw.ljust(4096) + b"\n",
        b"\n" + raw + b"\n",
        b'{"depth":' + b"[" * 1500 + b"]" * 1500 + b"}\n",
        b"\xff\n",
    ):
        with pytest.raises(ManagedError, match="arm_ack_malformed") as caught:
            ack(bad)
        assert caught.value.exit_code == Exit.OPERATION
    for variant in (
        dict(frame, v=True),
        dict(frame, writer_gen=True),
        dict(frame, worker_pgid=True),
    ):
        with pytest.raises(ManagedError):
            ack(json.dumps(variant).encode() + b"\n")
    frame.pop("worker_pgid")
    with pytest.raises(ManagedError, match="worker_identity_mismatch"):
        ack(json.dumps(frame).encode() + b"\n", windows=True)
    raw = json.dumps(dict(frame, worker_pgid=None)).encode() + b"\n"
    assert ack(raw, windows=True)["worker_pgid"] is None
    with pytest.raises(ManagedError, match="worker_identity_mismatch"):
        ack(raw, windows=True, birth=None)


def test_unarmed_ack_table():
    for state, code in (("standby", 0), ("refused", 2), ("conflict", 5), ("error", 1)):
        frame = dict(
            v=1, armed=False, state=state, exit_code=code, error="detail", session_nonce=NONCE
        )
        assert ack(json.dumps(frame).encode() + b"\n") == frame
        for variant in (
            dict(frame, exit_code=True),
            dict(frame, exit_code=9),
            dict(frame, error=""),
        ):
            with pytest.raises(ManagedError, match="arm_ack_malformed"):
                ack(json.dumps(variant).encode() + b"\n")


def test_watchdog_rolling_and_stale():
    now = [100.0]
    wd = tether.HardDeadlineWatchdog(clock=lambda: now[0], on_exit=lambda code: None)
    try:
        threads = wd.primary_thread, wd.failsafe_thread
        token = wd.arm_phase(101.50)
        for t0 in (100.25, 100.5, 101.25, 102.25):
            now[0] = t0
            outcome, gen = token
            assert outcome == "ACCEPTED"
            token = wd.advance_phase(gen, min(110.0, t0 + 3))
            assert wd.disarm(gen) == "STALE"
        gen = token[1]
        assert wd.advance_phase(gen, now[0] + 0.04) == ("EXPIRING", None)
        assert wd.record_certified_exit(gen, 3) == "ACCEPTED"
        assert wd.disarm(gen) == "ACCEPTED"
        assert wd.arm_phase(now[0] + 0.04) == ("EXPIRING", None)
        assert threads == (wd.primary_thread, wd.failsafe_thread)
        assert all(thread.daemon for thread in threads)
    finally:
        wd.stop_threads()


def test_watchdog_does_not_extend_expired_phase():
    now = [100.0]
    wd = tether.HardDeadlineWatchdog(clock=lambda: now[0], on_exit=lambda code: None)
    try:
        _, gen = wd.arm_phase(101.5)
        now[0] = 101.46
        assert wd.advance_phase(gen, 110.0) == ("EXPIRING", None)
        assert wd.record_certified_exit(gen, 3) == "EXPIRING"
        assert wd.disarm(gen) == "EXPIRING"
    finally:
        wd.stop_threads()


def test_watchdog_failsafe_with_blocked_containment():
    entered, release, exited = threading.Event(), threading.Event(), threading.Event()
    outputs = []
    now = [100.0]

    def hold(kind, resource):
        assert (kind, resource) == ("linux_post_ack", (42, 123))
        entered.set()
        release.wait(2)

    def exit_with(code):
        outputs.append((threading.current_thread(), code))
        exited.set()

    wd = tether.HardDeadlineWatchdog(on_exit=exit_with, contain=hold, clock=lambda: now[0])
    try:
        attempt = tether.AttemptTarget("a", "linux_pre_ack", (42, 123))
        wd.bind_target(attempt)
        assert wd.upgrade_to_post_ack(attempt, "linux_post_ack", (42, 123))
        _, gen = wd.arm_phase(100.20)
        assert wd.record_certified_exit(gen, 5) == "ACCEPTED"
        # Step deterministically into the primary-only window (100.15 <= t < 100.185)
        # so macOS VM scheduling jitter cannot let failsafe fire before primary enters hold().
        with wd.phase_cond:
            now[0] = 100.16
            wd.phase_cond.notify_all()
        assert entered.wait(2)
        assert wd.claim_for_main(attempt) is None
        assert wd.disarm(gen) == "EXPIRING"
        # Now cross failsafe_at (100.185) while primary is still blocked in hold().
        with wd.phase_cond:
            now[0] = 100.20
            wd.phase_cond.notify_all()
        assert exited.wait(2)
        assert outputs == [(wd.failsafe_thread, 5)]
    finally:
        release.set()
        wd.stop_threads()


def test_owner_resolution():
    me = os.getpid()
    assert tether.resolve_explicit_owner(me, str(tether.process_birth(me))).pid == me
    with pytest.raises(ManagedError, match="owner_refused"):
        tether.resolve_explicit_owner(me, "0")
    assert tether.normalize_basename(r"C:\apps\Tool.EXE.1734289000.old") == "tool.exe"
    assert tether.is_forbidden_hop("python3.12")


def test_bounded_raw_write_under_backpressure():
    script = """
import os
import time
from agent_bus_mcp._tether import bounded_raw_write
start = time.perf_counter()
result = bounded_raw_write("stdout", b"x" * (8 * 1024 * 1024), start + 0.12, start + 0.35)
os.write(2, f"{result.ok} {result.helper_alive} {time.perf_counter()-start}".encode())
os._exit(0)
"""
    with subprocess.Popen(
        [sys.executable, "-c", script], stdout=subprocess.PIPE, stderr=subprocess.PIPE
    ) as proc:
        proc.wait(timeout=10)
        assert proc.returncode == 0
        ok, alive, elapsed = proc.stderr.read().decode().split()
    assert ok == "False"
    assert alive == ("False" if os.name == "nt" else "True")
    assert float(elapsed) < 0.6


def _spawn_win(script, ack_seconds=3, **kwargs):
    start = time.perf_counter()
    return tether.win_spawn_worker(
        ["-c", script],
        env=dict(os.environ),
        ack_deadline=start + ack_seconds,
        op_deadline=start + 5,
        **kwargs,
    )


@WINDOWS_ONLY
def test_win_atomic_job_overlapped_ack_and_blocked_stdout():
    test_bounded_raw_write_under_backpressure()
    script = """
import json, msvcrt, os, sys, time
fd = msvcrt.open_osfhandle(int(sys.argv[-1]), os.O_WRONLY | os.O_BINARY)
frame = dict(v=1, armed=False, state="standby", exit_code=0, error="busy", session_nonce="a"*32)
os.write(fd, json.dumps(frame).encode() + b"\\n")
os.close(fd)
time.sleep(30)
"""
    wd = tether.HardDeadlineWatchdog()
    try:
        handle, data, error = _spawn_win(script, watchdog=wd)
        try:
            assert error is None and handle.direct_birth == tether.process_birth(handle.direct_pid)
            assert ack(data, windows=True)["state"] == "standby"
            assert handle.direct_pid in tether.win_query_job_pids(handle.h_job)[0]
        finally:
            assert handle.close_and_certify(time.perf_counter() + 2)
        assert wd.claim_for_watchdog() is None
    finally:
        wd.stop_threads()


@WINDOWS_ONLY
def test_windows_pending_ack_calls_cancel(monkeypatch):
    original = tether._k32.CancelIoEx
    calls = []

    def cancel(*args):
        calls.append(args[0])
        return original(*args)

    monkeypatch.setattr(tether._k32, "CancelIoEx", cancel)
    handle, data, error = _spawn_win("import time; time.sleep(10)", ack_seconds=1.35)
    try:
        assert data is None and error == "arm_timeout"
        assert calls == [handle.h_pipe_srv]
        assert not handle.pinned_io
    finally:
        assert handle.close_and_certify(time.perf_counter() + 2)


@pytest.mark.parametrize("failure", ("size", "init", "handles", "jobs", "membership", "birth"))
@WINDOWS_ONLY
def test_windows_spawn_fails_closed(monkeypatch, failure):
    kernel = tether._k32
    init, update, membership = (
        kernel.InitializeProcThreadAttributeList,
        kernel.UpdateProcThreadAttribute,
        kernel.IsProcessInJob,
    )
    create, free = kernel.CreateProcessW, kernel.DeleteProcThreadAttributeList
    calls = []

    def init_fail(ptr, *args):
        if (failure == "size" and ptr is None) or (failure == "init" and ptr is not None):
            return 0
        return init(ptr, *args)

    def update_fail(ptr, flags, attribute, *args):
        fault = {
            "handles": tether._PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            "jobs": tether._PROC_THREAD_ATTRIBUTE_JOB_LIST,
        }
        return 0 if fault.get(failure) == attribute else update(ptr, flags, attribute, *args)

    def create_record(*args):
        calls.append("create")
        return create(*args)

    def free_record(*args):
        calls.append("free")
        return free(*args)

    def resume_forbidden(*args):
        pytest.fail("failed admission resumed the worker")

    monkeypatch.setattr(kernel, "InitializeProcThreadAttributeList", init_fail)
    monkeypatch.setattr(kernel, "UpdateProcThreadAttribute", update_fail)
    monkeypatch.setattr(kernel, "CreateProcessW", create_record)
    monkeypatch.setattr(kernel, "DeleteProcThreadAttributeList", free_record)
    monkeypatch.setattr(kernel, "ResumeThread", resume_forbidden)
    if failure == "membership":
        monkeypatch.setattr(kernel, "IsProcessInJob", lambda *args: 0)
    if failure == "birth":
        monkeypatch.setattr(tether, "_win_handle_birth", lambda handle: None)
    with pytest.raises(ManagedError, match="spawn_attribute_failed|worker_birth_capture_failed"):
        _spawn_win("raise SystemExit(99)")
    assert ("create" in calls) == (failure in ("membership", "birth"))
    assert ("free" in calls) == (failure not in ("size", "init"))
    monkeypatch.setattr(kernel, "IsProcessInJob", membership)


@LINUX_ONLY
def test_linux_retains_zombie_for_killpg_and_scan(monkeypatch):
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    proc = subprocess.Popen([sys.executable, "-c", "pass"], start_new_session=True)
    observed = []
    original = os.killpg
    wd = tether.HardDeadlineWatchdog()
    try:
        identity = tether._linux_stat(proc.pid)
        attempt = tether.AttemptTarget("a", "linux_pre_ack", (proc.pid, identity[3]))
        wd.bind_target(attempt)
        assert wd.upgrade_to_post_ack(attempt, "linux_post_ack", (proc.pid, identity[3]))

        def kill_at_zombie(pgid, sig):
            observed.append(os.waitid(os.P_PID, pgid, os.WEXITED | os.WNOHANG | os.WNOWAIT))
            original(pgid, sig)

        assert tether._linux_wait_for_zombie(proc.pid, time.perf_counter() + 5)
        monkeypatch.setattr(os, "killpg", kill_at_zombie)
        assert tether.linux_certify_cleanup(
            proc, proc.pid, identity[3], time.perf_counter() + 3, watchdog=wd, attempt=attempt
        )
        assert observed[0].si_pid == proc.pid
        assert wd.claim_for_watchdog() is None
        with pytest.raises(ChildProcessError):
            os.waitpid(proc.pid, os.WNOHANG)
    finally:
        if proc.returncode is None:
            proc.kill()
            proc.wait(timeout=5)
        wd.stop_threads()


def test_linux_group_certification_includes_term_grace_descendants(monkeypatch):
    pgid, birth = 42, 100
    signals = []
    scans = []
    monkeypatch.setattr(signal, "SIGKILL", 9, raising=False)
    monkeypatch.setattr(os, "killpg", lambda _, sig: signals.append(sig), raising=False)
    monkeypatch.setattr(os, "sysconf", lambda _: 100, raising=False)
    monkeypatch.setattr(tether, "_linux_stat", lambda _: (b"R", 1, pgid, birth, ""), raising=False)
    monkeypatch.setattr(tether, "_linux_wait_for_zombie", lambda *_: True)

    def uptime(*_args, **_kwargs):
        return "1.20 0" if signals == [signal.SIGTERM, signal.SIGKILL] else "1.00 0"

    def scan(_, group, start, killed_at, cutoff):
        assert (group, start) == (pgid, birth)
        assert start < 115 <= killed_at
        scans.append(killed_at)
        return len(scans) == 2

    monkeypatch.setattr(Path, "read_text", uptime)
    monkeypatch.setattr(tether, "_linux_scan_pgid_survivors", scan)
    assert tether._linux_certify_group(pgid, pgid, birth, time.perf_counter() + 1)
    assert len(scans) == 2


@pytest.mark.parametrize("group, clean", [(9, True), (42, False), (None, True)])
def test_linux_survivor_scan_handles_hidden_proc_entries(monkeypatch, group, clean):
    def denied(_):
        raise PermissionError

    def getpgid(_):
        if group is None:
            raise ProcessLookupError
        return group

    monkeypatch.setattr(Path, "iterdir", lambda _: iter([Path("77")]))
    monkeypatch.setattr(os, "geteuid", lambda: 1000, raising=False)
    monkeypatch.setattr(os, "getpgid", getpgid, raising=False)
    monkeypatch.setattr(tether, "_linux_stat", denied, raising=False)
    assert tether._linux_scan_pgid_survivors(42, 42, 100, 120, time.perf_counter() + 1) is clean


def test_linux_worker_declares_prctl_abi(monkeypatch):
    import ctypes

    def prctl(*args):
        assert prctl.argtypes == [ctypes.c_int] + [ctypes.c_ulong] * 4
        assert prctl.restype is ctypes.c_int
        assert args == (1, signal.SIGKILL, 0, 0, 0)
        return 0

    monkeypatch.setattr(os, "setpgid", lambda *_: None, raising=False)
    monkeypatch.setattr(signal, "SIGKILL", 9, raising=False)
    monkeypatch.setattr(ctypes, "CDLL", lambda *_, **__: SimpleNamespace(prctl=prctl))
    with monkeypatch.context() as platform:
        platform.setattr(sys, "platform", "linux")
        tether.linux_worker_harden(os.getppid())


@WINDOWS_ONLY
@pytest.mark.parametrize("watchdog_claimed", [False, True])
def test_windows_close_and_certify_claims_job_before_win32(monkeypatch, watchdog_claimed):
    closed = []
    wd = tether.HardDeadlineWatchdog()
    target = tether.AttemptTarget(NONCE, "windows_job", 10)
    wd.bind_target(target)
    if watchdog_claimed:
        assert wd.claim_for_watchdog() is not None
    handle = tether.WinWorkerHandle(10, 11, 42, 0, None, watchdog=wd, attempt=target)

    def certify(job, *_args, **_kwargs):
        assert not watchdog_claimed and job == 10
        assert wd.claim_for_watchdog() is None
        return True

    monkeypatch.setattr(tether._k32, "CloseHandle", closed.append)
    monkeypatch.setattr(tether, "win_certify_job_cleanup", certify)
    try:
        assert handle.close_and_certify(time.perf_counter() + 1) is not watchdog_claimed
        assert closed == ([11] if watchdog_claimed else [11, 10])
    finally:
        wd.stop_threads()


@LINUX_ONLY
def test_linux_pre_ack_nobirth_uses_only_pid(monkeypatch):
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(30)"])
    wd = tether.HardDeadlineWatchdog()
    attempt = tether.AttemptTarget("a", "linux_pre_ack_nobirth", proc.pid)
    try:
        wd.bind_target(attempt)
        monkeypatch.setattr(os, "killpg", lambda *args: pytest.fail("pre-ACK group signal"))
        assert tether.linux_certify_cleanup(
            proc, None, None, time.perf_counter() + 3, watchdog=wd, attempt=attempt
        )
        assert proc.returncode == -signal.SIGKILL
    finally:
        if proc.returncode is None:
            proc.kill()
            proc.wait(timeout=5)
        wd.stop_threads()


@LINUX_ONLY
def test_linux_parent_death_signal():
    child = """
import sys, time
from agent_bus_mcp._tether import linux_worker_harden
linux_worker_harden(int(sys.argv[1]))
print("ready", flush=True)
time.sleep(30)
"""
    parent = """
import os, subprocess, sys
p = subprocess.Popen([sys.executable, "-c", sys.argv[1], str(os.getpid())], stdout=subprocess.PIPE)
assert p.stdout.readline() == b"ready\\n"
print(p.pid, flush=True)
os._exit(0)
"""
    result = subprocess.run(
        [sys.executable, "-c", parent, child], capture_output=True, timeout=10, check=True
    )
    pid = int(result.stdout)
    deadline = time.perf_counter() + 3
    while time.perf_counter() < deadline:
        try:
            state = Path(f"/proc/{pid}/stat").read_bytes().rsplit(b")", 1)[1].split()[0]
        except (FileNotFoundError, ProcessLookupError):  # gone, also between open and read
            break
        if state == b"Z":
            break
        time.sleep(0.01)
    else:
        pytest.fail("worker survived supervisor death")


def test_auto_owner_rechecks_chain(monkeypatch):
    me = 40
    principal = "test-principal"
    entries = {
        me: tether.ProcessInfo(me, 39, 10, "python", principal),
        39: tether.ProcessInfo(39, 38, 9, "bash", principal),
        38: tether.ProcessInfo(38, 37, 8, "editor.1734289000.old", principal),
    }
    monkeypatch.setattr(tether.os, "getpid", lambda: me)
    monkeypatch.setattr(tether, "current_principal", lambda: principal)
    monkeypatch.setattr(tether, "read_process_info", lambda pid, **kw: entries.get(pid))
    if os.name == "nt":
        monkeypatch.setattr(tether, "_win_ppid_map", lambda: {})
    owner, hops = tether.resolve_auto_owner("bash,editor")
    assert owner == entries[38] and [hop.pid for hop in hops] == [40, 39, 38]
    visits = []

    def changed(pid, **kwargs):
        visits.append(pid)
        return None if visits.count(pid) == 2 and pid == 39 else entries[pid]

    monkeypatch.setattr(tether, "read_process_info", changed)
    with pytest.raises(ManagedError, match="owner_refused"):
        tether.resolve_auto_owner("editor")


@pytest.mark.skipif(sys.platform != "darwin", reason="platform=macOS libproc")
def test_darwin_unreadable_proc_and_invalid_birth(monkeypatch):
    for err in (0, errno.EPERM, errno.EACCES, errno.ENOMEM, errno.ESRCH):
        monkeypatch.setattr(tether, "_darwin_bsd_info", lambda _, code=err: (None, code))
        assert tether.inspect_process(42, 1) == ("dead" if err == errno.ESRCH else "inaccessible")

    def invalid_info(pid):
        assert pid == 42
        return tether.ProcBsdInfo(pbi_start_tvusec=1_000_000), 0

    monkeypatch.setattr(tether, "_darwin_bsd_info", invalid_info)
    assert tether.read_process_info(0) is None
    assert tether.read_process_info(42) is None
    assert tether.inspect_process(42, 1_000_000) == "inaccessible"


@pytest.mark.skipif(sys.platform != "darwin", reason="platform=macOS libproc")
def test_darwin_libproc_abi_and_lstart():
    import ctypes

    assert ctypes.sizeof(tether.ProcBsdInfo) == 136
    assert tether.ProcBsdInfo.pbi_start_tvsec.offset == 120
    assert tether.ProcBsdInfo.pbi_start_tvusec.offset == 128
    birth = tether.process_birth(os.getpid())
    assert birth > 0
    started = subprocess.check_output(
        ["ps", "-p", str(os.getpid()), "-o", "lstart="],
        text=True, env=dict(os.environ, LC_ALL="C"), timeout=5,
    ).strip()
    assert birth // 1_000_000 == int(time.mktime(time.strptime(started, "%a %b %d %H:%M:%S %Y")))


@LINUX_ONLY
def test_linux_sole_reaper_retained_zombie_killpg():
    ack_r, ack_w = os.pipe()
    wd = tether.HardDeadlineWatchdog()
    try:
        deadline = time.perf_counter() + 3
        worker, birth, target = tether.linux_spawn_worker(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            env=os.environ,
            ack_fd=ack_w,
            deadline=deadline,
            watchdog=wd,
        )
        try:
            assert signal.getsignal(signal.SIGCHLD) is signal.SIG_DFL
            assert tether.process_birth(worker.pid) == birth
            assert tether.linux_certify_cleanup(
                worker, None, None, deadline, captured_birth=birth, watchdog=wd, attempt=target
            )
        finally:
            if worker.returncode is None:
                worker.kill()
                worker.wait(timeout=5)
    finally:
        os.close(ack_r)
        os.close(ack_w)
        wd.stop_threads()


@pytest.mark.parametrize("arm,output", [(1.50, 2.00), (1.35, 1.80)])
def test_watchdog_process_expiry_under_blocked_target(arm, output):
    script = """
import sys, time
from agent_bus_mcp._tether import AttemptTarget, HardDeadlineWatchdog
deadline = time.perf_counter() + float(sys.argv[1])
wd = HardDeadlineWatchdog(contain=lambda *args: time.sleep(10))
wd.bind_target(AttemptTarget("a", "linux_pre_ack_nobirth", 123))
_, gen = wd.arm_phase(deadline)
assert wd.record_certified_exit(gen, 3) == "ACCEPTED"
time.sleep(float(sys.argv[2]) + 3)
"""
    child = subprocess.run(
        [sys.executable, "-c", script, str(arm), str(output)], timeout=8, check=False
    )
    assert child.returncode == 3
