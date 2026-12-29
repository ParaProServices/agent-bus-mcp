# SPDX-License-Identifier: Apache-2.0
"""Supervisor process containment, stop notification, and durable stop evidence."""

from __future__ import annotations

import ctypes
import os
import secrets
import select
import signal
import subprocess
import sys
import threading
import time
from collections.abc import Callable
from contextlib import ExitStack, contextmanager, suppress

from . import _private_io as io
from . import _service as service
from . import _tether as tether
from ._errors import ManagedError, require_present

_DELAYS = (1, 2, 4, 8, 16)
_READY_TIMEOUT = 30.0
_HEALTHY_RESET = 60.0


def event_name(epoch, pid, *, supervisor=False):
    name = "sup-stop" if supervisor else "stop"
    return rf"Local\agent-bus-{name}-{epoch[:16]}-{pid}"


def _job_name(epoch, pid):
    return rf"Local\agent-bus-serve-job-{epoch[:16]}-{pid}"


if sys.platform == "win32":
    from ctypes import wintypes

    from . import _windows_io

    kernel = tether._k32
    kernel.OpenEventW.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
    kernel.OpenEventW.restype = wintypes.HANDLE
    kernel.OpenJobObjectW.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
    kernel.OpenJobObjectW.restype = wintypes.HANDLE
    kernel.SetEvent.argtypes = [wintypes.HANDLE]
    kernel.SetEvent.restype = wintypes.BOOL

    @contextmanager
    def private_event(name):
        descriptor = _windows_io.owner_security_descriptor("GA")
        attrs = tether._SECURITY_ATTRIBUTES(ctypes.sizeof(tether._SECURITY_ATTRIBUTES), descriptor.value, False)
        try:
            handle = kernel.CreateEventW(ctypes.byref(attrs), True, False, name)
            error = ctypes.get_last_error()
        finally:
            kernel.LocalFree(descriptor)
        if not handle:
            raise ctypes.WinError(error)
        try:
            if error == 183:
                raise ManagedError("service_event_already_exists")
            yield handle
        finally:
            kernel.CloseHandle(handle)

    def signal_event(name):
        handle = kernel.OpenEventW(0x0002, False, name)
        if not handle:
            return False
        try:
            if not kernel.SetEvent(handle):
                raise ctypes.WinError(ctypes.get_last_error())
            return True
        finally:
            kernel.CloseHandle(handle)

    def kill_service_job(epoch, pid):
        handle = kernel.OpenJobObjectW(0x0008, False, _job_name(epoch, pid))  # JOB_OBJECT_TERMINATE
        if not handle:
            return
        try:
            if not kernel.TerminateJobObject(handle, 1):
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            kernel.CloseHandle(handle)

    class WinChild:
        def __init__(self, proc, job):
            self.pid = int(proc.dwProcessId)
            self.handle = proc.hProcess
            self.job = job
            self.birth = tether._win_handle_birth(self.handle)

        def poll(self):
            if kernel.WaitForSingleObject(self.handle, 0) == 258:
                return None
            result = wintypes.DWORD()
            if not kernel.GetExitCodeProcess(self.handle, ctypes.byref(result)):
                raise ctypes.WinError(ctypes.get_last_error())
            return result.value

        def wait(self, timeout):
            if kernel.WaitForSingleObject(self.handle, min(0xFFFFFFFE, int(timeout * 1000 + 0.999))) == 258:
                raise subprocess.TimeoutExpired("serve", timeout)
            return self.poll()

        def kill(self):
            if not kernel.TerminateJobObject(self.job, 1) and self.poll() is None:
                raise ctypes.WinError(ctypes.get_last_error())

        def close(self, close_job=True):
            kernel.CloseHandle(self.handle)
            if close_job:
                kernel.CloseHandle(self.job)

    def _win_spawn(args, env, directory, log, stopping, *, job_name=None):
        base, extra = tether.resolve_direct_python("pythonw.exe")
        base = os.path.realpath(base)
        env_block = tether._make_win_env_block(dict(env, **extra))
        command = ctypes.create_unicode_buffer(subprocess.list2cmdline([base, "-I", *args]))
        with ExitStack() as resources:
            job_sd = _windows_io.owner_security_descriptor("GA")
            try:
                job_attrs = tether._SECURITY_ATTRIBUTES(ctypes.sizeof(tether._SECURITY_ATTRIBUTES), job_sd.value, False)
                ctypes.set_last_error(0)
                job = kernel.CreateJobObjectW(ctypes.byref(job_attrs), job_name)
                job_error = ctypes.get_last_error()
            finally:
                kernel.LocalFree(job_sd)
            if not job:
                raise ctypes.WinError(job_error)
            resources.callback(kernel.CloseHandle, job)
            if job_error == 183:
                raise ManagedError("service_job_already_exists")
            limits = tether._JOB_EXTENDED_LIMIT()
            limits.BasicLimitInformation.LimitFlags = tether._JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            if not kernel.SetInformationJobObject(
                job, tether._JOB_OBJECT_EXTENDED_LIMIT_INFORMATION, ctypes.byref(limits), ctypes.sizeof(limits)
            ):
                raise ctypes.WinError(ctypes.get_last_error())
            info = tether._STARTUPINFOEXW()
            info.StartupInfo.cb = ctypes.sizeof(info)
            info.StartupInfo.dwFlags = 0x00000100  # STARTF_USESTDHANDLES
            child = tether._PROCESS_INFORMATION()
            with ExitStack() as inherited:
                sd = _windows_io.owner_security_descriptor("FA")
                inherited.callback(kernel.LocalFree, sd)
                attrs = tether._SECURITY_ATTRIBUTES(ctypes.sizeof(tether._SECURITY_ATTRIBUTES), sd.value, True)
                nul = kernel.CreateFileW("NUL", 0x80000000, 3, ctypes.byref(attrs), 3, 0, None)
                if nul == tether._INVALID_HANDLE_VALUE:
                    raise ctypes.WinError(ctypes.get_last_error())
                inherited.callback(kernel.CloseHandle, nul)
                output = kernel.CreateFileW(str(log), 0x00100004, 3, ctypes.byref(attrs), 4, 0x00200080, None)
                if output == tether._INVALID_HANDLE_VALUE:
                    raise ctypes.WinError(ctypes.get_last_error())
                inherited.callback(kernel.CloseHandle, output)
                io.identity(log)
                _windows_io.acl.verify_windows_protected_path(log, check_parent=False)
                info.StartupInfo.hStdInput = nul
                info.StartupInfo.hStdOutput = info.StartupInfo.hStdError = output
                with tether._win_attributes((nul, output), job) as list_ptr:
                    info.lpAttributeList = ctypes.addressof(list_ptr)
                    flags = (
                        tether._EXTENDED_STARTUPINFO_PRESENT | tether._CREATE_NO_WINDOW
                        | 0x00000200 | tether._CREATE_SUSPENDED | tether._CREATE_UNICODE_ENVIRONMENT
                    )
                    if not kernel.CreateProcessW(
                        base, command, None, None, True, flags, ctypes.byref(env_block), str(directory),
                        ctypes.byref(info), ctypes.byref(child),
                    ):
                        raise ctypes.WinError(ctypes.get_last_error())
            try:
                if stopping() or kernel.ResumeThread(child.hThread) == 0xFFFFFFFF:
                    kernel.TerminateProcess(child.hProcess, 1)
                    raise ManagedError("service_spawn_interrupted", 1)
                result = WinChild(child, job)
            except BaseException:
                kernel.TerminateJobObject(job, 1)
                kernel.CloseHandle(child.hProcess)
                raise
            finally:
                kernel.CloseHandle(child.hThread)
            resources.pop_all()
            return result

    def _session_window(signals):
        user = ctypes.WinDLL("user32", use_last_error=True)
        proc_type = ctypes.WINFUNCTYPE(ctypes.c_ssize_t, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)

        class WindowClass(ctypes.Structure):
            _fields_ = [
                ("style", wintypes.UINT), ("proc", proc_type), ("class_extra", ctypes.c_int),
                ("window_extra", ctypes.c_int), ("instance", wintypes.HINSTANCE), ("icon", wintypes.HICON),
                ("cursor", wintypes.HANDLE), ("background", wintypes.HBRUSH), ("menu", wintypes.LPCWSTR),
                ("name", wintypes.LPCWSTR),
            ]

        user.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
        user.DefWindowProcW.restype = ctypes.c_ssize_t
        user.RegisterClassW.argtypes = [ctypes.POINTER(WindowClass)]
        user.RegisterClassW.restype = wintypes.ATOM
        user.CreateWindowExW.argtypes = [
            wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
            ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, wintypes.HWND, wintypes.HMENU,
            wintypes.HINSTANCE, wintypes.LPVOID,
        ]
        user.CreateWindowExW.restype = wintypes.HWND
        user.GetMessageW.argtypes = [ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT]
        user.GetMessageW.restype = ctypes.c_int
        user.DispatchMessageW.argtypes = [ctypes.POINTER(wintypes.MSG)]
        user.DispatchMessageW.restype = ctypes.c_ssize_t
        user.PostThreadMessageW.argtypes = [wintypes.DWORD, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
        user.DestroyWindow.argtypes = [wintypes.HWND]

        @proc_type
        def callback(hwnd, message, wparam, lparam):
            if message == 0x0011:  # WM_QUERYENDSESSION
                return 1
            if message == 0x0016:  # WM_ENDSESSION
                if wparam:
                    signals.session_deadline = time.perf_counter() + 4.0
                    kernel.SetEvent(signals.event)
                    signals.done.wait(max(0, signals.session_deadline - time.perf_counter()))
                return 0
            return user.DefWindowProcW(hwnd, message, wparam, lparam)

        name = f"AgentBusStop-{os.getpid()}"
        klass = WindowClass()
        klass.proc = callback
        klass.name = name
        if not user.RegisterClassW(ctypes.byref(klass)):
            signals.window_ready.set()
            return
        # A hidden top-level WS_OVERLAPPED window receives end-session broadcasts.
        window = user.CreateWindowExW(0, name, name, 0, 0, 0, 0, 0, None, None, None, None)
        if not window:
            signals.window_ready.set()
            return
        thread_id = threading.get_native_id()
        signals.close_window = lambda: user.PostThreadMessageW(thread_id, 0x0012, 0, 0)
        signals.window_ready.set()
        msg = wintypes.MSG()
        try:
            while user.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
                user.DispatchMessageW(ctypes.byref(msg))
        finally:
            user.DestroyWindow(window)


    @contextmanager
    def child_stop_monitor(root, receipt, server):
        """Observe only a stop request bound to this particular listener."""
        if "background_id" in receipt:
            with _background_monitor(root, receipt, server):
                yield
            return
        if receipt["supervisor_pid"] is None:
            yield
            return
        path = root / "health/serve.stop.request"
        finished = threading.Event()
        fields = ("bus_epoch", "pid", "birth", "supervisor_pid", "supervisor_birth")
        with private_event(event_name(receipt["bus_epoch"], receipt["pid"])) as handle:
            def monitor():
                while not finished.is_set():
                    fired = kernel.WaitForSingleObject(handle, 0) == 0
                    doc = service._best_read(path)
                    if (
                        doc and doc.get("v") == 1 and all(doc.get(key) == receipt[key] for key in fields)
                        and "instance_id" in doc and doc["instance_id"] in (None, receipt["instance_id"])
                    ):
                        server.should_exit = True
                        with suppress(OSError, ManagedError):
                            service._unlink(path)
                        return
                    finished.wait(0.02 if fired else 0.15)

            worker = threading.Thread(target=monitor, daemon=True)
            worker.start()
            try:
                yield
            finally:
                finished.set()
                worker.join(0.2)

else:

    @contextmanager
    def child_stop_monitor(root, receipt, server):
        """Observe a background stop request. Supervisors stop their child through signals."""
        if "background_id" in receipt:
            with _background_monitor(root, receipt, server):
                yield
            return
        yield


@contextmanager
def _background_monitor(root, receipt, server):
    path = root / "health/serve.stop.request"
    finished = threading.Event()

    def monitor():
        while not finished.wait(0.1):
            if not server.started or not path.exists() or service._best_read(path) != receipt:
                continue
            # The publisher may still be verifying the atomic write. It owns cleanup.
            # Never signal a PID obtained from disk. Only the matching server can
            # stop itself. On Windows SIGTERM would bypass lifespan shutdown.
            if os.name == "nt":
                server.handle_exit(signal.SIGTERM, None)
            else:
                os.kill(os.getpid(), signal.SIGTERM)
            return

    worker = threading.Thread(target=monitor, daemon=True)
    worker.start()
    try:
        yield
    finally:
        finished.set()
        worker.join(0.2)


class StopSignals:
    """Receives signals without taking the child state lock in a signal handler."""

    def __init__(self, stack, epoch):
        self.session_deadline = None
        self.done = threading.Event()
        self.close_window: Callable[[], int] | None = None
        self.write_fd: int
        if sys.platform == "win32":
            self.event = stack.enter_context(private_event(event_name(epoch, os.getpid(), supervisor=True)))
            self.window_ready = threading.Event()
            worker = threading.Thread(target=_session_window, args=(self,), daemon=True)
            worker.start()
            self.window_ready.wait(1)
            if self.close_window:
                stack.callback(self._close_window, worker)
            else:
                service.LOG.warning("could not create service end-session window")
        else:
            self.read_fd, self.write_fd = os.pipe()
            stack.callback(os.close, self.read_fd)
            stack.callback(os.close, self.write_fd)
            os.set_blocking(self.write_fd, False)
            for signum in (signal.SIGTERM, signal.SIGINT):
                previous = signal.signal(signum, self._handoff)
                stack.callback(signal.signal, signum, previous)

    def _close_window(self, worker):
        self.done.set()
        if self.close_window is not None:
            self.close_window()
        worker.join(0.2)

    def _handoff(self, signum, frame):
        with suppress(BlockingIOError):
            os.write(self.write_fd, b"\x01")

    def wait(self, duration):
        if sys.platform == "win32":
            return kernel.WaitForSingleObject(self.event, int(duration * 1000)) == 0
        return bool(select.select([self.read_fd], [], [], max(0, duration))[0])


def _runtime_view(root, epoch=None, *, require_managed=False):
    if (root / "journal/maintenance.json").exists():
        return None
    profile = io.read(root / "profile.json")
    if epoch is not None and profile["bus_epoch"] != epoch:
        return None
    managed = service._read(root / "services/managed.json")
    if require_managed and (not managed or managed.get("bus_epoch") != profile["bus_epoch"]):
        raise ManagedError("service_epoch_mismatch", 2)
    return profile, managed


@contextmanager
def _runtime(root, epoch=None, *, require_managed=False, wait=2.0):
    maintenance = root / "journal/maintenance.json"
    if maintenance.exists():
        yield None
        return
    path = root / ".service_runtime.lock"
    try:
        lock = io.lease_retry(path, deadline=time.perf_counter() + wait) if wait else io.lease(path)
    except ManagedError as exc:
        if exc.exit_code != 5:
            raise
        # Restore takes these three locks before acquiring the runtime lock.
        if (
            wait and not maintenance.exists()
            and not all(io.busy(root / name) for name in (".maintenance.lock", ".generation.lock", ".service.lock"))
        ):
            raise
        yield None
        return
    with lock:
        yield _runtime_view(root, epoch, require_managed=require_managed)


def _rotate(log):
    if not log.exists() or io.identity(log).st_size <= 1024 * 1024:
        return
    for delay in (0.025, 0.05, 0.1, None):
        try:
            # One checked rename per attempt. The general I/O helper uses a
            # larger Windows sharing-violation retry budget.
            rotated = log.with_name("serve.log.1")
            if os.path.lexists(rotated):
                io.identity(rotated)
            os.replace(log, rotated)
            io.sync_directory(log.parent)
            return
        except OSError as exc:
            if sys.platform != "win32" or getattr(exc, "winerror", None) not in (5, 32, 33):
                raise
            if delay is None:
                service.LOG.warning("serve.log rotation deferred until a later spawn")
                return
            time.sleep(delay)


def _spawn(root, sup, managed, stopping):
    log = root / "services/serve.log"
    _rotate(log)
    if not log.exists():
        io.create(log)
    args = [
        "-m", "agent_bus_mcp.cli", "serve", "--state-root", str(root),
        "--supervisor-pid", str(sup["supervisor_pid"]), "--supervisor-birth", str(sup["supervisor_birth"]),
    ]
    env = {key: value for key, value in os.environ.items() if not (
        key.upper().startswith(("AGENT_BUS_", "PYTHON", "__PYVENV_LAUNCHER__"))
        or key.upper() in {"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"}
    )}
    if sys.platform == "win32":
        return _win_spawn(args, env, log.parent, log, stopping,
                          job_name=_job_name(sup["bus_epoch"], sup["supervisor_pid"]))
    if stopping():
        raise ManagedError("service_spawn_interrupted", 1)
    with io.stream(log, "r+b") as output:
        output.seek(0, os.SEEK_END)
        return subprocess.Popen(
            [managed["interpreter_path"], "-I", *args], cwd=log.parent, env=env,
            stdin=subprocess.DEVNULL, stdout=output, stderr=output, start_new_session=True,
        )


class StopLatch:
    def __init__(self, root, sup, signals):
        self.root = root
        self.directory = root / "services"
        self.sup = sup
        self.epoch = sup["bus_epoch"]
        self.attempt = sup["supervisor_attempt_id"]
        self.signals = signals
        self.child_state_lock = threading.Lock()
        self.stop_requested = threading.Event()
        self.child = None
        self.birth = None
        self.instance = None
        self.child_spawned_at = 0.0
        self.last_outcome = "never_started"
        self.rc = None

    def request(self):
        value = service._best_read(self.directory / "stop.request")
        if not value or value.get("v") != 1:
            return None
        if not all(value.get(key) == self.sup[key] for key in ("bus_epoch", "supervisor_pid", "supervisor_birth")):
            return None
        op = value.get("stop_op_id")
        if not isinstance(op, str) or not service._HEX32.fullmatch(op):
            return None
        if not service._finite(value.get("deadline_at"), 0, float("inf")):
            return None
        return value

    def wait(self, duration):
        return self.signals.wait(min(0.15, duration)) or self.request() is not None

    def verify_serve(self):
        serve = service._best_read(self.root / "health/serve.json")
        if (
            serve and self.child and self.birth is not None and serve.get("pid") == self.child.pid
            and serve.get("birth") == self.birth and service._owned(serve, self.sup, {"bus_epoch": self.epoch})
            and isinstance(serve.get("instance_id"), str) and service._HEX32.fullmatch(serve["instance_id"])
        ):
            self.instance = serve["instance_id"]
            return serve
        return None

    def state(self, state, rc, op=None, *, request_delete=False):
        with _runtime(self.root, self.epoch) as current:
            if current is None:
                return False
            if request_delete:
                with suppress(OSError, ManagedError):
                    service._unlink(self.directory / "stop.request")
            io.persist(self.directory / "supervisor_state.json", dict(
                v=1, bus_epoch=self.epoch, supervisor_attempt_id=self.attempt, state=state,
                last_rc=rc, stop_op_id=op, updated_at=time.time(),
            ))
        return True

    def _finish_child(self, effective, receipt):
        child = require_present(self.child)
        if sys.platform == "win32":
            if receipt is None:
                receipt = dict(
                    bus_epoch=self.epoch, pid=child.pid, birth=self.birth, instance_id=None,
                    supervisor_pid=self.sup["supervisor_pid"], supervisor_birth=self.sup["supervisor_birth"],
                )
            io.persist(self.root / "health/serve.stop.request", dict(receipt, v=1))
            signal_event(event_name(self.epoch, child.pid))
        else:
            with suppress(ProcessLookupError):
                child.terminate()
        try:
            return child.wait(timeout=max(0, effective - 0.50 - time.perf_counter()))
        except subprocess.TimeoutExpired:
            with suppress(ProcessLookupError):
                child.kill()
            with suppress(subprocess.TimeoutExpired):
                return child.wait(timeout=max(0, effective - 0.15 - time.perf_counter()))
        return None

    def _publish_stop(self, evidence, had_live, op, deadline, deadline_wall, reason):
        effective = deadline - 0.05
        cutoff = effective - 0.05
        body_path = self.directory / "last_stop.json"
        seal = self.directory / "last_stop.commit.json"
        service._unlink(seal)
        expired = time.perf_counter() > cutoff
        certified = bool(evidence) and not expired
        body = dict(
            v=1, bus_epoch=self.epoch, supervisor_attempt_id=self.attempt, stop_op_id=op,
            certified=certified, deadline_exceeded=expired, deadline_at=deadline_wall, reason=reason,
            had_live_child=had_live, serve_instance_id=evidence.get("serve_instance_id") if had_live and evidence else None,
            clean_shutdown_sha256=evidence.get("clean_shutdown_sha256") if had_live and evidence else None,
        )
        io.persist(body_path, body)
        margin = effective - time.perf_counter()
        if certified and margin < 0.02:
            with suppress(OSError, ManagedError):
                io.persist(body_path, dict(body, certified=False, deadline_exceeded=True))
            os._exit(1)
        if certified:
            io.persist(seal, dict(
                v=1, bus_epoch=self.epoch, supervisor_attempt_id=self.attempt, stop_op_id=op,
                last_stop_sha256=io.sha(io.canonical(body)), body_replace_margin_s=margin,
            ))
        return certified

    def _latch_stop(self, reason, stop_op_id, op_mono_deadline):
        deadline_wall = time.time() + max(0, op_mono_deadline - time.perf_counter())
        effective = op_mono_deadline - 0.05
        with self.child_state_lock:
            if self.stop_requested.is_set():
                return 1
            self.stop_requested.set()
            child = self.child
            rc = child.poll() if child else self.rc
            had_live = child is not None and rc is None
            receipt = self.verify_serve() if had_live else None
            if child is not None and not had_live:
                self.last_outcome = "clean_exit" if rc == 0 else "unclean_exit"
        watchdog = tether.HardDeadlineWatchdog()
        target = None
        if sys.platform == "win32" and child is not None and had_live:
            target = tether.AttemptTarget(self.attempt, "win_job", child.job)
            watchdog.bind_target(target)
        result, generation = watchdog.arm_phase(op_mono_deadline)
        if result != "ACCEPTED" or generation is None:
            os._exit(1)
        certified = False
        try:
            evidence = None
            if had_live:
                rc = self._finish_child(effective, receipt)
                if rc == 0 and time.perf_counter() <= effective - 0.05:
                    evidence = service._instance_evidence(
                        self.root, self.epoch, self.instance, spawned_at=self.child_spawned_at,
                    )
            elif self.last_outcome in ("never_started", "clean_exit"):
                evidence = {"clean": True}
            if child is not None and sys.platform == "win32":
                child.close(close_job=target is None or watchdog.claim_for_main(target) is not None)
                if target is not None:
                    watchdog.clear_target(self.attempt)
                self.child = None
            # Restore and startup refuse this live supervisor. The latch owns its
            # attempt's stop records even when another process holds the runtime lock.
            if io.read(self.root / "profile.json")["bus_epoch"] == self.epoch:
                certified = self._publish_stop(evidence, had_live, stop_op_id, op_mono_deadline, deadline_wall, reason)
                with suppress(OSError, ManagedError):
                    service._unlink(self.directory / "stop.request")
                io.persist(self.directory / "supervisor_state.json", dict(
                    v=1, bus_epoch=self.epoch, supervisor_attempt_id=self.attempt,
                    state="stopped" if certified else "stop_uncertain", last_rc=rc,
                    stop_op_id=stop_op_id, updated_at=time.time(),
                ))
        except service.ERRORS:
            certified = False
        if watchdog.disarm(generation) != "ACCEPTED":
            os._exit(1)
        self.signals.done.set()
        watchdog.stop_threads()
        return 0 if certified else 1

    def stop(self):
        received = time.perf_counter()
        wall = time.time()
        request = self.request()
        budget = min(8.0, max(0, request["deadline_at"] - wall)) if request else 8.0
        deadline = received + budget
        if self.signals.session_deadline is not None:
            deadline = min(deadline, self.signals.session_deadline)
        reason = "end_session" if self.signals.session_deadline is not None else "requested" if request else "signal"
        return self._latch_stop(reason, request["stop_op_id"] if request else None, deadline)


def _positive_conflict(latch):
    serve = service._best_read(latch.root / "health/serve.json")
    return bool(
        serve and serve.get("bus_epoch") == latch.epoch and service._process(serve) == "live"
        and (latch.child is None or serve.get("pid") != latch.child.pid)
    )


def _startup(root, meta, stack):
    with _runtime(root, require_managed=True) as current:
        if current is None:
            return None
        profile, managed = current
        if not service._identity_matches(root, profile, service._manager(root), managed, meta):
            raise ManagedError("service_identity_drift", 2)
        directory = root / "services"
        prior = service._read(directory / "supervisor.json")
        state = service._read(directory / "supervisor_state.json")
        if service._supervisor_status(root, profile, prior, state) in ("live", "inaccessible"):
            raise ManagedError("service_supervisor_running", 5)
        signals = StopSignals(stack, profile["bus_epoch"])
        started = time.time()
        intent = service._read(directory / "start_intent.json")
        valid = intent and intent.get("bus_epoch") == profile["bus_epoch"] and intent.get("expires_at", 0) > started
        op = intent.get("start_op_id") if valid else None
        birth = tether.process_birth(os.getpid())
        if not birth:
            raise ManagedError("supervisor_birth_unavailable", 2)
        sup = dict(
            v=1, bus_epoch=profile["bus_epoch"], supervisor_attempt_id=secrets.token_hex(16),
            supervisor_pid=os.getpid(), supervisor_birth=str(birth),
            started_at=started, last_start_at=started, start_op_id=op,
        )
        io.persist(directory / "supervisor.json", sup)
        if intent:
            service._unlink(directory / "start_intent.json")
        latch = StopLatch(root, sup, signals)
        if latch.request() is None:
            service._unlink(directory / "stop.request")
        return latch


def _spawn_attempt(latch, meta):
    with _runtime(latch.root, latch.epoch) as current:
        if current is None:
            return "yield"
        profile, managed = current
        if not service._identity_matches(latch.root, profile, service._manager(latch.root), managed, meta):
            return "refused"
        with latch.child_state_lock:
            latch.sup["last_start_at"] = time.time()
            io.persist(latch.directory / "supervisor.json", latch.sup)
            latch.child_spawned_at = time.time()
            latch.instance = None
            latch.birth = None
            try:
                latch.child = _spawn(latch.root, latch.sup, managed, lambda: latch.wait(0))
                birth = latch.child.birth if sys.platform == "win32" else tether.process_birth(latch.child.pid)
                latch.birth = str(birth) if birth is not None else None
            except (OSError, ManagedError):
                latch.child = None
                return "failed"
    return "spawned"


def _monitor_child(latch):
    ready_at = None
    ever_ready = False
    failed_polls = 0
    healthy = False
    expires = time.perf_counter() + _READY_TIMEOUT
    child = latch.child
    while True:
        if latch.wait(0.1):
            return None, healthy
        with latch.child_state_lock:
            rc = child.poll()
            now = time.perf_counter()
            if rc is not None:
                latch.rc = rc
                latch.last_outcome = "clean_exit" if rc == 0 else "unclean_exit"
                if sys.platform == "win32":
                    child.close()
                latch.child = None
                return rc, healthy
            proof = None
            with suppress(OSError):
                if latch.verify_serve():
                    proof = service._best_read(latch.root / "health/proof.json")
            if proof and proof.get("instance_id") == latch.instance:
                ever_ready = True
                failed_polls = 0
                if ready_at is None:
                    ready_at = now
                healthy |= now - ready_at >= _HEALTHY_RESET
            else:
                ready_at = None
                failed_polls += 1
                if (not ever_ready and now >= expires) or (ever_ready and failed_polls >= 3):
                    child.kill()
                    with suppress(subprocess.TimeoutExpired):
                        child.wait(timeout=0.5)


def _supervise_loop(latch, meta):
    retries = 0
    while True:
        if latch.wait(0):
            return latch.stop()
        if (latch.root / "health/blocked.json").exists():
            return 1 if latch.state("blocked", 1) else 0
        if _positive_conflict(latch):
            return 5 if latch.state("conflict", 5) else 0
        outcome = _spawn_attempt(latch, meta)
        if outcome == "yield":
            return 0
        if outcome == "refused":
            return 2 if latch.state("refused", 2) else 0
        if outcome == "spawned":
            rc, healthy = _monitor_child(latch)
            if rc is None:
                return latch.stop()
            if healthy:
                retries = 0
        else:
            latch.last_outcome = "unclean_exit"
            rc = 1
        if latch.wait(0):
            return latch.stop()
        if (latch.root / "health/blocked.json").exists():
            return 1 if latch.state("blocked", rc) else 0
        if rc == 1 and _positive_conflict(latch):
            return 5 if latch.state("conflict", 5) else 0
        if rc in (0, 2):
            return rc if latch.state("stopped" if rc == 0 else "refused", rc) else 0
        if retries == len(_DELAYS):
            return 1 if latch.state("exhausted", rc) else 0
        if not latch.state("activating_backoff", rc):
            return 0
        until = time.perf_counter() + _DELAYS[retries]
        retries += 1
        while time.perf_counter() < until:
            if latch.wait(min(0.1, max(0, until - time.perf_counter()))):
                return latch.stop()


def supervise(root, meta):
    with ExitStack() as stack:
        try:
            latch = _startup(root, meta, stack)
            if latch is None:
                return 0
            try:
                return _supervise_loop(latch, meta)
            finally:
                child = latch.child
                if child is not None:
                    with suppress(OSError, subprocess.TimeoutExpired):
                        if child.poll() is None:
                            child.kill()
                        child.wait(timeout=0.5)
                    if sys.platform == "win32":
                        child.close()
        except ManagedError as exc:
            service.LOG.warning("%s", exc.code)
            return int(exc.exit_code)
        except service.ERRORS:
            return 1


def health_tick(root, meta):
    watchdog = tether.HardDeadlineWatchdog()
    result, generation = watchdog.arm_phase(time.perf_counter() + 10.0)
    if result != "ACCEPTED" or generation is None:
        watchdog.stop_threads()
        return 1
    rc = 0
    try:
        _publish_health_tick(root, meta)
    except ManagedError as exc:
        rc = int(exc.exit_code)
    except OSError:
        rc = 1
    if watchdog.disarm(generation) != "ACCEPTED":
        os._exit(1)
    watchdog.stop_threads()
    return rc


def _publish_health_tick(root, meta):
    try:
        lock = io.lease(root / ".health_tick.lock")
    except ManagedError as exc:
        if exc.exit_code != 5:
            raise
        return
    with lock:
        _record_health_tick(root, meta)


def _record_health_tick(root, meta):
    current = _runtime_view(root, require_managed=True)
    if current is None:
        return
    profile, managed = current
    identity_matches = service._identity_matches(root, profile, service._manager(root), managed, meta)
    serve = service._best_read(root / "health/serve.json")
    sup = service._best_read(root / "services/supervisor.json")
    ready = service._local_ready(root, profile, serve, sup)
    with _runtime(root, profile["bus_epoch"], wait=0) as publish:
        if publish == current:
            if not identity_matches:
                raise ManagedError("service_identity_drift", 2)
            io.persist(root / "services/health-tick.json", dict(
                v=1, bus_epoch=profile["bus_epoch"], scope="server_only", cannot_stand_in_for_live_seat=True,
                checked_at=time.time(), ready=ready, blocked=(root / "health/blocked.json").exists(),
            ))
