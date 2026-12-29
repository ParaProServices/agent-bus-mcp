# SPDX-License-Identifier: Apache-2.0
"""Watch command, supervisor deadlines and non-acquiring status."""

import ctypes
import os
import secrets
import select
import signal
import sys
import threading
import time
from contextlib import closing, suppress
from pathlib import Path

from . import _coordinator as coord
from . import _paths as paths
from . import _private_io as io
from . import _tether as tether
from . import _wake_log as log
from . import _watch_worker as worker
from ._errors import Exit, ManagedError, check, require_present
from ._managed_http import _AbortController
from ._wire import PerfDeadline

# First start only, in seconds from launch. A busy machine can need seconds to start Python
# and the worker. A takeover replaces a dead writer and keeps its own shorter limits.
FIRST_START_PREFLIGHT_S = 3.0
FIRST_START_ACK_S = 4.5
FIRST_START_S = 5.0


def check_seat(seat, *, anchor):
    coord.validate_wake_seat(seat)
    paths.seat_name(seat)
    if anchor:
        check(os.environ.get("AGENT_BUS_SEAT") == seat, "anchor_mismatch")


def _status_body(seat):
    return dict(
        v=1,
        ok=True,
        seat=seat,
        bus_epoch=None,
        state="absent",
        writer_gen=None,
        worker_pid=None,
        worker_alive=None,
        owner_pid=None,
        role=None,
        evidence="uninitialized_empty",
    )


def unparseable_status(seat):
    return 2, dict(
        _status_body(seat), ok=False, state="unparseable_root", evidence="unparseable_root"
    )


def status(root, seat):
    body = _status_body(seat)
    try:
        epoch = worker.profile_for(root)["bus_epoch"]
        body["bus_epoch"] = epoch
        sdir = coord.seat_dir(root, epoch, seat)
        db_path = sdir / "coordinator.sqlite3"
        wake_files = any(sdir.glob(f"buswatch-{seat}.log*"))
        if db_path.exists():
            with (
                closing(coord.open_coordinator_ro(db_path, busy_timeout_ms=150)) as db,
                log.transaction(db),
            ):
                tables = {
                    r[0]
                    for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")
                }
                if not tables:
                    if wake_files:
                        raise ManagedError("corrupt_coordinator_seat_state")
                    return 0, body
                meta = dict(db.execute("SELECT key,value FROM coordinator_meta"))
                lease = log.lease_row(db)
                if meta.get("first_arm_committed") == "1":
                    coord.verify_coordinator_meta(
                        meta,
                        state_root=root,
                        bus_epoch=epoch,
                        seat=seat,
                        bus_db_id=coord.bus_db_identity(root),
                    )
                    if lease is None:
                        raise ManagedError("coordinator_corrupt")
                    live = log.writer_liveness(lease)
                    state = lease["lease_state"]
                    if state not in (*log.LIVE_STATES, "idle", "idle_once"):
                        raise ManagedError("coordinator_corrupt")
                    body.update(
                        state=state,
                        writer_gen=lease["writer_gen"],
                        worker_pid=lease["worker_pid"],
                        owner_pid=lease["owner_pid"],
                        role=lease["role"],
                        worker_alive=None if live == "inaccessible" else live == "live",
                        evidence={
                            "dead": "worker_dead",
                            "live": "worker_live",
                            "inaccessible": "process_inaccessible",
                        }[live]
                        if state in log.LIVE_STATES
                        else state,
                    )
                    if live == "inaccessible":
                        body.update(ok=False, state="unknown")
                        return 4, body
                    if live == "dead" and state in log.LIVE_STATES:
                        body["state"] = "idle"
                    return 0, body
                if lease is not None:
                    raise ManagedError("corrupt_coordinator_seat_state")
        if wake_files:
            raise ManagedError("corrupt_coordinator_seat_state")
    except (ManagedError, OSError) as exc:
        evidence = getattr(exc, "code", "coordinator_io_error")
        state = {"epoch_quarantined": "quarantined", "unparseable_root": "unparseable_root"}.get(
            evidence, "unknown"
        )
        body.update(ok=False, state=state, evidence=evidence)
        return int(getattr(exc, "exit_code", Exit.UNKNOWN)), body
    return 0, body


def _result(result):
    if result == "EXPIRING":
        time.sleep(0.25)
    if result != "ACCEPTED":
        os._exit(1)


def _raw(target, payload, deadline, *, reserve=0.005, cap=0.25):
    # A busy machine can need tens of milliseconds to start the writer thread. A shorter cap
    # ends the command with a bare exit code. Only a pipe nobody reads uses the full cap.
    return tether.bounded_raw_write(
        target,
        payload,
        min(deadline - reserve, time.perf_counter() + cap),
        governing_deadline=deadline,
        cancel_cap_s=0.005,
    )


def _diagnostic(error, seat, as_json):
    payload = dict(v=1, ok=False, error=error, seat=seat, changed=False)
    return io.canonical(payload) if as_json else (error + "\n").encode()


def _start_helper(fn):
    results: list[tuple[object, BaseException | None, float]] = []

    def invoke():
        try:
            value = fn()
        except BaseException as exc:
            results.append((None, exc, time.perf_counter()))
        else:
            results.append((value, None, time.perf_counter()))

    thread = threading.Thread(target=invoke, daemon=True)
    thread.start()
    return thread, results


def _helper_result(results):
    value, error, _ = results[0]
    if error is not None:
        raise error
    return value


def _join(thread, cutoff):
    thread.join(max(0, cutoff - time.perf_counter()))


def _once(root, opts, meta, launch, wd):
    timeout = opts.get("timeout", 5)
    deadline = launch + timeout
    result, gen = wd.arm_phase(deadline)
    _result(result)
    effective = deadline - 0.05
    cutoff = effective - min(0.20, timeout * 0.10) - 0.05
    abort = _AbortController()

    def work():
        owner = os.getpid(), tether.process_birth(os.getpid())
        check(owner[1] is not None, "owner_refused")
        limit = PerfDeadline(cutoff)
        epoch = worker.preflight(root, opts["seat"], opts.get("role", "poller"), limit)
        return worker.run(
            root,
            opts,
            owner,
            epoch,
            limit,
            abort,
            threading.Event(),
            opts.get("session_nonce") or secrets.token_hex(16),
            meta,
        )

    thread, results = _start_helper(work)
    _join(thread, cutoff)
    if not results or results[0][2] >= cutoff:
        abort.trigger()
        _join(thread, min(cutoff + 0.05, effective - 0.02))
        _raw("stderr", _diagnostic("once_timeout", opts["seat"], opts.get("json")), effective)
        _result(wd.disarm(gen))
        os._exit(1)
    try:
        payload = _helper_result(results)
    except (ManagedError, OSError, TimeoutError) as exc:
        reason = getattr(
            exc, "code", "once_timeout" if isinstance(exc, TimeoutError) else "operation_failed"
        )
        data = _diagnostic(reason, opts["seat"], opts.get("json"))
        if (
            reason == "storage_blocked"
            or not opts.get("json")
            or not _raw("stdout", data, effective).ok
        ):
            _raw("stderr", data, effective)
        _result(wd.disarm(gen))
        return int(getattr(exc, "exit_code", Exit.OPERATION))
    except BaseException:
        _result(wd.disarm(gen))
        raise
    # Keep time to report a failed write: half a second when the result came early.
    latest = effective - 0.03 - min(0.10, timeout * 0.05)
    early = max(time.perf_counter() + 0.12, effective - min(0.50, timeout * 0.15))
    written = tether.bounded_raw_write(
        "stdout",
        io.canonical(payload),
        min(latest, early),
        governing_deadline=effective,
        cancel_cap_s=0.02,
    )
    if not written.ok:
        _raw(
            "stderr",
            _diagnostic("stdout_write_failed", opts["seat"], opts.get("json")),
            effective,
            cap=0.5,  # macOS can end each wait some 0.07 seconds late.
        )
        _result(wd.disarm(gen))
        os._exit(1)
    _result(wd.disarm(gen))
    return 0


class _Supervisor:
    def __init__(self, root, opts, meta, wd):
        self.root, self.opts, self.meta, self.wd = root, opts, meta, wd
        self.seat = opts["seat"]
        self.role = opts.get("role", "poller")
        self.nonce = opts.get("session_nonce") or secrets.token_hex(16)
        self.graceful = threading.Event()
        self.gen: int
        self.windows = os.name == "nt"
        self.process = self.attempt = self.ack = self.worker_birth = self.worker_pid = None
        self.owner_handle = None

    def _error(self, reason, code):
        data = _diagnostic(reason, self.seat, self.opts.get("json"))
        if (
            not self.opts.get("json")
            or not _raw(
                "stdout",
                data,
                self.deadline - 0.05,
                reserve=0.025,
                cap=0.05,
            ).ok
        ):
            _raw("stderr", data, self.deadline - 0.05)
        return code

    def _advance(self, deadline):
        result, gen = self.wd.advance_phase(self.gen, deadline)
        _result(result)
        self.deadline, self.gen = deadline, gen

    def _owner_live(self):
        if self.windows and self.owner_handle:
            return tether._k32.WaitForSingleObject(self.owner_handle, 0) == tether._WAIT_TIMEOUT
        return tether.inspect_process(self.owner.pid, self.owner.birth) == "live"

    def _preflight(self, cutoff):
        epoch = worker.preflight(self.root, self.seat, self.role, PerfDeadline(cutoff))
        if self.opts.get("owner") == "auto":
            owner, _ = tether.resolve_auto_owner(",".join(self.opts["owner_match"]))
        else:
            owner = tether.resolve_explicit_owner(self.opts["owner_pid"], self.opts["owner_start"])
        coord.ensure_coordinator_capacity_before_mkdir(self.root)
        return epoch, owner

    def _arguments(self, ack_deadline, takeover):
        # Bootstrap from the same verified package directory even when Python is isolated.
        bootstrap = (
            "import runpy,sys; "
            f"sys.path.insert(0,{str(Path(__file__).resolve().parents[1])!r}); "
            "runpy.run_module('agent_bus_mcp._watch_worker',run_name='__main__')"
        )
        args = [
            "-c",
            bootstrap,
            "--state-root",
            str(self.root),
            "--epoch",
            self.epoch,
            "--seat",
            self.seat,
            "--role",
            self.role,
            "--owner-pid",
            str(self.owner.pid),
            "--owner-birth",
            str(self.owner.birth),
            "--supervisor",
            str(os.getpid()),
            "--deadline",
            repr(ack_deadline),
            "--proof-cap",
            "0.55" if takeover else "0.60",
            "--nonce",
            self.nonce,
            "--interval",
            str(self.opts.get("interval", 5)),
            "--max-log-bytes",
            str(self.opts.get("max_log_bytes", 262144)),
            "--executable",
            self.meta.get("executable") or "",
            "--version",
            self.meta.get("version") or "",
            "--installed-sha256",
            self.meta.get("installed_sha256") or "",
        ]
        if self.opts.get("no_broadcast"):
            args.append("--no-broadcast")
        if self.opts.get("standby_timeout"):
            args.append("--standby")
        return args

    def _spawn(self, ack_deadline, *, takeover):
        args = self._arguments(ack_deadline, takeover)
        env = dict(os.environ)
        self.ack = None
        if self.windows:
            self.process, raw, error = tether.win_spawn_worker(
                args,
                env=env,
                ack_deadline=ack_deadline,
                op_deadline=self.deadline,
                owner_handle=self.owner_handle,
                watchdog=self.wd,
            )
            self.worker_pid, self.worker_birth = self.process.direct_pid, self.process.direct_birth
            self.attempt = self.process.attempt
            if self.process.pinned_io:
                reason = error or "arm_ack_pending_after_cancel"
                _raw(
                    "stderr",
                    _diagnostic(reason, self.seat, self.opts.get("json")),
                    self.deadline - 0.05,
                )
                self._finish(1, force=True)
        else:
            rfd, wfd = os.pipe()
            try:
                if time.perf_counter() >= ack_deadline:
                    raise ManagedError("arm_timeout", Exit.OPERATION)
                self.process, self.worker_birth, self.attempt = tether.linux_spawn_worker(
                    [sys.executable, "-I", *args, "--ack-fd", str(wfd)],
                    env=env,
                    ack_fd=wfd,
                    deadline=ack_deadline + 0.05,
                    watchdog=self.wd,
                )
                self.worker_pid = self.process.pid
            except BaseException:
                os.close(rfd)
                raise
            finally:
                os.close(wfd)
            with os.fdopen(rfd, "rb", buffering=0) as pipe:
                raw = self._read_ack(pipe, ack_deadline)
            error = None
        if not raw and error in (None, "arm_ack_eof") and not self._owner_live():
            raise ManagedError("owner_lost", Exit.OWNER_LOST)
        if error:
            raise ManagedError(error, Exit.OPERATION)
        frame = tether.validate_ack_frame(
            raw,
            expected_nonce=self.nonce,
            direct_create_pid=self.worker_pid,
            direct_worker_birth=self.worker_birth,
            is_windows=self.windows,
        )
        if time.perf_counter() >= ack_deadline:
            raise ManagedError("arm_timeout", Exit.OPERATION)
        if frame["armed"]:
            check(frame.get("bus_epoch") == self.epoch, "worker_identity_mismatch")
            if not self.windows and not self.wd.upgrade_to_post_ack(
                self.attempt,
                "linux_post_ack",
                (self.worker_pid, self.worker_birth),
            ):
                os._exit(1)
            self.ack = frame
        return frame

    @staticmethod
    def _read_ack(pipe, deadline):
        data = bytearray()
        while b"\n" not in data and len(data) < tether.MAX_ACK_FRAME_BYTES:
            remaining = deadline - time.perf_counter()
            if remaining <= 0 or not select.select([pipe], [], [], remaining)[0]:
                raise ManagedError("arm_timeout", Exit.OPERATION)
            chunk = pipe.read(tether.MAX_ACK_FRAME_BYTES - len(data))
            if not chunk:
                break
            data.extend(chunk)
        return bytes(data)

    def _exited(self):
        if self.windows:
            kernel = tether._k32
            process = require_present(self.process)
            if kernel.WaitForSingleObject(process.h_process, 0) != 0:
                return None
            code = ctypes.wintypes.DWORD()
            if kernel.GetExitCodeProcess(process.h_process, ctypes.byref(code)):
                return int(code.value)
            return 1
        if sys.platform != "linux":
            raise ManagedError("tether_unsupported")
        info = os.waitid(
            os.P_PID, require_present(self.worker_pid), os.WEXITED | os.WNOWAIT | os.WNOHANG
        )
        if info is None:
            return None
        return info.si_status if info.si_code == os.CLD_EXITED else 1

    def _contain(self, code):
        if self.process is None:
            return True
        if self.windows:
            clean = self.process.close_and_certify(self.deadline - 0.05, exit_code=code)
        else:
            group = self.worker_pid if self.ack else None
            clean = tether.linux_certify_cleanup(
                self.process,
                group,
                self.worker_birth if group else None,
                self.deadline,
                captured_birth=self.worker_birth,
                watchdog=self.wd,
                attempt=self.attempt,
            )
        if clean:
            self.process = None
        return clean

    def _finish(self, code, error=None, *, force=False, storage=False):
        had_process = self.process is not None
        if not self._contain(code):
            self._error("cleanup_uncertain", 1)
            os._exit(1)
        fallback = code or 1
        _result(self.wd.record_certified_exit(self.gen, fallback))
        uncertain = (
            had_process
            and not storage
            and coord.cleanup_post_exit(
                self.root,
                self.epoch,
                self.seat,
                self.deadline - 0.05,
                ack_frame=self.ack,
                session_nonce=self.nonce,
                direct_pid=self.worker_pid,
                direct_birth=self.worker_birth,
            ).status
            != "clean"
        )
        if uncertain:
            _raw("stderr", b"post_exit_cleanup_uncertain\n", self.deadline - 0.05)
            code = fallback
        if storage and error:
            _raw(
                "stderr", _diagnostic(error, self.seat, self.opts.get("json")), self.deadline - 0.05
            )
        elif error:
            self._error(error, code)
        _result(self.wd.disarm(self.gen))
        if force or uncertain:
            os._exit(code)
        return code

    def _probe(self):
        try:
            with io.lease_retry(
                coord.barrier_lock_path(self.root),
                deadline=time.perf_counter() + 0.05,
                create_file=False,
            ):
                check(worker.profile_for(self.root)["bus_epoch"] == self.epoch, "epoch_mismatch")
                check(not (self.root / "journal/maintenance.json").exists(), "maintenance_active")
                sdir = coord.seat_dir(self.root, self.epoch, self.seat)
                return not io.busy(sdir / ".writer.lock")
        except ManagedError as exc:
            if exc.exit_code == Exit.CONFLICT:
                return False
            raise

    def _standby(self, expires):
        if not self._owner_live():
            return self._finish(3, "owner_lost")
        self._advance(min(expires, time.perf_counter() + 3))
        while True:
            if not self._owner_live():
                return self._finish(3, "owner_lost")
            now = time.perf_counter()
            if now >= expires - 0.07:
                return self._finish(5, "competing_writer_timeout")
            if self.graceful.is_set():
                return self._finish(0)
            self._advance(min(expires, now + 3))
            if self._probe():
                takeover_t0 = time.perf_counter()
                if not self._owner_live():
                    return self._finish(3, "owner_lost")
                self._advance(takeover_t0 + 1.80)
                return takeover_t0
            self.graceful.wait(min(0.10, max(0, expires - 0.08 - time.perf_counter())))

    def _monitor(self):
        stop_sent = False
        while True:
            code = self._exited()
            if code is not None:
                storage = code == worker.EXIT_STORAGE_BLOCKED
                error = "storage_blocked" if storage else "owner_lost" if code == 3 else None
                return self._finish(1 if storage else code, error, storage=storage)
            if not self._owner_live():
                if not self.windows:
                    with suppress(ProcessLookupError):
                        os.kill(require_present(self.worker_pid), signal.SIGTERM)
                return self._finish(3, "owner_lost")
            if not stop_sent:
                stop_sent = self.graceful.is_set()
                wait = worker.DAEMON_CYCLE_S + worker.DAEMON_CLEAR_S + 1 if stop_sent else 3
                self._advance(time.perf_counter() + wait)
                if stop_sent:
                    worker.request_graceful_stop(self.worker_pid)
            time.sleep(0.10)

    def supervise(self, launch):
        self.deadline = launch + FIRST_START_S
        result, self.gen = self.wd.arm_phase(self.deadline)
        _result(result)
        try:
            cutoff = launch + FIRST_START_PREFLIGHT_S
            thread, results = _start_helper(lambda: self._preflight(cutoff))
            _join(thread, cutoff)
            if not results or results[0][2] >= cutoff:
                _raw(
                    "stderr",
                    _diagnostic("preflight_timeout", self.seat, self.opts.get("json")),
                    self.deadline - 0.05,
                )
                _result(self.wd.disarm(self.gen))
                os._exit(1)
            self.epoch, self.owner = _helper_result(results)
            if self.windows:
                self.owner_handle = tether._k32.OpenProcess(
                    tether._SYNCHRONIZE | tether._PROCESS_QUERY_LIMITED_INFORMATION,
                    False,
                    self.owner.pid,
                )
                check(
                    self.owner_handle
                    and tether._win_handle_birth(self.owner_handle) == self.owner.birth,
                    "owner_refused",
                )
            takeover = None
            expires = None
            while True:
                if not self._owner_live():
                    return self._finish(3, "owner_lost")
                if self.graceful.is_set():
                    return self._finish(0)
                frame = self._spawn(
                    launch + FIRST_START_ACK_S if takeover is None else takeover + 1.35,
                    takeover=takeover is not None,
                )
                if frame["armed"]:
                    break
                if frame["state"] != "standby":
                    reason = frame["error"]
                    return self._finish(
                        3 if reason == "owner_lost" else frame["exit_code"],
                        reason,
                        storage=reason == "storage_blocked",
                    )
                if not self._contain(0):
                    return self._finish(1, "cleanup_uncertain", force=True)
                if expires is None:
                    standby_s = self.opts["standby_timeout"]
                    expires = time.perf_counter() + standby_s
                    _raw(
                        "stderr",
                        io.canonical(
                            dict(
                                v=1,
                                ok=True,
                                state="standby",
                                seat=self.seat,
                                standby_timeout_s=standby_s,
                            )
                        ),
                        self.deadline - 0.05,
                    )
                takeover = self._standby(expires)
                if type(takeover) is int:
                    return takeover
            payload = dict(
                v=1,
                ok=True,
                armed=True,
                seat=self.seat,
                bus_epoch=self.epoch,
                writer_gen=frame["writer_gen"],
                worker_pid=self.worker_pid,
                worker_birth=frame["worker_birth"],
                takeover_probe_free_to_ack_ms=None
                if takeover is None
                else (time.perf_counter() - takeover) * 1000,
            )
            effective = self.deadline - 0.05
            written = tether.bounded_raw_write(
                "stdout",
                io.canonical(payload),
                min(effective - 0.20, time.perf_counter() + 0.20),
                governing_deadline=effective,
                cancel_cap_s=0.05,
            )
            if not written.ok:
                _raw(
                    "stderr",
                    _diagnostic("stdout_write_failed", self.seat, self.opts.get("json")),
                    effective,
                )
                return self._finish(1, force=True)
            if not self._owner_live():
                return self._finish(3, "owner_lost")
            self._advance(time.perf_counter() + 3)
            return self._monitor()
        except (ManagedError, OSError, TimeoutError) as exc:
            reason = getattr(
                exc, "code", "arm_timeout" if isinstance(exc, TimeoutError) else "operation_failed"
            )
            code = int(getattr(exc, "exit_code", Exit.OPERATION))
            pinned = (
                getattr(exc, "pinned_io", False)
                or reason == "ack_pipe_connect_pending_after_cancel"
            )
            if pinned:
                _raw(
                    "stderr",
                    _diagnostic(reason, self.seat, self.opts.get("json")),
                    self.deadline - 0.05,
                )
            return self._finish(
                code, None if pinned else reason, force=pinned, storage=reason == "storage_blocked"
            )
        finally:
            if self.owner_handle:
                tether._k32.CloseHandle(self.owner_handle)


def run(root, opts, meta, launch):
    seat = opts["seat"]
    check_seat(seat, anchor=not opts.get("status"))
    if opts.get("status"):
        return status(root, seat)
    if not opts.get("once") and sys.platform not in ("linux", "win32"):
        raise ManagedError("daemon_unsupported_on_platform", Exit.REFUSED)
    wd = tether.HardDeadlineWatchdog()
    try:
        if opts.get("once"):
            return _once(root, opts, meta, launch, wd)
        supervisor = _Supervisor(root, opts, meta, wd)

        def stop(_signum, _frame):
            supervisor.graceful.set()

        handlers = {sig: signal.signal(sig, stop) for sig in (signal.SIGINT, signal.SIGTERM)}
        try:
            return supervisor.supervise(launch)
        finally:
            for sig, handler in handlers.items():
                signal.signal(sig, handler)
    finally:
        wd.stop_threads()
