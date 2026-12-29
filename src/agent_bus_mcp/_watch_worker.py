# SPDX-License-Identifier: Apache-2.0
"""Tethered watcher entry point and bounded wake polling."""

import argparse
import ctypes
import os
import secrets
import select
import signal
import sqlite3
import sys
import threading
import time
from contextlib import ExitStack, closing, contextmanager, suppress
from pathlib import Path

from . import _coordinator as coord
from . import _paths as paths
from . import _private_io as io
from . import _tether as tether
from . import _wake_log as log
from ._errors import Evidence, Exit, ManagedError, check
from ._managed_http import ManagedClient, _AbortController, check_abort, registry_snapshot, snapshot
from ._wire import PerfDeadline, unwrap_tool_response

EXIT_STORAGE_BLOCKED = 76
DAEMON_CYCLE_S = 2
DAEMON_CLEAR_S = 1


def profile_for(root):
    try:
        profile = io.read(root / "profile.json")
        paths.validate(profile, root, profile["bus_epoch"])
        return profile
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        raise ManagedError("unparseable_root", Exit.REFUSED) from None


def preflight(root, seat, role, deadline):
    creds = registry_snapshot(root, snapshot(root, seat, role, deadline), deadline)
    anchor = io.read(root / "health/audit-anchor.json")
    check(
        type(anchor.get("v")) is int
        and anchor["v"] == 1
        and anchor.get("bus_epoch") == creds.epoch,
        "credential_generation_incoherent",
    )
    check(not (root / "journal/maintenance.json").exists(), "maintenance_active")
    return creds.epoch


def admission(client, deadline, *, proof_cap=None):
    try:
        return client.request(deadline=deadline, proof_cap=proof_cap)
    except ManagedError as exc:
        if getattr(exc, "detail", None) == "connect_unreachable":
            raise ManagedError("listener_unreachable", Exit.OPERATION) from None
        raise


def rpc(client, name, args, deadline, abort):
    check_abort(abort)
    raw = client.request(
        dict(jsonrpc="2.0", id=1, method="tools/call", params=dict(name=name, arguments=args)),
        deadline=deadline,
    )
    check_abort(abort)
    reply = unwrap_tool_response(raw)
    if reply.get("ok") is not True:
        code = reply.get("error")
        if isinstance(code, str) and code in ("forbidden_tool", "agent_mismatch", "unauthorized"):
            raise ManagedError(code, Exit.REFUSED)
        raise ManagedError("upstream_malformed", Exit.OPERATION)
    return reply


def transient(error):
    return (
        error.code
        in {
            "listener_unreachable",
            "request_timeout",
            "upstream_connection_lost",
            "upstream_rate_limited",
            "upstream_unavailable",
            "invalid_tool_response",
            "upstream_malformed",
        }
        or getattr(error, "detail", None) in log.TRANSIENT_PROOF
    )


def _signal_pipe(stack):
    if sys.platform == "win32":
        raise ManagedError("tether_unsupported")
    reader, writer = os.pipe()
    for fd in (reader, writer):
        stack.callback(os.close, fd)
        os.set_blocking(fd, False)
    return reader, writer


def _signal_handler(stack, signum, fd, byte):
    def handle(_signum, _frame):
        with suppress(OSError):
            os.write(fd, byte)

    stack.callback(signal.signal, signum, signal.signal(signum, handle))


def _win_stop_event(pid, *, create):
    if sys.platform != "win32":
        raise ManagedError("tether_unsupported")
    from . import _windows_io

    kernel = tether._k32
    name = f"Local\\agent-bus-watch-stop-{pid}"
    if not create:
        kernel.OpenEventW.argtypes = [
            ctypes.wintypes.DWORD,
            ctypes.wintypes.BOOL,
            ctypes.wintypes.LPCWSTR,
        ]
        kernel.OpenEventW.restype = ctypes.wintypes.HANDLE
        return kernel.OpenEventW(2, False, name)
    descriptor = _windows_io.owner_security_descriptor()
    try:
        sa = tether._SECURITY_ATTRIBUTES(
            ctypes.sizeof(tether._SECURITY_ATTRIBUTES), descriptor.value, False
        )
        ctypes.set_last_error(0)
        handle = kernel.CreateEventW(ctypes.byref(sa), True, False, name)
        if not handle or ctypes.get_last_error() == 183:
            if handle:
                kernel.CloseHandle(handle)
            raise ManagedError("stop_event_failed", Exit.OPERATION)
        return handle
    finally:
        kernel.LocalFree(descriptor)


def request_graceful_stop(pid):
    if sys.platform == "win32":
        handle = _win_stop_event(pid, create=False)
        if handle:
            try:
                tether._k32.SetEvent.argtypes = [ctypes.wintypes.HANDLE]
                tether._k32.SetEvent.restype = ctypes.wintypes.BOOL
                tether._k32.SetEvent(handle)
            finally:
                tether._k32.CloseHandle(handle)
    else:
        with suppress(ProcessLookupError):
            os.kill(pid, signal.SIGUSR2)


@contextmanager
def owner_monitor(pid, birth, abort, *, daemon=False):
    """Turn process death and SIGTERM into socket cancellation from thread context."""
    stop = threading.Event()
    graceful = threading.Event()
    with ExitStack() as stack:
        if sys.platform == "win32":
            kernel = tether._k32
            owner = kernel.OpenProcess(
                tether._SYNCHRONIZE | tether._PROCESS_QUERY_LIMITED_INFORMATION, False, pid
            )
            if not owner:
                abort.trigger()
                check_abort(abort)
            stack.callback(kernel.CloseHandle, owner)
            if tether._win_handle_birth(owner) != birth:
                abort.trigger()
                check_abort(abort)
            event = _win_stop_event(os.getpid(), create=True) if daemon else None
            if event:
                stack.callback(kernel.CloseHandle, event)

            def tick():
                if kernel.WaitForSingleObject(owner, 50) != tether._WAIT_TIMEOUT:
                    abort.trigger()
                if event and kernel.WaitForSingleObject(event, 0) == 0:
                    graceful.set()

        else:
            wake_r, wake_w = _signal_pipe(stack)
            sig_r, sig_w = _signal_pipe(stack)
            grace = _signal_pipe(stack) if daemon else None
            _signal_handler(stack, signal.SIGTERM, sig_w, b"A")
            if grace:
                _signal_handler(stack, signal.SIGUSR2, grace[1], b"G")
            old = signal.set_wakeup_fd(wake_w, warn_on_full_buffer=False)
            stack.callback(signal.set_wakeup_fd, old)
            readers = [wake_r, sig_r, *([grace[0]] if grace else [])]

            def tick():
                readable, _, _ = select.select(readers, [], [], 0.05)
                data = {fd: os.read(fd, 4096) for fd in readable}
                signals = data.get(wake_r, b"")
                if (
                    signal.SIGTERM in signals
                    or b"A" in data.get(sig_r, b"")
                    or tether.inspect_process(pid, birth) != "live"
                ):
                    abort.trigger()
                if grace and (signal.SIGUSR2 in signals or b"G" in data.get(grace[0], b"")):
                    graceful.set()

        def monitor():
            while not (stop.is_set() or abort.is_set()):
                try:
                    tick()
                except (OSError, ValueError):
                    abort.trigger()

        if tether.inspect_process(pid, birth) != "live":
            abort.trigger()
            check_abort(abort)
        thread = threading.Thread(target=monitor, daemon=True)
        thread.start()
        try:
            yield graceful
        finally:
            stop.set()
            thread.join()


def _page(reply, inbox, prior, broadcast):
    ids, stamps, mark = reply.get("ids"), reply.get("ts"), reply.get("next_since_id")
    valid = (
        reply.get("agent") == inbox
        and log._valid_ids(ids)
        and len(ids) <= 200
        and type(mark) is int
        and prior <= mark < 2**63
        and all(prior < i <= mark for i in ids)
        and log.valid_timestamps(stamps, ids)
    )
    if valid and broadcast:
        scanned, head = reply.get("scanned"), reply.get("head_id")
        valid = (
            type(scanned) is int
            and len(ids) <= scanned <= 200
            and type(head) is int
            and 0 <= head < 2**63
            and (mark == prior if scanned == 0 else prior < mark <= head)
        )
    elif valid:
        scanned = len(ids)
        valid = mark == (ids[-1] if ids else prior)
    if not valid:
        raise ManagedError("upstream_malformed", Exit.OPERATION)
    return ids, stamps, mark, scanned


def poll_cycle(writer, client, epoch, machine, deadline, graceful, *, retry):
    check_abort(writer.abort)
    io.reserve(writer.root, writer.sdir)
    streams = [("directed", writer.seat, "read_inbox_ids")]
    if machine:
        streams.append(("broadcast", machine, "read_broadcast_wake_ids"))
    emitted_any = False
    truncated = False
    outcome = "idle"
    try:
        for delivery, inbox, tool in streams:
            broadcast = delivery == "broadcast"
            for _ in range(10):
                if graceful.is_set():
                    break
                io.reserve(writer.root, writer.sdir)
                prior, emitted = writer.stream_position(delivery)
                reply = rpc(
                    client,
                    tool,
                    dict(agent=inbox, since_id=prior, limit=200),
                    deadline,
                    writer.abort,
                )
                ids, stamps, mark, scanned = _page(reply, inbox, prior, broadcast)
                pending = [i for i in ids if i > emitted]
                judged = None if broadcast else time.time()
                if pending:
                    for last, line, final in log.batches(
                        epoch,
                        writer.seat,
                        delivery,
                        inbox,
                        pending,
                        stamps,
                        judged,
                        writer.max_bytes,
                    ):
                        scan = (mark if final else prior) if broadcast else last
                        if not writer.append(line, delivery, scan, last):
                            writer.cycle("blocked_sink")
                            return True
                        emitted_any = True
                elif mark != prior:
                    writer.advance(delivery, mark, emitted)
                if scanned < 200:
                    break
            else:
                truncated = True
        outcome = "ok" if emitted_any else "idle"
    except ManagedError as exc:
        if not retry or not transient(exc):
            raise
        client.close()
        outcome = "transient_retry"
    writer.cycle(outcome)
    return truncated


def _poll_daemon(writer, client, epoch, machine, graceful):
    deadline = PerfDeadline(time.perf_counter() + DAEMON_CYCLE_S)
    writer.cycle_end = deadline.end
    while not graceful.is_set() and time.perf_counter() < deadline.end:
        check_abort(writer.abort)
        try:
            poll_cycle(writer, client, epoch, machine, deadline, graceful, retry=True)
            return
        except (ManagedError, sqlite3.Error) as exc:
            error = coord.classify_sqlite_error(exc) if isinstance(exc, sqlite3.Error) else exc
            if error.code != "coordinator_busy":
                raise
        remaining = deadline.end - time.perf_counter()
        if remaining > 0:
            graceful.wait(min(0.02, remaining))


def _lock_writer(root, epoch, seat, deadline):
    lock_end = min(deadline.end, time.perf_counter() + 0.150)
    coord.ensure_coordinator_capacity_before_mkdir(root)
    coord.ensure_coordinator_first_admission(root, epoch, lock_deadline=lock_end)
    with io.lease_retry(coord.barrier_lock_path(root), deadline=lock_end, create_file=False):
        check(profile_for(root)["bus_epoch"] == epoch, "epoch_mismatch")
        check(not (root / "journal/maintenance.json").exists(), "maintenance_active")
        coord.ensure_coordinator_capacity_before_mkdir(root)
        sdir = io.private(coord.seat_dir(root, epoch, seat))
        try:
            return sdir, io.lease(sdir / ".writer.lock")
        except ManagedError as exc:
            if exc.exit_code == Exit.CONFLICT:
                raise ManagedError("competing_writer", Exit.CONFLICT) from None
            raise


def _arm(db, root, sdir, epoch, opts, owner, deadline, abort, nonce, client, meta):
    seat, role = opts["seat"], opts.get("role", "poller")
    birth = tether.process_birth(os.getpid())
    check(birth is not None, "worker_birth_capture_failed")
    token = secrets.token_hex(16)
    now = time.time()
    with log.transaction(db, write=True, deadline=deadline.end):
        check_abort(abort)
        io.reserve(root, sdir)
        coord.init_coordinator_schema(
            db, state_root=root, bus_epoch=epoch, seat=seat, bus_db_id=coord.bus_db_identity(root)
        )
        log.recover_rotation(db, sdir, seat)
        lease = log.lease_row(db)
        gen = lease["writer_gen"] + 1
        creds = client.credentials
        check(creds.epoch == epoch, "epoch_mismatch")
        db.execute(
            "UPDATE writer_lease SET writer_gen=?,active_token=?,session_nonce=?,owner_pid=?,owner_birth=?,"
            "worker_pid=?,worker_birth=?,role=?,key_id=?,authorized_machine=?,interval_s=?,executable=?,"
            "version=?,installed_sha256=?,lease_state='active',updated_at=? WHERE singleton=1",
            (
                gen,
                token,
                nonce,
                owner[0],
                str(owner[1]),
                os.getpid(),
                str(birth),
                role,
                creds.kid,
                creds.machine,
                opts.get("interval", 5),
                meta.get("executable") or sys.executable,
                meta.get("version"),
                meta.get("installed_sha256"),
                now,
            ),
        )
        coord.ensure_first_arm_rows(db, now=now)
        coord.bump_state_rev(db)
    writer = log.WakeWriter(
        db, root, sdir, seat, gen, token, abort, opts.get("max_log_bytes", 262144)
    )
    pgid = None
    if sys.platform == "linux":
        pgid = os.getpgrp()
    ack = dict(
        v=1,
        armed=True,
        session_nonce=nonce,
        bus_epoch=epoch,
        writer_gen=gen,
        active_token=token,
        worker_pid=os.getpid(),
        worker_birth=str(birth),
        worker_pgid=pgid,
    )
    return writer, ack


def _mirrors(writer, epoch, *, clear=False):
    if not clear:
        check_abort(writer.abort)
    try:
        row = log.lease_row(writer.db)
        lock = writer.sdir / f"buswatch-{writer.seat}.lock"
        fields = dict(v=1, bus_epoch=epoch, seat=writer.seat, writer_gen=writer.gen)
        if clear:
            with suppress(FileNotFoundError):
                saved = io.read(lock)
                if (
                    saved.get("writer_gen") == writer.gen
                    and saved.get("watcher_pid") == os.getpid()
                ):
                    io.remove(lock)
        else:
            io.persist(
                lock,
                dict(
                    fields,
                    watcher_pid=os.getpid(),
                    watcher_ctime=int(row["worker_birth"]),
                    interval_s=row["interval_s"],
                ),
            )
        io.persist(
            writer.sdir / "state.json",
            fields
            | {
                key: row[key]
                for key in (
                    "role",
                    "key_id",
                    "authorized_machine",
                    "executable",
                    "version",
                    "installed_sha256",
                    "lease_state",
                )
            },
        )
        last = writer.db.execute(
            "SELECT cycle_seq,outcome FROM cycle_log ORDER BY cycle_seq DESC LIMIT 1"
        ).fetchone() or (0, None)
        io.persist(
            writer.sdir / "health.json",
            dict(
                fields,
                lease_state=row["lease_state"],
                last_cycle_seq=last[0],
                last_cycle_outcome=last[1],
                updated_at=row["updated_at"],
            ),
        )
    except (OSError, ValueError):
        pass
    except sqlite3.Error as exc:
        if coord.classify_sqlite_error(exc).code != "coordinator_busy":
            raise


def run(root, opts, owner, epoch, deadline, abort, graceful, nonce, meta, acknowledge=None):
    seat, role = opts["seat"], opts.get("role", "poller")
    machine = None if opts.get("no_broadcast") or role != "poller" else "fleet-primary"
    required = {"read_inbox_ids"}
    if machine:
        required.add("read_broadcast_wake_ids")
    coord.ensure_coordinator_capacity_before_mkdir(root)
    with ManagedClient(
        root, seat, role, required=required, verify_registry_snapshot=True, abort_controller=abort
    ) as client:
        admission(client, deadline, proof_cap=opts.get("proof_cap"))
        check(client.credentials.epoch == epoch, "epoch_mismatch")
        check_abort(abort)
        phase4 = deadline.sub(0.5) if acknowledge is not None else deadline
        sdir, lock = _lock_writer(root, epoch, seat, phase4)
        with (
            lock,
            closing(
                coord.open_coordinator_rw(
                    sdir / "coordinator.sqlite3",
                    busy_timeout_ms=min(150, int(phase4.remaining() * 1000)),
                )
            ) as db,
        ):
            writer, ack = _arm(
                db, root, sdir, epoch, opts, owner, phase4, abort, nonce, client, meta
            )
            storage_blocked = False
            active_error = False
            try:
                if acknowledge is not None:
                    acknowledge(ack)
                    io.reserve(root, sdir)
                    _mirrors(writer, epoch)
                while not graceful.is_set():
                    started = time.perf_counter()
                    if acknowledge is None:
                        truncated = poll_cycle(
                            writer, client, epoch, machine, deadline, graceful, retry=False
                        )
                        check_abort(abort)
                        return dict(
                            v=1,
                            ok=True,
                            mode="once",
                            seat=seat,
                            bus_epoch=epoch,
                            writer_gen=writer.gen,
                            truncated=truncated,
                        )
                    _poll_daemon(writer, client, epoch, machine, graceful)
                    if graceful.is_set():
                        break
                    io.reserve(root, sdir)
                    _mirrors(writer, epoch)
                    until = started + opts.get("interval", 5)
                    while not graceful.wait(min(0.05, max(0, until - time.perf_counter()))):
                        check_abort(abort)
                        if time.perf_counter() >= until:
                            break
                check_abort(abort)
            except BaseException as exc:
                active_error = True
                storage_blocked = isinstance(exc, ManagedError) and exc.code == Evidence.STORAGE_BLOCKED
                raise
            finally:
                if not storage_blocked:
                    try:
                        if acknowledge is not None:
                            writer.cycle_end = time.perf_counter() + DAEMON_CLEAR_S
                        writer.clear("idle_once" if acknowledge is None else "idle")
                        _mirrors(writer, epoch, clear=True)
                    except (ManagedError, OSError):
                        if not active_error:
                            raise


def main():
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--state-root", type=Path, required=True)
    parser.add_argument("--seat", required=True)
    parser.add_argument("--epoch", required=True)
    parser.add_argument("--role", required=True)
    parser.add_argument("--owner-pid", type=int, required=True)
    parser.add_argument("--owner-birth", type=int, required=True)
    parser.add_argument("--supervisor", type=int, required=True)
    parser.add_argument("--deadline", type=float, required=True)
    parser.add_argument("--proof-cap", type=float, required=True)
    parser.add_argument("--nonce", required=True)
    parser.add_argument("--interval", type=int, required=True)
    parser.add_argument("--max-log-bytes", type=int, required=True)
    parser.add_argument("--executable", default="")
    parser.add_argument("--version", required=True)
    parser.add_argument("--installed-sha256", required=True)
    parser.add_argument("--no-broadcast", action="store_true")
    parser.add_argument("--standby", action="store_true")
    channel = parser.add_mutually_exclusive_group(required=True)
    channel.add_argument("--ack-fd", type=int)
    channel.add_argument("--ack-handle", type=int)
    args = parser.parse_args()
    if sys.platform == "linux":
        tether.linux_worker_harden(args.supervisor)
    if sys.platform == "win32":
        import msvcrt

        fd = msvcrt.open_osfhandle(args.ack_handle, os.O_WRONLY | os.O_BINARY)
    else:
        fd = args.ack_fd
    abort = _AbortController()
    owner = args.owner_pid, args.owner_birth
    with ExitStack() as stack:
        pipe = stack.enter_context(os.fdopen(fd, "wb", buffering=0))

        def acknowledge(frame):
            data = io.canonical(frame)
            if len(data) > tether.MAX_ACK_FRAME_BYTES or pipe.write(data) != len(data):
                raise ManagedError("arm_ack_failed", Exit.OPERATION)
            pipe.close()

        try:
            graceful = stack.enter_context(owner_monitor(*owner, abort, daemon=True))
            run(
                args.state_root,
                vars(args),
                owner,
                args.epoch,
                PerfDeadline(args.deadline),
                abort,
                graceful,
                args.nonce,
                vars(args),
                acknowledge,
            )
            return 0
        except (ManagedError, OSError, TimeoutError) as exc:
            code = int(getattr(exc, "exit_code", Exit.OPERATION))
            reason = getattr(
                exc, "code", "arm_timeout" if isinstance(exc, TimeoutError) else "operation_failed"
            )
            if not pipe.closed:
                standby = args.standby and reason == "competing_writer"
                wire_code = 0 if standby else code if code in (2, 5) else 1
                with suppress(OSError, ManagedError):
                    acknowledge(
                        dict(
                            v=1,
                            armed=False,
                            session_nonce=args.nonce,
                            error=reason,
                            state={0: "standby", 1: "error", 2: "refused", 5: "conflict"}[
                                wire_code
                            ],
                            exit_code=wire_code,
                        )
                    )
            return EXIT_STORAGE_BLOCKED if reason == Evidence.STORAGE_BLOCKED else code


if __name__ == "__main__":
    sys.exit(main())
