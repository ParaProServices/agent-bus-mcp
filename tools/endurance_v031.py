# SPDX-License-Identifier: Apache-2.0
"""Run the predeclared native owner-lifecycle and reserve-refusal workloads."""

import argparse
import ctypes
import errno
import hashlib
import json
import math
import os
import platform
import sqlite3
import statistics
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, closing
from itertools import pairwise
from pathlib import Path
from threading import Condition
from time import perf_counter, sleep, time
from traceback import extract_tb
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))

from _v030_fixtures import call, serve
from pytest import MonkeyPatch
from test_v030_generation import setup_state
from test_v030_restore import export
from test_v031_delivery import (
    _add_legacy_credentials,
    directed,
    make_writer,
    waiter_for,
)
from test_v031_restore import hashes
from test_v031_watch import SEAT, cli, cli_args, daemon, live_bus, readframe, until

from agent_bus_mcp import _coordinator as coord
from agent_bus_mcp import _private_io as io
from agent_bus_mcp import _restore as restore
from agent_bus_mcp import _tether as tether
from agent_bus_mcp import _wake_log as log
from agent_bus_mcp import _watch_worker as worker
from agent_bus_mcp._bootstrap import Spec
from agent_bus_mcp._errors import ManagedError
from agent_bus_mcp._wire import PerfDeadline

SCHEDULE = {
    "normal": 525, "takeover": 150, "g1": 35, "g2": 35, "barrier_cadence": 30,
    "blocked_sink": 50, "sharing_retry": 25, "restore_epoch": 100, "legacy_rotation": 50,
}


def mount_readback(path):
    machine = platform.machine().lower()
    assert machine in {"amd64", "x86_64"}, machine
    if sys.platform == "win32":
        win_build = sys.getwindowsversion().build
        assert win_build >= 20348
        volume, fs = ctypes.create_unicode_buffer(32768), ctypes.create_unicode_buffer(256)
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        if not kernel.GetVolumePathNameW(str(path), volume, len(volume)):
            raise ctypes.WinError(ctypes.get_last_error())
        if not kernel.GetVolumeInformationW(volume, None, 0, None, None, None, fs, len(fs)):
            raise ctypes.WinError(ctypes.get_last_error())
        assert fs.value == "NTFS", fs.value
        return dict(type=fs.value, mount=volume.value, win_build=win_build)
    assert sys.platform == "linux", sys.platform
    line = subprocess.check_output(
        ["findmnt", "-n", "-o", "FSTYPE,TARGET", "--target", str(path)], text=True, timeout=5,
    ).strip()
    filesystem, mount = line.split(maxsplit=1)
    assert filesystem == "ext4", filesystem
    return dict(type=filesystem, mount=mount)


def schedule(cycles):
    if cycles == 1000:
        return [name for name, count in SCHEDULE.items() for _ in range(count)]
    # Keep fault cases represented in smoke runs before allocating normal cycles.
    order = [*list(SCHEDULE)[1:], "normal"]
    return [*order[:cycles], *["normal"] * max(0, cycles - len(order))]


class TimingControls(tether.HardDeadlineWatchdog):
    """Record actual scheduler wakeups on both production watchdog threads."""

    def __init__(self):
        self.samples = {}
        self.done = Condition()
        super().__init__(on_exit=lambda _: None)

    def _wait_for_expiry(self, *, primary):
        result = super()._wait_for_expiry(primary=primary)
        # A primary that wakes after the failsafe gets no result, but it did wake.
        if result is not None or self._phase_state == "EXPIRED_FAILSAFE":
            now = perf_counter()
            key = "primary" if primary else "failsafe"
            target = self._primary_at if primary else self._failsafe_at
            with self.done:
                self.samples[key] = dict(target_at=target, woke_at=now, lateness_ms=1000 * (now - target))
                self.done.notify_all()
        return result


def watchdog_samples():
    for _ in range(3):
        wd = TimingControls()
        try:
            assert wd.arm_phase(perf_counter() + 0.15)[0] == "ACCEPTED"
            with wd.done:
                if wd.done.wait_for(lambda samples=wd.samples: len(samples) == 2, timeout=1):
                    assert all(0 <= row["lateness_ms"] <= 250 for row in wd.samples.values())
                    return wd.samples
        finally:
            wd.stop_threads()
    raise AssertionError("watchdog control threads did not both record samples")


def owner_process(stack):
    owner = stack.enter_context(subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"]))
    stack.callback(lambda: owner.kill() if owner.poll() is None else None)
    return owner


def read_arm(proc):
    frame = readframe(proc.stdout, timeout=2)
    assert frame.get("armed") is True, frame
    elapsed = perf_counter()
    return frame, elapsed


def cycle_rows(path):
    try:
        with closing(coord.open_coordinator_ro(path, busy_timeout_ms=250)) as db:
            return db.execute("SELECT writer_gen,outcome,finished_at_mono FROM cycle_log ORDER BY cycle_seq").fetchall()
    except FileNotFoundError:
        return []
    except ManagedError as exc:
        if exc.code == "coordinator_busy":
            return []
        raise
    except sqlite3.Error as exc:
        if coord.classify_sqlite_error(exc).code == "coordinator_busy":
            return []
        raise


def seed_delivery(bus, category):
    now = time()
    directed_rows = [(now, "seat-b", SEAT, "task", "body", "")] * 401
    broadcast_rows = [(now, "seat-b", "fleet-primary", "urgent", "body", "fleet-infra")] * 401
    if category == "g2":
        broadcast_rows.insert(200, (now - 21601, "seat-b", "fleet-primary", "urgent", "body", "fleet-infra"))
    rows = directed_rows if category == "g1" else broadcast_rows
    with bus._conn() as db:
        db.executemany("INSERT INTO messages(ts,from_agent,to_agent,subject,body,thread) VALUES (?,?,?,?,?,?)", rows)
        return [db.execute("SELECT * FROM " + table).fetchall() for table in ("messages", "presence")]


class InterruptedPage:
    """Refuse one directed continuation page at the actual HTTP boundary."""

    def __init__(self):
        self.since_id = None

    async def __call__(self, app, scope, receive, send):
        if self.since_id is not None or scope.get("type") != "http" or scope.get("method") != "POST":
            return await app(scope, receive, send)
        event = await receive()
        body = event.get("body", b"")
        try:
            params = json.loads(body).get("params", {})
        except (ValueError, AttributeError):
            params = {}
        cursor = params.get("arguments", {}).get("since_id", 0)
        if params.get("name") == "read_inbox_ids" and cursor > 0:
            self.since_id = cursor
            await send({"type": "http.response.start", "status": 503, "headers": []})
            await send({"type": "http.response.body", "body": b""})
            return

        async def replay():
            nonlocal event
            if event is not None:
                first, event = event, None
                return first
            return await receive()

        return await app(scope, replay, send)


def stream_position(path, stream):
    try:
        with closing(coord.open_coordinator_ro(path)) as db:
            return db.execute(
                "SELECT scan_watermark,last_emitted_id FROM stream_cursors WHERE stream_key=?", (stream,),
            ).fetchone()
    except sqlite3.OperationalError as exc:
        if exc.sqlite_errorcode == sqlite3.SQLITE_BUSY:
            return None
        raise


def delivery_witness(spec, bus, category, original, epoch, path):
    expected = list(range(1, 402)) if category == "g1" else [n for n in range(1, 403) if n != 201]
    stream = "directed" if category == "g1" else "broadcast"
    expected_position = (expected[-1], expected[-1])
    until(lambda: stream_position(path, stream) == expected_position, timeout=5)
    reply = cli(spec.root, "exit-wake", "--managed", "--timeout", "3")
    assert reply.returncode == 0, (reply.stdout, reply.stderr)
    wake = json.loads(reply.stdout)
    ids = [mid for row in wake["records"] for mid in row["message_ids"]]
    check = "verified" if category == "g1" else "bypassed_broadcast"
    assert ids == expected and wake["ack_check"] == check, (ids[:3], ids[-3:], len(ids), wake["ack_check"])
    with bus._conn() as db:
        assert [db.execute("SELECT * FROM " + table).fetchall() for table in ("messages", "presence")] == original
    return dict(epoch=epoch, observed_ids=len(ids), last_emitted_id=ids[-1])


def run_lifecycle(spec, patch, category):
    root = spec.root
    restore_witness = {}
    interrupt = InterruptedPage() if category == "g1" else None

    def prepare(enrolled):
        restore_witness.update(restored_epoch(enrolled))

    with live_bus(spec, patch, prepare=prepare if category == "restore_epoch" else None, rpc_app=interrupt) as bus, ExitStack() as stack:
        original = None
        if category in {"g1", "g2"}:
            _add_legacy_credentials(root)
            original = seed_delivery(bus, category)
        owner = owner_process(stack)
        start = perf_counter()
        proc = stack.enter_context(daemon(root, owner, "--standby-timeout", "8"))
        ack, observed = read_arm(proc)
        metrics = dict(launch_to_arm_s=observed - start, **restore_witness)
        assert metrics["launch_to_arm_s"] <= 2
        epoch = ack["bus_epoch"]
        sdir = coord.seat_dir(root, epoch, SEAT)
        db = sdir / "coordinator.sqlite3"
        until(lambda: cycle_rows(db), timeout=4)
        if category == "takeover":
            proc, ack, metrics["takeover_s"] = takeover(stack, root, owner, proc, ack, sdir)
        elif category in {"g1", "g2"}:
            metrics.update(delivery_witness(spec, bus, category, original, epoch, db))
            if interrupt:
                assert interrupt.since_id == 200 and "transient_retry" in {row[1] for row in cycle_rows(db)}
                metrics["interrupted_after_id"] = interrupt.since_id
        elif category == "barrier_cadence":
            metrics["cycle_median_seconds"] = barrier_cadence(root, epoch, db)
        lost = perf_counter()
        owner.kill()
        owner.wait(2)
        assert proc.wait(max(0.001, 3 - (perf_counter() - lost))) == 3
        assert tether.inspect_process(ack["worker_pid"], ack["worker_birth"]) == "dead"
        with io.lease(sdir / ".writer.lock"):
            pass
        metrics["owner_loss_s"] = perf_counter() - lost
        assert metrics["owner_loss_s"] <= 3
        return metrics


def barrier_cadence(root, epoch, db):
    with ThreadPoolExecutor(max_workers=1) as pool:
        with io.lease_retry(coord.barrier_lock_path(root), deadline=perf_counter() + 1, create_file=False):
            contender = pool.submit(worker._lock_writer, root, epoch, "seat-b", PerfDeadline(perf_counter() + 1))
            sleep(0.06)
        with contender.result(timeout=1)[1]:
            rows = until(lambda: rows if len(rows := cycle_rows(db)) >= 4 else None, timeout=6)
    gaps = [b[2] - a[2] for a, b in pairwise(rows)]
    median = statistics.median(gaps)
    assert 0.5 <= median <= 2, median
    return median


def takeover(stack, root, owner, proc, ack, sdir):
    standby = stack.enter_context(daemon(root, owner, "--standby-timeout", "8"))
    assert readframe(standby.stderr)["state"] == "standby"
    proc.kill()
    proc.wait(3)
    successor, _ = read_arm(standby)
    free_to_ack = successor["takeover_probe_free_to_ack_ms"] / 1000
    assert 0 <= free_to_ack <= 2 and successor["writer_gen"] == ack["writer_gen"] + 1
    assert tether.inspect_process(ack["worker_pid"], ack["worker_birth"]) == "dead"
    generations = [row[0] for row in cycle_rows(sdir / "coordinator.sqlite3")]
    assert generations == sorted(generations)
    return standby, successor, free_to_ack


def sink_workload(spec, patch, category):
    epoch, _, writer = make_writer(spec)
    with closing(writer.db):
        batches = [directed(epoch, list(range(i, i + 64))) for i in (1, 65, 129, 193)]
        writer.max_bytes = max(map(len, batches))
        assert writer.append(batches[0], "directed", 64, 64)
        if category == "sharing_retry":
            if os.name != "nt":
                return linux_sink_retry(spec, patch, writer, batches, epoch)
            attempts = []
            codes = [5, 32, 33, None]

            def share_denied(*_):
                code = codes[len(attempts) % len(codes)]
                attempts.append(code)
                error = PermissionError(errno.EACCES, "simulated sharing refusal")
                if code is not None:
                    error.winerror = code
                raise error

            with patch.context() as part:
                part.setattr(log.os, "replace", share_denied)
                assert not writer.append(batches[1], "directed", 128, 128)
            assert len(attempts) >= 4, attempts
            assert writer.stream_position("directed") == (64, 64)
            assert writer.append(batches[1], "directed", 128, 128)
            return dict(retries=len(attempts))
        for i in (1, 2):
            assert writer.append(batches[i], "directed", 64 * (i + 1), 64 * (i + 1))
        payloads = []
        waiter = waiter_for(spec, epoch)
        with patch.context() as consumer:
            consumer.setattr(waiter, "_ack", lambda extent: {
                mid: "verified" for _, row in extent for mid in row["message_ids"]
            })
            def capture(_stream, payload, *_args, **_kwargs):
                payloads.append(json.loads(payload))
                return SimpleNamespace(ok=True, transferred=len(payload), indeterminate=False)
            consumer.setattr(tether, "bounded_raw_write", capture)
            drain_sink(spec, category, writer, waiter, batches)
            ids = [mid for payload in payloads for row in payload["records"] for mid in row["message_ids"]]
            expected = 256 if category == "blocked_sink" else 64
            assert ids == list(range(1, expected + 1)), ids
        return dict(drained_count=len(ids), recovered_count=64 if category == "blocked_sink" else 0)


def linux_sink_retry(spec, patch, writer, batches, epoch):
    path = coord.barrier_lock_path(spec.root)
    retries = 0
    lock = io._lock
    with io.lease(path) as blocker, patch.context() as retry_patch:
        def count_contention(candidate, **kwargs):
            nonlocal retries
            try:
                return lock(candidate, **kwargs)
            except ManagedError as exc:
                if candidate.resolve() == path.resolve() and exc.exit_code == 5:
                    retries += 1
                    if retries == 3:
                        blocker.close()
                raise

        retry_patch.setattr(io, "_lock", count_contention)
        retry_patch.setattr(io.time, "sleep", lambda _: None)
        _, writer_lock = worker._lock_writer(spec.root, epoch, writer.seat, PerfDeadline(perf_counter() + 1))
        with writer_lock:
            assert writer.stream_position("directed") == (64, 64)
            assert writer.append(batches[1], "directed", 128, 128)
    assert retries >= 3, retries
    return dict(retries=retries)


def drain_sink(spec, category, writer, waiter, batches):
    if category == "legacy_rotation":
        legacy = spec.root / "legacy.log"
        legacy.write_bytes(b"legacy line\n")
        with legacy.open("rb") as tail:
            waiter.run()
            assert tail.read() == b"legacy line\n"
        return
    assert not writer.append(batches[3], "directed", 256, 256)
    assert writer.stream_position("directed") == (192, 192)
    waiter.run()
    waiter.run()
    assert writer.append(batches[3], "directed", 256, 256)
    assert writer.stream_position("directed") == (256, 256)
    waiter.run()


def restored_epoch(spec):
    with serve(spec) as bus:
        reply = call(bus, caller="seat-b", to_agent=SEAT)
        assert reply["ok"] and reply["message_id"] == 1
    first, last = export(spec, "first"), export(spec, "last")
    inventory = {p.parent.name: io.digest(p) for p in (first, last)}
    prior = io.read(spec.root / "profile.json")["bus_epoch"]
    assert restore.restore(spec.root, first, last, inventory, apply=True)["changed"]
    after = io.read(spec.root / "profile.json")["bus_epoch"]
    assert after != prior and (spec.root / "archives" / prior).is_dir()
    with closing(sqlite3.connect(spec.root / "bus.db")) as db:
        assert db.execute("SELECT id,to_agent FROM messages").fetchall() == [(1, SEAT)]
    return dict(old_epoch=prior, new_epoch=after, reused_message_id=1)


def reserve_trial(spec, patch):
    setup_state(spec, patch, role="poller")
    before = hashes(spec.root)
    args = cli_args(spec.root, "watch", "--once")
    args[2] = (
        "import shutil; from types import SimpleNamespace; "
        "from agent_bus_mcp._managed_http import ManagedClient; "
        "ManagedClient.request=lambda *_a,**_k: (_ for _ in ()).throw(AssertionError('unexpected RPC')); "
        "shutil.disk_usage=lambda *_: SimpleNamespace(free=2**28); " + args[2]
    )
    result = subprocess.run(args, capture_output=True, timeout=5)
    assert result.returncode == 1 and b"storage_blocked" in result.stderr, result
    assert hashes(spec.root) == before and not (spec.root / "coordinator").exists()
    return dict(exit=1, shared_writes=0, bus_rpcs=0)


def summarize(samples):
    rows = []
    for kind, values in samples.items():
        ms = sorted(row["lateness_ms"] for row in values)
        rows.append(dict(
            watchdog=kind, phase="control", sample_count=len(ms), samples=values,
            min_ms=ms[0] if ms else None, median_ms=statistics.median(ms) if ms else None,
            p95_ms=ms[math.ceil(len(ms) * 0.95) - 1] if ms else None,
            max_ms=ms[-1] if ms else None,
        ))
    return rows


def run(base, cycles):
    mount = mount_readback(base)
    samples = {kind: [] for kind in ("primary", "failsafe")}
    rows = []
    reserve_cycles = math.ceil(cycles / 40)
    for index, category in enumerate([*schedule(cycles), *["reserve_refusal"] * reserve_cycles], 1):
        row = dict(cycle=index, workload=category)
        with tempfile.TemporaryDirectory(dir=base, ignore_cleanup_errors=True) as temp, MonkeyPatch.context() as patch:
            fixture = Path(temp)
            spec = Spec(fixture / "state", "127.0.0.1:8080", fixture / "checkpoints", dark_reader_notify="")
            try:
                if category == "reserve_refusal":
                    row.update(reserve_trial(spec, patch))
                else:
                    if category in {"blocked_sink", "sharing_retry", "legacy_rotation"}:
                        row.update(sink_workload(Spec(fixture / "sink", spec.bus, fixture / "sink-checkpoints"), patch, category))
                    row.update(run_lifecycle(spec, patch, category))
                    for key, sample in watchdog_samples().items():
                        samples[key].append(dict(cycle=index, **sample))
                row["passed"] = True
            except Exception as exc:
                frames = extract_tb(exc.__traceback__)
                witness = [f"{Path(f.filename).name}:{f.lineno}" for f in frames]
                row.update(passed=False, error_type=type(exc).__name__, error=str(exc), witness=witness)
        rows.append(row)
        if not row["passed"] or index % 25 == 0:
            print(f"{index} {category}: {'pass' if row['passed'] else row['error']}", flush=True)
    return dict(
        mode="full" if cycles == 1000 else "smoke", mount=mount, architecture=platform.machine(),
        platform=platform.system(), python=platform.python_version(), owner_cycles=cycles,
        reserve_cycles=reserve_cycles, failures=sum(not row["passed"] for row in rows), cycles=rows,
        watchdog_timing_control=summarize(samples),
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cycles", type=int, default=1000)
    parser.add_argument("--out", required=True, type=Path)
    args = parser.parse_args()
    if not __debug__ or not 1 <= args.cycles <= 1000:
        parser.error("run without optimization and request 1–1000 cycles")
    parent = os.environ.get("LOCALAPPDATA") if os.name == "nt" else os.environ.get("RUNNER_TEMP")
    with tempfile.TemporaryDirectory(prefix="agent-bus-endurance-", dir=parent) as temp:
        report = run(Path(temp).resolve(), args.cycles)
    data = (json.dumps(report, sort_keys=True, indent=2) + "\n").encode()
    args.out.write_bytes(data)
    args.out.with_suffix(args.out.suffix + ".sha256").write_text(
        hashlib.sha256(data).hexdigest() + "  " + args.out.name + "\n", encoding="utf-8",
    )
    print(f"{report['owner_cycles']} owner cycles, {report['reserve_cycles']} reserve cycles, {report['failures']} failures")
    return int(report["failures"] != 0)


if __name__ == "__main__":
    sys.exit(main())
