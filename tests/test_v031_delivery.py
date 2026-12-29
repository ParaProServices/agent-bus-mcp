# SPDX-License-Identifier: Apache-2.0
"""Wake extents, cursor linearization and managed delivery controls."""

import errno
import json
import os
import sqlite3
import threading
import time
from contextlib import closing
from types import SimpleNamespace

import pytest
from _v030_fixtures import initialized
from test_v030_generation import SEAT, enrollment
from test_v031_coordinator import open_seat
from test_v031_watch import cli, live_bus

from agent_bus_mcp import _coordinator as coord
from agent_bus_mcp import _paths as paths
from agent_bus_mcp import _private_io as io
from agent_bus_mcp import _tether as tether
from agent_bus_mcp import _wake_log as log
from agent_bus_mcp import _watch_worker as worker
from agent_bus_mcp._errors import ManagedError
from agent_bus_mcp._managed_http import _AbortController
from agent_bus_mcp._wire import PerfDeadline


def make_writer(spec, max_bytes=4096):
    initialized(spec)
    epoch, sdir, db_path = open_seat(spec)
    db = coord.open_coordinator_rw(db_path, busy_timeout_ms=150)
    db.execute("UPDATE writer_lease SET writer_gen=1, active_token='token'")
    abort = _AbortController()
    writer = log.WakeWriter(db, spec.root, sdir, SEAT, 1, "token", abort, max_bytes)
    return epoch, sdir, writer


def directed(epoch, ids):
    return log.encode_line(
        log.record(
            epoch,
            SEAT,
            "directed",
            SEAT,
            ids,
            {str(i): 1.0 for i in ids},
            1.0,
        )
    )


def waiter_for(spec, epoch, abort=None):
    return log.ManagedWaiter(
        spec.root,
        epoch,
        SEAT,
        "fleet-primary",
        None,
        abort or _AbortController(),
        PerfDeadline(time.perf_counter() + 5),
        0.05,
    )


def test_identity_rotation_two_phase_and_whole_effect_waiter(spec, monkeypatch):
    epoch, sdir, writer = make_writer(spec)
    with closing(writer.db):
        waiter = waiter_for(spec, epoch)
        ids = list(range(1, 65))
        source = directed(epoch, ids)
        assert writer.append(source, "directed", 64, 64)
        first = log.log_state(writer.db)[log.CURRENT]
        assert first.file_ino
        assert not log.identity_matches(log.read_cursor(writer.db), log.EMPTY)
        with log.transaction(writer.db, write=True):
            log._set_intent(writer.db, "a" * 32, first)

        pre = waiter._read()
        assert pre.rename_case == "pre_r2"
        assert log.read_target(pre.cursor, pre.logs) == (log.CURRENT, 0)
        os.replace(writer.paths[log.CURRENT], writer.paths[log.ROTATED])
        post = waiter._read()
        assert post.rename_case == "post_r2"
        assert log.read_target(post.cursor, post.logs) == (log.ROTATED, 0)
        extent = log.read_extent(writer.paths[log.ROTATED], first, 0, epoch, SEAT, None)

        end, payload, emitted = log.pack(extent, dict.fromkeys(ids, "verified"), SEAT, epoch)
        writes = []

        with monkeypatch.context() as patch:
            patch.setattr(
                tether,
                "bounded_raw_write",
                lambda *a, **k: tether.WriteResult(False, 0, None, False),
            )
            with pytest.raises(log.OutputFailure, match="stdout_write_failed"):
                waiter._commit(post, log.ROTATED, first, 0, end, payload, emitted)
        assert coord.read_emit_intent(sdir) is None and log.read_cursor(writer.db).waiter_gen == 0

        def partial(target, data, *_args, **_kwargs):
            assert target == "stdout" and data == payload
            intent = coord.read_emit_intent(sdir)
            writes.append(intent["attempt_id"])
            # SQLite still holds BEGIN IMMEDIATE across the stdout effect.
            with (
                closing(coord.open_coordinator_rw(waiter.db_path, busy_timeout_ms=0)) as other,
                pytest.raises(Exception, match="locked|busy"),
            ):
                other.execute("BEGIN IMMEDIATE")
            return tether.WriteResult(False, 1, None, False)

        monkeypatch.setattr(tether, "bounded_raw_write", partial)
        for _ in range(2):
            with pytest.raises(log.OutputFailure, match="stdout_write_failed"):
                waiter._commit(post, log.ROTATED, first, 0, end, payload, emitted)
            assert log.read_cursor(writer.db).waiter_gen == 0
            waiter._read()
        history = coord.read_unresolved_emits_history(sdir)
        assert [row["attempt_id"] for row in history] == writes
        assert len(set(writes)) == 2

        def fail_update(_db):
            raise OSError("coordinator update failed")

        with monkeypatch.context() as patch:
            patch.setattr(
                tether,
                "bounded_raw_write",
                lambda *a, **k: tether.WriteResult(True, len(payload), None, False),
            )
            patch.setattr(coord, "bump_state_rev", fail_update)
            with pytest.raises(log.OutputFailure, match="wake not durably consumed"):
                waiter._commit(post, log.ROTATED, first, 0, end, payload, emitted)
        assert log.read_cursor(writer.db).waiter_gen == 0
        assert coord.read_emit_intent(sdir)["attempt_id"] not in writes
        waiter._read()
        assert len(coord.read_unresolved_emits_history(sdir)) == 3

        def no_output(*_args, **_kwargs):
            pytest.fail("retired extent wrote stdout")

        monkeypatch.setattr(tether, "bounded_raw_write", no_output)
        end, payload, emitted = log.pack(extent, dict.fromkeys(ids, "retired"), SEAT, epoch)
        assert not waiter._commit(post, log.ROTATED, first, 0, end, payload, emitted)
        assert log.read_cursor(writer.db).byte_offset == len(source)
        assert log.rotation_intent(writer.db)[0] == "a" * 32
        assert writer.append(directed(epoch, [65]), "directed", 65, 65)
        assert log.rotation_intent(writer.db) is None
        snap = waiter._read()
        assert log.read_target(snap.cursor, snap.logs) == (log.CURRENT, 0)
        assert snap.logs[log.ROTATED] == first


def _watch_mailbox(db):
    db.execute("CREATE TABLE wave_events (table_name TEXT, operation TEXT, recipient TEXT)")
    for table in ("messages", "presence"):
        for op in ("INSERT", "UPDATE", "DELETE"):
            recipient = "NEW.to_agent" if table == "messages" and op == "INSERT" else "''"
            db.execute(
                f"CREATE TRIGGER test_{table}_{op} AFTER {op} ON {table} BEGIN "
                f"INSERT INTO wave_events VALUES ('{table}', '{op}', {recipient}); END"
            )


def _add_legacy_credentials(root):
    registry_path = root / "auth/auth_keys.json"
    profile = io.read(root / "profile.json")
    raw, record = enrollment(root, role="wake-controller")
    for file, data in zip(paths.role_paths(root, SEAT, "wake-controller"), raw[:3], strict=True):
        io.replace(file, data)
    profile["seats"].extend(io.decode(raw[3])["seats"])
    io.persist(root / "profile.json", profile)
    registry = io.read(registry_path)
    registry["keys"].append(record)
    io.persist(registry_path, registry)


def test_g1_g2_ack_status_and_legacy_controls(spec, monkeypatch):
    root = spec.root
    with live_bus(spec, monkeypatch) as bus:
        missing = cli(root, "exit-wake", "--managed", "--timeout", "2")
        assert missing.returncode == 1, (missing.stdout, missing.stderr)
        assert json.loads(missing.stdout)["error"] == "cursor_missing"
        assert not (root / "coordinator").exists()
        _add_legacy_credentials(root)
        now = time.time()
        with bus._conn() as db:
            db.executemany(
                "INSERT INTO messages(ts,from_agent,to_agent,subject,body,thread) VALUES (?,?,?,?,?,?)",
                [(now, "seat-b", SEAT, "task", "body", "")] * 401
                + [(now, "seat-b", "fleet-primary", "urgent", "body", "fleet-infra")] * 401
                + [(now - 21601, "seat-b", "fleet-primary", "urgent", "body", "fleet-infra")],
            )
            _watch_mailbox(db)
        result = cli(root, "watch", "--once")
        assert result.returncode == 0, (result.stdout, result.stderr)
        epoch = json.loads(result.stdout)["bus_epoch"]
        path = log.log_paths(coord.seat_dir(root, epoch, SEAT), SEAT)[log.CURRENT]
        records = [
            log.parse_line(line, epoch, SEAT, "fleet-primary")
            for line in io.load(path).splitlines(keepends=True)
        ]
        directed_ids = [
            i for row in records if row["delivery"] == "directed" for i in row["message_ids"]
        ]
        broadcast_ids = [
            i for row in records if row["delivery"] == "broadcast" for i in row["message_ids"]
        ]
        assert directed_ids == list(range(1, 402))
        assert broadcast_ids == list(range(402, 803))
        assert all(len(row["message_ids"]) <= 64 for row in records)
        actual = cli(root, "exit-wake", "--managed", "--timeout", "3")
        assert actual.returncode == 0, (actual.stdout, actual.stderr)
        wake = json.loads(actual.stdout)
        assert wake["ack_check"] == "verified"
        assert [
            i for row in wake["records"] for i in row["message_ids"]
        ] == directed_ids + broadcast_ids
        after = cli(root, "exit-wake", "--managed", "--timeout", "2")
        assert after.returncode == 4 and json.loads(after.stdout)["error"] == "watcher_dead"
        old = cli(root, "exit-wake", "--status", "--ids", "1,2")
        assert old.returncode == 0 and json.loads(old.stdout)["agent"] == SEAT
        for flags in (("--managed", "--ids", "1"), ("--status", "--ids", "1", "--poll-ms", "50")):
            assert cli(root, "exit-wake", *flags).returncode == 2
        with bus._conn() as db:
            assert db.execute("SELECT * FROM wave_events").fetchall() == []
            status_calls = db.execute(
                "SELECT count(*) FROM auth_audit WHERE tool='read_inbox_status'"
            ).fetchone()[0]
            assert status_calls >= 4  # Three managed chunks and one legacy read.


@pytest.mark.parametrize("first", ["g1", "ack"])
def test_opt_in_dark_reader_advisory_is_idempotent(spec, monkeypatch, first):
    with live_bus(spec, monkeypatch, notify="seat-c") as bus:
        with bus._conn() as db:
            db.execute(
                "INSERT INTO messages(ts,from_agent,to_agent,subject,body) VALUES (?,?,?,?,?)",
                (time.time() - auth_age(), "seat-b", SEAT, "task", "body"),
            )
            _watch_mailbox(db)
        _add_legacy_credentials(spec.root)
        if first == "ack":
            assert cli(spec.root, "exit-wake", "--status", "--ids", "1").returncode == 0
        assert cli(spec.root, "watch", "--once").returncode == 0
        assert cli(spec.root, "exit-wake", "--managed", "--timeout", "3").returncode == 0
        with bus._conn() as db:
            assert [tuple(r) for r in db.execute("SELECT * FROM wave_events")] == [
                ("messages", "INSERT", "seat-c"),
            ]


def auth_age():
    from agent_bus_mcp.auth_server import UNREAD_RECIPIENT_WARN_SECONDS

    return UNREAD_RECIPIENT_WARN_SECONDS + 200


def test_corrupt_committed_extent_and_cursor_mismatch(spec):
    epoch, _, writer = make_writer(spec)
    with closing(writer.db):
        source = directed(epoch, [1])
        assert writer.append(source, "directed", 1, 1)
        identity = log.log_state(writer.db)[log.CURRENT]
        path = writer.paths[log.CURRENT]
        with io.stream(path, "r+b") as stream:
            stream.seek(0, os.SEEK_END)
            stream.write(b"x" * 16384 + b"\n")
        oversized = coord.FileIdentity(
            identity.file_dev,
            identity.file_ino,
            identity.committed_size + 16385,
            identity.head_len,
            identity.head_sha256,
        )
        with pytest.raises(ManagedError, match="wake_log_corrupt"):
            log.read_extent(path, oversized, 0, epoch, SEAT, None)
        with io.stream(path, "r+b") as stream:
            stream.seek(-1, os.SEEK_END)
            stream.write(b"x")
        with pytest.raises(ManagedError, match="wake_log_corrupt"):
            log.read_extent(path, oversized, 0, epoch, SEAT, None)
        cursor = log.Cursor(
            identity.file_dev,
            identity.file_ino,
            identity.committed_size + 1,
            identity.head_len,
            identity.head_sha256,
            0,
        )
        with pytest.raises(ManagedError, match="cursor_identity_mismatch"):
            log.read_target(cursor, log.log_state(writer.db))


@pytest.mark.parametrize("shape", ["short", "no_lf", "bad_json"])
def test_reused_wake_inode_checks_prefix_before_extent(spec, shape):
    epoch, _, writer = make_writer(spec)
    with closing(writer.db):
        assert writer.append(directed(epoch, [1]), "directed", 1, 1)
        identity = log.log_state(writer.db)[log.CURRENT]
        path = writer.paths[log.CURRENT]
        size = identity.committed_size
        replacement = {
            "short": b"x",
            "no_lf": b"x" * size,
            "bad_json": b"x" * (size - 1) + b"\n",
        }[shape]
        with io.stream(path, "r+b") as stream:
            stream.write(replacement)
            stream.truncate()
        with pytest.raises(log.SnapshotMismatch):
            log.read_extent(path, identity, 0, epoch, SEAT, None)


@pytest.mark.parametrize("raw_sqlite_error", [False, True])
def test_daemon_retries_busy_and_refreshes_effect_timeout(spec, monkeypatch, raw_sqlite_error):
    epoch, _, writer = make_writer(spec)
    cycle_ends = []

    def poll(current, _client, _epoch, _machine, deadline, _graceful, *, retry):
        assert retry
        cycle_ends.append(deadline.end)
        if len(cycle_ends) == 1:
            if not raw_sqlite_error:
                raise ManagedError("coordinator_busy")
            exc = sqlite3.OperationalError("busy")
            exc.sqlite_errorcode = sqlite3.SQLITE_BUSY
            raise exc
        current.db.execute("PRAGMA busy_timeout=0")
        current.cycle("idle")
        assert current.db.execute("PRAGMA busy_timeout").fetchone() == (1000,)

    monkeypatch.setattr(worker, "poll_cycle", poll)
    with closing(writer.db):
        writer.db.execute("PRAGMA busy_timeout=0")
        worker._poll_daemon(writer, None, epoch, None, threading.Event())
        assert len(cycle_ends) == 2 and cycle_ends[0] == cycle_ends[1]
        assert writer.db.execute("SELECT outcome FROM cycle_log").fetchall() == [("idle",)]


def test_abort_after_ack_before_commit(spec, monkeypatch):
    epoch, _, writer = make_writer(spec)
    abort = _AbortController()
    with closing(writer.db):
        assert writer.append(directed(epoch, [1]), "directed", 1, 1)
        waiter = waiter_for(spec, epoch, abort)

        def reply(*args):
            abort.trigger()
            return dict(ok=True, agent=SEAT, rows=[dict(id=1, acked=False, done=False)], missing=[])

        monkeypatch.setattr(worker, "rpc", reply)
        with pytest.raises(ManagedError, match="owner_lost") as caught:
            waiter.run()
        assert caught.value.exit_code == 3 and log.read_cursor(writer.db).waiter_gen == 0
        assert not (waiter.sdir / "emit_intent.json").exists()


@pytest.mark.parametrize(("sqlite_code", "error"), [
    (sqlite3.SQLITE_BUSY, "coordinator_busy"),
    (sqlite3.SQLITE_IOERR, "coordinator_io_error"),
])
def test_commit_failure_after_wake_output_is_terminal(spec, monkeypatch, sqlite_code, error):
    epoch, _, writer = make_writer(spec)
    output = []
    open_checked = coord._open_checked

    class FailingCommit:
        def __init__(self, db):
            self.db = db

        def __getattr__(self, name):
            return getattr(self.db, name)

        def commit(self):
            assert output
            exc = sqlite3.OperationalError("commit failed")
            exc.sqlite_errorcode = sqlite_code
            raise exc

    def connect(path, timeout, *, readonly):
        db = open_checked(path, timeout, readonly=readonly)
        return db if readonly else FailingCommit(db)

    def write(stream, data, *_args, **_kwargs):
        output.append((stream, json.loads(data)))
        assert len(output) == 1
        return SimpleNamespace(ok=True)

    with closing(writer.db):
        assert writer.append(directed(epoch, [1]), "directed", 1, 1)
        waiter = waiter_for(spec, epoch)
        monkeypatch.setattr(waiter, "_ack", lambda _: {1: "verified"})
        monkeypatch.setattr(coord, "_open_checked", connect)
        monkeypatch.setattr(tether, "bounded_raw_write", write)
        with pytest.raises(log.OutputFailure, match="wake not durably consumed") as exc:
            waiter.run()
        assert exc.value.__cause__.code == error
        assert output[0][0] == "stdout"
        assert output[0][1]["records"][0]["message_ids"] == [1]
        assert log.read_cursor(writer.db).waiter_gen == 0
        assert (waiter.sdir / "emit_intent.json").is_file()


@pytest.mark.skipif(os.name != "nt", reason="Windows sharing retry")
def test_rotation_sharing_waits_are_outside_sqlite_fence(spec, monkeypatch):
    epoch, _, writer = make_writer(spec)
    with closing(writer.db):
        # Oversized relative to this tiny test threshold, but valid managed records.
        line = directed(epoch, list(range(1, 65)))
        writer.max_bytes = len(line) + 1
        assert writer.append(line, "directed", 64, 64)
        source = log.log_state(writer.db)[log.CURRENT]
        pauses = []

        def sharing_denied(src, dest):
            assert writer.db.in_transaction and src == writer.paths[log.CURRENT]
            assert dest == writer.paths[log.ROTATED]
            raise PermissionError(errno.EACCES, "sharing denied")

        def pause(seconds):
            assert not writer.db.in_transaction
            assert log.rotation_intent(writer.db)[1] == source
            pauses.append(seconds)

        with monkeypatch.context() as patch:
            patch.setattr(log.os, "replace", sharing_denied)
            patch.setattr(log.time, "sleep", pause)
            assert not writer.append(directed(epoch, [65]), "directed", 65, 65)
        assert pauses == [0.025, 0.05, 0.10, 0.20, 0.40]
        assert log.rotation_intent(writer.db) is None
        assert writer.stream_position("directed") == (64, 64)
        assert io.load(writer.paths[log.CURRENT]) == line


def test_maximal_line_and_output_packing():
    seat, epoch = "a" * 41, "b" * 32
    ids = list(range(2**63 - 64, 2**63))
    row = log.record(
        epoch,
        seat,
        "directed",
        seat,
        ids,
        {str(i): 2.2250738585072014e-308 for i in ids},
        2.2250738585072014e-308,
    )
    line = log.encode_line(row)
    status = {i: "uncertain" if i % 2 else "verified" for i in ids}
    assert len(line) <= 16384
    assert log.parse_line(line, epoch, seat, None) == row
    assert not log.valid_stamp(10**1000)
    end, payload, _ = log.pack([(len(line), row)], status, seat, epoch)
    assert end == len(line) and len(payload) <= 21444
    end, payload, _ = log.pack([(i * len(line), row) for i in range(1, 8)], status, seat, epoch)
    assert 1 < end // len(line) < 7 and len(payload) <= 65536


def test_rotation_backpressure_and_snapshot_mismatch(spec, monkeypatch):
    epoch, _, writer = make_writer(spec)
    with closing(writer.db):
        batches = [directed(epoch, list(range(i, i + 64))) for i in (1, 65, 129, 193)]
        writer.max_bytes = max(map(len, batches))
        for i, line in enumerate(batches[:3], start=1):
            assert writer.append(line, "directed", i * 64, i * 64)
        assert not writer.append(batches[3], "directed", 256, 256)
        assert log.rotation_intent(writer.db) is None
        assert io.load(writer.paths[log.ROTATED]) == batches[0]
        assert io.load(writer.paths[log.CURRENT]) == batches[1] + batches[2]
        assert writer.stream_position("directed") == (192, 192)
        assert log.read_cursor(writer.db).file_ino == 0

        def fail_match(*args):
            mismatches.append(args[0])
            raise log.SnapshotMismatch

        mismatches = []
        monkeypatch.setattr(log, "read_extent", fail_match)
        with pytest.raises(ManagedError, match="watcher_snapshot_inconsistent") as caught:
            waiter_for(spec, epoch).run()
        assert caught.value.exit_code == 1 and mismatches == [writer.paths[log.ROTATED]] * 3
