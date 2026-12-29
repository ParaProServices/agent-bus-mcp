# SPDX-License-Identifier: Apache-2.0
"""Coordinator identities, advisory fences, and durable output custody."""

import errno
import os
import subprocess
import sys
import threading
import time
from contextlib import closing, contextmanager
from types import SimpleNamespace

import pytest
from _v030_fixtures import initialized

from agent_bus_mcp import _coordinator as coord
from agent_bus_mcp import _private_io as io
from agent_bus_mcp._errors import Exit, ManagedError

SEAT = "seat-a"
NONCE = "a" * 32
TOKEN = "b" * 32


def open_seat(spec):
    root = spec.root
    epoch = io.read(root / "profile.json")["bus_epoch"]
    coord.ensure_coordinator_first_admission(root, epoch, lock_deadline=time.perf_counter() + 1)
    sdir = io.private(coord.seat_dir(root, epoch, SEAT))
    db = sdir / "coordinator.sqlite3"
    with (
        io.lease(coord.barrier_lock_path(root)),
        io.lease(sdir / ".writer.lock"),
        io.lease(sdir / ".waiter.lock"),
        closing(coord.open_coordinator_rw(db, busy_timeout_ms=150)) as c,
    ):
        c.execute("BEGIN IMMEDIATE")
        coord.init_coordinator_schema(
            c,
            state_root=root,
            bus_epoch=epoch,
            seat=SEAT,
            bus_db_id=coord.bus_db_identity(root),
        )
        coord.ensure_first_arm_rows(c, now=time.time())
        c.commit()
    return epoch, sdir, db


def emit(epoch, attempt="c" * 32):
    return dict(
        v=1,
        attempt_id=attempt,
        bus_epoch=epoch,
        seat=SEAT,
        pre_waiter_gen=0,
        proposed_waiter_gen=1,
        end_offset=16,
        payload_sha256=io.sha(b"payload"),
        file_role="current_log",
        file_dev=1,
        file_ino=2,
        file_sha256=io.sha(b"file"),
        byte_range=[0, 16],
        message_ids=[1],
        emitted_at=1.0,
    )


def test_coordinator_identity_lock_errors_and_multiseat_barrier(spec):
    initialized(spec)
    root = spec.root
    epoch = io.read(root / "profile.json")["bus_epoch"]
    started = time.perf_counter()
    with (
        io.lease(root / ".generation.lock"),
        pytest.raises(ManagedError, match="epoch_barrier_busy") as caught,
    ):
        coord.ensure_coordinator_first_admission(root, epoch, lock_deadline=started + 0.15)
    assert caught.value.exit_code == Exit.CONFLICT
    assert not coord.coordinator_root(root).exists()
    epoch, _, db = open_seat(spec)
    with closing(coord.open_coordinator_ro(db)) as c:
        assert c.execute("PRAGMA journal_mode").fetchone() == ("delete",)
        assert c.execute("PRAGMA query_only").fetchone() == (1,)
        meta = dict(c.execute("SELECT key,value FROM coordinator_meta"))
    identity = coord.bus_db_identity(root)
    assert meta["bus_db_id"] == identity
    coord.verify_coordinator_meta(
        meta, state_root=root, bus_epoch=epoch, seat=SEAT, bus_db_id=identity
    )
    with pytest.raises(ManagedError, match="coordinator_identity_mismatch") as caught:
        coord.verify_coordinator_meta(
            meta, state_root=root, bus_epoch=epoch, seat=SEAT, bus_db_id=identity + "1"
        )
    assert caught.value.exit_code == Exit.REFUSED


def test_lock_retry_and_io_failure(spec, monkeypatch):
    root = io.private(spec.root)
    path = root / ".service_runtime.lock"
    lock = io.lease(path)
    thread = threading.Thread(target=lambda: (time.sleep(0.08), lock.close()))
    thread.start()
    try:
        assert io.busy(path)
        with io.lease_retry(path, deadline=time.perf_counter() + 2, create_file=False):
            assert io.busy(path)
    finally:
        thread.join(timeout=5)

    def fail(*args, **kwargs):
        raise OSError(errno.EIO, "disk error")

    monkeypatch.setattr(io, "stream", fail)
    with pytest.raises(ManagedError) as caught:
        io.busy(path)
    assert caught.value.exit_code == Exit.OPERATION


@pytest.mark.skipif(os.name != "nt", reason="Windows sharing violation")
def test_lock_open_sharing_violation_is_retryable(spec, monkeypatch):
    import ctypes

    path = io.private(spec.root) / ".service_runtime.lock"
    io.create(path)
    open_stream = io.stream
    attempts = []

    def contended(*args, **kwargs):
        attempts.append(args)
        if len(attempts) < 3:
            raise ctypes.WinError(32)
        return open_stream(*args, **kwargs)

    monkeypatch.setattr(io, "stream", contended)
    assert io.busy(path)
    with io.lease_retry(path, deadline=time.perf_counter() + 1, create_file=False):
        assert len(attempts) == 3


def test_checked_open_tolerates_rollback_journal_deletion(spec, monkeypatch):
    initialized(spec)
    _, _, db = open_seat(spec)
    rollback = db.with_name(db.name + "-journal")
    io.create(rollback)
    open_shared = io.stream_shared_ro

    def disappearing(path, **kwargs):
        if path == rollback:
            io.remove(rollback)
        return open_shared(path, **kwargs)

    monkeypatch.setattr(io, "stream_shared_ro", disappearing)
    with closing(coord.open_coordinator_ro(db)) as conn:
        assert conn.execute("PRAGMA integrity_check").fetchone() == ("ok",)
    assert not rollback.exists()


@pytest.mark.parametrize("look", [1, 2])
@pytest.mark.parametrize("name,links,gone", [
    ("coordinator.sqlite3-journal", 0, True),
    ("coordinator.sqlite3-journal", 2, False),
    ("coordinator.sqlite3", 0, False),
])
def test_only_a_rollback_journal_may_have_no_links_left(tmp_path, monkeypatch, name, links, gone, look):
    """Linux can still show a file with 0 links for a moment while SQLite deletes it."""
    path = io.private(tmp_path / "private") / name
    io.create(path)
    real, looks = type(path).lstat, []

    def lstat(self):
        info = real(self)
        if self != path:
            return info
        looks.append(self)
        if len(looks) < look:
            return info
        fields = {key: getattr(info, key) for key in dir(info) if key.startswith("st_")}
        return SimpleNamespace(**fields | {"st_nlink": links})

    pinned = io.pinned

    @contextmanager
    def from_here(parent):
        with pinned(parent) as fd:
            monkeypatch.setattr(type(path), "lstat", lstat)
            yield fd

    monkeypatch.setattr(io, "safe", lambda path: None)
    monkeypatch.setattr(io, "pinned", from_here)
    with pytest.raises(FileNotFoundError if gone else ManagedError):
        io.stream_shared_ro(path, sqlite_journal=name.endswith("-journal"))
    assert len(looks) == look


def test_a_new_rollback_journal_during_the_check_is_no_fault(spec, monkeypatch):
    initialized(spec)
    _, _, db = open_seat(spec)
    rollback = db.with_name(db.name + "-journal")
    io.create(rollback)
    same = os.path.samestat
    monkeypatch.setattr(
        os.path, "samestat", lambda a, b: same(a, b) and not same(b, rollback.lstat())
    )
    with pytest.raises(FileNotFoundError):
        io.stream_shared_ro(rollback, sqlite_journal=True)
    with closing(coord.open_coordinator_ro(db)) as conn:
        assert conn.execute("PRAGMA integrity_check").fetchone() == ("ok",)


@pytest.mark.parametrize("revision", [None, -1, "-1", "1.0", " 1", "١", "9" * 5000])
def test_coordinator_rejects_invalid_state_revision(tmp_path, revision):
    meta = dict(schema_version=coord.COORDINATOR_SCHEMA_VERSION, epoch_state="active",
                bus_epoch="epoch", seat=SEAT, state_root=str(tmp_path), bus_db_id="1:2")
    if revision is not None:
        meta["state_rev"] = revision
    with pytest.raises(ManagedError, match="coordinator_corrupt"):
        coord.verify_coordinator_meta(
            meta, state_root=tmp_path, bus_epoch="epoch", seat=SEAT, bus_db_id="1:2"
        )


def create_hot_journal(db):
    with closing(coord.open_coordinator_rw(db, busy_timeout_ms=150)) as c:
        c.execute("CREATE TABLE spill (x BLOB)")
        c.executemany("INSERT INTO spill VALUES(zeroblob(4096))", [()] * 70)
    worker = """
import os, sqlite3, sys
db = sqlite3.connect(sys.argv[1], isolation_level=None)
db.execute("PRAGMA cache_size=5")
db.execute("PRAGMA synchronous=FULL")
db.execute("BEGIN IMMEDIATE")
db.execute("UPDATE spill SET x=randomblob(4096)")
os._exit(23)
"""
    assert (
        subprocess.run([sys.executable, "-c", worker, str(db)], timeout=15, check=False).returncode
        == 23
    )
    return db.with_name(db.name + "-journal")


def test_readonly_hot_journal_and_foreign_sidecar(spec):
    initialized(spec)
    _, _, db = open_seat(spec)
    journal = create_hot_journal(db)
    before = journal.read_bytes()
    assert before[:8] == bytes.fromhex("d9d505f920a163d7")
    with pytest.raises(ManagedError, match="coordinator_hot_journal") as caught:
        coord.open_coordinator_ro(db)
    assert caught.value.exit_code == Exit.UNKNOWN
    assert journal.read_bytes() == before
    with closing(coord.open_coordinator_rw(db, busy_timeout_ms=150)) as c:
        assert c.execute("SELECT count(*) FROM spill WHERE x=zeroblob(4096)").fetchone() == (70,)
    assert not journal.exists()
    sidecar = db.with_name(db.name + "-wal")
    io.create(sidecar, b"evidence")
    for opener in (coord.open_coordinator_ro, coord.open_coordinator_rw):
        with pytest.raises(ManagedError, match="foreign_wal") as caught:
            opener(db, busy_timeout_ms=150)
        assert caught.value.exit_code == Exit.REFUSED
    assert io.load(sidecar) == b"evidence"
    io.remove(sidecar)
    io.replace(db, b"corrupt database")
    with pytest.raises(ManagedError, match="coordinator_corrupt") as caught:
        coord.open_coordinator_ro(db)
    assert caught.value.exit_code == Exit.REFUSED


def test_clear_result_checks_nonce_and_budget(spec, monkeypatch):
    initialized(spec)
    epoch, sdir, db = open_seat(spec)

    def lease_row(nonce):
        with closing(coord.open_coordinator_rw(db, busy_timeout_ms=150)) as c:
            c.execute(
                "UPDATE writer_lease SET writer_gen=7,session_nonce=?,active_token=?,worker_pid=42,"
                "worker_birth='123',lease_state='active'",
                (nonce, TOKEN),
            )

    def clear(ack, *, nonce=NONCE, birth=123):
        return coord.cleanup_post_exit(
            spec.root,
            epoch,
            SEAT,
            time.perf_counter() + 0.75,
            ack_frame=ack,
            session_nonce=nonce,
            direct_pid=42,
            direct_birth=birth,
        )

    def clean(ack, **kw):
        # The clear has 0.2 s. A busy machine can exceed it, and "uncertain" is then correct.
        for _ in range(20):
            # An attempt that ran out of time still works in its own thread.
            for thread in threading.enumerate():
                if thread.name.endswith(" (clear)"):
                    thread.join(10)
                    assert not thread.is_alive()
            lease_row(NONCE)
            result = clear(ack, **kw)
            if result.status == "clean":
                break
        return result

    lease_row(NONCE)
    assert clear(None, birth=None) == coord.ClearResult("uncertain", None)
    with io.lease(sdir / ".writer.lock"):
        assert clear(None) == coord.ClearResult("uncertain", None)
        result = clean({"writer_gen": 7, "active_token": TOKEN}, nonce="d" * 32)
        assert result.status == "clean" and result.completed_at_perf is not None
    assert clean(None).status == "clean"
    with closing(coord.open_coordinator_ro(db)) as c:
        assert c.execute("SELECT active_token,writer_gen FROM writer_lease").fetchone() == (None, 7)
    assert clean({"writer_gen": 7, "active_token": TOKEN}).status == "clean"
    gate = threading.Event()
    monkeypatch.setattr(coord, "_clear_writer", lambda *args: gate.wait(5))
    try:
        assert clear(None) == coord.ClearResult("uncertain", None)
    finally:
        gate.set()


def test_emit_replay_preserves_occurrences_and_rejects_complete_damage(spec):
    sdir = io.private(spec.root)
    epoch = "d" * 32
    claim = emit(epoch)
    intent = sdir / "emit_intent.json"
    ledger = sdir / "unresolved_emits.jsonl"
    io.create(ledger, b'{"torn":')

    def classify():
        return coord.classify_prior_emit_intent(
            sdir, 0, expected_bus_epoch=epoch, expected_seat=SEAT
        )

    io.persist(intent, claim)
    assert classify()
    first = io.load(ledger)
    io.persist(intent, claim)
    assert classify()
    assert io.load(ledger) == first
    io.persist(intent, emit(epoch, "e" * 32))
    assert classify()
    rows = coord.read_unresolved_emits_history(sdir, epoch=epoch, seat=SEAT)
    assert len(rows) == 2 and len(rows[0]) == len(rows[1]) == 17
    assert rows[0]["intent_id"] != rows[1]["intent_id"]
    io.replace(ledger, io.load(ledger) + b"\n")
    with pytest.raises(ManagedError, match="corrupt_coordinator_seat_state") as caught:
        coord.read_unresolved_emits_history(sdir, epoch=epoch, seat=SEAT)
    assert caught.value.exit_code == Exit.REFUSED


def test_noclubber_repairs_both_crash_windows(spec):
    folder = io.private(spec.root)
    path = folder / "artifact"
    stage = folder / "artifact.tmp.op"
    io.create(stage, b"partial")
    assert coord.atomic_noclubber_publish(path, b"complete", "op") == io.sha(b"complete")
    assert not stage.exists()
    os.link(path, stage)
    assert path.stat().st_nlink == 2
    assert coord.atomic_noclubber_publish(path, b"complete", "op") == io.sha(b"complete")
    assert path.stat().st_nlink == 1
    with pytest.raises(ManagedError, match="archive_destination_conflict"):
        coord.atomic_noclubber_publish(path, b"different", "op")
    assert io.load(path) == b"complete"


@pytest.mark.skipif(sys.platform != "win32", reason="platform=Windows file sharing")
def test_windows_share_seven_and_sharing_retry(spec, monkeypatch):
    root = io.private(spec.root)
    current = root / "current"
    other = root / "other"
    io.create(current, b"before")
    io.create(other, b"after")
    with io.stream_shared_ro(other) as reader:
        io.move(other, current, overwrite=True)
        assert reader.read() == b"after"
    assert io.load(current) == b"after"
    attempts = []
    original = os.replace

    def replace(source, target):
        attempts.append(source)
        if len(attempts) == 1:
            raise PermissionError(errno.EACCES, "sharing violation")
        return original(source, target)

    io.create(other, b"retry")
    monkeypatch.setattr(os, "replace", replace)
    io.move(other, current, overwrite=True)
    assert len(attempts) == 2 and io.load(current) == b"retry"
