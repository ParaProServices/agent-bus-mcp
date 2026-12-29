# SPDX-License-Identifier: Apache-2.0
"""Canonical DELETE-mode SQLite coordinator, lock ordering, identity cursors & atomic custody."""

from __future__ import annotations

import math
import os
import re
import secrets
import sqlite3
import stat
import threading
import time
from contextlib import closing, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from . import _private_io as io
from . import _schema as schema
from ._errors import Exit, ManagedError, check
from .auth_client import BusAuthConfigError

COORDINATOR_SCHEMA_VERSION = "1"
CONSUMER_ID = "managed-waiter"
SEAT_GRAMMAR_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,40}$")
_HEX32_RE = re.compile(r"^[0-9a-f]{32}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_HEAD_BYTES = 4096
_UNBOUND = {"coordinator_identity_mismatch", "coordinator_corrupt", "epoch_quarantined"}

DDL_STATEMENTS: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS coordinator_meta (
        key   TEXT PRIMARY KEY,
        value TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS writer_lease (
        singleton          INTEGER PRIMARY KEY CHECK (singleton = 1),
        writer_gen         INTEGER NOT NULL DEFAULT 0,
        active_token       TEXT,
        session_nonce      TEXT,
        owner_pid          INTEGER,
        owner_birth        TEXT,
        worker_pid         INTEGER,
        worker_birth       TEXT,
        role               TEXT,
        key_id             TEXT,
        authorized_machine TEXT,
        interval_s         INTEGER,
        executable         TEXT,
        version            TEXT,
        installed_sha256   TEXT,
        lease_state        TEXT NOT NULL DEFAULT 'idle',
        updated_at         REAL NOT NULL DEFAULT 0.0
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS stream_cursors (
        stream_key      TEXT PRIMARY KEY,
        scan_watermark  INTEGER NOT NULL DEFAULT 0,
        last_emitted_id INTEGER NOT NULL DEFAULT 0,
        updated_at      REAL NOT NULL DEFAULT 0.0
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS log_state (
        log_role       TEXT PRIMARY KEY CHECK (log_role IN ('current_log', 'rotated_1')),
        file_dev       INTEGER NOT NULL DEFAULT 0,
        file_ino       INTEGER NOT NULL DEFAULT 0,
        committed_size INTEGER NOT NULL DEFAULT 0,
        head_len       INTEGER NOT NULL DEFAULT 0,
        head_sha256    TEXT NOT NULL DEFAULT ''
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS rotation_intent (
        singleton          INTEGER PRIMARY KEY CHECK (singleton = 1),
        state              TEXT NOT NULL DEFAULT 'none' CHECK (state IN ('none', 'renaming')),
        op_id              TEXT NOT NULL DEFAULT '',
        src_dev            INTEGER NOT NULL DEFAULT 0,
        src_ino            INTEGER NOT NULL DEFAULT 0,
        src_committed_size INTEGER NOT NULL DEFAULT 0,
        src_head_len       INTEGER NOT NULL DEFAULT 0,
        src_head_sha256    TEXT NOT NULL DEFAULT ''
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS consumer_cursors (
        consumer_id     TEXT PRIMARY KEY,
        file_dev        INTEGER NOT NULL DEFAULT 0,
        file_ino        INTEGER NOT NULL DEFAULT 0,
        byte_offset     INTEGER NOT NULL DEFAULT 0,
        head_len        INTEGER NOT NULL DEFAULT 0,
        head_sha256     TEXT NOT NULL DEFAULT '',
        waiter_gen      INTEGER NOT NULL DEFAULT 0,
        writer_gen_seen INTEGER NOT NULL DEFAULT 0,
        updated_at      REAL NOT NULL DEFAULT 0.0
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS cycle_log (
        cycle_seq        INTEGER PRIMARY KEY AUTOINCREMENT,
        writer_gen       INTEGER NOT NULL,
        outcome          TEXT NOT NULL,
        finished_at_mono REAL NOT NULL,
        finished_at_wall REAL NOT NULL
    )
    """,
)


@dataclass(frozen=True)
class FileIdentity:
    file_dev: int
    file_ino: int
    committed_size: int
    head_len: int
    head_sha256: str


def epoch16(bus_epoch: str) -> str:
    check(bool(_HEX32_RE.fullmatch(bus_epoch)), "invalid_bus_epoch")
    return io.sha(bus_epoch.encode("ascii"))[:16]


def validate_wake_seat(seat: str) -> str:
    if not isinstance(seat, str) or not SEAT_GRAMMAR_RE.fullmatch(seat):
        raise ManagedError("wake_seat_grammar_unsupported", Exit.REFUSED)
    return seat


def coordinator_root(state_root: Path) -> Path:
    return io.safe(state_root / "coordinator")


def barrier_lock_path(state_root: Path) -> Path:
    return coordinator_root(state_root) / ".epoch_barrier.lock"


def seat_dir(state_root: Path, bus_epoch: str, seat: str) -> Path:
    validate_wake_seat(seat)
    return coordinator_root(state_root) / epoch16(bus_epoch) / seat


def bus_db_identity(state_root: Path) -> str:
    """Checked-open canonical (st_dev, st_ino) identity of bus.db under pinned state_root."""
    db_path = io.safe(state_root / "bus.db")
    with io.stream(db_path) as f:
        check(schema.preflight(db_path) in schema.MANAGED_VERSIONS, "coordinator_identity_mismatch")
        st = os.fstat(f.fileno())
        check(os.path.samestat(st, io.identity(db_path)), "coordinator_identity_mismatch")
    return f"{st.st_dev}:{st.st_ino}"


def classify_sqlite_error(exc: sqlite3.Error) -> ManagedError:
    """Classify SQLite errors via exact extended codes 264/776 and primary code (code & 0xFF)."""
    ext = getattr(exc, "sqlite_errorcode", None)
    if ext is None:
        return ManagedError("coordinator_io_error", Exit.UNKNOWN)
    if ext in (264, 776):  # SQLITE_READONLY_RECOVERY, SQLITE_READONLY_ROLLBACK
        return ManagedError("coordinator_hot_journal", Exit.UNKNOWN)
    primary = ext & 0xFF
    if primary in (11, 26):  # SQLITE_CORRUPT, SQLITE_NOTADB
        return ManagedError("coordinator_corrupt", Exit.REFUSED)
    if primary in (5, 6):  # SQLITE_BUSY, SQLITE_LOCKED
        return ManagedError("coordinator_busy", Exit.UNKNOWN)
    if primary in (10, 14):  # SQLITE_IOERR, SQLITE_CANTOPEN
        return ManagedError("coordinator_io_error", Exit.UNKNOWN)
    return ManagedError("coordinator_io_error", Exit.UNKNOWN)


def _refuse_foreign_wal_sidecars(db_path: Path) -> None:
    """Refuse foreign -wal/-shm sidecars before any DELETE-mode coordinator open."""
    for suffix in ("-wal", "-shm"):
        sidecar = Path(f"{db_path}{suffix}")
        if os.path.lexists(sidecar):
            raise ManagedError("coordinator_foreign_wal_sidecar", Exit.REFUSED)


def recalculate_busy_timeout(
    conn: sqlite3.Connection, governing_deadline: float, *, step_cap_ms: int = 150
) -> int:
    """Recalculate PRAGMA busy_timeout from the remaining budget before blocking SQLite operations."""
    rem_ms = max(0, int((governing_deadline - time.perf_counter()) * 1000))
    ms = min(rem_ms, max(1, int(step_cap_ms))) if rem_ms > 0 else 0
    conn.execute(f"PRAGMA busy_timeout={ms}")
    return ms


def ensure_coordinator_capacity_before_mkdir(state_root: Path) -> None:
    """Check existing volume capacity before creating coordinator/ or any lock scaffold."""
    coord = state_root / "coordinator"
    probe_dir = coord if coord.exists() else state_root
    io.reserve(probe_dir)


def open_coordinator_rw(db_path: Path, *, busy_timeout_ms: int) -> sqlite3.Connection:
    io.safe(db_path)
    _refuse_foreign_wal_sidecars(db_path)
    if not db_path.exists():
        try:
            io.create(db_path)
        except FileExistsError:
            pass
    return _open_checked(db_path, busy_timeout_ms, readonly=False)


def open_coordinator_ro(db_path: Path, *, busy_timeout_ms: int = 500) -> sqlite3.Connection:
    return _open_checked(db_path, busy_timeout_ms, readonly=True)


def _open_checked(db_path, timeout_ms, *, readonly):
    _refuse_foreign_wal_sidecars(db_path)
    try:
        with io.pinned(db_path.parent), io.stream_shared_ro(db_path) as db_file:
            before = os.fstat(db_file.fileno())
            rollback = db_path.with_name(db_path.name + "-journal")
            if os.path.lexists(rollback):
                with suppress(FileNotFoundError), io.stream_shared_ro(rollback, sqlite_journal=True):
                    pass
            mode = "ro" if readonly else "rw"
            conn = sqlite3.connect(
                f"{db_path.as_uri()}?mode={mode}", uri=True, isolation_level=None
            )
            try:
                conn.execute(f"PRAGMA busy_timeout={max(0, int(timeout_ms))}")
                if readonly:
                    conn.execute("PRAGMA query_only=ON")
                    # Force the first schema read to surface SQLite's extended error here.
                    conn.execute("SELECT count(*) FROM sqlite_master").fetchone()
                else:
                    check(conn.execute("PRAGMA journal_mode=DELETE").fetchone() == ("delete",))
                    conn.execute("PRAGMA synchronous=FULL")
                    conn.execute("PRAGMA foreign_keys=ON")
                check(
                    os.path.samestat(before, io.identity(db_path)), "coordinator_identity_mismatch"
                )
            except BaseException:
                conn.close()
                raise
            return conn
    except (PermissionError, BusAuthConfigError) as exc:
        raise ManagedError("coordinator_inaccessible", Exit.REFUSED) from exc
    except sqlite3.Error as exc:
        raise classify_sqlite_error(exc) from exc


def ensure_ddl(conn: sqlite3.Connection) -> None:
    for stmt in DDL_STATEMENTS:
        conn.execute(stmt)


def init_coordinator_schema(
    conn: sqlite3.Connection,
    *,
    state_root: Path,
    bus_epoch: str,
    seat: str,
    bus_db_id: str,
) -> None:
    """Initialize schema & seed singleton rows inside caller's BEGIN IMMEDIATE transaction."""
    ensure_ddl(conn)
    meta = dict(conn.execute("SELECT key, value FROM coordinator_meta"))
    if not meta:
        rows = {
            "schema_version": COORDINATOR_SCHEMA_VERSION,
            "bus_epoch": bus_epoch,
            "seat": seat,
            "state_root": str(io.safe(state_root)),
            "bus_db_id": bus_db_id,
            "epoch_state": "active",
            "state_rev": "0",
        }
        conn.executemany("INSERT INTO coordinator_meta(key, value) VALUES(?, ?)", rows.items())
        conn.execute(
            "INSERT OR IGNORE INTO writer_lease(singleton, writer_gen, lease_state, updated_at) VALUES(1, 0, 'idle', 0.0)"
        )
        conn.execute("INSERT OR IGNORE INTO log_state(log_role) VALUES('current_log')")
        conn.execute("INSERT OR IGNORE INTO log_state(log_role) VALUES('rotated_1')")
        conn.execute(
            "INSERT OR IGNORE INTO rotation_intent(singleton, state, op_id) VALUES(1, 'none', '')"
        )
    else:
        verify_coordinator_meta(
            meta, state_root=state_root, bus_epoch=bus_epoch, seat=seat, bus_db_id=bus_db_id
        )


def verify_coordinator_meta(
    meta: dict[str, str],
    *,
    state_root: Path,
    bus_epoch: str,
    seat: str,
    bus_db_id: str,
    allow_device_drift: bool = False,
) -> None:
    if meta.get("schema_version") != COORDINATOR_SCHEMA_VERSION:
        raise ManagedError("coordinator_corrupt", Exit.REFUSED)
    if meta.get("epoch_state") == "quarantined":
        raise ManagedError("epoch_quarantined", Exit.REFUSED)
    revision = meta.get("state_rev")
    try:
        valid_revision = (
            isinstance(revision, str)
            and revision.isascii()
            and revision.isdecimal()
            and int(revision) >= 0
        )
    except ValueError:
        valid_revision = False
    if not valid_revision:
        raise ManagedError("coordinator_corrupt", Exit.REFUSED)
    if (
        meta.get("bus_epoch") != bus_epoch
        or meta.get("seat") != seat
        or meta.get("state_root") != str(io.safe(state_root))
    ):
        raise ManagedError("coordinator_identity_mismatch", Exit.REFUSED)
    recorded = meta.get("bus_db_id", "")
    if (
        meta.get("epoch_state") != "active"
        or not re.fullmatch(r"[0-9]+:[1-9][0-9]*", recorded)
        or not allow_device_drift
        and recorded != bus_db_id
    ):
        raise ManagedError("coordinator_identity_mismatch", Exit.REFUSED)


def bump_state_rev(conn: sqlite3.Connection) -> int:
    row = conn.execute("SELECT value FROM coordinator_meta WHERE key='state_rev'").fetchone()
    rev = (int(row[0]) if row else 0) + 1
    conn.execute(
        "INSERT INTO coordinator_meta(key, value) VALUES('state_rev', ?) "
        "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
        (str(rev),),
    )
    return rev


def rebind_bus_db(
    state_root: Path, bus_epoch: str, seats: list[Path], prior: str
) -> list[str]:
    """Move seats bound to ``prior`` to the bus.db that replaced it; return those refused.

    The caller holds the barrier and every seat lock. Repeating the call after an
    interruption is safe: a seat which already names the current file is left alone.
    """
    current = bus_db_identity(state_root)
    refused = []
    for sdir in seats:
        db_path = sdir / "coordinator.sqlite3"
        if not db_path.exists() or db_path.stat().st_size == 0:
            continue
        try:
            with closing(open_coordinator_rw(db_path, busy_timeout_ms=150)) as conn:
                conn.execute("BEGIN IMMEDIATE")
                if not conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE name='coordinator_meta'"
                ).fetchone():
                    continue
                meta = dict(conn.execute("SELECT key, value FROM coordinator_meta"))
                if not meta:
                    continue
                moved = meta.get("bus_db_id") == current
                verify_coordinator_meta(
                    meta,
                    state_root=state_root,
                    bus_epoch=bus_epoch,
                    seat=sdir.name,
                    bus_db_id=current if moved else prior,
                )
                if not moved:
                    conn.execute(
                        "UPDATE coordinator_meta SET value=? WHERE key='bus_db_id'", (current,)
                    )
                    bump_state_rev(conn)
                    conn.commit()
        except sqlite3.Error as exc:
            error = classify_sqlite_error(exc)
            if error.code != "coordinator_corrupt":
                raise error from exc
            refused.append(sdir.name)
        except ManagedError as exc:
            # These records were unusable before the swap and stay refused, unchanged.
            if exc.code not in _UNBOUND:
                raise
            refused.append(sdir.name)
    return refused


def ensure_first_arm_rows(conn: sqlite3.Connection, *, now: float) -> None:
    """Atomically initialize first_arm_committed and sentinel consumer_cursors ONCE on first arm."""
    row = conn.execute(
        "SELECT value FROM coordinator_meta WHERE key='first_arm_committed'"
    ).fetchone()
    if row is not None and row[0] == "1":
        return
    conn.execute(
        "INSERT INTO coordinator_meta(key, value) VALUES('first_arm_committed', '1') "
        "ON CONFLICT(key) DO UPDATE SET value='1'"
    )
    conn.execute(
        """
        INSERT OR IGNORE INTO consumer_cursors(
            consumer_id, file_dev, file_ino, byte_offset, head_len, head_sha256,
            waiter_gen, writer_gen_seen, updated_at
        ) VALUES(?, 0, 0, 0, 0, '', 0, 0, ?)
        """,
        (CONSUMER_ID, now),
    )


def ensure_coordinator_first_admission(
    state_root: Path,
    bus_epoch: str,
    *,
    lock_deadline: float,
) -> None:
    """Common first-admission fence under .generation.lock creating coordinator/ & .epoch_barrier.lock."""
    barrier = barrier_lock_path(state_root)
    if barrier.exists():
        return
    gen_lock = state_root / ".generation.lock"
    try:
        lock_file = io.lease_retry(gen_lock, deadline=lock_deadline, create_file=True)
    except ManagedError as exc:
        if exc.exit_code == Exit.CONFLICT:
            raise ManagedError("epoch_barrier_busy", Exit.CONFLICT) from exc
        raise
    try:
        if (state_root / "journal" / "maintenance.json").exists():
            raise ManagedError("maintenance_active", Exit.REFUSED)
        live_profile = io.read(state_root / "profile.json")
        if live_profile.get("bus_epoch") != bus_epoch:
            raise ManagedError("epoch_mismatch", Exit.REFUSED)
        ensure_coordinator_capacity_before_mkdir(state_root)
        coord = io.private(coordinator_root(state_root))
        try:
            io.create(coord / ".epoch_barrier.lock")
        except FileExistsError:
            pass
    finally:
        lock_file.close()


# ---------------------------------------------------------------------------
# Sentinel-first identity predicates and three-way dead-writer resolution
# ---------------------------------------------------------------------------


def physical_file_matches_witness(path: Path, expected: FileIdentity, *, allow_drift=False) -> bool:
    """Verify complete physical file witness: (dev, ino, head_len, head_sha256, size>=committed, LF)."""
    if (
        not path.exists()
        or not expected.file_ino
        or not 0 <= expected.head_len <= min(_HEAD_BYTES, expected.committed_size)
    ):
        return False
    try:
        with io.stream_shared_ro(path) as f:
            st = os.fstat(f.fileno())
            if not allow_drift and (st.st_dev, st.st_ino) != (expected.file_dev, expected.file_ino):
                return False
            if st.st_size < expected.committed_size:
                return False
            head = f.read(expected.head_len)
            if len(head) != expected.head_len or io.sha(head) != expected.head_sha256:
                return False
            if expected.committed_size > 0:
                f.seek(expected.committed_size - 1)
                if f.read(1) != b"\n":
                    return False
            return True
    except (OSError, ManagedError):
        return False


def resolve_dead_writer_renaming(
    sdir: Path,
    seat: str,
    current_log: FileIdentity,
    rotated_1: FileIdentity,
    intent_src: FileIdentity,
    *,
    allow_drift=False,
) -> tuple[str, FileIdentity, FileIdentity]:
    """3-way read-only resolution for rotation_intent=='renaming' with confirmed-dead writer."""
    cur_path = sdir / f"buswatch-{seat}.log"
    rot_path = sdir / f"buswatch-{seat}.log.1"
    current = physical_file_matches_witness(cur_path, intent_src, allow_drift=allow_drift)
    rotated = physical_file_matches_witness(rot_path, intent_src, allow_drift=allow_drift)
    if current and not rotated:
        return "pre_r2", current_log, rotated_1
    if rotated and not current:
        empty = FileIdentity(0, 0, 0, 0, "")
        return "post_r2", empty, intent_src
    raise ManagedError("wake_log_corrupt", Exit.OPERATION)


# ---------------------------------------------------------------------------
# Stage-then-hardlink no-clobber publisher with st_nlink==2 recovery
# ---------------------------------------------------------------------------


def repair_same_op_alias(dest: Path, op_id: str) -> bool:
    """Recover a staged link or pre-link orphan under the caller's operation lock."""
    check(isinstance(op_id, str) and re.fullmatch(r"[a-zA-Z0-9_-]{1,128}", op_id))
    tmp = dest.with_name(f"{dest.name}.tmp.{op_id}")
    with io.pinned(dest.parent):
        if not os.path.lexists(tmp):
            return False
        staged = tmp.lstat()
        check(stat.S_ISREG(staged.st_mode), "unsafe archive temporary")
        if os.path.lexists(dest) and os.path.samestat(staged, dest.lstat()):
            check(staged.st_nlink == 2, "unsafe archive alias")
            io._check_mode(staged, False)
        else:
            io.identity(tmp)
        tmp.unlink()
        io.sync_directory(dest.parent)
        return True


def atomic_noclubber_publish(dest: Path, data: bytes, op_id: str | None = None) -> str:
    """Publish a durable private file without overwriting a different destination."""
    io.safe(dest)
    token = op_id or secrets.token_hex(16)
    repair_same_op_alias(dest, token)
    expected = io.sha(data)
    if os.path.lexists(dest):
        if io.digest(dest) != expected:
            raise ManagedError("archive_destination_conflict", Exit.OPERATION)
        io.sync_directory(dest.parent)
        return expected
    tmp = dest.with_name(f"{dest.name}.tmp.{token}")
    io.create(tmp, data)
    try:
        with io.pinned(dest.parent):
            try:
                os.link(tmp, dest)
            except FileExistsError:
                pass
            io.sync_directory(dest.parent)
            tmp.unlink()
            io.sync_directory(dest.parent)
    except OSError as exc:
        raise ManagedError("coordinator_archive_retry_required", Exit.OPERATION) from exc
    if io.digest(dest) != expected:
        raise ManagedError("archive_destination_conflict", Exit.OPERATION)
    return expected


_INTENT_ID_FIELDS = (
    "bus_epoch",
    "seat",
    "attempt_id",
    "proposed_waiter_gen",
    "end_offset",
    "payload_sha256",
)
_EMIT_FIELDS = frozenset(_INTENT_ID_FIELDS) | {
    "v",
    "pre_waiter_gen",
    "file_role",
    "file_dev",
    "file_ino",
    "file_sha256",
    "byte_range",
    "message_ids",
    "emitted_at",
}


def compute_intent_id(intent):
    return io.sha(io.canonical({key: intent[key] for key in _INTENT_ID_FIELDS}))


def _validate_emit(row, *, history, epoch, seat):
    keys = _EMIT_FIELDS | {"intent_id", "classified_at"} if history else _EMIT_FIELDS
    ints = ("v", "pre_waiter_gen", "proposed_waiter_gen", "end_offset", "file_dev", "file_ino")
    stamps = ("emitted_at", "classified_at") if history else ("emitted_at",)
    patterns = {
        "attempt_id": _HEX32_RE,
        "bus_epoch": _HEX32_RE,
        "seat": SEAT_GRAMMAR_RE,
        "payload_sha256": _HEX64_RE,
        "file_sha256": _HEX64_RE,
    }
    problem = "corrupt_coordinator_seat_state"
    check(isinstance(row, dict) and row.keys() == keys, problem)
    check(all(type(row[k]) is int and row[k] >= 0 for k in ints), problem)
    check(
        all(
            isinstance(row[k], str) and pattern.fullmatch(row[k]) for k, pattern in patterns.items()
        ),
        problem,
    )
    check(all(type(row[k]) in (float, int) and 0 <= row[k] < math.inf for k in stamps), problem)
    check(
        row["v"] == 1
        and row["proposed_waiter_gen"] == row["pre_waiter_gen"] + 1
        and row["file_role"] in ("current_log", "rotated_1")
        and (epoch is None or row["bus_epoch"] == epoch)
        and (seat is None or row["seat"] == seat),
        problem,
    )
    span, ids = row["byte_range"], row["message_ids"]
    check(isinstance(span, list) and len(span) == 2 and all(type(n) is int for n in span), problem)
    check(0 <= span[0] <= span[1] == row["end_offset"], problem)
    check(isinstance(ids, list) and all(type(n) is int and n > 0 for n in ids), problem)
    check(not history or row["intent_id"] == compute_intent_id(row), problem)
    return row


def read_emit_intent(sdir, *, epoch=None, seat=None):
    try:
        return _validate_emit(
            io.read(sdir / "emit_intent.json"), history=False, epoch=epoch, seat=seat
        )
    except FileNotFoundError:
        return None
    except (ValueError, RecursionError) as exc:
        raise ManagedError("corrupt_coordinator_seat_state", Exit.REFUSED) from exc


def read_unresolved_emits_history(sdir, *, epoch=None, seat=None):
    try:
        raw = io.load(sdir / "unresolved_emits.jsonl")
    except FileNotFoundError:
        return []
    prefix, _, _ = raw.rpartition(b"\n")
    if b"\n" not in raw:
        return []
    try:
        return [
            _validate_emit(io.decode(line), history=True, epoch=epoch, seat=seat)
            for line in prefix.split(b"\n")
        ]
    except (ValueError, RecursionError) as exc:
        raise ManagedError("corrupt_coordinator_seat_state", Exit.REFUSED) from exc


def classify_prior_emit_intent(sdir, current_waiter_gen, *, expected_bus_epoch, expected_seat):
    """Under the waiter fence, durably classify an occurrence before removing its intent."""
    identity = {"epoch": expected_bus_epoch, "seat": expected_seat}
    intent = read_emit_intent(sdir, **identity)
    if intent is None:
        return False
    outstanding = current_waiter_gen < intent["proposed_waiter_gen"]
    if outstanding:
        intent_id = compute_intent_id(intent)
        history = read_unresolved_emits_history(sdir, **identity)
        if not any(row["intent_id"] == intent_id for row in history):
            ledger = sdir / "unresolved_emits.jsonl"
            row = dict(intent, intent_id=intent_id, classified_at=time.time())
            try:
                with io.stream(ledger, "r+b") as f:
                    end = f.read().rfind(b"\n") + 1
                    f.seek(end)
                    f.truncate()
                    f.write(io.canonical(row))
                    f.flush()
                    os.fsync(f.fileno())
            except FileNotFoundError:
                io.create(ledger, io.canonical(row))
    io.remove(sdir / "emit_intent.json")
    return outstanding


@dataclass(frozen=True)
class ClearResult:
    status: Literal["clean", "uncertain"]
    completed_at_perf: float | None


def _writer_row(conn, root, epoch, seat):
    meta = dict(conn.execute("SELECT key, value FROM coordinator_meta"))
    verify_coordinator_meta(
        meta, state_root=root, bus_epoch=epoch, seat=seat, bus_db_id=bus_db_identity(root)
    )
    return conn.execute(
        "SELECT session_nonce, active_token, writer_gen, worker_pid, worker_birth FROM writer_lease WHERE singleton=1"
    ).fetchone()


def _hold_writer(root, sdir, cutoff):
    with io.lease_retry(barrier_lock_path(root), deadline=cutoff, create_file=False):
        return io.lease_retry(
            sdir / ".writer.lock", deadline=time.perf_counter(), create_file=False
        )


def _clear_writer(root, epoch, seat, cutoff, nonce, ack, direct_pid, direct_birth):
    sdir = seat_dir(root, epoch, seat)
    db = sdir / "coordinator.sqlite3"
    if not os.path.lexists(db):
        return
    while time.perf_counter() < cutoff:
        try:
            lock = _hold_writer(root, sdir, cutoff)
            break
        except ManagedError as exc:
            if exc.exit_code != Exit.CONFLICT:
                raise
            with closing(
                open_coordinator_ro(
                    db, busy_timeout_ms=min(150, max(0, int((cutoff - time.perf_counter()) * 1000)))
                )
            ) as conn:
                row = _writer_row(conn, root, epoch, seat)
            if (
                row is None
                or row[0] != nonce
                or row[1] is None
                or (
                    ack is not None
                    and (row[1] != ack["active_token"] or row[2] > ack["writer_gen"])
                )
            ):
                return
            if cutoff - time.perf_counter() < 0.05:
                raise
            time.sleep(0.015)
    else:
        raise TimeoutError
    with (
        lock,
        closing(
            open_coordinator_rw(
                db, busy_timeout_ms=min(150, max(0, int((cutoff - time.perf_counter()) * 1000)))
            )
        ) as conn,
    ):
        recalculate_busy_timeout(conn, cutoff)
        conn.execute("BEGIN IMMEDIATE")
        row = _writer_row(conn, root, epoch, seat)
        if row is None or row[0] != nonce or row[1] is None:
            return
        if ack is None:
            matches = row[3:] == (direct_pid, str(direct_birth))
        else:
            matches = row[1:3] == (ack["active_token"], ack["writer_gen"])
        if matches:
            conn.execute(
                "UPDATE writer_lease SET active_token=NULL, worker_pid=NULL, worker_birth=NULL, "
                "lease_state='idle', updated_at=? WHERE singleton=1",
                (time.time(),),
            )
            bump_state_rev(conn)
            if time.perf_counter() >= cutoff:
                raise TimeoutError
            recalculate_busy_timeout(conn, cutoff)
            conn.commit()


def cleanup_post_exit(
    root, epoch, seat, effective_deadline, *, ack_frame, session_nonce, direct_pid, direct_birth
):
    """Bound the compare-and-clear after certified exit and report its independent outcome."""
    uncertain = ClearResult("uncertain", None)
    start = time.perf_counter()
    if effective_deadline - start < 0.05 or (ack_frame is None and direct_birth is None):
        return uncertain
    cutoff = min(effective_deadline - 0.02, start + 0.20)
    result = uncertain

    def clear():
        nonlocal result
        try:
            _clear_writer(
                root, epoch, seat, cutoff, session_nonce, ack_frame, direct_pid, direct_birth
            )
        except (ManagedError, OSError, sqlite3.Error, ValueError, KeyError):
            return
        result = ClearResult("clean", time.perf_counter())

    thread = threading.Thread(target=clear, daemon=True)
    thread.start()
    thread.join(max(0, cutoff - time.perf_counter()))
    if result.completed_at_perf is None or result.completed_at_perf >= cutoff:
        return uncertain
    return result
