# SPDX-License-Identifier: Apache-2.0
"""Durable wake records and the writer/waiter coordinator transactions."""

import errno
import itertools
import os
import re
import secrets
import sqlite3
import time
from contextlib import closing, contextmanager, suppress
from dataclasses import astuple, dataclass
from datetime import datetime, timezone

from . import _coordinator as coord
from . import _private_io as io
from . import _tether as tether
from ._errors import Exit, ManagedError
from ._managed_http import check_abort

MAX_IDS_PER_LINE = 64
MAX_RAW_WAKE_LINE_BYTES = 16384
MAX_OUTPUT_BYTES = 65536
EMPTY = coord.FileIdentity(0, 0, 0, 0, "")
CURRENT, ROTATED = "current_log", "rotated_1"
LIVE_STATES = ("active", "blocked_sink")
TRANSIENT_PROOF = ("connect_unreachable", "overload_or_closed", "proof_unavailable")
_HEAD_BYTES = 4096
_LINE_PREFIX = re.compile(
    rb"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?Z \[pid [1-9][0-9]*\] worklist: "
)


def valid_id(value):
    return type(value) is int and 0 < value < 2**63


def valid_stamp(value):
    # Bounds reject NaN, infinity and arbitrarily large integers without float conversion.
    return type(value) in (int, float) and 0 <= value <= 10**12


def _valid_ids(ids):
    return (
        isinstance(ids, list)
        and all(map(valid_id, ids))
        and all(a < b for a, b in itertools.pairwise(ids))
    )


def valid_timestamps(stamps, ids):
    return (
        isinstance(stamps, dict)
        and stamps.keys() == {str(i) for i in ids}
        and all(map(valid_stamp, stamps.values()))
    )


def _corrupt():
    return ManagedError("wake_log_corrupt", Exit.OPERATION)


def _cursor_mismatch():
    return ManagedError("cursor_identity_mismatch", Exit.OPERATION)


def record(epoch, seat, delivery, inbox, ids, stamps, judged):
    return dict(
        v=1,
        bus_epoch=epoch,
        agent=seat,
        delivery=delivery,
        inbox=inbox,
        message_ids=ids,
        ts={str(i): stamps[str(i)] for i in ids},
        judged_clock=judged,
    )


def encode_line(row):
    stamp = datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    return f"{stamp} [pid {os.getpid()}] worklist: ".encode() + io.canonical(row)


def parse_line(line, epoch, seat, machine):
    from .exit_wake import _WORKLIST

    if (
        len(line) > MAX_RAW_WAKE_LINE_BYTES
        or not line.endswith(b"\n")
        or not _LINE_PREFIX.match(line)
    ):
        raise _corrupt()
    try:
        match = _WORKLIST.search(line.decode("utf-8"))
        if not match:
            raise _corrupt()
        row = io.decode(match[1].encode("utf-8"))
        ids = row["message_ids"]
        delivery, inbox, judged = row["delivery"], row["inbox"], row["judged_clock"]
        if (
            row.keys()
            == {"v", "bus_epoch", "agent", "delivery", "inbox", "message_ids", "ts", "judged_clock"}
            and type(row["v"]) is int
            and row["v"] == 1
            and row["bus_epoch"] == epoch
            and row["agent"] == seat
            and isinstance(inbox, str)
            and coord.SEAT_GRAMMAR_RE.fullmatch(inbox)
            and (
                (delivery == "directed" and inbox == seat and valid_stamp(judged))
                or (delivery == "broadcast" and machine and inbox == machine and judged is None)
            )
            and _valid_ids(ids)
            and 1 <= len(ids) <= MAX_IDS_PER_LINE
            and valid_timestamps(row["ts"], ids)
        ):
            return row
    except (KeyError, TypeError, ValueError, RecursionError):
        pass
    raise _corrupt()


def batches(epoch, seat, delivery, inbox, ids, stamps, judged, max_log_bytes):
    cap = min(MAX_RAW_WAKE_LINE_BYTES, max(1024, max_log_bytes // 2))
    start = 0
    while start < len(ids):
        end = min(start + MAX_IDS_PER_LINE, len(ids))
        while True:
            line = encode_line(record(epoch, seat, delivery, inbox, ids[start:end], stamps, judged))
            if len(line) <= cap:
                break
            end -= 1
            if end == start:
                raise _corrupt()
        yield ids[end - 1], line, end == len(ids)
        start = end


@contextmanager
def transaction(db, *, write=False, deadline=None, cap_ms=150):
    try:
        if deadline is not None:
            coord.recalculate_busy_timeout(db, deadline, step_cap_ms=cap_ms)
        db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
        yield
        if deadline is not None:
            coord.recalculate_busy_timeout(db, deadline, step_cap_ms=cap_ms)
        db.commit()
    except BaseException as exc:
        if db.in_transaction:
            with suppress(sqlite3.Error):
                db.rollback()
        if isinstance(exc, sqlite3.Error):
            raise coord.classify_sqlite_error(exc) from exc
        raise


def log_paths(sdir, seat):
    path = sdir / f"buswatch-{seat}.log"
    return {CURRENT: path, ROTATED: path.with_suffix(".log.1")}


def log_state(db):
    rows = {
        role: coord.FileIdentity(*fields)
        for role, *fields in db.execute(
            "SELECT log_role,file_dev,file_ino,committed_size,head_len,head_sha256 FROM log_state"
        )
    }
    if rows.keys() != {CURRENT, ROTATED}:
        raise _corrupt()
    return rows


def _set_log(db, role, identity):
    db.execute(
        "UPDATE log_state SET file_dev=?,file_ino=?,committed_size=?,head_len=?,head_sha256=? "
        "WHERE log_role=?",
        (*astuple(identity), role),
    )


def rotation_intent(db):
    row = db.execute("SELECT * FROM rotation_intent WHERE singleton=1").fetchone()
    if row is None:
        raise _corrupt()
    return None if row[1] == "none" else (row[2], coord.FileIdentity(*row[3:]))


def _set_intent(db, op_id="", identity=EMPTY):
    db.execute(
        "UPDATE rotation_intent SET state=?,op_id=?,src_dev=?,src_ino=?,src_committed_size=?,"
        "src_head_len=?,src_head_sha256=? WHERE singleton=1",
        ("renaming" if op_id else "none", op_id, *astuple(identity)),
    )


def recover_rotation(db, sdir, seat):
    intent = rotation_intent(db)
    if intent is None:
        return
    logs = log_state(db)
    case, current, rotated = coord.resolve_dead_writer_renaming(
        sdir, seat, logs[CURRENT], logs[ROTATED], intent[1]
    )
    if case == "post_r2":
        io.sync_directory(sdir)
        _set_log(db, CURRENT, current)
        _set_log(db, ROTATED, rotated)
    _set_intent(db)


@dataclass(frozen=True)
class Cursor:
    file_dev: int
    file_ino: int
    byte_offset: int
    head_len: int
    head_sha256: str
    waiter_gen: int


def read_cursor(db):
    row = db.execute(
        "SELECT file_dev,file_ino,byte_offset,head_len,head_sha256,waiter_gen "
        "FROM consumer_cursors WHERE consumer_id=?",
        (coord.CONSUMER_ID,),
    ).fetchone()
    if row is None:
        raise ManagedError("cursor_missing", Exit.OPERATION)
    return Cursor(*row)


def identity_matches(cursor, identity):
    return bool(
        cursor.file_ino
        and identity.file_ino
        and (cursor.file_dev, cursor.file_ino, cursor.head_len, cursor.head_sha256)
        == (identity.file_dev, identity.file_ino, identity.head_len, identity.head_sha256)
    )


def _cursor_role(cursor, logs):
    if cursor.file_ino == 0:
        if (cursor.file_dev, cursor.byte_offset, cursor.head_len, cursor.head_sha256) != (
            0,
            0,
            0,
            "",
        ):
            raise _cursor_mismatch()
        return None
    for role in (ROTATED, CURRENT):
        if identity_matches(cursor, logs[role]):
            if not 0 <= cursor.byte_offset <= logs[role].committed_size:
                raise _cursor_mismatch()
            return role
    raise _cursor_mismatch()


def _at_lf(stream, offset):
    if not offset:
        return True
    stream.seek(offset - 1)
    return stream.read(1) == b"\n"


def _prefix_matches(stream, identity):
    st = os.fstat(stream.fileno())
    stream.seek(0)
    return (
        (st.st_dev, st.st_ino) == (identity.file_dev, identity.file_ino)
        and 0 <= identity.head_len <= min(_HEAD_BYTES, identity.committed_size)
        and io.sha(stream.read(identity.head_len)) == identity.head_sha256
    )


def cursor_allows_rotation(cursor, logs, paths):
    role = _cursor_role(cursor, logs)
    if role is not None:
        with io.stream_shared_ro(paths[role]) as stream:
            if not _at_lf(stream, cursor.byte_offset):
                raise _cursor_mismatch()
    return role == CURRENT or not logs[ROTATED].file_ino


def _repair(stream, identity):
    st = os.fstat(stream.fileno())
    size = identity.committed_size
    if identity.file_ino and (
        st.st_size < size or not _prefix_matches(stream, identity) or not _at_lf(stream, size)
    ):
        raise _corrupt()
    if not identity.file_ino and identity != EMPTY:
        raise _corrupt()
    if st.st_size > size:
        stream.truncate(size)
        stream.flush()
        os.fsync(stream.fileno())


class WakeWriter:
    def __init__(self, db, root, sdir, seat, writer_gen, token, abort, max_log_bytes):
        self.db, self.root, self.sdir = db, root, sdir
        self.paths = log_paths(sdir, seat)
        self.gen, self.token = writer_gen, token
        self.seat, self.abort, self.max_bytes = seat, abort, max_log_bytes
        self.cycle_end = None

    @contextmanager
    def effect(self, *, control=False):
        with transaction(self.db, write=True, deadline=self.cycle_end, cap_ms=1000):
            if not control:
                check_abort(self.abort)
                io.reserve(self.root, self.sdir)
            row = self.db.execute("SELECT writer_gen,active_token FROM writer_lease").fetchone()
            epoch = self.db.execute(
                "SELECT value FROM coordinator_meta WHERE key='epoch_state'"
            ).fetchone()
            if row != (self.gen, self.token) or epoch != ("active",):
                raise ManagedError("fenced_out", Exit.CONFLICT)
            yield
            coord.bump_state_rev(self.db)

    def stream_position(self, delivery):
        self._bound_read()
        return self.db.execute(
            "SELECT scan_watermark,last_emitted_id FROM stream_cursors WHERE stream_key=?",
            (delivery,),
        ).fetchone() or (0, 0)

    def _bound_read(self):
        if self.cycle_end is not None:
            coord.recalculate_busy_timeout(self.db, self.cycle_end, step_cap_ms=1000)

    def _advance(self, delivery, scan, emitted):
        self.db.execute(
            "INSERT INTO stream_cursors VALUES(?,?,?,?) ON CONFLICT(stream_key) DO UPDATE SET "
            "scan_watermark=excluded.scan_watermark,last_emitted_id=excluded.last_emitted_id,"
            "updated_at=excluded.updated_at",
            (delivery, scan, emitted, time.time()),
        )

    def advance(self, delivery, scan, emitted):
        with self.effect():
            self._advance(delivery, scan, emitted)

    def _rotate(self, op_id, current):
        def verify_intent():
            if rotation_intent(self.db) != (op_id, current):
                raise ManagedError("fenced_out", Exit.CONFLICT)

        for delay in (0.025, 0.05, 0.1, 0.2, 0.4, None):
            rename_error = None
            try:
                with self.effect():
                    verify_intent()
                    try:
                        current_path, rotated_path = self.paths[CURRENT], self.paths[ROTATED]
                        with io.pinned(self.sdir) as directory:
                            if os.name == "nt":
                                os.replace(current_path, rotated_path)
                            else:
                                os.replace(
                                    current_path.name,
                                    rotated_path.name,
                                    src_dir_fd=directory,
                                    dst_dir_fd=directory,
                                )
                    except OSError as exc:
                        rename_error = exc
                        raise
                    io.sync_directory(self.sdir)
                    _set_log(self.db, ROTATED, current)
                    _set_log(self.db, CURRENT, EMPTY)
                    _set_intent(self.db)
                return True
            except OSError as exc:
                winerror = getattr(exc, "winerror", None)
                if (
                    os.name != "nt"
                    or exc is not rename_error
                    or not (
                        winerror in (5, 32, 33) or winerror is None and exc.errno == errno.EACCES
                    )
                ):
                    raise
                if delay is not None:
                    check_abort(self.abort)
                    if not self.paths[CURRENT].exists():
                        raise _corrupt() from exc
                    time.sleep(delay)
        with self.effect():
            verify_intent()
            logs = log_state(self.db)
            case, *_ = coord.resolve_dead_writer_renaming(
                self.sdir,
                self.seat,
                logs[CURRENT],
                logs[ROTATED],
                current,
            )
            if case != "pre_r2":
                raise _corrupt()
            _set_intent(self.db)
        return False

    def append(self, line, delivery, scan, emitted):
        if len(line) > MAX_RAW_WAKE_LINE_BYTES or not line.endswith(b"\n"):
            raise _corrupt()
        path = self.paths[CURRENT]
        op_id = None
        self._bound_read()
        if rotation_intent(self.db) is not None:
            with self.effect():
                recover_rotation(self.db, self.sdir, self.seat)
        self._bound_read()
        current = log_state(self.db)[CURRENT]
        if current.committed_size + len(line) > self.max_bytes:
            with self.effect():
                logs = log_state(self.db)
                current = logs[CURRENT]
                if cursor_allows_rotation(read_cursor(self.db), logs, self.paths):
                    with io.stream(path, "r+b") as stream:
                        _repair(stream, current)
                    op_id = secrets.token_hex(16)
                    _set_intent(self.db, op_id, current)
                elif current.committed_size + len(line) > 2 * self.max_bytes:
                    return False
        if op_id is not None and not self._rotate(op_id, current):
            return False
        with self.effect():
            current = log_state(self.db)[CURRENT]
            if not current.file_ino and not path.exists():
                io.create(path)
            with io.stream(path, "r+b") as stream:
                _repair(stream, current)
                stream.seek(current.committed_size)
                stream.write(line)
                stream.flush()
                os.fsync(stream.fileno())
                head_len = current.head_len or min(len(line), _HEAD_BYTES)
                stream.seek(0)
                st = os.fstat(stream.fileno())
                identity = coord.FileIdentity(
                    st.st_dev,
                    st.st_ino,
                    current.committed_size + len(line),
                    head_len,
                    io.sha(stream.read(head_len)),
                )
            _set_log(self.db, CURRENT, identity)
            self._advance(delivery, scan, emitted)
        return True

    def cycle(self, outcome):
        with self.effect():
            self.db.execute(
                "UPDATE writer_lease SET lease_state=?,updated_at=?",
                ("blocked_sink" if outcome == "blocked_sink" else "active", time.time()),
            )
            self.db.execute(
                "INSERT INTO cycle_log(writer_gen,outcome,finished_at_mono,finished_at_wall) "
                "VALUES(?,?,?,?)",
                (self.gen, outcome, time.perf_counter(), time.time()),
            )
            self.db.execute(
                "DELETE FROM cycle_log WHERE cycle_seq <= (SELECT max(cycle_seq)-32 FROM cycle_log)"
            )

    def clear(self, state):
        with self.effect(control=True):
            self.db.execute(
                "UPDATE writer_lease SET lease_state=?,active_token=NULL,updated_at=?",
                (state, time.time()),
            )


def writer_liveness(lease):
    if lease is None or lease["lease_state"] not in LIVE_STATES:
        return "dead"
    pid, birth = lease["worker_pid"], lease["worker_birth"]
    try:
        if type(pid) is not int or not 0 < pid < 2**31 or type(birth) is not str:
            raise ValueError
        birth = tether.parse_birth(birth)
    except (TypeError, ValueError):
        raise ManagedError("coordinator_corrupt", Exit.REFUSED) from None
    return tether.inspect_process(pid, birth)


def lease_row(db):
    query = db.execute("SELECT * FROM writer_lease WHERE singleton=1")
    row = query.fetchone()
    return dict(zip((col[0] for col in query.description), row, strict=True)) if row else None


class SnapshotMismatch(Exception):
    pass


def read_extent(path, identity, offset, epoch, seat, machine):
    try:
        stream = io.stream_shared_ro(path)
    except FileNotFoundError:
        raise SnapshotMismatch from None
    except ManagedError as exc:
        if exc.code == "unstable handle":
            raise SnapshotMismatch from None
        raise
    with stream:
        st = os.fstat(stream.fileno())
        if not _prefix_matches(stream, identity):
            raise SnapshotMismatch
        if st.st_size < identity.committed_size:
            raise _cursor_mismatch()
        if not _at_lf(stream, identity.committed_size):
            raise _corrupt()
        if not _at_lf(stream, offset):
            raise _cursor_mismatch()
        stream.seek(offset)
        raw = stream.read(min(262144, identity.committed_size - offset))
    lines = raw.split(b"\n")
    if (
        raw
        and lines[-1]
        and (
            offset + len(raw) == identity.committed_size
            or not lines[:-1]
            or len(lines[-1]) >= MAX_RAW_WAKE_LINE_BYTES
        )
    ):
        raise _corrupt()
    extent = []
    for line in lines[:-1]:
        offset += len(line) + 1
        extent.append((offset, parse_line(line + b"\n", epoch, seat, machine)))
    return extent


def read_target(cursor, logs):
    role = _cursor_role(cursor, logs)
    if role is None:
        role = ROTATED if logs[ROTATED].committed_size else CURRENT
        return role, 0
    if (
        role == ROTATED
        and cursor.byte_offset == logs[role].committed_size
        and logs[CURRENT].committed_size
    ):
        return CURRENT, 0
    return role, cursor.byte_offset


def ack_status(reply, asked, seat):
    rows, missing = reply.get("rows"), reply.get("missing")
    if (
        reply.get("ok") is True
        and reply.get("agent") == seat
        and isinstance(rows, list)
        and isinstance(missing, list)
    ):
        status = {}
        for row in rows:
            if (
                not isinstance(row, dict)
                or not valid_id(row.get("id"))
                or row["id"] in status
                or type(row.get("acked")) is not bool
                or type(row.get("done")) is not bool
            ):
                break
            status[row["id"]] = (
                "retired" if row["acked"] else "uncertain" if row["done"] else "verified"
            )
        else:
            if (
                all(map(valid_id, missing))
                and len(set(missing)) == len(missing)
                and not status.keys() & set(missing)
                and status.keys() | set(missing) == set(asked)
            ):
                return status | dict.fromkeys(missing, "uncertain")
    return dict.fromkeys(asked, "uncertain")


def _emitted(row, status):
    if row["delivery"] == "broadcast":
        return [dict(row, ack_check="bypassed_broadcast")]
    ids = (i for i in row["message_ids"] if status[i] != "retired")
    records = []
    for label, group in itertools.groupby(ids, key=status.__getitem__):
        batch = list(group)
        records.append(
            dict(
                row,
                message_ids=batch,
                ts={str(i): row["ts"][str(i)] for i in batch},
                ack_check=label,
            )
        )
    return records


def pack(extent, status, seat, epoch):
    kept = []
    payload = b""
    end = None
    labels = set()
    records_size = 0
    for boundary, row in extent:
        additions = _emitted(row, status)
        next_labels = labels | {r["ack_check"] for r in additions}
        ack_check = (
            "uncertain"
            if "uncertain" in next_labels
            else "verified"
            if "verified" in next_labels
            else "bypassed_broadcast"
        )
        envelope = dict(
            v=1, ok=True, seat=seat, bus_epoch=epoch, woke=True, records=[], ack_check=ack_check
        )
        extra_size = sum(len(io.canonical(r)) for r in additions)
        count = len(kept) + len(additions)
        if (
            len(io.canonical(envelope)) + records_size + extra_size + max(0, count - 1)
            > MAX_OUTPUT_BYTES
        ):
            if end is None:
                raise _corrupt()
            break
        records_size += extra_size
        kept.extend(additions)
        labels = next_labels
        end = boundary
    if kept:
        envelope = dict(
            v=1,
            ok=True,
            seat=seat,
            bus_epoch=epoch,
            woke=True,
            records=kept,
            ack_check=(
                "uncertain"
                if "uncertain" in labels
                else "verified"
                if "verified" in labels
                else "bypassed_broadcast"
            ),
        )
        payload = io.canonical(envelope)
    return end, payload, [i for row in kept for i in row["message_ids"]]


class OutputFailure(ManagedError):
    def __init__(self, code, *, helper_alive=False):
        super().__init__(code, Exit.OPERATION)
        self.helper_alive = helper_alive


def _emit_wake(sdir, seat, epoch, cursor, role, identity, start, end, payload, ids, deadline):
    io.reserve(sdir)
    io.persist(
        sdir / "emit_intent.json",
        dict(
            v=1,
            attempt_id=secrets.token_hex(16),
            bus_epoch=epoch,
            seat=seat,
            pre_waiter_gen=cursor.waiter_gen,
            proposed_waiter_gen=cursor.waiter_gen + 1,
            end_offset=end,
            payload_sha256=io.sha(payload),
            file_role=role,
            file_dev=identity.file_dev,
            file_ino=identity.file_ino,
            file_sha256=identity.head_sha256,
            byte_range=[start, end],
            message_ids=ids,
            emitted_at=time.time(),
        ),
    )
    result = tether.bounded_raw_write(
        "stdout",
        payload,
        time.perf_counter() + 0.20,
        governing_deadline=deadline,
        cancel_cap_s=0.25,
    )
    if not result.ok:
        if not result.written and not result.helper_alive:
            finish_emit(sdir)
        raise OutputFailure("stdout_write_failed", helper_alive=result.helper_alive)


def finish_emit(sdir):
    # A stale intent is harmless after successful commit and will be retired on the next read.
    with suppress(OSError, ManagedError):
        io.remove(sdir / "emit_intent.json")


@dataclass(frozen=True)
class WaitSnapshot:
    cursor: Cursor
    writer_gen: int
    token: str | None
    lease: dict
    logs: dict
    intent: tuple | None
    rename_case: str | None


class RotationPending(Exception):
    pass


class WriterAdvanced(Exception):
    pass


class ManagedWaiter:
    def __init__(self, root, epoch, seat, machine, client, abort, deadline, poll_s):
        self.root, self.epoch, self.seat, self.machine = root, epoch, seat, machine
        self.sdir = coord.seat_dir(root, epoch, seat)
        self.paths = log_paths(self.sdir, seat)
        self.db_path = self.sdir / "coordinator.sqlite3"
        self.barrier = coord.barrier_lock_path(root)
        self.client, self.abort, self.deadline = client, abort, deadline
        self.poll_s = poll_s
        self.bus_id = coord.bus_db_identity(root)
        self.changed = False

    def _verify_epoch(self):
        from ._watch_worker import profile_for

        if (
            profile_for(self.root)["bus_epoch"] != self.epoch
            or coord.bus_db_identity(self.root) != self.bus_id
        ):
            raise ManagedError("epoch_mismatch", Exit.REFUSED)
        if (self.root / "journal/maintenance.json").exists():
            raise ManagedError("maintenance_active", Exit.REFUSED)

    def _snapshot(self, db):
        if not db.execute("SELECT 1 FROM sqlite_master WHERE name='coordinator_meta'").fetchone():
            raise ManagedError("cursor_missing", Exit.OPERATION)
        meta = dict(db.execute("SELECT key,value FROM coordinator_meta"))
        if meta:
            coord.verify_coordinator_meta(
                meta,
                state_root=self.root,
                bus_epoch=self.epoch,
                seat=self.seat,
                bus_db_id=self.bus_id,
            )
        if meta.get("first_arm_committed") != "1":
            raise ManagedError("cursor_missing", Exit.OPERATION)
        cursor = read_cursor(db)
        lease = lease_row(db)
        if lease is None or lease["lease_state"] not in (*LIVE_STATES, "idle", "idle_once"):
            raise ManagedError("coordinator_corrupt", Exit.REFUSED)
        logs, intent = log_state(db), rotation_intent(db)
        rename_case = None
        if intent is not None:
            if writer_liveness(lease) != "dead":
                raise RotationPending
            rename_case, current, rotated = coord.resolve_dead_writer_renaming(
                self.sdir, self.seat, logs[CURRENT], logs[ROTATED], intent[1]
            )
            logs = {CURRENT: current, ROTATED: rotated}
        return WaitSnapshot(
            cursor, lease["writer_gen"], lease["active_token"], lease, logs, intent, rename_case
        )

    def _read(self):
        with closing(
            coord.open_coordinator_ro(self.db_path, busy_timeout_ms=self._timeout(150))
        ) as db:
            with transaction(db, deadline=self.deadline.end):
                snap = self._snapshot(db)
        check_abort(self.abort)
        if os.path.lexists(self.sdir / "emit_intent.json"):
            io.reserve(self.sdir)
            coord.classify_prior_emit_intent(
                self.sdir,
                snap.cursor.waiter_gen,
                expected_bus_epoch=self.epoch,
                expected_seat=self.seat,
            )
        return snap

    def _ack(self, extent):
        from ._watch_worker import rpc, transient

        ids = list(
            dict.fromkeys(
                i for _, row in extent if row["delivery"] == "directed" for i in row["message_ids"]
            )
        )
        status = {}
        for start in range(0, len(ids), 200):
            asked = ids[start : start + 200]
            try:
                reply = rpc(
                    self.client,
                    "read_inbox_status",
                    dict(agent=self.seat, ids=asked),
                    self.deadline.sub(3),
                    self.abort,
                )
            except ManagedError as exc:
                if not transient(exc):
                    raise
                check_abort(self.abort)
                self.client.close()
                reply = {}
            check_abort(self.abort)
            status.update(ack_status(reply, asked, self.seat))
        return status

    def _timeout(self, cap):
        return min(cap, int(self.deadline.remaining() * 1000))

    def _commit(self, snap, role, identity, start, end, payload, ids):
        output_started = False
        try:
            with closing(
                coord._open_checked(self.db_path, self._timeout(5000), readonly=False)
            ) as db:
                with transaction(db, write=True, deadline=self.deadline.end, cap_ms=5000):
                    check_abort(self.abort)
                    self._verify_epoch()
                    latest = self._snapshot(db)
                    if latest.cursor != snap.cursor:
                        raise ManagedError("waiter_fenced_out", Exit.CONFLICT)
                    if (
                        latest.writer_gen,
                        latest.token,
                        latest.intent,
                        latest.rename_case,
                        latest.logs[role],
                    ) != (snap.writer_gen, snap.token, snap.intent, snap.rename_case, identity):
                        raise WriterAdvanced
                    if not coord.physical_file_matches_witness(self.paths[role], identity):
                        raise SnapshotMismatch
                    with io.stream_shared_ro(self.paths[role]) as stream:
                        if not _at_lf(stream, end):
                            raise _corrupt()
                    self.deadline.remaining()
                    if payload:
                        _emit_wake(
                            self.sdir,
                            self.seat,
                            self.epoch,
                            snap.cursor,
                            role,
                            identity,
                            start,
                            end,
                            payload,
                            ids,
                            self.deadline.end,
                        )
                        output_started = True
                    db.execute(
                        "UPDATE consumer_cursors SET file_dev=?,file_ino=?,byte_offset=?,"
                        "head_len=?,head_sha256=?,waiter_gen=waiter_gen+1,writer_gen_seen=?,"
                        "updated_at=? WHERE consumer_id=?",
                        (
                            identity.file_dev,
                            identity.file_ino,
                            end,
                            identity.head_len,
                            identity.head_sha256,
                            snap.writer_gen,
                            time.time(),
                            coord.CONSUMER_ID,
                        ),
                    )
                    coord.bump_state_rev(db)
        except OutputFailure:
            raise
        except Exception as exc:
            if output_started:
                raise OutputFailure("wake not durably consumed") from exc
            raise
        self.changed = True
        if payload:
            finish_emit(self.sdir)
        return bool(payload)

    def _pause(self, seconds):
        until = min(self.deadline.end, time.perf_counter() + seconds)
        while True:
            check_abort(self.abort)
            remaining = until - time.perf_counter()
            if remaining <= 0:
                return
            time.sleep(min(0.05, remaining))

    def _lock(self):
        self._verify_epoch()
        if not self.db_path.exists() or not self.barrier.exists():
            raise ManagedError("cursor_missing", Exit.OPERATION)
        try:
            with io.lease_retry(
                self.barrier,
                deadline=min(self.deadline.end, time.perf_counter() + 0.15),
                create_file=False,
            ):
                self._verify_epoch()
                self._verify_armed()
                io.reserve(self.sdir)
                return self._waiter_lock()
        except FileNotFoundError:
            raise ManagedError("epoch_mismatch", Exit.REFUSED) from None
        except ManagedError as exc:
            if exc.exit_code == Exit.CONFLICT and exc.code != "competing_waiter":
                raise ManagedError("epoch_barrier_busy", Exit.CONFLICT) from None
            raise

    def _verify_armed(self):
        with closing(
            coord.open_coordinator_ro(self.db_path, busy_timeout_ms=self._timeout(150))
        ) as db:
            with transaction(db, deadline=self.deadline.end):
                tables = db.execute(
                    "SELECT 1 FROM sqlite_master WHERE name='coordinator_meta'"
                ).fetchone()
                if tables is None:
                    raise ManagedError("cursor_missing", Exit.OPERATION)
                meta = dict(db.execute("SELECT key,value FROM coordinator_meta"))
                if meta:
                    coord.verify_coordinator_meta(
                        meta,
                        state_root=self.root,
                        bus_epoch=self.epoch,
                        seat=self.seat,
                        bus_db_id=self.bus_id,
                    )
                if meta.get("first_arm_committed") != "1":
                    raise ManagedError("cursor_missing", Exit.OPERATION)
                read_cursor(db)

    def _waiter_lock(self):
        try:
            return io.lease(self.sdir / ".waiter.lock")
        except ManagedError as exc:
            if exc.exit_code == Exit.CONFLICT:
                raise ManagedError("competing_waiter", Exit.CONFLICT) from None
            raise

    def _recover_hot_journal(self):
        try:
            with io.lease_retry(
                self.barrier,
                deadline=min(self.deadline.end, time.perf_counter() + 0.15),
                create_file=False,
            ):
                self._verify_epoch()
                if not self.db_path.exists():
                    raise FileNotFoundError
                with io.lease_retry(
                    self.sdir / ".writer.lock", deadline=time.perf_counter(), create_file=False
                ):
                    check_abort(self.abort)
                    with closing(
                        coord._open_checked(self.db_path, self._timeout(150), readonly=False)
                    ) as db:
                        with transaction(db, write=True, deadline=self.deadline.end):
                            db.execute("SELECT count(*) FROM sqlite_master").fetchone()
        except FileNotFoundError:
            raise ManagedError("epoch_changed_during_recovery", Exit.REFUSED) from None
        except ManagedError as exc:
            if exc.exit_code != Exit.CONFLICT:
                raise
            self._pause(0.025)

    def _drain(self):
        mismatches = rotation_waits = 0
        while True:
            check_abort(self.abort)
            self.deadline.remaining()
            try:
                snap = self._read()
                role, offset = read_target(snap.cursor, snap.logs)
                identity = snap.logs[role]
                extent = (
                    read_extent(
                        self.paths[role], identity, offset, self.epoch, self.seat, self.machine
                    )
                    if identity.file_ino
                    else []
                )
                if extent:
                    status = self._ack(extent)
                    end, payload, ids = pack(extent, status, self.seat, self.epoch)
                    if self._commit(snap, role, identity, offset, end, payload, ids):
                        return
                    mismatches = rotation_waits = 0
                    continue
                check_abort(self.abort)
                live = writer_liveness(snap.lease)
                if live != "live":
                    reason = "watcher_dead" if live == "dead" else "watcher_status_unknown"
                    raise ManagedError(reason, Exit.UNKNOWN)
            except SnapshotMismatch:
                mismatches += 1
                if mismatches >= 3:
                    raise ManagedError("watcher_snapshot_inconsistent", Exit.OPERATION) from None
                continue
            except RotationPending:
                mismatches = 0
                rotation_waits += 1
                self._pause(0.025 if rotation_waits <= 8 else self.poll_s)
                continue
            except WriterAdvanced:
                mismatches = rotation_waits = 0
                continue
            except ManagedError as exc:
                if exc.code != "coordinator_busy":
                    raise
            mismatches = rotation_waits = 0
            self._pause(self.poll_s)

    def run(self):
        try:
            while True:
                check_abort(self.abort)
                self.deadline.remaining()
                try:
                    with self._lock():
                        return self._drain()
                except ManagedError as exc:
                    if exc.code == "coordinator_busy":
                        self._pause(self.poll_s)
                    elif exc.code == "coordinator_hot_journal":
                        self._recover_hot_journal()
                    else:
                        raise
        except TimeoutError:
            check_abort(self.abort)
            raise ManagedError("wait_timeout", Exit.OPERATION) from None
