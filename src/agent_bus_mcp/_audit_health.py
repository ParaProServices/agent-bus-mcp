# SPDX-License-Identifier: Apache-2.0
"""Genesis, verified clean stops and explicit offline recovery."""

import json
import os
import sqlite3
from contextlib import closing
from pathlib import Path

from . import _audit
from . import _journal as journal
from . import _private_io as io
from . import _schema as schema
from . import _segments as seg
from ._errors import check, match

GENESIS = seg.ZERO


def _genesis(db, logs, directory, epoch, resume):
    root = db.parent / "health"
    io.reserve(root, logs, directory)
    with schema.inspect(db) as conn:
        check(schema.epoch_of(conn) == epoch)
        anchor = dict(
            anchor_audit_id=max_id(conn),
            alarm_anchor_sha256=GENESIS,
            bus_epoch=epoch,
            expired_checkpoint_seq=0,
            v=1,
        )
        files = {
            logs / seg.REQUEST: b"",
            logs / seg.ALARM: b"",
            directory / "checkpoints.jsonl": b"",
            root / "checkpoint-head.json": io.canonical(dict(seq=0, sha256=GENESIS, v=1)),
            root / "audit-anchor.json": io.canonical(anchor),
        }
        clean = root / "clean_shutdown.json"
        present = set(root.glob("*.json")) | set(logs.glob("auth-*.jsonl*"))
        if (directory / "checkpoints.jsonl").exists():
            present.add(directory / "checkpoints.jsonl")
        order = [*files, clean]
        check(not present or (resume and present == set(order[: len(present)])), "nonempty genesis")
        for path, value in files.items():
            if path in present:
                check(io.load(path) == value, "invalid partial genesis")
            else:
                io.replace(path, value)
        report = verify(conn, logs, directory)
        if clean in present:
            check(io.read(clean) == report)
        else:
            io.persist(clean, report)


def initialize_managed_health(db_path, audit_dir, checkpoint_dir, bus_epoch):
    """Called once by the maintenance owner after durable epoch publication."""
    _genesis(db_path, audit_dir, checkpoint_dir, bus_epoch, False)


def finish_genesis(root, entry):
    ticket = root / "journal/maintenance.json"
    match(journal.pending(ticket, {"bootstrap", "adopt", "restore"}) == entry)
    match(entry["phase"] == "post_ddl_awaiting_genesis")
    args = (
        root / "bus.db",
        root / "audit",
        Path(entry["profile"]["audit_checkpoint_dir"]),
        entry["profile"]["bus_epoch"],
    )
    if entry.get("issuing"):
        _genesis(*args, True)
    else:
        check(
            not any((root / "health").glob("*.json"))
            and not any(args[1].glob("auth-*.jsonl*"))
            and not (args[2] / "checkpoints.jsonl").exists(),
            "nonempty genesis",
        )
        journal.save(ticket, entry, issuing=True)
        initialize_managed_health(*args)
    journal.save(ticket, entry, phase="publishing")


def max_id(conn):
    return conn.execute("SELECT COALESCE(MAX(id),0) FROM auth_audit").fetchone()[0]


def suffix(conn, floor):
    cursor = conn.execute("SELECT * FROM auth_audit WHERE id > ? ORDER BY id", (floor,))
    fields = [col[0] for col in cursor.description]
    for index, row in enumerate(cursor, floor + 1):
        data = dict(zip(fields, row, strict=True))
        check(data.pop("id") == index, "audit gap")
        data.update(ts=data.pop("created_at"), audit_id=index)
        yield data


def validate_pending(conn, floor, pending):
    projected = list(suffix(conn, floor))
    check(len(projected) == len(pending), "unpaired audit")
    for data, (row, _, _) in zip(projected, pending, strict=True):
        row["audit_id"] = data["audit_id"]
        check(io.canonical(data) == io.canonical(row), "precommit audit mismatch")


def verify_requests(conn, logs, rows, anchor, repair, previous, tails):
    path = logs / seg.REQUEST
    files, _ = seg.retained(path, rows, anchor)
    floor = anchor["anchor_audit_id"]
    last = max_id(conn)
    seq = conn.execute("SELECT seq FROM sqlite_sequence WHERE name='auth_audit'").fetchone()
    check(type(floor) is int and 0 <= floor <= last == (seq[0] if seq else 0), "audit bounds")
    SQL = suffix(conn, floor)
    count = floor
    for segment in [*files, path]:
        for event in _entries(segment, tails):
            check(io.canonical(next(SQL, None)) == io.canonical(event), "request log mismatch")
            count += 1
    check(count >= previous.get("audit_rows", 0), "lost clean prefix")
    if repair and count < last:
        with io.stream(path, "ab") as stream:
            for data in SQL:
                stream.write(io.canonical(data))
                count += 1
            stream.flush()
            os.fsync(stream.fileno())
    check(tails is not None or count == last, "incomplete request log")
    return count


def verify_alarms(logs, rows, anchor, previous, tails):
    path = logs / seg.ALARM
    files, _ = seg.retained(path, rows, anchor)
    head = anchor["alarm_anchor_sha256"]
    count = anchor.get("expired_alarms", 0)
    boundary = previous.get("alarm_rows", 0)
    for segment in [*files, path]:
        for alarm in _entries(segment, tails):
            head = seg.alarm_extend(head, [alarm])
            count += 1
            if count == boundary:
                check(head == previous["alarm_digest"], "old alarm mismatch")
    check(count >= boundary, "lost alarms")
    return count, head


def verify(conn, logs, directory, *, repair=False, tails=None, health_root=None):
    root = health_root or Path(conn.execute("PRAGMA database_list").fetchone()[2]).parent / "health"
    from ._schema import validate

    validate(conn, True)
    io.reserve(root, logs, directory)
    anchor = io.read(root / "audit-anchor.json")
    seg.validate_anchor(anchor, schema.epoch_of(conn))
    rows, head = seg.history(root, directory)
    active = root / "active.json"
    previous = io.read(active) if active.exists() else {}
    if previous:
        check(previous["bus_epoch"] == anchor["bus_epoch"], "active epoch")
        n = previous["seq"]
        check(
            n <= len(rows)
            and previous["head"] == (io.sha(io.canonical(rows[n - 1])) if n else GENESIS),
            "old head",
        )
    alarms, digest = verify_alarms(logs, rows, anchor, previous, tails)
    count = verify_requests(conn, logs, rows, anchor, repair, previous, tails)
    return dict(
        v=1,
        bus_epoch=anchor["bus_epoch"],
        audit_rows=count,
        alarm_rows=alarms,
        alarm_digest=digest,
        head=head["sha256"],
        seq=head["seq"],
        anchor_sha256=io.sha(io.canonical(anchor)),
    )


def _entries(path, tails):
    if tails is None or path.name not in (seg.REQUEST, seg.ALARM):
        yield from seg.entries(path)
        return
    with io.stream(path) as f:
        while line := f.readline():
            try:
                event = io.decode(line)
            except (json.JSONDecodeError, UnicodeDecodeError):
                check(not f.read(1), "interior corruption")
            else:
                check(isinstance(event, dict))
                if line.endswith(b"\n"):
                    yield event
                    continue
            size = f.tell() - len(line)
            f.seek(0)
            tails[path.name] = dict(
                offset=size, length=len(line), sha256=io.sha(line), prefix=io.sha(f.read(size))
            )
            return


def _repair(root, logs, tails):
    path = root / "journal/repair.json"
    entry = journal.pending(path, {"repair"})
    if not entry and tails:
        entry = journal.intent("repair", "repairing", tails=tails)
        journal.save(path, entry)
    if not entry:
        return
    match(entry["phase"] == "repairing" and tails.items() <= entry["tails"].items())
    for name, item in entry["tails"].items():
        check(name in (seg.REQUEST, seg.ALARM))
        with io.stream(logs / name, "r+b") as f:
            check(io.sha(f.read(item["offset"])) == item["prefix"])
            if name in tails:
                check(io.sha(f.read()) == item["sha256"])
                f.truncate(item["offset"])
                os.fsync(f.fileno())
            else:
                check(not f.read(1))
    io.move(path, root / "journal" / ("repaired-" + entry["op_id"] + ".json"))


def reconcile(db, logs, *, checkpoint_dir=None, apply=False):
    root = db.parent
    directory = checkpoint_dir or logs
    check(schema.preflight(db) == 1)
    match(not (root / "journal/maintenance.json").exists())
    if not apply:
        with schema.inspect(db) as conn:
            schema.integrity(conn)
            return verify(conn, logs, directory, health_root=root / "health")
    with io.lease(root / ".maintenance.lock"), io.lease(root / ".audit.lock"):
        match(not (root / "journal/maintenance.json").exists())
        check(schema.preflight(db) == 1)
        io.reserve(root, logs, directory)
        with closing(sqlite3.connect(db.as_uri() + "?mode=rw", uri=True)) as conn:
            conn.execute("BEGIN IMMEDIATE")
            schema.integrity(conn)
            from ._paths import profile

            pinned = profile(root, schema.epoch_of(conn))
            check(logs == root / "audit" and str(directory) == pinned["audit_checkpoint_dir"])
            _audit.resume(root / "health", directory)
            tails = {}
            verify(conn, logs, directory, tails=tails)
            _repair(root, logs, tails)
            report = verify(conn, logs, directory, repair=True)
            check(report == verify(conn, logs, directory), "unstable recovery")
            io.persist(root / "health/clean_shutdown.json", report)
            marker = root / "health/blocked.json"
            if marker.exists():
                io.remove(marker)
            return report
