# SPDX-License-Identifier: Apache-2.0
"""Genesis, verified clean stops and explicit offline recovery."""

import base64
import codecs
import json
import os
import re
import sqlite3
import sys
import time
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

    uv = conn.execute("PRAGMA user_version").fetchone()[0]
    check(uv in schema.MANAGED_VERSIONS, "unsupported schema")
    validate(conn, uv)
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


def _partial(line):
    """Only a prefix which can be extended to a JSON object is repairable."""
    decoder = codecs.getincrementaldecoder("utf8")()
    text = decoder.decode(line, final=False)
    check(text.startswith("{") and not line.endswith(b"\n"), "invalid tail")
    try:
        io.decode(text.encode())
    except json.JSONDecodeError as exc:
        fragment = text[exc.pos :]
        if exc.msg.startswith("Unterminated string"):
            return
        check(not decoder.getstate()[0], "invalid partial character")
        if exc.msg.startswith("Invalid \\u") and re.fullmatch("u[0-9a-fA-F]{0,3}", fragment):
            return
        if exc.msg == "Expecting value" and (
            fragment == "-" or any(s.startswith(fragment) for s in ("null", "true", "false"))
        ):
            return
        if exc.msg.startswith("Expecting ','") and re.fullmatch(r"\.|[eE][+-]?", fragment):
            try:
                io.decode((text + "0").encode())
            except json.JSONDecodeError as completed:
                check(completed.pos == len(text) + 1, "invalid partial number")
            return
        check(exc.pos == len(text), "invalid JSON prefix")
        return
    raise ValueError("invalid JSON suffix")


def _entries(path, tails):
    if tails is None or path.name not in (seg.REQUEST, seg.ALARM):
        yield from seg.entries(path)
        return
    with io.stream(path) as f:
        while line := f.readline():
            try:
                event = io.decode(line)
            except (json.JSONDecodeError, UnicodeDecodeError):
                _partial(line)
                newline = False
            else:
                check(isinstance(event, dict))
                yield event
                if line.endswith(b"\n"):
                    continue
                newline = True
            offset = f.tell() - len(line)
            f.seek(0)
            tails[path.name] = dict(
                offset=offset,
                sha256=io.sha(line),
                prefix=io.sha(f.read(offset)),
                tail=base64.b64encode(line).decode(),
                newline=newline,
            )
            return


def _repair_one(logs, name, item):
    check(name in (seg.REQUEST, seg.ALARM))
    raw = base64.b64decode(item["tail"], validate=True)
    check(io.sha(raw) == item["sha256"])
    with io.stream(logs / name, "r+b") as f:
        check(io.sha(f.read(item["offset"])) == item["prefix"])
        current = f.read()
        wanted = raw + b"\n" if item["newline"] else b""
        if current == raw:
            if item["newline"]:
                f.write(b"\n")
            else:
                f.truncate(item["offset"])
            f.flush()
            os.fsync(f.fileno())
        else:
            match(current == wanted)


def _repair(root, logs, tails):
    path = root / "journal/repair.json"
    entry = journal.pending(path, {"repair"})
    if not entry and tails:
        entry = journal.intent("repair", "repairing", tails=tails, ts=time.time())
        journal.save(path, entry)
    if not entry:
        return
    match(entry["phase"] == "repairing" and tails.items() <= entry["tails"].items())
    alarm = dict(ts=entry["ts"], event="audit_tail_repaired", op_id=entry["op_id"])
    target = logs / seg.ALARM
    data = io.canonical(alarm)
    with io.stream(target) as f:
        f.seek(max(0, os.fstat(f.fileno()).st_size - len(data)))
        already = f.read() == data
    if not already:
        for name, item in entry["tails"].items():
            _repair_one(logs, name, item)
        with io.stream(target, "ab") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
    io.move(path, root / "journal" / ("repaired-" + entry["op_id"] + ".json"))


def _sidecars(db, create):
    for suffix in ("-wal", "-shm"):
        path = db.with_name(db.name + suffix)
        if not os.path.lexists(path):
            if create:
                io.create(path)
            continue
        io.identity(path)
        if sys.platform == "win32":
            from . import auth_client

            with io.pinned(path.parent):
                try:
                    auth_client.verify_windows_protected_path(path, check_parent=False)
                except auth_client.BusAuthConfigError:
                    io.win.verify_parent(path)
                    auth_client.protect_windows_path(path, is_dir=False)


def _recover_wal(db):
    _sidecars(db, False)
    check(schema.preflight(db) in schema.MANAGED_VERSIONS)
    _sidecars(db, True)
    with closing(sqlite3.connect(db.as_uri() + "?mode=rw", uri=True)) as conn:
        check(conn.execute("PRAGMA wal_checkpoint(TRUNCATE)").fetchone()[0] == 0, "bus_busy")
        _sidecars(db, False)
    _sidecars(db, True)
    check(schema.preflight(db) in schema.MANAGED_VERSIONS)


def settle_wal(db):
    """Fold a stopped store's leftover WAL into bus.db; the last close drops the sidecars."""
    _recover_wal(db)
    with closing(sqlite3.connect(db.as_uri() + "?mode=rw", uri=True)) as conn:
        conn.execute("SELECT count(*) FROM sqlite_schema").fetchone()


def reconcile(db, logs, *, checkpoint_dir=None, apply=False):
    root = db.parent
    directory = checkpoint_dir or logs
    match(not (root / "journal/maintenance.json").exists())
    if apply:
        from .auth_client import BusAuthConfigError

        try:
            check(schema.preflight(db) in schema.MANAGED_VERSIONS)
        except BusAuthConfigError:
            if os.name != "nt":
                raise
    if not apply:
        with schema.inspect(db) as conn:
            schema.integrity(conn)
            return verify(conn, logs, directory, health_root=root / "health")
    with io.lease(root / ".maintenance.lock"), io.lease(root / ".audit.lock"):
        match(not (root / "journal/maintenance.json").exists())
        io.reserve(root, logs, directory)
        _recover_wal(db)
        with closing(sqlite3.connect(db.as_uri() + "?mode=rw", uri=True)) as conn:
            conn.execute("BEGIN IMMEDIATE")
            schema.integrity(conn)
            from ._paths import profile

            pinned = profile(root, schema.epoch_of(conn))
            check(logs == root / "audit" and str(directory) == pinned["audit_checkpoint_dir"])
            _audit.resume(root / "health", directory)
            tails: dict[str, dict[str, str | int | bool]] = {}
            verify(conn, logs, directory, tails=tails)
            _repair(root, logs, tails)
            report = verify(conn, logs, directory, repair=True)
            check(report == verify(conn, logs, directory), "unstable recovery")
            io.persist(root / "health/clean_shutdown.json", report)
            marker = root / "health/blocked.json"
            if marker.exists():
                io.remove(marker)
            return report
