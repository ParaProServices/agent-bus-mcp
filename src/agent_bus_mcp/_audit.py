# SPDX-License-Identifier: Apache-2.0
"""One lock and a replayable checkpoint-before-rename protocol for both streams."""

import datetime
import logging
import os
import secrets
import threading
import time
from pathlib import Path
from typing import TYPE_CHECKING

from . import _journal as journal
from . import _private_io as io
from . import _segments as seg
from ._errors import Evidence, check, require_present

MUTEX = threading.RLock()


def _files(path):
    paths = [path, *path.parent.glob(path.name + ".*")]
    return {p.name: io.digest(p) for p in paths if os.path.lexists(p)}


def rotate(handler, policy):
    root = policy.root
    path = Path(handler.baseFilename)
    directory = policy.checkpoint_dir
    handler.flush()
    os.fsync(handler.stream.fileno())
    handler.stream.close()
    handler.stream = None
    ticket = root.parent / "journal/rotation.json"
    check(not ticket.exists(), "pending rotation")
    rows, head = seg.history(root, directory)
    anchor = io.read(root / "audit-anchor.json")
    files, latest = seg.retained(path, rows, anchor)
    check(handler.backupCount > 0 and len(files) <= handler.backupCount, "retention")
    expire = len(files) == handler.backupCount
    after = seg.advance(anchor, files[0], latest[0]) if expire else anchor
    row = dict(
        prev_sha256=head["sha256"],
        rotated_file=path.name + ".1",
        rotated_sha256=io.digest(path),
        seq=head["seq"] + 1,
        ts_utc=datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ"),
        v=1,
    )
    seg.check_row(row, len(rows) + 1, head["sha256"])
    steps = []
    state = _files(path)
    if expire:
        before = state.copy()
        del state[files.pop(0).name]
        steps.append([before, state.copy()])
    for file in [*files, path]:
        n = 1 if file == path else int(file.suffix[1:]) + 1
        before = state.copy()
        state[path.name + f".{n}"] = state.pop(file.name)
        steps.append([before, state.copy()])
    steps.append([state, {**state, path.name: io.sha(b"")}])
    entry = journal.intent(
        "rotation",
        "checkpoint",
        row=row,
        steps=steps,
        index=0,
        anchor=anchor,
        after=after,
        head=head,
        old_sha256=head["sha256"],
        new_sha256=io.sha(io.canonical(row)),
    )
    journal.save(ticket, entry)
    resume(root, directory)
    handler.stream = handler._open()


def _append(ledger, row):
    with io.stream(ledger) as stream:
        yield from stream
    yield io.canonical(row)


def _checkpoint(ticket, entry, root, directory):
    row = entry["row"]
    prev = entry["head"]
    seg.check_row(row, prev["seq"] + 1, prev["sha256"])
    next_head = dict(v=1, seq=row["seq"], sha256=io.sha(io.canonical(row)))
    _, current = seg.history(root, directory, detached=True)
    head_path = root / "checkpoint-head.json"
    anchor_path = root / "audit-anchor.json"
    if entry["phase"] == "checkpoint":
        check(io.read(head_path) == prev)
        if current == prev:
            ledger = directory / "checkpoints.jsonl"
            io.publish(ledger, _append(ledger, row))
        journal.save(ticket, entry, phase="head")
    rows, current = seg.history(root, directory, detached=True)
    check(current == next_head and rows[-1] == row)
    if entry["phase"] == "head":
        check(io.read(head_path) in (prev, current))
        io.persist(head_path, current)
        journal.save(ticket, entry, phase="anchor")
    check(io.read(head_path) == current)
    if entry["phase"] == "anchor":
        check(io.read(anchor_path) in (entry["anchor"], entry["after"]))
        if entry["anchor"] != entry["after"]:
            io.persist(anchor_path, entry["after"])
        journal.save(ticket, entry, phase="shifting")
    check(entry["phase"] == "shifting" and io.read(anchor_path) == entry["after"])
    return rows


def _shift(path, before, after):
    state = _files(path)
    if state == after:
        return
    check(state == before, "unexpected shift state")
    removed = set(before) - set(after)
    added = set(after) - set(before)
    if not removed:
        check(added == {path.name})
        io.create(path)
    else:
        (name,) = removed
        src = io.relative(path.parent, name)
        if added:
            (target,) = added
            check(target == path.name + "." + str(1 if src == path else int(src.suffix[1:]) + 1))
            io.move(src, io.relative(path.parent, target))
        else:
            check(src != path)
            io.remove(src)
    check(_files(path) == after, "shift verification")


def resume(root, directory):
    ticket = root.parent / "journal/rotation.json"
    entry = journal.pending(ticket, {"rotation"})
    if entry is None:
        return
    rows = _checkpoint(ticket, entry, root, directory)
    path = root.parent / "audit" / entry["row"]["rotated_file"][:-2]
    steps = entry["steps"]
    for index in range(entry["index"], len(steps)):
        _shift(path, *steps[index])
        journal.save(ticket, entry, index=index + 1)
    seg.retained(path, rows, entry["after"])
    io.remove(ticket)


def handler_class(base, policy):
    # The bus injects its private-file subclass to avoid an import cycle.
    if TYPE_CHECKING:
        from ._bus.audit import _Mode0600RotatingFileHandler as FileHandler
    else:
        FileHandler = base

    class ManagedHandler(FileHandler):
        def __init__(self, *args, **kwargs):
            kwargs["backupCount"] = policy.backup_count
            if policy.rotate_bytes:
                kwargs["maxBytes"] = policy.rotate_bytes
            super().__init__(*args, **kwargs)

        def _open(self):
            import io as streams

            f = io.stream(Path(self.baseFilename), "ab")
            return streams.TextIOWrapper(f, encoding="utf8", newline="\n")

        def shouldRollover(self, record):
            return (
                self.maxBytes > 0
                and require_present(self.stream).tell() > 0
                and super().shouldRollover(record)
            )

        def doRollover(self):
            try:
                rotate(self, policy)
            except Exception as exc:
                policy.fail(Evidence.AUDIT_CHECKPOINT_FAILED, exc)
                raise

        def emit(self, record):
            try:
                with MUTEX, io.lease(policy.root.parent / ".audit.lock"):
                    if not policy.stopped.is_set() and not policy.owner.closed:
                        if self.shouldRollover(record):
                            self.doRollover()
                        logging.FileHandler.emit(self, record)
                    elif policy.stopped.is_set() and Path(self.baseFilename).name == seg.ALARM:
                        policy.lost_alarm()
            except Exception:
                self.handleError(record)

        def handleError(self, record):
            import sys

            policy.fail("emit", sys.exception())

        def flush(self):
            try:
                super().flush()
            except OSError as error:
                policy.fail("flush", error)
                raise

    return ManagedHandler


PROOF_INTERVAL = 60


class ProofDrops:
    """No I/O in the drop path. The listener schedules publication."""

    def __init__(self, active_connections_fn=None):
        self.active_connections = active_connections_fn or (lambda: 0)
        self.totals = dict.fromkeys(("malformed", "rate", "admission", "deadline", "internal"), 0)
        self.instance_id = secrets.token_hex(16)
        self.generation = 0
        self.reported = None
        self.saturated = self.report_loss = False
        self.last = None
        self.lock = threading.Lock()

    def record(self, category):
        with self.lock:
            if self.totals[category] == 2**64 - 1:
                self.saturated = True
            else:
                self.totals[category] += 1

    __call__ = record

    def publish(self, root, alarm):
        with self.lock:
            now = time.monotonic()
            if self.last is not None and now - self.last < PROOF_INTERVAL:
                return
            self.last = now
            self.generation += 1
            totals = self.totals.copy()
            report = dict(
                v=1,
                instance_id=self.instance_id,
                active_connections=self.active_connections(),
                generation=self.generation,
                ts=time.time(),
                totals=totals,
                saturated=self.saturated,
                report_loss=self.report_loss,
            )
        try:
            io.persist(root / "proof.json", report)
            if any(totals.values()) and totals != self.reported:
                alarm(report)
                self.reported = totals
        except Exception:
            self.report_loss = True
            raise
