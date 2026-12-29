# SPDX-License-Identifier: Apache-2.0
"""Two retained streams, one canonical checkpoint history. Caller holds owner lease."""

import datetime
import re

from . import _private_io as io
from ._errors import check as require
from ._private_io import canonical, sha

ZERO = "0" * 64
REQUEST = "auth-requests.jsonl"
ALARM = "auth-alarms.jsonl"


def entries(path):
    with io.stream(path) as stream:
        for line in stream:
            event = io.decode(line)
            require(isinstance(event, dict) and line.endswith(b"\n"), "invalid JSONL")
            yield event


def alarm_extend(head, rows):
    for row in rows:
        require(type(row.get("ts")) in (float, int), "alarm timestamp")
        head = sha(bytes.fromhex(head) + canonical(row))
    return head


def check_row(row, number, previous):
    require(
        set(row) == {"v", "seq", "ts_utc", "rotated_file", "rotated_sha256", "prev_sha256"},
        "row fields",
    )
    require(type(row["v"]) is int and row["v"] == 1, "version")
    require(type(row["seq"]) is int and row["seq"] == number <= 2**63 - 1, "sequence")
    require(row["prev_sha256"] == previous, "predecessor")
    require(row["rotated_file"] in (REQUEST + ".1", ALARM + ".1"), "stream")
    require(re.fullmatch("[0-9a-f]{64}", row["rotated_sha256"]), "outgoing digest")
    stamp = datetime.datetime.strptime(row["ts_utc"], "%Y-%m-%dT%H:%M:%S.%fZ")
    require(stamp.strftime("%Y-%m-%dT%H:%M:%S.%fZ") == row["ts_utc"], "UTC")


def history(root, directory, *, detached=False):
    ledger = directory / "checkpoints.jsonl"
    rows: list[dict[str, str | int]] = []
    digest = ZERO
    with io.stream(ledger) as f:
        for line in f:
            row = io.decode(line)
            require(line == canonical(row), "checkpoint encoding")
            check_row(row, len(rows) + 1, digest)
            digest = sha(line)
            rows.append(row)
    head = {"seq": len(rows), "sha256": digest, "v": 1}
    if not detached:
        require(io.load(root / "checkpoint-head.json") == canonical(head), "checkpoint head")
    return rows, head


def retained(path, rows, anchor):
    request = path.name == REQUEST
    seq = anchor.get("expired_checkpoint_seq" if request else "alarm_expired_checkpoint_seq", 0)
    expired = anchor.get("expired_file_sha256" if request else "alarm_expired_file_sha256")
    stream = [r for r in rows if r["rotated_file"] == path.name + ".1"]
    if seq:
        require(
            any(r["seq"] == seq and r["rotated_sha256"] == expired for r in stream),
            "expiry witness",
        )
    latest = [r for r in stream if r["seq"] > seq]
    files = [path.with_name(path.name + f".{n}") for n in range(len(latest), 0, -1)]
    for f in path.parent.glob(path.name + ".*"):
        if f.is_dir():
            raise IsADirectoryError(21, "invalid rotation destination", str(f))
        require(f in files, "unaccounted segment")
    for f, r in zip(files, latest, strict=True):
        require(io.digest(f) == r["rotated_sha256"], "retained digest")
    io.identity(path)
    return files, latest


def advance(anchor, file, row):
    result = anchor.copy()
    if row["rotated_file"] == REQUEST + ".1":
        ids = [event["audit_id"] for event in entries(file)]
        require(
            ids and ids == list(range(anchor["anchor_audit_id"] + 1, ids[-1] + 1)),
            "expired ID range",
        )
        result.update(
            anchor_audit_id=max(ids),
            expired_checkpoint_seq=row["seq"],
            expired_file_sha256=row["rotated_sha256"],
        )
    else:
        result.update(
            expired_alarms=anchor.get("expired_alarms", 0) + sum(1 for _ in entries(file)),
            alarm_anchor_sha256=alarm_extend(anchor["alarm_anchor_sha256"], entries(file)),
            alarm_expired_checkpoint_seq=row["seq"],
            alarm_expired_file_sha256=row["rotated_sha256"],
        )
    return result


def validate_anchor(anchor, epoch):
    fields = {"v", "alarm_anchor_sha256", "bus_epoch", "anchor_audit_id", "expired_checkpoint_seq"}
    if anchor["expired_checkpoint_seq"]:
        fields.add("expired_file_sha256")
    if anchor.get("alarm_expired_checkpoint_seq"):
        fields.update(
            ("expired_alarms", "alarm_expired_checkpoint_seq", "alarm_expired_file_sha256")
        )
    require(set(anchor) == fields and anchor["bus_epoch"] == epoch, "anchor format")
    require(type(anchor["v"]) is int and anchor["v"] == 1, "anchor version")
    require(re.fullmatch("[0-9a-f]{64}", anchor["alarm_anchor_sha256"]), "alarm anchor")
    for key in (
        "expired_checkpoint_seq",
        "alarm_expired_checkpoint_seq",
        "expired_alarms",
        "anchor_audit_id",
    ):
        value = anchor.get(key, 0)
        require(type(value) is int and 0 <= value < 2**63, "anchor position")
