# SPDX-License-Identifier: Apache-2.0
"""Typed owner-only intents. Store digests and logical names, never key material."""

import re
import secrets

from . import _private_io as io
from ._errors import match

RESTORE_COORDINATOR_PHASES = {
    "quarantining_coordinator",
    "awaiting_disposition",
    "archiving_coordinator",
}
PHASES = RESTORE_COORDINATOR_PHASES | {
    "snapshot",
    "archiving_prior_epoch",
    "staging",
    "post_ddl_awaiting_genesis",
    "publishing",
    "checkpoint",
    "head",
    "anchor",
    "shifting",
    "repairing",
    "complete",
}
BASE = {
    "v", "op_id", "kind", "phase", "seat", "role", "key_id", "old_sha256", "new_sha256",
    "owned_paths", "created_dir",
}


def intent(kind, phase, **values):
    entry = dict(
        v=1,
        op_id=secrets.token_hex(16),
        kind=kind,
        phase=phase,
        seat=None,
        role=None,
        key_id=None,
        old_sha256=None,
        new_sha256=None,
        owned_paths=[],
        created_dir=False,
    )
    entry.update(values)
    return entry


def validate(path, entry):
    match(entry.keys() >= BASE and entry["phase"] in PHASES)
    if entry["phase"] in RESTORE_COORDINATOR_PHASES:
        match(entry["kind"] == "restore")
    match(entry["kind"] != "upgrade" or isinstance(entry.get("prior_bus_db_id"), str))
    match(
        type(entry["v"]) is int and entry["v"] == 1 and re.fullmatch("[0-9a-f]{32}", entry["op_id"])
    )
    match(type(entry["created_dir"]) is bool and isinstance(entry["owned_paths"], list))
    for name in entry["owned_paths"]:
        io.relative(path.parent.parent, name)
    for key in ("old_sha256", "new_sha256", "unresolved_sha256", "disposition_sha256"):
        digest = entry.get(key)
        match(digest is None or isinstance(digest, str) and re.fullmatch("[0-9a-f]{64}", digest))
    if "archive_id" in entry and entry["archive_id"] is not None:
        match(isinstance(entry["archive_id"], str) and bool(entry["archive_id"]))
    if "coordinator_archive_root" in entry and entry["coordinator_archive_root"] is not None:
        match(isinstance(entry["coordinator_archive_root"], str) and bool(entry["coordinator_archive_root"]))
    for key, required, nullable in (
        ("coordinator_seats", ("seat", "state"),
         ("raw_db_sha256", "raw_journal_sha256", "pre_recovery_bak_path")),
        ("services_archive_entries", ("path", "pre_sha256", "state"), ()),
    ):
        rows = entry.get(key)
        if rows is not None:
            match(isinstance(rows, list))
            for row in rows:
                match(isinstance(row, dict) and all(isinstance(row.get(field), str) for field in required))
                match(all(field in row and (row[field] is None or isinstance(row[field], str))
                          for field in nullable))
    return entry


def pending(path, kinds, **expected):
    if not path.exists():
        return None
    entry = validate(path, io.read(path))
    match(entry["kind"] in kinds and all(entry[k] == v for k, v in expected.items()))
    return entry


def save(path, entry, **updates):
    entry.update(updates)
    io.persist(path, validate(path, entry))
