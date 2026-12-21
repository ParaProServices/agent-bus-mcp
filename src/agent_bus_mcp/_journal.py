# SPDX-License-Identifier: Apache-2.0
"""Typed owner-only intents. Store digests and logical names, never key material."""

import re
import secrets

from . import _private_io as io
from ._errors import match

PHASES = {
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
BASE = set(
    "v op_id kind phase seat role key_id old_sha256 new_sha256 owned_paths created_dir".split()
)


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
    match(BASE <= entry.keys() and entry["phase"] in PHASES)
    match(
        type(entry["v"]) is int and entry["v"] == 1 and re.fullmatch("[0-9a-f]{32}", entry["op_id"])
    )
    match(type(entry["created_dir"]) is bool and isinstance(entry["owned_paths"], list))
    for name in entry["owned_paths"]:
        io.relative(path.parent.parent, name)
    for key in ("old_sha256", "new_sha256"):
        match(entry[key] is None or re.fullmatch("[0-9a-f]{64}", entry[key]))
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
