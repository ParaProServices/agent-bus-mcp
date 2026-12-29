# SPDX-License-Identifier: Apache-2.0
"""Attested host edits. The caller supplies the launcher and RECORD digest verified at entry."""

import hashlib
import json
import math
import os
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path

from . import _journal as journal
from . import _paths as paths
from . import _private_io as io
from ._errors import Exit, ManagedError, check

__all__ = ["HostConfig", "plan", "commit", "lock_path"]


@dataclass(frozen=True)
class HostConfig:
    path: Path
    executable: Path
    installed_sha256: str
    profile: str | None = None
    harness: str = "json"
    confirm_host_closed: bool = False
    expected_host_sha256: str | None = None
    host_replan: bool = False


def _require(ok, code="host_plan_drift"):
    if not ok:
        raise ManagedError(code, Exit.CONFLICT)


def _number(token):
    value = Decimal(token)
    result = float(value) if any(c in token for c in ".eE") else int(token)
    _require(
        math.isfinite(value)
        and not (not value and value.is_signed())
        and json.dumps(result) == token,
        "host_float_precision_loss",
    )
    return result


def _decode(raw):
    try:
        json.loads(raw.decode(), parse_float=_number, parse_int=_number, parse_constant=_number)
        obj = io.decode(raw)
        check(isinstance(obj, dict) and isinstance(obj.get("mcpServers", {}), dict))
        return obj
    except ManagedError:
        raise
    except (ValueError, OverflowError, RecursionError):
        raise ManagedError("invalid_host_config") from None


def _id(info):
    return [info.st_dev, info.st_ino]


def _parent(path):
    io.safe(path)
    with io.pinned(path.parent):
        check(path.parent.resolve(strict=True) == path.parent)
        for child in path.parent.iterdir():
            if child.name.casefold() == path.name.casefold():
                _require(child.name == path.name)
        return _id(path.parent.stat())


def lock_path(path):
    key = io.sha(io.canonical([*_parent(path), os.path.normcase(path.name).casefold()]))
    return path.with_name(f".agent-bus.{key}.lock")


def _snapshot(path):
    parent = _parent(path)
    if not os.path.lexists(path):
        return b"", [parent, None]
    info = io.identity(path)
    try:
        raw = io.load(path, limit=4 * 1024**2)
    except PermissionError:
        raise ManagedError("unsafe_host_config") from None
    check(raw, "invalid_host_config")
    _require(os.path.samestat(info, io.identity(path)))
    return raw, [parent, _id(info)]


def _entry(cfg, root, seat):
    exe = io.safe(cfg.executable)
    check(exe.is_file() and exe.resolve() == exe and os.access(exe, os.X_OK), "launcher_unverified")
    check(not {"archive-v0", "uvx", "_uv_cache"}.intersection(exe.parts))
    with exe.open("rb") as source:
        actual = hashlib.file_digest(source, "sha256").hexdigest()
    check(actual == cfg.installed_sha256, "launcher_unverified")
    if cfg.profile is None:
        selector = ["--state-root", str(root)]
    else:
        check(paths.resolve_root(cfg.profile) == root)
        selector = ["--profile", cfg.profile]
    data = dict(
        command=str(exe), args=["proxy", *selector, "--seat", seat], env={"AGENT_BUS_SEAT": seat}
    )
    return _sorted(data)


def _sorted(entry):
    return json.loads(json.dumps(entry, sort_keys=True))


def _hash(entry):
    return io.sha(json.dumps(entry, sort_keys=True, separators=(",", ":")).encode())


def _render(raw, key, entry, owner):
    obj = _decode(raw) if raw else {}
    servers = obj.get("mcpServers", {})
    if entry is None and key not in servers:
        return raw, False
    if key in servers:
        owned = owner and owner["entry_sha256"] == _hash(servers[key])
        if entry is None and not owned:
            return raw, True
        _require(owned, "host_entry_conflict")
        if entry is None:
            del servers[key]
        elif entry == servers[key]:
            return raw, False
    if entry is not None:
        obj.setdefault("mcpServers", {})[key] = _sorted(entry)
    return (json.dumps(obj, ensure_ascii=False, indent=2) + "\n").encode(), False


def _intent(root, cfg, seat, owner, remove, raw, identity):
    key = "agent-bus-" + seat
    if owner:
        _require(owner["path"] == str(cfg.path) and owner["key"] == key, "host_entry_conflict")
    entry = None if remove else _entry(cfg, root, seat)
    post, conflict = _render(raw, key, entry, owner)
    entry_digest = owner["entry_sha256"] if remove else _hash(entry)
    return journal.intent(
        "host",
        "staging",
        seat=seat,
        role="seat",
        target=str(cfg.path),
        key=key,
        entry=entry,
        entry_sha256=entry_digest,
        installed_sha256=cfg.installed_sha256,
        remove=remove,
        edited=conflict,
        absent=identity[1] is None,
        identity=identity,
        old_sha256=io.sha(raw),
        new_sha256=io.sha(post),
    )


def plan(root, cfg, seat, owner, remove, apply):
    check(cfg.harness == "json" and not cfg.path.is_relative_to(root))
    check(not remove or owner)
    ticket = root / "journal/host.json"
    raw, identity = _snapshot(cfg.path)
    current = io.sha(raw)
    old = journal.pending(ticket, {"host"}, seat=seat, target=str(cfg.path), remove=remove)
    if old:
        _require(old["phase"] == "staging" and old["key"] == "agent-bus-" + seat)
        if not remove:
            _require(old["entry"] == _entry(cfg, root, seat))
    if old and current == old["new_sha256"]:
        intent = old
    else:
        intent = _intent(root, cfg, seat, owner, remove, raw, identity)
        if old and not cfg.host_replan:
            _require(current == old["old_sha256"], "host_config_conflict")
            _require(all(old[k] == v for k, v in intent.items() if k not in ("op_id", "phase")))
            intent = old
    if apply:
        _require(
            cfg.confirm_host_closed is True and cfg.expected_host_sha256 == intent["old_sha256"]
        )
    return intent


def _backup(root, entry):
    return root / "backups" / ("host-" + entry["op_id"] + ".json")


def _stage(cfg, entry):
    return cfg.path.with_name(".stage-" + entry["op_id"])


def _write(path, data):
    if not os.path.lexists(path):
        io.create(path, data)
    _require(io.load(path) == data, "host_config_conflict")


def _publish(cfg, root, entry, raw, owner):
    path = cfg.path
    _require(io.sha(raw) == entry["old_sha256"], "host_config_conflict")
    post, conflict = _render(raw, entry["key"], entry["entry"], owner)
    _require(not conflict and io.sha(post) == entry["new_sha256"])
    _write(_backup(root, entry), raw)
    stage = _stage(cfg, entry)
    try:
        _write(stage, post)
        current, identity = _snapshot(path)
        _require(current == raw and identity == entry["identity"], "host_config_conflict")
        io.move(stage, path, overwrite=not entry["absent"])
    finally:
        if stage.exists() and post.startswith(io.load(stage)):
            io.remove(stage)


def _verify(cfg, entry):
    io.sync_directory(cfg.path.parent)
    raw, identity = _snapshot(cfg.path)
    _require(
        identity[0] == entry["identity"][0] and io.sha(raw) == entry["new_sha256"],
        "host_config_conflict",
    )
    servers = _decode(raw).get("mcpServers", {})
    if entry["remove"]:
        _require(entry["key"] not in servers)
    else:
        _require(_hash(servers.get(entry["key"])) == entry["entry_sha256"])


def commit(root, cfg, entry, manifest, doc):
    """Called with the canonical host lock held through verified ownership publication."""
    ticket = root / "journal/host.json"
    owner = doc["host"]
    prior = journal.pending(ticket, {"host"}, seat=doc["seat"], target=str(cfg.path))
    if entry["edited"]:
        return False
    same = entry["old_sha256"] == entry["new_sha256"]
    if same and not prior:
        return False
    if prior and prior != entry:
        _require(cfg.host_replan)
        stale = _stage(cfg, prior)
        if stale.exists() and io.digest(stale) == prior["new_sha256"]:
            io.remove(stale)
    entry.update(backup=_backup(root, entry).name, stage=_stage(cfg, entry).name)
    journal.save(ticket, entry)
    raw, identity = _snapshot(cfg.path)
    if io.sha(raw) != entry["new_sha256"]:
        _require(identity == entry["identity"], "host_config_conflict")
        _publish(cfg, root, entry, raw, owner)
    _verify(cfg, entry)
    backup = _backup(root, entry)
    _require(io.digest(backup) == entry["old_sha256"])
    if not entry["remove"]:
        info = {k: entry[k] for k in ("key", "entry_sha256", "installed_sha256")}
        info.update(
            path=str(cfg.path),
            backup=str(backup.relative_to(root).as_posix()),
            backup_sha256=io.digest(backup),
        )
        if info["backup"] not in doc["backups"]:
            doc["backups"].append(info["backup"])
        doc["host"] = info
        io.persist(manifest, doc)
    if not entry["remove"]:
        io.remove(ticket)
    return True


def result_plan(edit):
    actions: list[str] = []
    result = dict(
        v=1,
        ok=True,
        changed=False,
        planned=False,
        actions=actions,
        removed=False,
        readiness="pending",
        host_pre_sha256=edit and edit["old_sha256"],
        host_post_sha256=edit and edit["new_sha256"],
    )
    if edit:
        result["entry"] = edit["entry"]
    return result


def recheck(current, edit):
    if edit:
        _require(
            current["new_sha256"] == edit["new_sha256"] and current["identity"] == edit["identity"]
        )


def finish_removal(root, edit):
    ticket = root / "journal/host.json"
    if edit and ticket.exists():
        match_entry = journal.pending(ticket, {"host"}, seat=edit["seat"], remove=True)
        _require(match_entry == edit or edit["edited"])
        io.remove(ticket)
