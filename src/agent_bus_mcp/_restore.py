# SPDX-License-Identifier: Apache-2.0
"""Offline recovery. Authority comes from two independently attested exports."""

import datetime
import secrets
from pathlib import Path

from . import _audit_health as health
from . import _journal as journal
from . import _paths as paths
from . import _private_io as io
from . import _schema as schema
from ._errors import check, match


def copy(source, dest):
    def chunks():
        with io.stream(source) as f:
            while chunk := f.read(1024 * 1024):
                yield chunk

    io.publish(dest, chunks())
    check(io.digest(dest) == io.digest(source))


def _prior(root, directory, credentials=False):
    files = [
        *root.glob("bus.db*"),
        *(root / "audit").glob("auth-*.jsonl*"),
        *(root / "health").glob("*.json"),
    ]
    if credentials:
        files.append(root / "profile.json")
        for name in ("auth", "listener", "ownership"):
            for path in (root / name).rglob("*"):
                check(not path.is_symlink())
                if not path.is_dir():
                    files.append(path)
    for path in sorted(files, key=lambda path: path.name == "bus.db"):
        yield "root", path.relative_to(root).as_posix(), path
    ledger = directory / "checkpoints.jsonl"
    if ledger.exists():
        yield "checkpoint", ledger.name, ledger


def empty(root, directory):
    check(not list(_prior(root, directory)), "nonempty recovery target")


def _now():
    return datetime.datetime.now(datetime.timezone.utc)


def plan_archive(root, ticket, entry, old_epoch):
    name = old_epoch or "pre-v1-" + _now().strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(4)
    directory = Path(entry["profile"]["audit_checkpoint_dir"])
    files = [
        dict(base=base, path=key, dest=f"archives/{name}/{key}", sha256=io.digest(p))
        for base, key, p in _prior(root, directory, old_epoch is not None)
    ]
    journal.save(ticket, entry, phase="archiving_prior_epoch", archive_id=name, prior=files)


def archive(root, ticket, entry):
    directory = Path(entry["profile"]["audit_checkpoint_dir"])
    for item in entry["prior"]:
        base = root if item["base"] == "root" else directory
        src = io.relative(base, item["path"])
        target = io.relative(base, item["dest"])
        match(item["dest"] == f"archives/{entry['archive_id']}/{item['path']}")
        if item["path"] == "profile.json":
            match(io.digest(src) == item["sha256"])
            if not target.exists():
                io.private(target.parent)
                copy(src, target)
        elif src.exists():
            match(io.digest(src) == item["sha256"] and not target.exists())
            io.private(target.parent)
            io.move(src, target)
        match(io.digest(target) == item["sha256"])
    empty(root, directory)
    journal.save(ticket, entry, phase="staging")


def _registry(root, profile):
    from .auth_server import AuthKeyStore

    registry = io.decode(io.load(root / "auth/auth_keys.json", limit=4 * 1024**2))
    check(registry["version"] == 1)
    AuthKeyStore.validate_records(registry["keys"])
    records = {record["key_id"]: record for record in registry["keys"]}
    for gen in profile["listener"].values():
        if gen is not None:
            check(len(io.load(root / "listener" / f"bik.{gen}")) == 32)
    for row in profile["seats"]:
        check(row["key_id"] in records)
        paths.verify_bundle(root, row, records[row["key_id"]])
    return records


def verify_store(root, profile, *, export=False):
    directory = root / "checkpoint" if export else Path(profile["audit_checkpoint_dir"])
    with schema.inspect(root / "bus.db") as conn:
        schema.integrity(conn)
        check(schema.epoch_of(conn) == profile["bus_epoch"])
        report = health.verify(conn, root / "audit", directory, health_root=root / "health")
        match((root / "health/clean_shutdown.json").exists())
        check(report == io.read(root / "health/clean_shutdown.json"))
        check(not (root / "health/blocked.json").exists())
        _registry(root, profile)
        return schema.witnesses(conn), report


def publish(root, ticket, entry):
    if entry["phase"] == "post_ddl_awaiting_genesis":
        health.finish_genesis(root, entry)
    match(entry["phase"] == "publishing")
    profile = entry["profile"]
    verify_store(root, profile)
    path = root / "profile.json"
    current = io.digest(path) if path.exists() else None
    match(current in (entry["old_sha256"], entry["new_sha256"]))
    if current != entry["new_sha256"]:
        io.persist(path, profile)
    check(paths.profile(root, profile["bus_epoch"]) == profile)
    io.remove(ticket)


def _components(root, profile):
    yield "profile.json", root / "profile.json"
    for name in ("auth", "listener", "ownership", "audit", "journal", "health"):
        for path in sorted((root / name).rglob("*")):
            check(not path.is_symlink())
            if not path.is_dir() and path.name != "checkpoints.jsonl":
                yield path.relative_to(root).as_posix(), path
    yield (
        "checkpoint/checkpoints.jsonl",
        Path(profile["audit_checkpoint_dir"]) / "checkpoints.jsonl",
    )


def _component(path, key):
    return dict(
        path=key,
        component=key.split("/")[0],
        length=path.stat().st_size,
        sha256=io.digest(path),
        owner=paths.owner(),
    )


def _quiescent(root):
    for name in ("maintenance", "repair", "rotation"):
        match(not (root / "journal" / (name + ".json")).exists())
    check(schema.preflight(root / "bus.db") == 1)
    with schema.inspect(root / "bus.db") as c:
        profile = paths.profile(root, schema.epoch_of(c))
    return profile


def backup(root, out, *, apply=False):
    profile = _quiescent(root)
    check(io.safe(out).parent == root / "backups/exports", "export destination")
    check(not out.exists() or not any(out.iterdir()))
    io.reserve(root, io.inspect_parent(out))
    if not apply:
        return verify_store(root, profile)
    with io.lease(root / ".maintenance.lock"), io.lease(root / ".generation.lock"):
        profile = _quiescent(root)
        ids, report = verify_store(root, profile)
        io.private(out)
        check(not any(out.iterdir()))
        schema.snapshot(root / "bus.db", out / "bus.db")
        files = [_component(out / "bus.db", "bus.db")]
        for key, path in _components(root, profile):
            dest = io.relative(out, key)
            io.private(dest.parent)
            copy(path, dest)
            files.append(_component(dest, key))
        manifest = out / "manifest.json"
        check(verify_store(out, profile, export=True) == (ids, report))
        check(not (root / "journal/maintenance.json").exists())
        io.persist(
            manifest,
            dict(
                v=1,
                export_id=out.name,
                build=schema.BUILD,
                source_base="3fb3a254ed5a14bbb72cd33c2120bb17e35cdfbd",
                utc=_now().isoformat(),
                generation=profile["listener"],
                bus_epoch=profile["bus_epoch"],
                user_version=1,
                registry_revision=io.digest(out / "auth/auth_keys.json"),
                checkpoint_head=report["head"],
                ids=ids,
                files=sorted(files, key=lambda item: item["path"]),
            ),
        )
        return manifest


def _verify(root, path, inventory):
    folder = path.parent
    check(path.name == "manifest.json" and folder.parent == root / "backups/exports")
    check(io.digest(path) == inventory.get(folder.name), "unattested export")
    m = io.read(path)
    check(m["v"] == m["user_version"] == 1 and m["export_id"] == folder.name)
    rows = m["files"]
    keys = [r["path"] for r in rows]
    check(keys == sorted(set(keys)))
    for row in rows:
        file = io.relative(folder, row["path"])
        check(_component(file, row["path"]) == row)
    check(
        set(keys)
        == {
            f.relative_to(folder).as_posix() for f in folder.rglob("*") if f.is_file() and f != path
        }
    )
    p = paths.validate(io.read(folder / "profile.json"), root, m["bus_epoch"])
    check(m["build"] == schema.BUILD and m["generation"] == p["listener"])
    check(m["registry_revision"] == io.digest(folder / "auth/auth_keys.json"))
    ids, report = verify_store(folder, p, export=True)
    check(ids == m["ids"] and report["head"] == m["checkpoint_head"])
    return m, p


def _effects(old, new):
    """A terminal state needs its linked notice and an actual audit witness."""
    floor = schema.witnesses(old)
    check(
        not new.execute("""
        SELECT 1 FROM messages m LEFT JOIN messages n ON n.id=m.completion_notice_id
        WHERE m.completion_notice_id IS NOT NULL AND
        (n.id IS NULL OR n.to_agent<>m.from_agent OR m.done<>1 OR n.correlation_id IS NOT m.done_correlation_id)
        LIMIT 1""").fetchone(),
        "notice lineage",
    )
    for mid, acked, done in new.execute(
        "SELECT id,acked_correlation_id,done_correlation_id FROM messages WHERE acked OR done"
    ):
        prior = old.execute(
            "SELECT acked_correlation_id,done_correlation_id FROM messages WHERE id=?", (mid,)
        ).fetchone()
        for index, corr in enumerate((acked, done)):
            if corr and (not prior or prior[index] != corr):
                check(
                    new.execute(
                        """SELECT 1 FROM auth_audit WHERE id>? AND target_message_id=?
                    AND correlation_id=? AND auth_result='ok' AND tool IN ('ack_message','complete_message')""",
                        (floor["auth_audit"], mid, corr),
                    ).fetchone(),
                    "terminal witness",
                )
    for mid, corr in new.execute(
        """SELECT id,correlation_id FROM messages WHERE id>?
            AND authenticated_from_principal NOT LIKE 'system:%'""",
        (floor["messages"],),
    ):
        check(
            new.execute(
                """SELECT 1 FROM auth_audit WHERE id>? AND correlation_id=?
            AND tool IN ('send_message','publish','send_task') AND auth_result='ok'
            AND (target_message_id=? OR target_message_id IS NULL)""",
                (floor["auth_audit"], corr, mid),
            ).fetchone(),
            "message witness",
        )


def _lineage(first, last):
    with schema.inspect(first / "bus.db") as a, schema.inspect(last / "bus.db") as b:
        check(schema.epoch_of(a) == schema.epoch_of(b))
        _effects(a, b)
        for table in ("messages", "auth_audit"):
            old = a.execute(f"SELECT * FROM {table} ORDER BY id")
            new = b.execute(f"SELECT * FROM {table} ORDER BY id")
            fields = [col[0] for col in old.description]
            for row in old:
                later = next(new, None)
                check(later is not None, "lost record")
                for key, value, current in zip(fields, row, later, strict=True):
                    if key in ("done", "acked") and not value:
                        continue
                    if value is None and (
                        key.startswith(("done_", "acked_"))
                        or key in ("result", "completion_notice_id")
                    ):
                        continue
                    check(value == current, "history changed")
    old = _registry(first, io.read(first / "profile.json"))
    new = _registry(last, io.read(last / "profile.json"))
    for kid, record in old.items():
        check(kid in new)
        for key, value in record.items():
            if key == "revoked_at" and value is None:
                continue
            if key == "expires_at" and new[kid][key] is not None:
                check(value is None or new[kid][key] <= value)
            else:
                check(value == new[kid][key], "key lineage")


def _changes(root, manifest):
    result = []
    for row in manifest["files"]:
        key = row["path"]
        if row["component"] in ("auth", "listener", "ownership", "bus.db"):
            target = io.relative(root, key)
            old = io.digest(target) if target.exists() and key != "bus.db" else None
            result.append(dict(path=key, old=old, new=row["sha256"]))
    return result


def _install(root, ticket, entry, folder):
    for item in entry["changes"]:
        path = io.relative(root, item["path"])
        current = io.digest(path) if path.exists() else None
        if current == item["new"]:
            continue
        if item["path"] == "bus.db" and current:
            with schema.inspect(path) as conn:
                match(schema.epoch_of(conn) == entry["profile"]["bus_epoch"])
            continue
        match(current is None)
        io.private(path.parent)
        copy(io.relative(folder, item["path"]), path)
        check(io.digest(path) == item["new"], "restore digest")
    schema.migrate(root / "bus.db", entry["profile"]["bus_epoch"], restore=True)
    journal.save(ticket, entry, phase="post_ddl_awaiting_genesis")


def _destination(root, profile, folder):
    if not (root / "profile.json").exists():
        empty(root, Path(profile["audit_checkpoint_dir"]))
        check(not (root / "auth/auth_keys.json").exists())
        return None
    current = _quiescent(root)
    if current["bus_epoch"] == profile["bus_epoch"]:
        match(current["audit_checkpoint_dir"] == profile["audit_checkpoint_dir"])
        _lineage(root, folder)
    return current


def restore(root, manifest, reconcile, inventory, *, apply=False):
    """Inventory is the offline operator's independent export-id to digest map."""
    schema.preflight(root / "bus.db")
    first, _ = _verify(root, manifest, inventory)
    final, profile = _verify(root, reconcile, inventory)
    check(first["utc"] <= final["utc"] and first["bus_epoch"] == final["bus_epoch"])
    _lineage(manifest.parent, reconcile.parent)
    pair = [io.digest(p) for p in (manifest, reconcile)]
    ticket = root / "journal/maintenance.json"
    receipt = root / "journal" / ("restored-" + pair[-1] + ".json")
    entry = journal.pending(ticket, {"restore"}, pair=pair)
    if not entry:
        current = _destination(root, profile, reconcile.parent)
        if receipt.exists():
            match(current is not None)
            result = io.read(receipt)
            match(result["epoch"] == current["bus_epoch"] and result["pair"] == pair)
            verify_store(root, current)
            return dict(changed=False)
        match(current is None or current["bus_epoch"] == final["bus_epoch"])
    io.reserve(root, io.inspect_parent(Path(profile["audit_checkpoint_dir"])))
    if not apply:
        return dict(changed=False, planned=True)
    with io.lease(root / ".maintenance.lock"), io.lease(root / ".generation.lock"):
        match(journal.pending(ticket, {"restore"}, pair=pair) == entry)
        if not entry:
            match(_destination(root, profile, reconcile.parent) == current)
            for key in paths.DIRECTORIES:
                io.private(root / key)
            io.private(Path(profile["audit_checkpoint_dir"]))
            profile["bus_epoch"] = secrets.token_hex(16)
            entry = journal.intent(
                "restore",
                "archiving_prior_epoch",
                profile=profile,
                pair=pair,
                old_sha256=io.digest(root / "profile.json") if current else None,
                new_sha256=io.sha(io.canonical(profile)),
                changes=_changes(root, final),
            )
            plan_archive(root, ticket, entry, current["bus_epoch"] if current else None)
        match(entry["new_sha256"] == io.sha(io.canonical(entry["profile"])))
        match(entry["profile"] == dict(profile, bus_epoch=entry["profile"]["bus_epoch"]))
        if entry["phase"] == "archiving_prior_epoch":
            archive(root, ticket, entry)
        if entry["phase"] == "staging":
            _install(root, ticket, entry, reconcile.parent)
        io.persist(
            receipt, dict(v=1, pair=pair, epoch=entry["profile"]["bus_epoch"], ids=final["ids"])
        )
        publish(root, ticket, entry)
        return dict(changed=True)
