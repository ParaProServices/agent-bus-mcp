# SPDX-License-Identifier: Apache-2.0
"""Offline recovery. Authority comes from two independently attested exports."""

import datetime
import hashlib
import os
import re
import secrets
import sqlite3
import time
from collections import defaultdict, deque
from contextlib import ExitStack, closing
from pathlib import Path

from . import _audit_health as health
from . import _coordinator as coord
from . import _journal as journal
from . import _paths as paths
from . import _private_io as io
from . import _schema as schema
from ._errors import Exit, ManagedError, check, match, require_present

_SERVICE_HANDOFF_HOOK = None


def register_service_handoff_hook(hook):
    global _SERVICE_HANDOFF_HOOK
    _SERVICE_HANDOFF_HOOK = hook


def _service_identifier(root) -> tuple[str, str]:
    raw = str(io.safe(root))
    canonical = os.path.normcase(os.path.normpath(os.path.realpath(raw))) if os.name == "nt" else os.path.realpath(raw)
    sha8 = hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:8]
    slug = re.sub(r"[^a-z0-9]+", "-", os.path.basename(canonical).lower()).strip("-")[:32] or "default"
    return slug, sha8


def _check_lone_live_supervisor(root):
    """Check the supervisor receipt under the runtime fence even without manager definitions."""
    sup_path = root / "services" / "supervisor.json"
    if not sup_path.exists():
        return
    from . import _tether as tether

    try:
        sup = io.read(sup_path)
    except Exception as exc:
        raise ManagedError("supervisor_receipt_unreadable", Exit.UNKNOWN) from exc
    try:
        if not isinstance(sup, dict):
            raise ValueError
        pid = sup.get("supervisor_pid", sup.get("pid"))
        birth = sup.get("supervisor_birth", sup.get("birth"))
        if (
            type(pid) is not int or not 0 < pid < 2**31
            or birth is None or tether.parse_birth(birth) <= 0
        ):
            raise ValueError
        state = tether.inspect_process(pid, birth)
    except (TypeError, ValueError, OSError) as exc:
        raise ManagedError("supervisor_receipt_unreadable", Exit.UNKNOWN) from exc
    if state == "live":
        raise ManagedError("service_supervisor_running", Exit.CONFLICT)
    if state == "inaccessible":
        raise ManagedError("service_supervisor_inaccessible", Exit.UNKNOWN)


def _service_handoff_check(root, profile, entry=None):
    _check_lone_live_supervisor(root)
    if _SERVICE_HANDOFF_HOOK is not None:
        return _SERVICE_HANDOFF_HOOK(root, profile)
    # Earlier releases delegated unversioned markers to an optional hook.
    marker = root / "services/managed.json"
    if marker.exists() and io.read(marker) == {"v": 1}:
        raise ManagedError("service_handoff_hook_unregistered", Exit.UNKNOWN)
    from . import _service

    prior_marker = None
    if entry and not marker.exists():
        row = next((row for row in (entry["services_archive_entries"] or []) if row["path"] == "services/managed.json"), None)
        if row is not None:
            archived = io.relative(root, f"archives/{entry['archive_id']}/{row['path']}")
            match(io.digest(archived) == row["pre_sha256"])
            prior_marker = io.read(archived)
    return _service.check_restore_quiescence(root, profile, archived_marker=prior_marker)


def _log_path(sdir, role):
    return sdir / (f"buswatch-{sdir.name}.log" + (".1" if role == "rotated_1" else ""))


def _effective_logs(conn, sdir, *, allow_drift):
    rows = {
        r[0]: coord.FileIdentity(*r[1:])
        for r in conn.execute(
            "SELECT log_role,file_dev,file_ino,committed_size,head_len,head_sha256 FROM log_state"
        )
    }
    check(set(rows) == {"current_log", "rotated_1"}, "corrupt_coordinator_seat_state")
    rotation = conn.execute(
        "SELECT state,src_dev,src_ino,src_committed_size,src_head_len,src_head_sha256 "
        "FROM rotation_intent WHERE singleton=1"
    ).fetchone()
    if rotation and rotation[0] == "renaming":
        _, rows["current_log"], rows["rotated_1"] = coord.resolve_dead_writer_renaming(
            sdir, sdir.name, rows["current_log"], rows["rotated_1"],
            coord.FileIdentity(*rotation[1:]), allow_drift=allow_drift,
        )
    for role, fid in rows.items():
        if fid.file_ino == 0:
            check(fid == coord.FileIdentity(0, 0, 0, 0, ""), "corrupt_coordinator_seat_state")
        else:
            check(
                coord.physical_file_matches_witness(_log_path(sdir, role), fid, allow_drift=allow_drift),
                "coordinator_identity_mismatch",
            )
    return rows


def _cursor_mapping(conn, sdir, logs, *, allow_drift):
    result = {}
    for cid, dev, ino, offset, head_len, head_sha in conn.execute(
        "SELECT consumer_id,file_dev,file_ino,byte_offset,head_len,head_sha256 FROM consumer_cursors"
    ):
        if ino == 0:
            check(dev == offset == head_len == 0 and head_sha == "", "restore_copied_cursor_ambiguous")
            result[cid] = ["sentinel", 0]
            continue
        exact, copied = [], []
        for role, fid in logs.items():
            if not fid.file_ino or not 0 <= offset <= fid.committed_size:
                continue
            if (fid.head_len, fid.head_sha256) != (head_len, head_sha):
                continue
            with io.stream_shared_ro(_log_path(sdir, role)) as f:
                if offset:
                    f.seek(offset - 1)
                    if f.read(1) != b"\n":
                        continue
            if (fid.file_dev, fid.file_ino) == (dev, ino):
                exact.append(role)
            copied.append(role)
        matches = exact or (copied if allow_drift else [])
        check(len(matches) == 1, "restore_copied_cursor_ambiguous")
        result[cid] = [matches[0], offset]
    return result


def _backup_coordinator_ro(root, out, profile, *, allow_device_drift=False):
    """Non-destructive read-only coordinator snapshot (never creates missing locks/dirs)."""
    croot = coord.coordinator_root(root)
    barrier = coord.barrier_lock_path(root)
    if not croot.exists():
        return []
    check(barrier.exists(), "coordinator_barrier_missing")
    files = []
    ep16 = coord.epoch16(profile["bus_epoch"])
    ep_dir = croot / ep16
    bus_id = coord.bus_db_identity(root)
    with ExitStack() as stack:
        stack.enter_context(io.lease_retry(barrier, deadline=time.perf_counter() + 1.0, create_file=False))
        if not ep_dir.exists():
            return []
        seats = _seat_dirs(ep_dir)
        for sdir in seats:
            for lname in (".writer.lock", ".waiter.lock"):
                lp = sdir / lname
                if lp.exists():
                    stack.enter_context(io.lease_retry(lp, deadline=time.perf_counter() + 0.05, create_file=False))
        for sdir in seats:
            cdb = sdir / "coordinator.sqlite3"
            coord._refuse_foreign_wal_sidecars(cdb)
            if not cdb.exists():
                continue
            if io.identity(cdb).st_size == 0:
                with io.stream_shared_ro(cdb):
                    _check_uninitialized_seat(sdir)
                continue
            with (
                io.pinned(root),
                closing(coord.open_coordinator_ro(cdb, busy_timeout_ms=500)) as src,
            ):
                try:
                    meta = dict(src.execute("SELECT key, value FROM coordinator_meta"))
                    coord.verify_coordinator_meta(
                        meta,
                        state_root=root,
                        bus_epoch=profile["bus_epoch"],
                        seat=sdir.name,
                        bus_db_id=bus_id,
                        allow_device_drift=allow_device_drift,
                    )
                    logs = _effective_logs(src, sdir, allow_drift=allow_device_drift)
                    _cursor_mapping(src, sdir, logs, allow_drift=allow_device_drift)
                    rel_db = f"coordinator/{ep16}/{sdir.name}/coordinator.sqlite3"
                    dst_db = io.relative(out, rel_db)
                    io.private(dst_db.parent)
                    io.create(dst_db)
                    with closing(sqlite3.connect(str(dst_db))) as dst:
                        src.backup(dst)
                    with io.stream(dst_db, "r+b") as f:
                        os.fsync(f.fileno())
                    files.append(_component(dst_db, rel_db))
                except sqlite3.Error as exc:
                    raise coord.classify_sqlite_error(exc) from exc
            for item in sorted(sdir.iterdir()):
                if item.is_dir() or item.name in ("coordinator.sqlite3", ".writer.lock", ".waiter.lock"):
                    continue
                if item.name.endswith(("-journal", "-wal", "-shm")):
                    continue
                rel = f"coordinator/{ep16}/{sdir.name}/{item.name}"
                dst = io.relative(out, rel)
                io.private(dst.parent)
                copy(item, dst)
                files.append(_component(dst, rel))
    return files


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
    return datetime.datetime.now(datetime.UTC)


def _archive_id(old_epoch):
    return old_epoch or "pre-v1-" + _now().strftime("%Y%m%dT%H%M%SZ") + "-" + secrets.token_hex(4)


def plan_archive(root, ticket, entry, old_epoch):
    name = entry.get("archive_id") or _archive_id(old_epoch)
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
    check(schema.preflight(root / "bus.db") in schema.MANAGED_VERSIONS)
    with schema.inspect(root / "bus.db") as c:
        profile = paths.profile(root, schema.epoch_of(c))
    return profile


def backup(root, out, *, apply=False, allow_coordinator_device_drift=False):
    profile = _quiescent(root)
    check(io.safe(out).parent == root / "backups/exports", "export destination")
    check(not out.exists() or not any(out.iterdir()))
    io.reserve(root, io.inspect_parent(out))
    if not apply:
        return verify_store(root, profile)
    with ExitStack() as locks:
        locks.enter_context(io.lease_retry(root / ".maintenance.lock", deadline=time.perf_counter(), create_file=False))
        generation = root / ".generation.lock"
        if generation.exists():
            locks.enter_context(io.lease_retry(generation, deadline=time.perf_counter(), create_file=False))
        profile = _quiescent(root)
        ids, report = verify_store(root, profile)
        io.private(out)
        check(not any(out.iterdir()))
        image = schema.snapshot(root / "bus.db", out / "bus.db")
        files = [_component(out / "bus.db", "bus.db")]
        for key, path in _components(root, profile):
            dest = io.relative(out, key)
            io.private(dest.parent)
            copy(path, dest)
            files.append(_component(dest, key))
        files.extend(
            _backup_coordinator_ro(
                root, out, profile, allow_device_drift=allow_coordinator_device_drift
            )
        )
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
                user_version=image["user_version"],
                registry_revision=io.digest(out / "auth/auth_keys.json"),
                checkpoint_head=report["head"],
                ids=ids,
                files=sorted(files, key=lambda item: item["path"]),
                **({"coordinator_device_drift": True} if allow_coordinator_device_drift else {}),
            ),
        )
        return manifest


def _verify(root, path, inventory):
    folder = path.parent
    check(path.name == "manifest.json" and folder.parent == root / "backups/exports")
    check(io.digest(path) == inventory.get(folder.name), "unattested export")
    m = io.read(path)
    check(
        m["v"] == 1
        and m["user_version"] in schema.MANAGED_VERSIONS
        and m["export_id"] == folder.name
    )
    check(schema.preflight(folder / "bus.db") == m["user_version"], "user_version mismatch")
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
    check(schema.build_patch(m.get("build")) is not None and m["generation"] == p["listener"])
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
        ver_a = a.execute("PRAGMA user_version").fetchone()[0]
        ver_b = b.execute("PRAGMA user_version").fetchone()[0]
        check(ver_a <= ver_b, "schema downgrade")
        _effects(a, b)
        for table in ("messages", "auth_audit"):
            old = a.execute(f"SELECT * FROM {table} ORDER BY id")
            new = b.execute(f"SELECT * FROM {table} ORDER BY id")
            fields = [col[0] for col in old.description]
            for row in old:
                later = require_present(next(new, None), "lost record")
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


def _seat_dirs(epoch_dir):
    if epoch_dir is None or not epoch_dir.exists():
        return []
    with io.pinned(epoch_dir):
        seats = sorted(epoch_dir.iterdir())
        for sdir in seats:
            coord.validate_wake_seat(sdir.name)
            with io.pinned(sdir):
                pass
        return seats


def lock_coordinator(locks, root, epoch_dir):
    barrier = coord.barrier_lock_path(root)
    if barrier.exists():
        locks.enter_context(io.lease_retry(barrier, deadline=time.perf_counter() + 0.15, create_file=False))
    seats = _seat_dirs(epoch_dir)
    check(not seats or barrier.exists(), "coordinator_barrier_missing")
    for sdir in seats:
        for name in (".writer.lock", ".waiter.lock"):
            lock = sdir / name
            if os.path.lexists(lock):
                locks.enter_context(io.lease_retry(lock, deadline=time.perf_counter(), create_file=False))
    return seats


def _db_sidecar(db):
    return db.with_name(db.name + "-journal")


def _digest_if_present(path):
    return io.digest(path) if os.path.lexists(path) else None


def _read_coordinator_file(path):
    if path.name == "coordinator.sqlite3-journal":
        with io.stream_shared_ro(path, sqlite_journal=True) as stream:
            return stream.read()
    return io.load(path)


def _coordinator_file_digest(path):
    if path.name == "coordinator.sqlite3-journal":
        with io.stream_shared_ro(path, sqlite_journal=True) as stream:
            return hashlib.file_digest(stream, "sha256").hexdigest()
    return io.digest(path)


def _capture_raw(sdir, root, entry):
    db = sdir / "coordinator.sqlite3"
    coord._refuse_foreign_wal_sidecars(db)
    raw_journal = _db_sidecar(db)
    captured = None
    journal_sha = None
    if os.path.lexists(raw_journal):
        check(db.exists(), "corrupt_coordinator_seat_state")
        captured = io.private(root / "journal/pre-recovery") / f"{sdir.name}-journal.bak"
        journal_sha = _atomic_noclubber_publish(
            captured, _read_coordinator_file(raw_journal), entry["op_id"]
        )
    return dict(
        seat=sdir.name, raw_db_sha256=_digest_if_present(db),
        raw_journal_sha256=journal_sha,
        pre_recovery_bak_path=captured.relative_to(root).as_posix() if captured else None,
        state="raw_captured",
    )


def _rollback_hot(db):
    if os.path.lexists(_db_sidecar(db)):
        with closing(coord.open_coordinator_rw(db, busy_timeout_ms=150)) as conn:
            conn.execute("BEGIN IMMEDIATE")
            conn.execute("SELECT count(*) FROM sqlite_master").fetchone()
            conn.rollback()
        if os.path.lexists(_db_sidecar(db)):
            # A non-hot persistent journal is not removed by a read-only rollback.
            # DELETE mode and a successful exclusive cycle certify it is obsolete.
            with closing(coord.open_coordinator_rw(db, busy_timeout_ms=150)) as conn:
                conn.execute("BEGIN EXCLUSIVE")
                check(conn.execute("PRAGMA integrity_check").fetchone() == ("ok",))
                conn.rollback()
            io.remove(_db_sidecar(db))


def _table_preimage(conn):
    return {
        name: io.sha(io.canonical(conn.execute(f"SELECT * FROM {name} ORDER BY 1").fetchall()))
        for name in ("stream_cursors", "consumer_cursors", "cycle_log")
    }


def _writer_image(conn):
    sql = "SELECT * FROM writer_lease WHERE singleton=1"
    result = conn.execute(sql)
    row = result.fetchone()
    return dict(zip((col[0] for col in result.description), row, strict=True)) if row else None


def _raw_log_image(conn):
    return conn.execute("SELECT * FROM log_state ORDER BY log_role").fetchall()


def _check_uninitialized_seat(sdir):
    check(
        not any(sdir.glob(f"buswatch-{sdir.name}.log*"))
        and not any(os.path.lexists(sdir / name) for name in ("emit_intent.json", "unresolved_emits.jsonl")),
        "corrupt_coordinator_seat_state",
    )


def _freeze_seat(root, entry, sdir, row):
    db = sdir / "coordinator.sqlite3"
    epoch = entry["dest_old_epoch"]
    if not db.exists() or db.stat().st_size == 0:
        _check_uninitialized_seat(sdir)
        row.update(state="quarantined", kind="uninitialized_empty", db_post_sha256=_digest_if_present(db))
        return
    _rollback_hot(db)
    with closing(coord.open_coordinator_ro(db)) as conn:
        if conn.execute("PRAGMA integrity_check").fetchone() != ("ok",):
            raise ManagedError("restore_coordinator_diverged", Exit.OPERATION)
        meta = dict(conn.execute("SELECT key,value FROM coordinator_meta"))
        coord.verify_coordinator_meta(
            meta, state_root=root, bus_epoch=epoch, seat=sdir.name,
            bus_db_id=coord.bus_db_identity(root), allow_device_drift=entry["allow_device_drift"],
        )
        logs = _effective_logs(conn, sdir, allow_drift=entry["allow_device_drift"])
        mapping = _cursor_mapping(conn, sdir, logs, allow_drift=entry["allow_device_drift"])
        coord.read_unresolved_emits_history(sdir, epoch=epoch, seat=sdir.name)
        coord.read_emit_intent(sdir, epoch=epoch, seat=sdir.name)
        writer = _writer_image(conn)
        if writer is None:
            check(not meta.get("first_arm_committed") and not any(f.file_ino for f in logs.values()),
                  "corrupt_coordinator_seat_state")
            _check_uninitialized_seat(sdir)
            row.update(state="quarantined", kind="uninitialized_empty", db_post_sha256=io.digest(db))
            return
        post_meta = dict(meta, epoch_state="quarantined", state_rev=str(int(meta["state_rev"]) + 1))
        post_writer = dict(
            writer, writer_gen=writer["writer_gen"] + 1, active_token=None, worker_pid=None,
            worker_birth=None, lease_state="quarantined",
        )
        row.update(
            state="ready_to_quarantine", kind="db", recovered_db_sha256=io.digest(db),
            pre_coordinator_meta=meta, pre_writer_lease=writer, expected_meta=post_meta,
            expected_writer=post_writer, table_digests=_table_preimage(conn),
            expected_logs=[[role, f.file_dev, f.file_ino, f.committed_size, f.head_len, f.head_sha256]
                           for role, f in sorted(logs.items())],
            frozen_cursor_mapping=mapping, data_files=_seat_file_digests(sdir, include_db=False),
        )


def _seat_file_digests(sdir, *, include_db=True):
    return {
        file.name: _coordinator_file_digest(file) for file in sorted(sdir.iterdir())
        if file.name not in (".writer.lock", ".waiter.lock")
        and (include_db or file.name != "coordinator.sqlite3")
    }


def _commit_quarantine(db, row):
    with closing(coord.open_coordinator_rw(db, busy_timeout_ms=150)) as conn:
        conn.execute("BEGIN IMMEDIATE")
        conn.executemany("UPDATE coordinator_meta SET value=? WHERE key=?",
                         [(row["expected_meta"][key], key) for key in ("epoch_state", "state_rev")])
        writer = row["expected_writer"]
        conn.execute(
            "UPDATE writer_lease SET writer_gen=?,active_token=NULL,worker_pid=NULL,worker_birth=NULL,"
            "lease_state='quarantined' WHERE singleton=1", (writer["writer_gen"],),
        )
        conn.executemany("INSERT OR REPLACE INTO log_state VALUES(?,?,?,?,?,?)", row["expected_logs"])
        conn.execute(
            "UPDATE rotation_intent SET state='none',op_id='',src_dev=0,src_ino=0,src_committed_size=0,"
            "src_head_len=0,src_head_sha256='' WHERE singleton=1"
        )
        conn.commit()


def _quarantine_seat(sdir, row):
    db = sdir / "coordinator.sqlite3"
    coord._refuse_foreign_wal_sidecars(db)
    if row["state"] == "quarantined":
        if row["kind"] == "uninitialized_empty":
            _check_uninitialized_seat(sdir)
        if _digest_if_present(db) != row["db_post_sha256"]:
            raise ManagedError("restore_coordinator_diverged", Exit.OPERATION)
        return
    _rollback_hot(db)
    if _seat_file_digests(sdir, include_db=False) != row["data_files"]:
        raise ManagedError("restore_coordinator_diverged", Exit.OPERATION)
    if io.digest(db) == row["recovered_db_sha256"]:
        _commit_quarantine(db, row)
    with closing(coord.open_coordinator_ro(db)) as conn:
        if (
            dict(conn.execute("SELECT key,value FROM coordinator_meta")) != row["expected_meta"]
            or _writer_image(conn) != row["expected_writer"]
            or _table_preimage(conn) != row["table_digests"]
            or [list(record) for record in _raw_log_image(conn)] != row["expected_logs"]
            or conn.execute("SELECT * FROM rotation_intent").fetchall() != [(1, "none", "", 0, 0, 0, 0, "")]
        ):
            raise ManagedError("restore_coordinator_diverged", Exit.OPERATION)
    row.update(state="quarantined", db_post_sha256=io.digest(db))


def _run_quarantine(root, ticket, entry, seats):
    rows = entry["coordinator_seats"]
    if rows is None:
        rows = [_capture_raw(sdir, root, entry) for sdir in seats]
        journal.save(ticket, entry, coordinator_seats=rows)
    match([sdir.name for sdir in seats] == [row["seat"] for row in rows])
    for sdir, row in zip(seats, rows, strict=True):
        if row["state"] == "raw_captured":
            _freeze_seat(root, entry, sdir, row)
            journal.save(ticket, entry)
    for sdir, row in zip(seats, rows, strict=True):
        _quarantine_seat(sdir, row)
        journal.save(ticket, entry)
    journal.save(ticket, entry, phase="awaiting_disposition")


def _source(origin, folder, path, span, digest):
    return dict(origin=origin, file=path.relative_to(folder).as_posix(), file_sha256=digest, byte_range=span)


def _ambiguous_emits(sdir, epoch, waiter_gen, origin, folder):
    identity = {"epoch": epoch, "seat": sdir.name}
    history = coord.read_unresolved_emits_history(sdir, **identity)
    intent = coord.read_emit_intent(sdir, **identity)
    records = [(row, "unresolved_emits.jsonl") for row in history]
    if intent and intent["proposed_waiter_gen"] > waiter_gen:
        iid = coord.compute_intent_id(intent)
        if not any(row["intent_id"] == iid for row in history):
            records.append((dict(intent, intent_id=iid), "emit_intent.json"))
    records.sort(key=lambda item: (item[0]["proposed_waiter_gen"], item[0]["end_offset"], item[0]["intent_id"]))
    for row, _ in records:
        path = _log_path(sdir, row["file_role"])
        yield dict(
            seat=sdir.name, sources=[_source(origin, folder, path, row["byte_range"], row["file_sha256"])],
            record_sha256=None, intent_id=row["intent_id"], message_ids=row["message_ids"],
            reason="possibly_emitted_uncommitted",
        )


def _wake_ids(raw, epoch, seat):
    try:
        _, separator, body = raw.partition(b"] worklist: ")
        check(separator, "corrupt_coordinator_seat_state")
        value = io.decode(body)
        ids = value["message_ids"]
        check(type(value.get("v")) is int and value["v"] == 1 and value.get("bus_epoch") == epoch)
        check(value.get("agent") == seat and value["delivery"] in ("directed", "broadcast"))
        check(isinstance(value["inbox"], str) and bool(value["inbox"]))
        check(value["delivery"] != "directed" or value["inbox"] == seat)
        check(isinstance(ids, list) and 1 <= len(ids) <= 64 and all(type(n) is int and 0 < n < 2**63 for n in ids))
        check(ids == sorted(set(ids)))
        return ids
    except (ValueError, KeyError, TypeError, RecursionError) as exc:
        raise ManagedError("corrupt_coordinator_seat_state", Exit.REFUSED) from exc


def _unconsumed_logs(sdir, folder, epoch, origin, logs, cursor):
    role, offset = cursor
    roles = ("rotated_1", "current_log") if role in ("sentinel", "rotated_1") else ("current_log",)
    for name in roles:
        path = _log_path(sdir, name)
        end = logs[name].committed_size
        start = offset if name == role else 0
        if start == end:
            continue
        file_sha = io.digest(path)
        with io.stream_shared_ro(path) as stream:
            stream.seek(start)
            while start < end:
                line = stream.readline(min(end - start, 16385))
                check(line.endswith(b"\n") and len(line) <= 16384, "corrupt_coordinator_seat_state")
                stop = start + len(line)
                yield dict(
                    seat=sdir.name, sources=[_source(origin, folder, path, [start, stop], file_sha)],
                    record_sha256=io.sha(line), intent_id=None, message_ids=_wake_ids(line, epoch, sdir.name),
                    reason="unconsumed_committed_bytes",
                )
                start = stop


def _seat_inventory(sdir, root, folder, epoch, origin, state, *, allow_drift):
    db = sdir / "coordinator.sqlite3"
    if state:
        match(_digest_if_present(db) == state["db_post_sha256"])
        if state["kind"] == "uninitialized_empty":
            _check_uninitialized_seat(sdir)
            return []
        match(_seat_file_digests(sdir, include_db=False) == state["data_files"])
    if not db.exists() or db.stat().st_size == 0:
        _check_uninitialized_seat(sdir)
        return []
    with closing(coord.open_coordinator_ro(db)) as conn:
        if origin == "export":
            meta = dict(conn.execute("SELECT key,value FROM coordinator_meta"))
            # Export payload identities are attested by manifest hashes after copying.
            coord.verify_coordinator_meta(
                meta, state_root=root, bus_epoch=epoch, seat=sdir.name,
                bus_db_id=meta.get("bus_db_id", ""), allow_device_drift=True,
            )
        logs = _effective_logs(conn, sdir, allow_drift=allow_drift)
        mapping = state["frozen_cursor_mapping"] if state else _cursor_mapping(
            conn, sdir, logs, allow_drift=allow_drift
        )
        cursor = conn.execute("SELECT waiter_gen FROM consumer_cursors WHERE consumer_id=?",
                              (coord.CONSUMER_ID,)).fetchone()
    return [
        *_unconsumed_logs(sdir, folder, epoch, origin, logs, mapping.get(coord.CONSUMER_ID, ["sentinel", 0])),
        *_ambiguous_emits(sdir, epoch, cursor[0] if cursor else 0, origin, folder),
    ]


def _merge_custody(local, exported, same_epoch):
    positions: defaultdict[tuple[str, str | None, str | None], deque[int]] = defaultdict(deque)
    for index, item in enumerate(exported):
        positions[(item["seat"], item["intent_id"], item["record_sha256"])].append(index)
    used = set()
    items = []
    for item in local:
        matches = positions[(item["seat"], item["intent_id"], item["record_sha256"])]
        if matches and same_epoch:
            index = matches.popleft()
            used.add(index)
            items.append(dict(item, source="both", sources=item["sources"] + exported[index]["sources"]))
        else:
            items.append(dict(item, source="local"))
    items.extend(dict(item, source="export") for index, item in enumerate(exported) if index not in used)
    return items


def _atomic_noclubber_publish(dest, data, op_id):
    io.private(dest.parent)
    return coord.atomic_noclubber_publish(dest, data, op_id)


def _accept_disposition(entry, archive_dir, disposition, unresolved_sha):
    expected = dict(
        v=1, archive_id=entry["archive_id"], old_epoch=entry["dest_old_epoch"],
        source_export_epoch=entry["source_export_epoch"], unresolved_sha256=unresolved_sha,
        decision="acknowledge_and_re_enumerate_from_zero",
    )
    archived = archive_dir / "disposition.json"
    coord.repair_same_op_alias(archived, entry["op_id"])
    path = archived if os.path.lexists(archived) else disposition
    try:
        value = io.read(path) if path is not None else None
        note = value.get("operator_note") if isinstance(value, dict) else None
        check(
            value == dict(expected, operator_note=note) and type(value["v"]) is int
            and isinstance(note, str) and bool(note.strip()), "operator_disposition_required",
        )
    except (ValueError, OSError, RecursionError) as exc:
        raise ManagedError("operator_disposition_required", Exit.REFUSED) from exc
    raw = io.canonical(value)
    if path == archived and disposition is not None and io.load(disposition) != raw:
        raise ManagedError("archive_destination_conflict", Exit.OPERATION)
    return _atomic_noclubber_publish(archived, raw, entry["op_id"])


def _coordinator_files(root, folder, seats, export_seats, entry):
    files = []
    for origin, base, dirs in (("local", root, seats), ("export", folder, export_seats)):
        for sdir in dirs:
            for name, digest in _seat_file_digests(sdir).items():
                path = sdir / name
                files.append(dict(
                    origin=origin, path=path.relative_to(base).as_posix(), sha256=digest,
                    dest=f"coordinator/{origin}/{sdir.parent.name}/{sdir.name}/{name}", state="pending",
                ))
    for row in entry["coordinator_seats"]:
        if row["pre_recovery_bak_path"]:
            path = row["pre_recovery_bak_path"]
            files.append(dict(origin="local", path=path, sha256=row["raw_journal_sha256"],
                              dest=f"pre-recovery/{row['seat']}-journal.bak", state="pending"))
    for row in entry["services_archive_entries"] or []:
        files.append(dict(origin="service", path=row["path"], sha256=row["pre_sha256"],
                          dest=row["path"], state="pending"))
    return files


def _inventory_disposition(root, folder, ticket, entry, seats, archive_dir, disposition):
    old, exported_epoch = entry["dest_old_epoch"], entry["source_export_epoch"]
    export_seats = _seat_dirs(folder / "coordinator" / coord.epoch16(exported_epoch))
    local = [
        item for sdir, row in zip(seats, entry["coordinator_seats"], strict=True)
        for item in _seat_inventory(sdir, root, root, old, "local", row, allow_drift=entry["allow_device_drift"])
    ]
    exported = [
        item for sdir in export_seats
        for item in _seat_inventory(sdir, root, folder, exported_epoch, "export", None, allow_drift=True)
    ]
    items = _merge_custody(local, exported, old == exported_epoch)
    unresolved_sha = disposition_sha = None
    if items:
        inventory = dict(v=1, archive_id=entry["archive_id"], old_epoch=old,
                         source_export_epoch=exported_epoch, items=items)
        raw = io.canonical(inventory)
        digest = io.sha(raw)
        match(entry.get("unresolved_sha256") in (None, digest))
        journal.save(ticket, entry, unresolved_sha256=digest)
        _atomic_noclubber_publish(root / "journal/unresolved-wakes.json", raw, entry["op_id"])
        unresolved_sha = _atomic_noclubber_publish(archive_dir / "unresolved-wakes.json", raw, entry["op_id"])
        disposition_sha = _accept_disposition(entry, archive_dir, disposition, digest)
    files = _coordinator_files(root, folder, seats, export_seats, entry)
    journal.save(ticket, entry, phase="archiving_coordinator", coordinator_files=files,
                 unresolved_sha256=unresolved_sha, disposition_sha256=disposition_sha)


def _archive_coordinator(root, folder, ticket, entry, archive_dir):
    files = entry["coordinator_files"]
    for row in files:
        src = io.relative(folder if row["origin"] == "export" else root, row["path"])
        dest = io.relative(archive_dir, row["dest"])
        if row["state"] == "pending":
            raw = _read_coordinator_file(src)
            match(io.sha(raw) == row["sha256"])
            _atomic_noclubber_publish(dest, raw, entry["op_id"])
            row["state"] = "copied"
            journal.save(ticket, entry)
        coord.repair_same_op_alias(dest, entry["op_id"])
        match(io.digest(dest) == row["sha256"])
        io.sync_directory(dest.parent)
        if row["state"] == "copied":
            row["state"] = "verified"
            journal.save(ticket, entry)
    if files or entry["unresolved_sha256"]:
        manifest: dict[str, object] = {
            key: [{k: v for k, v in row.items() if k != "state"} for row in files if row["origin"] == origin]
            for key, origin in (("local_files", "local"), ("export_files", "export"), ("services_files", "service"))
        }
        manifest.update(v=1, old_epoch=entry["dest_old_epoch"], source_export_epoch=entry["source_export_epoch"],
                        unresolved_sha256=entry["unresolved_sha256"], disposition_sha256=entry["disposition_sha256"])
        _atomic_noclubber_publish(archive_dir / "coordinator-manifest.json", io.canonical(manifest), entry["op_id"])
    for row in files:
        if row["origin"] == "export" or row["state"] == "retired":
            continue
        src = io.relative(root, row["path"])
        if os.path.lexists(src):
            match(_coordinator_file_digest(src) == row["sha256"])
            _retire(io.remove, src)
        row["state"] = "retired"
        journal.save(ticket, entry)


def _retire(operation, *args):
    try:
        if os.name == "nt":
            io.windows_retry(operation, *args)
        else:
            operation(*args)
    except OSError as exc:
        raise ManagedError("coordinator_archive_retry_required", Exit.OPERATION) from exc


def _restore_coordinator(root, folder, ticket, entry, disposition):
    old = entry["dest_old_epoch"]
    epoch_dir = coord.coordinator_root(root) / coord.epoch16(old) if old else None
    archive_dir = io.relative(root, f"archives/{entry['archive_id']}")
    with ExitStack() as locks:
        seats = lock_coordinator(locks, root, epoch_dir)
        if entry["phase"] == "quarantining_coordinator":
            _run_quarantine(root, ticket, entry, seats)
        if entry["phase"] == "awaiting_disposition":
            _inventory_disposition(root, folder, ticket, entry, seats, archive_dir, disposition)
        _archive_coordinator(root, folder, ticket, entry, archive_dir)
    for sdir in seats:
        for name in (".writer.lock", ".waiter.lock"):
            path = sdir / name
            if os.path.lexists(path):
                _retire(io.remove, path)
        _retire(sdir.rmdir)
    if epoch_dir is not None and epoch_dir.exists():
        _retire(epoch_dir.rmdir)
    unresolved = root / "journal/unresolved-wakes.json"
    if entry["unresolved_sha256"] and os.path.lexists(unresolved):
        match(io.digest(unresolved) == entry["unresolved_sha256"])
        _retire(io.remove, unresolved)
    plan_archive(root, ticket, entry, old)


def _handoff_profile(root, profile, current, entry):
    if not entry:
        return current if current else profile
    live = root / "profile.json"
    if live.exists():
        digest = io.digest(live)
        match(digest in (entry["old_sha256"], entry["new_sha256"]))
        return io.read(live)
    match(entry["old_sha256"] is None)
    return profile


def restore(root, manifest, reconcile, inventory, *, apply=False, disposition=None):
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
    current = None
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
    with (
        io.lease(root / ".maintenance.lock"),
        io.lease(root / ".generation.lock"),
        io.lease(root / ".service.lock"),
        io.lease(root / ".service_runtime.lock"),
    ):
        match(journal.pending(ticket, {"restore"}, pair=pair) == entry)
        service_files = _service_handoff_check(
            root, _handoff_profile(root, profile, current, entry), entry
        )
        if not entry:
            match(_destination(root, profile, reconcile.parent) == current)
            for key in paths.DIRECTORIES:
                io.private(root / key)
            io.private(Path(profile["audit_checkpoint_dir"]))
            old = current["bus_epoch"] if current else None
            profile["bus_epoch"] = secrets.token_hex(16)
            entry = journal.intent(
                "restore", "quarantining_coordinator", profile=profile, pair=pair,
                old_sha256=io.digest(root / "profile.json") if current else None,
                new_sha256=io.sha(io.canonical(profile)), changes=_changes(root, final),
                archive_id=_archive_id(old), dest_old_epoch=old, source_export_epoch=final["bus_epoch"],
                allow_device_drift=bool(final.get("coordinator_device_drift", False)),
                coordinator_seats=None, services_archive_entries=service_files,
            )
            journal.save(ticket, entry)
        if entry["phase"] in journal.RESTORE_COORDINATOR_PHASES:
            _restore_coordinator(root, reconcile.parent, ticket, entry, Path(disposition) if disposition else None)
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
