# SPDX-License-Identifier: Apache-2.0
"""Read-only diagnostics. No lock creation, recovery, registration or presence touches."""

import math
import os
import shutil
import sqlite3
import time
from contextlib import closing
from itertools import pairwise
from pathlib import Path
from statistics import median

from . import __version__, _generation, _identity, _service, auth_client
from . import _diagnostics as diag
from . import _managed_http as http
from . import _paths as paths
from . import _private_io as io
from . import _schema as schema
from . import _segments as seg
from ._errors import ManagedError, check
from ._tether import process_birth as _proc_ctime

__all__ = ["run"]
UNKNOWN = ("unknown", "unavailable")
NA = ("na", "not_configured")
ERRORS = (auth_client.BusAuthConfigError, OSError, ValueError, TypeError, KeyError, IndexError,
          AttributeError, sqlite3.Error, StopIteration, RecursionError, OverflowError)


def _live(add, root, seat, role, tools, offline):
    names = ["proof", "identity", "grants"]
    add("route", "pass", "literal_loopback")
    if offline:
        for name in names:
            add(name, "unknown", "offline")
        return False, None
    live_instance = None
    try:
        with http.ManagedClient(root, seat, role, required=tools) as client:
            try:
                client.request()
            finally:
                live_instance = client.last_proof_instance
    except OSError:
        add("proof","fail","upstream_connection_lost")
        return False, None
    except ManagedError as error:
        index = {"whoami_mismatch": 1, "grant_insufficient": 2}.get(error.code, 0)
        for name in names[:index]:
            add(name, "pass", "verified")
        add(names[index], "unsafe" if error.exit_code == 2 else "fail", error.code)
        return index > 0, live_instance if index > 0 else None
    for name in names:
        add(name, "pass", "verified")
    return True, live_instance


def _storage(add, root, profile, online, live_instance=None):
    health = root / "health"
    cp = Path(profile["audit_checkpoint_dir"])
    try:
        free = min(shutil.disk_usage(p).free for p in (root, cp, root / "audit"))
        status = "fail" if free <= 2**28 else "warn" if free <= 2**30 else "pass"
        add("reserve", status, "low_storage" if status != "pass" else "reserve_ok")
    except OSError:
        add("reserve", *UNKNOWN)
    try:
        anchor = io.read(health / "audit-anchor.json")
        seg.validate_anchor(anchor, profile["bus_epoch"])
        rows, _ = seg.history(health, cp)
        for log in (seg.REQUEST, seg.ALARM):
            seg.retained(root / "audit" / log, rows, anchor)
        if cp.is_relative_to(root):
            add("checkpoint", "warn", "checkpoint_in_state_root")
        else:
            add("checkpoint", "pass", "checkpoint_verified")
    except ERRORS:
        add("checkpoint", "fail", "audit_checkpoint_failed")
    stopped = not (online or (health / "clean_shutdown.json").exists())
    blocked = os.path.lexists(health / "blocked.json")
    if stopped and not blocked and io.busy(root / ".maintenance.lock"):
        add("storage", "unknown", "server_active")
    elif blocked or stopped:
        add("storage", "fail", "storage_blocked", action="run_admin_verify_audit_resume")
    else:
        add("storage", "pass", "storage_available")
    missing = set(profile["security_alert_recipients"]) - {r["seat"] for r in profile["seats"]}
    if not profile["security_alert_recipients"]:
        add("alerts", "warn", "recipients_empty")
    elif missing:
        add("alerts", "warn", "recipient_unenrolled")
    else:
        add("alerts", "pass", "recipients_enrolled")
    try:
        proof_doc = io.read(health / "proof.json")
        if live_instance is not None and proof_doc.get("instance_id") != live_instance:
            add("proof_drops", "unknown", "proof_instance_mismatch")
        else:
            add("proof_drops", *diag.proof(proof_doc, time.time()))
    except ERRORS:
        add("proof_drops", *UNKNOWN)


def _seen(db, seat):
    return db.execute("SELECT max(last_seen) FROM poller_presence WHERE agent=?", (seat,)).fetchone()[0]


def _observe(db, seat, cfg, seconds, marker, initial):
    samples = []
    start = time.monotonic()
    clock = time.time()
    for n in range(seconds + 1):
        if n:
            time.sleep(max(0, start + n - time.monotonic()))
        with schema.inspect(db) as conn:
            samples.append(_seen(conn, seat))
        if time.monotonic() - start - n >= 1 or abs(time.time() - clock - n) >= 1:
            return UNKNOWN
        if marker() != initial:
            return UNKNOWN
    return diag.cadence(samples, cfg["interval_s"], seconds)


def _watch(add, db, seat, cfg, seconds):
    required = bool(cfg and cfg.get("required"))
    if not cfg or not os.path.lexists(Path(cfg["lock_path"])):
        add("lock", "fail" if required else "warn", "watcher_absent", required)
        for name in ("process", "cadence", "drift"):
            add(name, *NA)
        return
    lock = Path(cfg["lock_path"])
    try:
        info = io.decode(io.load(lock))
        check(info["seat"] == seat)
        pid = info["watcher_pid"]
        check(type(pid) is int and pid > 0)

        def marker():
            return io.identity(db).st_ino, io.identity(lock).st_ino, io.digest(lock), _proc_ctime(pid)

        initial = marker()
        add("lock", "pass", "owned_lock", required)
        result = diag.process(pid, info.get("watcher_ctime"), initial[-1], cfg.get("owners", 1), os.getpid())
        add("process", *result, required)
        if result[0] == "pass":
            add("cadence", *_observe(db, seat, cfg, seconds, marker, initial), required)
        else:
            add("cadence","unknown","blocked_by_process",False)
        state = io.decode(io.load(Path(cfg["state_path"])))
        installed = Path(state["executable"])
        check(io.safe(installed).resolve() == installed and installed.is_file())
        digest = io.sha(io.canonical([str(installed), state["version"], io.sha(installed.read_bytes())]))
        add("drift", *diag.drift(cfg.get("inventory_digest"), digest, time.time() > cfg["expires_at"]), required)
    except ERRORS:
        for name in ("lock", "process", "cadence", "drift"):
            add(name, *UNKNOWN, required)


def _database(add, db, seat, epoch):
    with schema.inspect(db) as conn:
        schema.validate(conn, True)
        schema.integrity(conn)
        check(epoch == schema.epoch_of(conn))
        source = conn.execute("select sqlite_source_id()").fetchone()[0]
        options = [r[0] for r in conn.execute("pragma compile_options")]
        read = conn.execute("SELECT max(last_read_ts) FROM presence WHERE agent=?", (seat,)).fetchone()[0]
        poll = _seen(conn, seat)
        ack, done = conn.execute("SELECT max(acked),max(done) FROM messages WHERE to_agent=?", (seat,)).fetchone()
    for name, seen in zip(diag.ORDER[-6:], (read, poll, None, None, ack, done), strict=True):
        if seen:
            add(name, "pass", name, False)
        else:
            add(name, "unknown", "no_evidence", False)
    add("db", "pass", "integrity_verified")
    return dict(version=sqlite3.sqlite_version, source_id=source, compile_options=options, backport="unknown")


def _local(add, root, seat, role, identity):
    with io.pinned(root):
        profile = io.read(root / "profile.json")
        paths.validate(profile, root, profile["bus_epoch"])
    add("paths", "pass", "owner_verified")
    check(schema.preflight(root / "bus.db") == schema.SCHEMA_VERSION)
    add("schema", "pass", f"schema_v{schema.SCHEMA_VERSION}")
    if identity is None:
        from ._identity import guard

        identity = guard
    meta = identity()
    check(meta is not False)
    add("package", "pass", "package_verified")
    collision = isinstance(meta, dict) and meta.get("collisions")
    add("collisions", "warn" if collision else "pass", "path_collision" if collision else "clear")
    version = sqlite3.sqlite_version_info
    fixed = version >= (3, 51, 3) or version[:2] in ((3, 44), (3, 50)) and version[2] >= {44: 6, 50: 7}[version[1]]
    add("sqlite", "pass" if fixed else "warn", "fixed_build" if fixed else "wal_reset_exposure")
    check(seat and seat == os.environ.get("AGENT_BUS_SEAT"))
    paths.seat_name(seat)
    add("anchor", "pass", "anchor_verified")
    files = paths.role_paths(root, seat, role)
    for name, path in zip(("token", "sidecar", "pin"), files, strict=True):
        if not path.exists():
            add(name, "unsafe", dict(token="token_file_missing", sidecar="sidecar_missing", pin="listener_pin_missing")[name])
            raise ManagedError("missing")
        check(io.load(path))
        add(name, "pass", "protected")
    creds = http.snapshot(root, seat, role, http.Deadline())
    row = next(r for r in profile["seats"] if r["key_id"] == creds.kid)
    paths.verify_bundle(root, row, _generation._registry(root, row))
    add("generation", "pass", "coherent")
    return profile, meta


def run(state_root, seat=None, *, role="seat", offline=False, require_tools=(), observe=0, identity=None, watcher=None):
    root = Path(state_root)
    db = root / "bus.db"
    seat = seat if seat is not None else os.environ.get("AGENT_BUS_SEAT")
    role = "seat" if role in ("cli", "interactive") else role
    start = time.monotonic()
    results: dict[str, dict[str, str | int | bool]] = {}
    report = dict(v=1)

    def add(name, status, evidence, required=True, action="none"):
        elapsed = int(1000 * (time.monotonic() - start))
        results.setdefault(
            name, dict(id=name, status=status, evidence=evidence, required=required, elapsed_ms=elapsed, next_action=action)
        )

    try:
        check(type(observe) is int and 0 <= observe <= 3600)
        profile, meta = _local(add, root, seat, role, identity)
        try:
            _service_check(add, root, profile, offline)
        except (ManagedError, *ERRORS) as exc:
            evidence = "service_foreign_conflict" if getattr(exc, "code", None) == "service_foreign_conflict" else "service_receipt_invalid"
            add("service", "unsafe", evidence)
        online, live_instance = _live(add, root, seat, role, require_tools, offline)
        try:
            if watcher is not None and "lock_path" in watcher:
                _watch(add, db, seat, watcher, observe)
            else:
                _canonical_watch(add, root, profile, seat, bool(watcher and watcher.get("required")), observe, meta)
        except (ManagedError, *ERRORS):
            add("lock", *UNKNOWN, bool(watcher and watcher.get("required")))
        report["sqlite"] = _database(add, db, seat, profile["bus_epoch"])
        _storage(add, root, profile, online, live_instance)
    except (ImportError, *ERRORS) as exc:
        if not any(r["status"] == "unsafe" for r in results.values()):
            name = next((n for n in diag.ORDER[:10] if n not in results), "db")
            reason = getattr(exc, "code", None)
            if reason not in ("schema_too_new", "fts5_unavailable", "credential_generation_incoherent"):
                reason = "credential_generation_incoherent" if name == "generation" else "invalid_state"
            wal = name in ("schema", "db") and (root / "bus.db-wal").exists()
            if (
                getattr(exc, "code", None) == "bus_busy"
                or str(exc).startswith("unstable")
                or (wal and isinstance(exc, (OSError, auth_client.BusAuthConfigError)))
            ):
                add(name, *UNKNOWN)
            else:
                add(name, "unsafe", reason)
    cause = next((n for n, r in results.items() if r["required"] and r["status"] in ("unsafe", "fail", "unknown")), "paths")
    for name in diag.ORDER:
        add(name, "unknown", "blocked_by_" + cause, False)
    rows = [results[n] for n in diag.ORDER]
    return dict(report, checks=rows, exit=diag.exit_code(rows))

def _advisory(path):
    try:
        raw = io.load(path, limit=65536)
    except FileNotFoundError:
        return None, None
    try:
        value = io.decode(raw)
    except ERRORS:
        value = {}
    return io.sha(raw), value if isinstance(value, dict) else {}


def _watch_snapshot(db, *, details):
    from . import _coordinator as coord

    with closing(coord.open_coordinator_ro(db)) as conn:
        conn.execute("BEGIN")
        catalog = {row[0] for row in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not catalog:
            return None
        meta = dict(conn.execute("SELECT key,value FROM coordinator_meta"))
        leases = _sqlite_rows(conn, "SELECT * FROM writer_lease")
        if not meta.get("first_arm_committed") and not leases:
            return None
        rotation = conn.execute("SELECT * FROM rotation_intent").fetchone()
        witness = (meta["state_rev"], tuple(rotation) if rotation else None)
        if not details:
            return witness
        if len(leases) != 1 or rotation is None:
            raise ManagedError("coordinator_corrupt", 2)
        streams = dict(conn.execute("SELECT stream_key,last_emitted_id FROM stream_cursors"))
        logs = _sqlite_rows(conn, "SELECT * FROM log_state")
        return witness, meta, leases[0], streams, logs


def _sqlite_rows(conn, query):
    cursor = conn.execute(query)
    names = [column[0] for column in cursor.description]
    return [dict(zip(names, row, strict=True)) for row in cursor]


def _committed_evidence(log_path, epoch, seat, machine, streams, logs):
    from . import _coordinator as coord
    from . import _wake_log as wake

    targets = {"directed": streams.get("directed", 0), "broadcast": streams.get("broadcast", 0)}
    if not any(targets.values()):
        return False
    found = False
    for row in logs:
        data = coord.FileIdentity(*(row[key] for key in
                                  ("file_dev", "file_ino", "committed_size", "head_len", "head_sha256")))
        if data.committed_size <= 0:
            continue
        path = log_path if row["log_role"] == "current_log" else log_path.with_suffix(".log.1")
        offset = 0
        while offset < data.committed_size:
            extent = wake.read_extent(path, data, offset, epoch, seat, machine)
            if not extent:
                raise wake.SnapshotMismatch
            for _, record in extent:
                found |= targets[record["delivery"]] in record["message_ids"]
            offset = extent[-1][0]
    return found


def _stable_watch(root, profile, seat):
    from . import _coordinator as coord
    from . import _wake_log as wake

    epoch = profile["bus_epoch"]
    directory = coord.seat_dir(root, epoch, seat)
    db = directory / "coordinator.sqlite3"
    log_path = directory / f"buswatch-{seat}.log"
    mirror_path = directory / f"buswatch-{seat}.lock"
    state_path = directory / "state.json"
    if not os.path.lexists(directory):
        return None
    with io.pinned(directory):
        pass
    for attempt in range(3):
        if attempt:
            time.sleep(0.05)
        snap = _watch_snapshot(db, details=True) if os.path.lexists(db) else None
        if snap is None:
            if any(directory.glob(f"{log_path.name}*")):
                raise ManagedError("corrupt_coordinator_seat_state", 2)
            return None
        witness, meta, lease, cursors, logs = snap
        coord.verify_coordinator_meta(meta, state_root=root, bus_epoch=epoch, seat=seat,
                                      bus_db_id=coord.bus_db_identity(root))
        if witness[1][1] == "renaming":
            continue
        digest, mirror = _advisory(mirror_path)
        state_digest, _ = _advisory(state_path)
        scan_error = None
        try:
            observed = _committed_evidence(log_path, epoch, seat, lease["authorized_machine"], cursors, logs)
        except wake.SnapshotMismatch:
            continue
        except (ManagedError, *ERRORS) as exc:
            scan_error = exc
            observed = False
        if (
            _watch_snapshot(db, details=False) != witness or _advisory(mirror_path)[0] != digest
            or _advisory(state_path)[0] != state_digest
        ):
            continue
        if scan_error is not None:
            raise scan_error
        return db, lease, mirror, observed
    raise ManagedError("watcher_snapshot_inconsistent", 4)


def _watch_drift(root, lease, meta):
    try:
        executable = Path(meta["executable"])
        lease_exec = lease.get("executable")
        if (
            not isinstance(lease_exec, str) or not lease_exec
            or _identity._norm_path(Path(lease_exec)) != _identity._norm_path(executable)
            or lease["version"] != __version__
            or lease["installed_sha256"] != _service._file_sha(executable)
        ):
            return "fail", "install_drift"
        registry = io.read(root / "auth/auth_keys.json")
        record = next(row for row in registry["keys"] if row["key_id"] == lease["key_id"])
        if (
            record["client_class"] not in auth_client.expected_server_roles_for(lease["role"])
            or record["machine"] != lease["authorized_machine"]
        ):
            return "unsafe", "role_binding_mismatch"
        expires = record.get("expires_at")
        now = time.time()
        if record.get("revoked_at") is not None or expires is not None and expires <= now:
            return "unsafe", "watcher_key_inactive"
        if expires is not None and expires - now < 7 * 86400:
            return "warn", "key_expiring_soon"
        return "pass", "inventory_match"
    except (ManagedError, *ERRORS):
        return "unknown", "inventory_missing"


def _cycle_samples(db, writer_gen):
    from . import _coordinator as coord

    with closing(coord.open_coordinator_ro(db)) as conn:
        return conn.execute(
            "SELECT cycle_seq,outcome,finished_at_mono,finished_at_wall FROM cycle_log "
            "WHERE writer_gen=? ORDER BY cycle_seq", (writer_gen,),
        ).fetchall()


def _watch_cadence(db, lease, seconds):
    if not seconds:
        return "unknown", "insufficient_samples", False
    interval = lease["interval_s"]
    if lease["lease_state"] == "blocked_sink":
        return "fail", "blocked_sink", True
    if not isinstance(interval, (int, float)) or not interval > 0:
        return "unknown", "insufficient_samples", True
    began = time.monotonic()
    wall = time.time()
    deadline = began + seconds
    baseline = _cycle_samples(db, lease["writer_gen"])
    boundary = baseline[-1][0] if baseline else 0
    rows = {}
    if baseline:
        rows[boundary] = baseline[-1]
    while time.monotonic() < deadline:
        time.sleep(max(0, min(interval, 1.0, deadline - time.monotonic())))
        now = time.monotonic()
        if abs(time.time() - wall - (now - began)) >= 1.0:
            return "unknown", "clock_regression", True
        for row in _cycle_samples(db, lease["writer_gen"]):
            seq = row[0]
            if seq < boundary:
                continue
            if seq in rows and rows[seq] != row:
                return "fail", "cadence_duplicate", True
            rows[seq] = row
    ordered = list(rows.values())
    if any(not math.isfinite(row[2]) or row[2] > time.monotonic() or row[3] > time.time() for row in ordered):
        return "unknown", "clock_regression", True
    if any(row[1] == "blocked_sink" for row in ordered):
        return "fail", "blocked_sink", True
    if any(row[1] == "transient_retry" for row in ordered):
        return "warn", "transient_retry", False
    gaps = [b[2] - a[2] for a, b in pairwise(ordered)]
    if any(gap < 0 for gap in gaps):
        return "unknown", "clock_regression", True
    if any(gap == 0 for gap in gaps):
        return "fail", "cadence_duplicate", True
    if len(gaps) < 3:
        return "unknown", "insufficient_samples", True
    ratio = median(gaps) / interval
    if ratio < 0.5:
        return "fail", "cadence_overactive", True
    if ratio > 2.0 or time.monotonic() - ordered[-1][2] > 2.0 * interval:
        return "fail", "cadence_stale", True
    return "pass", "healthy", True


def _canonical_watch(add, root, profile, seat, required, seconds, meta):
    try:
        snap = _stable_watch(root, profile, seat)
    except sqlite3.Error as exc:
        from . import _coordinator as coord

        error = coord.classify_sqlite_error(exc)
        add("lock", "unsafe" if error.exit_code == 2 else "unknown", error.code, True)
        return
    except ManagedError as exc:
        add("lock", "unsafe" if exc.exit_code == 2 else "unknown", exc.code,
            required if exc.code == "watcher_snapshot_inconsistent" else True)
        return
    except (PermissionError, auth_client.BusAuthConfigError):
        add("lock", "unsafe", "coordinator_inaccessible", True)
        return
    except (KeyError, TypeError, ValueError):
        add("lock", "unsafe", "coordinator_corrupt", True)
        return
    except OSError:
        add("lock", "unknown", "coordinator_io_error", True)
        return
    if snap is None:
        _watch(add, root / "bus.db", seat, {"required": required, "lock_path": root / "coordinator/.absent"}, seconds)
        return
    db, lease, mirror, observed = snap
    if observed:
        add("watcher_observed", "pass", "watcher_observed", False)
    state = lease["lease_state"]
    idle = state in {"idle", "idle_once"} and lease["active_token"] is None
    if idle:
        add("lock", "fail" if required else "pass", "required_watcher_idle" if required else state, required)
        add("process", "fail" if required else "na", "not_running", required)
        add("cadence", "na", "not_running", False)
        add("drift", *_watch_drift(root, lease, meta), required)
        return
    if state not in {"active", "blocked_sink"} or not lease["active_token"]:
        add("lock", "unsafe", "coordinator_corrupt", True)
        return
    pid, birth = lease["worker_pid"], lease["worker_birth"]
    live = _service._process(dict(pid=pid, birth=birth))
    if live != "live" or pid == os.getpid():
        if live == "inaccessible":
            add("lock", "unknown", "process_inaccessible", True)
            add("process", "unknown", "process_inaccessible", True)
        else:
            add("lock", "fail", "mirror_inconsistent", True)
            reason = "duplicate_owner" if pid == os.getpid() else "pid_reused" if live == "reused" else "dead_owner"
            add("process", "fail", reason, True)
        add("cadence", "unknown", "blocked_by_process", False)
    else:
        fields = dict(
            writer_gen=lease["writer_gen"], watcher_pid=pid, watcher_ctime=int(birth),
            seat=seat, bus_epoch=profile["bus_epoch"], interval_s=lease["interval_s"],
        )
        if mirror is None:
            add("lock", "warn", "mirror_missing", False)
        elif any(mirror.get(key) != value for key, value in fields.items()):
            add("lock", "warn", "mirror_lag", False)
        else:
            add("lock", "pass", state, False)
        add("process", "pass", "live_owner", True)
        try:
            add("cadence", *_watch_cadence(db, lease, seconds))
        except (ManagedError, *ERRORS):
            add("cadence", "unknown", "watcher_snapshot_inconsistent", True)
    add("drift", *_watch_drift(root, lease, meta), True)


def _service_check(add, root, profile, offline):
    def report(status, evidence, required):
        add("service", status, evidence, required)

    view = _service.inspect_state(root, profile, offline)
    state = view.state
    if not view.has_install_evidence:
        return report("na", "not_configured", False)
    if view.foreign or view.epoch_mismatch or view.identity_drift:
        evidence = "service_foreign_conflict" if view.foreign else (
            "service_epoch_mismatch" if view.epoch_mismatch else "service_identity_drift"
        )
        return report("unsafe", evidence, True)
    if view.journal and view.journal["phase"] != "installed_unverified":
        return report("fail", "service_journal_pending", True)
    if view.blocked:
        return report("fail", "service_blocked", True)
    if not view.available:
        return report("unknown", "service_backend_unavailable", not offline)
    if state == "running":
        return report("warn" if offline else "pass", "service_running_local_only" if offline else "service_running", False)
    if state == "running_probe_unavailable":
        return report("unknown", "service_probe_unavailable", True)
    if state in {"running_probe_failed", "no_live_keys", "starting_error"}:
        return report("fail", "service_starting_error" if state == "starting_error" else "service_probe_failed", True)
    if state in {"activating_backoff", "starting"}:
        return report("warn", "service_" + state, False)
    receipt = (view.receipt or {}).get("state")
    if not view.manager_running and receipt in {"exhausted", "refused", "stop_uncertain", "conflict"}:
        return report("fail", "service_" + receipt, True)
    if (
        view.managed and view.managed.get("verified") is False and view.supervisor is None
        and not (root / "services/last_stop.json").exists() and receipt is None
    ):
        return report("warn", "service_installed_not_started", False)
    if state == "disabled_or_masked":
        return report("warn", "service_disabled_or_masked", False)
    if not view.manager_running and _service.is_clean_stop_for_current_attempt(root, profile):
        if view.foreground:
            return report("warn", "service_stopped_foreground_active", False)
        return report("fail", "service_stopped", True)
    return report("fail", "service_stopped_unclean", True)
