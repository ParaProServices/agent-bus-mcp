# SPDX-License-Identifier: Apache-2.0
"""Read-only diagnostics. No lock creation, recovery, registration or presence touches."""

import os
import shutil
import sqlite3
import time
from pathlib import Path

from . import _diagnostics as diag
from . import _generation, auth_client
from . import _managed_http as http
from . import _paths as paths
from . import _private_io as io
from . import _schema as schema
from . import _segments as seg
from ._errors import ManagedError, check
from .exit_wake import _proc_ctime

__all__ = ["run"]
UNKNOWN = ("unknown", "unavailable")
NA = ("na", "not_configured")
ERRORS = (auth_client.BusAuthConfigError, OSError, ValueError, TypeError, KeyError, IndexError,
          AttributeError, sqlite3.Error, StopIteration, RecursionError, OverflowError)


def _live(add, root, seat, role, tools, offline):
    names = ["proof", "identity", "grants"]
    add("service", *NA)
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
                if client.proof:
                    live_instance = client.proof[3]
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
    check(schema.preflight(root / "bus.db") == 1)
    add("schema", "pass", "schema_v1")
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
    return profile


def run(state_root, seat=None, *, role="seat", offline=False, require_tools=(), observe=0, identity=None, watcher=None):
    root = Path(state_root)
    db = root / "bus.db"
    seat = seat if seat is not None else os.environ.get("AGENT_BUS_SEAT")
    role = "seat" if role in ("cli", "interactive") else role
    start = time.monotonic()
    results = {}
    report = dict(v=1)

    def add(name, status, evidence, required=True, action="none"):
        elapsed = int(1000 * (time.monotonic() - start))
        results.setdefault(
            name, dict(id=name, status=status, evidence=evidence, required=required, elapsed_ms=elapsed, next_action=action)
        )

    try:
        check(type(observe) is int and 0 <= observe <= 3600)
        profile = _local(add, root, seat, role, identity)
        report["sqlite"] = _database(add, db, seat, profile["bus_epoch"])
        online, live_instance = _live(add, root, seat, role, require_tools, offline)
        _storage(add, root, profile, online, live_instance)
        try:
            _watch(add, db, seat, watcher, observe)
        except ERRORS:
            add("lock",*UNKNOWN)
    except (ImportError, *ERRORS) as exc:
        if not any(r["status"] == "unsafe" for r in results.values()):
            name = next((n for n in diag.ORDER[:10] if n not in results), "db")
            reason = getattr(exc, "code", None)
            if reason not in ("schema_too_new", "credential_generation_incoherent"):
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
