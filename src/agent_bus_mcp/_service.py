# SPDX-License-Identifier: Apache-2.0
"""Current-user service identity, read-only status, and transactional operations."""

from __future__ import annotations

import base64
import logging
import math
import os
import re
import secrets
import signal
import socket
import sqlite3
import stat
import sys
import tempfile
import threading
import time
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path

from . import (
    __version__,
    _audit_health,
    _generation,
    _identity,
    _paths,
    _proof,
    _schema,
    _tether,
    _wire,
)
from . import _private_io as io
from ._errors import Exit, ManagedError
from ._service_manager import Manager, Readback

LOG = logging.getLogger(__name__)
ERRORS = (ManagedError, OSError, ValueError, TypeError, KeyError, OverflowError)
_HEX32 = re.compile(r"[0-9a-f]{32}\Z")
_SIDE_KEYS = {"v", "bus_epoch", "serve_instance_id", "clean_shutdown_sha256", "stopped_at"}
_REPORT_KEYS = {"v", "bus_epoch", "audit_rows", "alarm_rows", "alarm_digest", "head", "seq", "anchor_sha256"}
_COMMIT_KEYS = {"v", "bus_epoch", "supervisor_attempt_id", "stop_op_id", "last_stop_sha256", "body_replace_margin_s"}
_TERMINAL = {"exhausted", "refused", "blocked", "stop_uncertain"}
_STATUS_CODES = {
    "unavailable": 1, "blocked": 1, "conflict": 1, "running_probe_failed": 1, "starting_error": 1,
    "no_live_keys": 2, "service_identity_drift": 2, "running_probe_unavailable": 4, "foreign_conflict": 5,
}
_ACTIONS = {"install", "uninstall", "start", "stop", "status"}


def envelope(action, state="unavailable", *, error=None, epoch=None, **fields):
    result = dict(
        v=1, ok=error is None, action=action if action in _ACTIONS else "unknown", state=state,
        changed=False, committed=False, bus_epoch=epoch, clean_stop=None, stop_op_id=None,
        serve_instance_id=None, error=error, next_action="none", foreground_command=None,
    )
    result.update(fields)
    return result


def _backend_failure(action, profile, opts):
    from . import _local

    return 1, envelope(action, error="service_backend_unavailable", epoch=profile.get("bus_epoch"),
                       foreground_command=_local.command(["agent-bus-server", "serve", *_local.selector(opts)]))


def _read(path):
    try:
        value = io.read(path)
    except FileNotFoundError:
        return None
    if not isinstance(value, dict):
        raise ManagedError("service_receipt_invalid", 2)
    return value


def _unlink(path):
    if os.path.lexists(path):
        io.remove(path)


def _best_read(path):
    try:
        return _read(path)
    except ERRORS:
        return None


def _manager(root, deadline=None):
    from ._restore import _service_identifier

    return Manager(root, *_service_identifier(root), deadline)


def _is_ephemeral(path):
    names = {part.casefold() for part in path.parts}
    if names & {"uvx", "archive-v0", "_uv_cache", "pip-build-env", "pipx-temp"}:
        return True
    if any(part.startswith(("pip-build-env-", "pipx-temp-", ".tmp")) for part in names):
        return True
    return any(path.is_relative_to(temp) for temp in {
        Path(tempfile.gettempdir()).resolve(), Path("/tmp"), Path("/var/tmp"),
        Path("/private/tmp"), Path("/private/var/folders"),
    })


def _trusted_executable_path(path):
    for candidate in (path, path.resolve(strict=True)):
        if _is_ephemeral(candidate):
            raise ManagedError("ephemeral_launcher_refused", 2)
        if not candidate.is_file():
            raise ManagedError("interpreter_unverified", 2)
        if sys.platform != "win32":
            for entry in (candidate, *candidate.parents):
                info = entry.stat()
                if info.st_uid not in (0, os.getuid()) or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
                    raise ManagedError("interpreter_unverified", 2)


def _pins(root, profile, manager, meta):
    invoked = interpreter = Path(sys.executable)
    launcher = Path(meta["executable"])
    if sys.platform != "win32" and sys.prefix != sys.base_prefix:
        canonical = Path(sys.prefix) / "bin/python"
        if canonical.is_file():
            interpreter = canonical
    if any(_is_ephemeral(path) or _is_ephemeral(path.resolve()) for path in {invoked, interpreter, launcher}):
        raise ManagedError("ephemeral_launcher_refused", 2)
    shim: dict[str, str] = {}
    if sys.platform == "win32":
        interpreter = Path(sys.prefix) / "Scripts/pythonw.exe"
        cfg = interpreter.parent.parent / "pyvenv.cfg"
        if Path(sys.prefix) == Path(sys.base_prefix) or not cfg.is_file():
            raise ManagedError("interpreter_unverified", 2)
        try:
            attrs = interpreter.lstat().st_file_attributes
        except FileNotFoundError as exc:
            raise ManagedError("interpreter_unverified", Exit.REFUSED) from exc
        if attrs & stat.FILE_ATTRIBUTE_REPARSE_POINT:
            raise ManagedError("interpreter_unverified", Exit.REFUSED)
        direct, _ = _tether.resolve_direct_python("pythonw.exe")
        target = Path(direct).resolve(strict=True)
        _trusted_executable_path(interpreter)
        shim["interpreter_shim_sha256"] = _file_sha(interpreter)
    else:
        target = interpreter.resolve(strict=True)
        if interpreter != target:
            cfg = interpreter.parent.parent / "pyvenv.cfg"
            if interpreter.parent.name != "bin" or not cfg.is_file() or cfg.is_symlink():
                raise ManagedError("interpreter_unverified", 2)
            _trusted_executable_path(cfg)
            settings = dict(line.partition("=")[::2] for line in cfg.read_text(encoding="utf-8").splitlines() if "=" in line)
            if not any(key.strip().lower() == "home" and Path(value.strip()).is_absolute() for key, value in settings.items()):
                raise ManagedError("interpreter_unverified", 2)
        _trusted_executable_path(interpreter)
    _trusted_executable_path(target)
    if not manager.executable:
        raise ManagedError("service_backend_unavailable")
    return dict(
        interpreter_path=str(interpreter), interpreter_target_sha256=_file_sha(target),
        interpreter_target_path=str(target), package_version=meta["version"],
        record_projection_sha256=meta["record_projection_sha256"],
        manager_executable_sha256=_file_sha(Path(manager.executable).resolve(strict=True)),
        effective_argv=[str(interpreter), "-I", "-m", "agent_bus_mcp.cli", "service", "_supervise", "--state-root", str(root)],
        bus_epoch=profile["bus_epoch"], **shim,
    )


def _file_sha(path):
    # System binaries are normally shared and therefore outside private state I/O.
    import hashlib

    with path.open("rb") as source:
        return hashlib.file_digest(source, "sha256").hexdigest()


def _identity_matches(root, profile, mgr, managed, meta=None):
    if not managed or managed.get("bus_epoch") != profile["bus_epoch"]:
        return False
    try:
        if meta is None:
            meta = _identity.guard(argv0=str(Path(_identity.__file__).with_name("cli.py")))
        expected = _pins(root, profile, mgr, meta)
        return expected["package_version"] == __version__ and all(managed.get(key) == value for key, value in expected.items())
    except ERRORS:
        return False


def _process(doc, pid_key="pid", birth_key="birth"):
    if doc is None:
        return "dead"
    try:
        pid = doc[pid_key]
        birth = doc[birth_key]
        if type(pid) is not int or not 0 < pid < 2**31 or _tether.parse_birth(birth) <= 0:
            return "inaccessible"
        return _tether.inspect_process(pid, birth)
    except ERRORS:
        return "inaccessible"


def _supervisor_process(doc):
    return _process(doc, "supervisor_pid", "supervisor_birth")


def _supervisor_status(root, profile, sup, state):
    status = _supervisor_process(sup)
    if status != "inaccessible" or not sup:
        return status
    epoch = profile["bus_epoch"]
    attempt = sup.get("supervisor_attempt_id")
    if sup.get("bus_epoch") != epoch or not isinstance(attempt, str) or not _HEX32.fullmatch(attempt):
        return status
    if (
        state and state.get("v") == 1 and state.get("bus_epoch") == epoch
        and state.get("supervisor_attempt_id") == attempt
        and state.get("state") in (_TERMINAL | {"stopped", "conflict"})
    ):
        return "dead"
    try:
        if _sealed_stop(root / "services", epoch, sup) is not None:
            return "dead"
    except ERRORS:
        pass
    return status


def _owned(serve, sup, profile):
    return bool(
        sup and serve and sup.get("bus_epoch") == serve.get("bus_epoch") == profile["bus_epoch"]
        and serve.get("supervisor_pid") == sup.get("supervisor_pid")
        and serve.get("supervisor_birth") == sup.get("supervisor_birth")
    )


def _local_ready(root, profile, serve, sup):
    return _owned(serve, sup, profile) and listener_ready(root, profile, serve)


def listener_ready(root, profile, serve):
    proof = _best_read(root / "health/proof.json")
    return bool(
        serve and serve.get("bus_epoch") == profile["bus_epoch"] and _process(serve) == "live"
        and serve.get("bound") == profile["bus"] and type(serve.get("instance_id")) is str
        and _HEX32.fullmatch(serve["instance_id"]) and proof and proof.get("instance_id") == serve["instance_id"]
        and not any((root / "health" / name).exists() for name in ("blocked.json", "clean_shutdown.json"))
    )


def _live_key(root, profile):
    from . import _enrollment

    rows = {row["key_id"]: row for row in _enrollment._records(root / "auth/auth_keys.json")}
    now = time.time()
    for row in profile["seats"]:
        key = rows.get(row["key_id"])
        if key and key.get("revoked_at") is None and (key.get("expires_at") is None or key["expires_at"] > now):
            return row
    return None


def _signed_probe(root, profile, serve, deadline=None):
    until = min(deadline or float("inf"), time.perf_counter() + 2.0)
    limit = _wire.PerfDeadline(until)
    row = _live_key(root, profile)
    if row is None:
        return "no_live_keys"
    try:
        pin_path = _paths.role_paths(root, row["seat"], row["role"])[2]
        generation, pin = _proof.parse_pin_document(io.load(pin_path))
        key = _generation.load_generation_view(root).get(generation)
        if generation != row["bik_gen"] or key is None or _proof.derive_pin(key, row["key_id"]) != pin:
            return "running_probe_failed"
        request = _proof.ProofRequest(row["key_id"], generation, secrets.token_bytes(32))
        family, address = _wire.authority(profile["bus"])
        with socket.socket(family) as sock:
            sock.settimeout(limit.remaining())
            sock.connect(address)
            sock.settimeout(limit.remaining())
            sock.sendall(_wire.request_bytes(profile["bus"], _proof.encode_request(request)))
            reply = _proof.parse_response(_wire.encode(_wire.read_response(sock, limit, proof=True)))
        if (
            _proof.response_is_valid(reply, pin=pin, request=request, bound=profile["bus"])
            and reply.bus_epoch.hex() == profile["bus_epoch"] and reply.instance_id.hex() == serve["instance_id"]
        ):
            return "running"
        return "running_probe_failed"
    except (TimeoutError, ConnectionError):
        return "running_probe_unavailable"
    except ERRORS as exc:
        if getattr(exc, "code", None) in {"proof_unavailable", "bus_busy", "timeout", "overload_or_closed"}:
            return "running_probe_unavailable"
        return "running_probe_failed"


def _settled_signed_probe(root, profile, serve, deadline):
    state = _signed_probe(root, profile, serve, deadline)
    if state == "running" or profile.get("listener", {}).get("retiring_gen") is None:
        return state
    until = min(deadline or float("inf"), time.perf_counter() + 1.0)
    for _ in range(10):
        remaining = until - time.perf_counter()
        if remaining <= 0:
            break
        time.sleep(min(0.1, remaining))
        if time.perf_counter() >= until:
            break
        current = io.read(root / "profile.json")
        if current["bus_epoch"] != profile["bus_epoch"] or current["bus"] != profile["bus"]:
            return "running_probe_failed"
        state = _signed_probe(root, current, serve, until)
        if state == "running":
            break
    return state


@dataclass
class Inspection:
    manager: Manager
    managed: dict | None
    journal: dict | None
    supervisor: dict | None
    serve: dict | None
    receipt: dict | None
    natives: dict
    state: str = "unavailable"
    has_install_evidence: bool = False
    foreign: bool = False
    epoch_mismatch: bool = False
    identity_drift: bool = False
    blocked: bool = False
    available: bool = False
    foreground: bool = False
    manager_running: bool = False
    supervisor_live: bool = False
    owned_serve_live: bool = False

    @property
    def main(self):
        if not self.manager.objects:
            return Readback()
        return self.natives.get(self.manager.objects[0].object_id, Readback())


def _snapshots(mgr):
    try:
        return True, mgr.snapshots()
    except ManagedError as exc:
        if exc.code == "service_foreign_conflict":
            raise
    except (OSError, ValueError, TypeError):
        pass
    return False, {obj.object_id: Readback(data=mgr.disk(obj)) for obj in mgr.objects}


def _foreign(view):
    current = view.managed.get("objects", {}) if view.managed else {}
    journal_items = {item["object_id"]: item for item in view.journal["objects"]} if view.journal else {}
    for oid, native in view.natives.items():
        disk = view.manager.digest(native.data)
        expected = current.get(oid)
        item = journal_items.get(oid)
        if item:
            allowed_disk = {item["pre_disk_sha256"], item["post_disk_sha256"]}
            allowed_effective = {item["pre_effective_sha256"], item["post_effective_sha256"]}
            if disk in allowed_disk and not native.drift and (
                not view.available or native.reload_pending or native.effective in allowed_effective
            ):
                continue
        if disk != expected and (view.available or native.data is not None) or (
            view.available and (native.drift or native.reload_pending or native.present and expected is None
                                or native.effective != expected)
        ):
            return True
    return False


def inspect_state(root, profile, offline, *, deadline=None, meta=None, archived_marker=None):
    """Read native definitions, current attempt, and optionally the signed loopback proof."""
    mgr = _manager(root, deadline)
    directory = root / "services"
    managed = _read(directory / "managed.json") or archived_marker
    journal = _read(directory / "journal.json")
    sup = _read(directory / "supervisor.json")
    state = _read(directory / "supervisor_state.json")
    serve = _read(root / "health/serve.json")
    receipt = state if (
        state and sup and state.get("supervisor_attempt_id") == sup.get("supervisor_attempt_id")
        and state.get("bus_epoch") == sup.get("bus_epoch") == profile["bus_epoch"]
    ) else None
    view = Inspection(mgr, managed, journal, sup, serve, receipt, {})
    view.has_install_evidence = managed is not None or journal is not None
    view.epoch_mismatch = managed is not None and managed.get("bus_epoch") != profile["bus_epoch"]
    view.supervisor_live = _supervisor_process(sup) == "live"
    serve_live = bool(serve and serve.get("bus_epoch") == profile["bus_epoch"] and _process(serve) == "live")
    view.owned_serve_live = serve_live and _owned(serve, sup, profile)
    view.foreground = serve_live and not view.owned_serve_live
    view.blocked = (root / "health/blocked.json").exists()
    try:
        view.available, view.natives = _snapshots(mgr)
        view.has_install_evidence |= any(row.data is not None or row.present for row in view.natives.values())
        view.foreign = _foreign(view)
    except ERRORS:
        view.foreign = True
        view.has_install_evidence = True
    view.manager_running = view.main.running or view.main.queued
    view.blocked |= view.main.blocked
    if managed and mgr.executable and not view.epoch_mismatch:
        view.identity_drift = not _identity_matches(root, profile, mgr, managed, meta)
    view.state = _state(view, root, profile, offline, deadline)
    return view


def _state(view, root, profile, offline, deadline):
    if not view.available:
        return "unavailable"
    if not view.has_install_evidence:
        return "not_installed"
    if view.foreign:
        return "foreign_conflict"
    if view.epoch_mismatch or view.identity_drift:
        return "service_identity_drift"
    if view.blocked:
        return "blocked"
    receipt = (view.receipt or {}).get("state")
    if view.manager_running:
        sup = view.supervisor
        pid_match = sup and (view.manager.platform == "win32" or view.main.pid == sup.get("supervisor_pid"))
        if view.main.running and view.supervisor_live and pid_match and _local_ready(root, profile, view.serve, sup):
            if offline:
                return "running"
            try:
                return _settled_signed_probe(root, profile, view.serve, deadline)
            except ERRORS:
                return "running_probe_failed"
        if view.supervisor_live and receipt == "activating_backoff":
            return receipt
        return "starting_error" if receipt in _TERMINAL else "starting"
    if receipt == "conflict":
        return receipt
    return "disabled_or_masked" if not view.main.enabled else "installed_stopped"


def _finite(value, minimum, maximum):
    try:
        return type(value) in (float, int) and math.isfinite(value) and minimum <= value <= maximum
    except (ValueError, TypeError, OverflowError):
        return False


def _instance_evidence(root, epoch, instance, *, spawned_at=0):
    clean = root / "health/clean_shutdown.json"
    doc = _read(root / "health/clean_shutdown.instance.json")
    report = _read(clean)
    if (
        report is not None and set(report) == _REPORT_KEYS and report["v"] == 1 and report["bus_epoch"] == epoch
        and doc is not None and set(doc) == _SIDE_KEYS and doc["v"] == 1 and doc["bus_epoch"] == epoch
        and _finite(doc["stopped_at"], spawned_at, float("inf"))
        and isinstance(doc["serve_instance_id"], str) and _HEX32.fullmatch(doc["serve_instance_id"])
        and (instance is None or doc["serve_instance_id"] == instance) and doc["clean_shutdown_sha256"] == io.digest(clean)
    ):
        return doc
    return None


def _valid_report(root, profile):
    with _schema.inspect(root / "bus.db") as conn:
        report = _audit_health.verify(conn, root / "audit", Path(profile["audit_checkpoint_dir"]), health_root=root / "health")
    return report["bus_epoch"] == profile["bus_epoch"] and report == _read(root / "health/clean_shutdown.json")


def _sealed_stop(directory, epoch, sup):
    body_path = directory / "last_stop.json"
    body = _read(body_path)
    commit = _read(directory / "last_stop.commit.json")
    if not body or not commit or set(commit) != _COMMIT_KEYS:
        return None
    if (
        sup.get("bus_epoch") != epoch or body.get("bus_epoch") != epoch or commit["bus_epoch"] != epoch
        or not isinstance(sup.get("supervisor_attempt_id"), str)
        or not _HEX32.fullmatch(sup["supervisor_attempt_id"])
        or body.get("supervisor_attempt_id") != sup["supervisor_attempt_id"]
        or commit["supervisor_attempt_id"] != sup["supervisor_attempt_id"]
        or "stop_op_id" not in body or commit["stop_op_id"] != body["stop_op_id"]
        or body.get("certified") is not True or body.get("deadline_exceeded") is not False
        or commit["v"] != 1 or body.get("v") != 1
        or commit["last_stop_sha256"] != io.digest(body_path)
        or not _finite(commit["body_replace_margin_s"], 0.02, 120.0)
    ):
        return None
    return body


def is_clean_stop_for_current_attempt(root, profile):
    directory = root / "services"
    epoch = profile["bus_epoch"]
    try:
        sup = _read(directory / "supervisor.json")
        if sup is None:
            return _valid_report(root, profile)
        body = _sealed_stop(directory, epoch, sup)
        if body is None:
            return False
        if body.get("had_live_child") is False:
            return body.get("serve_instance_id") is None and body.get("clean_shutdown_sha256") is None
        if body.get("had_live_child") is not True or not body.get("serve_instance_id"):
            return False
        evidence = _instance_evidence(root, epoch, body["serve_instance_id"])
        return evidence is not None and evidence["clean_shutdown_sha256"] == body.get("clean_shutdown_sha256")
    except (*ERRORS, sqlite3.Error):
        return False


def check_restore_quiescence(root, profile, *, archived_marker=None):
    view = inspect_state(root, profile, True, archived_marker=archived_marker)
    if view.supervisor_live or view.owned_serve_live:
        raise ManagedError("service_supervisor_running", 5)
    if view.foreign:
        raise ManagedError("service_foreign_conflict", 5)
    if not view.has_install_evidence:
        return []
    if not view.available or view.journal is not None:
        raise ManagedError("service_handoff_unknown", 4)
    if any(row.running or row.queued or row.loaded and view.manager.platform == "darwin" or row.enabled
           for oid, row in view.natives.items() if not oid.endswith("-health.service")):
        raise ManagedError("service_not_quiescent", 5)
    directory = root / "services"
    return [dict(path=path.relative_to(root).as_posix(), pre_sha256=io.digest(path), state="pending") for path in (
        directory / name for name in (
            "managed.json", "supervisor.json", "supervisor_state.json", "last_stop.json",
            "last_stop.commit.json", "stop.request", "start_intent.json", "health-tick.json",
        )
    ) if path.exists()]


class StopBudget:
    def __init__(self, deadline, timeout):
        self.deadline = deadline
        self.effective = deadline - 0.05
        self.cutoff = self.effective - min(0.20, timeout * 0.10)
        self.stop_mutation_lock = threading.Lock()
        self.cutoff_closed = False
        self.mutation_attempted = False
        self.zero_survivors_confirmed = False
        self.last_observed_state = "unavailable"

    def _admit_stop_mutation(self):
        with self.stop_mutation_lock:
            if self.cutoff_closed or time.perf_counter() >= self.cutoff:
                return False
            self.mutation_attempted = True
            return True

    def mutate(self, operation, *args, **kwargs):
        if not self._admit_stop_mutation():
            raise ManagedError("stop_uncertain", 1)
        return operation(*args, **kwargs)

    def observed(self, state):
        with self.stop_mutation_lock:
            self.last_observed_state = state

    def confirm(self):
        with self.stop_mutation_lock:
            if not self.cutoff_closed and time.perf_counter() < self.cutoff:
                self.zero_survivors_confirmed = True

    def uncertain(self, profile, error="stop_uncertain", *, close=False):
        with self.stop_mutation_lock:
            self.cutoff_closed |= close
            changed = self.mutation_attempted and self.zero_survivors_confirmed
            state = "installed_stopped" if changed else self.last_observed_state
        return 1, envelope(
            "stop", state, error=error, epoch=profile.get("bus_epoch"), changed=changed, clean_stop=False,
            next_action="run_admin_verify_audit_resume_apply",
        )


def _stop_alive(root, profile, view):
    return (
        view.manager_running or view.supervisor_live or view.owned_serve_live
        or any(row.running or row.queued or row.loaded and view.manager.platform == "darwin"
               for oid, row in view.natives.items() if oid != view.manager.objects[0].object_id)
        or _supervisor_status(root, profile, view.supervisor, view.receipt) == "inaccessible"
        or _owned(view.serve, view.supervisor, {"bus_epoch": (view.supervisor or {}).get("bus_epoch")})
        and _process(view.serve) == "inaccessible"
    )


def _active_companions(view):
    return [
        obj for obj in reversed(view.manager.objects[1:])
        if (row := view.natives.get(obj.object_id)) and (
            row.running or row.queued or view.manager.platform == "darwin" and row.loaded
            or view.manager.platform == "win32" and row.enabled
        )
    ]


def _stop_locked(root, profile, budget, *, opts=None):
    if opts and opts.get("background"):
        from . import _background

        return _background.stop(root, profile, budget, opts=opts)
    from . import _service_process as process

    epoch = profile["bus_epoch"]
    view = inspect_state(root, profile, True, deadline=budget.cutoff)
    budget.observed(view.state)
    if not view.available:
        return _backend_failure("stop", profile, opts or {})
    if view.foreign:
        return 5, envelope("stop", "foreign_conflict", error="service_foreign_conflict", epoch=epoch)
    main = view.manager.objects[0]
    sup = view.supervisor or {}
    serve = view.serve or {}
    operation = None
    grace_end = budget.cutoff
    companions = _active_companions(view)
    active_main = view.manager_running or view.supervisor_live or view.owned_serve_live
    if not active_main and not companions:
        if _stop_alive(root, profile, view):
            return budget.uncertain(profile)
        extra = {}
        if view.state == "not_installed" and serve and serve.get("background_id") and _process(serve) == "live":
            from . import _local

            extra["hint"] = (
                "A background bus is running. Stop it with "
                + _local.command(["agent-bus-server", "service", "stop", "--background", *_local.selector(opts or {})])
                + "."
            )
        return 0, envelope("stop", view.state, epoch=epoch, committed=True, **extra)
    try:
        if active_main:
            operation = secrets.token_hex(16)
            reserve = min(2.0, max(0.25, (budget.cutoff - time.perf_counter()) * 0.25))
            grace_end -= reserve
            requested_at = time.time()
            budget.mutate(io.persist, root / "services/stop.request", dict(
                v=1, bus_epoch=epoch, stop_op_id=operation, requested_at=requested_at,
                deadline_at=requested_at + max(0.0, grace_end - time.perf_counter()),
                supervisor_pid=sup.get("supervisor_pid"), supervisor_birth=sup.get("supervisor_birth"),
                serve_pid=serve.get("pid") if view.owned_serve_live else None,
                serve_birth=serve.get("birth") if view.owned_serve_live else None,
                instance_id=serve.get("instance_id") if view.owned_serve_live else None,
            ))
            if sys.platform == "win32" and view.manager.platform == "win32" and view.supervisor_live:
                budget.mutate(process.signal_event, process.event_name(epoch, sup["supervisor_pid"], supervisor=True))
            else:
                budget.mutate(view.manager.stop, main)
        for obj in companions:
            native = view.natives[obj.object_id]
            if native.running or native.queued or native.loaded and view.manager.platform == "darwin":
                budget.mutate(view.manager.stop, obj)
            if view.manager.platform == "win32" and native.enabled:
                budget.mutate(view.manager.enable, obj, False)
        if not _await_stopped(root, profile, grace_end, budget):
            if active_main:
                _escalate_stop(view, budget)
                _await_stopped(root, profile, budget.cutoff, budget)
            return budget.uncertain(profile, "unclean_stop_fallback")
        return _verify_stop(root, profile, budget, operation)
    except (*ERRORS, sqlite3.Error):
        return budget.uncertain(profile)


def _escalate_stop(view, budget):
    if sys.platform == "win32":
        from . import _service_process as process

        with suppress(ManagedError, OSError):
            budget.mutate(view.manager.stop, view.manager.objects[0], force=True)
        if view.supervisor_live:
            with suppress(ManagedError, OSError):
                budget.mutate(process.kill_service_job, view.supervisor["bus_epoch"], view.supervisor["supervisor_pid"])
        return
    for document, pid_key, birth_key in (
        (view.serve if view.owned_serve_live else None, "pid", "birth"),
        (view.supervisor, "supervisor_pid", "supervisor_birth"),
    ):
        if document is not None and _process(document, pid_key, birth_key) == "live":
            with suppress(ManagedError, OSError):
                budget.mutate(os.kill, document[pid_key], signal.SIGKILL)
    if not view.supervisor_live:
        with suppress(ManagedError, OSError):
            budget.mutate(view.manager.stop, view.manager.objects[0], force=True)


def _await_stopped(root, profile, deadline, budget):
    while time.perf_counter() < deadline:
        view = inspect_state(root, profile, True, deadline=deadline)
        if view.available and not _stop_alive(root, profile, view):
            budget.confirm()
            return True
        time.sleep(min(0.05, max(0, deadline - time.perf_counter())))
    return False


def _verify_stop(root, profile, budget, operation):
    fields = dict(epoch=profile["bus_epoch"], changed=True)
    if operation is None:
        return 0, envelope("stop", "installed_stopped", committed=True, **fields)
    body = _read(root / "services/last_stop.json")
    if (
        not body or body.get("stop_op_id") != operation
        or not is_clean_stop_for_current_attempt(root, profile)
    ):
        return budget.uncertain(profile)
    fields.update(stop_op_id=operation, serve_instance_id=body.get("serve_instance_id"))
    if body["had_live_child"]:
        if (root / "journal/maintenance.json").exists():
            return 4, envelope(
                "stop", "installed_stopped", error="stop_verification_deferred_maintenance_active",
                next_action="Wait for active maintenance/restore to finish, then rerun doctor", **fields,
            )
        if not _valid_report(root, profile) or not is_clean_stop_for_current_attempt(root, profile):
            return budget.uncertain(profile)
    if time.perf_counter() >= budget.cutoff:
        return budget.uncertain(profile)
    return 0, envelope("stop", "installed_stopped", committed=True, clean_stop=True, **fields)


def _service_lock(root):
    try:
        return io.lease(root / ".service.lock")
    except ManagedError as exc:
        if exc.exit_code == 5:
            raise ManagedError("service_busy", 5) from exc
        raise


def stop_cli(root, opts, launch, output, *, raw, prepare=None, error_output=None):
    timeout = opts.get("timeout", 15)
    budget = StopBudget(launch + timeout, timeout)
    watchdog = _tether.HardDeadlineWatchdog()
    result, generation = watchdog.arm_phase(budget.deadline)
    if result != "ACCEPTED" or generation is None:
        watchdog.stop_threads()
        return 1
    answers = []
    profile = {}

    def worker():
        try:
            state_root = prepare() if prepare is not None else root
            if time.perf_counter() >= budget.cutoff:
                return
            profile.update(io.read(state_root / "profile.json"))
            if time.perf_counter() >= budget.cutoff:
                return
            with _service_lock(state_root):
                answers.append(_stop_locked(state_root, profile, budget, opts=opts))
        except ManagedError as exc:
            answers.append((int(exc.exit_code), envelope("stop", error=exc.code, epoch=profile.get("bus_epoch"))))
        except (*ERRORS, sqlite3.Error):
            answers.append(budget.uncertain(profile))

    task = threading.Thread(target=worker, daemon=True)
    task.start()
    task.join(max(0, budget.cutoff - time.perf_counter()))
    overrun = task.is_alive() or not answers or time.perf_counter() > budget.cutoff
    rc, body = budget.uncertain(profile, close=True) if overrun else answers[0]
    if raw:
        written = _tether.bounded_raw_write(
            "stdout", io.canonical(body), budget.effective - 0.02, governing_deadline=budget.effective, cancel_cap_s=0.02,
        ).ok
    else:
        from .cli import _emit

        error_output = sys.stderr if error_output is None else error_output
        _emit(body, bool(opts.get("json")), output, error_output, opts=opts)
        output.flush()
        error_output.flush()
        task.join(min(0.02, max(0, budget.effective - time.perf_counter())))
        written = time.perf_counter() < budget.effective
    if not written and raw:
        _tether.bounded_raw_write("stderr", b"stop_uncertain\n", budget.effective - 0.005, cancel_cap_s=0.005)
    result = watchdog.disarm(generation)
    if raw and (overrun or not written or result != "ACCEPTED"):
        os._exit(1)
    watchdog.stop_threads()
    return rc if written and result == "ACCEPTED" else 1


def _save(directory, pending, **changes):
    pending.update(changes)
    io.persist(directory / "journal.json", pending)


def _pair(mgr, row):
    return mgr.digest(row.data), row.effective


def _blob(data):
    return base64.b64encode(data).decode("ascii") if data is not None else None


def _object_plan(view, obj, post):
    mgr = view.manager
    pre = view.natives[obj.object_id]
    pre_disk, pre_effective = _pair(mgr, pre)
    return dict(
        object_id=obj.object_id, kind=obj.kind, path=str(obj.path) if obj.path else None,
        pre_exists=pre.data is not None, pre_bytes_b64=_blob(pre.data), pre_disk_sha256=pre_disk,
        pre_effective_sha256=pre_effective, post_bytes_b64=_blob(post), post_disk_sha256=mgr.digest(post),
        post_effective_sha256=mgr.digest(post), enabled_pre=pre.enabled, running_pre=pre.running or pre.queued,
        step_state="pending",
    )


def _plan(view, action, pins=None, companion=False):
    prior = view.managed if view.managed and view.managed.get("verified") else None
    old = view.journal if view.journal and view.journal["phase"] == "installed_unverified" else None
    if old:
        prior = old["prior_known_good"]
    rows = []
    epoch = pins["bus_epoch"] if pins else (view.managed or view.journal or {})["bus_epoch"]
    for obj in view.manager.objects:
        post = view.manager.definition(obj, pins) if pins and (obj.kind == "main" or companion) else None
        row = _object_plan(view, obj, post)
        # Preserve the prior verified baseline across repeated unverified updates.
        # The current accepted image remains recorded separately on the new journal.
        if old and action == "install" and prior is not None:
            previous = next(item for item in old["objects"] if item["object_id"] == obj.object_id)
            row["rollback"] = {key: value for key, value in previous.get("rollback", previous).items()
                               if key.startswith("pre_") or key in {"enabled_pre", "running_pre"}}
        rows.append(row)
    document = dict(
        v=1, op_id=secrets.token_hex(16), action=action, phase="mutating" if pins else "uninstalling", bus_epoch=epoch,
        prior_known_good=prior, prior_start_op_id=None, prior_start_created_at=None, prior_start_invoked=False,
        objects=rows,
    )
    if pins:
        document["target"] = dict(pins, v=1, verified=False, objects={
            item["object_id"]: item["post_disk_sha256"] for item in rows if item["post_bytes_b64"] is not None
        })
    return document


def _promote(directory, pending, managed):
    if not pending or pending["phase"] not in ("installed_unverified", "verifying") or not managed:
        return False
    if pending.get("target") and any(
        managed.get(key) != value for key, value in pending["target"].items() if key != "verified"
    ):
        raise ManagedError("service_rollback_conflict", 5)
    changed = managed["verified"] is not True
    for item in pending["objects"]:
        item["step_state"] = "verified"
    _save(directory, pending, phase="verifying")
    if changed:
        io.persist(directory / "managed.json", dict(managed, verified=True))
    _unlink(directory / "journal.json")
    return changed


def _expect_hashes(mgr, native, item, *, rollback=False):
    disk, effective = _pair(mgr, native)
    pre = item.get("rollback", item) if rollback else item
    allowed_disk = {item["pre_disk_sha256"], item["post_disk_sha256"], pre["pre_disk_sha256"]}
    allowed_effective = {item["pre_effective_sha256"], item["post_effective_sha256"], pre["pre_effective_sha256"]}
    # A pending systemd daemon-reload has a new disk image and an older effective image.
    # NeedDaemonReload is required before accepting an unreported effective hash.
    stale = mgr.platform == "linux" and native.reload_pending and native.effective is None and disk in allowed_disk
    if native.drift or disk not in allowed_disk or effective not in allowed_effective and not stale:
        raise ManagedError("service_rollback_conflict", 5)


def _reconcile_objects(mgr, pending, *, rollback=False):
    by_id = {obj.object_id: obj for obj in mgr.objects}
    rows = pending["objects"] if pending["action"] == "install" and not rollback else list(reversed(pending["objects"]))
    for item in rows:
        obj = by_id[item["object_id"]]
        native = mgr.snapshots()[obj.object_id]
        _expect_hashes(mgr, native, item, rollback=rollback)
        target = item.get("rollback", item) if rollback else item
        prefix = "pre" if rollback else "post"
        wanted = target[f"{prefix}_disk_sha256"]
        effective = target[f"{prefix}_effective_sha256"]
        if mgr.digest(native.data) != wanted:
            if wanted is None and native.enabled:
                mgr.enable(obj, False)
            content = target[f"{prefix}_bytes_b64"]
            mgr.write(obj, base64.b64decode(content, validate=True) if content else None)
            item["step_state"] = "file_written"
            _save(mgr.directory, pending)
        if mgr.platform == "linux" and (native.effective != effective or native.reload_pending):
            mgr.reload()
        observed = mgr.snapshots()[obj.object_id]
        if _pair(mgr, observed) != (wanted, effective) or observed.drift or observed.reload_pending:
            raise ManagedError("service_rollback_conflict", 5)
        item["step_state"] = "objects_rolled_back" if rollback else "removed" if wanted is None else "registered"
        _save(mgr.directory, pending)


def _reconcile_enablement(mgr, pending, *, rollback=False):
    by_id = {obj.object_id: obj for obj in mgr.objects}
    for item in pending["objects"]:
        obj = by_id[item["object_id"]]
        target = item.get("rollback", item) if rollback else item
        exists = target["pre_exists"] if rollback else item["post_bytes_b64"] is not None
        enabled = target["enabled_pre"] if rollback else exists
        if exists and obj.kind != "companion_service":
            before = mgr.snapshots()[obj.object_id]
            if before.enabled != enabled:
                mgr.enable(obj, enabled)
            if mgr.snapshots()[obj.object_id].enabled != enabled:
                raise ManagedError("service_rollback_conflict", 5)
        item["step_state"] = "rolled_back" if rollback else "enabled" if exists else "removed"
        _save(mgr.directory, pending)


def manager_start_status(mgr):
    try:
        obj = mgr.objects[0]
        main = mgr.snapshots()[obj.object_id]
        if main.running:
            return "running"
        if main.queued or mgr.pending_start(obj):
            return "queued"
    except (*ERRORS, IndexError):
        return "unavailable"
    return "stopped"


def _start_native(mgr, managed):
    for obj in reversed(mgr.objects):
        if obj.kind != "companion_service" and obj.object_id in managed["objects"]:
            mgr.start(obj)


def _start_intent(directory, profile, timeout, prior_instance):
    op = secrets.token_hex(16)
    io.persist(directory / "start_intent.json", dict(
        v=1, bus_epoch=profile["bus_epoch"], start_op_id=op,
        expires_at=time.time() + timeout, prior_instance_id=prior_instance,
    ))
    return op


def _discard_intent(directory, op):
    path = directory / "start_intent.json"
    intent = _read(path)
    if intent and (op is not None and intent.get("start_op_id") == op or intent.get("expires_at", 0) <= time.time()):
        _unlink(path)


def _wait_start(root, profile, deadline, *, op, prior, started_at, meta=None):
    last = None
    while time.perf_counter() < deadline:
        profile = io.read(root / "profile.json")
        last = inspect_state(root, profile, False, deadline=deadline, meta=meta)
        if last.state == "running":
            sup = last.supervisor
            if sup.get("start_op_id") != op:
                return last, False, None
            fresh = last.serve["instance_id"] != prior
            if os.name == "nt":
                fresh &= (int(sup["supervisor_birth"]) - 116444736000000000) / 1e7 >= started_at - 1.0
            if fresh:
                return last, True, None
        state = last.state
        receipt = (last.receipt or {}).get("state")
        current_op = (last.supervisor or {}).get("start_op_id") == op
        if state == "running_probe_failed":
            return last, False, "service_probe_failed"
        if state in {"blocked", "service_identity_drift", "foreign_conflict", "no_live_keys"} or (
            current_op and receipt in (_TERMINAL | {"conflict"}) and not last.manager_running
        ):
            err = receipt if current_op and receipt in _TERMINAL else state
            return last, False, "service_conflict" if err == "conflict" else err
        time.sleep(min(0.1, max(0.0, deadline - time.perf_counter())))
    return last, False, "start_timeout"


def _restart_prior(root, profile, view, pending, deadline, meta):
    mgr = view.manager
    path = mgr.directory / "journal.json"
    prior = pending["prior_known_good"]
    main = pending["objects"][0]
    if not main.get("rollback", main)["running_pre"] or view.state == "running":
        _unlink(path)
        return None
    op = pending["prior_start_op_id"]
    if op is None:
        try:
            if _live_key(root, profile) is None:
                return "no_live_keys"
        except ERRORS:
            return "no_live_keys"
        started = time.time()
        op = _start_intent(mgr.directory, profile, max(0, deadline - time.perf_counter()), None)
        _save(mgr.directory, pending, prior_start_op_id=op, prior_start_created_at=started, prior_start_invoked=False)
        _start_native(mgr, prior)
    else:
        status = manager_start_status(mgr)
        sup = view.supervisor or {}
        accepted = view.supervisor_live and sup.get("start_op_id") == op
        if status == "unavailable":
            return "service_backend_unavailable"
        if status == "stopped" and not accepted:
            _unlink(path)
            return "rollback_restart_failed"
    if not pending["prior_start_invoked"]:
        _save(mgr.directory, pending, prior_start_invoked=True)
    _, _, error = _wait_start(root, profile, deadline, op=op, prior=None,
                              started_at=pending["prior_start_created_at"], meta=meta)
    _unlink(path)
    return "rollback_restart_failed" if error else None


def _rollback(root, profile, view, pending, deadline, meta):
    mgr = view.manager
    if pending["phase"] == "installed_unverified":
        _save(mgr.directory, pending, phase="rolling_back_objects")
    if pending["phase"] == "rolling_back_objects":
        rc, body = _stop_locked(root, profile, StopBudget(deadline, max(0, deadline - time.perf_counter())))
        if rc:
            return body["error"]
        _reconcile_objects(mgr, pending, rollback=True)
        _save(mgr.directory, pending, phase="rolling_back_enablement")
    if pending["phase"] == "rolling_back_enablement":
        _reconcile_enablement(mgr, pending, rollback=True)
        io.persist(mgr.directory / "managed.json", pending["prior_known_good"])
        _save(mgr.directory, pending, phase="restarting_prior_service", prior_start_op_id=None,
              prior_start_created_at=None, prior_start_invoked=False)
    view = inspect_state(root, profile, False, deadline=deadline, meta=meta)
    return _restart_prior(root, profile, view, pending, deadline, meta)


def _install(root, profile, view, opts, meta, deadline):
    mgr = view.manager
    pins = _pins(root, profile, mgr, meta)
    pending = view.journal
    wanted = _plan(view, "install", pins, opts.get("with_health_check", False))
    if pending and pending["phase"] not in ("mutating", "installed_unverified"):
        raise ManagedError("service_rollback_conflict", 5)
    resuming = pending is not None and pending["phase"] == "mutating"
    if resuming:
        if pending["target"] != wanted["target"]:
            raise ManagedError("service_rollback_conflict", 5)
    else:
        definitions_enabled = all(
            view.natives[item["object_id"]].enabled for item in wanted["objects"]
            if item["post_bytes_b64"] is not None and item["kind"] != "companion_service"
        )
        if definitions_enabled and view.managed and not view.foreign and all(
            view.managed.get(key) == value for key, value in wanted["target"].items() if key != "verified"
        ):
            return False
    rc, result = _stop_locked(root, profile, StopBudget(deadline, max(0, deadline - time.perf_counter())))
    if rc:
        raise ManagedError(result["error"], rc)
    if not resuming:
        io.private(mgr.directory)
        pending = wanted
        _save(mgr.directory, pending)
    _reconcile_objects(mgr, pending)
    _reconcile_enablement(mgr, pending)
    io.persist(mgr.directory / "managed.json", pending["target"])
    _save(mgr.directory, pending, phase="installed_unverified")
    return True


def _uninstall(root, profile, view, deadline):
    if not view.has_install_evidence:
        return False
    mgr = view.manager
    pending = view.journal
    if pending and pending["phase"] not in ("uninstalling", "installed_unverified"):
        raise ManagedError("service_rollback_conflict", 5)
    if not pending or pending["phase"] != "uninstalling":
        pending = _plan(view, "uninstall")
        _save(mgr.directory, pending)
    rc, result = _stop_locked(root, profile, StopBudget(deadline, max(0, deadline - time.perf_counter())))
    if rc:
        raise ManagedError(result["error"], rc)
    _reconcile_objects(mgr, pending)
    for name in (
        "managed.json", "supervisor.json", "supervisor_state.json", "last_stop.json",
        "last_stop.commit.json", "stop.request", "start_intent.json", "health-tick.json",
    ):
        _unlink(mgr.directory / name)
    _unlink(mgr.directory / "journal.json")
    return True


def _start(root, profile, view, deadline, meta):
    mgr = view.manager
    epoch = profile["bus_epoch"]
    pending = view.journal
    if not view.managed:
        return 1, envelope("start", "not_installed", epoch=epoch, error="service_not_installed")
    if view.state == "running":
        changed = _promote(mgr.directory, pending, view.managed)
        _discard_intent(mgr.directory, None)
        return 0, envelope("start", "running", epoch=epoch, changed=changed, committed=True,
                           serve_instance_id=view.serve["instance_id"])
    if _live_key(root, profile) is None:
        return 2, envelope("start", "no_live_keys", epoch=epoch, error="no_live_keys",
                           next_action="Enroll at least one live seat before starting the service")
    if pending and pending["phase"] != "installed_unverified":
        raise ManagedError("service_rollback_conflict", 5)
    prior = (view.serve or {}).get("instance_id")
    started = time.time()
    op = _start_intent(mgr.directory, profile, max(0, deadline - time.perf_counter()), prior)
    error = None
    try:
        if not view.manager_running:
            _start_native(mgr, view.managed)
        observed, fresh, error = _wait_start(root, profile, deadline, op=op, prior=prior, started_at=started, meta=meta)
    except ManagedError as exc:
        observed, error = view, exc.code
    if error is None:
        changed = _promote(mgr.directory, pending, observed.managed)
        _discard_intent(mgr.directory, op)
        return 0, envelope("start", "running", epoch=epoch, changed=fresh or changed, committed=True,
                           serve_instance_id=observed.serve["instance_id"])
    if error == "start_timeout":
        return 1, envelope("start", "starting", epoch=epoch, error=error, changed=True)
    _discard_intent(mgr.directory, op)
    state = observed.state if observed else view.state
    next_action = "Inspect serve.log or doctor, then run service start or service uninstall --user --apply"
    if pending and pending["prior_known_good"] is not None and error not in ("no_live_keys", "service_backend_unavailable"):
        rollback_deadline = max(deadline, time.perf_counter() + 5.0)
        try:
            rollback = _rollback(root, profile, view, pending, rollback_deadline, meta)
        except ManagedError as exc:
            rollback = exc.code
        if rollback is not None:
            return 1, envelope(
                "start", state, epoch=epoch, error=f"rollback_incomplete:{rollback}", changed=True,
                next_action="Rerun service start or service uninstall --user --apply",
            )
        state = inspect_state(root, profile, True, deadline=rollback_deadline, meta=meta).state
    rc = 5 if error == "service_conflict" else 2 if error in {"no_live_keys", "service_identity_drift"} else 1
    return rc, envelope("start", state, epoch=epoch, error=error, next_action=next_action, changed=True)


def _public_operation(root, profile, action, opts, meta, deadline):
    epoch = profile["bus_epoch"]
    view = inspect_state(root, profile, action != "status" and action != "start", deadline=deadline, meta=meta)
    if not view.available:
        return _backend_failure(action, profile, opts)
    if action == "status":
        rc = _STATUS_CODES.get(view.state, 0)
        return rc, envelope(action, view.state, epoch=epoch, error=view.state if rc else None)
    if action in {"install", "uninstall"} and not opts.get("apply"):
        return 0, envelope(action, view.state, epoch=epoch)
    if view.foreign:
        return 5, envelope(action, "foreign_conflict", epoch=epoch, error="service_foreign_conflict")
    if action == "start" and (view.epoch_mismatch or view.identity_drift):
        return 2, envelope(action, "service_identity_drift", epoch=epoch, error="service_identity_drift")
    pending = view.journal
    if pending and pending["phase"] == "verifying":
        _promote(view.manager.directory, pending, view.managed)
        view = inspect_state(root, profile, action != "start", deadline=deadline, meta=meta)
    if view.journal and view.journal["phase"] in {"rolling_back_objects", "rolling_back_enablement", "restarting_prior_service"}:
        warning = _rollback(root, profile, view, view.journal, deadline, meta)
        if warning == "service_backend_unavailable":
            return _backend_failure(action, profile, opts)
        if warning:
            return 1, envelope(action, view.state, epoch=epoch, error=warning)
        view = inspect_state(root, profile, action != "start", deadline=deadline, meta=meta)
    if action == "start":
        return _start(root, profile, view, deadline, meta)
    changed = _install(root, profile, view, opts, meta, deadline) if action == "install" else _uninstall(
        root, profile, view, deadline
    )
    return 0, envelope(action, "installed_stopped" if action == "install" else "not_installed",
                       epoch=epoch, changed=changed, committed=True)


def run(root, action, opts, meta, launch):
    if action == "_background":
        from . import _operations

        return _operations.run_serve(root, launch_id=opts["launch_id"])
    if action in {"_supervise", "_health-tick"}:
        from . import _service_process as process

        return process.supervise(root, meta) if action == "_supervise" else process.health_tick(root, meta)
    deadline = launch + opts.get("timeout", 15)
    if opts.get("background"):
        from . import _background

        return _background.run(root, action, deadline, opts=opts)
    profile = io.read(root / "profile.json")
    try:
        if action == "status" or action in {"install", "uninstall"} and not opts.get("apply"):
            return _public_operation(root, profile, action, opts, meta, deadline)
        with _service_lock(root):
            return _public_operation(root, profile, action, opts, meta, deadline)
    except ManagedError as exc:
        if exc.code == "service_backend_unavailable":
            return _backend_failure(action, profile, opts)
        state = "foreign_conflict" if exc.code == "service_rollback_conflict" else "unavailable"
        return int(exc.exit_code), envelope(action, state, error=exc.code, epoch=profile["bus_epoch"])
