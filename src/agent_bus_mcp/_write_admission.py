# SPDX-License-Identifier: Apache-2.0
"""Managed-only construction, dispatch and durable stop policy."""

import asyncio
import contextvars
import json
import os
import sqlite3
import sys
import threading
from collections.abc import Callable
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from functools import partial, wraps
from pathlib import Path

import anyio

from . import _audit, _paths, _schema
from . import _audit_health as health
from . import _private_io as io
from ._errors import check, match

__all__ = ["WriteAdmission", "_managed_context", "non_db", "invoke"]

MUTATING_TOOLS = frozenset(
    """
    send_message ack_message complete_message ping read_inbox read_inbox_ids
    read_inbox_status read_broadcast_headers read_broadcast_wake_ids get_message
    publish send_task ack_items
""".split()
)
_CONSTRUCTION = contextvars.ContextVar("managed_construction", default=None)
_CURRENT = contextvars.ContextVar("managed_transaction", default=None)


@contextmanager
def _managed_context(policy):
    token = _CONSTRUCTION.set(policy)
    try:
        yield
    except BaseException:
        policy.abort()
        raise
    finally:
        _CONSTRUCTION.reset(token)


def constructing():
    return _CONSTRUCTION.get() is not None


def bind(bus, logs, facade_seat):
    policy = _CONSTRUCTION.get()
    bus.admission = None
    if policy is not None:
        if logs is None or hasattr(policy, "root"):
            raise ValueError("managed construction requires logs and a fresh policy")
        policy.logs = logs
        policy.root = bus.db_path.parent / "health"

        root = policy.root.parent
        check(_schema.preflight(bus.db_path) == 1)
        policy.bus = bus
        policy.pins.enter_context(io.pinned(root))
        policy.owner = policy.pins.enter_context(io.lease(root / ".maintenance.lock"))
        match(not (root / "journal/maintenance.json").exists())
        check(logs == root / "audit")
        profile = io.read(root / "profile.json")
        policy.bus_epoch = profile["bus_epoch"]
        with _schema.inspect(bus.db_path) as conn:
            _schema.validate(conn, True)
            _paths.validate(profile, root, _schema.epoch_of(conn))
        policy.checkpoint_dir = Path(profile["audit_checkpoint_dir"])
        match(policy.checkpoint_dir == (policy.requested_dir or policy.checkpoint_dir))
        policy.pins.enter_context(io.pinned(policy.checkpoint_dir))
        policy.security_alert_recipients = ",".join(profile["security_alert_recipients"])
        policy.read_byte_budget = profile["read_byte_budget"]
        policy.dark_reader_notify = profile["dark_reader_notify"]
        for name in health.seg.REQUEST, health.seg.ALARM:
            io.identity(logs / name)
        bus.admission = policy.admission
        if policy.security_alert_recipients is not None:
            seats = (seat.strip() for seat in policy.security_alert_recipients.split(","))
            targets = tuple(
                dict.fromkeys(
                    seat
                    for seat in seats
                    if seat and not seat.startswith("channel:") and not facade_seat.fullmatch(seat)
                )
            )
            bus._security_alert_recipients = lambda: targets
        if policy.read_byte_budget is not None:
            bus.read_byte_budget = max(1000, int(policy.read_byte_budget))
    return policy


def notice_target(bus):
    policy = bus.write_admission
    if policy is not None and policy.dark_reader_notify is not None:
        return policy.dark_reader_notify
    return os.environ.get("AGENT_BUS_DARK_READER_NOTIFY", "orchestrator")


def managed_dispatch(call):
    """Keep validation, denial audits and the tool itself on the same worker."""

    @wraps(call)
    async def dispatch(self, name, arguments):
        bus = self._bus_instance
        if bus is not None and bus.write_admission is not None:
            return await invoke(bus, name, lambda: call(self, name, arguments))
        return await call(self, name, arguments)

    return dispatch


def handler_type(base):
    policy = _CONSTRUCTION.get()
    if policy is None:
        return base

    return _audit.handler_class(base, policy)


class Transaction:
    """Keep nested savepoints but leave BEGIN and COMMIT to the worker."""

    def __init__(self, bus, conn):
        self.bus = bus
        self.raw = conn
        self.pending = []

    def execute(self, sql, parameters=()):
        if not self.raw.in_transaction:
            raise RuntimeError("outer SQLite transaction lost")
        if sql.strip().upper() in {"BEGIN IMMEDIATE", "COMMIT"}:
            return self.raw.cursor()
        return self.raw.execute(sql, parameters)

    def __getattr__(self, name):
        return getattr(self.raw, name)

    @contextmanager
    def nested(self):
        start = len(self.pending)
        self.execute("SAVEPOINT managed_nested")
        try:
            yield self
        except BaseException:
            del self.pending[start:]
            if self.raw.in_transaction:
                self.execute("ROLLBACK TO managed_nested")
                self.execute("RELEASE managed_nested")
            raise
        else:
            self.execute("RELEASE managed_nested")


def transaction(bus):
    active = _CURRENT.get()
    return active if active is not None and active.bus is bus else None


def blocked(bus):
    return bus.write_admission is not None and bus.write_admission.stopped.is_set()


def defer(bus, row, ctx, alarm):
    current = transaction(bus)
    if current is not None:
        current.pending.append((row, ctx, alarm))
        return True
    return blocked(bus) and not row


@dataclass
class WriteAdmission:
    preflight: Callable = _schema.preflight
    admission: object = None
    checkpoint_dir: Path | None = None
    backup_count: int = 10
    rotate_bytes: int | None = None
    security_alert_recipients: str | None = None
    dark_reader_notify: str | None = None
    read_byte_budget: int | None = None

    def __post_init__(self):
        self.stopped = threading.Event()
        self.serial = threading.RLock()
        self.requested_dir = self.checkpoint_dir
        self.registry_lock = threading.RLock()
        self.io_limiter = anyio.CapacityLimiter(8)
        self.latch = threading.Lock()
        self.worker_limiter = anyio.CapacityLimiter(1)
        self.errors = []
        self.proof_drops = _audit.ProofDrops()
        self.owner = None
        self.pins = ExitStack()

    def abort(self):
        if self.owner:
            logger = getattr(self.bus, "audit_logger", None)
            if logger:
                logger.close()
        self.pins.close()

    def fail(self, stage, error):
        with self.latch:
            if self.stopped.is_set():
                return
            self.errors.append((stage, type(error).__name__, getattr(error, "errno", None)))
            self.stopped.set()
            try:
                io.persist(self.root / "blocked.json", {"fault": self.errors[-1]})
            except Exception as exc:
                self.errors.append(("marker", type(exc).__name__, getattr(exc, "errno", None)))

    def start(self, bus):
        self.clean = self.root / "clean_shutdown.json"
        with bus._conn() as conn:
            try:
                check(not (self.root / "blocked.json").exists(), "blocked")
                report = health.verify(conn, self.logs, self.checkpoint_dir)
                check(not (self.root.parent / "journal/rotation.json").exists(), "rotation")
                check(io.read(self.clean) == report, "unclean")
                check(self.bus_epoch == report["bus_epoch"], "epoch")
                io.move(self.clean, self.root / "active.json", overwrite=True)
                self.proof_drops.publish(self.root, bus.audit_logger.log_alarm)
            except Exception as error:
                self.fail("startup", error)

    def shutdown(self, bus=None):
        bus = self.bus
        with self.serial, _audit.MUTEX:
            if self.owner.closed:
                return not self.stopped.is_set()
            try:
                for _, handler in bus.audit_logger._logger_handlers:
                    handler.flush()
                    os.fsync(handler.stream.fileno())
                if not self.stopped.is_set():
                    with bus._conn() as conn:
                        report = health.verify(conn, self.logs, self.checkpoint_dir)
                    io.persist(self.clean, report)
            except Exception as error:
                self.fail("shutdown", error)
            finally:
                self.pins.close()
            return not self.stopped.is_set()

    def run(self, name, operation):
        with self.serial:
            if self.owner.closed:
                raise RuntimeError("closed bus")
            try:
                io.reserve(self.root, self.logs, self.checkpoint_dir)
            except (OSError, ValueError) as exc:
                self.fail("reserve", exc)
            if self.stopped.is_set():
                if name in MUTATING_TOOLS:
                    return {"ok": False, "error": "storage_blocked", "evidence": "storage_blocked"}
                return asyncio.run(operation())
            try:
                return self._commit(name, operation)
            except (OSError, sqlite3.OperationalError) as exc:
                self.fail("storage", exc)
                raise

    def _commit(self, name, operation):
        with self.bus._conn() as raw:
            raw.execute("BEGIN IMMEDIATE")
            floor = health.max_id(raw)
            unit = Transaction(self.bus, raw)
            token = _CURRENT.set(unit)
            try:
                result = asyncio.run(operation())
            finally:
                _CURRENT.reset(token)
            with self.latch:
                check(not self.stopped.is_set(), "stopped before commit")
                check(raw.in_transaction, "outer transaction lost")
                check(name not in MUTATING_TOOLS or unit.pending, "missing required audit")
                health.validate_pending(raw, floor, unit.pending)
                raw.execute("COMMIT")
        for row, ctx, alarm in unit.pending:
            try:
                self.bus.emit_audit_log(row, ctx=ctx, alarm=alarm)
            except Exception as exc:
                self.fail("post_commit", exc)
        return result


async def invoke(bus, name, operation):
    policy = bus.write_admission
    context = contextvars.copy_context()
    return await anyio.to_thread.run_sync(
        context.run, policy.run, name, operation, limiter=policy.worker_limiter
    )


async def non_db(bus, fn, *args, **kwargs):
    policy = bus.write_admission
    if policy is None:
        return fn(*args, **kwargs)
    return await anyio.to_thread.run_sync(
        contextvars.copy_context().run, partial(fn, *args, **kwargs), limiter=policy.io_limiter
    )


def diagnostic(bus, tool, ctx):
    if not blocked(bus):
        return False
    try:
        sys.stderr.write(
            json.dumps(dict(diagnostic_only=True, tool=tool[:64], auth_mode=ctx.auth_mode)) + "\n"
        )
    except Exception:
        pass
    return True


def verify_header(bus, header):
    if bus.write_admission is None:
        return bus.key_store.verify_bearer(header)
    with bus.write_admission.registry_lock:
        return bus.key_store.verify_bearer(header)
