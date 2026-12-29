# SPDX-License-Identifier: Apache-2.0
"""Audit records, security alerts, and private log files."""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import logging.handlers
import secrets
import sqlite3
import sys
from pathlib import Path
from typing import TYPE_CHECKING, Any

from agent_bus_mcp import _write_admission
from agent_bus_mcp._bus import provider
from agent_bus_mcp._bus.identity import FACADE_SEAT_RE, AuthContext
from agent_bus_mcp._bus.storage import BusStorage, _mkdir_private_ancestors

if TYPE_CHECKING:
    from agent_bus_mcp._bus.keys import AuthKeyStore

_LOGGER = logging.getLogger("bus_auth_server")


# Security alarms that must not append to the shared ``messages`` table:
# - Existence-dependent alarms (``forbidden_task``, ``forbidden_ack_item``,
#   ``forbidden_read``): writing into ``messages`` would advance SQLite's
#   AUTOINCREMENT sequence and expose an existence oracle (Issue #41).
# - ``quota_exceeded`` (Issue #38): writing into ``messages`` on quota refusal
#   would let a quota-exhausted external principal continue growing ``messages``.
# Route them to the dedicated ``auth_alerts`` table instead.
_SEQUENCE_ISOLATED_ALERT_RESULTS: frozenset[str] = frozenset(
    {"forbidden_task", "forbidden_ack_item", "forbidden_read", "quota_exceeded"}
)


class _Mode0600RotatingFileHandler(logging.handlers.RotatingFileHandler):
    """RotatingFileHandler enforcing POSIX 0600 on initial open and every rollover."""

    def _open(self):
        if provider.auth_server().os.name != "nt":
            flags = (
                provider.auth_server().os.O_WRONLY
                | provider.auth_server().os.O_CREAT
                | provider.auth_server().os.O_APPEND
            )
            if hasattr(provider.auth_server().os, "O_NOFOLLOW"):
                flags |= provider.auth_server().os.O_NOFOLLOW
            fd = provider.auth_server().os.open(self.baseFilename, flags, 0o600)
            with contextlib.suppress(OSError):
                provider.auth_server().os.chmod(self.baseFilename, 0o600)
            return provider.auth_server().os.fdopen(
                fd, self.mode, encoding=self.encoding, errors=self.errors
            )
        return super()._open()


class _SanitizedAuditLogger:
    """Body-free rotating JSONL request & alarm logger + rate-limited bus alert."""

    _MAX_ALERT_KEYS = 4096

    def __init__(
        self,
        log_dir: Path | None,
        *,
        alarm_window_seconds: float = 60.0,
    ) -> None:
        self._alarm_window = alarm_window_seconds
        # Key strictly on (auth_result, authenticated_principal, claimed_canonical) —
        # NEVER on claimed_sha_prefix, so random non-canonical strings cannot evade rate limiting.
        self._last_bus_alert: dict[tuple[str, str | None, str | None], float] = {}
        self._repeat_counts: dict[tuple[str, str | None, str | None], int] = {}
        self._in_flight_bus_alerts: set[tuple[str, str | None, str | None]] = set()
        self._alert_lock = provider.auth_server().threading.Lock()
        self._req_logger: logging.Logger | None = None
        self._alarm_logger: logging.Logger | None = None
        self._logger_handlers: list[tuple[logging.Logger, logging.handlers.RotatingFileHandler]] = []
        self._log_lock = provider.auth_server().threading.Lock()
        self.request_log_path: Path | None = None
        self.alarm_log_path: Path | None = None
        if log_dir is not None:
            _mkdir_private_ancestors(log_dir)
            if provider.auth_server().os.name != "nt":
                with contextlib.suppress(OSError):
                    provider.auth_server().os.chmod(log_dir, 0o700)
            self.request_log_path = log_dir / "auth-requests.jsonl"
            self.alarm_log_path = log_dir / "auth-alarms.jsonl"
            uid = secrets.token_hex(6)
            self._req_logger = self._make_jsonl_logger(
                f"bus_auth_req_{uid}", self.request_log_path, 20 * 1024 * 1024, 10
            )
            self._alarm_logger = self._make_jsonl_logger(
                f"bus_auth_alarm_{uid}", self.alarm_log_path, 5 * 1024 * 1024, 10
            )

    def _make_jsonl_logger(
        self, name: str, path: Path, max_bytes: int, backup_count: int
    ) -> logging.Logger:
        logger = logging.getLogger(name)
        logger.setLevel(logging.INFO)
        logger.propagate = False
        handler = _write_admission.handler_type(_Mode0600RotatingFileHandler)(
            path, maxBytes=max_bytes, backupCount=backup_count, encoding="utf-8"
        )
        handler.setFormatter(logging.Formatter("%(message)s"))
        logger.addHandler(handler)
        self._logger_handlers.append((logger, handler))
        if provider.auth_server().os.name != "nt" and path.exists():
            provider.auth_server().os.chmod(path, 0o600)
        return logger

    def close(self) -> None:
        with self._log_lock:
            self._req_logger = None
            self._alarm_logger = None
            for logger, h in self._logger_handlers:
                try:
                    logger.removeHandler(h)
                    h.flush()
                    h.close()
                except OSError:
                    pass
            self._logger_handlers.clear()

    def log_request(self, record: dict[str, Any]) -> None:
        with self._log_lock:
            if self._req_logger is not None:
                self._req_logger.info(json.dumps(record, sort_keys=True))

    def log_alarm(self, record: dict[str, Any]) -> None:
        with self._log_lock:
            if self._alarm_logger is not None:
                self._alarm_logger.critical(json.dumps(record, sort_keys=True))

    def _evict_if_full(self, now: float) -> None:
        # Caller must hold self._alert_lock.
        if len(self._last_bus_alert) < self._MAX_ALERT_KEYS:
            return
        expired = [
            k
            for k, ts in self._last_bus_alert.items()
            if (now - ts) >= self._alarm_window and k not in self._in_flight_bus_alerts
        ]
        for k in expired:
            self._last_bus_alert.pop(k, None)
            self._repeat_counts.pop(k, None)
        if len(self._last_bus_alert) >= self._MAX_ALERT_KEYS:
            oldest = sorted(
                (
                    kv
                    for kv in self._last_bus_alert.items()
                    if kv[0] not in self._in_flight_bus_alerts
                ),
                key=lambda kv: kv[1],
            )
            drop_n = max(1, len(self._last_bus_alert) - self._MAX_ALERT_KEYS + 1)
            for k, _ in oldest[:drop_n]:
                self._last_bus_alert.pop(k, None)
                self._repeat_counts.pop(k, None)

    def reserve_bus_alert(
        self,
        *,
        auth_result: str,
        authenticated_principal: str | None,
        claimed_canonical: str | None,
        now: float,
    ) -> tuple[bool, int, tuple[str, str | None, str | None]]:
        """Atomically decide whether to attempt a bus alert and reserve the slot.

        The caller must follow a ``True`` result with either
        :meth:`commit_bus_alert` (after the DB write commits) or
        :meth:`release_bus_alert` (if delivery fails), so failed writes do not
        burn the rate-limit window or lose accumulated repeat counts.
        """
        key = (auth_result, authenticated_principal, claimed_canonical)
        with self._alert_lock:
            if key not in self._last_bus_alert:
                self._evict_if_full(now)
            count = self._repeat_counts.get(key, 0) + 1
            self._repeat_counts[key] = count
            if key in self._in_flight_bus_alerts:
                return False, count, key
            last = self._last_bus_alert.get(key)
            if last is None or (now - last) >= self._alarm_window:
                self._repeat_counts[key] = 0
                self._in_flight_bus_alerts.add(key)
                return True, count, key
            return False, count, key

    def commit_bus_alert(self, key: tuple[str, str | None, str | None], *, now: float) -> None:
        with self._alert_lock:
            self._in_flight_bus_alerts.discard(key)
            self._last_bus_alert[key] = now

    def release_bus_alert(
        self, key: tuple[str, str | None, str | None], *, restore_count: int
    ) -> None:
        with self._alert_lock:
            self._in_flight_bus_alerts.discard(key)
            self._repeat_counts[key] = self._repeat_counts.get(key, 0) + restore_count


class BusAudit(BusStorage):
    key_store: AuthKeyStore
    audit_logger: _SanitizedAuditLogger

    def _log_key_reload_failure(self, error_type: str) -> None:
        self.audit_logger.log_alarm(
            {
                "event": "auth_key_reload_failed",
                "error_type": error_type,
                "ts": provider.auth_server().time.time(),
            }
        )

    def _log_defensive_revocation(self, revoked_key_ids: list[str], error_type: str) -> None:
        self.audit_logger.log_alarm(
            {
                "event": "auth_key_defensive_revocation_applied",
                "revoked_key_ids": list(revoked_key_ids),
                "reload_error": error_type,
                "ts": provider.auth_server().time.time(),
            }
        )

    def _sanitize_claimed_agent(self, claimed_agent: str | None) -> tuple[str | None, str | None]:
        if claimed_agent is None or claimed_agent == "":
            return None, None
        known = self.key_store.known_canonical_names()
        if claimed_agent in known:
            return claimed_agent, None
        digest = hashlib.sha256(claimed_agent.encode("utf-8")).hexdigest()[:12]
        return "<non-canonical>", digest

    @staticmethod
    def _security_alert_recipients() -> tuple[str, ...]:
        raw = provider.auth_server().os.environ.get(
            "AGENT_BUS_SECURITY_ALERT_RECIPIENTS", "orchestrator"
        )
        seen: dict[str, None] = {}
        for part in raw.split(","):
            recip = part.strip()
            if recip and not recip.startswith("channel:") and not FACADE_SEAT_RE.fullmatch(recip):
                seen[recip] = None
        return tuple(seen)

    def emit_audit_log(
        self,
        log_row: dict[str, Any],
        *,
        ctx: AuthContext,
        alarm: bool = False,
        swallow_errors: bool = False,
    ) -> None:
        """Emit JSONL audit/alarm log rows and optional bus security alert.

        When ``swallow_errors=True`` (used by post-commit callers where the DB
        mutation and ``auth_audit`` row have already committed atomically) and
        ``alarm`` is False, logging faults are reported to stderr instead of
        turning a committed write into an error. Rejection and ``alarm=True``
        paths always propagate emission failures.

        Existence-dependent alarms (``_SEQUENCE_ISOLATED_ALERT_RESULTS``) are
        persisted to the dedicated ``auth_alerts`` table rather than ``messages``
        so they never consume IDs from the shared ``messages`` AUTOINCREMENT
        sequence (Issue #41).
        """
        if _write_admission.defer(self, log_row, ctx, alarm):
            return
        try:
            self.audit_logger.log_request(log_row)
            if not alarm:
                return
            self.audit_logger.log_alarm(log_row)
            if _write_admission.blocked(self):
                return
            now = float(log_row["ts"])
            auth_result = str(log_row["auth_result"])
            auth_principal = log_row.get("authenticated_principal")
            auth_kid = log_row.get("auth_key_id")
            claimed_canon = log_row.get("claimed_agent_canonical")
            claimed_sha = log_row.get("claimed_agent_sha256_prefix")
            target_message_id = log_row.get("target_message_id")
            recipients = self._security_alert_recipients()
            if not recipients:
                return
            emit, repeat_count, alert_key = self.audit_logger.reserve_bus_alert(
                auth_result=auth_result,
                authenticated_principal=auth_principal,
                claimed_canonical=claimed_canon,
                now=now,
            )
            if emit:
                subject = f"[security-alert] {auth_result}"
                alert_body = json.dumps(
                    {
                        "auth_result": auth_result,
                        "correlation_id": ctx.correlation_id,
                        "auth_key_id": auth_kid,
                        "authenticated_principal": auth_principal,
                        "claimed_agent_canonical": claimed_canon,
                        "claimed_agent_sha256_prefix": claimed_sha,
                        "repeat_count": repeat_count,
                    },
                    sort_keys=True,
                )
                try:
                    with self._conn() as c:
                        c.execute("BEGIN IMMEDIATE")
                        if auth_result in _SEQUENCE_ISOLATED_ALERT_RESULTS:
                            for recip in recipients:
                                c.execute(
                                    """
                                    INSERT INTO auth_alerts(
                                        ts, recipient, subject, body, auth_result,
                                        authenticated_principal, auth_key_id,
                                        claimed_agent_canonical, claimed_agent_sha256_prefix,
                                        target_message_id, repeat_count, correlation_id, auth_mode
                                    ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
                                    """,
                                    (
                                        now,
                                        recip,
                                        subject,
                                        alert_body,
                                        auth_result,
                                        auth_principal,
                                        auth_kid,
                                        claimed_canon,
                                        claimed_sha,
                                        target_message_id,
                                        repeat_count,
                                        ctx.correlation_id,
                                        ctx.auth_mode,
                                    ),
                                )
                        else:
                            for recip in recipients:
                                c.execute(
                                    """
                                    INSERT INTO messages(
                                        ts, from_agent, to_agent, subject, body, thread,
                                        authenticated_from_principal, auth_key_id,
                                        client_instance_id, correlation_id, auth_mode
                                    ) VALUES(?,?,?,?,?,?,?,?,?,?,?)
                                    """,
                                    (
                                        now,
                                        "agent-bus-security",
                                        recip,
                                        subject,
                                        alert_body,
                                        "security-alerts",
                                        "system:agent-bus-security",
                                        "system",
                                        "agent-bus-security:server",
                                        ctx.correlation_id,
                                        ctx.auth_mode,
                                    ),
                                )
                        c.execute("COMMIT")
                except Exception:
                    self.audit_logger.release_bus_alert(alert_key, restore_count=repeat_count)
                    raise
                else:
                    self.audit_logger.commit_bus_alert(alert_key, now=now)
        except Exception as exc:  # best-effort only for non-alarm post-commit logging
            if not swallow_errors or alarm:
                raise
            # never fail a committed write on stderr error
            with contextlib.suppress(Exception):
                sys.stderr.write(f"agent-bus audit log emission failed ({type(exc).__name__})\n")

    def record_audit(
        self,
        *,
        ctx: AuthContext,
        tool: str,
        claimed_agent: str | None,
        target_message_id: int | None,
        auth_result: str,
        alarm: bool = False,
        conn: sqlite3.Connection | None = None,
        emit_log: bool = True,
    ) -> dict[str, Any]:
        now = provider.auth_server().time.time()
        claimed_canon, claimed_sha = self._sanitize_claimed_agent(claimed_agent)
        auth_principal = ctx.principal.principal_id if ctx.principal is not None else None
        auth_kid = ctx.principal.key_id if ctx.principal is not None else None
        client_inst = ctx.effective_client_instance_id
        insert_sql = """
            INSERT INTO auth_audit(
                created_at, correlation_id, auth_mode, tool, http_method, peer_ip,
                authenticated_principal, auth_key_id, client_instance_id,
                claimed_agent_canonical, claimed_agent_sha256_prefix,
                target_message_id, auth_result
            ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)
        """
        insert_params = (
            now,
            ctx.correlation_id,
            ctx.auth_mode,
            tool,
            ctx.http_method,
            ctx.peer_ip,
            auth_principal,
            auth_kid,
            client_inst,
            claimed_canon,
            claimed_sha,
            target_message_id,
            auth_result,
        )
        if _write_admission.diagnostic(self, tool, ctx, alarm):
            return {}
        if conn is not None:
            conn.execute(insert_sql, insert_params)
        else:
            with self._conn() as c:
                c.execute("BEGIN IMMEDIATE")
                c.execute(insert_sql, insert_params)
                c.execute("COMMIT")

        log_row = {
            "ts": now,
            "correlation_id": ctx.correlation_id,
            "auth_mode": ctx.auth_mode,
            "tool": tool,
            "http_method": ctx.http_method,
            "peer_ip": ctx.peer_ip,
            "authenticated_principal": auth_principal,
            "auth_key_id": auth_kid,
            "client_instance_id": client_inst,
            "claimed_agent_canonical": claimed_canon,
            "claimed_agent_sha256_prefix": claimed_sha,
            "target_message_id": target_message_id,
            "auth_result": auth_result,
        }
        if emit_log:
            self.emit_audit_log(log_row, ctx=ctx, alarm=alarm)
        return log_row
