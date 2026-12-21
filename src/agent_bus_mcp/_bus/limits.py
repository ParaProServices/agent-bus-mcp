# SPDX-License-Identifier: Apache-2.0
"""Request rate limits and anonymous rejection aggregation."""

from __future__ import annotations

import threading
from typing import Any

from agent_bus_mcp._bus import provider
from agent_bus_mcp._bus.audit import _SanitizedAuditLogger


class _TokenBucket:
    """Thread-safe monotonic token bucket."""

    def __init__(self, rate_per_sec: float, burst: float) -> None:
        self._rate = max(0.0, float(rate_per_sec))
        self._burst = max(1.0, float(burst))
        self._tokens = self._burst
        self._last = provider.auth_server().time.monotonic()
        self._lock = provider.auth_server().threading.Lock()

    def allow(self, cost: float = 1.0) -> bool:
        if self._rate <= 0:
            return True
        now = provider.auth_server().time.monotonic()
        with self._lock:
            elapsed = max(0.0, now - self._last)
            self._last = now
            self._tokens = min(self._burst, self._tokens + elapsed * self._rate)
            if self._tokens >= cost:
                self._tokens -= cost
                return True
            return False


class _PerKeyRateLimiter:
    """Bounded per-key token-bucket rate limiter."""

    _MAX_KEYS = 4096

    def __init__(self, rate_per_sec: float = 30.0, burst: float = 120.0) -> None:
        self._rate = max(0.0, float(rate_per_sec))
        self._burst = max(1.0, float(burst))
        self._buckets: dict[str, tuple[_TokenBucket, float]] = {}
        self._lock = provider.auth_server().threading.Lock()

    def allow(self, key_id: str) -> bool:
        if self._rate <= 0:
            return True
        now = provider.auth_server().time.monotonic()
        with self._lock:
            entry = self._buckets.get(key_id)
            if entry is None:
                if len(self._buckets) >= self._MAX_KEYS:
                    oldest_key = min(self._buckets.items(), key=lambda kv: kv[1][1])[0]
                    self._buckets.pop(oldest_key, None)
                bucket = _TokenBucket(self._rate, self._burst)
                self._buckets[key_id] = (bucket, now)
            else:
                bucket = entry[0]
                self._buckets[key_id] = (bucket, now)
        return bucket.allow()


class _AnonymousRejectionTracker:
    """Bounded in-memory aggregator for unauthenticated 401/406 rejections.

    Writes ZERO rows to SQLite so unauthenticated traffic cannot lock the DB
    or grow `auth_audit` unboundedly. Periodically flushes aggregated counts
    to the rotating JSONL alarm log (and on `close()`).
    """

    _MAX_BUCKETS = 256

    def __init__(
        self,
        audit_logger: _SanitizedAuditLogger,
        *,
        flush_interval_seconds: float = 10.0,
        flush_threshold: int = 100,
    ) -> None:
        self._audit_logger = audit_logger
        self._flush_interval = max(0.05, float(flush_interval_seconds))
        self._flush_threshold = max(1, int(flush_threshold))
        self._counts: dict[tuple[str, str], int] = {}
        self._total_since_flush = 0
        self._total_recorded = 0
        self._last_flush = provider.auth_server().time.monotonic()
        self._flush_timer: threading.Timer | None = None
        self._closed = False
        self._inflight_flushes = 0
        self._lock = provider.auth_server().threading.Lock()
        self._flush_done = provider.auth_server().threading.Condition(self._lock)

    def _arm_timer_locked(self) -> None:
        if self._closed or self._flush_timer is not None or self._total_since_flush <= 0:
            return
        timer = provider.auth_server().threading.Timer(self._flush_interval, self._timer_flush)
        timer.daemon = True
        try:
            timer.start()
        except RuntimeError:
            return
        self._flush_timer = timer

    def _cancel_timer_locked(self) -> threading.Timer | None:
        timer = self._flush_timer
        self._flush_timer = None
        if timer is not None:
            timer.cancel()
        return timer

    def _emit_payload(self, payload: dict[str, Any]) -> None:
        try:
            self._audit_logger.log_alarm(payload)
        finally:
            with self._lock:
                self._inflight_flushes -= 1
                if self._inflight_flushes <= 0:
                    self._flush_done.notify_all()

    def _timer_flush(self) -> None:
        self.flush()

    @property
    def total_recorded(self) -> int:
        with self._lock:
            return self._total_recorded

    def record(self, *, auth_result: str, peer_ip: str | None) -> None:
        now = provider.auth_server().time.monotonic()
        flush_payload: dict[str, Any] | None = None
        with self._lock:
            key = (auth_result, peer_ip or "<unknown>")
            if key not in self._counts and len(self._counts) >= self._MAX_BUCKETS:
                key = (auth_result, "<overflow>")
            self._counts[key] = self._counts.get(key, 0) + 1
            self._total_since_flush += 1
            self._total_recorded += 1
            if (
                self._total_since_flush >= self._flush_threshold
                or (now - self._last_flush) >= self._flush_interval
            ):
                self._cancel_timer_locked()
                flush_payload = self._drain_locked(now)
                if flush_payload is not None:
                    self._inflight_flushes += 1
            else:
                self._arm_timer_locked()
        if flush_payload is not None:
            self._emit_payload(flush_payload)

    def _drain_locked(self, now_mono: float) -> dict[str, Any] | None:
        if not self._counts:
            self._last_flush = now_mono
            return None
        by_reason: dict[str, int] = {}
        by_peer: dict[str, int] = {}
        for (reason, peer), count in self._counts.items():
            by_reason[reason] = by_reason.get(reason, 0) + count
            by_peer[peer] = by_peer.get(peer, 0) + count
        payload = {
            "event": "anonymous_auth_rejections_summary",
            "ts": provider.auth_server().time.time(),
            "total": self._total_since_flush,
            "by_reason": by_reason,
            "by_peer": by_peer,
        }
        self._counts.clear()
        self._total_since_flush = 0
        self._last_flush = now_mono
        return payload

    def flush(self) -> dict[str, Any] | None:
        with self._lock:
            self._cancel_timer_locked()
            payload = self._drain_locked(provider.auth_server().time.monotonic())
            if payload is not None:
                self._inflight_flushes += 1
        if payload is not None:
            self._emit_payload(payload)
        return payload

    def close(self) -> dict[str, Any] | None:
        with self._lock:
            self._closed = True
            timer = self._cancel_timer_locked()
            payload = self._drain_locked(provider.auth_server().time.monotonic())
            if payload is not None:
                self._inflight_flushes += 1
        if payload is not None:
            self._emit_payload(payload)
        with self._lock:
            self._flush_done.wait_for(lambda: self._inflight_flushes <= 0)
        if timer is not None and timer is not provider.auth_server().threading.current_thread():
            timer.join(timeout=2.0)
        return payload
