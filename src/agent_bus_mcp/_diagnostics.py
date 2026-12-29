# SPDX-License-Identifier: Apache-2.0
"""Pure classifications for operator-visible evidence."""

import math
from itertools import pairwise
from statistics import median

ORDER = [
    "paths", "schema", "package", "collisions", "sqlite", "anchor", "token", "sidecar", "pin",
    "generation", "service", "route", "proof", "identity", "grants", "db", "reserve",
    "checkpoint", "storage", "alerts", "proof_drops", "lock", "process", "cadence", "drift",
    "server_served_read", "poller_seen", "watcher_observed", "host_notified", "acknowledged",
    "completed",
]


def exit_code(entries):
    statuses = {item["status"] for item in entries if item["required"]}
    for status, code in (("unsafe", 2), ("fail", 1), ("unknown", 4)):
        if status in statuses:
            return code
    return 0


def cadence(samples, interval, duration):
    if (
        not samples
        or interval <= 0
        or any(type(t) not in (float, int) or not math.isfinite(t) for t in samples)
    ):
        return "unknown", "insufficient_samples"
    gaps = [b - a for a, b in pairwise(samples) if a != b]
    if any(g < 0 for g in gaps):
        return "unknown", "clock_regression"
    if not gaps and duration >= 3 * interval:
        return "fail", "stalled"
    if len(gaps) < 3:
        return "unknown", "insufficient_samples"
    ratio = median(gaps) / interval
    if ratio < 0.5:
        return "fail", "overactive"
    if ratio > 2:
        return "fail", "slow"
    return "pass", "healthy"


def process(pid, recorded, actual, count, self_pid):
    if count > 1:
        return "fail", "duplicate_owner"
    if pid == self_pid:
        return "fail", "self_owner"
    if recorded is None:
        return "unknown", "birth_unknown"
    if actual is None:
        return "fail", "dead_owner"
    if actual != recorded:
        return "fail", "pid_reused"
    return "pass", "live_owner"


def drift(expected, actual, expired):
    if not expected or not actual:
        return "unknown", "inventory_missing"
    if expired or expected != actual:
        return "fail", "install_drift"
    return "pass", "inventory_match"


def _proof_fields(data):
    counters = data.get("totals")
    return (
        type(data.get("v")) is int
        and data["v"] == 1
        and type(data.get("generation")) is int
        and data["generation"] >= 0
        and isinstance(data.get("instance_id"), str)
        and data["instance_id"]
        and type(data.get("ts")) in (int, float)
        and type(data.get("report_loss")) is bool
        and type(data.get("saturated")) is bool
        and isinstance(counters, dict)
        and set(counters) == {"admission", "rate", "deadline", "internal", "malformed"}
        and all(type(n) is int and 0 <= n <= 2**64 - 1 for n in counters.values())
    )


def proof(data, now):
    if not isinstance(data, dict) or not _proof_fields(data) or not 0 <= now - data["ts"] <= 120:
        return "unknown", "proof_stale"
    active = data.get("active_connections")
    known = type(active) is int and active >= 0
    if data.get("report_loss") or data.get("saturated") or (type(active) is int and active > 256):
        return "fail", "proof_health"
    if (known and active == 256) or any(data.get("totals", {}).values()):
        return "warn", "proof_pressure"
    if not known:
        return "unknown", "connections_unknown"
    return "pass", "proof_current"
