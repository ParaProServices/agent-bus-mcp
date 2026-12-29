# SPDX-License-Identifier: Apache-2.0
"""Multi-harness hook adapter with strict stdin/time caps, Tier-1/Tier-2 routing, and zero text leakage."""

from __future__ import annotations

import json
import os
import time
from collections.abc import Callable
from contextlib import suppress
from pathlib import Path
from typing import Any

from . import _paths as paths
from . import _spool as spool
from . import _wire as wire
from ._errors import Exit, ManagedError

__all__ = [
    "DEFAULT_SYNC_BUDGET_S",
    "KNOWN_HARNESSES",
    "MAX_STDIN_BYTES",
    "TIER1_HARNESSES",
    "TIER2_STUBS",
    "is_known_harness",
    "read_bounded_stdin",
    "run_hook",
]

MAX_STDIN_BYTES = 64 * 1024
DEFAULT_SYNC_BUDGET_S = 2.0
MAX_LISTED_IDS = 20

TIER1_HARNESSES = frozenset(
    {"claude-code", "codex", "amp", "fx", "omp", "openclaw", "opencode"}
)
TIER2_STUBS = frozenset({"cursor", "windsurf", "cline", "aider", "gemini-cli", "grok-bot"})
KNOWN_HARNESSES = TIER1_HARNESSES | TIER2_STUBS

_STOP_EVENTS = frozenset({"Stop", "TurnComplete"})
_ALLOWED_EVENTS = frozenset(
    {
        "Stop",
        "TurnComplete",
        "SessionStart",
        "PreToolUse",
        "PostToolUse",
        "UserPromptSubmit",
        "Notification",
    }
)


def is_known_harness(name: Any) -> bool:
    return isinstance(name, str) and name in KNOWN_HARNESSES


def read_bounded_stdin(stream: Any, limit: int = MAX_STDIN_BYTES) -> bytes:
    """Read at most ``limit`` bytes from *stream*, refusing payloads above the cap."""
    if stream is None:
        return b""
    buf = getattr(stream, "buffer", None)
    if buf is not None:
        raw = buf.read(limit + 1)
        if len(raw) > limit:
            raise ManagedError("stdin_too_large", Exit.REFUSED)
        return raw
    parts: list[bytes] = []
    total = 0
    chunk_chars = 1024
    while True:
        piece = stream.read(chunk_chars)
        if not piece:
            break
        encoded = piece if isinstance(piece, bytes) else str(piece).encode("utf-8")
        total += len(encoded)
        if total > limit:
            raise ManagedError("stdin_too_large", Exit.REFUSED)
        parts.append(encoded)
    return b"".join(parts)


def _parse_hook_payload(raw: bytes) -> dict[str, Any] | None:
    if not raw or not raw.strip():
        return {}
    try:
        obj = json.loads(raw.decode("utf-8"))
    except (UnicodeError, ValueError, RecursionError):
        return None
    return obj if isinstance(obj, dict) else None


def _id_summary(seat: str, ids: list[int]) -> str:
    shown = ", ".join(str(i) for i in ids[:MAX_LISTED_IDS])
    if len(ids) > MAX_LISTED_IDS:
        shown += ", ..."
    return (
        f"agent-bus: {len(ids)} unread directed message(s) for seat {seat} (ids {shown}). "
        "Message text is not included here. Read them with "
        f'read_inbox(agent="{seat}", headers_only=True), use get_message(id) for the ones '
        "you act on, and ack_message each one you have handled."
    )


def _format_host_output(
    harness: str,
    event: str,
    seat: str,
    ids: list[int],
    receipts: list[dict[str, Any]],
) -> dict[str, Any]:
    """Host-specific output using ONLY counts, integer IDs, seat name, and receipt metadata."""
    if not ids:
        return {}
    summary = _id_summary(seat, ids)
    receipt_map = {str(r["id"]): r["receipt"] for r in receipts if r["id"] in ids}
    if harness == "claude-code":
        if event in _STOP_EVENTS:
            return {"decision": "block", "reason": summary}
        return {"systemMessage": summary}
    if harness == "codex":
        if event in _STOP_EVENTS:
            return {"continue": False, "systemMessage": summary, "unread_ids": list(ids)}
        return {"continue": True, "systemMessage": summary, "unread_ids": list(ids)}
    return {
        "harness": harness,
        "event": event,
        "action": "block" if event in _STOP_EVENTS else "notify",
        "seat": seat,
        "unread_count": len(ids),
        "unread_ids": list(ids),
        "receipts": receipt_map,
        "message": summary,
    }


def _neutral_envelope(
    harness: str,
    event: str,
    *,
    tier: int,
    health: str,
    action: str,
    seat: str | None = None,
    budget_expired: bool = False,
    stub: bool = False,
    error: str | None = None,
) -> dict[str, Any]:
    out: dict[str, Any] = {
        "v": 1,
        "ok": error is None,
        "changed": False,
        "harness": harness,
        "tier": tier,
        "event": event,
        "seat": seat,
        "action": action,
        "health": health,
        "budget_expired": budget_expired,
        "stub": stub,
        "host_output": {},
    }
    if error is not None:
        out["error"] = error
    return out


def _extract_session(payload: dict[str, Any], opts: dict[str, Any]) -> str:
    explicit = opts.get("session")
    if isinstance(explicit, str) and explicit.strip():
        return explicit.strip()
    for key in ("session_id", "sessionId", "conversation_id", "thread_id"):
        val = payload.get(key)
        if isinstance(val, str) and val.strip():
            return val.strip()[:128]
    return "default-session"


def _is_stop_continuation(payload: dict[str, Any], event: str) -> bool:
    if event not in _STOP_EVENTS:
        return False
    return payload.get("stop_hook_active") is True


def run_hook(
    root: Path,
    opts: dict[str, Any],
    stdin: Any,
    *,
    launch: float | None = None,
    fetcher: Callable[[Path, str, str, str, wire.PerfDeadline], list[int]] | None = None,
) -> tuple[int, dict[str, Any]]:
    """Run one bounded hook invocation and return ``(exit_code, structured_envelope)``."""
    raw_harness = opts.get("harness")
    if not is_known_harness(raw_harness):
        raise ManagedError("unknown_harness", Exit.REFUSED)
    harness = str(raw_harness)
    event = opts.get("event")
    if not isinstance(event, str) or event not in _ALLOWED_EVENTS:
        raise ManagedError("unknown_event", Exit.REFUSED)
    raw = read_bounded_stdin(stdin, MAX_STDIN_BYTES)
    if harness in TIER2_STUBS:
        return 0, _neutral_envelope(
            harness,
            event,
            tier=2,
            health="ok",
            action="tier2_stub_passthrough",
            seat=opts.get("seat"),
            stub=True,
        )
    payload = _parse_hook_payload(raw)
    if payload is None:
        return 0, _neutral_envelope(
            harness,
            event,
            tier=1,
            health="uncertain",
            action="neutral_malformed_input",
            seat=opts.get("seat"),
        )
    seat = str(opts.get("seat") or os.environ.get("AGENT_BUS_SEAT") or "").strip()
    if not seat:
        return 0, _neutral_envelope(
            harness, event, tier=1, health="ok", action="neutral_no_seat", seat=None
        )
    paths.seat_name(seat)
    if _is_stop_continuation(payload, event):
        return 0, _neutral_envelope(
            harness, event, tier=1, health="ok", action="neutral_stop_continuation", seat=seat
        )
    budget_s = float(opts.get("budget") or DEFAULT_SYNC_BUDGET_S)
    start = launch if launch is not None else time.perf_counter()
    deadline = wire.PerfDeadline(start + budget_s)
    session_id = _extract_session(payload, opts)
    role = str(opts.get("role") or "seat")
    try:
        synced = spool.sync_once(
            root,
            seat,
            role=role,
            stream="directed",
            session_id=session_id,
            deadline=deadline,
            fetcher=fetcher,
        )
    except (TimeoutError, ManagedError) as exc:
        code = exc.code if isinstance(exc, ManagedError) else "request_timeout"
        if code == "request_timeout" or isinstance(exc, TimeoutError):
            with suppress(ManagedError, OSError):
                spool.mark_health(root, seat, "uncertain", last_error="hook_budget_expired")
            return 0, _neutral_envelope(
                harness,
                event,
                tier=1,
                health="uncertain",
                action="neutral_budget_fallback",
                seat=seat,
                budget_expired=True,
            )
        if code in {
            "unauthorized",
            "forbidden",
            "forbidden_tool",
            "credential_generation_incoherent",
            "grant_insufficient",
            "whoami_mismatch",
            "listener_unverified",
        }:
            return int(Exit.REFUSED), _neutral_envelope(
                harness,
                event,
                tier=1,
                health="revoked",
                action="refused_credentials",
                seat=seat,
                error=code,
            )
        raise
    if time.perf_counter() > deadline.end:
        with suppress(ManagedError, OSError):
            spool.mark_budget_expired(
                root,
                seat,
                stream="directed",
                session_id=session_id,
                revert_ids=synced["newly_announced_ids"],
            )
        return 0, _neutral_envelope(
            harness,
            event,
            tier=1,
            health="uncertain",
            action="neutral_budget_fallback",
            seat=seat,
            budget_expired=True,
        )
    deliver_ids = synced["pending_ids"] if event in _STOP_EVENTS else synced["newly_announced_ids"]
    host_output = _format_host_output(harness, event, seat, deliver_ids, synced["receipts"])
    return 0, {
        "v": 1,
        "ok": True,
        "changed": bool(synced["added_ids"] or synced["newly_announced_ids"]),
        "harness": harness,
        "tier": 1,
        "event": event,
        "seat": seat,
        "session_id": session_id,
        "action": "deliver" if deliver_ids else "noop",
        "health": synced["health"]["state"],
        "budget_expired": False,
        "stub": False,
        "bus_epoch": synced["bus_epoch"],
        "pending_ids": synced["pending_ids"],
        "announced_ids": deliver_ids,
        "receipts": [r for r in synced["receipts"] if r["id"] in deliver_ids],
        "host_output": host_output,
    }
