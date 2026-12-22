# SPDX-License-Identifier: Apache-2.0
"""Crash-safe, bounded, ID-only local delivery spool and receipt-gated retirement."""

from __future__ import annotations

import hmac
import os
import re
import secrets
import stat
import time
from contextlib import contextmanager, suppress
from pathlib import Path
from typing import Any, Callable

from . import _managed_http as managed_http
from . import _paths as paths
from . import _private_io as io
from . import _wire as wire
from ._errors import Exit, ManagedError, check

__all__ = [
    "MAX_JOURNAL_BYTES",
    "MAX_PENDING_IDS",
    "STREAMS",
    "ingest_ids",
    "load_profile_epoch",
    "mark_budget_expired",
    "mark_health",
    "read_health",
    "retire_id",
    "run_spool",
    "spool_dir",
    "sync_once",
]

MAX_JOURNAL_BYTES = 4 * 1024 * 1024
MAX_PENDING_IDS = 10_000
MAX_RETIRED_IDS = 20_000
MAX_RECEIPTS_PER_ID = 32
_FETCH_PAGE_LIMIT = 200
_MAX_FETCH_PAGES = 64
STREAMS = frozenset({"directed", "broadcast"})
_STATES = frozenset({"ok", "uncertain", "degraded", "cap_reached", "revoked", "corrupt"})
_POS_INT_RE = re.compile(r"[1-9][0-9]{0,18}")
_HEX32_RE = re.compile(r"[0-9a-f]{32}")
_HEX64_RE = re.compile(r"[0-9a-f]{64}")
_SESSION_RE = re.compile(r"[\x21-\x7e]{1,128}")
_REVOKED_CODES = frozenset(
    {
        "unauthorized",
        "forbidden",
        "forbidden_tool",
        "credential_generation_incoherent",
        "grant_insufficient",
        "whoami_mismatch",
        "listener_unverified",
    }
)


def _valid_session(session_id: Any) -> str:
    if not isinstance(session_id, str) or not _SESSION_RE.fullmatch(session_id):
        raise ManagedError("invalid_session", Exit.REFUSED)
    return session_id


def _valid_stream(stream: Any) -> str:
    if not isinstance(stream, str) or stream not in STREAMS:
        raise ManagedError("invalid_stream", Exit.REFUSED)
    return stream


def _valid_id(value: Any) -> int:
    if type(value) is not int or not (1 <= value <= 2**63 - 1):
        raise ManagedError("invalid_message_id", Exit.REFUSED)
    return value


def load_profile_epoch(root: Path) -> tuple[str, dict[str, Any]]:
    """Read and validate profile.json and return ``(bus_epoch, profile_doc)``."""
    raw = io.read(root / "profile.json")
    epoch = raw.get("bus_epoch")
    check(isinstance(epoch, str) and _HEX32_RE.fullmatch(epoch), "invalid_bus_epoch")
    paths.validate(raw, root, epoch)
    return epoch, raw


def spool_dir(root: Path, epoch: str, seat: str) -> Path:
    """Canonical owner-private spool directory for ``(root, epoch, seat)``."""
    check(isinstance(epoch, str) and _HEX32_RE.fullmatch(epoch), "invalid_bus_epoch")
    paths.seat_name(seat)
    return io.relative(root, f"spool/{epoch}/{seat}")


def _is_link_or_reparse(path: Path) -> bool:
    try:
        st = path.lstat()
    except OSError:
        return False
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & reparse_flag)


def _cleanup_stray_temps(sdir: Path) -> None:
    if not sdir.exists():
        return
    for entry in sdir.iterdir():
        if entry.name.startswith(".publish-") or entry.name.endswith(".tmp"):
            if _is_link_or_reparse(entry):
                raise ManagedError("unsafe_spool_temp", Exit.REFUSED)
            with suppress(OSError, ManagedError):
                io.remove(entry)


@contextmanager
def _locked_spool(root: Path, epoch: str, seat: str, *, deadline_s: float = 2.0):
    sdir = spool_dir(root, epoch, seat)
    io.private(sdir)
    lock_file = sdir / "spool.lock"
    end = time.perf_counter() + max(0.05, deadline_s)
    handle = io.lease_retry(lock_file, deadline=end)
    try:
        _cleanup_stray_temps(sdir)
        yield sdir
    finally:
        with suppress(OSError):
            handle.close()


def _empty_journal(epoch: str, seat: str) -> dict[str, Any]:
    return {
        "v": 1,
        "bus_epoch": epoch,
        "seat": seat,
        "pending": {"directed": {}, "broadcast": {}},
        "retired": {"directed": [], "broadcast": []},
        "cursors": {"directed": 0, "broadcast": 0},
    }


def _validate_entry(key: Any, entry: Any) -> None:
    if not isinstance(key, str) or not _POS_INT_RE.fullmatch(key):
        raise ManagedError("spool_corrupt", Exit.OPERATION)
    if not isinstance(entry, dict) or set(entry) != {"first_seen", "last_seen", "receipts"}:
        raise ManagedError("spool_corrupt", Exit.OPERATION)
    for ts_key in ("first_seen", "last_seen"):
        val = entry[ts_key]
        if type(val) not in (int, float) or val < 0:
            raise ManagedError("spool_corrupt", Exit.OPERATION)
    receipts = entry["receipts"]
    if not isinstance(receipts, dict) or len(receipts) > MAX_RECEIPTS_PER_ID:
        raise ManagedError("spool_corrupt", Exit.OPERATION)
    for sid, tok in receipts.items():
        if (
            not isinstance(sid, str)
            or not _SESSION_RE.fullmatch(sid)
            or not isinstance(tok, str)
            or not _HEX64_RE.fullmatch(tok)
        ):
            raise ManagedError("spool_corrupt", Exit.OPERATION)


def _validate_journal(doc: Any, epoch: str, seat: str) -> dict[str, Any]:
    base_keys = {"v", "bus_epoch", "seat", "pending", "retired"}
    if not isinstance(doc, dict) or set(doc) not in (base_keys, base_keys | {"cursors"}):
        raise ManagedError("spool_corrupt", Exit.OPERATION)
    if doc["v"] != 1 or doc["bus_epoch"] != epoch or doc["seat"] != seat:
        raise ManagedError("spool_corrupt", Exit.OPERATION)
    pending = doc["pending"]
    retired = doc["retired"]
    if (
        not isinstance(pending, dict)
        or set(pending) != STREAMS
        or not isinstance(retired, dict)
        or set(retired) != STREAMS
    ):
        raise ManagedError("spool_corrupt", Exit.OPERATION)
    cursors = doc.get("cursors")
    if cursors is not None:
        if not isinstance(cursors, dict) or set(cursors) != STREAMS:
            raise ManagedError("spool_corrupt", Exit.OPERATION)
        for stream in STREAMS:
            cval = cursors[stream]
            if type(cval) is not int or not (0 <= cval <= 2**63 - 1):
                raise ManagedError("spool_corrupt", Exit.OPERATION)
    total_pending = 0
    for stream in STREAMS:
        bucket = pending[stream]
        if not isinstance(bucket, dict):
            raise ManagedError("spool_corrupt", Exit.OPERATION)
        total_pending += len(bucket)
        for key, entry in bucket.items():
            _validate_entry(key, entry)
        ret_list = retired[stream]
        if not isinstance(ret_list, list) or len(ret_list) > MAX_RETIRED_IDS:
            raise ManagedError("spool_corrupt", Exit.OPERATION)
        for item in ret_list:
            if type(item) is not int or item <= 0:
                raise ManagedError("spool_corrupt", Exit.OPERATION)
    if total_pending > MAX_PENDING_IDS:
        raise ManagedError("spool_corrupt", Exit.OPERATION)
    if "cursors" not in doc:
        doc["cursors"] = {"directed": 0, "broadcast": 0}
    return doc


def _read_journal_unlocked(sdir: Path, epoch: str, seat: str) -> tuple[dict[str, Any], int]:
    jpath = sdir / "journal.json"
    if not jpath.exists():
        empty = _empty_journal(epoch, seat)
        return empty, len(io.canonical(empty))
    try:
        raw = io.load(jpath, limit=MAX_JOURNAL_BYTES)
        doc = io.decode(raw)
        if raw != io.canonical(doc):
            raise ManagedError("spool_corrupt", Exit.OPERATION)
    except ManagedError as exc:
        if exc.code == "spool_corrupt":
            raise
        raise ManagedError("spool_corrupt", Exit.OPERATION) from exc
    except (OSError, ValueError, TypeError, RecursionError) as exc:
        raise ManagedError("spool_corrupt", Exit.OPERATION) from exc
    return _validate_journal(doc, epoch, seat), len(raw)


def _pending_count(doc: dict[str, Any]) -> tuple[int, int, int]:
    directed = len(doc["pending"]["directed"])
    broadcast = len(doc["pending"]["broadcast"])
    return directed + broadcast, directed, broadcast


def _write_health_unlocked(
    sdir: Path,
    *,
    epoch: str,
    seat: str,
    state: str,
    doc: dict[str, Any] | None,
    journal_bytes: int,
    last_error: str | None = None,
    last_sync_ok_at: float | None = None,
) -> dict[str, Any]:
    check(state in _STATES, "invalid_health_state")
    prev_ok: float | None = None
    hpath = sdir / "health.json"
    if last_sync_ok_at is None and hpath.exists():
        with suppress(OSError, ManagedError, ValueError, TypeError):
            prev = io.read(hpath)
            if isinstance(prev, dict) and type(prev.get("last_sync_ok_at")) in (int, float):
                prev_ok = float(prev["last_sync_ok_at"])
    total, directed, broadcast = _pending_count(doc) if doc is not None else (0, 0, 0)
    payload = {
        "v": 1,
        "bus_epoch": epoch,
        "seat": seat,
        "state": state,
        "updated_at": round(time.time(), 3),
        "pending_count": total,
        "pending_directed": directed,
        "pending_broadcast": broadcast,
        "journal_bytes": int(journal_bytes),
        "max_journal_bytes": MAX_JOURNAL_BYTES,
        "max_pending_ids": MAX_PENDING_IDS,
        "last_error": last_error,
        "last_sync_ok_at": (
            round(last_sync_ok_at, 3) if last_sync_ok_at is not None else prev_ok
        ),
    }
    io.persist(hpath, payload)
    return payload


def _save_journal_unlocked(
    sdir: Path,
    doc: dict[str, Any],
    *,
    epoch: str,
    seat: str,
    now: float,
    max_bytes: int = MAX_JOURNAL_BYTES,
    max_pending: int = MAX_PENDING_IDS,
) -> tuple[int, dict[str, Any]]:
    total, _, _ = _pending_count(doc)
    if total > max_pending:
        _write_health_unlocked(
            sdir,
            epoch=epoch,
            seat=seat,
            state="cap_reached",
            doc=None,
            journal_bytes=len(io.canonical(doc)),
            last_error="pending_id_cap_exceeded",
        )
        raise ManagedError("spool_cap_exceeded", Exit.OPERATION)
    encoded = io.canonical(doc)
    if len(encoded) > max_bytes:
        _write_health_unlocked(
            sdir,
            epoch=epoch,
            seat=seat,
            state="cap_reached",
            doc=None,
            journal_bytes=len(encoded),
            last_error="journal_byte_cap_exceeded",
        )
        raise ManagedError("spool_cap_exceeded", Exit.OPERATION)
    io.replace(sdir / "journal.json", encoded)
    health = _write_health_unlocked(
        sdir,
        epoch=epoch,
        seat=seat,
        state="ok",
        doc=doc,
        journal_bytes=len(encoded),
        last_error=None,
        last_sync_ok_at=now,
    )
    return len(encoded), health


def _record_receipt(entry: dict[str, Any], session_id: str) -> str:
    receipts = entry["receipts"]
    existing = receipts.get(session_id)
    if existing is not None:
        return existing
    if len(receipts) >= MAX_RECEIPTS_PER_ID:
        raise ManagedError("receipt_cap_reached", Exit.REFUSED)
    token = secrets.token_hex(32)
    receipts[session_id] = token
    return token


def ingest_ids(
    root: Path,
    seat: str,
    ids: list[int],
    *,
    stream: str = "directed",
    session_id: str | None = None,
    cursor: int | None = None,
    now: float | None = None,
    max_bytes: int = MAX_JOURNAL_BYTES,
    max_pending: int = MAX_PENDING_IDS,
    deadline_s: float = 2.0,
    deadline_end: float | None = None,
) -> dict[str, Any]:
    """Idempotently ingest positive integer IDs into the per-seat spool journal."""
    stream = _valid_stream(stream)
    paths.seat_name(seat)
    if session_id is not None:
        session_id = _valid_session(session_id)
    if cursor is not None and (type(cursor) is not int or not (0 <= cursor <= 2**63 - 1)):
        raise ManagedError("invalid_cursor", Exit.REFUSED)
    clean_ids = sorted({_valid_id(i) for i in ids})
    ts = round(time.time() if now is None else float(now), 3)
    epoch, _ = load_profile_epoch(root)
    with _locked_spool(root, epoch, seat, deadline_s=deadline_s) as sdir:
        doc, _ = _read_journal_unlocked(sdir, epoch, seat)
        bucket = doc["pending"][stream]
        retired_set = set(doc["retired"][stream])
        added: list[int] = []
        duplicates = 0
        for mid in clean_ids:
            key = str(mid)
            if mid in retired_set:
                duplicates += 1
                continue
            if key in bucket:
                bucket[key]["last_seen"] = ts
                duplicates += 1
            else:
                bucket[key] = {"first_seen": ts, "last_seen": ts, "receipts": {}}
                added.append(mid)
        if cursor is not None and cursor > int(doc["cursors"][stream]):
            doc["cursors"][stream] = cursor
        if deadline_end is not None and time.perf_counter() > deadline_end:
            if added or cursor is not None:
                with suppress(ManagedError, OSError):
                    _save_journal_unlocked(
                        sdir,
                        doc,
                        epoch=epoch,
                        seat=seat,
                        now=ts,
                        max_bytes=max_bytes,
                        max_pending=max_pending,
                    )
            _write_health_unlocked(
                sdir,
                epoch=epoch,
                seat=seat,
                state="uncertain",
                doc=doc,
                journal_bytes=len(io.canonical(doc)),
                last_error="hook_budget_expired",
            )
            raise ManagedError("request_timeout", Exit.OPERATION)
        pending_ids = sorted(int(k) for k in bucket)
        receipts_out: list[dict[str, Any]] = []
        newly_announced: list[int] = []
        if session_id is not None:
            for mid in pending_ids:
                entry = bucket[str(mid)]
                was_seen = session_id in entry["receipts"]
                token = _record_receipt(entry, session_id)
                if not was_seen:
                    newly_announced.append(mid)
                receipts_out.append(
                    {
                        "bus_epoch": epoch,
                        "seat": seat,
                        "stream": stream,
                        "id": mid,
                        "session_id": session_id,
                        "receipt": token,
                    }
                )
        size, health = _save_journal_unlocked(
            sdir,
            doc,
            epoch=epoch,
            seat=seat,
            now=ts,
            max_bytes=max_bytes,
            max_pending=max_pending,
        )
    return {
        "v": 1,
        "ok": True,
        "bus_epoch": epoch,
        "seat": seat,
        "stream": stream,
        "added_ids": added,
        "duplicate_count": duplicates,
        "pending_ids": pending_ids,
        "newly_announced_ids": newly_announced,
        "receipts": receipts_out,
        "cursor": int(doc["cursors"][stream]),
        "journal_bytes": size,
        "health": health,
    }


def retire_id(
    root: Path,
    seat: str,
    message_id: int,
    *,
    stream: str = "directed",
    session_id: str,
    receipt: str,
    expected_epoch: str,
    deadline_s: float = 2.0,
) -> dict[str, Any]:
    """Session-receipt-gated local retirement of one pending spool ID (zero bus acks)."""
    stream = _valid_stream(stream)
    paths.seat_name(seat)
    mid = _valid_id(message_id)
    sid = _valid_session(session_id)
    if sid == "default-session":
        raise ManagedError("invalid_session", Exit.REFUSED)
    if not isinstance(receipt, str) or not _HEX64_RE.fullmatch(receipt):
        raise ManagedError("receipt_mismatch", Exit.REFUSED)
    if not isinstance(expected_epoch, str) or not _HEX32_RE.fullmatch(expected_epoch):
        raise ManagedError("epoch_mismatch", Exit.REFUSED)
    epoch, _ = load_profile_epoch(root)
    if not hmac.compare_digest(expected_epoch, epoch):
        raise ManagedError("epoch_mismatch", Exit.REFUSED)
    with _locked_spool(root, epoch, seat, deadline_s=deadline_s) as sdir:
        doc, _ = _read_journal_unlocked(sdir, epoch, seat)
        bucket = doc["pending"][stream]
        key = str(mid)
        entry = bucket.get(key)
        if entry is None:
            raise ManagedError("id_not_pending", Exit.REFUSED)
        stored = entry["receipts"].get(sid)
        if stored is None or not hmac.compare_digest(stored, receipt):
            raise ManagedError("receipt_mismatch", Exit.REFUSED)
        del bucket[key]
        retired = doc["retired"][stream]
        if mid not in retired:
            retired.append(mid)
            if len(retired) > MAX_RETIRED_IDS:
                del retired[: len(retired) - MAX_RETIRED_IDS]
        now = time.time()
        size, health = _save_journal_unlocked(sdir, doc, epoch=epoch, seat=seat, now=now)
    return {
        "v": 1,
        "ok": True,
        "changed": True,
        "bus_epoch": epoch,
        "seat": seat,
        "stream": stream,
        "retired_id": mid,
        "session_id": sid,
        "bus_acked": False,
        "journal_bytes": size,
        "health": health,
    }


def mark_budget_expired(
    root: Path,
    seat: str,
    *,
    stream: str = "directed",
    session_id: str | None = None,
    revert_ids: list[int] | tuple[int, ...] = (),
    deadline_s: float = 0.5,
) -> dict[str, Any]:
    """Roll back unemitted session receipts on budget expiry and mark health uncertain."""
    stream = _valid_stream(stream)
    paths.seat_name(seat)
    sid = _valid_session(session_id) if session_id is not None else None
    epoch, _ = load_profile_epoch(root)
    with _locked_spool(root, epoch, seat, deadline_s=deadline_s) as sdir:
        doc = None
        size = 0
        with suppress(ManagedError, OSError):
            doc, size = _read_journal_unlocked(sdir, epoch, seat)
        if doc is not None and sid is not None and revert_ids:
            bucket = doc["pending"][stream]
            changed = False
            for mid in revert_ids:
                entry = bucket.get(str(mid))
                if entry is not None and sid in entry["receipts"]:
                    del entry["receipts"][sid]
                    changed = True
            if changed:
                encoded = io.canonical(doc)
                if len(encoded) <= MAX_JOURNAL_BYTES:
                    io.replace(sdir / "journal.json", encoded)
                    size = len(encoded)
        return _write_health_unlocked(
            sdir,
            epoch=epoch,
            seat=seat,
            state="uncertain",
            doc=doc,
            journal_bytes=size,
            last_error="hook_budget_expired",
        )


def mark_health(
    root: Path,
    seat: str,
    state: str,
    *,
    last_error: str | None = None,
    deadline_s: float = 0.5,
) -> dict[str, Any]:
    """Best-effort update of the spool health sidecar (e.g. ``uncertain`` or ``revoked``)."""
    paths.seat_name(seat)
    check(state in _STATES, "invalid_health_state")
    epoch, _ = load_profile_epoch(root)
    with _locked_spool(root, epoch, seat, deadline_s=deadline_s) as sdir:
        doc = None
        size = 0
        with suppress(ManagedError, OSError):
            doc, size = _read_journal_unlocked(sdir, epoch, seat)
        return _write_health_unlocked(
            sdir,
            epoch=epoch,
            seat=seat,
            state=state,
            doc=doc,
            journal_bytes=size,
            last_error=last_error,
        )


def read_health(root: Path, seat: str) -> dict[str, Any]:
    """Strictly read-only spool health inspection (zero disk writes)."""
    paths.seat_name(seat)
    epoch, _ = load_profile_epoch(root)
    sdir = spool_dir(root, epoch, seat)
    if not sdir.exists():
        return {
            "v": 1,
            "ok": True,
            "changed": False,
            "bus_epoch": epoch,
            "seat": seat,
            "state": "ok",
            "pending_count": 0,
            "pending_directed": 0,
            "pending_broadcast": 0,
            "journal_bytes": 0,
            "max_journal_bytes": MAX_JOURNAL_BYTES,
            "max_pending_ids": MAX_PENDING_IDS,
            "last_error": None,
            "last_sync_ok_at": None,
        }
    try:
        doc, size = _read_journal_unlocked(sdir, epoch, seat)
    except ManagedError as exc:
        return {
            "v": 1,
            "ok": False,
            "changed": False,
            "bus_epoch": epoch,
            "seat": seat,
            "state": "corrupt",
            "pending_count": 0,
            "pending_directed": 0,
            "pending_broadcast": 0,
            "journal_bytes": 0,
            "max_journal_bytes": MAX_JOURNAL_BYTES,
            "max_pending_ids": MAX_PENDING_IDS,
            "last_error": exc.code,
            "last_sync_ok_at": None,
        }
    total, directed, broadcast = _pending_count(doc)
    state = "ok"
    last_error = None
    last_sync_ok_at = None
    hpath = sdir / "health.json"
    if hpath.exists():
        try:
            hdoc = io.read(hpath)
            if isinstance(hdoc, dict) and hdoc.get("state") in _STATES:
                state = str(hdoc["state"])
                last_error = hdoc.get("last_error") if isinstance(hdoc.get("last_error"), str) else None
                if type(hdoc.get("last_sync_ok_at")) in (int, float):
                    last_sync_ok_at = float(hdoc["last_sync_ok_at"])
        except (ManagedError, OSError, ValueError):
            state = "uncertain"
            last_error = "health_unreadable"
    return {
        "v": 1,
        "ok": state != "corrupt",
        "changed": False,
        "bus_epoch": epoch,
        "seat": seat,
        "state": state,
        "pending_count": total,
        "pending_directed": directed,
        "pending_broadcast": broadcast,
        "journal_bytes": size,
        "max_journal_bytes": MAX_JOURNAL_BYTES,
        "max_pending_ids": MAX_PENDING_IDS,
        "last_error": last_error,
        "last_sync_ok_at": last_sync_ok_at,
    }


def _read_cursor_hint(root: Path, seat: str, stream: str) -> int:
    with suppress(ManagedError, OSError, ValueError, TypeError):
        epoch, _ = load_profile_epoch(root)
        sdir = spool_dir(root, epoch, seat)
        if (sdir / "journal.json").exists():
            doc, _ = _read_journal_unlocked(sdir, epoch, seat)
            val = doc["cursors"][stream]
            if type(val) is int and val >= 0:
                return val
    return 0


def _advance_fetch_cursor(
    stream: str, payload: dict[str, Any], ids: list[int], cursor: int
) -> tuple[int, bool]:
    if stream == "directed":
        new_cursor = max(cursor, max(ids)) if ids else cursor
        return new_cursor, len(ids) < _FETCH_PAGE_LIMIT
    nxt = payload.get("next_since_id")
    if type(nxt) is int and nxt > cursor:
        new_cursor = nxt
    elif ids:
        new_cursor = max(cursor, max(ids))
    else:
        new_cursor = cursor
    scanned = payload.get("scanned")
    head_id = payload.get("head_id")
    done = (
        new_cursor <= cursor
        or (type(scanned) is int and scanned < _FETCH_PAGE_LIMIT)
        or (type(head_id) is int and new_cursor >= head_id)
        or (type(scanned) is not int and len(ids) < _FETCH_PAGE_LIMIT)
    )
    return new_cursor, done


def _fetch_ids_with_cursor(
    root: Path,
    seat: str,
    role: str,
    stream: str,
    deadline: wire.PerfDeadline,
    *,
    since_id: int = 0,
) -> tuple[list[int], int]:
    tool_name = "read_inbox_ids" if stream == "directed" else "read_broadcast_wake_ids"
    _, profile = load_profile_epoch(root)
    target = seat if stream == "directed" else str(profile.get("machine") or "fleet-primary")
    total_budget = max(0.05, deadline.end - time.perf_counter())
    reserve_s = min(0.15, total_budget * 0.15)
    cursor = max(0, int(since_id))
    collected: list[int] = []
    prev_seat = os.environ.get("AGENT_BUS_SEAT")
    os.environ["AGENT_BUS_SEAT"] = seat
    try:
        with managed_http.ManagedClient(
            root,
            seat,
            role,
            required=(tool_name,),
            verify_registry_snapshot=True,
        ) as client:
            for page_idx in range(_MAX_FETCH_PAGES):
                if page_idx > 0 and (deadline.end - time.perf_counter()) <= reserve_s:
                    break
                frame = {
                    "jsonrpc": "2.0",
                    "id": secrets.token_hex(16),
                    "method": "tools/call",
                    "params": {
                        "name": tool_name,
                        "arguments": {
                            "agent": target,
                            "since_id": cursor,
                            "limit": _FETCH_PAGE_LIMIT,
                        },
                    },
                }
                raw = client.request(frame, deadline=deadline)
                payload = wire.unwrap_tool_response(raw)
                if payload.get("ok") is not True:
                    code = str(payload.get("error") or "bus_read_refused")
                    raise ManagedError(
                        code, Exit.REFUSED if code in _REVOKED_CODES else Exit.OPERATION
                    )
                if payload.get("agent") != target:
                    raise ManagedError("agent_mismatch", Exit.REFUSED)
                ids = payload.get("ids")
                if (
                    not isinstance(ids, list)
                    or len(ids) > _FETCH_PAGE_LIMIT
                    or not all(type(i) is int and i > 0 for i in ids)
                ):
                    raise ManagedError("invalid_bus_ids", Exit.OPERATION)
                collected.extend(ids)
                cursor, done = _advance_fetch_cursor(stream, payload, ids, cursor)
                if done:
                    break
    finally:
        if prev_seat is None:
            os.environ.pop("AGENT_BUS_SEAT", None)
        else:
            os.environ["AGENT_BUS_SEAT"] = prev_seat
    return collected, cursor


def sync_once(
    root: Path,
    seat: str,
    *,
    role: str = "seat",
    stream: str = "directed",
    session_id: str | None = None,
    deadline: wire.PerfDeadline | None = None,
    fetcher: Callable[[Path, str, str, str, wire.PerfDeadline], list[int]] | None = None,
) -> dict[str, Any]:
    """Fetch IDs via managed listener-proof client and ingest them into the local spool."""
    stream = _valid_stream(stream)
    paths.seat_name(seat)
    if session_id is not None:
        session_id = _valid_session(session_id)
    limit = deadline or wire.PerfDeadline(time.perf_counter() + 10.0)
    next_cursor: int | None = None
    try:
        if fetcher is None:
            start_cursor = _read_cursor_hint(root, seat, stream)
            ids, next_cursor = _fetch_ids_with_cursor(
                root, seat, role, stream, limit, since_id=start_cursor
            )
        else:
            ids = fetcher(root, seat, role, stream, limit)
    except TimeoutError:
        with suppress(ManagedError, OSError):
            mark_health(root, seat, "uncertain", last_error="request_timeout", deadline_s=0.2)
        raise ManagedError("request_timeout", Exit.OPERATION) from None
    except ManagedError as exc:
        if exc.code in _REVOKED_CODES:
            with suppress(ManagedError, OSError):
                mark_health(root, seat, "revoked", last_error=exc.code, deadline_s=0.2)
        elif exc.code == "request_timeout":
            with suppress(ManagedError, OSError):
                mark_health(root, seat, "uncertain", last_error=exc.code, deadline_s=0.2)
        raise
    rem = limit.end - time.perf_counter()
    if rem <= 0:
        with suppress(ManagedError, OSError):
            mark_health(root, seat, "uncertain", last_error="request_timeout", deadline_s=0.2)
        raise ManagedError("request_timeout", Exit.OPERATION)
    return ingest_ids(
        root,
        seat,
        ids,
        stream=stream,
        session_id=session_id,
        cursor=next_cursor,
        deadline_s=rem,
        deadline_end=limit.end,
    )


def run_spool(
    root: Path,
    opts: dict[str, Any],
    *,
    fetcher: Callable[[Path, str, str, str, wire.PerfDeadline], list[int]] | None = None,
) -> tuple[int, dict[str, Any]]:
    """Dispatch ``agent-bus-server spool`` CLI subcommands."""
    seat = str(opts["seat"])
    if opts.get("health"):
        rep = read_health(root, seat)
        return (0 if rep["ok"] else int(Exit.OPERATION)), rep
    if opts.get("retire_id") is not None:
        res = retire_id(
            root,
            seat,
            int(opts["retire_id"]),
            stream=str(opts.get("stream") or "directed"),
            session_id=str(opts["session"]),
            receipt=str(opts["receipt"]),
            expected_epoch=str(opts["epoch"]),
        )
        return 0, res
    res = sync_once(
        root,
        seat,
        role=str(opts.get("role") or "seat"),
        stream=str(opts.get("stream") or "directed"),
        session_id=opts.get("session"),
        fetcher=fetcher,
    )
    res["changed"] = bool(res["added_ids"] or res["receipts"])
    return 0, res
