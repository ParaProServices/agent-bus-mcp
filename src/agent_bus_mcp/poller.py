#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Companion ID-only wake poller for ``agent-bus-mcp``.

Polls a local ``agent-bus-mcp`` server over MCP Streamable HTTP using **ID-only**
tools (``read_inbox_ids``, ``read_inbox_status``, and ``read_broadcast_wake_ids``)
and appends newline-delimited ``worklist:`` events to the log file that
``agent-bus-exit-wake`` tails.

Security and prompt-injection properties:
- **Zero message text:** never calls ``read_inbox``, ``get_message``, or any tool
  that returns subjects, bodies, or sender names. Enforced by an explicit tool
  allowlist inside :class:`IdOnlyBusClient`.
- **Zero presence mutation:** never calls ``ping`` during normal polling, so polling
  under a seat bearer token never refreshes ``presence.last_seen``.
- **Localhost-only, no proxy, no redirect:** reuses ``exit_wake._local_opener`` so
  ambient ``HTTP_PROXY`` settings and 3xx redirects are refused, and every poll cycle
  is bounded by a single absolute deadline.
- **Fail-closed token loading:** delegates bearer token reads to
  ``auth_client._read_protected_text`` (non-symlink/non-reparse, regular file, size
  cap, owner-only permissions/DACL).
- **Liveness lock compatible with ``agent-bus-exit-wake --seat``:** in daemon mode,
  atomically writes ``buswatch-<agent>.lock`` with ``seat``, ``watcher_pid``, and
  ``watcher_ctime`` in the exact units ``exit_wake.watcher_live()`` checks.
- **Log rotation compatible with ``exit_wake.step()``:** rotates the worklist log at
  most once per poll cycle via ``os.replace(log, log + ".1")`` once it reaches
  ``--max-log-bytes``.
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import signal
import sys
import time
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agent_bus_mcp import auth_client, auth_server, exit_wake

ALLOWED_POLLER_TOOLS: frozenset[str] = frozenset(
    {
        "read_inbox_ids",
        "read_inbox_status",
        "read_broadcast_wake_ids",
    }
)

DEFAULT_BUS_URL = exit_wake.DEFAULT_BUS_URL
DEFAULT_INTERVAL_S = 5.0
DEFAULT_TIMEOUT_S = 5.0
DEFAULT_MAX_LOG_BYTES = 256 * 1024
DEFAULT_FAIL_THRESHOLD = 3
_PAGE_LIMIT = 200
_MAX_PAGES = 10
_AGENT_RE = auth_server.SEAT_NAME_RE
_BUS_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})

EXIT_OK = 0
EXIT_POLL_ERROR = 1
EXIT_USAGE = 2
EXIT_OWNER_GONE = 3
EXIT_ALREADY_RUNNING = 5


def _valid_agent_name(name: str) -> bool:
    return bool(_AGENT_RE.fullmatch(name)) and ".." not in name


def _owner_alive(pid: int) -> bool:
    """Cross-platform check whether *pid* still exists (Windows, Linux, macOS/BSD)."""
    if pid <= 0:
        return False
    if sys.platform == "win32" or os.path.isdir("/proc"):
        return exit_wake._pid_alive(pid)
    try:
        os.kill(pid, 0)
        return True
    except ProcessLookupError:
        return False
    except PermissionError:
        return True
    except OSError:
        return False


def _utc_stamp(now: float | None = None) -> str:
    ts = time.time() if now is None else float(now)
    return datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


def _atomic_write_json(path: str | Path, payload: dict[str, Any]) -> bool:
    target = str(path)
    parent = os.path.dirname(target)
    if parent:
        os.makedirs(parent, exist_ok=True)
    tmp = f"{target}.{os.getpid()}.tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(payload, f, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, target)
        return True
    except OSError as exc:
        print(f"[buspoller] failed to write {target}: {exc}", file=sys.stderr)
        try:
            os.remove(tmp)
        except OSError:
            pass
        return False


def load_bearer_token(token_file: str | Path | None) -> str | None:
    """Load a bearer token from *token_file* (or ``AGENT_BUS_TOKEN_FILE``).

    Returns ``None`` when neither is configured. Fails closed via
    :func:`agent_bus_mcp.auth_client._read_protected_text` (rejects symlinks/reparse
    ancestors, non-regular files, oversized files, and broad permissions/DACLs).
    Never includes token text in exception messages.
    """
    raw_path = (
        str(token_file).strip()
        if token_file is not None and str(token_file).strip()
        else os.environ.get("AGENT_BUS_TOKEN_FILE", "").strip()
    )
    if not raw_path:
        return None
    path = Path(raw_path)
    try:
        raw_text = auth_client._read_protected_text(
            path,
            max_bytes=auth_client.MAX_TOKEN_FILE_BYTES,
            check_acl=True,
            check_parent_acl=True,
        )
    except auth_client.BusAuthConfigError as exc:
        if exc.code == "token_file_missing":
            raise FileNotFoundError(f"token file not found: {path}") from exc
        if exc.code in {
            "token_reparse_or_symlink",
            "token_not_regular_file",
            "token_mode_too_broad",
            "token_parent_mode_too_broad",
            "token_acl_too_broad",
            "token_acl_unreadable",
        }:
            raise PermissionError(f"unsafe token file ({exc.code}): {path}") from exc
        raise ValueError(f"invalid token file ({exc.code}): {path}") from exc
    token = raw_text.strip()
    if not token or any(ch.isspace() for ch in token):
        raise ValueError(f"token file {path} is empty or contains whitespace")
    return token


def validate_localhost_url(bus_url: str) -> str:
    """Ensure *bus_url* is plain HTTP targeting a loopback host."""
    u = urllib.parse.urlsplit(bus_url)
    if u.scheme != "http" or u.hostname not in _BUS_HOSTS:
        raise ValueError(f"bus url must be http on localhost, got {bus_url!r}")
    return bus_url


class IdOnlyBusClient:
    """Stdlib-only MCP Streamable HTTP client restricted to ID-only wake tools."""

    def __init__(
        self,
        bus_url: str = DEFAULT_BUS_URL,
        *,
        timeout: float = DEFAULT_TIMEOUT_S,
        bearer_token: str | None = None,
    ) -> None:
        self.bus_url = validate_localhost_url(bus_url)
        self.timeout = max(0.2, float(timeout))
        self._bearer_token = bearer_token
        self._session_id: str | None = None
        self._req_id = 0

    def _next_id(self) -> int:
        self._req_id += 1
        return self._req_id

    def _post(
        self,
        opener: urllib.request.OpenerDirector,
        payload: dict[str, Any],
        deadline: float,
    ) -> dict[str, Any] | None:
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if self._session_id:
            headers["Mcp-Session-Id"] = self._session_id
        if self._bearer_token:
            headers["Authorization"] = f"Bearer {self._bearer_token}"
        req = urllib.request.Request(  # noqa: S310 -- localhost validated in __init__
            self.bus_url,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("bus poll deadline passed")
        with opener.open(req, timeout=left) as resp:
            self._session_id = self._session_id or resp.headers.get("Mcp-Session-Id")
            if "id" not in payload:
                return None
            reply = exit_wake._rpc_reply(resp, int(payload["id"]))
        if "error" in reply or not isinstance(reply.get("result"), dict):
            raise ValueError(f"bus rpc error on id={payload.get('id')}")
        return reply["result"]

    def _ensure_session(
        self, opener: urllib.request.OpenerDirector, deadline: float
    ) -> None:
        if self._session_id is not None:
            return
        self._post(
            opener,
            {
                "jsonrpc": "2.0",
                "id": self._next_id(),
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "agent-bus-poller", "version": "1"},
                },
            },
            deadline,
        )
        self._post(
            opener,
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            deadline,
        )

    def call_tool(
        self,
        name: str,
        arguments: dict[str, Any],
        *,
        deadline: float | None = None,
    ) -> dict[str, Any]:
        """Call one allowlisted ID-only MCP tool and return its decoded JSON dict."""
        if name not in ALLOWED_POLLER_TOOLS:
            raise ValueError(
                f"tool {name!r} is forbidden in ID-only poller "
                f"(allowed: {sorted(ALLOWED_POLLER_TOOLS)})"
            )
        effective_deadline = (
            float(deadline) if deadline is not None else (time.monotonic() + self.timeout)
        )
        if effective_deadline - time.monotonic() <= 0:
            raise TimeoutError("bus poll deadline passed")
        opener = exit_wake._local_opener(effective_deadline)
        last_exc: Exception | None = None
        # Retry once with a fresh session if a server restart invalidated Mcp-Session-Id.
        for attempt in range(2):
            try:
                self._ensure_session(opener, effective_deadline)
                result = self._post(
                    opener,
                    {
                        "jsonrpc": "2.0",
                        "id": self._next_id(),
                        "method": "tools/call",
                        "params": {"name": name, "arguments": arguments},
                    },
                    effective_deadline,
                )
                break
            except Exception as exc:
                last_exc = exc
                self._session_id = None
                if attempt == 1 or (effective_deadline - time.monotonic()) <= 0.05:
                    raise
        else:  # pragma: no cover
            assert last_exc is not None
            raise last_exc

        if not isinstance(result, dict) or result.get("isError"):
            raise ValueError(f"MCP tool {name!r} returned error")
        out = result.get("structuredContent")
        if (
            isinstance(out, dict)
            and "ok" not in out
            and isinstance(out.get("result"), dict)
        ):
            out = out["result"]
        if not isinstance(out, dict):
            content = result.get("content") or [{}]
            text = content[0].get("text", "") if isinstance(content[0], dict) else ""
            out = json.loads(text)
        if not isinstance(out, dict):
            raise ValueError(f"MCP tool {name!r} returned non-object payload")
        return out

    def read_inbox_ids(
        self,
        agent: str,
        *,
        since_id: int = -1,
        limit: int = _PAGE_LIMIT,
        deadline: float | None = None,
    ) -> dict[str, Any]:
        return self.call_tool(
            "read_inbox_ids",
            {"agent": agent, "since_id": int(since_id), "limit": int(limit)},
            deadline=deadline,
        )

    def read_inbox_status(
        self,
        agent: str,
        ids: list[int],
        *,
        deadline: float | None = None,
    ) -> dict[str, Any]:
        return self.call_tool(
            "read_inbox_status",
            {"agent": agent, "ids": [int(i) for i in ids]},
            deadline=deadline,
        )

    def read_broadcast_wake_ids(
        self,
        agent: str,
        *,
        since_id: int = -1,
        limit: int = _PAGE_LIMIT,
        deadline: float | None = None,
    ) -> dict[str, Any]:
        return self.call_tool(
            "read_broadcast_wake_ids",
            {"agent": agent, "since_id": int(since_id), "limit": int(limit)},
            deadline=deadline,
        )


@dataclass
class PollerState:
    """High-water message IDs already surfaced by this poller."""

    directed_since_id: int = 0
    broadcast_since_ids: dict[str, int] = field(default_factory=dict)
    dirty: bool = field(default=False, repr=False, compare=False)

    @classmethod
    def load(cls, path: str | Path) -> PollerState:
        try:
            raw = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, ValueError, UnicodeError):
            return cls()
        if not isinstance(raw, dict):
            return cls()
        d_since = raw.get("directed_since_id")
        if type(d_since) is not int or d_since < 0:
            d_since = 0
        b_raw = raw.get("broadcast_since_ids")
        b_map: dict[str, int] = {}
        if isinstance(b_raw, dict):
            for k, v in b_raw.items():
                if isinstance(k, str) and type(v) is int and v >= 0:
                    b_map[k] = v
        return cls(directed_since_id=d_since, broadcast_since_ids=b_map)

    def save(self, path: str | Path) -> bool:
        return _atomic_write_json(
            path,
            {
                "version": 1,
                "directed_since_id": self.directed_since_id,
                "broadcast_since_ids": dict(sorted(self.broadcast_since_ids.items())),
            },
        )


def format_worklist_line(
    inbox: str,
    message_ids: list[int],
    *,
    delivery: str = "directed",
    judged_clock: float | None = None,
    include_judged_clock: bool = False,
    pid: int | None = None,
    now: float | None = None,
) -> str:
    """Format one ``worklist:`` log line parseable by ``exit_wake.worklist_ids()``."""
    clean_ids = sorted({int(i) for i in message_ids if type(i) is int and i > 0})
    if not clean_ids:
        raise ValueError("message_ids must contain at least one positive integer")
    row: dict[str, Any] = {
        "inbox": inbox,
        "delivery": delivery,
        "message_ids": clean_ids,
        "count": len(clean_ids),
    }
    if include_judged_clock:
        row["judged_clock"] = judged_clock
    proc_id = os.getpid() if pid is None else int(pid)
    return (
        f"{_utc_stamp(now)} [pid {proc_id}] worklist: "
        f"{json.dumps(row, sort_keys=True, separators=(',', ':'))}"
    )


def format_status_line(
    tag: str,
    detail: str,
    *,
    pid: int | None = None,
    now: float | None = None,
) -> str:
    proc_id = os.getpid() if pid is None else int(pid)
    clean = " ".join(str(detail).split())[:160]
    return f"{_utc_stamp(now)} [pid {proc_id}] {tag}: {clean}"


def append_log_lines(
    log_path: str | Path,
    lines: list[str],
    *,
    max_bytes: int = DEFAULT_MAX_LOG_BYTES,
) -> None:
    """Append a batch of complete lines to *log_path*, rotating at most once."""
    if not lines:
        return
    target = str(log_path)
    parent = os.path.dirname(target)
    if parent:
        os.makedirs(parent, exist_ok=True)
    if max_bytes > 0:
        try:
            size = os.path.getsize(target)
        except FileNotFoundError:
            size = 0
        if size >= max_bytes:
            try:
                os.replace(target, target + ".1")
            except OSError:
                # Another reader briefly held the file; keep appending rather than drop a wake.
                pass
    payload = "".join(line.rstrip("\r\n") + "\n" for line in lines).encode("utf-8")
    with open(target, "ab") as f:
        f.write(payload)
        f.flush()
        os.fsync(f.fileno())


def append_log_line(
    log_path: str | Path,
    line: str,
    *,
    max_bytes: int = DEFAULT_MAX_LOG_BYTES,
) -> None:
    """Append one complete line to *log_path*, rotating to ``.1`` when full."""
    append_log_lines(log_path, [line], max_bytes=max_bytes)


def write_watcher_lock(lock_path: str | Path, agent: str, *, pid: int | None = None) -> bool:
    """Write ``buswatch-<agent>.lock`` in the JSON schema ``exit_wake.watcher_live()`` checks."""
    proc_id = os.getpid() if pid is None else int(pid)
    ctime = exit_wake._proc_ctime(proc_id)
    if ctime is None:
        return False
    return _atomic_write_json(
        lock_path,
        {
            "version": 1,
            "seat": agent,
            "watcher_pid": proc_id,
            "watcher_ctime": ctime,
            "started_at": time.time(),
        },
    )


def _filter_unacked_ids(
    client: IdOnlyBusClient,
    agent: str,
    ids: list[int],
    *,
    deadline: float | None = None,
    stop_check: Callable[[], bool] | None = None,
) -> list[int]:
    """Double-check IDs via ``read_inbox_status`` and keep only un-acked ones."""
    unacked: list[int] = []
    for start in range(0, len(ids), _PAGE_LIMIT):
        if stop_check is not None and stop_check():
            return sorted(set(unacked))
        chunk = ids[start : start + _PAGE_LIMIT]
        reply = client.read_inbox_status(agent, chunk, deadline=deadline)
        if not isinstance(reply, dict) or reply.get("ok") is not True:
            raise ValueError("read_inbox_status not ok")
        rows = reply.get("rows")
        if not isinstance(rows, list):
            raise ValueError("read_inbox_status missing rows")
        for row in rows:
            if (
                isinstance(row, dict)
                and type(row.get("id")) is int
                and row.get("acked") is False
            ):
                unacked.append(int(row["id"]))
    return sorted(set(unacked))


def poll_once(
    *,
    client: IdOnlyBusClient,
    agent: str,
    state: PollerState,
    log_path: str | Path,
    state_path: str | Path | None = None,
    broadcast_inboxes: tuple[str, ...] = (),
    verify_status: bool = False,
    max_log_bytes: int = DEFAULT_MAX_LOG_BYTES,
    timeout_s: float | None = None,
    stop_check: Callable[[], bool] | None = None,
) -> list[str]:
    """Execute one ID-only poll cycle. Returns the list of ``worklist:`` lines written."""
    inbox_timeout = client.timeout if timeout_s is None else max(0.2, float(timeout_s))
    pending_lines: list[str] = []
    errors: list[tuple[str, Exception]] = []
    new_directed_cursor = state.directed_since_id
    new_broadcast_cursors: dict[str, int] = {}

    def _stopped() -> bool:
        return stop_check is not None and stop_check()

    # 1. Directed inbox (read_inbox_ids, optional read_inbox_status confirmation)
    directed_ids: list[int] = []
    cursor = state.directed_since_id
    directed_deadline = time.monotonic() + inbox_timeout
    try:
        for _ in range(_MAX_PAGES):
            if _stopped():
                break
            reply = client.read_inbox_ids(
                agent, since_id=cursor, limit=_PAGE_LIMIT, deadline=directed_deadline
            )
            if not isinstance(reply, dict) or reply.get("ok") is not True:
                raise ValueError(f"read_inbox_ids failed: {reply.get('error')!r}")
            if reply.get("agent") != agent:
                raise ValueError("read_inbox_ids answered for a different inbox")
            page_ids = reply.get("ids")
            if not isinstance(page_ids, list) or not all(
                type(i) is int and i > 0 for i in page_ids
            ):
                raise ValueError("read_inbox_ids returned malformed ids")
            directed_ids.extend(page_ids)
            prev_cursor = cursor
            nxt = reply.get("next_since_id")
            if type(nxt) is int and nxt > cursor:
                cursor = nxt
            if len(page_ids) < _PAGE_LIMIT or cursor == prev_cursor:
                break
    except Exception as exc:  # noqa: BLE001 -- isolate directed error from broadcasts
        errors.append((agent, exc))

    if directed_ids and not _stopped():
        try:
            emit_ids = (
                _filter_unacked_ids(
                    client,
                    agent,
                    sorted(set(directed_ids)),
                    deadline=directed_deadline,
                    stop_check=stop_check,
                )
                if verify_status
                else sorted(set(directed_ids))
            )
            if emit_ids:
                pending_lines.append(
                    format_worklist_line(agent, emit_ids, delivery="directed")
                )
            if cursor > new_directed_cursor:
                new_directed_cursor = cursor
        except Exception as exc:  # noqa: BLE001 -- preserve status errors separately
            errors.append((agent, exc))
    elif not _stopped() and cursor > new_directed_cursor:
        new_directed_cursor = cursor

    # 2. Optional urgent broadcast inboxes (read_broadcast_wake_ids — zero text, zero ping)
    for b_inbox in broadcast_inboxes:
        if _stopped():
            break
        b_cursor = state.broadcast_since_ids.get(b_inbox, 0)
        b_ids: list[int] = []
        b_deadline = time.monotonic() + inbox_timeout
        try:
            for _ in range(_MAX_PAGES):
                if _stopped():
                    break
                reply = client.read_broadcast_wake_ids(
                    b_inbox,
                    since_id=b_cursor,
                    limit=_PAGE_LIMIT,
                    deadline=b_deadline,
                )
                if not isinstance(reply, dict) or reply.get("ok") is not True:
                    raise ValueError(
                        f"read_broadcast_wake_ids failed for {b_inbox!r}: "
                        f"{reply.get('error')!r}"
                    )
                if reply.get("agent") != b_inbox:
                    raise ValueError(
                        "read_broadcast_wake_ids answered for a different inbox"
                    )
                page_ids = reply.get("ids")
                if not isinstance(page_ids, list) or not all(
                    type(i) is int and i > 0 for i in page_ids
                ):
                    raise ValueError("read_broadcast_wake_ids returned malformed ids")
                b_ids.extend(page_ids)
                prev_b_cursor = b_cursor
                nxt = reply.get("next_since_id")
                if type(nxt) is int and nxt > b_cursor:
                    b_cursor = nxt
                scanned = reply.get("scanned")
                head_id = reply.get("head_id")
                if type(scanned) is int:
                    if (
                        scanned < _PAGE_LIMIT
                        or (type(head_id) is int and b_cursor >= head_id)
                        or b_cursor == prev_b_cursor
                    ):
                        break
                elif len(page_ids) < _PAGE_LIMIT or b_cursor == prev_b_cursor:
                    break
        except Exception as exc:  # noqa: BLE001 -- isolate per-inbox broadcast error
            errors.append((b_inbox, exc))

        if b_ids and not _stopped():
            # read_broadcast_wake_ids already evaluated wake eligibility and stop
            # freshness against the server clock; judged_clock=None tells exit_wake
            # not to re-age this row and avoids an authenticated ping (presence write).
            pending_lines.append(
                format_worklist_line(
                    b_inbox,
                    sorted(set(b_ids)),
                    delivery="broadcast",
                    judged_clock=None,
                    include_judged_clock=True,
                )
            )
        if not _stopped() and b_cursor > state.broadcast_since_ids.get(b_inbox, 0):
            new_broadcast_cursors[b_inbox] = b_cursor

    # Emit the entire cycle's worklist lines in a single write (at most one rotation).
    if pending_lines:
        append_log_lines(log_path, pending_lines, max_bytes=max_log_bytes)

    state_changed = False
    if new_directed_cursor > state.directed_since_id:
        state.directed_since_id = new_directed_cursor
        state_changed = True
    for b_inbox, cur_val in new_broadcast_cursors.items():
        if cur_val > state.broadcast_since_ids.get(b_inbox, 0):
            state.broadcast_since_ids[b_inbox] = cur_val
            state_changed = True

    if state_changed:
        state.dirty = True

    if state.dirty and state_path is not None:
        if state.save(state_path):
            state.dirty = False
        else:
            errors.append(("state", OSError(f"failed to save poller state {state_path}")))

    if errors:
        if len(errors) == 1:
            raise errors[0][1]
        summary = "; ".join(f"{name}: {type(e).__name__}" for name, e in errors)
        raise RuntimeError(f"poll_once encountered {len(errors)} errors ({summary})")

    return pending_lines


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    ap = argparse.ArgumentParser(
        prog="agent-bus-poller",
        description=(
            "ID-only wake poller for agent-bus-mcp. Appends worklist lines for "
            "agent-bus-exit-wake without ever fetching message text."
        ),
    )
    ap.add_argument(
        "--agent",
        "--seat",
        dest="agent",
        required=True,
        help="Agent/seat inbox name to poll (canonical bus seat name).",
    )
    ap.add_argument(
        "--bus-dir",
        default=os.path.join(os.path.expanduser("~"), ".agent-bus"),
        help="Directory for worklist log, lock, and poller state (default: ~/.agent-bus).",
    )
    ap.add_argument(
        "--bus-url",
        default=os.environ.get("BUSWATCH_TETHER_BUS_URL", DEFAULT_BUS_URL),
        help=f"Localhost MCP endpoint URL (default: {DEFAULT_BUS_URL}).",
    )
    ap.add_argument("--log", default=None, help="Explicit worklist log file path.")
    ap.add_argument("--lock", default=None, help="Explicit watcher liveness lock file path.")
    ap.add_argument("--state", default=None, help="Explicit poller cursor state JSON path.")
    ap.add_argument(
        "--token-file",
        default=None,
        help="Bearer token file for keyed enforce-mode buses (overrides AGENT_BUS_TOKEN_FILE).",
    )
    ap.add_argument(
        "--broadcast-inbox",
        action="append",
        default=None,
        help="Broadcast inbox to poll via read_broadcast_wake_ids (repeatable).",
    )
    ap.add_argument(
        "--include-broadcast",
        action="store_true",
        help="Also poll AGENT_BUS_MACHINE_INBOX (default: fleet-primary) for urgent broadcasts.",
    )
    ap.add_argument(
        "--verify-status",
        action="store_true",
        help="Confirm unread IDs with read_inbox_status before emitting a worklist line.",
    )
    ap.add_argument(
        "--interval",
        type=float,
        default=DEFAULT_INTERVAL_S,
        help=f"Seconds between polls (default: {DEFAULT_INTERVAL_S:g}).",
    )
    ap.add_argument(
        "--timeout",
        type=float,
        default=DEFAULT_TIMEOUT_S,
        help=f"Per-poll HTTP deadline in seconds (default: {DEFAULT_TIMEOUT_S:g}).",
    )
    ap.add_argument(
        "--max-log-bytes",
        type=int,
        default=DEFAULT_MAX_LOG_BYTES,
        help=f"Rotate log to .1 when size reaches this many bytes (default: {DEFAULT_MAX_LOG_BYTES}).",
    )
    ap.add_argument(
        "--fail-threshold",
        type=int,
        default=DEFAULT_FAIL_THRESHOLD,
        help=f"Emit POLL FAILING after this many consecutive errors (default: {DEFAULT_FAIL_THRESHOLD}).",
    )
    ap.add_argument(
        "--owner-pid",
        type=int,
        default=None,
        help="Exit cleanly when this owner process PID is no longer alive.",
    )
    ap.add_argument(
        "--once",
        action="store_true",
        help="Run a single poll cycle and exit (does not write a daemon liveness lock).",
    )
    ap.add_argument(
        "--max-polls",
        type=int,
        default=None,
        help="Stop cleanly after this many poll cycles (useful for testing/supervisors).",
    )
    return ap.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    exit_wake._utf8_streams()
    try:
        args = _parse_args(argv)
    except SystemExit as exc:
        return EXIT_OK if exc.code == 0 else EXIT_USAGE

    if not _valid_agent_name(args.agent):
        print(f"[buspoller] invalid agent name: {args.agent!r}", file=sys.stderr)
        return EXIT_USAGE
    if args.interval < 0 or args.timeout <= 0:
        print("[buspoller] --interval must be >= 0 and --timeout must be > 0", file=sys.stderr)
        return EXIT_USAGE

    try:
        validate_localhost_url(args.bus_url)
        token = load_bearer_token(args.token_file)
    except (OSError, ValueError) as exc:
        print(f"[buspoller] configuration error: {exc}", file=sys.stderr)
        return EXIT_USAGE

    bus_dir = Path(args.bus_dir)
    bus_dir.mkdir(parents=True, exist_ok=True)
    log_path = Path(args.log) if args.log else (bus_dir / f"buswatch-{args.agent}-tethered.log")
    lock_path = Path(args.lock) if args.lock else (bus_dir / f"buswatch-{args.agent}.lock")
    state_path = Path(args.state) if args.state else (bus_dir / f"buswatch-{args.agent}.state.json")

    broadcast_list: list[str] = list(args.broadcast_inbox or [])
    if args.include_broadcast:
        default_machine = os.environ.get("AGENT_BUS_MACHINE_INBOX", "fleet-primary").strip()
        if default_machine and default_machine not in broadcast_list:
            broadcast_list.append(default_machine)
    broadcast_inboxes = tuple(dict.fromkeys(b.strip() for b in broadcast_list if b.strip()))

    lock_path.parent.mkdir(parents=True, exist_ok=True)
    instance_lock_path = str(lock_path) + ".instance"
    acquired, instance_fd = exit_wake.acquire_instance_lock(instance_lock_path)
    if not acquired or instance_fd is None:
        if instance_fd is not None:
            exit_wake.release_instance_lock(instance_fd)
        print(
            f"[buspoller] failed to acquire instance lock {instance_lock_path}",
            file=sys.stderr,
        )
        return EXIT_ALREADY_RUNNING

    stop_requested = False

    def _handle_signal(_signum: int, _frame: Any) -> None:
        nonlocal stop_requested
        stop_requested = True

    prev_sigint = signal.signal(signal.SIGINT, _handle_signal)
    prev_sigterm = (
        signal.signal(signal.SIGTERM, _handle_signal)
        if hasattr(signal, "SIGTERM")
        else None
    )

    client = IdOnlyBusClient(
        args.bus_url,
        timeout=args.timeout,
        bearer_token=token,
    )
    state = PollerState.load(state_path)

    consecutive_failures = 0
    polls = 0
    rc = EXIT_OK
    try:
        # Only daemon runs advertise a watcher liveness lock; --once must not leave behind
        # a dead buswatch-<agent>.lock or clobber a separate daemon's lock.
        if not args.once:
            if not write_watcher_lock(lock_path, args.agent):
                print(
                    f"[buspoller] failed to write watcher liveness lock {lock_path}",
                    file=sys.stderr,
                )
                return EXIT_POLL_ERROR
        # Ensure the log file exists immediately so a newly armed exit-wake waiter sees it.
        log_path.parent.mkdir(parents=True, exist_ok=True)
        if not log_path.exists():
            log_path.touch()

        while not stop_requested:
            if args.owner_pid is not None and not _owner_alive(args.owner_pid):
                rc = EXIT_OWNER_GONE
                break
            polls += 1
            try:
                poll_once(
                    client=client,
                    agent=args.agent,
                    state=state,
                    log_path=log_path,
                    state_path=state_path,
                    broadcast_inboxes=broadcast_inboxes,
                    verify_status=args.verify_status,
                    max_log_bytes=args.max_log_bytes,
                    timeout_s=args.timeout,
                    stop_check=lambda: stop_requested,
                )
                consecutive_failures = 0
            except Exception as exc:  # noqa: BLE001 -- poll loop reports and retries
                consecutive_failures += 1
                err_name = type(exc).__name__
                print(
                    f"[buspoller] poll failed ({err_name}, streak={consecutive_failures})",
                    file=sys.stderr,
                )
                if args.once:
                    rc = EXIT_POLL_ERROR
                    break
                if (
                    args.fail_threshold > 0
                    and consecutive_failures >= args.fail_threshold
                    and (
                        consecutive_failures == args.fail_threshold
                        or consecutive_failures % args.fail_threshold == 0
                    )
                ):
                    try:
                        append_log_line(
                            log_path,
                            format_status_line(
                                "POLL FAILING",
                                f"agent={args.agent} error={err_name} streak={consecutive_failures}",
                            ),
                            max_bytes=0,
                        )
                    except OSError as log_exc:
                        print(
                            f"[buspoller] failed to write POLL FAILING line: {log_exc}",
                            file=sys.stderr,
                        )
            if args.once or (args.max_polls is not None and polls >= args.max_polls):
                break
            # Sleep in short slices so SIGINT/SIGTERM and --owner-pid exits respond promptly.
            wake_at = time.monotonic() + args.interval
            while not stop_requested and time.monotonic() < wake_at:
                if args.owner_pid is not None and not _owner_alive(args.owner_pid):
                    rc = EXIT_OWNER_GONE
                    stop_requested = True
                    break
                time.sleep(min(0.2, max(0.0, wake_at - time.monotonic())))
        return rc
    finally:
        if not args.once and args.max_polls is None:
            try:
                append_log_line(
                    log_path,
                    format_status_line("EXIT", f"seat={args.agent} rc={rc}"),
                    max_bytes=0,
                )
            except OSError:
                pass
        signal.signal(signal.SIGINT, prev_sigint)
        if prev_sigterm is not None:
            signal.signal(signal.SIGTERM, prev_sigterm)
        exit_wake.release_instance_lock(instance_fd)


if __name__ == "__main__":
    sys.exit(main())
