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
import math
import os
import re
import signal
import sys
import time
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from agent_bus_mcp import auth_client, exit_wake

ALLOWED_POLLER_TOOLS: frozenset[str] = frozenset(
    {
        "read_inbox_ids",
        "read_inbox_status",
        "read_broadcast_wake_ids",
    }
)

# 127.0.0.1, not localhost: the bus binds 127.0.0.1 by default, and on Windows ``localhost``
# resolves to ``::1`` first, where a refused connect took 2.05 s of a 5 s call budget.
DEFAULT_BUS_URL = "http://127.0.0.1:8765/mcp"
DEFAULT_INTERVAL_S = 5.0
DEFAULT_TIMEOUT_S = 5.0
#: Smallest accepted --timeout (one poll cycle's budget), in seconds. Below it a cycle
#: cannot finish even one loopback call, so it is rejected rather than raised (D8Z70).
MIN_TIMEOUT_S = 0.2
#: Largest accepted --timeout. Far larger finite values overflow the platform's socket and
#: time range (1e9 s already does on Windows) and failed every poll with OverflowError.
MAX_TIMEOUT_S = 3600.0
DEFAULT_MAX_LOG_BYTES = 256 * 1024
DEFAULT_FAIL_THRESHOLD = 3
#: POLL FAILING backs off to once every this many times --fail-threshold (review S2).
#: Every alert wakes the seat (it matches exit_wake.DEFAULT_PATTERN), so a flat
#: re-alert cost one LLM turn per threshold cycles of outage: about 240 per hour at the
#: defaults. At 64 the steady state is one alert per 192 cycles (about 16 minutes at
#: the defaults, longer when cycles wait out --timeout): a long outage stays visible
#: without waking the seat every few cycles.
POLL_FAILING_MAX_FACTOR = 64
_PAGE_LIMIT = 200
_MAX_PAGES = 10
# Broadcast pages are scanned rows, not hits: a STOP can sit behind thousands of routine
# rows and age out (6 h) between cycles, so paging continues to the head within the cycle
# deadline. This cap only guards against a server that never reaches its own head.
_MAX_BROADCAST_PAGES = 1000
# With broadcast inboxes configured, the directed phase may use at most this share of the
# cycle budget, so a directed read that runs to its deadline cannot starve the (urgent)
# broadcast reads. Broadcasts still end at the cycle deadline.
_DIRECTED_SHARE = 0.6
_BUS_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})

EXIT_OK = 0
EXIT_POLL_ERROR = 1
EXIT_USAGE = 2
EXIT_OWNER_GONE = 3
EXIT_ALREADY_RUNNING = 5


def _valid_agent_name(name: str) -> bool:
    """True only for a name ``agent-bus-exit-wake --seat`` accepts (its ``_SEAT_RE``).

    The poller is built to pair with a ``--seat`` waiter (lock, ack and broadcast filters,
    heartbeat), which refuses any other seat name. A line for such a name is not dropped:
    the waiter's filters cannot parse it, so it wakes unfiltered. Refusing at startup is the
    conservative choice."""
    return re.fullmatch(exit_wake._SEAT_RE, name) is not None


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


def _poll_failing_due(streak: int, threshold: int) -> bool:
    """True when a failure streak this long should write a POLL FAILING line.

    At the threshold, then at 2, 4, 8, ... times it up to POLL_FAILING_MAX_FACTOR, and
    then every POLL_FAILING_MAX_FACTOR times it. A threshold of 0 or less never alerts.
    """
    if threshold <= 0 or streak < threshold or streak % threshold:
        return False
    factor = streak // threshold
    if factor >= POLL_FAILING_MAX_FACTOR:
        return factor % POLL_FAILING_MAX_FACTOR == 0
    return factor & (factor - 1) == 0


def _utc_stamp(now: float | None = None) -> str:
    ts = time.time() if now is None else float(now)
    return datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


def _atomic_write_json(path: str | Path, payload: dict[str, Any]) -> bool:
    """Write *payload* to *path* via a per-process temp file and ``os.replace``.

    On Windows the replace is refused (PermissionError, winerror 5) while another handle
    holds the target open, as ``exit_wake.watcher_live`` does for a moment when it reads
    the watcher lock; the lock is written once, at startup, so one refusal made the
    daemon exit 1. The replace is retried like ``exit_wake.save_cursor``'s.
    """
    target = str(path)
    parent = os.path.dirname(target)
    tmp = f"{target}.{os.getpid()}.tmp"
    try:
        # Inside the try: a parent that cannot be created (say, below a regular file) is a
        # failed save like any other, not an exception past the caller's check.
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(payload, f, sort_keys=True)
            f.flush()
            os.fsync(f.fileno())
        for attempt in range(exit_wake._SAVE_TRIES):
            try:
                os.replace(tmp, target)
                return True
            except PermissionError:
                if attempt + 1 >= exit_wake._SAVE_TRIES:
                    raise
                time.sleep(exit_wake._SAVE_PAUSE_S)
        return False  # unreachable: the last try returns or raises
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


def _checked_timeout(value: float) -> float:
    timeout = float(value)
    if not MIN_TIMEOUT_S <= timeout <= MAX_TIMEOUT_S:
        raise ValueError(f"timeout must be {MIN_TIMEOUT_S:g} to {MAX_TIMEOUT_S:g} s, got {value!r}")
    return timeout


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
        self.timeout = _checked_timeout(timeout)
        self._bearer_token = bearer_token
        self._session_id: str | None = None
        self._req_id = 0
        # The loopback address that last connected, tried first (exit_wake._local_opener).
        self._addr_pin: dict = {}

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
        req = urllib.request.Request(  # localhost validated in __init__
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
        opener = exit_wake._local_opener(effective_deadline, pin=self._addr_pin)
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
    bus_url: str | None = None
    agent: str | None = None

    @classmethod
    def load(
        cls, path: str | Path, bus_url: str | None = None, agent: str | None = None
    ) -> PollerState:
        """Load cursors from *path*. With *bus_url* or *agent*, cursors saved against any
        other bus or seat (or with none recorded) are discarded: message IDs are per bus,
        so a cursor from bus A would suppress bus B's fresh IDs, and a directed cursor is
        per seat, so agent-a's cursor 100 would hide agent-b's unread ID 40. Starting over
        replays unread IDs once.

        A missing file is a fresh start. Any other read error is raised: a checkpoint that
        exists but cannot be read must not be replaced by the startup save (D7qI6)."""
        fresh = cls(bus_url=bus_url, agent=agent)
        try:
            text = Path(path).read_text(encoding="utf-8")
        except (FileNotFoundError, UnicodeError):  # missing, or readable but corrupt
            return fresh
        try:
            raw = json.loads(text)
        except ValueError:
            return fresh
        if not isinstance(raw, dict):
            return fresh
        if bus_url is not None and raw.get("bus_url") != bus_url:
            return fresh
        if agent is not None and raw.get("agent") != agent:
            return fresh
        d_since = raw.get("directed_since_id")
        if type(d_since) is not int or d_since < 0:
            d_since = 0
        b_raw = raw.get("broadcast_since_ids")
        b_map: dict[str, int] = {}
        if isinstance(b_raw, dict):
            for k, v in b_raw.items():
                if isinstance(k, str) and type(v) is int and v >= 0:
                    b_map[k] = v
        return cls(
            directed_since_id=d_since, broadcast_since_ids=b_map, bus_url=bus_url, agent=agent
        )

    def save(self, path: str | Path) -> bool:
        payload: dict[str, Any] = {
            "version": 1,
            "directed_since_id": self.directed_since_id,
            "broadcast_since_ids": dict(sorted(self.broadcast_since_ids.items())),
        }
        if self.bus_url is not None:
            payload["bus_url"] = self.bus_url
        if self.agent is not None:
            payload["agent"] = self.agent
        return _atomic_write_json(path, payload)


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
    try:
        with open(target, "rb") as f:
            if f.seek(0, os.SEEK_END) > 0:
                f.seek(-1, os.SEEK_END)
                if f.read(1) != b"\n":
                    # A torn tail (a writer died mid-line) would swallow this batch's first
                    # line into one unparseable line; end the fragment first.
                    payload = b"\n" + payload
    except FileNotFoundError:
        pass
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


def _unacked_or_doubtful(
    client: IdOnlyBusClient,
    agent: str,
    ids: list[int],
    *,
    deadline: float | None = None,
) -> list[int]:
    """Check one page (at most ``_PAGE_LIMIT``) of IDs with ``read_inbox_status``.

    Returns the IDs to emit. An ID is dropped only on definite evidence: exactly one
    well-formed row for it with ``acked`` true, or no row and a listing in ``missing``. An
    incomplete or duplicated row, or an ID the reply does not account for, is doubt, and
    doubt wakes. Rows for IDs that were not asked about are ignored, so they can never
    stand in for one that was. A reply that is not ok, or answers for another inbox, raises.
    """
    reply = client.read_inbox_status(agent, ids, deadline=deadline)
    if not isinstance(reply, dict) or reply.get("ok") is not True:
        raise ValueError("read_inbox_status not ok")
    if reply.get("agent") != agent:
        raise ValueError("read_inbox_status answered for a different inbox")
    rows = reply.get("rows")
    if not isinstance(rows, list):
        raise ValueError("read_inbox_status missing rows")
    asked = set(ids)
    by_id: dict[int, list[dict[str, Any]]] = {}
    for row in rows:
        rid = row.get("id") if isinstance(row, dict) else None
        if type(rid) is int and rid in asked:
            by_id.setdefault(rid, []).append(row)
    missing = reply.get("missing")
    gone = {i for i in missing if type(i) is int} if isinstance(missing, list) else set()
    emit: list[int] = []
    for i in sorted(asked):
        found = by_id.get(i)
        if found is None:
            if i not in gone:
                emit.append(i)
        elif not (len(found) == 1 and found[0].get("acked") is True):
            emit.append(i)
    return emit


def _read_directed_page(
    client: IdOnlyBusClient, agent: str, since_id: int, *, deadline: float
) -> list[int]:
    reply = client.read_inbox_ids(
        agent, since_id=since_id, limit=_PAGE_LIMIT, deadline=deadline
    )
    if not isinstance(reply, dict) or reply.get("ok") is not True:
        raise ValueError(f"read_inbox_ids failed: {reply.get('error')!r}")
    if reply.get("agent") != agent:
        raise ValueError("read_inbox_ids answered for a different inbox")
    page_ids = reply.get("ids")
    if (
        not isinstance(page_ids, list)
        or len(page_ids) > _PAGE_LIMIT
        or not all(type(i) is int and i > 0 for i in page_ids)
    ):
        raise ValueError("read_inbox_ids returned malformed ids")
    return page_ids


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
    written: list[str] | None = None,
) -> list[str]:
    """Execute one ID-only poll cycle. Returns the list of ``worklist:`` lines written.

    One absolute deadline (``timeout_s``, else the client's timeout) bounds the whole
    cycle: every directed page, its status check, and every broadcast inbox. When
    broadcast inboxes are configured, the directed phase ends at ``_DIRECTED_SHARE`` of
    that budget, so the broadcasts always keep a slice of it, and each broadcast inbox
    gets an equal share of the time left when its turn starts. When the
    cycle's lines are written, they are also appended to *written* (if given), so a caller
    can tell whether a failed cycle still wrote, and rotated, the log.
    """
    inbox_timeout = client.timeout if timeout_s is None else _checked_timeout(timeout_s)
    start = time.monotonic()
    cycle_deadline = start + inbox_timeout
    directed_deadline = (
        min(cycle_deadline, start + _DIRECTED_SHARE * inbox_timeout)
        if broadcast_inboxes
        else cycle_deadline
    )
    pending_lines: list[str] = []
    errors: list[tuple[str, Exception]] = []
    new_broadcast_cursors: dict[str, int] = {}

    def _stopped() -> bool:
        return stop_check is not None and stop_check()

    # 1. Directed inbox. Each ID page is checked (with verify_status) as soon as it arrives,
    # and the cursor moves past a page only once that page is checked and queued for this
    # cycle's write. A stop, a timeout or a protocol fault leaves later pages for the next
    # cycle instead of checkpointing IDs that were never checked or written.
    directed_emit: list[int] = []
    cursor = state.directed_since_id
    try:
        for _ in range(_MAX_PAGES):
            if _stopped():
                break
            page_ids = _read_directed_page(client, agent, cursor, deadline=directed_deadline)
            if not page_ids:
                break
            page = sorted(set(page_ids))
            if verify_status:
                if _stopped():
                    break
                page = _unacked_or_doubtful(client, agent, page, deadline=directed_deadline)
            directed_emit.extend(page)
            # Follow the IDs actually returned, never ``next_since_id`` alone: a reply
            # claiming progress past its own IDs would skip mail nobody saw.
            cursor = max(cursor, max(page_ids))
            if len(page_ids) < _PAGE_LIMIT:
                break
    except Exception as exc:  # isolate directed error from broadcasts
        errors.append((agent, exc))
    if directed_emit:
        pending_lines.append(format_worklist_line(agent, directed_emit, delivery="directed"))
    new_directed_cursor = cursor

    # 2. Optional urgent broadcast inboxes (read_broadcast_wake_ids — zero text, zero ping)
    for b_idx, b_inbox in enumerate(broadcast_inboxes):
        if _stopped():
            break
        # Each inbox gets an equal share of the time left when its turn starts, so a deep
        # backlog on one inbox cannot starve the next (D7qJF). Time an inbox does not use
        # passes on to the inboxes after it.
        b_now = time.monotonic()
        b_deadline = b_now + (cycle_deadline - b_now) / (len(broadcast_inboxes) - b_idx)
        b_cursor = state.broadcast_since_ids.get(b_inbox, 0)
        b_ids: list[int] = []
        try:
            for _ in range(_MAX_BROADCAST_PAGES):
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
        except Exception as exc:  # isolate per-inbox broadcast error
            errors.append((b_inbox, exc))

        # Pages already returned are kept even if a stop arrived mid-paging (D6kLX):
        # a STOP can age out before the restart. The stop check above only prevents
        # requesting further pages.
        if b_ids:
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
        if b_cursor > state.broadcast_since_ids.get(b_inbox, 0):
            new_broadcast_cursors[b_inbox] = b_cursor

    # Emit the entire cycle's worklist lines in a single write (at most one rotation).
    if pending_lines:
        append_log_lines(log_path, pending_lines, max_bytes=max_log_bytes)
        if written is not None:
            written.extend(pending_lines)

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
        help=(
            "Agent/seat inbox name to poll. Must be a name agent-bus-exit-wake --seat "
            "accepts (lowercase letters, digits and hyphens, 2-41 characters), because the "
            "poller is built to pair with that waiter."
        ),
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
        help=(
            "Deadline in seconds for one whole poll cycle, all inboxes included "
            f"(default: {DEFAULT_TIMEOUT_S:g})."
        ),
    )
    ap.add_argument(
        "--max-log-bytes",
        type=int,
        default=DEFAULT_MAX_LOG_BYTES,
        help=(
            "Rotate log to .1 when size reaches this many bytes; 0 turns rotation off "
            f"(default: {DEFAULT_MAX_LOG_BYTES})."
        ),
    )
    ap.add_argument(
        "--fail-threshold",
        type=int,
        default=DEFAULT_FAIL_THRESHOLD,
        help=(
            "Write POLL FAILING after this many consecutive errors, then again at 2, 4, "
            f"... {POLL_FAILING_MAX_FACTOR} times it and every {POLL_FAILING_MAX_FACTOR} "
            f"times it after that; 0 turns it off (default: {DEFAULT_FAIL_THRESHOLD})."
        ),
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
        help=(
            "Stop after this many poll cycles (useful for testing/supervisors); "
            "exits 1 if the final cycle failed."
        ),
    )
    return ap.parse_args(argv)


def _distinct_poller_paths(log_path: Path, lock_path: Path, state_path: Path) -> bool:
    # Each file is replaced or appended to on its own schedule: a checkpoint saved over the
    # log would erase the wake line it was written after, so no two may be the same file.
    # Rotation replaces <log>.1, so that path is reserved too.
    seen_paths: dict[str, str] = {}
    for flag, p in (
        ("--log", log_path),
        ("the rotated log", Path(str(log_path) + ".1")),
        ("--lock", lock_path),
        ("--state", state_path),
        ("the instance lock", Path(str(lock_path) + ".instance")),
    ):
        key = os.path.normcase(os.path.realpath(p))
        if key in seen_paths:
            print(
                f"[buspoller] {seen_paths[key]} and {flag} name the same file: {p}",
                file=sys.stderr,
            )
            return False
        seen_paths[key] = flag
    return True


def _valid_options(args: argparse.Namespace) -> bool:
    if not _valid_agent_name(args.agent):
        print(f"[buspoller] invalid agent name: {args.agent!r}", file=sys.stderr)
        return False
    # isfinite first: nan fails every comparison, so it passed both bounds, and an infinite
    # timeout gives no finite socket budget.
    if not (
        math.isfinite(args.interval)
        and math.isfinite(args.timeout)
        and args.interval >= 0
        and MIN_TIMEOUT_S <= args.timeout <= MAX_TIMEOUT_S
    ):
        print(
            "[buspoller] --interval must be a finite number >= 0 and --timeout a finite "
            f"number from {MIN_TIMEOUT_S:g} to {MAX_TIMEOUT_S:g}",
            file=sys.stderr,
        )
        return False
    # 0 is the documented "off" for rotation and the alert; a negative value only ever
    # meant "off" by accident, and --max-polls 0 still ran a cycle (review N3).
    if (
        args.max_log_bytes < 0
        or args.fail_threshold < 0
        or (args.max_polls is not None and args.max_polls < 1)
    ):
        print(
            "[buspoller] --max-log-bytes and --fail-threshold must be >= 0 and --max-polls >= 1",
            file=sys.stderr,
        )
        return False
    return True


def main(argv: list[str] | None = None) -> int:
    exit_wake._utf8_streams()
    try:
        args = _parse_args(argv)
    except SystemExit as exc:
        return EXIT_OK if exc.code == 0 else EXIT_USAGE
    if not _valid_options(args):
        return EXIT_USAGE

    try:
        validate_localhost_url(args.bus_url)
        token = load_bearer_token(args.token_file)
    except (OSError, ValueError) as exc:
        print(f"[buspoller] configuration error: {exc}", file=sys.stderr)
        return EXIT_USAGE

    bus_dir = Path(args.bus_dir)
    try:
        bus_dir.mkdir(parents=True, exist_ok=True)
    except OSError as exc:  # a regular file, say (review N4)
        print(f"[buspoller] --bus-dir {bus_dir} is not a usable directory: {exc}", file=sys.stderr)
        return EXIT_USAGE
    log_path = Path(args.log) if args.log else (bus_dir / f"buswatch-{args.agent}-tethered.log")
    lock_path = Path(args.lock) if args.lock else (bus_dir / f"buswatch-{args.agent}.lock")
    state_path = Path(args.state) if args.state else (bus_dir / f"buswatch-{args.agent}.state.json")
    if not _distinct_poller_paths(log_path, lock_path, state_path):
        return EXIT_USAGE

    broadcast_list: list[str] = list(args.broadcast_inbox or [])
    if args.include_broadcast:
        default_machine = os.environ.get("AGENT_BUS_MACHINE_INBOX", "fleet-primary").strip()
        if default_machine and default_machine not in broadcast_list:
            broadcast_list.append(default_machine)
    broadcast_inboxes = tuple(dict.fromkeys(filter(None, (b.strip() for b in broadcast_list))))
    for b_inbox in broadcast_inboxes:
        if not _valid_agent_name(b_inbox):
            print(f"[buspoller] invalid broadcast inbox name: {b_inbox!r}", file=sys.stderr)
            return EXIT_USAGE

    try:
        lock_path.parent.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        print(
            f"[buspoller] lock directory {lock_path.parent} is not usable: {exc}",
            file=sys.stderr,
        )
        return EXIT_USAGE
    instance_lock_path = str(lock_path) + ".instance"
    acquired, instance_fd = exit_wake.acquire_instance_lock(instance_lock_path)
    if acquired and instance_fd is None:
        # (True, None): the lock file could not be opened. The waiter fails open and
        # says "running unlocked"; the poller must not, because two pollers would race
        # one state file and log. A configuration error, not "already running" (N2).
        print(
            f"[buspoller] cannot open instance lock {instance_lock_path}; "
            "the poller does not run unlocked",
            file=sys.stderr,
        )
        return EXIT_USAGE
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
    consecutive_failures = 0
    polls = 0
    rc = EXIT_OK
    try:
        try:
            state = PollerState.load(state_path, bus_url=args.bus_url, agent=args.agent)
        except OSError as exc:
            # Saving a fresh state over a checkpoint we could not read would reset its
            # cursors; refuse instead (D7qI6).
            print(f"[buspoller] cannot read poller state {state_path}: {exc}", file=sys.stderr)
            rc = EXIT_USAGE
            return rc
        # A durable checkpoint comes first: with no writable state, every restart would
        # re-emit the same IDs, so refuse to poll rather than replay them.
        if not state.save(state_path):
            print(f"[buspoller] poller state {state_path} is not writable", file=sys.stderr)
            rc = EXIT_USAGE
            return rc
        # Open the worklist log for append now (creating it, never truncating it), so a
        # newly armed waiter sees it and an unwritable --log (a directory, say) fails at
        # startup instead of on the first cycle with mail (D8Z7_).
        try:
            log_path.parent.mkdir(parents=True, exist_ok=True)
            with open(log_path, "ab"):
                pass
        except OSError as exc:
            print(f"[buspoller] worklist log {log_path} is not writable: {exc}", file=sys.stderr)
            rc = EXIT_USAGE
            return rc
        # Only daemon runs advertise a watcher liveness lock; --once must not leave behind
        # a dead buswatch-<agent>.lock or clobber a separate daemon's lock.
        if not args.once:
            if not write_watcher_lock(lock_path, args.agent):
                print(
                    f"[buspoller] failed to write watcher liveness lock {lock_path}",
                    file=sys.stderr,
                )
                rc = EXIT_POLL_ERROR
                return rc

        while not stop_requested:
            if args.owner_pid is not None and not _owner_alive(args.owner_pid):
                rc = EXIT_OWNER_GONE
                break
            polls += 1
            written: list[str] = []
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
                    written=written,
                )
                consecutive_failures = 0
            except Exception as exc:  # poll loop reports and retries
                consecutive_failures += 1
                err_name = type(exc).__name__
                print(
                    f"[buspoller] poll failed ({err_name}, streak={consecutive_failures})",
                    file=sys.stderr,
                )
                if args.once:
                    rc = EXIT_POLL_ERROR
                    break
                # Backed off, not flat: every alert wakes the seat (S2). The success path
                # resets the streak, so the next outage alerts at the threshold again.
                if _poll_failing_due(consecutive_failures, args.fail_threshold):
                    try:
                        append_log_line(
                            log_path,
                            format_status_line(
                                "POLL FAILING",
                                f"agent={args.agent} error={err_name} streak={consecutive_failures}",
                            ),
                            # Rotate like any write, except after a cycle that already wrote
                            # (and so may have rotated): a second rotation before the waiter
                            # reads could overwrite .1 and lose those worklist lines.
                            max_bytes=0 if written else args.max_log_bytes,
                        )
                    except OSError as log_exc:
                        print(
                            f"[buspoller] failed to write POLL FAILING line: {log_exc}",
                            file=sys.stderr,
                        )
            if args.once or (args.max_polls is not None and polls >= args.max_polls):
                # A bounded run reports the state it ends in: a supervisor that runs
                # --max-polls must not read a bus that failed the last cycle as healthy.
                # A failure that a later cycle recovered from is not reported (S1).
                if consecutive_failures and rc == EXIT_OK:
                    rc = EXIT_POLL_ERROR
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
