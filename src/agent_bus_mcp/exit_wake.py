# SPDX-License-Identifier: Apache-2.0
"""Exit-to-wake bus waiter for coding agents: replaces re-armed log-tailing monitors.

THE GAP IT CLOSES. Watching a companion poller's log with ``tail -n 0 -F <log> | grep ...``
inside a short-lived background monitor expires periodically and costs a turn to re-arm.
Because ``tail -n 0`` starts at the END of the file, any line written between expiry and
re-arm is silently missed.

THE DESIGN. The seat runs this script as a background command (``run_in_background``),
which has no 5-minute expiry and re-invokes the seat when it exits:

  1. Read a persisted cursor ``{"ino": <file id>, "offset": <bytes>}`` for the log.
  2. Read complete lines after the cursor. A trailing line with no newline is NOT consumed,
     because the writer may be mid-line.
  3. If any complete line matches the pattern: print the matching lines, THEN advance and
     persist the cursor past every complete line read, and exit 0. That exit is the wake.
  4. Otherwise advance the cursor past the non-matching complete lines and poll again
     (default every 1 s). There are no bus calls; the tethered watcher already does those.

Rotation. The watcher's log rotates by ``os.replace(log, log + ".1")`` and starts a new file.
A rename keeps the file id, so when the current log's id differs from the cursor's, the
remainder of ``<log>.1`` is drained first (only when ``.1`` carries the cursor's id), then the
new log from offset 0. If the cursor's file is in neither slot, it was rotated out at least
twice: its unread remainder is LOST, the two newer generations are drained, and the note
``resync:double-rotation:cursor-tail-lost`` says so. With no ``.1`` at all, the waiter starts
at the END of the current log and reports ``resync:lost-cursor``.

Delivery is AT-LEAST-ONCE: the cursor is written after the lines are printed, so a kill
between the two re-delivers those lines on the next run; it never drops them.

First arm: with no cursor the waiter starts at the END of the log, so the very first arm has
the same one-time gap as ``tail -n 0``. That is why the seat reads its unread inbox on every
wake, the first included. Every later arm is gap-free while the writer has rotated at most
ONCE since the last run.

Liveness (``--seat``). A tail stays silent when the watcher dies, and so would this waiter.
The Monitor recipe therefore carried a liveness arm. Here, every ``--liveness-every`` seconds
the waiter reads ``buswatch-<seat>.lock`` and checks that the watcher it names is alive with
the recorded creation time. For a JSON lock record this is the same test as
the local watcher liveness check, re-implemented stdlib-only because that module imports
``mcp`` at load. For a legacy all-digits lock it is WEAKER: the waiter checks only that the
pid is alive, while ``--tethered-check`` also requires that pid's image to be ``bash``. Current
pollers write a JSON lock record, so a legacy all-digits lock means an older watcher. If two consecutive
reads ``--liveness-grace`` seconds apart both say "not live", it prints ``FAILED: ...`` and
exits 4. That exit is a wake too: the agent reads its inbox and re-arms.

Single instance. Two waiters on one cursor both wrote the same ``<cursor>.tmp`` and
``os.replace``d it, so one failed (WinError 2 / Errno 13) and the cursor stalled. The waiter now
holds an OS lock on ``<cursor>.lock`` for its whole life (``msvcrt.locking`` on Windows,
``flock`` elsewhere; the OS drops it when the process dies, so a crash never strands it). A
second waiter for the same cursor does not refuse: it prints ``WAITING: ...`` and polls the
lock, without reading or writing the cursor, until the holder exits. Then it prints
``HANDOVER: ...`` and exits 6. A refusal would strand the seat: a waiter orphaned by a dead
session (started without ``--owner-pid``) keeps the lock for up to ``--max-wait``, the new
session's waiter would be refused, and once the orphan exited nobody would be waiting. The
orphan may also have consumed a wake nobody read, which is why the handover EXITS (so the seat
reads its inbox and relaunches) instead of silently taking over. Each save also writes a
per-process temp name, so even an unlocked second writer cannot collide on it.

Machine broadcasts (``--seat`` / ``--agent``). A broadcast in the
``fleet-primary`` broadcast inbox wakes the agent only when its thread is ``migration-lock``,
``fleet-infra`` or ``fleet-hazards`` (low-volume, safety-relevant operational threads),
compared as an exact name after trimming surrounding whitespace and ignoring case (``Fleet-Infra`` wakes;
``fleet-hazard``, ``fleet-hazards-x``, ``my-fleet-hazards`` and ``fleet`` do not), or its
subject starts, case-insensitively, with STOP, HALT or OPERATOR not followed by a letter
(after any ``[seat]`` prefix;
``STOPGAP`` is pull-only, ``STOP92612`` wakes). Every other broadcast is pull-only: the waiter keeps waiting, never acks it, and the
seat reads it at session start and end. Directed messages always wake, and any doubt about a
broadcast wakes. ``--no-broadcast-filter`` turns it off.

Per-seat broadcast delivery. A machine row's ``acked`` flag is set by whichever reader
acks it first, so it is never this seat's evidence: machine-inbox hits are never ack-checked
(only seat-inbox hits are), and a broadcast older than 6 h by the bus clock never wakes
(it stays readable by the session-start and session-end scan).

Exit codes: 0 woke (matching lines printed) | 1 max-wait elapsed, nothing matched |
2 bad usage | 3 owner pid gone | 4 no live tethered watcher for the seat |
6 handover: another waiter held this cursor and has now exited. Exit code 5 is reserved/unused.
Codes 0, 1 and 6 mean: read the inbox, then relaunch. The others need something else
first, because relaunching alone repeats them. 2: fix the arguments. 3: relaunch only from
a live owner, with that owner's ``--owner-pid``. 4: restart the tethered watcher (the poller)
first, then read the inbox and relaunch; the Stop hook says the same.

Heartbeat and ``--status``. A waiter that exits is a wake, but
nothing made a waiter that was never RELAUNCHED visible: an agent could sit deaf for hours
after a long step between a wake and relaunch. With ``--seat`` / ``--agent``, the holder of
the instance lock writes ``buswake-<seat>.heartbeat.json``: ``state: "armed"`` with its pid
and creation time at arm, a fresh ``beat_at`` every ``--heartbeat-every`` seconds, and
``state: "exited"`` with ``rc`` and ``exited_at`` on every return. A killed waiter cannot
write the exit, but its recorded pid then fails the creation-time check. A second waiter
that is only WAITING never writes it. The record is best effort: a failed write is reported
on stderr and never stops the waiter.

``--status --seat S`` (or ``--all``) reads it without touching anything and prints one line
per seat: ARMED (pid live, creation time matches, beat within 3 intervals), DISARMED (exited:
rc and age), DEAD (armed, but the pid is gone or reused), HUNG (pid live, beat stale), NEVER
(no record) or UNREADABLE. It exits 0 when every seat is ARMED, or DISARMED for no longer
than ``--max-disarmed-min``; else 7.

``--hook stop --seat S`` is a Claude Code Stop hook. While the seat's waiter is not ARMED it
blocks end-of-turn once per disarm (``{"decision": "block"}`` naming the relaunch command),
and at most once per ``--hook-cooldown`` seconds (300) whatever the disarm: a relaunch that
keeps failing records a new disarm each time. Every other stop is let through with a
warning, so it can never loop. It
first gives a waiter relaunched in the turn's last call ``--hook-settle`` seconds to write
its record, and it always exits 0.
"""

from __future__ import annotations

import argparse
import contextlib as _contextlib
import hashlib
import json
import math
import os
import re
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import TypeGuard as _TypeGuard

# Default wake-line pattern shared with companion pollers. `pending-overflow` is the writer reporting
# lines it had to discard, so it wakes the agent to read its inbox; `rotate-deferred` loses
# nothing and deliberately does not.
DEFAULT_PATTERN = (
    r"surfaced:|worklist:|POLL FAILING|REFUSE|ABORT|EXIT|rc=[1-9]|pending-overflow"
)
# The two no-op lines a local watcher writes when a re-arm (the SessionStart/compact hook)
# finds its seat's watcher already live, and then returns 0 without starting anything. They
# carry the unanchored ``EXIT`` token, so under DEFAULT_PATTERN alone every session start or
# compaction woke the seat's own waiter to an empty inbox. A line is suppressed only if it is EXACTLY one of these shapes, so the
# real exits still wake: the watcher's own ``EXIT seat=..: <reason>`` on shutdown, the
# ``TimeoutError`` arm failure, and the legacy-lock line. Applied after the pattern, so the
# pattern itself stays pinned to the policy's Monitor filter.
DEFAULT_BENIGN = (
    r"^\S+ \[pid \d+\] EXIT seat=[a-z0-9][a-z0-9-]{1,40}: watcher \d+ "
    r"(?:already live for this owner|live for owner \d+; recorded owner \d+ as standby)$"
)
_BENIGN = re.compile(DEFAULT_BENIGN)
DEFAULT_MAX_WAIT_S = (
    4 * 3600.0
)  # 4 h ceiling, then read_inbox + relaunch
EXIT_WOKE, EXIT_MAX_WAIT, EXIT_USAGE, EXIT_OWNER_GONE, EXIT_WATCHER_DEAD = 0, 1, 2, 3, 4
EXIT_HANDOVER = 6
# Printed to stderr when a wake was delivered but its cursor could not be saved, so the next
# arm may replay it. The harness wake recipes grep for exactly this text to back off a replay
# instead of running a second turn (tests/test_wake_recipes.py pins them to it).
WAKE_NOT_DURABLE_MARKER = "wake not durably consumed"
DEFAULT_BUS_URL = "http://localhost:8765/mcp"  # default local MCP endpoint
_BUS_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_ACK_CHECK_TIMEOUT_S = 3.0
_WORKLIST = re.compile(r"\] worklist: (\{.*\})\s*$")
EXIT_NOT_ARMED = 7  # --status / --hook only
HEARTBEAT_EVERY_S = 30.0
_STALE_BEATS = 3.0
_STALE_FLOOR_S = 10.0
HOOK_COOLDOWN_S = 300.0  # at most one blocked stop per this many seconds
_SEAT_RE = r"[a-z0-9][a-z0-9-]{1,40}"
_LOCK_READ_TRIES = 10
_LOCK_READ_PAUSE_S = 0.1


HEAD_BYTES = 64
# Windows ReFS exposes 128-bit file IDs in os.stat().st_ino; max uint128 is 39 decimal digits.
_MAX_INO_DIGITS = len(str((1 << 128) - 1))  # 39
_PRIOR_RE = re.compile(rf"[0-9]{{1,{_MAX_INO_DIGITS}}}:(?:[0-9a-f]{{2}}){{0,{HEAD_BYTES}}}")


@dataclass(frozen=True)
class Cursor:
    """Where the last run stopped: a file identity and a byte offset into that file.

    ``ino`` alone is not an identity on Linux: once the second of two rotations frees the
    cursor's file, the next new log can be handed the SAME inode on ext4/Linux, causing a
    double-rotation check to misread the new file as the old one. ``head`` is the
    hex of the file's first ``min(size, HEAD_BYTES)`` bytes when the cursor was taken. Those
    bytes already exist, and an append-only log never rewrites them, so a reused id with
    different leading bytes is recognised as a different file. The head is taken from the
    file's SIZE, not the cursor's offset: an offset-0 cursor on a non-empty file would
    otherwise record ``""`` and match on the id alone. ``None`` (a cursor
    written before this field existed) falls back to the id alone.

    ``ino == 0`` is the sentinel for "the log did not exist yet", which no real file carries.
    On the sentinel, ``prior`` is the identity (``"<id>:<head>"``) of the rotated copy
    ``.1`` that already existed when the waiter armed, if any: that copy is pre-arm history.
    Any other ``.1`` found later was rotated out of a log created after the arm, so it is
    unseen and is read (Hermes review of #42, blocking #1).
    """

    ino: int
    offset: int
    head: str | None = None
    prior: str | None = None


def load_cursor(path: str) -> Cursor | None:
    try:
        f = open_shared(path)
    except FileNotFoundError:
        return None
    with f:
        raw = f.read()
    try:
        d = json.loads(raw.decode("utf-8"))
    except (ValueError, RecursionError):
        return None
    ino, off = (
        d.get("ino") if isinstance(d, dict) else None,
        d.get("offset") if isinstance(d, dict) else None,
    )
    if type(ino) is not int or type(off) is not int or off < 0:
        return None
    head = d.get("head")
    if head is not None and not (
        isinstance(head, str)
        and len(head) <= 2 * HEAD_BYTES
        and re.fullmatch(r"(?:[0-9a-f]{2})*", head)
    ):
        return None
    prior = d.get("prior")
    if prior is not None and not (
        ino == 0
        and isinstance(prior, str)
        and len(prior) <= _MAX_INO_DIGITS + 1 + 2 * HEAD_BYTES
        and _PRIOR_RE.fullmatch(prior)
    ):
        return None
    return Cursor(ino, off, head, prior)


_SAVE_TRIES = 20
_SAVE_PAUSE_S = 0.05


def save_cursor(
    path: str,
    c: Cursor,
    *,
    replace=os.replace,
    sleep=time.sleep,
    tries: int = _SAVE_TRIES,
    pid: int | None = None,
) -> bool:
    """Persist the cursor atomically. Returns False instead of raising if it cannot.

    ``pid`` names the temp file and defaults to this process's. It is a test seam: two
    in-process writers need distinct names without patching the process-wide
    ``os.getpid``.

    On Windows the final ``os.replace`` can be refused for a moment (an indexer or scanner
    holding the cursor file), so it is retried. If every try fails, the waiter keeps the
    cursor in memory and the next save tries again; a run that exits before then repeats its
    last lines on the next arm (at-least-once), which beats a traceback.
    """
 # Per-process temp name: two writers sharing ``path + ".tmp"`` replaced each
 # other's file out from under the rename. The single-instance lock in ``main`` is the
 # primary guard; this keeps an unlocked writer (a direct caller, an old copy) harmless.
    tmp = f"{path}.{os.getpid() if pid is None else pid}.tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            rec: dict[str, object] = {"ino": c.ino, "offset": c.offset}
            if c.head is not None:
                rec["head"] = c.head
            if c.prior is not None:
                rec["prior"] = c.prior
            json.dump(rec, f)
            f.flush()
            os.fsync(f.fileno())
    except OSError as exc:
        print(f"[buswake] cursor not saved: {exc}", file=sys.stderr)
        _discard(tmp)
        return False
    for attempt in range(max(1, tries)):
        if attempt:
            sleep(_SAVE_PAUSE_S)
        try:
            replace(tmp, path)
            return True
        except OSError as exc:
            err = exc
    print(
        f"[buswake] cursor not saved after {max(1, tries)} tries: {err}",
        file=sys.stderr,
    )
    _discard(tmp)  # per-process names would otherwise accumulate, one per failed save
    return False


def _discard(path: str) -> None:
    with _contextlib.suppress(OSError):
        os.remove(path)


# ---------------------------------------------------------------- single instance

# The lock is one byte far past the holder record, so a refused second waiter can still read
# who holds it: on Windows a locked region cannot be read through another handle.
_INSTANCE_LOCK_OFFSET = 1 << 20
_INSTANCE_RECORD_BYTES = 128


def acquire_instance_lock(path: str) -> tuple[bool, int | None]:
    """Take the single-instance lock at ``path``. Returns ``(acquired, fd)``.

    ``(True, fd)``: this process holds it; keep ``fd`` open for the waiter's life.
    ``(False, None)``: another process holds it.
    ``(True, None)``: the lock file could not be opened at all. That FAILS OPEN: a waiter that
    refused to run would leave the seat deaf, which is worse than the cursor race it prevents.
    """
    try:
        fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    except OSError as exc:
        print(
            f"[buswake] instance lock unavailable ({exc}); running unlocked",
            file=sys.stderr,
        )
        return True, None
    try:
        if sys.platform == "win32":
            import msvcrt

            os.lseek(fd, _INSTANCE_LOCK_OFFSET, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        return False, None
    try:
        rec = json.dumps({"pid": os.getpid()}).encode("ascii")
        os.lseek(fd, 0, os.SEEK_SET)
        os.write(fd, rec.ljust(_INSTANCE_RECORD_BYTES, b" "))
    except OSError:
        pass  # the record is a courtesy for the refusal message; the lock is what matters
    return True, fd


def release_instance_lock(fd: int | None) -> None:
    if fd is None:
        return
    try:
        if sys.platform == "win32":
            import msvcrt

            os.lseek(fd, _INSTANCE_LOCK_OFFSET, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_UN)
    except OSError:
        pass
    finally:
        os.close(fd)


def _instance_holder(path: str) -> str:
    try:
        with open(path, "rb") as f:
            raw = f.read(_INSTANCE_RECORD_BYTES).strip()
        pid = json.loads(raw.decode("ascii")).get("pid")
        return f"pid {pid}" if type(pid) is int else "an unknown pid"
    except (OSError, ValueError, UnicodeError, AttributeError):
        return "an unknown pid"


def open_shared(path: str):
    """Open for reading WITHOUT blocking the writer's rotation.

    Python's ``open()`` on Windows omits FILE_SHARE_DELETE, so while it is held the
    writer's ``os.replace(log, log + ".1")`` fails with winerror 32. CreateFileW
    with READ|WRITE|DELETE sharing lets the rename proceed. Every read here is
    open-read-close, so no handle is held across polls.
    """
    if sys.platform != "win32":
        return open(path, "rb")  # closed by the caller's with-block
    import ctypes
    import msvcrt
    from ctypes import wintypes

    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    k32.CreateFileW.restype = wintypes.HANDLE
    k32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.LPVOID,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    generic_read, share_all, open_existing, normal = 0x80000000, 0x7, 3, 0x80
    h = k32.CreateFileW(
        path, generic_read, share_all, None, open_existing, normal, None
    )
    if h is None or h == wintypes.HANDLE(-1).value:
 # winerror (4th arg), not errno: Python then maps ERROR_FILE_NOT_FOUND and
 # ERROR_PATH_NOT_FOUND to FileNotFoundError and a sharing violation to
 # PermissionError, which _snap tells apart.
        raise OSError(0, "CreateFileW failed", path, ctypes.get_last_error())
    fd = msvcrt.open_osfhandle(h, os.O_RDONLY | os.O_BINARY)
    return os.fdopen(fd, "rb")


@dataclass(frozen=True)
class _Snap:
    """One file as ONE handle saw it: the id ``fstat`` reports for that handle, and its bytes.

    Taking the id from a second ``stat`` by path would race the writer's rotation: the path
    can name a different file by the time it is stat'ed, pairing one file's id with another's
    bytes. A log is at most ``max_bytes`` plus one line
    (256 KiB by default; more only while a rotation is deferred), so reading it whole each
    poll is cheap and keeps identity and content from the same open.
    """

    ino: int
    data: bytes

    def head(self) -> str:
        return self.data[:HEAD_BYTES].hex()

    def holds(self, cursor: Cursor) -> bool:
        """True when this is the file the cursor was taken on: same id AND same leading bytes."""
        if self.ino != cursor.ino:
            return False
        return (
            cursor.head is None
            or self.data[: len(cursor.head) // 2].hex() == cursor.head
        )

    def cursor(self, offset: int) -> Cursor:
        return Cursor(self.ino, offset, self.head())

    def identity(self) -> str:
        return f"{self.ino}:{self.head()}"


def _snap(path: str) -> _Snap | None:
    """The file as one handle saw it, or None if it does not exist.

    Any OTHER failure propagates. A file that exists but cannot be read right now says
    nothing about which file it is, and treating it as absent or as a different file would
    replay history or skip a rotated tail.
    """
    try:
        with open_shared(path) as f:
            ino = os.fstat(f.fileno()).st_ino
            return _Snap(ino, f.read())
    except FileNotFoundError:
        return None


def _complete(data: bytes, offset: int) -> tuple[list[str], int]:
    """Complete lines after ``offset`` and the offset just past the last complete line."""
    end = data.rfind(b"\n", offset)
    if end < 0:
        return [], offset
    return data[offset : end + 1].decode("utf-8", "replace").splitlines(), end + 1


def _lines(data: bytes) -> list[str]:
    return data.decode("utf-8", "replace").splitlines()


def _wakes(lines: list[str], pat: re.Pattern[str], benign: re.Pattern[str] | None) -> list[str]:
    return [ln for ln in lines if pat.search(ln) and not (benign and benign.search(ln))]


def step(
    log: str,
    cursor: Cursor | None,
    pat: re.Pattern[str],
    benign: re.Pattern[str] | None = _BENIGN,
) -> tuple[list[str], Cursor | None, str | None]:
    """One poll. Returns (matching lines, new cursor, note). Pure apart from file reads.

    If the log or its rotated copy exists but cannot be read, nothing is decided: no lines,
    the cursor back unchanged (None stays None), and a ``*-unreadable`` note. The next poll
    retries.
    """
    try:
        return _step(log, cursor, pat, benign)
    except OSError as exc:
        return [], cursor, f"unreadable:{type(exc).__name__}"


def _step(
    log: str,
    cursor: Cursor | None,
    pat: re.Pattern[str],
    benign: re.Pattern[str] | None = _BENIGN,
) -> tuple[list[str], Cursor, str | None]:
    cur = _snap(log)
    if cur is None:
        if cursor is None:
            # First run before the log exists: remember which .1 (if any) is already
            # history, so the first arm reads only a .1 rotated out after this point.
            rot = _snap(log + ".1")
            cursor = Cursor(0, 0, prior=None if rot is None else rot.identity())
        elif cursor.ino != 0:
            rot = _snap(log + ".1")
            if rot is None or not rot.holds(cursor):
                # The cursor's file is in neither slot: its log is gone (an earlier
                # session's cursor, say). Whatever appears at the log path next is new, so
                # read it from the start, and any .1 too: at-least-once, as in the
                # double-rotation case below (D8Z7a). A .1 that holds the cursor is a
                # rotation in progress, whose remainder the next poll reads; keep it.
                return [], Cursor(0, 0), "log-missing:stale-cursor-reset"
        return [], cursor, "log-missing"
    if cursor is None:
        return [], cur.cursor(len(cur.data)), "resync:first-run"
    lines: list[str] = []
    note = None
    start = cursor.offset
    if cursor.ino == 0:
 # Armed before the log existed: everything in it is unseen.
        start, note = 0, "log-appeared"
        rot = _snap(log + ".1")
        if rot is not None and rot.identity() != cursor.prior:
            # A log created after the arm was rotated before this poll read it, so .1 is
            # unseen too. Older generations, if any, were overwritten and are lost.
            if rot.holds(cur.cursor(len(cur.data))):
                # Rotated between the two snapshots: both slots show the same generation.
                return (
                    _wakes(_lines(rot.data), pat, benign),
                    rot.cursor(len(rot.data)),
                    "log-appeared:rotated",
                )
            lines += _lines(rot.data)
            note = "log-appeared:rotated"
    elif cur.holds(cursor):
        if len(cur.data) < cursor.offset:
 # Same file, now shorter: truncated in place. Re-read from the start.
            start, note = 0, "truncated"
    else:
        rot = _snap(log + ".1")
        if rot is not None and rot.holds(cur.cursor(len(cur.data))):
            # The writer rotated between the two snapshots, so both slots show the SAME
            # generation. The cursor's file is in neither slot (a rotation overwrote it in .1), so
            # its remainder is LOST, as in the double-rotation case below. The generation is wholly
            # unseen and now closed, so it is drained once, from the copy already read, and the
            # cursor moves to its end (draining both slots would print it twice). Looking at the
            # paths again instead could find it overwritten in turn, dropping lines this poll had
            # already read. The next poll finds it in .1 holding the cursor and drains the new log
            # from 0.
            return (
                _wakes(_lines(rot.data), pat, benign),
                rot.cursor(len(rot.data)),
                "resync:double-rotation:cursor-tail-lost",
            )
        if rot is not None and rot.holds(cursor):
 # A rotated file is closed: a trailing partial line will never complete, so take
 # it too.
            lines += _lines(rot.data[cursor.offset :])
            start, note = 0, "rotated"
        elif rot is not None:
 # The cursor's file is in neither slot, so it was rotated out at least twice. The
 # second rotation's os.replace OVERWROTE .1, destroying the cursor's file: its
 # remainder is LOST. The rotated file and the current one are wholly unseen, so
 # both are drained from 0.
            lines += _lines(rot.data)
            start, note = 0, "resync:double-rotation:cursor-tail-lost"
        elif cur.ino == cursor.ino:
 # Same id, different leading bytes, no rotated copy: rewritten in place. Re-read it.
            start, note = 0, "truncated"
        else:
            return [], cur.cursor(len(cur.data)), "resync:lost-cursor"
    new, off = _complete(cur.data, start)
    lines += new
    return _wakes(lines, pat, benign), cur.cursor(off), note


# ---------------------------------------------------------------- heartbeat (--seat)


def heartbeat_path(bus_dir: str, seat: str) -> str:
    return os.path.join(bus_dir, f"buswake-{seat}.heartbeat.json")


def _write_json(path: str, rec: dict, what: str) -> bool:
    """Atomic best-effort write (per-process temp, then ``os.replace``). Never raises."""
    tmp = f"{path}.{os.getpid()}.tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(rec, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
        return True
    except OSError as exc:
        print(f"[buswake] {what} not saved: {exc}", file=sys.stderr)
        _discard(tmp)
        return False


class Heartbeat:
    """The lock holder's record of itself: armed, beating, then exited with its rc."""

    def __init__(self, path: str, seat: str, every: float) -> None:
        self.path, self.every = path, max(0.0, every)
        pid, now = os.getpid(), time.time()
        self._armed_at = now
        self.rec: dict[str, object] = {
            "version": 1,
            "seat": seat,
            "pid": pid,
            "pid_ctime": _proc_ctime(pid),
            "state": "armed",
            "armed_at": now,
            "beat_at": now,
            "heartbeat_every": self.every,
        }
        self._next = time.monotonic() + self.every
        _write_json(self.path, self.rec, "heartbeat")

    def beat(self) -> None:
        if time.monotonic() < self._next:
            return
        self.rec["beat_at"] = time.time()
        self._next = time.monotonic() + self.every
        _write_json(self.path, self.rec, "heartbeat")

    def exit(self, rc: int | None) -> None:
 # Wall time can step BACK between arm and exit (WSL resyncs its clock to the host;
 # measured: exited_at 9 ms before armed_at on a full agent-coord run), so the record
 # is clamped: it never claims the waiter exited before it armed.
        self.rec.update(
            state="exited", rc=rc, exited_at=max(time.time(), self._armed_at)
        )
        _write_json(self.path, self.rec, "heartbeat")


def _age(seconds: float) -> str:
    s = max(0, int(seconds))
    if s >= 3600:
        return f"{s // 3600}h{s % 3600 // 60:02d}m"
    if s >= 60:
        return f"{s // 60}m{s % 60:02d}s"
    return f"{s}s"


# The last instant ``time.gmtime`` renders on every supported platform: the Windows CRT's
# ``_gmtime64`` stops at 3000-12-31T23:59:59Z.
_MAX_RECORD_S = 32535215999.0


def _num(v: object) -> _TypeGuard[int | float]:
    """A finite JSON number in ``0.._MAX_RECORD_S`` (bool refused). A record number outside
    that range (NaN, an infinity, ``1e300``, an int beyond the float range, a negative) cannot
    be a time this waiter wrote, and converting or rendering it raised instead of reading as
    UNREADABLE."""
    f = finite_float(v)
    return f is not None and 0.0 <= f <= _MAX_RECORD_S


def wake_row(bus_dir: str, seat: str, now: float | None = None) -> dict:
    """``{seat, state, detail, age_s, key}`` for a seat's heartbeat. Reads only.

    ``age_s`` is how long the seat has been without a waiter (DISARMED only). ``key``
    names the disarm event, so the Stop hook blocks once per event, not once per stop.
    """
    now = time.time() if now is None else now
    path = heartbeat_path(bus_dir, seat)

    def row(
        state: str,
        detail: str,
        key: str,
        age: float | None = None,
        rc: int | None = None,
        consumed: bool = False,
        event: str | None = None,
    ) -> dict:
        return {
            "seat": seat,
            "state": state,
            "detail": detail,
            "age_s": age,
            "key": key,
            "rc": rc,
            "consumed": consumed,
            "event": event,
        }

    try:
        rec = json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return row("NEVER", f"no heartbeat at {path}", "never")
    except (OSError, UnicodeError, ValueError) as exc:
        return row("UNREADABLE", f"{type(exc).__name__}: {exc}", "unreadable")
    if not isinstance(rec, dict) or rec.get("seat") != seat:
        return row("UNREADABLE", f"{path} is not a record for {seat!r}", "unreadable")
    pid, state = rec.get("pid"), rec.get("state")
    if state == "exited" and _num(rec.get("exited_at")):
        exited = float(rec["exited_at"])
        age = now - exited
        try:
            stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(exited))
        except (OverflowError, OSError, ValueError) as exc:
            return row("UNREADABLE", f"exited_at unrenderable: {exc}", "unreadable")
 # "as of" (not "not relaunched"): the reading is true only at this instant. A
 # waiter is DISARMED for the seconds between its exit and the seat's relaunch, and
 # a one-shot reader that quoted the old wording reported a live seat as deaf
 #.
        now_stamp = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))
        detail = (
            f"rc={rec.get('rc')}, exited {_age(age)} ago at {stamp}; "
            f"no relaunch recorded as of {now_stamp}"
        )
        rc, event = rec.get("rc"), rec.get("wake_event")
        return row(
            "DISARMED",
            detail,
            f"exited:{exited!r}",
            age,
            rc if type(rc) is int else None,
            rec.get("wake_consumed") is True,
            event if type(event) is str and event else None,
        )
    if state != "armed" or type(pid) is not int or not _num(rec.get("beat_at")):
        return row("UNREADABLE", f"{path} has no usable state", "unreadable")
    key = f"armed:{pid}:{rec.get('armed_at')!r}"
    ctime, live = rec.get("pid_ctime"), _proc_ctime(pid)
    if live is None:
        return row("DEAD", f"pid {pid} has exited without recording an exit", key)
    if type(ctime) is int and live != ctime:
        return row(
            "DEAD", f"pid {pid} was reused (creation time {live} != {ctime})", key
        )
    every = rec.get("heartbeat_every")
    if type(every) in (int, float) and not _num(every):
        return row("UNREADABLE", f"{path} has an out-of-range heartbeat_every", "unreadable")
    every = float(every) if _num(every) else HEARTBEAT_EVERY_S
    beat_age = now - float(rec["beat_at"])
    if beat_age > max(_STALE_BEATS * every, _STALE_FLOOR_S):
        return row(
            "HUNG", f"pid {pid} is alive but last beat {_age(beat_age)} ago", key
        )
    return row("ARMED", f"pid {pid} live, beat {_age(beat_age)} ago", key)


def wake_status(bus_dir: str, seat: str, now: float | None = None) -> tuple[str, str]:
    r = wake_row(bus_dir, seat, now)
    return r["state"], r["detail"]


def _status(a: argparse.Namespace) -> int:
    if a.all:
        seats = []
        for p in sorted(Path(a.bus_dir).glob("buswake-*.heartbeat.json")):
            s = p.name[len("buswake-") : -len(".heartbeat.json")]
            if re.fullmatch(_SEAT_RE, s):
                seats.append(s)
        if not seats:  # all([]) is True: an empty bus dir is not "every seat armed"
            print(f"[buswake] no heartbeat records under {a.bus_dir}", file=sys.stderr)
            return EXIT_NOT_ARMED
    else:
        seats = [a.seat]
    tol = max(0.0, a.max_disarmed_min) * 60.0
    rows = []
    for s in seats:
        r = wake_row(a.bus_dir, s)
        r["ok"] = r["state"] == "ARMED" or (
            r["state"] == "DISARMED" and r["age_s"] is not None and r["age_s"] <= tol
        )
        r.pop("key")
        rows.append(r)
    if a.json:
        print(json.dumps(rows))
    else:
        for r in rows:
            print(f"{r['seat']} {r['state']} {r['detail']}")
    return 0 if all(r["ok"] for r in rows) else EXIT_NOT_ARMED


def _hook_stop(a: argparse.Namespace) -> int:
    """Claude Code Stop hook. Always exits 0; blocks at most once per disarm event.

    Output contract (https://code.claude.com/docs/en/hooks, "Stop decision control" and
    "JSON output"): ``{"decision": "block"}`` continues the turn, and so does
    ``hookSpecificOutput.additionalContext``; ``systemMessage`` with no ``decision`` lets
    the turn end and only shows the user a warning. ``stop_hook_active`` is true when this
    stop is itself the continuation of a stop hook; then only a NEW wake blocks ().
    """
    active = False
 #: kept apart from `active`, because only a flag the hook READ may be overridden.
    unreadable = False
    try:
 # Bytes, decoded as UTF-8: under `python -I` on Windows a text read uses cp1252,
 # and last_assistant_message can hold bytes cp1252 cannot decode, which used to
    # drop stop_hook_active. Strict: invalid UTF-8 raises and fails
    # open below, rather than parsing a replaced payload that could block.
        buf = getattr(sys.stdin, "buffer", None)
        raw = buf.read() if buf is not None else sys.stdin.read()
        if isinstance(raw, bytes):
            raw = raw.decode("utf-8")
 # Empty stdin is a MISSING payload, not "{}": it raises below and fails open like
 # every other unreadable input. Only a literal "{}" blocks.
        payload = json.loads(raw)
        if not isinstance(payload, dict):
            raise ValueError(f"payload is a {type(payload).__name__}, not an object")
        active = payload.get("stop_hook_active") is True
    except (OSError, UnicodeError, ValueError) as exc:
 # Fail OPEN: without the payload this stop may be a hook's own continuation, so
 # it must never block. The warning goes to stderr (debug log), not to Claude.
        print(
            f"[buswake] stop hook input unreadable ({exc}); not blocking",
            file=sys.stderr,
        )
        active = unreadable = True
    deadline = time.monotonic() + max(0.0, a.hook_settle)
    while True:
        r = wake_row(a.bus_dir, a.seat)
        if r["state"] == "ARMED":
            return 0
        if time.monotonic() >= deadline:
            break
        time.sleep(0.1)
    msg = (
        f"Bus waiter for {a.seat} is NOT armed ({r['state']}: {r['detail']}), so no bus "
        f"message can wake this seat. read_inbox(unread_only) for {a.seat} and act on "
        "everything waiting, stale backlog included. On this recovery path the hook "
        "cannot tell whether the waiter's last `[buswake] exit-summary: ...` line belongs "
        "to the exit that disarmed it (a killed or crashed waiter prints none), and the "
        "summary names no stale ids, so use it only as a hint for which ids are fresh. "
        f'Then relaunch `agent-bus-exit-wake --seat {a.seat}` '
        "with run_in_background (never a shell `&`)."
    )
    if r["state"] == "DISARMED" and r["detail"].startswith(f"rc={EXIT_WATCHER_DEAD},"):
        msg += (
            " It exited 4: no live tethered watcher, so a relaunch alone will exit again."
            " Re-arm the tethered watcher first."
        )
    # Once per disarm event AND at most once per cooldown: a relaunch that keeps failing
    # (exit 4 with the watcher dead) writes a NEW event each time, so the key alone would
    # block every stop.
    cooldown = HOOK_COOLDOWN_S if a.hook_cooldown is None else max(0.0, a.hook_cooldown)
    guard = os.path.join(a.bus_dir, f"buswake-{a.seat}.hookblock.json")
    try:
        prev = json.loads(Path(guard).read_text(encoding="utf-8"))
        seen, last, seen_event = (
            prev.get("key"),
            prev.get("blocked_at"),
            prev.get("event"),
        )
    except (OSError, UnicodeError, ValueError, AttributeError):
        seen, last, seen_event = None, None, None
    now = time.time()
    cooled = not _num(last) or now - float(last) >= cooldown
    # A NEW wake -- the waiter exited EXIT_WOKE for a message after the last
    # block -- blocks even inside a stop chain and inside the cooldown. That handles the mid-turn
    # pattern: blocked for wake A, relaunched in the continuation, woke for message B, stopped.
    # It cannot loop: each block needs a new disarm key, an EXIT_WOKE key needs a relaunched
    # waiter to read a new worklist line (the cursor never replays one), and the same key is
    # never blocked twice. Every other exit (exit 4 above all) can repeat on each relaunch with
    # no message behind it, so it keeps both suppressors.
    # An UNREADABLE payload still never blocks: the exemption overrides a
    # stop_hook_active the hook actually read, never a payload it could not read,
    # and only for a wake that was DURABLY consumed and is not the event
    # last blocked. A cursor that could not be saved replays the same lines on every
    # relaunch, each with a new key; such a replay keeps both suppressors. A record from a
    # waiter older than this change carries no wake_consumed and so gets no exemption.
    woke = (
        r["state"] == "DISARMED"
        and r.get("rc") == EXIT_WOKE
        and r.get("consumed") is True
        and r.get("event") is not None
        and r.get("event") != seen_event
    )
    if (
        not unreadable
        and seen != r["key"]
        and (woke or (not active and cooled))
        and _write_json(
            guard,
            {"key": r["key"], "blocked_at": now, "event": r.get("event")},
            "hook guard",
        )
    ):
        print(json.dumps({"decision": "block", "reason": msg}))
    else:  # inside a stop chain, already blocked, cooling, or no guard: let the turn end
        print(json.dumps({"systemMessage": msg}))
    return 0


# ---------------------------------------------------------------- liveness (--seat)


def _proc_ctime(pid: int) -> int | None:
    """Creation time of a LIVE process, in the units the tethered lock records; else None.

    Process creation time: on Windows the raw FILETIME from GetProcessTimes (as
    ``the Windows process-liveness helper`` records it), None once the process handle is signalled;
    on Linux ``/proc/<pid>/stat`` starttime, None for a zombie.
    """
    if pid <= 0:
        return None
    if sys.platform == "darwin":
        from . import _tether

        return _tether.process_birth(pid)
    if sys.platform == "win32":
        import ctypes
        import ctypes.wintypes as wt

        class _FileTime(ctypes.Structure):
            _fields_ = [("lo", wt.DWORD), ("hi", wt.DWORD)]

        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.OpenProcess.restype = wt.HANDLE
        k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
        k32.CloseHandle.argtypes = [wt.HANDLE]
        k32.WaitForSingleObject.argtypes = [wt.HANDLE, wt.DWORD]
        k32.WaitForSingleObject.restype = wt.DWORD
        k32.GetProcessTimes.argtypes = [wt.HANDLE] + [ctypes.POINTER(_FileTime)] * 4
        query_limited, synchronize, wait_timeout = 0x1000, 0x00100000, 0x102
        handle = k32.OpenProcess(query_limited | synchronize, False, int(pid))
        if not handle:
            return None
        try:
            if k32.WaitForSingleObject(handle, 0) != wait_timeout:
                return None
            times = [_FileTime() for _ in range(4)]
            if not k32.GetProcessTimes(handle, *(ctypes.byref(t) for t in times)):
                return None
            return (times[0].hi << 32) | times[0].lo
        finally:
            k32.CloseHandle(handle)
    try:
        raw = Path(f"/proc/{int(pid)}/stat").read_bytes()
    except OSError:
        return None
    rparen = raw.rfind(b")")
    if rparen < 0:
        return None
    fields = raw[rparen + 1 :].split()
    if not fields or fields[0] == b"Z":
        return None
    try:
        return int(fields[19])
    except (IndexError, ValueError):
        return None


def watcher_live(lock_path: str, seat: str) -> tuple[bool, str]:
    """(live, detail) for the watcher a seat's ``buswatch-<seat>.lock`` names.

    Not live: no lock, a holder that exited, or a pid now owned by another process (its
    creation time differs). An all-digits legacy lock counts as live while its pid is alive;
    unlike ``--tethered-check`` this does not also require the pid's image to be ``bash``.
    A lock that never parses as this seat's record in ``_LOCK_READ_TRIES`` reads is reported
    not live, with the reason, because a seat that cannot prove its watcher is alive must not
    sleep on it.
    """
    detail = ""
    for attempt in range(_LOCK_READ_TRIES):
        if attempt:
            time.sleep(_LOCK_READ_PAUSE_S)
        try:
            text = Path(lock_path).read_text(encoding="utf-8").strip()
        except FileNotFoundError:
            return False, f"no lock at {lock_path}"
        except (OSError, UnicodeError) as exc:
            detail = f"{type(exc).__name__}: {exc}"
            continue
        if re.fullmatch(r"[0-9]+", text):
            legacy_pid = int(text)
            return (_proc_ctime(legacy_pid) is not None), f"legacy lock pid {legacy_pid}"
        try:
            rec = json.loads(text)
        except ValueError as exc:
            detail = f"unparseable lock: {exc}"
            continue
        if not isinstance(rec, dict) or rec.get("seat") != seat:
            detail = f"lock is not a record for {seat!r}"
            continue
        pid, ctime = rec.get("watcher_pid"), rec.get("watcher_ctime")
        if type(pid) is not int or type(ctime) is not int or pid <= 0 or ctime <= 0:
            detail = "watcher_pid/watcher_ctime are not positive integers"
            continue
        now = _proc_ctime(pid)
        if now is None:
            return False, f"watcher pid {pid} has exited"
        if now != ctime:
            return (
                False,
                f"watcher pid {pid} was reused (creation time {now} != {ctime})",
            )
        return True, f"watcher pid {pid} live"
    return (
        False,
        f"lock {lock_path} unreadable after {_LOCK_READ_TRIES} reads ({detail})",
    )


def _pid_alive(pid: int) -> bool:
    return _proc_ctime(pid) is not None


def _utf8_streams() -> None:
    """Make every printed line encodable, whatever the console code page.

    The waiter runs as ``python -I`` with stdout piped, so on Windows the stream is cp1252
    and ``-I`` ignores ``PYTHONUTF8``. Lines are decoded with ``errors="replace"``, so a bad
    byte becomes U+FFFD, which cp1252 cannot encode: ``print`` raised BEFORE the cursor was
    saved, and every relaunch died on the same line with rc 1, which reads as "max-wait". ``backslashreplace`` keeps the line readable and
    lossless as text.
    """
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(encoding="utf-8", errors="backslashreplace")


def main(argv: list[str] | None = None) -> int:
    _utf8_streams()
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument(
        "--seat",
        "--agent",
        dest="seat",
        help="agent/seat inbox name: derive --log/--cursor under --bus-dir and enable liveness checks",
    )
    ap.add_argument(
        "--bus-dir", default=os.path.join(os.path.expanduser("~"), ".agent-bus")
    )
    ap.add_argument("--log")
    ap.add_argument("--cursor")
    ap.add_argument("--pattern", default=DEFAULT_PATTERN)
    ap.add_argument("--interval", type=float, default=1.0)
    ap.add_argument("--max-wait", type=float, default=DEFAULT_MAX_WAIT_S)
    ap.add_argument("--owner-pid", type=int, default=None)
    ap.add_argument(
        "--liveness-every",
        type=float,
        default=60.0,
        help="seconds between lock checks (0 = off)",
    )
    ap.add_argument("--liveness-grace", type=float, default=3.0)
    ap.add_argument(
        "--bus-url",
        default=os.environ.get("BUSWATCH_TETHER_BUS_URL", DEFAULT_BUS_URL),
        help="localhost MCP endpoint for the already-acked check (--seat only)",
    )
    ap.add_argument(
        "--no-ack-filter",
        dest="ack_filter",
        action="store_false",
        help="wake on every worklist line, even ids the seat already acked",
    )
    ap.add_argument(
        "--no-broadcast-filter",
        dest="broadcast_filter",
        action="store_false",
        help="wake on every machine broadcast, even pull-only ones",
    )
    ap.add_argument(
        "--no-exit-summary",
        dest="exit_summary",
        action="store_false",
        help="do not end a --seat exit with the exit-summary line",
    )
    ap.add_argument(
        "--stale-after",
        type=float,
        default=STALE_AFTER_S,
        help="seconds after which an un-acked message counts as stale, not fresh",
    )
    ap.add_argument("--heartbeat-every", type=float, default=HEARTBEAT_EVERY_S)
    ap.add_argument("--status", action="store_true", help="report only; never waits")
    ap.add_argument("--all", action="store_true", help="--status for every seat")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--max-disarmed-min", type=float, default=0.0)
    ap.add_argument("--hook", choices=["stop"], help="run as a Claude Code hook")
    ap.add_argument("--hook-settle", type=float, default=3.0)
    ap.add_argument("--hook-cooldown", type=float, default=None)
    try:
        a = ap.parse_args(argv)
        pat = re.compile(a.pattern)
    except SystemExit as exc:
        return 0 if type(exc.code) is int and exc.code == 0 else EXIT_USAGE
    except re.error:
        return EXIT_USAGE
    if a.seat is not None and not re.fullmatch(_SEAT_RE, a.seat):
        return EXIT_USAGE
    if a.status:
        return _status(a) if (a.all or a.seat) else EXIT_USAGE
    if a.hook:
        return _hook_stop(a) if a.seat else EXIT_USAGE
    log = a.log or (
        os.path.join(a.bus_dir, f"buswatch-{a.seat}-tethered.log") if a.seat else None
    )
    cursor_path = a.cursor or (
        os.path.join(a.bus_dir, f"buswake-{a.seat}.cursor.json") if a.seat else None
    )
    if not log or not cursor_path:
        return EXIT_USAGE
    lock = (
        os.path.join(a.bus_dir, f"buswatch-{a.seat}.lock")
        if a.seat and a.liveness_every > 0
        else None
    )

    lock_path = cursor_path + ".lock"
    acquired, lock_fd = acquire_instance_lock(lock_path)
    if not acquired:
        handover_rc = _await_handover(a, lock_path)
        if a.seat and a.exit_summary:
            print_exit_summary(a, handover_rc, [])
        return handover_rc
    hb = (
        Heartbeat(heartbeat_path(a.bus_dir, a.seat), a.seat, a.heartbeat_every)
        if a.seat
        else None
    )
    rc = None
    woke: list[str] = []
    try:
        rc = _wait(a, log, cursor_path, lock, pat, hb, woke)
        if a.seat and a.exit_summary:
            print_exit_summary(a, rc, woke)
        return rc
    finally:
        if hb is not None:
            hb.exit(rc)  # before the lock goes, so a successor's "armed" lands after it
        release_instance_lock(lock_fd)


def _await_handover(a: argparse.Namespace, lock_path: str) -> int:
    """Another waiter holds the cursor: wait for it to exit, then exit 6.

    Never touches the cursor: the holder owns it until it exits, and this process exits as
    soon as it sees the lock free, so the next launch starts from whatever the holder saved.
    """
    holder = _instance_holder(lock_path)
    print(
        f"WAITING: another bus_exit_wake holds {lock_path} ({holder}); "
        "waiting for it to exit"
    )
    sys.stdout.flush()
    deadline = time.monotonic() + a.max_wait
    while True:
        if a.owner_pid is not None and not _pid_alive(a.owner_pid):
            return EXIT_OWNER_GONE
        if time.monotonic() >= deadline:
            print(
                f"[buswake] max-wait {a.max_wait:g}s elapsed while another waiter held "
                f"{lock_path}",
                file=sys.stderr,
            )
            return EXIT_MAX_WAIT
        time.sleep(max(0.0, min(a.interval, deadline - time.monotonic())))
        acquired, fd = acquire_instance_lock(lock_path)
        if acquired:
            release_instance_lock(fd)
            print(
                f"HANDOVER: the waiter that held {lock_path} ({holder}) has exited; it may "
                "have consumed a wake nobody read -- read_inbox now, then relaunch"
            )
            sys.stdout.flush()
            return EXIT_HANDOVER


# ------------------------------------------------ already-acked worklist lines (--seat)
#
# Delivery is at-least-once, and the seat reads its whole unread inbox on every wake. When
# that read runs after the NEXT worklist lines were written, the seat acks those ids too, and
# the relaunched waiter (whose cursor is correctly just past the line that woke it) wakes at
# once on them: a spurious cycle per wake. Before waking, a seat
# waiter asks the bus whether every id it is about to report is already acked, and keeps
# waiting only when the answer is a definite yes. Any doubt wakes, exactly as before.


def worklist_ids(line: str) -> tuple[str, list[int]] | None:
    """(inbox, ids) for a well-formed ``worklist:`` line, else None (which always wakes)."""
    row = _worklist_record(line)
    if row is None:
        return None
    return _record_ids(row)


def _worklist_record(line: str) -> dict | None:
    m = _WORKLIST.search(line)
    if not m:
        return None
    try:
        row = json.loads(m.group(1))
    except ValueError:
        return None
    return row if isinstance(row, dict) else None


def _record_ids(row: dict) -> tuple[str, list[int]] | None:
    ids, inbox = row.get("message_ids"), row.get("inbox") or row.get("agent")
    if (
        not isinstance(ids, list)
        or not ids
        or not all(type(i) is int and i > 0 for i in ids)
        or not isinstance(inbox, str)
        or not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,40}", inbox)
    ):
        return None
    return inbox, ids


def _is_response_to(msg: object, want_id: int) -> bool:
    """A JSON-RPC 2.0 response to the request numbered ``want_id``, and nothing looser.

    The id must be the same integer (not "1", not 1.0, not True): an uncorrelated reply says
    nothing about this request, so it can never count as ack evidence .
    """
    return (
        isinstance(msg, dict)
        and msg.get("jsonrpc") == "2.0"
        and type(msg.get("id")) is int
        and msg["id"] == want_id
        and ("result" in msg) != ("error" in msg)
    )


def _rpc_reply(resp, want_id: int) -> dict:
    """The response to request ``want_id`` from a Streamable HTTP reply: the JSON body, or
    the SSE event that answers it. A stream may carry unrelated messages first, so those are
    skipped; a reply with no matching response raises."""
    raw = resp.read(1 << 20).decode("utf-8", "replace")
    if (resp.headers.get("Content-Type") or "").startswith("text/event-stream"):
        # An event stream ends its lines with CRLF, LF or a lone CR (WHATWG HTML,
        # "Server-sent events"), so normalise to LF before splitting events on a blank line.
        raw = raw.replace("\r\n", "\n").replace("\r", "\n")
        for chunk in raw.split("\n\n"):
            data = "".join(
                ln[5:].lstrip() for ln in chunk.splitlines() if ln.startswith("data:")
            )
            if data:
                msg = json.loads(data)
                if _is_response_to(msg, want_id):
                    return msg
        raise ValueError(f"no SSE response to request {want_id}")
    msg = json.loads(raw)
    if not _is_response_to(msg, want_id):
        raise ValueError(f"reply is not a JSON-RPC 2.0 response to request {want_id}")
    return msg


def _is_loopback(addr: str) -> bool:
    """True for an IPv4 127.0.0.0/8 or IPv6 ::1 address string (an IPv6 zone is dropped)."""
    import ipaddress

    try:
        return ipaddress.ip_address(addr.split("%", 1)[0]).is_loopback
    except ValueError:
        return False


def _local_opener(deadline: float | None = None, pin: dict | None = None):
    """An opener that cannot leave the host: no proxy (ambient HTTP_PROXY is ignored) and no
    redirect (a 3xx raises). The localhost check on the URL covers only the first hop, so
    without this a local server could send the request anywhere .

    With ``deadline`` (a ``time.monotonic()`` value), every socket operation of every request
    is bounded by the time left until it: connect, send, the status line and headers, and
    each body read. A plain ``timeout`` bounds each operation alone, so a server that
    trickled one byte per interval held the call for as long as it liked. Past the deadline
    the operation raises ``TimeoutError``.

    With ``deadline``, only loopback addresses are connected to, whatever the name
    resolved to; a name that resolves to none raises ``OSError``.

    ``pin`` (with ``deadline`` only) is a caller-owned dict that remembers, per (host, port),
    the address that last connected, and tries it first. ``localhost`` resolves to ``::1``
    first on Windows, and a refused connect there took 2.05 s; one MCP call is three
    requests, so without the pin that refusal was paid three times inside one budget."""
    import http.client
    import ipaddress
    import socket
    import threading
    import urllib.error
    import urllib.request

    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            raise urllib.error.HTTPError(
                req.full_url, code, f"bus redirect refused ({code})", headers, fp
            )

    handlers: list = [urllib.request.ProxyHandler({}), _NoRedirect()]
    if deadline is None:
        return urllib.request.build_opener(*handlers)

    def arm(sock: socket.socket) -> None:
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("bus call deadline passed")
        sock.settimeout(left)

    class _DeadlineSocket(socket.socket):
        # http.client reads the status line, headers and body through
        # ``makefile("rb")``, whose raw reads call ``recv_into``; requests go out by
        # ``sendall``. Each is re-armed with the time left.
        def recv_into(self, *args, **kwargs):
            arm(self)
            return super().recv_into(*args, **kwargs)

        def recv(self, *args, **kwargs):
            arm(self)
            return super().recv(*args, **kwargs)

        def sendall(self, *args, **kwargs):
            arm(self)
            return super().sendall(*args, **kwargs)

        def send(self, *args, **kwargs):
            arm(self)
            return super().send(*args, **kwargs)

    def resolve_by_deadline(host, port):
        # getaddrinfo cannot be interrupted, so a stalled resolver would outlast the
        # deadline. A literal address needs no lookup; a name is resolved on a daemon
        # thread and abandoned once the deadline passes (Hermes review of #42, S3).
        try:
            ipaddress.ip_address(str(host).split("%", 1)[0])
        except ValueError:
            pass
        else:
            return socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
        box: dict = {}

        def run() -> None:
            try:
                box["infos"] = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
            except OSError as exc:
                box["err"] = exc

        worker = threading.Thread(target=run, name="bus-resolve", daemon=True)
        worker.start()
        worker.join(max(0.0, deadline - time.monotonic()))
        if worker.is_alive():
            raise TimeoutError(f"resolving {host!r} outlasted the bus call deadline")
        if "err" in box:
            raise box["err"]
        return box["infos"]

    def connect_by_deadline(address, timeout=None, source_address=None, *args, **kwargs):
        # socket.create_connection gives EVERY resolved address the same timeout, so a
        # dual-stack localhost with both listeners stalled took about twice the time left.
        # Each attempt here gets only what remains, and none starts past the deadline.
        host, port = address
        err: OSError | None = None
        # The URL check is by spelling ("localhost"), so check where the name resolved
        # too: a request may carry a bearer token in cleartext and must stay on this host.
        infos = [info for info in resolve_by_deadline(host, port) if _is_loopback(info[4][0])]
        if not infos:
            raise OSError(f"{host!r} resolved to no loopback address; refusing to connect")
        if pin is not None and (host, port) in pin:
            good = pin[(host, port)]
            infos = sorted(infos, key=lambda info: info[4] != good)  # stable: rest keep order
        for family, type_, proto, _canon, sockaddr in infos:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("bus call deadline passed")
            sock = None
            try:
                # Inside the try, as in socket.create_connection: a family this host cannot
                # open (an IPv6 entry with IPv6 disabled) moves on to the next address.
                sock = socket.socket(family, type_, proto)
                sock.settimeout(left)
                if source_address:
                    sock.bind(source_address)
                sock.connect(sockaddr)
                if pin is not None:
                    pin[(host, port)] = sockaddr
                return sock
            except OSError as exc:
                if sock is not None:
                    sock.close()
                err = exc
        if err is not None:
            raise err
        raise OSError(f"getaddrinfo returned no address for {host!r}")

    expires_at = deadline

    class _DeadlineConnection(http.client.HTTPConnection):
        def connect(self) -> None:
            left = expires_at - time.monotonic()
            if left <= 0:
                raise TimeoutError("bus call deadline passed")
            self.timeout = left
            # http.client sets this per instance to socket.create_connection (3.11 and 3.14).
            self._create_connection = connect_by_deadline
            super().connect()
            plain = self.sock
            self.sock = _DeadlineSocket(
                plain.family, plain.type, plain.proto, fileno=plain.detach()
            )

    class _DeadlineHandler(urllib.request.HTTPHandler):
        def http_open(self, req):
            return self.do_open(_DeadlineConnection, req)

    return urllib.request.build_opener(*handlers, _DeadlineHandler())


def inbox_status(agent: str, ids: list[int], bus_url: str, timeout: float) -> object:
    """read_inbox_status over MCP Streamable HTTP, stdlib only, localhost only.

    The tool returns acked/done flags for ids addressed to ``agent`` and nothing else (no
    subject, body or sender). Raises on any transport or protocol problem; the caller wakes.
    """
    return _bus_tool(
        "read_inbox_status", {"agent": agent, "ids": ids}, bus_url, timeout
    )


def _bus_tool(name: str, arguments: dict, bus_url: str, timeout: float) -> object:
    """One MCP ``tools/call`` over Streamable HTTP, stdlib only, localhost only. Raises on any
    transport or protocol problem. Callers here use only id/ack/timestamp tools, plus
    read_broadcast_headers on the machine inbox for broadcast thread/subject; never a tool that returns a message body."""
    import urllib.parse
    import urllib.request

    u = urllib.parse.urlsplit(bus_url)
    if u.scheme != "http" or u.hostname not in _BUS_HOSTS:
        raise ValueError(f"bus url must be http on localhost, got {bus_url!r}")
    deadline = time.monotonic() + timeout
    session: str | None = None
    # One absolute deadline over every phase of all three POSTs; past it a read raises and
    # the ``with`` below closes the response. Callers treat the error as a wake.
    opener = _local_opener(deadline)

    def post(payload: dict) -> dict | None:
        nonlocal session
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if session:
            headers["Mcp-Session-Id"] = session
        req = urllib.request.Request(  # http on localhost only, checked above
            bus_url, data=json.dumps(payload).encode(), headers=headers, method="POST"
        )
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("bus ack check timed out")
        with opener.open(req, timeout=left) as resp:
            session = session or resp.headers.get("Mcp-Session-Id")
            if "id" not in payload:
                return None  # a notification: 202, no body
            reply = _rpc_reply(resp, payload["id"])
        if "error" in reply or not isinstance(reply["result"], dict):
            raise ValueError(f"bus rpc error: {reply!r:.200}")
        return reply["result"]

    post(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "bus-exit-wake", "version": "1"},
            },
        }
    )
    post({"jsonrpc": "2.0", "method": "notifications/initialized"})
    result = post(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        }
    )
    if not isinstance(result, dict) or result.get("isError"):
        raise ValueError(f"{name} failed")
    out = result.get("structuredContent")
    if (
        isinstance(out, dict)
        and "ok" not in out
        and isinstance(out.get("result"), dict)
    ):
        out = out["result"]
    if not isinstance(out, dict):
        content = result.get("content") or [{}]
        out = json.loads(content[0].get("text", ""))
    return out


def _acked(reply: object, inbox: str, ids: list[int]) -> bool:
    """True only for a definite, well-formed reply: ok, about ``inbox``, every asked id in
    ``rows`` exactly once (and no other id), each row with an int id and bool flags, nothing
    ``missing``, and every row acked. Anything else, including a duplicate that contradicts
    itself in either order, is doubt, and doubt wakes . The provider
    contract is read_inbox_status in server.py."""
    if not isinstance(reply, dict) or reply.get("ok") is not True:
        return False
    if reply.get("agent") != inbox:
        return False
    rows, missing = reply.get("rows"), reply.get("missing")
    if not isinstance(rows, list) or not isinstance(missing, list) or missing:
        return False
    seen: set[int] = set()
    for r in rows:
        if not isinstance(r, dict):
            return False
        rid, acked, done = r.get("id"), r.get("acked"), r.get("done")
        if type(rid) is not int or type(acked) is not bool or type(done) is not bool:
            return False
        if rid in seen or acked is not True:
            return False
        seen.add(rid)
    return seen == set(ids)


#: read_inbox_status refuses more ids than this per call (server WAKE_PAGE_MAX).
_STATUS_MAX_IDS = 200


def all_already_acked(hits: list[str], bus_url: str) -> tuple[bool, str]:
    """(True, note) only if every hit is a worklist line whose every id is acked.

    `_wait` passes only seat-inbox hits: a machine row's ``acked`` is the whole
    fleet's flag, so it never consumes a broadcast hit (see `split_machine_hits`)."""
    by_inbox: dict[str, set[int]] = {}
    for h in hits:
        parsed = worklist_ids(h)
        if parsed is None:
            return False, ""
        by_inbox.setdefault(parsed[0], set()).update(parsed[1])
    deadline = time.monotonic() + _ACK_CHECK_TIMEOUT_S
    for inbox, ids in sorted(by_inbox.items()):
        ordered = sorted(ids)
        # read_inbox_status takes at most _STATUS_MAX_IDS ids per call, and one poller line
        # can carry several pages of them, so ask in chunks (Hermes review of #42, S4).
        for i in range(0, len(ordered), _STATUS_MAX_IDS):
            asked = ordered[i : i + _STATUS_MAX_IDS]
            try:
                reply = inbox_status(inbox, asked, bus_url, max(0.1, deadline - time.monotonic()))
            except Exception as exc:  # any doubt wakes
                why = " ".join(str(exc).split())[:120]
                return False, f"ack check failed ({type(exc).__name__}: {why}); waking"
            if not _acked(reply, inbox, asked):
                return False, ""
    shown = "; ".join(f"{k}: {sorted(v)}" for k, v in sorted(by_inbox.items()))
    return True, f"skipped worklist ids already acked by the seat ({shown})"


#: Broadcast-only inboxes (shared across server, auth_client, and wake waiter).
def _broadcast_inboxes_from_env() -> frozenset[str]:
    raw = os.environ.get("AGENT_BUS_BROADCAST_INBOXES", "fleet-primary,fleet-secondary")
    names = {part.strip() for part in raw.split(",") if part.strip()}
    return frozenset(names or {"fleet-primary", "fleet-secondary"})


BROADCAST_INBOXES = _broadcast_inboxes_from_env()
#: A broadcast older than this, by the bus clock, never wakes an idle agent.
#: It applies to every thread, migration-lock included; the row stays readable by the
#: session-start and session-end scan.
BROADCAST_WAKE_MAX_AGE_S = 6 * 3600


def split_machine_hits(hits: list[str]) -> tuple[list[str], list[str]] | None:
    """(machine-inbox hits, seat-inbox hits), each in order; None if any hit is not a
    well-formed worklist line (then nothing is ack-checked and every hit stands).

    , hide path 2. Checking every hit's ids against its own inbox let ANY reader's ack
    of a machine broadcast consume it for this seat (, acked 23.3 s after send). Only
    seat-inbox hits are ack-checked now; machine hits go to the broadcast allowlist alone."""
    machine: list[str] = []
    seat: list[str] = []
    for h in hits:
        parsed = worklist_ids(h)
        if parsed is None:
            return None
        (machine if parsed[0] in BROADCAST_INBOXES else seat).append(h)
    return machine, seat


def finite_float(value: object) -> float | None:
    """``value`` as a finite float, or None. The one conversion for a bus- or file-
    derived number.

    bool is refused (type(), not isinstance()). An int or float converts unless it is
    NaN, an infinity, or an int beyond the float range: JSON reads ``1`` followed by 309
    zeros as a valid int, and ``float()`` / ``math.isfinite`` raise OverflowError on it,
    which aborted the wait loop. Anything else is None. It never raises; every caller
    here reads None as malformed: doubt, which wakes, or for the exit summary's id read
    a malformed row (ValueError), which the summary reports as a failed read."""
    if type(value) is not int and type(value) is not float:
        return None
    try:
        result = float(value)
    except (OverflowError, ValueError):
        return None
    return result if math.isfinite(result) else None


def _server_now(bus_url: str) -> float | None:
    """The bus clock (`ping`'s ``ts``), which stamped every row's ``ts``, or None.

    A failed or malformed ping is no clock, said on stderr, and then no broadcast is aged
    this wait (`broadcast_wakes(row, None)`). The local clock is never the substitute: one
    20 min fast read a STOP 5 h 50 min old by the bus as stale ."""
    try:
        reply = _bus_tool("ping", {}, bus_url, _ACK_CHECK_TIMEOUT_S)
    except Exception:  # the clock falls back; it never fails the wait
        reply = None
    ts = (
        reply.get("ts") if isinstance(reply, dict) and reply.get("ok") is True else None
    )
    clock = finite_float(ts)
    if clock is not None:
        return clock
    print(
        "[buswake] broadcast clock: server ping failed; no broadcast is aged this wait",
        file=sys.stderr,
    )
    return None


# ------------------------------------- machine-broadcast wake allowlist (--seat / --agent)
# When the companion poller watches a broadcast inbox, only urgent broadcasts wake an idle
# agent: threads in WAKE_THREADS, or subjects starting (case-insensitively and after any
# "[agent]" prefix) with STOP, HALT, or OPERATOR not followed by a letter. Every other
# broadcast (routine claims or unnamed threads) is pull-only: agents read it at session
# start and end. Directed messages always wake.
#
# The poller's broadcast worklist row carries ids, ``delivery``, ``inbox``, and
# ``judged_clock``: it reads ids, never text. So the thread and subject are fetched here
# with ONE read_broadcast_headers call on the broadcast inbox: id, to_agent, ts, thread and
# subject, no body, and no write of any kind, not even presence. Nothing here acks. (Some
# other reader may ack the row; its shared flag is ignored, and the row stays readable by
# every agent's own scan either way.) The subject is used only for the match and is never
# printed. The waiter keeps waiting only when EVERY hit is a well-formed broadcast worklist
# line and every one of its ids has a definite, well-formed header row that is pull-only.
# Anything else -- a directed line, a non-worklist line, a malformed line or reply, a
# failed read -- wakes immediately.

MACHINE_INBOX = os.environ.get("AGENT_BUS_MACHINE_INBOX", "fleet-primary")
WAKE_THREADS = frozenset({"migration-lock", "fleet-infra", "fleet-hazards"})
# The keyword must end the word: a following ASCII letter makes it a longer word
# (STOPGAP, Halted, Operators, Stopping), which is pull-only . The
# lookahead is deliberately not \b: a digit or underscore after the keyword still wakes,
# because a missed wake on a real stop costs more than a spare turn,
# and fleet stop orders are written with digits glued on ("STOP92612 ..."), which \b
# would make pull-only.
_WAKE_SUBJECT = re.compile(
    r"\s*(?:\[[^\]]*\]\s*)*(?:STOP|HALT|OPERATOR)(?![A-Za-z])", re.IGNORECASE
)
_HEADERS_SPAN_MAX = 200  # read_broadcast_headers' limit cap, WAKE_PAGE_MAX


def broadcast_ids(line: str) -> list[int] | None:
    """The ids of a well-formed machine-broadcast ``worklist:`` line, else None."""
    row = _worklist_record(line)
    if row is None or row.get("delivery") != "broadcast" or row.get("inbox") != MACHINE_INBOX:
        return None
    parsed = _record_ids(row)
    return parsed[1] if parsed is not None else None


#:  ``judged_clock`` on a broadcast worklist row is the bus clock the watcher
#: judged that row by: the bus clock less any outage credit it was delivering under, or JSON
#: null when it delivered with no bus clock and so aged nothing (the local watcher `_handle`). A
#: STOP the watcher delivered under a 6 h 301 s credit was re-aged here by this waiter's own
#: ping, logged stale and consumed. So a row that carries the field is
#: aged by it (null: not at all); a row without it, from an older watcher, by this waiter's
#: ping exactly as before. Any other value is doubt, and doubt wakes.
_NO_JUDGED_CLOCK = object()  # the row has no ``judged_clock``: age it by our own ping
_BAD_JUDGED_CLOCK = object()  # present but not a finite number or null: doubt


def broadcast_judged_clock(line: str) -> object:
    """A broadcast line's ``judged_clock``: a float, None (null), or one of the sentinels.

    Only for a line `broadcast_ids` accepted, so the row is a JSON object. bool is refused
    (type(), not isinstance()), and so are NaN and both infinities, which Python's json reads,
    and an int beyond the float range, via `finite_float`."""
    row = _worklist_record(line)
    if row is None:
        return _BAD_JUDGED_CLOCK
    if "judged_clock" not in row:
        return _NO_JUDGED_CLOCK
    value = row["judged_clock"]
    if value is None:
        return None
    clock = finite_float(value)
    return _BAD_JUDGED_CLOCK if clock is None else clock


def broadcast_wakes(row: dict, now: float | None = None) -> bool:
    """False only for a well-formed header row that the wake allowlist marks pull-only.

    With the bus clock ``now``, a row whose ``ts`` is older than
    BROADCAST_WAKE_MAX_AGE_S is pull-only whatever its thread or subject, and a row whose
    ``ts`` is missing or not a finite number wakes: doubt wakes."""
    if now is not None:
        ts = finite_float(row.get("ts"))
        if ts is None:
            return True
        if ts < now - BROADCAST_WAKE_MAX_AGE_S:
            return False
    if "thread" not in row or "subject" not in row:
        return True
    thread, subject = row["thread"], row["subject"]
    if not isinstance(subject, str) or not (thread is None or isinstance(thread, str)):
        return True
    if thread is not None and thread.strip().lower() in WAKE_THREADS:
        return True
    return _WAKE_SUBJECT.match(subject) is not None


def broadcast_headers(ids: list[int], bus_url: str, timeout: float) -> object:
    """Header rows (no body) of the machine-inbox messages from min(ids) to max(ids).

    ``read_broadcast_headers`` writes nothing. The read_inbox peek it replaces set
    ``presence.last_seen`` for the machine inbox on every call. A failure of it wakes, and
    there is deliberately no fallback to that peek."""
    lo, hi = min(ids), max(ids)
    return _bus_tool(
        "read_broadcast_headers",
        {"agent": MACHINE_INBOX, "since_id": lo - 1, "limit": hi - lo + 1},
        bus_url,
        timeout,
    )


def all_pull_only_broadcasts(hits: list[str], bus_url: str) -> tuple[bool, str]:
    """(True, note) only if every hit is a broadcast that the wake allowlist marks pull-only.

    Each id is aged by the clock its line carries (`broadcast_judged_clock`), or by this
    waiter's ping when its line carries none. One id on two lines that disagree is doubt."""
    asked: set[int] = set()
    clocks: dict[int, object] = {}
    for h in hits:
        ids = broadcast_ids(h)
        if ids is None:
            return False, ""
        judged = broadcast_judged_clock(h)
        if judged is _BAD_JUDGED_CLOCK:
            return False, "malformed judged_clock on a machine broadcast line; waking"
        for i in ids:
            if i in clocks and clocks[i] != judged:
                return (
                    False,
                    f"conflicting judged_clock for {MACHINE_INBOX} #{i}; waking",
                )
            clocks[i] = judged
        asked.update(ids)
    lo, hi = min(asked), max(asked)
    if lo < 1 or hi - lo + 1 > _HEADERS_SPAN_MAX:
        return False, ""
    try:
        reply = broadcast_headers(sorted(asked), bus_url, _ACK_CHECK_TIMEOUT_S)
    except Exception as exc:  # any doubt wakes
        why = " ".join(str(exc).split())[:120]
        return (
            False,
            f"broadcast header read failed ({type(exc).__name__}: {why}); waking",
        )
    if not isinstance(reply, dict) or reply.get("ok") is not True:
        return False, ""
    msgs = reply.get("messages")
    if reply.get("agent") != MACHINE_INBOX or not isinstance(msgs, list):
        return False, ""
    rows: dict[int, dict] = {}
    for r in msgs:
        if not isinstance(r, dict) or type(r.get("id")) is not int:
            return False, ""
        if r["id"] in asked:
            if r["id"] in rows or r.get("to_agent") != MACHINE_INBOX:
                return False, ""
            rows[r["id"]] = r
    if set(rows) != asked:
        return False, ""
 # This waiter's own ping is read only for a row that carries no judged clock, so a
 # batch from an older watcher is judged exactly as before.
    own = (
        _server_now(bus_url)
        if any(c is _NO_JUDGED_CLOCK for c in clocks.values())
        else None
    )

    def clock_of(i: int) -> float | None:
        c = clocks[i]
        return own if c is _NO_JUDGED_CLOCK else c  # type: ignore[return-value]

    if any(broadcast_wakes(r, clock_of(i)) for i, r in rows.items()):
        return False, ""
    stale = sorted(
        i
        for i, r in rows.items()
        if (c := clock_of(i)) is not None and r["ts"] < c - BROADCAST_WAKE_MAX_AGE_S
    )
    quiet = sorted(asked - set(stale))
    notes = []
    if quiet:
        notes.append(
            f"pull-only broadcast(s) not woken: {MACHINE_INBOX} {quiet}; "
            "read them at session start and end"
        )
    if stale:
        notes.append(
            f"stale broadcast(s) not woken (older than 6h): {MACHINE_INBOX} "
            f"{stale}; read them at session start and end"
        )
    return True, "; ".join(notes)


# ------------------------------------------------ exit summary (--seat / --agent)
#
# One exit can print several ``worklist:`` lines, each saying ``count: 1``. A seat that read
# only the last one left 3 directed messages unread for 31-80 min. And a per-line count is
# the wrong number anyway: what predicts a missed message is how many un-acked messages the
# seat's inbox holds NOW, and how old the oldest is. So every --seat exit ends with ONE line,
# ``[buswake] exit-summary: {json}``, built from the bus at exit time plus the union of the
# lines this exit printed. Un-acked messages older than --stale-after are counted apart, so a
# months-old backlog cannot bury a fresh message. The bus read is read_inbox_ids (ids and bus
# timestamps only, never text), bounded by EXIT_SUMMARY_TIMEOUT_S; if it fails the line still
# prints, says so, and carries the printed ids. It never delays a wake by more than that bound.

EXIT_SUMMARY_TIMEOUT_S = 3.0
STALE_AFTER_S = 86400.0
_IDS_PAGE = 200
_IDS_MAX_PAGES = 10
_SUMMARY_MAX_IDS = 50


def inbox_ids(
    agent: str, bus_url: str, timeout: float
) -> tuple[dict[int, float], bool]:
    """({id: bus_ts} of every un-acked message to ``agent``, complete?).

    Pages read_inbox_ids until a short page. ``complete`` is False only when the page cap was
    reached first. Raises on any transport, protocol or shape problem."""
    deadline = time.monotonic() + timeout
    out: dict[int, float] = {}
    since = -1
    for _ in range(_IDS_MAX_PAGES):
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("bus id read timed out")
        reply = _bus_tool(
            "read_inbox_ids",
            {"agent": agent, "since_id": since, "limit": _IDS_PAGE},
            bus_url,
            left,
        )
        if not isinstance(reply, dict) or reply.get("ok") is not True:
            raise ValueError("read_inbox_ids not ok")
        if reply.get("agent") != agent:
            raise ValueError("read_inbox_ids answered for another inbox")
        ids, ts = reply.get("ids"), reply.get("ts")
        if not isinstance(ids, list) or not isinstance(ts, dict):
            raise ValueError("read_inbox_ids reply has no ids/ts")
        for i in ids:
            t = finite_float(ts.get(str(i))) if type(i) is int else None
            if type(i) is not int or i <= 0 or t is None:
                raise ValueError("read_inbox_ids row malformed")
            out[i] = t
        if len(ids) < _IDS_PAGE:
            return out, True
        nxt = reply.get("next_since_id")
        if type(nxt) is not int or nxt <= since:
            raise ValueError("read_inbox_ids did not advance")
        since = nxt
    return out, False


def exit_summary(
    seat: str,
    rc: int | None,
    printed: list[str],
    bus_url: str,
    stale_after: float,
    now: float | None = None,
    reader=None,
) -> dict:
    """The exit-summary record. ``printed`` are the wake lines this exit printed."""
    woke: dict[str, set[int]] = {}
    for h in printed:
        parsed = worklist_ids(h)
        if parsed is not None:
            woke.setdefault(parsed[0], set()).update(parsed[1])
    rec: dict = {
        "version": 1,
        "seat": seat,
        "rc": rc,
        "woke_ids": {k: sorted(v) for k, v in sorted(woke.items())},
        "woke_count": sum(len(v) for v in woke.values()),
        "unacked": None,
        "source": "lines-only",
        "note": "",
    }
    read = reader or inbox_ids
    try:
        rows, complete = read(seat, bus_url, EXIT_SUMMARY_TIMEOUT_S)
    except Exception as exc:  # the summary must never block an exit
        why = " ".join(str(exc).split())[:120]
        rec["note"] = f"bus read failed ({type(exc).__name__}: {why}); read_inbox now"
        return rec
    t = time.time() if now is None else now
    fresh = sorted(i for i, ts in rows.items() if t - ts <= stale_after)
    stale = len(rows) - len(fresh)
    rec["unacked"] = {
        "fresh_count": len(fresh),
        "fresh_ids": fresh[:_SUMMARY_MAX_IDS],
        "fresh_ids_truncated": len(fresh) > _SUMMARY_MAX_IDS,
        "oldest_fresh_age_s": (
            round(max(0.0, t - min(rows[i] for i in fresh))) if fresh else None
        ),
        "stale_count": stale,
        "stale_after_s": stale_after,
        "complete": complete,
    }
    rec["source"] = "bus"
    return rec


def print_exit_summary(
    a: argparse.Namespace, rc: int | None, printed: list[str]
) -> None:
    rec = exit_summary(a.seat, rc, printed, a.bus_url, a.stale_after)
    print("[buswake] exit-summary: " + json.dumps(rec, sort_keys=True))
    sys.stdout.flush()


def _wait(
    a: argparse.Namespace,
    log: str,
    cursor_path: str,
    lock: str | None,
    pat,
    hb: Heartbeat | None = None,
    woke: list[str] | None = None,
) -> int:
    cursor: Cursor | None = None
    # What the cursor file holds. An idle poll re-saves only a cursor that differs from it:
    # each save creates a temp file, and on C: every created file leaves fltmgr FMfn entries
    # in paged pool until reboot. A failed save leaves this unchanged, so the next poll retries.
    on_disk: Cursor | None = None
    cursor_loaded = False
    logged_cursor_errs: set[str] = set()
    start = time.monotonic()
    deadline = start + a.max_wait
    next_liveness = (
        start  # checked on the first poll: a dead watcher is reported at arm time
    )
    while True:
        if not cursor_loaded:
            try:
                cursor = load_cursor(cursor_path)
            except OSError as exc:
                err_name = type(exc).__name__
                if err_name not in logged_cursor_errs:
                    print(
                        f"[buswake] cursor-unreadable:{err_name}",
                        file=sys.stderr,
                    )
                    logged_cursor_errs.add(err_name)
            else:
                on_disk = cursor
                cursor_loaded = True
        if cursor_loaded:
            hits, cursor, note = step(log, cursor, pat)
            if note:
                print(f"[buswake] {note}", file=sys.stderr)
            if hits and a.seat and a.ack_filter:
                # only seat-inbox hits are ack-checked. A machine row's acked flag is
                # the whole fleet's, so machine hits go on to the broadcast allowlist untouched.
                split = split_machine_hits(hits)
                if split is not None and split[1]:
                    skip, why = all_already_acked(split[1], a.bus_url)
                    if why:
                        print(f"[buswake] {why}", file=sys.stderr)
                    if skip:
                        hits = split[0]  # consumed: the cursor below moves past them
            if hits and a.seat and a.broadcast_filter:
                quiet, why = all_pull_only_broadcasts(hits, a.bus_url)
                if why:
                    print(f"[buswake] {why}", file=sys.stderr)
                if quiet:
                    hits = []  # pull-only: the waiter never acks; each seat's scan reads it
            if hits:
                for h in hits:
                    print(h)
                sys.stdout.flush()
                if woke is not None:
                    woke.extend(hits)
                saved = cursor is not None and save_cursor(cursor_path, cursor) is True
                if hb is not None:
                    # The Stop hook exempts a wake from its suppressors only if it was durably
                    # consumed AND is not the event it last blocked. A cursor that could not be
                    # saved means the next arm replays these same lines, and a replay is not a new wake.
                    hb.rec["wake_event"] = hashlib.sha256(
                        "\n".join(hits).encode("utf-8")
                    ).hexdigest()
                    hb.rec["wake_consumed"] = saved
                if not saved:  # still delivered above: storage trouble never drops a wake
                    print(
                        f"[buswake] {WAKE_NOT_DURABLE_MARKER} (cursor not saved); "
                        "the next arm may replay it",
                        file=sys.stderr,
                    )
                return EXIT_WOKE
            if (
                cursor is not None and cursor != on_disk
                and save_cursor(cursor_path, cursor) is True
            ):
                on_disk = cursor
        if a.owner_pid is not None and not _pid_alive(a.owner_pid):
            return EXIT_OWNER_GONE
        if lock and time.monotonic() >= next_liveness:
            live, detail = watcher_live(lock, a.seat)
            if not live:
                time.sleep(a.liveness_grace)  # ride out a takeover rewriting the lock
                live, detail = watcher_live(lock, a.seat)
            if not live:
                print(
                    f"FAILED: no live tethered watcher for {a.seat} ({detail}) -- the seat is deaf; "
                    "read_inbox now and re-arm"
                )
                sys.stdout.flush()
                return EXIT_WATCHER_DEAD
            next_liveness = time.monotonic() + a.liveness_every
        if hb is not None:
            hb.beat()
        if time.monotonic() >= deadline:
            print(
                f"[buswake] max-wait {a.max_wait:g}s elapsed with no wake line",
                file=sys.stderr,
            )
            return EXIT_MAX_WAIT
        time.sleep(max(0.0, min(a.interval, deadline - time.monotonic())))




def run_managed(root, opts, launch):
    """Managed waiter entry point after the unified CLI has selected its mode."""
    from contextlib import AbstractContextManager, nullcontext

    from . import _private_io as managed_io
    from . import _tether, _wake_log, _watch, _watch_worker
    from ._errors import Exit, ManagedError
    from ._managed_http import ManagedClient, _AbortController, check_abort
    from ._wire import PerfDeadline

    seat = opts["seat"]
    _watch.check_seat(seat, anchor=True)
    deadline = PerfDeadline(launch + opts.get("timeout", 3600))
    abort = _AbortController()
    owner_context: AbstractContextManager[object] = nullcontext()
    waiter = None
    if "owner_pid" in opts:
        owner = _tether.resolve_explicit_owner(opts["owner_pid"], opts["owner_start"])
        owner_context = _watch_worker.owner_monitor(owner.pid, owner.birth, abort)
    try:
        with owner_context, ManagedClient(
            root, seat, opts.get("role", "poller"), required={"read_inbox_status"},
            verify_registry_snapshot=True, abort_controller=abort,
        ) as client:
            _watch_worker.admission(client, deadline.sub(5))
            check_abort(abort)
            credentials = client.credentials
            waiter = _wake_log.ManagedWaiter(
                root, credentials.epoch, seat, credentials.machine, client, abort, deadline,
                opts.get("poll_ms", 250) / 1000,
            )
            waiter.run()
            return 0
    except _wake_log.OutputFailure as exc:
        _watch._raw("stderr", (exc.code + "\n").encode(), max(deadline.end, time.perf_counter() + 0.01),
                    cap=0.05)
        if exc.helper_alive:
            os._exit(1)
        return 1
    except (ManagedError, OSError, TimeoutError) as exc:
        code = getattr(exc, "code", "wait_timeout" if isinstance(exc, TimeoutError) else "operation_failed")
        payload = dict(v=1, ok=False, error=code, changed=bool(waiter and waiter.changed))
        end = max(deadline.end, time.perf_counter() + 0.05)
        if not opts.get("json") or not _watch._raw(
            "stdout", managed_io.canonical(payload), end, cap=0.05,
        ).ok:
            _watch._raw("stderr", managed_io.canonical(payload) if opts.get("json")
                        else (code + "\n").encode(), end, cap=0.05)
        return int(getattr(exc, "exit_code", Exit.OPERATION))


if __name__ == "__main__":
    sys.exit(main())
