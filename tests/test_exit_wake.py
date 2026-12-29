# SPDX-License-Identifier: Apache-2.0
"""Standalone tests for exit_wake zero-idle-turn daemon and broadcast allowlist parity."""

from __future__ import annotations

import argparse
import http.server
import json
import os
import re
import socket
import sys
import threading
import time

import pytest

from agent_bus_mcp import exit_wake as ew
from agent_bus_mcp import server as srv


def test_cursor_load_save_and_step_at_least_once(tmp_path):
    log = tmp_path / "watch.log"
    cursor_file = tmp_path / "watch.cursor.json"
    log.write_text("line1\n", encoding="utf-8")

    # First arm with no cursor starts at EOF
    st = log.stat()
    cur = ew.Cursor(ino=st.st_ino, offset=st.st_size)
    ew.save_cursor(str(cursor_file), cur)
    loaded = ew.load_cursor(str(cursor_file))
    assert loaded == cur

    # Append matching line + incomplete trailing line (must NOT consume partial line)
    with log.open("a", encoding="utf-8") as fh:
        fh.write('2026-12-09T00:00:00Z worklist: {"agent":"agent-a","message_ids":[42]}\n')
        fh.write("incomplete-line-without-newline")

    pattern = re.compile(r"worklist:")
    matched, new_cur, note = ew.step(str(log), loaded, pattern)
    assert note is None
    assert len(matched) == 1
    assert "42" in matched[0]
    assert new_cur is not None
    assert new_cur.offset < log.stat().st_size  # partial line left unconsumed


def test_single_instance_os_lock(tmp_path):
    lock_path = str(tmp_path / "seat.cursor.lock")
    acquired, fd = ew.acquire_instance_lock(lock_path)
    assert acquired is True
    assert fd is not None
    try:
        second_acquired, second_fd = ew.acquire_instance_lock(lock_path)
        assert second_acquired is False
        assert second_fd is None
    finally:
        ew.release_instance_lock(fd)

    reacquired, fd2 = ew.acquire_instance_lock(lock_path)
    assert reacquired is True
    assert fd2 is not None
    ew.release_instance_lock(fd2)


@pytest.mark.parametrize(
    "prior",
    [
        f"{(1 << 128) - 1}:{'ab' * ew.HEAD_BYTES}",
        f"{(1 << 128) - 1}:",
        f"300036569060046962677514247:{'cd' * ew.HEAD_BYTES}",
    ],
    ids=["max-uint128-full-head", "max-uint128-empty-head", "27-digit-refs-full-head"],
)
def test_sentinel_prior_round_trips_128_bit_refs_ino(tmp_path, prior):
    cursor_file = tmp_path / "refs.cursor.json"
    saved = ew.Cursor(0, 0, prior=prior)
    assert ew.save_cursor(str(cursor_file), saved) is True
    assert ew.load_cursor(str(cursor_file)) == saved


@pytest.mark.parametrize(
    "bad_prior",
    [
        f"{'9' * 40}:ab",
        f"{'9' * 40}:",
        f"{(1 << 128) - 1}:zz",
        f"{(1 << 128) - 1}:AB",
        f"{(1 << 128) - 1}:abc",
        f"1:{'ab' * (ew.HEAD_BYTES + 1)}",
        ":ab",
        "1:ab\n",
        "12345",
    ],
    ids=[
        "40-digit-ino-short-head",
        "40-digit-ino-empty-head",
        "non-hex-head",
        "uppercase-hex-head",
        "odd-hex-head",
        "oversized-head-short-ino",
        "empty-ino",
        "trailing-newline",
        "missing-colon",
    ],
)
def test_sentinel_prior_rejects_oversized_or_malformed_values(tmp_path, bad_prior):
    cursor_file = tmp_path / "bad_prior.cursor.json"
    cursor_file.write_text(
        json.dumps({"ino": 0, "offset": 0, "prior": bad_prior}),
        encoding="utf-8",
    )
    assert ew.load_cursor(str(cursor_file)) is None


def test_broadcast_allowlist_parity_between_server_and_exit_wake():
    """Server and exit_wake broadcast wake allowlists must stay identical."""
    assert srv.BROADCAST_WAKE_THREADS == ew.WAKE_THREADS
    assert srv.BROADCAST_WAKE_MAX_AGE_S == ew.BROADCAST_WAKE_MAX_AGE_S

    now = time.time()
    cases = [
        ("fleet-hazards", "routine note", True),
        ("migration-lock", "schema lock", True),
        ("fleet-infra", "runner alert", True),
        ("general", "STOP all merges", True),
        ("general", "[agent-a] HALT rollout", True),
        ("general", "OPERATOR decision needed", True),
        ("general", "STOPGAP workaround", False),
        ("general", "routine status update", False),
        ("fleet-hazard", "typo thread", False),
    ]
    for thread, subject, expected in cases:
        ew_hit = ew.broadcast_wakes({"thread": thread, "subject": subject})
        srv_hit = srv._broadcast_row_wakes(now - 10.0, thread, subject, now)
        assert ew_hit is expected, f"exit_wake mismatch on ({thread!r}, {subject!r})"
        assert srv_hit is expected, f"server mismatch on ({thread!r}, {subject!r})"


def _liveness_supported() -> bool:
    return ew._proc_ctime(os.getpid()) is not None


@pytest.mark.skipif(
    not _liveness_supported(), reason="exit_wake cannot check process liveness here (no /proc)"
)
def test_heartbeat_status_never_and_armed(tmp_path):
    bus_dir = str(tmp_path)
    row = ew.wake_row(bus_dir, "agent-a")
    assert row["state"] == "NEVER"

    hb_path = ew.heartbeat_path(bus_dir, "agent-a")
    hb = ew.Heartbeat(hb_path, "agent-a", every=30.0)
    hb.beat()
    try:
        armed_row = ew.wake_row(bus_dir, "agent-a")
        assert armed_row["state"] == "ARMED"
        assert str(os.getpid()) in armed_row["detail"]
    finally:
        hb.exit(0)

    disarmed_row = ew.wake_row(bus_dir, "agent-a")
    assert disarmed_row["state"] == "DISARMED"
    assert "rc=0" in disarmed_row["detail"]


# ---------------------------------------------------------------- review hardening


def _broadcast_line(ids, judged_clock):
    row = {
        "inbox": ew.MACHINE_INBOX,
        "delivery": "broadcast",
        "message_ids": ids,
        "judged_clock": judged_clock,
    }
    return f"2026-12-11T00:00:00Z [pid 1] worklist: {json.dumps(row)}"


@pytest.mark.parametrize("line", ["no worklist", "worklist: {", "worklist: []"])
def test_invalid_worklist_record_has_no_ids_or_trusted_clock(line):
    assert ew.worklist_ids(line) is None
    assert ew.broadcast_ids(line) is None
    assert ew.broadcast_judged_clock(line) is ew._BAD_JUDGED_CLOCK


def test_broadcast_id_1_gets_a_header_lookup(monkeypatch):
    """The first row of a new bus is id 1; its header lookup is since_id 0."""
    now = 1_000_000.0
    asked = []

    def headers(ids, bus_url, timeout):
        asked.append(list(ids))
        return {
            "ok": True,
            "agent": ew.MACHINE_INBOX,
            "messages": [
                {
                    "id": 1,
                    "to_agent": ew.MACHINE_INBOX,
                    "ts": now - 10.0,
                    "thread": "general",
                    "subject": "routine status",
                }
            ],
        }

    monkeypatch.setattr(ew, "broadcast_headers", headers)
    quiet, note = ew.all_pull_only_broadcasts([_broadcast_line([1], now)], "http://127.0.0.1:1/mcp")
    assert asked == [[1]]
    assert quiet is True
    assert "[1]" in note


def test_broadcast_header_lookup_for_id_1_asks_since_id_0(monkeypatch):
    calls = []
    monkeypatch.setattr(ew, "_bus_tool", lambda name, args, url, t: calls.append((name, args)))
    ew.broadcast_headers([1], "http://127.0.0.1:1/mcp", 1.0)
    assert calls == [
        ("read_broadcast_headers", {"agent": ew.MACHINE_INBOX, "since_id": 0, "limit": 1})
    ]


def test_broadcast_span_cap_still_wakes_without_a_lookup(monkeypatch):
    asked = []
    monkeypatch.setattr(ew, "broadcast_headers", lambda ids, u, t: asked.append(ids))
    line = _broadcast_line([1, ew._HEADERS_SPAN_MAX + 1], 1_000_000.0)
    assert ew.all_pull_only_broadcasts([line], "http://127.0.0.1:1/mcp") == (False, "")
    assert asked == []


class _Reply:
    def __init__(self, body: str, content_type: str) -> None:
        self._body = body.encode("utf-8")
        self.headers = {"Content-Type": content_type}

    def read(self, n: int = -1) -> bytes:
        return self._body


@pytest.mark.parametrize("sep", ["\n", "\r\n", "\r"], ids=["LF", "CRLF", "CR"])
def test_sse_events_split_on_every_line_terminator(sep):
    note = '{"jsonrpc":"2.0","method":"notifications/message","params":{}}'
    reply = '{"jsonrpc":"2.0","id":2,"result":{"ok":true}}'
    body = f"event: message{sep}data: {note}{sep}{sep}event: message{sep}data: {reply}{sep}{sep}"
    msg = ew._rpc_reply(_Reply(body, "text/event-stream"), 2)
    assert msg == {"jsonrpc": "2.0", "id": 2, "result": {"ok": True}}


def _write_hb(tmp_path, text: str) -> dict:
    ew_path = ew.heartbeat_path(str(tmp_path), "seat-a")
    with open(ew_path, "w", encoding="utf-8") as f:
        f.write(text)
    return ew.wake_row(str(tmp_path), "seat-a", now=1_700_000_000.0)


_BAD_NUMBERS = ["1e309", "1e300", "Infinity", "-Infinity", "NaN", "1" + "0" * 400, "-5"]


@pytest.mark.parametrize("bad", _BAD_NUMBERS)
def test_heartbeat_bad_exited_at_is_unreadable(tmp_path, bad):
    row = _write_hb(tmp_path, f'{{"seat":"seat-a","state":"exited","rc":0,"exited_at":{bad}}}')
    assert row["state"] == "UNREADABLE"


def _armed(**numbers: str) -> str:
    pid = os.getpid()
    fields = {
        "seat": '"seat-a"',
        "state": '"armed"',
        "pid": str(pid),
        "pid_ctime": json.dumps(ew._proc_ctime(pid)),
        "armed_at": "1699999990.0",
        "beat_at": "1699999995.0",
        "heartbeat_every": "30.0",
    }
    fields.update(numbers)
    return "{" + ",".join(f'"{k}":{v}' for k, v in fields.items()) + "}"


@pytest.mark.parametrize("bad", _BAD_NUMBERS)
def test_heartbeat_bad_beat_at_is_unreadable(tmp_path, bad):
    assert _write_hb(tmp_path, _armed(beat_at=bad))["state"] == "UNREADABLE"


@pytest.mark.skipif(
    not _liveness_supported(), reason="exit_wake cannot check process liveness here (no /proc)"
)
@pytest.mark.parametrize("bad", _BAD_NUMBERS)
def test_heartbeat_bad_heartbeat_every_is_unreadable(tmp_path, bad):
    assert _write_hb(tmp_path, _armed(heartbeat_every=bad))["state"] == "UNREADABLE"


@pytest.mark.skipif(
    not _liveness_supported(), reason="exit_wake cannot check process liveness here (no /proc)"
)
def test_heartbeat_good_numbers_still_read(tmp_path):
    """Controls: the same records with sane numbers read as before."""
    assert _write_hb(tmp_path, _armed())["state"] == "ARMED"
    row = _write_hb(tmp_path, '{"seat":"seat-a","state":"exited","rc":0,"exited_at":1699999000}')
    assert row["state"] == "DISARMED"
    # The last instant every platform's gmtime renders (the Windows CRT limit).
    row = _write_hb(tmp_path, '{"seat":"seat-a","state":"exited","rc":0,"exited_at":32535215999}')
    assert row["state"] == "DISARMED"
    assert "3000-12-31T23:59:59Z" in row["detail"]
    # A missing or non-number heartbeat_every still falls back to the default interval.
    assert _write_hb(tmp_path, _armed(heartbeat_every='"x"'))["state"] == "ARMED"


def _fake_snaps(monkeypatch, sequence):
    calls = []
    it = iter(sequence)

    def snap(path):
        calls.append(path)
        return next(it)

    monkeypatch.setattr(ew, "_snap", snap)
    return calls


_PAT = re.compile("WAKE")


def test_rotation_race_same_generation_is_drained_once(monkeypatch):
    """The log rotates between the two snapshots, so both slots show generation B. B is
    drained once from the copy already read, without looking again, and the cursor moves
    to B's end; the next poll drains the new log (the multi-poll tests below)."""
    b = ew._Snap(222, b"WAKE line-from-B\n")
    calls = _fake_snaps(monkeypatch, [b, b])
    lines, cur, note = ew._step("log", ew.Cursor(111, 5, None), _PAT, None)
    assert lines == ["WAKE line-from-B"]
    assert note == "resync:double-rotation:cursor-tail-lost"
    assert cur == b.cursor(len(b.data))
    assert calls == ["log", "log.1"]


def test_distinct_generations_still_drain_oldest_first(monkeypatch):
    b = ew._Snap(222, b"WAKE line-from-B\n")
    c = ew._Snap(333, b"WAKE line-from-C\n")
    _fake_snaps(monkeypatch, [c, b])
    lines, _, note = ew._step("log", ew.Cursor(111, 5, None), _PAT, None)
    assert lines == ["WAKE line-from-B", "WAKE line-from-C"]
    assert note == "resync:double-rotation:cursor-tail-lost"


class _RotatingLog:
    """The log and its ``.1`` slot as the waiter's snapshots see them, with a writer that
    rotates (``os.replace(log, log + ".1")``, then a fresh log) right after the waiter's
    n-th snapshot of the log slot, for each n in ``rotate_after``."""

    def __init__(self, log, rotated, upcoming, rotate_after) -> None:
        self.slots = {"log": log, "log.1": rotated}
        self.upcoming = list(upcoming)
        self.rotate_after = set(rotate_after)
        self.log_reads = 0

    def snap(self, path):
        seen = self.slots.get(path)
        if path == "log":
            self.log_reads += 1
            if self.log_reads in self.rotate_after:
                self.slots["log.1"] = self.slots["log"]  # overwrites the older generation
                self.slots["log"] = self.upcoming.pop(0)
        return seen


def _gen(ino: int, name: str) -> ew._Snap:
    return ew._Snap(ino, f"WAKE line-from-{name}\n".encode())


def _poll(monkeypatch, fs: _RotatingLog, cursor, polls: int = 4):
    """Run ``polls`` consecutive steps, each resuming from the cursor the last returned."""
    monkeypatch.setattr(ew, "_snap", fs.snap)
    delivered = []
    for _ in range(polls):
        lines, cursor, _ = ew._step("log", cursor, _PAT, None)
        delivered += lines
    return delivered, cursor


def test_repeated_rotation_race_delivers_the_generation_it_read(monkeypatch):
    """The writer rotates right after each of the waiter's first two looks at the log. B is
    read on the first look; by the next poll B has been overwritten in ``.1``. Every
    generation newer than the cursor's must still be delivered, each exactly once."""
    a = ew._Snap(111, b"seen\n")
    b, c, d = _gen(222, "B"), _gen(333, "C"), _gen(444, "D")
    fs = _RotatingLog(log=b, rotated=a, upcoming=[c, d], rotate_after={1, 2})
    delivered, cursor = _poll(monkeypatch, fs, a.cursor(len(a.data)))
    assert delivered == ["WAKE line-from-B", "WAKE line-from-C", "WAKE line-from-D"]
    assert cursor == d.cursor(len(d.data))


def test_single_rotation_race_delivers_each_generation_once(monkeypatch):
    """Control: one rotation between the two snapshots. Nothing is lost or repeated."""
    a = ew._Snap(111, b"seen\n")
    b, c = _gen(222, "B"), _gen(333, "C")
    fs = _RotatingLog(log=b, rotated=a, upcoming=[c], rotate_after={1})
    delivered, cursor = _poll(monkeypatch, fs, a.cursor(len(a.data)))
    assert delivered == ["WAKE line-from-B", "WAKE line-from-C"]
    assert cursor == c.cursor(len(c.data))


class _FakeTime:
    def __init__(self) -> None:
        self.t = 1000.0
        self.sleeps: list[float] = []

    def monotonic(self) -> float:
        return self.t

    def time(self) -> float:
        return self.t

    def sleep(self, s: float) -> None:
        self.sleeps.append(s)
        self.t += s


def _wait_args(**kw) -> argparse.Namespace:
    base = dict(
        seat=None,
        ack_filter=True,
        broadcast_filter=True,
        owner_pid=None,
        max_wait=2.5,
        interval=10.0,
        liveness_grace=3.0,
    )
    base.update(kw)
    return argparse.Namespace(**base)


def test_poll_sleep_is_capped_to_the_remaining_wait(tmp_path, monkeypatch):
    log = tmp_path / "watch.log"
    log.write_text("quiet\n", encoding="utf-8")
    fake = _FakeTime()
    monkeypatch.setattr(ew, "time", fake)
    rc = ew._wait(_wait_args(), str(log), str(tmp_path / "c.json"), None, _PAT)
    assert rc == ew.EXIT_MAX_WAIT
    assert fake.sleeps and max(fake.sleeps) <= 2.5
    assert fake.t <= 1000.0 + 2.5


def test_legacy_lock_liveness_uses_numeric_pid(tmp_path, monkeypatch):
    lock = tmp_path / "watch.lock"
    lock.write_text("42\n", encoding="utf-8")
    monkeypatch.setattr(ew, "_proc_ctime", lambda pid: 123 if pid == 42 else None)
    assert ew.watcher_live(str(lock), "seat-a") == (True, "legacy lock pid 42")
    lock.write_text("43\n", encoding="utf-8")
    assert ew.watcher_live(str(lock), "seat-a") == (False, "legacy lock pid 43")


def test_main_reports_handover_without_claiming_heartbeat(tmp_path, monkeypatch):
    summaries = []
    monkeypatch.setattr(ew, "acquire_instance_lock", lambda path: (False, None))
    monkeypatch.setattr(ew, "_await_handover", lambda args, path: ew.EXIT_HANDOVER)
    monkeypatch.setattr(ew, "print_exit_summary", lambda a, rc, rows: summaries.append((a.seat, rc, rows)))
    assert ew.main(["--seat", "seat-a", "--bus-dir", str(tmp_path)]) == ew.EXIT_HANDOVER
    assert summaries == [("seat-a", ew.EXIT_HANDOVER, [])]
    assert not list(tmp_path.iterdir())


def test_handover_sleep_is_capped_to_the_remaining_wait(tmp_path, monkeypatch):
    lock_path = str(tmp_path / "c.json.lock")
    acquired, fd = ew.acquire_instance_lock(lock_path)
    assert acquired and fd is not None
    try:
        fake = _FakeTime()
        monkeypatch.setattr(ew, "time", fake)
        rc = ew._await_handover(_wait_args(), lock_path)
    finally:
        ew.release_instance_lock(fd)
    assert rc == ew.EXIT_MAX_WAIT
    assert fake.sleeps and max(fake.sleeps) <= 2.5


# -- I12: one absolute deadline over connect, headers and body.


def _drip_server(payload: bytes, gap: float, head: bytes = b""):
    """A raw TCP listener on 127.0.0.1:0 that answers one request: ``head`` in one write, then
    ``payload`` one byte every ``gap`` seconds. Returns ``(port, head_sent)``; the event is
    set once all of ``head`` has been written."""
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    head_sent = threading.Event()

    def serve():
        try:
            conn, _ = srv.accept()
            with conn:
                conn.recv(65536)
                conn.sendall(head)
                head_sent.set()
                for b in payload:
                    conn.sendall(bytes([b]))
                    time.sleep(gap)
        except OSError:
            pass  # the client gave up and closed: that is the point
        finally:
            srv.close()

    threading.Thread(target=serve, daemon=True).start()
    return srv.getsockname()[1], head_sent


def _http_head(body: bytes) -> bytes:
    return (
        f"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {len(body)}\r\n\r\n"
    ).encode("ascii")


def _http_reply(body: bytes) -> bytes:
    return _http_head(body) + body


_RPC_OK = json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"ok": True}}).encode()


def test_slow_body_cannot_outlast_the_deadline():
    # The status line and headers go out in one write; only the body trickles. Dripped from
    # byte 0, the 71-byte header block alone outlasts the 1 s deadline and the body is never
    # read, so this would test the header phase twice.
    body = b" " * 40 + _RPC_OK
    port, head_sent = _drip_server(body, gap=0.1, head=_http_head(body))
    t0 = time.monotonic()
    with pytest.raises(TimeoutError) as err:
        ew._bus_tool("ping", {}, f"http://127.0.0.1:{port}/mcp", 1.0)
    assert time.monotonic() - t0 < 2.5
    assert head_sent.is_set()
    # The deadline expired while reading the BODY: the status line and headers had parsed.
    assert any(entry.name == "_rpc_reply" for entry in err.traceback)


def test_slow_headers_cannot_outlast_the_deadline():
    port, _ = _drip_server(_http_reply(_RPC_OK), gap=0.1)
    t0 = time.monotonic()
    with pytest.raises(TimeoutError) as err:
        ew._bus_tool("ping", {}, f"http://127.0.0.1:{port}/mcp", 1.0)
    assert time.monotonic() - t0 < 2.5
    # The deadline expired before the headers had parsed, so the body was never read.
    assert not any(entry.name == "_rpc_reply" for entry in err.traceback)


class _StalledConnect:
    """A socket whose connect stalls for its whole timeout and then times out, standing in for a
    listener with a full accept queue. Records (address, timeout) per attempt."""

    attempts: list = []

    def __init__(self, family=None, type=None, proto=0, *args, **kwargs) -> None:
        self._timeout = None

    def settimeout(self, value) -> None:
        self._timeout = value

    def setsockopt(self, *args) -> None:
        pass

    def bind(self, *args) -> None:
        pass

    def connect(self, sockaddr) -> None:
        _StalledConnect.attempts.append((sockaddr, self._timeout))
        time.sleep(self._timeout if self._timeout is not None else 5.0)
        raise TimeoutError("timed out")

    def close(self) -> None:
        pass


def test_dual_stack_connect_is_bounded_by_the_deadline_not_per_address(monkeypatch):
    # socket.create_connection gives EVERY resolved address the same timeout, so a localhost
    # that resolves to ::1 and 127.0.0.1 with both listeners stalled took about twice the time
    # left. Each attempt now gets only what remains, and none starts past the deadline.
    deadline = time.monotonic() + 0.5
    opener = ew._local_opener(deadline)  # built before the patch: its socket subclass is real
    _StalledConnect.attempts = []
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **k: [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", 9, 0, 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 9)),
        ],
    )
    monkeypatch.setattr(socket, "socket", _StalledConnect)
    t0 = time.monotonic()
    with pytest.raises(OSError):  # urllib wraps the TimeoutError in URLError, an OSError
        opener.open("http://localhost:9/mcp")
    elapsed = time.monotonic() - t0
    assert elapsed < 0.8, (elapsed, _StalledConnect.attempts)
    assert _StalledConnect.attempts, "no connect was attempted"
    assert all(t is not None and t <= 0.5 for _, t in _StalledConnect.attempts)


class _NoIPv6Socket(_StalledConnect):
    """A host without IPv6: constructing an AF_INET6 socket fails; AF_INET connects at once."""

    def __init__(self, family=None, type=None, proto=0, *args, **kwargs) -> None:
        if family == socket.AF_INET6:
            raise OSError(97, "Address family not supported by protocol")
        super().__init__(family, type, proto)

    def connect(self, sockaddr) -> None:
        _StalledConnect.attempts.append((sockaddr, self._timeout))
        raise ConnectionRefusedError(111, "Connection refused")


def test_unopenable_address_family_falls_through_to_the_next_address(monkeypatch):
    # socket.create_connection builds each socket inside its try, so a host that cannot open
    # an IPv6 socket still reaches 127.0.0.1. connect_by_deadline must do the same.
    deadline = time.monotonic() + 5.0
    opener = ew._local_opener(deadline)  # built before the patch: its socket subclass is real
    _StalledConnect.attempts = []
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda *a, **k: [
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", 9, 0, 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 9)),
        ],
    )
    monkeypatch.setattr(socket, "socket", _NoIPv6Socket)
    with pytest.raises(OSError):  # the IPv4 refusal, wrapped by urllib in URLError
        opener.open("http://localhost:9/mcp")
    # The IPv6 construction failure did not end the loop: the IPv4 address was still tried.
    assert [addr for addr, _ in _StalledConnect.attempts] == [("127.0.0.1", 9)]


def test_slow_bus_takes_the_wake_on_error_path():
    port, _ = _drip_server(_http_reply(b" " * 40 + _RPC_OK), gap=0.1)
    hit = '2026-12-11T00:00:00Z [pid 1] worklist: {"agent":"seat-a","message_ids":[7]}'
    t0 = time.monotonic()
    skip, why = ew.all_already_acked([hit], f"http://127.0.0.1:{port}/mcp")
    assert skip is False
    assert "ack check failed" in why
    assert time.monotonic() - t0 < ew._ACK_CHECK_TIMEOUT_S + 1.5


class _McpHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args) -> None:
        pass

    def do_POST(self) -> None:  # http.server's name
        req = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if "id" not in req:
            self.send_response(202)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        if req["method"] == "initialize":
            result = {"protocolVersion": "2025-06-18", "capabilities": {}}
        else:
            result = {"structuredContent": {"ok": True, "ts": 123.0}, "isError": False}
        body = json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": result}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Mcp-Session-Id", "s1")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def test_prompt_bus_still_answers_within_the_deadline():
    """Control: a server that answers at once still gets through all three POSTs."""
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _McpHandler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        out = ew._bus_tool("ping", {}, f"http://127.0.0.1:{srv.server_port}/mcp", 3.0)
    finally:
        srv.shutdown()
        srv.server_close()
    assert out == {"ok": True, "ts": 123.0}


# -- N1: the waiter and the server agree at the 6 h age cutoff, on the same clock.


@pytest.mark.parametrize(
    ("age", "expected"),
    [(ew.BROADCAST_WAKE_MAX_AGE_S, True), (ew.BROADCAST_WAKE_MAX_AGE_S + 1.0, False)],
    ids=["exactly-6h", "just-past-6h"],
)
def test_broadcast_age_cutoff_parity(age, expected):
    now = 1_000_000.0
    ts = now - age
    for thread, subject in (("fleet-infra", "runner alert"), ("general", "STOP all merges")):
        ew_hit = ew.broadcast_wakes({"ts": ts, "thread": thread, "subject": subject}, now)
        srv_hit = srv._broadcast_row_wakes(ts, thread, subject, now)
        assert ew_hit is expected, (thread, subject)
        assert srv_hit is expected, (thread, subject)


# -- N2: a wake whose print could not be flushed is not consumed.


class _UnflushableStdout:
    def __init__(self) -> None:
        self.written: list[str] = []

    def write(self, s: str) -> int:
        self.written.append(s)
        return len(s)

    def flush(self) -> None:
        raise OSError("stdout closed")


def test_failed_flush_leaves_the_cursor_unchanged(tmp_path, monkeypatch, capsys):
    log = tmp_path / "watch.log"
    cursor_path = tmp_path / "c.json"
    log.write_text("old\n", encoding="utf-8")
    snap = ew._snap(str(log))
    assert ew.save_cursor(str(cursor_path), snap.cursor(len(snap.data)))
    before = cursor_path.read_bytes()
    with log.open("a", encoding="utf-8") as fh:
        fh.write("WAKE now\n")

    monkeypatch.setattr(sys, "stdout", _UnflushableStdout())
    with pytest.raises(OSError, match="stdout closed"):
        ew._wait(_wait_args(), str(log), str(cursor_path), None, _PAT)
    assert cursor_path.read_bytes() == before
    monkeypatch.undo()

    # The re-arm re-emits the same line, then consumes it.
    rc = ew._wait(_wait_args(), str(log), str(cursor_path), None, _PAT)
    assert rc == ew.EXIT_WOKE
    assert capsys.readouterr().out.splitlines() == ["WAKE now"]
    assert cursor_path.read_bytes() != before


def test_agent_flag_aliases_seat(tmp_path, capsys):
    # --agent should resolve --status identically to --seat.
    rc_seat = ew.main(["--status", "--seat", "worker-a", "--bus-dir", str(tmp_path)])
    out_seat = capsys.readouterr().out
    rc_agent = ew.main(["--status", "--agent", "worker-a", "--bus-dir", str(tmp_path)])
    out_agent = capsys.readouterr().out
    assert rc_agent == rc_seat
    assert out_agent == out_seat
    assert "worker-a" in out_agent
    assert "NEVER" in out_agent


@pytest.mark.parametrize("flag", ["--help", "-h"])
def test_help_exits_zero_and_prints_usage(flag, capsys):
    rc = ew.main([flag])
    captured = capsys.readouterr()
    assert rc == 0
    assert "usage:" in captured.out.lower()
    assert "--seat" in captured.out
    assert captured.err == ""


def test_help_cli_subprocess_exits_zero():
    import os
    import subprocess
    from pathlib import Path

    env = dict(os.environ, PYTHONPATH=str(Path(ew.__file__).resolve().parents[1]))
    proc = subprocess.run(
        [sys.executable, "-m", "agent_bus_mcp.exit_wake", "--help"],
        capture_output=True,
        text=True,
        env=env,
        timeout=30,
    )
    assert proc.returncode == 0, proc.stderr
    assert "usage:" in proc.stdout.lower()


@pytest.mark.parametrize(
    "argv",
    [
        ["--not-a-real-flag"],
        ["--max-wait", "not-a-number"],
        ["--log", "a.log", "--cursor", "a.json", "--pattern", "["],
        [],
    ],
    ids=["unknown-flag", "bad-float", "bad-regex", "missing-required"],
)
def test_usage_errors_still_return_exit_usage(argv, capsys):
    rc = ew.main(argv)
    capsys.readouterr()
    assert rc == ew.EXIT_USAGE


def test_proc_ctime_linux_handles_non_utf8_comm_and_malformed_stat(tmp_path, monkeypatch):
    from pathlib import Path as RealPath

    stat_file = tmp_path / "stat"
    tail_18 = b" ".join(str(i).encode() for i in range(1, 19))

    monkeypatch.setattr(ew.sys, "platform", "linux")
    monkeypatch.setattr(
        ew,
        "Path",
        lambda p: stat_file if p == "/proc/1234/stat" else RealPath(p),
    )

    # Non-UTF-8 byte in comm of a live process must parse starttime instead of crashing.
    stat_file.write_bytes(b"1234 (worker-\xff) S " + tail_18 + b" 424242 0\n")
    assert ew._proc_ctime(1234) == 424242
    assert ew._pid_alive(1234) is True

    # Parentheses + invalid UTF-8 inside comm still find the final ')'.
    stat_file.write_bytes(b"1234 (worker-\xff (sub)) S " + tail_18 + b" 987654 0\n")
    assert ew._proc_ctime(1234) == 987654

    # Zombie with invalid UTF-8 comm returns None.
    stat_file.write_bytes(b"1234 (worker-\xff) Z " + tail_18 + b" 424242 0\n")
    assert ew._proc_ctime(1234) is None

    # Malformed stat missing ')' returns None (must not slice from index 1).
    stat_file.write_bytes(b"1234 S " + tail_18 + b" 424242 0\n")
    assert ew._proc_ctime(1234) is None

    # Truncated field list returns None.
    stat_file.write_bytes(b"1234 (worker-\xff) S 1 2 3\n")
    assert ew._proc_ctime(1234) is None


def test_load_cursor_propagates_non_missing_oserror(tmp_path, monkeypatch):
    import builtins

    missing = tmp_path / "missing.cursor.json"
    assert ew.load_cursor(str(missing)) is None

    bad_json = tmp_path / "bad.cursor.json"
    bad_json.write_text("{not json", encoding="utf-8")
    assert ew.load_cursor(str(bad_json)) is None

    bad_utf8 = tmp_path / "bad_utf8.cursor.json"
    bad_utf8.write_bytes(b"\xff\xfe")
    assert ew.load_cursor(str(bad_utf8)) is None

    locked = tmp_path / "locked.cursor.json"
    locked.write_text('{"ino": 1, "offset": 0}', encoding="utf-8")
    real_open = builtins.open

    def _raise_perm(path, *args, **kwargs):
        if os.path.abspath(str(path)) == os.path.abspath(str(locked)):
            raise PermissionError(13, "sharing violation")
        return real_open(path, *args, **kwargs)

    monkeypatch.setattr(builtins, "open", _raise_perm)
    monkeypatch.setattr(ew, "open_shared", _raise_perm)
    with pytest.raises(PermissionError):
        ew.load_cursor(str(locked))

    # A FileNotFoundError raised during read() after open_shared() succeeds must
    # propagate as OSError rather than masquerading as a missing cursor file.
    class _FailingReadHandle:
        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            return False

        def read(self):
            raise FileNotFoundError(2, "read failed after open")

    monkeypatch.setattr(ew, "open_shared", lambda _p: _FailingReadHandle())
    with pytest.raises(FileNotFoundError):
        ew.load_cursor(str(locked))


def test_wait_retries_transient_cursor_read_error_and_delivers_pending_wake(
    tmp_path, monkeypatch, capsys
):
    import builtins

    log = tmp_path / "watch.log"
    cursor_file = tmp_path / "watch.cursor.json"
    log.write_text("line1\n", encoding="utf-8")
    snap = ew._snap(str(log))
    assert snap is not None
    saved = snap.cursor(len(snap.data))
    assert ew.save_cursor(str(cursor_file), saved) is True

    with log.open("a", encoding="utf-8") as fh:
        fh.write('2026-12-15T00:00:00Z [pid 1] worklist: {"agent":"agent-a","message_ids":[42]}\n')

    real_open = builtins.open
    real_open_shared = ew.open_shared
    attempts = {"cursor": 0}

    def _flaky_open(path, *args, **kwargs):
        if os.path.abspath(str(path)) == os.path.abspath(str(cursor_file)):
            attempts["cursor"] += 1
            if attempts["cursor"] == 1:
                raise PermissionError(13, "transient sharing violation")
        return real_open(path, *args, **kwargs)

    def _flaky_open_shared(path):
        if os.path.abspath(path) == os.path.abspath(str(cursor_file)):
            attempts["cursor"] += 1
            if attempts["cursor"] == 1:
                raise PermissionError(13, "transient sharing violation")
        return real_open_shared(path)

    monkeypatch.setattr(builtins, "open", _flaky_open)
    monkeypatch.setattr(ew, "open_shared", _flaky_open_shared)
    rc = ew.main(
        [
            "--log",
            str(log),
            "--cursor",
            str(cursor_file),
            "--interval",
            "0.01",
            "--max-wait",
            "0.2",
        ]
    )
    out, err = capsys.readouterr()
    assert rc == ew.EXIT_WOKE
    assert "42" in out
    assert "cursor-unreadable:PermissionError" in err
    assert "resync:first-run" not in err
    assert attempts["cursor"] >= 2


def test_wait_persistent_cursor_read_error_never_overwrites_persisted_cursor(
    tmp_path, monkeypatch, capsys
):
    import builtins

    log = tmp_path / "watch.log"
    cursor_file = tmp_path / "watch.cursor.json"
    log.write_text("line1\n", encoding="utf-8")
    snap = ew._snap(str(log))
    assert snap is not None
    saved = snap.cursor(len(snap.data))
    assert ew.save_cursor(str(cursor_file), saved) is True
    original_bytes = cursor_file.read_bytes()

    with log.open("a", encoding="utf-8") as fh:
        fh.write('2026-12-15T00:00:00Z [pid 1] worklist: {"agent":"agent-a","message_ids":[42]}\n')

    real_open = builtins.open
    real_open_shared = ew.open_shared
    attempts = {"cursor": 0}
    now = [0.0]

    def _next_err():
        attempts["cursor"] += 1
        if attempts["cursor"] % 2 == 1:
            return PermissionError(13, "persistent lock")
        return OSError(5, "transient io error")

    def _always_locked_open(path, *args, **kwargs):
        if os.path.abspath(str(path)) == os.path.abspath(str(cursor_file)):
            raise _next_err()
        return real_open(path, *args, **kwargs)

    def _always_locked_shared(path):
        if os.path.abspath(path) == os.path.abspath(str(cursor_file)):
            raise _next_err()
        return real_open_shared(path)

    monkeypatch.setattr(ew.time, "monotonic", lambda: now[0])
    monkeypatch.setattr(ew.time, "sleep", lambda dt: now.__setitem__(0, now[0] + max(0.0, dt)))
    monkeypatch.setattr(builtins, "open", _always_locked_open)
    monkeypatch.setattr(ew, "open_shared", _always_locked_shared)
    rc = ew.main(
        [
            "--log",
            str(log),
            "--cursor",
            str(cursor_file),
            "--interval",
            "1.0",
            "--max-wait",
            "5.0",
        ]
    )
    out, err = capsys.readouterr()
    assert rc == ew.EXIT_MAX_WAIT
    assert out == ""
    assert attempts["cursor"] >= 5
    # Each cursor-unreadable error type is emitted at most once per wait, even when alternating.
    assert err.count("cursor-unreadable:PermissionError") == 1
    assert err.count("cursor-unreadable:OSError") == 1
    assert "resync:first-run" not in err
    # Persisted cursor on disk must remain intact (never overwritten with EOF).
    monkeypatch.setattr(builtins, "open", real_open)
    monkeypatch.setattr(ew, "open_shared", real_open_shared)
    assert cursor_file.read_bytes() == original_bytes
    assert ew.load_cursor(str(cursor_file)) == saved


def test_exit_wake_has_no_internal_fleet_jargon():
    from pathlib import Path

    src = Path(ew.__file__).read_text(encoding="utf-8")
    for forbidden in (
        "ruling orchestrator",
        "tethered-1",
        "agent-legal",
        "Codex P2",
        "(orch)",
        "coordination policy",
    ):
        assert forbidden not in src, f"unexpected internal jargon {forbidden!r} in exit_wake.py"
