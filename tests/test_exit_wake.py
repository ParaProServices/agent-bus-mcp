# SPDX-License-Identifier: Apache-2.0
"""Standalone tests for exit_wake zero-idle-turn daemon and broadcast allowlist parity."""

from __future__ import annotations

import os
import re
import time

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
