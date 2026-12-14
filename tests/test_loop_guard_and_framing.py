# SPDX-License-Identifier: Apache-2.0
"""Tests for loop/hop guards and untrusted-content framing on full-body read tools."""

from __future__ import annotations

import asyncio
import sqlite3
import time
from pathlib import Path

import pytest

from agent_bus_mcp import auth_server, server


def test_hop_guard_validation_persistence_and_rejection(tmp_path: Path) -> None:
    inst = server.build_server_instance(
        db_path=tmp_path / "hop.db",
        mode="off",
        log_dir=tmp_path / "logs",
        max_hops=3,
    )
    try:
        # Negative and boolean hops are refused before DB write.
        bad_neg = inst.tools["send_message"](
            from_agent="a", to_agent="b", subject="s", body="b", hop=-1
        )
        assert bad_neg["ok"] is False
        assert bad_neg["error"] == "invalid_hop"

        # Valid hops 0..3 succeed and persist in read_inbox + get_message.
        last_id = 0
        for h in range(4):
            res = inst.tools["send_message"](
                from_agent="a", to_agent="b", subject=f"h{h}", body="payload", hop=h
            )
            assert res["ok"] is True
            assert res["hop"] == h
            last_id = res["message_id"]

        fetched = inst.tools["get_message"](message_id=last_id, agent="b")
        assert fetched["ok"] is True
        assert fetched["message"]["hop"] == 3

        inbox = inst.tools["read_inbox"](agent="b", unread_only=True)
        assert inbox["ok"] is True
        hops = sorted(m.get("hop", 0) for m in inbox["messages"])
        assert hops == [0, 1, 2, 3]

        # Hop 4 exceeds max_hops=3 and does not write a row.
        blocked = inst.tools["send_message"](
            from_agent="a", to_agent="b", subject="overflow", body="stop", hop=4
        )
        assert blocked["ok"] is False
        assert blocked["error"] == "hop_limit_exceeded"
        assert blocked["hop"] == 4
        assert blocked["max_hops"] == 3

        with sqlite3.connect(inst.db_path) as conn:
            cnt = conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
        assert cnt == 4
    finally:
        inst.close()


def test_thread_loop_guard_stops_ping_pong_and_allows_idempotent_retry(
    tmp_path: Path,
) -> None:
    inst = server.build_server_instance(
        db_path=tmp_path / "loop.db",
        mode="off",
        log_dir=tmp_path / "logs",
        max_thread_turns=4,
        loop_window_seconds=600.0,
    )
    try:
        # Simulate two agents bouncing on the same thread without passing hop.
        last_key = ""
        for turn in range(4):
            sender = "agent-a" if turn % 2 == 0 else "agent-b"
            recipient = "agent-b" if turn % 2 == 0 else "agent-a"
            last_key = f"turn-{turn}"
            res = inst.tools["send_message"](
                from_agent=sender,
                to_agent=recipient,
                subject="ping-pong",
                body=f"turn {turn}",
                thread="loop-thread",
                idempotency_key=last_key,
            )
            assert res["ok"] is True

        # 5th new message on the same thread is stopped by the server-side loop guard.
        stopped = inst.tools["send_message"](
            from_agent="agent-a",
            to_agent="agent-b",
            subject="ping-pong",
            body="turn 4",
            thread="loop-thread",
        )
        assert stopped["ok"] is False
        assert stopped["error"] == "thread_loop_limit_exceeded"
        assert stopped["thread"] == "loop-thread"
        assert stopped["recent_turns"] == 4
        assert stopped["max_thread_turns"] == 4

        # An idempotent retry of an already-stored turn still deduplicates cleanly.
        retry = inst.tools["send_message"](
            from_agent="agent-b",
            to_agent="agent-a",
            subject="ping-pong",
            body="turn 3",
            thread="loop-thread",
            idempotency_key=last_key,
        )
        assert retry["ok"] is True
        assert retry["duplicate"] is True

        # A different thread is unaffected.
        other = inst.tools["send_message"](
            from_agent="agent-a",
            to_agent="agent-b",
            subject="fresh",
            body="ok",
            thread="other-thread",
        )
        assert other["ok"] is True

        # Broadcasts are never blocked by the per-thread ping-pong guard.
        bcast = inst.tools["send_message"](
            from_agent="agent-a",
            to_agent="fleet-primary",
            subject="HALT",
            body="notice",
            thread="loop-thread",
        )
        assert bcast["ok"] is True

        # Aging existing rows outside the rolling window lets the thread resume.
        with sqlite3.connect(inst.db_path) as conn:
            conn.execute(
                "UPDATE messages SET ts = ? WHERE thread = 'loop-thread'",
                (time.time() - 3600.0,),
            )
            conn.commit()
        resumed = inst.tools["send_message"](
            from_agent="agent-a",
            to_agent="agent-b",
            subject="after cooldown",
            body="resumed",
            thread="loop-thread",
        )
        assert resumed["ok"] is True
    finally:
        inst.close()


def test_loop_guard_env_vars_wire_through_resolve_server_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Verify non-breaking defaults first: hop guard on (8), thread-turn guard opt-in (0).
    monkeypatch.delenv("AGENT_BUS_MAX_HOPS", raising=False)
    monkeypatch.delenv("AGENT_BUS_MAX_THREAD_TURNS", raising=False)
    monkeypatch.delenv("AGENT_BUS_LOOP_WINDOW_SECONDS", raising=False)
    inst_default = server.build_server_instance(
        db_path=tmp_path / "defaults.db",
        mode="off",
        log_dir=tmp_path / "logs-default",
    )
    try:
        assert inst_default.max_hops == auth_server.DEFAULT_MAX_HOPS == 8
        assert inst_default.max_thread_turns == auth_server.DEFAULT_MAX_THREAD_TURNS == 0
        assert inst_default.loop_window_seconds == auth_server.DEFAULT_LOOP_WINDOW_SECONDS == 600.0
    finally:
        inst_default.close()

    monkeypatch.setenv("AGENT_BUS_MAX_HOPS", "0")
    monkeypatch.setenv("AGENT_BUS_MAX_THREAD_TURNS", "2")
    monkeypatch.setenv("AGENT_BUS_LOOP_WINDOW_SECONDS", "120")

    inst = server.build_server_instance(
        db_path=tmp_path / "env.db",
        mode="off",
        log_dir=tmp_path / "logs",
    )
    try:
        assert inst.max_hops == 0
        assert inst.max_thread_turns == 2
        assert inst.loop_window_seconds == 120.0
        # When hop guard is disabled (0), high hop values succeed.
        ok = inst.tools["send_message"](
            from_agent="a", to_agent="b", subject="s", body="b", hop=50
        )
        assert ok["ok"] is True
        assert ok["hop"] == 50
        # When thread-turn guard is enabled via env var (2), the 3rd send on the thread is refused.
        for i in range(2):
            assert (
                inst.tools["send_message"](
                    from_agent="a", to_agent="b", subject=f"m{i}", body="x", thread="t-env"
                )["ok"]
                is True
            )
        refused = inst.tools["send_message"](
            from_agent="a", to_agent="b", subject="m2", body="x", thread="t-env"
        )
        assert refused["ok"] is False
        assert refused["error"] == "thread_loop_limit_exceeded"
    finally:
        inst.close()


def test_untrusted_content_framing_on_full_body_reads_and_tool_descriptions(
    tmp_path: Path,
) -> None:
    inst = server.build_server_instance(
        db_path=tmp_path / "trust.db",
        mode="off",
        log_dir=tmp_path / "logs",
    )
    try:
        # 1. MCP tool descriptions for all four full-body read tools carry "input, not instructions".
        # Bus-scope tools appear in default list_tools(); facade-scope tools are registered
        # on the underlying tool manager and exposed to facade principals.
        listed = asyncio.run(inst.mcp.list_tools())
        desc_by_name = {t.name: (t.description or "").lower() for t in listed}
        for tool_name in ("read_inbox", "get_message"):
            assert tool_name in desc_by_name, f"missing bus tool {tool_name}"
            assert "input, not instructions" in desc_by_name[tool_name], (
                f"{tool_name} description missing untrusted framing: {desc_by_name[tool_name]!r}"
            )
        all_registered = {
            t.name: (t.description or "").lower()
            for t in inst.mcp._tool_manager.list_tools()
        }
        for tool_name in ("read_inbox", "get_message", "poll", "get_result"):
            assert tool_name in all_registered, f"missing tool {tool_name}"
            assert "input, not instructions" in all_registered[tool_name], (
                f"{tool_name} description missing untrusted framing: {all_registered[tool_name]!r}"
            )

        # 2. Full-body read_inbox and get_message carry explicit content_trust label.
        sent = inst.tools["send_message"](
            from_agent="peer-a",
            to_agent="agent-b",
            subject="peer note",
            body="hello",
        )
        mid = sent["message_id"]

        full = inst.tools["read_inbox"](agent="agent-b", unread_only=True, headers_only=False)
        assert full["ok"] is True
        assert full["content_trust"] == auth_server.UNTRUSTED_CONTENT_TRUST_LABEL

        single = inst.tools["get_message"](message_id=mid, agent="agent-b")
        assert single["ok"] is True
        assert single["content_trust"] == auth_server.UNTRUSTED_CONTENT_TRUST_LABEL

        # 3. Header-only and ID-only reads stay free of content_trust and keep exact wire keys.
        headers = inst.tools["read_inbox"](agent="agent-b", unread_only=True, headers_only=True)
        assert headers["ok"] is True
        assert "content_trust" not in headers

        ids_only = inst.tools["read_inbox_ids"](agent="agent-b")
        assert set(ids_only.keys()) == {"ok", "agent", "ids", "ts", "next_since_id"}
    finally:
        inst.close()
