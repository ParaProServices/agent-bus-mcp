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
        assert "recent_turns" not in stopped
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
        for tool_name in ("read_inbox", "get_message", "poll", "read_item_chunk", "get_result"):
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


def test_broadcast_and_channel_traffic_do_not_consume_directed_thread_budget(
    tmp_path: Path,
) -> None:
    inst = server.build_server_instance(
        db_path=tmp_path / "bcast_budget.db",
        mode="off",
        log_dir=tmp_path / "logs",
        max_thread_turns=2,
        loop_window_seconds=600.0,
    )
    try:
        # Send 3 broadcasts + seed 2 channel rows on the same thread from agent-a.
        for i in range(3):
            assert (
                inst.tools["send_message"](
                    from_agent="agent-a",
                    to_agent="fleet-primary",
                    subject=f"bcast {i}",
                    body="notice",
                    thread="shared-t",
                )["ok"]
                is True
            )
        with inst._conn() as c:
            for i in range(2):
                c.execute(
                    "INSERT INTO messages(ts, from_agent, to_agent, subject, body, thread) "
                    "VALUES(?, 'agent-a', 'channel:ops', ?, 'update', 'shared-t')",
                    (time.time(), f"chan {i}"),
                )
            c.commit()
        # Directed sends still have their full budget of 2 turns.
        for i in range(2):
            res = inst.tools["send_message"](
                from_agent="agent-a",
                to_agent="agent-b",
                subject=f"dir {i}",
                body="work",
                thread="shared-t",
            )
            assert res["ok"] is True
        # The 3rd directed send is refused and does not leak recent_turns.
        refused = inst.tools["send_message"](
            from_agent="agent-a",
            to_agent="agent-b",
            subject="dir 2",
            body="over limit",
            thread="shared-t",
        )
        assert refused["ok"] is False
        assert refused["error"] == "thread_loop_limit_exceeded"
        assert "recent_turns" not in refused
    finally:
        inst.close()


def test_concurrent_init_db_migration_to_hop_succeeds(tmp_path: Path) -> None:
    """Two instances upgrading a pre-hop DB at the same time must both succeed."""
    import sqlite3
    import threading

    for trial in range(10):
        trial_dir = tmp_path / f"trial-{trial}"
        trial_dir.mkdir(parents=True, exist_ok=True)
        db_path = trial_dir / "legacy.db"
        conn = sqlite3.connect(str(db_path))
        conn.execute(
            """
            CREATE TABLE messages (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                ts REAL NOT NULL,
                from_agent TEXT NOT NULL,
                to_agent TEXT NOT NULL,
                subject TEXT NOT NULL DEFAULT '',
                body TEXT NOT NULL DEFAULT '',
                thread TEXT,
                acked INTEGER NOT NULL DEFAULT 0,
                acked_ts REAL
            )
            """
        )
        conn.execute(
            "INSERT INTO messages(ts, from_agent, to_agent, subject, body) "
            "VALUES(?, 'a', 'b', 'legacy', 'row')",
            (time.time(),),
        )
        conn.commit()
        conn.close()

        barrier = threading.Barrier(2)
        errors: list[BaseException] = []
        instances: list[auth_server.AuthenticatedBusInstance] = []
        lock = threading.Lock()

        def _open(idx: int) -> None:
            try:
                barrier.wait(timeout=5.0)
                inst = server.build_server_instance(
                    db_path=db_path,
                    mode="off",
                    log_dir=trial_dir / f"logs-{idx}",
                )
                with lock:
                    instances.append(inst)
            except BaseException as exc:  # pragma: no cover
                with lock:
                    errors.append(exc)

        threads = [threading.Thread(target=_open, args=(i,)) for i in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=15.0)
        try:
            assert errors == []
            assert len(instances) == 2
            row = instances[0].tools["get_message"](message_id=1, agent="b")
            assert row["ok"] is True
            assert row["message"]["hop"] == 0
        finally:
            for inst in instances:
                inst.close()


def test_loop_window_zero_non_participant_isolation_and_facade_thread_exemption(
    tmp_path: Path,
) -> None:
    # 1. loop_window_seconds=0 disables the thread-turn guard cleanly.
    inst_zero = server.build_server_instance(
        db_path=tmp_path / "win0.db",
        mode="off",
        log_dir=tmp_path / "logs0",
        max_thread_turns=1,
        loop_window_seconds=0.0,
    )
    try:
        for i in range(3):
            assert (
                inst_zero.tools["send_message"](
                    from_agent="a", to_agent="b", subject=f"m{i}", body="x", thread="t0"
                )["ok"]
                is True
            )
    finally:
        inst_zero.close()

    # 2. Non-participant sender sees zero leakage from another pair's saturated thread,
    #    and facade-task:* threads are exempt from the per-thread loop guard.
    inst = server.build_server_instance(
        db_path=tmp_path / "iso.db",
        mode="off",
        log_dir=tmp_path / "logs1",
        max_thread_turns=2,
        loop_window_seconds=600.0,
    )
    try:
        for i in range(2):
            assert (
                inst.tools["send_message"](
                    from_agent="agent-a",
                    to_agent="agent-b",
                    subject=f"ab-{i}",
                    body="x",
                    thread="private-ab",
                )["ok"]
                is True
            )
        # agent-a is blocked on private-ab, while uninvolved agent-c is NOT blocked.
        blocked_a = inst.tools["send_message"](
            from_agent="agent-a",
            to_agent="agent-b",
            subject="ab-2",
            body="x",
            thread="private-ab",
        )
        assert blocked_a["ok"] is False
        assert blocked_a["error"] == "thread_loop_limit_exceeded"
        assert "recent_turns" not in blocked_a

        allowed_c = inst.tools["send_message"](
            from_agent="agent-c",
            to_agent="agent-d",
            subject="unrelated",
            body="x",
            thread="private-ab",
        )
        assert allowed_c["ok"] is True

        # facade-task:* threads are exempt even beyond max_thread_turns=2 once a task exists.
        with inst._conn() as c:
            c.execute(
                "INSERT INTO messages(ts, from_agent, to_agent, subject, body, thread) VALUES(?,?,?,?,?,?)",
                (time.time(), "ext-client", "worker", "task", "run job", "facade-task:ext-client"),
            )
            c.commit()
        for i in range(4):
            res = inst.tools["send_message"](
                from_agent="worker",
                to_agent="ext-client",
                subject=f"reply-{i}",
                body="done",
                thread="facade-task:ext-client",
            )
            assert res["ok"] is True
    finally:
        inst.close()


def test_budget_aware_content_trust_never_breaks_tight_fit(tmp_path: Path) -> None:
    inst = server.build_server_instance(
        db_path=tmp_path / "tight_fit.db",
        mode="off",
        log_dir=tmp_path / "logs",
        read_byte_budget=1000,
    )
    try:
        # Two 100-char messages serialize to ~995 bytes without content_trust (5 bytes headroom):
        # must still return both messages non-truncated within budget (omitting optional label).
        for i in range(2):
            assert (
                inst.tools["send_message"](
                    from_agent="seat-a",
                    to_agent="seat-fit",
                    subject=f"m{i}",
                    body="a" * 100,
                )["ok"]
                is True
            )
        reply = inst.tools["read_inbox"](
            agent="seat-fit", unread_only=True, headers_only=False
        )
        assert reply["ok"] is True
        assert reply["count"] == 2
        assert not reply.get("truncated")
        assert "content_trust" not in reply
    finally:
        inst.close()


def test_idempotency_checks_hop_and_survives_lowered_max_hops(tmp_path: Path) -> None:
    db_path = tmp_path / "idem_hop.db"
    inst = server.build_server_instance(
        db_path=db_path,
        mode="off",
        log_dir=tmp_path / "logs",
        max_hops=8,
    )
    try:
        first = inst.tools["send_message"](
            from_agent="agent-a",
            to_agent="agent-b",
            subject="step",
            body="payload",
            thread="t-hop",
            idempotency_key="k-hop-1",
            hop=5,
        )
        assert first["ok"] is True
        assert first["hop"] == 5
        mid = first["message_id"]

        # Reusing the same idempotency_key with a different hop is a conflict.
        conflict = inst.tools["send_message"](
            from_agent="agent-a",
            to_agent="agent-b",
            subject="step",
            body="payload",
            thread="t-hop",
            idempotency_key="k-hop-1",
            hop=6,
        )
        assert conflict["ok"] is False
        assert conflict["error"] == "idempotency_key_conflict"
        assert conflict["existing_message_id"] == mid
    finally:
        inst.close()

    # Reopen with a stricter max_hops=3: retrying the already-stored hop=5 message still succeeds.
    inst_strict = server.build_server_instance(
        db_path=db_path,
        mode="off",
        log_dir=tmp_path / "logs",
        max_hops=3,
    )
    try:
        retry = inst_strict.tools["send_message"](
            from_agent="agent-a",
            to_agent="agent-b",
            subject="step",
            body="payload",
            thread="t-hop",
            idempotency_key="k-hop-1",
            hop=5,
        )
        assert retry["ok"] is True
        assert retry["duplicate"] is True
        assert retry["message_id"] == mid
        assert retry["hop"] == 5
    finally:
        inst_strict.close()


def test_read_inbox_drops_optional_content_trust_before_rejecting_fitting_stub(
    tmp_path: Path,
) -> None:
    inst = server.build_server_instance(
        db_path=tmp_path / "tight_stub.db",
        mode="off",
        log_dir=tmp_path / "logs",
        read_byte_budget=1000,
    )
    try:
        long_agent = "a" * 687
        sent = inst.tools["send_message"](
            from_agent="sender",
            to_agent=long_agent,
            subject="s",
            body="x" * 5000,
        )
        assert sent["ok"] is True
        reply = inst.tools["read_inbox"](
            agent=long_agent, unread_only=True, headers_only=False
        )
        assert reply["ok"] is True
        assert reply["count"] == 1
        assert reply["truncated"] is True
        assert "content_trust" not in reply
        assert reply["messages"][0]["id"] == sent["message_id"]
        assert reply["messages"][0]["oversized"] is True
    finally:
        inst.close()


def test_read_inbox_minimal_stub_is_sized_with_real_count_and_omission_values(
    tmp_path: Path,
) -> None:
    """A one-stub reply that fits the budget exactly must not be refused.

    The minimal-stub fallback used to size the envelope with sample values
    (count=10, omitted=10) instead of the real ones (count=1, omitted=9), so a
    reply that serializes to exactly 1000 bytes was refused at budget 1000.
    """
    inbox = "i" * 730
    sizes: dict[int, int] = {}
    for budget in (1003, 1000):
        inst = server.build_server_instance(
            db_path=tmp_path / f"stub_real_{budget}.db",
            mode="off",
            log_dir=tmp_path / f"logs-{budget}",
            read_byte_budget=budget,
        )
        try:
            for _ in range(10):
                assert (
                    inst.tools["send_message"](
                        from_agent="s", to_agent=inbox, subject="s", body="x" * 5000
                    )["ok"]
                    is True
                )
            reply = inst.tools["read_inbox"](
                agent=inbox, unread_only=True, limit=10, headers_only=False
            )
            assert reply["ok"] is True, reply
            assert reply["count"] == 1
            assert reply["omitted"] == 9
            assert [m["id"] for m in reply["messages"]] == [10]
            assert reply["messages"][0]["oversized"] is True
            sizes[budget] = len(auth_server._mcp_json_bytes(reply))
            assert sizes[budget] <= budget
        finally:
            inst.close()
    # The reply at the looser budget is exactly 1000 bytes, so budget 1000 must fit it.
    assert sizes[1003] == 1000
    assert sizes[1000] == 1000


def test_thread_turn_count_matches_send_time_channel_case_sensitivity(
    tmp_path: Path,
) -> None:
    """`Channel:ops` is an ordinary inbox at send time, so it must count as a turn.

    send_message treats only the exact lowercase `channel:` prefix as a channel; the
    turn-count query must not exclude `Channel:ops` via SQLite's case-insensitive LIKE.
    """
    inst = server.build_server_instance(
        db_path=tmp_path / "chan_case.db",
        mode="off",
        log_dir=tmp_path / "logs",
        max_thread_turns=1,
        loop_window_seconds=600.0,
    )
    try:
        first = inst.tools["send_message"](
            from_agent="alice", to_agent="Channel:ops", subject="m0", body="x", thread="x"
        )
        assert first["ok"] is True
        assert first["to"] == "Channel:ops"
        for i in (1, 2):
            again = inst.tools["send_message"](
                from_agent="alice",
                to_agent="Channel:ops",
                subject=f"m{i}",
                body="x",
                thread="x",
            )
            assert again["ok"] is False, again
            assert again["error"] == "thread_loop_limit_exceeded"
        to_bob = inst.tools["send_message"](
            from_agent="alice", to_agent="bob", subject="m3", body="x", thread="x"
        )
        assert to_bob["ok"] is False
        assert to_bob["error"] == "thread_loop_limit_exceeded"
        with sqlite3.connect(inst.db_path) as conn:
            cnt = conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
        assert cnt == 1
    finally:
        inst.close()


def test_refused_hop_writes_no_presence_and_keeps_never_seen_warning(
    tmp_path: Path,
) -> None:
    """A hop_limit_exceeded refusal precedes any write, including sender presence."""
    inst = server.build_server_instance(
        db_path=tmp_path / "hop_presence.db",
        mode="off",
        log_dir=tmp_path / "logs",
        max_hops=8,
    )
    try:
        refused = inst.tools["send_message"](
            from_agent="never", to_agent="peer", subject="s", body="b", hop=9
        )
        assert refused["ok"] is False
        assert refused["error"] == "hop_limit_exceeded"
        # Same refusal with an idempotency key that has no stored row.
        refused_idem = inst.tools["send_message"](
            from_agent="never",
            to_agent="peer",
            subject="s",
            body="b",
            hop=9,
            idempotency_key="k-never-1",
        )
        assert refused_idem["ok"] is False
        assert refused_idem["error"] == "hop_limit_exceeded"
        with sqlite3.connect(inst.db_path) as conn:
            msgs = conn.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
            presence = conn.execute("SELECT COUNT(*) FROM presence").fetchone()[0]
        assert msgs == 0
        assert presence == 0

        reply = inst.tools["send_message"](
            from_agent="peer", to_agent="never", subject="s", body="b"
        )
        assert reply["ok"] is True
        assert reply["recipient_known"] is False
        assert "never been seen" in reply["delivery_warning"]
    finally:
        inst.close()


def test_relay_recipe_on_oversized_stubs_keeps_the_chain_hop(tmp_path: Path) -> None:
    """`incoming.get("hop", 0) + 1` must not restart a chain at hop 1 on a stub."""
    inst = server.build_server_instance(
        db_path=tmp_path / "relay_stub.db",
        mode="off",
        log_dir=tmp_path / "logs",
        max_hops=8,
        read_byte_budget=1000,
    )
    try:
        # Full oversized stub (subject too long for the budget).
        sent = inst.tools["send_message"](
            from_agent="relay-a", to_agent="relay-b", subject="S" * 1200, body="b", hop=8
        )
        assert sent["ok"] is True
        inbox = inst.tools["read_inbox"](agent="relay-b", unread_only=True)
        assert inbox["ok"] is True
        stub = inbox["messages"][0]
        assert stub["oversized"] is True
        assert stub["hop"] == 8
        relayed = inst.tools["send_message"](
            from_agent="relay-b",
            to_agent="relay-c",
            subject="re",
            body="b",
            hop=stub.get("hop", 0) + 1,
        )
        assert relayed["ok"] is False
        assert relayed["error"] == "hop_limit_exceeded"
        assert relayed["hop"] == 9

        # Minimal stub (inbox name too long for the regular stub) also keeps hop.
        long_inbox = "a" * 600
        sent_min = inst.tools["send_message"](
            from_agent="relay-a", to_agent=long_inbox, subject="s", body="x" * 5000, hop=8
        )
        assert sent_min["ok"] is True
        inbox_min = inst.tools["read_inbox"](agent=long_inbox, unread_only=True)
        assert inbox_min["ok"] is True
        stub_min = inbox_min["messages"][0]
        assert stub_min["oversized"] is True
        assert "from_agent" not in stub_min  # the minimal representation
        assert stub_min["hop"] == 8
        assert len(auth_server._mcp_json_bytes(inbox_min)) <= 1000

        # Zero hops stay omitted on stubs, as on full rows.
        sent_zero = inst.tools["send_message"](
            from_agent="relay-a", to_agent="relay-z", subject="S" * 1200, body="b"
        )
        assert sent_zero["ok"] is True
        zero = inst.tools["read_inbox"](agent="relay-z", unread_only=True)
        assert zero["messages"][0]["oversized"] is True
        assert "hop" not in zero["messages"][0]
    finally:
        inst.close()


def test_headers_only_rows_carry_hop_only_when_nonzero(tmp_path: Path) -> None:
    """Pins the documented header-row key set: `hop` appears only for nonzero hops."""
    inst = server.build_server_instance(
        db_path=tmp_path / "hdr_hop.db",
        mode="off",
        log_dir=tmp_path / "logs",
    )
    try:
        for h in (0, 3):
            assert (
                inst.tools["send_message"](
                    from_agent="a", to_agent="b", subject=f"h{h}", body="x", hop=h
                )["ok"]
                is True
            )
        headers = inst.tools["read_inbox"](agent="b", unread_only=True, headers_only=True)
        by_subject = {m["subject"]: m for m in headers["messages"]}
        assert "hop" not in by_subject["h0"]
        assert by_subject["h3"]["hop"] == 3
        assert set(by_subject["h3"]) - set(by_subject["h0"]) == {"hop"}
    finally:
        inst.close()
