# SPDX-License-Identifier: Apache-2.0
"""Deterministic tests for complete_message already_done and concurrent idempotency races."""

from __future__ import annotations

import sqlite3
import threading
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

from agent_bus_mcp import server


def _make_bus(tmp_path: Path) -> Any:
    return server.build_server_instance(
        db_path=tmp_path / "race.db",
        mode="off",
        log_dir=tmp_path / "logs",
        max_thread_turns=0,
    )


def _race(tool: Callable[..., dict[str, Any]], left: dict, right: dict) -> list[dict]:
    """Start both calls at a barrier and propagate worker exceptions to the test."""
    barrier = threading.Barrier(2)

    def invoke(kwargs: dict) -> dict:
        barrier.wait(timeout=5)
        return tool(**kwargs)

    with ThreadPoolExecutor(max_workers=2) as pool:
        return list(pool.map(invoke, (left, right)))


def test_complete_message_already_done_preserves_original_result(tmp_path: Path) -> None:
    inst = _make_bus(tmp_path)
    try:
        sent = inst.tools["send_message"](
            from_agent="sender-a",
            to_agent="worker-b",
            subject="run task",
            body="body",
            thread="t-done",
        )
        assert sent["ok"] is True
        mid = sent["message_id"]

        first = inst.tools["complete_message"](
            message_id=mid,
            result="first-verified-outcome",
            agent="worker-b",
        )
        assert first["ok"] is True
        assert first["completed"] is True
        assert first.get("already_done") is not True

        second = inst.tools["complete_message"](
            message_id=mid,
            result="second-attempt-must-not-overwrite",
            agent="worker-b",
        )
        assert second["ok"] is True
        assert second["completed"] is False
        assert second["already_done"] is True
        assert second["message_id"] == mid

        with sqlite3.connect(inst.db_path) as conn:
            row = conn.execute(
                "SELECT done, done_by, result FROM messages WHERE id=?", (mid,)
            ).fetchone()
        assert row == (1, "worker-b", "first-verified-outcome")
    finally:
        inst.close()


def test_complete_message_concurrent_double_complete_race_never_overwrites(
    tmp_path: Path,
) -> None:
    inst = _make_bus(tmp_path)
    try:
        trials = 40
        for i in range(trials):
            sent = inst.tools["send_message"](
                from_agent="sender-a",
                to_agent="worker-b",
                subject=f"race-{i}",
                body="work",
                thread="t-race",
            )
            mid = sent["message_id"]
            common = dict(message_id=mid, agent="worker-b")
            results = _race(
                inst.tools["complete_message"],
                dict(common, result=f"winner-0-{i}"),
                dict(common, result=f"winner-1-{i}"),
            )
            r0, r1 = results
            assert r0 is not None and r1 is not None
            assert r0["ok"] is True and r1["ok"] is True

            winners = [idx for idx, r in enumerate((r0, r1)) if r.get("completed") is True]
            already = [idx for idx, r in enumerate((r0, r1)) if r.get("already_done") is True]
            assert len(winners) == 1, f"trial {i}: expected 1 winner, got {results}"
            assert len(already) == 1, f"trial {i}: expected 1 already_done, got {results}"
            assert winners[0] != already[0]

            expected_result = f"winner-{winners[0]}-{i}"
            with sqlite3.connect(inst.db_path) as conn:
                stored = conn.execute(
                    "SELECT result FROM messages WHERE id=?", (mid,)
                ).fetchone()
            assert stored == (expected_result,), (
                f"trial {i}: stored result {stored!r} != winner {expected_result!r}"
            )
    finally:
        inst.close()


def test_send_message_concurrent_idempotency_key_conflict_race(tmp_path: Path) -> None:
    inst = _make_bus(tmp_path)
    try:
        trials = 40
        for i in range(trials):
            key = f"conflict-key-{i}"
            common = dict(
                from_agent="sender-a", to_agent="worker-b", subject=f"idem-{i}", idempotency_key=key
            )
            results = _race(
                inst.tools["send_message"],
                dict(common, body=f"payload-alpha-{i}"),
                dict(common, body=f"payload-beta-{i}"),
            )
            r0, r1 = results
            assert r0 is not None and r1 is not None

            oks = [r for r in (r0, r1) if r.get("ok") is True]
            conflicts = [
                r
                for r in (r0, r1)
                if r.get("ok") is False and r.get("error") == "idempotency_key_conflict"
            ]
            assert len(oks) == 1, f"trial {i}: expected 1 ok, got {results}"
            assert len(conflicts) == 1, f"trial {i}: expected 1 conflict, got {results}"
            assert oks[0]["duplicate"] is False
            assert conflicts[0]["existing_message_id"] == oks[0]["message_id"]

            with sqlite3.connect(inst.db_path) as conn:
                count = conn.execute(
                    "SELECT COUNT(*) FROM messages WHERE from_agent='sender-a' AND idempotency_key=?",
                    (key,),
                ).fetchone()[0]
            assert count == 1
    finally:
        inst.close()


def test_send_message_concurrent_identical_idempotency_key_deduplicates(
    tmp_path: Path,
) -> None:
    inst = _make_bus(tmp_path)
    try:
        trials = 25
        for i in range(trials):
            key = f"dedup-key-{i}"
            request = dict(
                from_agent="sender-a",
                to_agent="worker-b",
                subject=f"same-{i}",
                body="identical-payload",
                idempotency_key=key,
            )
            results = _race(inst.tools["send_message"], request, request)
            r0, r1 = results
            assert r0 is not None and r1 is not None
            assert r0["ok"] is True and r1["ok"] is True
            assert r0["message_id"] == r1["message_id"]
            assert sorted((bool(r0["duplicate"]), bool(r1["duplicate"]))) == [False, True]

            with sqlite3.connect(inst.db_path) as conn:
                count = conn.execute(
                    "SELECT COUNT(*) FROM messages WHERE from_agent='sender-a' AND idempotency_key=?",
                    (key,),
                ).fetchone()[0]
            assert count == 1
    finally:
        inst.close()
