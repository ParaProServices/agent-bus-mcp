# SPDX-License-Identifier: Apache-2.0
"""Regression tests for Issue #41: existence-dependent facade security alerts
must not consume IDs from the shared ``messages`` AUTOINCREMENT sequence."""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

import httpx
import pytest

from agent_bus_mcp import auth_client, auth_server


def _private_dir(parent: Path, name: str) -> Path:
    d = parent / name
    d.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        auth_client.protect_windows_path(d, is_dir=True)
    else:
        os.chmod(d, 0o700)
    return d


def _make_registry(tmp_path: Path, records: list[dict[str, Any]]) -> Path:
    reg = _private_dir(tmp_path, "keys") / "auth_keys.json"
    auth_server.write_auth_keys_file(reg, records)
    return reg


async def _rpc_call(
    client: httpx.AsyncClient,
    method: str,
    params: dict[str, Any],
    *,
    token: str | None,
    req_id: int,
) -> httpx.Response:
    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    return await client.post(
        "/mcp",
        headers=headers,
        json={
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
            "params": params,
        },
    )


def _parse_tool_result(resp: httpx.Response) -> dict[str, Any]:
    assert resp.status_code == 200, resp.text
    ctype = resp.headers.get("content-type", "")
    if "text/event-stream" in ctype:
        payload = None
        for line in resp.text.splitlines():
            if line.startswith("data: "):
                payload = json.loads(line[len("data: ") :])
        assert payload is not None, resp.text
    else:
        payload = resp.json()
    result = payload["result"]
    assert not result.get("isError"), payload
    return json.loads(result["content"][0]["text"])


def _alarm_events(log_dir: Path) -> list[dict[str, Any]]:
    p = log_dir / "auth-alarms.jsonl"
    if not p.exists():
        return []
    return [
        json.loads(line)
        for line in p.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def test_facade_existence_probes_do_not_advance_messages_sequence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Probing existing foreign IDs via get_result or ack_items must leave the
    shared ``messages`` AUTOINCREMENT sequence completely untouched while still
    recording internal alerts in ``auth_alerts``, ``auth_audit``, and JSONL."""
    monkeypatch.setenv("AGENT_BUS_BROADCAST_INBOXES", "fleet-primary")
    monkeypatch.setenv("AGENT_BUS_DEFAULT_MACHINE", "fleet-primary")
    # Include duplicates, whitespace padding, channel:*, and ext-* to verify
    # filtering and deduplication in _security_alert_recipients().
    monkeypatch.setenv(
        "AGENT_BUS_SECURITY_ALERT_RECIPIENTS",
        " orchestrator , sec-ops , orchestrator , , channel:partner-updates , ext-probe ",
    )

    floor = time.time() - 5.0
    tok_ext, rec_ext, _ = auth_server.mint_token(
        seat="ext-probe",
        scope="facade",
        allowed_channels=["partner-updates"],
        allowed_recipients=["seat-bridge"],
        allowed_tools=sorted(auth_server.FACADE_SCOPE_TOOLS),
        issued_at=floor,
    )
    tok_bridge, rec_bridge, _ = auth_server.mint_token(
        seat="seat-bridge",
        scope="bus",
        machine="fleet-primary",
        allowed_channels=["partner-updates"],
    )
    reg = _make_registry(tmp_path, [rec_ext, rec_bridge])
    db_path = tmp_path / "bus.db"
    log_dir = _private_dir(tmp_path, "logs")
    inst = auth_server.AuthenticatedBusInstance(
        db_path=db_path,
        auth_keys_path=reg,
        log_dir=log_dir,
        mode="enforce",
        broadcast_inboxes=["fleet-primary"],
        alarm_window_seconds=0.0,
    )

    # Seed an internal private message (foreign to ext-probe).
    with contextlib.closing(sqlite3.connect(str(db_path))) as c:
        with c:
            cur = c.execute(
                "INSERT INTO messages(ts,from_agent,to_agent,subject,body,thread) "
                "VALUES(?,?,?,?,?,?)",
                (
                    time.time(),
                    "seat-other",
                    "seat-bridge",
                    "private",
                    "secret",
                    "internal",
                ),
            )
            foreign_id = int(cur.lastrowid)

    async def _run() -> dict[str, int]:
        ids: dict[str, int] = {}
        async with inst.mcp.session_manager.run():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=inst.asgi_app),
                base_url="http://127.0.0.1:8765",
            ) as client:
                # Baseline publish
                r1 = await _rpc_call(
                    client,
                    "tools/call",
                    {
                        "name": "publish",
                        "arguments": {"channel": "partner-updates", "body": "m1"},
                    },
                    token=tok_ext,
                    req_id=1,
                )
                d1 = _parse_tool_result(r1)
                assert d1["ok"] is True
                ids["pub_1"] = int(d1["message_id"])

                # Probe existing foreign ID via get_result (triggers forbidden_task alarm)
                r_gr_exist = await _rpc_call(
                    client,
                    "tools/call",
                    {"name": "get_result", "arguments": {"task_id": foreign_id}},
                    token=tok_ext,
                    req_id=2,
                )
                assert _parse_tool_result(r_gr_exist) == {
                    "ok": False,
                    "error": "not_found",
                }

                # Next publish must allocate immediately consecutive ID (+1, no gap)
                r2 = await _rpc_call(
                    client,
                    "tools/call",
                    {
                        "name": "publish",
                        "arguments": {"channel": "partner-updates", "body": "m2"},
                    },
                    token=tok_ext,
                    req_id=3,
                )
                d2 = _parse_tool_result(r2)
                assert d2["ok"] is True
                ids["pub_2"] = int(d2["message_id"])

                # Control: probe nonexistent ID via get_result
                r_gr_missing = await _rpc_call(
                    client,
                    "tools/call",
                    {"name": "get_result", "arguments": {"task_id": 999_999}},
                    token=tok_ext,
                    req_id=4,
                )
                assert _parse_tool_result(r_gr_missing) == {
                    "ok": False,
                    "error": "not_found",
                }

                # Next send_task must also allocate immediately consecutive ID (+1)
                r3 = await _rpc_call(
                    client,
                    "tools/call",
                    {
                        "name": "send_task",
                        "arguments": {"to_agent": "seat-bridge", "task": "t1"},
                    },
                    token=tok_ext,
                    req_id=5,
                )
                d3 = _parse_tool_result(r3)
                assert d3["ok"] is True
                ids["task_1"] = int(d3["task_id"])

                # Probe existing foreign ID via ack_items (triggers forbidden_ack_item alarm)
                r_ack_exist = await _rpc_call(
                    client,
                    "tools/call",
                    {"name": "ack_items", "arguments": {"message_ids": [foreign_id]}},
                    token=tok_ext,
                    req_id=6,
                )
                assert _parse_tool_result(r_ack_exist) == {
                    "ok": True,
                    "acked_ids": [],
                    "already_acked_ids": [],
                    "ignored_ids": [foreign_id],
                }

                # Next send_task must allocate immediately consecutive ID (+1, no gap)
                r4 = await _rpc_call(
                    client,
                    "tools/call",
                    {
                        "name": "send_task",
                        "arguments": {"to_agent": "seat-bridge", "task": "t2"},
                    },
                    token=tok_ext,
                    req_id=7,
                )
                d4 = _parse_tool_result(r4)
                assert d4["ok"] is True
                ids["task_2"] = int(d4["task_id"])

                # Mixed ack_items (visible + existing foreign) must also not allocate messages IDs
                r_ack_mixed = await _rpc_call(
                    client,
                    "tools/call",
                    {
                        "name": "ack_items",
                        "arguments": {"message_ids": [ids["pub_1"], foreign_id]},
                    },
                    token=tok_ext,
                    req_id=8,
                )
                assert _parse_tool_result(r_ack_mixed) == {
                    "ok": True,
                    "acked_ids": [ids["pub_1"]],
                    "already_acked_ids": [],
                    "ignored_ids": [foreign_id],
                }

                # Final publish must allocate immediately consecutive ID (+1)
                r5 = await _rpc_call(
                    client,
                    "tools/call",
                    {
                        "name": "publish",
                        "arguments": {"channel": "partner-updates", "body": "m3"},
                    },
                    token=tok_ext,
                    req_id=9,
                )
                d5 = _parse_tool_result(r5)
                assert d5["ok"] is True
                ids["pub_3"] = int(d5["message_id"])
        return ids

    try:
        ids = asyncio.run(_run())
    finally:
        inst.close()

    # Exact consecutive ID allocation proves zero existence oracle on messages sequence.
    assert ids["pub_2"] == ids["pub_1"] + 1
    assert ids["task_1"] == ids["pub_2"] + 1
    assert ids["task_2"] == ids["task_1"] + 1
    assert ids["pub_3"] == ids["task_2"] + 1

    # Verify zero security-alert rows were inserted into messages for these probes,
    # while dedicated auth_alerts received deduplicated structured rows for valid internal recipients only.
    with contextlib.closing(sqlite3.connect(str(db_path))) as c:
        c.row_factory = sqlite3.Row
        msg_alerts = c.execute(
            "SELECT * FROM messages WHERE from_agent = 'agent-bus-security'"
        ).fetchall()
        assert msg_alerts == []

        alerts = [
            dict(r)
            for r in c.execute("SELECT * FROM auth_alerts ORDER BY id ASC").fetchall()
        ]
        audits = [
            dict(r)
            for r in c.execute(
                "SELECT tool, auth_result, target_message_id FROM auth_audit ORDER BY id ASC"
            ).fetchall()
        ]

    # 3 probes (1x forbidden_task + 2x forbidden_ack_item) x 2 unique valid recipients
    assert len(alerts) == 6
    assert [a["recipient"] for a in alerts[:2]] == ["orchestrator", "sec-ops"]
    assert {a["recipient"] for a in alerts} == {"orchestrator", "sec-ops"}
    assert all(a["target_message_id"] == foreign_id for a in alerts)
    assert [a["auth_result"] for a in alerts].count("forbidden_task") == 2
    assert [a["auth_result"] for a in alerts].count("forbidden_ack_item") == 4
    for a in alerts:
        payload = json.loads(a["body"])
        assert payload["auth_result"] == a["auth_result"]
        assert payload["authenticated_principal"] == "facade:ext-probe"
        assert payload["repeat_count"] >= 1
        assert a["acknowledged"] == 0

    assert any(
        r["tool"] == "get_result"
        and r["auth_result"] == "forbidden_task"
        and r["target_message_id"] == foreign_id
        for r in audits
    )
    assert any(
        r["tool"] == "ack_items"
        and r["auth_result"] == "forbidden_ack_item"
        and r["target_message_id"] == foreign_id
        for r in audits
    )

    alarms = _alarm_events(log_dir)
    assert any(e.get("auth_result") == "forbidden_task" for e in alarms)
    assert any(e.get("auth_result") == "forbidden_ack_item" for e in alarms)


def test_auth_alerts_rate_limiting_and_legacy_db_upgrade(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Rate limiting suppresses repeated auth_alerts within the alarm window,
    non-existence alerts still deliver as before, and pre-existing DBs without
    auth_alerts upgrade cleanly."""
    monkeypatch.setenv("AGENT_BUS_BROADCAST_INBOXES", "fleet-primary")
    monkeypatch.setenv("AGENT_BUS_DEFAULT_MACHINE", "fleet-primary")
    monkeypatch.setenv("AGENT_BUS_SECURITY_ALERT_RECIPIENTS", "orchestrator")

    floor = time.time() - 5.0
    tok_ext, rec_ext, _ = auth_server.mint_token(
        seat="ext-rl",
        scope="facade",
        allowed_channels=["partner-updates"],
        allowed_recipients=["seat-bridge"],
        allowed_tools=sorted(auth_server.FACADE_SCOPE_TOOLS),
        issued_at=floor,
    )
    reg = _make_registry(tmp_path, [rec_ext])
    db_path = tmp_path / "bus.db"

    # Simulate a pre-Issue-41 DB by creating an instance, dropping auth_alerts, and re-opening.
    inst0 = auth_server.AuthenticatedBusInstance(
        db_path=db_path,
        auth_keys_path=reg,
        log_dir=_private_dir(tmp_path, "logs0"),
        mode="enforce",
        broadcast_inboxes=["fleet-primary"],
    )
    inst0.close()
    with contextlib.closing(sqlite3.connect(str(db_path))) as c:
        with c:
            c.execute("DROP TABLE IF EXISTS auth_alerts")
            cur = c.execute(
                "INSERT INTO messages(ts,from_agent,to_agent,subject,body,thread) "
                "VALUES(?,?,?,?,?,?)",
                (time.time(), "seat-a", "seat-b", "priv", "secret", "internal"),
            )
            foreign_id = int(cur.lastrowid)

    inst = auth_server.AuthenticatedBusInstance(
        db_path=db_path,
        auth_keys_path=reg,
        log_dir=_private_dir(tmp_path, "logs1"),
        mode="enforce",
        broadcast_inboxes=["fleet-primary"],
        alarm_window_seconds=60.0,
    )

    async def _run() -> None:
        async with inst.mcp.session_manager.run():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=inst.asgi_app),
                base_url="http://127.0.0.1:8765",
            ) as client:
                # 3 probes within 60s window -> only 1 auth_alerts row emitted.
                for req_id in (1, 2, 3):
                    r = await _rpc_call(
                        client,
                        "tools/call",
                        {"name": "get_result", "arguments": {"task_id": foreign_id}},
                        token=tok_ext,
                        req_id=req_id,
                    )
                    assert _parse_tool_result(r) == {"ok": False, "error": "not_found"}

                # Non-existence alert (forbidden_channel) still notifies orchestrator in messages.
                r_fc = await _rpc_call(
                    client,
                    "tools/call",
                    {
                        "name": "publish",
                        "arguments": {"channel": "not-granted", "body": "hi"},
                    },
                    token=tok_ext,
                    req_id=4,
                )
                assert _parse_tool_result(r_fc) == {
                    "ok": False,
                    "error": "forbidden_channel",
                }

    try:
        asyncio.run(_run())
    finally:
        inst.close()

    # Re-open the upgraded DB a second time to verify idempotent re-initialization
    # preserves existing messages, persisted auth_alerts, and both indexes.
    inst2 = auth_server.AuthenticatedBusInstance(
        db_path=db_path,
        auth_keys_path=reg,
        log_dir=_private_dir(tmp_path, "logs2"),
        mode="enforce",
        broadcast_inboxes=["fleet-primary"],
        alarm_window_seconds=60.0,
    )
    inst2.close()

    with contextlib.closing(sqlite3.connect(str(db_path))) as c:
        c.row_factory = sqlite3.Row
        alerts = [dict(r) for r in c.execute("SELECT * FROM auth_alerts").fetchall()]
        msg_alerts = [
            dict(r)
            for r in c.execute(
                "SELECT to_agent, subject FROM messages WHERE from_agent='agent-bus-security'"
            ).fetchall()
        ]
        orig_msg = c.execute(
            "SELECT subject FROM messages WHERE id=?", (foreign_id,)
        ).fetchone()
        idx_names = {
            r["name"] for r in c.execute("PRAGMA index_list(auth_alerts)").fetchall()
        }

    assert orig_msg is not None and orig_msg["subject"] == "priv"
    assert {"idx_auth_alerts_recip_ack", "idx_auth_alerts_ts"} <= idx_names
    assert len(alerts) == 1
    assert alerts[0]["auth_result"] == "forbidden_task"
    assert alerts[0]["recipient"] == "orchestrator"
    assert alerts[0]["repeat_count"] == 1
    assert len(msg_alerts) == 1
    assert msg_alerts[0]["to_agent"] == "orchestrator"
    assert msg_alerts[0]["subject"] == "[security-alert] forbidden_channel"


def test_ack_items_survives_auth_alerts_write_failure_without_id_leak(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """If writing to auth_alerts fails after ack_items commits, delivery is
    genuinely attempted (diagnostic logged to stderr), the committed receipt
    and audit row survive, zero partial auth_alerts rows persist, and messages
    ID allocation remains consecutive."""
    monkeypatch.setenv("AGENT_BUS_BROADCAST_INBOXES", "fleet-primary")
    monkeypatch.setenv("AGENT_BUS_DEFAULT_MACHINE", "fleet-primary")
    monkeypatch.setenv("AGENT_BUS_SECURITY_ALERT_RECIPIENTS", "orchestrator,sec-ops")

    floor = time.time() - 5.0
    tok_ext, rec_ext, _ = auth_server.mint_token(
        seat="ext-err",
        scope="facade",
        allowed_channels=["partner-updates"],
        allowed_recipients=["seat-bridge"],
        allowed_tools=sorted(auth_server.FACADE_SCOPE_TOOLS),
        issued_at=floor,
    )
    reg = _make_registry(tmp_path, [rec_ext])
    db_path = tmp_path / "bus.db"
    inst = auth_server.AuthenticatedBusInstance(
        db_path=db_path,
        auth_keys_path=reg,
        log_dir=_private_dir(tmp_path, "logs"),
        mode="enforce",
        broadcast_inboxes=["fleet-primary"],
        alarm_window_seconds=0.0,
    )

    with contextlib.closing(sqlite3.connect(str(db_path))) as c:
        with c:
            cur = c.execute(
                "INSERT INTO messages(ts,from_agent,to_agent,subject,body,thread) "
                "VALUES(?,?,?,?,?,?)",
                (time.time(), "seat-a", "seat-b", "priv", "secret", "internal"),
            )
            foreign_id = int(cur.lastrowid)
            # Fail on the second recipient to verify atomic rollback across recipients.
            c.execute(
                "CREATE TRIGGER fail_auth_alerts "
                "BEFORE INSERT ON auth_alerts "
                "WHEN NEW.recipient = 'sec-ops' "
                "BEGIN SELECT RAISE(ABORT, 'simulated auth_alerts failure'); END"
            )

    async def _run() -> tuple[int, int]:
        async with inst.mcp.session_manager.run():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=inst.asgi_app),
                base_url="http://127.0.0.1:8765",
            ) as client:
                r1 = await _rpc_call(
                    client,
                    "tools/call",
                    {
                        "name": "publish",
                        "arguments": {"channel": "partner-updates", "body": "m1"},
                    },
                    token=tok_ext,
                    req_id=1,
                )
                id1 = int(_parse_tool_result(r1)["message_id"])

                r_ack = await _rpc_call(
                    client,
                    "tools/call",
                    {
                        "name": "ack_items",
                        "arguments": {"message_ids": [id1, foreign_id]},
                    },
                    token=tok_ext,
                    req_id=2,
                )
                assert _parse_tool_result(r_ack) == {
                    "ok": True,
                    "acked_ids": [id1],
                    "already_acked_ids": [],
                    "ignored_ids": [foreign_id],
                }

                r2 = await _rpc_call(
                    client,
                    "tools/call",
                    {
                        "name": "publish",
                        "arguments": {"channel": "partner-updates", "body": "m2"},
                    },
                    token=tok_ext,
                    req_id=3,
                )
                id2 = int(_parse_tool_result(r2)["message_id"])
                return id1, id2

    try:
        id1, id2 = asyncio.run(_run())
    finally:
        inst.close()

    stderr = capsys.readouterr().err
    assert "agent-bus ack_items alarm delivery failed (IntegrityError)" in stderr
    assert id2 == id1 + 1

    with contextlib.closing(sqlite3.connect(str(db_path))) as c:
        c.row_factory = sqlite3.Row
        assert (
            c.execute(
                "SELECT COUNT(*) FROM facade_receipts WHERE message_id=?", (id1,)
            ).fetchone()[0]
            == 1
        )
        assert (
            c.execute(
                "SELECT COUNT(*) FROM auth_audit "
                "WHERE tool='ack_items' AND auth_result='forbidden_ack_item' "
                "AND target_message_id=?",
                (foreign_id,),
            ).fetchone()[0]
            == 1
        )
        assert c.execute("SELECT COUNT(*) FROM auth_alerts").fetchone()[0] == 0


def test_failed_alert_delivery_and_empty_recipients_do_not_consume_rate_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A failed alert DB transaction or an empty recipient list must not burn
    the rate-limit window; immediate recovery within the same window persists
    the alert with the preserved repeat count."""
    monkeypatch.setenv("AGENT_BUS_BROADCAST_INBOXES", "fleet-primary")
    monkeypatch.setenv("AGENT_BUS_DEFAULT_MACHINE", "fleet-primary")

    floor = time.time() - 5.0
    _tok_ext, rec_ext, _ = auth_server.mint_token(
        seat="ext-retry",
        scope="facade",
        allowed_channels=["partner-updates"],
        allowed_recipients=["seat-bridge"],
        allowed_tools=sorted(auth_server.FACADE_SCOPE_TOOLS),
        issued_at=floor,
    )
    reg = _make_registry(tmp_path, [rec_ext])
    db_path = tmp_path / "bus.db"
    inst = auth_server.AuthenticatedBusInstance(
        db_path=db_path,
        auth_keys_path=reg,
        log_dir=_private_dir(tmp_path, "logs"),
        mode="enforce",
        broadcast_inboxes=["fleet-primary"],
        alarm_window_seconds=60.0,
    )

    with contextlib.closing(sqlite3.connect(str(db_path))) as c:
        with c:
            cur = c.execute(
                "INSERT INTO messages(ts,from_agent,to_agent,subject,body,thread) "
                "VALUES(?,?,?,?,?,?)",
                (time.time(), "seat-a", "seat-b", "priv", "secret", "internal"),
            )
            foreign_id = int(cur.lastrowid)

    ctx = auth_server.AuthContext(
        correlation_id="corr-retry",
        auth_mode="enforce",
        auth_status="ok",
        principal=None,
        client_instance_header=None,
        peer_ip="127.0.0.1",
        http_method="POST",
        http_path="/mcp",
    )

    def _log_row(ts: float) -> dict[str, Any]:
        return {
            "ts": ts,
            "auth_result": "forbidden_task",
            "authenticated_principal": "facade:ext-retry",
            "auth_key_id": rec_ext["key_id"],
            "claimed_agent_canonical": "ext-retry",
            "claimed_agent_sha256_prefix": None,
            "target_message_id": foreign_id,
        }

    try:
        # 1. Empty recipient list at t=100 must NOT consume the 60s window.
        monkeypatch.setenv(
            "AGENT_BUS_SECURITY_ALERT_RECIPIENTS", "channel:only,ext-retry"
        )
        inst.emit_audit_log(_log_row(100.0), ctx=ctx, alarm=True)

        # 2. Configure two recipients and fail the second insert at t=101 -> rolls back
        # and releases reservation with count=1 restored.
        monkeypatch.setenv("AGENT_BUS_SECURITY_ALERT_RECIPIENTS", "orchestrator,sec-ops")
        with contextlib.closing(sqlite3.connect(str(db_path))) as c:
            with c:
                c.execute(
                    "CREATE TRIGGER fail_second_recip "
                    "BEFORE INSERT ON auth_alerts "
                    "WHEN NEW.recipient = 'sec-ops' "
                    "BEGIN SELECT RAISE(ABORT, 'disk full'); END"
                )
        with pytest.raises(sqlite3.IntegrityError):
            inst.emit_audit_log(_log_row(101.0), ctx=ctx, alarm=True)

        # 3. Recover DB and retry at t=102 (still inside the 60s window!) -> MUST emit
        # for both recipients with repeat_count == 2 (failed attempt + retry).
        with contextlib.closing(sqlite3.connect(str(db_path))) as c:
            with c:
                c.execute("DROP TRIGGER fail_second_recip")
        inst.emit_audit_log(_log_row(102.0), ctx=ctx, alarm=True)

        # 4. Subsequent call at t=103 inside the now-committed window IS suppressed.
        inst.emit_audit_log(_log_row(103.0), ctx=ctx, alarm=True)
    finally:
        inst.close()

    with contextlib.closing(sqlite3.connect(str(db_path))) as c:
        c.row_factory = sqlite3.Row
        alerts = [
            dict(r)
            for r in c.execute("SELECT * FROM auth_alerts ORDER BY id ASC").fetchall()
        ]
    assert len(alerts) == 2
    assert [a["recipient"] for a in alerts] == ["orchestrator", "sec-ops"]
    assert all(a["repeat_count"] == 2 for a in alerts)
    assert all(a["ts"] == 102.0 for a in alerts)


def test_bus_alert_rate_limiter_thread_safety() -> None:
    """Concurrent reserve_bus_alert callers on the same key must admit exactly
    one in-flight emitter per window and conserve every suppressed count."""
    logger = auth_server._SanitizedAuditLogger(None, alarm_window_seconds=60.0)
    n_threads = 16
    barrier = threading.Barrier(n_threads)
    results: list[tuple[bool, int]] = []
    res_lock = threading.Lock()

    def _worker() -> None:
        barrier.wait()
        emit, count, key = logger.reserve_bus_alert(
            auth_result="forbidden_task",
            authenticated_principal="facade:ext-conc",
            claimed_canonical="ext-conc",
            now=100.0,
        )
        if emit:
            # Hold slot briefly so sibling threads observe in-flight reservation.
            time.sleep(0.02)
            logger.commit_bus_alert(key, now=100.0)
        with res_lock:
            results.append((emit, count))

    threads = [threading.Thread(target=_worker) for _ in range(n_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    winners = [r for r in results if r[0]]
    suppressed = [r for r in results if not r[0]]
    assert len(winners) == 1
    assert len(suppressed) == n_threads - 1

    # Next window opens at t=160 -> repeat_count must reflect all n_threads - 1
    # suppressed events from the prior window plus this new event (total = n_threads).
    emit2, count2, key2 = logger.reserve_bus_alert(
        auth_result="forbidden_task",
        authenticated_principal="facade:ext-conc",
        claimed_canonical="ext-conc",
        now=160.0,
    )
    assert emit2 is True
    assert count2 == n_threads
    logger.commit_bus_alert(key2, now=160.0)


def test_get_result_foreign_and_missing_id_replies_identical_when_auth_alerts_fails(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """When auth_alerts rejects inserts (while auth_audit and messages stay
    writable), get_result must still return byte-identical not_found replies
    for existing foreign IDs and missing IDs across repeated probes."""
    monkeypatch.setenv("AGENT_BUS_BROADCAST_INBOXES", "fleet-primary")
    monkeypatch.setenv("AGENT_BUS_DEFAULT_MACHINE", "fleet-primary")
    monkeypatch.setenv("AGENT_BUS_SECURITY_ALERT_RECIPIENTS", "orchestrator,sec-ops")

    floor = time.time() - 5.0
    tok_ext, rec_ext, _ = auth_server.mint_token(
        seat="ext-probe",
        scope="facade",
        allowed_channels=["partner-updates"],
        allowed_recipients=["seat-bridge"],
        allowed_tools=sorted(auth_server.FACADE_SCOPE_TOOLS),
        issued_at=floor,
    )
    reg = _make_registry(tmp_path, [rec_ext])
    db_path = tmp_path / "bus.db"
    inst = auth_server.AuthenticatedBusInstance(
        db_path=db_path,
        auth_keys_path=reg,
        log_dir=_private_dir(tmp_path, "logs"),
        mode="enforce",
        broadcast_inboxes=["fleet-primary"],
    )

    with contextlib.closing(sqlite3.connect(str(db_path))) as c:
        with c:
            cur = c.execute(
                "INSERT INTO messages(ts,from_agent,to_agent,subject,body,thread) "
                "VALUES(?,?,?,?,?,?)",
                (time.time(), "seat-a", "seat-b", "priv", "secret", "internal"),
            )
            foreign_id = int(cur.lastrowid)
            c.execute(
                "CREATE TRIGGER fail_auth_alerts_get_result "
                "BEFORE INSERT ON auth_alerts "
                "BEGIN SELECT RAISE(ABORT, 'auth_alerts fault'); END"
            )

    missing_id = foreign_id + 9999

    async def _run() -> tuple[list[tuple[int, bool, str]], int, int]:
        async with inst.mcp.session_manager.run():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=inst.asgi_app),
                base_url="http://127.0.0.1:8765",
            ) as client:
                r1 = await _rpc_call(
                    client,
                    "tools/call",
                    {
                        "name": "publish",
                        "arguments": {"channel": "partner-updates", "body": "before"},
                    },
                    token=tok_ext,
                    req_id=1,
                )
                id1 = int(_parse_tool_result(r1)["message_id"])

                # Probe existing foreign ID and missing ID twice each while auth_alerts fails.
                raw_replies: list[tuple[int, bool, str]] = []
                req_id = 2
                for probe_id in (foreign_id, missing_id, foreign_id, missing_id):
                    resp = await _rpc_call(
                        client,
                        "tools/call",
                        {
                            "name": "get_result",
                            "arguments": {"task_id": probe_id},
                        },
                        token=tok_ext,
                        req_id=req_id,
                    )
                    req_id += 1
                    ctype = resp.headers.get("content-type", "")
                    if "text/event-stream" in ctype:
                        payload = None
                        for line in resp.text.splitlines():
                            if line.startswith("data: "):
                                payload = json.loads(line[len("data: ") :])
                        assert payload is not None, resp.text
                    else:
                        payload = resp.json()
                    assert "error" not in payload, payload
                    result = payload["result"]
                    is_error = bool(result.get("isError", False))
                    text = result["content"][0]["text"]
                    raw_replies.append((resp.status_code, is_error, text))

                r2 = await _rpc_call(
                    client,
                    "tools/call",
                    {
                        "name": "publish",
                        "arguments": {"channel": "partner-updates", "body": "after"},
                    },
                    token=tok_ext,
                    req_id=req_id,
                )
                id2 = int(_parse_tool_result(r2)["message_id"])
                return raw_replies, id1, id2

    try:
        raw_replies, id1, id2 = asyncio.run(_run())
    finally:
        inst.close()

    # Every reply (existing foreign ID and missing ID, first and repeated probe)
    # must have HTTP 200, isError=False, and byte-identical JSON text.
    for status_code, is_error, text in raw_replies:
        assert status_code == 200
        assert is_error is False, text
        assert json.loads(text) == {"ok": False, "error": "not_found"}
    assert len(set(raw_replies)) == 1
    assert id2 == id1 + 1

    stderr = capsys.readouterr().err
    assert "agent-bus get_result alarm delivery failed (IntegrityError)" in stderr

    with contextlib.closing(sqlite3.connect(str(db_path))) as c:
        assert c.execute("SELECT COUNT(*) FROM auth_alerts").fetchone()[0] == 0
        assert (
            c.execute(
                "SELECT COUNT(*) FROM auth_audit "
                "WHERE tool='get_result' AND auth_result='forbidden_task' "
                "AND target_message_id=?",
                (foreign_id,),
            ).fetchone()[0]
            == 2
        )
        assert (
            c.execute(
                "SELECT COUNT(*) FROM auth_audit "
                "WHERE tool='get_result' AND auth_result='not_found' "
                "AND target_message_id=?",
                (missing_id,),
            ).fetchone()[0]
            == 2
        )
