# SPDX-License-Identifier: Apache-2.0
"""Regression tests for Issue #38: per-principal storage quota on facade writes
(``publish`` and ``send_task``)."""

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

from agent_bus_mcp import auth_client, auth_server, server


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
    return [json.loads(line) for line in p.read_text(encoding="utf-8").splitlines() if line.strip()]


async def _call_tool(
    client: httpx.AsyncClient,
    token: str,
    name: str,
    arguments: dict[str, Any],
    req_id: int,
) -> dict[str, Any]:
    resp = await _rpc_call(
        client,
        "tools/call",
        {"name": name, "arguments": arguments},
        token=token,
        req_id=req_id,
    )
    return _parse_tool_result(resp)


def _db_principal_usage(db_path: Path, principal_id: str) -> tuple[int, int]:
    with contextlib.closing(sqlite3.connect(str(db_path))) as c:
        row = c.execute(
            "SELECT COUNT(*), COALESCE(SUM(LENGTH(CAST(body AS BLOB))), 0) "
            "FROM messages WHERE authenticated_from_principal=?",
            (principal_id,),
        ).fetchone()
    return int(row[0]), int(row[1])


def test_facade_publish_and_send_task_share_message_count_quota(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Exceeding facade_max_stored_messages across publish + send_task returns
    quota_exceeded, writes an audit row + auth_alerts alarm without growing
    messages, isolates other principals, and recovers after operator pruning."""
    monkeypatch.setenv("AGENT_BUS_BROADCAST_INBOXES", "fleet-primary")
    monkeypatch.setenv("AGENT_BUS_DEFAULT_MACHINE", "fleet-primary")
    monkeypatch.setenv("AGENT_BUS_SECURITY_ALERT_RECIPIENTS", "orchestrator")

    floor = time.time() - 5.0
    tok_a, rec_a, _ = auth_server.mint_token(
        seat="ext-alpha",
        scope="facade",
        allowed_channels=["partner-updates"],
        allowed_recipients=["seat-bridge"],
        allowed_tools=sorted(auth_server.FACADE_SCOPE_TOOLS),
        issued_at=floor,
    )
    tok_b, rec_b, _ = auth_server.mint_token(
        seat="ext-beta",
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
    reg = _make_registry(tmp_path, [rec_a, rec_b, rec_bridge])
    db_path = tmp_path / "bus.db"
    log_dir = _private_dir(tmp_path, "logs")
    inst = auth_server.AuthenticatedBusInstance(
        db_path=db_path,
        auth_keys_path=reg,
        log_dir=log_dir,
        mode="enforce",
        broadcast_inboxes=["fleet-primary"],
        alarm_window_seconds=0.0,
        facade_max_stored_messages=3,
        facade_max_stored_bytes=1_000_000,
    )

    async def _run() -> None:
        async with inst.mcp.session_manager.run():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=inst.asgi_app),
                base_url="http://127.0.0.1:8765",
            ) as client:
                r1 = await _call_tool(
                    client,
                    tok_a,
                    "publish",
                    {"channel": "partner-updates", "body": "msg-1"},
                    1,
                )
                r2 = await _call_tool(
                    client,
                    tok_a,
                    "publish",
                    {"channel": "partner-updates", "body": "msg-2"},
                    2,
                )
                r3 = await _call_tool(
                    client,
                    tok_a,
                    "send_task",
                    {"to_agent": "seat-bridge", "task": "task-3"},
                    3,
                )
                assert r1["ok"] is True and r2["ok"] is True and r3["ok"] is True
                assert _db_principal_usage(db_path, "facade:ext-alpha") == (3, 16)

                refused_pub = await _call_tool(
                    client,
                    tok_a,
                    "publish",
                    {"channel": "partner-updates", "body": "over-4"},
                    4,
                )
                refused_task = await _call_tool(
                    client,
                    tok_a,
                    "send_task",
                    {"to_agent": "seat-bridge", "task": "over-5"},
                    5,
                )
                for refused in (refused_pub, refused_task):
                    assert refused["ok"] is False
                    assert refused["error"] == "quota_exceeded"
                    assert refused["max_messages"] == 3
                    assert refused["max_bytes"] == 1_000_000
                    assert "stored_messages" not in refused
                    assert "stored_bytes" not in refused

                # Hammering past quota must not grow stored rows or bytes.
                for i in range(5):
                    r_extra = await _call_tool(
                        client,
                        tok_a,
                        "publish",
                        {"channel": "partner-updates", "body": f"spam-{i}" * 100},
                        10 + i,
                    )
                    assert r_extra["ok"] is False and r_extra["error"] == "quota_exceeded"

                assert _db_principal_usage(db_path, "facade:ext-alpha") == (3, 16)
                with contextlib.closing(sqlite3.connect(str(db_path))) as c:
                    total_messages = c.execute("SELECT COUNT(*) FROM messages").fetchone()[0]
                    audit_rows = c.execute(
                        "SELECT tool, auth_result, authenticated_principal, target_message_id "
                        "FROM auth_audit WHERE auth_result='quota_exceeded' ORDER BY id ASC"
                    ).fetchall()
                    alert_rows = c.execute(
                        "SELECT recipient, subject, auth_result, authenticated_principal "
                        "FROM auth_alerts WHERE auth_result='quota_exceeded' ORDER BY id ASC"
                    ).fetchall()
                assert total_messages == 3
                assert len(audit_rows) == 7
                assert audit_rows[0] == (
                    "publish",
                    "quota_exceeded",
                    "facade:ext-alpha",
                    None,
                )
                assert audit_rows[1] == (
                    "send_task",
                    "quota_exceeded",
                    "facade:ext-alpha",
                    None,
                )
                assert len(alert_rows) >= 2
                assert {r[0] for r in alert_rows} == {"orchestrator"}
                assert {r[1] for r in alert_rows} == {"[security-alert] quota_exceeded"}
                assert {r[3] for r in alert_rows} == {"facade:ext-alpha"}

                alarms = [
                    ev for ev in _alarm_events(log_dir) if ev.get("auth_result") == "quota_exceeded"
                ]
                assert len(alarms) >= 2
                assert {ev["tool"] for ev in alarms} == {"publish", "send_task"}

                # Separate facade principal and internal bus seat are unaffected.
                r_b = await _call_tool(
                    client,
                    tok_b,
                    "publish",
                    {"channel": "partner-updates", "body": "from-beta"},
                    20,
                )
                assert r_b["ok"] is True
                r_bus = await _call_tool(
                    client,
                    tok_bridge,
                    "send_message",
                    {
                        "to_agent": "channel:partner-updates",
                        "from_agent": "seat-bridge",
                        "subject": "s",
                        "body": "internal-ok",
                    },
                    21,
                )
                assert r_bus["ok"] is True

                # Operator pruning frees quota immediately without restarting.
                with contextlib.closing(sqlite3.connect(str(db_path))) as c:
                    with c:
                        c.execute("DELETE FROM messages WHERE id=?", (r1["message_id"],))
                assert _db_principal_usage(db_path, "facade:ext-alpha") == (2, 11)
                r_recovered = await _call_tool(
                    client,
                    tok_a,
                    "publish",
                    {"channel": "partner-updates", "body": "after-prune"},
                    22,
                )
                assert r_recovered["ok"] is True
                r_full_again = await _call_tool(
                    client,
                    tok_a,
                    "publish",
                    {"channel": "partner-updates", "body": "full-again"},
                    23,
                )
                assert r_full_again["ok"] is False and r_full_again["error"] == "quota_exceeded"

    try:
        asyncio.run(_run())
    finally:
        inst.close()


def test_facade_byte_quota_uses_utf8_bytes_and_allows_smaller_fitting_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Byte quota must measure UTF-8 byte length (not character count), refuse
    an oversized write without partial storage, and still accept a smaller write
    that fits within the remaining budget."""
    monkeypatch.setenv("AGENT_BUS_BROADCAST_INBOXES", "fleet-primary")
    monkeypatch.setenv("AGENT_BUS_DEFAULT_MACHINE", "fleet-primary")
    monkeypatch.setenv("AGENT_BUS_SECURITY_ALERT_RECIPIENTS", "")

    floor = time.time() - 5.0
    tok_ext, rec_ext, _ = auth_server.mint_token(
        seat="ext-utf8",
        scope="facade",
        allowed_channels=["partner-updates"],
        allowed_recipients=["seat-bridge"],
        allowed_tools=sorted(auth_server.FACADE_SCOPE_TOOLS),
        issued_at=floor,
    )
    reg = _make_registry(tmp_path, [rec_ext])
    db_path = tmp_path / "bus.db"
    log_dir = _private_dir(tmp_path, "logs")
    inst = auth_server.AuthenticatedBusInstance(
        db_path=db_path,
        auth_keys_path=reg,
        log_dir=log_dir,
        mode="enforce",
        broadcast_inboxes=["fleet-primary"],
        alarm_window_seconds=0.0,
        facade_max_stored_messages=100,
        facade_max_stored_bytes=100,
    )

    async def _run() -> None:
        async with inst.mcp.session_manager.run():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=inst.asgi_app),
                base_url="http://127.0.0.1:8765",
            ) as client:
                # 15 x 4-byte emoji = 60 UTF-8 bytes (15 chars).
                body_60 = "\U0001f525" * 15
                assert len(body_60.encode("utf-8")) == 60
                r1 = await _call_tool(
                    client,
                    tok_ext,
                    "publish",
                    {"channel": "partner-updates", "body": body_60},
                    1,
                )
                assert r1["ok"] is True
                assert _db_principal_usage(db_path, "facade:ext-utf8") == (1, 60)

                # 11 x 4-byte emoji = 44 UTF-8 bytes -> 60 + 44 = 104 > 100
                # (even though 26 chars <= 100).
                body_44 = "\U0001f525" * 11
                assert len(body_44.encode("utf-8")) == 44
                r_over = await _call_tool(
                    client,
                    tok_ext,
                    "publish",
                    {"channel": "partner-updates", "body": body_44},
                    2,
                )
                assert r_over["ok"] is False
                assert r_over["error"] == "quota_exceeded"
                assert "stored_bytes" not in r_over
                assert r_over["max_bytes"] == 100
                assert _db_principal_usage(db_path, "facade:ext-utf8") == (1, 60)

                # Oversized multibyte send_task is also refused without growth (F4).
                r_over_task = await _call_tool(
                    client,
                    tok_ext,
                    "send_task",
                    {"to_agent": "seat-bridge", "task": body_44},
                    3,
                )
                assert r_over_task["ok"] is False
                assert r_over_task["error"] == "quota_exceeded"
                assert "stored_bytes" not in r_over_task
                assert r_over_task["max_bytes"] == 100
                assert _db_principal_usage(db_path, "facade:ext-utf8") == (1, 60)

                # 10 x 4-byte emoji = 40 UTF-8 bytes -> 60 + 40 == 100 (exact fit).
                task_40 = "\U0001f525" * 10
                assert len(task_40.encode("utf-8")) == 40
                r_fit = await _call_tool(
                    client,
                    tok_ext,
                    "send_task",
                    {"to_agent": "seat-bridge", "task": task_40},
                    4,
                )
                assert r_fit["ok"] is True
                assert _db_principal_usage(db_path, "facade:ext-utf8") == (2, 100)

                # Even 1 extra byte is now refused and stored bytes stay at 100.
                r_one_more = await _call_tool(
                    client,
                    tok_ext,
                    "publish",
                    {"channel": "partner-updates", "body": "x"},
                    5,
                )
                assert r_one_more["ok"] is False
                assert r_one_more["error"] == "quota_exceeded"
                assert "stored_bytes" not in r_one_more
                assert _db_principal_usage(db_path, "facade:ext-utf8") == (2, 100)

    try:
        asyncio.run(_run())
    finally:
        inst.close()


def test_facade_quota_survives_key_rotation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Rotating a facade seat's bearer key changes auth_key_id while keeping
    principal_id ('facade:ext-*') constant, so rotation cannot reset quota."""
    monkeypatch.setenv("AGENT_BUS_BROADCAST_INBOXES", "fleet-primary")
    monkeypatch.setenv("AGENT_BUS_DEFAULT_MACHINE", "fleet-primary")
    monkeypatch.setenv("AGENT_BUS_SECURITY_ALERT_RECIPIENTS", "")

    floor1 = time.time() - 10.0
    tok1, rec1, _ = auth_server.mint_token(
        seat="ext-rot",
        scope="facade",
        allowed_channels=["partner-updates"],
        allowed_recipients=["seat-bridge"],
        allowed_tools=sorted(auth_server.FACADE_SCOPE_TOOLS),
        issued_at=floor1,
    )
    reg = _make_registry(tmp_path, [rec1])
    db_path = tmp_path / "bus.db"
    log_dir = _private_dir(tmp_path, "logs")
    inst = auth_server.AuthenticatedBusInstance(
        db_path=db_path,
        auth_keys_path=reg,
        log_dir=log_dir,
        mode="enforce",
        broadcast_inboxes=["fleet-primary"],
        alarm_window_seconds=0.0,
        facade_max_stored_messages=2,
        facade_max_stored_bytes=1_000_000,
    )

    async def _run() -> None:
        async with inst.mcp.session_manager.run():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=inst.asgi_app),
                base_url="http://127.0.0.1:8765",
            ) as client:
                assert (
                    await _call_tool(
                        client,
                        tok1,
                        "publish",
                        {"channel": "partner-updates", "body": "one"},
                        1,
                    )
                )["ok"] is True
                assert (
                    await _call_tool(
                        client,
                        tok1,
                        "publish",
                        {"channel": "partner-updates", "body": "two"},
                        2,
                    )
                )["ok"] is True
                # Mint replacement key AFTER the original writes so its issued_at
                # is strictly later; pre-rotation rows must still count (F5).
                tok2, rec2, _ = auth_server.mint_token(
                    seat="ext-rot",
                    scope="facade",
                    allowed_channels=["partner-updates"],
                    allowed_recipients=["seat-bridge"],
                    allowed_tools=sorted(auth_server.FACADE_SCOPE_TOOLS),
                    issued_at=time.time() + 1.0,
                )
                assert rec1["key_id"] != rec2["key_id"]
                auth_server.write_auth_keys_file(reg, [rec1, rec2])
                inst.key_store.reload()
                r_rot = await _call_tool(
                    client,
                    tok2,
                    "send_task",
                    {"to_agent": "seat-bridge", "task": "three"},
                    3,
                )
                assert r_rot["ok"] is False
                assert r_rot["error"] == "quota_exceeded"
                # Wire refusal must not disclose pre-rotation historical counts/bytes.
                assert "stored_messages" not in r_rot
                assert "stored_bytes" not in r_rot
                assert _db_principal_usage(db_path, "facade:ext-rot") == (2, 6)

    try:
        asyncio.run(_run())
    finally:
        inst.close()


def test_facade_quota_enforced_atomically_under_concurrent_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Concurrent publish and send_task calls for one facade principal must be
    serialized by BEGIN IMMEDIATE so the stored row count never exceeds the cap."""
    monkeypatch.setenv("AGENT_BUS_BROADCAST_INBOXES", "fleet-primary")
    monkeypatch.setenv("AGENT_BUS_DEFAULT_MACHINE", "fleet-primary")
    monkeypatch.setenv("AGENT_BUS_SECURITY_ALERT_RECIPIENTS", "")

    floor = time.time() - 5.0
    tok_ext, rec_ext, _ = auth_server.mint_token(
        seat="ext-race",
        scope="facade",
        allowed_channels=["partner-updates"],
        allowed_recipients=["seat-bridge"],
        allowed_tools=sorted(auth_server.FACADE_SCOPE_TOOLS),
        issued_at=floor,
    )
    reg = _make_registry(tmp_path, [rec_ext])
    db_path = tmp_path / "bus.db"
    log_dir = _private_dir(tmp_path, "logs")
    inst = auth_server.AuthenticatedBusInstance(
        db_path=db_path,
        auth_keys_path=reg,
        log_dir=log_dir,
        mode="enforce",
        broadcast_inboxes=["fleet-primary"],
        alarm_window_seconds=0.0,
        per_key_rate_per_sec=1_000.0,
        per_key_burst=1_000.0,
        facade_max_stored_messages=4,
        facade_max_stored_bytes=1_000_000,
    )
    try:
        principal, status = inst.key_store.verify_bearer(f"Bearer {tok_ext}")
        assert principal is not None and status == "ok"

        total_workers = 12
        barrier = threading.Barrier(total_workers)
        results: list[dict[str, Any]] = []
        errors: list[BaseException] = []
        lock = threading.Lock()

        def worker(idx: int) -> None:
            ctx = auth_server.AuthContext(
                correlation_id=f"race-{idx}",
                peer_ip="127.0.0.1",
                http_method="POST",
                http_path="/mcp",
                auth_mode="enforce",
                principal=principal,
                auth_status="ok",
                client_instance_header=f"race-client-{idx}",
            )
            token = auth_server._AUTH_CTX.set(ctx)
            try:
                barrier.wait(timeout=10.0)
                if idx % 2 == 0:
                    out = inst.tools["publish"](channel="partner-updates", body=f"race-{idx}")
                else:
                    out = inst.tools["send_task"](to_agent="seat-bridge", task=f"race-{idx}")
                with lock:
                    results.append(out)
            except BaseException as exc:
                with lock:
                    errors.append(exc)
            finally:
                auth_server._AUTH_CTX.reset(token)

        threads = [threading.Thread(target=worker, args=(i,)) for i in range(total_workers)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=30.0)

        assert not errors, errors
        assert len(results) == total_workers
        ok_count = sum(1 for r in results if r.get("ok") is True)
        refused_count = sum(
            1 for r in results if r.get("ok") is False and r.get("error") == "quota_exceeded"
        )
        assert ok_count == 4
        assert refused_count == total_workers - 4
        stored_rows, _ = _db_principal_usage(db_path, "facade:ext-race")
        assert stored_rows == 4
        with contextlib.closing(sqlite3.connect(str(db_path))) as c:
            audit_quota = c.execute(
                "SELECT COUNT(*) FROM auth_audit WHERE auth_result='quota_exceeded'"
            ).fetchone()[0]
        assert audit_quota == total_workers - 4
    finally:
        inst.close()


def test_facade_quota_config_defaults_env_and_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Defaults are bounded out of the box, env vars wire through ServerConfig /
    build_server_instance, invalid/non-positive env falls back to defaults, and
    invalid explicit kwargs fail closed with ValueError."""
    for key in list(os.environ):
        if key.startswith("AGENT_BUS_"):
            monkeypatch.delenv(key, raising=False)

    assert auth_server.DEFAULT_FACADE_MAX_STORED_MESSAGES == 5_000
    assert auth_server.DEFAULT_FACADE_MAX_STORED_BYTES == 16 * 1024 * 1024

    db_path = tmp_path / "bus.db"
    cfg_default = server.resolve_server_config(db_path=db_path)
    assert cfg_default.facade_max_stored_messages == 5_000
    assert cfg_default.facade_max_stored_bytes == 16 * 1024 * 1024

    monkeypatch.setenv("AGENT_BUS_FACADE_MAX_MESSAGES", "42")
    monkeypatch.setenv("AGENT_BUS_FACADE_MAX_BYTES", "8192")
    inst_env = server.build_server_instance(db_path=db_path, log_dir=tmp_path / "logs")
    try:
        assert inst_env.facade_max_stored_messages == 42
        assert inst_env.facade_max_stored_bytes == 8192
    finally:
        inst_env.close()

    # Non-positive or garbage env values never disable the quota.
    for bad in ("0", "-10", "not-an-int"):
        monkeypatch.setenv("AGENT_BUS_FACADE_MAX_MESSAGES", bad)
        monkeypatch.setenv("AGENT_BUS_FACADE_MAX_BYTES", bad)
        cfg_bad = server.resolve_server_config(db_path=db_path)
        assert cfg_bad.facade_max_stored_messages == 5_000
        assert cfg_bad.facade_max_stored_bytes == 16 * 1024 * 1024

    # Explicit non-positive, bool, or non-int kwargs fail closed.
    for bad_arg in (0, -1, True, False, 1.5):
        with pytest.raises(ValueError, match="facade_max_stored_messages"):
            auth_server.AuthenticatedBusInstance(
                db_path=db_path,
                log_dir=tmp_path / "logs",
                facade_max_stored_messages=bad_arg,
            )
        with pytest.raises(ValueError, match="facade_max_stored_bytes"):
            auth_server.AuthenticatedBusInstance(
                db_path=db_path,
                log_dir=tmp_path / "logs",
                facade_max_stored_bytes=bad_arg,
            )


def test_facade_quota_preserves_refusal_on_alarm_error_and_utf16_db(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """F2 + F3: alarm-emission failures never turn a committed quota_exceeded
    refusal into a tool error, and a legacy UTF-16 SQLite DB still measures
    UTF-8 byte length accurately."""
    monkeypatch.setenv("AGENT_BUS_BROADCAST_INBOXES", "fleet-primary")
    monkeypatch.setenv("AGENT_BUS_DEFAULT_MACHINE", "fleet-primary")
    monkeypatch.setenv("AGENT_BUS_SECURITY_ALERT_RECIPIENTS", "orchestrator")

    # Pre-create a UTF-16le SQLite DB so PRAGMA encoding != 'UTF-8'.
    db_path = tmp_path / "utf16_bus.db"
    with contextlib.closing(sqlite3.connect(str(db_path))) as c:
        c.execute("PRAGMA encoding = 'UTF-16le'")
        c.execute("CREATE TABLE _seed (id INTEGER PRIMARY KEY)")
        c.commit()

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
    log_dir = _private_dir(tmp_path, "logs")
    inst = auth_server.AuthenticatedBusInstance(
        db_path=db_path,
        auth_keys_path=reg,
        log_dir=log_dir,
        mode="enforce",
        broadcast_inboxes=["fleet-primary"],
        alarm_window_seconds=0.0,
        facade_max_stored_messages=10,
        facade_max_stored_bytes=5,
    )
    assert inst._db_is_utf8 is False

    # Inject alarm emission failure after the first write.
    orig_emit = inst.emit_audit_log

    def _boom_on_alarm(
        row: dict[str, Any],
        *,
        ctx: Any,
        alarm: bool = False,
        swallow_errors: bool = False,
    ) -> None:
        if alarm:
            raise OSError("simulated alarm write failure")
        orig_emit(row, ctx=ctx, alarm=alarm, swallow_errors=swallow_errors)

    monkeypatch.setattr(inst, "emit_audit_log", _boom_on_alarm)

    async def _run() -> None:
        async with inst.mcp.session_manager.run():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=inst.asgi_app),
                base_url="http://127.0.0.1:8765",
            ) as client:
                # 1 CJK char = 3 UTF-8 bytes (2 UTF-16 bytes) -> fits in 5-byte cap.
                r1 = await _call_tool(
                    client,
                    tok_ext,
                    "publish",
                    {"channel": "partner-updates", "body": "\u4e2d"},
                    1,
                )
                assert r1["ok"] is True

                # Second CJK char = 3 more UTF-8 bytes -> 3 + 3 = 6 > 5 (even though
                # UTF-16 BLOB length would be 2 + 2 = 4). Must refuse cleanly despite
                # alarm emission raising OSError on both publish and send_task.
                r2 = await _call_tool(
                    client,
                    tok_ext,
                    "publish",
                    {"channel": "partner-updates", "body": "\u4e2d"},
                    2,
                )
                assert r2["ok"] is False
                assert r2["error"] == "quota_exceeded"
                assert "stored_bytes" not in r2

                r3 = await _call_tool(
                    client,
                    tok_ext,
                    "send_task",
                    {"to_agent": "seat-bridge", "task": "\u4e2d"},
                    3,
                )
                assert r3["ok"] is False
                assert r3["error"] == "quota_exceeded"
                assert "stored_bytes" not in r3

    try:
        asyncio.run(_run())
    finally:
        inst.close()
