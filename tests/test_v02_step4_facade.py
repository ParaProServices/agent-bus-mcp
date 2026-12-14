# SPDX-License-Identifier: Apache-2.0
"""v0.2 Step 4 tests: External-Agent Facade for turn-based clients."""

from __future__ import annotations

import asyncio
import datetime
import json
import os
import sqlite3
import time
from pathlib import Path
from typing import Any

import httpx
import pytest

from agent_bus_mcp import auth_admin, auth_client, auth_server


def _iso_utc(ts: float) -> str:
    return datetime.datetime.fromtimestamp(ts, tz=datetime.timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


def _private_dir(base: Path, name: str) -> Path:
    d = base / name
    d.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        auth_client.protect_windows_path(d, is_dir=True)
    else:
        os.chmod(d, 0o700)
    return d


def _make_registry(tmp_path: Path, records: list[dict[str, Any]]) -> Path:
    reg_dir = _private_dir(tmp_path, "auth-reg")
    reg_path = reg_dir / "auth_keys.json"
    auth_server.write_auth_keys_file(reg_path, records)
    return reg_path


def _mcp_headers(
    token: str | None = None, host: str = "127.0.0.1:8765"
) -> dict[str, str]:
    headers = {
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
        "Host": host,
    }
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    return headers


async def _rpc_call(
    client: httpx.AsyncClient,
    method: str,
    params: dict[str, Any] | None = None,
    *,
    token: str | None = None,
    host: str = "127.0.0.1:8765",
    req_id: int = 1,
) -> httpx.Response:
    body: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        body["params"] = params
    return await client.post("/mcp", headers=_mcp_headers(token, host=host), json=body)


def _parse_tool_result(resp: httpx.Response) -> dict[str, Any]:
    assert resp.status_code == 200, f"unexpected {resp.status_code}: {resp.text}"
    payload = resp.json()
    assert "result" in payload, f"expected JSON-RPC result, got {payload}"
    result = payload["result"]
    assert not result.get("isError"), f"unexpected tool error: {result}"
    if "structuredContent" in result and isinstance(result["structuredContent"], dict):
        return result["structuredContent"]
    content = result.get("content") or []
    assert content and content[0]["type"] == "text"
    return json.loads(content[0]["text"])


def _audit_rows(db_path: Path) -> list[dict[str, Any]]:
    with sqlite3.connect(str(db_path)) as c:
        c.row_factory = sqlite3.Row
        rows = c.execute(
            "SELECT tool, claimed_agent_canonical, target_message_id, auth_result "
            "FROM auth_audit ORDER BY id ASC"
        ).fetchall()
    return [dict(r) for r in rows]


def _alarm_events(log_dir: Path) -> list[dict[str, Any]]:
    alarm_path = log_dir / "auth-alarms.jsonl"
    if not alarm_path.exists():
        return []
    return [
        json.loads(line)
        for line in alarm_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def test_facade_tools_list_schemas_and_annotations(tmp_path: Path) -> None:
    tok_bus, rec_bus, _ = auth_server.mint_token(seat="seat-a", scope="bus")
    tok_default, rec_default, _ = auth_server.mint_token(
        seat="ext-partner",
        scope="facade",
        allowed_channels=["partner-updates"],
        allowed_recipients=["seat-a"],
    )
    tok_ack, rec_ack, _ = auth_server.mint_token(
        seat="ext-acker",
        scope="facade",
        allowed_channels=["partner-updates"],
        allowed_recipients=["seat-a"],
        allowed_tools=sorted(auth_server.FACADE_SCOPE_TOOLS),
    )
    tok_ro, rec_ro, _ = auth_server.mint_token(
        seat="ext-reader",
        scope="facade",
        allowed_channels=["partner-updates"],
        allowed_tools=["whoami", "list_agents", "poll"],
    )
    reg = _make_registry(tmp_path, [rec_bus, rec_default, rec_ack, rec_ro])
    inst = auth_server.AuthenticatedBusInstance(
        db_path=tmp_path / "bus.db",
        auth_keys_path=reg,
        log_dir=_private_dir(tmp_path, "logs"),
    )
    inst_off = auth_server.AuthenticatedBusInstance(
        db_path=tmp_path / "bus_off.db",
        auth_keys_path=None,
        mode="off",
        log_dir=_private_dir(tmp_path, "logs-off"),
    )

    async def _run() -> None:
        app = inst.asgi_app
        async with inst.mcp.session_manager.run():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8765"
            ) as client:
                # Default facade key: 7 tools, no ack_items, no internal bus tools.
                r_def = await _rpc_call(client, "tools/list", token=tok_default)
                assert r_def.status_code == 200
                tools_def = {t["name"]: t for t in r_def.json()["result"]["tools"]}
                assert set(tools_def) == {
                    "whoami",
                    "list_agents",
                    "publish",
                    "poll",
                    "read_item_chunk",
                    "send_task",
                    "get_result",
                }
                for name, t in tools_def.items():
                    schema = t["inputSchema"]
                    assert schema["additionalProperties"] is False, name
                    ann = t["annotations"]
                    expected_ann = auth_server._FACADE_TOOL_ANNOTATIONS[name]
                    assert ann["readOnlyHint"] is expected_ann.readOnlyHint
                    assert ann["destructiveHint"] is expected_ann.destructiveHint
                    assert ann["idempotentHint"] is expected_ann.idempotentHint
                    assert ann["openWorldHint"] is expected_ann.openWorldHint
                assert tools_def["list_agents"]["inputSchema"] == {
                    "type": "object",
                    "properties": {},
                    "additionalProperties": False,
                }
                assert tools_def["publish"]["inputSchema"]["required"] == [
                    "channel",
                    "body",
                ]
                assert tools_def["publish"]["inputSchema"]["properties"]["body"][
                    "maxLength"
                ] == 16384
                assert tools_def["poll"]["inputSchema"]["properties"]["limit"][
                    "maximum"
                ] == 50
                assert tools_def["send_task"]["inputSchema"]["required"] == [
                    "to_agent",
                    "task",
                ]
                assert tools_def["get_result"]["inputSchema"]["required"] == ["task_id"]

                # Opt-in ack_items facade key exposes ack_items with strict schema + annotations.
                r_ack = await _rpc_call(client, "tools/list", token=tok_ack)
                tools_ack = {t["name"]: t for t in r_ack.json()["result"]["tools"]}
                assert set(tools_ack) == set(auth_server.FACADE_SCOPE_TOOLS)
                assert tools_ack["ack_items"]["inputSchema"]["additionalProperties"] is False
                assert tools_ack["ack_items"]["annotations"]["idempotentHint"] is True
                assert tools_ack["ack_items"]["annotations"]["readOnlyHint"] is False

                # Read-only facade key sees only 3 read-only tools.
                r_ro = await _rpc_call(client, "tools/list", token=tok_ro)
                tools_ro = {t["name"]: t for t in r_ro.json()["result"]["tools"]}
                assert set(tools_ro) == {"whoami", "list_agents", "poll"}
                assert all(t["annotations"]["readOnlyHint"] is True for t in tools_ro.values())

                # Bus key never sees facade-only tools; keeps stale_after_seconds on list_agents.
                r_bus = await _rpc_call(client, "tools/list", token=tok_bus)
                tools_bus = {t["name"]: t for t in r_bus.json()["result"]["tools"]}
                assert set(tools_bus) == set(auth_server.ALL_SEAT_TOOLS)
                assert not (set(tools_bus) & set(auth_server.FACADE_ONLY_TOOLS))
                assert (
                    "stale_after_seconds"
                    in tools_bus["list_agents"]["inputSchema"]["properties"]
                )

        # Unauthenticated off-mode hides facade-only tools.
        app_off = inst_off.asgi_app
        async with inst_off.mcp.session_manager.run():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app_off),
                base_url="http://127.0.0.1:8765",
            ) as client_off:
                r_off = await _rpc_call(client_off, "tools/list")
                names_off = {t["name"] for t in r_off.json()["result"]["tools"]}
                assert names_off == set(auth_server.ALL_SEAT_TOOLS)
                assert not (names_off & set(auth_server.FACADE_ONLY_TOOLS))

    try:
        asyncio.run(_run())
    finally:
        inst.close()
        inst_off.close()


def test_facade_additional_properties_rejected_at_runtime(tmp_path: Path) -> None:
    tok_ext, rec_ext, _ = auth_server.mint_token(
        seat="ext-partner",
        scope="facade",
        allowed_channels=["partner-updates"],
        allowed_recipients=["seat-a"],
        allowed_tools=sorted(auth_server.FACADE_SCOPE_TOOLS),
    )
    reg = _make_registry(tmp_path, [rec_ext])
    inst = auth_server.AuthenticatedBusInstance(
        db_path=tmp_path / "bus.db",
        auth_keys_path=reg,
        log_dir=_private_dir(tmp_path, "logs"),
    )

    async def _run() -> None:
        app = inst.asgi_app
        async with inst.mcp.session_manager.run():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8765"
            ) as client:
                bad_calls = [
                    ("whoami", {"extra": "nope"}),
                    ("list_agents", {"stale_after_seconds": 10}),
                    (
                        "publish",
                        {
                            "channel": "partner-updates",
                            "body": "hi",
                            "from_agent": "orchestrator",
                        },
                    ),
                    ("poll", {"cursor": 0, "limit": 5, "thread": "internal"}),
                    (
                        "send_task",
                        {"to_agent": "seat-a", "task": "run", "subject": "spoof"},
                    ),
                    ("get_result", {"task_id": 1, "agent": "seat-a"}),
                    ("ack_items", {"message_ids": [1], "agent": "seat-a"}),
                ]
                for idx, (tool_name, args) in enumerate(bad_calls, start=1):
                    resp = await _rpc_call(
                        client,
                        "tools/call",
                        {"name": tool_name, "arguments": args},
                        token=tok_ext,
                        req_id=idx,
                    )
                    assert resp.status_code == 200
                    result = resp.json()["result"]
                    assert result.get("isError") is True, (tool_name, result)
                    assert "Unexpected argument" in result["content"][0]["text"]

    try:
        asyncio.run(_run())
    finally:
        inst.close()


def test_facade_publish_channel_isolation_and_internal_bridge(tmp_path: Path) -> None:
    tok_ext, rec_ext, _ = auth_server.mint_token(
        seat="ext-partner",
        scope="facade",
        allowed_channels=["partner-updates"],
        allowed_recipients=["seat-bridge"],
    )
    tok_bridge, rec_bridge, _ = auth_server.mint_token(
        seat="seat-bridge",
        scope="bus",
        allowed_channels=["partner-updates"],
    )
    tok_other, rec_other, _ = auth_server.mint_token(
        seat="seat-internal",
        scope="bus",
    )
    reg = _make_registry(tmp_path, [rec_ext, rec_bridge, rec_other])
    db_path = tmp_path / "bus.db"
    inst = auth_server.AuthenticatedBusInstance(
        db_path=db_path,
        auth_keys_path=reg,
        log_dir=_private_dir(tmp_path, "logs"),
    )

    async def _run() -> None:
        app = inst.asgi_app
        async with inst.mcp.session_manager.run():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8765"
            ) as client:
                # Valid publish stores facade provenance + client_class="facade".
                r_ok = await _rpc_call(
                    client,
                    "tools/call",
                    {
                        "name": "publish",
                        "arguments": {
                            "channel": "partner-updates",
                            "body": "Status: ready for review",
                        },
                    },
                    token=tok_ext,
                    req_id=1,
                )
                d_ok = _parse_tool_result(r_ok)
                assert d_ok["ok"] is True
                assert d_ok["channel"] == "partner-updates"
                pub_id = d_ok["message_id"]
                assert isinstance(pub_id, int) and pub_id >= 1

                # Forbidden channel fails closed + alarm=True.
                r_forb = await _rpc_call(
                    client,
                    "tools/call",
                    {
                        "name": "publish",
                        "arguments": {"channel": "other-chan", "body": "sneak"},
                    },
                    token=tok_ext,
                    req_id=2,
                )
                assert _parse_tool_result(r_forb) == {
                    "ok": False,
                    "error": "forbidden_channel",
                }

                # Invalid channel syntax rejected.
                r_bad_ch = await _rpc_call(
                    client,
                    "tools/call",
                    {
                        "name": "publish",
                        "arguments": {"channel": "../Bad", "body": "x"},
                    },
                    token=tok_ext,
                    req_id=3,
                )
                assert _parse_tool_result(r_bad_ch) == {
                    "ok": False,
                    "error": "invalid_channel",
                }

                # Empty, >16 KiB ASCII, and >16 KiB multi-byte UTF-8 bodies rejected.
                for req_id, bad_body in (
                    (4, ""),
                    (5, "a" * 16_385),
                    (6, "\u00e9" * 9_000),  # 9000 chars, 18000 UTF-8 bytes
                ):
                    r_bad_b = await _rpc_call(
                        client,
                        "tools/call",
                        {
                            "name": "publish",
                            "arguments": {"channel": "partner-updates", "body": bad_body},
                        },
                        token=tok_ext,
                        req_id=req_id,
                    )
                    assert _parse_tool_result(r_bad_b) == {
                        "ok": False,
                        "error": "invalid_body",
                    }

                # Credential-shaped payload refused before DB write + alarm=True.
                fake_gh = "ghp_" + ("A" * 36)
                r_cred = await _rpc_call(
                    client,
                    "tools/call",
                    {
                        "name": "publish",
                        "arguments": {
                            "channel": "partner-updates",
                            "body": f"leak {fake_gh}",
                        },
                    },
                    token=tok_ext,
                    req_id=7,
                )
                d_cred = _parse_tool_result(r_cred)
                assert d_cred["ok"] is False
                assert "credential-shaped value refused" in d_cred["error"]

                # Internal bridge seat WITH allowed_channels reads channel + sees trust boundary metadata.
                r_bridge = await _rpc_call(
                    client,
                    "tools/call",
                    {
                        "name": "read_inbox",
                        "arguments": {
                            "agent": "channel:partner-updates",
                            "unread_only": False,
                        },
                    },
                    token=tok_bridge,
                    req_id=8,
                )
                d_bridge = _parse_tool_result(r_bridge)
                assert d_bridge["ok"] is True
                assert d_bridge["count"] == 1
                msg = d_bridge["messages"][0]
                assert msg["id"] == pub_id
                assert msg["from_agent"] == "ext-partner"
                assert msg["authenticated_from_principal"] == "facade:ext-partner"
                assert msg["client_class"] == "facade"

                # Bridge seat can also fetch single channel message via get_message.
                r_gm_ok = await _rpc_call(
                    client,
                    "tools/call",
                    {"name": "get_message", "arguments": {"message_id": pub_id}},
                    token=tok_bridge,
                    req_id=9,
                )
                d_gm_ok = _parse_tool_result(r_gm_ok)
                assert d_gm_ok["ok"] is True
                assert d_gm_ok["message"]["client_class"] == "facade"

                # Internal seat WITHOUT channel grant is refused on read_inbox and get_message.
                r_other_ri = await _rpc_call(
                    client,
                    "tools/call",
                    {
                        "name": "read_inbox",
                        "arguments": {
                            "agent": "channel:partner-updates",
                            "unread_only": False,
                        },
                    },
                    token=tok_other,
                    req_id=10,
                )
                d_other_ri = _parse_tool_result(r_other_ri)
                assert d_other_ri["ok"] is False
                assert d_other_ri["error"] == "forbidden_channel"

                r_other_gm = await _rpc_call(
                    client,
                    "tools/call",
                    {"name": "get_message", "arguments": {"message_id": pub_id}},
                    token=tok_other,
                    req_id=11,
                )
                assert _parse_tool_result(r_other_gm) == {
                    "ok": False,
                    "error": "forbidden_read",
                }

    try:
        asyncio.run(_run())
        with sqlite3.connect(str(db_path)) as c:
            total_msgs = c.execute(
                "SELECT COUNT(*) FROM messages WHERE thread != 'security-alerts'"
            ).fetchone()[0]
            assert total_msgs == 1
            pres_agents = {
                r[0] for r in c.execute("SELECT agent FROM presence").fetchall()
            }
            assert "ext-partner" not in pres_agents
            assert "channel:partner-updates" not in pres_agents
        audits = _audit_rows(db_path)
        assert any(
            a["tool"] == "publish" and a["auth_result"] == "forbidden_channel"
            for a in audits
        )
        assert any(
            a["tool"] == "publish" and a["auth_result"] == "credential_refused"
            for a in audits
        )
        assert any(
            a["tool"] == "read_inbox" and a["auth_result"] == "forbidden_channel"
            for a in audits
        )
        alarms = _alarm_events(tmp_path / "logs")
        assert any(e.get("auth_result") == "forbidden_channel" for e in alarms)
        assert any(e.get("auth_result") == "credential_refused" for e in alarms)
    finally:
        inst.close()


def test_facade_poll_cursor_issued_at_floor_zero_side_effects_and_isolation(
    tmp_path: Path,
) -> None:
    now = time.time()
    tok_bus, rec_bus, _ = auth_server.mint_token(
        seat="seat-a",
        scope="bus",
        allowed_channels=["partner-updates", "other-chan"],
    )
    tok_ext, rec_ext, _ = auth_server.mint_token(
        seat="ext-partner",
        scope="facade",
        allowed_channels=["partner-updates"],
        allowed_recipients=["seat-a"],
    )
    # Place facade key's issued_at cleanly between pre-issuance and post-issuance rows.
    issued_floor = now + 10.0
    rec_ext["issued_at"] = issued_floor

    reg = _make_registry(tmp_path, [rec_bus, rec_ext])
    db_path = tmp_path / "bus.db"
    inst = auth_server.AuthenticatedBusInstance(
        db_path=db_path,
        auth_keys_path=reg,
        log_dir=_private_dir(tmp_path, "logs"),
    )

    # Seed pre-issuance, private, broadcast, free-text thread spoofing, and post-issuance rows.
    with sqlite3.connect(str(db_path)) as c:
        rows_to_seed = [
            # Pre-issued_at channel message -> MUST be excluded.
            (now - 5.0, "seat-a", "channel:partner-updates", "old", "pre-history", "channel:partner-updates"),
            # Internal DM to another seat -> MUST be excluded.
            (issued_floor + 1.0, "seat-a", "seat-b", "priv", "secret-dm", "internal"),
            # Broadcast inbox -> MUST be excluded.
            (issued_floor + 1.0, "seat-a", "fleet-primary", "bcast", "fleet-only", "fleet-infra"),
            # Free-text thread matching channel name on another seat's inbox -> MUST be excluded.
            (issued_floor + 1.0, "seat-a", "seat-b", "spoof", "do-not-leak", "channel:partner-updates"),
            # Other channel -> MUST be excluded.
            (issued_floor + 1.0, "seat-a", "channel:other-chan", "other", "wrong-channel", "channel:other-chan"),
            # Direct DM to ext-partner on WRONG thread -> MUST be excluded.
            (issued_floor + 1.0, "seat-a", "ext-partner", "wrong", "wrong-thread", "internal-thread"),
            # Visible #1: channel message after issued_at.
            (issued_floor + 2.0, "seat-a", "channel:partner-updates", "c1", "visible-chan-1", "channel:partner-updates"),
            # Visible #2: direct task reply on facade-task:ext-partner after issued_at.
            (issued_floor + 3.0, "seat-a", "ext-partner", "r1", "visible-reply-1", "facade-task:ext-partner"),
            # Visible #3: channel message after issued_at.
            (issued_floor + 4.0, "ext-duet", "channel:partner-updates", "", "visible-chan-2", "channel:partner-updates"),
        ]
        c.executemany(
            "INSERT INTO messages(ts, from_agent, to_agent, subject, body, thread) "
            "VALUES(?,?,?,?,?,?)",
            rows_to_seed,
        )
        c.commit()

    async def _run() -> None:
        app = inst.asgi_app
        async with inst.mcp.session_manager.run():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8765"
            ) as client:
                # Page 1: limit=2 -> first 2 visible items, has_more=True.
                r1 = await _rpc_call(
                    client,
                    "tools/call",
                    {"name": "poll", "arguments": {"cursor": 0, "limit": 2}},
                    token=tok_ext,
                    req_id=1,
                )
                p1 = _parse_tool_result(r1)
                assert p1["ok"] is True
                assert p1["has_more"] is True
                assert [i["body"] for i in p1["items"]] == [
                    "visible-chan-1",
                    "visible-reply-1",
                ]
                assert p1["items"][0]["kind"] == "channel"
                assert p1["items"][0]["channel"] == "partner-updates"
                assert p1["items"][0]["acked"] is False
                assert p1["items"][1]["kind"] == "task_reply"
                assert p1["items"][1]["channel"] is None
                c1 = p1["next_cursor"]
                assert c1 == p1["items"][-1]["id"]

                # Page 2: resume from next_cursor -> 3rd visible item, has_more=False.
                r2 = await _rpc_call(
                    client,
                    "tools/call",
                    {"name": "poll", "arguments": {"cursor": c1, "limit": 2}},
                    token=tok_ext,
                    req_id=2,
                )
                p2 = _parse_tool_result(r2)
                assert p2["ok"] is True
                assert p2["has_more"] is False
                assert [i["body"] for i in p2["items"]] == ["visible-chan-2"]
                c2 = p2["next_cursor"]

                # Page 3: empty catch-up preserves cursor.
                r3 = await _rpc_call(
                    client,
                    "tools/call",
                    {"name": "poll", "arguments": {"cursor": c2, "limit": 20}},
                    token=tok_ext,
                    req_id=3,
                )
                p3 = _parse_tool_result(r3)
                assert p3 == {
                    "ok": True,
                    "items": [],
                    "next_cursor": c2,
                    "has_more": False,
                }

                # Invalid cursor & limit rejected cleanly.
                for req_id, args, exp_err in (
                    (4, {"cursor": -1}, "invalid_cursor"),
                    (5, {"cursor": 2**63}, "invalid_cursor"),
                    (6, {"limit": 0}, "invalid_limit"),
                    (7, {"limit": 51}, "invalid_limit"),
                ):
                    r_bad = await _rpc_call(
                        client,
                        "tools/call",
                        {"name": "poll", "arguments": args},
                        token=tok_ext,
                        req_id=req_id,
                    )
                    assert _parse_tool_result(r_bad) == {"ok": False, "error": exp_err}

                # Bool cursor rejected by StrictInt.
                r_bool = await _rpc_call(
                    client,
                    "tools/call",
                    {"name": "poll", "arguments": {"cursor": True}},
                    token=tok_ext,
                    req_id=8,
                )
                assert r_bool.json()["result"].get("isError") is True

    try:
        asyncio.run(_run())
        # Zero side effects from poll: messages.acked all 0, presence empty, facade_receipts empty.
        with sqlite3.connect(str(db_path)) as c:
            assert c.execute("SELECT COUNT(*) FROM messages WHERE acked != 0").fetchone()[0] == 0
            assert c.execute("SELECT COUNT(*) FROM presence").fetchone()[0] == 0
            assert c.execute("SELECT COUNT(*) FROM facade_receipts").fetchone()[0] == 0
    finally:
        inst.close()


def test_facade_poll_respects_read_byte_budget_and_oversized_stub(
    tmp_path: Path,
) -> None:
    tok_ext, rec_ext, _ = auth_server.mint_token(
        seat="ext-partner",
        scope="facade",
        allowed_channels=["partner-updates"],
    )
    reg = _make_registry(tmp_path, [rec_ext])
    db_path = tmp_path / "bus.db"
    inst = auth_server.AuthenticatedBusInstance(
        db_path=db_path,
        auth_keys_path=reg,
        log_dir=_private_dir(tmp_path, "logs"),
        read_byte_budget=1000,
    )
    now = time.time() + 1.0
    with sqlite3.connect(str(db_path)) as c:
        c.executemany(
            "INSERT INTO messages(ts, from_agent, to_agent, subject, body, thread) "
            "VALUES(?,?,?,?,?,?)",
            [
                (now, "seat-a", "channel:partner-updates", "m1", "a" * 350, "channel:partner-updates"),
                (now, "seat-a", "channel:partner-updates", "m2", "b" * 350, "channel:partner-updates"),
                (now, "seat-a", "channel:partner-updates", "S" * 1500, "c" * 2000, "channel:partner-updates"),
                (now, "seat-a", "channel:partner-updates", "m4", "small", "channel:partner-updates"),
            ],
        )
        c.commit()

    async def _run() -> None:
        app = inst.asgi_app
        async with inst.mcp.session_manager.run():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8765"
            ) as client:
                seen_ids: list[int] = []
                cursor = 0
                for step in range(1, 6):
                    resp = await _rpc_call(
                        client,
                        "tools/call",
                        {"name": "poll", "arguments": {"cursor": cursor, "limit": 10}},
                        token=tok_ext,
                        req_id=step,
                    )
                    page = _parse_tool_result(resp)
                    assert page["ok"] is True
                    assert len(auth_server._mcp_json_bytes(page)) <= 1000
                    for item in page["items"]:
                        seen_ids.append(item["id"])
                    if not page["has_more"]:
                        break
                    assert page["next_cursor"] > cursor
                    cursor = page["next_cursor"]
                assert len(seen_ids) == 4
                assert seen_ids == sorted(set(seen_ids))

    try:
        asyncio.run(_run())
    finally:
        inst.close()


def test_facade_send_task_get_result_lifecycle_and_idor(tmp_path: Path) -> None:
    tok_seat, rec_seat, _ = auth_server.mint_token(seat="seat-a", scope="bus")
    tok_ext1, rec_ext1, _ = auth_server.mint_token(
        seat="ext-partner-1",
        scope="facade",
        allowed_channels=["partner-updates"],
        allowed_recipients=["seat-a"],
    )
    tok_ext2, rec_ext2, _ = auth_server.mint_token(
        seat="ext-partner-2",
        scope="facade",
        allowed_channels=["partner-updates"],
        allowed_recipients=["seat-a"],
    )
    reg = _make_registry(tmp_path, [rec_seat, rec_ext1, rec_ext2])
    db_path = tmp_path / "bus.db"
    inst = auth_server.AuthenticatedBusInstance(
        db_path=db_path,
        auth_keys_path=reg,
        log_dir=_private_dir(tmp_path, "logs"),
    )

    async def _run() -> None:
        app = inst.asgi_app
        async with inst.mcp.session_manager.run():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8765"
            ) as client:
                # Submit task to allowlisted seat-a.
                r_send = await _rpc_call(
                    client,
                    "tools/call",
                    {
                        "name": "send_task",
                        "arguments": {
                            "to_agent": "seat-a",
                            "task": "Summarize open release notes",
                        },
                    },
                    token=tok_ext1,
                    req_id=1,
                )
                d_send = _parse_tool_result(r_send)
                assert d_send["ok"] is True
                assert d_send["status"] == "pending"
                tid = d_send["task_id"]

                # Internal seat sees facade provenance + client_class="facade".
                r_inbox = await _rpc_call(
                    client,
                    "tools/call",
                    {"name": "read_inbox", "arguments": {"agent": "seat-a"}},
                    token=tok_seat,
                    req_id=2,
                )
                d_inbox = _parse_tool_result(r_inbox)
                assert d_inbox["count"] == 1
                m = d_inbox["messages"][0]
                assert m["id"] == tid
                assert m["from_agent"] == "ext-partner-1"
                assert m["thread"] == "facade-task:ext-partner-1"
                assert m["authenticated_from_principal"] == "facade:ext-partner-1"
                assert m["client_class"] == "facade"

                # Status pending -> acked -> done.
                r_pending = await _rpc_call(
                    client,
                    "tools/call",
                    {"name": "get_result", "arguments": {"task_id": tid}},
                    token=tok_ext1,
                    req_id=3,
                )
                assert _parse_tool_result(r_pending) == {
                    "ok": True,
                    "task_id": tid,
                    "status": "pending",
                    "result": None,
                    "done_ts": None,
                }

                await _rpc_call(
                    client,
                    "tools/call",
                    {"name": "ack_message", "arguments": {"message_id": tid}},
                    token=tok_seat,
                    req_id=4,
                )
                r_acked = await _rpc_call(
                    client,
                    "tools/call",
                    {"name": "get_result", "arguments": {"task_id": tid}},
                    token=tok_ext1,
                    req_id=5,
                )
                assert _parse_tool_result(r_acked)["status"] == "acked"

                await _rpc_call(
                    client,
                    "tools/call",
                    {
                        "name": "complete_message",
                        "arguments": {
                            "message_id": tid,
                            "result": "Release notes summarized.",
                        },
                    },
                    token=tok_seat,
                    req_id=6,
                )
                r_done = await _rpc_call(
                    client,
                    "tools/call",
                    {"name": "get_result", "arguments": {"task_id": tid}},
                    token=tok_ext1,
                    req_id=7,
                )
                d_done = _parse_tool_result(r_done)
                assert d_done["ok"] is True
                assert d_done["status"] == "done"
                assert d_done["result"] == "Release notes summarized."
                assert isinstance(d_done["done_ts"], float)

                # Cross-principal IDOR: identical wire shape to non-existent task ID!
                r_idor = await _rpc_call(
                    client,
                    "tools/call",
                    {"name": "get_result", "arguments": {"task_id": tid}},
                    token=tok_ext2,
                    req_id=8,
                )
                r_missing = await _rpc_call(
                    client,
                    "tools/call",
                    {"name": "get_result", "arguments": {"task_id": 999_999}},
                    token=tok_ext2,
                    req_id=9,
                )
                assert _parse_tool_result(r_idor) == {"ok": False, "error": "not_found"}
                assert _parse_tool_result(r_idor) == _parse_tool_result(r_missing)

                # Own channel publish cannot be queried via get_result.
                r_pub = await _rpc_call(
                    client,
                    "tools/call",
                    {
                        "name": "publish",
                        "arguments": {"channel": "partner-updates", "body": "note"},
                    },
                    token=tok_ext1,
                    req_id=10,
                )
                pub_id = _parse_tool_result(r_pub)["message_id"]
                r_pub_res = await _rpc_call(
                    client,
                    "tools/call",
                    {"name": "get_result", "arguments": {"task_id": pub_id}},
                    token=tok_ext1,
                    req_id=11,
                )
                assert _parse_tool_result(r_pub_res) == {
                    "ok": False,
                    "error": "not_found",
                }

                # Forbidden recipients (unlisted seat, broadcast, reserved, self).
                for req_id, target in (
                    (12, "seat-other"),
                    (13, "fleet-primary"),
                    (14, "agent-bus-security"),
                    (15, "ext-partner-1"),
                ):
                    r_forb = await _rpc_call(
                        client,
                        "tools/call",
                        {
                            "name": "send_task",
                            "arguments": {"to_agent": target, "task": "ping"},
                        },
                        token=tok_ext1,
                        req_id=req_id,
                    )
                    assert _parse_tool_result(r_forb) == {
                        "ok": False,
                        "error": "forbidden_recipient",
                    }

                # Credential-shaped task refused before DB write.
                fake_tok = "agentbus_key01." + ("a" * 32)
                r_cred = await _rpc_call(
                    client,
                    "tools/call",
                    {
                        "name": "send_task",
                        "arguments": {"to_agent": "seat-a", "task": f"use {fake_tok}"},
                    },
                    token=tok_ext1,
                    req_id=16,
                )
                d_cred = _parse_tool_result(r_cred)
                assert d_cred["ok"] is False
                assert "credential-shaped value refused" in d_cred["error"]

    try:
        asyncio.run(_run())
        audits = _audit_rows(db_path)
        assert any(
            a["tool"] == "get_result" and a["auth_result"] == "forbidden_task"
            for a in audits
        )
        assert any(
            a["tool"] == "get_result" and a["auth_result"] == "not_found"
            for a in audits
        )
        alarms = _alarm_events(tmp_path / "logs")
        assert any(e.get("auth_result") == "forbidden_task" for e in alarms)
        assert not any(e.get("auth_result") == "not_found" for e in alarms)
    finally:
        inst.close()


def test_facade_ack_items_opt_in_per_principal_receipts_and_anti_oracle(
    tmp_path: Path,
) -> None:
    now = time.time()
    tok_no_ack, rec_no_ack, _ = auth_server.mint_token(
        seat="ext-noack",
        scope="facade",
        allowed_channels=["partner-updates"],
    )
    tok_a, rec_a, _ = auth_server.mint_token(
        seat="ext-a",
        scope="facade",
        allowed_channels=["partner-updates"],
        allowed_tools=sorted(auth_server.FACADE_SCOPE_TOOLS),
    )
    tok_b, rec_b, _ = auth_server.mint_token(
        seat="ext-b",
        scope="facade",
        allowed_channels=["partner-updates"],
        allowed_tools=sorted(auth_server.FACADE_SCOPE_TOOLS),
    )
    floor = now + 10.0
    rec_a["issued_at"] = floor
    rec_b["issued_at"] = floor
    reg = _make_registry(tmp_path, [rec_no_ack, rec_a, rec_b])
    db_path = tmp_path / "bus.db"
    inst = auth_server.AuthenticatedBusInstance(
        db_path=db_path,
        auth_keys_path=reg,
        log_dir=_private_dir(tmp_path, "logs"),
    )

    with sqlite3.connect(str(db_path)) as c:
        pre_id = c.execute(
            "INSERT INTO messages(ts, from_agent, to_agent, subject, body, thread) "
            "VALUES(?,?,?,?,?,?)",
            (now - 5.0, "seat-a", "channel:partner-updates", "", "pre", "channel:partner-updates"),
        ).lastrowid
        priv_id = c.execute(
            "INSERT INTO messages(ts, from_agent, to_agent, subject, body, thread) "
            "VALUES(?,?,?,?,?,?)",
            (floor + 1.0, "seat-a", "seat-b", "", "private", "internal"),
        ).lastrowid
        vis_id = c.execute(
            "INSERT INTO messages(ts, from_agent, to_agent, subject, body, thread) "
            "VALUES(?,?,?,?,?,?)",
            (floor + 2.0, "seat-a", "channel:partner-updates", "", "visible", "channel:partner-updates"),
        ).lastrowid
        c.commit()
    assert isinstance(pre_id, int) and isinstance(priv_id, int) and isinstance(vis_id, int)

    async def _run() -> None:
        app = inst.asgi_app
        async with inst.mcp.session_manager.run():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8765"
            ) as client:
                # Default facade key without ack_items grant is refused.
                r_forb = await _rpc_call(
                    client,
                    "tools/call",
                    {"name": "ack_items", "arguments": {"message_ids": [vis_id]}},
                    token=tok_no_ack,
                    req_id=1,
                )
                assert _parse_tool_result(r_forb) == {
                    "ok": False,
                    "error": "forbidden_tool",
                }

                # ext-a acks visible item + probes pre-issuance, private, and missing IDs.
                r_ack1 = await _rpc_call(
                    client,
                    "tools/call",
                    {
                        "name": "ack_items",
                        "arguments": {
                            "message_ids": [vis_id, pre_id, priv_id, 999_999]
                        },
                    },
                    token=tok_a,
                    req_id=2,
                )
                assert _parse_tool_result(r_ack1) == {
                    "ok": True,
                    "acked_ids": [vis_id],
                    "already_acked_ids": [],
                    "ignored_ids": [pre_id, priv_id, 999_999],
                }

                # Idempotent second ack by ext-a (with duplicate ID in list).
                r_ack2 = await _rpc_call(
                    client,
                    "tools/call",
                    {"name": "ack_items", "arguments": {"message_ids": [vis_id, vis_id]}},
                    token=tok_a,
                    req_id=3,
                )
                assert _parse_tool_result(r_ack2) == {
                    "ok": True,
                    "acked_ids": [],
                    "already_acked_ids": [vis_id],
                    "ignored_ids": [],
                }

                # ext-a sees acked=True; ext-b still sees acked=False on same channel message.
                r_poll_a = await _rpc_call(
                    client,
                    "tools/call",
                    {"name": "poll", "arguments": {"cursor": 0}},
                    token=tok_a,
                    req_id=4,
                )
                r_poll_b = await _rpc_call(
                    client,
                    "tools/call",
                    {"name": "poll", "arguments": {"cursor": 0}},
                    token=tok_b,
                    req_id=5,
                )
                assert _parse_tool_result(r_poll_a)["items"][0]["acked"] is True
                assert _parse_tool_result(r_poll_b)["items"][0]["acked"] is False

    try:
        asyncio.run(_run())
        with sqlite3.connect(str(db_path)) as c:
            # messages.acked MUST remain untouched (0).
            assert c.execute("SELECT acked FROM messages WHERE id=?", (vis_id,)).fetchone()[0] == 0
            # Only ext-a has a receipt row for vis_id.
            receipts = c.execute(
                "SELECT principal_id, message_id FROM facade_receipts"
            ).fetchall()
            assert receipts == [("facade:ext-a", vis_id)]
        audits = _audit_rows(db_path)
        assert any(
            a["tool"] == "ack_items" and a["auth_result"] == "forbidden_ack_item"
            for a in audits
        )
        alarms = _alarm_events(tmp_path / "logs")
        assert any(e.get("auth_result") == "forbidden_ack_item" for e in alarms)
    finally:
        inst.close()


def test_facade_cross_scope_shadow_and_off_fail_closed(tmp_path: Path) -> None:
    tok_bus, rec_bus, _ = auth_server.mint_token(seat="seat-a", scope="bus")
    tok_svc, rec_svc, _ = auth_server.mint_token(
        seat="svc-poller",
        scope="service",
        allowed_tools=sorted(auth_server.POLLER_ALLOWED_TOOLS),
    )
    tok_ext, rec_ext, _ = auth_server.mint_token(
        seat="ext-partner",
        scope="facade",
        allowed_channels=["partner-updates"],
        allowed_recipients=["seat-a"],
    )
    reg = _make_registry(tmp_path, [rec_bus, rec_svc, rec_ext])

    inst_enf = auth_server.AuthenticatedBusInstance(
        db_path=tmp_path / "bus_enf.db",
        auth_keys_path=reg,
        log_dir=_private_dir(tmp_path, "logs-enf"),
    )
    inst_shadow = auth_server.AuthenticatedBusInstance(
        db_path=tmp_path / "bus_shadow.db",
        auth_keys_path=reg,
        mode="shadow",
        insecure_override_until=_iso_utc(time.time() + 3600),
        log_dir=_private_dir(tmp_path, "logs-shadow"),
    )
    inst_off = auth_server.AuthenticatedBusInstance(
        db_path=tmp_path / "bus_off.db",
        auth_keys_path=None,
        mode="off",
        log_dir=_private_dir(tmp_path, "logs-off"),
    )

    async def _run() -> None:
        # 1) bus and service keys cannot call any facade-only tool (even with empty {}).
        app_enf = inst_enf.asgi_app
        async with inst_enf.mcp.session_manager.run():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app_enf),
                base_url="http://127.0.0.1:8765",
            ) as client:
                for tok in (tok_bus, tok_svc):
                    for tool_name in sorted(auth_server.FACADE_ONLY_TOOLS):
                        r = await _rpc_call(
                            client,
                            "tools/call",
                            {"name": tool_name, "arguments": {}},
                            token=tok,
                        )
                        assert _parse_tool_result(r) == {
                            "ok": False,
                            "error": "forbidden_tool",
                        }

                # Facade key cannot call bus tools.
                for bus_tool, args in (
                    ("read_inbox", {"agent": "seat-a"}),
                    (
                        "send_message",
                        {
                            "to_agent": "seat-a",
                            "subject": "s",
                            "body": "b",
                        },
                    ),
                    ("ping", {"agent": "ext-partner"}),
                ):
                    r = await _rpc_call(
                        client,
                        "tools/call",
                        {"name": bus_tool, "arguments": args},
                        token=tok_ext,
                    )
                    assert _parse_tool_result(r)["error"] == "forbidden_tool"

        # 2) Even in temporary shadow mode, facade principal stays enforced on bus tools!
        app_sh = inst_shadow.asgi_app
        async with inst_shadow.mcp.session_manager.run():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app_sh),
                base_url="http://127.0.0.1:8765",
            ) as client:
                r_sh = await _rpc_call(
                    client,
                    "tools/call",
                    {"name": "read_inbox", "arguments": {"agent": "seat-a"}},
                    token=tok_ext,
                )
                assert _parse_tool_result(r_sh)["error"] == "forbidden_tool"

        # 3) In off mode, facade-only tools fail closed with unauthorized.
        app_off = inst_off.asgi_app
        async with inst_off.mcp.session_manager.run():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app_off),
                base_url="http://127.0.0.1:8765",
            ) as client:
                for tool_name in sorted(auth_server.FACADE_ONLY_TOOLS):
                    r = await _rpc_call(
                        client,
                        "tools/call",
                        {"name": tool_name, "arguments": {}},
                    )
                    assert _parse_tool_result(r) == {
                        "ok": False,
                        "error": "unauthorized",
                    }

    try:
        asyncio.run(_run())
    finally:
        inst_enf.close()
        inst_shadow.close()
        inst_off.close()


def test_facade_list_agents_coarse_and_per_key_rate_limit(tmp_path: Path) -> None:
    tok_ext, rec_ext, _ = auth_server.mint_token(
        seat="ext-partner",
        scope="facade",
        allowed_channels=["partner-updates"],
        allowed_recipients=["seat-online", "seat-offline"],
    )
    reg = _make_registry(tmp_path, [rec_ext])
    db_path = tmp_path / "bus.db"
    inst = auth_server.AuthenticatedBusInstance(
        db_path=db_path,
        auth_keys_path=reg,
        log_dir=_private_dir(tmp_path, "logs"),
        per_key_rate_per_sec=0.001,
        per_key_burst=2.0,
    )
    now = time.time()
    with sqlite3.connect(str(db_path)) as c:
        c.executemany(
            "INSERT INTO presence(agent, last_seen, note) VALUES(?,?,?)",
            [
                ("seat-online", now - 10.0, "secret-internal-note"),
                ("seat-secret", now - 5.0, "must-not-appear"),
            ],
        )
        c.commit()

    async def _run() -> None:
        app = inst.asgi_app
        async with inst.mcp.session_manager.run():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8765"
            ) as client:
                r1 = await _rpc_call(
                    client,
                    "tools/call",
                    {"name": "list_agents", "arguments": {}},
                    token=tok_ext,
                    req_id=1,
                )
                d1 = _parse_tool_result(r1)
                assert d1 == {
                    "ok": True,
                    "agents": [
                        {"agent": "seat-offline", "status": "offline"},
                        {"agent": "seat-online", "status": "online"},
                    ],
                }
                # Second call uses burst=2; third call hits per-key 429.
                r2 = await _rpc_call(
                    client,
                    "tools/call",
                    {"name": "whoami", "arguments": {}},
                    token=tok_ext,
                    req_id=2,
                )
                assert r2.status_code == 200
                r3 = await _rpc_call(
                    client,
                    "tools/call",
                    {"name": "whoami", "arguments": {}},
                    token=tok_ext,
                    req_id=3,
                )
                assert r3.status_code == 429
                assert "Retry-After" in r3.headers

    try:
        asyncio.run(_run())
    finally:
        inst.close()


def test_facade_internal_send_channel_cli_mint_and_tiny_budget(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AGENT_BUS_BROADCAST_INBOXES", "fleet-primary")
    reg_dir = _private_dir(tmp_path, "admin-reg")
    creds_parent = _private_dir(tmp_path, "creds")
    reg = reg_dir / "auth_keys.json"
    out_ext = creds_parent / "cred-ext"
    out_bridge = creds_parent / "cred-bridge"
    out_plain = creds_parent / "cred-plain"

    # CLI mint rejects broadcast/self recipients on facade keys and invalid channel on bus keys.
    assert (
        auth_admin.main(
            [
                "--registry",
                str(reg),
                "mint",
                "--scope",
                "facade",
                "--seat",
                "ext-bad",
                "--allow-channel",
                "partner-updates",
                "--allow-recipient",
                "fleet-primary",
                "--output-dir",
                str(creds_parent / "cred-bad-1"),
            ]
        )
        == 1
    )
    assert (
        auth_admin.main(
            [
                "--registry",
                str(reg),
                "mint",
                "--scope",
                "facade",
                "--seat",
                "ext-bad",
                "--allow-channel",
                "partner-updates",
                "--allow-recipient",
                "ext-bad",
                "--output-dir",
                str(creds_parent / "cred-bad-2"),
            ]
        )
        == 1
    )
    assert (
        auth_admin.main(
            [
                "--registry",
                str(reg),
                "mint",
                "--scope",
                "bus",
                "--seat",
                "seat-bad-ch",
                "--machine",
                "fleet-primary",
                "--allow-channel",
                "../Bad",
                "--output-dir",
                str(creds_parent / "cred-bad-3"),
            ]
        )
        == 1
    )

    # Mint valid facade key, internal bridge bus key, and plain bus key via auth_admin CLI.
    assert (
        auth_admin.main(
            [
                "--registry",
                str(reg),
                "mint",
                "--scope",
                "facade",
                "--seat",
                "ext-bridge-test",
                "--allow-channel",
                "partner-updates",
                "--allow-recipient",
                "seat-bridge",
                "--output-dir",
                str(out_ext),
            ]
        )
        == 0
    )
    assert (
        auth_admin.main(
            [
                "--registry",
                str(reg),
                "mint",
                "--scope",
                "bus",
                "--seat",
                "seat-bridge",
                "--machine",
                "fleet-primary",
                "--allow-channel",
                "partner-updates",
                "--output-dir",
                str(out_bridge),
            ]
        )
        == 0
    )
    assert (
        auth_admin.main(
            [
                "--registry",
                str(reg),
                "mint",
                "--scope",
                "bus",
                "--seat",
                "seat-plain",
                "--machine",
                "fleet-primary",
                "--output-dir",
                str(out_plain),
            ]
        )
        == 0
    )
    tok_ext = (out_ext / "bus.token").read_text(encoding="utf-8").strip()
    tok_bridge = (out_bridge / "bus.token").read_text(encoding="utf-8").strip()
    tok_plain = (out_plain / "bus.token").read_text(encoding="utf-8").strip()

    db_path = tmp_path / "bus.db"
    inst = auth_server.AuthenticatedBusInstance(
        db_path=db_path,
        auth_keys_path=reg,
        log_dir=_private_dir(tmp_path, "logs"),
        broadcast_inboxes=["fleet-primary"],
    )

    async def _run_bridge() -> None:
        app = inst.asgi_app
        async with inst.mcp.session_manager.run():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8765"
            ) as client:
                # Plain internal bus seat without allowed_channels cannot post to channel:.
                r_denied = await _rpc_call(
                    client,
                    "tools/call",
                    {
                        "name": "send_message",
                        "arguments": {
                            "from_agent": "seat-plain",
                            "to_agent": "channel:partner-updates",
                            "subject": "Denied note",
                            "body": "unauthorized channel post",
                        },
                    },
                    token=tok_plain,
                    req_id=1,
                )
                assert _parse_tool_result(r_denied)["ok"] is False
                assert _parse_tool_result(r_denied)["error"] == "forbidden_channel"

                # Internal bridge seat WITH allowed_channels can post to channel:.
                r_sent = await _rpc_call(
                    client,
                    "tools/call",
                    {
                        "name": "send_message",
                        "arguments": {
                            "from_agent": "seat-bridge",
                            "to_agent": "channel:partner-updates",
                            "subject": "Bridge note",
                            "body": "Hello from internal bridge",
                        },
                    },
                    token=tok_bridge,
                    req_id=2,
                )
                d_sent = _parse_tool_result(r_sent)
                assert d_sent["ok"] is True

                # Facade principal receives the internal bridge post via poll.
                r_poll = await _rpc_call(
                    client,
                    "tools/call",
                    {"name": "poll", "arguments": {"cursor": 0}},
                    token=tok_ext,
                    req_id=3,
                )
                d_poll = _parse_tool_result(r_poll)
                assert d_poll["ok"] is True
                assert len(d_poll["items"]) == 1
                assert d_poll["items"][0]["id"] == d_sent["message_id"]
                assert d_poll["items"][0]["channel"] == "partner-updates"
                assert d_poll["items"][0]["from_agent"] == "seat-bridge"
                assert d_poll["items"][0]["body"] == "Hello from internal bridge"

    try:
        asyncio.run(_run_bridge())
        alarms = _alarm_events(tmp_path / "logs")
        assert any(e.get("auth_result") == "forbidden_channel" for e in alarms)
    finally:
        inst.close()

    # Tiny read_byte_budget smaller than minimal stub returns read_byte_budget_exceeded.
    inst_tiny = auth_server.AuthenticatedBusInstance(
        db_path=db_path,
        auth_keys_path=reg,
        log_dir=_private_dir(tmp_path, "logs-tiny"),
        broadcast_inboxes=["fleet-primary"],
    )
    inst_tiny.read_byte_budget = 64

    async def _run_tiny() -> None:
        app = inst_tiny.asgi_app
        async with inst_tiny.mcp.session_manager.run():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=app), base_url="http://127.0.0.1:8765"
            ) as client:
                r_tiny = await _rpc_call(
                    client,
                    "tools/call",
                    {"name": "poll", "arguments": {"cursor": 0}},
                    token=tok_ext,
                    req_id=1,
                )
                d_tiny = _parse_tool_result(r_tiny)
                assert d_tiny == {
                    "ok": False,
                    "error": "read_byte_budget_exceeded",
                    "items": [],
                    "next_cursor": 0,
                    "has_more": True,
                }

    try:
        asyncio.run(_run_tiny())
    finally:
        inst_tiny.close()


# ---------------------------------------------------------------------------
# 11. Facade issued_at floor fail-closed validation (mint, reload, SQL helper)
# ---------------------------------------------------------------------------


def test_facade_requires_positive_finite_issued_at_floor(tmp_path: Path) -> None:
    for bad_ts in (0.0, -5.0, float("nan"), float("inf"), True):
        with pytest.raises(ValueError):
            auth_server.mint_token(
                seat="ext-floor-bad",
                scope="facade",
                allowed_channels=["partner-updates"],
                issued_at=bad_ts,  # type: ignore[arg-type]
            )

    _, base_rec, _ = auth_server.mint_token(
        seat="ext-floor-check",
        scope="facade",
        allowed_channels=["partner-updates"],
        allowed_recipients=["seat-target"],
    )

    for label, mutator in (
        ("missing", lambda r: r.pop("issued_at", None)),
        ("null", lambda r: r.__setitem__("issued_at", None)),
        ("zero", lambda r: r.__setitem__("issued_at", 0.0)),
        ("negative", lambda r: r.__setitem__("issued_at", -10.0)),
        ("bool", lambda r: r.__setitem__("issued_at", True)),
    ):
        rec = dict(base_rec)
        mutator(rec)
        reg_dir = _private_dir(tmp_path, f"reg-{label}")
        reg = _make_registry(reg_dir, [rec])
        with pytest.raises(ValueError):
            auth_server.AuthKeyStore(reg, broadcast_inboxes=["fleet-primary"])

    # Verify revoked legacy facade records with missing/zero issued_at still load
    # as revoked history (never bricking startup or CLI list/revoke/rotate).
    for rev_label, rev_mut in (
        ("revoked-missing", lambda r: (r.pop("issued_at", None), r.__setitem__("revoked_at", 1.0))),
        ("revoked-zero", lambda r: (r.__setitem__("issued_at", 0.0), r.__setitem__("revoked_at", 1.0))),
    ):
        rev_rec = dict(base_rec)
        rev_mut(rev_rec)
        rev_dir = _private_dir(tmp_path, f"reg-{rev_label}")
        rev_reg = _make_registry(rev_dir, [rev_rec])
        store_rev = auth_server.AuthKeyStore(rev_reg, broadcast_inboxes=["fleet-primary"])
        assert len(store_rev._records) == 1
        assert auth_admin.main(["--registry", str(rev_reg), "list"]) == 0

    # Channel grant count stays well within SQLite variable limits on mint and load.
    too_many_channels = [f"ch-{i}" for i in range(auth_server._FACADE_MAX_CHANNELS + 1)]
    with pytest.raises(ValueError, match="allowed_channels cannot exceed"):
        auth_server.mint_token(
            seat="ext-too-many",
            scope="facade",
            allowed_channels=too_many_channels,
        )
    rec_many = dict(base_rec)
    rec_many["allowed_channels"] = too_many_channels
    reg_many = _make_registry(_private_dir(tmp_path, "reg-many-live"), [rec_many])
    with pytest.raises(ValueError, match="allowed_channels cannot exceed"):
        auth_server.AuthKeyStore(reg_many, broadcast_inboxes=["fleet-primary"])
    rec_many_rev = dict(rec_many)
    rec_many_rev["revoked_at"] = 1.0
    reg_many_rev = _make_registry(_private_dir(tmp_path, "reg-many-rev"), [rec_many_rev])
    assert (
        len(
            auth_server.AuthKeyStore(
                reg_many_rev, broadcast_inboxes=["fleet-primary"]
            )._records
        )
        == 1
    )

    # Facade keys cannot target another ext-* seat on mint_token or auth_admin mint.
    with pytest.raises(ValueError, match="cannot target facade seat"):
        auth_server.mint_token(
            seat="ext-sender",
            scope="facade",
            allowed_channels=["partner-updates"],
            allowed_recipients=["ext-peer"],
        )

    # Defense-in-depth: _facade_visible_where fails closed on non-positive / non-finite issued_at.
    for bad_floor in (0.0, -1.0, float("nan"), float("inf")):
        synth = auth_server.Principal(
            key_id="ksynth",
            scope="facade",
            principal_id="facade:ext-synth",
            seat="ext-synth",
            principal_kind="facade",
            client_class="facade",
            machine="external",
            roles=frozenset(),
            allowed_tools=frozenset({"poll"}),
            allowed_threads=None,
            allowed_channels=frozenset({"partner-updates"}),
            allowed_recipients=frozenset(),
            issued_at=bad_floor,
        )
        clause, params = auth_server.AuthenticatedBusInstance._facade_visible_where(synth)
        assert clause == "1 = 0"
        assert params == []


# ---------------------------------------------------------------------------
# 12. Security & boundary hardening regressions (review round 2)
# ---------------------------------------------------------------------------


def test_facade_hardening_regressions(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # (a) Legacy facade key with self or ext-* peer in allowed_recipients still loads and
    # rotates cleanly while stripping both from the replacement key.
    _, legacy_rec, _ = auth_server.mint_token(
        seat="ext-legacy",
        scope="facade",
        allowed_channels=["partner-updates"],
        allowed_recipients=["seat-bridge"],
    )
    legacy_rec["allowed_recipients"] = ["ext-legacy", "ext-other-peer", "seat-bridge"]
    reg_rot_dir = _private_dir(tmp_path, "rot-reg")
    reg_rot = reg_rot_dir / "auth_keys.json"
    auth_server.write_auth_keys_file(reg_rot, [legacy_rec])
    store = auth_server.AuthKeyStore(reg_rot, broadcast_inboxes=["fleet-primary"])
    store.reload()
    out_rot = _private_dir(tmp_path, "rot-out") / "ext-legacy"
    rc = auth_admin.main(
        [
            "--registry",
            str(reg_rot),
            "rotate",
            "--seat",
            "ext-legacy",
            "--output-dir",
            str(out_rot),
        ]
    )
    assert rc == 0
    rotated_doc = json.loads(reg_rot.read_text(encoding="utf-8"))
    new_rec = [r for r in rotated_doc["keys"] if r["key_id"] != legacy_rec["key_id"]][0]
    assert new_rec["allowed_recipients"] == ["seat-bridge"]

    # (b) Channel read_inbox fails closed in off/shadow modes; structured denial after tools/list;
    # security alerts never appear in facade poll even if env includes a granted channel;
    # poll respects final-page has_more=False byte budget and advances past oversized from_agent;
    # ack_items commits receipt + forbidden_ack_item audit atomically even if alarm delivery raises.
    monkeypatch.setenv("AGENT_BUS_SECURITY_ALERT_RECIPIENTS", "channel:partner-updates,orchestrator")
    floor = time.time() - 5.0
    tok_ext, rec_ext, _ = auth_server.mint_token(
        seat="ext-hardened",
        scope="facade",
        allowed_channels=["partner-updates"],
        allowed_recipients=["seat-bridge"],
        allowed_tools=sorted(auth_server.FACADE_SCOPE_TOOLS),
        issued_at=floor,
    )
    tok_plain, rec_plain, _ = auth_server.mint_token(
        seat="seat-plain",
        scope="bus",
        machine="fleet-primary",
    )
    tok_bridge, rec_bridge, _ = auth_server.mint_token(
        seat="seat-bridge",
        scope="bus",
        machine="fleet-primary",
        allowed_channels=["partner-updates"],
    )
    # Inject a legacy ext-* peer into rec_ext so runtime send_task rejection is also proven.
    rec_ext["allowed_recipients"] = ["ext-unreachable", "seat-bridge"]
    reg = _make_registry(tmp_path, [rec_ext, rec_plain, rec_bridge])
    db_path = tmp_path / "bus.db"

    # First check read_inbox("channel:partner-updates") is denied in BOTH off and shadow modes
    # for anonymous and ungranted bus callers, while allowed for granted bridge seat.
    for mode in ("off", "shadow"):
        inst_m = auth_server.AuthenticatedBusInstance(
            db_path=db_path,
            auth_keys_path=reg,
            log_dir=_private_dir(tmp_path, f"logs-{mode}"),
            mode=mode,
            broadcast_inboxes=["fleet-primary"],
            insecure_override_until=_iso_utc(time.time() + 3600.0),
        )

        async def _run_mode() -> None:
            async with inst_m.mcp.session_manager.run():
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=inst_m.asgi_app),
                    base_url="http://127.0.0.1:8765",
                ) as client:
                    if mode == "off":
                        # Seed a channel message once via facade publish.
                        rp = await _rpc_call(
                            client,
                            "tools/call",
                            {
                                "name": "publish",
                                "arguments": {
                                    "channel": "partner-updates",
                                    "body": "channel secret",
                                },
                            },
                            token=tok_ext,
                            req_id=1,
                        )
                        assert _parse_tool_result(rp)["ok"] is True
                    # Anonymous read_inbox on channel:* denied
                    r_anon = await _rpc_call(
                        client,
                        "tools/call",
                        {
                            "name": "read_inbox",
                            "arguments": {"agent": "channel:partner-updates"},
                        },
                        token=None,
                        req_id=2,
                    )
                    assert _parse_tool_result(r_anon) == {
                        "ok": False,
                        "error": "unauthorized",
                        "messages": [],
                    }
                    # Ungranted bus seat denied
                    r_plain = await _rpc_call(
                        client,
                        "tools/call",
                        {
                            "name": "read_inbox",
                            "arguments": {"agent": "channel:partner-updates"},
                        },
                        token=tok_plain,
                        req_id=3,
                    )
                    assert _parse_tool_result(r_plain) == {
                        "ok": False,
                        "error": "forbidden_channel",
                        "messages": [],
                    }
                    # Granted bus bridge allowed
                    r_br = await _rpc_call(
                        client,
                        "tools/call",
                        {
                            "name": "read_inbox",
                            "arguments": {"agent": "channel:partner-updates"},
                        },
                        token=tok_bridge,
                        req_id=4,
                    )
                    d_br = _parse_tool_result(r_br)
                    assert d_br["ok"] is True
                    assert len(d_br["messages"]) >= 1

        try:
            asyncio.run(_run_mode())
        finally:
            inst_m.close()

    # Now test structured denial after facade tools/list, security-alert exclusion,
    # exact final-page budget, oversized from_agent stub advancement, and ack_items atomicity.
    inst = auth_server.AuthenticatedBusInstance(
        db_path=db_path,
        auth_keys_path=reg,
        log_dir=_private_dir(tmp_path, "logs-enforce"),
        mode="enforce",
        broadcast_inboxes=["fleet-primary"],
        read_byte_budget=1000,
    )
    # Seed a foreign private row + an oversized-from_agent channel row + an exact-boundary row.
    with sqlite3.connect(str(db_path)) as c:
        cur = c.execute(
            "INSERT INTO messages(ts,from_agent,to_agent,subject,body,thread) VALUES(?,?,?,?,?,?)",
            (time.time(), "seat-plain", "seat-bridge", "private", "secret", "internal"),
        )
        foreign_id = int(cur.lastrowid)
        cur2 = c.execute(
            "INSERT INTO messages(ts,from_agent,to_agent,subject,body,thread) VALUES(?,?,?,?,?,?)",
            (
                time.time() + 0.1,
                "x" * 1500,
                "channel:partner-updates",
                "big-sender",
                "body",
                "channel:partner-updates",
            ),
        )
        oversized_sender_id = int(cur2.lastrowid)
        cur3 = c.execute(
            "INSERT INTO messages(ts,from_agent,to_agent,subject,body,thread) VALUES(?,?,?,?,?,?)",
            (
                time.time() + 0.2,
                "seat-bridge",
                "channel:partner-updates",
                "after-big",
                "ordinary alert-thread body",
                "security-alerts",
            ),
        )
        after_id = int(cur3.lastrowid)
        # Seed a final-page row sized so full page with has_more=True is 1000 bytes
        # and with has_more=False is 1001 bytes (proving poll measures actual has_more).
        boundary_ts = round(time.time() + 0.3, 3)
        boundary_id = after_id + 1
        base_item = {
            "id": boundary_id,
            "ts": boundary_ts,
            "from_agent": "seat-bridge",
            "channel": "partner-updates",
            "kind": "channel",
            "subject": "exact-boundary",
            "body": "",
            "acked": False,
        }
        empty_true_len = len(
            auth_server._mcp_json_bytes(
                {
                    "ok": True,
                    "items": [base_item],
                    "next_cursor": boundary_id,
                    "has_more": True,
                }
            )
        )
        pad_len = 1000 - empty_true_len
        assert pad_len > 0
        boundary_body = "B" * pad_len
        base_item["body"] = boundary_body
        assert (
            len(
                auth_server._mcp_json_bytes(
                    {
                        "ok": True,
                        "items": [base_item],
                        "next_cursor": boundary_id,
                        "has_more": True,
                    }
                )
            )
            == 1000
        )
        assert (
            len(
                auth_server._mcp_json_bytes(
                    {
                        "ok": True,
                        "items": [base_item],
                        "next_cursor": boundary_id,
                        "has_more": False,
                    }
                )
            )
            == 1001
        )
        cur4 = c.execute(
            "INSERT INTO messages(id,ts,from_agent,to_agent,subject,body,thread) VALUES(?,?,?,?,?,?,?)",
            (
                boundary_id,
                boundary_ts,
                "seat-bridge",
                "channel:partner-updates",
                "exact-boundary",
                boundary_body,
                "channel:partner-updates",
            ),
        )
        assert int(cur4.lastrowid) == boundary_id
        c.commit()

    async def _run_enforce() -> None:
        async with inst.mcp.session_manager.run():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=inst.asgi_app),
                base_url="http://127.0.0.1:8765",
            ) as client:
                # 1. Facade lists tools (caches outputSchema on server), then bus calls publish ->
                # must return clean structured forbidden_tool, not Output validation error.
                r_list = await _rpc_call(client, "tools/list", {}, token=tok_ext, req_id=10)
                assert r_list.status_code == 200
                r_deny = await _rpc_call(
                    client,
                    "tools/call",
                    {
                        "name": "publish",
                        "arguments": {"channel": "partner-updates", "body": "nope"},
                    },
                    token=tok_plain,
                    req_id=11,
                )
                assert r_deny.status_code == 200
                assert _parse_tool_result(r_deny) == {
                    "ok": False,
                    "error": "forbidden_tool",
                }

                # 2. Foreign get_result triggers security alert, but alert MUST NOT land in
                # channel:partner-updates or appear in facade poll.
                r_for = await _rpc_call(
                    client,
                    "tools/call",
                    {"name": "get_result", "arguments": {"task_id": foreign_id}},
                    token=tok_ext,
                    req_id=12,
                )
                assert _parse_tool_result(r_for) == {"ok": False, "error": "not_found"}

                # 2b. send_task rejects an ext-* facade recipient even if present on a legacy key.
                r_ext_dst = await _rpc_call(
                    client,
                    "tools/call",
                    {
                        "name": "send_task",
                        "arguments": {"to_agent": "ext-unreachable", "task": "hello"},
                    },
                    token=tok_ext,
                    req_id=13,
                )
                assert _parse_tool_result(r_ext_dst) == {
                    "ok": False,
                    "error": "forbidden_recipient",
                }

                # 2c. ack_items rejects a stringified array before FastMCP can coerce it.
                r_str_ids = await _rpc_call(
                    client,
                    "tools/call",
                    {
                        "name": "ack_items",
                        "arguments": {"message_ids": f"[{after_id}]"},
                    },
                    token=tok_ext,
                    req_id=14,
                )
                assert r_str_ids.status_code == 200
                body_str_ids = r_str_ids.json()
                assert body_str_ids.get("result", {}).get("isError") is True

                # 3. Poll advances across oversized_sender_id via from_agent_truncated stub,
                # delivers ordinary channel row with thread='security-alerts' (after_id),
                # returns a <=1000 byte stub for the exact 1000/1001 final-page boundary row,
                # and never returns any system:agent-bus-security row.
                cursor = 0
                seen_ids: list[int] = []
                saw_truncated_sender = False
                saw_boundary_stub = False
                for step in range(10):
                    rp = await _rpc_call(
                        client,
                        "tools/call",
                        {"name": "poll", "arguments": {"cursor": cursor, "limit": 50}},
                        token=tok_ext,
                        req_id=20 + step,
                    )
                    dp = _parse_tool_result(rp)
                    assert dp["ok"] is True
                    assert len(auth_server._mcp_json_bytes(dp)) <= 1000
                    for it in dp["items"]:
                        assert it["from_agent"] != "agent-bus-security"
                        seen_ids.append(it["id"])
                        if it["id"] == oversized_sender_id:
                            assert it.get("from_agent_truncated") is True
                            saw_truncated_sender = True
                        if it["id"] == boundary_id:
                            assert it.get("body_truncated") is True
                            assert dp["has_more"] is False
                            assert dp["next_cursor"] == boundary_id
                            saw_boundary_stub = True
                    cursor = dp["next_cursor"]
                    if not dp["has_more"]:
                        break
                assert saw_truncated_sender is True
                assert after_id in seen_ids
                assert saw_boundary_stub is True

                # 4a. Failing the forbidden_ack_item audit insert MUST roll back the receipt
                # write in the same SQLite transaction (zero rows persisted in facade_receipts).
                with sqlite3.connect(str(db_path)) as c_trig:
                    c_trig.execute(
                        "CREATE TRIGGER fail_forbidden_ack_audit "
                        "BEFORE INSERT ON auth_audit "
                        "WHEN NEW.auth_result = 'forbidden_ack_item' "
                        "BEGIN SELECT RAISE(ABORT, 'simulated audit insert failure'); END"
                    )
                    c_trig.commit()
                r_ack_fail = await _rpc_call(
                    client,
                    "tools/call",
                    {
                        "name": "ack_items",
                        "arguments": {"message_ids": [after_id, foreign_id]},
                    },
                    token=tok_ext,
                    req_id=39,
                )
                assert r_ack_fail.status_code == 200
                assert r_ack_fail.json().get("result", {}).get("isError") is True
                with sqlite3.connect(str(db_path)) as c_trig:
                    rc_count = c_trig.execute(
                        "SELECT COUNT(*) FROM facade_receipts WHERE message_id=?",
                        (after_id,),
                    ).fetchone()[0]
                    assert rc_count == 0
                    c_trig.execute("DROP TRIGGER fail_forbidden_ack_audit")
                    c_trig.commit()

                # 4b. ack_items with 1 visible + 1 foreign ID commits receipt and forbidden audit
                # atomically even when post-commit alarm emission raises.
                orig_emit = inst.emit_audit_log

                def _flaky_emit(row: dict[str, Any], **kwargs: Any) -> None:
                    if kwargs.get("alarm"):
                        raise OSError("simulated alarm disk error")
                    orig_emit(row, **kwargs)

                monkeypatch.setattr(inst, "emit_audit_log", _flaky_emit)
                r_ack = await _rpc_call(
                    client,
                    "tools/call",
                    {
                        "name": "ack_items",
                        "arguments": {"message_ids": [after_id, foreign_id]},
                    },
                    token=tok_ext,
                    req_id=40,
                )
                d_ack = _parse_tool_result(r_ack)
                assert d_ack == {
                    "ok": True,
                    "acked_ids": [after_id],
                    "already_acked_ids": [],
                    "ignored_ids": [foreign_id],
                }

    try:
        asyncio.run(_run_enforce())
    finally:
        inst.close()

    # Verify forbidden_ack_item row was atomically committed in auth_audit.
    with sqlite3.connect(str(db_path)) as c:
        c.row_factory = sqlite3.Row
        rows = c.execute(
            "SELECT auth_result, target_message_id FROM auth_audit WHERE tool='ack_items'"
        ).fetchall()
    assert any(
        r["auth_result"] == "forbidden_ack_item" and r["target_message_id"] == foreign_id
        for r in rows
    )


def test_round3_review_folds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """Verify round-3 CodeRabbit review folds on bus channel cap, get_message grant,
    facade list_agents ext-* exclusion, and legacy facade registry error codes."""
    monkeypatch.setenv("AGENT_BUS_BROADCAST_INBOXES", "fleet-primary")
    monkeypatch.setenv("AGENT_BUS_DEFAULT_MACHINE", "fleet-primary")

    # 1. 257-channel bus key mints and rotates cleanly; facade key with 257 channels is rejected.
    many_channels = [f"ch-{i}" for i in range(257)]
    _, rec_bus_many, _ = auth_server.mint_token(
        seat="seat-many-ch",
        scope="bus",
        machine="fleet-primary",
        allowed_channels=many_channels,
    )
    assert len(rec_bus_many["allowed_channels"]) == 257
    reg_rotate = _make_registry(_private_dir(tmp_path, "rot"), [rec_bus_many])
    rot_out = _private_dir(tmp_path, "rot-parent") / "rot-out"
    rc_rot = auth_admin.main(
        [
            "--registry",
            str(reg_rotate),
            "rotate",
            "--seat",
            "seat-many-ch",
            "--output-dir",
            str(rot_out),
        ]
    )
    assert rc_rot == 0
    _ = capsys.readouterr()

    with pytest.raises(ValueError, match="256"):
        auth_server.mint_token(
            seat="ext-too-many",
            scope="facade",
            allowed_channels=many_channels,
        )

    # 2. get_message on a channel row requires "get_message" tool grant even in off/shadow modes,
    #    while preserving default-seat lookup for a bridge key with both grants.
    floor = time.time() - 5.0
    tok_ext, rec_ext, _ = auth_server.mint_token(
        seat="ext-r3",
        scope="facade",
        allowed_channels=["shared-ch"],
        allowed_recipients=["seat-bridge"],
        issued_at=floor,
    )
    # Inject a legacy ext-* peer to verify list_agents excludes it just like send_task.
    rec_ext["allowed_recipients"] = ["ext-unreachable", "seat-bridge"]

    tok_no_gm, rec_no_gm, _ = auth_server.mint_token(
        seat="seat-no-gm",
        scope="bus",
        machine="fleet-primary",
        allowed_channels=["shared-ch"],
        allowed_tools=["whoami", "read_inbox"],
    )
    tok_bridge, rec_bridge, _ = auth_server.mint_token(
        seat="seat-bridge",
        scope="bus",
        machine="fleet-primary",
        allowed_channels=["shared-ch"],
    )
    r3_dir = _private_dir(tmp_path, "r3")
    reg = _make_registry(r3_dir, [rec_ext, rec_no_gm, rec_bridge])
    db_path = r3_dir / "bus.db"
    channel_msg_id: int | None = None

    for mode in ("off", "shadow"):
        inst = auth_server.AuthenticatedBusInstance(
            db_path=db_path,
            auth_keys_path=reg,
            log_dir=_private_dir(r3_dir, f"logs-{mode}"),
            mode=mode,
            broadcast_inboxes=["fleet-primary"],
            insecure_override_until=_iso_utc(time.time() + 3600.0),
        )

        async def _run_mode() -> None:
            nonlocal channel_msg_id
            async with inst.mcp.session_manager.run():
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=inst.asgi_app),
                    base_url="http://127.0.0.1:8765",
                ) as client:
                    if channel_msg_id is None:
                        rp = await _rpc_call(
                            client,
                            "tools/call",
                            {
                                "name": "publish",
                                "arguments": {
                                    "channel": "shared-ch",
                                    "body": "channel payload",
                                },
                            },
                            token=tok_ext,
                            req_id=1,
                        )
                        dp = _parse_tool_result(rp)
                        assert dp["ok"] is True
                        channel_msg_id = int(dp["message_id"])

                        # 3. Facade list_agents excludes legacy ext-* peer, keeps valid internal peer.
                        rl = await _rpc_call(
                            client,
                            "tools/call",
                            {"name": "list_agents", "arguments": {}},
                            token=tok_ext,
                            req_id=2,
                        )
                        dl = _parse_tool_result(rl)
                        assert dl["ok"] is True
                        assert [a["agent"] for a in dl["agents"]] == ["seat-bridge"]

                    # Bus key with channel grant but WITHOUT get_message tool grant is denied.
                    r_denied = await _rpc_call(
                        client,
                        "tools/call",
                        {
                            "name": "get_message",
                            "arguments": {"message_id": channel_msg_id},
                        },
                        token=tok_no_gm,
                        req_id=3,
                    )
                    assert _parse_tool_result(r_denied) == {
                        "ok": False,
                        "error": "forbidden_read",
                    }

                    # Bridge key with BOTH channel grant and get_message succeeds using default seat.
                    r_ok = await _rpc_call(
                        client,
                        "tools/call",
                        {
                            "name": "get_message",
                            "arguments": {"message_id": channel_msg_id},
                        },
                        token=tok_bridge,
                        req_id=4,
                    )
                    d_ok = _parse_tool_result(r_ok)
                    assert d_ok["ok"] is True
                    assert d_ok["message"]["body"] == "channel payload"

        try:
            asyncio.run(_run_mode())
        finally:
            inst.close()

    # 4. Legacy non-revoked facade records report key_id + fixed reason code in auth_admin CLI.
    for label, mutate, expected_reason in (
        (
            "missing-ts",
            lambda r: r.pop("issued_at", None),
            "facade_missing_issued_at",
        ),
        (
            "too-many-ch",
            lambda r: r.__setitem__("allowed_channels", [f"c-{i}" for i in range(257)]),
            "facade_too_many_channels",
        ),
    ):
        _, rec_bad, _ = auth_server.mint_token(
            seat=f"ext-{label}",
            scope="facade",
            allowed_channels=["c-0"],
            issued_at=floor,
        )
        mutate(rec_bad)
        bad_reg = _make_registry(_private_dir(tmp_path, label), [rec_bad])
        rc_bad = auth_admin.main(["--registry", str(bad_reg), "list"])
        err = capsys.readouterr().err
        assert rc_bad == 1
        assert f"key_id={rec_bad['key_id']}" in err
        assert f"reason={expected_reason}" in err
        assert str(bad_reg) not in err
