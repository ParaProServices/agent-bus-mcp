# SPDX-License-Identifier: Apache-2.0
"""Regression tests for Issue #40: bounded-chunk body recovery for truncated facade poll stubs."""

from __future__ import annotations

import asyncio
import contextlib
import json
import sqlite3
import time
from pathlib import Path
from typing import Any

import httpx
import pytest

from agent_bus_mcp import auth_admin, auth_server
from agent_bus_mcp.auth_server import _mcp_json_bytes


def _private_dir(root: Path, name: str) -> Path:
    d = root / name
    auth_server._mkdir_private_ancestors(d)
    return d


def _make_registry(root: Path, records: list[dict[str, Any]]) -> Path:
    reg = _private_dir(root, "auth") / "auth_keys.json"
    auth_server.write_auth_keys_file(reg, records)
    return reg


async def _rpc_call(
    client: httpx.AsyncClient,
    method: str,
    params: dict[str, Any] | None = None,
    *,
    token: str | None = None,
    req_id: int = 1,
) -> httpx.Response:
    headers = {
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
    }
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    payload: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        payload["params"] = params
    return await client.post("/mcp", headers=headers, json=payload)


def _parse_tool_result(resp: httpx.Response) -> dict[str, Any]:
    assert resp.status_code == 200, (resp.status_code, resp.text)
    body = resp.json()
    assert "result" in body, body
    content = body["result"]["content"]
    assert content and content[0]["type"] == "text", body
    return json.loads(content[0]["text"])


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


def test_facade_read_item_chunk_recovers_truncated_channel_and_task_reply_bodies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """With the minimum 1,000-byte read_byte_budget, poll emits body_truncated stubs
    for long channel + task-reply messages, and read_item_chunk recovers both bodies
    byte-for-byte in bounded chunks (including 4-byte emoji, CJK, and JSON escapes)."""
    monkeypatch.setenv("AGENT_BUS_BROADCAST_INBOXES", "fleet-primary")
    monkeypatch.setenv("AGENT_BUS_DEFAULT_MACHINE", "fleet-primary")
    monkeypatch.setenv("AGENT_BUS_SECURITY_ALERT_RECIPIENTS", "orchestrator")

    floor = time.time() - 5.0
    tok_ext, rec_ext, _ = auth_server.mint_token(
        seat="ext-chunk",
        scope="facade",
        allowed_channels=["partner-updates"],
        allowed_recipients=["seat-bridge"],
        issued_at=floor,
    )
    tok_bus, rec_bus, _ = auth_server.mint_token(
        seat="seat-bridge",
        scope="bus",
        machine="fleet-primary",
        issued_at=floor,
    )
    reg = _make_registry(tmp_path, [rec_ext, rec_bus])
    db_path = tmp_path / "bus.db"
    log_dir = _private_dir(tmp_path, "logs")
    budget = 1_000
    inst = auth_server.AuthenticatedBusInstance(
        db_path=db_path,
        auth_keys_path=reg,
        log_dir=log_dir,
        mode="enforce",
        broadcast_inboxes=["fleet-primary"],
        read_byte_budget=budget,
        alarm_window_seconds=0.0,
    )

    # Mixed ASCII, 4-byte emoji, 3-byte CJK, quotes, newlines, and control char (\x07 -> \u0007).
    channel_body = (
        'alpha-"quoted"\n' + ("\U0001f525" * 120) + ("\u4e2d" * 150) + ("\x07" * 60) + ("z" * 1_400)
    )
    reply_body = "task-reply-head\n" + ("\U0001f680" * 140) + ('\\"escaped\\"' * 90) + ("r" * 1_100)
    assert len(channel_body.encode("utf-8")) > budget
    assert len(reply_body.encode("utf-8")) > budget

    async def _run() -> None:
        async with inst.mcp.session_manager.run():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=inst.asgi_app),
                base_url="http://127.0.0.1:8765",
            ) as client:
                pub = await _call_tool(
                    client,
                    tok_ext,
                    "publish",
                    {"channel": "partner-updates", "body": channel_body},
                    1,
                )
                assert pub["ok"] is True
                ch_mid = pub["message_id"]

                # External facade seat first dispatches a task to seat-bridge so the reply is authorized.
                task = await _call_tool(
                    client,
                    tok_ext,
                    "send_task",
                    {"to_agent": "seat-bridge", "task": "prepare chunked reply"},
                    2,
                )
                assert task["ok"] is True

                # Internal seat posts a large direct task reply + an empty-body channel message.
                rep = await _call_tool(
                    client,
                    tok_bus,
                    "send_message",
                    {
                        "from_agent": "seat-bridge",
                        "to_agent": "ext-chunk",
                        "subject": "task reply",
                        "body": reply_body,
                        "thread": "facade-task:ext-chunk",
                    },
                    3,
                )
                assert rep["ok"] is True
                rep_mid = rep["message_id"]

                with contextlib.closing(sqlite3.connect(str(db_path))) as c:
                    cur = c.execute(
                        "INSERT INTO messages(ts, from_agent, to_agent, subject, body, thread) "
                        "VALUES(?,?,?,?,?,?)",
                        (time.time(), "seat-bridge", "channel:partner-updates", "empty", "", ""),
                    )
                    empty_mid = int(cur.lastrowid)
                    c.commit()

                # Poll sees truncated stubs for both long messages and keeps cursor advancing.
                p1 = await _call_tool(client, tok_ext, "poll", {"cursor": 0, "limit": 10}, 4)
                assert p1["ok"] is True
                assert len(p1["items"]) == 1
                assert p1["items"][0]["id"] == ch_mid
                assert p1["items"][0]["body_truncated"] is True
                assert p1["items"][0]["body"] == ""
                assert p1["items"][0]["body_chars"] == len(channel_body)

                p2 = await _call_tool(
                    client,
                    tok_ext,
                    "poll",
                    {"cursor": p1["next_cursor"], "limit": 10},
                    5,
                )
                assert p2["ok"] is True
                assert len(p2["items"]) == 1
                assert p2["items"][0]["id"] == rep_mid
                assert p2["items"][0]["body_truncated"] is True
                assert p2["items"][0]["body"] == ""
                assert p2["items"][0]["body_chars"] == len(reply_body)

                # Recover both full bodies via read_item_chunk and verify strict budget & fidelity.
                req_id = 10
                for mid, expected_body, expected_kind, expected_ch in (
                    (ch_mid, channel_body, "channel", "partner-updates"),
                    (rep_mid, reply_body, "task_reply", None),
                ):
                    offset = 0
                    pieces: list[str] = []
                    chunks_seen = 0
                    while True:
                        req_id += 1
                        res = await _call_tool(
                            client,
                            tok_ext,
                            "read_item_chunk",
                            {"message_id": mid, "offset": offset},
                            req_id,
                        )
                        assert res["ok"] is True, res
                        assert len(_mcp_json_bytes(res)) <= budget
                        assert res["message_id"] == mid
                        assert res["kind"] == expected_kind
                        assert res["channel"] == expected_ch
                        assert res["offset"] == offset
                        assert res["body_chars"] == len(expected_body)
                        assert res["next_offset"] > offset
                        assert res["next_offset"] == offset + len(res["chunk"])
                        pieces.append(res["chunk"])
                        chunks_seen += 1
                        offset = res["next_offset"]
                        if not res["has_more"]:
                            break
                    assert chunks_seen >= 2
                    assert offset == len(expected_body)
                    assert "".join(pieces) == expected_body

                    # Reading at exact EOF is idempotent and returns empty chunk.
                    req_id += 1
                    eof = await _call_tool(
                        client,
                        tok_ext,
                        "read_item_chunk",
                        {"message_id": mid, "offset": len(expected_body)},
                        req_id,
                    )
                    assert eof["ok"] is True
                    assert eof["chunk"] == ""
                    assert eof["offset"] == len(expected_body)
                    assert eof["next_offset"] == len(expected_body)
                    assert eof["has_more"] is False

                    # Reading past EOF returns offset_out_of_range.
                    req_id += 1
                    past = await _call_tool(
                        client,
                        tok_ext,
                        "read_item_chunk",
                        {"message_id": mid, "offset": len(expected_body) + 1},
                        req_id,
                    )
                    assert past["ok"] is False
                    assert past["error"] == "offset_out_of_range"
                    assert past["body_chars"] == len(expected_body)

                # Optional max_chars clamps chunk length cleanly.
                capped = await _call_tool(
                    client,
                    tok_ext,
                    "read_item_chunk",
                    {"message_id": ch_mid, "offset": 5, "max_chars": 25},
                    100,
                )
                assert capped["ok"] is True
                assert capped["chunk"] == channel_body[5:30]
                assert capped["offset"] == 5
                assert capped["next_offset"] == 30
                assert capped["has_more"] is True

                # Empty-body visible message succeeds at offset=0.
                empty_res = await _call_tool(
                    client,
                    tok_ext,
                    "read_item_chunk",
                    {"message_id": empty_mid, "offset": 0},
                    101,
                )
                assert empty_res["ok"] is True
                assert empty_res["chunk"] == ""
                assert empty_res["body_chars"] == 0
                assert empty_res["next_offset"] == 0
                assert empty_res["has_more"] is False

    try:
        asyncio.run(_run())
    finally:
        inst.close()


def test_facade_read_item_chunk_enforces_visibility_issued_at_and_anti_oracle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Probing non-visible messages (internal, other channel, pre-issued_at, other
    facade principal's task reply) returns the exact same not_found wire reply as a
    missing ID, routes forbidden_read alerts to auth_alerts (never messages), and
    preserves anti-oracle behavior even when alarm emission fails."""
    monkeypatch.setenv("AGENT_BUS_BROADCAST_INBOXES", "fleet-primary")
    monkeypatch.setenv("AGENT_BUS_DEFAULT_MACHINE", "fleet-primary")
    monkeypatch.setenv("AGENT_BUS_SECURITY_ALERT_RECIPIENTS", "orchestrator")

    base_ts = time.time() - 10.0
    tok_bus, rec_bus, _ = auth_server.mint_token(
        seat="seat-bridge",
        scope="bus",
        machine="fleet-primary",
        issued_at=base_ts,
    )
    tok_ext, rec_ext, _ = auth_server.mint_token(
        seat="ext-probe",
        scope="facade",
        allowed_channels=["partner-updates"],
        allowed_recipients=["seat-bridge"],
        issued_at=base_ts + 5.0,
    )
    reg = _make_registry(tmp_path, [rec_bus, rec_ext])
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

    # Seed four non-visible messages directly in SQLite:
    # 1) internal seat message
    # 2) non-allowlisted channel message
    # 3) allowlisted channel message strictly BEFORE ext-probe.issued_at
    # 4) another facade principal's task reply
    with contextlib.closing(sqlite3.connect(str(db_path))) as c:
        rows_to_insert = [
            (base_ts + 6.0, "seat-bridge", "seat-internal", "s1", "internal-secret", "t1"),
            (base_ts + 6.0, "seat-bridge", "channel:secret-ch", "s2", "secret-chan-body", "t2"),
            (base_ts + 1.0, "seat-bridge", "channel:partner-updates", "s3", "pre-floor-body", "t3"),
            (
                base_ts + 6.0,
                "seat-bridge",
                "ext-other",
                "s4",
                "other-facade-reply",
                "facade-task:ext-other",
            ),
        ]
        seeded_ids: list[int] = []
        for ts_v, fa, ta, subj, body, thr in rows_to_insert:
            cur = c.execute(
                "INSERT INTO messages(ts, from_agent, to_agent, subject, body, thread) "
                "VALUES(?,?,?,?,?,?)",
                (ts_v, fa, ta, subj, body, thr),
            )
            seeded_ids.append(int(cur.lastrowid))
        c.commit()
        max_id_before = c.execute("SELECT MAX(id) FROM messages").fetchone()[0]

    async def _run() -> None:
        async with inst.mcp.session_manager.run():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=inst.asgi_app),
                base_url="http://127.0.0.1:8765",
            ) as client:
                missing_reply = await _call_tool(
                    client,
                    tok_ext,
                    "read_item_chunk",
                    {"message_id": 999_999, "offset": 0},
                    1,
                )
                assert missing_reply == {"ok": False, "error": "not_found"}

                for idx, forbidden_mid in enumerate(seeded_ids, start=2):
                    probe_reply = await _call_tool(
                        client,
                        tok_ext,
                        "read_item_chunk",
                        {"message_id": forbidden_mid, "offset": 0},
                        idx,
                    )
                    assert probe_reply == missing_reply

                # Probe did NOT advance messages AUTOINCREMENT sequence (Issue #41 parity).
                with contextlib.closing(sqlite3.connect(str(db_path))) as c:
                    max_id_after = c.execute("SELECT MAX(id) FROM messages").fetchone()[0]
                    forbidden_audits = c.execute(
                        "SELECT target_message_id FROM auth_audit "
                        "WHERE tool='read_item_chunk' AND auth_result='forbidden_read' "
                        "ORDER BY id ASC"
                    ).fetchall()
                    alert_rows = c.execute(
                        "SELECT recipient, auth_result, target_message_id FROM auth_alerts "
                        "WHERE auth_result='forbidden_read' ORDER BY id ASC"
                    ).fetchall()
                assert max_id_after == max_id_before
                assert [r[0] for r in forbidden_audits] == seeded_ids
                assert len(alert_rows) == len(seeded_ids)
                assert {r[0] for r in alert_rows} == {"orchestrator"}

                # Inject alarm delivery failure -> wire reply must remain identical not_found.
                def _boom(*args: Any, **kwargs: Any) -> None:
                    raise OSError("simulated alarm write failure")

                monkeypatch.setattr(inst, "emit_audit_log", _boom)
                fail_probe = await _call_tool(
                    client,
                    tok_ext,
                    "read_item_chunk",
                    {"message_id": seeded_ids[0], "offset": 0},
                    20,
                )
                assert fail_probe == missing_reply

    try:
        asyncio.run(_run())
    finally:
        inst.close()


def test_facade_read_item_chunk_validation_zero_progress_and_rate_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Bad inputs fail closed, tiny budget returns read_byte_budget_exceeded instead of
    zero-progress empty chunk, and per-key rate limiting gates chunk reads."""
    monkeypatch.setenv("AGENT_BUS_BROADCAST_INBOXES", "fleet-primary")
    monkeypatch.setenv("AGENT_BUS_DEFAULT_MACHINE", "fleet-primary")
    monkeypatch.setenv("AGENT_BUS_SECURITY_ALERT_RECIPIENTS", "")

    floor = time.time() - 5.0
    tok_ext, rec_ext, _ = auth_server.mint_token(
        seat="ext-val",
        scope="facade",
        allowed_channels=["partner-updates"],
        allowed_recipients=["seat-bridge"],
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
        per_key_rate_per_sec=2.0,
        per_key_burst=16,
    )

    async def _run() -> None:
        async with inst.mcp.session_manager.run():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=inst.asgi_app),
                base_url="http://127.0.0.1:8765",
            ) as client:
                pub = await _call_tool(
                    client,
                    tok_ext,
                    "publish",
                    {"channel": "partner-updates", "body": "hello world"},
                    1,
                )
                assert pub["ok"] is True
                mid = pub["message_id"]

                # Extra unknown argument is rejected by strict facade schema gate.
                r_extra = await _rpc_call(
                    client,
                    "tools/call",
                    {
                        "name": "read_item_chunk",
                        "arguments": {"message_id": mid, "offset": 0, "agent": "seat-a"},
                    },
                    token=tok_ext,
                    req_id=2,
                )
                assert r_extra.status_code == 200
                extra_body = r_extra.json()
                assert (
                    extra_body.get("result", {}).get("isError") is True
                    or _parse_tool_result(r_extra)["ok"] is False
                )

                # Explicit null max_chars is accepted and matches schema.
                null_max = await _call_tool(
                    client,
                    tok_ext,
                    "read_item_chunk",
                    {"message_id": mid, "offset": 0, "max_chars": None},
                    9,
                )
                assert null_max["ok"] is True
                assert null_max["chunk"] == "hello world"
                assert null_max["has_more"] is False

                # Invalid message_id / offset / max_chars (including booleans) fail closed.
                for idx, bad_args in enumerate(
                    (
                        {"message_id": 0},
                        {"message_id": -3},
                        {"message_id": True},
                        {"message_id": 2**63},
                        {"message_id": mid, "offset": -1},
                        {"message_id": mid, "offset": False},
                        {"message_id": mid, "offset": 2**63},
                        {"message_id": mid, "max_chars": 0},
                        {"message_id": mid, "max_chars": -1},
                        {"message_id": mid, "max_chars": True},
                        {"message_id": mid, "max_chars": auth_server._FACADE_MAX_BODY_BYTES + 1},
                    ),
                    start=10,
                ):
                    r = await _rpc_call(
                        client,
                        "tools/call",
                        {"name": "read_item_chunk", "arguments": bad_args},
                        token=tok_ext,
                        req_id=idx,
                    )
                    assert r.status_code == 200
                    body = r.json()
                    if "result" in body and body["result"].get("isError"):
                        continue
                    parsed = _parse_tool_result(r)
                    assert parsed["ok"] is False, (bad_args, parsed)

                # Zero-progress guard: test BOTH a tiny budget smaller than the empty
                # envelope AND the exact boundary where the empty envelope fits while
                # a 1-char chunk exceeds budget (exercising remaining > 0 and lo == 0).
                empty_env_len = len(
                    _mcp_json_bytes(
                        {
                            "ok": True,
                            "message_id": mid,
                            "channel": "partner-updates",
                            "kind": "channel",
                            "offset": 0,
                            "next_offset": 0,
                            "body_chars": len("hello world"),
                            "has_more": True,
                            "chunk": "",
                        }
                    )
                )
                orig_budget = inst.read_byte_budget
                try:
                    for req_id, tight_budget in ((30, 100), (31, empty_env_len)):
                        inst.read_byte_budget = tight_budget
                        too_small = await _call_tool(
                            client,
                            tok_ext,
                            "read_item_chunk",
                            {"message_id": mid, "offset": 0},
                            req_id,
                        )
                        assert too_small["ok"] is False
                        assert too_small["error"] == "read_byte_budget_exceeded"
                finally:
                    inst.read_byte_budget = orig_budget

                # Per-key rate limiter triggers HTTP 429 on burst chunk reads.
                hit_429 = False
                for idx in range(40, 65):
                    resp = await _rpc_call(
                        client,
                        "tools/call",
                        {"name": "read_item_chunk", "arguments": {"message_id": mid}},
                        token=tok_ext,
                        req_id=idx,
                    )
                    if resp.status_code == 429:
                        assert resp.headers.get("retry-after") == "1"
                        hit_429 = True
                        break
                assert hit_429, "expected per-key HTTP 429 rate limit on burst read_item_chunk"

    try:
        asyncio.run(_run())
    finally:
        inst.close()


def test_facade_read_item_chunk_schema_annotations_and_least_privilege(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Default facade keys include read_item_chunk with read-only annotations and
    untrusted-input framing; keys minted without read_item_chunk and bus keys are denied."""
    monkeypatch.setenv("AGENT_BUS_BROADCAST_INBOXES", "fleet-primary")
    monkeypatch.setenv("AGENT_BUS_DEFAULT_MACHINE", "fleet-primary")
    monkeypatch.setenv("AGENT_BUS_SECURITY_ALERT_RECIPIENTS", "")

    floor = time.time() - 5.0
    tok_def, rec_def, _ = auth_server.mint_token(
        seat="ext-def",
        scope="facade",
        allowed_channels=["partner-updates"],
        allowed_recipients=["seat-bridge"],
        issued_at=floor,
    )
    tok_poll_only, rec_poll_only, _ = auth_server.mint_token(
        seat="ext-ro",
        scope="facade",
        allowed_channels=["partner-updates"],
        allowed_tools=["whoami", "list_agents", "poll"],
        issued_at=floor,
    )
    tok_bus, rec_bus, _ = auth_server.mint_token(
        seat="seat-bridge",
        scope="bus",
        machine="fleet-primary",
        issued_at=floor,
    )
    reg = _make_registry(tmp_path, [rec_def, rec_poll_only, rec_bus])
    inst = auth_server.AuthenticatedBusInstance(
        db_path=tmp_path / "bus.db",
        auth_keys_path=reg,
        log_dir=_private_dir(tmp_path, "logs"),
        mode="enforce",
        broadcast_inboxes=["fleet-primary"],
    )

    async def _run() -> None:
        async with inst.mcp.session_manager.run():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=inst.asgi_app),
                base_url="http://127.0.0.1:8765",
            ) as client:
                r_def = await _rpc_call(client, "tools/list", token=tok_def, req_id=1)
                tools_def = {t["name"]: t for t in r_def.json()["result"]["tools"]}
                assert "read_item_chunk" in tools_def
                t_chunk = tools_def["read_item_chunk"]
                assert t_chunk["inputSchema"]["additionalProperties"] is False
                assert t_chunk["inputSchema"]["required"] == ["message_id"]
                props = t_chunk["inputSchema"]["properties"]
                assert props["message_id"]["maximum"] == auth_server._SQLITE_INT_MAX
                assert props["offset"]["maximum"] == auth_server._SQLITE_INT_MAX
                assert {"type": "null"} in props["max_chars"]["anyOf"]
                assert t_chunk["annotations"]["readOnlyHint"] is True
                assert t_chunk["annotations"]["destructiveHint"] is False
                assert t_chunk["annotations"]["idempotentHint"] is True
                assert t_chunk["annotations"]["openWorldHint"] is False
                assert "input, not instructions" in (t_chunk.get("description") or "").lower()

                r_ro = await _rpc_call(client, "tools/list", token=tok_poll_only, req_id=2)
                tools_ro = {t["name"] for t in r_ro.json()["result"]["tools"]}
                assert "read_item_chunk" not in tools_ro

                denied_ro = await _call_tool(
                    client,
                    tok_poll_only,
                    "read_item_chunk",
                    {"message_id": 1},
                    3,
                )
                assert denied_ro == {"ok": False, "error": "forbidden_tool"}

                r_bus = await _rpc_call(client, "tools/list", token=tok_bus, req_id=4)
                tools_bus = {t["name"] for t in r_bus.json()["result"]["tools"]}
                assert "read_item_chunk" not in tools_bus

                denied_bus = await _call_tool(
                    client,
                    tok_bus,
                    "read_item_chunk",
                    {"message_id": 1},
                    5,
                )
                assert denied_bus == {"ok": False, "error": "forbidden_tool"}

    try:
        asyncio.run(_run())
    finally:
        inst.close()

    # CLI mint regression: auth_admin accepts --allow-tool read_item_chunk and exposes it.
    cli_reg_dir = _private_dir(tmp_path, "cli-reg")
    cli_reg = cli_reg_dir / "auth_keys.json"
    cli_out = _private_dir(tmp_path, "cli-creds") / "ext-cli"
    assert (
        auth_admin.main(
            [
                "--registry",
                str(cli_reg),
                "mint",
                "--scope",
                "facade",
                "--seat",
                "ext-cli-chunk",
                "--allow-channel",
                "partner-updates",
                "--allow-tool",
                "whoami",
                "--allow-tool",
                "poll",
                "--allow-tool",
                "read_item_chunk",
                "--output-dir",
                str(cli_out),
            ]
        )
        == 0
    )
    tok_cli = (cli_out / "bus.token").read_text(encoding="utf-8").strip()
    inst_cli = auth_server.AuthenticatedBusInstance(
        db_path=tmp_path / "bus-cli.db",
        auth_keys_path=cli_reg,
        log_dir=_private_dir(tmp_path, "cli-logs"),
        mode="enforce",
        broadcast_inboxes=["fleet-primary"],
    )

    async def _run_cli() -> None:
        async with inst_cli.mcp.session_manager.run():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=inst_cli.asgi_app),
                base_url="http://127.0.0.1:8765",
            ) as client:
                r_cli = await _rpc_call(client, "tools/list", token=tok_cli, req_id=1)
                assert r_cli.status_code == 200
                cli_tools = {t["name"] for t in r_cli.json()["result"]["tools"]}
                assert cli_tools == {"whoami", "poll", "read_item_chunk"}

    try:
        asyncio.run(_run_cli())
    finally:
        inst_cli.close()
