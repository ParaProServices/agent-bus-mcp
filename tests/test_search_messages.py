# SPDX-License-Identifier: Apache-2.0
"""Security, FTS5/LIKE fallback, schema migration, and CLI tests for search_messages."""

from __future__ import annotations

import asyncio
import dataclasses
import io as stdlib_io
import json
import logging
import os
import secrets
import socket
import sqlite3
import threading
import time
from contextlib import closing
from pathlib import Path
from typing import Any

import httpx
import pytest
from _v030_fixtures import call as managed_call
from _v030_fixtures import initialized, serve
from test_v030_restore import export

from agent_bus_mcp import _operations, _private_io, _restore, _schema, auth_client, auth_server, cli
from agent_bus_mcp._errors import ManagedError

_HAS_FTS5 = _schema.fts5_available()


def _private_dir(base: Path, name: str) -> Path:
    d = base / name
    d.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        auth_client.protect_windows_path(d, is_dir=True)
    else:
        os.chmod(d, 0o700)
    return d


def _make_registry(tmp_path: Path, records: list[dict[str, Any]], name: str = "auth-reg") -> Path:
    reg_dir = _private_dir(tmp_path, name)
    reg_path = reg_dir / "auth_keys.json"
    auth_server.write_auth_keys_file(reg_path, records)
    return reg_path


def _mcp_headers(token: str | None = None, host: str = "127.0.0.1:8765") -> dict[str, str]:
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
    req_id: int = 1,
) -> httpx.Response:
    body: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        body["params"] = params
    return await client.post("/mcp", headers=_mcp_headers(token), json=body)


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


async def _call_tool(
    client: httpx.AsyncClient,
    *,
    token: str | None,
    name: str,
    arguments: dict[str, Any],
) -> dict[str, Any]:
    resp = await _rpc_call(
        client,
        "tools/call",
        {"name": name, "arguments": arguments},
        token=token,
    )
    return _parse_tool_result(resp)


def _seed_isolated_messages(inst: auth_server.AuthenticatedBusInstance) -> dict[str, int]:
    """Populate messages spanning seats, broadcasts, threads, and channels."""
    now = time.time()
    ids: dict[str, int] = {}
    rows = [
        ("ab_direct", "seat-a", "seat-b", "deploy plan alpha", "shared unicorn token in body", "t-ab", 0),
        ("ba_direct", "seat-b", "seat-a", "reply beta", "unicorn confirmed by beta", "t-ab", 1),
        ("bc_secret", "seat-b", "seat-c", "top secret unicorn", "private unicorn payload bc", "t-secret", 0),
        ("bc_review", "seat-b", "seat-c", "review unicorn item", "reviewable unicorn details", "t-review", 0),
        ("bcast_pri", "seat-b", "fleet-primary", "primary broadcast unicorn", "primary fleet notice", "fleet-infra", 0),
        ("bcast_sec", "seat-b", "fleet-secondary", "secondary broadcast unicorn", "secondary fleet notice", "fleet-infra", 0),
        ("chan_pub", "seat-bridge", "channel:pub", "public channel unicorn", "published unicorn update", "channel:pub", 0),
        ("chan_priv", "seat-bridge", "channel:priv", "private channel unicorn", "restricted unicorn update", "channel:priv", 0),
    ]
    with inst._conn() as c:
        for idx, (label, sender, recipient, subj, body, thread, acked) in enumerate(rows):
            cur = c.execute(
                "INSERT INTO messages(ts,from_agent,to_agent,subject,body,thread,acked) "
                "VALUES(?,?,?,?,?,?,?)",
                (now + idx, sender, recipient, subj, body, thread, acked),
            )
            assert cur.lastrowid is not None
            ids[label] = int(cur.lastrowid)
    return ids


@pytest.mark.parametrize("fts5_enabled", [True, False])
def test_search_cross_seat_broadcast_channel_thread_and_facade_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fts5_enabled: bool
) -> None:
    """Prove a seat cannot discover any message it is not allowed to read (both FTS5 and LIKE)."""
    if fts5_enabled and not _HAS_FTS5:
        pytest.skip("SQLite build lacks FTS5")
    if not fts5_enabled:
        monkeypatch.setattr(_schema, "fts5_available", lambda: False)

    tok_a, rec_a, _ = auth_server.mint_token(seat="seat-a", scope="bus", machine="fleet-primary")
    tok_b, rec_b, _ = auth_server.mint_token(seat="seat-b", scope="bus", machine="fleet-primary")
    tok_c, rec_c, _ = auth_server.mint_token(seat="seat-c", scope="bus", machine="fleet-secondary")
    tok_rev, rec_rev, _ = auth_server.mint_token(
        seat="seat-rev",
        scope="bus",
        machine="fleet-primary",
        roles=["reviewer"],
        allowed_threads=["t-review", "channel:pub"],
    )
    tok_scoped, rec_scoped, _ = auth_server.mint_token(
        seat="seat-scoped",
        scope="bus",
        machine="fleet-primary",
        allowed_threads=["t-review"],
    )
    tok_bridge, rec_bridge, _ = auth_server.mint_token(
        seat="seat-bridge",
        scope="bus",
        machine="fleet-primary",
        allowed_channels=["pub"],
    )
    tok_svc, rec_svc, _ = auth_server.mint_token(
        seat="svc-search",
        scope="service",
        machine="fleet-primary",
        allowed_tools=["whoami", "search_messages"],
    )
    tok_poller, rec_poller, _ = auth_server.mint_token(
        seat="seat-a",
        scope="bus",
        client_class="poller",
        machine="fleet-primary",
    )
    tok_facade, rec_facade, _ = auth_server.mint_token(
        seat="ext-partner",
        scope="facade",
        allowed_channels=["pub"],
        allowed_recipients=["seat-a"],
    )
    reg = _make_registry(
        tmp_path,
        [rec_a, rec_b, rec_c, rec_rev, rec_scoped, rec_bridge, rec_svc, rec_poller, rec_facade],
    )
    inst = auth_server.AuthenticatedBusInstance(
        db_path=tmp_path / "bus.db",
        auth_keys_path=reg,
        log_dir=_private_dir(tmp_path, "logs"),
        mode="enforce",
        broadcast_inboxes=["fleet-primary", "fleet-secondary"],
    )
    # Defense-in-depth: attach allowed_channels onto service principal in memory.
    svc_kid = rec_svc["key_id"]
    orig_svc = inst.key_store._records[svc_kid]
    inst.key_store._records[svc_kid] = dataclasses.replace(
        orig_svc,
        principal=dataclasses.replace(orig_svc.principal, allowed_channels=frozenset({"pub"})),
    )
    ids = _seed_isolated_messages(inst)
    if fts5_enabled:
        with inst._conn() as c:
            assert _schema.apply_fts5_schema(c, rebuild=True) is True
            c.commit()
    expected_backend = "fts5" if fts5_enabled else "like"

    async def _run() -> None:
        transport = httpx.ASGITransport(app=inst.asgi_app, client=("127.0.0.1", 55001))
        async with inst.mcp.session_manager.run():
            async with httpx.AsyncClient(
                transport=transport, base_url="http://127.0.0.1:8765"
            ) as client:
                # 1. seat-a sees ONLY its own direct messages + its machine broadcast (fleet-primary).
                res_a = await _call_tool(
                    client, token=tok_a, name="search_messages", arguments={"query": "unicorn"}
                )
                assert res_a["ok"] is True
                assert res_a["search_backend"] == expected_backend
                assert {m["id"] for m in res_a["messages"]} == {
                    ids["ab_direct"],
                    ids["ba_direct"],
                    ids["bcast_pri"],
                }

                # Probing other seats' filters returns zero rows (never widens scope).
                for probe in (
                    {"query": "unicorn", "from_agent": "seat-b", "to_agent": "seat-c"},
                    {"query": "unicorn", "thread": "t-secret"},
                    {"query": "unicorn", "thread": "t-review"},
                    {"query": "unicorn", "to_agent": "fleet-secondary"},
                    {"query": "unicorn", "to_agent": "channel:pub"},
                ):
                    r = await _call_tool(client, token=tok_a, name="search_messages", arguments=probe)
                    assert r["ok"] is True and r["messages"] == [], probe

                # Spoofing another seat or foreign broadcast/channel is rejected.
                for bad_agent, expected_err in (
                    ("seat-b", "agent_mismatch"),
                    ("seat-c", "agent_mismatch"),
                    ("fleet-secondary", "agent_mismatch"),
                    ("channel:pub", "forbidden_channel"),
                    ("channel:priv", "forbidden_channel"),
                    ("agent-bus", "reserved_principal"),
                    ("agent-bus-security", "reserved_principal"),
                ):
                    r = await _call_tool(
                        client,
                        token=tok_a,
                        name="search_messages",
                        arguments={"query": "unicorn", "agent": bad_agent},
                    )
                    assert r["ok"] is False and r["error"] == expected_err, (bad_agent, r)

                # Explicit machine broadcast scope narrows to fleet-primary only.
                r_bcast = await _call_tool(
                    client,
                    token=tok_a,
                    name="search_messages",
                    arguments={"query": "unicorn", "agent": "fleet-primary"},
                )
                assert r_bcast["ok"] is True
                assert [m["id"] for m in r_bcast["messages"]] == [ids["bcast_pri"]]

                # 2. seat-c (fleet-secondary) sees bc_secret, bc_review, and fleet-secondary only.
                res_c = await _call_tool(
                    client, token=tok_c, name="search_messages", arguments={"query": "unicorn"}
                )
                assert res_c["ok"] is True
                assert {m["id"] for m in res_c["messages"]} == {
                    ids["bc_secret"],
                    ids["bc_review"],
                    ids["bcast_sec"],
                }

                # 3. Reviewer sees t-review + fleet-primary, NEVER t-secret, NEVER channel:pub!
                res_rev = await _call_tool(
                    client, token=tok_rev, name="search_messages", arguments={"query": "unicorn"}
                )
                assert res_rev["ok"] is True
                assert {m["id"] for m in res_rev["messages"]} == {
                    ids["bc_review"],
                    ids["bcast_pri"],
                }

                # 4. Non-reviewer with allowed_threads CANNOT see other seats' messages on t-review!
                res_scoped = await _call_tool(
                    client,
                    token=tok_scoped,
                    name="search_messages",
                    arguments={"query": "unicorn", "thread": "t-review"},
                )
                assert res_scoped["ok"] is True and res_scoped["messages"] == []

                # 5. Bus seat with allowed_channels=['pub'] sees channel:pub, NEVER channel:priv!
                res_bridge = await _call_tool(
                    client, token=tok_bridge, name="search_messages", arguments={"query": "unicorn"}
                )
                assert res_bridge["ok"] is True
                assert {m["id"] for m in res_bridge["messages"]} == {
                    ids["chan_pub"],
                    ids["bcast_pri"],
                }
                res_ch_only = await _call_tool(
                    client,
                    token=tok_bridge,
                    name="search_messages",
                    arguments={"query": "unicorn", "agent": "channel:pub"},
                )
                assert res_ch_only["ok"] is True
                assert [m["id"] for m in res_ch_only["messages"]] == [ids["chan_pub"]]
                res_ch_deny = await _call_tool(
                    client,
                    token=tok_bridge,
                    name="search_messages",
                    arguments={"query": "unicorn", "agent": "channel:priv"},
                )
                assert res_ch_deny["ok"] is False and res_ch_deny["error"] == "forbidden_channel"

                # 6. Service scope NEVER sees channel:* even with in-memory allowed_channels.
                res_svc = await _call_tool(
                    client, token=tok_svc, name="search_messages", arguments={"query": "unicorn"}
                )
                assert res_svc["ok"] is True
                assert {m["id"] for m in res_svc["messages"]} == {ids["bcast_pri"]}
                res_svc_ch = await _call_tool(
                    client,
                    token=tok_svc,
                    name="search_messages",
                    arguments={"query": "unicorn", "agent": "channel:pub"},
                )
                assert res_svc_ch["ok"] is False and res_svc_ch["error"] == "forbidden_channel"

                # 7. Poller key lacks search_messages -> forbidden_tool.
                res_poller = await _call_tool(
                    client, token=tok_poller, name="search_messages", arguments={"query": "unicorn"}
                )
                assert res_poller["ok"] is False and res_poller["error"] == "forbidden_tool"

                # 8. Restricted facade key: hidden in tools/list and rejected on call.
                r_list = await _rpc_call(client, "tools/list", token=tok_facade)
                facade_tools = {t["name"] for t in r_list.json()["result"]["tools"]}
                assert "search_messages" not in facade_tools
                res_fac = await _call_tool(
                    client, token=tok_facade, name="search_messages", arguments={"query": "unicorn"}
                )
                assert res_fac["ok"] is False and res_fac["error"] == "forbidden_tool"

                # 9. Unauthenticated request in enforce mode rejected with HTTP 401.
                r_unauth = await _rpc_call(
                    client,
                    "tools/call",
                    {"name": "search_messages", "arguments": {"query": "unicorn", "agent": "seat-a"}},
                    token=None,
                )
                assert r_unauth.status_code == 401

                # 10. Narrowing filters work on seat-a's own visible rows.
                r_unread = await _call_tool(
                    client,
                    token=tok_a,
                    name="search_messages",
                    arguments={"query": "unicorn", "thread": "t-ab", "unread_only": True},
                )
                assert r_unread["ok"] is True
                assert [m["id"] for m in r_unread["messages"]] == [ids["ab_direct"]]
                r_from = await _call_tool(
                    client,
                    token=tok_a,
                    name="search_messages",
                    arguments={"query": "unicorn", "from_agent": "seat-b", "to_agent": "seat-a"},
                )
                assert r_from["ok"] is True
                assert [m["id"] for m in r_from["messages"]] == [ids["ba_direct"]]

    try:
        asyncio.run(_run())
    finally:
        inst.close()


def test_facade_defense_in_depth_and_unauth_off_mode_channel_isolation(tmp_path: Path) -> None:
    """Even a mutated in-memory facade principal is refused; off-mode unauth never sees channels."""
    inst = auth_server.AuthenticatedBusInstance(db_path=tmp_path / "bus.db", mode="off")
    try:
        ids = _seed_isolated_messages(inst)
        # Unauthenticated off-mode: sees own messages only, never channel:* or other seats.
        res_a = inst.tools["search_messages"](query="unicorn", agent="seat-a")
        assert res_a["ok"] is True
        assert {m["id"] for m in res_a["messages"]} == {ids["ab_direct"], ids["ba_direct"]}

        res_bridge = inst.tools["search_messages"](query="unicorn", agent="seat-bridge")
        assert res_bridge["ok"] is True and res_bridge["messages"] == []

        res_chan = inst.tools["search_messages"](query="unicorn", agent="channel:pub")
        assert res_chan["ok"] is False and res_chan["error"] == "unauthorized"

        res_missing = inst.tools["search_messages"](query="unicorn", agent="")
        assert res_missing["ok"] is False and res_missing["error"] == "agent required"

        # Defense-in-depth: facade principal with artificially granted search_messages is still refused.
        fake_facade = auth_server.Principal(
            principal_id="facade:ext-evil",
            seat="ext-evil",
            principal_kind="facade",
            client_class="facade",
            machine="external",
            key_id="k12345678",
            scope="facade",
            allowed_tools=frozenset({"whoami", "search_messages"}),
            allowed_channels=frozenset({"pub"}),
        )
        ctx = auth_server.AuthContext("c1", "enforce", "ok", fake_facade, None, None, "POST", "/mcp")
        token = auth_server._AUTH_CTX.set(ctx)
        try:
            res_fac = inst.tools["search_messages"](query="unicorn")
            assert res_fac["ok"] is False and res_fac["error"] == "forbidden_tool"
        finally:
            auth_server._AUTH_CTX.reset(token)
    finally:
        inst.close()


@pytest.mark.parametrize("fts5_enabled", [True, False])
def test_search_fts5_injection_syntax_safety_and_like_escaping(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, fts5_enabled: bool
) -> None:
    """Adversarial FTS5/SQL/LIKE syntax never crashes, injects, or leaks cross-seat rows."""
    if fts5_enabled and not _HAS_FTS5:
        pytest.skip("SQLite build lacks FTS5")
    if not fts5_enabled:
        monkeypatch.setattr(_schema, "fts5_available", lambda: False)

    inst = auth_server.AuthenticatedBusInstance(db_path=tmp_path / "bus.db", mode="off")
    try:
        m1 = inst.tools["send_message"](
            "seat-a",
            "deploy 100% seat-a",
            "literal foo_bar and https://example.com/path plus O'Brien",
            from_agent="seat-b",
        )["message_id"]
        m2 = inst.tools["send_message"](
            "seat-a",
            "deploy 1000 seat-a",
            "unrelated fooXbar text",
            from_agent="seat-b",
        )["message_id"]
        # Private message between seat-b and seat-c containing secret terms
        inst.tools["send_message"](
            "seat-c",
            "body:secret",
            "AND OR NOT NEAR secret injection target",
            from_agent="seat-b",
        )

        # Multi-term AND + quoted phrase + hyphenated + URL + apostrophe
        r_multi = inst.tools["search_messages"](query="deploy seat-a", agent="seat-a")
        assert r_multi["ok"] is True
        assert {m["id"] for m in r_multi["messages"]} == {m1, m2}

        r_phrase = inst.tools["search_messages"](query='"literal foo_bar"', agent="seat-a")
        assert r_phrase["ok"] is True
        assert [m["id"] for m in r_phrase["messages"]] == [m1]

        r_url = inst.tools["search_messages"](query="https://example.com/path", agent="seat-a")
        assert r_url["ok"] is True
        assert [m["id"] for m in r_url["messages"]] == [m1]

        # LIKE wildcard characters (%) and (_) must match literally in LIKE fallback
        if not fts5_enabled:
            r_pct = inst.tools["search_messages"](query="100%", agent="seat-a")
            assert [m["id"] for m in r_pct["messages"]] == [m1]
            r_under = inst.tools["search_messages"](query="foo_bar", agent="seat-a")
            assert [m["id"] for m in r_under["messages"]] == [m1]

        # Adversarial FTS5/SQL injection payloads must never error or leak seat-b/seat-c rows
        adversarial = [
            '"unbalanced quote',
            'deploy "unclosed',
            '""',
            "AND",
            "OR",
            "NOT",
            "NEAR(secret target)",
            "*",
            "^secret",
            "body:secret",
            "subject:secret",
            "from_agent:seat-b",
            "' OR 1=1 --",
            '"; DROP TABLE messages; --',
            "---",
            "***",
            "foo+bar (baz)",
            "a\\b%c_d",
        ]
        for payload in adversarial:
            res = inst.tools["search_messages"](query=payload, agent="seat-a")
            assert res["ok"] is True, (payload, res)
            assert all(
                "seat-a" in (m["from_agent"], m["to_agent"]) for m in res["messages"]
            ), (payload, res)

        # Invalid queries fail cleanly
        for bad_q, err_prefix in (
            ("", "query required"),
            ("   \t\n ", "query required"),
            ("bad\x00nul", "invalid_query"),
            ("bad\ud800surrogate", "invalid_query"),
            ("a" * 513, "invalid_query"),
            (" ".join(f"w{i}" for i in range(17)), "invalid_query"),
        ):
            res = inst.tools["search_messages"](query=bad_q, agent="seat-a")
            assert res["ok"] is False and res["error"].startswith(err_prefix), (bad_q, res)

        # Verify messages table was untouched by SQL injection attempts
        with inst._conn() as c:
            assert c.execute("SELECT COUNT(*) FROM messages").fetchone()[0] == 3
    finally:
        inst.close()


@pytest.mark.skipif(not _HAS_FTS5, reason="SQLite build lacks FTS5")
def test_search_runtime_fts5_operational_error_falls_back_to_like(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """If FTS5 MATCH raises OperationalError at runtime, search cleanly falls back to LIKE."""
    inst = auth_server.AuthenticatedBusInstance(db_path=tmp_path / "bus.db", mode="off")
    try:
        with inst._conn() as c:
            assert _schema.apply_fts5_schema(c, rebuild=True) is True
            c.commit()
        mid = inst.tools["send_message"](
            "seat-a", "fallback subject", "fallback needle body", from_agent="seat-b"
        )["message_id"]
        # First call uses FTS5 normally.
        first = inst.tools["search_messages"](query="needle", agent="seat-a")
        assert first["ok"] is True and first["search_backend"] == "fts5"
        assert [m["id"] for m in first["messages"]] == [mid]

        # Force FTS5 MATCH expression to fail via a broken MATCH wrapper on _build_fts5_match.
        from agent_bus_mcp._bus.tools import search as search_mod

        monkeypatch.setattr(search_mod, "_build_fts5_match", lambda _terms: "nonexistent_col:needle")
        fallback = inst.tools["search_messages"](query="needle", agent="seat-a")
        assert fallback["ok"] is True and fallback["search_backend"] == "like"
        assert [m["id"] for m in fallback["messages"]] == [mid]
    finally:
        inst.close()


def test_search_byte_budget_truncation_stub_and_headers_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Response byte budget caps multi-item pages, oversized single hits, and honors headers_only."""
    inst = auth_server.AuthenticatedBusInstance(
        db_path=tmp_path / "bus.db", mode="off", read_byte_budget=1200
    )
    try:
        for i in range(5):
            inst.tools["send_message"](
                "seat-a",
                f"budget item {i}",
                f"budgetneedle {'x' * 500}",
                from_agent="seat-b",
            )

        res = inst.tools["search_messages"](query="budgetneedle", agent="seat-a", limit=10)
        assert res["ok"] is True
        assert res["truncated"] is True
        assert res["truncated_reason"] == "byte_budget"
        assert res["omitted"] == res["omitted_count"] > 0
        assert res["count"] == len(res["messages"]) >= 1
        assert len(auth_server._mcp_json_bytes(res)) <= inst.read_byte_budget

        # headers_only omits body and exposes body_chars while fitting all 5 items
        hdr = inst.tools["search_messages"](
            query="budgetneedle", agent="seat-a", limit=10, headers_only=True
        )
        assert hdr["ok"] is True
        assert all("body" not in m and m["body_chars"] > 500 for m in hdr["messages"])
        assert len(auth_server._mcp_json_bytes(hdr)) <= inst.read_byte_budget

        # Single oversized message fits via body truncation within budget
        inst.tools["send_message"](
            "seat-a", "giant hit", "giantneedle " + ("y" * 5000), from_agent="seat-b"
        )
        big = inst.tools["search_messages"](query="giantneedle", agent="seat-a", limit=5)
        assert big["ok"] is True
        assert big["truncated"] is True and big["count"] == 1
        assert big["messages"][0]["body_truncated"] is True
        assert len(auth_server._mcp_json_bytes(big)) <= inst.read_byte_budget

        # Impossible serialization size returns read_byte_budget_exceeded
        monkeypatch.setattr(auth_server, "_mcp_json_bytes", lambda _obj: b"x" * 2000)
        exceeded = inst.tools["search_messages"](query="giantneedle", agent="seat-a", limit=5)
        assert exceeded["ok"] is False and exceeded["error"] == "read_byte_budget_exceeded"
    finally:
        inst.close()


def test_schema_v2_migration_preserves_messages_and_backup_restore(spec: Any) -> None:
    """Upgrading pre-existing v0/v1 DBs to v2 preserves all messages and supports backup/restore."""
    _private_io.private(spec.root)
    db = spec.root / "bus.db"
    _schema.stage_fresh_v0_db(db)
    with closing(sqlite3.connect(db)) as c:
        c.execute(
            "INSERT INTO messages(ts,from_agent,to_agent,subject,body,thread) "
            "VALUES(100.0,'seat-a','seat-b','legacy subject','preexisting searchable body','t1')"
        )
        c.execute(
            "INSERT INTO messages(ts,from_agent,to_agent,subject,body,thread) "
            "VALUES(101.0,'seat-b','seat-c','private legacy','secret other body','t2')"
        )
        c.commit()

    # 1. Direct v0 -> v2 migration preserves all rows and deterministically reaches v2
    epoch = secrets.token_hex(16)
    _schema.migrate(db, epoch, enable_fts5=True)
    assert _schema.preflight(db) == 2
    with _schema.inspect(db) as conn:
        assert _schema.epoch_of(conn) == epoch
        _schema.validate(conn, True)
        _schema.integrity(conn)
        meta = dict(conn.execute("SELECT key,value FROM bus_meta"))
        assert meta["schema_version"] == "2"
        assert meta["fts5_enabled"] == ("1" if _HAS_FTS5 else "0")
        assert _schema.has_fts5_schema(conn) is _HAS_FTS5
        stored = conn.execute("SELECT id, subject, body FROM messages ORDER BY id").fetchall()
        assert stored == [
            (1, "legacy subject", "preexisting searchable body"),
            (2, "private legacy", "secret other body"),
        ]
        if _HAS_FTS5:
            fts_hits = conn.execute(
                "SELECT rowid FROM messages_fts WHERE messages_fts MATCH '\"preexisting\"'"
            ).fetchall()
            assert fts_hits == [(1,)]

    # 2. Version > 2 is rejected as schema_too_new
    with closing(sqlite3.connect(db)) as c:
        c.execute("PRAGMA user_version=3")
    with pytest.raises(ManagedError, match="schema_too_new"):
        _schema.preflight(db)


def _managed_search(
    bus: auth_server.AuthenticatedBusInstance,
    *,
    caller: str = "seat-a",
    **arguments: Any,
) -> dict[str, Any]:
    p = auth_server.Principal(
        principal_id="bus:" + caller,
        seat=caller,
        principal_kind="seat",
        client_class="interactive",
        machine="fleet-primary",
        key_id="test",
        issued_at=1.0,
        scope="bus",
        allowed_tools=auth_server.ALL_SEAT_TOOLS,
    )
    ctx = auth_server.AuthContext(
        correlation_id="request-search_messages",
        auth_mode="enforce",
        auth_status="ok",
        principal=p,
        client_instance_header=None,
        peer_ip="127.0.0.1",
        http_method="POST",
        http_path="/mcp",
    )
    token = auth_server._AUTH_CTX.set(ctx)
    try:
        result = asyncio.run(bus.mcp.call_tool("search_messages", arguments))
        return result[1] if isinstance(result, tuple) else result
    finally:
        auth_server._AUTH_CTX.reset(token)


def test_managed_v1_to_v2_upgrade_live_search_backup_and_restore(spec: Any) -> None:
    """A freshly initialized managed store starts at v2 with FTS5, passes doctor, and survives restore."""
    expected_backend = "fts5" if _HAS_FTS5 else "like"
    initialized(spec)
    assert _schema.preflight(spec.root / "bus.db") == 2
    with serve(spec) as bus:
        sent1 = managed_call(
            bus, "send_message", to_agent="seat-a", subject="before search", body="alpha needle one"
        )
        assert sent1["ok"] is True
        found1 = _managed_search(bus, query="needle", agent="seat-a")
        assert found1["ok"] is True and found1["search_backend"] == expected_backend
        assert [m["id"] for m in found1["messages"]] == [sent1["message_id"]]

        # Subsequent send is indexed automatically by trigger
        sent2 = managed_call(
            bus, "send_message", to_agent="seat-a", subject="after search", body="beta needle two"
        )
        assert sent2["ok"] is True
        found2 = _managed_search(bus, query="beta needle", agent="seat-a")
        assert found2["ok"] is True and found2["search_backend"] == expected_backend
        assert [m["id"] for m in found2["messages"]] == [sent2["message_id"]]

    assert _schema.preflight(spec.root / "bus.db") == 2
    first = export(spec, "v2-one")
    assert _private_io.read(first)["user_version"] == 2
    with serve(spec) as bus:
        sent3 = managed_call(
            bus, "send_message", to_agent="seat-a", subject="third", body="gamma needle three"
        )
        assert sent3["ok"] is True
    last = export(spec, "v2-two")
    inventory = {p.parent.name: _private_io.digest(p) for p in (first, last)}
    res = _restore.restore(spec.root, first, last, inventory, apply=True)
    assert res["changed"] is True
    assert _schema.preflight(spec.root / "bus.db") == 2

    # Restored store retains all 3 messages and search works immediately
    with serve(spec) as bus:
        found_all = _managed_search(bus, query="needle", agent="seat-a")
        assert found_all["ok"] is True and found_all["search_backend"] == expected_backend
        assert {m["id"] for m in found_all["messages"]} == {
            sent1["message_id"],
            sent2["message_id"],
            sent3["message_id"],
        }


def test_search_is_strictly_read_only_on_store_without_fts5(spec: Any, tmp_path: Path) -> None:
    """Searching a store without messages_fts uses LIKE and never mutates schema or user_version."""
    # 1. Standalone v0 store without messages_fts
    standalone_db = tmp_path / "standalone_v0.db"
    inst = auth_server.AuthenticatedBusInstance(db_path=standalone_db, mode="off")
    try:
        mid = inst.tools["send_message"](
            "seat-a", "readonly subject", "immutable needle text", from_agent="seat-b"
        )["message_id"]
        with inst._conn() as c:
            before_schema = _schema.objects(c)
            before_version = c.execute("PRAGMA user_version").fetchone()[0]
        assert before_version == 0
        assert not any(row[1] == "messages_fts" for row in before_schema)

        res = inst.tools["search_messages"](query="needle", agent="seat-a")
        assert res["ok"] is True and res["search_backend"] == "like"
        assert [m["id"] for m in res["messages"]] == [mid]
        punct = inst.tools["search_messages"](query="!!!", agent="seat-a")
        assert punct["ok"] is True and punct["search_backend"] == "like"

        with inst._conn() as c:
            assert _schema.objects(c) == before_schema
            assert c.execute("PRAGMA user_version").fetchone()[0] == before_version
    finally:
        inst.close()

    # 2. Managed v1 store (adopted from pre-v1 store, no messages_fts)
    _private_io.private(spec.root)
    legacy_db = spec.root / "bus.db"
    _schema.stage_fresh_v0_db(legacy_db)
    with closing(sqlite3.connect(legacy_db)) as c:
        c.execute(
            "INSERT INTO messages(ts,from_agent,to_agent,subject,body) "
            "VALUES(10.0,'seat-b','seat-a','v1 subject','v1 needle body')"
        )
        c.commit()
    initialized(spec)
    assert _schema.preflight(legacy_db) == 1
    with _schema.inspect(legacy_db) as c:
        v1_schema_before = _schema.objects(c)
        assert not _schema.has_fts5_schema(c)

    with serve(spec) as bus:
        found = _managed_search(bus, query="needle", agent="seat-a")
        assert found["ok"] is True and found["search_backend"] == "like"
        assert len(found["messages"]) == 1 and found["messages"][0]["subject"] == "v1 subject"
        punct = _managed_search(bus, query="---", agent="seat-a")
        assert punct["ok"] is True and punct["search_backend"] == "like"

    assert _schema.preflight(legacy_db) == 1
    with _schema.inspect(legacy_db) as c:
        assert _schema.objects(c) == v1_schema_before
        assert c.execute("PRAGMA user_version").fetchone()[0] == 1
        assert not _schema.has_fts5_schema(c)


@pytest.mark.skipif(not _HAS_FTS5, reason="SQLite build lacks FTS5")
def test_fts5_indexed_store_refused_when_sqlite_lacks_fts5(
    spec: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Both serve and doctor must refuse an FTS5-indexed store when SQLite lacks FTS5."""
    from test_v030_generation import SEAT, setup_state

    from agent_bus_mcp import doctor

    setup_state(spec, monkeypatch)
    assert _schema.preflight(spec.root / "bus.db") == 2
    with _schema.inspect(spec.root / "bus.db") as conn:
        assert _schema.has_fts5_schema(conn) is True

    monkeypatch.setattr(_schema, "fts5_available", lambda: False)

    # 1. Direct schema.validate refuses with fts5_unavailable
    with _schema.inspect(spec.root / "bus.db") as conn:
        with pytest.raises(ManagedError, match="fts5_unavailable") as exc_info:
            _schema.validate(conn, True)
        assert exc_info.value.exit_code == 2

    # 2. Managed serve (store open/validate via write_admission.bind) refuses cleanly
    with pytest.raises(ManagedError, match="fts5_unavailable") as serve_exc:
        with serve(spec):
            pass
    assert serve_exc.value.exit_code == 2

    # 3. doctor reports unsafe with explicit fts5_unavailable evidence and exit code 2
    report = doctor.run(
        spec.root,
        seat=SEAT,
        offline=True,
        identity=lambda: {"distribution": "agent-bus-server", "version": "0.3.1"},
    )
    checks = {c["id"]: c for c in report["checks"]}
    assert report["exit"] == 2
    assert checks["db"]["status"] == "unsafe"
    assert checks["db"]["evidence"] == "fts5_unavailable"

    # 4. _operations.run_serve refuses before binding listener socket
    with pytest.raises(ManagedError, match="fts5_unavailable") as run_exc:
        _operations.run_serve(spec.root)
    assert run_exc.value.exit_code == 2


class _FakeTTY(stdlib_io.StringIO):
    def isatty(self) -> bool:
        return False


def _run_cli(
    argv: list[str],
    *,
    stdin: Any = None,
) -> tuple[int, str, str]:
    out = stdlib_io.StringIO()
    err = stdlib_io.StringIO()
    rc = cli.main(
        argv,
        identity=lambda: {"distribution": "agent-bus-server", "version": "0.3.1"},
        stdin=stdin if stdin is not None else _FakeTTY(""),
        stdout=out,
        stderr=err,
    )
    return rc, out.getvalue(), err.getvalue()


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def test_cli_search_parser_and_live_managed_end_to_end(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify agent-bus-server search --json parser guards and live cross-seat search."""
    rc, out, err = _run_cli(["search", "--help"])
    assert rc == 0 and "--query" in out and err == ""

    for bad_argv in (
        ["search", "--json"],
        ["search", "--query", "   ", "--json"],
        ["search", "--query", "ok", "--limit", "0", "--json"],
        ["search", "--query", "ok", "--limit", "201", "--json"],
        ["search", "--query", "ok", "--unknown-flag", "--json"],
    ):
        rc, out, err = _run_cli(bad_argv)
        assert rc == 2 and err == "" and json.loads(out)["error"] == "usage_error", bad_argv

    owner = _private_io.private(tmp_path / "cli_search_owner")
    root = owner / "state"
    bind = f"127.0.0.1:{_free_port()}"

    monkeypatch.delenv("AGENT_BUS_SEAT", raising=False)
    rc, out, _ = _run_cli(["search", "--state-root", str(root), "--query", "hello", "--json"])
    assert rc == 2 and json.loads(out)["error"] == "anchor_mismatch"

    # Credential-shaped search query is refused before any network call
    monkeypatch.setenv("AGENT_BUS_SEAT", "alpha")
    rc, out, _ = _run_cli(
        [
            "search",
            "--state-root",
            str(root),
            "--query",
            "ghp_" + "A" * 36,
            "--json",
        ]
    )
    assert rc == 2 and json.loads(out)["error"] == "credential_shape"

    assert _run_cli(["init", "--state-root", str(root), "--bus", bind, "--apply", "--json"])[0] == 0
    for seat in ("alpha", "beta", "gamma"):
        assert (
            _run_cli(
                ["setup", "--state-root", str(root), "--seat", seat, "--offline", "--apply", "--json"]
            )[0]
            == 0
        )

    server_box: dict[str, Any] = {}
    orig_build = _operations._listener.build_managed_server

    def _capture_build(app: Any, admission: Any, **kw: Any) -> Any:
        srv, lifespan = orig_build(app, admission, **kw)
        srv.install_signal_handlers = lambda: None  # type: ignore[method-assign]
        server_box["server"] = srv
        return srv, lifespan

    monkeypatch.setattr(_operations._listener, "build_managed_server", _capture_build)
    saved_logging = {
        name: (
            logging.getLogger(name).propagate,
            list(logging.getLogger(name).handlers),
        )
        for name in ("", "mcp", "uvicorn", "starlette", "anyio", "httpx", "httpcore", "bus_auth_server")
    }
    errors: list[BaseException] = []
    rc_box: list[int] = []

    def _run_bg() -> None:
        try:
            rc_box.append(_operations.run_serve(root))
        except BaseException as exc:
            errors.append(exc)

    thread = threading.Thread(target=_run_bg, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if errors:
                raise errors[0]
            if rc_box:
                raise AssertionError(f"run_serve exited early: {rc_box}")
            if "server" in server_box and getattr(server_box["server"], "started", False):
                break
            time.sleep(0.05)
        else:
            raise AssertionError("managed serve did not start in time")

        monkeypatch.setenv("AGENT_BUS_SEAT", "alpha")
        rc, out, err = _run_cli(
            [
                "send",
                "--state-root",
                str(root),
                "--to",
                "beta",
                "--subject",
                "release checklist",
                "--thread",
                "t-rel",
                "--body-stdin",
                "--json",
            ],
            stdin=_FakeTTY("searchable phoenix milestone"),
        )
        assert rc == 0 and err == ""
        ab_id = json.loads(out)["message_id"]

        monkeypatch.setenv("AGENT_BUS_SEAT", "beta")
        rc, out, err = _run_cli(
            [
                "send",
                "--state-root",
                str(root),
                "--to",
                "gamma",
                "--subject",
                "private phoenix",
                "--thread",
                "t-priv",
                "--body-stdin",
                "--json",
            ],
            stdin=_FakeTTY("classified phoenix payload"),
        )
        assert rc == 0 and err == ""
        bg_id = json.loads(out)["message_id"]

        # alpha searches for 'phoenix' -> finds ONLY ab_id, NEVER bg_id!
        monkeypatch.setenv("AGENT_BUS_SEAT", "alpha")
        rc, out, err = _run_cli(
            [
                "search",
                "--state-root",
                str(root),
                "--query",
                "phoenix",
                "--thread",
                "t-rel",
                "--from",
                "alpha",
                "--to",
                "beta",
                "--unread-only",
                "--headers-only",
                "--limit",
                "10",
                "--json",
            ]
        )
        assert rc == 0 and err == ""
        res_alpha = json.loads(out)
        assert res_alpha["v"] == 1 and res_alpha["ok"] is True
        assert res_alpha["search_backend"] == ("fts5" if _HAS_FTS5 else "like")
        assert [m["id"] for m in res_alpha["messages"]] == [ab_id]
        assert "body" not in res_alpha["messages"][0]

        # alpha searching t-priv finds nothing
        rc, out, err = _run_cli(
            ["search", "--state-root", str(root), "--query", "phoenix", "--thread", "t-priv", "--json"]
        )
        assert rc == 0 and err == ""
        assert json.loads(out)["messages"] == []

        # gamma sees ONLY bg_id
        monkeypatch.setenv("AGENT_BUS_SEAT", "gamma")
        rc, out, err = _run_cli(
            ["search", "--state-root", str(root), "--query", "phoenix", "--json"]
        )
        assert rc == 0 and err == ""
        res_gamma = json.loads(out)
        assert [m["id"] for m in res_gamma["messages"]] == [bg_id]

        # Doctor passes cleanly on upgraded store
        monkeypatch.setenv("AGENT_BUS_SEAT", "alpha")
        rc, out, err = _run_cli(["doctor", "--state-root", str(root), "--seat", "alpha", "--json"])
        assert rc in (0, 4) and err == ""
        checks = {c["id"]: c for c in json.loads(out)["checks"]}
        assert checks["schema"]["status"] == "pass"
        assert checks["schema"]["evidence"] == "schema_v2"
        assert checks["db"]["status"] == "pass"
    finally:
        if "server" in server_box:
            server_box["server"].should_exit = True
        thread.join(timeout=10.0)
        monkeypatch.setattr(_operations._listener, "build_managed_server", orig_build)
        for name, (propagate, handlers) in saved_logging.items():
            logger = logging.getLogger(name)
            logger.handlers[:] = handlers
            logger.propagate = propagate
    assert not errors and rc_box == [0]


def test_search_shadow_and_off_mode_hardening_and_edge_cases(tmp_path: Path) -> None:
    """Verify poller/service unconditional refusal, broadcast/channel grants, surrogates, and stubs."""
    inst = auth_server.AuthenticatedBusInstance(
        db_path=tmp_path / "bus.db",
        mode="off",
        broadcast_inboxes=["fleet-primary", "fleet-secondary"],
        read_byte_budget=1000,
    )
    try:
        _seed_isolated_messages(inst)

        # 1. Poller, wake-controller, and ungranted service principals refused even in off/shadow.
        for principal in (
            auth_server.Principal(
                principal_id="bus:seat-a",
                seat="seat-a",
                principal_kind="seat",
                client_class="poller",
                machine="fleet-primary",
                key_id="kpoll001",
                scope="bus",
                allowed_tools=auth_server.POLLER_ALLOWED_TOOLS,
            ),
            auth_server.Principal(
                principal_id="bus:seat-a",
                seat="seat-a",
                principal_kind="seat",
                client_class="wake-controller",
                machine="fleet-primary",
                key_id="kwake001",
                scope="bus",
                allowed_tools=auth_server.POLLER_ALLOWED_TOOLS,
            ),
            auth_server.Principal(
                principal_id="service:svc-ro",
                seat="svc-ro",
                principal_kind="service",
                client_class="service",
                machine="fleet-primary",
                key_id="ksvc0001",
                scope="service",
                allowed_tools=frozenset({"whoami"}),
            ),
        ):
            ctx = auth_server.AuthContext("c1", "shadow", "ok", principal, None, None, "POST", "/mcp")
            tok = auth_server._AUTH_CTX.set(ctx)
            try:
                res = inst.tools["search_messages"](query="unicorn")
                assert res["ok"] is False and res["error"] == "forbidden_tool"
            finally:
                auth_server._AUTH_CTX.reset(tok)

        # 2. Foreign broadcast search returns zero rows even in shadow mode.
        seat_a_p = auth_server.Principal(
            principal_id="bus:seat-a",
            seat="seat-a",
            principal_kind="seat",
            client_class="interactive",
            machine="fleet-primary",
            key_id="kseata01",
            scope="bus",
            allowed_tools=auth_server.ALL_SEAT_TOOLS,
        )
        ctx = auth_server.AuthContext("c2", "shadow", "ok", seat_a_p, None, None, "POST", "/mcp")
        tok = auth_server._AUTH_CTX.set(ctx)
        try:
            foreign = inst.tools["search_messages"](query="unicorn", agent="fleet-secondary")
            assert foreign["ok"] is True and foreign["messages"] == []
        finally:
            auth_server._AUTH_CTX.reset(tok)

        # 3. Bus principal with allowed_channels but without search_messages grant sees no channels.
        no_search_bridge = auth_server.Principal(
            principal_id="bus:seat-bridge",
            seat="seat-bridge",
            principal_kind="seat",
            client_class="interactive",
            machine="fleet-primary",
            key_id="kbridg01",
            scope="bus",
            allowed_tools=frozenset({"whoami", "read_inbox"}),
            allowed_channels=frozenset({"pub"}),
        )
        ctx = auth_server.AuthContext("c3", "shadow", "ok", no_search_bridge, None, None, "POST", "/mcp")
        tok = auth_server._AUTH_CTX.set(ctx)
        try:
            res = inst.tools["search_messages"](query="unicorn")
            assert res["ok"] is True
            assert all(not m["to_agent"].startswith("channel:") for m in res["messages"])
        finally:
            auth_server._AUTH_CTX.reset(tok)

        # 4. Lone surrogate in agent returns clean error (no UnicodeEncodeError).
        bad_agent = inst.tools["search_messages"](query="unicorn", agent="seat-\ud800")
        assert bad_agent["ok"] is False and bad_agent["error"] == "invalid_agent"

        # 5. Quote-only 512-char query respects minimum 1,000-byte budget.
        quote_flood = inst.tools["search_messages"](query='"' * 512, agent="seat-a")
        assert len(auth_server._mcp_json_bytes(quote_flood)) <= inst.read_byte_budget
        assert quote_flood["ok"] is False and quote_flood["error"] == "read_byte_budget_exceeded"

        # 6. Oversized headers_only hit never introduces body and preserves real body_chars.
        inst.tools["send_message"](
            "seat-a",
            "hdrneedle " + ("S" * 1500),
            "B" * 4321,
            from_agent="seat-b",
        )
        hdr = inst.tools["search_messages"](
            query="hdrneedle", agent="seat-a", headers_only=True, limit=5
        )
        assert hdr["ok"] is True and hdr["truncated"] is True and hdr["count"] == 1
        item = hdr["messages"][0]
        assert "body" not in item and "body_truncated" not in item
        assert item["body_chars"] == 4321
        assert len(auth_server._mcp_json_bytes(hdr)) <= inst.read_byte_budget

        # 7. CLI output redaction strips credential-shaped text from legacy returned messages.
        fake_gh = "ghp_" + "A" * 36
        redacted = _operations._redact_search_payload(
            {
                "ok": True,
                "messages": [
                    {"id": 1, "subject": f"leak {fake_gh}", "body": "clean", "result": None},
                ],
            }
        )
        assert fake_gh not in json.dumps(redacted)
        assert redacted["messages"][0]["subject"] == "[redacted:github_token]"
        assert redacted["messages"][0]["redacted_fields"] == ["subject"]
    finally:
        inst.close()


def test_schema_v2_without_fts5_and_restore_version_lineage_guards(
    spec: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify deterministic v2 without FTS5, FTS5-backed validation without FTS5, and restore guards."""
    scratch = _private_io.private(spec.root.parent / "standalone_v2")
    db = scratch / "bus.db"
    _schema.stage_fresh_v0_db(db)
    with closing(sqlite3.connect(db)) as c:
        c.execute(
            "INSERT INTO messages(ts,from_agent,to_agent,subject,body) "
            "VALUES(10.0,'seat-a','seat-b','no-fts','still preserved')"
        )
        c.commit()

    # Deterministic v0 -> v2 when SQLite lacks FTS5 (records fts5_enabled='0')
    epoch = secrets.token_hex(16)
    with monkeypatch.context() as mp:
        mp.setattr(_schema, "fts5_available", lambda: False)
        _schema.migrate(db, epoch, enable_fts5=True)
        assert _schema.preflight(db) == 2
        with _schema.inspect(db) as conn:
            assert _schema.epoch_of(conn) == epoch
            _schema.validate(conn, True)
            meta = dict(conn.execute("SELECT key,value FROM bus_meta"))
            assert meta["schema_version"] == "2" and meta["fts5_enabled"] == "0"
            assert _schema.has_fts5_schema(conn) is False

    # Existing FTS5-backed v2 DB is refused cleanly when opened on an FTS5-less SQLite build
    if _HAS_FTS5:
        db_fts = scratch / "bus_fts.db"
        _schema.stage_fresh_v0_db(db_fts)
        _schema.migrate(db_fts, epoch, enable_fts5=True)
        with monkeypatch.context() as mp:
            mp.setattr(_schema, "fts5_available", lambda: False)
            with _schema.inspect(db_fts) as conn:
                assert _schema.epoch_of(conn) == epoch
                with pytest.raises(ManagedError, match="fts5_unavailable"):
                    _schema.validate(conn, True)

    # Restore _verify rejects manifest user_version mismatch & _lineage rejects v2 -> v1 downgrade
    initialized(spec)
    second = export(spec, "v2-snap")
    assert _private_io.read(second)["user_version"] == 2
    # Stage a real v1 snapshot sibling with the same epoch to verify _lineage blocks v2 -> v1 downgrade
    first_dir = _private_io.private(second.parent.parent / "v1-snap")
    v1_db = first_dir / "bus.db"
    _schema.stage_fresh_v0_db(v1_db)
    store_epoch = _private_io.read(spec.root / "profile.json")["bus_epoch"]
    _schema.migrate(v1_db, store_epoch, enable_fts5=False)
    with pytest.raises(ValueError, match="schema downgrade"):
        _restore._lineage(second.parent, first_dir)
    # Manifest claiming user_version=1 for a v2 DB must fail _verify
    tampered = _private_io.read(second)
    tampered["user_version"] = 1
    _private_io.persist(second, tampered)
    inv = {second.parent.name: _private_io.digest(second)}
    with pytest.raises(ValueError, match="user_version mismatch"):
        _restore._verify(spec.root, second, inv)
