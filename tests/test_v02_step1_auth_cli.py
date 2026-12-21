# SPDX-License-Identifier: Apache-2.0
"""Step 1 tests: unified authenticated CLI, scopes, rate limits, and auth_admin."""

from __future__ import annotations

import asyncio
import datetime
import json
import os
import socket
import sqlite3
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import httpx
import pytest

from agent_bus_mcp import auth_admin, auth_client, auth_server, server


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


def _mcp_headers(token: str | None = None, host: str = "127.0.0.1:8765") -> dict[str, str]:
    headers = {
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
        "Host": host,
    }
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _parse_mcp_tool_result(resp: httpx.Response) -> dict[str, Any]:
    assert resp.status_code == 200, f"unexpected {resp.status_code}: {resp.text}"
    payload = resp.json()
    assert "result" in payload, f"expected JSON-RPC result, got {payload}"
    result = payload["result"]
    if "structuredContent" in result and isinstance(result["structuredContent"], dict):
        return result["structuredContent"]
    content = result.get("content") or []
    assert content and content[0]["type"] == "text"
    return json.loads(content[0]["text"])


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


def _make_registry(tmp_path: Path, records: list[dict[str, Any]]) -> Path:
    reg_dir = _private_dir(tmp_path, "auth-reg")
    reg_path = reg_dir / "auth_keys.json"
    auth_server.write_auth_keys_file(reg_path, records)
    return reg_path


def test_auto_enforce_and_timeboxed_override_runtime_snapback(tmp_path: Path) -> None:
    tok, rec, _ = auth_server.mint_token(seat="seat-a", scope="bus")
    reg = _make_registry(tmp_path, [rec])
    db = tmp_path / "bus.db"

    # Active keys + no explicit mode -> automatically enforces.
    inst = auth_server.AuthenticatedBusInstance(db_path=db, auth_keys_path=reg)
    try:
        assert inst.mode == "enforce"
    finally:
        inst.close()

    # Active keys + explicit off/shadow WITHOUT override -> refused fail-closed.
    for bad_mode in ("off", "shadow"):
        with pytest.raises(ValueError, match="allow-insecure-override-until"):
            auth_server.AuthenticatedBusInstance(
                db_path=db, auth_keys_path=reg, mode=bad_mode
            )

    # Override > 24h in future -> refused.
    too_far = _iso_utc(time.time() + 26 * 3600)
    with pytest.raises(ValueError, match="24-hour"):
        auth_server.AuthenticatedBusInstance(
            db_path=db,
            auth_keys_path=reg,
            mode="shadow",
            insecure_override_until=too_far,
        )

    # Override on exposed instance -> refused even if within 24h.
    soon = _iso_utc(time.time() + 600)
    with pytest.raises(ValueError, match="exposed/non-loopback"):
        auth_server.AuthenticatedBusInstance(
            db_path=db,
            auth_keys_path=reg,
            mode="shadow",
            is_exposed_instance=True,
            insecure_override_until=soon,
        )

    # Valid loopback override -> works until deadline, then snaps back to enforce at runtime.
    inst_ov = auth_server.AuthenticatedBusInstance(
        db_path=db,
        auth_keys_path=reg,
        mode="shadow",
        insecure_override_until=_iso_utc(time.time() + 300),
    )
    try:
        assert inst_ov.mode == "shadow"
        # Simulate deadline passing in-process: effective mode snaps to enforce immediately.
        inst_ov.insecure_override_until = time.time() - 1.0
        assert inst_ov.mode == "enforce"
    finally:
        inst_ov.close()

    assert tok.startswith("agentbus_")


def test_http_401_no_oracle_zero_sqlite_writes_and_406_probe(tmp_path: Path) -> None:
    now = time.time()
    tok_ok, rec_ok, _ = auth_server.mint_token(seat="seat-a", scope="bus")
    tok_exp, rec_exp, _ = auth_server.mint_token(
        seat="seat-b", scope="bus", issued_at=now - 100, expires_at=now - 10
    )
    tok_rev, rec_rev, _ = auth_server.mint_token(
        seat="seat-c", scope="bus", issued_at=now - 100, revoked_at=now - 5
    )
    reg = _make_registry(tmp_path, [rec_ok, rec_exp, rec_rev])
    log_dir = _private_dir(tmp_path, "logs")
    db = tmp_path / "bus.db"

    inst = auth_server.AuthenticatedBusInstance(
        db_path=db,
        auth_keys_path=reg,
        log_dir=log_dir,
        anon_reject_rate_per_sec=1000.0,
        anon_reject_burst=1000.0,
    )

    async def _run() -> None:
        async with inst.lifespan():
            transport = httpx.ASGITransport(app=inst.asgi_app, client=("127.0.0.1", 55000))
            async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8765") as client:
                # 1. Unauthenticated non-SSE GET /mcp liveness probe -> 406.
                probe = await client.get("/mcp", headers={"Host": "127.0.0.1:8765"})
                assert probe.status_code == 406

                # 2. All invalid/missing/expired/revoked bearer failures produce
                #    IDENTICAL 401 body (zero wire reason oracle) + RFC 6750 header.
                bad_tokens = [
                    None,
                    "not-a-valid-token",
                    "agentbus_deadbeef.wrongsecret0123456789abcdefghij",
                    tok_ok[:-4] + "ZZZZ",
                    tok_exp,
                    tok_rev,
                ]
                bodies = []
                for bt in bad_tokens:
                    r = await _rpc_call(client, "tools/list", token=bt)
                    assert r.status_code == 401
                    assert r.headers.get("www-authenticate") == 'Bearer realm="agent-bus"'
                    assert r.headers.get("cache-control") == "no-store"
                    data = r.json()
                    assert data == {"ok": False, "error": "unauthorized"}
                    assert "reason" not in data
                    bodies.append(data)
                assert all(b == bodies[0] for b in bodies)
                assert inst.middleware.inner_call_count == 0

                # 3. Verify ZERO SQLite auth_audit rows were written for anonymous rejects.
                with sqlite3.connect(str(db)) as conn:
                    audit_count = conn.execute("SELECT COUNT(*) FROM auth_audit").fetchone()[0]
                assert audit_count == 0
                assert inst.anon_rejections.total_recorded == len(bad_tokens) + 1

                # 4. Authenticated request succeeds with 200 and reports bus scope.
                ok_resp = await _rpc_call(
                    client,
                    "tools/call",
                    {"name": "whoami", "arguments": {}},
                    token=tok_ok,
                )
                who = _parse_mcp_tool_result(ok_resp)
                assert who["ok"] is True
                assert who["seat"] == "seat-a"
                assert who["scope"] == "bus"
                assert who["principal"] == "bus:seat-a"
                assert who["auth_mode"] == "enforce"

    try:
        asyncio.run(_run())
    finally:
        inst.close()

    # Flushed anonymous rejection summary landed in alarm JSONL log.
    alarm_log = log_dir / "auth-alarms.jsonl"
    assert alarm_log.exists()
    events = [json.loads(line) for line in alarm_log.read_text(encoding="utf-8").splitlines() if line.strip()]
    summaries = [e for e in events if e.get("event") == "anonymous_auth_rejections_summary"]
    assert summaries and summaries[-1]["total"] == 7


def test_all_tools_reject_identity_spoofing_in_enforce_mode(tmp_path: Path) -> None:
    tok_a, rec_a, _ = auth_server.mint_token(seat="seat-a", scope="bus")
    tok_b, rec_b, _ = auth_server.mint_token(seat="seat-b", scope="bus")
    reg = _make_registry(tmp_path, [rec_a, rec_b])
    db = tmp_path / "bus.db"
    inst = auth_server.AuthenticatedBusInstance(db_path=db, auth_keys_path=reg)

    async def _run() -> None:
        async with inst.lifespan():
            transport = httpx.ASGITransport(app=inst.asgi_app, client=("127.0.0.1", 55001))
            async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8765") as client:
                # Seed a private message addressed to seat-b (from seat-b to itself so seat-a is neither sender nor recipient).
                seed = _parse_mcp_tool_result(
                    await _rpc_call(
                        client,
                        "tools/call",
                        {
                            "name": "send_message",
                            "arguments": {
                                "from_agent": "seat-b",
                                "to_agent": "seat-b",
                                "subject": "private",
                                "body": "seat-b secret payload",
                            },
                        },
                        token=tok_b,
                    )
                )
                assert seed["ok"] is True
                mid = seed["message_id"]

                # Now seat-a tries to spoof seat-b on EVERY seat-scoped tool.
                spoof_cases = [
                    ("ping", {"agent": "seat-b"}),
                    (
                        "send_message",
                        {
                            "from_agent": "seat-b",
                            "to_agent": "seat-a",
                            "subject": "spoof",
                            "body": "hi",
                        },
                    ),
                    ("read_inbox", {"agent": "seat-b"}),
                    ("read_inbox_ids", {"agent": "seat-b"}),
                    ("read_inbox_status", {"agent": "seat-b", "ids": [mid]}),
                    ("get_message", {"message_id": mid, "agent": "seat-b"}),
                    ("get_message", {"message_id": mid, "agent": "seat-a"}),
                    ("ack_message", {"message_id": mid, "agent": "seat-b"}),
                    ("ack_message", {"message_id": mid, "agent": "seat-a"}),
                    ("complete_message", {"message_id": mid, "result": "forged", "agent": "seat-b"}),
                    ("complete_message", {"message_id": mid, "result": "forged", "agent": "seat-a"}),
                ]
                for tool_name, arguments in spoof_cases:
                    res = _parse_mcp_tool_result(
                        await _rpc_call(
                            client,
                            "tools/call",
                            {"name": tool_name, "arguments": arguments},
                            token=tok_a,
                        )
                    )
                    assert res["ok"] is False, f"{tool_name}({arguments}) should have been refused, got {res}"

                # Confirm seat-b's message was never acked or completed.
                status = _parse_mcp_tool_result(
                    await _rpc_call(
                        client,
                        "tools/call",
                        {"name": "read_inbox_status", "arguments": {"agent": "seat-b", "ids": [mid]}},
                        token=tok_b,
                    )
                )
                assert status["ok"] is True
                assert status["rows"] == [{"id": mid, "acked": False, "done": False}]

    try:
        asyncio.run(_run())
    finally:
        inst.close()


def test_scope_filtered_tools_list_and_service_loopback_only(tmp_path: Path) -> None:
    now = time.time()
    tok_bus, rec_bus, _ = auth_server.mint_token(seat="seat-a", scope="bus")
    tok_fac, rec_fac, _ = auth_server.mint_token(
        seat="ext-partner",
        scope="facade",
        allowed_channels=["partner-updates"],
        allowed_recipients=["orchestrator"],
    )
    tok_svc, rec_svc, _ = auth_server.mint_token(
        seat="svc-watchdog",
        scope="service",
        allowed_tools=["whoami", "list_agents"],
        expires_at=now + 3600,
    )
    reg = _make_registry(tmp_path, [rec_bus, rec_fac, rec_svc])
    db = tmp_path / "bus.db"

    # 1. Local loopback instance: tools/list is strictly filtered by scope; service works locally.
    local_inst = auth_server.AuthenticatedBusInstance(db_path=db, auth_keys_path=reg)

    async def _run_local() -> None:
        async with local_inst.lifespan():
            transport = httpx.ASGITransport(app=local_inst.asgi_app, client=("127.0.0.1", 55002))
            async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8765") as client:
                bus_tools = {
                    t["name"]
                    for t in (await _rpc_call(client, "tools/list", token=tok_bus)).json()["result"]["tools"]
                }
                assert "send_message" in bus_tools
                assert "list_agents" in bus_tools

                svc_tools = {
                    t["name"]
                    for t in (await _rpc_call(client, "tools/list", token=tok_svc)).json()["result"]["tools"]
                }
                assert svc_tools == {"whoami", "list_agents"}

                # Seed internal seat presence so we verify facade cannot see unlisted seats.
                await _rpc_call(
                    client,
                    "tools/call",
                    {"name": "ping", "arguments": {"agent": "seat-a"}},
                    token=tok_bus,
                )

                # Facade key sees NO internal bus tools in tools/list and cannot call read_changelog/send_message.
                fac_tools = {
                    t["name"]
                    for t in (await _rpc_call(client, "tools/list", token=tok_fac)).json()["result"]["tools"]
                }
                assert "send_message" not in fac_tools
                assert "read_inbox" not in fac_tools
                assert "read_changelog" not in fac_tools
                assert fac_tools <= auth_server.FACADE_SCOPE_TOOLS

                denied = _parse_mcp_tool_result(
                    await _rpc_call(
                        client,
                        "tools/call",
                        {"name": "read_changelog", "arguments": {}},
                        token=tok_fac,
                    )
                )
                assert denied["ok"] is False
                assert denied["error"] == "forbidden_tool"

                # Facade list_agents ONLY returns allowlisted recipients with coarse status (never seat-a or poller_only).
                fac_agents = _parse_mcp_tool_result(
                    await _rpc_call(
                        client,
                        "tools/call",
                        {"name": "list_agents", "arguments": {}},
                        token=tok_fac,
                    )
                )
                assert fac_agents == {
                    "ok": True,
                    "agents": [{"agent": "orchestrator", "status": "offline"}],
                }

                # Internal bus key cannot write to reserved channel:<name> without explicit allowed_channels grant.
                ch_denied = _parse_mcp_tool_result(
                    await _rpc_call(
                        client,
                        "tools/call",
                        {
                            "name": "send_message",
                            "arguments": {
                                "from_agent": "seat-a",
                                "to_agent": "channel:partner-updates",
                                "subject": "hi",
                                "body": "blocked",
                            },
                        },
                        token=tok_bus,
                    )
                )
                assert ch_denied["ok"] is False
                assert ch_denied["error"] == "forbidden_channel"

                # Service key works over loopback peer + loopback Host.
                svc_ok = _parse_mcp_tool_result(
                    await _rpc_call(
                        client,
                        "tools/call",
                        {"name": "whoami", "arguments": {}},
                        token=tok_svc,
                    )
                )
                assert svc_ok["ok"] is True
                assert svc_ok["scope"] == "service"

            # Non-loopback peer IP with service key -> 403 forbidden.
            remote_transport = httpx.ASGITransport(app=local_inst.asgi_app, client=("198.51.100.42", 55003))
            async with httpx.AsyncClient(transport=remote_transport, base_url="http://127.0.0.1:8765") as rclient:
                r403 = await _rpc_call(rclient, "tools/list", token=tok_svc)
                assert r403.status_code == 403

    try:
        asyncio.run(_run_local())
    finally:
        local_inst.close()

    # 2. Exposed instance (e.g. --public-host): service key is refused with 403 even from 127.0.0.1!
    exposed_inst = auth_server.AuthenticatedBusInstance(
        db_path=db,
        auth_keys_path=reg,
        is_exposed_instance=True,
        allowed_hosts=["127.0.0.1:8765", "bus.example.test"],
    )

    async def _run_exposed() -> None:
        async with exposed_inst.lifespan():
            transport = httpx.ASGITransport(app=exposed_inst.asgi_app, client=("127.0.0.1", 55004))
            async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8765") as client:
                r403 = await _rpc_call(
                    client, "tools/list", token=tok_svc, host="bus.example.test"
                )
                assert r403.status_code == 403

                # Bus key still succeeds on the exposed host.
                r200 = await _rpc_call(
                    client, "tools/list", token=tok_bus, host="bus.example.test"
                )
                assert r200.status_code == 200

    try:
        asyncio.run(_run_exposed())
    finally:
        exposed_inst.close()


def test_rate_limits_anonymous_and_per_key_isolation(tmp_path: Path) -> None:
    tok_a, rec_a, _ = auth_server.mint_token(seat="seat-a", scope="bus")
    tok_b, rec_b, _ = auth_server.mint_token(seat="seat-b", scope="bus")
    reg = _make_registry(tmp_path, [rec_a, rec_b])
    db = tmp_path / "bus.db"

    inst = auth_server.AuthenticatedBusInstance(
        db_path=db,
        auth_keys_path=reg,
        anon_reject_rate_per_sec=0.01,
        anon_reject_burst=2.0,
        per_key_rate_per_sec=0.01,
        per_key_burst=2.0,
    )

    async def _run() -> None:
        async with inst.lifespan():
            transport = httpx.ASGITransport(app=inst.asgi_app, client=("127.0.0.1", 55005))
            async with httpx.AsyncClient(transport=transport, base_url="http://127.0.0.1:8765") as client:
                # Exhaust anonymous burst (2) -> 3rd gets 429 + Retry-After.
                assert (await _rpc_call(client, "tools/list", token=None)).status_code == 401
                assert (await _rpc_call(client, "tools/list", token=None)).status_code == 401
                r429 = await _rpc_call(client, "tools/list", token=None)
                assert r429.status_code == 429
                assert r429.headers.get("retry-after") == "1"

                # Exhaust seat-a per-key burst (2) -> 3rd gets 429, while seat-b still gets 200!
                assert (await _rpc_call(client, "tools/list", token=tok_a)).status_code == 200
                assert (await _rpc_call(client, "tools/list", token=tok_a)).status_code == 200
                r_a = await _rpc_call(client, "tools/list", token=tok_a)
                assert r_a.status_code == 429
                assert r_a.headers.get("retry-after") == "1"

                r_b = await _rpc_call(client, "tools/list", token=tok_b)
                assert r_b.status_code == 200

    try:
        asyncio.run(_run())
    finally:
        inst.close()


def test_registry_invariants_cross_scope_collision_and_admin_scope(tmp_path: Path) -> None:
    # Admin is CLI-only and can never be minted as a network scope.
    with pytest.raises(ValueError, match="invalid scope"):
        auth_server.mint_token(seat="seat-a", scope="admin")

    # Cross-scope seat collision rejected on load.
    now = time.time()
    _, rec_bus, _ = auth_server.mint_token(seat="shared-seat", scope="bus")
    _, rec_svc, _ = auth_server.mint_token(
        seat="shared-seat",
        scope="service",
        allowed_tools=["whoami", "list_agents"],
        expires_at=now + 3600,
    )
    reg = _make_registry(tmp_path, [rec_bus, rec_svc])
    with pytest.raises(ValueError, match="cross-scope seat collision"):
        auth_server.AuthKeyStore(reg)


def test_auth_admin_cli_mint_rotate_revoke_list_and_live_reload(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    reg_dir = _private_dir(tmp_path, "admin-reg")
    out_parent = _private_dir(tmp_path, "creds")
    reg_path = reg_dir / "auth_keys.json"

    # 1. Mint bus key
    rc = auth_admin.main(
        [
            "--registry",
            str(reg_path),
            "mint",
            "--seat",
            "seat-alpha",
            "--scope",
            "bus",
            "--expires-in",
            "90d",
            "--output-dir",
            str(out_parent / "seat-alpha-1"),
        ]
    )
    assert rc == 0
    tok1 = (out_parent / "seat-alpha-1" / "bus.token").read_text(encoding="utf-8").strip()
    assert tok1.startswith("agentbus_")
    if os.name == "nt":
        auth_client.verify_windows_protected_path(reg_path, check_parent=True)

    # 2. Mint facade key (must start with ext- and have --allow-channel)
    rc_bad_facade = auth_admin.main(
        [
            "--registry",
            str(reg_path),
            "mint",
            "--seat",
            "partner-no-prefix",
            "--scope",
            "facade",
            "--allow-channel",
            "partner-updates",
            "--output-dir",
            str(out_parent / "bad-facade"),
        ]
    )
    assert rc_bad_facade == 1

    rc_fac = auth_admin.main(
        [
            "--registry",
            str(reg_path),
            "mint",
            "--seat",
            "ext-partner",
            "--scope",
            "facade",
            "--allow-channel",
            "partner-updates",
            "--allow-recipient",
            "orchestrator",
            "--expires-in",
            "30d",
            "--output-dir",
            str(out_parent / "ext-partner-1"),
        ]
    )
    assert rc_fac == 0

    # 3. Rotate seat-alpha (caps prior key overlap <= 30d)
    rc_rot = auth_admin.main(
        [
            "--registry",
            str(reg_path),
            "rotate",
            "--seat",
            "seat-alpha",
            "--expires-in",
            "90d",
            "--overlap",
            "7d",
            "--output-dir",
            str(out_parent / "seat-alpha-2"),
        ]
    )
    assert rc_rot == 0
    tok2 = (out_parent / "seat-alpha-2" / "bus.token").read_text(encoding="utf-8").strip()

    # 3rd concurrent live key for seat-alpha MUST fail (2-key cap).
    rc_third = auth_admin.main(
        [
            "--registry",
            str(reg_path),
            "rotate",
            "--seat",
            "seat-alpha",
            "--expires-in",
            "90d",
            "--output-dir",
            str(out_parent / "seat-alpha-3"),
        ]
    )
    assert rc_third == 1

    # 4. List never prints raw tokens or secret_sha256 hashes.
    capsys.readouterr()
    rc_list = auth_admin.main(["--registry", str(reg_path), "list", "--json"])
    assert rc_list == 0
    listed_raw = capsys.readouterr().out
    assert tok1 not in listed_raw
    assert tok2 not in listed_raw
    assert "secret_sha256" not in listed_raw
    listed = json.loads(listed_raw)["keys"]
    assert len(listed) == 3

    # 5. Live AuthKeyStore verifies both active keys, then immediately rejects tok1 after revoke.
    store = auth_server.AuthKeyStore(reg_path)
    p1, s1 = store.verify_bearer(f"Bearer {tok1}")
    p2, s2 = store.verify_bearer(f"Bearer {tok2}")
    assert p1 is not None and s1 == "ok"
    assert p2 is not None and s2 == "ok"

    rc_rev = auth_admin.main(
        ["--registry", str(reg_path), "revoke", "--key-id", p1.key_id]
    )
    assert rc_rev == 0
    p1_after, s1_after = store.verify_bearer(f"Bearer {tok1}")
    assert p1_after is None and s1_after == "revoked_token"
    p2_after, s2_after = store.verify_bearer(f"Bearer {tok2}")
    assert p2_after is not None and s2_after == "ok"


def test_cli_main_uses_uvicorn_proxy_headers_false(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    captured: dict[str, Any] = {}

    class _DummyServer:
        def __init__(self, config: Any) -> None:
            captured["config"] = config

        def run(self) -> None:
            captured["ran"] = True

    monkeypatch.setattr(server.uvicorn, "Server", _DummyServer)

    _, rec, _ = auth_server.mint_token(seat="seat-a", scope="bus")
    reg = _make_registry(tmp_path, [rec])
    db = tmp_path / "bus.db"
    server.main(
        [
            "--host",
            "127.0.0.1",
            "--port",
            "18765",
            "--db",
            str(db),
            "--auth-keys",
            str(reg),
        ]
    )
    assert captured.get("ran") is True
    cfg = captured["config"]
    assert cfg.proxy_headers is False
    assert cfg.server_header is False
    assert cfg.host == "127.0.0.1"
    assert cfg.port == 18765


def test_end_to_end_live_subprocess_server_401_and_200(tmp_path: Path) -> None:
    """Spawn the real CLI server on a throwaway loopback port and verify 401 + 200 over TCP."""
    tok, rec, _ = auth_server.mint_token(seat="seat-live", scope="bus")
    reg = _make_registry(tmp_path, [rec])
    db = tmp_path / "live.db"

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]

    env = dict(os.environ)
    env.pop("AGENT_BUS_AUTH_MODE", None)
    env.pop("AGENT_BUS_PUBLIC_HOST", None)
    env.pop("AGENT_BUS_ALLOWED_HOSTS", None)

    proc = subprocess.Popen(
        [
            sys.executable,
            "-m",
            "agent_bus_mcp.server",
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--db",
            str(db),
            "--auth-keys",
            str(reg),
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=env,
    )
    base_url = f"http://127.0.0.1:{port}"
    try:
        # Wait up to 10s for uvicorn to listen (GET /mcp returns 406 on non-SSE probe).
        ready = False
        deadline = time.time() + 10.0
        with httpx.Client(base_url=base_url, timeout=2.0) as client:
            while time.time() < deadline:
                if proc.poll() is not None:
                    out, err = proc.communicate(timeout=2)
                    raise AssertionError(
                        f"server exited early ({proc.returncode}): {err.decode(errors='replace')}"
                    )
                try:
                    r = client.get("/mcp")
                    if r.status_code == 406:
                        ready = True
                        break
                except httpx.HTTPError:
                    time.sleep(0.1)
            assert ready, "live agent-bus-mcp subprocess did not become ready in time"

            # Unauthenticated POST /mcp -> 401 + WWW-Authenticate: Bearer.
            unauth = client.post(
                "/mcp",
                headers=_mcp_headers(None, host=f"127.0.0.1:{port}"),
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            )
            assert unauth.status_code == 401
            assert unauth.headers.get("www-authenticate") == 'Bearer realm="agent-bus"'
            assert unauth.json() == {"ok": False, "error": "unauthorized"}

            # Authenticated POST /mcp -> 200 with verified identity.
            auth_resp = client.post(
                "/mcp",
                headers=_mcp_headers(tok, host=f"127.0.0.1:{port}"),
                json={
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/call",
                    "params": {"name": "whoami", "arguments": {}},
                },
            )
            who = _parse_mcp_tool_result(auth_resp)
            assert who["ok"] is True
            assert who["seat"] == "seat-live"
            assert who["scope"] == "bus"
            assert who["auth_mode"] == "enforce"
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def test_review_folds_origins_channel_audit_admin_prevalidate_and_probe_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify folded security invariants from Step 1 review:
    - public_host never auto-adds https://<public-host> to allowed_origins.
    - non-loopback --allowed-host marks instance exposed and rejects service keys (403).
    - unauthorized channel:<name> send records forbidden_channel in auth_audit.
    - auth_admin rejects invalid facade recipients before touching auth_keys.json on disk.
    - unauthenticated GET /mcp 406 probes consume the anonymous rate-limit bucket.
    """
    # 1. allowed_origins does NOT auto-add https://<public-host>.
    bus_tok, bus_rec, _ = auth_server.mint_token(seat="seat-alpha", scope="bus")
    svc_tok, svc_rec, _ = auth_server.mint_token(
        seat="svc-probe",
        scope="service",
        allowed_tools=["whoami", "ping"],
        expires_at=time.time() + 3600,
    )
    reg = _make_registry(tmp_path, [bus_rec, svc_rec])

    inst_pub = server.build_server_instance(
        db_path=tmp_path / "pub.db",
        auth_keys_path=reg,
        host="127.0.0.1",
        port=18766,
        public_host="bus.example.com",
    )
    try:
        ts = inst_pub.mcp.settings.transport_security
        assert ts is not None
        assert "https://bus.example.com" not in ts.allowed_origins
        assert any(h == "bus.example.com" for h in ts.allowed_hosts)
        assert inst_pub.is_exposed_instance is True
    finally:
        inst_pub.close()

    # 2. Non-loopback --allowed-host marks instance exposed -> service scope returns 403.
    inst_ext = server.build_server_instance(
        db_path=tmp_path / "ext.db",
        auth_keys_path=reg,
        host="127.0.0.1",
        port=18767,
        extra_hosts=["tunnel.example.com"],
    )
    try:
        assert inst_ext.is_exposed_instance is True

        async def _check_ext() -> None:
            async with inst_ext.mcp.session_manager.run():
                transport = httpx.ASGITransport(app=inst_ext.asgi_app)
                async with httpx.AsyncClient(
                    transport=transport, base_url="http://127.0.0.1:18767"
                ) as client:
                    # Service key rejected with 403 because non-loopback allowed host marks exposed.
                    r_svc = await client.post(
                        "/mcp",
                        headers=_mcp_headers(svc_tok, host="127.0.0.1:18767"),
                        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                    )
                    assert r_svc.status_code == 403

                    # 3. Unauthorized channel:<name> send records forbidden_channel audit row.
                    r_ch = await client.post(
                        "/mcp",
                        headers=_mcp_headers(bus_tok, host="127.0.0.1:18767"),
                        json={
                            "jsonrpc": "2.0",
                            "id": 2,
                            "method": "tools/call",
                            "params": {
                                "name": "send_message",
                                "arguments": {
                                    "to_agent": "channel:partner-a",
                                    "subject": "blocked",
                                    "body": "should audit",
                                    "from_agent": "seat-alpha",
                                },
                            },
                        },
                    )
                    payload = _parse_mcp_tool_result(r_ch)
                    assert payload["ok"] is False
                    assert payload["error"] == "forbidden_channel"

                    # 4. Unauthenticated GET /mcp 406 probes use dedicated probe_406_bucket
                    # so anonymous 401 floods cannot starve local liveness probes.
                    inst_ext.anon_reject_bucket = auth_server._TokenBucket(
                        rate_per_sec=0.001, burst=1.0
                    )
                    inst_ext.probe_406_bucket = auth_server._TokenBucket(
                        rate_per_sec=0.001, burst=2.0
                    )
                    # Exhaust 401 bucket first:
                    assert (
                        await client.post(
                            "/mcp",
                            json={"jsonrpc": "2.0", "id": 10, "method": "tools/list"},
                        )
                    ).status_code == 401
                    assert (
                        await client.post(
                            "/mcp",
                            json={"jsonrpc": "2.0", "id": 11, "method": "tools/list"},
                        )
                    ).status_code == 429
                    # Liveness probes still succeed up to probe_406_bucket burst, then 429:
                    assert (await client.get("/mcp")).status_code == 406
                    assert (await client.get("/mcp")).status_code == 406
                    r_429 = await client.get("/mcp")
                    assert r_429.status_code == 429
                    assert r_429.headers.get("retry-after") == "1"

        asyncio.run(_check_ext())

        with sqlite3.connect(inst_ext.db_path) as c:
            audit_rows = c.execute(
                "SELECT auth_result FROM auth_audit WHERE tool='send_message'"
            ).fetchall()
        assert ("forbidden_channel",) in audit_rows
    finally:
        inst_ext.close()

    # 5. auth_admin pre-validates facade recipients before touching auth_keys.json on disk.
    # Include the existing bus/service records' machine so the registry itself stays valid,
    # and use a protected output parent so Windows ACL verification passes and recipient
    # validation is genuinely exercised (M8).
    monkeypatch.setenv(
        "AGENT_BUS_BROADCAST_INBOXES", f"{bus_rec['machine']},fleet-broadcast"
    )
    before_bytes = reg.read_bytes()
    facade_out_parent = _private_dir(tmp_path, "facade-out-parent")
    bad_out = facade_out_parent / "bad-facade-out"
    rc = auth_admin.main(
        [
            "--registry",
            str(reg),
            "mint",
            "--seat",
            "ext-bad",
            "--scope",
            "facade",
            "--allow-channel",
            "partner-a",
            "--allow-recipient",
            "fleet-broadcast",
            "--output-dir",
            str(bad_out),
        ]
    )
    assert rc == 1
    assert reg.read_bytes() == before_bytes
    assert not bad_out.exists()

    # Positive control in the same protected parent: valid non-broadcast recipient mints cleanly.
    good_out = facade_out_parent / "good-facade-out"
    rc_ok = auth_admin.main(
        [
            "--registry",
            str(reg),
            "mint",
            "--seat",
            "ext-good",
            "--scope",
            "facade",
            "--allow-channel",
            "partner-a",
            "--allow-recipient",
            "seat-alpha",
            "--output-dir",
            str(good_out),
        ]
    )
    assert rc_ok == 0
    assert (good_out / "bus.token").exists()


def test_p1_1_live_auto_enforce_on_first_mint_empty_and_missing_sibling(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P1-1: minting the first active key transitions running bus to enforce without restart.

    Covers both:
    (a) explicit empty registry ``{"keys": []}`` -> mint -> anonymous gets 401;
    (b) missing default sibling ``<db_dir>/auth_keys.json`` -> mint -> anonymous gets 401.
    """
    monkeypatch.delenv("AGENT_BUS_AUTH_MODE", raising=False)
    monkeypatch.delenv("AGENT_BUS_INSECURE_OVERRIDE_UNTIL", raising=False)
    monkeypatch.delenv("AGENT_BUS_AUTH_KEYS", raising=False)

    # (a) Explicit empty registry at startup
    dir_a = _private_dir(tmp_path, "case_a")
    reg_a = dir_a / "auth_keys.json"
    auth_server.write_auth_keys_file(reg_a, [])
    inst_a = server.build_server_instance(
        db_path=dir_a / "bus.db",
        auth_keys_path=reg_a,
        log_dir=dir_a / "logs",
        host="127.0.0.1",
        port=18771,
    )
    try:
        assert inst_a.mode == "off"

        async def _run_a() -> None:
            async with inst_a.mcp.session_manager.run():
                transport = httpx.ASGITransport(app=inst_a.asgi_app)
                async with httpx.AsyncClient(
                    transport=transport, base_url="http://127.0.0.1:18771"
                ) as client:
                    # Before minting: anonymous succeeds in off mode
                    r_before = await client.post(
                        "/mcp",
                        headers=_mcp_headers(None, host="127.0.0.1:18771"),
                        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                    )
                    assert r_before.status_code == 200

                    # Mint first active key while server is running
                    tok_a, rec_a, _ = auth_server.mint_token(seat="seat-a")
                    auth_server.write_auth_keys_file(reg_a, [rec_a])

                    # Without restart: anonymous is now 401, minted key is 200
                    r_anon = await client.post(
                        "/mcp",
                        headers=_mcp_headers(None, host="127.0.0.1:18771"),
                        json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                    )
                    assert r_anon.status_code == 401
                    assert inst_a.mode == "enforce"

                    r_authed = await client.post(
                        "/mcp",
                        headers=_mcp_headers(tok_a, host="127.0.0.1:18771"),
                        json={"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
                    )
                    assert r_authed.status_code == 200

        asyncio.run(_run_a())
    finally:
        inst_a.close()

    # (b) Default sibling auth_keys.json absent at startup
    dir_b = _private_dir(tmp_path, "case_b")
    sibling_reg = dir_b / "auth_keys.json"
    assert not sibling_reg.exists()
    inst_b = server.build_server_instance(
        db_path=dir_b / "bus.db",
        log_dir=dir_b / "logs",
        host="127.0.0.1",
        port=18772,
    )
    try:
        assert inst_b.mode == "off"

        async def _run_b() -> None:
            async with inst_b.mcp.session_manager.run():
                transport = httpx.ASGITransport(app=inst_b.asgi_app)
                async with httpx.AsyncClient(
                    transport=transport, base_url="http://127.0.0.1:18772"
                ) as client:
                    # Before sibling exists: anonymous works and produces no reload errors
                    r_before = await client.post(
                        "/mcp",
                        headers=_mcp_headers(None, host="127.0.0.1:18772"),
                        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                    )
                    assert r_before.status_code == 200
                    assert inst_b.key_store.last_reload_error is None

                    # Mint into default sibling auth_keys.json via admin CLI
                    out_b = dir_b / "seat-b-creds"
                    rc = auth_admin.main(
                        [
                            "--registry",
                            str(sibling_reg),
                            "mint",
                            "--seat",
                            "seat-b",
                            "--output-dir",
                            str(out_b),
                        ]
                    )
                    assert rc == 0
                    tok_b = (out_b / "bus.token").read_text(encoding="utf-8").strip()

                    # Without restart: anonymous gets 401, minted key gets 200
                    r_anon = await client.post(
                        "/mcp",
                        headers=_mcp_headers(None, host="127.0.0.1:18772"),
                        json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                    )
                    assert r_anon.status_code == 401
                    assert inst_b.mode == "enforce"

                    r_authed = await client.post(
                        "/mcp",
                        headers=_mcp_headers(tok_b, host="127.0.0.1:18772"),
                        json={"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
                    )
                    assert r_authed.status_code == 200

        asyncio.run(_run_b())
    finally:
        inst_b.close()


def test_p1_2_machine_must_be_broadcast_inbox_and_blocks_ext_prefix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P1-2 + P3-9: machine cannot point at another seat; bus/service cannot use ext-*."""
    monkeypatch.setenv("AGENT_BUS_BROADCAST_INBOXES", "fleet-primary")
    reg_dir = _private_dir(tmp_path, "machine_reg")
    reg = reg_dir / "auth_keys.json"

    # Admin CLI rejects --machine seat-b (not a configured broadcast inbox)
    rc_bad_machine = auth_admin.main(
        [
            "--registry",
            str(reg),
            "mint",
            "--seat",
            "seat-a",
            "--machine",
            "seat-b",
            "--output-dir",
            str(reg_dir / "out-a"),
        ]
    )
    assert rc_bad_machine == 1
    assert not reg.exists()

    # Admin CLI rejects bus/service seat with ext-* prefix (P3-9)
    rc_bad_bus_ext = auth_admin.main(
        [
            "--registry",
            str(reg),
            "mint",
            "--seat",
            "ext-sneaky",
            "--scope",
            "bus",
            "--output-dir",
            str(reg_dir / "out-ext"),
        ]
    )
    assert rc_bad_bus_ext == 1
    rc_bad_svc_ext = auth_admin.main(
        [
            "--registry",
            str(reg),
            "mint",
            "--seat",
            "ext-svc",
            "--scope",
            "service",
            "--allow-tool",
            "whoami",
            "--allow-tool",
            "ping",
            "--expires-in",
            "1h",
            "--output-dir",
            str(reg_dir / "out-svc-ext"),
        ]
    )
    assert rc_bad_svc_ext == 1

    # Server AuthKeyStore also rejects hand-edited machine='seat-b' and ext-* bus keys
    _, rec_bad_machine, _ = auth_server.mint_token(seat="seat-a", machine="seat-b")
    auth_server.write_auth_keys_file(reg, [rec_bad_machine])
    with pytest.raises(ValueError, match="configured broadcast inbox"):
        auth_server.AuthKeyStore(reg)

    _, rec_bad_ext, _ = auth_server.mint_token(seat="ext-bus", machine="fleet-primary")
    auth_server.write_auth_keys_file(reg, [rec_bad_ext])
    with pytest.raises(ValueError, match="ext-\\*"):
        auth_server.AuthKeyStore(reg)


def test_p1_3_insecure_override_accept_and_snapback_emit_alarms(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """P1-3 + P3-1: insecure override logs alarms on accept and on expiry snapback."""
    reg_dir = _private_dir(tmp_path, "override_alarms")
    reg = reg_dir / "auth_keys.json"
    _, rec, _ = auth_server.mint_token(seat="seat-a")
    auth_server.write_auth_keys_file(reg, [rec])
    log_dir = _private_dir(tmp_path, "logs")

    deadline_iso = _iso_utc(time.time() + 600.0)
    inst = auth_server.AuthenticatedBusInstance(
        db_path=tmp_path / "bus.db",
        auth_keys_path=reg,
        mode="off",
        log_dir=log_dir,
        insecure_override_until=deadline_iso,
        is_exposed_instance=False,
    )
    try:
        assert inst.mode == "off"
        alarm_file = log_dir / "auth-alarms.jsonl"
        assert alarm_file.exists()
        events_accept = [
            json.loads(line)["event"]
            for line in alarm_file.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        assert "insecure_override_active" in events_accept

        # Simulate monotonic expiry even if wall clock moved backward (P3-1)
        assert inst._override_monotonic_deadline is not None
        inst._override_monotonic_deadline = time.monotonic() - 1.0
        assert inst.mode == "enforce"
        # Calling mode again does not duplicate the expiry alarm
        assert inst.mode == "enforce"

        events_after = [
            json.loads(line)["event"]
            for line in alarm_file.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        assert events_after.count("insecure_override_expired") == 1
    finally:
        inst.close()


def test_p2_and_bugbot_lazy_import_exposure_parity_and_rate_limit_order(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Covers P2-1, P2-3, P3-4, Bugbot #2, #3, #4, #6."""
    # P2-1 + Bugbot #6: importing server does not create ~/.agent-bus and tolerates bad env int
    fake_home = tmp_path / "isolated_home"
    fake_home.mkdir()
    env = os.environ.copy()
    env["HOME"] = str(fake_home)
    env["USERPROFILE"] = str(fake_home)
    env["AGENT_BUS_UNREAD_WARN_SECONDS"] = "not-an-int"
    env.pop("AGENT_BUS_DB", None)
    probe = subprocess.run(
        [
            sys.executable,
            "-c",
            (
                "import agent_bus_mcp.server as s; "
                "assert s.UNREAD_RECIPIENT_WARN_SECONDS == 3600; "
                "assert s._DEFAULT_INSTANCE is None"
            ),
        ],
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )
    assert probe.returncode == 0, probe.stderr
    assert not (fake_home / ".agent-bus").exists()

    # Bugbot #3 + Step 2: _validate_runtime_posture and build_server_instance agree
    # that deleted AGENT_BUS_ALLOW_NON_LOOPBACK is refused and 0 active keys on
    # loopback resolves to off.
    empty_dir = _private_dir(tmp_path, "empty_keys_dir")
    empty_reg = empty_dir / "auth_keys.json"
    auth_server.write_auth_keys_file(empty_reg, [])
    monkeypatch.setenv("AGENT_BUS_ALLOW_NON_LOOPBACK", "1")
    monkeypatch.delenv("AGENT_BUS_PUBLIC_HOST", raising=False)
    monkeypatch.delenv("AGENT_BUS_ALLOWED_HOSTS", raising=False)
    with pytest.raises(SystemExit, match="AGENT_BUS_ALLOW_NON_LOOPBACK"):
        server._validate_runtime_posture(
            host="0.0.0.0",
            auth_keys_path=empty_reg,
            explicit_mode="off",
        )
    with pytest.raises(ValueError, match="AGENT_BUS_ALLOW_NON_LOOPBACK"):
        server.build_server_instance(
            db_path=empty_dir / "bus.db",
            auth_keys_path=empty_reg,
            mode="off",
            host="0.0.0.0",
            port=18773,
        )
    monkeypatch.delenv("AGENT_BUS_ALLOW_NON_LOOPBACK", raising=False)
    server._validate_runtime_posture(
        host="127.0.0.1",
        auth_keys_path=empty_reg,
        explicit_mode="off",
    )
    inst_empty = server.build_server_instance(
        db_path=empty_dir / "bus.db",
        auth_keys_path=empty_reg,
        mode="off",
        host="127.0.0.1",
        port=18773,
    )
    try:
        assert inst_empty.is_exposed_instance is False
        assert inst_empty.mode == "off"
    finally:
        inst_empty.close()

    # P3-4: exposed instance refuses check_key_file_perms=False
    with pytest.raises(ValueError, match="check_key_file_perms=False"):
        auth_server.AuthenticatedBusInstance(
            db_path=tmp_path / "exposed_perms.db",
            auth_keys_path=empty_reg,
            is_exposed_instance=True,
            check_key_file_perms=False,
        )

    # Bugbot #4: per-key limiter triggers 429 before service-scope 403 refusal/alarm
    svc_dir = _private_dir(tmp_path, "svc_rl")
    svc_reg = svc_dir / "auth_keys.json"
    svc_tok, svc_rec, _ = auth_server.mint_token(
        seat="svc-rl",
        scope="service",
        allowed_tools=["whoami", "ping"],
        expires_at=time.time() + 3600,
    )
    auth_server.write_auth_keys_file(svc_reg, [svc_rec])
    svc_logs = _private_dir(tmp_path, "svc_rl_logs")
    inst_svc = server.build_server_instance(
        db_path=svc_dir / "bus.db",
        auth_keys_path=svc_reg,
        log_dir=svc_logs,
        host="127.0.0.1",
        port=18774,
        public_host="bus.example.test",
    )
    try:
        inst_svc.per_key_limiter = auth_server._PerKeyRateLimiter(
            rate_per_sec=0.001, burst=1.0
        )

        async def _run_svc_rl() -> None:
            async with inst_svc.mcp.session_manager.run():
                transport = httpx.ASGITransport(app=inst_svc.asgi_app)
                async with httpx.AsyncClient(
                    transport=transport, base_url="http://127.0.0.1:18774"
                ) as client:
                    # First request uses the 1 token and gets 403 (service refused on exposed)
                    r1 = await client.post(
                        "/mcp",
                        headers=_mcp_headers(svc_tok, host="127.0.0.1:18774"),
                        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                    )
                    assert r1.status_code == 403
                    # Second request is rate-limited (429) before hitting 403/alarm
                    r2 = await client.post(
                        "/mcp",
                        headers=_mcp_headers(svc_tok, host="127.0.0.1:18774"),
                        json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                    )
                    assert r2.status_code == 429

        asyncio.run(_run_svc_rl())
        alarm_lines = (svc_logs / "auth-alarms.jsonl").read_text(encoding="utf-8").splitlines()
        svc_alarms = [
            json.loads(line)
            for line in alarm_lines
            if line.strip() and json.loads(line).get("event") == "service_scope_remote_refused"
        ]
        assert len(svc_alarms) == 1
    finally:
        inst_svc.close()

    # P2-3: Windows icacls resolves under SystemRoot\System32 and owner check passes
    if os.name == "nt":
        icacls_path = auth_client._windows_icacls_exe()
        assert icacls_path.lower().endswith("\\system32\\icacls.exe")
        auth_client.verify_windows_owner(svc_reg)


# CPython's Windows os.mkdir(mode=0o700) DACL (CVE-2024-4030 fix: 3.11.10+, 3.12.4+, 3.13+)
# includes an explicit OWNER RIGHTS (S-1-3-4) ACE. Pytest's tmp dirs are made that way, and so
# is any directory a newer Python creates with mode 0o700.
_OWNER_RIGHTS_SID = "S-1-3-4"


@pytest.mark.skipif(os.name != "nt", reason="Windows DACL behavior")
@pytest.mark.parametrize("is_dir", [True, False])
def test_protect_windows_path_strips_explicit_owner_rights_ace(tmp_path: Path, is_dir: bool) -> None:
    target = tmp_path / ("owner-rights-dir" if is_dir else "owner-rights-file")
    if is_dir:
        target.mkdir()
    else:
        target.write_text("x", encoding="utf-8")
    inherit = "(OI)(CI)" if is_dir else ""
    subprocess.run(
        [
            auth_client._windows_icacls_exe(),
            str(target),
            "/inheritance:r",
            "/grant",
            f"*{_OWNER_RIGHTS_SID}:{inherit}F",
        ],
        check=True,
        capture_output=True,
    )

    auth_client.protect_windows_path(target, is_dir=is_dir)

    auth_client.verify_windows_protected_path(target, check_parent=False)
