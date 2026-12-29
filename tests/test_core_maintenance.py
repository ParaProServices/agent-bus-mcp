# SPDX-License-Identifier: Apache-2.0
"""Regression tests for core server, transport, hook, and admin invariants."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import socket
import sys
import time
from pathlib import Path
from unittest.mock import MagicMock

import httpx
import pytest

from agent_bus_mcp import (
    _h11_admission as h11_adm,
)
from agent_bus_mcp import (
    _web_console as web_console,
)
from agent_bus_mcp import (
    auth_admin,
    auth_server,
    server,
    web_view,
)

ROOT = Path(__file__).resolve().parent.parent


def _load_bus_hook():
    path = ROOT / "plugins" / "agent-bus" / "scripts" / "bus_hook.py"
    spec = importlib.util.spec_from_file_location("bus_hook_under_test", path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


async def _rpc_call(
    client: httpx.AsyncClient,
    token: str,
    tool_name: str,
    arguments: dict,
    req_id: int,
) -> dict:
    resp = await client.post(
        "/mcp",
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/json, text/event-stream",
            "Content-Type": "application/json",
        },
        json={
            "jsonrpc": "2.0",
            "id": req_id,
            "method": "tools/call",
            "params": {"name": tool_name, "arguments": arguments},
        },
    )
    assert resp.status_code == 200, resp.text
    body = resp.text
    for line in body.splitlines():
        if line.startswith("data: "):
            body = line[6:]
            break
    payload = json.loads(body)
    text = payload["result"]["content"][0]["text"]
    return json.loads(text)


# 1. Standalone unguarded registry workflow is absent (publishing goes through publish.yml).
def test_1_standalone_registry_workflow_absent() -> None:
    assert not (ROOT / ".github" / "workflows" / "publish-mcp-registry.yml").exists()


# 2. Hook deadline connector refuses non-loopback resolved addresses.
def test_2_hook_connector_requires_resolved_loopback(monkeypatch: pytest.MonkeyPatch) -> None:
    hook = _load_bus_hook()
    conn_cls = hook._deadline_connection_class(time.monotonic() + 5.0)
    conn = conn_cls("localhost", 8765)

    def _fake_getaddrinfo(host, port, family=0, type_=0):
        return [(socket.AF_INET, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", ("203.0.113.5", port))]

    connect_called = False

    def _fail_if_connected(self, addr):
        nonlocal connect_called
        connect_called = True
        raise AssertionError("socket.connect should not be called for non-loopback address")

    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo)
    monkeypatch.setattr(socket.socket, "connect", _fail_if_connected)

    with pytest.raises(OSError, match="loopback"):
        conn.connect()
    assert connect_called is False


# 3. Remote --allowed-origin classifies the server instance as exposed (requires enforce).
def test_3_remote_allowed_origin_forces_enforce(tmp_path: Path) -> None:
    reg_dir = tmp_path / "reg"
    auth_admin._ensure_private_directory(reg_dir)
    keys = reg_dir / "auth_keys.json"
    auth_server.write_auth_keys_file(keys, [])
    with pytest.raises(ValueError, match="enforce"):
        server.resolve_server_config(
            db_path=tmp_path / "bus.db",
            auth_keys_path=keys,
            log_dir=tmp_path / "logs",
            host="127.0.0.1",
            explicit_mode="shadow",
            extra_origins=["https://console.example.com"],
            check_key_file_perms=True,
        )

    cfg = server.resolve_server_config(
        db_path=tmp_path / "bus_local.db",
        auth_keys_path=keys,
        log_dir=tmp_path / "logs_local",
        host="127.0.0.1",
        explicit_mode="shadow",
        extra_origins=["http://127.0.0.1:3000"],
        check_key_file_perms=True,
    )
    assert cfg.is_exposed is False


# 4. send_message restricts facade-task:* threads and ext-* recipients to assigned task replies.
def test_4_facade_task_reply_requires_assigned_task(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AGENT_BUS_BROADCAST_INBOXES", "fleet-primary")
    monkeypatch.setenv("AGENT_BUS_DEFAULT_MACHINE", "fleet-primary")
    monkeypatch.setenv("AGENT_BUS_SECURITY_ALERT_RECIPIENTS", "orchestrator")

    floor = time.time() - 5.0
    tok_ext, rec_ext, _ = auth_server.mint_token(
        seat="ext-partner",
        scope="facade",
        allowed_channels=["partner-updates"],
        allowed_recipients=["seat-assigned"],
        issued_at=floor,
    )
    tok_assigned, rec_assigned, _ = auth_server.mint_token(
        seat="seat-assigned",
        scope="bus",
        machine="fleet-primary",
        issued_at=floor,
    )
    tok_other, rec_other, _ = auth_server.mint_token(
        seat="seat-other",
        scope="bus",
        machine="fleet-primary",
        issued_at=floor,
    )
    reg = tmp_path / "auth_keys.json"
    auth_server.write_auth_keys_file(reg, [rec_ext, rec_assigned, rec_other])
    inst = auth_server.AuthenticatedBusInstance(
        db_path=tmp_path / "bus.db",
        auth_keys_path=reg,
        log_dir=tmp_path / "logs",
        mode="enforce",
        broadcast_inboxes=["fleet-primary"],
        check_key_file_perms=False,
        alarm_window_seconds=0.0,
    )

    async def _run() -> None:
        async with inst.mcp.session_manager.run():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=inst.asgi_app),
                base_url="http://127.0.0.1:8765",
            ) as client:
                # Unsolicited facade-task reply before any task -> refused.
                r1 = await _rpc_call(
                    client,
                    tok_other,
                    "send_message",
                    {
                        "from_agent": "seat-other",
                        "to_agent": "ext-partner",
                        "subject": "s",
                        "body": "unsolicited",
                        "thread": "facade-task:ext-partner",
                    },
                    1,
                )
                assert r1 == {"ok": False, "error": "forbidden_facade_reply"}

                # Unknown ext-* recipient -> refused.
                r2 = await _rpc_call(
                    client,
                    tok_other,
                    "send_message",
                    {
                        "from_agent": "seat-other",
                        "to_agent": "ext-unknown",
                        "subject": "s",
                        "body": "unsolicited",
                        "thread": "normal",
                    },
                    2,
                )
                assert r2 == {"ok": False, "error": "forbidden_facade_reply"}

                # Reserved facade-task: prefix to non-matching recipient -> refused.
                r3 = await _rpc_call(
                    client,
                    tok_other,
                    "send_message",
                    {
                        "from_agent": "seat-other",
                        "to_agent": "seat-assigned",
                        "subject": "s",
                        "body": "spoof",
                        "thread": "facade-task:ext-partner",
                    },
                    3,
                )
                assert r3 == {"ok": False, "error": "forbidden_facade_reply"}

                # External seat sends task to seat-assigned.
                t1 = await _rpc_call(
                    client,
                    tok_ext,
                    "send_task",
                    {"to_agent": "seat-assigned", "task": "please summarize"},
                    4,
                )
                assert t1["ok"] is True

                # Assigned seat may reply on facade-task:ext-partner.
                ok_rep = await _rpc_call(
                    client,
                    tok_assigned,
                    "send_message",
                    {
                        "from_agent": "seat-assigned",
                        "to_agent": "ext-partner",
                        "subject": "reply",
                        "body": "done",
                        "thread": "facade-task:ext-partner",
                    },
                    5,
                )
                assert ok_rep["ok"] is True
                with inst._conn() as c:
                    assigned_row = c.execute(
                        "SELECT last_seen FROM presence WHERE agent=?", ("seat-assigned",)
                    ).fetchone()
                    other_before = c.execute(
                        "SELECT last_seen FROM presence WHERE agent=?", ("seat-other",)
                    ).fetchone()
                assert assigned_row is not None and assigned_row[0] is not None

                # Unassigned seat is still refused and its presence does not move.
                bad_rep = await _rpc_call(
                    client,
                    tok_other,
                    "send_message",
                    {
                        "from_agent": "seat-other",
                        "to_agent": "ext-partner",
                        "subject": "reply",
                        "body": "nope",
                        "thread": "facade-task:ext-partner",
                    },
                    6,
                )
                assert bad_rep == {"ok": False, "error": "forbidden_facade_reply"}
                with inst._conn() as c:
                    other_after = c.execute(
                        "SELECT last_seen FROM presence WHERE agent=?", ("seat-other",)
                    ).fetchone()
                assert other_after == other_before

    try:
        asyncio.run(_run())
    finally:
        inst.close()


# 5. web_view sets socket read timeout and Windows SO_EXCLUSIVEADDRUSE.
def test_5_web_view_timeout_and_windows_exclusive_bind(monkeypatch: pytest.MonkeyPatch) -> None:
    assert isinstance(web_view._Handler.timeout, (int, float))
    assert web_view._Handler.timeout > 0

    fake_sock = MagicMock()
    srv = object.__new__(web_view._WebServer)
    srv.socket = fake_sock
    bound = False

    def _fake_super_bind(self):
        nonlocal bound
        bound = True

    monkeypatch.setattr(web_view.sys, "platform", "win32")
    monkeypatch.setattr(web_view.socket, "SO_EXCLUSIVEADDRUSE", 0xFFFFFFFB, raising=False)
    monkeypatch.setattr(web_view.ThreadingHTTPServer, "server_bind", _fake_super_bind)

    srv.server_bind()
    assert bound is True
    fake_sock.setsockopt.assert_called_once_with(
        web_view.socket.SOL_SOCKET, 0xFFFFFFFB, 1
    )


# 6. _web_console._read_body enforces an absolute deadline across reads.
def test_6_web_console_read_body_enforces_deadline() -> None:
    async def _stalled_receive():
        await asyncio.sleep(5.0)
        return {"type": "http.request", "body": b"late", "more_body": False}

    t0 = time.monotonic()
    res = asyncio.run(web_console._read_body(_stalled_receive, timeout_s=0.05))
    elapsed = time.monotonic() - t0
    assert res is None
    assert elapsed < 1.0

    chunks = 0

    async def _trickle_receive():
        nonlocal chunks
        chunks += 1
        await asyncio.sleep(0.03)
        return {"type": "http.request", "body": b"x", "more_body": True}

    t1 = time.monotonic()
    res2 = asyncio.run(web_console._read_body(_trickle_receive, timeout_s=0.08))
    elapsed2 = time.monotonic() - t1
    assert res2 is None
    assert elapsed2 < 1.0


# 7. _h11_admission caps connections per key and transport checks rate limiter before marking auth.
def test_7_admission_per_key_cap_and_rate_limit_order(tmp_path: Path) -> None:
    policy = h11_adm.AdmissionPolicy(
        expected_host=b"127.0.0.1:8765",
        max_connections=16,
        max_connections_per_key=2,
    )
    adm = h11_adm.Admission(policy)

    class _StubProto:
        def __init__(self, client):
            self.client = client
            self._adm_auth_key_id = None

    def _mk_conn(port: int):
        client = ("127.0.0.1", port)
        proto = _StubProto(client)
        adm.by_peer[client] = proto
        adm.unauthenticated[proto] = None
        return client, proto

    c1, p1 = _mk_conn(50001)
    c2, p2 = _mk_conn(50002)
    c3, p3 = _mk_conn(50003)
    c4, p4 = _mk_conn(50004)

    assert adm.admit_authenticated(c1, "key-a") is True
    assert adm.admit_authenticated(c1, "key-a") is True  # idempotent on same keep-alive socket
    assert adm.admit_authenticated(c2, "key-a") is True
    assert adm.admit_authenticated(c3, "key-a") is False  # 3rd socket for key-a refused
    assert p3 in adm.unauthenticated  # remains evictable
    assert adm.counts["per_key_connection_ceiling"] == 1
    assert adm.admit_authenticated(c4, "key-b") is True  # independent key unaffected

    # Transport checks per-key rate limiter before marking connection authenticated.
    tok, rec, _ = auth_server.mint_token(seat="seat-a", scope="bus", machine="m1")
    reg = tmp_path / "auth_keys.json"
    auth_server.write_auth_keys_file(reg, [rec])
    inst = auth_server.AuthenticatedBusInstance(
        db_path=tmp_path / "bus.db",
        auth_keys_path=reg,
        log_dir=tmp_path / "logs",
        mode="enforce",
        broadcast_inboxes=["m1"],
        check_key_file_perms=False,
        per_key_rate_per_sec=0.001,
        per_key_burst=1,
    )
    stub_adm = MagicMock()
    stub_adm.admit_authenticated.return_value = True
    inst.admission = stub_adm

    async def _run_rate() -> None:
        async with inst.mcp.session_manager.run():
            async with httpx.AsyncClient(
                transport=httpx.ASGITransport(app=inst.asgi_app),
                base_url="http://127.0.0.1:8765",
            ) as client:
                # Consume burst=1.
                await client.post(
                    "/mcp",
                    headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json"},
                    json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                )
                calls_after_first = stub_adm.admit_authenticated.call_count
                assert calls_after_first == 1
                # Second call hits rate limiter and must NOT call admit_authenticated.
                resp = await client.post(
                    "/mcp",
                    headers={"Authorization": f"Bearer {tok}", "Content-Type": "application/json"},
                    json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                )
                assert resp.status_code == 429
                assert stub_adm.admit_authenticated.call_count == calls_after_first

    try:
        asyncio.run(_run_rate())
    finally:
        inst.close()


# 8. auth_admin records secret-free audit rows for mint, rotate, and revoke.
def test_8_auth_admin_audit_rows_without_secrets(tmp_path: Path) -> None:
    reg_dir = tmp_path / "reg"
    out_parent = tmp_path / "creds"
    auth_admin._ensure_private_directory(reg_dir)
    auth_admin._ensure_private_directory(out_parent)
    reg = reg_dir / "auth_keys.json"
    out1 = out_parent / "out1"
    out2 = out_parent / "out2"

    assert (
        auth_admin.main(
            [
                "--registry",
                str(reg),
                "mint",
                "--seat",
                "seat-a",
                "--scope",
                "bus",
                "--expires-in",
                "90d",
                "--output-dir",
                str(out1),
            ]
        )
        == 0
    )
    tok1 = (out1 / "bus.token").read_text(encoding="utf-8").strip()
    kid1 = auth_server.AuthKeyStore.read_records(reg)[0]["key_id"]

    assert (
        auth_admin.main(
            [
                "--registry",
                str(reg),
                "rotate",
                "--seat",
                "seat-a",
                "--expires-in",
                "90d",
                "--output-dir",
                str(out2),
            ]
        )
        == 0
    )
    tok2 = (out2 / "bus.token").read_text(encoding="utf-8").strip()
    kid2 = auth_server.AuthKeyStore.read_records(reg)[1]["key_id"]

    assert auth_admin.main(["--registry", str(reg), "revoke", "--key-id", kid1]) == 0

    audit_path = auth_admin.audit_log_path(reg)
    assert audit_path.exists()
    raw_audit = audit_path.read_text(encoding="utf-8")
    rows = [json.loads(line) for line in raw_audit.splitlines() if line.strip()]
    assert [r["event"] for r in rows] == ["key_mint", "key_rotate", "key_revoke"]
    assert rows[0]["key_id"] == kid1
    assert rows[1]["key_id"] == kid2
    assert rows[1]["previous_key_id"] == kid1
    assert rows[2]["key_id"] == kid1
    assert rows[2]["revoked_at"] is not None

    records = auth_server.AuthKeyStore.read_records(reg)
    for secret in [tok1, tok2, *[r["secret_sha256"] for r in records]]:
        assert secret not in raw_audit


def test_8b_auth_admin_unusable_audit_log_fails_before_mutation_and_write_error_distinct(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    # 1. Unusable audit log (directory at audit_log_path) prevents mint, rotate, and revoke
    #    from mutating registry bytes or creating credential folders.
    reg_dir = tmp_path / "blocked"
    out_parent = tmp_path / "creds"
    auth_admin._ensure_private_directory(reg_dir)
    auth_admin._ensure_private_directory(out_parent)
    reg = reg_dir / "auth_keys.json"
    audit_path = auth_admin.audit_log_path(reg)

    # Mint one valid key first so rotate and revoke have a target record.
    out_init = out_parent / "out_init"
    assert (
        auth_admin.main(
            [
                "--registry",
                str(reg),
                "mint",
                "--seat",
                "seat-x",
                "--expires-in",
                "30d",
                "--output-dir",
                str(out_init),
            ]
        )
        == 0
    )
    kid_init = auth_server.AuthKeyStore.read_records(reg)[0]["key_id"]
    audit_path.unlink()
    audit_path.mkdir()  # Unusable audit log path (directory, not a regular file)

    before_bytes = reg.read_bytes()
    out_mint = out_parent / "out_mint_blocked"
    rc_mint = auth_admin.main(
        [
            "--registry",
            str(reg),
            "mint",
            "--seat",
            "seat-y",
            "--expires-in",
            "30d",
            "--output-dir",
            str(out_mint),
        ]
    )
    assert rc_mint != 0
    assert reg.read_bytes() == before_bytes
    assert not out_mint.exists()

    out_rot = out_parent / "out_rot_blocked"
    rc_rot = auth_admin.main(
        [
            "--registry",
            str(reg),
            "rotate",
            "--seat",
            "seat-x",
            "--expires-in",
            "30d",
            "--output-dir",
            str(out_rot),
        ]
    )
    assert rc_rot != 0
    assert reg.read_bytes() == before_bytes
    assert not out_rot.exists()

    rc_rev = auth_admin.main(["--registry", str(reg), "revoke", "--key-id", kid_init])
    assert rc_rev != 0
    assert reg.read_bytes() == before_bytes
    capsys.readouterr()

    # 2. If writing the audit row fails AFTER registry update, stderr emits a distinct message.
    audit_path.rmdir()
    real_write = auth_admin.os.write

    def _fail_audit_write(fd: int, data: bytes | memoryview) -> int:
        if b'"event":"key_mint"' in bytes(data):
            raise OSError("simulated disk full")
        return real_write(fd, data)

    monkeypatch.setattr(auth_admin.os, "write", _fail_audit_write)
    out_fail = out_parent / "out_write_fail"
    rc_fail = auth_admin.main(
        [
            "--registry",
            str(reg),
            "mint",
            "--seat",
            "seat-z",
            "--expires-in",
            "30d",
            "--output-dir",
            str(out_fail),
        ]
    )
    err = capsys.readouterr().err
    assert rc_fail == 1
    assert "Registry updated, but writing the admin audit log failed" in err

    # 3. Partial os.write() loops until the full row is written; 0-byte short write raises AuthAdminAuditWriteError.
    monkeypatch.undo()
    audit_path.write_text("", encoding="utf-8")
    real_write_2 = auth_admin.os.write
    chunks_seen: list[int] = []

    def _chunked_write(fd: int, data: bytes | memoryview) -> int:
        raw = bytes(data)
        if b'"event":"key_mint"' in raw or chunks_seen:
            step = min(17, len(raw))
            chunks_seen.append(step)
            return real_write_2(fd, raw[:step])
        return real_write_2(fd, data)

    monkeypatch.setattr(auth_admin.os, "write", _chunked_write)
    out_chunked = out_parent / "out_chunked"
    rc_chunked = auth_admin.main(
        [
            "--registry",
            str(reg),
            "mint",
            "--seat",
            "seat-chunk",
            "--expires-in",
            "30d",
            "--output-dir",
            str(out_chunked),
        ]
    )
    assert rc_chunked == 0
    assert len(chunks_seen) > 1
    parsed_rows = [json.loads(line) for line in audit_path.read_text(encoding="utf-8").splitlines() if line]
    assert parsed_rows[-1]["seat"] == "seat-chunk"

    monkeypatch.setattr(
        auth_admin.os,
        "write",
        lambda fd, data: 0 if b'"event":"key_mint"' in bytes(data) else real_write_2(fd, data),
    )
    out_zero = out_parent / "out_zero"
    rc_zero = auth_admin.main(
        [
            "--registry",
            str(reg),
            "mint",
            "--seat",
            "seat-zero",
            "--expires-in",
            "30d",
            "--output-dir",
            str(out_zero),
        ]
    )
    err_zero = capsys.readouterr().err
    assert rc_zero == 1
    assert "Registry updated, but writing the admin audit log failed" in err_zero


# 9. Non-ASCII sender names (e.g. Cyrillic homoglyphs of reserved names) are rejected.
def test_9_non_ascii_sender_name_rejected(tmp_path: Path) -> None:
    cyrillic_bus = "\u0430gent-bus"  # Cyrillic small letter a
    _canon, disallowed = auth_server.canonicalize_sender_name(cyrillic_bus)
    assert disallowed is True

    keys = tmp_path / "auth_keys.json"
    auth_server.write_auth_keys_file(keys, [])
    inst = auth_server.AuthenticatedBusInstance(
        db_path=tmp_path / "bus.db",
        auth_keys_path=keys,
        mode="off",
        log_dir=tmp_path / "logs",
        check_key_file_perms=False,
    )
    try:
        resp = inst.tools["send_message"](
            from_agent=cyrillic_bus,
            to_agent="agent-a",
            subject="test",
            body="hello",
        )
        assert resp == {"ok": False, "error": "invalid_sender_name"}
    finally:
        inst.close()
