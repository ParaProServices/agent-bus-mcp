# SPDX-License-Identifier: Apache-2.0
"""Regression tests for Issue #39 (option a, bus-only):
service keys must not carry ``allowed_channels`` at parse or mint time, and
``send_message`` must refuse ``channel:`` destinations for non-bus scopes with
the same refusal shape as ``_authorize_tool_and_seat``."""

from __future__ import annotations

import asyncio
import contextlib
import dataclasses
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


def _private_dir(parent: Path, name: str) -> Path:
    d = parent / name
    d.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        auth_client.protect_windows_path(d, is_dir=True)
    else:
        os.chmod(d, 0o700)
    return d


def _make_registry(tmp_path: Path, records: list[dict[str, Any]], name: str = "keys") -> Path:
    reg = _private_dir(tmp_path, name) / "auth_keys.json"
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


def test_service_key_with_allowed_channels_refused_at_parse(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AGENT_BUS_BROADCAST_INBOXES", "fleet-primary")
    now = time.time()
    _, rec_ok, _ = auth_server.mint_token(
        seat="svc-bridge",
        scope="service",
        machine="fleet-primary",
        allowed_tools=["whoami", "send_message"],
        expires_at=now + 3600,
    )
    # Control: service key with empty allowed_channels parses cleanly.
    reg_ok = _make_registry(tmp_path, [rec_ok], name="keys-ok")
    store_ok = auth_server.AuthKeyStore(reg_ok, broadcast_inboxes=["fleet-primary"])
    assert len(store_ok._records) == 1

    # Active service key carrying allowed_channels is rejected by validate_records and AuthKeyStore.
    rec_bad = dict(rec_ok)
    rec_bad["allowed_channels"] = ["pub"]
    with pytest.raises(ValueError, match="allowed_channels"):
        auth_server.AuthKeyStore.validate_records([rec_bad])
    reg_bad = _make_registry(tmp_path, [rec_bad], name="keys-bad")
    with pytest.raises(ValueError, match="allowed_channels"):
        auth_server.AuthKeyStore(reg_bad, broadcast_inboxes=["fleet-primary"])

    # Structural invariant also applies to revoked service keys.
    rec_bad_rev = dict(rec_bad)
    rec_bad_rev["revoked_at"] = 1.0
    with pytest.raises(ValueError, match="allowed_channels"):
        auth_server.AuthKeyStore.validate_records([rec_bad_rev])

    # mint_token itself refuses allowed_channels on service keys.
    with pytest.raises(ValueError, match="allowed_channels"):
        auth_server.mint_token(
            seat="svc-bridge",
            scope="service",
            machine="fleet-primary",
            allowed_tools=["whoami", "send_message"],
            allowed_channels=["pub"],
            expires_at=now + 3600,
        )


def test_service_key_with_allowed_channels_refused_at_mint_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("AGENT_BUS_BROADCAST_INBOXES", "fleet-primary")
    reg_dir = _private_dir(tmp_path, "reg")
    reg = reg_dir / "auth_keys.json"
    out_parent = _private_dir(tmp_path, "out")
    out_dir = out_parent / "svc-bridge"

    rc = auth_admin.main(
        [
            "--registry",
            str(reg),
            "mint",
            "--seat",
            "svc-bridge",
            "--scope",
            "service",
            "--allow-tool",
            "whoami",
            "--allow-tool",
            "send_message",
            "--allow-channel",
            "pub",
            "--expires-in",
            "24h",
            "--output-dir",
            str(out_dir),
        ]
    )
    err = capsys.readouterr().err
    assert rc == 1
    assert "ValueError" in err
    assert not out_dir.exists()
    assert not reg.exists()

    # mint-service subcommand also rejects --allow-channel via argparse.
    with pytest.raises(SystemExit) as excinfo:
        auth_admin.main(
            [
                "--registry",
                str(reg),
                "mint-service",
                "--seat",
                "svc-bridge",
                "--allow-tool",
                "whoami",
                "--allow-tool",
                "send_message",
                "--allow-channel",
                "pub",
                "--expires-in",
                "24h",
                "--output-dir",
                str(out_parent / "svc-bridge-2"),
            ]
        )
    assert excinfo.value.code != 0


def test_service_key_writing_to_granted_channel_refused_in_enforce_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("AGENT_BUS_INSECURE_OVERRIDE_UNTIL", raising=False)
    now = time.time()
    tok_svc, rec_svc, _ = auth_server.mint_token(
        seat="svc-bridge",
        scope="service",
        machine="fleet-primary",
        allowed_tools=["whoami", "send_message", "read_inbox", "get_message"],
        expires_at=now + 3600,
    )
    tok_rev, rec_rev, _ = auth_server.mint_token(
        seat="seat-reviewer",
        scope="bus",
        machine="fleet-primary",
        roles=["reviewer"],
        allowed_threads=["channel:pub"],
    )
    tok_bus, rec_bus, _ = auth_server.mint_token(
        seat="seat-bridge",
        scope="bus",
        machine="fleet-primary",
        allowed_channels=["pub"],
    )
    reg = _make_registry(tmp_path, [rec_svc, rec_rev, rec_bus], name="keys-svc")
    db_path = tmp_path / "bus.db"
    log_dir = _private_dir(tmp_path, "logs")
    inst = auth_server.AuthenticatedBusInstance(
        db_path=db_path,
        auth_keys_path=reg,
        log_dir=log_dir,
        mode="enforce",
        broadcast_inboxes=["fleet-primary"],
    )

    # Defense-in-depth: inject allowed_channels={"pub"} onto the loaded service
    # principal directly in memory so send_message's scope gate is exercised even
    # when AuthKeyStore._parse_entries rejects such records on disk.
    kid = rec_svc["key_id"]
    orig_entry = inst.key_store._records[kid]
    inst.key_store._records[kid] = dataclasses.replace(
        orig_entry,
        principal=dataclasses.replace(
            orig_entry.principal,
            allowed_channels=frozenset({"pub"}),
        ),
    )

    async def _run() -> None:
        async with inst.mcp.session_manager.run():
            transport = httpx.ASGITransport(
                app=inst.asgi_app, client=("127.0.0.1", 55139)
            )
            async with httpx.AsyncClient(
                transport=transport, base_url="http://127.0.0.1:8765"
            ) as client:
                # 1. Service key writing to channel:<granted> is refused with the same
                # shape as _authorize_tool_and_seat (no extra detail key).
                r_write = await _rpc_call(
                    client,
                    "tools/call",
                    {
                        "name": "send_message",
                        "arguments": {
                            "from_agent": "svc-bridge",
                            "to_agent": "channel:pub",
                            "subject": "Service bridge attempt",
                            "body": "must be refused",
                        },
                    },
                    token=tok_svc,
                    req_id=1,
                )
                assert _parse_tool_result(r_write) == {
                    "ok": False,
                    "error": "forbidden_channel",
                }

                # 2. Service key writing to an invalid channel name also gets forbidden_channel.
                r_bad = await _rpc_call(
                    client,
                    "tools/call",
                    {
                        "name": "send_message",
                        "arguments": {
                            "from_agent": "svc-bridge",
                            "to_agent": "channel:../bad",
                            "subject": "Bad channel",
                            "body": "must be refused",
                        },
                    },
                    token=tok_svc,
                    req_id=2,
                )
                assert _parse_tool_result(r_bad) == {
                    "ok": False,
                    "error": "forbidden_channel",
                }

                # 3. Read path agrees: read_inbox on channel:<granted> returns forbidden_channel.
                r_read = await _rpc_call(
                    client,
                    "tools/call",
                    {
                        "name": "read_inbox",
                        "arguments": {"agent": "channel:pub"},
                    },
                    token=tok_svc,
                    req_id=3,
                )
                assert _parse_tool_result(r_read) == {
                    "ok": False,
                    "error": "forbidden_channel",
                    "messages": [],
                }

                # 4. Seed a channel:pub row (and a historical row with from_agent=svc-bridge)
                # and verify get_message refuses BOTH service (even with injected grant /
                # historical sender match) and reviewer (matching thread="channel:pub"
                # without allowed_channels), while allowing a bus bridge key.
                r_seed = await _rpc_call(
                    client,
                    "tools/call",
                    {
                        "name": "send_message",
                        "arguments": {
                            "from_agent": "seat-bridge",
                            "to_agent": "channel:pub",
                            "thread": "channel:pub",
                            "subject": "Seed",
                            "body": "bridge payload",
                        },
                    },
                    token=tok_bus,
                    req_id=4,
                )
                d_seed = _parse_tool_result(r_seed)
                assert d_seed["ok"] is True
                ch_mid = d_seed["message_id"]

                with contextlib.closing(sqlite3.connect(str(db_path))) as conn:
                    cur = conn.execute(
                        "INSERT INTO messages (ts, from_agent, to_agent, subject, body, thread) "
                        "VALUES (?, ?, ?, ?, ?, ?)",
                        (
                            now,
                            "svc-bridge",
                            "channel:pub",
                            "Historical",
                            "legacy row",
                            "channel:pub",
                        ),
                    )
                    hist_mid = cur.lastrowid
                    conn.commit()
                assert hist_mid is not None

                for req_id, mid, tok in (
                    (5, ch_mid, tok_svc),
                    (6, hist_mid, tok_svc),
                    (7, ch_mid, tok_rev),
                ):
                    r_gm = await _rpc_call(
                        client,
                        "tools/call",
                        {"name": "get_message", "arguments": {"message_id": mid}},
                        token=tok,
                        req_id=req_id,
                    )
                    assert _parse_tool_result(r_gm) == {
                        "ok": False,
                        "error": "forbidden_read",
                    }

                r_gm_ok = await _rpc_call(
                    client,
                    "tools/call",
                    {"name": "get_message", "arguments": {"message_id": ch_mid}},
                    token=tok_bus,
                    req_id=8,
                )
                d_gm_ok = _parse_tool_result(r_gm_ok)
                assert d_gm_ok["ok"] is True
                assert d_gm_ok["message"]["id"] == ch_mid

    try:
        asyncio.run(_run())
    finally:
        inst.close()

    with contextlib.closing(sqlite3.connect(str(db_path))) as conn:
        svc_channel_rows = conn.execute(
            "SELECT id FROM messages WHERE to_agent LIKE 'channel:%' AND subject != 'Historical' AND from_agent = 'svc-bridge'"
        ).fetchall()
        send_audits = conn.execute(
            "SELECT tool, auth_result FROM auth_audit "
            "WHERE tool='send_message' AND auth_result='forbidden_channel'"
        ).fetchall()
        read_audits = conn.execute(
            "SELECT tool, auth_result FROM auth_audit "
            "WHERE tool='read_inbox' AND auth_result='forbidden_channel'"
        ).fetchall()
    assert svc_channel_rows == []
    assert len(send_audits) == 2
    assert len(read_audits) == 1

    alarms = _alarm_events(log_dir)
    send_alarms = [
        e
        for e in alarms
        if e.get("tool") == "send_message" and e.get("auth_result") == "forbidden_channel"
    ]
    assert len(send_alarms) == 2


@pytest.mark.parametrize("mode", ["off", "shadow"])
def test_service_key_writing_to_channel_refused_in_non_enforce_modes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, mode: str
) -> None:
    monkeypatch.delenv("AGENT_BUS_INSECURE_OVERRIDE_UNTIL", raising=False)
    now = time.time()
    tok_svc, rec_svc, _ = auth_server.mint_token(
        seat="svc-bridge",
        scope="service",
        machine="fleet-primary",
        allowed_tools=["whoami", "send_message"],
        expires_at=now + 3600,
    )
    reg = _make_registry(tmp_path, [rec_svc], name=f"keys-{mode}")
    db_path = tmp_path / f"bus-{mode}.db"
    log_dir = _private_dir(tmp_path, f"logs-{mode}")
    inst = auth_server.AuthenticatedBusInstance(
        db_path=db_path,
        auth_keys_path=reg,
        log_dir=log_dir,
        mode=mode,
        broadcast_inboxes=["fleet-primary"],
        insecure_override_until=_iso_utc(now + 3600.0),
    )
    kid = rec_svc["key_id"]
    orig_entry = inst.key_store._records[kid]
    inst.key_store._records[kid] = dataclasses.replace(
        orig_entry,
        principal=dataclasses.replace(
            orig_entry.principal,
            allowed_channels=frozenset({"pub"}),
        ),
    )

    async def _run() -> None:
        async with inst.mcp.session_manager.run():
            transport = httpx.ASGITransport(
                app=inst.asgi_app, client=("127.0.0.1", 55141)
            )
            async with httpx.AsyncClient(
                transport=transport, base_url="http://127.0.0.1:8765"
            ) as client:
                r = await _rpc_call(
                    client,
                    "tools/call",
                    {
                        "name": "send_message",
                        "arguments": {
                            "from_agent": "svc-bridge",
                            "to_agent": "channel:pub",
                            "subject": f"{mode} attempt",
                            "body": "must be refused",
                        },
                    },
                    token=tok_svc,
                    req_id=1,
                )
                assert _parse_tool_result(r) == {
                    "ok": False,
                    "error": "forbidden_channel",
                }

    try:
        asyncio.run(_run())
    finally:
        inst.close()


def test_bus_key_writing_to_granted_channel_succeeds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("AGENT_BUS_INSECURE_OVERRIDE_UNTIL", raising=False)
    monkeypatch.setenv("AGENT_BUS_BROADCAST_INBOXES", "fleet-primary")
    reg_dir = _private_dir(tmp_path, "reg")
    reg = reg_dir / "auth_keys.json"
    out_parent = _private_dir(tmp_path, "out")
    out_dir = out_parent / "seat-bridge"

    rc = auth_admin.main(
        [
            "--registry",
            str(reg),
            "mint",
            "--seat",
            "seat-bridge",
            "--scope",
            "bus",
            "--allow-channel",
            "pub",
            "--output-dir",
            str(out_dir),
        ]
    )
    assert rc == 0
    tok_bus = (out_dir / "bus.token").read_text(encoding="utf-8").strip()

    db_path = tmp_path / "bus.db"
    log_dir = _private_dir(tmp_path, "logs")
    inst = auth_server.AuthenticatedBusInstance(
        db_path=db_path,
        auth_keys_path=reg,
        log_dir=log_dir,
        mode="enforce",
        broadcast_inboxes=["fleet-primary"],
    )

    async def _run() -> None:
        async with inst.mcp.session_manager.run():
            transport = httpx.ASGITransport(
                app=inst.asgi_app, client=("127.0.0.1", 55140)
            )
            async with httpx.AsyncClient(
                transport=transport, base_url="http://127.0.0.1:8765"
            ) as client:
                # Positive control: bus key with allowed_channels=["pub"] writes to channel:pub.
                r_ok = await _rpc_call(
                    client,
                    "tools/call",
                    {
                        "name": "send_message",
                        "arguments": {
                            "from_agent": "seat-bridge",
                            "to_agent": "channel:pub",
                            "subject": "Bridge post",
                            "body": "hello channel",
                        },
                    },
                    token=tok_bus,
                    req_id=1,
                )
                d_ok = _parse_tool_result(r_ok)
                assert d_ok["ok"] is True
                assert d_ok["to"] == "channel:pub"

                # Matching read succeeds for the same bus key.
                r_read = await _rpc_call(
                    client,
                    "tools/call",
                    {
                        "name": "read_inbox",
                        "arguments": {"agent": "channel:pub"},
                    },
                    token=tok_bus,
                    req_id=2,
                )
                d_read = _parse_tool_result(r_read)
                assert d_read["ok"] is True
                assert len(d_read["messages"]) == 1
                assert d_read["messages"][0]["id"] == d_ok["message_id"]

                # Ungranted channel returns exact forbidden_channel shape.
                r_denied = await _rpc_call(
                    client,
                    "tools/call",
                    {
                        "name": "send_message",
                        "arguments": {
                            "from_agent": "seat-bridge",
                            "to_agent": "channel:other",
                            "subject": "Denied",
                            "body": "no grant",
                        },
                    },
                    token=tok_bus,
                    req_id=3,
                )
                assert _parse_tool_result(r_denied) == {
                    "ok": False,
                    "error": "forbidden_channel",
                }

                # Invalid channel name for a bus key returns invalid_channel.
                r_invalid = await _rpc_call(
                    client,
                    "tools/call",
                    {
                        "name": "send_message",
                        "arguments": {
                            "from_agent": "seat-bridge",
                            "to_agent": "channel:../bad",
                            "subject": "Invalid",
                            "body": "bad channel syntax",
                        },
                    },
                    token=tok_bus,
                    req_id=4,
                )
                assert _parse_tool_result(r_invalid) == {
                    "ok": False,
                    "error": "invalid_channel",
                }

    try:
        asyncio.run(_run())
    finally:
        inst.close()
