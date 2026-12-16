# SPDX-License-Identifier: Apache-2.0
"""Regression tests for v0.2 hardening PR-C (I10, A1, I2/M2, I8, M1, and #32)."""

from __future__ import annotations

import asyncio
import datetime
import json
import os
import sqlite3
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import httpx
import pytest

from agent_bus_mcp import auth_admin, auth_client, auth_server, server


def _private_dir(tmp_path: Path, name: str) -> Path:
    d = tmp_path / name
    d.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        os.chmod(d, 0o700)
    else:
        auth_client.protect_windows_path(d, is_dir=True)
    return d


def _iso_utc(offset_seconds: float) -> str:
    dt = datetime.datetime.fromtimestamp(
        time.time() + offset_seconds, tz=datetime.timezone.utc
    )
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def _mcp_headers(token: str | None, *, host: str = "127.0.0.1:18781") -> dict[str, str]:
    headers = {
        "Host": host,
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
    }
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    return headers


def _parse_mcp_tool_result(resp: httpx.Response) -> dict[str, Any]:
    assert resp.status_code == 200, f"expected 200, got {resp.status_code}: {resp.text}"
    ctype = resp.headers.get("content-type", "")
    if "text/event-stream" in ctype:
        data_lines = [
            line[len("data:") :].strip()
            for line in resp.text.splitlines()
            if line.startswith("data:")
        ]
        payload = json.loads(data_lines[-1])
    else:
        payload = resp.json()
    res = payload["result"]
    if isinstance(res.get("structuredContent"), dict):
        sc = res["structuredContent"]
        return sc["result"] if "result" in sc and "ok" not in sc else sc
    content = res.get("content") or [{}]
    return json.loads(content[0]["text"])


async def _call_tool(
    client: httpx.AsyncClient,
    *,
    token: str | None,
    name: str,
    arguments: dict[str, Any],
    host: str = "127.0.0.1:18781",
) -> dict[str, Any]:
    r = await client.post(
        "/mcp",
        headers=_mcp_headers(token, host=host),
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        },
    )
    return _parse_mcp_tool_result(r)


# ---------------------------------------------------------------------------
# I10: read_changelog principal scoping
# ---------------------------------------------------------------------------


def test_i10_read_changelog_scoped_by_seat_thread_and_operator(tmp_path: Path) -> None:
    d = _private_dir(tmp_path, "i10")
    reg = d / "auth_keys.json"
    tok_a, rec_a, _ = auth_server.mint_token(seat="seat-a", machine="ws-a")
    tok_b, rec_b, _ = auth_server.mint_token(seat="seat-b", machine="ws-a")
    tok_c, rec_c, _ = auth_server.mint_token(seat="seat-c", machine="ws-b")
    tok_rev, rec_rev, _ = auth_server.mint_token(
        seat="seat-rev",
        machine="ws-a",
        roles=("reviewer",),
        allowed_threads=("thread-review",),
    )
    tok_scoped, rec_scoped, _ = auth_server.mint_token(
        seat="seat-scoped",
        machine="ws-a",
        allowed_threads=("thread-review",),
    )
    tok_op, rec_op, _ = auth_server.mint_token(
        seat="seat-op",
        machine="ws-a",
        roles=("operator",),
    )
    auth_server.write_auth_keys_file(
        reg, [rec_a, rec_b, rec_c, rec_rev, rec_scoped, rec_op]
    )

    inst = auth_server.AuthenticatedBusInstance(
        db_path=d / "bus.db",
        auth_keys_path=reg,
        log_dir=d / "logs",
        mode="enforce",
        broadcast_inboxes=frozenset({"ws-a", "ws-b"}),
        allowed_hosts=("127.0.0.1:18781",),
        allowed_origins=("http://127.0.0.1:18781",),
    )
    try:
        now = time.time()
        with inst._conn() as c:
            c.execute("BEGIN IMMEDIATE")
            rows = [
                # 1: seat-a -> seat-b on thread-ab (visible to seat-a and seat-b, not seat-c/rev)
                ("seat-a", "seat-b", "ab-task", "thread-ab", "seat-b", "ab-done", "bus:seat-a", "bus:seat-b"),
                # 2: seat-b -> seat-c on thread-bc (private to b/c; hidden from seat-a)
                ("seat-b", "seat-c", "bc-secret", "thread-bc", "seat-c", "bc-done", "bus:seat-b", "bus:seat-c"),
                # 3: seat-b -> seat-c on thread-review (visible to reviewer on thread-review)
                ("seat-b", "seat-c", "rev-task", "thread-review", "seat-c", "rev-done", "bus:seat-b", "bus:seat-c"),
                # 4: broadcast on ws-a (visible to ws-a seats, not ws-b seat-c or thread-limited rev)
                ("seat-b", "ws-a", "bcast-a", "thread-bcast-a", "seat-b", "bcast-a-done", "bus:seat-b", "bus:seat-b"),
                # 5: broadcast on ws-b (visible to ws-b seat-c, hidden from ws-a seat-a)
                ("seat-c", "ws-b", "bcast-b", "thread-bcast-b", "seat-c", "bcast-b-done", "bus:seat-c", "bus:seat-c"),
            ]
            for idx, (frm, to, subj, thr, done_by, res, auth_p, done_p) in enumerate(rows, 1):
                c.execute(
                    """
                    INSERT INTO messages(
                        ts, from_agent, to_agent, subject, body, thread,
                        acked, acked_ts, done, done_ts, done_by, result,
                        authenticated_from_principal, done_auth_principal
                    ) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        now + idx,
                        frm,
                        to,
                        subj,
                        "body",
                        thr,
                        1,
                        now + idx,
                        1,
                        now + idx,
                        done_by,
                        res,
                        auth_p,
                        done_p,
                    ),
                )
            c.execute("COMMIT")

        async def _run() -> None:
            async with inst.lifespan():
                transport = httpx.ASGITransport(app=inst.asgi_app)
                async with httpx.AsyncClient(
                    transport=transport, base_url="http://127.0.0.1:18781"
                ) as client:
                    # Standard seat key (seat-a on ws-a) sees own + ws-a broadcast only
                    out_a = await _call_tool(
                        client, token=tok_a, name="read_changelog", arguments={}
                    )
                    assert out_a["ok"] is True
                    subjs_a = {e["subject"] for e in out_a["entries"]}
                    assert subjs_a == {"ab-task", "bcast-a"}

                    # seat-a probing agent=seat-c or thread=thread-bc still sees nothing private
                    probe_agent = await _call_tool(
                        client,
                        token=tok_a,
                        name="read_changelog",
                        arguments={"agent": "seat-c"},
                    )
                    assert probe_agent["ok"] is True
                    assert probe_agent["entries"] == []

                    probe_thread = await _call_tool(
                        client,
                        token=tok_a,
                        name="read_changelog",
                        arguments={"thread": "thread-bc"},
                    )
                    assert probe_thread["ok"] is True
                    assert probe_thread["entries"] == []

                    # Thread-limited reviewer sees ONLY allowed_threads
                    out_rev = await _call_tool(
                        client, token=tok_rev, name="read_changelog", arguments={}
                    )
                    assert out_rev["ok"] is True
                    assert {e["subject"] for e in out_rev["entries"]} == {"rev-task"}

                    # Non-reviewer seat with allowed_threads cannot read other seats' tasks on that thread
                    out_scoped = await _call_tool(
                        client, token=tok_scoped, name="read_changelog", arguments={}
                    )
                    assert out_scoped["ok"] is True
                    assert out_scoped["entries"] == []

                    # Operator sees everything
                    out_op = await _call_tool(
                        client, token=tok_op, name="read_changelog", arguments={}
                    )
                    assert out_op["ok"] is True
                    assert {e["subject"] for e in out_op["entries"]} == {
                        "ab-task",
                        "bc-secret",
                        "rev-task",
                        "bcast-a",
                        "bcast-b",
                    }

                    # Negative since_ts rejected before ok audit
                    bad_ts = await _call_tool(
                        client,
                        token=tok_a,
                        name="read_changelog",
                        arguments={"since_ts": -1.0},
                    )
                    assert bad_ts["ok"] is False

        asyncio.run(_run())
    finally:
        inst.close()


# ---------------------------------------------------------------------------
# A1: Refuse unkeyed restart when registry has key history
# ---------------------------------------------------------------------------


def test_a1_refuses_unkeyed_restart_with_revoked_or_expired_history(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("AGENT_BUS_AUTH_MODE", raising=False)
    monkeypatch.delenv("AGENT_BUS_INSECURE_OVERRIDE_UNTIL", raising=False)
    monkeypatch.delenv("AGENT_BUS_AUTH_KEYS", raising=False)

    # Case 1: Registry with only a revoked key
    d_rev = _private_dir(tmp_path, "revoked_history")
    reg_rev = d_rev / "auth_keys.json"
    _, rec_rev, _ = auth_server.mint_token(seat="seat-a")
    rec_rev["revoked_at"] = time.time() - 60.0
    auth_server.write_auth_keys_file(reg_rev, [rec_rev])

    with pytest.raises(ValueError, match="key history"):
        server.resolve_server_config(
            db_path=d_rev / "bus.db",
            auth_keys_path=reg_rev,
            host="127.0.0.1",
            port=18782,
        )

    with pytest.raises(ValueError, match="key history"):
        auth_server.AuthenticatedBusInstance(
            db_path=d_rev / "bus.db",
            auth_keys_path=reg_rev,
            log_dir=d_rev / "logs",
            mode=None,
        )

    # Explicit off/shadow without override is also refused
    with pytest.raises(ValueError, match="key history"):
        auth_server.AuthenticatedBusInstance(
            db_path=d_rev / "bus.db",
            auth_keys_path=reg_rev,
            log_dir=d_rev / "logs",
            mode="off",
        )

    # With explicit time-limited override, auto mode starts in off and snaps to enforce on expiry
    inst_ov = auth_server.AuthenticatedBusInstance(
        db_path=d_rev / "bus.db",
        auth_keys_path=reg_rev,
        log_dir=d_rev / "logs",
        mode=None,
        insecure_override_until=_iso_utc(600),
    )
    try:
        assert inst_ov.mode == "off"
        inst_ov._override_monotonic_deadline = time.monotonic() - 1.0
        assert inst_ov.mode == "enforce"
    finally:
        inst_ov.close()

    # Case 2: Registry with only an expired key
    d_exp = _private_dir(tmp_path, "expired_history")
    reg_exp = d_exp / "auth_keys.json"
    _, rec_exp, _ = auth_server.mint_token(seat="seat-a", expires_at=time.time() - 10.0)
    auth_server.write_auth_keys_file(reg_exp, [rec_exp])

    with pytest.raises(ValueError, match="key history"):
        server.resolve_server_config(
            db_path=d_exp / "bus.db",
            auth_keys_path=reg_exp,
            host="127.0.0.1",
            port=18783,
        )


# ---------------------------------------------------------------------------
# I2 / M2: Serialized JSON byte budget + oversized stub
# ---------------------------------------------------------------------------


def test_i2_m2_read_inbox_serialized_budget_and_oversized_stub(tmp_path: Path) -> None:
    d = _private_dir(tmp_path, "budget")
    inst = auth_server.AuthenticatedBusInstance(
        db_path=d / "bus.db",
        auth_keys_path=None,
        log_dir=d / "logs",
        mode="off",
        read_byte_budget=1000,
    )
    try:
        # 1) Quote-heavy body expands 2x under JSON escaping
        inst.tools["send_message"](
            from_agent="seat-a",
            to_agent="seat-quotes",
            subject="quotes",
            body='"' * 1500,
        )
        page_q = inst.tools["read_inbox"](agent="seat-quotes", unread_only=True)
        assert page_q["ok"] is True
        assert page_q["truncated"] is True
        assert page_q["messages"][0]["body_truncated"] is True
        raw_q = json.dumps(page_q, ensure_ascii=False).encode("utf-8")
        assert len(raw_q) <= 1000

        # 2) Control-char body expands 6x under JSON escaping
        inst.tools["send_message"](
            from_agent="seat-a",
            to_agent="seat-ctrl",
            subject="ctrl",
            body="\x00" * 500,
        )
        page_c = inst.tools["read_inbox"](agent="seat-ctrl", unread_only=True)
        assert page_c["ok"] is True
        assert page_c["truncated"] is True
        raw_c = json.dumps(page_c, ensure_ascii=False).encode("utf-8")
        assert len(raw_c) <= 1000

        # 3) 3000-char subject + huge thread returns explicit oversized stub within budget
        send_res = inst.tools["send_message"](
            from_agent="seat-a",
            to_agent="seat-subj",
            subject="S" * 3000,
            body="full-body-value",
            thread="T" * 1500,
        )
        assert send_res["ok"] is True
        mid = send_res["message_id"]

        page_s = inst.tools["read_inbox"](agent="seat-subj", unread_only=True)
        assert page_s["ok"] is True
        assert page_s["truncated"] is True
        msg_s = page_s["messages"][0]
        assert msg_s["oversized"] is True
        assert msg_s["subject_truncated"] is True
        assert msg_s["body_truncated"] is True
        assert msg_s["full_bytes"] > 3000
        raw_s = json.dumps(page_s, ensure_ascii=False).encode("utf-8")
        assert len(raw_s) <= 1000

        # Full content remains retrievable via get_message
        full = inst.tools["get_message"](message_id=mid, agent="seat-subj")
        assert full["ok"] is True
        assert full["message"]["subject"] == "S" * 3000
        assert full["message"]["body"] == "full-body-value"

        # 4) Oversized from_agent/to_agent stub still stays within budget
        inst.tools["send_message"](
            from_agent="F" * 900,
            to_agent="seat-long-from",
            subject="ok",
            body="x",
        )
        page_lf = inst.tools["read_inbox"](agent="seat-long-from", unread_only=True)
        assert page_lf["ok"] is True
        assert page_lf["truncated"] is True
        assert page_lf["messages"][0]["oversized"] is True
        assert len(json.dumps(page_lf, ensure_ascii=False).encode("utf-8")) <= 1000

        # 5) Multi-message page whose complete plain reply fits budget is NOT truncated
        inst.tools["send_message"](
            from_agent="seat-a", to_agent="seat-fit", subject="m1", body="a" * 100
        )
        inst.tools["send_message"](
            from_agent="seat-a", to_agent="seat-fit", subject="m2", body="b" * 100
        )
        page_fit = inst.tools["read_inbox"](agent="seat-fit", unread_only=True)
        assert page_fit["ok"] is True
        assert page_fit["count"] == 2
        assert "truncated" not in page_fit
        assert len(auth_server._mcp_json_bytes(page_fit)) <= 1000
        assert len(json.dumps(page_fit, ensure_ascii=False).encode("utf-8")) <= 1000
    finally:
        inst.close()


# ---------------------------------------------------------------------------
# I8: send_message atomic DB commit + resilient post-commit audit log
# ---------------------------------------------------------------------------


def test_i8_send_message_audit_atomicity_and_post_commit_log_resilience(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    d = _private_dir(tmp_path, "i8")
    reg = d / "auth_keys.json"
    tok_a, rec_a, _ = auth_server.mint_token(seat="seat-a")
    auth_server.write_auth_keys_file(reg, [rec_a])

    inst = auth_server.AuthenticatedBusInstance(
        db_path=d / "bus.db",
        auth_keys_path=reg,
        log_dir=d / "logs",
        mode="enforce",
        allowed_hosts=("127.0.0.1:18784",),
        allowed_origins=("http://127.0.0.1:18784",),
    )
    try:
        # Case 1: JSONL audit logger raises OSError AND sys.stderr raises OSError after COMMIT -> send still succeeds
        def _boom(_row: dict[str, Any]) -> None:
            raise OSError("simulated disk full")

        class _BrokenStderr:
            def write(self, _s: str) -> int:
                raise OSError("stderr closed")

        monkeypatch.setattr(inst.audit_logger, "log_request", _boom)
        monkeypatch.setattr(sys, "stderr", _BrokenStderr())

        async def _run() -> None:
            async with inst.lifespan():
                transport = httpx.ASGITransport(app=inst.asgi_app)
                async with httpx.AsyncClient(
                    transport=transport, base_url="http://127.0.0.1:18784"
                ) as client:
                    # Case 1: JSONL audit logger raises OSError after SQLite COMMIT -> send still succeeds
                    res = await _call_tool(
                        client,
                        token=tok_a,
                        name="send_message",
                        arguments={
                            "from_agent": "seat-a",
                            "to_agent": "seat-b",
                            "subject": "committed",
                            "body": "ok-despite-log-error",
                        },
                        host="127.0.0.1:18784",
                    )
                    assert res["ok"] is True
                    committed_id = res["message_id"]

                    with inst._conn() as c:
                        msg_row = c.execute(
                            "SELECT id FROM messages WHERE id=?", (committed_id,)
                        ).fetchone()
                        aud_row = c.execute(
                            "SELECT target_message_id, auth_result FROM auth_audit WHERE target_message_id=?",
                            (committed_id,),
                        ).fetchone()
                    assert msg_row is not None
                    assert aud_row is not None
                    assert aud_row["auth_result"] == "ok"

                    # Case 2: SQLite error on auth_audit insert rolls back messages insert atomically
                    with inst._conn() as c:
                        c.execute("BEGIN IMMEDIATE")
                        c.execute(
                            """
                            CREATE TRIGGER fail_audit_insert
                            BEFORE INSERT ON auth_audit
                            BEGIN
                                SELECT RAISE(ABORT, 'simulated audit db failure');
                            END
                            """
                        )
                        c.execute("COMMIT")

                    resp_fail = await client.post(
                        "/mcp",
                        headers=_mcp_headers(tok_a, host="127.0.0.1:18784"),
                        json={
                            "jsonrpc": "2.0",
                            "id": 1,
                            "method": "tools/call",
                            "params": {
                                "name": "send_message",
                                "arguments": {
                                    "from_agent": "seat-a",
                                    "to_agent": "seat-b",
                                    "subject": "must-rollback",
                                    "body": "should-not-persist",
                                },
                            },
                        },
                    )
                    assert resp_fail.status_code == 200
                    ctype = resp_fail.headers.get("content-type", "")
                    if "text/event-stream" in ctype:
                        data_lines = [
                            line[len("data:") :].strip()
                            for line in resp_fail.text.splitlines()
                            if line.startswith("data:")
                        ]
                        fail_payload = json.loads(data_lines[-1])
                    else:
                        fail_payload = resp_fail.json()
                    assert (
                        "error" in fail_payload
                        or fail_payload.get("result", {}).get("isError") is True
                    )
                    with inst._conn() as c:
                        orphan = c.execute(
                            "SELECT id FROM messages WHERE subject='must-rollback'"
                        ).fetchone()
                    assert orphan is None

        asyncio.run(_run())
    finally:
        inst.close()


# ---------------------------------------------------------------------------
# M1: since_id >= 2**63 and negative bounds rejected before ok audit
# ---------------------------------------------------------------------------


def test_m1_since_id_overflow_and_negative_bounds_rejected_before_audit(
    tmp_path: Path,
) -> None:
    d = _private_dir(tmp_path, "m1")
    reg = d / "auth_keys.json"
    tok_a, rec_a, _ = auth_server.mint_token(seat="seat-a")
    auth_server.write_auth_keys_file(reg, [rec_a])

    inst = auth_server.AuthenticatedBusInstance(
        db_path=d / "bus.db",
        auth_keys_path=reg,
        log_dir=d / "logs",
        mode="enforce",
        allowed_hosts=("127.0.0.1:18785",),
        allowed_origins=("http://127.0.0.1:18785",),
    )
    try:
        async def _run() -> None:
            async with inst.lifespan():
                transport = httpx.ASGITransport(app=inst.asgi_app)
                async with httpx.AsyncClient(
                    transport=transport, base_url="http://127.0.0.1:18785"
                ) as client:
                    r_over = await _call_tool(
                        client,
                        token=tok_a,
                        name="read_inbox",
                        arguments={"agent": "seat-a", "since_id": 2**63},
                        host="127.0.0.1:18785",
                    )
                    assert r_over["ok"] is False

                    r_neg = await _call_tool(
                        client,
                        token=tok_a,
                        name="read_inbox",
                        arguments={"agent": "seat-a", "since_id": -5},
                        host="127.0.0.1:18785",
                    )
                    assert r_neg["ok"] is False

                    r_stale = await _call_tool(
                        client,
                        token=tok_a,
                        name="list_agents",
                        arguments={"stale_after_seconds": -10},
                        host="127.0.0.1:18785",
                    )
                    assert r_stale["ok"] is False

                    # Float-conversion overflow rejected cleanly without raising (authenticated)
                    r_stale_big = await _call_tool(
                        client,
                        token=tok_a,
                        name="list_agents",
                        arguments={"stale_after_seconds": 10**309},
                        host="127.0.0.1:18785",
                    )
                    assert r_stale_big["ok"] is False
                    assert "stale_after_seconds must be a finite number >= 0" in r_stale_big["error"]

                    # Boolean arguments rejected by strict FastMCP schema before any ok audit
                    for bad_tool, bad_args in (
                        ("read_inbox", {"agent": "seat-a", "since_id": True}),
                        ("read_changelog", {"since_ts": True}),
                        ("list_agents", {"stale_after_seconds": True}),
                    ):
                        r_bool = await client.post(
                            "/mcp",
                            headers=_mcp_headers(tok_a, host="127.0.0.1:18785"),
                            json={
                                "jsonrpc": "2.0",
                                "id": 1,
                                "method": "tools/call",
                                "params": {"name": bad_tool, "arguments": bad_args},
                            },
                        )
                        assert r_bool.status_code == 200
                        ctype = r_bool.headers.get("content-type", "")
                        if "text/event-stream" in ctype:
                            dl = [
                                line[len("data:") :].strip()
                                for line in r_bool.text.splitlines()
                                if line.startswith("data:")
                            ]
                            bp = json.loads(dl[-1])
                        else:
                            bp = r_bool.json()
                        assert (
                            "error" in bp
                            or bp.get("result", {}).get("isError") is True
                        )

                    # Unauthenticated 401 also carries X-Content-Type-Options: nosniff
                    r_401 = await client.post(
                        "/mcp",
                        headers=_mcp_headers(None, host="127.0.0.1:18785"),
                        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                    )
                    assert r_401.status_code == 401
                    assert r_401.headers.get("x-content-type-options") == "nosniff"

        asyncio.run(_run())

        with inst._conn() as c:
            ok_rows = c.execute(
                "SELECT tool, auth_result FROM auth_audit WHERE auth_result='ok'"
            ).fetchall()
        assert ok_rows == []
    finally:
        inst.close()


# ---------------------------------------------------------------------------
# Issue #32: Defensive revocation for changed secret_sha256 & unparseable expires_at
# ---------------------------------------------------------------------------


def test_issue32_defensive_revocation_changed_secret_and_unparseable_expiry(
    tmp_path: Path,
) -> None:
    d = _private_dir(tmp_path, "issue32_rev")
    reg = d / "auth_keys.json"
    tok_sec, rec_sec, _ = auth_server.mint_token(seat="seat-sec")
    tok_nonascii, rec_nonascii, _ = auth_server.mint_token(seat="seat-nonascii")
    tok_exp, rec_exp, _ = auth_server.mint_token(seat="seat-exp")
    tok_keep, rec_keep, _ = auth_server.mint_token(seat="seat-keep")
    auth_server.write_auth_keys_file(
        reg, [rec_sec, rec_nonascii, rec_exp, rec_keep]
    )

    inst = auth_server.AuthenticatedBusInstance(
        db_path=d / "bus.db",
        auth_keys_path=reg,
        log_dir=d / "logs",
        mode="enforce",
    )
    try:
        # Verify all four keys start active
        for tok in (tok_sec, tok_nonascii, tok_exp, tok_keep):
            p, status = inst.key_store.verify_bearer(f"Bearer {tok}")
            assert p is not None and status == "ok"

        # Rewrite registry with a bad sibling entry (causing full reload rejection),
        # while changing secret_sha256 (ASCII and non-ASCII) and corrupting expires_at.
        mutated_sec = dict(rec_sec)
        mutated_sec["secret_sha256"] = "0" * 64
        mutated_nonascii = dict(rec_nonascii)
        mutated_nonascii["secret_sha256"] = "\u00e9" * 64
        mutated_exp = dict(rec_exp)
        mutated_exp["expires_at"] = "not-a-timestamp"
        bad_sibling = dict(rec_keep)
        bad_sibling["key_id"] = "k_bad_sibling"
        bad_sibling["seat"] = "seat-bad"
        bad_sibling["machine"] = "not-a-configured-broadcast"
        auth_server.write_auth_keys_file(
            reg, [mutated_sec, mutated_nonascii, mutated_exp, rec_keep, bad_sibling]
        )

        # Trigger reload via verify_bearer
        p_sec, st_sec = inst.key_store.verify_bearer(f"Bearer {tok_sec}")
        assert p_sec is None and st_sec == "revoked_token"

        p_na, st_na = inst.key_store.verify_bearer(f"Bearer {tok_nonascii}")
        assert p_na is None and st_na == "revoked_token"

        p_exp, st_exp = inst.key_store.verify_bearer(f"Bearer {tok_exp}")
        assert p_exp is None and st_exp == "expired_token"

        # Unchanged valid key remains active
        p_keep, st_keep = inst.key_store.verify_bearer(f"Bearer {tok_keep}")
        assert p_keep is not None and st_keep == "ok"

        # Alarm logged all defensively tightened key IDs
        inst.audit_logger.close()
        alarms_path = d / "logs" / "auth-alarms.jsonl"
        alarms = [
            json.loads(line)
            for line in alarms_path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
        def_events = [
            a
            for a in alarms
            if a.get("event") == "auth_key_defensive_revocation_applied"
        ]
        assert def_events
        revoked_ids = set(def_events[-1]["revoked_key_ids"])
        assert rec_sec["key_id"] in revoked_ids
        assert rec_nonascii["key_id"] in revoked_ids
        assert rec_exp["key_id"] in revoked_ids
        assert rec_keep["key_id"] not in revoked_ids
    finally:
        inst.close()


# ---------------------------------------------------------------------------
# Issue #32: Windows DB files private even inside an existing shared directory
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name != "nt", reason="Windows existing-dir DB ACL test")
def test_issue32_windows_existing_shared_dir_db_files_are_private(
    tmp_path: Path,
) -> None:
    shared_dir = tmp_path / "existing_shared_dir"
    shared_dir.mkdir(parents=True, exist_ok=True)
    # Explicitly grant Users (S-1-5-32-545) inherited Read+Execute on the existing parent dir
    proc = subprocess.run(
        [
            auth_client._windows_icacls_exe(),
            str(shared_dir),
            "/grant",
            "*S-1-5-32-545:(OI)(CI)RX",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr

    db_path = shared_dir / "bus.db"
    # 1) First instance: write message, verify bus.db / -wal / -shm are all strict-private
    # without calling inst._conn() again (so verification observes real sidecar DACLs).
    inst1 = auth_server.AuthenticatedBusInstance(
        db_path=db_path,
        auth_keys_path=None,
        log_dir=tmp_path / "logs1",
        mode="off",
    )
    try:
        res = inst1.tools["send_message"](
            from_agent="seat-a",
            to_agent="seat-b",
            subject="acl-check-1",
            body="private-db-1",
        )
        assert res["ok"] is True
        for p in (db_path, Path(f"{db_path}-wal"), Path(f"{db_path}-shm")):
            assert p.exists(), f"expected {p.name} to exist"
            auth_client._verify_windows_dacl(p)
    finally:
        inst1.close()

    # After close, SQLite removes -wal/-shm; bus.db itself stays strict-private.
    auth_client._verify_windows_dacl(db_path)

    # 2) Restart (forces -wal/-shm recreation inside the shared directory):
    # all three files must again be strict-private immediately without calling inst._conn().
    inst2 = auth_server.AuthenticatedBusInstance(
        db_path=db_path,
        auth_keys_path=None,
        log_dir=tmp_path / "logs2",
        mode="off",
    )
    try:
        res2 = inst2.tools["send_message"](
            from_agent="seat-a",
            to_agent="seat-b",
            subject="acl-check-2",
            body="private-db-2",
        )
        assert res2["ok"] is True
        for p in (db_path, Path(f"{db_path}-wal"), Path(f"{db_path}-shm")):
            assert p.exists(), f"expected {p.name} to exist after restart"
            auth_client._verify_windows_dacl(p)
    finally:
        inst2.close()
        auth_client._verify_windows_dacl(db_path)


def test_read_changelog_allowed_threads_exact_nul_matching(
    tmp_path: Path,
) -> None:
    """Thread allowlist uses exact SQLite text binding (never json_each NUL truncation)."""
    db = tmp_path / "bus_nul.db"
    key_dir = _private_dir(tmp_path, "keys_nul_thread")
    reg_path = key_dir / "auth_keys.json"
    tok_a, rec_a, _ = auth_server.mint_token(seat="seat-a")
    tok_b, rec_b, _ = auth_server.mint_token(seat="seat-b")
    tok_rev, rec_rev, _ = auth_server.mint_token(
        seat="seat-rev",
        roles=["reviewer"],
        allowed_threads=["prefix\x00suffix"],
    )
    auth_server.write_auth_keys_file(reg_path, [rec_a, rec_b, rec_rev])

    inst = auth_server.AuthenticatedBusInstance(
        db_path=db,
        auth_keys_path=reg_path,
        mode="enforce",
        log_dir=_private_dir(tmp_path, "logs_nul_thread"),
        port=18789,
    )
    try:

        async def _run() -> None:
            async with inst.lifespan():
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=inst.asgi_app),
                    base_url="http://127.0.0.1:18789",
                ) as client:
                    sent = await _call_tool(
                        client,
                        token=tok_a,
                        name="send_message",
                        arguments={
                            "from_agent": "seat-a",
                            "to_agent": "seat-b",
                            "subject": "secret-prefix",
                            "body": "private-to-a-and-b",
                            "thread": "prefix",
                        },
                        host="127.0.0.1:18789",
                    )
                    assert sent["ok"] is True
                    comp = await _call_tool(
                        client,
                        token=tok_b,
                        name="complete_message",
                        arguments={
                            "agent": "seat-b",
                            "message_id": sent["message_id"],
                            "result": "secret-result",
                        },
                        host="127.0.0.1:18789",
                    )
                    assert comp["ok"] is True

                    rev_log = await _call_tool(
                        client,
                        token=tok_rev,
                        name="read_changelog",
                        arguments={},
                        host="127.0.0.1:18789",
                    )
                    assert rev_log["ok"] is True
                    assert rev_log["entries"] == []

        asyncio.run(_run())
    finally:
        inst.close()


def test_read_inbox_budget_strict_for_long_agent_and_long_sender_thread(
    tmp_path: Path,
) -> None:
    """Budget holds even with 1000-char inbox names or 588-char sender + 300-char thread."""
    db = tmp_path / "bus_budget_edge.db"
    inst = auth_server.AuthenticatedBusInstance(
        db_path=db,
        auth_keys_path=None,
        log_dir=_private_dir(tmp_path, "logs_budget_edge"),
        mode="off",
        read_byte_budget=1000,
    )
    try:
        # 1) 588-char sender + 300-char thread + empty subject + 1-char body
        r1 = inst.tools["send_message"](
            from_agent="s" * 588,
            to_agent="seat-a",
            subject="",
            body="x",
            thread="t" * 300,
        )
        assert r1["ok"] is True
        res1 = inst.tools["read_inbox"](agent="seat-a", unread_only=True)
        raw1 = json.dumps(res1).encode("utf-8")
        assert len(raw1) <= 1000, f"stub reply exceeded 1000 bytes: {len(raw1)}"

        # 2) 1000-char inbox name exhausts envelope budget -> bounded error without echoing name
        huge_agent = "a" * 1000
        r2 = inst.tools["send_message"](
            from_agent="seat-b",
            to_agent=huge_agent,
            subject="hi",
            body="hello",
        )
        assert r2["ok"] is True
        res2 = inst.tools["read_inbox"](agent=huge_agent, unread_only=True)
        raw2 = json.dumps(res2).encode("utf-8")
        assert res2["ok"] is False
        assert res2["error"] == "read_byte_budget_exceeded"
        assert len(raw2) <= 1000, f"bounded error exceeded 1000 bytes: {len(raw2)}"
    finally:
        inst.close()


def _parse_mcp_raw_result(resp: httpx.Response) -> dict[str, Any]:
    assert resp.status_code == 200, f"expected 200, got {resp.status_code}: {resp.text}"
    ctype = resp.headers.get("content-type", "")
    if "text/event-stream" in ctype:
        data_lines = [
            line[len("data:") :].strip()
            for line in resp.text.splitlines()
            if line.startswith("data:")
        ]
        payload = json.loads(data_lines[-1])
    else:
        payload = resp.json()
    return payload["result"]


async def _call_tool_raw(
    client: httpx.AsyncClient,
    *,
    token: str | None,
    name: str,
    arguments: dict[str, Any],
    host: str,
) -> dict[str, Any]:
    resp = await client.post(
        "/mcp",
        headers=_mcp_headers(token, host=host),
        json={
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        },
    )
    return _parse_mcp_raw_result(resp)


def test_read_inbox_mcp_text_block_stays_within_budget(tmp_path: Path) -> None:
    """T2 #1 / CodeRabbit 4892819670: FastMCP indent=2 text block obeys read_byte_budget."""
    # Case A: 1 oversized message (5,000-char body) at budget=1000
    inst1 = auth_server.AuthenticatedBusInstance(
        db_path=tmp_path / "bus_mcp_budget1.db",
        auth_keys_path=None,
        log_dir=_private_dir(tmp_path, "logs_mcp_budget1"),
        mode="off",
        port=18791,
        read_byte_budget=1000,
    )
    # Case B: 40 short messages (20-char bodies) at budget=4000
    inst2 = auth_server.AuthenticatedBusInstance(
        db_path=tmp_path / "bus_mcp_budget2.db",
        auth_keys_path=None,
        log_dir=_private_dir(tmp_path, "logs_mcp_budget2"),
        mode="off",
        port=18792,
        read_byte_budget=4000,
    )
    try:
        assert inst1.tools["send_message"](
            from_agent="seat-a",
            to_agent="seat-b",
            subject="big",
            body="x" * 5000,
        )["ok"]
        for i in range(40):
            assert inst2.tools["send_message"](
                from_agent="seat-a",
                to_agent="seat-b",
                subject=f"msg-{i}",
                body="y" * 20,
            )["ok"]

        async def _run() -> None:
            async with inst1.lifespan():
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=inst1.asgi_app),
                    base_url="http://127.0.0.1:18791",
                ) as client:
                    raw1 = await _call_tool_raw(
                        client,
                        token=None,
                        name="read_inbox",
                        arguments={"agent": "seat-b", "unread_only": True},
                        host="127.0.0.1:18791",
                    )
                    text1 = raw1["content"][0]["text"]
                    assert len(text1.encode("utf-8")) <= 1000, (
                        f"1-msg MCP text block exceeded 1000 bytes: {len(text1.encode('utf-8'))}"
                    )
                    parsed1 = json.loads(text1)
                    assert parsed1["ok"] is True
                    assert parsed1["truncated"] is True
                    assert len(parsed1["messages"]) == 1
                    assert parsed1["messages"][0]["body_truncated"] is True

            async with inst2.lifespan():
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=inst2.asgi_app),
                    base_url="http://127.0.0.1:18792",
                ) as client:
                    raw2 = await _call_tool_raw(
                        client,
                        token=None,
                        name="read_inbox",
                        arguments={"agent": "seat-b", "unread_only": True, "limit": 40},
                        host="127.0.0.1:18792",
                    )
                    text2 = raw2["content"][0]["text"]
                    assert len(text2.encode("utf-8")) <= 4000, (
                        f"40-msg MCP text block exceeded 4000 bytes: {len(text2.encode('utf-8'))}"
                    )
                    parsed2 = json.loads(text2)
                    assert parsed2["ok"] is True
                    assert parsed2["truncated"] is True
                    assert len(parsed2["messages"]) > 1
                    assert len(parsed2["messages"]) < 40
                    # Newest-first prefix preserved in exact order
                    expected_subjects = [
                        f"msg-{39 - idx}" for idx in range(len(parsed2["messages"]))
                    ]
                    assert [m["subject"] for m in parsed2["messages"]] == expected_subjects

        asyncio.run(_run())
    finally:
        inst1.close()
        inst2.close()


def test_read_inbox_short_circuits_oversized_page_measurement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CodeRabbit 4892819680: plain-page sizing stops as soon as running bytes exceed budget."""
    inst = auth_server.AuthenticatedBusInstance(
        db_path=tmp_path / "bus_shortcircuit.db",
        auth_keys_path=None,
        log_dir=_private_dir(tmp_path, "logs_shortcircuit"),
        mode="off",
        read_byte_budget=1000,
    )
    try:
        for i in range(20):
            assert inst.tools["send_message"](
                from_agent="seat-a",
                to_agent="seat-b",
                subject=f"big-{i}",
                body="z" * 2000,
            )["ok"]

        real_ser = auth_server._mcp_json_bytes
        measured_msg_ids: set[int] = set()

        def _spy_ser(obj: Any) -> bytes:
            if isinstance(obj, dict) and "id" in obj and "body" in obj:
                measured_msg_ids.add(int(obj["id"]))
            return real_ser(obj)

        monkeypatch.setattr(auth_server, "_mcp_json_bytes", _spy_ser)
        res = inst.tools["read_inbox"](agent="seat-b", unread_only=True, limit=20)
        assert res["ok"] is True
        assert res["truncated"] is True
        assert len(measured_msg_ids) == 1, (
            f"expected short-circuit after 1 oversized item, serialized {len(measured_msg_ids)}"
        )
    finally:
        inst.close()


def test_read_changelog_refuses_off_era_done_by_non_participant(
    tmp_path: Path,
) -> None:
    """T2 #2: read_changelog matches get_message — off-era done_by non-participant is excluded."""
    db = tmp_path / "bus_off_era.db"
    key_dir = _private_dir(tmp_path, "keys_off_era")
    reg_path = key_dir / "auth_keys.json"
    tok_b, rec_b, _ = auth_server.mint_token(seat="seat-b")
    tok_c, rec_c, _ = auth_server.mint_token(seat="seat-c")
    tok_x, rec_x, _ = auth_server.mint_token(seat="seat-x")
    auth_server.write_auth_keys_file(reg_path, [rec_b, rec_c, rec_x])

    # Seed an off-era message seat-b -> seat-c completed by seat-x
    off_inst = auth_server.AuthenticatedBusInstance(
        db_path=db,
        auth_keys_path=None,
        log_dir=_private_dir(tmp_path, "logs_off_era_seed"),
        mode="off",
    )
    try:
        sent = off_inst.tools["send_message"](
            from_agent="seat-b",
            to_agent="seat-c",
            subject="private-bc",
            body="secret-bc-body",
            thread="private-thread",
        )
        mid = sent["message_id"]
        assert off_inst.tools["complete_message"](
            agent="seat-x", message_id=mid, result="completed-off-era"
        )["ok"]
    finally:
        off_inst.close()

    inst = auth_server.AuthenticatedBusInstance(
        db_path=db,
        auth_keys_path=reg_path,
        log_dir=_private_dir(tmp_path, "logs_off_era_enf"),
        mode="enforce",
        port=18793,
    )
    try:

        async def _run() -> None:
            async with inst.lifespan():
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=inst.asgi_app),
                    base_url="http://127.0.0.1:18793",
                ) as client:
                    gm = await _call_tool(
                        client,
                        token=tok_x,
                        name="get_message",
                        arguments={"agent": "seat-x", "message_id": mid},
                        host="127.0.0.1:18793",
                    )
                    assert gm["ok"] is False
                    assert gm["error"] == "forbidden_read"

                    cl = await _call_tool(
                        client,
                        token=tok_x,
                        name="read_changelog",
                        arguments={},
                        host="127.0.0.1:18793",
                    )
                    assert cl["ok"] is True
                    assert cl["entries"] == []

                    # Participants still see it
                    cl_b = await _call_tool(
                        client,
                        token=tok_b,
                        name="read_changelog",
                        arguments={},
                        host="127.0.0.1:18793",
                    )
                    assert [e["id"] for e in cl_b["entries"]] == [mid]

        asyncio.run(_run())
    finally:
        inst.close()


def test_alarm_audit_emission_failure_propagates_while_post_commit_swallows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """T2 #3: alarm=True rejection paths propagate logging errors; post-commit ok logs swallow."""
    key_dir = _private_dir(tmp_path, "keys_alarm_prop")
    reg_path = key_dir / "auth_keys.json"
    tok_a, rec_a, _ = auth_server.mint_token(seat="seat-a")
    tok_b, rec_b, _ = auth_server.mint_token(seat="seat-b")
    auth_server.write_auth_keys_file(reg_path, [rec_a, rec_b])

    inst = auth_server.AuthenticatedBusInstance(
        db_path=tmp_path / "bus_alarm_prop.db",
        auth_keys_path=reg_path,
        log_dir=_private_dir(tmp_path, "logs_alarm_prop"),
        mode="enforce",
        port=18794,
    )
    try:

        async def _run() -> None:
            async with inst.lifespan():
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=inst.asgi_app),
                    base_url="http://127.0.0.1:18794",
                ) as client:
                    # 1. Post-commit send_message swallows log_request failure and returns committed id
                    real_log_req = inst.audit_logger.log_request

                    def _fail_req(_row: dict[str, Any]) -> None:
                        raise OSError("disk full")

                    monkeypatch.setattr(inst.audit_logger, "log_request", _fail_req)
                    sent = await _call_tool(
                        client,
                        token=tok_a,
                        name="send_message",
                        arguments={
                            "from_agent": "seat-a",
                            "to_agent": "seat-b",
                            "subject": "ok",
                            "body": "committed",
                        },
                        host="127.0.0.1:18794",
                    )
                    assert sent["ok"] is True
                    mid = sent["message_id"]
                    monkeypatch.setattr(inst.audit_logger, "log_request", real_log_req)

                    # 2. alarm=True rejection (forbidden_mutation) propagates log_alarm failure
                    def _fail_alarm(_row: dict[str, Any]) -> None:
                        raise RuntimeError("alarm sink down")

                    monkeypatch.setattr(inst.audit_logger, "log_alarm", _fail_alarm)
                    raw_rej = await _call_tool_raw(
                        client,
                        token=tok_a,
                        name="ack_message",
                        arguments={"agent": "seat-a", "message_id": mid},
                        host="127.0.0.1:18794",
                    )
                    assert raw_rej.get("isError") is True
                    assert "alarm sink down" in raw_rej["content"][0]["text"]

        asyncio.run(_run())
    finally:
        inst.close()


def test_unknown_roles_and_surrogate_threads_rejected(tmp_path: Path) -> None:
    """T2 #4 & CodeRabbit 4892819693: unknown roles and lone-surrogate threads fail validation."""
    with pytest.raises(ValueError, match="invalid roles"):
        auth_server.mint_token(seat="seat-a", roles=("custom",))

    with pytest.raises(ValueError, match="UTF-8"):
        auth_server.mint_token(
            seat="seat-a", roles=("reviewer",), allowed_threads=("bad\ud800",)
        )

    # Registry parse rejects unknown role
    _, rec_ok, _ = auth_server.mint_token(seat="seat-a")
    bad_role_rec = dict(rec_ok, roles=["custom"])
    with pytest.raises(ValueError, match="unknown role"):
        auth_server.AuthKeyStore._parse_entries([bad_role_rec])

    # Registry parse rejects lone surrogate in allowed_threads
    bad_thread_rec = dict(rec_ok, roles=["reviewer"], allowed_threads=["ok", "bad\ud800"])
    with pytest.raises(ValueError, match="UTF-8"):
        auth_server.AuthKeyStore._parse_entries([bad_thread_rec])

    # CLI rejects unknown --role
    reg_dir = _private_dir(tmp_path, "reg_bad_role")
    with pytest.raises(SystemExit) as exc_info:
        auth_admin.main(
            [
                "--registry",
                str(reg_dir / "auth_keys.json"),
                "mint",
                "--seat",
                "seat-a",
                "--role",
                "custom",
                "--output-dir",
                str(tmp_path / "out_bad_role"),
            ]
        )
    assert exc_info.value.code != 0


def test_defensive_revocation_on_narrowed_authority_in_rejected_registry(
    tmp_path: Path,
) -> None:
    """T2 #5: rejected registry narrowing roles/tools/threads revokes those keys; unchanged sibling stays active."""
    key_dir = _private_dir(tmp_path, "keys_narrow")
    reg_path = key_dir / "auth_keys.json"
    tok_op, rec_op, _ = auth_server.mint_token(seat="seat-op", roles=("operator",))
    tok_tools, rec_tools, _ = auth_server.mint_token(seat="seat-tools")
    tok_rev, rec_rev, _ = auth_server.mint_token(
        seat="seat-rev", roles=("reviewer",), allowed_threads=("t1", "t2")
    )
    tok_keep, rec_keep, _ = auth_server.mint_token(seat="seat-keep")
    auth_server.write_auth_keys_file(reg_path, [rec_op, rec_tools, rec_rev, rec_keep])

    store = auth_server.AuthKeyStore(reg_path)
    assert store.verify_bearer(f"Bearer {tok_op}")[1] == "ok"
    assert store.verify_bearer(f"Bearer {tok_tools}")[1] == "ok"
    assert store.verify_bearer(f"Bearer {tok_rev}")[1] == "ok"
    assert store.verify_bearer(f"Bearer {tok_keep}")[1] == "ok"

    # Rewrite with narrowed roles/tools/threads alongside an invalid sibling entry
    narrowed_op = dict(rec_op, roles=[])
    narrowed_tools = dict(rec_tools, allowed_tools=["whoami"])
    narrowed_rev = dict(rec_rev, allowed_threads=["t1"])
    broken_entry = {"key_id": "bad!kid", "seat": "bad"}
    auth_server.write_auth_keys_file(
        reg_path, [narrowed_op, narrowed_tools, narrowed_rev, rec_keep, broken_entry]
    )
    store._stamp = None
    with pytest.raises(ValueError):
        store.reload()

    assert store.verify_bearer(f"Bearer {tok_op}")[1] == "revoked_token"
    assert store.verify_bearer(f"Bearer {tok_tools}")[1] == "revoked_token"
    assert store.verify_bearer(f"Bearer {tok_rev}")[1] == "revoked_token"
    assert store.verify_bearer(f"Bearer {tok_keep}")[1] == "ok"


@pytest.mark.skipif(os.name != "nt", reason="Windows-only zero-window DACL test")
def test_issue32_windows_db_and_sidecars_protected_before_first_sqlite_connect(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """T2 #6 (#32 AC1): bus.db, -wal, and -shm already carry SE_DACL_PROTECTED before sqlite3.connect."""
    shared_dir = tmp_path / "shared_zero_window"
    shared_dir.mkdir()
    subprocess.run(
        [
            auth_client._windows_icacls_exe(),
            str(shared_dir),
            "/grant",
            "*S-1-5-32-545:(OI)(CI)RX",
        ],
        check=True,
        capture_output=True,
    )
    db_path = shared_dir / "bus.db"
    wal_path = Path(f"{db_path}-wal")
    shm_path = Path(f"{db_path}-shm")

    real_connect = sqlite3.connect
    checked_calls: list[int] = []

    def _spy_connect(database: Any, *args: Any, **kwargs: Any) -> sqlite3.Connection:
        if Path(str(database)) == db_path:
            for f in (db_path, wal_path, shm_path):
                assert f.exists(), f"{f.name} did not exist before sqlite3.connect"
                auth_client._verify_windows_dacl(f)
            checked_calls.append(1)
        return real_connect(database, *args, **kwargs)

    monkeypatch.setattr(auth_server.sqlite3, "connect", _spy_connect)
    inst = auth_server.AuthenticatedBusInstance(
        db_path=db_path,
        auth_keys_path=None,
        log_dir=_private_dir(tmp_path, "logs_zero_win_1"),
        mode="off",
    )
    try:
        assert len(checked_calls) >= 1
    finally:
        inst.close()

    # After close(), SQLite removes -wal/-shm; restart must pre-create them protected before connect
    assert not wal_path.exists() and not shm_path.exists()
    checked_calls.clear()
    inst2 = auth_server.AuthenticatedBusInstance(
        db_path=db_path,
        auth_keys_path=None,
        log_dir=_private_dir(tmp_path, "logs_zero_win_2"),
        mode="off",
    )
    try:
        assert len(checked_calls) >= 1
    finally:
        inst2.close()


def test_defensive_revocation_principal_kind_change_and_false_normalization(
    tmp_path: Path,
) -> None:
    """T2 #5a (4893541673) & #5b (4893541664): principal_kind drift revokes; unchanged falsy defaults stay active."""
    key_dir = _private_dir(tmp_path, "keys_pk_false")
    reg_path = key_dir / "auth_keys.json"

    tok_svc_chg, rec_svc_chg, _ = auth_server.mint_token(
        seat="svc-narrow",
        scope="service",
        principal_kind="service",
        client_class="service",
        machine="fleet-primary",
        allowed_tools=("send_message", "whoami"),
    )
    tok_svc_keep, rec_svc_keep, _ = auth_server.mint_token(
        seat="svc-keep",
        scope="service",
        principal_kind="service",
        client_class="service",
        machine="fleet-primary",
        allowed_tools=("send_message", "whoami"),
    )
    tok_falsy_keep, rec_falsy_keep, _ = auth_server.mint_token(seat="seat-falsy")
    # Accepted by _parse_entries as empty frozensets
    rec_falsy_keep["roles"] = False
    rec_falsy_keep["allowed_channels"] = False
    rec_falsy_keep["allowed_recipients"] = False

    tok_bad_role, rec_bad_role, _ = auth_server.mint_token(seat="seat-bad-role")

    auth_server.write_auth_keys_file(
        reg_path, [rec_svc_chg, rec_svc_keep, rec_falsy_keep, rec_bad_role]
    )

    store = auth_server.AuthKeyStore(reg_path)
    assert store.verify_bearer(f"Bearer {tok_svc_chg}")[1] == "ok"
    assert store.verify_bearer(f"Bearer {tok_svc_keep}")[1] == "ok"
    assert store.verify_bearer(f"Bearer {tok_falsy_keep}")[1] == "ok"
    assert store.verify_bearer(f"Bearer {tok_bad_role}")[1] == "ok"

    # Reject reload:
    # - svc-narrow changes principal_kind service -> seat while scope stays "service" (must revoke!)
    # - svc-keep is unchanged (must stay active!)
    # - seat-falsy keeps roles/allowed_channels/allowed_recipients = False (must stay active!)
    # - seat-bad-role changes roles to True (malformed -> must revoke!)
    narrowed_svc = dict(rec_svc_chg, principal_kind="seat")
    malformed_role = dict(rec_bad_role, roles=True)
    auth_server.write_auth_keys_file(
        reg_path, [narrowed_svc, rec_svc_keep, rec_falsy_keep, malformed_role]
    )
    store._stamp = None
    with pytest.raises(ValueError):
        store.reload()

    assert store.verify_bearer(f"Bearer {tok_svc_chg}")[1] == "revoked_token"
    assert store.verify_bearer(f"Bearer {tok_bad_role}")[1] == "revoked_token"
    assert store.verify_bearer(f"Bearer {tok_svc_keep}")[1] == "ok"
    assert store.verify_bearer(f"Bearer {tok_falsy_keep}")[1] == "ok"


def test_close_releases_wal_anchor_when_middleware_close_raises(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """CodeRabbit 4893541692: close() still closes _wal_anchor_conn if middleware.close() raises."""
    inst = auth_server.AuthenticatedBusInstance(
        db_path=tmp_path / "bus_close_finally.db",
        auth_keys_path=None,
        log_dir=_private_dir(tmp_path, "logs_close_finally"),
        mode="off",
    )
    closed_anchor = False

    class _FakeAnchor:
        def close(self) -> None:
            nonlocal closed_anchor
            closed_anchor = True

    real_anchor = inst._wal_anchor_conn
    inst._wal_anchor_conn = _FakeAnchor()  # type: ignore[assignment]

    def _boom() -> None:
        raise RuntimeError("alarm flush failed")

    monkeypatch.setattr(inst.middleware, "close", _boom)
    try:
        with pytest.raises(RuntimeError, match="alarm flush failed"):
            inst.close()
        assert closed_anchor is True
        assert inst._wal_anchor_conn is None
    finally:
        if real_anchor is not None:
            real_anchor.close()


def test_read_changelog_single_thread_fast_path(tmp_path: Path) -> None:
    """CodeRabbit 4893541707: single requested thread checks allowed_threads directly without temp table."""
    db = tmp_path / "bus_cl_fast.db"
    key_dir = _private_dir(tmp_path, "keys_cl_fast")
    reg_path = key_dir / "auth_keys.json"
    tok_a, rec_a, _ = auth_server.mint_token(seat="seat-a")
    tok_rev, rec_rev, _ = auth_server.mint_token(
        seat="seat-rev",
        roles=("reviewer",),
        allowed_threads=("t-allow-1", "t-allow-2"),
    )
    auth_server.write_auth_keys_file(reg_path, [rec_a, rec_rev])

    inst = auth_server.AuthenticatedBusInstance(
        db_path=db,
        auth_keys_path=reg_path,
        log_dir=_private_dir(tmp_path, "logs_cl_fast"),
        mode="enforce",
        port=18795,
    )
    try:

        async def _run() -> None:
            async with inst.lifespan():
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=inst.asgi_app),
                    base_url="http://127.0.0.1:18795",
                ) as client:
                    for th in ("t-allow-1", "t-secret"):
                        s = await _call_tool(
                            client,
                            token=tok_a,
                            name="send_message",
                            arguments={
                                "from_agent": "seat-a",
                                "to_agent": "seat-a",
                                "subject": th,
                                "body": "done",
                                "thread": th,
                            },
                            host="127.0.0.1:18795",
                        )
                        assert s["ok"]
                        c = await _call_tool(
                            client,
                            token=tok_a,
                            name="complete_message",
                            arguments={
                                "agent": "seat-a",
                                "message_id": s["message_id"],
                                "result": "ok",
                            },
                            host="127.0.0.1:18795",
                        )
                        assert c["ok"]

                    denied = await _call_tool(
                        client,
                        token=tok_rev,
                        name="read_changelog",
                        arguments={"thread": "t-secret"},
                        host="127.0.0.1:18795",
                    )
                    assert denied["ok"] is True
                    assert denied["entries"] == []

                    allowed = await _call_tool(
                        client,
                        token=tok_rev,
                        name="read_changelog",
                        arguments={"thread": "t-allow-1"},
                        host="127.0.0.1:18795",
                    )
                    assert allowed["ok"] is True
                    assert [e["thread"] for e in allowed["entries"]] == ["t-allow-1"]

        asyncio.run(_run())
    finally:
        inst.close()


def test_enforced_ack_and_complete_survive_post_commit_touch_lock(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Post-commit _touch SQLite errors are logged and never turn committed ack/complete into errors."""
    import contextlib
    import logging

    db = _private_dir(tmp_path, "db_touch_err") / "bus.db"
    key_dir = _private_dir(tmp_path, "keys_touch_err")
    reg_path = key_dir / "auth_keys.json"
    tok_a, rec_a, _ = auth_server.mint_token(seat="seat-a")
    tok_b, rec_b, _ = auth_server.mint_token(seat="seat-b")
    auth_server.write_auth_keys_file(reg_path, [rec_a, rec_b])

    inst = auth_server.AuthenticatedBusInstance(
        db_path=db,
        auth_keys_path=reg_path,
        log_dir=_private_dir(tmp_path, "logs_touch_err"),
        mode="enforce",
        port=18796,
    )
    orig_conn = inst._conn
    fail_presence_writes = {"enabled": False}

    class _PresenceLockingConn:
        def __init__(self, inner: sqlite3.Connection) -> None:
            self._inner = inner

        def execute(self, sql: str, *args: Any, **kwargs: Any) -> Any:
            if fail_presence_writes["enabled"] and "INTO presence" in sql:
                raise sqlite3.OperationalError("database is locked")
            return self._inner.execute(sql, *args, **kwargs)

        def __getattr__(self, name: str) -> Any:
            return getattr(self._inner, name)

    @contextlib.contextmanager
    def _wrapped_conn():
        with orig_conn() as c:
            yield _PresenceLockingConn(c)

    monkeypatch.setattr(inst, "_conn", _wrapped_conn)
    try:

        async def _run() -> None:
            async with inst.lifespan():
                async with httpx.AsyncClient(
                    transport=httpx.ASGITransport(app=inst.asgi_app),
                    base_url="http://127.0.0.1:18796",
                ) as client:
                    sent = await _call_tool(
                        client,
                        token=tok_a,
                        name="send_message",
                        arguments={
                            "from_agent": "seat-a",
                            "to_agent": "seat-b",
                            "subject": "touch lock test",
                            "body": "hello",
                            "notify_on_complete": True,
                        },
                        host="127.0.0.1:18796",
                    )
                    assert sent["ok"] is True
                    mid = sent["message_id"]

                    fail_presence_writes["enabled"] = True
                    with caplog.at_level(logging.WARNING, logger="bus_auth_server"):
                        ack_res = await _call_tool(
                            client,
                            token=tok_b,
                            name="ack_message",
                            arguments={"message_id": mid},
                            host="127.0.0.1:18796",
                        )
                        comp_res = await _call_tool(
                            client,
                            token=tok_b,
                            name="complete_message",
                            arguments={"message_id": mid, "result": "verified"},
                            host="127.0.0.1:18796",
                        )

                    assert ack_res == {
                        "ok": True,
                        "message_id": mid,
                        "newly_acked": 1,
                    }
                    assert comp_res["ok"] is True
                    assert comp_res["message_id"] == mid
                    assert comp_res["completed"] is True
                    assert comp_res["notified"] is True
                    assert isinstance(comp_res.get("completion_notice_id"), int)

                    # Non-post-commit callers (default swallow_errors=False) still propagate.
                    with pytest.raises(sqlite3.OperationalError, match="database is locked"):
                        inst._touch("seat-b")

                    # Clock failure inside _touch is also caught when swallow_errors=True.
                    # Replace auth_server.time with a stub (not time.time globally) so stdlib
                    # logging on Python 3.12 keeps a working clock when creating LogRecords.
                    import types

                    with (
                        caplog.at_level(logging.WARNING, logger="bus_auth_server"),
                        monkeypatch.context() as mp,
                    ):
                        mp.setattr(
                            auth_server,
                            "time",
                            types.SimpleNamespace(
                                time=lambda: (_ for _ in ()).throw(OSError("clock error")),
                            ),
                        )
                        inst._touch("seat-b", swallow_errors=True)

        asyncio.run(_run())
    finally:
        fail_presence_writes["enabled"] = False
        inst.close()

    warnings = [
        r.getMessage()
        for r in caplog.records
        if r.name == "bus_auth_server" and r.levelno == logging.WARNING
    ]
    assert len(warnings) == 3
    assert all("OperationalError" in w for w in warnings[:2])
    assert "OSError" in warnings[2]

    with sqlite3.connect(str(db)) as c:
        row = c.execute("SELECT acked, done FROM messages WHERE id=?", (1,)).fetchone()
        assert row == (1, 1)


def test_touch_swallow_errors_logs_outside_except_without_leaking_raw_exc(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """A failing log handler during _touch(..., swallow_errors=True) never raises or prints raw DB detail."""
    import logging

    db = _private_dir(tmp_path, "db_touch_log_fail") / "bus.db"
    inst = auth_server.AuthenticatedBusInstance(
        db_path=db,
        auth_keys_path=tmp_path / "no_keys.json",
        allow_missing_keys=True,
        log_dir=_private_dir(tmp_path, "logs_touch_log_fail"),
        mode="off",
        port=18797,
    )

    class _BrokenStream:
        def write(self, _s: str) -> int:
            raise OSError("broken pipe")

        def flush(self) -> None:
            pass

    handler = logging.StreamHandler(_BrokenStream())
    logger = logging.getLogger("bus_auth_server")
    logger.addHandler(handler)
    try:
        monkeypatch.setattr(
            inst,
            "_conn",
            lambda: (_ for _ in ()).throw(
                sqlite3.OperationalError("secret-raw-db-detail")
            ),
        )
        inst._touch("seat-b", swallow_errors=True)
    finally:
        logger.removeHandler(handler)
        inst.close()

    err = capsys.readouterr().err
    assert "secret-raw-db-detail" not in err
