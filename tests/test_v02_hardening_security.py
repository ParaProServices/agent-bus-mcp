# SPDX-License-Identifier: Apache-2.0
"""Security hardening tests for v0.2 pre-Step-3 PR-A (I1/I7, B4, I9, M9, timers)."""

from __future__ import annotations

import asyncio
import datetime
import json
import os
import sqlite3
import stat
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from agent_bus_mcp import auth_client, auth_server, server


def _private_dir(tmp_path: Path, name: str) -> Path:
    d = tmp_path / name
    d.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        os.chmod(d, 0o700)
    else:
        auth_client.protect_windows_path(d, is_dir=True)
    return d


def _write_private_registry(path: Path, entries: list[dict[str, Any]]) -> None:
    path.write_text(json.dumps({"keys": entries}, indent=2), encoding="utf-8")
    if os.name != "nt":
        os.chmod(path, 0o600)
    else:
        auth_client.protect_windows_path(path, is_dir=False)


def _clean_bus_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    for key in list(os.environ):
        if key.startswith("AGENT_BUS_"):
            monkeypatch.delenv(key, raising=False)
    return tmp_path / "bus.db"


async def _call_asgi_http(
    app: Any,
    *,
    method: str = "POST",
    path: str = "/mcp",
    headers: list[tuple[bytes, bytes]] | None = None,
    client: tuple[str, int] | None = ("127.0.0.1", 55000),
    body: bytes = b"{}",
) -> tuple[int, dict[str, str], bytes]:
    sent: list[dict[str, Any]] = []
    body_sent = False

    async def receive() -> dict[str, Any]:
        nonlocal body_sent
        if not body_sent:
            body_sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    scope: dict[str, Any] = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("ascii"),
        "query_string": b"",
        "headers": headers or [],
    }
    if client is not None:
        scope["client"] = client

    await app(scope, receive, send)
    start = next(m for m in sent if m["type"] == "http.response.start")
    resp_headers = {
        k.decode("latin-1").lower(): v.decode("latin-1")
        for k, v in start.get("headers", [])
    }
    resp_body = b"".join(
        m.get("body", b"") for m in sent if m["type"] == "http.response.body"
    )
    return int(start["status"]), resp_headers, resp_body


# ---------------------------------------------------------------------------
# I1 / I7: Private directory creation for default log_dir + DB file modes
# ---------------------------------------------------------------------------


def test_i1_i7_fresh_db_parent_and_db_files_protected_with_default_log_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """I1/I7: Fresh DB dir with default log_dir (<db.parent>/logs) is protected before DB creation."""
    _clean_bus_env(monkeypatch, tmp_path)
    fresh_parent = tmp_path / "fresh-bus-home"
    db_path = fresh_parent / "bus.db"
    expected_log_dir = fresh_parent / "logs"
    assert not fresh_parent.exists()

    if os.name == "nt":
        protected_calls: list[tuple[Path, bool]] = []
        real_protect = auth_client.protect_windows_path

        def _spy_protect(path: Path, *, is_dir: bool = False) -> None:
            protected_calls.append((Path(path).resolve(), is_dir))
            real_protect(path, is_dir=is_dir)

        monkeypatch.setattr(auth_client, "protect_windows_path", _spy_protect)
        inst = server.build_server_instance(
            host="127.0.0.1",
            port=18850,
            db_path=db_path,
            auth_keys_path=fresh_parent / "absent_keys.json",
            is_explicit_keys=False,
        )
        try:
            assert (fresh_parent.resolve(), True) in protected_calls
            assert (expected_log_dir.resolve(), True) in protected_calls
            assert db_path.exists()
        finally:
            inst.close()
    else:
        old_umask = os.umask(0o022)
        try:
            inst = server.build_server_instance(
                host="127.0.0.1",
                port=18850,
                db_path=db_path,
                auth_keys_path=fresh_parent / "absent_keys.json",
                is_explicit_keys=False,
            )
            try:
                assert stat.S_IMODE(fresh_parent.stat().st_mode) == 0o700
                assert stat.S_IMODE(expected_log_dir.stat().st_mode) == 0o700
                assert stat.S_IMODE(db_path.stat().st_mode) == 0o600
                # Open a connection to force WAL/SHM creation and verify 0600 on sidecars
                with inst._conn() as c:
                    c.execute("SELECT 1").fetchone()
                    for suffix in ("", "-wal", "-shm"):
                        p = Path(f"{db_path}{suffix}")
                        if p.exists():
                            assert stat.S_IMODE(p.stat().st_mode) == 0o600
            finally:
                inst.close()
        finally:
            os.umask(old_umask)


@pytest.mark.skipif(os.name == "nt", reason="POSIX mode bits test")
def test_i7_existing_shared_dir_db_files_still_chmod_0600(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """I7: Even in a pre-existing 0755 directory, bus.db/-wal/-shm are restricted to 0600."""
    _clean_bus_env(monkeypatch, tmp_path)
    shared_dir = tmp_path / "preexisting-shared"
    shared_dir.mkdir(mode=0o755)
    os.chmod(shared_dir, 0o755)
    db_path = shared_dir / "bus.db"
    old_umask = os.umask(0o022)
    try:
        inst = server.build_server_instance(
            host="127.0.0.1",
            port=18851,
            db_path=db_path,
            auth_keys_path=shared_dir / "absent_keys.json",
            is_explicit_keys=False,
        )
        try:
            # Pre-existing directory permissions are not clobbered, while DB files are 0600
            assert stat.S_IMODE(shared_dir.stat().st_mode) == 0o755
            assert stat.S_IMODE(db_path.stat().st_mode) == 0o600
            with inst._conn() as c:
                c.execute("SELECT 1").fetchone()
                for suffix in ("", "-wal", "-shm"):
                    p = Path(f"{db_path}{suffix}")
                    if p.exists():
                        assert stat.S_IMODE(p.stat().st_mode) == 0o600
        finally:
            inst.close()
    finally:
        os.umask(old_umask)


# ---------------------------------------------------------------------------
# B4: Defensive revocation when rewritten auth_keys.json fails reload
# ---------------------------------------------------------------------------


def test_b4_defensive_revocation_applies_even_when_reload_fails_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """B4: Revoking or removing a key in a rewritten registry takes effect even if another entry fails validation."""
    db = _clean_bus_env(monkeypatch, tmp_path)
    key_dir = _private_dir(tmp_path, "b4_keys")
    reg_path = key_dir / "auth_keys.json"
    log_dir = _private_dir(tmp_path, "b4_logs")

    tok1, rec1, _ = auth_server.mint_token(seat="seat-alpha", machine="custom-bcast")
    tok2, rec2, _ = auth_server.mint_token(seat="seat-beta", machine="custom-bcast")
    tok_bad, rec_bad, _ = auth_server.mint_token(
        seat="seat-gamma", machine="fleet-primary"
    )
    _write_private_registry(reg_path, [rec1, rec2])

    inst = auth_server.AuthenticatedBusInstance(
        db_path=db,
        auth_keys_path=reg_path,
        mode="enforce",
        log_dir=log_dir,
        broadcast_inboxes=("custom-bcast",),
        port=18852,
    )
    try:
        p1, s1 = inst.key_store.verify_bearer(f"Bearer {tok1}")
        p2, s2 = inst.key_store.verify_bearer(f"Bearer {tok2}")
        assert p1 is not None and s1 == "ok"
        assert p2 is not None and s2 == "ok"

        # Rewrite registry: revoke rec1 AND add rec_bad whose machine='fleet-primary'
        # does not match server's broadcast_inboxes=('custom-bcast',), causing ValueError.
        revoked_rec1 = dict(rec1)
        revoked_rec1["revoked_at"] = time.time() - 5.0
        _write_private_registry(reg_path, [revoked_rec1, rec2, rec_bad])

        # rec1 MUST be revoked immediately, rec_bad MUST NOT be loaded, rec2 stays valid
        p1_after, s1_after = inst.key_store.verify_bearer(f"Bearer {tok1}")
        assert p1_after is None and s1_after == "revoked_token"

        p_bad, s_bad = inst.key_store.verify_bearer(f"Bearer {tok_bad}")
        assert p_bad is None and s_bad == "unknown_token"

        p2_after, s2_after = inst.key_store.verify_bearer(f"Bearer {tok2}")
        assert p2_after is not None and s2_after == "ok"
        assert inst.key_store.last_reload_error == "ValueError"

        # A rejected file cannot un-revoke rec1 even if it clears revoked_at
        unrevoked_rec1 = dict(rec1)
        unrevoked_rec1["revoked_at"] = None
        _write_private_registry(reg_path, [unrevoked_rec1, rec2, rec_bad])
        p1_still, s1_still = inst.key_store.verify_bearer(f"Bearer {tok1}")
        assert p1_still is None and s1_still == "revoked_token"

        # A second edit (still failing validation with the same ValueError) removing rec2
        # MUST immediately remove rec2 as well
        _write_private_registry(reg_path, [revoked_rec1, rec_bad])
        p2_removed, s2_removed = inst.key_store.verify_bearer(f"Bearer {tok2}")
        assert p2_removed is None and s2_removed == "unknown_token"
    finally:
        inst.close()

    alarms = [
        json.loads(line)
        for line in (log_dir / "auth-alarms.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
        if line.strip()
    ]
    reload_errs = [a for a in alarms if a.get("event") == "auth_key_reload_failed"]
    def_revs = [
        a for a in alarms if a.get("event") == "auth_key_defensive_revocation_applied"
    ]
    assert len(reload_errs) >= 1
    revoked_kids = [kid for a in def_revs for kid in a.get("revoked_key_ids", [])]
    assert rec1["key_id"] in revoked_kids
    assert rec2["key_id"] in revoked_kids


# ---------------------------------------------------------------------------
# Lifecycle flush timers (burst-then-idle) + bounded overflow peer sample
# ---------------------------------------------------------------------------


def test_lifecycle_flush_timer_flushes_without_followup_traffic(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Both tripwire and anonymous rejection trackers flush on a background timer with zero follow-up traffic."""
    db = _clean_bus_env(monkeypatch, tmp_path)
    log_dir = _private_dir(tmp_path, "timer_logs")
    inst = auth_server.AuthenticatedBusInstance(
        db_path=db,
        auth_keys_path=tmp_path / "no_keys.json",
        allow_missing_keys=True,
        log_dir=log_dir,
        port=18853,
        anon_flush_interval_seconds=0.1,
        anon_flush_threshold=100,
        tripwire_alarm_rate_per_sec=0.001,
        tripwire_alarm_burst=2.0,
        tripwire_alarm_flush_interval_seconds=0.1,
    )
    try:
        # Place _last_flush in the future so synchronous draining is impossible during
        # submission even on a heavily loaded CI VM; only the background timer can flush.
        future_mono = time.monotonic() + 60.0
        inst.anon_rejections._last_flush = future_mono
        inst.middleware._tripwire_last_flush = future_mono
        # Burst 7 tripwire alarms (2 emitted, 5 suppressed) + 4 anon rejections, then go silent
        for _ in range(7):
            inst.middleware._emit_tripwire_alarm(
                {
                    "event": "undeclared_tunnel_non_loopback_peer",
                    "ts": time.time(),
                    "peer_ip": "203.0.113.55",
                }
            )
        for _ in range(4):
            inst.anon_rejections.record(
                auth_result="missing_token", peer_ip="203.0.113.56"
            )

        # Wait up to 2.0s WITHOUT sending another request or calling close()
        deadline = time.monotonic() + 2.0
        tripwire_summaries: list[dict[str, Any]] = []
        anon_summaries: list[dict[str, Any]] = []
        alarm_file = log_dir / "auth-alarms.jsonl"
        while time.monotonic() < deadline:
            if alarm_file.exists():
                rows = [
                    json.loads(line)
                    for line in alarm_file.read_text(encoding="utf-8").splitlines()
                    if line.strip()
                ]
                tripwire_summaries = [
                    r
                    for r in rows
                    if r.get("event") == "tripwire_alarms_suppressed_summary"
                ]
                anon_summaries = [
                    r
                    for r in rows
                    if r.get("event") == "anonymous_auth_rejections_summary"
                ]
                if tripwire_summaries and anon_summaries:
                    break
            time.sleep(0.05)

        assert len(tripwire_summaries) == 1
        assert tripwire_summaries[0]["total_suppressed"] == 5
        assert len(anon_summaries) == 1
        assert anon_summaries[0]["total"] == 4
    finally:
        inst.close()


def test_tripwire_overflow_summary_includes_bounded_overflow_peer_sample(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Overflow summary carries a bounded overflow_peer_sample (<= 16 peers)."""
    db = _clean_bus_env(monkeypatch, tmp_path)
    log_dir = _private_dir(tmp_path, "overflow_sample_logs")
    inst = auth_server.AuthenticatedBusInstance(
        db_path=db,
        auth_keys_path=tmp_path / "no_keys.json",
        allow_missing_keys=True,
        log_dir=log_dir,
        port=18854,
        tripwire_alarm_rate_per_sec=0.001,
        tripwire_alarm_burst=1.0,
        tripwire_alarm_flush_interval_seconds=60.0,
    )
    mw = inst.middleware
    event = "undeclared_tunnel_non_loopback_peer"
    try:
        for i in range(mw._MAX_TRIPWIRE_ALARM_KEYS):
            mw._emit_tripwire_alarm(
                {"event": event, "ts": time.time(), "peer_ip": f"203.0.113.{i + 1}"}
            )
        # 20 distinct overflow peers; first consumes burst=1, remaining 19+ suppress into overflow
        for i in range(20):
            for _ in range(2):
                mw._emit_tripwire_alarm(
                    {
                        "event": event,
                        "ts": time.time(),
                        "peer_ip": f"198.51.100.{i + 1}",
                    }
                )
        summary = mw.flush_tripwire_alarms()
        assert summary is not None
        sample = summary.get("overflow_peer_sample")
        assert isinstance(sample, list)
        assert len(sample) == mw._MAX_OVERFLOW_PEER_SAMPLE
        assert all(ip.startswith("198.51.100.") for ip in sample)
    finally:
        inst.close()


# ---------------------------------------------------------------------------
# M9: Configured loopback bind IP (e.g. 127.0.0.2) allowed in Host header
# ---------------------------------------------------------------------------


def test_m9_non_default_loopback_bind_host_allowed_in_host_header(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """M9: Binding --host 127.0.0.2 adds 127.0.0.2 and 127.0.0.2:<port> to Host allowlist."""
    db = _clean_bus_env(monkeypatch, tmp_path)
    inst = server.build_server_instance(
        host="127.0.0.2",
        port=18855,
        db_path=db,
        auth_keys_path=tmp_path / "no_keys.json",
        is_explicit_keys=False,
    )
    try:
        assert "127.0.0.2:18855" in inst._allowed_hosts
        assert "127.0.0.2" in inst._allowed_hosts

        async def _check() -> None:
            async with inst.lifespan():
                # Real FastMCP TransportSecurityMiddleware checks allowed_hosts:
                # 127.0.0.2:18855 is accepted (passes Host check into MCP, returning 406 on plain GET)
                st_ok, _, _ = await _call_asgi_http(
                    inst.asgi_app,
                    method="GET",
                    headers=[
                        (b"host", b"127.0.0.2:18855"),
                        (b"accept", b"application/json"),
                    ],
                    client=("127.0.0.2", 55001),
                    body=b"",
                )
                assert st_ok != 421

                # Unconfigured loopback IP 127.0.0.3:18855 is still rejected with 421
                st_bad, _, _ = await _call_asgi_http(
                    inst.asgi_app,
                    method="GET",
                    headers=[
                        (b"host", b"127.0.0.3:18855"),
                        (b"accept", b"application/json"),
                    ],
                    client=("127.0.0.2", 55002),
                    body=b"",
                )
                assert st_bad == 421

        asyncio.run(_check())
    finally:
        inst.close()

    # IPv6 loopback bind literal is bracketed properly
    v6_hosts = server._build_allowed_hosts(port=18855, bind_host="::ffff:127.0.0.2")
    assert "[::ffff:127.0.0.2]:18855" in v6_hosts
    assert "[::ffff:127.0.0.2]" in v6_hosts


# ---------------------------------------------------------------------------
# I9: complete_message sets acked_* provenance only on acked 0->1 transition
# ---------------------------------------------------------------------------


def test_i9_complete_message_preserves_anonymous_ack_provenance(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """I9: Bearer complete_message never stamps its identity onto an earlier anonymous ACK."""
    db = _clean_bus_env(monkeypatch, tmp_path)
    key_dir = _private_dir(tmp_path, "i9_keys")
    reg_path = key_dir / "auth_keys.json"
    log_dir = _private_dir(tmp_path, "i9_logs")

    inst = auth_server.AuthenticatedBusInstance(
        db_path=db,
        auth_keys_path=reg_path,
        allow_missing_keys=True,
        log_dir=log_dir,
        port=18856,
    )
    try:
        # 1. Mode off: send two messages and anonymously ACK message 1
        assert inst.mode == "off"
        r1 = inst.tools["send_message"](
            to_agent="seat-b",
            subject="pre-acked",
            body="body1",
            from_agent="seat-a",
        )
        m1 = r1["message_id"]
        r2 = inst.tools["send_message"](
            to_agent="seat-b",
            subject="unacked",
            body="body2",
            from_agent="seat-a",
        )
        m2 = r2["message_id"]

        ack_res = inst.tools["ack_message"](agent="seat-b", message_id=m1)
        assert ack_res["ok"] is True and ack_res["newly_acked"] == 1

        with sqlite3.connect(str(db)) as c:
            c.row_factory = sqlite3.Row
            before = dict(
                c.execute(
                    "SELECT acked, acked_ts, acked_by_principal, acked_correlation_id, "
                    "acked_client_instance_id FROM messages WHERE id=?",
                    (m1,),
                ).fetchone()
            )
        assert before["acked"] == 1
        assert before["acked_ts"] is not None
        assert before["acked_by_principal"] is None
        assert before["acked_correlation_id"] is None
        assert before["acked_client_instance_id"] is None

        # 2. Mint key for seat-b -> live enforce mode; complete m1 and m2 as bearer seat-b
        tok_b, rec_b, _ = auth_server.mint_token(seat="seat-b")
        _write_private_registry(reg_path, [rec_b])
        assert inst.mode == "enforce"
        principal_b, status = inst.key_store.verify_bearer(f"Bearer {tok_b}")
        assert principal_b is not None and status == "ok"

        ctx1 = auth_server.AuthContext(
            correlation_id="corr-complete-1",
            auth_mode="enforce",
            auth_status="ok",
            principal=principal_b,
            client_instance_header="client-inst-1",
            peer_ip="127.0.0.1",
            http_method="POST",
            http_path="/mcp",
        )
        token_ctx = auth_server._AUTH_CTX.set(ctx1)
        try:
            comp1 = inst.tools["complete_message"](
                agent="seat-b", message_id=m1, result="done-1"
            )
            assert comp1["ok"] is True and comp1["completed"] is True
        finally:
            auth_server._AUTH_CTX.reset(token_ctx)

        ctx2 = auth_server.AuthContext(
            correlation_id="corr-complete-2",
            auth_mode="enforce",
            auth_status="ok",
            principal=principal_b,
            client_instance_header="client-inst-2",
            peer_ip="127.0.0.1",
            http_method="POST",
            http_path="/mcp",
        )
        token_ctx = auth_server._AUTH_CTX.set(ctx2)
        try:
            comp2 = inst.tools["complete_message"](
                agent="seat-b", message_id=m2, result="done-2"
            )
            assert comp2["ok"] is True and comp2["completed"] is True
        finally:
            auth_server._AUTH_CTX.reset(token_ctx)

        with sqlite3.connect(str(db)) as c:
            c.row_factory = sqlite3.Row
            row1 = dict(
                c.execute(
                    "SELECT acked, acked_ts, acked_by_principal, acked_correlation_id, "
                    "acked_client_instance_id, done, done_auth_principal, done_auth_key_id, "
                    "done_correlation_id FROM messages WHERE id=?",
                    (m1,),
                ).fetchone()
            )
            row2 = dict(
                c.execute(
                    "SELECT acked, acked_ts, acked_by_principal, acked_correlation_id, "
                    "acked_client_instance_id, done, done_auth_principal, done_auth_key_id, "
                    "done_correlation_id FROM messages WHERE id=?",
                    (m2,),
                ).fetchone()
            )

        # m1 was already anonymously acked -> acked_* provenance stays NULL, done_* is attributed
        assert row1["acked"] == 1
        assert row1["acked_ts"] == before["acked_ts"]
        assert row1["acked_by_principal"] is None
        assert row1["acked_correlation_id"] is None
        assert row1["acked_client_instance_id"] is None
        assert row1["done"] == 1
        assert row1["done_auth_principal"] == "bus:seat-b"
        assert row1["done_auth_key_id"] == rec_b["key_id"]
        assert row1["done_correlation_id"] == "corr-complete-1"

        # m2 transitioned acked 0->1 during complete_message -> acked_* provenance IS attributed
        assert row2["acked"] == 1
        assert row2["acked_ts"] is not None
        assert row2["acked_by_principal"] == "bus:seat-b"
        assert row2["acked_correlation_id"] == "corr-complete-2"
        assert row2["acked_client_instance_id"] == "client-inst-2"
        assert row2["done"] == 1
        assert row2["done_auth_principal"] == "bus:seat-b"
        assert row2["done_correlation_id"] == "corr-complete-2"

        # 3. Also test the non-enforce (shadow) branch of complete_message
        override_iso = (
            datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(hours=1)
        ).isoformat()
        inst_shadow = auth_server.AuthenticatedBusInstance(
            db_path=tmp_path / "i9_shadow.db",
            auth_keys_path=reg_path,
            mode="shadow",
            insecure_override_until=override_iso,
            log_dir=log_dir,
            port=18857,
        )
        try:
            r3 = inst_shadow.tools["send_message"](
                to_agent="seat-b",
                subject="shadow-pre-acked",
                body="body3",
                from_agent="seat-a",
            )
            m3 = r3["message_id"]
            inst_shadow.tools["ack_message"](agent="seat-b", message_id=m3)
            ctx3 = auth_server.AuthContext(
                correlation_id="corr-shadow-complete",
                auth_mode="shadow",
                auth_status="ok",
                principal=principal_b,
                client_instance_header="client-inst-3",
                peer_ip="127.0.0.1",
                http_method="POST",
                http_path="/mcp",
            )
            token_ctx = auth_server._AUTH_CTX.set(ctx3)
            try:
                comp3 = inst_shadow.tools["complete_message"](
                    agent="seat-b", message_id=m3, result="done-3"
                )
                assert comp3["ok"] is True and comp3["completed"] is True
            finally:
                auth_server._AUTH_CTX.reset(token_ctx)
            with sqlite3.connect(str(tmp_path / "i9_shadow.db")) as c:
                c.row_factory = sqlite3.Row
                row3 = dict(
                    c.execute(
                        "SELECT acked, acked_by_principal, acked_correlation_id, "
                        "done, done_auth_principal FROM messages WHERE id=?",
                        (m3,),
                    ).fetchone()
                )
            assert row3["acked"] == 1
            assert row3["acked_by_principal"] is None
            assert row3["acked_correlation_id"] is None
            assert row3["done"] == 1
            assert row3["done_auth_principal"] == "bus:seat-b"
        finally:
            inst_shadow.close()
    finally:
        inst.close()


def test_close_waits_for_inflight_timer_flush_before_closing_audit_logger(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """close() must wait for an already-running flush timer to finish log_alarm() before closing."""
    _clean_bus_env(monkeypatch, tmp_path)
    key_dir = _private_dir(tmp_path, "keys_inflight")
    log_dir = _private_dir(tmp_path, "logs_inflight")
    reg_path = key_dir / "auth_keys.json"
    _tok, rec, _ = auth_server.mint_token(seat="seat-a")
    _write_private_registry(reg_path, [rec])

    inst = auth_server.AuthenticatedBusInstance(
        db_path=tmp_path / "inflight.db",
        auth_keys_path=reg_path,
        mode="enforce",
        log_dir=log_dir,
        port=18858,
    )
    inst.anon_rejections._flush_interval = 0.1
    inst.middleware._tripwire_flush_interval = 0.1

    orig_log_alarm = inst.audit_logger.log_alarm
    entered_anon = threading.Event()
    entered_tw = threading.Event()
    release_flush = threading.Event()
    flush_threads: dict[str, threading.Thread] = {}

    def _slow_log_alarm(record: dict[str, Any]) -> None:
        ev = record.get("event")
        if ev == "anonymous_auth_rejections_summary":
            flush_threads["anon"] = threading.current_thread()
            entered_anon.set()
            release_flush.wait(timeout=5.0)
        elif ev == "tripwire_alarms_suppressed_summary":
            flush_threads["tw"] = threading.current_thread()
            entered_tw.set()
            release_flush.wait(timeout=5.0)
        orig_log_alarm(record)

    inst.audit_logger.log_alarm = _slow_log_alarm  # type: ignore[method-assign]

    # Set _last_flush in the future so slow CI VMs cannot trigger synchronous draining
    # on the main thread during submission; only the timer threads can flush.
    future_mono = time.monotonic() + 60.0
    inst.anon_rejections._last_flush = future_mono
    inst.middleware._tripwire_last_flush = future_mono

    # Trigger both timers: 1 anon rejection + 6 tripwire alarms (5 burst + 1 suppressed)
    inst.anon_rejections.record(auth_result="missing_auth", peer_ip="127.0.0.1")
    for _ in range(6):
        inst.middleware._emit_tripwire_alarm(
            {"event": "spoofed_proxy_header_ignored", "peer_ip": "127.0.0.1"}
        )

    assert entered_anon.wait(timeout=2.0), "anon flush timer did not fire"
    assert entered_tw.wait(timeout=2.0), "tripwire flush timer did not fire"
    assert flush_threads["anon"] is not threading.main_thread()
    assert flush_threads["tw"] is not threading.main_thread()

    close_done = threading.Event()

    def _do_close() -> None:
        inst.close()
        close_done.set()

    closer = threading.Thread(target=_do_close, daemon=True)
    closer.start()
    # close() must still be waiting while the in-flight log_alarm calls are paused.
    assert not close_done.wait(timeout=0.15)
    release_flush.set()
    closer.join(timeout=2.0)
    assert close_done.is_set()

    # Both summaries must have landed in auth-alarms.jsonl before audit_logger closed.
    alarms = [
        json.loads(line)
        for line in (log_dir / "auth-alarms.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    events = [a.get("event") for a in alarms]
    assert "anonymous_auth_rejections_summary" in events
    assert "tripwire_alarms_suppressed_summary" in events


def test_m9_preserves_configured_ipv6_spelling_in_host_allowlist() -> None:
    """_build_allowed_hosts preserves validated input IPv6 spelling alongside normalized forms."""
    hosts_mapped = server._build_allowed_hosts(port=18859, bind_host="::ffff:127.0.0.2")
    assert "[::ffff:127.0.0.2]:18859" in hosts_mapped
    assert "[::ffff:127.0.0.2]" in hosts_mapped
    assert "127.0.0.2:18859" in hosts_mapped

    hosts_uncomp = server._build_allowed_hosts(
        port=18859, bind_host="0:0:0:0:0:0:0:1"
    )
    assert "[0:0:0:0:0:0:0:1]:18859" in hosts_uncomp
    assert "[::1]:18859" in hosts_uncomp


def test_b4_defensive_revocation_matches_numeric_key_id(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """_apply_defensive_revocations normalizes numeric key_id the same way _parse_entries does."""
    _clean_bus_env(monkeypatch, tmp_path)
    key_dir = _private_dir(tmp_path, "keys_numeric")
    reg_path = key_dir / "auth_keys.json"
    tok, rec, _ = auth_server.mint_token(seat="seat-num", key_id="1234")
    # Write key_id as JSON integer 1234 (accepted by _parse_entries via str(...))
    rec_num = dict(rec)
    rec_num["key_id"] = 1234
    _write_private_registry(reg_path, [rec_num])

    store = auth_server.AuthKeyStore(reg_path)
    p1, r1 = store.verify_bearer(f"Bearer {tok}")
    assert p1 is not None and r1 == "ok"

    # Now revoke numeric key_id 1234 AND introduce a malformed second entry so reload fails.
    rec_revoked = dict(rec_num)
    rec_revoked["revoked_at"] = time.time() - 5.0
    bad_entry = {"key_id": "bad", "secret_sha256": "not-hex", "seat": "x"}
    _write_private_registry(reg_path, [rec_revoked, bad_entry])
    store._last_mtime_ns = -1
    store.maybe_reload()
    # Defensive revocation must have revoked "1234" even though key_id was an int.
    p2, r2 = store.verify_bearer(f"Bearer {tok}")
    assert p2 is None and r2 == "revoked_token"


def test_b4_defensive_revocation_removes_all_keys_when_candidate_has_no_key_ids(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """B4: A protected rewrite with no usable key_ids (e.g. {'keys':[{'seat':'broken'}]}) removes all loaded keys."""
    db = _clean_bus_env(monkeypatch, tmp_path)
    key_dir = _private_dir(tmp_path, "keys_empty_by_kid")
    log_dir = _private_dir(tmp_path, "logs_empty_by_kid")
    reg_path = key_dir / "auth_keys.json"

    tok_a, rec_a, _ = auth_server.mint_token(seat="seat-a")
    tok_b, rec_b, _ = auth_server.mint_token(seat="seat-b")
    _write_private_registry(reg_path, [rec_a, rec_b])

    inst = auth_server.AuthenticatedBusInstance(
        db_path=db,
        auth_keys_path=reg_path,
        mode="enforce",
        log_dir=log_dir,
        port=18864,
    )
    try:
        pa, ra = inst.key_store.verify_bearer(f"Bearer {tok_a}")
        pb, rb = inst.key_store.verify_bearer(f"Bearer {tok_b}")
        assert pa is not None and ra == "ok"
        assert pb is not None and rb == "ok"

        # Rewrite to a valid JSON object whose keys list yields no usable key_id.
        _write_private_registry(reg_path, [{"seat": "broken"}])
        inst.key_store._stamp = None
        inst.key_store.maybe_reload()

        pa2, ra2 = inst.key_store.verify_bearer(f"Bearer {tok_a}")
        pb2, rb2 = inst.key_store.verify_bearer(f"Bearer {tok_b}")
        assert pa2 is None and ra2 == "unknown_token"
        assert pb2 is None and rb2 == "unknown_token"
    finally:
        inst.close()

    alarms = [
        json.loads(line)
        for line in (log_dir / "auth-alarms.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
        if line.strip()
    ]
    defensive = [
        rec for rec in alarms if rec.get("event") == "auth_key_defensive_revocation_applied"
    ]
    assert defensive, f"expected defensive revocation alarm, got: {alarms}"
    assert set(defensive[-1].get("revoked_key_ids", [])) == {
        rec_a["key_id"],
        rec_b["key_id"],
    }


def test_timer_start_runtime_error_does_not_break_close(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """If threading.Timer.start() raises RuntimeError, close() still flushes and exits cleanly."""
    _clean_bus_env(monkeypatch, tmp_path)
    key_dir = _private_dir(tmp_path, "keys_timer_err")
    log_dir = _private_dir(tmp_path, "logs_timer_err")
    reg_path = key_dir / "auth_keys.json"
    _tok, rec, _ = auth_server.mint_token(seat="seat-a")
    _write_private_registry(reg_path, [rec])

    inst = auth_server.AuthenticatedBusInstance(
        db_path=tmp_path / "timer_err.db",
        auth_keys_path=reg_path,
        mode="enforce",
        log_dir=log_dir,
        port=18860,
    )

    class _FailingTimer:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            self.daemon = False

        def start(self) -> None:
            raise RuntimeError("can't start new thread")

        def cancel(self) -> None:
            pass

        def join(self, timeout: float | None = None) -> None:
            raise RuntimeError("cannot join thread before it is started")

    monkeypatch.setattr(auth_server.threading, "Timer", _FailingTimer)
    future_mono = time.monotonic() + 60.0
    inst.anon_rejections._last_flush = future_mono
    inst.middleware._tripwire_last_flush = future_mono

    inst.anon_rejections.record(auth_result="missing_auth", peer_ip="127.0.0.1")
    for _ in range(6):
        inst.middleware._emit_tripwire_alarm(
            {"event": "spoofed_proxy_header_ignored", "peer_ip": "127.0.0.1"}
        )

    assert inst.anon_rejections._flush_timer is None
    assert inst.middleware._tripwire_flush_timer is None
    # close() must NOT raise RuntimeError and must flush buffered summaries.
    inst.close()
    alarms = [
        json.loads(line)
        for line in (log_dir / "auth-alarms.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    events = [a.get("event") for a in alarms]
    assert "anonymous_auth_rejections_summary" in events
    assert "tripwire_alarms_suppressed_summary" in events


def test_mkdir_private_ancestors_propagates_acl_failure_and_tightens_raced_dir(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """_mkdir_private_ancestors fails closed on ACL error and restricts a raced FileExistsError dir."""
    from agent_bus_mcp import auth_client

    target = tmp_path / "raced_parent" / "leaf"
    orig_mkdir = Path.mkdir

    def _raced_mkdir(self: Path, mode: int = 0o777, parents: bool = False, exist_ok: bool = False) -> None:
        if self == target:
            orig_mkdir(self, mode=0o755, parents=False, exist_ok=True)
            raise FileExistsError(str(self))
        orig_mkdir(self, mode=mode, parents=parents, exist_ok=exist_ok)

    monkeypatch.setattr(Path, "mkdir", _raced_mkdir)
    if os.name != "nt":
        auth_server._mkdir_private_ancestors(target)
        assert stat.S_IMODE(os.lstat(target).st_mode) == 0o700
    else:
        protected: list[Path] = []
        orig_protect = auth_client.protect_windows_path

        def _track_protect(p: Path, *, is_dir: bool = False) -> None:
            protected.append(p)
            orig_protect(p, is_dir=is_dir)

        monkeypatch.setattr(auth_client, "protect_windows_path", _track_protect)
        auth_server._mkdir_private_ancestors(target)
        assert target in protected

        # Propagate failure rather than silently writing into an unprotected directory.
        fail_target = tmp_path / "acl_fail_dir"
        monkeypatch.setattr(
            auth_client,
            "protect_windows_path",
            lambda p, *, is_dir=False: (_ for _ in ()).throw(
                auth_client.BusAuthConfigError("icacls_failed", "simulated")
            ),
        )
        with pytest.raises(auth_client.BusAuthConfigError):
            auth_server._mkdir_private_ancestors(fail_target)


def test_init_db_rejects_symlink_database_path(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """_init_db refuses to follow a symlink at bus.db."""
    _clean_bus_env(monkeypatch, tmp_path)
    victim = tmp_path / "victim.txt"
    victim.write_text("do-not-overwrite", encoding="utf-8")
    link_db = tmp_path / "bus.db"
    try:
        os.symlink(victim, link_db)
    except OSError as exc:
        pytest.skip(f"symlink creation unavailable on this host: {exc}")

    with pytest.raises(PermissionError, match="symlink"):
        auth_server.AuthenticatedBusInstance(
            db_path=link_db,
            auth_keys_path=tmp_path / "no_keys.json",
            allow_missing_keys=True,
            log_dir=tmp_path / "logs_sym",
            port=18861,
        )
    assert victim.read_text(encoding="utf-8") == "do-not-overwrite"
