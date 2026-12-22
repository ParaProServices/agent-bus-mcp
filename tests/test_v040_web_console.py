# SPDX-License-Identifier: Apache-2.0
"""Tests for FR-10: read-only loopback web console (launcher proof, cookies, CSP, caps, SSE, re-proof)."""

from __future__ import annotations

import asyncio
import http.client
import json
import secrets
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

import pytest
import uvicorn

from agent_bus_mcp import _listener as listener
from agent_bus_mcp import _web_console as console
from agent_bus_mcp import cli, web_view

BEARER_CANARY = "agentbus_" + "deadbeef01234567" + "." + "CANARY_SENTINEL_DO_NOT_EXPOSE"
BODY_CANARY = "PRIVATE_MESSAGE_BODY_NEVER_EXPOSED_IN_CONSOLE_8842"
RESULT_CANARY = "PRIVATE_RESULT_TEXT_NEVER_EXPOSED_IN_CONSOLE_9943"


def _make_bus_db(path: Path) -> Path:
    conn = sqlite3.connect(str(path))
    conn.execute("PRAGMA journal_mode=DELETE")
    conn.executescript(
        """
        CREATE TABLE messages (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts REAL NOT NULL,
            from_agent TEXT NOT NULL,
            to_agent TEXT NOT NULL,
            thread TEXT DEFAULT '',
            subject TEXT DEFAULT '',
            body TEXT NOT NULL,
            acked INTEGER NOT NULL DEFAULT 0,
            done INTEGER NOT NULL DEFAULT 0,
            client_class TEXT NOT NULL DEFAULT 'interactive',
            result TEXT
        );
        CREATE TABLE presence (
            agent TEXT PRIMARY KEY,
            last_seen REAL NOT NULL,
            last_read_ts REAL DEFAULT 0,
            status TEXT DEFAULT '',
            status_until REAL DEFAULT 0
        );
        CREATE TABLE poller_presence (
            agent TEXT PRIMARY KEY,
            last_seen REAL NOT NULL
        );
        """
    )
    now = time.time()
    conn.execute(
        "INSERT INTO presence(agent, last_seen, last_read_ts, status, status_until) "
        "VALUES(?, ?, ?, ?, ?)",
        ("seat-a", now, now, "", 0.0),
    )
    conn.execute(
        "INSERT INTO poller_presence(agent, last_seen) VALUES(?, ?)",
        ("seat-a", now),
    )
    conn.execute(
        "INSERT INTO messages(ts, from_agent, to_agent, thread, subject, body, acked, done, client_class, result) "
        "VALUES(?, ?, ?, ?, ?, ?, 0, 0, 'interactive', ?)",
        (now - 5, "seat-b", "seat-a", "t1", "Header Subject Only", BODY_CANARY, RESULT_CANARY),
    )
    conn.commit()
    conn.close()
    return path


async def _call_asgi(
    app: console.ConsoleApp,
    method: str,
    path: str,
    *,
    query: str = "",
    headers: list[tuple[bytes, bytes]] | None = None,
    body: bytes = b"",
    client: tuple[str, int] = ("127.0.0.1", 55555),
) -> tuple[int, dict[str, list[str]], bytes]:
    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "scheme": "http",
        "path": path,
        "query_string": query.encode("ascii"),
        "headers": headers if headers is not None else [(b"host", app.state.bound.encode("ascii"))],
        "client": client,
    }
    sent_body = False

    async def receive():
        nonlocal sent_body
        if not sent_body:
            sent_body = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    status = 0
    resp_headers: dict[str, list[str]] = {}
    chunks: list[bytes] = []

    async def send(msg):
        nonlocal status
        if msg["type"] == "http.response.start":
            status = int(msg["status"])
            for k, v in msg["headers"]:
                resp_headers.setdefault(k.decode("latin-1").lower(), []).append(
                    v.decode("latin-1")
                )
        elif msg["type"] == "http.response.body":
            chunks.append(msg.get("body", b""))

    await app(scope, receive, send)
    return status, resp_headers, b"".join(chunks)


async def _bootstrap_session(app: console.ConsoleApp) -> tuple[str, str]:
    """Perform launcher proof -> single-use redemption -> return (code, cookie_header_value)."""
    nonce = secrets.token_bytes(32)
    tag = console.compute_launcher_tag(
        app.state.launcher_secret, app.state.instance_id, app.state.bound, nonce
    )
    req_body = json.dumps({"v": 1, "nonce": nonce.hex(), "tag": tag}).encode("ascii")
    st, _, raw = await _call_asgi(app, "POST", "/launcher/code", body=req_body)
    assert st == 200
    code = json.loads(raw)["code"]

    st2, hdrs2, _ = await _call_asgi(app, "GET", "/auth/redeem", query=f"code={code}")
    assert st2 == 303
    assert hdrs2["location"] == ["/"]
    cookie_hdr = hdrs2["set-cookie"][0]
    assert "HttpOnly" in cookie_hdr
    assert "SameSite=Strict" in cookie_hdr
    assert "Path=/" in cookie_hdr
    cookie_pair = cookie_hdr.split(";", 1)[0]
    return code, cookie_pair


def test_console_host_validation_exact_loopback_literals_only() -> None:
    assert console.validate_console_host("127.0.0.1") == "127.0.0.1"
    assert console.validate_console_host("::1") == "::1"
    for bad in ("localhost", "0.0.0.0", "::", "127.0.0.2", "example.com", ""):
        with pytest.raises(web_view.WebViewError):
            console.validate_console_host(bad)

    # IPv6 literal loopback Host / Origin / peer validation
    assert (
        console.validate_request_headers(
            "::1",
            [(b"host", b"[::1]:8766"), (b"origin", b"http://[::1]:8766"), (b"sec-fetch-site", b"same-origin")],
            "[::1]:8766",
        )
        is None
    )
    assert (
        console.validate_request_headers("::1", [(b"host", b"localhost:8766")], "[::1]:8766")
        == 421
    )

    # CLI web subcommand refuses non-loopback hosts and exposes --host/--port in --help
    import io as stdlib_io

    out = stdlib_io.StringIO()
    err = stdlib_io.StringIO()
    assert cli.main(["web", "--help"], identity=lambda: {"v": 1}, stdout=out, stderr=err) == 0
    assert "--host" in out.getvalue() and "--port" in out.getvalue()
    assert (
        cli.main(
            ["web", "--host", "0.0.0.0", "--port", "8766", "--json"],
            identity=lambda: {"v": 1},
            stdout=stdlib_io.StringIO(),
            stderr=stdlib_io.StringIO(),
        )
        == 2
    )


def test_launcher_proof_single_use_code_replay_and_restart_reproof(tmp_path: Path) -> None:
    db = _make_bus_db(tmp_path / "bus.db")

    async def scenario() -> None:
        state1 = console.ConsoleState(db_path=db, bound="127.0.0.1:8766")
        app1 = console.ConsoleApp(state1)

        # Invalid launcher proof tag -> 401
        nonce = secrets.token_bytes(32)
        bad_body = json.dumps({"v": 1, "nonce": nonce.hex(), "tag": "A" * 43}).encode("ascii")
        st_bad, _, _ = await _call_asgi(app1, "POST", "/launcher/code", body=bad_body)
        assert st_bad == 401

        # Valid launcher proof mints code; replaying same nonce -> 401
        tag = console.compute_launcher_tag(state1.launcher_secret, state1.instance_id, state1.bound, nonce)
        good_body = json.dumps({"v": 1, "nonce": nonce.hex(), "tag": tag}).encode("ascii")
        st_ok, _, raw_ok = await _call_asgi(app1, "POST", "/launcher/code", body=good_body)
        assert st_ok == 200
        code = json.loads(raw_ok)["code"]
        st_replay_nonce, _, _ = await _call_asgi(app1, "POST", "/launcher/code", body=good_body)
        assert st_replay_nonce == 401

        # First redemption succeeds; second redemption of same code -> 401 (single-use)
        st_r1, hdrs_r1, _ = await _call_asgi(app1, "GET", "/auth/redeem", query=f"code={code}")
        assert st_r1 == 303
        cookie_pair = hdrs_r1["set-cookie"][0].split(";", 1)[0]
        st_r2, _, _ = await _call_asgi(app1, "GET", "/auth/redeem", query=f"code={code}")
        assert st_r2 == 401

        # Cookie works on instance 1
        auth_headers = [(b"host", b"127.0.0.1:8766"), (b"cookie", cookie_pair.encode("ascii"))]
        st_snap1, _, _ = await _call_asgi(app1, "GET", "/api/snapshot", headers=auth_headers)
        assert st_snap1 == 200

        # Restart console -> new ConsoleState / instance_id -> old cookie refused (401); fresh proof works!
        state2 = console.ConsoleState(db_path=db, bound="127.0.0.1:8766")
        assert state2.instance_id != state1.instance_id
        app2 = console.ConsoleApp(state2)
        st_old, _, _ = await _call_asgi(app2, "GET", "/api/snapshot", headers=auth_headers)
        assert st_old == 401
        _, new_cookie = await _bootstrap_session(app2)
        st_new, _, _ = await _call_asgi(
            app2,
            "GET",
            "/api/snapshot",
            headers=[(b"host", b"127.0.0.1:8766"), (b"cookie", new_cookie.encode("ascii"))],
        )
        assert st_new == 200

    asyncio.run(scenario())


def test_host_origin_sec_fetch_site_forwarding_csp_and_methods(tmp_path: Path) -> None:
    db = _make_bus_db(tmp_path / "bus.db")

    async def scenario() -> None:
        state = console.ConsoleState(db_path=db, bound="127.0.0.1:8766")
        app = console.ConsoleApp(state)
        _, cookie_pair = await _bootstrap_session(app)
        cookie_b = cookie_pair.encode("ascii")

        # Unauthenticated requests -> 401
        st_unauth, _, _ = await _call_asgi(app, "GET", "/api/snapshot")
        assert st_unauth == 401

        # DNS rebinding / wrong Host / missing Host / duplicate Host -> 421
        for bad_hdrs in (
            [(b"host", b"localhost:8766"), (b"cookie", cookie_b)],
            [(b"host", b"evil.example"), (b"cookie", cookie_b)],
            [(b"cookie", cookie_b)],
            [(b"host", b"127.0.0.1:8766"), (b"host", b"127.0.0.1:8766"), (b"cookie", cookie_b)],
        ):
            st, _, _ = await _call_asgi(app, "GET", "/api/snapshot", headers=bad_hdrs)
            assert st == 421

        # Cross-origin / null Origin / Sec-Fetch-Site cross-site / forwarding headers / non-loopback peer -> 403
        for bad_hdrs in (
            [(b"host", b"127.0.0.1:8766"), (b"origin", b"http://evil.example"), (b"cookie", cookie_b)],
            [(b"host", b"127.0.0.1:8766"), (b"origin", b"null"), (b"cookie", cookie_b)],
            [(b"host", b"127.0.0.1:8766"), (b"sec-fetch-site", b"cross-site"), (b"cookie", cookie_b)],
            [(b"host", b"127.0.0.1:8766"), (b"sec-fetch-site", b"same-site"), (b"cookie", cookie_b)],
            [(b"host", b"127.0.0.1:8766"), (b"x-forwarded-for", b"127.0.0.1"), (b"cookie", cookie_b)],
            [(b"host", b"127.0.0.1:8766"), (b"forwarded", b"for=127.0.0.1"), (b"cookie", cookie_b)],
        ):
            st, _, _ = await _call_asgi(app, "GET", "/api/snapshot", headers=bad_hdrs)
            assert st == 403
        st_peer, _, _ = await _call_asgi(
            app,
            "GET",
            "/api/snapshot",
            headers=[(b"host", b"127.0.0.1:8766"), (b"cookie", cookie_b)],
            client=("192.0.2.10", 50000),
        )
        assert st_peer == 403

        # Same-origin Origin & Sec-Fetch-Site allowed + strict CSP + security headers
        good_hdrs = [
            (b"host", b"127.0.0.1:8766"),
            (b"origin", b"http://127.0.0.1:8766"),
            (b"sec-fetch-site", b"same-origin"),
            (b"cookie", cookie_b),
        ]
        st_html, hdrs_html, raw_html = await _call_asgi(app, "GET", "/", headers=good_hdrs)
        assert st_html == 200
        assert hdrs_html["content-security-policy"] == [console.CONSOLE_CSP]
        assert "unsafe-inline" not in hdrs_html["content-security-policy"][0]
        assert hdrs_html["x-content-type-options"] == ["nosniff"]
        assert hdrs_html["referrer-policy"] == ["no-referrer"]
        assert hdrs_html["cache-control"] == ["no-store"]
        assert hdrs_html["x-frame-options"] == ["DENY"]

        # Accessible UI markers & zero body/result/bearer exposure
        html_text = raw_html.decode("utf-8")
        assert 'class="skip-link"' in html_text
        assert 'id="refresh-btn"' in html_text
        assert 'id="stale-banner"' in html_text
        assert "[LIVE]" in html_text
        assert "[OK]" in html_text
        assert "Header Subject Only" in html_text
        assert BODY_CANARY not in html_text
        assert RESULT_CANARY not in html_text
        assert BEARER_CANARY not in html_text

        # Static console assets carry strict CSP + nosniff and zero bearer token
        for asset in ("/style.css", "/app.js"):
            st_a, hdrs_a, raw_a = await _call_asgi(app, "GET", asset, headers=good_hdrs)
            assert st_a == 200
            assert hdrs_a["content-security-policy"] == [console.CONSOLE_CSP]
            assert hdrs_a["x-content-type-options"] == ["nosniff"]
            assert BEARER_CANARY not in raw_a.decode("utf-8")

        # Zero mutations: POST/PUT/DELETE/PATCH refused with 405 on all read endpoints
        for method in ("POST", "PUT", "DELETE", "PATCH"):
            for route in ("/", "/api/snapshot", "/api/events", "/app.js", "/style.css"):
                st_m, _, _ = await _call_asgi(app, method, route, headers=good_hdrs)
                assert st_m == 405

    asyncio.run(scenario())


def test_sse_16_stream_cap_17th_unauth_401_and_33rd_request_cap_429(tmp_path: Path) -> None:
    assert console.MAX_SSE_STREAMS == 16
    assert console.MAX_ACTIVE_REQUESTS == 32
    db = _make_bus_db(tmp_path / "bus.db")

    async def scenario() -> None:
        state = console.ConsoleState(db_path=db, bound="127.0.0.1:8766", sse_interval_s=0.2)
        app = console.ConsoleApp(state)
        _, cookie_pair = await _bootstrap_session(app)
        cookie_b = cookie_pair.encode("ascii")

        # Open 16 authenticated SSE streams and hold them open.
        disconnect_ev = asyncio.Event()
        started_events: list[asyncio.Event] = []
        tasks: list[asyncio.Task[Any]] = []

        async def open_sse(started: asyncio.Event) -> int:
            scope = {
                "type": "http",
                "asgi": {"version": "3.0"},
                "http_version": "1.1",
                "method": "GET",
                "scheme": "http",
                "path": "/api/events",
                "query_string": b"",
                "headers": [(b"host", b"127.0.0.1:8766"), (b"cookie", cookie_b)],
                "client": ("127.0.0.1", 55000),
            }
            status_box = [0]

            async def receive():
                await disconnect_ev.wait()
                return {"type": "http.disconnect"}

            async def send(msg):
                if msg["type"] == "http.response.start":
                    status_box[0] = int(msg["status"])
                elif msg["type"] == "http.response.body" and msg.get("body"):
                    started.set()

            await app(scope, receive, send)
            return status_box[0]

        for _ in range(16):
            ev = asyncio.Event()
            started_events.append(ev)
            tasks.append(asyncio.create_task(open_sse(ev)))
        await asyncio.wait_for(asyncio.gather(*(e.wait() for e in started_events)), timeout=5.0)
        assert state.active_sse_streams == 16

        # 17th UNAUTHENTICATED SSE request MUST return 401 (auth before cap check).
        st_17_unauth, _, _ = await _call_asgi(app, "GET", "/api/events")
        assert st_17_unauth == 401

        # 17th AUTHENTICATED SSE request returns 429.
        st_17_auth, _, _ = await _call_asgi(
            app,
            "GET",
            "/api/events",
            headers=[(b"host", b"127.0.0.1:8766"), (b"cookie", cookie_b)],
        )
        assert st_17_auth == 429

        # Fill remaining active request slots up to 32, then 33rd request returns 429.
        acquired_extra = 0
        while state.try_acquire_request():
            acquired_extra += 1
        assert state.active_requests == 32
        st_33, _, _ = await _call_asgi(
            app,
            "GET",
            "/api/snapshot",
            headers=[(b"host", b"127.0.0.1:8766"), (b"cookie", cookie_b)],
        )
        assert st_33 == 429
        for _ in range(acquired_extra):
            state.release_request()

        # Disconnect all 16 SSE streams and confirm slots release cleanly.
        disconnect_ev.set()
        statuses = await asyncio.wait_for(asyncio.gather(*tasks), timeout=5.0)
        assert statuses == [200] * 16
        assert state.active_sse_streams == 0

    asyncio.run(scenario())


def test_stale_stream_event_and_zero_db_mutations_and_bearer_canary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AGENT_BUS_TEST_CANARY_TOKEN", BEARER_CANARY)
    db = _make_bus_db(tmp_path / "bus.db")

    # Record initial DB state to prove zero mutations.
    conn0 = sqlite3.connect(str(db))
    before_rows = conn0.execute("SELECT id, subject, body, acked, done FROM messages").fetchall()
    conn0.close()

    async def scenario() -> None:
        # Stale DB (deleted/missing path) emits event: stale on SSE and stale: true in snapshot.
        missing = tmp_path / "gone.db"
        stale_state = console.ConsoleState(db_path=missing, bound="127.0.0.1:8766", sse_interval_s=0.05)
        stale_app = console.ConsoleApp(stale_state)
        _, cookie_pair = await _bootstrap_session(stale_app)
        hdrs = [(b"host", b"127.0.0.1:8766"), (b"cookie", cookie_pair.encode("ascii"))]

        st, _, raw = await _call_asgi(stale_app, "GET", "/api/snapshot", headers=hdrs)
        assert st == 200
        snap = json.loads(raw)
        assert snap["stale"] is True
        assert snap["stale_reason"] == "bus_database_unavailable"
        assert BEARER_CANARY not in raw.decode("utf-8")

        # Collect first SSE frame and disconnect.
        disconnect = asyncio.Event()
        frames: list[bytes] = []

        async def receive():
            await disconnect.wait()
            return {"type": "http.disconnect"}

        async def send(msg):
            if msg["type"] == "http.response.body" and msg.get("body"):
                frames.append(msg["body"])
                disconnect.set()

        await stale_app(
            {
                "type": "http",
                "asgi": {"version": "3.0"},
                "http_version": "1.1",
                "method": "GET",
                "scheme": "http",
                "path": "/api/events",
                "query_string": b"",
                "headers": hdrs,
                "client": ("127.0.0.1", 55001),
            },
            receive,
            send,
        )
        sse_text = b"".join(frames).decode("utf-8")
        assert "event: stale\n" in sse_text
        assert BEARER_CANARY not in sse_text

    asyncio.run(scenario())

    # End-to-end live loopback server check over real TCP socket.
    sock = listener.open_listener("127.0.0.1", 0, backlog=16)
    bound = listener.bound_authority(sock)
    port = sock.getsockname()[1]
    live_state = console.ConsoleState(db_path=db, bound=bound, sse_interval_s=0.1)
    live_app = console.ConsoleApp(live_state)
    config = uvicorn.Config(
        live_app, host="127.0.0.1", port=port, log_level="critical", access_log=False
    )
    server = uvicorn.Server(config)
    server.install_signal_handlers = lambda: None

    def _run():
        loop = asyncio.SelectorEventLoop()
        asyncio.set_event_loop(loop)
        try:
            loop.run_until_complete(server.serve(sockets=[sock]))
        finally:
            loop.close()

    thread = threading.Thread(target=_run, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 5.0
        while not server.started and time.monotonic() < deadline:
            time.sleep(0.02)
        assert server.started
        code = live_state.mint_initial_code()
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5.0)
        try:
            conn.request("GET", f"/auth/redeem?code={code}", headers={"Host": bound})
            r1 = conn.getresponse()
            r1.read()
            assert r1.status == 303
            cookie_hdr = r1.getheader("Set-Cookie") or ""
            cookie_pair = cookie_hdr.split(";", 1)[0]

            conn.request("GET", "/api/snapshot", headers={"Host": bound, "Cookie": cookie_pair})
            r2 = conn.getresponse()
            snap_raw = r2.read().decode("utf-8")
            assert r2.status == 200
            assert BODY_CANARY not in snap_raw
            assert RESULT_CANARY not in snap_raw
            assert BEARER_CANARY not in snap_raw
            snap_doc = json.loads(snap_raw)
            assert snap_doc["stale"] is False
            assert snap_doc["recent"][0]["subject"] == "Header Subject Only"
        finally:
            conn.close()
    finally:
        server.should_exit = True
        live_state.shutdown_event.set()
        thread.join(timeout=5.0)
        sock.close()

    conn1 = sqlite3.connect(str(db))
    after_rows = conn1.execute("SELECT id, subject, body, acked, done FROM messages").fetchall()
    conn1.close()
    assert after_rows == before_rows


def test_web_console_nonce_cache_fifo_eviction_preserves_recent_nonces(tmp_path: Path) -> None:
    db = _make_bus_db(tmp_path / "bus.db")
    state = console.ConsoleState(db_path=db, bound="127.0.0.1:8766")
    # Fill nonce cache up to cap; then add one more and verify the newest prior nonce is still rejected.
    recent_nonce = secrets.token_bytes(32)
    recent_tag = console.compute_launcher_tag(
        state.launcher_secret, state.instance_id, state.bound, recent_nonce
    )
    for idx in range(console.MAX_SEEN_NONCES - 1):
        state._seen_nonces[f"{idx:064x}"] = None
    assert state.verify_and_mint_code(recent_nonce.hex(), recent_tag) is not None
    # One more nonce evicts only the oldest single entry, NOT recent_nonce.
    extra_nonce = secrets.token_bytes(32)
    extra_tag = console.compute_launcher_tag(
        state.launcher_secret, state.instance_id, state.bound, extra_nonce
    )
    assert state.verify_and_mint_code(extra_nonce.hex(), extra_tag) is not None
    assert state.verify_and_mint_code(recent_nonce.hex(), recent_tag) is None
    assert len(state._seen_nonces) == console.MAX_SEEN_NONCES


def test_web_console_win32_uses_py311_compatible_asyncio_runner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import io as stdlib_io
    import sys as stdlib_sys

    db = _make_bus_db(tmp_path / "bus.db")
    monkeypatch.setattr(console, "_verify_managed_bus_listener", lambda *_a: (db, "a" * 32))
    sock = listener.open_listener("127.0.0.1", 0)
    monkeypatch.setattr(stdlib_sys, "platform", "win32")

    runner_calls: list[object] = []

    class _FakeRunner:
        def __init__(self, *, loop_factory=None) -> None:
            runner_calls.append(loop_factory)

        def __enter__(self):
            return self

        def __exit__(self, *_a):
            return False

        def run(self, coro) -> None:
            coro.close()

    def _forbid_asyncio_run(*_a, **_kw):
        raise AssertionError("asyncio.run(loop_factory=...) is Python 3.12+ only")

    monkeypatch.setattr(listener, "open_listener", lambda *_a, **_kw: sock)
    monkeypatch.setattr(asyncio, "Runner", _FakeRunner)
    monkeypatch.setattr(asyncio, "run", _forbid_asyncio_run)

    try:
        rc = console.run_web_console(
            tmp_path,
            {"host": "127.0.0.1", "port": 8766, "json": True},
            stdout=stdlib_io.StringIO(),
            stderr=stdlib_io.StringIO(),
        )
    finally:
        sock.close()
    assert rc == 0
    assert runner_calls == [asyncio.SelectorEventLoop]
