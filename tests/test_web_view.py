# SPDX-License-Identifier: Apache-2.0
"""Tests for the read-only, loopback-only web view (``agent-bus-web``)."""

from __future__ import annotations

import http.client
import os
import sqlite3
import stat
import threading
import time
from pathlib import Path

import pytest

from agent_bus_mcp import web_view
from agent_bus_mcp.auth_server import AuthenticatedBusInstance

BODY_CANARY = "BODY-CANARY-7f3a9c"
RESULT_CANARY = "RESULT-CANARY-51be02"


@pytest.fixture
def bus(tmp_path):
    """A real bus DB built by the server itself, left open (on Windows its WAL anchor keeps the
    sidecars; on POSIX SQLite removes them on each last close and recreates them on open)."""
    inst = AuthenticatedBusInstance(
        db_path=tmp_path / "bus.db", mode="off", log_dir=tmp_path / "logs"
    )
    yield inst
    inst.close()


def _render(db_path: Path, **kwargs) -> str:
    conn = web_view.open_readonly(db_path)
    try:
        snap = web_view.collect_snapshot(conn, **kwargs)
    finally:
        conn.close()
    return web_view.render_page(snap)


def test_script_subject_and_agent_names_are_escaped(bus):
    bus.tools["send_message"](
        from_agent="agent-a",
        to_agent="agent-b",
        subject="<script>alert(1)</script>",
        body="hello",
        thread='t"><img src=x onerror=alert(2)>',
    )
    page = _render(bus.db_path)
    assert "<script>alert(1)</script>" not in page
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in page
    assert "<img src=x" not in page
    assert "&lt;img src=x onerror=alert(2)&gt;" in page
    assert "<script" not in page.lower()


def test_bidi_and_control_characters_are_neutralised(bus):
    bus.tools["send_message"](
        from_agent="agent-a", to_agent="agent-b", subject="ok‮txt.exe\x07", body="x"
    )
    page = _render(bus.db_path)
    assert "‮" not in page
    assert "\x07" not in page
    assert "\\u202e" in page


def test_no_body_or_result_text_in_output(bus):
    # notify_on_complete makes the server write a completion notice whose body carries the
    # result (auth_server.py complete_message), so the result canary is in a body column too.
    sent = bus.tools["send_message"](
        from_agent="agent-a",
        to_agent="agent-b",
        subject="subj",
        body=BODY_CANARY,
        notify_on_complete=True,
    )
    bus.tools["complete_message"](
        message_id=sent["message_id"], agent="agent-b", result=RESULT_CANARY
    )
    bus.tools["send_message"](
        from_agent="agent-a", to_agent="agent-b", subject="subj2", body=BODY_CANARY * 3
    )
    page = _render(bus.db_path)
    assert "subj2" in page
    assert "completion-notice #" in page  # the notice row is rendered, by header only
    assert BODY_CANARY not in page
    assert RESULT_CANARY not in page


def test_readonly_connection_cannot_write(bus):
    bus.tools["ping"](agent="agent-a")
    conn = web_view.open_readonly(bus.db_path)
    try:
        with pytest.raises(sqlite3.OperationalError):
            conn.execute("INSERT INTO presence(agent,last_seen) VALUES('intruder', 1)")
        with pytest.raises(sqlite3.OperationalError):
            conn.execute("UPDATE presence SET last_seen=0")
        with pytest.raises(sqlite3.OperationalError):
            conn.execute("CREATE TABLE x(y)")
    finally:
        conn.close()
    with sqlite3.connect(bus.db_path) as rw:
        assert rw.execute("SELECT COUNT(*) FROM presence WHERE agent='intruder'").fetchone() == (0,)


def test_readonly_holds_even_with_query_only_switched_off(bus):
    """mode=ro is a layer of its own, not only PRAGMA query_only."""
    bus.tools["ping"](agent="agent-a")
    conn = web_view.open_readonly(bus.db_path)
    try:
        conn.execute("PRAGMA query_only=OFF")
        with pytest.raises(sqlite3.OperationalError, match="readonly"):
            conn.execute("INSERT INTO presence(agent,last_seen) VALUES('intruder', 1)")
    finally:
        conn.close()


def test_snapshot_never_reads_body_or_result_columns(bus):
    sent = bus.tools["send_message"](
        from_agent="agent-a", to_agent="agent-b", subject="subj", body=BODY_CANARY
    )
    bus.tools["complete_message"](
        message_id=sent["message_id"], agent="agent-b", result=RESULT_CANARY
    )
    conn = web_view.open_readonly(bus.db_path)
    try:
        snap = web_view.collect_snapshot(conn)
    finally:
        conn.close()
    assert snap["recent"]
    for row in snap["recent"]:
        assert {"body", "result"}.isdisjoint(row)
        assert BODY_CANARY not in repr(row)
        assert RESULT_CANARY not in repr(row)


def test_missing_database_is_refused_and_not_created(tmp_path):
    missing = tmp_path / "nope.db"
    with pytest.raises(web_view.WebViewError):
        web_view.open_readonly(missing)
    assert not missing.exists()


@pytest.mark.skipif(os.name != "nt", reason="the sidecar refusal is Windows-only")
def test_wal_database_without_sidecars_is_refused_without_creating_them(tmp_path):
    inst = AuthenticatedBusInstance(
        db_path=tmp_path / "bus.db", mode="off", log_dir=tmp_path / "logs"
    )
    inst.tools["ping"](agent="agent-a")
    inst.close()
    wal = tmp_path / "bus.db-wal"
    shm = tmp_path / "bus.db-shm"
    if wal.exists() or shm.exists():
        pytest.skip("this platform kept the WAL sidecars after the last close")
    with pytest.raises(web_view.WebViewError, match="agent-bus-mcp"):
        web_view.open_readonly(tmp_path / "bus.db")
    assert not wal.exists()
    assert not shm.exists()


@pytest.mark.skipif(os.name == "nt", reason="POSIX sidecar creation mode")
def test_posix_idle_wal_database_opens_and_sidecars_take_the_database_mode(tmp_path):
    inst = AuthenticatedBusInstance(
        db_path=tmp_path / "bus.db", mode="off", log_dir=tmp_path / "logs"
    )
    inst.tools["ping"](agent="agent-a")
    inst.close()
    db = tmp_path / "bus.db"
    os.chmod(db, 0o600)
    assert not (tmp_path / "bus.db-wal").exists()  # idle: SQLite removed them on last close
    conn = web_view.open_readonly(db)
    try:
        assert conn.execute("SELECT count(*) FROM sqlite_master").fetchone()[0] > 0
        with pytest.raises(sqlite3.OperationalError):
            conn.execute("CREATE TABLE web_view_write_probe(x)")
        # Checked while the read-only connection is open, so the files must exist here.
        for name in ("bus.db-wal", "bus.db-shm"):
            side = tmp_path / name
            assert side.exists(), name
            assert stat.S_IMODE(side.stat().st_mode) == 0o600, name
    finally:
        conn.close()


def test_non_sqlite_file_is_refused_on_every_platform(tmp_path):
    junk = tmp_path / "bus.db"
    junk.write_bytes(b"this is not a database" * 10)
    with pytest.raises(web_view.WebViewError, match="not a SQLite database"):
        web_view.open_readonly(junk)


def test_unavailable_page_is_503_html_that_refreshes_and_hides_the_reason(tmp_path):
    junk = tmp_path / "bus.db"
    junk.write_bytes(b"this is not a database" * 10)
    srv = _Served(junk)
    try:
        status, headers, body = srv.request("GET", f"/{srv.token}/")
    finally:
        srv.close()
    assert status == 503
    assert headers["Content-Type"].startswith("text/html")
    assert '<meta http-equiv="refresh"' in body
    assert "not a SQLite database" not in body
    assert str(junk) not in body


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "8.8.8.8", "example.invalid", ""])
def test_refuses_non_loopback_bind_host(host):
    with pytest.raises(web_view.WebViewError):
        web_view.validate_bind_host(host)


@pytest.mark.parametrize("host", ["127.0.0.1", "::1", "127.0.0.2"])
def test_accepts_loopback_bind_host(host):
    assert web_view.validate_bind_host(host) == host


def test_advertised_url_uses_the_bound_numeric_address_not_the_name(bus):
    httpd = web_view.build_http_server(
        host="localhost", port=0, db_path=bus.db_path, token="tok-0123456789abcdef"
    )
    try:
        url = web_view.advertised_url(httpd, "tok-0123456789abcdef")
    finally:
        httpd.server_close()
    assert "localhost" not in url
    bound = str(httpd.server_address[0])
    assert bound in ("127.0.0.1", "::1"), bound
    shown = f"[{bound}]" if ":" in bound else bound
    assert url == f"http://{shown}:{httpd.server_address[1]}/tok-0123456789abcdef/"
    # The advertised host passes the request Host check.
    assert web_view.request_refusal("127.0.0.1", [f"{shown}:1"], []) is None


def test_main_refuses_non_loopback_host_before_touching_db(tmp_path):
    with pytest.raises(SystemExit):
        web_view.main(["--host", "0.0.0.0", "--db", str(tmp_path / "absent.db")])
    assert not (tmp_path / "absent.db").exists()


@pytest.mark.parametrize(
    ("peer", "hosts", "names", "expected"),
    [
        ("127.0.0.1", ["127.0.0.1:9"], [], None),
        ("::1", ["localhost:9"], [], None),
        ("10.0.0.5", ["127.0.0.1:9"], [], 403),
        (None, ["127.0.0.1:9"], [], 403),
        ("127.0.0.1", [], [], 421),
        ("127.0.0.1", ["127.0.0.1:9", "127.0.0.1:9"], [], 421),
        ("127.0.0.1", ["evil.example:9"], [], 421),
        ("127.0.0.1", ["127.0.0.1:9"], ["x-forwarded-for"], 403),
        ("127.0.0.1", ["127.0.0.1:9"], ["Forwarded"], 403),
    ],
)
def test_request_tripwire(peer, hosts, names, expected):
    assert web_view.request_refusal(peer, hosts, names) == expected


def test_dark_reader_classification(bus):
    bus.tools["send_message"](from_agent="agent-a", to_agent="agent-b", subject="s", body="b")
    bus.tools["send_message"](from_agent="agent-a", to_agent="agent-c", subject="s", body="b")
    bus.tools["send_message"](from_agent="agent-a", to_agent="fleet-primary", subject="s", body="b")
    now = time.time()
    with sqlite3.connect(bus.db_path) as rw:
        rw.execute("UPDATE messages SET ts=?", (now - 7200,))
        for agent in ("agent-b", "agent-c", "fleet-primary"):
            rw.execute(
                "INSERT OR REPLACE INTO presence(agent,last_seen) VALUES(?,?)", (agent, now - 60)
            )
        rw.execute("INSERT INTO poller_presence(agent,last_seen) VALUES('agent-b',?)", (now - 30,))
    conn = web_view.open_readonly(bus.db_path)
    try:
        snap = web_view.collect_snapshot(
            conn, now=now, broadcast_inboxes=frozenset({"fleet-primary"}), unread_warn_seconds=3600
        )
    finally:
        conn.close()
    rows = {r["agent"]: r for r in snap["agents"]}
    assert rows["agent-b"]["warning"] == "dark reader: live poller, unread mail 2.0h old"
    assert rows["agent-c"]["warning"] == "unread mail 2.0h old, no live poller"
    assert rows["fleet-primary"]["warning"] is None
    assert rows["agent-b"]["pending"] == 1


class _Served:
    def __init__(self, db_path: Path) -> None:
        self.token = "t0k3n-for-tests-only"
        self.httpd = web_view.build_http_server(
            host="127.0.0.1", port=0, db_path=db_path, token=self.token
        )
        self.port = self.httpd.server_address[1]
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

    def request(self, method: str, path: str, headers: dict[str, str] | None = None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request(method, path, headers=headers or {})
            resp = conn.getresponse()
            return resp.status, dict(resp.getheaders()), resp.read().decode("utf-8", "replace")
        finally:
            conn.close()

    def close(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
        self.thread.join(timeout=10)


@pytest.fixture
def served(bus):
    bus.tools["send_message"](
        from_agent="agent-a", to_agent="agent-b", subject="<script>x</script>", body=BODY_CANARY
    )
    srv = _Served(bus.db_path)
    yield srv
    srv.close()


def test_http_page_requires_token_and_sets_strict_headers(served, capsys):
    status, _, body = served.request("GET", "/")
    assert status == 404
    status, _, _ = served.request("GET", "/wrong-token/")
    assert status == 404
    status, headers, body = served.request("GET", f"/{served.token}/")
    assert status == 200
    csp = headers["Content-Security-Policy"]
    assert "default-src 'none'" in csp
    assert "unsafe-inline" not in csp
    assert "script-src" not in csp or "'none'" in csp
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["Referrer-Policy"] == "no-referrer"
    assert headers["Cache-Control"] == "no-store"
    assert "&lt;script&gt;x&lt;/script&gt;" in body
    assert BODY_CANARY not in body
    captured = capsys.readouterr()
    assert served.token not in captured.err
    assert served.token not in captured.out


def test_http_refuses_writes_and_tunnel_headers(served):
    for method in ("POST", "PUT", "DELETE", "PATCH"):
        status, _, _ = served.request(method, f"/{served.token}/")
        assert status in (405, 501), method
    status, _, _ = served.request(
        "GET", f"/{served.token}/", headers={"X-Forwarded-For": "1.2.3.4"}
    )
    assert status == 403
    status, _, _ = served.request("GET", f"/{served.token}/", headers={"Host": "evil.example"})
    assert status == 421
