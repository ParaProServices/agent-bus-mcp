# SPDX-License-Identifier: Apache-2.0
"""``agent-bus-web`` — a read-only, loopback-only HTML view of bus presence and inboxes.

What it shows: per-agent presence age, last-read age, wake-poller liveness, unacked
counts, oldest-unread ages and the dark-reader / stale warnings that ``send_message``
would attach, plus recent message *headers*. It never shows message bodies or
``complete_message`` results, and it has no write endpoint (only ``GET``).

How it stays read-only and local:

- The database is opened with a ``file:...?mode=ro`` URI plus ``PRAGMA query_only``,
  after its header is checked to be SQLite's. On Windows a WAL database whose
  ``-wal``/``-shm`` sidecars are absent is refused, because a read-only SQLite connection
  would create them with the folder's inherited ACL — the window
  :meth:`AuthenticatedBusInstance._precreate_private_db_files` exists to close. On POSIX,
  SQLite creates them with the database file's own mode, so no refusal is needed.
- The bind host must resolve to loopback only (the server's own
  :func:`agent_bus_mcp.server._is_loopback_bind_host`); there is no override.
- Every request passes the server's undeclared-tunnel tripwire (loopback peer, one
  loopback ``Host``, no proxy forwarding header) and must carry the per-launch token in
  its path. Request paths are never logged, so the token never reaches stderr.
- Every bus-supplied string is neutralised (Unicode ``Cc``/``Cf`` shown as ``\\uXXXX``)
  and HTML-escaped; the page carries a strict Content-Security-Policy with no script.

Standard library only.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import html
import ipaddress
import os
import secrets
import socket
import sqlite3
import stat
import sys
import time
import unicodedata
from collections.abc import Iterable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from agent_bus_mcp.auth_server import (
    POLLER_LIVE_PHRASING_SECONDS,
    PROXY_FORWARDING_HEADERS,
    STALE_RECIPIENT_WARN_SECONDS,
    AuthenticatedBusInstance,
    _broadcast_inboxes_from_env,
    _is_loopback_host_header,
    _is_loopback_ip,
    _unread_warn_seconds_from_env,
)
from agent_bus_mcp.server import _is_loopback_bind_host, _resolve_db_path

__all__ = [
    "WebViewError",
    "build_http_server",
    "collect_snapshot",
    "main",
    "open_readonly",
    "render_page",
    "request_refusal",
    "validate_bind_host",
]

_DEFAULT_PORT = 8766
_DEFAULT_RECENT = 50
_MAX_RECENT = 500
_DEFAULT_REFRESH_SECONDS = 15
_SUBJECT_MAX_CHARS = 160
_NAME_MAX_CHARS = 80

_STYLE = (
    "body{font:13px/1.4 system-ui,sans-serif;margin:1.5em;color:#1a1a1a}"
    "table{border-collapse:collapse;margin:.5em 0 1.5em}"
    "th,td{border:1px solid #ccc;padding:3px 7px;text-align:left;vertical-align:top}"
    "th{background:#f2f2f2}td.n{text-align:right}tr.warn td{background:#fff3cd}"
    "code{font:12px ui-monospace,monospace}.muted{color:#666}"
)
_STYLE_HASH = base64.b64encode(hashlib.sha256(_STYLE.encode("utf-8")).digest()).decode("ascii")
CONTENT_SECURITY_POLICY = (
    f"default-src 'none'; style-src 'sha256-{_STYLE_HASH}'; base-uri 'none'; "
    "form-action 'none'; frame-ancestors 'none'"
)
_SECURITY_HEADERS: tuple[tuple[str, str], ...] = (
    ("Content-Security-Policy", CONTENT_SECURITY_POLICY),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("Cache-Control", "no-store"),
    ("X-Frame-Options", "DENY"),
    ("Cross-Origin-Resource-Policy", "same-origin"),
)


class WebViewError(Exception):
    """A refusal or failure whose message is safe to show the operator's terminal."""


# --------------------------------------------------------------------------- data access


def _refuse_unsafe_file(path: Path, *, required: bool) -> bool:
    """Return True if *path* exists as a regular file; refuse symlinks and non-regular files."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        if required:
            raise WebViewError(f"bus database does not exist: {path}") from None
        return False
    except OSError as exc:
        raise WebViewError(f"cannot stat {path} ({type(exc).__name__})") from None
    if stat.S_ISLNK(st.st_mode):
        raise WebViewError(f"refusing symlinked database file: {path}")
    if not stat.S_ISREG(st.st_mode):
        raise WebViewError(f"refusing non-regular database file: {path}")
    return True


def _is_wal_database(path: Path) -> bool:
    """SQLite header bytes 18/19 (file format write/read version) are 2 in WAL mode."""
    try:
        with open(path, "rb") as fh:
            header = fh.read(100)
    except OSError as exc:
        raise WebViewError(f"cannot read {path} ({type(exc).__name__})") from None
    if len(header) < 100 or not header.startswith(b"SQLite format 3\x00"):
        raise WebViewError(f"not a SQLite database: {path}")
    return header[18] == 2 or header[19] == 2


def open_readonly(db_path: Path | str) -> sqlite3.Connection:
    """Open the bus database read-only, refusing any open that would create a file."""
    path = Path(db_path)
    _refuse_unsafe_file(path, required=True)
    wal = Path(f"{path}-wal")
    shm = Path(f"{path}-shm")
    have_wal = _refuse_unsafe_file(wal, required=False)
    have_shm = _refuse_unsafe_file(shm, required=False)
    # Windows only. There a new -wal/-shm takes the parent directory's inherited ACL, which is
    # why the server holds a WAL anchor connection on Windows alone (auth_server.py, the
    # ``os.name == "nt"`` anchor) so its sidecars persist while it runs. On POSIX, SQLite
    # creates the sidecars with the database file's own mode, and SQLite deletes them on
    # every last close, so this refusal would fire whenever the server is idle.
    is_wal = _is_wal_database(path)  # every platform: also refuses a non-SQLite file
    if os.name == "nt" and is_wal and not (have_wal and have_shm):
        raise WebViewError(
            "the bus database is in WAL mode but its -wal/-shm files are absent, so a "
            "read-only open would create them with inherited permissions; start "
            "agent-bus-mcp (which creates them privately) and retry"
        )
    uri = path.resolve().as_uri() + "?mode=ro"
    try:
        conn = sqlite3.connect(uri, uri=True, timeout=5, isolation_level=None)
    except sqlite3.Error as exc:
        raise WebViewError(f"cannot open bus database read-only ({type(exc).__name__})") from None
    try:
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA query_only=ON")
        conn.execute("PRAGMA busy_timeout=5000")
    except sqlite3.Error as exc:
        conn.close()
        raise WebViewError(
            f"cannot configure read-only connection ({type(exc).__name__})"
        ) from None
    return conn


def _warning(
    *,
    agent: str,
    presence: sqlite3.Row | None,
    poller_seen: float | None,
    oldest_since_read: float | None,
    now: float,
    broadcast_inboxes: frozenset[str],
    unread_warn_seconds: int,
) -> str | None:
    """Same precedence as the server's ``send_message`` delivery_warning."""
    if presence is None:
        return "no presence row: never seen by the bus"
    age = now - float(presence["last_seen"])
    if age > STALE_RECIPIENT_WARN_SECONDS:
        return f"last seen {age / 3600.0:.1f}h ago: may be dead or renamed"
    if (
        unread_warn_seconds > 0
        and agent not in broadcast_inboxes
        and oldest_since_read is not None
        and (now - oldest_since_read) >= unread_warn_seconds
    ):
        unread_age = now - oldest_since_read
        poller_live = (
            poller_seen is not None and (now - poller_seen) <= POLLER_LIVE_PHRASING_SECONDS
        )
        if poller_live:
            return f"dark reader: live poller, unread mail {unread_age / 3600.0:.1f}h old"
        return f"unread mail {unread_age / 3600.0:.1f}h old, no live poller"
    return None


def collect_snapshot(
    conn: sqlite3.Connection,
    *,
    now: float | None = None,
    broadcast_inboxes: Iterable[str] | None = None,
    unread_warn_seconds: int | None = None,
    recent_limit: int = _DEFAULT_RECENT,
) -> dict[str, Any]:
    """Read presence, poller, inbox and recent-header state in one read transaction."""
    now = time.time() if now is None else float(now)
    bcast = (
        frozenset(broadcast_inboxes)
        if broadcast_inboxes is not None
        else _broadcast_inboxes_from_env()
    )
    warn_s = (
        _unread_warn_seconds_from_env() if unread_warn_seconds is None else int(unread_warn_seconds)
    )
    limit = max(1, min(int(recent_limit), _MAX_RECENT))
    conn.execute("BEGIN")
    try:
        presence = {
            str(r["agent"]): r
            for r in conn.execute(
                "SELECT agent,last_seen,last_read_ts,status,status_until FROM presence"
            ).fetchall()
        }
        pollers = {
            str(r["agent"]): float(r["last_seen"])
            for r in conn.execute("SELECT agent,last_seen FROM poller_presence").fetchall()
        }
        pending = {
            str(r["to_agent"]): int(r["n"])
            for r in conn.execute(
                "SELECT to_agent, COUNT(*) AS n FROM messages WHERE acked=0 GROUP BY to_agent"
            ).fetchall()
        }
        oldest = {
            str(r["to_agent"]): float(r["t"])
            for r in conn.execute(
                "SELECT to_agent, MIN(ts) AS t FROM messages "
                "WHERE acked=0 AND done=0 GROUP BY to_agent"
            ).fetchall()
            if r["t"] is not None
        }
        oldest_since_read = {
            str(r["to_agent"]): float(r["t"])
            for r in conn.execute(
                "SELECT m.to_agent AS to_agent, MIN(m.ts) AS t FROM messages m "
                "LEFT JOIN presence p ON p.agent = m.to_agent "
                "WHERE m.acked=0 AND m.done=0 AND m.ts > COALESCE(p.last_read_ts, 0) "
                "GROUP BY m.to_agent"
            ).fetchall()
            if r["t"] is not None
        }
        # Explicit header columns: never ``body`` and never ``result``.
        recent = [
            dict(r)
            for r in conn.execute(
                "SELECT id, ts, from_agent, to_agent, thread, subject, acked, done, "
                "client_class, LENGTH(body) AS body_chars "
                "FROM messages ORDER BY id DESC LIMIT ?",
                (limit,),
            ).fetchall()
        ]
    finally:
        conn.execute("ROLLBACK")

    def _age(ts: float | None) -> float | None:
        return None if ts is None else max(0.0, now - float(ts))

    agents = []
    for name in sorted(set(presence) | set(pollers) | set(pending)):
        prow = presence.get(name)
        status, _remaining = (
            AuthenticatedBusInstance._live_status(prow["status"], prow["status_until"], now)
            if prow is not None
            else (None, None)
        )
        poller_seen = pollers.get(name)
        agents.append(
            {
                "agent": name,
                "broadcast": name in bcast,
                "last_seen_age": _age(prow["last_seen"]) if prow is not None else None,
                "last_read_age": _age(prow["last_read_ts"]) if prow is not None else None,
                "poller_age": _age(poller_seen),
                "poller_live": poller_seen is not None
                and (now - poller_seen) <= POLLER_LIVE_PHRASING_SECONDS,
                "pending": pending.get(name, 0),
                "oldest_unacked_age": _age(oldest.get(name)),
                "oldest_unread_since_read_age": _age(oldest_since_read.get(name)),
                "status": status,
                "warning": _warning(
                    agent=name,
                    presence=prow,
                    poller_seen=poller_seen,
                    oldest_since_read=oldest_since_read.get(name),
                    now=now,
                    broadcast_inboxes=bcast,
                    unread_warn_seconds=warn_s,
                ),
            }
        )
    agents.sort(key=lambda a: (a["warning"] is None, a["agent"]))
    return {
        "now": now,
        "unread_warn_seconds": warn_s,
        "agents": agents,
        "recent": recent,
    }


# --------------------------------------------------------------------------- rendering


def _neutralise(value: Any, limit: int) -> str:
    """Truncate, show control/format characters as ``\\uXXXX``, then HTML-escape."""
    text = "" if value is None else str(value)
    truncated = len(text) > limit
    if truncated:
        text = text[:limit]
    out = []
    for ch in text:
        if unicodedata.category(ch) in ("Cc", "Cf"):
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    shown = "".join(out) + ("…" if truncated else "")
    return html.escape(shown, quote=True)


def _fmt_age(seconds: float | None) -> str:
    if seconds is None:
        return "never"
    if seconds < 120:
        return f"{seconds:.0f}s"
    if seconds < 7200:
        return f"{seconds / 60.0:.1f}m"
    if seconds < 172_800:
        return f"{seconds / 3600.0:.1f}h"
    return f"{seconds / 86_400.0:.1f}d"


def _fmt_ts(ts: Any) -> str:
    try:
        return time.strftime("%Y-%m-%d %H:%M:%SZ", time.gmtime(float(ts)))
    except (TypeError, ValueError, OverflowError, OSError):
        return "?"


def render_page(
    snapshot: dict[str, Any], *, refresh_seconds: int = _DEFAULT_REFRESH_SECONDS
) -> str:
    """Render the snapshot as a script-free HTML page. Every bus string is escaped."""
    esc = _neutralise
    rows = []
    for a in snapshot["agents"]:
        cls = ' class="warn"' if a["warning"] else ""
        poller = _fmt_age(a["poller_age"]) + (" (live)" if a["poller_live"] else "")
        rows.append(
            f"<tr{cls}><td><code>{esc(a['agent'], _NAME_MAX_CHARS)}</code>"
            f"{' <span class=muted>broadcast</span>' if a['broadcast'] else ''}</td>"
            f"<td class=n>{_fmt_age(a['last_seen_age'])}</td>"
            f"<td class=n>{_fmt_age(a['last_read_age'])}</td>"
            f"<td class=n>{html.escape(poller)}</td>"
            f"<td class=n>{int(a['pending'])}</td>"
            f"<td class=n>{_fmt_age(a['oldest_unacked_age']) if a['oldest_unacked_age'] is not None else '-'}</td>"
            f"<td class=n>{_fmt_age(a['oldest_unread_since_read_age']) if a['oldest_unread_since_read_age'] is not None else '-'}</td>"
            f"<td>{esc(a['status'], 40) if a['status'] else ''}</td>"
            f"<td>{esc(a['warning'], 200) if a['warning'] else ''}</td></tr>"
        )
    msgs = []
    for m in snapshot["recent"]:
        flags = ("acked " if m["acked"] else "") + ("done" if m["done"] else "")
        msgs.append(
            f"<tr><td class=n>{int(m['id'])}</td><td>{_fmt_ts(m['ts'])}</td>"
            f"<td><code>{esc(m['from_agent'], _NAME_MAX_CHARS)}</code></td>"
            f"<td><code>{esc(m['to_agent'], _NAME_MAX_CHARS)}</code></td>"
            f"<td>{esc(m['thread'], _NAME_MAX_CHARS)}</td>"
            f"<td>{esc(m['subject'], _SUBJECT_MAX_CHARS)}</td>"
            f"<td>{html.escape(flags.strip()) or 'unacked'}</td>"
            f"<td>{esc(m['client_class'], 20)}</td>"
            f"<td class=n>{int(m['body_chars'] or 0)}</td></tr>"
        )
    warn_s = int(snapshot["unread_warn_seconds"])
    return (
        "<!DOCTYPE html><html lang=en><head><meta charset=utf-8>"
        f'<meta http-equiv="refresh" content="{int(refresh_seconds)}">'
        "<meta name=referrer content=no-referrer>"
        "<title>agent-bus: presence and inboxes</title>"
        f"<style>{_STYLE}</style></head><body>"
        "<h1>agent-bus</h1>"
        f"<p class=muted>Read-only view at {_fmt_ts(snapshot['now'])}. "
        "Message bodies are never shown. Dark-reader threshold "
        f"{warn_s}s (AGENT_BUS_UNREAD_WARN_SECONDS; 0 = off); poller live if it ticked "
        f"within {POLLER_LIVE_PHRASING_SECONDS}s.</p>"
        "<h2>Agents</h2><table><thead><tr><th>agent</th><th>last seen</th>"
        "<th>last read</th><th>poller</th><th>unacked</th><th>oldest unacked</th>"
        "<th>oldest unread since last read</th><th>hold</th><th>warning</th>"
        "</tr></thead><tbody>" + "".join(rows) + "</tbody></table>"
        f"<h2>Recent message headers (latest {len(snapshot['recent'])})</h2>"
        "<table><thead><tr><th>id</th><th>sent (UTC)</th><th>from</th><th>to</th>"
        "<th>thread</th><th>subject</th><th>state</th><th>client</th><th>body chars</th>"
        "</tr></thead><tbody>" + "".join(msgs) + "</tbody></table></body></html>"
    )


# --------------------------------------------------------------------------- exposure


def validate_bind_host(host: str) -> str:
    """Return *host* if every address it resolves to is loopback; otherwise refuse."""
    cleaned = (host or "").strip()
    if not cleaned or not _is_loopback_bind_host(cleaned):
        raise WebViewError(
            f"refusing to bind {host!r}: agent-bus-web binds loopback addresses only"
        )
    return cleaned


def request_refusal(
    peer_ip: str | None, host_values: list[str], header_names: Iterable[str]
) -> int | None:
    """The server's undeclared-tunnel tripwire, applied to every request unconditionally."""
    if not peer_ip or not _is_loopback_ip(peer_ip):
        return 403
    if len(host_values) != 1 or not _is_loopback_host_header(host_values[0]):
        return 421
    if any(name.lower() in PROXY_FORWARDING_HEADERS for name in header_names):
        return 403
    return None


def _address_family(host: str) -> socket.AddressFamily:
    try:
        return socket.AF_INET6 if ipaddress.ip_address(host).version == 6 else socket.AF_INET
    except ValueError:
        return socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)[0][0]


class _Handler(BaseHTTPRequestHandler):
    server_version = "agent-bus-web"
    sys_version = ""
    timeout = 5.0

    def _send(
        self, status: int, body: str, content_type: str = "text/plain; charset=utf-8"
    ) -> None:
        data = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        for name, value in _SECURITY_HEADERS:
            self.send_header(name, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(data)

    def _send_unavailable(self, refresh_seconds: int) -> None:
        # Fixed text only: the reason goes to the terminal, never to the page.
        self._send(
            503,
            "<!DOCTYPE html><html><head><meta charset=utf-8>"
            f'<meta http-equiv="refresh" content="{int(refresh_seconds)}">'
            "<title>agent-bus-web</title></head><body>"
            "<p>bus database unavailable; see the agent-bus-web terminal</p>"
            "</body></html>\n",
            "text/html; charset=utf-8",
        )

    def send_error(self, code: int, message: str | None = None, explain: str | None = None) -> None:
        self.close_connection = True
        self._send(code, f"{code}\n")

    def do_GET(self) -> None:  # http.server dispatch name
        srv: _WebServer = self.server  # type: ignore[assignment]
        peer = self.client_address[0] if self.client_address else None
        refusal = request_refusal(
            peer, self.headers.get_all("Host") or [], list(self.headers.keys())
        )
        if refusal is not None:
            self._send(refusal, "forbidden\n" if refusal == 403 else "misdirected request\n")
            return
        path = urlsplit(self.path).path
        if not hmac.compare_digest(path.encode("utf-8", "replace"), srv.page_path):
            self._send(404, "not found\n")
            return
        try:
            conn = open_readonly(srv.db_path)
            try:
                snap = collect_snapshot(
                    conn,
                    broadcast_inboxes=srv.broadcast_inboxes,
                    unread_warn_seconds=srv.unread_warn_seconds,
                    recent_limit=srv.recent_limit,
                )
            finally:
                conn.close()
        except WebViewError as exc:
            sys.stderr.write(f"agent-bus-web: {exc}\n")
            self._send_unavailable(srv.refresh_seconds)
            return
        except sqlite3.Error as exc:
            sys.stderr.write(f"agent-bus-web: database read failed ({type(exc).__name__})\n")
            self._send_unavailable(srv.refresh_seconds)
            return
        self._send(
            200,
            render_page(snap, refresh_seconds=srv.refresh_seconds),
            "text/html; charset=utf-8",
        )

    # The request line carries the token, so nothing derived from it is ever logged.
    def log_request(self, code: Any = "-", size: Any = "-") -> None:
        sys.stderr.write(f"agent-bus-web: {self.command} -> {code}\n")

    def log_error(self, format: str, *args: Any) -> None:  # base signature
        sys.stderr.write("agent-bus-web: request error\n")

    def log_message(self, format: str, *args: Any) -> None:  # base signature
        return


class _WebServer(ThreadingHTTPServer):
    allow_reuse_address = sys.platform != "win32"
    daemon_threads = True

    def server_bind(self) -> None:
        if sys.platform == "win32":
            self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        super().server_bind()
    db_path: Path
    page_path: bytes
    recent_limit: int
    refresh_seconds: int
    broadcast_inboxes: frozenset[str] | None
    unread_warn_seconds: int | None


def build_http_server(
    *,
    host: str,
    port: int,
    db_path: Path | str,
    token: str,
    recent_limit: int = _DEFAULT_RECENT,
    refresh_seconds: int = _DEFAULT_REFRESH_SECONDS,
    broadcast_inboxes: Iterable[str] | None = None,
    unread_warn_seconds: int | None = None,
) -> _WebServer:
    """Bind (loopback only) and return the HTTP server; the caller runs ``serve_forever``."""
    bind = validate_bind_host(host)
    if not token or len(token) < 16:
        raise WebViewError("the access token must be at least 16 characters")
    server_cls = type("_BoundWebServer", (_WebServer,), {"address_family": _address_family(bind)})
    httpd: _WebServer = server_cls((bind, int(port)), _Handler)
    httpd.db_path = Path(db_path)
    httpd.page_path = f"/{token}/".encode()
    httpd.recent_limit = max(1, min(int(recent_limit), _MAX_RECENT))
    httpd.refresh_seconds = max(5, int(refresh_seconds))
    httpd.broadcast_inboxes = (
        frozenset(broadcast_inboxes) if broadcast_inboxes is not None else None
    )
    httpd.unread_warn_seconds = unread_warn_seconds
    return httpd


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="agent-bus-web",
        description=(
            "Serve a read-only, loopback-only HTML view of agent-bus presence, dark "
            "readers and recent message headers (never bodies)."
        ),
    )
    parser.add_argument(
        "--db",
        type=Path,
        default=None,
        help="SQLite mailbox path (default: AGENT_BUS_DB or ~/.agent-bus/bus.db)",
    )
    parser.add_argument(
        "--host",
        default="127.0.0.1",
        help="Loopback bind host (default 127.0.0.1; non-loopback is refused)",
    )
    parser.add_argument(
        "--port", type=int, default=_DEFAULT_PORT, help=f"Bind port (default {_DEFAULT_PORT})"
    )
    parser.add_argument(
        "--recent",
        type=int,
        default=_DEFAULT_RECENT,
        help=f"Recent headers to show (1..{_MAX_RECENT}, default {_DEFAULT_RECENT})",
    )
    parser.add_argument(
        "--refresh",
        type=int,
        default=_DEFAULT_REFRESH_SECONDS,
        help="Page auto-refresh seconds (min 5)",
    )
    return parser.parse_args(argv)


def advertised_url(httpd: Any, token: str) -> str:
    """The URL to print: the numeric address the socket is bound to, never the name typed.

    A name can resolve somewhere else by the time the browser opens the URL, and would
    carry the token there; a local alias would also fail the request's Host check (421).
    """
    bound = str(httpd.server_address[0])
    shown = f"[{bound}]" if ":" in bound else bound
    return f"http://{shown}:{httpd.server_address[1]}/{token}/"


def main(argv: list[str] | None = None) -> None:
    """Run the web view until interrupted."""
    args = _parse_args(argv)
    try:
        host = validate_bind_host(args.host)
        if not 1 <= int(args.port) <= 65535:
            raise WebViewError(f"port must be 1..65535, got {args.port}")
        db_path = _resolve_db_path(args.db)
        open_readonly(db_path).close()
        token = secrets.token_urlsafe(32)
        httpd = build_http_server(
            host=host,
            port=args.port,
            db_path=db_path,
            token=token,
            recent_limit=args.recent,
            refresh_seconds=args.refresh,
        )
    except (WebViewError, ValueError, OSError) as exc:
        raise SystemExit(f"agent-bus-web: {exc}") from exc
    sys.stderr.write(
        f"agent-bus-web: read-only view at {advertised_url(httpd, token)}\n"
        "agent-bus-web: the URL carries a per-launch access token; do not share it. Ctrl+C stops.\n"
    )
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()


def run_console(
    root: Path,
    opts: dict[str, Any],
    *,
    stdout: Any = None,
    stderr: Any = None,
) -> int:
    """Run the FR-10 managed read-only loopback console (launcher proof + cookie + SSE)."""
    from . import _web_console

    return _web_console.run_web_console(root, opts, stdout=stdout, stderr=stderr)


if __name__ == "__main__":
    main()
