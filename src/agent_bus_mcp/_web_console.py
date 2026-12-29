# SPDX-License-Identifier: Apache-2.0
"""Read-only loopback web console with launcher proof, single-use cookie auth, and bounded SSE."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import html
import json
import os
import re
import secrets
import sqlite3
import sys
import threading
import time
import unicodedata
from collections.abc import Callable, Iterable
from contextlib import suppress
from http.cookies import SimpleCookie
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs

import uvicorn

from . import _listener as listener
from . import _managed_http as managed_http
from . import _paths as paths
from . import _private_io as private_io
from . import web_view
from ._errors import Exit, ManagedError

__all__ = [
    "CONSOLE_CSP",
    "MAX_ACTIVE_REQUESTS",
    "MAX_SSE_STREAMS",
    "SESSION_COOKIE_NAME",
    "ConsoleApp",
    "ConsoleState",
    "compute_launcher_tag",
    "run_web_console",
    "validate_console_host",
    "validate_request_headers",
]

MAX_ACTIVE_REQUESTS = 32
BODY_READ_TIMEOUT_S = 5.0
MAX_SSE_STREAMS = 16
MAX_BODY_BYTES = 1024
REDEMPTION_TTL_S = 120.0
SESSION_TTL_S = 3600.0
MAX_SESSIONS = 256
MAX_PENDING_CODES = 128
MAX_SEEN_NONCES = 512
SESSION_COOKIE_NAME = "ab_console_session"
_LAUNCHER_LABEL = b"agent-bus/web-launcher-proof/v1"
_LOOPBACK_LITERALS = frozenset({"127.0.0.1", "::1"})
_HEX64_RE = re.compile(r"[0-9a-f]{64}")
_B64U32_RE = re.compile(r"[A-Za-z0-9_-]{43}")
_FORWARDING_HEADERS = frozenset(
    {
        "forwarded",
        "via",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
        "x-real-ip",
    }
)
CONSOLE_CSP = (
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
    "img-src 'none'; font-src 'none'; object-src 'none'; base-uri 'none'; "
    "form-action 'none'; frame-ancestors 'none'"
)
_BASE_SECURITY_HEADERS: tuple[tuple[bytes, bytes], ...] = (
    (b"content-security-policy", CONSOLE_CSP.encode("ascii")),
    (b"x-content-type-options", b"nosniff"),
    (b"referrer-policy", b"no-referrer"),
    (b"cache-control", b"no-store"),
    (b"x-frame-options", b"DENY"),
    (b"cross-origin-resource-policy", b"same-origin"),
)

_CONSOLE_CSS = (
    "body{font:14px/1.5 system-ui,sans-serif;margin:1.5rem;color:#111;background:#fff}\n"
    ".skip-link{position:absolute;left:-9999px;top:0;background:#111;color:#fff;padding:.4rem .7rem}\n"
    ".skip-link:focus{left:1rem;top:1rem;z-index:100}\n"
    "a:focus-visible,button:focus-visible,[tabindex]:focus-visible{outline:3px solid #0b5fff;outline-offset:2px}\n"
    "header{display:flex;flex-wrap:wrap;gap:1rem;align-items:center;margin-bottom:1rem}\n"
    "button{font:inherit;padding:.4rem .8rem;border:1px solid #333;background:#f4f4f4;cursor:pointer}\n"
    ".banner{border:2px solid #8a1c1c;background:#fdecec;color:#5c1010;padding:.75rem 1rem;margin:.75rem 0;font-weight:600}\n"
    ".badge{display:inline-block;padding:.1rem .4rem;border:1px solid #444;font:12px ui-monospace,monospace}\n"
    "table{border-collapse:collapse;width:100%;margin:.75rem 0 1.5rem}\n"
    "th,td{border:1px solid #bbb;padding:.35rem .6rem;text-align:left;vertical-align:top}\n"
    "th{background:#f2f2f2}td.n{text-align:right}tr.warn td{background:#fff6db}\n"
    "code{font:12px ui-monospace,monospace}.muted{color:#555}\n"
)

_CONSOLE_JS = """(function(){
"use strict";
var refreshBtn=document.getElementById("refresh-btn");
var statusEl=document.getElementById("stream-status");
var bannerEl=document.getElementById("stale-banner");
var updatedEl=document.getElementById("last-updated");
var agentsBody=document.getElementById("agents-body");
var recentBody=document.getElementById("recent-body");
var staleTimer=null;
function clearNode(el){while(el&&el.firstChild){el.removeChild(el.firstChild);}}
function cell(txt,cls){var td=document.createElement("td");if(cls){td.className=cls;}td.textContent=txt;return td;}
function setBanner(show,msg){if(!bannerEl){return;}bannerEl.hidden=!show;if(msg){bannerEl.textContent=msg;}}
function setStatus(label){if(statusEl){statusEl.textContent=label;}}
function agentBadge(a){if(!a.warning){return "[OK]";}if(String(a.warning).indexOf("dark reader")>=0){return "[DARK READER]";}return "[WARNING]";}
function renderSnapshot(snap){
  if(!snap||typeof snap!=="object"){return;}
  if(updatedEl){updatedEl.textContent=String(snap.captured_at_utc||"unknown");}
  if(snap.stale){setStatus("[STALE]");setBanner(true,"[STALE] Stream data is stale: "+(snap.stale_reason||"database unavailable")+". Press Manual Refresh or re-prove via launcher.");}
  else{setStatus("[LIVE]");setBanner(false,"");}
  clearNode(agentsBody);
  (snap.agents||[]).forEach(function(a){
    var tr=document.createElement("tr");
    if(a.warning){tr.className="warn";}
    tr.appendChild(cell(String(a.agent||"")));
    tr.appendChild(cell(agentBadge(a)));
    tr.appendChild(cell(a.poller_live?"[LIVE]":"[IDLE]"));
    tr.appendChild(cell(String(a.pending||0),"n"));
    tr.appendChild(cell(String(a.status||"")));
    tr.appendChild(cell(String(a.warning||"")));
    agentsBody.appendChild(tr);
  });
  clearNode(recentBody);
  (snap.recent||[]).forEach(function(m){
    var tr=document.createElement("tr");
    var st=(m.acked?"[ACKED] ":"")+(m.done?"[DONE]":"");
    tr.appendChild(cell(String(m.id||""),"n"));
    tr.appendChild(cell(String(m.from_agent||"")));
    tr.appendChild(cell(String(m.to_agent||"")));
    tr.appendChild(cell(String(m.thread||"")));
    tr.appendChild(cell(String(m.subject||"")));
    tr.appendChild(cell(st.trim()||"[UNACKED]"));
    tr.appendChild(cell(String(m.body_chars||0),"n"));
    recentBody.appendChild(tr);
  });
}
function resetStaleTimer(ms){
  if(staleTimer){clearTimeout(staleTimer);}
  staleTimer=setTimeout(function(){setStatus("[STALE]");setBanner(true,"[STALE] Live stream heartbeat missed. Use Manual Refresh or restart launcher proof.");},ms);
}
function manualRefresh(){
  fetch("/api/snapshot",{credentials:"same-origin",headers:{"Accept":"application/json"}}).then(function(r){
    if(r.status===401){setStatus("[RE-PROOF REQUIRED]");setBanner(true,"[STALE] Session expired or console restarted. Open a fresh launcher redemption URL.");return null;}
    if(!r.ok){setStatus("[STALE]");setBanner(true,"[STALE] Manual refresh failed (HTTP "+r.status+").");return null;}
    return r.json();
  }).then(function(data){if(data){renderSnapshot(data);}}).catch(function(){setStatus("[DISCONNECTED]");setBanner(true,"[STALE] Unable to reach console on loopback.");});
}
if(refreshBtn){refreshBtn.addEventListener("click",manualRefresh);}
document.addEventListener("keydown",function(ev){if(ev.key==="r"&&!ev.ctrlKey&&!ev.metaKey&&!ev.altKey&&document.activeElement&&document.activeElement.tagName!=="INPUT"){manualRefresh();}});
if(typeof EventSource!=="undefined"){
  var es=new EventSource("/api/events");
  es.addEventListener("snapshot",function(ev){resetStaleTimer(35000);try{renderSnapshot(JSON.parse(ev.data));}catch(_e){}});
  es.addEventListener("stale",function(ev){setStatus("[STALE]");var d={};try{d=JSON.parse(ev.data);}catch(_e){}setBanner(true,"[STALE] "+(d.reason||"stream stale")+". Use Manual Refresh.");});
  es.onerror=function(){setStatus("[DISCONNECTED]");setBanner(true,"[STALE] Live stream disconnected. Press Manual Refresh or re-prove via launcher.");};
}
})();
"""


def validate_console_host(host: str) -> str:
    """Require an exact literal IPv4 or IPv6 loopback address (never hostnames or wildcards)."""
    cleaned = (host or "").strip()
    if cleaned not in _LOOPBACK_LITERALS:
        raise web_view.WebViewError(
            f"refusing to bind {host!r}: console requires exact loopback literal 127.0.0.1 or ::1"
        )
    return cleaned


def _lp(data: bytes) -> bytes:
    return len(data).to_bytes(2, "big") + data


def compute_launcher_tag(secret: bytes, instance_id: str, bound: str, nonce: bytes) -> str:
    """Derive unpadded base64url HMAC-SHA256 launcher proof tag."""
    if len(secret) != 32 or len(nonce) != 32:
        raise ValueError("secret and nonce must be 32 bytes")
    msg = (
        _LAUNCHER_LABEL
        + b"\x00"
        + _lp(instance_id.encode("ascii"))
        + _lp(bound.encode("ascii"))
        + _lp(nonce)
    )
    digest = hmac.digest(secret, msg, "sha256")
    return base64.urlsafe_b64encode(digest).rstrip(b"=").decode("ascii")


def _neutralise(value: Any, limit: int) -> str:
    text = "" if value is None else str(value)
    truncated = len(text) > limit
    if truncated:
        text = text[:limit]
    chars = [
        f"\\u{ord(ch):04x}" if unicodedata.category(ch) in ("Cc", "Cf") else ch for ch in text
    ]
    return html.escape("".join(chars) + ("…" if truncated else ""), quote=True)


def validate_request_headers(
    peer_ip: str | None,
    raw_headers: Iterable[tuple[bytes, bytes]],
    expected_bound: str,
) -> int | None:
    """Validate loopback peer, exact literal Host, Origin, Sec-Fetch-Site, and no proxy headers."""
    if peer_ip not in _LOOPBACK_LITERALS:
        return 403
    hosts: list[str] = []
    origins: list[str] = []
    fetch_sites: list[str] = []
    for raw_name, raw_val in raw_headers:
        try:
            name = raw_name.decode("latin-1").lower()
            val = raw_val.decode("latin-1").strip()
        except UnicodeDecodeError:
            return 400
        if name in _FORWARDING_HEADERS:
            return 403
        if name == "host":
            hosts.append(val)
        elif name == "origin":
            origins.append(val)
        elif name == "sec-fetch-site":
            fetch_sites.append(val.lower())
    if len(hosts) != 1 or hosts[0] != expected_bound:
        return 421
    expected_origin = f"http://{expected_bound}"
    if len(origins) > 1:
        return 403
    if len(origins) == 1 and origins[0] != expected_origin:
        return 403
    if len(fetch_sites) > 1:
        return 403
    if len(fetch_sites) == 1 and fetch_sites[0] not in ("same-origin", "none"):
        return 403
    return None


class ConsoleState:
    """In-memory authority, proof, single-use code, session, and concurrency state for one launch."""

    def __init__(
        self,
        *,
        db_path: Path,
        bound: str,
        bus_epoch: str = "0" * 32,
        recent_limit: int = 50,
        broadcast_inboxes: Iterable[str] | None = None,
        unread_warn_seconds: int | None = None,
        sse_interval_s: float = 2.0,
        stale_after_s: float = 30.0,
        snapshot_loader: Callable[[], dict[str, Any]] | None = None,
        max_active_requests: int = MAX_ACTIVE_REQUESTS,
        max_sse_streams: int = MAX_SSE_STREAMS,
    ) -> None:
        self.db_path = Path(db_path)
        self.bound = bound
        self.bus_epoch = bus_epoch
        self.instance_id = secrets.token_hex(16)
        self.launcher_secret = secrets.token_bytes(32)
        self.recent_limit = max(1, min(int(recent_limit), 500))
        self.broadcast_inboxes = (
            frozenset(broadcast_inboxes) if broadcast_inboxes is not None else None
        )
        self.unread_warn_seconds = unread_warn_seconds
        self.sse_interval_s = max(0.05, float(sse_interval_s))
        self.stale_after_s = max(0.5, float(stale_after_s))
        self._snapshot_loader = snapshot_loader
        self.max_active_requests = max(1, int(max_active_requests))
        self.max_sse_streams = max(1, int(max_sse_streams))

        self._lock = threading.Lock()
        self._seen_nonces: dict[str, None] = {}
        self._codes: dict[str, float] = {}
        self._sessions: dict[str, float] = {}
        self.active_requests = 0
        self.active_sse_streams = 0
        self.shutdown_event = threading.Event()

    def try_acquire_request(self) -> bool:
        with self._lock:
            if self.active_requests >= self.max_active_requests:
                return False
            self.active_requests += 1
            return True

    def release_request(self) -> None:
        with self._lock:
            if self.active_requests > 0:
                self.active_requests -= 1

    def try_acquire_sse(self) -> bool:
        with self._lock:
            if self.active_sse_streams >= self.max_sse_streams:
                return False
            self.active_sse_streams += 1
            return True

    def release_sse(self) -> None:
        with self._lock:
            if self.active_sse_streams > 0:
                self.active_sse_streams -= 1

    def verify_and_mint_code(self, nonce_hex: str, tag: str) -> str | None:
        """Verify launcher HMAC proof (with nonce replay defense) and mint a single-use code."""
        if (
            not isinstance(nonce_hex, str)
            or not _HEX64_RE.fullmatch(nonce_hex)
            or not isinstance(tag, str)
            or not _B64U32_RE.fullmatch(tag)
        ):
            return None
        nonce = bytes.fromhex(nonce_hex)
        expected = compute_launcher_tag(self.launcher_secret, self.instance_id, self.bound, nonce)
        if not hmac.compare_digest(tag, expected):
            return None
        now = time.monotonic()
        with self._lock:
            if nonce_hex in self._seen_nonces:
                return None
            if len(self._seen_nonces) >= MAX_SEEN_NONCES:
                self._seen_nonces.pop(next(iter(self._seen_nonces)))
            self._seen_nonces[nonce_hex] = None
            self._prune_locked(now)
            if len(self._codes) >= MAX_PENDING_CODES:
                oldest = min(self._codes, key=self._codes.__getitem__)
                del self._codes[oldest]
            code = secrets.token_urlsafe(32)
            digest = hashlib.sha256(code.encode("ascii")).hexdigest()
            self._codes[digest] = now + REDEMPTION_TTL_S
            return code

    def mint_initial_code(self) -> str:
        """Mint one startup redemption code via the same launcher-proof path."""
        nonce = secrets.token_bytes(32)
        tag = compute_launcher_tag(self.launcher_secret, self.instance_id, self.bound, nonce)
        code = self.verify_and_mint_code(nonce.hex(), tag)
        if code is None:
            raise RuntimeError("failed to mint initial launcher redemption code")
        return code

    def redeem_code(self, code: str) -> str | None:
        """Atomically consume a single-use code and mint an opaque session cookie value."""
        if not isinstance(code, str) or not (16 <= len(code) <= 128):
            return None
        digest = hashlib.sha256(code.encode("utf-8", "replace")).hexdigest()
        now = time.monotonic()
        with self._lock:
            self._prune_locked(now)
            exp = self._codes.pop(digest, None)
            if exp is None or exp < now:
                return None
            if len(self._sessions) >= MAX_SESSIONS:
                oldest = min(self._sessions, key=self._sessions.__getitem__)
                del self._sessions[oldest]
            session_tok = secrets.token_urlsafe(32)
            sess_hash = hashlib.sha256(session_tok.encode("ascii")).hexdigest()
            self._sessions[sess_hash] = now + SESSION_TTL_S
            return session_tok

    def session_valid(self, session_tok: str | None) -> bool:
        if not session_tok or not (16 <= len(session_tok) <= 128):
            return False
        sess_hash = hashlib.sha256(session_tok.encode("utf-8", "replace")).hexdigest()
        now = time.monotonic()
        with self._lock:
            exp = self._sessions.get(sess_hash)
            if exp is None or exp < now:
                self._sessions.pop(sess_hash, None)
                return False
            return True

    def _prune_locked(self, now: float) -> None:
        for store in (self._codes, self._sessions):
            expired = [k for k, v in store.items() if v < now]
            for key in expired:
                del store[key]

    def read_snapshot(self) -> dict[str, Any]:
        """Collect a strictly header-only, read-only snapshot (never reads body/result)."""
        if self._snapshot_loader is not None:
            snap = dict(self._snapshot_loader())
            snap.setdefault("v", 1)
            snap.setdefault("instance_id", self.instance_id)
            snap.setdefault("bus_epoch", self.bus_epoch)
            snap.setdefault("captured_at", time.time())
            snap.setdefault(
                "captured_at_utc",
                time.strftime("%Y-%m-%d %H:%M:%SZ", time.gmtime(float(snap["captured_at"]))),
            )
            snap.setdefault("stale", False)
            snap.setdefault("stale_reason", None)
            return snap
        now = time.time()
        try:
            conn = web_view.open_readonly(self.db_path)
            try:
                raw = web_view.collect_snapshot(
                    conn,
                    now=now,
                    broadcast_inboxes=self.broadcast_inboxes,
                    unread_warn_seconds=self.unread_warn_seconds,
                    recent_limit=self.recent_limit,
                )
            finally:
                conn.close()
        except (web_view.WebViewError, sqlite3.Error):
            return {
                "v": 1,
                "instance_id": self.instance_id,
                "bus_epoch": self.bus_epoch,
                "captured_at": now,
                "captured_at_utc": time.strftime("%Y-%m-%d %H:%M:%SZ", time.gmtime(now)),
                "stale": True,
                "stale_reason": "bus_database_unavailable",
                "unread_warn_seconds": self.unread_warn_seconds or 0,
                "agents": [],
                "recent": [],
            }
        return {
            "v": 1,
            "instance_id": self.instance_id,
            "bus_epoch": self.bus_epoch,
            "captured_at": raw["now"],
            "captured_at_utc": time.strftime("%Y-%m-%d %H:%M:%SZ", time.gmtime(float(raw["now"]))),
            "stale": False,
            "stale_reason": None,
            "unread_warn_seconds": raw["unread_warn_seconds"],
            "agents": raw["agents"],
            "recent": raw["recent"],
        }


def _extract_cookie(raw_headers: Iterable[tuple[bytes, bytes]]) -> str | None:
    for raw_name, raw_val in raw_headers:
        if raw_name.lower() == b"cookie":
            jar = SimpleCookie()
            try:
                jar.load(raw_val.decode("latin-1"))
            except Exception:
                continue
            morsel = jar.get(SESSION_COOKIE_NAME)
            if morsel is not None and morsel.value:
                return morsel.value
    return None


def _render_console_html(snapshot: dict[str, Any]) -> str:
    esc = _neutralise
    rows: list[str] = []
    for a in snapshot.get("agents", []):
        warn = a.get("warning")
        cls = ' class="warn"' if warn else ""
        badge = (
            "[OK]"
            if not warn
            else ("[DARK READER]" if "dark reader" in str(warn) else "[WARNING]")
        )
        poller_txt = "[LIVE]" if a.get("poller_live") else "[IDLE]"
        rows.append(
            f"<tr{cls}><td><code>{esc(a.get('agent'), 80)}</code></td>"
            f'<td><span class="badge">{badge}</span></td>'
            f'<td><span class="badge">{poller_txt}</span></td>'
            f"<td class=\"n\">{int(a.get('pending', 0))}</td>"
            f"<td>{esc(a.get('status'), 40)}</td>"
            f"<td>{esc(warn, 200)}</td></tr>"
        )
    msgs: list[str] = []
    for m in snapshot.get("recent", []):
        flags = ("[ACKED] " if m.get("acked") else "") + ("[DONE]" if m.get("done") else "")
        msgs.append(
            f"<tr><td class=\"n\">{int(m.get('id', 0))}</td>"
            f"<td><code>{esc(m.get('from_agent'), 80)}</code></td>"
            f"<td><code>{esc(m.get('to_agent'), 80)}</code></td>"
            f"<td>{esc(m.get('thread'), 80)}</td>"
            f"<td>{esc(m.get('subject'), 160)}</td>"
            f'<td><span class="badge">{html.escape(flags.strip() or "[UNACKED]")}</span></td>'
            f"<td class=\"n\">{int(m.get('body_chars') or 0)}</td></tr>"
        )
    stale = bool(snapshot.get("stale"))
    banner_attr = "" if stale else " hidden"
    banner_txt = (
        f"[STALE] {esc(snapshot.get('stale_reason') or 'stream stale', 120)}"
        if stale
        else ""
    )
    stream_txt = "[STALE]" if stale else "[LIVE]"
    return (
        "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
        "<meta name=\"referrer\" content=\"no-referrer\">"
        "<title>agent-bus read-only console</title>"
        '<link rel="stylesheet" href="/style.css">'
        '<script src="/app.js" defer></script></head><body>'
        '<a href="#main-content" class="skip-link">Skip to main content</a>'
        "<header><h1>agent-bus console (read-only)</h1>"
        f'<span id="stream-status" class="badge" role="status" aria-live="polite">{stream_txt}</span>'
        '<button type="button" id="refresh-btn">Manual Refresh</button>'
        f'<span class="muted">Updated: <time id="last-updated">{esc(snapshot.get("captured_at_utc"), 40)}</time></span>'
        "</header>"
        f'<div id="stale-banner" class="banner" role="alert" aria-live="assertive"{banner_attr}>{banner_txt}</div>'
        '<main id="main-content" tabindex="-1">'
        "<p class=\"muted\">Strictly read-only loopback console. Message bodies, results, and bearer tokens are never exposed.</p>"
        '<section aria-labelledby="agents-heading"><h2 id="agents-heading">Agents</h2>'
        '<table><thead><tr><th scope="col">Agent</th><th scope="col">Status</th>'
        '<th scope="col">Poller</th><th scope="col">Unacked</th><th scope="col">Hold</th>'
        '<th scope="col">Warning</th></tr></thead>'
        f'<tbody id="agents-body">{"".join(rows)}</tbody></table></section>'
        '<section aria-labelledby="recent-heading"><h2 id="recent-heading">Recent message headers</h2>'
        '<table><thead><tr><th scope="col">ID</th><th scope="col">From</th>'
        '<th scope="col">To</th><th scope="col">Thread</th><th scope="col">Subject</th>'
        '<th scope="col">State</th><th scope="col">Body chars</th></tr></thead>'
        f'<tbody id="recent-body">{"".join(msgs)}</tbody></table></section>'
        "</main></body></html>"
    )


async def _read_body(
    receive: Any,
    limit: int = MAX_BODY_BYTES,
    timeout_s: float = BODY_READ_TIMEOUT_S,
) -> bytes | None:
    buf = bytearray()
    deadline = time.monotonic() + timeout_s
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        try:
            event = await asyncio.wait_for(receive(), timeout=remaining)
        except TimeoutError:
            return None
        if event["type"] != "http.request":
            return None
        chunk = event.get("body", b"")
        if len(buf) + len(chunk) > limit:
            return None
        buf.extend(chunk)
        if not event.get("more_body", False):
            return bytes(buf)


async def _send_bytes(
    send: Any,
    status: int,
    body: bytes,
    content_type: bytes,
    *,
    extra_headers: list[tuple[bytes, bytes]] | None = None,
    head_only: bool = False,
) -> None:
    headers = [
        (b"content-type", content_type),
        (b"content-length", str(len(body)).encode("ascii")),
        *_BASE_SECURITY_HEADERS,
    ]
    if extra_headers:
        headers.extend(extra_headers)
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": b"" if head_only else body})


async def _send_json(
    send: Any,
    status: int,
    obj: dict[str, Any],
    *,
    extra_headers: list[tuple[bytes, bytes]] | None = None,
    head_only: bool = False,
) -> None:
    body = json.dumps(obj, separators=(",", ":"), sort_keys=True).encode("utf-8")
    await _send_bytes(
        send,
        status,
        body,
        b"application/json; charset=utf-8",
        extra_headers=extra_headers,
        head_only=head_only,
    )


class ConsoleApp:
    """ASGI application implementing the FR-10 read-only loopback console."""

    def __init__(self, state: ConsoleState) -> None:
        self.state = state

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        scope_type = scope.get("type")
        if scope_type == "lifespan":
            await self._handle_lifespan(receive, send)
            return
        if scope_type != "http":
            return
        if not self.state.try_acquire_request():
            await _send_json(
                send,
                429,
                {"ok": False, "error": "too_many_requests"},
                extra_headers=[(b"retry-after", b"1")],
            )
            return
        try:
            await self._handle_http(scope, receive, send)
        finally:
            self.state.release_request()

    async def _handle_lifespan(self, receive: Any, send: Any) -> None:
        while True:
            msg = await receive()
            if msg["type"] == "lifespan.startup":
                await send({"type": "lifespan.startup.complete"})
            elif msg["type"] == "lifespan.shutdown":
                self.state.shutdown_event.set()
                await send({"type": "lifespan.shutdown.complete"})
                return

    async def _handle_http(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        client = scope.get("client")
        peer_ip = client[0] if isinstance(client, (tuple, list)) and client else None
        raw_headers = scope.get("headers") or ()
        refusal = validate_request_headers(peer_ip, raw_headers, self.state.bound)
        if refusal is not None:
            await _send_json(send, refusal, {"ok": False, "error": "request_refused"})
            return
        method = str(scope.get("method") or "").upper()
        path = str(scope.get("path") or "")
        if path == "/launcher/code":
            await self._handle_launcher_code(method, receive, send)
            return
        if path == "/auth/redeem":
            await self._handle_redeem(method, scope, receive, send)
            return
        if method not in ("GET", "HEAD"):
            await _send_json(
                send,
                405,
                {"ok": False, "error": "method_not_allowed"},
                extra_headers=[(b"allow", b"GET, HEAD")],
            )
            return
        cookie_tok = _extract_cookie(raw_headers)
        if not self.state.session_valid(cookie_tok):
            await _send_json(send, 401, {"ok": False, "error": "unauthorized"})
            return
        head_only = method == "HEAD"
        if path == "/":
            snap = await asyncio.to_thread(self.state.read_snapshot)
            page = _render_console_html(snap).encode("utf-8")
            await _send_bytes(send, 200, page, b"text/html; charset=utf-8", head_only=head_only)
            return
        if path == "/style.css":
            await _send_bytes(
                send,
                200,
                _CONSOLE_CSS.encode("utf-8"),
                b"text/css; charset=utf-8",
                head_only=head_only,
            )
            return
        if path == "/app.js":
            await _send_bytes(
                send,
                200,
                _CONSOLE_JS.encode("utf-8"),
                b"application/javascript; charset=utf-8",
                head_only=head_only,
            )
            return
        if path == "/api/snapshot":
            snap = await asyncio.to_thread(self.state.read_snapshot)
            await _send_json(send, 200, snap, head_only=head_only)
            return
        if path == "/api/events":
            await self._handle_sse(receive, send, head_only=head_only)
            return
        await _send_json(send, 404, {"ok": False, "error": "not_found"})

    async def _handle_launcher_code(self, method: str, receive: Any, send: Any) -> None:
        if method != "POST":
            await _send_json(
                send,
                405,
                {"ok": False, "error": "method_not_allowed"},
                extra_headers=[(b"allow", b"POST")],
            )
            return
        raw = await _read_body(receive, MAX_BODY_BYTES)
        if raw is None:
            await _send_json(send, 400, {"ok": False, "error": "invalid_body"})
            return
        try:
            doc = json.loads(raw.decode("utf-8"))
        except (UnicodeError, ValueError, RecursionError):
            await _send_json(send, 400, {"ok": False, "error": "invalid_json"})
            return
        if not isinstance(doc, dict) or set(doc) != {"v", "nonce", "tag"} or doc.get("v") != 1:
            await _send_json(send, 400, {"ok": False, "error": "invalid_proof_shape"})
            return
        code = self.state.verify_and_mint_code(str(doc["nonce"]), str(doc["tag"]))
        if code is None:
            await _send_json(send, 401, {"ok": False, "error": "launcher_proof_invalid"})
            return
        await _send_json(
            send,
            200,
            {
                "v": 1,
                "ok": True,
                "instance_id": self.state.instance_id,
                "code": code,
                "redeem_url": f"http://{self.state.bound}/auth/redeem?code={code}",
            },
        )

    async def _handle_redeem(
        self, method: str, scope: dict[str, Any], receive: Any, send: Any
    ) -> None:
        code = ""
        if method == "GET":
            qs = parse_qs(bytes(scope.get("query_string") or b"").decode("latin-1"))
            vals = qs.get("code") or []
            code = vals[0] if len(vals) == 1 else ""
        elif method == "POST":
            raw = await _read_body(receive, MAX_BODY_BYTES)
            if raw is not None:
                try:
                    doc = json.loads(raw.decode("utf-8"))
                    if isinstance(doc, dict) and isinstance(doc.get("code"), str):
                        code = doc["code"]
                except (UnicodeError, ValueError, RecursionError):
                    code = ""
        else:
            await _send_json(
                send,
                405,
                {"ok": False, "error": "method_not_allowed"},
                extra_headers=[(b"allow", b"GET, POST")],
            )
            return
        session_tok = self.state.redeem_code(code)
        if session_tok is None:
            await _send_json(send, 401, {"ok": False, "error": "code_invalid_or_used"})
            return
        cookie = (
            f"{SESSION_COOKIE_NAME}={session_tok}; HttpOnly; SameSite=Strict; "
            f"Path=/; Max-Age={int(SESSION_TTL_S)}"
        ).encode("ascii")
        if method == "GET":
            await _send_bytes(
                send,
                303,
                b"",
                b"text/plain; charset=utf-8",
                extra_headers=[(b"set-cookie", cookie), (b"location", b"/")],
            )
            return
        await _send_json(
            send,
            200,
            {"v": 1, "ok": True, "instance_id": self.state.instance_id},
            extra_headers=[(b"set-cookie", cookie)],
        )

    async def _handle_sse(self, receive: Any, send: Any, *, head_only: bool) -> None:
        if not self.state.try_acquire_sse():
            await _send_json(
                send,
                429,
                {"ok": False, "error": "sse_limit_reached"},
                extra_headers=[(b"retry-after", b"1")],
            )
            return
        try:
            headers = [
                (b"content-type", b"text/event-stream; charset=utf-8"),
                *_BASE_SECURITY_HEADERS,
            ]
            await send({"type": "http.response.start", "status": 200, "headers": headers})
            if head_only:
                await send({"type": "http.response.body", "body": b"", "more_body": False})
                return
            disconnect = asyncio.create_task(self._wait_disconnect(receive))
            try:
                last_ok = time.monotonic()
                while not self.state.shutdown_event.is_set() and not disconnect.done():
                    snap = await asyncio.to_thread(self.state.read_snapshot)
                    now_mono = time.monotonic()
                    now_wall = time.time()
                    cap_age = max(0.0, now_wall - float(snap.get("captured_at") or now_wall))
                    is_stale = bool(snap.get("stale")) or cap_age > self.state.stale_after_s
                    if is_stale:
                        event = "stale"
                        reason = (
                            snap.get("stale_reason")
                            if snap.get("stale")
                            else "snapshot_stale"
                        )
                        data = {
                            "instance_id": self.state.instance_id,
                            "reason": reason or "stream_stale",
                            "stale_seconds": round(max(now_mono - last_ok, cap_age), 3),
                        }
                    else:
                        last_ok = now_mono
                        event, data = "snapshot", snap
                    payload = json.dumps(data, separators=(",", ":"))
                    frame = f"event: {event}\ndata: {payload}\n\n".encode("utf-8")
                    await send({"type": "http.response.body", "body": frame, "more_body": True})
                    if disconnect.done() or self.state.shutdown_event.is_set():
                        break
                    done, _ = await asyncio.wait(
                        {disconnect},
                        timeout=self.state.sse_interval_s,
                    )
                    if done:
                        break
                await send({"type": "http.response.body", "body": b"", "more_body": False})
            finally:
                disconnect.cancel()
                with suppress(asyncio.CancelledError):
                    await disconnect
        finally:
            self.state.release_sse()

    @staticmethod
    async def _wait_disconnect(receive: Any) -> None:
        while True:
            msg = await receive()
            if msg["type"] == "http.disconnect":
                return


def _verify_managed_bus_listener(root: Path, seat: str | None, role: str) -> tuple[Path, str]:
    profile = private_io.read(root / "profile.json")
    epoch = str(profile["bus_epoch"])
    paths.validate(profile, root, epoch)
    db_path = root / "bus.db"
    web_view.open_readonly(db_path).close()
    if seat:
        prev = os.environ.get("AGENT_BUS_SEAT")
        os.environ["AGENT_BUS_SEAT"] = seat
        try:
            with managed_http.ManagedClient(
                root, seat, role, verify_registry_snapshot=True
            ) as client:
                client.request(None)
        finally:
            if prev is None:
                os.environ.pop("AGENT_BUS_SEAT", None)
            else:
                os.environ["AGENT_BUS_SEAT"] = prev
    return db_path, epoch


def run_web_console(
    root: Path,
    opts: dict[str, Any],
    *,
    stdout: Any = None,
    stderr: Any = None,
) -> int:
    """Run ``agent-bus-server web`` on an exact literal loopback socket."""
    out = stderr if stderr is not None else sys.stderr
    host = validate_console_host(str(opts.get("host") or "127.0.0.1"))
    port = int(opts.get("port") or 8766)
    if not 1 <= port <= 65535:
        raise ManagedError("invalid_port", Exit.REFUSED)
    try:
        db_path, epoch = _verify_managed_bus_listener(
            root, opts.get("seat"), str(opts.get("role") or "seat")
        )
    except web_view.WebViewError as exc:
        raise ManagedError("web_db_unavailable", Exit.OPERATION) from exc
    sock = listener.open_listener(host, port, backlog=32)
    bound = listener.bound_authority(sock)
    state = ConsoleState(
        db_path=db_path,
        bound=bound,
        bus_epoch=epoch,
        recent_limit=int(opts.get("recent") or 50),
    )
    code = state.mint_initial_code()
    redeem_url = f"http://{bound}/auth/redeem?code={code}"
    if opts.get("json") and stdout is not None:
        stdout.write(
            json.dumps(
                {
                    "v": 1,
                    "ok": True,
                    "bound": bound,
                    "instance_id": state.instance_id,
                    "redeem_url": redeem_url,
                },
                separators=(",", ":"),
                sort_keys=True,
            )
            + "\n"
        )
        stdout.flush()
    else:
        out.write(
            f"agent-bus-server web: read-only console at {redeem_url}\n"
            "agent-bus-server web: single-use redemption URL; sets HttpOnly/SameSite=Strict cookie. Ctrl+C stops.\n"
        )
        out.flush()
    app = ConsoleApp(state)
    config = uvicorn.Config(
        app,
        host=host,
        port=sock.getsockname()[1],
        log_level="critical",
        access_log=False,
        limit_concurrency=MAX_ACTIVE_REQUESTS + 8,
    )
    server = uvicorn.Server(config)
    try:
        if sys.platform == "win32":
            with asyncio.Runner(loop_factory=asyncio.SelectorEventLoop) as runner:
                runner.run(server.serve(sockets=[sock]))
        else:
            asyncio.run(server.serve(sockets=[sock]))
    except KeyboardInterrupt:
        pass
    finally:
        state.shutdown_event.set()
        sock.close()
    return 0
