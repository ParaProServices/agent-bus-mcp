# SPDX-License-Identifier: Apache-2.0
"""Claude Code hooks for agent-bus-mcp: a Stop guard and an idle-session wake.

``bus_hook.py stop``  A synchronous Stop hook. When the seat has unread directed mail it
                      blocks the end of the turn once, with a reason that names only a count
                      and message ids. It allows the stop in every other case: nothing
                      unread, the hook is already inside a stop-hook continuation, no seat
                      configured, bus unreachable, any malformed reply.
``bus_hook.py wake --budget S``  An ``asyncRewake`` hook. It runs ``agent-bus-exit-wake``
                      for the seat and exits 2 only when the waiter has woken AND the bus
                      confirms unread directed mail; Claude Code then wakes the idle session
                      and shows this script's stderr (counts and ids only) to Claude.

Every bus read is ``read_inbox_ids``, which returns ids and timestamps and no message text.
Nothing here calls a tool that returns a subject, body or sender. The bearer token is read
only from the environment variable that ``AGENT_BUS_HOOK_TOKEN_ENV`` names and is never
printed. The bus URL must be plain http on a loopback host.

Standard library only; runs on Windows and POSIX with Python 3.10 or later.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import re
import secrets
import shutil
import socket
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from typing import Callable, Mapping, Optional

DEFAULT_BUS_URL = "http://127.0.0.1:8765/mcp"
LOOPBACK_HOSTS = frozenset({"127.0.0.1", "::1", "localhost"})
# The bus's seat names (auth_server.SEAT_NAME_RE). The Stop guard takes any of them.
SEAT_RE = re.compile(r"[a-z0-9][a-z0-9._-]{0,63}")
# The narrower names agent-bus-exit-wake takes (exit_wake._SEAT_RE); it exits 2 on others.
WAITER_SEAT_RE = re.compile(r"[a-z0-9][a-z0-9-]{1,40}")
ENV_NAME_RE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,127}")
_PROFILE_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,47}")
_HEX32_RE = re.compile(r"[0-9a-f]{32}")
_HEX64_RE = re.compile(r"[0-9a-f]{64}")
_KEY_ID_RE = re.compile(r"[!-~]{1,64}")
_B64U32_RE = re.compile(r"[A-Za-z0-9_-]{43}")
_PROOF_LABEL = b"agent-bus/listener-proof/v1"
_ROLE_FILES = {"seat": "seat", "poller": "poller", "wake-controller": "wake"}
AUTH_MODE_MANAGED = "managed-verified"
AUTH_MODE_LEGACY = "legacy-unverified"
PAGE_LIMIT = 200  # the server's WAKE_PAGE_MAX: read_inbox_ids returns at most this many
MAX_LISTED_IDS = 20  # ids named in one message; the count is always exact up to PAGE_LIMIT
BUS_TIMEOUT_S = 5.0
WAKE_RETRY_PAUSE_S = 2.0  # between waiter runs that did not end in a wake
NO_POLLER_PAUSE_S = 30.0  # after the waiter reports no live poller (exit 4)
WAKE_MARGIN_S = 10.0  # the waiter must return this long before the budget ends
CONFIRM_RETRY_FIRST_S = 1.0  # first pause before re-asking a bus that failed the count check
CONFIRM_RETRY_MAX_S = 30.0  # the pause doubles up to this
ARM_PRIME_S = 2  # first waiter run when it has no cursor yet: long enough to save one
PRIME_TRIES = 3  # priming runs before going on without a saved cursor

# agent-bus-exit-wake exit codes (src/agent_bus_mcp/exit_wake.py)
EW_WOKE, EW_MAX_WAIT, EW_WATCHER_DEAD, EW_HANDOVER = 0, 1, 4, 6


class ConfigError(Exception):
    """The plugin is configured in a way it refuses to act on."""


class BusUnavailable(Exception):
    """The bus could not be reached, or refused the request."""


class BusReplyError(Exception):
    """The bus answered, but not with a well-formed read_inbox_ids reply."""


@dataclass(frozen=True)
class Config:
    seat: str
    bus_url: str
    token: Optional[str]
    bus_dir: Optional[str]
    auth_mode: str = AUTH_MODE_LEGACY
    managed_kid: Optional[str] = None
    managed_gen: Optional[int] = None
    managed_pin: Optional[bytes] = None
    managed_epoch: Optional[str] = None
    managed_bound: Optional[str] = None
    deprecation_warning: Optional[str] = None


def _get(env: Mapping[str, str], *names: str) -> str:
    for name in names:
        value = (env.get(name) or "").strip()
        if value:
            return value
    return ""


def _default_profile_root(env: Mapping[str, str], profile: str) -> str:
    if not _PROFILE_RE.fullmatch(profile):
        raise ConfigError("the configured profile name is not valid")
    if os.name == "nt":
        base = (env.get("LOCALAPPDATA") or "").strip() or os.path.join(
            os.path.expanduser("~"), "AppData", "Local"
        )
    else:
        base = (env.get("XDG_STATE_HOME") or "").strip() or os.path.join(
            os.path.expanduser("~"), ".local", "state"
        )
    return os.path.join(base, "agent-bus-server", "profiles", profile)


def _is_link_or_reparse(path: str) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    return stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & reparse_flag)


def _check_managed_path(state_root: str, *rel_parts: str) -> str:
    """Reject symlinks/reparse points on state_root and every child component down to the file."""
    root_abs = os.path.abspath(state_root)
    if _is_link_or_reparse(root_abs):
        raise ConfigError("managed state root cannot be a symlink or reparse point")
    cur = root_abs
    for part in rel_parts[:-1]:
        cur = os.path.join(cur, part)
        if _is_link_or_reparse(cur):
            raise ConfigError("managed credential ancestor cannot be a symlink or reparse point")
    leaf = os.path.join(cur, rel_parts[-1]) if rel_parts else cur
    try:
        st = os.lstat(leaf)
    except OSError:
        raise ConfigError("managed credential file is missing or unreadable") from None
    reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0)
    if stat.S_ISLNK(st.st_mode) or bool(getattr(st, "st_file_attributes", 0) & reparse_flag):
        raise ConfigError("managed credential file cannot be a symlink or reparse point")
    if not stat.S_ISREG(st.st_mode):
        raise ConfigError("managed credential file must be a regular file")
    return leaf


def _read_plain_file(path: str, limit: int = 65536) -> bytes:
    if _is_link_or_reparse(path):
        raise ConfigError("managed credential file cannot be a symlink or reparse point")
    try:
        with open(path, "rb") as f:
            data = f.read(limit + 1)
    except OSError:
        raise ConfigError("managed credential file is missing or unreadable") from None
    if len(data) > limit:
        raise ConfigError("managed credential file exceeds size cap")
    return data


def _parse_managed_authority(bound: str) -> tuple[str, int]:
    if not isinstance(bound, str) or not bound:
        raise ConfigError("managed profile bus authority is missing")
    if bound.startswith("[::1]:"):
        host, raw_port = "::1", bound[6:]
    elif bound.startswith("127.0.0.1:"):
        host, raw_port = "127.0.0.1", bound[10:]
    else:
        raise ConfigError("managed profile bus authority must be literal 127.0.0.1 or [::1]")
    if not raw_port.isdigit():
        raise ConfigError("managed profile bus port is invalid")
    port = int(raw_port)
    if not 1 <= port <= 65535:
        raise ConfigError("managed profile bus port is out of range")
    return host, port


def _load_managed_config(env: Mapping[str, str], seat: str, state_root: str) -> Config:
    role = _get(env, "AGENT_BUS_HOOK_ROLE", "CLAUDE_PLUGIN_OPTION_ROLE") or "seat"
    stem = _ROLE_FILES.get(role)
    if stem is None:
        raise ConfigError("the configured managed role is not valid")
    try:
        profile_doc = json.loads(_read_plain_file(_check_managed_path(state_root, "profile.json")))
    except (UnicodeError, ValueError, RecursionError):
        raise ConfigError("managed profile.json is not valid JSON") from None
    if not isinstance(profile_doc, dict):
        raise ConfigError("managed profile.json must be an object")
    epoch = profile_doc.get("bus_epoch")
    bound = profile_doc.get("bus")
    if not isinstance(epoch, str) or not _HEX32_RE.fullmatch(epoch):
        raise ConfigError("managed profile bus_epoch is invalid")
    _parse_managed_authority(str(bound or ""))
    side_name = "seat.json" if stem == "seat" else f"{stem}.seat.json"
    try:
        meta = json.loads(
            _read_plain_file(_check_managed_path(state_root, "auth", "seats", seat, side_name))
        )
        pin_doc = json.loads(
            _read_plain_file(_check_managed_path(state_root, "auth", "seats", seat, f"{stem}.pin"))
        )
    except (UnicodeError, ValueError, RecursionError):
        raise ConfigError("managed credential metadata is not valid JSON") from None
    token = (
        _read_plain_file(_check_managed_path(state_root, "auth", "seats", seat, f"{stem}.token"))
        .decode("utf-8", "strict")
        .strip()
    )
    if (
        not isinstance(meta, dict)
        or not isinstance(pin_doc, dict)
        or set(meta) != {"seat", "role", "kid"}
        or set(pin_doc) != {"v", "bik_gen", "pin"}
        or meta.get("seat") != seat
        or meta.get("role") != role
        or pin_doc.get("v") != 1
    ):
        raise ConfigError("managed credential metadata does not match seat or role")
    kid = meta.get("kid")
    gen = pin_doc.get("bik_gen")
    pin_b64 = pin_doc.get("pin")
    if (
        not isinstance(kid, str)
        or not _KEY_ID_RE.fullmatch(kid)
        or type(gen) is not int
        or not 0 <= gen <= 2**31 - 1
        or not isinstance(pin_b64, str)
        or not _B64U32_RE.fullmatch(pin_b64)
    ):
        raise ConfigError("managed credential pin or generation is invalid")
    if not token.startswith(f"agentbus_{kid}.") or any(
        c.isspace() or ord(c) < 32 or ord(c) == 127 for c in token
    ):
        raise ConfigError("managed credential token is malformed")
    pin_bytes = base64.urlsafe_b64decode(pin_b64 + "=")
    if len(pin_bytes) != 32:
        raise ConfigError("managed credential pin length is invalid")
    bus_dir = _get(env, "AGENT_BUS_HOOK_BUS_DIR") or None
    return Config(
        seat=seat,
        bus_url=f"http://{bound}/mcp",
        token=token,
        bus_dir=bus_dir,
        auth_mode=AUTH_MODE_MANAGED,
        managed_kid=kid,
        managed_gen=gen,
        managed_pin=pin_bytes,
        managed_epoch=epoch,
        managed_bound=str(bound),
    )


def load_config(env: Mapping[str, str]) -> Optional[Config]:
    """The hook's settings, or None when no seat is configured.

    Prefers FR-0 managed credentials (``AGENT_BUS_STATE_ROOT`` or ``AGENT_BUS_PROFILE``)
    behind listener proof. Falls back for one release to ``AGENT_BUS_HOOK_TOKEN_ENV``
    with a stderr deprecation warning and ``legacy-unverified`` reporting.
    """
    seat = _get(env, "AGENT_BUS_SEAT", "CLAUDE_PLUGIN_OPTION_SEAT")
    if not seat:
        return None
    if not SEAT_RE.fullmatch(seat):
        raise ConfigError("the configured seat name is not a valid bus seat name")
    state_root = _get(env, "AGENT_BUS_STATE_ROOT", "CLAUDE_PLUGIN_OPTION_STATE_ROOT")
    if not state_root:
        profile = _get(env, "AGENT_BUS_PROFILE", "CLAUDE_PLUGIN_OPTION_PROFILE")
        if profile:
            state_root = _default_profile_root(env, profile)
    if state_root:
        return _load_managed_config(env, seat, state_root)
    url = _get(env, "BUSWATCH_TETHER_BUS_URL", "CLAUDE_PLUGIN_OPTION_BUS_URL") or DEFAULT_BUS_URL
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:  # an unclosed IPv6 bracket, for one
        raise ConfigError("the bus URL is not a valid URL") from None
    if parts.scheme != "http" or parts.hostname not in LOOPBACK_HOSTS:
        raise ConfigError("the bus URL must be http on a loopback host (127.0.0.1, ::1)")
    token = None
    deprecation: Optional[str] = None
    token_env = _get(env, "AGENT_BUS_HOOK_TOKEN_ENV", "CLAUDE_PLUGIN_OPTION_TOKEN_ENV")
    if token_env:
        if not ENV_NAME_RE.fullmatch(token_env):
            raise ConfigError("AGENT_BUS_HOOK_TOKEN_ENV is not a valid variable name")
        token = (env.get(token_env) or "").strip()
        if not token:
            raise ConfigError(f"AGENT_BUS_HOOK_TOKEN_ENV names {token_env}, which is not set")
        if any(c.isspace() or ord(c) < 32 or ord(c) == 127 for c in token):
            raise ConfigError(f"the value of {token_env} is not a valid bearer token")
        deprecation = (
            "agent-bus hook: WARNING: AGENT_BUS_HOOK_TOKEN_ENV is deprecated and will be "
            "removed in the next release; migrate to managed FR-0 credentials "
            f"(auth_mode={AUTH_MODE_LEGACY})"
        )
    bus_dir = _get(env, "AGENT_BUS_HOOK_BUS_DIR") or None
    cfg = Config(
        seat=seat,
        bus_url=url,
        token=token,
        bus_dir=bus_dir,
        auth_mode=AUTH_MODE_LEGACY,
        deprecation_warning=deprecation,
    )
    if cfg.deprecation_warning:
        sys.stderr.write(cfg.deprecation_warning + "\n")
    return cfg


# ---------------------------------------------------------------- bus client


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise urllib.error.HTTPError(req.full_url, code, "redirect refused", headers, fp)


def _deadline_connection_class(deadline: float) -> type[http.client.HTTPConnection]:
    """HTTPConnection subclass bounding connect, send, and every read by ``deadline``."""

    def arm(sock: socket.socket) -> None:
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("bus call deadline passed")
        sock.settimeout(left)

    class _DeadlineSocket(socket.socket):
        # http.client reads through makefile("rb"), whose raw reads call recv_into, and
        # writes with sendall. Each is re-armed with the time left.
        def recv_into(self, *args, **kwargs):
            arm(self)
            return super().recv_into(*args, **kwargs)

        def recv(self, *args, **kwargs):
            arm(self)
            return super().recv(*args, **kwargs)

        def sendall(self, *args, **kwargs):
            arm(self)
            return super().sendall(*args, **kwargs)

        def send(self, *args, **kwargs):
            arm(self)
            return super().send(*args, **kwargs)

    def _is_loopback(addr: str) -> bool:
        try:
            return ipaddress.ip_address(addr.split("%", 1)[0]).is_loopback
        except ValueError:
            return False

    def connect_by_deadline(address, timeout=None, source_address=None, *args, **kwargs):
        # socket.create_connection gives every resolved address the full timeout, so a
        # dual-stack localhost could take twice the time left. Each attempt here gets only
        # what remains, and none starts past the deadline.
        host, port = address
        infos = [
            info
            for info in socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
            if _is_loopback(str(info[4][0]))
        ]
        if not infos:
            raise OSError(f"{host!r} resolved to no loopback address; refusing to connect")
        err: Optional[OSError] = None
        for family, type_, proto, _canon, sockaddr in infos:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("bus call deadline passed")
            sock = None
            try:
                sock = socket.socket(family, type_, proto)
                sock.settimeout(left)
                if source_address:
                    sock.bind(source_address)
                sock.connect(sockaddr)
                return sock
            except OSError as exc:
                if sock is not None:
                    sock.close()
                err = exc
        if err is not None:
            raise err
        raise OSError("getaddrinfo returned no address")

    class _DeadlineConnection(http.client.HTTPConnection):
        def connect(self) -> None:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("bus call deadline passed")
            self.timeout = left
            self._create_connection = connect_by_deadline
            super().connect()
            plain = self.sock
            self.sock = _DeadlineSocket(
                plain.family, plain.type, plain.proto, fileno=plain.detach()
            )

    return _DeadlineConnection


def _opener(deadline: float):
    """No proxy (an ambient HTTP_PROXY would carry the token off the host), no redirect,
    and every socket operation bounded by the time left until ``deadline``.

    ``deadline`` is a ``time.monotonic()`` value. A plain ``timeout`` bounds each socket
    operation alone, so a server that sent one byte per interval held ``resp.read`` for as
    long as it liked. Here connect, send, the status line, headers and each body read get
    only what is left; past it they raise ``TimeoutError``. The same pattern as
    ``agent_bus_mcp.exit_wake._local_opener``.
    """
    _DeadlineConnection = _deadline_connection_class(deadline)

    class _DeadlineHandler(urllib.request.HTTPHandler):
        def http_open(self, req):
            return self.do_open(_DeadlineConnection, req)

    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}), _NoRedirect(), _DeadlineHandler()
    )


def _rpc_result(body: bytes, content_type: str, want_id: int) -> dict:
    text = body.decode("utf-8")
    if content_type.startswith("text/event-stream"):
        text = text.replace("\r\n", "\n").replace("\r", "\n")
        for chunk in text.split("\n\n"):
            # Per the SSE spec: an event's data lines are joined with "\n", each with one
            # leading space removed.
            data = "\n".join(
                ln[6:] if ln.startswith("data: ") else ln[5:]
                for ln in chunk.splitlines()
                if ln.startswith("data:")
            )
            if data:
                msg = json.loads(data)
                if isinstance(msg, dict) and msg.get("id") == want_id:
                    break
        else:
            raise BusReplyError("no response in the event stream")
    else:
        msg = json.loads(text)
    if (
        not isinstance(msg, dict)
        or msg.get("jsonrpc") != "2.0"
        or type(msg.get("id")) is not int
        or msg["id"] != want_id
    ):
        raise BusReplyError("reply is not a JSON-RPC response to this request")
    if "error" in msg or not isinstance(msg.get("result"), dict):
        raise BusReplyError("the bus returned a JSON-RPC error")
    return msg["result"]


def _lp(data: bytes) -> bytes:
    return len(data).to_bytes(2, "big") + data


def _verify_proof_response(
    raw: bytes,
    *,
    pin: bytes,
    kid: str,
    client_nonce: bytes,
    expected_epoch: str,
    expected_bound: str,
) -> None:
    try:
        doc = json.loads(raw.decode("utf-8"))
    except (UnicodeError, ValueError, RecursionError):
        raise BusUnavailable("listener proof invalid JSON") from None
    expected_fields = {"v", "server_nonce", "instance_id", "bus_epoch", "bound", "tag"}
    if not isinstance(doc, dict) or set(doc) != expected_fields or doc.get("v") != 1:
        raise BusUnavailable("listener proof malformed")
    s_nonce = doc.get("server_nonce")
    inst = doc.get("instance_id")
    epoch = doc.get("bus_epoch")
    bound = doc.get("bound")
    tag_b64 = doc.get("tag")
    if (
        not isinstance(s_nonce, str)
        or not _HEX64_RE.fullmatch(s_nonce)
        or not isinstance(inst, str)
        or not _HEX32_RE.fullmatch(inst)
        or not isinstance(epoch, str)
        or epoch != expected_epoch
        or bound != expected_bound
        or not isinstance(tag_b64, str)
        or not _B64U32_RE.fullmatch(tag_b64)
    ):
        raise BusUnavailable("listener proof mismatch")
    tag = base64.urlsafe_b64decode(tag_b64 + "=")
    msg = (
        _PROOF_LABEL
        + b"\x00"
        + _lp(kid.encode("ascii"))
        + _lp(client_nonce)
        + _lp(bytes.fromhex(s_nonce))
        + _lp(bytes.fromhex(inst))
        + _lp(bytes.fromhex(epoch))
        + _lp(bound.encode("ascii"))
    )
    expected = hmac.digest(pin, msg, "sha256")
    if not hmac.compare_digest(expected, tag):
        raise BusUnavailable("listener proof tag mismatch")


def _call_tool_managed(cfg: Config, name: str, arguments: dict, timeout: float) -> dict:
    """Verify FR-0 listener proof first, then send MCP tools/call on the SAME socket."""
    if (
        cfg.managed_bound is None
        or cfg.managed_pin is None
        or cfg.managed_kid is None
        or cfg.managed_gen is None
        or cfg.managed_epoch is None
    ):
        raise ConfigError("managed listener configuration is incomplete")
    host, port = _parse_managed_authority(cfg.managed_bound)
    deadline = time.monotonic() + timeout
    left = deadline - time.monotonic()
    if left <= 0:
        raise BusUnavailable("timed out")
    conn = _deadline_connection_class(deadline)(host, port, timeout=left)
    session: Optional[str] = None
    try:
        nonce = secrets.token_bytes(32)
        proof_req = json.dumps(
            {
                "v": 1,
                "key_id": cfg.managed_kid,
                "bik_gen": cfg.managed_gen,
                "client_nonce": nonce.hex(),
            },
            separators=(",", ":"),
        ).encode("ascii")
        conn.request(
            "POST",
            "/listener-proof",
            body=proof_req,
            headers={
                "Host": cfg.managed_bound,
                "Content-Type": "application/json",
                "Connection": "keep-alive",
            },
        )
        presp = conn.getresponse()
        pbody = presp.read(2048)
        if presp.status != 200:
            raise BusUnavailable(f"listener proof HTTP {presp.status}")
        if presp.will_close or conn.sock is None:
            raise BusUnavailable("listener closed proof socket")
        proof_socket = conn.sock
        proof_fd = proof_socket.fileno()
        conn.auto_open = 0
        _verify_proof_response(
            pbody,
            pin=cfg.managed_pin,
            kid=cfg.managed_kid,
            client_nonce=nonce,
            expected_epoch=cfg.managed_epoch,
            expected_bound=cfg.managed_bound,
        )

        def post(payload: dict) -> Optional[dict]:
            nonlocal session
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise BusUnavailable("timed out")
            if (
                conn.auto_open != 0
                or conn.sock is not proof_socket
                or conn.sock is None
                or conn.sock.fileno() != proof_fd
            ):
                raise BusUnavailable("listener proof socket closed")
            conn.sock.settimeout(rem)
            headers = {
                "Host": cfg.managed_bound or "",
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
                "Connection": "keep-alive",
                "Authorization": f"Bearer {cfg.token}",
            }
            if session:
                headers["Mcp-Session-Id"] = session
            conn.request("POST", "/mcp", body=json.dumps(payload).encode("utf-8"), headers=headers)
            resp = conn.getresponse()
            session = session or resp.getheader("Mcp-Session-Id")
            body = resp.read(1 << 20)
            incomplete = bool(getattr(resp, "length", None))
            if resp.status >= 400:
                raise BusUnavailable(f"HTTP {resp.status}")
            if "id" not in payload:
                return None
            if incomplete:
                raise BusReplyError("the reply ended before its Content-Length, or is over 1 MiB")
            ctype = resp.getheader("Content-Type") or ""
            try:
                return _rpc_result(body, ctype, payload["id"])
            except (UnicodeError, ValueError, RecursionError) as exc:
                if isinstance(exc, BusReplyError):
                    raise
                raise BusReplyError("the reply is not valid JSON") from None

        post(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": {"name": "agent-bus-claude-code-plugin", "version": "1"},
                },
            }
        )
        post({"jsonrpc": "2.0", "method": "notifications/initialized"})
        result = post(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            }
        )
    except (BusUnavailable, BusReplyError):
        raise
    except (OSError, ValueError, http.client.HTTPException) as exc:
        raise BusUnavailable(type(exc).__name__) from None
    finally:
        conn.close()
    return _unwrap_mcp_result(result)


def _unwrap_mcp_result(result: Optional[dict]) -> dict:
    assert result is not None
    if result.get("isError"):
        raise BusReplyError("the tool call failed")
    out = result.get("structuredContent")
    if isinstance(out, dict) and "ok" not in out and isinstance(out.get("result"), dict):
        out = out["result"]
    if not isinstance(out, dict):
        content = result.get("content")
        first = content[0] if isinstance(content, list) and content else None
        text = first.get("text") if isinstance(first, dict) else None
        if not isinstance(text, str):
            raise BusReplyError("the tool result is not an object")
        try:
            out = json.loads(text)
        except (ValueError, RecursionError):
            raise BusReplyError("the tool result is not an object") from None
    if not isinstance(out, dict):
        raise BusReplyError("the tool result is not an object")
    return out


def call_tool(cfg: Config, name: str, arguments: dict, timeout: float = BUS_TIMEOUT_S) -> dict:
    """One MCP ``tools/call`` over Streamable HTTP, bounded by ``timeout`` overall."""
    if cfg.auth_mode == AUTH_MODE_MANAGED and cfg.managed_pin is not None:
        return _call_tool_managed(cfg, name, arguments, timeout)
    deadline = time.monotonic() + timeout
    opener = _opener(deadline)
    session: Optional[str] = None

    def post(payload: dict) -> Optional[dict]:
        nonlocal session
        left = deadline - time.monotonic()
        if left <= 0:
            raise BusUnavailable("timed out")
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        }
        if cfg.token:
            headers["Authorization"] = f"Bearer {cfg.token}"
        if session:
            headers["Mcp-Session-Id"] = session
        req = urllib.request.Request(  # loopback http only, checked in load_config
            cfg.bus_url, data=json.dumps(payload).encode(), headers=headers, method="POST"
        )
        try:
            with opener.open(req, timeout=left) as resp:
                session = session or resp.headers.get("Mcp-Session-Id")
                if "id" not in payload:
                    return None
                body = resp.read(1 << 20)
                ctype = resp.headers.get("Content-Type") or ""
                # http.client counts down a fixed-length body in ``length``: bytes still
                # owed mean the connection closed early or the reply is over the cap.
                # Never parse part of a response, even one that happens to be valid JSON.
                incomplete = bool(getattr(resp, "length", None))
        except urllib.error.HTTPError as exc:
            raise BusUnavailable(f"HTTP {exc.code}") from None
        # URLError, timeouts, resets; and http.client's BadStatusLine and IncompleteRead,
        # which are HTTPException and not OSError.
        except (OSError, ValueError, http.client.HTTPException) as exc:
            raise BusUnavailable(type(exc).__name__) from None
        if incomplete:
            raise BusReplyError("the reply ended before its Content-Length, or is over 1 MiB")
        try:
            return _rpc_result(body, ctype, payload["id"])
        # RecursionError: json gives up on nesting past the interpreter's limit.
        except (UnicodeError, ValueError, RecursionError) as exc:
            if isinstance(exc, BusReplyError):
                raise
            raise BusReplyError("the reply is not valid JSON") from None

    post(
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "agent-bus-claude-code-plugin", "version": "1"},
            },
        }
    )
    post({"jsonrpc": "2.0", "method": "notifications/initialized"})
    result = post(
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        }
    )
    return _unwrap_mcp_result(result)


def unread_ids(
    cfg: Config, timeout: float = BUS_TIMEOUT_S, since_id: int = -1
) -> tuple[list[int], bool]:
    """The seat's unacked directed message ids above ``since_id`` (oldest first) and
    whether the page was full.

    ``read_inbox_ids`` returns ids and timestamps only. Raises BusUnavailable or
    BusReplyError; never returns anything the bus sent other than integers.
    """
    out = call_tool(
        cfg,
        "read_inbox_ids",
        {"agent": cfg.seat, "since_id": since_id, "limit": PAGE_LIMIT},
        timeout,
    )
    if out.get("ok") is not True:
        raise BusReplyError("read_inbox_ids did not return ok")
    if out.get("agent") != cfg.seat:  # the server names the inbox it read
        raise BusReplyError("read_inbox_ids answered for another inbox")
    ids = out.get("ids")
    if not isinstance(ids, list) or not all(type(i) is int and i > 0 for i in ids):
        raise BusReplyError("read_inbox_ids returned ids that are not positive integers")
    return ids, len(ids) >= PAGE_LIMIT


def describe(seat: str, ids: list[int], truncated: bool) -> str:
    """A count and ids, and the instruction to read them. Nothing the bus wrote."""
    count = f"at least {len(ids)}" if truncated else str(len(ids))
    shown = ", ".join(str(i) for i in ids[:MAX_LISTED_IDS])
    if len(ids) > MAX_LISTED_IDS:
        shown += ", ..."
    return (
        f"agent-bus: {count} unread directed message(s) for seat {seat} (ids {shown}). "
        "Message text is not included here. Read them with "
        f'read_inbox(agent="{seat}", headers_only=True), use get_message(id) for the ones '
        "you act on, and ack_message each one you have handled."
    )


# ---------------------------------------------------------------- Stop guard


def _payload(raw: bytes) -> dict:
    payload = json.loads(raw.decode("utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("hook input is not a JSON object")
    return payload


def _note(text: str) -> dict:
    return {"systemMessage": f"agent-bus stop guard: {text}; not blocking."}


Fetch = Callable[..., "tuple[list[int], bool]"]


def stop_guard(raw: bytes, env: Mapping[str, str], fetch: Fetch = unread_ids) -> Optional[dict]:
    """The JSON object to print for a Stop event, or None to allow the stop silently.

    Blocks at most once per stop chain: when ``stop_hook_active`` is true this stop is
    already a continuation forced by a Stop hook, so it is allowed without a bus call.
    """
    try:
        payload = _payload(raw)
    except (UnicodeError, ValueError):
        return None  # cannot tell whether this is a continuation: never block
    if payload.get("stop_hook_active") is not False:
        return None
    try:
        cfg = load_config(env)
    except ConfigError as exc:
        return _note(str(exc))
    if cfg is None:
        return None
    try:
        ids, truncated = fetch(cfg)
    except BusUnavailable as exc:
        detail = str(exc)
        if detail in ("HTTP 401", "HTTP 403"):
            return _note(
                f"the bus refused the read ({detail}); if it enforces keys, set "
                "AGENT_BUS_HOOK_TOKEN_ENV to the name of a variable holding this seat's token"
            )
        return _note(f"bus unreachable at {cfg.bus_url} ({detail})")
    except BusReplyError as exc:
        return _note(f"unexpected reply from the bus ({exc})")
    if not ids:
        return None
    sid = payload.get("session_id")
    if isinstance(sid, str) and sid:
        # So the wake hook's check on arm does not announce these same ids again.
        record_told(told_mark_path(_data_dir(env), cfg.seat, sid), ids)
    return {"decision": "block", "reason": describe(cfg.seat, ids, truncated)}


# ---------------------------------------------------------------- wake (asyncRewake)


def _sid_key(session_id: str) -> str:
    return hashlib.sha256(session_id.encode("utf-8")).hexdigest()[:16]


def session_lock_path(data_dir: str, seat: str, session_id: str) -> str:
    return os.path.join(data_dir, f"wake-{seat}-{_sid_key(session_id)}.lock")


def told_mark_path(data_dir: str, seat: str, session_id: str) -> str:
    """The highest message id this session has been told about, by a wake or a block."""
    return os.path.join(data_dir, f"told-{seat}-{_sid_key(session_id)}.json")


def read_told_mark(path: str) -> int:
    try:
        with open(path, encoding="utf-8") as f:
            value = json.load(f).get("max_id")
    except (OSError, ValueError, AttributeError, RecursionError):
        return 0
    return value if type(value) is int and value > 0 else 0


def record_told(path: str, ids: list[int]) -> None:
    """Raise the session's told mark to max(ids). Best effort: a failed write only means
    the next arm may repeat a notice once."""
    if not ids:
        return
    try:
        mark = max(max(ids), read_told_mark(path))
        os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
        tmp = f"{path}.{os.getpid()}.tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump({"max_id": mark}, f)
        os.replace(tmp, path)
    except OSError:
        pass


def try_lock(path: str) -> tuple[bool, Optional[int]]:
    """Take an exclusive OS lock on ``path`` without waiting. The OS drops it on exit.

    (False, None) means another process holds it. Raises OSError when the lock file
    cannot be created at all.
    """
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    fd = os.open(path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        if os.name == "nt":
            import msvcrt

            msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        return False, None
    return True, fd


def release_lock(fd: Optional[int]) -> None:
    if fd is None:
        return
    try:
        if os.name == "nt":
            import msvcrt

            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        else:
            import fcntl

            fcntl.flock(fd, fcntl.LOCK_UN)
    except OSError:
        pass
    finally:
        os.close(fd)


def run_waiter(argv: list[str], timeout: float) -> int:
    """Run the waiter with its output discarded; this script never forwards it."""
    try:
        return subprocess.run(
            argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
        ).returncode
    except subprocess.TimeoutExpired:
        return EW_MAX_WAIT
    except OSError:
        return -1


def _waiter_cursor_path(cfg: Config) -> str:
    """The waiter's cursor file, as agent-bus-exit-wake derives it from --seat/--bus-dir."""
    bus_dir = cfg.bus_dir or os.path.join(os.path.expanduser("~"), ".agent-bus")
    return os.path.join(bus_dir, f"buswake-{cfg.seat}.cursor.json")


def _data_dir(env: Mapping[str, str]) -> str:
    return _get(env, "CLAUDE_PLUGIN_DATA") or os.path.join(
        os.path.expanduser("~"), ".agent-bus", "claude-code-plugin"
    )


def _confirm_unread(
    cfg: Config,
    fetch: Fetch,
    sleep: Callable[[float], None],
    clock: Callable[[], float],
    end: float,
    read_mark: Callable[[], int] = lambda: 0,
) -> Optional[tuple[list[int], bool]]:
    """The unread check after a wake, retried with backoff while the bus fails it.

    The waiter saved its cursor past the line that woke it before exiting 0, and a waiter
    that exits 6 may follow a holder that did the same. Re-arming on a failed check would
    start past that line and strand its mail, so the check is retried until it answers.
    None means the budget ran out first.
    """
    pause = CONFIRM_RETRY_FIRST_S
    while True:
        mark = read_mark()
        try:
            ids, truncated = fetch(cfg, since_id=mark)
        except (BusUnavailable, BusReplyError):
            pass
        else:
            final_mark = max(mark, read_mark())
            filtered = [i for i in ids if i > final_mark]
            if filtered or not truncated or final_mark <= mark:
                return filtered, truncated
            # The mark advanced across an entire full page during fetch(); newer ids may
            # sit past the page boundary, so re-query above final_mark immediately.
            if end - clock() - BUS_TIMEOUT_S <= 0:
                return None
            continue
        left = end - clock() - BUS_TIMEOUT_S
        if left <= 0:
            return None
        sleep(min(pause, left))
        pause = min(pause * 2, CONFIRM_RETRY_MAX_S)


def _waiter_args(exe: str, cfg: Config, wait_s: float) -> list[str]:
    argv = [exe, "--seat", cfg.seat, "--bus-url", cfg.bus_url]
    if cfg.bus_dir:
        # One token: a separate value that starts with "-" would parse as an option.
        argv += [f"--bus-dir={cfg.bus_dir}"]
    # The hook confirms unread IDs itself. The waiter's default checks call the bus
    # and the broadcast filter also fetches subjects.
    argv += [
        "--owner-pid", str(os.getpid()), "--max-wait", f"{wait_s:.0f}",
        "--no-exit-summary", "--no-ack-filter", "--no-broadcast-filter",
    ]
    return argv


def wake(
    raw: bytes,
    env: Mapping[str, str],
    budget: float,
    run_waiter: Callable[[list[str], float], int] = run_waiter,
    fetch: Fetch = unread_ids,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
) -> tuple[int, str]:
    """(exit code, stderr text). Exit 2 wakes the session; anything else does not."""
    end = clock() + max(0.0, budget)
    try:
        cfg = load_config(env)
    except ConfigError as exc:
        return 0, f"agent-bus wake: {exc}; not armed"
    if cfg is None:
        return 0, "agent-bus wake: no seat configured; not armed"
    if not WAITER_SEAT_RE.fullmatch(cfg.seat):
        return 0, (
            "agent-bus wake: agent-bus-exit-wake accepts only seat names of 2 to 41 "
            "lowercase letters, digits and hyphens; idle wake not armed (the Stop guard "
            "still applies)"
        )
    exe = _get(env, "AGENT_BUS_EXIT_WAKE") or shutil.which("agent-bus-exit-wake")
    if not exe:
        return 0, "agent-bus wake: agent-bus-exit-wake not found on PATH; not armed"
    try:
        sid = str(_payload(raw).get("session_id") or "no-session")
    except (UnicodeError, ValueError):
        sid = "no-session"
    try:
        held, fd = try_lock(session_lock_path(_data_dir(env), cfg.seat, sid))
    except OSError as exc:  # e.g. CLAUDE_PLUGIN_DATA names a file
        return (
            0,
            f"agent-bus wake: cannot create the session lock ({type(exc).__name__}); not armed",
        )
    if not held:
        return 0, "agent-bus wake: this session already has a wake hook running"

    def pause(seconds: float) -> None:
        # Never into the margin: the session lock must be free by the budget's end, or a
        # wake hook started by the next stop finds it held and does not arm.
        room = end - clock() - WAKE_MARGIN_S
        if room > 0:
            sleep(min(seconds, room))

    told = told_mark_path(_data_dir(env), cfg.seat, sid)

    def wake_session(ids: list[int], truncated: bool) -> tuple[int, str]:
        record_told(told, ids)
        return 2, describe(cfg.seat, ids, truncated)

    # Mail already unread when the hook arms wakes the session at least once per id: the
    # check below wakes on any unread id above this session's told mark. It does not wake
    # on every unread id, because mail the session leaves unacked would then wake it at
    # every stop, a loop. The waiter cannot cover this mail: with no cursor yet, its first
    # poll starts at the end of the log and skips a line written just before it. So when
    # there is no cursor, a short first run saves one, and the check runs after it; the
    # check covers what came before the cursor and the waiter what comes after.
    cursor_path = _waiter_cursor_path(cfg)
    primed = os.path.exists(cursor_path)
    prime_runs = 0
    checked = False
    try:
        while True:
            left = end - clock() - WAKE_MARGIN_S
            if left <= 1:
                return 0, "agent-bus wake: budget spent; not armed until the next stop"
            if primed and not checked:
                checked = True
                mark = read_told_mark(told)
                try:
                    # Only ids above the mark: the server pages oldest first, so a full
                    # page of ids the session was already told about would hide a newer one.
                    ids, truncated = fetch(cfg, since_id=mark)
                except (BusUnavailable, BusReplyError):
                    ids, truncated = [], False  # the waiter and the Stop guard still cover it
                ids = [i for i in ids if i > mark]
                if ids:
                    return wake_session(ids, truncated)
            priming = not primed
            wait_s = min(left, ARM_PRIME_S) if priming else left
            argv = _waiter_args(exe, cfg, wait_s)
            rc = run_waiter(argv, wait_s + WAKE_MARGIN_S / 2)
            if priming:
                # Done only once the waiter has saved a cursor: a waiter that could not
                # save one (a storage error) would start the next run at the log's end too.
                # After PRIME_TRIES runs, go on anyway; the Stop guard still reports mail.
                prime_runs += 1
                primed = os.path.exists(cursor_path) or prime_runs >= PRIME_TRIES
            if rc in (EW_WOKE, EW_HANDOVER):
                # The waiter woke (or took over from one that did). Wake the session only
                # when the bus confirms unread directed mail above the told mark; otherwise
                # keep waiting (an urgent broadcast or stale line must not re-announce old mail).
                answer = _confirm_unread(
                    cfg, fetch, sleep, clock, end, read_mark=lambda: read_told_mark(told)
                )
                if answer is None:
                    return 0, (
                        "agent-bus wake: the waiter woke but the bus did not answer the "
                        "unread check before the budget ran out; not armed until the next stop"
                    )
                ids, truncated = answer
                checked = True  # this check also covered any mail there was at arm
                if ids:
                    return wake_session(ids, truncated)
                pause(WAKE_RETRY_PAUSE_S)
            elif rc == EW_WATCHER_DEAD:
                pause(NO_POLLER_PAUSE_S)  # no live poller yet; it may start later
            elif rc == EW_MAX_WAIT:
                if priming:
                    continue  # the cursor is saved; now the check on arm, then the real wait
                return 0, "agent-bus wake: max wait elapsed; not armed until the next stop"
            else:
                return 0, f"agent-bus wake: agent-bus-exit-wake exited {rc}; not armed"
    finally:
        release_lock(fd)


# ---------------------------------------------------------------- entry point


def _stdin_bytes() -> bytes:
    buf = getattr(sys.stdin, "buffer", None)
    data = buf.read() if buf is not None else sys.stdin.read()
    return data if isinstance(data, bytes) else data.encode("utf-8")


def main(argv: Optional[list[str]] = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    try:
        raw = _stdin_bytes()
    except (OSError, ValueError):
        raw = b""
    if args[:1] == ["stop"]:
        out = stop_guard(raw, os.environ)
        if out is not None:
            sys.stdout.write(json.dumps(out) + "\n")
        return 0
    if args[:1] == ["wake"]:
        budget = 3600.0
        if "--budget" in args:
            try:
                budget = float(args[args.index("--budget") + 1])
            except (IndexError, ValueError):
                return 0
        rc, msg = wake(raw, os.environ, budget)
        if msg:
            sys.stderr.write(msg + "\n")
        return rc
    sys.stderr.write("usage: bus_hook.py stop | wake --budget SECONDS\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
