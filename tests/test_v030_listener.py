# SPDX-License-Identifier: Apache-2.0
"""v0.3.0 managed listener: proof wire format, pre-ASGI HTTP/1.1 admission, the proof
responder, the managed lifespan wrapper and the clean signal stop.

Every server here is a real ``uvicorn.Server`` on a real loopback socket; every client is a
raw OS socket or the reference client in this file. "Zero dispatch" is measured three ways:
no HTTP scope reached the application, no ``run_asgi`` task was created on the server loop,
and the SQLite audit table did not gain a row.

The file is self-contained: the stub bus, the server harness and a reference client live
here so that it needs no shared fixtures. The reference client carries its own second
implementation of the pin and tag derivation, which the production encoders are checked
against. Set ``V030_LISTENER_LOOP`` to ``selector``, ``proactor``, ``asyncio`` or
``uvloop`` to run the servers on another event loop; the default is the managed runner.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import dataclasses
import hashlib
import hmac
import inspect
import json
import os
import queue
import random
import re
import secrets
import select
import signal
import socket
import sqlite3
import struct
import subprocess
import sys
import threading
import time
import types
from collections import Counter
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import pytest
import uvicorn
import uvicorn.protocols.http.h11_impl as h11_impl

from agent_bus_mcp import _h11_admission as adm
from agent_bus_mcp import _listener as lst
from agent_bus_mcp import _proof as wire

LOOP_ENV = "V030_LISTENER_LOOP"

# ------------------------------------------------------------ reference client ----
# A proof attempt that ends in HTTP 429, or in a close/reset before any response byte, is
# ``listener_overloaded`` and is retried with bounded backoff inside the caller's deadline;
# no Authorization byte has been sent at that point. Every other proof failure is
# ``listener_unverified`` at once. Before a request is formatted for an idle proven socket
# the socket is probed for peer close. Every byte written is kept in ``sent``.
EXIT_FAILED = 1
EXIT_REFUSED = 2

OVERALL_DEADLINE_S = 45.0
PROOF_DEADLINE_S = 2.0
BACKOFF_S = (0.1, 0.2, 0.4, 0.8, 1.6, 2.0)  # the last value repeats
MAX_HEAD = 8192
MAX_HEAD_LINES = 64
MAX_PROOF_BODY = 1024
MAX_MCP_BODY = 8 * 1024 * 1024

PIN_LABEL = b"agent-bus/listener-pin/v1"
PROOF_LABEL = b"agent-bus/listener-proof/v1"


class ClientError(Exception):
    def __init__(self, code: str, detail: str, *, exit_code: int, retryable: bool = False) -> None:
        super().__init__(f"{code}: {detail}")
        self.code, self.detail, self.exit_code, self.retryable = (
            code,
            detail,
            exit_code,
            retryable,
        )


class _NoReply(Exception):
    """The connection ended, or failed, before one response byte arrived."""


class _Silent(socket.timeout):
    """The deadline passed before one response byte arrived."""


def b64u(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _lp(raw: bytes) -> bytes:
    return len(raw).to_bytes(2, "big") + raw


def derive_pin(bik: bytes, key_id: str) -> bytes:
    return hmac.new(bik, PIN_LABEL + b"\x00" + key_id.encode("ascii"), hashlib.sha256).digest()


def compute_tag(
    pin: bytes,
    *,
    key_id: str,
    client_nonce: bytes,
    server_nonce: bytes,
    instance_id: str,
    bus_epoch: str,
    bound: str,
) -> bytes:
    message = (
        PROOF_LABEL
        + b"\x00"
        + _lp(key_id.encode("ascii"))
        + _lp(client_nonce)
        + _lp(server_nonce)
        + _lp(bytes.fromhex(instance_id))
        + _lp(bytes.fromhex(bus_epoch))
        + _lp(bound.encode("ascii"))
    )
    return hmac.new(pin, message, hashlib.sha256).digest()


def overloaded(detail: str) -> ClientError:
    return ClientError("listener_overloaded", detail, exit_code=EXIT_FAILED, retryable=True)


def unverified(detail: str) -> ClientError:
    return ClientError("listener_unverified", detail, exit_code=EXIT_REFUSED)


class ManagedClient:
    def __init__(
        self,
        bound: str,
        *,
        key_id: str,
        pin: bytes,
        bik_gen: int,
        token: str,
        bus_epoch: str,
        overall_deadline_s: float = OVERALL_DEADLINE_S,
        probe_before_dispatch: bool = True,
        backoff: tuple[float, ...] = BACKOFF_S,
        sleep: Callable[[float], None] = time.sleep,
        silent_timeout: str = "unverified",
    ) -> None:
        # What a proof deadline with zero response bytes means. "unverified" is plan
        # section 5.3 as written; "overloaded" treats it like a close before any byte.
        if silent_timeout not in ("unverified", "overloaded"):
            raise ValueError(silent_timeout)
        self.silent_timeout = silent_timeout
        host, _, port = bound.rpartition(":")
        self.bound, self.addr = bound, (host, int(port))
        self.key_id, self.pin, self.bik_gen, self.token, self.bus_epoch = (
            key_id,
            pin,
            bik_gen,
            token,
            bus_epoch,
        )
        self.overall_deadline_s, self.probe, self.backoff, self._sleep = (
            overall_deadline_s,
            probe_before_dispatch,
            backoff,
            sleep,
        )
        self.sock: socket.socket | None = None
        self._proven: socket.socket | None = None
        self.serial = 0
        self.stats: Counter[str] = Counter()
        self.trace: list[str] = []
        self.sent: list[tuple[int, bytes]] = []  # (connection serial, bytes written)
        self.local_ports: list[int] = []
        self._next_id = 0

    # ------------------------------------------------------------------- plumbing ----
    def close(self) -> None:
        sock, self.sock, self._proven = self.sock, None, None
        if sock is not None:
            with contextlib.suppress(OSError):
                sock.close()

    def authorization_bytes_sent(self) -> int:
        return sum(chunk.lower().count(b"authorization") for _, chunk in self.sent)

    def _write(self, data: bytes) -> None:
        assert self.sock is not None
        self.sent.append((self.serial, data))
        self.sock.sendall(data)

    def _read_reply(self, deadline: float, max_body: int) -> tuple[int, dict[bytes, bytes], bytes]:
        """One response with a bounded head and one Content-Length. ``_NoReply`` when the
        peer ended the connection before any byte; ``ValueError`` for anything malformed."""
        assert self.sock is not None
        buf = bytearray()
        while b"\r\n\r\n" not in buf:
            if len(buf) > MAX_HEAD:
                raise ValueError("response head too large")
            chunk = self._recv(deadline, got_bytes=bool(buf))
            buf += chunk
        head, _, rest = bytes(buf).partition(b"\r\n\r\n")
        lines = head.split(b"\r\n")
        if len(head) + 4 > MAX_HEAD or len(lines) > MAX_HEAD_LINES:
            raise ValueError("response head too large")
        parts = lines[0].split(b" ", 2)
        if len(parts) < 2 or parts[0] != b"HTTP/1.1" or not parts[1].isdigit():
            raise ValueError("bad status line")
        headers: dict[bytes, bytes] = {}
        for line in lines[1:]:
            name, sep, value = line.partition(b":")
            if not sep or name.lower() in headers:
                raise ValueError("bad or duplicate response field")
            headers[name.lower()] = value.strip()
        length = headers.get(b"content-length", b"")
        if not length.isdigit() or b"transfer-encoding" in headers or int(length) > max_body:
            raise ValueError("response framing")
        body = bytearray(rest)
        while len(body) < int(length):
            body += self._recv(deadline, got_bytes=True)
        if len(body) != int(length):
            raise ValueError("bytes after the response")
        return int(parts[1]), headers, bytes(body)

    def _recv(self, deadline: float, *, got_bytes: bool) -> bytes:
        assert self.sock is not None
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise (socket.timeout if got_bytes else _Silent)("deadline")
        self.sock.settimeout(remaining)
        try:
            chunk = self.sock.recv(65536)
        except TimeoutError as exc:
            if got_bytes:
                raise
            raise _Silent("deadline") from exc
        except OSError as exc:
            if got_bytes:
                raise ValueError(f"connection failed mid-response: {type(exc).__name__}") from exc
            raise _NoReply(type(exc).__name__) from exc
        if not chunk:
            if got_bytes:
                raise ValueError("connection closed mid-response")
            raise _NoReply("eof")
        return chunk

    # ---------------------------------------------------------------------- proof ----
    def _connect_and_prove(self, limit: float, *, prior_overload: bool = False) -> None:
        """One socket, one absolute 2 s deadline (never past ``limit``), classified outcome."""
        self.close()
        proof_deadline = time.monotonic() + PROOF_DEADLINE_S
        deadline = min(proof_deadline, limit)
        try:
            self.sock = socket.create_connection(
                self.addr, timeout=max(0.001, deadline - time.monotonic())
            )
        except (TimeoutError, ConnectionResetError, ConnectionAbortedError) as exc:
            # Reset or no handshake before the deadline: the listener exists and shed the
            # connection before any byte was exchanged (measured: 2 of 60 resets at accept
            # surface here on Linux instead of on the first read).
            self.serial += 1
            raise overloaded(f"connect: {type(exc).__name__}") from exc
        except OSError as exc:
            raise ClientError("bus_unreachable", type(exc).__name__, exit_code=EXIT_FAILED) from exc
        self.serial += 1
        self.stats["connections_opened"] += 1
        self.local_ports.append(self.sock.getsockname()[1])
        client_nonce = secrets.token_bytes(32)
        body = json.dumps(
            {
                "v": 1,
                "key_id": self.key_id,
                "bik_gen": self.bik_gen,
                "client_nonce": client_nonce.hex(),
            },
            separators=(",", ":"),
        ).encode("ascii")
        request = (
            b"POST /listener-proof HTTP/1.1\r\nhost: " + self.bound.encode("ascii") + b"\r\n"
            b"content-type: application/json\r\ncontent-length: "
            + str(len(body)).encode("ascii")
            + b"\r\n\r\n"
            + body
        )
        self.trace.append(f"conn{self.serial}:proof")
        try:
            # a refusal may already be waiting; the read decides
            with contextlib.suppress(OSError):
                self._write(request)
            status, headers, reply = self._read_reply(deadline, MAX_PROOF_BODY)
        except _NoReply as exc:
            self.close()
            raise overloaded(f"closed before any response byte ({exc})") from exc
        except _Silent as exc:
            self.close()
            if self.silent_timeout == "overloaded" or (prior_overload and limit < proof_deadline):
                raise overloaded("no response byte within 2 s") from exc
            raise unverified("no proof within 2 s") from exc
        except TimeoutError as exc:
            self.close()
            if prior_overload and limit < proof_deadline:
                raise overloaded("caller deadline expired during overload retry") from exc
            raise unverified("incomplete proof within 2 s") from exc
        except ValueError as exc:
            self.close()
            raise unverified(str(exc)) from exc
        if status == 429:
            self.close()
            raise overloaded("HTTP 429 at admission")
        try:
            self._verify_proof(status, headers, reply, client_nonce)
        except ValueError as exc:
            self.close()
            raise unverified(str(exc)) from exc
        self._proven = self.sock
        self.stats["proofs_ok"] += 1

    def _verify_proof(
        self,
        status: int,
        headers: dict[bytes, bytes],
        reply: bytes,
        client_nonce: bytes,
    ) -> None:
        if status != 200:
            raise ValueError(f"proof status {status}")
        if b"close" in headers.get(b"connection", b"").lower():
            raise ValueError("close indication on the proof response")
        doc = json.loads(reply)
        if type(doc) is not dict or set(doc) != {
            "v",
            "server_nonce",
            "instance_id",
            "bus_epoch",
            "bound",
            "tag",
        }:
            raise ValueError("proof field set")
        if doc["bound"] != self.bound:
            raise ValueError("wrong bound")
        if doc["bus_epoch"] != self.bus_epoch:
            raise ValueError("wrong epoch")
        expected = compute_tag(
            self.pin,
            key_id=self.key_id,
            client_nonce=client_nonce,
            server_nonce=bytes.fromhex(doc["server_nonce"]),
            instance_id=doc["instance_id"],
            bus_epoch=doc["bus_epoch"],
            bound=doc["bound"],
        )
        if not hmac.compare_digest(b64u(expected), str(doc["tag"])):
            raise ValueError("bad tag")

    def _ready(self, deadline: float) -> None:
        """proof (retried only for overload) -> whoami -> tools/list, all on one socket."""
        attempt = 0
        while True:
            try:
                self._connect_and_prove(deadline, prior_overload=attempt > 0)
                break
            except ClientError as exc:
                if not exc.retryable:
                    raise
                delay = self.backoff[min(attempt, len(self.backoff) - 1)]
                if time.monotonic() + delay >= deadline:
                    raise
                self.stats["overload_retries"] += 1
                self.trace.append(f"conn{self.serial}:overloaded")
                self._sleep(delay)
                attempt += 1
        who = self._mcp("tools/call", {"name": "whoami", "arguments": {}}, deadline, label="whoami")
        if who.get("structuredContent", {}).get("key_id") != self.key_id:
            self.close()
            raise ClientError("whoami_mismatch", "identity", exit_code=EXIT_REFUSED)
        self._mcp("tools/list", {}, deadline, label="tools/list")
        self.stats["readiness_cycles"] += 1

    # ------------------------------------------------------------------- business ----
    def _mcp(
        self, method: str, params: dict[str, Any], deadline: float, *, label: str
    ) -> dict[str, Any]:
        """One authorized request. Written at most once; a failure after the write starts is
        ``upstream_connection_lost`` with unknown outcome."""
        if self.sock is None or self._proven is not self.sock:
            raise unverified("socket did not pass the listener proof")
        self._next_id += 1
        payload = json.dumps(
            {"jsonrpc": "2.0", "id": self._next_id, "method": method, "params": params},
            separators=(",", ":"),
        ).encode("utf-8")
        request = (
            b"POST /mcp HTTP/1.1\r\nhost: " + self.bound.encode("ascii") + b"\r\n"
            b"authorization: Bearer " + self.token.encode("ascii") + b"\r\n"
            b"content-type: application/json\r\ncontent-length: "
            + str(len(payload)).encode("ascii")
            + b"\r\n\r\n"
        )
        self.trace.append(f"conn{self.serial}:{label}")
        try:
            self._write(request + payload)
            status, _headers, reply = self._read_reply(deadline, MAX_MCP_BODY)
        except (OSError, ValueError, _NoReply) as exc:
            self.close()
            self.stats["upstream_connection_lost"] += 1
            raise ClientError(
                "upstream_connection_lost",
                f"{label}: {type(exc).__name__}: {exc}",
                exit_code=EXIT_FAILED,
            ) from exc
        if status != 200:
            self.close()
            raise ClientError("upstream_status", f"{label}: {status}", exit_code=EXIT_FAILED)
        return json.loads(reply)["result"]

    def _peer_closed(self) -> bool:
        """True when the idle socket shows EOF, an error, or bytes nobody asked for."""
        sock = self.sock
        if sock is None:
            return True
        try:
            readable, _w, broken = select.select([sock], [], [sock], 0)
            if not readable and not broken:
                return False
            sock.settimeout(0.001)
            sock.recv(1, socket.MSG_PEEK)
        except (OSError, ValueError):
            pass
        return True

    def call(self, tool: str, arguments: dict[str, Any] | None = None) -> dict[str, Any]:
        deadline = time.monotonic() + self.overall_deadline_s
        if self.sock is not None and self.probe and self._peer_closed():
            self.stats["idle_reconnects"] += 1
            self.trace.append(f"conn{self.serial}:peer_closed_before_dispatch")
            self.close()
        if self.sock is None:
            self._ready(deadline)
        self.stats["business_dispatches"] += 1
        return self._mcp(
            "tools/call",
            {"name": tool, "arguments": arguments or {}},
            deadline,
            label=f"call:{tool}",
        )


# ----------------------------------------------------- stub bus and server harness ----
KEY_ID = "k-seat-a"
BIK_GEN = 1
TOKEN = "tok-" + "t" * 40
MIB4 = 4 * 1024 * 1024


def wait_for(condition: Callable[[], Any], timeout: float = 5.0, what: str = "condition") -> None:
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if condition():
            return
        time.sleep(0.005)
    raise AssertionError(f"timed out waiting for {what}")


def make_exclusive_listener(backlog: int = 32, sock_class: type = socket.socket) -> socket.socket:
    """The production binder, or the same options on a socket subclass a test spies on."""
    if sock_class is socket.socket:
        return lst.open_listener("127.0.0.1", 0, backlog=backlog)
    sock = sock_class(socket.AF_INET, socket.SOCK_STREAM)
    if sys.platform == "win32":
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
    else:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    sock.listen(backlog)
    return sock


class BusStubApp:
    """ASGI application standing in for the managed bus, behind the real ``ManagedApp``
    and the real ``ListenerProof``.

    Every HTTP scope that reaches it is appended to ``asgi_calls`` first, so "zero ASGI
    calls" is measured at the application boundary. ``/mcp`` opens a real SQLite database
    and writes one audit row per request, so "zero SQLite access" is a row count and an
    open count. The lifespan installs a task factory that counts Uvicorn's ``run_asgi``
    tasks, which measures "no ASGI task was spawned" directly."""

    def __init__(self, db_path: Path, bound: str) -> None:
        self.db_path, self.bound = db_path, bound
        self.bik = secrets.token_bytes(32)
        self.pin = derive_pin(self.bik, KEY_ID)
        self.bus_epoch = secrets.token_hex(16)
        self.generations: dict[int, bytes] = {BIK_GEN: self.bik}
        self.live_keys = {KEY_ID}
        self.stages: Counter[str] = Counter()
        self.drops = wire.ProofDrops(secrets.token_bytes(16))
        self.asgi_calls: list[tuple[str, str]] = []
        self.peers: list[tuple[str, tuple[str, int]]] = []
        self.run_asgi_tasks = 0
        self.sqlite_opens = 0
        self.proofs_served = 0
        self.authorization_values_seen = 0
        self.hold_proofs = False
        self.stall_s = 0.0  # the next /mcp request blocks the event loop this long, once
        self.admission: Any = None  # set by the harness; None admits every proof
        self.proof_delay = 0.0
        self.release: asyncio.Event | None = None
        self.loop: asyncio.AbstractEventLoop | None = None
        self.loop_class = ""
        self.responder = lst.ListenerProof(
            bound=bound,
            bus_epoch=bytes.fromhex(self.bus_epoch),
            generation_key=self._generation_key,
            key_is_live=self._key_is_live,
            admission=self,
            drops=self.drops,
            offload=self._offload,
        )
        self.instance_id = self.responder.instance_id.hex()
        self.routed = lst.ManagedApp(self._inner, self.responder)
        with sqlite3.connect(self.db_path) as db:
            db.execute("create table audit (n integer primary key, method text, bytes integer)")

    def _generation_key(self, bik_gen: int) -> bytes | None:
        self.stages["generation_lookup"] += 1
        return self.generations.get(bik_gen)

    def _key_is_live(self, key_id: str) -> bool:
        self.stages["key_lookup"] += 1
        return key_id in self.live_keys

    def proof_admitted(self, client: Any) -> bool:
        return self.admission is None or self.admission.proof_admitted(client)

    async def _offload(self, respond: Any, body: bytes) -> tuple[int, bytes]:
        if self.hold_proofs:
            assert self.release is not None
            await self.release.wait()
        if self.proof_delay:
            await asyncio.sleep(self.proof_delay)
        status, wire = await asyncio.to_thread(respond, body)
        self.proofs_served += status == 200
        return status, wire

    def audit_rows(self) -> int:
        with sqlite3.connect(self.db_path) as db:
            return db.execute("select count(*) from audit").fetchone()[0]

    def release_proofs(self) -> None:
        assert self.loop is not None and self.release is not None
        self.loop.call_soon_threadsafe(self.release.set)

    def _task_factory(
        self, loop: asyncio.AbstractEventLoop, coro: Any, **kwargs: Any
    ) -> asyncio.Task[Any]:
        if getattr(coro, "__qualname__", "").endswith("run_asgi"):
            self.run_asgi_tasks += 1
        return asyncio.Task(coro, loop=loop, **kwargs)

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] == "http":
            self.asgi_calls.append((scope["method"], scope["path"]))
            self.peers.append((scope["path"], tuple(scope["client"])))
            if any(name == b"authorization" for name, _ in scope["headers"]):
                self.authorization_values_seen += 1
        await self.routed(scope, receive, send)

    async def _inner(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] == "lifespan":
            await self._lifespan(receive, send)
        elif scope["type"] == "http":
            await self._http(scope, receive, send)

    async def _lifespan(self, receive: Any, send: Any) -> None:
        while True:
            message = await receive()
            if message["type"] == "lifespan.startup":
                self.loop = asyncio.get_running_loop()
                self.loop_class = f"{type(self.loop).__module__}.{type(self.loop).__qualname__}"
                self.release = asyncio.Event()
                self.loop.set_task_factory(self._task_factory)
                await send({"type": "lifespan.startup.complete"})
            else:
                await send({"type": "lifespan.shutdown.complete"})
                return

    async def _http(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["path"] == "/early":  # answers before reading the request body
            await send(
                {
                    "type": "http.response.start",
                    "status": 401,
                    "headers": [(b"content-length", b"0")],
                }
            )
            await send({"type": "http.response.body", "body": b""})
            return
        digest, size, chunks, more = hashlib.sha256(), 0, [], True
        while more:
            message = await receive()
            if message["type"] != "http.request":
                return
            chunk = message.get("body", b"")
            digest.update(chunk)
            size += len(chunk)
            chunks.append(chunk)
            more = message.get("more_body", False)
        body = b"".join(chunks)
        headers = dict(scope["headers"])
        if scope["path"] == "/mcp" and scope["method"] == "POST":
            status, payload = self._mcp(headers, body, size, digest.hexdigest())
            if status != 401 and self.admission is not None:
                self.admission.mark_authenticated(scope["client"])
        else:
            status, payload = 404, b'{"error":"not_found"}'
        await send(
            {
                "type": "http.response.start",
                "status": status,
                "headers": [
                    (b"content-type", b"application/json"),
                    (b"content-length", str(len(payload)).encode("ascii")),
                    (b"cache-control", b"no-store"),
                ],
            }
        )
        await send({"type": "http.response.body", "body": payload})

    def _mcp(
        self, headers: dict[bytes, bytes], body: bytes, size: int, sha: str
    ) -> tuple[int, bytes]:
        if headers.get(b"authorization") != b"Bearer " + TOKEN.encode("ascii"):
            return 401, b'{"error":"unauthorized"}'
        request = json.loads(body)
        if self.stall_s:
            stall, self.stall_s = self.stall_s, 0.0
            time.sleep(stall)  # deliberate: a handler that blocks the loop
        self.sqlite_opens += 1
        with sqlite3.connect(self.db_path) as db:
            # The table is a row counter. A per-commit fsync here blocks the loop for
            # ~14 ms on Linux, and 144 of them starved proofs past 2 s when measured.
            db.execute("pragma synchronous=off")
            db.execute(
                "insert into audit (method, bytes) values (?, ?)",
                (request["method"], size),
            )
        params = request.get("params", {})
        if request["method"] == "tools/list":
            result: dict[str, Any] = {
                "tools": [{"name": name} for name in ("whoami", "echo", "digest")]
            }
        elif params.get("name") == "whoami":
            result = {
                "structuredContent": {
                    "ok": True,
                    "key_id": KEY_ID,
                    "principal": "bus:seat-a",
                },
                "isError": False,
            }
        elif params.get("name") == "digest":
            result = {
                "structuredContent": {"body_len": size, "body_sha256": sha},
                "isError": False,
            }
        else:
            result = {
                "structuredContent": params.get("arguments", {}),
                "isError": False,
            }
        return 200, json.dumps(
            {"jsonrpc": "2.0", "id": request.get("id"), "result": result}
        ).encode("utf-8")


class ServerHarness:
    """A real ``uvicorn.Server`` on a pre-created exclusive loopback socket, in a thread."""

    def __init__(
        self,
        tmp_path: Path,
        *,
        timeout_keep_alive: int | None = 30,
        adapter: bool = True,
        bucket: Any = None,
        sock_class: type = socket.socket,
        backlog: int = 32,
        loop_kind: str | None = None,
        on_lifespan_shutdown: Any = None,
        allow_uncertified_fixture: bool | None = None,
        **policy: Any,
    ) -> None:
        if allow_uncertified_fixture is None:  # a stub bus has no store to certify
            allow_uncertified_fixture = on_lifespan_shutdown is None
        self.loop_kind = loop_kind or os.environ.get(LOOP_ENV, "managed")
        self.sock = make_exclusive_listener(sock_class=sock_class)
        self.port = self.sock.getsockname()[1]
        self.bound = lst.bound_authority(self.sock)
        self.app = BusStubApp(tmp_path / f"bus-{self.port}.db", self.bound)
        self.admission = adm.Admission(
            adm.AdmissionPolicy(expected_host=self.bound.encode("ascii"), **policy),
            bucket=bucket,
            drops=self.app.drops,
        )
        self.exit_status: int | None = None
        self.lifespan: lst.ManagedLifespan | None = None
        loop = self.loop_kind if self.loop_kind in ("asyncio", "uvloop") else "auto"
        if adapter:
            self.app.admission = self.admission
            self.server, self.lifespan = lst.build_managed_server(
                self.app,
                self.admission,
                timeout_keep_alive=timeout_keep_alive,
                backlog=backlog,
                on_lifespan_shutdown=on_lifespan_shutdown,
                allow_uncertified_fixture=allow_uncertified_fixture,
                loop=loop,
            )
        else:  # control: Uvicorn's own H11Protocol, no admission
            keep_alive = (
                {} if timeout_keep_alive is None else {"timeout_keep_alive": timeout_keep_alive}
            )
            self.server = uvicorn.Server(
                uvicorn.Config(
                    self.app,
                    http="h11",
                    ws="none",
                    access_log=False,
                    lifespan="on",
                    interface="asgi3",
                    log_config=None,
                    loop=loop,
                    **keep_alive,
                )
            )
        self.config = self.server.config
        self.thread = threading.Thread(target=self._run, daemon=True)

    def _run(self) -> None:
        """``managed`` (default) is the production entry point. ``selector`` and ``proactor``
        force a Windows loop for the control runs; other values go to ``Server.run``."""
        if self.loop_kind == "managed":
            certification_ok = None if self.lifespan is None else self.lifespan.certification_ok
            self.exit_status = adm.run_managed_server(
                self.server, self.sock, certification_ok=certification_ok
            )
        elif self.loop_kind in ("selector", "proactor"):
            factory = (
                asyncio.SelectorEventLoop
                if self.loop_kind == "selector"
                else asyncio.ProactorEventLoop
            )
            with asyncio.Runner(loop_factory=factory) as runner:
                runner.run(self.server.serve(sockets=[self.sock]))
        else:
            self.server.run(sockets=[self.sock])

    def start(self) -> ServerHarness:
        self.thread.start()
        wait_for(lambda: self.server.started, 10, "server start")
        return self

    def stop(self) -> None:
        self.server.should_exit = True
        self.thread.join(15)
        assert not self.thread.is_alive(), "server thread did not stop"
        self.sock.close()

    @property
    def slots(self) -> adm.SlotCounter:
        return self.admission.slots

    def client(self, **kwargs: Any) -> ManagedClient:
        return ManagedClient(
            self.bound,
            key_id=KEY_ID,
            pin=self.app.pin,
            bik_gen=BIK_GEN,
            token=TOKEN,
            bus_epoch=self.app.bus_epoch,
            **kwargs,
        )


# ------------------------------------------------------------------ raw socket side ----
@dataclass
class Reply:
    status: int
    headers: dict[bytes, bytes]
    body: bytes


def connect(port: int, timeout: float = 5.0) -> socket.socket:
    sock = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return sock


def proof_body(pad_to: int | None = None) -> bytes:
    body = json.dumps(
        {
            "v": 1,
            "key_id": KEY_ID,
            "bik_gen": BIK_GEN,
            "client_nonce": secrets.token_hex(32),
        },
        separators=(",", ":"),
    ).encode("ascii")
    return body if pad_to is None else body + b" " * (pad_to - len(body))


def proof_request(
    bound: str,
    body: bytes | None = None,
    *,
    method: str = "POST",
    target: str = "/listener-proof",
    version: str = "HTTP/1.1",
    host: str | None = "",
    extra: tuple[str, ...] = (),
    content_length: int | None = None,
    content_type: str | None = "application/json",
    head_size: int | None = None,
    head_lines: int | None = None,
) -> bytes:
    """A proof request; ``head_size``/``head_lines`` pad the head to an exact size."""
    body = proof_body() if body is None else body
    lines = [f"{method} {target} {version}"]
    if host is not None:
        lines.append(f"host: {host or bound}")
    if content_type is not None:
        lines.append(f"content-type: {content_type}")
    lines.append(f"content-length: {len(body) if content_length is None else content_length}")
    lines.extend(extra)
    if head_lines is not None:
        lines.extend(f"x-pad-{n}: 1" for n in range(head_lines - len(lines)))
    if head_size is not None:
        base = len("\r\n".join(lines)) + 4
        lines.append("x-fill: " + "f" * (head_size - base - len("\r\nx-fill: ")))
    head = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")
    assert head_size is None or len(head) == head_size, (len(head), head_size)
    assert head_lines is None or head_size is not None or len(lines) == head_lines
    return head + body


def mcp_request(
    bound: str, method: str, params: dict[str, Any], *, token: str | None = TOKEN
) -> bytes:
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(
        "utf-8"
    )
    auth = f"authorization: Bearer {token}\r\n" if token is not None else ""
    head = f"POST /mcp HTTP/1.1\r\nhost: {bound}\r\n{auth}content-type: application/json\r\ncontent-length: {len(payload)}\r\n\r\n"
    return head.encode("ascii") + payload


def read_reply(sock: socket.socket, timeout: float = 5.0) -> Reply:
    sock.settimeout(timeout)
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(65536)
        if not chunk:
            raise ConnectionError(f"EOF before a full response head: {buf!r}")
        buf += chunk
    head, _, body = buf.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    headers = {
        name.lower(): value.strip()
        for name, _, value in (line.partition(b":") for line in lines[1:])
    }
    need = int(headers.get(b"content-length", b"0"))
    while len(body) < need:
        chunk = sock.recv(65536)
        if not chunk:
            raise ConnectionError("EOF inside a response body")
        body += chunk
    assert len(body) == need, "bytes after the response"
    return Reply(int(lines[0].split(b" ")[1]), headers, body)


def read_to_end(sock: socket.socket, timeout: float = 6.0) -> tuple[bytes, str, float]:
    """Everything until the peer ends the connection: (bytes, 'eof'|'reset'|'timeout', seconds)."""
    start = time.monotonic()
    sock.settimeout(timeout)
    data, how = b"", "eof"
    try:
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            data += chunk
    except TimeoutError:
        how = "timeout"
    except OSError:
        how = "reset"
    return data, how, time.monotonic() - start


def status_of(raw: bytes) -> int | None:
    parts = raw.split(b"\r\n", 1)[0].split(b" ")
    return (
        int(parts[1]) if len(parts) > 1 and parts[0] == b"HTTP/1.1" and parts[1].isdigit() else None
    )


def exchange(port: int, request: bytes) -> tuple[int | None, bytes, str]:
    """Send one request on a new socket and read until the server ends the connection."""
    with connect(port) as sock:
        with contextlib.suppress(OSError):
            sock.sendall(request)
        raw, how, _ = read_to_end(sock)
    return status_of(raw), raw, how


DEADLINE_WINDOW = (1.7, 2.5)


# ------------------------------------------------------------------------ fixtures ----
@pytest.fixture
def record(request):
    """``record(name, value)`` attaches a measurement to the test's report properties."""

    def _record(name, value):
        request.node.user_properties.append((name, value))

    return _record


@pytest.fixture
def server_factory(tmp_path):
    made: list[ServerHarness] = []

    def make(**kwargs):
        server = ServerHarness(tmp_path, **kwargs).start()
        made.append(server)
        return server

    yield make
    for server in made:
        server.stop()
        snap = server.admission.snapshot()
        assert snap["in_use"] == 0, snap
        assert snap["acquired_total"] == snap["released_total"], snap
        assert snap["underflows"] == 0 and snap["lingering"] == 0, snap
        assert snap["unauthenticated"] == 0 and snap["tracked_peers"] == 0, snap


@pytest.fixture
def server(server_factory):
    return server_factory()


def dispatch_counts(server):
    app = server.app
    return {
        "asgi_calls": len(app.asgi_calls),
        "run_asgi_tasks": app.run_asgi_tasks,
        "sqlite_opens": app.sqlite_opens,
        "audit_rows": app.audit_rows(),
    }


ZERO = {"asgi_calls": 0, "run_asgi_tasks": 0, "sqlite_opens": 0, "audit_rows": 0}


def reason_of(raw: bytes) -> str:
    return json.loads(raw.split(b"\r\n\r\n", 1)[1])["error"]


class EmptyBucket:
    def take(self) -> bool:
        return False


class FakeClock:
    def __init__(self) -> None:
        self.t = 1000.0

    def now(self) -> float:
        return self.t


# ------------------------------------------------------------------- startup seam ----
def mutant_base(pattern: str | None = None, replacement: str = "") -> type:
    """Uvicorn's H11Protocol re-built from its own source with one edit, as a later release
    that renamed or rewired a hook would look."""
    source = inspect.getsource(h11_impl)
    if pattern is not None:
        source, hits = re.subn(pattern, replacement, source)
        assert hits >= 1, f"mutation {pattern!r} does not apply to uvicorn {uvicorn.__version__}"
    namespace = {"__name__": "uvicorn.protocols.http.h11_impl_mutant"}
    exec(compile(source, "<h11_impl mutant>", "exec"), namespace)
    return namespace["H11Protocol"]


MUTANTS = [
    ("rename_handle_events", r"\bhandle_events\b", "process_events", "static"),
    (
        "rename_on_response_complete",
        r"\bon_response_complete\b",
        "response_finished",
        "static",
    ),
    (
        "rename_timeout_keep_alive_handler",
        r"\btimeout_keep_alive_handler\b",
        "keep_alive_expired",
        "static",
    ),
    (
        "rename_unset_keepalive",
        r"\b_unset_keepalive_if_required\b",
        "_cancel_keepalive",
        "static",
    ),
    (
        "rename_send_400_response",
        r"\bsend_400_response\b",
        "send_bad_request",
        "static",
    ),
    (
        "rename_connection_made",
        r"\bdef connection_made\b",
        "def connection_opened",
        "static",
    ),
    (
        "rename_connection_lost",
        r"\bdef connection_lost\b",
        "def connection_closed",
        "static",
    ),
    (
        "data_received_new_parameter",
        r"def data_received\(self, data: bytes\)",
        "def data_received(self, data: bytes, flags: int = 0)",
        "static",
    ),
    ("init_renames_app_state", r"\bapp_state\b", "application_state", "static"),
    ("rename_conn_attribute", r"\bself\.conn\b", "self.h11_conn", "dynamic"),
    (
        "rename_keepalive_timer_attribute",
        r"\btimeout_keep_alive_task\b",
        "keepalive_timer",
        "dynamic",
    ),
    (
        "response_callback_bypasses_override",
        r"on_response=self\.on_response_complete",
        "on_response=lambda: H11Protocol.on_response_complete(self)",
        "dynamic",
    ),
    (
        "parser_bypasses_instance_hook",
        r"event = self\.conn\.next_event\(\)",
        "event = h11.Connection.next_event(self.conn)",
        "dynamic",
    ),
    (
        "path_not_percent_decoded",
        r"unquote\(raw_path\.decode\(\"ascii\"\)\)",
        'raw_path.decode("ascii")',
        "dynamic",
    ),
    (
        "protocol_error_not_answered",
        r"except h11\.RemoteProtocolError:",
        "except h11.LocalProtocolError:",
        "dynamic",
    ),
    (
        "keepalive_never_armed",
        r"self\.timeout_keep_alive_task = self\.loop\.call_later\(",
        "self.unused_timer = self.loop.call_later(",
        "dynamic",
    ),
]


def test_seam_selftest_passes_on_this_uvicorn(record):
    start = time.perf_counter()
    report = adm.verify_uvicorn_protocol_seam()
    record("selftest_seconds", round(time.perf_counter() - start, 4))
    record("seam_contract", report)
    assert report["uvicorn"] == uvicorn.__version__
    assert set(report["hooks"]) == set(adm.SEAM_HOOKS) | {"__init__"}


def test_seam_selftest_passes_on_unmodified_rebuilt_source():
    """Positive control for the mutants: the rebuild itself does not trip the self-test."""
    adm.verify_uvicorn_protocol_seam(mutant_base())


@pytest.mark.parametrize("name,pattern,replacement,layer", MUTANTS, ids=[m[0] for m in MUTANTS])
def test_seam_selftest_fails_closed_on_changed_hook(name, pattern, replacement, layer, record):
    base = mutant_base(pattern, replacement)
    try:
        adm._static_seam(base)
        caught_by = "dynamic"
    except adm.SeamError:
        caught_by = "static"
    with pytest.raises(adm.SeamError) as excinfo:
        adm.verify_uvicorn_protocol_seam(base)
    record("caught_by", caught_by)
    record("message", str(excinfo.value)[:200])
    assert caught_by == layer


def test_startup_refuses_a_changed_seam_and_fixed_options(tmp_path):
    base = mutant_base(r"\bhandle_events\b", "process_events")
    admission = adm.Admission(adm.AdmissionPolicy(expected_host=b"127.0.0.1:1"))
    app = BusStubApp(tmp_path / "x.db", "127.0.0.1:1")
    with pytest.raises(adm.SeamError):
        adm.build_config(app, admission, base=base)  # raised before any Server exists
    for option in (
        "http",
        "ws",
        "root_path",
        "proxy_headers",
        "limit_concurrency",
        "access_log",
    ):
        with pytest.raises(ValueError):
            adm.build_config(app, admission, **{option: None})


def test_build_config_sets_keepalive_backlog_and_protocol_explicitly(tmp_path, record):
    admission = adm.Admission(adm.AdmissionPolicy(expected_host=b"127.0.0.1:1"))
    config = adm.build_config(
        BusStubApp(tmp_path / "x.db", "127.0.0.1:1"), admission, lifespan="off"
    )
    config.load()
    default = uvicorn.Config(BusStubApp(tmp_path / "y.db", "127.0.0.1:1"))
    record(
        "uvicorn_defaults",
        {"timeout_keep_alive": default.timeout_keep_alive, "backlog": default.backlog},
    )
    assert (default.timeout_keep_alive, default.backlog) == (5, 2048)
    assert (config.timeout_keep_alive, config.backlog) == (30, 32)
    assert issubclass(config.http_protocol_class, h11_impl.H11Protocol)
    assert config.http_protocol_class._admission is admission
    assert config.ws_protocol_class is None and config.h11_max_incomplete_event_size == 16384


def test_listen_backlog_is_reapplied_by_asyncio_from_config(server_factory, record):
    """asyncio calls listen(config.backlog) on a pre-created socket, so the plan's backlog
    cap has to be the Uvicorn ``backlog`` option; listen(32) on the socket alone is undone."""

    class SpySocket(socket.socket):
        listens: list[tuple] = []

        def listen(self, *args):
            SpySocket.listens.append(args)
            super().listen(*args)

    with_adapter = server_factory(sock_class=SpySocket)
    assert with_adapter.sock.__class__ is SpySocket
    adapter_listens = list(SpySocket.listens)
    SpySocket.listens.clear()
    server_factory(sock_class=SpySocket, adapter=False)
    control_listens = list(SpySocket.listens)
    record("listen_calls_with_build_config", adapter_listens)
    record("listen_calls_plain_uvicorn_default", control_listens)
    record("server_loop", with_adapter.app.loop_class)
    if with_adapter.app.loop_class.startswith("uvloop"):
        # uvloop calls listen inside libuv: the second call is not visible to this spy,
        # so on uvloop the test only shows that nothing is observable from Python.
        assert adapter_listens == control_listens == [(32,)]
        return
    assert adapter_listens == [(32,), (32,)]
    assert control_listens == [(32,), (2048,)]


# ------------------------------------------------------------- ceiling and deadline ----
def test_33rd_silent_socket_is_refused_at_accept(server, record):
    holders = [connect(server.port) for _ in range(32)]
    try:
        wait_for(lambda: server.slots.in_use == 32, what="32 slots")
        start = time.monotonic()
        with connect(server.port) as extra:
            raw, how, _ = read_to_end(extra, 3)
        latency = time.monotonic() - start
        assert status_of(raw) == 429 and reason_of(raw) == "anonymous_ceiling" and how == "eof"
        assert latency < 1.0
        status, raw2, _ = exchange(server.port, proof_request(server.bound))
        assert status == 429 and reason_of(raw2) == "anonymous_ceiling"
        status3, _, _ = exchange(server.port, mcp_request(server.bound, "tools/list", {}))
        assert status3 == 429
        assert (
            server.slots.in_use == 32
            and server.slots.peak == 32
            and server.slots.refused_total == 3
        )
        assert dispatch_counts(server) == ZERO
        record("refusal_latency_s", round(latency, 4))
    finally:
        for sock in holders:
            sock.close()
    wait_for(lambda: server.slots.in_use == 0, what="slots back to 0")
    with connect(server.port) as sock:
        sock.sendall(proof_request(server.bound))
        assert read_reply(sock).status == 200
    record("slots_after", server.admission.snapshot())


def test_ceiling_counts_silent_slow_and_active_proofs_together(server, record):
    server.app.hold_proofs = True
    silent = [connect(server.port) for _ in range(16)]
    slow = [connect(server.port) for _ in range(8)]
    active = [connect(server.port) for _ in range(8)]
    try:
        for sock in slow:
            sock.sendall(b"POST /listener-proof HTTP/1.1\r\nhost: ")
        for sock in active:
            sock.sendall(proof_request(server.bound))
        wait_for(
            lambda: len(server.app.asgi_calls) == 8 and server.slots.in_use == 32,
            what="8 active, 32 slots",
        )
        status, raw, _ = exchange(server.port, b"")
        assert status == 429
        status, raw, _ = exchange(server.port, proof_request(server.bound))
        assert status == 429 and reason_of(raw) == "anonymous_ceiling"
        assert len(server.app.asgi_calls) == 8 and server.app.run_asgi_tasks == 8
        record("at_ceiling", server.admission.snapshot())
        server.app.release_proofs()
        assert [read_reply(sock).status for sock in active] == [200] * 8
        wait_for(lambda: server.slots.in_use == 24, what="8 proof slots released")
        assert (
            server.admission.counts["proof_dispatched"]
            == server.admission.counts["proof_completed"]
            == 8
        )
    finally:
        for sock in silent + slow + active:
            sock.close()
    wait_for(lambda: server.slots.in_use == 0, what="slots back to 0")
    assert server.slots.peak == 32 and server.app.sqlite_opens == 0 and server.app.audit_rows() == 0


def _timed_close(port: int, feed=None) -> dict:
    """Connect, optionally feed bytes from a thread, and time the server's reply and close."""
    start = time.monotonic()
    sock = connect(port)
    sent = {"n": 0}

    def trickle():
        for chunk, pause in feed:
            time.sleep(pause)
            try:
                sock.sendall(chunk)
                sent["n"] += len(chunk)
            except OSError:
                return

    if feed is not None:
        threading.Thread(target=trickle, daemon=True).start()
    sock.settimeout(6)
    data, first, how = b"", None, "eof"
    try:
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            first = first or time.monotonic() - start
            data += chunk
    except TimeoutError:
        how = "timeout"
    except OSError:
        how = "reset"
    closed = time.monotonic() - start
    sock.close()
    return {
        "status": status_of(data),
        "how": how,
        "first_byte_s": round(first or -1, 4),
        "closed_s": round(closed, 4),
        "bytes_sent": sent["n"],
    }


def test_silent_socket_gets_408_and_close_at_two_seconds(server, record):
    results: list[dict] = []
    threads = [
        threading.Thread(target=lambda: results.append(_timed_close(server.port))) for _ in range(5)
    ]
    for thread in threads:
        thread.start()
        time.sleep(0.05)
    wait_for(lambda: server.slots.in_use == 5, what="5 slots held")
    for thread in threads:
        thread.join(10)
    record("samples", results)
    assert len(results) == 5
    for sample in results:
        assert sample["status"] == 408 and sample["how"] == "eof", sample
        assert DEADLINE_WINDOW[0] <= sample["first_byte_s"] <= DEADLINE_WINDOW[1], sample
        assert DEADLINE_WINDOW[0] <= sample["closed_s"] <= DEADLINE_WINDOW[1] + 0.3, sample
    wait_for(lambda: server.slots.in_use == 0, what="slots back to 0")
    snap = server.admission.snapshot()
    record("slots_after", snap)
    assert snap["acquired_total"] == snap["released_total"] == 5 and snap["underflows"] == 0
    assert snap["counts"]["refused:408:deadline"] == 5
    assert dispatch_counts(server) == ZERO


@pytest.mark.parametrize("kind", ["proof_head", "ordinary_head", "proof_body"])
def test_trickled_bytes_do_not_extend_the_deadline(server, record, kind):
    if kind == "proof_head":
        data = proof_request(server.bound)
        feed = [(data[i : i + 1], 0.5) for i in range(12)]
    elif kind == "ordinary_head":
        data = mcp_request(server.bound, "tools/list", {})
        feed = [(data[i : i + 1], 0.5) for i in range(12)]
    else:  # complete head at once, then the body one byte at a time
        data = proof_request(server.bound)
        head, _, body = data.partition(b"\r\n\r\n")
        feed = [(head + b"\r\n\r\n", 0.0)] + [(body[i : i + 1], 0.5) for i in range(12)]
    sample = _timed_close(server.port, feed)
    record("sample", sample)
    assert sample["status"] == 408 and sample["how"] == "eof", sample
    assert DEADLINE_WINDOW[0] <= sample["first_byte_s"] <= DEADLINE_WINDOW[1], sample
    wait_for(lambda: server.slots.in_use == 0, what="slot released")
    assert server.slots.acquired_total == server.slots.released_total == 1
    assert dispatch_counts(server) == ZERO


@pytest.mark.parametrize("how", ["fin", "rst"])
def test_disconnect_before_the_head_completes_releases_the_slot(server, record, how):
    sock = connect(server.port)
    sock.sendall(b"POST /listener-proof HTTP/1.1\r\nhost: " + server.bound.encode()[:5])
    wait_for(lambda: server.slots.in_use == 1, what="slot held")
    if how == "rst":
        sock.setsockopt(
            socket.SOL_SOCKET,
            socket.SO_LINGER,
            struct.pack("hh" if hasattr(socket, "SO_EXCLUSIVEADDRUSE") else "ii", 1, 0),
        )
    start = time.monotonic()
    sock.close()
    wait_for(
        lambda: server.slots.in_use == 0,
        timeout=1.0,
        what="slot released on disconnect",
    )
    record("release_latency_s", round(time.monotonic() - start, 4))
    assert server.slots.released_total == 1 and server.slots.underflows == 0
    assert dispatch_counts(server) == ZERO


# ------------------------------------------------------------------ proof boundaries ----
def test_proof_head_caps_8192_bytes_and_64_lines(server, record):
    table = []
    cases = [
        ("8191 bytes", {"head_size": 8191}, 200),
        ("8192 bytes", {"head_size": 8192}, 200),
        ("8193 bytes", {"head_size": 8193}, 431),
        ("63 lines", {"head_lines": 63}, 200),
        ("64 lines", {"head_lines": 64}, 200),
        ("65 lines", {"head_lines": 65}, 431),
    ]
    served = 0
    for label, kwargs, expected in cases:
        before = dispatch_counts(server)
        status, raw, how = exchange(
            server.port,
            proof_request(server.bound, extra=("connection: close",), **kwargs),
        )
        table.append({"case": label, "status": status, "end": how})
        assert status == expected, (label, status)
        if expected == 200:
            served += 1
        else:
            assert reason_of(raw) == "head_too_large" and dispatch_counts(server) == before
    prefix = b"POST /listener-proof HTTP/1.1\r\nx: "
    start = time.monotonic()
    status, raw, _ = exchange(server.port, prefix + b"a" * (8192 - len(prefix)))
    at_cap = time.monotonic() - start
    assert status == 431 and at_cap < 1.0  # 8192 unterminated bytes: refused at once
    start = time.monotonic()
    status, raw, _ = exchange(server.port, prefix + b"a" * (8191 - len(prefix)))
    below_cap = time.monotonic() - start
    assert status == 408 and below_cap >= DEADLINE_WINDOW[0]  # 8191: still waiting at the deadline
    # No start line yet: not known to be a proof, so only the ordinary limit applies.
    status, raw, _ = exchange(server.port, b"z" * 9000)
    assert status == 408
    status, raw, _ = exchange(server.port, b"z" * 17000)
    assert status == 400 and dispatch_counts(server)["asgi_calls"] == served
    table += [
        {"case": "8192 bytes, no terminator", "status": 431, "seconds": round(at_cap, 3)},
        {"case": "8191 bytes, no terminator", "status": 408, "seconds": round(below_cap, 3)},
        {"case": "9000 bytes, no line end", "status": 408},
        {"case": "17000 bytes, no line end (h11 limit 16384)", "status": 400},
    ]
    record("table", table)
    assert server.app.proofs_served == served == 4 and len(server.app.asgi_calls) == 4
    assert server.app.sqlite_opens == 0 and server.app.audit_rows() == 0


def test_proof_body_cap_512_bytes(server, record):
    table = []
    for size, expected in ((511, 200), (512, 200)):
        status, _, _ = exchange(
            server.port,
            proof_request(server.bound, proof_body(pad_to=size), extra=("connection: close",)),
        )
        table.append({"body": size, "status": status})
        assert status == expected
    before = dispatch_counts(server)
    head_only = proof_request(server.bound, b"", content_length=513)
    status, raw, _ = exchange(server.port, head_only)
    assert status == 413 and reason_of(raw) == "body_too_large"  # refused on the head alone
    status, raw, _ = exchange(server.port, proof_request(server.bound, proof_body(pad_to=513)))
    assert status == 413
    status, raw, _ = exchange(
        server.port, proof_request(server.bound, b"", content_length=99999999999)
    )
    assert status == 413
    table += [
        {"body": 513, "status": 413},
        {"body": "513 declared, none sent", "status": 413},
    ]
    record("table", table)
    assert dispatch_counts(server) == before and before["asgi_calls"] == 2


def test_authorization_on_proof_is_400_and_its_value_is_never_seen(server_factory, record):
    server = server_factory()
    sentinel = "Bearer SENTINEL-" + secrets.token_hex(16)
    for field in (
        f"authorization: {sentinel}",
        "authorization:",
        f"AUTHORIZATION: {sentinel}",
    ):
        status, raw, _ = exchange(server.port, proof_request(server.bound, extra=(field,)))
        assert status == 400 and reason_of(raw) == "authorization_not_allowed"
        assert sentinel.encode() not in raw
    assert dispatch_counts(server) == ZERO and server.app.authorization_values_seen == 0
    head = adm.parse_head(proof_request(server.bound, b"", extra=(f"authorization: {sentinel}",)))
    assert head.value(b"authorization") is None and sentinel.encode() not in repr(head).encode()

    limited = server_factory(bucket=EmptyBucket())
    status, raw, _ = exchange(
        limited.port,
        proof_request(limited.bound, extra=(f"authorization: {sentinel}",)),
    )
    assert (
        status == 400 and reason_of(raw) == "authorization_not_allowed"
    )  # 400 even when rate limited
    status, raw, _ = exchange(limited.port, proof_request(limited.bound))
    assert status == 429 and reason_of(raw) == "rate_limited"
    assert dispatch_counts(limited) == ZERO


def test_wrong_method_is_405(server):
    for method in ("GET", "PUT", "DELETE", "OPTIONS"):
        status, raw, _ = exchange(server.port, proof_request(server.bound, method=method))
        assert status == 405 and reason_of(raw) == "method_not_allowed" and b"allow: POST" in raw
    status, raw, _ = exchange(
        server.port,
        f"GET /listener-proof HTTP/1.1\r\nhost: {server.bound}\r\n\r\n".encode(),
    )
    assert status == 405
    assert dispatch_counts(server) == ZERO


def test_wrong_host_is_421_and_missing_or_duplicate_host_is_400(server):
    for host in (
        f"localhost:{server.port}",
        "127.0.0.1",
        f"127.0.0.1:{server.port ^ 1}",
        "evil.example",
    ):
        status, raw, _ = exchange(server.port, proof_request(server.bound, host=host))
        assert status == 421 and reason_of(raw) == "misdirected_host", host
    status, raw, _ = exchange(server.port, proof_request(server.bound, host=None))
    assert status == 400 and reason_of(raw) == "host_required"
    status, raw, _ = exchange(
        server.port, proof_request(server.bound, extra=(f"host: {server.bound}",))
    )
    assert status == 400 and reason_of(raw) == "host_required"
    assert dispatch_counts(server) == ZERO


def test_forwarded_or_foreign_origin_context_is_403(server):
    for field in (
        "origin: http://evil.example",
        "x-forwarded-for: 192.0.2.1",
        "forwarded: for=192.0.2.1",
        "via: 1.1 p",
    ):
        status, raw, _ = exchange(server.port, proof_request(server.bound, extra=(field,)))
        assert status == 403 and reason_of(raw) == "forbidden_context", field
    assert dispatch_counts(server) == ZERO
    same_origin = proof_request(
        server.bound, extra=(f"origin: http://{server.bound}", "connection: close")
    )
    assert exchange(server.port, same_origin)[0] == 200


def test_malformed_proof_requests_are_400_before_dispatch(server, record):
    ok = proof_request(server.bound)
    head, _, body = ok.partition(b"\r\n\r\n")
    cases = {
        "percent-encoded path": proof_request(server.bound, target="/%6cistener-proof"),
        "query string": proof_request(server.bound, target="/listener-proof?x=1"),
        "HTTP/1.0": proof_request(server.bound, version="HTTP/1.0"),
        "bare LF head": head.replace(b"\r\n", b"\n") + b"\n\n" + body,
        "folded field": proof_request(server.bound, extra=("x-a: 1", " folded")),
        "transfer-encoding": proof_request(server.bound, extra=("transfer-encoding: chunked",)),
        "expect": proof_request(server.bound, extra=("expect: 100-continue",)),
        "content-type text": proof_request(server.bound, content_type="text/plain"),
        "no content-type": proof_request(server.bound, content_type=None),
        "two content-lengths": proof_request(server.bound, extra=("content-length: 5",)),
        "content-length 05": head.replace(
            b"content-length: %d" % len(body), b"content-length: 0%d" % len(body)
        )
        + b"\r\n\r\n"
        + body,
        "content-length +5": head.replace(b"content-length: %d" % len(body), b"content-length: +5")
        + b"\r\n\r\n"
        + body,
    }
    table = {}
    for label, request in cases.items():
        status, raw, _ = exchange(server.port, request)
        table[label] = [status, reason_of(raw) if status else None]
        assert status == 400, (label, status, raw[:80])
    record("table", table)
    assert dispatch_counts(server) == ZERO
    # A different path is an ordinary request: it reaches the application, not the responder.
    status, _, _ = exchange(
        server.port,
        proof_request(server.bound, target="/listener-proof/", extra=("connection: close",)),
    )
    assert (
        status == 404
        and server.app.asgi_calls == [("POST", "/listener-proof/")]
        and server.app.proofs_served == 0
    )


def test_spellings_the_two_parsers_could_read_differently_never_reach_the_responder(server, record):
    """Each request is a way this module's parser and h11 might disagree about whether the
    bytes are a proof. None may reach the proof responder; the table records what happened."""
    ok = proof_request(server.bound)
    cases = {
        "leading CRLF": (b"\r\n" + ok, 400),
        "leading LF": (b"\n" + ok, 400),
        "absolute-form target": (
            proof_request(
                server.bound,
                target=f"http://{server.bound}/listener-proof",
                extra=("connection: close",),
            ),
            400,
        ),
        "lower-case method": (proof_request(server.bound, method="post"), 405),
        "tab in start line": (
            ok.replace(b"POST /listener-proof ", b"POST\t/listener-proof ", 1),
            400,
        ),
        "two spaces in start line": (ok.replace(b"POST /", b"POST  /", 1), 400),
        "space before colon": (ok.replace(b"host:", b"host :", 1), 400),
        "upper-case path": (
            proof_request(server.bound, target="/LISTENER-PROOF", extra=("connection: close",)),
            404,
        ),
        "double-encoded path": (
            proof_request(server.bound, target="/%256cistener-proof", extra=("connection: close",)),
            404,
        ),
        "encoded slash": (proof_request(server.bound, target="%2Flistener-proof"), 400),
        "dot segment": (
            proof_request(server.bound, target="/./listener-proof", extra=("connection: close",)),
            404,
        ),
        "NUL in head": (ok.replace(b"content-type", b"x-nul: a\x00b\r\ncontent-type", 1), 400),
        "bare CR in head": (ok.replace(b"content-type", b"x-cr: a\rb\r\ncontent-type", 1), 400),
    }
    table = {}
    for label, (request, expected) in cases.items():
        status, raw, _ = exchange(server.port, request)
        table[label] = status
        assert status == expected, (label, status, raw[:120])
    record("table", table)
    record("reached_application", server.app.asgi_calls)
    assert server.app.proofs_served == 0
    assert all(path != "/listener-proof" for _method, path in server.app.asgi_calls)


def test_pipelined_request_with_a_proof_is_400_with_zero_dispatch(server, record):
    proof = proof_request(server.bound)
    cases = {
        "two proofs in one write": proof + proof_request(server.bound),
        "proof then /mcp": proof + mcp_request(server.bound, "tools/list", {}),
        "proof then extra bytes": proof + b"x",
    }
    for label, request in cases.items():
        status, raw, how = exchange(server.port, request)
        assert status == 400 and reason_of(raw) == "pipelined_request" and how == "eof", label
    assert dispatch_counts(server) == ZERO
    record("refusals", server.admission.snapshot()["counts"])


def test_bytes_sent_while_a_proof_is_pending_close_the_connection(server, record):
    server.app.hold_proofs = True
    with connect(server.port) as sock:
        sock.sendall(proof_request(server.bound))
        wait_for(lambda: len(server.app.asgi_calls) == 1, what="proof pending")
        sock.sendall(proof_request(server.bound))
        raw, how, _ = read_to_end(sock, 3)
    record("end", {"bytes": len(raw), "how": how})
    assert raw == b"" and how in ("eof", "reset")
    wait_for(lambda: server.slots.in_use == 0, what="slot released")
    server.app.release_proofs()
    time.sleep(0.2)
    assert len(server.app.asgi_calls) == 1 and server.app.run_asgi_tasks == 1
    assert server.admission.counts["dropped:pipelined_while_proof_pending"] == 1
    assert server.slots.acquired_total == server.slots.released_total == 1


@pytest.mark.parametrize("second", ["proof", "ordinary"])
def test_request_pipelined_behind_an_ordinary_request_is_refused_by_the_guard(
    server, record, second
):
    first = mcp_request(server.bound, "tools/list", {})
    tail = (
        proof_request(server.bound)
        if second == "proof"
        else mcp_request(server.bound, "tools/list", {})
    )
    with connect(server.port) as sock:
        sock.sendall(first + tail)
        raw, how, _ = read_to_end(sock, 5)
    statuses = [int(m) for m in re.findall(rb"HTTP/1\.1 (\d{3})", raw)]
    record("statuses", statuses)
    assert statuses == [200, 400] and how in ("eof", "reset")
    assert server.app.asgi_calls == [("POST", "/mcp")] and server.app.proofs_served == 0
    assert server.app.run_asgi_tasks == 1 and server.admission.counts["guard_refusals"] == 1


def test_rate_limit_is_a_60_per_second_bucket_with_burst_120(server_factory, record):
    clock = FakeClock()
    server = server_factory(bucket=adm.TokenBucket(60.0, 120.0, clock=clock.now))

    def run(count: int) -> list[int]:
        statuses = []
        with connect(server.port) as sock:
            for _ in range(count):
                sock.sendall(proof_request(server.bound))
                statuses.append(read_reply(sock).status)
                if statuses[-1] != 200:
                    break
        return statuses

    burst = run(121)
    assert burst == [200] * 120 + [429]
    assert exchange(server.port, proof_request(server.bound))[0] == 429
    clock.t += 1.0
    refill = run(61)
    assert refill == [200] * 60 + [429]
    wait_for(lambda: server.slots.in_use == 0, what="slots back to 0")
    record("burst_then_refill", {"burst_ok": 120, "after_1s_ok": 60})
    record("slots", server.admission.snapshot())
    assert len(server.app.asgi_calls) == 180 and server.app.run_asgi_tasks == 180
    assert server.slots.acquired_total == server.slots.released_total == 183
    assert server.admission.counts["refused:429:rate_limited"] == 3


# ------------------------------------------------------------ keep-alive and handoff ----
def test_proof_then_mcp_then_4mib_on_the_same_kept_alive_socket(server, record):
    slots = server.slots
    with connect(server.port) as sock:
        local_port = sock.getsockname()[1]
        sock.sendall(proof_request(server.bound))
        proof = read_reply(sock)
        assert proof.status == 200 and json.loads(proof.body)["bound"] == server.bound
        assert b"close" not in proof.headers.get(b"connection", b"")
        wait_for(lambda: slots.in_use == 0, what="proof slot released")
        assert (slots.acquired_total, slots.released_total) == (1, 1)

        sock.sendall(mcp_request(server.bound, "tools/call", {"name": "whoami", "arguments": {}}))
        who = read_reply(sock)
        assert (
            who.status == 200
            and json.loads(who.body)["result"]["structuredContent"]["key_id"] == KEY_ID
        )

        big = mcp_request(
            server.bound,
            "tools/call",
            {"name": "digest", "arguments": {"blob": "a" * MIB4}},
        )
        payload = big.split(b"\r\n\r\n", 1)[1]
        assert len(payload) > MIB4
        sock.sendall(big)
        seen = json.loads(read_reply(sock, 30).body)["result"]["structuredContent"]
        import hashlib

        assert seen == {
            "body_len": len(payload),
            "body_sha256": hashlib.sha256(payload).hexdigest(),
        }
        wait_for(lambda: slots.in_use == 0, what="slots 0 after the large request")
        assert (slots.acquired_total, slots.released_total) == (1, 1)

        sock.sendall(proof_request(server.bound))
        assert read_reply(sock).status == 200
        wait_for(lambda: slots.in_use == 0, what="second proof slot released")
        assert (slots.acquired_total, slots.released_total) == (2, 2)
        sock.sendall(mcp_request(server.bound, "tools/list", {}))
        assert read_reply(sock).status == 200
    record("mcp_body_bytes", len(payload))
    record("server_side_peers", sorted({peer for _, peer in server.app.peers}))
    assert {peer for _, peer in server.app.peers} == {("127.0.0.1", local_port)}  # one OS socket
    assert server.app.asgi_calls == [
        ("POST", "/listener-proof"),
        ("POST", "/mcp"),
        ("POST", "/mcp"),
        ("POST", "/listener-proof"),
        ("POST", "/mcp"),
    ]
    assert server.app.audit_rows() == 3 and slots.underflows == 0 and slots.peak == 1
    assert server.admission.counts["proof_completed"] == 2


def test_full_ceiling_does_not_refuse_an_established_kept_alive_socket(server, record):
    """32 silent sockets fill the anonymous ceiling. A socket that already completed its
    proof still carries /mcp requests; only a new proof on it needs a slot."""
    with connect(server.port) as established:
        established.sendall(proof_request(server.bound))
        assert read_reply(established).status == 200
        wait_for(lambda: server.slots.in_use == 0, what="proof slot released")
        holders = [connect(server.port) for _ in range(32)]
        try:
            wait_for(lambda: server.slots.in_use == 32, what="32 slots")
            assert exchange(server.port, proof_request(server.bound))[0] == 429  # a new socket
            for _ in range(3):
                established.sendall(
                    mcp_request(server.bound, "tools/call", {"name": "whoami", "arguments": {}})
                )
                assert read_reply(established).status == 200
            assert server.slots.in_use == 32 and server.app.audit_rows() == 3
            established.sendall(proof_request(server.bound))
            raw, how, _ = read_to_end(established, 3)
            assert status_of(raw) == 429 and reason_of(raw) == "anonymous_ceiling"
            record("at_ceiling", server.admission.snapshot())
        finally:
            for sock in holders:
                sock.close()
    wait_for(lambda: server.slots.in_use == 0, what="slots back to 0")
    assert server.app.proofs_served == 1 and len(server.app.asgi_calls) == 4


def test_ordinary_requests_are_unchanged_next_to_plain_uvicorn(server_factory, record):
    adapter, plain = server_factory(), server_factory(adapter=False)

    def big(s):
        return mcp_request(
            s.bound, "tools/call", {"name": "digest", "arguments": {"blob": "b" * MIB4}}
        )

    requests = {
        "whoami": lambda s: mcp_request(s.bound, "tools/call", {"name": "whoami", "arguments": {}}),
        "no token": lambda s: mcp_request(s.bound, "tools/list", {}, token=None),
        "4 MiB on a fresh socket": big,
        "unknown path": lambda s: f"GET /nope HTTP/1.1\r\nhost: {s.bound}\r\n\r\n".encode(),
        "HTTP/1.0": lambda s: b"GET /nope HTTP/1.0\r\n\r\n",
        "garbage start line": lambda s: b"NOT-HTTP\r\n\r\n",
        "17000-byte head": lambda s: b"GET /nope HTTP/1.1\r\nx: " + b"a" * 16977,
    }
    table = {}
    for label, build in requests.items():
        seen = []
        for target in (adapter, plain):
            with connect(target.port) as sock:
                sock.sendall(
                    build(target)
                    if label in ("garbage start line", "17000-byte head", "HTTP/1.0")
                    else build(target).replace(b"\r\n\r\n", b"\r\nconnection: close\r\n\r\n", 1)
                )
                raw, _how, _ = read_to_end(sock, 30)
            head, _, body = raw.partition(b"\r\n\r\n")
            fields = sorted(
                line for line in head.split(b"\r\n")[1:] if not line.lower().startswith(b"date:")
            )
            seen.append((head.split(b"\r\n")[0], fields, body))
        table[label] = seen[0][0].decode()
        assert seen[0] == seen[1], label
    record("identical_responses", table)
    assert adapter.app.asgi_calls == plain.app.asgi_calls
    assert adapter.slots.acquired_total == adapter.slots.released_total == len(requests)


def test_concurrent_churn_leaves_zero_slots(server, record):
    rng = random.Random(20261219)
    plans = [
        rng.choice(
            [
                "silent",
                "half",
                "proof",
                "proof_noread",
                "garbage",
                "mcp",
                "reset",
                "auth",
            ]
        )
        for _ in range(240)
    ]
    outcomes: list[str] = []

    def worker(batch):
        for plan in batch:
            try:
                sock = connect(server.port)
                if plan == "half":
                    sock.sendall(b"POST /listener-proof HTTP/1.1\r\n")
                elif plan in ("proof", "proof_noread"):
                    sock.sendall(proof_request(server.bound))
                    if plan == "proof":
                        outcomes.append(str(read_reply(sock).status))
                elif plan == "garbage":
                    sock.sendall(secrets.token_bytes(64))
                elif plan == "mcp":
                    sock.sendall(mcp_request(server.bound, "tools/list", {}))
                    outcomes.append(str(read_reply(sock).status))
                elif plan == "auth":
                    sock.sendall(proof_request(server.bound, extra=("authorization: x",)))
                elif plan == "reset":
                    sock.setsockopt(
                        socket.SOL_SOCKET,
                        socket.SO_LINGER,
                        struct.pack(
                            "hh" if hasattr(socket, "SO_EXCLUSIVEADDRUSE") else "ii",
                            1,
                            0,
                        ),
                    )
                sock.close()
            except OSError as exc:
                outcomes.append(type(exc).__name__)

    threads = [threading.Thread(target=worker, args=(plans[i::40],)) for i in range(40)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    wait_for(
        lambda: server.slots.in_use == 0 and server.admission.lingering == 0,
        timeout=5,
        what="slots back to 0",
    )
    snap = server.admission.snapshot()
    record("slots", snap)
    record("client_outcomes", {key: outcomes.count(key) for key in sorted(set(outcomes))})
    assert snap["acquired_total"] == snap["released_total"] and snap["underflows"] == 0
    # A socket reset straight after connect may never be delivered to accept, so only the
    # other plans are certain to be counted.
    accepted = snap["acquired_total"] + snap["refused_total"]
    record("accepted", accepted)
    assert snap["peak"] <= 32 and 240 - plans.count("reset") <= accepted <= 240


def test_shutdown_with_open_sockets_releases_every_slot(server_factory, record):
    server = server_factory()
    silent = [connect(server.port) for _ in range(5)]
    idle = [connect(server.port) for _ in range(3)]
    for sock in idle:
        sock.sendall(proof_request(server.bound))
        assert read_reply(sock).status == 200
    wait_for(lambda: server.slots.in_use == 5, what="5 slots held")
    server.stop()
    snap = server.admission.snapshot()
    record("slots_after_stop", snap)
    assert snap["in_use"] == 0 and snap["acquired_total"] == snap["released_total"] == 8
    for sock in silent + idle:
        sock.close()
    server.stop = lambda: None  # already stopped; the fixture still checks the accounting


def _linger_zero() -> bytes:
    return struct.pack("hh" if sys.platform == "win32" else "ii", 1, 0)


def _reset_storm(server, count: int) -> dict:
    """Connect and reset ``count`` times; probe the listener every 50 resets."""

    def alive() -> bool:
        """A 200 within 3 s. A 429 during the storm is admission working, so it is retried."""
        end = time.monotonic() + 3
        while time.monotonic() < end:
            try:
                with connect(server.port, timeout=2) as sock:
                    sock.sendall(mcp_request(server.bound, "tools/list", {}))
                    if read_reply(sock, 2).status == 200:
                        return True
            except OSError:
                pass
            time.sleep(0.05)
        return False

    sent, dead_at = 0, None
    for n in range(1, count + 1):
        try:
            sock = socket.socket()
            sock.connect(("127.0.0.1", server.port))
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, _linger_zero())
            sock.close()
            sent += 1
        except OSError:
            dead_at = n
            break
        if n % 50 == 0 and not alive():
            dead_at = n
            break
    time.sleep(0.3)
    return {
        "resets_sent": sent,
        "listener_dead_at_reset": dead_at,
        "alive_after": alive(),
        "listener_fileno": server.sock.fileno(),
        "server_loop": server.app.loop_class,
    }


def test_reset_before_accept_storm_does_not_stop_the_managed_listener(server, record):
    outcome = _reset_storm(server, 1000)
    record("outcome", outcome)
    assert (
        outcome["alive_after"]
        and outcome["listener_dead_at_reset"] is None
        and outcome["listener_fileno"] != -1
    )
    wait_for(lambda: server.slots.in_use == 0, what="slots back to 0")
    assert server.slots.underflows == 0


def test_control_platform_default_loop_under_the_same_reset_storm(server_factory, record):
    """Negative control. Plain Uvicorn on the platform's default loop: on Windows that is
    the Proactor loop, which closes the listening socket after a failed accept; elsewhere
    the listener survives."""
    plain = server_factory(
        adapter=False, loop_kind="proactor" if sys.platform == "win32" else "auto"
    )
    if sys.platform == "win32":
        # A reset can interrupt Proactor cleanup before the transport detaches.
        # Bound wait_closed() in this control only. Teardown still verifies the thread stops.
        plain.config.timeout_graceful_shutdown = 2
    outcome = _reset_storm(plain, 2000)
    record("outcome", outcome)
    listener_lost = not outcome["alive_after"]
    # CPython 3.14 fixed ProactorEventLoop closing the listening socket on accept reset storms.
    proactor_closes = sys.platform == "win32" and sys.version_info < (3, 14)
    assert listener_lost == proactor_closes
    assert (outcome["listener_fileno"] == -1) == proactor_closes
    assert plain.thread.is_alive()  # the process keeps running either way


def test_total_connection_ceiling_refuses_at_accept(server_factory, record):
    server = server_factory(max_connections=40)
    idle: list[socket.socket] = []
    try:
        for _ in range(40):  # one at a time: the anonymous ceiling is a separate limit
            sock = connect(server.port)
            idle.append(sock)
            sock.sendall(mcp_request(server.bound, "tools/list", {}))
            assert read_reply(sock).status == 200  # valid credential: not evictable
        assert server.admission.counts["marked_authenticated"] == 40
        assert not server.admission.unauthenticated
        wait_for(lambda: server.slots.in_use == 0, what="no slot held by idle sockets")
        before = dispatch_counts(server)
        status, raw, how = exchange(server.port, proof_request(server.bound))
        assert status == 429 and reason_of(raw) == "connection_ceiling" and how == "eof"
        assert dispatch_counts(server) == before and before["asgi_calls"] == 40
        idle.pop().close()
        wait_for(
            lambda: len(server.server.server_state.connections) == 39, what="one connection gone"
        )
        with connect(server.port) as sock:
            sock.sendall(proof_request(server.bound))
            assert read_reply(sock).status == 200
        record("connections_at_ceiling", 40)
    finally:
        for sock in idle:
            sock.close()


def test_lingering_ceiling_refusal_cannot_admit_next_newcomer(server_factory):
    """A closing/lingering refused connection must not let the next newcomer bypass max_connections."""
    server = server_factory(max_connections=8, rate_per_sec=1e6, burst=1e6)
    idle: list[socket.socket] = []
    try:
        for _ in range(8):
            sock = connect(server.port)
            idle.append(sock)
            sock.sendall(mcp_request(server.bound, "tools/list", {}))
            assert read_reply(sock).status == 200
        assert not server.admission.unauthenticated
        wait_for(lambda: server.slots.in_use == 0, what="no slot held by idle sockets")
        # Open a burst of rapid refused connections back-to-back while prior refusals are closing.
        before = dispatch_counts(server)
        for _ in range(25):
            status, raw, how = exchange(server.port, proof_request(server.bound))
            assert status == 429 and reason_of(raw) == "connection_ceiling" and how == "eof"
        assert dispatch_counts(server) == before and before["asgi_calls"] == 8
    finally:
        for sock in idle:
            sock.close()


def test_default_256_connection_ceiling_lifecycle(server_factory, record):
    """The whole life of the default ceiling, with no ``max_connections`` override: fill to
    256 authenticated kept-alive connections, the 257th is refused at accept and reaches no
    application, every held connection still answers, one release admits exactly one
    newcomer, and shutdown returns every slot and connection."""
    _raise_descriptor_limit(2 * DEFAULT_CEILING + 256)
    server = server_factory(rate_per_sec=1e6, burst=1e6, timeout_keep_alive=300)
    assert server.admission.policy.max_connections == DEFAULT_CEILING == 256
    connections = server.server.server_state.connections
    idle: list[socket.socket] = []
    try:
        for _ in range(DEFAULT_CEILING):  # one at a time: the anonymous ceiling is separate
            sock = connect(server.port)
            idle.append(sock)
            sock.sendall(mcp_request(server.bound, "tools/list", {}))
            assert read_reply(sock).status == 200
        assert len(connections) == DEFAULT_CEILING
        assert server.admission.counts["marked_authenticated"] == DEFAULT_CEILING
        assert not server.admission.unauthenticated
        wait_for(lambda: server.slots.in_use == 0, what="no slot held by idle sockets")

        before = dispatch_counts(server)
        for _ in range(3):  # the refusal repeats and never grows the connection set
            status, raw, how = exchange(server.port, proof_request(server.bound))
            assert status == 429 and reason_of(raw) == "connection_ceiling" and how == "eof"
        assert dispatch_counts(server) == before and before["asgi_calls"] == DEFAULT_CEILING
        wait_for(lambda: len(connections) == DEFAULT_CEILING, what="refused sockets gone")

        for sock in (idle[0], idle[DEFAULT_CEILING // 2], idle[-1]):  # established ones serve
            sock.sendall(mcp_request(server.bound, "tools/list", {}))
            assert read_reply(sock).status == 200

        idle.pop().close()
        wait_for(lambda: len(connections) == DEFAULT_CEILING - 1, what="one connection gone")
        counts = server.admission.counts
        newcomer = connect(server.port)
        idle.append(newcomer)
        newcomer.sendall(proof_request(server.bound))
        assert read_reply(newcomer).status == 200
        wait_for(lambda: len(connections) == DEFAULT_CEILING, what="back at the ceiling")
        assert len(server.admission.unauthenticated) == 1  # proven, not yet vouched for
        evicted_before = counts["dropped:evicted_at_ceiling"]
        with connect(server.port) as rival:  # the one unvouched socket is evicted for it
            rival.sendall(proof_request(server.bound))
            assert read_reply(rival).status == 200
            _, how, _ = read_to_end(newcomer, timeout=3.0)
            assert how in ("eof", "reset")
            assert counts["dropped:evicted_at_ceiling"] == evicted_before + 1
            assert len(connections) <= DEFAULT_CEILING
        idle.pop().close()
        wait_for(lambda: len(connections) == DEFAULT_CEILING - 1, what="rival gone")
        seat = connect(server.port)
        idle.append(seat)
        seat.sendall(mcp_request(server.bound, "tools/list", {}))
        assert read_reply(seat).status == 200  # vouched for: no longer evictable
        wait_for(lambda: len(connections) == DEFAULT_CEILING, what="full of seats again")
        assert not server.admission.unauthenticated
        status, raw, _ = exchange(server.port, proof_request(server.bound))
        assert status == 429 and reason_of(raw) == "connection_ceiling"
        record("connections_at_ceiling", len(connections))
    finally:
        for sock in idle:
            sock.close()
    wait_for(lambda: len(connections) == 0, timeout=15, what="every connection released")
    snapshot = server.admission.snapshot()
    assert snapshot["in_use"] == 0, snapshot
    server.stop()
    assert server.exit_status in (0, None) and not connections


# -------------------------------------------------------------------- idle keep-alive ----
def test_idle_kept_alive_socket_is_closed_at_the_configured_timeout(server_factory, record):
    server = server_factory(timeout_keep_alive=1)
    with connect(server.port) as sock:
        sock.sendall(proof_request(server.bound))
        assert read_reply(sock).status == 200
        raw, how, elapsed = read_to_end(sock, 5)
    record("idle_close_s", round(elapsed, 4))
    assert raw == b"" and how == "eof" and 0.8 <= elapsed <= 1.7
    assert server.slots.in_use == 0


def test_default_keepalive_is_30s_where_plain_uvicorn_closes_at_5s(server_factory, record):
    managed = server_factory()
    plain = server_factory(adapter=False, timeout_keep_alive=None)
    assert managed.config.timeout_keep_alive == 30 and plain.config.timeout_keep_alive == 5
    with connect(managed.port) as kept, connect(plain.port) as dropped:
        kept.sendall(proof_request(managed.bound))
        assert read_reply(kept).status == 200
        dropped.sendall(mcp_request(plain.bound, "tools/list", {}))
        assert read_reply(dropped).status == 200
        raw, how, elapsed = read_to_end(dropped, 8)
        record("plain_uvicorn_idle_close_s", round(elapsed, 4))
        assert raw == b"" and how == "eof" and 4.5 <= elapsed <= 6.0
        time.sleep(max(0.0, 6.5 - elapsed))
        kept.sendall(mcp_request(managed.bound, "tools/list", {}))
        assert read_reply(kept).status == 200  # same socket, 6.5 s idle, still open
    record("managed_socket_open_after_idle_s", 6.5)


def test_managed_client_opens_a_fresh_socket_after_server_idle_close(server_factory, record):
    server = server_factory(timeout_keep_alive=1)
    client = server.client()
    assert client.call("echo", {"n": 0})["structuredContent"] == {"n": 0}
    for n in range(1, 4):
        time.sleep(1.6)  # past the 1 s server idle timeout
        assert client.call("echo", {"n": n})["structuredContent"] == {"n": n}
    client.close()
    record("client_stats", dict(client.stats))
    record("trace", client.trace)
    assert client.stats["upstream_connection_lost"] == 0
    assert client.stats["idle_reconnects"] == 3 and client.stats["connections_opened"] == 4
    assert client.stats["readiness_cycles"] == 4 and len(set(client.local_ports)) == 4
    for serial in range(1, 5):
        steps = [
            step.split(":", 1)[1] for step in client.trace if step.startswith(f"conn{serial}:")
        ]
        assert steps[:4] == ["proof", "whoami", "tools/list", "call:echo"], (
            serial,
            steps,
        )
    assert server.app.proofs_served == 4 and server.app.audit_rows() == 12


def test_without_the_probe_the_same_idle_close_is_a_spurious_connection_lost(
    server_factory, record
):
    """Negative control: the pre-dispatch probe is what removes the error."""
    server = server_factory(timeout_keep_alive=1)
    client = server.client(probe_before_dispatch=False)
    client.call("echo", {"n": 0})
    time.sleep(1.6)
    with pytest.raises(ClientError) as excinfo:
        client.call("echo", {"n": 1})
    record("error", str(excinfo.value)[:160])
    assert excinfo.value.code == "upstream_connection_lost" and excinfo.value.exit_code == 1
    assert client.stats["upstream_connection_lost"] == 1 and client.stats["connections_opened"] == 1


# ------------------------------------------------------------- overload vs impostor ----
def test_client_retries_429_at_admission_and_succeeds_without_early_credentials(server, record):
    holders = [connect(server.port) for _ in range(32)]
    wait_for(lambda: server.slots.in_use == 32, what="32 slots")
    threading.Timer(0.5, lambda: [sock.close() for sock in holders]).start()
    client = server.client()
    start = time.monotonic()
    assert client.call("echo", {"ok": 1})["structuredContent"] == {"ok": 1}
    elapsed = time.monotonic() - start
    client.close()
    record("client_stats", dict(client.stats))
    record("elapsed_s", round(elapsed, 3))
    record("trace", client.trace)
    assert client.stats["overload_retries"] >= 1 and client.stats["proofs_ok"] == 1
    final = client.serial
    refused_bytes = b"".join(chunk for serial, chunk in client.sent if serial != final)
    assert refused_bytes and b"authorization" not in refused_bytes.lower()
    assert (
        server.app.authorization_values_seen == 3
    )  # whoami, tools/list, call: the proven socket only
    assert len(server.app.asgi_calls) == 4


def test_persistent_overload_ends_as_listener_overloaded_not_unverified(server_factory, record):
    server = server_factory(deadline_s=30.0)
    holders = [connect(server.port) for _ in range(32)]
    try:
        wait_for(lambda: server.slots.in_use == 32, what="32 slots")
        client = server.client(overall_deadline_s=3.0)
        start = time.monotonic()
        with pytest.raises(ClientError) as excinfo:
            client.call("echo")
        elapsed = time.monotonic() - start
    finally:
        for sock in holders:
            sock.close()
    record("elapsed_s", round(elapsed, 3))
    record("attempts", client.stats["connections_opened"])
    record("default_deadline_s", OVERALL_DEADLINE_S)
    record("backoff_s", list(BACKOFF_S))
    error = excinfo.value
    assert (error.code, error.exit_code, error.retryable) == (
        "listener_overloaded",
        1,
        True,
    )
    assert 1.0 <= elapsed <= 3.2 and 4 <= client.stats["connections_opened"] <= 8
    assert client.authorization_bytes_sent() == 0 and client.stats["business_dispatches"] == 0
    assert dispatch_counts(server) == ZERO
    assert OVERALL_DEADLINE_S == 45.0 and max(BACKOFF_S) <= 2.0


def test_rate_limited_proof_is_overload_too(server_factory):
    server = server_factory(bucket=EmptyBucket())
    client = server.client(overall_deadline_s=1.0)
    with pytest.raises(ClientError) as excinfo:
        client.call("echo")
    assert excinfo.value.code == "listener_overloaded" and client.authorization_bytes_sent() == 0
    assert dispatch_counts(server) == ZERO


class Impostor:
    """A raw TCP listener that is not the bus. Records every byte it receives."""

    def __init__(self, behaviour: str, pin: bytes, epoch: str) -> None:
        self.behaviour, self.pin, self.epoch = behaviour, pin, epoch
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(16)
        self.bound = f"127.0.0.1:{self.sock.getsockname()[1]}"
        self.received = b""
        self.accepted = 0
        threading.Thread(target=self._serve, daemon=True).start()

    def close(self) -> None:
        self.sock.close()

    def _proof(self, request: bytes, **changes: str) -> bytes:
        nonce = bytes.fromhex(json.loads(request.split(b"\r\n\r\n", 1)[1])["client_nonce"])
        server_nonce, instance = secrets.token_bytes(32), secrets.token_hex(16)
        fields = {
            "bound": self.bound,
            "bus_epoch": self.epoch,
            **{k: v for k, v in changes.items() if k != "tag"},
        }
        tag = compute_tag(
            self.pin,
            key_id=KEY_ID,
            client_nonce=nonce,
            server_nonce=server_nonce,
            instance_id=instance,
            **fields,
        )
        doc = {
            "v": 1,
            "server_nonce": server_nonce.hex(),
            "instance_id": instance,
            **fields,
            "tag": changes.get("tag", b64u(tag)),
        }
        return json.dumps(doc, separators=(",", ":")).encode()

    @staticmethod
    def _http(status: int, body: bytes, extra: bytes = b"") -> bytes:
        return (
            b"HTTP/1.1 %d X\r\ncontent-type: application/json\r\ncontent-length: %d\r\n%s\r\n%s"
            % (status, len(body), extra, body)
        )

    def _serve(self) -> None:
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            self.accepted += 1
            threading.Thread(target=self._handle, args=(conn,), daemon=True).start()

    def _handle(self, conn: socket.socket) -> None:
        kind = self.behaviour
        try:
            if kind == "reset_at_accept":
                conn.setsockopt(
                    socket.SOL_SOCKET,
                    socket.SO_LINGER,
                    struct.pack("hh" if hasattr(socket, "SO_EXCLUSIVEADDRUSE") else "ii", 1, 0),
                )
            if kind in ("close_at_accept", "reset_at_accept"):
                return
            conn.settimeout(4)
            request = b""
            while b"\r\n\r\n" not in request or len(request.split(b"\r\n\r\n", 1)[1]) < 90:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                request += chunk
            self.received += request
            replies = {
                "status_429": lambda: self._http(429, b'{"error":"x"}'),
                "read_then_close": lambda: b"",
                "bad_tag": lambda: self._http(
                    200, self._proof(request, tag=b64u(secrets.token_bytes(32)))
                ),
                "wrong_bound": lambda: self._http(200, self._proof(request, bound="127.0.0.1:1")),
                "wrong_epoch": lambda: self._http(
                    200, self._proof(request, bus_epoch=secrets.token_hex(16))
                ),
                "status_404": lambda: self._http(404, b'{"error":"not_found"}'),
                "status_503": lambda: self._http(503, b'{"error":"x"}'),
                "partial_then_close": lambda: b"HTTP/1.1 200 OK\r\ncontent-le",
                "close_header": lambda: self._http(
                    200, self._proof(request), b"connection: close\r\n"
                ),
                "valid": lambda: self._http(200, self._proof(request)),
            }
            if kind == "silent":
                time.sleep(3)
                return
            conn.sendall(replies[kind]())
            if kind == "valid":  # stay open and record whatever the client sends next
                more = conn.recv(65536)
                self.received += more
        except OSError:
            pass
        finally:
            conn.close()


OVERLOAD_BEHAVIOURS = [
    "status_429",
    "close_at_accept",
    "reset_at_accept",
    "read_then_close",
]
IMPOSTOR_BEHAVIOURS = [
    "bad_tag",
    "wrong_bound",
    "wrong_epoch",
    "status_404",
    "status_503",
    "partial_then_close",
    "close_header",
    "silent",
]


def _client_for(impostor: Impostor, pin: bytes, epoch: str, **kwargs) -> ManagedClient:
    return ManagedClient(
        impostor.bound,
        key_id=KEY_ID,
        pin=pin,
        bik_gen=1,
        token=TOKEN,
        bus_epoch=epoch,
        **kwargs,
    )


@pytest.mark.parametrize("behaviour", OVERLOAD_BEHAVIOURS)
def test_429_or_close_before_any_reply_is_retryable_overload(behaviour, record):
    pin, epoch = secrets.token_bytes(32), secrets.token_hex(16)
    impostor = Impostor(behaviour, pin, epoch)
    # 3 s leaves a slow CI runner time for three attempts.
    client = _client_for(impostor, pin, epoch, overall_deadline_s=3.0)
    start = time.monotonic()
    with pytest.raises(ClientError) as excinfo:
        client.call("echo")
    elapsed = time.monotonic() - start
    impostor.close()
    record("attempts", client.stats["connections_opened"])
    record("elapsed_s", round(elapsed, 3))
    assert (excinfo.value.code, excinfo.value.exit_code, excinfo.value.retryable) == (
        "listener_overloaded",
        1,
        True,
    )
    assert client.stats["connections_opened"] >= 3 and elapsed <= 3.3
    assert (
        client.authorization_bytes_sent() == 0 and b"authorization" not in impostor.received.lower()
    )


@pytest.mark.parametrize("behaviour", IMPOSTOR_BEHAVIOURS)
def test_impostor_is_listener_unverified_at_once_with_no_credential(behaviour, record):
    pin, epoch = secrets.token_bytes(32), secrets.token_hex(16)
    impostor = Impostor(behaviour, pin, epoch)
    client = _client_for(impostor, pin, epoch)  # full 45 s budget: it must not be used
    start = time.monotonic()
    with pytest.raises(ClientError) as excinfo:
        client.call("echo")
    elapsed = time.monotonic() - start
    impostor.close()
    record("elapsed_s", round(elapsed, 3))
    record("detail", excinfo.value.detail)
    assert (excinfo.value.code, excinfo.value.exit_code, excinfo.value.retryable) == (
        "listener_unverified",
        2,
        False,
    )
    assert client.stats["connections_opened"] == 1 and client.stats["overload_retries"] == 0
    assert elapsed <= (2.6 if behaviour == "silent" else 1.0)
    assert (
        client.authorization_bytes_sent() == 0 and b"authorization" not in impostor.received.lower()
    )


def test_positive_control_valid_proof_is_followed_by_the_bearer_request():
    """The byte recorder does see Authorization when a proof is valid."""
    pin, epoch = secrets.token_bytes(32), secrets.token_hex(16)
    impostor = Impostor("valid", pin, epoch)
    client = _client_for(impostor, pin, epoch, overall_deadline_s=3.0)
    with pytest.raises(ClientError) as excinfo:
        client.call("echo")
    impostor.close()
    assert excinfo.value.code == "upstream_connection_lost"
    assert (
        client.authorization_bytes_sent() == 1
        and b"authorization: bearer" in impostor.received.lower()
    )


def test_three_seats_of_sixteen_sockets_all_become_ready(server_factory, record):
    """48 sockets at once against a 32-socket anonymous ceiling."""

    def burst():
        # The kernel listen backlog and the application's admission ceiling are separate.
        server = server_factory(backlog=64)
        server.app.proof_delay = 0.1
        clients = [server.client() for _ in range(48)]
        errors: list[str] = []
        barrier = threading.Barrier(48)

        def run(client, n):
            barrier.wait()
            try:
                assert client.call("echo", {"n": n})["structuredContent"] == {"n": n}
            except Exception as exc:
                errors.append(f"{type(exc).__name__}: {exc}")

        threads = [
            threading.Thread(target=run, args=(client, n)) for n, client in enumerate(clients)
        ]
        start = time.monotonic()
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(60)
        elapsed = time.monotonic() - start
        for client in clients:
            client.close()
        return server, clients, errors, elapsed

    # A CI machine that stands still for 2 s makes a client report silence, as the client rule
    # demands. Only that answer earns another burst; a server that is really silent fails all three.
    silent = "ClientError: listener_unverified: no proof within 2 s"
    bursts = 0
    for _ in range(1, 4):
        bursts += 1
        server, clients, errors, elapsed = burst()
        if not errors or set(errors) != {silent}:
            break
    record("bursts", bursts)
    record("elapsed_s", round(elapsed, 3))
    record("overload_retries_total", sum(client.stats["overload_retries"] for client in clients))
    record("errors", errors)
    record("slots", server.admission.snapshot())
    assert errors == []
    assert sum(client.stats["proofs_ok"] for client in clients) == 48
    assert server.slots.peak <= 32 and server.app.audit_rows() == 48 * 3


@pytest.mark.parametrize("policy", ["unverified", "overloaded"])
def test_event_loop_stall_past_the_proof_deadline_under_each_client_rule(server, record, policy):
    """A genuine listener whose loop is blocked for longer than 2 s is silent to a new
    client. Under the plan's rule the client reports an impostor; under the alternative it
    retries. Both outcomes are measured; neither sends a credential to an unproven socket."""
    first = server.client()
    assert first.call("echo", {"n": 0})["structuredContent"] == {"n": 0}
    server.app.stall_s = 2.6
    stalled = threading.Thread(target=lambda: first.call("echo", {"n": 1}))
    stalled.start()
    time.sleep(0.2)  # the loop is now blocked until about t = 2.6 s
    late = server.client(silent_timeout=policy)
    start = time.monotonic()
    if policy == "unverified":
        with pytest.raises(ClientError) as excinfo:
            late.call("echo", {"n": 2})
        outcome = (excinfo.value.code, excinfo.value.exit_code, excinfo.value.retryable)
        assert outcome == ("listener_unverified", 2, False)
        assert late.stats["overload_retries"] == 0
        assert late.authorization_bytes_sent() == 0
    else:
        assert late.call("echo", {"n": 2})["structuredContent"] == {"n": 2}
        outcome = ("ready", 0, None)
        assert late.stats["overload_retries"] >= 1 and late.stats["proofs_ok"] == 1
        final = late.serial
        early = b"".join(chunk for serial, chunk in late.sent if serial != final)
        assert early and b"authorization" not in early.lower()
    elapsed = time.monotonic() - start
    stalled.join(10)
    late.close()
    first.close()
    record("outcome", list(outcome))
    record("elapsed_s", round(elapsed, 3))
    record("late_client_stats", dict(late.stats))


def test_silent_impostor_under_the_overloaded_rule_never_gets_a_credential(record):
    pin, epoch = secrets.token_bytes(32), secrets.token_hex(16)
    impostor = Impostor("silent", pin, epoch)
    client = _client_for(impostor, pin, epoch, overall_deadline_s=4.5, silent_timeout="overloaded")
    start = time.monotonic()
    with pytest.raises(ClientError) as excinfo:
        client.call("echo")
    elapsed = time.monotonic() - start
    impostor.close()
    record("elapsed_s", round(elapsed, 3))
    record("attempts", client.stats["connections_opened"])
    assert (excinfo.value.code, excinfo.value.exit_code) == ("listener_overloaded", 1)
    assert elapsed <= 4.8 and client.stats["connections_opened"] >= 2
    assert (
        client.authorization_bytes_sent() == 0 and b"authorization" not in impostor.received.lower()
    )


# ------------------------------------------------- independent-review folds (R1-R6) ----
def test_unauthenticated_sockets_cannot_lock_out_the_listener_at_the_ceiling(
    server_factory, record
):
    """Review finding 1. Stalled-body and idle sockets hold no slot and no timer; at the
    connection ceiling the oldest one the application never vouched for is closed."""
    server = server_factory(max_connections=40)
    counts = server.admission.counts
    seat = connect(server.port)  # the oldest connection of all, with a valid credential
    seat.sendall(mcp_request(server.bound, "tools/list", {}))
    assert read_reply(seat).status == 200
    held: list[socket.socket] = [seat]
    try:
        stalled_head = (
            f"POST /mcp HTTP/1.1\r\nhost: {server.bound}\r\n"
            "content-type: application/json\r\ncontent-length: 10\r\n\r\n"
        ).encode("ascii")
        for index in range(39):
            sock = connect(server.port)
            held.append(sock)
            if index < 20:
                sock.sendall(stalled_head)  # head only: the body never arrives
            else:
                sock.sendall(proof_request(server.bound))
                assert read_reply(sock).status == 200  # then idle
        wait_for(
            lambda: (
                len(server.server.server_state.connections) == 40
                and server.slots.in_use == 0
                and len(server.app.asgi_calls) == 40
            ),
            what="ceiling full of unslotted sockets",
        )
        assert len(server.admission.unauthenticated) == 39
        client = server.client()
        start = time.monotonic()
        assert client.call("echo", {"ok": 1})["structuredContent"] == {"ok": 1}
        elapsed = time.monotonic() - start
        assert client.stats["overload_retries"] == 0 and elapsed < 2.0
        assert counts["dropped:evicted_at_ceiling"] == 1
        assert counts["refused:429:connection_ceiling"] == 0
        _, how, _ = read_to_end(held[1], timeout=3.0)  # the oldest unvouched socket
        assert how in ("eof", "reset")
        for _ in range(100):  # churn far past the ceiling
            with connect(server.port) as sock:
                sock.sendall(proof_request(server.bound))
                assert read_reply(sock).status == 200
        seat.sendall(mcp_request(server.bound, "tools/call", {"name": "whoami"}))
        assert read_reply(seat).status == 200  # never evicted
        assert client.call("echo", {"ok": 2})["structuredContent"] == {"ok": 2}
        assert client.stats["idle_reconnects"] == 0  # vouched for after its first /mcp
        assert client.stats["upstream_connection_lost"] == 0
        client.close()
        record("evicted", counts["dropped:evicted_at_ceiling"])
        record("client_elapsed_s", round(elapsed, 3))
    finally:
        for sock in held:
            sock.close()


def test_targets_that_are_not_origin_form_are_400_with_zero_dispatch(server, record):
    """Review finding 2. The adapter classifies by path; a target without a leading slash
    is refused for every request, so a change in how Uvicorn maps it cannot matter."""
    body = proof_body()
    table = []
    for label, start_line in {
        "absolute-form proof": f"POST http://{server.bound}{adm.PROOF_PATH} HTTP/1.1",
        "absolute-form /mcp": f"POST http://{server.bound}/mcp HTTP/1.1",
        "asterisk-form": "OPTIONS * HTTP/1.1",
        "authority-form": f"CONNECT {server.bound} HTTP/1.1",
        "no leading slash": "POST listener-proof HTTP/1.1",
    }.items():
        request = (
            f"{start_line}\r\nhost: {server.bound}\r\ncontent-type: application/json\r\n"
            f"content-length: {len(body)}\r\n\r\n"
        ).encode("ascii") + body
        status, raw, how = exchange(server.port, request)
        table.append({"case": label, "status": status, "reason": reason_of(raw)})
        assert status == 400 and reason_of(raw) == "target_form" and how == "eof", label
    assert dispatch_counts(server) == ZERO
    record("cases", table)


def test_early_response_then_pipelined_request_is_refused(server_factory, record):
    """Review finding 3, kept as policy: a request sent before the previous exchange is
    complete is never dispatched. Plain Uvicorn serves it; the managed client never
    pipelines."""
    observed = {}
    for label, adapter in (("adapter", True), ("plain_uvicorn", False)):
        server = server_factory(adapter=adapter)
        head = (
            f"POST /early HTTP/1.1\r\nhost: {server.bound}\r\ncontent-length: 10\r\n\r\n"
        ).encode("ascii")
        with connect(server.port) as sock:
            sock.sendall(head + b"12345")
            assert read_reply(sock).status == 401
            sock.sendall(
                b"67890" + f"GET /next HTTP/1.1\r\nhost: {server.bound}\r\n\r\n".encode("ascii")
            )
            raw, how, _ = read_to_end(sock, timeout=3.0)
        observed[label] = {
            "second_status": status_of(raw),
            "end": how,
            "asgi_calls": list(server.app.asgi_calls),
        }
    record("observed", observed)
    assert observed["adapter"]["second_status"] == 400
    assert observed["adapter"]["asgi_calls"] == [("POST", "/early")]
    assert observed["plain_uvicorn"]["second_status"] == 404
    assert ("GET", "/next") in observed["plain_uvicorn"]["asgi_calls"]


def test_ordinary_request_with_a_long_split_start_line_matches_plain_uvicorn(
    server_factory, record
):
    """Review finding 4. The 8192-byte proof cap must not apply before the start line
    shows the request is a proof, however the bytes are segmented."""
    observed = {}
    for label, adapter in (("adapter", True), ("plain_uvicorn", False)):
        server = server_factory(adapter=adapter)
        request = ("GET /" + "a" * 9000 + f" HTTP/1.1\r\nhost: {server.bound}\r\n\r\n").encode(
            "ascii"
        )
        statuses = []
        for cut in (None, 4000, 8500):
            with connect(server.port) as sock:
                if cut is None:
                    sock.sendall(request)
                else:
                    sock.sendall(request[:cut])
                    time.sleep(0.2)
                    sock.sendall(request[cut:])
                statuses.append(read_reply(sock).status)
        observed[label] = statuses
    record("observed", observed)
    assert observed["adapter"] == observed["plain_uvicorn"] == [404, 404, 404]


def test_duplicate_origin_is_403_with_zero_dispatch(server):
    """Review finding 5."""
    good = f"origin: http://{server.bound}"
    for extra in (
        (good, good),
        (good, "origin: http://evil.example"),
        ("origin: http://evil.example", good),
    ):
        status, raw, _ = exchange(server.port, proof_request(server.bound, extra=extra))
        assert status == 403 and reason_of(raw) == "forbidden_context", extra
    assert dispatch_counts(server) == ZERO


# ------------------------------------------------- stuck peers, eviction and vouching ----
def _on_loop(server, call):
    """Run ``call`` on the server's event loop and return its result."""
    done: queue.Queue = queue.Queue()
    server.app.loop.call_soon_threadsafe(lambda: done.put(call()))
    return done.get(timeout=5)


def _connection_states(server):
    def read():
        return sorted(
            (p._adm_state, p.transport.is_closing()) for p in server.server.server_state.connections
        )

    return _on_loop(server, read)


def _make_unflushable(server, limit: int = 40000):
    """An idle, never-vouched socket whose peer does not read: after enough small replies
    the server transport holds bytes it cannot send. Returns (socket, requests sent)."""
    sock = socket.socket()
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1)
    sock.settimeout(5)
    sock.connect(("127.0.0.1", server.port))
    key = sock.getsockname()[:2]
    wait_for(lambda: key in server.admission.by_peer, what="connection tracked")
    protocol = server.admission.by_peer[key]
    request = f"GET /x HTTP/1.1\r\nhost: {server.bound}\r\n\r\n".encode("ascii")
    for sent in range(1, limit + 1):
        calls = len(server.app.asgi_calls)
        sock.sendall(request)
        give_up = time.monotonic() + 5
        while len(server.app.asgi_calls) <= calls or protocol._adm_state != "idle":
            assert time.monotonic() < give_up, "request not served"
            time.sleep(0.0002)
        if sent % 8 == 0 and _on_loop(server, protocol.transport.get_write_buffer_size) > 0:
            return sock, protocol, sent
    raise AssertionError(f"transport still flushed after {limit} requests")


def test_a_peer_that_never_reads_is_aborted_not_left_closing(server_factory, record):
    """``transport.close()`` waits for buffered output; with a peer that never reads
    the connection was never lost, stayed counted and could not be evicted again."""
    server = server_factory(max_connections=6, rate_per_sec=1e6, burst=1e6, timeout_keep_alive=300)
    # Accepted sockets inherit the listener's send buffer: a small one is filled sooner.
    server.sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4096)
    connections = server.server.server_state.connections
    held: list[socket.socket] = []
    try:
        stuck = [_make_unflushable(server) for _ in range(3)]
        held += [item[0] for item in stuck]
        record("requests_until_unflushable", [item[2] for item in stuck])
        for _ in range(3):
            sock = connect(server.port)
            held.append(sock)
            sock.sendall(proof_request(server.bound))
            assert read_reply(sock).status == 200
        assert len(connections) == 6
        # Two newcomers evict the two oldest sockets, which are unflushable.
        for _ in range(2):
            sock = connect(server.port)
            held.append(sock)
            sock.sendall(proof_request(server.bound))
            assert read_reply(sock).status == 200
        wait_for(lambda: len(connections) == 6, what="evicted sockets lost")
        assert stuck[0][1] not in connections and stuck[1][1] not in connections
        assert server.admission.counts["dropped:evicted_at_ceiling"] == 2
        # The third starts a request and stalls: 408 at the deadline, then the drain ends.
        stuck[2][0].sendall(b"G")
        wait_for(
            lambda: server.admission.counts["refused:408:deadline"] == 1,
            timeout=4,
            what="408",
        )
        wait_for(
            lambda: stuck[2][1] not in connections and server.admission.lingering == 0,
            timeout=3,
            what="refused unflushable socket lost",
        )
        states = _connection_states(server)
        record("states_after", states)
        assert len(states) == 5 and all(not closing for _state, closing in states)
        assert server.admission.counts["refused:429:connection_ceiling"] == 0
    finally:
        for sock in held:
            sock.close()


def test_kept_alive_heads_cannot_hold_the_connection_ceiling(server_factory, record):
    """A request head begun on a kept-alive socket holds no slot; it is evictable."""
    server = server_factory(max_connections=40)
    held: list[socket.socket] = []
    try:
        for _ in range(40):
            sock = connect(server.port)
            held.append(sock)
            sock.sendall(f"GET /x HTTP/1.1\r\nhost: {server.bound}\r\n\r\n".encode("ascii"))
            assert read_reply(sock).status == 404
        for sock in held:
            sock.sendall(b"GET /y HTTP/1.1\r\n")  # a head that is never finished
        wait_for(
            lambda: [state for state, _ in _connection_states(server)] == ["head"] * 40,
            what="40 kept-alive heads",
        )
        assert server.slots.in_use == 0
        statuses = []
        for _ in range(3):
            with connect(server.port) as sock:
                sock.sendall(proof_request(server.bound))
                statuses.append(read_reply(sock).status)
        record("legitimate_proofs_during_the_hold", statuses)
        assert statuses == [200, 200, 200]
        assert server.admission.counts["refused:429:connection_ceiling"] == 0
        assert server.admission.counts["dropped:evicted_at_ceiling"] >= 1
    finally:
        for sock in held:
            sock.close()


def test_vouching_matches_the_connection_object_not_an_equal_address(server):
    """An equal ``(host, port)`` from elsewhere must not vouch for a connection."""
    with connect(server.port) as sock:
        sock.sendall(proof_request(server.bound))
        assert read_reply(sock).status == 200
        key = sock.getsockname()[:2]
        admission = server.admission
        protocol = admission.by_peer[key]
        equal_copy = (str(key[0]), int(str(key[1])))
        assert equal_copy == protocol.client and equal_copy is not protocol.client
        assert _on_loop(server, lambda: admission.mark_authenticated(equal_copy)) is False
        assert _on_loop(server, lambda: admission.mark_authenticated(None)) is False
        assert _on_loop(server, lambda: admission.proof_admitted(protocol.client)) is False
        assert protocol in admission.unauthenticated
        assert _on_loop(server, lambda: admission.mark_authenticated(protocol.client)) is True
        assert protocol not in admission.unauthenticated


def test_proof_responder_backstop_refuses_a_proof_that_skipped_admission(server_factory, record):
    """Defence in depth: if a request reached the proof path without an admitted
    proof in flight (here: no adapter at all), the responder does not serve it."""
    server = server_factory(adapter=False)
    server.app.admission = adm.Admission(
        adm.AdmissionPolicy(expected_host=server.bound.encode("ascii"))
    )
    status, raw, _ = exchange(
        server.port, proof_request(server.bound, extra=("connection: close",))
    )
    record("status", status)
    assert status == 404 and raw.endswith(b"\r\n\r\n{}")
    assert server.app.proofs_served == 0 and len(server.app.asgi_calls) == 1
    server.app.admission = None  # the control harness tracks no connections


DEFAULT_CEILING = 256


def _raise_descriptor_limit(needed: int) -> None:
    """POSIX only: lift the soft descriptor limit to the hard one when it is below need."""
    try:
        import resource
    except ImportError:  # Windows has no per-process descriptor limit of this kind
        return
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    if soft != resource.RLIM_INFINITY and soft < needed:
        target = needed if hard == resource.RLIM_INFINITY else min(needed, hard)
        resource.setrlimit(resource.RLIMIT_NOFILE, (target, hard))
        soft = target
    if soft != resource.RLIM_INFINITY and soft < needed:
        pytest.skip(f"POSIX descriptor limit {soft} is below the {needed} this case opens")


def test_accept_burst_at_the_ceiling_stays_bounded(server_factory, record):
    """The acceptance case runs at the default ceiling of 256, with no override."""
    _raise_descriptor_limit(2 * DEFAULT_CEILING + 512)
    _accept_burst_stays_bounded(server_factory, record, None)


def test_accept_burst_at_a_scaled_ceiling_stays_bounded(server_factory, record):
    _accept_burst_stays_bounded(server_factory, record, 40)


def _accept_burst_stays_bounded(server_factory, record, ceiling: int | None) -> None:
    """Every newcomer admitted over the ceiling frees exactly one descriptor."""
    override = {} if ceiling is None else {"max_connections": ceiling}
    server = server_factory(rate_per_sec=1e6, burst=1e6, **override)
    ceiling = server.admission.policy.max_connections
    assert ceiling == (DEFAULT_CEILING if not override else override["max_connections"])
    connections = server.server.server_state.connections
    peak = {"n": 0, "run": True}

    def sample():
        peak["n"] = max(peak["n"], len(connections))
        if peak["run"]:
            server.app.loop.call_later(0.001, sample)

    held: list[socket.socket] = []
    lock = threading.Lock()
    try:
        for _ in range(ceiling):
            sock = connect(server.port)
            held.append(sock)
            sock.sendall(f"GET /x HTTP/1.1\r\nhost: {server.bound}\r\n\r\n".encode("ascii"))
            assert read_reply(sock).status == 404
        assert len(connections) == ceiling
        server.app.loop.call_soon_threadsafe(sample)
        go, outcomes = threading.Event(), []

        def worker():
            go.wait()
            try:
                sock = connect(server.port)
                with lock:
                    held.append(sock)
                sock.sendall(proof_request(server.bound))
                outcomes.append(read_reply(sock).status)
            except OSError as exc:
                outcomes.append(type(exc).__name__)

        threads = [threading.Thread(target=worker) for _ in range(160)]
        for thread in threads:
            thread.start()
        time.sleep(0.2)
        go.set()
        for thread in threads:
            thread.join(30)
        wait_for(lambda: server.admission.lingering == 0, timeout=5, what="drains done")
        time.sleep(0.3)
        peak["run"] = False
        settled = len(connections)
        record("outcomes", {str(k): outcomes.count(k) for k in set(outcomes)})
        record("peak_connections", peak["n"])
        record("settled_connections", settled)
        record("ceiling", ceiling)
        assert len(outcomes) == 160
        assert settled <= ceiling
        assert peak["n"] <= ceiling + 2 * 32  # one or two accept batches of `backlog` in flight
    finally:
        peak["run"] = False
        for sock in held:
            sock.close()


# ------------------------------------- exact refusal precedence and total bucket debits ----
FORWARDING_NAMES = (
    "Forwarded",
    "Via",
    "X-Forwarded-For",
    "X-Forwarded-Host",
    "X-Forwarded-Proto",
    "X-Real-IP",
)
UNFRAMED_NAMES = ("Transfer-Encoding", "Content-Encoding", "Expect", "Upgrade")


class CountingBucket:
    """``debits`` is the number of tokens actually taken; ``attempts`` every ``take``."""

    def __init__(self, tokens: int = 10_000) -> None:
        self.tokens, self.debits, self.attempts = tokens, 0, 0

    def take(self) -> bool:
        self.attempts += 1
        if self.tokens <= 0:
            return False
        self.tokens -= 1
        self.debits += 1
        return True


def test_header_sets_digits_pattern_and_limits_are_the_exact_specified_ones():
    assert frozenset(name.lower().encode() for name in FORWARDING_NAMES) == adm._FORWARDING
    assert frozenset(name.lower().encode() for name in UNFRAMED_NAMES) == adm._UNFRAMED
    assert adm._DIGITS.pattern == rb"^(?:0|[1-9][0-9]*)$"
    policy = adm.AdmissionPolicy(expected_host=b"127.0.0.1:1")
    assert (policy.max_anonymous, policy.max_connections, policy.deadline_s) == (
        32,
        256,
        2.0,
    )
    assert (policy.proof_head_max, policy.proof_head_lines_max) == (8192, 64)
    assert (policy.proof_body_max, policy.rate_per_sec, policy.burst) == (
        512,
        60.0,
        120.0,
    )
    for function in (adm.build_config, lst.build_managed_server, lst.serve_managed):
        defaults = inspect.signature(function).parameters
        assert defaults["timeout_keep_alive"].default == 30 and defaults["backlog"].default == 32


ZERO_DEBIT_REFUSALS = {
    "authorization + foreign origin": (
        {"extra": ("authorization: Bearer x", "origin: http://evil.example")},
        400,
        "authorization_not_allowed",
    ),
    "authorization + forwarding": (
        {"extra": ("authorization: Bearer x", "x-forwarded-for: 192.0.2.1")},
        400,
        "authorization_not_allowed",
    ),
    "wrong method + wrong host": (
        {"method": "GET", "host": "127.0.0.1:1"},
        405,
        "method_not_allowed",
    ),
    "wrong method + authorization": (
        {"method": "PUT", "extra": ("authorization: Bearer x",)},
        405,
        "method_not_allowed",
    ),
    "no host": ({"host": None}, 400, "host_required"),
    "two hosts": ({"extra": ("host: 127.0.0.1:1",)}, 400, "host_required"),
    "wrong host + authorization": (
        {"host": "127.0.0.1:1", "extra": ("authorization: Bearer x",)},
        421,
        "misdirected_host",
    ),
    "foreign origin": (
        {"extra": ("origin: http://evil.example",)},
        403,
        "forbidden_context",
    ),
    "http/1.0": ({"version": "HTTP/1.0"}, 400, "malformed_head"),
    "encoded target": ({"target": "/listener%2Dproof"}, 400, "malformed_target"),
    "forbidden context + bad framing": (
        {"extra": ("via: 1.1 proxy", "transfer-encoding: chunked")},
        403,
        "forbidden_context",
    ),
}


@pytest.mark.parametrize("label", sorted(ZERO_DEBIT_REFUSALS))
def test_refusals_before_admission_debit_zero_tokens(server_factory, label):
    options, expected_status, expected_reason = ZERO_DEBIT_REFUSALS[label]
    bucket = CountingBucket()
    server = server_factory(bucket=bucket)
    status, raw, _ = exchange(server.port, proof_request(server.bound, **options))
    assert (status, reason_of(raw)) == (expected_status, expected_reason)
    assert (bucket.debits, bucket.attempts) == (0, 0)
    assert dispatch_counts(server) == ZERO


@pytest.mark.parametrize("name", FORWARDING_NAMES)
def test_every_forwarding_header_is_403_with_zero_debit(server_factory, name):
    bucket = CountingBucket()
    server = server_factory(bucket=bucket)
    status, raw, _ = exchange(server.port, proof_request(server.bound, extra=(f"{name}: a",)))
    assert (status, reason_of(raw)) == (403, "forbidden_context")
    assert bucket.attempts == 0 and dispatch_counts(server) == ZERO


@pytest.mark.parametrize("name", UNFRAMED_NAMES)
def test_every_unframed_header_is_400_with_one_debit(server_factory, name):
    bucket = CountingBucket()
    server = server_factory(bucket=bucket)
    status, raw, _ = exchange(server.port, proof_request(server.bound, extra=(f"{name}: a",)))
    assert (status, reason_of(raw)) == (400, "framing_not_allowed")
    assert bucket.debits == 1 and dispatch_counts(server) == ZERO


FRAMING_REFUSALS = {
    "leading zero": ({"content_length": "01"}, 400, "content_length_invalid"),
    "negative": ({"content_length": "-1"}, 400, "content_length_invalid"),
    "plus sign": ({"content_length": "+1"}, 400, "content_length_invalid"),
    "empty": ({"content_length": ""}, 400, "content_length_invalid"),
    "two lengths": ({"extra": ("content-length: 91",)}, 400, "content_length_invalid"),
    "bad length before bad type": (
        {"content_length": "01", "content_type": "text/plain"},
        400,
        "content_length_invalid",
    ),
    "unframed before bad length": (
        {"content_length": "01", "extra": ("expect: 100-continue",)},
        400,
        "framing_not_allowed",
    ),
    "wrong type": ({"content_type": "text/plain"}, 400, "content_type_invalid"),
    "no type": ({"content_type": None}, 400, "content_type_invalid"),
    "bad type before five digits": (
        {"content_length": "10000", "content_type": "text/plain"},
        400,
        "content_type_invalid",
    ),
    "five digits": ({"content_length": "10000"}, 413, "body_too_large"),
    "513": ({"content_length": "513"}, 413, "body_too_large"),
}


@pytest.mark.parametrize("label", sorted(FRAMING_REFUSALS))
def test_framing_refusals_come_after_exactly_one_debit(server_factory, label):
    options, expected_status, expected_reason = FRAMING_REFUSALS[label]
    bucket = CountingBucket()
    server = server_factory(bucket=bucket)
    status, raw, _ = exchange(server.port, proof_request(server.bound, b"", **options))
    assert (status, reason_of(raw)) == (expected_status, expected_reason)
    assert (bucket.debits, bucket.attempts) == (1, 1)
    assert dispatch_counts(server) == ZERO


def test_empty_bucket_is_429_with_zero_debit_and_authorization_still_400(
    server_factory,
):
    bucket = CountingBucket(tokens=0)
    server = server_factory(bucket=bucket)
    status, raw, _ = exchange(server.port, proof_request(server.bound))
    assert (status, reason_of(raw)) == (429, "rate_limited")
    assert (bucket.debits, bucket.attempts) == (0, 1)
    status, raw, _ = exchange(
        server.port, proof_request(server.bound, extra=("authorization: Bearer x",))
    )
    assert (status, reason_of(raw)) == (400, "authorization_not_allowed")
    assert (bucket.debits, bucket.attempts) == (0, 1)
    assert dispatch_counts(server) == ZERO


def test_head_timeout_debits_zero_and_body_timeout_debits_one(server_factory, record):
    bucket = CountingBucket()
    server = server_factory(bucket=bucket, deadline_s=0.4)
    for partial in (
        b"",
        b"POST /listener-proof HTTP/1.1\r\nhost: " + server.bound.encode(),
    ):
        with connect(server.port) as sock:
            sock.sendall(partial)
            raw, _, elapsed = read_to_end(sock, 3)
        assert (status_of(raw), reason_of(raw)) == (408, "deadline")
        assert 0.3 <= elapsed <= 1.5
    assert (bucket.debits, bucket.attempts) == (0, 0)
    with connect(server.port) as sock:
        sock.sendall(proof_request(server.bound, b"", content_length=10))  # body never sent
        raw, _, _ = read_to_end(sock, 3)
    assert (status_of(raw), reason_of(raw)) == (408, "deadline")
    assert (bucket.debits, bucket.attempts) == (1, 1)
    assert server.admission.counts["refused:408:deadline"] == 3
    assert len(server.admission.deadlines) == 3  # one callback per connection, none re-armed
    record("deadline_callbacks", list(server.admission.deadlines))
    assert dispatch_counts(server) == ZERO


def test_pending_proof_timeout_is_a_silent_abort_after_one_debit(server_factory):
    bucket = CountingBucket()
    server = server_factory(bucket=bucket, deadline_s=0.4)
    server.app.hold_proofs = True
    try:
        with connect(server.port) as sock:
            sock.sendall(proof_request(server.bound))
            raw, how, elapsed = read_to_end(sock, 3)
        assert raw == b"" and how in ("eof", "reset") and 0.3 <= elapsed <= 1.5
        assert server.admission.counts["dropped:deadline_while_proof_pending"] == 1
        assert not any(key.startswith("refused:") for key in server.admission.counts)
        assert (bucket.debits, bucket.attempts) == (1, 1)
        assert server.slots.in_use == 0
        assert server.slots.acquired_total == server.slots.released_total == 1
    finally:
        server.app.release_proofs()
    time.sleep(0.2)
    assert len(server.app.asgi_calls) == 1 and server.app.run_asgi_tasks == 1


def test_buffered_excess_is_400_then_a_bounded_linger_drain(server_factory):
    bucket = CountingBucket()
    server = server_factory(bucket=bucket, linger_s=0.6)
    with connect(server.port) as sock:
        sock.sendall(proof_request(server.bound) + b"x")
        reply = read_reply(sock)
        assert reply.status == 400 and json.loads(reply.body) == {"error": "pipelined_request"}
        assert reply.headers[b"connection"] == b"close"
        # half-closed and still draining input (set on the server thread just after the write)
        wait_for(lambda: server.admission.lingering == 1, 0.5, "linger drain to start")
        assert server.slots.in_use == 0  # the slot is settled before the drain ends
        assert sock.recv(1) == b""  # write_eof: the reply is followed by FIN, not a reset
        wait_for(lambda: server.admission.lingering == 0, 3, "end of the linger drain")
        wait_for(lambda: not server.admission.by_peer, 3, "abort after the drain")
    assert (bucket.debits, bucket.attempts) == (1, 1)
    assert server.admission.counts["refused:400:pipelined_request"] == 1
    assert server.slots.acquired_total == server.slots.released_total == 1
    assert dispatch_counts(server) == ZERO


def test_buffered_excess_without_linger_capacity_is_aborted_at_once(server_factory):
    bucket = CountingBucket()
    server = server_factory(bucket=bucket, linger_s=5.0, max_lingering=0)
    start = time.monotonic()
    with connect(server.port) as sock:
        sock.sendall(proof_request(server.bound) + b"x")
        raw, how, _ = read_to_end(sock, 3)
        wait_for(lambda: not server.admission.by_peer, 3, "immediate abort")
    assert time.monotonic() - start < 3.0  # not the 5 s drain
    assert status_of(raw) in (400, None) and how in ("eof", "reset")
    assert server.admission.lingering == 0
    assert server.admission.counts["refused:400:pipelined_request"] == 1
    assert (bucket.debits, bucket.attempts) == (1, 1)
    assert dispatch_counts(server) == ZERO


def test_bytes_while_a_proof_is_pending_abort_without_reply_after_one_debit(
    server_factory,
):
    bucket = CountingBucket()
    server = server_factory(bucket=bucket)
    server.app.hold_proofs = True
    try:
        with connect(server.port) as sock:
            sock.sendall(proof_request(server.bound))
            wait_for(lambda: len(server.app.asgi_calls) == 1, what="proof pending")
            sock.sendall(b"x")
            raw, how, elapsed = read_to_end(sock, 3)
        assert raw == b"" and how in ("eof", "reset") and elapsed < 1.5
        assert server.admission.counts["dropped:pipelined_while_proof_pending"] == 1
        assert server.admission.lingering == 0
        assert (bucket.debits, bucket.attempts) == (1, 1)
        wait_for(lambda: server.slots.in_use == 0, what="slot released")
        assert server.slots.acquired_total == server.slots.released_total == 1
    finally:
        server.app.release_proofs()
    time.sleep(0.2)
    assert len(server.app.asgi_calls) == 1 and server.app.run_asgi_tasks == 1


def test_keep_alive_proof_at_the_slot_ceiling_is_429_with_zero_further_debit(
    server_factory,
):
    bucket = CountingBucket()
    server = server_factory(bucket=bucket)
    with connect(server.port) as established:
        established.sendall(proof_request(server.bound))
        assert read_reply(established).status == 200
        wait_for(lambda: server.slots.in_use == 0, what="proof slot released")
        assert (bucket.debits, bucket.attempts) == (1, 1)
        holders = [connect(server.port) for _ in range(32)]
        try:
            wait_for(lambda: server.slots.in_use == 32, what="32 slots")
            established.sendall(proof_request(server.bound))
            raw, _, _ = read_to_end(established, 3)
            assert (status_of(raw), reason_of(raw)) == (429, "anonymous_ceiling")
            assert (bucket.debits, bucket.attempts) == (1, 1)
        finally:
            for sock in holders:
                sock.close()
    wait_for(lambda: server.slots.in_use == 0, what="slots back to 0")
    assert server.app.proofs_served == 1 and len(server.app.asgi_calls) == 1


def test_every_refusal_and_drop_is_counted_once_in_its_drop_class(server_factory):
    server = server_factory(bucket=CountingBucket(tokens=1))
    assert exchange(server.port, proof_request(server.bound, method="GET"))[0] == 405
    assert exchange(server.port, proof_request(server.bound, b"", content_length="01"))[0] == 400
    assert exchange(server.port, proof_request(server.bound))[0] == 429  # bucket is now empty
    with connect(server.port) as sock:
        assert status_of(read_to_end(sock, 3)[0]) == 408
    holders = [connect(server.port) for _ in range(32)]
    try:
        wait_for(lambda: server.slots.in_use == 32, what="32 slots")
        assert exchange(server.port, b"")[0] == 429
    finally:
        for sock in holders:
            sock.close()
    wait_for(lambda: server.slots.in_use == 0, what="slots back to 0")
    snapshot = server.app.drops.snapshot()
    assert snapshot["totals"] == {
        "malformed": 2,
        "rate": 1,
        "admission": 1,
        "deadline": 1,
        "internal": 0,
    }
    assert snapshot["saturated"] is False and snapshot["report_loss"] is False


# --------------------------------------------------------------- canonical wire format ----
def _request_json(**changes: str) -> bytes:
    """A request body built from raw JSON text per member, so any literal can be placed."""
    members = {
        "v": "1",
        "key_id": json.dumps(KEY_ID),
        "bik_gen": "1",
        "client_nonce": json.dumps("ab" * 32),
        **changes,
    }
    return ("{" + ",".join(f'"{name}":{text}' for name, text in members.items()) + "}").encode()


def test_lp_is_a_two_byte_big_endian_length_prefix():
    assert wire.lp(b"") == b"\x00\x00"
    assert wire.lp(b"abc") == b"\x00\x03abc"
    assert wire.lp(b"x" * 258)[:2] == struct.pack(">H", 258) == b"\x01\x02"
    assert len(wire.lp(b"x" * 65535)) == 65537
    with pytest.raises(wire.ProofError):
        wire.lp(b"x" * 65536)
    with pytest.raises(wire.ProofError):
        wire.lp("abc")


def test_pin_and_tag_match_an_independent_derivation():
    bik, client_nonce, server_nonce = (secrets.token_bytes(32) for _ in range(3))
    instance_id, bus_epoch = secrets.token_bytes(16), secrets.token_bytes(16)
    bound = "[::1]:8765"
    pin = wire.derive_pin(bik, KEY_ID)
    assert pin == derive_pin(bik, KEY_ID)  # the reference client's implementation
    assert (
        pin
        == hmac.new(
            bik, b"agent-bus/listener-pin/v1\x00" + KEY_ID.encode(), hashlib.sha256
        ).digest()
    )
    request = wire.ProofRequest(KEY_ID, 1, client_nonce)
    response = wire.ProofResponse(server_nonce, instance_id, bus_epoch, bound)
    tag = wire.derive_tag(pin, request, response)
    assert response.tag == b"" and len(tag) == 32
    assert tag == wire.derive_tag(pin, request, dataclasses.replace(response, tag=tag))
    assert tag == compute_tag(
        pin,
        key_id=KEY_ID,
        client_nonce=client_nonce,
        server_nonce=server_nonce,
        instance_id=instance_id.hex(),
        bus_epoch=bus_epoch.hex(),
        bound=bound,
    )
    message = b"agent-bus/listener-proof/v1\x00" + b"".join(
        struct.pack(">H", len(part)) + part
        for part in (
            KEY_ID.encode(),
            client_nonce,
            server_nonce,
            instance_id,
            bus_epoch,
            bound.encode(),
        )
    )
    assert tag == hmac.new(pin, message, hashlib.sha256).digest()
    malformed = (
        (dataclasses.replace(request, client_nonce=b"x" * 31), response),
        (dataclasses.replace(request, key_id="a b"), response),
        (request, dataclasses.replace(response, server_nonce=b"x" * 33)),
        (request, dataclasses.replace(response, instance_id=b"x" * 32)),
        (request, dataclasses.replace(response, bus_epoch=b"")),
        (request, dataclasses.replace(response, bound="localhost:1")),
    )
    for bad_request, bad_response in malformed:
        with pytest.raises(wire.ProofError):
            wire.derive_tag(pin, bad_request, bad_response)
    with pytest.raises(wire.ProofError):
        wire.derive_tag(pin[:31], request, response)
    with pytest.raises(wire.ProofError):
        wire.derive_pin(bik[:31], KEY_ID)


def test_request_parser_accepts_the_canonical_form_and_both_generation_bounds():
    request = wire.parse_request(_request_json())
    assert request == wire.ProofRequest(KEY_ID, 1, bytes.fromhex("ab" * 32))
    assert wire.parse_request(wire.encode_request(request)) == request
    assert wire.encode_request(request) == _request_json()
    assert wire.parse_request(_request_json(bik_gen="0")).bik_gen == 0
    assert wire.parse_request(_request_json(bik_gen="2147483647")).bik_gen == 2**31 - 1
    assert wire.parse_request(b" " + _request_json() + b"\r\n \t").bik_gen == 1  # JSON whitespace
    for key_id in ("!", "~", "k" * 64, "a/b:c@d"):
        assert wire.parse_request(_request_json(key_id=json.dumps(key_id))).key_id == key_id


BAD_GENERATIONS = [
    "true",
    "false",
    "1.0",
    "1e0",
    '"1"',
    "null",
    "-1",
    "2147483648",
    "9" * 40,
]
BAD_REQUESTS = {
    "duplicate member": _request_json()[:-1] + b',"v":1}',
    "duplicate generation": _request_json()[:-1] + b',"bik_gen":1}',
    "trailing data": _request_json() + b"x",
    "second object": _request_json() + b"{}",
    "unknown member": _request_json(extra="1"),
    "missing member": b'{"v":1,"key_id":"k","bik_gen":1}',
    "array": b"[1]",
    "empty": b"",
    "nan generation": _request_json(bik_gen="NaN"),
    "infinite generation": _request_json(bik_gen="Infinity"),
    "negative infinity": _request_json(bik_gen="-Infinity"),
    "nan version": _request_json(v="NaN"),
    "boolean version": _request_json(v="true"),
    "float version": _request_json(v="1.0"),
    "string version": _request_json(v='"1"'),
    "version two": _request_json(v="2"),
    "invalid utf-8": _request_json().replace(b"k-seat-a", b"k-seat-\xff"),
    "byte order mark": b"\xef\xbb\xbf" + _request_json(),
    "utf-16": _request_json().decode().encode("utf-16"),
    "513 bytes": _request_json() + b" " * (513 - len(_request_json())),
    "empty key id": _request_json(key_id='""'),
    "65 character key id": _request_json(key_id=json.dumps("k" * 65)),
    "space in key id": _request_json(key_id='"a b"'),
    "delete in key id": _request_json(key_id='"a\\u007fb"'),
    "non-ascii key id": _request_json(key_id='"k\\u00e9"'),
    "integer key id": _request_json(key_id="7"),
    "uppercase nonce": _request_json(client_nonce=json.dumps("AB" * 32)),
    "63 character nonce": _request_json(client_nonce=json.dumps("a" * 63)),
    "65 character nonce": _request_json(client_nonce=json.dumps("a" * 65)),
    "non-hex nonce": _request_json(client_nonce=json.dumps("g" * 64)),
    "nonce with newline": _request_json(client_nonce=json.dumps("a" * 64 + "\n")),
    "null nonce": _request_json(client_nonce="null"),
}


@pytest.mark.parametrize("label", sorted(BAD_REQUESTS))
def test_request_parser_refuses_everything_else(label):
    with pytest.raises(wire.ProofError):
        wire.parse_request(BAD_REQUESTS[label])


def test_request_parser_requires_bytes_and_encoder_validates():
    with pytest.raises(wire.ProofError):
        wire.parse_request(_request_json().decode())
    for bad in (
        wire.ProofRequest("", 1, bytes(32)),
        wire.ProofRequest("k", True, bytes(32)),
        wire.ProofRequest("k", 2**31, bytes(32)),
        wire.ProofRequest("k", 1, bytes(31)),
    ):
        with pytest.raises(wire.ProofError):
            wire.encode_request(bad)


def test_base64url_is_strict_unpadded_canonical_32_bytes():
    raw = bytes(range(32))
    text = wire.b64u_encode(raw)
    assert len(text) == 43 and "=" not in text and wire.b64u_decode32(text) == raw
    assert wire.b64u_decode32(wire.b64u_encode(b"\xfb\xff" * 16)) == b"\xfb\xff" * 16  # '-' '_'
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    canonical_last = [c for c in alphabet if alphabet.index(c) % 4 == 0]
    assert text[-1] in canonical_last
    stray_bits = text[:-1] + alphabet[alphabet.index(text[-1]) + 1]
    assert base64.urlsafe_b64decode(stray_bits + "=") == raw  # a lenient decoder accepts it
    refused = [
        text + "=",
        stray_bits,
        text[:-1],
        text + "A",
        wire.b64u_encode(b"\xfb\xff" * 16).replace("-", "+").replace("_", "/"),
        text[:-2] + " " + text[-1],
        text.encode(),
        None,
    ]
    for value in refused:
        with pytest.raises(wire.ProofError):
            wire.b64u_decode32(value)


def _response(**changes: Any) -> wire.ProofResponse:
    fields: dict[str, Any] = {
        "server_nonce": bytes(range(32)),
        "instance_id": bytes(range(16)),
        "bus_epoch": bytes(range(16, 32)),
        "bound": "127.0.0.1:8765",
        "tag": bytes(range(32, 64)),
        **changes,
    }
    return wire.ProofResponse(**fields)


def test_response_round_trip_and_strict_grammar():
    response = _response()
    encoded = wire.encode_response(response)
    assert wire.parse_response(encoded) == response
    assert len(wire.encode_response(_response(bound="[::1]:65535"))) <= wire.MAX_RESPONSE_BYTES
    doc = json.loads(encoded)
    assert set(doc) == {"v", "server_nonce", "instance_id", "bus_epoch", "bound", "tag"}
    assert (
        len(doc["server_nonce"]),
        len(doc["instance_id"]),
        len(doc["bus_epoch"]),
    ) == (64, 32, 32)

    def variant(**changes: Any) -> bytes:
        return json.dumps({**doc, **changes}, separators=(",", ":")).encode()

    refused = [
        variant(instance_id=doc["instance_id"].upper()),
        variant(instance_id=doc["instance_id"] + "00"),
        variant(bus_epoch=doc["bus_epoch"][:-2]),
        variant(server_nonce=doc["server_nonce"].upper()),
        variant(tag=doc["tag"] + "="),
        variant(tag=doc["tag"][:-1]),
        variant(bound="localhost:8765"),
        variant(bound="127.0.0.1:0"),
        variant(bound="127.0.0.1:65536"),
        variant(bound="127.0.0.1:08765"),
        variant(bound="127.0.0.2:8765"),
        variant(bound="::1:8765"),
        variant(v=2),
        variant(extra=1),
        encoded + b"x",
        encoded[:-1] + b',"v":1}',
        encoded + b" " * (wire.MAX_RESPONSE_BYTES + 1 - len(encoded)),
    ]
    for raw in refused:
        with pytest.raises(wire.ProofError):
            wire.parse_response(raw)
    for bad in (
        _response(tag=bytes(31)),
        _response(bound="localhost:1"),
        _response(bus_epoch=b""),
    ):
        with pytest.raises(wire.ProofError):
            wire.encode_response(bad)


def test_a_canonical_but_wrong_tag_parses_and_fails_verification():
    bik = secrets.token_bytes(32)
    request = wire.ProofRequest(KEY_ID, 1, secrets.token_bytes(32))
    pin = wire.derive_pin(bik, KEY_ID)
    good = _response()
    tag = wire.derive_tag(pin, request, good)
    good = _response(tag=tag)
    check = {"pin": pin, "request": request}
    assert wire.response_is_valid(good, bound=good.bound, **check)
    wrong = wire.parse_response(wire.encode_response(_response(tag=secrets.token_bytes(32))))
    assert not wire.response_is_valid(wrong, bound=good.bound, **check)
    flipped = _response(tag=bytes([tag[0] ^ 1]) + tag[1:])
    assert not wire.response_is_valid(flipped, bound=good.bound, **check)
    assert not wire.response_is_valid(good, bound="127.0.0.1:8766", **check)
    other_key = {"pin": wire.derive_pin(bik, "k-seat-z"), "request": request}
    assert not wire.response_is_valid(good, bound=good.bound, **other_key)
    replayed = {
        "pin": pin,
        "request": wire.ProofRequest(KEY_ID, 1, secrets.token_bytes(32)),
    }
    assert not wire.response_is_valid(good, bound=good.bound, **replayed)


def test_pin_document_round_trip_and_strictness():
    pin = secrets.token_bytes(32)
    raw = wire.encode_pin_document(1, pin)
    assert json.loads(raw) == {"v": 1, "bik_gen": 1, "pin": wire.b64u_encode(pin)}
    assert wire.parse_pin_document(raw) == (1, pin)
    assert wire.parse_pin_document(wire.encode_pin_document(2**31 - 1, pin))[0] == 2**31 - 1
    text = wire.b64u_encode(pin)
    refused = [
        raw + b"x",
        b'{"v":1,"bik_gen":true,"pin":"%s"}' % text.encode(),
        b'{"v":1,"bik_gen":1,"pin":"%s="}' % text.encode(),
        b'{"v":1,"bik_gen":1,"pin":"%s","pin":"%s"}' % (text.encode(), text.encode()),
        b'{"v":1,"bik_gen":1,"pin":"%s","key_id":"k"}' % text.encode(),
        b'{"v":1,"bik_gen":2147483648,"pin":"%s"}' % text.encode(),
    ]
    for value in refused:
        with pytest.raises(wire.ProofError):
            wire.parse_pin_document(value)
    with pytest.raises(wire.ProofError):
        wire.encode_pin_document(-1, pin)
    with pytest.raises(wire.ProofError):
        wire.encode_pin_document(1, pin[:31])


# ------------------------------------------------------------------ proof-drop counters ----
def test_drop_counter_saturates_at_two_to_the_64_minus_one_and_stays_flagged():
    top = 2**64 - 1
    assert wire.COUNTER_MAX == top == 18_446_744_073_709_551_615
    drops = wire.ProofDrops(bytes(16), counts={"malformed": top - 1})
    assert wire.DROP_KINDS == ("malformed", "rate", "admission", "deadline", "internal")
    drops.record("malformed")
    assert drops.snapshot()["totals"]["malformed"] == top and drops.saturated is False
    drops.record("malformed")  # the second drop is the first one lost
    assert drops.snapshot()["totals"]["malformed"] == top and drops.saturated is True
    drops("rate")  # the storage sink's call spelling is the same operation
    drops.record("no such kind")
    snapshot = drops.snapshot()
    assert snapshot["saturated"] is True  # sticky, although the later drops were counted
    assert snapshot["totals"] == {
        "malformed": top,
        "rate": 1,
        "admission": 0,
        "deadline": 0,
        "internal": 1,
    }
    for bad in (
        {"malformed": top + 1},
        {"malformed": -1},
        {"other": 1},
        {"rate": True},
    ):
        with pytest.raises(wire.ProofError):
            wire.ProofDrops(bytes(16), counts=bad)
    with pytest.raises(wire.ProofError):
        wire.ProofDrops(bytes(15))
    for generation in (0, -1, True, "1", 2**64):  # zero would read as stale to the doctor
        with pytest.raises(wire.ProofError):
            wire.ProofDrops(bytes(16), generation=generation)


PROOF_HEALTH_FIELDS = {
    "v",
    "generation",
    "instance_id",
    "ts",
    "totals",
    "saturated",
    "report_loss",
    "active_connections",
}


def test_drop_snapshot_is_published_atomically_and_a_lost_report_is_latched(tmp_path):
    instance = secrets.token_bytes(16)
    drops = wire.ProofDrops(instance, generation=7, clock=lambda: 1_700_000_000.9)
    drops.record("deadline")
    health = tmp_path / "health"
    assert drops.publish(health) is False  # the directory is the owner's to create
    assert drops.report_loss is True and not health.exists()
    health.mkdir()
    assert drops.publish(health, active_connections=3) is True
    assert [path.name for path in health.iterdir()] == ["proof.json"]
    published = json.loads((health / "proof.json").read_bytes())
    assert set(published) == PROOF_HEALTH_FIELDS
    assert (
        published
        == drops.snapshot(3)
        == {
            "v": 1,
            "generation": 7,
            "instance_id": instance.hex(),
            "ts": 1_700_000_000.9,
            "totals": {
                "malformed": 0,
                "rate": 0,
                "admission": 0,
                "deadline": 1,
                "internal": 0,
            },
            "saturated": False,
            "report_loss": True,
            "active_connections": 3,
        }
    )
    assert type(published["generation"]) is int and type(published["ts"]) is float
    drops.record("rate")
    assert drops.publish(health) is True  # replaces the previous snapshot
    replaced = json.loads((health / "proof.json").read_bytes())
    assert replaced["totals"]["rate"] == 1 and replaced["active_connections"] is None
    assert [path.name for path in health.iterdir()] == ["proof.json"]


def test_active_connections_is_an_integer_a_callable_or_unknown():
    calls: list[int] = []

    def live() -> int:
        calls.append(1)
        return 5

    drops = wire.ProofDrops(bytes(16), active_connections=live)
    assert drops.snapshot()["active_connections"] == 5 and calls == [1]
    assert drops.snapshot(9)["active_connections"] == 9  # the per-publish value wins
    assert drops.snapshot(lambda: 0)["active_connections"] == 0
    for unknown in (-1, True, 1.5, "3", lambda: -2, lambda: None, lambda: 1 / 0):
        assert drops.snapshot(unknown)["active_connections"] is None
    assert wire.ProofDrops(bytes(16)).snapshot()["active_connections"] is None


def test_the_real_publisher_is_read_by_the_real_doctor_classifier(tmp_path):
    """One document, written here and classified by ``_diagnostics.proof`` unchanged: zero,
    pressure, the ceiling, saturation, a lost report, stale age, a restart and an unknown
    connection count each read as the state they are."""
    from agent_bus_mcp import _diagnostics as diag

    now = [1_700_000_000.0]
    health = tmp_path / "health"
    health.mkdir()

    def verdict(drops: Any, **publish: Any) -> tuple[str, str]:
        assert drops.publish(health, **publish) is True
        return diag.proof(json.loads((health / "proof.json").read_bytes()), now[0])

    def fresh(**options: Any) -> Any:
        return wire.ProofDrops(secrets.token_bytes(16), clock=lambda: now[0], **options)

    drops = fresh()
    assert verdict(drops, active_connections=0) == ("pass", "proof_current")
    assert verdict(drops) == ("unknown", "connections_unknown")  # never healthy by default
    assert verdict(drops, active_connections=256) == ("warn", "proof_pressure")
    assert verdict(drops, active_connections=257) == ("fail", "proof_health")
    drops("rate")
    assert verdict(drops, active_connections=1) == ("warn", "proof_pressure")
    assert verdict(drops) == ("warn", "proof_pressure")

    saturated = fresh(counts={"malformed": wire.COUNTER_MAX}, active_connections=lambda: 2)
    saturated.record("malformed")
    assert verdict(saturated) == ("fail", "proof_health")

    lost = fresh(active_connections=0)
    assert lost.publish(tmp_path / "absent") is False  # the write failure is latched
    assert verdict(lost) == ("fail", "proof_health")

    stale = fresh(active_connections=0)
    assert verdict(stale) == ("pass", "proof_current")
    now[0] += 121
    assert diag.proof(json.loads((health / "proof.json").read_bytes()), now[0]) == (
        "unknown",
        "proof_stale",
    )
    restarted = fresh(generation=2, active_connections=0)  # a new process, a new instance
    assert verdict(restarted) == ("pass", "proof_current")
    document = json.loads((health / "proof.json").read_bytes())
    assert document["generation"] == 2 and document["instance_id"] != stale.instance_id.hex()
    assert set(document) == PROOF_HEALTH_FIELDS


# ------------------------------------------------------------ listener literal and bind ----
def test_authority_parser_accepts_only_the_two_loopback_literals():
    assert lst.parse_authority("127.0.0.1:8765") == ("127.0.0.1", 8765)
    assert lst.parse_authority("[::1]:1") == ("::1", 1)
    assert lst.parse_authority("127.0.0.1:65535") == ("127.0.0.1", 65535)
    refused = [
        "localhost:8765",
        "127.0.0.1",
        "127.0.0.1:",
        "127.0.0.1:0",
        "127.0.0.1:65536",
        "127.0.0.1:08765",
        "127.0.0.1:+80",
        "127.0.0.1:80 ",
        " 127.0.0.1:80",
        "127.0.0.1:80\n",
        "127.0.0.2:80",
        "127.1:80",
        "0.0.0.0:80",
        "::1:80",
        "[::1]",
        "[::]:80",
        "[0:0:0:0:0:0:0:1]:80",
        "[::ffff:127.0.0.1]:80",
        "http://127.0.0.1:80",
        "user@127.0.0.1:80",
        "127.0.0.1:80/",
        "127.0.0.1:80?x=1",
        "127.0.0.1:８０",
        b"127.0.0.1:80",
        ("127.0.0.1", 80),
        None,
    ]
    for value in refused:
        with pytest.raises(lst.ListenerError):
            lst.parse_authority(value)
    for host, port in (
        ("0.0.0.0", 0),
        ("localhost", 0),
        ("127.0.0.1", -1),
        ("127.0.0.1", 65536),
    ):
        with pytest.raises(lst.ListenerError):
            lst.open_listener(host, port)
    with pytest.raises(lst.ListenerError):
        lst.open_listener("127.0.0.1", True)


def _free_port(host: str) -> int:
    with lst.open_listener(host, 0) as probe:
        return probe.getsockname()[1]


@pytest.mark.parametrize("host", ["127.0.0.1", "::1"])
def test_bind_is_exclusive_on_the_exact_literal(host, record):
    try:
        port = _free_port(host)
    except OSError as exc:
        pytest.skip(f"{host} is not available here: {exc}")
    authority = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
    with lst.bind_listener(authority) as sock:
        assert lst.bound_authority(sock) == authority
        assert sock.getsockname()[:2] == (host, port)
        level = socket.SOL_SOCKET
        if sys.platform == "win32":
            assert sock.getsockopt(level, socket.SO_EXCLUSIVEADDRUSE) != 0
            assert sock.getsockopt(level, socket.SO_REUSEADDR) == 0
        else:
            assert sock.getsockopt(level, socket.SO_REUSEADDR) != 0
            assert sock.getsockopt(level, getattr(socket, "SO_REUSEPORT", 15)) == 0
        if ":" in host:
            assert sock.getsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY) != 0
        with pytest.raises(OSError) as second:
            lst.bind_listener(authority)  # no fallback to another port or family
        record("second_bind_error", type(second.value).__name__)
        with socket.create_connection((host, port), timeout=3) as client:
            accepted, peer = sock.accept()
            accepted.close()
            assert peer[:2] == client.getsockname()[:2]
    with lst.bind_listener(authority) as again:  # free again once the first is closed
        assert lst.bound_authority(again) == authority


# -------------------------------------------------------- equal-work listener responder ----
EQUAL_WORK_CASES = {
    "hit": (KEY_ID, 7),
    "generation miss": (KEY_ID, 8),
    "key not live": ("k-seat-z", 7),
    "both miss": ("k-seat-z", 8),
}
RESPONSE_FIELDS = ["bound", "bus_epoch", "instance_id", "server_nonce", "tag", "v"]


class EarlyReturnProof(lst.ListenerProof):
    """Control: the shortcut the equal-work rule forbids. An unknown generation is answered
    with a random tag, skipping the key lookup and both HMACs."""

    def respond(self, raw: bytes) -> tuple[int, bytes]:
        request = wire.parse_request(raw)
        bik = self._generation_key(request.bik_gen)
        if bik is None:
            fake = wire.ProofResponse(
                secrets.token_bytes(32),
                self.instance_id,
                self.bus_epoch,
                self.bound,
                secrets.token_bytes(32),
            )
            return 200, wire.encode_response(fake)
        lookup, self._generation_key = self._generation_key, lambda _gen: bik
        try:
            return super().respond(raw)  # the one lookup above is the generation stage
        finally:
            self._generation_key = lookup


def _responder(monkeypatch, cls: type = lst.ListenerProof, **overrides: Any):
    state = types.SimpleNamespace(
        stages=Counter(),
        hmacs=[],
        bik=secrets.token_bytes(32),
        live={KEY_ID},
        drops=wire.ProofDrops(bytes(16)),
    )

    def generation_key(bik_gen: int) -> bytes | None:
        state.stages["generation_lookup"] += 1
        return state.bik if bik_gen == 7 else None

    def key_is_live(key_id: str) -> bool:
        state.stages["key_lookup"] += 1
        return key_id in state.live

    def counting_digest(key: bytes, message: bytes, digest: str) -> bytes:
        state.hmacs.append((key, message))
        return hmac.digest(key, message, digest)

    counted = types.SimpleNamespace(digest=counting_digest, compare_digest=hmac.compare_digest)
    monkeypatch.setattr(wire, "hmac", counted)
    options: dict[str, Any] = {
        "bound": "127.0.0.1:8765",
        "bus_epoch": secrets.token_bytes(16),
        "generation_key": generation_key,
        "key_is_live": key_is_live,
        "admission": None,
        "drops": state.drops,
        **overrides,
    }
    return cls(**options), state


def _observe_equal_work(responder, state) -> dict[str, tuple]:
    rows = {}
    for label, (key_id, bik_gen) in EQUAL_WORK_CASES.items():
        state.stages.clear()
        state.hmacs.clear()
        request = wire.ProofRequest(key_id, bik_gen, secrets.token_bytes(32))
        status, body = responder.respond(wire.encode_request(request))
        rows[label] = (
            status,
            len(body),
            sorted(json.loads(body)),
            state.stages["generation_lookup"],
            state.stages["key_lookup"],
            len(state.hmacs),
        )
    return rows


def _assert_equal_work(responder, state) -> dict[str, tuple]:
    rows = _observe_equal_work(responder, state)
    length = rows["hit"][1]
    for label, row in rows.items():
        assert row == (200, length, RESPONSE_FIELDS, 1, 1, 2), (label, row)
    return rows


def test_hit_and_every_miss_run_the_same_four_stages_and_two_hmacs(monkeypatch, record):
    responder, state = _responder(monkeypatch)
    rows = _assert_equal_work(responder, state)
    record("status_len_fields_gen_key_hmac", rows)
    assert rows["hit"][1] <= wire.MAX_RESPONSE_BYTES
    assert state.drops.snapshot()["totals"] == dict.fromkeys(wire.DROP_KINDS, 0)


def test_early_return_control_breaks_the_equal_work_assertion(monkeypatch):
    responder, state = _responder(monkeypatch, cls=EarlyReturnProof)
    with pytest.raises(AssertionError):
        _assert_equal_work(responder, state)
    rows = _observe_equal_work(responder, state)
    assert rows["hit"][3:] == (1, 1, 2) and rows["generation miss"][3:] == (1, 0, 0)
    assert rows["generation miss"][:3] == rows["hit"][:3]  # indistinguishable on the wire


def test_a_hit_verifies_and_a_miss_is_answered_under_the_process_decoy(monkeypatch):
    responder, state = _responder(monkeypatch)
    for label, (key_id, bik_gen) in EQUAL_WORK_CASES.items():
        state.hmacs.clear()
        request = wire.ProofRequest(key_id, bik_gen, secrets.token_bytes(32))
        status, body = responder.respond(wire.encode_request(request))
        response = wire.parse_response(body)
        real_pin = derive_pin(state.bik, key_id)
        verified = wire.response_is_valid(
            response, pin=real_pin, request=request, bound="127.0.0.1:8765"
        )
        (pin_key, pin_message), (tag_key, tag_message) = state.hmacs[:2]
        assert pin_message == b"agent-bus/listener-pin/v1\x00" + key_id.encode()
        assert tag_message.startswith(b"agent-bus/listener-proof/v1\x00")
        assert tag_key == hmac.digest(pin_key, pin_message, "sha256")
        assert status == 200 and verified is (label == "hit"), label
        assert pin_key == (state.bik if label == "hit" else lst._DECOY), label
        assert response.instance_id == responder.instance_id and len(response.instance_id) == 16
        assert response.bus_epoch == responder.bus_epoch and response.bound == responder.bound
    assert len(lst._DECOY) == 32 and state.bik != lst._DECOY


def test_revocation_and_retirement_take_effect_on_the_next_proof(monkeypatch):
    responder, state = _responder(monkeypatch)
    request = wire.ProofRequest(KEY_ID, 7, secrets.token_bytes(32))
    check = {
        "pin": derive_pin(state.bik, KEY_ID),
        "request": request,
        "bound": "127.0.0.1:8765",
    }

    def verifies() -> bool:
        status, body = responder.respond(wire.encode_request(request))
        assert status == 200
        return wire.response_is_valid(wire.parse_response(body), **check)

    assert verifies()
    first, second = (
        wire.parse_response(responder.respond(wire.encode_request(request))[1]) for _ in range(2)
    )
    assert first.server_nonce != second.server_nonce and first.tag != second.tag  # fresh nonce
    state.live.clear()  # the key is revoked or expired
    assert not verifies()
    state.live.add(KEY_ID)
    assert verifies()
    state.bik = None  # the generation is retired: its lookup now misses
    assert not verifies()


@pytest.mark.parametrize("literal", BAD_GENERATIONS)
def test_invalid_generation_is_400_before_any_lookup_or_derivation(monkeypatch, literal):
    responder, state = _responder(monkeypatch)
    assert responder.respond(_request_json(bik_gen=literal)) == (400, b"{}")
    assert state.stages == Counter() and state.hmacs == []
    assert state.drops.snapshot()["totals"]["malformed"] == 1


@pytest.mark.parametrize("literal", ["0", "2147483647"])
def test_both_generation_bounds_reach_all_four_stages(monkeypatch, literal):
    responder, state = _responder(monkeypatch)
    status, body = responder.respond(_request_json(bik_gen=literal))
    assert status == 200 and sorted(json.loads(body)) == RESPONSE_FIELDS
    assert state.stages == {"generation_lookup": 1, "key_lookup": 1} and len(state.hmacs) == 2


def test_invalid_backing_state_fails_the_whole_responder_closed_with_503(monkeypatch):
    def broken(*_args: Any) -> Any:
        raise OSError("manifest unreadable")

    cases = {
        "generation store": {"generation_key": broken},
        "key registry": {"key_is_live": broken},
        "short key": {"generation_key": lambda _gen: b"k" * 31},
        "key of the wrong type": {"generation_key": lambda _gen: "k" * 32},
    }
    for label, overrides in cases.items():
        responder, state = _responder(monkeypatch, **overrides)
        assert responder.respond(_request_json(bik_gen="7")) == (503, b"{}"), label
        assert state.drops.snapshot()["totals"]["internal"] == 1, label
    for bad in (
        {"bound": "localhost:1"},
        {"bus_epoch": b"short"},
        {"bus_epoch": "0" * 16},
    ):
        with pytest.raises(lst.ListenerError):
            _responder(monkeypatch, **bad)


def test_real_server_answers_malformed_body_400_and_keeps_the_stage_count(server):
    with connect(server.port) as sock:
        sock.sendall(proof_request(server.bound, _request_json(bik_gen="true")))
        reply = read_reply(sock)
        assert (reply.status, reply.body) == (400, b"{}")
        assert reply.headers[b"cache-control"] == b"no-store"
        assert server.app.stages == Counter()
        sock.sendall(proof_request(server.bound))  # the socket stays open
        reply = read_reply(sock)
        assert reply.status == 200 and b"connection" not in reply.headers
        assert reply.headers[b"content-length"] == str(len(reply.body)).encode()
        assert server.app.stages == {"generation_lookup": 1, "key_lookup": 1}
        response = wire.parse_response(reply.body)
        assert response.bound == server.bound and response.bus_epoch.hex() == server.app.bus_epoch
    assert server.app.drops.snapshot()["totals"]["malformed"] == 1


# ------------------------------------------------- outer application and lifespan wrapper ----
class LifespanApp:
    """Inner application that logs what it sees and ends its lifespan as told."""

    def __init__(self, log: list[str], ending: str = "complete") -> None:
        self.log, self.ending = log, ending

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        self.log.append(f"inner:{scope['type']}")
        if scope["type"] != "lifespan":
            return
        while True:
            message = await receive()
            if message["type"] == "lifespan.startup":
                await send({"type": "lifespan.startup.complete"})
                continue
            self.log.append("inner:shutdown")
            if self.ending == "raise":
                raise RuntimeError("inner shutdown failed")
            await send({"type": f"lifespan.shutdown.{self.ending}"})
            return


def _drive_lifespan(wrapper, log: list[str]) -> list[str]:
    async def main() -> None:
        incoming: asyncio.Queue = asyncio.Queue()
        for kind in ("lifespan.startup", "lifespan.shutdown"):
            incoming.put_nowait({"type": kind})

        async def send(message: dict[str, Any]) -> None:
            log.append("server:" + message["type"])

        await wrapper({"type": "lifespan"}, incoming.get, send)

    asyncio.run(main())
    return log


def test_shutdown_callback_runs_after_the_inner_shutdown_and_before_the_server_hears():
    log: list[str] = []
    wrapper = lst.ManagedLifespan(LifespanApp(log), lambda: log.append("certify") or True)
    assert wrapper.certified is None and wrapper.certification_ok() is False
    assert _drive_lifespan(wrapper, log) == [
        "inner:lifespan",
        "server:lifespan.startup.complete",
        "inner:shutdown",
        "certify",
        "server:lifespan.shutdown.complete",
    ]
    assert wrapper.certified is True and wrapper.certification_ok() is True


def test_shutdown_callback_may_be_a_coroutine_function():
    log: list[str] = []

    async def certify() -> bool:
        await asyncio.sleep(0)
        log.append("certify")
        return True

    wrapper = lst.ManagedLifespan(LifespanApp(log), certify)
    assert _drive_lifespan(wrapper, log)[-2:] == [
        "certify",
        "server:lifespan.shutdown.complete",
    ]
    assert wrapper.certification_ok() is True


def _raising() -> bool:
    raise RuntimeError("store is latched")


@pytest.mark.parametrize(
    "callback",
    [lambda: False, lambda: None, lambda: 1, lambda: "ok", _raising],
    ids=["false", "none", "one", "string", "raises"],
)
def test_anything_but_true_from_the_callback_is_uncertified(callback):
    log: list[str] = []
    wrapper = lst.ManagedLifespan(LifespanApp(log), callback)
    assert _drive_lifespan(wrapper, log)[-1] == "server:lifespan.shutdown.complete"
    assert wrapper.certified is False and wrapper.certification_ok() is False


def test_failed_or_raising_inner_shutdown_is_never_certified_and_skips_the_callback():
    calls: list[str] = []
    log: list[str] = []
    wrapper = lst.ManagedLifespan(LifespanApp(log, "failed"), lambda: calls.append("x") or True)
    assert _drive_lifespan(wrapper, log)[-1] == "server:lifespan.shutdown.failed"
    assert wrapper.certified is False and calls == []
    wrapper = lst.ManagedLifespan(LifespanApp([], "raise"), lambda: calls.append("x") or True)
    with pytest.raises(RuntimeError):
        _drive_lifespan(wrapper, [])
    assert wrapper.certified is None and wrapper.certification_ok() is False and calls == []


def test_without_a_callback_only_a_declared_fixture_is_certified():
    wrapper = lst.ManagedLifespan(LifespanApp([]))
    _drive_lifespan(wrapper, [])
    assert wrapper.certified is False and wrapper.certification_ok() is False
    for truthy in (1, "yes", object()):  # only the literal True opts out
        loose = lst.ManagedLifespan(LifespanApp([]), allow_uncertified_fixture=truthy)
        _drive_lifespan(loose, [])
        assert loose.certification_ok() is False
    fixture = lst.ManagedLifespan(LifespanApp([]), allow_uncertified_fixture=True)
    _drive_lifespan(fixture, [])
    assert fixture.certification_ok() is True
    refused = lst.ManagedLifespan(  # the opt-out never overrides a callback that refuses
        LifespanApp([]), lambda: False, allow_uncertified_fixture=True
    )
    _drive_lifespan(refused, [])
    assert refused.certification_ok() is False
    never_ran = lst.ManagedLifespan(LifespanApp([]))
    assert never_ran.certification_ok() is False


def test_outer_application_delegates_each_scope_exactly_once():
    log: list[str] = []
    proofs: list[str] = []

    async def responder(scope: dict[str, Any], receive: Any, send: Any) -> None:
        proofs.append(scope["path"])

    async def nothing(*_args: Any) -> None:
        return None

    app = lst.ManagedLifespan(lst.ManagedApp(LifespanApp(log), responder))

    async def main() -> None:
        await app({"type": "http", "path": "/mcp"}, nothing, nothing)
        await app({"type": "http", "path": "/listener-proof/"}, nothing, nothing)
        await app({"type": "http", "path": "/LISTENER-PROOF"}, nothing, nothing)
        assert log == ["inner:http"] * 3 and proofs == []
        await app({"type": "http", "path": "/listener-proof"}, nothing, nothing)
        assert log == ["inner:http"] * 3 and proofs == ["/listener-proof"]

    asyncio.run(main())
    _drive_lifespan(app, log)
    assert log.count("inner:lifespan") == 1 and log.count("inner:shutdown") == 1
    assert proofs == ["/listener-proof"]


def test_managed_server_requires_lifespan_and_the_signal_seam(tmp_path):
    admission = adm.Admission(adm.AdmissionPolicy(expected_host=b"127.0.0.1:1"))
    app = BusStubApp(tmp_path / "x.db", "127.0.0.1:1")
    with pytest.raises(ValueError):
        lst.build_managed_server(app, admission, lifespan="off")
    server, lifespan = lst.build_managed_server(app, admission)
    assert server.config.lifespan == "on" and server.config.app is lifespan
    assert (server.config.timeout_keep_alive, server.config.backlog) == (30, 32)

    for changed in (
        types.SimpleNamespace(capture_signals=contextlib.nullcontext, started=True),
        types.SimpleNamespace(capture_signals=contextlib.nullcontext, _captured_signals=()),
        types.SimpleNamespace(capture_signals=None, _captured_signals=[]),
        types.SimpleNamespace(_captured_signals=[]),
    ):
        with pytest.raises(adm.SeamError):
            adm.run_managed_server(changed, None)


@pytest.mark.parametrize(
    "callback,expected",
    [
        (None, 1),
        ("fixture", 0),
        (lambda: True, 0),
        (lambda: False, 1),
        (lambda: None, 1),
        (_raising, 1),
    ],
    ids=["no-callback", "declared-fixture", "certified", "refused", "none", "raises"],
)
def test_run_managed_server_returns_zero_only_for_a_certified_stop(
    server_factory, callback, expected
):
    if os.environ.get(LOOP_ENV, "managed") != "managed":
        pytest.skip("the exit status comes from the managed runner")
    calls: list[int] = []

    def on_shutdown():
        calls.append(len(server.app.asgi_calls))
        return callback()

    if callback in (None, "fixture"):
        server = server_factory(allow_uncertified_fixture=callback == "fixture")
        callback = None
    else:
        server = server_factory(on_lifespan_shutdown=on_shutdown)
    assert (
        exchange(server.port, proof_request(server.bound, extra=("connection: close",)))[0] == 200
    )
    assert server.exit_status is None and server.lifespan.certified is None
    server.stop()
    assert server.exit_status == expected
    assert server.lifespan.certification_ok() is (expected == 0)
    assert calls == ([] if callback is None else [1])  # once, after the last request
    assert server.server._captured_signals == []


def test_a_server_that_never_started_is_exit_one(tmp_path):
    admission = adm.Admission(adm.AdmissionPolicy(expected_host=b"127.0.0.1:1"))

    async def no_lifespan(scope: dict[str, Any], receive: Any, send: Any) -> None:
        message = await receive()
        assert message["type"] == "lifespan.startup"
        await send({"type": "lifespan.startup.failed", "message": "store is blocked"})

    sock = lst.open_listener("127.0.0.1", 0)
    outcome: list[int] = []
    thread = threading.Thread(
        target=lambda: outcome.append(
            lst.serve_managed(no_lifespan, admission, sock, allow_uncertified_fixture=True)
        )
    )
    thread.start()
    thread.join(20)
    assert outcome == [1]
    assert sock.fileno() == -1  # serve_managed closes the socket it was given


@pytest.mark.parametrize("opt_out", [None, False, 1, "true"], ids=repr)
def test_managed_serving_without_a_certification_callback_is_exit_one(opt_out):
    """Managed mode needs the callback. Without it nothing is served: the application is
    never called, the socket is closed and the status is 1. Only the literal ``True``
    opts a fixture out."""
    admission = adm.Admission(adm.AdmissionPolicy(expected_host=b"127.0.0.1:1"))
    seen: list[str] = []

    async def app(scope: dict[str, Any], receive: Any, send: Any) -> None:
        seen.append(scope["type"])

    sock = lst.open_listener("127.0.0.1", 0)
    options = {} if opt_out is None else {"allow_uncertified_fixture": opt_out}
    assert lst.serve_managed(app, admission, sock, **options) == 1
    assert seen == [] and sock.fileno() == -1
    for function in (lst.build_managed_server, lst.serve_managed):
        parameters = inspect.signature(function).parameters
        assert parameters["on_lifespan_shutdown"].default is None
        assert parameters["allow_uncertified_fixture"].default is False


# --------------------------------------------------------------- clean stop by signal ----
SIGNAL_CHILD = """
import pathlib
import signal
import socket
import sys

from agent_bus_mcp import _h11_admission as adm
from agent_bus_mcp import _listener as lst

out, mode = pathlib.Path(sys.argv[1]), sys.argv[2]
certificate = out / "clean_shutdown.json"
store = None
if len(sys.argv) > 5:  # a real managed store: the health gate is opened before serving
    from agent_bus_mcp import _bootstrap, auth_server
    from agent_bus_mcp import _write_admission as storage

    state = _bootstrap.Spec(pathlib.Path(sys.argv[4]), audit_checkpoint_dir=pathlib.Path(sys.argv[5]))
    policy = storage.WriteAdmission(checkpoint_dir=state.audit_checkpoint_dir)
    with storage._managed_context(policy):
        store = auth_server.AuthenticatedBusInstance(
            db_path=state.root / "bus.db",
            log_dir=state.root / "audit",
            mode="enforce",
            allow_missing_keys=True,
        )
    assert not policy.stopped.is_set(), policy.errors
if sys.platform != "win32":  # as started from an interactive shell
    signal.signal(signal.SIGINT, signal.default_int_handler)
    signal.signal(signal.SIGTERM, signal.SIG_DFL)


async def bus(scope, receive, send):
    if scope["type"] != "lifespan":
        await send({"type": "http.response.start", "status": 404, "headers": []})
        await send({"type": "http.response.body", "body": b""})
        return
    while True:
        message = await receive()
        if message["type"] == "lifespan.startup":
            if mode == "early":  # the signal lands while Uvicorn is still starting
                signal.raise_signal(getattr(signal, sys.argv[3]))
            await send({"type": "lifespan.startup.complete"})
            tmp = out / "started.tmp"
            tmp.write_text(lst.bound_authority(sock))
            tmp.replace(out / "started")
        else:
            (out / "inner_shutdown").write_text("1")
            await send({"type": "lifespan.shutdown.complete"})
            return


def certify():
    (out / "callback").write_text(str(int((out / "inner_shutdown").exists())))
    if mode == "raising":
        raise RuntimeError("store is latched")
    if mode not in ("certified", "early"):
        return False
    if store is not None and policy.shutdown() is not True:
        return False
    certificate.write_text("{}")
    return True


sock = lst.open_listener("127.0.0.1", 0)
admission = adm.Admission(adm.AdmissionPolicy(expected_host=lst.bound_authority(sock).encode()))
if mode == "close_only":
    # Control: the pre-existing shape. Uvicorn's own run call with its signal re-raise in
    # place, and the certificate written by the close step that follows the run call.
    import asyncio

    import uvicorn

    server = uvicorn.Server(adm.build_config(bus, admission, lifespan="on", log_config=None))
    try:
        if sys.platform == "win32":
            with asyncio.Runner(loop_factory=asyncio.SelectorEventLoop) as runner:
                runner.run(server.serve(sockets=[sock]))
        else:
            server.run(sockets=[sock])
    finally:
        certificate.write_text("{}")
        if store is not None:
            store.close()  # the close step that used to follow the run call
    (out / "returned").write_text("control")
    sys.exit(0)
status = lst.serve_managed(bus, admission, sock, on_lifespan_shutdown=certify)
(out / "returned").write_text(str(int(certificate.exists())))
sys.exit(status)
"""
STOP_SIGNALS = ["CTRL_BREAK_EVENT"] if sys.platform == "win32" else ["SIGTERM", "SIGINT"]


def _signal_stop(tmp_path: Path, mode: str, signal_name: str, store: Any = None) -> dict[str, Any]:
    """Start the child, wait until its lifespan has started, send one signal, collect.
    ``store`` is a bootstrap ``Spec`` whose real managed store the child opens first."""
    out = tmp_path / f"{mode}-{signal_name}"
    raised = "SIGBREAK" if signal_name == "CTRL_BREAK_EVENT" else signal_name
    out.mkdir()
    child = tmp_path / "signal_child.py"
    child.write_text(SIGNAL_CHILD, encoding="utf-8")
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    search = [str(Path(adm.__file__).resolve().parents[1])]
    interpreter = sys.executable
    if sys.platform == "win32":
        # A virtual-environment launcher is a separate process that can die on the console
        # event and take the interpreter with it; run the interpreter itself instead.
        interpreter = getattr(sys, "_base_executable", None) or sys.executable
        search += [entry for entry in sys.path if entry]
    env["PYTHONPATH"] = os.pathsep.join(search)
    group: dict[str, Any] = (
        {"creationflags": subprocess.CREATE_NEW_PROCESS_GROUP}
        if sys.platform == "win32"
        else {"start_new_session": True}
    )
    extra = [] if store is None else [str(store.root), str(store.audit_checkpoint_dir)]
    process = subprocess.Popen(
        [interpreter, "-B", str(child), str(out), mode, raised, *extra],
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        **group,
    )
    bound = ""

    def started_or_exited():
        nonlocal bound
        try:
            bound = (out / "started").read_text()
        except (FileNotFoundError, PermissionError):
            # NTFS can expose the replacement name before a sharing-open succeeds.
            return process.poll() is not None
        return bool(bound)

    try:
        wait_for(started_or_exited, 60, "child start")
        if mode != "early":
            assert process.poll() is None, process.communicate()
            # A complete reply needs several turns of the event loop, so it shows the server
            # is past startup: a signal during startup is a different case, tested below.
            request = f"GET / HTTP/1.1\r\nhost: {bound}\r\nconnection: close\r\n\r\n"
            assert exchange(int(bound.rpartition(":")[2]), request.encode())[0] >= 400
            process.send_signal(getattr(signal, signal_name))
        stdout, stderr = process.communicate(timeout=30)
    finally:
        if process.poll() is None:
            process.kill()
            process.communicate()
    return {
        "returncode": process.returncode,
        "stdout": stdout,
        "stderr": stderr,
        "markers": sorted(path.name for path in out.iterdir() if path.name != "started"),
        "returned": (out / "returned").read_text() if (out / "returned").exists() else None,
        "callback": (out / "callback").read_text() if (out / "callback").exists() else None,
    }


@pytest.mark.parametrize("signal_name", STOP_SIGNALS)
def test_certified_signal_stop_exits_zero_with_clean_streams(tmp_path, record, signal_name):
    result = _signal_stop(tmp_path, "certified", signal_name)
    record(
        "receipt",
        {**result, "stdout": len(result["stdout"]), "stderr": len(result["stderr"])},
    )
    assert result["returncode"] == 0
    assert result["stdout"] == b"" and result["stderr"] == b""
    assert result["markers"] == [
        "callback",
        "clean_shutdown.json",
        "inner_shutdown",
        "returned",
    ]
    assert result["callback"] == "1"  # the callback ran after the inner lifespan shutdown
    assert result["returned"] == "1"  # the certificate existed when serve_managed returned


@pytest.mark.parametrize("mode", ["uncertified", "raising"])
@pytest.mark.parametrize("signal_name", STOP_SIGNALS)
def test_uncertified_signal_stop_exits_one_and_never_three(tmp_path, record, signal_name, mode):
    result = _signal_stop(tmp_path, mode, signal_name)
    record(
        "receipt",
        {**result, "stdout": len(result["stdout"]), "stderr": len(result["stderr"])},
    )
    assert result["returncode"] == 1
    assert result["stdout"] == b"" and result["stderr"] == b""
    assert result["markers"] == [
        "callback",
        "inner_shutdown",
        "returned",
    ]  # no certificate
    assert result["returned"] == "0"


@pytest.mark.parametrize("signal_name", STOP_SIGNALS)
def test_a_signal_during_startup_never_exits_three(tmp_path, record, signal_name):
    """Uvicorn decides for itself whether a signal caught during startup still gets a
    graceful shutdown (newer releases run one, older ones return without it). Either way the
    managed runner returns: 0 only when the shutdown ran and was certified, otherwise 1.
    An abandoned lifespan is reported by Uvicorn on stderr, so only a clean stop is silent."""
    result = _signal_stop(tmp_path, "early", signal_name)
    record(
        "receipt",
        {**result, "stdout": len(result["stdout"]), "stderr": len(result["stderr"])},
    )
    certified = "clean_shutdown.json" in result["markers"]
    assert result["returncode"] == (0 if certified else 1)
    assert result["stdout"] == b"" and (result["stderr"] == b"") == certified
    assert result["returned"] == str(int(certified))
    assert certified == ("inner_shutdown" in result["markers"])


@pytest.mark.parametrize("signal_name", STOP_SIGNALS)
def test_control_close_only_path_with_uvicorns_reraise_does_not_stop_cleanly(
    tmp_path, record, signal_name
):
    """Without the lifespan callback and with Uvicorn's re-raise left in place, the same
    signal ends the process abnormally and the code after the run call is not reached.

    ``SIGTERM`` and ``CTRL_BREAK_EVENT`` kill the process before the ``finally`` block, so
    the certificate is never written. ``SIGINT`` on POSIX surfaces as ``KeyboardInterrupt``:
    the ``finally`` block does run, but the process still dies by signal with a traceback,
    so a certificate from that path would vouch for a stop the caller sees as a crash."""
    result = _signal_stop(tmp_path, "close_only", signal_name)
    record(
        "receipt",
        {**result, "stdout": len(result["stdout"]), "stderr": len(result["stderr"])},
    )
    assert result["returncode"] != 0 and result["returned"] is None
    assert "callback" not in result["markers"]
    if signal_name == "SIGINT":
        assert result["returncode"] == -signal.SIGINT
        assert b"KeyboardInterrupt" in result["stderr"]
        assert result["markers"] == ["clean_shutdown.json", "inner_shutdown"]
    else:
        expected = 3 if sys.platform == "win32" else -signal.SIGTERM
        assert result["returncode"] == expected
        assert result["markers"] == ["inner_shutdown"]  # certificate absent


@pytest.mark.parametrize("signal_name", STOP_SIGNALS)
def test_close_only_stop_leaves_no_certificate_and_the_restart_is_storage_blocked(
    tmp_path, spec, record, signal_name
):
    """The same close-only control against a real managed store, then a restart of that
    store. A certified stop leaves ``clean_shutdown.json`` and the next start accepts writes.
    The close-only shape exits nonzero; where the signal kills the process before its close
    step, no certificate exists and every mutating call on the next start, and the one after
    it, is ``storage_blocked``."""
    from _v030_fixtures import BLOCKED, call, initialized, serve

    initialized(spec)
    clean, active = spec.root / "health/clean_shutdown.json", spec.root / "health/active.json"

    certified = _signal_stop(tmp_path, "certified", signal_name, store=spec)
    assert certified["returncode"] == 0, certified  # the real bus logs; streams not compared
    assert clean.exists() and certified["returned"] == "1"
    with serve(spec) as bus:  # positive control: the certified store restarts writable
        assert not bus.write_admission.stopped.is_set()
        assert call(bus)["ok"]

    result = _signal_stop(tmp_path, "close_only", signal_name, store=spec)
    record(
        "receipt",
        {**result, "stdout": len(result["stdout"]), "stderr": len(result["stderr"])},
    )
    assert result["returncode"] != 0 and result["returned"] is None
    assert "callback" not in result["markers"]
    if signal_name == "SIGINT":
        # KeyboardInterrupt reaches the close step: a certificate is written although the
        # caller saw the process die by signal. This is the hazard the callback removes.
        assert result["returncode"] == -signal.SIGINT and clean.exists()
        return
    assert active.exists() and not clean.exists()  # opened, never certified
    for attempt in range(2):  # blocked on restart, and it stays blocked
        with serve(spec) as bus:
            assert bus.write_admission.stopped.is_set()
            stage, fault, _ = bus.write_admission.errors[0]
            # first the certificate is missing; after that the blocked marker refuses
            assert (stage, fault) == ("startup", "ManagedError" if attempt else "FileNotFoundError")
            assert call(bus) == BLOCKED
            assert call(bus, "ping") == BLOCKED
        assert (spec.root / "health/blocked.json").exists() and not clean.exists()
