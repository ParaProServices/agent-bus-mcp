# SPDX-License-Identifier: Apache-2.0
"""The managed listener: one exclusive loopback socket, the listener-proof responder, and
the outer ASGI application that is served on it.

* ``bind_listener`` parses one literal ``127.0.0.1:PORT`` or ``[::1]:PORT`` and binds a
  socket the bus creates itself. No name is resolved and no other address is tried.
* ``ListenerProof`` answers ``POST /listener-proof``. Every admitted well-formed request
  costs the same four stages: one generation lookup, one live-key lookup (also when the
  generation is unknown), one pin HMAC and one tag HMAC. A miss of either lookup is answered
  under a random per-process decoy key with the same status, fields and lengths.
* ``ManagedApp`` routes the proof path to the responder and delegates every other scope,
  lifespan included, to the wrapped application exactly once.
* ``ManagedLifespan`` runs the shutdown callback inside ASGI lifespan shutdown, after the
  wrapped application has completed its own, and records whether the stop was certified.
  Code placed after the server's ``run`` call is not reached on a signal stop, so this is
  the only place a clean-stop certificate can be written reliably.
* ``serve_managed`` composes the admission adapter's configuration and runner and returns
  the process exit status: 0 for a certified clean stop, 1 otherwise. It requires the
  certification callback: without one it serves nothing and returns 1, unless the caller
  states ``allow_uncertified_fixture=True`` (unit fixtures with no managed storage).

Standard library and uvicorn only.
"""

from __future__ import annotations

import asyncio
import dataclasses
import inspect
import re
import secrets
import socket
import sys
from collections.abc import Awaitable, Callable
from pathlib import Path
from typing import Any

import uvicorn

from . import _proof
from ._h11_admission import PROOF_PATH, build_config, run_managed_server

__all__ = [
    "ListenerError",
    "parse_authority",
    "bound_authority",
    "open_listener",
    "bind_listener",
    "ListenerProof",
    "ManagedApp",
    "ManagedLifespan",
    "build_managed_server",
    "serve_managed",
]

_AUTHORITY = re.compile(r"(127\.0\.0\.1|\[::1\]):([1-9][0-9]{0,4})")
_LITERALS = {"127.0.0.1": socket.AF_INET, "::1": socket.AF_INET6}
_DECOY = secrets.token_bytes(32)  # one per process, never published or logged
_EMPTY = b"{}"


class ListenerError(ValueError):
    """The listener authority is not an accepted literal, or the bound socket differs."""


def parse_authority(text: Any) -> tuple[str, int]:
    """``("127.0.0.1" | "::1", port)`` for a canonical literal with a decimal port 1..65535.
    Host names, other addresses, a leading zero, credentials, paths and queries are refused."""
    match = _AUTHORITY.fullmatch(text) if type(text) is str else None
    if match is None or int(match[2]) > 65535:
        raise ListenerError("listener authority must be 127.0.0.1:PORT or [::1]:PORT")
    return match[1].strip("[]"), int(match[2])


def bound_authority(sock: socket.socket) -> str:
    """The canonical authority of a bound socket, with bracketed IPv6."""
    host, port = sock.getsockname()[:2]
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def open_listener(host: str, port: int, *, backlog: int = 32) -> socket.socket:
    """Create, configure, bind and listen on one loopback literal.

    Windows sets ``SO_EXCLUSIVEADDRUSE`` and never ``SO_REUSEADDR``; elsewhere
    ``SO_REUSEADDR`` is set and ``SO_REUSEPORT`` never is. IPv6 is ``IPV6_V6ONLY``. The
    address the kernel reports must be the one requested. ``port`` 0 asks the kernel for a
    free port and is for tests; ``bind_listener`` never passes it."""
    family = _LITERALS.get(host)
    if family is None or type(port) is not int or not 0 <= port <= 65535:
        raise ListenerError("listener address must be a loopback literal and a port")
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        if sys.platform == "win32":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        else:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if family == socket.AF_INET6:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        bind_host = "127.0.0.1" if family == socket.AF_INET else "::1"
        sock.bind((bind_host, port))
        sock.listen(backlog)
        actual_host, actual_port = sock.getsockname()[:2]
        if actual_host != bind_host or not actual_port or (port and actual_port != port):
            raise ListenerError("the bound address is not the requested literal")
    except BaseException:
        sock.close()
        raise
    return sock


def bind_listener(authority: str, *, backlog: int = 32) -> socket.socket:
    """Bind the configured literal. ``OSError`` (address in use, family unavailable) and
    ``ListenerError`` both mean exit 1 for the caller; there is no fallback."""
    host, port = parse_authority(authority)
    sock = open_listener(host, port, backlog=backlog)
    if bound_authority(sock) != authority:
        sock.close()
        raise ListenerError("the bound address is not the requested literal")
    return sock


class ListenerProof:
    """ASGI responder for ``POST /listener-proof``.

    ``generation_key(bik_gen)`` returns the 32-byte key of a published generation or
    ``None``; ``key_is_live(key_id)`` is true only for a registered key that is neither
    expired nor revoked. Both are called exactly once per well-formed request and either
    may raise to report invalid backing state, which is answered 503. ``offload`` runs the
    blocking ``respond`` off the event loop (default ``asyncio.to_thread``)."""

    def __init__(
        self,
        *,
        bound: str,
        bus_epoch: bytes,
        generation_key: Callable[[int], bytes | None],
        key_is_live: Callable[[str], Any],
        admission: Any,
        drops: Any = None,
        offload: Callable[..., Awaitable[tuple[int, bytes]]] = asyncio.to_thread,
        instance_id: bytes | None = None,
    ) -> None:
        if not _proof.valid_bound(bound) or type(bus_epoch) is not bytes or len(bus_epoch) != 16:
            raise ListenerError("bound authority or bus epoch is not canonical")
        if instance_id is not None and (type(instance_id) is not bytes or len(instance_id) != 16):
            raise ListenerError("instance id must be 16 bytes")
        self.bound, self.bus_epoch = bound, bus_epoch
        self.instance_id = secrets.token_bytes(16) if instance_id is None else instance_id
        self._generation_key, self._key_is_live = generation_key, key_is_live
        self._admission, self._drops, self._offload = admission, drops, offload

    def _drop(self, kind: str) -> None:
        if self._drops is not None:
            self._drops.record(kind)

    def respond(self, raw: bytes) -> tuple[int, bytes]:
        """``(status, body)`` for one request body. Blocking: the lookups read files."""
        try:
            request = _proof.parse_request(raw)
        except _proof.ProofError:
            self._drop("malformed")
            return 400, _EMPTY
        try:
            bik = self._generation_key(request.bik_gen)
            live = self._key_is_live(request.key_id)  # also on a generation miss
            secret = bik if bik is not None and live else _DECOY
            pin = _proof.derive_pin(secret, request.key_id)
            response = _proof.ProofResponse(
                secrets.token_bytes(32), self.instance_id, self.bus_epoch, self.bound
            )
            tag = _proof.derive_tag(pin, request, response)
            return 200, _proof.encode_response(dataclasses.replace(response, tag=tag))
        except Exception:
            self._drop("internal")
            return 503, _EMPTY

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        status, wire = 404, _EMPTY
        if scope["type"] == "http" and self._admission.proof_admitted(scope["client"]):
            body = await _read_body(receive, _proof.MAX_REQUEST_BYTES)
            if body is None:
                return
            status, wire = await self._offload(self.respond, body)
        headers = [
            (b"content-type", b"application/json"),
            (b"cache-control", b"no-store"),
            (b"content-length", str(len(wire)).encode("ascii")),
        ]
        await send({"type": "http.response.start", "status": status, "headers": headers})
        await send({"type": "http.response.body", "body": wire})


async def _read_body(receive: Any, limit: int) -> bytes | None:
    """The whole request body, or ``None`` on disconnect. Bytes past ``limit + 1`` are
    read and discarded, so an oversized body is refused by the parser, not buffered."""
    body = bytearray()
    while True:
        event = await receive()
        if event["type"] != "http.request":
            return None
        body += event.get("body", b"")[: max(0, limit + 1 - len(body))]
        if not event.get("more_body", False):
            return bytes(body)


class ManagedApp:
    """The outer application, wrapped outside the bus's own authentication middleware."""

    def __init__(self, inner: Any, proof: Any, *, proof_path: str = PROOF_PATH) -> None:
        self.inner, self.proof, self.proof_path = inner, proof, proof_path

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] == "http" and scope["path"] == self.proof_path:
            await self.proof(scope, receive, send)
        else:
            await self.inner(scope, receive, send)


class ManagedLifespan:
    """Certify a clean stop inside ASGI lifespan shutdown.

    When the wrapped application reports ``lifespan.shutdown.complete``, ``on_shutdown`` is
    called (and awaited if it returns an awaitable) before that message is passed on, so it
    has finished before the server returns. The stop is certified only if the callback
    returns exactly ``True``; any other value, an exception, a wrapped application that
    reports ``lifespan.shutdown.failed`` or raises, and a shutdown that never ran all leave
    it uncertified. The callback is not called after a failed inner shutdown. Without a
    callback nothing can vouch for the store, so a completed inner shutdown is uncertified
    unless ``allow_uncertified_fixture`` is true, which is for fixtures without storage."""

    def __init__(
        self,
        app: Any,
        on_shutdown: Callable[[], Any] | None = None,
        *,
        allow_uncertified_fixture: bool = False,
    ) -> None:
        self.app, self.on_shutdown = app, on_shutdown
        self.allow_uncertified_fixture = allow_uncertified_fixture is True
        self.certified: bool | None = None

    def certification_ok(self) -> bool:
        return self.certified is True

    async def _certify(self) -> bool:
        if self.on_shutdown is None:
            return self.allow_uncertified_fixture
        try:
            result = self.on_shutdown()
            if inspect.isawaitable(result):
                result = await result
        except Exception:
            return False
        return result is True

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope["type"] != "lifespan":
            await self.app(scope, receive, send)
            return

        async def certifying_send(message: dict[str, Any]) -> None:
            kind = message.get("type")
            if kind == "lifespan.shutdown.complete" and self.certified is None:
                self.certified = await self._certify()
            elif kind == "lifespan.shutdown.failed":
                self.certified = False
            await send(message)

        await self.app(scope, receive, certifying_send)


def build_managed_server(
    app: Any,
    admission: Any,
    *,
    timeout_keep_alive: int = 30,
    backlog: int = 32,
    on_lifespan_shutdown: Callable[[], Any] | None = None,
    allow_uncertified_fixture: bool = False,
    **uvicorn_options: Any,
) -> tuple[uvicorn.Server, ManagedLifespan]:
    """The server and its lifespan wrapper. Raises ``SeamError`` if Uvicorn's protocol is
    not the verified one. Lifespan is always on; logging is left to the caller unless
    ``log_config`` is given, so a clean stop writes nothing to the standard streams. A
    server built without ``on_lifespan_shutdown`` can never report a certified stop unless
    ``allow_uncertified_fixture`` is true."""
    options: dict[str, Any] = {"interface": "asgi3", "log_config": None, **uvicorn_options}
    if options.setdefault("lifespan", "on") != "on":
        raise ValueError("the managed listener requires lifespan='on'")
    lifespan = ManagedLifespan(
        app, on_lifespan_shutdown, allow_uncertified_fixture=allow_uncertified_fixture
    )
    config = build_config(
        lifespan, admission, timeout_keep_alive=timeout_keep_alive, backlog=backlog, **options
    )
    return uvicorn.Server(config), lifespan


def serve_managed(
    app: Any,
    admission: Any,
    sock: socket.socket,
    *,
    timeout_keep_alive: int = 30,
    backlog: int = 32,
    on_lifespan_shutdown: Callable[[], Any] | None = None,
    allow_uncertified_fixture: bool = False,
    stop_binding: tuple[Path, dict[str, Any]] | None = None,
    **uvicorn_options: Any,
) -> int:
    """Serve ``app`` on ``sock`` until stopped and return the exit status: 0 after a
    certified clean stop (signal stops included), 1 otherwise. ``sock`` is closed.

    Managed mode requires ``on_lifespan_shutdown``. Without it nothing is served and the
    status is 1, because a stop nobody certifies must not look clean to the next start.
    ``allow_uncertified_fixture=True`` is the explicit opt-out for fixtures."""
    try:
        if on_lifespan_shutdown is None and allow_uncertified_fixture is not True:
            return 1
        if on_lifespan_shutdown is not None:
            allow_uncertified_fixture = False  # a callback is the only authority when given
        server, lifespan = build_managed_server(
            app,
            admission,
            timeout_keep_alive=timeout_keep_alive,
            backlog=backlog,
            on_lifespan_shutdown=on_lifespan_shutdown,
            **({"allow_uncertified_fixture": True} if allow_uncertified_fixture else {}),
            **uvicorn_options,
        )
        if stop_binding is not None:
            from ._service_process import child_stop_monitor

            with child_stop_monitor(*stop_binding, server):
                return run_managed_server(server, sock, certification_ok=lifespan.certification_ok)
        return run_managed_server(server, sock, certification_ok=lifespan.certification_ok)
    finally:
        sock.close()
