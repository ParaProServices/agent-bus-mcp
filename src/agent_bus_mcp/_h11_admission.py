# SPDX-License-Identifier: Apache-2.0
"""Connection-level HTTP/1.1 admission for the managed listener.

The adapter is a mixin placed in front of Uvicorn's ``H11Protocol`` and selected with
``uvicorn.Config(http=<class>)``. It decides, from raw bytes and before Uvicorn or h11 see
them, whether a request may reach the ASGI application:

* every accepted connection holds one of ``max_anonymous`` (32) process-wide slots until
  its first head is complete (ordinary request) or its proof response is complete
  (``POST /listener-proof``). On a kept-alive connection only a new proof takes a slot
  again: an ordinary request on an established socket needs none, so a full ceiling of
  silent sockets cannot refuse traffic on connections that are already in use;
* one absolute timer of ``deadline_s`` (2.0 s) runs from accept (or from the first byte of a
  later request). It is never re-armed, so trickled bytes do not extend it;
* a proof request is checked completely (head size and line caps, grammar, method, Host,
  Authorization presence, context, rate, framing, body size, no pipelining) and only then
  replayed to Uvicorn in one piece. A refused proof is answered by this module and never
  creates an ASGI task;
* an ordinary request is replayed unchanged as soon as its head is complete and from then on
  flows straight into Uvicorn, so no proof limit applies to it.

A second check runs on h11's own parse: ``h11.Connection.next_event`` is wrapped per
connection, and an ``h11.Request`` that carries no admission ticket, or whose class differs
from the ticket, is refused before Uvicorn builds a request cycle. Pipelined requests and
any disagreement between this module's parser and h11 therefore end as a 400, not a dispatch.

``H11Protocol`` is not a public extension point. ``verify_uvicorn_protocol_seam`` checks
the exact hooks this module relies on, statically and by driving a synthetic connection, and
``build_config`` runs it before returning a configuration, so a changed Uvicorn fails at
startup instead of silently losing admission.

``run_managed_server`` is the supported way to serve: on Windows it runs Uvicorn on a
SelectorEventLoop, because the default Proactor loop closes the listening socket for good
when one pending connection is reset before it is accepted (measured). A selector loop on
Windows can watch at most 512 sockets, which ``max_connections`` (256) stays under. It also
turns a signal stop into an exit status: Uvicorn re-raises a captured signal after its
graceful shutdown, which would end the process by signal (or with status 3 on Windows)
after the work is already done, so that re-raise is cleared and the caller gets 0 for a
certified clean stop and 1 otherwise.

Standard library, h11 and uvicorn only.
"""

from __future__ import annotations

import asyncio
import contextlib
import http
import inspect
import logging
import re
import sys
import threading
import time
from collections import Counter, deque
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any
from urllib.parse import unquote

import h11
import uvicorn
from uvicorn.protocols.http.h11_impl import H11Protocol
from uvicorn.server import ServerState

PROOF_PATH = "/listener-proof"

_HEAD_END = re.compile(rb"\n\r?\n")  # the terminator h11 itself accepts
_TOKEN = re.compile(rb"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
_DIGITS = re.compile(rb"^(?:0|[1-9][0-9]*)$")
_LOOPBACK = frozenset({"127.0.0.1", "::1"})
_FORWARDING = frozenset(
    {
        b"forwarded",
        b"via",
        b"x-forwarded-for",
        b"x-forwarded-host",
        b"x-forwarded-proto",
        b"x-real-ip",
    }
)
_UNFRAMED = frozenset({b"transfer-encoding", b"content-encoding", b"expect", b"upgrade"})

# Connection states. A slot is held in HEAD, BODY and PROOF only.
_HEAD = "head"  # buffering a request head that is not classified yet
_BODY = "proof-body"  # proof head accepted, buffering at most proof_body_max bytes
_PROOF = "proof-pending"  # admitted proof replayed to Uvicorn, response not complete
_PASS = "ordinary"  # ordinary request handed to Uvicorn
_IDLE = "idle"  # kept-alive, between requests
_DEAD = "closed"  # refused, dropped or lost: input is discarded

Refusal = tuple[int, str]

# Refusal or drop reason -> the proof-drop counter it belongs to. Anything else is malformed.
_DROP_KINDS = {
    "deadline": "deadline",
    "deadline_while_proof_pending": "deadline",
    "rate_limited": "rate",
    "anonymous_ceiling": "admission",
    "connection_ceiling": "admission",
    "evicted_at_ceiling": "admission",
}


class SeamError(RuntimeError):
    """The Uvicorn protocol seam is not the one this adapter was built for."""


@dataclass(frozen=True)
class AdmissionPolicy:
    """``expected_host`` is the exact authority of the bound socket, e.g. ``b"127.0.0.1:8765"``."""

    expected_host: bytes
    proof_path: str = PROOF_PATH
    max_anonymous: int = 32
    deadline_s: float = 2.0
    proof_head_max: int = 8192  # bytes, including the final CRLF CRLF
    proof_head_lines_max: int = 64  # start line plus fields, excluding the final blank line
    proof_body_max: int = 512
    ordinary_head_max: int = 16384  # handed to Uvicorn as h11_max_incomplete_event_size
    rate_per_sec: float = 60.0
    burst: float = 120.0
    linger_s: float = 0.25  # how long a refused socket is drained so the reply is not reset
    max_lingering: int = 32
    max_connections: int = 256  # every accepted socket of every class, idle ones included
    max_connections_per_key: int = 32  # per authenticated key_id cap within max_connections

    def __post_init__(self) -> None:
        if self.max_connections_per_key < 1:
            raise ValueError("max_connections_per_key must be >= 1")


class SlotCounter:
    """Process-wide, non-blocking counter of anonymous sockets."""

    def __init__(self, limit: int) -> None:
        self.limit = limit
        self.in_use = self.peak = 0
        self.acquired_total = self.released_total = self.refused_total = self.underflows = 0
        self._lock = threading.Lock()

    def try_acquire(self) -> bool:
        with self._lock:
            if self.in_use >= self.limit:
                self.refused_total += 1
                return False
            self.in_use += 1
            self.acquired_total += 1
            self.peak = max(self.peak, self.in_use)
            return True

    def release(self) -> None:
        with self._lock:
            if self.in_use <= 0:
                self.underflows += 1  # a second release; never expected
                return
            self.in_use -= 1
            self.released_total += 1


class TokenBucket:
    """Monotonic token bucket. ``take`` never blocks."""

    def __init__(
        self,
        rate_per_sec: float,
        burst: float,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.rate, self.burst, self._clock = float(rate_per_sec), float(burst), clock
        self._tokens, self._stamp = float(burst), clock()
        self._lock = threading.Lock()

    def take(self) -> bool:
        with self._lock:
            now = self._clock()
            self._tokens = min(self.burst, self._tokens + max(0.0, now - self._stamp) * self.rate)
            self._stamp = now
            if self._tokens < 1.0:
                return False
            self._tokens -= 1.0
            return True


class Admission:
    """Shared admission state of one listener: policy, slots, rate bucket and counters.

    ``bucket`` is any object with ``take() -> bool``; production passes the instance's shared
    anonymous bucket so the proof endpoint and the existing anonymous rejections debit one
    budget. ``drops`` is any object with ``record(kind: str)``; every refusal and drop made
    by the adapter is reported to it once, as one of ``malformed``, ``rate``, ``admission``
    or ``deadline``."""

    def __init__(self, policy: AdmissionPolicy, *, bucket: Any = None, drops: Any = None) -> None:
        self.policy = policy
        self.drops = drops
        self.slots = SlotCounter(policy.max_anonymous)
        self.bucket = (
            bucket if bucket is not None else TokenBucket(policy.rate_per_sec, policy.burst)
        )
        self.counts: Counter[str] = Counter()
        self.lingering = 0
        # perf_counter() at each of the last 256 deadline callbacks, for timing evidence.
        self.deadlines: deque[float] = deque(maxlen=256)
        # Connections the application has not vouched for, oldest first, and every live
        # connection by its peer address (``scope["client"]``).
        self.unauthenticated: dict[Any, None] = {}
        self.by_peer: dict[tuple[Any, ...], Any] = {}
        self.by_key: dict[str, dict[Any, None]] = {}

    def note_drop(self, label: str, reason: str) -> None:
        """Count one refusal or drop under ``label`` and report its kind to ``drops``."""
        self.counts[label] += 1
        if self.drops is not None:
            self.drops.record(_DROP_KINDS.get(reason, "malformed"))

    def mark_authenticated(self, client: Any, key_id: str | None = None) -> bool:
        """Exempt the connection whose ``scope["client"]`` is ``client`` from eviction at the
        connection ceiling. The application calls this on the server's event loop, only
        after it has verified the request's credential. When ``key_id`` is provided,
        enforces ``policy.max_connections_per_key`` per key."""
        protocol = self._connection_of(client)
        if protocol is None:
            return False
        if key_id is not None:
            prev_key = getattr(protocol, "_adm_auth_key_id", None)
            if prev_key == key_id:
                return False
            bucket = self.by_key.get(key_id)
            per_key_cap = min(self.policy.max_connections_per_key, self.policy.max_connections)
            if bucket is not None and len(bucket) >= per_key_cap:
                self.counts["per_key_connection_ceiling"] += 1
                self.note_drop("refused:per_key_connection_ceiling", "connection_ceiling")
                return False
            if prev_key is not None:
                prev_bucket = self.by_key.get(prev_key)
                if prev_bucket is not None:
                    prev_bucket.pop(protocol, None)
                    if not prev_bucket:
                        del self.by_key[prev_key]
            self.by_key.setdefault(key_id, {})[protocol] = None
            protocol._adm_auth_key_id = key_id
            was_unauth = self.unauthenticated.pop(protocol, ...) is not ...
            if was_unauth:
                self.counts["marked_authenticated"] += 1
                return True
            return prev_key is not None
        if protocol not in self.unauthenticated:
            return False
        del self.unauthenticated[protocol]
        self.counts["marked_authenticated"] += 1
        return True

    def admit_authenticated(self, client: Any, key_id: str) -> bool:
        """Return False iff ``client`` is a tracked live connection exceeding ``key_id``'s cap."""
        protocol = self._connection_of(client)
        if protocol is None:
            return True
        if getattr(protocol, "_adm_auth_key_id", None) == key_id:
            return True
        return self.mark_authenticated(client, key_id=key_id)

    def proof_admitted(self, client: Any) -> bool:
        """True only while the connection whose ``scope["client"]`` is ``client`` has an
        admitted proof request in flight. The proof responder answers 404 otherwise, so a
        request that reached it by any other route is not served."""
        protocol = self._connection_of(client)
        return protocol is not None and protocol._adm_state is _PROOF

    def _connection_of(self, client: Any) -> Any:
        """The live connection for a ``scope["client"]`` value. Matched on identity: Uvicorn
        puts one address object per connection in every scope, and an equal address from a
        later connection on a reused port is a different object."""
        try:
            protocol = self.by_peer.get(tuple(client[:2]))
        except TypeError:
            return None
        return protocol if protocol is not None and protocol.client is client else None

    def snapshot(self) -> dict[str, Any]:
        slots = self.slots
        return {
            "in_use": slots.in_use,
            "peak": slots.peak,
            "acquired_total": slots.acquired_total,
            "released_total": slots.released_total,
            "refused_total": slots.refused_total,
            "underflows": slots.underflows,
            "lingering": self.lingering,
            "unauthenticated": len(self.unauthenticated),
            "tracked_peers": len(self.by_peer),
            "counts": dict(sorted(self.counts.items())),
        }


@dataclass(frozen=True)
class ParsedHead:
    """A request head. The value of an ``authorization`` field is never extracted: its entry
    carries ``None``. ``strict`` is false when the bytes are not plain CRLF ``name: value``."""

    method: bytes
    target: bytes
    version: bytes
    headers: tuple[tuple[bytes, bytes | None], ...]
    strict: bool

    def count(self, name: bytes) -> int:
        return sum(1 for key, _ in self.headers if key == name)

    def value(self, name: bytes) -> bytes | None:
        for key, value in self.headers:
            if key == name:
                return value
        return None


def parse_head(raw: bytes) -> ParsedHead | None:
    """Parse a complete head (through its blank line). ``None`` without a three-part start line."""
    strict = raw.endswith(b"\r\n\r\n") and raw.count(b"\n") == raw.count(b"\r\n") == raw.count(
        b"\r"
    )
    lines = raw.replace(b"\r\n", b"\n").split(b"\n")[:-2]
    parts = lines[0].split(b" ") if lines else []
    if len(parts) != 3:
        return None
    headers: list[tuple[bytes, bytes | None]] = []
    for line in lines[1:]:
        colon = line.find(b":")
        name = line[: max(colon, 0)]
        if _TOKEN.fullmatch(name) is None:
            strict = False
            continue
        name = name.lower()
        headers.append(
            (
                name,
                None if name == b"authorization" else line[colon + 1 :].strip(b" \t"),
            )
        )
    return ParsedHead(parts[0], parts[1], parts[2], tuple(headers), strict)


def peek_target(buf: bytes | bytearray) -> bytes | None:
    """The request target once the start line is complete; ``b""`` if it is not three parts."""
    end = buf.find(b"\n")
    if end < 0:
        return None
    parts = bytes(buf[:end]).rstrip(b"\r").split(b" ")
    return parts[1] if len(parts) == 3 else b""


def is_proof_target(target: bytes, proof_path: str = PROOF_PATH) -> bool:
    """True when Uvicorn would give the ASGI application ``scope["path"] == proof_path``.

    Mirrors Uvicorn's derivation (strip the query, percent-decode), so an encoded spelling of
    the proof path is classified as a proof and then refused for not being the exact path."""
    raw_path = target.partition(b"?")[0]
    try:
        return unquote(raw_path.decode("ascii")) == proof_path
    except UnicodeDecodeError:
        return False


def proof_refusal(
    policy: AdmissionPolicy, head: ParsedHead | None, peer: str | None
) -> Refusal | None:
    """Checks that need no rate debit, in the order they are answered."""
    if head is None or not head.strict or head.version != b"HTTP/1.1":
        return 400, "malformed_head"
    if head.target != policy.proof_path.encode("ascii"):
        return 400, "malformed_target"
    if head.method != b"POST":
        return 405, "method_not_allowed"
    if head.count(b"host") != 1:
        return 400, "host_required"
    if head.value(b"host") != policy.expected_host:
        return 421, "misdirected_host"
    if head.count(b"authorization"):
        return 400, "authorization_not_allowed"
    origin = head.value(b"origin")
    origins = head.count(b"origin")
    foreign = origins > 1 or (origins and origin != b"http://" + policy.expected_host)
    if peer not in _LOOPBACK or foreign or any(head.count(name) for name in _FORWARDING):
        return 403, "forbidden_context"
    return None


def proof_framing(policy: AdmissionPolicy, head: ParsedHead) -> Refusal | int:
    """The body length of a well-framed proof request, or the refusal."""
    if any(head.count(name) for name in _UNFRAMED):
        return 400, "framing_not_allowed"
    length = head.value(b"content-length")
    if head.count(b"content-length") != 1 or length is None or _DIGITS.fullmatch(length) is None:
        return 400, "content_length_invalid"
    if head.count(b"content-type") != 1 or head.value(b"content-type") != b"application/json":
        return 400, "content_type_invalid"
    if len(length) > 4 or int(length) > policy.proof_body_max:
        return 413, "body_too_large"
    return int(length)


def refusal_bytes(status: int, reason: str) -> bytes:
    body = b'{"error":"' + reason.encode("ascii") + b'"}'
    extra = {405: b"allow: POST\r\n", 429: b"retry-after: 1\r\n"}.get(status, b"")
    return (
        b"HTTP/1.1 %d %s\r\ncontent-type: application/json\r\ncontent-length: %d\r\n"
        b"cache-control: no-store\r\nconnection: close\r\n%s\r\n%s"
        % (
            status,
            http.HTTPStatus(status).phrase.encode("ascii"),
            len(body),
            extra,
            body,
        )
    )


class _AdmissionMixin:
    """Placed before ``H11Protocol`` in the MRO by ``build_admission_protocol``."""

    _admission: Admission

    def __init__(self, *args: Any, **kwargs: Any) -> None:
        super().__init__(*args, **kwargs)
        self._adm_state = _DEAD  # until connection_made
        self._adm_buf = bytearray()
        self._adm_need = 0
        self._adm_slot = False
        self._adm_peer: str | None = None
        self._adm_key: tuple[Any, ...] | None = None
        self._adm_auth_key_id: str | None = None
        self._adm_aborted = False
        self._adm_tickets: deque[str] = deque()
        self._adm_deadline_handle: asyncio.TimerHandle | None = None
        self._adm_linger_handle: asyncio.TimerHandle | None = None
        self._adm_install_guard()

    # ---------------------------------------------------------------- Uvicorn hooks ----
    def connection_made(self, transport: asyncio.Transport) -> None:
        super().connection_made(transport)  # type: ignore[misc]
        peer = transport.get_extra_info("peername")
        admission = self._admission
        if isinstance(peer, tuple) and peer:
            self._adm_peer, self._adm_key = peer[0], tuple(peer[:2])
            admission.by_peer[self._adm_key] = self
        admission.unauthenticated[self] = None
        over = len(self.connections) > admission.policy.max_connections  # type: ignore[attr-defined]
        if over and not self._adm_evict_one():
            self._adm_refuse(429, "connection_ceiling")
        else:
            self._adm_begin()

    def data_received(self, data: bytes) -> None:
        state = self._adm_state
        if state is _PASS:
            super().data_received(data)  # type: ignore[misc]
            self._adm_after_cycle()
        elif state is _PROOF:
            self._adm_drop("pipelined_while_proof_pending")
        elif state is not _DEAD and (state is not _IDLE or self._adm_resume()):
            self._adm_buf += data
            self._adm_advance()

    def on_response_complete(self) -> None:
        super().on_response_complete()  # type: ignore[misc]
        if self._adm_state is _PROOF:
            self._adm_settle()
            self._admission.counts["proof_completed"] += 1
            self._adm_state = _PASS
        self._adm_after_cycle()

    def connection_lost(self, exc: Exception | None) -> None:
        self._adm_settle()
        if self._adm_linger_handle is not None:
            self._adm_linger_handle.cancel()
            self._adm_linger_handle = None
            self._admission.lingering -= 1
        self._adm_state = _DEAD
        del self._adm_buf[:]
        admission = self._admission
        admission.unauthenticated.pop(self, None)
        if self._adm_auth_key_id is not None:
            bucket = admission.by_key.get(self._adm_auth_key_id)
            if bucket is not None:
                bucket.pop(self, None)
                if not bucket:
                    del admission.by_key[self._adm_auth_key_id]
            self._adm_auth_key_id = None
        if self._adm_key is not None and admission.by_peer.get(self._adm_key) is self:
            del admission.by_peer[self._adm_key]
        super().connection_lost(exc)  # type: ignore[misc]

    # -------------------------------------------------------------------- slot/timer ----
    def _adm_begin(self, *, take_slot: bool = True) -> bool:
        """Start an unclassified request: one absolute deadline and, at accept, one slot."""
        admission = self._admission
        if take_slot and not self._adm_take_slot():
            self._adm_refuse(429, "anonymous_ceiling")
            return False
        self._adm_state = _HEAD
        self._adm_deadline_handle = asyncio.get_running_loop().call_later(
            admission.policy.deadline_s, self._adm_on_deadline
        )
        return True

    def _adm_take_slot(self) -> bool:
        if not self._adm_slot:
            self._adm_slot = self._admission.slots.try_acquire()
        return self._adm_slot

    def _adm_resume(self) -> bool:
        """First byte of a new request on a kept-alive socket. No slot yet: an ordinary
        request never needs one here, and a proof takes one when its head is accepted."""
        self._unset_keepalive_if_required()  # type: ignore[attr-defined]
        return self._adm_begin(take_slot=False)

    def _adm_settle(self) -> None:
        """Release the slot and stop the deadline. Idempotent: the slot is released once."""
        if self._adm_slot:
            self._adm_slot = False
            self._admission.slots.release()
        if self._adm_deadline_handle is not None:
            self._adm_deadline_handle.cancel()
            self._adm_deadline_handle = None

    def _adm_on_deadline(self) -> None:
        self._admission.deadlines.append(time.perf_counter())
        self._adm_deadline_handle = None
        if self._adm_state is _HEAD or self._adm_state is _BODY:
            self._adm_refuse(408, "deadline")
        elif self._adm_state is _PROOF:
            self._adm_drop("deadline_while_proof_pending")

    # ------------------------------------------------------------------ refusal paths ----
    def _adm_refuse(self, status: int, reason: str) -> None:
        """Answer without Uvicorn, release, then close after a short drain."""
        admission = self._admission
        self._adm_settle()
        self._adm_state = _DEAD
        del self._adm_buf[:]
        admission.note_drop(f"refused:{status}:{reason}", reason)
        transport = self.transport  # type: ignore[attr-defined]
        if transport is None or transport.is_closing():
            return
        transport.write(refusal_bytes(status, reason))
        # Half-close and keep discarding input briefly: closing with unread bytes would
        # reset the connection and could destroy the reply before the peer reads it.
        if admission.lingering < admission.policy.max_lingering and self._adm_half_close(transport):
            admission.lingering += 1
            self._adm_linger_handle = asyncio.get_running_loop().call_later(
                admission.policy.linger_s, self._adm_linger_done
            )
        else:
            self._adm_abort()

    def _adm_abort(self) -> None:
        """``abort``, not ``close``: ``close`` waits until buffered output is sent, which a
        peer that never reads can postpone for ever. Counted once per connection."""
        self._adm_aborted = True
        transport = self.transport  # type: ignore[attr-defined]
        if transport is not None:
            transport.abort()

    def _adm_linger_done(self) -> None:
        """End of the drain."""
        self._adm_linger_handle = None
        self._admission.lingering -= 1
        self._adm_abort()

    @staticmethod
    def _adm_half_close(transport: Any) -> bool:
        """``write_eof`` raises when the peer has already reset the socket (ENOTCONN)."""
        try:
            if not transport.can_write_eof():
                return False
            transport.write_eof()
        except OSError:
            return False
        return True

    def _adm_drop(self, reason: str) -> None:
        """Abort without a reply (a response from Uvicorn may be in flight)."""
        self._adm_settle()
        self._adm_state = _DEAD
        self._admission.note_drop(f"dropped:{reason}", reason)
        self._adm_abort()

    def _adm_evict_one(self) -> bool:
        """At the connection ceiling, free enough descriptors to admit the newcomer.

        First abort every connection that Uvicorn is closing but that has not been lost
        (its peer is not reading); one already aborted frees nothing more and is not
        counted. Aborting a closing refusal only admits the newcomer if the remaining
        non-aborted connections are at or below ``max_connections``. Otherwise abort the
        oldest connections the application has not vouched for that hold no slot: idle,
        inside an ordinary request, or in a kept-alive head."""
        admission = self._admission
        limit = admission.policy.max_connections
        for other in list(self.connections):  # type: ignore[attr-defined]
            transport = other.transport
            closing = transport is not None and transport.is_closing()
            if closing and other is not self and not other._adm_aborted:
                other._adm_abort()
                admission.counts["aborted_stuck_close"] += 1
        active = sum(
            not other._adm_aborted for other in self.connections  # type: ignore[attr-defined]
        )
        if active <= limit:
            return True
        for other in list(admission.unauthenticated):
            state = other._adm_state
            unslotted_head = state is _HEAD and not other._adm_slot
            if (
                other is not self
                and not other._adm_aborted
                and (state in (_IDLE, _PASS) or unslotted_head)
            ):
                other._adm_drop("evicted_at_ceiling")
                active -= 1
                if active <= limit:
                    return True
        return False

    # ---------------------------------------------------------------------- parsing ----
    def _adm_advance(self) -> None:
        if self._adm_state is _HEAD:
            self._adm_scan_head()
        if self._adm_state is _BODY:
            self._adm_scan_body()

    def _adm_scan_head(self) -> None:
        policy, buf = self._admission.policy, self._adm_buf
        target = peek_target(buf)
        if target and not target.startswith(b"/"):
            self._adm_refuse(400, "target_form")  # origin-form only, for every request
            return
        proof = target is not None and is_proof_target(target, policy.proof_path)
        match = _HEAD_END.search(buf)
        if match is None:
            if not proof:
                if len(buf) > policy.ordinary_head_max:
                    self._adm_handoff("ordinary")  # h11 answers an oversized head itself
            elif (
                len(buf) >= policy.proof_head_max or buf.count(b"\n") > policy.proof_head_lines_max
            ):
                self._adm_refuse(431, "head_too_large")
            return
        if not proof:
            self._adm_handoff("ordinary")
            return
        end = match.end()
        raw = bytes(buf[:end])
        if end > policy.proof_head_max or raw.count(b"\n") - 1 > policy.proof_head_lines_max:
            self._adm_refuse(431, "head_too_large")
            return
        verdict = self._adm_judge_proof(parse_head(raw))
        if isinstance(verdict, tuple):
            self._adm_refuse(*verdict)
            return
        self._adm_need = end + verdict
        self._adm_state = _BODY

    def _adm_judge_proof(self, head: ParsedHead | None) -> Refusal | int:
        policy = self._admission.policy
        refusal = proof_refusal(policy, head, self._adm_peer)
        if refusal is not None or head is None:
            return refusal or (400, "malformed_head")
        if not self._adm_take_slot():  # a new proof on a kept-alive socket
            return 429, "anonymous_ceiling"
        if not self._admission.bucket.take():  # one debit per admitted attempt
            return 429, "rate_limited"
        return proof_framing(policy, head)

    def _adm_scan_body(self) -> None:
        size = len(self._adm_buf)
        if size > self._adm_need:
            self._adm_refuse(400, "pipelined_request")
        elif size == self._adm_need:
            self._adm_handoff("proof")

    def _adm_handoff(self, kind: str) -> None:
        """Replay the buffered bytes to Uvicorn with a ticket for the request they carry."""
        data = bytes(self._adm_buf)
        del self._adm_buf[:]
        self._adm_tickets.append(kind)
        if kind == "proof":
            self._adm_state = _PROOF  # slot and deadline stay until the response completes
            self._admission.counts["proof_dispatched"] += 1
        else:
            self._adm_settle()
            self._adm_state = _PASS
            self._admission.counts["ordinary_handoff"] += 1
        super().data_received(data)  # type: ignore[misc]
        self._adm_after_cycle()

    def _adm_after_cycle(self) -> None:
        """Return to IDLE when h11 is between requests with nothing buffered."""
        if self._adm_state is not _PASS:
            return
        transport = self.transport  # type: ignore[attr-defined]
        if transport is None or transport.is_closing():
            self._adm_state = _DEAD
            return
        conn = self.conn  # type: ignore[attr-defined]
        if conn.our_state is h11.IDLE and conn.their_state is h11.IDLE and not self._adm_tickets:
            if conn.trailing_data[0]:
                self._adm_refuse(400, "pipelined_request")
            else:
                self._adm_state = _IDLE

    # ------------------------------------------------------------------------ guard ----
    def _adm_install_guard(self) -> None:
        conn = getattr(self, "conn", None)
        if type(conn) is not h11.Connection:
            raise SeamError("H11Protocol.conn is not an h11.Connection")
        real_next_event = conn.next_event

        def next_event() -> Any:
            event = real_next_event()
            if type(event) is h11.Request:
                self._adm_check_request(event)
            return event

        conn.next_event = next_event  # type: ignore[method-assign]

    def _adm_check_request(self, event: h11.Request) -> None:
        """Every ``h11.Request`` must match the ticket issued for it, on h11's own parse."""
        admission = self._admission
        policy = admission.policy
        admission.counts["h11_requests_seen"] += 1
        ticket = self._adm_tickets.popleft() if self._adm_tickets else None
        proof = is_proof_target(event.target, policy.proof_path)
        admitted = ticket == ("proof" if proof else "ordinary")
        admitted = admitted and event.target.startswith(b"/")
        if admitted and proof:
            headers = tuple(
                (name, None if name == b"authorization" else value) for name, value in event.headers
            )
            head = ParsedHead(
                event.method, event.target, b"HTTP/" + event.http_version, headers, True
            )
            admitted = proof_refusal(policy, head, self._adm_peer) is None and isinstance(
                proof_framing(policy, head), int
            )
        if not admitted:
            admission.note_drop("guard_refusals", "unadmitted_request")
            raise h11.RemoteProtocolError("request did not pass listener admission")


def build_admission_protocol(admission: Admission, base: type = H11Protocol) -> type:
    """The class to pass as ``uvicorn.Config(http=...)``."""
    return type("AdmissionH11Protocol", (_AdmissionMixin, base), {"_admission": admission})


# ------------------------------------------------------------- startup seam self-test ----
# Hook name -> exact parameter names. ``__init__`` must accept the three keywords Uvicorn's
# server passes; the adapter forwards them untouched.
SEAM_HOOKS: dict[str, tuple[str, ...]] = {
    "connection_made": ("self", "transport"),
    "connection_lost": ("self", "exc"),
    "data_received": ("self", "data"),
    "eof_received": ("self",),
    "handle_events": ("self",),
    "on_response_complete": ("self",),
    "timeout_keep_alive_handler": ("self",),
    "_unset_keepalive_if_required": ("self",),
    "send_400_response": ("self", "msg"),
    "shutdown": ("self",),
}
SEAM_INIT_KEYWORDS = ("config", "server_state", "app_state")
_PROBE_HOST = b"127.0.0.1:2"


def _need(condition: Any, message: str) -> None:
    if not condition:
        raise SeamError(message)


def _static_seam(base: type) -> dict[str, list[str]]:
    _need(
        isinstance(base, type) and issubclass(base, asyncio.Protocol),
        "base is not an asyncio.Protocol class",
    )
    signatures: dict[str, list[str]] = {}
    for name, expected in SEAM_HOOKS.items():
        hook = inspect.getattr_static(base, name, None)
        _need(inspect.isfunction(hook), f"hook {name} is missing")
        _need(
            hook is not inspect.getattr_static(asyncio.Protocol, name, None),
            f"hook {name} is not Uvicorn's",
        )
        params = list(inspect.signature(hook).parameters)
        _need(
            tuple(params) == expected,
            f"hook {name} has parameters {params}, expected {list(expected)}",
        )
        signatures[name] = params
    init = list(inspect.signature(inspect.getattr_static(base, "__init__")).parameters)
    _need(set(SEAM_INIT_KEYWORDS) <= set(init), f"__init__ has parameters {init}")
    signatures["__init__"] = init
    return signatures


class _ProbeTransport(asyncio.Transport):
    """In-memory transport for the synthetic check."""

    def __init__(self) -> None:
        super().__init__(extra={"peername": ("127.0.0.1", 1), "sockname": ("127.0.0.1", 2)})
        self.written = bytearray()
        self.closing = self.eof = False

    def write(self, data: Any) -> None:
        self.written += data

    def close(self) -> None:
        self.closing = True

    def abort(self) -> None:
        self.closing = True

    def is_closing(self) -> bool:
        return self.closing

    def can_write_eof(self) -> bool:
        return True

    def write_eof(self) -> None:
        self.eof = True


def _probe_request(method: bytes, target: bytes, body: bytes = b"") -> bytes:
    return (
        method
        + b" "
        + target
        + b" HTTP/1.1\r\nhost: "
        + _PROBE_HOST
        + b"\r\ncontent-type: application/json\r\n"
        b"content-length: " + str(len(body)).encode("ascii") + b"\r\n\r\n" + body
    )


async def _until(condition: Callable[[], Any], message: str) -> None:
    for _ in range(2000):
        if condition():
            return
        await asyncio.sleep(0.0005)
    raise SeamError(message)


class _Probe:
    """One synthetic listener: a real Config, a real ServerState and the adapter over ``base``."""

    def __init__(self, base: type, **policy: Any) -> None:
        self.calls: list[tuple[str, str, int]] = []
        self.clients: list[Any] = []
        self.admission = Admission(
            AdmissionPolicy(expected_host=_PROBE_HOST, linger_s=0.01, **policy)
        )
        self.config = uvicorn.Config(
            self._app,
            http=build_admission_protocol(self.admission, base),
            ws="none",
            interface="asgi3",
            proxy_headers=False,
            lifespan="off",
            timeout_keep_alive=7,
            h11_max_incomplete_event_size=self.admission.policy.ordinary_head_max,
            log_config=None,
            access_log=False,
        )
        self.config.load()
        self.state = ServerState()

    async def _app(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        size, more = 0, True
        while more:
            message = await receive()
            size += len(message.get("body", b""))
            more = message.get("more_body", False)
        self.calls.append((scope["method"], scope["path"], size))
        self.clients.append(scope["client"])
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [(b"content-length", b"2")],
            }
        )
        await send({"type": "http.response.body", "body": b"ok"})

    def connect(self) -> tuple[Any, _ProbeTransport]:
        # Uvicorn types this as type[Protocol]. The startup probe verifies its constructor.
        factory: Callable[..., asyncio.Protocol] = self.config.http_protocol_class
        protocol = factory(config=self.config, server_state=self.state, app_state={})
        transport = _ProbeTransport()
        protocol.connection_made(transport)
        return protocol, transport


async def _check_keep_alive_cycle(base: type) -> None:
    """Proof, then an ordinary request, then a refused proof, all on one connection."""
    probe = _Probe(base)
    slots, counts = probe.admission.slots, probe.admission.counts
    protocol, transport = probe.connect()
    _need(type(protocol.conn) is h11.Connection, "conn is not an h11.Connection")
    _need(
        protocol.conn.our_state is h11.IDLE and protocol.conn.their_state is h11.IDLE,
        "conn does not start idle",
    )
    _need(
        protocol in probe.state.connections,
        "connection_made did not register the connection",
    )
    _need(
        protocol.transport is transport and protocol.cycle is None,
        "transport/cycle attributes changed",
    )
    _need(
        protocol.timeout_keep_alive_task is None,
        "timeout_keep_alive_task is set before any request",
    )
    _need(
        protocol.timeout_keep_alive == 7 and protocol.root_path == "",
        "config values are not applied",
    )
    _need(slots.in_use == 1, "accept did not take a slot")

    protocol.data_received(_probe_request(b"POST", PROOF_PATH.encode("ascii"), b"{}"))
    await _until(lambda: transport.written.endswith(b"ok"), "admitted proof produced no response")
    _need(
        transport.written.startswith(b"HTTP/1.1 200"),
        "admitted proof was not answered 200",
    )
    _need(probe.calls == [("POST", PROOF_PATH, 2)], f"ASGI saw {probe.calls}")
    _need(
        counts["h11_requests_seen"] == 1,
        "conn.next_event is not the parser Uvicorn uses",
    )
    await _until(lambda: counts["proof_completed"] == 1, "on_response_complete was not called")
    _need(slots.in_use == 0, "slot not released when the proof completed")
    first_timer = protocol.timeout_keep_alive_task
    _need(
        first_timer is not None and not first_timer.cancelled(),
        "keep-alive timer was not armed",
    )

    protocol.data_received(_probe_request(b"GET", b"/seam%2Dprobe"))
    await _until(
        lambda: len(probe.calls) == 2,
        "ordinary request on the kept-alive socket was not dispatched",
    )
    _need(
        probe.calls[1] == ("GET", "/seam-probe", 0),
        "Uvicorn no longer percent-decodes the path this way",
    )
    _need(
        counts["h11_requests_seen"] == 2,
        "the kept-alive request did not pass through the guarded parser",
    )
    _need(
        first_timer.cancelled(),
        "_unset_keepalive_if_required did not cancel the keep-alive timer",
    )
    await _until(
        lambda: protocol.timeout_keep_alive_task is not None,
        "keep-alive timer was not re-armed",
    )
    _need(slots.in_use == 0, "slot held after an ordinary handoff")

    mark = len(transport.written)
    protocol.data_received(_probe_request(b"GET", PROOF_PATH.encode("ascii")))
    _need(
        bytes(transport.written[mark:]).startswith(b"HTTP/1.1 405"),
        "refused proof was not answered 405",
    )
    _need(
        len(probe.calls) == 2 and (transport.eof or transport.closing),
        "refused proof reached ASGI or stayed open",
    )
    protocol.connection_lost(None)
    _need(
        protocol not in probe.state.connections,
        "connection_lost did not unregister the connection",
    )
    _need(
        slots.in_use == 0 and probe.admission.lingering == 0,
        "accounting is not zero after connection_lost",
    )
    _need(
        slots.acquired_total == slots.released_total == 1 and slots.underflows == 0,
        "slot release is not once",
    )


async def _check_timers_and_guard(base: type[asyncio.Protocol]) -> None:
    """Keep-alive handler, the admission deadline and the unadmitted-request guard."""
    probe = _Probe(base, deadline_s=0.05)
    slots = probe.admission.slots

    protocol, transport = probe.connect()
    protocol.data_received(_probe_request(b"GET", b"/seam"))
    await _until(
        lambda: protocol.timeout_keep_alive_task is not None,
        "keep-alive timer was not armed",
    )
    protocol.timeout_keep_alive_handler()
    _need(
        transport.closing,
        "timeout_keep_alive_handler did not close the idle connection",
    )
    protocol.connection_lost(None)

    protocol, transport = probe.connect()
    _need(slots.in_use == 1, "accept did not take a slot")
    await _until(
        lambda: b"HTTP/1.1 408" in transport.written,
        "silent connection was not answered 408",
    )
    _need(slots.in_use == 0, "slot not released at the deadline")
    protocol.connection_lost(None)

    protocol, transport = probe.connect()
    dispatched = len(probe.calls)
    base.data_received(protocol, _probe_request(b"GET", b"/unadmitted"))  # bypass the adapter
    _need(
        b"HTTP/1.1 400" in transport.written and transport.closing,
        "unadmitted request was not refused 400",
    )
    protocol.connection_lost(None)

    for absolute in (b"http://" + _PROBE_HOST + b"/seam", b"*"):
        protocol, transport = probe.connect()
        protocol.data_received(_probe_request(b"GET", absolute))
        _need(
            b"HTTP/1.1 400" in transport.written and b"target_form" in transport.written,
            "a target that is not origin-form was not refused by the adapter",
        )
        protocol.connection_lost(None)
        protocol, transport = probe.connect()
        base.data_received(protocol, _probe_request(b"GET", absolute))
        _need(
            b"HTTP/1.1 400" in transport.written and transport.closing,
            "a target that is not origin-form was not refused by the guard",
        )
        protocol.connection_lost(None)

    for spelling in (
        b"/a/../" + PROOF_PATH.encode("ascii")[1:],
        b"//seam",
        b"/./seam",
        b"/seam;p=1",
        b"/SEAM",
    ):
        protocol, transport = probe.connect()
        before = len(probe.calls)
        protocol.data_received(_probe_request(b"GET", spelling))

        def dispatched_since(previous: int = before) -> bool:
            return len(probe.calls) > previous

        await _until(dispatched_since, "ordinary request not dispatched")
        _need(
            probe.calls[-1][1] == spelling.decode("ascii"),
            f"Uvicorn now rewrites the path {spelling!r} to {probe.calls[-1][1]!r}",
        )
        protocol.connection_lost(None)
    dispatched = len(probe.calls)

    protocol, transport = probe.connect()
    size = probe.admission.policy.ordinary_head_max
    protocol.data_received(b"GET /seam HTTP/1.1\r\nx: " + b"a" * size)
    _need(
        b"HTTP/1.1 400" in transport.written and transport.closing,
        "h11_max_incomplete_event_size is not the limit h11 applies",
    )
    protocol.connection_lost(None)
    protocol, transport = probe.connect()
    protocol.data_received(_probe_request(b"GET", b"/seam"))
    await _until(lambda: len(probe.calls) == dispatched + 1, "ordinary request not dispatched")
    _need(
        probe.admission.mark_authenticated(probe.clients[-1])
        and protocol not in probe.admission.unauthenticated,
        "scope client does not identify the connection",
    )
    protocol.connection_lost(None)
    await asyncio.sleep(0.01)
    _need(
        len(probe.calls) == dispatched + 1 and not probe.admission.by_peer,
        "a refused request reached ASGI, or a connection stayed tracked",
    )
    _need(
        slots.in_use == 0 and slots.underflows == 0,
        "accounting is not zero after the synthetic check",
    )
    _need(
        slots.acquired_total == slots.released_total,
        "a slot leaked in the synthetic check",
    )


def verify_uvicorn_protocol_seam(base: type = H11Protocol) -> dict[str, Any]:
    """Fail closed unless ``base`` has the hooks, and the behaviour, this adapter relies on.

    Returns the observed contract. Raises ``SeamError`` on any difference, including any
    unexpected exception. Safe to call with or without a running event loop: the synthetic
    connection is driven on a private loop in a helper thread."""
    outcome: dict[str, Any] = {}

    def run() -> None:
        # The guard step makes Uvicorn log one expected "Invalid HTTP request" warning.
        log = logging.getLogger("uvicorn.error")
        was_disabled, log.disabled = log.disabled, True
        try:
            outcome["hooks"] = _static_seam(base)
            loop = asyncio.new_event_loop()
            try:
                loop.run_until_complete(_check_keep_alive_cycle(base))
                loop.run_until_complete(_check_timers_and_guard(base))
            finally:
                loop.close()
        except BaseException as exc:
            outcome["error"] = exc
        finally:
            log.disabled = was_disabled

    thread = threading.Thread(target=run, name="h11-admission-seam-check")
    thread.start()
    thread.join()
    error = outcome.get("error")
    if error is not None:
        if isinstance(error, SeamError):
            raise error
        raise SeamError(f"seam self-test failed: {type(error).__name__}: {error}") from error
    outcome.update(
        base=f"{base.__module__}.{base.__name__}",
        uvicorn=uvicorn.__version__,
        h11=h11.__version__,
    )
    return outcome


_FIXED_CONFIG = frozenset(
    {
        "http",
        "ws",
        "root_path",
        "proxy_headers",
        "access_log",
        "limit_concurrency",
        "h11_max_incomplete_event_size",
    }
)


def build_config(
    app: Any,
    admission: Admission,
    *,
    timeout_keep_alive: int = 30,
    backlog: int = 32,
    base: type = H11Protocol,
    **uvicorn_options: Any,
) -> uvicorn.Config:
    """Verify the seam, then return the Uvicorn configuration for the managed listener.

    ``timeout_keep_alive`` and ``backlog`` are always passed explicitly: Uvicorn's defaults
    are 5 s and 2048, and asyncio calls ``listen(backlog)`` again on a socket handed to
    ``Server.run(sockets=[...])``."""
    fixed = _FIXED_CONFIG & set(uvicorn_options)
    if fixed:
        raise ValueError(f"options fixed by the admission adapter: {sorted(fixed)}")
    verify_uvicorn_protocol_seam(base)
    return uvicorn.Config(
        app,
        http=build_admission_protocol(admission, base),
        ws="none",
        root_path="",
        proxy_headers=False,
        access_log=False,
        timeout_keep_alive=timeout_keep_alive,
        backlog=backlog,
        h11_max_incomplete_event_size=admission.policy.ordinary_head_max,
        **uvicorn_options,
    )


def _clear_signal_reraise(server: uvicorn.Server) -> None:
    """Make ``server`` forget the signals it captured before ``Server.serve`` returns.

    ``Server.serve`` re-raises every captured signal on its way out. By then the stop it
    asked for has already happened, so the re-raise only replaces the exit status with a
    signal death (POSIX) or 3 (Windows), and skips everything after ``serve``. The signals
    are dropped inside Uvicorn's own capture block rather than after ``shutdown``, because
    a signal that arrives during startup can end ``serve`` without ``shutdown`` being called."""
    captured = getattr(server, "_captured_signals", None)
    capture = getattr(server, "capture_signals", None)
    _need(type(captured) is list, "uvicorn.Server._captured_signals is not a list")
    if not callable(capture):
        raise SeamError("uvicorn.Server.capture_signals is not callable")

    @contextlib.contextmanager
    def capture_then_forget() -> Any:
        with capture():
            try:
                yield
            finally:
                server._captured_signals.clear()

    server.capture_signals = capture_then_forget  # type: ignore[method-assign]


def _certified(server: uvicorn.Server, certification_ok: Callable[[], Any] | None) -> bool:
    if not server.started:
        return False
    if certification_ok is None:
        return True
    try:
        return certification_ok() is True
    except Exception:
        return False


def run_managed_server(
    server: uvicorn.Server,
    sock: Any,
    *,
    certification_ok: Callable[[], Any] | None = None,
) -> int:
    """Serve ``sock`` until ``server.should_exit``. Blocks, then returns the exit status.

    0: the server started, shut down, and ``certification_ok`` is ``None`` or returned
    exactly ``True``. 1: anything else, including a server that never started (Uvicorn's
    own ``SystemExit`` for a failed startup is absorbed) and a ``certification_ok`` that
    returned another value or raised. A stop by ``SIGINT``,
    ``SIGTERM`` or ``CTRL_BREAK_EVENT`` ends the same way, with nothing re-raised.

    Windows: asyncio's default ProactorEventLoop stops accepting permanently after one
    failed accept (a connection reset before accept is enough), so the server runs on a
    SelectorEventLoop there. Elsewhere this is ``server.run(sockets=[sock])``."""
    _clear_signal_reraise(server)
    try:
        if sys.platform == "win32":
            with asyncio.Runner(loop_factory=asyncio.SelectorEventLoop) as runner:
                runner.run(server.serve(sockets=[sock]))
        else:
            server.run(sockets=[sock])
    except SystemExit:
        # Uvicorn ends the interpreter itself when startup fails, with status 3 in recent
        # releases. That status is not this function's to give: a failed start is 1.
        return 1
    return 0 if _certified(server, certification_ok) else 1
