# SPDX-License-Identifier: Apache-2.0
"""Listener-proof wire format: canonical encoders, strict parsers and drop counters.

    request   {"v":1,"key_id":"<kid>","bik_gen":<g>,"client_nonce":"<hex64>"}
    response  {"v":1,"server_nonce":"<hex64>","instance_id":"<hex32>","bus_epoch":"<hex32>",
               "bound":"<literal>","tag":"<b64u32>"}
    pin = HMAC-SHA256(BIK, "agent-bus/listener-pin/v1" || 00 || kid)
    tag = HMAC-SHA256(pin, "agent-bus/listener-proof/v1" || 00 || LP(kid) || LP(client_nonce)
          || LP(server_nonce) || LP(instance_id) || LP(bus_epoch) || LP(bound))

``LP(x)`` is the two-byte big-endian length of ``x``, then ``x``. Nonces and identifiers enter
the MAC as decoded bytes, the key identifier and the bound authority as ASCII. Every parser
accepts exactly the displayed members and raises ``ProofError`` for anything else.
"""

from __future__ import annotations

import base64
import contextlib
import hmac
import json
import os
import re
import secrets
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

__all__ = [
    "ProofError",
    "ProofRequest",
    "ProofResponse",
    "ProofDrops",
    "derive_pin",
    "derive_tag",
    "response_is_valid",
    "parse_request",
    "encode_request",
    "parse_response",
    "encode_response",
    "encode_pin_document",
    "parse_pin_document",
]

PIN_LABEL = b"agent-bus/listener-pin/v1"
PROOF_LABEL = b"agent-bus/listener-proof/v1"
MAX_GENERATION = 2**31 - 1
MAX_REQUEST_BYTES, MAX_RESPONSE_BYTES = 512, 1024
COUNTER_MAX = 2**64 - 1
DROP_KINDS = ("malformed", "rate", "admission", "deadline", "internal")

_KEY_ID = re.compile(r"[!-~]{1,64}")
_HEX64 = re.compile(r"[0-9a-f]{64}")
_HEX32 = re.compile(r"[0-9a-f]{32}")
_B64U32 = re.compile(r"[A-Za-z0-9_-]{43}")
_BOUND = re.compile(r"(?:127\.0\.0\.1|\[::1\]):([1-9][0-9]{0,4})")
_REQUEST = frozenset({"v", "key_id", "bik_gen", "client_nonce"})
_RESPONSE = frozenset({"v", "server_nonce", "instance_id", "bus_epoch", "bound", "tag"})
_PIN = frozenset({"v", "bik_gen", "pin"})


class ProofError(ValueError):
    """A value is not in the canonical listener-proof form."""


@dataclass(frozen=True)
class ProofRequest:
    key_id: str
    bik_gen: int
    client_nonce: bytes


@dataclass(frozen=True)
class ProofResponse:
    server_nonce: bytes
    instance_id: bytes
    bus_epoch: bytes
    bound: str
    tag: bytes = b""  # empty until derived


def _require(condition: Any, message: str) -> None:
    if not condition:
        raise ProofError(message)


def _sized(value: Any, size: int, name: str) -> bytes:
    _require(type(value) is bytes and len(value) == size, f"{name} is not {size} bytes")
    return value


def _text(value: Any, pattern: re.Pattern[str], name: str) -> str:
    _require(type(value) is str and pattern.fullmatch(value), f"{name} grammar")
    return value


def lp(value: bytes) -> bytes:
    """Unsigned two-byte big-endian octet length, then the octets."""
    _require(type(value) is bytes and len(value) <= 0xFFFF, "length prefix")
    return len(value).to_bytes(2, "big") + value


def b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def b64u_decode32(text: Any) -> bytes:
    """Strict unpadded base64url of 32 bytes; the value must re-encode to itself."""
    raw = base64.urlsafe_b64decode(_text(text, _B64U32, "base64url") + "=")
    _require(len(raw) == 32 and b64u_encode(raw) == text, "base64url is not canonical")
    return raw


def valid_generation(value: Any) -> bool:
    """A JSON integer in ``0..2**31-1``. ``bool`` is an ``int`` subclass and is refused."""
    return type(value) is int and 0 <= value <= MAX_GENERATION


def valid_bound(value: Any) -> bool:
    match = _BOUND.fullmatch(value) if type(value) is str else None
    return match is not None and int(match[1]) <= 65535


def derive_pin(bik: bytes, key_id: str) -> bytes:
    key = _text(key_id, _KEY_ID, "key_id").encode("ascii")
    return hmac.digest(_sized(bik, 32, "BIK"), PIN_LABEL + b"\x00" + key, "sha256")


def derive_tag(pin: bytes, request: ProofRequest, response: ProofResponse) -> bytes:
    """The tag over ``request`` and every member of ``response`` except its own tag."""
    _require(valid_bound(response.bound), "bound grammar")
    fields = (
        _text(request.key_id, _KEY_ID, "key_id").encode("ascii"),
        _sized(request.client_nonce, 32, "client_nonce"),
        _sized(response.server_nonce, 32, "server_nonce"),
        _sized(response.instance_id, 16, "instance_id"),
        _sized(response.bus_epoch, 16, "bus_epoch"),
        response.bound.encode("ascii"),
    )
    message = PROOF_LABEL + b"\x00" + b"".join(map(lp, fields))
    return hmac.digest(_sized(pin, 32, "pin"), message, "sha256")


def response_is_valid(
    response: ProofResponse, *, pin: bytes, request: ProofRequest, bound: str
) -> bool:
    """Client side: the tag verifies in constant time and the bound is the expected literal."""
    expected = derive_tag(pin, request, response)
    return hmac.compare_digest(expected, response.tag) and response.bound == bound


def _unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    members = dict(pairs)
    _require(len(members) == len(pairs), "duplicate member")
    return members


def _no_constant(name: str) -> Any:
    raise ProofError(f"{name} is not a JSON number")


def parse_object(raw: Any, fields: frozenset[str], limit: int) -> dict[str, Any]:
    """One strict UTF-8 JSON object with exactly ``fields``: no duplicates, trailing data, NaN."""
    _require(type(raw) is bytes and len(raw) <= limit, "size")
    try:
        text = raw.decode("utf-8")
        doc = json.loads(text, object_pairs_hook=_unique, parse_constant=_no_constant)
    except (ValueError, RecursionError) as exc:
        raise ProofError("not strict JSON") from exc
    _require(type(doc) is dict and set(doc) == fields, "field set")
    _require(type(doc["v"]) is int and doc["v"] == 1, "version")
    return doc


def _dump(**members: Any) -> bytes:
    return json.dumps({"v": 1, **members}, separators=(",", ":")).encode("ascii")


def parse_request(raw: Any) -> ProofRequest:
    """The generation is range-checked here, before any lookup or key derivation."""
    doc = parse_object(raw, _REQUEST, MAX_REQUEST_BYTES)
    _require(valid_generation(doc["bik_gen"]), "bik_gen")
    nonce = bytes.fromhex(_text(doc["client_nonce"], _HEX64, "client_nonce"))
    return ProofRequest(_text(doc["key_id"], _KEY_ID, "key_id"), doc["bik_gen"], nonce)


def encode_request(request: ProofRequest) -> bytes:
    _require(valid_generation(request.bik_gen), "bik_gen")
    return _dump(
        key_id=_text(request.key_id, _KEY_ID, "key_id"),
        bik_gen=request.bik_gen,
        client_nonce=_sized(request.client_nonce, 32, "client_nonce").hex(),
    )


def parse_response(raw: Any) -> ProofResponse:
    doc = parse_object(raw, _RESPONSE, MAX_RESPONSE_BYTES)
    _require(valid_bound(doc["bound"]), "bound grammar")
    return ProofResponse(
        bytes.fromhex(_text(doc["server_nonce"], _HEX64, "server_nonce")),
        bytes.fromhex(_text(doc["instance_id"], _HEX32, "instance_id")),
        bytes.fromhex(_text(doc["bus_epoch"], _HEX32, "bus_epoch")),
        doc["bound"],
        b64u_decode32(doc["tag"]),
    )


def encode_response(response: ProofResponse) -> bytes:
    _require(valid_bound(response.bound), "bound grammar")
    return _dump(
        server_nonce=_sized(response.server_nonce, 32, "server_nonce").hex(),
        instance_id=_sized(response.instance_id, 16, "instance_id").hex(),
        bus_epoch=_sized(response.bus_epoch, 16, "bus_epoch").hex(),
        bound=response.bound,
        tag=b64u_encode(_sized(response.tag, 32, "tag")),
    )


def encode_pin_document(bik_gen: int, pin: bytes) -> bytes:
    """The protected pin file: ``{"v":1,"bik_gen":<g>,"pin":"<b64u32>"}``."""
    _require(valid_generation(bik_gen), "bik_gen")
    return _dump(bik_gen=bik_gen, pin=b64u_encode(_sized(pin, 32, "pin")))


def parse_pin_document(raw: Any) -> tuple[int, bytes]:
    doc = parse_object(raw, _PIN, MAX_REQUEST_BYTES)
    _require(valid_generation(doc["bik_gen"]), "bik_gen")
    return doc["bik_gen"], b64u_decode32(doc["pin"])


class ProofDrops:
    """Five process-wide unsigned 64-bit drop counters with no per-key labels.

    A counter stops at ``COUNTER_MAX``; the first increment that is lost sets ``saturated``.
    A snapshot that could not be written sets ``report_loss``. Both flags are sticky, and
    every snapshot is bound to this process's instance and listener generation.

    The snapshot is the one ``health/proof.json`` document the doctor reads::

        {"v":1,"generation":<int>,"instance_id":"<hex32>","ts":<float>,
         "totals":{"malformed":n,"rate":n,"admission":n,"deadline":n,"internal":n},
         "saturated":<bool>,"report_loss":<bool>,"active_connections":<int>}

    ``active_connections`` is an integer or a zero-argument callable returning one. It is
    ``null`` when no source was given or the source failed, which the doctor reports as
    unknown and never as healthy. ``generation`` is a positive integer; zero reads as stale."""

    def __init__(
        self,
        instance_id: bytes,
        *,
        generation: int = 1,
        counts: Any = None,
        clock: Any = time.time,
        active_connections: Any = None,
    ):
        self.instance_id = _sized(instance_id, 16, "instance_id")
        _require(type(generation) is int and 1 <= generation <= COUNTER_MAX, "generation")
        self.generation = generation
        self._counts = dict.fromkeys(DROP_KINDS, 0)
        for kind, value in (counts or {}).items():
            _require(kind in self._counts and type(value) is int, "initial counts")
            _require(0 <= value <= COUNTER_MAX, "initial counts")
            self._counts[kind] = value
        self.saturated = self.report_loss = False
        self._active = active_connections
        self._clock, self._lock = clock, threading.Lock()

    def record(self, kind: str) -> None:
        """Count one drop. A name that is not one of the five kinds counts as ``internal``."""
        with self._lock:
            kind = kind if kind in self._counts else "internal"
            self.saturated = self.saturated or self._counts[kind] >= COUNTER_MAX
            self._counts[kind] = min(COUNTER_MAX, self._counts[kind] + 1)

    __call__ = record  # the storage sink spells the same operation as a call

    @staticmethod
    def _connections(source: Any) -> int | None:
        """A non-negative integer from ``source`` (a value or a callable), else ``None``."""
        try:
            value = source() if callable(source) else source
        except Exception:
            return None
        return value if type(value) is int and value >= 0 else None

    def snapshot(self, active_connections: Any = None) -> dict[str, Any]:
        source = self._active if active_connections is None else active_connections
        active = self._connections(source)
        with self._lock:
            return {
                "v": 1,
                "generation": self.generation,
                "instance_id": self.instance_id.hex(),
                "ts": float(self._clock()),
                "totals": dict(self._counts),
                "saturated": self.saturated,
                "report_loss": self.report_loss,
                "active_connections": active,
            }

    def publish(self, health_dir: Path, *, active_connections: Any = None) -> bool:
        """Atomically replace ``<health_dir>/proof.json`` in an existing, owner-protected
        directory. A failure is latched in ``report_loss`` and returned as ``False``."""
        target = Path(health_dir) / "proof.json"
        scratch = target.with_name(f"proof.json.{secrets.token_hex(8)}.tmp")
        try:
            fd = os.open(scratch, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as stream:
                document = self.snapshot(active_connections)
                stream.write(json.dumps(document, sort_keys=True).encode("ascii") + b"\n")
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(scratch, target)
            return True
        except OSError:
            with self._lock:
                self.report_loss = True
            with contextlib.suppress(OSError):
                os.unlink(scratch)
            return False
