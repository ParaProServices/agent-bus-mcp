# SPDX-License-Identifier: Apache-2.0
"""One proof, identity and grant set per original managed socket."""

import itertools
import os
import re
import secrets
import select
import socket
import threading
import time
from dataclasses import dataclass
from pathlib import Path

from . import _paths as paths
from . import _private_io as io
from . import _proof, auth_client
from . import _wire as wire
from ._errors import Exit, ManagedError, check
from ._wire import Deadline

__all__ = ["ManagedClient", "Deadline", "PROXY_TOOLS"]
PROXY_TOOLS = frozenset(
    ("send_message", "read_inbox", "get_message", "ack_message", "complete_message")
)
_SERIAL = itertools.count(1)
_INCOHERENT = "credential_generation_incoherent"
_LOST = "upstream_connection_lost"


class _Failure(ManagedError):
    def __init__(self, code, detail=None):
        super().__init__(
            code,
            Exit.OPERATION
            if code in (_LOST, "request_timeout", "upstream_rate_limited", "upstream_unavailable")
            else Exit.REFUSED,
        )
        self.evidence = code
        self.detail = detail
        self.outcome = "unknown" if self.evidence == _LOST else None


class _StatusReader:
    """Classify explicit refusals before the shared wire reader requires a 200."""

    def __init__(self, sock):
        self.sock = sock
        self.prefix = b""

    def __getattr__(self, name):
        return getattr(self.sock, name)

    def settimeout(self, seconds):
        self.sock.settimeout(seconds)

    def recv(self, n):
        data = self.sock.recv(n)
        if len(self.prefix) < 13:
            self.prefix += data[: 13 - len(self.prefix)]
            if re.fullmatch(rb"HTTP/1\.1 (401|403|429|503) ", self.prefix):
                code = {
                    401: "unauthorized",
                    403: "forbidden",
                    429: "upstream_rate_limited",
                    503: "upstream_unavailable",
                }[int(self.prefix[9:12])]
                raise _Failure(code)
        return data


@dataclass(frozen=True, repr=False)
class _Credentials:
    seat: str
    role: str
    token: str
    kid: str
    pin: bytes
    generation: int
    bound: str
    epoch: str
    stamp: tuple


def _file(path):
    # Include identity to detect replacement even if the bytes return to A.
    def identity():
        st = io.identity(path)
        return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns

    try:
        before = identity()
        raw = io.load(path)
        after = identity()
        if path.name == "profile.json" and before == after:
            before = after = None
        return raw, (before, after, io.sha(raw))
    except TimeoutError:
        raise
    except (OSError, ValueError, auth_client.BusAuthConfigError) as exc:
        return None, (None, None, type(exc).__name__)


def _parse(root, seat, role, values, stamp):
    profile, token, sidecar, pin = values
    p = io.decode(profile)
    check(io.canonical(p) == profile)
    paths.validate(p, root, p["bus_epoch"])
    wire.authority(p["bus"])
    check(os.environ.get("AGENT_BUS_SEAT") == seat)
    (row,) = [r for r in p["seats"] if r["seat"] == seat and r["role"] == role]
    token = token.decode("ascii").removesuffix("\n").removesuffix("\r")
    match = auth_client.TOKEN_RE.fullmatch(token)
    kid = row["key_id"]
    check(match and match[1] == kid)
    check(io.decode(sidecar) == dict(seat=seat, role=role, kid=kid))
    generation, secret = _proof.parse_pin_document(pin)
    check(
        generation == row["bik_gen"]
        and pin == io.canonical(io.decode(_proof.encode_pin_document(generation, secret)))
    )
    check(generation in p["listener"].values())
    return _Credentials(seat, role, token, kid, secret, generation, p["bus"], p["bus_epoch"], stamp)


def snapshot(root, seat, role, deadline):
    try:
        files = (root / "profile.json", *paths.role_paths(root, seat, role))
        while True:
            deadline.remaining()
            first = tuple(_file(path) for path in files)
            raw, stamp = zip(*first, strict=True)
            second = tuple(_file(path) for path in files)
            if first == second and all(a == b for a, b, _ in stamp):
                deadline.remaining()
                check(None not in raw)
                return _parse(root, seat, role, raw, stamp)
            if not deadline.settle_waits or deadline.remaining() <= 0.1:
                break
            deadline.settle_waits -= 1
            time.sleep(0.1)
    except TimeoutError:
        raise _Failure("request_timeout") from None
    except (
        OSError,
        ValueError,
        KeyError,
        TypeError,
        RecursionError,
        auth_client.BusAuthConfigError,
    ):
        pass
    raise _Failure(_INCOHERENT)


class _Connection:
    auto_open = 0

    def __init__(self, bound):
        family, self.address = wire.authority(bound)
        self.sock = self.original = socket.socket(family, socket.SOCK_STREAM)
        self.handle = self.original.fileno()
        self.serial = next(_SERIAL)
        self.started = False

    def connect(self):
        check(not self.started and not self.auto_open, "reconnect_refused")
        self.started = True
        self.original.connect(self.address)

    def identity(self):
        check(
            self.sock is self.original and self.sock.fileno() == self.handle >= 0, "socket_changed"
        )
        return self, self.original, self.handle, self.serial


def _peer_closed(sock):
    try:
        readable, _, failed = select.select([sock], [], [sock], 0)
        if failed:
            return True
        if not readable:
            return False
        prior = sock.gettimeout()
        try:
            sock.setblocking(False)
            data = sock.recv(1, socket.MSG_PEEK)
        finally:
            sock.settimeout(prior)
        check(not data, "unexpected_data")
        return True
    except BlockingIOError:
        return False
    except OSError:
        return True


def _prove(connection, creds, deadline):
    limit = Deadline(2, end=deadline.end)
    sock = connection.original
    detail = None
    try:
        identity = connection.identity()
        sock.settimeout(limit.remaining())
        connection.connect()
        nonce = secrets.token_bytes(32)
        req = _proof.ProofRequest(creds.kid, creds.generation, nonce)
        body = _proof.encode_request(req)
        sock.settimeout(limit.remaining())
        sock.sendall(wire.request_bytes(creds.bound, body))
        reply = _proof.parse_response(wire.encode(wire.read_response(sock, limit, proof=True)))
        check(_proof.response_is_valid(reply, pin=creds.pin, request=req, bound=creds.bound))
        check(reply.bus_epoch.hex() == creds.epoch)
        instance = reply.instance_id.hex()
        check(identity == connection.identity() and not _peer_closed(sock))
        limit.remaining()
        return identity, creds.kid, creds.generation, instance, creds.epoch
    except (ConnectionResetError, EOFError):
        detail = "overload_or_closed"
    except ManagedError as exc:
        if exc.code == "overload_or_closed":
            detail = exc.code
    except (OSError, ValueError, TypeError, KeyError, RecursionError):
        pass
    raise _Failure("listener_unverified", detail)


def _whoami(response, creds):
    try:
        result = response["result"]
        check(result.get("isError", False) is False)
        info = result.get("structuredContent")
        if "content" in result:
            (item,) = result["content"]
            check(item["type"] == "text")
            text = io.decode(item["text"].encode())
            if "structuredContent" in result:
                check(io.canonical(text) == io.canonical(info))
            info = text
        check(type(info) is dict and info["ok"] is True and info["auth_mode"] == "enforce")
        check(info["seat"] == creds.seat and info["key_id"] == creds.kid)
        expected = "service" if creds.role == "service" else "bus"
        check(info["scope"] == expected and info["principal"] == expected + ":" + creds.seat)
        check(info["role"] in auth_client.expected_server_roles_for(creds.role))
        return info
    except (TypeError, KeyError, AttributeError, ValueError, RecursionError):
        pass
    raise _Failure("whoami_mismatch")


def _listing(response):
    try:
        result = response["result"]
        check(
            result.get("isError", False) is False
            and "nextCursor" not in result
            and isinstance(result["tools"], list)
        )
        grants = set()
        for item in result["tools"]:
            name = item["name"]
            check(re.fullmatch("[A-Za-z0-9_.-]{1,128}", name) and name not in grants)
            check(
                isinstance(item["inputSchema"], dict)
                and item["inputSchema"].get("type") == "object"
            )
            grants.add(name)
        check("whoami" in grants)
        return frozenset(grants)
    except (TypeError, KeyError, ValueError, AttributeError):
        pass
    raise _Failure("grant_insufficient")


class ManagedClient:
    """Call request(None) for readiness. A business request returns its JSON-RPC envelope."""

    def __init__(self, state_root, seat, role="seat", *, required=()):
        self.root = Path(state_root)
        self.seat = seat
        self.role = "seat" if role in ("interactive", "cli") else role
        self.required = frozenset(required)
        self.lock = threading.RLock()
        self.connection = None
        self.last_proof_instance = None
        self.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        with self.lock:
            connection, self.connection = self.connection, None
            self.proof = self.credentials = self.identity = None
            self.grants = frozenset()
            self.state = "unproven"
            if connection:
                connection.original.close()

    def _snapshot(self, deadline):
        return snapshot(self.root, self.seat, self.role, deadline)

    def _bound(self):
        conn = self.connection
        check(
            self.state in ("proven", "ready") and conn.identity() == self.proof[0], "socket_changed"
        )
        creds = self.credentials
        check((creds.kid, creds.generation, creds.epoch) == (*self.proof[1:3], self.proof[4]))
        return conn.original

    def _send(self, body, request_id, deadline, *, readiness=False, version=None):
        check(self.state == ("proven" if readiness else "ready"))
        creds = self.credentials
        if self._snapshot(deadline) != creds:
            raise _Failure(_INCOHERENT)
        sock = self._bound()
        if readiness and _peer_closed(sock):
            raise _Failure("listener_unverified")
        data = wire.request_bytes(creds.bound, body, token=creds.token, version=version)
        sock.settimeout(deadline.remaining())
        check(self._bound() is sock)
        try:
            sock.sendall(data)
            reply = wire.read_response(_StatusReader(sock), deadline, request_id=request_id)
            check(self._bound() is sock)
            return reply
        except _Failure:
            raise
        except TimeoutError:
            failure = _Failure("request_timeout")
            if not readiness:
                failure.outcome = "unknown"
            raise failure from None
        except ManagedError as exc:
            if exc.code == "response_too_large":
                raise _Failure(exc.code) from None
        except (OSError, EOFError, ValueError, TypeError, KeyError, RecursionError):
            pass
        raise _Failure(_LOST)

    def _open(self, creds, deadline):
        anchor = io.read(self.root / "health/audit-anchor.json")
        check(
            isinstance(anchor, dict)
            and type(anchor.get("v")) is int
            and anchor["v"] == 1
            and anchor.get("bus_epoch") == creds.epoch,
            _INCOHERENT,
        )
        check(not (self.root / "journal/maintenance.json").exists(), _INCOHERENT)
        self.credentials = creds
        try:
            self.connection = _Connection(creds.bound)
        except OSError:
            raise _Failure("listener_unverified") from None
        self.last_proof_instance = None
        self.proof = _prove(self.connection, creds, deadline)
        self.last_proof_instance = self.proof[3]
        self.state = "proven"
        who_id, list_id = secrets.token_hex(16), secrets.token_hex(16)
        who = wire.encode(
            dict(
                jsonrpc="2.0",
                id=who_id,
                method="tools/call",
                params=dict(name="whoami", arguments={}),
            )
        )
        self.identity = _whoami(self._send(who, who_id, deadline, readiness=True), creds)
        listing = wire.encode(dict(jsonrpc="2.0", id=list_id, method="tools/list", params={}))
        self.grants = _listing(self._send(listing, list_id, deadline, readiness=True))

    def _dispatch(self, frame, required, deadline, version):
        try:
            body = wire.encode(frame)
        except ManagedError:
            raise
        except (TypeError, ValueError, RecursionError):
            raise _Failure("invalid_request") from None
        if frame is not None:
            # Validate exactly the bytes that will be dispatched, including the grant check.
            frame = io.decode(body)
            check(isinstance(frame, dict) and frame.get("jsonrpc") == "2.0", "invalid_request")
            check(isinstance(frame.get("params", {}), dict), "invalid_request")
            method = frame.get("method")
            check(
                method
                in ("initialize", "notifications/initialized", "tools/list", "tools/call", "ping"),
                "invalid_request",
            )
            if method == "notifications/initialized":
                check("id" not in frame, "invalid_request")
            else:
                check(type(frame.get("id")) in (int, str), "invalid_request")
            if method == "tools/call":
                params = frame.get("params")
                check(
                    isinstance(params, dict)
                    and isinstance(params.get("name"), str)
                    and isinstance(params.get("arguments", {}), dict),
                    "invalid_request",
                )
                required = required | {params["name"]}
        creds = self._snapshot(deadline)
        if self.connection:
            sock = self._bound()
            if self.credentials != creds or _peer_closed(sock):
                self.close()
        if not self.connection:
            self._open(creds, deadline)
        if not required <= self.grants:
            raise _Failure("grant_insufficient")
        self.state = "ready"
        if frame is None:
            return dict(self.identity)
        return self._send(body, frame.get("id"), deadline, version=version)

    def request(self, frame=None, *, required=(), deadline=None, version=None):
        deadline = Deadline(end=deadline.end if deadline else None)
        try:
            if not self.lock.acquire(timeout=deadline.remaining()):
                raise TimeoutError
        except TimeoutError:
            raise _Failure("request_timeout") from None
        try:
            return self._dispatch(frame, self.required.union(required), deadline, version)
        except TimeoutError:
            self.close()
            raise _Failure("request_timeout") from None
        except ManagedError as exc:
            if exc.code != "invalid_request":
                self.close()
            raise
        except (ValueError, KeyError, TypeError, OSError, auth_client.BusAuthConfigError):
            self.close()
        except BaseException:
            self.close()
            raise
        finally:
            self.lock.release()
        raise _Failure(_INCOHERENT)
