# SPDX-License-Identifier: Apache-2.0
"""One proof, identity and grant set per original managed socket."""

import errno
import hmac
import itertools
import os
import re
import secrets
import select
import socket
import threading
import time
from contextlib import suppress
from dataclasses import dataclass, replace
from pathlib import Path

from . import _paths as paths
from . import _private_io as io
from . import _proof, auth_client
from . import _wire as wire
from ._errors import Exit, ManagedError, check, require_present
from ._wire import Deadline, PerfDeadline

__all__ = ["ManagedClient", "Deadline", "PROXY_TOOLS"]
PROXY_TOOLS = frozenset(
    ("send_message", "read_inbox", "get_message", "ack_message", "complete_message")
)
_SERIAL = itertools.count(1)
_INCOHERENT = "credential_generation_incoherent"
_LOST = "upstream_connection_lost"


class OwnerLossAborted(ManagedError):
    def __init__(self):
        super().__init__("owner_lost", Exit.OWNER_LOST)


class _AbortController:
    def __init__(self):
        self._abort_lock = threading.Lock()
        self._aborted = False
        self._active_socket = None

    def is_set(self):
        with self._abort_lock:
            return self._aborted

    def attach(self, sock):
        with self._abort_lock:
            if not self._aborted:
                self._active_socket = sock
                return
        sock.close()
        raise OwnerLossAborted()

    def detach(self, sock):
        with self._abort_lock:
            if self._active_socket is sock:
                self._active_socket = None

    def trigger(self):
        with self._abort_lock:
            self._aborted = True
            sock, self._active_socket = self._active_socket, None
        if sock is not None:
            with suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)
            with suppress(OSError):
                sock.close()


def check_abort(abort):
    if abort is not None and abort.is_set():
        raise OwnerLossAborted()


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
        self.refusal_received = False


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
    machine: str | None = None
    registry: bytes | None = None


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


def registry_snapshot(root, creds, deadline):
    def selected():
        for attempt in range(5):
            deadline.remaining()
            try:
                with io.stream_shared_ro(root / "auth/auth_keys.json") as stream:
                    raw = stream.read(4 * 1024**2 + 1)
                break
            except ManagedError as exc:
                if exc.code != "unstable handle" or attempt == 4:
                    raise
        check(len(raw) <= 4 * 1024**2)
        document = io.decode(raw)
        check(type(document["version"]) is int and document["version"] == 1)
        (record,) = [row for row in document["keys"] if row.get("key_id") == creds.kid]
        return record

    try:
        record = selected()
        projection = io.canonical(record)
        check(projection == io.canonical(selected()))
        scope = "service" if creds.role == "service" else "bus"
        check(
            record["seat"] == creds.seat
            and record["scope"] == scope
            and record["principal_id"] == scope + ":" + creds.seat
            and record["client_class"] in auth_client.expected_server_roles_for(creds.role)
            and hmac.compare_digest(
                record["secret_sha256"], io.sha(creds.token.split(".")[1].encode())
            )
        )
        check(record.get("machine") == "fleet-primary", "machine_binding_invalid")
        now = time.time()
        check(
            all(
                record.get(key) is None
                or type(record[key]) in (int, float)
                and now < record[key] < float("inf")
                for key in ("revoked_at", "expires_at")
            )
        )
        return replace(creds, machine=record["machine"], registry=projection)
    except (TimeoutError, ManagedError):
        raise
    except (
        OSError,
        ValueError,
        TypeError,
        KeyError,
        AttributeError,
        OverflowError,
        RecursionError,
    ):
        raise _Failure(_INCOHERENT) from None


class _Connection:
    auto_open = 0

    def __init__(self, bound):
        family, self.address = wire.authority(bound)
        self.sock = self.original = socket.socket(family, socket.SOCK_STREAM)
        self.handle = self.original.fileno()
        self.serial = next(_SERIAL)
        self.started = False
        self.connect_abort = None

    def connect(self):
        check(not self.started and not self.auto_open, "reconnect_refused")
        self.started = True
        if self.connect_abort is None:
            self.original.connect(self.address)
            return
        abort, limit = self.connect_abort
        sock = self.original
        sock.setblocking(False)
        try:
            sock.connect(self.address)
        except BlockingIOError:
            while True:
                check_abort(abort)
                _, writable, failed = select.select(
                    [], [sock], [sock], min(0.05, limit.remaining())
                )
                if writable or failed:
                    error = sock.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)
                    if error in (errno.ECONNREFUSED, getattr(errno, "WSAECONNREFUSED", 10061)):
                        raise ConnectionRefusedError(error, "connect refused") from None
                    if error:
                        raise OSError(error, "connect failed") from None
                    break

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


def _prove(connection, creds, deadline, *, abort=None):
    managed = isinstance(deadline, PerfDeadline) or abort is not None
    if isinstance(deadline, PerfDeadline):
        limit = deadline.sub(2)
    elif abort is not None:
        limit = PerfDeadline(time.perf_counter() + min(2, deadline.end - time.monotonic()))
    else:
        limit = Deadline(2, end=deadline.end)
    sock = connection.original
    detail = None
    connecting = False
    proved = False
    try:
        identity = connection.identity()
        sock.settimeout(limit.remaining())
        if abort is not None:
            abort.attach(sock)
            if isinstance(connection, _Connection):
                connection.connect_abort = abort, limit
        connecting = True
        connection.connect()
        connecting = False
        check_abort(abort)
        nonce = secrets.token_bytes(32)
        req = _proof.ProofRequest(creds.kid, creds.generation, nonce)
        body = _proof.encode_request(req)
        sock.settimeout(limit.remaining())
        check_abort(abort)
        sock.sendall(wire.request_bytes(creds.bound, body))
        reply = _proof.parse_response(
            wire.encode(wire.read_response(sock, limit, proof=True, abort=abort))
        )
        check(_proof.response_is_valid(reply, pin=creds.pin, request=req, bound=creds.bound))
        check(reply.bus_epoch.hex() == creds.epoch)
        instance = reply.instance_id.hex()
        check(identity == connection.identity() and not _peer_closed(sock))
        limit.remaining()
        check_abort(abort)
        proved = True
        return identity, creds.kid, creds.generation, instance, creds.epoch
    except (ConnectionResetError, EOFError):
        check_abort(abort)
        if not managed:
            detail = "overload_or_closed"
    except ManagedError as exc:
        check_abort(abort)
        if exc.code in ("overload_or_closed", "proof_unavailable"):
            detail = exc.code
    except (OSError, ValueError, TypeError, KeyError, RecursionError) as exc:
        check_abort(abort)
        if managed and connecting and isinstance(exc, (ConnectionRefusedError, TimeoutError)):
            detail = "connect_unreachable"
    finally:
        if abort is not None and not proved:
            abort.detach(sock)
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

    def __init__(
        self,
        state_root,
        seat,
        role="seat",
        *,
        required=(),
        verify_registry_snapshot=False,
        abort_controller=None,
    ):
        self.root = Path(state_root)
        self.seat = seat
        self.role = "seat" if role in ("interactive", "cli") else role
        self.required = frozenset(required)
        self.lock = threading.RLock()
        self.connection: _Connection | None = None
        self.credentials: _Credentials | None
        self.grants: frozenset[str]
        self.last_proof_instance = None
        self.verify_registry_snapshot = verify_registry_snapshot
        self.abort = abort_controller
        self._admitted_credentials = None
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
                if self.abort is not None:
                    self.abort.detach(connection.original)
                connection.original.close()

    def _snapshot(self, deadline):
        creds = snapshot(self.root, self.seat, self.role, deadline)
        if self.verify_registry_snapshot:
            creds = registry_snapshot(self.root, creds, deadline)
            prior = self._admitted_credentials
            if prior is not None and (
                (prior.epoch, prior.machine) != (creds.epoch, creds.machine)
                or prior.kid == creds.kid
                and prior.registry != creds.registry
            ):
                raise _Failure(_INCOHERENT)
        return creds

    def _bound(self):
        conn = require_present(self.connection, "socket_changed")
        proof = require_present(self.proof, "socket_changed")
        check(self.state in ("proven", "ready") and conn.identity() == proof[0], "socket_changed")
        creds = require_present(self.credentials, _INCOHERENT)
        check((creds.kid, creds.generation, creds.epoch) == (*proof[1:3], proof[4]))
        return conn.original

    def _send(self, body, request_id, deadline, *, readiness=False, version=None):
        check_abort(self.abort)
        check(self.state == ("proven" if readiness else "ready"))
        creds = require_present(self.credentials, _INCOHERENT)
        if self._snapshot(deadline) != creds:
            raise _Failure(_INCOHERENT)
        sock = self._bound()
        if readiness and _peer_closed(sock):
            raise _Failure("listener_unverified")
        data = wire.request_bytes(creds.bound, body, token=creds.token, version=version)
        sock.settimeout(deadline.remaining())
        check(self._bound() is sock)
        try:
            check_abort(self.abort)
            sock.sendall(data)
            reply = wire.read_response(
                _StatusReader(sock), deadline, request_id=request_id, abort=self.abort
            )
            check_abort(self.abort)
            check(self._bound() is sock)
        except _Failure as exc:
            check_abort(self.abort)
            if exc.code in ("unauthorized", "forbidden"):
                exc.refusal_received = True
            raise
        except TimeoutError:
            check_abort(self.abort)
            failure = _Failure("request_timeout")
            if not readiness:
                failure.outcome = "unknown"
            raise failure from None
        except ManagedError as exc:
            check_abort(self.abort)
            if exc.code == "response_too_large":
                raise _Failure(exc.code) from None
        except (OSError, EOFError, ValueError, TypeError, KeyError, RecursionError):
            check_abort(self.abort)
        else:
            if self.verify_registry_snapshot or self.abort is not None:
                self._check_reply_refusal(reply)
            return reply
        raise _Failure(_LOST)

    def _check_reply_refusal(self, reply):
        try:
            tool = wire.unwrap_tool_response(reply)
        except ManagedError:
            check_abort(self.abort)
            return
        check_abort(self.abort)
        if tool.get("ok") is False and tool.get("error") in ("forbidden_tool", "agent_mismatch"):
            failure = _Failure(tool["error"])
            failure.refusal_received = True
            raise failure

    def _open(self, creds, deadline, proof_cap):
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
        proof_deadline = deadline.sub(proof_cap) if proof_cap is not None else deadline
        if self.abort is None:
            self.proof = _prove(self.connection, creds, proof_deadline)
        else:
            self.proof = _prove(self.connection, creds, proof_deadline, abort=self.abort)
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
        try:
            self.identity = _whoami(self._send(who, who_id, deadline, readiness=True), creds)
        except ManagedError as exc:
            if self.verify_registry_snapshot and exc.code == "socket_changed":
                raise _Failure("listener_unverified") from None
            raise
        listing = wire.encode(dict(jsonrpc="2.0", id=list_id, method="tools/list", params={}))
        self.grants = _listing(self._send(listing, list_id, deadline, readiness=True))
        self._admitted_credentials = creds

    def _dispatch(self, frame, required, deadline, version, proof_cap):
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
            self._open(creds, deadline, proof_cap)
        if not required <= self.grants:
            raise _Failure("grant_insufficient")
        self.state = "ready"
        if frame is None:
            return dict(require_present(self.identity, "whoami_mismatch"))
        return self._send(body, frame.get("id"), deadline, version=version)

    def request(
        self,
        frame=None,
        *,
        required=(),
        deadline=None,
        version=None,
        proof_cap=None,
    ):
        if isinstance(deadline, PerfDeadline):
            deadline = deadline.sub(45)
        elif self.verify_registry_snapshot or self.abort is not None:
            remaining = 45 if deadline is None else min(45, deadline.end - time.monotonic())
            deadline = PerfDeadline(time.perf_counter() + remaining)
        else:
            deadline = Deadline(end=deadline.end if deadline else None)
        try:
            check_abort(self.abort)
            if not self.lock.acquire(timeout=deadline.remaining()):
                raise TimeoutError
        except TimeoutError:
            check_abort(self.abort)
            raise _Failure("request_timeout") from None
        try:
            return self._dispatch(
                frame, self.required.union(required), deadline, version, proof_cap
            )
        except TimeoutError:
            self.close()
            check_abort(self.abort)
            raise _Failure("request_timeout") from None
        except ManagedError as exc:
            if exc.code != "invalid_request" or self.abort is not None:
                self.close()
            if not getattr(exc, "refusal_received", False):
                check_abort(self.abort)
            raise
        except (ValueError, KeyError, TypeError, OSError, auth_client.BusAuthConfigError):
            self.close()
            check_abort(self.abort)
        except BaseException:
            self.close()
            check_abort(self.abort)
            raise
        finally:
            self.lock.release()
        raise _Failure(_INCOHERENT)
