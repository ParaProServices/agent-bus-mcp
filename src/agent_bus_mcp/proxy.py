# SPDX-License-Identifier: Apache-2.0
"""Stateless MCP forwarding over proven sockets. Only the scheduler commits replies."""

import contextlib
import os
import queue
import socket
import sys
import threading
import time
from dataclasses import dataclass

from . import _managed_http as http
from . import _paths, _wire
from . import _stdio as stdio
from ._credentials import credential_shape
from ._errors import ManagedError
from ._errors import check as require

__all__ = ["check_ready", "run"]
MANDATORY = http.PROXY_TOOLS | {"whoami"}
SUPPORTED = ("2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25")
INIT = "initialize"
READY = "notifications/initialized"


def _error(i, message, code=-32000, data=None):
    error = dict(code=code, message=message)
    if data is not None or code == -32000:
        error["data"] = data or {"evidence": message}
    return dict(jsonrpc="2.0", id=i, error=error)


def _id(value):
    return type(value) in (str, int)


def _validate(frame):
    if isinstance(frame, ManagedError):
        return (
            _error(None, "Parse error", -32700)
            if frame.code == "parse_error"
            else _error(None, frame.code)
        )
    if (
        not isinstance(frame, dict)
        or frame.get("jsonrpc") != "2.0"
        or not isinstance(frame.get("method"), str)
    ):
        return _error(None, "Invalid Request", -32600)
    if "id" in frame and not _id(frame["id"]):
        return _error(None, "Invalid Request", -32600)
    if "result" in frame or "error" in frame:
        return _error(None, "Invalid Request", -32600)


def _arguments(frame):
    method = frame["method"]
    i = frame.get("id")
    params = frame.get("params", {})
    if method == INIT:
        requested = params.get("protocolVersion") if isinstance(params, dict) else None
        if requested not in SUPPORTED:
            return _error(
                i,
                "Unsupported protocol version",
                -32602,
                dict(supported=SUPPORTED, requested=requested),
            )
    if not isinstance(params, dict):
        return _error(i, "Invalid params", -32602)
    if method == "tools/call":
        args = params.get("arguments", {})
        if not isinstance(params.get("name"), str) or not isinstance(args, dict):
            return _error(i, "Invalid params", -32602)
        for field in ("subject", "body", "thread", "idempotency_key", "result"):
            value = args.get(field)
            if isinstance(value, str) and credential_shape(value):
                return _error(i, "credential_shape", -32602)
    if method not in (INIT, READY, "ping", "tools/call", "tools/list"):
        return _error(i, "Method not found", -32601)
    if method == READY and i is not None:
        return _error(i, "Invalid Request", -32600)
    try:
        _wire.encode(frame)
    except ManagedError:
        return _error(i, "request_too_large")


@dataclass(eq=False)
class _Job:
    frame: dict
    deadline: http.Deadline
    cancelled: bool = False
    thread: threading.Thread | None = None

    @property
    def key(self):
        return self.frame.get("id")

    @property
    def method(self):
        return self.frame["method"]

    def interrupt(self, client):
        self.cancelled = True
        conn = client.connection
        if conn:
            with contextlib.suppress(OSError):
                conn.original.shutdown(socket.SHUT_RDWR)


class _Client(http.ManagedClient):
    expected = None
    job = None

    def _snapshot(self, deadline):
        snap = super()._snapshot(deadline)
        require(not self.job or not self.job.cancelled, "cancelled")
        require(self.expected is None or self.expected == snap, "profile_changed")
        return snap


def _timeout(job):
    data = dict(error="request_timeout")
    if job.method == "tools/call":
        data["outcome"] = "unknown"
    return _error(job.key, "request_timeout", data=data)


def _execute(client, job, version, completed):
    client.job = job
    fatal = False
    try:
        result = client.request(job.frame, version=version, deadline=job.deadline)
    except ManagedError as exc:
        reason = exc.code
        fatal = reason in (
            "credential_generation_incoherent",
            "whoami_mismatch",
            "grant_insufficient",
        )
        data = dict(evidence=reason)
        if reason == "upstream_connection_lost":
            data["outcome"] = "unknown"
        result = (
            _timeout(job) if reason == "request_timeout" else _error(job.key, reason, data=data)
        )
    except Exception:
        result = _error(
            job.key,
            "upstream_connection_lost",
            data=dict(evidence="upstream_connection_lost", outcome="unknown"),
        )
    completed.put((job, result, fatal))


class _Pool:
    def __init__(self, client, writer):
        self.root, self.seat = client.root, client.seat
        self.idle = [client]
        self.writer = writer
        self.grants = client.grants
        self.snapshot = client.credentials
        self.version = None
        self.notify = False
        self.active = {}
        self.ids: dict[str | int, _Job] = {}
        self.pending: stdio.Admission[_Job] = stdio.Admission()
        self.done: queue.Queue[tuple[_Job, dict | None, bool]] = queue.Queue(maxsize=stdio.WORKERS)
        self.failed = False

    def _reply(self, job: _Job, result: dict | None) -> None:
        if job.key is not None:
            if self.ids.get(job.key) is job:
                del self.ids[job.key]
            if not job.cancelled:
                limit = job.deadline
                if time.monotonic() >= limit.end:
                    result = _timeout(job)
                    limit = http.Deadline(1)
                self.writer.send(stdio.encode(result), limit)

    def _cancel(self, key):
        job = self.ids.get(key) if _id(key) else None
        if job and self.pending.cancel(job):
            del self.ids[key]
        elif job:
            job.interrupt(self.active[job])

    def accept(self, frame, size, deadline):
        error = _validate(frame)
        if error:
            self.writer.send(stdio.encode(error), deadline)
            return
        key = frame.get("id")
        method = frame["method"]
        if key is None and method != READY:
            params = frame.get("params")
            if method == "notifications/cancelled" and isinstance(params, dict):
                self._cancel(params.get("requestId"))
            return
        if key in self.ids:
            self.writer.send(stdio.encode(_error(None, "Invalid Request", -32600)), deadline)
            return
        error = _arguments(frame)
        job = _Job(frame, deadline)
        if key is not None:
            self.ids[key] = job
        if error:
            self._reply(job, error)
        elif len(self.active) + len(self.pending.waiting) >= 32 or not self.pending.add(
            job, size, time.monotonic()
        ):
            self._reply(job, _error(key, "proxy_busy"))

    def _reload(self, job):
        self.close_idle()
        client = _Client(self.root, self.seat, required=MANDATORY)
        self.idle.append(client)
        client.request(deadline=job.deadline)
        self.snapshot = client.credentials
        if client.grants != self.grants:
            require(self.notify, "grant_change")
            self.grants = client.grants
            self.writer.send(
                stdio.encode(dict(jsonrpc="2.0", method="notifications/tools/list_changed")),
                job.deadline,
            )

    def _start(self, job):
        if (job.method == INIT) != (self.version is None):
            self._reply(job, _error(job.key, "Invalid Request", -32600))
            return
        if job.method == "tools/call" and job.frame["params"]["name"] not in self.grants:
            self._reply(job, _error(job.key, "grant_insufficient"))
            return
        client = self.idle.pop() if self.idle else _Client(self.root, self.seat, required=MANDATORY)
        self.active[job] = client
        client.expected = self.snapshot
        job.thread = threading.Thread(
            target=_execute, args=(client, job, self.version, self.done), daemon=True
        )
        job.thread.start()

    def dispatch(self):
        while self.pending.waiting:
            job, _, end = self.pending.waiting[0]
            now = time.monotonic()
            if now >= end or now >= job.deadline.end:
                self.pending.take(now)
                self._reply(job, _error(job.key, "queue_timeout"))
                continue
            if len(self.active) == stdio.WORKERS or any(
                j.method in (INIT, READY) for j in self.active
            ):
                break
            try:
                snap = http.snapshot(self.root, self.seat, "seat", job.deadline)
                if snap != self.snapshot:
                    if self.active:
                        break
                    self._reload(job)
            except (OSError, ValueError) as exc:
                if isinstance(exc, TimeoutError) or getattr(exc, "code", None) == "request_timeout":
                    self.pending.take(now)
                    self._reply(job, _timeout(job))
                    continue
                self.failed = True
                break
            job, expired = self.pending.take(time.monotonic())
            if expired:
                self._reply(job, _error(job.key, "queue_timeout"))
            else:
                self._start(job)

    def _finish(self, job, result, fatal):
        client = self.active.pop(job)
        job.thread.join()
        client.job = None
        self.idle.append(client)
        if job.cancelled:
            client.close()
        elif job.method == INIT and "error" not in result:
            info = result.get("result")
            requested = job.frame["params"]["protocolVersion"]
            if not isinstance(info, dict) or info.get("protocolVersion") != requested:
                result = _error(job.key, "protocol_version_mismatch")
                client.close()
            else:
                self.version = requested
                caps = info.get("capabilities")
                tools = caps.get("tools") if isinstance(caps, dict) else None
                self.notify = isinstance(tools, dict) and tools.get("listChanged") is True
        if fatal and not job.cancelled:
            self.failed = True
        try:
            self._reply(job, result)
        except ManagedError as error:
            if error.code != "response_too_large":
                raise
            client.close()
            self.writer.send(stdio.encode(_error(job.key, error.code)), job.deadline)

    def close_idle(self):
        while self.idle:
            self.idle.pop().close()

    def _expire(self):
        for job, client in self.active.items():
            if not job.cancelled and time.monotonic() >= job.deadline.end:
                job.interrupt(client)
                if job.key is not None:
                    self.ids.pop(job.key, None)
                    self.writer.send(stdio.encode(_timeout(job)), http.Deadline(1))

    def _abort(self):
        for job, client in self.active.items():
            if not job.cancelled:
                reason = "upstream_connection_lost"
                self._reply(
                    job, _error(job.key, reason, data=dict(evidence=reason, outcome="unknown"))
                )
            job.interrupt(client)
        while self.pending.waiting:
            job, _ = self.pending.take(time.monotonic())
            self._reply(job, _error(job.key, "proxy_unavailable"))
        for job, client in self.active.items():
            job.thread.join(max(0, job.deadline.end - time.monotonic()))
            if not job.thread.is_alive():
                client.close()

    def serve(self, reader):
        eof = False
        try:
            while not self.failed:
                while not self.done.empty():
                    self._finish(*self.done.get_nowait())
                if self.failed:
                    break
                self.dispatch()
                if self.failed:
                    break
                if eof and not self.active and not self.pending.waiting:
                    return int(reader.failed)
                self._expire()
                try:
                    if eof:
                        self._finish(*self.done.get(timeout=0.01))
                    else:
                        try:
                            row = reader.receive(0.01)
                        except (TimeoutError, OSError):
                            reader.failed = True
                            row = None
                        if row is None:
                            eof = True
                        else:
                            self.accept(*row)
                except queue.Empty:
                    pass
            return 1
        finally:
            try:
                self._abort()
            finally:
                self.close_idle()


def _connect(state_root, seat, identity):
    if identity is None:
        from ._identity import guard

        identity = guard
    require(identity() is not False, "identity_unverified")
    anchor = os.environ.get("AGENT_BUS_SEAT")
    if not anchor or seat not in (None, anchor):
        raise ManagedError("anchor_mismatch")
    _paths.seat_name(anchor)
    require(not credential_shape(anchor), "credential_shape")
    client = _Client(state_root, anchor, required=MANDATORY)
    try:
        client.request()
    except Exception:
        client.close()
        raise
    return client


def check_ready(state_root, seat=None, *, identity=None):
    """Keep startup evidence available to the CLI without touching the MCP stream."""
    with _connect(state_root, seat, identity) as client:
        return dict(v=1, ok=True, changed=False, ready=True, seat=client.seat)


def run(state_root, seat=None, *, check=False, stdin=None, stdout=None, identity=None):
    """The CLI supplies its verified identity guard. Source tests use a fixture guard."""
    try:
        client = _connect(state_root, seat, identity)
    except (ImportError, ManagedError, TypeError, ValueError) as exc:
        return 1 if getattr(exc, "exit_code", 2) == 1 else 2
    except OSError:
        return 1
    if check:
        client.close()
        return 0
    writer = stdio.Writer(stdout or sys.stdout.buffer)
    try:
        return _Pool(client, writer).serve(stdio.Reader(stdin or sys.stdin.buffer))
    except Exception:
        print("proxy_failed", file=sys.stderr)
        return 1
    finally:
        writer.close()
