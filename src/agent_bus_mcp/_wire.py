# SPDX-License-Identifier: Apache-2.0
"""Strict HTTP/1.1 framing for a single outstanding managed request."""

import json
import re
import socket
import time

from . import _private_io as io
from ._errors import ManagedError, check, require_present

REQUEST_LIMIT = 4 * 1024**2
RESPONSE_LIMIT = 16 * 1024**2
_HEAD_LIMIT = 8192
_FIELD = re.compile(rb"[!#$%&'*+.^_|~0-9A-Za-z-]+")
_STATUS_LINE = re.compile(rb"HTTP/1\.1 ([0-9]{3}) [\x20-\x7e]*")
_FIELD_VALUE = re.compile(rb"[\t\x20-\x7e]*")
_CHUNK_SIZE = re.compile(rb"[0-9a-fA-F]{1,16}")
_CONTENT_LENGTH = re.compile(rb"0|[1-9][0-9]{0,18}")
_RESPONSE_MIME = re.compile(rb"(application/json|text/event-stream)(; *charset=utf-8)?")


class Deadline:
    def __init__(self, seconds=45, *, end=None):
        self.settle_waits = 10
        self.end = min(time.monotonic() + seconds, end if end is not None else float("inf"))

    def remaining(self):
        left = self.end - time.monotonic()
        if not left > 0:
            raise TimeoutError
        return left


class PerfDeadline(Deadline):
    """Absolute high-resolution deadline for v0.3.1 operations."""

    def __init__(self, end_perf):
        self.end = end_perf
        self.settle_waits = 10

    def remaining(self):
        left = self.end - time.perf_counter()
        if left <= 0:
            raise TimeoutError
        return left

    def sub(self, cap_s):
        return PerfDeadline(min(self.end, time.perf_counter() + cap_s))


def authority(value):
    match = require_present(
        re.fullmatch(r"(127\.0\.0\.1|\[::1\]):([1-9][0-9]{0,4})", value), "invalid_authority"
    )
    check(int(match[2]) <= 65535, "invalid_authority")
    return (
        socket.AF_INET if match[1] == "127.0.0.1" else socket.AF_INET6,
        (match[1].strip("[]"), int(match[2])),
    )


def encode(obj, limit=REQUEST_LIMIT):
    data = io.canonical(obj)[:-1]
    check(len(data) <= limit, "request_too_large")
    return data


def request_bytes(bound, body, *, token=None, version=None):
    authority(bound)
    proof = token is None
    check(len(body) <= (512 if proof else REQUEST_LIMIT), "request_too_large")
    path = "/listener-proof" if proof else "/mcp"
    fields = [
        f"POST {path} HTTP/1.1",
        f"Host: {bound}",
        "Content-Type: application/json",
        f"Content-Length: {len(body)}",
        "Cache-Control: no-store",
        "Accept-Encoding: identity",
    ]
    if not proof:
        fields.extend(
            ["Accept: application/json, text/event-stream", "Authorization: Bearer " + token]
        )
        if version is not None:
            check(re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", version))
            fields.append("MCP-Protocol-Version: " + version)
    check(all("\r" not in field and "\n" not in field for field in fields))
    return ("\r\n".join(fields) + "\r\n\r\n").encode("ascii") + body


def _fields(head, *, allow_refusal_close=False):
    lines = head.split(b"\r\n")
    check(len(lines) <= 64)
    status = require_present(_STATUS_LINE.fullmatch(lines[0]))
    headers = {}
    for line in lines[1:]:
        key, sep, value = line.partition(b":")
        key = key.lower()
        check(sep and _FIELD.fullmatch(key) and _FIELD_VALUE.fullmatch(value))
        check(key not in headers)
        headers[key] = value.strip().lower()
    check(b"content-encoding" not in headers and b"upgrade" not in headers)
    code = int(status[1])
    connection = headers.get(b"connection", b"keep-alive")
    check(
        connection == b"keep-alive"
        or allow_refusal_close
        and code in (429, 503)
        and connection == b"close"
    )
    return code, headers


class _Reader:
    def __init__(self, sock, deadline, abort=None):
        self.sock = sock
        self.deadline = deadline
        self.abort = abort
        self.buffer = bytearray()

    def _recv(self, amount):
        while True:
            if self.abort is not None and self.abort.is_set():
                raise TimeoutError
            remaining = self.deadline.remaining()
            self.sock.settimeout(min(0.05, remaining) if self.abort is not None else remaining)
            try:
                chunk = self.sock.recv(min(65536, amount))
                break
            except TimeoutError:
                if self.abort is not None and self.abort.is_set():
                    raise
                self.deadline.remaining()
        if not chunk:
            raise EOFError
        self.buffer.extend(chunk)

    def until(self, separator, limit):
        while True:
            idx = self.buffer.find(separator)
            if idx >= 0:
                check(idx + len(separator) <= limit)
                part = bytes(self.buffer[:idx])
                del self.buffer[: idx + len(separator)]
                return part
            check(len(self.buffer) < limit)
            self._recv(limit - len(self.buffer))

    def take(self, count):
        while len(self.buffer) < count:
            self._recv(count - len(self.buffer))
        part = bytes(self.buffer[:count])
        del self.buffer[:count]
        return part

    def chunks(self, limit):
        body = bytearray()
        while True:
            line = self.until(b"\r\n", 128)
            check(_CHUNK_SIZE.fullmatch(line))
            size = int(line, 16)
            if not size:
                check(self.take(2) == b"\r\n")
                return bytes(body)
            check(size <= limit - len(body), "response_too_large")
            body.extend(self.take(size))
            check(self.take(2) == b"\r\n")

    def entity(self, headers, limit, proof):
        size = headers.get(b"content-length")
        coding = headers.get(b"transfer-encoding")
        if coding is not None:
            check(not proof and size is None and coding == b"chunked")
            return self.chunks(limit)
        check(size and _CONTENT_LENGTH.fullmatch(size))
        count = int(size)
        check(count <= limit, "response_too_large")
        return self.take(count)


def _events(body):
    text = body.decode("utf-8").replace("\r\n", "\n").replace("\r", "\n")
    check(text.endswith("\n\n"))
    lines: list[str] = []
    for line in text.split("\n"):
        if not line:
            if lines:
                yield io.decode("\n".join(lines).encode())
                lines = []
        elif not line.startswith(":"):
            key, _, value = line.partition(":")
            check(key in ("data", "event", "id", "retry"))
            if key == "data":
                lines.append(value.removeprefix(" "))


def _terminal(events, request_id):
    result = None
    for event in events:
        check(type(event) is dict and event.get("jsonrpc") == "2.0")
        if "method" in event:
            check(
                "id" not in event
                and isinstance(event["method"], str)
                and "result" not in event
                and "error" not in event
            )
            continue
        check(result is None and (("result" in event) != ("error" in event)))
        check(type(event.get("id")) is type(request_id) and event["id"] == request_id)
        result = event
    check(result is not None)
    check(len(io.canonical(result)) - 1 <= RESPONSE_LIMIT, "response_too_large")
    return result


def read_response(sock, deadline, *, proof=False, request_id=None, limit=RESPONSE_LIMIT, abort=None):
    reader = _Reader(sock, deadline, abort=abort)
    managed_proof = proof and isinstance(deadline, PerfDeadline)
    status, headers = _fields(
        reader.until(b"\r\n\r\n", _HEAD_LIMIT), allow_refusal_close=managed_proof
    )
    if proof and status == 429:
        raise ManagedError("overload_or_closed")
    if managed_proof and status == 503:
        raise ManagedError("proof_unavailable")
    if not proof and status == 202 and request_id is None:
        check(not reader.entity(headers, 0, False) and not reader.buffer)
        deadline.remaining()
        return None
    check(status == 200)
    mime = headers.get(b"content-type", b"")
    if proof:
        check(mime == b"application/json")
    else:
        check(_RESPONSE_MIME.fullmatch(mime))
    body = reader.entity(headers, 1024 if proof else min(limit, RESPONSE_LIMIT), proof)
    check(not reader.buffer)
    if proof:
        value = io.decode(body)
    else:
        check(request_id is not None)
        events = _events(body) if mime.startswith(b"text/event-stream") else (io.decode(body),)
        value = _terminal(events, request_id)
    deadline.remaining()
    return value


def unwrap_tool_response(raw):
    if not isinstance(raw, dict):
        raise ManagedError("invalid_tool_response", 1)
    err = raw.get("error")
    if isinstance(err, dict):
        data = err.get("data")
        refusal = data.get("error") if isinstance(data, dict) else err.get("message")
        if refusal in ("forbidden_tool", "agent_mismatch"):
            return {"ok": False, "error": refusal}
        return {
            "ok": False,
            "error": "invalid_params" if err.get("code") == -32602 else "rpc_error",
        }
    res = raw.get("result", {})
    if isinstance(res, dict) and isinstance(res.get("structuredContent"), dict):
        return dict(res["structuredContent"])
    content = res.get("content") if isinstance(res, dict) else None
    if isinstance(content, list) and content and isinstance(content[0], dict):
        try:
            parsed = json.loads(content[0].get("text", ""))
            if isinstance(parsed, dict):
                return parsed
        except (ValueError, TypeError, OverflowError, RecursionError):
            pass
    raise ManagedError("invalid_tool_response", 1)
