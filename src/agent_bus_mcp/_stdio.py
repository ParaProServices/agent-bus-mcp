# SPDX-License-Identifier: Apache-2.0
"""Byte-bounded NDJSON pipes and FIFO accounting."""

import codecs
import json
import queue
import threading
import time
from collections import deque
from typing import Generic, TypeVar

from . import _private_io as io
from ._errors import ManagedError, check
from ._wire import REQUEST_LIMIT, RESPONSE_LIMIT, Deadline

MAX_PENDING = 64 * 1024**2
WORKERS = 16
WAIT = 5
__all__ = ["Admission", "frames", "encode", "Reader", "Writer"]


def encode(obj):
    data = json.dumps(obj, ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()
    check(len(data) <= RESPONSE_LIMIT, "response_too_large")
    return data


def frames(stream, progress=None):
    """Keep at most one partial frame. Count bytes before decoding, drain oversized lines."""
    read = getattr(stream, "read1", stream.read)
    decoder = codecs.getincrementaldecoder("utf-8")()
    size = 0
    pieces = []
    deadline = problem = None
    while chunk := read(65536):
        arrived = time.monotonic()
        while chunk:
            part, sep, chunk = chunk.partition(b"\n")
            if deadline is None:
                deadline = Deadline(end=arrived + 45)
                if progress:
                    progress(deadline)
            size += len(part)
            if size > REQUEST_LIMIT:
                problem = ManagedError("request_too_large")
            if problem is None:
                try:
                    pieces.append(decoder.decode(part, final=bool(sep)))
                except UnicodeError:
                    problem = ManagedError("parse_error")
            if sep:
                if problem is None:
                    try:
                        value = io.decode("".join(pieces).encode())
                    except (ValueError, RecursionError):
                        problem = ManagedError("parse_error")
                if progress:
                    progress(None)
                yield problem or value, size, deadline
                deadline = problem = None
                size = 0
                pieces.clear()
                decoder.reset()
    if deadline:
        raise EOFError


_Item = TypeVar("_Item")


class Admission(Generic[_Item]):
    def __init__(self) -> None:
        self.waiting: deque[tuple[_Item, int, float]] = deque()
        self.size = 0

    def add(self, item: _Item, size: int, now: float) -> bool:
        if len(self.waiting) >= 16 or self.size + size > MAX_PENDING:
            return False
        self.waiting.append((item, size, now + WAIT))
        self.size += size
        return True

    def take(self, now: float) -> tuple[_Item, bool]:
        item, size, end = self.waiting.popleft()
        self.size -= size
        return item, now >= end

    def cancel(self, item: _Item) -> bool:
        for row in self.waiting:
            if row[0] is item:
                self.waiting.remove(row)
                self.size -= row[1]
                return True
        return False


class Reader:
    def __init__(self, stream):
        self.events: queue.Queue[tuple[object, int, Deadline] | None] = queue.Queue(maxsize=1)
        self.failed = False
        self.partial = None
        self.permit = threading.Event()
        self.permit.set()
        self.thread = threading.Thread(target=self._read, args=(stream,), daemon=True)
        self.thread.start()

    def _started(self, deadline):
        self.partial = deadline

    def _read(self, stream):
        try:
            for row in frames(stream, self._started):
                self.permit.clear()
                self.events.put(row)
                self.permit.wait()
            self.events.put(None)
        except Exception:
            self.failed = True
            self.events.put(None)

    def receive(self, timeout):
        partial = self.partial
        if partial:
            partial.remaining()
        row = self.events.get(timeout=timeout)
        if row is None:
            self.thread.join()
        self.permit.set()
        return row


class Writer:
    """Serialize flushes. The dispatcher holds the active slot until acknowledgement."""

    def __init__(self, stream):
        self.stream = stream
        self.requests: queue.Queue[bytes | None] = queue.Queue(maxsize=1)
        self.done = threading.Event()
        self.failed = False
        self.thread = threading.Thread(target=self._write, daemon=True)
        self.thread.start()

    def _write(self):
        try:
            while data := self.requests.get():
                view = memoryview(data)
                while view:
                    n = self.stream.write(view)
                    if not n:
                        raise OSError
                    view = view[n:]
                self.stream.flush()
                self.done.set()
        except Exception:
            self.failed = True
            self.done.set()

    def send(self, raw, deadline):
        check(len(raw) <= RESPONSE_LIMIT)
        deadline.remaining()
        self.done.clear()
        self.requests.put_nowait(raw + b"\n")
        if not self.done.wait(deadline.remaining()) or self.failed:
            raise OSError
        deadline.remaining()

    def close(self):
        if self.thread.is_alive():
            try:
                self.requests.put(None, timeout=0.1)
            except queue.Full:
                return
            self.thread.join(0.2)
