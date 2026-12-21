# SPDX-License-Identifier: Apache-2.0
"""Stdio protocol and transport scheduling."""

import io
import json
import socket
import sqlite3
import threading
import time

import pytest
from test_v030_client import Peer, listener
from test_v030_generation import SEAT, setup_state

from agent_bus_mcp import _managed_http as http
from agent_bus_mcp import _private_io as files
from agent_bus_mcp import _stdio as stdio
from agent_bus_mcp import proxy
from agent_bus_mcp._errors import ManagedError


def frame(i=1, method="ping", **params):
    data = dict(jsonrpc="2.0", method=method, params=params)
    if i is not None:
        data["id"] = i
    return data


def init(version="2025-06-18"):
    return frame(
        0,
        "initialize",
        protocolVersion=version,
        capabilities={},
        clientInfo=dict(name="fixture", version="1"),
    )


def session(spec, frames=(), **kw):
    incoming = io.BytesIO(b"".join(files.canonical(f) for f in frames))
    out = io.BytesIO()
    code = proxy.run(spec.root, SEAT, stdin=incoming, stdout=out, identity=lambda: True, **kw)
    return code, out.getvalue()


@pytest.fixture
def backend(spec, monkeypatch):
    setup_state(spec, monkeypatch)
    calls = []

    def request(client, frame=None, **kwargs):
        client.credentials = http.snapshot(spec.root, SEAT, "seat", http.Deadline())
        client.grants = proxy.MANDATORY
        if not frame:
            return {}
        calls.append(frame)
        if "id" not in frame:
            return None
        result = {"ok": True}
        if frame["method"] == "initialize":
            result = dict(
                protocolVersion=frame["params"]["protocolVersion"],
                capabilities={"tools": {"listChanged": True}},
            )
        return dict(jsonrpc="2.0", id=frame["id"], result=result)

    monkeypatch.setattr(http.ManagedClient, "request", request)
    return calls


def test_anchor_and_check(spec, monkeypatch):
    with listener(spec, monkeypatch) as (_, peer):
        peer.tools = list(proxy.MANDATORY)
        for value in ["", "$SEAT", "seat-b"]:
            monkeypatch.setenv("AGENT_BUS_SEAT", value)
            assert session(spec, check=True) == (2, b"")
        assert not peer.connections
        monkeypatch.setenv("AGENT_BUS_SEAT", SEAT)
        assert session(spec, check=True) == (0, b"")
        peer.tools = ["whoami"]
        assert session(spec, check=True) == (2, b"")
    assert peer.connections == [["proof", "whoami", "tools/list"]] * 2


@pytest.mark.parametrize("requested", [None, 7, {}, "2099-01-01", False, "missing"])
def test_revision_frame(spec, backend, requested):
    req = init(requested)
    if requested == "missing":
        req["params"] = {}
        requested = None
    code, raw = session(spec, [req])
    expected = (
        b'{"jsonrpc":"2.0","id":0,"error":{"code":-32602,"message":"Unsupported protocol version","data":{"supported":["2024-11-05","2025-03-26","2025-06-18","2025-11-25"],"requested":'
        + json.dumps(requested).encode()
        + b"}}}\n"
    )
    assert (code, raw) == (0, expected) and not backend


@pytest.mark.parametrize("version", proxy.SUPPORTED)
def test_roundtrip(spec, backend, version):
    code, raw = session(
        spec,
        [
            init(version),
            frame(None, "notifications/initialized"),
            frame(2, "tools/list"),
            frame("2"),
        ],
    )
    assert code == 0 and len(backend) == 4
    assert json.loads(raw.splitlines()[0])["id"] == 0
    assert {json.loads(line)["id"] for line in raw.splitlines()} == {0, 2, "2"}


def test_stream_fragments():
    data = files.canonical(frame("a\u20ac"))

    class Split(io.BytesIO):
        def read1(self, n):
            return self.read(1)

    rows = list(stdio.frames(Split(data + b"{\n")))
    assert rows[0][0] == frame("a\u20ac") and rows[1][0].code == "parse_error"


@pytest.mark.parametrize("identifier", [23456789, 'a"\\b'])
@pytest.mark.parametrize("delta", [-1, 0, 1])
def test_real_id_limits(identifier, delta):
    obj = frame(identifier)
    obj["x"] = ""
    raw = stdio.encode(obj)
    obj["x"] = "x" * (stdio.REQUEST_LIMIT + delta - len(raw))
    value, n, _ = next(stdio.frames(io.BytesIO(stdio.encode(obj) + b"\n")))
    assert (value == obj) == (delta <= 0)
    for cap in [12582125, stdio.RESPONSE_LIMIT + delta]:
        obj["x"] = "x" * (cap - len(raw))
        if cap > stdio.RESPONSE_LIMIT:
            with pytest.raises(ManagedError):
                stdio.encode(obj)
        else:
            assert len(stdio.encode(obj)) == cap


def test_fifo_deadline():
    queue = stdio.Admission()
    for n in range(16):
        assert queue.add(n, 2**22, 0)
    assert not queue.add(16, 1, 0)
    assert queue.take(4.999) == (0, False)
    assert queue.take(5) == (1, True)
    assert queue.add(16, 2**22 - 1, 5)
    assert not queue.add(17, 2**22 + 2, 5)
    assert queue.add(17, 2**22 + 1, 5)


def wrap(monkeypatch, handler):
    base = http.ManagedClient.request

    def request(client, frame=None, **kw):
        if frame and frame.get("id"):
            return handler(client, frame, lambda: base(client, frame, **kw))
        return base(client, frame, **kw)

    monkeypatch.setattr(http.ManagedClient, "request", request)


def test_cancel_late(spec, backend, monkeypatch):
    def slow(client, req, call):
        time.sleep(0.15)
        return call()

    wrap(monkeypatch, slow)
    code, raw = session(
        spec, [init(), frame(1), frame(1), frame(None, "notifications/cancelled", requestId=1)]
    )
    assert code == 0 and len(raw.splitlines()) == 2
    replies = list(map(json.loads, raw.splitlines()))
    assert {r["id"] for r in replies} == {0, None}
    assert next(r for r in replies if r["id"] is None)["error"]["code"] == -32600


@pytest.fixture
def live(spec, monkeypatch):
    import uvicorn

    from agent_bus_mcp import _write_admission, auth_server

    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        root = spec.root
        setup_state(spec, monkeypatch, bus=f"127.0.0.1:{port}")
        fixture = Peer(sock, root, "seat", None)
        with _write_admission._managed_context(_write_admission.WriteAdmission()):
            bus = auth_server.AuthenticatedBusInstance(
                db_path=root / "bus.db",
                auth_keys_path=root / "auth/auth_keys.json",
                log_dir=root / "audit",
                port=port,
                mode="enforce",
            )

        async def app(scope, receive, send):
            if scope.get("path") != "/listener-proof":
                return await bus.asgi_app(scope, receive, send)
            assert b"authorization" not in dict(scope["headers"])
            fixture.connections.append(scope["client"])
            req = await receive()
            body = fixture.proof(json.loads(req["body"])).split(b"\r\n\r\n")[1]
            await send(
                dict(
                    type="http.response.start",
                    status=200,
                    headers=[
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(body)).encode()),
                    ],
                )
            )
            await send(dict(type="http.response.body", body=body))

        config = uvicorn.Config(
            app,
            host="127.0.0.1",
            port=port,
            log_config=None,
            access_log=False,
            proxy_headers=False,
            timeout_keep_alive=1,
        )
        server = uvicorn.Server(config)
        thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        thread.start()
        try:
            limit = http.Deadline(8)
            while not server.started:
                limit.remaining()
                time.sleep(0.01)
            yield bus, fixture
        finally:
            server.should_exit = True
            thread.join(8)
            bus.close()
            assert not thread.is_alive()


def send(i):
    return frame(
        i,
        "tools/call",
        name="send_message",
        arguments=dict(
            to_agent="seat-b", subject="sample", body="hello", idempotency_key=f"task-{i}"
        ),
    )


def test_multi_write_wait(spec, live):
    db = sqlite3.connect(spec.root / "bus.db", check_same_thread=False)
    db.execute("BEGIN IMMEDIATE")
    release = threading.Timer(1.5, db.rollback)
    release.start()
    try:
        code, raw = session(
            spec, [init(), frame(None, "notifications/initialized"), send(1), send(2)]
        )
        assert code == 0
        replies = list(map(json.loads, raw.splitlines()))
        assert all(r["result"]["structuredContent"]["ok"] for r in replies[1:])
        assert db.execute("SELECT count(*) FROM messages").fetchone() == (2,)
        assert len(live[1].connections) == 2
    finally:
        release.join()
        db.close()


def test_postcommit_disconnect(spec, live, monkeypatch):
    original = http.wire.read_response
    count = []

    def drop(sock, deadline, **kw):
        if kw.get("request_id") == 7:
            count.append(7)
            with sqlite3.connect(spec.root / "bus.db") as db:
                while not db.execute("select count(*) from messages").fetchone()[0]:
                    deadline.remaining()
                    time.sleep(0.01)
            sock.close()
        return original(sock, deadline, **kw)

    monkeypatch.setattr(http.wire, "read_response", drop)
    code, raw = session(spec, [init(), send(7)])
    error = json.loads(raw.splitlines()[1])["error"]
    assert code == 0 and error["data"]["outcome"] == "unknown" and count == [7]
    with sqlite3.connect(spec.root / "bus.db") as db:
        assert db.execute("select idempotency_key from messages").fetchall() == [("task-7",)]


class Steps(io.BytesIO):
    def __init__(self, steps):
        super().__init__()
        self.steps = iter(steps)
        self.ready = threading.Event()

    def flush(self):
        self.ready.set()

    def read1(self, n):
        step = next(self.steps, None)
        if step is None:
            return b""
        if self.tell() or getattr(self, "started", False):
            assert self.ready.wait(8)
            self.ready.clear()
        self.started = True
        return files.canonical(step() if callable(step) else step)


def steps(spec, *inputs):
    stream = Steps(inputs)
    code = proxy.run(spec.root, SEAT, stdin=stream, stdout=stream, identity=lambda: True)
    assert code == 0
    return list(map(json.loads, stream.getvalue().splitlines()))


def test_idle_keepalive_and_worker_isolation(spec, live):
    bus, peer = live

    def idle():
        time.sleep(1.4)
        peer.fault = "tag"
        return send(1)

    def retry():
        assert len(peer.connections) == 2
        peer.fault = None
        bus.write_admission.fail("sink", OSError())
        return send(2)

    _, error, reply = steps(spec, init(), idle, retry)
    assert len(peer.connections) == 3
    assert error["id"] == 1 and error["error"]["code"] == -32000
    assert error["error"]["data"]["evidence"] == "listener_unverified"
    assert reply["result"]["structuredContent"]["error"] == "storage_blocked"


def test_pool_reload(spec, backend, monkeypatch):
    request = http.ManagedClient.request

    def grant(client, *args, **kw):
        result = request(client, *args, **kw)
        if backend:
            client.grants = proxy.MANDATORY | {"ping"}
        return result

    monkeypatch.setattr(http.ManagedClient, "request", grant)

    def change():
        path = spec.root / "profile.json"
        profile = files.read(path)
        profile["security_alert_recipients"] = ["seat-b"]
        files.persist(path, profile)
        return frame()

    _, notice, reply = steps(spec, init(), change)
    assert notice["method"] == "notifications/tools/list_changed" and reply["id"] == 1


def test_capacity_wait_cancel(spec, backend, monkeypatch):
    release = threading.Event()
    seen = []

    def wait(client, req, call):
        seen.append(req["id"])
        assert release.wait(6)
        return call()

    wrap(monkeypatch, wait)

    ready = threading.Event()

    class Input(io.BytesIO):
        def read1(self, n):
            if not self.tell():
                return self.readline()
            assert ready.wait(5)
            return self.read(n)

    class Output(io.BytesIO):
        def flush(self):
            ready.set()

    cancel = stdio.Admission.cancel

    def complete(queue, job):
        removed = cancel(queue, job)
        release.set()
        return removed

    monkeypatch.setattr(stdio.Admission, "cancel", complete)
    frames = [
        init(),
        *[frame(i) for i in range(1, 34)],
        frame(None, "notifications/cancelled", requestId=30),
    ]
    data = Input(b"".join(files.canonical(f) for f in frames))
    out = Output()
    assert proxy.run(spec.root, SEAT, stdin=data, stdout=out, identity=lambda: True) == 0
    replies = {r["id"]: r for r in map(json.loads, out.getvalue().splitlines())}
    assert replies[33]["error"]["message"] == "proxy_busy"
    assert 30 not in replies and set(seen) == set(range(1, 33)) - {30}


def test_absolute_and_stalled_output(monkeypatch):
    from agent_bus_mcp import _wire

    now = [0]
    with monkeypatch.context() as m:
        m.setattr(_wire.time, "monotonic", lambda: now[0])
        end = http.Deadline()
        now[0] = 45
        with pytest.raises(TimeoutError):
            end.remaining()
    unblock = threading.Event()

    class Stalled(io.BytesIO):
        def flush(self):
            unblock.wait(1)

    writer = stdio.Writer(Stalled())
    try:
        with pytest.raises(OSError):
            writer.send(b"{}", http.Deadline(0.1))
    finally:
        unblock.set()
        writer.close()


@pytest.mark.parametrize("exception", [False, True])
def test_drain_broken_input(spec, backend, exception):
    class Broken(io.BytesIO):
        def read1(self, size):
            if self.tell() and exception:
                raise OSError
            return self.read(size)

    src = Broken(files.canonical(init()) + files.canonical(frame(8)) + b'{"id":9')
    out = io.BytesIO()
    assert proxy.run(spec.root, SEAT, stdin=src, stdout=out, identity=lambda: True) == 1
    assert [json.loads(row)["id"] for row in out.getvalue().splitlines()] == [0, 8]


def test_one_timeout_isolated(spec, backend, monkeypatch):
    def slow(client, req, call):
        if req["id"] == 1:
            client.job.deadline.end = time.monotonic() + 0.04
            time.sleep(0.16)
        return call()

    wrap(monkeypatch, slow)
    code, raw = session(spec, [init(), send(1), frame(2)])
    replies = list(map(json.loads, raw.splitlines()))
    assert code == 0 and len(replies) == 3
    by_id = {item["id"]: item for item in replies}
    assert by_id[1]["error"] == dict(
        code=-32000,
        message="request_timeout",
        data=dict(error="request_timeout", outcome="unknown"),
    )
    assert by_id[2]["result"]["ok"]


def test_live_timeout_then_success(spec, live, monkeypatch):
    from contextlib import closing

    original = proxy._Pool._start

    def start(pool, job):
        if job.key == 1:
            lock.execute("BEGIN IMMEDIATE")
            job.deadline.end = time.monotonic() + 0.45
        original(pool, job)

    monkeypatch.setattr(proxy._Pool, "_start", start)
    with closing(sqlite3.connect(spec.root / "bus.db", check_same_thread=False)) as lock:

        def release():
            lock.rollback()
            return send(2)

        _, expired, ok = steps(spec, init(), send(1), release)
        assert expired["id"] == 1 and expired["error"]["data"] == dict(
            error="request_timeout", outcome="unknown"
        )
        assert ok["id"] == 2 and ok["result"]["structuredContent"]["ok"]
        assert len(live[1].connections) == 2


def test_identical_profile_between_snapshots(spec, live, monkeypatch):
    original = proxy._Client._snapshot
    changed = []

    def snapshot(client, deadline):
        if client.job and client.job.key == 1 and not changed:
            path = spec.root / "profile.json"
            files.replace(path, files.load(path))
            changed.append(True)
        return original(client, deadline)

    monkeypatch.setattr(proxy._Client, "_snapshot", snapshot)
    _, reply = steps(spec, init(), send(1))
    assert changed and reply["result"]["structuredContent"]["ok"]
    assert len(live[1].connections) == 1
