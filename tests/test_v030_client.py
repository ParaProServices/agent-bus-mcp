# SPDX-License-Identifier: Apache-2.0
"""Loopback interoperability with ephemeral fixtures. Keep only event classifications."""

import base64
import hmac
import json
import secrets
import socket
import struct
import threading
import time
from contextlib import contextmanager

import pytest
from test_v030_generation import SEAT, setup_state

from agent_bus_mcp import _managed_http as http
from agent_bus_mcp import _private_io as io
from agent_bus_mcp import _wire as wire
from agent_bus_mcp._errors import ManagedError


def response(body, status=200, media="application/json", extra=b""):
    return (
        f"HTTP/1.1 {status} reply\r\nContent-Type: {media}\r\nContent-Length: {len(body)}\r\n".encode()
        + extra
        + b"\r\n"
        + body
    )


def check_anonymous(raw, canary):
    assert b"authorization:" not in raw.lower() and canary not in raw


def receive(f, canary, pin=None):
    line = f.readline()
    if not line:
        return None
    fields = []
    while field := f.readline():
        if field == b"\r\n":
            break
        fields.append(field)
    (length,) = [int(v.split(b":")[1]) for v in fields if v.lower().startswith(b"content-length:")]
    body = f.read(length)
    raw = line + b"".join(fields) + body
    if pin is not None and (pin in raw or base64.urlsafe_b64encode(pin).rstrip(b"=") in raw):
        raise AssertionError("unexpected pin in request")
    msg = json.loads(body)
    if line.startswith(b"POST /listener-proof "):
        check_anonymous(raw, canary)
        return "proof", msg
    assert line.startswith(b"POST /mcp ")
    assert any(field.startswith(b"Authorization: Bearer ") for field in fields)
    return msg.get("params", {}).get("name", msg["method"]), msg


class Peer:
    def __init__(self, sock, root, role, fault):
        self.sock, self.role, self.fault = sock, role, fault
        self.connections = []
        self.errors = []
        self.stop = threading.Event()
        self.closed = threading.Event()
        self.identity = io.read(root / "profile.json")
        self.kid = self.identity["seats"][0]["key_id"]
        self.tools = ["whoami", "ping"]
        self.pin = hmac.digest(
            io.load(root / "listener/bik.1"),
            b"agent-bus/listener-pin/v1\0" + self.kid.encode(),
            "sha256",
        )

    def other_port_proof(self, data):
        # A valid anonymous reply from another loopback listener cannot prove this one.
        with socket.socket() as other, socket.socket() as outbound:
            other.bind(("127.0.0.1", 0))
            other.listen()
            address = other.getsockname()
            bound = f"127.0.0.1:{address[1]}"
            assert bound != self.identity["bus"]
            outbound.settimeout(1)
            outbound.connect(address)
            with other.accept()[0] as inbound:
                inbound.settimeout(1)
                outbound.sendall(wire.request_bytes(bound, wire.encode(data)))
                with inbound.makefile("rb") as reader:
                    name, challenge = receive(reader, self.canary, self.pin)
                assert name == "proof" and challenge == data
                reply = self.proof(challenge, bound)
                inbound.sendall(reply)
                with outbound.makefile("rb") as reader:
                    return reader.read(len(reply))

    def proof(self, data, bound=None):
        assert set(data) == {"v", "key_id", "bik_gen", "client_nonce"}
        assert data["key_id"] == self.kid and data["bik_gen"] == data["v"] == 1
        nonce = bytes.fromhex(data["client_nonce"])
        assert len(nonce) == 32 and nonce.hex() == data["client_nonce"]
        epoch = self.identity["bus_epoch"]
        if self.fault == "forward" and bound is None:
            return self.other_port_proof(data)
        bound = bound or self.identity["bus"]
        if self.fault == "authority":
            bound = "127.0.0.1:1"
        if self.fault == "epoch":
            epoch = secrets.token_hex(16)
        if self.fault == "stale":
            nonce = secrets.token_bytes(32)
        server = secrets.token_bytes(32)
        instance = b"i" * 16
        parts = [self.kid.encode(), nonce, server, instance, bytes.fromhex(epoch), bound.encode()]
        transcript = b"agent-bus/listener-proof/v1\0" + b"".join(
            struct.pack(">H", len(p)) + p for p in parts
        )
        mac = hmac.digest(self.pin, transcript, "sha256")
        if self.fault == "tag":
            mac = bytes([mac[0] ^ 1]) + mac[1:]
        tag = base64.urlsafe_b64encode(mac).decode().rstrip("=")
        obj = dict(
            v=1,
            server_nonce=server.hex(),
            instance_id=instance.hex(),
            bus_epoch=epoch,
            bound=bound,
            tag=tag,
        )
        if self.fault == "uppercase":
            obj["server_nonce"] = "A" * 64
        if self.fault == "padding":
            obj["tag"] += "="
        if self.fault == "padbits":
            alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
            obj["tag"] = tag[:-1] + alphabet[alphabet.index(tag[-1]) + 1]
            assert base64.urlsafe_b64decode(obj["tag"] + "=") == mac
        if self.fault == "bool":
            obj["v"] = True
        if self.fault == "extra":
            obj["x"] = 1
        body = io.canonical(obj)
        if self.fault == "duplicate":
            body = b'{"v":1,' + body[1:]
        result = response(body, self.fault if isinstance(self.fault, int) else 200)
        return {
            "closing": response(body, extra=b"Connection: close\r\n"),
            "partial": result[:-1],
            "http10": result.replace(b"HTTP/1.1", b"HTTP/1.0"),
            "malformed": response(b"{"),
            "redirect": response(b"", 302, extra=b"Location: /elsewhere\r\n"),
        }.get(self.fault, result)

    def mcp(self, name, obj):
        if name == "whoami":
            role = "interactive" if self.role == "seat" else self.role
            scope = "service" if role == "service" else "bus"
            who = dict(
                ok=True,
                principal=scope + ":" + SEAT,
                seat=SEAT,
                key_id=self.kid,
                auth_mode="enforce",
                scope=scope,
                role=role,
            )
            if self.fault == "identity":
                who["principal"] += "x"
            result = dict(structuredContent=who, content=[dict(type="text", text=json.dumps(who))])
        elif name == "tools/list":
            result = {
                "tools": [{"name": name, "inputSchema": {"type": "object"}} for name in self.tools]
            }
        else:
            result = {"content": []}
        return response(io.canonical(dict(jsonrpc="2.0", id=obj["id"], result=result)))

    def handle(self, conn, log):
        conn.settimeout(4)
        with conn.makefile("rb") as f:
            while packet := receive(f, self.canary, self.pin):
                name, obj = packet
                log.append(name)
                if name == "proof":
                    if self.fault == "silent":
                        self.stop.wait(3)
                        return
                    if self.fault in ("close", "reset"):
                        if self.fault == "reset":
                            fmt = "hh" if hasattr(socket, "SIO_KEEPALIVE_VALS") else "ii"
                            conn.setsockopt(
                                socket.SOL_SOCKET, socket.SO_LINGER, struct.pack(fmt, 1, 0)
                            )
                        return
                    conn.sendall(self.proof(obj))
                    if self.fault == "partial":
                        return
                else:
                    if self.fault == "lost" and len(log) == 4:
                        return
                    conn.sendall(self.mcp(name, obj))
                    if self.fault == "idle" and len(log) == 4:
                        time.sleep(0.1)
                        conn.shutdown(socket.SHUT_WR)
                        self.closed.set()
                        return

    def run(self):
        self.sock.settimeout(0.05)
        while not self.stop.is_set():
            try:
                conn, _ = self.sock.accept()
            except TimeoutError:
                continue
            log = []
            self.connections.append(log)
            try:
                with conn:
                    self.handle(conn, log)
            except (ConnectionError, TimeoutError):
                pass
            except Exception as exc:
                self.errors.append(type(exc).__name__)


@contextmanager
def listener(spec, monkeypatch, role="seat", fault=None):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        sock.listen()
        addr = f"127.0.0.1:{sock.getsockname()[1]}"
        files = setup_state(spec, monkeypatch, role, addr)
        peer = Peer(sock, spec.root, role, fault)
        peer.canary = io.load(files[0]).split(b".")[1]
        thread = threading.Thread(target=peer.run, daemon=True)
        thread.start()
        try:
            with http.ManagedClient(spec.root, SEAT, role) as client:
                yield client, peer
        finally:
            peer.stop.set()
            thread.join(5)
            assert not thread.is_alive() and not peer.errors


def ping(client):
    return client.request(
        {
            "jsonrpc": "2.0",
            "id": 9,
            "method": "tools/call",
            "params": {"name": "ping", "arguments": {}},
        }
    )


def refusal(spec, monkeypatch, fault):
    attempts = []
    connect = http._Connection.connect

    def observe(conn):
        attempts.append(conn.serial)
        connect(conn)

    monkeypatch.setattr(http._Connection, "connect", observe)
    with listener(spec, monkeypatch, fault=fault) as (client, peer):
        with pytest.raises(ManagedError, match="listener_unverified") as err:
            ping(client)
        assert err.value.exit_code == 2 and client.state == "unproven"
        assert peer.canary.decode() not in repr(err.value)
    assert len(attempts) == 1
    assert peer.connections == [["proof"]]


@pytest.mark.parametrize(
    "fault", ["close", 404, "tag", "stale", "redirect", "authority", "silent", "forward", "closing"]
)
def test_nine_refusals(spec, monkeypatch, fault):
    refusal(spec, monkeypatch, fault)


def test_canonical_wrong_tag(spec, monkeypatch):
    refusal(spec, monkeypatch, "tag")


@pytest.mark.parametrize(
    "fault",
    [
        429,
        503,
        301,
        "reset",
        "http10",
        "partial",
        "epoch",
        "padding",
        "padbits",
        "bool",
        "uppercase",
        "extra",
        "duplicate",
        "malformed",
    ],
)
def test_first_failure_table(spec, monkeypatch, fault):
    refusal(spec, monkeypatch, fault)
    marker = secrets.token_hex().encode()
    for disabled in (b"Authorization: synthetic", marker):
        with pytest.raises(AssertionError):
            check_anonymous(disabled, marker)


@pytest.mark.parametrize("attr", ["serial", "handle", "sock"])
def test_original_socket(spec, monkeypatch, attr):
    with listener(spec, monkeypatch) as (client, peer):
        client.request()
        prior = client.connection
        with pytest.raises(ManagedError):
            prior.connect()
        with socket.socket() as replacement:
            setattr(prior, attr, replacement if attr == "sock" else getattr(prior, attr) + 1)
            with pytest.raises(ManagedError):
                ping(client)
        assert client.state == "unproven"
    assert list(map(len, peer.connections)) == [3]


def test_three_connections(spec, monkeypatch):
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"):
        monkeypatch.setenv(name, "http://127.0.0.1:1")
    with listener(spec, monkeypatch) as (client, peer):
        serials = []
        for _ in range(3):
            assert ping(client)["id"] == 9
            serials.append(client.connection.serial)
            client.close()
        assert len(set(serials)) == 3
    assert peer.connections == [["proof", "whoami", "tools/list", "ping"]] * 3


@pytest.mark.parametrize("role", ["seat", "poller", "wake-controller", "service"])
def test_identity_map(spec, monkeypatch, role):
    with listener(spec, monkeypatch, role) as (client, peer):
        client.request()
        client.close()
        peer.fault = "identity"
        with pytest.raises(ManagedError, match="whoami_mismatch"):
            ping(client)
    assert list(map(len, peer.connections)) == [3, 2]


def test_grant_before_dispatch(spec, monkeypatch):
    with listener(spec, monkeypatch) as (client, peer):
        peer.tools = ["whoami", "send_message"]
        with pytest.raises(ManagedError, match="grant_insufficient"):
            ping(client)
    assert list(map(len, peer.connections)) == [3]


@pytest.mark.parametrize("disabled", [False, True])
def test_idle_keepalive_probe(spec, monkeypatch, disabled):
    with listener(spec, monkeypatch, fault="idle") as (client, peer):
        ping(client)
        assert peer.closed.wait(2)
        if disabled:
            monkeypatch.setattr(http, "_peer_closed", lambda sock: False)
            with pytest.raises(ManagedError, match="upstream_connection_lost") as err:
                ping(client)
            assert err.value.outcome == "unknown"
        else:
            ping(client)
    assert len(peer.connections) == (1 if disabled else 2)


def test_replacement_requires_fresh_proof(spec, monkeypatch):
    with listener(spec, monkeypatch, fault="idle") as (client, peer):
        ping(client)
        assert peer.closed.wait(2)
        peer.fault = "tag"
        with pytest.raises(ManagedError, match="listener_unverified"):
            ping(client)
        assert client.state == "unproven"
    assert peer.connections == [["proof", "whoami", "tools/list", "ping"], ["proof"]]


def test_post_dispatch_disconnect(spec, monkeypatch):
    with listener(spec, monkeypatch, fault="lost") as (client, peer):
        with pytest.raises(ManagedError, match="upstream_connection_lost") as err:
            ping(client)
        assert err.value.outcome == "unknown" and client.state == "unproven"
    assert list(map(len, peer.connections)) == [4]


@pytest.mark.parametrize(
    "bad",
    [
        "localhost:80",
        "127.0.0.1:01",
        "127.0.0.2:80",
        "::1:80",
        "[::1]:65536",
        "http://127.0.0.1:80",
        "127.0.0.1:80?x",
        "user@127.0.0.1:80",
        "127.0.0.1:0",
    ],
)
def test_literal_only(bad):
    with pytest.raises(ValueError):
        wire.authority(bad)
    assert wire.authority("[::1]:1234") == (socket.AF_INET6, ("::1", 1234))


def read_bytes(raw, **kwargs):
    reader, writer = socket.socketpair()
    with reader, writer:

        def send():
            try:
                writer.sendall(raw)
                writer.shutdown(socket.SHUT_WR)
            except OSError:
                pass

        worker = threading.Thread(target=send, daemon=True)
        worker.start()
        try:
            return wire.read_response(reader, wire.Deadline(), **kwargs)
        finally:
            reader.close()
            worker.join(3)
            assert not worker.is_alive()


@pytest.mark.parametrize("head_size,lines", [(8191, 63), (8192, 64), (8193, 64), (8192, 65)])
def test_proof_head(head_size, lines):
    extra = b"".join(f"X-{n}: v\r\n".encode() for n in range(lines - 4))
    body = b"{}"
    template = response(body, extra=extra + b"Fill: \r\n")
    raw = template.replace(b"Fill: ", b"Fill: " + b"f" * (head_size + len(body) - len(template)))
    if head_size > 8192 or lines > 64:
        with pytest.raises(ValueError):
            read_bytes(raw, proof=True)
    else:
        assert read_bytes(raw, proof=True) == {}


@pytest.mark.parametrize(
    "header",
    [
        b"Content-Length: 2\r\n",
        b"Content-Encoding: gzip\r\n",
        b"Transfer-Encoding: chunked\r\n",
        b"Connection: close\r\n",
        b"Content-Length: 02\r\n",
        b" Content-Length: 2\r\n",
        b"Content-Type: text/html\r\n",
        b"",
    ],
)
def test_bad_framing(header):
    raw = response(b"{}", extra=header)
    if header in (b"", b"Content-Length: 02\r\n"):
        raw = raw.replace(b"Content-Length: 2\r\n", b"")
    with pytest.raises(ValueError):
        read_bytes(raw, proof=True)


@pytest.mark.parametrize("offset", [-1, 0, 1])
def test_proof_body(offset):
    data = b"{}" + b" " * (1022 + offset)
    if offset > 0:
        with pytest.raises(ValueError):
            read_bytes(response(data), proof=True)
    else:
        assert read_bytes(response(data), proof=True) == {}


def chunked(media, chunks):
    head = b"HTTP/1.1 200 OK\r\nContent-Type: " + media + b"\r\nTransfer-Encoding: chunked\r\n\r\n"
    parts = [b"%x\r\n" % len(data) + data + b"\r\n" for data in chunks]
    return head + b"".join(parts) + b"0\r\n\r\n"


@pytest.mark.parametrize("media", [b"application/json", b"text/event-stream"])
@pytest.mark.parametrize("limit", [4194304, 16777216])
@pytest.mark.parametrize("offset", [-1, 0, 1])
@pytest.mark.parametrize("chunks", [False, True])
def test_byte_caps(media, limit, offset, chunks):
    body = wire.encode(dict(jsonrpc="2.0", id=7, result={"value": "\u2603"}))
    sse = media == b"text/event-stream"
    if sse:
        body = b"data: " + body + b"\r\n\r\n"
    marker = b"\xe2\x98\x83"
    data = body.replace(marker, marker + b"x" * (limit + offset - len(body)))
    assert len(data) == limit + offset
    if chunks:
        raw = chunked(media, [data[:17], data[17:-1], data[-1:]])
    else:
        raw = response(data, media=media.decode())
    if offset > 0:
        with pytest.raises(ManagedError, match="response_too_large"):
            read_bytes(raw, request_id=7, limit=limit)
    else:
        assert read_bytes(raw, request_id=7, limit=limit)["result"]["value"].startswith("\u2603")


def test_sse_boundaries():
    body = (
        b": hello\r\nevent: message\r\ndata: "
        + wire.encode(dict(jsonrpc="2.0", id="a\nb", result={"v": "\U0001f30a"}))
        + b"\r\n\r\n"
    )
    frame = chunked(b"text/event-stream", [bytes([v]) for v in body])
    assert read_bytes(frame, request_id="a\nb")["result"] == {"v": "\U0001f30a"}
    for bad in (body + body, body[:-2], body.replace(b'"id":', b'"method":"tools/list","id":')):
        with pytest.raises(ValueError):
            read_bytes(response(bad, media="text/event-stream"), request_id="a\nb")
    assert read_bytes(response(b"", 202)) is None


@pytest.mark.parametrize("offset", [-1, 0, 1])
def test_request_limit(offset):
    data = {"body": "x" * (wire.REQUEST_LIMIT - 11 + offset)}
    if offset == 1:
        with pytest.raises(ManagedError, match="request_too_large"):
            wire.encode(data)
    else:
        assert len(wire.encode(data)) == 4194304 + offset


def test_connect_refused(spec, monkeypatch):
    with socket.socket() as stopped:
        stopped.bind(("127.0.0.1", 0))
        setup_state(spec, monkeypatch, bus=f"127.0.0.1:{stopped.getsockname()[1]}")
        attempts = []
        original = http._Connection.connect

        def count(conn):
            attempts.append(conn.serial)
            original(conn)

        monkeypatch.setattr(http._Connection, "connect", count)
        with (
            http.ManagedClient(spec.root, SEAT) as client,
            pytest.raises(ManagedError, match="listener_unverified"),
        ):
            client.request(deadline=wire.Deadline(0.4))
        assert len(attempts) == 1


def test_real_managed_bus(spec, monkeypatch):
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
        clients = []

        async def app(scope, receive, send):
            if scope["type"] == "http":
                clients.append(scope["client"])
            if scope.get("path") != "/listener-proof":
                return await bus.asgi_app(scope, receive, send)
            assert b"authorization" not in dict(scope["headers"])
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

        server = uvicorn.Server(
            uvicorn.Config(
                app,
                host="127.0.0.1",
                port=port,
                log_config=None,
                access_log=False,
                proxy_headers=False,
                timeout_keep_alive=1,
            )
        )
        thread = threading.Thread(target=server.run, kwargs={"sockets": [sock]}, daemon=True)
        thread.start()
        try:
            deadline = wire.Deadline(5)
            while not server.started:
                deadline.remaining()
                time.sleep(0.01)
            with http.ManagedClient(root, SEAT) as client:
                assert client.request()["seat"] == SEAT
                assert ping(client)["result"]["structuredContent"]["ok"]
                time.sleep(1.35)
                assert ping(client)["result"]["structuredContent"]["ok"]
            assert len(clients) == 8
            assert len(set(clients[:4])) == len(set(clients[4:])) == 1 and clients[0] != clients[4]
        finally:
            server.should_exit = True
            thread.join(8)
            bus.close()
            assert not thread.is_alive()


@pytest.mark.parametrize(
    "fault", ["seat", "key_id", "scope", "role", "ok", "auth_mode", "isError", "conflict"]
)
def test_identity_refused_before_listing(spec, monkeypatch, fault):
    with listener(spec, monkeypatch) as (client, peer):
        original = peer.mcp

        def inconsistent(name, obj):
            reply = original(name, obj)
            value = json.loads(reply.split(b"\r\n\r\n", 1)[1])
            result = value["result"]
            if fault == "isError":
                result["isError"] = True
            elif fault == "conflict":
                result["content"][0]["text"] = "{}"
            else:
                info = result["structuredContent"]
                info[fault] = 1 if fault == "ok" else "different"
                result["content"][0]["text"] = json.dumps(info)
            return response(io.canonical(value))

        monkeypatch.setattr(peer, "mcp", inconsistent)
        with pytest.raises(ManagedError, match="whoami_mismatch") as exc:
            ping(client)
        assert exc.value.exit_code == 2
    assert peer.connections == [["proof", "whoami"]]


@pytest.mark.parametrize("tools", [["whoami", "whoami", "ping"], ["ping"], ["whoami", "ping", ""]])
def test_listing_invalid(spec, monkeypatch, tools):
    with listener(spec, monkeypatch) as (client, peer):
        peer.tools = tools
        with pytest.raises(ManagedError, match="grant_insufficient"):
            ping(client)
    assert peer.connections == [["proof", "whoami", "tools/list"]]


def test_changed_pin_disposes_cached_readiness(spec, monkeypatch):
    from agent_bus_mcp import _paths

    with listener(spec, monkeypatch) as (client, peer):
        ping(client)
        pin = _paths.role_paths(spec.root, SEAT, "seat")[2]
        old = io.load(pin)
        data = io.read(pin)
        data["bik_gen"] = 2
        io.persist(pin, data)
        with pytest.raises(ManagedError, match="credential_generation_incoherent"):
            ping(client)
        assert client.state == "unproven"
        io.replace(pin, old)
        ping(client)
        io.replace(pin, old)
        ping(client)
    assert peer.connections == [["proof", "whoami", "tools/list", "ping"]] * 3


def test_deadline_absolute(spec, monkeypatch):
    with listener(spec, monkeypatch, fault="silent") as (client, peer):
        start = time.monotonic()
        with pytest.raises(ManagedError, match="listener_unverified"):
            client.request(deadline=wire.Deadline(0.5))
        assert 0.45 <= time.monotonic() - start < 1.5
    assert peer.connections == [["proof"]]


@pytest.mark.parametrize("role", ["seat", "poller", "wake-controller", "service"])
def test_local_anchor_no_network(spec, monkeypatch, role):
    with listener(spec, monkeypatch, role) as (client, peer):
        for anchor in ("seat-b", "", None):
            if anchor is None:
                monkeypatch.delenv("AGENT_BUS_SEAT")
            else:
                monkeypatch.setenv("AGENT_BUS_SEAT", anchor)
            with pytest.raises(ManagedError, match="credential_generation_incoherent"):
                ping(client)
    assert not peer.connections


def test_ipv6_literal_no_dns(spec, monkeypatch):
    with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as sock:
        sock.bind(("::1", 0))
        sock.listen()
        files = setup_state(spec, monkeypatch, bus=f"[::1]:{sock.getsockname()[1]}")
        peer = Peer(sock, spec.root, "seat", None)
        peer.canary = io.load(files[0]).split(b".")[1]
        worker = threading.Thread(target=peer.run, daemon=True)
        worker.start()
        try:

            def no_dns(*args, **kwargs):
                pytest.fail("unexpected resolver call")

            monkeypatch.setattr(socket, "getaddrinfo", no_dns)
            with http.ManagedClient(spec.root, SEAT) as client:
                ping(client)
        finally:
            peer.stop.set()
            worker.join(5)
    assert not peer.errors and peer.connections == [["proof", "whoami", "tools/list", "ping"]]


def test_gate_canary_control():
    marker = secrets.token_hex(16).encode()
    left, right = socket.socketpair()
    with left, right, right.makefile("rb") as f:
        left.sendall(
            b"POST /listener-proof HTTP/1.1\r\nX-Test: "
            + marker
            + b"\r\nContent-Length: 2\r\n\r\n{}"
        )
        with pytest.raises(AssertionError):
            receive(f, marker)


@pytest.mark.parametrize(
    "status,reason",
    [
        (401, "unauthorized"),
        (403, "forbidden"),
        (429, "upstream_rate_limited"),
        (503, "upstream_unavailable"),
    ],
)
def test_http_refusal(spec, monkeypatch, status, reason):
    with listener(spec, monkeypatch) as (client, peer):
        monkeypatch.setattr(peer, "mcp", lambda *_: response(b"{}", status))
        with pytest.raises(ManagedError, match=reason) as exc:
            ping(client)
        assert exc.value.outcome is None and len(peer.connections) == 1


def test_local_timeout_params_and_identical_profile(spec, monkeypatch):
    with listener(spec, monkeypatch) as (client, peer):
        with pytest.raises(ManagedError, match="request_timeout"):
            client.request(deadline=http.Deadline(end=0.001))
        with pytest.raises(ManagedError, match="invalid_request"):
            client.request(dict(jsonrpc="2.0", id=1, method="tools/call", params=[]))
        assert not peer.connections
        ping(client)
        profile = spec.root / "profile.json"
        io.replace(profile, io.load(profile))
        ping(client)
        assert len(peer.connections) == 1
