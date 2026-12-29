# SPDX-License-Identifier: Apache-2.0
"""Cross-process managed listener, storage and credential publication barriers."""

import asyncio
import json
import logging
import os
import signal
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import warnings
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from dataclasses import replace
from functools import partial
from pathlib import Path

import pytest

from agent_bus_mcp import _enrollment, auth_server, doctor, proxy
from agent_bus_mcp import _generation as keys
from agent_bus_mcp import _h11_admission as h11
from agent_bus_mcp import _listener as listener
from agent_bus_mcp import _managed_http as http
from agent_bus_mcp import _private_io as io
from agent_bus_mcp import _write_admission as admission

SEAT = "seat-a"
clock = time.perf_counter


def test_unbound_admission_rejects_operations_before_touching_storage():
    policy = admission.WriteAdmission()
    assert not hasattr(policy, "root")
    with pytest.raises(RuntimeError, match="closed bus"):
        policy.run("send_message", lambda: pytest.fail("unbound write"))
    with pytest.raises(RuntimeError, match="unbound bus"):
        policy.shutdown()
    with pytest.raises(admission.RegistryUnavailable, match="registry_unavailable"):
        admission.managed_lookup(object())


def wait_until(condition, timeout=15):
    end = clock() + timeout
    while not condition():
        assert clock() < end
        time.sleep(0.005)


def child(root, schedule):
    profile = io.read(root / "profile.json")
    addr = profile["bus"]
    gate = h11.Admission(h11.AdmissionPolicy(expected_host=addr.encode()))
    policy = admission.WriteAdmission(admission=gate)
    sock = listener.bind_listener(addr)
    bus_kwargs = (
        {"per_key_rate_per_sec": 1000.0, "per_key_burst": 1000.0} if schedule == "load" else {}
    )
    with admission._managed_context(policy):
        bus = auth_server.AuthenticatedBusInstance(
            db_path=root / "bus.db",
            auth_keys_path=root / "auth/auth_keys.json",
            log_dir=root / "audit",
            port=sock.getsockname()[1],
            mode="enforce",
            **bus_kwargs,
        )
    proof = listener.ListenerProof(
        bound=addr,
        bus_epoch=bytes.fromhex(profile["bus_epoch"]),
        generation_key=lambda g: keys.load_generation_view(root).get(g),
        key_is_live=bus.key_store.live_principal,
        admission=gate,
        offload=partial(admission.non_db, bus),
        instance_id=bytes.fromhex(policy.proof_drops.instance_id),
    )
    app = listener.ManagedApp(bus.asgi_app, proof)
    state = dict(requests=[], ticks=[])

    def tick(last):
        now = clock()
        state["ticks"].append([last, now])
        asyncio.get_running_loop().call_later(0.005, tick, now)

    async def measured(scope, receive, send):
        if scope["type"] == "lifespan":
            assert sys.platform != "win32" or isinstance(
                asyncio.get_running_loop(), asyncio.SelectorEventLoop
            )
            tick(clock())
            asyncio.get_running_loop().call_later(0.15, (root / "ready").touch)
        elif scope["type"] == "http":
            state["requests"].append([scope["client"][1], scope["path"]])
        return await app(scope, receive, send)

    if schedule == "sink":
        for _, handler in bus.audit_logger._logger_handlers:
            if handler.baseFilename.endswith("auth-requests.jsonl"):
                def slow(record, emit=handler.emit):
                    if (root / "armed").exists() and not (root / "waiting").exists():
                        (root / "waiting").touch()
                        delay = clock()
                        time.sleep(1.5)
                        state["sink"] = clock() - delay
                    emit(record)

                handler.emit = slow
    if schedule == "sqlite":
        original = bus._conn

        @contextmanager
        def traced():
            with original() as db:

                def trace(sql):
                    if sql == "BEGIN IMMEDIATE" and (root / "armed").exists():
                        (root / "waiting").touch()

                db.set_trace_callback(trace)
                yield db

        bus._conn = traced

    if schedule == "wrap":
        guard = sqlite3.connect(root / "bus.db")
        guard.execute("SELECT COUNT(*) FROM messages").fetchone()

    def shutdown():
        if schedule == "wrap":
            guard.close()
        ok = policy.shutdown()
        state["certified"] = ok and (root / "health/clean_shutdown.json").exists()
        return ok

    logging.getLogger("mcp").setLevel(logging.WARNING)
    code = listener.serve_managed(
        measured, gate, sock, log_level="warning", on_lifespan_shutdown=shutdown
    )
    slots = gate.slots
    state.update(
        deadlines=list(gate.deadlines),
        used=slots.in_use,
        acquired=slots.acquired_total,
        released=slots.released_total,
        underflows=slots.underflows,
    )
    io.persist(root / "measure.json", state)
    bus.close()
    return code


@pytest.fixture
def enrolled(spec, monkeypatch):
    with listener.open_listener("127.0.0.1", 0) as sock:
        spec = replace(spec, bus=listener.bound_authority(sock))
    monkeypatch.setenv("AGENT_BUS_SEAT", SEAT)
    for seat in (SEAT, "seat-b"):
        _enrollment.setup(spec, seat=seat, offline=True, apply=True)
    return spec.root


@contextmanager
def serving(root, schedule):
    (root / "ready").unlink(missing_ok=True)
    env = dict(os.environ, PYTHONPATH=os.pathsep.join(p for p in sys.path if p))
    win = os.name == "nt"
    exe = sys._base_executable if win else sys.executable
    proc = subprocess.Popen(
        [exe, "-B", "-s", __file__, str(root), schedule],
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if win else 0,
    )
    try:
        wait_until(lambda: proc.poll() is not None or (root / "ready").exists(), 45)
        assert proc.poll() is None, proc.communicate()
        yield
        proc.send_signal(signal.CTRL_BREAK_EVENT if win else signal.SIGTERM)
        out, err = proc.communicate(timeout=20)
        assert (proc.returncode, out, err) == (0, b"", b"")
        data = io.read(root / "measure.json")
        assert data["certified"] and data["acquired"] == data["released"] > 0
        assert data["used"] == data["underflows"] == 0
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.communicate()


def send(client, i, body="content"):
    args = dict(to_agent="seat-b", subject="sample", body=body, idempotency_key=f"key-{i}")
    reply = client.request(
        dict(
            jsonrpc="2.0",
            id=i,
            method="tools/call",
            params=dict(name="send_message", arguments=args),
        )
    )
    info = reply["result"]["structuredContent"]
    assert info["ok"] and not info["duplicate"]
    return info["message_id"]


def silent(address):
    with socket.socket() as sock:
        sock.settimeout(5)
        start = clock()
        sock.connect(address)
        data = b""
        while packet := sock.recv(8192):
            data += packet
        eof = clock()
        assert data.startswith(b"HTTP/1.1 408 ")
        return start, eof


@pytest.mark.parametrize("schedule", ["sqlite", "sink"])
def test_live_barrier(enrolled, schedule, monkeypatch):
    root = enrolled
    address = listener.parse_authority(io.read(root / "profile.json")["bus"])
    timings = {}
    original = http._prove

    def measure(conn, creds, deadline):
        begin = clock()
        result = original(conn, creds, deadline)
        timings.update(proof=clock() - begin, port=conn.original.getsockname()[1])
        return result

    with (
        serving(root, schedule),
        ThreadPoolExecutor(4) as pool,
        closing(sqlite3.connect(root / "bus.db")) as db,
        http.ManagedClient(root, SEAT) as a,
        http.ManagedClient(root, SEAT) as b,
        http.ManagedClient(root, SEAT) as probe,
    ):
        a.request()
        b.request()
        monkeypatch.setattr(http, "_prove", measure)
        (root / "armed").touch()
        if schedule == "sqlite":
            db.execute("BEGIN IMMEDIATE")
        start = clock()
        writes = [pool.submit(send, client, n) for n, client in enumerate((a, b), 1)]
        wait_until((root / "waiting").exists, 4)
        timer = pool.submit(silent, address)

        def readiness():
            before = clock()
            result = probe.request()
            timings["ready"] = clock() - before
            return result

        ready = pool.submit(readiness)
        wait_until(lambda: "proof" in timings or ready.done(), 2)
        assert timings["proof"] < 0.2 and not any(f.done() for f in writes)
        begin, eof = timer.result(5)
        if schedule == "sqlite":
            assert db.in_transaction and eof - start < 4
            time.sleep(max(0, start + 4 - clock()))
            db.rollback()
            timings["held"] = clock() - start
        assert ready.result(10)["seat"] == SEAT
        assert len({f.result(10) for f in writes}) == 2
        end = clock()
        assert db.execute("select count(*) from messages").fetchone() == (2,)
        assert db.execute(
            "select count(*) from auth_audit where tool='send_message'"
        ).fetchone() == (2,)
    data = io.read(root / "measure.json")
    assert [path for port, path in data["requests"] if port == timings["port"]] == [
        "/listener-proof",
        "/mcp",
        "/mcp",
    ]
    (fired,) = data["deadlines"]
    if schedule == "sink":
        assert data["sink"] >= 1.5
        timings.update(sink=data["sink"])
    else:
        assert timings["held"] >= 4
    gap = max(after - before for before, after in data["ticks"] if after >= start and before <= end)
    timings.update(callback=fired - begin, eof=eof - begin, gap=gap, slots=data["acquired"])
    print(schedule, json.dumps(timings))
    # A blocked event loop would stall for seconds; shared CI runners pause it for 0.1 to 0.2 s.
    assert 1.8 <= fired - begin <= 2.3 and 1.8 <= eof - begin <= 2.3 and gap < 0.5


def test_restart_live(enrolled, monkeypatch):
    root = enrolled
    with serving(root, "rotate"):
        assert proxy.run(root, SEAT, check=True, identity=lambda: True) == 0
        assert keys.rotate_listener_key(root, target_gen=2)["planned"]
        assert keys.rotate_listener_key(root, target_gen=2, apply=True)["changed"]
        assert proxy.run(root, SEAT, check=True, identity=lambda: True) == 0
        for seat in (SEAT, "seat-b"):
            monkeypatch.setenv("AGENT_BUS_SEAT", seat)
            with http.ManagedClient(root, seat) as old:
                old.request()
                assert old.credentials.generation == 1
            keys.refresh_pin(root, seat=seat, role="seat", apply=True)
            with http.ManagedClient(root, seat) as new:
                new.request()
                assert new.credentials.generation == 2
        keys.retire_listener_key(root, generation=1, apply=True)
        assert list(keys.load_generation_view(root)) == [2]
        monkeypatch.setenv("AGENT_BUS_SEAT", SEAT)
        report = doctor.run(root, SEAT, identity=lambda: True)
        checks = report["checks"]
        assert report["exit"] == 0, checks
        offline = doctor.run(root, SEAT, offline=True, identity=lambda: True)
        assert (
            next(row["status"] for row in offline["checks"] if row["id"] == "storage") == "unknown"
        )
        assert [c["status"] for c in checks if c["id"] in ("proof", "identity", "grants")] == [
            "pass"
        ] * 3
        with http.ManagedClient(root, SEAT) as client:
            send(client, 3)
    with serving(root, "restart"), http.ManagedClient(root, SEAT) as client:
        send(client, 4)


def test_orphan_active_is_not_a_server(enrolled):
    root = enrolled
    io.move(root / "health/clean_shutdown.json", root / "health/active.json")
    with pytest.raises(ValueError, match="unclean"):
        keys.rotate_listener_key(root, apply=True)
    assert not (root / "listener/bik.2").exists()


if __name__ == "__main__":
    raise SystemExit(child(Path(sys.argv[1]), sys.argv[2]))


def test_wal_wrap_new_connections(enrolled):
    from agent_bus_mcp import _schema

    root = enrolled
    salts = set()
    with serving(root, "wrap"):
        with http.ManagedClient(root, SEAT) as client:
            for i in range(50):
                send(client, i + 1, "x" * 60000)
                with (root / "bus.db-wal").open("rb") as wal:
                    salts.add(wal.read(24)[16:24])
        assert len(salts) > 1
        assert _schema.preflight(root / "bus.db") == _schema.SCHEMA_VERSION
        for _ in range(10):
            with http.ManagedClient(root, SEAT) as client:
                client.request()


def fresh_client(root, number, retries):
    """Open one client and return the retries used. Only a proof that ran out of time gets one."""
    failures = []
    while True:
        start = clock()
        try:
            with http.ManagedClient(root, SEAT) as client:
                client.request()
        except http.ManagedError as exc:
            took, detail = clock() - start, getattr(exc, "detail", None)
            failures.append(f"client {number}: {exc.code}, detail={detail}, after {took:.3f} s")
            timed_out = exc.code == "listener_unverified" and detail is None and took >= 1.9
            if not timed_out or len(failures) > retries:
                pytest.fail("; ".join(failures))
            warnings.warn(f"{failures[-1]}; trying again", stacklevel=2)
        else:
            return len(failures)


@pytest.mark.parametrize(
    ("answer", "bad", "attempts", "opens"),
    [(None, 1, 2, True), (None, 2, 2, False), (b"wrong\r\n\r\n", 1, 1, False), (b"", 1, 1, False)],
    ids=["slow-once", "slow-twice", "fast-wrong-answer", "fast-close"],
)
def test_fresh_client_retries_only_a_timeout(enrolled, monkeypatch, answer, bad, attempts, opens):
    prove, calls = http._prove, []

    def reply(server):
        with server.accept()[0] as peer:
            peer.recv(8192)
            peer.sendall(answer)

    with socket.create_server(("127.0.0.1", 0)) as server, ThreadPoolExecutor(1) as pool:

        def redirected(connection, *args):
            calls.append(connection)
            if len(calls) <= bad:
                connection.address = server.getsockname()
                if answer is not None:
                    pool.submit(reply, server)
            return prove(connection, *args)

        monkeypatch.setattr(http, "_prove", redirected)
        with serving(enrolled, "load"):
            if opens:
                with pytest.warns(UserWarning, match="detail=None, after "):
                    assert fresh_client(enrolled, 7, 1) == 1
            else:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    with pytest.raises(pytest.fail.Exception, match="client 7: .*detail=.*after "):
                        fresh_client(enrolled, 7, 1)
            assert len(calls) == attempts
            # serving() wants at least one request that really reached the server.
            calls.extend([None] * bad)
            assert fresh_client(enrolled, 8, 0) == 0


def test_open_under_writes(enrolled, spec):
    from test_v030_proxy import frame, init, session

    stop = threading.Event()
    started = threading.Event()

    def write_loop():
        with http.ManagedClient(enrolled, SEAT) as client:
            count = 0
            while not stop.is_set():
                count += 1
                send(client, count)
                started.set()
                stop.wait(0.1)
            return count

    with serving(enrolled, "load"), ThreadPoolExecutor(1) as pool:
        writer = pool.submit(write_loop)
        try:
            assert started.wait(10)
            frames = [init(), frame(None, "notifications/initialized")]
            frames.extend(frame(i, "tools/call", name="whoami", arguments={}) for i in range(1, 13))
            code, raw = session(spec, frames)
            replies = list(map(json.loads, raw.splitlines()))
            assert code == 0 and len(replies) == 13
            assert all(
                r.get("result", {}).get("structuredContent", {}).get("ok") for r in replies[1:]
            ), replies
            retries = 1
            for number in range(1, 101):
                retries -= fresh_client(enrolled, number, retries)
        finally:
            stop.set()
            assert writer.result() > 1


def test_concurrent_proofs(enrolled):
    root = enrolled
    creds = http.snapshot(root, SEAT, "seat", http.Deadline())
    barrier = threading.Barrier(16, timeout=10)

    def batch():
        barrier.wait()
        for _ in range(5):
            assert len(keys.load_generation_view(root)[1]) == 32
            conn = http._Connection(creds.bound)
            with closing(conn.original):
                assert http._prove(conn, creds, http.Deadline())[1] == creds.kid
        return 5

    with (
        serving(root, "proofs"),
        io.lease(root / ".generation.lock"),
        ThreadPoolExecutor(16) as pool,
    ):
        assert sum(job.result() for job in [pool.submit(batch) for _ in range(16)]) == 80


def test_live_registry(enrolled):
    from agent_bus_mcp import _proof

    root = enrolled
    path = root / "auth/auth_keys.json"
    saved = io.load(path)
    info = path.stat()
    creds = http.snapshot(root, SEAT, "seat", http.Deadline())

    def publish(raw):
        with io.lease(path.with_name(".auth_keys.json.lock")):
            io.replace(path, raw)
            os.utime(path, ns=(info.st_atime_ns, info.st_mtime_ns))

    with serving(root, "registry"):
        with http.ManagedClient(root, SEAT) as client:
            client.request()
        doc = io.decode(saved)
        doc["keys"] = [k for k in doc["keys"] if k["key_id"] != creds.kid]
        publish(io.canonical(doc))
        with (
            http.ManagedClient(root, SEAT) as client,
            pytest.raises(ValueError, match="listener_unverified"),
        ):
            client.request()
        publish(b"{")
        conn = http._Connection(creds.bound)
        with closing(conn.original) as sock:
            sock.settimeout(3)
            conn.connect()
            body = _proof.encode_request(_proof.ProofRequest(creds.kid, 1, os.urandom(32)))
            sock.sendall(http.wire.request_bytes(creds.bound, body))
            assert sock.makefile("rb").readline().startswith(b"HTTP/1.1 503 ")
        publish(saved)
        with http.ManagedClient(root, SEAT) as client:
            client.request()


def test_smoke_bind_race(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parents[1] / "tools"))
    import smoke_v031 as smoke

    addresses = []
    monkeypatch.setattr(smoke, "Fixture", lambda *_: smoke.port())

    def attempt(addr):
        assert not smoke.occupied(addr)
        addresses.append(addr)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", int(addr.split(":")[1])))
            sock.listen()
            assert smoke.occupied(addr)
            if len(addresses) < 3:
                raise smoke.BindRace

    smoke.run_fixture(None, attempt)
    assert len(addresses) == 3
