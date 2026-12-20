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
import time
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
    with admission._managed_context(policy):
        bus = auth_server.AuthenticatedBusInstance(
            db_path=root / "bus.db",
            auth_keys_path=root / "auth/auth_keys.json",
            log_dir=root / "audit",
            port=sock.getsockname()[1],
            mode="enforce",
        )
    proof = listener.ListenerProof(
        bound=addr,
        bus_epoch=bytes.fromhex(profile["bus_epoch"]),
        generation_key=lambda g: keys.load_generation_view(root).get(g),
        key_is_live=bus.key_store.live_principal,
        admission=gate,
        offload=partial(admission.non_db, bus),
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
                emit = handler.emit

                def slow(record):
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

    def shutdown():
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


def send(client, i):
    args = dict(to_agent="seat-b", subject="sample", body="content", idempotency_key=f"key-{i}")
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
    assert 1.8 <= fired - begin <= 2.3 and 1.8 <= eof - begin <= 2.3 and gap < 0.1


def test_restart_live(enrolled, monkeypatch):
    root = enrolled
    with serving(root, "rotate"):
        assert proxy.run(root, SEAT, check=True, identity=lambda: True) == 0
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
        checks = doctor.run(root, SEAT, identity=lambda: True)["checks"]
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
