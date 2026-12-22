# SPDX-License-Identifier: Apache-2.0
"""Opt-in transport checks and cancellation through the public managed command."""

import json
import os
import signal
import socket
import subprocess
import sys
import threading
import time

import pytest
from test_v030_client import listener, ping, response
from test_v030_generation import SEAT
from test_v031_watch import cli_args, until

from agent_bus_mcp import _managed_http as http
from agent_bus_mcp import _private_io as io
from agent_bus_mcp import _watch_worker as worker
from agent_bus_mcp._errors import ManagedError
from agent_bus_mcp._wire import PerfDeadline


def limit(seconds=4):
    return PerfDeadline(time.perf_counter() + seconds)


def managed(root, role="seat", abort=None):
    return http.ManagedClient(
        root,
        SEAT,
        role,
        verify_registry_snapshot=True,
        abort_controller=abort or http._AbortController(),
    )


def test_prd_1575_transport_abort_and_negative_controls(spec, monkeypatch):
    faults = ("close", 404, "tag", "stale", "redirect", "authority", "forward", "silent", 429, 503)
    from dataclasses import replace

    def isolated(name):
        return replace(
            spec,
            root=spec.root.with_name(name),
            audit_checkpoint_dir=spec.audit_checkpoint_dir.with_name(name + "-audit"),
        )

    for n, fault in enumerate(faults):
        fixture = isolated(f"case-{n}")
        with (
            listener(fixture, monkeypatch, fault=fault) as (_, peer),
            managed(fixture.root) as client,
        ):
            if fault in (429, 503):
                # The listener's overloaded admission path can close its HTTP connection.
                monkeypatch.setattr(
                    peer,
                    "proof",
                    lambda _, status=fault: response(
                        b"{}",
                        status,
                        extra=b"Connection: close\r\n",
                    ),
                )
            with pytest.raises(ManagedError, match="listener_unverified") as caught:
                client.request(deadline=limit())
            assert caught.value.exit_code == 2 and peer.connections == [["proof"]]
            assert worker.transient(caught.value) == (fault in (429, 503))

    fixture = isolated("replacement")
    with listener(fixture, monkeypatch) as (_, peer), managed(fixture.root) as client:
        original_prove = http._prove

        def replace_socket(conn, *args, **kwargs):
            proof = original_prove(conn, *args, **kwargs)
            conn.handle += 1
            return proof

        with monkeypatch.context() as patch:
            patch.setattr(http, "_prove", replace_socket)
            with pytest.raises(ManagedError, match="listener_unverified") as caught:
                client.request(deadline=limit())
        assert caught.value.exit_code == 2 and peer.connections == [["proof"]]

    fixture = isolated("abort")
    with listener(fixture, monkeypatch, fault="silent") as (_, peer):
        abort = http._AbortController()
        outcome = []

        def request():
            with managed(fixture.root, abort=abort) as client:
                try:
                    client.request(deadline=limit())
                except ManagedError as exc:
                    outcome.append(exc)

        thread = threading.Thread(target=request)
        thread.start()
        until(lambda: peer.connections == [["proof"]])
        started = time.perf_counter()
        abort.trigger()
        thread.join(1)
        assert not thread.is_alive()
        assert isinstance(outcome[0], http.OwnerLossAborted) and time.perf_counter() - started < 1
        assert peer.connections == [["proof"]]


@pytest.mark.parametrize("status", [401, 403, "forbidden_tool", "agent_mismatch"])
def test_explicit_refusals_are_permanent(spec, monkeypatch, status):
    with listener(spec, monkeypatch) as (_, peer), managed(spec.root) as client:
        fallback = peer.mcp

        def mcp(name, frame):
            if name != "ping":
                return fallback(name, frame)
            if type(status) is int:
                return response(b"{}", status)
            result = dict(structuredContent=dict(ok=False, error=status))
            return response(io.canonical(dict(jsonrpc="2.0", id=frame["id"], result=result)))

        monkeypatch.setattr(peer, "mcp", mcp)
        with pytest.raises(ManagedError) as caught:
            worker.rpc(client, "ping", {}, limit(), client.abort)
        assert caught.value.exit_code == 2 and not worker.transient(caught.value)


@pytest.mark.parametrize("change", ["allowed_tools", "expires_at", "revoked_at", "machine"])
def test_selected_key_churn_only(spec, monkeypatch, change):
    from agent_bus_mcp.auth_server import mint_token

    with listener(spec, monkeypatch) as (legacy, peer), managed(spec.root) as client:
        client.request(deadline=limit())
        path = spec.root / "auth/auth_keys.json"
        registry = io.read(path)
        registry["keys"].append(mint_token(seat="seat-b")[1])
        io.persist(path, registry)
        assert client.request(deadline=limit())["seat"] == SEAT
        assert peer.connections == [["proof", "whoami", "tools/list"]]
        registry["keys"][0][change] = {
            "allowed_tools": ["whoami"],
            "expires_at": time.time() - 5,
            "revoked_at": time.time() - 5,
            "machine": "fleet-secondary",
        }[change]
        io.persist(path, registry)
        with pytest.raises(ManagedError) as caught:
            client.request(deadline=limit())
        assert caught.value.exit_code == 2 and client.connection is None
        legacy.request()
        assert ping(legacy)["id"] == 9


def test_connect_cancellation_has_owner_priority(spec, monkeypatch):
    with listener(spec, monkeypatch) as (_, peer):
        abort = http._AbortController()
        entered = threading.Event()
        errors = []

        class _WakingSocket(socket.socket):
            def __init__(self):
                super().__init__(socket.AF_INET, socket.SOCK_STREAM)
                self.shut_down = threading.Event()

            def shutdown(self, how):
                self.shut_down.set()
                return super().shutdown(how)

        class ConnectGate:
            """Model a connect syscall that wakes when its socket is shut down."""

            def __init__(self):
                srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                try:
                    srv.bind(("127.0.0.1", 0))
                    srv.listen(1)
                    self.sock = _WakingSocket()
                    self.sock.settimeout(2)
                    self.sock.connect(srv.getsockname())
                    self.peer, _ = srv.accept()
                finally:
                    srv.close()
                self.original = self.sock

            def identity(self):
                return self

            def connect(self):
                entered.set()
                assert self.sock.shut_down.wait(2)
                raise ConnectionRefusedError

        with managed(spec.root, abort=abort) as client:
            creds = client._snapshot(limit())
            conn = ConnectGate()

            def prove():
                try:
                    http._prove(conn, creds, limit(), abort=abort)
                except ManagedError as exc:
                    errors.append(exc)

            thread = threading.Thread(target=prove)
            thread.start()
            try:
                assert entered.wait(2)
                abort.trigger()
                thread.join(1)
                assert len(errors) == 1 and isinstance(errors[0], http.OwnerLossAborted)
            finally:
                conn.peer.close()
                conn.sock.close()
        assert peer.connections == []


def test_listener_proof_rejects_previously_accepted_response(spec, monkeypatch):
    with listener(spec, monkeypatch) as (_, peer):
        original = peer.proof
        replies = []

        def replay(request):
            if not replies:
                replies.append(original(request))
            return replies[0]

        monkeypatch.setattr(peer, "proof", replay)
        with managed(spec.root) as client:
            client.request(deadline=limit())
        with managed(spec.root) as client:
            with pytest.raises(ManagedError, match="listener_unverified") as caught:
                client.request(deadline=limit())
        assert caught.value.exit_code == 2
        assert peer.connections == [["proof", "whoami", "tools/list"], ["proof"]]


def test_legacy_reads_during_unrelated_registry_churn(spec, monkeypatch):
    from agent_bus_mcp.auth_server import mint_token

    with listener(spec, monkeypatch) as (legacy, peer):
        path = spec.root / "auth/auth_keys.json"
        selected = io.read(path)["keys"][0]
        unrelated = mint_token(seat="seat-b")[1]
        first_update = threading.Event()
        done = threading.Event()
        errors = []

        def churn():
            try:
                for i in range(20):
                    if done.is_set():
                        break
                    io.persist(
                        path,
                        dict(
                            version=1, keys=[selected, dict(unrelated, expires_at=time.time() + i)]
                        ),
                    )
                    first_update.set()
                    done.wait(0.01)
            except Exception as exc:
                errors.append(exc)

        thread = threading.Thread(target=churn)
        thread.start()
        try:
            assert first_update.wait(2)
            for _ in range(4):
                assert ping(legacy)["id"] == 9
        finally:
            done.set()
            thread.join(3)
        assert not errors and not thread.is_alive()
        assert peer.connections == [["proof", "whoami", "tools/list", *(["ping"] * 4)]]


@pytest.mark.skipif(sys.platform != "linux", reason="POSIX signal wakeup fd")
def test_sigterm_interrupts_proof_recv_in_cli(spec, monkeypatch):
    from agent_bus_mcp import _tether as tether

    with listener(spec, monkeypatch, role="poller", fault="silent") as (_, peer):
        with subprocess.Popen(
            cli_args(
                spec.root,
                "exit-wake",
                "--managed",
                "--owner-pid",
                str(os.getpid()),
                "--owner-start",
                str(tether.process_birth(os.getpid())),
            ),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        ) as proc:
            try:
                until(lambda: peer.connections == [["proof"]])
                started = time.perf_counter()
                proc.send_signal(signal.SIGTERM)
                out, err = proc.communicate(timeout=1.5)
                assert time.perf_counter() - started < 1.5
                assert proc.returncode == 3, (out, err)
                assert json.loads(out)["error"] == "owner_lost"
                assert peer.connections == [["proof"]]
            finally:
                if proc.poll() is None:
                    proc.kill()
