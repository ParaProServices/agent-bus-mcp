# SPDX-License-Identifier: Apache-2.0
"""Protected owner transactions and managed credential snapshot controls."""

import base64
import hmac
import itertools
import os
import secrets
import sys
import time
from dataclasses import replace
from pathlib import PurePath

import pytest

from agent_bus_mcp import _bootstrap, auth_server
from agent_bus_mcp import _generation as gen
from agent_bus_mcp import _managed_http as client
from agent_bus_mcp import _paths as paths
from agent_bus_mcp import _private_io as io
from agent_bus_mcp._errors import ManagedError

SEAT = "seat-a"


def enrollment(root, role="seat", generation=1):
    token, record, sidecar = auth_server.mint_token(
        seat=SEAT,
        scope="service" if role == "service" else "bus",
        allowed_tools=["whoami", "ping"] if role == "service" else None,
        client_class="interactive" if role == "seat" else role,
        expires_at=time.time() + 3600 if role == "service" else None,
    )
    kid = record["key_id"]
    bik = io.load(root / "listener" / f"bik.{generation}")
    expected = hmac.digest(bik, b"agent-bus/listener-pin/v1\0" + kid.encode(), "sha256")
    assert expected == gen.derive_pin(bik, kid)
    pin = io.canonical(
        dict(v=1, bik_gen=generation, pin=base64.urlsafe_b64encode(expected).decode().rstrip("="))
    )
    profile = io.read(root / "profile.json")
    profile["seats"] = [dict(seat=SEAT, role=role, key_id=kid, bik_gen=generation)]
    return [token.encode(), io.canonical(sidecar), pin, io.canonical(profile)], record


def setup_state(spec, monkeypatch, role="seat", bus=None):
    monkeypatch.setenv("AGENT_BUS_SEAT", SEAT)
    root = spec.root
    _bootstrap.ensure_initialized(replace(spec, bus=bus or spec.bus), True)
    files = (*paths.role_paths(root, SEAT, role), root / "profile.json")
    io.private(files[0].parent)
    data, record = enrollment(root, role)
    for path, raw in zip(files, data, strict=True):
        io.replace(path, raw)
    io.persist(root / "auth/auth_keys.json", dict(version=1, keys=[record]))
    io.persist(
        root / "ownership" / f"{SEAT}.{role}.json",
        dict(
            v=1,
            owner=paths.owner(),
            key_id=record["key_id"],
            role=role,
            seat=SEAT,
            bik_gen=1,
            files={p.relative_to(root).as_posix(): io.digest(p) for p in files[:3]},
            host={"keep": True},
        ),
    )
    return files


def rotate(root, target=2):
    return gen.rotate_listener_key(root, target_gen=target, apply=True)


def refresh(root):
    return gen.refresh_pin(root, seat=SEAT, role="seat", apply=True)


def retire(root, force=False):
    return gen.retire_listener_key(root, generation=1, force=force, apply=True)


@pytest.mark.parametrize("force", [False, True])
def test_coexist_and_force(spec, monkeypatch, force):
    files = setup_state(spec, monkeypatch)
    root = spec.root
    before = gen.load_generation_view(root)
    assert rotate(root)["changed"]
    view = gen.load_generation_view(root)
    assert view[1] == before[1] and len(view[2]) == 32 and 2 not in before
    with pytest.raises(TypeError):
        view[1] = b""
    assert not rotate(root)["changed"]
    with pytest.raises(ManagedError) as conflict:
        retire(root)
    assert conflict.value.exit_code == 5
    with pytest.raises(ManagedError):
        rotate(root, 3)
    if not force:
        refresh(root)
    retire(root, force)
    assert set(gen.load_generation_view(root)) == {2}
    assert not (root / "listener/bik.1").exists()
    if force:
        with pytest.raises(ManagedError, match="credential_generation_incoherent"):
            client.ManagedClient(root, SEAT).request()
        assert refresh(root)["changed"]
    assert not refresh(root)["changed"]
    pin = io.read(files[2])
    assert pin["bik_gen"] == 2
    ownership = io.read(root / f"ownership/{SEAT}.seat.json")
    assert ownership["host"] == {"keep": True}
    assert ownership["files"][files[2].relative_to(root).as_posix()] == io.digest(files[2])


def test_replacement_orders(spec, monkeypatch):
    root = spec.root
    files = setup_state(spec, monkeypatch)
    rotate(root)
    old = [io.load(p) for p in files]
    new, _ = enrollment(root, generation=2)

    def no_connect(conn):
        pytest.fail("network attempt on mixed state")

    monkeypatch.setattr(client._Connection, "connect", no_connect)
    for order in itertools.permutations(range(4)):
        for path, data in zip(files, old, strict=True):
            io.replace(path, data)
        for i in order[:-1]:
            io.replace(files[i], new[i])
            with pytest.raises(ManagedError, match="credential_generation_incoherent"):
                client.ManagedClient(root, SEAT).request()
        io.replace(files[order[-1]], new[order[-1]])
        assert client.snapshot(root, SEAT, "seat", client.Deadline()).generation == 2
    a = client.snapshot(root, SEAT, "seat", client.Deadline())
    io.replace(files[2], old[2])
    io.replace(files[2], new[2])
    assert client.snapshot(root, SEAT, "seat", client.Deadline()).stamp != a.stamp


def test_settle_budget(spec, monkeypatch):
    files = setup_state(spec, monkeypatch)
    original = io.load
    waits = []

    def churn(path):
        raw = original(path)
        if path == files[0]:
            io.replace(path, raw)
        return raw

    monkeypatch.setattr(io, "load", churn)
    monkeypatch.setattr(client.time, "sleep", waits.append)
    with pytest.raises(ManagedError, match="credential_generation_incoherent"):
        client.ManagedClient(spec.root, SEAT).request()
    assert waits == [0.1] * 10
    monkeypatch.setattr(io, "load", original)
    waits.clear()
    pin = io.read(files[2])
    pin["bik_gen"] = False
    io.persist(files[2], pin)
    with pytest.raises(ManagedError, match="credential_generation_incoherent"):
        client.ManagedClient(spec.root, SEAT).request()
    assert not waits


@pytest.mark.parametrize(
    "operation,leaf",
    [
        ("rotate", "generation.json"),
        ("rotate", "bik.2"),
        ("rotate", "profile.json"),
        ("refresh", "seat.pin"),
        ("refresh", SEAT + ".seat.json"),
        ("refresh", "profile.json"),
        ("retire", "profile.json"),
        ("retire", "bik.1"),
        ("retire", "retired-1.json"),
    ],
)
@pytest.mark.parametrize("after", [False, True])
def test_rotation_journal(spec, monkeypatch, operation, leaf, after):
    setup_state(spec, monkeypatch)
    root = spec.root
    if operation != "rotate":
        rotate(root)
    if operation == "retire":
        refresh(root)
    action = {"rotate": rotate, "refresh": refresh, "retire": retire}[operation]
    move, remove = io.move, io.remove

    def interrupt(target, fn, *args, **kwargs):
        if target.name == leaf and not after:
            raise InterruptedError
        fn(*args, **kwargs)
        if target.name == leaf:
            raise InterruptedError

    with monkeypatch.context() as m:
        m.setattr(io, "move", lambda src, dst, **kw: interrupt(dst, move, src, dst, **kw))
        m.setattr(io, "remove", lambda p: interrupt(p, remove, p))
        # Before publication the same step can be interrupted again on resume.
        for _ in range(1 if after else 2):
            with pytest.raises(InterruptedError):
                action(root)
    action(root)
    assert not action(root)["changed"]
    assert not (root / "journal/generation.json").exists()
    assert 2 in gen.load_generation_view(root)


def test_unavailable_generations(spec, monkeypatch):
    setup_state(spec, monkeypatch)
    root = spec.root
    for bad in (True, 1.0, 0, 3, 2**31):
        with pytest.raises(ManagedError):
            rotate(root, bad)
    io.create(root / "listener/bik.2", secrets.token_bytes(32))
    with pytest.raises(ManagedError):
        rotate(root)
    os.unlink(root / "listener/bik.1")
    with pytest.raises((ValueError, OSError)):
        gen.load_generation_view(root)


def test_tenth_wait_converges(spec, monkeypatch):
    files = setup_state(spec, monkeypatch)
    waits = []
    load = io.load

    def replace_while_reading(path):
        raw = load(path)
        if path == files[0] and len(waits) < 10:
            io.replace(path, raw)
        return raw

    monkeypatch.setattr(io, "load", replace_while_reading)
    monkeypatch.setattr(client.time, "sleep", waits.append)
    deadline = client.Deadline()
    assert client.snapshot(spec.root, SEAT, "seat", deadline).generation == 1
    assert waits == [0.1] * 10 and deadline.settle_waits == 0


def test_generation_lock_and_dry_run(spec, monkeypatch):
    setup_state(spec, monkeypatch)
    root = spec.root

    def inventory():
        return {p: (io.digest(p), p.stat().st_mtime_ns) for p in root.rglob("*") if p.is_file()}

    original = inventory()
    assert gen.rotate_listener_key(root)["planned"]
    assert inventory() == original
    for name in (".maintenance.lock", ".generation.lock"):
        with io.lease(root / name), pytest.raises(ManagedError) as caught:
            rotate(root)
        assert caught.value.exit_code == 5
        assert not (root / "listener/bik.2").exists()
    with io.lease(root / ".generation.lock"):
        assert set(gen.load_generation_view(root)) == {1}
    assert rotate(root)["changed"]
    with io.lease(root / "auth/.auth_keys.json.lock"), pytest.raises(ManagedError):
        refresh(root)


def test_rotation_two_process_exits(spec, monkeypatch):
    import subprocess
    import sys

    setup_state(spec, monkeypatch)
    root = spec.root
    for boundary in ("bik.2", "profile.json"):
        child = subprocess.run(
            [sys.executable, __file__, str(root), boundary], timeout=45, check=False
        )
        assert child.returncode == 29
        if boundary == "bik.2":
            assert set(gen.load_generation_view(root)) == {1}
            original = io.digest(root / "listener/bik.2")
            with pytest.raises(ManagedError):
                rotate(root, 3)
        else:
            assert set(gen.load_generation_view(root)) == {1, 2}
    rotate(root)
    assert not rotate(root)["changed"]
    assert original == io.digest(root / "listener/bik.2")


def test_registry_expiry_and_revocation(spec, monkeypatch):
    files = setup_state(spec, monkeypatch)
    rotate(spec.root)
    registry = spec.root / "auth/auth_keys.json"
    raw = io.load(registry)
    before = io.digest(files[2])
    for key in ("revoked_at", "expires_at"):
        value = io.decode(raw)
        value["keys"][0].update(issued_at=1.0)
        value["keys"][0][key] = 2.0
        io.persist(registry, value)
        with pytest.raises(ValueError):
            refresh(spec.root)
        assert before == io.digest(files[2])


def test_no_reuse_at_maximum(spec, monkeypatch):
    setup_state(spec, monkeypatch)
    root = spec.root
    endpoint = 2**31 - 1
    profile = io.read(root / "profile.json")
    profile["listener"]["active_gen"] = endpoint
    profile["seats"][0]["bik_gen"] = endpoint
    io.move(root / "listener/bik.1", root / "listener" / f"bik.{endpoint}")
    io.persist(root / "profile.json", profile)
    assert not rotate(root, endpoint)["changed"]
    with pytest.raises(ManagedError):
        gen.rotate_listener_key(root, apply=True)
    assert not (root / "journal/generation.json").exists()


if __name__ == "__main__":
    import sys
    from pathlib import Path

    move = io.move

    def stop_after(src, dst, **kwargs):
        move(src, dst, **kwargs)
        if dst.name == sys.argv[2]:
            os._exit(29)

    io.move = stop_after
    rotate(Path(sys.argv[1]))


def test_warm_view_revalidates_key(spec, monkeypatch):
    setup_state(spec, monkeypatch)
    root = spec.root
    key = root / "listener/bik.1"
    view = gen.load_generation_view(root)
    assert gen.load_generation_view(root) is view
    io.replace(key, b"bad")
    with pytest.raises(ValueError):
        gen.load_generation_view(root)


@pytest.mark.parametrize("name", ["CON", "nul", "com1.txt", "LPT9", "aux.log"])
def test_reserved_windows_names_are_refused_everywhere(tmp_path, name, monkeypatch):
    if sys.version_info >= (3, 13):
        # Python 3.15 has no PurePath.is_reserved any more.
        monkeypatch.delattr(PurePath, "is_reserved", raising=False)
    with pytest.raises(ManagedError):
        io.safe(tmp_path / name)
    for allowed in ("console", "null", "com", "bus.db"):
        assert io.safe(tmp_path / allowed) == tmp_path / allowed
