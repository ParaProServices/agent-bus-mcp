# SPDX-License-Identifier: Apache-2.0
import os
from dataclasses import replace

import pytest
from _v030_fixtures import BLOCKED, call, initialized, serve

from agent_bus_mcp import _bootstrap as boot
from agent_bus_mcp import _paths as paths
from agent_bus_mcp import _private_io as io
from agent_bus_mcp import auth_client
from agent_bus_mcp._errors import ManagedError


def test_plan_zero_effect(spec):
    assert boot.ensure_initialized(spec, False)["planned"]
    assert not spec.root.exists() and not spec.audit_checkpoint_dir.exists()
    for value in ("CON", "a/b", "..", "Upper"):
        with pytest.raises(ValueError):
            paths.resolve_root(value)


def test_lock_race(spec):
    io.private(spec.root)
    with io.lease(spec.root / ".bootstrap.lock") as stream:
        assert not os.get_inheritable(stream.fileno())
        with pytest.raises(ManagedError) as caught:
            initialized(spec)
        assert caught.value.exit_code == 5
        assert not (spec.root / "bus.db").exists()


def test_publish_last(spec, monkeypatch):
    original = io.persist

    def interrupt(path, obj):
        if path.name == "profile.json":
            assert (spec.root / "health/clean_shutdown.json").exists()
            raise InterruptedError
        original(path, obj)

    with monkeypatch.context() as m:
        m.setattr(io, "persist", interrupt)
        with pytest.raises(InterruptedError):
            initialized(spec)
    assert not (spec.root / "profile.json").exists()
    key = (spec.root / "listener/bik.1").read_bytes()
    assert len(key) == 32
    with pytest.raises(ManagedError):
        initialized(replace(spec, read_byte_budget=8000))
    initialized(spec)
    assert not boot.ensure_initialized(spec, True)["changed"]
    assert key == (spec.root / "listener/bik.1").read_bytes()


def test_genesis_certificate_and_first_serve(spec):
    initialized(spec)
    root = spec.root / "health"
    assert len(io.read(root / "audit-anchor.json")) == 5
    with serve(spec) as bus:
        assert not (root / "clean_shutdown.json").exists()
        assert call(bus)["ok"]
        assert bus.write_admission.shutdown()
    (root / "clean_shutdown.json").unlink()
    with pytest.raises(ValueError):
        initialized(spec)
    with serve(spec) as bus:
        assert call(bus) == BLOCKED


def test_init_setup_same_path(spec):
    spec = replace(spec, security_alert_recipients=["seat-b"], read_byte_budget=32000)
    initialized(spec)
    assert not boot.ensure_initialized(boot.Spec(spec.root), True)["changed"]
    with pytest.raises(ManagedError) as caught:
        initialized(replace(spec, bus="[::1]:8080"))
    assert caught.value.exit_code == 5
    for role, stem in zip(
        ("seat", "poller", "wake-controller", "service"),
        ("seat", "poller", "wake", "service"),
        strict=True,
    ):
        bundle = paths.role_paths(spec.root, "seat-a", role)
        assert bundle[0].name == stem + ".token" and bundle[2].name == stem + ".pin"


def test_private_io(spec):
    io.private(spec.root)
    path = spec.root / "file"
    io.replace(path, b"data")
    if os.name == "nt":
        auth_client.verify_windows_protected_path(path)
    else:
        assert path.stat().st_mode & 0o777 == 0o600
        assert spec.root.stat().st_mode & 0o777 == 0o700
        link = spec.root / "link"
        link.symlink_to(path)
        with pytest.raises((OSError, ValueError)):
            io.replace(link, b"bad")
        path.chmod(0o644)
        with pytest.raises(ValueError):
            io.load(path)
        path.chmod(0o600)
    (spec.root / "alias").hardlink_to(path)
    with pytest.raises(ValueError):
        io.load(path)
    for blob in (b'{"n":0,"n":1}', b'{"n":NaN}', b"1e999"):
        with pytest.raises(ValueError):
            io.decode(blob)


def test_exit_contract():
    from agent_bus_mcp._errors import Exit

    assert (
        Exit.OK,
        Exit.OPERATION,
        Exit.REFUSED,
        Exit.OWNER_LOST,
        Exit.UNKNOWN,
        Exit.CONFLICT,
    ) == tuple(range(6))


@pytest.mark.parametrize(
    "leaf", ["bik.1", "audit-anchor.json", "checkpoint-head.json", "clean_shutdown.json"]
)
def test_partial_genesis(spec, monkeypatch, leaf):
    move = io.move

    def stop(src, dst, **kwargs):
        move(src, dst, **kwargs)
        if dst.name == leaf:
            raise InterruptedError

    with monkeypatch.context() as m:
        m.setattr(io, "move", stop)
        with pytest.raises(InterruptedError):
            initialized(spec)
    key = io.load(spec.root / "listener/bik.1")
    initialized(spec)
    assert io.load(spec.root / "listener/bik.1") == key
    with serve(spec) as bus:
        assert call(bus)["ok"]
