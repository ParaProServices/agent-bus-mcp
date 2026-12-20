# SPDX-License-Identifier: Apache-2.0
"""Enrollment and legacy registry interoperability."""

import os
import time

import pytest

from agent_bus_mcp import _enrollment as en
from agent_bus_mcp import _paths as paths
from agent_bus_mcp import _private_io as io
from agent_bus_mcp import auth_admin, auth_client, auth_server
from agent_bus_mcp._errors import ManagedError

SEAT = "seat-a"


def setup(spec, seat=SEAT, **kwargs):
    return en.setup(spec, seat=seat, offline=True, apply=True, **kwargs)


def records(spec):
    return io.decode(io.load(spec.root / "auth/auth_keys.json"))["keys"]


def test_owner_only(spec, monkeypatch):
    assert en.setup(spec, seat=SEAT)["planned"] and not spec.root.exists()
    setup(spec)
    monkeypatch.setattr(paths, "owner", lambda: "different")
    with pytest.raises(ManagedError):
        setup(spec)


@pytest.mark.parametrize(
    "role", ["seat", "interactive", "cli", "poller", "wake-controller", "service"]
)
def test_roles_and_adopt(spec, role):
    kw = dict(role=role)
    if role == "service":
        kw.update(expires_in="1d", tools=["whoami", "ping"])
    assert setup(spec, **kw)["changed"]
    assert not setup(spec, **kw)["changed"]
    row = io.read(spec.root / "profile.json")["seats"][0]
    (record,) = records(spec)
    paths.verify_bundle(spec.root, row, record)
    assert record["roles"] == record["allowed_channels"] == []
    root = spec.root
    src = io.private(root / "source")
    stem = "service" if role == "service" else "bus"
    tok, side, _ = paths.role_paths(root, SEAT, role)
    io.create(src / (stem + ".token"), io.load(tok))
    io.create(src / (stem + ".seat.json"), io.load(side))
    other = en.bootstrap.Spec(root.parent / "new", spec.bus)
    en.bootstrap.ensure_initialized(other, True)
    io.replace(other.root / "auth/auth_keys.json", io.load(root / "auth/auth_keys.json"))
    if role == "poller":
        setup(other, expires_in="1d")
        with pytest.raises(ManagedError, match="mint_refused"):
            setup(other, adopt=src, **kw)
        setup(other, remove=True)
        io.replace(other.root / "auth/auth_keys.json", io.load(root / "auth/auth_keys.json"))
    assert setup(other, adopt=src, **kw)["changed"]
    assert records(other) == [record]
    assert io.read(other.root / f"ownership/{SEAT}.{row['role']}.json")["adopted"]
    setup(other, role=role, remove=True)
    assert (src / (stem + ".token")).exists()


def test_poller_d817(spec):
    setup(spec, expires_in="1d")
    with pytest.raises(ManagedError, match="mint_refused") as caught:
        setup(spec, role="poller")
    assert caught.value.exit_code == 2
    setup(spec, role="poller", expires_in="1d")
    with pytest.raises(ManagedError):
        setup(spec, role="wake-controller", expires_in="1h")


def test_boundaries():
    now = time.time()
    limit = now + 30 * 86400

    def overlap(old, new, count=1, scope="bus"):
        return auth_admin._check_overlap_and_scope(
            records=[dict(seat=SEAT, scope=scope, expires_at=old)] * count,
            seat=SEAT,
            scope="bus",
            now=now,
            new_expires_at=new,
        )

    assert overlap(None, limit) and overlap(limit, None)
    assert not overlap(now - 1, None)
    for args in [
        (None, limit + 1),
        (limit + 1, None),
        (limit, limit, 2),
        (limit, limit, 1, "service"),
    ]:
        with pytest.raises(ValueError):
            overlap(*args)


def test_registry_commit(spec, monkeypatch):
    en.bootstrap.ensure_initialized(spec, True)
    reg = spec.root / "auth/auth_keys.json"
    move = io.move

    def uncertain(src, dst, **kw):
        move(src, dst, **kw)
        if dst == reg:
            raise OSError

    with monkeypatch.context() as m:
        m.setattr(io, "move", uncertain)
        with pytest.raises(ManagedError, match="registry_committed_sync_uncertain"):
            setup(spec)
    before = records(spec)
    assert len(before) == 1 and setup(spec)["changed"]
    assert records(spec) == before and not setup(spec)["changed"]


def test_removal_restart(spec, monkeypatch):
    setup(spec)
    token = paths.role_paths(spec.root, SEAT, "seat")[0]
    extra = token.parent / "unowned"
    io.create(extra, b"keep")
    remove = io.remove

    def crash(p):
        remove(p)
        if p == token:
            raise InterruptedError

    with monkeypatch.context() as m:
        m.setattr(io, "remove", crash)
        with pytest.raises(InterruptedError):
            setup(spec, remove=True)
    assert records(spec)[0]["revoked_at"]
    assert setup(spec, remove=True)["removed"]
    assert not setup(spec, remove=True)["changed"]
    assert io.load(extra) == b"keep"


def test_outside_sentinel(spec):
    setup(spec)
    token = paths.role_paths(spec.root, SEAT, "seat")[0]
    sentinel = spec.root.parent / "sentinel"
    io.create(sentinel, b"preserve")
    token.unlink()
    os.link(sentinel, token)
    with pytest.raises((ManagedError, OSError)):
        setup(spec)
    assert sentinel.read_bytes() == b"preserve"


def test_windows_acl_interop(spec):
    setup(spec)
    root = spec.root
    auth_server.AuthKeyStore.read_records(root / "auth/auth_keys.json")
    for p in paths.role_paths(root, SEAT, "seat"):
        if os.name == "nt":
            auth_client.verify_windows_protected_path(p)
            auth_client.protect_windows_path(p)
            assert io.load(p)
        else:
            assert p.stat().st_mode & 0o777 == 0o600
            assert p.parent.stat().st_mode & 0o777 == 0o700


def test_online_anchor_before_apply(spec, monkeypatch):
    monkeypatch.delenv("AGENT_BUS_SEAT", raising=False)
    with pytest.raises(ManagedError, match="anchor_mismatch"):
        en.setup(spec, seat=SEAT, apply=True)
    assert not spec.root.exists()


@pytest.mark.parametrize(
    "leaf", ["seat.token", "seat.json", "seat.pin", "seat-a.seat.json", "profile.json"]
)
def test_stage_restart(spec, monkeypatch, leaf):
    en.bootstrap.ensure_initialized(spec, True)
    move = io.move

    def fail(src, dst, **kw):
        move(src, dst, **kw)
        if dst.name == leaf:
            raise InterruptedError

    with monkeypatch.context() as m:
        m.setattr(io, "move", fail)
        with pytest.raises(InterruptedError):
            setup(spec)
    setup(spec)
    assert len(records(spec)) == 1 and not setup(spec)["changed"]
