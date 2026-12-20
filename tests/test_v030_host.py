# SPDX-License-Identifier: Apache-2.0
"""Attested JSON host updates and durable recovery."""

import os
import sys
from dataclasses import replace
from pathlib import Path

import pytest
from test_v030_enrollment import SEAT, records, setup

from agent_bus_mcp import _enrollment as en
from agent_bus_mcp import _host_config as host
from agent_bus_mcp import _private_io as io
from agent_bus_mcp._errors import ManagedError


@pytest.fixture
def config(spec):
    path = spec.root.parent / "host.json"
    exe = Path(sys.executable).resolve()
    return host.HostConfig(path, exe, io.sha(exe.read_bytes()))


def attest(spec, cfg, seat=SEAT, **kw):
    plan = en.setup(spec, seat=seat, host=cfg, **kw)
    return replace(cfg, confirm_host_closed=True, expected_host_sha256=plan["host_pre_sha256"])


def test_closed_required(spec, config):
    for cfg in (
        config,
        replace(config, confirm_host_closed=True),
        replace(config, expected_host_sha256=io.sha(b"")),
    ):
        with pytest.raises(ManagedError) as err:
            setup(spec, host=cfg)
        assert err.value.exit_code == 5 and not spec.root.exists()


def test_exclusive_path(spec, config):
    cfg = attest(spec, config)
    with io.lease(host.lock_path(config.path)), pytest.raises(ManagedError) as err:
        setup(spec, host=cfg)
    assert err.value.exit_code == 5 and not config.path.exists()
    assert not (spec.root / "ownership/seat-a.seat.json").exists()


@pytest.mark.parametrize("after", [False, True])
def test_canonical_resume(spec, config, monkeypatch, after):
    io.create(config.path, b'{"z":0,"a":"x"}')
    plan = en.setup(spec, seat=SEAT, host=config)
    cfg = attest(spec, config)
    move = io.move

    def crash(src, dst, **kw):
        if dst == cfg.path and not after:
            raise InterruptedError
        move(src, dst, **kw)
        if dst == cfg.path:
            raise InterruptedError

    with monkeypatch.context() as m:
        m.setattr(io, "move", crash)
        with pytest.raises(InterruptedError):
            setup(spec, host=cfg)
    setup(spec, host=cfg)
    assert io.digest(cfg.path) == plan["host_post_sha256"]
    assert not setup(spec, host=attest(spec, config))["changed"]
    assert list(io.decode(io.load(cfg.path))) == ["z", "a", "mcpServers"]
    assert len(records(spec)) == 1


def test_conflict_replan(spec, config, monkeypatch):
    cfg = attest(spec, config)
    io.create(cfg.path, b"{}")
    with pytest.raises(ManagedError, match="host_plan_drift"):
        setup(spec, host=cfg)
    assert not spec.root.exists()
    cfg = attest(spec, config)
    original = io.create

    def interfere(path, data=b""):
        original(path, data)
        if path.name.startswith(".stage-"):
            io.replace(cfg.path, b'{"foreign":true}')

    with monkeypatch.context() as m:
        m.setattr(io, "create", interfere)
        with pytest.raises(ManagedError):
            setup(spec, host=cfg)
    assert io.decode(io.load(cfg.path)) == {"foreign": True}
    fresh = attest(spec, replace(config, host_replan=True))
    setup(spec, host=fresh)
    assert io.decode(io.load(cfg.path))["foreign"]


def test_remove_owned_only(spec, config):
    for seat in [SEAT, "seat-b"]:
        setup(spec, seat, host=attest(spec, config, seat))
    doc = io.decode(io.load(config.path))
    doc["mcpServers"]["agent-bus-seat-a"]["env"] = {}
    io.persist(config.path, doc)
    cfg = attest(spec, config, remove=True)
    with pytest.raises(ManagedError, match="host_entry_conflict"):
        setup(spec, host=cfg, remove=True)
    assert records(spec)[0]["revoked_at"] and io.decode(io.load(cfg.path)) == doc
    assert not setup(spec, remove=True, host=cfg)["changed"]
    setup(spec, "seat-b", remove=True, host=attest(spec, config, "seat-b", remove=True))
    assert list(io.decode(io.load(cfg.path))["mcpServers"]) == ["agent-bus-seat-a"]


@pytest.mark.parametrize(
    "value", ["-0.0", "1.00", "1e0", "1.0000000000000001", "NaN", "Infinity", '1,"n":2']
)
def test_float_fidelity(spec, config, value):
    raw = ('{"n":' + value + "}").encode()
    io.create(config.path, raw)
    with pytest.raises(ManagedError):
        en.setup(spec, seat=SEAT, host=config)
    assert io.load(config.path) == raw and not spec.root.exists()


@pytest.mark.parametrize("point", ["intent", "backup", "before", "after", "owner"])
def test_process_recovery(spec, config, point):
    import subprocess

    cfg = attest(spec, config)
    worker = """
import os,sys
from pathlib import Path
from agent_bus_mcp import _enrollment as en, _host_config as host, _private_io as io
root,path,exe,checkpoint=map(Path,sys.argv[1:5])
cfg=host.HostConfig(path,exe,io.sha(exe.read_bytes()),confirm_host_closed=True,expected_host_sha256=io.sha(b""))
point=sys.argv[5]
def boundary(src,dst,**kw):
    if point=="before" and dst==path:
        os._exit(17)
    move(src,dst,**kw)
    if (point=="intent" and dst.name=="host.json" and dst.parent.name=="journal"
        or point=="after" and dst==path
        or point=="owner" and dst.parent.name=="ownership" and path.exists()):
        os._exit(17)
def saved(p,data=b""):
    create(p,data)
    if point=="backup" and p.name.startswith("host-"):
        os._exit(17)
move,create=io.move,io.create
io.move,io.create=boundary,saved
spec=en.bootstrap.Spec(root,"127.0.0.1:8080",checkpoint,dark_reader_notify="seat-c")
en.setup(spec,seat="seat-a",offline=True,apply=True,host=cfg)
"""
    proc = subprocess.run(
        [
            sys.executable,
            "-c",
            worker,
            spec.root,
            cfg.path,
            cfg.executable,
            spec.audit_checkpoint_dir,
            point,
        ],
        timeout=45,
    )
    assert proc.returncode == 17
    setup(spec, host=cfg)
    assert not setup(spec, host=attest(spec, config))["changed"]
    assert len(list((spec.root / "backups").glob("host-*"))) == 1


def test_plan_drift_control(spec, config, monkeypatch):
    cfg = attest(spec, config)
    with monkeypatch.context() as m:
        counter = iter([True, True, False])
        ordered = host._sorted

        def mutant(entry):
            return ordered(entry) if next(counter, False) else dict(reversed(list(entry.items())))

        m.setattr(host, "_sorted", mutant)
        with pytest.raises(ManagedError, match="host_plan_drift"):
            setup(spec, host=cfg)
    assert not cfg.path.exists()


@pytest.mark.parametrize("kind", ["short", "sync", "sharing"])
def test_stage_failure(spec, config, monkeypatch, kind):
    io.create(config.path, b"{}")
    cfg = attest(spec, config)
    original = io.create

    def fault(p, data=b""):
        if p.name.startswith(".stage-"):
            if kind == "sharing":
                raise PermissionError
            if kind == "sync":
                raise OSError
            data = data[:-1]
        original(p, data)

    with monkeypatch.context() as m:
        m.setattr(io, "create", fault)
        with pytest.raises((OSError, ManagedError)):
            setup(spec, host=cfg)
    assert io.load(cfg.path) == b"{}"
    setup(spec, host=cfg)


def test_inherited_host_permissions(spec, config):
    folder = spec.root.parent / "settings"
    folder.mkdir(mode=0o755)
    path = folder / config.path.name
    path.write_bytes(b'{"keep":true}')
    cfg = replace(config, path=path)

    def security():
        if os.name == "nt":
            import subprocess

            return subprocess.check_output(["icacls", str(path)])
        return path.stat().st_mode

    before = security()
    for remove in (False, True):
        setup(spec, host=attest(spec, cfg, remove=remove), remove=remove)
        assert security() == before and io.decode(path.read_bytes())["keep"]


def test_untrusted_ancestor(spec, config):
    parent = spec.root.parent / "shared"
    folder = parent / "trusted"
    parent.mkdir()
    io.private(folder)
    if os.name == "nt":
        import subprocess

        subprocess.run(
            ["icacls", str(parent), "/grant", "*S-1-1-0:M"], check=True, capture_output=True
        )
    else:
        parent.chmod(0o777)
    with pytest.raises(ManagedError) as exc:
        attest(spec, replace(config, path=folder / "host.json"))
    assert exc.value.exit_code == 2


def test_limits_before_decode(spec, config):
    io.create(config.path, b"?" * (4 * 1024**2 + 1))
    with pytest.raises(ManagedError, match="file_too_large"):
        attest(spec, config)
    with pytest.raises(ManagedError, match="file_too_large"):
        en._records(config.path)
