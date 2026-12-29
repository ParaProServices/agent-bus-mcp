# SPDX-License-Identifier: Apache-2.0
"""Run the documented commands offline against the wheel built by CI."""

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest
from smoke_v031 import frames, port, roundtrip

NAME = "agent-bus-server"
INSTALL = {"pipx": ["pipx", "install", NAME], "uv": ["uv", "tool", "install", NAME]}


def _environment(base, wheels):
    env = {k: v for k, v in os.environ.items() if k.upper() in {
        "PATH", "SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "PATHEXT", "COMSPEC", "TEMP", "TMP",
        "LANG", "LC_ALL",
    }}
    for key in ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_STATE_HOME"):
        env[key] = str(base)
    env.update(
        PYTHONUTF8="1", PYTHONNOUSERSITE="1", PIP_DISABLE_PIP_VERSION_CHECK="1",
        PIP_NO_INDEX="1", PIP_FIND_LINKS=wheels.as_uri(), PIP_CONFIG_FILE=os.devnull,
        PIPX_HOME=str(base / "pipx"), PIPX_BIN_DIR=str(base / "bin"),
        PIPX_DEFAULT_PYTHON=sys.executable, UV_PYTHON=sys.executable,
        UV_OFFLINE="1", UV_FIND_LINKS=wheels.as_uri(), UV_CACHE_DIR=str(base / "cache"),
        UV_TOOL_DIR=str(base / "tools"), UV_TOOL_BIN_DIR=str(base / "bin"),
        PATH=str(base / "bin") + os.pathsep + env["PATH"],
    )
    return env


def _digest(path):
    return hashlib.sha256(path.read_bytes()).digest()


class Installed:
    def __init__(self, base, method):
        wheels = Path(os.environ["AGENT_BUS_TEST_WHEELS"]).resolve(strict=True)
        wheel, = wheels.glob("agent_bus_server-*.whl")
        assert wheel.is_file()
        self.base = base
        self.env = _environment(base, wheels)
        self.root = base / "agent-bus-server/profiles/default"
        if method == "uvx":
            self.program = ["uvx", "--from", NAME, NAME]
        else:
            self.execute(INSTALL[method])
            launcher = shutil.which(NAME, path=str(base / "bin"))
            assert launcher is not None
            self.program = [launcher]

    def execute(self, argv, *, seat=None, data=b"", expected=0):
        env = self.env.copy()
        if seat:
            env["AGENT_BUS_SEAT"] = seat
        run = subprocess.run(argv, cwd=self.base, env=env, capture_output=True, input=data, timeout=90)
        if b"agentbus_" in run.stdout + run.stderr:
            pytest.fail("credential marker in installer or CLI output")
        if run.returncode != expected:
            code = re.search(rb'"error":"([a-z_]{1,64})"', run.stdout)
            reason = code[1].decode("ascii") if code else "no error code"
            pytest.fail(f"{Path(argv[0]).name} exited {run.returncode}, expected {expected} ({reason})")
        return run.stdout

    def cli(self, *args, **kwargs):
        return json.loads(self.execute([*self.program, *args, "--json"], **kwargs))


@pytest.fixture(params=["pipx", "uv", "uvx"])
def app(request):
    parent = os.environ["LOCALAPPDATA"] if os.name == "nt" else None
    with tempfile.TemporaryDirectory(dir=parent) as base:
        yield Installed(Path(base).resolve(), request.param)


def test_installed_quickstart(app):
    address = port()
    setup = ["quickstart", "--seats", "grok,reviewer"]
    fresh = app.cli("status")
    assert fresh["state"] == "missing" and fresh["next_action"] == "quickstart"
    assert fresh["profile"] == "default" and not fresh["profile_exists"] and not app.root.exists()
    plan = app.cli(*setup, "--bus", address, "--dry-run")
    assert plan["planned"] and not plan["changed"] and not app.root.exists()
    start = app.cli(*setup, "--bus", address, "--apply")
    try:
        assert start["running"] and start["changed"] and start["bus"] == address
        auth = {p: _digest(p) for p in (app.root / "auth").rglob("*") if p.is_file()}
        again = app.cli(*setup, "--apply")
        assert again["running"] and not again["changed"] and again["bus"] == address
        assert auth == {p: _digest(p) for p in (app.root / "auth").rglob("*") if p.is_file()}
        status = app.cli("service", "status", "--background")
        assert status["state"] == "running"
        assert app.cli("status")["next_action"] == "choose_seat"
        assert app.cli("proxy", "--check", expected=2)["error"] == "anchor_mismatch"
        assert not app.cli("service", "start", "--background")["changed"]
        for seat in ("grok", "reviewer"):
            live = app.cli("status", seat=seat)
            assert live["running"] and live["background"] and live["seat_enrolled"]
            assert live["seat"] == seat and live["next_action"] == "check"
            assert app.cli("proxy", "--check", seat=seat) == dict(
                v=1, ok=True, ready=True, changed=False, seat=seat,
            )
            assert app.execute([*app.program, "proxy", "--check"], seat=seat) == b""
            use_uvx = app.program[0] == "uvx"
            config = [*app.program, "mcp-config", "--seat", seat]
            if use_uvx:
                config.append("--uvx")
            server = json.loads(app.execute(config))["mcpServers"]["agent-bus"]
            assert server["command"] == ("uvx" if use_uvx else NAME)
            assert server["args"] == [*app.program[1:], "proxy", "--profile", "default"]
            assert server["env"] == {"AGENT_BUS_SEAT": seat}
            roundtrip(app.execute([app.program[0], *server["args"]],
                                  seat=server["env"]["AGENT_BUS_SEAT"], data=frames()), seat)
    finally:
        stop = app.cli("service", "stop", "--background")
    assert stop["clean_stop"] and stop["serve_instance_id"] == status["serve_instance_id"]
    assert not (app.root / "health/serve.stop.request").exists()
    assert app.cli("service", "status", "--background")["state"] == "stopped"
    stopped = app.cli("status", seat="grok")
    assert stopped["state"] == "stopped" and stopped["next_action"] == "start"
    assert not app.cli("service", "stop", "--background")["changed"]
    assert app.cli("proxy", "--check", seat="grok", expected=2)["error"] == "listener_unverified"
