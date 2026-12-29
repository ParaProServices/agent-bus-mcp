# SPDX-License-Identifier: Apache-2.0
"""Versioned automation results and explicit seat binding on every client launch."""

import json
import re
import socket
from contextlib import contextmanager
from pathlib import Path

import pytest
from test_quickstart import run
from test_v030_client import listener
from test_v030_generation import SEAT
from test_v030_operations import _run_cli

from agent_bus_mcp import _background, _enrollment, _service, cli, proxy
from agent_bus_mcp import _private_io as io
from agent_bus_mcp._bootstrap import Spec
from agent_bus_mcp._errors import Exit, ManagedError


@contextmanager
def cli_listener(spec, monkeypatch, *, fault=None):
    """Match every client connect to a protocol exchange, even on a shared loopback."""
    with listener(spec, monkeypatch, fault=fault) as (_, peer), monkeypatch.context() as context:
        target = peer.sock.getsockname()
        attempts = []
        connect = socket.socket.connect

        def record(sock, address):
            attempts.append(address)
            return connect(sock, address)

        def exchanges():
            # Unrelated TCP opens can leave empty logs. A CLI open without a request
            # must still fail, as must any unexpected request or destination.
            requests = [events for events in peer.connections if events]
            assert attempts == [target] * len(requests)
            return requests

        context.setattr(socket.socket, "connect", record)
        yield peer, exchanges


@pytest.fixture
def home(spec, monkeypatch):
    for key in ("LOCALAPPDATA", "XDG_STATE_HOME"):
        monkeypatch.setenv(key, str(spec.root))
    monkeypatch.delenv("AGENT_BUS_SEAT", raising=False)
    return spec.root / "agent-bus-server/profiles/default"


def test_documented_envelopes_and_exit_codes(home):
    doc = (Path(__file__).parent.parent / "docs/cli-json.md").read_text(encoding="utf-8")
    blocks = re.findall(r"^```json\n(.*?)\n```", doc, re.M | re.S)
    assert len(blocks) == 2
    for cmd, expected, block in zip((["status"], ["proxy", "--check"]), (0, 2), blocks, strict=True):
        code, out, err = _run_cli([*cmd, "--json"])
        assert code == expected and not err and out.count("\n") == 1
        assert json.loads(out) == json.loads(block)
    assert not home.parent.parent.exists()
    assert {int(i) for i in re.findall(r"^\| (\d+) \|", doc, re.M)} == set(Exit)


def test_profile_defaults_in_help_and_fallback():
    for command, flags in cli._SPECS.items():
        if "--profile" in flags:
            rc, out, err = _run_cli([*command.split(":"), "--help"])
            assert rc == 0 and not err and "--profile default" in out
    for group in [[], ["admin"], ["service"]]:
        assert "--profile default" in _run_cli([*group, "--help"])[1]
    assert _service._backend_failure("start", {}, {})[1]["foreground_command"] == (
        "agent-bus-server serve --profile default"
    )


def test_status_actions_without_profile_or_seat_inference(home, monkeypatch):
    _enrollment.setup(Spec(home), seat="grok", apply=True, offline=True)
    before = {p: io.digest(p) for p in home.rglob("*") if p.is_file()}
    stopped = run(home, "status")
    assert stopped["state"] == "stopped" and stopped["running"] is False
    assert stopped["next_action"] == "start" and "service start --background" in stopped["next_command"]
    assert stopped["profile"] is None and "--state-root" in stopped["next_command"]
    assert stopped["profile_exists"] and stopped["seats"] == ["grok"]
    assert stopped["seat"] is None and not stopped["seat_enrolled"]
    monkeypatch.setattr(_background, "observe", lambda *_: {"background_id": "a" * 32})
    online = run(home, "status")
    assert online["running"] and online["background"] and online["state"] == "running"
    assert online["seat"] is None and online["next_action"] == "choose_seat"
    assert "mcp-config --seat SEAT" in online["next_command"]
    monkeypatch.setenv("AGENT_BUS_SEAT", "reviewer")
    missing = run(home, "status")
    assert missing["seat"] == "reviewer" and not missing["seat_enrolled"]
    assert missing["next_action"] == "enroll" and "setup --seat reviewer" in missing["next_command"]
    monkeypatch.setenv("AGENT_BUS_SEAT", "grok")
    ready = run(home, "status")
    assert ready["seat_enrolled"] and ready["next_action"] == "check"
    assert "proxy --check --json" in ready["next_command"]
    assert before == {p: io.digest(p) for p in home.rglob("*") if p.is_file()}


@pytest.mark.parametrize("error,code", [("unclean", 1), ("running_probe_failed", 2), ("running_probe_unavailable", 4)])
def test_unverified_status_preserves_uncertainty(spec, monkeypatch, error, code):
    def fail(*_):
        raise ManagedError(error, code)

    monkeypatch.delenv("AGENT_BUS_SEAT", raising=False)
    _enrollment.setup(spec, seat="grok", apply=True, offline=True)
    monkeypatch.setattr(_background, "observe", fail)
    payload = run(spec.root, "status", expected=code)
    assert payload["running"] is None and payload["state"] == "unverified"
    assert payload["error"] == error and payload["next_action"] == "diagnose"
    assert "doctor --offline --json" in payload["next_command"]


def test_no_anchor_or_configuration_from_invalid_input(spec, monkeypatch):
    monkeypatch.setenv("AGENT_BUS_SEAT", "../invalid")
    assert run(spec.root, "status", expected=2)["seat"] is None
    assert run(spec.root, "mcp-config", expected=2)["error"] == "usage_error"
    assert run(spec.root, "mcp-config", "--seat", "grok", expected=2)["error"] == "profile_missing"
    assert not spec.root.exists()
    io.private(spec.root)
    io.persist(spec.root / "profile.json", {})
    failure = run(spec.root, "status", expected=2)
    assert failure["profile_exists"] and failure["running"] is None and not failure["changed"]


@pytest.mark.parametrize("uvx", [False, True])
def test_offline_config_has_explicit_seat_and_only_public_fields(home, monkeypatch, uvx):
    _enrollment.setup(Spec(home), seat="grok", apply=True, offline=True)
    monkeypatch.setenv("AGENT_BUS_SEAT", "reviewer")
    argv = ["mcp-config", "--seat", "grok"]
    if uvx:
        argv.append("--uvx")
    name = "agent-bus-server"
    args = ["--from", name, name] if uvx else []
    server = dict(command="uvx" if uvx else name, args=args + ["proxy", "--profile", "default"],
                  env={"AGENT_BUS_SEAT": "grok"})
    config = {"mcpServers": {"agent-bus": server}}
    rc, out, err = _run_cli(argv)
    assert not rc and not err and json.loads(out) == config
    assert json.loads(_run_cli([*argv, "--json"])[1]) == dict(v=1, ok=True, changed=False, config=config)
    rooted = run(home, *argv)["config"]["mcpServers"]["agent-bus"]
    assert rooted["args"][-2:] == ["--state-root", str(home)]
    assert run(home, "mcp-config", "--seat", "reviewer", expected=2)["error"] == "seat_not_enrolled"
    io.replace(home / "auth/seats/grok/seat.pin", b"invalid")
    assert "config" not in run(home, *argv, expected=2)


def test_proxy_json_preserves_proof_and_required_grants(spec, monkeypatch):
    with cli_listener(spec, monkeypatch) as (peer, exchanges):
        peer.tools = list(proxy.MANDATORY)
        for anchor in ("", "reviewer"):
            monkeypatch.setenv("AGENT_BUS_SEAT", anchor)
            failure = run(spec.root, "proxy", "--check", "--seat", SEAT, expected=2)
            assert failure == dict(v=1, ok=False, changed=False, error="anchor_mismatch")
        assert not exchanges()
        monkeypatch.setenv("AGENT_BUS_SEAT", SEAT)
        assert run(spec.root, "proxy", "--check") == dict(v=1, ok=True, ready=True, seat=SEAT, changed=False)
        peer.tools = ["whoami"]
        assert run(spec.root, "proxy", "--check", expected=2)["error"] == "grant_insufficient"
    assert exchanges() == [["proof", "whoami", "tools/list"]] * 2
    assert _run_cli(["proxy", "--json"]) == (2, "", "usage_error\n")


def test_proxy_json_fails_closed_without_profile_and_at_identity_guard(home, monkeypatch):
    monkeypatch.setenv("AGENT_BUS_SEAT", "grok")
    failure = run(home, "proxy", "--check", expected=2)
    assert failure["error"] == "credential_generation_incoherent"

    def refuse():
        raise ManagedError("record_mismatch")

    rc, out, err = _run_cli(["proxy", "--check", "--json"], identity=refuse)
    assert rc == 2 and not err and json.loads(out)["error"] == "record_mismatch"
    assert not home.exists()
