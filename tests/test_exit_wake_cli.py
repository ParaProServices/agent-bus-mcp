# SPDX-License-Identifier: Apache-2.0
"""Interactive ID-only waits have no watcher, log or hook prerequisites."""

import time

import pytest
from test_cli_status import cli_listener
from test_quickstart import run
from test_v030_client import response
from test_v030_generation import SEAT

from agent_bus_mcp import _private_io as io

WAIT = ("exit-wake", "--timeout", "10", "--poll-ms", "50")


def _respond(peer, page):
    peer.tools = ["whoami", "read_inbox_ids"]
    original = peer.mcp

    def reply(name, request):
        if name != "read_inbox_ids":
            return original(name, request)
        assert request["params"]["arguments"] == dict(agent=SEAT, since_id=-1, limit=200)
        data = dict(ok=True, agent=SEAT, ids=[], ts={}, next_since_id=-1)
        data.update(page())
        return response(io.canonical(dict(
            jsonrpc="2.0", id=request["id"], result=dict(structuredContent=data),
        )))

    peer.mcp = reply


def test_interactive_wait_proves_listener_and_emits_only_unread_ids(spec, monkeypatch):
    pages = iter([{}, dict(ids=[3], ts={"3": time.time()}, next_since_id=3, body="untrusted")])
    with cli_listener(spec, monkeypatch) as (peer, exchanges):
        _respond(peer, lambda: next(pages))
        result = run(spec.root, *WAIT)
        assert result == dict(v=1, ok=True, changed=False, seat=SEAT, ids=[3])
        assert not (spec.root / "coordinator").exists()
    assert exchanges() == [["proof", "whoami", "tools/list", "read_inbox_ids", "read_inbox_ids"]]


def test_empty_inbox_has_bounded_wait_and_no_ack(spec, monkeypatch):
    with cli_listener(spec, monkeypatch) as (peer, exchanges):
        _respond(peer, dict)
        failure = run(spec.root, "exit-wake", "--timeout", "1", "--poll-ms", "5000", expected=1)
        assert failure == dict(v=1, ok=False, changed=False, error="wait_timeout")
    assert exchanges() == [["proof", "whoami", "tools/list", "read_inbox_ids"]]


def test_refuse_malformed_page_and_missing_grant(spec, monkeypatch):
    with cli_listener(spec, monkeypatch) as (peer, exchanges):
        _respond(peer, lambda: dict(agent="other", ids=["untrusted"]))
        failure = run(spec.root, *WAIT, expected=1)
        assert failure == dict(v=1, ok=False, changed=False, error="upstream_malformed")
        peer.tools = ["whoami"]
        assert run(spec.root, *WAIT, expected=2)["error"] == "grant_insufficient"
    assert exchanges() == [
        ["proof", "whoami", "tools/list", "read_inbox_ids"],
        ["proof", "whoami", "tools/list"],
    ]


def test_wait_never_infers_identity_or_continues_after_bad_proof(spec, monkeypatch):
    with cli_listener(spec, monkeypatch, fault="tag") as (_, exchanges):
        assert run(spec.root, *WAIT, "--seat", "other", expected=2)["error"] == "anchor_mismatch"
        monkeypatch.delenv("AGENT_BUS_SEAT")
        assert run(spec.root, *WAIT, "--seat", SEAT, expected=2)["error"] == "anchor_mismatch"
        assert not exchanges()
        monkeypatch.setenv("AGENT_BUS_SEAT", SEAT)
        assert run(spec.root, *WAIT, expected=2)["error"] == "listener_unverified"
    assert exchanges() == [["proof"]]


@pytest.mark.parametrize("extra", [
    ["--managed"], ["--status", "--ids", "1"], ["--role", "poller"], ["--owner-pid", "1"],
    ["--owner-start", "1"], ["--seat", ""],
])
def test_reject_mixed_wait_modes(spec, extra):
    assert run(spec.root, *WAIT, *extra, expected=2)["error"] in {"usage_error", "usage_invalid"}
    assert not spec.root.exists()
