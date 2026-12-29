# SPDX-License-Identifier: Apache-2.0
"""Regression checks for inbox pages returned by the bus."""

from pathlib import Path

import pytest
from test_poller import _FakeBus

from agent_bus_mcp import poller


@pytest.mark.parametrize("method", ["read_inbox_ids", "read_broadcast_wake_ids"])
@pytest.mark.parametrize(
    ("reply", "reason"),
    [
        (["invalid"], "a non-object page"),
        ({"agent": "other", "ids": [1]}, "a different inbox"),
        ({"ids": [1, True]}, "malformed ids"),
        ({"ids": [0]}, "malformed ids"),
        ({"ids": "1"}, "malformed ids"),
    ],
)
def test_invalid_page_rejected_without_advancing_cursor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, method: str, reply: object, reason: str
) -> None:
    def page(agent, **kwargs):
        if isinstance(reply, dict):
            return {"ok": True, "agent": agent, "next_since_id": 10, **reply}
        return reply

    client = _FakeBus([])
    monkeypatch.setattr(client, method, page)
    state = poller.PollerState()
    log = tmp_path / "work.log"
    with pytest.raises(ValueError, match=f"{method} .*{reason}"):
        poller.poll_once(
            client=client,
            agent="agent-a",
            state=state,
            log_path=log,
            broadcast_inboxes=("fleet-primary",),
        )
    assert state == poller.PollerState()
    assert not log.exists()
