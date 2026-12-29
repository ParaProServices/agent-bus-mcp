# SPDX-License-Identifier: Apache-2.0
"""Standalone unit and integration tests for agent_bus_mcp.server."""

from __future__ import annotations

import importlib

import pytest


@pytest.fixture
def bus(tmp_path, monkeypatch):
    """Load agent_bus_mcp.server bound to a fresh temporary SQLite mailbox."""
    db_file = tmp_path / "bus.db"
    monkeypatch.setenv("AGENT_BUS_DB", str(db_file))
    monkeypatch.setenv("AGENT_BUS_HOST", "127.0.0.1")
    monkeypatch.setenv("AGENT_BUS_BROADCAST_INBOXES", "fleet-primary,fleet-secondary")
    monkeypatch.setenv("AGENT_BUS_DARK_READER_NOTIFY", "orchestrator")
    monkeypatch.setenv("AGENT_BUS_READ_BYTE_BUDGET", "24000")

    import agent_bus_mcp.server as srv

    srv = importlib.reload(srv)
    return srv


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (None, 24_000),
        ("invalid", 24_000),
        ("0", 24_000),
        ("-1", 24_000),
        ("1", 1_000),
        ("1000", 1_000),
        ("8192", 8_192),
    ],
)
def test_read_budget_from_env(monkeypatch, raw, expected):
    from agent_bus_mcp._bus.policy import _read_budget_from_env

    key = "AGENT_BUS_READ_BYTE_BUDGET"
    if raw is None:
        monkeypatch.delenv(key, raising=False)
    else:
        monkeypatch.setenv(key, raw)

    assert _read_budget_from_env() == expected


def test_loopback_default_host_and_dns_rebinding_protection(bus, monkeypatch):
    assert bus.HOST == "127.0.0.1"
    assert "fleet-primary" in bus.BROADCAST_INBOXES
    assert "fleet-secondary" in bus.BROADCAST_INBOXES
    ts = bus.mcp.settings.transport_security
    assert ts is not None
    assert ts.enable_dns_rebinding_protection is True

    # Fail closed if auth mode or non-loopback host is requested on unauthenticated CLI
    monkeypatch.setenv("AGENT_BUS_AUTH_MODE", "enforce")
    with pytest.raises(SystemExit, match="AGENT_BUS_AUTH_MODE"):
        bus._validate_runtime_posture()
    monkeypatch.delenv("AGENT_BUS_AUTH_MODE", raising=False)

    monkeypatch.setenv("AGENT_BUS_HOST", "0.0.0.0")
    with pytest.raises(SystemExit, match="non-loopback"):
        bus._validate_runtime_posture()
    monkeypatch.setenv("AGENT_BUS_ALLOW_NON_LOOPBACK", "1")
    with pytest.raises(SystemExit, match="AGENT_BUS_ALLOW_NON_LOOPBACK"):
        bus._validate_runtime_posture()


def test_ping_send_read_ack_complete_roundtrip(bus):
    assert bus.ping("agent-a")["ok"] is True
    assert bus.ping("agent-b")["ok"] is True

    sent = bus.send_message(
        from_agent="agent-a",
        to_agent="agent-b",
        subject="review request",
        body="Please review patch abc123.",
        thread="pr-42",
    )
    assert sent["ok"] is True
    mid = sent["message_id"]

    inbox = bus.read_inbox("agent-b", unread_only=True)
    assert inbox["ok"] is True
    assert inbox["count"] == 1
    assert inbox["messages"][0]["id"] == mid
    assert inbox["messages"][0]["body"] == "Please review patch abc123."

    # Ownership boundary on get_message
    denied = bus.get_message(mid, agent="agent-c")
    assert denied["ok"] is False
    allowed = bus.get_message(mid, agent="agent-b")
    assert allowed["ok"] is True
    assert allowed["message"]["subject"] == "review request"

    # Ack & complete by recipient
    ack = bus.ack_message(mid, agent="agent-b")
    assert ack["ok"] is True
    comp = bus.complete_message(mid, agent="agent-b", result="Approved and merged.")
    assert comp["ok"] is True
    assert comp["completed"] is True


def test_idempotency_key_dedup_and_conflict(bus):
    first = bus.send_message(
        from_agent="agent-a",
        to_agent="agent-b",
        subject="handoff",
        body="payload-1",
        thread="t1",
        idempotency_key="handoff-001",
    )
    assert first["ok"] is True
    assert not first.get("duplicate")

    repeat = bus.send_message(
        from_agent="agent-a",
        to_agent="agent-b",
        subject="handoff",
        body="payload-1",
        thread="t1",
        idempotency_key="handoff-001",
    )
    assert repeat["ok"] is True
    assert repeat["duplicate"] is True
    assert repeat["message_id"] == first["message_id"]

    conflict = bus.send_message(
        from_agent="agent-a",
        to_agent="agent-b",
        subject="handoff",
        body="different-payload",
        thread="t1",
        idempotency_key="handoff-001",
    )
    assert conflict["ok"] is False
    assert conflict["error"] == "idempotency_key_conflict"


def test_id_only_wake_surfaces_never_leak_text(bus):
    sent = bus.send_message(
        from_agent="agent-a",
        to_agent="agent-b",
        subject="SENSITIVE SUBJECT DO NOT EXPOSE",
        body="SENSITIVE BODY DO NOT EXPOSE",
        thread="secret-thread",
    )
    mid = sent["message_id"]

    ids_resp = bus.read_inbox_ids("agent-b")
    assert ids_resp["ok"] is True
    assert mid in ids_resp["ids"]
    serialized = str(ids_resp)
    assert "SENSITIVE SUBJECT" not in serialized
    assert "SENSITIVE BODY" not in serialized
    assert "agent-a" not in serialized

    status_resp = bus.read_inbox_status("agent-b", [mid])
    assert status_resp["ok"] is True
    status_str = str(status_resp)
    assert "SENSITIVE SUBJECT" not in status_str
    assert "SENSITIVE BODY" not in status_str


def test_inbox_status_empty_default_and_explicit_invalid_input(bus):
    expected = {"ok": True, "agent": "agent-b", "rows": [], "missing": []}
    assert bus.read_inbox_status("agent-b") == expected
    assert bus.read_inbox_status("agent-b", [1])["missing"] == [1]
    assert bus.read_inbox_status("agent-b") == expected
    for invalid in (None, "1", [True], (1,)):
        assert bus.read_inbox_status("agent-b", invalid)["ok"] is False


def test_broadcast_rows_cannot_be_globally_acked_or_completed(bus):
    sent = bus.send_message(
        from_agent="orchestrator",
        to_agent="fleet-primary",
        subject="STOP all merges",
        body="Hold merges pending incident triage.",
        thread="fleet-hazards",
    )
    mid = sent["message_id"]

    ack = bus.ack_message(mid, agent="agent-a")
    assert ack["ok"] is False
    assert ack["error"] == "broadcast_row_not_ackable"

    comp = bus.complete_message(mid, agent="agent-a", result="tried")
    assert comp["ok"] is False
    assert comp["error"] == "broadcast_row_not_ackable"

    wake = bus.read_broadcast_wake_ids("fleet-primary")
    assert wake["ok"] is True
    assert mid in wake["ids"]


def test_completion_notice_and_reserved_sender(bus):
    forged = bus.send_message(
        from_agent="agent-bus",
        to_agent="agent-b",
        subject="forged",
        body="nope",
    )
    assert forged["ok"] is False

    sent = bus.send_message(
        from_agent="agent-a",
        to_agent="agent-b",
        subject="task-1",
        body="run checks",
        thread="checks",
        notify_on_complete=True,
    )
    mid = sent["message_id"]
    comp = bus.complete_message(mid, agent="agent-b", result="all green")
    assert comp["ok"] is True

    notices = bus.read_inbox("agent-a", unread_only=True)
    assert notices["count"] == 1
    assert notices["messages"][0]["from_agent"] == "agent-bus"
    assert "all green" in notices["messages"][0]["body"]


def test_read_inbox_byte_budget_truncates_safely(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENT_BUS_DB", str(tmp_path / "budget.db"))
    monkeypatch.setenv("AGENT_BUS_READ_BYTE_BUDGET", "1000")
    import agent_bus_mcp.server as srv

    srv = importlib.reload(srv)
    srv.send_message(from_agent="agent-a", to_agent="agent-b", subject="big-1", body="A" * 1500)
    srv.send_message(from_agent="agent-a", to_agent="agent-b", subject="big-2", body="B" * 1500)

    page = srv.read_inbox("agent-b", unread_only=True)
    assert page["ok"] is True
    assert page["truncated"] is True
    assert page["omitted"] >= 1
    assert page["messages"][0]["body_truncated"] is True


def test_presence_blocked_on_operator_status(bus):
    p = bus.ping(
        "agent-a",
        status="blocked-on-operator",
        status_seconds=600,
    )
    assert p["ok"] is True
    listing = bus.list_agents()
    by_name = {a["agent"]: a for a in listing["agents"]}
    assert by_name["agent-a"]["status"] == "blocked-on-operator"
    assert by_name["agent-a"]["status_remaining_seconds"] > 0
