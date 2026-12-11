# SPDX-License-Identifier: Apache-2.0
"""Standalone tests for pre-write credential-shape refusal in agent_bus_mcp.server."""

from __future__ import annotations

import importlib

import pytest


@pytest.fixture
def bus(tmp_path, monkeypatch):
    monkeypatch.setenv("AGENT_BUS_DB", str(tmp_path / "secrets.db"))
    import agent_bus_mcp.server as srv

    return importlib.reload(srv)


@pytest.mark.parametrize(
    "label,payload",
    [
        ("github_pat", "token=" + "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2"),
        ("stripe_live", "key=" + "sk_live_" + "1234567890abcdef1234567890"),
        ("supabase_pat", "token=" + "sbp_" + "0123456789abcdef0123456789abcdef01234567"),
        ("agentbus_token", "agentbus_" + "k001" + "." + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"),
        ("anthropic_key", "sk-ant-" + "api03-ABCDEFGHIJKLMNOPQRSTUVWXYZ012345"),
        ("openai_key", "sk-proj-" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"),
        ("slack_token", "xoxb-" + "1234567890-123456789012-abcdefghijkl"),
        ("aws_access_key", "AKIA" + "IOSFODNN7EXAMPLE"),
        ("private_key_pem", "-----BEGIN RSA PRIVATE KEY-----\nMIIE..."),
        ("postgres_url_pw", "postgresql://admin:Sup3rS3cretPass!@db.example.internal:5432/app"),
    ],
)
def test_send_message_refuses_secret_shapes_before_write(bus, label, payload):
    resp = bus.send_message(
        from_agent="agent-a",
        to_agent="agent-b",
        subject=f"test-{label}",
        body=payload,
    )
    assert resp["ok"] is False, f"Expected refusal for {label}, got {resp}"
    inbox = bus.read_inbox("agent-b", unread_only=False)
    assert inbox["count"] == 0


def test_complete_message_also_refuses_secret_in_result(bus):
    sent = bus.send_message(from_agent="agent-a", to_agent="agent-b", subject="clean", body="ok")
    assert sent["ok"] is True
    bad = bus.complete_message(
        sent["message_id"],
        agent="agent-b",
        result="leaked " + "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2",
    )
    assert bad["ok"] is False


def test_clean_non_secret_engineering_text_is_allowed(bus):
    resp = bus.send_message(
        from_agent="agent-a",
        to_agent="agent-b",
        subject="PR review ready",
        body=(
            "Verified commit 7e2190322fd236985ad8890a53361382444db07a. "
            "Set DATABASE_URL via environment variables (never hardcoded)."
        ),
    )
    assert resp["ok"] is True
