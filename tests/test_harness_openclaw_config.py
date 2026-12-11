# SPDX-License-Identifier: Apache-2.0
"""Validate the documented OpenClaw MCP harness config template."""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import urlparse

from agent_bus_mcp._credentials import credential_shape

REPO_ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH = REPO_ROOT / "docs" / "harnesses" / "openclaw" / "openclaw.json"
KEYED_CONFIG_PATH = REPO_ROOT / "docs" / "harnesses" / "openclaw" / "openclaw.keyed.json"
README_PATH = REPO_ROOT / "docs" / "harnesses" / "openclaw" / "README.md"


def test_openclaw_config_template_is_valid_loopback_mcp() -> None:
    data = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    server = data["mcp"]["servers"]["agent-bus"]
    assert server["transport"] == "streamable-http"
    assert server["enabled"] is True
    parsed = urlparse(server["url"])
    assert parsed.scheme == "http"
    assert parsed.hostname in {"127.0.0.1", "localhost"}
    assert parsed.path == "/mcp"
    assert "headers" not in server
    assert credential_shape(CONFIG_PATH.read_text(encoding="utf-8")) is None


def test_openclaw_keyed_template_reads_the_token_from_the_environment() -> None:
    """The keyed template sends the bearer token by reference, never as a literal."""
    text = KEYED_CONFIG_PATH.read_text(encoding="utf-8")
    data = json.loads(text)
    server = data["mcp"]["servers"]["agent-bus"]
    default = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    assert server["url"] == default["mcp"]["servers"]["agent-bus"]["url"]
    assert server["headers"] == {"Authorization": "Bearer ${BUS_BEARER_TOKEN}"}
    assert credential_shape(text) is None
    assert "agentbus_" not in text


def test_openclaw_readme_documents_roundtrip_and_auth_scope() -> None:
    text = README_PATH.read_text(encoding="utf-8")
    for token in (
        "send_message",
        "read_inbox",
        "ack_message",
        "agent-bus-exit-wake",
        "openclaw mcp probe",
        "127.0.0.1",
        "Authentication scope",
        "401",
        "agent-bus-admin --registry",
        "openclaw.keyed.json",
        "BUS_BEARER_TOKEN",
        "mkdir -p /tmp/openclaw-proof",
    ):
        assert token in text
    assert "without bearer authentication" not in text
    assert "v0.1" not in text


def test_openclaw_readme_handles_exit_wake_return_codes() -> None:
    text = README_PATH.read_text(encoding="utf-8")
    assert "rc=$?" in text
    assert "while :; do" in text
    # Round 3 (#30): only 0/1/6 run a turn; every other code, including an
    # undocumented one such as bash's 127, ends the loop.
    assert "0|1|6) ;;" in text
    assert '*) echo "[buswake] waiter exited rc=$rc -- stopping" >&2; break ;;' in text
    assert 'if [ "$rc" -eq 2 ] || [ "$rc" -eq 3 ]; then' not in text
    # prev_wake advances only after a successful turn.
    assert '[ "$rc" -eq 0 ] && prev_wake=$out' in text
    # Round 4 (#30): a failed turn is retried in place, at most three
    # attempts, because the waiter has usually consumed the wake already.
    assert "[buswake] harness turn failed 3 times -- stopping" in text
    assert "break 2" in text
    assert "a failed turn is retried on the replay" not in text
    assert "done\n```" in text
    assert "src/agent_bus_mcp/exit_wake.py" in text
    assert "4 h" in text
    assert "mean stop without relaunching" not in text
    assert "without billing idle polling turns" not in text
    assert "&& opencode" not in text
    assert "&& openclaw" not in text
    assert "&& omp" not in text
    assert "&& fx" not in text
    assert "&& echo" not in text
