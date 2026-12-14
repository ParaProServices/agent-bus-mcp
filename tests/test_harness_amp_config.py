# SPDX-License-Identifier: Apache-2.0
"""Validate the documented Amp MCP harness config templates."""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import urlparse

from agent_bus_mcp._credentials import credential_shape

REPO_ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH = REPO_ROOT / "docs" / "harnesses" / "amp" / "settings.json"
KEYED_CONFIG_PATH = REPO_ROOT / "docs" / "harnesses" / "amp" / "settings.keyed.json"
README_PATH = REPO_ROOT / "docs" / "harnesses" / "amp" / "README.md"


def test_amp_config_template_is_valid_loopback_mcp() -> None:
    text = CONFIG_PATH.read_text(encoding="utf-8")
    data = json.loads(text)
    server = data["amp.mcpServers"]["agent-bus"]
    assert "command" not in server
    parsed = urlparse(server["url"])
    assert parsed.scheme == "http"
    assert parsed.hostname in {"127.0.0.1", "localhost"}
    assert parsed.path == "/mcp"
    assert "headers" not in server
    assert credential_shape(text) is None


def test_amp_keyed_template_reads_the_token_from_the_environment() -> None:
    """The keyed template sends the bearer token by reference, never as a literal."""
    text = KEYED_CONFIG_PATH.read_text(encoding="utf-8")
    data = json.loads(text)
    server = data["amp.mcpServers"]["agent-bus"]
    default = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    assert server["url"] == default["amp.mcpServers"]["agent-bus"]["url"]
    assert server["headers"] == {"Authorization": "Bearer ${BUS_BEARER_TOKEN}"}
    assert credential_shape(text) is None
    assert "agentbus_" not in text


def test_amp_readme_documents_setup_auth_and_facade_tools() -> None:
    text = README_PATH.read_text(encoding="utf-8")
    for token in (
        "amp.mcpServers",
        "amp mcp add",
        "amp mcp doctor",
        "send_message",
        "read_inbox",
        "ack_message",
        "agent-bus-exit-wake",
        "amp login",
        "127.0.0.1",
        "401",
        "agent-bus-admin --registry",
        "settings.keyed.json",
        "BUS_BEARER_TOKEN",
        # Current 8-tool facade (7 defaults + opt-in ack_items)
        "whoami",
        "list_agents",
        "publish",
        "poll",
        "read_item_chunk",
        "send_task",
        "get_result",
        "ack_items",
        # Worklist producer prerequisite and fresh unkeyed round-trip dir
        "agent-bus-poller",
        "--token-file",
        "env -u AGENT_BUS_TOKEN_FILE",
        "8765 default, 6601 isolated",
        "env -u AGENT_BUS_AUTH_KEYS",
        "~/.agent-bus-amp-unkeyed",
    ):
        assert token in text
    assert "without bearer authentication" not in text
    assert "v0.1" not in text
    assert "`--settings-file` / `--mcp-config`" not in text
    assert "pass only the inner `amp.mcpServers` server map" in text
    assert "assumes you merged the template into Amp's default settings" in text
    assert "~/.agent-bus-test/bus-6601-amp.db" not in text


def test_amp_readme_handles_exit_wake_return_codes() -> None:
    text = README_PATH.read_text(encoding="utf-8")
    assert "rc=$?" in text
    assert "while :; do" in text
    assert "0|1|6) ;;" in text
    assert '*) echo "[buswake] waiter exited rc=$rc -- stopping" >&2; break ;;' in text
    assert 'if [ "$rc" -eq 2 ] || [ "$rc" -eq 3 ]; then' not in text
    assert '[ "$rc" -eq 0 ] && prev_wake=$out' in text
    assert "[buswake] harness turn failed 3 times -- stopping" in text
    assert "break 2" in text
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
    assert "&& amp" not in text
