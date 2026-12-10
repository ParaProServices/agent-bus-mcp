"""Validate the documented Amp MCP harness config template."""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import urlparse

REPO_ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH = REPO_ROOT / "docs" / "harnesses" / "amp" / "settings.json"
README_PATH = REPO_ROOT / "docs" / "harnesses" / "amp" / "README.md"


def test_amp_config_template_is_valid_loopback_mcp() -> None:
    data = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    server = data["amp.mcpServers"]["agent-bus"]
    assert "command" not in server
    parsed = urlparse(server["url"])
    assert parsed.scheme == "http"
    assert parsed.hostname in {"127.0.0.1", "localhost"}
    assert parsed.path == "/mcp"
    assert "headers" not in server


def test_amp_readme_documents_setup_and_auth_limitation() -> None:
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
        "v0.1",
    ):
        assert token in text
