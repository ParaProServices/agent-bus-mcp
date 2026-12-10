"""Validate the documented fx (Vercel Labs) MCP harness config template."""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import urlparse

REPO_ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH = REPO_ROOT / "docs" / "harnesses" / "fx" / "mcp.json"
README_PATH = REPO_ROOT / "docs" / "harnesses" / "fx" / "README.md"


def test_fx_config_template_is_valid_loopback_mcp() -> None:
    data = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
    server = data["mcpServers"]["agent-bus"]
    assert server["type"] == "http"
    assert "command" not in server
    parsed = urlparse(server["url"])
    assert parsed.scheme == "http"
    assert parsed.hostname in {"127.0.0.1", "localhost", "::1"}
    assert parsed.path == "/mcp"
    assert "headers" not in server


def test_fx_readme_documents_roundtrip_and_v01_scope() -> None:
    text = README_PATH.read_text(encoding="utf-8")
    for token in (
        "send_message",
        "read_inbox",
        "ack_message",
        "agent-bus-exit-wake",
        "fx mcp show",
        "127.0.0.1",
        "v0.1",
    ):
        assert token in text
