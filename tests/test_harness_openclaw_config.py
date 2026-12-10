"""Validate the documented OpenClaw MCP harness config template."""

from __future__ import annotations

import json
from pathlib import Path
from urllib.parse import urlparse

REPO_ROOT = Path(__file__).resolve().parents[1]
CONFIG_PATH = REPO_ROOT / "docs" / "harnesses" / "openclaw" / "openclaw.json"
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


def test_openclaw_readme_documents_roundtrip_and_v01_scope() -> None:
    text = README_PATH.read_text(encoding="utf-8")
    for token in (
        "send_message",
        "read_inbox",
        "ack_message",
        "agent-bus-exit-wake",
        "openclaw mcp probe",
        "127.0.0.1",
        "v0.1",
    ):
        assert token in text
