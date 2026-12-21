# SPDX-License-Identifier: Apache-2.0
"""MCP response serialization and byte accounting."""

from __future__ import annotations

import json
from typing import Any

from agent_bus_mcp._bus import provider


def _mcp_json_bytes(obj: Any) -> bytes:
    """Serialize *obj* identically to FastMCP's text-content JSON block (indent=2)."""
    if provider.auth_server()._pydantic_core is not None:
        return provider.auth_server()._pydantic_core.to_json(obj, fallback=str, indent=2)
    return json.dumps(obj, indent=2, ensure_ascii=False, default=str).encode("utf-8")
