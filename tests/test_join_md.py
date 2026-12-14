# SPDX-License-Identifier: Apache-2.0
"""Pin every tool name JOIN.md tells a joining agent to call to a tool the server
actually registers, so the onboarding doc cannot silently drift from the real API.

JOIN.md is hand-written prose, not generated from the tool registry. This test extracts
every backtick-quoted ``name(`` call it finds (the convention JOIN.md uses for every tool
mention, e.g. ``` `send_message(to_agent, ...)` ```) and checks each extracted name against
``AuthenticatedBusInstance.tools`` -- the same dict ``_build_mcp`` populates for the live
MCP server (``auth_server.py`` around the ``inst.tools = {...}`` assignment).
"""

from __future__ import annotations

import os
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
JOIN_MD = ROOT / "JOIN.md"

# Matches the convention JOIN.md uses for a tool mention: a backtick, an identifier, then
# an opening paren -- e.g. "`read_inbox(agent, ...)`" or "`list_agents()`". Deliberately not
# anchored to a single section so any tool mention anywhere in the file is pinned.
_TOOL_CALL_RE = re.compile(r"`([a-zA-Z_][a-zA-Z0-9_]*)\(")


def _join_md_tool_names() -> list[str]:
    text = JOIN_MD.read_text(encoding="utf-8")
    return _TOOL_CALL_RE.findall(text)


def _build_fresh_instance(tmp_path: Path, monkeypatch) -> object:
    for key in list(os.environ):
        if key.startswith("AGENT_BUS_"):
            monkeypatch.delenv(key, raising=False)
    db_path = tmp_path / "bus.db"
    monkeypatch.setenv("AGENT_BUS_DB", str(db_path))
    monkeypatch.setenv("AGENT_BUS_HOST", "127.0.0.1")

    from agent_bus_mcp import server

    return server.build_server_instance(
        host="127.0.0.1",
        port=18798,
        db_path=db_path,
        log_dir=tmp_path / "logs",
    )


def test_join_md_exists() -> None:
    assert JOIN_MD.is_file(), "JOIN.md must exist at the repo root"


def test_join_md_mentions_at_least_the_core_tools() -> None:
    """Positive control: fail loudly if the extraction regex stops matching anything."""
    names = set(_join_md_tool_names())
    core = {"send_message", "read_inbox", "ack_message", "complete_message"}
    assert core <= names, (
        f"expected JOIN.md to mention {sorted(core)} as backtick-quoted calls; "
        f"found {sorted(names)}"
    )


def test_every_join_md_tool_name_is_registered(tmp_path: Path, monkeypatch) -> None:
    inst = _build_fresh_instance(tmp_path, monkeypatch)
    registered = set(inst.tools)
    mentioned = _join_md_tool_names()
    assert mentioned, "no `name(...)` tool mentions found in JOIN.md"
    unregistered = sorted({name for name in mentioned if name not in registered})
    assert unregistered == [], (
        f"JOIN.md mentions tool(s) {unregistered} the server does not register "
        f"(registered: {sorted(registered)})"
    )
