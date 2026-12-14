# SPDX-License-Identifier: Apache-2.0
"""Pin the claims JOIN.md makes about the bus API to the code, so the onboarding doc cannot
silently drift from the real server.

JOIN.md is hand-written prose, not generated from the tool registry. This test extracts
every tool call it shows -- a backtick-quoted ``name(...)`` in prose (e.g.
``` `send_message(to_agent, ...)` ```) or a ``name(...)`` line inside a fenced code block --
and checks each name against ``AuthenticatedBusInstance.tools`` (the same dict ``_build_mcp``
populates for the live MCP server, ``auth_server.py`` at the ``inst.tools = {...}``
assignment) and each argument name against that tool's signature. The remaining tests pin
specific behavioural claims (inbox ordering, the auth-off ack path, the default broadcast
inboxes, the waiter's exit codes and seat rule) to the code that implements them.
"""

from __future__ import annotations

import inspect
import os
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
JOIN_MD = ROOT / "JOIN.md"

# A tool mention in prose: a backtick, an identifier, a parenthesised argument list, then the
# closing backtick -- e.g. "`read_inbox(agent, ...)`" or "`list_agents()`". The argument list
# may wrap onto the next line. Deliberately not anchored to one section.
_INLINE_CALL_RE = re.compile(r"`([A-Za-z_]\w*)\(([^`]*?)\)`")
# A tool call shown on its own line inside a fenced code block, e.g.
#     read_inbox(agent="<your-seat>")
_FENCED_CALL_RE = re.compile(r"^\s*([A-Za-z_]\w*)\((.*)\)\s*$")
_FENCE_RE = re.compile(r"^```[^\n]*\n(.*?)^```", re.DOTALL | re.MULTILINE)
_IDENT_RE = re.compile(r"^[A-Za-z_]\w*$")


def _join_md_text() -> str:
    return JOIN_MD.read_text(encoding="utf-8")


def _join_md_prose() -> str:
    """JOIN.md with every run of whitespace collapsed, so a pinned phrase may wrap."""
    return " ".join(_join_md_text().split())


def _arg_names(arg_list: str) -> list[str]:
    """Argument names in a shown call: ``a, b=1`` -> ``[a, b]``; ``...`` is skipped."""
    names = []
    for part in arg_list.split(","):
        name = part.split("=", 1)[0].strip()
        if _IDENT_RE.match(name):
            names.append(name)
    return names


def _fenced_calls(text: str) -> list[tuple[str, list[str]]]:
    calls = []
    for block in _FENCE_RE.findall(text):
        for line in block.splitlines():
            m = _FENCED_CALL_RE.match(line)
            if m:
                calls.append((m.group(1), _arg_names(m.group(2))))
    return calls


def _join_md_calls() -> list[tuple[str, list[str]]]:
    text = _join_md_text()
    inline = [(m.group(1), _arg_names(m.group(2))) for m in _INLINE_CALL_RE.finditer(text)]
    return inline + _fenced_calls(text)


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


@pytest.fixture
def inst(tmp_path: Path, monkeypatch):
    """A fresh auth-off bus (no key file, no AGENT_BUS_* env), closed after the test."""
    instance = _build_fresh_instance(tmp_path, monkeypatch)
    try:
        yield instance
    finally:
        instance.close()


def _send(instance, to_agent: str) -> int:
    out = instance.tools["send_message"](
        to_agent=to_agent, subject="s", body="b", from_agent="seat-b"
    )
    assert out["ok"] is True, out
    return out["message_id"]


def test_join_md_exists() -> None:
    assert JOIN_MD.is_file(), "JOIN.md must exist at the repo root"


def test_join_md_mentions_at_least_the_core_tools() -> None:
    """Positive control: fail loudly if the extraction regex stops matching anything."""
    names = {name for name, _ in _join_md_calls()}
    core = {"send_message", "read_inbox", "ack_message", "complete_message"}
    assert core <= names, (
        f"expected JOIN.md to mention {sorted(core)} as calls; found {sorted(names)}"
    )


def test_fenced_examples_are_extracted() -> None:
    """Positive control for the fenced-block extractor: the section-4 example must be seen."""
    fenced = _fenced_calls(_join_md_text())
    assert ("read_inbox", ["agent"]) in fenced, f"fenced calls found: {fenced}"


def test_every_join_md_tool_name_is_registered(inst) -> None:
    registered = set(inst.tools)
    mentioned = [name for name, _ in _join_md_calls()]
    assert mentioned, "no tool calls found in JOIN.md"
    unregistered = sorted({name for name in mentioned if name not in registered})
    assert unregistered == [], (
        f"JOIN.md mentions tool(s) {unregistered} the server does not register "
        f"(registered: {sorted(registered)})"
    )


def test_every_join_md_argument_is_a_real_parameter(inst) -> None:
    bad = []
    for name, args in _join_md_calls():
        params = inspect.signature(inst.tools[name]).parameters
        bad.extend(f"{name}({arg})" for arg in args if arg not in params)
    assert bad == [], f"JOIN.md shows argument(s) the tool does not take: {sorted(set(bad))}"


def test_join_md_names_send_message_required_args(inst) -> None:
    params = inspect.signature(inst.tools["send_message"]).parameters
    required = [n for n, p in params.items() if p.default is inspect.Parameter.empty]
    assert required, "send_message has no required parameters?"
    phrase = ", ".join(f"`{n}`" for n in required[:-1]) + f" and `{required[-1]}` are required"
    assert phrase in _join_md_prose(), f"JOIN.md should say: {phrase}"


def test_join_md_names_the_default_broadcast_inboxes(monkeypatch) -> None:
    monkeypatch.delenv("AGENT_BUS_BROADCAST_INBOXES", raising=False)
    from agent_bus_mcp import auth_server

    defaults = sorted(auth_server._broadcast_inboxes_from_env())
    text = _join_md_text()
    missing = [n for n in defaults if f"`{n}`" not in text]
    assert missing == [], f"JOIN.md does not name default broadcast inbox(es) {missing}"


def test_read_inbox_ordering_matches_join_md(inst) -> None:
    """Default read is newest-first; since_id pages forward oldest-first from that id, so
    paging forward from the newest id of a default read can never reach older unread mail."""
    tools = inst.tools
    ids = [_send(inst, "seat-a") for _ in range(3)]
    first = tools["read_inbox"](agent="seat-a", limit=2)
    assert [m["id"] for m in first["messages"]] == ids[:0:-1]  # newest two, newest first
    forward = tools["read_inbox"](agent="seat-a", since_id=max(ids))
    assert forward["messages"] == []  # ids[0] is unread and unreachable this way
    walked = tools["read_inbox_ids"](agent="seat-a")
    assert walked["ids"] == ids  # oldest first, from the start

    text = _join_md_prose()
    assert "newest first" in text, "JOIN.md must say a default read_inbox is newest first"
    assert "oldest first" in text, "JOIN.md must say since_id / read_inbox_ids page oldest first"


def test_auth_off_ack_is_not_recipient_checked(inst) -> None:
    """With auth off, ack_message updates by id alone; JOIN.md must not promise more."""
    mid = _send(inst, "seat-a")
    out = inst.tools["ack_message"](message_id=mid, agent="seat-c")
    assert out == {"ok": True, "message_id": mid, "newly_acked": 1}
    assert "any caller can ack any non-broadcast message" in _join_md_prose()


def test_join_md_seat_rules_match_the_code() -> None:
    from agent_bus_mcp import auth_server, exit_wake

    text = _join_md_text()
    assert auth_server.SEAT_NAME_RE.pattern in text
    assert exit_wake._SEAT_RE in text


def test_join_md_waiter_exit_codes_match_the_code() -> None:
    from agent_bus_mcp import exit_wake

    text = _join_md_text()
    section = text[text.index("Exit codes") :]
    codes = {
        exit_wake.EXIT_WOKE,
        exit_wake.EXIT_MAX_WAIT,
        exit_wake.EXIT_USAGE,
        exit_wake.EXIT_OWNER_GONE,
        exit_wake.EXIT_WATCHER_DEAD,
        exit_wake.EXIT_HANDOVER,
    }
    missing = sorted(c for c in codes if f"`{c}`" not in section)
    assert missing == [], f"JOIN.md's exit-code list is missing {missing}"
