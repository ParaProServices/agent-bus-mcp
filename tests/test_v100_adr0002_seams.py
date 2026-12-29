# SPDX-License-Identifier: Apache-2.0
"""Compatibility checks for the authenticated bus facade and its live seams."""

from __future__ import annotations

import ast
import asyncio
import importlib
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

ROOT = Path(__file__).resolve().parents[1]
FACADE = "agent_bus_mcp.auth_server"


def _package_dir() -> Path:
    module_file = importlib.import_module(FACADE).__file__
    assert module_file is not None
    return Path(module_file).resolve().parent
REGISTRATION_ORDER = (
    "whoami",
    "ping",
    "send_message",
    "read_inbox",
    "read_inbox_ids",
    "read_inbox_status",
    "read_broadcast_headers",
    "read_broadcast_wake_ids",
    "get_message",
    "ack_message",
    "complete_message",
    "read_changelog",
    "list_agents",
    "acquire_lease",
    "renew_lease",
    "release_lease",
    "list_leases",
    "search_messages",
    "claim_message",
    "renew_claim",
    "release_claim",
    "publish",
    "poll",
    "read_item_chunk",
    "send_task",
    "get_result",
    "ack_items",
)
FACADE_ORDER = ("whoami", "list_agents", *REGISTRATION_ORDER[21:])
POLLER_ORDER = (
    "whoami",
    "read_inbox_ids",
    "read_inbox_status",
    "read_broadcast_headers",
    "read_broadcast_wake_ids",
)


def test_canonical_module_and_reexport_identity():
    auth = importlib.import_module(FACADE)
    assert auth is sys.modules[FACADE]
    for leaf, names in (
        ("identity", ("Principal", "AuthContext", "_KeyRecord", "_AUTH_CTX")),
        ("keys", ("AuthKeyStore", "AuthRegistrySyncError", "mint_token", "write_auth_keys_file")),
        ("instance", ("AuthenticatedBusInstance", "build_scratch_authenticated_app")),
        ("transport", ("BusAuthMiddleware", "_ScopeFilteredFastMCP")),
    ):
        module = importlib.import_module(f"agent_bus_mcp._bus.{leaf}")
        for name in names:
            assert getattr(auth, name) is getattr(module, name)


@pytest.mark.parametrize(("consumer_name", "count"), [("server", 29), ("web_view", 8)])
def test_existing_imports_match_facade_identity(consumer_name, count):
    auth = importlib.import_module(FACADE)
    consumer = importlib.import_module(f"agent_bus_mcp.{consumer_name}")
    assert consumer.__file__ is not None
    source = Path(consumer.__file__).resolve()
    tree = ast.parse(source.read_bytes())
    imports = [
        node
        for node in ast.walk(tree)
        if isinstance(node, ast.ImportFrom) and node.module == FACADE
    ]
    assert sum(len(node.names) for node in imports) == count
    for node in imports:
        # Include imports used only by type checkers or within a function.
        namespace = {}
        exec(compile(ast.Module(body=[node], type_ignores=[]), str(source), "exec"), namespace)
        for alias in node.names:
            name = alias.asname or alias.name
            expected = getattr(auth, alias.name)
            assert namespace[name] is expected
            if node in tree.body:
                assert vars(consumer)[name] is expected


def test_registration_and_filtered_tool_order(tmp_path):
    auth = importlib.import_module(FACADE)
    inst = auth.AuthenticatedBusInstance(db_path=tmp_path / "bus.db", mode="off")

    async def registered_names():
        mcp = inst._build_mcp()
        assert tuple(inst.tools) == REGISTRATION_ORDER
        tools = await auth.FastMCP.list_tools(mcp)
        assert tuple(t.name for t in tools) == REGISTRATION_ORDER
        status = next(t for t in tools if t.name == "read_inbox_status")
        ids = status.inputSchema["properties"]["ids"]
        assert ids["default"] == [] and ids["type"] == "array"
        assert ids["items"] == {"type": "integer"}
        assert tuple(t.name for t in await mcp.list_tools()) == REGISTRATION_ORDER[:21]
        for scope, tools, expected in (
            ("bus", auth.ALL_SEAT_TOOLS, REGISTRATION_ORDER[:21]),
            ("facade", auth.FACADE_SCOPE_TOOLS, FACADE_ORDER),
            ("service", auth.POLLER_ALLOWED_TOOLS, POLLER_ORDER),
        ):
            assert tools == frozenset(expected)
            principal = auth.Principal(
                principal_id=f"{scope}:seat-a",
                seat="seat-a",
                principal_kind="seat",
                client_class="interactive",
                machine="fleet-primary",
                key_id="key1",
                scope=scope,
                allowed_tools=tools,
            )
            ctx = auth.AuthContext("test", "enforce", "ok", principal, None, None, "POST", "/mcp")
            token = auth._AUTH_CTX.set(ctx)
            try:
                assert tuple(t.name for t in await mcp.list_tools()) == expected
            finally:
                auth._AUTH_CTX.reset(token)

    try:
        asyncio.run(registered_names())
    finally:
        inst.close()


def _exercise_live_seams(import_order, path):
    # Called in a fresh interpreter so pytest collection cannot determine the order.
    assert FACADE not in sys.modules
    if import_order == "leaf-first":
        importlib.import_module("agent_bus_mcp._bus.tools.inbox")
        limits = importlib.import_module("agent_bus_mcp._bus.limits")
        assert FACADE not in sys.modules
        auth = importlib.import_module(FACADE)
    else:
        auth = importlib.import_module(FACADE)
        limits = importlib.import_module("agent_bus_mcp._bus.limits")
    assert limits._AnonymousRejectionTracker is auth._AnonymousRejectionTracker

    inst = auth.AuthenticatedBusInstance(db_path=path / "bus.db", mode="off", read_byte_budget=1000)
    with pytest.MonkeyPatch.context() as mp:
        close = Mock(wraps=inst.middleware.close)
        mp.setattr(inst.middleware, "close", close)
        try:
            _assert_clock_and_instance_seams(auth, inst, mp)
            _assert_framing_and_routing_seams(auth, inst, mp)
            _assert_admin_write_seam(path, mp)
        finally:
            inst.close()
        close.assert_called_once_with()


def _assert_clock_and_instance_seams(auth, inst, mp):
    original_conn = inst._conn
    connection = Mock(wraps=original_conn)
    emit = Mock(wraps=inst.emit_audit_log)
    request = Mock()
    alarm = Mock()
    mp.setattr(inst, "_conn", connection)
    mp.setattr(inst, "emit_audit_log", emit)
    mp.setattr(inst.audit_logger, "log_request", request)
    mp.setattr(inst.audit_logger, "log_alarm", alarm)

    sent = inst.tools["send_message"]("seat-b", "subject", "body", from_agent="seat-a")
    assert sent["ok"]
    message_id = sent["message_id"]
    now = 1_800_000_000.5
    monotonic = time.monotonic() + 100.0
    mp.setattr(
        auth,
        "time",
        SimpleNamespace(time=lambda: now, monotonic=lambda: monotonic, sleep=time.sleep),
    )
    inst.anon_rejections.record(auth_result="missing_token", peer_ip="127.0.0.1")
    assert alarm.call_args.args[0]["ts"] == now
    assert alarm.call_args.args[0]["event"] == "anonymous_auth_rejections_summary"

    assert inst.tools["ack_message"](message_id, agent="seat-b")["newly_acked"] == 1
    assert inst.tools["read_inbox_ids"](agent="seat-b")["ok"]
    assert connection.call_count > 0
    with original_conn() as conn:
        assert (
            conn.execute("SELECT acked_ts FROM messages WHERE id=?", (message_id,)).fetchone()[0]
            == now
        )
        for table in ("presence", "poller_presence"):
            assert (
                conn.execute(
                    f"SELECT last_seen FROM {table} WHERE agent=?", ("seat-b",)
                ).fetchone()[0]
                == now
            )

    # A registered tool emits both request and alarm records through the instance.
    mp.setenv("AGENT_BUS_SECURITY_ALERT_RECIPIENTS", "")
    assert not inst.tools["send_message"]("seat-b", "subject", "body", from_agent="agent-bus")["ok"]
    audit_row = emit.call_args.args[0]
    assert audit_row["tool"] == "send_message"
    assert emit.call_args.kwargs["alarm"] is True
    assert request.call_args.args[0] is alarm.call_args.args[0] is audit_row


def _assert_framing_and_routing_seams(auth, inst, mp):
    routed = "seam-machine"
    with mp.context() as env_patch:
        env_patch.setattr(
            auth, "os", SimpleNamespace(environ={"AGENT_BUS_BROADCAST_INBOXES": routed})
        )
        assert auth._broadcast_inboxes_from_env() == frozenset({routed})
    send = inst.tools["send_message"](
        routed, "[STOP] pause", "message body", from_agent="seat-a", thread="fleet-infra"
    )
    assert send["ok"]
    assert (
        inst.tools["read_broadcast_headers"](agent=routed)["error"]
        == "agent must be a broadcast inbox"
    )
    mp.setattr(auth, "BROADCAST_INBOXES", frozenset({routed}))
    header = inst.tools["read_broadcast_headers"](agent=routed)
    assert [row["id"] for row in header["messages"]] == [send["message_id"]]
    assert inst.tools["read_broadcast_wake_ids"](agent=routed)["ids"] == [send["message_id"]]

    assert inst.tools["read_inbox"](agent=routed)["count"] == 1
    serializer = Mock(return_value=b"x" * 1001)
    mp.setattr(auth, "_mcp_json_bytes", serializer)
    reply = inst.tools["read_inbox"](agent=routed)
    assert reply["error"] == "read_byte_budget_exceeded"
    serializer.assert_called()


def _assert_admin_write_seam(path, mp):
    from agent_bus_mcp import auth_admin

    path = path / "admin"
    auth_admin._ensure_private_directory(path)
    write = Mock(wraps=auth_admin._write_private_file)
    mp.setattr(auth_admin, "_write_private_file", write)
    _, updated = auth_admin._validate_and_mint(
        registry=path / "auth_keys.json",
        records=[],
        seat="seat-a",
        scope="bus",
        client_class=None,
        machine="fleet-primary",
        roles=[],
        allowed_tools=None,
        allowed_threads=None,
        allowed_channels=[],
        allowed_recipients=[],
        expires_at=None,
        output_dir=path / "credentials",
        now=time.time(),
    )
    assert len(updated) == 1
    assert [call.args[0].name for call in write.call_args_list] == ["bus.token", "bus.seat.json"]


@pytest.mark.parametrize("import_order", ["facade-first", "leaf-first"])
def test_live_rebinding_in_both_import_orders(import_order, tmp_path):
    result = subprocess.run(
        [
            sys.executable,
            "-c",
            "import runpy, sys; from pathlib import Path; "
            "runpy.run_path(sys.argv[1])['_exercise_live_seams'](sys.argv[2], Path(sys.argv[3]))",
            str(Path(__file__).resolve()),
            import_order,
            str(tmp_path),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=60,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr


def test_lifespan_close_and_request_context_reset(tmp_path, monkeypatch):
    auth = importlib.import_module(FACADE)
    inst = auth.AuthenticatedBusInstance(db_path=tmp_path / "bus.db", mode="off")
    close = Mock(wraps=inst.middleware.close)
    monkeypatch.setattr(inst.middleware, "close", close)
    original = inst._current_ctx()

    async def inner(scope, receive, send):
        ctx = inst._current_ctx()
        assert ctx is auth._AUTH_CTX.get()
        assert ctx is not original
        assert ctx.http_method == "POST"
        raise RuntimeError("inner failure")

    async def request():
        token = auth._AUTH_CTX.set(original)
        try:
            async with inst.lifespan():
                with pytest.raises(RuntimeError, match="inner failure"):
                    await inst.asgi_app(
                        {
                            "type": "http",
                            "method": "POST",
                            "path": "/mcp",
                            "client": ("127.0.0.1", 12345),
                            "headers": [(b"host", b"127.0.0.1")],
                        },
                        None,
                        None,
                    )
                assert auth._AUTH_CTX.get() is original
        finally:
            auth._AUTH_CTX.reset(token)

    monkeypatch.setattr(inst.middleware, "inner_app", inner)
    try:
        asyncio.run(request())
    finally:
        inst.close()
    close.assert_called_once_with()


def test_leaves_use_module_seams():
    forbidden = {"os": {"getuid", "lstat"}, "sqlite3": {"connect"}, "threading": {"Timer"}}
    leaves = sorted((_package_dir() / "_bus").rglob("*.py"))
    assert leaves, "expected _bus leaf modules inside imported package"
    for path in leaves:
        for node in ast.walk(ast.parse(path.read_bytes())):
            if isinstance(node, ast.ImportFrom):
                assert node.module != "time", (path, node.lineno)
                for alias in node.names:
                    assert alias.name not in forbidden.get(node.module, set()), (path, node.lineno)


def test_production_c901_has_no_exemptions():
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "ruff",
            "check",
            "--isolated",
            "--ignore-noqa",
            "--no-respect-gitignore",
            "--select",
            "C901",
            "--config",
            "lint.mccabe.max-complexity=35",
            str(_package_dir()),
            str(ROOT / "plugins/agent-bus/scripts"),
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
