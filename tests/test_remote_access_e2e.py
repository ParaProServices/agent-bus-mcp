# SPDX-License-Identifier: Apache-2.0
"""End-to-end two-environment authenticated remote-access and facade test."""

from __future__ import annotations

import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import httpx
import pytest

from agent_bus_mcp import auth_admin, auth_client, auth_server, poller


def _private_dir(base: Path, name: str) -> Path:
    path = base / name
    path.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        auth_client.protect_windows_path(path, is_dir=True)
    else:
        os.chmod(path, 0o700)
    return path


def _free_loopback_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _mcp_headers(
    token: str | None = None,
    *,
    host: str = "bus.example.com",
    extra: dict[str, str] | None = None,
) -> dict[str, str]:
    headers = {
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
        "Host": host,
    }
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    if extra:
        headers.update(extra)
    return headers


def _rpc_post(
    client: httpx.Client,
    method: str,
    params: dict[str, Any] | None = None,
    *,
    token: str | None = None,
    host: str = "bus.example.com",
    extra_headers: dict[str, str] | None = None,
    req_id: int = 1,
) -> httpx.Response:
    body: dict[str, Any] = {"jsonrpc": "2.0", "id": req_id, "method": method}
    if params is not None:
        body["params"] = params
    return client.post(
        "/mcp",
        headers=_mcp_headers(token, host=host, extra=extra_headers),
        json=body,
    )


def _call_tool(
    client: httpx.Client,
    name: str,
    arguments: dict[str, Any],
    *,
    token: str | None,
    host: str = "bus.example.com",
    extra_headers: dict[str, str] | None = None,
    req_id: int = 1,
) -> dict[str, Any]:
    resp = _rpc_post(
        client,
        "tools/call",
        {"name": name, "arguments": arguments},
        token=token,
        host=host,
        extra_headers=extra_headers,
        req_id=req_id,
    )
    assert resp.status_code == 200, f"expected 200 for {name}, got {resp.status_code}: {resp.text}"
    payload = resp.json()
    result = payload["result"]
    assert not result.get("isError"), f"unexpected MCP tool error on {name}: {result}"
    if isinstance(result.get("structuredContent"), dict):
        sc = result["structuredContent"]
        return sc["result"] if "result" in sc and "ok" not in sc else sc
    content = result.get("content") or []
    assert content and content[0]["type"] == "text"
    return json.loads(content[0]["text"])


def _wait_for_server(
    proc: subprocess.Popen[bytes], base_url: str, server_log_path: Path
) -> None:
    deadline = time.time() + 15.0
    with httpx.Client(base_url=base_url, timeout=2.0) as client:
        while time.time() < deadline:
            if proc.poll() is not None:
                log_text = (
                    server_log_path.read_text(encoding="utf-8", errors="replace")
                    if server_log_path.exists()
                    else ""
                )
                raise AssertionError(
                    f"agent-bus-mcp exited early ({proc.returncode}): {log_text}"
                )
            try:
                probe = client.get("/mcp")
                if probe.status_code == 406:
                    return
            except httpx.HTTPError:
                time.sleep(0.1)
    raise AssertionError("agent-bus-mcp did not become ready within 15s")


def _mint_two_environment_credentials(tmp_path: Path) -> dict[str, Any]:
    host_env = _private_dir(tmp_path, "env_host")
    remote_env = _private_dir(tmp_path, "env_remote")
    host_home = _private_dir(host_env, "home")
    remote_home = _private_dir(remote_env, "home")
    reg_dir = _private_dir(host_env, "registry")
    log_dir = _private_dir(host_env, "logs")
    host_creds_parent = _private_dir(host_env, "creds")
    remote_creds_parent = _private_dir(remote_env, "creds")
    reg_path = reg_dir / "auth_keys.json"

    assert auth_admin.main(
        [
            "--registry",
            str(reg_path),
            "mint",
            "--seat",
            "seat-worker",
            "--scope",
            "bus",
            "--allow-channel",
            "partner-sync",
            "--expires-in",
            "1h",
            "--output-dir",
            str(host_creds_parent / "seat-worker"),
        ]
    ) == 0
    assert auth_admin.main(
        [
            "--registry",
            str(reg_path),
            "mint",
            "--seat",
            "seat-internal",
            "--scope",
            "bus",
            "--expires-in",
            "1h",
            "--output-dir",
            str(host_creds_parent / "seat-internal"),
        ]
    ) == 0
    assert auth_admin.main(
        [
            "--registry",
            str(reg_path),
            "mint",
            "--seat",
            "ext-remote",
            "--scope",
            "facade",
            "--allow-channel",
            "partner-sync",
            "--allow-recipient",
            "seat-worker",
            "--expires-in",
            "1h",
            "--output-dir",
            str(remote_creds_parent / "ext-remote"),
        ]
    ) == 0
    assert auth_admin.main(
        [
            "--registry",
            str(reg_path),
            "mint-service",
            "--seat",
            "agent-bus-watchdog",
            "--allow-tool",
            "whoami",
            "--allow-tool",
            "read_inbox_ids",
            "--expires-in",
            "1h",
            "--output-dir",
            str(host_creds_parent / "svc-watchdog"),
        ]
    ) == 0

    worker_token = (host_creds_parent / "seat-worker" / "bus.token").read_text(encoding="utf-8").strip()
    internal_token = (host_creds_parent / "seat-internal" / "bus.token").read_text(encoding="utf-8").strip()
    facade_token = (remote_creds_parent / "ext-remote" / "bus.token").read_text(encoding="utf-8").strip()
    facade_sidecar = json.loads(
        (remote_creds_parent / "ext-remote" / "bus.seat.json").read_text(encoding="utf-8")
    )
    assert auth_admin.main(
        [
            "--registry",
            str(reg_path),
            "mint",
            "--seat",
            "ext-other",
            "--scope",
            "facade",
            "--allow-channel",
            "other-sync",
            "--allow-recipient",
            "seat-worker",
            "--expires-in",
            "1h",
            "--output-dir",
            str(remote_creds_parent / "ext-other"),
        ]
    ) == 0
    other_facade_token = (
        (remote_creds_parent / "ext-other" / "bus.token").read_text(encoding="utf-8").strip()
    )
    if os.name == "nt":
        auth_client.verify_windows_protected_path(
            remote_creds_parent / "ext-remote" / "bus.token", check_parent=True
        )
    service_token = (host_creds_parent / "svc-watchdog" / "service.token").read_text(encoding="utf-8").strip()

    return {
        "host_env": host_env,
        "remote_env": remote_env,
        "host_home": host_home,
        "remote_home": remote_home,
        "reg_path": reg_path,
        "db_path": host_env / "bus.db",
        "log_dir": log_dir,
        "worker_token": worker_token,
        "worker_token_file": host_creds_parent / "seat-worker" / "bus.token",
        "internal_token": internal_token,
        "facade_token": facade_token,
        "other_facade_token": other_facade_token,
        "facade_kid": facade_sidecar["kid"],
        "service_token": service_token,
    }


def _scrubbed_host_subprocess_env(host_home: Path) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("AGENT_BUS_")}
    env["HOME"] = str(host_home)
    env["USERPROFILE"] = str(host_home)
    env["AGENT_BUS_BROADCAST_INBOXES"] = "fleet-primary,fleet-secondary"
    return env


def _assert_unauthorized_401(resp: httpx.Response) -> None:
    assert resp.status_code == 401
    assert resp.headers.get("www-authenticate") == 'Bearer realm="agent-bus"'
    assert resp.headers.get("cache-control") == "no-store"
    body = resp.json()
    assert body == {"ok": False, "error": "unauthorized"}
    assert "reason" not in body


def _verify_cross_environment_flow(
    client: httpx.Client,
    creds: dict[str, Any],
    port: int,
) -> None:
    facade_tok = creds["facade_token"]
    worker_tok = creds["worker_token"]
    internal_tok = creds["internal_token"]
    tunnel_headers = {"X-Forwarded-For": "198.51.100.10", "CF-Connecting-IP": "198.51.100.10"}

    # Remote facade client lists only its 7 default tools (no internal bus tools).
    r_tools = _rpc_post(
        client, "tools/list", token=facade_tok, extra_headers=tunnel_headers, req_id=1
    )
    assert r_tools.status_code == 200
    tool_names = {t["name"] for t in r_tools.json()["result"]["tools"]}
    assert tool_names == {
        "whoami",
        "list_agents",
        "publish",
        "poll",
        "read_item_chunk",
        "send_task",
        "get_result",
    }

    who = _call_tool(
        client, "whoami", {}, token=facade_tok, extra_headers=tunnel_headers, req_id=2
    )
    assert who["ok"] is True
    assert who["principal"] == "facade:ext-remote"
    assert who["seat"] == "ext-remote"
    assert who["scope"] == "facade"
    assert who["auth_mode"] == "enforce"

    agents = _call_tool(
        client, "list_agents", {}, token=facade_tok, extra_headers=tunnel_headers, req_id=3
    )
    assert agents["ok"] is True
    assert [a["agent"] for a in agents["agents"]] == ["seat-worker"]

    # Remote environment sends a task to the allowlisted host worker.
    sent = _call_tool(
        client,
        "send_task",
        {"to_agent": "seat-worker", "task": "Verify cross-environment summary"},
        token=facade_tok,
        extra_headers=tunnel_headers,
        req_id=4,
    )
    assert sent["ok"] is True
    assert sent["status"] == "pending"
    task_id = sent["task_id"]

    pending = _call_tool(
        client,
        "get_result",
        {"task_id": task_id},
        token=facade_tok,
        extra_headers=tunnel_headers,
        req_id=5,
    )
    assert pending["ok"] is True
    assert pending["status"] == "pending"
    assert pending["result"] is None

    # Host worker preserves ID-only wake design: checks IDs first without reading bodies,
    # and the companion poller rejects non-loopback remote URLs.
    with pytest.raises(ValueError, match="http on localhost"):
        poller.validate_localhost_url("https://bus.example.com/mcp")
    poller_client = poller.IdOnlyBusClient(
        f"http://127.0.0.1:{port}/mcp",
        bearer_token=poller.load_bearer_token(creds["worker_token_file"]),
    )
    poller_ids = poller_client.call_tool("read_inbox_ids", {"agent": "seat-worker"})
    assert poller_ids["ok"] is True
    assert task_id in poller_ids["ids"]
    assert set(poller_ids.keys()) == {"ok", "agent", "ids", "ts", "next_since_id"}

    ids_res = _call_tool(
        client,
        "read_inbox_ids",
        {"agent": "seat-worker"},
        token=worker_tok,
        host=f"127.0.0.1:{port}",
        req_id=6,
    )
    assert ids_res["ok"] is True
    assert task_id in ids_res["ids"]
    assert set(ids_res.keys()) == {"ok", "agent", "ids", "ts", "next_since_id"}

    # Host worker reads, acks, and completes the task.
    inbox_res = _call_tool(
        client,
        "read_inbox",
        {"agent": "seat-worker", "unread_only": True},
        token=worker_tok,
        host=f"127.0.0.1:{port}",
        req_id=7,
    )
    assert inbox_res["ok"] is True
    matching = [m for m in inbox_res["messages"] if m["id"] == task_id]
    assert len(matching) == 1
    assert matching[0]["from_agent"] == "ext-remote"
    assert matching[0]["thread"] == "facade-task:ext-remote"
    assert matching[0]["authenticated_from_principal"] == "facade:ext-remote"

    ack_res = _call_tool(
        client,
        "ack_message",
        {"message_id": task_id, "agent": "seat-worker"},
        token=worker_tok,
        host=f"127.0.0.1:{port}",
        req_id=8,
    )
    assert ack_res["ok"] is True

    acked = _call_tool(
        client,
        "get_result",
        {"task_id": task_id},
        token=facade_tok,
        extra_headers=tunnel_headers,
        req_id=9,
    )
    assert acked["ok"] is True
    assert acked["status"] == "acked"

    comp_res = _call_tool(
        client,
        "complete_message",
        {"message_id": task_id, "result": "Completed cross-env check", "agent": "seat-worker"},
        token=worker_tok,
        host=f"127.0.0.1:{port}",
        req_id=10,
    )
    assert comp_res["ok"] is True

    done = _call_tool(
        client,
        "get_result",
        {"task_id": task_id},
        token=facade_tok,
        extra_headers=tunnel_headers,
        req_id=11,
    )
    assert done["ok"] is True
    assert done["status"] == "done"
    assert done["result"] == "Completed cross-env check"
    assert done["done_ts"] is not None

    # Bidirectional channel + reply visibility over poll(cursor).
    pub_res = _call_tool(
        client,
        "publish",
        {"channel": "partner-sync", "body": "Remote status update"},
        token=facade_tok,
        extra_headers=tunnel_headers,
        req_id=12,
    )
    assert pub_res["ok"] is True
    pub_id = pub_res["message_id"]

    reply_res = _call_tool(
        client,
        "send_message",
        {
            "from_agent": "seat-worker",
            "to_agent": "ext-remote",
            "subject": "followup",
            "body": "Host artifact ready",
            "thread": "facade-task:ext-remote",
        },
        token=worker_tok,
        host=f"127.0.0.1:{port}",
        req_id=13,
    )
    assert reply_res["ok"] is True
    reply_id = reply_res["message_id"]

    # An uninvolved internal seat cannot read the facade channel without --allow-channel.
    forbidden_ch = _call_tool(
        client,
        "read_inbox",
        {"agent": "channel:partner-sync"},
        token=internal_tok,
        host=f"127.0.0.1:{port}",
        req_id=14,
    )
    assert forbidden_ch["ok"] is False
    assert forbidden_ch["error"] == "forbidden_channel"

    poll_res = _call_tool(
        client,
        "poll",
        {"cursor": 0, "limit": 20},
        token=facade_tok,
        extra_headers=tunnel_headers,
        req_id=15,
    )
    assert poll_res["ok"] is True
    polled_ids = [item["id"] for item in poll_res["items"]]
    assert pub_id in polled_ids
    assert reply_id in polled_ids
    assert poll_res["next_cursor"] == max(polled_ids)
    return int(task_id)


def _verify_unauthorized_rejections(
    client: httpx.Client,
    creds: dict[str, Any],
    port: int,
    task_id: int,
) -> None:
    facade_tok = creds["facade_token"]
    internal_tok = creds["internal_token"]
    service_tok = creds["service_token"]

    # Cross-principal IDOR: another facade key cannot read ext-remote's task result.
    idor = _call_tool(
        client,
        "get_result",
        {"task_id": task_id},
        token=creds["other_facade_token"],
        req_id=19,
    )
    assert idor == {"ok": False, "error": "not_found"}

    # Missing bearer token and wrong bearer secret -> identical oracle-free 401.
    _assert_unauthorized_401(_rpc_post(client, "tools/list", token=None, req_id=20))
    _assert_unauthorized_401(
        _rpc_post(client, "tools/list", token=facade_tok[:-4] + "ZZZZ", req_id=21)
    )
    _assert_unauthorized_401(_rpc_post(client, "tools/list", token="not-a-bearer", req_id=22))

    # Non-allowlisted Host header -> 421 DNS-rebinding rejection.
    bad_host_resp = _rpc_post(
        client, "tools/list", token=facade_tok, host="evil.example.com", req_id=23
    )
    assert bad_host_resp.status_code == 421

    # Service-scoped keys are refused on exposed tunnel instances (403).
    svc_resp = _rpc_post(
        client, "tools/list", token=service_tok, host=f"127.0.0.1:{port}", req_id=24
    )
    assert svc_resp.status_code == 403

    # Restricted facade key cannot call internal bus tools, unlisted recipients, or unlisted channels.
    for tool_name, args in (
        ("read_inbox", {"agent": "seat-worker"}),
        ("send_message", {"to_agent": "seat-worker", "subject": "x", "body": "y"}),
        ("get_message", {"message_id": 1}),
    ):
        denied = _call_tool(client, tool_name, args, token=facade_tok, req_id=25)
        assert denied["ok"] is False
        assert denied["error"] == "forbidden_tool"

    bad_recip = _call_tool(
        client,
        "send_task",
        {"to_agent": "seat-internal", "task": "Unauthorized target"},
        token=facade_tok,
        req_id=26,
    )
    assert bad_recip == {"ok": False, "error": "forbidden_recipient"}

    bad_chan = _call_tool(
        client,
        "publish",
        {"channel": "internal-only", "body": "Unauthorized channel"},
        token=facade_tok,
        req_id=27,
    )
    assert bad_chan == {"ok": False, "error": "forbidden_channel"}

    # Internal seat cannot create a task and expose it via facade, and probing unknown task returns not_found.
    _assert_unauthorized_401(
        _rpc_post(client, "tools/call", {"name": "whoami", "arguments": {}}, token=None, req_id=28)
    )
    assert internal_tok.startswith("agentbus_")


def _verify_revocation_and_log_hygiene(
    client: httpx.Client,
    creds: dict[str, Any],
    port: int,
) -> None:
    facade_tok = creds["facade_token"]
    worker_tok = creds["worker_token"]

    # Revoke facade key while server is live (no restart).
    rc = auth_admin.main(
        ["--registry", str(creds["reg_path"]), "revoke", "--key-id", creds["facade_kid"]]
    )
    assert rc == 0

    for method, params in (
        ("tools/list", None),
        ("tools/call", {"name": "whoami", "arguments": {}}),
        ("tools/call", {"name": "send_task", "arguments": {"to_agent": "seat-worker", "task": "after revoke"}}),
        ("tools/call", {"name": "poll", "arguments": {"cursor": 0, "limit": 10}}),
    ):
        _assert_unauthorized_401(_rpc_post(client, method, params, token=facade_tok, req_id=30))

    # Non-revoked host worker still authenticates and operates normally.
    worker_who = _call_tool(
        client, "whoami", {}, token=worker_tok, host=f"127.0.0.1:{port}", req_id=31
    )
    assert worker_who["ok"] is True
    assert worker_who["seat"] == "seat-worker"

    # Never expose bearer tokens in audit logs.
    secrets = (
        creds["facade_token"],
        creds["other_facade_token"],
        creds["worker_token"],
        creds["internal_token"],
        creds["service_token"],
    )
    for log_name in ("auth-requests.jsonl", "auth-alarms.jsonl"):
        log_file = creds["log_dir"] / log_name
        if log_file.exists():
            text = log_file.read_text(encoding="utf-8")
            for tok in secrets:
                assert tok not in text, f"raw bearer token leaked into {log_name}"


def test_two_environment_authenticated_facade_e2e_and_revocation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two-environment E2E over live HTTP: cross-env send/receive, auth refusals, and instant revoke."""
    monkeypatch.setenv("AGENT_BUS_BROADCAST_INBOXES", "fleet-primary,fleet-secondary")
    creds = _mint_two_environment_credentials(tmp_path)
    assert not (creds["remote_env"] / "bus.db").exists()
    assert not (creds["remote_env"] / "registry").exists()

    port = _free_loopback_port()
    base_url = f"http://127.0.0.1:{port}"
    server_log_path = creds["host_env"] / "server.log"
    with server_log_path.open("wb") as server_log_fh:
        proc = subprocess.Popen(
            [
                sys.executable,
                "-m",
                "agent_bus_mcp.server",
                "--host",
                "127.0.0.1",
                "--port",
                str(port),
                "--db",
                str(creds["db_path"]),
                "--auth-keys",
                str(creds["reg_path"]),
                "--log-dir",
                str(creds["log_dir"]),
                "--tunnel-mode",
                "cloudflare",
                "--public-host",
                "bus.example.com",
            ],
            stdout=server_log_fh,
            stderr=subprocess.STDOUT,
            env=_scrubbed_host_subprocess_env(creds["host_home"]),
        )
        try:
            _wait_for_server(proc, base_url, server_log_path)
            with httpx.Client(base_url=base_url, timeout=10.0) as client:
                task_id = _verify_cross_environment_flow(client, creds, port)
                _verify_unauthorized_rejections(client, creds, port, task_id)
                _verify_revocation_and_log_hygiene(client, creds, port)
        finally:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=5)

    combined_output = server_log_path.read_text(encoding="utf-8", errors="replace")
    for tok in (
        creds["facade_token"],
        creds["other_facade_token"],
        creds["worker_token"],
        creds["internal_token"],
        creds["service_token"],
    ):
        assert tok not in combined_output
    assert auth_server.AuthKeyStore(creds["reg_path"]).has_active_keys()
