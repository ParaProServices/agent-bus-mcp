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

_TASK_BODY = "Verify cross-environment summary"
_TASK_RESULT = "Completed cross-env check"
_CHANNEL_BODY = "Remote status update"
_REPLY_BODY = "Host artifact ready"
_INTERNAL_BODY = "Private internal note"

_REMOTE_CLIENT_RUNNER = """
import json
import os
from pathlib import Path
import httpx

token_file = Path(os.environ["REMOTE_TOKEN_FILE"])
token = token_file.read_text(encoding="utf-8").strip() if os.environ.get("USE_TOKEN", "1") == "1" else None
host_hdr = os.environ.get("REMOTE_HOST_HEADER", "bus.example.com")
headers = {
    "Accept": "application/json, text/event-stream",
    "Content-Type": "application/json",
    "Host": host_hdr,
}
if os.environ.get("OVERRIDE_TOKEN") is not None:
    token = os.environ["OVERRIDE_TOKEN"] or None
if token is not None:
    headers["Authorization"] = f"Bearer {token}"
extra_raw = os.environ.get("REMOTE_EXTRA_HEADERS", "")
if extra_raw:
    headers.update(json.loads(extra_raw))

method = os.environ["REMOTE_METHOD"]
params_raw = os.environ.get("REMOTE_PARAMS", "")
body = {"jsonrpc": "2.0", "id": int(os.environ.get("REMOTE_REQ_ID", "1")), "method": method}
if params_raw:
    body["params"] = json.loads(params_raw)

with httpx.Client(base_url=os.environ["REMOTE_BASE_URL"], timeout=10.0, trust_env=False) as client:
    resp = client.post("/mcp", headers=headers, json=body)

parsed_json = None
if resp.content:
    try:
        parsed_json = resp.json()
    except ValueError:
        parsed_json = None

out = {
    "status_code": resp.status_code,
    "headers": {k.lower(): v for k, v in resp.headers.items()},
    "json": parsed_json,
    "text": resp.text,
}
print(json.dumps(out))
"""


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


def _extract_tool_payload(payload: dict[str, Any], name: str) -> dict[str, Any]:
    result = payload["result"]
    assert not result.get("isError"), f"unexpected MCP tool error on {name}: {result}"
    if isinstance(result.get("structuredContent"), dict):
        sc = result["structuredContent"]
        return sc["result"] if "result" in sc and "ok" not in sc else sc
    content = result.get("content") or []
    assert content and content[0]["type"] == "text"
    return json.loads(content[0]["text"])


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
    return _extract_tool_payload(resp.json(), name)


def _remote_env(creds: dict[str, Any]) -> dict[str, str]:
    """Build an isolated remote subprocess environment containing NO host secrets."""
    allow_keys = ("PATH", "PATHEXT", "SYSTEMROOT", "COMSPEC", "WINDIR", "TEMP", "TMP", "PYTHONPATH")
    env = {k: os.environ[k] for k in allow_keys if k in os.environ}
    env["HOME"] = str(creds["remote_home"])
    env["USERPROFILE"] = str(creds["remote_home"])
    return env


def _remote_rpc_post(
    creds: dict[str, Any],
    base_url: str,
    method: str,
    params: dict[str, Any] | None = None,
    *,
    token_file_key: str = "facade_token_file",
    override_token: str | None = None,
    use_token: bool = True,
    host: str = "bus.example.com",
    extra_headers: dict[str, str] | None = None,
    req_id: int = 1,
) -> dict[str, Any]:
    """Execute an MCP HTTP call from a separate isolated subprocess in env_remote."""
    env = _remote_env(creds)
    env["REMOTE_BASE_URL"] = base_url
    env["REMOTE_TOKEN_FILE"] = str(creds[token_file_key])
    env["REMOTE_HOST_HEADER"] = host
    env["REMOTE_METHOD"] = method
    env["REMOTE_REQ_ID"] = str(req_id)
    env["USE_TOKEN"] = "1" if use_token else "0"
    if override_token is not None:
        env["OVERRIDE_TOKEN"] = override_token
    if params is not None:
        env["REMOTE_PARAMS"] = json.dumps(params)
    if extra_headers is not None:
        env["REMOTE_EXTRA_HEADERS"] = json.dumps(extra_headers)

    proc = subprocess.run(
        [sys.executable, "-c", _REMOTE_CLIENT_RUNNER],
        cwd=str(creds["remote_env"]),
        env=env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, f"remote client failed ({proc.returncode}): {proc.stderr}"
    return json.loads(proc.stdout)


def _remote_call_tool(
    creds: dict[str, Any],
    base_url: str,
    name: str,
    arguments: dict[str, Any],
    *,
    token_file_key: str = "facade_token_file",
    extra_headers: dict[str, str] | None = None,
    req_id: int = 1,
) -> dict[str, Any]:
    resp = _remote_rpc_post(
        creds,
        base_url,
        "tools/call",
        {"name": name, "arguments": arguments},
        token_file_key=token_file_key,
        extra_headers=extra_headers,
        req_id=req_id,
    )
    assert resp["status_code"] == 200, f"expected 200 for {name}, got {resp}"
    return _extract_tool_payload(resp["json"], name)


def _wait_for_server(
    proc: subprocess.Popen[bytes], base_url: str, server_log_path: Path
) -> bool:
    """Wait until server answers 406 on GET /mcp, returning False on bind conflict."""
    deadline = time.time() + 15.0
    with httpx.Client(base_url=base_url, timeout=2.0, trust_env=False) as client:
        while time.time() < deadline:
            if proc.poll() is not None:
                log_text = (
                    server_log_path.read_text(encoding="utf-8", errors="replace")
                    if server_log_path.exists()
                    else ""
                )
                lower = log_text.lower()
                if "address already in use" in lower or "winerror 10048" in lower or "winerror 10013" in lower:
                    return False
                raise AssertionError(
                    f"agent-bus-mcp exited early ({proc.returncode}): {log_text}"
                )
            try:
                probe = client.get("/mcp")
                if probe.status_code == 406:
                    return True
            except httpx.HTTPError:
                pass
            time.sleep(0.1)
    raise AssertionError("agent-bus-mcp did not become ready within 15s")


def _stop_proc(proc: subprocess.Popen[bytes]) -> None:
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)


def _start_server_with_retry(
    creds: dict[str, Any], server_log_path: Path, *, max_attempts: int = 3
) -> tuple[subprocess.Popen[bytes], int, str]:
    """Start agent-bus-mcp on a free loopback port, retrying if another process races the port."""
    for attempt in range(max_attempts):
        port = _free_loopback_port()
        base_url = f"http://127.0.0.1:{port}"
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
                if _wait_for_server(proc, base_url, server_log_path):
                    return proc, port, base_url
            except BaseException:
                _stop_proc(proc)
                raise
        _stop_proc(proc)
        if attempt == max_attempts - 1:
            raise AssertionError("failed to bind an ephemeral loopback port after retries")
    raise AssertionError("unreachable")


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

    facade_token_file = remote_creds_parent / "ext-remote" / "bus.token"
    other_facade_token_file = remote_creds_parent / "ext-other" / "bus.token"
    if os.name == "nt":
        auth_client.verify_windows_protected_path(facade_token_file, check_parent=True)

    worker_token = (host_creds_parent / "seat-worker" / "bus.token").read_text(encoding="utf-8").strip()
    internal_token = (host_creds_parent / "seat-internal" / "bus.token").read_text(encoding="utf-8").strip()
    facade_token = facade_token_file.read_text(encoding="utf-8").strip()
    other_facade_token = other_facade_token_file.read_text(encoding="utf-8").strip()
    facade_sidecar = json.loads(
        (remote_creds_parent / "ext-remote" / "bus.seat.json").read_text(encoding="utf-8")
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
        "facade_token_file": facade_token_file,
        "other_facade_token": other_facade_token,
        "other_facade_token_file": other_facade_token_file,
        "facade_kid": facade_sidecar["kid"],
        "service_token": service_token,
    }


def _scrubbed_host_subprocess_env(host_home: Path) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("AGENT_BUS_")}
    env["HOME"] = str(host_home)
    env["USERPROFILE"] = str(host_home)
    env["AGENT_BUS_BROADCAST_INBOXES"] = "fleet-primary,fleet-secondary"
    return env


def _assert_unauthorized_401(status_code: int, headers: dict[str, str], body: Any) -> None:
    assert status_code == 401
    assert headers.get("www-authenticate") == 'Bearer realm="agent-bus"'
    assert headers.get("cache-control") == "no-store"
    assert body == {"ok": False, "error": "unauthorized"}
    assert "reason" not in body


def _verify_cross_environment_flow(
    host_client: httpx.Client,
    creds: dict[str, Any],
    base_url: str,
    port: int,
) -> tuple[int, int]:
    worker_tok = creds["worker_token"]
    internal_tok = creds["internal_token"]
    tunnel_headers = {"X-Forwarded-For": "198.51.100.10", "CF-Connecting-IP": "198.51.100.10"}

    # Remote facade client (isolated subprocess) lists only its 7 default tools.
    r_tools = _remote_rpc_post(
        creds, base_url, "tools/list", extra_headers=tunnel_headers, req_id=1
    )
    assert r_tools["status_code"] == 200
    tool_names = {t["name"] for t in r_tools["json"]["result"]["tools"]}
    assert tool_names == {
        "whoami",
        "list_agents",
        "publish",
        "poll",
        "read_item_chunk",
        "send_task",
        "get_result",
    }

    who = _remote_call_tool(
        creds, base_url, "whoami", {}, extra_headers=tunnel_headers, req_id=2
    )
    assert who["ok"] is True
    assert who["principal"] == "facade:ext-remote"
    assert who["seat"] == "ext-remote"
    assert who["scope"] == "facade"
    assert who["auth_mode"] == "enforce"

    agents = _remote_call_tool(
        creds, base_url, "list_agents", {}, extra_headers=tunnel_headers, req_id=3
    )
    assert agents["ok"] is True
    assert [a["agent"] for a in agents["agents"]] == ["seat-worker"]

    # Remote environment sends a task to the allowlisted host worker.
    sent = _remote_call_tool(
        creds,
        base_url,
        "send_task",
        {"to_agent": "seat-worker", "task": _TASK_BODY},
        extra_headers=tunnel_headers,
        req_id=4,
    )
    assert sent["ok"] is True
    assert sent["status"] == "pending"
    task_id = int(sent["task_id"])

    pending = _remote_call_tool(
        creds,
        base_url,
        "get_result",
        {"task_id": task_id},
        extra_headers=tunnel_headers,
        req_id=5,
    )
    assert pending["ok"] is True
    assert pending["status"] == "pending"
    assert pending["result"] is None

    # ID-only wake poller rejects both non-loopback HTTP and non-HTTP schemes independently.
    with pytest.raises(ValueError, match="http on localhost"):
        poller.validate_localhost_url("http://remote.example:8765/mcp")
    with pytest.raises(ValueError, match="http on localhost"):
        poller.validate_localhost_url("https://127.0.0.1:8765/mcp")
    poller_client = poller.IdOnlyBusClient(
        f"http://127.0.0.1:{port}/mcp",
        bearer_token=poller.load_bearer_token(creds["worker_token_file"]),
    )
    poller_ids = poller_client.call_tool("read_inbox_ids", {"agent": "seat-worker"})
    assert poller_ids["ok"] is True
    assert task_id in poller_ids["ids"]
    assert set(poller_ids.keys()) == {"ok", "agent", "ids", "ts", "next_since_id"}

    # Host worker reads via read_inbox and get_message, verifying exact task body intact.
    inbox_res = _call_tool(
        host_client,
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
    assert matching[0]["body"] == _TASK_BODY

    full_msg = _call_tool(
        host_client,
        "get_message",
        {"message_id": task_id},
        token=worker_tok,
        host=f"127.0.0.1:{port}",
        req_id=8,
    )
    assert full_msg["ok"] is True
    assert full_msg["message"]["body"] == _TASK_BODY

    ack_res = _call_tool(
        host_client,
        "ack_message",
        {"message_id": task_id, "agent": "seat-worker"},
        token=worker_tok,
        host=f"127.0.0.1:{port}",
        req_id=9,
    )
    assert ack_res["ok"] is True

    acked = _remote_call_tool(
        creds,
        base_url,
        "get_result",
        {"task_id": task_id},
        extra_headers=tunnel_headers,
        req_id=10,
    )
    assert acked["ok"] is True
    assert acked["status"] == "acked"

    comp_res = _call_tool(
        host_client,
        "complete_message",
        {"message_id": task_id, "result": _TASK_RESULT, "agent": "seat-worker"},
        token=worker_tok,
        host=f"127.0.0.1:{port}",
        req_id=11,
    )
    assert comp_res["ok"] is True

    done = _remote_call_tool(
        creds,
        base_url,
        "get_result",
        {"task_id": task_id},
        extra_headers=tunnel_headers,
        req_id=12,
    )
    assert done["ok"] is True
    assert done["status"] == "done"
    assert done["result"] == _TASK_RESULT
    assert done["done_ts"] is not None

    # Seed an internal-only message (with free-text thread matching channel name) to prove isolation.
    internal_msg = _call_tool(
        host_client,
        "send_message",
        {
            "from_agent": "seat-internal",
            "to_agent": "seat-worker",
            "subject": "internal",
            "body": _INTERNAL_BODY,
            "thread": "partner-sync",
        },
        token=internal_tok,
        host=f"127.0.0.1:{port}",
        req_id=13,
    )
    assert internal_msg["ok"] is True
    internal_msg_id = int(internal_msg["message_id"])

    # Bidirectional channel + reply visibility over poll(cursor).
    pub_res = _remote_call_tool(
        creds,
        base_url,
        "publish",
        {"channel": "partner-sync", "body": _CHANNEL_BODY},
        extra_headers=tunnel_headers,
        req_id=14,
    )
    assert pub_res["ok"] is True
    pub_id = int(pub_res["message_id"])

    reply_res = _call_tool(
        host_client,
        "send_message",
        {
            "from_agent": "seat-worker",
            "to_agent": "ext-remote",
            "subject": "followup",
            "body": _REPLY_BODY,
            "thread": "facade-task:ext-remote",
        },
        token=worker_tok,
        host=f"127.0.0.1:{port}",
        req_id=15,
    )
    assert reply_res["ok"] is True
    reply_id = int(reply_res["message_id"])

    # Uninvolved internal seat cannot read the facade channel without --allow-channel.
    forbidden_ch = _call_tool(
        host_client,
        "read_inbox",
        {"agent": "channel:partner-sync"},
        token=internal_tok,
        host=f"127.0.0.1:{port}",
        req_id=16,
    )
    assert forbidden_ch["ok"] is False
    assert forbidden_ch["error"] == "forbidden_channel"

    poll_res = _remote_call_tool(
        creds,
        base_url,
        "poll",
        {"cursor": 0, "limit": 20},
        extra_headers=tunnel_headers,
        req_id=17,
    )
    assert poll_res["ok"] is True
    polled_items = poll_res["items"]
    assert [item["id"] for item in polled_items] == [pub_id, reply_id]
    assert polled_items[0]["channel"] == "partner-sync"
    assert polled_items[0]["kind"] == "channel"
    assert polled_items[0]["body"] == _CHANNEL_BODY
    assert polled_items[1]["channel"] is None
    assert polled_items[1]["kind"] == "task_reply"
    assert polled_items[1]["from_agent"] == "seat-worker"
    assert polled_items[1]["body"] == _REPLY_BODY
    assert poll_res["next_cursor"] == reply_id
    return task_id, internal_msg_id


def _verify_unauthorized_rejections(
    host_client: httpx.Client,
    creds: dict[str, Any],
    base_url: str,
    port: int,
    task_id: int,
    internal_msg_id: int,
) -> None:
    facade_tok = creds["facade_token"]
    service_tok = creds["service_token"]

    # Cross-principal IDOR, internal message ID, and unknown task ID return identical not_found.
    for target_id in (task_id, internal_msg_id, 999999):
        idor = _remote_call_tool(
            creds,
            base_url,
            "get_result",
            {"task_id": target_id},
            token_file_key="other_facade_token_file",
            req_id=19,
        )
        assert idor == {"ok": False, "error": "not_found"}

    # Missing, wrong-secret, and malformed bearer tokens -> identical oracle-free 401.
    for override in ("", facade_tok[:-4] + "ZZZZ", "not-a-bearer"):
        resp = _remote_rpc_post(
            creds, base_url, "tools/list", override_token=override, req_id=20
        )
        _assert_unauthorized_401(resp["status_code"], resp["headers"], resp["json"])

    # Non-allowlisted Host header -> 421 DNS-rebinding rejection.
    bad_host = _remote_rpc_post(
        creds, base_url, "tools/list", host="evil.example.com", req_id=23
    )
    assert bad_host["status_code"] == 421

    # Unapproved browser Origin header -> 403 even with valid bearer auth and valid Host.
    for bad_origin in ("https://bus.example.com", "https://evil.example.com"):
        origin_resp = _remote_rpc_post(
            creds,
            base_url,
            "tools/list",
            extra_headers={"Origin": bad_origin},
            req_id=24,
        )
        assert origin_resp["status_code"] == 403

    # Service-scoped keys are refused on exposed tunnel instances (403), even over loopback.
    svc_resp = _rpc_post(
        host_client, "tools/list", token=service_tok, host=f"127.0.0.1:{port}", req_id=25
    )
    assert svc_resp.status_code == 403

    # Restricted facade key cannot call internal bus tools, unlisted recipients, or unlisted channels.
    for tool_name, args in (
        ("read_inbox", {"agent": "seat-worker"}),
        ("send_message", {"to_agent": "seat-worker", "subject": "x", "body": "y"}),
        ("get_message", {"message_id": task_id}),
    ):
        denied = _remote_call_tool(creds, base_url, tool_name, args, req_id=26)
        assert denied["ok"] is False
        assert denied["error"] == "forbidden_tool"

    for bad_target in ("seat-internal", "fleet-primary"):
        bad_recip = _remote_call_tool(
            creds,
            base_url,
            "send_task",
            {"to_agent": bad_target, "task": "Unauthorized target"},
            req_id=27,
        )
        assert bad_recip == {"ok": False, "error": "forbidden_recipient"}

    bad_chan = _remote_call_tool(
        creds,
        base_url,
        "publish",
        {"channel": "internal-only", "body": "Unauthorized channel"},
        req_id=28,
    )
    assert bad_chan == {"ok": False, "error": "forbidden_channel"}


def _verify_revocation_phase(
    host_client: httpx.Client,
    creds: dict[str, Any],
    base_url: str,
    port: int,
) -> None:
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
        resp = _remote_rpc_post(creds, base_url, method, params, req_id=30)
        _assert_unauthorized_401(resp["status_code"], resp["headers"], resp["json"])

    # Non-revoked host worker still authenticates and operates normally.
    worker_who = _call_tool(
        host_client, "whoami", {}, token=worker_tok, host=f"127.0.0.1:{port}", req_id=31
    )
    assert worker_who["ok"] is True
    assert worker_who["seat"] == "seat-worker"


def _verify_post_shutdown_log_hygiene(
    creds: dict[str, Any], server_log_path: Path
) -> None:
    """Verify flushed audit/alarm logs exist, are non-empty, and leak no tokens or bodies."""
    sensitive_strings = (
        creds["facade_token"],
        creds["other_facade_token"],
        creds["worker_token"],
        creds["internal_token"],
        creds["service_token"],
        _TASK_BODY,
        _TASK_RESULT,
        _CHANNEL_BODY,
        _REPLY_BODY,
        _INTERNAL_BODY,
    )
    for log_name in ("auth-requests.jsonl", "auth-alarms.jsonl"):
        log_file = creds["log_dir"] / log_name
        assert log_file.is_file(), f"expected audit log to exist: {log_file}"
        text = log_file.read_text(encoding="utf-8")
        assert text.strip(), f"expected non-empty audit log: {log_file}"
        for sensitive in sensitive_strings:
            assert sensitive not in text, f"sensitive value leaked into {log_name}"

    server_text = server_log_path.read_text(encoding="utf-8", errors="replace")
    for sensitive in sensitive_strings:
        assert sensitive not in server_text, "sensitive value leaked into server stdout/stderr"


def test_two_environment_authenticated_facade_e2e_and_revocation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Two-environment E2E over live HTTP: cross-env send/receive, auth refusals, and instant revoke."""
    monkeypatch.setenv("AGENT_BUS_BROADCAST_INBOXES", "fleet-primary,fleet-secondary")
    creds = _mint_two_environment_credentials(tmp_path)
    assert not (creds["remote_env"] / "bus.db").exists()
    assert not (creds["remote_env"] / "registry").exists()

    server_log_path = creds["host_env"] / "server.log"
    proc, port, base_url = _start_server_with_retry(creds, server_log_path)
    try:
        with httpx.Client(base_url=base_url, timeout=10.0, trust_env=False) as host_client:
            task_id, internal_msg_id = _verify_cross_environment_flow(
                host_client, creds, base_url, port
            )
            _verify_unauthorized_rejections(
                host_client, creds, base_url, port, task_id, internal_msg_id
            )
            _verify_revocation_phase(host_client, creds, base_url, port)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=5)

    _verify_post_shutdown_log_hygiene(creds, server_log_path)
    assert auth_server.AuthKeyStore(creds["reg_path"]).has_active_keys()
