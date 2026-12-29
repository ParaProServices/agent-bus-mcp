# SPDX-License-Identifier: Apache-2.0
"""T11 tests: unified CLI parser, streams, lifecycle, secret canary, restricted IDs, legacy parity, and lost commits."""

from __future__ import annotations

import importlib.metadata as importlib_metadata
import io
import json
import os
import secrets
import signal
import socket
import sqlite3
import subprocess
import sys
import threading
import time
import tomllib
from pathlib import Path
from typing import Any

from agent_bus_mcp import _enrollment, _managed_http, _operations, _private_io, auth_server, cli
from agent_bus_mcp._errors import ManagedError
from agent_bus_mcp._private_io import private

REPO = Path(__file__).resolve().parent.parent
EXPECTED_SCRIPTS = {
    "agent-bus-mcp": "agent_bus_mcp.server:main",
    "agent-bus-admin": "agent_bus_mcp.auth_admin:main",
    "agent-bus-auth-admin": "agent_bus_mcp.auth_admin:main",
    "agent-bus-exit-wake": "agent_bus_mcp.exit_wake:main",
    "agent-bus-poller": "agent_bus_mcp.poller:main",
    "agent-bus-web": "agent_bus_mcp.web_view:main",
    "agent-bus-server": "agent_bus_mcp.cli:main",
}


class _FakeTTY(io.StringIO):
    def __init__(self, text: str = "", *, tty: bool = False) -> None:
        super().__init__(text)
        self._tty = tty

    def isatty(self) -> bool:
        return self._tty


def _run_cli(
    argv: list[str],
    *,
    stdin: Any = None,
    identity: Any = None,
) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    in_s = stdin if stdin is not None else _FakeTTY("", tty=False)
    ident = identity if identity is not None else (lambda: {"distribution": "agent-bus-server", "version": "0.3.0"})
    rc = cli.main(argv, identity=ident, stdin=in_s, stdout=out, stderr=err)
    return rc, out.getvalue(), err.getvalue()


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _subprocess_env(extra: dict[str, str] | None = None) -> dict[str, str]:
    env = dict(os.environ)
    src_dir = REPO / "src"
    if src_dir.is_dir():
        cur = env.get("PYTHONPATH", "")
        env["PYTHONPATH"] = f"{src_dir}{os.pathsep}{cur}" if cur else str(src_dir)
    if extra:
        env.update(extra)
    return env


def test_parser_streams(tmp_path: Path, monkeypatch: Any) -> None:
    """Verify strict parser rules, per-subcommand help, recipients list, duplicate tools, and JSON stream discipline."""
    rc, out, err = _run_cli(["--help"])
    assert rc == 0 and "agent-bus-server" in out and err == ""
    rc, out, err = _run_cli(["--version"])
    assert rc == 0 and out.strip() == "1.1.0" and err == ""
    rc, out, err = _run_cli([], stdin=_FakeTTY("", tty=True))
    assert rc == 2 and "usage: agent-bus-server" in out and err == ""

    for help_argv, needle in (
        (["init", "--help"], "usage: agent-bus-server init"),
        (["setup", "--help"], "--adopt"),
        (["admin", "--help"], "rotate-listener-key"),
        (["admin", "backup", "--help"], "--out"),
    ):
        rc, out, err = _run_cli(help_argv)
        assert rc == 0 and needle in out and err == ""

    for bad in (
        ["--unknown"],
        ["init", "--unknown-flag"],
        ["init", "--apply", "--apply"],
        ["init", "--dry-run", "--apply"],
        ["init", "--bus"],
        ["serve", "--json"],
        ["proxy", "--json"],
        ["read", "--limit", "0"],
        ["read", "--limit", "201"],
        ["read", "--limit", "notanint"],
        ["setup", "--seat", "alpha", "--role", "superadmin"],
        ["claim", "--reason", "x"],
        ["claim", "--id", "1", "--lease-seconds", "29"],
        ["renew-claim", "--id", "1"],
        ["release-claim", "--claim-epoch", "1"],
        ["setup", "--seat", "alpha", "--tools", "whoami,whoami"],
        ["admin", "unknown-sub"],
        ["admin", "retire-listener-key", "--retire", "1"],
        ["admin", "refresh-pin", "--seat", "alpha"],
        ["admin", "restore", "--manifest", str(tmp_path / "m"), "--reconcile", str(tmp_path / "r"), "--inventory", str(tmp_path / "i")],
        ["admin", "verify-audit", "--", "--help"],
        ["admin:backup", "--help"],
        ["admin:verify-audit", "--json"],
    ):
        rc, out, err = _run_cli(bad)
        assert rc == 2, f"expected rc=2 for {bad}, got {rc} (out={out!r}, err={err!r})"

    rc, out, err = _run_cli(["admin", "--json", "--", "--help"])
    assert rc == 2 and err == ""
    assert json.loads(out) == {"v": 1, "ok": False, "error": "usage_error", "changed": False}

    root = private(tmp_path / "p_owner") / "state"
    rc, out, err = _run_cli(
        ["init", "--state-root", str(root), "--bus", "127.0.0.1:8765", "--security-alert-recipients", "seat-a,seat-b", "--json"]
    )
    assert rc == 0 and err == ""
    data = json.loads(out)
    assert data["v"] == 1 and data["ok"] is True and data["changed"] is False and data["planned"] is True
    assert not root.exists()

    rc, out, err = _run_cli(
        [
            "setup", "--state-root", str(root), "--bus", "127.0.0.1:8765",
            "--seat", "alpha", "--security-alert-recipients", "seat-a", "--offline", "--json",
        ]
    )
    assert rc == 0 and err == "" and json.loads(out)["ok"] is True

    rc, out, err = _run_cli(["init", "--state-root", str(root), "--unknown", "--json"])
    assert rc == 2 and err == ""
    assert json.loads(out) == {"v": 1, "ok": False, "error": "usage_error", "changed": False}

    called: list[tuple[Path, str | None, bool]] = []

    def fake_proxy(p_root: Path, *, seat: str | None = None, check: bool = False, **kw: Any) -> int:
        called.append((p_root, seat, check))
        return 0

    monkeypatch.setattr("agent_bus_mcp.proxy.run", fake_proxy)
    rc, out, err = _run_cli([], stdin=_FakeTTY("", tty=False))
    assert rc == 0 and out == "" and err == ""
    assert len(called) == 1 and called[0][2] is False


def test_setup_adopt_and_path_warning(tmp_path: Path) -> None:
    """Verify setup --adopt accepts absolute path, adopts legacy credentials, and surfaces redacted PATH warnings."""
    owner = private(tmp_path / "adopt_owner")
    root = owner / "state"
    bind = f"127.0.0.1:{_free_port()}"

    rc, out, err = _run_cli(
        ["init", "--state-root", str(root), "--bus", bind, "--security-alert-recipients", "seat-a", "--apply", "--json"]
    )
    assert rc == 0 and json.loads(out)["ok"] is True

    def _warn_ident() -> dict[str, Any]:
        return {
            "distribution": "agent-bus-server",
            "version": "0.3.0",
            "collisions": ["foreign_path:agent-bus-mcp"],
        }

    rc, out, err = _run_cli(
        ["setup", "--state-root", str(root), "--seat", "alpha", "--offline", "--apply", "--json"],
        identity=_warn_ident,
    )
    assert rc == 0 and err == ""
    payload = json.loads(out)
    assert payload["ok"] is True and payload["warnings"] == ["foreign_path:agent-bus-mcp"]

    adopt_dir = private(owner / "legacy_drop")
    profile = _private_io.read(root / "profile.json")
    raw_token, rec, side = auth_server.mint_token(
        seat="gamma",
        machine=profile["machine"],
        scope="bus",
        client_class="interactive",
        allowed_tools=sorted(auth_server.ALL_SEAT_TOOLS),
        issued_at=time.time(),
        expires_at=None,
    )
    keys_path = root / "auth" / "auth_keys.json"
    keys_doc = _private_io.decode(_private_io.load(keys_path))
    keys_doc["keys"].append(rec)
    _private_io.persist(keys_path, keys_doc)
    _private_io.replace(adopt_dir / "bus.token", (raw_token + "\n").encode("ascii"))
    _private_io.persist(adopt_dir / "bus.seat.json", {"seat": "gamma", "role": "seat", "kid": rec["key_id"]})

    rc, out, err = _run_cli(
        ["setup", "--state-root", str(root), "--seat", "gamma", "--adopt", str(adopt_dir), "--offline", "--json"]
    )
    assert rc == 0 and err == "" and json.loads(out)["changed"] is False

    rc, out, err = _run_cli(
        ["setup", "--state-root", str(root), "--seat", "gamma", "--adopt", str(adopt_dir), "--offline", "--apply", "--json"]
    )
    assert rc == 0 and err == "" and json.loads(out)["ok"] is True and json.loads(out)["changed"] is True
    assert (root / "auth" / "seats" / "gamma" / "seat.token").read_text(encoding="utf-8").strip() == raw_token


def test_serve_pre_import_scrub_and_quiet_signal_stop(tmp_path: Path) -> None:
    """Verify serve strips AGENT_BUS_* and proxy env before auth_server/server import, and stops cleanly with empty streams."""
    owner = private(tmp_path / "serve_owner")
    root = owner / "state"
    port = _free_port()
    bind = f"127.0.0.1:{port}"

    rc, out, err = _run_cli(["init", "--state-root", str(root), "--bus", bind, "--apply", "--json"])
    assert rc == 0, f"init failed: {out} {err}"
    rc, out, err = _run_cli(["setup", "--state-root", str(root), "--seat", "alpha", "--offline", "--apply", "--json"])
    assert rc == 0, f"setup failed: {out} {err}"

    polluted = {
        "AGENT_BUS_URL": "http://127.0.0.1:9",
        "AGENT_BUS_SEAT": "spoofed",
        "AGENT_BUS_AUTH_MODE": "none",
        "HTTP_PROXY": "http://127.0.0.1:1",
        "HTTPS_PROXY": "http://127.0.0.1:1",
        "ALL_PROXY": "http://127.0.0.1:1",
        "NO_PROXY": "*",
        "http_proxy": "http://127.0.0.1:1",
    }
    report_path = tmp_path / "import_obs.json"
    probe_script = tmp_path / "serve_probe.py"
    probe_script.write_text(
        "import json, os, sys\n"
        "from pathlib import Path\n"
        "seen = {}\n"
        "watched = ('agent_bus_mcp.auth_server', 'agent_bus_mcp.server')\n"
        "class _Obs:\n"
        "    def find_spec(self, fullname, path, target=None):\n"
        "        if fullname in watched and fullname not in seen:\n"
        "            seen[fullname] = sorted(k for k in os.environ if k.upper().startswith('AGENT_BUS_') or k.upper() in ('HTTP_PROXY','HTTPS_PROXY','ALL_PROXY','NO_PROXY'))\n"
        "        return None\n"
        "sys.meta_path.insert(0, _Obs())\n"
        "from agent_bus_mcp import cli\n"
        "rc = cli.main(['serve', '--state-root', sys.argv[1]], identity=lambda: {'distribution': 'agent-bus-server', 'version': '0.3.0'})\n"
        "Path(sys.argv[2]).write_text(json.dumps(seen), encoding='utf-8')\n"
        "sys.exit(rc)\n",
        encoding="utf-8",
    )

    kwargs: dict[str, Any] = {}
    interpreter = sys.executable
    extra_env = dict(polluted)
    if os.name == "nt":
        kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP
        interpreter = getattr(sys, "_base_executable", None) or sys.executable
        base_env = _subprocess_env()
        paths = [entry for entry in sys.path if entry]
        if base_env.get("PYTHONPATH"):
            paths.insert(0, base_env["PYTHONPATH"])
        extra_env["PYTHONPATH"] = os.pathsep.join(paths)
    proc = subprocess.Popen(
        [interpreter, str(probe_script), str(root), str(report_path)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=_subprocess_env(extra_env),
        **kwargs,
    )
    try:
        deadline = time.monotonic() + 15.0
        ready = False
        probe_req = f"GET / HTTP/1.1\r\nHost: {bind}\r\nConnection: close\r\n\r\n".encode("ascii")
        while time.monotonic() < deadline:
            if proc.poll() is not None:
                break
            try:
                # Wait for an actual HTTP reply so Uvicorn's loop and signal handlers are active
                # (the listening socket is bound before capture_signals() runs).
                with socket.create_connection(("127.0.0.1", port), timeout=0.5) as conn:
                    conn.settimeout(0.5)
                    conn.sendall(probe_req)
                    if conn.recv(64).startswith(b"HTTP/1.1 "):
                        ready = True
                        break
            except OSError:
                time.sleep(0.05)
        assert ready, f"serve subprocess failed to listen (poll={proc.poll()})"
        proc.send_signal(signal.CTRL_BREAK_EVENT if os.name == "nt" else signal.SIGTERM)
        stdout_s, stderr_s = proc.communicate(timeout=15.0)
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.communicate(timeout=5.0)

    assert proc.returncode == 0, f"expected clean exit 0, got {proc.returncode}: out={stdout_s!r} err={stderr_s!r}"
    assert stdout_s == "", f"expected empty stdout on clean signal stop, got {stdout_s!r}"
    assert stderr_s == "", f"expected empty stderr on clean signal stop, got {stderr_s!r}"
    assert (root / "health" / "clean_shutdown.json").is_file()
    observed = json.loads(report_path.read_text(encoding="utf-8"))
    assert observed == {"agent_bus_mcp.auth_server": [], "agent_bus_mcp.server": []}


def _run_concurrent_complete(root: Path, msg_id: int) -> list[tuple[int, str, str]]:
    results: list[tuple[int, str, str]] = []
    lock = threading.Lock()
    barrier = threading.Barrier(2)

    def _worker(tag: str) -> None:
        barrier.wait(timeout=5.0)
        res = _run_cli(
            ["complete", "--state-root", str(root), "--id", str(msg_id), "--result-stdin", "--json"],
            stdin=_FakeTTY(f"done-{tag}"),
        )
        with lock:
            results.append(res)

    threads = [threading.Thread(target=_worker, args=(t,)) for t in ("a", "b")]
    for th in threads:
        th.start()
    for th in threads:
        th.join(timeout=10.0)
    return results


def test_task_lifecycle(tmp_path: Path, monkeypatch: Any) -> None:
    """Exercise init -> setup -> serve -> send/inbox/get/ack/complete/changelog -> doctor -> admin ops."""
    owner = private(tmp_path / "life_owner")
    root = owner / "state"
    port = _free_port()
    bind = f"127.0.0.1:{port}"

    rc, out, err = _run_cli(["init", "--state-root", str(root), "--bus", bind, "--apply", "--json"])
    assert rc == 0, f"init failed: out={out!r} err={err!r}"
    assert json.loads(out)["ok"] is True

    rc, out, err = _run_cli(
        ["setup", "--state-root", str(root), "--seat", "alpha", "--offline", "--apply", "--json"]
    )
    assert rc == 0, f"setup alpha failed: out={out!r} err={err!r}"
    assert json.loads(out)["ok"] is True

    rc, out, err = _run_cli(
        ["setup", "--state-root", str(root), "--seat", "beta", "--offline", "--apply", "--json"]
    )
    assert rc == 0, f"setup beta failed: out={out!r} err={err!r}"

    rc, out, err = _run_cli(["admin", "verify-audit", "--state-root", str(root), "--json"])
    assert rc == 0 and json.loads(out)["ok"] is True

    rc, out, err = _run_cli(["admin", "rotate-listener-key", "--state-root", str(root), "--to", "2", "--json"])
    assert rc == 0 and json.loads(out)["changed"] is False

    backup_out = root / "backups" / "exports" / "snap1"
    rc, out, err = _run_cli(["admin", "backup", "--state-root", str(root), "--out", str(backup_out), "--json"])
    assert rc == 0 and json.loads(out)["changed"] is False
    rc, out, err = _run_cli(
        ["admin", "backup", "--state-root", str(root), "--out", str(backup_out), "--apply", "--json"]
    )
    assert rc == 0 and json.loads(out)["ok"] is True and Path(json.loads(out)["manifest"]).exists()

    monkeypatch.setenv("AGENT_BUS_SEAT", "alpha")
    rc, out, err = _run_cli(["doctor", "--state-root", str(root), "--seat", "alpha", "--offline", "--json"])
    assert rc == 4, f"offline doctor should return UNKNOWN (4): out={out!r} err={err!r}"
    assert json.loads(out)["exit"] == 4

    server_box: dict[str, Any] = {}
    orig_build = _operations._listener.build_managed_server

    def _capture_build(app: Any, admission: Any, **kw: Any) -> Any:
        srv, lifespan = orig_build(app, admission, **kw)
        srv.install_signal_handlers = lambda: None  # type: ignore[method-assign]
        server_box["server"] = srv
        return srv, lifespan

    monkeypatch.setattr(_operations._listener, "build_managed_server", _capture_build)
    errors: list[BaseException] = []
    rc_box: list[int] = []

    def _run_bg() -> None:
        try:
            rc_box.append(_operations.run_serve(root))
        except BaseException as exc:
            errors.append(exc)

    thread = threading.Thread(target=_run_bg, daemon=True)
    thread.start()
    try:
        deadline = time.monotonic() + 10.0
        while time.monotonic() < deadline:
            if errors:
                raise errors[0]
            if rc_box:
                raise AssertionError(f"run_serve exited early with rc={rc_box[0]}")
            if "server" in server_box and getattr(server_box["server"], "started", False):
                break
            time.sleep(0.05)
        else:
            raise AssertionError("managed serve did not start in time")

        monkeypatch.setenv("AGENT_BUS_SEAT", "alpha")
        rc, out, err = _run_cli(["ping", "--state-root", str(root), "--json"])
        assert rc == 0, f"ping failed: out={out!r} err={err!r}"
        assert json.loads(out)["ok"] is True

        send_argv = [
            "send", "--state-root", str(root), "--to", "beta", "--subject", "wave-c2",
            "--idempotency-key", "idem-c2-1", "--notify-on-complete", "--body-stdin", "--json",
        ]
        rc, out, err = _run_cli(send_argv, stdin=_FakeTTY("hello from alpha"))
        assert rc == 0, f"send failed: out={out!r} err={err!r}"
        sent = json.loads(out)
        assert sent["ok"] is True
        msg_id = int(sent["message_id"])

        rc, out2, err2 = _run_cli(send_argv, stdin=_FakeTTY("hello from alpha"))
        assert rc == 0 and err2 == ""
        resent = json.loads(out2)
        assert int(resent["message_id"]) == msg_id and resent.get("duplicate") is True

        with sqlite3.connect(root / "bus.db") as conn:
            row_count = conn.execute("SELECT COUNT(*) FROM messages WHERE id = ?", (msg_id,)).fetchone()[0]
            assert row_count == 1

        monkeypatch.setenv("AGENT_BUS_SEAT", "beta")
        rc, out, err = _run_cli(["read", "--state-root", str(root), "--ids-only", "--json"])
        assert rc == 0, f"read ids-only failed: out={out!r} err={err!r}"
        assert json.loads(out)["ok"] is True

        rc, out, err = _run_cli(["read", "--state-root", str(root), "--id", str(msg_id), "--json"])
        assert rc == 0 and json.loads(out)["ok"] is True

        rc, out, err = _run_cli(["ack", "--state-root", str(root), "--id", str(msg_id), "--json"])
        assert rc == 0 and json.loads(out)["ok"] is True

        race = _run_concurrent_complete(root, msg_id)
        assert any(r[0] == 0 and json.loads(r[1])["ok"] is True for r in race)
        assert all(r[2] == "" for r in race)

        def task(command: str, *options: str, expected: int = 0) -> dict[str, Any]:
            rc, out, err = _run_cli(
                [command, "--state-root", str(root), *options, "--json"], stdin=_FakeTTY("done")
            )
            assert rc == expected and err == "", (command, out, err)
            return json.loads(out)

        sent = task("send", "--to", "beta", "--subject", "task", "--body-stdin")
        ident = ("--id", str(sent["message_id"]))
        claim = task("claim", *ident, "--lease-seconds", "60", "--reason", "mine")
        assert task("claim", *ident, expected=1)["error"] == "already_claimed"
        proof = (*ident, "--claim-epoch", str(claim["claim_epoch"]))
        assert task("renew-claim", *proof, expected=2)["error"] == "claim_token_missing"
        monkeypatch.setenv("AGENT_BUS_CLAIM_TOKEN", claim["claim_token"])
        assert task("renew-claim", *proof, "--lease-seconds", "90")["claimed_until"] > claim["claimed_until"]
        assert task("release-claim", *proof)["released"] is True
        assert task("release-claim", *proof, expected=1)["error"] == "claim_not_held"
        claim = task("claim", *ident)
        monkeypatch.setenv("AGENT_BUS_CLAIM_TOKEN", claim["claim_token"])
        proof = (*ident, "--result-stdin", "--claim-epoch", str(claim["claim_epoch"]), "--evidence")
        assert task("complete", *proof, "[1]", expected=2)["error"] == "invalid_evidence"
        assert task("complete", *proof, '{"commit":"abc"}')["completed"] is True
        read = task("read", *ident)
        assert read["message"]["result"] == 'done\nevidence: {"commit":"abc"}'

        rc, out, err = _run_cli(["agents", "--state-root", str(root), "--json"])
        assert rc == 0 and json.loads(out)["ok"] is True

        monkeypatch.setenv("AGENT_BUS_SEAT", "alpha")
        rc, out, err = _run_cli(["doctor", "--state-root", str(root), "--seat", "alpha", "--json"])
        assert rc in (0, 4), f"live doctor unexpected exit {rc}: out={out!r} err={err!r}"
        doc = json.loads(out)
        checks = {c["id"]: c["status"] for c in doc["checks"]}
        for cid in ("paths", "schema", "package", "collisions", "anchor", "token", "sidecar", "pin", "generation", "route", "proof", "identity", "grants", "db", "reserve", "storage"):
            assert checks[cid] == "pass", f"live doctor check {cid}={checks[cid]!r}"
        assert not any(c["status"] in ("fail", "unsafe") for c in doc["checks"])
    finally:
        if "server" in server_box:
            server_box["server"].should_exit = True
        thread.join(timeout=10.0)
        monkeypatch.setattr(_operations._listener, "build_managed_server", orig_build)
    assert not errors, f"serve thread errors: {errors}"
    assert rc_box == [0], f"serve did not exit cleanly: {rc_box}"


def test_secret_canary(tmp_path: Path, monkeypatch: Any) -> None:
    """Confirm seat tokens and listener secrets never leak to stdout or stderr across normal and error paths."""
    owner = private(tmp_path / "sec_owner")
    root = owner / "state"
    bind = f"127.0.0.1:{_free_port()}"
    outputs: list[str] = []

    monkeypatch.setenv("AGENT_BUS_SEAT", "alpha")
    for expected_rc, argv in (
        (0, ["init", "--state-root", str(root), "--bus", bind, "--apply", "--json"]),
        (0, ["setup", "--state-root", str(root), "--seat", "alpha", "--offline", "--apply", "--json"]),
        (4, ["doctor", "--state-root", str(root), "--seat", "alpha", "--offline", "--json"]),
        (0, ["admin", "verify-audit", "--state-root", str(root), "--json"]),
        (0, ["admin", "backup", "--state-root", str(root), "--out", str(root / "backups" / "exports" / "bk"), "--json"]),
    ):
        rc, out, err = _run_cli(argv)
        assert rc == expected_rc, f"{argv} expected rc={expected_rc}, got {rc}: out={out!r} err={err!r}"
        outputs.extend((out, err))

    secret_token = (root / "auth" / "seats" / "alpha" / "seat.token").read_text(encoding="utf-8").strip()
    assert len(secret_token) >= 24

    canary = f"canary-{secrets.token_hex(12)}"
    monkeypatch.setenv("AGENT_BUS_TOKEN", canary)
    rc, out, err = _run_cli(["read", "--state-root", str(root), "--json"])
    assert rc != 0
    outputs.extend((out, err))

    combined = "\n".join(outputs)
    for needle in (secret_token, secret_token[:16], canary):
        assert needle not in combined
        assert needle not in (root / "profile.json").read_text(encoding="utf-8")
        assert needle.encode("utf-8") not in (root / "bus.db").read_bytes()
        for audit_file in (root / "audit").glob("*.jsonl*"):
            assert needle not in audit_file.read_text(encoding="utf-8", errors="replace")


def test_restricted_ids(tmp_path: Path, monkeypatch: Any) -> None:
    """Verify seat anchor checks, positive integer ID bounds, seat syntax validation, and identity refusal."""
    root = private(tmp_path / "id_owner") / "state"

    monkeypatch.delenv("AGENT_BUS_SEAT", raising=False)
    rc, out, err = _run_cli(["read", "--state-root", str(root), "--json"])
    assert rc == 2 and json.loads(out)["error"] == "anchor_mismatch"

    monkeypatch.setenv("AGENT_BUS_SEAT", "alpha")
    rc, out, err = _run_cli(["read", "--state-root", str(root), "--seat", "beta", "--json"])
    assert rc == 2 and json.loads(out)["error"] == "anchor_mismatch"

    for bad_id in ("0", "-1", "abc", str(2**63)):
        rc, out, err = _run_cli(["read", "--state-root", str(root), "--id", bad_id, "--json"])
        assert rc == 2 and json.loads(out)["error"] == "usage_error"

    for bad_seat in ("../escape", "UPPER", "has space", "bad/slash"):
        rc, out, err = _run_cli(["setup", "--state-root", str(root), "--seat", bad_seat, "--json"])
        assert rc == 2

    def _bad_identity() -> dict[str, Any]:
        raise ManagedError("script_collision", 2)

    rc, out, err = _run_cli(["init", "--state-root", str(root), "--json"], identity=_bad_identity)
    assert rc == 2 and json.loads(out)["error"] == "script_collision"

    rc, out, err = _run_cli(["admin", "--", "--help"], identity=_bad_identity)
    assert rc == 2 and "script_collision" in err


def test_legacy_parity(tmp_path: Path) -> None:
    """Confirm all 7 scripts remain intact and `--` passthrough matches legacy argv[0], streams, and exit codes."""
    pyproject = REPO / "pyproject.toml"
    if pyproject.is_file():
        scripts = tomllib.loads(pyproject.read_text(encoding="utf-8"))["project"]["scripts"]
    else:
        dist = importlib_metadata.distribution("agent-bus-server")
        scripts = {ep.name: ep.value for ep in dist.entry_points if ep.group == "console_scripts"}
    assert scripts == EXPECTED_SCRIPTS

    direct_runner = tmp_path / "run_direct.py"
    direct_runner.write_text(
        "import importlib, sys\n"
        "mod = importlib.import_module(sys.argv[1])\n"
        "prog = sys.argv[2]\n"
        "rest = sys.argv[3:]\n"
        "sys.argv = [prog, *rest]\n"
        "rc = mod.main(rest)\n"
        "sys.exit(rc if isinstance(rc, int) else 0)\n",
        encoding="utf-8",
    )
    via_cli_runner = tmp_path / "run_via_cli.py"
    via_cli_runner.write_text(
        "import sys\n"
        "from agent_bus_mcp import cli\n"
        "sys.exit(cli.main(sys.argv[1:], identity=lambda: {'distribution': 'agent-bus-server', 'version': '0.3.0'}))\n",
        encoding="utf-8",
    )
    env = _subprocess_env()
    for cmd, mod_name, prog in (
        ("admin", "agent_bus_mcp.auth_admin", "agent-bus-admin"),
        ("poller", "agent_bus_mcp.poller", "agent-bus-poller"),
        ("exit-wake", "agent_bus_mcp.exit_wake", "agent-bus-exit-wake"),
    ):
        for tail in (["--help"], ["--definitely-unknown-flag"]):
            direct = subprocess.run([sys.executable, str(direct_runner), mod_name, prog, *tail], capture_output=True, text=True, env=env, check=False)
            wrapped = subprocess.run([sys.executable, str(via_cli_runner), cmd, "--", *tail], capture_output=True, text=True, env=env, check=False)
            assert wrapped.returncode == direct.returncode, f"{cmd} {tail}: rc {wrapped.returncode} != {direct.returncode}"
            assert wrapped.stdout == direct.stdout, f"{cmd} {tail}: stdout mismatch"
            assert wrapped.stderr == direct.stderr, f"{cmd} {tail}: stderr mismatch"


def test_commit_lost(tmp_path: Path, monkeypatch: Any) -> None:
    """Verify lost upstream connection emits outcome=unknown with no changed flag, and committed enrollment sets changed=true."""
    root = private(tmp_path / "lost_owner") / "state"
    monkeypatch.setenv("AGENT_BUS_SEAT", "alpha")

    class _LostClient:
        def __init__(self, *a: Any, **kw: Any) -> None:
            pass

        def __enter__(self) -> _LostClient:
            return self

        def __exit__(self, *a: Any) -> None:
            pass

        def request(self, frame: dict[str, Any]) -> dict[str, Any]:
            raise _managed_http._Failure("upstream_connection_lost")

    monkeypatch.setattr(_managed_http, "ManagedClient", _LostClient)
    rc, out, err = _run_cli(
        ["send", "--state-root", str(root), "--to", "beta", "--subject", "s", "--body-stdin", "--json"],
        stdin=_FakeTTY("body"),
    )
    assert rc == 1 and err == ""
    data = json.loads(out)
    assert data == {"v": 1, "ok": False, "error": "upstream_connection_lost", "outcome": "unknown"}
    assert "changed" not in data

    def _committed_setup(*a: Any, **kw: Any) -> dict[str, Any]:
        err_obj = ManagedError("host_write_failed", 1)
        err_obj.add_note("enrollment_committed")
        raise err_obj

    monkeypatch.setattr(_enrollment, "setup", _committed_setup)
    rc, out, err = _run_cli(
        ["setup", "--state-root", str(root), "--seat", "alpha", "--apply", "--json"]
    )
    assert rc == 1 and err == ""
    data2 = json.loads(out)
    assert data2 == {"v": 1, "ok": False, "error": "host_write_failed", "changed": True, "committed": True}
