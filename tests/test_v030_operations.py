# SPDX-License-Identifier: Apache-2.0
"""T11 tests: unified CLI parser, streams, lifecycle, secret canary, restricted IDs, legacy parity, and lost commits."""

from __future__ import annotations

import io
import json
import socket
import threading
import time
import tomllib
from pathlib import Path
from typing import Any

from agent_bus_mcp import _enrollment, _managed_http, _operations, cli
from agent_bus_mcp._errors import ManagedError
from agent_bus_mcp._private_io import private

REPO = Path(__file__).resolve().parent.parent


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


def test_parser_streams(tmp_path: Path, monkeypatch: Any) -> None:
    """Verify strict hand-rolled parser rules, help/version, TTY zero-arg refusal, and JSON stream discipline."""
    rc, out, err = _run_cli(["--help"])
    assert rc == 0 and "agent-bus-server" in out and err == ""

    rc, out, err = _run_cli(["--version"])
    assert rc == 0 and out.strip() == "0.3.0" and err == ""

    rc, out, err = _run_cli([], stdin=_FakeTTY("", tty=True))
    assert rc == 2 and "usage: agent-bus-server" in out and err == ""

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
        ["admin", "unknown-sub"],
        ["admin", "verify-audit", "--", "--help"],
    ):
        rc, out, err = _run_cli(bad)
        assert rc == 2, f"expected rc=2 for {bad}, got {rc} (out={out!r}, err={err!r})"

    root = private(tmp_path / "p_owner") / "state"
    rc, out, err = _run_cli(["init", "--state-root", str(root), "--bus", "127.0.0.1:8765", "--json"])
    assert rc == 0 and err == ""
    data = json.loads(out)
    assert data["v"] == 1 and data["ok"] is True and data["changed"] is False and data["planned"] is True
    assert not root.exists()

    rc, out, err = _run_cli(["init", "--state-root", str(root), "--unknown", "--json"])
    assert rc == 2 and err == ""
    data = json.loads(out)
    assert data == {"v": 1, "ok": False, "error": "usage_error", "changed": False}

    called: list[tuple[Path, str | None, bool]] = []

    def fake_proxy(p_root: Path, *, seat: str | None = None, check: bool = False, **kw: Any) -> int:
        called.append((p_root, seat, check))
        return 0

    monkeypatch.setattr("agent_bus_mcp.proxy.run", fake_proxy)
    rc, out, err = _run_cli([], stdin=_FakeTTY("", tty=False))
    assert rc == 0 and out == "" and err == ""
    assert len(called) == 1 and called[0][2] is False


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

        rc, out, err = _run_cli(
            [
                "send",
                "--state-root",
                str(root),
                "--to",
                "beta",
                "--subject",
                "wave-c2",
                "--body-stdin",
                "--json",
            ],
            stdin=_FakeTTY("hello from alpha"),
        )
        assert rc == 0, f"send failed: out={out!r} err={err!r}"
        sent = json.loads(out)
        assert sent["ok"] is True
        msg_id = int(sent["message_id"])

        monkeypatch.setenv("AGENT_BUS_SEAT", "beta")
        rc, out, err = _run_cli(["read", "--state-root", str(root), "--ids-only", "--json"])
        assert rc == 0, f"read ids-only failed: out={out!r} err={err!r}"
        assert json.loads(out)["ok"] is True

        rc, out, err = _run_cli(["read", "--state-root", str(root), "--id", str(msg_id), "--json"])
        assert rc == 0 and json.loads(out)["ok"] is True

        rc, out, err = _run_cli(["ack", "--state-root", str(root), "--id", str(msg_id), "--json"])
        assert rc == 0 and json.loads(out)["ok"] is True

        rc, out, err = _run_cli(
            ["complete", "--state-root", str(root), "--id", str(msg_id), "--result-stdin", "--json"],
            stdin=_FakeTTY("verified done"),
        )
        assert rc == 0 and json.loads(out)["ok"] is True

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

    monkeypatch.setenv("AGENT_BUS_SEAT", "alpha")
    rc, out, err = _run_cli(["read", "--state-root", str(root), "--json"])
    assert rc != 0
    outputs.extend((out, err))

    combined = "\n".join(outputs)
    assert secret_token not in combined
    assert secret_token[:16] not in combined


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


def test_legacy_parity(monkeypatch: Any) -> None:
    """Confirm all 6 legacy entrypoints remain intact and `--` passthrough forwards raw arguments."""
    data = tomllib.loads((REPO / "pyproject.toml").read_text(encoding="utf-8"))
    scripts = data["project"]["scripts"]
    expected = {
        "agent-bus-mcp": "agent_bus_mcp.server:main",
        "agent-bus-admin": "agent_bus_mcp.auth_admin:main",
        "agent-bus-auth-admin": "agent_bus_mcp.auth_admin:main",
        "agent-bus-exit-wake": "agent_bus_mcp.exit_wake:main",
        "agent-bus-poller": "agent_bus_mcp.poller:main",
        "agent-bus-web": "agent_bus_mcp.web_view:main",
        "agent-bus-server": "agent_bus_mcp.cli:main",
    }
    assert scripts == expected

    seen: list[tuple[str, list[str]]] = []

    def _make_stub(label: str) -> Any:
        def _main(argv: list[str] | None = None) -> int:
            seen.append((label, list(argv or [])))
            return 0

        return _main

    monkeypatch.setattr("agent_bus_mcp.auth_admin.main", _make_stub("admin"))
    monkeypatch.setattr("agent_bus_mcp.poller.main", _make_stub("poller"))
    monkeypatch.setattr("agent_bus_mcp.exit_wake.main", _make_stub("exit-wake"))

    for cmd in ("admin", "poller", "exit-wake"):
        rc, out, err = _run_cli([cmd, "--", "--help", "--custom", "1"])
        assert rc == 0 and err == ""
    assert seen == [
        ("admin", ["--help", "--custom", "1"]),
        ("poller", ["--help", "--custom", "1"]),
        ("exit-wake", ["--help", "--custom", "1"]),
    ]

    rc, out, err = _run_cli(["admin", "sub", "--", "--help"])
    assert rc == 2 and "usage_error" in err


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
