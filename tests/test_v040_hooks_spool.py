# SPDX-License-Identifier: Apache-2.0
"""Tests for FR-9: bounded hook/spool adapter, receipt-gated retirement, and plugin credential migration."""

from __future__ import annotations

import http.server
import importlib.util
import io as stdlib_io
import json
import os
import secrets
import socketserver
import sys
import threading
from pathlib import Path

import pytest

from agent_bus_mcp import _hook as hook
from agent_bus_mcp import _paths as paths
from agent_bus_mcp import _private_io as private_io
from agent_bus_mcp import _proof as proof
from agent_bus_mcp import _spool as spool
from agent_bus_mcp import cli
from agent_bus_mcp._errors import Exit, ManagedError

REPO = Path(__file__).resolve().parents[1]
BUS_HOOK_PATH = REPO / "plugins" / "agent-bus" / "scripts" / "bus_hook.py"
HOOKS_JSON_PATH = REPO / "plugins" / "agent-bus" / "hooks" / "hooks.json"


def _load_bus_hook():
    spec = importlib.util.spec_from_file_location("bus_hook_v040_test", BUS_HOOK_PATH)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def _make_profile_root(tmp_path: Path, *, seat: str = "seat-a", bound: str = "127.0.0.1:8765") -> tuple[Path, str]:
    root = tmp_path / "state"
    private_io.private(root)
    for rel in paths.DIRECTORIES:
        private_io.private(root / rel)
    epoch = secrets.token_hex(16)
    audit_dir = root / "audit"
    doc = {
        "v": 1,
        "bus": bound,
        "state_root": str(private_io.safe(root)),
        "owner": paths.owner(),
        "bus_epoch": epoch,
        "listener": {"active_gen": 1, "retiring_gen": None},
        "seats": [],
        "audit_checkpoint_dir": str(private_io.safe(audit_dir)),
        "machine": "fleet-primary",
        "broadcast_inboxes": ["fleet-primary", "fleet-secondary"],
        "security_alert_recipients": [],
        "dark_reader_notify": "",
        "read_byte_budget": 10000,
    }
    private_io.persist(root / "profile.json", doc)
    return root, epoch


def _install_managed_seat(
    root: Path, *, seat: str, role: str = "seat", kid: str = "kid0123456789abc", bik_gen: int = 1
) -> tuple[str, bytes, bytes]:
    bik = secrets.token_bytes(32)
    pin = proof.derive_pin(bik, kid)
    secret = secrets.token_hex(24)
    token = f"agentbus_{kid}.{secret}"
    tok_path, side_path, pin_path = paths.role_paths(root, seat, role)
    private_io.private(tok_path.parent)
    private_io.replace(tok_path, (token + "\n").encode("ascii"))
    private_io.persist(side_path, {"seat": seat, "role": role, "kid": kid})
    private_io.replace(pin_path, proof.encode_pin_document(bik_gen, pin))
    return token, bik, pin


def test_spool_ingest_duplicate_events_and_idempotent_receipts(tmp_path: Path) -> None:
    root, epoch = _make_profile_root(tmp_path)
    first = spool.ingest_ids(root, "seat-a", [10, 20, 10], session_id="sess-1")
    assert first["bus_epoch"] == epoch
    assert first["added_ids"] == [10, 20]
    assert first["pending_ids"] == [10, 20]
    assert first["newly_announced_ids"] == [10, 20]
    assert len(first["receipts"]) == 2
    receipt_10 = next(r["receipt"] for r in first["receipts"] if r["id"] == 10)

    # Duplicate ingestion for the same session must not duplicate entries or re-announce.
    second = spool.ingest_ids(root, "seat-a", [10, 20], session_id="sess-1")
    assert second["added_ids"] == []
    assert second["duplicate_count"] == 2
    assert second["pending_ids"] == [10, 20]
    assert second["newly_announced_ids"] == []
    assert next(r["receipt"] for r in second["receipts"] if r["id"] == 10) == receipt_10


def test_spool_interrupted_writes_and_corrupt_journal_recovery(tmp_path: Path) -> None:
    root, epoch = _make_profile_root(tmp_path)
    spool.ingest_ids(root, "seat-a", [5], session_id="sess-1")
    sdir = spool.spool_dir(root, epoch, "seat-a")
    # Simulate crashed partial temp files left behind by an interrupted publish.
    stray1 = sdir / ".publish-deadbeef.tmp"
    stray2 = sdir / "journal.json.tmp"
    stray1.write_bytes(b'{"partial":')
    stray2.write_bytes(b"corrupt")
    if os.name != "nt":
        os.chmod(stray1, 0o600)
        os.chmod(stray2, 0o600)

    res = spool.ingest_ids(root, "seat-a", [6], session_id="sess-1")
    assert res["pending_ids"] == [5, 6]
    assert not stray1.exists()
    assert not stray2.exists()

    # Corrupt journal.json directly -> read_health reports corrupt without modifying disk.
    jpath = sdir / "journal.json"
    jpath.write_bytes(b"{truncated")
    health = spool.read_health(root, "seat-a")
    assert health["ok"] is False
    assert health["state"] == "corrupt"
    assert health["last_error"] == "spool_corrupt"
    with pytest.raises(ManagedError) as exc_info:
        spool.ingest_ids(root, "seat-a", [7], session_id="sess-1")
    assert exc_info.value.code == "spool_corrupt"


def test_spool_retire_requires_exact_epoch_seat_stream_id_session_and_never_acks(
    tmp_path: Path,
) -> None:
    root, epoch = _make_profile_root(tmp_path)
    ing = spool.ingest_ids(root, "seat-a", [42], stream="directed", session_id="sess-owner")
    good_receipt = ing["receipts"][0]["receipt"]

    # default-session -> refused even with matching receipt & epoch
    ing_def = spool.ingest_ids(root, "seat-a", [42], stream="directed", session_id="default-session")
    def_receipt = ing_def["receipts"][0]["receipt"]
    with pytest.raises(ManagedError) as e_def:
        spool.retire_id(
            root,
            "seat-a",
            42,
            stream="directed",
            session_id="default-session",
            receipt=def_receipt,
            expected_epoch=epoch,
        )
    assert e_def.value.code == "invalid_session"
    assert e_def.value.exit_code == Exit.REFUSED

    # Wrong session -> refused
    with pytest.raises(ManagedError) as e1:
        spool.retire_id(
            root,
            "seat-a",
            42,
            stream="directed",
            session_id="sess-other",
            receipt=good_receipt,
            expected_epoch=epoch,
        )
    assert e1.value.code == "receipt_mismatch"
    assert e1.value.exit_code == Exit.REFUSED

    # Wrong receipt token for right session -> refused
    with pytest.raises(ManagedError) as e2:
        spool.retire_id(
            root,
            "seat-a",
            42,
            stream="directed",
            session_id="sess-owner",
            receipt="0" * 64,
            expected_epoch=epoch,
        )
    assert e2.value.code == "receipt_mismatch"

    # Non-hex receipt -> refused
    with pytest.raises(ManagedError) as e2b:
        spool.retire_id(
            root,
            "seat-a",
            42,
            stream="directed",
            session_id="sess-owner",
            receipt="not-a-hex-receipt",
            expected_epoch=epoch,
        )
    assert e2b.value.code == "receipt_mismatch"

    # Wrong stream -> refused
    with pytest.raises(ManagedError) as e3:
        spool.retire_id(
            root,
            "seat-a",
            42,
            stream="broadcast",
            session_id="sess-owner",
            receipt=good_receipt,
            expected_epoch=epoch,
        )
    assert e3.value.code == "id_not_pending"

    # Wrong or malformed epoch -> refused
    with pytest.raises(ManagedError) as e4:
        spool.retire_id(
            root,
            "seat-a",
            42,
            stream="directed",
            session_id="sess-owner",
            receipt=good_receipt,
            expected_epoch="f" * 32,
        )
    assert e4.value.code == "epoch_mismatch"

    with pytest.raises(ManagedError) as e4b:
        spool.retire_id(
            root,
            "seat-a",
            42,
            stream="directed",
            session_id="sess-owner",
            receipt=good_receipt,
            expected_epoch="bad-epoch",
        )
    assert e4b.value.code == "epoch_mismatch"

    # Wrong seat -> refused
    with pytest.raises(ManagedError) as e5:
        spool.retire_id(
            root,
            "seat-b",
            42,
            stream="directed",
            session_id="sess-owner",
            receipt=good_receipt,
            expected_epoch=epoch,
        )
    assert e5.value.code == "id_not_pending"

    # Exact tuple matches -> retires locally, NEVER calls bus ack_message.
    retired = spool.retire_id(
        root,
        "seat-a",
        42,
        stream="directed",
        session_id="sess-owner",
        receipt=good_receipt,
        expected_epoch=epoch,
    )
    assert retired["ok"] is True
    assert retired["retired_id"] == 42
    assert retired["bus_acked"] is False
    health = spool.read_health(root, "seat-a")
    assert health["pending_count"] == 0

    # Re-ingesting already-retired ID does not resurrect it as pending.
    again = spool.ingest_ids(root, "seat-a", [42], stream="directed", session_id="sess-owner")
    assert again["pending_ids"] == []


def test_spool_caps_pending_ids_and_journal_bytes(tmp_path: Path) -> None:
    assert spool.MAX_JOURNAL_BYTES == 4 * 1024 * 1024
    assert spool.MAX_PENDING_IDS == 10_000

    root, _ = _make_profile_root(tmp_path)
    spool.ingest_ids(root, "seat-a", [1, 2], session_id="sess-1", max_pending=3)
    with pytest.raises(ManagedError) as exc_cnt:
        spool.ingest_ids(root, "seat-a", [3, 4], session_id="sess-1", max_pending=3)
    assert exc_cnt.value.code == "spool_cap_exceeded"
    h1 = spool.read_health(root, "seat-a")
    assert h1["state"] == "cap_reached"
    assert h1["pending_count"] == 2  # prior journal intact

    with pytest.raises(ManagedError) as exc_bytes:
        spool.ingest_ids(root, "seat-a", [3], session_id="sess-1", max_bytes=128)
    assert exc_bytes.value.code == "spool_cap_exceeded"
    h2 = spool.read_health(root, "seat-a")
    assert h2["state"] == "cap_reached"
    assert h2["pending_count"] == 2


def test_spool_and_hook_revoked_credentials_and_zero_text_leakage(tmp_path: Path) -> None:
    root, epoch = _make_profile_root(tmp_path)
    secret_body = "TOP_SECRET_MESSAGE_BODY_CANARY_9911"

    def revoked_fetcher(_root, _seat, _role, _stream, _deadline):
        raise ManagedError("unauthorized", Exit.REFUSED)

    with pytest.raises(ManagedError) as exc:
        spool.sync_once(root, "seat-a", fetcher=revoked_fetcher)
    assert exc.value.code == "unauthorized"
    assert spool.read_health(root, "seat-a")["state"] == "revoked"

    rc, env = hook.run_hook(
        root,
        {"harness": "claude-code", "event": "Stop", "seat": "seat-a"},
        stdlib_io.BytesIO(
            json.dumps({"stop_hook_active": False, "session_id": "s1", "note": secret_body}).encode()
        ),
        fetcher=revoked_fetcher,
    )
    assert rc == int(Exit.REFUSED)
    assert env["health"] == "revoked"
    assert env["host_output"] == {}
    assert secret_body not in json.dumps(env)

    # Normal delivery must also never persist or emit any message text.
    called_tools: list[str] = []

    def ok_fetcher(_root, _seat, _role, _stream, _deadline):
        called_tools.append("read_inbox_ids")
        return [77, 88]

    rc_ok, env_ok = hook.run_hook(
        root,
        {"harness": "claude-code", "event": "Stop", "seat": "seat-a"},
        stdlib_io.BytesIO(
            json.dumps({"stop_hook_active": False, "session_id": "s2", "body": secret_body}).encode()
        ),
        fetcher=ok_fetcher,
    )
    assert rc_ok == 0
    assert called_tools == ["read_inbox_ids"]
    assert env_ok["host_output"]["decision"] == "block"
    assert "77, 88" in env_ok["host_output"]["reason"]
    assert secret_body not in json.dumps(env_ok)
    sdir = spool.spool_dir(root, epoch, "seat-a")
    for fn in ("journal.json", "health.json"):
        assert secret_body not in (sdir / fn).read_text(encoding="utf-8")


def test_hook_stdin_64k_cap_2s_budget_neutral_fallback_and_harnesses(tmp_path: Path) -> None:
    assert hook.MAX_STDIN_BYTES == 64 * 1024
    assert hook.DEFAULT_SYNC_BUDGET_S == 2.0
    root, _ = _make_profile_root(tmp_path)

    # Reject unknown adapter cleanly.
    with pytest.raises(ManagedError) as bad_h:
        hook.run_hook(root, {"harness": "unknown-tool", "event": "Stop"}, stdlib_io.BytesIO(b"{}"))
    assert bad_h.value.code == "unknown_harness"
    assert bad_h.value.exit_code == Exit.REFUSED

    # Reject > 64 KiB stdin cleanly.
    with pytest.raises(ManagedError) as big:
        hook.run_hook(
            root,
            {"harness": "codex", "event": "Stop", "seat": "seat-a"},
            stdlib_io.BytesIO(b"x" * (hook.MAX_STDIN_BYTES + 1)),
        )
    assert big.value.code == "stdin_too_large"
    assert big.value.exit_code == Exit.REFUSED

    # 2s sync budget expired -> exit 0, host-neutral output, uncertain health.
    def slow_fetcher(_root, _seat, _role, _stream, _deadline):
        raise TimeoutError("expired")

    rc_t, out_t = hook.run_hook(
        root,
        {"harness": "codex", "event": "Stop", "seat": "seat-a", "budget": 0.1},
        stdlib_io.BytesIO(b'{"stop_hook_active": false, "session_id": "s-slow"}'),
        fetcher=slow_fetcher,
    )
    assert rc_t == 0
    assert out_t["host_output"] == {}
    assert out_t["health"] == "uncertain"
    assert out_t["budget_expired"] is True
    assert spool.read_health(root, "seat-a")["state"] == "uncertain"

    # All 7 Tier-1 adapters produce structured non-empty output on unread mail.
    assert hook.TIER1_HARNESSES == frozenset(
        {"claude-code", "codex", "amp", "fx", "omp", "openclaw", "opencode"}
    )
    for idx, harness in enumerate(sorted(hook.TIER1_HARNESSES), start=1):
        rc_1, out_1 = hook.run_hook(
            root,
            {"harness": harness, "event": "Stop", "seat": "seat-a"},
            stdlib_io.BytesIO(
                json.dumps({"stop_hook_active": False, "session_id": f"tier1-{idx}"}).encode()
            ),
            fetcher=lambda *_a, n=idx: [100 + n],
        )
        assert rc_1 == 0
        assert out_1["tier"] == 1
        assert out_1["stub"] is False
        assert out_1["host_output"]

    # All documented Tier-2 stubs return clean neutral pass-through.
    assert len(hook.TIER2_STUBS) >= 3
    for stub in sorted(hook.TIER2_STUBS):
        rc_2, out_2 = hook.run_hook(
            root,
            {"harness": stub, "event": "Stop", "seat": "seat-a"},
            stdlib_io.BytesIO(b"{}"),
        )
        assert rc_2 == 0
        assert out_2["tier"] == 2
        assert out_2["stub"] is True
        assert out_2["host_output"] == {}


def test_cli_wiring_hook_and_spool_health_and_retire(tmp_path: Path) -> None:
    root, epoch = _make_profile_root(tmp_path)
    ing = spool.ingest_ids(root, "seat-a", [301], session_id="cli-sess")
    rec = ing["receipts"][0]["receipt"]

    out = stdlib_io.StringIO()
    err = stdlib_io.StringIO()
    rc = cli.main(
        ["spool", "--state-root", str(root), "--seat", "seat-a", "--health", "--json"],
        identity=lambda: {"v": 1},
        stdout=out,
        stderr=err,
    )
    assert rc == 0, (out.getvalue(), err.getvalue())
    rep = json.loads(out.getvalue())
    assert rep["pending_count"] == 1
    assert rep["state"] == "ok"

    out2 = stdlib_io.StringIO()
    rc2 = cli.main(
        [
            "spool",
            "--state-root",
            str(root),
            "--seat",
            "seat-a",
            "--retire-id",
            "301",
            "--session",
            "cli-sess",
            "--receipt",
            rec,
            "--epoch",
            epoch,
            "--json",
        ],
        identity=lambda: {"v": 1},
        stdout=out2,
        stderr=err,
    )
    assert rc2 == 0
    assert json.loads(out2.getvalue())["bus_acked"] is False

    # Unknown harness through CLI exits 2 (REFUSED).
    out3 = stdlib_io.StringIO()
    err3 = stdlib_io.StringIO()
    rc3 = cli.main(
        ["hook", "--state-root", str(root), "--harness", "bogus", "--event", "Stop", "--json"],
        identity=lambda: {"v": 1},
        stdin=stdlib_io.BytesIO(b"{}"),
        stdout=out3,
        stderr=err3,
    )
    assert rc3 == int(Exit.REFUSED)


class _ProofAndMcpServer:
    """Minimal loopback HTTP/1.1 keep-alive test server supporting /listener-proof and /mcp."""

    def __init__(self, *, pin: bytes, epoch: str, token: str, bad_tag: bool = False) -> None:
        self.pin = pin
        self.epoch = epoch
        self.token = token
        self.bad_tag = bad_tag
        self.seen_auth: list[str | None] = []
        self.seen_paths: list[str] = []
        self.instance_id = secrets.token_bytes(16)
        self._srv = self._start()

    def _start(self):
        parent = self

        class _H(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, fmt, *args):
                return None

            def do_POST(self):
                length = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(length)
                parent.seen_paths.append(self.path)
                parent.seen_auth.append(self.headers.get("Authorization"))
                if self.path == "/listener-proof":
                    req = proof.parse_request(raw)
                    s_nonce = secrets.token_bytes(32)
                    bound = f"127.0.0.1:{self.server.server_address[1]}"
                    resp_obj = proof.ProofResponse(
                        server_nonce=s_nonce,
                        instance_id=parent.instance_id,
                        bus_epoch=bytes.fromhex(parent.epoch),
                        bound=bound,
                    )
                    tag = proof.derive_tag(parent.pin, req, resp_obj)
                    if parent.bad_tag:
                        tag = bytes([tag[0] ^ 0xFF]) + tag[1:]
                    body = proof.encode_response(
                        proof.ProofResponse(
                            server_nonce=s_nonce,
                            instance_id=parent.instance_id,
                            bus_epoch=bytes.fromhex(parent.epoch),
                            bound=bound,
                            tag=tag,
                        )
                    )
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Connection", "keep-alive")
                    self.end_headers()
                    self.wfile.write(body)
                    return
                if self.path == "/mcp":
                    if self.headers.get("Authorization") != f"Bearer {parent.token}":
                        body = b'{"error":"unauthorized"}'
                        self.send_response(401)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(body)))
                        self.end_headers()
                        self.wfile.write(body)
                        return
                    rpc = json.loads(raw.decode("utf-8"))
                    method = rpc.get("method")
                    if method == "initialize":
                        out = {"jsonrpc": "2.0", "id": rpc["id"], "result": {"ok": True}}
                    elif method == "notifications/initialized":
                        self.send_response(202)
                        self.send_header("Content-Length", "0")
                        self.send_header("Connection", "keep-alive")
                        self.end_headers()
                        return
                    else:
                        out = {
                            "jsonrpc": "2.0",
                            "id": rpc["id"],
                            "result": {
                                "structuredContent": {
                                    "ok": True,
                                    "agent": "seat-a",
                                    "ids": [501, 502],
                                }
                            },
                        }
                    body = json.dumps(out).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.send_header("Mcp-Session-Id", "mcp-sess-1")
                    self.send_header("Connection", "keep-alive")
                    self.end_headers()
                    self.wfile.write(body)

        srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _H)
        srv.daemon_threads = True
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        return srv

    @property
    def bound(self) -> str:
        return f"127.0.0.1:{self._srv.server_address[1]}"

    def close(self) -> None:
        self._srv.shutdown()
        self._srv.server_close()


def test_plugin_bus_hook_managed_credentials_listener_proof_and_legacy_fallback(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    bh = _load_bus_hook()

    # Verify hooks.json preserves 20s Stop guard and 14,400s background wake host ceilings.
    hooks_doc = json.loads(HOOKS_JSON_PATH.read_text(encoding="utf-8"))
    stop_hooks = hooks_doc["hooks"]["Stop"][0]["hooks"]
    assert stop_hooks[0]["timeout"] == 20
    assert "--budget 14400" in stop_hooks[1]["command"]
    assert stop_hooks[1]["timeout"] == 14460
    assert stop_hooks[1]["asyncRewake"] is True

    # Verify narrower 2..41 [a-z0-9-] idle-wake seat grammar.
    assert bh.WAITER_SEAT_RE.fullmatch("ab") is not None
    assert bh.WAITER_SEAT_RE.fullmatch("a" + "b" * 40) is not None
    assert bh.WAITER_SEAT_RE.fullmatch("a") is None
    assert bh.WAITER_SEAT_RE.fullmatch("a" + "b" * 41) is None
    assert bh.WAITER_SEAT_RE.fullmatch("seat_bad") is None
    assert bh.WAITER_SEAT_RE.fullmatch("seat.bad") is None

    # 1-release token_env fallback emits stderr deprecation warning and reports legacy-unverified.
    legacy_cfg = bh.load_config(
        {
            "AGENT_BUS_SEAT": "seat-a",
            "BUSWATCH_TETHER_BUS_URL": "http://127.0.0.1:8765/mcp",
            "AGENT_BUS_HOOK_TOKEN_ENV": "MY_LEGACY_TOK",
            "MY_LEGACY_TOK": "tok-legacy-secret-1234",
        }
    )
    assert legacy_cfg is not None
    assert legacy_cfg.auth_mode == "legacy-unverified"
    stderr_out = capsys.readouterr().err
    assert "deprecated" in stderr_out.lower()
    assert "legacy-unverified" in stderr_out
    assert "tok-legacy-secret-1234" not in stderr_out

    # FR-0 managed credentials behind verified listener proof on the same socket.
    root_tmp, epoch = _make_profile_root(tmp_path)
    token, _bik, pin = _install_managed_seat(root_tmp, seat="seat-a")
    srv = _ProofAndMcpServer(pin=pin, epoch=epoch, token=token, bad_tag=False)
    try:
        # Update profile.json bound address to live test server port.
        pdoc = private_io.read(root_tmp / "profile.json")
        pdoc["bus"] = srv.bound
        private_io.persist(root_tmp / "profile.json", pdoc)

        env = {"AGENT_BUS_SEAT": "seat-a", "AGENT_BUS_STATE_ROOT": str(root_tmp)}
        cfg = bh.load_config(env)
        assert cfg is not None
        assert cfg.auth_mode == "managed-verified"
        ids, truncated = bh.unread_ids(cfg)
        assert ids == [501, 502]
        assert truncated is False
        assert srv.seen_paths[0] == "/listener-proof"
        assert srv.seen_auth[0] is None  # NEVER send Bearer before proof!
        assert srv.seen_paths[1] == "/mcp"
        assert srv.seen_auth[1] == f"Bearer {token}"
    finally:
        srv.close()

    # Forged listener proof tag -> refused BEFORE Bearer token is ever sent!
    bad_srv = _ProofAndMcpServer(pin=pin, epoch=epoch, token=token, bad_tag=True)
    try:
        pdoc = private_io.read(root_tmp / "profile.json")
        pdoc["bus"] = bad_srv.bound
        private_io.persist(root_tmp / "profile.json", pdoc)
        cfg_bad = bh.load_config({"AGENT_BUS_SEAT": "seat-a", "AGENT_BUS_STATE_ROOT": str(root_tmp)})
        assert cfg_bad is not None
        with pytest.raises(bh.BusUnavailable):
            bh.unread_ids(cfg_bad)
        assert bad_srv.seen_paths == ["/listener-proof"]
        assert bad_srv.seen_auth == [None]
    finally:
        bad_srv.close()


def test_spool_cli_retire_requires_receipt_epoch_and_non_default_session(tmp_path: Path) -> None:
    root, epoch = _make_profile_root(tmp_path)
    ing = spool.ingest_ids(root, "seat-a", [701], session_id="real-sess")
    rec = ing["receipts"][0]["receipt"]
    base = ["spool", "--state-root", str(root), "--seat", "seat-a", "--retire-id", "701"]

    for bad_args in (
        [*base, "--session", "real-sess", "--epoch", epoch],  # missing --receipt
        [*base, "--session", "real-sess", "--receipt", rec],  # missing --epoch
        [*base, "--receipt", rec, "--epoch", epoch],  # missing --session
        [*base, "--session", "default-session", "--receipt", rec, "--epoch", epoch],
    ):
        rc = cli.main(
            bad_args,
            identity=lambda: {"v": 1},
            stdout=stdlib_io.StringIO(),
            stderr=stdlib_io.StringIO(),
        )
        assert rc == int(Exit.REFUSED), bad_args


def test_spool_receipt_cap_fails_closed_without_evicting_established_receipt(
    tmp_path: Path,
) -> None:
    root, epoch = _make_profile_root(tmp_path)
    first = spool.ingest_ids(root, "seat-a", [901], session_id="sess-00")
    first_receipt = first["receipts"][0]["receipt"]
    for i in range(1, spool.MAX_RECEIPTS_PER_ID):
        spool.ingest_ids(root, "seat-a", [901], session_id=f"sess-{i:02d}")

    # 33rd distinct session must fail closed rather than evicting sess-00.
    with pytest.raises(ManagedError) as exc:
        spool.ingest_ids(root, "seat-a", [901], session_id="sess-overflow")
    assert exc.value.code == "receipt_cap_reached"
    assert exc.value.exit_code == Exit.REFUSED

    # Existing session-00 receipt is preserved and can still retire the ID.
    retired = spool.retire_id(
        root,
        "seat-a",
        901,
        session_id="sess-00",
        receipt=first_receipt,
        expected_epoch=epoch,
    )
    assert retired["ok"] is True
    assert retired["retired_id"] == 901


def test_stop_continuation_requires_literal_true_and_text_stdin_bounds_utf8_bytes(
    tmp_path: Path,
) -> None:
    root, _ = _make_profile_root(tmp_path)

    # Non-boolean / falsy stop_hook_active values must NOT bypass the Stop guard.
    for idx, flag_val in enumerate((0, "", "false", [], {}, False, None)):
        rc, out = hook.run_hook(
            root,
            {"harness": "claude-code", "event": "Stop", "seat": "seat-a"},
            stdlib_io.BytesIO(
                json.dumps({"stop_hook_active": flag_val, "session_id": f"s-flag-{idx}"}).encode()
            ),
            fetcher=lambda *_a, n=idx: [800 + n],
        )
        assert rc == 0
        assert out["host_output"]["decision"] == "block", f"bypassed for {flag_val!r}"

    # Literal True suppresses Stop continuation cleanly.
    rc_true, out_true = hook.run_hook(
        root,
        {"harness": "claude-code", "event": "Stop", "seat": "seat-a"},
        stdlib_io.BytesIO(json.dumps({"stop_hook_active": True, "session_id": "s-true"}).encode()),
        fetcher=lambda *_a: [899],
    )
    assert rc_true == 0
    assert out_true["host_output"] == {}

    # Text-stream fallback (no .buffer) must bound UTF-8 bytes incrementally without reading all.
    class _TrackingTextStream:
        def __init__(self, text: str) -> None:
            self._s = stdlib_io.StringIO(text)
            self.chars_read = 0

        def read(self, n: int = -1) -> str:
            chunk = self._s.read(n)
            self.chars_read += len(chunk)
            return chunk

    # 4-byte emoji repeated 40_000 times = 160_000 UTF-8 bytes (> 64 KiB cap).
    emoji_stream = _TrackingTextStream("\U0001f680" * 40_000)
    with pytest.raises(ManagedError) as exc_utf8:
        hook.read_bounded_stdin(emoji_stream, limit=hook.MAX_STDIN_BYTES)
    assert exc_utf8.value.code == "stdin_too_large"
    assert emoji_stream.chars_read <= (hook.MAX_STDIN_BYTES // 4) + 2048


def test_reparse_and_symlink_hardening_in_spool_and_bus_hook(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bh = _load_bus_hook()
    root, epoch = _make_profile_root(tmp_path)
    _install_managed_seat(root, seat="seat-a")

    # 1. _spool._cleanup_stray_temps refuses symlink/reparse .tmp entries.
    spool.ingest_ids(root, "seat-a", [601], session_id="sess-reparse")
    sdir = spool.spool_dir(root, epoch, "seat-a")
    evil_tmp = sdir / ".publish-evil.tmp"
    evil_tmp.write_bytes(b"trap")
    monkeypatch.setattr(spool, "_is_link_or_reparse", lambda p: p.name == ".publish-evil.tmp")
    with pytest.raises(ManagedError) as exc_tmp:
        spool.ingest_ids(root, "seat-a", [602], session_id="sess-reparse")
    assert exc_tmp.value.code == "unsafe_spool_temp"
    assert evil_tmp.exists()

    # 2. bus_hook._check_managed_path rejects reparse/symlink on root, ancestor, or leaf.
    auth_dir = str((root / "auth").resolve())
    orig_check = bh._is_link_or_reparse
    monkeypatch.setattr(
        bh,
        "_is_link_or_reparse",
        lambda p: True if str(Path(p).resolve()) == auth_dir else orig_check(p),
    )
    with pytest.raises(bh.ConfigError, match="symlink or reparse point"):
        bh.load_config({"AGENT_BUS_SEAT": "seat-a", "AGENT_BUS_STATE_ROOT": str(root)})

    # 3. bus_hook._call_tool_managed sets auto_open=0 and refuses if proof socket drops.
    monkeypatch.setattr(bh, "_is_link_or_reparse", orig_check)
    token, _bik, pin = _install_managed_seat(root, seat="seat-a")
    drop_paths: list[str] = []
    drop_auth: list[str | None] = []

    class _DropAfterProof(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            return None

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(length)
            drop_paths.append(self.path)
            drop_auth.append(self.headers.get("Authorization"))
            if self.path == "/listener-proof":
                req = proof.parse_request(raw)
                s_nonce = secrets.token_bytes(32)
                bound = f"127.0.0.1:{self.server.server_address[1]}"
                inst = secrets.token_bytes(16)
                resp_obj = proof.ProofResponse(
                    server_nonce=s_nonce,
                    instance_id=inst,
                    bus_epoch=bytes.fromhex(epoch),
                    bound=bound,
                )
                tag = proof.derive_tag(pin, req, resp_obj)
                body = proof.encode_response(
                    proof.ProofResponse(
                        server_nonce=s_nonce,
                        instance_id=inst,
                        bus_epoch=bytes.fromhex(epoch),
                        bound=bound,
                        tag=tag,
                    )
                )
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                self.wfile.write(body)
                self.wfile.flush()
                # Force-close the underlying socket even though keep-alive was advertised.
                self.close_connection = True

    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _DropAfterProof)
    srv.daemon_threads = True
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        pdoc = private_io.read(root / "profile.json")
        pdoc["bus"] = f"127.0.0.1:{srv.server_address[1]}"
        private_io.persist(root / "profile.json", pdoc)
        cfg = bh.load_config({"AGENT_BUS_SEAT": "seat-a", "AGENT_BUS_STATE_ROOT": str(root)})
        assert cfg is not None
        with pytest.raises(bh.BusUnavailable):
            bh.unread_ids(cfg)
        # Never reconnected a fresh unverified socket with the Bearer token!
        assert drop_paths == ["/listener-proof"]
        assert drop_auth == [None]
        assert token not in repr(drop_auth)
    finally:
        srv.shutdown()
        srv.server_close()


def test_managed_wake_uses_supported_exit_wake_flags(tmp_path: Path) -> None:
    bh = _load_bus_hook()
    root, _ = _make_profile_root(tmp_path, bound="127.0.0.1:8765")
    _install_managed_seat(root, seat="seat-a")
    bus_dir = tmp_path / "busdir"
    bus_dir.mkdir()
    cursor_file = bus_dir / "buswake-seat-a.cursor.json"
    cursor_file.write_text('{"offset": 0}\n', encoding="utf-8")

    captured: list[list[str]] = []

    def fake_run_waiter(argv: list[str], _timeout: float) -> int:
        captured.append(list(argv))
        return 0

    def fake_fetch(_cfg, _timeout=None, since_id=-1):
        # Empty on arm check before waiter runs; unread id 42 once waiter returns.
        return ([42], False) if captured else ([], False)

    env = {
        "AGENT_BUS_SEAT": "seat-a",
        "AGENT_BUS_STATE_ROOT": str(root),
        "AGENT_BUS_HOOK_BUS_DIR": str(bus_dir),
        "AGENT_BUS_EXIT_WAKE": "/opt/fake/agent-bus-exit-wake",
        "CLAUDE_PLUGIN_DATA": str(tmp_path / "plugin-data"),
    }
    rc, msg = bh.wake(
        b'{"stop_hook_active": false, "session_id": "wake-sess-1"}',
        env,
        60.0,
        run_waiter=fake_run_waiter,
        fetch=fake_fetch,
        sleep=lambda _s: None,
    )
    assert rc == 2
    assert "42" in msg
    assert len(captured) == 1
    argv = captured[0]
    assert "--managed" not in argv
    assert "--state-root" not in argv
    assert "--role" not in argv
    assert "--bus-url" in argv
    assert "http://127.0.0.1:8765/mcp" in argv
    assert "--no-exit-summary" in argv
    assert "--no-ack-filter" in argv
    assert "--no-broadcast-filter" in argv


def test_managed_bus_call_enforces_overall_deadline_on_trickling_server(tmp_path: Path) -> None:
    import time as stdlib_time

    bh = _load_bus_hook()
    root, epoch = _make_profile_root(tmp_path)
    token, _bik, pin = _install_managed_seat(root, seat="seat-a")

    class _TrickleHandler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, fmt, *args):
            return None

        def do_POST(self):
            length = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(length)
            if self.path == "/listener-proof":
                req = proof.parse_request(raw)
                s_nonce = secrets.token_bytes(32)
                bound = f"127.0.0.1:{self.server.server_address[1]}"
                inst = secrets.token_bytes(16)
                resp_obj = proof.ProofResponse(
                    server_nonce=s_nonce,
                    instance_id=inst,
                    bus_epoch=bytes.fromhex(epoch),
                    bound=bound,
                )
                tag = proof.derive_tag(pin, req, resp_obj)
                body = proof.encode_response(
                    proof.ProofResponse(
                        server_nonce=s_nonce,
                        instance_id=inst,
                        bus_epoch=bytes.fromhex(epoch),
                        bound=bound,
                        tag=tag,
                    )
                )
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Connection", "keep-alive")
                self.end_headers()
                self.wfile.write(body)
                self.wfile.flush()
                return
            # Trickle 1 byte every 50ms (well below per-read timeout=0.3s, but 2s total > 0.3s).
            payload = b" " * 40
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.send_header("Connection", "keep-alive")
            self.end_headers()
            try:
                for idx in range(len(payload)):
                    self.wfile.write(payload[idx : idx + 1])
                    self.wfile.flush()
                    stdlib_time.sleep(0.05)
            except OSError:
                return

    srv = socketserver.ThreadingTCPServer(("127.0.0.1", 0), _TrickleHandler)
    srv.daemon_threads = True
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        pdoc = private_io.read(root / "profile.json")
        pdoc["bus"] = f"127.0.0.1:{srv.server_address[1]}"
        private_io.persist(root / "profile.json", pdoc)
        cfg = bh.load_config({"AGENT_BUS_SEAT": "seat-a", "AGENT_BUS_STATE_ROOT": str(root)})
        assert cfg is not None
        assert cfg.token == token
        started = stdlib_time.monotonic()
        with pytest.raises(bh.BusUnavailable):
            bh.unread_ids(cfg, timeout=0.3)
        elapsed = stdlib_time.monotonic() - started
        assert elapsed < 1.2, f"trickling listener bypassed overall deadline ({elapsed:.2f}s)"
    finally:
        srv.shutdown()
        srv.server_close()


def test_stop_guard_blocks_on_already_announced_pending_mail(tmp_path: Path) -> None:
    root, _ = _make_profile_root(tmp_path)
    payload_false = json.dumps({"stop_hook_active": False, "session_id": "sess-repeat"}).encode()
    payload_true = json.dumps({"stop_hook_active": True, "session_id": "sess-repeat"}).encode()

    # 1. PreToolUse announces [811] and records the session receipt.
    rc1, out1 = hook.run_hook(
        root,
        {"harness": "claude-code", "event": "PreToolUse", "seat": "seat-a"},
        stdlib_io.BytesIO(payload_false),
        fetcher=lambda *_a: [811],
    )
    assert rc1 == 0
    assert out1["action"] == "deliver"
    assert out1["host_output"].get("systemMessage")

    # 2. A second PreToolUse for the same session is a noop (avoids repeat tool-call spam).
    rc2, out2 = hook.run_hook(
        root,
        {"harness": "claude-code", "event": "PreToolUse", "seat": "seat-a"},
        stdlib_io.BytesIO(payload_false),
        fetcher=lambda *_a: [811],
    )
    assert rc2 == 0
    assert out2["action"] == "noop"
    assert out2["host_output"] == {}

    # 3. Stop MUST still block while directed mail [811] remains pending & unretired.
    rc3, out3 = hook.run_hook(
        root,
        {"harness": "claude-code", "event": "Stop", "seat": "seat-a"},
        stdlib_io.BytesIO(payload_false),
        fetcher=lambda *_a: [811],
    )
    assert rc3 == 0
    assert out3["action"] == "deliver"
    assert out3["host_output"]["decision"] == "block"
    assert "811" in out3["host_output"]["reason"]
    assert [r["id"] for r in out3["receipts"]] == [811]

    # 4. Stop continuation (stop_hook_active=True) still exits cleanly without looping.
    rc4, out4 = hook.run_hook(
        root,
        {"harness": "claude-code", "event": "Stop", "seat": "seat-a"},
        stdlib_io.BytesIO(payload_true),
        fetcher=lambda *_a: [811],
    )
    assert rc4 == 0
    assert out4["action"] == "neutral_stop_continuation"
    assert out4["host_output"] == {}


def test_hook_budget_expiry_after_sync_preserves_retryable_announcement(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import time as stdlib_time

    root, _ = _make_profile_root(tmp_path)
    stdin_bytes = json.dumps({"session_id": "sess-budget-retry"}).encode()

    # Simulate sync_once finishing just past deadline.end (slow disk write crossing budget).
    orig_sync = spool.sync_once

    def slow_finish_sync(*args, **kwargs):
        res = orig_sync(*args, **kwargs)
        # Advance perf_counter inside run_hook past deadline.end (0.08s > 0.05s budget).
        stdlib_time.sleep(0.08)
        return res

    monkeypatch.setattr(spool, "sync_once", slow_finish_sync)
    rc1, out1 = hook.run_hook(
        root,
        {"harness": "claude-code", "event": "PreToolUse", "seat": "seat-a", "budget": 0.05},
        stdlib_io.BytesIO(stdin_bytes),
        fetcher=lambda *_a: [912],
    )
    assert rc1 == 0
    assert out1["action"] == "neutral_budget_fallback"
    assert out1["budget_expired"] is True
    assert out1["host_output"] == {}

    # Next non-Stop hook invocation in the SAME session MUST still announce [912].
    monkeypatch.setattr(spool, "sync_once", orig_sync)
    rc2, out2 = hook.run_hook(
        root,
        {"harness": "claude-code", "event": "PreToolUse", "seat": "seat-a", "budget": 2.0},
        stdlib_io.BytesIO(stdin_bytes),
        fetcher=lambda *_a: [912],
    )
    assert rc2 == 0
    assert out2["action"] == "deliver"
    assert out2["announced_ids"] == [912]
    assert "912" in out2["host_output"]["systemMessage"]


def test_spool_fetch_paginates_directed_and_broadcast_streams_and_persists_cursor(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agent_bus_mcp import _managed_http as managed_http

    root, _ = _make_profile_root(tmp_path)
    seen_calls: list[tuple[str, dict[str, object]]] = []

    class _FakeClient:
        def __init__(self, *_a, **_kw) -> None:
            pass

        def __enter__(self):
            return self

        def __exit__(self, *_a):
            return False

        def request(self, frame: dict[str, object], *, deadline=None) -> dict[str, object]:
            params = frame["params"]
            assert isinstance(params, dict)
            name = str(params["name"])
            args = dict(params["arguments"])
            seen_calls.append((name, args))
            since_id = int(args["since_id"])
            if name == "read_inbox_ids":
                if since_id == 0:
                    ids = list(range(1, 201))
                elif since_id == 200:
                    ids = [201, 202, 203]
                else:
                    ids = []
                body = {
                    "ok": True,
                    "agent": args["agent"],
                    "ids": ids,
                    "ts": {str(i): 1.0 for i in ids},
                    "next_since_id": ids[-1] if ids else since_id,
                }
            else:
                # 200 non-waking historical broadcasts on page 1, urgent broadcast 249 on page 2.
                if since_id == 0:
                    body = {
                        "ok": True,
                        "agent": args["agent"],
                        "ids": [],
                        "ts": {},
                        "next_since_id": 200,
                        "scanned": 200,
                        "head_id": 250,
                    }
                elif since_id == 200:
                    body = {
                        "ok": True,
                        "agent": args["agent"],
                        "ids": [249],
                        "ts": {"249": 2.0},
                        "next_since_id": 250,
                        "scanned": 50,
                        "head_id": 250,
                    }
                else:
                    body = {
                        "ok": True,
                        "agent": args["agent"],
                        "ids": [],
                        "ts": {},
                        "next_since_id": since_id,
                        "scanned": 0,
                        "head_id": 250,
                    }
            return {
                "jsonrpc": "2.0",
                "id": frame["id"],
                "result": {"structuredContent": body},
            }

    monkeypatch.setattr(managed_http, "ManagedClient", _FakeClient)

    # Directed stream paginates past 200 and persists cursor=203.
    dir1 = spool.sync_once(root, "seat-a", stream="directed", session_id="sess-page")
    assert len(dir1["pending_ids"]) == 203
    assert dir1["pending_ids"][-3:] == [201, 202, 203]
    assert dir1["cursor"] == 203
    assert [c[1]["since_id"] for c in seen_calls if c[0] == "read_inbox_ids"] == [0, 200]

    # Second directed sync starts from persisted cursor=203.
    seen_calls.clear()
    dir2 = spool.sync_once(root, "seat-a", stream="directed", session_id="sess-page")
    assert dir2["cursor"] == 203
    assert [c[1]["since_id"] for c in seen_calls if c[0] == "read_inbox_ids"] == [203]

    # Broadcast stream skips 200 non-waking rows to deliver row 249 and persists cursor=250.
    seen_calls.clear()
    bc1 = spool.sync_once(root, "seat-a", stream="broadcast", session_id="sess-page")
    assert bc1["pending_ids"] == [249]
    assert bc1["cursor"] == 250
    assert [c[1]["since_id"] for c in seen_calls if c[0] == "read_broadcast_wake_ids"] == [0, 200]

    # Second broadcast sync resumes from cursor=250.
    seen_calls.clear()
    bc2 = spool.sync_once(root, "seat-a", stream="broadcast", session_id="sess-page")
    assert bc2["cursor"] == 250
    assert [c[1]["since_id"] for c in seen_calls if c[0] == "read_broadcast_wake_ids"] == [250]
