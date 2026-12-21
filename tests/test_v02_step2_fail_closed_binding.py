# SPDX-License-Identifier: Apache-2.0
"""v0.2 Step 2 tests: fail-closed remote binding, env/flag disposition, and undeclared-tunnel tripwire.

Covers every required refusal and runtime invariant in
``docs/design/v0.2-remote-access.md`` Section 5 across both environment-variable
and CLI-flag configuration paths.
"""

from __future__ import annotations

import asyncio
import datetime
import json
import os
import socket
import stat
import subprocess
import time
from pathlib import Path
from typing import Any

import httpx
import pytest

from agent_bus_mcp import auth_client, auth_server, server


def _private_dir(tmp_path: Path, name: str) -> Path:
    d = tmp_path / name
    d.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        os.chmod(d, 0o700)
    else:
        auth_client.protect_windows_path(d, is_dir=True)
    return d


def _iso_utc(offset_seconds: float) -> str:
    dt = datetime.datetime.fromtimestamp(
        time.time() + offset_seconds, tz=datetime.timezone.utc
    )
    return dt.isoformat().replace("+00:00", "Z")


def _clean_bus_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> Path:
    """Reset all AGENT_BUS_* env vars to a clean isolated temporary directory."""
    for key in list(os.environ):
        if key.startswith("AGENT_BUS_"):
            monkeypatch.delenv(key, raising=False)
    base = _private_dir(tmp_path, "bus_home")
    db = base / "bus.db"
    monkeypatch.setenv("AGENT_BUS_DB", str(db))
    monkeypatch.setenv("AGENT_BUS_HOST", "127.0.0.1")
    monkeypatch.setenv("AGENT_BUS_PORT", "18801")
    return db


def _write_active_registry(tmp_path: Path, name: str = "reg") -> tuple[Path, str, dict[str, Any]]:
    d = _private_dir(tmp_path, name)
    reg = d / "auth_keys.json"
    tok, rec, _ = auth_server.mint_token(
        seat="seat-alpha",
        scope="bus",
        allowed_tools=sorted(auth_server.ALL_SEAT_TOOLS),
        expires_at=time.time() + 3600,
    )
    auth_server.write_auth_keys_file(reg, [rec])
    return reg, tok, rec


def _mcp_headers(
    token: str | None = None,
    *,
    host: str = "127.0.0.1:18801",
    extra: dict[str, str] | None = None,
) -> dict[str, str]:
    hdrs = {
        "Host": host,
        "Accept": "application/json, text/event-stream",
        "Content-Type": "application/json",
    }
    if token is not None:
        hdrs["Authorization"] = f"Bearer {token}"
    if extra:
        hdrs.update(extra)
    return hdrs


def _run_cli_expect_exit(argv: list[str]) -> SystemExit:
    with pytest.raises(SystemExit) as exc_info:
        server.main(argv)
    return exc_info.value


def test_loopback_default_no_keys_allows_off(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _clean_bus_env(monkeypatch, tmp_path)

    # Env-only path
    cfg_env = server._validate_runtime_posture()
    assert cfg_env.host == "127.0.0.1"
    assert cfg_env.effective_mode == "off"
    assert cfg_env.is_exposed is False
    assert cfg_env.has_active_keys is False

    # CLI-flag path
    args = server._parse_args(["--host", "127.0.0.1", "--port", "18802", "--db", str(db)])
    eff_keys, is_explicit = server._discover_auth_keys_path(
        db_path=args.db, explicit_auth_keys=args.auth_keys
    )
    cfg_cli = server._validate_runtime_posture(
        host=args.host,
        port=args.port,
        db_path=args.db,
        auth_keys_path=eff_keys,
        is_explicit_keys=is_explicit,
        explicit_mode=args.auth_mode,
    )
    assert cfg_cli.effective_mode == "off"
    assert cfg_cli.is_exposed is False


def test_active_keys_auto_default_to_enforce(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _clean_bus_env(monkeypatch, tmp_path)
    reg, _tok, _rec = _write_active_registry(tmp_path, "auto_enforce_reg")

    # Env-only path (AGENT_BUS_AUTH_MODE unset)
    monkeypatch.setenv("AGENT_BUS_AUTH_KEYS", str(reg))
    cfg_env = server._validate_runtime_posture()
    assert cfg_env.effective_mode == "enforce"
    assert cfg_env.has_active_keys is True

    # CLI-flag path (--auth-mode omitted)
    monkeypatch.delenv("AGENT_BUS_AUTH_KEYS", raising=False)
    args = server._parse_args(["--db", str(db), "--auth-keys", str(reg)])
    cfg_cli = server._validate_runtime_posture(
        db_path=args.db,
        auth_keys_path=args.auth_keys,
        is_explicit_keys=True,
        explicit_mode=args.auth_mode,
    )
    assert cfg_cli.effective_mode == "enforce"


@pytest.mark.parametrize("bad_mode", ["off", "shadow"])
def test_active_keys_refuse_off_or_shadow_without_override(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad_mode: str
) -> None:
    db = _clean_bus_env(monkeypatch, tmp_path)
    reg, _tok, _rec = _write_active_registry(tmp_path, f"refuse_{bad_mode}")

    # Env-only refusal
    monkeypatch.setenv("AGENT_BUS_AUTH_KEYS", str(reg))
    monkeypatch.setenv("AGENT_BUS_AUTH_MODE", bad_mode)
    with pytest.raises(SystemExit, match="refusing auth mode"):
        server._validate_runtime_posture()

    # CLI-flag refusal (main exits before binding any socket)
    monkeypatch.delenv("AGENT_BUS_AUTH_KEYS", raising=False)
    monkeypatch.delenv("AGENT_BUS_AUTH_MODE", raising=False)
    exc = _run_cli_expect_exit(
        ["--db", str(db), "--auth-keys", str(reg), "--auth-mode", bad_mode]
    )
    assert "refusing auth mode" in str(exc)

    # Positive control: explicit <= 24h loopback override permits off/shadow
    cfg_ok = server._validate_runtime_posture(
        db_path=db,
        auth_keys_path=reg,
        explicit_mode=bad_mode,
        insecure_override_until=_iso_utc(600),
    )
    assert cfg_ok.effective_mode == bad_mode


@pytest.mark.parametrize("val", ["1", "0", "true", "yes", " "])
def test_allow_non_loopback_env_always_refused(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, val: str
) -> None:
    db = _clean_bus_env(monkeypatch, tmp_path)
    dir_tag = "ws" if val.isspace() else val
    reg, _tok, _rec = _write_active_registry(tmp_path, f"del_env_{dir_tag}")
    monkeypatch.setenv("AGENT_BUS_ALLOW_NON_LOOPBACK", val)

    # Refused on loopback off
    with pytest.raises(SystemExit, match="AGENT_BUS_ALLOW_NON_LOOPBACK"):
        server._validate_runtime_posture()

    # Refused even with active keys and enforce mode
    monkeypatch.setenv("AGENT_BUS_AUTH_KEYS", str(reg))
    monkeypatch.setenv("AGENT_BUS_AUTH_MODE", "enforce")
    with pytest.raises(ValueError, match="AGENT_BUS_ALLOW_NON_LOOPBACK"):
        server.build_server_instance(db_path=db, auth_keys_path=reg, mode="enforce")

    # Refused via CLI main()
    exc = _run_cli_expect_exit(["--db", str(db), "--auth-keys", str(reg), "--auth-mode", "enforce"])
    assert "AGENT_BUS_ALLOW_NON_LOOPBACK" in str(exc)


@pytest.mark.parametrize("bad_mode", ["off", "shadow"])
def test_non_loopback_refuses_off_and_shadow_env_and_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad_mode: str
) -> None:
    db = _clean_bus_env(monkeypatch, tmp_path)
    reg, _tok, _rec = _write_active_registry(tmp_path, f"non_lb_{bad_mode}")

    # Env-only non-loopback IP (0.0.0.0)
    monkeypatch.setenv("AGENT_BUS_HOST", "0.0.0.0")
    monkeypatch.setenv("AGENT_BUS_AUTH_KEYS", str(reg))
    monkeypatch.setenv("AGENT_BUS_AUTH_MODE", bad_mode)
    with pytest.raises(SystemExit, match="refused on exposed"):
        server._validate_runtime_posture()

    # CLI-flag non-loopback IP (:: and 198.51.100.10)
    monkeypatch.setenv("AGENT_BUS_HOST", "127.0.0.1")
    monkeypatch.delenv("AGENT_BUS_AUTH_MODE", raising=False)
    for host in ("0.0.0.0", "::", "198.51.100.10"):
        exc = _run_cli_expect_exit(
            [
                "--db",
                str(db),
                "--host",
                host,
                "--auth-keys",
                str(reg),
                "--auth-mode",
                bad_mode,
                "--allow-insecure-override-until",
                _iso_utc(600),
            ]
        )
        assert "refused on exposed" in str(exc)

    # Resolved-IP loopback classification: if "localhost" resolves to a non-loopback IP, fail closed
    def _poisoned_getaddrinfo(host_arg: str, *a: Any, **kw: Any) -> list[Any]:
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 0)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("198.51.100.25", 0)),
        ]

    monkeypatch.setattr(server.socket, "getaddrinfo", _poisoned_getaddrinfo)
    assert server._is_loopback_bind_host("localhost") is False
    with pytest.raises(SystemExit, match="refused on exposed"):
        server._validate_runtime_posture(
            host="localhost",
            auth_keys_path=reg,
            explicit_mode=bad_mode,
        )


@pytest.mark.parametrize("bad_mode", ["off", "shadow"])
def test_allowed_hosts_or_public_host_refuses_non_enforce(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad_mode: str
) -> None:
    db = _clean_bus_env(monkeypatch, tmp_path)
    reg, _tok, _rec = _write_active_registry(tmp_path, f"pub_{bad_mode}")

    # Env-only AGENT_BUS_ALLOWED_HOSTS
    monkeypatch.setenv("AGENT_BUS_ALLOWED_HOSTS", "bus.example.com")
    monkeypatch.setenv("AGENT_BUS_AUTH_KEYS", str(reg))
    monkeypatch.setenv("AGENT_BUS_AUTH_MODE", bad_mode)
    with pytest.raises(SystemExit, match="refused on exposed"):
        server._validate_runtime_posture()
    monkeypatch.delenv("AGENT_BUS_ALLOWED_HOSTS", raising=False)

    # Env-only AGENT_BUS_PUBLIC_HOST
    monkeypatch.setenv("AGENT_BUS_PUBLIC_HOST", "bus.example.com")
    with pytest.raises(SystemExit, match="refused on exposed"):
        server._validate_runtime_posture()
    monkeypatch.delenv("AGENT_BUS_PUBLIC_HOST", raising=False)
    monkeypatch.delenv("AGENT_BUS_AUTH_MODE", raising=False)

    # CLI-flag --allowed-host and --public-host
    exc1 = _run_cli_expect_exit(
        [
            "--db",
            str(db),
            "--auth-keys",
            str(reg),
            "--auth-mode",
            bad_mode,
            "--allowed-host",
            "bus.example.com",
        ]
    )
    assert "refused on exposed" in str(exc1)

    exc2 = _run_cli_expect_exit(
        [
            "--db",
            str(db),
            "--auth-keys",
            str(reg),
            "--auth-mode",
            bad_mode,
            "--public-host",
            "bus.example.com",
        ]
    )
    assert "refused on exposed" in str(exc2)

    # Positive control: enforce + active keys + bare public-host succeeds
    cfg_ok = server._validate_runtime_posture(
        db_path=db,
        auth_keys_path=reg,
        explicit_mode="enforce",
        public_host="bus.example.com",
    )
    assert cfg_ok.effective_mode == "enforce"
    assert cfg_ok.is_exposed is True


@pytest.mark.parametrize("provider", ["cloudflare", "ngrok", "tailscale"])
@pytest.mark.parametrize("bad_mode", ["off", "shadow"])
def test_tunnel_mode_refuses_non_enforce_env_and_flag(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, provider: str, bad_mode: str
) -> None:
    db = _clean_bus_env(monkeypatch, tmp_path)
    reg, _tok, _rec = _write_active_registry(tmp_path, f"tun_{provider}_{bad_mode}")

    # Env-only refusal
    monkeypatch.setenv("AGENT_BUS_TUNNEL_MODE", provider)
    monkeypatch.setenv("AGENT_BUS_PUBLIC_HOST", "bus.example.com")
    monkeypatch.setenv("AGENT_BUS_AUTH_KEYS", str(reg))
    monkeypatch.setenv("AGENT_BUS_AUTH_MODE", bad_mode)
    with pytest.raises(SystemExit, match="refused on exposed"):
        server._validate_runtime_posture()

    # CLI-flag refusal
    monkeypatch.delenv("AGENT_BUS_TUNNEL_MODE", raising=False)
    monkeypatch.delenv("AGENT_BUS_PUBLIC_HOST", raising=False)
    monkeypatch.delenv("AGENT_BUS_AUTH_MODE", raising=False)
    exc = _run_cli_expect_exit(
        [
            "--db",
            str(db),
            "--auth-keys",
            str(reg),
            "--tunnel-mode",
            provider,
            "--public-host",
            "bus.example.com",
            "--auth-mode",
            bad_mode,
        ]
    )
    assert "refused on exposed" in str(exc)

    # Tunnel mode without --public-host or with loopback --public-host is refused
    with pytest.raises(SystemExit, match="--public-host"):
        server._validate_runtime_posture(
            db_path=db,
            auth_keys_path=reg,
            explicit_mode="enforce",
            tunnel_mode=provider,
        )
    with pytest.raises(SystemExit, match="--public-host"):
        server._validate_runtime_posture(
            db_path=db,
            auth_keys_path=reg,
            explicit_mode="enforce",
            tunnel_mode=provider,
            public_host="127.0.0.1",
        )

    # Unknown tunnel provider refused
    with pytest.raises(SystemExit, match="invalid tunnel mode"):
        server._validate_runtime_posture(
            db_path=db,
            auth_keys_path=reg,
            explicit_mode="enforce",
            tunnel_mode="unknown-tunnel",
            public_host="bus.example.com",
        )

    # Valid enforce + active keys + bare public-host + tunnel-mode succeeds
    cfg_ok = server._validate_runtime_posture(
        db_path=db,
        auth_keys_path=reg,
        explicit_mode="enforce",
        tunnel_mode=provider,
        public_host="bus.example.com",
    )
    assert cfg_ok.tunnel_mode == provider
    assert cfg_ok.is_exposed is True
    assert cfg_ok.effective_mode == "enforce"


def test_remote_enforce_refuses_missing_or_zero_active_keys(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _clean_bus_env(monkeypatch, tmp_path)
    missing_reg = tmp_path / "does-not-exist" / "auth_keys.json"

    empty_dir = _private_dir(tmp_path, "empty_reg")
    empty_reg = empty_dir / "auth_keys.json"
    auth_server.write_auth_keys_file(empty_reg, [])

    expired_dir = _private_dir(tmp_path, "expired_reg")
    expired_reg = expired_dir / "auth_keys.json"
    _t1, exp_rec, _ = auth_server.mint_token(
        seat="seat-exp",
        scope="bus",
        allowed_tools=sorted(auth_server.ALL_SEAT_TOOLS),
        expires_at=time.time() - 60,
    )
    auth_server.write_auth_keys_file(expired_reg, [exp_rec])

    revoked_dir = _private_dir(tmp_path, "revoked_reg")
    revoked_reg = revoked_dir / "auth_keys.json"
    _t2, rev_rec, _ = auth_server.mint_token(
        seat="seat-rev",
        scope="bus",
        allowed_tools=sorted(auth_server.ALL_SEAT_TOOLS),
        expires_at=time.time() + 3600,
    )
    rev_dict = dict(rev_rec)
    rev_dict["revoked_at"] = time.time() - 10
    auth_server.write_auth_keys_file(revoked_reg, [rev_dict])

    # Missing default sibling registry on exposed host / tunnel / public-host
    for kwargs in (
        {"host": "0.0.0.0", "explicit_mode": "enforce"},
        {"public_host": "bus.example.com", "explicit_mode": "enforce"},
        {"tunnel_mode": "cloudflare", "public_host": "bus.example.com", "explicit_mode": "enforce"},
        {"extra_hosts": ["bus.example.com"], "explicit_mode": "enforce"},
    ):
        with pytest.raises(SystemExit):
            server._validate_runtime_posture(db_path=db, **kwargs)

    # Missing explicit file, empty file, expired-only, revoked-only (env + CLI)
    for reg_path in (missing_reg, empty_reg, expired_reg, revoked_reg):
        monkeypatch.setenv("AGENT_BUS_AUTH_KEYS", str(reg_path))
        monkeypatch.setenv("AGENT_BUS_PUBLIC_HOST", "bus.example.com")
        monkeypatch.setenv("AGENT_BUS_AUTH_MODE", "enforce")
        with pytest.raises(SystemExit):
            server._validate_runtime_posture()
        monkeypatch.delenv("AGENT_BUS_AUTH_KEYS", raising=False)
        monkeypatch.delenv("AGENT_BUS_PUBLIC_HOST", raising=False)
        monkeypatch.delenv("AGENT_BUS_AUTH_MODE", raising=False)

        _run_cli_expect_exit(
            [
                "--db",
                str(db),
                "--auth-keys",
                str(reg_path),
                "--tunnel-mode",
                "ngrok",
                "--public-host",
                "bus.example.com",
                "--auth-mode",
                "enforce",
            ]
        )


def test_remote_enforce_refuses_insecure_registry_perms_posix_and_win(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _clean_bus_env(monkeypatch, tmp_path)
    reg, _tok, _rec = _write_active_registry(tmp_path, "perms_reg")

    # 1. check_key_file_perms=False is always refused on exposed/remote/tunnel modes
    for kwargs in (
        {"host": "0.0.0.0"},
        {"public_host": "bus.example.com"},
        {"tunnel_mode": "tailscale", "public_host": "bus.example.com"},
        {"extra_hosts": ["bus.example.com"]},
    ):
        with pytest.raises(ValueError, match="check_key_file_perms=False"):
            server.resolve_server_config(
                db_path=db,
                auth_keys_path=reg,
                explicit_mode="enforce",
                check_key_file_perms=False,
                **kwargs,
            )

    # 2. Windows DACL check failure refuses remote/tunnel startup
    if os.name == "nt":
        # Real weak Windows DACL: grant read to BUILTIN\Users on a separate key file
        weak_dir = _private_dir(tmp_path, "weak_win_dir")
        weak_reg = weak_dir / "auth_keys.json"
        _t, wrec, _ = auth_server.mint_token(
            seat="seat-weak-win",
            scope="bus",
            allowed_tools=sorted(auth_server.ALL_SEAT_TOOLS),
            expires_at=time.time() + 3600,
        )
        auth_server.write_auth_keys_file(weak_reg, [wrec])
        icacls = auth_client._windows_icacls_exe()
        grant = subprocess.run(
            [icacls, str(weak_reg), "/grant", "*S-1-5-32-545:(R)"],
            capture_output=True,
            text=True,
            timeout=15,
        )
        assert grant.returncode == 0, grant.stderr
        try:
            with pytest.raises(SystemExit):
                server._validate_runtime_posture(
                    db_path=db,
                    auth_keys_path=weak_reg,
                    explicit_mode="enforce",
                    tunnel_mode="cloudflare",
                    public_host="bus.example.com",
                )
        finally:
            subprocess.run(
                [icacls, str(weak_reg), "/remove", "*S-1-5-32-545"],
                capture_output=True,
                text=True,
                timeout=15,
            )
            auth_client.protect_windows_path(weak_reg, is_dir=False)

    # Also verify fail-closed when Windows DACL verifier raises BusAuthConfigError
    monkeypatch.setattr(
        auth_client,
        "verify_windows_protected_path",
        lambda path, *, check_parent=True: (_ for _ in ()).throw(
            auth_client.BusAuthConfigError("insecure_dacl", "unexpected ACE")
        ),
    )
    if os.name == "nt":
        with pytest.raises(SystemExit, match="insecure_dacl"):
            server._validate_runtime_posture(
                db_path=db,
                auth_keys_path=reg,
                explicit_mode="enforce",
                public_host="bus.example.com",
            )

    # 3. POSIX >0600 mode check refuses remote/tunnel startup (real chmod on POSIX,
    # simulated os.name='posix' + lstat on Windows so both platforms verify the branch)
    if os.name != "nt":
        reg.chmod(stat.S_IMODE(reg.stat().st_mode) | stat.S_IRGRP)
        try:
            with pytest.raises(SystemExit, match="permits group/other access"):
                server._validate_runtime_posture(
                    db_path=db,
                    auth_keys_path=reg,
                    explicit_mode="enforce",
                    public_host="bus.example.com",
                )
        finally:
            os.chmod(reg, 0o600)
    else:
        real_lstat = os.lstat

        class _FakeStat:
            def __init__(self, orig: os.stat_result) -> None:
                self.st_mode = stat.S_IFREG | 0o644
                self.st_uid = orig.st_uid

        with pytest.raises(PermissionError, match="permits group/other access"):
            auth_server.AuthKeyStore._verify_posix_key_path_perms(
                reg, _FakeStat(real_lstat(reg))
            )


@pytest.mark.parametrize(
    "bad_host",
    [
        "https://bus.example.com",
        "http://bus.example.com",
        "bus.example.com:8765",
        "bus.example.com/mcp",
        "bus.example.com?foo=bar",
        "bus.example.com#frag",
        "user@bus.example.com",
        "user:pass@bus.example.com",
        "*",
        "*.example.com",
        "bus..example.com",
        ".example.com",
        "example.com.",
        "bus example.com",
    ],
)
def test_public_host_rejects_non_bare_hostname(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, bad_host: str
) -> None:
    db = _clean_bus_env(monkeypatch, tmp_path)
    reg, _tok, _rec = _write_active_registry(tmp_path, "bare_host_reg")

    # Reject via --public-host flag and AGENT_BUS_PUBLIC_HOST env
    with pytest.raises(SystemExit, match="bare"):
        server._validate_runtime_posture(
            db_path=db,
            auth_keys_path=reg,
            explicit_mode="enforce",
            public_host=bad_host,
        )
    monkeypatch.setenv("AGENT_BUS_PUBLIC_HOST", bad_host)
    monkeypatch.setenv("AGENT_BUS_AUTH_KEYS", str(reg))
    monkeypatch.setenv("AGENT_BUS_AUTH_MODE", "enforce")
    with pytest.raises(SystemExit, match="bare"):
        server._validate_runtime_posture()
    monkeypatch.delenv("AGENT_BUS_PUBLIC_HOST", raising=False)

    # Reject via AGENT_BUS_ALLOWED_HOSTS env and --allowed-host flag
    monkeypatch.setenv("AGENT_BUS_ALLOWED_HOSTS", bad_host)
    with pytest.raises(SystemExit, match="bare"):
        server._validate_runtime_posture()
    monkeypatch.delenv("AGENT_BUS_ALLOWED_HOSTS", raising=False)
    monkeypatch.delenv("AGENT_BUS_AUTH_KEYS", raising=False)
    monkeypatch.delenv("AGENT_BUS_AUTH_MODE", raising=False)

    exc = _run_cli_expect_exit(
        [
            "--db",
            str(db),
            "--auth-keys",
            str(reg),
            "--auth-mode",
            "enforce",
            "--allowed-host",
            bad_host,
        ]
    )
    assert "bare" in str(exc)

    # Also verify wildcard/malformed origins are refused on AGENT_BUS_ALLOWED_ORIGINS
    for bad_origin in ("*", "https://*.example.com", "https://app.example.com/path", "ftp://app.example.com"):
        with pytest.raises(SystemExit):
            server._validate_runtime_posture(
                db_path=db,
                auth_keys_path=reg,
                explicit_mode="enforce",
                extra_origins=[bad_origin],
            )


def test_off_and_shadow_refuse_forwarding_headers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clean_bus_env(monkeypatch, tmp_path)
    reg, tok, _rec = _write_active_registry(tmp_path, "tripwire_reg")
    override_until = _iso_utc(600)

    async def _exercise_mode(mode_name: str, port: int) -> None:
        logs = _private_dir(tmp_path, f"tripwire_logs_{mode_name}")
        inst = server.build_server_instance(
            db_path=tmp_path / f"tripwire_{mode_name}.db",
            auth_keys_path=reg if mode_name == "shadow" else (tmp_path / f"no_keys_{mode_name}.json"),
            is_explicit_keys=(mode_name == "shadow"),
            mode=mode_name,
            log_dir=logs,
            host="127.0.0.1",
            port=port,
            insecure_override_until=override_until if mode_name == "shadow" else None,
        )
        try:
            async with inst.mcp.session_manager.run():
                transport = httpx.ASGITransport(app=inst.asgi_app, client=("127.0.0.1", 55100))
                async with httpx.AsyncClient(
                    transport=transport, base_url=f"http://127.0.0.1:{port}"
                ) as client:
                    # Non-loopback Host -> 421 Misdirected Request before inner_app
                    r_host = await client.post(
                        "/mcp",
                        headers=_mcp_headers(host="bus.example.com"),
                        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                    )
                    assert r_host.status_code == 421
                    assert r_host.json()["error"] == "misdirected_request"
                    assert inst.asgi_app.inner_call_count == 0

                    # Every proxy forwarding header -> 403 Forbidden before inner_app
                    for hdr in sorted(auth_server.PROXY_FORWARDING_HEADERS):
                        r_fwd = await client.post(
                            "/mcp",
                            headers=_mcp_headers(
                                host=f"127.0.0.1:{port}",
                                extra={hdr: "203.0.113.9"},
                            ),
                            json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                        )
                        assert r_fwd.status_code == 403, f"{mode_name} did not block {hdr}"
                        assert r_fwd.json()["error"] == "forbidden"
                    assert inst.asgi_app.inner_call_count == 0

                    # Clean loopback request without forwarding headers succeeds
                    r_ok = await client.post(
                        "/mcp",
                        headers=_mcp_headers(host=f"127.0.0.1:{port}"),
                        json={"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
                    )
                    assert r_ok.status_code == 200
                    assert inst.asgi_app.inner_call_count == 1
        finally:
            inst.close()

        alarm_file = logs / "auth-alarms.jsonl"
        assert alarm_file.exists()
        events = [json.loads(line)["event"] for line in alarm_file.read_text(encoding="utf-8").splitlines() if line.strip()]
        assert "undeclared_tunnel_non_loopback_host" in events
        assert "undeclared_tunnel_forwarding_header" in events

    asyncio.run(_exercise_mode("off", 18811))
    asyncio.run(_exercise_mode("shadow", 18812))

    # Positive control: enforce + tunnel-mode ALLOWS legitimate tunneled Host + forwarding headers
    async def _exercise_enforce_tunnel() -> None:
        logs = _private_dir(tmp_path, "tripwire_logs_enforce")
        inst = server.build_server_instance(
            db_path=tmp_path / "tripwire_enforce.db",
            auth_keys_path=reg,
            mode="enforce",
            log_dir=logs,
            host="127.0.0.1",
            port=18813,
            tunnel_mode="cloudflare",
            public_host="bus.example.com",
        )
        try:
            async with inst.mcp.session_manager.run():
                transport = httpx.ASGITransport(app=inst.asgi_app, client=("127.0.0.1", 55101))
                async with httpx.AsyncClient(
                    transport=transport, base_url="http://127.0.0.1:18813"
                ) as client:
                    r_auth = await client.post(
                        "/mcp",
                        headers=_mcp_headers(
                            tok,
                            host="bus.example.com",
                            extra={
                                "CF-Ray": "8f1234567890abcd-DFW",
                                "CF-Connecting-IP": "198.51.100.7",
                                "X-Forwarded-For": "198.51.100.7",
                                "X-Forwarded-Proto": "https",
                            },
                        ),
                        json={"jsonrpc": "2.0", "id": 4, "method": "tools/list"},
                    )
                    assert r_auth.status_code == 200
                    assert inst.asgi_app.inner_call_count == 1
        finally:
            inst.close()

    asyncio.run(_exercise_enforce_tunnel())


def test_runtime_key_file_deletion_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clean_bus_env(monkeypatch, tmp_path)
    reg, tok, rec = _write_active_registry(tmp_path, "runtime_del_reg")
    logs = _private_dir(tmp_path, "runtime_del_logs")
    inst = server.build_server_instance(
        db_path=tmp_path / "runtime_del.db",
        auth_keys_path=reg,
        mode="enforce",
        log_dir=logs,
        host="127.0.0.1",
        port=18814,
    )

    async def _run() -> None:
        async with inst.mcp.session_manager.run():
            transport = httpx.ASGITransport(app=inst.asgi_app, client=("127.0.0.1", 55102))
            async with httpx.AsyncClient(
                transport=transport, base_url="http://127.0.0.1:18814"
            ) as client:
                r1 = await client.post(
                    "/mcp",
                    headers=_mcp_headers(tok, host="127.0.0.1:18814"),
                    json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                )
                assert r1.status_code == 200
                calls_before = inst.asgi_app.inner_call_count

                # Delete auth_keys.json while server is running -> must fail closed (401)
                reg.unlink()
                r2 = await client.post(
                    "/mcp",
                    headers=_mcp_headers(tok, host="127.0.0.1:18814"),
                    json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                )
                assert r2.status_code == 401
                assert r2.headers.get("www-authenticate") == 'Bearer realm="agent-bus"'
                assert r2.json() == {"ok": False, "error": "unauthorized"}
                assert inst.asgi_app.inner_call_count == calls_before

                # Restore with all keys revoked -> must remain fail-closed (401)
                rev_dict = dict(rec)
                rev_dict["revoked_at"] = time.time() - 5
                auth_server.write_auth_keys_file(reg, [rev_dict])
                r3 = await client.post(
                    "/mcp",
                    headers=_mcp_headers(tok, host="127.0.0.1:18814"),
                    json={"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
                )
                assert r3.status_code == 401
                assert inst.asgi_app.inner_call_count == calls_before

    try:
        asyncio.run(_run())
    finally:
        inst.close()


def test_cli_flags_override_env_vars_unified_config(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _clean_bus_env(monkeypatch, tmp_path)
    reg, _tok, _rec = _write_active_registry(tmp_path, "cli_wins_reg")

    # Conflicting env vars that would fail or select different posture
    monkeypatch.setenv("AGENT_BUS_HOST", "0.0.0.0")
    monkeypatch.setenv("AGENT_BUS_PORT", "19999")
    monkeypatch.setenv("AGENT_BUS_AUTH_MODE", "off")
    monkeypatch.setenv("AGENT_BUS_TUNNEL_MODE", "ngrok")
    monkeypatch.setenv("AGENT_BUS_PUBLIC_HOST", "env.example.com")
    monkeypatch.setenv("AGENT_BUS_ALLOWED_HOSTS", "bad_env.example.com:9999")
    monkeypatch.setenv("AGENT_BUS_ALLOWED_ORIGINS", "*")

    args = server._parse_args(
        [
            "--host",
            "127.0.0.1",
            "--port",
            "18815",
            "--db",
            str(db),
            "--auth-keys",
            str(reg),
            "--auth-mode",
            "enforce",
            "--tunnel-mode",
            "cloudflare",
            "--public-host",
            "cli.example.com",
            "--allowed-host",
            "extra.example.com",
            "--allowed-origins",
            "https://ui.example.com",
        ]
    )
    cfg = server._validate_runtime_posture(
        host=args.host,
        port=args.port,
        db_path=args.db,
        auth_keys_path=args.auth_keys,
        is_explicit_keys=True,
        explicit_mode=args.auth_mode,
        tunnel_mode=args.tunnel_mode,
        public_host=args.public_host,
        extra_hosts=args.allowed_host,
        extra_origins=args.allowed_origin,
    )
    assert cfg.host == "127.0.0.1"
    assert cfg.port == 18815
    assert cfg.effective_mode == "enforce"
    assert cfg.tunnel_mode == "cloudflare"
    assert cfg.public_host == "cli.example.com"
    assert cfg.extra_hosts == ("extra.example.com",)
    assert cfg.extra_origins == ("https://ui.example.com",)


def test_allowed_hosts_loopback_resolving_domain_still_classified_exposed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _clean_bus_env(monkeypatch, tmp_path)
    dns_calls: list[str] = []

    def _fake_getaddrinfo(host: str, *args: object, **kwargs: object) -> list[object]:
        dns_calls.append(host)
        return [(socket.AF_INET, socket.SOCK_STREAM, 0, "", ("127.0.0.1", 0))]

    monkeypatch.setattr(server.socket, "getaddrinfo", _fake_getaddrinfo)

    # Even if rebind.example.com resolves to 127.0.0.1, ALLOWED_HOSTS must classify it
    # syntactically as non-loopback (exposed) and never perform DNS lookups for it.
    with pytest.raises(ValueError, match="enforce"):
        server.resolve_server_config(
            host="127.0.0.1",
            port=18820,
            db_path=db,
            explicit_mode="off",
            extra_hosts=["rebind.example.com"],
        )
    assert "rebind.example.com" not in dns_calls

    reg, _tok, _rec = _write_active_registry(tmp_path, "rebind_reg")
    cfg = server.resolve_server_config(
        host="127.0.0.1",
        port=18820,
        db_path=db,
        auth_keys_path=reg,
        is_explicit_keys=True,
        explicit_mode="enforce",
        extra_hosts=["rebind.example.com"],
    )
    assert cfg.is_exposed is True
    assert "rebind.example.com" not in dns_calls


def test_off_and_shadow_reject_non_loopback_peer_and_missing_duplicate_host(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clean_bus_env(monkeypatch, tmp_path)
    logs = _private_dir(tmp_path, "peer_tripwire_logs")
    inst = server.build_server_instance(
        db_path=tmp_path / "peer_tripwire.db",
        auth_keys_path=tmp_path / "missing_keys.json",
        is_explicit_keys=False,
        mode="off",
        log_dir=logs,
        host="127.0.0.1",
        port=18821,
    )

    async def _call_asgi(
        *, peer_ip: str, raw_headers: list[tuple[bytes, bytes]]
    ) -> tuple[int, dict[str, object]]:
        sent: list[dict[str, object]] = []

        async def receive() -> dict[str, object]:
            return {"type": "http.request", "body": b"{}", "more_body": False}

        async def send(msg: dict[str, object]) -> None:
            sent.append(msg)

        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "POST",
            "scheme": "http",
            "path": "/mcp",
            "raw_path": b"/mcp",
            "query_string": b"",
            "headers": raw_headers,
            "client": (peer_ip, 54321),
            "server": ("127.0.0.1", 18821),
        }
        await inst.asgi_app(scope, receive, send)
        start = next(m for m in sent if m["type"] == "http.response.start")
        body_bytes = b"".join(
            m.get("body", b"") for m in sent if m["type"] == "http.response.body"
        )
        return int(start["status"]), json.loads(body_bytes.decode("utf-8"))

    async def _exercise() -> None:
        async with inst.mcp.session_manager.run():
            # Non-loopback peer IP with spoofed loopback Host -> 403 before inner app
            status, payload = await _call_asgi(
                peer_ip="203.0.113.50",
                raw_headers=[(b"host", b"127.0.0.1:18821")],
            )
            assert status == 403
            assert payload == {"ok": False, "error": "forbidden"}
            assert inst.asgi_app.inner_call_count == 0

            # Missing Host header -> 421
            status_missing, payload_missing = await _call_asgi(
                peer_ip="127.0.0.1",
                raw_headers=[],
            )
            assert status_missing == 421
            assert payload_missing == {"ok": False, "error": "misdirected_request"}
            assert inst.asgi_app.inner_call_count == 0

            # Duplicate Host headers -> 421
            status_dup, payload_dup = await _call_asgi(
                peer_ip="127.0.0.1",
                raw_headers=[
                    (b"host", b"127.0.0.1:18821"),
                    (b"host", b"127.0.0.1:18821"),
                ],
            )
            assert status_dup == 421
            assert payload_dup == {"ok": False, "error": "misdirected_request"}
            assert inst.asgi_app.inner_call_count == 0

            # Tailscale Funnel header -> 403
            status_ts, payload_ts = await _call_asgi(
                peer_ip="127.0.0.1",
                raw_headers=[
                    (b"host", b"127.0.0.1:18821"),
                    (b"tailscale-funnel-request", b"?1"),
                ],
            )
            assert status_ts == 403
            assert payload_ts == {"ok": False, "error": "forbidden"}
            assert inst.asgi_app.inner_call_count == 0

    try:
        asyncio.run(_exercise())
    finally:
        inst.close()


def test_runtime_auto_enforce_latches_on_key_deletion_and_revocation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clean_bus_env(monkeypatch, tmp_path)
    reg_dir = _private_dir(tmp_path, "latch_dir")
    reg = reg_dir / "auth_keys.json"
    logs = _private_dir(tmp_path, "latch_logs")
    inst = server.build_server_instance(
        db_path=reg_dir / "bus.db",
        auth_keys_path=reg,
        is_explicit_keys=False,
        log_dir=logs,
        host="127.0.0.1",
        port=18822,
    )
    try:
        assert inst.mode == "off"
        tok, rec, _ = auth_server.mint_token(
            seat="seat-alpha",
            scope="bus",
            allowed_tools=sorted(auth_server.ALL_SEAT_TOOLS),
            expires_at=time.time() + 3600,
        )
        auth_server.write_auth_keys_file(reg, [rec])
        assert inst.mode == "enforce"

        # Case 1 (Design §5.3): revoke every key while auth_keys.json still exists
        # -> must remain latched in enforce and return 401 (never downgrade to off).
        rev_rec = dict(rec)
        rev_rec["revoked_at"] = time.time() - 5
        auth_server.write_auth_keys_file(reg, [rev_rec])
        assert reg.exists()
        assert inst.mode == "enforce"

        async def _check_401() -> None:
            async with inst.mcp.session_manager.run():
                transport = httpx.ASGITransport(
                    app=inst.asgi_app, client=("127.0.0.1", 55110)
                )
                async with httpx.AsyncClient(
                    transport=transport, base_url="http://127.0.0.1:18822"
                ) as client:
                    # Revoked key file still on disk -> 401 for both revoked token & unauthenticated
                    r_rev = await client.post(
                        "/mcp",
                        headers=_mcp_headers(tok, host="127.0.0.1:18822"),
                        json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                    )
                    assert r_rev.status_code == 401
                    assert inst.asgi_app.inner_call_count == 0

                    r_anon = await client.post(
                        "/mcp",
                        headers=_mcp_headers(host="127.0.0.1:18822"),
                        json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                    )
                    assert r_anon.status_code == 401
                    assert inst.asgi_app.inner_call_count == 0

                    # Case 2: delete auth_keys.json -> stays latched in enforce and returns 401
                    reg.unlink()
                    assert inst.mode == "enforce"
                    r_del = await client.post(
                        "/mcp",
                        headers=_mcp_headers(tok, host="127.0.0.1:18822"),
                        json={"jsonrpc": "2.0", "id": 3, "method": "tools/list"},
                    )
                    assert r_del.status_code == 401
                    assert inst.asgi_app.inner_call_count == 0

        asyncio.run(_check_401())
    finally:
        inst.close()


def test_build_server_instance_empty_mode_does_not_reread_env_off(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clean_bus_env(monkeypatch, tmp_path)
    reg, _tok, _rec = _write_active_registry(tmp_path, "no_reread_reg")
    logs = _private_dir(tmp_path, "no_reread_logs")
    future_iso = datetime.datetime.fromtimestamp(
        time.time() + 3600, tz=datetime.timezone.utc
    ).strftime("%Y-%m-%dT%H:%M:%SZ")
    monkeypatch.setenv("AGENT_BUS_AUTH_MODE", "off")
    monkeypatch.setenv("AGENT_BUS_INSECURE_OVERRIDE_UNTIL", future_iso)

    inst = server.build_server_instance(
        db_path=tmp_path / "no_reread.db",
        auth_keys_path=reg,
        mode="",
        insecure_override_until="",
        log_dir=logs,
        host="127.0.0.1",
        port=18823,
    )
    try:
        assert inst.mode == "enforce"
        assert inst.insecure_override_until is None
    finally:
        inst.close()


@pytest.mark.parametrize(
    "bad_origin",
    [
        "https://ui.example.com?",
        "https://ui.example.com#",
        "https://ui.example.com:",
        "https://ui.example.com:0",
        "https://ui.example.com:70000",
        "https://bad..host",
        "https://evil.com\x00",
        "https://[127.0.0.1]:8443",
    ],
)
def test_origin_validation_rejects_malformed_and_canonicalizes(
    bad_origin: str,
) -> None:
    with pytest.raises(ValueError):
        server._validate_origin(bad_origin, field_name="--allowed-origin")

    assert (
        server._validate_origin(
            "HTTPS://UI.EXAMPLE.COM:8443", field_name="--allowed-origin"
        )
        == "https://ui.example.com:8443"
    )
    assert (
        server._validate_origin(
            "https://ui.example.com:443", field_name="--allowed-origin"
        )
        == "https://ui.example.com"
    )
    assert (
        server._validate_origin(
            "http://ui.example.com:80", field_name="--allowed-origin"
        )
        == "http://ui.example.com"
    )
    assert (
        server._validate_origin(
            "http://[0:0:0:0:0:0:0:1]:8765", field_name="--allowed-origin"
        )
        == "http://[::1]:8765"
    )


def test_empty_agent_bus_db_and_invalid_env_port_with_cli_override(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _clean_bus_env(monkeypatch, tmp_path)
    monkeypatch.setenv("AGENT_BUS_DB", "")
    monkeypatch.setenv("AGENT_BUS_PORT", "not-a-port")

    # Empty AGENT_BUS_DB falls back to default, never "." (CWD)
    resolved_db = server._resolve_db_path(None)
    assert resolved_db != Path(".")

    # CLI port overrides bad AGENT_BUS_PORT cleanly
    cfg = server.resolve_server_config(
        host="127.0.0.1",
        port=18824,
        db_path=tmp_path / "cli_port.db",
    )
    assert cfg.port == 18824


def test_posix_parent_uid_check_and_broken_symlink_refusal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # POSIX parent UID mismatch check (unit-tested on all platforms)
    class _FakeStat:
        def __init__(self, mode: int, uid: int) -> None:
            self.st_mode = mode
            self.st_uid = uid

    key_file = tmp_path / "uid_parent" / "auth_keys.json"
    monkeypatch.setattr(auth_server.os, "getuid", lambda: 1000, raising=False)
    monkeypatch.setattr(
        auth_server.os,
        "lstat",
        lambda _p: _FakeStat(stat.S_IFDIR | 0o700, 9999),
    )
    with pytest.raises(PermissionError, match="owner uid"):
        auth_server.AuthKeyStore._verify_posix_key_path_perms(
            key_file, _FakeStat(stat.S_IFREG | 0o600, 1000)
        )

    # Broken symlink key file must be refused even when .exists() is False
    monkeypatch.setattr(
        server.os.path, "islink", lambda p: Path(p) == key_file
    )
    with pytest.raises(PermissionError, match="symlink"):
        server._probe_has_active_keys(key_file, is_explicit=False)

    monkeypatch.setattr(
        auth_server.os.path, "islink", lambda p: Path(p) == key_file
    )
    with pytest.raises(PermissionError, match="symlink"):
        auth_server.AuthKeyStore(key_file, allow_missing=True)


# ---------------------------------------------------------------------------
# Follow-up hardening tests (B3-B5, B7)
# ---------------------------------------------------------------------------


def test_b3_non_http_asgi_scopes_refused_in_off_and_enforce(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """B3: BusAuthMiddleware passes lifespan, closes websocket (1008), and refuses unknown scopes."""
    db_off = _clean_bus_env(monkeypatch, tmp_path)
    log_off = tmp_path / "b3_logs_off"
    inst_off = server.build_server_instance(
        host="127.0.0.1",
        port=18830,
        db_path=db_off,
        log_dir=log_off,
    )

    reg, _tok, _rec = _write_active_registry(tmp_path, "b3_enforce")
    log_enf = tmp_path / "b3_logs_enf"
    inst_enf = server.build_server_instance(
        host="127.0.0.1",
        port=18831,
        db_path=tmp_path / "b3_enf.db",
        auth_keys_path=reg,
        mode="enforce",
        log_dir=log_enf,
    )

    async def _exercise(inst: auth_server.AuthenticatedBusInstance) -> None:
        sent: list[dict[str, object]] = []

        async def _receive() -> dict[str, object]:
            return {"type": "websocket.connect"}

        async def _send(msg: dict[str, object]) -> None:
            sent.append(msg)

        # WebSocket scope must be rejected before accept with code 1008 without touching inner_app
        await inst.asgi_app(
            {
                "type": "websocket",
                "path": "/mcp",
                "headers": [(b"host", b"127.0.0.1:18830")],
                "client": ("127.0.0.1", 55200),
            },
            _receive,
            _send,
        )
        assert sent == [{"type": "websocket.close", "code": 1008}]
        assert inst.asgi_app.inner_call_count == 0

        # Unknown ASGI scope type must fail closed without touching inner_app
        with pytest.raises(RuntimeError, match="Unsupported ASGI scope type"):
            await inst.asgi_app({"type": "custom-proto", "path": "/mcp"}, _receive, _send)
        assert inst.asgi_app.inner_call_count == 0

    try:
        asyncio.run(_exercise(inst_off))
        asyncio.run(_exercise(inst_enf))

        # Lifespan scope still passes through to inner_app
        lifespan_calls: list[dict[str, object]] = []

        async def _fake_inner(
            scope: dict[str, object], _recv: object, _send: object
        ) -> None:
            lifespan_calls.append(scope)

        mw = auth_server.BusAuthMiddleware(_fake_inner, inst_off)

        async def _noop(*_a: object, **_k: object) -> dict[str, object]:
            return {}

        asyncio.run(mw({"type": "lifespan"}, _noop, _noop))
        assert len(lifespan_calls) == 1
        assert lifespan_calls[0]["type"] == "lifespan"

        # Sanitized unsupported_asgi_scope alarms emitted in both modes
        for log_dir in (log_off, log_enf):
            alarms = [
                json.loads(line)
                for line in (log_dir / "auth-alarms.jsonl")
                .read_text(encoding="utf-8")
                .splitlines()
                if line.strip()
            ]
            events = [a["event"] for a in alarms]
            assert "unsupported_asgi_scope" in events
    finally:
        inst_off.close()
        inst_enf.close()


def test_b4_tripwire_alarms_rate_limited_without_weakening_rejection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """B4 + A1: Per-(event, peer_ip) bucketing prevents cross-peer suppression; pending counts flush on timer and close()."""
    db = _clean_bus_env(monkeypatch, tmp_path)
    log_dir = tmp_path / "b4_logs"
    inst = auth_server.AuthenticatedBusInstance(
        db_path=db,
        auth_keys_path=tmp_path / "no_keys.json",
        allow_missing_keys=True,
        log_dir=log_dir,
        port=18832,
        tripwire_alarm_rate_per_sec=0.001,
        tripwire_alarm_burst=5.0,
        tripwire_alarm_flush_interval_seconds=60.0,
    )

    async def _flood() -> None:
        async with inst.mcp.session_manager.run():
            # Peer 1 floods 50 requests (exhausting its burst of 5; 45 suppressed)
            t1 = httpx.ASGITransport(
                app=inst.asgi_app, client=("203.0.113.1", 55300)
            )
            async with httpx.AsyncClient(
                transport=t1, base_url="http://127.0.0.1:18832"
            ) as client1:
                for i in range(50):
                    r = await client1.post(
                        "/mcp",
                        headers=_mcp_headers(host="127.0.0.1:18832"),
                        json={"jsonrpc": "2.0", "id": i, "method": "tools/list"},
                    )
                    assert r.status_code == 403

            # Peer 2 sends 1 request -> must NOT be suppressed by Peer 1's flood
            t2 = httpx.ASGITransport(
                app=inst.asgi_app, client=("198.51.100.9", 55301)
            )
            async with httpx.AsyncClient(
                transport=t2, base_url="http://127.0.0.1:18832"
            ) as client2:
                r2 = await client2.post(
                    "/mcp",
                    headers=_mcp_headers(host="127.0.0.1:18832"),
                    json={"jsonrpc": "2.0", "id": 100, "method": "tools/list"},
                )
                assert r2.status_code == 403

            # Simulate timer expiry -> next throttled request flushes summary (45 + 1 = 46)
            inst.asgi_app._tripwire_last_flush = time.monotonic() - 120.0
            async with httpx.AsyncClient(
                transport=t1, base_url="http://127.0.0.1:18832"
            ) as client1:
                r_timer = await client1.post(
                    "/mcp",
                    headers=_mcp_headers(host="127.0.0.1:18832"),
                    json={"jsonrpc": "2.0", "id": 101, "method": "tools/list"},
                )
                assert r_timer.status_code == 403

                # Two more throttled requests left pending for close() flush
                for i in (102, 103):
                    r_pend = await client1.post(
                        "/mcp",
                        headers=_mcp_headers(host="127.0.0.1:18832"),
                        json={"jsonrpc": "2.0", "id": i, "method": "tools/list"},
                    )
                    assert r_pend.status_code == 403

            assert inst.asgi_app.inner_call_count == 0

    try:
        asyncio.run(_flood())
    finally:
        # close() must flush the 2 remaining pending suppressed alarms
        inst.close()

    alarms = [
        json.loads(line)
        for line in (log_dir / "auth-alarms.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
        if line.strip()
    ]
    peer_alarms = [
        a for a in alarms if a["event"] == "undeclared_tunnel_non_loopback_peer"
    ]
    peer1_alarms = [a for a in peer_alarms if a.get("peer_ip") == "203.0.113.1"]
    peer2_alarms = [a for a in peer_alarms if a.get("peer_ip") == "198.51.100.9"]
    assert len(peer1_alarms) == 5
    assert len(peer2_alarms) == 1

    summaries = [
        a for a in alarms if a["event"] == "tripwire_alarms_suppressed_summary"
    ]
    assert len(summaries) == 2
    # First summary from timer flush (46 suppressed); second from close() flush (2 suppressed)
    assert summaries[0]["total_suppressed"] == 46
    assert summaries[0]["by_peer"]["203.0.113.1"] == 46
    assert summaries[1]["total_suppressed"] == 2
    assert summaries[1]["by_peer"]["203.0.113.1"] == 2


def test_b5_server_config_is_sole_env_read_point_for_instance_build(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """B5: Mutating process env after resolve_server_config() does not affect _build_instance_from_config()."""
    db = _clean_bus_env(monkeypatch, tmp_path)
    monkeypatch.setenv("AGENT_BUS_BROADCAST_INBOXES", "alpha-bcast,beta-bcast")
    monkeypatch.setenv("AGENT_BUS_READ_BYTE_BUDGET", "12345")

    cfg = server.resolve_server_config(
        host="127.0.0.1",
        port=18833,
        db_path=db,
        auth_keys_path=tmp_path / "absent_keys.json",
        is_explicit_keys=False,
    )
    assert cfg.broadcast_inboxes == frozenset({"alpha-bcast", "beta-bcast"})
    assert cfg.read_byte_budget == 12345

    # Mutate all env knobs AFTER config resolution
    monkeypatch.setenv("AGENT_BUS_BROADCAST_INBOXES", "mutated-bcast")
    monkeypatch.setenv("AGENT_BUS_READ_BYTE_BUDGET", "99999")
    monkeypatch.setenv("AGENT_BUS_AUTH_MODE", "enforce")
    monkeypatch.setenv("AGENT_BUS_INSECURE_OVERRIDE_UNTIL", "2099-01-01T00:00:00Z")

    inst = server._build_instance_from_config(cfg)
    try:
        assert inst.broadcast_inboxes == frozenset({"alpha-bcast", "beta-bcast"})
        assert inst.read_byte_budget == 12345
        assert inst.mode == "off"
        # A2: known_canonical_names uses configured broadcast_inboxes, not import-time global
        known = inst.key_store.known_canonical_names()
        assert "alpha-bcast" in known
        assert "beta-bcast" in known
        assert "fleet-primary" not in known
        assert "mutated-bcast" not in known
    finally:
        inst.close()

    # Direct AuthenticatedBusInstance construction refuses silently ignoring security env vars
    with pytest.raises(ValueError, match="AGENT_BUS_AUTH_MODE"):
        auth_server.AuthenticatedBusInstance(
            db_path=tmp_path / "direct_b5.db",
            auth_keys_path=tmp_path / "absent_direct.json",
            allow_missing_keys=True,
            mode=None,
            port=18834,
        )
    with pytest.raises(ValueError, match="AGENT_BUS_INSECURE_OVERRIDE_UNTIL"):
        auth_server.AuthenticatedBusInstance(
            db_path=tmp_path / "direct_b5.db",
            auth_keys_path=tmp_path / "absent_direct.json",
            allow_missing_keys=True,
            mode="off",
            insecure_override_until=None,
            port=18834,
        )

    # Once security mode/override env vars are unset, direct construction still ignores
    # AGENT_BUS_BROADCAST_INBOXES / AGENT_BUS_READ_BYTE_BUDGET env mutations
    monkeypatch.delenv("AGENT_BUS_AUTH_MODE", raising=False)
    monkeypatch.delenv("AGENT_BUS_INSECURE_OVERRIDE_UNTIL", raising=False)
    inst_direct = auth_server.AuthenticatedBusInstance(
        db_path=tmp_path / "direct_b5.db",
        auth_keys_path=tmp_path / "absent_direct.json",
        allow_missing_keys=True,
        mode=None,
        port=18834,
    )
    try:
        assert inst_direct.mode == "off"
        assert inst_direct.broadcast_inboxes == frozenset(
            {"fleet-primary", "fleet-secondary"}
        )
        assert inst_direct.read_byte_budget == 24_000
    finally:
        inst_direct.close()

    # Empty explicit broadcast_inboxes=[] must not raise IndexError during key parsing
    _, bus_rec, _ = auth_server.mint_token(seat="seat-empty-bcast")
    with pytest.raises(ValueError, match="configured broadcast inbox"):
        auth_server.AuthKeyStore._parse_entries(
            [bus_rec], broadcast_inboxes=frozenset()
        )
    _, fac_rec, _ = auth_server.mint_token(
        seat="ext-partner",
        scope="facade",
        allowed_channels=["partner-a"],
        allowed_recipients=["seat-a"],
    )
    loaded_fac, _ = auth_server.AuthKeyStore._parse_entries(
        [fac_rec], broadcast_inboxes=frozenset()
    )
    assert len(loaded_fac) == 1


def test_b7_lazy_asgi_app_enforces_startup_refusals(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """B7: Lazy server.asgi_app accessor enforces deleted env and exposed-off refusals."""
    _clean_bus_env(monkeypatch, tmp_path)
    prev_default = server._DEFAULT_INSTANCE
    server._DEFAULT_INSTANCE = None
    try:
        monkeypatch.setenv("AGENT_BUS_ALLOW_NON_LOOPBACK", "1")
        with pytest.raises(ValueError, match="AGENT_BUS_ALLOW_NON_LOOPBACK"):
            _ = server.asgi_app

        monkeypatch.delenv("AGENT_BUS_ALLOW_NON_LOOPBACK", raising=False)
        monkeypatch.setenv("AGENT_BUS_HOST", "0.0.0.0")
        monkeypatch.setenv("AGENT_BUS_AUTH_MODE", "off")
        with pytest.raises(ValueError, match="enforce"):
            _ = server.asgi_app
    finally:
        if server._DEFAULT_INSTANCE is not None:
            server._DEFAULT_INSTANCE.close()
        server._DEFAULT_INSTANCE = prev_default


def test_b7_tripwire_none_peer_and_ipv4_mapped_ipv6_peers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """B7: Missing scope['client'] (peer_ip=None) and public IPv4-mapped IPv6 are rejected 403; ::ffff:127.0.0.1 is loopback."""
    db = _clean_bus_env(monkeypatch, tmp_path)
    inst = server.build_server_instance(
        host="127.0.0.1",
        port=18835,
        db_path=db,
        log_dir=tmp_path / "b7_peer_logs",
    )

    async def _raw_http_status(client_tuple: tuple[str, int] | None) -> int:
        messages: list[dict[str, object]] = []

        async def _recv() -> dict[str, object]:
            return {"type": "http.request", "body": b"", "more_body": False}

        async def _send(msg: dict[str, object]) -> None:
            messages.append(msg)

        scope: dict[str, object] = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "POST",
            "path": "/mcp",
            "raw_path": b"/mcp",
            "query_string": b"",
            "headers": [
                (b"host", b"127.0.0.1:18835"),
                (b"content-type", b"application/json"),
                (b"accept", b"application/json, text/event-stream"),
            ],
            "client": client_tuple,
        }
        await inst.asgi_app(scope, _recv, _send)
        start = next(m for m in messages if m["type"] == "http.response.start")
        return int(start["status"])  # type: ignore[arg-type]

    async def _check() -> None:
        async with inst.mcp.session_manager.run():
            # peer_ip=None -> 403, inner_app untouched
            assert await _raw_http_status(None) == 403
            assert inst.asgi_app.inner_call_count == 0

            # Public IPv4-mapped IPv6 peer -> 403, inner_app untouched
            assert await _raw_http_status(("::ffff:203.0.113.50", 55400)) == 403
            assert inst.asgi_app.inner_call_count == 0

            # Loopback IPv4-mapped IPv6 peer -> passes tripwire
            transport = httpx.ASGITransport(
                app=inst.asgi_app, client=("::ffff:127.0.0.1", 55401)
            )
            async with httpx.AsyncClient(
                transport=transport, base_url="http://127.0.0.1:18835"
            ) as client:
                r = await client.post(
                    "/mcp",
                    headers=_mcp_headers(host="127.0.0.1:18835"),
                    json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                )
                assert r.status_code == 200
                assert inst.asgi_app.inner_call_count == 1

    try:
        asyncio.run(_check())
    finally:
        inst.close()


def test_b7_full_request_canonicalized_default_port_origin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """B7: Configuring --allowed-origin https://ui.example.com:443 accepts browser Origin: https://ui.example.com."""
    db = _clean_bus_env(monkeypatch, tmp_path)
    reg, tok, _rec = _write_active_registry(tmp_path, "b7_origin")
    inst = server.build_server_instance(
        host="127.0.0.1",
        port=18836,
        db_path=db,
        auth_keys_path=reg,
        mode="enforce",
        extra_origins=["https://ui.example.com:443"],
        log_dir=tmp_path / "b7_origin_logs",
    )

    async def _check() -> None:
        async with inst.mcp.session_manager.run():
            transport = httpx.ASGITransport(
                app=inst.asgi_app, client=("127.0.0.1", 55450)
            )
            async with httpx.AsyncClient(
                transport=transport, base_url="http://127.0.0.1:18836"
            ) as client:
                headers_ok = _mcp_headers(tok, host="127.0.0.1:18836")
                headers_ok["Origin"] = "https://ui.example.com"
                r_ok = await client.post(
                    "/mcp",
                    headers=headers_ok,
                    json={"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
                )
                assert r_ok.status_code == 200

                headers_bad = _mcp_headers(tok, host="127.0.0.1:18836")
                headers_bad["Origin"] = "https://evil.example.com"
                r_bad = await client.post(
                    "/mcp",
                    headers=headers_bad,
                    json={"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
                )
                assert r_bad.status_code == 403

    try:
        asyncio.run(_check())
    finally:
        inst.close()


def test_a3_addr_is_loopback_ipv4_mapped_and_ipv6_cases() -> None:
    """A3: Direct unit coverage of _addr_is_loopback for IPv4-mapped and deprecated IPv4-compatible IPv6."""
    import ipaddress

    assert auth_server._addr_is_loopback(ipaddress.ip_address("127.0.0.1")) is True
    assert auth_server._addr_is_loopback(ipaddress.ip_address("127.255.255.254")) is True
    assert auth_server._addr_is_loopback(ipaddress.ip_address("::1")) is True
    assert auth_server._addr_is_loopback(ipaddress.ip_address("::ffff:127.0.0.1")) is True
    assert auth_server._addr_is_loopback(ipaddress.ip_address("::ffff:127.0.0.2")) is True
    assert auth_server._addr_is_loopback(ipaddress.ip_address("::ffff:10.0.0.1")) is False
    assert (
        auth_server._addr_is_loopback(ipaddress.ip_address("::ffff:203.0.113.50"))
        is False
    )
    # Deprecated IPv4-compatible IPv6 (::127.0.0.1) is NOT IPv4-mapped loopback
    assert auth_server._addr_is_loopback(ipaddress.ip_address("::127.0.0.1")) is False
    assert auth_server._addr_is_loopback(ipaddress.ip_address("10.0.0.1")) is False
    assert auth_server._addr_is_loopback(ipaddress.ip_address("0.0.0.0")) is False
    assert auth_server._addr_is_loopback(ipaddress.ip_address("::")) is False

    assert auth_server._is_loopback_ip("::ffff:127.0.0.1") is True
    assert auth_server._is_loopback_ip("::ffff:10.0.0.1") is False
    assert auth_server._is_loopback_ip("::127.0.0.1") is False


def test_tripwire_overflow_suppressed_count_not_attributed_to_other_peer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Overflow bucket suppressed counts stay in the aggregate summary (by_peer['_overflow']), never on another peer's row."""
    db = _clean_bus_env(monkeypatch, tmp_path)
    log_dir = tmp_path / "b4_overflow_logs"
    inst = auth_server.AuthenticatedBusInstance(
        db_path=db,
        auth_keys_path=tmp_path / "no_keys.json",
        allow_missing_keys=True,
        log_dir=log_dir,
        port=18837,
        tripwire_alarm_rate_per_sec=0.001,
        tripwire_alarm_burst=2.0,
        tripwire_alarm_flush_interval_seconds=60.0,
    )
    mw = inst.asgi_app
    event = "undeclared_tunnel_non_loopback_peer"

    try:
        # Fill the dedicated bucket cap (64 distinct peers)
        for i in range(mw._MAX_TRIPWIRE_ALARM_KEYS):
            assert mw._emit_tripwire_alarm(
                {"event": event, "ts": time.time(), "peer_ip": f"203.0.113.{i + 1}"}
            )

        # Peer A hits the shared (event, "_overflow") bucket: 2 emitted (burst=2), 3 suppressed
        for _ in range(5):
            mw._emit_tripwire_alarm(
                {"event": event, "ts": time.time(), "peer_ip": "198.51.100.201"}
            )
        assert mw._tripwire_alarm_suppressed[(event, "_overflow")] == 3

        # Refill the overflow bucket; Peer B emits an alarm row -> must NOT carry Peer A's suppressed_count
        mw._tripwire_alarm_buckets[(event, "_overflow")]._tokens = 1.0
        assert mw._emit_tripwire_alarm(
            {"event": event, "ts": time.time(), "peer_ip": "198.51.100.202"}
        )
    finally:
        inst.close()

    alarms = [
        json.loads(line)
        for line in (log_dir / "auth-alarms.jsonl")
        .read_text(encoding="utf-8")
        .splitlines()
        if line.strip()
    ]
    peer_b_rows = [
        a
        for a in alarms
        if a.get("event") == event and a.get("peer_ip") == "198.51.100.202"
    ]
    assert len(peer_b_rows) == 1
    assert "suppressed_count" not in peer_b_rows[0]

    summaries = [
        a for a in alarms if a.get("event") == "tripwire_alarms_suppressed_summary"
    ]
    assert len(summaries) == 1
    assert summaries[0]["total_suppressed"] == 3
    assert summaries[0]["by_peer"].get("_overflow") == 3
