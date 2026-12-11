# SPDX-License-Identifier: Apache-2.0
"""Client and admin CLI robustness tests for v0.2 pre-Step-3 PR-B (M3-M7, I6)."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import time
from pathlib import Path
from typing import Any

import pytest

from agent_bus_mcp import auth_admin, auth_client, auth_server


def _private_dir(base: Path, name: str) -> Path:
    d = base / name
    d.mkdir(parents=True, exist_ok=True)
    if os.name != "nt":
        os.chmod(d, 0o700)
    else:
        auth_client.protect_windows_path(d, is_dir=True)
    return d


def _write_private_file(path: Path, text: str) -> None:
    path.write_text(text, encoding="utf-8")
    if os.name != "nt":
        os.chmod(path, 0o600)
    else:
        auth_client.protect_windows_path(path, is_dir=False)


# ---------------------------------------------------------------------------
# M3: POSIX O_NONBLOCK prevents hanging on FIFOs in _read_protected_text & _digest_file
# ---------------------------------------------------------------------------


@pytest.mark.skipif(os.name == "nt", reason="POSIX FIFO / O_NONBLOCK test")
def test_m3_posix_fifo_rejected_without_blocking(tmp_path: Path) -> None:
    """M3: A FIFO at the token path fails closed immediately with token_not_regular_file."""
    tok_dir = _private_dir(tmp_path, "fifo_dir")
    fifo = tok_dir / "seat.token"
    os.mkfifo(fifo, 0o600)
    os.chmod(fifo, 0o600)

    t0 = time.monotonic()
    with pytest.raises(auth_client.BusAuthConfigError) as exc1:
        auth_client._read_protected_text(
            fifo, max_bytes=256, check_acl=True, check_parent_acl=True
        )
    assert exc1.value.code == "token_not_regular_file"
    assert (time.monotonic() - t0) < 2.0

    session = auth_client.ReloadableAuthSession(
        loader=lambda: (_ for _ in ()).throw(AssertionError("unused")),
        whoami_fn=lambda _c: {"ok": True},
    )
    t1 = time.monotonic()
    with pytest.raises(auth_client.BusAuthConfigError) as exc2:
        session._digest_file(fifo, max_bytes=256, strip=True)
    assert exc2.value.code == "token_not_regular_file"
    assert (time.monotonic() - t1) < 2.0


# ---------------------------------------------------------------------------
# M4: _check_path_segment_consistency checks only the layout boundary
# ---------------------------------------------------------------------------


def test_m4_path_segment_consistency_layout_boundary(tmp_path: Path) -> None:
    """M4: Enforce exact <bucket>/<seat>/<file> inside auth_root; leave outside paths untouched."""
    auth_root = tmp_path / "auth-root"

    # 1. Seat literally named 'seats' under default seats/<seat>/seat.token layout
    seat_named_seats = auth_root / "seats" / "seats" / "bus.token"
    auth_client._check_path_segment_consistency(
        seat_named_seats, resolved_seat="seats", principal_kind="seat", auth_root=auth_root
    )

    # 2. Auth root itself nested under an unrelated ancestor directory named 'services'
    services_auth_root = tmp_path / "services" / "agent-bus-auth"
    nested_under_services = services_auth_root / "seats" / "seat-alpha" / "seat.token"
    auth_client._check_path_segment_consistency(
        nested_under_services,
        resolved_seat="seat-alpha",
        principal_kind="seat",
        auth_root=services_auth_root,
    )

    # 3. Path outside auth_root with an unrelated ancestor named 'services' is accepted
    outside_under_services = (
        tmp_path / "home" / "u" / "services" / "proj" / "tokens" / "seat.token"
    )
    auth_client._check_path_segment_consistency(
        outside_under_services,
        resolved_seat="seat-alpha",
        principal_kind="seat",
        auth_root=auth_root,
    )

    # 4. Genuine cross-seat mismatch inside auth_root is rejected
    wrong_seat = auth_root / "seats" / "seat-beta" / "seat.token"
    with pytest.raises(auth_client.BusAuthConfigError) as exc_seat:
        auth_client._check_path_segment_consistency(
            wrong_seat, resolved_seat="seat-alpha", principal_kind="seat", auth_root=auth_root
        )
    assert exc_seat.value.code == "token_path_mismatch"

    # 5. Genuine cross-bucket mismatch inside auth_root is rejected
    wrong_bucket = auth_root / "services" / "seat-alpha" / "service.token"
    with pytest.raises(auth_client.BusAuthConfigError) as exc_bucket:
        auth_client._check_path_segment_consistency(
            wrong_bucket,
            resolved_seat="seat-alpha",
            principal_kind="seat",
            auth_root=auth_root,
        )
    assert exc_bucket.value.code == "token_path_mismatch"

    # 6. Nested paths inside another seat's directory are rejected
    nested_same_tail = auth_root / "seats" / "seat-beta" / "seat-alpha" / "seat.token"
    with pytest.raises(auth_client.BusAuthConfigError) as exc_nested1:
        auth_client._check_path_segment_consistency(
            nested_same_tail,
            resolved_seat="seat-alpha",
            principal_kind="seat",
            auth_root=auth_root,
        )
    assert exc_nested1.value.code == "token_path_mismatch"

    nested_sub = auth_root / "seats" / "seat-beta" / "sub" / "seat.token"
    with pytest.raises(auth_client.BusAuthConfigError) as exc_nested2:
        auth_client._check_path_segment_consistency(
            nested_sub, resolved_seat="seat-alpha", principal_kind="seat", auth_root=auth_root
        )
    assert exc_nested2.value.code == "token_path_mismatch"

    # 7. Repeated-bucket foreign enclosing directories are rejected (with and without /sub)
    repeated_bucket = (
        auth_root / "seats" / "seat-beta" / "seats" / "seat-alpha" / "seat.token"
    )
    with pytest.raises(auth_client.BusAuthConfigError) as exc_rep1:
        auth_client._check_path_segment_consistency(
            repeated_bucket,
            resolved_seat="seat-alpha",
            principal_kind="seat",
            auth_root=auth_root,
        )
    assert exc_rep1.value.code == "token_path_mismatch"

    repeated_bucket_sub = (
        auth_root / "seats" / "seat-beta" / "seats" / "seat-alpha" / "sub" / "seat.token"
    )
    with pytest.raises(auth_client.BusAuthConfigError) as exc_rep2:
        auth_client._check_path_segment_consistency(
            repeated_bucket_sub,
            resolved_seat="seat-alpha",
            principal_kind="seat",
            auth_root=auth_root,
        )
    assert exc_rep2.value.code == "token_path_mismatch"


# ---------------------------------------------------------------------------
# M5: ReloadableAuthSession reloads cached legacy (token_path=None) sessions
# ---------------------------------------------------------------------------


def test_m5_reloadable_session_reloads_after_legacy_shadow(tmp_path: Path) -> None:
    """M5: A cached legacy_shadow session re-runs the loader and upgrades once a token appears."""
    tok_dir = _private_dir(tmp_path, "m5_tok")
    tok_path = tok_dir / "seat.token"
    sidecar_path = tok_dir / "seat.json"
    token_val = "abm_v2_k1_secretpayload"
    sidecar_text = json.dumps({"seat": "seat-a", "role": "seat", "kid": "k1"})
    _write_private_file(tok_path, token_val + "\n")
    _write_private_file(sidecar_path, sidecar_text)

    installed = {"ready": False}
    loader_calls = 0
    whoami_calls = 0

    def _loader() -> auth_client.LoadedCredentials:
        nonlocal loader_calls
        loader_calls += 1
        if not installed["ready"]:
            return auth_client.LoadedCredentials(
                seat="seat-a",
                principal_kind="seat",
                expected_role="seat",
                token=None,
                token_path=None,
                sidecar_path=None,
                key_id=None,
                client_instance_id="test_legacy:1",
                legacy_shadow=True,
                token_sha256=None,
                sidecar_sha256=None,
            )
        return auth_client.LoadedCredentials(
            seat="seat-a",
            principal_kind="seat",
            expected_role="seat",
            token=token_val,
            token_path=tok_path,
            sidecar_path=sidecar_path,
            key_id="k1",
            client_instance_id="test:1",
            legacy_shadow=False,
            token_sha256=hashlib.sha256(token_val.encode("utf-8")).hexdigest(),
            sidecar_sha256=hashlib.sha256(sidecar_text.encode("utf-8")).hexdigest(),
        )

    def _whoami(creds: auth_client.LoadedCredentials) -> dict[str, Any]:
        nonlocal whoami_calls
        whoami_calls += 1
        return {
            "ok": True,
            "seat": creds.seat,
            "key_id": creds.key_id,
            "role": "interactive",
        }

    session = auth_client.ReloadableAuthSession(loader=_loader, whoami_fn=_whoami)

    c1 = session.ensure_ready()
    assert c1.legacy_shadow is True and c1.token is None
    assert loader_calls == 1 and whoami_calls == 0

    # Second call while still legacy must re-probe the loader rather than sticking forever.
    c2 = session.ensure_ready()
    assert c2.legacy_shadow is True
    assert loader_calls == 2 and whoami_calls == 0

    # Once a token is installed, ensure_ready upgrades and runs whoami().
    installed["ready"] = True
    c3 = session.ensure_ready()
    assert c3.legacy_shadow is False and c3.token == token_val
    assert loader_calls == 3 and whoami_calls == 1

    # Subsequent steady-state call reuses cached verified credentials without reloading.
    c4 = session.ensure_ready()
    assert c4.token == token_val
    assert loader_calls == 3 and whoami_calls == 1


# ---------------------------------------------------------------------------
# M6: verify_whoami_response raises BusAuthConfigError on non-string role
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad_role", [["interactive"], {"role": "interactive"}, 123, None])
def test_m6_verify_whoami_non_string_role_raises_config_error(bad_role: Any) -> None:
    """M6: Unhashable or non-string whoami().role raises BusAuthConfigError, not TypeError."""
    resp = {"ok": True, "seat": "seat-a", "key_id": "k1", "role": bad_role}
    with pytest.raises(auth_client.BusAuthConfigError) as exc1:
        auth_client.verify_whoami_response(
            resp,
            expected_seat="seat-a",
            expected_key_id="k1",
            expected_roles=frozenset({"interactive", "cli"}),
        )
    assert exc1.value.code == "whoami_role_mismatch"

    with pytest.raises(auth_client.BusAuthConfigError) as exc2:
        auth_client.verify_whoami_response(
            resp,
            expected_seat="seat-a",
            expected_key_id="k1",
            expected_role="interactive",
        )
    assert exc2.value.code == "whoami_role_mismatch"


# ---------------------------------------------------------------------------
# I6: auth_admin bounds --expires-at / --expires-in and tolerates out-of-range ts in list
# ---------------------------------------------------------------------------


def test_i6_admin_rejects_out_of_range_expiry_and_list_tolerates_legacy_overflow(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """I6: mint rejects --expires-at 1e20 / huge --expires-in, and list never crashes on 1e20."""
    reg_dir = _private_dir(tmp_path, "i6_reg")
    out_parent = _private_dir(tmp_path, "i6_out")
    reg = reg_dir / "auth_keys.json"
    _write_private_file(reg, json.dumps({"keys": []}))

    # 1. Reject --expires-at 1e20 at mint time
    out1 = out_parent / "bad-exp-at"
    rc1 = auth_admin.main(
        [
            "--registry",
            str(reg),
            "mint",
            "--seat",
            "seat-a",
            "--expires-at",
            "1e20",
            "--output-dir",
            str(out1),
        ]
    )
    assert rc1 == 1
    assert not out1.exists()

    # 2. Reject --expires-in that overflows _MAX_UNIX_TIMESTAMP (including 400-digit int -> float overflow)
    out2 = out_parent / "bad-exp-in"
    rc2 = auth_admin.main(
        [
            "--registry",
            str(reg),
            "mint",
            "--seat",
            "seat-a",
            "--expires-in",
            "999999999d",
            "--output-dir",
            str(out2),
        ]
    )
    assert rc2 == 1
    assert not out2.exists()

    out2b = out_parent / "bad-exp-in-400digits"
    rc2b = auth_admin.main(
        [
            "--registry",
            str(reg),
            "mint",
            "--seat",
            "seat-a",
            "--expires-in",
            "1" + "0" * 400 + "d",
            "--output-dir",
            str(out2b),
        ]
    )
    assert rc2b == 1
    assert not out2b.exists()

    # rotate --overlap shares parse_expires_in: seed an existing seat-a key first so
    # _rotate() actually reaches overlap parsing rather than exiting on an empty registry.
    _tok_existing, rec_existing, _ = auth_server.mint_token(seat="seat-a")
    _write_private_file(reg, json.dumps({"keys": [rec_existing]}, indent=2))
    capsys.readouterr()

    out2c = out_parent / "bad-overlap-400digits"
    rotate_argv = [
        "--registry",
        str(reg),
        "rotate",
        "--seat",
        "seat-a",
        "--overlap",
        "1" + "0" * 400 + "s",
        "--output-dir",
        str(out2c),
    ]
    with pytest.raises(ValueError, match="duration exceeds maximum supported range"):
        auth_admin._rotate(
            argparse.Namespace(
                seat="seat-a",
                overlap="1" + "0" * 400 + "s",
                expires_at=None,
                expires_in=None,
                output_dir=out2c,
                no_output=False,
            ),
            [rec_existing],
            time.time(),
        )
    rc2c = auth_admin.main(rotate_argv)
    assert rc2c == 1
    assert not out2c.exists()
    assert "(ValueError)" in capsys.readouterr().err

    # 3. Pre-existing registry entry with expires_at=1e20 must not crash `list` or `list --json`
    _tok, rec, _ = auth_server.mint_token(seat="seat-legacy")
    rec["expires_at"] = 1e20
    _write_private_file(reg, json.dumps({"keys": [rec]}, indent=2))
    capsys.readouterr()

    rc_txt = auth_admin.main(["--registry", str(reg), "list"])
    assert rc_txt == 0
    txt_out = capsys.readouterr().out
    assert "<out-of-range>" in txt_out

    rc_json = auth_admin.main(["--registry", str(reg), "list", "--json"])
    assert rc_json == 0
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["keys"][0]["expires_at"] == "<out-of-range>"


# ---------------------------------------------------------------------------
# M7: auth_admin cleans up output dir on protect_windows_path failure & catches BusAuthConfigError
# ---------------------------------------------------------------------------


def test_m7_windows_acl_failure_cleans_up_output_dir_and_allows_retry(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """M7: A failed protect_windows_path on the new output dir cleans up so retry succeeds."""
    reg_dir = _private_dir(tmp_path, "m7_reg")
    out_parent = _private_dir(tmp_path, "m7_out")
    reg = reg_dir / "auth_keys.json"
    _write_private_file(reg, json.dumps({"keys": []}))
    target_out = out_parent / "mint-target"

    real_protect = auth_client.protect_windows_path
    state = {"fail_once": True}

    def _flaky_protect(path: Path, *, is_dir: bool = False) -> None:
        if state["fail_once"] and is_dir and Path(path) == target_out:
            state["fail_once"] = False
            raise auth_client.BusAuthConfigError("acl_failed", "simulated ACL error")
        if os.name == "nt":
            real_protect(path, is_dir=is_dir)

    monkeypatch.setattr(auth_client, "protect_windows_path", _flaky_protect)

    if os.name == "nt":
        rc1 = auth_admin.main(
            [
                "--registry",
                str(reg),
                "mint",
                "--seat",
                "seat-m7",
                "--output-dir",
                str(target_out),
            ]
        )
        assert rc1 == 1
        err = capsys.readouterr().err
        assert "BusAuthConfigError" in err
        assert not target_out.exists()

        # Retry succeeds without FileExistsError
        rc2 = auth_admin.main(
            [
                "--registry",
                str(reg),
                "mint",
                "--seat",
                "seat-m7",
                "--output-dir",
                str(target_out),
            ]
        )
        assert rc2 == 0
        assert (target_out / "bus.token").exists()
    else:
        # On POSIX, exercise the same cleanup path by failing _write_private_file
        # with BusAuthConfigError to verify main() catches it and cleans up output dir.
        real_write_priv = auth_admin._write_private_file

        def _flaky_write(path: Path, text: str) -> None:
            if state["fail_once"] and path.parent == target_out:
                state["fail_once"] = False
                raise auth_client.BusAuthConfigError("acl_failed", "simulated error")
            real_write_priv(path, text)

        monkeypatch.setattr(auth_admin, "_write_private_file", _flaky_write)
        rc1 = auth_admin.main(
            [
                "--registry",
                str(reg),
                "mint",
                "--seat",
                "seat-m7",
                "--output-dir",
                str(target_out),
            ]
        )
        assert rc1 == 1
        err = capsys.readouterr().err
        assert "BusAuthConfigError" in err
        assert not target_out.exists()

        rc2 = auth_admin.main(
            [
                "--registry",
                str(reg),
                "mint",
                "--seat",
                "seat-m7",
                "--output-dir",
                str(target_out),
            ]
        )
        assert rc2 == 0
        assert (target_out / "bus.token").exists()
