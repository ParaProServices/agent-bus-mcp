# SPDX-License-Identifier: Apache-2.0
"""Standalone tests for staged sender authentication & provenance engine."""

from __future__ import annotations

from agent_bus_mcp import auth_server as srv


def test_mint_write_and_verify_token_roundtrip(tmp_path):
    keys_path = tmp_path / "auth_keys.json"
    raw_token, record, _ = srv.mint_token(
        seat="agent-a",
        principal_kind="seat",
        machine="fleet-primary",
    )
    assert raw_token.startswith("agentbus_")
    assert srv.TOKEN_RE.match(raw_token)
    assert srv.credential_shape(f"leak {raw_token}") is not None

    srv.write_auth_keys_file(keys_path, [record])
    store = srv.AuthKeyStore(keys_path, check_perms=False)

    principal, reason = store.verify_bearer(f"Bearer {raw_token}")
    assert reason == "ok"
    assert principal is not None
    assert principal.seat == "agent-a"
    assert principal.principal_kind == "seat"

    # Tampered secret must fail constant-time check
    bad_principal, bad_reason = store.verify_bearer(f"Bearer {raw_token[:-4]}XXXX")
    assert bad_principal is None
    assert bad_reason != "ok"


def test_canonicalize_sender_name_blocks_nfkc_and_control_spoofing():
    assert srv.canonicalize_sender_name("  Agent-A  ") == ("agent-a", False)
    canon, suspicious = srv.canonicalize_sender_name("agent\u200bbus-security")
    assert suspicious is True
    assert "agent" in canon


def test_authenticated_bus_instance_enforces_reserved_sender_in_all_modes(tmp_path):
    db_path = tmp_path / "auth_bus.db"
    keys_path = tmp_path / "auth_keys.json"
    srv.write_auth_keys_file(keys_path, [])

    inst = srv.AuthenticatedBusInstance(
        db_path=db_path,
        auth_keys_path=keys_path,
        mode="off",
        log_dir=tmp_path / "logs",
        check_key_file_perms=False,
    )
    try:
        send_fn = inst.mcp._tool_manager._tools["send_message"].fn
        # Even in mode="off", reserved system senders must be refused
        resp = send_fn(
            from_agent="agent-bus-security",
            to_agent="agent-a",
            subject="spoofed",
            body="attempt",
        )
        assert resp["ok"] is False

        # Normal seat message succeeds in off mode
        ok_resp = send_fn(
            from_agent="agent-a",
            to_agent="agent-b",
            subject="hello",
            body="world",
        )
        assert ok_resp["ok"] is True
    finally:
        inst.close()
