# SPDX-License-Identifier: Apache-2.0
"""Issue #34: a revoked key minted under another broadcast set must not poison the registry.

A record's ``machine`` is checked against the *reader's* broadcast set. A revoked
record can never authenticate, so that environment-dependent check must not make
the whole registry unparseable. Every structural and reserved-name check still
applies to revoked records, and active records stay fail-closed.
"""

from __future__ import annotations

import json
import os
import time
from pathlib import Path
from typing import Any

import pytest

from agent_bus_mcp import auth_admin, auth_client, auth_server

FOREIGN_SET = "probe-mach-zz,probe-mach-yy"
FOREIGN_MACHINE = "probe-mach-zz"
SEAT = "probe-seat-qq"
REASON = "machine_not_in_broadcast_set"
DEFAULT_SET = frozenset({"fleet-primary", "fleet-secondary"})


def _private_dir(base: Path, name: str) -> Path:
    d = base / name
    d.mkdir(parents=True, exist_ok=True)
    if os.name == "nt":
        auth_client.protect_windows_path(d, is_dir=True)
    else:
        os.chmod(d, 0o700)
    return d


def _use_default_set(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("AGENT_BUS_BROADCAST_INBOXES", raising=False)


def _mint_foreign_via_cli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> tuple[Path, Path, str]:
    """Mint one bus key from an environment whose broadcast set is FOREIGN_SET."""
    monkeypatch.setenv("AGENT_BUS_BROADCAST_INBOXES", FOREIGN_SET)
    reg_dir = _private_dir(tmp_path, "reg")
    creds = _private_dir(tmp_path, "creds")
    reg = reg_dir / "auth_keys.json"
    rc = auth_admin.main(
        [
            "--registry",
            str(reg),
            "mint",
            "--seat",
            SEAT,
            "--machine",
            FOREIGN_MACHINE,
            "--output-dir",
            str(creds / "c1"),
        ]
    )
    assert rc == 0
    [record] = auth_server.AuthKeyStore.read_records(reg)
    assert record["machine"] == FOREIGN_MACHINE
    return reg, creds, str(record["key_id"])


def _foreign_record(*, revoked: bool, scope: str = "bus") -> dict[str, Any]:
    now = time.time()
    if scope == "service":
        _, rec, _ = auth_server.mint_token(
            seat=SEAT,
            scope="service",
            machine=FOREIGN_MACHINE,
            allowed_tools=["whoami", "list_agents"],
            expires_at=now + 3600,
        )
    else:
        _, rec, _ = auth_server.mint_token(seat=SEAT, machine=FOREIGN_MACHINE)
    if revoked:
        rec["revoked_at"] = now - 60
    return rec


# --- AC1: revoked foreign record no longer poisons the registry -----------------


def test_revoked_foreign_machine_key_parses_and_lists_under_default_set(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    reg, creds, kid = _mint_foreign_via_cli(tmp_path, monkeypatch)
    token = (creds / "c1" / "bus.token").read_text(encoding="utf-8").strip()

    # Revoke from the environment that minted it.
    assert auth_admin.main(["--registry", str(reg), "revoke", "--key-id", kid]) == 0

    _use_default_set(monkeypatch)
    capsys.readouterr()

    # `list` under the default set succeeds and reports the key as revoked.
    assert auth_admin.main(["--registry", str(reg), "list", "--json"]) == 0
    rows = json.loads(capsys.readouterr().out)["keys"]
    assert [(r["key_id"], r["status"]) for r in rows] == [(kid, "revoked")]

    # Server startup under the default set (env-derived and explicit, as the
    # server passes it) accepts the registry; the revoked key cannot authenticate.
    for store in (
        auth_server.AuthKeyStore(reg),
        auth_server.AuthKeyStore(reg, broadcast_inboxes=DEFAULT_SET),
    ):
        assert store.last_reload_error is None
        assert store.active_key_count() == 0
        principal, status = store.verify_bearer(f"Bearer {token}")
        assert principal is None
        assert status == "revoked_token"

    # Repeated revoke and an unrelated mint from the default set both work again.
    assert auth_admin.main(["--registry", str(reg), "revoke", "--key-id", kid]) == 0
    assert (
        auth_admin.main(
            [
                "--registry",
                str(reg),
                "mint",
                "--seat",
                "other-seat-qq",
                "--output-dir",
                str(creds / "c2"),
            ]
        )
        == 0
    )
    assert len(auth_server.AuthKeyStore.read_records(reg)) == 2


def test_revoked_foreign_machine_service_key_validates_under_default_set(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _use_default_set(monkeypatch)
    auth_server.AuthKeyStore.validate_records([_foreign_record(revoked=True, scope="service")])


# --- AC2: active foreign record still rejects the registry ----------------------


@pytest.mark.parametrize("scope", ["bus", "service"])
def test_active_foreign_machine_key_still_rejects_registry(
    scope: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    _use_default_set(monkeypatch)
    rec = _foreign_record(revoked=False, scope=scope)
    with pytest.raises(ValueError, match="configured broadcast inbox") as excinfo:
        auth_server.AuthKeyStore.validate_records([rec])
    assert getattr(excinfo.value, "registry_key_id", None) == rec["key_id"]
    assert getattr(excinfo.value, "registry_reason", None) == REASON


def test_scheduled_future_revocation_is_still_active_and_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _use_default_set(monkeypatch)
    rec = _foreign_record(revoked=False)
    rec["revoked_at"] = time.time() + 3600
    reg = _private_dir(tmp_path, "reg") / "auth_keys.json"
    auth_server.write_auth_keys_file(reg, [rec])
    with pytest.raises(ValueError, match="configured broadcast inbox"):
        auth_server.AuthKeyStore(reg)


def test_active_foreign_machine_key_rejects_cli_from_default_set(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    reg, _, _ = _mint_foreign_via_cli(tmp_path, monkeypatch)
    _use_default_set(monkeypatch)
    assert auth_admin.main(["--registry", str(reg), "list"]) == 1
    with pytest.raises(ValueError, match="configured broadcast inbox"):
        auth_server.AuthKeyStore(reg)


# --- Structural checks still apply to revoked records ---------------------------


@pytest.mark.parametrize(
    ("field", "value", "match"),
    [
        ("issued_at", float("inf"), "timestamps must be finite"),
        ("expires_at", float("nan"), "timestamps must be finite"),
        ("revoked_at", float("-inf"), "timestamps must be finite"),
        ("revoked_at", float("nan"), "timestamps must be finite"),
        ("roles", "not-a-list", "roles must be a list of strings"),
        ("allowed_tools", [], "allowed_tools must be a non-empty list"),
        ("allowed_channels", ["Bad Channel"], "allowed_channels must be"),
        ("seat", "Probe-Seat-QQ", "reserved or non-canonical seat"),
        ("seat", "agent-bus", "reserved or non-canonical seat"),
        ("principal_id", "system:probe", "reserved or non-canonical seat"),
        ("secret_sha256", "zz", "invalid secret_sha256"),
        ("scope", "admin", "invalid scope"),
    ],
)
def test_revoked_foreign_record_still_fails_structural_checks(
    field: str, value: Any, match: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    _use_default_set(monkeypatch)
    rec = _foreign_record(revoked=True)
    rec[field] = value
    with pytest.raises(ValueError, match=match):
        auth_server.AuthKeyStore.validate_records([rec])


# --- AC3: CLI names the key_id and a fixed reason code, nothing else ------------


@pytest.mark.parametrize("command", ["list", "revoke"])
def test_unparseable_registry_cli_output_names_key_id_and_reason_only(
    command: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    reg, _, kid = _mint_foreign_via_cli(tmp_path, monkeypatch)
    _use_default_set(monkeypatch)
    capsys.readouterr()
    argv = ["--registry", str(reg), command]
    if command == "revoke":
        argv += ["--key-id", kid]
    assert auth_admin.main(argv) == 1
    out, err = capsys.readouterr()
    assert out == ""
    assert kid in err
    assert REASON in err
    assert len(err.strip().splitlines()) == 1
    for forbidden in (
        str(tmp_path),
        tmp_path.name,
        str(reg.parent),
        FOREIGN_MACHINE,
        SEAT,
        "secret",
    ):
        assert forbidden not in err


# --- AC5: #33's defensive revocation still fires for a newly malformed active key


@pytest.mark.parametrize(
    "mutation",
    [{"roles": ["bogus-role"]}, {"machine": FOREIGN_MACHINE}],
    ids=["unknown-role", "foreign-machine"],
)
def test_defensive_revocation_still_revokes_newly_malformed_active_key(
    mutation: dict[str, Any], tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _use_default_set(monkeypatch)
    reg = _private_dir(tmp_path, "reg") / "auth_keys.json"
    tok_bad, rec_bad, _ = auth_server.mint_token(seat="seat-bad-qq")
    tok_keep, rec_keep, _ = auth_server.mint_token(seat="seat-keep-qq")
    # A revoked foreign-machine record rides along; it no longer blocks loading.
    revoked_foreign = _foreign_record(revoked=True)
    auth_server.write_auth_keys_file(reg, [rec_bad, rec_keep, revoked_foreign])
    store = auth_server.AuthKeyStore(reg, broadcast_inboxes=DEFAULT_SET)
    assert store.verify_bearer(f"Bearer {tok_bad}")[1] == "ok"
    assert store.verify_bearer(f"Bearer {tok_keep}")[1] == "ok"

    # The still-active key becomes malformed: the registry is rejected, and the
    # defensive path revokes that key while its unchanged sibling stays live.
    auth_server.write_auth_keys_file(
        reg, [dict(rec_bad, **mutation), rec_keep, revoked_foreign]
    )
    store._stamp = None
    with pytest.raises(ValueError):
        store.reload()
    assert store.verify_bearer(f"Bearer {tok_bad}")[1] == "revoked_token"
    assert store.verify_bearer(f"Bearer {tok_keep}")[1] == "ok"


# --- AC1 (facade): the facade's broadcast-set checks follow the same rule --------

PROBE_SET = frozenset({"probe-mach-zz"})


def _facade_record(*, recipient: str, revoked: bool) -> dict[str, Any]:
    _, rec, _ = auth_server.mint_token(
        seat="ext-probe-qq",
        scope="facade",
        allowed_channels=["probe-chan"],
        allowed_recipients=[recipient],
    )
    if revoked:
        rec["revoked_at"] = time.time() - 60
    return rec


def test_revoked_facade_with_recipient_in_reader_set_parses(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _use_default_set(monkeypatch)
    rec = _facade_record(recipient="probe-mach-zz", revoked=True)
    loaded, _ = auth_server.AuthKeyStore._parse_entries([rec], broadcast_inboxes=PROBE_SET)
    assert len(loaded) == 1


def test_active_facade_with_recipient_in_reader_set_still_rejects(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _use_default_set(monkeypatch)
    rec = _facade_record(recipient="probe-mach-zz", revoked=False)
    with pytest.raises(ValueError, match="allowed_recipients cannot include"):
        auth_server.AuthKeyStore._parse_entries([rec], broadcast_inboxes=PROBE_SET)


def test_revoked_facade_reserved_recipient_still_rejected(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _use_default_set(monkeypatch)
    rec = _facade_record(recipient="seat-a", revoked=True)
    rec["allowed_recipients"] = ["agent-bus-security"]
    with pytest.raises(ValueError, match="allowed_recipients cannot include"):
        auth_server.AuthKeyStore._parse_entries([rec], broadcast_inboxes=DEFAULT_SET)


def test_revoked_facade_machine_must_still_be_external(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _use_default_set(monkeypatch)
    rec = _facade_record(recipient="seat-a", revoked=True)
    rec["machine"] = "fleet-primary"
    with pytest.raises(ValueError, match="machine='external'"):
        auth_server.AuthKeyStore._parse_entries([rec], broadcast_inboxes=DEFAULT_SET)

# --- Clock rollback: a record revoked at parse time stays revoked ------------------
#
# A revoked record skips the reader-dependent broadcast-set checks. If the clock
# later moved back before its revoked_at, the old comparison alone would treat it
# as active again, with checks it never passed. Revocation observed at parse time
# is therefore latched for the life of the loaded record.


def _revoked_pair(
    *, scope: str, machine: str | None, recipient: str | None = None
) -> tuple[str, dict[str, Any]]:
    kwargs: dict[str, Any] = {"seat": SEAT, "scope": scope}
    if machine is not None:
        kwargs["machine"] = machine
    if scope == "service":
        kwargs["allowed_tools"] = ["whoami", "list_agents"]
        kwargs["expires_at"] = time.time() + 3600
    if scope == "facade":
        kwargs["seat"] = "ext-probe-qq"
        kwargs["allowed_channels"] = ["probe-chan"]
        kwargs["allowed_recipients"] = [recipient]
    token, rec, _ = auth_server.mint_token(**kwargs)
    rec["revoked_at"] = time.time() - 60
    return token, rec


@pytest.mark.parametrize(
    ("scope", "machine", "recipient", "reader_set"),
    [
        ("bus", FOREIGN_MACHINE, None, DEFAULT_SET),
        ("service", FOREIGN_MACHINE, None, DEFAULT_SET),
        ("facade", None, "probe-mach-zz", PROBE_SET),
        ("bus", "fleet-primary", None, DEFAULT_SET),
    ],
    ids=["bus-foreign", "service-foreign", "facade-recipient-in-set", "bus-in-set"],
)
def test_parse_time_revocation_survives_clock_rollback(
    scope: str,
    machine: str | None,
    recipient: str | None,
    reader_set: frozenset[str],
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    _use_default_set(monkeypatch)
    reg = _private_dir(tmp_path, "reg") / "auth_keys.json"
    token, rec = _revoked_pair(scope=scope, machine=machine, recipient=recipient)
    auth_server.write_auth_keys_file(reg, [rec])
    store = auth_server.AuthKeyStore(reg, broadcast_inboxes=reader_set)
    assert store.last_reload_error is None
    before = float(rec["revoked_at"]) - 5

    principal, status = store.verify_bearer(f"Bearer {token}", now=before)
    assert principal is None
    assert status == "revoked_token"
    assert store.active_key_count(now=before) == 0


def test_future_revocation_is_not_latched(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Guard: a revoked_at still in the future at parse time is an active key that
    # passed every check, and its scheduled revocation keeps working by time.
    _use_default_set(monkeypatch)
    reg = _private_dir(tmp_path, "reg") / "auth_keys.json"
    token, rec, _ = auth_server.mint_token(seat=SEAT, machine="fleet-primary")
    rec["revoked_at"] = time.time() + 3600
    auth_server.write_auth_keys_file(reg, [rec])
    store = auth_server.AuthKeyStore(reg, broadcast_inboxes=DEFAULT_SET)
    assert store.verify_bearer(f"Bearer {token}")[1] == "ok"
    after = float(rec["revoked_at"]) + 1
    assert store.verify_bearer(f"Bearer {token}", now=after)[1] == "revoked_token"


def test_parse_time_revocation_survives_defensive_revocation_pass(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # The defensive path rebuilds records when a reload is rejected. A record that
    # was latched as revoked must stay latched through that rebuild.
    _use_default_set(monkeypatch)
    reg = _private_dir(tmp_path, "reg") / "auth_keys.json"
    tok_foreign, rec_foreign = _revoked_pair(scope="bus", machine=FOREIGN_MACHINE)
    _, rec_bad, _ = auth_server.mint_token(seat="seat-bad-qq")
    auth_server.write_auth_keys_file(reg, [rec_bad, rec_foreign])
    store = auth_server.AuthKeyStore(reg, broadcast_inboxes=DEFAULT_SET)
    assert store.last_reload_error is None

    auth_server.write_auth_keys_file(
        reg, [dict(rec_bad, roles=["bogus-role"]), rec_foreign]
    )
    store._stamp = None
    with pytest.raises(ValueError):
        store.reload()
    before = float(rec_foreign["revoked_at"]) - 5
    assert store.verify_bearer(f"Bearer {tok_foreign}", now=before)[1] == "revoked_token"
