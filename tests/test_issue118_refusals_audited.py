# SPDX-License-Identifier: Apache-2.0
"""In a managed bus every refusal answers with its own reason and leaves one audit row (#118)."""

import pytest
from _v030_fixtures import ARGS, call, initialized, seed, serve

from agent_bus_mcp import _audit_health as health
from agent_bus_mcp import _write_admission as wa
from agent_bus_mcp import auth_server as auth
from agent_bus_mcp._errors import ManagedError

SECRET = "ghp_" + "A" * 36
TOO_BIG = 2**63
FACADE = ("publish", "send_task", "ack_items")
PLAIN = [name for name in ARGS if name not in FACADE]


def names_itself(tool):
    return "from_agent" if tool == "send_message" else "agent"


# (tool, arguments, part of the answer, reason in the audit row)
EARLY = [
    ("send_message", dict(to_agent=" "), "to_agent required", "invalid_to_agent"),
    ("send_message", dict(to_agent="channel:Bad!"), "invalid_channel", "invalid_channel"),
    ("send_message", dict(idempotency_key="a b"), "idempotency_key must be", "invalid_idempotency_key"),
    (
        "send_message",
        dict(caller="fleet-primary", notify_on_complete=True),
        "notify_on_complete requires",
        "invalid_notify_on_complete",
    ),
    (
        "send_message",
        dict(to_agent="fleet-primary", notify_on_complete=True),
        "notify_on_complete is not allowed",
        "invalid_notify_on_complete",
    ),
    ("send_message", dict(subject=SECRET), "credential-shaped value refused (", "credential_shape"),
    ("send_message", dict(body=SECRET), "credential-shaped value refused (", "credential_shape"),
    ("send_message", dict(thread=SECRET), "credential-shaped value refused (", "credential_shape"),
    ("send_message", dict(idempotency_key=SECRET), "credential-shaped value refused (", "credential_shape"),
    ("send_message", dict(hop=-1), "invalid_hop", "invalid_hop"),
    ("send_message", dict(hop=9), "hop_limit_exceeded", "hop_limit_exceeded"),
    ("send_message", dict(hop=9, idempotency_key="new"), "hop_limit_exceeded", "hop_limit_exceeded"),
    ("send_message", dict(thread="busy"), "thread_loop_limit_exceeded", "thread_loop_limit_exceeded"),
    ("send_message", dict(to_agent="ext-alpha"), "forbidden_facade_reply", "forbidden_facade_reply"),
    (
        "send_message",
        dict(to_agent="ext-beta", thread="facade-task:ext-beta"),
        "forbidden_facade_reply",
        "forbidden_facade_reply",
    ),
    ("send_message", dict(to_agent="channel:other"), "forbidden_channel", "forbidden_channel"),
    ("send_message", dict(idempotency_key="used"), "idempotency_key_conflict", "idempotency_key_conflict"),
    ("ack_message", dict(message_id=TOO_BIG), "message_id must be", "invalid_message_id"),
    ("ack_message", dict(message_id=99), "message not found", "not_found"),
    ("ack_message", dict(message_id=3), "forbidden_mutation", "forbidden_mutation"),
    ("complete_message", dict(message_id=TOO_BIG), "message_id must be", "invalid_message_id"),
    ("complete_message", dict(evidence={"X": "y"}), "invalid_evidence", "invalid_evidence"),
    ("complete_message", dict(evidence={"x": "y"}, result="r" * 16_384), "result_too_long", "result_too_long"),
    ("complete_message", dict(result=SECRET), "credential-shaped value refused (", "credential_shape"),
    ("complete_message", dict(message_id=99), "message not found", "not_found"),
    ("complete_message", dict(message_id=3), "forbidden_mutation", "forbidden_mutation"),
    ("complete_message", dict(message_id=4), "claim_required", "claim_required"),
    ("complete_message", dict(claim_token="x"), "claim_not_held", "claim_not_held"),
    ("ping", dict(status=SECRET), "status must be one of", "invalid_status"),
    ("ping", dict(status_seconds=-1), "status_seconds must be 0..", "invalid_status_seconds"),
    ("ping", dict(status="blocked-on-operator"), "status_seconds must be > 0", "invalid_status_seconds"),
    ("read_inbox", dict(since_id=-1), "since_id must be 0..", "invalid_since_id"),
    ("read_inbox_ids", dict(since_id=TOO_BIG), "since_id must be <=", "invalid_since_id"),
    ("read_inbox_ids", dict(limit=0), "limit must be 1..", "invalid_limit"),
    ("read_inbox_status", dict(ids=[TOO_BIG]), "ids must be signed", "invalid_ids"),
    ("read_inbox_status", dict(ids=list(range(201))), "too many ids", "invalid_ids"),
    ("read_broadcast_headers", dict(agent="seat-a"), "agent must be a broadcast inbox", "invalid_agent"),
    ("read_broadcast_headers", dict(since_id=TOO_BIG), "since_id must be <=", "invalid_since_id"),
    ("read_broadcast_headers", dict(limit=0), "limit must be 1..", "invalid_limit"),
    ("read_broadcast_wake_ids", dict(agent="seat-a"), "agent must be a broadcast inbox", "invalid_agent"),
    ("read_broadcast_wake_ids", dict(since_id=TOO_BIG), "since_id must be <=", "invalid_since_id"),
    ("read_broadcast_wake_ids", dict(limit=0), "limit must be 1..", "invalid_limit"),
    ("get_message", dict(message_id=TOO_BIG), "message_id must be", "invalid_message_id"),
    ("get_message", dict(message_id=TOO_BIG, agent=SECRET), "message_id must be", "invalid_message_id"),
    ("get_message", dict(message_id=99), "forbidden_read", "not_found"),
    ("get_message", dict(message_id=3, caller="seat-c", agent="seat-c"), "forbidden_read", "forbidden_read"),
    ("publish", dict(channel="Bad!"), "invalid_channel", "invalid_channel"),
    ("publish", dict(channel="other"), "forbidden_channel", "forbidden_channel"),
    ("publish", dict(body=""), "invalid_body", "invalid_body"),
    ("publish", dict(body="\u00e9" * 9_000), "invalid_body", "invalid_body"),
    ("publish", dict(body=SECRET), "credential-shaped value refused (", "credential_refused"),
    ("send_task", dict(to_agent="Bad!"), "invalid_recipient", "invalid_recipient"),
    ("send_task", dict(to_agent="seat-c"), "forbidden_recipient", "forbidden_recipient"),
    ("send_task", dict(task=""), "invalid_task", "invalid_task"),
    ("send_task", dict(task="\u00e9" * 9_000), "invalid_task", "invalid_task"),
    ("send_task", dict(task=SECRET), "credential-shaped value refused (", "credential_refused"),
    ("ack_items", dict(message_ids=[]), "invalid_message_ids", "invalid_message_ids"),
    ("ack_items", dict(message_ids=[0]), "invalid_message_ids", "invalid_message_ids"),
    ("acquire_lease", dict(path="../up"), "invalid_path", "invalid_path"),
    ("acquire_lease", dict(ttl_seconds=1), "invalid_ttl", "invalid_ttl"),
    ("acquire_lease", dict(reason=SECRET), "credential-shaped", "credential_shape"),
    ("acquire_lease", dict(path="src/", agent="seat-b", caller="seat-b"), "lease_conflict", "lease_conflict"),
    ("renew_lease", dict(lease_id=0), "invalid_lease_id", "invalid_lease_id"),
    ("renew_lease", dict(ttl_seconds=1), "invalid_ttl", "invalid_ttl"),
    ("renew_lease", dict(lease_id=99), "lease_not_found_or_expired", "lease_not_found_or_expired"),
    ("renew_lease", dict(agent="seat-b", caller="seat-b"), "forbidden_lease_renew", "forbidden_lease_renew"),
    ("release_lease", dict(lease_id=0), "invalid_lease_id", "invalid_lease_id"),
    ("release_lease", dict(lease_id=None, path="/abs"), "invalid_path", "invalid_path"),
    ("release_lease", dict(lease_id=None), "lease_id_or_path_required", "lease_id_or_path_required"),
    ("release_lease", dict(reason=SECRET), "credential-shaped", "credential_shape"),
    ("release_lease", dict(lease_id=99), "lease_not_found_or_expired", "lease_not_found_or_expired"),
    ("release_lease", dict(agent="seat-b", caller="seat-b"), "forbidden_lease_release", "forbidden_lease_release"),
    ("claim_message", dict(message_id=TOO_BIG), "message_id must be", "invalid_message_id"),
    ("claim_message", dict(message_id=99), "forbidden_read", "not_found"),
    ("claim_message", dict(caller="seat-b"), "not_claimable", "not_claimable"),
    ("claim_message", dict(lease_seconds=1), "invalid_lease_seconds", "invalid_lease_seconds"),
    ("claim_message", dict(reason=SECRET), "credential-shaped", "credential_shape"),
    ("claim_message", dict(message_id=4), "already_claimed", "already_claimed"),
    ("renew_claim", dict(message_id=TOO_BIG), "message_id must be", "invalid_message_id"),
    ("renew_claim", dict(lease_seconds=1), "invalid_lease_seconds", "invalid_lease_seconds"),
    ("renew_claim", dict(claim_epoch=1), "claim_not_held", "claim_not_held"),
    ("release_claim", dict(message_id=TOO_BIG), "message_id must be", "invalid_message_id"),
    ("release_claim", dict(message_id=5), "claim_not_held", "claim_not_held"),
]
# (seat named in the call, part of the answer, reason in the audit row)
SHARED = [
    ("seat-b", "agent_mismatch", "seat_mismatch"),
    ("channel:other", "forbidden_channel", "forbidden_channel"),
]
# Rows that must name the message.
TARGETS = {
    ("ack_message", "not_found"): 99,
    ("ack_message", "forbidden_mutation"): 3,
    ("complete_message", "invalid_evidence"): 1,
    ("complete_message", "credential_shape"): 1,
}


def audit_rows(bus, floor):
    with bus._conn() as conn:
        return [dict(row) for row in conn.execute("SELECT * FROM auth_audit WHERE id>?", (floor,))]


def refused(bus, name, overrides):
    with bus._conn() as conn:
        floor = health.max_id(conn)
        messages = conn.execute("SELECT * FROM messages").fetchall()
    reply = call(bus, name, **overrides)
    with bus._conn() as conn:
        assert conn.execute("SELECT * FROM messages").fetchall() == messages
    assert reply["ok"] is False
    assert not bus.write_admission.stopped.is_set()
    rows = audit_rows(bus, floor)
    assert len(rows) == 1
    assert rows[0]["tool"] == name
    seat = "facade:ext-alpha" if name in FACADE else "bus:" + overrides.get("caller", "seat-a")
    assert rows[0]["authenticated_principal"] == seat
    return reply, rows[0]


@pytest.mark.parametrize("name, overrides, error, reason", EARLY)
def test_early_refusal(spec, name, overrides, error, reason):
    initialized(spec)
    with serve(spec) as bus:
        seed(bus)
        if overrides.get("idempotency_key") == "used":
            assert call(bus, idempotency_key="used", body="first")["ok"]
        if overrides.get("thread") == "busy":
            bus.max_thread_turns, bus.loop_window_seconds = 1, 600.0
            assert call(bus, thread="busy")["ok"]
        reply, row = refused(bus, name, overrides)
        assert error in reply["error"]
        assert row["auth_result"] == reason
        assert SECRET not in str(row) and "a b" not in str(row)
        target = TARGETS.get((name, reason))
        if target is not None:
            assert row["target_message_id"] == target
    logs = "".join(p.read_text("utf-8") for p in (spec.root / "audit").iterdir() if p.is_file())
    assert reason in logs and SECRET not in logs


@pytest.mark.parametrize("seat, error, reason", SHARED)
def test_wrong_seat(spec, seat, error, reason):
    initialized(spec)
    with serve(spec) as bus:
        seed(bus)
        for name in PLAIN:
            reply, row = refused(bus, name, {names_itself(name): seat})
            assert error in reply["error"] and row["auth_result"] == reason


def test_tool_that_the_key_lacks(spec, monkeypatch):
    initialized(spec)
    with serve(spec) as bus:
        seed(bus)
        for scope in ("ALL_SEAT_TOOLS", "FACADE_SCOPE_TOOLS"):
            monkeypatch.setattr(auth, scope, frozenset({"whoami"}))
        for name in ARGS:
            reply, row = refused(bus, name, {})
            assert (reply["error"], row["auth_result"]) == ("forbidden_tool", "forbidden_tool")


def test_a_success_without_an_audit_row_still_fails(spec, monkeypatch):
    initialized(spec)
    with serve(spec) as bus:
        seed(bus)
        with bus._conn() as conn:
            before = list(conn.iterdump())
        monkeypatch.setattr(bus, "record_audit", lambda **_: {})
        monkeypatch.setattr(bus, "emit_audit_log", lambda *_, **__: None)
        for name in ARGS:
            with pytest.raises(ManagedError, match="missing required audit"):
                call(bus, name)
            with bus._conn() as conn:
                assert list(conn.iterdump()) == before


@pytest.mark.parametrize("error, code", [
    ("invalid_hop", "invalid_hop"),
    ("limit must be 1..200", "invalid_limit"),
    (f"cannot read {SECRET}", "invalid_request"),
    ("credential-shaped value refused (github_token)", "credential_shape"),
])
def test_the_reason_never_quotes_a_sentence(error, code):
    assert wa.refusal_code(error, {"limit", "since_id"}) == code


def test_every_mutating_tool_is_covered():
    assert {row[0] for row in EARLY} == wa.MUTATING_TOOLS


def test_outside_a_managed_store_nothing_changes(tmp_path):
    bus = auth.AuthenticatedBusInstance(
        db_path=tmp_path / "bus.db", log_dir=tmp_path / "audit", mode="enforce", allow_missing_keys=True
    )
    try:
        for overrides, error in (
            (dict(body=SECRET), "credential-shaped value refused (github_token)"),
            (dict(hop=-1), "invalid_hop"),
            (dict(idempotency_key="a b"), "idempotency_key must be 1-128 visible ASCII characters"),
        ):
            assert call(bus, **overrides)["error"] == error
        assert audit_rows(bus, 0) == []
    finally:
        bus.close()
