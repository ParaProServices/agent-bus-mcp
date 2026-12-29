# SPDX-License-Identifier: Apache-2.0
"""Task claims (ADR-0004 / #102): one owner for one message, held by one session."""

from __future__ import annotations

import hashlib
import json
import multiprocessing
import re
import sqlite3
import subprocess
import sys
import textwrap
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace

import pytest
from _v030_fixtures import call, initialized, serve
from test_v030_restore import export
from test_v031_contract import Historical

from agent_bus_mcp import _private_io as io
from agent_bus_mcp import _restore, auth_server
from agent_bus_mcp._bus.identity import _AUTH_CTX, AuthContext
from agent_bus_mcp._bus.keys import mint_token, write_auth_keys_file
from agent_bus_mcp._bus.registry import ALL_SEAT_TOOLS, FACADE_SCOPE_TOOLS, POLLER_ALLOWED_TOOLS
from agent_bus_mcp.auth_server import AuthenticatedBusInstance

CLAIM_TOOLS = frozenset({"claim_message", "renew_claim", "release_claim"})
HOLDER_FIELDS = ("claim_token", "claim_epoch")
MAX_LEASE = 4 * 3600
V1_0_0 = "989dec69876e1757cd8b0defc7a25d2b2e6d0aa4"


class Clock:
    """The time module with a clock that the test moves."""

    def __init__(self):
        self.now = time.time()

    def time(self):
        return self.now

    def __getattr__(self, name):
        return getattr(time, name)


class Bus:
    """An enforcing bus with one key for each kind of reader."""

    def __init__(self, folder, mode="enforce"):
        self.mode = mode
        self.until = None
        if mode == "shadow":
            self.until = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(time.time() + 600))
        self.folder = io.private(folder / "bus")
        seats = {
            "seat-a": {},
            "seat-b": {},
            "seat-far": dict(machine="fleet-secondary"),
            "seat-admin": dict(roles=("admin",)),
            "seat-review": dict(
                roles=("reviewer",), allowed_threads=("review",), machine="fleet-secondary"
            ),
            "seat-chan": dict(allowed_channels=("queue",), machine="fleet-secondary"),
            "seat-old": dict(allowed_tools=ALL_SEAT_TOOLS - CLAIM_TOOLS),
        }
        self.tokens, records = {}, []
        for seat, options in seats.items():
            self.tokens[seat], record, _ = mint_token(
                seat=seat, scope="bus", **{"machine": "fleet-primary", "roles": (), **options}
            )
            records.append(record)
        self.keys = self.folder / "auth_keys.json"
        self.records = records
        write_auth_keys_file(self.keys, records)
        self.instance = self.open()

    def open(self):
        return AuthenticatedBusInstance(
            db_path=self.folder / "bus.db",
            auth_keys_path=self.keys,
            mode=self.mode,
            insecure_override_until=self.until,
            log_dir=self.folder / "logs",
        )

    def call(self, seat, tool, **arguments):
        principal, status = self.instance.key_store.verify_bearer(f"Bearer {self.tokens[seat]}")
        return in_context(self.instance, tool, principal, status, **arguments)

    def send(self, to="seat-a", sender="seat-b", **extra):
        sent = self.call(sender, "send_message", to_agent=to, subject="task", body="do it", **extra)
        assert sent["ok"], sent
        return sent["message_id"]

    def sql(self, statement, *parameters):
        with closing(sqlite3.connect(self.folder / "bus.db")) as conn, conn:
            conn.row_factory = sqlite3.Row
            return [dict(row) for row in conn.execute(statement, parameters)]

    def outcomes(self, tool):
        rows = self.sql("SELECT auth_result FROM auth_audit WHERE tool=? ORDER BY id", tool)
        return [row["auth_result"] for row in rows]


def in_context(instance, tool, principal=None, status="missing_token", **arguments):
    ctx = AuthContext("corr", instance.mode, status, principal, None, "127.0.0.1", "POST", "/mcp")
    token = _AUTH_CTX.set(ctx)
    try:
        return instance.tools[tool](**arguments)
    finally:
        _AUTH_CTX.reset(token)


def held(reply):
    return {field: reply[field] for field in HOLDER_FIELDS}


@pytest.fixture
def bus(tmp_path):
    made = Bus(tmp_path)
    yield made
    made.instance.close()


@pytest.fixture
def clock(monkeypatch):
    made = Clock()
    monkeypatch.setattr(auth_server, "time", made)
    return made


# One winner


def test_the_winner_gets_a_token_and_everyone_else_a_clear_answer(bus, clock):
    mid = bus.send("fleet-primary")
    won = bus.call("seat-a", "claim_message", message_id=mid, lease_seconds=60, reason="on it")
    assert won["ok"] is won["claimed"] is True
    assert re.fullmatch(r"abclaim_[A-Za-z0-9_-]{43}", won["claim_token"])
    assert won["claimed_until"] == clock.now + 60
    refusal = {
        "ok": False,
        "error": "already_claimed",
        "claimed": False,
        "message_id": mid,
        "already_claimed_by": "seat-a",
        "claimed_until": won["claimed_until"],
        "reason": "on it",
    }
    # Another seat, a second session of the same seat, and the holder itself.
    for seat in ("seat-b", "seat-a", "seat-a"):
        assert bus.call(seat, "claim_message", message_id=mid) == refusal
    assert bus.outcomes("claim_message") == ["ok", *["already_claimed"] * 3]


@pytest.mark.parametrize("keys", [("same", "same"), ("one", "two")])
def test_idempotency_keys_do_not_decide_who_owns_a_task(bus, keys):
    for _ in range(20):
        mid = bus.send("fleet-primary")
        start = threading.Barrier(2)

        def work(seat, key, mid=mid, start=start):
            start.wait()
            announced = bus.call(
                seat,
                "send_message",
                to_agent="seat-admin",
                subject=f"I take {mid}",
                body="",
                idempotency_key=f"{key}-{mid}",
            )
            return announced["ok"], bus.call(seat, "claim_message", message_id=mid)

        with ThreadPoolExecutor(2) as pool:
            replies = list(pool.map(work, ("seat-a", "seat-b"), keys))
        assert all(announced for announced, _ in replies)
        assert sorted(claim["ok"] for _, claim in replies) == [False, True]


def test_threads_race_for_one_message(bus):
    seats = ["seat-a", "seat-b", "seat-admin", "seat-a"]
    for _ in range(50):
        mid = bus.send("fleet-primary")
        start = threading.Barrier(len(seats))

        def work(seat, mid=mid, start=start):
            start.wait()
            return seat, bus.call(seat, "claim_message", message_id=mid)

        with ThreadPoolExecutor(len(seats)) as pool:
            replies = list(pool.map(work, seats))
        winners = [seat for seat, reply in replies if reply["ok"]]
        losers = [reply for _, reply in replies if not reply["ok"]]
        assert len(winners) == 1
        assert {reply["error"] for reply in losers} == {"already_claimed"}
        assert {reply["already_claimed_by"] for reply in losers} == set(winners)


def race_process(path, start, ids, answers):
    instance = AuthenticatedBusInstance(db_path=path, mode="off", allow_missing_keys=True)
    try:
        won = []
        for mid in ids:
            start.wait(60)
            reply = in_context(instance, "claim_message", message_id=mid, agent="seat-a")
            if reply["ok"]:
                won.append(mid)
            else:
                assert reply["error"] == "already_claimed", reply
        answers.put(won)
    finally:
        instance.close()


def test_processes_of_one_seat_race_for_one_message(tmp_path):
    path = io.private(tmp_path / "bus") / "bus.db"
    instance = AuthenticatedBusInstance(db_path=path, mode="off", allow_missing_keys=True)
    try:
        ids = [
            in_context(
                instance,
                "send_message",
                to_agent="seat-a",
                from_agent="seat-b",
                subject="t",
                body="",
            )["message_id"]
            for _ in range(60)
        ]
    finally:
        instance.close()
    spawn = multiprocessing.get_context("spawn")
    start, answers = spawn.Barrier(3), spawn.Queue()
    workers = [
        spawn.Process(target=race_process, args=(path, start, ids, answers), daemon=True)
        for _ in range(3)
    ]
    for worker in workers:
        worker.start()
    won = [mid for _ in workers for mid in answers.get(timeout=120)]
    for worker in workers:
        worker.join(30)
        assert worker.exitcode == 0
    assert sorted(won) == ids


def test_two_sessions_race_to_take_over_an_expired_claim(bus, clock):
    for _ in range(20):
        mid = bus.send("fleet-primary")
        first = bus.call("seat-a", "claim_message", message_id=mid, lease_seconds=30)
        clock.now += 30
        start = threading.Barrier(2)

        def work(seat, mid=mid, start=start):
            start.wait()
            return bus.call(seat, "claim_message", message_id=mid)

        with ThreadPoolExecutor(2) as pool:
            replies = list(pool.map(work, ("seat-a", "seat-b")))
        assert sorted(reply["ok"] for reply in replies) == [False, True]
        winner = next(reply for reply in replies if reply["ok"])
        assert winner["claim_epoch"] > first["claim_epoch"]


def test_the_clock_is_read_after_the_lock(bus, clock):
    """A caller that waited for the write lock must not decide with the time before it."""
    mid = bus.send("fleet-primary")
    with closing(sqlite3.connect(bus.folder / "bus.db", isolation_level=None)) as other:
        other.execute("BEGIN IMMEDIATE")
        with ThreadPoolExecutor(1) as pool:
            waiting = pool.submit(
                bus.call, "seat-a", "claim_message", message_id=mid, lease_seconds=60
            )
            time.sleep(0.5)
            assert not waiting.done()
            clock.now += 1000
            other.execute("COMMIT")
            assert waiting.result(30)["claimed_until"] == clock.now + 60


# Expiry, takeover, renewal and release


def test_an_expired_claim_is_taken_over_and_the_former_holder_is_refused(bus, clock):
    mid = bus.send("fleet-primary")
    first = bus.call("seat-a", "claim_message", message_id=mid, lease_seconds=30)
    clock.now += 29.5
    assert bus.call("seat-b", "claim_message", message_id=mid)["error"] == "already_claimed"
    clock.now += 0.5
    second = bus.call("seat-b", "claim_message", message_id=mid)
    assert second["ok"] and second["claim_epoch"] > first["claim_epoch"]
    assert second["claim_token"] != first["claim_token"]
    for tool in ("renew_claim", "release_claim", "complete_message"):
        late = bus.call("seat-a", tool, message_id=mid, **held(first))
        assert late["ok"] is False and late["error"] == "claim_not_held", tool
        assert bus.outcomes(tool) == ["claim_not_held"]
    assert bus.sql("SELECT done FROM messages WHERE id=?", mid) == [{"done": 0}]
    assert bus.call("seat-b", "complete_message", message_id=mid, **held(second))["completed"]
    assert bus.outcomes("claim_message") == ["ok", "already_claimed", "ok_takeover"]
    history = bus.sql(
        "SELECT id, holder_seat, released_at, release_reason FROM file_leases ORDER BY id"
    )
    assert history == [
        dict(
            id=first["claim_epoch"],
            holder_seat="seat-a",
            released_at=first["claimed_until"],
            release_reason="expired",
        ),
        dict(
            id=second["claim_epoch"],
            holder_seat="seat-b",
            released_at=clock.now,
            release_reason="completed",
        ),
    ]


def test_renew_keeps_the_epoch_and_needs_the_holder(bus, clock):
    mid = bus.send("fleet-primary")
    claim = bus.call("seat-a", "claim_message", message_id=mid, lease_seconds=30)
    clock.now += 20
    renewed = bus.call("seat-a", "renew_claim", message_id=mid, lease_seconds=100, **held(claim))
    assert renewed == {
        "ok": True,
        "message_id": mid,
        "claim_epoch": claim["claim_epoch"],
        "claimed_until": clock.now + 100,
    }
    wrong = [
        ("seat-b", held(claim)),
        ("seat-a", {**held(claim), "claim_epoch": claim["claim_epoch"] + 1}),
        ("seat-a", {**held(claim), "claim_token": "abclaim_" + "x" * 43}),
        ("seat-a", {**held(claim), "claim_token": ""}),
        ("seat-a", {**held(claim), "claim_token": "\ud800"}),
    ]
    for seat, given in wrong:
        for tool in ("renew_claim", "release_claim", "complete_message"):
            assert bus.call(seat, tool, message_id=mid, **given)["error"] == "claim_not_held"
    clock.now += 100
    # Nobody took it over, but the right has ended.
    for tool in ("renew_claim", "release_claim", "complete_message"):
        assert bus.call("seat-a", tool, message_id=mid, **held(claim))["error"] == "claim_not_held"


def test_release_lets_the_next_session_claim(bus):
    mid = bus.send("fleet-primary")
    first = bus.call("seat-a", "claim_message", message_id=mid)
    assert bus.call("seat-a", "release_claim", message_id=mid, **held(first)) == {
        "ok": True,
        "message_id": mid,
        "released": True,
    }
    assert bus.call("seat-a", "release_claim", message_id=mid, **held(first))["ok"] is False
    second = bus.call("seat-b", "claim_message", message_id=mid)
    assert second["claim_epoch"] > first["claim_epoch"]
    assert bus.outcomes("claim_message") == ["ok", "ok"]


def test_the_epoch_grows_even_after_old_rows_are_deleted(bus):
    """The epoch is a row number. #113 will delete old rows; a number must not come back."""
    mid = bus.send("fleet-primary")
    seen = []
    for _ in range(3):
        claim = bus.call("seat-a", "claim_message", message_id=mid)
        seen.append(claim["claim_epoch"])
        assert bus.call("seat-a", "release_claim", message_id=mid, **held(claim))["ok"]
        bus.sql("DELETE FROM file_leases WHERE released_at IS NOT NULL")
        assert bus.sql("SELECT id FROM file_leases") == []
    # A reservation takes a number in between, so epochs are not consecutive.
    assert bus.call("seat-a", "acquire_lease", agent="seat-a", path="src/a.py")["ok"]
    seen.append(bus.call("seat-a", "claim_message", message_id=mid)["claim_epoch"])
    assert seen == sorted(set(seen)) and seen[-1] > seen[-2] + 1


def test_a_claim_survives_a_restart_and_a_new_key(bus):
    mid = bus.send()
    claim = bus.call("seat-a", "claim_message", message_id=mid)
    bus.instance.close()
    bus.tokens["seat-a"], record, _ = mint_token(
        seat="seat-a", scope="bus", machine="fleet-primary", roles=()
    )
    write_auth_keys_file(bus.keys, [record, *bus.records[1:]])
    bus.instance = bus.open()
    assert bus.call("seat-a", "claim_message", message_id=mid)["error"] == "already_claimed"
    assert bus.call("seat-a", "renew_claim", message_id=mid, **held(claim))["ok"]
    assert bus.call("seat-a", "complete_message", message_id=mid, **held(claim))["completed"]


# Completion


def test_an_unclaimed_message_completes_as_before(bus):
    mid = bus.send()
    assert bus.call("seat-a", "complete_message", message_id=mid, result="r") == {
        "ok": True,
        "message_id": mid,
        "completed": True,
    }
    assert bus.call("seat-a", "complete_message", message_id=mid)["already_done"] is True
    shared = bus.send("fleet-primary")
    assert bus.call("seat-a", "complete_message", message_id=shared) == {
        "ok": False,
        "error": "forbidden_mutation",
    }


def test_a_live_claim_must_be_shown_to_complete(bus, clock):
    mid = bus.send()
    claim = bus.call("seat-a", "claim_message", message_id=mid)
    refused = bus.call("seat-a", "complete_message", message_id=mid)
    assert refused == {
        "ok": False,
        "error": "claim_required",
        "message_id": mid,
        "already_claimed_by": "seat-a",
        "claimed_until": claim["claimed_until"],
    }
    assert bus.call("seat-a", "ack_message", message_id=mid)["newly_acked"] == 1
    done = bus.call("seat-a", "complete_message", message_id=mid, result="r", **held(claim))
    assert done == {"ok": True, "message_id": mid, "completed": True}
    # The reply can get lost: the same call again is answered, not refused.
    again = bus.call("seat-a", "complete_message", message_id=mid, result="x", **held(claim))
    assert again["already_done"] is True
    assert bus.call("seat-a", "claim_message", message_id=mid)["error"] == "already_done"
    assert bus.call("seat-a", "renew_claim", message_id=mid, **held(claim))["ok"] is False
    assert bus.sql("SELECT result FROM messages WHERE id=?", mid) == [{"result": "r"}]


@pytest.mark.parametrize("to", ["seat-a", "fleet-primary"])
def test_a_former_holder_is_not_told_that_it_completed_the_task(bus, clock, to):
    mid = bus.send(to)
    first = bus.call("seat-a", "claim_message", message_id=mid, lease_seconds=30)
    clock.now += 30
    second = bus.call("seat-a", "claim_message", message_id=mid)
    released = bus.call("seat-a", "release_claim", message_id=mid, **held(second))
    assert released["ok"]
    third = bus.call("seat-a", "claim_message", message_id=mid)
    assert bus.call("seat-a", "complete_message", message_id=mid, **held(third))["completed"]
    for former in (first, second, {**held(third), "claim_token": "abclaim_" + "x" * 43}):
        late = bus.call("seat-a", "complete_message", message_id=mid, **held(former))
        assert late == {"ok": False, "error": "claim_not_held"}
    # Only the session that completed it gets the answer for a repeated call.
    assert bus.call("seat-a", "complete_message", message_id=mid, **held(third))["already_done"]
    assert bus.outcomes("complete_message") == ["ok", *["claim_not_held"] * 3, "ok"]


def test_a_slow_former_holder_can_complete_a_directed_message(bus, clock):
    mid = bus.send()
    claim = bus.call("seat-a", "claim_message", message_id=mid, lease_seconds=30)
    clock.now += 31
    assert (
        bus.call("seat-a", "complete_message", message_id=mid, **held(claim))["error"]
        == "claim_not_held"
    )
    assert bus.call("seat-a", "complete_message", message_id=mid, result="late")["completed"]


def test_a_slow_former_holder_cannot_complete_over_a_new_claim_or_a_broadcast(bus, clock):
    directed, shared = bus.send(), bus.send("fleet-primary")
    for mid in (directed, shared):
        assert bus.call("seat-a", "claim_message", message_id=mid, lease_seconds=30)["ok"]
    clock.now += 31
    assert bus.call("seat-a", "claim_message", message_id=directed)["ok"]
    assert bus.call("seat-a", "complete_message", message_id=directed)["error"] == "claim_required"
    assert (
        bus.call("seat-a", "complete_message", message_id=shared)["error"] == "forbidden_mutation"
    )


def test_a_claimed_broadcast_completes_and_stays_unread_for_others(bus):
    mid = bus.send("fleet-primary")
    claim = bus.call("seat-a", "claim_message", message_id=mid)
    assert bus.call("seat-b", "complete_message", message_id=mid)["error"] == "forbidden_mutation"
    assert bus.call("seat-a", "complete_message", message_id=mid, result="r", **held(claim))["ok"]
    [row] = bus.call("seat-b", "read_inbox", agent="fleet-primary")["messages"]
    assert (row["acked"], row["done"], row["done_by"], row["result"]) == (
        False,
        True,
        "seat-a",
        "r",
    )
    entries = bus.call("seat-b", "read_changelog")["entries"]
    assert [entry["id"] for entry in entries] == [mid]


def test_a_claimed_channel_task_notifies_its_sender(bus):
    mid = bus.send("channel:queue", sender="seat-chan", notify_on_complete=True)
    claim = bus.call("seat-chan", "claim_message", message_id=mid)
    done = bus.call("seat-chan", "complete_message", message_id=mid, **held(claim))
    assert done["completed"] and done["notified"]


# Evidence


def test_evidence_is_the_last_line_of_the_result(bus):
    evidence = {
        "commit": "0" * 40,
        "pull_request": "https://example.org/pull/1",
        "tests": "5 \u00e4 ok",
    }
    for result, prefix in (("done", "done\n"), ("", "")):
        mid = bus.send()
        assert bus.call(
            "seat-a", "complete_message", message_id=mid, result=result, evidence=evidence
        )["completed"]
        stored = bus.call("seat-a", "get_message", message_id=mid)["message"]["result"]
        assert stored.startswith(prefix + "evidence: ")
        assert json.loads(stored.splitlines()[-1].removeprefix("evidence: ")) == evidence


@pytest.mark.parametrize(
    "evidence, result, error",
    [
        ({"Commit": "x"}, "", "invalid_evidence"),
        ({"commit": ""}, "", "invalid_evidence"),
        ({"commit": "x" * 501}, "", "invalid_evidence"),
        ({"commit": 5}, "", "invalid_evidence"),
        ({"commit": "\ud800"}, "", "invalid_evidence"),
        ({f"k{i}": "x" for i in range(17)}, "", "invalid_evidence"),
        ({f"k{i}": "x" * 500 for i in range(9)}, "", "invalid_evidence"),
        (["x"], "", "invalid_evidence"),
        ({"commit": "x"}, "r" * 16_384, "result_too_long"),
        ({"tests": "ghp_" + "A" * 36}, "", "credential-shaped value refused (github_token)"),
    ],
    ids=range(10),
)
def test_refused_evidence_stores_nothing_and_keeps_the_claim(bus, evidence, result, error):
    mid = bus.send()
    claim = bus.call("seat-a", "claim_message", message_id=mid)
    reply = bus.call(
        "seat-a",
        "complete_message",
        message_id=mid,
        result=result,
        evidence=evidence,
        **held(claim),
    )
    assert reply["ok"] is False and reply["error"] == error
    assert bus.sql("SELECT done, result FROM messages WHERE id=?", mid) == [
        {"done": 0, "result": None}
    ]
    assert bus.call("seat-a", "renew_claim", message_id=mid, **held(claim))["ok"]
    assert bus.outcomes("complete_message") == [
        error if error.isidentifier() else "credential_shape"
    ]


def test_evidence_exactly_at_the_limits_is_stored(bus):
    full = {f"k{i:02d}": "x" * 230 for i in range(16)}
    line = "evidence: " + json.dumps(full, separators=(",", ":"))
    assert len(line) <= 4000
    mid = bus.send()
    result = "r" * (16_384 - len(line) - 1)
    assert bus.call("seat-a", "complete_message", message_id=mid, result=result, evidence=full)[
        "ok"
    ]
    assert bus.sql("SELECT length(result) AS n FROM messages WHERE id=?", mid) == [{"n": 16_384}]


# Who may claim


def test_a_message_that_cannot_be_read_looks_like_a_missing_one(bus):
    private = bus.send("seat-a", sender="seat-b", thread="private")
    channel = bus.send("channel:queue", sender="seat-chan")
    remote = bus.send("fleet-secondary", sender="seat-far")
    given = dict(claim_token="abclaim_" + "x" * 43, claim_epoch=1)
    assert bus.call("seat-a", "claim_message", message_id=private)["ok"]
    for seat, mid in (
        ("seat-far", private),
        ("seat-review", private),
        ("seat-admin", private),
        ("seat-a", channel),
        ("seat-a", remote),
    ):
        for tool, extra in (
            ("claim_message", {}),
            ("renew_claim", given),
            ("release_claim", given),
        ):
            missing = bus.call(seat, tool, message_id=999, **extra)
            assert bus.call(seat, tool, message_id=mid, **extra) == missing
            assert missing == bus.call(seat, "get_message", message_id=999)


def test_reading_is_not_enough_to_claim(bus):
    directed = bus.send("seat-a", sender="seat-b", thread="review")
    for seat in ("seat-b", "seat-review"):
        assert bus.call(seat, "get_message", message_id=directed)["ok"]
        reply = bus.call(seat, "claim_message", message_id=directed)
        assert reply["ok"] is False and reply["error"] == "not_claimable"
    assert bus.call(
        "seat-chan", "claim_message", message_id=bus.send("channel:queue", sender="seat-chan")
    )["ok"]


def test_scopes_and_old_keys(bus):
    assert CLAIM_TOOLS <= ALL_SEAT_TOOLS
    assert CLAIM_TOOLS.isdisjoint(FACADE_SCOPE_TOOLS | POLLER_ALLOWED_TOOLS)
    mid = bus.send("seat-old")
    assert bus.call("seat-old", "claim_message", message_id=mid)["error"] == "forbidden_tool"
    assert bus.call("seat-old", "complete_message", message_id=mid)["completed"]


def test_without_keys_the_name_decides_and_the_token_still_separates(tmp_path):
    instance = AuthenticatedBusInstance(
        db_path=io.private(tmp_path / "bus") / "bus.db", mode="off", allow_missing_keys=True
    )
    try:

        def call(tool, **arguments):
            return in_context(instance, tool, **arguments)

        shared, mine = (
            call("send_message", to_agent=to, from_agent="seat-b", subject="t", body="")[
                "message_id"
            ]
            for to in ("fleet-primary", "seat-a")
        )
        assert call("claim_message", message_id=shared, agent="seat-a") == call(
            "get_message", message_id=shared, agent="seat-a"
        )
        assert call("claim_message", message_id=mine)["error"] == "agent required"
        for mid, name in ((shared, "fleet-primary"), (mine, "seat-a")):
            claim = call("claim_message", message_id=mid, agent=name)
            assert claim["ok"]
            assert call("claim_message", message_id=mid, agent=name)["error"] == "already_claimed"
            assert call("complete_message", message_id=mid, agent=name)["ok"] is False
            assert call("complete_message", message_id=mid, agent=name, **held(claim))["completed"]
        with closing(sqlite3.connect(instance.db_path)) as conn:
            rows = conn.execute("SELECT to_agent, done, acked FROM messages ORDER BY id").fetchall()
        assert rows == [("fleet-primary", 1, 0), ("seat-a", 1, 1)]
    finally:
        instance.close()


# Arguments and limits


@pytest.mark.parametrize(
    "extra, error",
    [
        (dict(lease_seconds=29), "invalid_lease_seconds"),
        (dict(lease_seconds=MAX_LEASE + 1), "invalid_lease_seconds"),
        (dict(lease_seconds=True), "invalid_lease_seconds"),
        (dict(reason="r" * 257), "invalid_reason"),
        (dict(reason="ghp_" + "A" * 36), "credential-shaped value refused (github_token)"),
    ],
)
def test_invalid_arguments_are_refused_and_audited(bus, extra, error):
    mid = bus.send()
    reply = bus.call("seat-a", "claim_message", message_id=mid, **extra)
    assert reply["ok"] is False and reply["error"] == error
    assert len(bus.outcomes("claim_message")) == 1 and "ok" not in bus.outcomes("claim_message")
    assert bus.call("seat-a", "claim_message", message_id=mid, lease_seconds=MAX_LEASE)["ok"]


def test_claims_and_reservations_have_separate_quotas(bus, monkeypatch, clock):
    from agent_bus_mcp._bus.tools import claims, leases

    monkeypatch.setattr(claims, "CLAIM_MAX_LIVE_PER_SEAT", 2)
    monkeypatch.setattr(leases, "LEASE_MAX_ACTIVE_PER_SEAT", 2)
    ids = [bus.send() for _ in range(3)]

    def reserve(name):
        return bus.call("seat-a", "acquire_lease", agent="seat-a", path=name)

    for mid in ids[:2]:
        assert bus.call("seat-a", "claim_message", message_id=mid, lease_seconds=60)["ok"]
    assert reserve("a.py")["ok"] and reserve("b.py")["ok"]
    assert reserve("c.py")["error"] == "lease_quota_exceeded"
    full = bus.call("seat-a", "claim_message", message_id=ids[2])
    assert full["error"] == "claim_quota_exceeded" and full["max_live_per_seat"] == 2
    clock.now += 60
    assert bus.call("seat-a", "claim_message", message_id=ids[2])["ok"]


def test_reservation_tools_do_not_see_claims(bus, clock):
    mid = bus.send("seat-admin")
    claim = bus.call("seat-admin", "claim_message", message_id=mid, lease_seconds=60)
    row, seat = claim["claim_epoch"], dict(agent="seat-admin")
    unknown = {"ok": False, "error": "lease_not_found_or_expired"}
    # The administrator holds the claim, so only the filter can refuse this.
    assert bus.call("seat-admin", "renew_lease", lease_id=row, **seat) == unknown
    assert bus.call("seat-admin", "release_lease", lease_id=row, **seat) == unknown
    assert bus.call("seat-admin", "release_lease", path=f"message/{mid}", **seat) == unknown
    # A reservation with the same path is a different thing.
    assert bus.call("seat-admin", "acquire_lease", path=f"message/{mid}", **seat)["ok"]
    for workspace in (":task-claims", " :TASK-CLAIMS "):
        assert (
            bus.call("seat-admin", "acquire_lease", path="x", workspace=workspace, **seat)["error"]
            == "invalid_path"
        )
        assert bus.call("seat-admin", "list_leases", workspace=workspace)["ok"] is False
    for options in ({}, dict(include_expired=True), dict(holder_seat="seat-admin")):
        listed = bus.call("seat-admin", "list_leases", **options)
        assert [entry["workspace"] for entry in listed["leases"]] == ["default"]
    # Their sweep must leave an expired claim open, or the takeover would not be recorded.
    clock.now += 60
    assert bus.call("seat-admin", "acquire_lease", path="y", **seat)["ok"]
    assert bus.sql("SELECT released_at FROM file_leases WHERE id=?", row) == [{"released_at": None}]


def test_a_claim_binds_in_shadow_mode_too(tmp_path):
    bus = Bus(tmp_path, mode="shadow")
    try:
        directed, shared, free = bus.send(), bus.send("fleet-primary"), bus.send()
        claims = {mid: bus.call("seat-a", "claim_message", message_id=mid) for mid in (directed, shared)}
        # Without a claim, shadow mode lets another seat complete a message and only records it.
        assert bus.call("seat-b", "complete_message", message_id=free)["completed"]
        assert bus.call("seat-b", "complete_message", message_id=directed)["error"] == "claim_required"
        for mid, claim in claims.items():
            assert bus.call("seat-a", "complete_message", message_id=mid, **held(claim))["completed"]
        assert bus.outcomes("complete_message") == [
            "shadow_would_reject:forbidden_mutation", "claim_required", "ok", "ok",
        ]
        assert bus.sql("SELECT acked FROM messages ORDER BY id") == [{"acked": n} for n in (1, 0, 1)]
    finally:
        bus.instance.close()


# Managed stores: backup and restore, and the published version 1.0.0


def test_a_restore_ends_live_claims(spec):
    initialized(spec)
    with serve(spec) as bus:
        call(bus, caller="seat-b", to_agent="seat-a")
        claim = call(bus, "claim_message", message_id=1)
    first = export(spec, "first")
    with serve(spec) as bus:
        assert call(bus, "renew_claim", message_id=1, **held(claim))["ok"]
    last = export(spec, "last")
    inventory = {path.parent.name: io.digest(path) for path in (first, last)}
    assert _restore.restore(spec.root, first, last, inventory, apply=True)["changed"]
    with serve(spec) as bus:
        for tool in ("renew_claim", "release_claim", "complete_message"):
            assert call(bus, tool, message_id=1, **held(claim))["error"] == "claim_not_held"
        again = call(bus, "claim_message", message_id=1)
        assert again["ok"] and again["claim_epoch"] > claim["claim_epoch"]


OLD_SESSION = """
import json, sys
from pathlib import Path
sys.path.insert(0, sys.argv[3])
from _v030_fixtures import call, serve
from agent_bus_mcp import _bootstrap as boot
spec = boot.Spec(Path(sys.argv[1]), "127.0.0.1:8080", Path(sys.argv[2]), dark_reader_notify="seat-c")
boot.ensure_initialized(spec, True)
with serve(spec) as bus:
    assert "claim_message" not in bus.tools
    for name, arguments in json.loads(sys.argv[4]):
        print(json.dumps(call(bus, name, **arguments)))
"""


def in_1_0_0(old, spec, *calls):
    done = old.run(
        OLD_SESSION, spec.root, spec.audit_checkpoint_dir, Path(__file__).parent, json.dumps(calls)
    )
    return [json.loads(line) for line in done.stdout.splitlines()]


def test_version_1_0_0_opens_a_store_with_claims(spec, tmp_path):
    # A store keeps the version that made it, and 1.0.0 refuses a store made by a later one.
    old = Historical(tmp_path, V1_0_0)
    in_1_0_0(old, spec)
    with serve(spec) as bus:
        for _ in range(2):
            call(bus, caller="seat-b", to_agent="seat-a")
        claims = [call(bus, "claim_message", message_id=mid, reason="mine") for mid in (1, 2)]
    replies = in_1_0_0(
        old, spec,
        ("list_leases", {}), ("get_message", {}), ("complete_message", {}), ("send_message", {}),
    )
    assert all(reply["ok"] for reply in replies)
    # It shows claims as reservations and does not enforce them, but it never shows the hash.
    assert [(row["workspace"], row["path"]) for row in replies[0]["leases"]] == [
        (":task-claims", "message/1"), (":task-claims", "message/2"),
    ]
    for claim in claims:
        for secret in (claim["claim_token"], hashlib.sha256(claim["claim_token"].encode()).hexdigest()):
            assert secret not in json.dumps(replies)
    with serve(spec) as bus:
        assert call(bus, "claim_message", message_id=1)["error"] == "already_done"
        # 1.0.0 completed message 1 and left its claim open. It ends here instead of being renewed forever.
        for error in ("already_done", "claim_not_held"):
            assert call(bus, "renew_claim", message_id=1, **held(claims[0]))["error"] == error
        assert call(bus, "claim_message", message_id=2)["error"] == "already_claimed"
        assert call(bus, "complete_message", message_id=2, **held(claims[1]))["completed"]
        assert call(bus, "list_leases")["leases"] == []
    export(spec, "after")


def test_a_store_from_1_0_0_takes_claims_without_a_change(spec, tmp_path):
    old = Historical(tmp_path, V1_0_0)
    in_1_0_0(old, spec, ("send_message", dict(caller="seat-b", to_agent="seat-a")), ("acquire_lease", {}))

    def schema():
        with closing(sqlite3.connect(spec.root / "bus.db")) as conn:
            version = conn.execute("PRAGMA user_version").fetchall()
            return version + conn.execute("SELECT name, sql FROM sqlite_schema ORDER BY name").fetchall()

    before = schema()
    with serve(spec) as bus:
        claim = call(bus, "claim_message", message_id=1)
        assert claim["ok"]
        assert [row["path"] for row in call(bus, "list_leases")["leases"]] == ["src/new.py"]
        assert call(bus, "renew_lease")["ok"]
    assert schema() == before
    [listed] = in_1_0_0(old, spec, ("list_leases", {}))
    assert listed["count"] == 2


def test_version_1_0_0_refuses_a_key_file_with_the_new_tool_names(bus, tmp_path):
    """The way back: the script in the setup guide deletes the names, also from revoked keys."""
    old = Historical(tmp_path, V1_0_0)
    code = """
import sys
from pathlib import Path
from agent_bus_mcp._bus.keys import AuthKeyStore
store = AuthKeyStore(Path(sys.argv[1]), broadcast_inboxes=["fleet-primary", "fleet-secondary"])
print(store.verify_bearer("Bearer " + sys.argv[2])[1])
"""

    def sign_in(seat):
        return old.run(code, bus.keys, bus.tokens[seat], check=False)

    revoked = [{**record, "revoked_at": 1.0} for record in bus.records]
    for records in (bus.records, revoked):
        write_auth_keys_file(bus.keys, records)
        refused = sign_in("seat-old")
        assert refused.returncode and "tools outside bus scope" in refused.stderr
    write_auth_keys_file(bus.keys, bus.records)
    guide = (Path(__file__).parents[1] / "docs/managed-setup.md").read_text(encoding="utf-8")
    [script] = re.findall(r"^   ```python\n(.*?)^   ```", guide, re.M | re.S)
    subprocess.run([sys.executable, "-c", textwrap.dedent(script), bus.keys], check=True, timeout=40)
    for seat in ("seat-a", "seat-old"):
        assert sign_in(seat).stdout.strip() == "ok"


# The token stays with its holder


def test_the_token_never_appears_anywhere_else(bus, caplog):
    caplog.set_level("DEBUG")
    mid = bus.send("fleet-primary")
    claim = bus.call("seat-a", "claim_message", message_id=mid, reason="mine")
    token = claim["claim_token"]
    others = [
        bus.call("seat-b", "claim_message", message_id=mid),
        bus.call("seat-a", "claim_message", message_id=mid),
        bus.call("seat-a", "renew_claim", message_id=mid, **held(claim)),
        bus.call("seat-b", "renew_claim", message_id=mid, **held(claim)),
        bus.call("seat-b", "complete_message", message_id=mid, **held(claim)),
        bus.call("seat-b", "get_message", message_id=mid),
        bus.call("seat-b", "list_leases", include_expired=True),
    ]
    refused = "credential-shaped value refused (agent_bus_claim_token)"
    for tool, arguments in (
        ("send_message", dict(to_agent="seat-b", subject="s", body=f"use {token}")),
        ("complete_message", dict(message_id=mid, result=token, **held(claim))),
        ("complete_message", dict(message_id=mid, evidence={"note": token}, **held(claim))),
        ("claim_message", dict(message_id=bus.send(), reason=token)),
    ):
        reply = bus.call("seat-a", tool, **arguments)
        assert reply["error"] == refused, tool
        others.append(reply)
    others.append(bus.call("seat-a", "complete_message", message_id=mid, **held(claim)))
    assert others[-1]["completed"]
    digest = hashlib.sha256(token.encode()).hexdigest()
    for secret in (token, digest):
        assert secret not in json.dumps(others)
    tables = [row["name"] for row in bus.sql("SELECT name FROM sqlite_schema WHERE type='table'")]
    places = {
        (table, column)
        for table in tables
        for row in bus.sql(f'SELECT * FROM "{table}"')
        for column, value in row.items()
        if isinstance(value, str) and (token in value or digest in value)
    }
    assert places == {("file_leases", "holder_key_id")}
    assert token not in caplog.text and digest not in caplog.text
    logs = list(bus.folder.rglob("*.jsonl"))
    assert logs
    for path in bus.folder.rglob("*"):
        if path.is_file() and not path.name.endswith("-shm"):
            assert token.encode() not in path.read_bytes(), path.name
        if path in logs:
            assert digest.encode() not in path.read_bytes(), path.name


def test_the_tools_accept_the_arguments_over_mcp(bus):
    import asyncio

    listed = {tool.name: tool for tool in asyncio.run(bus.instance.mcp.list_tools())}
    schema = SimpleNamespace(
        **{
            name: listed[name].inputSchema["properties"].keys()
            for name in (*CLAIM_TOOLS, "complete_message")
        }
    )
    assert schema.claim_message == {"message_id", "agent", "lease_seconds", "reason"}
    assert schema.renew_claim >= {"message_id", "claim_token", "claim_epoch", "lease_seconds"}
    assert schema.release_claim >= {"message_id", "claim_token", "claim_epoch"}
    assert schema.complete_message >= {"claim_token", "claim_epoch", "evidence"}
