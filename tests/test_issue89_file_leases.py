# SPDX-License-Identifier: Apache-2.0
"""Tests for ADR-0003 / #89 advisory file-reservation leases and schema v2 migration."""

from __future__ import annotations

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path

import pytest
from _v030_fixtures import initialized
from test_v030_restore import export

from agent_bus_mcp import _bootstrap, _restore, _schema
from agent_bus_mcp import _private_io as io
from agent_bus_mcp._bus import provider
from agent_bus_mcp._bus.framing import _mcp_json_bytes
from agent_bus_mcp._bus.identity import _AUTH_CTX, AuthContext
from agent_bus_mcp._bus.keys import mint_token, write_auth_keys_file
from agent_bus_mcp._bus.registry import ALL_SEAT_TOOLS, FACADE_SCOPE_TOOLS, POLLER_ALLOWED_TOOLS
from agent_bus_mcp._bus.tools.leases import (
    LEASE_MAX_ACTIVE_PER_SEAT,
    normalize_lease_path,
    normalize_workspace,
)
from agent_bus_mcp.auth_server import AuthenticatedBusInstance, AuthKeyStore

LEASE_TOOLS = frozenset({"acquire_lease", "renew_lease", "release_lease", "list_leases"})


def _make_bus(tmp_path: Path, mode: str = "off") -> tuple[AuthenticatedBusInstance, dict]:
    priv = io.private(tmp_path / "priv")
    db_path = priv / "bus.db"
    keys_path = priv / "auth_keys.json"
    records = {}
    if mode == "enforce":
        seat_a_key, seat_a_rec, _ = mint_token(seat="seat-a", scope="bus", roles=())
        seat_b_key, seat_b_rec, _ = mint_token(seat="seat-b", scope="bus", roles=())
        admin_key, admin_rec, _ = mint_token(seat="seat-admin", scope="bus", roles=("admin",))
        op_key, op_rec, _ = mint_token(seat="seat-op", scope="bus", roles=("operator",))
        facade_key, facade_rec, _ = mint_token(
            seat="ext-partner",
            scope="facade",
            allowed_channels=("partner",),
            allowed_recipients=("seat-a",),
        )
        poller_key, poller_rec, _ = mint_token(
            seat="svc-poller",
            scope="service",
            allowed_tools=POLLER_ALLOWED_TOOLS,
        )
        write_auth_keys_file(
            keys_path, [seat_a_rec, seat_b_rec, admin_rec, op_rec, facade_rec, poller_rec]
        )
        records = {
            "seat-a": (seat_a_key, seat_a_rec),
            "seat-b": (seat_b_key, seat_b_rec),
            "seat-admin": (admin_key, admin_rec),
            "seat-op": (op_key, op_rec),
            "ext-partner": (facade_key, facade_rec),
            "poller": (poller_key, poller_rec),
        }
    bus = AuthenticatedBusInstance(
        db_path=db_path,
        auth_keys_path=keys_path if mode == "enforce" else None,
        mode=mode,
        allow_missing_keys=(mode != "enforce"),
    )
    return bus, records


def _call_as(bus: AuthenticatedBusInstance, key: str | None, tool_name: str, **kwargs):
    if key and bus.key_store:
        principal, status = bus.key_store.verify_bearer(f"Bearer {key}")
    else:
        principal, status = None, "missing_token"
    ctx = AuthContext(
        correlation_id="corr-test",
        auth_mode=bus.mode,
        auth_status=status,
        principal=principal,
        client_instance_header=None,
        peer_ip="127.0.0.1",
        http_method="POST",
        http_path="/mcp",
    )
    token = _AUTH_CTX.set(ctx)
    try:
        return bus.tools[tool_name](**kwargs)
    finally:
        _AUTH_CTX.reset(token)


def test_registry_scope_invariants():
    assert LEASE_TOOLS <= ALL_SEAT_TOOLS
    assert LEASE_TOOLS.isdisjoint(FACADE_SCOPE_TOOLS)
    assert LEASE_TOOLS.isdisjoint(POLLER_ALLOWED_TOOLS)
    _, bad_rec, _ = mint_token(
        seat="ext-bad",
        scope="facade",
        allowed_tools=frozenset({"whoami", "acquire_lease"}),
        allowed_recipients=("seat-a",),
    )
    with pytest.raises(ValueError):
        AuthKeyStore.validate_records([bad_rec])


def test_path_and_workspace_normalization():
    c1, f1, p1 = normalize_lease_path("Src\\Sub//Foo.py")
    assert (c1, f1, p1) == ("Src/Sub/Foo.py", "src/sub/foo.py", False)

    c2, f2, p2 = normalize_lease_path("src/bus/")
    assert (c2, f2, p2) == ("src/bus", "src/bus", True)

    assert normalize_workspace("") == "default"
    assert normalize_workspace("My-Repo_1.0") == "my-repo_1.0"

    bad_paths = [
        "",
        "/",
        "\\",
        "/etc/passwd",
        "Z:\\abs\\path.py",
        "C:foo.py",
        "file:///tmp/a",
        "src/../secret.py",
        "src/./foo.py",
        ".",
        "..",
        "src/*.py",
        "src/foo?.py",
        "src/[a].py",
        "src/a\x00b.py",
        "src/a\u202eb.py",
        "a/" * 65 + "x.py",
        "x" * 513,
    ]
    for bad in bad_paths:
        with pytest.raises(ValueError, match="path"):
            normalize_lease_path(bad)

    for bad_ws in ("../bad", "BAD SPACE", "-leading"):
        with pytest.raises(ValueError, match="workspace"):
            normalize_workspace(bad_ws)


def test_exact_prefix_sibling_and_case_conflict(tmp_path: Path):
    bus, recs = _make_bus(tmp_path, mode="enforce")
    try:
        ka, kb = recs["seat-a"][0], recs["seat-b"][0]
        r1 = _call_as(bus, ka, "acquire_lease", agent="seat-a", path="src/bus/server.py", reason="edit")
        assert r1["ok"] and not r1["already_held"]
        assert r1["lease"]["path"] == "src/bus/server.py"
        assert r1["lease"]["is_prefix"] is False

        # Cross-OS case + slash collision rejected
        r_case = _call_as(bus, kb, "acquire_lease", agent="seat-b", path="SRC\\Bus\\Server.PY")
        assert not r_case["ok"] and r_case["error"] == "lease_conflict"
        assert r_case["conflicts"][0]["holder_seat"] == "seat-a"

        # Ancestor directory prefix rejected because child is leased
        r_parent = _call_as(bus, kb, "acquire_lease", agent="seat-b", path="src/bus/")
        assert not r_parent["ok"] and r_parent["error"] == "lease_conflict"

        # Sibling prefix src/bus_v2/ MUST NOT conflict with src/bus/
        r_sib = _call_as(bus, kb, "acquire_lease", agent="seat-b", path="src/bus_v2/")
        assert r_sib["ok"] and r_sib["lease"]["is_prefix"] is True

        # Child under src/bus_v2/ conflicts with seat-b's directory prefix lease
        r_child = _call_as(bus, ka, "acquire_lease", agent="seat-a", path="src/bus_v2/foo.py")
        assert not r_child["ok"] and r_child["error"] == "lease_conflict"
        assert r_child["conflicts"][0]["holder_seat"] == "seat-b"

        # Different workspace does NOT conflict
        r_ws = _call_as(
            bus, kb, "acquire_lease", agent="seat-b", path="src/bus/server.py", workspace="other-repo"
        )
        assert r_ws["ok"] and r_ws["lease"]["workspace"] == "other-repo"

        # Same holder exact re-acquire is idempotent & increments renew_count
        r_idem = _call_as(bus, ka, "acquire_lease", agent="seat-a", path="src/bus/server.py", ttl_seconds=600)
        assert r_idem["ok"] and r_idem["already_held"] is True
        assert r_idem["lease"]["lease_id"] == r1["lease"]["lease_id"]
        assert r_idem["lease"]["renew_count"] == 1
    finally:
        bus.close()


def test_ttl_expiry_and_renewal_and_release_auth(tmp_path: Path, monkeypatch):
    bus, recs = _make_bus(tmp_path, mode="enforce")
    fake_now = [1_700_000_000.0]

    class FakeTime:
        def time(self):
            return fake_now[0]

        def monotonic(self):
            return fake_now[0]

    monkeypatch.setattr(provider.auth_server(), "time", FakeTime())
    try:
        ka, kb = recs["seat-a"][0], recs["seat-b"][0]
        kadmin, kop = recs["seat-admin"][0], recs["seat-op"][0]

        r1 = _call_as(bus, ka, "acquire_lease", agent="seat-a", path="src/a.py", ttl_seconds=60)
        assert r1["ok"]
        lid = r1["lease"]["lease_id"]

        # Foreign renew refused + audited with alarm
        r_forbid_renew = _call_as(bus, kb, "renew_lease", agent="seat-b", lease_id=lid, ttl_seconds=60)
        assert not r_forbid_renew["ok"] and r_forbid_renew["error"] == "forbidden_lease_renew"

        # Foreign release refused + audited with alarm
        r_forbid_rel = _call_as(bus, kb, "release_lease", agent="seat-b", lease_id=lid)
        assert not r_forbid_rel["ok"] and r_forbid_rel["error"] == "forbidden_lease_release"

        with bus._conn() as c:
            audit_results = [
                r["auth_result"]
                for r in c.execute("SELECT auth_result FROM auth_audit ORDER BY id")
            ]
        assert "forbidden_lease_renew" in audit_results
        assert "forbidden_lease_release" in audit_results

        # Holder renew succeeds and extends TTL
        fake_now[0] += 30.0
        r_ren = _call_as(bus, ka, "renew_lease", agent="seat-a", lease_id=lid, ttl_seconds=120)
        assert r_ren["ok"] and r_ren["lease"]["expires_at"] == fake_now[0] + 120

        # Advance past expiry: renew refuses (no resurrection), seat-b acquires cleanly
        fake_now[0] += 121.0
        r_dead = _call_as(bus, ka, "renew_lease", agent="seat-a", lease_id=lid, ttl_seconds=60)
        assert not r_dead["ok"] and r_dead["error"] == "lease_not_found_or_expired"

        r_b = _call_as(bus, kb, "acquire_lease", agent="seat-b", path="src/a.py", ttl_seconds=60)
        assert r_b["ok"] and r_b["lease"]["holder_seat"] == "seat-b"

        # Admin can force-release seat-b's lease
        r_adm = _call_as(
            bus, kadmin, "release_lease", agent="seat-admin", lease_id=r_b["lease"]["lease_id"], reason="stuck"
        )
        assert r_adm["ok"] and r_adm["forced"] is True
        assert r_adm["lease"]["release_reason"] == "admin_force_release:stuck"

        # Operator can force-release by path too
        r_b2 = _call_as(bus, kb, "acquire_lease", agent="seat-b", path="src/op.py", ttl_seconds=60)
        assert r_b2["ok"]
        r_op = _call_as(bus, kop, "release_lease", agent="seat-op", path="src/op.py", reason="handoff")
        assert r_op["ok"] and r_op["forced"] is True
        assert r_op["lease"]["release_reason"] == "admin_force_release:handoff"
    finally:
        bus.close()


def test_facade_and_poller_refused_and_credential_and_quota(tmp_path: Path):
    bus, recs = _make_bus(tmp_path, mode="enforce")
    try:
        kfac, kpoll, ka = recs["ext-partner"][0], recs["poller"][0], recs["seat-a"][0]
        for tool_name, kwargs in (
            ("acquire_lease", {"agent": "ext-partner", "path": "src/x.py"}),
            ("renew_lease", {"agent": "ext-partner", "lease_id": 1}),
            ("release_lease", {"agent": "ext-partner", "lease_id": 1}),
            ("list_leases", {"agent": "ext-partner"}),
        ):
            res = _call_as(bus, kfac, tool_name, **kwargs)
            assert not res["ok"]

        for tool_name, kwargs in (
            ("acquire_lease", {"agent": "seat-a", "path": "src/x.py"}),
            ("list_leases", {"agent": "seat-a"}),
        ):
            res = _call_as(bus, kpoll, tool_name, **kwargs)
            assert not res["ok"]

        # Credential-shaped reason refused
        r_cred = _call_as(
            bus, ka, "acquire_lease", agent="seat-a", path="src/x.py", reason="ghp_" + "A" * 36
        )
        assert not r_cred["ok"] and "credential-shaped" in r_cred["error"]

        # Per-seat active quota enforced at 100
        for idx in range(LEASE_MAX_ACTIVE_PER_SEAT):
            r = _call_as(bus, ka, "acquire_lease", agent="seat-a", path=f"src/f{idx}.py")
            assert r["ok"], idx
        r_over = _call_as(bus, ka, "acquire_lease", agent="seat-a", path="src/overflow.py")
        assert not r_over["ok"] and r_over["error"] == "lease_quota_exceeded"

        # list_leases filters & respects limit/byte budget
        listed = _call_as(bus, ka, "list_leases", holder_seat="seat-a", path_prefix="src", limit=10)
        assert listed["ok"] and listed["count"] <= 10 and listed["truncated"] is True
    finally:
        bus.close()


def test_list_leases_stays_inside_the_byte_budget(tmp_path: Path):
    bus, _ = _make_bus(tmp_path, mode="off")
    try:
        for idx in range(6):
            made = _call_as(
                bus, None, "acquire_lease", agent="seat-a", path=f"src/f{idx}.py", reason="r" * 200
            )
            assert made["ok"], made
        sizes = {}
        for budget in (1_000, 1_500, 2_500, 24_000):
            bus.read_byte_budget = budget
            page = _call_as(bus, None, "list_leases")
            assert page["ok"] and len(_mcp_json_bytes(page)) <= budget, budget
            assert page["truncated"] is (page["count"] < 6)
            sizes[budget] = page["count"]
        assert 1 <= sizes[1_000] < sizes[2_500] < sizes[24_000] == 6

        long_path = "/".join(["d" * 60] * 8)
        assert _call_as(
            bus, None, "acquire_lease", agent="seat-b", path=long_path, reason="r" * 256
        )["ok"]
        bus.read_byte_budget = 1_000
        reply = _call_as(bus, None, "list_leases", holder_seat="seat-b")
        assert reply == {
            "ok": False,
            "error": "read_byte_budget_exceeded",
            "truncated": True,
            "count": 0,
            "leases": [],
        }
    finally:
        bus.close()


def test_concurrent_acquisition_race(tmp_path: Path):
    bus, _ = _make_bus(tmp_path, mode="off")
    try:
        def worker(i: int):
            return _call_as(bus, None, "acquire_lease", agent=f"seat-{i}", path="src/shared.py")

        with ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(worker, range(8)))
        winners = [r for r in results if r["ok"]]
        losers = [r for r in results if not r["ok"]]
        assert len(winners) == 1
        assert len(losers) == 7
        assert all(r["error"] == "lease_conflict" for r in losers)
    finally:
        bus.close()


def test_v1_to_v2_migration_and_restore_invalidates_open_leases(spec, tmp_path: Path):
    # 1. Start from a genuine schema v2 managed store, add messages + open lease, export backup
    db = initialized(spec)
    assert _schema.preflight(db) == 2

    bus = AuthenticatedBusInstance(db_path=db, mode="off", allow_missing_keys=True)
    try:
        sent = _call_as(bus, None, "send_message", to_agent="seat-b", subject="hi", body="keep me", from_agent="seat-a")
        assert sent["ok"]
        leased = _call_as(bus, None, "acquire_lease", agent="seat-a", path="src/live.py")
        assert leased["ok"]
    finally:
        bus.close()

    # Checkpoint WAL cleanly into main db file before export
    with closing(sqlite3.connect(db)) as c:
        c.execute("PRAGMA wal_checkpoint(TRUNCATE)")

    # Refresh clean_shutdown after offline writes so export succeeds cleanly
    from agent_bus_mcp import _audit_health as health

    with _schema.inspect(db) as conn:
        report = health.verify(conn, spec.root / "audit", spec.audit_checkpoint_dir, health_root=spec.root / "health")
    io.persist(spec.root / "health/clean_shutdown.json", report)

    first, last = export(spec, "v2-one"), export(spec, "v2-two")
    inventory = {p.parent.name: io.digest(p) for p in (first, last)}
    assert io.read(last)["user_version"] == 2
    assert _restore.restore(spec.root, first, last, inventory, apply=True)["changed"]

    # Message preserved; open lease invalidated on restore!
    with closing(sqlite3.connect(db)) as c:
        c.row_factory = sqlite3.Row
        msgs = c.execute("SELECT body FROM messages WHERE subject='hi'").fetchall()
        assert [m["body"] for m in msgs] == ["keep me"]
        lease_row = c.execute("SELECT released_at, release_reason FROM file_leases WHERE path_canonical='src/live.py'").fetchone()
        assert lease_row["released_at"] is not None
        assert lease_row["release_reason"] == "restore_invalidated"

    # 2. Synthetic legacy v1 store (no file_leases table, user_version=1, schema_version="1") upgrades cleanly to v2!
    v1_root = tmp_path / "v1_upgrade_root"
    v1_spec = _bootstrap.Spec(v1_root, "127.0.0.1:8081", tmp_path / "v1_cp", dark_reader_notify="seat-c")
    v1_db = initialized(v1_spec)
    with closing(sqlite3.connect(v1_db)) as c:
        c.execute("INSERT INTO messages (ts, from_agent, to_agent, subject, body) VALUES (1.0, 'seat-a', 'seat-b', 'pre', 'preserved')")
        c.execute("DROP TABLE file_leases")
        for name in ("ai", "ad", "au"):
            c.execute(f"DROP TRIGGER IF EXISTS messages_fts_{name}")
        c.execute("DROP TABLE IF EXISTS messages_fts")
        c.execute("DELETE FROM bus_meta WHERE key='fts5_enabled'")
        c.execute("UPDATE bus_meta SET value='1' WHERE key='schema_version'")
        c.execute("UPDATE bus_meta SET value='agent-bus-server 0.3.0' WHERE key='created_by'")
        c.execute("UPDATE bus_meta SET value='agent-bus-server 0.3.0' WHERE key='last_migrated_by'")
        c.execute("PRAGMA user_version=1")
        c.commit()
    assert _schema.preflight(v1_db) == 1
    old_epoch = io.read(v1_root / "profile.json")["bus_epoch"]

    res = _bootstrap.ensure_initialized(v1_spec, apply=True)
    assert res["ok"] and res["changed"] is True and res["actions"] == ["upgrade"]
    assert _schema.preflight(v1_db) == 2

    with _schema.inspect(v1_db) as conn:
        meta = dict(conn.execute("SELECT key,value FROM bus_meta"))
        assert meta["bus_epoch"] == old_epoch
        assert meta["schema_version"] == "2"
        assert meta["created_by"] == "agent-bus-server 0.3.0"
        assert meta["last_migrated_by"] == _schema.BUILD
        assert conn.execute("SELECT body FROM messages WHERE subject='pre'").fetchone()[0] == "preserved"
        assert conn.execute("SELECT count(*) FROM file_leases").fetchone()[0] == 0
