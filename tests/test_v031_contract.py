# SPDX-License-Identifier: Apache-2.0
"""Cumulative candidate contract and executable database continuity controls."""

import io as buffers
import os
import shutil
import sqlite3
import subprocess
import sys
import zipfile
from contextlib import closing
from pathlib import Path

from _v030_fixtures import call, initialized, serve
from test_v030_restore import export
from test_v031_coordinator import open_seat
from test_v031_restore import hashes

from agent_bus_mcp import __version__, _bootstrap, _restore, _schema
from agent_bus_mcp import _private_io as io

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import check_contract as contract

ROOT = Path(__file__).resolve().parents[1]

OLD = "3fb3a254ed5a14bbb72cd33c2120bb17e35cdfbd"
MANAGED_BASELINE = "a4bbb6178745525d17128495c64da2b6964ed6f1"
# The old versions call PureWindowsPath.is_reserved, which Python 3.15 no longer has.
OLD_PRELUDE = """
import ntpath, pathlib
if not hasattr(pathlib.PureWindowsPath, "is_reserved"):
    pathlib.PureWindowsPath.is_reserved = lambda self: ntpath.isreserved(str(self))
"""


class Historical:
    def __init__(self, tmp, rev):
        self.source = tmp / rev[:8]
        self.source.mkdir()
        root = Path(os.environ.get("MATRIX_HISTORY_ROOT", ROOT))
        archive = subprocess.check_output(
            ["git", "archive", "--format=zip", rev, "src/agent_bus_mcp"], cwd=root,
        )
        with zipfile.ZipFile(buffers.BytesIO(archive)) as source:
            source.extractall(self.source)

    def run(self, code, *args, check=True):
        return subprocess.run(
            [sys.executable, "-c", OLD_PRELUDE + code, *map(str, args)], capture_output=True, text=True,
            cwd=self.source, env=dict(os.environ, PYTHONPATH=str(self.source / "src")),
            timeout=40, check=check,
        )


def metadata(db):
    with _schema.inspect(db) as conn:
        return dict(conn.execute("SELECT key,value FROM bus_meta"))


def test_cumulative_contract():
    delta = contract.read(ROOT / "tests/contracts/v031-delta.json")
    previous = contract.read(ROOT / "tests/contracts/v030-delta.json")
    assert delta["oracle_sha256"] == previous["oracle_sha256"]
    assert delta["supplement_sha256"] == previous["supplement_sha256"]
    rows = {row["json_pointer"]: row for row in delta["changes"]}
    assert len(rows) == len(delta["changes"])
    for row in previous["changes"]:
        assert rows[row["json_pointer"]]["before"] == row["before"]
    assert rows["/distribution/version"]["after"]["value"] == __version__ == "1.0.0"
    from agent_bus_mcp import __file__ as package_file

    for path in Path(package_file).parent.rglob("*.py"):
        rel = path.relative_to(Path(package_file).parent.parent).as_posix().replace("/", "~1")
        row = rows.get("/distribution/installed_py_sha256/" + rel)
        if row:
            assert row["after"]["value"] == io.sha(path.read_bytes()), rel


def legacy_store(old, spec):
    root = io.private(spec.root)
    old.run(
        "import sys; from pathlib import Path; from agent_bus_mcp.auth_server import AuthenticatedBusInstance; "
        "bus=AuthenticatedBusInstance(db_path=Path(sys.argv[1]),mode='enforce',allow_missing_keys=True); bus.close()",
        root / "bus.db",
    )
    return root / "bus.db"


def test_direct_legacy_upgrade_and_snapshot_rollback(spec, tmp_path):
    old = Historical(tmp_path, OLD)
    db = legacy_store(old, spec)
    snapshot = db.read_bytes()
    initialized(spec)
    assert metadata(db)["created_by"] == _schema.BUILD
    rollback = tmp_path / "rollback.db"
    rollback.write_bytes(snapshot)
    old.run(
        "import sqlite3,sys; c=sqlite3.connect(sys.argv[1]); "
        "assert c.execute('PRAGMA user_version').fetchone()[0] == 0; "
        "assert c.execute('PRAGMA integrity_check').fetchone()[0] == 'ok'",
        rollback,
    )


BASE_SETUP = """
import sys
from pathlib import Path
from agent_bus_mcp import _bootstrap as boot
root, cp = map(Path, sys.argv[1:3])
boot.ensure_initialized(boot.Spec(root, "127.0.0.1:8080", cp, dark_reader_notify="seat-c"), True)
"""
BASE_OFFLINE = """
import sys
from pathlib import Path
from agent_bus_mcp import _private_io as io, _restore as restore
root = Path(sys.argv[1])
profile = io.read(root / "profile.json")
assert restore.verify_store(root, profile)[1] == io.read(root / "health/clean_shutdown.json")
"""
BASE_RESTORE = """
import sys
from pathlib import Path
from agent_bus_mcp import _private_io as io, _restore as restore
root, first, last = map(Path, sys.argv[1:])
inventory = {p.parent.name: io.digest(p) for p in (first, last)}
assert restore.restore(root, first, last, inventory, apply=True)["changed"]
"""


def test_prefix_upgrade_and_downgrade_path_a(spec, tmp_path):
    db = legacy_store(Historical(tmp_path, OLD), spec)
    prior = Historical(tmp_path, MANAGED_BASELINE)
    prior.run(BASE_SETUP, spec.root, spec.audit_checkpoint_dir)
    old_meta = metadata(db)
    assert old_meta["created_by"] == old_meta["last_migrated_by"] == "agent-bus-server 0.3.0"
    _bootstrap.ensure_initialized(spec, True)
    upgraded_meta = metadata(db)
    assert upgraded_meta["bus_epoch"] == old_meta["bus_epoch"]
    assert upgraded_meta["created_by"] == "agent-bus-server 0.3.0"
    assert upgraded_meta["schema_version"] == str(_schema.SCHEMA_VERSION)
    assert upgraded_meta["last_migrated_by"] == _schema.BUILD

    open_seat(spec)
    out = spec.root / "backups/exports"
    existing = hashes(spec.root, exclude=out)
    first, last = export(spec, "one"), export(spec, "two")
    assert hashes(spec.root, exclude=out) == existing
    assert io.read(last)["build"] == _schema.BUILD
    inventory = {p.parent.name: io.digest(p) for p in (first, last)}
    assert _restore.restore(spec.root, first, last, inventory, apply=True)["changed"]
    assert metadata(db) == dict(upgraded_meta, bus_epoch=io.read(spec.root / "profile.json")["bus_epoch"])
    # Prior v0.3.0 build only knows schema v1 and must fail closed on schema v2;
    # rollback to v0.3.0 uses pre-upgrade backups (Path B).
    assert prior.run(BASE_OFFLINE, spec.root, check=False).returncode != 0


def test_downgrade_path_b_same_root(spec, tmp_path):
    prior = Historical(tmp_path, MANAGED_BASELINE)
    root = spec.root
    prior.run(BASE_SETUP, root, spec.audit_checkpoint_dir)
    old_epoch = metadata(root / "bus.db")["bus_epoch"]
    prior.run(
        "import sys; from pathlib import Path; from agent_bus_mcp import _restore; "
        "r=Path(sys.argv[1]); "
        "[_restore.backup(r,r/'backups/exports'/name,apply=True) for name in ('first','last')]",
        root,
    )
    exports = root / "backups" / "exports"
    archive = io.private(tmp_path / "archive")
    for path in root.iterdir():
        if path.name != "backups":
            shutil.move(path, archive / path.name)
    ledger = spec.audit_checkpoint_dir / "checkpoints.jsonl"
    shutil.move(ledger, archive / ledger.name)
    initialized(spec)
    assert metadata(root / "bus.db")["created_by"] == _schema.BUILD
    assert prior.run(BASE_OFFLINE, root, check=False).returncode != 0
    # The candidate preserves its own stamps through a restore.
    one, two = export(spec, "candidate-one"), export(spec, "candidate-two")
    inventory = {p.parent.name: io.digest(p) for p in (one, two)}
    assert _restore.restore(root, one, two, inventory, apply=True)["changed"]
    assert metadata(root / "bus.db")["created_by"] == _schema.BUILD
    aside = io.private(tmp_path / "candidate")
    for path in root.iterdir():
        if path.name != "backups":
            shutil.move(path, aside / path.name)
    shutil.move(ledger, aside / ledger.name)
    prior.run(BASE_RESTORE, root, exports / "first/manifest.json", exports / "last/manifest.json")
    recovered = metadata(root / "bus.db")
    assert recovered["bus_epoch"] != old_epoch
    assert recovered["last_migrated_by"] == "agent-bus-server 0.3.0"
    prior.run(BASE_OFFLINE, root)


def audit_size(db):
    """Measure the materialized table and indexes on SQLite builds without dbstat."""
    with closing(sqlite3.connect(db)) as original, closing(sqlite3.connect(":memory:")) as snapshot:
        page_size = original.execute("PRAGMA page_size").fetchone()[0]
        snapshot.execute(f"PRAGMA page_size={page_size}")
        for (ddl,) in original.execute(
            "SELECT sql FROM sqlite_schema WHERE tbl_name='auth_audit' AND sql IS NOT NULL ORDER BY type DESC"
        ):
            snapshot.execute(ddl)
        rows = original.execute("SELECT * FROM auth_audit ORDER BY rowid").fetchall()
        if rows:
            placeholders = ",".join("?" for _ in rows[0])
            snapshot.executemany(f"INSERT INTO auth_audit VALUES ({placeholders})", rows)
        return snapshot.execute("PRAGMA page_count").fetchone()[0] * page_size, len(rows)


def test_auth_audit_growth_per_thousand_polls(spec, record_property):
    db = initialized(spec)
    with serve(spec) as bus:
        before, count = audit_size(db)
        for _ in range(1000):
            result = call(bus, "read_inbox_ids", agent="seat-a", since_id=0, limit=200)
            assert result["ok"]
        after, final = audit_size(db)
    record_property("auth_audit_growth_bytes_per_1000", after - before)
    record_property("auth_audit_rows_per_1000", final - count)
    assert after >= before and 0 <= final - count <= 1000
