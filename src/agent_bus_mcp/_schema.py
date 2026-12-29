# SPDX-License-Identifier: Apache-2.0
"""Read-only SQLite preflight and schema v1/v2 (FTS5) migrations."""

import os
import re
import sqlite3
import struct
import time
from contextlib import closing, contextmanager

from . import __version__
from . import _private_io as io
from ._errors import Evidence, Exit, ManagedError, check

BUILD = f"agent-bus-server {__version__}"
ALLOWED_BUILDS_RE = re.compile(r"^agent-bus-server 0\.3\.([01])$")
MANAGED_VERSIONS = (1, 2)
MAX_SCHEMA_VERSION = 2
_META = "CREATE TABLE bus_meta(key TEXT PRIMARY KEY, value TEXT NOT NULL)"
_FTS5_TABLE = (
    "CREATE VIRTUAL TABLE IF NOT EXISTS messages_fts USING fts5("
    "subject, body, content='messages', content_rowid='id', tokenize='unicode61')"
)
_FTS5_TRIGGERS = (
    (
        "CREATE TRIGGER IF NOT EXISTS messages_fts_ai AFTER INSERT ON messages BEGIN "
        "INSERT INTO messages_fts(rowid, subject, body) "
        "VALUES (new.id, new.subject, new.body); END"
    ),
    (
        "CREATE TRIGGER IF NOT EXISTS messages_fts_ad AFTER DELETE ON messages BEGIN "
        "INSERT INTO messages_fts(messages_fts, rowid, subject, body) "
        "VALUES('delete', old.id, old.subject, old.body); END"
    ),
    (
        "CREATE TRIGGER IF NOT EXISTS messages_fts_au "
        "AFTER UPDATE OF subject, body ON messages BEGIN "
        "INSERT INTO messages_fts(messages_fts, rowid, subject, body) "
        "VALUES('delete', old.id, old.subject, old.body); "
        "INSERT INTO messages_fts(rowid, subject, body) "
        "VALUES (new.id, new.subject, new.body); END"
    ),
)
_FTS5_REBUILD = "INSERT INTO messages_fts(messages_fts) VALUES('rebuild')"
# Exact sqlite_schema rows produced by _FTS5_TABLE + _FTS5_TRIGGERS so v2
# FTS5-backed stores still pass schema validation on SQLite builds without FTS5.
_FTS5_EXPECTED_OBJECTS = (
    (
        "table",
        "messages_fts",
        "messages_fts",
        "CREATE VIRTUAL TABLE messages_fts USING fts5("
        "subject, body, content='messages', content_rowid='id', tokenize='unicode61')",
    ),
    (
        "table",
        "messages_fts_config",
        "messages_fts_config",
        "CREATE TABLE 'messages_fts_config'(k PRIMARY KEY, v) WITHOUT ROWID",
    ),
    (
        "table",
        "messages_fts_data",
        "messages_fts_data",
        "CREATE TABLE 'messages_fts_data'(id INTEGER PRIMARY KEY, block BLOB)",
    ),
    (
        "table",
        "messages_fts_docsize",
        "messages_fts_docsize",
        "CREATE TABLE 'messages_fts_docsize'(id INTEGER PRIMARY KEY, sz BLOB)",
    ),
    (
        "table",
        "messages_fts_idx",
        "messages_fts_idx",
        "CREATE TABLE 'messages_fts_idx'(segid, term, pgno, PRIMARY KEY(segid, term)) WITHOUT ROWID",
    ),
    (
        "trigger",
        "messages_fts_ad",
        "messages",
        "CREATE TRIGGER messages_fts_ad AFTER DELETE ON messages BEGIN "
        "INSERT INTO messages_fts(messages_fts, rowid, subject, body) "
        "VALUES('delete', old.id, old.subject, old.body); END",
    ),
    (
        "trigger",
        "messages_fts_ai",
        "messages",
        "CREATE TRIGGER messages_fts_ai AFTER INSERT ON messages BEGIN "
        "INSERT INTO messages_fts(rowid, subject, body) "
        "VALUES (new.id, new.subject, new.body); END",
    ),
    (
        "trigger",
        "messages_fts_au",
        "messages",
        "CREATE TRIGGER messages_fts_au AFTER UPDATE OF subject, body ON messages BEGIN "
        "INSERT INTO messages_fts(messages_fts, rowid, subject, body) "
        "VALUES('delete', old.id, old.subject, old.body); "
        "INSERT INTO messages_fts(rowid, subject, body) "
        "VALUES (new.id, new.subject, new.body); END",
    ),
)


def is_managed_version(version):
    return version in MANAGED_VERSIONS


def fts5_available():
    """Return True when this SQLite build supports the FTS5 virtual table module."""
    try:
        with closing(sqlite3.connect(":memory:")) as probe:
            probe.execute("CREATE VIRTUAL TABLE _fts5_probe USING fts5(x)")
            return True
    except sqlite3.OperationalError:
        return False


def has_fts5_schema(conn):
    """Return True when ``messages_fts`` exists in *conn*."""
    row = conn.execute(
        "SELECT 1 FROM sqlite_schema WHERE type='table' AND name='messages_fts'"
    ).fetchone()
    return row is not None


def apply_fts5_schema(conn, *, rebuild=True):
    """Create ``messages_fts`` external-content table and sync triggers on *conn*."""
    if not fts5_available():
        return False
    conn.execute(_FTS5_TABLE)
    for trigger_sql in _FTS5_TRIGGERS:
        conn.execute(trigger_sql)
    if rebuild:
        conn.execute(_FTS5_REBUILD)
    return True


def ensure_fts5_index(conn):
    """Ensure ``messages_fts`` exists on *conn*, upgrading managed v1/v2 stores cleanly.

    Returns True if FTS5 is ready on *conn*, or False if FTS5 is unavailable or
    *conn* is read-only. Uses a savepoint so failed DDL never poisons an outer
    transaction.
    """
    if has_fts5_schema(conn):
        return fts5_available()
    if not fts5_available():
        return False
    conn.execute("SAVEPOINT fts5_init")
    try:
        if not apply_fts5_schema(conn, rebuild=True):
            conn.execute("ROLLBACK TO fts5_init")
            conn.execute("RELEASE fts5_init")
            return False
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        if version in (1, 2):
            conn.execute("UPDATE bus_meta SET value='2' WHERE key='schema_version'")
            conn.execute("UPDATE bus_meta SET value=? WHERE key='last_migrated_by'", (BUILD,))
            conn.execute("INSERT OR REPLACE INTO bus_meta VALUES('fts5_enabled','1')")
            conn.execute("PRAGMA user_version=2")
        conn.execute("RELEASE fts5_init")
        return True
    except sqlite3.OperationalError:
        try:
            conn.execute("ROLLBACK TO fts5_init")
            conn.execute("RELEASE fts5_init")
        except sqlite3.OperationalError:
            pass
        return False


def _page(data):
    check(len(data) >= 100 and data[:16] == b"SQLite format 3\0", "invalid database")
    size = int.from_bytes(data[16:18], "big")
    size = 65536 if size == 1 else size
    check(512 <= size <= 65536 and not (size & (size - 1)), "page size")
    check(data[18] in (1, 2) and data[19] in (1, 2) and data[21:24] == b"@  ", "format")
    return size, int.from_bytes(data[60:64], "big")


def _sum(block, endian, total=(0, 0)):
    a, b = total
    for x, y in struct.iter_unpack(endian + "II", block):
        a = (a + x + b) & 0xFFFFFFFF
        b = (b + y + a) & 0xFFFFFFFF
    return a, b


def _wal(f, size, version, image=None):
    header = f.read(32)
    check(len(header) == 32, "short WAL")
    magic, fmt, page, _, salt1, salt2, a, b = struct.unpack(">8I", header)
    check(magic in (0x377F0682, 0x377F0683) and fmt == 3007000 and page == size, "WAL header")
    endian = ">" if magic & 1 else "<"
    total = _sum(header[:24], endian)
    check(total == (a, b), "header checksum")
    changes = {}
    pending = None
    while frame := f.read(24):
        data = f.read(size)
        if len(frame) != 24 or len(data) != size:
            break
        number, commit, s, t, a, b = struct.unpack(">6I", frame)
        if not number or (s, t) != (salt1, salt2):
            break
        total = _sum(data, endian, _sum(frame[:8], endian, total))
        if total != (a, b):
            break
        if number == 1:
            pending = data
        if image is not None:
            changes[number] = data
            if commit:
                check(commit <= len(image) // size + len(changes), "WAL extent")
                del image[commit * size :]
                image.extend(bytes(commit * size - len(image)))
                for index, block in changes.items():
                    if index <= commit:
                        image[(index - 1) * size : index * size] = block
                changes.clear()
        if commit and pending is not None:
            n, version = _page(pending)
            check(n == size)
            pending = None
    return version


def _stamp(path):
    if not os.path.lexists(path):
        return None
    info = io.identity(path)
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns


def _preflight(db_path):
    """Never open SQLite on a live WAL pair during inspection."""
    io.safe(db_path)
    wal, shm, journal = [db_path.with_name(db_path.name + x) for x in ("-wal", "-shm", "-journal")]

    def stamps():
        return tuple(_stamp(p) for p in (db_path, wal, shm, journal))

    before = stamps()
    db, w, _, j = before
    if db is None:
        check(not any(before), "orphan sidecar")
        return None
    try:
        return _version(db_path, db, wal, w, j)
    finally:
        check(before == stamps(), "unstable database")


def _version(db_path, db, wal, w, j):
    with io.stream(db_path) as f:
        size, version = _page(f.read(100))
        check(version <= MAX_SCHEMA_VERSION, Evidence.SCHEMA_TOO_NEW)
        check(db[2] % size == 0 and not j, "invalid size or journal")
        if w and w[2]:
            with io.stream(wal) as frames:
                version = _wal(frames, size, version)
            check(version <= MAX_SCHEMA_VERSION, Evidence.SCHEMA_TOO_NEW)
        else:
            with closing(
                sqlite3.connect(db_path.as_uri() + "?mode=ro&immutable=1", uri=True)
            ) as conn:
                check(conn.execute("PRAGMA user_version").fetchone()[0] == version)
    return version


def _stable(fn, db):
    for attempt in range(4):
        try:
            return fn(db)
        except ManagedError as exc:
            if exc.code not in {"unstable read", "unstable database", "unstable handle"}:
                raise
        except FileNotFoundError:
            if not db.exists():
                raise
        time.sleep(0.005 * (attempt + 1))
    raise ManagedError("bus_busy", Exit.OPERATION)


def preflight(db_path):
    return _stable(_preflight, db_path)


def _snapshot(db):
    wal = db.with_name(db.name + "-wal")
    before = _stamp(db), _stamp(wal)
    version = _preflight(db)
    check(version is not None)
    if before[1] and before[1][2]:
        image = bytearray(io.load(db))
        size, base = _page(image)
        with io.stream(wal) as frames:
            check(_wal(frames, size, base, image) == version, "unstable read")
        image[18:20] = b"\x01\x01"
    else:
        image = None
    check(before == (_stamp(db), _stamp(wal)), "unstable read")
    return image, version


@contextmanager
def inspect(db):
    image, version = _stable(_snapshot, db)
    uri = ":memory:" if image else db.as_uri() + "?mode=ro&immutable=1"
    with closing(sqlite3.connect(uri, uri=True)) as conn:
        if image:
            conn.deserialize(image)
        conn.execute("PRAGMA query_only=ON")
        check(conn.execute("PRAGMA user_version").fetchone()[0] == version, "bus_busy")
        yield conn


def build_patch(value):
    m = ALLOWED_BUILDS_RE.fullmatch(value) if isinstance(value, str) else None
    return int(m.group(1)) if m else None


assert build_patch(BUILD) is not None


def metadata(epoch, *, schema_version="1", fts5_enabled=None):
    meta = dict(
        bus_epoch=epoch,
        schema_version=str(schema_version),
        created_by=BUILD,
        last_migrated_by=BUILD,
    )
    if str(schema_version) == "2":
        meta["fts5_enabled"] = "1" if fts5_enabled else "0"
    return meta


def epoch_of(conn):
    version = conn.execute("PRAGMA user_version").fetchone()[0]
    check(is_managed_version(version))
    meta = dict(conn.execute("SELECT key,value FROM bus_meta"))
    epoch = meta.get("bus_epoch", "")
    created = build_patch(meta.get("created_by"))
    migrated = build_patch(meta.get("last_migrated_by"))
    expected_keys = {"bus_epoch", "schema_version", "created_by", "last_migrated_by"}
    if version == 2:
        expected_keys.add("fts5_enabled")
    check(
        set(meta) == expected_keys
        and meta.get("schema_version") == str(version)
        and (version != 2 or meta.get("fts5_enabled") in ("0", "1"))
        and re.fullmatch("[0-9a-f]{32}", epoch)
        and created is not None
        and migrated is not None
        and created <= migrated,
        "metadata",
    )
    return epoch


def integrity(conn):
    check([r[0] for r in conn.execute("PRAGMA integrity_check")] == ["ok"], "integrity")
    check(not conn.execute("PRAGMA foreign_key_check").fetchone(), "foreign keys")


def witnesses(conn):
    return {
        table: conn.execute(f"SELECT coalesce(max(id),0) FROM {table}").fetchone()[0]
        for table in ("auth_audit", "messages", "auth_alerts")
    }


def snapshot(db, destination):
    version = preflight(db)
    managed = is_managed_version(version)
    io.reserve(destination.parent)
    io.create(destination)
    with inspect(db) as src, closing(sqlite3.connect(destination)) as out:
        validate(src, managed)
        ids = witnesses(src)
        src.backup(out)
        out.execute("PRAGMA journal_mode=DELETE")
    with io.stream(destination, "r+b") as f:
        os.fsync(f.fileno())
    with inspect(destination) as copy:
        integrity(copy)
        validate(copy, managed)
        check(witnesses(copy) == ids)
    return dict(
        v=1,
        sha256=io.digest(destination),
        length=destination.stat().st_size,
        user_version=version,
        ids=ids,
        integrity="ok",
    )


def migrate(db, epoch, *, restore=False, enable_fts5=False):
    """Caller holds maintenance and has sealed the pre-image for an old store."""
    check(preflight(db) is not None)
    check(re.fullmatch("[0-9a-f]{32}", epoch))
    stage = db.with_name(".migration-" + epoch)
    # A retry only discards scratch data for this journal's uncommitted epoch.
    for path in (stage.with_name(stage.name + "-journal"), stage):
        if path.exists():
            io.remove(path)
    snapshot(db, stage)
    _migrate_stage(stage, epoch, restore, enable_fts5)
    with io.stream(stage, "r+b") as f:
        os.fsync(f.fileno())
    check(not any(db.with_name(db.name + s).exists() for s in ("-wal", "-shm")))
    io.move(stage, db, overwrite=True)


def _migrate_stage(db, epoch, restore, enable_fts5):
    with closing(sqlite3.connect(db)) as conn, conn:
        conn.execute("BEGIN IMMEDIATE")
        version = conn.execute("PRAGMA user_version").fetchone()[0]
        check(version in (0, *MANAGED_VERSIONS), Evidence.SCHEMA_TOO_NEW)
        validate(conn, is_managed_version(version))
        if not version:
            prior_fts = has_fts5_schema(conn)
            target = 2 if (enable_fts5 or prior_fts) else 1
            fts_applied = prior_fts
            if target == 2 and not prior_fts:
                fts_applied = apply_fts5_schema(conn, rebuild=True)
            conn.execute(_META)
            conn.executemany(
                "INSERT INTO bus_meta VALUES(?,?)",
                metadata(epoch, schema_version=str(target), fts5_enabled=fts_applied).items(),
            )
            conn.execute(f"PRAGMA user_version={target}")
        else:
            if restore and epoch_of(conn) != epoch:
                conn.execute("UPDATE bus_meta SET value=? WHERE key='bus_epoch'", (epoch,))
            if version == 1 and enable_fts5:
                fts_applied = apply_fts5_schema(conn, rebuild=True)
                conn.execute("UPDATE bus_meta SET value='2' WHERE key='schema_version'")
                conn.execute("UPDATE bus_meta SET value=? WHERE key='last_migrated_by'", (BUILD,))
                conn.execute(
                    "INSERT OR REPLACE INTO bus_meta VALUES('fts5_enabled',?)",
                    ("1" if fts_applied else "0",),
                )
                conn.execute("PRAGMA user_version=2")
        check(epoch_of(conn) == epoch, "epoch conflict")
        validate(conn, True)
        integrity(conn)
        conn.commit()


def stage_fresh_v0_db(db_path):
    io.create(db_path)
    with closing(sqlite3.connect(db_path)) as conn:
        stage_fresh_v0_db_on(conn)


def stage_fresh_v0_db_on(conn):
    with conn, closing(conn.cursor()) as c:
        c.execute("BEGIN IMMEDIATE")
        c.execute(
            """
                CREATE TABLE IF NOT EXISTS messages (
                    id          INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts          REAL    NOT NULL,
                    from_agent  TEXT    NOT NULL,
                    to_agent    TEXT    NOT NULL,
                    subject     TEXT    NOT NULL DEFAULT '',
                    body        TEXT    NOT NULL DEFAULT '',
                    thread      TEXT,
                    acked       INTEGER NOT NULL DEFAULT 0,
                    acked_ts    REAL,
                    done        INTEGER NOT NULL DEFAULT 0,
                    done_ts     REAL,
                    done_by     TEXT,
                    result      TEXT
                )
            """
        )
        for column in (
            "authenticated_from_principal TEXT",
            "auth_key_id TEXT",
            "client_instance_id TEXT",
            "correlation_id TEXT",
            "auth_mode TEXT",
            "done_auth_principal TEXT",
            "done_auth_key_id TEXT",
            "done_correlation_id TEXT",
            "done_client_instance_id TEXT",
            "acked_by_principal TEXT",
            "acked_correlation_id TEXT",
            "acked_client_instance_id TEXT",
            "idempotency_key TEXT",
            "notify_on_complete INTEGER NOT NULL DEFAULT 0",
            "completion_notice_id INTEGER",
            "client_class TEXT",
            "hop INTEGER NOT NULL DEFAULT 0",
        ):
            c.execute("ALTER TABLE messages ADD COLUMN " + column)
        c.execute("CREATE INDEX IF NOT EXISTS idx_msg_to_unacked ON messages(to_agent, acked)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_msg_to_id ON messages(to_agent, id)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_msg_done ON messages(done, done_ts)")
        c.execute(
            "CREATE INDEX IF NOT EXISTS idx_msg_thread_ts "
            "ON messages(thread, ts) WHERE thread IS NOT NULL"
        )
        c.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_msg_idempotency "
            "ON messages(from_agent, idempotency_key) "
            "WHERE idempotency_key IS NOT NULL"
        )
        c.execute(
            "CREATE INDEX IF NOT EXISTS idx_msg_auth_principal "
            "ON messages(authenticated_from_principal) "
            "WHERE authenticated_from_principal IS NOT NULL"
        )
        c.execute(
            """
                CREATE TABLE IF NOT EXISTS facade_receipts (
                    principal_id TEXT NOT NULL,
                    message_id   INTEGER NOT NULL,
                    acked_ts     REAL NOT NULL,
                    PRIMARY KEY (principal_id, message_id)
                )
            """
        )
        c.execute(
            """
                CREATE TABLE IF NOT EXISTS presence (
                    agent     TEXT PRIMARY KEY,
                    last_seen REAL NOT NULL,
                    note      TEXT
                )
            """
        )
        for column in ("last_read_ts REAL", "status TEXT", "status_ts REAL", "status_until REAL"):
            c.execute("ALTER TABLE presence ADD COLUMN " + column)
        c.execute(
            """
                CREATE TABLE IF NOT EXISTS poller_presence (
                    agent     TEXT PRIMARY KEY,
                    last_seen REAL NOT NULL
                )
            """
        )
        c.execute(
            """
                CREATE TABLE IF NOT EXISTS auth_audit (
                    id                          INTEGER PRIMARY KEY AUTOINCREMENT,
                    created_at                  REAL NOT NULL,
                    correlation_id              TEXT NOT NULL,
                    auth_mode                   TEXT NOT NULL,
                    tool                        TEXT NOT NULL,
                    http_method                 TEXT NOT NULL,
                    peer_ip                     TEXT,
                    authenticated_principal     TEXT,
                    auth_key_id                 TEXT,
                    client_instance_id          TEXT,
                    claimed_agent_canonical     TEXT,
                    claimed_agent_sha256_prefix TEXT,
                    target_message_id           INTEGER,
                    auth_result                 TEXT NOT NULL
                )
            """
        )
        c.execute("CREATE INDEX IF NOT EXISTS idx_auth_audit_created ON auth_audit(created_at)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_auth_audit_result ON auth_audit(auth_result)")
        c.execute(
            """
                CREATE TABLE IF NOT EXISTS auth_alerts (
                    id                          INTEGER PRIMARY KEY AUTOINCREMENT,
                    ts                          REAL NOT NULL,
                    recipient                   TEXT NOT NULL,
                    subject                     TEXT NOT NULL,
                    body                        TEXT NOT NULL,
                    auth_result                 TEXT NOT NULL,
                    authenticated_principal     TEXT,
                    auth_key_id                 TEXT,
                    claimed_agent_canonical     TEXT,
                    claimed_agent_sha256_prefix TEXT,
                    target_message_id           INTEGER,
                    repeat_count                INTEGER NOT NULL DEFAULT 1,
                    correlation_id              TEXT NOT NULL,
                    auth_mode                   TEXT NOT NULL,
                    acknowledged                INTEGER NOT NULL DEFAULT 0,
                    acked_ts                    REAL
                )
            """
        )
        c.execute(
            "CREATE INDEX IF NOT EXISTS idx_auth_alerts_recip_ack "
            "ON auth_alerts(recipient, acknowledged)"
        )
        c.execute("CREATE INDEX IF NOT EXISTS idx_auth_alerts_ts ON auth_alerts(ts)")
        c.execute("COMMIT")


def objects(conn):
    return sorted(map(tuple, conn.execute("SELECT type,name,tbl_name,sql FROM sqlite_schema")))


def validate(conn, managed):
    # Check schema SQL independently of data-dependent allocation of root pages.
    # Schema v2 covers message FTS5 indexing (recorded via bus_meta.fts5_enabled);
    # future schema additions (such as ADR-gated file_leases) extend MANAGED_VERSIONS.
    version = conn.execute("PRAGMA user_version").fetchone()[0]
    if managed:
        check(is_managed_version(version), "unsupported schema")
    fts = has_fts5_schema(conn)
    if managed and version == 1:
        check(not fts, "unsupported schema")
    if managed and version == 2:
        meta = dict(conn.execute("SELECT key,value FROM bus_meta"))
        fts_flag = meta.get("fts5_enabled")
        check(fts_flag in ("0", "1"), "unsupported schema")
        check(fts == (fts_flag == "1"), "unsupported schema")
    with closing(sqlite3.connect(":memory:")) as reference:
        stage_fresh_v0_db_on(reference)
        if managed:
            reference.execute(_META)
        if fts and fts5_available():
            check(apply_fts5_schema(reference, rebuild=False), "unsupported schema")
            expected = objects(reference)
        elif fts:
            expected = sorted([*objects(reference), *_FTS5_EXPECTED_OBJECTS])
        else:
            expected = objects(reference)
        check(expected == objects(conn), "unsupported schema")
