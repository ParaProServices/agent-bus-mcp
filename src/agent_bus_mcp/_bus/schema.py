# SPDX-License-Identifier: Apache-2.0
"""SQLite schema setup and migrations."""

from __future__ import annotations

from agent_bus_mcp._bus.storage import BusStorage, _mkdir_private_ancestors


class BusSchema(BusStorage):
    def _init_db(self) -> None:
        _mkdir_private_ancestors(self.db_path.parent)
        self._protect_db_files()
        self._precreate_private_db_files()
        self._protect_db_files()
        with self._conn() as c:
            enc_row = c.execute("PRAGMA encoding").fetchone()
            self._db_is_utf8 = (
                isinstance(enc_row[0], str) and enc_row[0].upper() == "UTF-8"
                if enc_row is not None
                else True
            )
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
            existing = {r["name"] for r in c.execute("PRAGMA table_info(messages)").fetchall()}
            for col, ddl in (
                (
                    "done",
                    "ALTER TABLE messages ADD COLUMN done INTEGER NOT NULL DEFAULT 0",
                ),
                ("done_ts", "ALTER TABLE messages ADD COLUMN done_ts REAL"),
                ("done_by", "ALTER TABLE messages ADD COLUMN done_by TEXT"),
                ("result", "ALTER TABLE messages ADD COLUMN result TEXT"),
                (
                    "authenticated_from_principal",
                    "ALTER TABLE messages ADD COLUMN authenticated_from_principal TEXT",
                ),
                ("auth_key_id", "ALTER TABLE messages ADD COLUMN auth_key_id TEXT"),
                (
                    "client_instance_id",
                    "ALTER TABLE messages ADD COLUMN client_instance_id TEXT",
                ),
                (
                    "correlation_id",
                    "ALTER TABLE messages ADD COLUMN correlation_id TEXT",
                ),
                ("auth_mode", "ALTER TABLE messages ADD COLUMN auth_mode TEXT"),
                (
                    "done_auth_principal",
                    "ALTER TABLE messages ADD COLUMN done_auth_principal TEXT",
                ),
                (
                    "done_auth_key_id",
                    "ALTER TABLE messages ADD COLUMN done_auth_key_id TEXT",
                ),
                (
                    "done_correlation_id",
                    "ALTER TABLE messages ADD COLUMN done_correlation_id TEXT",
                ),
                (
                    "done_client_instance_id",
                    "ALTER TABLE messages ADD COLUMN done_client_instance_id TEXT",
                ),
                (
                    "acked_by_principal",
                    "ALTER TABLE messages ADD COLUMN acked_by_principal TEXT",
                ),
                (
                    "acked_correlation_id",
                    "ALTER TABLE messages ADD COLUMN acked_correlation_id TEXT",
                ),
                (
                    "acked_client_instance_id",
                    "ALTER TABLE messages ADD COLUMN acked_client_instance_id TEXT",
                ),
                (
                    "idempotency_key",
                    "ALTER TABLE messages ADD COLUMN idempotency_key TEXT",
                ),
                (
                    "notify_on_complete",
                    "ALTER TABLE messages ADD COLUMN notify_on_complete INTEGER NOT NULL DEFAULT 0",
                ),
                (
                    "completion_notice_id",
                    "ALTER TABLE messages ADD COLUMN completion_notice_id INTEGER",
                ),
                (
                    "client_class",
                    "ALTER TABLE messages ADD COLUMN client_class TEXT",
                ),
                (
                    "hop",
                    "ALTER TABLE messages ADD COLUMN hop INTEGER NOT NULL DEFAULT 0",
                ),
            ):
                if col not in existing:
                    c.execute(ddl)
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
            presence_existing = {
                r["name"] for r in c.execute("PRAGMA table_info(presence)").fetchall()
            }
            for col, ddl in (
                ("last_read_ts", "ALTER TABLE presence ADD COLUMN last_read_ts REAL"),
                ("status", "ALTER TABLE presence ADD COLUMN status TEXT"),
                ("status_ts", "ALTER TABLE presence ADD COLUMN status_ts REAL"),
                ("status_until", "ALTER TABLE presence ADD COLUMN status_until REAL"),
            ):
                if col not in presence_existing:
                    c.execute(ddl)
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
            c.execute(
                """
                CREATE TABLE IF NOT EXISTS file_leases (
                    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
                    workspace          TEXT    NOT NULL DEFAULT 'default',
                    path_canonical     TEXT    NOT NULL,
                    path_fold          TEXT    NOT NULL,
                    is_prefix          INTEGER NOT NULL DEFAULT 0 CHECK (is_prefix IN (0, 1)),
                    holder_seat        TEXT    NOT NULL,
                    holder_principal   TEXT,
                    holder_key_id      TEXT,
                    reason             TEXT    NOT NULL DEFAULT '',
                    acquired_at        REAL    NOT NULL,
                    updated_at         REAL    NOT NULL,
                    expires_at         REAL    NOT NULL,
                    renew_count        INTEGER NOT NULL DEFAULT 0,
                    released_at        REAL,
                    release_reason     TEXT
                )
                """
            )
            c.execute(
                "CREATE INDEX IF NOT EXISTS idx_file_leases_active_path "
                "ON file_leases(workspace, path_fold, is_prefix) WHERE released_at IS NULL"
            )
            c.execute(
                "CREATE INDEX IF NOT EXISTS idx_file_leases_active_exp "
                "ON file_leases(expires_at) WHERE released_at IS NULL"
            )
            c.execute(
                "CREATE INDEX IF NOT EXISTS idx_file_leases_holder "
                "ON file_leases(holder_seat, workspace) WHERE released_at IS NULL"
            )
            c.execute("COMMIT")
            self._anchor_wal()
            self._protect_db_files()
        self._protect_db_files()
