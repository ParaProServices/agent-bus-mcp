# ADR-0003: Advisory File-Reservation Leases & Schema v2 (`#89`)

- **Status:** Accepted
- **Date:** 2026-12-29
- **Tracking issue:** [#89](https://github.com/ParaProServices/agent-bus-mcp/issues/89)
- **Verified baseline:** `ParaProServices/agent-bus-mcp` `main` (`7fde7bf`)

---

## 1. Context & Problem

Multiple autonomous coding seats sharing a repository or worktree frequently collide on the same files or directory subtrees when executing parallel edits. Today, coordination depends on prose messages that are hard to parse atomically, cannot prevent TOCTOU races between two seats claiming the same file, and leave stale claims behind when a seat crashes.

Issue `#89` specifies adding **advisory file-reservation leases** backed by SQLite in `agent-bus-mcp` with:
- Exact-path and directory-prefix conflict detection across operating systems (POSIX and Windows);
- Server-authoritative TTL expiry so crashed seats cannot permanently wedge a file;
- Holder and admin/operator release semantics with audit logging;
- Strict exclusion from the restricted external `facade` scope and wake pollers;
- Explicit schema migration (`PRAGMA user_version = 2`) with backward-compatible backup and restore handling.

---

## 2. Architecture & Data Model

### 2.1 Schema (`file_leases` table, Schema v2)

```sql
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
);
CREATE INDEX IF NOT EXISTS idx_file_leases_active_path
    ON file_leases(workspace, path_fold, is_prefix) WHERE released_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_file_leases_active_exp
    ON file_leases(expires_at) WHERE released_at IS NULL;
CREATE INDEX IF NOT EXISTS idx_file_leases_holder
    ON file_leases(holder_seat, workspace) WHERE released_at IS NULL;
```

### 2.2 Path & Workspace Normalization

Every path is normalized deterministically before conflict checking or storage (`_bus/tools/leases.py:normalize_lease_path`):
1. Reject non-UTF-8 strings, empty strings, paths exceeding 512 characters, and any ASCII/Unicode control or format characters (`Cc`, `Cf`, including NUL and BiDi overrides).
2. Normalize Unicode to NFC (`unicodedata.normalize("NFC", raw)`).
3. Reject leading `/` or `\`, Windows drive prefixes (`^[A-Za-z]:`), URL schemes (`://`), and glob metacharacters (`*`, `?`, `[`, `]`).
4. Replace `\` with `/`, capture a trailing `/` as `is_prefix=True`, strip trailing `/`, and collapse repeated `//`.
5. Reject any path segment in `("", ".", "..")`, empty post-strip repo-root reservations, or depth exceeding 64 segments.
6. Store both `path_canonical` (display form) and `path_fold = path_canonical.casefold()` so mixed-case collisions (`Src/Foo.py` vs `src/foo.py`) conflict consistently on Linux, macOS, and Windows.

Workspaces default to `"default"` and must match `^[a-z0-9][a-z0-9._-]{0,63}$`.

### 2.3 Overlap & Concurrency Semantics

All lease writes execute inside SQLite `BEGIN IMMEDIATE` transactions:
1. **Lazy expiry:** Expired rows (`released_at IS NULL AND expires_at <= now`) are marked `released_at = expires_at, release_reason = 'expired'` before conflict evaluation.
2. **Exact & prefix overlap:** Two active leases in the same `workspace` overlap if and only if:
   - `existing.path_fold == req.path_fold` (exact match), OR
   - `existing.is_prefix == 1` and `existing.path_fold` is a slash-delimited ancestor of `req.path_fold`, OR
   - `req.is_prefix == True` and `existing.path_fold` lies in the B-tree range `[req.path_fold + "/", req.path_fold + "0")` (because ASCII `'0'` is `ord('/') + 1`, sibling prefixes like `src/bus` and `src/bus_v2` never false-conflict).
3. **Same-holder idempotency:** Re-acquiring the exact same `(workspace, path_fold, is_prefix)` by the same `holder_seat` renews it in place (`already_held: true`, increments `renew_count`) instead of failing.
4. **Conflict response:** Any other overlap aborts the insert and returns `{ok: false, error: "lease_conflict", conflicts: [...]}` containing each conflicting lease's `id`, `path`, `is_prefix`, `holder_seat`, `expires_at`, and `reason`.
5. **TTL & quotas:** Server clock (`time.time()`) is authoritative; `ttl_seconds` defaults to `900` (min `30`, max `86400`). Each seat is capped at `100` active leases. `reason` is bounded to 256 characters and screened via `credential_shape()`.

### 2.4 Tool Surface & Security Boundaries

Four MCP tools are registered in `ALL_SEAT_TOOLS` (`_bus/registry.py`) and therefore available to `bus`-scoped principals:
- `acquire_lease(agent, path, ttl_seconds=900, workspace="default", is_prefix=False, reason="")`
- `renew_lease(agent, lease_id, ttl_seconds=900)` — holder-only; refuses expired or foreign leases (`forbidden_lease_renew` + `auth_audit` alarm).
- `release_lease(agent, lease_id=None, path="", workspace="default", is_prefix=None, reason="")` — holder or `bus`-scoped principal with `admin` or `operator` role; unauthorized callers receive `forbidden_lease_release` and record an `auth_audit` alarm.
- `list_leases(agent="", workspace="", holder_seat="", path_prefix="", include_expired=False, limit=100)` — bounded by `AGENT_BUS_READ_BYTE_BUDGET` and `limit <= 200`.

**Audit and storage admission:** `acquire_lease`, `renew_lease` and `release_lease` are in `_write_admission.MUTATING_TOOLS`. They are refused with `storage_blocked` while the store is latched, and every authenticated call records an `auth_audit` row, including invalid, not-found and quota refusals.

**Strict scope exclusions:**
- **Excluded from `FACADE_SCOPE_TOOLS`** (`_bus/registry.py`): external `facade` keys (`ext-*`) cannot mint or call any lease tool.
- **Excluded from `POLLER_ALLOWED_TOOLS`**: wake pollers cannot read or mutate leases.

---

## 3. Schema v2 Migration & Backup/Restore Compatibility

1. `SCHEMA_VERSION` advances from `1` to `2` (`PRAGMA user_version = 2`, `bus_meta.schema_version = "2"`).
2. **Legacy v0 and v1 upgrades:** `_schema.migrate()` upgrades both unmanaged v0 (`user_version = 0`) and v0.3.x managed v1 (`user_version = 1`) databases to v2 in a staged atomic swap, creating `file_leases` and its indexes while preserving `bus_epoch`, `created_by`, and all existing messages, receipts, presence, `auth_audit`, and `auth_alerts` rows.
3. **Fail-closed future guard:** Databases with `PRAGMA user_version > 2` continue to fail closed with `Evidence.SCHEMA_TOO_NEW`.
4. **Recovery before upgrade:** Offline recovery (`admin verify-audit --resume --apply`), backup and restore accept managed v1 and v2 stores, so a v1 store that was not stopped cleanly can be recovered and then upgraded. Any other version is refused.
5. **Wake coordinators:** The swap gives `bus.db` a new file identity, which every seat coordinator records as `coordinator_meta.bus_db_id`. The upgrade therefore:
   - takes `.maintenance.lock`, `.generation.lock`, the epoch barrier and each seat's writer and waiter locks first, and refuses with a conflict while a wake process is live;
   - writes an `upgrade` ticket to `journal/maintenance.json` with the identity of the file about to be replaced, and removes it again if the migration fails before the swap;
   - after the swap, moves only coordinators whose complete identity matches the replaced file. Foreign, tampered, quarantined or corrupt records stay unchanged and refused, and are reported as `coordinator_not_rebound`;
   - removes the ticket last. While it exists, other commands refuse the store, and repeating `init --apply` resumes from either side of the swap.
6. **Backup & restore:**
   - `_restore.backup()` records the live `user_version` (`1` or `2`) in `manifest.json`.
   - `_restore._verify()` accepts both legacy v1 (`user_version = 1`) and v2 (`user_version = 2`) manifests so pre-upgrade backups remain restorable.
   - Restoring any backup upgrades the staged database to v2 and marks any un-released `file_leases` rows as `released_at = now, release_reason = 'restore_invalidated'` so historical snapshots never wedge active seats.
