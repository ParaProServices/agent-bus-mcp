# SPDX-License-Identifier: Apache-2.0
"""Advisory file-reservation lease tools (ADR-0003 / #89)."""

from __future__ import annotations

import re
import unicodedata
from functools import partial
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from agent_bus_mcp._bus.instance import AuthenticatedBusInstance

from mcp.server.fastmcp import FastMCP
from pydantic import StrictBool, StrictInt

from agent_bus_mcp._bus import provider
from agent_bus_mcp._bus.storage import _SQLITE_INT_MAX
from agent_bus_mcp._bus.tools.inbox import _indented_item_len, _mcp_json_len
from agent_bus_mcp._credentials import credential_shape

LEASE_DEFAULT_TTL_SECONDS = 900
LEASE_MIN_TTL_SECONDS = 30
LEASE_MAX_TTL_SECONDS = 86400
LEASE_MAX_ACTIVE_PER_SEAT = 100
LEASE_MAX_PATH_LEN = 512
LEASE_MAX_DEPTH = 64
LEASE_MAX_REASON_LEN = 256
LEASE_LIST_MAX_LIMIT = 200

# Task claims (ADR-0004) are rows of the same table in this workspace. normalize_workspace refuses the
# name, so a lookup by workspace cannot reach them. Every other query here must leave them out.
CLAIM_WORKSPACE = ":task-claims"
_NOT_A_CLAIM = f"workspace <> '{CLAIM_WORKSPACE}'"

_WORKSPACE_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
_DRIVE_PREFIX_RE = re.compile(r"^[A-Za-z]:")
_GLOB_CHARS = frozenset("*?[]")
_LEASE_COLS = (
    "id, workspace, path_canonical, path_fold, is_prefix, holder_seat, "
    "reason, acquired_at, updated_at, expires_at, renew_count, released_at, release_reason"
)


def normalize_workspace(raw: str) -> str:
    """Validate and normalize a lease workspace identifier."""
    if not isinstance(raw, str):
        raise ValueError("workspace must be a string")
    value = raw.strip().lower() or "default"
    if not _WORKSPACE_RE.fullmatch(value):
        raise ValueError("workspace must match ^[a-z0-9][a-z0-9._-]{0,63}$")
    return value


def normalize_lease_path(raw_path: str, *, is_prefix: bool = False) -> tuple[str, str, bool]:
    """Normalize a repository-relative lease path for cross-OS conflict detection."""
    if not isinstance(raw_path, str):
        raise ValueError("path must be a string")
    try:
        raw_path.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("path must be valid UTF-8") from exc
    if not raw_path or len(raw_path) > LEASE_MAX_PATH_LEN:
        raise ValueError(f"path must be 1-{LEASE_MAX_PATH_LEN} characters")
    for ch in raw_path:
        if unicodedata.category(ch) in ("Cc", "Cf"):
            raise ValueError("path must not contain control or format characters")

    s = unicodedata.normalize("NFC", raw_path)
    if s.startswith(("/", "\\")) or _DRIVE_PREFIX_RE.match(s) or "://" in s:
        raise ValueError("path must be repository-relative (no leading slash, drive, or URL scheme)")
    if any(ch in _GLOB_CHARS for ch in s):
        raise ValueError("path must not contain glob metacharacters (* ? [ ])")

    s = s.replace("\\", "/")
    trailing_slash = s.endswith("/")
    s = s.rstrip("/")
    while "//" in s:
        s = s.replace("//", "/")
    if not s:
        raise ValueError("path must not be empty or repo root")

    parts = s.split("/")
    if len(parts) > LEASE_MAX_DEPTH:
        raise ValueError(f"path depth exceeds {LEASE_MAX_DEPTH} segments")
    for part in parts:
        if part in ("", ".", ".."):
            raise ValueError("path must not contain empty, '.', or '..' segments")

    canonical = "/".join(parts)
    return canonical, canonical.casefold(), bool(is_prefix or trailing_slash)


def _ancestor_folds(path_fold: str) -> list[str]:
    parts = path_fold.split("/")
    return ["/".join(parts[:i]) for i in range(1, len(parts))]


def _validate_reason(reason: str) -> tuple[str, dict[str, Any] | None]:
    if not isinstance(reason, str):
        return "", {"ok": False, "error": "invalid_reason", "detail": "reason must be a string"}
    try:
        reason.encode("utf-8")
    except UnicodeEncodeError:
        return "", {"ok": False, "error": "invalid_reason", "detail": "reason must be valid UTF-8"}
    if len(reason) > LEASE_MAX_REASON_LEN:
        return "", {
            "ok": False,
            "error": "invalid_reason",
            "detail": f"reason exceeds {LEASE_MAX_REASON_LEN} characters",
        }
    kind = credential_shape(reason)
    if kind is not None:
        return "", {"ok": False, "error": f"credential-shaped value refused ({kind})"}
    return reason, None


def _validate_ttl(inst: AuthenticatedBusInstance, ttl_seconds: Any) -> tuple[int, dict[str, Any] | None]:
    if not inst._strict_int(ttl_seconds):
        return 0, {"ok": False, "error": "invalid_ttl", "detail": "ttl_seconds must be an integer"}
    val = int(ttl_seconds)
    if val < LEASE_MIN_TTL_SECONDS or val > LEASE_MAX_TTL_SECONDS:
        return 0, {
            "ok": False,
            "error": "invalid_ttl",
            "detail": f"ttl_seconds must be between {LEASE_MIN_TTL_SECONDS} and {LEASE_MAX_TTL_SECONDS}",
        }
    return val, None


def _row_to_dict(row: Any, now: float) -> dict[str, Any]:
    released_at = row["released_at"]
    expires_at = float(row["expires_at"])
    active = released_at is None and expires_at > now
    out: dict[str, Any] = {
        "lease_id": int(row["id"]),
        "workspace": row["workspace"],
        "path": row["path_canonical"],
        "is_prefix": bool(row["is_prefix"]),
        "holder_seat": row["holder_seat"],
        "reason": row["reason"],
        "acquired_at": float(row["acquired_at"]),
        "updated_at": float(row["updated_at"]),
        "expires_at": expires_at,
        "renew_count": int(row["renew_count"]),
        "active": active,
    }
    if released_at is not None:
        out["released_at"] = float(released_at)
        out["release_reason"] = row["release_reason"]
    return out


def _expire_stale_leases(c: Any, now: float) -> None:
    c.execute(
        "UPDATE file_leases SET released_at = expires_at, release_reason = 'expired' "
        f"WHERE released_at IS NULL AND expires_at <= ? AND {_NOT_A_CLAIM}",
        (now,),
    )


def _find_overlaps(c: Any, workspace: str, path_fold: str, eff_prefix: bool) -> list[Any]:
    clauses = ["path_fold = ?"]
    params: list[Any] = [workspace, path_fold]
    ancestors = _ancestor_folds(path_fold)
    if ancestors:
        placeholders = ",".join("?" for _ in ancestors)
        clauses.append(f"(is_prefix = 1 AND path_fold IN ({placeholders}))")
        params.extend(ancestors)
    if eff_prefix:
        clauses.append("(path_fold >= ? AND path_fold < ?)")
        params.extend([f"{path_fold}/", f"{path_fold}0"])
    sql = (
        f"SELECT {_LEASE_COLS} FROM file_leases "
        f"WHERE released_at IS NULL AND workspace = ? AND ({' OR '.join(clauses)}) "
        "ORDER BY id ASC"
    )
    return list(c.execute(sql, params).fetchall())


def _authorize_lease_seat(
    inst: AuthenticatedBusInstance,
    ctx: Any,
    *,
    tool: str,
    agent: str,
) -> tuple[str | None, dict[str, Any] | None, bool]:
    reserved_err = inst._check_reserved_sender(ctx, agent, tool=tool)
    if reserved_err is not None:
        return None, reserved_err, True
    eff, err, already_audited = inst._authorize_tool_and_seat(
        ctx,
        tool=tool,
        claimed_agent=agent,
    )
    if err is not None:
        return None, err, already_audited
    assert eff is not None
    eff_reserved_err = inst._check_reserved_sender(ctx, eff, tool=tool)
    if eff_reserved_err is not None:
        return None, eff_reserved_err, True
    if not eff or eff == "unknown":
        return None, {"ok": False, "error": "agent required"}, True
    return eff, None, already_audited


def _is_admin_or_operator(principal: Any) -> bool:
    return (
        principal is not None
        and getattr(principal, "scope", None) == "bus"
        and bool(getattr(principal, "roles", frozenset()) & {"admin", "operator"})
    )


def _record_and_emit(
    inst: AuthenticatedBusInstance,
    ctx: Any,
    *,
    tool: str,
    claimed_agent: str,
    auth_result: str,
    alarm: bool,
    conn: Any,
    should_record: bool,
) -> Any:
    if not should_record:
        return None
    return inst.record_audit(
        ctx=ctx,
        tool=tool,
        claimed_agent=claimed_agent,
        target_message_id=None,
        auth_result=auth_result,
        alarm=alarm,
        conn=conn,
        emit_log=False,
    )


def _refuse(
    inst: AuthenticatedBusInstance,
    ctx: Any,
    refusal: dict[str, Any],
    *,
    tool: str,
    agent: str,
    already_audited: bool,
) -> dict[str, Any]:
    """Answer an invalid request; a managed write needs an audit row even when it changes nothing."""
    if ctx.principal is not None and not already_audited:
        error = refusal["error"]
        inst.record_audit(
            ctx=ctx,
            tool=tool,
            claimed_agent=agent,
            target_message_id=None,
            auth_result=error if error.isidentifier() else "credential_shape",
        )
    return refusal


def register_acquire_lease(inst: AuthenticatedBusInstance, mcp: FastMCP):
    @mcp.tool()
    def acquire_lease(
        agent: str,
        path: str,
        ttl_seconds: StrictInt = LEASE_DEFAULT_TTL_SECONDS,
        workspace: str = "default",
        is_prefix: StrictBool = False,
        reason: str = "",
    ) -> dict[str, Any]:
        """Acquire or idempotently renew an advisory file or directory-prefix lease."""
        ctx = inst._current_ctx()
        eff, err, already_audited = _authorize_lease_seat(
            inst, ctx, tool="acquire_lease", agent=agent
        )
        if err is not None:
            return err
        assert eff is not None
        refuse = partial(
            _refuse, inst, ctx, tool="acquire_lease", agent=eff, already_audited=already_audited
        )

        try:
            ws = normalize_workspace(workspace)
            canonical, path_fold, eff_prefix = normalize_lease_path(path, is_prefix=bool(is_prefix))
        except ValueError as exc:
            return refuse({"ok": False, "error": "invalid_path", "detail": str(exc)})

        ttl_val, ttl_err = _validate_ttl(inst, ttl_seconds)
        if ttl_err is not None:
            return refuse(ttl_err)
        reason_val, reason_err = _validate_reason(reason)
        if reason_err is not None:
            return refuse(reason_err)

        p = ctx.principal
        now = provider.auth_server().time.time()
        expires_at = now + ttl_val
        audit_row = None
        conflicts: list[dict[str, Any]] = []
        quota_exceeded = False
        already_held = False
        lease_dict: dict[str, Any] | None = None

        with inst._conn() as c:
            c.execute("BEGIN IMMEDIATE")
            _expire_stale_leases(c, now)
            overlaps = _find_overlaps(c, ws, path_fold, eff_prefix)
            if (
                len(overlaps) == 1
                and overlaps[0]["holder_seat"] == eff
                and overlaps[0]["path_fold"] == path_fold
                and bool(overlaps[0]["is_prefix"]) == eff_prefix
            ):
                row_id = int(overlaps[0]["id"])
                next_reason = reason_val if reason_val else overlaps[0]["reason"]
                c.execute(
                    "UPDATE file_leases SET updated_at = ?, expires_at = ?, "
                    "renew_count = renew_count + 1, reason = ? WHERE id = ?",
                    (now, expires_at, next_reason, row_id),
                )
                updated = c.execute(f"SELECT {_LEASE_COLS} FROM file_leases WHERE id = ?", (row_id,)).fetchone()
                already_held = True
                lease_dict = _row_to_dict(updated, now)
                audit_row = _record_and_emit(
                    inst, ctx, tool="acquire_lease", claimed_agent=eff,
                    auth_result="ok", alarm=False, conn=c,
                    should_record=(p is not None and not already_audited),
                )
            elif overlaps:
                conflicts = [_row_to_dict(r, now) for r in overlaps]
                audit_row = _record_and_emit(
                    inst, ctx, tool="acquire_lease", claimed_agent=eff,
                    auth_result="lease_conflict", alarm=False, conn=c,
                    should_record=(p is not None and not already_audited),
                )
            else:
                active_count = c.execute(
                    "SELECT COUNT(*) FROM file_leases WHERE holder_seat = ? AND released_at IS NULL "
                    f"AND {_NOT_A_CLAIM}",
                    (eff,),
                ).fetchone()[0]
                if active_count >= LEASE_MAX_ACTIVE_PER_SEAT:
                    quota_exceeded = True
                    audit_row = _record_and_emit(
                        inst, ctx, tool="acquire_lease", claimed_agent=eff,
                        auth_result="lease_quota_exceeded", alarm=False, conn=c,
                        should_record=(p is not None and not already_audited),
                    )
                else:
                    cur = c.execute(
                        "INSERT INTO file_leases "
                        "(workspace, path_canonical, path_fold, is_prefix, holder_seat, "
                        "holder_principal, holder_key_id, reason, acquired_at, updated_at, expires_at) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (
                            ws, canonical, path_fold, 1 if eff_prefix else 0, eff,
                            p.principal_id if p is not None else None,
                            p.key_id if p is not None else None,
                            reason_val, now, now, expires_at,
                        ),
                    )
                    inserted = c.execute(
                        f"SELECT {_LEASE_COLS} FROM file_leases WHERE id = ?",
                        (cur.lastrowid,),
                    ).fetchone()
                    lease_dict = _row_to_dict(inserted, now)
                    audit_row = _record_and_emit(
                        inst, ctx, tool="acquire_lease", claimed_agent=eff,
                        auth_result="ok", alarm=False, conn=c,
                        should_record=(p is not None and not already_audited),
                    )
            c.execute("COMMIT")

        if audit_row is not None:
            inst.emit_audit_log(audit_row, ctx=ctx, alarm=False, swallow_errors=True)
        if conflicts:
            return {"ok": False, "error": "lease_conflict", "conflicts": conflicts}
        if quota_exceeded:
            return {
                "ok": False,
                "error": "lease_quota_exceeded",
                "max_active_per_seat": LEASE_MAX_ACTIVE_PER_SEAT,
            }
        assert lease_dict is not None
        inst._touch(eff)
        return {"ok": True, "already_held": already_held, "lease": lease_dict}

    return acquire_lease


def register_renew_lease(inst: AuthenticatedBusInstance, mcp: FastMCP):
    @mcp.tool()
    def renew_lease(
        agent: str,
        lease_id: StrictInt,
        ttl_seconds: StrictInt = LEASE_DEFAULT_TTL_SECONDS,
    ) -> dict[str, Any]:
        """Extend the TTL of an active lease held by the calling seat."""
        ctx = inst._current_ctx()
        eff, err, already_audited = _authorize_lease_seat(
            inst, ctx, tool="renew_lease", agent=agent
        )
        if err is not None:
            return err
        assert eff is not None
        refuse = partial(
            _refuse, inst, ctx, tool="renew_lease", agent=eff, already_audited=already_audited
        )

        if not inst._strict_int(lease_id) or lease_id < 1 or lease_id > _SQLITE_INT_MAX:
            return refuse({"ok": False, "error": "invalid_lease_id"})
        ttl_val, ttl_err = _validate_ttl(inst, ttl_seconds)
        if ttl_err is not None:
            return refuse(ttl_err)

        p = ctx.principal
        now = provider.auth_server().time.time()
        expires_at = now + ttl_val
        audit_row = None
        audit_alarm = False
        result: dict[str, Any]

        with inst._conn() as c:
            c.execute("BEGIN IMMEDIATE")
            _expire_stale_leases(c, now)
            row = c.execute(
                f"SELECT {_LEASE_COLS} FROM file_leases "
                f"WHERE id = ? AND released_at IS NULL AND {_NOT_A_CLAIM}",
                (int(lease_id),),
            ).fetchone()
            if row is None:
                audit_row = _record_and_emit(
                    inst, ctx, tool="renew_lease", claimed_agent=eff,
                    auth_result="lease_not_found_or_expired", alarm=False, conn=c,
                    should_record=(p is not None and not already_audited),
                )
                result = {"ok": False, "error": "lease_not_found_or_expired"}
            elif row["holder_seat"] != eff:
                audit_alarm = True
                audit_row = _record_and_emit(
                    inst, ctx, tool="renew_lease", claimed_agent=eff,
                    auth_result="forbidden_lease_renew", alarm=True, conn=c,
                    should_record=True,
                )
                result = {"ok": False, "error": "forbidden_lease_renew"}
            else:
                c.execute(
                    "UPDATE file_leases SET updated_at = ?, expires_at = ?, "
                    "renew_count = renew_count + 1 WHERE id = ?",
                    (now, expires_at, int(lease_id)),
                )
                updated = c.execute(
                    f"SELECT {_LEASE_COLS} FROM file_leases WHERE id = ?",
                    (int(lease_id),),
                ).fetchone()
                audit_row = _record_and_emit(
                    inst, ctx, tool="renew_lease", claimed_agent=eff,
                    auth_result="ok", alarm=False, conn=c,
                    should_record=(p is not None and not already_audited),
                )
                result = {"ok": True, "lease": _row_to_dict(updated, now)}
            c.execute("COMMIT")

        if audit_row is not None:
            inst.emit_audit_log(audit_row, ctx=ctx, alarm=audit_alarm, swallow_errors=True)
        if result["ok"]:
            inst._touch(eff)
        return result

    return renew_lease


def _lookup_release_target(
    c: Any,
    *,
    lease_id: int | None,
    workspace: str,
    path_fold: str,
    is_prefix: bool | None,
) -> Any:
    if lease_id is not None:
        return c.execute(
            f"SELECT {_LEASE_COLS} FROM file_leases "
            f"WHERE id = ? AND released_at IS NULL AND {_NOT_A_CLAIM}",
            (lease_id,),
        ).fetchone()
    if is_prefix is not None:
        return c.execute(
            f"SELECT {_LEASE_COLS} FROM file_leases "
            "WHERE released_at IS NULL AND workspace = ? AND path_fold = ? AND is_prefix = ? "
            "ORDER BY id ASC LIMIT 1",
            (workspace, path_fold, 1 if is_prefix else 0),
        ).fetchone()
    return c.execute(
        f"SELECT {_LEASE_COLS} FROM file_leases "
        "WHERE released_at IS NULL AND workspace = ? AND path_fold = ? "
        "ORDER BY id ASC LIMIT 1",
        (workspace, path_fold),
    ).fetchone()


def register_release_lease(inst: AuthenticatedBusInstance, mcp: FastMCP):
    @mcp.tool()
    def release_lease(
        agent: str,
        lease_id: StrictInt | None = None,
        path: str = "",
        workspace: str = "default",
        is_prefix: StrictBool | None = None,
        reason: str = "",
    ) -> dict[str, Any]:
        """Release an active lease held by the caller (or force-release with admin/operator role)."""
        ctx = inst._current_ctx()
        eff, err, already_audited = _authorize_lease_seat(
            inst, ctx, tool="release_lease", agent=agent
        )
        if err is not None:
            return err
        assert eff is not None
        refuse = partial(
            _refuse, inst, ctx, tool="release_lease", agent=eff, already_audited=already_audited
        )

        lid: int | None = None
        ws = "default"
        path_fold = ""
        eff_prefix: bool | None = None
        if lease_id is not None:
            if not inst._strict_int(lease_id) or lease_id < 1 or lease_id > _SQLITE_INT_MAX:
                return refuse({"ok": False, "error": "invalid_lease_id"})
            lid = int(lease_id)
        elif path:
            try:
                ws = normalize_workspace(workspace)
                _, path_fold, norm_prefix = normalize_lease_path(path, is_prefix=bool(is_prefix))
                eff_prefix = norm_prefix if (is_prefix is not None or path.endswith(("/", "\\"))) else None
            except ValueError as exc:
                return refuse({"ok": False, "error": "invalid_path", "detail": str(exc)})
        else:
            return refuse({"ok": False, "error": "lease_id_or_path_required"})

        reason_val, reason_err = _validate_reason(reason)
        if reason_err is not None:
            return refuse(reason_err)

        p = ctx.principal
        now = provider.auth_server().time.time()
        audit_row = None
        audit_alarm = False
        result: dict[str, Any]

        with inst._conn() as c:
            c.execute("BEGIN IMMEDIATE")
            _expire_stale_leases(c, now)
            row = _lookup_release_target(
                c, lease_id=lid, workspace=ws, path_fold=path_fold, is_prefix=eff_prefix
            )
            if row is None:
                audit_row = _record_and_emit(
                    inst, ctx, tool="release_lease", claimed_agent=eff,
                    auth_result="lease_not_found_or_expired", alarm=False, conn=c,
                    should_record=(p is not None and not already_audited),
                )
                result = {"ok": False, "error": "lease_not_found_or_expired"}
            elif row["holder_seat"] == eff or _is_admin_or_operator(p):
                forced = row["holder_seat"] != eff
                tag = "admin_force_release" if forced else "holder_release"
                rel_reason = f"{tag}:{reason_val}" if reason_val else tag
                c.execute(
                    "UPDATE file_leases SET released_at = ?, updated_at = ?, release_reason = ? "
                    "WHERE id = ?",
                    (now, now, rel_reason, int(row["id"])),
                )
                updated = c.execute(
                    f"SELECT {_LEASE_COLS} FROM file_leases WHERE id = ?",
                    (int(row["id"]),),
                ).fetchone()
                audit_row = _record_and_emit(
                    inst, ctx, tool="release_lease", claimed_agent=eff,
                    auth_result="admin_force_release" if forced else "ok",
                    alarm=False, conn=c,
                    should_record=(forced or (p is not None and not already_audited)),
                )
                result = {"ok": True, "forced": forced, "lease": _row_to_dict(updated, now)}
            else:
                audit_alarm = True
                audit_row = _record_and_emit(
                    inst, ctx, tool="release_lease", claimed_agent=eff,
                    auth_result="forbidden_lease_release", alarm=True, conn=c,
                    should_record=True,
                )
                result = {"ok": False, "error": "forbidden_lease_release"}
            c.execute("COMMIT")

        if audit_row is not None:
            inst.emit_audit_log(audit_row, ctx=ctx, alarm=audit_alarm, swallow_errors=True)
        if result["ok"]:
            inst._touch(eff)
        return result

    return release_lease


def register_list_leases(inst: AuthenticatedBusInstance, mcp: FastMCP):
    @mcp.tool()
    def list_leases(
        agent: str = "",
        workspace: str = "",
        holder_seat: str = "",
        path_prefix: str = "",
        include_expired: StrictBool = False,
        limit: StrictInt = 100,
    ) -> dict[str, Any]:
        """List active (or historical) advisory file leases within the read byte budget."""
        ctx = inst._current_ctx()
        eff, err, already_audited = inst._authorize_tool_and_seat(
            ctx,
            tool="list_leases",
            claimed_agent=agent,
        )
        if err is not None:
            return err

        if not inst._strict_int(limit) or limit < 1 or limit > LEASE_LIST_MAX_LIMIT:
            return {
                "ok": False,
                "error": "invalid_limit",
                "detail": f"limit must be between 1 and {LEASE_LIST_MAX_LIMIT}",
            }

        clauses = [_NOT_A_CLAIM]
        params: list[Any] = []
        now = provider.auth_server().time.time()

        if not include_expired:
            clauses.append("released_at IS NULL AND expires_at > ?")
            params.append(now)
        if workspace:
            try:
                ws = normalize_workspace(workspace)
            except ValueError as exc:
                return {"ok": False, "error": "invalid_workspace", "detail": str(exc)}
            clauses.append("workspace = ?")
            params.append(ws)
        if holder_seat:
            seat = holder_seat.strip()
            if seat:
                clauses.append("holder_seat = ?")
                params.append(seat)
        if path_prefix:
            try:
                _, pfold, _ = normalize_lease_path(path_prefix, is_prefix=True)
            except ValueError as exc:
                return {"ok": False, "error": "invalid_path", "detail": str(exc)}
            clauses.append("(path_fold = ? OR (path_fold >= ? AND path_fold < ?))")
            params.extend([pfold, f"{pfold}/", f"{pfold}0"])

        sql = (
            f"SELECT {_LEASE_COLS} FROM file_leases WHERE {' AND '.join(clauses)} "
            "ORDER BY id ASC LIMIT ?"
        )
        params.append(int(limit) + 1)

        with inst._conn() as c:
            rows = list(c.execute(sql, params).fetchall())

        has_more = len(rows) > int(limit)
        if has_more:
            rows = rows[: int(limit)]

        budget = inst.read_byte_budget
        leases: list[dict[str, Any]] = []
        used = _mcp_json_len({"ok": True, "count": len(rows), "truncated": False, "leases": []})
        truncated = False
        for row in rows:
            item = _row_to_dict(row, now)
            size = (2 if leases else 4) + _indented_item_len(item)
            if used + size > budget:
                truncated = True
                break
            leases.append(item)
            used += size

        p = ctx.principal
        if p is not None and not already_audited:
            inst.record_audit(
                ctx=ctx,
                tool="list_leases",
                claimed_agent=eff or p.seat,
                target_message_id=None,
                auth_result="ok",
                alarm=False,
            )
        if truncated and not leases:
            return {
                "ok": False,
                "error": "read_byte_budget_exceeded",
                "truncated": True,
                "count": 0,
                "leases": [],
            }
        return {
            "ok": True,
            "count": len(leases),
            "truncated": truncated or has_more,
            "leases": leases,
        }

    return list_leases
