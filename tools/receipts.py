# SPDX-License-Identifier: Apache-2.0
"""Tamper-evident JSONL receipt writer and verifier (Plan §9.2 + W-F2 source_hash)."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import sqlite3
import subprocess
import sys
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

VALID_STATES = frozenset({"pass", "fail", "deferred", "skipped", "unknown", "missing"})
REQUIRED_CASE_KEYS = frozenset(
    {
        "type",
        "run_id",
        "seq",
        "code_sha256",
        "input_sha256",
        "phase",
        "id",
        "os",
        "state",
        "utc_start",
        "utc_end",
        "expected",
        "observed",
        "control_result",
        "cleanup",
        "evidence_sha256",
    }
)


# Plan §9.2 run.start fields. The writer always emits every key; a caller supplies what only it
# knows (ref, seed, contract, lock, file map, origins) and the writer measures the rest.
HEADER_KEYS = (
    "ref",
    "seed",
    "contract_sha256",
    "lock_sha256",
    "image",
    "architecture",
    "python_build",
    "sqlite_build",
    "file_map",
    "origins",
)
# A protected receipt is evidence for one exact source, contract and lock: these may not be null.
PROTECTED_HEADER_KEYS = ("ref", "contract_sha256", "lock_sha256", "file_map")
FOOTER_KEYS = ("collected", "passed", "failed", "skipped", "other")
Signer = Callable[[bytes], str]


def file_map_hash(files: dict[str, str]) -> str:
    """The combined digest of a name-to-digest file map, in the Plan §9.2 canonical form."""
    h = hashlib.sha256()
    for name in sorted(files):
        h.update(name.encode("utf-8") + b"\0" + str(files[name]).encode("ascii") + b"\n")
    return h.hexdigest()


def source_hash(root: Path, names: tuple[str, ...]) -> tuple[dict[str, str], str]:
    """Canonical Plan §9.2 source hash over sorted UTF-8 names and LF-normalized bytes."""
    files: dict[str, str] = {}
    for name in sorted(names):
        data = (root / name).read_bytes().replace(b"\r\n", b"\n")
        files[name] = hashlib.sha256(data).hexdigest()
    return files, file_map_hash(files)


def environment_header() -> dict[str, object]:
    """The run.start fields the writer can measure for itself. No host name, user or path."""
    # GitHub-hosted runner metadata has case-sensitive, mixed-case names on POSIX.
    image_os, image_version = "ImageOS", "ImageVersion"
    image = os.environ.get(image_os)
    return {
        "image": f"{image}/{os.environ.get(image_version, '')}" if image else platform.platform(terse=True),
        "architecture": platform.machine(),
        "python_build": " ".join(
            (platform.python_implementation(), platform.python_version(), platform.python_build()[0])
        ),
        "sqlite_build": sqlite3.sqlite_version,
    }


def footer_totals(counts: dict[str, int]) -> dict[str, int]:
    named = ("pass", "fail", "skipped")
    return {
        "collected": sum(counts.values()),
        "passed": counts["pass"],
        "failed": counts["fail"],
        "skipped": counts["skipped"],
        "other": sum(n for state, n in counts.items() if state not in named),
    }


PROFILE_VARS = ("MATRIX_PROFILE", "AGENT_BUS_TEST_PROFILE")


def selected_profile(env: dict[str, str] | None = None) -> str:
    """The one test-profile selector. Both spellings are read; they may not disagree."""
    source = os.environ if env is None else env
    chosen = {source[name] for name in PROFILE_VARS if source.get(name)}
    if len(chosen) > 1:
        raise ValueError("conflicting test profile selectors: " + ", ".join(PROFILE_VARS))
    profile = chosen.pop() if chosen else "public"
    if profile not in ("public", "protected"):
        raise ValueError("test profile must be public or protected")
    return profile


BINDING_KEYS = ("artifact_sha256", "head_sha", "integrated_tree_sha", "policy_sha256")
SCAN_KEYS = ("binding", "control", "entries", "findings", "scanned_objects", "v")
SCAN_CONTROL = {"clean_passed": True, "seeded_detected": True}


def scan_receipt(binding: dict[str, str], entries: int, scanned_objects: int, control: dict[str, bool]) -> dict:
    """The redacted record of a private denylist scan: counts and digests, never a denied word."""
    return {
        "v": 1,
        "binding": {key: binding[key] for key in BINDING_KEYS},
        "entries": entries,
        "scanned_objects": scanned_objects,
        "findings": 0,
        "control": dict(control),
    }


def _count(value: object) -> bool:
    return type(value) is int and value > 0


def verify_scan_receipt(path: Path, expected_binding: dict[str, str]) -> list[str]:
    """Why a denylist scan receipt is not evidence for this source, artifact and policy."""
    try:
        doc = json.loads(path.read_bytes())
    except OSError:
        return ["scan receipt missing"]
    except ValueError:
        return ["scan receipt malformed"]
    if not isinstance(doc, dict) or sorted(doc) != list(SCAN_KEYS):
        return ["scan receipt has unexpected fields"]
    errors: list[str] = []
    wanted = {key: expected_binding.get(key) for key in BINDING_KEYS}
    if doc["v"] != 1:
        errors.append("scan receipt version")
    if doc["binding"] != wanted or not all(isinstance(v, str) and v for v in wanted.values()):
        errors.append("scan receipt is bound to another source, artifact or policy")
    if not _count(doc["entries"]) or not _count(doc["scanned_objects"]):
        errors.append("scan receipt covers nothing")
    if type(doc["findings"]) is not int or doc["findings"] != 0:
        errors.append("scan receipt records findings")
    if doc["control"] != SCAN_CONTROL:
        errors.append("scan receipt control did not detect the seeded entry")
    return errors


SCHEMA_ROW_KEYS = ("fresh_v0", "initialized", "legacy")


def _schema_rows(path: Path) -> list[list[object]]:
    conn = sqlite3.connect(path)
    try:
        return [list(row) for row in conn.execute("SELECT * FROM sqlite_schema ORDER BY rowid")]
    finally:
        conn.close()


def export_schema_rows(work: Path) -> dict[str, list[list[object]]]:
    """The raw sqlite_schema rows T03 schema equality rests on, from the installed package.

    The procedure is the one tests/test_v030_schema.py::test_schema_equality_v022 runs: a v0.2.2
    shaped store, a staged fresh v0 store, then the store after initialization. The rows are
    uploaded so a trusted job recomputes the verdict instead of reading a test name.
    """
    from agent_bus_mcp import _bootstrap, _private_io, _schema
    from agent_bus_mcp.auth_server import AuthenticatedBusInstance

    work = work.resolve()
    _private_io.private(work)
    db = work / "bus.db"
    AuthenticatedBusInstance(db_path=db, mode="enforce", allow_missing_keys=True).close()
    legacy = _schema_rows(db)
    _schema.stage_fresh_v0_db(work / "empty.db")
    fresh = _schema_rows(work / "empty.db")
    _bootstrap.ensure_initialized(_bootstrap.Spec(work, "127.0.0.1:8080"), True)
    return {"legacy": legacy, "fresh_v0": fresh, "initialized": _schema_rows(db)}


def schema_rows_digest(rows: object) -> str:
    body = json.dumps(rows, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
    return hashlib.sha256(body).hexdigest()


# The search index follows bus_meta. SQLite names its own shadow tables; the rest is pinned.
_INDEX_NAMES = (
    "messages_fts", "messages_fts_data", "messages_fts_idx", "messages_fts_docsize",
    "messages_fts_config", "messages_fts_ai", "messages_fts_ad", "messages_fts_au",
)
_INDEX_SHA256 = "f38bb0e2bfd141289f63c1aecb8b8c26dbd1d20255779445e66a2d54f02f41da"


def split_index_rows(rows: list[list[object]]) -> tuple[list[list[object]], bool]:
    """Return the rows without the search index, and whether the index is absent or exact."""
    size = len(_INDEX_NAMES)
    if [row[1] for row in rows[-size:] if len(row) == 5] != list(_INDEX_NAMES):
        return rows, not any("messages_fts" in str(row) for row in rows)
    index = rows[-size:]
    own = [[*row[:3], row[4]] for row in (index[0], *index[5:])]
    tables = all(row[0] == "table" and row[2] == row[1] for row in index[:5])
    return rows[:-size], tables and schema_rows_digest(own) == _INDEX_SHA256


def verify_schema_rows(doc: object, expected_sha256: str) -> list[str]:
    """Recompute T03 schema equality from uploaded rows. Returns the reasons it does not hold."""
    if not isinstance(doc, dict) or sorted(doc) != list(SCHEMA_ROW_KEYS):
        return ["schema rows have unexpected fields"]
    if not all(isinstance(doc[key], list) and doc[key] for key in SCHEMA_ROW_KEYS):
        return ["schema rows are empty"]
    errors: list[str] = []
    legacy = doc["legacy"]
    after, index_ok = split_index_rows(doc["initialized"])
    if not index_ok:
        errors.append("search index differs from the approved one")
    if doc["fresh_v0"] != legacy:
        errors.append("fresh v0 schema differs from the legacy schema")
    if after[:-2] != legacy or len(after) != len(legacy) + 2:
        errors.append("initialization changed a legacy schema row")
    elif not isinstance(after[-2], list) or after[-2][1:2] != ["bus_meta"]:
        errors.append("initialization added an unexpected object")
    if schema_rows_digest(after) != expected_sha256:
        errors.append("initialized schema digest mismatch")
    return errors


def _utc_now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _canon_line(record: dict[str, object]) -> bytes:
    return (json.dumps(record, sort_keys=True, separators=(",", ":")) + "\n").encode("utf-8")


@dataclass
class ReceiptWriter:
    path: Path
    run_id: str
    code_sha256: str
    input_sha256: str
    phase: str
    profile: str = "public"
    header: dict[str, object] | None = None
    seq: int = 0
    _hasher: hashlib._Hash | None = None
    _counts: dict[str, int] | None = None
    _closed: bool = False

    def __post_init__(self) -> None:
        if self.profile not in ("public", "protected"):
            raise ValueError("profile must be public or protected")
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._hasher = hashlib.sha256()
        self._counts = {k: 0 for k in sorted(VALID_STATES)}
        supplied = dict(self.header or {})
        if set(supplied) - set(HEADER_KEYS):
            raise ValueError(f"unknown receipt header fields: {sorted(set(supplied) - set(HEADER_KEYS))}")
        fields = {**dict.fromkeys(HEADER_KEYS), **environment_header(), **supplied}
        start_rec: dict[str, object] = {
            **fields,
            "type": "run.start",
            "v": 1,
            "run_id": self.run_id,
            "seq": 0,
            "code_sha256": self.code_sha256,
            "input_sha256": self.input_sha256,
            "phase": self.phase,
            "profile": self.profile,
            "utc_start": _utc_now(),
        }
        self._append(start_rec, exclusive=True)

    def _append(self, record: dict[str, object], *, exclusive: bool = False) -> None:
        if self._closed:
            raise RuntimeError("receipt writer already closed")
        line = _canon_line(record)
        assert self._hasher is not None
        self._hasher.update(line)
        flags = os.O_WRONLY | (os.O_CREAT | os.O_EXCL if exclusive else os.O_APPEND) | getattr(os, "O_BINARY", 0)
        fd = os.open(str(self.path), flags, 0o600)
        try:
            os.write(fd, line)
            os.fsync(fd)
        finally:
            os.close(fd)
        self.seq += 1

    def record_case(
        self,
        *,
        case_id: str,
        os_name: str,
        state: str,
        utc_start: str,
        utc_end: str,
        expected: str,
        observed: str,
        control_result: str,
        cleanup: str,
        evidence_sha256: str,
        skip_reason: str | None = None,
    ) -> None:
        if state not in VALID_STATES:
            raise ValueError(f"invalid receipt state: {state}")
        rec: dict[str, object] = {
            "type": "case",
            "run_id": self.run_id,
            "seq": self.seq,
            "code_sha256": self.code_sha256,
            "input_sha256": self.input_sha256,
            "phase": self.phase,
            "id": case_id,
            "os": os_name,
            "state": state,
            "utc_start": utc_start,
            "utc_end": utc_end,
            "expected": expected,
            "observed": observed,
            "control_result": control_result,
            "cleanup": cleanup,
            "evidence_sha256": evidence_sha256,
        }
        if skip_reason is not None:
            rec["skip_reason"] = skip_reason
        assert self._counts is not None
        self._counts[state] += 1
        self._append(rec)

    def finish(self, *, exit_status: int, signature: str | Signer | None = None) -> str:
        """Close the receipt. A signer is called with the digest that covers run.end as well.

        The signed digest is over every earlier line plus this record without its signature, so
        the exit status, the counts and the totals are signed, not only the cases above them.
        """
        assert self._hasher is not None and self._counts is not None
        body_sha = self._hasher.hexdigest()
        end_rec: dict[str, object] = {
            "type": "run.end",
            "run_id": self.run_id,
            "seq": self.seq,
            "code_sha256": self.code_sha256,
            "input_sha256": self.input_sha256,
            "phase": self.phase,
            "utc_end": _utc_now(),
            "counts": dict(self._counts),
            **footer_totals(self._counts),
            "exit_status": exit_status,
            "receipt_sha256": body_sha,
        }
        if self.profile == "protected" and signature is not None:
            if callable(signature):
                signature = signature(signed_digest(self._hasher, end_rec))
            end_rec["signature"] = signature
        self._append(end_rec)
        self._closed = True
        return body_sha


def signed_digest(body: hashlib._Hash, end_rec: dict[str, object]) -> bytes:
    """What a protected signature covers: the body lines, then run.end minus its signature."""
    covered = body.copy()
    covered.update(_canon_line({k: v for k, v in end_rec.items() if k != "signature"}))
    return covered.digest()


def _header_errors(name: str, start: dict[str, object], profile: str) -> list[str]:
    errors: list[str] = []
    missing = [key for key in HEADER_KEYS if key not in start]
    if missing:
        errors.append(f"{name}: run.start missing fields {missing}")
    files = start.get("file_map")
    if (
        files is not None
        and (not isinstance(files, dict) or file_map_hash(files) != start.get("code_sha256"))
    ):
        errors.append(f"{name}: file_map does not reproduce code_sha256")
    if profile == "protected":
        unbound = [key for key in PROTECTED_HEADER_KEYS if not start.get(key)]
        if unbound:
            errors.append(f"{name}: protected run.start leaves {unbound} unbound")
    return errors


def _footer_errors(name: str, end: dict[str, object], counts: dict[str, int], profile: str) -> list[str]:
    errors: list[str] = []
    if end.get("counts") != counts:
        errors.append(f"{name}: footer counts mismatch")
    totals = footer_totals(counts)
    if {key: end.get(key) for key in FOOTER_KEYS} != totals:
        errors.append(f"{name}: footer totals mismatch")
    if end.get("exit_status") != 0:
        errors.append(f"{name}: non-zero exit_status={end.get('exit_status')}")
    if profile == "protected" and totals["passed"] == 0:
        errors.append(f"{name}: protected receipt has no passing case")
    return errors


def _validate_case_row(
    rec: dict[str, object],
    seen_ids: set[str],
    profile: str,
    counts: dict[str, int],
) -> list[str]:
    errors: list[str] = []
    missing = REQUIRED_CASE_KEYS - set(rec)
    if missing:
        errors.append(f"case seq {rec.get('seq')} missing keys: {sorted(missing)}")
        return errors
    cid = str(rec["id"])
    if cid in seen_ids:
        errors.append(f"duplicate case id: {cid}")
    seen_ids.add(cid)
    state = str(rec["state"])
    if state not in VALID_STATES:
        errors.append(f"case {cid}: invalid state {state}")
        return errors
    counts[state] += 1
    if state == "skipped" and profile == "public":
        reason = str(rec.get("skip_reason") or "")
        if not (
            reason.startswith(("profile=protected", "platform="))
            or reason
            in {
                "stage=pre_ga_study",
                "stage=dedicated_timing",
                "stage=staging",
                "stage=draft_publication",
                "stage=claude_cli",
            }
        ):
            errors.append(f"case {cid}: skipped on public profile without profile=protected reason")
    if rec["cleanup"] != "clean":
        errors.append(f"case {cid}: cleanup failed")
    if state in ("fail", "unknown", "missing", "deferred"):
        errors.append(f"case {cid}: failing state {state}")
    if str(rec["control_result"]) not in ("pass", "skipped:protected"):
        errors.append(f"case {cid}: control_result={rec['control_result']}")
    return errors


def verify_receipt_file(
    path: Path,
    *,
    profile: str = "public",
    expected_code_sha256: str | None = None,
) -> list[str]:
    errors: list[str] = []
    raw_lines = path.read_bytes().splitlines(keepends=True)
    if len(raw_lines) < 2:
        return [f"{path.name}: truncated receipt (< 2 lines)"]
    rows: list[dict[str, object]] = []
    for idx, raw in enumerate(raw_lines):
        if not raw.endswith(b"\n"):
            errors.append(f"{path.name}: line {idx + 1} missing trailing LF")
        try:
            obj = json.loads(raw.decode("utf-8", errors="strict"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return [f"{path.name}: malformed JSON on line {idx + 1}"]
        if not isinstance(obj, dict):
            return [f"{path.name}: non-object JSON on line {idx + 1}"]
        rows.append(obj)
    start, end = rows[0], rows[-1]
    if start.get("type") != "run.start" or end.get("type") != "run.end":
        return [f"{path.name}: missing run.start or run.end boundary"]
    run_id = start.get("run_id")
    code_sha = start.get("code_sha256")
    input_sha = start.get("input_sha256")
    phase = start.get("phase")
    if expected_code_sha256 and code_sha != expected_code_sha256:
        errors.append(f"{path.name}: code_sha256 mismatch")
    hasher = hashlib.sha256()
    seen_ids: set[str] = set()
    counts = {k: 0 for k in sorted(VALID_STATES)}
    for idx, (raw, rec) in enumerate(zip(raw_lines, rows, strict=True)):
        if rec.get("seq") != idx:
            errors.append(f"{path.name}: sequence gap at line {idx + 1}")
        if (
            rec.get("run_id") != run_id
            or rec.get("code_sha256") != code_sha
            or rec.get("input_sha256") != input_sha
            or rec.get("phase") != phase
        ):
            errors.append(f"{path.name}: mixed run metadata at seq {idx}")
        if idx < len(rows) - 1:
            hasher.update(raw)
        if 0 < idx < len(rows) - 1:
            if rec.get("type") != "case":
                errors.append(f"{path.name}: unexpected record type at seq {idx}")
            else:
                errors.extend(_validate_case_row(rec, seen_ids, profile, counts))
    if end.get("receipt_sha256") != hasher.hexdigest():
        errors.append(f"{path.name}: receipt_sha256 digest mismatch")
    errors.extend(_header_errors(path.name, start, profile))
    errors.extend(_footer_errors(path.name, end, counts, profile))
    if not seen_ids or start.get("profile") != profile:
        errors.append("empty receipt or wrong profile")
    errors.extend(_signature_errors(profile, end, hasher))
    return errors


def _signature_errors(profile, end, hasher):
    errors = []
    if profile == "protected" and end.get("signature"):
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        try:
            key = bytes.fromhex(os.environ["RECEIPT_PUBLIC_KEY"])
            covered = signed_digest(hasher, end)
            Ed25519PublicKey.from_public_bytes(key).verify(bytes.fromhex(end["signature"]), covered)
        except (KeyError, TypeError, ValueError, InvalidSignature):
            errors.append("receipt signature invalid")
    if profile == "protected" and not end.get("signature"):
        errors.append("protected profile requires signature")
    return errors


def new_run_id() -> str:
    return uuid.uuid4().hex


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Verify v1.1.0 JSONL receipts.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_ver = sub.add_parser("verify")
    p_ver.add_argument("--dir", required=True, help="Directory tree containing *.jsonl receipts.")
    p_ver.add_argument("--profile", choices=("public", "protected"), default="public")
    p_ver.add_argument("--rev")
    p_ver.add_argument("--code-sha256", default=None)
    p_rows = sub.add_parser("schema-rows", help="Export the raw T03 schema rows for recomputation.")
    p_rows.add_argument("--work", required=True, type=Path)
    p_rows.add_argument("--out", required=True, type=Path)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    if args.cmd == "schema-rows":
        body = json.dumps(export_schema_rows(args.work), sort_keys=True, separators=(",", ":"))
        with args.out.open("x", encoding="utf-8") as fp:
            fp.write(body)
        return 0
    if args.rev:
        root = Path(__file__).resolve().parents[1]
        subprocess.run(["git", "diff", "--exit-code", args.rev, "--"], cwd=root, check=True)
        names = subprocess.check_output(["git", "ls-tree", "-rz", "--name-only", args.rev], cwd=root)
        args.code_sha256 = source_hash(root, tuple(names.decode().split(chr(0))[:-1]))[1]
    target = Path(args.dir)
    files = sorted(p for p in target.rglob("*.jsonl") if p.is_file()) if target.is_dir() else []
    if not files:
        sys.stderr.write("receipts: no .jsonl receipts found\n")
        return 2
    errors: list[str] = []
    for path in files:
        errors.extend(verify_receipt_file(path, profile=args.profile, expected_code_sha256=args.code_sha256))
    print(json.dumps({"v": 1, "files": len(files), "ok": not errors, "errors": errors}))
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
