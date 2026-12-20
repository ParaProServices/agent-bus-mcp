# SPDX-License-Identifier: Apache-2.0
"""Tamper-evident JSONL receipt writer and verifier (Plan §9.2 + W-F2 source_hash)."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import subprocess
import sys
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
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


def source_hash(root: Path, names: tuple[str, ...]) -> tuple[dict[str, str], str]:
    """Canonical Plan §9.2 source hash over sorted UTF-8 names and LF-normalized bytes."""
    h = hashlib.sha256()
    files: dict[str, str] = {}
    for name in sorted(names):
        data = (root / name).read_bytes().replace(b"\r\n", b"\n")
        files[name] = hashlib.sha256(data).hexdigest()
        h.update(name.encode("utf-8") + b"\0" + files[name].encode("ascii") + b"\n")
    return files, h.hexdigest()


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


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
        start_rec: dict[str, object] = {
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

    def finish(self, *, exit_status: int, signature: str | None = None) -> str:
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
            "exit_status": exit_status,
            "receipt_sha256": body_sha,
        }
        if self.profile == "protected" and signature is not None:
            end_rec["signature"] = signature
        self._append(end_rec)
        self._closed = True
        return body_sha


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
            or reason in {"stage=pre_ga_study", "stage=dedicated_timing", "stage=staging", "stage=draft_publication"}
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
    if end.get("counts") != counts:
        errors.append(f"{path.name}: footer counts mismatch")
    if end.get("exit_status") != 0:
        errors.append(f"{path.name}: non-zero exit_status={end.get('exit_status')}")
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
            Ed25519PublicKey.from_public_bytes(key).verify(bytes.fromhex(end["signature"]), hasher.digest())
        except (KeyError, TypeError, ValueError, InvalidSignature):
            errors.append("receipt signature invalid")
    if profile == "protected" and not end.get("signature"):
        errors.append("protected profile requires signature")
    return errors


def new_run_id() -> str:
    return uuid.uuid4().hex


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Verify v0.3.0 JSONL receipts.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_ver = sub.add_parser("verify")
    p_ver.add_argument("--dir", required=True, help="Directory containing *.jsonl receipts.")
    p_ver.add_argument("--profile", choices=("public", "protected"), default="public")
    p_ver.add_argument("--rev")
    p_ver.add_argument("--code-sha256", default=None)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    if args.rev:
        root = Path(__file__).resolve().parents[1]
        subprocess.run(["git", "diff", "--exit-code", args.rev, "--"], cwd=root, check=True)
        names = subprocess.check_output(["git", "ls-tree", "-rz", "--name-only", args.rev], cwd=root)
        args.code_sha256 = source_hash(root, tuple(names.decode().split(chr(0))[:-1]))[1]
    target = Path(args.dir)
    files = sorted(target.glob("*.jsonl")) if target.is_dir() else []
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
