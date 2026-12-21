# SPDX-License-Identifier: Apache-2.0
"""Generate and verify reproducible Git-blob SHA256SUMS manifests."""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import subprocess
import sys
import tempfile
from pathlib import Path

HEADER = "# Git blobs only. Release payloads use a detached manifest.\n"
VALID_MODES = frozenset({"100644", "100755"})
ENTRY_RE = re.compile(r"^([0-9a-f]{64})  (.+)$")
MANIFEST_NAME = "SHA256SUMS"


class ManifestError(RuntimeError):
    """Malformed, unreadable, or unsupported manifest/repository input (exit 2)."""


def _git_bytes(repo: Path, *args: str) -> bytes:
    proc = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        raise ManifestError(f"git {' '.join(args)} failed (rc={proc.returncode})")
    return proc.stdout


def _validate_path(raw_path: bytes) -> str:
    try:
        path = raw_path.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise ManifestError("non-UTF-8 tracked path") from exc
    if "\r" in path or "\n" in path or "\0" in path or not path:
        raise ManifestError("control character or empty tracked path")
    return path


def _iter_index_entries(repo: Path) -> list[tuple[str, str]]:
    raw = _git_bytes(repo, "ls-files", "--stage", "-z")
    seen: set[str] = set()
    entries: list[tuple[str, str]] = []
    for rec in raw.split(b"\0"):
        if not rec:
            continue
        meta_b, sep, path_b = rec.partition(b"\t")
        if not sep:
            raise ManifestError("malformed git ls-files record")
        parts = meta_b.decode("ascii").split()
        if len(parts) != 3:
            raise ManifestError("malformed git index metadata")
        mode, oid, stage = parts
        if stage != "0":
            raise ManifestError(f"unmerged index entry at stage {stage}")
        if mode not in VALID_MODES:
            raise ManifestError(f"unsupported tracked git mode {mode}")
        path = _validate_path(path_b)
        if path in seen:
            raise ManifestError(f"duplicate tracked path: {path}")
        seen.add(path)
        if path == MANIFEST_NAME:
            continue
        entries.append((path, oid))
    entries.sort(key=lambda item: item[0].encode("utf-8"))
    return entries


def _iter_tree_entries(repo: Path, rev: str) -> list[tuple[str, str]]:
    raw = _git_bytes(repo, "ls-tree", "-rz", "--full-tree", rev)
    seen: set[str] = set()
    entries: list[tuple[str, str]] = []
    for rec in raw.split(b"\0"):
        if not rec:
            continue
        meta_b, sep, path_b = rec.partition(b"\t")
        if not sep:
            raise ManifestError("malformed git ls-tree record")
        parts = meta_b.decode("ascii").split()
        if len(parts) != 3:
            raise ManifestError("malformed git tree metadata")
        mode, obj_type, oid = parts
        if obj_type != "blob" or mode not in VALID_MODES:
            raise ManifestError(f"unsupported git object {obj_type}/{mode}")
        path = _validate_path(path_b)
        if path in seen:
            raise ManifestError(f"duplicate tracked path: {path}")
        seen.add(path)
        if path == MANIFEST_NAME:
            continue
        entries.append((path, oid))
    entries.sort(key=lambda item: item[0].encode("utf-8"))
    return entries


def _hash_oids(repo: Path, entries: list[tuple[str, str]]) -> bytes:
    lines = [HEADER]
    for path, oid in entries:
        blob = _git_bytes(repo, "cat-file", "blob", oid)
        digest = hashlib.sha256(blob).hexdigest()
        lines.append(f"{digest}  {path}\n")
    return "".join(lines).encode("utf-8")


def build_manifest(repo: Path, *, index: bool, rev: str = "HEAD") -> bytes:
    entries = _iter_index_entries(repo) if index else _iter_tree_entries(repo, rev)
    if not entries:
        raise ManifestError("no tracked regular files found")
    return _hash_oids(repo, entries)


def _validate_manifest_syntax(raw: bytes) -> tuple[bool, str]:
    if raw.startswith(b"\xef\xbb\xbf") or b"\r" in raw:
        return False, "manifest has BOM or CR line endings"
    try:
        text = raw.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return False, "manifest is not valid UTF-8"
    lines = text.splitlines(keepends=True)
    if not lines or lines[0] != HEADER:
        return False, "missing or invalid manifest header"
    seen: set[str] = set()
    for idx, line in enumerate(lines[1:], start=2):
        if not line.endswith("\n"):
            return False, f"line {idx} missing trailing LF"
        m = ENTRY_RE.match(line[:-1])
        if not m:
            return False, f"malformed entry on line {idx}"
        path = m.group(2)
        if path in seen:
            return False, f"duplicate manifest path on line {idx}"
        seen.add(path)
    return True, ""


def _atomic_write(target: Path, data: bytes) -> None:
    fd, tmp_name = tempfile.mkstemp(prefix=".sha256sums.", dir=str(target.parent))
    tmp_path = Path(tmp_name)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, target)
    except BaseException:
        if tmp_path.exists():
            tmp_path.unlink()
        raise


def write_manifest(repo: Path) -> bytes:
    expected = build_manifest(repo, index=True)
    _atomic_write(repo / MANIFEST_NAME, expected)
    return expected


def check_manifest(repo: Path, *, index: bool, rev: str = "HEAD") -> tuple[int, str]:
    expected = build_manifest(repo, index=index, rev=rev)
    if index:
        actual = _git_bytes(repo, "show", f":{MANIFEST_NAME}")
    else:
        actual = _git_bytes(repo, "show", f"{rev}:{MANIFEST_NAME}")
    ok_syntax, err = _validate_manifest_syntax(actual)
    if not ok_syntax:
        return 2, err
    if f"  {MANIFEST_NAME}\n".encode("utf-8") in actual:
        return 1, "manifest contains self entry"
    if actual != expected:
        return 1, "manifest mismatch against tracked git blobs"
    return 0, "ok"


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Generate or verify Git-blob SHA256SUMS.")
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--write", action="store_true", help="Write SHA256SUMS from staged index.")
    mode.add_argument("--check", action="store_true", help="Verify SHA256SUMS against blobs.")
    src = parser.add_mutually_exclusive_group()
    src.add_argument("--index", action="store_true", help="Check staged index blobs and manifest.")
    src.add_argument("--rev", default="HEAD", help="Git revision to verify (default: HEAD).")
    parser.add_argument("--repo", default=".", help="Git repository root.")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    repo = Path(args.repo).resolve()
    try:
        if args.write:
            write_manifest(repo)
            return 0
        rc, msg = check_manifest(repo, index=bool(args.index), rev=args.rev)
        if rc != 0:
            sys.stderr.write(f"gen_sha256sums: {msg}\n")
        return rc
    except ManifestError as exc:
        sys.stderr.write(f"gen_sha256sums: {exc}\n")
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
