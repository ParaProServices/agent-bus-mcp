# SPDX-License-Identifier: Apache-2.0
"""Bounded, non-extracting archive and member validator for privacy and release checks."""

from __future__ import annotations

import gzip
import io
import os
import posixpath
import stat
import struct
import tarfile
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol


class _BytesReader(Protocol):
    def read(self, size: int = -1, /) -> bytes: ...

MAX_DEPTH = 4
MAX_MEMBERS = 20_000
MAX_EXPANDED_BYTES = 256 * 1024 * 1024
ARCHIVE_EXTS = (".whl", ".zip", ".tar.gz", ".tgz", ".tar", ".gz")
ALLOWED_TEXT_EXTS = frozenset(
    {
        ".py",
        ".pyi",
        ".md",
        ".rst",
        ".txt",
        ".toml",
        ".json",
        ".jsonl",
        ".yml",
        ".yaml",
        ".cff",
        ".cfg",
        ".ini",
        ".sh",
        ".ps1",
        ".lock",
        ".in",
        ".csv",
        ".xml",
        ".html",
        ".css",
        ".js",
    }
)
ALLOWED_TEXT_NAMES = frozenset(
    {
        "METADATA",
        "PKG-INFO",
        "WHEEL",
        "RECORD",
        "LICENSE",
        "NOTICE",
        "README",
        "SHA256SUMS",
        "top_level.txt",
        "entry_points.txt",
        "direct_url.json",
        "REQUESTED",
        "INSTALLER",
        ".gitignore",
        ".gitattributes",
    }
)


class ArchiveValidationError(ValueError):
    """Archive safety, format, or budget violation."""


@dataclass
class ArchiveBudget:
    max_depth: int = MAX_DEPTH
    max_members: int = MAX_MEMBERS
    max_bytes: int = MAX_EXPANDED_BYTES
    members_seen: int = 0
    bytes_seen: int = 0
    entries: list[tuple[str, bytes]] = field(default_factory=list)

    def count_member(self, size: int) -> None:
        self.members_seen += 1
        if self.members_seen > self.max_members:
            raise ArchiveValidationError("archive member count budget exceeded")
        self.bytes_seen += size
        if self.bytes_seen > self.max_bytes:
            raise ArchiveValidationError("archive expanded byte budget exceeded")


def normalize_member_path(raw_name: str) -> str:
    if "\0" in raw_name or "\r" in raw_name or "\n" in raw_name:
        raise ArchiveValidationError("control character in archive member name")
    if "\\" in raw_name or raw_name.startswith("/"):
        raise ArchiveValidationError("backslash or absolute archive member path")
    if len(raw_name) >= 2 and raw_name[1] == ":" and raw_name[0].isalpha():
        raise ArchiveValidationError("drive-prefixed archive member path")
    parts = [p for p in raw_name.split("/") if p]
    if any(p in (".", "..") for p in parts):
        raise ArchiveValidationError("dot or parent traversal in archive member path")
    norm = posixpath.normpath("/".join(parts))
    if not norm or norm == "." or norm.startswith("../") or norm == "..":
        raise ArchiveValidationError("unsafe normalized archive member path")
    return norm


def _is_archive_name(name: str) -> bool:
    low = name.lower()
    return any(low.endswith(ext) for ext in ARCHIVE_EXTS)


def _is_allowed_text(name: str, data: bytes) -> bool:
    base = posixpath.basename(name)
    ext = posixpath.splitext(base)[1].lower()
    if b"\x00" in data:
        return False
    try:
        data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return False
    return base in ALLOWED_TEXT_NAMES or ext in ALLOWED_TEXT_EXTS or ext == ""


def _read_bounded(stream: _BytesReader, limit: int) -> bytes:
    chunks: list[bytes] = []
    total = 0
    while True:
        chunk = stream.read(min(65536, limit - total + 1))
        if not chunk:
            break
        total += len(chunk)
        if total > limit:
            raise ArchiveValidationError("archive expanded byte budget exceeded")
        chunks.append(chunk)
    return b"".join(chunks)


def _validate_gzip_bytes(raw: bytes, limit: int) -> bytes:
    if len(raw) < 18 or raw[:2] != b"\x1f\x8b":
        raise ArchiveValidationError("invalid or truncated gzip header")
    try:
        with gzip.GzipFile(fileobj=io.BytesIO(raw), mode="rb") as gz:
            data = _read_bounded(gz, limit)
    except (OSError, EOFError, struct.error, ValueError) as exc:
        raise ArchiveValidationError("malformed or truncated gzip stream") from exc
    return data


def _zip_member_is_special(info: zipfile.ZipInfo) -> bool:
    mode = info.external_attr >> 16
    if mode == 0:
        return False
    ftype = stat.S_IFMT(mode)
    return ftype not in (0, stat.S_IFREG, stat.S_IFDIR)


def _inspect_zip(raw: bytes, prefix: str, depth: int, budget: ArchiveBudget) -> None:
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw), "r")
    except (zipfile.BadZipFile, OSError, ValueError) as exc:
        raise ArchiveValidationError("malformed zip archive") from exc
    seen: set[str] = set()
    with zf:
        for info in zf.infolist():
            if info.is_dir():
                if info.filename.rstrip("/"):
                    normalize_member_path(info.filename.rstrip("/"))
                continue
            if _zip_member_is_special(info):
                raise ArchiveValidationError("special file or link inside zip archive")
            norm = normalize_member_path(info.filename)
            if norm in seen:
                raise ArchiveValidationError("duplicate normalized member in zip archive")
            seen.add(norm)
            rem = budget.max_bytes - budget.bytes_seen
            try:
                with zf.open(info, "r") as fh:
                    data = _read_bounded(fh, rem)
            except (zipfile.BadZipFile, OSError, RuntimeError, ValueError) as exc:
                raise ArchiveValidationError("corrupt zip member payload") from exc
            _handle_member(f"{prefix}/{norm}", norm, data, depth, budget)


def _inspect_tar(raw: bytes, prefix: str, depth: int, budget: ArchiveBudget) -> None:
    seen: set[str] = set()
    try:
        with tarfile.open(fileobj=io.BytesIO(raw), mode="r:") as tf:
            for member in tf.getmembers():
                if member.isdir():
                    if member.name.rstrip("/"):
                        normalize_member_path(member.name.rstrip("/"))
                    continue
                if not member.isreg() or member.issym() or member.islnk():
                    raise ArchiveValidationError("link or special file inside tar archive")
                norm = normalize_member_path(member.name)
                if norm in seen:
                    raise ArchiveValidationError("duplicate normalized member in tar archive")
                seen.add(norm)
                extracted = tf.extractfile(member)
                if extracted is None:
                    raise ArchiveValidationError("unreadable tar member")
                rem = budget.max_bytes - budget.bytes_seen
                data = _read_bounded(extracted, rem)
                if len(data) != member.size:
                    raise ArchiveValidationError("truncated tar member")
                _handle_member(f"{prefix}/{norm}", norm, data, depth, budget)
    except (tarfile.TarError, OSError, EOFError) as exc:
        raise ArchiveValidationError("malformed tar archive") from exc


def _handle_member(
    logical_path: str,
    norm_name: str,
    data: bytes,
    depth: int,
    budget: ArchiveBudget,
) -> None:
    budget.count_member(len(data))
    if _is_archive_name(norm_name):
        inspect_archive_bytes(norm_name, data, prefix=logical_path, depth=depth + 1, budget=budget)
        return
    if not _is_allowed_text(norm_name, data):
        raise ArchiveValidationError("unknown or non-UTF-8 binary member in archive")
    budget.entries.append((logical_path, data))


def inspect_archive_bytes(
    name: str,
    raw: bytes,
    *,
    prefix: str = "",
    depth: int = 0,
    budget: ArchiveBudget | None = None,
) -> list[tuple[str, bytes]]:
    b = budget if budget is not None else ArchiveBudget()
    if depth > b.max_depth:
        raise ArchiveValidationError("archive nesting depth budget exceeded")
    label = prefix or posixpath.basename(name)
    low = name.lower()
    if low.endswith((".zip", ".whl")):
        _inspect_zip(raw, label, depth, b)
    elif low.endswith((".tar.gz", ".tgz")):
        inner = _validate_gzip_bytes(raw, b.max_bytes - b.bytes_seen)
        _inspect_tar(inner, label, depth, b)
    elif low.endswith(".tar"):
        _inspect_tar(raw, label, depth, b)
    elif low.endswith(".gz"):
        inner = _validate_gzip_bytes(raw, b.max_bytes - b.bytes_seen)
        inner_name = name[:-3] or "payload.txt"
        _handle_member(f"{label}/{inner_name}", normalize_member_path(inner_name), inner, depth, b)
    else:
        raise ArchiveValidationError("unsupported archive extension")
    return b.entries


def inspect_archive_file(path: Path) -> list[tuple[str, bytes]]:
    if not path.is_file() or path.is_symlink():
        raise ArchiveValidationError("archive path missing or symlink")
    if os.path.getsize(path) > MAX_EXPANDED_BYTES:
        raise ArchiveValidationError("archive raw size exceeds budget")
    return inspect_archive_bytes(path.name, path.read_bytes())
