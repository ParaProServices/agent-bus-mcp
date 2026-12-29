# SPDX-License-Identifier: Apache-2.0
"""Installed distribution, RECORD, launcher, and collision identity verification."""

from __future__ import annotations

import base64
import csv
import hashlib
import hmac
import importlib.metadata as importlib_metadata
import io
import json
import os
import re
import sys
import sysconfig
import tomllib
from collections.abc import Iterable
from pathlib import Path
from typing import Any

from . import __file__ as _PKG_FILE
from . import __version__ as _PKG_VERSION
from ._errors import ManagedError

__all__ = ["CANONICAL_SCRIPT", "COLLISION_SCRIPTS", "DIST_NAME", "EXPECTED_SCRIPTS", "guard"]

_REFUSED = 2

DIST_NAME = "agent-bus-server"
CANONICAL_SCRIPT = "agent-bus-server"
COLLISION_SCRIPTS = ("agent-bus", "agent-bus-mcp", "agent-bus-server")
FOREIGN_DIST_NAMES = frozenset({"agent-bus", "agent-bus-mcp"})
EXPECTED_SCRIPTS = {
    "agent-bus-mcp": "agent_bus_mcp.server:main",
    "agent-bus-admin": "agent_bus_mcp.auth_admin:main",
    "agent-bus-auth-admin": "agent_bus_mcp.auth_admin:main",
    "agent-bus-exit-wake": "agent_bus_mcp.exit_wake:main",
    "agent-bus-poller": "agent_bus_mcp.poller:main",
    "agent-bus-web": "agent_bus_mcp.web_view:main",
    "agent-bus-server": "agent_bus_mcp.cli:main",
}
_PEP503_RE = re.compile(r"[-_.]+")


def _norm_name(name: str) -> str:
    return _PEP503_RE.sub("-", (name or "").strip()).lower()


def _norm_path(path: Path) -> str:
    return os.path.normcase(os.path.realpath(str(path)))


def _pathext_suffixes() -> tuple[str, ...]:
    if os.name != "nt":
        return ("",)
    raw = os.environ.get("PATHEXT", ".EXE;.CMD;.BAT;.COM")
    exts = [e.strip().lower() for e in raw.split(";") if e.strip()]
    return tuple(dict.fromkeys([".exe", *exts, ""]))


def _is_runnable(path: Path) -> bool:
    try:
        return path.is_file() and (os.name == "nt" or os.access(path, os.X_OK))
    except OSError:
        return False


def _file_digests(path: Path) -> tuple[str, str, int]:
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise ManagedError("identity_read_failed", _REFUSED) from exc
    raw = hashlib.sha256(data).digest()
    return base64.urlsafe_b64encode(raw).decode("ascii").rstrip("="), raw.hex(), len(data)


def _dist_name(dist: Any) -> str:
    meta = getattr(dist, "metadata", None)
    return "" if meta is None else _norm_name(str(meta.get("Name", "") if hasattr(meta, "get") else meta["Name"]))


def _console_scripts(dist: Any) -> dict[str, str]:
    return {str(ep.name): str(ep.value) for ep in getattr(dist, "entry_points", ()) if getattr(ep, "group", None) == "console_scripts"}


def _record_has_own_pkg(dist: Any) -> bool:
    text = dist.read_text("RECORD")
    return bool(text and any(row and row[0].replace("\\", "/").startswith("agent_bus_mcp/") for row in csv.reader(text.splitlines())))


def _select_distribution(dists: Iterable[Any], expected_version: str) -> Any:
    matches: list[tuple[Any, dict[str, str]]] = []
    for dist in dists:
        name, scripts = _dist_name(dist), _console_scripts(dist)
        if name == DIST_NAME:
            matches.append((dist, scripts))
        elif name in FOREIGN_DIST_NAMES or any(s in scripts for s in COLLISION_SCRIPTS):
            raise ManagedError("script_collision", _REFUSED)
        elif _record_has_own_pkg(dist):
            raise ManagedError("package_collision", _REFUSED)
    if len(matches) != 1:
        raise ManagedError("distribution_unverified", _REFUSED)
    dist, scripts = matches[0]
    if str(getattr(dist, "version", "")) != expected_version:
        raise ManagedError("version_mismatch", _REFUSED)
    if any(scripts.get(s) != t for s, t in EXPECTED_SCRIPTS.items()):
        raise ManagedError("entrypoint_mismatch", _REFUSED)
    return dist


def _parse_record(dist: Any) -> dict[str, tuple[str, str, int | None]]:
    text = dist.read_text("RECORD")
    if not text:
        raise ManagedError("record_missing", _REFUSED)
    out: dict[str, tuple[str, str, int | None]] = {}
    for row in csv.reader(text.splitlines()):
        if not row or not row[0].strip():
            continue
        spec = row[1].strip() if len(row) > 1 else ""
        size_raw = row[2].strip() if len(row) > 2 else ""
        algo, digest = spec.split("=", 1) if "=" in spec else ("", "")
        out[_norm_path(Path(str(dist.locate_file(row[0].strip()))))] = (
            algo.lower(), digest, int(size_raw) if size_raw.isdigit() else None,
        )
    if not out:
        raise ManagedError("record_missing", _REFUSED)
    return out


def _verify_sources(record: dict[str, tuple[str, str, int | None]], paths: Iterable[Path]) -> None:
    for path in paths:
        entry = record.get(_norm_path(path))
        if entry is None:
            raise ManagedError("record_unowned", _REFUSED)
        algo, expected, expected_size = entry
        if algo != "sha256" or not expected:
            raise ManagedError("record_digest_missing", _REFUSED)
        actual_b64u, _, actual_size = _file_digests(path)
        if not hmac.compare_digest(actual_b64u, expected) or (expected_size is not None and actual_size != expected_size):
            raise ManagedError("record_mismatch", _REFUSED)


def _verified_projection(dist, record):
    rows = []
    paths = []
    for row in csv.reader(dist.read_text("RECORD").splitlines()):
        if not row:
            continue
        name = row[0].replace("\\", "/")
        parent, _, leaf = name.partition("/")
        owned = parent == "agent_bus_mcp" and not name.endswith(".pyc")
        metadata = parent.endswith(".dist-info") and leaf in {"METADATA", "WHEEL", "entry_points.txt"}
        if owned or metadata:
            path = Path(str(dist.locate_file(row[0])))
            paths.append(path)
            algo, digest, size = record[_norm_path(path)]
            rows.append((name, f"{algo}={digest}", size))
    _verify_sources(record, paths)
    output = io.StringIO(newline="")
    csv.writer(output, lineterminator="\n").writerows(sorted(rows))
    return hashlib.sha256(output.getvalue().encode("utf-8")).hexdigest(), len(paths)


def _record_projection(dist, record):
    return _verified_projection(dist, record)[0]


def installed_record_witness():
    """Verify installed package files and bind them to this interpreter's loaded package."""
    dist = _select_distribution(importlib_metadata.distributions(), _PKG_VERSION)
    record = _parse_record(dist)
    _verify_sources(record, [Path(__file__), Path(str(sys.modules[__package__].__file__))])
    return _verified_projection(dist, record)


def _find_owned_launcher(script_dir: Path, record: dict[str, tuple[str, str, int | None]]) -> Path:
    for suffix in _pathext_suffixes():
        candidate = script_dir / f"{CANONICAL_SCRIPT}{suffix}"
        if _is_runnable(candidate) and _norm_path(candidate) in record:
            return candidate.resolve()
    raise ManagedError("launcher_unverified", _REFUSED)


def _pipx_owns(launcher):
    receipt = launcher.parent.parent / "pipx_metadata.json"
    try:
        if receipt.is_symlink() or not receipt.is_file():
            return False
        with receipt.open("rb") as stream:
            raw = stream.read(65537)
        if len(raw) > 65536:
            return False
        main = json.loads(raw)["main_package"]
        apps, app_paths = main["apps"], main["app_paths"]
        if not (isinstance(apps, list) and isinstance(app_paths, list)):
            return False
        names = {os.path.normcase(launcher.name)}
        if launcher.suffix and launcher.suffix.lower() in _pathext_suffixes():
            names.add(os.path.normcase(launcher.stem))
        target = _norm_path(launcher)
        return (
            main["package"] == DIST_NAME and main["include_apps"] is True
            and any(isinstance(app, str) and os.path.normcase(app) in names for app in apps)
            and any(
                isinstance(row, dict) and isinstance(row.get("__Path__"), str)
                and Path(row["__Path__"]).is_absolute()
                and _norm_path(Path(row["__Path__"])) == target
                for row in app_paths
            )
        )
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        return False


def _verify_launcher(launcher, record):
    """pipx can append -E to the recorded shebang after installing a wheel."""
    try:
        _verify_sources(record, [launcher])
    except ManagedError as exc:
        if exc.code != "record_mismatch" or os.name == "nt" or not _pipx_owns(launcher):
            raise
        first, _, body = launcher.read_bytes().partition(b"\n")
        if not first.startswith(b"#!") or not first.endswith(b" -E"):
            raise
        original = first[:-3] + b"\n" + body
        digest = base64.urlsafe_b64encode(hashlib.sha256(original).digest()).decode().rstrip("=")
        if record[_norm_path(launcher)] != ("sha256", digest, len(original)):
            raise


def _expand_dir(raw):
    try:
        return Path(raw).expanduser()
    except (RuntimeError, OSError, ValueError):
        return None


def _pipx_launcher_alias(launcher, record, extra_dirs=()):
    """Windows pipx copies executables when it cannot expose a symlink."""
    if ".exe" not in _pathext_suffixes() or not _pipx_owns(launcher):
        return {}
    configured = os.environ.get("PIPX_BIN_DIR")
    raw_dirs = [
        configured or "~/.local/bin",
        launcher.parent,
        *(d for d in extra_dirs if d is not None),
    ]
    launcher_norm = _norm_path(launcher)
    expected = record[launcher_norm]
    aliases = {}
    seen = set()
    for raw in raw_dirs:
        directory = _expand_dir(raw)
        if directory is None or not directory.is_absolute():
            continue
        alias = directory / launcher.name
        norm = _norm_path(alias)
        if norm in seen or norm == launcher_norm:
            continue
        seen.add(norm)
        if alias.is_file() and not alias.is_symlink():
            digest, _, size = _file_digests(alias)
            if expected == ("sha256", digest, size):
                aliases[norm] = launcher_norm
    return aliases


def _resolve_argv0(argv0: str, path_dirs: list[Path]) -> Path | None:
    raw = (argv0 or "").strip()
    if not raw:
        return None
    has_sep = any(sep in raw for sep in ("/", "\\")) or (len(raw) >= 2 and raw[1] == ":")
    suffixes = _pathext_suffixes()
    candidates = [Path(raw + s) for s in ("", *suffixes)] if has_sep else [d / f"{raw}{s}" for d in path_dirs for s in suffixes]
    return next((c.resolve() for c in candidates if _is_runnable(c)), None)


def _scan_path_collisions(
    path_dirs: list[Path], record: dict[str, tuple[str, str, int | None]], launcher_norm: str,
    aliases: dict[str, str],
) -> tuple[list[str], bool]:
    warnings: list[str] = []
    shadowed = seen_canonical = False
    suffixes = _pathext_suffixes()
    for directory in path_dirs:
        if not directory.is_dir():
            continue
        for name in COLLISION_SCRIPTS:
            for suffix in suffixes:
                cand = directory / f"{name}{suffix}"
                if not _is_runnable(cand):
                    continue
                norm = _norm_path(cand)
                norm = aliases.get(norm, norm)
                if norm == launcher_norm:
                    seen_canonical = True
                elif norm not in record:
                    tag = f"foreign_path:{name}"
                    if tag not in warnings:
                        warnings.append(tag)
                    shadowed = shadowed or (name == CANONICAL_SCRIPT and not seen_canonical)
    return warnings, shadowed


def _uv_launcher_aliases(dist, launcher, record):
    """Verify persistent uv entry point copies against their installed RECORD entries."""
    receipt_path = launcher.parent.parent / "uv-receipt.toml"
    try:
        if (dist.read_text("INSTALLER") or "").strip() != "uv" or receipt_path.is_symlink():
            return {}
        with receipt_path.open("rb") as receipt:
            raw = receipt.read(65537)
        if len(raw) > 65536:
            return {}
        entrypoints = tomllib.loads(raw.decode("utf-8"))["tool"]["entrypoints"]
    except (OSError, ValueError, KeyError, TypeError):
        return {}
    if not isinstance(entrypoints, list):
        return {}
    aliases = {}
    for item in entrypoints:
        if not isinstance(item, dict) or item.get("name") not in COLLISION_SCRIPTS or item.get("from") != DIST_NAME:
            continue
        raw_path = item.get("install-path")
        if not isinstance(raw_path, str):
            continue
        alias = Path(raw_path)
        original = launcher.parent / alias.name
        if not alias.is_absolute() or alias.stem.casefold() != item["name"] or not _is_runnable(alias):
            continue
        try:
            _verify_sources(record, (original,))
            spec, digest, size = record[_norm_path(original)]
            actual, _, length = _file_digests(alias)
            if spec == "sha256" and hmac.compare_digest(actual, digest) and (size is None or length == size):
                aliases[_norm_path(alias)] = _norm_path(original)
        except ManagedError:
            continue
    return aliases


def _collect_sources(pkg_path: Path, cli_path: Path, *, include_loaded: bool) -> list[Path]:
    seen: dict[str, Path] = {}
    candidates: list[Path] = [pkg_path, cli_path]
    if pkg_path.parent.is_dir():
        candidates.extend(sorted(pkg_path.parent.glob("*.py")))
    if include_loaded:
        for name, mod in list(sys.modules.items()):
            if name == "agent_bus_mcp" or name.startswith("agent_bus_mcp."):
                mod_file = getattr(mod, "__file__", None)
                if isinstance(mod_file, str) and mod_file.endswith(".py"):
                    candidates.append(Path(mod_file))
    for path in candidates:
        seen.setdefault(_norm_path(path), path)
    return list(seen.values())


def guard(
    argv0: str | None = None, *, path_env: str | None = None, distributions: Iterable[Any] | None = None,
    script_dir: Path | None = None, package_file: Path | None = None, cli_file: Path | None = None,
    expected_version: str = _PKG_VERSION, allow_uv_launcher: bool = False,
) -> dict[str, Any]:
    """Verify installed distribution, wheel RECORD hashes, launcher ownership, and PATH collisions."""
    dists = list(distributions) if distributions is not None else list(importlib_metadata.distributions())
    dist = _select_distribution(dists, expected_version)
    record = _parse_record(dist)
    pkg_path = Path(package_file) if package_file is not None else Path(_PKG_FILE)
    cli_path = Path(cli_file) if cli_file is not None else (pkg_path.parent / "cli.py")
    _verify_sources(record, _collect_sources(pkg_path, cli_path, include_loaded=package_file is None))
    launcher = _find_owned_launcher(Path(script_dir) if script_dir is not None else Path(sysconfig.get_path("scripts") or ""), record)
    _verify_launcher(launcher, record)
    launcher_norm = _norm_path(launcher)
    path_dirs = [Path(p) for p in (os.environ.get("PATH", "") if path_env is None else path_env).split(os.pathsep) if p]
    invoked = sys.argv[0] if argv0 is None else argv0
    invoked_check = bool(invoked and _norm_path(Path(invoked)) != _norm_path(cli_path))
    resolved = _resolve_argv0(invoked, path_dirs) if invoked_check else None
    aliases = _uv_launcher_aliases(dist, launcher, record) if allow_uv_launcher else {}
    aliases.update(_pipx_launcher_alias(launcher, record, extra_dirs=(resolved.parent,) if resolved is not None else ()))
    collisions, shadowed = _scan_path_collisions(path_dirs, record, launcher_norm, aliases)
    if invoked_check:
        resolved_norm = _norm_path(resolved) if resolved is not None else ""
        if aliases.get(resolved_norm, resolved_norm) != launcher_norm:
            raise ManagedError("launcher_unverified", _REFUSED)
        if shadowed and not any(sep in invoked for sep in ("/", "\\")):
            raise ManagedError("launcher_shadowed", _REFUSED)
    _, launcher_hex, _ = _file_digests(launcher)
    return {
        "distribution": DIST_NAME, "version": str(dist.version), "executable": str(launcher),
        "installed_sha256": launcher_hex, "collisions": collisions,
        "record_projection_sha256": _record_projection(dist, record),
    }
