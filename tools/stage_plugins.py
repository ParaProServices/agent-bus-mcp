# SPDX-License-Identifier: Apache-2.0
"""Stage the reviewed Agent Bus files for Claude Code, Codex and Grok Bot."""

from __future__ import annotations

import argparse
import hashlib
import json
import stat
import sys
import tempfile
from pathlib import Path, PureWindowsPath

import privacy_guard

ROOT = Path(__file__).resolve().parents[1]
PLUGIN = Path("plugins/agent-bus")
MARKETPLACE = Path(".claude-plugin/marketplace.json")
CODEX_MANIFEST = Path(".codex-plugin/plugin.json")
CODEX_MCP = Path(".codex-plugin/mcp.json")
GROK_MANIFEST = Path(".grok-plugin/plugin.json")
GROK_MCP = Path(".grok-plugin/mcp.json")
SKILLS = (
    "bus-setup", "bus-inbox", "bus-send", "bus-complete", "bus-watch", "bus-operations",
)
SHARED = (
    Path("README.md"), Path("LICENSE"), Path("assets/icon.svg"),
    *(Path("skills") / name / "SKILL.md" for name in SKILLS),
)
CLAUDE_ONLY = tuple(map(Path, (
    ".claude-plugin/plugin.json", "hooks/hooks.json", "scripts/bus_hook.py", "scripts/run-hook.sh",
)))
STAGE_NAMES = {"claude": "claude-marketplace", "codex": "codex-plugin", "grok": "grok-plugin"}
RECEIPT = "staging-receipt.json"


def _mode(path: Path) -> int:
    info = path.lstat()
    if stat.S_ISLNK(info.st_mode) or (
        getattr(info, "st_file_attributes", 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT
    ):
        raise ValueError(f"symlink or reparse point is forbidden: {path.name}")
    return info.st_mode


def _require_directory_chain(root: Path, path: Path) -> None:
    rel = path.relative_to(root)
    current = root
    if not stat.S_ISDIR(_mode(current)):
        raise ValueError(f"expected directory: {current.name}")
    for part in rel.parts:
        current = current / part
        if not stat.S_ISDIR(_mode(current)):
            raise ValueError(f"expected directory: {current.name}")


def _read(root: Path, relative: Path) -> bytes:
    path = root / relative
    _require_directory_chain(root, path.parent)
    if not stat.S_ISREG(_mode(path)):
        raise ValueError(f"expected regular file: {relative.as_posix()}")
    return path.read_bytes()


def _relative_path(root: Path, value: str) -> Path:
    parts = value.rstrip("/").split("/")
    if (
        parts[0] != "." or len(parts) < 2 or any(part in ("", ".", "..") for part in parts[1:])
        or "\\" in value or ":" in value
    ):
        raise ValueError("invalid Codex manifest relative path")
    path = root.joinpath(*parts[1:])
    _require_directory_chain(root, path.parent)
    _mode(path)
    if not path.resolve(strict=True).is_relative_to(root.resolve(strict=True)):
        raise ValueError("Codex manifest path escapes the stage")
    return path


def _strings(value: object):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for child in value.values():
            yield from _strings(child)
    elif isinstance(value, list):
        for child in value:
            yield from _strings(child)


def _unique_object(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError("duplicate plugin JSON field")
    return result


def _validate_proxy(root: Path, path: Path, host: str, environment: dict) -> None:
    # A single stdio server and a closed environment schema leave no room for a
    # credential value, header, alternate launcher or extra argument.
    expected = {
        "command": "agent-bus-server",
        "args": ["proxy", "--profile", "default"],
        **environment,
    }
    if json.loads(_read(root, path), object_pairs_hook=_unique_object) != {
        "mcpServers": {"agent-bus": expected},
    }:
        raise ValueError(f"invalid {host} stdio schema or unexpected credential field")


def validate_grok(root: Path) -> None:
    manifest = json.loads(_read(root, GROK_MANIFEST), object_pairs_hook=_unique_object)
    if not isinstance(manifest, dict) or set(manifest) != {
        "name", "version", "description", "license", "skills", "mcpServers",
    }:
        raise ValueError("unexpected Grok plugin component")
    if (
        manifest["name"] != "agent-bus" or manifest["version"] != "1.0.0"
        or manifest["license"] != "Apache-2.0"
        or not isinstance(manifest["description"], str) or not manifest["description"].strip()
        or manifest["skills"] != "./skills/" or manifest["mcpServers"] != "./.grok-plugin/mcp.json"
    ):
        raise ValueError("invalid Grok plugin manifest")
    for name in SKILLS:
        _read(root, Path("skills") / name / "SKILL.md")
    _validate_proxy(root, GROK_MCP, "Grok", {"env": {"AGENT_BUS_SEAT": "grok"}})


def validate_codex(root: Path) -> None:
    manifest = json.loads(_read(root, CODEX_MANIFEST), object_pairs_hook=_unique_object)
    if not isinstance(manifest, dict) or manifest.get("name") != "agent-bus":
        raise ValueError("invalid Codex plugin manifest")
    for value in _strings(manifest):
        if value.startswith((".", "/", "\\")) or PureWindowsPath(value).drive:
            _relative_path(root, value)
    interface = manifest.get("interface")
    if not isinstance(interface, dict):
        raise ValueError("missing Codex interface metadata")
    for owner, key, expected in (
        (manifest, "skills", "./skills/"),
        (manifest, "mcpServers", "./.codex-plugin/mcp.json"),
        (interface, "logo", "./assets/icon.svg"),
        (interface, "composerIcon", "./assets/icon.svg"),
    ):
        if owner.get(key) != expected:
            raise ValueError(f"unexpected Codex manifest path for {key}")
    if {"hooks", "apps"} & manifest.keys():
        raise ValueError("unexpected Codex plugin component")
    if not (root / "skills").is_dir() or any(
        not (root / "skills" / skill / "SKILL.md").is_file() for skill in SKILLS
    ):
        raise ValueError("missing Codex skills")
    _validate_proxy(root, CODEX_MCP, "Codex", {"env_vars": ["AGENT_BUS_SEAT"]})


def _source_files() -> dict[str, dict[Path, bytes]]:
    rules, _ = privacy_guard.load_rules(ROOT / "tools/privacy-rules.toml")
    report = privacy_guard.ScanReport("staging", [rule.id for rule in rules])
    claude_paths = (MARKETPLACE, *(PLUGIN / name for name in (*SHARED, *CLAUDE_ONLY)))
    proxy_paths = {
        "codex": (*SHARED, CODEX_MANIFEST, CODEX_MCP),
        "grok": (*SHARED, GROK_MANIFEST, GROK_MCP),
    }
    paths = set(claude_paths) | {PLUGIN / p for group in proxy_paths.values() for p in group}
    source = {}
    for path in sorted(paths):
        raw = _read(ROOT, path)
        privacy_guard._scan_object(raw, "body", path.as_posix(), rules, [], report)
        source[path] = raw
    if report.finding_counts:
        raise ValueError("staging source failed privacy checks")
    return {
        "claude": {path: source[path] for path in claude_paths},
        **{host: {p: source[PLUGIN / p] for p in group} for host, group in proxy_paths.items()},
    }


def _inventory(root: Path, directory: Path) -> set[Path]:
    paths = set()
    for child in directory.iterdir():
        mode = _mode(child)
        relative = child.relative_to(root)
        paths.add(relative)
        if stat.S_ISDIR(mode):
            paths.update(_inventory(root, child))
        elif not stat.S_ISREG(mode):
            raise ValueError(f"unexpected staged object: {relative.as_posix()}")
    return paths


def _verify_stage(root: Path, files: dict[Path, bytes], target: str) -> None:
    _require_directory_chain(root, root)
    expected = {entry for path in files for entry in (path, *path.parents) if entry != Path(".")}
    if _inventory(root, root) != expected:
        raise ValueError(f"unexpected file or directory inventory in {target} stage")
    if target == "codex":
        validate_codex(root)
    elif target == "grok":
        validate_grok(root)
    for path, raw in files.items():
        if _read(root, path) != raw:
            raise ValueError(f"source parity failed: {target}/{path.as_posix()}")


def _write_stage(root: Path, files: dict[Path, bytes]) -> None:
    for path, raw in files.items():
        output = root / path
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_bytes(raw)
        if output.suffix in {".py", ".sh"}:
            output.chmod(output.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _missing(path: Path) -> bool:
    try:
        path.lstat()
    except FileNotFoundError:
        return True
    return False


def _prepare_out_dir(out_dir: Path) -> Path:
    raw = out_dir.absolute()
    if ".." in raw.parts:
        raise ValueError("output path may not contain parent traversal")
    if not _missing(raw) and not stat.S_ISDIR(_mode(raw)):
        raise ValueError("output path must be a directory")
    existing = raw.parent
    tail: list[str] = [raw.name]
    while _missing(existing) and existing != existing.parent:
        tail.append(existing.name)
        existing = existing.parent
    resolved = existing.resolve(strict=True).joinpath(*reversed(tail))
    root_resolved = ROOT.resolve(strict=True)
    if resolved == root_resolved or root_resolved.is_relative_to(resolved):
        raise ValueError("output path overlaps the repository root")
    for source_dir in ((ROOT / PLUGIN).resolve(strict=True), (ROOT / MARKETPLACE.parent).resolve(strict=True)):
        if resolved.is_relative_to(source_dir) or source_dir.is_relative_to(resolved):
            raise ValueError("output path overlaps the plugin sources")
    return resolved


def _verify_top_level(out_dir: Path, targets: dict[str, dict[Path, bytes]]) -> None:
    expected = {*(STAGE_NAMES[host] for host in targets), RECEIPT}
    actual: set[str] = set()
    for child in out_dir.iterdir():
        _mode(child)
        actual.add(child.name)
    if actual != expected:
        raise ValueError("unexpected top-level file or directory inventory in output directory")


def stage(out_dir: Path, target: str, *, check: bool) -> bytes:
    out_dir = _prepare_out_dir(out_dir)

    source = _source_files()
    targets = source if target == "all" else {target: source[target]}
    receipt = {
        "version": 1,
        "stages": {
            STAGE_NAMES[host]: {
                path.as_posix(): hashlib.sha256(raw).hexdigest() for path, raw in files.items()
            }
            for host, files in targets.items()
        },
    }
    raw_receipt = (json.dumps(receipt, indent=2, sort_keys=True) + "\n").encode("utf-8")
    missing = []
    for host, files in targets.items():
        destination = out_dir / STAGE_NAMES[host]
        if check or not _missing(destination):
            _verify_stage(destination, files, host)
        else:
            missing.append(host)
    receipt_exists = not _missing(out_dir / RECEIPT)
    if (check or receipt_exists) and _read(out_dir, Path(RECEIPT)) != raw_receipt:
        raise ValueError("staging receipt mismatch")
    if check:
        _verify_top_level(out_dir, targets)
    if missing or not receipt_exists:
        out_dir.mkdir(parents=True, exist_ok=True)
        with tempfile.TemporaryDirectory(prefix=".agent-bus-stage-", dir=out_dir) as temp:
            scratch = Path(temp)
            for host in missing:
                _write_stage(scratch / STAGE_NAMES[host], targets[host])
                _verify_stage(scratch / STAGE_NAMES[host], targets[host], host)
            for host in missing:
                (scratch / STAGE_NAMES[host]).rename(out_dir / STAGE_NAMES[host])
            if not receipt_exists:
                (scratch / RECEIPT).write_bytes(raw_receipt)
                (scratch / RECEIPT).rename(out_dir / RECEIPT)
        _verify_top_level(out_dir, targets)
    return raw_receipt


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out-dir", type=Path, required=True)
    parser.add_argument("--target", choices=("all", *STAGE_NAMES), default="all")
    parser.add_argument("--check", action="store_true", help="verify existing stages without writing")
    args = parser.parse_args()
    try:
        receipt = stage(args.out_dir, args.target, check=args.check)
    except (OSError, ValueError, privacy_guard.GuardInputError) as exc:
        print(f"staging failed: {exc}", file=sys.stderr)
        return 1
    sys.stdout.buffer.write(receipt)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
