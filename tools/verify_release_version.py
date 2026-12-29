# SPDX-License-Identifier: Apache-2.0
"""Verify that a release tag matches every versioned release surface in the repository."""

from __future__ import annotations

import argparse
import json
import re
import sys
import tomllib
from pathlib import Path

SEMVER_TAG_RE = re.compile(r"^v(\d+\.\d+\.\d+)$")
INIT_VERSION_RE = re.compile(r'^__version__\s*=\s*"([^"]+)"', re.MULTILINE)
CITATION_VERSION_RE = re.compile(r'^version:\s*["\']?([^"\'\s]+)["\']?\s*$', re.MULTILINE)


def verify_release_version(repo_root: Path, tag: str) -> list[str]:
    """Return a list of version-mismatch errors (empty means all surfaces match)."""
    errors: list[str] = []
    match = SEMVER_TAG_RE.fullmatch(tag.strip())
    if not match:
        return [f"release tag must match vX.Y.Z, got {tag!r}"]
    expected = match.group(1)

    pyproject_path = repo_root / "pyproject.toml"
    pyproject_data = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    pyproject_ver = pyproject_data.get("project", {}).get("version")
    if pyproject_ver != expected:
        errors.append(f"pyproject.toml version {pyproject_ver!r} != {expected!r}")

    init_path = repo_root / "src/agent_bus_mcp/__init__.py"
    init_match = INIT_VERSION_RE.search(init_path.read_text(encoding="utf-8"))
    init_ver = init_match.group(1) if init_match else None
    if init_ver != expected:
        errors.append(f"src/agent_bus_mcp/__init__.py __version__ {init_ver!r} != {expected!r}")

    server_path = repo_root / "server.json"
    server_data = json.loads(server_path.read_text(encoding="utf-8"))
    if server_data.get("version") != expected:
        errors.append(f"server.json .version {server_data.get('version')!r} != {expected!r}")
    packages = server_data.get("packages") or []
    pkg_ver = packages[0].get("version") if packages and isinstance(packages[0], dict) else None
    if pkg_ver != expected:
        errors.append(f"server.json .packages[0].version {pkg_ver!r} != {expected!r}")

    citation_path = repo_root / "CITATION.cff"
    citation_match = CITATION_VERSION_RE.search(citation_path.read_text(encoding="utf-8"))
    citation_ver = citation_match.group(1) if citation_match else None
    if citation_ver != expected:
        errors.append(f"CITATION.cff version {citation_ver!r} != {expected!r}")

    readme_path = repo_root / "README.md"
    readme_text = readme_path.read_text(encoding="utf-8")
    expected_pin = f"agent-bus-server=={expected}"
    if expected_pin not in readme_text:
        errors.append(f"README.md does not reference {expected_pin!r}")
    stale_pins = sorted(
        {m.group(1) for m in re.finditer(r"agent-bus-server(?:==|@)(\d+\.\d+\.\d+)", readme_text)}
        - {expected}
    )
    if stale_pins:
        errors.append(f"README.md still references stale agent-bus-server versions: {stale_pins}")

    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify release tag parity across versioned files.")
    parser.add_argument("--tag", required=True, help="Release tag (e.g. v1.1.0)")
    parser.add_argument("--repo-root", default=".", help="Repository root directory")
    args = parser.parse_args(argv)
    errors = verify_release_version(Path(args.repo_root).resolve(), args.tag)
    payload = {"ok": not errors, "tag": args.tag, "errors": errors}
    print(json.dumps(payload))
    return 0 if not errors else 1


if __name__ == "__main__":
    sys.exit(main())
