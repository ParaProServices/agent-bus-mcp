# SPDX-License-Identifier: Apache-2.0
"""Verify v0.3.1 distribution metadata, wheel/sdist archives, Registry manifest, and privacy."""

from __future__ import annotations

import argparse
import base64
import configparser
import csv
import email
import hashlib
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tomllib
import zipfile
from pathlib import Path
from typing import Any

EXPECTED_DIST = "agent-bus-server"
EXPECTED_VERSION = tomllib.loads(
    (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(encoding="utf-8")
)["project"]["version"]
EXPECTED_SCHEMA_URL = "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json"
EXPECTED_SCHEMA_BYTES = 22090
EXPECTED_SCHEMA_SHA256 = "3fba09590c99f61735d234822279f4223fab9e300c0a81e81c91ab62a4114de0"
EXPECTED_MCP_NAME = "io.github.ParaProServices/agent-bus-server"
EXPECTED_REPO_URL = "https://github.com/ParaProServices/agent-bus-mcp"
MCP_PROOF_LINE = f"mcp-name: {EXPECTED_MCP_NAME}"
SPDX_TAG = "SPDX-License-Identifier: Apache-2.0"

EXPECTED_DEPS = (
    "mcp>=1.30.0,<2",
    "pydantic>=2.0.0",
    "uvicorn>=0.31.1,<0.59",
)
EXPECTED_SCRIPTS = {
    "agent-bus-mcp": "agent_bus_mcp.server:main",
    "agent-bus-admin": "agent_bus_mcp.auth_admin:main",
    "agent-bus-auth-admin": "agent_bus_mcp.auth_admin:main",
    "agent-bus-exit-wake": "agent_bus_mcp.exit_wake:main",
    "agent-bus-poller": "agent_bus_mcp.poller:main",
    "agent-bus-web": "agent_bus_mcp.web_view:main",
    "agent-bus-server": "agent_bus_mcp.cli:main",
}


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _sha256_b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(data).digest()).decode("ascii").rstrip("=")


def _has_proof_line(text: str) -> bool:
    return any(line.strip() == MCP_PROOF_LINE for line in text.splitlines())


def _has_spdx(data: bytes) -> bool:
    text = data.decode("utf-8", errors="strict")
    return any(SPDX_TAG in line for line in text.splitlines()[:3])


def _read_rev_file(repo: Path, rev: str, rel: str) -> bytes:
    if rev == "WORKTREE":
        return (repo / rel).read_bytes()
    proc = subprocess.run(["git", "-C", str(repo), "show", f"{rev}:{rel}"], capture_output=True, check=False)
    if proc.returncode != 0:
        raise ValueError(f"missing_git_file:{rev}:{rel}")
    return proc.stdout


def verify_server_manifest(
    manifest: Any,
    *,
    expected_version: str = EXPECTED_VERSION,
    schema_path: Path | None = None,
    toolchain_lock: dict[str, Any] | None = None,
) -> list[str]:
    """Validate server.json contract and optional pinned 2025-12-11 JSON Schema."""
    errors: list[str] = []
    if not isinstance(manifest, dict):
        return ["manifest:not_object"]
    if manifest.get("$schema") != EXPECTED_SCHEMA_URL:
        errors.append("manifest:schema_url_mismatch")
    if manifest.get("name") != EXPECTED_MCP_NAME:
        errors.append("manifest:name_mismatch")
    if manifest.get("version") != expected_version:
        errors.append("manifest:version_mismatch")
    repo = manifest.get("repository")
    if not isinstance(repo, dict) or repo.get("url") != EXPECTED_REPO_URL or repo.get("source") != "github":
        errors.append("manifest:repository_mismatch")
    if "remotes" in manifest:
        errors.append("manifest:unexpected_remotes")
    pkgs = manifest.get("packages")
    if not isinstance(pkgs, list) or len(pkgs) != 1 or not isinstance(pkgs[0], dict):
        errors.append("manifest:packages_shape")
    else:
        pkg = pkgs[0]
        if pkg.get("registryType") != "pypi" or pkg.get("identifier") != EXPECTED_DIST:
            errors.append("manifest:package_identity")
        if pkg.get("version") != expected_version or pkg.get("runtimeHint") != "uvx":
            errors.append("manifest:package_version_or_hint")
        if pkg.get("transport") != {"type": "stdio"}:
            errors.append("manifest:transport_must_be_stdio")
        env_vars = pkg.get("environmentVariables")
        if (
            not isinstance(env_vars, list)
            or len(env_vars) != 1
            or not isinstance(env_vars[0], dict)
            or env_vars[0].get("name") != "AGENT_BUS_SEAT"
            or env_vars[0].get("isRequired") is not True
            or env_vars[0].get("isSecret") is True
        ):
            errors.append("manifest:env_vars_mismatch")
    if schema_path is not None:
        raw = schema_path.read_bytes()
        pin = (toolchain_lock or {}).get("mcp_registry_schema", {})
        exp_bytes = int(pin.get("bytes", EXPECTED_SCHEMA_BYTES))
        exp_sha = str(pin.get("sha256", EXPECTED_SCHEMA_SHA256))
        digest_ok = True
        if len(raw) != exp_bytes:
            errors.append("schema:byte_length_mismatch")
            digest_ok = False
        if _sha256_hex(raw) != exp_sha:
            errors.append("schema:sha256_mismatch")
            digest_ok = False
        if digest_ok:
            from jsonschema.validators import validator_for

            schema = json.loads(raw.decode("utf-8"))
            cls = validator_for(schema)
            cls.check_schema(schema)
            for err in cls(schema).iter_errors(manifest):
                errors.append(f"schema:{err.message}")
    return errors


def _resolve_schema_path(repo: Path, explicit: Path | None) -> Path | None:
    if explicit is not None:
        return explicit
    env_schema = os.environ.get("AGENT_BUS_REGISTRY_SCHEMA", "").strip()
    if env_schema:
        return Path(env_schema)
    local_pin = repo / "tools" / "server.schema.json"
    return local_pin if local_pin.is_file() else None


def verify_tree_metadata(repo: Path, rev: str, *, schema_path: Path | None = None) -> tuple[list[str], dict[str, Any]]:
    """Verify the 5 version fields across 4 files, scripts, deps, README proof, and server.json."""
    errors: list[str] = []
    pyproject = tomllib.loads(_read_rev_file(repo, rev, "pyproject.toml").decode("utf-8"))
    proj = pyproject.get("project", {})
    if proj.get("name") != EXPECTED_DIST:
        errors.append("pyproject:name_mismatch")
    if proj.get("version") != EXPECTED_VERSION:
        errors.append("pyproject:version_mismatch")
    if tuple(proj.get("dependencies", ())) != EXPECTED_DEPS:
        errors.append("pyproject:dependencies_mismatch")
    if dict(proj.get("scripts", {})) != EXPECTED_SCRIPTS:
        errors.append("pyproject:scripts_mismatch")
    init_text = _read_rev_file(repo, rev, "src/agent_bus_mcp/__init__.py").decode("utf-8")
    m = re.search(r'^__version__\s*=\s*"([^"]+)"', init_text, re.MULTILINE)
    if not m or m.group(1) != EXPECTED_VERSION:
        errors.append("init:version_mismatch")
    cff_text = _read_rev_file(repo, rev, "CITATION.cff").decode("utf-8")
    cm = re.search(r"^version:\s*(\S+)", cff_text, re.MULTILINE)
    if not cm or cm.group(1).strip('"\'') != EXPECTED_VERSION:
        errors.append("citation:version_mismatch")
    readme = _read_rev_file(repo, rev, "README.md").decode("utf-8")
    if not _has_proof_line(readme):
        errors.append("readme:missing_mcp_name")
    plugin = json.loads(_read_rev_file(repo, rev, "plugins/agent-bus/.claude-plugin/plugin.json").decode("utf-8"))
    if plugin.get("version") != "0.4.0":
        errors.append("plugin:unexpected_version_bump")
    lock = json.loads(_read_rev_file(repo, rev, "tools/toolchain.lock.json").decode("utf-8"))
    manifest = json.loads(_read_rev_file(repo, rev, "server.json").decode("utf-8"))
    resolved_schema = _resolve_schema_path(repo, schema_path)
    errors.extend(verify_server_manifest(manifest, schema_path=resolved_schema, toolchain_lock=lock))
    return errors, {
        "version": EXPECTED_VERSION, "scripts": len(EXPECTED_SCRIPTS),
        "deps": list(EXPECTED_DEPS), "schema_verified": resolved_schema is not None,
    }


def _norm_req(raw: str) -> tuple[str, frozenset[str]]:
    m = re.match(r"^([A-Za-z0-9_.-]+)\s*(.*)$", raw.strip())
    if not m:
        return (raw.strip(), frozenset())
    name = re.sub(r"[-_.]+", "-", m.group(1)).lower()
    clauses = frozenset(c.strip().replace(" ", "") for c in m.group(2).split(",") if c.strip())
    return (name, clauses)


_EXPECTED_DEP_SET = frozenset(_norm_req(d) for d in EXPECTED_DEPS)


def _check_core_metadata(raw_meta: bytes, label: str) -> list[str]:
    errors: list[str] = []
    msg = email.message_from_bytes(raw_meta)
    if msg.get("Name") != EXPECTED_DIST:
        errors.append(f"{label}:name_mismatch")
    if msg.get("Version") != EXPECTED_VERSION:
        errors.append(f"{label}:version_mismatch")
    reqs = [r for r in (msg.get_all("Requires-Dist") or []) if "; extra ==" not in r]
    if len(reqs) != len(EXPECTED_DEPS) or frozenset(_norm_req(r) for r in reqs) != _EXPECTED_DEP_SET:
        errors.append(f"{label}:requires_dist_mismatch")
    payload = msg.get_payload()
    if not isinstance(payload, str) or not _has_proof_line(payload):
        errors.append(f"{label}:missing_mcp_name")
    return errors


def wheel_record_projection_sha256(wheel_path: Path) -> str:
    """Hash package-owned RECORD rows in the same format as installed identity."""
    with zipfile.ZipFile(wheel_path) as wheel:
        record, = [name for name in wheel.namelist() if name.endswith(".dist-info/RECORD")]
        prefix = record.removesuffix("RECORD")
        metadata = {prefix + name for name in ("METADATA", "WHEEL", "entry_points.txt")}
        owned = {
            name for name in wheel.namelist()
            if name.startswith("agent_bus_mcp/") and not name.endswith((".pyc", "/"))
        } | metadata
        rows = [row for row in csv.reader(wheel.read(record).decode("utf-8").splitlines())
                if row and row[0] in owned]
        if len(rows) != len(owned) or {row[0] for row in rows} != owned:
            raise ValueError("wheel projection inventory")
        for name, spec, size in rows:
            data = wheel.read(name)
            if spec != f"sha256={_sha256_b64u(data)}" or size != str(len(data)):
                raise ValueError("wheel projection digest mismatch")
    output = io.StringIO(newline="")
    csv.writer(output, lineterminator="\n").writerows(sorted(rows))
    return _sha256_hex(output.getvalue().encode("utf-8"))


def verify_wheel(wheel_path: Path) -> tuple[list[str], dict[str, Any]]:
    """Verify wheel metadata, entry_points, RECORD hashes, and SPDX headers."""
    errors: list[str] = []
    with zipfile.ZipFile(wheel_path, "r") as zf:
        names = zf.namelist()
        meta_names = [n for n in names if n.endswith(".dist-info/METADATA")]
        ep_names = [n for n in names if n.endswith(".dist-info/entry_points.txt")]
        rec_names = [n for n in names if n.endswith(".dist-info/RECORD")]
        if len(meta_names) != 1 or len(ep_names) != 1 or len(rec_names) != 1:
            return ["wheel:dist_info_structure"], {}
        errors.extend(_check_core_metadata(zf.read(meta_names[0]), "wheel"))
        cfg = configparser.ConfigParser()
        setattr(cfg, "optionxform", str)
        cfg.read_string(zf.read(ep_names[0]).decode("utf-8"))
        scripts = dict(cfg.items("console_scripts")) if cfg.has_section("console_scripts") else {}
        if scripts != EXPECTED_SCRIPTS:
            errors.append("wheel:console_scripts_mismatch")
        rec_name = rec_names[0]
        rec_rows: dict[str, tuple[str, str]] = {}
        for row in csv.reader(zf.read(rec_name).decode("utf-8").splitlines()):
            if row and row[0]:
                rec_rows[row[0]] = (row[1] if len(row) > 1 else "", row[2] if len(row) > 2 else "")
        for name in names:
            if name == rec_name or name.endswith("/"):
                continue
            data = zf.read(name)
            if name not in rec_rows:
                errors.append(f"wheel:unrecorded:{name}")
            else:
                spec, size_s = rec_rows[name]
                if spec != f"sha256={_sha256_b64u(data)}" or size_s != str(len(data)):
                    errors.append(f"wheel:record_mismatch:{name}")
            if name.endswith(".py") and not _has_spdx(data):
                errors.append(f"wheel:missing_spdx:{name}")
    info = {"wheel_sha256": _sha256_hex(wheel_path.read_bytes()), "members": len(names)}
    if not errors:
        try:
            info["wheel_record_projection_sha256"] = wheel_record_projection_sha256(wheel_path)
        except ValueError:
            errors.append("wheel:record_projection")
    return errors, info


def verify_sdist(sdist_path: Path) -> tuple[list[str], dict[str, Any]]:
    """Verify sdist PKG-INFO, README proof, pyproject.toml, and Python SPDX headers."""
    errors: list[str] = []
    members = 0
    with tarfile.open(sdist_path, "r:gz") as tf:
        files = {m.name: m for m in tf.getmembers() if m.isfile()}
        members = len(files)
        pkg_infos = [n for n in files if n.count("/") == 1 and n.endswith("/PKG-INFO")]
        readmes = [n for n in files if n.count("/") == 1 and n.endswith("/README.md")]
        if len(pkg_infos) != 1 or len(readmes) != 1:
            return ["sdist:root_structure"], {}
        raw_pkg = tf.extractfile(files[pkg_infos[0]])
        raw_readme = tf.extractfile(files[readmes[0]])
        if raw_pkg is None or raw_readme is None:
            return ["sdist:unreadable_metadata"], {}
        errors.extend(_check_core_metadata(raw_pkg.read(), "sdist"))
        if not _has_proof_line(raw_readme.read().decode("utf-8")):
            errors.append("sdist:readme_missing_mcp_name")
        for name, member in files.items():
            if name.endswith(".py"):
                fh = tf.extractfile(member)
                if fh is None or not _has_spdx(fh.read()):
                    errors.append(f"sdist:missing_spdx:{name}")
    return errors, {"sdist_sha256": _sha256_hex(sdist_path.read_bytes()), "members": members}


def _canonical_member_path(archive_name: str, logical: str) -> str:
    inner = logical.split("/", 1)[1] if "/" in logical else logical
    if archive_name.lower().endswith(".whl"):
        if inner.startswith("agent_bus_mcp/"):
            return f"src/{inner}"
        if inner.endswith(".dist-info/METADATA"):
            return "README.md"
        return inner
    rel = inner.split("/", 1)[1] if "/" in inner else inner
    if rel in ("PKG-INFO", "src/agent_bus_server.egg-info/PKG-INFO"):
        return "README.md"
    return rel


def verify_archives_privacy(repo: Path, archives: tuple[Path, ...]) -> list[str]:
    """Scan archive paths and UTF-8 contents with privacy_guard rules and canonical allowlist paths."""
    tools_dir = str((repo / "tools").resolve())
    if tools_dir not in sys.path:
        sys.path.insert(0, tools_dir)
    import privacy_guard as pg

    rules, _ = pg.load_rules(repo / "tools" / "privacy-rules.toml")
    allowlist, _ = pg.load_allowlist(repo / "tools" / "privacy-allowlist.toml")
    errors: list[str] = []
    for arc in archives:
        members = pg.inspect_archive_bytes(arc.name, arc.read_bytes())
        for logical, raw in members:
            mapped = _canonical_member_path(arc.name, logical)
            rep = pg.ScanReport(mode="payload", rule_ids=[r.id for r in rules])
            digest = _sha256_hex(raw.replace(b"\r\n", b"\n"))
            pg._scan_text(logical, "path", mapped, digest, rules, allowlist, rep)
            pg._scan_text(raw.decode("utf-8", errors="strict"), "archive", mapped, digest, rules, allowlist, rep)
            for rule_id, count in sorted(rep.finding_counts.items()):
                errors.append(f"privacy:{arc.name}:{mapped}:{rule_id}={count}")
    return errors


def verify_all(
    repo: Path, *, rev: str = "HEAD", wheel: Path | None = None, sdist: Path | None = None, schema: Path | None = None,
) -> dict[str, Any]:
    """Run all configured distribution verification checks and return a structured report."""
    errors, tree_info = verify_tree_metadata(repo, rev, schema_path=schema)
    wheel_info: dict[str, Any] = {}
    sdist_info: dict[str, Any] = {}
    archives: list[Path] = []
    if wheel is not None:
        w_errs, wheel_info = verify_wheel(wheel)
        errors.extend(w_errs)
        archives.append(wheel)
    if sdist is not None:
        s_errs, sdist_info = verify_sdist(sdist)
        errors.extend(s_errs)
        archives.append(sdist)
    if archives:
        errors.extend(verify_archives_privacy(repo, tuple(archives)))
    return {
        "v": 1, "ok": not errors, "rev": rev, "error_count": len(errors),
        "errors": errors, "tree": tree_info, "wheel": wheel_info, "sdist": sdist_info,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Verify v0.3.1 distribution artifacts and metadata.")
    parser.add_argument("--repo", default=str(Path(__file__).resolve().parent.parent))
    parser.add_argument("--rev", default="HEAD")
    parser.add_argument("--wheel", default=None)
    parser.add_argument("--sdist", default=None)
    parser.add_argument("--schema", default=None)
    args = parser.parse_args(argv)
    report = verify_all(
        Path(args.repo), rev=args.rev, wheel=Path(args.wheel) if args.wheel else None,
        sdist=Path(args.sdist) if args.sdist else None, schema=Path(args.schema) if args.schema else None,
    )
    print(json.dumps(report, sort_keys=True))
    return 0 if report["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
