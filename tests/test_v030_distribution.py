# SPDX-License-Identifier: Apache-2.0
"""T12 tests: distribution metadata roundtrip, install order/cache, script collision, consumer argv, and invalid manifests."""

from __future__ import annotations

import copy
import hashlib
import importlib
import importlib.metadata as importlib_metadata
import importlib.util
import io
import json
import os
import shutil
import subprocess
import sys
import venv
import zipfile
from pathlib import Path
from typing import Any

import pytest

from agent_bus_mcp import _identity, cli
from agent_bus_mcp._errors import ManagedError

REPO = Path(__file__).resolve().parent.parent
_HAS_SOURCE_TREE = (REPO / "src" / "agent_bus_mcp" / "__init__.py").is_file() and (
    REPO / "tools" / "verify_distribution.py"
).is_file()
_EXPECTED_SCRIPTS = {
    "agent-bus-mcp": "agent_bus_mcp.server:main",
    "agent-bus-admin": "agent_bus_mcp.auth_admin:main",
    "agent-bus-auth-admin": "agent_bus_mcp.auth_admin:main",
    "agent-bus-exit-wake": "agent_bus_mcp.exit_wake:main",
    "agent-bus-poller": "agent_bus_mcp.poller:main",
    "agent-bus-web": "agent_bus_mcp.web_view:main",
    "agent-bus-server": "agent_bus_mcp.cli:main",
}
_CANONICAL_MANIFEST: dict[str, Any] = {
    "$schema": "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json",
    "name": "io.github.ParaProServices/agent-bus-server",
    "description": "Authenticated local multi-agent message bus MCP server over stdio and loopback HTTP.",
    "repository": {"url": "https://github.com/ParaProServices/agent-bus-mcp", "source": "github"},
    "version": "0.3.1",
    "packages": [
        {
            "registryType": "pypi",
            "identifier": "agent-bus-server",
            "version": "0.3.1",
            "runtimeHint": "uvx",
            "transport": {"type": "stdio"},
            "environmentVariables": [
                {"name": "AGENT_BUS_SEAT", "description": "Seat identity", "isRequired": True, "isSecret": False}
            ],
        }
    ],
}


def _load_vd() -> Any | None:
    vd_path = REPO / "tools" / "verify_distribution.py"
    if not vd_path.is_file():
        return None
    spec = importlib.util.spec_from_file_location("verify_distribution", vd_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


vd = _load_vd()


class _FakeDist:
    def __init__(
        self,
        name: str,
        version: str,
        *,
        scripts: dict[str, str] | None = None,
        record: str | None = None,
        root: Path | None = None,
    ) -> None:
        self.metadata = {"Name": name}
        self.version = version
        self._scripts = scripts or {}
        self._record = record
        self._root = root

    @property
    def entry_points(self) -> list[Any]:
        class _EP:
            def __init__(self, group: str, name: str, value: str) -> None:
                self.group = group
                self.name = name
                self.value = value

        return [_EP("console_scripts", k, v) for k, v in self._scripts.items()]

    def read_text(self, filename: str) -> str | None:
        return self._record if filename == "RECORD" else None

    def locate_file(self, rel: str) -> Path:
        base = self._root if self._root is not None else REPO / "src"
        return base / rel


def _find_candidate_wheel(tmp_path: Path) -> Path | None:
    for env_key in ("AGENT_BUS_WHEEL", "AGENT_BUS_CANDIDATE_WHEEL"):
        raw = os.environ.get(env_key, "").strip()
        if raw:
            p = Path(raw)
            assert p.is_file(), f"{env_key} does not point to a file: {p}"
            return p
    dist_dir = REPO / "dist"
    if dist_dir.is_dir():
        found = sorted(dist_dir.glob("agent_bus_server-0.3.1-*.whl"))
        if found:
            return found[-1]
    if not _HAS_SOURCE_TREE or importlib.util.find_spec("build") is None:
        return None
    wheel_dir = tmp_path / "dist"
    wheel_dir.mkdir()
    proc = subprocess.run(
        [sys.executable, "-m", "build", "--wheel", "--no-isolation", "--outdir", str(wheel_dir), str(REPO)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, f"wheel build failed (rc={proc.returncode}): {proc.stdout}\n{proc.stderr}"
    wheels = list(wheel_dir.glob("*.whl"))
    assert len(wheels) == 1
    return wheels[0]


def _verify_installed_dist() -> dict[str, Any] | None:
    try:
        dist = importlib_metadata.distribution("agent-bus-server")
    except importlib_metadata.PackageNotFoundError:
        return None
    assert dist.version == "0.3.1"
    scripts = {ep.name: ep.value for ep in dist.entry_points if ep.group == "console_scripts"}
    assert scripts == _EXPECTED_SCRIPTS
    if dist.read_text("RECORD") is not None:
        record = _identity._parse_record(dist)
        pkg_init = Path(importlib.import_module("agent_bus_mcp").__file__ or "")
        if pkg_init.is_file() and _identity._norm_path(pkg_init) in record:
            py_files = sorted(pkg_init.parent.glob("*.py"))
            assert len(py_files) >= 10
            _identity._verify_sources(record, py_files)
    return {"version": dist.version, "scripts": len(scripts)}


def _check_wheel_tamper(wheel: Path, tmp_path: Path) -> None:
    assert vd is not None
    w_errs, w_info = vd.verify_wheel(wheel)
    assert w_errs == [], f"wheel errors: {w_errs}"
    assert w_info["members"] > 10
    if _HAS_SOURCE_TREE:
        assert vd.verify_archives_privacy(REPO, (wheel,)) == []
    tampered = tmp_path / "tampered.whl"
    with zipfile.ZipFile(wheel, "r") as src, zipfile.ZipFile(tampered, "w") as dst:
        for item in src.infolist():
            raw = src.read(item.filename)
            if item.filename == "agent_bus_mcp/__init__.py":
                raw = raw + b"\n# tampered\n"
            dst.writestr(item, raw)
    t_errs, _ = vd.verify_wheel(tampered)
    assert any("wheel:record_mismatch:agent_bus_mcp/__init__.py" in e for e in t_errs)


def _check_isolated_wheel_install(wheel: Path, tmp_path: Path) -> None:
    has_pip = importlib.util.find_spec("pip") is not None
    uv_bin = shutil.which("uv")
    if not has_pip and not uv_bin:
        return
    env_dir = tmp_path / "iso_venv"
    venv.create(env_dir, with_pip=False, system_site_packages=False)
    scripts = env_dir / ("Scripts" if os.name == "nt" else "bin")
    vpy = scripts / ("python.exe" if os.name == "nt" else "python")
    launcher = scripts / ("agent-bus-server.exe" if os.name == "nt" else "agent-bus-server")
    pip_env = {k: v for k, v in os.environ.items() if k != "PYTHONPATH"}
    for warm in (False, True):
        if has_pip:
            cmd = [sys.executable, "-m", "pip", "--python", str(vpy), "install", "--no-deps", "--no-index"]
            if warm:
                cmd.append("--force-reinstall")
        else:
            cmd = [str(uv_bin), "pip", "install", "--python", str(vpy), "--no-deps", "--offline"]
            if warm:
                cmd.append("--reinstall")
        cmd.append(str(wheel))
        res = subprocess.run(cmd, capture_output=True, text=True, env=pip_env, check=False)
        assert res.returncode == 0, f"isolated install failed (warm={warm}): {res.stdout}\n{res.stderr}"
    assert launcher.is_file()
    ver = subprocess.run([str(launcher), "--version"], capture_output=True, text=True, env=pip_env, check=False)
    assert ver.returncode == 0 and ver.stdout.strip() == "0.3.1" and ver.stderr == ""
    guard_probe = subprocess.run(
        [str(vpy), "-c", "from agent_bus_mcp import _identity; m = _identity.guard(argv0='agent-bus-server'); assert m['version']=='0.3.1'"],
        capture_output=True,
        text=True,
        env={**pip_env, "PATH": f"{scripts}{os.pathsep}{pip_env.get('PATH', '')}"},
        check=False,
    )
    assert guard_probe.returncode == 0, f"installed guard failed: {guard_probe.stdout}\n{guard_probe.stderr}"


def test_metadata_roundtrip(tmp_path: Path) -> None:
    """Verify source metadata + wheel build/RECORD/tamper when in source tree, and installed distribution in all layouts."""
    installed = _verify_installed_dist()
    if _HAS_SOURCE_TREE and vd is not None:
        errs, info = vd.verify_tree_metadata(REPO, "WORKTREE")
        assert errs == [], f"tree metadata errors: {errs}"
        assert info["version"] == "0.3.1" and info["scripts"] == 7
    wheel = _find_candidate_wheel(tmp_path)
    if wheel is not None:
        if vd is not None:
            _check_wheel_tamper(wheel, tmp_path)
        _check_isolated_wheel_install(wheel, tmp_path)
    assert installed is not None or (_HAS_SOURCE_TREE and wheel is not None)


def _make_install(base: Path) -> tuple[Path, Path, Path, Path, Path, str]:
    site = base / "site"
    pkg_dir = site / "agent_bus_mcp"
    scripts_dir = base / "bin"
    pkg_dir.mkdir(parents=True)
    scripts_dir.mkdir(parents=True)
    init_file = pkg_dir / "__init__.py"
    cli_file = pkg_dir / "cli.py"
    extra_file = pkg_dir / "_extra.py"
    suffix = ".exe" if os.name == "nt" else ""
    launcher = scripts_dir / f"agent-bus-server{suffix}"
    init_file.write_bytes(b'# SPDX-License-Identifier: Apache-2.0\n__version__ = "0.3.0"\n')
    cli_file.write_bytes(b"# SPDX-License-Identifier: Apache-2.0\ndef main(): return 0\n")
    extra_file.write_bytes(b"# SPDX-License-Identifier: Apache-2.0\nVALUE = 1\n")
    launcher.write_bytes(b"#!/bin/sh\nexit 0\n")
    if os.name != "nt":
        launcher.chmod(0o755)
    rows: list[str] = []
    for rel, p in (
        ("agent_bus_mcp/__init__.py", init_file),
        ("agent_bus_mcp/cli.py", cli_file),
        ("agent_bus_mcp/_extra.py", extra_file),
        (os.path.relpath(launcher, site).replace("\\", "/"), launcher),
    ):
        b64u, _, size = _identity._file_digests(p)
        rows.append(f"{rel},sha256={b64u},{size}")
    return site, scripts_dir, init_file, cli_file, extra_file, "\n".join(rows) + "\n"


def test_order_and_cache(tmp_path: Path) -> None:
    """Verify full-package RECORD integrity, version mismatch, stale cache, and secondary-module tamper refusal."""
    readme_path = REPO / "README.md"
    if readme_path.is_file():
        readme = readme_path.read_text(encoding="utf-8")
        assert "mcp-name: io.github.ParaProServices/agent-bus-server" in readme
        assert "repairing a mixed" in readme.lower()

    site, scripts_dir, init_file, cli_file, extra_file, good_record = _make_install(tmp_path / "env1")
    clean = _FakeDist("agent-bus-server", "0.3.0", scripts=dict(_EXPECTED_SCRIPTS), record=good_record, root=site)
    meta = _identity.guard(
        argv0="agent-bus-server",
        path_env=str(scripts_dir),
        distributions=[clean],
        script_dir=scripts_dir,
        expected_version="0.3.0",
        package_file=init_file,
        cli_file=cli_file,
    )
    assert meta["distribution"] == "agent-bus-server" and meta["version"] == "0.3.0" and meta["collisions"] == []

    extra_file.write_bytes(b"# SPDX-License-Identifier: Apache-2.0\nVALUE = 2\n")
    with pytest.raises(ManagedError) as ei_mod:
        _identity.guard(
            argv0="agent-bus-server",
            path_env=str(scripts_dir),
            distributions=[clean],
            script_dir=scripts_dir,
            expected_version="0.3.0",
            package_file=init_file,
            cli_file=cli_file,
        )
    assert ei_mod.value.code == "record_mismatch" and int(ei_mod.value.exit_code) == 2
    extra_file.write_bytes(b"# SPDX-License-Identifier: Apache-2.0\nVALUE = 1\n")

    bad_ver = _FakeDist("agent-bus-server", "0.2.2", scripts=dict(_EXPECTED_SCRIPTS), record=good_record, root=site)
    with pytest.raises(ManagedError) as ei:
        _identity.guard(
            argv0="agent-bus-server",
            path_env=str(scripts_dir),
            distributions=[bad_ver],
            script_dir=scripts_dir,
            expected_version="0.3.0",
            package_file=init_file,
            cli_file=cli_file,
        )
    assert ei.value.code == "version_mismatch" and int(ei.value.exit_code) == 2

    tampered_record = good_record.replace("sha256=", "sha256=WRONG", 1)
    tampered = _FakeDist("agent-bus-server", "0.3.0", scripts=dict(_EXPECTED_SCRIPTS), record=tampered_record, root=site)
    with pytest.raises(ManagedError) as ei2:
        _identity.guard(
            argv0="agent-bus-server",
            path_env=str(scripts_dir),
            distributions=[tampered],
            script_dir=scripts_dir,
            expected_version="0.3.0",
            package_file=init_file,
            cli_file=cli_file,
        )
    assert ei2.value.code == "record_mismatch" and int(ei2.value.exit_code) == 2

    stale_dir = tmp_path / "stale_cache" / "agent_bus_mcp"
    stale_dir.mkdir(parents=True)
    stale_init = stale_dir / "__init__.py"
    stale_init.write_bytes(init_file.read_bytes())
    with pytest.raises(ManagedError) as ei3:
        _identity.guard(
            argv0="agent-bus-server",
            path_env=str(scripts_dir),
            distributions=[clean],
            script_dir=scripts_dir,
            expected_version="0.3.0",
            package_file=stale_init,
            cli_file=cli_file,
        )
    assert ei3.value.code == "record_unowned" and int(ei3.value.exit_code) == 2


def test_script_collision(tmp_path: Path, monkeypatch: Any) -> None:
    """Verify foreign console_scripts refusal, PATH shadow refusal, and non-shadowing redacted PATH warnings."""
    site, scripts_dir, init_file, cli_file, _, good_record = _make_install(tmp_path / "env2")
    ours = _FakeDist("agent-bus-server", "0.3.0", scripts=dict(_EXPECTED_SCRIPTS), record=good_record, root=site)
    original_guard = _identity.guard

    def historical_guard(**kwargs):
        return original_guard(expected_version="0.3.0", **kwargs)

    monkeypatch.setattr(_identity, "guard", historical_guard)
    foreign = _FakeDist("other-package", "1.0.0", scripts={"agent-bus-mcp": "other:main"})

    with pytest.raises(ManagedError) as ei:
        _identity.guard(
            argv0="agent-bus-server",
            path_env=str(scripts_dir),
            distributions=[ours, foreign],
            script_dir=scripts_dir,
            package_file=init_file,
            cli_file=cli_file,
        )
    assert ei.value.code == "script_collision" and int(ei.value.exit_code) == 2

    monkeypatch.setattr(_identity.importlib_metadata, "distributions", lambda: [ours, foreign])
    out = io.StringIO()
    err = io.StringIO()
    rc = cli.main(["init", "--json"], stdin=io.StringIO(""), stdout=out, stderr=err)
    assert rc == 2 and json.loads(out.getvalue())["error"] == "script_collision"

    suffix = ".exe" if os.name == "nt" else ""
    late_dir = tmp_path / "late_bin"
    late_dir.mkdir()
    late_exe = late_dir / f"agent-bus-mcp{suffix}"
    late_exe.write_bytes(b"#!/bin/sh\necho old\n")
    if os.name != "nt":
        late_exe.chmod(0o755)
    meta_warn = _identity.guard(
        argv0="agent-bus-server",
        path_env=f"{scripts_dir}{os.pathsep}{late_dir}",
        distributions=[ours],
        script_dir=scripts_dir,
        package_file=init_file,
        cli_file=cli_file,
    )
    assert meta_warn["collisions"] == ["foreign_path:agent-bus-mcp"]
    assert str(late_dir) not in " ".join(meta_warn["collisions"])

    shadow_dir = tmp_path / "shadow_bin"
    shadow_dir.mkdir()
    shadow_exe = shadow_dir / f"agent-bus-server{suffix}"
    shadow_exe.write_bytes(b"#!/bin/sh\necho hijacked\n")
    if os.name != "nt":
        shadow_exe.chmod(0o755)
    with pytest.raises(ManagedError) as ei2:
        _identity.guard(
            argv0="agent-bus-server",
            path_env=f"{shadow_dir}{os.pathsep}{scripts_dir}",
            distributions=[ours],
            script_dir=scripts_dir,
            package_file=init_file,
            cli_file=cli_file,
        )
    assert ei2.value.code in ("launcher_unverified", "launcher_shadowed") and int(ei2.value.exit_code) == 2


def test_consumer_argv(monkeypatch: Any) -> None:
    """Verify server.json uvx stdio consumer contract and empty-argv non-TTY proxy dispatch with zero stdout noise."""
    manifest_path = REPO / "server.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.is_file() else _CANONICAL_MANIFEST
    assert manifest["packages"][0]["runtimeHint"] == "uvx"
    assert manifest["packages"][0]["identifier"] == "agent-bus-server"
    assert manifest["packages"][0]["transport"] == {"type": "stdio"}
    assert "packageArguments" not in manifest["packages"][0]

    invoked: list[dict[str, Any]] = []

    def _fake_proxy(root: Path, *, seat: str | None = None, check: bool = False, **kw: Any) -> int:
        invoked.append({"root": root, "seat": seat, "check": check})
        return 0

    monkeypatch.setattr("agent_bus_mcp.proxy.run", _fake_proxy)
    out = io.StringIO()
    err = io.StringIO()
    rc = cli.main(
        [],
        identity=lambda: {"distribution": "agent-bus-server", "version": "0.3.1"},
        stdin=io.StringIO(""),
        stdout=out,
        stderr=err,
    )
    assert rc == 0 and out.getvalue() == "" and err.getvalue() == ""
    assert len(invoked) == 1 and invoked[0]["seat"] is None and invoked[0]["check"] is False


def test_invalid_manifest(tmp_path: Path) -> None:
    """Verify verify_server_manifest rejects schema, case, version, transport, remote, env, and pinned-schema digest drift."""
    if vd is None:
        pytest.skip("tools/verify_distribution.py not present in source-free installed test layout")
    manifest_path = REPO / "server.json"
    base = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.is_file() else copy.deepcopy(_CANONICAL_MANIFEST)
    assert vd.verify_server_manifest(base) == []

    mutations: list[tuple[str, Any]] = [
        ("manifest:schema_url_mismatch", {**base, "$schema": "https://example.com/old.json"}),
        ("manifest:name_mismatch", {**base, "name": "io.github.paraproservices/agent-bus-server"}),
        ("manifest:version_mismatch", {**base, "version": "0.2.2"}),
        ("manifest:repository_mismatch", {**base, "repository": {"url": "https://example.com/r", "source": "git"}}),
        ("manifest:unexpected_remotes", {**base, "remotes": [{"type": "streamable-http", "url": "https://example.com"}]}),
    ]
    for expected_err, mutated in mutations:
        errs = vd.verify_server_manifest(mutated)
        assert expected_err in errs, f"expected {expected_err} in {errs}"

    for mutator, expected_err in (
        (lambda d: d["packages"][0].__setitem__("version", "0.2.2"), "manifest:package_version_or_hint"),
        (lambda d: d["packages"][0].__setitem__("runtimeHint", "npx"), "manifest:package_version_or_hint"),
        (lambda d: d["packages"][0].__setitem__("transport", {"type": "streamable-http"}), "manifest:transport_must_be_stdio"),
        (lambda d: d["packages"][0]["environmentVariables"][0].__setitem__("isSecret", True), "manifest:env_vars_mismatch"),
    ):
        cand = copy.deepcopy(base)
        mutator(cand)
        assert expected_err in vd.verify_server_manifest(cand)

    mini_schema = tmp_path / "mini.schema.json"
    schema_bytes = json.dumps(
        {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "required": ["name", "version"],
            "properties": {"name": {"type": "string"}, "version": {"const": "0.3.1"}},
        }
    ).encode("utf-8")
    mini_schema.write_bytes(schema_bytes)
    lock = {
        "mcp_registry_schema": {
            "bytes": len(schema_bytes),
            "sha256": hashlib.sha256(schema_bytes).hexdigest(),
        }
    }
    assert vd.verify_server_manifest(base, schema_path=mini_schema, toolchain_lock=lock) == []

    default_errs = vd.verify_server_manifest(base, schema_path=mini_schema)
    assert "schema:byte_length_mismatch" in default_errs and "schema:sha256_mismatch" in default_errs

    bad_lock = {"mcp_registry_schema": {"bytes": len(schema_bytes), "sha256": "0" * 64}}
    assert "schema:sha256_mismatch" in vd.verify_server_manifest(base, schema_path=mini_schema, toolchain_lock=bad_lock)
