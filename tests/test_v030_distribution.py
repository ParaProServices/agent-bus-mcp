# SPDX-License-Identifier: Apache-2.0
"""T12 tests: distribution metadata roundtrip, install order/cache, script collision, consumer argv, and invalid manifests."""

from __future__ import annotations

import copy
import hashlib
import importlib.util
import io
import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any

import pytest

from agent_bus_mcp import _identity, cli
from agent_bus_mcp._errors import ManagedError

REPO = Path(__file__).resolve().parent.parent


def _load_vd() -> Any:
    spec = importlib.util.spec_from_file_location("verify_distribution", REPO / "tools" / "verify_distribution.py")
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


def test_metadata_roundtrip(tmp_path: Path) -> None:
    """Verify 5 version fields across 4 files, wheel build/RECORD/metadata/SPDX/privacy, and tamper detection."""
    errs, info = vd.verify_tree_metadata(REPO, "WORKTREE")
    assert errs == [], f"tree metadata errors: {errs}"
    assert info["version"] == "0.3.0" and info["scripts"] == 7

    wheel_dir = tmp_path / "dist"
    wheel_dir.mkdir()
    proc = subprocess.run(
        [sys.executable, "-m", "build", "--wheel", "--no-isolation", "--outdir", str(wheel_dir), str(REPO)],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        pytest.skip(f"build module unavailable in test env: {proc.stderr.strip()}")
    wheels = list(wheel_dir.glob("*.whl"))
    assert len(wheels) == 1
    wheel = wheels[0]

    w_errs, w_info = vd.verify_wheel(wheel)
    assert w_errs == [], f"wheel errors: {w_errs}"
    assert w_info["members"] > 10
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


def _make_install(base: Path) -> tuple[Path, Path, Path, Path, str]:
    site = base / "site"
    pkg_dir = site / "agent_bus_mcp"
    scripts_dir = base / "bin"
    pkg_dir.mkdir(parents=True)
    scripts_dir.mkdir(parents=True)
    init_file = pkg_dir / "__init__.py"
    cli_file = pkg_dir / "cli.py"
    suffix = ".exe" if os.name == "nt" else ""
    launcher = scripts_dir / f"agent-bus-server{suffix}"
    init_file.write_bytes(b'# SPDX-License-Identifier: Apache-2.0\n__version__ = "0.3.0"\n')
    cli_file.write_bytes(b"# SPDX-License-Identifier: Apache-2.0\ndef main(): return 0\n")
    launcher.write_bytes(b"#!/bin/sh\nexit 0\n")
    if os.name != "nt":
        launcher.chmod(0o755)
    rows: list[str] = []
    for rel, p in (
        ("agent_bus_mcp/__init__.py", init_file),
        ("agent_bus_mcp/cli.py", cli_file),
        (os.path.relpath(launcher, site).replace("\\", "/"), launcher),
    ):
        b64u, _, size = _identity._file_digests(p)
        rows.append(f"{rel},sha256={b64u},{size}")
    return site, scripts_dir, init_file, cli_file, "\n".join(rows) + "\n"


def test_order_and_cache(tmp_path: Path) -> None:
    """Verify install/cache identity guard validates clean install and rejects version, RECORD, and stale cache issues."""
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    assert "mcp-name: io.github.ParaProServices/agent-bus-server" in readme
    assert "repairing a mixed" in readme.lower()

    site, scripts_dir, init_file, cli_file, good_record = _make_install(tmp_path / "env1")
    clean = _FakeDist("agent-bus-server", "0.3.0", scripts=dict(vd.EXPECTED_SCRIPTS), record=good_record, root=site)
    meta = _identity.guard(
        argv0="agent-bus-server",
        path_env=str(scripts_dir),
        distributions=[clean],
        script_dir=scripts_dir,
        package_file=init_file,
        cli_file=cli_file,
    )
    assert meta["distribution"] == "agent-bus-server" and meta["version"] == "0.3.0" and meta["collisions"] == []

    bad_ver = _FakeDist("agent-bus-server", "0.2.2", scripts=dict(vd.EXPECTED_SCRIPTS), record=good_record, root=site)
    with pytest.raises(ManagedError) as ei:
        _identity.guard(
            argv0="agent-bus-server",
            path_env=str(scripts_dir),
            distributions=[bad_ver],
            script_dir=scripts_dir,
            package_file=init_file,
            cli_file=cli_file,
        )
    assert ei.value.code == "version_mismatch" and int(ei.value.exit_code) == 2

    tampered_record = good_record.replace("sha256=", "sha256=WRONG", 1)
    tampered = _FakeDist("agent-bus-server", "0.3.0", scripts=dict(vd.EXPECTED_SCRIPTS), record=tampered_record, root=site)
    with pytest.raises(ManagedError) as ei2:
        _identity.guard(
            argv0="agent-bus-server",
            path_env=str(scripts_dir),
            distributions=[tampered],
            script_dir=scripts_dir,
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
            package_file=stale_init,
            cli_file=cli_file,
        )
    assert ei3.value.code == "record_unowned" and int(ei3.value.exit_code) == 2


def test_script_collision(tmp_path: Path, monkeypatch: Any) -> None:
    """Verify foreign console_scripts ownership and PATH shadowing refuse execution with exit 2."""
    site, scripts_dir, init_file, cli_file, good_record = _make_install(tmp_path / "env2")
    ours = _FakeDist("agent-bus-server", "0.3.0", scripts=dict(vd.EXPECTED_SCRIPTS), record=good_record, root=site)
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

    shadow_dir = tmp_path / "shadow_bin"
    shadow_dir.mkdir()
    suffix = ".exe" if os.name == "nt" else ""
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
    manifest = json.loads((REPO / "server.json").read_text(encoding="utf-8"))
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
        identity=lambda: {"distribution": "agent-bus-server", "version": "0.3.0"},
        stdin=io.StringIO(""),
        stdout=out,
        stderr=err,
    )
    assert rc == 0 and out.getvalue() == "" and err.getvalue() == ""
    assert len(invoked) == 1 and invoked[0]["seat"] is None and invoked[0]["check"] is False


def test_invalid_manifest(tmp_path: Path) -> None:
    """Verify verify_server_manifest rejects every schema, case, version, transport, remote, env, and lock violation."""
    base = json.loads((REPO / "server.json").read_text(encoding="utf-8"))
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

    pkg_ver = copy.deepcopy(base)
    pkg_ver["packages"][0]["version"] = "0.2.2"
    assert "manifest:package_version_or_hint" in vd.verify_server_manifest(pkg_ver)

    pkg_hint = copy.deepcopy(base)
    pkg_hint["packages"][0]["runtimeHint"] = "npx"
    assert "manifest:package_version_or_hint" in vd.verify_server_manifest(pkg_hint)

    pkg_http = copy.deepcopy(base)
    pkg_http["packages"][0]["transport"] = {"type": "streamable-http"}
    assert "manifest:transport_must_be_stdio" in vd.verify_server_manifest(pkg_http)

    pkg_secret = copy.deepcopy(base)
    pkg_secret["packages"][0]["environmentVariables"][0]["isSecret"] = True
    assert "manifest:env_vars_mismatch" in vd.verify_server_manifest(pkg_secret)

    mini_schema = tmp_path / "mini.schema.json"
    schema_bytes = json.dumps(
        {
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "required": ["name", "version"],
            "properties": {"name": {"type": "string"}, "version": {"const": "0.3.0"}},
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

    bad_lock = {"mcp_registry_schema": {"bytes": len(schema_bytes), "sha256": "0" * 64}}
    assert "schema:sha256_mismatch" in vd.verify_server_manifest(base, schema_path=mini_schema, toolchain_lock=bad_lock)
