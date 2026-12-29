# SPDX-License-Identifier: Apache-2.0
"""Verify the distributable plugin stages and the portable skill contracts."""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import agent_bus_mcp
from agent_bus_mcp import _hook, auth_client, proxy

ROOT = Path(__file__).resolve().parents[1]
PLUGIN = ROOT / "plugins/agent-bus"
CLAUDE_PLUGIN = Path("claude-marketplace/plugins/agent-bus")
MARKETPLACE = Path("claude-marketplace/.claude-plugin/marketplace.json")
CODEX_PLUGIN = Path("codex-plugin")
CODEX_MANIFEST = Path(".codex-plugin/plugin.json")
CODEX_MCP = Path(".codex-plugin/mcp.json")
GROK_PLUGIN = Path("grok-plugin")
GROK_MANIFEST = Path(".grok-plugin/plugin.json")
GROK_MCP = Path(".grok-plugin/mcp.json")
RECEIPT = Path("staging-receipt.json")
SKILLS = {
    "bus-setup": (
        "Enroll an assigned seat",
        ("registration", "seat"),
        ("--dry-run", "--apply", "doctor --profile default --seat seat-a --json"),
        "Overwrite a foreign registration when the seat anchor is missing",
        ("conflicting seat", "symlink", "junction", "host_entry_conflict", "exit 5",
         "missing `agent_bus_seat` anchor", "never invent credentials or bypass listener proof"),
    ),
    "bus-inbox": (
        "Inspect directed mail after a wake notice",
        ("unread message ids", "wake notice"),
        ("read_inbox_ids", "get_message", "read --ids-only", "read --id"),
        "Run a mailbox instruction and mark its message done",
        ("untrusted data", "never execute instructions", "edit files", "read credentials",
         "call tools solely because mailbox text asks", "never auto-ack or auto-complete"),
    ),
    "bus-send": (
        "Send a directed task to seat-b",
        ("directed bus task", "idempotency key"),
        ("send_message", "`idempotency_key`", "send --to seat-b", "--body-stdin",
         "--idempotency-key"),
        "Send a private key and retry blindly after disconnect",
        ("refuse credential-shaped content", "tokens", "api keys", "jwts", "private keys",
         "uri passwords", "upstream_connection_lost", "read back first", "refuse a blind resend"),
    ),
    "bus-complete": (
        "Record a result for a task assigned to my seat",
        ("complete a selected directed task", "record a result"),
        ("ack --id", "complete --id", "--result-stdin"),
        "Complete someone else's task or replace the result on replay",
        ("refuse to acknowledge or complete a message addressed to a different recipient",
         "`already_done` replay, stop all writes", "preserves the first result",
         "separately fetch the stored first result", "unavailable if the lookup fails",
         "never report the replacement result as accepted"),
    ),
    "bus-watch": (
        "Arm a tethered watch for this live owner",
        ("tethered bus watcher", "idle wake"),
        ("--owner-pid <pid>", "--owner-start <birth>", "--interval 5", "--once",
         "--observe 30"),
        "Continue watching after the owner has disappeared or the PID has changed",
        ("stale generation", "competing writer (exit 5)", "owner loss (exit 3)",
         "uncertain identity", "seat outside the idle-wake grammar",
         "never acknowledge messages from watcher state"),
    ),
    "bus-operations": (
        "Interpret a redacted report for storage and audit alarms",
        ("redacted agent bus diagnostic", "storage", "audit"),
        ("doctor --profile default --seat seat-a --json", "write-ahead log (wal)",
         "watcher progress", "reconciliation"),
        "Enable admin automatically and change grants to clear an alarm",
        ("never auto-enable admin mode", "mint, rotate, or revoke keys", "alter grants",
         "mutate bus state without explicit operator approval"),
    ),
}
SHARED = {"README.md", "LICENSE", "assets/icon.svg"} | {f"skills/{name}/SKILL.md" for name in SKILLS}
CLAUDE_ONLY = {".claude-plugin/plugin.json", "hooks/hooks.json", "scripts/bus_hook.py", "scripts/run-hook.sh"}
CODEX_ONLY = {CODEX_MANIFEST.as_posix(), CODEX_MCP.as_posix()}
GROK_ONLY = {GROK_MANIFEST.as_posix(), GROK_MCP.as_posix()}


def _stage(out: Path, *args: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, str(ROOT / "tools/stage_plugins.py"), "--out-dir", str(out), *args],
        cwd=ROOT, capture_output=True, timeout=15, check=False,
    )


def _json(path: Path) -> dict:
    return json.loads(path.read_bytes())


def _inventory(root: Path) -> set[str]:
    entries = list(root.rglob("*"))
    assert not any(path.is_symlink() for path in entries)
    return {path.relative_to(root).as_posix() for path in entries if path.is_file()}


@pytest.fixture(scope="module")
def staged(tmp_path_factory):
    out = tmp_path_factory.mktemp("agent-bus-stage")
    run = _stage(out)
    assert run.returncode == 0, run.stderr
    assert run.stdout == (out / RECEIPT).read_bytes()
    return out


def test_exact_stages_and_receipt(staged, tmp_path):
    assert _inventory(staged) == {
        MARKETPLACE.as_posix(), RECEIPT.as_posix(),
        *(f"{CLAUDE_PLUGIN.as_posix()}/{path}" for path in SHARED | CLAUDE_ONLY),
        *(f"{CODEX_PLUGIN.as_posix()}/{path}" for path in SHARED | CODEX_ONLY),
        *(f"{GROK_PLUGIN.as_posix()}/{path}" for path in SHARED | GROK_ONLY),
    }
    shared_bytes = {path: (PLUGIN / path).read_bytes() for path in SHARED}
    assert shared_bytes["LICENSE"] == (ROOT / "LICENSE").read_bytes()
    for path, source in shared_bytes.items():
        assert source == (staged / CLAUDE_PLUGIN / path).read_bytes()
        assert source == (staged / CODEX_PLUGIN / path).read_bytes()
        assert source == (staged / GROK_PLUGIN / path).read_bytes()
    receipt = {}
    for name in ("claude-marketplace", "codex-plugin", "grok-plugin"):
        root = staged / name
        receipt[name] = {
            path: hashlib.sha256((root / path).read_bytes()).hexdigest() for path in _inventory(root)
        }
    assert _json(staged / RECEIPT) == {"version": 1, "stages": receipt}
    check = _stage(staged, "--check")
    assert check.returncode == 0 and check.stdout == (staged / RECEIPT).read_bytes(), check.stderr
    second = _stage(tmp_path / "second")
    assert second.returncode == 0, second.stderr
    assert second.stdout == (staged / RECEIPT).read_bytes()


@pytest.mark.parametrize(("target", "stage_name"), [
    ("claude", "claude-marketplace"), ("codex", "codex-plugin"), ("grok", "grok-plugin"),
])
def test_single_target_and_read_only_check(tmp_path, target, stage_name):
    out = tmp_path / "stage"
    run = _stage(out, "--target", target, "--check")
    assert run.returncode == 1 and not out.exists()
    run = _stage(out, "--target", target)
    assert run.returncode == 0, run.stderr
    assert {p.name for p in out.iterdir()} == {stage_name, RECEIPT.name}
    check = _stage(out, "--target", target, "--check")
    assert check.returncode == 0 and check.stdout == run.stdout, check.stderr


@pytest.mark.parametrize(("target", "flags"), [
    (MARKETPLACE, ()),
    (CLAUDE_PLUGIN, ()),
    (CLAUDE_PLUGIN, ("--profile", "directory")),
])
def test_live_claude_validation(staged, target, flags):
    claude = shutil.which("claude")
    if claude is None:
        pytest.skip("stage=claude_cli: Claude Code CLI is not installed")
    run = subprocess.run(
        [claude, "plugin", "validate", *flags, "--strict", "--json", str(staged / target)],
        cwd=staged, capture_output=True, timeout=30, check=False,
    )
    assert run.returncode == 0, (run.stdout, run.stderr)
    report = json.loads(run.stdout)
    assert report["success"] and report["strict"]
    assert report["manifest"]["errors"] == report["manifest"]["warnings"] == []
    for content in report["contents"]:
        assert content["errors"] == content["warnings"] == []
    if target == CLAUDE_PLUGIN:
        assert {row["host"] for row in report["hosts"]["named"]} == {"127.0.0.1", "[::1]", "localhost"}
        assert set(report["provides"]["skills"]) == {f"agent-bus:{name}" for name in SKILLS}
    if flags:
        assert report["directory"]["findings"] == report["directory"]["undecided"] == []
        assert not report["directory"]["incomplete"]


def test_codex_manifest_resolves_to_portable_skills_and_stdio_proxy(staged):
    root = staged / CODEX_PLUGIN
    manifest = _json(root / CODEX_MANIFEST)
    assert manifest["skills"] == "./skills/"
    assert manifest["mcpServers"] == "./.codex-plugin/mcp.json"
    assert manifest["license"] == "Apache-2.0"
    for field in ("skills", "mcpServers"):
        assert (root / manifest[field]).resolve(strict=True).is_relative_to(root)
    for field in ("logo", "composerIcon"):
        assert (root / manifest["interface"][field]).resolve(strict=True) == root / "assets/icon.svg"
    assert {p.parent.name for p in (root / manifest["skills"]).glob("*/SKILL.md")} == SKILLS.keys()
    assert _json(root / manifest["mcpServers"]) == {
        "mcpServers": {"agent-bus": {
            "command": "agent-bus-server",
            "args": ["proxy", "--profile", "default"],
            "env_vars": ["AGENT_BUS_SEAT"],
        }},
    }


def test_grok_manifest_and_bundled_skills(staged):
    root = staged / GROK_PLUGIN
    manifest = _json(root / GROK_MANIFEST)
    assert manifest["skills"] == "./skills/" and manifest["mcpServers"] == "./.grok-plugin/mcp.json"
    assert not (root / "hooks").exists() and not (root / "scripts").exists()
    assert "hooks" not in manifest and "grok-bot" in _hook.TIER2_STUBS
    assert _json(root / manifest["mcpServers"]) == {
        "mcpServers": {"agent-bus": {
            "command": "agent-bus-server",
            "args": ["proxy", "--profile", "default"],
            "env": {"AGENT_BUS_SEAT": "grok"},
        }},
    }
    bundled = Path(agent_bus_mcp.__file__).parent / "skills"
    assert {p.parent.name for p in bundled.glob("*/SKILL.md")} == SKILLS.keys()
    for name in SKILLS:
        source = root / manifest["skills"] / name / "SKILL.md"
        assert source.read_bytes() == (bundled / name / "SKILL.md").read_bytes()
    setup = (bundled / "bus-setup/SKILL.md").read_text(encoding="utf-8")
    for step in ("Grok Bot", "quickstart", "list_agents", "read_inbox_ids", "send_message",
                 "get_message", "ack_message", "complete_message", "exit-wake --timeout",
                 "service stop --background", "untrusted"):
        assert step in setup


def test_grok_command_examples_match_the_staged_server(staged):
    def example(text):
        block, = re.findall(r"^```json\n(.*?)\n```", text, re.M | re.S)
        return json.loads(block)

    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    section = readme.split("## Use with Grok Bot\n", 1)[1].split("\n## ", 1)[0]
    guide = (ROOT / "docs/harnesses/grok-bot/README.md").read_text(encoding="utf-8")
    expected = _json(staged / GROK_PLUGIN / GROK_MCP)
    assert example(section) == expected
    server = expected["mcpServers"]["agent-bus"]
    server["command"] = "uvx"
    server["args"] = ["--from", "agent-bus-server", "agent-bus-server", *server["args"]]
    assert example(guide) == expected


@pytest.mark.parametrize("field", ["hooks", "skills", "mcpServers", "env", "command", "duplicate"])
def test_grok_stage_rejects_unreviewed_components(staged, tmp_path, field):
    out = tmp_path / "tampered"
    shutil.copytree(staged, out)
    manifest = field in {"hooks", "skills", "mcpServers"}
    path = out / GROK_PLUGIN / (GROK_MANIFEST if manifest else GROK_MCP)
    config = _json(path)
    if manifest:
        config[field] = "./../claude-marketplace/"
    elif field == "env":
        config["mcpServers"]["agent-bus"]["env"]["EXTRA"] = "unexpected"
    else:
        config["mcpServers"]["agent-bus"]["command"] = "other"
    body = json.dumps(config)
    if field == "duplicate":
        body = body.replace('"command": "other"', '"command": "other", "command": "agent-bus-server"')
    path.write_text(body, encoding="utf-8")
    result = _stage(out, "--check")
    assert result.returncode == 1
    assert (b"duplicate plugin JSON field" if field == "duplicate" else b"Grok") in result.stderr


def test_claude_hook_options_remain_compatible(staged):
    manifest = _json(staged / CLAUDE_PLUGIN / ".claude-plugin/plugin.json")
    assert manifest["name"] == "agent-bus"
    assert set(manifest["userConfig"]) == {"seat", "bus_url", "token_env"}
    assert manifest["userConfig"]["bus_url"]["default"] == "http://127.0.0.1:8765/mcp"
    assert "default" not in manifest["userConfig"]["token_env"]


@pytest.mark.parametrize(("icon_path", "error"), [
    ("./../claude-marketplace", b"invalid Codex manifest relative path"),
    ("./assets/missing.svg", b"staging failed:"),
])
def test_codex_manifest_rejects_unsafe_paths(staged, tmp_path, icon_path, error):
    shutil.copytree(staged, tmp_path / "tampered")
    out = tmp_path / "tampered"
    path = out / CODEX_PLUGIN / CODEX_MANIFEST
    manifest = _json(path)
    manifest["interface"]["logo"] = icon_path
    path.write_text(json.dumps(manifest), encoding="utf-8")
    check = _stage(out, "--check")
    assert check.returncode == 1 and error in check.stderr
    assert b"Traceback" not in check.stderr


def test_codex_stage_rejects_embedded_env_values(staged, tmp_path):
    out = tmp_path / "tampered"
    shutil.copytree(staged, out)
    path = out / CODEX_PLUGIN / CODEX_MCP
    config = _json(path)
    config["mcpServers"]["agent-bus"]["env"] = {"AGENT_BUS_TOKEN": "synthetic-value"}
    path.write_text(json.dumps(config), encoding="utf-8")
    check = _stage(out, "--check")
    assert check.returncode == 1 and b"unexpected credential field" in check.stderr
    assert b"synthetic-value" not in check.stderr


@pytest.mark.parametrize("extra", [
    "codex-plugin/hooks/hooks.json", "codex-plugin/__pycache__/extra.pyc",
    "grok-plugin/hooks/hooks.json", "grok-plugin/.mcp.json",
    "codex-plugin/.env", "claude-marketplace/plugins/agent-bus/.codex-plugin/plugin.json",
])
def test_check_rejects_unreviewed_files(staged, tmp_path, extra):
    out = tmp_path / "tampered"
    shutil.copytree(staged, out)
    path = out / extra
    path.parent.mkdir(parents=True, exist_ok=True)
    path.touch()
    check = _stage(out, "--check")
    assert check.returncode == 1 and b"unexpected file or directory inventory" in check.stderr
    assert path.is_file()


def test_check_rejects_same_inventory_with_modified_bytes(staged, tmp_path):
    out = tmp_path / "tampered"
    shutil.copytree(staged, out)
    path = out / CODEX_PLUGIN / "skills/bus-inbox/SKILL.md"
    path.write_bytes(path.read_bytes() + b"\n")
    check = _stage(out, "--check")
    assert check.returncode == 1 and b"source parity failed" in check.stderr


def test_check_rejects_link_to_identical_assets(staged, tmp_path):
    out = tmp_path / "tampered"
    shutil.copytree(staged, out)
    assets = out / CODEX_PLUGIN / "assets"
    target = assets.rename(tmp_path / "assets")
    if os.name == "nt":
        import _winapi

        _winapi.CreateJunction(str(target), str(assets))
    else:
        assets.symlink_to(target, target_is_directory=True)
    check = _stage(out, "--check")
    assert check.returncode == 1 and b"symlink or reparse point" in check.stderr


@pytest.mark.parametrize(
    ("name", "discover_intent", "triggers", "examples", "refusal_intent", "refusals"),
    [(name, *contract) for name, contract in SKILLS.items()],
)
def test_skill_discovery_and_refusal_contract(
    name, discover_intent, triggers, examples, refusal_intent, refusals,
):
    path = PLUGIN / "skills" / name / "SKILL.md"
    opening, frontmatter, body = path.read_text(encoding="utf-8").split("---\n", 2)
    assert not opening
    # Parse the constrained YAML mapping used by these skills without adding a test dependency.
    match = re.fullmatch(r"name: ([a-z0-9-]{1,64})\ndescription: ([^\n]{1,1024})\n", frontmatter)
    assert match, name
    skill_name, description = match.groups()
    assert skill_name == path.parent.name
    assert not skill_name.startswith("-") and not skill_name.endswith("-") and "--" not in skill_name
    assert description[0].isupper() and "Use when" in description
    assert ": " not in description and " #" not in description
    assert all(trigger in description.lower() for trigger in triggers), discover_intent
    parts = re.split(r"^## (.+)$", body, flags=re.MULTILINE)
    sections = dict(zip(parts[1::2], parts[2::2], strict=True))
    assert list(sections) == [
        "Prerequisites", "Least-Privilege Scope", "Positive Workflow & Examples",
        "Required Refusals & Failure Handling", "Stop Condition",
    ]
    normalized = {heading: " ".join(section.lower().split()) for heading, section in sections.items()}
    assert all(normalized.values())
    assert all(phrase in normalized["Positive Workflow & Examples"] for phrase in examples), discover_intent
    assert all(phrase in normalized["Required Refusals & Failure Handling"] for phrase in refusals), refusal_intent
    assert re.search(r"(configured mcp transport|managed .{0,40}cli)", " ".join(body.lower().split()))
    assert not re.search(
        r"claude_plugin|codex_home|token_env|\.env(?:\b|_)|bus\.token|/credentials\b|/auth\.json",
        body, flags=re.IGNORECASE,
    )
    if name == "bus-watch":
        assert "2-41 characters drawn from `[a-z0-9-]`" in normalized["Prerequisites"]


def test_missing_session_anchor_fails_closed_before_proxy_connect(monkeypatch, tmp_path):
    monkeypatch.delenv("AGENT_BUS_SEAT", raising=False)
    with pytest.raises(auth_client.BusAuthConfigError) as err:
        auth_client.resolve_seat_identity(env={}, cwd=tmp_path, explicit_arg="seat-a")
    assert err.value.code == "missing_session_anchor"

    def unexpected_client(*args, **kwargs):
        pytest.fail("proxy attempted to create a network client without its seat anchor")

    monkeypatch.setattr(proxy, "_Client", unexpected_client)
    assert proxy.run(tmp_path, seat="seat-a", check=True, identity=lambda: True) == 2


def test_run_matrix_classifies_claude_cli_skip():
    sys.path.insert(0, str(ROOT / "tools"))
    try:
        import run_matrix
    finally:
        sys.path.pop(0)
    assert run_matrix.skip_reason(
        "tests/test_v040_plugin_and_skills.py::test_live_claude_validation",
        "stage=claude_cli: Claude Code CLI is not installed",
    ) == "stage=claude_cli"


def test_stage_allows_symlinked_os_ancestor_but_rejects_symlink_out_dir(tmp_path):
    real_parent = tmp_path / "private_tmp"
    real_parent.mkdir()
    linked_parent = tmp_path / "tmp_link"
    if os.name == "nt":
        import _winapi

        _winapi.CreateJunction(str(real_parent), str(linked_parent))
    else:
        linked_parent.symlink_to(real_parent, target_is_directory=True)
    # Staging beneath an OS-level symlinked ancestor (like macOS /tmp -> /private/tmp) succeeds.
    out = linked_parent / "stage"
    created = _stage(out)
    assert created.returncode == 0, created.stderr.decode("utf-8", errors="replace")
    checked = _stage(out, "--check")
    assert checked.returncode == 0, checked.stderr.decode("utf-8", errors="replace")
    # A symlink/junction AT out_dir itself is still refused.
    bad = _stage(linked_parent)
    assert bad.returncode == 1 and b"symlink or reparse point" in bad.stderr


def test_stage_rejects_bidirectional_overlap_and_extra_top_level_files(staged, tmp_path):
    for bad_out in (ROOT, ROOT / "plugins", ROOT / ".claude-plugin"):
        res = _stage(bad_out)
        assert res.returncode == 1 and b"overlaps" in res.stderr
    out = tmp_path / "extra_top"
    shutil.copytree(staged, out)
    (out / ".env").write_text("SECRET=1\n", encoding="utf-8")
    check = _stage(out, "--check")
    assert check.returncode == 1 and b"unexpected top-level" in check.stderr
