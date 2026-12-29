# SPDX-License-Identifier: Apache-2.0
"""Matrix identity, evidence integrity, isolated imports and protected boundary controls."""

import json
import os
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import protected_gate as gate
import receipts
import run_matrix as matrix
import smoke_v031 as smoke

ROOT = Path(__file__).resolve().parents[1]
HEADER = dict(ref="c" * 40, contract_sha256="d" * 64, lock_sha256="e" * 64)


def test_thirteen_cells():
    assert {
        (name, py)
        for name in ("Linux", "Windows", "Darwin")
        for py in ("3.11", "3.12", "3.13", "3.14", "3.15")
        if (name, py) not in {("Darwin", "3.14"), ("Darwin", "3.15")}
    } == matrix.CELLS
    assert len(matrix.CELLS) == 13
    assert len(matrix.select("T02,T03::test_actual_old_wheel,T03::test_schema_equality_v022")) == 8
    assert len(matrix.select("T02")) == 6
    with pytest.raises(ValueError):
        matrix.select("T02::test_missing")


def test_installed_origins(tmp_path):
    matrix.installed(tmp_path, ["src/agent_bus_mcp/__init__.py", "tests/contracts/coverage.json"])
    assert not (tmp_path / "src").exists()
    matrix.origin(tmp_path / "tests/contracts/coverage.json", tmp_path)
    with pytest.raises(ValueError):
        matrix.origin(ROOT / "src/agent_bus_mcp", tmp_path)
    with pytest.raises(ValueError):
        matrix.skip_reason("unreviewed", "anything")


def test_isolated_job_can_import_relay_tools(tmp_path):
    """The protected runner gets the relay files without a source checkout."""
    matrix.installed(tmp_path, [*gate.RELAY_FILES, gate.DELTA])
    probe = (
        "import sys; sys.path.insert(0, 'tools'); "
        "from run_matrix import installed_origin; "
        "from protected_gate import SELECT_BY_MODE"
    )
    subprocess.run([sys.executable, "-I", "-c", probe], cwd=tmp_path, check=True)


def test_digest_required(tmp_path, monkeypatch):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    monkeypatch.setenv("RECEIPT_PUBLIC_KEY", key.public_key().public_bytes_raw().hex())
    path = tmp_path / "signed.jsonl"
    files = {"src/a.py": "1" * 64}
    code = receipts.file_map_hash(files)
    writer = receipts.ReceiptWriter(
        path, "run", code, "b" * 64, "protected", "protected", header={**HEADER, "file_map": files}
    )
    matrix.record(writer, "id", "pass", dict(clean=True))
    writer.finish(exit_status=0, signature=matrix.sign(writer, key.private_bytes_raw().hex()))
    assert not receipts.verify_receipt_file(path, profile="protected")
    assert receipts.verify_receipt_file(path, profile="protected", expected_code_sha256="c" * 64)
    monkeypatch.setenv("RECEIPT_PUBLIC_KEY", "0" * 64)
    assert receipts.verify_receipt_file(path, profile="protected")


def test_available_prefix(tmp_path):
    out = tmp_path / "public.jsonl"
    writer = receipts.ReceiptWriter(out, "run", "a" * 64, "b" * 64, "source")
    for node, reason in matrix.SKIPS.items():
        matrix.record(writer, node, "skipped", node, matrix.skip_reason(node, reason))
    assert receipts.verify_receipt_file(out)
    writer.finish(exit_status=0)
    assert not receipts.verify_receipt_file(out)
    with pytest.raises(ValueError):
        matrix.aggregate(tmp_path, code="a" * 64)


def test_artifact_smoke(tmp_path):
    exe = tmp_path / "installed"
    seat = "seat-a"
    entry = dict(
        command=str(exe),
        args=["proxy", "--profile", "default", "--seat", seat],
        env={"AGENT_BUS_SEAT": seat},
    )
    smoke.check_entry(entry, exe, seat)
    with pytest.raises(ValueError):
        smoke.check_entry(dict(entry, env={}), exe, seat)
    requests = [json.loads(line)["method"] for line in smoke.frames().splitlines()]
    assert requests == ["initialize", "notifications/initialized", "tools/list", "tools/call"]
    frames = {
        0: {"protocolVersion": "2025-06-18"},
        2: {"tools": [{"name": "whoami"}]},
        3: {"structuredContent": {"seat": seat, "ok": True}},
    }
    raw = b"\n".join(
        matrix.canonical(dict(jsonrpc="2.0", id=i, result=v)) for i, v in frames.items()
    )
    smoke.roundtrip(raw, seat)
    with pytest.raises(ValueError):
        smoke.roundtrip(raw, "seat-b")


def test_fork_and_protected_gate_controls(tmp_path):
    identity = matrix.binding("a" * 40, "b" * 40, "c" * 64, "d" * 64)
    matrix.qualify("public", None, None, None)
    matrix.qualify("protected", tmp_path, identity, identity)
    with pytest.raises(ValueError):
        matrix.qualify("public", tmp_path, None, None)
    with pytest.raises(ValueError):
        matrix.qualify("protected", None, identity, identity)
    for key, value in identity.items():
        with pytest.raises(ValueError, match="stale"):
            matrix.qualify("protected", tmp_path, identity, {**identity, key: "f" * len(value)})


def stage(name):
    if os.getenv("QUALIFICATION_STAGE") != name:
        pytest.skip("stage=" + name)
    return matrix.read(Path(os.environ["QUALIFICATION_FILE"]))


def test_host_study():
    results = stage("pre_ga_study")["operators"]
    assert len(results) == len({r["operator"] for r in results}) == 15
    for os_name in ("Linux", "Darwin", "Windows"):
        group = [r for r in results if r["os"] == os_name]
        assert len(group) == 5 and len({r["build"] for r in group}) == 1
        assert all(r["completed"] and not r["assisted"] and 0 < r["elapsed"] <= 600 for r in group)


def test_timing_screen():
    report = stage("dedicated_timing")
    assert set(report) == {"Linux", "Darwin", "Windows"}
    for run in report.values():
        assert (
            run["dedicated"] and run["controls_detected"] and run["passed"] and run["samples"] > 0
        )


def test_env_blanket_strip(monkeypatch):
    keys = ("AGENT_BUS_SEAT", "AGENT_BUS_AUTH_MODE", "AGENT_BUS_TOKEN", "PYTHONPATH", "GH_TOKEN")
    for key in keys:
        monkeypatch.setenv(key, "fixture")
    assert not set(keys).intersection(matrix.clean_environment())


@pytest.mark.parametrize("mode", ["installed", "sdist", "sealed"])
def test_artifact_cell_requires_purelib_import(mode, tmp_path, monkeypatch):
    import agent_bus_mcp

    repo = tmp_path / "repo"
    purelib = tmp_path / "env/Lib/site-packages"
    monkeypatch.setattr(matrix, "ROOT", repo)
    monkeypatch.setattr(matrix.sysconfig, "get_path", lambda name: str(purelib) if name == "purelib" else None)
    monkeypatch.chdir(tmp_path)
    monkeypatch.delenv("PYTHONPATH", raising=False)
    monkeypatch.setenv("TEST_MODE", mode)
    monkeypatch.setattr(sys, "path", sys.path.copy())
    monkeypatch.setattr(pytest, "main", lambda *_args, **_kwargs: 0)

    def verify(path):
        monkeypatch.setattr(agent_bus_mcp, "__file__", str(path / "agent_bus_mcp/__init__.py"))
        return matrix.installed_origin(agent_bus_mcp.__file__) if mode == "sealed" else matrix.worker([])

    assert verify(purelib) in (None, 0)
    with pytest.raises(ValueError, match="source leaked"):
        verify(repo / "src")
    with pytest.raises(ValueError, match="wrong import origin"):
        verify(purelib.parent)


@pytest.mark.parametrize("mode", ["installed", "sdist"])
def test_artifact_cell_leaves_pythonpath_unset(mode, tmp_path, monkeypatch):
    exe = tmp_path / "python.exe"
    exe.with_name("agent-bus-server" + (".exe" if os.name == "nt" else "")).touch()
    wheel = tmp_path / "candidate.whl"
    args = SimpleNamespace(out=tmp_path, lock=None, wheel=wheel, sdist=tmp_path / "source.tar.gz",
                           profile="public", only="focused")
    monkeypatch.setattr(matrix, "environment", lambda *_: (exe, {}))
    monkeypatch.setattr(matrix, "installed", lambda *_: None)
    monkeypatch.setattr(matrix, "one", lambda *_: wheel)
    monkeypatch.setattr(matrix, "select", lambda _: [])
    monkeypatch.setattr(matrix, "ingest", lambda *_: None)

    def run(command, *, cwd, env, **_):
        assert "PYTHONPATH" not in env
        if "--worker" in command:
            assert env["TEST_MODE"] == mode and cwd == tmp_path / mode
        return subprocess.CompletedProcess(command, 0)

    monkeypatch.setattr(matrix.subprocess, "run", run)
    matrix.run_cell(args, mode, {}, None)


# --- R1 remediation: receipts, shared policy digest and the protected gate bindings ---------------


def signed_receipt(path, key, *, state="pass", header=HEADER, tamper=None):
    files = {"src/a.py": "1" * 64}
    fields = None if header is None else {**header, "file_map": files}
    writer = receipts.ReceiptWriter(
        path, "run", receipts.file_map_hash(files), "b" * 64, "protected", "protected", header=fields
    )
    reason = "profile=protected" if state == "skipped" else None
    matrix.record(writer, "id", state, dict(clean=True), reason)
    writer.finish(exit_status=0, signature=matrix.sign(writer, key.private_bytes_raw().hex()))
    if tamper:
        lines = path.read_bytes().splitlines(keepends=True)
        end = json.loads(lines[-1])
        tamper(end)
        path.write_bytes(b"".join(lines[:-1]) + matrix.canonical(end) + b"\n")
    return receipts.verify_receipt_file(path, profile="protected")


def test_signature_covers_run_end(tmp_path, monkeypatch):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    monkeypatch.setenv("RECEIPT_PUBLIC_KEY", key.public_key().public_bytes_raw().hex())
    assert signed_receipt(tmp_path / "ok.jsonl", key) == []
    # The body lines are untouched in each case below; only the closing record changes.
    for index, change in enumerate(
        (
            lambda end: end.update(utc_end="2000-01-01T00:00:00Z"),
            lambda end: end.update(exit_status=0, phase="protected", extra="field"),
            lambda end: end.update(collected=1, note="x"),
        )
    ):
        errors = signed_receipt(tmp_path / f"end{index}.jsonl", key, tamper=change)
        assert "receipt signature invalid" in errors, errors
    failed = signed_receipt(tmp_path / "status.jsonl", key, tamper=lambda end: end.update(exit_status=1))
    assert "receipt signature invalid" in failed and any("exit_status" in e for e in failed)


def test_protected_receipt_needs_a_pass_and_bound_header(tmp_path, monkeypatch):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    monkeypatch.setenv("RECEIPT_PUBLIC_KEY", key.public_key().public_bytes_raw().hex())
    skipped = signed_receipt(tmp_path / "skipped.jsonl", key, state="skipped")
    assert skipped == ["skipped.jsonl: protected receipt has no passing case"]
    for field in ("ref", "contract_sha256", "lock_sha256"):
        errors = signed_receipt(tmp_path / (field + ".jsonl"), key, header={**HEADER, field: None})
        assert len(errors) == 1 and field in errors[0] and "unbound" in errors[0], errors
    assert any("file_map" in e for e in signed_receipt(tmp_path / "none.jsonl", key, header=None))
    with pytest.raises(ValueError, match="unknown receipt header"):
        receipts.ReceiptWriter(tmp_path / "bad.jsonl", "run", "a" * 64, "b" * 64, "p", header=dict(host="x"))


def public_receipt(path, **changes):
    files = {"src/a.py": "1" * 64}
    header = dict(ref="c" * 40, seed="0", lock_sha256="e" * 64, file_map=files, origins={"agent_bus_mcp": "source"})
    writer = receipts.ReceiptWriter(path, "run", receipts.file_map_hash(files), "b" * 64, "source", header=header)
    matrix.record(writer, "id", "pass", dict(clean=True))
    writer.finish(exit_status=0)
    if changes:
        lines = path.read_bytes().splitlines(keepends=True)
        for index, change in changes.items():
            row = json.loads(lines[int(index)])
            change(row)
            lines[int(index)] = matrix.canonical(row) + b"\n"
        path.write_bytes(b"".join(lines))
    return path


def test_receipt_header_footer_and_recursive_verify(tmp_path, capsys):
    path = public_receipt(tmp_path / "deep" / "er" / "cell.jsonl")
    start, _, end = (json.loads(line) for line in path.read_bytes().splitlines())
    assert set(receipts.HEADER_KEYS) <= set(start) and start["seed"] == "0" and start["ref"] == "c" * 40
    assert start["architecture"] and start["python_build"] and start["sqlite_build"] and start["image"]
    assert {key: end[key] for key in receipts.FOOTER_KEYS} == dict(
        collected=1, passed=1, failed=0, skipped=0, other=0
    )
    # A receipt in a nested artifact folder is found, and a broken one there fails the run.
    assert receipts.main(["verify", "--dir", str(tmp_path)]) == 0
    assert json.loads(capsys.readouterr().out)["files"] == 1
    public_receipt(tmp_path / "deep" / "bad.jsonl", **{"-1": lambda end: end.update(passed=7)})
    assert receipts.main(["verify", "--dir", str(tmp_path)]) == 1
    report = json.loads(capsys.readouterr().out)
    assert report["files"] == 2 and any("footer totals mismatch" in e for e in report["errors"])
    assert receipts.main(["verify", "--dir", str(tmp_path / "absent")]) == 2
    capsys.readouterr()
    lied = public_receipt(tmp_path / "map.jsonl", **{"0": lambda s: s["file_map"].update({"src/b.py": "2" * 64})})
    assert any("file_map does not reproduce code_sha256" in e for e in receipts.verify_receipt_file(lied))
    cut = public_receipt(tmp_path / "cut.jsonl", **{"0": lambda s: s.pop("sqlite_build")})
    assert any("run.start missing fields ['sqlite_build']" in e for e in receipts.verify_receipt_file(cut))


def policy_folder(tmp_path):
    source = b"def target():\n    return 1\n"
    qualname, fragment = gate.quality.resolve_qualname_and_fragment(source, 1, "target")
    files = {"src/agent_bus_mcp/x.py": source}
    folder = tmp_path / "policy"
    folder.mkdir()
    for name in gate.quality.POLICY_NAMES:
        files["tools/" + name] = b"reviewed " + name.encode()
        (folder / name).write_bytes(files["tools/" + name])
    row = dict(
        rel_path="src/agent_bus_mcp/x.py",
        line=1,
        qualname=qualname,
        kind="function",
        source_fragment_sha256=fragment,
        reason="reviewed baseline entry",
        owner="release-engineering",
        review_date="2099-01-01",
        disposition="baseline_v022",
    )
    (folder / gate.quality.POLICY_LEDGER).write_bytes(matrix.canonical([row]))
    return files, folder


def test_policy_digest_is_one_function(tmp_path):
    files, folder = policy_folder(tmp_path)
    shared = gate.quality.compute_policy_sha256(folder)
    assert matrix.quality.compute_policy_sha256 is gate.quality.compute_policy_sha256
    assert gate.policy(files, folder) == shared
    # The matrix side: the digest it binds is the same call, not a hash of one file.
    assert shared != matrix.digest(folder / gate.quality.POLICY_LEDGER)
    for name in gate.quality.POLICY_NAMES:
        with pytest.raises(ValueError, match="policy changed: " + name):
            gate.policy({**files, "tools/" + name: b"candidate edit"}, folder)
    with pytest.raises(ValueError, match="fragment drift"):
        gate.policy({**files, "src/agent_bus_mcp/x.py": b"def target():\n    return 2\n"}, folder)
    row = matrix.read(folder / gate.quality.POLICY_LEDGER)[0]
    (folder / gate.quality.POLICY_LEDGER).write_bytes(matrix.canonical([{k: row[k] for k in ("rel_path", "line", "qualname", "source_fragment_sha256")}]))
    with pytest.raises(ValueError, match="incomplete protected ledger row"):
        gate.policy(files, folder)
    for bad_date in ("2020-01-01", "2099-02-30", "abcdefghij"):
        (folder / gate.quality.POLICY_LEDGER).write_bytes(matrix.canonical([{**row, "review_date": bad_date}]))
        with pytest.raises(ValueError, match="invalid or expired protected ledger date"):
            gate.policy(files, folder)
    (folder / gate.quality.POLICY_LEDGER).write_bytes(b"[]")
    with pytest.raises(ValueError, match="empty protected ledger"):
        gate.policy(files, folder)


def test_privacy_bootstraps_from_custody_when_base_predates_policy(tmp_path, monkeypatch):
    custody = tmp_path / "policy"
    custody.mkdir()
    rules = b"version = 1\n"
    allow = b"version = 1\n"
    (custody / "privacy-rules.toml").write_bytes(rules)
    (custody / "privacy-allowlist.toml").write_bytes(allow)
    head = {"tools/privacy-rules.toml": rules, "tools/privacy-allowlist.toml": allow}
    seen = []

    class _Done:
        returncode = 0

    def fake_run(cmd, **_kw):
        seen.append(cmd)
        return _Done()

    monkeypatch.setattr(gate.subprocess, "run", fake_run)
    gate.privacy({}, head, "a" * 40, custody)
    assert len(seen) == 1 and "--base-rules" in seen[0] and "--base-allowlist" in seen[0]
    with pytest.raises(ValueError, match="incomplete base privacy policy"):
        gate.privacy({"tools/privacy-rules.toml": rules}, head, "a" * 40, custody)
    with pytest.raises(ValueError, match="base privacy policy missing without custody"):
        gate.privacy({}, head, "a" * 40, None)


BASE_TREE = {
    ".github/workflows/ci.yml": b"name: CI\n",
    "tools/run_matrix.py": b"real = True\n",
    "tests/contracts/coverage.json": b"{}\n",
    "src/agent_bus_mcp/a.py": b"a = 1\n",
    "tests/test_a.py": b"def test_a():\n    pass\n",
}


@pytest.mark.parametrize(
    ("name", "content"),
    [
        ("tools/run_matrix.py", b"real = False  # writes receipts without running a test\n"),
        (".github/workflows/ci.yml", b"name: CI\npermissions: {statuses: write}\n"),
        ("tests/contracts/coverage.json", b'{"cases": []}\n'),
        ("tools/new_helper.py", b"x = 1\n"),
        (".github/CODEOWNERS", b""),
        ("tools/run_matrix.py", None),
    ],
    ids=lambda value: "change",
)
def test_changed_gate_paths_need_exact_custody_approval(name, content):
    tree = dict(BASE_TREE)
    if content is None:
        del tree[name]
    else:
        tree[name] = content
    value = None if content is None else gate.sha(content)
    assert gate.protected_drift(BASE_TREE, tree) == {name: value}
    with pytest.raises(ValueError, match="unapproved protected path: " + name):
        gate.bind_protected(BASE_TREE, tree, {})
    # An approval for other bytes, or for another path, approves nothing.
    with pytest.raises(ValueError, match="unapproved protected path"):
        gate.bind_protected(BASE_TREE, tree, {name: gate.sha(b"other bytes")})
    with pytest.raises(ValueError, match="unapproved protected path"):
        gate.bind_protected(BASE_TREE, tree, {"tools/elsewhere.py": value})
    with pytest.raises(ValueError, match="approvals"):
        gate.bind_protected(BASE_TREE, tree, [name])
    assert gate.bind_protected(BASE_TREE, tree, {name: value}) == {name: value}


def test_unprotected_changes_and_main_itself_pass():
    tree = {**BASE_TREE, "src/agent_bus_mcp/a.py": b"a = 2\n", "tests/test_a.py": b"", "README.md": b"x"}
    assert gate.bind_protected(BASE_TREE, tree, {}) == {}
    assert gate.bind_protected(BASE_TREE, dict(BASE_TREE), {}) == {}


def git_tree(repo, *args):
    identity = ["-c", "user.name=fixture", "-c", "user.email=fixture", "-c", "commit.gpgsign=false"]
    return subprocess.check_output(["git", "-C", str(repo), *identity, *args]).decode().strip()


def test_scan_rejects_fabricated_receipts_from_modified_tools(tmp_path, monkeypatch):
    """H-4, H-5: a candidate that edits the receipt writer or a workflow is stopped at the scan.

    The public receipts are unsigned, so a modified tools/run_matrix.py can write a complete,
    structurally valid set without running a test. Nothing downstream can tell; the scan refuses
    the tree before it relays, qualifies or signs anything.
    """
    repo = tmp_path / "repo"
    (repo / "tools").mkdir(parents=True)
    (repo / ".github" / "workflows").mkdir(parents=True)
    git_tree(repo, "init", "-q")
    (repo / "tools" / "run_matrix.py").write_bytes(b"real = True\n")
    (repo / ".github" / "workflows" / "ci.yml").write_bytes(b"name: CI\n")
    (repo / "app.py").write_bytes(b"a = 1\n")
    git_tree(repo, "add", "-A")
    git_tree(repo, "commit", "-q", "-m", "main")
    main = git_tree(repo, "rev-parse", "HEAD")
    forged = tmp_path / "public"
    forged.mkdir()
    public_receipt(forged / "source.jsonl")
    assert receipts.verify_receipt_file(forged / "source.jsonl") == []
    monkeypatch.setattr(gate, "ROOT", repo)
    monkeypatch.setattr(matrix, "ROOT", repo)
    monkeypatch.setenv("BUILD_RUN", "7")
    monkeypatch.setenv("HEAD_SHA", "a" * 40)
    folder, custody = tmp_path / "dist", tmp_path / "custody"
    folder.mkdir()
    (custody / "policy").mkdir(parents=True)
    (folder / "candidate-0-py3-none-any.whl").write_bytes(b"wheel")

    def scan(source, event, relay):
        monkeypatch.setenv("INTEGRATION_SHA", source)
        monkeypatch.setenv("GITHUB_EVENT_NAME", event)
        (folder / gate.BUILD).write_bytes(matrix.canonical(dict(source=source, run="7")))
        gate.scan(folder, custody, tmp_path / relay)

    for index, (name, body) in enumerate(
        (("tools/run_matrix.py", b"real = False\n"), (".github/workflows/ci.yml", b"name: forged\n"))
    ):
        git_tree(repo, "checkout", "-q", "-B", f"candidate{index}", main)
        (repo / name).write_bytes(body)
        git_tree(repo, "commit", "-q", "-am", "candidate")
        head = git_tree(repo, "rev-parse", "HEAD")
        with pytest.raises(ValueError, match="unapproved protected path: " + name):
            scan(head, "workflow_dispatch", f"relay{index}")
        assert not (tmp_path / f"relay{index}").exists()
        # Custody approving those exact bytes lets the scan continue to its next check.
        (custody / "policy" / gate.APPROVED_PATHS).write_bytes(matrix.canonical({name: gate.sha(body)}))
        with pytest.raises(FileNotFoundError):
            scan(head, "workflow_dispatch", f"relay{index}")
        (custody / "policy" / gate.APPROVED_PATHS).unlink()
    # A change outside the protected paths is not this check's business.
    git_tree(repo, "checkout", "-q", "-B", "plain", main)
    (repo / "app.py").write_bytes(b"a = 2\n")
    git_tree(repo, "commit", "-q", "-am", "plain")
    with pytest.raises(FileNotFoundError):
        scan(git_tree(repo, "rev-parse", "HEAD"), "workflow_dispatch", "relay-plain")


WHEEL = "agent_bus_server-0.3.1-py3-none-any.whl"
INFO = "agent_bus_server-0.3.1.dist-info/"
PYPROJECT = b"""[project]
name = "agent-bus-server"
version = "0.3.1"
license-files = ["LICENSE", "NOTICE"]

[project.scripts]
agent-bus-server = "agent_bus_mcp.cli:main"
agent-bus-admin = "agent_bus_mcp.auth_admin:main"
"""
POINTS = (
    b"[console_scripts]\nagent-bus-admin = agent_bus_mcp.auth_admin:main\n"
    b"agent-bus-server = agent_bus_mcp.cli:main\n"
)


def wheel_case():
    files = {
        "pyproject.toml": PYPROJECT,
        "LICENSE": b"license\n",
        "NOTICE": b"notice\n",
        "src/agent_bus_mcp/__init__.py": b"",
        "src/agent_bus_mcp/cli.py": b"def main():\n    return 0\n",
        "tests/test_a.py": b"",
    }
    members = {
        "agent_bus_mcp/__init__.py": b"",
        "agent_bus_mcp/cli.py": files["src/agent_bus_mcp/cli.py"],
        INFO + "METADATA": b"Name: agent-bus-server\n",
        INFO + "WHEEL": b"Wheel-Version: 1.0\n",
        INFO + "RECORD": b"",
        INFO + "entry_points.txt": POINTS,
        INFO + "top_level.txt": b"agent_bus_mcp\n",
        INFO + "licenses/LICENSE": files["LICENSE"],
        INFO + "licenses/NOTICE": files["NOTICE"],
    }
    return files, members


def entries(members):
    return [(WHEEL + "/" + name, body) for name, body in members.items()]


def test_wheel_is_exactly_the_tracked_package():
    files, members = wheel_case()
    gate.bind_wheel(entries(members), files, WHEEL)
    assert gate.entry_points(dict(scripts={"b": "m:b", "a": "m:a"})) == b"[console_scripts]\na = m:a\nb = m:b\n"
    for extra in ("sitecustomize.py", "agent_bus_mcp/_extra.py", "agent_bus_mcp.pth", INFO + "direct_url.json"):
        with pytest.raises(ValueError, match="wheel member set"):
            gate.bind_wheel(entries({**members, extra: b"import os\n"}), files, WHEEL)
    for name in members:
        with pytest.raises(ValueError, match="wheel member set"):
            gate.bind_wheel(entries({k: v for k, v in members.items() if k != name}), files, WHEEL)
    for name in ("agent_bus_mcp/cli.py", INFO + "entry_points.txt", INFO + "top_level.txt", INFO + "licenses/NOTICE"):
        with pytest.raises(ValueError, match="differs from the tree"):
            gate.bind_wheel(entries({**members, name: members[name] + b"x = 1\n"}), files, WHEEL)
    hijack = POINTS.replace(b"agent_bus_mcp.cli:main", b"sitecustomize:main")
    with pytest.raises(ValueError, match="differs from the tree: " + INFO + "entry_points.txt"):
        gate.bind_wheel(entries({**members, INFO + "entry_points.txt": hijack}), files, WHEEL)
    with pytest.raises(ValueError, match="wheel member"):
        gate.bind_wheel([("other.whl/agent_bus_mcp/__init__.py", b"")], files, WHEEL)
    with pytest.raises(ValueError, match="entry point groups"):
        gate.entry_points({"scripts": {"a": "m:a"}, "entry-points": {"g": {"x": "m:x"}}})


def junit_report(names):
    cases = "".join(f'<testcase classname="{module}" name="{name}"/>' for module, name in names)
    return ('<?xml version="1.0"?><testsuites><testsuite>' + cases + "</testsuite></testsuites>").encode()


def test_schema_verdict_is_recomputed_not_read_from_names(tmp_path):
    """M-13, L-18: the selected test names prove nothing; the uploaded rows decide."""
    names = [tuple(node.replace(".py::", "::").replace("/", ".").split("::")) for node in gate.SELECT_LINUX]
    raw = tmp_path / "raw"
    raw.mkdir()
    (raw / "tests.xml").write_bytes(junit_report(names))
    with pytest.raises(ValueError, match="schema rows missing"):
        gate.tests(raw, "paired")
    rows = receipts.export_schema_rows(tmp_path / "store")
    assert receipts.verify_schema_rows(rows, gate.contract.SCHEMA) == []
    core_rows, index_ok = receipts.split_index_rows(rows["initialized"])
    assert index_ok and receipts.schema_rows_digest(core_rows) == gate.contract.SCHEMA
    (raw / gate.SCHEMA_ROWS).write_bytes(matrix.canonical(rows))
    gate.tests(raw, "paired")

    def refused(change, reason):
        doc = json.loads(matrix.canonical(rows))
        change(doc)
        problems = receipts.verify_schema_rows(doc, gate.contract.SCHEMA)
        assert any(reason in p for p in problems), (reason, problems)
        (raw / gate.SCHEMA_ROWS).write_bytes(matrix.canonical(doc))
        with pytest.raises(ValueError, match="schema rows"):
            gate.tests(raw, "paired")

    refused(lambda doc: doc["initialized"][0].__setitem__(4, "CREATE TABLE other(x)"), "legacy schema row")
    size = len(receipts._INDEX_NAMES)
    core = len(rows["initialized"]) - size
    refused(lambda doc: doc["initialized"].pop(), "search index")
    refused(lambda doc: doc["initialized"][-1].__setitem__(4, "x"), "search index")
    refused(lambda doc: doc["initialized"].pop(core - 1), "legacy schema row")
    refused(lambda doc: doc["fresh_v0"].pop(), "fresh v0 schema differs")
    refused(lambda doc: doc["initialized"][core - 2].__setitem__(1, "other_meta"), "unexpected object")
    refused(lambda doc: doc["initialized"][core - 1].__setitem__(4, "x"), "digest mismatch")
    refused(lambda doc: doc.update(verdict="pass"), "unexpected fields")
    refused(lambda doc: doc.update(legacy=[], fresh_v0=[]), "empty")
    (raw / gate.SCHEMA_ROWS).write_bytes(matrix.canonical(rows))
    (raw / "tests.xml").write_bytes(junit_report(names[:-1]))
    with pytest.raises(ValueError, match="incomplete qualification"):
        gate.tests(raw, "paired")
    (raw / "tests.xml").write_bytes(junit_report([*names[:-1], ("tests.other", "test_other")]))
    with pytest.raises(ValueError, match="wrong tests"):
        gate.tests(raw, "paired")


def test_junit_is_parsed_without_entities_or_bulk(tmp_path):
    path = tmp_path / "tests.xml"
    path.write_bytes(junit_report([("tests.t", "test_a")]))
    assert len(gate.junit(path).findall(".//testcase")) == 1
    bomb = b'<?xml version="1.0"?><!DOCTYPE t [<!ENTITY a "aaaa">]><testsuite>&a;</testsuite>'
    for body in (bomb, bomb.replace(b"DOCTYPE", b"doctype"), b"<t><!ENTITY a 'b'></t>"):
        path.write_bytes(body)
        with pytest.raises(ValueError, match="declares entities"):
            gate.junit(path)
    path.write_bytes(junit_report([("tests.t", "test_a")]) + b" " * gate.MAX_JUNIT)
    with pytest.raises(ValueError, match="oversized"):
        gate.junit(path)


def test_denylist_scan_proves_its_matcher_and_stays_redacted():
    word = "Quiet" + "Harbor"
    items = [("src/a.py", b"clean"), ("notes.txt", b"also clean")]
    count, control = gate.scan_denylist([word, "second"], items)
    assert count == 2 and control == receipts.SCAN_CONTROL
    for name, body in ((word.lower() + ".txt", b""), ("a.txt", b"x " + word.upper().encode() + b" y")):
        with pytest.raises(ValueError, match="private material"):
            gate.scan_denylist([word], [*items, (name, body)])
    for empty in ([], [""], [word, 3], None, word):
        with pytest.raises(ValueError, match="empty denylist"):
            gate.scan_denylist(empty, items)
    binding = matrix.binding("a" * 40, "b" * 40, "c" * 64, "d" * 64)
    receipt = matrix.canonical(receipts.scan_receipt(binding, 2, count, control))
    assert word.lower().encode() not in receipt.lower() and b"second" not in receipt
    assert json.loads(receipt)["binding"] == binding


def test_collection_is_relayed_without_parameter_text():
    node = "tests/test_a.py::test_case[user" + "@" + "host.example-10]"
    redacted = gate.redact(node)
    assert redacted.startswith("tests/test_a.py::test_case[") and "host" not in redacted
    assert gate.redact(node) == redacted != gate.redact(node.replace("10]", "11]"))
    assert gate.redact("tests/test_a.py::test_plain") == "tests/test_a.py::test_plain"
    # The contract check reads only the part before the bracket, so it still validates.
    assert redacted.split("[", 1)[0].split("::")[-1] == "test_case"


def test_identity_covers_everything_relayed(tmp_path):
    binding = matrix.binding("a" * 40, "b" * 40, "c" * 64, "d" * 64)
    (tmp_path / "identity.json").write_bytes(matrix.canonical(binding))
    (tmp_path / "inputs.json").write_bytes(matrix.canonical(dict(code="e" * 64, locks={}, source="f" * 40)))
    (tmp_path / gate.SCAN).write_bytes(matrix.canonical(receipts.scan_receipt(binding, 1, 1, receipts.SCAN_CONTROL)))
    sealed = gate.seal(tmp_path)
    for name, body in (
        ("inputs.json", matrix.canonical(dict(code="0" * 64, locks={}, source="f" * 40))),
        (gate.SCAN, matrix.canonical(receipts.scan_receipt(binding, 1, 2, receipts.SCAN_CONTROL))),
        ("identity.json", matrix.canonical(dict(binding, policy_sha256="0" * 64))),
    ):
        original = (tmp_path / name).read_bytes()
        (tmp_path / name).write_bytes(body)
        assert gate.seal(tmp_path) != sealed, name
        (tmp_path / name).write_bytes(original)
    assert gate.seal(tmp_path) == sealed
    assert "tools/receipts.py" in gate.RELAY_FILES


def test_matrix_records_a_seed_and_a_bound_header():
    source = (ROOT / "tools" / "run_matrix.py").read_text(encoding="utf-8")
    assert matrix.SEED == "0" and 'env["PYTHONHASHSEED"] = SEED' in source
    for field in ("ref=head", "seed=SEED", "contract_sha256=", "lock_sha256=", "file_map=file_map", "origins="):
        assert field in source, field
