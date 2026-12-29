# SPDX-License-Identifier: Apache-2.0
"""Verify release evidence custody and wheel/install projection equivalence."""

import json
import os
import re
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest
from test_v030_distribution import _find_candidate_wheel

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import endurance_v031 as endurance
import protected_gate as gate
import release_verify as release

SOURCE, TREE, WORKFLOW = "a" * 40, "b" * 40, "c" * 40


def sarif(results):
    return dict(version="2.1.0", runs=[dict(
        tool={"driver": {"name": "CodeQL", "rules": [
            {"id": "plain"}, {"id": "info", "defaultConfiguration": {"level": "note"}},
        ]}},
        results=results,
    )])


def test_codeql_evidence_attests_both_subjects(tmp_path, monkeypatch):
    result = tmp_path / "codeql.sarif"
    result.write_text(json.dumps(sarif([dict(ruleId="info", ruleIndex=1)])), encoding="utf-8")
    receipt = tmp_path / "codeql-receipt.json"
    receipt.write_bytes(release.canonical(release.codeql_receipt(result, SOURCE, TREE, WORKFLOW, "42")))
    calls = []
    invocation = f"https://github.com/{release.REPO}/actions/runs/42/attempts/1"

    def check(argv):
        calls.append(argv)
        return json.dumps([{"verificationResult": {"signature": {
            "certificate": {"runInvocationURI": invocation},
        }}}])

    monkeypatch.setattr(release.subprocess, "check_output", check)
    sha = release.digest(receipt)
    release.codeql_evidence(tmp_path, SOURCE, TREE, sha)
    assert [x[3] for x in calls] == [str(receipt), str(result)]
    for command in calls:
        for flag, value in (("--signer-workflow", release.CODEQL_WORKFLOW),
                            ("--signer-digest", WORKFLOW), ("--source-digest", SOURCE)):
            assert command[command.index(flag) + 1] == value
    with pytest.raises(ValueError, match="ledger"):
        release.codeql_evidence(tmp_path, SOURCE, TREE, "0" * 64)
    with pytest.raises(ValueError, match="receipt"):
        release.codeql_evidence(tmp_path, SOURCE, "f" * 40, sha)
    invocation = invocation.replace("/42/", "/43/")
    with pytest.raises(ValueError, match="run claim"):
        release.codeql_evidence(tmp_path, SOURCE, TREE, sha)
    result.write_text(json.dumps(sarif([])), encoding="utf-8")
    with pytest.raises(ValueError, match="receipt"):
        release.codeql_evidence(tmp_path, SOURCE, TREE, sha)


@pytest.mark.parametrize(("result", "message"), [
    (dict(ruleId="plain"), "alerts"),
    (dict(ruleId="info", level="error"), "alerts"),
    (dict(ruleId="unknown", level="note"), "unmapped"),
    (dict(ruleId="plain", ruleIndex=1, level="note"), "mismatch"),
    (dict(ruleId="info", suppressions=[{"kind": "inSource"}]), "suppressed"),
    (dict(ruleId="plain", level="critical"), "unknown"),
])
def test_codeql_rejects_unqualified_results(tmp_path, result, message):
    path = tmp_path / "codeql.sarif"
    path.write_text(json.dumps(sarif([result])), encoding="utf-8")
    with pytest.raises(ValueError, match=message):
        release.codeql_receipt(path, SOURCE, TREE, WORKFLOW, "1")


def test_codeql_rejects_empty_runs_and_rules():
    with pytest.raises(ValueError, match="SARIF"):
        release.sarif_counts(dict(version="2.1.0", runs=[]))
    doc = sarif([])
    doc["runs"][0]["tool"]["driver"]["rules"] = []
    with pytest.raises(ValueError, match="rules"):
        release.sarif_counts(doc)


def test_codeql_resolves_pack_grouped_rules():
    doc = sarif([
        {"ruleId": "info", "ruleIndex": 0, "rule": {"id": "info", "index": 0, "toolComponent": {"index": 1}}},
        {"rule": {"index": 0, "toolComponent": {"index": 0}}},
        {"ruleId": "only-in-pack"},
    ])
    run = doc["runs"][0]
    run["tool"]["driver"]["rules"] = []
    run["tool"]["extensions"] = [
        {"name": "first/pack", "rules": [{"id": "plain"}]},
        {"name": "second/pack", "rules": [
            {"id": "info", "defaultConfiguration": {"level": "note"}}, {"id": "only-in-pack"},
        ]},
    ]
    assert release.sarif_counts(doc) == (2, 1)
    run["results"][0]["rule"]["toolComponent"]["index"] = 0
    with pytest.raises(ValueError, match="rule mismatch"):
        release.sarif_counts(doc)


def test_protected_scan_populates_empty_relay(tmp_path, monkeypatch):
    build = tmp_path / "build"
    custody = tmp_path / "custody"
    relay = tmp_path / "relay"
    for path in (build, custody / "P6", relay):
        path.mkdir(parents=True)
    (build / gate.BUILD).write_bytes(gate.canonical({"source": SOURCE, "run": "1"}))
    (build / "candidate.whl").write_bytes(b"wheel fixture")
    (build / "collection.json").write_text("[]", encoding="utf-8")
    (custody / "P6/approvals.json").write_text("{}", encoding="utf-8")
    (custody / "denylist.json").write_text('["synthetic-absent-value"]', encoding="utf-8")
    output = tmp_path / "output.txt"
    for key, value in {
        "INTEGRATION_SHA": SOURCE, "HEAD_SHA": SOURCE, "BUILD_RUN": "1",
        "GITHUB_EVENT_NAME": "push", "GITHUB_OUTPUT": str(output),
    }.items():
        monkeypatch.setenv(key, value)
    files = {gate.DELTA: b"{}", **{f"tools/requirements-uv{leg}.lock": b"" for leg in ("0311", "0580")}}
    monkeypatch.setattr(gate, "tracked", lambda _: files)
    monkeypatch.setattr(gate, "bind_protected", lambda *_: None)
    monkeypatch.setattr(gate, "policy", lambda *_: "0" * 64)
    monkeypatch.setattr(gate.matrix, "git", lambda *args: TREE if args[0] == "rev-parse" else "")
    monkeypatch.setattr(gate.matrix, "qualify", lambda *_: None)
    monkeypatch.setattr(gate, "privacy", lambda *_: None)
    monkeypatch.setattr(gate, "inspect_archive_file", lambda _: [])
    monkeypatch.setattr(gate, "bind_wheel", lambda *_: None)
    monkeypatch.setattr(gate.contract, "verify_bundle", lambda *_: {})
    monkeypatch.setattr(gate.contract, "validate_ids", lambda *_: None)
    monkeypatch.setattr(gate.contract, "verify_approval", lambda *_: None)
    gate.scan(build, custody, relay)
    assert (relay / "tests/contracts/coverage.json").is_file()
    assert (relay / gate.DELTA).read_bytes() == b"{}"
    assert output.read_text(encoding="utf-8").strip() == "identity=" + gate.seal(relay)


def test_publish_tag_filter_requires_semver_v_tag():
    workflow = gate.ROOT / ".github/workflows/publish.yml"
    if not workflow.is_file():
        pytest.skip("workflows are checked from the source tree")
    pattern = re.search(r'\[\[ "\$RELEASE_TAG" =~ (\S+) \]\]', workflow.read_text(encoding="utf-8")).group(1)
    assert re.fullmatch(pattern, "v1.0.0")
    assert re.fullmatch(pattern, "v0.3.1")
    assert not re.fullmatch(pattern, "1.0.0")
    assert not re.fullmatch(pattern, "v1.0.0rc1")


def test_endurance_uses_readonly_polling_and_measured_writer_contention(spec, monkeypatch):
    missing = spec.root.parent / "coordinator.sqlite3"
    assert endurance.cycle_rows(missing) == []
    assert not missing.exists()
    epoch, _, writer = endurance.make_writer(spec)
    with endurance.closing(writer.db):
        batches = [endurance.directed(epoch, [1]), endurance.directed(epoch, [2])]
        assert writer.append(batches[0], "directed", 64, 64)
        report = endurance.linux_sink_retry(spec, monkeypatch, writer, batches, epoch)
        assert report["retries"] >= 3
        assert writer.stream_position("directed") == (128, 128)


def test_endurance_tolerates_writer_contention_after_readonly_open(tmp_path, monkeypatch):
    class BusyConnection:
        def execute(self, _):
            exc = sqlite3.OperationalError("locked")
            exc.sqlite_errorcode = sqlite3.SQLITE_BUSY
            raise exc

        def close(self):
            pass

    monkeypatch.setattr(endurance.coord, "open_coordinator_ro", lambda *_args, **_kwargs: BusyConnection())
    assert endurance.cycle_rows(tmp_path / "coordinator.sqlite3") == []


def test_endurance_reports_control_samples_and_windows_build(tmp_path, monkeypatch):
    monkeypatch.setattr(endurance, "run_lifecycle", lambda *_: {})
    monkeypatch.setattr(endurance, "reserve_trial", lambda *_: {})
    monkeypatch.setattr(endurance, "schedule", lambda _: ["normal"])
    monkeypatch.setattr(endurance, "mount_readback", lambda _: {"win_build": 20348})
    result = endurance.run(tmp_path, 1)
    for row in result["watchdog_timing_control"]:
        assert row["phase"] == "control" and row["sample_count"] == 1
    assert result["failures"] == 0
    monkeypatch.undo()
    if os.name == "nt":
        assert endurance.mount_readback(tmp_path)["win_build"] == sys.getwindowsversion().build


def test_timing_control_records_the_primary_when_the_failsafe_was_first():
    """macOS can end a wait 0.07 s late, so the failsafe may fire before the primary, 0.035 s earlier."""
    controls = endurance.TimingControls()
    try:
        with controls.phase_cond:
            controls._primary_at = controls._failsafe_at = endurance.perf_counter()
            controls._phase_state = "EXPIRED_FAILSAFE"
            controls.phase_cond.notify_all()
        with controls.done:
            assert controls.done.wait_for(lambda: "primary" in controls.samples, timeout=5)
        assert controls.samples["primary"]["lateness_ms"] >= 0
    finally:
        controls.stop_threads()


def test_r09_wheel_vs_installed_record_projection_matches_exactly(tmp_path):
    candidate = os.environ.get("MATRIX_CANDIDATE_WHEEL")
    wheel = Path(candidate) if candidate else _find_candidate_wheel(tmp_path)
    assert wheel is not None
    expected = release.wheel_record_projection_sha256(wheel)
    env = {key: value for key, value in os.environ.items() if key.upper() != "PYTHONPATH"}
    for installer in ("pip", "uv"):
        folder = tmp_path / installer
        subprocess.run([sys.executable, "-m", "venv", *([] if installer == "pip" else ["--without-pip"]),
                        str(folder)], env=env, check=True, capture_output=True, timeout=120)
        python = folder / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
        cmd = [python, "-m", "pip"] if installer == "pip" else ["uv", "pip"]
        args = [] if installer == "pip" else ["--python", python]
        subprocess.run([*cmd, "install", *args, "--no-deps", wheel], env=env, check=True,
                       capture_output=True, timeout=120)
        code = "from agent_bus_mcp._identity import installed_record_witness; print(*installed_record_witness())"
        digest, count = subprocess.check_output([python, "-I", "-c", code], env=env, text=True).split()
        assert digest == expected and int(count) > 0


def test_consumer_requires_execution_origin():
    report = dict(argv=["uvx", f"{release.PROJECT}@{release.VERSION}"], cached_wheel_sha256=None,
                  installed_record_projection_sha256="a" * 64, verified_package_files_count=5,
                  initialized=True, listed=True, seat="seat-a", absent_anchor_exit=2)
    custody = dict(expected_wheel_sha="b" * 64, expected_record_projection_sha="a" * 64)
    release.consumer(report, **custody)
    for change in (dict(cached_wheel_sha256="f" * 64), dict(installed_record_projection_sha256="f" * 64),
                   dict(verified_package_files_count=0), dict(initialized=1)):
        with pytest.raises(ValueError, match="consumer"):
            release.consumer(dict(report, **change), **custody)
