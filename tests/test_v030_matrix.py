# SPDX-License-Identifier: Apache-2.0
"""Matrix identity, evidence integrity, isolated imports and protected boundary controls."""

import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import receipts
import run_matrix as matrix
import smoke_v030 as smoke

ROOT = Path(__file__).resolve().parents[1]


def test_eleven_cells():
    assert matrix.CELLS == {
        (name, py)
        for name in ("Linux", "Windows", "Darwin")
        for py in ("3.11", "3.12", "3.13", "3.14")
        if (name, py) != ("Darwin", "3.14")
    }
    assert len(matrix.CELLS) == 11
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


def test_digest_required(tmp_path, monkeypatch):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    monkeypatch.setenv("RECEIPT_PUBLIC_KEY", key.public_key().public_bytes_raw().hex())
    path = tmp_path / "signed.jsonl"
    writer = receipts.ReceiptWriter(path, "run", "a" * 64, "b" * 64, "protected", "protected")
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
