# SPDX-License-Identifier: Apache-2.0
"""Contract IDs, local negative controls and protected P6 qualification."""

import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import check_contract as contract
import receipts

ROOT = Path(__file__).resolve().parents[1]

DELTA = json.loads((ROOT / "tests/contracts/v030-delta.json").read_bytes())


def qualification_delta():
    """The relay supplies the approved candidate delta alongside the retained historical fixture."""
    path = ROOT / "delta.json"
    if path.is_file() and receipts.selected_profile() == "protected":
        return load(path)
    return load(ROOT / "tests/contracts/v031-delta.json")


@pytest.fixture
def raw():
    if receipts.selected_profile() != "protected":
        pytest.skip("profile=protected")
    return Path(os.environ["CONTRACT_RAW"])


def bundle():
    return Path(os.environ["CONTRACT_BUNDLE"])


def load(path):
    return json.loads(path.read_bytes())


def approved_rows(raw):
    """The delta rows that apply to this run: Windows-only rows count in the sealed mode alone."""
    sealed = load(raw / "binding.json")["mode"] == "sealed"
    delta = qualification_delta()
    return [row for row in delta["changes"] if sealed or row["id"] not in delta["sealed_only"]]


def test_seal_before_candidate(raw):
    """The reference was fixed by digest, and observed, before any candidate observation."""
    seal = load(bundle() / "seal_receipt.json")
    binding = load(raw / "binding.json")
    assert contract.digest(bundle() / "seal_receipt.json") == DELTA["supplement_sha256"]["seal_receipt.json"]
    assert seal["oracle_sha256"] == DELTA["oracle_sha256"] == contract.digest(raw / "oracle_v022.json")
    # The seal names the v0.2.2 wheel. It can never have been taken from the candidate.
    assert seal["wheel_sha256"] == DELTA["supplement_sha256"][contract.OLD] != binding["wheel"]
    written = [(raw / name).stat().st_mtime_ns for name in ("oracle_v022.json", "reference.json", "candidate.json")]
    assert written == sorted(written), written
    if binding["mode"] == "sealed":
        assert load(raw / "reference.json") == load(raw / "oracle_v022.json")["observed"]


def test_custody_pair(raw, tmp_path):
    """Two different roots signed exactly this source, wheel, delta and asset set."""
    from cryptography.exceptions import InvalidSignature

    approvals = load(bundle() / "approvals.json")
    roots = json.loads(os.environ["P6_REVIEW_ROOTS"])
    assert len(approvals) == 2 and len({roots[name] for name in approvals}) == 2
    contract.verify_approval(bundle(), raw / "approval.json")
    approved = load(raw / "approval.json")
    assert set(approved) == {"assets", "delta", "source", "wheel"}
    for field in ("wheel", "delta", "source"):
        other = tmp_path / (field + ".json")
        other.write_bytes(contract.canonical(dict(approved, **{field: "0" * len(approved[field])})))
        with pytest.raises(InvalidSignature):
            contract.verify_approval(bundle(), other)


def test_both_orders(raw):
    """Each start order was probed on both wheels and gave byte-identical reports."""
    names = sorted(f"candidate-{order}.json" for order in contract.ORDERS)
    assert len(contract.ORDERS) == 2 and sorted(p.name for p in raw.glob("candidate-*.json")) == names
    for order in contract.ORDERS:
        report = (raw / f"candidate-{order}.json").read_bytes()
        assert report and report == (raw / f"reference-{order}.json").read_bytes()


def test_live_rebinding(raw):
    """The live, seam and facade sections are observed, non-empty and unchanged by the candidate."""
    reference, candidate = load(raw / "reference.json"), load(raw / "candidate.json")
    for section in ("live", "seams", "facade"):
        assert reference[section] and candidate[section] == reference[section], section
    behavioural = [row["json_pointer"] for row in DELTA["changes"] if row["json_pointer"].startswith("/live/")]
    assert behavioural == []


def test_delta_exact(raw):
    """The observed difference is the approved rows: none missing, none extra."""
    reference, candidate = load(raw / "reference.json"), load(raw / "candidate.json")
    rows = approved_rows(raw)
    assert contract.compare(reference, candidate, rows) == len(rows) > 0
    with pytest.raises(ValueError, match="unexpected leaf"):
        contract.compare(reference, candidate, rows[1:])
    with pytest.raises(ValueError, match="unexpected leaf"):
        contract.compare(reference, reference, rows)
    assert contract.review(raw, qualification_delta())


def test_mutants(raw):
    """A dropped collector section and a nulled section are each caught at their own location."""
    reference = load(raw / "reference.json")
    assert contract.diff(reference, reference) == {}
    contract.controls(reference)
    for section in contract.SECTIONS:
        changed = contract.diff(reference, {k: v for k, v in reference.items() if k != section})
        assert changed and all(key.startswith("/" + section) for key in changed), section


def test_actual_old_wheel(raw):
    contract.verify_schema(raw)


def test_delta_ids(request):
    collection = sorted(i.nodeid for i in request.session.items)
    if not any("test_v030_audit.py" in name for name in collection):
        collection = contract.collect(ROOT)
    contract.validate_ids(DELTA, collection)
    for bad in ("test_missing_case", "test_test_postcommit_sink_failure"):
        wrong = json.loads(json.dumps(DELTA))
        wrong["semantic_changes"][0]["tests"][0] = bad
        with pytest.raises(ValueError):
            contract.validate_ids(wrong, collection)


def test_tagged_leaf_control():
    before = dict(x=None, y=[True])
    after = dict(y=[1], z=None)
    result = contract.diff(before, after)
    assert set(result) == {"/x", "/y/0", "/z"}
    assert result["/x"] == ({"present": True, "value": None}, {"present": False})
    with pytest.raises(ValueError):
        contract.compare(before, after, [])
    with pytest.raises(ValueError):
        contract.compare(before, before, DELTA["changes"])
