# SPDX-License-Identifier: Apache-2.0
"""Contract IDs, local negative controls and protected P6 qualification."""

import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import check_contract as contract

ROOT = Path(__file__).resolve().parents[1]

DELTA = json.loads((ROOT / "tests/contracts/v030-delta.json").read_bytes())


@pytest.fixture
def raw():
    if os.environ.get("MATRIX_PROFILE", "public") != "protected":
        pytest.skip("profile=protected")
    return Path(os.environ["CONTRACT_RAW"])


def test_seal_before_candidate(raw):
    assert contract.review(raw, DELTA)


def test_custody_pair(raw):
    contract.verify_approval(Path(os.environ["CONTRACT_BUNDLE"]), raw / "approval.json")


def test_both_orders(raw):
    for order in contract.ORDERS:
        assert (raw / f"candidate-{order}.json").read_bytes() == (
            raw / f"reference-{order}.json"
        ).read_bytes()


def test_live_rebinding(raw):
    for order in contract.ORDERS:
        report = json.loads((raw / f"candidate-{order}.json").read_bytes())
        assert report == json.loads((raw / f"reference-{order}.json").read_bytes()) and report


def test_delta_exact(raw):
    assert contract.review(raw, DELTA)


def test_mutants(raw):
    contract.controls(json.loads((raw / "reference.json").read_bytes()))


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
