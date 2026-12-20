# SPDX-License-Identifier: Apache-2.0
"""Read-only release controls and operator-only staging and publication evidence."""

import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import reconcile_release as grid
import release_verify as release


@pytest.mark.parametrize("index", range(20))
def test_grid_cell(index, tmp_path):
    expected = (
        "ORIGINAL HOLD STOP HOLD MISSING HOLD STOP HOLD REGISTRY VERIFY STOP HOLD "
        "STOP STOP STOP STOP HOLD HOLD STOP HOLD"
    ).split()[index]
    manifest = tmp_path / "manifest.json"
    manifest.write_bytes(b"{}")

    def samples(status):
        return [
            dict(status=status, sha256="1" * 64, authoritative=True, elapsed=0.5, offset=t)
            for t in (0, 5, 15)
        ]

    row, col = divmod(index, 4)
    source = dict(
        manifest_sha256=release.digest(manifest),
        pypi=samples(grid.PYPI[row]),
        registry=samples(grid.REGISTRY[col]),
    )
    before = release.canonical(source)
    result = grid.reconcile(manifest, source)
    assert result["decision"] == expected and result["writes"] == []
    assert before == release.canonical(source) and list(tmp_path.iterdir()) == [manifest]


def test_uncertain():
    rows = [
        dict(
            status="corrupt",
            size=4,
            complete=True,
            sha256="1" * 64,
            authoritative=True,
            elapsed=0.5,
            offset=t,
        )
        for t in (0, 5, 15)
    ]
    assert grid.classify(rows, grid.PYPI) == "mismatch"
    for variant in (dict(size=0), dict(complete=False), dict(sha256="2" * 64), dict(elapsed=6)):
        assert grid.classify([*rows[:2], dict(rows[2], **variant)], grid.PYPI) == "indeterminate"
    assert grid.classify(rows[:2], grid.PYPI) == "indeterminate"


def test_stale_version_and_wrong_argv():
    info = dict(
        name=release.PROJECT,
        version="0.3.0",
        description="mcp-name: " + release.NAME,
        project_urls={"Repository": "https://github.com/" + release.REPO},
    )
    doc = dict(
        info=info,
        urls=[dict(filename=n, yanked=False, digests=dict(sha256="a" * 64)) for n in release.DISTS],
    )
    expected = dict.fromkeys(release.DISTS, "a" * 64)
    release.project(doc, expected)
    info["version"] = "0.2.2"
    with pytest.raises(ValueError):
        release.project(doc, expected)
    case = dict(
        argv=["uvx", "agent-bus-server@0.3.0"],
        initialized=True,
        listed=True,
        seat="seat-a",
        absent_anchor_exit=2,
    )
    release.consumer(case)
    with pytest.raises(ValueError):
        release.consumer(dict(case, argv=["uvx", "agent-bus-server"]))


def test_changed_draft_and_missing_approval(tmp_path):
    path = tmp_path / "manifest.json"
    path.write_bytes(b"{}")
    doc = dict(draft=True, tag_name="v0.3.0", target_commitish="c" * 40)
    manifest = dict(source="c" * 40, artifacts=[])
    assets = [dict(name=path.name, digest="sha256:" + release.digest(path))]
    release.draft_identity(doc, assets, path, manifest)
    path.write_bytes(b"{}\n")
    with pytest.raises(ValueError):
        release.draft_identity(doc, assets, path, manifest)
    identity = dict(run_id="1")
    checks = "ci protected-gate delta security operator_decisions timing study real_host".split()
    body = dict(
        identity=identity,
        phase="pypi",
        previous="draft",
        owner="1",
        attempt=1,
        consumed=False,
        evidence=dict.fromkeys(checks, "a" * 64),
    )
    with pytest.raises(ValueError, match="approval"):
        release.authorize(dict(body=body, approvals={}), "pypi", identity, {})


def evidence(stage="draft_publication"):
    if os.environ.get("QUALIFICATION_STAGE") != stage:
        pytest.skip("stage=" + stage)
    return json.loads(Path(os.environ["QUALIFICATION_FILE"]).read_bytes())


def test_real_event_privacy():
    case = evidence("staging")
    assert (
        case["event_sha256"] == release.digest(Path(os.environ["GITHUB_EVENT_PATH"]))
        and not case["findings"]
    )


def test_signed_subjects():
    case = evidence("staging")
    release.provenance(Path(case["manifest"]), Path(case["folder"]), case["source"])


def test_staged_oidc():
    case = evidence("staging")
    assert case["testpypi"] and case["registry_staging"] and case["oidc"] and not case["production"]


def test_reconciliation_grid():
    observations = evidence("staging")["grid"]
    assert len(observations) == 20 and {(r["pypi"], r["registry"]) for r in observations} == {
        (p, r) for p in grid.PYPI for r in grid.REGISTRY
    }
    for row in observations:
        assert grid.decide(row["pypi"], row["registry"]) == row["decision"] and not row["writes"]


def test_draft_identity():
    case = evidence()
    path = Path(case["manifest"])
    release.draft_identity(case["draft"], case["draft"]["assets"], path, release.read(path))


def test_project_readback():
    release.readback(Path(evidence()["folder"]), "pypi")


def test_registry_readback():
    release.readback(Path(evidence()["folder"]), "registry")


def test_installed_consumer():
    release.consumer(evidence()["consumer"])


def test_promotion_lock():
    case = evidence()
    release.verify(Path(case["manifest"]), Path(case["folder"]), "promote")
