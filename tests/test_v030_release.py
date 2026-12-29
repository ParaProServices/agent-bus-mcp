# SPDX-License-Identifier: Apache-2.0
"""Read-only release controls and operator-only staging and publication evidence."""

import ast
import hashlib
import inspect
import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import reconcile_release as grid
import release_verify as release

WHEEL_SHA, SDIST_SHA = "1" * 64, "2" * 64
SERVER_DOC = dict(name=release.NAME, version=release.VERSION)


def bundle(tmp_path):
    """A manifest and payload shaped like the stored release bundle, without real archives."""
    payload = tmp_path / "payload"
    payload.mkdir()
    (payload / "server.json").write_text(json.dumps(SERVER_DOC, indent=2), encoding="utf-8")
    artifacts = [
        dict(name=release.WHEEL, size=1, sha256=WHEEL_SHA),
        dict(name=release.SDIST, size=1, sha256=SDIST_SHA),
        dict(name="server.json", size=1, sha256=release.digest(payload / "server.json")),
    ]
    manifest = tmp_path / "manifest.json"
    manifest.write_bytes(release.canonical(dict(v=1, artifacts=artifacts)))
    return manifest, payload


def served():
    return hashlib.sha256(release.canonical(SERVER_DOC)).hexdigest()


def samples(files, **changes):
    row = dict(files=files, complete=True, authoritative=True, elapsed=0.5)
    return [dict(row, offset=t, **changes) for t in (0, 5, 15)]


PYPI_SEEN = dict(
    absent=samples({}),
    matching_subset=samples({release.WHEEL: WHEEL_SHA}),
    complete_match=samples({release.WHEEL: WHEEL_SHA, release.SDIST: SDIST_SHA}),
    mismatch=samples({release.WHEEL: WHEEL_SHA, release.SDIST: "3" * 64}),
    indeterminate=samples({release.WHEEL: WHEEL_SHA}, authoritative=False),
)


def registry_seen(state):
    return dict(
        absent=samples({}),
        matching=samples({"server.json": served()}),
        mismatch=samples({"server.json": "4" * 64}),
        indeterminate=samples({"server.json": served()}, authoritative=False),
    )[state]


@pytest.mark.parametrize("index", range(20))
def test_grid_cell(index, tmp_path):
    row, col = divmod(index, 4)
    expected = [
        ["ORIGINAL", "HOLD", "STOP", "HOLD"],
        ["MISSING", "HOLD", "STOP", "HOLD"],
        ["REGISTRY", "VERIFY", "STOP", "HOLD"],
        ["STOP", "STOP", "STOP", "STOP"],
        ["HOLD", "HOLD", "STOP", "HOLD"],
    ][row][col]
    manifest, payload = bundle(tmp_path)
    source = dict(
        manifest_sha256=release.digest(manifest),
        pypi=PYPI_SEEN[grid.PYPI[row]],
        registry=registry_seen(grid.REGISTRY[col]),
    )
    before = release.canonical(source)
    result = grid.reconcile(manifest, payload, source)
    assert result["decision"] == expected and result["writes"] == []
    assert (result["pypi"], result["registry"]) == (grid.PYPI[row], grid.REGISTRY[col])
    assert before == release.canonical(source)
    assert sorted(p.name for p in tmp_path.iterdir()) == ["manifest.json", "payload"]
    # The process exit status follows the decision, so a job cannot continue past STOP or HOLD.
    observations = tmp_path.parent / (tmp_path.name + "-observations.json")
    observations.write_bytes(before)
    argv = ["--manifest", str(manifest), "--dir", str(payload), "--observations", str(observations)]
    assert grid.main(argv) == {"STOP": 2, "HOLD": 3}.get(expected, 0)


def test_match_is_computed_from_digests_not_asserted(tmp_path, capsys):
    """M-15: an observer that claims a match while reporting other bytes gets STOP."""
    manifest, payload = bundle(tmp_path)
    claimed = samples({release.WHEEL: "9" * 64, release.SDIST: SDIST_SHA}, status="complete_match")
    source = dict(manifest_sha256=release.digest(manifest), pypi=claimed, registry=registry_seen("absent"))
    result = grid.reconcile(manifest, payload, source)
    assert (result["pypi"], result["decision"]) == ("mismatch", "STOP")
    extra = samples({release.WHEEL: WHEEL_SHA, release.SDIST: SDIST_SHA, "other-0.3.1.tar.gz": "5" * 64})
    assert grid.reconcile(manifest, payload, dict(source, pypi=extra))["pypi"] == "mismatch"
    # A status with no digests behind it is not an observation at all.
    bare = [dict(status="complete_match", authoritative=True, elapsed=0.5, offset=t) for t in (0, 5, 15)]
    held = grid.reconcile(manifest, payload, dict(source, pypi=bare))
    assert (held["pypi"], held["decision"]) == ("indeterminate", "HOLD")
    with pytest.raises(ValueError, match="wrong manifest"):
        grid.reconcile(manifest, payload, dict(source, manifest_sha256="0" * 64))
    (payload / "server.json").write_text("{}", encoding="utf-8")
    with pytest.raises(ValueError, match="payload drift"):
        grid.reconcile(manifest, payload, source)
    capsys.readouterr()


def test_uncertain():
    expected = {release.WHEEL: WHEEL_SHA, release.SDIST: SDIST_SHA}

    def state(rows):
        return grid.classify(rows, expected, "complete_match", "matching_subset")

    rows = samples({release.WHEEL: "8" * 64, release.SDIST: SDIST_SHA})
    assert state(rows) == "mismatch"
    good = samples(dict(expected))
    assert state(good) == "complete_match"
    for variant in (
        dict(complete=False),
        dict(files={release.WHEEL: WHEEL_SHA}),
        dict(files={release.WHEEL: "not-a-digest"}),
        dict(files=None),
        dict(elapsed=6),
        dict(elapsed=None),
        dict(offset=14),
        dict(authoritative=False),
    ):
        assert state([*good[:2], dict(good[2], **variant)]) == "indeterminate", variant
    assert state(good[:2]) == "indeterminate" and state([]) == "indeterminate"
    # One authoritative mismatch decides, whatever the other samples say.
    assert state([*good[:2], dict(good[2], files={release.WHEEL: "8" * 64})]) == "mismatch"
    assert state([*good[:2], dict(good[2], files={release.WHEEL: "8" * 64}, authoritative=False)]) == "indeterminate"


def test_stale_version_and_wrong_argv():
    info = dict(
        name=release.PROJECT,
        version=release.VERSION,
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
        argv=["uvx", f"agent-bus-server@{release.VERSION}"],
        initialized=True,
        listed=True,
        seat="seat-a",
        absent_anchor_exit=2,
        cached_wheel_sha256=None,
        installed_record_projection_sha256="b" * 64,
        verified_package_files_count=3,
    )
    custody = dict(expected_wheel_sha="a" * 64, expected_record_projection_sha="b" * 64)
    release.consumer(case, **custody)
    with pytest.raises(ValueError):
        release.consumer(dict(case, argv=["uvx", "agent-bus-server"]), **custody)


def test_changed_draft_and_missing_approval(tmp_path):
    path = tmp_path / "manifest.json"
    path.write_bytes(b"{}")
    doc = dict(draft=True, tag_name="v1.1.0", target_commitish="c" * 40)
    manifest = dict(source="c" * 40, artifacts=[])
    assets = [dict(name=path.name, digest="sha256:" + release.digest(path))]
    release.draft_identity(doc, assets, path, manifest)
    path.write_bytes(b"{}\n")
    with pytest.raises(ValueError):
        release.draft_identity(doc, assets, path, manifest)
    identity = dict(run_id="1")
    checks = [
        "ci", "protected-gate", "delta", "security", "codeql",
        "operator_decisions", "timing", "study", "real_host",
    ]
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
    case = evidence()
    manifest = release.read(Path(case["manifest"]))
    wheel, = [r["sha256"] for r in manifest["artifacts"] if r["name"] == release.WHEEL]
    release.consumer(case["consumer"], expected_wheel_sha=wheel,
                     expected_record_projection_sha=manifest["wheel_record_projection_sha256"])


def test_promotion_lock():
    case = evidence()
    release.verify(Path(case["manifest"]), Path(case["folder"]), "promote")


# --- R1 remediation: single-use ledger and release-to-gate binding -------------------------------


def ledger_body():
    checks = [
        "ci", "protected-gate", "delta", "security", "codeql",
        "operator_decisions", "timing", "study", "real_host",
    ]
    identity = dict(run_id="1")
    return identity, dict(
        identity=identity,
        phase="pypi",
        previous="draft",
        owner="1",
        attempt=1,
        consumed=False,
        evidence=dict.fromkeys(checks, "a" * 64),
    )


def ledger_copy(body, approvals):
    return json.loads(release.canonical(dict(body=body, approvals=approvals)))


def test_ledger_is_spent_once(tmp_path):
    """L-21: an authorized ledger is marked consumed, and a consumed one authorizes nothing."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    identity, body = ledger_body()
    keys = {name: Ed25519PrivateKey.generate() for name in ("first", "second")}
    roots = {name: key.public_key().public_bytes_raw().hex() for name, key in keys.items()}
    approvals = {name: key.sign(release.canonical(body)).hex() for name, key in keys.items()}
    path = tmp_path / "ledger.json"
    path.write_bytes(release.canonical(dict(body=body, approvals=approvals)))
    ledger = release.read(path)
    release.authorize(ledger, "pypi", identity, roots)
    release.consume(path, ledger)
    spent = release.read(path)
    assert spent["body"]["consumed"] is True and spent["approvals"] == approvals
    with pytest.raises(ValueError, match="release lock"):
        release.authorize(spent, "pypi", identity, roots)
    # The ledger names one run and attempt 1, so a copy cannot be replayed by a later run either.
    with pytest.raises(ValueError, match="stale ledger"):
        release.authorize(ledger_copy(body, approvals), "pypi", dict(run_id="2"), roots)
    with pytest.raises(ValueError, match="release lock"):
        release.authorize(ledger_copy(dict(body, attempt=2), approvals), "pypi", identity, roots)
    source = (Path(release.__file__)).read_text(encoding="utf-8")
    assert source.index("authorize(ledger, phase") < source.index("consume(ledger_path, ledger)")


def gate_folder(tmp_path, key, source, tree, cases=None, **identity_changes):
    import receipts
    import run_matrix as matrix

    folder = tmp_path / "gate"
    folder.mkdir(parents=True)
    identity = matrix.binding(source, tree, "c" * 64, "d" * 64)
    files = {"src/a.py": "1" * 64}
    writer = receipts.ReceiptWriter(
        folder / "protected.jsonl",
        "run",
        receipts.file_map_hash(files),
        hashlib.sha256(release.canonical(identity)).hexdigest(),
        "gate",
        "protected",
        header=dict(ref=source, contract_sha256="e" * 64, lock_sha256="f" * 64, file_map=files),
    )
    for case in sorted(release.PROTECTED_CASES if cases is None else cases):
        matrix.record(writer, case, "pass", dict(ok=True))
    writer.finish(exit_status=0, signature=matrix.sign(writer, key.private_bytes_raw().hex()))
    (folder / "identity.json").write_bytes(release.canonical(dict(identity, **identity_changes)))
    return folder


def test_release_is_bound_to_signed_gate_evidence(tmp_path, monkeypatch):
    """L-13: the ledger's protected-gate digest must be the signed receipt for this source tree, wheel, and protected cases."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    key = Ed25519PrivateKey.generate()
    monkeypatch.setenv("RECEIPT_PUBLIC_KEY", key.public_key().public_bytes_raw().hex())
    source, tree, wheel = "a" * 40, "b" * 40, "c" * 64
    folder = gate_folder(tmp_path, key, source, tree)
    recorded = release.digest(folder / "protected.jsonl")
    release.gate_evidence(folder, source, tree, wheel, recorded)
    with pytest.raises(ValueError, match="ledger names other gate evidence"):
        release.gate_evidence(folder, source, tree, wheel, "a" * 64)
    with pytest.raises(ValueError, match="another source"):
        release.gate_evidence(folder, source, "9" * 40, wheel, recorded)
    with pytest.raises(ValueError, match="another source"):
        release.gate_evidence(folder, "9" * 40, tree, wheel, recorded)
    with pytest.raises(ValueError, match="another wheel"):
        release.gate_evidence(folder, source, tree, "9" * 64, recorded)
    partial = gate_folder(tmp_path / "partial", key, source, tree, cases=["public"])
    with pytest.raises(ValueError, match="missing protected cases"):
        release.gate_evidence(partial, source, tree, wheel, release.digest(partial / "protected.jsonl"))
    # identity.json swapped for one that names the wanted tree: the receipt does not cover it.
    swapped = gate_folder(tmp_path / "swapped", key, source, "7" * 40, integrated_tree_sha=tree)
    with pytest.raises(ValueError, match="another source"):
        release.gate_evidence(swapped, source, tree, wheel, release.digest(swapped / "protected.jsonl"))
    monkeypatch.setenv("RECEIPT_PUBLIC_KEY", Ed25519PrivateKey.generate().public_key().public_bytes_raw().hex())
    with pytest.raises(ValueError, match="gate evidence signature"):
        release.gate_evidence(folder, source, tree, wheel, recorded)
    (folder / "protected.jsonl").unlink()
    with pytest.raises(ValueError, match="gate evidence missing"):
        release.gate_evidence(folder, source, tree, wheel, recorded)
    text = (Path(release.__file__)).read_text(encoding="utf-8")
    assert 'os.environ["GATE_EVIDENCE"]' in text and '["evidence"]["protected-gate"]' in text
    assert 'doc["artifacts"]' in text

    # Full verify() integration control: reads wheel digest from doc["artifacts"] and preserves unconsumed ledger on gate mismatch.
    monkeypatch.setenv("RECEIPT_PUBLIC_KEY", key.public_key().public_bytes_raw().hex())
    real_source, real_tree = "a" * 40, "b" * 40
    monkeypatch.setattr(release.subprocess, "check_output", lambda *a, **kw: real_tree + "\n")
    dist_dir = tmp_path / "dist"
    dist_dir.mkdir()
    whl_path = dist_dir / release.WHEEL
    sdist_path = dist_dir / release.SDIST
    whl_path.write_bytes(b"wheel-bytes")
    sdist_path.write_bytes(b"sdist-bytes")
    (dist_dir / "server.json").write_bytes((Path(release.__file__).resolve().parents[1] / "server.json").read_bytes())
    whl_sha = release.digest(whl_path)
    man_path = tmp_path / "manifest.json"
    monkeypatch.setattr(release, "wheel_record_projection_sha256", lambda _: "a" * 64)
    man_path.write_bytes(release.canonical(release.manifest(dist_dir, real_source, "1")))
    real_gate = gate_folder(tmp_path / "real_gate", key, real_source, real_tree, artifact_sha256=whl_sha)
    # Re-sign receipt against the real wheel binding.
    import receipts as _rc
    import run_matrix as _mx

    real_id = _mx.binding(real_source, real_tree, whl_sha, "d" * 64)
    _files = {"src/a.py": "1" * 64}
    (real_gate / "protected.jsonl").unlink()
    _w = _rc.ReceiptWriter(
        real_gate / "protected.jsonl",
        "run",
        _rc.file_map_hash(_files),
        hashlib.sha256(release.canonical(real_id)).hexdigest(),
        "gate",
        "protected",
        header=dict(ref=real_source, contract_sha256="e" * 64, lock_sha256="f" * 64, file_map=_files),
    )
    for case in sorted(release.PROTECTED_CASES):
        _mx.record(_w, case, "pass", dict(ok=True))
    _w.finish(exit_status=0, signature=_mx.sign(_w, key.private_bytes_raw().hex()))
    (real_gate / "identity.json").write_bytes(release.canonical(real_id))
    keys = [Ed25519PrivateKey.generate(), Ed25519PrivateKey.generate()]
    roots = {f"r{i}": k.public_key().public_bytes_raw().hex() for i, k in enumerate(keys)}
    _, base_body = ledger_body()
    ident = dict(
        source=real_source,
        manifest=release.digest(man_path),
        workflow="f" * 40,
        run_id="1",
        artifact_id="2",
        draft_id="3",
    )
    body = {
        **base_body,
        "identity": ident,
        "previous": "qualified",
        "phase": "prepare",
        "evidence": {**base_body["evidence"], "protected-gate": release.digest(real_gate / "protected.jsonl")},
    }
    approvals = {f"r{i}": k.sign(release.canonical(body)).hex() for i, k in enumerate(keys)}
    ledger_path = tmp_path / "ledger.json"
    ledger_path.write_bytes(release.canonical(dict(body=body, approvals=approvals)))
    monkeypatch.setenv("SOURCE_SHA", real_source)
    monkeypatch.setenv("MANIFEST_SHA", release.digest(man_path))
    monkeypatch.setenv("GITHUB_RUN_ATTEMPT", "1")
    monkeypatch.setenv("GITHUB_WORKFLOW_SHA", "f" * 40)
    monkeypatch.setenv("GITHUB_RUN_ID", "1")
    monkeypatch.setenv("ARTIFACT_ID", "2")
    monkeypatch.setenv("DRAFT_ID", "3")
    monkeypatch.setenv("LEDGER", str(ledger_path))
    monkeypatch.setenv("APPROVAL_ROOTS", json.dumps(roots))
    monkeypatch.setenv("CODEQL_EVIDENCE", str(tmp_path))
    monkeypatch.setattr(release, "codeql_evidence", lambda *a: None)
    monkeypatch.setenv("GATE_EVIDENCE", str(real_gate))
    monkeypatch.setattr(release, "payload", lambda p, _f: release.read(p))
    monkeypatch.setattr(release, "provenance", lambda *a: None)
    # Wrong wheel in gate must fail BEFORE consuming the single-spend ledger.
    wrong_gate = gate_folder(tmp_path / "wrong_gate", key, real_source, real_tree)
    bad_body = {
        **body,
        "evidence": {**base_body["evidence"], "protected-gate": release.digest(wrong_gate / "protected.jsonl")},
    }
    bad_approvals = {f"r{i}": k.sign(release.canonical(bad_body)).hex() for i, k in enumerate(keys)}
    bad_ledger = tmp_path / "bad_ledger.json"
    bad_ledger.write_bytes(release.canonical(dict(body=bad_body, approvals=bad_approvals)))
    monkeypatch.setenv("LEDGER", str(bad_ledger))
    monkeypatch.setenv("GATE_EVIDENCE", str(wrong_gate))
    with pytest.raises(ValueError, match="another wheel"):
        release.verify(man_path, dist_dir, "prepare")
    assert release.read(bad_ledger)["body"]["consumed"] is False
    monkeypatch.setenv("LEDGER", str(ledger_path))
    monkeypatch.setenv("GATE_EVIDENCE", str(real_gate))
    release.verify(man_path, dist_dir, "prepare")
    assert release.read(ledger_path)["body"]["consumed"] is True


WORKFLOWS = Path(__file__).resolve().parents[1] / ".github" / "workflows"


def jobs(name):
    """Job name -> its text, split on the two-space job keys under `jobs:`."""
    text = (WORKFLOWS / name).read_text(encoding="utf-8")
    body = text[text.index("\njobs:\n") + len("\njobs:\n") :]
    found, current = {}, None
    for line in body.splitlines(keepends=True):
        if line.startswith("  ") and not line.startswith("   ") and line.rstrip().endswith(":"):
            current = line.strip()[:-1]
            found[current] = ""
        elif current:
            found[current] += line
    return found


def run_scripts(text):
    """The shell text of every `run:` step: its own line plus the more deeply indented block."""
    scripts, key = [], None
    for line in text.splitlines():
        indent = len(line) - len(line.lstrip())
        if key is not None and (not line.strip() or indent > key):
            scripts[-1] += "\n" + line
            continue
        key = None
        bare = line.lstrip()
        if bare.startswith(("run: ", "- run: ")):
            key = indent + bare.index("run: ")
            scripts.append(bare.split("run: ", 1)[1])
    return scripts


def have_workflows():
    if not WORKFLOWS.is_dir():
        pytest.skip("workflows are checked from the source tree")


def create_environment():
    """Every environment variable read by `release_verify.py --create`, followed through its calls."""
    main = ast.parse(inspect.getsource(release.main))
    branch, = [n for n in ast.walk(main) if isinstance(n, ast.If) and ast.unparse(n.test) == "args.create"]
    pending, seen, reads = [(node, release.main) for node in branch.body], set(), set()
    while pending:
        tree, owner = pending.pop()
        for node in ast.walk(tree):
            text = ast.unparse(node) if isinstance(node, (ast.Attribute, ast.Call, ast.Subscript)) else ""
            if isinstance(node, ast.Subscript) and text.startswith("os.environ["):
                reads.add(ast.literal_eval(node.slice))
            elif isinstance(node, ast.Call) and text.startswith(("os.environ.get(", "os.getenv(")):
                reads.add(ast.literal_eval(node.args[0]))
            elif isinstance(node, ast.Name):
                called = owner.__globals__.get(node.id)
                if inspect.isfunction(called) and called not in seen:
                    seen.add(called)
                    # Only this repository's own helpers; the standard library is out of scope.
                    if Path(inspect.getsourcefile(called)).parent == Path(release.__file__).parent:
                        pending.append((ast.parse(inspect.getsource(called)), called))
    assert {release.manifest, release.inventory, release.sbom} <= seen
    return reads


def test_build_job_sets_what_the_manifest_step_reads():
    have_workflows()
    reads = create_environment()
    assert {"SOURCE_SHA", "GITHUB_RUN_ID"} <= reads
    header = jobs("publish.yml")["validate-and-build"].split("    steps:\n", 1)[0]
    block = header.split("    env:\n", 1)[1]
    provided = {line.split(":")[0].strip() for line in block.splitlines() if line.startswith("      ")}
    # The runner sets GITHUB_* itself; everything else must come from the job.
    assert {name for name in reads if not name.startswith("GITHUB_")} <= provided
    assert "      SOURCE_SHA: ${{ github.sha }}\n" in block


def test_registry_document_of_this_version_is_accepted():
    """The release build checks `server.json`; a wrong field must fail here, before any tag exists."""
    root = Path(release.__file__).resolve().parents[1]
    if not (root / "server.json").is_file():
        pytest.skip("workflows are checked from the source tree")
    document = json.loads((root / "server.json").read_text(encoding="utf-8"))
    release.server(document)
    for field, value in (("description", "Another text"), ("repository", {}), ("version", "99.0.0")):
        with pytest.raises(ValueError):
            release.server({**document, field: value})


def test_ci_rehearses_the_release_bundle():
    """CI runs the same bundle commands as the release, so they cannot fail there for the first time."""
    have_workflows()
    publish = jobs("publish.yml")["validate-and-build"]
    start = publish.index("          cp server.json bundle/payload/\n")
    last = '          "$RUNNER_TEMP/smoke/bin/agent-bus-mcp" --help > /dev/null\n'
    commands = publish[start : publish.index(last) + len(last)]
    assert "--create --phase prepare" in commands and "--check-payload --phase prepare" in commands
    assert commands in jobs("ci.yml")["build"]


def test_pypi_upload_refuses_a_rerun_and_registry_can_repeat():
    """M-12: a PyPI upload runs once. Registry publication accepts an identical version instead."""
    have_workflows()
    release_jobs = jobs("publish.yml")
    guard = '      - name: Refuse a re-run of a write job\n        run: test "$GITHUB_RUN_ATTEMPT" = 1\n'
    writers = {name for name, body in release_jobs.items() if ": write" in body.split("steps:\n")[0]}
    assert writers == {"publish-pypi", "publish-registry"}
    steps = release_jobs["publish-pypi"].split("    steps:\n", 1)[1]
    assert steps.startswith(guard) and steps.count(guard) == 1
    registry = release_jobs["publish-registry"]
    assert "GITHUB_RUN_ATTEMPT" not in registry
    assert "mcp-publisher publish --skip-existing\n" in registry
    # id-token: write is granted ONLY to the publish jobs.
    id_token_jobs = {name for name, body in release_jobs.items() if "id-token: write" in body}
    assert id_token_jobs == {"publish-pypi", "publish-registry"}


def test_workflow_network_and_ordering_controls():
    have_workflows()
    for name in ("ci.yml", "publish.yml", "protected-gate.yml", "cla.yml"):
        text = (WORKFLOWS / name).read_text(encoding="utf-8")
        for line in text.splitlines():
            if "curl " in line:
                assert "curl --max-time 30 " in line, (name, line.strip())
    publish_text = (WORKFLOWS / "publish.yml").read_text(encoding="utf-8")
    assert "types: [published]" in publish_text
    # Release text reaches a shell only through the environment, so no script has an expression.
    scripts = run_scripts(publish_text)
    assert len(scripts) == publish_text.count(" run: ") and any("mcp-publisher publish" in s for s in scripts)
    assert not [script for script in scripts if "${{" in script]
    release_jobs = jobs("publish.yml")
    validate = release_jobs["validate-and-build"]
    assert "git merge-base --is-ancestor" in validate
    assert "tools/verify_release_version.py" in validate
    assert "tools/verify_distribution.py" in validate
    assert "tools/privacy_guard.py" in validate
    # A package that cannot start never reaches the upload job.
    assert '"$RUNNER_TEMP/smoke/bin/agent-bus-server" --version' in validate
    assert '"$RUNNER_TEMP/smoke/bin/agent-bus-mcp" --help' in validate
    verify_install = release_jobs["verify-install"]
    assert '"$RUNNER_TEMP/cold/bin/agent-bus-server" --version' in verify_install
    assert "WHEEL_SHA256: ${{ needs.validate-and-build.outputs.wheel_sha256 }}" in verify_install
    compared = verify_install.index('test "$published" = "$WHEEL_SHA256"')
    assert ".digests.sha256" in verify_install[:compared]
    assert compared < verify_install.index("/cold/bin/pip")
    oracle = jobs("protected-gate.yml")["oracle-isolated"]
    assert 'tools/receipts.py schema-rows --work "$T03_WORK" --out raw/t03-schema-rows.json' in oracle
    assert "raw/*.json" in oracle
    source = jobs("ci.yml")["source"]
    assert source.count('python tools/privacy_guard.py "${reviewed[@]}"') == 2
    assert "--base-rules" in source and "--base-allowlist" in source


def test_codeowners_protect_the_gate_paths():
    have_workflows()
    rows = [
        line.split()
        for line in (WORKFLOWS.parent / "CODEOWNERS").read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.startswith("#")
    ]
    owned = {row[0] for row in rows}
    assert {"/.github/", "/tools/", "/tests/contracts/"} <= owned
    assert all(len(row) >= 2 and all(owner.startswith("@") for owner in row[1:]) for row in rows)


def test_version_is_the_same_on_every_surface(tmp_path):
    """A pull request that changes the version in one place only fails here, before any tag exists."""
    import verify_release_version as parity

    root = Path(release.__file__).resolve().parents[1]
    # The installed test layout has no src; the matrix runner accepts only known skip reasons.
    if not (root / "src").is_dir():
        pytest.skip("workflows are checked from the source tree")
    assert parity.verify_release_version(root, release.TAG) == []
    assert parity.main(["--tag", "v99.0.0", "--repo-root", str(root)]) == 1
    for tag in (release.VERSION, release.TAG + "rc1", release.TAG + ";id"):
        assert parity.verify_release_version(root, tag), tag
    surfaces = ("pyproject.toml", "src/agent_bus_mcp/__init__.py", "server.json", "CITATION.cff", "README.md")
    for name in surfaces:
        copy = tmp_path / name
        copy.parent.mkdir(parents=True, exist_ok=True)
        copy.write_bytes((root / name).read_bytes())
    assert parity.verify_release_version(tmp_path, release.TAG) == []
    for name in surfaces:
        copy = tmp_path / name
        original = copy.read_text(encoding="utf-8")
        copy.write_text(original.replace(release.VERSION, "98.7.6", 1), encoding="utf-8")
        assert parity.verify_release_version(tmp_path, release.TAG), name
        copy.write_text(original, encoding="utf-8")
    readme = tmp_path / "README.md"
    readme.write_text(readme.read_text(encoding="utf-8") + "\nuvx agent-bus-server@98.7.6\n", encoding="utf-8")
    assert "98.7.6" in parity.verify_release_version(tmp_path, release.TAG)[0]
