# SPDX-License-Identifier: Apache-2.0
"""Trusted gate entry points. Candidate bytes are data except in the isolated job."""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path
from xml.etree import ElementTree

import check_contract as contract
import quality
import receipts
import run_matrix as matrix
from _archive import inspect_archive_file
from check_contract import canonical, digest, read, require

DELTA = "tests/contracts/v031-delta.json"
ROOT = Path(__file__).resolve().parents[1]
SELECT_COMMON = (
    *matrix.select("T02,T03::test_actual_old_wheel,T03::test_schema_equality_v022"),
    "tests/test_v031_coordinator.py::test_coordinator_identity_lock_errors_and_multiseat_barrier",
    "tests/test_v031_restore.py::test_backup_non_destructive_byte_identical",
    "tests/test_v031_restore.py::test_restore_crash_resumable_disposition_and_service_lock",
    "tests/test_v031_watch.py::test_watch_cli_once_stale_takeover_and_standby",
    "tests/test_v031_delivery.py::test_identity_rotation_two_phase_and_whole_effect_waiter",
    "tests/test_v031_transport.py::test_prd_1575_transport_abort_and_negative_controls",
    "tests/test_v031_delivery.py::test_g1_g2_ack_status_and_legacy_controls",
    "tests/test_v031_doctor.py::test_doctor_candidate_cadence_and_service_matrix",
)
SELECT_SERVICE = (
    "tests/test_v031_service.py::test_supervise_lifecycle_stop_latch_and_conflict",
    "tests/test_v031_service.py::test_service_readiness_rollback_restore_handoff_and_xml",
)
SELECT_WINDOWS = (
    *SELECT_COMMON, *SELECT_SERVICE,
    "tests/test_v031_tether.py::test_win_atomic_job_overlapped_ack_and_blocked_stdout",
)
SELECT_LINUX = (
    *SELECT_COMMON, *SELECT_SERVICE,
    "tests/test_v031_tether.py::test_linux_sole_reaper_retained_zombie_killpg",
)
SELECT_BY_MODE = {"sealed": SELECT_WINDOWS, "paired": SELECT_LINUX}
BUILD = "main-build.json"
SCAN = "denylist-scan.json"
SCHEMA_ROWS = "t03-schema-rows.json"
T01 = "tests/test_v030_hygiene.py::test_private_denylist_receipt"
# Everything that decides a verdict lives under these paths. A candidate may not change them
# unless custody approved the exact resulting bytes.
PROTECTED_PREFIXES = (".github/", "tools/", "tests/contracts/")
APPROVED_PATHS = "protected-paths.json"
PACKAGE = "src/agent_bus_mcp/"
MAX_JUNIT = 1 << 20
RELAY_FILES = (
    "tools/check_contract.py",
    "tools/receipts.py",
    "tools/protected_gate.py",
    "tools/run_matrix.py",
    "tools/quality.py",
    "tools/verify_hygiene.py",
    "tools/_archive.py",
    "tools/requirements-uv0580.lock",
    "tests/conftest.py",
    "tests/_v030_fixtures.py",
    "tests/test_v030_schema.py",
    "tests/test_v030_contract.py",
    "tests/test_v030_client.py",
    "tests/test_v030_distribution.py",
    "tests/test_v030_generation.py",
    "tests/test_v030_restore.py",
    "tests/test_v031_coordinator.py",
    "tests/test_v031_delivery.py",
    "tests/test_v031_doctor.py",
    "tests/test_v031_restore.py",
    "tests/test_v031_service.py",
    "tests/test_v031_tether.py",
    "tests/test_v031_transport.py",
    "tests/test_v031_watch.py",
    "tests/contracts/coverage.json",
    "tests/contracts/v030-delta.json",
)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def redact(node):
    """A node ID without its parameter text. Parameters are free text; the gate needs only names."""
    name, bracket, rest = node.partition("[")
    return name + "[" + sha(rest.encode())[:16] + "]" if bracket else name


def build(folder):
    wheel = matrix.one(folder, "*.whl")
    doc = dict(
        head_sha=os.environ["HEAD_SHA"],
        integrated_tree_sha=matrix.git("rev-parse", "HEAD^{tree}"),
        source=matrix.git("rev-parse", "HEAD"),
        artifact_sha256=digest(wheel),
        run=os.environ["GITHUB_RUN_ID"],
    )
    (folder / BUILD).write_bytes(canonical(doc))
    nodes = [redact(node) for node in contract.collect(ROOT)]
    require(len(set(nodes)) == len(nodes), "duplicate collection")
    contract.validate_ids(read(ROOT / DELTA), nodes)
    (folder / "collection.json").write_bytes(canonical(nodes))


def tracked(commit):
    files = {}
    for name in matrix.git("ls-tree", "--name-only", "-rz", commit).split("\0")[:-1]:
        files[name] = subprocess.check_output(["git", "show", f"{commit}:{name}"], cwd=ROOT)
    return files


def policy(files, folder):
    from datetime import date

    for name in quality.POLICY_NAMES:
        approved = quality.policy_file(folder, name).read_bytes()
        require(approved == files["tools/" + name], "policy changed: " + name)
    rows = read(quality.policy_file(folder, quality.POLICY_LEDGER))
    require(isinstance(rows, list) and rows, "empty protected ledger")
    required = {
        "rel_path",
        "qualname",
        "kind",
        "line",
        "source_fragment_sha256",
        "reason",
        "owner",
        "review_date",
        "disposition",
    }
    today = date.today()
    for row in rows:
        require(isinstance(row, dict) and required <= set(row), "incomplete protected ledger row")
        require(
            row["disposition"] in {"keep_with_whitelist", "baseline_v022"},
            "invalid ledger disposition",
        )
        raw_date = row["review_date"]
        try:
            parsed_date = date.fromisoformat(raw_date) if isinstance(raw_date, str) and len(raw_date) == 10 else None
        except ValueError:
            parsed_date = None
        require(parsed_date is not None and parsed_date >= today, "invalid or expired protected ledger date")
        require(
            all(isinstance(row[k], str) and row[k].strip() for k in ("reason", "owner", "kind")),
            "empty protected ledger field",
        )
        symbol = row["qualname"].split(".")[-1]
        actual = quality.resolve_qualname_and_fragment(files[row["rel_path"]], row["line"], symbol)
        require(actual == (row["qualname"], row["source_fragment_sha256"]), "fragment drift")
    return quality.compute_policy_sha256(folder)


def protected_drift(base, files):
    """Protected paths whose bytes differ from the base: name -> new SHA-256, or None if removed."""
    names = {name for name in base.keys() | files.keys() if name.startswith(PROTECTED_PREFIXES)}
    return {
        name: sha(files[name]) if name in files else None
        for name in sorted(names)
        if base.get(name) != files.get(name)
    }


def bind_protected(base, files, approved):
    """Refuse a tree whose gate code, workflows or contracts differ from the base unapproved.

    Public receipts are unsigned and are produced by the candidate's own tools and workflows, so
    a candidate that edits them can report anything. Each changed path needs the exact resulting
    digest in the custody approval list; an approval for other bytes is no approval.
    """
    require(isinstance(approved, dict), "protected path approvals")
    drift = protected_drift(base, files)
    for name, value in drift.items():
        require(name in approved and approved[name] == value, "unapproved protected path: " + name)
    return drift


def entry_points(project):
    require(not project.get("gui-scripts") and not project.get("entry-points"), "entry point groups")
    scripts = project.get("scripts") or {}
    require(scripts, "no console scripts")
    rows = "".join(f"{name} = {target}\n" for name, target in sorted(scripts.items()))
    return ("[console_scripts]\n" + rows).encode()


def bind_wheel(entries, files, wheel_name):
    """The wheel holds exactly the tracked package, its declared metadata and nothing else."""
    project = tomllib.loads(files["pyproject.toml"].decode())["project"]
    info = "{}-{}.dist-info/".format(project["name"].replace("-", "_"), project["version"])
    members = {}
    for name, body in entries:
        outer, _, inner = name.partition("/")
        require(outer == wheel_name and inner and inner not in members, "wheel member " + name)
        members[inner] = body
    expected = {
        "agent_bus_mcp/" + name[len(PACKAGE) :]: body
        for name, body in files.items()
        if name.startswith(PACKAGE)
    }
    require(any(name.endswith(".py") for name in expected), "no package source")
    expected[info + "entry_points.txt"] = entry_points(project)
    expected[info + "top_level.txt"] = b"agent_bus_mcp\n"
    for name in project["license-files"]:
        expected[info + "licenses/" + name] = files[name]
    generated = {info + name for name in ("METADATA", "WHEEL", "RECORD")}
    extra = sorted(set(members) - set(expected) - generated)
    missing = sorted((set(expected) | generated) - set(members))
    require(not extra and not missing, f"wheel member set: extra={extra} missing={missing}")
    for name, body in expected.items():
        require(members[name] == body, "wheel member differs from the tree: " + name)


def denied(forbidden, name, content):
    data = (name.encode() + b"\0" + content).lower()
    return any(word.encode().lower() in data for word in forbidden)


def scan_denylist(forbidden, items):
    """Scan every item, then prove the matcher on a seeded entry. Returns the redacted counts."""
    require(
        isinstance(forbidden, list) and forbidden and all(isinstance(w, str) and w for w in forbidden),
        "empty denylist",
    )
    count = 0
    for name, content in items:
        require(not denied(forbidden, name, content), "private material")
        count += 1
    control = dict(
        seeded_detected=denied(forbidden, "control", b"x " + forbidden[0].swapcase().encode() + b" y"),
        clean_passed=not denied(forbidden, "", b""),
    )
    require(control == receipts.SCAN_CONTROL, "denylist control")
    return count, control


def privacy(base, files, source, custody_policy=None):
    """Scan the integrated tree under the candidate's policy and under the base's as well.

    When bootstrapping onto a base commit that predates privacy policy files, fall back to the
    independently custody-approved policy directory (already byte-verified by ``policy()``).
    """
    policy_files = ("privacy-rules.toml", "privacy-allowlist.toml")
    base_present = ["tools/" + name in base for name in policy_files]
    require(all(base_present) or not any(base_present), "incomplete base privacy policy")
    with tempfile.TemporaryDirectory() as work:
        paths = {}
        for name in policy_files:
            paths["head", name] = Path(work) / f"head-{name}"
            paths["head", name].write_bytes(files["tools/" + name])
            paths["base", name] = Path(work) / f"base-{name}"
            if all(base_present):
                paths["base", name].write_bytes(base["tools/" + name])
            else:
                require(custody_policy is not None, "base privacy policy missing without custody")
                paths["base", name].write_bytes(quality.policy_file(custody_policy, name).read_bytes())
        command = [sys.executable, str(ROOT / "tools/privacy_guard.py")]
        command += ["--rules", paths["head", "privacy-rules.toml"]]
        command += ["--allowlist", paths["head", "privacy-allowlist.toml"]]
        command += ["--base-rules", paths["base", "privacy-rules.toml"]]
        command += ["--base-allowlist", paths["base", "privacy-allowlist.toml"]]
        result = subprocess.run([*command, "tree", "--rev", source], cwd=ROOT, stdout=subprocess.DEVNULL)
        require(result.returncode == 0, "privacy scan")


def seal(relay):
    """One digest over everything the isolated and signing jobs take from the scan job."""
    parts = [read(relay / "identity.json"), digest(relay / "inputs.json"), digest(relay / SCAN)]
    return sha(canonical(parts))


def scan(folder, custody, relay):
    doc = read(folder / BUILD)
    wheel = matrix.one(folder, "*.whl")
    source = os.environ["INTEGRATION_SHA"]
    require(doc["source"] == source and doc["run"] == os.environ["BUILD_RUN"], "stale CI run")
    files = tracked(source)
    # A push is main itself. Anything else is a merge whose first parent the workflow proved to be
    # main, so that parent is what the protected paths are held to.
    base = files if os.environ["GITHUB_EVENT_NAME"] == "push" else tracked(source + "^1")
    approvals = custody / "policy" / APPROVED_PATHS
    bind_protected(base, files, read(approvals) if approvals.is_file() else {})
    expected = matrix.binding(
        os.environ["HEAD_SHA"],
        matrix.git("rev-parse", source + "^{tree}"),
        digest(wheel),
        policy(files, custody / "policy"),
    )
    matrix.qualify(
        "protected",
        custody,
        expected,
        {**{k: doc[k] for k in expected if k in doc}, "policy_sha256": expected["policy_sha256"]},
    )
    privacy(base, files, source, custody / "policy")
    entries = inspect_archive_file(wheel)
    commits = [
        (rev, subprocess.check_output(["git", "show", "-s", "--format=%an%x00%ae%x00%cn%x00%ce%x00%B", rev], cwd=ROOT))
        for rev in matrix.git("rev-list", "--max-count=1", source).splitlines()
    ]
    forbidden = read(custody / "denylist.json")
    scanned, control = scan_denylist(
        forbidden,
        [*files.items(), *entries, (wheel.name, wheel.read_bytes()), (BUILD, canonical(doc)), *commits],
    )
    bind_wheel(entries, files, wheel.name)
    relay.mkdir(exist_ok=True)
    require(not any(relay.iterdir()), "relay directory is not empty")
    bundle = relay / "P6"
    bundle.mkdir()
    delta = json.loads(files[DELTA])
    assets = contract.verify_bundle(custody / "P6", delta)
    for name in [*assets, "approvals.json"]:
        shutil.copyfile(custody / "P6" / name, bundle / name)
    (relay / "delta.json").write_bytes(files[DELTA])
    shutil.copyfile(wheel, relay / wheel.name)
    shutil.copyfile(folder / "collection.json", relay / "collection.json")
    contract.validate_ids(delta, read(relay / "collection.json"))
    approval = dict(
        source=expected["head_sha"],
        wheel=digest(wheel),
        delta=digest(relay / "delta.json"),
        assets=assets,
    )
    (relay / "approval.json").write_bytes(canonical(approval))
    contract.verify_approval(bundle, relay / "approval.json")
    file_map = {name: sha(files[name].replace(b"\r\n", b"\n")) for name in sorted(files)}
    locks = {
        leg: sha(files["tools/requirements-uv" + ("0311" if leg == "0311" else "0580") + ".lock"])
        for leg in ("default", "0311", "0580")
    }
    inputs = dict(code=receipts.file_map_hash(file_map), files=file_map, locks=locks, source=source)
    (relay / "inputs.json").write_bytes(canonical(inputs))
    (relay / "identity.json").write_bytes(canonical(expected))
    (relay / SCAN).write_bytes(canonical(receipts.scan_receipt(expected, len(forbidden), scanned, control)))
    for name in RELAY_FILES:
        (relay / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, relay / name)
    (relay / "tests/contracts").mkdir(parents=True, exist_ok=True)
    (relay / DELTA).write_bytes(files[DELTA])
    with Path(os.environ["GITHUB_OUTPUT"]).open("a", encoding="utf-8") as output:
        output.write("identity=" + seal(relay) + "\n")


def junit(path):
    """Parse untrusted junit output without entity expansion or unbounded input."""
    raw = path.read_bytes()
    require(len(raw) <= MAX_JUNIT, "oversized test report")
    lowered = raw.lower()
    require(b"<!doctype" not in lowered and b"<!entity" not in lowered, "test report declares entities")
    return ElementTree.fromstring(raw)


def tests(raw, mode):
    selected = SELECT_BY_MODE[mode]
    rows = junit(raw / "tests.xml").findall(".//testcase")
    require(len(rows) == len(selected) and not any(len(row) for row in rows), "incomplete qualification")
    require(
        {(r.attrib["classname"], r.attrib["name"]) for r in rows}
        == {tuple(n.replace(".py::", "::").replace("/", ".").split("::")) for n in selected},
        "wrong tests",
    )
    # A test name is a claim. The schema verdict is recomputed here from the uploaded rows.
    require((raw / SCHEMA_ROWS).is_file(), "schema rows missing")
    problems = receipts.verify_schema_rows(read(raw / SCHEMA_ROWS), contract.SCHEMA)
    require(not problems, "schema rows: " + "; ".join(problems))


def denylist_case(relay, work):
    """Run protected T01 against the relayed scan receipt, in an environment without secrets."""
    env = matrix.clean_environment()
    report = work / "t01.xml"
    env.update(
        MATRIX_PROFILE="protected",
        SCAN_RECEIPT=str((relay / SCAN).resolve()),
        SCAN_BINDING=str((relay / "identity.json").resolve()),
        PYTHONPATH=str(ROOT / "src"),
    )
    command = [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", T01, "--junitxml", str(report)]
    result = subprocess.run(command, cwd=ROOT, env=env, stdout=subprocess.DEVNULL)
    rows = junit(report).findall(".//testcase") if report.is_file() else []
    require(
        result.returncode == 0
        and len(rows) == 1
        and not len(rows[0])
        and rows[0].attrib["name"] == T01.split("::")[-1],
        "protected denylist receipt",
    )
    return digest(relay / SCAN)


def evidence(relay, raw, out):
    current = read(relay / "identity.json")
    require(seal(relay) == os.environ["IDENTITY"], "identity changed")
    expected = matrix.binding(
        os.environ["HEAD_SHA"],
        os.environ["TREE_SHA"],
        digest(matrix.one(relay, "*.whl")),
        current["policy_sha256"],
    )
    matrix.qualify("protected", relay, expected, current)
    delta = read(relay / "delta.json")
    approval = read(relay / "approval.json")
    contract.verify_approval(relay / "P6", relay / "approval.json")
    require(
        approval
        == dict(
            source=current["head_sha"],
            wheel=current["artifact_sha256"],
            delta=digest(relay / "delta.json"),
            assets=contract.verify_bundle(relay / "P6", delta),
        ),
        "approval binding",
    )
    public = read(relay / "inputs.json")
    require(receipts.file_map_hash(public["files"]) == public["code"], "file map")
    folder = Path("tested")
    tested = read(folder / BUILD)
    require(
        tested["source"] == public["source"]
        and tested["run"] == os.environ["CI_RUN_ID"]
        and tested["head_sha"] == expected["head_sha"]
        and tested["integrated_tree_sha"] == expected["integrated_tree_sha"]
        and tested["artifact_sha256"]
        == digest(matrix.one(folder, "*.whl"))
        == expected["artifact_sha256"],
        "unrelated CI artifact",
    )
    sdist = digest(matrix.one(folder, "*.tar.gz"))
    inputs = {
        leg: sha(canonical([public["source"], lock, None, expected["artifact_sha256"], sdist]))
        for leg, lock in public["locks"].items()
    }
    matrix.aggregate(Path("public"), public["code"], inputs)
    out.mkdir()
    scanned = denylist_case(relay, out)
    (out / "t01.xml").unlink()
    path = out / "protected.jsonl"
    writer = receipts.ReceiptWriter(
        path,
        receipts.new_run_id(),
        public["code"],
        sha(canonical(current)),
        "gate",
        "protected",
        header=dict(
            ref=public["source"],
            contract_sha256=digest(relay / "delta.json"),
            lock_sha256=public["locks"]["default"],
            file_map=public["files"],
            origins={"agent_bus_mcp": "wheel:" + expected["artifact_sha256"]},
        ),
    )
    matrix.record(
        writer,
        "public",
        "pass",
        dict(
            sdist=sdist,
            inputs=inputs,
            receipts=sorted(digest(p) for p in Path("public").rglob("*.jsonl")),
        ),
    )
    matrix.record(writer, T01, "pass", dict(scan=scanned, binding=current))
    for mode in ("paired", "sealed"):
        folder = raw / mode
        require(read(folder / "binding.json") == dict(approval, mode=mode), "stale evidence")
        contract.review(folder, delta)
        tests(folder, mode)
        matrix.record(writer, mode, "pass", {file.name: digest(file) for file in folder.iterdir()})
    writer.finish(exit_status=0, signature=matrix.sign(writer, os.environ["RECEIPT_SIGNING_KEY"]))
    require(not receipts.verify_receipt_file(path, profile="protected"), "signature")
    (out / "identity.json").write_bytes(canonical(current))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["build", "scan", "evidence"])
    parser.add_argument("--folder", type=Path, default=Path("dist"))
    args = parser.parse_args()
    if args.command == "build":
        build(args.folder)
    elif args.command == "scan":
        scan(args.folder, Path("custody"), Path("relay"))
    else:
        evidence(Path("relay"), Path("raw"), Path("signed"))
