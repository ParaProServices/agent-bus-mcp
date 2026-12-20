# SPDX-License-Identifier: Apache-2.0
"""Trusted gate entry points. Candidate bytes are data except in the isolated job."""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
from pathlib import Path
from xml.etree import ElementTree

import check_contract as contract
import quality
import receipts
import run_matrix as matrix
from _archive import inspect_archive_file
from check_contract import canonical, digest, read, require

DELTA = "tests/contracts/v030-delta.json"
ROOT = Path(__file__).resolve().parents[1]
SELECT = "T02,T03::test_actual_old_wheel,T03::test_schema_equality_v022"
BUILD = "main-build.json"


def sha(data):
    return hashlib.sha256(data).hexdigest()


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
    nodes = contract.collect(ROOT)
    contract.validate_ids(read(ROOT / DELTA), nodes)
    (folder / "collection.json").write_bytes(canonical(nodes))


def tracked(commit):
    files = {}
    for name in matrix.git("ls-tree", "--name-only", "-rz", commit).split("\0")[:-1]:
        files[name] = subprocess.check_output(["git", "show", f"{commit}:{name}"])
    return files


def policy(files, folder):
    approved = {}
    for name in ("vulture_whitelist.py", "privacy-rules.toml", "vulture-ledger.json"):
        raw = (folder / name).read_bytes()
        if name != "vulture-ledger.json":
            require(raw == files["tools/" + name], "policy changed")
        approved[name] = sha(raw)
    rows = read(folder / "vulture-ledger.json")
    require(rows, "empty protected ledger")
    for row in rows:
        symbol = row["qualname"].split(".")[-1]
        actual = quality.resolve_qualname_and_fragment(files[row["rel_path"]], row["line"], symbol)
        require(actual == (row["qualname"], row["source_fragment_sha256"]), "fragment drift")
    return sha(canonical(approved))


def scan(folder, custody, relay):
    doc = read(folder / BUILD)
    wheel = matrix.one(folder, "*.whl")
    source = os.environ["INTEGRATION_SHA"]
    require(doc["source"] == source and doc["run"] == os.environ["BUILD_RUN"], "stale CI run")
    files = tracked(source)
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
    forbidden = read(custody / "denylist.json")
    require(
        forbidden and all(isinstance(item, str) and item for item in forbidden), "empty denylist"
    )
    entries = inspect_archive_file(wheel)
    for name, content in [
        *files.items(),
        *entries,
        (wheel.name, wheel.read_bytes()),
        (BUILD, canonical(doc)),
    ]:
        data = name.encode() + b"\0" + content
        require(
            not any(word.encode().lower() in data.lower() for word in forbidden), "private material"
        )
    for rev in matrix.git("rev-list", "--max-count=1", source).splitlines():
        raw = subprocess.check_output(
            ["git", "show", "-s", "--format=%an%x00%ae%x00%cn%x00%ce%x00%B", rev]
        )
        require(
            not any(word.encode().lower() in raw.lower() for word in forbidden), "private commit"
        )
    modules = {
        name.split("/", 1)[1]: body
        for name, body in entries
        if "/agent_bus_mcp/" in name and name.endswith(".py")
    }
    require(
        modules
        == {
            p[4:]: v
            for p, v in files.items()
            if p.startswith("src/agent_bus_mcp/") and p.endswith(".py")
        }
        and modules,
        "wrong wheel source",
    )
    relay.mkdir()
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
    code = sha(
        b"".join(
            name.encode() + b"\0" + sha(files[name].replace(b"\r\n", b"\n")).encode() + b"\n"
            for name in sorted(files)
        )
    )
    locks = {
        leg: sha(files["tools/requirements-uv" + ("0311" if leg == "0311" else "0580") + ".lock"])
        for leg in ("default", "0311", "0580")
    }
    (relay / "inputs.json").write_bytes(canonical(dict(code=code, locks=locks, source=source)))
    (relay / "identity.json").write_bytes(canonical(expected))
    for name in (
        "tools/check_contract.py",
        "tools/requirements-uv0580.lock",
        "tests/conftest.py",
        "tests/_v030_fixtures.py",
        "tests/test_v030_schema.py",
        "tests/test_v030_contract.py",
    ):
        (relay / name).parent.mkdir(exist_ok=True)
        shutil.copyfile(ROOT / name, relay / name)
    (relay / "tests/contracts").mkdir()
    (relay / DELTA).write_bytes(files[DELTA])
    Path(os.environ["GITHUB_OUTPUT"]).open("a").write("identity=" + sha(canonical(expected)) + "\n")


def tests(raw):
    result = ElementTree.parse(raw / "tests.xml")
    rows = result.findall(".//testcase")
    require(len(rows) == 8 and not any(len(row) for row in rows), "incomplete qualification")
    require(
        {r.attrib["name"] for r in rows} == {n.split("::")[-1] for n in matrix.select(SELECT)},
        "wrong tests",
    )


def evidence(relay, raw, out):
    current = read(relay / "identity.json")
    require(sha(canonical(current)) == os.environ["IDENTITY"], "identity changed")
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
    path = out / "protected.jsonl"
    writer = receipts.ReceiptWriter(
        path,
        receipts.new_run_id(),
        public["code"],
        sha(canonical(current)),
        "gate",
        "protected",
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
    for mode in ("paired", "sealed"):
        folder = raw / mode
        require(read(folder / "binding.json") == dict(approval, mode=mode), "stale evidence")
        contract.review(folder, delta)
        tests(folder)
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
