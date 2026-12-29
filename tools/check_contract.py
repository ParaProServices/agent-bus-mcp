# SPDX-License-Identifier: Apache-2.0
"""Verify independently signed P6 custody before running isolated, paired collectors."""

import argparse
import copy
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import tempfile
import venv
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import receipts

ROOT = Path(__file__).resolve().parents[1]
ORDERS = ("auth-first", "server-first")
OLD = "agent_bus_server-0.2.2-py3-none-any.whl"
SECTIONS = (
    "environment",
    "distribution",
    "cli",
    "symbols",
    "facade",
    "seams",
    "sqlite_fresh",
    "channel_grant_contract_static",
    "live",
)
AUDIT = [
    "test_checkpoint_before_rename",
    "test_corrupt_chain_halts",
    "test_postcommit_sink_failure",
]
COLUMNS = {
    "id", "collector", "json_pointer", "before", "after", "reason", "requirement", "test_id",
    "author", "reviewer",
}
SCHEMA = "b4b8110858fe2ce512eb95e398b032dc04032d878412b241e5f9401ea0991299"


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def read(path):
    def unique(items):
        result = dict(items)
        require(len(result) == len(items), "duplicate member")
        return result

    return json.loads(path.read_bytes(), object_pairs_hook=unique)


def collect(root):
    result = subprocess.check_output(
        [sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider", "tests"],
        cwd=root,
        text=True,
    )
    return [line for line in result.splitlines() if line.startswith("tests/") and "::" in line]


def validate_ids(delta, collection):
    names = {case.split("[", 1)[0].split("::")[-1] for case in collection}
    require(delta["semantic_changes"][0]["tests"] == AUDIT, "audit IDs")
    for name in AUDIT + [row["test_id"] for row in delta["changes"]]:
        require(
            name.startswith("test_") and not name.startswith("test_test_") and name in names,
            "unknown test ID: " + name,
        )


def _leaves(data, path=""):
    if isinstance(data, (dict, list)) and data:
        for key, value in data.items() if isinstance(data, dict) else enumerate(data):
            member = str(key).replace("~", "~0").replace("/", "~1")
            yield from _leaves(value, path + "/" + member)
    else:
        yield path, dict(present=True, value=data)


def diff(before, after):
    first, last = dict(_leaves(before)), dict(_leaves(after))
    missing = dict(present=False)
    changes = {}
    for key in sorted(first.keys() | last.keys()):
        pair = first.get(key, missing), last.get(key, missing)
        if canonical(pair[0]) != canonical(pair[1]):
            changes[key] = pair
    return changes


def compare(before, after, rows):
    expected = {}
    ids = set()
    for row in rows:
        require(set(row) == COLUMNS and row["collector"] == "observed", "bad change record")
        key = row["json_pointer"]
        require(
            key not in expected and row["id"] not in ids and "*" not in key, "duplicate or wildcard"
        )
        require(row["author"] != row["reviewer"] and all(row.values()), "unsigned change")
        require(
            key.startswith(
                ("/distribution/", "/symbols/", "/cli/", "/environment/import_origins/")
            ),
            "behavioral delta",
        )
        ids.add(row["id"])
        expected[key] = row["before"], row["after"]
    actual = diff(before, after)
    for key in sorted(actual.keys() | expected.keys()):
        require(
            canonical(actual.get(key)) == canonical(expected.get(key)), "unexpected leaf " + key
        )
    return len(actual)


def verify_approval(bundle, binding):
    """Two detached approvals. Trust roots come from reviewed configuration outside the bundle."""
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    roots = json.loads(os.environ["P6_REVIEW_ROOTS"])
    signatures = read(bundle / "approvals.json")
    require(
        len(signatures) == 2 and len({roots[name] for name in signatures}) == 2, "independent roots"
    )
    for name, signature in signatures.items():
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(roots[name])).verify(
            bytes.fromhex(signature), canonical(read(binding))
        )


def verify_bundle(bundle, delta):
    files = {"oracle_v022.json": delta["oracle_sha256"], **delta["supplement_sha256"]}
    require(
        set(files)
        == {
            OLD,
            "oracle_v022.json",
            "seal_receipt.json",
            "_collector.py",
            "reference-constraints.txt",
            "_contract_probe.py",
            "test_contract.py",
            "results.json",
        },
        "asset inventory",
    )
    for name, sha in files.items():
        path = bundle / name
        require(
            path.is_file() and not path.is_symlink() and digest(path) == sha, "asset drift " + name
        )
    require(
        read(bundle / "results.json")["summary"] == {"pass": 46, "fail": 0}, "historical controls"
    )
    return files


def _install(work, wheel, bundle):
    venv.EnvBuilder(with_pip=False).create(work)
    exe = work / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("AGENT_BUS_", "PYTHON", "PIP_", "GITHUB_", "ACTIONS_", "P6_"))
    }
    env["PATH"] = str(exe.parent) + os.pathsep + env["PATH"]
    pins = (bundle / "reference-constraints.txt").read_text().splitlines()
    if os.name != "nt":
        pins = [p for p in pins if not p.lower().startswith("pywin32")]

    def run(*args):
        subprocess.run(
            [exe, "-I", "-B", *args],
            cwd=work,
            check=True,
            env=env,
            timeout=600,
            stdout=subprocess.DEVNULL,
        )

    subprocess.run(
        ["uv", "pip", "install", "--python", exe, "--only-binary=:all:", "--no-deps", *pins, wheel],
        cwd=work,
        env=env,
        check=True,
        timeout=600,
    )
    return run


def _collect(bundle, wheel, out, label):
    run = _install(out / ("env-" + label), wheel, bundle)
    run(
        bundle / "_collector.py",
        "--work",
        out / (label + "-work"),
        "--out",
        out / (label + ".json"),
    )
    for order in ORDERS:
        stem = label + "-" + order
        run(
            bundle / "_contract_probe.py",
            "--order",
            order,
            "--work",
            out / ("probe-" + order),
            "--out",
            out / (stem + ".json"),
        )
        (out / ("probe-" + order)).rename(out / (stem + "-work"))
    return run


OLD_DB = """
from pathlib import Path
import sys,sqlite3,json
from agent_bus_mcp.auth_server import AuthenticatedBusInstance
db=Path(sys.argv[1])
bus=AuthenticatedBusInstance(db_path=db,mode="enforce",allow_missing_keys=True)
bus.close()
with sqlite3.connect(db) as conn:
    rows=conn.execute("SELECT * FROM sqlite_schema ORDER BY rowid").fetchall()
Path(sys.argv[2]).write_text(json.dumps(rows))
"""
UPGRADE = """
from agent_bus_mcp import _bootstrap
import sys,sqlite3,json
from pathlib import Path
db=Path(sys.argv[1])
_bootstrap.ensure_initialized(_bootstrap.Spec(db.parent,"127.0.0.1:8080"),True)
with sqlite3.connect(db) as conn:
    rows=conn.execute("SELECT * FROM sqlite_schema ORDER BY rowid").fetchall()
Path(sys.argv[2]).write_text(json.dumps(rows))
"""


def verify_schema(out):
    before = read(out / "schema-before.json")
    after, index_ok = receipts.split_index_rows(read(out / "schema-after.json"))
    require(index_ok, "search index rows")
    leases, meta = after[len(before) : -2], after[-2:]
    require(after[: len(before)] == before and meta[0][1] == "bus_meta", "migration rows")
    require(len(leases) == 4 and all(row[2] == "file_leases" for row in leases), "lease rows")
    require(hashlib.sha256(canonical(after)).hexdigest() == SCHEMA, "schema mismatch")
    return True


def controls(reference):
    for key in SECTIONS:
        variant = copy.deepcopy(reference)
        del variant[key]
        require(diff(reference, variant), "missing collector accepted")
    for name in (
        "seams",
        "live",
        "facade",
        "normalizers",
        "symbols",
        "sqlite_fresh",
        "channel_grant_contract_static",
    ):
        variant = copy.deepcopy(reference)
        variant[name] = None
        try:
            compare(reference, variant, [])
        except ValueError as error:
            require("unexpected leaf /" + name in str(error), "unrelated control failure")
        else:
            raise ValueError("missed mutant " + name)


def _reference(out, sealed):
    original = read(out / "reference.json")
    require(
        set(original) == set(SECTIONS) | {"collector_sections", "normalizers"}, "section inventory"
    )
    require(original["collector_sections"] == list(SECTIONS), "collector order")
    if sealed:
        require(canonical(original) == canonical(sealed), "reference did not reproduce")
    return original


def review(out, delta):
    binding = read(out / "binding.json")
    sealed = read(out / "oracle_v022.json")["observed"]
    require(digest(out / "oracle_v022.json") == delta["oracle_sha256"], "oracle")
    original = _reference(out, sealed if binding["mode"] == "sealed" else None)
    require(original["normalizers"] == sealed["normalizers"], "normalizer drift")
    windows = set(delta["sealed_only"])
    rows = delta["changes"]
    require(
        {row["json_pointer"] for row in rows if row["id"] in windows}
        == {"/symbols/agent_bus_mcp/runtime/_windows_io/" + name for name in ("kind", "name")},
        "platform scope",
    )
    if binding["mode"] == "paired":
        rows = [row for row in rows if row["id"] not in windows]
    compare(original, read(out / "candidate.json"), rows)
    for order in ORDERS:
        first = read(out / f"reference-{order}.json")
        require(
            first and canonical(first) == canonical(read(out / f"candidate-{order}.json")),
            "probe " + order,
        )
    controls(original)
    return verify_schema(out)


def execute(args):
    bundle, out = args.bundle.resolve(), args.out.resolve()
    delta = read(args.delta)
    files = verify_bundle(bundle, delta)
    if args.sealed:
        require(
            sys.platform == "win32" and platform.python_version() == "3.12.10", "sealed platform"
        )
    wheel = args.wheel.resolve()
    source = args.source or subprocess.check_output(["git", "rev-parse", "HEAD"], text=True).strip()
    require(re.fullmatch("[0-9a-f]{40}", source), "source")
    binding = dict(assets=files, delta=digest(args.delta), wheel=digest(wheel), source=source)
    out.mkdir(parents=True, exist_ok=False)
    approval = out / "approval.json"
    approval.write_bytes(canonical(binding))
    verify_approval(bundle, approval)
    (out / "binding.json").write_bytes(
        canonical(dict(binding, mode="sealed" if args.sealed else "paired"))
    )
    (out / "oracle_v022.json").write_bytes((bundle / "oracle_v022.json").read_bytes())
    validate_ids(delta, read(args.collection) if args.collection else collect(ROOT))
    reference = _collect(bundle, bundle / OLD, out, "reference")
    _reference(out, read(bundle / "oracle_v022.json")["observed"] if args.sealed else None)
    candidate = _collect(bundle, wheel, out, "candidate")
    parent = os.environ.get("LOCALAPPDATA") if os.name == "nt" else None
    with tempfile.TemporaryDirectory(dir=parent) as scratch:
        db = Path(scratch) / "legacy" / "bus.db"
        candidate(
            "-c",
            "from pathlib import Path; from agent_bus_mcp._private_io import private; import sys; private(Path(sys.argv[1]))",
            db.parent,
        )
        reference("-c", OLD_DB, db, out / "schema-before.json")
        candidate("-c", UPGRADE, db, out / "schema-after.json")
    require(
        verify_bundle(bundle, delta) == files and digest(wheel) == binding["wheel"], "input drift"
    )
    review(out, delta)


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--sealed", action="store_true")
    mode.add_argument("--paired", action="store_true")
    for key in ("bundle", "wheel", "delta", "out"):
        parser.add_argument("--" + key, required=True, type=Path)
    parser.add_argument("--source")
    parser.add_argument("--collection", type=Path)
    execute(parser.parse_args())


if __name__ == "__main__":
    main()
