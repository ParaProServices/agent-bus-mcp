# SPDX-License-Identifier: Apache-2.0
"""Run source and installed matrix cells with per-node evidence and isolated imports."""

import argparse
import hashlib
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import sysconfig
from datetime import datetime, timezone
from pathlib import Path

import quality
import receipts
from check_contract import canonical, digest, read, require

ROOT = Path(__file__).resolve().parents[1]
CELLS = {
    (os_name, f"3.{minor}")
    for os_name in ("Windows", "Linux", "Darwin")
    for minor in range(11, 15)
    if (os_name, minor) != ("Darwin", 14)
}
CASES = read(ROOT / "tests/contracts/coverage.json")["cases"]
SKIPS = {row["test_id"]: row["stage_or_profile"] for row in CASES if "stage_or_profile" in row}
PLATFORM = (
    "platform=",
    "Daemon is unavailable on Darwin",
    "exit_wake cannot check process liveness",
    "the sidecar refusal",
    "this platform kept",
    "POSIX ",
    "no usable bash",
    "no PowerShell",
    "the exit status comes",
    "Windows ",
    "Windows-only ",
    "symlink creation unavailable",
    "no process creation",
    "a POSIX rename",
    "agent-bus-exit-wake not installed",
    "::1 is not available",
    "127.0.0.1 is not available",
    "workflows are checked from the source tree",
    "Claude Code CLI is not installed",
)
__all__ = ["pytest_collection_finish", "pytest_runtest_logreport"]
DELTA = "tests/contracts/v031-delta.json"
NATIVE_CELLS = {
    ("Windows", "3.13", "default", "installed"): {
        "tests/test_v031_tether.py::test_win_atomic_job_overlapped_ack_and_blocked_stdout",
        "tests/test_v031_service.py::test_win_uv_tool_junction_install_and_rebind",
    },
    ("Darwin", "3.12", "default", "installed"): {
        "tests/test_v031_tether.py::test_darwin_libproc_abi_and_lstart",
        "tests/test_v031_watch.py::test_watch_cli_once_stale_takeover_and_standby",
        "tests/test_v031_service.py::test_service_readiness_rollback_restore_handoff_and_xml",
    },
}
# Every cell runs with one recorded hash seed, so a receipt names the seed that produced it.
SEED = "0"


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT).decode().rstrip("\n")


def binding(head_sha, integrated_tree_sha, artifact_sha256, policy_sha256):
    values = locals().copy()
    for key, value in values.items():
        size = 64 if key.endswith("256") else 40
        require(isinstance(value, str) and re.fullmatch(f"[0-9a-f]{{{size}}}", value), "invalid binding")
    return values


def qualify(profile, custody, expected, observed):
    if profile == "public":
        require(custody is None, "unexpected custody")
        return
    require(profile == "protected" and custody and custody.is_dir(), "protected custody required")
    require(binding(**expected) == binding(**observed), "stale qualification")


def sign(writer, key):
    """A signer for writer.finish; it signs the digest that covers run.end, not the body alone."""
    if key is None:
        return None
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    require(not writer._closed, "receipt already closed")
    private = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(key))
    return lambda covered: private.sign(covered).hex()


def utc():
    return datetime.now(timezone.utc).isoformat()


def select(only):
    if not only:
        return ["tests"]
    selected = []
    for label in only.split(","):
        group, _, name = label.partition("::")
        choices = [
            x["test_id"] for x in CASES if x["group"] == group and (not name or name == x["test_id"].split("::")[-1])
        ]
        require(choices, "unknown selector " + label)
        selected.extend(choices)
    require(len(set(selected)) == len(selected), "duplicate selector")
    return selected


def skip_reason(node, detail):
    name = node.partition("[")[0]
    reason = SKIPS.get(name)
    if reason and reason in detail:
        return reason
    require(any(detail.startswith(p) for p in PLATFORM), "unclassified skip " + name)
    return "platform=" + sys.platform + " " + detail.split(":")[0]


def pytest_collection_finish(session):
    ids = [i.nodeid for i in session.items]
    require(ids and len(ids) == len(set(ids)), "empty or duplicate collection")
    Path(os.environ["NODE_FILE"]).write_bytes(canonical(ids))


def pytest_runtest_logreport(report):
    if report.when == "call" or not report.passed:
        detail = str(report.longrepr[-1]).removeprefix("Skipped: ") if report.skipped else ""
        result = [report.nodeid, report.outcome, detail, report.start, report.stop]
        with Path(os.environ["EVENT_FILE"]).open("ab") as fp:
            fp.write(canonical(result) + b"\n")


def origin(path, expected):
    require(Path(path).resolve().is_relative_to(expected.resolve()), "wrong import origin")


def installed_origin(path):
    require(not Path(path).resolve().is_relative_to((ROOT / "src").resolve()), "source leaked")
    origin(path, Path(sysconfig.get_path("purelib")))


def worker(selection):
    import pytest

    import agent_bus_mcp

    source = os.environ["TEST_MODE"] == "source"
    if source:
        origin(agent_bus_mcp.__file__, ROOT / "src")
    else:
        require("PYTHONPATH" not in os.environ and not Path("src").exists(), "source leaked")
        installed_origin(agent_bus_mcp.__file__)
    sys.path.insert(0, str(ROOT))
    options = [] if source else ["--ignore=tests/test_v030_hygiene.py"]
    return pytest.main(["-ra", "-p", "no:cacheprovider", *options, *selection], plugins=[sys.modules[__name__]])


def record(writer, name, state, data, reason=None, times=None):
    start, end = [datetime.fromtimestamp(t, timezone.utc).isoformat() for t in times] if times else (utc(), utc())
    writer.record_case(
        case_id=name,
        os_name=platform.system(),
        state=state,
        utc_start=start,
        utc_end=end,
        expected="pass or classified skip",
        observed=state,
        control_result="pass" if not reason else "skipped:protected",
        cleanup="clean",
        evidence_sha256=hashlib.sha256(canonical(data)).hexdigest(),
        skip_reason=reason,
    )


def ingest(writer, nodes, events):
    reports = {}
    for line in events.read_bytes().splitlines():
        node, result, detail, start, end = json.loads(line)
        require(node not in reports, "duplicate result")
        reports[node] = (result, detail, start, end)
    require(list(reports) == read(nodes), "collection and execution differ")
    for node, row in reports.items():
        result, detail, start, end = row
        reason = skip_reason(node, detail) if result == "skipped" else None
        record(
            writer,
            node,
            {"passed": "pass", "skipped": "skipped", "failed": "fail"}[result],
            row,
            reason,
            (start, end),
        )


def clean_environment():
    env = {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(("PYTHON", "AGENT_BUS_", "P6_", "GITHUB_", "ACTIONS_", "RECEIPT_", "GH_"))
    }
    env.update(PYTHONDONTWRITEBYTECODE="1", PYTEST_DISABLE_PLUGIN_AUTOLOAD="1", PYTHONNOUSERSITE="1")
    return env


def environment(work, lock):
    env = clean_environment()
    v = work / "venv"
    exe = v / ("Scripts/python.exe" if os.name == "nt" else "bin/python")
    subprocess.run(["uv", "venv", "--python", sys.executable, v], env=env, check=True)
    subprocess.run(
        ["uv", "pip", "install", "--python", exe, "--require-hashes", "-r", lock],
        env=env,
        check=True,
    )
    env["PATH"] = str(exe.parent) + os.pathsep + env["PATH"]
    return exe, env


def installed(work, files):
    for name in files:
        if name.startswith(("src/", ".github/")):
            continue
        dst = work / name
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, dst)
    require(not (work / "src").exists(), "unexpected src")


def one(where, pattern):
    found = list(where.glob(pattern))
    require(len(found) == 1 and found[0].is_file(), "artifact count")
    return found[0].resolve()


def artifacts(args):
    require(bool(args.wheel) == bool(args.sdist), "provide both artifacts")
    if not args.wheel:
        dist = args.out / "dist"
        subprocess.run(
            [sys.executable, "-m", "build", "--no-isolation", "--outdir", dist],
            check=True,
            cwd=ROOT,
        )
        args.wheel, args.sdist = one(dist, "*.whl"), one(dist, "*.tar.gz")
    for label, path in (("whl", args.wheel), ("sdist", args.sdist)):
        require(path.is_file() and not path.is_symlink(), "missing artifact")
        (args.out / f"candidate.{label}.path").write_text(str(path.resolve()), encoding="utf8")
    verify = [sys.executable, "tools/verify_distribution.py", "--rev", "HEAD"]
    subprocess.run([*verify, "--wheel", args.wheel, "--sdist", args.sdist], check=True, cwd=ROOT)


def run_cell(args, mode, files, writer):
    work = args.out / mode
    work.mkdir()
    exe, env = environment(work, args.lock)
    base = ROOT if mode == "source" else work
    if mode == "source":
        env["PYTHONPATH"] = str(ROOT / "src")
    else:
        installed(work, files)
        artifact = args.wheel.resolve()
        if mode == "sdist":
            command = [
                "uv",
                "build",
                "--python",
                exe,
                "--wheel",
                "--no-build-isolation",
                "--out-dir",
                work / "derived",
            ]
            subprocess.run([*command, args.sdist.resolve()], cwd=work, env=env, check=True)
            artifact = one(work / "derived", "*.whl")
        subprocess.run(["uv", "pip", "install", "--python", exe, "--no-deps", artifact], cwd=work, env=env, check=True)
        script = exe.with_name("agent-bus-server" + (".exe" if os.name == "nt" else ""))
        require(script.is_file(), "missing entry point")
        (args.out / ("executable.path" if mode == "installed" else "sdist.executable.path")).write_text(
            str(script), encoding="utf8"
        )
    nodes = work / "nodes.json"
    events = work / "events.txt"
    env.update(TEST_MODE=mode, NODE_FILE=str(nodes), EVENT_FILE=str(events), MATRIX_PROFILE=args.profile)
    env["PYTHONHASHSEED"] = SEED
    env["MATRIX_HISTORY_ROOT"] = str(ROOT)
    if args.wheel:
        env["MATRIX_CANDIDATE_WHEEL"] = str(args.wheel.resolve())
    if args.profile == "protected":
        env.update(
            CONTRACT_RAW=str(args.out / "raw"),
            CONTRACT_BUNDLE=str(args.custody / "P6"),
            P6_REVIEW_ROOTS=os.environ["P6_REVIEW_ROOTS"],
            SCAN_RECEIPT=str(args.custody / "denylist-scan.json"),
            SCAN_BINDING=str(args.custody / "binding.json"),
        )
    result = subprocess.run([exe, "-s", "tools/run_matrix.py", "--worker", *select(args.only)], cwd=base, env=env)
    ingest(writer, nodes, events)
    result.check_returncode()
    if mode != "source" and not args.only:
        smoke = [
            exe,
            "-s",
            "tools/smoke_v031.py",
            "--wheel",
            artifact,
            "--executable",
            script,
            "--out",
            work / "smoke",
        ]
        subprocess.run(smoke, cwd=work, env=env, check=True)
        record(writer, "smoke-" + mode, "pass", read(work / "smoke/result.json"))


def protected(args, head):
    policy = args.custody / "policy"
    proof = read(args.custody / "binding.json")
    expected = binding(
        head,
        git("rev-parse", "HEAD^{tree}"),
        digest(args.wheel),
        quality.compute_policy_sha256(policy),
    )
    qualify(args.profile, args.custody, expected, proof)
    gate = [sys.executable, "tools/quality.py", "--rev", "HEAD", "--mode", "protected", "--policy", policy]
    subprocess.run(gate, check=True)
    runner = [sys.executable, "tools/check_contract.py", "--sealed" if os.name == "nt" else "--paired"]
    runner.extend(["--bundle", args.custody / "P6", "--wheel", args.wheel, "--delta", ROOT / DELTA])
    subprocess.run([*runner, "--out", args.out / "raw"], check=True)


def execute(args):
    require(
        args.out.is_absolute() and not args.out.resolve().is_relative_to(ROOT),
        "external output required",
    )
    args.out.mkdir(parents=True, exist_ok=True)
    require(
        not list(args.out.iterdir()) and not git("status", "--porcelain"),
        "fresh output and clean HEAD required",
    )
    require((args.profile == "protected") == bool(args.custody), "custody profile mismatch")
    key = os.environ.pop("RECEIPT_SIGNING_KEY", None) if args.profile == "protected" else None
    files = tuple(git("ls-files", "-z").split("\0")[:-1])
    head = git("rev-parse", "HEAD")
    file_map, code = receipts.source_hash(ROOT, files)
    modes = {
        "both": ["source", "installed", "sdist"],
        "installed": ["installed", "sdist"],
        "source": ["source"],
    }[args.mode]
    for i, mode in enumerate(modes):
        phase = "/".join(
            [
                platform.system(),
                f"{sys.version_info.major}.{sys.version_info.minor}",
                args.leg,
                mode,
            ]
        )
        receipt = args.out / (mode + ".jsonl")
        writer = receipts.ReceiptWriter(
            receipt,
            receipts.new_run_id(),
            code,
            hashlib.sha256(
                canonical(
                    [
                        head,
                        digest(args.lock),
                        args.only,
                        digest(args.wheel) if args.wheel else None,
                        digest(args.sdist) if args.sdist else None,
                    ]
                )
            ).hexdigest(),
            phase,
            args.profile,
            header=dict(
                ref=head,
                seed=SEED,
                contract_sha256=digest(ROOT / DELTA),
                lock_sha256=digest(args.lock),
                file_map=file_map,
                origins={"agent_bus_mcp": mode},
            ),
        )
        status = 1
        try:
            if i == 0 and (args.mode != "source" or not args.only or args.custody):
                artifacts(args)
                if args.custody:
                    protected(args, head)
            run_cell(args, mode, files, writer)
            status = 0
        finally:
            if status:
                record(writer, "matrix-error", "fail", phase)
            writer.finish(exit_status=status, signature=sign(writer, key))
        errors = receipts.verify_receipt_file(receipt, profile=args.profile, expected_code_sha256=code)
        require(not errors, str(errors))


def aggregate(directory, code=None, expected_input=None):
    expected = {
        (name, py, leg, mode)
        for name, py in CELLS
        for mode in ("source", "installed", "sdist")
        for leg in (["default", "0311", "0580"] if py == "3.12" else ["default"])
    }
    code = code or receipts.source_hash(ROOT, tuple(git("ls-files", "-z").split("\0")[:-1]))[1]
    if expected_input is not None:
        require(
            set(expected_input) == {"default", "0311", "0580"}
            and all(re.fullmatch("[0-9a-f]{64}", value) for value in expected_input.values()),
            "invalid expected matrix inputs",
        )
    seen = {}
    passed = set()
    conditional = set()
    runs = set()
    for path in directory.rglob("*.jsonl"):
        require(
            not receipts.verify_receipt_file(path, expected_code_sha256=code),
            "invalid public receipt",
        )
        rows = [json.loads(line) for line in path.read_bytes().splitlines()]
        cell = tuple(rows[0]["phase"].split("/"))
        require(cell in expected and cell not in seen, "unexpected cell")
        if expected_input is not None:
            require(rows[0]["input_sha256"] == expected_input[cell[2]], "stale artifact input")
        require(
            NATIVE_CELLS.get(cell, set()) <= {
                row["id"] for row in rows[1:-1] if row["state"] == "pass"
            },
            f"missing native evidence in {cell}",
        )
        require(rows[0]["run_id"] not in runs, "duplicate run")
        runs.add(rows[0]["run_id"])
        for row in rows[1:-1]:
            name = row["id"].partition("[")[0]
            if row["state"] == "pass":
                passed.add(name)
            elif row["skip_reason"].startswith("platform="):
                conditional.add(name)
            else:
                require(SKIPS.get(name) == row["skip_reason"], "skip scope")
        seen[cell] = [
            r["id"] for r in rows[1:-1] if r["id"].startswith("tests/") and "test_v030_hygiene.py" not in r["id"]
        ]
    require(conditional <= passed, "missing passing platform counterpart")
    require(set(seen) == expected, "incomplete matrix")
    required = {item["test_id"] for item in CASES if item["group"] != "T01"}
    for ids in seen.values():
        require(required.issubset({node.split("[")[0] for node in ids}), "missing acceptance ID")
    for cell, ids in seen.items():
        require(ids and ids == seen[(*cell[:2], "default", "source")], "missing or reordered node")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--profile", choices=("public", "protected"), default="public")
    parser.add_argument("--mode", choices=("source", "installed", "both"), default="both")
    parser.add_argument("--leg", choices=("default", "0311", "0580"), default="default")
    for key in ("custody", "wheel", "sdist", "out", "aggregate", "expected-input"):
        parser.add_argument("--" + key, type=Path)
    parser.add_argument("--only")
    args = parser.parse_args()
    if args.aggregate:
        return aggregate(args.aggregate, expected_input=read(args.expected_input) if args.expected_input else None)
    require(args.expected_input is None, "--expected-input requires --aggregate")
    args.lock = ROOT / "tools" / ("requirements-uv0311.lock" if args.leg == "0311" else "requirements-uv0580.lock")
    require(
        digest(args.lock) == read(ROOT / "tools/toolchain.lock.json")["compatibility_locks"][args.lock.name],
        "dependency lock",
    )
    execute(args)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--worker"]:
        sys.exit(worker(sys.argv[2:]))
    main()
