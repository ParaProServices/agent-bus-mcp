# SPDX-License-Identifier: Apache-2.0
"""Detached release subjects, readbacks and independent promotion authorization."""

import argparse
import hashlib
import json
import os
import re
import subprocess
import tomllib
from importlib import metadata
from pathlib import Path
from urllib.parse import quote, urlsplit
from urllib.request import urlopen

from _archive import inspect_archive_file
from check_contract import canonical, digest, read, require
from verify_distribution import wheel_record_projection_sha256

REPO = "ParaProServices/agent-bus-mcp"
PROJECT = "agent-bus-server"
NAME = "io.github.ParaProServices/agent-bus-server"
VERSION = tomllib.loads(
    (Path(__file__).resolve().parents[1] / "pyproject.toml").read_text(encoding="utf-8")
)["project"]["version"]
TAG = "v" + VERSION
WORKFLOW = REPO + "/.github/workflows/publish.yml"
CODEQL_WORKFLOW = REPO + "/.github/workflows/codeql.yml"
WHEEL = f"agent_bus_server-{VERSION}-py3-none-any.whl"
SDIST = f"agent_bus_server-{VERSION}.tar.gz"
DISTS = {WHEEL, SDIST}
PHASES = ("stage", "prepare", "pypi", "registry", "promote", "reconcile")
PRIOR = {
    "prepare": "qualified",
    "pypi": "draft",
    "registry": "pypi_verified",
    "promote": "registry_verified",
}


def inventory(folder):
    rows = []
    for path in sorted(folder.iterdir()):
        require(
            path.is_file() and not path.is_symlink() and re.fullmatch(r"[\w.+-]+", path.name),
            "artifact path",
        )
        rows.append(dict(name=path.name, size=path.stat().st_size, sha256=digest(path)))
    require(rows, "empty payload")
    return rows


def manifest(folder, source, build):
    require(re.fullmatch("[0-9a-f]{40}", source) and str(build).isdigit(), "build identity")
    return dict(
        v=1, source=source, tag=TAG, build=str(build), repository=REPO, artifacts=inventory(folder),
        wheel_record_projection_sha256=wheel_record_projection_sha256(folder / WHEEL),
    )


def server(doc):
    package = dict(
        registryType="pypi",
        identifier=PROJECT,
        version=VERSION,
        runtimeHint="uvx",
        transport={"type": "stdio"},
        environmentVariables=[
            dict(name="AGENT_BUS_SEAT", description="Configured seat name", isRequired=True)
        ],
    )
    require(
        doc["name"] == NAME and doc["version"] == VERSION and doc["packages"] == [package],
        "Registry package",
    )
    require(
        doc["repository"] == dict(url="https://github.com/" + REPO, source="github")
        and doc["description"]
        == "Authenticated local agent coordination over a configured SQLite message bus.",
        "Registry metadata",
    )


def sbom(path):
    from email.parser import BytesParser

    from packaging.requirements import Requirement
    from packaging.utils import canonicalize_name

    members = inspect_archive_file(path)
    items = [(n, d) for n, d in members if n.endswith(("/METADATA", "/PKG-INFO"))]
    require(items, "no package metadata")
    info = BytesParser().parsebytes(min(items, key=lambda item: item[0].count("/"))[1])
    require(info["Name"] == PROJECT and info["Version"] == VERSION, "distribution identity")
    root = {
        "type": "application",
        "name": PROJECT,
        "version": VERSION,
        "bom-ref": path.name,
        "hashes": [{"alg": "SHA-256", "content": digest(path)}],
    }
    components = []
    links = []
    pending = [(path.name, info.get_all("Requires-Dist", []))]
    lock = (Path(__file__).parent / "requirements-uv0580.lock").read_text()
    pins = {
        canonicalize_name(row.split("==")[0]): row
        for row in lock.replace(chr(92) + chr(10), " ").splitlines()
        if "==" in row and not row.startswith("#")
    }
    visited = set()
    while pending:
        ref, requirements = pending.pop()
        edges = set()
        for req in map(Requirement, requirements):
            if req.marker and not req.marker.evaluate():
                continue
            name = canonicalize_name(req.name)
            dep = metadata.distribution(req.name)
            pin = pins[name]
            require(
                dep.version in req.specifier and "==" + dep.version + " " in pin, "dependency drift"
            )
            edges.add(name)
            if name in visited:
                continue
            visited.add(name)
            hashes = [
                dict(alg="SHA-256", content=h) for h in re.findall(r"sha256:([0-9a-f]{64})", pin)
            ]
            require(hashes, "missing pin")
            components.append(
                {
                    "type": "library",
                    "name": name,
                    "version": dep.version,
                    "bom-ref": name,
                    "hashes": hashes,
                }
            )
            pending.append((name, dep.requires or []))
        links.append(dict(ref=ref, dependsOn=sorted(edges)))
    return dict(
        bomFormat="CycloneDX",
        specVersion="1.6",
        version=1,
        metadata=dict(component=root),
        components=components,
        dependencies=links,
    )


def payload(path, folder):
    doc = read(path)
    require(
        path.read_bytes() == canonical(manifest(folder, doc["source"], doc["build"])),
        "detached manifest drift",
    )
    names = {r["name"] for r in doc["artifacts"]}
    require({n for n in names if n.endswith((".whl", ".tar.gz"))} == DISTS, "distribution names")
    server(read(folder / "server.json"))
    for name in DISTS:
        members = inspect_archive_file(folder / name)
        require(members, "empty archive")
        document = read(folder / (name + ".cdx.json"))
        require(document == sbom(folder / name), "dependency or SBOM drift")
        require(
            document["bomFormat"] == "CycloneDX"
            and document["components"]
            and document["dependencies"],
            "missing SBOM",
        )
        require(
            {"alg": "SHA-256", "content": digest(folder / name)}
            in document["metadata"]["component"]["hashes"],
            "SBOM binding",
        )
    return doc


def project(doc, expected):
    info = doc["info"]
    require(
        info["name"] == PROJECT
        and info["version"] == VERSION
        and "mcp-name: " + NAME in info["description"].splitlines()
        and "https://github.com/" + REPO in info["project_urls"].values(),
        "project identity",
    )
    records = doc["urls"]
    require(len(records) == 2 and {r["filename"] for r in records} == DISTS, "distribution set")
    for row in records:
        require(
            not row["yanked"] and row["digests"]["sha256"] == expected[row["filename"]],
            "PyPI mismatch",
        )


def registry(doc, expected):
    server(expected)
    require(
        doc["server"] == expected
        and doc["_meta"]["io.modelcontextprotocol.registry/official"]["status"] == "active",
        "inactive or changed server",
    )


def consumer(report, *, expected_wheel_sha, expected_record_projection_sha):
    require(
        report["argv"] == ["uvx", PROJECT + "@" + VERSION]
        and report["initialized"] is True
        and report["listed"] is True
        and report["cached_wheel_sha256"] in (None, expected_wheel_sha)
        and report["installed_record_projection_sha256"] == expected_record_projection_sha
        and type(report["verified_package_files_count"]) is int
        and report["verified_package_files_count"] > 0
        and report["seat"] == "seat-a"
        and report["absent_anchor_exit"] == 2,
        "consumer",
    )


def download(url):
    def allowed(value):
        parts = urlsplit(value)
        return parts.scheme == "https" and parts.netloc in (
            "files.pythonhosted.org",
            "pypi.org",
            "registry.modelcontextprotocol.io",
        )

    require(allowed(url), "origin")
    with urlopen(url, timeout=5) as response:
        require(allowed(response.url) and response.status == 200, "readback")
        data = response.read(67108865)
        require(0 < len(data) <= 67108864, "readback size")
        return data


def readback(folder, phase):
    expected = {p.name: digest(p) for p in folder.iterdir()}
    doc = json.loads(download(f"https://pypi.org/pypi/{PROJECT}/{VERSION}/json"))
    project(doc, expected)
    for row in doc["urls"]:
        require(
            hashlib.sha256(download(row["url"])).hexdigest() == expected[row["filename"]],
            "public bytes",
        )
    if phase != "pypi":
        url = f"https://registry.modelcontextprotocol.io/v0.1/servers/{quote(NAME, safe='')}/versions/{VERSION}"
        document = json.loads(download(url))
        registry(document, read(folder / "server.json"))
        return document["server"]
    return None


def draft_identity(doc, assets, manifest_path, manifest_doc):
    require(
        doc["draft"] is True
        and doc["tag_name"] == TAG
        and doc["target_commitish"] == manifest_doc["source"],
        "changed draft",
    )
    expected = {row["name"]: "sha256:" + row["sha256"] for row in manifest_doc["artifacts"]}
    expected[manifest_path.name] = "sha256:" + digest(manifest_path)
    require(
        len(assets) == len(expected) and {a["name"]: a["digest"] for a in assets} == expected,
        "draft assets",
    )


def authorize(ledger, phase, identity, roots):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    body = ledger["body"]
    require(
        body["identity"] == identity
        and body["phase"] == phase
        and body["previous"] == PRIOR[phase],
        "stale ledger",
    )
    require(
        body["owner"] == identity["run_id"] and body["attempt"] == 1 and not body["consumed"],
        "release lock",
    )
    checks = {
        "ci",
        "protected-gate",
        "delta",
        "security",
        "codeql",
        "operator_decisions",
        "timing",
        "study",
        "real_host",
    }
    if phase in ("registry", "promote"):
        checks.update(["project_readback", "cold_smoke"])
    if phase == "promote":
        checks.update(["registry_readback", "installed_consumer", "draft_recheck"])
    require(
        all(re.fullmatch("[0-9a-f]{64}", body["evidence"][k]) for k in checks),
        "incomplete evidence",
    )
    approvals = ledger["approvals"]
    require(
        len(approvals) >= 2 and len({roots[k] for k in approvals}) == len(approvals),
        "independent approval required",
    )
    for reviewer, signature in approvals.items():
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(roots[reviewer])).verify(
            bytes.fromhex(signature), canonical(body)
        )


def consume(path, ledger):
    """Spend the ledger. Approvals sign the unconsumed body, so a spent copy authorizes nothing."""
    ledger["body"]["consumed"] = True
    path.write_bytes(canonical(ledger))


PROTECTED_CASES = frozenset(
    {
        "public",
        "tests/test_v030_hygiene.py::test_private_denylist_receipt",
        "paired",
        "sealed",
    }
)


def gate_evidence(folder, source, tree, wheel_sha, recorded):
    """Bind the release to the signed protected-gate receipt for this exact source tree and wheel.

    The ledger names evidence by digest. Without this the digest is only checked for its shape,
    and the link between published bytes and the gate rests on the approvers alone.
    """
    import receipts

    path = folder / "protected.jsonl"
    identity = read(folder / "identity.json")
    require(path.is_file() and not path.is_symlink(), "gate evidence missing")
    require(not receipts.verify_receipt_file(path, profile="protected"), "gate evidence signature")
    lines = path.read_bytes().splitlines()
    start = json.loads(lines[0])
    require(
        start["input_sha256"] == hashlib.sha256(canonical(identity)).hexdigest()
        and start["ref"] == source
        and identity["head_sha"] == source
        and identity["integrated_tree_sha"] == tree,
        "gate evidence is for another source",
    )
    require(identity.get("artifact_sha256") == wheel_sha, "gate evidence is for another wheel")
    passed = {
        row["id"]
        for row in (json.loads(line) for line in lines[1:-1])
        if row.get("state") == "pass"
    }
    require(passed == PROTECTED_CASES, "gate evidence missing protected cases")
    require(recorded == digest(path), "ledger names other gate evidence")


def _sarif_rule(result, rules, by_id):
    reference = result.get("rule") or {}
    component = (reference.get("toolComponent") or {}).get("index", -1)
    require(type(component) is int and -1 <= component < len(rules) - 1, "invalid CodeQL tool component index")
    ids = {value for value in (result.get("ruleId"), reference.get("id")) if value is not None}
    require(len(ids) <= 1, "CodeQL rule mismatch")
    rule_id = next(iter(ids), None)
    indices = (result.get("ruleIndex", -1), reference.get("index", -1))
    require(all(type(index) is int and index >= -1 for index in indices), "invalid CodeQL rule index")
    require(-1 in indices or indices[0] == indices[1], "CodeQL rule mismatch")
    index = max(indices)
    if component >= 0:
        candidates = [component + 1]
    elif index >= 0 and rules[0]:
        candidates = [0]
    else:
        candidates = [i for i, definitions in enumerate(by_id) if rule_id in definitions]
        if rule_id is None and index >= 0:
            candidates = [i for i, definitions in enumerate(rules) if definitions]
    require(candidates, "unmapped CodeQL rule")
    require(len(candidates) == 1, "ambiguous CodeQL rule IDs")
    group = candidates[0]
    if index >= 0:
        require(index < len(rules[group]), "invalid CodeQL rule index")
        rule = rules[group][index]
        require(rule_id is None or rule_id == rule["id"], "CodeQL rule mismatch")
    else:
        rule = by_id[group].get(rule_id)
    require(rule is not None, "unmapped CodeQL rule")
    return rule


def sarif_counts(doc):
    """Resolve effective SARIF levels against the declared CodeQL rules."""
    require(doc["version"] == "2.1.0" and isinstance(doc["runs"], list) and doc["runs"], "empty or invalid SARIF")
    alerts = notes = 0
    for run in doc["runs"]:
        tool = run["tool"]
        driver = tool["driver"]
        rules = [component.get("rules") or [] for component in [driver, *(tool.get("extensions") or [])]]
        require(driver["name"] == "CodeQL" and all(isinstance(group, list) for group in rules)
                and any(rules), "CodeQL rules missing")
        by_id = [{rule["id"]: rule for rule in group} for group in rules]
        require(all(len(ids) == len(group) and all(ids) for ids, group in zip(by_id, rules, strict=True)),
                "ambiguous CodeQL rule IDs")
        require(isinstance(run["results"], list), "CodeQL results missing")
        for result in run["results"]:
            require(not result.get("suppressions"), "suppressed CodeQL result")
            rule = _sarif_rule(result, rules, by_id)
            level = result.get("level", rule.get("defaultConfiguration", {}).get("level", "warning"))
            require(level in {"error", "warning", "note", "none"}, "unknown CodeQL level")
            alerts += level in {"error", "warning"}
            notes += level == "note"
    return alerts, notes


def codeql_receipt(sarif, source, tree, workflow, run_id):
    require(
        all(re.fullmatch("[0-9a-f]{40}", sha) for sha in (source, tree, workflow))
        and re.fullmatch("[1-9][0-9]*", run_id),
        "CodeQL identity",
    )
    alerts, notes = sarif_counts(read(sarif))
    require(alerts == 0, f"CodeQL alerts: {alerts}")
    return dict(v=1, source=source, tree=tree, workflow=workflow, run_id=run_id,
                sarif_sha256=digest(sarif), alert_count=alerts, note_count=notes)


def _codeql_attestation(subject, source, workflow, run_id):
    command = [
        "gh", "attestation", "verify", str(subject), "--repo", REPO,
        "--signer-workflow", CODEQL_WORKFLOW, "--signer-digest", workflow,
        "--source-digest", source, "--source-ref", "refs/heads/main",
        "--cert-oidc-issuer", "https://token.actions.githubusercontent.com",
        "--deny-self-hosted-runners", "--format", "json",
    ]
    results = json.loads(subprocess.check_output(command))
    invocation = re.escape(f"https://github.com/{REPO}/actions/runs/{run_id}/attempts/") + r"[1-9][0-9]*"
    require(
        any(re.fullmatch(invocation, item["verificationResult"]["signature"]["certificate"].get("runInvocationURI", ""))
            for item in results),
        "CodeQL run claim",
    )


def codeql_evidence(folder, source, tree, recorded_sha):
    receipt, sarif = folder / "codeql-receipt.json", folder / "codeql.sarif"
    require(all(p.is_file() and not p.is_symlink() for p in (receipt, sarif)), "missing CodeQL evidence")
    require(digest(receipt) == recorded_sha, "CodeQL ledger digest")
    doc = read(receipt)
    expected = codeql_receipt(sarif, source, tree, doc["workflow"], doc["run_id"])
    require(receipt.read_bytes() == canonical(expected), "CodeQL receipt mismatch")
    for subject in (receipt, sarif):
        _codeql_attestation(subject, source, doc["workflow"], doc["run_id"])
    print(f"CodeQL verified with {doc['note_count']} notes")


def provenance(path, folder, source):
    for subject in [path, *folder.iterdir()]:
        predicates = ["https://slsa.dev/provenance/v1"]
        if subject.name in DISTS:
            predicates.append("https://cyclonedx.org/bom")
        for kind in predicates:
            command = [
                "gh",
                "attestation",
                "verify",
                str(subject),
                "--repo",
                REPO,
                "--signer-workflow",
                WORKFLOW,
                "--source-ref",
                "refs/heads/main",
                "--source-digest",
                source,
                "--cert-oidc-issuer",
                "https://token.actions.githubusercontent.com",
                "--deny-self-hosted-runners",
                "--predicate-type",
                kind,
                "--format",
                "json",
            ]
            result = json.loads(subprocess.check_output(command))
            statements = [item["verificationResult"]["statement"] for item in result]
            require(
                any(
                    entry["digest"]["sha256"] == digest(subject)
                    for stmt in statements
                    for entry in stmt["subject"]
                ),
                "subject",
            )


def verify(path, folder, phase):
    doc = payload(path, folder)
    require(
        doc["source"] == os.environ["SOURCE_SHA"] and digest(path) == os.environ["MANIFEST_SHA"],
        "source mapping",
    )
    require(phase in PRIOR and os.environ["GITHUB_RUN_ATTEMPT"] == "1", "non-writing transition")
    identity = dict(
        source=doc["source"],
        manifest=digest(path),
        workflow=os.environ["GITHUB_WORKFLOW_SHA"],
        run_id=os.environ["GITHUB_RUN_ID"],
        artifact_id=os.environ["ARTIFACT_ID"],
        draft_id=os.environ["DRAFT_ID"],
    )
    ledger_path = Path(os.environ["LEDGER"])
    ledger = read(ledger_path)
    authorize(ledger, phase, identity, json.loads(os.environ["APPROVAL_ROOTS"]))
    tree = subprocess.check_output(
        ["git", "rev-parse", "--verify", "--end-of-options", doc["source"] + "^{tree}"],
        cwd=Path(__file__).resolve().parents[1],
        text=True,
    ).strip()
    wheels = [row["sha256"] for row in doc["artifacts"] if row["name"].endswith(".whl")]
    require(len(wheels) == 1, "wheel missing from manifest")
    gate_evidence(
        Path(os.environ["GATE_EVIDENCE"]),
        doc["source"],
        tree,
        wheels[0],
        ledger["body"]["evidence"]["protected-gate"],
    )
    codeql_evidence(Path(os.environ["CODEQL_EVIDENCE"]), doc["source"], tree, ledger["body"]["evidence"]["codeql"])
    if phase == "promote":
        report = Path(os.environ["CONSUMER_REPORT"])
        require(digest(report) == ledger["body"]["evidence"]["installed_consumer"], "consumer ledger digest")
        consumer(read(report), expected_wheel_sha=wheels[0],
                 expected_record_projection_sha=doc["wheel_record_projection_sha256"])
    provenance(path, folder, doc["source"])
    if phase != "prepare":
        draft = json.loads(
            subprocess.check_output(["gh", "api", f"repos/{REPO}/releases/" + identity["draft_id"]])
        )
        draft_identity(draft, draft["assets"], path, doc)
    if phase in ("registry", "promote"):
        readback(folder, "pypi" if phase == "registry" else "registry")
    consume(ledger_path, ledger)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--dir", type=Path, required=True)
    parser.add_argument("--phase", choices=PHASES, required=True)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--create", action="store_true")
    mode.add_argument("--readback", action="store_true")
    mode.add_argument("--check-payload", action="store_true")
    args = parser.parse_args()
    if args.create:
        if args.phase == "prepare":
            for name in DISTS:
                (args.dir / (name + ".cdx.json")).write_bytes(canonical(sbom(args.dir / name)))
        with args.manifest.open("xb") as fp:
            fp.write(
                canonical(manifest(args.dir, os.environ["SOURCE_SHA"], os.environ["GITHUB_RUN_ID"]))
            )
    elif args.readback:
        payload(args.manifest, args.dir)
        readback(args.dir, args.phase)
    elif args.check_payload:
        payload(args.manifest, args.dir)
    else:
        verify(args.manifest, args.dir, args.phase)


if __name__ == "__main__":
    main()
