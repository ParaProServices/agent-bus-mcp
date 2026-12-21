# SPDX-License-Identifier: Apache-2.0
"""Read-only reconciliation of explicit observations. No network or publication authority.

An observation carries the SHA-256 of each file an index served, never a verdict. Whether it
matches is computed here from the detached manifest, so an observer cannot assert a match.
"""

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path

from check_contract import canonical, digest, read, require

PYPI = ("absent", "matching_subset", "complete_match", "mismatch", "indeterminate")
REGISTRY = ("absent", "matching", "mismatch", "indeterminate")
GRID = (
    ("ORIGINAL", "HOLD", "STOP", "HOLD"),
    ("MISSING", "HOLD", "STOP", "HOLD"),
    ("REGISTRY", "VERIFY", "STOP", "HOLD"),
    ("STOP", "STOP", "STOP", "STOP"),
    ("HOLD", "HOLD", "STOP", "HOLD"),
)
# A decision that is not a go-ahead fails the job that asked for it.
EXIT = {"STOP": 2, "HOLD": 3}
HEX = re.compile("[0-9a-f]{64}")
SERVER = "server.json"


def decide(pypi, registry):
    return GRID[PYPI.index(pypi)][REGISTRY.index(registry)]


def observe(sample, expected, complete, partial):
    """One sample's state, from the per-file digests it observed against the expected ones."""
    files = sample.get("files")
    if not isinstance(files, dict) or sample.get("complete") is not True:
        return "indeterminate"
    if not all(isinstance(v, str) and HEX.fullmatch(v) for v in files.values()):
        return "indeterminate"
    if not files:
        return "absent"
    if any(expected.get(name) != value for name, value in files.items()):
        return "mismatch"
    return complete if set(files) == set(expected) else partial


def classify(samples, expected, complete, partial):
    states = [observe(s, expected, complete, partial) for s in samples]
    if any(state == "mismatch" and s.get("authoritative") is True for state, s in zip(states, samples, strict=True)):
        return "mismatch"
    if [s.get("offset") for s in samples] != [0, 5, 15]:
        return "indeterminate"
    if any(type(s.get("elapsed")) not in (int, float) or not 0 <= s["elapsed"] <= 5 for s in samples):
        return "indeterminate"
    same = all(s.get("authoritative") is True and s.get("files") == samples[0].get("files") for s in samples)
    return states[0] if same and len(set(states)) == 1 else "indeterminate"


def expectations(manifest, payload):
    """Expected digests: distributions from the manifest, the Registry document from the payload."""
    doc = read(manifest)
    rows = {row["name"]: row["sha256"] for row in doc["artifacts"]}
    require(all(HEX.fullmatch(str(v)) for v in rows.values()), "manifest digests")
    dists = {name: value for name, value in rows.items() if name.endswith((".whl", ".tar.gz"))}
    require(len(dists) == 2 and SERVER in rows, "manifest subjects")
    server = payload / SERVER
    require(server.is_file() and not server.is_symlink() and digest(server) == rows[SERVER], "payload drift")
    # The Registry serves the document re-serialized, so both sides are compared in canonical form.
    return dists, {SERVER: hashlib.sha256(canonical(read(server))).hexdigest()}


def reconcile(manifest, payload, observations):
    require(digest(manifest) == observations["manifest_sha256"], "wrong manifest")
    dists, server = expectations(manifest, payload)
    p = classify(observations["pypi"], dists, "complete_match", "matching_subset")
    r = classify(observations["registry"], server, "matching", "indeterminate")
    return dict(decision=decide(p, r), pypi=p, registry=r, writes=[], manifest_sha256=digest(manifest))


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--dir", type=Path, required=True, help="The payload the manifest describes.")
    parser.add_argument("--observations", type=Path, required=True)
    args = parser.parse_args(argv)
    result = reconcile(args.manifest, args.dir, read(args.observations))
    print(json.dumps(result))
    return EXIT.get(result["decision"], 0)


if __name__ == "__main__":
    sys.exit(main())
