# SPDX-License-Identifier: Apache-2.0
"""Read-only reconciliation of explicit observations. No network or publication authority."""

import argparse
import json
import re
from pathlib import Path

from check_contract import digest, read, require

PYPI = ("absent", "matching_subset", "complete_match", "mismatch", "indeterminate")
REGISTRY = ("absent", "matching", "mismatch", "indeterminate")
GRID = (
    ("ORIGINAL", "HOLD", "STOP", "HOLD"),
    ("MISSING", "HOLD", "STOP", "HOLD"),
    ("REGISTRY", "VERIFY", "STOP", "HOLD"),
    ("STOP", "STOP", "STOP", "STOP"),
    ("HOLD", "HOLD", "STOP", "HOLD"),
)


def decide(pypi, registry):
    return GRID[PYPI.index(pypi)][REGISTRY.index(registry)]


def classify(samples, states):
    if any(s["status"] == "mismatch" and s["authoritative"] for s in samples):
        return "mismatch"
    if [s["offset"] for s in samples] != [0, 5, 15] or any(not 0 <= s["elapsed"] <= 5 for s in samples):
        return "indeterminate"
    status = samples[0]["status"]
    if not all(s["authoritative"] and s["status"] == status and s["sha256"] == samples[0]["sha256"] for s in samples):
        return "indeterminate"
    if status == "absent":
        return status
    if not re.fullmatch("[0-9a-f]{64}", samples[0]["sha256"] or ""):
        return "indeterminate"
    if status == "corrupt" and all(s["size"] > 0 and s["complete"] for s in samples):
        return "mismatch"
    return status if status in states else "indeterminate"


def reconcile(manifest, observations):
    require(digest(manifest) == observations["manifest_sha256"], "wrong manifest")
    p = classify(observations["pypi"], PYPI)
    r = classify(observations["registry"], REGISTRY)
    return dict(decision=decide(p, r), writes=[], manifest_sha256=digest(manifest))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--manifest", type=Path, required=True)
    parser.add_argument("--observations", type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(reconcile(args.manifest, read(args.observations))))
