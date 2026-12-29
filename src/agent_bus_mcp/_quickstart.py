# SPDX-License-Identifier: Apache-2.0
"""Plan all requested enrollments before committing changes to a local profile."""

import os
import shlex
import time

from . import _background, _bootstrap, _credentials, _enrollment, _generation, _paths
from ._errors import Exit, ManagedError, check
from .proxy import MANDATORY


def selector(opts):
    if "state_root" in opts:
        check(not _credentials.credential_shape(opts["state_root"]), "credential_shape")
        return ["--state-root", opts["state_root"]]
    return ["--profile", opts.get("profile", "default")]


def command(args):
    if os.name == "nt":
        return " ".join("'" + arg.replace("'", "''") + "'" if i and args[i - 1] == "--state-root"
                        else arg for i, arg in enumerate(args))
    return shlex.join(args)


def seat_name(name):
    check(not _credentials.credential_shape(name), "credential_shape")
    check(not name.startswith("ext-"), "invalid_seat")
    return _paths.seat_name(name)


def enrolled(profile):
    return {seat_name(r["seat"]): r for r in profile["seats"] if r["role"] == "seat"}


def verify_seat(root, row):
    record = _generation._registry(root, row)
    _paths.verify_bundle(root, row, record)
    check(record["scope"] == "bus" and record["machine"] == "fleet-primary", "invalid_key")
    check(MANDATORY <= set(record["allowed_tools"]), "grant_insufficient")


def _plan(spec, seats):
    root = spec.root
    for seat in seats:
        seat_name(seat)
    exists = (root / "profile.json").exists()
    if not exists and (root / "bus.db").exists():
        raise ManagedError("initialization_required", Exit.CONFLICT)
    profile = _enrollment._profile(spec)
    receipt = _background.observe(root, profile) if exists else None
    if not receipt:
        _background.preflight(root, profile["bus"])
        if exists:
            _bootstrap.ensure_initialized(spec)
    current = enrolled(profile)
    pending = []
    for seat in seats:
        if seat in current:
            verify_seat(root, current[seat])
        else:
            _enrollment.setup(spec, seat=seat, offline=True)
            pending.append(seat)
    return profile, receipt, pending


def run(root, opts):
    seats = opts["seats"]
    spec = _bootstrap.Spec(root, bus=opts.get("bus"))
    select = selector(opts)
    changed = False
    try:
        profile, receipt, pending = _plan(spec, seats)
        if opts.get("apply"):
            for seat in pending:
                result = _enrollment.setup(spec, seat=seat, offline=True, apply=True)
                changed |= result["changed"]
            if not receipt:
                started, receipt = _background.start(root, time.perf_counter() + 15)
                changed |= started
    except ManagedError as exc:
        failure = dict(v=1, ok=False, changed=changed, error=exc.code)
        if exc.code == "service_installed":
            failure["hint"] = "Use agent-bus-server service start for this installed service."
        elif exc.code == "initialization_required":
            failure["hint"] = "Review the existing database with agent-bus-server init --dry-run."
        return int(exc.exit_code), failure
    return 0, dict(
        v=1, ok=True, changed=changed, planned=not opts.get("apply") and bool(pending or not receipt),
        running=bool(receipt), background=bool(receipt and receipt.get("background_id")),
        bus=profile["bus"], seats=list(seats), enroll=pending,
        check_command=["agent-bus-server", "proxy", *select, "--check"],
        stop_command=["agent-bus-server", "service", "stop", "--background", *select]
        if receipt and receipt.get("background_id") else None,
    )


def instructions(result):
    lines = []
    if result["planned"]:
        if result["enroll"]:
            lines.append("Would enroll " + ", ".join(result["enroll"]) + ".")
        if not result["running"]:
            lines.append(f"Would start a background bus on {result['bus']}.")
        lines.append("Rerun with --apply to make these changes.")
    else:
        lines.append(f"Verified local bus on {result['bus']}. Check each seat in its own session.")
        for seat in result["seats"]:
            anchor = f"$env:AGENT_BUS_SEAT = '{seat}'\n" if os.name == "nt" else f"AGENT_BUS_SEAT={seat} "
            lines.append(anchor + command(result["check_command"]))
        if result["stop_command"]:
            lines.append("Stop the background bus with " + command(result["stop_command"]))
    return "\n".join(lines) + "\n"
