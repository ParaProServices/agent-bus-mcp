# SPDX-License-Identifier: Apache-2.0
"""Plan all requested enrollments before committing changes to a local profile."""

import os
import time

from . import _background, _bootstrap, _enrollment, _local
from ._errors import Exit, ManagedError


def _plan(spec, seats):
    root = spec.root
    for seat in seats:
        _local.seat_name(seat)
    exists = (root / "profile.json").exists()
    if not exists and (root / "bus.db").exists():
        raise ManagedError("initialization_required", Exit.CONFLICT)
    profile = _enrollment._profile(spec)
    receipt = _background.observe(root, profile) if exists else None
    if not receipt:
        _background.preflight(root, profile["bus"])
        if exists:
            _bootstrap.ensure_initialized(spec)
    current = _local.enrolled(profile)
    pending = []
    for seat in seats:
        if seat in current:
            _local.verify_seat(root, current[seat])
        else:
            _enrollment.setup(spec, seat=seat, offline=True)
            pending.append(seat)
    return profile, receipt, pending


def run(root, opts):
    seats = opts["seats"]
    spec = _bootstrap.Spec(root, bus=opts.get("bus"))
    select = _local.selector(opts)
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
        notes = getattr(exc, "__notes__", ())
        if "background_still_running" in notes or "background_state_changed" in notes:
            changed = True
        failure = dict(v=1, ok=False, changed=changed, error=exc.code)
        if "background_still_running" in notes:
            failure["state"] = "starting"
        if exc.code == "service_installed":
            failure["hint"] = "Use agent-bus-server service start for this installed service."
        elif exc.code == "initialization_required":
            failure["hint"] = "Review the existing database with agent-bus-server init --dry-run."
        return int(exc.exit_code), failure
    return 0, dict(
        v=1, ok=True, changed=changed, planned=not opts.get("apply") and bool(pending or not receipt),
        running=bool(receipt), background=bool(receipt and receipt.get("background_id")),
        bus=profile["bus"], seats=list(seats), enroll=pending,
        check_command=["agent-bus-server", "proxy", *select, "--check", "--json"],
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
            lines.append(anchor + _local.command(result["check_command"]))
        if result["stop_command"]:
            lines.append("Stop the background bus with " + _local.command(result["stop_command"]))
    return "\n".join(lines) + "\n"
