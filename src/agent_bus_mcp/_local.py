# SPDX-License-Identifier: Apache-2.0
"""Read-only local profile inspection and explicit per-seat MCP configuration."""

import os
import shlex

from . import _background, _credentials, _generation, _paths
from ._errors import ManagedError, check
from .proxy import MANDATORY


def selector(opts):
    if "state_root" in opts:
        check(not _credentials.credential_shape(opts["state_root"]), "credential_shape")
        return ["--state-root", opts["state_root"]]
    name = opts.get("profile", "default")
    check(not _credentials.credential_shape(name), "credential_shape")
    return ["--profile", name]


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


def mcp_config(root, opts):
    seat = seat_name(opts["seat"])
    profile = _background.profile_at(root)
    row = enrolled(profile).get(seat)
    check(row, "seat_not_enrolled")
    verify_seat(root, row)
    args = ["proxy", *selector(opts)]
    program = "agent-bus-server"
    if opts.get("uvx"):
        args = ["--from", program, program, *args]
        program = "uvx"
    server = dict(command=program, args=args, env={"AGENT_BUS_SEAT": seat})
    return dict(v=1, ok=True, changed=False, config={"mcpServers": {"agent-bus": server}})


def _next(root, result):
    seat = result["seat"]
    if result["state"] == "starting":
        return "status", ["status", "--json"]
    if result["state"] == "missing" and (root / "bus.db").exists():
        return "inspect_database", ["init", "--dry-run", "--json"]
    if not result["seats"]:
        return "quickstart", ["quickstart", "--seats", seat or "grok,reviewer", "--apply", "--json"]
    if not result["running"]:
        native = any((root / "services" / f).exists() for f in ("managed.json", "journal.json"))
        flags = [] if native else ["--background"]
        return "start", ["service", "start", *flags, "--json"]
    if seat is None:
        return "choose_seat", ["mcp-config", "--seat", "SEAT"]
    if not result["seat_enrolled"]:
        return "enroll", ["setup", "--seat", seat, "--offline", "--apply", "--json"]
    return "check", ["proxy", "--check", "--json"]


def status(root, opts):
    """A signed liveness check uses only the proof path. It never assumes a client identity."""
    select = selector(opts)
    exists = (root / "profile.json").exists()
    result = dict(
        v=1, ok=True, changed=False, profile=None if "state_root" in opts else select[1],
        profile_exists=exists, running=False, background=False, state="missing", bus=None,
        seat=None, seat_enrolled=False, seats=[],
    )
    try:
        anchor = os.environ.get("AGENT_BUS_SEAT")
        if anchor:
            result["seat"] = seat_name(anchor)
        if exists:
            profile = _background.profile_at(root)
            seats = sorted(enrolled(profile))
            result.update(bus=profile["bus"], seats=seats, seat_enrolled=anchor in seats)
            try:
                receipt = _background.observe(root, profile)
                result.update(
                    running=bool(receipt), background=bool(receipt and receipt.get("background_id")),
                    state="running" if receipt else "stopped",
                )
            except ManagedError as exc:
                if exc.code != "starting":
                    raise
                result.update(
                    running=False, background=_background._launched_live(root, profile) is not None,
                    state="starting",
                )
        action, args = _next(root, result)
        rc = 0
    except (OSError, ValueError, KeyError, TypeError, RecursionError) as exc:
        error = exc.code if isinstance(exc, ManagedError) else "invalid_state"
        result.update(ok=False, error=error, state="unverified", running=None)
        action, args = "diagnose", ["doctor", "--offline", "--json"]
        rc = int(exc.exit_code) if isinstance(exc, ManagedError) else 2
    result.update(next_action=action, next_command=command(["agent-bus-server", *args, *select]))
    return rc, result
