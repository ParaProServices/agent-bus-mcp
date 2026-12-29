# SPDX-License-Identifier: Apache-2.0
"""Canonical owner profile and role-specific credential paths."""

import base64
import hmac
import os
import re
import sys
from pathlib import Path

from . import _private_io as io
from . import auth_client
from ._errors import check

DIRECTORIES = (
    "auth",
    "auth/seats",
    "auth/services",
    "listener",
    "journal",
    "ownership",
    "backups",
    "backups/exports",
    "archives",
    "audit",
    "health",
)
FIELDS = {
    "v", "bus", "state_root", "owner", "bus_epoch", "listener", "seats",
    "audit_checkpoint_dir", "machine", "broadcast_inboxes", "security_alert_recipients",
    "dark_reader_notify", "read_byte_budget",
}
ROLES = {
    "seat": "seat",
    "cli": "seat",
    "interactive": "seat",
    "poller": "poller",
    "wake-controller": "wake",
    "service": "service",
}


def owner():
    if sys.platform == "win32":
        return auth_client.current_user_sid_string()
    return os.geteuid()


def resolve_root(profile=None, *, state_root=None):
    if state_root is not None:
        check(profile is None)
        root = Path(state_root)
    else:
        name = "default" if profile is None else profile
        check(re.fullmatch("[a-z0-9][a-z0-9_-]{0,47}", name), "profile name")
        base = (
            Path(os.environ["LOCALAPPDATA"])
            if os.name == "nt"
            else Path(os.getenv("XDG_STATE_HOME") or Path.home() / ".local/state")
        )
        root = base / "agent-bus-server/profiles" / name
    parent = io.inspect_parent(root)
    if root != parent:
        next_name = root.relative_to(parent).parts[0]
        check(
            not any(f.name.casefold() == next_name.casefold() for f in parent.iterdir()),
            "case collision",
        )
    elif root.name:
        check(root.name in {p.name for p in root.parent.iterdir()}, "case alias")
    return root


def seat_name(name):
    check(
        auth_client.SEAT_NAME_RE.fullmatch(name)
        and name
        not in {"agent-bus", "agent-bus-security", "unknown", "fleet-primary", "fleet-secondary"}
    )
    io.safe(Path.cwd() / name)
    return name


def role_paths(root, seat, role):
    check(role in ROLES)
    stem = ROLES[role]
    base = root / "auth" / ("services" if stem == "service" else "seats") / seat_name(seat)
    side = "seat.json" if stem == "seat" else stem + ".seat.json"
    return tuple(base / name for name in (stem + ".token", side, stem + ".pin"))


def _generations(profile):
    listener = profile["listener"]
    check(set(listener) == {"active_gen", "retiring_gen"})
    primary = listener["active_gen"]
    previous = listener["retiring_gen"]
    check(type(primary) is int and 1 <= primary < 2**31)
    check(previous is None or (type(previous) is int and 0 < previous < primary))
    seen = set()
    keys = set()
    for row in profile["seats"]:
        check(set(row) == {"seat", "role", "key_id", "bik_gen"})
        slot = role_paths(Path(profile["state_root"]), row["seat"], row["role"])
        kid = row["key_id"]
        check(type(row["bik_gen"]) is int and row["bik_gen"] in (primary, previous))
        check(
            slot not in seen
            and kid not in keys
            and isinstance(kid, str)
            and re.fullmatch("[!-~]{1,64}", kid)
        )
        seen.add(slot)
        keys.add(kid)


def validate(p, root, epoch):
    check(set(p) == FIELDS and type(p["v"]) is int and p["v"] == 1)
    check(p["owner"] == owner() and type(p["owner"]) is type(owner()))
    check(p["state_root"] == str(io.safe(root)))
    check(p["bus_epoch"] == epoch and re.fullmatch("[a-f0-9]{32}", epoch))
    address = re.fullmatch(r"(?:127\.0\.0\.1|\[::1\]):([1-9][0-9]{0,4})", p["bus"])
    check(address and int(address[1]) <= 65535, "literal loopback required")
    checkpoint = io.safe(Path(p["audit_checkpoint_dir"]))
    check(str(checkpoint) == p["audit_checkpoint_dir"])
    check(
        checkpoint == root / "audit"
        or (not checkpoint.is_relative_to(root) and not root.is_relative_to(checkpoint))
    )
    check(
        p["machine"] == "fleet-primary"
        and p["broadcast_inboxes"] == ["fleet-primary", "fleet-secondary"]
    )
    check(type(p["read_byte_budget"]) is int and p["read_byte_budget"] >= 1000)
    recipients = p["security_alert_recipients"]
    check(isinstance(recipients, list) and len(recipients) == len(set(recipients)))
    for name in recipients:
        seat_name(name)
    if p["dark_reader_notify"] != "":
        seat_name(p["dark_reader_notify"])
    check(isinstance(p["seats"], list))
    _generations(p)
    return p


def profile(root, epoch):
    return validate(io.read(root / "profile.json"), root, epoch)


def verify_bundle(root, row, record):
    seat, role, kid, gen = (row[k] for k in ("seat", "role", "key_id", "bik_gen"))
    token, sidecar, pin = role_paths(root, seat, role)
    check(io.decode(io.load(sidecar)) == dict(seat=seat, role=role, kid=kid))
    prefix, secret = io.load(token).strip().split(b".")
    check(prefix == ("agentbus_" + kid).encode() and io.sha(secret) == record["secret_sha256"])
    check(record["seat"] == seat and record.get("revoked_at") is None)
    check(record["client_class"] in (("interactive", "cli") if role == "seat" else (role,)))
    key = io.load(root / "listener" / f"bik.{gen}")
    value = hmac.digest(key, b"agent-bus/listener-pin/v1\0" + kid.encode("ascii"), "sha256")
    expected = base64.urlsafe_b64encode(value).decode().rstrip("=")
    check(hmac.compare_digest(io.load(pin), io.canonical(dict(v=1, bik_gen=gen, pin=expected))))
