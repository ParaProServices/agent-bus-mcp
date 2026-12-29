# SPDX-License-Identifier: Apache-2.0
"""One-shot detached service using the managed listener and its shutdown evidence."""

import errno
import os
import secrets
import time

from . import _listener, _paths, _restore, _service_manager
from . import _private_io as io
from . import _service as service
from ._errors import Exit, ManagedError, check, match


def profile_at(root):
    if not (root / "profile.json").exists():
        raise ManagedError("profile_missing")
    profile = io.read(root / "profile.json")
    return _paths.validate(profile, root, profile["bus_epoch"])


def starting(root):
    """True only while a live listener process holds its startup lease."""
    return io.busy(root / ".serve_starting.lock")


def _verify_live(root, profile, receipt, deadline):
    if not service.listener_ready(root, profile, receipt):
        raise ManagedError("listener_unverified")
    state = service._settled_signed_probe(root, profile, receipt, deadline)
    if state != "running":
        rc = Exit.UNKNOWN if state == "running_probe_unavailable" else Exit.REFUSED
        raise ManagedError(state, rc)
    return receipt


def observe(root, profile, deadline=None):
    """Return the proven listener receipt, or None only for an offline profile."""
    if (root / "health/blocked.json").exists():
        raise ManagedError("blocked", Exit.OPERATION)
    receipt = service._read(root / "health/serve.json")
    if receipt and service._process(receipt) != "dead":
        return _verify_live(root, profile, receipt, deadline)
    if (root / "health/clean_shutdown.json").exists():
        return None
    if starting(root):
        raise ManagedError("starting", Exit.OPERATION)
    # Re-read once in case the listener finished publishing serve.json and released the startup lease.
    receipt = service._read(root / "health/serve.json")
    if receipt and service._process(receipt) != "dead":
        return _verify_live(root, profile, receipt, deadline)
    raise ManagedError("unclean", Exit.OPERATION)


def require_background(receipt):
    background = receipt.get("background_id")
    if not (isinstance(background, str) and service._HEX32.fullmatch(background)
            and receipt.get("supervisor_pid") is None and receipt.get("supervisor_birth") is None):
        raise ManagedError("service_conflict", Exit.CONFLICT)


def preflight(root, bus):
    """Refuse native ownership or an occupied address before publishing a new profile."""
    if any(os.path.lexists(root / "services" / name) for name in ("managed.json", "journal.json")):
        raise ManagedError("service_installed", Exit.CONFLICT)
    _restore._check_lone_live_supervisor(root)
    with bind(bus):
        pass


def bind(bus):
    try:
        return _listener.bind_listener(bus)
    except OSError as exc:
        if exc.errno == errno.EADDRINUSE or getattr(exc, "winerror", None) == 10013:
            raise ManagedError("port_in_use", Exit.OPERATION) from None
        raise ManagedError("listener_unavailable", Exit.OPERATION) from None


def _await_start(root, profile, child, launch_id, deadline):
    while time.perf_counter() < deadline:
        if child.poll() is not None:
            raise ManagedError("start_failed", Exit.OPERATION)
        receipt = service._read(root / "health/serve.json")
        if receipt and receipt.get("background_id") == launch_id and service.listener_ready(root, profile, receipt):
            if service._signed_probe(root, profile, receipt, deadline) == "running":
                return receipt
        time.sleep(0.05)
    exc = ManagedError("start_timeout", Exit.OPERATION)
    exc.add_note("background_starting")
    exc.add_note("background_launched")
    raise exc


def _await_existing_start(root, profile, deadline):
    while time.perf_counter() < deadline:
        try:
            receipt = observe(root, profile, deadline)
        except ManagedError as exc:
            if exc.code == "starting":
                time.sleep(0.05)
                continue
            raise
        if receipt:
            require_background(receipt)
            return receipt
        raise ManagedError("start_failed", Exit.OPERATION)
    exc = ManagedError("start_timeout", Exit.OPERATION)
    exc.add_note("background_starting")
    raise exc


def start(root, deadline):
    with service._service_lock(root):
        profile = profile_at(root)
        try:
            receipt = observe(root, profile, deadline)
        except ManagedError as exc:
            if exc.code != "starting":
                raise
            return False, _await_existing_start(root, profile, deadline)
        if receipt:
            require_background(receipt)
            return False, receipt
        check(service._live_key(root, profile), "no_live_keys")
        check(not (root / "journal/maintenance.json").exists(), "maintenance_active")
        preflight(root, profile["bus"])
        if time.perf_counter() >= deadline:
            raise ManagedError("start_timeout", Exit.OPERATION)
        launch_id = secrets.token_hex(16)
        child = _service_manager.launch_background(root, launch_id)
        return True, _await_start(root, profile, child, launch_id, deadline)


def stop(root, profile, budget):
    """Request a graceful stop only for this exact proven background instance."""
    epoch = profile["bus_epoch"]
    _paths.validate(profile, root, epoch)
    receipt = observe(root, profile, budget.cutoff)
    if receipt is None:
        return 0, service.envelope("stop", "stopped", epoch=epoch, committed=True)
    require_background(receipt)
    match(receipt == service._read(root / "health/serve.json"))
    budget.observed("running")
    request = root / "health/serve.stop.request"
    budget.mutate(io.persist, request, receipt)
    while time.perf_counter() < budget.cutoff:
        if service._process(receipt) == "dead":
            budget.confirm()
            instance = receipt["instance_id"]
            if (service._instance_evidence(root, epoch, instance)
                    and service._valid_report(root, profile)
                    and not (root / "health/serve.json").exists()):
                match(service._read(request) == receipt)
                budget.mutate(io.remove, request)
                return 0, service.envelope(
                    "stop", "stopped", epoch=epoch, changed=True, committed=True,
                    clean_stop=True, serve_instance_id=instance,
                )
            break
        time.sleep(0.05)
    return budget.uncertain(profile)


def _status_next(opts):
    from . import _local

    select = _local.selector(opts or {})
    return dict(
        next_action="status",
        next_command=_local.command(["agent-bus-server", "status", *select, "--json"]),
    )


def run(root, action, deadline, opts=None):
    profile = profile_at(root)
    changed = False
    if action == "start":
        try:
            changed, receipt = start(root, deadline)
        except ManagedError as exc:
            notes = getattr(exc, "__notes__", ())
            if "background_starting" in notes:
                return int(exc.exit_code), service.envelope(
                    action, "starting", epoch=profile["bus_epoch"], error=exc.code,
                    changed="background_launched" in notes, **_status_next(opts),
                )
            raise
    else:
        try:
            receipt = observe(root, profile, deadline)
        except ManagedError as exc:
            if exc.code == "starting":
                return 0, service.envelope(
                    action, "starting", epoch=profile["bus_epoch"],
                    changed=False, committed=False, **_status_next(opts),
                )
            raise
        if receipt:
            require_background(receipt)
    return 0, service.envelope(
        action, "running" if receipt else "stopped", epoch=profile["bus_epoch"],
        changed=changed, committed=action == "start",
        serve_instance_id=receipt["instance_id"] if receipt else None,
    )
