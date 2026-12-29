# SPDX-License-Identifier: Apache-2.0
"""One-shot detached service using the managed listener and its shutdown evidence."""

import errno
import os
import secrets
import subprocess
import time
from contextlib import suppress

from . import _listener, _paths, _restore, _service_manager
from . import _private_io as io
from . import _service as service
from ._errors import Exit, ManagedError, check, match


def profile_at(root):
    if not (root / "profile.json").exists():
        raise ManagedError("profile_missing")
    profile = io.read(root / "profile.json")
    return _paths.validate(profile, root, profile["bus_epoch"])


def observe(root, profile, deadline=None):
    """Return the proven listener receipt, or None only for an offline profile."""
    if (root / "health/blocked.json").exists():
        raise ManagedError("blocked", Exit.OPERATION)
    receipt = service._read(root / "health/serve.json")
    if receipt and service._process(receipt) != "dead":
        if not service.listener_ready(root, profile, receipt):
            raise ManagedError("listener_unverified")
        state = service._settled_signed_probe(root, profile, receipt, deadline)
        if state != "running":
            rc = Exit.UNKNOWN if state == "running_probe_unavailable" else Exit.REFUSED
            raise ManagedError(state, rc)
        return receipt
    if not (root / "health/clean_shutdown.json").exists():
        raise ManagedError("unclean", Exit.OPERATION)
    return None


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


def _clean_stopped(root):
    return (
        (root / "health/clean_shutdown.json").exists()
        and not (root / "health/serve.json").exists()
        and not (root / "health/blocked.json").exists()
    )


def _stop_launched(root, child, launch_id, grace=2.0):
    """Stop a child launched by this call; prefer graceful stop when it published a receipt."""
    if child.poll() is not None:
        return True
    request = root / "health/serve.stop.request"
    receipt = None
    with suppress(OSError, ManagedError):
        candidate = service._read(root / "health/serve.json")
        if (candidate and candidate.get("background_id") == launch_id
                and candidate.get("pid") == getattr(child, "pid", None)):
            receipt = candidate
    if receipt is not None:
        try:
            io.persist(request, receipt)
        except (OSError, ManagedError):
            receipt = None
        if receipt is not None:
            with suppress(subprocess.TimeoutExpired, OSError):
                child.wait(timeout=grace)
    if child.poll() is None:
        with suppress(OSError):
            child.terminate()
        try:
            child.wait(timeout=grace)
        except subprocess.TimeoutExpired:
            with suppress(OSError):
                child.kill()
            with suppress(subprocess.TimeoutExpired, OSError):
                child.wait(timeout=1.0)
    if child.poll() is not None and receipt is not None:
        with suppress(OSError, ManagedError):
            if service._read(request) == receipt:
                io.remove(request)
    return child.poll() is not None


def _await_start(root, profile, child, launch_id, deadline):
    try:
        while time.perf_counter() < deadline:
            if child.poll() is not None:
                raise ManagedError("start_failed", Exit.OPERATION)
            receipt = service._read(root / "health/serve.json")
            if receipt and receipt.get("background_id") == launch_id and service.listener_ready(root, profile, receipt):
                if service._signed_probe(root, profile, receipt, deadline) == "running":
                    return receipt
            time.sleep(0.05)
        raise ManagedError("start_timeout", Exit.OPERATION)
    except BaseException as exc:
        stopped = _stop_launched(root, child, launch_id)
        if isinstance(exc, ManagedError):
            if not stopped:
                exc.add_note("background_still_running")
            elif not _clean_stopped(root):
                exc.add_note("background_state_changed")
        raise


def start(root, deadline):
    with service._service_lock(root):
        profile = profile_at(root)
        receipt = observe(root, profile, deadline)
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


def run(root, action, deadline):
    profile = profile_at(root)
    changed = False
    if action == "start":
        try:
            changed, receipt = start(root, deadline)
        except ManagedError as exc:
            notes = getattr(exc, "__notes__", ())
            if "background_still_running" in notes:
                return int(exc.exit_code), service.envelope(
                    action, "starting", epoch=profile["bus_epoch"], error=exc.code, changed=True,
                )
            if "background_state_changed" in notes:
                return int(exc.exit_code), service.envelope(
                    action, "unavailable", epoch=profile["bus_epoch"], error=exc.code, changed=True,
                )
            if exc.code == "start_timeout" and _clean_stopped(root):
                return int(exc.exit_code), service.envelope(
                    action, "stopped", epoch=profile["bus_epoch"], error=exc.code, changed=False,
                )
            raise
    else:
        receipt = observe(root, profile, deadline)
        if receipt:
            require_background(receipt)
    return 0, service.envelope(
        action, "running" if receipt else "stopped", epoch=profile["bus_epoch"],
        changed=changed, committed=action == "start",
        serve_instance_id=receipt["instance_id"] if receipt else None,
    )
