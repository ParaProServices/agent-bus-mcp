# SPDX-License-Identifier: Apache-2.0
"""Managed v0.3 command operations and listener lifecycle wiring."""

from __future__ import annotations

import json
import logging
import os
import time
from contextlib import suppress
from pathlib import Path
from typing import Any

from . import (
    _audit_health,
    _bootstrap,
    _credentials,
    _enrollment,
    _generation,
    _h11_admission,
    _host_config,
    _listener,
    _managed_http,
    _paths,
    _private_io,
    _restore,
    _schema,
    _write_admission,
)
from ._errors import Exit, ManagedError
from ._wire import PerfDeadline
from ._wire import unwrap_tool_response as _unwrap

__all__ = ["run_admin", "run_client", "run_init", "run_serve", "run_setup", "scrub_serve_env"]

_PROXY_VARS = frozenset({"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"})
_REFUSALS = frozenset({
    "unauthorized", "forbidden", "forbidden_read", "forbidden_sender", "forbidden_tool",
    "forbidden_channel", "from_agent_mismatch", "agent_mismatch", "seat_mismatch", "invalid_seat",
    "invalid_agent", "credential_shape", "malformed_identity", "reserved_sender",
    "reserved_principal", "invalid_params",
})


class _DropSink:
    def __init__(self, fn: Any) -> None:
        self._fn = fn

    def record(self, kind: str) -> None:
        self._fn(kind)


class _BucketSink:
    def __init__(self, bucket: Any) -> None:
        self._bucket = bucket

    def take(self) -> bool:
        return bool(self._bucket.allow())


def scrub_serve_env() -> None:
    """Strip inherited AGENT_BUS_* and proxy env vars before server/auth imports."""
    for key in list(os.environ):
        if key.upper().startswith("AGENT_BUS_") or key.upper() in _PROXY_VARS:
            os.environ.pop(key, None)


def _ok(changed: bool, result: Any) -> tuple[int, dict[str, Any]]:
    if isinstance(result, dict):
        out = dict(result)
        out["v"] = 1
        out.setdefault("ok", True)
        out.setdefault("changed", changed)
        return 0, out
    return 0, {"v": 1, "ok": True, "changed": changed, "result": result}


def _configure_serve_logging() -> None:
    """Suppress routine console logs during managed serve while leaving file audit loggers intact."""
    prefixes = ("mcp", "uvicorn", "starlette", "anyio", "httpx", "httpcore", "bus_auth_server")
    names = {"", *prefixes}
    for existing in list(logging.root.manager.loggerDict):
        if any(existing == p or existing.startswith(f"{p}.") for p in prefixes):
            names.add(existing)
    for name in names:
        logger = logging.getLogger(name)
        for handler in list(logger.handlers):
            if isinstance(handler, logging.StreamHandler) and not isinstance(handler, logging.FileHandler):
                logger.removeHandler(handler)
        if not any(isinstance(h, logging.NullHandler) for h in logger.handlers):
            logger.addHandler(logging.NullHandler())
        if name:
            logger.propagate = False


def _spec(root: Path, opts: dict[str, Any]) -> _bootstrap.Spec:
    kw: dict[str, Any] = {}
    for k in ("bus", "dark_reader_notify", "read_byte_budget"):
        if opts.get(k) is not None:
            kw[k] = opts[k]
    if opts.get("security_alert_recipients") is not None:
        kw["security_alert_recipients"] = list(opts["security_alert_recipients"])
    if opts.get("audit_checkpoint_dir") is not None:
        kw["audit_checkpoint_dir"] = Path(opts["audit_checkpoint_dir"])
    return _bootstrap.Spec(root, **kw)


def run_init(root: Path, opts: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    apply = bool(opts.get("apply"))
    return _ok(apply, _bootstrap.ensure_initialized(_spec(root, opts), apply=apply))


def run_setup(root: Path, opts: dict[str, Any], meta: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    apply, role = bool(opts.get("apply")), str(opts.get("role", "seat"))
    warnings = [str(w) for w in meta.get("collisions", ())]
    if opts.get("refresh_pin"):
        rc, payload = _ok(apply, _generation.refresh_pin(root, seat=opts["seat"], role=role, apply=apply))
    else:
        host_cfg = _host_config.HostConfig(
            path=Path(opts["host_config"]), executable=Path(str(meta["executable"])),
            installed_sha256=str(meta["installed_sha256"]),
            profile=None if opts.get("state_root") else opts.get("profile", "default"),
            harness=str(opts["harness"]), confirm_host_closed=bool(opts.get("confirm_host_closed")),
            expected_host_sha256=opts.get("expected_host_sha256"), host_replan=bool(opts.get("host_replan")),
        ) if opts.get("host_config") else None
        adopt = Path(opts["adopt"]) if opts.get("adopt") else None
        res = _enrollment.setup(
            _spec(root, opts), seat=opts["seat"], role=role, tools=opts.get("tools"), expires_in=opts.get("expires_in"),
            adopt=adopt, host=host_cfg, remove=bool(opts.get("remove")), apply=apply, offline=bool(opts.get("offline")),
        )
        rc, payload = _ok(apply, res)
    if warnings:
        payload["warnings"] = warnings
    return rc, payload


def run_admin(root: Path, sub: str, opts: dict[str, Any]) -> tuple[int, dict[str, Any]]:
    apply = bool(opts.get("apply"))
    if sub == "backup":
        res = _restore.backup(root, Path(opts["out"]), apply=apply,
                              allow_coordinator_device_drift=bool(opts.get("allow_coordinator_device_drift")))
        if apply:
            return _ok(True, {"manifest": str(res)})
        ids, report = res
        return _ok(False, {"planned": True, "ids": ids, "report": report})
    if sub == "restore":
        inv = _private_io.read(root / "backups/inventory.json")
        return _ok(apply, _restore.restore(root, Path(opts["manifest"]), Path(opts["reconcile"]), inv,
                                           apply=apply, disposition=Path(opts["disposition"]) if opts.get("disposition") else None))
    if sub == "verify-audit":
        if apply and not opts.get("resume"):
            raise ManagedError("apply_requires_resume", 2)
        profile, do_apply = _private_io.read(root / "profile.json"), bool(opts.get("resume") and apply)
        return _ok(do_apply, _audit_health.reconcile(root / "bus.db", root / "audit", checkpoint_dir=Path(profile["audit_checkpoint_dir"]), apply=do_apply))
    if sub == "rotate-listener-key" and opts.get("retire") is None:
        return _ok(apply, _generation.rotate_listener_key(root, target_gen=opts["to"], apply=apply))
    if sub == "rotate-listener-key":
        return _ok(apply, _generation.retire_listener_key(root, generation=opts["retire"], apply=apply, force=bool(opts.get("force"))))
    raise ManagedError("unknown_admin_command", 2)


def run_serve(root: Path, audit_checkpoint_dir: str | None = None, *, supervisor_pid=None, supervisor_birth=None, launch_id=None) -> int:
    from . import _background, _tether

    scrub_serve_env()
    _configure_serve_logging()
    with _private_io.pinned(root):
        profile = _private_io.read(root / "profile.json")
        if _schema.preflight(root / "bus.db") != _schema.SCHEMA_VERSION:
            raise ManagedError("schema_invalid", 2)
        with _schema.inspect(root / "bus.db") as conn:
            _schema.validate(conn, True)
            _paths.validate(profile, root, _schema.epoch_of(conn))
        if not profile.get("seats"):
            raise ManagedError("no_live_keys", 2)
    sock = _background.bind(profile["bus"])
    bound = _listener.bound_authority(sock)
    host, port = _listener.parse_authority(bound)
    admission = _h11_admission.Admission(_h11_admission.AdmissionPolicy(expected_host=bound.encode("ascii")))
    policy = _write_admission.WriteAdmission(admission=admission, checkpoint_dir=Path(audit_checkpoint_dir) if audit_checkpoint_dir else None)
    receipt_path = root / "health/serve.json"
    bus = None
    receipt_cleared = False
    start_lock = None

    def clear_receipt():
        nonlocal receipt_cleared
        with suppress(OSError, ManagedError):
            _private_io.remove(receipt_path)
        receipt_cleared = True

    try:
        start_lock = _private_io.lease(root / ".serve_starting.lock")
        with _write_admission._managed_context(policy):
            from . import server as srv
            from .auth_client import BusAuthConfigError

            try:
                cfg = srv.resolve_server_config(
                    host=host, port=port, db_path=root / "bus.db", auth_keys_path=root / "auth/auth_keys.json",
                    is_explicit_keys=True, explicit_mode="enforce", log_dir=root / "audit", check_key_file_perms=True,
                    broadcast_inboxes=profile["broadcast_inboxes"], read_byte_budget=profile["read_byte_budget"],
                )
                bus = srv._build_instance_from_config(cfg)
            except BusAuthConfigError as exc:
                raise ManagedError("auth_config_invalid", 2) from exc
        _configure_serve_logging()
        if policy.stopped.is_set():
            return 1
        admission.bucket = _BucketSink(bus.anon_reject_bucket)
        admission.drops = _DropSink(policy.proof_drops)
        proof = _listener.ListenerProof(
            bound=bound, bus_epoch=bytes.fromhex(profile["bus_epoch"]),
            generation_key=lambda g: _generation.load_generation_view(root).get(g),
            key_is_live=lambda kid: bus.key_store.live_principal(kid) is not None,
            admission=admission, drops=admission.drops, offload=lambda fn, *a: _write_admission.non_db(bus, fn, *a),
            instance_id=bytes.fromhex(policy.proof_drops.instance_id),
        )
        app = _listener.ManagedApp(bus.asgi_app, proof)
        birth = _tether.process_birth(os.getpid())
        if birth is None:
            raise ManagedError("serve_birth_unavailable", 2)
        receipt = dict(
            v=1, pid=os.getpid(), birth=str(birth), bus_epoch=profile["bus_epoch"], bound=bound,
            instance_id=policy.proof_drops.instance_id, supervisor_pid=supervisor_pid,
            supervisor_birth=supervisor_birth,
        )
        if launch_id is not None:
            receipt["background_id"] = launch_id
        _private_io.persist(receipt_path, receipt)
        if launch_id is not None:
            _background._cleanup_launched(root, launch_id)
        start_lock.close()
        start_lock = None

        def shutdown():
            clear_receipt()
            return policy.shutdown(bus)

        return _listener.serve_managed(
            app, admission, sock, timeout_keep_alive=30, backlog=32, on_lifespan_shutdown=shutdown,
            stop_binding=(root, receipt) if launch_id or (os.name == "nt" and supervisor_pid is not None) else None,
        )
    finally:
        if start_lock is not None:
            with suppress(OSError):
                start_lock.close()
        if not receipt_cleared:
            if bus is not None:
                clear_receipt()
            with suppress(Exception):
                policy.abort()
        sock.close()
        if bus is not None:
            bus.close()


def _claim_proof(opts: dict[str, Any]) -> dict[str, Any]:
    """The claim token comes from the environment: other users can read a command line."""
    if opts.get("claim_epoch") is None:
        return {}
    token = os.environ.get("AGENT_BUS_CLAIM_TOKEN")
    if not token:
        raise ManagedError("claim_token_missing", 2)
    return {"claim_token": token, "claim_epoch": opts["claim_epoch"]}


def _evidence(raw: str) -> dict[str, str]:
    try:
        value = json.loads(raw)
    except (ValueError, RecursionError):
        value = None
    if not isinstance(value, dict) or not all(isinstance(item, str) for item in value.values()):
        raise ManagedError("invalid_evidence", 2)
    return value


def _tool_spec(cmd: str, seat: str, opts: dict[str, Any], text: str) -> tuple[str, str, dict[str, Any]]:
    for val in (
        opts.get("subject"),
        opts.get("query"),
        text if cmd in ("send", "complete") else None,
        opts.get("thread"),
        opts.get("from"),
        opts.get("to"),
        opts.get("idempotency_key"),
        opts.get("status"),
        opts.get("reason"),
        opts.get("evidence"),
    ):
        if isinstance(val, str) and val and _credentials.credential_shape(val):
            raise ManagedError("credential_shape", 2)
    if cmd == "send":
        args: dict[str, Any] = {"to_agent": opts["to"], "subject": opts["subject"], "body": text, "from_agent": seat}
        args.update({k: opts[k] for k in ("thread", "idempotency_key", "notify_on_complete", "hop") if opts.get(k) is not None})
        return "seat", "send_message", args
    if cmd == "read" and opts.get("ids_only"):
        return "seat", "read_inbox_ids", {"agent": seat, "since_id": opts.get("since_id", -1), "limit": opts.get("limit", 200)}
    if cmd == "read" and opts.get("id") is not None:
        return "seat", "get_message", {"agent": seat, "message_id": opts["id"]}
    if cmd == "read":
        return "seat", "read_inbox", {"agent": seat, "since_id": opts.get("since_id", 0), "limit": opts.get("limit", 50), "peek": bool(opts.get("peek"))}
    if cmd == "search":
        args = {"query": opts["query"], "agent": seat}
        if opts.get("thread") is not None:
            args["thread"] = opts["thread"]
        if opts.get("from") is not None:
            args["from_agent"] = opts["from"]
        if opts.get("to") is not None:
            args["to_agent"] = opts["to"]
        if opts.get("unread_only"):
            args["unread_only"] = True
        if opts.get("headers_only"):
            args["headers_only"] = True
        if opts.get("limit") is not None:
            args["limit"] = opts["limit"]
        return "seat", "search_messages", args
    if cmd == "ack":
        return "seat", "ack_message", {"agent": seat, "message_id": opts["id"]}
    if cmd == "complete":
        args = {"agent": seat, "message_id": opts["id"], "result": text, **_claim_proof(opts)}
        if opts.get("evidence") is not None:
            args["evidence"] = _evidence(opts["evidence"])
        return "seat", "complete_message", args
    if cmd == "claim":
        args = {"agent": seat, "message_id": opts["id"]}
        args.update({k: opts[k] for k in ("lease_seconds", "reason") if opts.get(k) is not None})
        return "seat", "claim_message", args
    if cmd in ("renew-claim", "release-claim"):
        args = {"agent": seat, "message_id": opts["id"], **_claim_proof(opts)}
        if opts.get("lease_seconds") is not None:
            args["lease_seconds"] = opts["lease_seconds"]
        return "seat", cmd.replace("-", "_"), args
    if cmd == "agents":
        return "seat", "list_agents", {}
    if cmd == "ping":
        args = {"agent": seat}
        args.update({k: opts[k] for k in ("status", "status_seconds") if opts.get(k) is not None})
        return "seat", "ping", args
    if cmd == "poller":
        return "poller", "read_inbox_ids", {"agent": seat, "since_id": opts.get("since_id", -1), "limit": opts.get("limit", 200)}
    if cmd == "exit-wake":
        return "wake-controller", "read_inbox_status", {"agent": seat, "ids": opts["ids"]}
    raise ManagedError("unknown_command", 2)


def _redact_search_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """Redact credential-shaped text in returned CLI search results."""
    msgs = payload.get("messages")
    if not isinstance(msgs, list):
        return payload
    sanitized: list[Any] = []
    for item in msgs:
        if not isinstance(item, dict):
            sanitized.append(item)
            continue
        copy = dict(item)
        redacted: list[str] = []
        for field in ("subject", "body", "result", "thread"):
            val = copy.get(field)
            if isinstance(val, str) and val:
                kind = _credentials.credential_shape(val)
                if kind is not None:
                    copy[field] = f"[redacted:{kind}]"
                    redacted.append(field)
        if redacted:
            copy["redacted_fields"] = redacted
        sanitized.append(copy)
    return {**payload, "messages": sanitized}


def _wait_for_ids(root, seat, opts, launch):
    """Bounded interactive wait, without a watcher log, extra role or acknowledgement."""
    from . import _watch_worker

    deadline = PerfDeadline((launch if launch is not None else time.perf_counter()) + opts["timeout"])
    args = dict(agent=seat, since_id=-1, limit=200)
    interval = opts.get("poll_ms", 1000) / 1000
    try:
        with _managed_http.ManagedClient(
            root, seat, required={"read_inbox_ids"}, verify_registry_snapshot=True,
        ) as client:
            while True:
                deadline.remaining()
                reply = _watch_worker.rpc(client, "read_inbox_ids", args, deadline, None)
                ids, _, _, _ = _watch_worker._page(reply, seat, -1, False)
                if ids:
                    return 0, dict(v=1, ok=True, changed=False, ids=ids, seat=seat)
                time.sleep(min(interval, deadline.remaining()))
    except TimeoutError:
        raise ManagedError("wait_timeout", Exit.OPERATION) from None
    except ManagedError as exc:
        if exc.code == "request_timeout" and time.perf_counter() >= deadline.end:
            raise ManagedError("wait_timeout", Exit.OPERATION) from None
        raise


def run_client(root: Path, cmd: str, opts: dict[str, Any], stdin_text: str, *, launch=None) -> tuple[int, dict[str, Any]]:
    env_seat = os.environ.get("AGENT_BUS_SEAT")
    seat = str(opts.get("seat") or env_seat or "")
    if not env_seat or seat != env_seat:
        raise ManagedError("anchor_mismatch", 2)
    _paths.seat_name(seat)
    if cmd == "exit-wake" and "timeout" in opts:
        if _credentials.credential_shape(seat):
            raise ManagedError("credential_shape", Exit.REFUSED)
        return _wait_for_ids(root, seat, opts, launch)
    role, tool, args = _tool_spec(cmd, seat, opts, stdin_text)
    with _managed_http.ManagedClient(root, seat, role=role) as client:
        raw = client.request({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": args}})
    payload = _unwrap(raw)
    payload["v"] = 1
    if payload.get("ok") is True:
        if cmd == "search":
            payload = _redact_search_payload(payload)
        return 0, payload
    err = str(payload.get("error", ""))
    return (2 if err in _REFUSALS or "invalid" in err or "unauthorized" in err else 1), payload
