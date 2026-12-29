# SPDX-License-Identifier: Apache-2.0
"""Unified fail-closed CLI entrypoint for agent-bus-server."""

from __future__ import annotations

import json
import os
import re
import sys
import time
from functools import partial
from pathlib import Path
from typing import Any

from . import __version__, _identity
from ._errors import ManagedError

__all__ = ["main"]

_PROXY_VARS = frozenset({"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"})
_NESTED_CMDS = frozenset({"admin", "service"})
_LEGACY_PROGS = {
    "admin": "agent-bus-admin",
    "poller": "agent-bus-poller",
    "exit-wake": "agent-bus-exit-wake",
}
_P = {"--profile": "str", "--state-root": "abs"}
_M = {"--dry-run": "flag", "--apply": "flag"}
_J = {"--json": "flag"}
_H = {
    "--harness": "harness", "--host-config": "abs", "--confirm-host-closed": "flag",
    "--expected-host-sha256": "sha", "--host-replan": "flag",
}
_BOOT = {
    "--bus": "str", "--audit-checkpoint-dir": "abs", "--security-alert-recipients": "csv",
    "--dark-reader-notify": "str", "--read-byte-budget": "budget",
}
_SPECS: dict[str, dict[str, str]] = {
    "quickstart": {**_P, **_M, **_J, "--seats": "csv", "--bus": "str"},
    "status": {**_P, **_J},
    "mcp-config": {**_P, **_J, "--seat": "str", "--uvx": "flag"},
    "init": {**_P, **_M, **_J, **_BOOT},
    "setup": {
        **_P, **_M, **_J, **_H, **_BOOT, "--seat": "str", "--role": "role", "--offline": "flag",
        "--expires-in": "str", "--adopt": "abs", "--refresh-pin": "flag", "--remove": "flag", "--tools": "csv",
    },
    "serve": {**_P, "--audit-checkpoint-dir": "abs", "--supervisor-pid": "gen", "--supervisor-birth": "birth"},
    "service:install": {**_P, **_M, **_J, "--user": "flag", "--with-health-check": "flag"},
    "service:uninstall": {**_P, **_M, **_J, "--user": "flag"},
    "service:status": {**_P, **_J, "--user": "flag", "--background": "flag"},
    "service:start": {**_P, **_J, "--user": "flag", "--background": "flag", "--timeout": "service_seconds"},
    "service:stop": {**_P, **_J, "--user": "flag", "--background": "flag", "--timeout": "service_seconds"},
    "service:_background": {"--state-root": "abs", "--launch-id": "nonce"},
    "service:_supervise": {"--state-root": "abs"},
    "service:_health-tick": {"--state-root": "abs"},
    "proxy": {**_P, **_J, "--seat": "str", "--check": "flag"},
    "doctor": {**_P, **_J, "--seat": "str", "--role": "drole", "--require-tools": "csv", "--offline": "flag", "--observe": "obs"},
    "admin:backup": {**_P, **_M, **_J, "--out": "abs", "--allow-coordinator-device-drift": "flag"},
    "admin:restore": {**_P, **_M, **_J, "--manifest": "abs", "--reconcile": "abs", "--disposition": "abs"},
    "admin:verify-audit": {**_P, **_M, **_J, "--resume": "flag"},
    "admin:rotate-listener-key": {**_P, **_M, **_J, "--to": "gen", "--retire": "gen", "--force": "flag"},
    "send": {
        **_P, **_J, "--seat": "str", "--to": "str", "--subject": "str", "--body-stdin": "flag",
        "--thread": "str", "--idempotency-key": "str", "--notify-on-complete": "flag", "--hop": "nonneg",
    },
    "read": {**_P, **_J, "--seat": "str", "--ids-only": "flag", "--id": "id", "--since-id": "nonneg64", "--limit": "lim", "--peek": "flag"},
    "search": {
        **_P, **_J, "--seat": "str", "--query": "str", "--thread": "str",
        "--from": "str", "--to": "str", "--unread-only": "flag",
        "--headers-only": "flag", "--limit": "lim",
    },
    "ack": {**_P, **_J, "--seat": "str", "--id": "id"},
    "claim": {**_P, **_J, "--seat": "str", "--id": "id", "--lease-seconds": "claim_seconds", "--reason": "str"},
    "renew-claim": {
        **_P, **_J, "--seat": "str", "--id": "id", "--claim-epoch": "id", "--lease-seconds": "claim_seconds",
    },
    "release-claim": {**_P, **_J, "--seat": "str", "--id": "id", "--claim-epoch": "id"},
    "complete": {
        **_P, **_J, "--seat": "str", "--id": "id", "--result-stdin": "flag", "--claim-epoch": "id",
        "--evidence": "str",
    },
    "agents": {**_P, **_J, "--seat": "str"},
    "ping": {**_P, **_J, "--seat": "str", "--status": "str", "--status-seconds": "posday"},
    "poller": {**_P, **_J, "--seat": "str", "--once": "flag", "--limit": "lim", "--since-id": "nonneg64"},
    "watch": {
        **_P, **_J, "--seat": "str", "--owner-pid": "gen", "--owner-start": "str",
        "--owner": "str", "--owner-match": "csv", "--once": "flag", "--status": "flag",
        "--interval": "watch_seconds", "--timeout": "watch_seconds", "--max-log-bytes": "log_bytes",
        "--standby-timeout": "obs", "--role": "role", "--no-broadcast": "flag", "--session-nonce": "nonce",
    },
    "exit-wake": {
        **_P, **_J, "--seat": "str", "--status": "flag", "--ids": "ids", "--managed": "flag",
        "--role": "role", "--timeout": "posday", "--poll-ms": "poll_ms",
        "--owner-pid": "gen", "--owner-start": "str",
    },
    "hook": {
        **_P, **_J, "--harness": "hook_harness", "--event": "str", "--seat": "str",
        "--budget": "hook_budget", "--role": "role", "--session": "str",
    },
    "spool": {
        **_P, **_J, "--seat": "str", "--once": "flag", "--health": "flag",
        "--retire-id": "id", "--stream": "stream", "--session": "str",
        "--receipt": "sha", "--epoch": "nonce", "--role": "role",
    },
    "web": {
        **_P, **_J, "--host": "str", "--port": "port", "--recent": "recent",
        "--seat": "str", "--role": "role",
    },
}
_PROFILE_HELP = "Managed commands use --profile default unless --profile or --state-root is given.\n"
_HELP = (
    "usage: agent-bus-server [--version] [--help] <command> [options]\n"
    "commands: quickstart, status, mcp-config, init, setup, serve, proxy, doctor, admin, service, send, read, search, ack, claim, renew-claim, release-claim, complete, agents, ping, poller, watch, exit-wake, hook, spool, web\n"
    "Start a local bus with agent-bus-server quickstart --seats grok,reviewer --apply\n"
    + _PROFILE_HELP
)
_ADMIN_HELP = (
    "usage: agent-bus-server admin <subcommand> [options]\n"
    "subcommands: rotate-listener-key, backup, restore, verify-audit\n"
    "legacy passthrough: agent-bus-server admin -- <legacy-admin-argv>\n"
)
_BOUNDS = {
    "id": (1, 2**63 - 1), "nonneg64": (0, 2**63 - 1), "lim": (1, 200), "gen": (1, 2**31 - 1),
    "budget": (1000, 2**31 - 1), "obs": (0, 3600), "nonneg": (0, 2**31 - 1), "posday": (1, 86400),
    "watch_seconds": (1, 300), "log_bytes": (4096, 16777216), "poll_ms": (50, 5000),
    "service_seconds": (1, 120), "claim_seconds": (30, 14400), "port": (1, 65535), "recent": (1, 500),
}
_ROLES = frozenset({"seat", "poller", "wake-controller", "service"})


class _UsageError(Exception):
    pass


def _scrub_serve_env() -> None:
    """Strip inherited AGENT_BUS_* and proxy env vars before importing auth/server modules."""
    for key in list(os.environ):
        if key.upper().startswith("AGENT_BUS_") or key.upper() in _PROXY_VARS:
            os.environ.pop(key, None)


def _command_help(cmd: str, sub: str | None = None) -> str:
    if cmd == "admin" and sub is None:
        return _ADMIN_HELP + _PROFILE_HELP
    if cmd == "service" and sub is None:
        return ("usage: agent-bus-server service {install,uninstall,start,stop,status} [options]\n"
                "Use start, status or stop with --background for a bus without a service manager.\n"
                + _PROFILE_HELP)
    key = f"{cmd}:{sub}" if cmd in _NESTED_CMDS and sub else cmd
    spec = _SPECS.get(key)
    if spec is None:
        return _HELP
    label = f"{cmd} {sub}" if cmd in _NESTED_CMDS and sub else cmd
    help_text = f"usage: agent-bus-server {label} [options]\noptions: {' '.join(sorted(spec))}\n"
    if "--profile" in spec:
        help_text += _PROFILE_HELP
    if "--bus" in spec:
        help_text += "New profiles default to --bus 127.0.0.1:8765. Existing profiles keep their address.\n"
    if cmd == "quickstart":
        help_text += "Pass --seats grok,reviewer to plan. Add --apply to enroll and start in the background.\n"
    elif cmd == "status":
        help_text += "Inspect the profile, signed listener and AGENT_BUS_SEAT without changing state.\n"
    elif cmd == "mcp-config":
        help_text += "Pass --seat NAME for a copyable MCP configuration. --uvx selects the ephemeral launcher.\n"
    elif cmd == "proxy":
        help_text += "Set AGENT_BUS_SEAT in the launch environment. --json requires --check.\n"
    elif cmd == "exit-wake":
        help_text += (
            "Use --timeout SECONDS --json with AGENT_BUS_SEAT to wait for unread IDs.\n"
            "Use --managed with --seat for a watcher, or --status --ids with --seat for a status check.\n"
        )
    elif cmd in ("renew-claim", "release-claim", "complete"):
        help_text += "Set AGENT_BUS_CLAIM_TOKEN to the claim_token of the claim and pass --claim-epoch.\n"
    return help_text


def _parse_int(raw: str, lo: int, hi: int) -> int:
    digits = raw.lstrip("0") or "0"
    if not re.fullmatch(r"[0-9]+", raw) or len(digits) > len(str(hi)) or not (lo <= int(digits) <= hi):
        raise _UsageError
    return int(digits)


def _parse_val(kind: str, raw: str) -> Any:
    if kind == "birth":
        if not re.fullmatch(r"[1-9][0-9]{0,19}", raw) or int(raw) >= 2**64:
            raise _UsageError
        return raw
    if kind in _BOUNDS:
        return _parse_int(raw, *_BOUNDS[kind])
    if kind == "abs":
        if not raw or not Path(raw).is_absolute():
            raise _UsageError
        return raw
    if kind == "sha":
        if not re.fullmatch(r"[0-9a-f]{64}", raw):
            raise _UsageError
        return raw
    if kind == "nonce":
        if not re.fullmatch(r"[0-9a-f]{32}", raw):
            raise _UsageError
        return raw
    if kind == "harness":
        if raw != "json":
            raise _UsageError
        return raw
    if kind == "hook_harness":
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,31}", raw):
            raise _UsageError
        return raw
    if kind == "hook_budget":
        try:
            val = float(raw)
        except ValueError:
            raise _UsageError from None
        if not (0.05 <= val <= 20.0):
            raise _UsageError
        return val
    if kind == "stream":
        if raw not in ("directed", "broadcast"):
            raise _UsageError
        return raw
    if kind in ("role", "drole"):
        if raw not in (_ROLES | ({"cli", "interactive"} if kind == "drole" else set())):
            raise _UsageError
        return raw
    if kind == "csv":
        parts = [p.strip() for p in raw.split(",")]
        if not raw.strip() or any(not p for p in parts) or len(set(parts)) != len(parts):
            raise _UsageError
        return tuple(parts)
    if kind == "ids":
        parts = [p.strip() for p in raw.split(",")]
        if not parts or len(parts) > 200:
            raise _UsageError
        return [_parse_int(p, 1, 2**63 - 1) for p in parts]
    return raw


def _parse_opts(spec: dict[str, str], tokens: list[str]) -> dict[str, Any]:
    opts: dict[str, Any] = {}
    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok not in spec:
            raise _UsageError
        key = tok[2:].replace("-", "_")
        if key in opts:
            raise _UsageError
        if spec[tok] == "flag":
            opts[key], i = True, i + 1
        elif i + 1 < len(tokens):
            opts[key], i = _parse_val(spec[tok], tokens[i + 1]), i + 2
        else:
            raise _UsageError
    if ("profile" in opts and "state_root" in opts) or ("dry_run" in opts and "apply" in opts):
        raise _UsageError
    return opts


def _validate_setup(opts: dict[str, Any]) -> None:
    modes = sum(bool(opts.get(k)) for k in ("adopt", "refresh_pin", "remove"))
    if not opts.get("seat") or modes > 1 or (modes and (opts.get("expires_in") or opts.get("tools"))):
        raise _UsageError
    has_host = any(opts.get(k) for k in ("harness", "host_config", "confirm_host_closed", "expected_host_sha256", "host_replan"))
    if has_host and (opts.get("role", "seat") != "seat" or opts.get("refresh_pin") or not (opts.get("harness") and opts.get("host_config"))):
        raise _UsageError


def _validate_v040(key: str, opts: dict[str, Any]) -> None:
    if key == "hook":
        if not (opts.get("harness") and opts.get("event")):
            raise _UsageError
    elif key == "spool":
        modes = sum(
            (bool(opts.get("once")), bool(opts.get("health")), opts.get("retire_id") is not None)
        )
        if not opts.get("seat") or modes != 1:
            raise _UsageError
        if opts.get("retire_id") is not None and (
            not opts.get("session")
            or opts.get("session") == "default-session"
            or not opts.get("receipt")
            or not opts.get("epoch")
        ):
            raise _UsageError
        if opts.get("health") and opts.keys() & {"stream", "session", "receipt", "epoch", "role"}:
            raise _UsageError
    elif key == "web":
        host = opts.get("host")
        if host is not None and host not in ("127.0.0.1", "::1"):
            raise _UsageError


def _validate_exit_wake(opts):
    if "timeout" in opts and not opts.get("managed"):
        if opts.keys() & {"status", "ids", "role", "owner_pid", "owner_start"} or opts.get("seat") == "":
            raise _UsageError
        return
    if not opts.get("seat"):
        raise _UsageError
    if opts.get("managed"):
        if ("status" in opts or "ids" in opts
            or opts.get("role", "poller") not in ("poller", "wake-controller")
            or ("owner_pid" in opts) != ("owner_start" in opts)
            or "owner_start" in opts and not opts["owner_start"]):
            raise _UsageError
    elif not (opts.get("status") and opts.get("ids")) or opts.keys() & {
        "role", "poll_ms", "owner_pid", "owner_start",
    }:
        raise _UsageError


def _validate_cmd(key: str, opts: dict[str, Any]) -> None:
    if key in ("hook", "spool", "web"):
        _validate_v040(key, opts)
        return
    if key == "quickstart":
        if not opts.get("seats"):
            raise _UsageError
    elif key == "setup":
        _validate_setup(opts)
    elif key == "watch":
        explicit = "owner_pid" in opts or "owner_start" in opts
        auto = "owner" in opts or "owner_match" in opts
        if (
            not opts.get("seat") or sum((explicit, auto, bool(opts.get("once")), bool(opts.get("status")))) != 1
            or explicit and not (opts.get("owner_pid") and opts.get("owner_start"))
            or auto and not (opts.get("owner") == "auto" and opts.get("owner_match"))
            or "timeout" in opts and not opts.get("once")
            or "standby_timeout" in opts and not (explicit or auto)
            or opts.get("role", "poller") not in ("poller", "seat")
        ):
            raise _UsageError
    elif key == "exit-wake":
        _validate_exit_wake(opts)
    elif (
        (key == "serve" and ("supervisor_pid" in opts) != ("supervisor_birth" in opts))
        or (key == "mcp-config" and not opts.get("seat"))
        or (key == "proxy" and opts.get("json") and not opts.get("check"))
        or (opts.get("background") and opts.get("user"))
        or (key == "service:_background" and not opts.get("launch_id"))
        or (key in {"service:install", "service:uninstall"} and not opts.get("user"))
        or (key.startswith("service:_") and not opts.get("state_root"))
        or (key == "admin:backup" and not opts.get("out"))
        or (key == "admin:restore" and not (opts.get("manifest") and opts.get("reconcile")))
        or (key == "admin:verify-audit" and opts.get("apply") and not opts.get("resume"))
        or (key == "admin:rotate-listener-key" and (bool(opts.get("to")) == bool(opts.get("retire")) or (opts.get("force") and not opts.get("retire"))))
        or (key == "send" and not (opts.get("to") and opts.get("subject") is not None and opts.get("body_stdin")))
        or (key == "read" and ((opts.get("ids_only") and (opts.get("id") is not None or opts.get("peek"))) or (opts.get("id") is not None and any(k in opts for k in ("since_id", "limit", "peek")))))
        or (key == "search" and not (opts.get("query") and opts["query"].strip()))
        or (key in ("ack", "claim", "renew-claim", "release-claim") and opts.get("id") is None)
        or (key in ("renew-claim", "release-claim") and opts.get("claim_epoch") is None)
        or (key == "complete" and (opts.get("id") is None or not opts.get("result_stdin")))
        or (key == "poller" and not (opts.get("seat") and opts.get("once")))
    ):
        raise _UsageError


def _unclean_hint(opts: dict[str, Any] | None) -> str:
    from . import _local

    try:
        select = _local.selector(opts or {})
    except ManagedError:
        select = ["--profile", "default"]
    cmd = _local.command(["agent-bus-server", "admin", "verify-audit", *select, "--resume", "--apply"])
    return f"The previous listener stopped uncleanly. Run {cmd} to verify the audit log and resume."


def _emit(
    payload: dict[str, Any], as_json: bool, out: Any, err: Any, *, opts: dict[str, Any] | None = None,
) -> None:
    if payload.get("error") == "port_in_use":
        payload["hint"] = (
            "Free the configured loopback port and retry. For a new profile, choose another "
            "available port with --bus 127.0.0.1:8766."
        )
    elif payload.get("error") == "unclean" and "hint" not in payload:
        payload["hint"] = _unclean_hint(opts)
    if as_json:
        out.write(json.dumps(payload, separators=(",", ":"), sort_keys=True) + "\n")
    elif payload.get("ok") is False:
        err.write(f"{payload.get('error', 'error')}\n")
        if payload.get("hint"):
            err.write(f"{payload['hint']}\n")
    else:
        out.write(f"{json.dumps(payload, sort_keys=True)}\n")


def _legacy_passthrough(cmd: str, rest: list[str]) -> int:
    if cmd == "admin":
        from . import auth_admin as mod
    elif cmd == "poller":
        from . import poller as mod
    else:
        from . import exit_wake as mod
    prev_argv0 = sys.argv[0] if sys.argv else ""
    if sys.argv:
        sys.argv[0] = _LEGACY_PROGS[cmd]
    try:
        rc = mod.main(rest)
        return int(rc) if isinstance(rc, int) else 0
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
    finally:
        if sys.argv:
            sys.argv[0] = prev_argv0


def _local_command(root, cmd, opts, stdout, stderr):
    from . import _local

    as_json = bool(opts.get("json"))
    if cmd == "status":
        rc, payload = _local.status(root, opts)
    elif cmd == "mcp-config":
        rc, payload = 0, _local.mcp_config(root, opts)
        if not as_json:
            stdout.write(json.dumps(payload["config"], indent=2) + "\n")
            return 0
    else:
        from . import _quickstart

        rc, payload = _quickstart.run(root, opts)
        if not as_json and rc == 0:
            stdout.write(_quickstart.instructions(payload))
            return 0
    _emit(payload, as_json, stdout, stderr, opts=opts)
    return rc


def _dispatch(cmd: str, sub: str | None, opts: dict[str, Any], meta: dict[str, Any], stdin: Any, stdout: Any, stderr: Any, *, launch: float | None = None) -> int:
    if cmd == "serve" or cmd == "service" and sub in {"_supervise", "_health-tick", "_background"}:
        _scrub_serve_env()
    from . import _paths

    if cmd == "service" and sub == "stop":
        from . import _service

        def prepare():
            meta()
            return _paths.resolve_root(profile=opts.get("profile"), state_root=opts.get("state_root"))

        started = launch if launch is not None else time.perf_counter()
        return _service.stop_cli(None, opts, started, stdout, raw=stdout is sys.stdout, prepare=prepare, error_output=stderr)
    try:
        root = _paths.resolve_root(profile=opts.get("profile"), state_root=opts.get("state_root"))
    except (ManagedError, OSError):
        if cmd != "watch" or not opts.get("status"):
            raise
        from . import _watch

        rc, payload = _watch.unparseable_status(opts["seat"])
        _emit(payload, bool(opts.get("json")), stdout, stderr)
        return rc
    if cmd in ("status", "mcp-config", "quickstart"):
        return _local_command(root, cmd, opts, stdout, stderr)
    if cmd == "watch":
        from . import _watch

        result = _watch.run(root, opts, meta, launch if launch is not None else time.perf_counter())
        if isinstance(result, tuple):
            rc, payload = result
            _emit(payload, bool(opts.get("json")), stdout, stderr)
            return rc
        return result
    if cmd == "exit-wake" and opts.get("managed"):
        from . import exit_wake

        return exit_wake.run_managed(root, opts, launch if launch is not None else time.perf_counter())
    if cmd == "serve":
        from . import _operations

        return _operations.run_serve(root, opts.get("audit_checkpoint_dir"), supervisor_pid=opts.get("supervisor_pid"),
                                     supervisor_birth=opts.get("supervisor_birth"))
    if cmd == "service":
        from . import _service

        started = launch if launch is not None else time.perf_counter()
        result = _service.run(root, sub, opts, meta, started)
        if isinstance(result, int):
            return result
        rc, payload = result
        _emit(payload, bool(opts.get("json")), stdout, stderr)
        return rc
    if cmd == "proxy":
        from . import proxy

        if opts.get("json"):
            payload = proxy.check_ready(root, seat=opts.get("seat"), identity=lambda: meta)
            _emit(payload, True, stdout, stderr)
            return 0
        bin_in = None if stdin is None else getattr(stdin, "buffer", stdin)
        bin_out = None if stdout is None else getattr(stdout, "buffer", stdout)
        return int(proxy.run(root, seat=opts.get("seat"), check=bool(opts.get("check")), stdin=bin_in, stdout=bin_out, identity=lambda: meta))
    if cmd == "doctor":
        from . import doctor

        rep = doctor.run(root, seat=opts.get("seat"), role=opts.get("role", "seat"), offline=bool(opts.get("offline")), require_tools=opts.get("require_tools", ()), observe=int(opts.get("observe", 0)), identity=lambda: meta)
        _emit(rep, bool(opts.get("json")), stdout, stderr)
        return rep["exit"] if isinstance(rep["exit"], int) else 1
    if cmd == "hook":
        from . import _hook

        rc, payload = _hook.run_hook(root, opts, stdin, launch=launch)
        _emit(payload, bool(opts.get("json")), stdout, stderr)
        return rc
    if cmd == "spool":
        from . import _spool

        rc, payload = _spool.run_spool(root, opts)
        _emit(payload, bool(opts.get("json")), stdout, stderr)
        return rc
    if cmd == "web":
        from . import web_view

        return web_view.run_console(root, opts, stdout=stdout, stderr=stderr)
    from . import _operations

    if cmd == "init":
        rc, payload = _operations.run_init(root, opts)
    elif cmd == "setup":
        rc, payload = _operations.run_setup(root, opts, meta)
    elif cmd == "admin":
        rc, payload = _operations.run_admin(root, sub or "", opts)
    else:
        body = stdin.read() if cmd in ("send", "complete") else ""
        rc, payload = _operations.run_client(root, cmd, opts, body, launch=launch)
    _emit(payload, bool(opts.get("json")), stdout, stderr, opts=opts)
    return rc


def _handle_help(args: list[str], out_s: Any) -> bool:
    cmd = args[0]
    if cmd in _NESTED_CMDS:
        if len(args) == 2 and args[1] in ("-h", "--help"):
            out_s.write(_command_help(cmd))
            return True
        if len(args) >= 3 and f"{cmd}:{args[1]}" in _SPECS and any(t in ("-h", "--help") for t in args[2:]):
            out_s.write(_command_help(cmd, args[1]))
            return True
        return False
    if ":" not in cmd and cmd in _SPECS and any(t in ("-h", "--help") for t in args[1:]):
        out_s.write(_command_help(cmd))
        return True
    return False


def main(argv: list[str] | None = None, *, identity: Any = None, stdin: Any = None, stdout: Any = None, stderr: Any = None) -> int:
    launch = time.perf_counter()
    identity_check = identity or partial(_identity.guard, allow_uv_launcher=True)
    args = list(sys.argv[1:] if argv is None else argv)
    in_s, out_s, err_s = stdin or sys.stdin, stdout or sys.stdout, stderr or sys.stderr
    if args in (["--help"], ["-h"]):
        out_s.write(_HELP)
        return 0
    if args == ["--version"]:
        out_s.write(f"{__version__}\n")
        return 0
    if not args:
        if in_s.isatty():
            out_s.write(_HELP)
            return 2
        try:
            return _dispatch("proxy", None, {}, identity_check(), stdin, stdout, err_s)
        except ManagedError as exc:
            err_s.write(f"{exc.code}\n")
            return int(exc.exit_code)
    cmd = args[0]
    if cmd in ("admin", "poller", "exit-wake") and "--" in args[1:]:
        sep_idx = args.index("--", 1)
        if sep_idx != 1:
            _emit({"v": 1, "ok": False, "error": "usage_error", "changed": False}, "--json" in args[:sep_idx], out_s, err_s)
            return 2
        try:
            identity_check()
        except ManagedError as exc:
            err_s.write(f"{exc.code}\n")
            return int(exc.exit_code)
        return _legacy_passthrough(cmd, args[2:])
    want_json = "--json" in args and cmd != "serve" and (cmd != "proxy" or "--check" in args)
    opts = {}
    try:
        if _handle_help(args, out_s):
            return 0
        sub, key, tail = (args[1], f"{cmd}:{args[1]}", args[2:]) if cmd in _NESTED_CMDS and len(args) >= 2 else (None, cmd, args[1:])
        if cmd != "service":
            meta = identity_check()
        if ":" in cmd or key not in _SPECS:
            raise _UsageError
        opts = _parse_opts(_SPECS[key], tail)
        _validate_cmd(key, opts)
        if cmd == "service":
            meta = identity_check if sub == "stop" else identity_check()
        stream = cmd == "proxy" and not opts.get("check")
        return _dispatch(cmd, sub, opts, meta, stdin if stream else in_s, stdout if stream else out_s, err_s, launch=launch)
    except _UsageError:
        if cmd == "service":
            return _service_error(args, "usage_error", 2, want_json, out_s, err_s)
        payload = {"v": 1, "ok": False, "error": "usage_error", "changed": False}
        if cmd in ("watch", "exit-wake") and (cmd == "watch" or "--managed" in args):
            payload["error"] = "usage_invalid"
        if cmd == "watch":
            payload["seat"] = opts.get("seat")
        _emit(payload, want_json, out_s, err_s)
        return 2
    except ManagedError as exc:
        if cmd == "service":
            return _service_error(args, exc.code, int(exc.exit_code), want_json, out_s, err_s, opts=opts)
        body: dict[str, Any] = {"v": 1, "ok": False, "error": exc.code}
        if cmd == "watch":
            body["seat"] = opts.get("seat")
        if getattr(exc, "outcome", None) == "unknown":
            body["outcome"] = "unknown"
            _emit(body, want_json, out_s, err_s, opts=opts)
            return 1
        committed = "enrollment_committed" in getattr(exc, "__notes__", ())
        body["changed"] = committed
        if committed:
            body["committed"] = True
        _emit(body, want_json, out_s, err_s, opts=opts)
        return int(exc.exit_code)
    except Exception:
        if cmd == "service":
            return _service_error(args, "operation_failed", 1, want_json, out_s, err_s, opts=opts)
        _emit({"v": 1, "ok": False, "error": "operation_failed", "changed": False}, want_json, out_s, err_s)
        return 1


def _service_error(args, error, code, want_json, stdout, stderr, *, opts=None):
    from ._service import envelope

    if stdout is not None and stderr is not None:
        _emit(envelope(args[1] if len(args) > 1 else "unknown", error=error), want_json, stdout, stderr, opts=opts)
    return code


if __name__ == "__main__":
    sys.exit(main())
