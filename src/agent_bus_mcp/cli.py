# SPDX-License-Identifier: Apache-2.0
"""Unified fail-closed CLI entrypoint for agent-bus-server."""

from __future__ import annotations

import json
import os
import re
import sys
from pathlib import Path
from typing import Any

from . import __version__, _identity
from ._errors import ManagedError

__all__ = ["main"]

_PROXY_VARS = frozenset({"HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"})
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
    "init": {**_P, **_M, **_J, **_BOOT},
    "setup": {
        **_P, **_M, **_J, **_H, **_BOOT, "--seat": "str", "--role": "role", "--offline": "flag",
        "--expires-in": "str", "--adopt": "abs", "--refresh-pin": "flag", "--remove": "flag", "--tools": "csv",
    },
    "serve": {**_P, "--audit-checkpoint-dir": "abs"},
    "proxy": {**_P, "--seat": "str", "--check": "flag"},
    "doctor": {**_P, **_J, "--seat": "str", "--role": "drole", "--require-tools": "csv", "--offline": "flag", "--observe": "obs"},
    "admin:backup": {**_P, **_M, **_J, "--out": "abs"},
    "admin:restore": {**_P, **_M, **_J, "--manifest": "abs", "--reconcile": "abs"},
    "admin:verify-audit": {**_P, **_M, **_J, "--resume": "flag"},
    "admin:rotate-listener-key": {**_P, **_M, **_J, "--to": "gen", "--retire": "gen", "--force": "flag"},
    "send": {
        **_P, **_J, "--seat": "str", "--to": "str", "--subject": "str", "--body-stdin": "flag",
        "--thread": "str", "--idempotency-key": "str", "--notify-on-complete": "flag", "--hop": "nonneg",
    },
    "read": {**_P, **_J, "--seat": "str", "--ids-only": "flag", "--id": "id", "--since-id": "nonneg64", "--limit": "lim", "--peek": "flag"},
    "ack": {**_P, **_J, "--seat": "str", "--id": "id"},
    "complete": {**_P, **_J, "--seat": "str", "--id": "id", "--result-stdin": "flag"},
    "agents": {**_P, **_J, "--seat": "str"},
    "ping": {**_P, **_J, "--seat": "str", "--status": "str", "--status-seconds": "posday"},
    "poller": {**_P, **_J, "--seat": "str", "--once": "flag", "--limit": "lim", "--since-id": "nonneg64"},
    "exit-wake": {**_P, **_J, "--seat": "str", "--status": "flag", "--ids": "ids"},
}
_HELP = (
    "usage: agent-bus-server [--version] [--help] <command> [options]\n"
    "commands: init, setup, serve, proxy, doctor, admin, send, read, ack, complete, agents, ping, poller, exit-wake\n"
)
_ADMIN_HELP = (
    "usage: agent-bus-server admin <subcommand> [options]\n"
    "subcommands: rotate-listener-key, backup, restore, verify-audit\n"
    "legacy passthrough: agent-bus-server admin -- <legacy-admin-argv>\n"
)
_BOUNDS = {
    "id": (1, 2**63 - 1), "nonneg64": (0, 2**63 - 1), "lim": (1, 200), "gen": (1, 2**31 - 1),
    "budget": (1000, 2**31 - 1), "obs": (0, 3600), "nonneg": (0, 2**31 - 1), "posday": (1, 86400),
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
        return _ADMIN_HELP
    key = f"admin:{sub}" if cmd == "admin" and sub else cmd
    spec = _SPECS.get(key)
    if spec is None:
        return _HELP
    label = f"admin {sub}" if cmd == "admin" and sub else cmd
    return f"usage: agent-bus-server {label} [options]\noptions: {' '.join(sorted(spec))}\n"


def _parse_int(raw: str, lo: int, hi: int) -> int:
    if not re.fullmatch(r"[0-9]+", raw) or not (lo <= int(raw) <= hi):
        raise _UsageError
    return int(raw)


def _parse_val(kind: str, raw: str) -> Any:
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
    if kind == "harness":
        if raw != "json":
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


def _validate_cmd(key: str, opts: dict[str, Any]) -> None:
    if key == "setup":
        _validate_setup(opts)
    elif (
        (key == "admin:backup" and not opts.get("out"))
        or (key == "admin:restore" and not (opts.get("manifest") and opts.get("reconcile")))
        or (key == "admin:verify-audit" and opts.get("apply") and not opts.get("resume"))
        or (key == "admin:rotate-listener-key" and (bool(opts.get("to")) == bool(opts.get("retire")) or (opts.get("force") and not opts.get("retire"))))
        or (key == "send" and not (opts.get("to") and opts.get("subject") is not None and opts.get("body_stdin")))
        or (key == "read" and ((opts.get("ids_only") and (opts.get("id") is not None or opts.get("peek"))) or (opts.get("id") is not None and any(k in opts for k in ("since_id", "limit", "peek")))))
        or (key == "ack" and opts.get("id") is None)
        or (key == "complete" and (opts.get("id") is None or not opts.get("result_stdin")))
        or (key == "poller" and not (opts.get("seat") and opts.get("once")))
        or (key == "exit-wake" and not (opts.get("seat") and opts.get("status") and opts.get("ids")))
    ):
        raise _UsageError


def _emit(payload: dict[str, Any], as_json: bool, out: Any, err: Any) -> None:
    if as_json:
        out.write(json.dumps(payload, separators=(",", ":"), sort_keys=True) + "\n")
    elif payload.get("ok") is False:
        err.write(f"{payload.get('error', 'error')}\n")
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


def _dispatch(cmd: str, sub: str | None, opts: dict[str, Any], meta: dict[str, Any], stdin: Any, stdout: Any, stderr: Any) -> int:
    if cmd == "serve":
        _scrub_serve_env()
    from . import _paths

    root = _paths.resolve_root(profile=opts.get("profile"), state_root=opts.get("state_root"))
    if cmd == "serve":
        from . import _operations

        return _operations.run_serve(root, opts.get("audit_checkpoint_dir"))
    if cmd == "proxy":
        from . import proxy

        bin_in = None if stdin is None else getattr(stdin, "buffer", stdin)
        bin_out = None if stdout is None else getattr(stdout, "buffer", stdout)
        return int(proxy.run(root, seat=opts.get("seat"), check=bool(opts.get("check")), stdin=bin_in, stdout=bin_out, identity=lambda: meta))
    if cmd == "doctor":
        from . import doctor

        rep = doctor.run(root, seat=opts.get("seat"), role=opts.get("role", "seat"), offline=bool(opts.get("offline")), require_tools=opts.get("require_tools", ()), observe=int(opts.get("observe", 0)), identity=lambda: meta)
        _emit(rep, bool(opts.get("json")), stdout, stderr)
        return rep["exit"] if isinstance(rep["exit"], int) else 1
    from . import _operations

    if cmd == "init":
        rc, payload = _operations.run_init(root, opts)
    elif cmd == "setup":
        rc, payload = _operations.run_setup(root, opts, meta)
    elif cmd == "admin":
        rc, payload = _operations.run_admin(root, sub or "", opts)
    else:
        rc, payload = _operations.run_client(root, cmd, opts, stdin.read() if cmd in ("send", "complete") else "")
    _emit(payload, bool(opts.get("json")), stdout, stderr)
    return rc


def _handle_help(args: list[str], out_s: Any) -> bool:
    cmd = args[0]
    if cmd == "admin":
        if len(args) == 2 and args[1] in ("-h", "--help"):
            out_s.write(_command_help("admin"))
            return True
        if len(args) >= 3 and f"admin:{args[1]}" in _SPECS and any(t in ("-h", "--help") for t in args[2:]):
            out_s.write(_command_help("admin", args[1]))
            return True
        return False
    if ":" not in cmd and cmd in _SPECS and any(t in ("-h", "--help") for t in args[1:]):
        out_s.write(_command_help(cmd))
        return True
    return False


def main(argv: list[str] | None = None, *, identity: Any = None, stdin: Any = None, stdout: Any = None, stderr: Any = None) -> int:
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
            return _dispatch("proxy", None, {}, (identity or _identity.guard)(), stdin, stdout, err_s)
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
            (identity or _identity.guard)()
        except ManagedError as exc:
            err_s.write(f"{exc.code}\n")
            return int(exc.exit_code)
        return _legacy_passthrough(cmd, args[2:])
    want_json = "--json" in args and cmd not in ("serve", "proxy")
    try:
        if _handle_help(args, out_s):
            return 0
        meta = (identity or _identity.guard)()
        sub, key, tail = (args[1], f"admin:{args[1]}", args[2:]) if cmd == "admin" and len(args) >= 2 else (None, cmd, args[1:])
        if ":" in cmd or key not in _SPECS:
            raise _UsageError
        opts = _parse_opts(_SPECS[key], tail)
        _validate_cmd(key, opts)
        return _dispatch(cmd, sub, opts, meta, stdin if cmd == "proxy" else in_s, stdout if cmd == "proxy" else out_s, err_s)
    except _UsageError:
        _emit({"v": 1, "ok": False, "error": "usage_error", "changed": False}, want_json, out_s, err_s)
        return 2
    except ManagedError as exc:
        body: dict[str, Any] = {"v": 1, "ok": False, "error": exc.code}
        if getattr(exc, "outcome", None) == "unknown":
            body["outcome"] = "unknown"
            _emit(body, want_json, out_s, err_s)
            return 1
        committed = "enrollment_committed" in getattr(exc, "__notes__", ())
        body["changed"] = committed
        if committed:
            body["committed"] = True
        _emit(body, want_json, out_s, err_s)
        return int(exc.exit_code)
    except Exception:
        _emit({"v": 1, "ok": False, "error": "operation_failed", "changed": False}, want_json, out_s, err_s)
        return 1


if __name__ == "__main__":
    sys.exit(main())
