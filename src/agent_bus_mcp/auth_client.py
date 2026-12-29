#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Stdlib-only client-side sender authentication & identity binding.

Implements the staged-auth design §4.1 (R4 + R4-1..R4-4/R4-6 folds + Stage-0 security review):
- Pure Python stdlib (safe under ``python -I``, ``python -I -S``, ``python -I -B``).
- Tier 1: mandatory session-bound anchor (``AGENT_BUS_SEAT`` for seat
  clients; ``AGENT_BUS_SERVICE_PRINCIPAL`` for service daemons; ambient anchor
  permitted only for read-only pollers ``exit_wake`` pollers).
  Absent or unexpanded ``${...}`` anchor fails closed (``rc=2``, 0 HTTP).
- Tier 2: git-worktree-root-bounded ``.env.local`` walk-up (stops strictly at
  the first ancestor containing ``.git``, file or dir — NG-7; UTF-8 BOM safe)
  plus all-signals-agree across ``cwd``, in-repo script path, and CLI args.
- Tier 3: derived consistency checks (never independent votes — NG-2):
  rejects ``..`` traversal, anchors relative paths before checking ancestors,
  set-but-missing ``AGENT_BUS_TOKEN_FILE`` always fails closed (R4-3), path
  segment consistency, non-secret ``seat.json`` sidecar consistency (seat,
  role, ``kid`` prefix), POSIX ``O_NOFOLLOW``+``fstat`` / ``0600``+parent
  ``0700`` checks, and Windows private-``WinDLL`` non-reparse + strict DACL
  allowlist (current token user, ``SYSTEM``, ``Administrators``) on file AND
  parent directory.
- Stage 2 token-less shadow rollout branch (NG-4 + R4-3): active ONLY for seat
  clients when ``AGENT_BUS_TOKEN_FILE`` is unset, default token file is absent
  (via ``lstat``, so broken symlinks/reparse points fail closed), and
  ``AGENT_BUS_REQUIRE_TOKEN`` is unset/falsy; still enforces Tiers 1-2 and emits
  a distinct ``<component>_legacy:<pid>`` prefix + stderr warning.
- Pre-mutation ``whoami()`` and post-reload re-``whoami()`` verification (NG-5),
  checking seat, key_id, and role plus full ``(ino, mtime_ns, ctime_ns, size,
  mode)`` stamps and digests of both token and sidecar files.
"""

from __future__ import annotations

import ctypes
import errno
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import unicodedata
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

RC_AUTH_CONFIG = 2
MAX_TOKEN_FILE_BYTES = 512
MAX_SIDECAR_BYTES = 2048
TOKEN_PREFIX = "agentbus_"  # non-secret format prefix, not a credential
TOKEN_RE = re.compile(r"^agentbus_([A-Za-z0-9_-]{4,24})\.([A-Za-z0-9_-]{24,128})$")
SEAT_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
CLIENT_INSTANCE_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")
def _broadcast_inboxes_from_env() -> frozenset[str]:
    raw = os.environ.get("AGENT_BUS_BROADCAST_INBOXES", "fleet-primary,fleet-secondary")
    names = {part.strip() for part in raw.split(",") if part.strip()}
    return frozenset(names or {"fleet-primary", "fleet-secondary"})


BROADCAST_INBOXES = _broadcast_inboxes_from_env()
ENV_LOCAL_LINE_RE = re.compile(
    r"^\s*(?:export\s+)?AGENT_BUS_SEAT\s*=\s*(.+?)\s*$"
)
UNEXPANDED_VAR_RE = re.compile(r"\$\{[^}]+\}")

DEFAULT_AUTH_ROOT_WIN = Path(os.environ.get("PROGRAMDATA", "/var/lib")) / "agent-bus-auth"
DEFAULT_AUTH_ROOT_POSIX = Path("/etc/agent-bus-auth")

# Windows Win32 constants for stdlib ctypes reparse + strict allowlist DACL inspection.
_INVALID_FILE_ATTRIBUTES = 0xFFFFFFFF
_FILE_ATTRIBUTE_REPARSE_POINT = 0x00000400
_SE_FILE_OBJECT = 1
_OWNER_SECURITY_INFORMATION = 0x00000001
_DACL_SECURITY_INFORMATION = 0x00000004
_SE_DACL_PRESENT = 0x0004
_SE_DACL_PROTECTED = 0x1000
_ACL_SIZE_INFORMATION_CLASS = 2
_OWNER_RIGHTS_SID = "S-1-3-4"
_ACCESS_ALLOWED_ACE_TYPE = 0
_ACCESS_ALLOWED_COMPOUND_ACE_TYPE = 4
_ACCESS_ALLOWED_OBJECT_ACE_TYPE = 5
_ACCESS_ALLOWED_CALLBACK_ACE_TYPE = 9
_ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE = 11
_ALLOW_ACE_TYPES = frozenset(
    {
        _ACCESS_ALLOWED_ACE_TYPE,
        _ACCESS_ALLOWED_COMPOUND_ACE_TYPE,
        _ACCESS_ALLOWED_OBJECT_ACE_TYPE,
        _ACCESS_ALLOWED_CALLBACK_ACE_TYPE,
        _ACCESS_ALLOWED_CALLBACK_OBJECT_ACE_TYPE,
    }
)
_TOKEN_QUERY = 0x0008
_TOKEN_USER_INFO_CLASS = 1
_ERROR_INSUFFICIENT_BUFFER = 122
# WELL_KNOWN_SID_TYPE values (winnt.h):
_WIN_LOCAL_SYSTEM_SID = 22  # NT AUTHORITY\SYSTEM (S-1-5-18)
_WIN_BUILTIN_ADMINISTRATORS_SID = 26  # BUILTIN\Administrators (S-1-5-32-544)

_TRUTHY_FLAGS = frozenset({"1", "true", "yes"})
_FALSY_FLAGS = frozenset({"", "0", "false", "no"})


class BusAuthConfigError(RuntimeError):
    """Fail-closed client authentication/identity refusal (exit 2, zero HTTP)."""

    def __init__(self, code: str, detail: str) -> None:
        self.code = code
        self.detail = detail
        super().__init__(f"{code}: {detail}")


@dataclass(frozen=True)
class LoadedCredentials:
    seat: str
    principal_kind: str  # "seat" | "service"
    expected_role: str
    token: str | None = field(repr=False)
    key_id: str | None = None
    token_path: Path | None = None
    sidecar_path: Path | None = None
    client_instance_id: str = ""
    legacy_shadow: bool = False
    token_sha256: str | None = None
    sidecar_sha256: str | None = None

    def headers(self) -> dict[str, str]:
        hdrs = {"X-Bus-Client-Instance": self.client_instance_id}
        if self.token is not None:
            hdrs["Authorization"] = f"Bearer {self.token}"
        return hdrs


def _validate_seat_syntax(value: str, *, source: str) -> str:
    raw = (value or "").strip()
    if not raw:
        raise BusAuthConfigError("empty_seat", f"{source} is empty")
    if UNEXPANDED_VAR_RE.search(raw):
        raise BusAuthConfigError(
            "unexpanded_env_placeholder",
            f"{source} contains an unexpanded placeholder ({raw!r}); "
            "configure literal env or env_vars pass-through in the launcher",
        )
    for ch in raw:
        if unicodedata.category(ch) in ("Cf", "Cc", "Mn", "Me", "Mc"):
            raise BusAuthConfigError(
                "forbidden_control_char",
                f"{source} contains forbidden Unicode character U+{ord(ch):04X}",
            )
    if not SEAT_NAME_RE.fullmatch(raw):
        raise BusAuthConfigError(
            "invalid_seat_name", f"{source} value {raw!r} is not a valid seat name"
        )
    return raw


def _parse_require_token_flag(raw: str | None) -> bool:
    val = (raw or "").strip().lower()
    if val in _FALSY_FLAGS:
        return False
    if val in _TRUTHY_FLAGS:
        return True
    raise BusAuthConfigError(
        "invalid_require_token_flag",
        f"AGENT_BUS_REQUIRE_TOKEN={raw!r} is unrecognized (expected 0/1/true/false)",
    )


def find_worktree_env_local(start_dir: Path) -> Path | None:
    """Walk up from ``start_dir`` for ``.env.local``, stopping strictly at ``.git``.

    NG-7 invariant: a directory outside any git worktree NEVER inherits an
    ancestor's ``.env.local``, and walk-up NEVER climbs past the enclosing
    git worktree root (first ancestor containing ``.git`` file or directory).
    """
    try:
        cur = Path(start_dir).resolve()
    except OSError:
        cur = Path(start_dir)
    if cur.is_file():
        cur = cur.parent

    chain: list[Path] = []
    worktree_root: Path | None = None
    while True:
        chain.append(cur)
        if (cur / ".git").exists():
            worktree_root = cur
            break
        parent = cur.parent
        if parent == cur:
            break
        cur = parent

    if worktree_root is None:
        return None
    for directory in chain:
        candidate = directory / ".env.local"
        if candidate.is_file():
            return candidate
    return None


def _parse_env_value(raw: str) -> str:
    val = raw.strip()
    if not val:
        return ""
    if val[0] in ('"', "'"):
        quote = val[0]
        end_idx = val.find(quote, 1)
        if end_idx != -1:
            trailing = val[end_idx + 1 :].strip()
            if not trailing or trailing.startswith("#"):
                return val[1:end_idx].strip()
        return val
 # Unquoted: strip trailing inline comment after space or tab.
    m_comment = re.search(r"[ \t]#", val)
    if m_comment:
        val = val[: m_comment.start()].strip()
    return val


def read_env_local_seat(env_local: Path) -> str | None:
    """Extract ``AGENT_BUS_SEAT`` from a ``.env.local`` file (BOM-safe)."""
    try:
        text = env_local.read_text(encoding="utf-8-sig", errors="replace")
    except OSError as exc:
        raise BusAuthConfigError(
            "env_local_unreadable", f"cannot read {env_local}: {exc}"
        ) from exc
    found: str | None = None
    for line in text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m = ENV_LOCAL_LINE_RE.match(line)
        if not m:
            continue
        found = _parse_env_value(m.group(1))
    return found


def resolve_seat_identity(
    *,
    env: Mapping[str, str] | None = None,
    cwd: Path | None = None,
    script_path: Path | None = None,
    explicit_arg: str | None = None,
    explicit_arg_name: str = "--from",
    principal_kind: str = "seat",
    require_session_anchor: bool = True,
    allow_broadcast_explicit: bool = False,
) -> str:
    """Resolve seat/service identity enforcing Tiers 1 & 2 (NG-1, NG-2, NG-7)."""
    env_map = os.environ if env is None else env
    cur_dir = Path.cwd() if cwd is None else Path(cwd)

    if principal_kind == "service":
        raw_svc = (env_map.get("AGENT_BUS_SERVICE_PRINCIPAL") or "").strip()
        if not raw_svc:
            raise BusAuthConfigError(
                "missing_service_anchor",
                "AGENT_BUS_SERVICE_PRINCIPAL is unset; service daemons must declare their principal",
            )
        anchor = _validate_seat_syntax(raw_svc, source="AGENT_BUS_SERVICE_PRINCIPAL")
        if explicit_arg and explicit_arg.strip():
            exp = _validate_seat_syntax(explicit_arg, source=explicit_arg_name)
            if exp != anchor:
                raise BusAuthConfigError(
                    "anchor_signal_mismatch",
                    f"{explicit_arg_name}={exp!r} disagrees with AGENT_BUS_SERVICE_PRINCIPAL={anchor!r}",
                )
        return anchor

    if principal_kind != "seat":
        raise BusAuthConfigError(
            "invalid_principal_kind", f"unsupported principal_kind {principal_kind!r}"
        )

    signals: list[tuple[str, str]] = []
    raw_env_anchor = (env_map.get("AGENT_BUS_SEAT") or "").strip()
    env_anchor: str | None = None
    if raw_env_anchor:
        env_anchor = _validate_seat_syntax(
            raw_env_anchor, source="env:AGENT_BUS_SEAT"
        )
        signals.append(("env:AGENT_BUS_SEAT", env_anchor))

    cwd_env_file = find_worktree_env_local(cur_dir)
    cwd_seat: str | None = None
    if cwd_env_file is not None:
        raw_cwd = read_env_local_seat(cwd_env_file)
        if raw_cwd:
            cwd_seat = _validate_seat_syntax(
                raw_cwd, source=f"cwd:.env.local({cwd_env_file})"
            )
            signals.append((f"cwd:.env.local({cwd_env_file})", cwd_seat))

    resolved: str | None
    if require_session_anchor:
        if env_anchor is None:
            raise BusAuthConfigError(
                "missing_session_anchor",
                "AGENT_BUS_SEAT is unset in process environment; "
                "mutating/body-reading seat clients require a launcher-exported session anchor",
            )
        resolved = env_anchor
    else:
        if env_anchor is None and cwd_seat is None:
            raise BusAuthConfigError(
                "missing_ambient_anchor",
                "neither AGENT_BUS_SEAT env nor a worktree-root-bounded .env.local is present",
            )
        resolved = env_anchor if env_anchor is not None else cwd_seat
        assert resolved is not None

    if script_path is not None:
        script_env_file = find_worktree_env_local(Path(script_path))
        if script_env_file is not None:
            raw_script = read_env_local_seat(script_env_file)
            if raw_script:
                script_seat = _validate_seat_syntax(
                    raw_script, source=f"script:.env.local({script_env_file})"
                )
                signals.append((f"script:.env.local({script_env_file})", script_seat))

    if explicit_arg and explicit_arg.strip():
        exp_clean = _validate_seat_syntax(explicit_arg, source=explicit_arg_name)
        if not (allow_broadcast_explicit and exp_clean in BROADCAST_INBOXES):
            signals.append((explicit_arg_name, exp_clean))

    disagreements = [(src, val) for src, val in signals if val != resolved]
    if disagreements:
        summary = ", ".join(f"{src}={val!r}" for src, val in signals)
        raise BusAuthConfigError(
            "anchor_signal_mismatch",
            f"identity signals disagree (anchor={resolved!r}): {summary}",
        )
    return resolved


class _ACL_SIZE_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("AceCount", ctypes.c_uint32),
        ("AclBytesInUse", ctypes.c_uint32),
        ("AclBytesFree", ctypes.c_uint32),
    ]


class _ACE_HEADER(ctypes.Structure):
    _fields_ = [
        ("AceType", ctypes.c_uint8),
        ("AceFlags", ctypes.c_uint8),
        ("AceSize", ctypes.c_uint16),
    ]


class _SID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("Sid", ctypes.c_void_p),
        ("Attributes", ctypes.c_uint32),
    ]


class _SECURITY_ATTRIBUTES(ctypes.Structure):
    _fields_ = [
        ("nLength", ctypes.c_uint32),
        ("lpSecurityDescriptor", ctypes.c_void_p),
        ("bInheritHandle", ctypes.c_int),
    ]


_WIN_DLLS: tuple[Any, Any] | None = None


def _get_win_dlls() -> tuple[Any, Any]:
    """Create private kernel32/advapi32 WinDLL handles (never mutating global windll)."""
    global _WIN_DLLS
    if sys.platform != "win32":
        raise BusAuthConfigError("token_acl_unreadable", "Windows ACL support required")
    if _WIN_DLLS is not None:
        return _WIN_DLLS
    kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

    kernel32.GetFileAttributesW.argtypes = [ctypes.c_wchar_p]
    kernel32.GetFileAttributesW.restype = ctypes.c_uint32
    kernel32.GetCurrentProcess.argtypes = []
    kernel32.GetCurrentProcess.restype = ctypes.c_void_p
    kernel32.CreateFileW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.POINTER(_SECURITY_ATTRIBUTES),
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.c_void_p,
    ]
    kernel32.CreateFileW.restype = ctypes.c_void_p
    kernel32.CreateDirectoryW.argtypes = [ctypes.c_wchar_p, ctypes.POINTER(_SECURITY_ATTRIBUTES)]
    kernel32.CreateDirectoryW.restype = ctypes.c_int
    kernel32.GetFileInformationByHandle.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    kernel32.GetFileInformationByHandle.restype = ctypes.c_int
    kernel32.ReplaceFileW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_wchar_p,
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    kernel32.ReplaceFileW.restype = ctypes.c_int
    kernel32.CloseHandle.argtypes = [ctypes.c_void_p]
    kernel32.CloseHandle.restype = ctypes.c_int
    kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    kernel32.LocalFree.restype = ctypes.c_void_p

    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_uint32),
    ]
    advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = ctypes.c_int

    advapi32.GetNamedSecurityInfoW.argtypes = [
        ctypes.c_wchar_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.GetNamedSecurityInfoW.restype = ctypes.c_uint32
    advapi32.GetSecurityDescriptorControl.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_uint16),
        ctypes.POINTER(ctypes.c_uint32),
    ]
    advapi32.GetSecurityDescriptorControl.restype = ctypes.c_int
    advapi32.GetAclInformation.argtypes = [
        ctypes.c_void_p,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_uint32,
    ]
    advapi32.GetAclInformation.restype = ctypes.c_int
    advapi32.GetAce.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.GetAce.restype = ctypes.c_int
    advapi32.IsWellKnownSid.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
    advapi32.IsWellKnownSid.restype = ctypes.c_int
    advapi32.EqualSid.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
    advapi32.EqualSid.restype = ctypes.c_int
    advapi32.OpenProcessToken.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_void_p),
    ]
    advapi32.OpenProcessToken.restype = ctypes.c_int
    advapi32.GetTokenInformation.argtypes = [
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.c_void_p,
        ctypes.c_uint32,
        ctypes.POINTER(ctypes.c_uint32),
    ]
    advapi32.GetTokenInformation.restype = ctypes.c_int
    advapi32.ConvertSidToStringSidW.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(ctypes.c_wchar_p),
    ]
    advapi32.ConvertSidToStringSidW.restype = ctypes.c_int

    _WIN_DLLS = (kernel32, advapi32)
    return _WIN_DLLS


def _win_last_error() -> int:
    if sys.platform != "win32":
        raise BusAuthConfigError("token_acl_unreadable", "Windows ACL support required")
    return ctypes.get_last_error()


def current_user_sid_string() -> str:
    """Return the Windows SID string (e.g. ``S-1-5-21-...``) of the current process user."""
    kernel32, advapi32 = _get_win_dlls()
    _buf, user_sid = _current_process_user_sid_buffer()
    p_str = ctypes.c_wchar_p()
    if not advapi32.ConvertSidToStringSidW(user_sid, ctypes.byref(p_str)):
        raise BusAuthConfigError(
            "token_acl_unreadable",
            f"ConvertSidToStringSidW failed (winerr={_win_last_error()})",
        )
    try:
        sid_text = p_str.value or ""
        if not sid_text.startswith("S-"):
            raise BusAuthConfigError(
                "token_acl_unreadable",
                "ConvertSidToStringSidW returned an invalid SID string",
            )
        return sid_text
    finally:
        if p_str.value is not None:
            kernel32.LocalFree(ctypes.cast(p_str, ctypes.c_void_p))


def _windows_icacls_exe() -> str:
    sys_root = os.environ.get("SYSTEMROOT", r"C:\Windows")
    candidate = Path(sys_root) / "System32" / "icacls.exe"
    return str(candidate) if candidate.is_file() else "icacls.exe"


def protect_windows_path(path: Path, *, is_dir: bool = False) -> None:
    """Apply SE_DACL_PROTECTED + strict allowlist (current user, SYSTEM, Administrators)."""
    if os.name != "nt":
        return
    anchored = _anchor_token_path(Path(path))
    _check_no_reparse_ancestors(anchored)
    user_sid = current_user_sid_string()
    inherit = "(OI)(CI)" if is_dir else ""
    grants = [
        f"*{user_sid}:{inherit}F",
        f"*S-1-5-18:{inherit}F",
        f"*S-1-5-32-544:{inherit}F",
    ]
    # /grant:r replaces only the ACEs of the SIDs it names, so an explicit ACE for any other
    # SID survives and _verify_windows_dacl rejects it. CPython's Windows mkdir(mode=0o700)
    # (3.11.10+, 3.12.4+, 3.13+) writes an explicit OWNER RIGHTS (S-1-3-4) ACE; remove it.
    # Removing an ACE only narrows access.
    proc = subprocess.run(
        [
            _windows_icacls_exe(),
            str(anchored),
            "/inheritance:r",
            "/remove:g",
            f"*{_OWNER_RIGHTS_SID}",
            "/grant:r",
            *grants,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        raise PermissionError(
            f"failed to set protected Windows DACL on {anchored} (rc={proc.returncode})"
        )
    _verify_windows_dacl(anchored)


def create_private_empty_file_windows(path: Path) -> bool:
    """Atomically create a new empty file with SE_DACL_PROTECTED on Windows.

    Uses ``CreateFileW(..., CREATE_NEW | FILE_FLAG_OPEN_REPARSE_POINT)`` with an
    explicit ``SECURITY_ATTRIBUTES`` SDDL granting Full Control only to SYSTEM,
    Administrators, and the current user SID (zero inherited-ACL window).
    Returns ``True`` if created, ``False`` if the path already exists.
    """
    if sys.platform != "win32":
        return False
    anchored = _anchor_token_path(Path(path))
    _check_no_reparse_ancestors(anchored.parent)
    kernel32, advapi32 = _get_win_dlls()
    user_sid = current_user_sid_string()
    sddl = f"D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FA;;;{user_sid})"
    sd = ctypes.c_void_p()
    # SDDL_REVISION_1 = 1
    if not advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl, 1, ctypes.byref(sd), None
    ):
        err = ctypes.get_last_error()
        raise PermissionError(
            f"failed to construct protected Windows security descriptor for {anchored} (err={err})"
        )
    try:
        sa = _SECURITY_ATTRIBUTES(
            nLength=ctypes.sizeof(_SECURITY_ATTRIBUTES),
            lpSecurityDescriptor=sd.value,
            bInheritHandle=0,
        )
        generic_write = 0x40000000
        create_new = 1
        file_attribute_normal = 0x80
        file_flag_open_reparse_point = 0x00200000
        invalid_handle_value = ctypes.c_void_p(-1).value
        handle = kernel32.CreateFileW(
            str(anchored),
            generic_write,
            0,
            ctypes.byref(sa),
            create_new,
            file_attribute_normal | file_flag_open_reparse_point,
            None,
        )
        if handle == invalid_handle_value:
            err = ctypes.get_last_error()
            if err == 80:  # ERROR_FILE_EXISTS
                return False
            raise ctypes.WinError(err)
        kernel32.CloseHandle(handle)
    finally:
        if sd.value:
            kernel32.LocalFree(sd)
    _verify_windows_dacl(anchored)
    return True


def verify_windows_owner(path: Path) -> None:
    """Verify the Windows object owner SID is current user, SYSTEM, or Administrators."""
    if os.name != "nt":
        return
    anchored = _anchor_token_path(Path(path))
    _check_no_reparse_ancestors(anchored)
    kernel32, advapi32 = _get_win_dlls()
    _user_buf, current_user_sid = _current_process_user_sid_buffer()
    p_owner = ctypes.c_void_p()
    p_sd = ctypes.c_void_p()
    err = advapi32.GetNamedSecurityInfoW(
        str(anchored),
        _SE_FILE_OBJECT,
        _OWNER_SECURITY_INFORMATION,
        ctypes.byref(p_owner),
        None,
        None,
        None,
        ctypes.byref(p_sd),
    )
    if err != 0:
        raise BusAuthConfigError(
            "token_acl_unreadable",
            f"GetNamedSecurityInfoW(owner) failed for {anchored} (winerr={err})",
        )
    try:
        if not p_owner.value:
            raise BusAuthConfigError(
                "token_acl_unreadable",
                f"{anchored} has no owner SID",
            )
        owner_ok = (
            bool(advapi32.EqualSid(p_owner, current_user_sid))
            or bool(advapi32.IsWellKnownSid(p_owner, _WIN_LOCAL_SYSTEM_SID))
            or bool(advapi32.IsWellKnownSid(p_owner, _WIN_BUILTIN_ADMINISTRATORS_SID))
        )
        if not owner_ok:
            raise BusAuthConfigError(
                "token_owner_mismatch",
                f"{anchored} is owned by a non-allowlisted Windows SID",
            )
    finally:
        if p_sd.value:
            kernel32.LocalFree(p_sd)


def verify_windows_protected_path(path: Path, *, check_parent: bool = True) -> None:
    """Verify non-reparse + protected strict Windows DACL on path (and optionally parent)."""
    anchored = _anchor_token_path(Path(path))
    _check_no_reparse_ancestors(anchored)
    _verify_windows_dacl(anchored)
    if check_parent:
        _verify_parent_dir_acl(anchored.parent)


def _current_process_user_sid_buffer() -> tuple[Any, ctypes.c_void_p]:
    """Return ``(backing_buffer, sid_void_p)`` for the current process token user."""
    kernel32, advapi32 = _get_win_dlls()
    h_tok = ctypes.c_void_p()
    if not advapi32.OpenProcessToken(
        kernel32.GetCurrentProcess(), _TOKEN_QUERY, ctypes.byref(h_tok)
    ):
        raise BusAuthConfigError(
            "token_acl_unreadable",
            f"OpenProcessToken failed (winerr={_win_last_error()})",
        )
    try:
        needed = ctypes.c_uint32(0)
        advapi32.GetTokenInformation(
            h_tok, _TOKEN_USER_INFO_CLASS, None, 0, ctypes.byref(needed)
        )
        if needed.value == 0:
            raise BusAuthConfigError(
                "token_acl_unreadable",
                f"GetTokenInformation size query failed (winerr={_win_last_error()})",
            )
        buf = ctypes.create_string_buffer(needed.value)
        if not advapi32.GetTokenInformation(
            h_tok, _TOKEN_USER_INFO_CLASS, buf, needed.value, ctypes.byref(needed)
        ):
            raise BusAuthConfigError(
                "token_acl_unreadable",
                f"GetTokenInformation failed (winerr={_win_last_error()})",
            )
        tok_user = _SID_AND_ATTRIBUTES.from_buffer(buf)
        return buf, ctypes.c_void_p(tok_user.Sid)
    finally:
        if h_tok.value:
            kernel32.CloseHandle(h_tok)


def _anchor_token_path(token_path: Path, *, cwd: Path | None = None) -> Path:
    """Reject ``..`` traversal and anchor relative paths without resolving symlinks."""
    if ".." in token_path.parts:
        raise BusAuthConfigError(
            "token_path_traversal",
            f"token path must not contain '..' traversal segments: {token_path}",
        )
    if token_path.is_absolute():
        return token_path
    base = Path.cwd() if cwd is None else Path(cwd)
    return base / token_path


def _check_no_reparse_ancestors(target: Path) -> None:
    """Reject symlinks, junctions, or reparse points on target or any ancestor."""
    kernel32 = _get_win_dlls()[0] if os.name == "nt" else None
    cur = target
    seen: set[str] = set()
    is_target = True
    while True:
        key = str(cur)
        if key in seen:
            break
        seen.add(key)
        if os.path.islink(key):
            raise BusAuthConfigError(
                "token_reparse_or_symlink", f"symlink refused at {key}"
            )
        if sys.platform == "win32":
            assert kernel32 is not None
            attrs = int(kernel32.GetFileAttributesW(key))
            if attrs == _INVALID_FILE_ATTRIBUTES:
                if not is_target:
                    raise BusAuthConfigError(
                        "token_path_unreadable",
                        f"cannot inspect ancestor attributes at {key} (winerr={_win_last_error()})",
                    )
            elif attrs & _FILE_ATTRIBUTE_REPARSE_POINT:
                raise BusAuthConfigError(
                    "token_reparse_or_symlink",
                    f"Windows reparse point refused at {key}",
                )
        parent = cur.parent
        if parent == cur:
            break
        cur = parent
        is_target = False


def _verify_windows_dacl(path: Path, *, require_protected: bool = True) -> None:
    """Verify SE_DACL_PRESENT + SE_DACL_PROTECTED + strict SID allowlist.

    Allowlist: current process token user SID, ``SYSTEM`` (S-1-5-18), and
    ``BUILTIN\\Administrators`` (S-1-5-32-544). Any other ``ACCESS_ALLOWED*``
    ACE (including ``Everyone``, ``BUILTIN\\Users``, ``Authenticated Users``,
    ``ALL APPLICATION PACKAGES``, ``Guests``, other user/seat SIDs, or
    callback/object allow ACEs) is rejected fail-closed.
    """
    kernel32, advapi32 = _get_win_dlls()
    _user_buf, current_user_sid = _current_process_user_sid_buffer()

    p_owner = ctypes.c_void_p()
    p_dacl = ctypes.c_void_p()
    p_sd = ctypes.c_void_p()
    err = advapi32.GetNamedSecurityInfoW(
        str(path),
        _SE_FILE_OBJECT,
        _OWNER_SECURITY_INFORMATION | _DACL_SECURITY_INFORMATION,
        ctypes.byref(p_owner),
        None,
        ctypes.byref(p_dacl),
        None,
        ctypes.byref(p_sd),
    )
    if err != 0:
        raise BusAuthConfigError(
            "token_acl_unreadable",
            f"GetNamedSecurityInfoW failed for {path} (winerr={err})",
        )
    try:
        if not p_owner.value:
            raise BusAuthConfigError(
                "token_acl_unreadable",
                f"{path} has no owner SID",
            )
        owner_ok = (
            bool(advapi32.EqualSid(p_owner, current_user_sid))
            or bool(advapi32.IsWellKnownSid(p_owner, _WIN_LOCAL_SYSTEM_SID))
            or bool(advapi32.IsWellKnownSid(p_owner, _WIN_BUILTIN_ADMINISTRATORS_SID))
        )
        if not owner_ok:
            raise BusAuthConfigError(
                "token_owner_mismatch",
                f"{path} is owned by a non-allowlisted Windows SID",
            )
        control = ctypes.c_uint16(0)
        revision = ctypes.c_uint32(0)
        if not advapi32.GetSecurityDescriptorControl(
            p_sd, ctypes.byref(control), ctypes.byref(revision)
        ):
            raise BusAuthConfigError(
                "token_acl_unreadable",
                f"GetSecurityDescriptorControl failed for {path}",
            )
        if not (control.value & _SE_DACL_PRESENT):
            raise BusAuthConfigError(
                "token_acl_null_dacl",
                f"{path} has no DACL present (grants full access to Everyone)",
            )
        if require_protected and not (control.value & _SE_DACL_PROTECTED):
            raise BusAuthConfigError(
                "token_acl_inherited",
                f"{path} does not have SE_DACL_PROTECTED (ACL inheritance must be disabled)",
            )
        if not p_dacl.value:
            raise BusAuthConfigError(
                "token_acl_null_dacl",
                f"{path} has a NULL DACL (grants full access to Everyone)",
            )
        info = _ACL_SIZE_INFORMATION()
        if not advapi32.GetAclInformation(
            p_dacl,
            ctypes.byref(info),
            ctypes.sizeof(info),
            _ACL_SIZE_INFORMATION_CLASS,
        ):
            raise BusAuthConfigError(
                "token_acl_unreadable", f"GetAclInformation failed for {path}"
            )
        for idx in range(info.AceCount):
            p_ace = ctypes.c_void_p()
            if not advapi32.GetAce(p_dacl, idx, ctypes.byref(p_ace)) or p_ace.value is None:
                raise BusAuthConfigError(
                    "token_acl_unreadable", f"GetAce({idx}) failed for {path}"
                )
            hdr = _ACE_HEADER.from_address(p_ace.value)
            if hdr.AceType not in _ALLOW_ACE_TYPES:
                continue
            if hdr.AceType != _ACCESS_ALLOWED_ACE_TYPE:
                raise BusAuthConfigError(
                    "token_acl_too_broad",
                    f"{path} contains unsupported allow ACE type {hdr.AceType}",
                )
 # ACCESS_ALLOWED_ACE layout: ACE_HEADER (4B) + ACCESS_MASK (4B) + SidStart
            p_sid = ctypes.c_void_p(p_ace.value + 8)
            allowed = (
                bool(advapi32.EqualSid(p_sid, current_user_sid))
                or bool(advapi32.IsWellKnownSid(p_sid, _WIN_LOCAL_SYSTEM_SID))
                or bool(advapi32.IsWellKnownSid(p_sid, _WIN_BUILTIN_ADMINISTRATORS_SID))
            )
            if not allowed:
                raise BusAuthConfigError(
                    "token_acl_too_broad",
                    f"{path} grants access to non-allowlisted Windows SID (ACE #{idx})",
                )
    finally:
        if p_sd.value:
            kernel32.LocalFree(p_sd)


def _verify_parent_dir_acl(parent: Path) -> None:
    """Verify immediate seat/service credential directory is also protected."""
    if os.name == "nt":
        _verify_windows_dacl(parent)
    else:
        try:
            st = os.lstat(parent)
        except OSError as exc:
            raise BusAuthConfigError(
                "token_acl_unreadable", f"cannot stat parent dir {parent}: {exc}"
            ) from exc
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise BusAuthConfigError(
                "token_reparse_or_symlink", f"parent {parent} is not a regular dir"
            )
        if st.st_mode & 0o077:
            raise BusAuthConfigError(
                "token_parent_mode_too_broad",
                f"parent dir {parent} mode {oct(stat.S_IMODE(st.st_mode))} permits group/other access (require 0700)",
            )


def verify_protected_file(
    path: Path,
    *,
    max_bytes: int = MAX_TOKEN_FILE_BYTES,
    check_acl: bool = True,
    check_parent_acl: bool = True,
) -> None:
    """Enforce non-reparse, regular file, size cap, and OS ACL/mode protection."""
    anchored = _anchor_token_path(Path(path))
    _check_no_reparse_ancestors(anchored)
    try:
        st = os.lstat(anchored)
    except OSError as exc:
        raise BusAuthConfigError(
            "token_file_missing", f"cannot stat {anchored}: {exc}"
        ) from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise BusAuthConfigError(
            "token_not_regular_file", f"{anchored} is not a regular file"
        )
    if st.st_size <= 0 or st.st_size > max_bytes:
        raise BusAuthConfigError(
            "token_size_invalid",
            f"{anchored} size {st.st_size} bytes outside (0, {max_bytes}]",
        )
    if not check_acl:
        return
    if os.name == "nt":
        _verify_windows_dacl(anchored)
    else:
        if st.st_mode & 0o077:
            raise BusAuthConfigError(
                "token_mode_too_broad",
                f"{anchored} mode {oct(stat.S_IMODE(st.st_mode))} permits group/other access (require 0600)",
            )
    if check_parent_acl:
        _verify_parent_dir_acl(anchored.parent)


def _read_protected_text(
    path: Path,
    *,
    max_bytes: int,
    check_acl: bool,
    check_parent_acl: bool,
) -> str:
    """Read a protected credential/sidecar file avoiding POSIX stat-then-open TOCTOU."""
    anchored = _anchor_token_path(Path(path))
    _check_no_reparse_ancestors(anchored)
    if check_acl and check_parent_acl:
        _verify_parent_dir_acl(anchored.parent)

    if os.name != "nt":
        flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
        )
        try:
            fd = os.open(str(anchored), flags)
        except FileNotFoundError as exc:
            raise BusAuthConfigError(
                "token_file_missing", f"cannot open {anchored}: {exc}"
            ) from exc
        except OSError as exc:
            raise BusAuthConfigError(
                "token_reparse_or_symlink"
                if getattr(exc, "errno", None) == getattr(errno, "ELOOP", 40)
                else "token_unreadable",
                f"cannot safely open {anchored}: {exc}",
            ) from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise BusAuthConfigError(
                    "token_not_regular_file", f"{anchored} is not a regular file"
                )
            if st.st_size <= 0 or st.st_size > max_bytes:
                raise BusAuthConfigError(
                    "token_size_invalid",
                    f"{anchored} size {st.st_size} bytes outside (0, {max_bytes}]",
                )
            if check_acl and (st.st_mode & 0o077):
                raise BusAuthConfigError(
                    "token_mode_too_broad",
                    f"{anchored} mode {oct(stat.S_IMODE(st.st_mode))} permits group/other access (require 0600)",
                )
            chunks: list[bytes] = []
            total = 0
            while total <= max_bytes:
                chunk = os.read(fd, max_bytes + 1 - total)
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
            raw = b"".join(chunks)
        finally:
            os.close(fd)
        if not raw or len(raw) > max_bytes:
            raise BusAuthConfigError(
                "token_size_invalid",
                f"{anchored} read size {len(raw)} bytes outside (0, {max_bytes}]",
            )
        try:
            return raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise BusAuthConfigError(
                "token_unreadable", f"{anchored} is not valid UTF-8: {exc}"
            ) from exc

 # Windows path: non-reparse + lstat + DACL + bounded read.
    verify_protected_file(
        anchored,
        max_bytes=max_bytes,
        check_acl=check_acl,
        check_parent_acl=False,
    )
    try:
        with open(anchored, "rb") as fh:
            raw = fh.read(max_bytes + 1)
    except OSError as exc:
        raise BusAuthConfigError(
            "token_unreadable", f"cannot read {anchored}: {exc}"
        ) from exc
    if not raw or len(raw) > max_bytes:
        raise BusAuthConfigError(
            "token_size_invalid",
            f"{anchored} read size {len(raw)} bytes outside (0, {max_bytes}]",
        )
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise BusAuthConfigError(
            "token_unreadable", f"{anchored} is not valid UTF-8: {exc}"
        ) from exc


def _sidecar_path_for(token_path: Path) -> Path:
    stem = token_path.stem
    if stem == "seat":
        return token_path.with_name("seat.json")
    return token_path.with_name(f"{stem}.seat.json")


def _default_token_path(
    auth_root: Path, *, principal_kind: str, seat: str, role: str
) -> Path:
    if principal_kind == "service":
        return auth_root / "services" / seat / "service.token"
    filename = {
        "seat": "seat.token",
        "interactive": "seat.token",
        "cli": "seat.token",
        "poller": "poller.token",
        "wake-controller": "wake.token",
    }.get(role, f"{role}.token")
    return auth_root / "seats" / seat / filename


def _check_path_segment_consistency(
    token_path: Path,
    *,
    resolved_seat: str,
    principal_kind: str,
    auth_root: Path | None = None,
) -> None:
    """Derived consistency check (NG-2): enforce exact <bucket>/<seat>/<file> inside auth_root."""
    root = (
        Path(auth_root)
        if auth_root is not None
        else (DEFAULT_AUTH_ROOT_WIN if os.name == "nt" else DEFAULT_AUTH_ROOT_POSIX)
    )
    anchored_root = _anchor_token_path(root)
    anchored_tok = _anchor_token_path(Path(token_path))
    if os.name == "nt":
        tok_parts = list(anchored_tok.parts)
        root_parts = list(anchored_root.parts)
        if len(tok_parts) < len(root_parts) or [
            p.lower() for p in tok_parts[: len(root_parts)]
        ] != [p.lower() for p in root_parts]:
            return
        rel_parts = tok_parts[len(root_parts) :]
    else:
        try:
            rel_parts = list(anchored_tok.relative_to(anchored_root).parts)
        except ValueError:
            return

    bucket = "services" if principal_kind == "service" else "seats"
    if len(rel_parts) != 3:
        raise BusAuthConfigError(
            "token_path_mismatch",
            f"token path under auth root {anchored_root} must match <bucket>/<seat>/<file>; got {anchored_tok}",
        )
    path_bucket = rel_parts[0].lower()
    path_seat = rel_parts[1]
    if path_bucket != bucket:
        raise BusAuthConfigError(
            "token_path_mismatch",
            f"token path bucket {path_bucket!r} disagrees with principal_kind {principal_kind!r}",
        )
    if path_seat != resolved_seat:
        raise BusAuthConfigError(
            "token_path_mismatch",
            f"token path seat {path_seat!r} disagrees with resolved seat {resolved_seat!r}",
        )


def _expected_sidecar_role(expected_role: str) -> str:
    if expected_role in ("interactive", "cli", "seat"):
        return "seat"
    return expected_role


def expected_server_roles_for(expected_role: str) -> frozenset[str]:
    """Map client expected_role to allowed server ``whoami().role`` values."""
    if expected_role in ("seat", "interactive", "cli"):
        return frozenset({"interactive", "cli"})
    return frozenset({expected_role})


def load_auth_credentials(
    *,
    component: str,
    expected_role: str | None = None,
    principal_kind: str = "seat",
    env: Mapping[str, str] | None = None,
    cwd: Path | None = None,
    script_path: Path | None = None,
    explicit_arg: str | None = None,
    explicit_arg_name: str = "--from",
    require_session_anchor: bool = True,
    allow_broadcast_explicit: bool = False,
    token_file_override: Path | None = None,
    auth_root: Path | None = None,
    check_acl: bool = True,
    check_parent_acl: bool = True,
    allow_legacy_shadow: bool | None = None,
    stderr_stream: Any = None,
) -> LoadedCredentials:
    """Resolve seat identity and load + validate bearer credentials (Tiers 1-3)."""
    env_map = os.environ if env is None else env
    eff_expected_role = (
        ("service" if principal_kind == "service" else "seat")
        if expected_role is None
        else expected_role
    )

    resolved_seat = resolve_seat_identity(
        env=env_map,
        cwd=cwd,
        script_path=script_path,
        explicit_arg=explicit_arg,
        explicit_arg_name=explicit_arg_name,
        principal_kind=principal_kind,
        require_session_anchor=require_session_anchor,
        allow_broadcast_explicit=allow_broadcast_explicit,
    )

    if not re.fullmatch(r"[A-Za-z0-9._-]{1,32}", component):
        raise BusAuthConfigError(
            "invalid_component", f"invalid component prefix {component!r}"
        )

    root = (
        Path(auth_root)
        if auth_root is not None
        else (
            Path(env_map["AGENT_BUS_AUTH_ROOT"])
            if env_map.get("AGENT_BUS_AUTH_ROOT")
            else (DEFAULT_AUTH_ROOT_WIN if os.name == "nt" else DEFAULT_AUTH_ROOT_POSIX)
        )
    )

    env_token_file = (env_map.get("AGENT_BUS_TOKEN_FILE") or "").strip()
    require_token = _parse_require_token_flag(env_map.get("AGENT_BUS_REQUIRE_TOKEN"))

    explicit_token_configured = token_file_override is not None or bool(env_token_file)
    if token_file_override is not None:
        raw_token_path = Path(token_file_override)
    elif env_token_file:
        raw_token_path = Path(env_token_file)
    else:
        raw_token_path = _default_token_path(
            root,
            principal_kind=principal_kind,
            seat=resolved_seat,
            role=eff_expected_role,
        )

    token_path = _anchor_token_path(raw_token_path, cwd=cwd)
    anchored_root = _anchor_token_path(root, cwd=cwd)

    # Path consistency runs before existence check so cross-seat paths fail clearly.
    _check_path_segment_consistency(
        token_path,
        resolved_seat=resolved_seat,
        principal_kind=principal_kind,
        auth_root=anchored_root,
    )

 # R4-3: set-but-missing AGENT_BUS_TOKEN_FILE ALWAYS fails closed.
 # Use os.lstat so broken symlinks / Windows reparse points fail closed too.
    legacy_allowed = (
        (principal_kind == "seat")
        if allow_legacy_shadow is None
        else bool(allow_legacy_shadow)
    )
    token_missing = False
    try:
        os.lstat(token_path)
    except FileNotFoundError:
        token_missing = True
    except OSError as exc:
        raise BusAuthConfigError(
            "token_unreadable", f"cannot stat {token_path}: {exc}"
        ) from exc

    if token_missing:
        if explicit_token_configured or require_token or not legacy_allowed:
            raise BusAuthConfigError(
                "token_file_missing",
                f"configured/required token file does not exist: {token_path}",
            )
        warn_out = sys.stderr if stderr_stream is None else stderr_stream
        print(
            f"[bus-auth] WARNING: no token file at {token_path}; using Stage-2 legacy "
            f"unauthenticated shadow mode for seat={resolved_seat}",
            file=warn_out,
        )
        return LoadedCredentials(
            seat=resolved_seat,
            principal_kind=principal_kind,
            expected_role=eff_expected_role,
            token=None,
            key_id=None,
            token_path=None,
            sidecar_path=None,
            client_instance_id=f"{component}_legacy:{os.getpid()}",
            legacy_shadow=True,
            token_sha256=None,
            sidecar_sha256=None,
        )

    raw_token = _read_protected_text(
        token_path,
        max_bytes=MAX_TOKEN_FILE_BYTES,
        check_acl=check_acl,
        check_parent_acl=check_parent_acl,
    ).strip()
    m = TOKEN_RE.fullmatch(raw_token)
    if not m:
        raise BusAuthConfigError(
            "token_format_invalid",
            f"token file {token_path} does not match agentbus_<kid>.<secret> format",
        )
    kid = m.group(1)

    sidecar_path = _sidecar_path_for(token_path)
    sidecar_text = _read_protected_text(
        sidecar_path,
        max_bytes=MAX_SIDECAR_BYTES,
        check_acl=check_acl,
        check_parent_acl=check_parent_acl,
    )
    try:
        sidecar = json.loads(sidecar_text)
    except ValueError as exc:
        raise BusAuthConfigError(
            "sidecar_invalid", f"cannot parse sidecar {sidecar_path}: {exc}"
        ) from exc
    if not isinstance(sidecar, dict):
        raise BusAuthConfigError(
            "sidecar_invalid", f"sidecar {sidecar_path} not object"
        )

    sidecar_seat = sidecar.get("seat")
    sidecar_role = sidecar.get("role")
    sidecar_kid = sidecar.get("kid")
    want_role = _expected_sidecar_role(eff_expected_role)
    if sidecar_seat != resolved_seat:
        raise BusAuthConfigError(
            "sidecar_seat_mismatch",
            f"sidecar seat {sidecar_seat!r} disagrees with resolved seat {resolved_seat!r}",
        )
    if sidecar_role != want_role:
        raise BusAuthConfigError(
            "sidecar_role_mismatch",
            f"sidecar role {sidecar_role!r} disagrees with expected role {want_role!r}",
        )
    if sidecar_kid != kid:
        raise BusAuthConfigError(
            "sidecar_kid_mismatch",
            f"sidecar kid {sidecar_kid!r} disagrees with token kid {kid!r}",
        )

    return LoadedCredentials(
        seat=resolved_seat,
        principal_kind=principal_kind,
        expected_role=eff_expected_role,
        token=raw_token,
        key_id=kid,
        token_path=token_path,
        sidecar_path=sidecar_path,
        client_instance_id=f"{component}:{os.getpid()}",
        legacy_shadow=False,
        token_sha256=hashlib.sha256(raw_token.encode("utf-8")).hexdigest(),
        sidecar_sha256=hashlib.sha256(sidecar_text.encode("utf-8")).hexdigest(),
    )


def verify_whoami_response(
    resp: Mapping[str, Any],
    *,
    expected_seat: str,
    expected_key_id: str | None = None,
    expected_role: str | None = None,
    expected_roles: frozenset[str] | None = None,
) -> None:
    """Verify server-attested ``whoami()`` agrees with local resolved seat/kid/role."""
    if not isinstance(resp, Mapping) or resp.get("ok") is not True:
        err = resp.get("error") if isinstance(resp, Mapping) else type(resp).__name__
        raise BusAuthConfigError("whoami_failed", f"whoami failed: {err}")
    if resp.get("seat") != expected_seat:
        raise BusAuthConfigError(
            "whoami_seat_mismatch",
            f"server whoami seat {resp.get('seat')!r} != resolved seat {expected_seat!r}",
        )
    if expected_key_id is not None and resp.get("key_id") != expected_key_id:
        raise BusAuthConfigError(
            "whoami_kid_mismatch",
            f"server whoami key_id {resp.get('key_id')!r} != local key_id {expected_key_id!r}",
        )
    role = resp.get("role")
    if expected_role is not None and (
        not isinstance(role, str) or role != expected_role
    ):
        raise BusAuthConfigError(
            "whoami_role_mismatch",
            f"server whoami role {role!r} != expected role {expected_role!r}",
        )
    if expected_roles is not None and (
        not isinstance(role, str) or role not in expected_roles
    ):
        raise BusAuthConfigError(
            "whoami_role_mismatch",
            f"server whoami role {role!r} not in {sorted(expected_roles)}",
        )


_Stamp = tuple[int, int, int, int, int]


class ReloadableAuthSession:
    """Long-lived client auth holder enforcing re-``whoami()`` on every reload (NG-5)."""

    def __init__(
        self,
        loader: Callable[[], LoadedCredentials],
        whoami_fn: Callable[[LoadedCredentials], Mapping[str, Any]],
    ) -> None:
        self._loader = loader
        self._whoami_fn = whoami_fn
        self._creds: LoadedCredentials | None = None
        self._file_stamp: tuple[_Stamp | None, _Stamp | None] | None = None
        self._whoami_verified_sig: tuple[str | None, str | None] | None = None

    def _path_stamp(self, path: Path | None) -> _Stamp | None:
        if path is None:
            return None
        st = os.lstat(path)
        if stat.S_ISLNK(st.st_mode):
            raise BusAuthConfigError(
                "token_reparse_or_symlink", f"symlink refused at {path}"
            )
        return (st.st_ino, st.st_mtime_ns, st.st_ctime_ns, st.st_size, st.st_mode)

    def _current_stamp(
        self, creds: LoadedCredentials
    ) -> tuple[_Stamp | None, _Stamp | None]:
        return (
            self._path_stamp(creds.token_path),
            self._path_stamp(creds.sidecar_path),
        )

    def _digest_file(self, path: Path, *, max_bytes: int, strip: bool) -> str:
        _check_no_reparse_ancestors(path)
        if os.name != "nt":
            flags = (
                os.O_RDONLY
                | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_NONBLOCK", 0)
            )
            try:
                fd = os.open(str(path), flags)
            except OSError as exc:
                raise BusAuthConfigError(
                    "token_reparse_or_symlink"
                    if getattr(exc, "errno", None) == getattr(errno, "ELOOP", 40)
                    else "token_unreadable",
                    f"cannot read {path} during reload check: {exc}",
                ) from exc
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise BusAuthConfigError(
                        "token_not_regular_file", f"{path} is not a regular file"
                    )
                chunks: list[bytes] = []
                total = 0
                while total <= max_bytes:
                    chunk = os.read(fd, max_bytes + 1 - total)
                    if not chunk:
                        break
                    chunks.append(chunk)
                    total += len(chunk)
                raw = b"".join(chunks)
            except OSError as exc:
                raise BusAuthConfigError(
                    "token_unreadable", f"cannot read {path} during reload check: {exc}"
                ) from exc
            finally:
                os.close(fd)
        else:
            try:
                with open(path, "rb") as fh:
                    raw = fh.read(max_bytes + 1)
            except OSError as exc:
                raise BusAuthConfigError(
                    "token_unreadable", f"cannot read {path} during reload check: {exc}"
                ) from exc
        if len(raw) > max_bytes:
            raise BusAuthConfigError(
                "token_size_invalid", f"{path} exceeds {max_bytes} bytes"
            )
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise BusAuthConfigError(
                "token_unreadable", f"{path} invalid UTF-8: {exc}"
            ) from exc
        if strip:
            text = text.strip()
        return hashlib.sha256(text.encode("utf-8")).hexdigest()

    def ensure_ready(self) -> LoadedCredentials:
        """Load or reload credentials and verify ``whoami()`` before any mutation."""
        need_load = (
            self._creds is None
            or self._creds.legacy_shadow
            or self._creds.token_path is None
        )
        if (
            not need_load
            and self._creds is not None
            and self._creds.token_path is not None
        ):
            try:
                cur_stamp = self._current_stamp(self._creds)
            except OSError as exc:
                raise BusAuthConfigError(
                    "token_file_missing",
                    f"token/sidecar file disappeared during session: {exc}",
                ) from exc
            if cur_stamp != self._file_stamp:
                need_load = True
            else:
                tok_digest = self._digest_file(
                    self._creds.token_path, max_bytes=MAX_TOKEN_FILE_BYTES, strip=True
                )
                sc_digest = (
                    self._digest_file(
                        self._creds.sidecar_path,
                        max_bytes=MAX_SIDECAR_BYTES,
                        strip=False,
                    )
                    if self._creds.sidecar_path is not None
                    else None
                )
                if (
                    tok_digest != self._creds.token_sha256
                    or sc_digest != self._creds.sidecar_sha256
                ):
                    need_load = True

        if need_load:
            creds = self._loader()
            if not creds.legacy_shadow:
                resp = self._whoami_fn(creds)
                verify_whoami_response(
                    resp,
                    expected_seat=creds.seat,
                    expected_key_id=creds.key_id,
                    expected_roles=expected_server_roles_for(creds.expected_role),
                )
                self._whoami_verified_sig = (creds.token_sha256, creds.sidecar_sha256)
            else:
                self._whoami_verified_sig = None
            self._creds = creds
            self._file_stamp = self._current_stamp(creds)
            return creds

        assert self._creds is not None
        cur_sig = (self._creds.token_sha256, self._creds.sidecar_sha256)
        if not self._creds.legacy_shadow and self._whoami_verified_sig != cur_sig:
            resp = self._whoami_fn(self._creds)
            verify_whoami_response(
                resp,
                expected_seat=self._creds.seat,
                expected_key_id=self._creds.key_id,
                expected_roles=expected_server_roles_for(self._creds.expected_role),
            )
            self._whoami_verified_sig = cur_sig
        return self._creds
