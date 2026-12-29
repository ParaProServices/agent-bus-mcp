# SPDX-License-Identifier: Apache-2.0
"""Cross-OS session tether, owner resolution, direct venv-safe launch, and bounded raw I/O."""

from __future__ import annotations

import ctypes
import errno
import fnmatch
import json
import math
import os
import re
import secrets
import signal
import subprocess
import sys
import threading
import time
from contextlib import ExitStack, contextmanager, suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal, TypedDict

from ._errors import Exit, ManagedError

ProcessState = Literal["live", "dead", "inaccessible"]

FORBIDDEN_HOPS: tuple[str, ...] = (
    "cmd",
    "cmd.exe",
    "powershell*",
    "pwsh*",
    "bash",
    "sh",
    "zsh",
    "dash",
    "fish",
    "uv",
    "uv.exe",
    "uvx",
    "uvx.exe",
    "python*",
    "py",
    "py.exe",
)
_SELF_UPDATER_RE = re.compile(r"\.[0-9]{10,}\.(?:old|bak|tmp)$")
_CANONICAL_BIRTH_RE = re.compile(r"^(?:0|[1-9][0-9]{0,31})$")
_PINNED_PENDING_IO: list[object] = []


class _WriteState(TypedDict):
    written: int
    err: int | None
    finished: float | None
    tid: int | None


@dataclass(frozen=True)
class WriteResult:
    ok: bool
    written: int
    err: int | None
    helper_alive: bool


@dataclass(frozen=True)
class ProcessInfo:
    pid: int
    ppid: int | None
    birth: int
    name: str
    principal: str


def normalize_basename(raw_name: str) -> str:
    """Normalize process executable basename, stripping self-updater rotation suffixes."""
    base = raw_name.replace("\\", "/").rsplit("/", 1)[-1].strip().lower()
    return _SELF_UPDATER_RE.sub("", base)


def is_forbidden_hop(raw_name: str) -> bool:
    norm = normalize_basename(raw_name)
    return any(fnmatch.fnmatch(norm, pat) for pat in FORBIDDEN_HOPS)


def parse_birth(birth: int | str) -> int:
    if type(birth) is int:
        if birth < 0:
            raise ValueError("negative birth")
        return birth
    if isinstance(birth, str) and _CANONICAL_BIRTH_RE.fullmatch(birth):
        return int(birth)
    raise ValueError("invalid process birth")


def resolve_direct_python(
    variant: Literal["python.exe", "pythonw.exe"] = "python.exe",
) -> tuple[str, dict[str, str]]:
    """Return (executable, extra_env) launching the real non-shim Python binary on Windows.

    Inside a Windows stdlib or uv venv, <venv>\\Scripts\\python[w].exe is a launcher shim
    whose CreateProcessW PID differs from the child Python PID. Launching sys._base_executable
    (or its pythonw.exe sibling) with __PYVENV_LAUNCHER__=<venv shim> preserves exact venv
    site-packages under -I while guaranteeing direct_create_pid == worker_ack_pid.
    """
    if os.name != "nt":
        return sys.executable, {}
    cur = Path(sys.executable)
    venv_exe = cur.with_name(variant) if cur.name.lower() in ("python.exe", "pythonw.exe") else cur
    if Path(sys.prefix).resolve() == Path(sys.base_prefix).resolve():
        return str(venv_exe), {}
    base = Path(getattr(sys, "_base_executable", sys.executable))
    base_exe = (
        base.with_name(variant) if base.name.lower() in ("python.exe", "pythonw.exe") else base
    )
    if not base_exe.exists():
        base_exe = base
    return str(base_exe), {"__PYVENV_LAUNCHER__": str(venv_exe)}


def current_principal() -> str:
    if sys.platform == "win32":
        from . import auth_client as acl

        return acl.current_user_sid_string()
    return str(os.geteuid())


# ---------------------------------------------------------------------------
# Platform process birth & inspection
# ---------------------------------------------------------------------------

def _linux_stat(pid: int) -> tuple[bytes, int, int, int, str] | None:
    """Return (state, ppid, pgrp, starttime_ticks, comm) for /proc/<pid>/stat."""
    raw = Path(f"/proc/{pid}/stat").read_bytes()
    lparen = raw.find(b"(")
    rparen = raw.rfind(b")")
    if lparen < 0 or rparen < 0:
        return None
    comm = raw[lparen + 1 : rparen].decode("utf-8", errors="replace")
    fields = raw[rparen + 1 :].split()
    if len(fields) <= 19:
        return None
    return fields[0], int(fields[1]), int(fields[2]), int(fields[19]), comm


def _linux_euid(pid: int) -> str | None:
    for line in (
        Path(f"/proc/{pid}/status").read_text(encoding="utf-8", errors="replace").splitlines()
    ):
        if line.startswith("Uid:"):
            parts = line.split()
            return parts[2] if len(parts) >= 3 else None
    return None


def _win_dll(name: str) -> Any:
    if sys.platform != "win32":
        raise ManagedError("tether_unsupported")
    return ctypes.WinDLL(name, use_last_error=True)


def _win_last_error() -> int:
    if sys.platform != "win32":
        raise ManagedError("tether_unsupported")
    return ctypes.get_last_error()


if os.name == "nt":
    from ctypes import wintypes

    _k32 = _win_dll("kernel32")
    _adv32 = _win_dll("advapi32")

    _PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    _SYNCHRONIZE = 0x00100000
    _TOKEN_QUERY = 0x0008
    _TOKEN_USER = 1
    _STILL_ACTIVE = 259
    _ERROR_INVALID_PARAMETER = 87
    _ERROR_ACCESS_DENIED = 5
    _ERROR_NOT_SUPPORTED = 50
    _ERROR_MORE_DATA = 234
    _ERROR_IO_PENDING = 997
    _ERROR_IO_INCOMPLETE = 996
    _ERROR_OPERATION_ABORTED = 995
    _ERROR_PIPE_CONNECTED = 535
    _ERROR_BROKEN_PIPE = 109
    _ERROR_HANDLE_EOF = 38
    _WAIT_OBJECT_0 = 0
    _WAIT_TIMEOUT = 258
    _CREATE_SUSPENDED = 0x00000004
    _CREATE_NO_WINDOW = 0x08000000
    _EXTENDED_STARTUPINFO_PRESENT = 0x00080000
    _CREATE_UNICODE_ENVIRONMENT = 0x00000400
    _PROC_THREAD_ATTRIBUTE_HANDLE_LIST = 0x00020002
    _PROC_THREAD_ATTRIBUTE_JOB_LIST = 0x0002000D
    _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
    _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000
    _JOB_OBJECT_BASIC_PROCESS_ID_LIST = 3
    _PIPE_ACCESS_INBOUND = 0x00000001
    _FILE_FLAG_OVERLAPPED = 0x40000000
    _FILE_FLAG_FIRST_PIPE_INSTANCE = 0x00080000
    _PIPE_REJECT_REMOTE_CLIENTS = 0x00000008
    _GENERIC_WRITE = 0x40000000
    _OPEN_EXISTING = 3
    _STD_OUTPUT_HANDLE = -11
    _STD_ERROR_HANDLE = -12
    _THREAD_TERMINATE = 0x0001
    _INVALID_HANDLE_VALUE = wintypes.HANDLE(-1).value
    _TH32CS_SNAPPROCESS = 0x00000002

    class _FILETIME(ctypes.Structure):
        _fields_ = [("dwLowDateTime", wintypes.DWORD), ("dwHighDateTime", wintypes.DWORD)]

    class _SECURITY_ATTRIBUTES(ctypes.Structure):
        _fields_ = [
            ("nLength", wintypes.DWORD),
            ("lpSecurityDescriptor", wintypes.LPVOID),
            ("bInheritHandle", wintypes.BOOL),
        ]

    class _OVERLAPPED(ctypes.Structure):
        _fields_ = [
            ("Internal", ctypes.c_size_t),
            ("InternalHigh", ctypes.c_size_t),
            ("Offset", wintypes.DWORD),
            ("OffsetHigh", wintypes.DWORD),
            ("hEvent", wintypes.HANDLE),
        ]

    class _STARTUPINFOW(ctypes.Structure):
        _fields_ = [
            ("cb", wintypes.DWORD),
            ("lpReserved", wintypes.LPWSTR),
            ("lpDesktop", wintypes.LPWSTR),
            ("lpTitle", wintypes.LPWSTR),
            ("dwX", wintypes.DWORD),
            ("dwY", wintypes.DWORD),
            ("dwXSize", wintypes.DWORD),
            ("dwYSize", wintypes.DWORD),
            ("dwXCountChars", wintypes.DWORD),
            ("dwYCountChars", wintypes.DWORD),
            ("dwFillAttribute", wintypes.DWORD),
            ("dwFlags", wintypes.DWORD),
            ("wShowWindow", wintypes.WORD),
            ("cbReserved2", wintypes.WORD),
            ("lpReserved2", ctypes.POINTER(ctypes.c_byte)),
            ("hStdInput", wintypes.HANDLE),
            ("hStdOutput", wintypes.HANDLE),
            ("hStdError", wintypes.HANDLE),
        ]

    class _STARTUPINFOEXW(ctypes.Structure):
        _fields_ = [("StartupInfo", _STARTUPINFOW), ("lpAttributeList", wintypes.LPVOID)]

    class _PROCESS_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("hProcess", wintypes.HANDLE),
            ("hThread", wintypes.HANDLE),
            ("dwProcessId", wintypes.DWORD),
            ("dwThreadId", wintypes.DWORD),
        ]

    class _JOB_BASIC_LIMIT(ctypes.Structure):
        _fields_ = [
            ("PerProcessUserTimeLimit", ctypes.c_int64),
            ("PerJobUserTimeLimit", ctypes.c_int64),
            ("LimitFlags", wintypes.DWORD),
            ("MinimumWorkingSetSize", ctypes.c_size_t),
            ("MaximumWorkingSetSize", ctypes.c_size_t),
            ("ActiveProcessLimit", wintypes.DWORD),
            ("Affinity", ctypes.c_size_t),
            ("PriorityClass", wintypes.DWORD),
            ("SchedulingClass", wintypes.DWORD),
        ]

    class _IO_COUNTERS(ctypes.Structure):
        _fields_ = [(n, ctypes.c_uint64) for n in ("a", "b", "c", "d", "e", "f")]

    class _JOB_EXTENDED_LIMIT(ctypes.Structure):
        _fields_ = [
            ("BasicLimitInformation", _JOB_BASIC_LIMIT),
            ("IoInfo", _IO_COUNTERS),
            ("ProcessMemoryLimit", ctypes.c_size_t),
            ("JobMemoryLimit", ctypes.c_size_t),
            ("PeakProcessMemoryUsed", ctypes.c_size_t),
            ("PeakJobMemoryUsed", ctypes.c_size_t),
        ]

    class _PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wintypes.DWORD),
            ("cntUsage", wintypes.DWORD),
            ("th32ProcessID", wintypes.DWORD),
            ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", wintypes.DWORD),
            ("cntThreads", wintypes.DWORD),
            ("th32ParentProcessID", wintypes.DWORD),
            ("pcPriClassBase", wintypes.LONG),
            ("dwFlags", wintypes.DWORD),
            ("szExeFile", wintypes.WCHAR * 260),
        ]

    _k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _k32.OpenProcess.restype = wintypes.HANDLE
    _k32.CloseHandle.argtypes = [wintypes.HANDLE]
    _k32.CloseHandle.restype = wintypes.BOOL
    _k32.GetProcessTimes.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(_FILETIME),
        ctypes.POINTER(_FILETIME),
        ctypes.POINTER(_FILETIME),
        ctypes.POINTER(_FILETIME),
    ]
    _k32.GetProcessTimes.restype = wintypes.BOOL
    _k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    _k32.GetExitCodeProcess.restype = wintypes.BOOL
    _k32.QueryFullProcessImageNameW.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        wintypes.LPWSTR,
        ctypes.POINTER(wintypes.DWORD),
    ]
    _k32.QueryFullProcessImageNameW.restype = wintypes.BOOL
    _k32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
    _k32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
    _k32.Process32FirstW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    _k32.Process32FirstW.restype = wintypes.BOOL
    _k32.Process32NextW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    _k32.Process32NextW.restype = wintypes.BOOL
    _k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    _k32.CreateJobObjectW.restype = wintypes.HANDLE
    _k32.SetInformationJobObject.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
    ]
    _k32.SetInformationJobObject.restype = wintypes.BOOL
    _k32.QueryInformationJobObject.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    _k32.QueryInformationJobObject.restype = wintypes.BOOL
    _k32.IsProcessInJob.argtypes = [wintypes.HANDLE, wintypes.HANDLE, ctypes.POINTER(wintypes.BOOL)]
    _k32.IsProcessInJob.restype = wintypes.BOOL
    _k32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
    _k32.TerminateJobObject.restype = wintypes.BOOL
    _k32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    _k32.TerminateProcess.restype = wintypes.BOOL
    _k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    _k32.WaitForSingleObject.restype = wintypes.DWORD
    _k32.WaitForMultipleObjects.argtypes = [
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
        wintypes.BOOL,
        wintypes.DWORD,
    ]
    _k32.WaitForMultipleObjects.restype = wintypes.DWORD
    _k32.CreateNamedPipeW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(_SECURITY_ATTRIBUTES),
    ]
    _k32.CreateNamedPipeW.restype = wintypes.HANDLE
    _k32.CreateFileW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(_SECURITY_ATTRIBUTES),
        wintypes.DWORD,
        wintypes.DWORD,
        wintypes.HANDLE,
    ]
    _k32.CreateFileW.restype = wintypes.HANDLE
    _k32.CreateEventW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
    _k32.CreateEventW.restype = wintypes.HANDLE
    _k32.ConnectNamedPipe.argtypes = [wintypes.HANDLE, ctypes.POINTER(_OVERLAPPED)]
    _k32.ConnectNamedPipe.restype = wintypes.BOOL
    _k32.ReadFile.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.POINTER(_OVERLAPPED),
    ]
    _k32.ReadFile.restype = wintypes.BOOL
    _k32.WriteFile.argtypes = [
        wintypes.HANDLE,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
        ctypes.c_void_p,
    ]
    _k32.WriteFile.restype = wintypes.BOOL
    _k32.GetOverlappedResult.argtypes = [
        wintypes.HANDLE,
        ctypes.POINTER(_OVERLAPPED),
        ctypes.POINTER(wintypes.DWORD),
        wintypes.BOOL,
    ]
    _k32.GetOverlappedResult.restype = wintypes.BOOL
    _k32.CancelIoEx.argtypes = [wintypes.HANDLE, ctypes.POINTER(_OVERLAPPED)]
    _k32.CancelIoEx.restype = wintypes.BOOL
    _k32.CancelSynchronousIo.argtypes = [wintypes.HANDLE]
    _k32.CancelSynchronousIo.restype = wintypes.BOOL
    _k32.GetStdHandle.argtypes = [wintypes.DWORD]
    _k32.GetStdHandle.restype = wintypes.HANDLE
    _k32.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    _k32.OpenThread.restype = wintypes.HANDLE
    _k32.InitializeProcThreadAttributeList.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        wintypes.DWORD,
        ctypes.POINTER(ctypes.c_size_t),
    ]
    _k32.InitializeProcThreadAttributeList.restype = wintypes.BOOL
    _k32.UpdateProcThreadAttribute.argtypes = [
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.c_size_t,
        ctypes.c_void_p,
        ctypes.c_size_t,
        ctypes.c_void_p,
        ctypes.c_void_p,
    ]
    _k32.UpdateProcThreadAttribute.restype = wintypes.BOOL
    _k32.DeleteProcThreadAttributeList.argtypes = [ctypes.c_void_p]
    _k32.DeleteProcThreadAttributeList.restype = None
    _k32.CreateProcessW.argtypes = [
        wintypes.LPCWSTR,
        wintypes.LPWSTR,
        ctypes.c_void_p,
        ctypes.c_void_p,
        wintypes.BOOL,
        wintypes.DWORD,
        ctypes.c_void_p,
        wintypes.LPCWSTR,
        ctypes.POINTER(_STARTUPINFOEXW),
        ctypes.POINTER(_PROCESS_INFORMATION),
    ]
    _k32.CreateProcessW.restype = wintypes.BOOL
    _k32.ResumeThread.argtypes = [wintypes.HANDLE]
    _k32.ResumeThread.restype = wintypes.DWORD
    _k32.LocalFree.argtypes = [wintypes.HLOCAL]
    _k32.LocalFree.restype = wintypes.HLOCAL

    _adv32.OpenProcessToken.argtypes = [
        wintypes.HANDLE,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.HANDLE),
    ]
    _adv32.OpenProcessToken.restype = wintypes.BOOL
    _adv32.GetTokenInformation.argtypes = [
        wintypes.HANDLE,
        ctypes.c_int,
        ctypes.c_void_p,
        wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    _adv32.GetTokenInformation.restype = wintypes.BOOL
    _adv32.ConvertSidToStringSidW.argtypes = [ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR)]
    _adv32.ConvertSidToStringSidW.restype = wintypes.BOOL

    def _win_handle_sid(h_proc: int) -> str | None:
        h_tok = wintypes.HANDLE()
        if not _adv32.OpenProcessToken(h_proc, _TOKEN_QUERY, ctypes.byref(h_tok)):
            return None
        try:
            needed = wintypes.DWORD(0)
            _adv32.GetTokenInformation(h_tok, _TOKEN_USER, None, 0, ctypes.byref(needed))
            if not needed.value:
                return None
            buf = ctypes.create_string_buffer(needed.value)
            if not _adv32.GetTokenInformation(
                h_tok, _TOKEN_USER, buf, needed.value, ctypes.byref(needed)
            ):
                return None
            sid_ptr = ctypes.c_void_p.from_buffer(buf).value
            sid_str = wintypes.LPWSTR()
            if not _adv32.ConvertSidToStringSidW(sid_ptr, ctypes.byref(sid_str)):
                return None
            try:
                return sid_str.value
            finally:
                _k32.LocalFree(sid_str)
        finally:
            _k32.CloseHandle(h_tok)

    def _win_handle_birth(h_proc: int) -> int | None:
        ct, et, kt, ut = _FILETIME(), _FILETIME(), _FILETIME(), _FILETIME()
        if not _k32.GetProcessTimes(
            h_proc, ctypes.byref(ct), ctypes.byref(et), ctypes.byref(kt), ctypes.byref(ut)
        ):
            return None
        return (int(ct.dwHighDateTime) << 32) | int(ct.dwLowDateTime)

    def _win_ppid_map() -> dict[int, tuple[int, str]]:
        snap = _k32.CreateToolhelp32Snapshot(_TH32CS_SNAPPROCESS, 0)
        if snap == _INVALID_HANDLE_VALUE:
            return {}
        out: dict[int, tuple[int, str]] = {}
        try:
            entry = _PROCESSENTRY32W()
            entry.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
            ok = _k32.Process32FirstW(snap, ctypes.byref(entry))
            while ok:
                out[int(entry.th32ProcessID)] = (int(entry.th32ParentProcessID), entry.szExeFile)
                ok = _k32.Process32NextW(snap, ctypes.byref(entry))
        finally:
            _k32.CloseHandle(snap)
        return out

    def process_birth(pid: int) -> int | None:
        if pid <= 0:
            return None
        h = _k32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not h:
            return None
        try:
            code = wintypes.DWORD(0)
            if not _k32.GetExitCodeProcess(h, ctypes.byref(code)) or code.value != _STILL_ACTIVE:
                return None
            return _win_handle_birth(h)
        finally:
            _k32.CloseHandle(h)

    def inspect_process(pid: int, birth: int | str) -> ProcessState:
        expected = parse_birth(birth)
        if pid <= 0:
            return "dead"
        h = _k32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not h:
            err = _win_last_error()
            if err == _ERROR_INVALID_PARAMETER:
                return "dead"
            if err == _ERROR_ACCESS_DENIED:
                return "inaccessible"
            return "inaccessible"
        try:
            code = wintypes.DWORD(0)
            if not _k32.GetExitCodeProcess(h, ctypes.byref(code)) or code.value != _STILL_ACTIVE:
                return "dead"
            actual = _win_handle_birth(h)
            if actual is None:
                return "inaccessible"
            return "live" if actual == expected else "dead"
        finally:
            _k32.CloseHandle(h)

    def read_process_info(
        pid: int, *, ppid_map: dict[int, tuple[int, str]] | None = None
    ) -> ProcessInfo | None:
        if pid <= 0:
            return None
        h = _k32.OpenProcess(_PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
        if not h:
            return None
        try:
            code = wintypes.DWORD(0)
            if not _k32.GetExitCodeProcess(h, ctypes.byref(code)) or code.value != _STILL_ACTIVE:
                return None
            birth = _win_handle_birth(h)
            sid = _win_handle_sid(h)
            if birth is None or sid is None:
                return None
            buf = ctypes.create_unicode_buffer(1024)
            sz = wintypes.DWORD(len(buf))
            if _k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(sz)):
                name = os.path.basename(buf.value)
            else:
                name = (ppid_map or {}).get(pid, (0, ""))[1]
            ppid = (ppid_map if ppid_map is not None else _win_ppid_map()).get(pid, (None, ""))[0]
            return ProcessInfo(pid=pid, ppid=ppid, birth=birth, name=name, principal=sid)
        finally:
            _k32.CloseHandle(h)

elif sys.platform == "darwin":
    _libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib", use_errno=True)
    _PROC_PIDTBSDINFO = 3
    _SZOMB = 5

    class ProcBsdInfo(ctypes.Structure):
        _fields_ = [
            ("pbi_flags", ctypes.c_uint32),
            ("pbi_status", ctypes.c_uint32),
            ("pbi_xstatus", ctypes.c_uint32),
            ("pbi_pid", ctypes.c_uint32),
            ("pbi_ppid", ctypes.c_uint32),
            ("pbi_uid", ctypes.c_uint32),
            ("pbi_gid", ctypes.c_uint32),
            ("pbi_ruid", ctypes.c_uint32),
            ("pbi_rgid", ctypes.c_uint32),
            ("pbi_svuid", ctypes.c_uint32),
            ("pbi_svgid", ctypes.c_uint32),
            ("rfu_1", ctypes.c_uint32),
            ("pbi_comm", ctypes.c_char * 16),
            ("pbi_name", ctypes.c_char * 32),
            ("pbi_nfiles", ctypes.c_uint32),
            ("pbi_pgid", ctypes.c_uint32),
            ("pbi_pjobc", ctypes.c_uint32),
            ("e_tdev", ctypes.c_uint32),
            ("e_tpgid", ctypes.c_uint32),
            ("pbi_nice", ctypes.c_int32),
            ("pbi_start_tvsec", ctypes.c_uint64),
            ("pbi_start_tvusec", ctypes.c_uint64),
        ]

    _libc.proc_pidinfo.argtypes = [
        ctypes.c_int,
        ctypes.c_int,
        ctypes.c_uint64,
        ctypes.c_void_p,
        ctypes.c_int,
    ]
    _libc.proc_pidinfo.restype = ctypes.c_int

    def _darwin_bsd_info(pid: int) -> tuple[ProcBsdInfo | None, int]:
        info = ProcBsdInfo()
        ctypes.set_errno(0)
        rc = _libc.proc_pidinfo(
            int(pid), _PROC_PIDTBSDINFO, 0, ctypes.byref(info), ctypes.sizeof(info)
        )
        if rc != ctypes.sizeof(info):
            return None, ctypes.get_errno()
        return info, 0

    def process_birth(pid: int) -> int | None:
        if pid <= 0:
            return None
        info, _ = _darwin_bsd_info(pid)
        if (
            info is None
            or info.pbi_status == _SZOMB
            or not (0 <= info.pbi_start_tvusec < 1_000_000)
        ):
            return None
        return int(info.pbi_start_tvsec) * 1_000_000 + int(info.pbi_start_tvusec)

    def inspect_process(pid: int, birth: int | str) -> ProcessState:
        expected = parse_birth(birth)
        if pid <= 0:
            return "dead"
        info, err = _darwin_bsd_info(pid)
        if info is None:
            return "dead" if err == errno.ESRCH else "inaccessible"
        if info.pbi_status == _SZOMB:
            return "dead"
        if not 0 <= info.pbi_start_tvusec < 1_000_000:
            return "inaccessible"
        actual = int(info.pbi_start_tvsec) * 1_000_000 + int(info.pbi_start_tvusec)
        return "live" if actual == expected else "dead"

    def read_process_info(
        pid: int, *, ppid_map: dict[int, tuple[int, str]] | None = None
    ) -> ProcessInfo | None:
        if pid <= 0:
            return None
        info, _ = _darwin_bsd_info(pid)
        if (
            info is None
            or info.pbi_status == _SZOMB
            or not 0 <= info.pbi_start_tvusec < 1_000_000
        ):
            return None
        name = (info.pbi_name or info.pbi_comm).decode("utf-8", errors="replace").rstrip("\x00")
        birth = int(info.pbi_start_tvsec) * 1_000_000 + int(info.pbi_start_tvusec)
        return ProcessInfo(
            pid=pid, ppid=int(info.pbi_ppid), birth=birth, name=name, principal=str(info.pbi_uid)
        )

else:

    def process_birth(pid: int) -> int | None:
        if pid <= 0:
            return None
        try:
            parsed = _linux_stat(pid)
        except OSError:
            return None
        if parsed is None or parsed[0] == b"Z":
            return None
        return parsed[3]

    def inspect_process(pid: int, birth: int | str) -> ProcessState:
        expected = parse_birth(birth)
        if pid <= 0:
            return "dead"
        try:
            parsed = _linux_stat(pid)
        except FileNotFoundError:
            return "dead"
        except PermissionError:
            return "inaccessible"
        except OSError as exc:
            if exc.errno in (errno.ENOENT, errno.ESRCH):
                return "dead"
            return "inaccessible"
        if parsed is None or parsed[0] == b"Z":
            return "dead"
        return "live" if parsed[3] == expected else "dead"

    def read_process_info(
        pid: int, *, ppid_map: dict[int, tuple[int, str]] | None = None
    ) -> ProcessInfo | None:
        if pid <= 0:
            return None
        try:
            parsed = _linux_stat(pid)
            euid = _linux_euid(pid)
        except OSError:
            return None
        if parsed is None or parsed[0] == b"Z" or euid is None:
            return None
        return ProcessInfo(pid=pid, ppid=parsed[1], birth=parsed[3], name=parsed[4], principal=euid)


# ---------------------------------------------------------------------------
# Owner resolution (explicit + 8-hop verified --owner auto)
# ---------------------------------------------------------------------------


def resolve_explicit_owner(owner_pid: int, owner_start: int | str) -> ProcessInfo:
    try:
        expected_birth = parse_birth(owner_start)
    except ValueError as exc:
        raise ManagedError("owner_refused", Exit.REFUSED) from exc
    if type(owner_pid) is not int or not 0 < owner_pid < 2**31:
        raise ManagedError("owner_refused", Exit.REFUSED)
    state = inspect_process(owner_pid, expected_birth)
    if state != "live":
        raise ManagedError("owner_refused", Exit.REFUSED)
    info = read_process_info(owner_pid)
    if info is None or info.birth != expected_birth or info.principal != current_principal():
        raise ManagedError("owner_refused", Exit.REFUSED)
    return info


def resolve_auto_owner(
    match_csv: str, *, max_hops: int = 8
) -> tuple[ProcessInfo, list[ProcessInfo]]:
    patterns = [p.strip().lower() for p in match_csv.split(",") if p.strip()]
    if not patterns:
        raise ManagedError("owner_refused", Exit.REFUSED)
    me = current_principal()
    ppid_map = _win_ppid_map() if os.name == "nt" else None
    cur_pid = os.getpid()
    cur_info = read_process_info(cur_pid, ppid_map=ppid_map)
    if cur_info is None or cur_info.principal != me:
        raise ManagedError("owner_refused", Exit.REFUSED)
    chain: list[ProcessInfo] = [cur_info]
    child = cur_info
    selected: ProcessInfo | None = None
    for _hop in range(1, min(max_hops, 8) + 1):
        ppid = child.ppid
        if ppid is None or ppid <= 0 or ppid == child.pid:
            break
        parent = read_process_info(ppid, ppid_map=ppid_map)
        if parent is None or parent.principal != me or parent.birth > child.birth:
            raise ManagedError("owner_refused", Exit.REFUSED)
        chain.append(parent)
        norm = normalize_basename(parent.name)
        if not is_forbidden_hop(parent.name) and any(
            fnmatch.fnmatch(norm, pat) for pat in patterns
        ):
            selected = parent
            break
        child = parent
    if selected is None:
        raise ManagedError("refused_hop_limit", Exit.REFUSED)
    # Post-walk re-verification of every hop in the chain
    live_map = _win_ppid_map() if os.name == "nt" else None
    for node in chain:
        if read_process_info(node.pid, ppid_map=live_map) != node:
            raise ManagedError("owner_refused", Exit.REFUSED)
    return selected, chain


# ---------------------------------------------------------------------------
# Caller-owned full-byte bounded raw write primitive
# ---------------------------------------------------------------------------


def bounded_raw_write(
    target: Literal["stdout", "stderr"],
    payload: bytes,
    write_deadline: float,
    governing_deadline: float | None = None,
    *,
    cancel_cap_s: float = 0.05,
) -> WriteResult:
    """Pure full-byte raw-handle bounded write returning WriteResult (caller owns teardown)."""
    eff_deadline = (
        write_deadline if governing_deadline is None else min(write_deadline, governing_deadline)
    )
    if time.perf_counter() >= eff_deadline:
        return WriteResult(False, 0, errno.ETIMEDOUT, False)
    if not payload:
        return WriteResult(True, 0, None, False)
    if sys.platform == "win32":
        std_id = _STD_OUTPUT_HANDLE if target == "stdout" else _STD_ERROR_HANDLE
        h_out = _k32.GetStdHandle(wintypes.DWORD(std_id & 0xFFFFFFFF))
        if not h_out or h_out == _INVALID_HANDLE_VALUE:
            return WriteResult(False, 0, _win_last_error(), False)
        started = threading.Event()
        done = threading.Event()
        state: _WriteState = {
            "written": 0,
            "err": None,
            "tid": None,
            "finished": None,
        }

        def _win_writer() -> None:
            state["tid"] = threading.get_native_id()
            started.set()
            try:
                buf = ctypes.create_string_buffer(payload, len(payload))
                total = len(payload)
                off = 0
                while off < total and time.perf_counter() < eff_deadline:
                    nw = wintypes.DWORD(0)
                    ptr = ctypes.c_void_p(ctypes.addressof(buf) + off)
                    ok = _k32.WriteFile(h_out, ptr, total - off, ctypes.byref(nw), None)
                    if not ok:
                        state["err"] = _win_last_error()
                        break
                    if nw.value == 0:
                        state["err"] = 0
                        break
                    off += nw.value
                    state["written"] = off
            finally:
                state["finished"] = time.perf_counter()
                done.set()

        t = threading.Thread(target=_win_writer, daemon=True)
        t.start()
        started.wait(max(0.0, min(0.5, eff_deadline - time.perf_counter())))
        rem = max(0.0, eff_deadline - time.perf_counter())
        if done.wait(rem):
            return WriteResult(
                state["written"] == len(payload)
                and state["err"] is None
                and state["finished"] is not None
                and state["finished"] < eff_deadline,
                int(state["written"] or 0),
                state["err"],
                False,
            )
        cancel_end = time.perf_counter() + max(0.0, cancel_cap_s)
        if governing_deadline is not None:
            cancel_end = min(cancel_end, governing_deadline)
        tid = state["tid"]
        h_thr = _k32.OpenThread(_THREAD_TERMINATE, False, int(tid)) if tid else None
        try:
            while not done.is_set() and time.perf_counter() < cancel_end:
                if h_thr:
                    _k32.CancelSynchronousIo(h_thr)
                if done.wait(min(0.010, max(0.0, cancel_end - time.perf_counter()))):
                    break
        finally:
            if h_thr:
                _k32.CloseHandle(h_thr)
        return WriteResult(
            done.is_set()
            and state["written"] == len(payload)
            and state["err"] is None
            and state["finished"] is not None
            and state["finished"] < eff_deadline,
            int(state["written"] or 0),
            state["err"],
            not done.is_set(),
        )

    fd = 1 if target == "stdout" else 2
    done = threading.Event()
    state_p: _WriteState = {"written": 0, "err": None, "finished": None, "tid": None}

    def _posix_writer() -> None:
        try:
            view = memoryview(payload)
            off = 0
            while off < len(payload) and time.perf_counter() < eff_deadline:
                n = os.write(fd, view[off:])
                if n <= 0:
                    state_p["err"] = 0
                    break
                off += n
                state_p["written"] = off
        except OSError as exc:
            state_p["err"] = exc.errno
        finally:
            state_p["finished"] = time.perf_counter()
            done.set()

    t = threading.Thread(target=_posix_writer, daemon=True)
    t.start()
    rem = max(0.0, eff_deadline - time.perf_counter())
    done.wait(rem)
    return WriteResult(
        done.is_set()
        and state_p["written"] == len(payload)
        and state_p["err"] is None
        and state_p["finished"] is not None
        and state_p["finished"] < eff_deadline,
        int(state_p["written"] or 0),
        state_p["err"],
        not done.is_set(),
    )


# ---------------------------------------------------------------------------
# Windows atomic Job + overlapped ACK pipe supervisor helpers
# ---------------------------------------------------------------------------


def _make_win_env_block(env: dict[str, str]):
    blob = (
        "".join(f"{k}={v}\0" for k, v in sorted(env.items(), key=lambda kv: kv[0].upper())) + "\0"
    )
    return ctypes.create_unicode_buffer(blob)


def win_query_job_pids(h_job: int, *, max_pids: int = 4096) -> tuple[list[int], bool]:
    """Query Job member PIDs dynamically doubling on ERROR_MORE_DATA (234)."""
    cap = 16
    while cap <= max_pids:

        class _List(ctypes.Structure):
            _fields_ = [
                ("NumberOfAssignedProcesses", wintypes.DWORD),
                ("NumberOfProcessIdsInList", wintypes.DWORD),
                ("ProcessIdList", ctypes.c_size_t * cap),
            ]

        buf = _List()
        ret = wintypes.DWORD(0)
        ok = _k32.QueryInformationJobObject(
            h_job,
            _JOB_OBJECT_BASIC_PROCESS_ID_LIST,
            ctypes.byref(buf),
            ctypes.sizeof(buf),
            ctypes.byref(ret),
        )
        if ok:
            return [int(buf.ProcessIdList[i]) for i in range(buf.NumberOfProcessIdsInList)], True
        if _win_last_error() == _ERROR_MORE_DATA:
            cap *= 2
            continue
        return [], False
    return [], False


def win_certify_job_cleanup(
    h_job: int,
    h_worker: int | None,
    direct_pid: int | None,
    deadline: float,
    *,
    exit_code: int = 3,
) -> bool:
    """Snapshot members, verify IsProcessInJob, TerminateJobObject, batch-wait <=64, poll empty."""
    pids, snap_ok = win_query_job_pids(h_job)
    membership_uncertain = not snap_ok
    verified_handles: list[int] = []
    for pid in pids:
        if direct_pid is not None and pid == direct_pid:
            continue
        h = _k32.OpenProcess(_SYNCHRONIZE | _PROCESS_QUERY_LIMITED_INFORMATION, False, pid)
        if not h:
            if _win_last_error() != _ERROR_INVALID_PARAMETER:
                membership_uncertain = True
            continue
        in_job = wintypes.BOOL(0)
        if not _k32.IsProcessInJob(h, h_job, ctypes.byref(in_job)):
            _k32.CloseHandle(h)
            membership_uncertain = True
            continue
        if not in_job.value:
            _k32.CloseHandle(h)
            continue
        verified_handles.append(h)

    term_ok = bool(_k32.TerminateJobObject(h_job, exit_code))
    if not term_ok:
        membership_uncertain = True

    wait_list = ([h_worker] if h_worker else []) + verified_handles
    all_waited = True
    try:
        for i in range(0, len(wait_list), 64):
            batch = wait_list[i : i + 64]
            rem_ms = max(0, int((deadline - time.perf_counter()) * 1000))
            arr = (wintypes.HANDLE * len(batch))(*batch)
            rc = _k32.WaitForMultipleObjects(len(batch), arr, True, rem_ms)
            if rc != _WAIT_OBJECT_0:
                all_waited = False
                break
        job_empty = False
        while True:
            rem_pids, q_ok = win_query_job_pids(h_job)
            if q_ok and len(rem_pids) == 0:
                job_empty = time.perf_counter() < deadline
                break
            if time.perf_counter() >= deadline:
                break
            time.sleep(0.002)
    finally:
        for h in verified_handles:
            _k32.CloseHandle(h)
    return (
        term_ok
        and (not membership_uncertain)
        and all_waited
        and job_empty
        and (time.perf_counter() < deadline)
    )


@dataclass
class WinWorkerHandle:
    h_job: int
    h_process: int
    direct_pid: int
    h_pipe_srv: int
    sd_ptr: object | None
    pinned_io: bool = False
    direct_birth: int | None = None
    watchdog: HardDeadlineWatchdog | None = None
    attempt: AttemptTarget | None = None

    def close_and_certify(self, deadline: float, *, exit_code: int = 3) -> bool:
        if not self.h_job:
            return False
        attempt = self.attempt
        owned = self.watchdog is None or (
            attempt is not None and self.watchdog.claim_for_main(attempt) is not None
        )
        try:
            certified = owned and win_certify_job_cleanup(
                self.h_job, self.h_process, self.direct_pid, deadline, exit_code=exit_code
            )
        finally:
            if self.h_process:
                _k32.CloseHandle(self.h_process)
                self.h_process = 0
            if self.h_pipe_srv and not self.pinned_io:
                _k32.CloseHandle(self.h_pipe_srv)
                self.h_pipe_srv = 0
            if owned:
                _k32.CloseHandle(self.h_job)
                if self.watchdog is not None and attempt is not None:
                    self.watchdog.clear_target(attempt.attempt_id)
            self.h_job = 0
            if self.sd_ptr is not None and not self.pinned_io:
                _k32.LocalFree(self.sd_ptr)
                self.sd_ptr = None

        return certified and time.perf_counter() < deadline


def _retire_win_job(job, watchdog, attempt):
    if watchdog is not None and watchdog.claim_for_main(attempt) is None:
        return False
    _k32.CloseHandle(job)
    if watchdog is not None:
        watchdog.clear_target(attempt.attempt_id)
    return True


@contextmanager
def _win_attributes(clients, job):
    if sys.platform != "win32":
        raise ManagedError("tether_unsupported")
    size = ctypes.c_size_t()
    ctypes.set_last_error(0)
    sized = _k32.InitializeProcThreadAttributeList(None, 2, 0, ctypes.byref(size))
    if sized or _win_last_error() != 122 or not size.value:
        raise ManagedError("spawn_attribute_failed", Exit.OPERATION)
    attrs = ctypes.create_string_buffer(size.value)
    if not _k32.InitializeProcThreadAttributeList(attrs, 2, 0, ctypes.byref(size)):
        raise ManagedError("spawn_attribute_failed", Exit.OPERATION)
    handles = (wintypes.HANDLE * len(clients))(*clients)
    jobs = (wintypes.HANDLE * 1)(job)
    try:
        for attribute, array in (
            (_PROC_THREAD_ATTRIBUTE_HANDLE_LIST, handles),
            (_PROC_THREAD_ATTRIBUTE_JOB_LIST, jobs),
        ):
            if not _k32.UpdateProcThreadAttribute(
                attrs, 0, attribute, array, ctypes.sizeof(array), None, None
            ):
                raise ManagedError("spawn_attribute_failed", Exit.OPERATION)
        yield attrs
    finally:
        _k32.DeleteProcThreadAttributeList(attrs)


def _win_create_suspended(args, env, client, job, deadline):
    base, extra = resolve_direct_python("python.exe")
    cmdline = ctypes.create_unicode_buffer(
        subprocess.list2cmdline([base, "-I", *args, "--ack-handle", str(client)])
    )
    env_block = _make_win_env_block(dict(env, **extra))
    info = _STARTUPINFOEXW()
    info.StartupInfo.cb = ctypes.sizeof(info)
    child = _PROCESS_INFORMATION()
    with _win_attributes((client,), job) as attrs:
        info.lpAttributeList = ctypes.addressof(attrs)
        if time.perf_counter() >= deadline:
            raise ManagedError("arm_timeout", Exit.OPERATION)
        ok = _k32.CreateProcessW(
            base,
            cmdline,
            None,
            None,
            True,
            _CREATE_SUSPENDED
            | _CREATE_NO_WINDOW
            | _EXTENDED_STARTUPINFO_PRESENT
            | _CREATE_UNICODE_ENVIRONMENT,
            ctypes.byref(env_block),
            None,
            ctypes.byref(info),
            ctypes.byref(child),
        )
        error = _win_last_error()
    if not ok:
        if error in (_ERROR_ACCESS_DENIED, _ERROR_NOT_SUPPORTED):
            raise ManagedError("job_assignment_refused", Exit.REFUSED)
        raise ManagedError("spawn_failed", Exit.OPERATION)
    return child


def _win_ack_pipe(resources, client_stack, ack_deadline, cutoff):
    if sys.platform != "win32":
        raise ManagedError("tether_unsupported")
    from . import _windows_io as wio

    sd = wio.owner_security_descriptor("GA")
    server_stack = ExitStack()
    server_stack.callback(_k32.LocalFree, sd)
    resources.enter_context(server_stack)
    sa_pipe = _SECURITY_ATTRIBUTES(ctypes.sizeof(_SECURITY_ATTRIBUTES), sd.value, False)
    pipe_name = rf"\\.\pipe\agent-bus-ack-{os.getpid()}-{secrets.token_hex(8)}"
    server = _k32.CreateNamedPipeW(
        pipe_name,
        _PIPE_ACCESS_INBOUND | _FILE_FLAG_OVERLAPPED | _FILE_FLAG_FIRST_PIPE_INSTANCE,
        _PIPE_REJECT_REMOTE_CLIENTS,
        1,
        MAX_ACK_FRAME_BYTES,
        MAX_ACK_FRAME_BYTES,
        0,
        ctypes.byref(sa_pipe),
    )
    if server == _INVALID_HANDLE_VALUE:
        raise ManagedError("ack_pipe_failed", Exit.OPERATION)
    server_stack.callback(_k32.CloseHandle, server)
    ov = _OVERLAPPED()
    ov.hEvent = _k32.CreateEventW(None, True, False, None)
    if not ov.hEvent:
        raise ManagedError("ack_pipe_failed", Exit.OPERATION)
    connected = _k32.ConnectNamedPipe(server, ctypes.byref(ov))
    error = 0 if connected else _win_last_error()
    pending = error == _ERROR_IO_PENDING
    got = wintypes.DWORD()
    try:
        if not connected and error not in (_ERROR_IO_PENDING, _ERROR_PIPE_CONNECTED):
            raise ManagedError("ack_pipe_failed", Exit.OPERATION)
        sa_client = _SECURITY_ATTRIBUTES(ctypes.sizeof(_SECURITY_ATTRIBUTES), None, True)
        client = _k32.CreateFileW(
            pipe_name, _GENERIC_WRITE, 0, ctypes.byref(sa_client), _OPEN_EXISTING, 0, None
        )
        if client == _INVALID_HANDLE_VALUE:
            raise ManagedError("ack_pipe_failed", Exit.OPERATION)
        client_stack.callback(_k32.CloseHandle, client)
        if pending:
            ms = max(0, int((ack_deadline - time.perf_counter()) * 1000))
            if _k32.WaitForSingleObject(
                ov.hEvent, ms
            ) != _WAIT_OBJECT_0 or not _k32.GetOverlappedResult(
                server, ctypes.byref(ov), ctypes.byref(got), False
            ):
                raise ManagedError("ack_pipe_connect_timeout", Exit.OPERATION)
            pending = False
        return server, client, sd
    finally:
        if pending:
            _k32.CancelIoEx(server, ctypes.byref(ov))
            ms = max(0, min(50, int((cutoff - time.perf_counter()) * 1000)))
            _k32.WaitForSingleObject(ov.hEvent, ms)
            if (
                not _k32.GetOverlappedResult(server, ctypes.byref(ov), ctypes.byref(got), False)
                and _win_last_error() not in (_ERROR_OPERATION_ABORTED, _ERROR_PIPE_CONNECTED)
            ):
                _PINNED_PENDING_IO.append((ov, got, server, sd, server_stack.pop_all()))
                raise ManagedError("ack_pipe_connect_pending_after_cancel", Exit.OPERATION)
        _k32.CloseHandle(ov.hEvent)


def _win_resume(child, handle, owner, ack_deadline, cutoff):
    in_job = wintypes.BOOL()
    code = Exit.OPERATION
    try:
        if (
            not _k32.IsProcessInJob(child.hProcess, handle.h_job, ctypes.byref(in_job))
            or not in_job.value
        ):
            reason = "spawn_attribute_failed"
        elif handle.direct_birth is None:
            reason = "worker_birth_capture_failed"
        elif owner is not None and _k32.WaitForSingleObject(owner, 0) != _WAIT_TIMEOUT:
            reason, code = "owner_lost", Exit.OWNER_LOST
        elif time.perf_counter() >= ack_deadline:
            reason = "arm_timeout"
        elif _k32.ResumeThread(child.hThread) == 0xFFFFFFFF:
            reason = "resume_failed"
        else:
            return
        _k32.TerminateProcess(child.hProcess, code)
    finally:
        _k32.CloseHandle(child.hThread)
    if not handle.close_and_certify(cutoff, exit_code=code):
        raise ManagedError("cleanup_uncertain", Exit.OPERATION)
    raise ManagedError(reason, code)


def win_spawn_worker(
    worker_args: list[str],
    *,
    env: dict[str, str],
    ack_deadline: float,
    op_deadline: float,
    owner_handle: int | None = None,
    watchdog: HardDeadlineWatchdog | None = None,
    attempt_id: str | None = None,
) -> tuple[WinWorkerHandle, bytes | None, str | None]:
    """Spawn atomically in a Job. The caller validates the returned raw ACK."""
    cutoff = op_deadline - 0.05
    ack_deadline = min(ack_deadline, cutoff)
    if time.perf_counter() >= ack_deadline:
        raise ManagedError("arm_timeout", Exit.OPERATION)
    with ExitStack() as resources, ExitStack() as clients:
        job = _k32.CreateJobObjectW(None, None)
        if not job:
            raise ManagedError("job_create_failed", Exit.OPERATION)
        attempt = AttemptTarget(attempt_id or secrets.token_hex(16), "win_job", job)
        try:
            if watchdog is not None:
                watchdog.bind_target(attempt)
        except BaseException:
            _k32.CloseHandle(job)
            raise
        resources.callback(_retire_win_job, job, watchdog, attempt)
        limits = _JOB_EXTENDED_LIMIT()
        limits.BasicLimitInformation.LimitFlags = _JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
        if not _k32.SetInformationJobObject(
            job, _JOB_OBJECT_EXTENDED_LIMIT_INFORMATION, ctypes.byref(limits), ctypes.sizeof(limits)
        ):
            raise ManagedError("job_limit_failed", Exit.OPERATION)
        server, client, sd = _win_ack_pipe(resources, clients, ack_deadline, cutoff)
        child = _win_create_suspended(worker_args, env, client, job, ack_deadline)
        handle = WinWorkerHandle(
            job,
            child.hProcess,
            int(child.dwProcessId),
            server,
            sd,
            direct_birth=_win_handle_birth(child.hProcess),
            watchdog=watchdog,
            attempt=attempt,
        )
        resources.pop_all()
    _win_resume(child, handle, owner_handle, ack_deadline, cutoff)
    try:
        raw, err = _win_read_ack(handle, ack_deadline, cutoff)
    except BaseException:
        handle.close_and_certify(cutoff, exit_code=1)
        raise
    return handle, raw, err


def _win_read_ack(handle, ack_deadline, cutoff):
    h_srv, sd = handle.h_pipe_srv, handle.sd_ptr
    # Read single newline-terminated JSON ACK strictly within ack_deadline
    buf_acc = bytearray()
    while b"\n" not in buf_acc and len(buf_acc) < MAX_ACK_FRAME_BYTES:
        rem = ack_deadline - time.perf_counter()
        if rem <= 0:
            return None, "arm_timeout"
        chunk = ctypes.create_string_buffer(min(512, MAX_ACK_FRAME_BYTES + 1 - len(buf_acc)))
        ov = _OVERLAPPED()
        ov.hEvent = _k32.CreateEventW(None, True, False, None)
        if not ov.hEvent:
            return None, "arm_ack_io_failed"
        nread = wintypes.DWORD(0)
        rok = _k32.ReadFile(h_srv, chunk, len(chunk), ctypes.byref(nread), ctypes.byref(ov))
        if rok:
            if nread.value == 0:
                _k32.CloseHandle(ov.hEvent)
                break
            buf_acc.extend(chunk.raw[: nread.value])
            _k32.CloseHandle(ov.hEvent)
            continue
        rerr = _win_last_error()
        if rerr != _ERROR_IO_PENDING:
            _k32.CloseHandle(ov.hEvent)
            break
        wait_ms = max(0, int((ack_deadline - time.perf_counter()) * 1000))
        wrc = _k32.WaitForSingleObject(ov.hEvent, wait_ms)
        if wrc == _WAIT_OBJECT_0:
            got = wintypes.DWORD(0)
            gor_ok = bool(
                _k32.GetOverlappedResult(h_srv, ctypes.byref(ov), ctypes.byref(got), False)
            )
            if gor_ok:
                if got.value > 0:
                    buf_acc.extend(chunk.raw[: got.value])
                    _k32.CloseHandle(ov.hEvent)
                    if time.perf_counter() > ack_deadline:
                        return None, "arm_timeout"
                    continue
                _k32.CloseHandle(ov.hEvent)
                break
            gor_err = _win_last_error()
            if gor_err in (_ERROR_BROKEN_PIPE, _ERROR_HANDLE_EOF):
                _k32.CloseHandle(ov.hEvent)
                break
        # Strict plan order for timeout, wait failure, or non-EOF/unresolved signaled read:
        # CancelIoEx FIRST -> bounded Wait -> non-blocking GetOverlappedResult AFTER.
        _k32.CancelIoEx(h_srv, ctypes.byref(ov))
        cwait_ms = min(50, max(0, int((cutoff - time.perf_counter()) * 1000)))
        _k32.WaitForSingleObject(ov.hEvent, cwait_ms)
        got = wintypes.DWORD(0)
        gor = bool(_k32.GetOverlappedResult(h_srv, ctypes.byref(ov), ctypes.byref(got), False))
        post_err = 0 if gor else _win_last_error()
        if not gor and post_err not in (
            _ERROR_OPERATION_ABORTED,
            _ERROR_BROKEN_PIPE,
            _ERROR_HANDLE_EOF,
        ):
            handle.pinned_io = True
            _PINNED_PENDING_IO.append((ov, chunk, nread, got, h_srv, sd))
            return None, "arm_ack_pending_after_cancel"
        _k32.CloseHandle(ov.hEvent)
        return None, "arm_timeout"

    if time.perf_counter() > ack_deadline:
        return None, "arm_timeout"
    if not buf_acc:
        return None, "arm_ack_eof"
    return bytes(buf_acc), None


# ---------------------------------------------------------------------------
# Linux single-process worker helpers (SIGCHLD=SIG_DFL, setpgid, PR_SET_PDEATHSIG)
# ---------------------------------------------------------------------------


def linux_worker_harden(expected_sup_pid: int) -> None:
    """Called at worker entry on Linux: setpgid(0,0), PR_SET_PDEATHSIG(SIGKILL), ppid recheck."""
    if not sys.platform.startswith("linux"):
        return
    os.setpgid(0, 0)
    libc = ctypes.CDLL(None, use_errno=True)
    libc.prctl.argtypes = [ctypes.c_int, *([ctypes.c_ulong] * 4)]
    libc.prctl.restype = ctypes.c_int
    if libc.prctl(1, signal.SIGKILL, 0, 0, 0) != 0:
        raise ManagedError("prctl_failed", Exit.REFUSED)
    if os.getppid() != expected_sup_pid:
        raise ManagedError("owner_lost", Exit.REFUSED)


def linux_spawn_worker(argv, *, env, ack_fd, deadline, watchdog=None, attempt_id=None):
    """Launch a direct child. The supervisor must retain sole ownership of its reap."""
    if sys.platform != "linux":
        raise ManagedError("tether_unsupported", Exit.REFUSED)
    if time.perf_counter() >= deadline - 0.05:
        raise ManagedError("arm_timeout", Exit.OPERATION)
    signal.signal(signal.SIGCHLD, signal.SIG_DFL)
    proc = subprocess.Popen(argv, env=env, close_fds=True, pass_fds=(ack_fd,))
    try:
        st = _linux_stat(proc.pid)
        birth = st[3] if st is not None else None
    except OSError:
        birth = None
    kind: TargetKind = "linux_pre_ack" if birth is not None else "linux_pre_ack_nobirth"
    attempt = AttemptTarget(
        attempt_id or secrets.token_hex(16),
        kind,
        (proc.pid, birth) if birth is not None else proc.pid,
    )
    if watchdog is not None:
        watchdog.bind_target(attempt)
    if birth is None:
        clean = linux_certify_cleanup(
            proc, None, None, deadline, watchdog=watchdog, attempt=attempt
        )
        raise ManagedError(
            "worker_birth_capture_failed" if clean else "cleanup_uncertain", Exit.OPERATION
        )
    return proc, birth, attempt


def _linux_wait_for_zombie(pid: int, until: float) -> bool:
    if sys.platform != "linux":
        return False
    while (remaining := until - time.perf_counter()) > 0:
        try:
            observed = os.waitid(os.P_PID, pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
        except OSError:
            return False
        if observed is not None and observed.si_pid == pid:
            return time.perf_counter() < until
        time.sleep(min(0.005, remaining))
    return False


def _linux_reap(proc, cutoff, watchdog, attempt):
    if sys.platform != "linux":
        return False
    if time.perf_counter() >= cutoff:
        return False
    if watchdog is not None and watchdog.claim_for_main(attempt) is None:
        return False
    try:
        pid, status = os.waitpid(proc.pid, os.WNOHANG)
        if pid == proc.pid:
            proc.returncode = os.waitstatus_to_exitcode(status)
        return pid == proc.pid and time.perf_counter() < cutoff
    except OSError:
        return False
    finally:
        if watchdog is not None:
            watchdog.clear_target(attempt.attempt_id)


def _linux_scan_pgid_survivors(
    exclude_pid: int,
    worker_pgid: int,
    worker_birth: int,
    kill_jiffies: int,
    cutoff: float,
) -> bool:
    """Return True if zero non-zombie same-euid survivors remain in worker_pgid."""
    if not hasattr(os, "geteuid"):
        return False
    my_euid = str(os.geteuid())
    try:
        entries = [int(p.name) for p in Path("/proc").iterdir() if p.name.isdigit()]
    except OSError:
        return False
    for pid in entries:
        if time.perf_counter() >= cutoff:
            return False
        if pid == exclude_pid:
            continue
        try:
            pstat = _linux_stat(pid)
            if pstat is None:
                return False
            if (
                pstat[0] == b"Z"
                or pstat[2] != worker_pgid
                or not worker_birth <= pstat[3] <= kill_jiffies
            ):
                continue
            peuid = _linux_euid(pid)
        except PermissionError:
            # hidepid can block stat/status, while getpgid can still rule out other groups.
            try:
                getpgid = getattr(os, "getpgid", None)
                if getpgid is not None and getpgid(pid) != worker_pgid:
                    continue
            except ProcessLookupError:
                continue
            except OSError:
                pass
            return False
        except (FileNotFoundError, ProcessLookupError):
            continue
        except OSError:
            return False
        if peuid is None or peuid == my_euid:
            return False
    return True


def _linux_certify_group(pid, pgid, birth, cutoff):
    if not hasattr(os, "killpg") or not hasattr(signal, "SIGKILL"):
        return False
    st = _linux_stat(pid)
    if st is None or (st[2], st[3]) != (pgid, birth) or pgid != pid:
        return False
    if st[0] != b"Z":
        _linux_signal(os.killpg, pgid, signal.SIGTERM)
        _linux_wait_for_zombie(pid, min(cutoff, time.perf_counter() + 0.15))
    # The retained group leader still reserves its PGID, including after a natural exit.
    _linux_signal(os.killpg, pgid, signal.SIGKILL)
    sysconf = getattr(os, "sysconf", None)
    if sysconf is None:
        return False
    clk = sysconf("SC_CLK_TCK")
    kill_jiffies = int(float(Path("/proc/uptime").read_text(encoding="ascii").split()[0]) * clk) + 2
    if not _linux_wait_for_zombie(pid, cutoff):
        return False
    while time.perf_counter() < cutoff:
        if _linux_scan_pgid_survivors(pid, pgid, birth, kill_jiffies, cutoff):
            return time.perf_counter() < cutoff
        time.sleep(min(0.005, max(0, cutoff - time.perf_counter())))
    return False


def _linux_signal(send, target, signum):
    with suppress(ProcessLookupError):
        send(target, signum)


def linux_certify_cleanup(
    proc: subprocess.Popen,
    worker_pgid: int | None,
    worker_birth: int | None,
    deadline: float,
    *,
    captured_birth: int | None = None,
    watchdog=None,
    attempt=None,
) -> bool:
    """Certify group containment while the sole-reaped child still reserves its PID."""
    cutoff = deadline - 0.05
    if sys.platform != "linux" or time.perf_counter() >= cutoff:
        return False
    try:
        if worker_pgid is not None:
            clean = worker_birth is not None and _linux_certify_group(
                proc.pid, worker_pgid, worker_birth, cutoff
            )
        else:
            if captured_birth is not None:
                st = _linux_stat(proc.pid)
                if st is None or st[3] != captured_birth:
                    return False
            _linux_signal(os.kill, proc.pid, signal.SIGKILL)
            clean = _linux_wait_for_zombie(proc.pid, cutoff)
    except (OSError, ValueError):
        return False
    return clean and _linux_reap(proc, cutoff, watchdog, attempt)


MAX_ACK_FRAME_BYTES = 4096
WatchdogResult = Literal["ACCEPTED", "EXPIRING", "STALE"]
TargetKind = Literal["win_job", "linux_pre_ack", "linux_pre_ack_nobirth", "linux_post_ack"]


@dataclass
class AttemptTarget:
    attempt_id: str
    kind: TargetKind
    resource: Any
    owner_state: Literal["ACTIVE", "CLAIMED_BY_MAIN", "CLAIMED_BY_WATCHDOG"] = "ACTIVE"

    def __setattr__(self, name, value):
        if name == "attempt_id" and "attempt_id" in vars(self):
            raise AttributeError("attempt_id is immutable")
        super().__setattr__(name, value)


def _contain_attempt(kind: TargetKind, resource: Any) -> None:
    if kind == "win_job":
        try:
            _k32.TerminateJobObject(resource, 1)
        finally:
            _k32.CloseHandle(resource)
        return
    if not hasattr(os, "killpg") or not hasattr(signal, "SIGKILL"):
        return
    try:
        if kind == "linux_post_ack":
            pid, birth = resource
            st = _linux_stat(pid)
            if st is not None and (st[2], st[3]) == (pid, birth):
                os.killpg(pid, signal.SIGKILL)
        elif kind == "linux_pre_ack":
            pid, birth = resource
            st = _linux_stat(pid)
            if st is not None and st[3] == birth:
                os.kill(pid, signal.SIGKILL)
        elif kind == "linux_pre_ack_nobirth":
            os.kill(resource, signal.SIGKILL)
    except OSError:
        pass


class HardDeadlineWatchdog:
    """Arbitrate absolute deadlines without holding the phase lock during containment."""

    def __init__(self, *, on_exit=os._exit, contain=None, clock=time.perf_counter) -> None:
        self._clock = clock
        self._on_exit = on_exit
        self._contain = contain or _contain_attempt
        self.phase_lock = threading.Lock()
        self.phase_cond = threading.Condition(self.phase_lock)
        self.target_lock = threading.Lock()

        self._phase_gen = 0
        self._phase_state: Literal["DISARMED", "ARMED", "EXPIRING_PRIMARY", "EXPIRED_FAILSAFE"] = (
            "DISARMED"
        )
        self._primary_at: float | None = None
        self._failsafe_at: float | None = None
        self._certified_exit_code: int | None = None
        self._shutdown = False
        self._current_target: AttemptTarget | None = None
        self._ready_threads = 0

        self.primary_thread = threading.Thread(target=self._primary_loop, daemon=True)
        self.failsafe_thread = threading.Thread(target=self._failsafe_loop, daemon=True)
        self.primary_thread.start()
        self.failsafe_thread.start()
        with self.phase_cond:
            self.phase_cond.wait_for(lambda: self._ready_threads >= 2, timeout=1.0)

    # --- Target ownership (strictly disjoint target_lock) ---
    def bind_target(self, attempt: AttemptTarget) -> None:
        with self.target_lock:
            if (
                self._current_target is not None
                and self._current_target.owner_state != "CLAIMED_BY_MAIN"
            ):
                raise RuntimeError("Cannot replace non-retired target")
            self._current_target = attempt

    def upgrade_to_post_ack(self, attempt: AttemptTarget, new_kind: str, new_resource: Any) -> bool:
        with self.target_lock:
            if (
                self._current_target is not attempt
                or attempt.owner_state != "ACTIVE"
                or attempt.kind != "linux_pre_ack"
                or new_kind != "linux_post_ack"
            ):
                return False
            attempt.kind = "linux_post_ack"
            attempt.resource = new_resource
            return True

    def clear_target(self, attempt_id: str) -> None:
        with self.target_lock:
            if (
                self._current_target is not None
                and self._current_target.attempt_id == attempt_id
                and self._current_target.owner_state == "CLAIMED_BY_MAIN"
            ):
                self._current_target = None

    def claim_for_main(self, attempt: AttemptTarget) -> tuple[TargetKind, Any] | None:
        with self.target_lock:
            if self._current_target is not attempt or attempt.owner_state != "ACTIVE":
                return None
            attempt.owner_state = "CLAIMED_BY_MAIN"
            return (attempt.kind, attempt.resource)

    def claim_for_watchdog(self) -> tuple[TargetKind, Any] | None:
        with self.target_lock:
            if self._current_target is None or self._current_target.owner_state != "ACTIVE":
                return None
            self._current_target.owner_state = "CLAIMED_BY_WATCHDOG"
            return (self._current_target.kind, self._current_target.resource)

    # --- Phase arbitration (strictly phase_lock via phase_cond; NEVER nests target_lock or I/O) ---
    def arm_phase(self, new_deadline: float) -> tuple[WatchdogResult, int | None]:
        with self.phase_cond:
            if self._phase_state in ("EXPIRING_PRIMARY", "EXPIRED_FAILSAFE"):
                return ("EXPIRING", None)
            if self._phase_state != "DISARMED":
                return ("STALE", None)
            new_primary = new_deadline - 0.05
            if not math.isfinite(new_primary) or new_primary <= self._clock():
                return ("EXPIRING", None)
            self._phase_gen += 1
            self._phase_state = "ARMED"
            self._primary_at = new_primary
            self._failsafe_at = new_deadline - 0.015
            self._certified_exit_code = None
            gen = self._phase_gen
            self.phase_cond.notify_all()
            return ("ACCEPTED", gen)

    def advance_phase(
        self, expected_gen: int, new_deadline: float
    ) -> tuple[WatchdogResult, int | None]:
        with self.phase_cond:
            if self._phase_state in ("EXPIRING_PRIMARY", "EXPIRED_FAILSAFE"):
                return ("EXPIRING", None)
            if self._phase_state != "ARMED" or self._phase_gen != expected_gen:
                return ("STALE", None)
            assert self._primary_at is not None
            now = self._clock()
            new_primary = new_deadline - 0.05
            if now >= self._primary_at or not math.isfinite(new_primary) or new_primary <= now:
                self.phase_cond.notify_all()
                return ("EXPIRING", None)
            self._phase_gen += 1
            self._primary_at = new_primary
            self._failsafe_at = new_deadline - 0.015
            self._certified_exit_code = None
            gen = self._phase_gen
            self.phase_cond.notify_all()
            return ("ACCEPTED", gen)

    def record_certified_exit(self, expected_gen: int, code: int) -> WatchdogResult:
        with self.phase_cond:
            if self._phase_state in ("EXPIRING_PRIMARY", "EXPIRED_FAILSAFE"):
                return "EXPIRING"
            if self._phase_state != "ARMED" or self._phase_gen != expected_gen:
                return "STALE"
            assert self._primary_at is not None
            if self._clock() >= self._primary_at:
                self.phase_cond.notify_all()
                return "EXPIRING"
            self._certified_exit_code = code
            return "ACCEPTED"

    def disarm(self, expected_gen: int) -> WatchdogResult:
        with self.phase_cond:
            if self._phase_state in ("EXPIRING_PRIMARY", "EXPIRED_FAILSAFE"):
                return "EXPIRING"
            if self._phase_state != "ARMED" or self._phase_gen != expected_gen:
                return "STALE"
            assert self._primary_at is not None
            if self._clock() >= self._primary_at:
                self.phase_cond.notify_all()
                return "EXPIRING"
            self._phase_gen += 1
            self._phase_state = "DISARMED"
            self._primary_at = None
            self._failsafe_at = None
            self._certified_exit_code = None
            self.phase_cond.notify_all()
            return "ACCEPTED"

    def stop_threads(self) -> None:
        with self.phase_cond:
            self._shutdown = True
            self.phase_cond.notify_all()
        self.primary_thread.join(timeout=1.0)
        self.failsafe_thread.join(timeout=1.0)

    def _wait_for_expiry(self, *, primary: bool) -> int | None:
        states = ("ARMED",) if primary else ("ARMED", "EXPIRING_PRIMARY")
        with self.phase_cond:
            self._ready_threads += 1
            self.phase_cond.notify_all()
            while not self._shutdown:
                if self._phase_state not in states:
                    if self._phase_state == "EXPIRED_FAILSAFE":
                        return None
                    self.phase_cond.wait()
                    continue
                cutoff = self._primary_at if primary else self._failsafe_at
                assert cutoff is not None
                remaining = cutoff - self._clock()
                if remaining > 0:
                    self.phase_cond.wait(remaining)
                    continue
                self._phase_state = "EXPIRING_PRIMARY" if primary else "EXPIRED_FAILSAFE"
                self.phase_cond.notify_all()
                return self._certified_exit_code if self._certified_exit_code is not None else 1
        return None

    def _primary_loop(self) -> None:
        code = self._wait_for_expiry(primary=True)
        if code is not None:
            try:
                target = self.claim_for_watchdog()
                if target is not None:
                    self._contain(*target)
            finally:
                self._on_exit(code)

    def _failsafe_loop(self) -> None:
        code = self._wait_for_expiry(primary=False)
        if code is not None:
            self._on_exit(code)


def _validate_armed_ack(frame, pid, birth, is_windows):
    gen, token = frame.get("writer_gen"), frame.get("active_token")
    pgid = frame.get("worker_pgid")
    valid_group = (
        "worker_pgid" in frame and pgid is None if is_windows else type(pgid) is int and pgid == pid
    )
    if (
        type(gen) is not int
        or gen < 1
        or type(token) is not str
        or not re.fullmatch("[0-9a-f]{32}", token)
        or type(frame.get("worker_pid")) is not int
        or frame["worker_pid"] != pid
        or type(frame.get("worker_birth")) is not str
        or birth is None
        or not valid_group
    ):
        raise ManagedError("worker_identity_mismatch", Exit.OPERATION)
    try:
        if parse_birth(frame["worker_birth"]) == birth:
            return
    except (ValueError, TypeError):
        pass
    raise ManagedError("worker_identity_mismatch", Exit.OPERATION)


def validate_ack_frame(
    raw_line, *, expected_nonce, direct_create_pid, direct_worker_birth, is_windows
):
    """Decode exactly one LF-terminated frame and bind an armed worker to its kernel identity."""
    malformed = ManagedError("arm_ack_malformed", Exit.OPERATION)
    if (
        not isinstance(raw_line, bytes)
        or not 1 <= len(raw_line) <= MAX_ACK_FRAME_BYTES
        or not raw_line.endswith(b"\n")
        or b"\n" in raw_line[:-1]
    ):
        raise malformed
    try:
        frame = json.loads(raw_line[:-1].decode("utf-8"))
    except (UnicodeDecodeError, ValueError, TypeError, RecursionError) as exc:
        raise malformed from exc
    if (
        not isinstance(frame, dict)
        or type(frame.get("v")) is not int
        or frame["v"] != 1
        or type(frame.get("armed")) is not bool
        or type(frame.get("session_nonce")) is not str
        or frame["session_nonce"] != expected_nonce
    ):
        raise malformed
    if frame["armed"]:
        _validate_armed_ack(frame, direct_create_pid, direct_worker_birth, is_windows)
    else:
        state, code, error = frame.get("state"), frame.get("exit_code"), frame.get("error")
        if (
            type(state) is not str
            or type(code) is not int
            or type(error) is not str
            or not error
            or (state, code) not in (("standby", 0), ("refused", 2), ("conflict", 5), ("error", 1))
        ):
            raise malformed
    return frame
