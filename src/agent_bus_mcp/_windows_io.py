# SPDX-License-Identifier: Apache-2.0
"""Win32 handles with delete sharing disabled. Reuse the legacy SID policy."""

import ctypes
import os
import sys
from contextlib import contextmanager
from ctypes import byref

from . import auth_client as acl
from ._errors import check, require_present

# The native ACL and handle APIs are available only on Windows.
if sys.platform == "win32":
    def mkdir(path):
        kernel, security = acl._get_win_dlls()
        sid = acl.current_user_sid_string()
        sddl = f"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;{sid})"
        descriptor = ctypes.c_void_p()
        if not security.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, 1, byref(descriptor), None
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            attrs = acl._SECURITY_ATTRIBUTES(
                ctypes.sizeof(acl._SECURITY_ATTRIBUTES), descriptor.value, 0
            )
            if not kernel.CreateDirectoryW(str(path), byref(attrs)):
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            kernel.LocalFree(descriptor)


    def _open(path, access):
        kernel, _ = acl._get_win_dlls()
        # OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS
        handle = kernel.CreateFileW(str(path), access, 3, None, 3, 0x02200000, None)
        if handle == ctypes.c_void_p(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            info = (ctypes.c_uint32 * 13)()
            if not kernel.GetFileInformationByHandle(ctypes.c_void_p(handle), byref(info)):
                raise ctypes.WinError(ctypes.get_last_error())
            check(not info[0] & 0x440, "device or reparse point")
            check(bool(info[0] & 16) == (access == 0x80), "object type")
            check(access == 0x80 or info[10] == 1, "hard link")
            return handle
        except BaseException:
            kernel.CloseHandle(handle)
            raise


    @contextmanager
    def pinned(path, strict):
        kernel, _ = acl._get_win_dlls()
        handles = []
        try:
            for parent in [*reversed(path.parents), path]:
                handles.append(_open(parent, 0x80))
            if strict:
                acl.verify_windows_protected_path(path, check_parent=False)
            yield None
        finally:
            for handle in reversed(handles):
                kernel.CloseHandle(handle)


    def descriptor(path, write, create, *, host=False, deadline=None):
        import msvcrt

        from ._private_io import windows_retry

        if create and not windows_retry(acl.create_private_empty_file_windows, path, deadline=deadline):
            raise FileExistsError
        handle = windows_retry(_open, path, 0xC0000000 if write else 0x80000000, deadline=deadline)
        try:
            if host:
                try:
                    verify_parent(path)
                except (RuntimeError, PermissionError):
                    check(False, "unsafe_host_config")
            else:
                acl.verify_windows_protected_path(path, check_parent=False)
            flags = os.O_BINARY | os.O_NOINHERIT | (os.O_RDWR if write else os.O_RDONLY)
            return msvcrt.open_osfhandle(handle, flags)
        except BaseException:
            acl._get_win_dlls()[0].CloseHandle(handle)
            raise


    def owner_security_descriptor(rights="GA"):
        """Build an owner-only protected Win32 security descriptor (caller must LocalFree)."""
        _, security = acl._get_win_dlls()
        sid = acl.current_user_sid_string()
        sddl = f"D:P(A;;{rights};;;{sid})"
        descriptor = ctypes.c_void_p()
        if not security.ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl, 1, byref(descriptor), None
        ):
            raise ctypes.WinError(ctypes.get_last_error())
        return descriptor


    def descriptor_shared_ro(path, *, sqlite_journal=False):
        """Open regular single-link owner-private file read-only with FILE_SHARE_READ|WRITE|DELETE (7)."""
        import msvcrt

        from ._private_io import windows_retry

        kernel, _ = acl._get_win_dlls()

        def shared_open():
            handle = kernel.CreateFileW(str(path), 0x80000000, 7, None, 3, 0x02200000, None)
            if handle == ctypes.c_void_p(-1).value:
                raise ctypes.WinError(ctypes.get_last_error())
            return handle

        handle = windows_retry(shared_open)
        try:
            info = (ctypes.c_uint32 * 13)()
            if not kernel.GetFileInformationByHandle(ctypes.c_void_p(handle), byref(info)):
                raise ctypes.WinError(ctypes.get_last_error())
            check(not info[0] & 0x440, "device or reparse point")
            check(not info[0] & 16, "object type")
            check(info[10] == 1, "hard link")
            if sqlite_journal:
                acl._verify_windows_dacl(path, require_protected=False)
            else:
                acl.verify_windows_protected_path(path, check_parent=False)
            return msvcrt.open_osfhandle(handle, os.O_BINARY | os.O_NOINHERIT | os.O_RDONLY)
        except BaseException:
            kernel.CloseHandle(handle)
            raise


    def lock(fd):
        import msvcrt

        msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)


    def verify_parent(path):
        """Allow inherited read access above the store, never untrusted writes."""
        volume = path == path.parent
        if not volume:
            acl.verify_windows_owner(path)
        kernel, security = acl._get_win_dlls()
        buf, sid = acl._current_process_user_sid_buffer()
        owner = ctypes.c_void_p()
        dacl = ctypes.c_void_p()
        descriptor = ctypes.c_void_p()
        status = security.GetNamedSecurityInfoW(
            str(path),
            acl._SE_FILE_OBJECT,
            acl._DACL_SECURITY_INFORMATION | 1,
            byref(owner),
            None,
            byref(dacl),
            None,
            byref(descriptor),
        )
        if status:
            raise ctypes.WinError(status)
        try:
            if volume:
                # The system volume can be owned by the Windows Modules Installer.
                installer = (1, 5, 80, 956008885, 3418522649, 1831038044, 1853292631, 2271478464)
                if _sid(owner) != installer:
                    acl.verify_windows_owner(path)
            info = acl._ACL_SIZE_INFORMATION()
            check(
                buf
                and dacl.value
                and security.GetAclInformation(
                    dacl, byref(info), ctypes.sizeof(info), acl._ACL_SIZE_INFORMATION_CLASS
                ),
                "parent ACL",
            )
            for index in range(info.AceCount):
                ace = ctypes.c_void_p()
                check(security.GetAce(dacl, index, byref(ace)))
                address = require_present(ace.value)
                header = acl._ACE_HEADER.from_address(address)
                if header.AceType not in acl._ALLOW_ACE_TYPES or header.AceFlags & 8:
                    continue
                check(header.AceType == acl._ACCESS_ALLOWED_ACE_TYPE)
                mask = ctypes.c_uint32.from_address(address + 4).value
                # Creating siblings on a volume does not confer delete-child rights.
                if mask & (0x500D0150 if volume else 0x500D0156):
                    principal = ctypes.c_void_p(address + 8)
                    check(
                        _sid(principal) == (1, 3, 4)  # OWNER RIGHTS, after owner verification
                        or security.EqualSid(principal, sid)
                        or security.IsWellKnownSid(principal, acl._WIN_LOCAL_SYSTEM_SID)
                        or security.IsWellKnownSid(principal, acl._WIN_BUILTIN_ADMINISTRATORS_SID),
                        "untrusted writable ancestor",
                    )
        finally:
            kernel.LocalFree(descriptor)


    def replace_host(src, dst):
        # ReplaceFile preserves the existing target DACL. Never ignore merge errors.
        # Capture and restore the raw target DACL by handle so Windows Server auto-inheritance
        # never duplicates inherited (I) ACEs onto unprotected explicit-ACE host configs.
        kernel, _ = acl._get_win_dlls()
        adv = ctypes.WinDLL("advapi32", use_last_error=True)
        adv.GetKernelObjectSecurity.argtypes = [
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_uint32),
        ]
        adv.GetKernelObjectSecurity.restype = ctypes.c_int
        adv.SetKernelObjectSecurity.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_void_p]
        adv.SetKernelObjectSecurity.restype = ctypes.c_int

        h_before = _open(dst, 0x00020000)  # READ_CONTROL
        try:
            needed = ctypes.c_uint32(0)
            adv.GetKernelObjectSecurity(
                ctypes.c_void_p(h_before), acl._DACL_SECURITY_INFORMATION, None, 0, byref(needed)
            )
            if not needed.value:
                raise ctypes.WinError(ctypes.get_last_error())
            sd = ctypes.create_string_buffer(needed.value)
            if not adv.GetKernelObjectSecurity(
                ctypes.c_void_p(h_before),
                acl._DACL_SECURITY_INFORMATION,
                sd,
                needed.value,
                byref(needed),
            ):
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            kernel.CloseHandle(ctypes.c_void_p(h_before))

        if not kernel.ReplaceFileW(str(dst), str(src), None, 0, None, None):
            raise ctypes.WinError(ctypes.get_last_error())

        h_after = _open(dst, 0x00040000)  # WRITE_DAC
        try:
            if not adv.SetKernelObjectSecurity(
                ctypes.c_void_p(h_after), acl._DACL_SECURITY_INFORMATION, sd
            ):
                raise ctypes.WinError(ctypes.get_last_error())
        finally:
            kernel.CloseHandle(ctypes.c_void_p(h_after))


    def _sid(pointer):
        revision, count = ctypes.string_at(pointer, 2)
        check(revision == 1 and count <= 15)
        data = ctypes.string_at(pointer, 8 + count * 4)
        return (
            revision,
            int.from_bytes(data[2:8], "big"),
            *(int.from_bytes(data[offset : offset + 4], "little") for offset in range(8, len(data), 4)),
        )
