# SPDX-License-Identifier: Apache-2.0
"""SQLite connections and private database files."""

from __future__ import annotations

import contextlib
import sqlite3
import stat
import sys
from collections.abc import Iterator
from pathlib import Path

from agent_bus_mcp import _write_admission, auth_client
from agent_bus_mcp._bus import provider

_SQLITE_INT_MIN, _SQLITE_INT_MAX = -(2**63), 2**63 - 1


def _mkdir_private_ancestors(target_dir: Path) -> None:
    """Create ``target_dir`` and any missing ancestors with private permissions.

    Only directories that did not already exist are restricted (``0o700`` on
    POSIX; ``protect_windows_path(..., is_dir=True)`` on Windows) so shared
    ancestors like ``/tmp`` or ``$HOME`` are never modified.
    """
    missing: list[Path] = []
    cur = target_dir
    while not cur.exists():
        missing.append(cur)
        parent = cur.parent
        if parent == cur:
            break
        cur = parent
    for d in reversed(missing):
        try:
            d.mkdir(mode=0o700, exist_ok=False)
        except FileExistsError:
            st = provider.auth_server().os.lstat(d)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                raise PermissionError(
                    f"Refusing symlink or non-directory at private path: {d}"
                ) from None
            if (
                provider.auth_server().os.name != "nt"
                and hasattr(provider.auth_server().os, "getuid")
                and st.st_uid != provider.auth_server().os.getuid()
            ):
                raise PermissionError(
                    f"Refusing private directory not owned by current user: {d}"
                ) from None
        if provider.auth_server().os.name != "nt":
            st = provider.auth_server().os.lstat(d)
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
                raise PermissionError(f"Refusing symlink or non-directory at private path: {d}")
            provider.auth_server().os.chmod(d, 0o700)
        else:
            auth_client.protect_windows_path(d, is_dir=True)


class BusStorage:
    db_path: Path
    _wal_anchor_conn: sqlite3.Connection | None

    def _precreate_private_db_files(self) -> None:
        """Atomically pre-create missing DB/WAL/SHM files with private permissions.

        Eliminates the inherited-ACL window between SQLite creating ``bus.db``,
        ``bus.db-wal``, or ``bus.db-shm`` and post-creation ACL tightening.
        Existing files are never overwritten or truncated.
        """
        for p in (
            self.db_path,
            Path(f"{self.db_path}-wal"),
            Path(f"{self.db_path}-shm"),
        ):
            if provider.auth_server().os.name == "nt":
                auth_client.create_private_empty_file_windows(p)
            else:
                flags = (
                    provider.auth_server().os.O_CREAT
                    | provider.auth_server().os.O_EXCL
                    | provider.auth_server().os.O_WRONLY
                    | getattr(provider.auth_server().os, "O_NOFOLLOW", 0)
                )
                try:
                    fd = provider.auth_server().os.open(str(p), flags, 0o600)
                    provider.auth_server().os.close(fd)
                except FileExistsError:
                    pass

    @contextlib.contextmanager
    def _conn(self) -> Iterator[sqlite3.Connection]:
        active = _write_admission.transaction(self)
        if active is not None:
            with active.nested() as nested:
                yield nested
            return
        self._precreate_private_db_files()
        self._protect_db_files()
        c = provider.auth_server().sqlite3.connect(
            str(self.db_path), timeout=30, isolation_level=None
        )
        c.row_factory = provider.auth_server().sqlite3.Row
        try:
            c.execute("PRAGMA busy_timeout=30000")
            for attempt in range(10):
                try:
                    c.execute("PRAGMA journal_mode=WAL")
                    break
                except provider.auth_server().sqlite3.OperationalError as exc:
                    msg = str(exc).lower()
                    if attempt == 9 or ("locked" not in msg and "busy" not in msg):
                        raise
                    provider.auth_server().time.sleep(0.05 * (attempt + 1))
            self._protect_db_files()
        except BaseException:
            c.close()
            raise
        try:
            yield c
        except BaseException:
            if c.in_transaction:
                c.execute("ROLLBACK")
            raise
        finally:
            try:
                try:
                    self._protect_db_files()
                except Exception as exc:  # never turn a committed write into an error
                    # stderr may be closed/unwritable
                    with contextlib.suppress(Exception):
                        sys.stderr.write(
                            f"agent-bus-mcp: post-commit DB file protection failed "
                            f"({type(exc).__name__})\n"
                        )
            finally:
                c.close()

    def _protect_db_files(self) -> None:
        """Reject symlinked DB/sidecar paths and restrict them to private permissions."""
        for p in (
            self.db_path,
            Path(f"{self.db_path}-wal"),
            Path(f"{self.db_path}-shm"),
        ):
            try:
                st = provider.auth_server().os.lstat(p)
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode):
                raise PermissionError(f"Refusing symlinked database file: {p}")
            if not stat.S_ISREG(st.st_mode):
                raise PermissionError(f"Refusing non-regular database file: {p}")
            if provider.auth_server().os.name != "nt":
                if stat.S_IMODE(st.st_mode) & 0o077:
                    provider.auth_server().os.chmod(p, 0o600)
            else:
                try:
                    auth_client._verify_windows_dacl(p)
                except auth_client.BusAuthConfigError:
                    auth_client.protect_windows_path(p, is_dir=False)

    def _anchor_wal(self) -> None:
        if provider.auth_server().os.name == "nt" and self._wal_anchor_conn is None:
            # Hold an idle WAL anchor connection for the instance lifetime on Windows so
            # SQLite does not delete and recreate -wal/-shm sidecars with inherited
            # parent-directory ACLs between requests.
            anchor = provider.auth_server().sqlite3.connect(
                str(self.db_path),
                timeout=30,
                isolation_level=None,
                check_same_thread=False,
            )
            try:
                anchor.execute("PRAGMA journal_mode=WAL")
                anchor.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone()
            except Exception:
                anchor.close()
                raise
            self._wal_anchor_conn = anchor
