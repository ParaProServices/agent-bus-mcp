# SPDX-License-Identifier: Apache-2.0
"""File operations inside a private, owner-controlled directory."""

import errno
import hashlib
import json
import ntpath
import os
import random
import secrets
import shutil
import stat
import sys
import time
from contextlib import contextmanager, suppress
from contextvars import ContextVar
from pathlib import PureWindowsPath

from ._errors import Evidence, Exit, ManagedError, check

if os.name == "nt":
    from . import _windows_io as win


def canonical(obj):
    return (
        json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)
        + "\n"
    ).encode()


def decode(raw):
    def unique(pairs):
        result = dict(pairs)
        check(len(result) == len(pairs), "duplicate key")
        return result

    obj = json.loads(raw.decode("utf8"), object_pairs_hook=unique)
    canonical(obj)
    return obj


def sha(data):
    return hashlib.sha256(data).hexdigest()


def _windows_reserved(name):
    """Whether Windows reserves this file name, on every platform. pathlib's own check is gone in Python 3.15."""
    if sys.version_info >= (3, 13):
        return ntpath.isreserved(name)
    return PureWindowsPath(name).is_reserved()


def safe(path):
    check(path.is_absolute() and not path.anchor.startswith("\\\\"), "absolute local path")
    for part in path.parts[1:]:
        check(
            part not in (".", "..")
            and part == part.rstrip(". ")
            and not _windows_reserved(part)
            and not any(c in part for c in ':\\/*?"<>|\0'),
            "path component",
        )
    return path


def relative(root, key):
    path = safe(root / key)
    check(path != root and path.relative_to(root).as_posix() == key, "invalid relative path")
    return path


def _check_mode(info, directory):
    if sys.platform != "win32":
        check(
            info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == (0o700 if directory else 0o600),
            "permissions",
        )


_host = ContextVar("host_file", default=None)


@contextmanager
def host_access(path):
    """Relax private mode solely for this attested file and its trusted directory."""
    safe(path)
    token = _host.set(path)
    try:
        try:
            inspect_parent(path.parent)
        except PermissionError:
            raise ManagedError("unsafe_host_config") from None
        yield
    finally:
        _host.reset(token)


@contextmanager
def pinned(path, strict=True):
    safe(path)
    host = _host.get()
    if host and path == host.parent:
        strict = False
    if sys.platform == "win32":
        with win.pinned(path, strict) as handle:
            if host and path == host.parent:
                _trusted_windows(path)
            yield handle
        return
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(path.anchor, flags)
    try:
        for name in path.parts[1:]:
            next_fd = os.open(name, flags, dir_fd=fd)
            os.close(fd)
            fd = next_fd
            info = os.fstat(fd)
            check(info.st_uid in (0, os.geteuid()), "ancestor owner")
            check(not info.st_mode & 0o022 or info.st_mode & stat.S_ISVTX, "writable ancestor")
        if strict:
            _check_mode(os.fstat(fd), True)
        yield fd
        check(os.path.samestat(os.fstat(fd), path.lstat()), "directory changed")
    finally:
        os.close(fd)


def _trusted_windows(path):
    if sys.platform != "win32":
        raise ManagedError("unsafe_parent")
    try:
        for parent in (*reversed(path.parents), path):
            win.verify_parent(parent)
    except (RuntimeError, PermissionError):
        raise ManagedError("unsafe_parent") from None


def inspect_parent(path):
    path = safe(path)
    while not path.exists():
        check(not path.is_symlink() and path.parent != path)
        path = path.parent
    with pinned(path, False):
        if sys.platform == "win32":
            _trusted_windows(path)
        return path


def private(path):
    safe(path)
    if not path.exists():
        if not path.parent.exists():
            private(path.parent)
        with pinned(path.parent, False) as fd:
            try:
                if sys.platform == "win32":
                    win.mkdir(path)
                else:
                    os.mkdir(path.name, 0o700, dir_fd=fd)
                    os.fsync(fd)
            except FileExistsError:
                pass
    with pinned(path):
        return path


def identity(path, *, may_vanish=False):
    info = path.lstat()
    if may_vanish and stat.S_ISREG(info.st_mode) and info.st_nlink == 0:
        # Linux can still show a file for a moment while another process deletes it.
        raise FileNotFoundError(errno.ENOENT, "file is being deleted", str(path))
    check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "file type or links")
    if path == _host.get() and sys.platform != "win32":
        check(info.st_uid == os.geteuid() and not info.st_mode & 0o7022, "unsafe_host_config")
    else:
        _check_mode(info, False)
    return info


def stream(path, mode="rb", *, deadline=None):
    safe(path)
    write = mode != "rb"
    create = mode == "xb"
    with pinned(path.parent) as parent:
        if not create:
            identity(path)
        if sys.platform == "win32":
            fd = win.descriptor(path, write, create, host=path == _host.get(), deadline=deadline)
        else:
            flags = os.O_NOFOLLOW | os.O_NONBLOCK | (os.O_RDWR if write else os.O_RDONLY)
            if create:
                flags |= os.O_CREAT | os.O_EXCL
            fd = os.open(path.name, flags, 0o600, dir_fd=parent)
        try:
            check(os.path.samestat(os.fstat(fd), identity(path)), "unstable handle")
            return os.fdopen(fd, "wb" if create else mode)
        except BaseException:
            os.close(fd)
            raise


def load(path, *, limit=None):
    with stream(path) as f:
        before = os.fstat(f.fileno())
        if limit is not None:
            check(before.st_size <= limit, "file_too_large")
        data = f.read(-1 if limit is None else limit + 1)
        check(limit is None or len(data) <= limit, "file_too_large")
        after = identity(path)
        check(
            os.path.samestat(before, after)
            and before.st_mtime_ns == after.st_mtime_ns
            and before.st_size == len(data) == after.st_size,
            "unstable read",
        )
        return data


def digest(path):
    with stream(path) as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def read(path):
    raw = load(path)
    value = decode(raw)
    check(raw == canonical(value), "noncanonical metadata")
    return value


def sync_directory(path):
    if sys.platform != "win32":
        with pinned(path) as fd:
            os.fsync(fd)


def create(path, data=b""):
    with stream(path, "xb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    sync_directory(path.parent)


def remove(path):
    with pinned(path.parent) as fd:
        identity(path)
        if sys.platform == "win32":
            path.unlink()
        else:
            os.unlink(path.name, dir_fd=fd)
            os.fsync(fd)


def move(src, dst, *, overwrite=False):
    safe(src)
    safe(dst)
    with pinned(src.parent) as a, pinned(dst.parent) as b:
        old = identity(src)
        host = dst == _host.get() and overwrite
        if os.path.lexists(dst):
            check(overwrite, "destination exists")
            prior = identity(dst)
            if host and sys.platform != "win32":
                with stream(src, "r+b") as staged:
                    os.fchown(staged.fileno(), -1, prior.st_gid)
                    os.fchmod(staged.fileno(), stat.S_IMODE(prior.st_mode))
                    os.fsync(staged.fileno())
        else:
            check(not host, "host_plan_drift")
        if host and sys.platform == "win32":
            win.replace_host(src, dst)
        elif sys.platform == "win32":
            # Windows readers open handles without FILE_SHARE_DELETE, so os.replace can
            # hit a brief sharing violation (WinError 5/32) during concurrent reads.
            windows_retry(os.replace, src, dst)
        else:
            os.replace(src.name, dst.name, src_dir_fd=a, dst_dir_fd=b)
            os.fsync(b)
            os.fsync(a)
        check(os.path.samestat(old, identity(dst)), "publication changed")


def publish(path, chunks, *, overwrite=True):
    tmp = path.with_name(".publish-" + secrets.token_hex(16))
    h = hashlib.sha256()
    f = stream(tmp, "xb")
    try:
        with f:
            for data in chunks:
                h.update(data)
                f.write(data)
            f.flush()
            os.fsync(f.fileno())
        move(tmp, path, overwrite=overwrite)
        check(digest(path) == h.hexdigest(), "publication")
    finally:
        if tmp.exists():
            remove(tmp)


def replace(path, data):
    publish(path, [data])


def persist(path, obj):
    replace(path, canonical(obj))


def windows_retry(operation, *args, deadline=None, **kwargs):
    delays = (0.025, 0.05, 0.1, 0.2, 0.4)
    for delay in (*delays, None):
        try:
            return operation(*args, **kwargs)
        except OSError as exc:
            winerror = getattr(exc, "winerror", None)
            sharing = winerror in (5, 32, 33) or winerror is None and exc.errno == errno.EACCES
            if not sharing or delay is None:
                raise
            if deadline is not None:
                remaining = deadline - time.perf_counter()
                if remaining <= delay:
                    raise
            time.sleep(delay)


def busy(path):
    if not path.exists():
        return False
    try:
        _lock(path).close()
    except ManagedError as exc:
        if exc.exit_code == Exit.CONFLICT:
            return True
        raise
    return False


def lease(path):
    with suppress(FileExistsError):
        create(path)
    return _lock(path)


def lease_retry(path, *, deadline, create_file=True, step_min_s=0.005, step_max_s=0.020):
    """Acquire an advisory OS lock with jittered bounded retry up to perf_counter deadline."""
    if create_file and not path.exists():
        with suppress(FileExistsError):
            create(path)
    while True:
        try:
            return _lock(path, deadline=deadline)
        except ManagedError as exc:
            if exc.exit_code != Exit.CONFLICT:
                raise
            rem = deadline - time.perf_counter()
            if rem <= 0:
                raise
            time.sleep(min(rem, random.uniform(step_min_s, step_max_s)))


def _is_lock_contention(exc):
    if isinstance(exc, BlockingIOError):
        return True
    if sys.platform == "win32":
        winerr = getattr(exc, "winerror", None)
        return winerr in (32, 33) or winerr is None and exc.errno in (errno.EACCES, errno.EAGAIN)
    return exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK, errno.EACCES)


def _lock(path, *, deadline=None):
    try:
        f = stream(path, "r+b") if deadline is None else stream(path, "r+b", deadline=deadline)
    except FileNotFoundError:
        raise
    except OSError as exc:
        if sys.platform == "win32" and getattr(exc, "winerror", None) in (32, 33):
            raise ManagedError(Evidence.CONFLICT, Exit.CONFLICT) from exc
        raise ManagedError("lock_io_error", Exit.OPERATION) from exc
    try:
        if sys.platform == "win32":
            win.lock(f.fileno())
        else:
            import fcntl

            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return f
    except OSError as exc:
        f.close()
        if _is_lock_contention(exc):
            raise ManagedError(Evidence.CONFLICT, Exit.CONFLICT) from exc
        raise ManagedError("lock_io_error", Exit.OPERATION) from exc


def stream_shared_ro(path, *, sqlite_journal=False):
    """Open regular single-link owner-private file read-only allowing concurrent replace on Windows."""
    safe(path)
    check(not sqlite_journal or path.name == "coordinator.sqlite3-journal")
    with pinned(path.parent) as parent:
        identity(path, may_vanish=sqlite_journal)
        if sys.platform == "win32":
            fd = win.descriptor_shared_ro(path, sqlite_journal=sqlite_journal)
        else:
            fd = os.open(path.name, os.O_NOFOLLOW | os.O_NONBLOCK | os.O_RDONLY, dir_fd=parent)
        try:
            same = os.path.samestat(os.fstat(fd), identity(path, may_vanish=sqlite_journal))
            if sqlite_journal and not same:
                # SQLite deletes its journal after each write and makes a new one for the next.
                raise FileNotFoundError(errno.ENOENT, "journal was replaced", str(path))
            check(same, "unstable handle")
            return os.fdopen(fd, "rb")
        except BaseException:
            os.close(fd)
            raise


def reserve(*paths):
    for path in paths:
        try:
            free = shutil.disk_usage(path).free
        except OSError:
            free = None
        if type(free) is not int or free <= 2**28:
            raise ManagedError(Evidence.STORAGE_BLOCKED, Exit.OPERATION)
        if free <= 2**30:
            print(Evidence.LOW_STORAGE, file=sys.stderr)
