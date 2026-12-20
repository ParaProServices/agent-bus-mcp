# SPDX-License-Identifier: Apache-2.0
"""File operations inside a private, owner-controlled directory."""

import hashlib
import json
import os
import secrets
import shutil
import stat
import sys
from contextlib import contextmanager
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


def safe(path):
    check(path.is_absolute() and not path.anchor.startswith("\\\\"), "absolute local path")
    for part in path.parts[1:]:
        check(
            part not in (".", "..")
            and part == part.rstrip(". ")
            and not PureWindowsPath(part).is_reserved()
            and not any(c in part for c in ':\\/*?"<>|\0'),
            "path component",
        )
    return path


def relative(root, key):
    path = safe(root / key)
    check(path != root and path.relative_to(root).as_posix() == key, "invalid relative path")
    return path


def _check_mode(info, directory):
    if os.name != "nt":
        check(
            info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == (0o700 if directory else 0o600),
            "permissions",
        )


@contextmanager
def pinned(path, strict=True):
    safe(path)
    if os.name == "nt":
        with win.pinned(path, strict) as handle:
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


def inspect_parent(path):
    path = safe(path)
    while not path.exists():
        check(not path.is_symlink() and path.parent != path)
        path = path.parent
    with pinned(path, False):
        if os.name == "nt":
            win.verify_parent(path)
        return path


def private(path):
    safe(path)
    if not path.exists():
        if not path.parent.exists():
            private(path.parent)
        with pinned(path.parent, False) as fd:
            try:
                if os.name == "nt":
                    win.mkdir(path)
                else:
                    os.mkdir(path.name, 0o700, dir_fd=fd)
                    os.fsync(fd)
            except FileExistsError:
                pass
    with pinned(path):
        return path


def identity(path):
    info = path.lstat()
    check(stat.S_ISREG(info.st_mode) and info.st_nlink == 1, "file type or links")
    _check_mode(info, False)
    return info


def stream(path, mode="rb"):
    safe(path)
    write = mode != "rb"
    create = mode == "xb"
    with pinned(path.parent) as parent:
        if not create:
            identity(path)
        if os.name == "nt":
            fd = win.descriptor(path, write, create)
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


def load(path):
    with stream(path) as f:
        before = os.fstat(f.fileno())
        data = f.read()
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
    if os.name != "nt":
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
        if os.name == "nt":
            path.unlink()
        else:
            os.unlink(path.name, dir_fd=fd)
            os.fsync(fd)


def move(src, dst, *, overwrite=False):
    safe(src)
    safe(dst)
    with pinned(src.parent) as a, pinned(dst.parent) as b:
        old = identity(src)
        if os.path.lexists(dst):
            check(overwrite, "destination exists")
            identity(dst)
        if os.name == "nt":
            os.replace(src, dst)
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


def lease(path):
    try:
        create(path)
    except FileExistsError:
        pass
    f = stream(path, "r+b")
    try:
        if os.name == "nt":
            win.lock(f.fileno())
        else:
            import fcntl

            fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return f
    except OSError as exc:
        f.close()
        raise ManagedError(Evidence.CONFLICT, Exit.CONFLICT) from exc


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
