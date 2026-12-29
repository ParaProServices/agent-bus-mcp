# SPDX-License-Identifier: Apache-2.0
"""Redacted failures shared by managed commands."""

from enum import IntEnum, StrEnum
from typing import TypeVar

Exit = IntEnum(
    "Exit",
    {"OK": 0, "OPERATION": 1, "REFUSED": 2, "OWNER_LOST": 3, "UNKNOWN": 4, "CONFLICT": 5},
)


class Evidence(StrEnum):
    STORAGE_BLOCKED = "storage_blocked"
    LOW_STORAGE = "low_storage"
    AUDIT_CHECKPOINT_FAILED = "audit_checkpoint_failed"
    SCHEMA_TOO_NEW = "schema_too_new"
    FTS5_UNAVAILABLE = "fts5_unavailable"
    CONFLICT = "managed_conflict"
    INVALID = "invalid_state"


class ManagedError(ValueError):
    def __init__(self, code, exit_code=Exit.REFUSED):
        self.code = str(code)
        self.exit_code = exit_code
        super().__init__(self.code)


def check(value, reason=Evidence.INVALID):
    if not value:
        raise ManagedError(reason)


_T = TypeVar("_T")


def require_present(value: _T | None, reason: str = Evidence.INVALID) -> _T:
    """Reject a missing value while keeping valid zero and empty values."""
    if value is None:
        raise ManagedError(reason)
    return value


def match(value):
    if not value:
        raise ManagedError(Evidence.CONFLICT, Exit.CONFLICT)
