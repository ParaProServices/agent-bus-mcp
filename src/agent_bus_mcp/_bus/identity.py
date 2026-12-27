# SPDX-License-Identifier: Apache-2.0
"""Principal records, request identity, and canonical names."""

from __future__ import annotations

import contextvars
import re
import unicodedata
from dataclasses import dataclass, field

from agent_bus_mcp._bus.registry import ALL_SEAT_TOOLS


def _is_valid_utf8_str(value: str) -> bool:
    """Return True if *value* encodes cleanly as UTF-8 (rejects lone surrogates)."""
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:
        return False
    return True


KEY_ID_RE = re.compile(r"^[A-Za-z0-9_-]{4,24}$")


SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


TOKEN_RE = re.compile(r"^agentbus_([A-Za-z0-9_-]{4,24})\.([A-Za-z0-9_-]{24,128})$")


CLIENT_INSTANCE_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$")


SEAT_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")


FACADE_SEAT_RE = re.compile(r"^ext-[a-z0-9][a-z0-9._-]{0,59}$")


CHANNEL_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")


_DISALLOWED_NAME_CATEGORIES = frozenset({"Cf", "Cc", "Mn", "Me", "Mc"})


def canonicalize_sender_name(raw: str) -> tuple[str, bool]:
    """Canonicalize sender name for reserved-principal matching (R4-4).

    Returns ``(canonical_form, has_disallowed_chars)`` where ``canonical_form``
    strips Unicode ``Cf``/``Cc``/``Mn``/``Me``/``Mc`` characters (both before
    and after NFKC normalization), applies NFKC normalization, strips
    leading/trailing whitespace, and casefolds.
    """
    nfkc_raw = unicodedata.normalize("NFKC", raw)
    has_disallowed = (
        (not raw.isascii())
        or (not nfkc_raw.isascii())
        or any(unicodedata.category(ch) in _DISALLOWED_NAME_CATEGORIES for ch in raw)
        or any(unicodedata.category(ch) in _DISALLOWED_NAME_CATEGORIES for ch in nfkc_raw)
    )
    cleaned = "".join(
        ch for ch in nfkc_raw if unicodedata.category(ch) not in _DISALLOWED_NAME_CATEGORIES
    )
    canon = unicodedata.normalize("NFKC", cleaned).strip().casefold()
    return canon, has_disallowed


def _is_forever_reserved(canon: str) -> bool:
    """Return True for server-internal principals that NO caller or key may claim."""
    return canon in ("agent-bus", "agent-bus-security") or canon.startswith("system:")


@dataclass(frozen=True)
class Principal:
    principal_id: str
    seat: str
    principal_kind: str  # "seat" | "facade" | "service"
    client_class: str  # "interactive" | "poller" | "wake-controller" | "cli" | "facade" | "service"
    machine: str
    key_id: str
    scope: str = "bus"  # "bus" | "facade" | "service"
    roles: frozenset[str] = field(default_factory=frozenset)
    allowed_tools: frozenset[str] = field(default_factory=lambda: ALL_SEAT_TOOLS)
    allowed_threads: frozenset[str] | None = None
    allowed_channels: frozenset[str] = field(default_factory=frozenset)
    allowed_recipients: frozenset[str] = field(default_factory=frozenset)
    issued_at: float = 0.0
    expires_at: float | None = None
    revoked_at: float | None = None


@dataclass(frozen=True)
class _KeyRecord:
    principal: Principal
    secret_sha256: str
    # True when the record was already revoked at parse time. Such a record
    # skipped the reader-dependent broadcast-set checks (#34), so it stays
    # revoked for its loaded lifetime even if the clock later moves back.
    revoked_at_parse: bool = False


@dataclass(frozen=True)
class AuthContext:
    correlation_id: str
    auth_mode: str
    auth_status: str  # "ok" | "missing_token" | "malformed_token" | "unknown_token" | "wrong_secret" | "expired_token" | "revoked_token" | "non_canonical_seat"
    principal: Principal | None
    client_instance_header: str | None
    peer_ip: str | None
    http_method: str
    http_path: str

    @property
    def effective_client_instance_id(self) -> str | None:
        if self.client_instance_header:
            return self.client_instance_header
        if self.principal is not None:
            return f"{self.principal.client_class}:{self.principal.key_id}"
        return None


_AUTH_CTX: contextvars.ContextVar[AuthContext | None] = contextvars.ContextVar(
    "agent_bus_auth_ctx", default=None
)
