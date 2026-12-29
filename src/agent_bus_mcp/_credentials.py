# SPDX-License-Identifier: Apache-2.0
"""Pure-stdlib pre-write credential-shape detector shared by server and auth modules."""

from __future__ import annotations

import base64
import json
import re

AGENTBUS_TOKEN_SHAPE = re.compile(
    r"(?<![A-Za-z0-9])agentbus_[A-Za-z0-9_-]{4,24}\.[A-Za-z0-9_-]{24,128}(?![A-Za-z0-9])"
)

_CREDENTIAL_PATTERNS = (
    (
        "github_token",
        re.compile(
            r"(?<![A-Za-z0-9])(?:(?:ghp_|gho_)[A-Za-z0-9]{20,}(?![A-Za-z0-9])"
            r"|github_pat_[A-Za-z0-9][A-Za-z0-9_]{31,}(?![A-Za-z0-9_]))"
        ),
    ),
    (
        "stripe_live_key",
        re.compile(
            r"(?<![A-Za-z0-9])(?:sk_live_|rk_live_)[A-Za-z0-9]{20,}(?![A-Za-z0-9])"
        ),
    ),
    (
        "supabase_pat",
        re.compile(r"(?<![A-Za-z0-9])sbp_[A-Za-z0-9]{32,}(?![A-Za-z0-9])"),
    ),
    (
        "agent_bus_token",
        AGENTBUS_TOKEN_SHAPE,
    ),
    (
        "agent_bus_claim_token",
        re.compile(r"(?<![A-Za-z0-9])abclaim_[A-Za-z0-9_-]{43}(?![A-Za-z0-9_-])"),
    ),
    (
        "anthropic_api_key",
        re.compile(
            r"(?<![A-Za-z0-9])sk-ant-[A-Za-z0-9_-]{20,}(?![A-Za-z0-9_-])"
        ),
    ),
    (
        "openai_api_key",
        re.compile(
            r"(?<![A-Za-z0-9])sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}(?![A-Za-z0-9_-])"
        ),
    ),
    (
        "slack_token",
        re.compile(
            r"(?<![A-Za-z0-9])xox[baprs]-[A-Za-z0-9-]{10,}(?![A-Za-z0-9-])"
        ),
    ),
    (
        "aws_access_key",
        re.compile(r"(?<![A-Za-z0-9])AKIA[0-9A-Z]{16}(?![A-Za-z0-9])"),
    ),
    (
        "private_key",
        re.compile(
            r"-----BEGIN (?:(?:[A-Z0-9]+ )*PRIVATE KEY|PGP PRIVATE KEY BLOCK)-----"
        ),
    ),
)

_JWT_SHAPE = re.compile(
    r"(?=(?<![A-Za-z0-9_-])([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]+)\.([A-Za-z0-9_-]*)(?![A-Za-z0-9_-]))"
)

_URI_AUTHORITY = re.compile(
    r"(?<![A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]*://([^\s/?#<>\"]+)"
)

_SNAKE = (
    r"(?:_[0-9_]*(?:[a-z][a-z0-9_]*|[A-Z][A-Z0-9_]*)?"
    r"|[a-z][a-z0-9_]*"
    r"|[A-Z][A-Z0-9_]*)"
)

_PLACEHOLDER_PASSWORD = re.compile(
    r"\$[A-Z_][A-Z0-9_]*"
    r"|\$\{[A-Z_][A-Z0-9_]*\}"
    r"|%[A-Z_][A-Z0-9_]*%"
    r"|\{\{" + _SNAKE + r"(?:\." + _SNAKE + r")*\}\}"
    r"|\{" + _SNAKE + r"\}"
    r"|(?i:password|pass|passwd|pw|secret|user|username|changeme|x{3,})"
    r"|\*{3,}"
)


def credential_shape(value: str) -> str | None:
    """Return only a class label when value looks like a credential; never return matched text."""
    if not value:
        return None
    for kind, pattern in _CREDENTIAL_PATTERNS:
        if pattern.search(value):
            return kind
    for match in _JWT_SHAPE.finditer(value):
        header_text, claims_text, signature_text = match.groups()
        header_text = header_text.lstrip("_")
        signatures = [signature_text]
        for fence in ("_", "__"):
            if signature_text.endswith(fence):
                signatures.append(signature_text[: -len(fence)])
        for signature_candidate in signatures:
            try:
                header_bytes, claims_bytes, signature = (
                    base64.b64decode(
                        segment + "=" * (-len(segment) % 4),
                        altchars=b"-_",
                        validate=True,
                    )
                    for segment in (header_text, claims_text, signature_candidate)
                )
                header = json.loads(header_bytes.decode("utf-8"))
                claims = json.loads(claims_bytes.decode("utf-8"))
            except (ValueError, RecursionError):
                continue
            if (
                isinstance(header, dict)
                and isinstance(header.get("alg"), str)
                and header["alg"]
                and isinstance(claims, dict)
                and (signature or header["alg"] == "none")
            ):
                return "jwt"
    for match in _URI_AUTHORITY.finditer(value):
        userinfo, at, host = match.group(1).rpartition("@")
        _username, colon, password = userinfo.partition(":")
        if (
            at
            and host
            and colon
            and password
            and not _PLACEHOLDER_PASSWORD.fullmatch(password)
        ):
            return "uri_password"
    return None
