#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Stable Python facade for the authenticated SQLite MCP coordination bus.

Implementation lives in the private _bus package. Runtime seams are resolved
against this module so consumers can rebind them after either import order.
"""

from __future__ import annotations

import contextlib as contextlib
import contextvars as contextvars
import datetime as datetime
import hashlib as hashlib
import hmac as hmac
import ipaddress as ipaddress
import json as json
import logging as logging
import math as math
import os as os
import re as re
import secrets as secrets
import sqlite3 as sqlite3
import stat as stat
import sys as sys
import threading as threading
import time as time
import unicodedata as unicodedata
import uuid as uuid
from collections.abc import AsyncIterator as AsyncIterator
from collections.abc import Callable as Callable
from collections.abc import Iterable as Iterable
from collections.abc import Iterator as Iterator
from dataclasses import dataclass as dataclass
from dataclasses import field as field
from dataclasses import replace as replace
from pathlib import Path as Path
from types import ModuleType as _ModuleType
from typing import Any as Any

from mcp.server.fastmcp import FastMCP as FastMCP
from mcp.server.fastmcp.exceptions import ToolError as ToolError
from mcp.server.transport_security import TransportSecuritySettings as TransportSecuritySettings
from mcp.types import ToolAnnotations as ToolAnnotations
from pydantic import StrictBool as StrictBool
from pydantic import StrictFloat as StrictFloat
from pydantic import StrictInt as StrictInt

from agent_bus_mcp import _write_admission as _write_admission
from agent_bus_mcp import auth_client as auth_client
from agent_bus_mcp._bus.audit import _LOGGER as _LOGGER
from agent_bus_mcp._bus.audit import (
    _SEQUENCE_ISOLATED_ALERT_RESULTS as _SEQUENCE_ISOLATED_ALERT_RESULTS,
)
from agent_bus_mcp._bus.audit import _Mode0600RotatingFileHandler as _Mode0600RotatingFileHandler
from agent_bus_mcp._bus.audit import _SanitizedAuditLogger as _SanitizedAuditLogger
from agent_bus_mcp._bus.framing import _mcp_json_bytes as _mcp_json_bytes
from agent_bus_mcp._bus.identity import _AUTH_CTX as _AUTH_CTX
from agent_bus_mcp._bus.identity import _DISALLOWED_NAME_CATEGORIES as _DISALLOWED_NAME_CATEGORIES
from agent_bus_mcp._bus.identity import CHANNEL_NAME_RE as CHANNEL_NAME_RE
from agent_bus_mcp._bus.identity import CLIENT_INSTANCE_RE as CLIENT_INSTANCE_RE
from agent_bus_mcp._bus.identity import FACADE_SEAT_RE as FACADE_SEAT_RE
from agent_bus_mcp._bus.identity import KEY_ID_RE as KEY_ID_RE
from agent_bus_mcp._bus.identity import SEAT_NAME_RE as SEAT_NAME_RE
from agent_bus_mcp._bus.identity import SHA256_HEX_RE as SHA256_HEX_RE
from agent_bus_mcp._bus.identity import TOKEN_RE as TOKEN_RE
from agent_bus_mcp._bus.identity import AuthContext as AuthContext
from agent_bus_mcp._bus.identity import Principal as Principal
from agent_bus_mcp._bus.identity import _is_forever_reserved as _is_forever_reserved
from agent_bus_mcp._bus.identity import _is_valid_utf8_str as _is_valid_utf8_str
from agent_bus_mcp._bus.identity import _KeyRecord as _KeyRecord
from agent_bus_mcp._bus.identity import canonicalize_sender_name as canonicalize_sender_name
from agent_bus_mcp._bus.instance import AuthenticatedBusInstance as AuthenticatedBusInstance
from agent_bus_mcp._bus.instance import (
    build_scratch_authenticated_app as build_scratch_authenticated_app,
)
from agent_bus_mcp._bus.keys import AuthKeyStore as AuthKeyStore
from agent_bus_mcp._bus.keys import AuthRegistrySyncError as AuthRegistrySyncError
from agent_bus_mcp._bus.keys import _default_machine_from_env as _default_machine_from_env
from agent_bus_mcp._bus.keys import _registry_record_error as _registry_record_error
from agent_bus_mcp._bus.keys import mint_token as mint_token
from agent_bus_mcp._bus.keys import sync_auth_directory as sync_auth_directory
from agent_bus_mcp._bus.keys import write_auth_keys_file as write_auth_keys_file
from agent_bus_mcp._bus.limits import _AnonymousRejectionTracker as _AnonymousRejectionTracker
from agent_bus_mcp._bus.limits import _PerKeyRateLimiter as _PerKeyRateLimiter
from agent_bus_mcp._bus.limits import _TokenBucket as _TokenBucket
from agent_bus_mcp._bus.policy import (
    _MAX_INSECURE_OVERRIDE_SECONDS as _MAX_INSECURE_OVERRIDE_SECONDS,
)
from agent_bus_mcp._bus.policy import BROADCAST_INBOXES as BROADCAST_INBOXES
from agent_bus_mcp._bus.policy import (
    DEFAULT_FACADE_MAX_STORED_BYTES as DEFAULT_FACADE_MAX_STORED_BYTES,
)
from agent_bus_mcp._bus.policy import (
    DEFAULT_FACADE_MAX_STORED_MESSAGES as DEFAULT_FACADE_MAX_STORED_MESSAGES,
)
from agent_bus_mcp._bus.policy import DEFAULT_LOOP_WINDOW_SECONDS as DEFAULT_LOOP_WINDOW_SECONDS
from agent_bus_mcp._bus.policy import DEFAULT_MAX_HOPS as DEFAULT_MAX_HOPS
from agent_bus_mcp._bus.policy import DEFAULT_MAX_THREAD_TURNS as DEFAULT_MAX_THREAD_TURNS
from agent_bus_mcp._bus.policy import STATIC_RESERVED_SENDERS as STATIC_RESERVED_SENDERS
from agent_bus_mcp._bus.policy import VALID_AUTH_MODES as VALID_AUTH_MODES
from agent_bus_mcp._bus.policy import VALID_ROLES as VALID_ROLES
from agent_bus_mcp._bus.policy import VALID_SCOPES as VALID_SCOPES
from agent_bus_mcp._bus.policy import VALID_TUNNEL_MODES as VALID_TUNNEL_MODES
from agent_bus_mcp._bus.policy import _broadcast_inboxes_from_env as _broadcast_inboxes_from_env
from agent_bus_mcp._bus.policy import (
    _facade_max_stored_bytes_from_env as _facade_max_stored_bytes_from_env,
)
from agent_bus_mcp._bus.policy import (
    _facade_max_stored_messages_from_env as _facade_max_stored_messages_from_env,
)
from agent_bus_mcp._bus.policy import _loop_window_seconds_from_env as _loop_window_seconds_from_env
from agent_bus_mcp._bus.policy import _max_hops_from_env as _max_hops_from_env
from agent_bus_mcp._bus.policy import _max_thread_turns_from_env as _max_thread_turns_from_env
from agent_bus_mcp._bus.policy import _read_budget_from_env as _read_budget_from_env
from agent_bus_mcp._bus.policy import _reserved_senders_from_env as _reserved_senders_from_env
from agent_bus_mcp._bus.policy import _validate_positive_quota as _validate_positive_quota
from agent_bus_mcp._bus.policy import parse_insecure_override_until as parse_insecure_override_until
from agent_bus_mcp._bus.policy import resolve_effective_auth_mode as resolve_effective_auth_mode
from agent_bus_mcp._bus.presence import DARK_READER_SENDER as DARK_READER_SENDER
from agent_bus_mcp._bus.presence import POLLER_LIVE_PHRASING_SECONDS as POLLER_LIVE_PHRASING_SECONDS
from agent_bus_mcp._bus.presence import PRESENCE_STATUS_MAX_SECONDS as PRESENCE_STATUS_MAX_SECONDS
from agent_bus_mcp._bus.presence import PRESENCE_STATUSES as PRESENCE_STATUSES
from agent_bus_mcp._bus.presence import STALE_RECIPIENT_WARN_SECONDS as STALE_RECIPIENT_WARN_SECONDS
from agent_bus_mcp._bus.presence import (
    UNREAD_RECIPIENT_WARN_SECONDS as UNREAD_RECIPIENT_WARN_SECONDS,
)
from agent_bus_mcp._bus.presence import (
    _unread_warn_seconds_from_env as _unread_warn_seconds_from_env,
)
from agent_bus_mcp._bus.registry import _FACADE_ACK_MAX_IDS as _FACADE_ACK_MAX_IDS
from agent_bus_mcp._bus.registry import _FACADE_ALLOWED_ARG_KEYS as _FACADE_ALLOWED_ARG_KEYS
from agent_bus_mcp._bus.registry import _FACADE_MAX_BODY_BYTES as _FACADE_MAX_BODY_BYTES
from agent_bus_mcp._bus.registry import _FACADE_MAX_CHANNELS as _FACADE_MAX_CHANNELS
from agent_bus_mcp._bus.registry import _FACADE_POLL_MAX_LIMIT as _FACADE_POLL_MAX_LIMIT
from agent_bus_mcp._bus.registry import _FACADE_TOOL_ANNOTATIONS as _FACADE_TOOL_ANNOTATIONS
from agent_bus_mcp._bus.registry import _FACADE_TOOL_SCHEMAS as _FACADE_TOOL_SCHEMAS
from agent_bus_mcp._bus.registry import ALL_SEAT_TOOLS as ALL_SEAT_TOOLS
from agent_bus_mcp._bus.registry import BUS_SCOPE_TOOLS as BUS_SCOPE_TOOLS
from agent_bus_mcp._bus.registry import FACADE_ONLY_TOOLS as FACADE_ONLY_TOOLS
from agent_bus_mcp._bus.registry import FACADE_SCOPE_TOOLS as FACADE_SCOPE_TOOLS
from agent_bus_mcp._bus.registry import POLLER_ALLOWED_TOOLS as POLLER_ALLOWED_TOOLS
from agent_bus_mcp._bus.registry import WAKE_PAGE_MAX as WAKE_PAGE_MAX
from agent_bus_mcp._bus.registry import is_scoped_service_tools as is_scoped_service_tools
from agent_bus_mcp._bus.storage import _SQLITE_INT_MAX as _SQLITE_INT_MAX
from agent_bus_mcp._bus.storage import _SQLITE_INT_MIN as _SQLITE_INT_MIN
from agent_bus_mcp._bus.storage import _mkdir_private_ancestors as _mkdir_private_ancestors
from agent_bus_mcp._bus.tools.delivery import _IDEMPOTENCY_KEY as _IDEMPOTENCY_KEY
from agent_bus_mcp._bus.tools.delivery import _IDEMPOTENCY_KEY_ERROR as _IDEMPOTENCY_KEY_ERROR
from agent_bus_mcp._bus.tools.inbox import _BROADCAST_REFUSAL_DETAIL as _BROADCAST_REFUSAL_DETAIL
from agent_bus_mcp._bus.tools.inbox import _BROADCAST_WAKE_SUBJECT as _BROADCAST_WAKE_SUBJECT
from agent_bus_mcp._bus.tools.inbox import BROADCAST_WAKE_MAX_AGE_S as BROADCAST_WAKE_MAX_AGE_S
from agent_bus_mcp._bus.tools.inbox import BROADCAST_WAKE_THREADS as BROADCAST_WAKE_THREADS
from agent_bus_mcp._bus.tools.inbox import (
    UNTRUSTED_CONTENT_TRUST_LABEL as UNTRUSTED_CONTENT_TRUST_LABEL,
)
from agent_bus_mcp._bus.tools.inbox import _broadcast_row_wakes as _broadcast_row_wakes
from agent_bus_mcp._bus.transport import PROXY_FORWARDING_HEADERS as PROXY_FORWARDING_HEADERS
from agent_bus_mcp._bus.transport import BusAuthMiddleware as BusAuthMiddleware
from agent_bus_mcp._bus.transport import MCPTool as MCPTool
from agent_bus_mcp._bus.transport import _addr_is_loopback as _addr_is_loopback
from agent_bus_mcp._bus.transport import _is_loopback_host_header as _is_loopback_host_header
from agent_bus_mcp._bus.transport import _is_loopback_ip as _is_loopback_ip
from agent_bus_mcp._bus.transport import _is_valid_port_str as _is_valid_port_str
from agent_bus_mcp._bus.transport import _ScopeFilteredFastMCP as _ScopeFilteredFastMCP
from agent_bus_mcp._credentials import credential_shape as credential_shape

_pydantic_core: _ModuleType | None
try:
    import pydantic_core as _pydantic_core
except ImportError:  # pragma: no cover -- FastMCP depends on pydantic_core
    _pydantic_core = None
