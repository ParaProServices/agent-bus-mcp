# SPDX-License-Identifier: Apache-2.0
"""Tool metadata, scope grants, and ordered registration."""

from __future__ import annotations

from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from agent_bus_mcp._bus.instance import AuthenticatedBusInstance
from collections.abc import Callable

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations

from agent_bus_mcp._bus.storage import _SQLITE_INT_MAX

WAKE_PAGE_MAX = 200


ALL_SEAT_TOOLS = frozenset(
    {
        "whoami",
        "ping",
        "send_message",
        "read_inbox",
        "read_inbox_ids",
        "read_inbox_status",
        "read_broadcast_headers",
        "read_broadcast_wake_ids",
        "get_message",
        "ack_message",
        "complete_message",
        "read_changelog",
        "list_agents",
        "acquire_lease",
        "renew_lease",
        "release_lease",
        "list_leases",
        "search_messages",
        "claim_message",
        "renew_claim",
        "release_claim",
    }
)


BUS_SCOPE_TOOLS = ALL_SEAT_TOOLS


FACADE_SCOPE_TOOLS = frozenset(
    {
        "whoami",
        "list_agents",
        "publish",
        "poll",
        "read_item_chunk",
        "send_task",
        "get_result",
        "ack_items",
    }
)


FACADE_ONLY_TOOLS = frozenset(
    {
        "publish",
        "poll",
        "read_item_chunk",
        "send_task",
        "get_result",
        "ack_items",
    }
)


_FACADE_MAX_BODY_BYTES = 16_384


_FACADE_POLL_MAX_LIMIT = 50


_FACADE_ACK_MAX_IDS = 100


_FACADE_MAX_CHANNELS = 256


_FACADE_TOOL_ANNOTATIONS: dict[str, ToolAnnotations] = {
    "whoami": ToolAnnotations(
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=False,
    ),
    "list_agents": ToolAnnotations(
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=False,
    ),
    "publish": ToolAnnotations(
        readOnlyHint=False,
        destructiveHint=False,
        idempotentHint=False,
        openWorldHint=False,
    ),
    "poll": ToolAnnotations(
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=False,
    ),
    "read_item_chunk": ToolAnnotations(
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=False,
    ),
    "send_task": ToolAnnotations(
        readOnlyHint=False,
        destructiveHint=False,
        idempotentHint=False,
        openWorldHint=False,
    ),
    "get_result": ToolAnnotations(
        readOnlyHint=True,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=False,
    ),
    "ack_items": ToolAnnotations(
        readOnlyHint=False,
        destructiveHint=False,
        idempotentHint=True,
        openWorldHint=False,
    ),
}


_FACADE_TOOL_SCHEMAS: dict[str, dict[str, Any]] = {
    "whoami": {
        "type": "object",
        "properties": {},
        "additionalProperties": False,
    },
    "list_agents": {
        "type": "object",
        "properties": {},
        "additionalProperties": False,
    },
    "publish": {
        "type": "object",
        "properties": {
            "channel": {
                "type": "string",
                "minLength": 1,
                "maxLength": 64,
                "pattern": r"^[a-z0-9][a-z0-9._-]{0,63}$",
            },
            "body": {
                "type": "string",
                "minLength": 1,
                "maxLength": _FACADE_MAX_BODY_BYTES,
            },
        },
        "required": ["channel", "body"],
        "additionalProperties": False,
    },
    "poll": {
        "type": "object",
        "properties": {
            "cursor": {"type": "integer", "minimum": 0, "default": 0},
            "limit": {
                "type": "integer",
                "minimum": 1,
                "maximum": _FACADE_POLL_MAX_LIMIT,
                "default": 20,
            },
        },
        "additionalProperties": False,
    },
    "read_item_chunk": {
        "type": "object",
        "properties": {
            "message_id": {
                "type": "integer",
                "minimum": 1,
                "maximum": _SQLITE_INT_MAX,
            },
            "offset": {
                "type": "integer",
                "minimum": 0,
                "maximum": _SQLITE_INT_MAX,
                "default": 0,
            },
            "max_chars": {
                "anyOf": [
                    {
                        "type": "integer",
                        "minimum": 1,
                        "maximum": _FACADE_MAX_BODY_BYTES,
                    },
                    {"type": "null"},
                ],
                "default": None,
            },
        },
        "required": ["message_id"],
        "additionalProperties": False,
    },
    "send_task": {
        "type": "object",
        "properties": {
            "to_agent": {
                "type": "string",
                "minLength": 1,
                "maxLength": 64,
                "pattern": r"^[a-z0-9][a-z0-9._-]{0,63}$",
            },
            "task": {
                "type": "string",
                "minLength": 1,
                "maxLength": _FACADE_MAX_BODY_BYTES,
            },
        },
        "required": ["to_agent", "task"],
        "additionalProperties": False,
    },
    "get_result": {
        "type": "object",
        "properties": {
            "task_id": {"type": "integer", "minimum": 1},
        },
        "required": ["task_id"],
        "additionalProperties": False,
    },
    "ack_items": {
        "type": "object",
        "properties": {
            "message_ids": {
                "type": "array",
                "items": {"type": "integer", "minimum": 1},
                "minItems": 1,
                "maxItems": _FACADE_ACK_MAX_IDS,
            },
        },
        "required": ["message_ids"],
        "additionalProperties": False,
    },
}


_FACADE_ALLOWED_ARG_KEYS: dict[str, frozenset[str]] = {
    name: frozenset(schema.get("properties", {}).keys())
    for name, schema in _FACADE_TOOL_SCHEMAS.items()
}


# read_broadcast_headers and read_broadcast_wake_ids join the poller set. A key record
# carries its own copy of this list (mint_token), so a key minted earlier gains them only
# when the key store is updated; both tools refuse every agent outside BROADCAST_INBOXES.
POLLER_ALLOWED_TOOLS = frozenset(
    {
        "whoami",
        "read_inbox_ids",
        "read_inbox_status",
        "read_broadcast_headers",
        "read_broadcast_wake_ids",
    }
)


def is_scoped_service_tools(tools: frozenset[str]) -> bool:
    """Service keys need an explicit subset of tools and the identity check."""
    return "whoami" in tools and tools < ALL_SEAT_TOOLS


def register_tools(inst: AuthenticatedBusInstance, mcp: FastMCP) -> dict[str, Callable[..., Any]]:
    from .tools import claims, core, delivery, facade, inbox, leases, search

    return {
        "whoami": core.register_whoami(inst, mcp),
        "ping": core.register_ping(inst, mcp),
        "send_message": delivery.register_send_message(inst, mcp),
        "read_inbox": inbox.register_read_inbox(inst, mcp),
        "read_inbox_ids": inbox.register_read_inbox_ids(inst, mcp),
        "read_inbox_status": inbox.register_read_inbox_status(inst, mcp),
        "read_broadcast_headers": inbox.register_read_broadcast_headers(inst, mcp),
        "read_broadcast_wake_ids": inbox.register_read_broadcast_wake_ids(inst, mcp),
        "get_message": inbox.register_get_message(inst, mcp),
        "ack_message": delivery.register_ack_message(inst, mcp),
        "complete_message": delivery.register_complete_message(inst, mcp),
        "read_changelog": inbox.register_read_changelog(inst, mcp),
        "list_agents": core.register_list_agents(inst, mcp),
        "acquire_lease": leases.register_acquire_lease(inst, mcp),
        "renew_lease": leases.register_renew_lease(inst, mcp),
        "release_lease": leases.register_release_lease(inst, mcp),
        "list_leases": leases.register_list_leases(inst, mcp),
        "search_messages": search.register_search_messages(inst, mcp),
        "claim_message": claims.register_claim_message(inst, mcp),
        "renew_claim": claims.register_renew_claim(inst, mcp),
        "release_claim": claims.register_release_claim(inst, mcp),
        "publish": facade.register_publish(inst, mcp),
        "poll": facade.register_poll(inst, mcp),
        "read_item_chunk": facade.register_read_item_chunk(inst, mcp),
        "send_task": facade.register_send_task(inst, mcp),
        "get_result": facade.register_get_result(inst, mcp),
        "ack_items": facade.register_ack_items(inst, mcp),
    }
