# SPDX-License-Identifier: Apache-2.0
"""Resolve patchable globals from the canonical facade at call time."""

from __future__ import annotations

import os
import sys
from collections.abc import MutableMapping
from importlib import import_module
from types import ModuleType

_FACADE_MODULE = "agent_bus_mcp.auth_server"


def auth_server() -> ModuleType:
    """Return the canonical facade, including when a leaf was imported first."""
    return import_module(_FACADE_MODULE)


def environment() -> MutableMapping[str, str]:
    """Read the facade environment, including during leaf-first startup."""
    facade = sys.modules.get(_FACADE_MODULE)
    return getattr(facade, "os", os).environ
