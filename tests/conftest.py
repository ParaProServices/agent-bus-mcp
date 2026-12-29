# SPDX-License-Identifier: Apache-2.0
"""Opt-in fixtures for managed state only."""

import logging
import os
import tempfile
from pathlib import Path

import pytest


def pytest_configure(config):
    if os.name != "nt" or config.option.basetemp:
        return
    local = os.environ.get("LOCALAPPDATA")
    if not local:
        return
    try:
        from agent_bus_mcp._errors import ManagedError
        from agent_bus_mcp._private_io import inspect_parent
    except ModuleNotFoundError:
        return

    try:
        inspect_parent(Path(tempfile.gettempdir()))
    except ManagedError:
        config.option.basetemp = str(Path(local) / f"abm-pytest-{os.getpid()}")


def pytest_collection_modifyitems(config, items):
    """Temporary: run the macOS measurement only."""
    if not config.option.collectonly:
        items[:] = [item for item in items if item.name.startswith("test_probe")]


@pytest.fixture(autouse=True)
def _logging_as_before():
    """A server started inside the test process turns off log propagation; undo that for the next test."""
    prefixes = ("mcp", "uvicorn", "starlette", "anyio", "httpx", "httpcore", "bus_auth_server")
    known = {name for name in logging.root.manager.loggerDict if name.split(".")[0] in prefixes}
    before = {name: logging.getLogger(name).propagate for name in known | set(prefixes)}
    yield
    for name in list(logging.root.manager.loggerDict):
        if name.split(".")[0] in prefixes:
            logging.getLogger(name).propagate = before.get(name, True)


@pytest.fixture
def spec(tmp_path):
    from agent_bus_mcp._bootstrap import Spec
    from agent_bus_mcp._private_io import private

    tmp_path = private(tmp_path / "owner")
    return Spec(
        tmp_path / "state", "127.0.0.1:8080", tmp_path / "checkpoints", dark_reader_notify="seat-c"
    )
