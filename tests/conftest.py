# SPDX-License-Identifier: Apache-2.0
"""Opt-in fixtures for managed state only."""

import pytest


@pytest.fixture
def spec(tmp_path):
    from agent_bus_mcp._bootstrap import Spec
    from agent_bus_mcp._private_io import private

    tmp_path = private(tmp_path / "owner")
    return Spec(
        tmp_path / "state", "127.0.0.1:8080", tmp_path / "checkpoints", dark_reader_notify="seat-c"
    )
