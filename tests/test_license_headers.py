# SPDX-License-Identifier: Apache-2.0
"""Every shipped Python file carries its SPDX license identifier, and the
distribution metadata ships LICENSE and NOTICE (Apache-2.0 Section 4(d))."""

from __future__ import annotations

import pathlib
import tomllib

ROOT = pathlib.Path(__file__).resolve().parent.parent
TAG = "SPDX-License-Identifier: Apache-2.0"


def _python_files() -> list[pathlib.Path]:
    files = (
        sorted((ROOT / "src").rglob("*.py"))
        + sorted((ROOT / "tests").rglob("*.py"))
        + sorted((ROOT / "plugins").rglob("*.py"))
    )
    assert files, "positive control: no Python files found"
    return files


def test_every_python_file_has_an_spdx_header() -> None:
    missing = [
        str(p.relative_to(ROOT))
        for p in _python_files()
        if not any(TAG in line for line in p.read_text(encoding="utf-8").splitlines()[:3])
    ]
    assert missing == [], f"add '# {TAG}' within the first 3 lines of: {missing}"


def test_distribution_ships_license_and_notice() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert project["license"] == "Apache-2.0"
    assert {"LICENSE", "NOTICE"} <= set(project["license-files"])
    for name in ("LICENSE", "NOTICE"):
        assert (ROOT / name).is_file(), name
