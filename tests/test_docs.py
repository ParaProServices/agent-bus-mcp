# SPDX-License-Identifier: Apache-2.0
"""The README stays short, and the links in the documentation lead somewhere."""

from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PAGES = sorted(
    path
    for path in (*ROOT.glob("*.md"), *ROOT.glob("docs/**/*.md"), *ROOT.glob("plugins/**/*.md"))
    if "design" not in path.parts
)
LINK_RE = re.compile(r"\]\(([^)\s]+)\)")
FENCE_RE = re.compile(r"^(```|~~~).*?^\1", re.MULTILINE | re.DOTALL)


def _anchors(path: Path) -> set[str]:
    """The heading anchors as GitHub makes them (no page here repeats a heading it links to)."""
    text = FENCE_RE.sub("", path.read_text(encoding="utf-8"))
    headings = re.findall(r"^#{1,6} +(.+?) *$", text, flags=re.MULTILINE)
    plain = (re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", heading) for heading in headings)
    return {re.sub(r"[^\w\- ]", "", heading.lower()).replace(" ", "-") for heading in plain}


def test_every_link_inside_the_repository_leads_to_a_file_and_a_heading() -> None:
    broken, checked = [], 0
    for page in PAGES:
        for link in LINK_RE.findall(FENCE_RE.sub("", page.read_text(encoding="utf-8"))):
            own = "https://github.com/ParaProServices/agent-bus-mcp/blob/main/"
            target, _, anchor = link.partition("#")
            if target.startswith(own):
                path = ROOT / target.removeprefix(own)
            elif re.match(r"[a-z]+:", target):
                continue
            else:
                path = (page.parent / target) if target else page
            checked += 1
            if not path.exists() or (anchor and anchor not in _anchors(path)):
                broken.append(f"{page.relative_to(ROOT).as_posix()}: {link}")
    assert checked > 50
    assert broken == []


def test_the_readme_stays_short_and_starts_with_the_quickstart() -> None:
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    assert len(text.splitlines()) <= 220
    assert text.count("\nmcp-name: io.github.ParaProServices/agent-bus-server\n") == 1
    order = ["demo.gif", "## Quickstart", "do not install the unrelated", "## Connect your agents",
             "## Security in plain language", "## Limitations", "## Documentation"]
    places = [text.index(part) for part in order]
    assert places == sorted(places)
