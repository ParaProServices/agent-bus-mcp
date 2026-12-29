# SPDX-License-Identifier: Apache-2.0
"""The demo stays away from a real bus, shows no secrets, and its recording is what the docs show."""

from __future__ import annotations

import hashlib
import importlib
import re
import sys
import tomllib
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT / "tools") not in sys.path:
    sys.path.insert(0, str(ROOT / "tools"))
demo = importlib.import_module("demo")
render_demo = importlib.import_module("render_demo")

CAST = ROOT / "docs" / "assets" / "demo.cast"
GIF = ROOT / "docs" / "assets" / "demo.gif"


def test_child_environment_drops_bus_settings_and_moves_every_home(tmp_path: Path) -> None:
    source = {
        "PATH": "kept",
        "AGENT_BUS_TOKEN": "secret",
        "AGENT_BUS_URL": "http://127.0.0.1:8765",
        "BUSWATCH_HOME": "elsewhere",
        "HOME": "real-home",
        "LOCALAPPDATA": "real-home",
        "HTTPS_PROXY": "proxy",
    }
    env = demo.child_env(tmp_path, source)
    assert env.pop("PATH") == "kept"
    assert env.pop("PYTHONUTF8") == "1"
    assert set(env) == {
        "HOME", "USERPROFILE", "LOCALAPPDATA", "APPDATA", "XDG_STATE_HOME", "XDG_CONFIG_HOME",
        "TEMP", "TMP", "TMPDIR",
    }  # fmt: skip
    assert set(env.values()) == {str(tmp_path)}


def test_free_port_never_returns_the_default_bus_port(monkeypatch: pytest.MonkeyPatch) -> None:
    offered = [demo.DEFAULT_BUS_PORT, demo.DEFAULT_BUS_PORT, 50123]

    class Probe:
        def __init__(self, *_args: object) -> None: ...
        def __enter__(self) -> Probe:
            return self

        def __exit__(self, *_args: object) -> None: ...
        def bind(self, address: tuple[str, int]) -> None:
            assert address == ("127.0.0.1", 0)

        def getsockname(self) -> tuple[str, int]:
            return "127.0.0.1", offered.pop(0)

    monkeypatch.setattr(demo.socket, "socket", Probe)
    assert demo.free_port() == 50123


@pytest.mark.parametrize(
    "text",
    [
        "abm_" + "x" * 8,
        "Authorization: Bearer x",
        "C:" + "\\state",
        "/ho" + "me/someone/x",
        "/tmp/x",
    ],
)
def test_a_line_with_a_credential_or_path_is_not_shown(
    text: str, capsys: pytest.CaptureFixture[str]
) -> None:
    screen = demo.Screen(0)
    with pytest.raises(demo.DemoError):
        screen.line(text)
    assert (capsys.readouterr().out, screen.events) == ("", [])


def test_the_demo_goes_on_only_after_a_quiet_wait(monkeypatch: pytest.MonkeyPatch) -> None:
    replies = [
        b'{"error":"cursor_missing","ok":false}',
        b'{"error":"epoch_barrier_busy","ok":false}',
        b'{"error":"watcher_status_unknown","ok":false}',
        b"",
        b'{"error":"wait_timeout","ok":false}',
        b"not read",
    ]

    class Watcher:
        def poll(self) -> None: ...

    class Probe:
        def communicate(self, timeout: float) -> tuple[bytes, bytes]:
            return replies.pop(0), b""

    class Bus:
        def start_command(self, *_args: str) -> Probe:
            return Probe()

    monkeypatch.setattr(demo.time, "sleep", lambda _seconds: None)
    demo.wait_for_watcher(Bus(), Watcher())
    assert replies == [b"not read"]


def test_the_committed_recording_is_clean_fits_and_names_its_seats_scripted() -> None:
    header, events = render_demo.read_cast(CAST)
    text = "".join(part for _, part in events)
    assert demo.check_clean(text) == text
    lines = render_demo.SGR_RE.sub("", text).split("\r\n")
    assert max(map(len, lines)) <= header["width"]
    assert "No AI model runs in this demo" in lines[0]
    assert demo.RESULT in text


def test_the_last_screen_shows_the_end_of_the_recording() -> None:
    header, events = render_demo.read_cast(CAST)
    visible, hold = render_demo.screens(events, header["height"])[-1]
    assert len(visible) <= header["height"]
    assert any(demo.RESULT in line for line in visible)
    assert hold >= 3000


def test_the_reviewed_binary_row_names_the_committed_picture() -> None:
    policy = tomllib.loads((ROOT / "tools" / "privacy-allowlist.toml").read_text(encoding="utf-8"))
    rows = {row["path"]: row["sha256"] for row in policy["binary"]}
    assert rows["docs/assets/demo.gif"] == hashlib.sha256(GIF.read_bytes()).hexdigest()


def test_the_guide_describes_the_picture_and_starts_with_it() -> None:
    top = (ROOT / "docs" / "demo.md").read_text(encoding="utf-8")[:800]
    found = re.search(r"!\[([^\]]+)\]\((https://raw\.githubusercontent\.com/[^)]+)\)", top)
    assert found and len(found[1]) > 40
    assert found[2].endswith("/main/docs/assets/demo.gif")
