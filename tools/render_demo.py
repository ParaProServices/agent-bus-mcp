# SPDX-License-Identifier: Apache-2.0
"""Draw the recording of tools/demo.py as an animated GIF.

    python -m pip install pillow
    python tools/render_demo.py demo.cast docs/assets/demo.gif

It understands only what tools/demo.py writes: whole lines, five colours and no cursor movement.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path

SGR_RE = re.compile(r"\x1b\[(\d+)m")
BACKGROUND, FOREGROUND = "#0d1117", "#e6edf3"
COLORS = {"90": "#9198a1", "36": "#56d4dd", "35": "#d2a8ff"}
FONTS = ("consola.ttf", "DejaVuSansMono.ttf", "Menlo.ttc")
SIZE, MARGIN, LINE = 17, 18, 24

Span = tuple[str, str]


def spans(line: str) -> list[Span]:
    """Split one line into (text, colour) parts."""
    parts: list[Span] = []
    color = FOREGROUND
    pieces = SGR_RE.split(line)
    for index, piece in enumerate(pieces):
        if index % 2:
            color = COLORS.get(piece, FOREGROUND)
        elif piece:
            parts.append((piece, color))
    return parts


def read_cast(path: Path) -> tuple[dict[str, object], list[tuple[float, str]]]:
    """Read an asciicast v2 file: a header line, then [time, "o", text] lines."""
    header, *rows = [json.loads(row) for row in path.read_text(encoding="utf-8").splitlines()]
    if header.get("version") != 2:
        raise ValueError("not an asciicast v2 file")
    return header, [(float(when), str(text)) for when, kind, text in rows if kind == "o"]


def screens(events: list[tuple[float, str]], rows: int) -> list[tuple[list[str], int]]:
    """The visible lines after each event, and how long they stay in milliseconds."""
    lines: list[str] = []
    found: list[tuple[list[str], int]] = []
    for index, (when, text) in enumerate(events):
        lines.extend(text.removesuffix("\r\n").split("\r\n"))
        after = events[index + 1][0] if index + 1 < len(events) else when + 4.0
        found.append((lines[-rows:], max(20, round((after - when) * 1000))))
    return found


def render(source: Path, target: Path, font_name: str | None) -> None:
    from PIL import Image, ImageDraw, ImageFont

    font = None
    for name in (font_name,) if font_name else FONTS:
        try:
            font = ImageFont.truetype(name, SIZE)
            break
        except OSError:
            continue
    if font is None:
        raise SystemExit("no monospace font found; pass --font")
    header, events = read_cast(source)
    columns, rows = int(str(header["width"])), int(str(header["height"]))
    cell = font.getlength("M")
    size = (round(columns * cell) + 2 * MARGIN, rows * LINE + 2 * MARGIN)
    frames, holds = [], []
    for visible, hold in screens(events, rows):
        frame = Image.new("RGB", size, BACKGROUND)
        draw = ImageDraw.Draw(frame)
        for row, line in enumerate(visible):
            left = float(MARGIN)
            for text, color in spans(line):
                draw.text((left, MARGIN + row * LINE), text, font=font, fill=color)
                left += cell * len(text)
        frames.append(frame)
        holds.append(hold)
    # One palette for every frame, taken from the last one, which shows all colours.
    palette = frames[-1].quantize(colors=48)
    images = [frame.quantize(palette=palette, dither=Image.Dither.NONE) for frame in frames]
    target.parent.mkdir(parents=True, exist_ok=True)
    images[0].save(
        target, save_all=True, append_images=images[1:], duration=holds, loop=0, optimize=True
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("cast", type=Path)
    parser.add_argument("gif", type=Path)
    parser.add_argument("--font", help="a monospace TrueType font file")
    args = parser.parse_args()
    render(args.cast, args.gif, args.font)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
