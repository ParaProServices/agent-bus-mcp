# SPDX-License-Identifier: Apache-2.0
"""Wake-loop recipes: one durability marker, and a PowerShell loop that runs on 5.1 and 7.

The harness READMEs grep the waiter's stderr for the line it prints when a wake was delivered
but its cursor could not be saved. If a recipe greps a different string, a replayed wake runs a
second harness turn instead of backing off. So the string lives in one constant in
``exit_wake`` and every recipe is checked against it.

The PowerShell recipe is executed, not only read: Windows PowerShell 5.1 turns redirected native
stderr into error records, so a recipe that sets ``$ErrorActionPreference = 'Stop'`` dies on the
first waiter call there, while pwsh 7 runs it correctly.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

from agent_bus_mcp import exit_wake as ew

REPO_ROOT = Path(__file__).resolve().parents[1]
HARNESSES = ("opencode", "fx", "omp", "openclaw", "amp")
MARKER = "wake not durably consumed"


def _readme(harness: str) -> str:
    return (REPO_ROOT / "docs" / "harnesses" / harness / "README.md").read_text(encoding="utf-8")


def _powershell_block(text: str) -> str:
    blocks = re.findall(r"```powershell\n(.*?)```", text, re.S)
    assert len(blocks) == 1, f"expected one powershell block, found {len(blocks)}"
    return blocks[0]


# --- one marker ---------------------------------------------------------------------------


def test_exit_wake_exports_the_durability_marker() -> None:
    assert ew.WAKE_NOT_DURABLE_MARKER == MARKER


def test_unsaved_wake_prints_the_exported_marker(tmp_path, monkeypatch, capsys) -> None:
    import argparse

    log = tmp_path / "watch.log"
    cursor_path = tmp_path / "c.json"
    log.write_text("old\n", encoding="utf-8")
    snap = ew._snap(str(log))
    assert ew.save_cursor(str(cursor_path), snap.cursor(len(snap.data)))
    with log.open("a", encoding="utf-8") as fh:
        fh.write("WAKE now\n")

    monkeypatch.setattr(ew, "save_cursor", lambda *_a, **_k: False)
    args = argparse.Namespace(
        seat=None,
        ack_filter=True,
        broadcast_filter=True,
        owner_pid=None,
        max_wait=2.5,
        interval=10.0,
        liveness_grace=3.0,
    )
    rc = ew._wait(args, str(log), str(cursor_path), None, re.compile("WAKE"))
    captured = capsys.readouterr()
    assert rc == ew.EXIT_WOKE
    assert captured.out.splitlines() == ["WAKE now"]
    assert ew.WAKE_NOT_DURABLE_MARKER in captured.err


@pytest.mark.parametrize("harness", HARNESSES)
def test_every_bash_loop_greps_the_exported_marker(harness: str) -> None:
    greps = re.findall(r"grep -q '([^']*)'", _readme(harness))
    assert greps, f"{harness}: no grep -q in the wake loop"
    assert set(greps) == {ew.WAKE_NOT_DURABLE_MARKER}


# --- the PowerShell recipe, read ----------------------------------------------------------


def test_opencode_powershell_recipe_follows_the_loop_rule() -> None:
    block = _powershell_block(_readme("opencode"))
    assert block.isascii(), "Windows PowerShell 5.1 reads a BOM-less script as ANSI"
    # No global Stop: on 5.1 it turns the waiter's stderr into a terminating error.
    assert "$ErrorActionPreference" not in block
    assert "(Get-Command agent-bus-exit-wake -ErrorAction Stop).Source" in block
    assert block.count("$global:LASTEXITCODE = -1") == 2
    assert "if ($rc -notin 0, 1, 6) {" in block
    assert f"Select-String -Quiet -SimpleMatch '{ew.WAKE_NOT_DURABLE_MARKER}'" in block
    assert "[Math]::Min(60, $stall * 10)" in block
    assert "[buswake] harness turn failed 3 times -- stopping" in block
    assert '$wakeText = $out -join "`n"' in block
    assert (
        "-and $null -ne $prev -and "
        "[string]::Equals($wakeText, $prev, [StringComparison]::Ordinal)) {"
    ) in block
    assert "-ceq" not in block
    assert "if ($rc -eq 0) { $prev = $wakeText }" in block
    assert '"$out" -eq' not in block
    assert "&&" not in block


# --- the PowerShell recipe, executed ------------------------------------------------------

_SHELLS = [s for s in ("powershell", "pwsh") if shutil.which(s)]

_STUB_WAITER = """\
import json, os, sys
seq_file = os.environ["STUB_SEQ_FILE"]
codes = open(seq_file).read().split()
open(seq_file, "w").write(" ".join(codes[1:]))
calls_file = seq_file + ".calls"
n = int(open(calls_file).read()) if os.path.exists(calls_file) else 0
open(calls_file, "w").write(str(n + 1))
outs = json.loads(os.environ.get("STUB_OUTS", "null")) or [
    '2026-12-11T00:00:00Z worklist: {"agent":"alice","message_ids":[1]}'
]
sys.stdout.write(outs[min(n, len(outs) - 1)] + "\\n")
print(os.environ.get("STUB_ERR_LINE", "[buswake] stub stderr line"), file=sys.stderr)
sys.exit(int(codes[0]) if codes else 2)
"""

_STUB_TURN = """\
import os
with open(os.environ["STUB_TURN_LOG"], "a") as f:
    f.write("turn\\n")
"""


def _write_stub(bin_dir: Path, name: str, body: str) -> None:
    script = bin_dir / f"{name}_stub.py"
    script.write_text(body, encoding="utf-8")
    if sys.platform == "win32":
        (bin_dir / f"{name}.cmd").write_text(
            f'@echo off\r\n"{sys.executable}" "{script}" %*\r\nexit /b %ERRORLEVEL%\r\n',
            encoding="ascii",
        )
    else:
        exe = bin_dir / name
        exe.write_text(f'#!/bin/sh\nexec "{sys.executable}" "{script}" "$@"\n', encoding="ascii")
        exe.chmod(0o755)


def _run_recipe(
    shell: str,
    tmp_path: Path,
    seq: str,
    *,
    err_line: str | None = None,
    outs: list[str] | None = None,
    on_path: bool = True,
    work_dir: Path | None = None,
) -> tuple[subprocess.CompletedProcess[str], int, float]:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    _write_stub(bin_dir, "agent-bus-exit-wake", _STUB_WAITER)
    _write_stub(bin_dir, "opencode", _STUB_TURN)
    work = work_dir if work_dir is not None else tmp_path / "work"
    block = _powershell_block(_readme("opencode")).replace("C:\\path\\to\\", str(work) + os.sep)
    recipe = tmp_path / "recipe.ps1"
    recipe.write_text(block, encoding="ascii")
    if work_dir is None:
        work.mkdir(exist_ok=True)
    seq_file = tmp_path / "seq.txt"
    seq_file.write_text(seq, encoding="ascii")
    turn_log = tmp_path / "turns.txt"
    turn_log.write_text("", encoding="ascii")
    env = dict(os.environ, STUB_SEQ_FILE=str(seq_file), STUB_TURN_LOG=str(turn_log))
    if on_path:
        env["PATH"] = str(bin_dir) + os.pathsep + env["PATH"]
    else:
        # An installed package (CI runs `pip install -e .`) puts the real waiter on PATH, and
        # the recipe would then wait on it for hours. Drop every directory that provides it.
        env["PATH"] = os.pathsep.join(
            d
            for d in env["PATH"].split(os.pathsep)
            if d and shutil.which("agent-bus-exit-wake", path=d) is None
        )
        assert shutil.which("agent-bus-exit-wake", path=env["PATH"]) is None
    if err_line is not None:
        env["STUB_ERR_LINE"] = err_line
    if outs is not None:
        env["STUB_OUTS"] = json.dumps(outs)
    argv = [shutil.which(shell) or shell, "-NoProfile", "-NonInteractive"]
    if sys.platform == "win32":
        argv += ["-ExecutionPolicy", "Bypass"]
    argv += ["-File", str(recipe)]
    t0 = time.monotonic()
    proc = subprocess.run(argv, capture_output=True, text=True, env=env, timeout=120)
    elapsed = time.monotonic() - t0
    return proc, turn_log.read_text(encoding="ascii").count("turn"), elapsed


pytestmark_shells = pytest.mark.skipif(not _SHELLS, reason="no PowerShell on this runner")


@pytestmark_shells
@pytest.mark.parametrize("shell", _SHELLS)
@pytest.mark.parametrize(("first", "turns"), [(0, 1), (1, 1), (6, 1), (3, 0), (4, 0), (127, 0)])
def test_powershell_recipe_runs_a_turn_only_for_0_1_6(shell, first, turns, tmp_path) -> None:
    proc, ran, _ = _run_recipe(shell, tmp_path, f"{first} 2")
    out = proc.stdout + proc.stderr
    assert "NativeCommandError" not in proc.stderr or shell == "powershell"
    assert ran == turns, out
    stop_rc = 2 if turns else first
    assert f"[buswake] waiter exited rc={stop_rc} -- stopping" in out, out


@pytestmark_shells
@pytest.mark.parametrize("shell", _SHELLS)
def test_powershell_recipe_backs_off_a_replayed_wake(shell, tmp_path) -> None:
    proc, ran, elapsed = _run_recipe(
        shell,
        tmp_path,
        "0 0 2",
        err_line=f"[buswake] {ew.WAKE_NOT_DURABLE_MARKER} (cursor not saved); the next arm may replay it",
    )
    assert ran == 1, proc.stdout + proc.stderr
    assert elapsed >= 9.5, elapsed


@pytestmark_shells
@pytest.mark.parametrize("shell", _SHELLS)
@pytest.mark.parametrize(
    "outs",
    [["surfaced: A", "surfaced: a"], ["a b", "a\nb"]],
    ids=["case-differs", "lines-differ"],
)
def test_powershell_recipe_runs_a_turn_for_a_different_marked_wake(shell, outs, tmp_path) -> None:
    # Only a byte-identical wake is a replay, as in the bash loop. A wake that differs in case
    # or in line breaks is a new wake and runs its own turn, even with the marker present.
    proc, ran, elapsed = _run_recipe(
        shell,
        tmp_path,
        "0 0 2",
        err_line=f"[buswake] {ew.WAKE_NOT_DURABLE_MARKER} (cursor not saved); the next arm may replay it",
        outs=outs,
    )
    assert ran == 2, proc.stdout + proc.stderr
    assert elapsed < 9.5, elapsed


@pytestmark_shells
@pytest.mark.parametrize("shell", _SHELLS)
@pytest.mark.parametrize(
    ("setup", "expected"),
    [
        ("$wakeText = 'a' + [char]0x00AD + 'b'; $prev = 'ab'", "DIFF"),
        ("$wakeText = 'ab'; $prev = 'AB'", "DIFF"),
        ("$wakeText = ''; $prev = $null", "DIFF"),
        ('$wakeText = "a`nb"; $prev = "a`nb"', "SAME"),
    ],
    ids=["soft-hyphen", "case", "first-wake-empty", "identical"],
)
def test_powershell_replay_comparison_is_ordinal(shell, setup, expected, tmp_path) -> None:
    # The replay check, cut from the recipe and evaluated on its own. A linguistic
    # comparison (-ceq) calls a wake that differs only by a soft hyphen a replay.
    block = _powershell_block(_readme("opencode"))
    match = re.search(r"-SimpleMatch '[^']*' \$err\) -and (.+)\) \{\n", block)
    assert match, "replay condition not found"
    script = tmp_path / "cmp.ps1"
    script.write_text(
        f"{setup}\nif ({match.group(1)}) {{ 'SAME' }} else {{ 'DIFF' }}\n", encoding="ascii"
    )
    argv = [shutil.which(shell) or shell, "-NoProfile", "-NonInteractive"]
    if sys.platform == "win32":
        argv += ["-ExecutionPolicy", "Bypass"]
    proc = subprocess.run([*argv, "-File", str(script)], capture_output=True, text=True, timeout=60)
    assert proc.stdout.strip() == expected, proc.stdout + proc.stderr


@pytestmark_shells
@pytest.mark.parametrize("shell", _SHELLS)
def test_powershell_recipe_stops_before_the_loop_without_the_waiter(shell, tmp_path) -> None:
    proc, ran, _ = _run_recipe(shell, tmp_path, "0 2", on_path=False)
    assert proc.returncode != 0
    assert ran == 0


@pytestmark_shells
@pytest.mark.parametrize("shell", _SHELLS)
def test_powershell_recipe_stops_when_the_err_file_cannot_be_opened(shell, tmp_path) -> None:
    proc, ran, _ = _run_recipe(shell, tmp_path, "0 2", work_dir=tmp_path / "missing" / "dir")
    out = proc.stdout + proc.stderr
    assert ran == 0, out
    assert "[buswake] cannot open" in out and "-- stopping" in out, out
