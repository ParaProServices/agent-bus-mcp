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
import shlex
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


def _bash_wake_block(text: str) -> str:
    blocks = [
        b
        for b in re.findall(r"```bash\n(.*?)```", text, re.S)
        if "while :; do" in b and "agent-bus-exit-wake" in b
    ]
    assert len(blocks) == 1, f"expected one bash wake-loop block, found {len(blocks)}"
    return blocks[0]


def _find_bash() -> str | None:
    candidates: list[str] = []
    if sys.platform == "win32":
        for raw in (
            os.environ.get("GIT_BASH"),
            r"C:\Program Files\Git\bin\bash.exe",
            r"C:\Program Files\Git\usr\bin\bash.exe",
            shutil.which("bash"),
        ):
            if raw and raw not in candidates:
                candidates.append(raw)
    else:
        found = shutil.which("bash")
        if found:
            candidates.append(found)

    for cand in candidates:
        if not os.path.isfile(cand):
            continue
        if sys.platform == "win32" and cand.lower().endswith(r"\system32\bash.exe"):
            continue
        try:
            probe = subprocess.run([cand, "-c", "true"], capture_output=True, timeout=10)
        except (OSError, subprocess.TimeoutExpired):
            continue
        if probe.returncode == 0:
            return cand
    return None


_BASH = _find_bash()
pytestmark_bash = pytest.mark.skipif(not _BASH, reason="no usable bash on this runner")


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
    readme = _readme(harness)
    greps = re.findall(r"grep -q '([^']*)'", readme)
    assert greps, f"{harness}: no grep -q in the wake loop"
    assert set(greps) == {ew.WAKE_NOT_DURABLE_MARKER}
    block = _bash_wake_block(readme)
    assert "prev_not_durable=0" in block
    assert '[ "$rc" -eq 0 ] && [ "$prev_not_durable" -eq 1 ] && [ "$out" = "$prev_wake" ]' in block
    assert '[ "$rc" -eq 0 ] && prev_wake=$out && prev_not_durable=$not_durable' in block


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
    assert "$prevNotDurable = $false" in block
    assert "[Math]::Min(60, $stall * 10)" in block
    assert "[buswake] harness turn failed 3 times -- stopping" in block
    assert '$wakeText = $out -join "`n"' in block
    assert (
        "-and $prevNotDurable -and $null -ne $prev -and "
        "[string]::Equals($wakeText, $prev, [StringComparison]::Ordinal)) {"
    ) in block
    assert "-ceq" not in block
    assert "if ($rc -eq 0) { $prev = $wakeText; $prevNotDurable = $notDurable }" in block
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
err_lines = json.loads(os.environ.get("STUB_ERR_LINES", "null"))
if err_lines is not None:
    err = err_lines[min(n, len(err_lines) - 1)]
else:
    err = os.environ.get("STUB_ERR_LINE", "[buswake] stub stderr line")
print(err, file=sys.stderr)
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


def _run_bash_recipe(
    harness: str,
    tmp_path: Path,
    seq: str,
    *,
    err_lines: list[str] | None = None,
    outs: list[str] | None = None,
) -> tuple[subprocess.CompletedProcess[str], int, list[str]]:
    assert _BASH is not None
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    # Run with cwd=work and relative ./ paths so spaces in tmp_path never split
    # the unquoted /path/to/ placeholders in the README snippet.
    block = _bash_wake_block(_readme(harness)).replace("/path/to/", "./")
    recipe = tmp_path / f"{harness}_recipe.sh"
    recipe.write_text(block, encoding="utf-8", newline="\n")
    calls_file = tmp_path / "calls.txt"
    calls_file.write_text("0\n", encoding="ascii", newline="\n")
    turn_log = tmp_path / "turns.txt"
    turn_log.write_text("", encoding="ascii")
    sleep_log = tmp_path / "sleeps.txt"
    sleep_log.write_text("", encoding="ascii")
    eff_outs = outs or ['2026-12-11T00:00:00Z worklist: {"agent":"alice","message_ids":[1]}']
    eff_errs = err_lines or ["[buswake] stub stderr line"]
    codes_decl = " ".join(shlex.quote(c) for c in seq.split())
    outs_decl = " ".join(shlex.quote(o) for o in eff_outs)
    errs_decl = " ".join(shlex.quote(e) for e in eff_errs)
    # Define waiter, harness CLI, and sleep as bash functions in a wrapper that
    # sources the verbatim recipe block. Call index lives in a file because
    # `out=$(agent-bus-exit-wake ...)` runs in a subshell.
    runner = tmp_path / f"{harness}_run.sh"
    runner.write_text(
        f"_STUB_CODES=({codes_decl})\n"
        f"_STUB_OUTS=({outs_decl})\n"
        f"_STUB_ERRS=({errs_decl})\n"
        f"agent-bus-exit-wake() {{\n"
        f"  local idx=0\n"
        f"  read -r idx < {shlex.quote(calls_file.as_posix())} || idx=0\n"
        f"  printf '%s\\n' $((idx + 1)) > {shlex.quote(calls_file.as_posix())}\n"
        f"  local oi=$idx\n"
        f'  [ "$oi" -ge "${{#_STUB_OUTS[@]}}" ] && oi=$((${{#_STUB_OUTS[@]}} - 1))\n'
        f"  local ei=$idx\n"
        f'  [ "$ei" -ge "${{#_STUB_ERRS[@]}}" ] && ei=$((${{#_STUB_ERRS[@]}} - 1))\n'
        f"  local rc=2\n"
        f'  [ "$idx" -lt "${{#_STUB_CODES[@]}}" ] && rc="${{_STUB_CODES[$idx]}}"\n'
        f"  printf '%s\\n' \"${{_STUB_OUTS[$oi]}}\"\n"
        f"  printf '%s\\n' \"${{_STUB_ERRS[$ei]}}\" >&2\n"
        f'  return "$rc"\n'
        f"}}\n"
        f"{harness}() {{ printf 'turn\\n' >> {shlex.quote(turn_log.as_posix())}; }}\n"
        f'sleep() {{ printf "%s\\n" "$*" >> {shlex.quote(sleep_log.as_posix())}; }}\n'
        f". {shlex.quote(recipe.as_posix())}\n",
        encoding="utf-8",
        newline="\n",
    )
    proc = subprocess.run(
        [_BASH, runner.as_posix()],
        cwd=work,
        capture_output=True,
        text=True,
        timeout=60,
    )
    sleeps = [ln for ln in sleep_log.read_text(encoding="ascii").splitlines() if ln]
    return proc, turn_log.read_text(encoding="ascii").count("turn"), sleeps


def _run_recipe(
    shell: str,
    tmp_path: Path,
    seq: str,
    *,
    err_line: str | None = None,
    err_lines: list[str] | None = None,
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
    if err_lines is not None:
        env["STUB_ERR_LINES"] = json.dumps(err_lines)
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
    match = re.search(r"-and \$prevNotDurable -and (.+)\) \{\n", block)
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


_MARKER_ERR = (
    f"[buswake] {ew.WAKE_NOT_DURABLE_MARKER} (cursor not saved); the next arm may replay it"
)
_OK_ERR = "[buswake] ok"


@pytestmark_shells
@pytest.mark.parametrize("shell", _SHELLS)
def test_powershell_recipe_suppresses_recovery_replay_after_non_durable_wake(
    shell, tmp_path
) -> None:
    # Arm 1 delivers wake A without saving cursor (marker); Arm 2 replays wake A after
    # storage recovers (no marker). Must not run a second turn or stall-sleep.
    proc, ran, elapsed = _run_recipe(
        shell,
        tmp_path,
        "0 0 2",
        outs=["surfaced: A", "surfaced: A"],
        err_lines=[_MARKER_ERR, _OK_ERR, _OK_ERR],
    )
    assert ran == 1, proc.stdout + proc.stderr
    assert elapsed < 9.5, elapsed


@pytestmark_shells
@pytest.mark.parametrize("shell", _SHELLS)
def test_powershell_recipe_clears_non_durable_state_after_recovery_replay(shell, tmp_path) -> None:
    # After the recovery replay consumes wake A durably, a later genuinely new identical
    # line must run its own turn.
    proc, ran, elapsed = _run_recipe(
        shell,
        tmp_path,
        "0 0 0 2",
        outs=["surfaced: A", "surfaced: A", "surfaced: A"],
        err_lines=[_MARKER_ERR, _OK_ERR, _OK_ERR, _OK_ERR],
    )
    assert ran == 2, proc.stdout + proc.stderr
    assert elapsed < 9.5, elapsed


@pytestmark_shells
@pytest.mark.parametrize("shell", _SHELLS)
def test_powershell_recipe_runs_non_durable_wake_after_durable_identical_wake(
    shell, tmp_path
) -> None:
    # Arm 1 was durable, so an identical wake on Arm 2 whose save fails is a new wake, not a replay.
    proc, ran, elapsed = _run_recipe(
        shell,
        tmp_path,
        "0 0 2",
        outs=["surfaced: A", "surfaced: A"],
        err_lines=[_OK_ERR, _MARKER_ERR, _OK_ERR],
    )
    assert ran == 2, proc.stdout + proc.stderr
    assert elapsed < 9.5, elapsed


# --- the five bash recipes, executed (#56) ------------------------------------------------


@pytestmark_bash
@pytest.mark.parametrize("harness", HARNESSES)
def test_bash_recipe_suppresses_recovery_replay_after_non_durable_wake(harness, tmp_path) -> None:
    # Arm 1: wake A, cursor save fails (marker). Arm 2: wake A replayed after storage recovers
    # (no marker). Must suppress the redundant turn and re-arm without sleeping.
    proc, ran, sleeps = _run_bash_recipe(
        harness,
        tmp_path,
        "0 0 2",
        outs=["surfaced: A", "surfaced: A"],
        err_lines=[_MARKER_ERR, _OK_ERR, _OK_ERR],
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "[buswake] waiter exited rc=2 -- stopping" in proc.stderr
    assert ran == 1, proc.stdout + proc.stderr
    assert sleeps == [], sleeps


@pytestmark_bash
@pytest.mark.parametrize("harness", HARNESSES)
def test_bash_recipe_clears_non_durable_state_after_recovery_replay(harness, tmp_path) -> None:
    # Arm 1: marked A (turn 1). Arm 2: unmarked A (recovery replay, suppressed, clears flag).
    # Arm 3: unmarked A (new wake -> turn 2).
    proc, ran, sleeps = _run_bash_recipe(
        harness,
        tmp_path,
        "0 0 0 2",
        outs=["surfaced: A", "surfaced: A", "surfaced: A"],
        err_lines=[_MARKER_ERR, _OK_ERR, _OK_ERR, _OK_ERR],
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "[buswake] waiter exited rc=2 -- stopping" in proc.stderr
    assert ran == 2, proc.stdout + proc.stderr
    assert sleeps == [], sleeps


@pytestmark_bash
@pytest.mark.parametrize("harness", HARNESSES)
def test_bash_recipe_backs_off_repeated_non_durable_replays_then_recovers(
    harness, tmp_path
) -> None:
    # Arm 1: marked A (turn 1). Arm 2 & 3: marked A (backoff 10s, 20s).
    # Arm 4: unmarked A (recovered replay: no turn, no sleep).
    proc, ran, sleeps = _run_bash_recipe(
        harness,
        tmp_path,
        "0 0 0 0 2",
        outs=["surfaced: A", "surfaced: A", "surfaced: A", "surfaced: A"],
        err_lines=[_MARKER_ERR, _MARKER_ERR, _MARKER_ERR, _OK_ERR, _OK_ERR],
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "[buswake] waiter exited rc=2 -- stopping" in proc.stderr
    assert ran == 1, proc.stdout + proc.stderr
    assert sleeps == ["10", "20"], sleeps


@pytestmark_bash
@pytest.mark.parametrize("harness", HARNESSES)
def test_bash_recipe_runs_different_wake_after_non_durable_wake(harness, tmp_path) -> None:
    proc, ran, sleeps = _run_bash_recipe(
        harness,
        tmp_path,
        "0 0 2",
        outs=["surfaced: A", "surfaced: B"],
        err_lines=[_MARKER_ERR, _OK_ERR, _OK_ERR],
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "[buswake] waiter exited rc=2 -- stopping" in proc.stderr
    assert ran == 2, proc.stdout + proc.stderr
    assert sleeps == [], sleeps


@pytestmark_bash
@pytest.mark.parametrize("harness", HARNESSES)
def test_bash_recipe_runs_non_durable_wake_after_durable_identical_wake(harness, tmp_path) -> None:
    # Arm 1 was durable, so Arm 2 (marked) is a new wake and must run its own turn.
    proc, ran, sleeps = _run_bash_recipe(
        harness,
        tmp_path,
        "0 0 2",
        outs=["surfaced: A", "surfaced: A"],
        err_lines=[_OK_ERR, _MARKER_ERR, _OK_ERR],
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "[buswake] waiter exited rc=2 -- stopping" in proc.stderr
    assert ran == 2, proc.stdout + proc.stderr
    assert sleeps == [], sleeps
