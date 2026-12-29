# SPDX-License-Identifier: Apache-2.0
"""Show two scripted seats that exchange one task on a private, throwaway bus.

The script creates a new state folder, starts one bus on a free loopback port, runs the real
``agent-bus-server`` commands for two seats and removes everything again. It never reads or
changes an existing bus. No AI model takes part.

    python tools/demo.py [--cast demo.cast]

Use the Python of an environment that has agent-bus-server installed. Linux and Windows only,
because the continuous watcher does not run on macOS.
"""

from __future__ import annotations

import argparse
import importlib.util
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

DEFAULT_BUS_PORT = 8765
PROFILE = "demo"
COLUMNS, ROWS = 96, 23
BODY = "Please review parser.py: is an empty line handled?"
RESULT = "Reviewed: an empty line raises IndexError. Add a guard."
# Only these reach the child processes, so no bus setting or token of yours can.
PASS_ENV = ("PATH", "PATHEXT", "SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "LANG", "LC_ALL")
GREY, CYAN, MAGENTA, BOLD, RESET = "\x1b[90m", "\x1b[36m", "\x1b[35m", "\x1b[1m", "\x1b[0m"
SEAT_COLOR = {"alpha": CYAN, "beta": MAGENTA}
LEAK_RE = re.compile(
    r"abm_|bearer|token|[a-z]:[\\/]|/home/|/users/|/tmp/|/var/|\\appdata\\", re.IGNORECASE
)


class DemoError(RuntimeError):
    """The demo could not finish."""


def child_env(state: Path, source: dict[str, str] | None = None) -> dict[str, str]:
    """A small environment whose home and state folders all lie inside ``state``."""
    source = dict(os.environ) if source is None else source
    env = {key: value for key, value in source.items() if key.upper() in PASS_ENV}
    for key in (
        "HOME",
        "USERPROFILE",
        "LOCALAPPDATA",
        "APPDATA",
        "XDG_STATE_HOME",
        "XDG_CONFIG_HOME",
    ):
        env[key] = str(state)
    for key in ("TEMP", "TMP", "TMPDIR"):
        env[key] = str(state)
    env["PYTHONUTF8"] = "1"
    return env


def free_port() -> int:
    """A free loopback port that is not the default port of a real bus."""
    while True:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            port = int(probe.getsockname()[1])
        if port != DEFAULT_BUS_PORT:
            return port


def check_clean(text: str) -> str:
    """Refuse to show anything that looks like a credential or a personal path."""
    if LEAK_RE.search(text):
        raise DemoError(
            "a line looks like it holds a credential or a local path; nothing was shown"
        )
    return text


class Screen:
    """Prints lines and records them with the pauses a reader needs."""

    def __init__(self, pace: float) -> None:
        self.pace = pace
        self.clock = 0.0
        self.events: list[tuple[float, str, str]] = []

    def line(self, text: str = "", hold: float = 0.4) -> None:
        check_clean(text)
        self.events.append((round(self.clock, 2), "o", text + "\r\n"))
        print(text, flush=True)
        self.clock += hold
        if self.pace:
            time.sleep(hold * self.pace)

    def command(self, seat: str, args: str) -> None:
        self.line()
        self.line(
            f"{SEAT_COLOR[seat]}{seat} ${RESET} {BOLD}agent-bus-server {args}{RESET}", hold=1.4
        )

    def write_cast(self, path: Path) -> None:
        header = {"version": 2, "width": COLUMNS, "height": ROWS, "title": "agent-bus-server demo"}
        rows = [json.dumps(header)] + [json.dumps(event) for event in self.events]
        path.write_text("\n".join(rows) + "\n", encoding="utf-8", newline="\n")


class Bus:
    """One private bus: its state folder, its port and the server process this script started."""

    def __init__(self, binary: str, state: Path) -> None:
        self.binary = binary
        self.state = state
        self.port = free_port()
        self.env = child_env(state)
        self.server: subprocess.Popen[bytes] | None = None

    def _popen(
        self, seat: str | None, args: list[str], **streams: object
    ) -> subprocess.Popen[bytes]:
        env = dict(self.env)
        if seat:
            env["AGENT_BUS_SEAT"] = seat
        flags: dict[str, object] = {"start_new_session": True}
        if os.name == "nt":
            flags = {
                "creationflags": subprocess.CREATE_NEW_PROCESS_GROUP | subprocess.CREATE_NO_WINDOW
            }
        return subprocess.Popen([self.binary, *args], env=env, cwd=self.state, **flags, **streams)

    def start_command(self, seat: str | None, *args: str) -> subprocess.Popen[bytes]:
        pipe = subprocess.PIPE
        command = [args[0], "--profile", PROFILE, *args[1:], "--json"]
        return self._popen(seat, command, stdin=pipe, stdout=pipe, stderr=pipe)

    def finish(
        self, process: subprocess.Popen[bytes], name: str, text: str = ""
    ) -> dict[str, object]:
        try:
            out, err = process.communicate(text.encode("utf-8"), timeout=60)
        except subprocess.TimeoutExpired:
            stop_tree(process)
            raise DemoError(f"{name} did not finish in 60 seconds") from None
        try:
            reply = json.loads((out or err).decode("utf-8"))
        except ValueError:
            raise DemoError(f"{name} gave no JSON (exit code {process.returncode})") from None
        if process.returncode or not reply.get("ok", True):
            raise DemoError(f"{name} failed: {reply.get('error', 'unknown')}")
        return reply

    def run(self, seat: str | None, *args: str, text: str = "") -> dict[str, object]:
        return self.finish(self.start_command(seat, *args), args[0], text)

    def start(self) -> None:
        self.run(None, "init", "--bus", f"127.0.0.1:{self.port}", "--apply")
        for seat in ("alpha", "beta"):
            self.run(None, "setup", "--seat", seat, "--offline", "--apply")
        self.run(
            None,
            "setup",
            "--seat",
            "beta",
            "--role",
            "poller",
            "--expires-in",
            "1h",
            "--offline",
            "--apply",
        )
        null = subprocess.DEVNULL
        self.server = self._popen(
            None, ["serve", "--profile", PROFILE], stdin=null, stdout=null, stderr=null
        )
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            if self.server.poll() is not None:
                raise DemoError("the demo server stopped early")
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
                probe.settimeout(0.5)
                if probe.connect_ex(("127.0.0.1", self.port)) == 0:
                    return
            time.sleep(0.2)
        raise DemoError("the demo server did not start in 30 seconds")

    def stop(self) -> None:
        if self.server is not None:
            stop_tree(self.server)


def stop_tree(process: subprocess.Popen[bytes]) -> None:
    """Stop one process that this script started, and its children. Nothing else."""
    if process.poll() is not None:
        return
    if os.name == "nt":
        process.send_signal(signal.CTRL_BREAK_EVENT)
    else:
        os.killpg(process.pid, signal.SIGTERM)
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        if os.name == "nt":
            subprocess.run(
                ["taskkill", "/T", "/F", "/PID", str(process.pid)], capture_output=True, check=False
            )
        else:
            os.killpg(process.pid, signal.SIGKILL)
        process.wait(timeout=10)


def play(bus: Bus, screen: Screen) -> None:
    """The scene. Every value on screen comes from the reply of the command above it."""
    screen.line(
        f"{GREY}# Two scripted seats on a private bus. No AI model runs in this demo.{RESET}"
    )
    screen.line(
        f"{GREY}# Replies are shortened; --profile demo --json is left out.{RESET}", hold=1.6
    )

    watcher = start_watcher(bus, own_birth())
    waiter = None
    try:
        waiter = bus.start_command(
            "beta", "exit-wake", "--seat", "beta", "--managed", "--timeout", "60"
        )
        screen.command("beta", "exit-wake --seat beta --managed")
        screen.line("  waiting for mail", hold=1.6)

        screen.command("alpha", "send --to beta --subject Review --notify-on-complete --body-stdin")
        sent = bus.run(
            "alpha", "send", "--to", "beta", "--subject", "Review", "--idempotency-key", "demo-1",
            "--notify-on-complete", "--body-stdin", text=BODY,
        )  # fmt: skip
        task = str(message_id(sent))
        screen.line(f"  sent: message {task}", hold=1.4)

        woke = bus.finish(waiter, "exit-wake")
    finally:
        for process in (waiter, watcher):
            if process is not None:
                stop_tree(process)
    ids = [str(item) for record in woke["records"] for item in record["message_ids"]]
    if ids != [task]:
        raise DemoError("the waiter reported other message IDs than the one that was sent")
    screen.line()
    screen.line(
        f"{MAGENTA}beta{RESET} wakes up: message {', '.join(ids)} {GREY}(IDs only, no text){RESET}",
        hold=1.6,
    )

    screen.command("beta", f"read --id {task}")
    item = only_message(bus.run("beta", "read", "--id", task))
    screen.line(f"  from {item['from_agent']}: {item['body']}", hold=2.0)

    screen.command("beta", f"ack --id {task}")
    bus.run("beta", "ack", "--id", task)
    screen.command("beta", f"complete --id {task} --result-stdin")
    bus.run("beta", "complete", "--id", task, "--result-stdin", text=RESULT)
    screen.line("  completed", hold=1.4)

    screen.command("alpha", "read")
    notice = only_message(bus.run("alpha", "read"))
    for row in str(notice["body"]).splitlines():
        screen.line(f"  {row}", hold=1.0)
    screen.line(hold=3.0)


def own_birth() -> int:
    """The start time of this process, as the watcher identifies its owner."""
    from agent_bus_mcp import _tether

    birth = _tether.process_birth(os.getpid())
    if birth is None:
        raise DemoError("the start time of this process is not readable")
    return birth


def reply_error(raw: bytes) -> str:
    """The error code in a JSON reply, or "no JSON reply"."""
    try:
        return str(json.loads(raw)["error"])
    except (ValueError, KeyError, TypeError):
        return "no JSON reply"


def start_watcher(bus: Bus, birth: int) -> subprocess.Popen[bytes]:
    """Start the watcher for beta. Return it when a short test wait finds it alive, but no mail.

    Only then does the test wait end with ``wait_timeout``. Every other error can occur while the watcher
    starts. The watcher itself has half a second to start and gives up with ``preflight_timeout`` on a busy
    computer; then it is started again. It belongs to this script and ends when the script ends.
    """
    args = ("watch", "--seat", "beta", "--owner-pid", str(os.getpid()), "--owner-start", str(birth))
    deadline = time.monotonic() + 60
    error = "no answer"
    watcher = bus.start_command("beta", *args, "--interval", "1")
    try:
        while time.monotonic() < deadline:
            if watcher.poll() is not None:
                out, err = watcher.communicate()
                error = reply_error(out or err)
                if error != "preflight_timeout":
                    break
                watcher = bus.start_command("beta", *args, "--interval", "1")
            probe = bus.start_command(
                "beta", "exit-wake", "--seat", "beta", "--managed", "--timeout", "1"
            )
            out, err = probe.communicate(timeout=60)
            error = reply_error(out or err)
            if error == "wait_timeout":
                return watcher
            time.sleep(0.2)
        raise DemoError(f"the watcher did not start: {error}")
    except BaseException:
        stop_tree(watcher)
        raise


def message_id(reply: dict[str, object]) -> int:
    found = reply.get("id", reply.get("message_id"))
    if not isinstance(found, int):
        raise DemoError("send returned no message ID")
    return found


def only_message(reply: dict[str, object]) -> dict[str, object]:
    rows = reply.get("messages")
    row = rows[0] if isinstance(rows, list) and len(rows) == 1 else reply.get("message")
    if not isinstance(row, dict):
        raise DemoError("read did not return exactly one message")
    return row


def find_binary() -> str:
    """The command that belongs to the Python that runs this script."""
    found = shutil.which("agent-bus-server", path=str(Path(sys.executable).parent))
    if not found or importlib.util.find_spec("agent_bus_mcp") is None:
        raise DemoError(
            "run this with the Python of the environment that has agent-bus-server installed"
        )
    return found


def remove(state: Path) -> None:
    """Delete the folder this script created. Windows may hold a file for a moment."""
    for _ in range(20):
        shutil.rmtree(state, ignore_errors=True)
        if not state.exists():
            return
        time.sleep(0.25)
    raise DemoError("the demo folder could not be removed")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").splitlines()[0])
    parser.add_argument("--cast", type=Path, help="write the recording here (asciicast v2)")
    parser.add_argument("--pace", type=float, default=1.0, help="0 runs without pauses")
    args = parser.parse_args(argv)
    # The bus refuses a state folder that other users can write to, as the Windows temp folder may be.
    parent = os.environ.get("LOCALAPPDATA") if os.name == "nt" else None
    screen = Screen(args.pace)
    try:
        if sys.platform == "darwin":
            raise DemoError("the continuous watcher that this demo shows does not run on macOS")
        binary = find_binary()
        state = Path(tempfile.mkdtemp(prefix="agent-bus-demo-", dir=parent)).resolve()
        try:
            bus = Bus(binary, state)
            try:
                bus.start()
                play(bus, screen)
            finally:
                bus.stop()
        finally:
            remove(state)
    except DemoError as exc:
        print(f"demo: {exc}", file=sys.stderr)
        return 1
    if args.cast:
        screen.write_cast(args.cast)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
