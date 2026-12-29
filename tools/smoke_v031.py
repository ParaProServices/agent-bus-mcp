# SPDX-License-Identifier: Apache-2.0
"""Exercise installed launchers in a fresh two-seat profile. Output contains no transcripts."""

import argparse
import errno
import json
import os
import shutil
import signal
import socket
import sqlite3
import subprocess
import tempfile
import time
from contextlib import closing, contextmanager
from pathlib import Path
from types import SimpleNamespace

from check_contract import canonical, digest, read, require

SEATS = ("seat-a", "seat-b")
PROFILE = ["--profile", "default"]
FOREIGN = {"command": "unrelated", "args": ["--help"]}
LEGACY = ["mcp", "admin", "auth-admin", "exit-wake", "poller", "web"]


def port():
    with socket.socket() as sock:
        if os.name == "nt":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        sock.bind(("127.0.0.1", 0))
        return "127.0.0.1:" + str(sock.getsockname()[1])


def frames():
    requests = [
        (
            "initialize",
            dict(
                protocolVersion="2025-06-18",
                clientInfo=dict(name="smoke", version="1"),
                capabilities={},
            ),
        ),
        ("notifications/initialized", {}),
        ("tools/list", {}),
        ("tools/call", dict(name="whoami", arguments={})),
    ]
    return b"".join(
        canonical(dict(jsonrpc="2.0", method=m, params=p, **({} if i == 1 else dict(id=i)))) + b"\n"
        for i, (m, p) in enumerate(requests)
    )


def roundtrip(raw, seat):
    replies = [json.loads(line) for line in raw.splitlines()]
    require(len(replies) == 3 and all(r["jsonrpc"] == "2.0" for r in replies), "frame count")
    results = {row["id"]: row["result"] for row in replies}
    require(
        results[0]["protocolVersion"] == "2025-06-18"
        and "whoami" in {t["name"] for t in results[2]["tools"]},
        "proxy negotiation",
    )
    identity = results[3].get("structuredContent") or json.loads(results[3]["content"][0]["text"])
    require(identity["ok"] and identity["seat"] == seat, "wrong proxy identity")


def snapshot(path):
    return {p.relative_to(path): digest(p) if p.is_file() else None for p in path.rglob("*")}


def check_entry(entry, exe, seat):
    expected = dict(
        command=str(exe), args=["proxy", *PROFILE, "--seat", seat], env={"AGENT_BUS_SEAT": seat}
    )
    require(entry == expected, "host entry drift")


def contains(data, needle):
    if isinstance(data, list):
        return any(contains(item, needle) for item in data)
    if isinstance(data, dict):
        return any(contains(item, needle) for item in data.values())
    return data == needle


class BindRace(RuntimeError):
    """A different listener won the selected port before serve bound it."""


def occupied(addr):
    host, number = addr.split(":")
    with socket.socket() as sock:
        if os.name == "nt":
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        try:
            sock.bind((host, int(number)))
        except OSError as exc:
            return exc.errno == errno.EADDRINUSE or getattr(exc, "winerror", None) in (10048, 10013)
    return False


class Fixture:
    def __init__(self, args, base):
        self.exe = args.executable
        self.cwd = base
        self.host = base / "settings" / "host.json"
        self.ext = base / "checkpoints"
        self.root = base / "agent-bus-server/profiles/default"
        self.addr = port()
        self.env = {
            k: v
            for k, v in os.environ.items()
            if k.upper()
            in {
                "SYSTEMROOT",
                "SYSTEMDRIVE",
                "WINDIR",
                "COMSPEC",
                "PATH",
                "PATHEXT",
                "TMP",
                "TEMP",
                "LANG",
                "LC_ALL",
            }
        }
        self.env.update(
            {
                name: str(base)
                for name in ("LOCALAPPDATA", "XDG_STATE_HOME", "HOME", "USERPROFILE", "APPDATA")
            }
        )
        self.env.update(UV_CACHE_DIR=str(base / "cache"), PYTHONUTF8="1", PYTHONNOUSERSITE="1")
        self.uvx = [shutil.which("uvx")] + (
            ["--from", args.wheel, "agent-bus-server"] if args.wheel else ["agent-bus-server@1.1.0"]
        )
        python = self.exe.with_name("python.exe" if os.name == "nt" else "python")
        self.invoke(
            [
                python,
                "-I",
                "-c",
                "import sys,pathlib;from agent_bus_mcp import _private_io as io;"
                "path=pathlib.Path(sys.argv[1]);io.private(path.parent);io.create(path,sys.stdin.buffer.read())",
                self.host,
            ],
            data=canonical(dict(mcpServers=dict(other=FOREIGN))),
        )

    def invoke(self, argv, seat=None, data=b"", code=0, silent=True):
        env = self.env.copy()
        if seat:
            env["AGENT_BUS_SEAT"] = seat
        result = subprocess.run(
            argv, input=data, capture_output=True, env=env, cwd=self.cwd, timeout=120
        )
        require(
            result.returncode == code and not (silent and result.stderr),
            "launcher status or stderr",
        )
        return result.stdout

    def scripts(self):
        exe = self.exe
        python = exe.with_name("python.exe" if os.name == "nt" else "python")
        self.invoke(
            [
                python,
                "-I",
                "-c",
                "import importlib.metadata as m,sys,pathlib; d=m.distribution('agent-bus-server');"
                "sys.exit(0 if d.version=='1.1.0' and pathlib.Path(sys.argv[1]) in "
                "[d.locate_file(f).resolve() for f in d.files] else 1)",
                exe,
            ]
        )
        require(self.invoke([exe, "--version"]).replace(b"\r\n", b"\n") == b"1.1.0\n", "version")
        for script in [exe, *[exe.with_name("agent-bus-" + name + exe.suffix) for name in LEGACY]]:
            require(self.invoke([script, "--help"]), "missing help")

    def setup(self, seat, remove=False):
        flags = (
            ["--remove"]
            if remove
            else [
                "--offline",
                "--bus",
                self.addr,
                "--audit-checkpoint-dir",
                str(self.ext),
                "--security-alert-recipients",
                SEATS[0],
            ]
        )
        argv = [
            self.exe,
            "setup",
            *PROFILE,
            "--seat",
            seat,
            *flags,
            "--harness",
            "json",
            "--host-config",
            self.host,
            "--json",
        ]
        before = snapshot(self.cwd)
        old = read(self.host)["mcpServers"]
        key = "agent-bus-" + seat
        plan = json.loads(self.invoke([*argv, "--dry-run"], seat))
        require(before == snapshot(self.cwd) and plan["ok"], "plan changed files")
        pre = digest(self.host)
        if not remove or key in old:
            require(plan["host_pre_sha256"] == pre, "wrong precondition")
        result = json.loads(
            self.invoke(
                [*argv, "--apply", "--confirm-host-closed", "--expected-host-sha256", pre], seat
            )
        )
        servers = read(self.host)["mcpServers"]
        require(result["ok"] and servers["other"] == FOREIGN, "foreign entry")
        if not remove or key in old:
            require(plan["host_post_sha256"] == digest(self.host), "wrong postcondition")
        else:
            require(not result["changed"] and not result["removed"], "repeat removal")
        if remove:
            require(key not in servers, "entry survived")
        else:
            check_entry(servers[key], self.exe, seat)
        require(
            {k: v for k, v in servers.items() if k != key}
            == {k: v for k, v in old.items() if k != key},
            "other entry changed",
        )

    @contextmanager
    def server(self, seat):
        win = os.name == "nt"
        process = subprocess.Popen(
            [self.exe, "serve", *PROFILE],
            env=self.env,
            cwd=self.cwd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            creationflags=subprocess.CREATE_NEW_PROCESS_GROUP if win else 0,
        )
        try:
            end = time.monotonic() + 60
            while True:
                if process.poll() is not None and occupied(self.addr):
                    raise BindRace("port in use")
                require(process.poll() is None and time.monotonic() < end, "startup failed")
                ready = subprocess.run(
                    [self.exe, "proxy", *PROFILE, "--seat", seat, "--check"],
                    env=dict(self.env, AGENT_BUS_SEAT=seat),
                    cwd=self.cwd,
                    capture_output=True,
                    timeout=max(0.1, end - time.monotonic()),
                )
                if ready.returncode == 0:
                    require(not ready.stdout and not ready.stderr, "readiness streams")
                    break
                time.sleep(0.15)
            require(
                not (self.root / "health/clean_shutdown.json").exists(), "certificate not consumed"
            )
            yield
            process.send_signal(signal.CTRL_BREAK_EVENT if win else signal.SIGTERM)
            streams = process.communicate(timeout=60)
            require(process.returncode == 0 and streams == (b"", b""), "unclean shutdown")
            require(read(self.root / "health/clean_shutdown.json"), "missing certificate")
        finally:
            if process.poll() is None:
                process.kill()
                process.communicate()

    def launch(self, seat, discovery=False):
        entry = read(self.host)["mcpServers"]["agent-bus-" + seat]
        argv = [entry["command"], *entry["args"]]
        require(not self.invoke([*argv, "--check"], seat), "check output")
        roundtrip(self.invoke(argv, seat, frames()), seat)
        if discovery:
            roundtrip(self.invoke(self.uvx, seat, frames(), silent=False), seat)
            roundtrip(
                self.invoke([*self.uvx, "proxy", "--seat", seat], seat, frames(), silent=False),
                seat,
            )
            self.invoke([*self.uvx, "proxy", "--check"], code=2, silent=False)
            other = SEATS[1 - SEATS.index(seat)]
            self.invoke([*argv, "--check"], other, code=2, silent=False)
        report = json.loads(
            self.invoke([self.exe, "doctor", *PROFILE, "--seat", seat, "--json"], seat)
        )
        require(contains(report, "watcher_absent"), "no watcher warning")

    def call(self, seat, command, *flags, data=b""):
        response = json.loads(
            self.invoke([self.exe, command, *PROFILE, "--seat", seat, *flags, "--json"], seat, data)
        )
        require(response["ok"], "business failure")
        return response

    def exchange(self):
        a, b = SEATS
        flags = [
            "--to",
            b,
            "--subject",
            "example",
            "--body-stdin",
            "--idempotency-key",
            "smoke-1",
            "--notify-on-complete",
        ]
        first, again = [self.call(a, "send", *flags, data="example π".encode()) for _ in range(2)]
        mid = first["message_id"]
        require(
            not first["duplicate"] and again["duplicate"] and mid == again["message_id"],
            "deduplication",
        )
        require(contains(self.call(b, "read", "--ids-only"), mid), "missing task")
        require(contains(self.call(b, "read", "--id", str(mid)), "example π"), "task content")
        done = self.call(b, "complete", "--id", str(mid), "--result-stdin", data=b"finished")
        notice = done["completion_notice_id"]
        require(done["completed"] and done["notified"] and done["message_id"] == mid, "completion")
        require(contains(self.call(a, "read", "--ids-only"), notice), "missing notice")
        self.call(a, "read", "--id", str(notice))
        require(contains(self.call(a, "read", "--id", str(mid)), notice), "notice link")
        with closing(sqlite3.connect((self.root / "bus.db").as_uri() + "?mode=ro", uri=True)) as db:
            task = db.execute(
                "SELECT id,acked,done,result,completion_notice_id FROM messages WHERE from_agent=? AND idempotency_key=?",
                (a, "smoke-1"),
            ).fetchall()
            require(task == [(mid, 1, 1, "finished", notice)], "SQL task")
            require(
                db.execute(
                    "SELECT count(*) FROM messages WHERE id=? AND to_agent=?", (notice, a)
                ).fetchone()
                == (1,),
                "SQL notice",
            )
            tools = dict(db.execute("SELECT tool,count(*) FROM auth_audit GROUP BY tool"))
            require(tools.get("send_message") == 2 and tools.get("complete_message") == 1, "audit")

    def remove(self, seat):
        key = read(self.root / f"ownership/{seat}.seat.json")["key_id"]
        self.setup(seat, True)
        self.setup(seat, True)
        rows = read(self.root / "auth/auth_keys.json")["keys"]
        require(any(r["key_id"] == key and r["revoked_at"] for r in rows), "missing revocation")
        self.invoke(
            [self.exe, "proxy", *PROFILE, "--seat", seat, "--check"], seat, code=2, silent=False
        )

    def convenience(self):
        seat = SEATS[0]
        init = [self.exe, "init", *PROFILE, "--bus", self.addr, "--json"]
        plan = json.loads(self.invoke([*init, "--dry-run"]))
        require(plan["ok"] and not self.root.exists(), "init plan wrote state")
        require(json.loads(self.invoke([*init, "--apply"]))["ok"], "explicit init")
        setup = [self.exe, "setup", *PROFILE, "--seat", seat, "--offline", "--apply", "--json"]
        require(json.loads(self.invoke(setup, seat))["ok"], "single-seat setup")
        check = [self.exe, "proxy", *PROFILE, "--seat", seat, "--check"]
        self.invoke(check, seat, code=2, silent=False)
        with self.server(seat):
            doctor = [self.exe, "doctor", *PROFILE, "--seat", seat, "--json"]
            report = json.loads(self.invoke(doctor, seat))
            require(
                any(
                    c["status"] == "warn" and c["evidence"] == "checkpoint_in_state_root"
                    for c in report["checks"]
                ),
                "checkpoint location warning",
            )
            rotate = [self.exe, "admin", "rotate-listener-key", *PROFILE, "--apply", "--json"]
            require(json.loads(self.invoke([*rotate, "--to", "2"]))["ok"], "rotate")
            self.invoke(check, seat)
            require(json.loads(self.invoke([*setup, "--refresh-pin"], seat))["ok"], "refresh")
            require(json.loads(self.invoke([*rotate, "--retire", "1"]))["ok"], "retire")
            self.invoke(check, seat)

    def exercise(self):
        self.scripts()
        a, b = SEATS
        for seat in SEATS:
            self.setup(seat)
        with self.server(a):
            for seat in SEATS:
                self.launch(seat, True)
        with self.server(a):
            self.exchange()
        for removed, survivor in ((a, b), (b, a)):
            self.remove(removed)
            with self.server(survivor):
                self.launch(survivor)
            self.setup(removed)
            with self.server(removed):
                self.launch(removed)
        for seat in SEATS:
            self.remove(seat)
        self.invoke([self.exe, "serve", *PROFILE], code=2, silent=False)


def run_fixture(args, operation):
    for attempt in range(3):
        parent = os.environ.get("LOCALAPPDATA") if os.name == "nt" else None
        with tempfile.TemporaryDirectory(dir=parent) as temp:
            try:
                operation(Fixture(args, Path(temp).resolve()))
                return
            except BindRace:
                if attempt == 2:
                    raise


# Loaded by the interpreter that runs the Registry command. It has no candidate sources on its path.
CONSUMER_PROBE = """# SPDX-License-Identifier: Apache-2.0
import atexit
import json
import os
import sys
from pathlib import Path

@atexit.register
def capture():
    if "agent_bus_mcp.cli" not in sys.modules:
        return
    from agent_bus_mcp._identity import installed_record_witness
    prefix = Path(sys.prefix).resolve()
    roots = [Path(os.environ[key]).resolve() for key in ("UV_CACHE_DIR", "UV_TOOL_DIR")]
    if not any(prefix.is_relative_to(root) for root in roots):
        raise RuntimeError("Registry command ran outside its dedicated tool environment")
    projection, count = installed_record_witness()
    with Path(os.environ["RECORD_WITNESS"]).open("x", encoding="utf-8") as stream:
        json.dump([projection, count], stream)
"""


def registry_consumer(executable, folder):
    from release_verify import WHEEL, consumer, readback
    from verify_distribution import wheel_record_projection_sha256

    package, = readback(folder, "registry")["packages"]
    argv = [package["runtimeHint"], f"{package['identifier']}@{package['version']}"]
    seat = SEATS[0]
    result = {}

    def exercise(fixture):
        fixture.setup(seat)
        with fixture.server(seat):
            probe = fixture.cwd / "probe"
            probe.mkdir()
            (probe / "sitecustomize.py").write_text(CONSUMER_PROBE, encoding="utf-8")
            witness = fixture.cwd / "record-witness.json"
            cache = fixture.cwd / "registry-cache"
            tools = fixture.cwd / "registry-tools"
            cache.mkdir()
            tools.mkdir()
            fixture.env.update(
                UV_CACHE_DIR=str(cache), UV_TOOL_DIR=str(tools), PYTHONPATH=str(probe),
                RECORD_WITNESS=str(witness),
            )
            roundtrip(fixture.invoke(argv, seat, frames(), silent=False), seat)
            projection, count = read(witness)
            fixture.env.pop("PYTHONPATH")
            fixture.invoke(argv, code=2, silent=False)
            cached = {digest(p) for p in cache.rglob(WHEEL) if p.is_file()}
            require(len(cached) <= 1, "ambiguous cached wheel")
            result.update(
                argv=argv, cached_wheel_sha256=next(iter(cached), None),
                installed_record_projection_sha256=projection, verified_package_files_count=count,
                initialized=True, listed=True, seat=seat, absent_anchor_exit=2,
            )

    run_fixture(SimpleNamespace(executable=executable, wheel=None), exercise)
    wheel = folder / WHEEL
    consumer(result, expected_wheel_sha=digest(wheel),
             expected_record_projection_sha=wheel_record_projection_sha256(wheel))
    return result


def main():
    require(__debug__, "optimized execution prohibited")
    parser = argparse.ArgumentParser()
    origin = parser.add_mutually_exclusive_group(required=True)
    origin.add_argument("--registry", type=Path)
    origin.add_argument("--wheel", type=Path)
    origin.add_argument("--published", choices=["1.1.0"])
    parser.add_argument("--executable", type=Path, required=True)
    parser.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    for path in (args.executable, args.wheel):
        if path:
            require(
                path.is_absolute() and path.is_file() and not path.is_symlink(),
                "absolute local file required",
            )
    if args.registry:
        report = registry_consumer(args.executable, args.registry)
        with args.out.open("xb") as stream:
            stream.write(canonical(report))
        return
    args.out.mkdir(parents=True, exist_ok=False)
    run_fixture(args, Fixture.exercise)
    run_fixture(args, Fixture.convenience)
    (args.out / "result.json").write_bytes(
        canonical(
            dict(
                version="1.1.0",
                executable=digest(args.executable),
                wheel=digest(args.wheel) if args.wheel else None,
                clean=True,
            )
        )
    )


if __name__ == "__main__":
    main()
