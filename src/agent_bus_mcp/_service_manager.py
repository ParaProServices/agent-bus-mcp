# SPDX-License-Identifier: Apache-2.0
"""Current-user service definitions and readback from native managers."""

from __future__ import annotations

import base64
import json
import os
import plistlib
import re
import shlex
import shutil
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

from . import _private_io as io
from ._errors import ManagedError

_XML = "http://schemas.microsoft.com/windows/2004/02/mit/task"
_SHOW = (
    "LoadState,ActiveState,SubState,UnitFileState,Result,MainPID,TimersMonotonic,"
    "ConditionResult,ActiveEnterTimestampMonotonic,NeedDaemonReload,FragmentPath,DropInPaths,"
    "ExecStart,WorkingDirectory,KillMode,TimeoutStopUSec,Restart"
)
if sys.platform == "win32":
    _RUN_FLAGS = subprocess.CREATE_NO_WINDOW
else:
    _RUN_FLAGS = 0

_MANAGER = {"win32": "schtasks.exe", "linux": "systemctl", "darwin": "launchctl"}


def _posix_uid() -> int:
    if sys.platform == "win32":
        raise ManagedError("service_backend_unavailable")
    return os.getuid()


def launch_background(root, launch_id):
    """Run this installation once, detached from the caller and its stdio."""
    keep = {
        "PATH", "HOME", "LANG", "LC_ALL", "TMPDIR", "TEMP", "TMP", "SYSTEMROOT",
        "WINDIR", "SYSTEMDRIVE", "USERPROFILE", "LOCALAPPDATA", "APPDATA",
    }
    env = {k: v for k, v in os.environ.items() if k.upper() in keep}
    flags = 0
    if sys.platform == "win32":
        flags = subprocess.CREATE_NO_WINDOW
    return subprocess.Popen(
        [sys.executable, "-I", "-m", "agent_bus_mcp.cli", "service", "_background",
         "--state-root", str(root), "--launch-id", launch_id],
        cwd=root, env=env, close_fds=True, start_new_session=os.name != "nt",
        creationflags=flags,
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )


def _unit_quote(value):
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"').replace("%", "%%").replace("$", "$$") + '"'


def _task_xml(argv, directory, sid, companion):
    task = ET.Element("Task", xmlns=_XML, version="1.2")

    def node(parent, tag, value=None):
        item = ET.SubElement(parent, tag)
        item.text = value
        return item

    trigger = node(node(task, "Triggers"), "LogonTrigger")
    if companion:
        repetition = node(trigger, "Repetition")
        node(repetition, "Interval", "PT5M")
        node(repetition, "StopAtDurationEnd", "false")
    node(trigger, "Enabled", "true")
    node(trigger, "UserId", sid)
    principal = ET.SubElement(node(task, "Principals"), "Principal", id="CurrentUser")
    for tag, value in (("UserId", sid), ("LogonType", "InteractiveToken"), ("RunLevel", "LeastPrivilege")):
        node(principal, tag, value)
    settings = node(task, "Settings")
    for tag, value in (
        ("MultipleInstancesPolicy", "IgnoreNew"), ("DisallowStartIfOnBatteries", "false"),
        ("StopIfGoingOnBatteries", "false"), ("ExecutionTimeLimit", "PT2M" if companion else "PT0S"),
        ("Priority", "5"), ("Hidden", "true"), ("Enabled", "true"),
    ):
        node(settings, tag, value)
    actions = ET.SubElement(task, "Actions", Context="CurrentUser")
    execute = node(actions, "Exec")
    node(execute, "Command", argv[0])
    node(execute, "Arguments", subprocess.list2cmdline(argv[1:]))
    node(execute, "WorkingDirectory", str(directory))
    return ET.tostring(task, encoding="utf-16", xml_declaration=True)


def _task_digest(data):
    root = ET.fromstring(data)
    for element in root.iter():
        element.tag = element.tag.rsplit("}", 1)[-1]
    registration = root.find("RegistrationInfo")
    if registration is not None:
        root.remove(registration)
    settings = root.find("Settings")
    if settings is not None:
        defaults = {
            "AllowHardTerminate": "true", "StartWhenAvailable": "false", "RunOnlyIfNetworkAvailable": "false",
            "AllowStartOnDemand": "true", "RunOnlyIfIdle": "false", "WakeToRun": "false",
        }
        for element in list(settings):
            if (
                element.tag == "Enabled"
                or defaults.get(element.tag, object()) == element.text
                or (
                    element.tag == "IdleSettings"
                    and {child.tag: child.text for child in element}
                    == {"StopOnIdleEnd": "true", "RestartOnIdle": "false"}
                )
            ):
                settings.remove(element)
    principal = root.find("Principals/Principal")
    if principal is not None and principal.find("RunLevel") is None:
        ET.SubElement(principal, "RunLevel").text = "LeastPrivilege"
    for element in root.iter():
        element[:] = sorted(element, key=lambda item: item.tag) if element.tag in {"Settings", "Principal"} else list(element)
    return io.sha(io.canonical(_xml_content(root)))


def _xml_content(node):
    return [node.tag, dict(node.attrib), (node.text or "").strip(), [_xml_content(child) for child in node]]


@dataclass(frozen=True)
class Object:
    object_id: str
    kind: str
    path: Path | None


@dataclass
class Readback:
    data: bytes | None = None
    effective: str | None = None
    enabled: bool = False
    running: bool = False
    queued: bool = False
    pid: int | None = None
    drift: bool = False
    blocked: bool = False
    loaded: bool = False
    present: bool = False
    reload_pending: bool = False


class Manager:
    def __init__(self, root, slug, suffix, deadline=None, *, platform=None):
        self.root = root
        self.directory = root / "services"
        self.platform = platform or sys.platform
        self.deadline = deadline
        self.executable: str | None
        if self.platform == "win32":
            system = Path(os.environ.get("SYSTEMROOT", r"C:\Windows")) / "System32"
            self.executable = str(system / _MANAGER["win32"])
            self.shell = str(system / "WindowsPowerShell/v1.0/powershell.exe")
            base = rf"\AgentBusServer\serve-{slug}-{suffix}"
            self.objects = [Object(base, "main", None), Object(
                rf"\AgentBusServer\health-{slug}-{suffix}", "companion_timer", None
            )]
        elif self.platform == "darwin":
            self.executable = "/bin/launchctl"
            self.domain = f"gui/{_posix_uid()}"
            base = f"io.paraproservices.agent-bus-server.{slug}.{suffix}"
            directory = Path.home() / "Library/LaunchAgents"
            self.objects = [Object(name, kind, directory / f"{name}.plist") for name, kind in (
                (base, "main"), (f"{base}.health", "companion_timer"),
            )]
        elif self.platform == "linux":
            self.executable = shutil.which(_MANAGER["linux"], path="/usr/bin:/bin")
            self.busctl = shutil.which("busctl", path="/usr/bin:/bin")
            base = f"agent-bus-server-{slug}-{suffix}"
            directory = Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "systemd/user"
            self.objects = [Object(name, kind, directory / name) for name, kind in (
                (f"{base}.service", "main"), (f"{base}-health.service", "companion_service"),
                (f"{base}-health.timer", "companion_timer"),
            )]
        else:
            self.executable = None
            self.objects = []

    def _run(self, args, *, env=None):
        remaining = 3.0 if self.deadline is None else min(3.0, self.deadline - time.perf_counter())
        if remaining <= 0:
            raise ManagedError("service_backend_unavailable")
        try:
            return subprocess.run(
                args, capture_output=True, text=True, errors="replace", encoding="utf-8",
                timeout=remaining, check=False, env=env,
                creationflags=_RUN_FLAGS,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise ManagedError("service_backend_unavailable") from exc

    def _call(self, *args, allow_failure=False):
        prefix = ["--user"] if self.platform == "linux" else []
        result = self._run([self.executable, *prefix, *args])
        if result.returncode and not allow_failure:
            raise ManagedError("service_manager_action_failed")
        return result

    def _windows(self, operation):
        # Pass task paths as data so the PowerShell program is independent of the state root.
        source = (
            "$ErrorActionPreference='Stop'; "
            "[Console]::OutputEncoding=[Text.UTF8Encoding]::new($false); "
            "$s=New-Object -ComObject Schedule.Service; $s.Connect(); "
            "try {$f=$s.GetFolder('\\AgentBusServer')} catch {"
            "if ($_.Exception.HResult -ne -2147024894 -and $_.Exception.HResult -ne -2147024893) {throw}}; "
        )
        if operation == "folder":
            source += "if (!$f) {$null=$s.GetFolder('\\').CreateFolder('AgentBusServer')}"
        else:
            source += (
                "$r=@{}; if ($f) {foreach ($t in $f.GetTasks(1)) {"
                "$r[$t.Path]=@{xml=$t.Definition.XmlText; enabled=$t.Enabled; state=[int]$t.State}"
                "}}; foreach ($t in $s.GetRunningTasks(0)) {"
                "if ($r.ContainsKey($t.Path)) {$r[$t.Path].state=4}}; "
                "ConvertTo-Json -InputObject $r -Compress -Depth 4"
            )
        encoded = base64.b64encode(source.encode("utf-16-le")).decode("ascii")
        result = self._run([self.shell, "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded])
        if result.returncode:
            raise ManagedError("service_backend_unavailable")
        return json.loads(result.stdout) if operation == "inspect" else None

    def digest(self, data):
        if data is None:
            return None
        return _task_digest(data) if self.platform == "win32" else io.sha(data)

    def definition(self, obj, pins):
        argv = pins["effective_argv"].copy()
        if obj.kind != "main":
            argv[5] = "_health-tick"
        directory = self.directory
        if self.platform == "win32":
            from ._tether import current_principal

            return _task_xml(argv, directory, current_principal(), obj.kind != "main")
        if self.platform == "darwin":
            doc = dict(
                Label=obj.object_id, ProgramArguments=argv, RunAtLoad=True, KeepAlive=False,
                WorkingDirectory=str(directory), StandardOutPath=str(directory / "manager.log"),
                StandardErrorPath=str(directory / "manager.log"),
            )
            if obj.kind != "main":
                doc["StartInterval"] = 300
            return plistlib.dumps(doc)
        if obj.kind == "companion_timer":
            return b"[Timer]\nOnStartupSec=5min\nOnUnitActiveSec=5min\n\n[Install]\nWantedBy=timers.target\n"
        command = " ".join(map(_unit_quote, argv))
        cwd = str(directory).replace("%", "%%")
        blocked = str(self.root / "health/blocked.json").replace("%", "%%")
        return (
            f"[Unit]\nConditionPathExists=!{blocked}\n\n[Service]\n"
            f"Type={'simple' if obj.kind == 'main' else 'oneshot'}\n"
            f"ExecStart={command}\nWorkingDirectory={cwd}\nRestart=no\n"
            "KillMode=mixed\nTimeoutStopSec=12s\nUMask=0077\nNoNewPrivileges=true\n"
            + ("\n[Install]\nWantedBy=default.target\n" if obj.kind == "main" else "")
        ).encode()

    def disk(self, obj):
        if obj.path is None:
            return None
        if not os.path.lexists(obj.path):
            return None
        if obj.path.is_symlink():
            raise ManagedError("service_foreign_conflict", 5)
        info = obj.path.stat()
        if info.st_uid not in (0, _posix_uid()) or info.st_mode & 0o022:
            raise ManagedError("service_foreign_conflict", 5)
        return obj.path.read_bytes()

    def _linux(self, obj, data):
        result = self._call("show", "-p", _SHOW, obj.object_id, allow_failure=True)
        fields = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
        if not fields or result.returncode and fields.get("LoadState") != "not-found":
            raise ManagedError("service_backend_unavailable")
        present = fields.get("LoadState") != "not-found"
        disk = self.digest(data)
        effective = None
        drift = False
        blocked = False
        stale = False
        if present:
            cat = self._call("cat", obj.object_id, allow_failure=True)
            if cat.returncode == 0 and data is not None:
                lines = cat.stdout.splitlines()
                drift = not lines or lines[0] != f"# {obj.path}" or "\n".join(lines[1:]).strip() != data.decode().strip()
            masked = fields.get("LoadState") == "masked" and fields.get("FragmentPath") == "/dev/null"
            drift |= bool(fields.get("DropInPaths")) or not masked and fields.get("FragmentPath") != str(obj.path)
            stale = fields.get("NeedDaemonReload") == "yes"
            if not stale and data is not None:
                drift |= not masked and not self._linux_loaded(obj, data, fields)
                effective = disk if not drift else "drift"
            if not stale and not masked and data is not None and obj.kind != "companion_timer":
                conditions = self._conditions(obj)
                expected = ("ConditionPathExists", False, True, str(self.root / "health/blocked.json"))
                if [row[:4] for row in conditions] != [expected]:
                    effective = "drift"
                    drift = True
                if fields.get("ConditionResult") == "no":
                    blocked = any(row[-1] < 0 for row in conditions) or fields.get("Result") == "condition"
        active = fields.get("ActiveState")
        return Readback(
            data, effective, fields.get("UnitFileState") in ("enabled", "enabled-runtime", "static"),
            active in ("active", "reloading"), active == "activating",
            int(fields.get("MainPID") or 0) or None, drift, blocked, present, present or data is not None, stale,
        )

    def _conditions(self, obj):
        if self.busctl is None:
            raise ManagedError("service_backend_unavailable")
        unit_path = "/org/freedesktop/systemd1/unit/" + re.sub(
            r"[^a-zA-Z0-9]", lambda m: f"_{ord(m[0]):02x}", obj.object_id
        )
        report = self._run([
            self.busctl, "--user", "get-property", "org.freedesktop.systemd1",
            unit_path, "org.freedesktop.systemd1.Unit", "Conditions",
        ])
        if report.returncode:
            raise ManagedError("service_backend_unavailable")
        values = shlex.split(report.stdout)
        if len(values) < 2 or values[0] != "a(sbbsi)" or len(values) != 2 + 5 * int(values[1]):
            raise ManagedError("service_backend_unavailable")
        return [(kind, trigger == "true", negate == "true", path, int(result))
                for kind, trigger, negate, path, result in zip(*[iter(values[2:])] * 5, strict=True)]

    def _linux_loaded(self, obj, data, fields):
        if obj.kind == "companion_timer":
            return bool(re.search(r"OnUnitActiveUSec\s*=\s*(?:5min|300s)\b", fields.get("TimersMonotonic", "")))
        fields_on_disk = dict(line.split("=", 1) for line in data.decode().splitlines() if "=" in line)
        command = fields.get("ExecStart", "")
        try:
            argv = [arg.replace("%%", "%") for arg in shlex.split(fields_on_disk["ExecStart"])]
        except (KeyError, ValueError):
            return False
        loaded = {" ".join(argv), " ".join(arg.replace("$$", "$") for arg in argv)}
        return (
            f"path={argv[0]} ;" in command and any(f"argv[]={value} ;" in command for value in loaded)
            and fields.get("WorkingDirectory") == fields_on_disk["WorkingDirectory"].replace("%%", "%")
            and fields.get("KillMode") == "mixed" and fields.get("TimeoutStopUSec") in ("12s", "12000000")
            and fields.get("Restart") == "no"
        )

    def pending_start(self, obj):
        if self.platform != "linux":
            return False
        return any(
            len(fields) > 3 and fields[1:3] == [obj.object_id, "start"]
            for line in self._call("list-jobs", "--no-legend", "--no-pager").stdout.splitlines()
            if (fields := line.split())
        )

    def snapshots(self):
        if not self.executable:
            raise ManagedError("service_backend_unavailable")
        if self.platform == "win32":
            tasks = self._windows("inspect")
            answer = {}
            for obj in self.objects:
                task = tasks.get(obj.object_id)
                if task is None:
                    answer[obj.object_id] = Readback()
                    continue
                data = task["xml"].encode("utf-16")
                answer[obj.object_id] = Readback(
                    data, self.digest(data), task["enabled"], task["state"] == 4, task["state"] == 2,
                    loaded=True, present=True,
                )
            return answer
        if self.platform == "linux":
            if self._call("show-environment", allow_failure=True).returncode:
                raise ManagedError("service_backend_unavailable")
            return {obj.object_id: self._linux(obj, self.disk(obj)) for obj in self.objects}
        return self._mac_snapshots()

    def _mac_snapshots(self):
        if self._call("print", self.domain, allow_failure=True).returncode:
            raise ManagedError("service_backend_unavailable")
        disabled = self._call("print-disabled", self.domain).stdout
        states = {}
        for obj in self.objects:
            data = self.disk(obj)
            result = self._call("print", f"{self.domain}/{obj.object_id}", allow_failure=True)
            loaded = result.returncode == 0
            pid = re.search(r"(?m)^\s*pid = (\d+)$", result.stdout)
            enabled = not re.search(rf'"?{re.escape(obj.object_id)}"?\s*=>\s*(?:disabled|true)\b', disabled)
            drift = False
            if loaded and data is not None:
                doc = plistlib.loads(data)
                arguments = re.search(r"(?m)^\s*arguments = \{\n(.*?)^\s*\}", result.stdout, re.S | re.M)
                actual = [line.strip() for line in arguments[1].splitlines()] if arguments else []
                drift = (
                    actual != doc["ProgramArguments"]
                    or f"path = {obj.path}" not in result.stdout
                    or f"working directory = {doc['WorkingDirectory']}" not in result.stdout
                )
            states[obj.object_id] = Readback(
                data, self.digest(data) if not drift else "drift", bool(data or loaded) and enabled,
                bool(pid) or "state = running" in result.stdout,
                "spawn scheduled" in result.stdout or "state = waiting" in result.stdout,
                int(pid[1]) if pid else None, drift, loaded=loaded, present=loaded or data is not None,
            )
        return states

    def write(self, obj, data):
        if self.platform == "win32":
            if data is None:
                self._call("/Delete", "/TN", obj.object_id, "/F")
                return
            self._windows("folder")
            path = self.directory / "task.xml"
            io.replace(path, data)
            try:
                self._call("/Create", "/TN", obj.object_id, "/XML", str(path), "/F")
            finally:
                io.remove(path)
            return
        if data is None:
            obj.path.unlink(missing_ok=True)
            io.sync_directory(obj.path.parent)
            return
        obj.path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        # Native user-unit directories may be readable by other users. Use a private
        # temporary file in the same directory, then publish its final name atomically.
        import tempfile

        with tempfile.NamedTemporaryFile(dir=obj.path.parent, delete=False) as staged:
            tmp = Path(staged.name)
            try:
                staged.write(data)
                staged.flush()
                os.fsync(staged.fileno())
            except BaseException:
                staged.close()
                tmp.unlink(missing_ok=True)
                raise
        try:
            os.replace(tmp, obj.path)
            io.sync_directory(obj.path.parent)
        finally:
            tmp.unlink(missing_ok=True)

    def reload(self):
        if self.platform == "linux":
            self._call("daemon-reload")

    def enable(self, obj, enabled):
        if obj.kind == "companion_service":
            return
        action = "enable" if enabled else "disable"
        if self.platform == "win32":
            self._call("/Change", "/TN", obj.object_id, "/" + action.upper())
        elif self.platform == "linux":
            self._call(action, obj.object_id)
        else:
            self._call(action, f"{self.domain}/{obj.object_id}")

    def start(self, obj):
        if self.platform == "win32":
            if obj.kind == "main":
                self._call("/Run", "/TN", obj.object_id)
            else:
                self.enable(obj, True)
        elif self.platform == "linux":
            if obj.kind == "main":
                self._call("start", obj.object_id)
            else:
                self._call("enable", "--now", obj.object_id)
        else:
            target = f"{self.domain}/{obj.object_id}"
            loaded = self._call("print", target, allow_failure=True).returncode == 0
            if loaded and obj.kind == "main":
                self._call("kickstart", target)
            elif not loaded:
                self._call("bootstrap", self.domain, str(obj.path))

    def stop(self, obj, *, force=False):
        if self.platform == "win32":
            self._call("/End", "/TN", obj.object_id)
        elif self.platform == "linux":
            if force:
                self._call("kill", "--signal=SIGKILL", obj.object_id)
            else:
                self._call("stop", "--no-block", obj.object_id)
        else:
            target = f"{self.domain}/{obj.object_id}"
            if force:
                self._call("kill", "SIGKILL", target)
            else:
                self._call("bootout", target)
