# SPDX-License-Identifier: Apache-2.0
"""Owner-local setup. Registry publication commits minting, profile publication commits enrollment."""

import json
import os
import time
from contextlib import ExitStack

from . import _bootstrap as bootstrap
from . import _generation as gen
from . import _host_config as hosts
from . import _journal as journal
from . import _paths as paths
from . import _private_io as io
from . import _schema as schema
from . import auth_admin as admin
from . import auth_client
from . import auth_server as server
from ._errors import Exit, ManagedError, check, match, require_present
from ._managed_http import ManagedClient

__all__ = ["setup"]


def _policy(role, tools, ttl, adopt):
    service = role == "service"
    limits = (
        server.POLLER_ALLOWED_TOOLS
        if role in ("poller", "wake-controller")
        else server.ALL_SEAT_TOOLS
    )
    grants = limits if tools is None else frozenset(tools)
    check("whoami" in grants and grants <= limits, "mint_refused")
    if service:
        check(ttl and server.is_scoped_service_tools(grants), "mint_refused")
    if role in ("poller", "wake-controller"):
        check(
            ("read_inbox_ids" if role == "poller" else "read_inbox_status") in grants,
            "mint_refused",
        )
    try:
        seconds = None if ttl is None else admin.parse_expires_in(ttl)
        admin._resolve_expires_at(
            expires_at=None, expires_in=ttl, now=time.time(), required=service
        )
    except ValueError:
        raise ManagedError("mint_refused") from None
    return dict(
        scope="service" if service else "bus",
        allowed_tools=sorted(grants),
        seconds=seconds,
        source=str(io.safe(adopt)) if adopt else None,
    )


def _records(path):
    raw = io.load(path, limit=4 * 1024**2)
    doc = io.decode(raw)
    check(type(doc["version"]) is int and doc["version"] == 1)
    server.AuthKeyStore.validate_records(doc["keys"])
    return doc["keys"]


def _encoded(records):
    server.AuthKeyStore.validate_records(records)
    data = (json.dumps(dict(version=1, keys=records), indent=2) + "\n").encode()
    check(len(data) <= 4 * 1024**2, "mint_refused")
    return data


def _publish(reg, data):
    try:
        io.replace(reg, data)
    except OSError:
        if io.digest(reg) != io.sha(data):
            raise
        raise ManagedError("registry_committed_sync_uncertain", Exit.OPERATION) from None
    match(io.load(reg) == data)


def _profile(spec):
    root = spec.root
    match(not (root / "journal/generation.json").exists())
    if not (root / "profile.json").exists() or (root / "journal/maintenance.json").exists():
        return bootstrap._plan(spec)[0]
    if schema.preflight(root / "bus.db") != schema.SCHEMA_VERSION:
        raise ManagedError("schema_invalid", 2)
    with schema.inspect(root / "bus.db") as conn:
        return bootstrap._settings(spec, paths.profile(root, schema.epoch_of(conn)))


def _find(records, kid):
    return next((r for r in records if r["key_id"] == kid), None)


class _Setup:
    def __init__(self, spec, seat, role, policy, adopt, remove, host):
        self.spec, self.root, self.seat, self.role = spec, spec.root, seat, role
        self.policy, self.adopt, self.remove, self.host = policy, adopt, remove, host
        self.files = paths.role_paths(self.root, seat, role)
        self.names = [p.relative_to(self.root).as_posix() for p in self.files]
        self.folder = self.files[0].parent
        self.manifest = self.root / "ownership" / f"{seat}.{role}.json"
        self.reg = self.root / "auth/auth_keys.json"
        self.ticket = self.root / "journal/enrollment.json"

    def _live(self, record):
        check(
            record
            and record["seat"] == self.seat
            and admin._record_active_until(record) > time.time(),
            "invalid_key",
        )
        check(
            record["scope"] == self.policy["scope"] and record["machine"] == self.profile["machine"]
        )
        check(record["client_class"] in auth_client.expected_server_roles_for(self.role))
        match(sorted(record["allowed_tools"]) == self.policy["allowed_tools"])
        if self.role == "service":
            check(record["expires_at"] is not None)

    def _source(self):
        stem = self.policy["scope"]
        token = io.load(self.adopt / (stem + ".token")).strip()
        side = io.decode(io.load(self.adopt / (stem + ".seat.json")))
        parsed = require_present(auth_client.TOKEN_RE.fullmatch(token.decode("ascii")))
        check(side == dict(seat=self.seat, role=self.role, kid=parsed[1]))
        record = _find(self.records, parsed[1])
        self._live(record)
        check(io.sha(parsed[2].encode()) == record["secret_sha256"])
        return token.decode(), record, side

    def _mint(self, apply):
        if self.adopt:
            token, record, side = self._source()
            if self.role == "poller" and record["expires_at"] is None:
                now = time.time()
                check(
                    not any(
                        other["seat"] == self.seat
                        and other["scope"] == "bus"
                        and other["key_id"] != record["key_id"]
                        and admin._record_active_until(other) > now
                        for other in self.records
                    ),
                    "mint_refused",
                )
            return token, record, side
        now = time.time()
        args = dict(self.policy)
        seconds = args.pop("seconds")
        args.pop("source")
        expiry = now + seconds if seconds else None
        try:
            active = admin._check_overlap_and_scope(
                records=self.records,
                seat=self.seat,
                scope=args["scope"],
                now=now,
                new_expires_at=expiry,
                allowed_tools=frozenset(args["allowed_tools"]),
            )
        except ValueError:
            raise ManagedError("mint_refused") from None
        check(not (active and self.role == "poller" and not expiry), "mint_refused")
        if apply:
            return server.mint_token(
                seat=self.seat,
                machine=self.profile["machine"],
                client_class="interactive" if self.role == "seat" else self.role,
                issued_at=now,
                expires_at=expiry,
                **args,
            )

    def _validate(self, doc):
        expected = dict(v=1, owner=paths.owner(), seat=self.seat, role=self.role)
        match(all(doc[k] == v for k, v in expected.items()))
        match(
            set(doc["files"]) == set(self.names)
            and doc["dir"] == self.folder.relative_to(self.root).as_posix()
        )
        if self.row:
            match(self.row["key_id"] == doc["key_id"])

    def _check_files(self, doc, partial=False):
        for file, name in zip(self.files, self.names, strict=True):
            if not partial or os.path.lexists(file):
                match(io.digest(file) == doc["files"][name])

    def inspect(self, apply):
        self.profile = _profile(self.spec)
        self.row = next(
            (r for r in self.profile["seats"] if r["seat"] == self.seat and r["role"] == self.role),
            None,
        )
        self.records = _records(self.reg) if self.reg.exists() else []
        check(self.reg.exists() or not (self.root / "profile.json").exists())
        kind = "remove" if self.remove else "enroll"
        params = dict(seat=self.seat, role=self.role, policy=self.policy)
        self.pending = journal.pending(self.ticket, {kind}, **params)
        self.doc = io.read(self.manifest) if self.manifest.exists() else None
        if self.pending:
            match(self.pending["phase"] in ("staging", "publishing", "complete"))
            self.doc = self.pending["manifest"]
            match(self.pending["epoch"] == self.profile["bus_epoch"])
        if self.doc:
            self._validate(self.doc)
        if self.remove and not self.doc:
            match(
                not self.row
                and not any(
                    r["seat"] == self.seat
                    and admin._record_active_until(r) > time.time()
                    and r["client_class"] in auth_client.expected_server_roles_for(self.role)
                    for r in self.records
                )
            )
            return None
        self._preflight()
        owner = self.doc and self.doc["host"]
        match(not self.remove or bool(owner) == bool(self.host))
        match(self.host or not (self.root / "journal/host.json").exists())
        self.edit = None
        if self.host:
            self.edit = hosts.plan(self.root, self.host, self.seat, owner, self.remove, apply)
        return self.edit

    def _preflight(self):
        if os.path.lexists(self.folder):
            with io.pinned(self.folder):
                pass
        if self.remove:
            match(self.row or self.pending)
            match(_find(self.records, require_present(self.doc)["key_id"]))
            return
        if self.doc:
            match(self.doc["policy"] == self.policy)
            self._check_files(self.doc, bool(self.pending))
            rec = _find(self.records, self.doc["key_id"])
            if rec:
                self._live(rec)
                if not self.pending:
                    match(self.row)
                    paths.verify_bundle(self.root, self.row, rec)
            else:
                match(self.pending and not self.row)
        else:
            match(not self.row and not any(os.path.lexists(p) for p in self.files))
            self._mint(False)

    def _begin(self, doc, new):
        entry = journal.intent(
            "remove" if self.remove else "enroll",
            "staging",
            seat=self.seat,
            role=self.role,
            policy=self.policy,
            manifest=doc,
            key_id=doc["key_id"],
            created_dir=doc["created_dir"],
            owned_paths=self.names,
            old_sha256=io.digest(self.reg),
            new_sha256=io.sha(new),
            epoch=self.profile["bus_epoch"],
        )
        journal.save(self.ticket, entry)
        self.pending = entry
        self.doc = doc

    def _stage(self):
        token, record, side = self._mint(True)
        g = self.profile["listener"]["active_gen"]
        key = gen._keys(self.root, self.profile)[g]
        pin = gen._pin(key, record["key_id"], g)
        data = [token.encode(), io.canonical(side), io.canonical(pin)]
        new = _encoded(self.records if self.adopt else [*self.records, record])
        doc = dict(
            v=1,
            owner=paths.owner(),
            seat=self.seat,
            role=self.role,
            key_id=record["key_id"],
            files=dict(zip(self.names, map(io.sha, data), strict=True)),
            created_dir=not self.folder.exists(),
            dir=self.folder.relative_to(self.root).as_posix(),
            adopted=bool(self.adopt),
            bik_gen=g,
            host=None,
            backups=[],
            policy=self.policy,
        )
        self._begin(doc, new)
        io.private(self.folder)
        for file, raw in zip(self.files, data, strict=True):
            io.publish(file, [raw], overwrite=False)
        self._check_files(doc)
        if not self.adopt:
            _publish(self.reg, new)

    def _cleanup(self):
        doc = require_present(self.doc)
        for file, name in zip(self.files, self.names, strict=True):
            if os.path.lexists(file) and io.digest(file) == doc["files"][name]:
                io.remove(file)
        if doc["created_dir"] and self.folder.exists() and not any(self.folder.iterdir()):
            self.folder.rmdir()
            io.sync_directory(self.folder.parent)

    def _enroll(self):
        if self.doc and not self.pending:
            return False
        if self.pending:
            actual = io.digest(self.reg)
            match(actual in (self.pending["old_sha256"], self.pending["new_sha256"]))
            if not _find(self.records, require_present(self.doc)["key_id"]) or (
                self.adopt and not all(p.exists() for p in self.files)
            ):
                self._cleanup()
                io.remove(self.ticket)
                self.pending = None
            else:
                io.sync_directory(self.reg.parent)
        if not self.pending:
            self._stage()
        doc = require_present(self.doc)
        self._check_files(doc)
        rec = _find(_records(self.reg), doc["key_id"])
        self._live(rec)
        row = {k: doc[k] for k in ("seat", "role", "key_id", "bik_gen")}
        paths.verify_bundle(self.root, row, rec)
        journal.save(self.ticket, self.pending, phase="publishing")
        if not self.manifest.exists():
            io.persist(self.manifest, doc)
        match(io.read(self.manifest) == doc)
        if not self.row:
            self.profile["seats"].append(row)
            self._save()
        io.remove(self.ticket)
        return True

    def _save(self):
        paths.validate(self.profile, self.root, self.profile["bus_epoch"])
        io.persist(self.root / "profile.json", self.profile)

    def _revoke(self):
        doc = require_present(self.doc)
        rec = _find(self.records, doc["key_id"])
        match(rec["seat"] == self.seat)
        if not self.pending:
            rec["revoked_at"] = min(time.time(), rec.get("revoked_at") or time.time())
            doc["revoked_at"] = rec["revoked_at"]
            self._begin(doc, _encoded(self.records))
        actual = io.digest(self.reg)
        if actual != self.pending["new_sha256"]:
            match(actual == self.pending["old_sha256"])
            rec["revoked_at"] = doc["revoked_at"]
            data = _encoded(self.records)
            match(io.sha(data) == self.pending["new_sha256"])
            _publish(self.reg, data)
        io.sync_directory(self.reg.parent)
        match(_find(_records(self.reg), rec["key_id"])["revoked_at"] <= time.time())

    def _remove(self):
        self._revoke()
        edited = False
        if self.edit:
            edited = self.edit["edited"]
            hosts.commit(self.root, self.host, self.edit, self.manifest, self.doc)
        self._cleanup()
        if self.row:
            self.profile["seats"].remove(self.row)
            self._save()
        if self.manifest.exists():
            io.remove(self.manifest)
        hosts.finish_removal(self.root, self.edit)
        io.remove(self.ticket)
        if edited:
            raise ManagedError("host_entry_conflict", Exit.CONFLICT)
        return True

    def apply(self, edit):
        root = self.root
        with ExitStack() as stack:
            stack.enter_context(io.lease(root / ".bootstrap.lock"))
            if self.host:
                stack.enter_context(io.lease(hosts.lock_path(self.host.path)))
            lock = self.reg.with_name(".auth_keys.json.lock")
            if not lock.exists():
                io.create(lock)
            io.identity(lock)
            try:
                stack.enter_context(admin._registry_lock(self.reg))
            except (PermissionError, BlockingIOError):
                raise ManagedError("registry_busy", Exit.CONFLICT) from None
            stack.enter_context(io.lease(root / ".generation.lock"))
            hosts.recheck(self.inspect(True), edit)
            if self.remove:
                return self._remove()
            changed = self._enroll()
            if self.edit:
                changed = (
                    hosts.commit(root, self.host, self.edit, self.manifest, self.doc) or changed
                )
            return changed


def setup(
    spec,
    *,
    seat,
    role="seat",
    tools=None,
    expires_in=None,
    adopt=None,
    host=None,
    remove=False,
    apply=False,
    offline=False,
):
    role = "seat" if role in ("interactive", "cli") else role
    paths.seat_name(seat)
    check(not host or role == "seat")
    if apply and not offline and not remove:
        check(os.environ.get("AGENT_BUS_SEAT") == seat, "anchor_mismatch")
    check(not remove or (not tools and not expires_in and not adopt))
    policy = None if remove else _policy(role, tools, expires_in, adopt)
    op = _Setup(spec, seat, role, policy, adopt, remove, host)
    if host:
        with io.host_access(host.path):
            return _execute(op, offline, apply)
    return _execute(op, offline, apply)


def _execute(op, offline, apply):
    spec, remove = op.spec, op.remove
    edit = op.inspect(apply)
    result = hosts.result_plan(edit)
    actions = result["actions"]
    if remove and not op.doc:
        return result
    root = spec.root
    if not (root / "profile.json").exists() or (root / "journal/maintenance.json").exists():
        actions.extend(bootstrap.ensure_initialized(spec, apply)["actions"])
    if remove:
        actions.append("revoke_adopted" if op.doc["adopted"] else "revoke")
    elif op.pending or not op.doc:
        actions.append("adopt" if op.adopt else "enroll")
    if edit and edit["old_sha256"] != edit["new_sha256"]:
        actions.append("host")
    if not apply:
        result["planned"] = bool(actions)
        return result
    result["changed"] = op.apply(edit)
    result["removed"] = remove
    if not offline and not remove:
        with ManagedClient(
            spec.root, op.seat, op.role, required=op.policy["allowed_tools"]
        ) as client:
            try:
                client.request()
            except ManagedError as error:
                error.add_note("enrollment_committed")
                raise
        result["readiness"] = "ready"
    return result
