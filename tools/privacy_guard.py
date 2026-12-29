# SPDX-License-Identifier: Apache-2.0
"""Structural privacy boundary scanner for Git trees, commit ranges, archives, and releases."""

from __future__ import annotations

import argparse
import codecs
import fnmatch
import functools
import hashlib
import importlib.util
import ipaddress
import json
import re
import subprocess
import tomllib
import unicodedata
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from pathlib import Path
from types import ModuleType

from _archive import ArchiveValidationError, inspect_archive_bytes

TOKEN_RE = re.compile(r"[a-z0-9-]+")
IPV4_RE = re.compile(r"(?<![0-9])(?<![0-9]\.)(\d{1,6}(?:\.\d{1,6}){3})(?![0-9])(?!\.[0-9])")
IPV6_RE = re.compile(r"(?<![0-9A-Fa-f:])((?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4})(?![0-9A-Fa-f:])")
SHA_HEX_RE = re.compile(r"^[0-9a-f]{40}$")
ARCHIVE_SUFFIXES = (".whl", ".zip", ".tar.gz", ".tgz", ".tar", ".gz")
META_SCOPE_RE = re.compile(r"^meta:[a-z_]+$")
WILDCARD_CHARS = frozenset("*?[")
BRACKET_RE = re.compile(r"\[[^\]]*\]")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
MIN_WILDCARD_LITERALS = 3
MAX_TOKEN_WINDOW = 40
# UTF-32 is tested first: its little-endian mark begins with the UTF-16 one.
TEXT_BOMS = (
    (codecs.BOM_UTF32_LE, "utf-32-le"),
    (codecs.BOM_UTF32_BE, "utf-32-be"),
    (codecs.BOM_UTF8, "utf-8"),
    (codecs.BOM_UTF16_LE, "utf-16-le"),
    (codecs.BOM_UTF16_BE, "utf-16-be"),
)
SHIPPED_CREDENTIALS = Path(__file__).resolve().parent.parent / "src" / "agent_bus_mcp" / "_credentials.py"


def _v4_net(a: int, b: int, c: int, d: int, prefix: int) -> ipaddress.IPv4Network:
    val = (a << 24) | (b << 16) | (c << 8) | d
    return ipaddress.IPv4Network((ipaddress.IPv4Address(val), prefix), strict=False)


def _v6_net(high16: int, prefix: int) -> ipaddress.IPv6Network:
    return ipaddress.IPv6Network((ipaddress.IPv6Address(high16 << 112), prefix), strict=False)


NONPUBLIC_V4 = (
    _v4_net(10, 0, 0, 0, 8),
    _v4_net(172, 16, 0, 0, 12),
    _v4_net(192, 168, 0, 0, 16),
    _v4_net(100, 64, 0, 0, 10),
    _v4_net(169, 254, 0, 0, 16),
)
DOC_V4 = (
    _v4_net(192, 0, 2, 0, 24),
    _v4_net(198, 51, 100, 0, 24),
    _v4_net(203, 0, 113, 0, 24),
)
NONPUBLIC_V6 = (_v6_net(0xFC00, 7), _v6_net(0xFE80, 10))
DOC_V6 = ipaddress.IPv6Network((ipaddress.IPv6Address((0x2001 << 112) | (0x0DB8 << 96)), 32))


class GuardInputError(RuntimeError):
    """Invalid, missing, or incomplete scanner input (exit 2)."""


@dataclass(frozen=True)
class Rule:
    id: str
    kind: str
    scopes: frozenset[str]
    regex: re.Pattern[str] | None = None
    digests: frozenset[str] = frozenset()

    def signature(self) -> tuple[str, str | None, int]:
        """What a rule matches, apart from where: kind, pattern text and regex flags."""
        if self.regex is None:
            return (self.kind, None, 0)
        return (self.kind, self.regex.pattern, self.regex.flags)


@dataclass
class AllowEntry:
    rule: str
    token: str | None
    token_sha256: str | None
    scope: str
    reason: str
    reviewer: str
    fixture_sha256: str | None = None
    hits: int = 0

    def key(self) -> tuple[str, str, str]:
        if self.token_sha256 is not None:
            digest = self.token_sha256
        else:
            digest = hashlib.sha256((self.token or "").casefold().encode("utf-8")).hexdigest()
        return (self.rule, digest, self.scope)


@dataclass
class BinaryEntry:
    """One reviewed blob the scanner may leave undecoded: exact path and exact content."""

    path: str
    sha256: str
    reason: str
    reviewer: str
    hits: int = 0


class Allowlist(list[AllowEntry]):
    """Token exceptions (the list itself) plus the reviewed binary inventory."""

    def __init__(
        self,
        entries: list[AllowEntry] | None = None,
        binary: list[BinaryEntry] | None = None,
    ) -> None:
        super().__init__(entries or [])
        self.binary: list[BinaryEntry] = list(binary or [])

    def fresh(self) -> Allowlist:
        """An independent copy with zeroed hit counters, for a second policy pass."""
        return Allowlist(
            [replace(entry, hits=0) for entry in self],
            [replace(entry, hits=0) for entry in self.binary],
        )


@dataclass
class ScanReport:
    mode: str
    rule_ids: list[str]
    input_digests: dict[str, str] = field(default_factory=dict)
    scanned_objects: int = 0
    finding_counts: dict[str, int] = field(default_factory=dict)
    allowlist_issues: list[str] = field(default_factory=list)
    extra: dict[str, object] = field(default_factory=dict)

    def add_finding(self, rule_id: str) -> None:
        self.finding_counts[rule_id] = self.finding_counts.get(rule_id, 0) + 1

    def to_json(self) -> dict[str, object]:
        total = sum(self.finding_counts.values())
        return {
            "v": 1,
            "mode": self.mode,
            "input_digests": self.input_digests,
            "rule_ids": self.rule_ids,
            "scanned_objects": self.scanned_objects,
            "finding_counts": dict(sorted(self.finding_counts.items())),
            "total_findings": total,
            "allowlist_issues": self.allowlist_issues,
            **self.extra,
        }


def _git_bytes(repo: Path, *args: str) -> bytes:
    proc = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, check=False)
    if proc.returncode != 0:
        raise GuardInputError(f"git {' '.join(args)} failed (rc={proc.returncode})")
    return proc.stdout


def load_rules(path: Path) -> tuple[list[Rule], str]:
    if not path.is_file():
        raise GuardInputError("rules file missing")
    raw = path.read_bytes()
    data = tomllib.loads(raw.decode("utf-8", errors="strict"))
    if data.get("version") != 1:
        raise GuardInputError("unsupported privacy rules version")
    seen: set[str] = set()
    rules: list[Rule] = []
    for row in data.get("rule", []):
        rid = str(row["id"])
        if rid in seen:
            raise GuardInputError(f"duplicate rule id: {rid}")
        seen.add(rid)
        kind = str(row["kind"])
        if kind not in MATCHERS:
            raise GuardInputError(f"unsupported rule kind: {kind}")
        scopes = frozenset(str(s) for s in row["scopes"])
        flags = 0 if row.get("case_sensitive") else re.IGNORECASE
        rx = re.compile(str(row["pattern"]), flags) if "pattern" in row else None
        if (kind == "regex") != (rx is not None):
            raise GuardInputError(f"rule {rid}: a pattern belongs to regex rules and only to them")
        digests = frozenset(str(d).lower() for d in row.get("sha256", []))
        rules.append(Rule(id=rid, kind=kind, scopes=scopes, regex=rx, digests=digests))
    if not rules:
        raise GuardInputError("privacy rules empty")
    return rules, hashlib.sha256(raw).hexdigest()


def _literal_count(pattern: str) -> int:
    return sum(1 for ch in BRACKET_RE.sub("", pattern) if ch not in "*?[]")


def _validate_scope(scope: str) -> None:
    """Refuse any exception scope that is not one file, or one narrow family in one directory."""
    if scope.startswith("meta:"):
        if not META_SCOPE_RE.fullmatch(scope):
            raise GuardInputError("forbidden wildcard scope in allowlist")
        return
    directory, _, base = scope.rpartition("/")
    if not base or scope.startswith("/") or WILDCARD_CHARS & set(directory):
        raise GuardInputError("forbidden wildcard scope in allowlist")
    if WILDCARD_CHARS & set(base) and _literal_count(base) < MIN_WILDCARD_LITERALS:
        raise GuardInputError("forbidden wildcard scope in allowlist")


def _scope_matches(scope: str, location: str) -> bool:
    """Exact for metadata; otherwise same directory and a basename match. Never crosses a slash."""
    if scope.startswith("meta:") or location.startswith("meta:"):
        return scope == location
    s_dir, _, s_base = scope.rpartition("/")
    l_dir, _, l_base = location.rpartition("/")
    return s_dir == l_dir and fnmatch.fnmatchcase(l_base, s_base)


def _scopes_overlap(left: str, right: str) -> bool:
    if left.startswith("meta:") or right.startswith("meta:"):
        return left == right
    if left.rpartition("/")[0] != right.rpartition("/")[0]:
        return False
    wild = [bool(WILDCARD_CHARS & set(scope.rpartition("/")[2])) for scope in (left, right)]
    if all(wild):
        return True
    return _scope_matches(left, right) or _scope_matches(right, left)


def _allow_row(row: dict[str, object]) -> AllowEntry:
    rule = str(row["rule"])
    token = str(row["token"]) if "token" in row else None
    token_sha = str(row["token_sha256"]).lower() if "token_sha256" in row else None
    if (token is None) == (token_sha is None):
        raise GuardInputError("allowlist row must specify exactly one of token or token_sha256")
    if token_sha is not None and not SHA256_RE.fullmatch(token_sha):
        raise GuardInputError("allowlist token_sha256 is not a SHA-256 digest")
    scope = str(row["scope"])
    _validate_scope(scope)
    fixture = row.get("fixture_sha256")
    if fixture is not None and not SHA256_RE.fullmatch(str(fixture)):
        raise GuardInputError("allowlist fixture_sha256 is not a SHA-256 digest")
    if rule.startswith("credential_") and (fixture is None or scope.startswith("meta:")):
        raise GuardInputError("credential exception must be bound to a fixture_sha256")
    reason, reviewer = str(row["reason"]).strip(), str(row["reviewer"]).strip()
    if not reason or not reviewer:
        raise GuardInputError("allowlist row needs a reason and a reviewer")
    return AllowEntry(
        rule=rule,
        token=token,
        token_sha256=token_sha,
        scope=scope,
        reason=reason,
        reviewer=reviewer,
        fixture_sha256=None if fixture is None else str(fixture),
    )


def _binary_row(row: dict[str, object]) -> BinaryEntry:
    path, digest = str(row["path"]), str(row["sha256"]).lower()
    if not path or path.startswith("/") or WILDCARD_CHARS & set(path):
        raise GuardInputError("binary exception needs one exact path")
    if not SHA256_RE.fullmatch(digest):
        raise GuardInputError("binary exception needs a SHA-256 digest")
    reason, reviewer = str(row["reason"]).strip(), str(row["reviewer"]).strip()
    if not reason or not reviewer:
        raise GuardInputError("binary exception needs a reason and a reviewer")
    return BinaryEntry(path=path, sha256=digest, reason=reason, reviewer=reviewer)


def _reject_overlaps(entries: list[AllowEntry]) -> None:
    by_token: dict[tuple[str, str], list[str]] = {}
    for entry in entries:
        rule, digest, scope = entry.key()
        earlier = by_token.setdefault((rule, digest), [])
        if scope in earlier:
            raise GuardInputError("duplicate allowlist row")
        if any(_scopes_overlap(scope, other) for other in earlier):
            raise GuardInputError("overlapping allowlist rows")
        earlier.append(scope)


def load_allowlist(path: Path) -> tuple[Allowlist, str]:
    if not path.is_file():
        raise GuardInputError("allowlist file missing")
    raw = path.read_bytes()
    data = tomllib.loads(raw.decode("utf-8", errors="strict"))
    if data.get("version") != 1:
        raise GuardInputError("unsupported allowlist version")
    entries = [_allow_row(row) for row in data.get("allow", [])]
    _reject_overlaps(entries)
    binary = [_binary_row(row) for row in data.get("binary", [])]
    if len({row.path for row in binary}) != len(binary):
        raise GuardInputError("duplicate binary exception")
    return Allowlist(entries, binary), hashlib.sha256(raw).hexdigest()


def changed_rules(base_rules: list[Rule], curr_rules: list[Rule]) -> list[str]:
    """Ids present in both policies whose kind, pattern or case handling differs."""
    curr_map = {r.id: r for r in curr_rules}
    return sorted(
        r.id for r in base_rules if r.id in curr_map and r.signature() != curr_map[r.id].signature()
    )


def check_policy_not_weakened(
    base_rules: list[Rule],
    curr_rules: list[Rule],
    *,
    base_also_scanned: bool = False,
) -> None:
    """Refuse a candidate policy that drops, narrows or rewrites a reviewed rule.

    A rewritten pattern cannot be proven at least as wide as the one it replaces, so it is
    accepted only when the caller also evaluates the reviewed policy on the same inputs.
    """
    curr_map = {r.id: r for r in curr_rules}
    for br in base_rules:
        cr = curr_map.get(br.id)
        if cr is None:
            raise GuardInputError("policy weakened: base rule removed")
        if not br.scopes.issubset(cr.scopes):
            raise GuardInputError("policy weakened: base rule scope narrowed")
        if not br.digests.issubset(cr.digests):
            raise GuardInputError("policy weakened: base rule digest removed")
    if not base_also_scanned and changed_rules(base_rules, curr_rules):
        raise GuardInputError("policy weakened: base rule kind or pattern changed")


def merged_base_allowlist(base: Allowlist, candidate: Allowlist) -> Allowlist:
    """The exceptions the reviewed-policy pass honours: every reviewed row, then candidate rows.

    A row the candidate adds or re-binds is a visible, exact-token diff that the report counts;
    it can excuse one named token in one file and nothing else.
    """
    rows = {entry.key(): entry for entry in base.fresh()}
    rows.update({entry.key(): entry for entry in candidate.fresh()})
    binary = {(row.path, row.sha256): row for row in base.fresh().binary}
    binary.update({(row.path, row.sha256): row for row in candidate.fresh().binary})
    return Allowlist(list(rows.values()), list(binary.values()))


def allowlist_delta(base: Allowlist, candidate: Allowlist) -> dict[str, int]:
    def identity(rows: Allowlist) -> set[tuple[str, ...]]:
        return {(*entry.key(), entry.fixture_sha256 or "") for entry in rows} | {
            ("binary", row.path, row.sha256) for row in rows.binary
        }

    before, after = identity(base), identity(candidate)
    return {"added": len(after - before), "removed": len(before - after)}


def decode_text(raw: bytes) -> str:
    """Decode one scanned object, or refuse it. Nothing is ever skipped for being unreadable."""
    codec, body = "utf-8", raw
    for mark, name in TEXT_BOMS:
        if raw.startswith(mark):
            codec, body = name, raw[len(mark) :]
            break
    try:
        text = body.decode(codec, errors="strict")
    except UnicodeDecodeError:
        raise GuardInputError("object is not decodable text") from None
    if "\x00" in text:
        raise GuardInputError("object contains a NUL character")
    return text


def _norm_text(text: str) -> str:
    """NFKC, then drop format characters (zero-width, joiners, bidi marks, soft hyphen)."""
    folded = unicodedata.normalize("NFKC", text)
    return "".join(ch for ch in folded if unicodedata.category(ch) != "Cf")


def _v4_readings(candidate: str) -> list[ipaddress.IPv4Address]:
    """Every address a dotted quad can denote: decimal, and C-library octal for a leading zero."""
    octets = candidate.split(".")
    zero_led = [len(octet) > 1 and octet.startswith("0") for octet in octets]
    readings: list[ipaddress.IPv4Address] = []
    for octal in (False, True) if any(zero_led) else (False,):
        try:
            values = [int(o, 8 if octal and led else 10) for o, led in zip(octets, zero_led, strict=True)]
        except ValueError:
            continue
        if all(value <= 255 for value in values):
            packed = (values[0] << 24) | (values[1] << 16) | (values[2] << 8) | values[3]
            readings.append(ipaddress.IPv4Address(packed))
    return readings


def _match_ip_nonpublic(text: str, _rule: Rule | None = None) -> list[str]:
    found: list[str] = []
    for cand in IPV4_RE.findall(text):
        if any(ip in net for ip in _v4_readings(cand) for net in NONPUBLIC_V4):
            found.append(cand)
    for cand in IPV6_RE.findall(text):
        if "::" not in cand and cand.count(":") < 3:
            continue
        try:
            ip6 = ipaddress.IPv6Address(cand)
        except ValueError:
            continue
        if ip6.is_loopback or ip6 in DOC_V6:
            continue
        if any(ip6 in net for net in NONPUBLIC_V6):
            found.append(cand)
    return found


def _match_token_sha256(text: str, digests: frozenset[str] | Rule) -> list[str]:
    """Every run of whole hyphen-separated words, wherever it sits inside a longer token."""
    wanted = digests.digests if isinstance(digests, Rule) else digests
    hits: list[str] = []
    low = _norm_text(text).casefold()
    for tok in TOKEN_RE.findall(low):
        parts = [part for part in tok.split("-") if part]
        for start in range(len(parts)):
            for stop in range(start + 1, min(len(parts), start + MAX_TOKEN_WINDOW) + 1):
                window = "-".join(parts[start:stop])
                if hashlib.sha256(window.encode("utf-8")).hexdigest() in wanted:
                    hits.append(window)
    return hits


@functools.cache
def shipped_credentials() -> ModuleType:
    """The credential classifier the server itself ships, loaded by path and never copied."""
    if SHIPPED_CREDENTIALS.is_file():
        spec = importlib.util.spec_from_file_location("_agent_bus_shipped_credentials", SHIPPED_CREDENTIALS)
        if spec is None or spec.loader is None:
            raise GuardInputError("shipped credential classifier missing")
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    try:
        return importlib.import_module("agent_bus_mcp._credentials")
    except ImportError as exc:
        raise GuardInputError("shipped credential classifier missing") from exc


def _credential_candidates(module: ModuleType, line: str) -> list[str]:
    found = [m.group(0) for _kind, rx in module._CREDENTIAL_PATTERNS for m in rx.finditer(line)]
    for match in module._JWT_SHAPE.finditer(line):
        candidate = ".".join(match.groups())
        if module.credential_shape(candidate) == "jwt":
            found.append(candidate)
    for match in module._URI_AUTHORITY.finditer(line):
        if module.credential_shape(match.group(0)) == "uri_password":
            found.append(match.group(0))
    return found


def _match_credential_shape(text: str, _rule: Rule | None = None) -> list[str]:
    """One hit per credential on every line the shipped classifier refuses.

    The classifier decides; the candidate extraction only names the token an exception row is
    bound to. A refused line with no extracted candidate is reported whole, so the guard can
    never be narrower than the shipped rule.
    """
    module = shipped_credentials()
    hits: list[str] = []
    for line in text.splitlines():
        if module.credential_shape(line) is None:
            continue
        hits.extend(_credential_candidates(module, line) or [line.strip()])
    return hits


def _match_regex(text: str, rule: Rule) -> list[str]:
    if rule.regex is None:
        raise GuardInputError(f"regex rule without a pattern: {rule.id}")
    return [m.group(0) for m in rule.regex.finditer(text)]


MATCHERS: dict[str, Callable[[str, Rule], list[str]]] = {
    "regex": _match_regex,
    "ip_nonpublic": _match_ip_nonpublic,
    "token_sha256": _match_token_sha256,
    "credential_shape": _match_credential_shape,
}


def _is_allowed(
    rule_id: str,
    token: str,
    location: str,
    blob_sha: str | None,
    allowlist: list[AllowEntry],
) -> bool:
    tok_cf = token.casefold()
    tok_sha = hashlib.sha256(tok_cf.encode("utf-8")).hexdigest()
    matched: list[AllowEntry] = []
    for entry in allowlist:
        if entry.rule != rule_id:
            continue
        if entry.token is not None and entry.token.casefold() != tok_cf:
            continue
        if entry.token_sha256 is not None and entry.token_sha256 != tok_sha:
            continue
        if not _scope_matches(entry.scope, location):
            continue
        if entry.fixture_sha256 is not None and entry.fixture_sha256 != blob_sha:
            continue
        matched.append(entry)
    if len(matched) > 1:
        raise GuardInputError("overlapping allowlist rows excuse one finding")
    for entry in matched:
        entry.hits += 1
    return bool(matched)


def _scan_text(
    text: str,
    scope: str,
    location: str,
    blob_sha: str | None,
    rules: list[Rule],
    allowlist: list[AllowEntry],
    report: ScanReport,
) -> None:
    norm = _norm_text(text)
    for rule in rules:
        if scope not in rule.scopes:
            continue
        matcher = MATCHERS.get(rule.kind)
        if matcher is None:
            raise GuardInputError(f"unsupported rule kind: {rule.kind}")
        for match in matcher(norm, rule):
            if not _is_allowed(rule.id, match, location, blob_sha, allowlist):
                report.add_finding(rule.id)


def _binary_allowed(location: str, digest: str, allowlist: list[AllowEntry]) -> bool:
    for row in getattr(allowlist, "binary", []):
        if row.path == location and row.sha256 == digest:
            row.hits += 1
            return True
    return False


def canonical_member_location(archive_name: str, logical: str) -> str:
    """Map a wheel or sdist member to the repository path whose exceptions govern it.

    An exception row names a tracked file. The same bytes shipped inside a distribution keep
    that row only through this mapping; a member that maps nowhere keeps its archive path, which
    no row can match.
    """
    low = archive_name.lower()
    inner = logical.split("/", 1)[1] if "/" in logical else logical
    if low.endswith(".whl"):
        if inner.endswith(".dist-info/METADATA"):
            return "README.md"
        return f"src/{inner}" if inner.startswith("agent_bus_mcp/") else inner
    if not low.endswith((".tar.gz", ".tgz")):
        return logical
    rel = inner.split("/", 1)[1] if "/" in inner else inner
    if rel == "PKG-INFO" or (rel.startswith("src/") and rel.endswith(".egg-info/PKG-INFO")):
        return "README.md"
    return rel


def _scan_object(
    raw: bytes,
    scope: str,
    location: str,
    rules: list[Rule],
    allowlist: list[AllowEntry],
    report: ScanReport,
) -> str:
    """Scan one named object: its path, then its text or its archive members. Returns its digest."""
    digest = hashlib.sha256(raw).hexdigest()
    report.scanned_objects += 1
    _scan_text(location, "path", location, digest, rules, allowlist, report)
    if _binary_allowed(location, digest, allowlist):
        return digest
    if location.lower().endswith(ARCHIVE_SUFFIXES):
        try:
            members = inspect_archive_bytes(location, raw)
        except ArchiveValidationError as exc:
            raise GuardInputError(f"archive validation failed: {exc}") from exc
        for logical_path, member_bytes in members:
            m_sha = hashlib.sha256(member_bytes).hexdigest()
            where = canonical_member_location(location, logical_path)
            report.scanned_objects += 1
            _scan_text(logical_path, "path", where, m_sha, rules, allowlist, report)
            _scan_text(decode_text(member_bytes), "archive", where, m_sha, rules, allowlist, report)
        return digest
    try:
        text = decode_text(raw)
    except GuardInputError as exc:
        raise GuardInputError(f"{exc}; sha256 {digest} is not in the binary allowlist") from None
    _scan_text(text, scope, location, digest, rules, allowlist, report)
    return digest


def scan_tree(
    repo: Path,
    rev: str,
    rules: list[Rule],
    allowlist: list[AllowEntry],
    *,
    check_unused_allow: bool = True,
) -> ScanReport:
    report = ScanReport(mode="tree", rule_ids=[r.id for r in rules])
    tree_oid = _git_bytes(repo, "rev-parse", "--verify", f"{rev}^{{tree}}").decode("ascii").strip()
    report.input_digests["tree"] = tree_oid
    raw = _git_bytes(repo, "ls-tree", "-rz", "--full-tree", rev)
    for rec in raw.split(b"\0"):
        if not rec:
            continue
        meta_b, sep, path_b = rec.partition(b"\t")
        if not sep:
            raise GuardInputError("malformed ls-tree entry")
        _, obj_type, oid = meta_b.decode("ascii").split()
        if obj_type != "blob":
            continue
        path = path_b.decode("utf-8", errors="strict")
        _scan_object(_git_bytes(repo, "cat-file", "blob", oid), "body", path, rules, allowlist, report)
    if report.scanned_objects == 0:
        raise GuardInputError("zero objects scanned in tree")
    if check_unused_allow:
        for entry in allowlist:
            if not entry.scope.startswith("meta:") and entry.hits == 0:
                report.allowlist_issues.append(f"unused:{entry.rule}")
        for row in getattr(allowlist, "binary", []):
            if row.hits == 0:
                report.allowlist_issues.append("unused:binary")
    return report


def _commit_fields(raw: bytes) -> list[str]:
    """Split the NUL-delimited commit record; a NUL inside a field is refused, not ignored."""
    fields = raw.decode("utf-8", errors="strict").split("\0")
    if len(fields) != 5:
        raise GuardInputError("commit metadata is not five NUL-delimited fields")
    return fields


def _scan_commit_range(
    repo: Path,
    base: str,
    head: str,
    rules: list[Rule],
    allowlist: list[AllowEntry],
    report: ScanReport,
) -> None:
    base_sha = _git_bytes(repo, "rev-parse", "--verify", f"{base}^{{commit}}").decode("ascii").strip()
    head_sha = _git_bytes(repo, "rev-parse", "--verify", f"{head}^{{commit}}").decode("ascii").strip()
    report.input_digests["base"] = base_sha
    report.input_digests["head"] = head_sha
    revs = _git_bytes(repo, "rev-list", f"{base_sha}..{head_sha}").decode("ascii").splitlines()
    for rev in revs:
        fmt = "%an%x00%ae%x00%cn%x00%ce%x00%B"
        an, ae, cn, ce, msg = _commit_fields(_git_bytes(repo, "show", "-s", f"--format={fmt}", rev))
        report.scanned_objects += 1
        _scan_text(an, "commit", "meta:commit_author", None, rules, allowlist, report)
        _scan_text(ae, "commit", "meta:commit_email", None, rules, allowlist, report)
        _scan_text(cn, "commit", "meta:commit_author", None, rules, allowlist, report)
        _scan_text(ce, "commit", "meta:commit_email", None, rules, allowlist, report)
        _scan_text(msg, "commit", "meta:commit_message", None, rules, allowlist, report)


def scan_range(
    repo: Path,
    base: str,
    head: str,
    event_path: Path | None,
    rules: list[Rule],
    allowlist: list[AllowEntry],
) -> ScanReport:
    report = ScanReport(mode="range", rule_ids=[r.id for r in rules])
    _scan_commit_range(repo, base, head, rules, allowlist, report)
    if event_path is not None:
        if not event_path.is_file():
            raise GuardInputError("event file missing")
        raw = event_path.read_bytes()
        report.input_digests["event"] = hashlib.sha256(raw).hexdigest()
        ev = json.loads(decode_text(raw))
        pr = ev.get("pull_request") if isinstance(ev, dict) else None
        if isinstance(pr, dict):
            fields = [
                ("meta:pr_title", str(pr.get("title") or "")),
                ("meta:pr_body", str(pr.get("body") or "")),
                ("meta:pr_head_ref", str((pr.get("head") or {}).get("ref") or "")),
            ]
            for loc, val in fields:
                report.scanned_objects += 1
                _scan_text(val, "event", loc, None, rules, allowlist, report)
    if report.scanned_objects == 0:
        raise GuardInputError("zero objects scanned in range")
    return report


def _payload_member(payload_dir: Path, name: str) -> Path:
    """Locate one manifest name inside the payload without ever following a link."""
    parts = Path(name).parts
    if not parts or Path(name).is_absolute() or any(part in ("..", ".") for part in parts):
        raise GuardInputError("artifact path invalid or missing")
    target = payload_dir
    for part in parts:
        target = target / part
        if target.is_symlink():
            raise GuardInputError("artifact path is a symbolic link")
    if not target.is_file():
        raise GuardInputError("artifact path invalid or missing")
    return target


def _payload_files(payload_dir: Path) -> dict[str, Path]:
    """Every regular file under the payload, by POSIX relative name. Links are refused."""
    found: dict[str, Path] = {}
    for path in sorted(payload_dir.rglob("*")):
        if path.is_symlink():
            raise GuardInputError("payload contains a symbolic link")
        if path.is_file():
            found[path.relative_to(payload_dir).as_posix()] = path
        elif not path.is_dir():
            raise GuardInputError("payload contains a special file")
    return found


def scan_payload(
    manifest_path: Path,
    payload_dir: Path,
    rules: list[Rule],
    allowlist: list[AllowEntry],
) -> ScanReport:
    if not manifest_path.is_file() or not payload_dir.is_dir() or payload_dir.is_symlink():
        raise GuardInputError("manifest or payload directory missing")
    raw_man = manifest_path.read_bytes()
    manifest = json.loads(decode_text(raw_man))
    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, list) or not artifacts:
        raise GuardInputError("manifest contains zero artifacts")
    report = ScanReport(mode="payload", rule_ids=[r.id for r in rules])
    report.input_digests["manifest"] = hashlib.sha256(raw_man).hexdigest()
    on_disk = _payload_files(payload_dir)
    listed: set[str] = set()
    for item in artifacts:
        name = Path(str(item["name"])).as_posix()
        raw = _payload_member(payload_dir, name).read_bytes()
        if name in listed:
            raise GuardInputError("manifest names one artifact twice")
        listed.add(name)
        if hashlib.sha256(raw).hexdigest() != str(item["sha256"]).lower():
            raise GuardInputError("artifact digest mismatch against manifest")
        digest = _scan_object(raw, "release", name, rules, allowlist, report)
        report.input_digests[f"artifact:{name}"] = digest
    unlisted = sorted(set(on_disk) - listed)
    for name in unlisted:
        _scan_object(on_disk[name].read_bytes(), "release", name, rules, allowlist, report)
    report.extra["unlisted_payload_files"] = len(unlisted)
    return report


def scan_release(
    repo: Path,
    tag: str,
    notes_path: Path,
    prev_tag: str | None,
    rules: list[Rule],
    allowlist: list[AllowEntry],
) -> ScanReport:
    if not notes_path.is_file():
        raise GuardInputError("release notes file missing")
    report = ScanReport(mode="release", rule_ids=[r.id for r in rules])
    tag_oid = _git_bytes(repo, "rev-parse", "--verify", "--end-of-options", f"refs/tags/{tag}")
    report.input_digests["tag"] = tag_oid.decode("ascii").strip()
    raw_notes = notes_path.read_bytes()
    report.input_digests["notes"] = hashlib.sha256(raw_notes).hexdigest()
    report.scanned_objects += 1
    _scan_text(decode_text(raw_notes), "release", "meta:release_notes", None, rules, allowlist, report)
    tag_msg = decode_text(_git_bytes(repo, "tag", "-l", "--format=%(contents)", tag))
    if tag_msg:
        report.scanned_objects += 1
        _scan_text(tag_msg, "release", "meta:tag_annotation", None, rules, allowlist, report)
    if prev_tag:
        _scan_commit_range(repo, prev_tag, tag, rules, allowlist, report)
    return report


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    default_tools = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(
        description="Structural privacy boundary scanner.", allow_abbrev=False
    )
    parser.add_argument("--repo", default=".", help="Git repository root.")
    parser.add_argument("--rules", default=str(default_tools / "privacy-rules.toml"))
    parser.add_argument("--allowlist", default=str(default_tools / "privacy-allowlist.toml"))
    parser.add_argument("--base-rules", default=None, help="Reviewed rules; scanned as well.")
    parser.add_argument("--base-allowlist", default=None, help="Reviewed allowlist; goes with --base-rules.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_tree = sub.add_parser("tree")
    p_tree.add_argument("--rev", required=True)
    p_tree.add_argument("--no-unused-check", action="store_true")
    p_range = sub.add_parser("range")
    p_range.add_argument("--base", required=True)
    p_range.add_argument("--head", required=True)
    p_range.add_argument("--event", default=None)
    p_pay = sub.add_parser("payload")
    p_pay.add_argument("--manifest", required=True)
    p_pay.add_argument("--dir", required=True)
    p_rel = sub.add_parser("release")
    p_rel.add_argument("--tag", required=True)
    p_rel.add_argument("--notes", required=True)
    p_rel.add_argument("--prev-tag", default=None)
    return parser.parse_args(argv)


def _run_mode(
    args: argparse.Namespace,
    repo: Path,
    rules: list[Rule],
    allowlist: list[AllowEntry],
    *,
    unused_check: bool,
) -> ScanReport:
    if args.cmd == "tree":
        return scan_tree(repo, args.rev, rules, allowlist, check_unused_allow=unused_check)
    if args.cmd == "range":
        ev = Path(args.event) if args.event else None
        return scan_range(repo, args.base, args.head, ev, rules, allowlist)
    if args.cmd == "payload":
        return scan_payload(Path(args.manifest), Path(args.dir), rules, allowlist)
    return scan_release(repo, args.tag, Path(args.notes), args.prev_tag, rules, allowlist)


def scan_both_policies(
    args: argparse.Namespace,
    repo: Path,
    rules: list[Rule],
    allowlist: Allowlist,
) -> ScanReport:
    """Scan with the candidate policy and, when one is supplied, the reviewed policy too.

    Both passes read the same inputs. A finding under either policy fails the scan, so a
    candidate cannot delete or loosen a rule to hide what it adds.
    """
    unused = args.cmd == "tree" and not args.no_unused_check
    if bool(args.base_rules) != bool(args.base_allowlist):
        raise GuardInputError("--base-rules and --base-allowlist are supplied together or not at all")
    if not args.base_rules:
        return _run_mode(args, repo, rules, allowlist, unused_check=unused)
    base_rules, base_rules_sha = load_rules(Path(args.base_rules))
    base_allow, base_allow_sha = load_allowlist(Path(args.base_allowlist))
    check_policy_not_weakened(base_rules, rules, base_also_scanned=True)
    report = _run_mode(args, repo, rules, allowlist, unused_check=unused)
    merged = merged_base_allowlist(base_allow, allowlist)
    base_report = _run_mode(args, repo, base_rules, merged, unused_check=False)
    if base_report.input_digests != report.input_digests:
        raise GuardInputError("the two policy passes did not read the same inputs")
    report.input_digests["base_rules"] = base_rules_sha
    report.input_digests["base_allowlist"] = base_allow_sha
    report.extra["base_policy"] = {
        "finding_counts": dict(sorted(base_report.finding_counts.items())),
        "total_findings": sum(base_report.finding_counts.values()),
        "scanned_objects": base_report.scanned_objects,
        "rules_changed": changed_rules(base_rules, rules),
        "rules_added": sorted({r.id for r in rules} - {r.id for r in base_rules}),
        "allowlist_delta": allowlist_delta(base_allow, allowlist),
    }
    return report


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    repo = Path(args.repo).resolve()
    try:
        rules, rules_sha = load_rules(Path(args.rules))
        allowlist, allow_sha = load_allowlist(Path(args.allowlist))
        report = scan_both_policies(args, repo, rules, allowlist)
        report.input_digests["rules"] = rules_sha
        report.input_digests["allowlist"] = allow_sha
    except (GuardInputError, ValueError, OSError, KeyError, tomllib.TOMLDecodeError) as exc:
        print(json.dumps({"v": 1, "mode": args.cmd, "error": str(exc)}))
        return 2
    payload = report.to_json()
    print(json.dumps(payload))
    base_policy = report.extra.get("base_policy")
    base_total = base_policy["total_findings"] if isinstance(base_policy, dict) else 0
    if payload["total_findings"] or payload["allowlist_issues"] or base_total:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
