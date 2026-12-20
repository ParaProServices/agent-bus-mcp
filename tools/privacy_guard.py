# SPDX-License-Identifier: Apache-2.0
"""Structural privacy boundary scanner for Git trees, commit ranges, archives, and releases."""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import ipaddress
import json
import re
import subprocess
import tomllib
import unicodedata
from dataclasses import dataclass, field
from pathlib import Path

from _archive import ArchiveValidationError, inspect_archive_bytes

TOKEN_RE = re.compile(r"[a-z0-9-]+")
IPV4_RE = re.compile(r"(?<![0-9.])(\d{1,3}(?:\.\d{1,3}){3})(?![0-9.])")
IPV6_RE = re.compile(r"(?<![0-9A-Fa-f:])((?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4})(?![0-9A-Fa-f:])")
SHA_HEX_RE = re.compile(r"^[0-9a-f]{40}$")
ARCHIVE_SUFFIXES = (".whl", ".zip", ".tar.gz", ".tgz", ".tar", ".gz")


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


@dataclass
class ScanReport:
    mode: str
    rule_ids: list[str]
    input_digests: dict[str, str] = field(default_factory=dict)
    scanned_objects: int = 0
    finding_counts: dict[str, int] = field(default_factory=dict)
    allowlist_issues: list[str] = field(default_factory=list)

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
        scopes = frozenset(str(s) for s in row["scopes"])
        flags = 0 if row.get("case_sensitive") else re.IGNORECASE
        rx = re.compile(str(row["pattern"]), flags) if "pattern" in row else None
        digests = frozenset(str(d).lower() for d in row.get("sha256", []))
        rules.append(Rule(id=rid, kind=kind, scopes=scopes, regex=rx, digests=digests))
    if not rules:
        raise GuardInputError("privacy rules empty")
    return rules, hashlib.sha256(raw).hexdigest()


def load_allowlist(path: Path) -> tuple[list[AllowEntry], str]:
    if not path.is_file():
        raise GuardInputError("allowlist file missing")
    raw = path.read_bytes()
    data = tomllib.loads(raw.decode("utf-8", errors="strict"))
    if data.get("version") != 1:
        raise GuardInputError("unsupported allowlist version")
    seen: set[tuple[str, str, str]] = set()
    entries: list[AllowEntry] = []
    for row in data.get("allow", []):
        rule = str(row["rule"])
        token = str(row["token"]) if "token" in row else None
        token_sha = str(row["token_sha256"]).lower() if "token_sha256" in row else None
        if (token is None) == (token_sha is None):
            raise GuardInputError("allowlist row must specify exactly one of token or token_sha256")
        scope = str(row["scope"])
        if scope in ("*", "**") or (scope.startswith("meta:") and ("*" in scope or "?" in scope)):
            raise GuardInputError("forbidden wildcard scope in allowlist")
        if token_sha is not None:
            tok_key = token_sha
        elif token is not None:
            tok_key = hashlib.sha256(token.casefold().encode("utf-8")).hexdigest()
        else:
            raise GuardInputError("allowlist row missing token or token_sha256")
        key = (rule, tok_key, scope)
        if key in seen:
            raise GuardInputError("duplicate allowlist row")
        seen.add(key)
        entries.append(
            AllowEntry(
                rule=rule,
                token=token,
                token_sha256=token_sha,
                scope=scope,
                reason=str(row["reason"]),
                reviewer=str(row["reviewer"]),
                fixture_sha256=row.get("fixture_sha256"),
            )
        )
    return entries, hashlib.sha256(raw).hexdigest()


def check_policy_not_weakened(base_rules: list[Rule], curr_rules: list[Rule]) -> None:
    base_map = {r.id: r for r in base_rules}
    curr_map = {r.id: r for r in curr_rules}
    for rid, br in base_map.items():
        cr = curr_map.get(rid)
        if cr is None:
            raise GuardInputError("policy weakened: base rule removed")
        if not br.scopes.issubset(cr.scopes):
            raise GuardInputError("policy weakened: base rule scope narrowed")
        if not br.digests.issubset(cr.digests):
            raise GuardInputError("policy weakened: base rule digest removed")


def _norm_text(text: str) -> str:
    return unicodedata.normalize("NFKC", text)


def _match_ip_nonpublic(text: str) -> list[str]:
    found: list[str] = []
    for cand in IPV4_RE.findall(text):
        try:
            ip = ipaddress.IPv4Address(cand)
        except ValueError:
            continue
        if ip.is_loopback or any(ip in net for net in DOC_V4):
            continue
        if any(ip in net for net in NONPUBLIC_V4):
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


def _match_token_sha256(text: str, digests: frozenset[str]) -> list[str]:
    hits: list[str] = []
    low = _norm_text(text).casefold()
    for tok in TOKEN_RE.findall(low):
        parts = tok.split("-")
        for idx in range(1, len(parts) + 1):
            prefix = "-".join(parts[:idx])
            if hashlib.sha256(prefix.encode("utf-8")).hexdigest() in digests:
                hits.append(prefix)
                break
    return hits


def _is_allowed(
    rule_id: str,
    token: str,
    location: str,
    blob_sha: str | None,
    allowlist: list[AllowEntry],
) -> bool:
    tok_cf = token.casefold()
    tok_sha = hashlib.sha256(tok_cf.encode("utf-8")).hexdigest()
    matched = False
    for entry in allowlist:
        if entry.rule != rule_id:
            continue
        if entry.token is not None and entry.token.casefold() != tok_cf:
            continue
        if entry.token_sha256 is not None and entry.token_sha256 != tok_sha:
            continue
        if entry.scope.startswith("meta:"):
            scope_ok = entry.scope == location
        else:
            scope_ok = fnmatch.fnmatchcase(location, entry.scope)
        if not scope_ok:
            continue
        if entry.fixture_sha256 is not None and entry.fixture_sha256 != blob_sha:
            continue
        entry.hits += 1
        matched = True
    return matched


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
        if rule.kind == "regex" and rule.regex is not None:
            matches = [m.group(0) for m in rule.regex.finditer(norm)]
        elif rule.kind == "ip_nonpublic":
            matches = _match_ip_nonpublic(norm)
        elif rule.kind == "token_sha256":
            matches = _match_token_sha256(norm, rule.digests)
        else:
            raise GuardInputError(f"unsupported rule kind: {rule.kind}")
        for match in matches:
            if not _is_allowed(rule.id, match, location, blob_sha, allowlist):
                report.add_finding(rule.id)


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
        blob = _git_bytes(repo, "cat-file", "blob", oid)
        blob_sha = hashlib.sha256(blob).hexdigest()
        report.scanned_objects += 1
        _scan_text(path, "path", path, blob_sha, rules, allowlist, report)
        if b"\x00" not in blob:
            text = blob.decode("utf-8", errors="strict")
            _scan_text(text, "body", path, blob_sha, rules, allowlist, report)
    if report.scanned_objects == 0:
        raise GuardInputError("zero objects scanned in tree")
    if check_unused_allow:
        for entry in allowlist:
            if not entry.scope.startswith("meta:") and entry.hits == 0:
                report.allowlist_issues.append(f"unused:{entry.rule}")
    return report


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
        meta = _git_bytes(repo, "show", "-s", f"--format={fmt}", rev).decode("utf-8", errors="strict")
        an, ae, cn, ce, msg = meta.split("\0", 4)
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
        ev = json.loads(raw.decode("utf-8", errors="strict"))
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


def scan_payload(
    manifest_path: Path,
    payload_dir: Path,
    rules: list[Rule],
    allowlist: list[AllowEntry],
) -> ScanReport:
    if not manifest_path.is_file() or not payload_dir.is_dir():
        raise GuardInputError("manifest or payload directory missing")
    raw_man = manifest_path.read_bytes()
    manifest = json.loads(raw_man.decode("utf-8", errors="strict"))
    artifacts = manifest.get("artifacts")
    if not isinstance(artifacts, list) or not artifacts:
        raise GuardInputError("manifest contains zero artifacts")
    report = ScanReport(mode="payload", rule_ids=[r.id for r in rules])
    report.input_digests["manifest"] = hashlib.sha256(raw_man).hexdigest()
    for item in artifacts:
        name = str(item["name"])
        exp_sha = str(item["sha256"]).lower()
        target = (payload_dir / name).resolve()
        if payload_dir.resolve() not in target.parents or not target.is_file() or target.is_symlink():
            raise GuardInputError("artifact path invalid or missing")
        raw = target.read_bytes()
        actual_sha = hashlib.sha256(raw).hexdigest()
        if actual_sha != exp_sha:
            raise GuardInputError("artifact digest mismatch against manifest")
        report.input_digests[f"artifact:{name}"] = actual_sha
        if name.lower().endswith(ARCHIVE_SUFFIXES):
            try:
                members = inspect_archive_bytes(name, raw)
            except ArchiveValidationError as exc:
                raise GuardInputError(f"archive validation failed: {exc}") from exc
            for logical_path, member_bytes in members:
                m_sha = hashlib.sha256(member_bytes).hexdigest()
                report.scanned_objects += 1
                _scan_text(logical_path, "path", logical_path, m_sha, rules, allowlist, report)
                text = member_bytes.decode("utf-8", errors="strict")
                _scan_text(text, "archive", logical_path, m_sha, rules, allowlist, report)
        else:
            report.scanned_objects += 1
            text = raw.decode("utf-8", errors="strict")
            _scan_text(name, "path", name, actual_sha, rules, allowlist, report)
            _scan_text(text, "release", name, actual_sha, rules, allowlist, report)
    if report.scanned_objects == 0:
        raise GuardInputError("zero payload objects scanned")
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
    raw_notes = notes_path.read_bytes()
    report.input_digests["notes"] = hashlib.sha256(raw_notes).hexdigest()
    report.scanned_objects += 1
    _scan_text(raw_notes.decode("utf-8", errors="strict"), "release", "meta:release_notes", None, rules, allowlist, report)
    tag_msg = _git_bytes(repo, "tag", "-l", "--format=%(contents)", tag).decode("utf-8", errors="strict")
    if tag_msg:
        report.scanned_objects += 1
        _scan_text(tag_msg, "release", "meta:tag_annotation", None, rules, allowlist, report)
    if prev_tag:
        _scan_commit_range(repo, prev_tag, tag, rules, allowlist, report)
    return report


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    default_tools = Path(__file__).resolve().parent
    parser = argparse.ArgumentParser(description="Structural privacy boundary scanner.")
    parser.add_argument("--repo", default=".", help="Git repository root.")
    parser.add_argument("--rules", default=str(default_tools / "privacy-rules.toml"))
    parser.add_argument("--allowlist", default=str(default_tools / "privacy-allowlist.toml"))
    parser.add_argument("--base-rules", default=None)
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


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    repo = Path(args.repo).resolve()
    try:
        rules, rules_sha = load_rules(Path(args.rules))
        allowlist, allow_sha = load_allowlist(Path(args.allowlist))
        if args.base_rules:
            base_rules, _ = load_rules(Path(args.base_rules))
            check_policy_not_weakened(base_rules, rules)
        if args.cmd == "tree":
            report = scan_tree(repo, args.rev, rules, allowlist, check_unused_allow=not args.no_unused_check)
        elif args.cmd == "range":
            ev = Path(args.event) if args.event else None
            report = scan_range(repo, args.base, args.head, ev, rules, allowlist)
        elif args.cmd == "payload":
            report = scan_payload(Path(args.manifest), Path(args.dir), rules, allowlist)
        else:
            report = scan_release(repo, args.tag, Path(args.notes), args.prev_tag, rules, allowlist)
        report.input_digests["rules"] = rules_sha
        report.input_digests["allowlist"] = allow_sha
    except (GuardInputError, ValueError, OSError, KeyError, tomllib.TOMLDecodeError) as exc:
        print(json.dumps({"v": 1, "mode": args.cmd, "error": str(exc)}))
        return 2
    payload = report.to_json()
    print(json.dumps(payload))
    if payload["total_findings"] or payload["allowlist_issues"]:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
