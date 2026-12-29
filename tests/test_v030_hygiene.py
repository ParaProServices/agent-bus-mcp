# SPDX-License-Identifier: Apache-2.0
"""T01 v0.3.0 hygiene, privacy boundary, archive safety, SHA256SUMS, quality, and receipt tests."""

from __future__ import annotations

import gzip
import hashlib
import importlib
import io
import json
import os
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
TOOLS = ROOT / "tools"
if str(TOOLS) not in sys.path:
    sys.path.insert(0, str(TOOLS))

_archive = importlib.import_module("_archive")
gen_sha256sums = importlib.import_module("gen_sha256sums")
privacy_guard = importlib.import_module("privacy_guard")
quality = importlib.import_module("quality")
receipts = importlib.import_module("receipts")
verify_hygiene = importlib.import_module("verify_hygiene")

BASE_REV = "3fb3a254ed5a14bbb72cd33c2120bb17e35cdfbd"


def _find_commit_by_subject(repo: Path, needle: str) -> str | None:
    proc = subprocess.run(
        ["git", "-C", str(repo), "log", "--format=%H%x00%s"],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        return None
    for line in proc.stdout.splitlines():
        sha, sep, subject = line.partition("\x00")
        if sep and len(sha) == 40 and needle in subject:
            return sha
    return None


def _git(repo: Path, *args: str, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[bytes]:
    run_env = dict(os.environ)
    if env:
        run_env.update(env)
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        check=True,
        env=run_env,
    )


def _init_repo(tmp_path: Path, name: str = "repo") -> Path:
    repo = tmp_path / name
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Public Maintainer")
    _git(repo, "config", "user.email", "215602184+BreBryBro" + "@" + "users.noreply.github.com")
    _git(repo, "config", "core.autocrlf", "false")
    return repo


def _commit_all(repo: Path, msg: str, *, author_name: str | None = None, author_email: str | None = None) -> str:
    _git(repo, "add", "-A")
    env: dict[str, str] = {}
    if author_name:
        env["GIT_AUTHOR_NAME"] = author_name
    if author_email:
        env["GIT_AUTHOR_EMAIL"] = author_email
    _git(repo, "commit", "-m", msg, env=env)
    return _git(repo, "rev-parse", "HEAD").stdout.decode("ascii").strip()


def _make_zip_bytes(entries: list[tuple[str, bytes, int]]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data, mode in entries:
            info = zipfile.ZipInfo(name)
            info.external_attr = (mode & 0xFFFF) << 16
            zf.writestr(info, data)
    return buf.getvalue()


def _make_tar_gz_bytes(entries: list[tuple[str, bytes, bytes, str]]) -> bytes:
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w:") as tf:
        for name, data, ttype, linkname in entries:
            ti = tarfile.TarInfo(name)
            ti.type = ttype
            if linkname:
                ti.linkname = linkname
                ti.size = 0
                tf.addfile(ti)
            else:
                ti.size = len(data)
                tf.addfile(ti, io.BytesIO(data))
    return gzip.compress(tar_buf.getvalue())


def _has_rev(rev: str) -> bool:
    proc = subprocess.run(
        ["git", "-C", str(ROOT), "cat-file", "-e", f"{rev}^{{commit}}"],
        capture_output=True,
        check=False,
    )
    return proc.returncode == 0


def test_scrub_blobs(tmp_path: Path) -> None:
    scrub_rev = _find_commit_by_subject(ROOT, "normalize review label in poller comments and docstrings")
    noqa_rev = _find_commit_by_subject(ROOT, "remove 48 baseline noqa directives preserving explanatory comments")
    if _has_rev(BASE_REV) and scrub_rev:
        assert verify_hygiene.verify_scrub(ROOT, BASE_REV, scrub_rev) == []
    if scrub_rev and noqa_rev:
        assert verify_hygiene.verify_directives(ROOT, noqa_rev, scrub_rev) == []
    assert verify_hygiene.verify_directives(ROOT, "HEAD") == []
    assert verify_hygiene.verify_spdx(ROOT, "HEAD") == []

    # Negative controls: modified executable string and extra edit must fail
    repo = _init_repo(tmp_path, "scrub_neg")
    (repo / "src" / "agent_bus_mcp").mkdir(parents=True)
    (repo / "tests").mkdir()
    (repo / "src" / "agent_bus_mcp" / "poller.py").write_text("# comment\nX = 'a'\n", encoding="utf-8")
    (repo / "tests" / "test_poller.py").write_text("def t():\n    '''doc'''\n    return 1\n", encoding="utf-8")
    c0 = _commit_all(repo, "base")
    (repo / "src" / "agent_bus_mcp" / "poller.py").write_text("# comment\nX = 'review'\n", encoding="utf-8")
    c1 = _commit_all(repo, "bad scrub")
    errs = verify_hygiene.verify_scrub(repo, c0, c1)
    assert errs


def test_privacy_scopes(tmp_path: Path) -> None:
    # Real repo tree and commit range must pass cleanly
    rules, _ = privacy_guard.load_rules(TOOLS / "privacy-rules.toml")
    allowlist, _ = privacy_guard.load_allowlist(TOOLS / "privacy-allowlist.toml")
    rep = privacy_guard.scan_tree(ROOT, "HEAD", rules, allowlist)
    assert rep.to_json()["total_findings"] == 0
    assert rep.allowlist_issues == []

    # Synthetic repo positive controls (loopback, RFC 5737 doc IP, RFC 2606 domain)
    repo = _init_repo(tmp_path, "priv_repo")
    clean_body = "host = '127.0.0.1'\ndoc_ip = '192.0.2.10'\ndoc_dns = 'service.example'\n"
    (repo / "clean.txt").write_text(clean_body, encoding="utf-8")
    c0 = _commit_all(repo, "initial clean commit")
    allow_empty = tmp_path / "allow_empty.toml"
    allow_empty.write_text(
        'version = 1\n\n[[allow]]\nrule = "email_address"\ntoken = "'
        + ("215602184+BreBryBro" + "@" + "users.noreply.github.com")
        + '"\nscope = "meta:commit_email"\nreason = "noreply"\nreviewer = "test"\n',
        encoding="utf-8",
    )
    a_list, _ = privacy_guard.load_allowlist(allow_empty)
    assert privacy_guard.scan_tree(repo, c0, rules, a_list).to_json()["total_findings"] == 0

    # Planted synthetic markers across path, body, commit message, author, email, PR event, release, payload
    synth_win_path = "C:\\" + "Users\\alice\\notes.txt"
    synth_email = "alice" + "@" + "corp-test.org"
    synth_ip = ".".join(("10", "42", "7", "9"))
    synth_dns = "box." + "internal"
    synth_tok = "agentbus" + "_synthetic123456"
    synth_canary = "synthetic-canary-" + "denied-token"

    (repo / "leak.txt").write_text(
        f"{synth_win_path}\n{synth_email}\n{synth_ip}\n{synth_dns}\n{synth_tok}\n{synth_canary}\n",
        encoding="utf-8",
    )
    c1 = _commit_all(
        repo,
        f"leaky commit {synth_canary}",
        author_name="dev-" + synth_canary,
        author_email=synth_email,
    )
    t_rep = privacy_guard.scan_tree(repo, c1, rules, a_list, check_unused_allow=False).to_json()
    counts = t_rep["finding_counts"]
    assert isinstance(counts, dict)
    for rid in (
        "user_path_windows",
        "email_address",
        "private_ip",
        "nonpublic_dns",
        "credential_bus_token",
        "denied_token_digest",
    ):
        assert counts.get(rid, 0) >= 1
    # Output must never leak matched text
    dumped = json.dumps(t_rep)
    for secret in (synth_win_path, synth_email, synth_ip, synth_dns, synth_tok, synth_canary):
        assert secret not in dumped

    # Range + PR event scope
    ev_path = tmp_path / "event.json"
    ev_path.write_text(
        json.dumps({"pull_request": {"title": synth_dns, "body": synth_ip, "head": {"ref": synth_canary}}}),
        encoding="utf-8",
    )
    r_rep = privacy_guard.scan_range(repo, c0, c1, ev_path, rules, a_list).to_json()
    assert r_rep["total_findings"] >= 5

    # Release notes + annotated tag scope
    notes = tmp_path / "notes.md"
    notes.write_text(f"Release contains {synth_email}\n", encoding="utf-8")
    _git(repo, "tag", "-a", "v0.3.0-test", "-m", f"tag {synth_dns}")
    rel_rep = privacy_guard.scan_release(repo, "v0.3.0-test", notes, c0, rules, a_list).to_json()
    assert rel_rep["total_findings"] >= 2

    # Payload archive scope (wheel + nested sdist)
    pdir = tmp_path / "dist"
    pdir.mkdir()
    whl_bytes = _make_zip_bytes([("pkg-0.3.0.dist-info/METADATA", f"Author: {synth_email}\n".encode(), 0o100644)])
    inner_whl = _make_zip_bytes([("pkg/mod.py", f"X = '{synth_tok}'\n".encode(), 0o100644)])
    sdist_bytes = _make_tar_gz_bytes([("pkg-0.3.0/nested.whl", inner_whl, tarfile.REGTYPE, "")])
    (pdir / "pkg-0.3.0-py3-none-any.whl").write_bytes(whl_bytes)
    (pdir / "pkg-0.3.0.tar.gz").write_bytes(sdist_bytes)
    manifest = tmp_path / "manifest.json"
    manifest.write_text(
        json.dumps(
            {
                "artifacts": [
                    {"name": "pkg-0.3.0-py3-none-any.whl", "sha256": hashlib.sha256(whl_bytes).hexdigest()},
                    {"name": "pkg-0.3.0.tar.gz", "sha256": hashlib.sha256(sdist_bytes).hexdigest()},
                ]
            }
        ),
        encoding="utf-8",
    )
    pay_rep = privacy_guard.scan_payload(manifest, pdir, rules, a_list).to_json()
    assert pay_rep["total_findings"] >= 2

    # Unused allowlist entry fails on full tree scan
    unused_allow = tmp_path / "unused_allow.toml"
    unused_host = "never-seen." + "internal"
    unused_allow.write_text(
        f'version = 1\n\n[[allow]]\nrule = "nonpublic_dns"\ntoken = "{unused_host}"\n'
        'scope = "clean.txt"\nreason = "unused"\nreviewer = "test"\n',
        encoding="utf-8",
    )
    u_list, _ = privacy_guard.load_allowlist(unused_allow)
    u_rep = privacy_guard.scan_tree(repo, c0, rules, u_list, check_unused_allow=True)
    assert u_rep.allowlist_issues

    # Policy weakening fails
    weak_rules = [r for r in rules if r.id != "private_ip"]
    with pytest.raises(privacy_guard.GuardInputError):
        privacy_guard.check_policy_not_weakened(rules, weak_rules)


def test_private_denylist_receipt() -> None:
    """Protected T01: the redacted scan receipt is for this source, artifact and policy."""
    if receipts.selected_profile() != "protected":
        pytest.skip("profile=protected: private denylist receipt requires protected-gate.yml")
    receipt, bound = os.environ.get("SCAN_RECEIPT"), os.environ.get("SCAN_BINDING")
    assert receipt and bound, "protected profile requires SCAN_RECEIPT and SCAN_BINDING"
    problems = receipts.verify_scan_receipt(Path(receipt), json.loads(Path(bound).read_bytes()))
    assert problems == [], problems


def test_archives() -> None:
    # Clean wheel and tar.gz pass
    clean_whl = _make_zip_bytes([("pkg/__init__.py", b"# clean\n", 0o100644)])
    entries = _archive.inspect_archive_bytes("pkg.whl", clean_whl)
    assert len(entries) == 1

    # Escaping path traversal fails
    trav_zip = _make_zip_bytes([("../escape.txt", b"bad", 0o100644)])
    with pytest.raises(_archive.ArchiveValidationError):
        _archive.inspect_archive_bytes("trav.zip", trav_zip)

    # Symlink in zip fails
    sym_zip = _make_zip_bytes([("link.txt", b"/etc/passwd", 0o120777)])
    with pytest.raises(_archive.ArchiveValidationError):
        _archive.inspect_archive_bytes("sym.zip", sym_zip)

    # Symlink in tar.gz fails
    sym_tar = _make_tar_gz_bytes([("link.txt", b"", tarfile.SYMTYPE, "../secret")])
    with pytest.raises(_archive.ArchiveValidationError):
        _archive.inspect_archive_bytes("sym.tar.gz", sym_tar)

    # Duplicate normalized member fails
    dup_zip = _make_zip_bytes([("a/b.txt", b"1", 0o100644), ("a//b.txt", b"2", 0o100644)])
    with pytest.raises(_archive.ArchiveValidationError):
        _archive.inspect_archive_bytes("dup.zip", dup_zip)

    # Truncated gzip fails
    valid_gz = gzip.compress(b"hello world")
    with pytest.raises(_archive.ArchiveValidationError):
        _archive.inspect_archive_bytes("bad.gz", valid_gz[:-4])

    # Unknown binary member fails
    bin_zip = _make_zip_bytes([("pkg/blob.bin", b"\x00\x01\x02\xff", 0o100644)])
    with pytest.raises(_archive.ArchiveValidationError):
        _archive.inspect_archive_bytes("bin.whl", bin_zip)

    # Excessive nesting depth (> 4) fails
    blob = _make_zip_bytes([("leaf.txt", b"ok", 0o100644)])
    for idx in range(5):
        blob = _make_zip_bytes([(f"layer{idx}.zip", blob, 0o100644)])
    with pytest.raises(_archive.ArchiveValidationError):
        _archive.inspect_archive_bytes("deep.zip", blob)


def test_checksum_set(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, "sum_repo")
    (repo / "a.txt").write_bytes(b"hello\n")
    (repo / "b.txt").write_bytes(b"world\n")
    _git(repo, "add", "a.txt", "b.txt")
    gen_sha256sums.write_manifest(repo)
    _git(repo, "add", "SHA256SUMS")
    assert gen_sha256sums.check_manifest(repo, index=True)[0] == 0
    _commit_all(repo, "add manifest")
    assert gen_sha256sums.check_manifest(repo, index=False, rev="HEAD")[0] == 0

    # Negative control: stale hash fails with exit 1
    orig = (repo / "SHA256SUMS").read_text(encoding="utf-8")
    (repo / "SHA256SUMS").write_text(orig.replace("a.txt", "z.txt"), encoding="utf-8", newline="\n")
    _git(repo, "add", "SHA256SUMS")
    assert gen_sha256sums.check_manifest(repo, index=True)[0] == 1

    # Negative control: self-entry fails with exit 1
    self_line = f"{'0' * 64}  SHA256SUMS\n"
    (repo / "SHA256SUMS").write_text(orig + self_line, encoding="utf-8", newline="\n")
    _git(repo, "add", "SHA256SUMS")
    assert gen_sha256sums.check_manifest(repo, index=True)[0] == 1

    # Negative control: duplicate line fails with exit 2
    lines = orig.splitlines(keepends=True)
    (repo / "SHA256SUMS").write_text(orig + lines[1], encoding="utf-8", newline="\n")
    _git(repo, "add", "SHA256SUMS")
    assert gen_sha256sums.check_manifest(repo, index=True)[0] == 2

    # Negative control: CRLF line endings fail with exit 2
    (repo / "SHA256SUMS").write_bytes(orig.replace("\n", "\r\n").encode("utf-8"))
    _git(repo, "add", "SHA256SUMS")
    assert gen_sha256sums.check_manifest(repo, index=True)[0] == 2


def _make_branchy_func(name: str, branches: int) -> str:
    body = "\n".join(f"    if x == {i}:\n        return {i}" for i in range(branches))
    return f"# SPDX-License-Identifier: Apache-2.0\ndef {name}(x: int) -> int:\n{body}\n    return -1\n"


def test_quality_controls(tmp_path: Path) -> None:
    # Real repository passes full quality gate
    res = quality.run_quality_gate(ROOT, use_git=False)
    assert res["ok"], res["errors"]

    # Isolated C901 boundary: 35 passes, 36 fails
    c_dir = tmp_path / "c901_case"
    (c_dir / "src").mkdir(parents=True)
    (c_dir / "src" / "ok35.py").write_text(_make_branchy_func("f35", 34), encoding="utf-8")
    assert quality.check_c901_isolated(c_dir, ["src/ok35.py"], max_complexity=35, ceilings={}) == []
    (c_dir / "src" / "bad36.py").write_text(_make_branchy_func("f36", 35), encoding="utf-8")
    assert quality.check_c901_isolated(c_dir, ["src/bad36.py"], max_complexity=35, ceilings={})

    # Inline suppression and missing SPDX both fail
    noqa_word = "# " + "no" + "qa: F401"
    (c_dir / "src" / "bad_hyg.py").write_text(f"import os  {noqa_word}\n", encoding="utf-8")
    hyg_errs = quality.check_noqa_and_spdx(c_dir, ["src/bad_hyg.py"])
    assert any(e.startswith("spdx:") for e in hyg_errs)
    assert any(e.startswith("noqa:") for e in hyg_errs)

    # Two-pass Vulture controls: duplicate-name collision, changed-body hash, expired disposition, test-only ref
    v_dir = tmp_path / "vult_case"
    (v_dir / "src").mkdir(parents=True)
    (v_dir / "tests").mkdir()
    (v_dir / "tools").mkdir()
    prod_code = (
        "# SPDX-License-Identifier: Apache-2.0\n"
        "class BaseHandler:\n"
        "    def handleError(self):\n"
        "        return 1\n"
        "_INSTANCE = BaseHandler()\n"
        "__all__ = ['_INSTANCE']\n"
    )
    (v_dir / "src" / "mod.py").write_text(prod_code, encoding="utf-8")
    _, frag_sha = quality.resolve_qualname_and_fragment(prod_code.encode("utf-8"), 3, "handleError")
    wl = v_dir / "tools" / "vulture_whitelist.py"
    wl.write_text(
        "# SPDX-License-Identifier: Apache-2.0\n"
        "BASELINE_LEDGER = ()\n"
        "DISPOSITIONS = (\n"
        "    {\n"
        "        'rel_path': 'src/mod.py', 'kind': 'method', 'qualname': 'BaseHandler.handleError',\n"
        f"        'confidence': 60, 'source_fragment_sha256': '{frag_sha}',\n"
        "        'owner': 'pub', 'reason': 'cb', 'dynamic_consumer': 'stdlib',\n"
        "        'live_test_id': 'T01', 'expiry': '2099-01-01',\n"
        "    },\n"
        ")\n"
        "_OBJ = object()\n"
        "_ = getattr(_OBJ, 'handleError', None)\n"
        "_.handleError\n",
        encoding="utf-8",
    )
    assert quality.check_vulture_two_pass(v_dir, wl, shipped_files=["src/mod.py"], today_iso="2026-12-20") == []

    # Expired disposition fails
    assert quality.check_vulture_two_pass(v_dir, wl, shipped_files=["src/mod.py"], today_iso="2100-01-01")

    # Duplicate-name collision (OtherHandler.handleError) fails Pass 1 even when handleError is whitelisted
    dup_code = prod_code + "class OtherHandler:\n    def handleError(self):\n        return 2\n_ = OtherHandler()\n"
    (v_dir / "src" / "mod.py").write_text(dup_code, encoding="utf-8")
    assert quality.check_vulture_two_pass(v_dir, wl, shipped_files=["src/mod.py"], today_iso="2026-12-20")

    # Changed-body-same-name fails source_fragment_sha256 check
    mod_code = prod_code.replace("return 1", "return 999")
    (v_dir / "src" / "mod.py").write_text(mod_code, encoding="utf-8")
    assert quality.check_vulture_two_pass(v_dir, wl, shipped_files=["src/mod.py"], today_iso="2026-12-20")

    # Unused production function referenced only in tests still fails (tests excluded from Vulture)
    (v_dir / "src" / "mod.py").write_text(prod_code + "def dead_only_in_test():\n    return 0\n", encoding="utf-8")
    (v_dir / "tests" / "test_mod.py").write_text(
        "# SPDX-License-Identifier: Apache-2.0\nfrom src.mod import dead_only_in_test\n_ = dead_only_in_test\n",
        encoding="utf-8",
    )
    assert quality.check_vulture_two_pass(v_dir, wl, shipped_files=["src/mod.py"], today_iso="2026-12-20")

    # Omitted shipped files fails
    assert quality.check_vulture_two_pass(v_dir, wl, shipped_files=[], today_iso="2026-12-20")


def test_action_pins(tmp_path: Path) -> None:
    # Real repo workflows must match pinned SHAs and toolchain.lock.json
    assert verify_hygiene.verify_action_pins(ROOT, "HEAD") == []

    # Negative controls: mutable tag, local composite, mismatched SHA
    repo = _init_repo(tmp_path, "pins_repo")
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / ".github" / "workflows" / "ci.yml").write_text(
        "jobs:\n  t:\n    steps:\n      - uses: actions/checkout@v7\n      - uses: ./local-action\n",
        encoding="utf-8",
    )
    c0 = _commit_all(repo, "bad pins")
    errs = verify_hygiene.verify_action_pins(repo, c0)
    assert len(errs) == 2


def test_receipt_wf2_and_integrity(tmp_path: Path) -> None:
    # Plan §9.2 canonical source_hash: sorted order independence + LF/CRLF normalization
    wf2_dir = tmp_path / "wf2"
    wf2_dir.mkdir()
    (wf2_dir / "a.py").write_bytes(b"a\n")
    (wf2_dir / "b.py").write_bytes(b"bb\r\n")
    files_1, digest_1 = receipts.source_hash(wf2_dir, ("b.py", "a.py"))
    (wf2_dir / "b.py").write_bytes(b"bb\n")
    files_2, digest_2 = receipts.source_hash(wf2_dir, ("a.py", "b.py"))
    assert files_1 == files_2
    assert digest_1 == digest_2
    expected_combined = hashlib.sha256(
        b"a.py\0"
        + hashlib.sha256(b"a\n").hexdigest().encode("ascii")
        + b"\nb.py\0"
        + hashlib.sha256(b"bb\n").hexdigest().encode("ascii")
        + b"\n"
    ).hexdigest()
    assert digest_1 == expected_combined

    # Valid public JSONL receipt round-trip (including profile=protected skipped case)
    rpath = tmp_path / "r1.jsonl"
    writer = receipts.ReceiptWriter(
        path=rpath,
        run_id=receipts.new_run_id(),
        code_sha256="a" * 64,
        input_sha256="b" * 64,
        phase="T01",
        profile="public",
    )
    writer.record_case(
        case_id="scrub_blobs",
        os_name="windows",
        state="pass",
        utc_start="2026-12-20T00:00:00Z",
        utc_end="2026-12-20T00:00:01Z",
        expected="0 errors",
        observed="0 errors",
        control_result="pass",
        cleanup="clean",
        evidence_sha256="c" * 64,
    )
    writer.record_case(
        case_id="private_denylist_receipt",
        os_name="windows",
        state="skipped",
        utc_start="2026-12-20T00:00:01Z",
        utc_end="2026-12-20T00:00:01Z",
        expected="protected receipt",
        observed="skipped",
        control_result="skipped:protected",
        cleanup="clean",
        evidence_sha256="d" * 64,
        skip_reason="profile=protected: private denylist requires protected-gate.yml",
    )
    writer.finish(exit_status=0)
    assert receipts.verify_receipt_file(rpath, profile="public", expected_code_sha256="a" * 64) == []
    # Protected profile refuses unsigned public receipt
    assert receipts.verify_receipt_file(rpath, profile="protected")

    # Negative controls: tampered line, sequence gap, truncation
    raw = rpath.read_text(encoding="utf-8")
    tampered = tmp_path / "tampered.jsonl"
    tampered.write_text(raw.replace("0 errors", "1 errors", 1), encoding="utf-8")
    assert receipts.verify_receipt_file(tampered, profile="public")

    truncated = tmp_path / "truncated.jsonl"
    truncated.write_text("\n".join(raw.splitlines()[:-1]) + "\n", encoding="utf-8")
    assert receipts.verify_receipt_file(truncated, profile="public")


# --- R1 privacy-guard regression controls -------------------------------------------------------

NOREPLY = "215602184+BreBryBro" + "@" + "users.noreply.github.com"
WEB_FLOW = "noreply" + "@" + "github.com"
SYNTH_EMAIL = "alice" + "@" + "corp-test.org"
SYNTH_CANARY = "synthetic-canary-" + "denied-token"
ZWSP = "\u200b"


def _real_policy() -> tuple[list, list]:
    rules, _ = privacy_guard.load_rules(TOOLS / "privacy-rules.toml")
    allowlist, _ = privacy_guard.load_allowlist(TOOLS / "privacy-allowlist.toml")
    return rules, allowlist


def _hits(text: str, scope: str = "body") -> dict[str, int]:
    rules, _ = _real_policy()
    report = privacy_guard.ScanReport(mode="tree", rule_ids=[])
    privacy_guard._scan_text(text, scope, "probe.txt", None, rules, [], report)
    return report.finding_counts


def _guard(capsys: pytest.CaptureFixture[str], *argv: str) -> tuple[int, dict]:
    capsys.readouterr()
    rc = privacy_guard.main(list(argv))
    return rc, json.loads(capsys.readouterr().out)


def _noreply_allow(tmp_path: Path, extra: str = "") -> Path:
    path = tmp_path / f"allow_{hashlib.sha256(extra.encode()).hexdigest()[:8]}.toml"
    path.write_text(
        f'version = 1\n\n[[allow]]\nrule = "email_address"\ntoken = "{NOREPLY}"\n'
        'scope = "meta:commit_email"\nreason = "noreply"\nreviewer = "test"\n' + extra,
        encoding="utf-8",
    )
    return path


def test_privacy_undecodable_blob_is_scanned_or_refused(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """H-7: a blob is decoded and scanned, or the scan stops. It is never counted and skipped."""
    allow = _noreply_allow(tmp_path)
    leak = f"contact {SYNTH_EMAIL}\n"

    def scan(name: str, payload: bytes, allow_path: Path = allow) -> tuple[int, dict]:
        repo = _init_repo(tmp_path, name)
        (repo / "notes.txt").write_bytes(payload)
        _commit_all(repo, "add notes")
        return _guard(capsys, "--repo", str(repo), "--allowlist", str(allow_path), "tree", "--rev", "HEAD")

    rc, out = scan("plain", leak.encode("utf-8"))
    assert (rc, out["finding_counts"]) == (1, {"email_address": 1})
    for index, codec in enumerate(("utf-16", "utf-16-le", "utf-16-be", "utf-32", "utf-8-sig")):
        marks = {"utf-16-le": b"\xff\xfe", "utf-16-be": b"\xfe\xff"}
        rc, out = scan(f"bom{index}", marks.get(codec, b"") + leak.encode(codec))
        assert (rc, out["finding_counts"]) == (1, {"email_address": 1}), codec

    # NUL-padded UTF-8, BOM-less UTF-16 and raw binary are refused with exit 2, never passed.
    for index, payload in enumerate(
        (leak.encode("utf-8") + b"\x00", leak.encode("utf-16-le"), b"\xff\xfe\x00\xd8", b"\x89PNG\x00\x01")
    ):
        rc, out = scan(f"refused{index}", payload)
        assert rc == 2 and "error" in out and "finding_counts" not in out, payload[:8]

    # A reviewed path+digest row lets one exact blob through; any other digest is still refused.
    blob = b"\x89PNG\x00\x01"
    row = '\n[[binary]]\npath = "notes.txt"\nsha256 = "{}"\nreason = "icon"\nreviewer = "test"\n'
    good = _noreply_allow(tmp_path, row.format(hashlib.sha256(blob).hexdigest()))
    rc, out = scan("binary_ok", blob, good)
    assert (rc, out["total_findings"], out["allowlist_issues"]) == (0, 0, [])
    assert scan("binary_other", blob + b"\x02", good)[0] == 2
    rc, out = scan("binary_unused", b"plain text\n", good)
    assert (rc, out["allowlist_issues"]) == (1, ["unused:binary"])

    # An archive in the tree is opened through the archive validator, not skipped as binary.
    wheel = _make_zip_bytes([("pkg/mod.py", leak.encode("utf-8"), 0o100644)])
    repo = _init_repo(tmp_path, "tree_archive")
    (repo / "bundle.whl").write_bytes(wheel)
    _commit_all(repo, "add wheel")
    rc, out = _guard(capsys, "--repo", str(repo), "--allowlist", str(allow), "tree", "--rev", "HEAD")
    assert (rc, out["finding_counts"], out["scanned_objects"]) == (1, {"email_address": 1}, 2)


@pytest.mark.parametrize(
    ("text", "rule"),
    [
        ("/mnt/c/" + "Users/alice/notes.txt", "user_path_posix"),
        ("/c/" + "Users/alice/notes.txt", "user_path_posix"),
        ("file:///" + "home/alice/notes.txt", "user_path_posix"),
        ("file://localhost/" + "home/alice", "user_path_posix"),
        ("see /" + "home/alice/notes.txt", "user_path_posix"),
        (json.dumps({"p": "C:\\" + "Users\\alice\\notes.txt"}), "user_path_windows"),
        ("C:\\\\\\\\" + "Users\\\\\\\\alice", "user_path_windows"),
        ("file:///C:/" + "Users/alice/notes.txt", "user_path_windows"),
        ("al" + ZWSP + "ice" + "@" + "corp-" + ZWSP + "test.org", "email_address"),
        (".".join(("10", "4" + ZWSP + "2", "7", "9")), "private_ip"),
        (".".join(("010", "042", "007", "009")), "private_ip"),
        (".".join(("012", "1", "2", "3")), "private_ip"),
        (".".join(("0300", "0250", "1", "1")), "private_ip"),
        ("ends " + ".".join(("192", "168", "4", "20")) + ".", "private_ip"),
        ("pre-" + SYNTH_CANARY + "-post", "denied_token_digest"),
        ("x_" + SYNTH_CANARY, "denied_token_digest"),
        ("SYNTHETIC-" + "CANARY-denied-" + ZWSP + "token", "denied_token_digest"),
    ],
    ids=lambda value: "form",
)
def test_privacy_evasion_forms_are_detected(text: str, rule: str) -> None:
    """M-19, L-26, L-27: mounted, URL, escaped, zero-width, zero-led and embedded forms all hit."""
    assert _hits(text).get(rule, 0) >= 1, _hits(text)


@pytest.mark.parametrize(
    "text",
    [
        "host 127.0.0.1 doc " + ".".join(("192", "0", "2", "10")) + " at service.example",
        "version 1." + ".".join(("10", "0", "0", "1")),
        "https://service.example/home/page and /usr/share/home-assistant",
        "prefix" + SYNTH_CANARY.replace("-", "") + " and synthetic-canary-denied",
        "C:/Program Files/tool and D:/work/tmpfile",
    ],
    ids=lambda value: "form",
)
def test_privacy_public_forms_stay_clean(text: str) -> None:
    assert _hits(text) == {}


def test_privacy_identity_rules_cover_paths(tmp_path: Path) -> None:
    """L-25: an address, a private host or a credential in a file name is a finding."""
    bus_token = "agentbus" + "_synthetic123456"
    assert _hits(SYNTH_EMAIL + ".txt", "path") == {"email_address": 1}
    assert _hits("hosts/" + ".".join(("10", "42", "7", "9")) + ".cfg", "path") == {"private_ip": 1}
    assert _hits("keys/" + bus_token, "path") == {"credential_bus_token": 1}
    assert _hits("keys/" + "ghp_" + "A" * 36, "path") == {
        "credential_generic": 1,
        "credential_shipped_shape": 1,
    }
    rules, _ = _real_policy()
    for rule in rules:
        assert "path" in rule.scopes, rule.id


def _jwt_sample() -> str:
    import base64

    def part(obj: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")

    return ".".join((part({"alg": "HS256"}), part({"sub": "x"}), "c2lnbmF0dXJl"))


def test_privacy_credential_rule_is_the_shipped_classifier() -> None:
    """Astra M04: the tree rule and the server's write-time refusal are one classifier."""
    shipped = importlib.import_module("agent_bus_mcp._credentials")
    loaded = privacy_guard.shipped_credentials()
    assert Path(loaded.__file__).resolve() == Path(shipped.__file__).resolve()
    assert [(k, rx.pattern) for k, rx in loaded._CREDENTIAL_PATTERNS] == [
        (k, rx.pattern) for k, rx in shipped._CREDENTIAL_PATTERNS
    ]
    secret = "abcdefghijklmnopqrstuvwxyz1234"
    samples = [
        "ghp_" + "A" * 36,
        "gho_" + "b" * 24,
        "github_pat_" + "A" * 40,
        "sk_live_" + "c" * 24,
        "rk_live_" + "c" * 24,
        "sbp_" + "d" * 40,
        "agentbus_" + "test1." + secret,
        "sk-ant-" + "e" * 30,
        "sk-proj-" + "f" * 40,
        "xoxb-" + "1234567890-abcdef",
        "AKIA" + "ABCDEFGHIJKLMNOP",
        "-----BEGIN " + "OPENSSH PRIVATE KEY-----",
        "-----BEGIN " + "PGP PRIVATE KEY BLOCK-----",
        _jwt_sample(),
        "postgresql://admin:" + "Sup3rS3cret" + "@db.service.example:5432/app",
        # Shapes the shipped classifier accepts as harmless: the guard must agree.
        "postgresql://user:password" + "@" + "db.service.example/app",
        "postgresql://admin:${DB_PASSWORD}@db.service.example/app",
        "agentbus_" + "abc.short",
        "ghp_" + "tooshort",
        "a.b.c and v1.2.3 are not tokens",
        "",
    ]
    refused = 0
    for sample in samples:
        label = shipped.credential_shape(sample)
        hits = _hits(f"value = '{sample}'").get("credential_shipped_shape", 0)
        assert (hits >= 1) == (label is not None), (label, hits, len(sample))
        refused += label is not None
    assert refused == 15

    # The whole-line fallback: a refusal the extraction cannot name is still one finding.
    original = privacy_guard._credential_candidates
    privacy_guard._credential_candidates = lambda module, line: []
    try:
        assert _hits("x = '" + "sbp_" + "d" * 40 + "'") == {"credential_shipped_shape": 1}
    finally:
        privacy_guard._credential_candidates = original


def test_privacy_attribution_rows_are_exercised(tmp_path: Path) -> None:
    """Astra M04/M05: the two metadata exceptions excuse exactly the two public identities."""
    rules, allowlist = _real_policy()
    repo = _init_repo(tmp_path, "attribution")
    (repo / "a.txt").write_text("one\n", encoding="utf-8")
    c0 = _commit_all(repo, "base")
    (repo / "a.txt").write_text("two\n", encoding="utf-8")
    _git(repo, "add", "-A")
    web = {"GIT_COMMITTER_NAME": "GitHub", "GIT_COMMITTER_EMAIL": WEB_FLOW}
    _git(repo, "commit", "-m", "merged on the web", env=web)
    c1 = _git(repo, "rev-parse", "HEAD").stdout.decode("ascii").strip()
    report = privacy_guard.scan_range(repo, c0, c1, None, rules, allowlist)
    assert report.finding_counts == {}
    meta = [entry for entry in allowlist if entry.scope.startswith("meta:")]
    assert sorted(entry.hits for entry in meta) == [1, 1]
    assert {entry.scope for entry in meta} == {"meta:commit_email"}

    # The same address in a file body, or a different address in metadata, is still a finding.
    (repo / "a.txt").write_text(f"{NOREPLY}\n", encoding="utf-8")
    c2 = _commit_all(repo, "address in a body", author_email=SYNTH_EMAIL)
    tree = privacy_guard.scan_tree(repo, c2, rules, allowlist, check_unused_allow=False)
    assert tree.finding_counts == {"email_address": 1}
    assert privacy_guard.scan_range(repo, c1, c2, None, rules, allowlist).finding_counts == {
        "email_address": 1
    }


ALLOW_HEAD = 'version = 1\n\n[[allow]]\nrule = "{rule}"\ntoken = "{token}"\nscope = "{scope}"\n'
ALLOW_TAIL = 'reason = "r"\nreviewer = "t"\n'


def _allow_file(tmp_path: Path, *rows: tuple[str, str, str, str]) -> Path:
    body = "version = 1\n"
    for rule, token, scope, extra in rows:
        body += f'\n[[allow]]\nrule = "{rule}"\ntoken = "{token}"\nscope = "{scope}"\n{extra}{ALLOW_TAIL}'
    path = tmp_path / f"allow_{hashlib.sha256(body.encode()).hexdigest()[:10]}.toml"
    path.write_text(body, encoding="utf-8")
    return path


@pytest.mark.parametrize(
    "scope",
    ["*", "**", "?*", "*?", "[a-z]*", "?", "tests/*", "tests/??*", "te*/test_x.py", "*/x.py",
     "/tests/test_x.py", "tests/", "tests/t[e]*", "meta:*", "meta:commit_?mail", "meta:"],
    ids=lambda value: "scope",
)
def test_privacy_allowlist_refuses_wide_scopes(tmp_path: Path, scope: str) -> None:
    """M-27: no spelling of match-everything, and no wildcard that crosses a directory."""
    path = _allow_file(tmp_path, ("nonpublic_dns", "box." + "internal", scope, ""))
    with pytest.raises(privacy_guard.GuardInputError, match="wildcard"):
        privacy_guard.load_allowlist(path)


def test_privacy_allowlist_binds_credentials_and_refuses_overlap(tmp_path: Path) -> None:
    host = "box." + "internal"
    fixture = 'fixture_sha256 = "' + "a" * 64 + '"\n'

    # A narrow family in one directory loads, and matches only inside that directory.
    family = _allow_file(tmp_path, ("nonpublic_dns", host, "tests/test_abc*.py", ""))
    rows, _ = privacy_guard.load_allowlist(family)
    assert privacy_guard._is_allowed("nonpublic_dns", host, "tests/test_abcd.py", None, rows)
    for elsewhere in ("tests/sub/test_abcd.py", "src/tests/test_abcd.py", "tests/test_ab.py"):
        assert not privacy_guard._is_allowed("nonpublic_dns", host, elsewhere, None, rows)

    # M-27: a credential exception without a fixture digest, or in metadata, is refused.
    for rule in ("credential_bus_token", "credential_generic", "credential_shipped_shape"):
        with pytest.raises(privacy_guard.GuardInputError, match="fixture_sha256"):
            privacy_guard.load_allowlist(_allow_file(tmp_path, (rule, "tok", "tests/test_x.py", "")))
        with pytest.raises(privacy_guard.GuardInputError, match="fixture_sha256"):
            privacy_guard.load_allowlist(_allow_file(tmp_path, (rule, "tok", "meta:pr_body", fixture)))
        privacy_guard.load_allowlist(_allow_file(tmp_path, (rule, "tok", "tests/test_x.py", fixture)))
    real_rows, _ = privacy_guard.load_allowlist(TOOLS / "privacy-allowlist.toml")
    credential_rows = [row for row in real_rows if row.rule.startswith("credential_")]
    assert len(credential_rows) == 7 and all(row.fixture_sha256 for row in credential_rows)

    # M-27 / Astra M05: two rows that could excuse the same finding never load.
    overlaps = (
        ("tests/test_abc*.py", "tests/test_abcd.py"),
        ("tests/test_abc*.py", "tests/test_ab*.py"),
        ("tests/test_x.py", "tests/test_x.py"),
    )
    for left, right in overlaps:
        clash = _allow_file(tmp_path, ("nonpublic_dns", host, left, ""), ("nonpublic_dns", host.upper(), right, ""))
        with pytest.raises(privacy_guard.GuardInputError, match="overlapping|duplicate"):
            privacy_guard.load_allowlist(clash)
    apart = _allow_file(
        tmp_path, ("nonpublic_dns", host, "tests/test_x.py", ""), ("nonpublic_dns", host, "src/test_x.py", "")
    )
    assert len(privacy_guard.load_allowlist(apart)[0]) == 2

    # Rows that only collide at match time (assembled by a caller) stop the scan.
    doubled = privacy_guard.Allowlist(list(rows) + list(privacy_guard.load_allowlist(family)[0]))
    with pytest.raises(privacy_guard.GuardInputError, match="overlapping"):
        privacy_guard._is_allowed("nonpublic_dns", host, "tests/test_abcd.py", None, doubled)


def test_privacy_reviewed_policy_is_scanned_too(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    """M-26 / Astra M05: a candidate policy cannot loosen a rule to hide what it adds."""
    rules_text = (TOOLS / "privacy-rules.toml").read_text(encoding="utf-8")
    allow = _noreply_allow(tmp_path)
    repo = _init_repo(tmp_path, "dual")
    (repo / "notes.txt").write_text(f"contact {SYNTH_EMAIL}\n", encoding="utf-8")
    _commit_all(repo, "add notes")
    base_rules = tmp_path / "base_rules.toml"
    base_rules.write_text(rules_text, encoding="utf-8")
    email_pattern = '[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\\\.[A-Za-z]{2,}'
    assert rules_text.count(email_pattern) == 1
    loosened = tmp_path / "loosened.toml"
    loosened.write_text(rules_text.replace(email_pattern, "never-matches-anything@@"), encoding="utf-8")
    common = ("--repo", str(repo), "--allowlist", str(allow))
    tree = ("tree", "--rev", "HEAD")

    # Control: alone, the loosened candidate policy passes the leaking tree.
    rc, out = _guard(capsys, *common, "--rules", str(loosened), *tree)
    assert (rc, out["total_findings"]) == (0, 0)
    # With the reviewed policy supplied, the same inputs fail on the reviewed pass.
    both = ("--base-rules", str(base_rules), "--base-allowlist", str(allow))
    rc, out = _guard(capsys, *common, "--rules", str(loosened), *both, *tree)
    assert rc == 1 and out["total_findings"] == 0
    assert out["base_policy"]["finding_counts"] == {"email_address": 1}
    assert out["base_policy"]["rules_changed"] == ["email_address"]
    assert out["base_policy"]["scanned_objects"] == out["scanned_objects"] == 1
    # An unchanged candidate reports no drift, and still fails on its own pass.
    rc, out = _guard(capsys, *common, "--rules", str(base_rules), *both, *tree)
    assert rc == 1 and out["finding_counts"] == {"email_address": 1}
    assert out["base_policy"]["rules_changed"] == [] and out["base_policy"]["rules_added"] == []
    assert out["base_policy"]["allowlist_delta"] == {"added": 0, "removed": 0}

    # A candidate exception is counted as drift, and excuses only its own exact token.
    widened = _noreply_allow(
        tmp_path,
        f'\n[[allow]]\nrule = "email_address"\ntoken = "{SYNTH_EMAIL}"\nscope = "notes.txt"\n{ALLOW_TAIL}',
    )
    rc, out = _guard(capsys, "--repo", str(repo), "--allowlist", str(widened), "--rules", str(base_rules), *both, *tree)
    assert rc == 0 and out["base_policy"]["allowlist_delta"] == {"added": 1, "removed": 0}

    # Half a reviewed policy, a removed rule and a narrowed scope are all exit 2.
    for half in (("--base-rules", str(base_rules)), ("--base-allowlist", str(allow))):
        assert _guard(capsys, *common, *half, *tree)[0] == 2
    removed = tmp_path / "removed.toml"
    head, sep, rest = rules_text.partition('[[rule]]\nid = "email_address"')
    assert sep
    removed.write_text(head + rest.partition("[[rule]]")[1] + rest.partition("[[rule]]")[2], encoding="utf-8")
    rc, out = _guard(capsys, *common, "--rules", str(removed), *both, *tree)
    assert rc == 2 and "base rule removed" in out["error"]

    # The library check refuses a rewritten rule unless the reviewed policy is scanned as well.
    reviewed, _ = privacy_guard.load_rules(base_rules)
    rewritten, _ = privacy_guard.load_rules(loosened)
    with pytest.raises(privacy_guard.GuardInputError, match="kind or pattern changed"):
        privacy_guard.check_policy_not_weakened(reviewed, rewritten)
    privacy_guard.check_policy_not_weakened(reviewed, rewritten, base_also_scanned=True)
    privacy_guard.check_policy_not_weakened(reviewed, reviewed)
    narrowed = [r if r.id != "private_ip" else privacy_guard.Rule(r.id, r.kind, frozenset({"body"})) for r in reviewed]
    with pytest.raises(privacy_guard.GuardInputError, match="scope narrowed"):
        privacy_guard.check_policy_not_weakened(reviewed, narrowed, base_also_scanned=True)


def _payload(tmp_path: Path, name: str, files: dict[str, bytes], listed: list[str]) -> tuple[Path, Path]:
    pdir = tmp_path / name
    pdir.mkdir()
    for rel, data in files.items():
        (pdir / rel).parent.mkdir(parents=True, exist_ok=True)
        (pdir / rel).write_bytes(data)
    manifest = tmp_path / f"{name}.manifest.json"
    rows = [{"name": rel, "sha256": hashlib.sha256(files[rel]).hexdigest()} for rel in listed]
    manifest.write_text(json.dumps({"artifacts": rows}), encoding="utf-8")
    return manifest, pdir


def test_privacy_payload_and_release_inputs_are_complete(tmp_path: Path) -> None:
    """L-28, L-29: unlisted payload files are scanned, links refused, and a release needs its tag."""
    rules, _ = _real_policy()
    leak = f"contact {SYNTH_EMAIL}\n".encode()
    clean = {"a.txt": b"clean\n"}

    manifest, pdir = _payload(tmp_path, "listed_only", clean, ["a.txt"])
    report = privacy_guard.scan_payload(manifest, pdir, rules, [])
    assert (report.finding_counts, report.extra["unlisted_payload_files"]) == ({}, 0)

    manifest, pdir = _payload(tmp_path, "unlisted", {**clean, "sub/extra.txt": leak}, ["a.txt"])
    report = privacy_guard.scan_payload(manifest, pdir, rules, [])
    assert report.finding_counts == {"email_address": 1}
    assert (report.extra["unlisted_payload_files"], report.scanned_objects) == (1, 2)

    manifest, pdir = _payload(tmp_path, "unlisted_binary", {**clean, "blob.bin": b"\x00\x01"}, ["a.txt"])
    with pytest.raises(privacy_guard.GuardInputError, match="binary allowlist"):
        privacy_guard.scan_payload(manifest, pdir, rules, [])

    for bad in ("../a.txt", "sub/../a.txt", str((tmp_path / "listed_only" / "a.txt").resolve())):
        manifest, pdir = _payload(tmp_path, f"esc{hashlib.sha256(bad.encode()).hexdigest()[:6]}", clean, [])
        manifest.write_text(json.dumps({"artifacts": [{"name": bad, "sha256": "0" * 64}]}), encoding="utf-8")
        with pytest.raises(privacy_guard.GuardInputError, match="artifact path"):
            privacy_guard.scan_payload(manifest, pdir, rules, [])

    manifest, pdir = _payload(tmp_path, "twice", clean, ["a.txt", "a.txt"])
    with pytest.raises(privacy_guard.GuardInputError, match="twice"):
        privacy_guard.scan_payload(manifest, pdir, rules, [])

    # A link is refused whether the manifest lists it or not, and its target is never read.
    outside = tmp_path / "outside.txt"
    outside.write_bytes(b"clean\n")
    for listed in (["link.txt"], ["a.txt"]):
        manifest, pdir = _payload(tmp_path, f"link{len(listed[0])}", clean, ["a.txt"])
        try:
            (pdir / "link.txt").symlink_to(outside)
        except OSError:
            pytest.skip("symbolic links unavailable to this account")
        rows = [{"name": rel, "sha256": hashlib.sha256(b"clean\n").hexdigest()} for rel in listed]
        manifest.write_text(json.dumps({"artifacts": rows}), encoding="utf-8")
        with pytest.raises(privacy_guard.GuardInputError, match="symbolic link"):
            privacy_guard.scan_payload(manifest, pdir, rules, [])


def test_privacy_release_requires_the_tag_and_maps_distribution_members(tmp_path: Path) -> None:
    rules, allowlist = _real_policy()
    repo = _init_repo(tmp_path, "release")
    (repo / "a.txt").write_text("one\n", encoding="utf-8")
    _commit_all(repo, "base")
    notes = tmp_path / "notes.md"
    notes.write_text("clean notes\n", encoding="utf-8")
    with pytest.raises(privacy_guard.GuardInputError, match="rev-parse"):
        privacy_guard.scan_release(repo, "v9.9.9", notes, None, rules, [])
    _git(repo, "branch", "v9.9.9")
    with pytest.raises(privacy_guard.GuardInputError, match="rev-parse"):
        privacy_guard.scan_release(repo, "v9.9.9", notes, None, rules, [])
    _git(repo, "tag", "-a", "v9.9.9", "-m", "clean tag")
    report = privacy_guard.scan_release(repo, "v9.9.9", notes, None, rules, [])
    assert (report.finding_counts, report.scanned_objects) == ({}, 2)
    assert len(report.input_digests["tag"]) == 40

    # A tracked fixture keeps its exception inside an sdist or a wheel, and only there.
    where = privacy_guard.canonical_member_location
    assert where("p-0.3.0.tar.gz", "p-0.3.0.tar.gz/p-0.3.0/tests/test_poller.py") == "tests/test_poller.py"
    assert where("p-0.3.0.tar.gz", "p-0.3.0.tar.gz/p-0.3.0/PKG-INFO") == "README.md"
    assert where("p-0.3.0-py3-none-any.whl", "p.whl/agent_bus_mcp/poller.py") == "src/agent_bus_mcp/poller.py"
    assert where("p-0.3.0-py3-none-any.whl", "p.whl/p-0.3.0.dist-info/METADATA") == "README.md"
    assert where("bundle.zip", "bundle.zip/tests/test_poller.py") == "bundle.zip/tests/test_poller.py"
    fixture = _git(ROOT, "show", "HEAD:tests/test_poller.py").stdout
    sdist = _make_tar_gz_bytes([("p-0.3.0/tests/test_poller.py", fixture, tarfile.REGTYPE, "")])
    moved = _make_tar_gz_bytes([("p-0.3.0/tests/test_other.py", fixture, tarfile.REGTYPE, "")])
    for label, data, expected in (("same", sdist, 0), ("moved", moved, 3)):
        manifest, pdir = _payload(tmp_path, f"sd_{label}", {"p-0.3.0.tar.gz": data}, ["p-0.3.0.tar.gz"])
        fresh = privacy_guard.load_allowlist(TOOLS / "privacy-allowlist.toml")[0]
        report = privacy_guard.scan_payload(manifest, pdir, rules, fresh)
        assert sum(report.finding_counts.values()) == expected, report.finding_counts
    assert allowlist is not None


# --- R1 remediation: hygiene directives, Ruff configuration, workflow pins and SPDX ---------------


def _scan_binding() -> dict[str, str]:
    return dict(head_sha="a" * 40, integrated_tree_sha="b" * 40, artifact_sha256="c" * 64, policy_sha256="d" * 64)


def _scan_files(tmp_path: Path, **changes: object) -> tuple[Path, Path]:
    binding = _scan_binding()
    doc = receipts.scan_receipt(binding, 3, 150, dict(receipts.SCAN_CONTROL))
    doc.update(changes)
    receipt, bound = tmp_path / "denylist-scan.json", tmp_path / "binding.json"
    receipt.write_text(json.dumps(doc), encoding="utf-8")
    bound.write_text(json.dumps(binding), encoding="utf-8")
    return receipt, bound


def _protected_env(monkeypatch: pytest.MonkeyPatch, receipt: Path | None, bound: Path | None) -> None:
    for name in (*receipts.PROFILE_VARS, "SCAN_RECEIPT", "SCAN_BINDING"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("MATRIX_PROFILE", "protected")
    if receipt is not None:
        monkeypatch.setenv("SCAN_RECEIPT", str(receipt))
    if bound is not None:
        monkeypatch.setenv("SCAN_BINDING", str(bound))


def test_private_denylist_receipt_passes_only_on_a_bound_receipt(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    receipt, bound = _scan_files(tmp_path)
    _protected_env(monkeypatch, receipt, bound)
    test_private_denylist_receipt()
    # Either spelling selects the profile; a disagreement is an error, never a silent public run.
    monkeypatch.delenv("MATRIX_PROFILE")
    monkeypatch.setenv("AGENT_BUS_TEST_PROFILE", "protected")
    assert receipts.selected_profile() == "protected"
    test_private_denylist_receipt()
    monkeypatch.setenv("MATRIX_PROFILE", "public")
    with pytest.raises(ValueError, match="conflicting"):
        test_private_denylist_receipt()
    monkeypatch.setenv("MATRIX_PROFILE", "sealed")
    monkeypatch.delenv("AGENT_BUS_TEST_PROFILE")
    with pytest.raises(ValueError, match="public or protected"):
        receipts.selected_profile()
    assert receipts.selected_profile({}) == "public"


def test_private_denylist_receipt_missing_is_a_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _, bound = _scan_files(tmp_path)
    _protected_env(monkeypatch, None, bound)
    with pytest.raises(AssertionError, match="SCAN_RECEIPT"):
        test_private_denylist_receipt()
    _protected_env(monkeypatch, tmp_path / "absent.json", bound)
    with pytest.raises(AssertionError, match="missing"):
        test_private_denylist_receipt()
    assert receipts.verify_scan_receipt(tmp_path / "absent.json", _scan_binding()) == ["scan receipt missing"]


def test_private_denylist_receipt_mismatch_is_a_failure(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    binding = _scan_binding()
    for key in receipts.BINDING_KEYS:
        other = dict(binding, **{key: "e" * len(binding[key])})
        receipt, bound = _scan_files(tmp_path, binding=other)
        _protected_env(monkeypatch, receipt, bound)
        with pytest.raises(AssertionError, match="another source, artifact or policy"):
            test_private_denylist_receipt()
    for changes, reason in (
        (dict(findings=1), "records findings"),
        (dict(entries=0), "covers nothing"),
        (dict(scanned_objects=0), "covers nothing"),
        (dict(control=dict(seeded_detected=False, clean_passed=True)), "seeded entry"),
        (dict(words=["leaked"]), "unexpected fields"),
    ):
        receipt, _ = _scan_files(tmp_path, **changes)
        problems = receipts.verify_scan_receipt(receipt, binding)
        assert len(problems) == 1 and reason in problems[0], (changes, problems)
    receipt.write_text("{", encoding="utf-8")
    assert receipts.verify_scan_receipt(receipt, binding) == ["scan receipt malformed"]


def test_directives_cover_file_level_forms(tmp_path: Path) -> None:
    word = "no" + "qa"
    repo = _init_repo(tmp_path, "directive_repo")
    spellings = {
        "inline.py": f"import os  # {word}: F401\n",
        "ruff_file.py": f"# ruff: {word}\nimport os\n",
        "ruff_file_coded.py": f"# ruff: {word}: F401\nimport os\n",
        "flake8_file.py": f"# flake8: {word}\nimport os\n",
        "spaced.py": f"#ruff :{word}\nimport os\n",
        "upper.py": f"import os  # {word.upper()}\n",
    }
    for name, body in spellings.items():
        (repo / name).write_text("# SPDX-License-Identifier: Apache-2.0\n" + body, encoding="utf-8")
    (repo / "clean.py").write_text(
        "# SPDX-License-Identifier: Apache-2.0\n# no quality annotation here\nimport os\n", encoding="utf-8"
    )
    rev = _commit_all(repo, "directives")
    flagged = {err.split(":")[0] for err in verify_hygiene.verify_directives(repo, rev)}
    assert flagged == set(spellings)
    for name in spellings:
        assert any(e.startswith("noqa:") for e in quality.check_noqa_and_spdx(repo, [name])), name
    assert quality.check_noqa_and_spdx(repo, ["clean.py"]) == []


@pytest.mark.parametrize(
    ("label", "table"),
    [
        ("ignore", '[tool.ruff.lint]\nignore = ["E501"]\n'),
        ("extend_ignore", '[tool.ruff.lint]\nextend-ignore = ["E501"]\n'),
        ("per_file_ignores", '[tool.ruff.lint.per-file-ignores]\n"tests/*" = ["F401"]\n'),
        ("extend_per_file_ignores", '[tool.ruff.lint.extend-per-file-ignores]\n"tests/*" = ["F401"]\n'),
        ("exclude", '[tool.ruff]\nexclude = ["tools"]\n'),
        ("extend_exclude", '[tool.ruff]\nextend-exclude = ["tools"]\n'),
        ("lint_exclude", '[tool.ruff.lint]\nexclude = ["tools"]\n'),
        ("extend", '[tool.ruff]\nextend = "other.toml"\n'),
    ],
    ids=lambda value: value if "\n" not in value else "table",
)
def test_ruff_configuration_cannot_be_weakened(tmp_path: Path, label: str, table: str) -> None:
    repo = _init_repo(tmp_path, "ruff_repo")
    (repo / "pyproject.toml").write_text('[tool.ruff]\nline-length = 120\n', encoding="utf-8")
    clean = _commit_all(repo, "clean")
    assert verify_hygiene.verify_ruff_config(repo, clean) == []
    (repo / "pyproject.toml").write_text(table, encoding="utf-8")
    assert verify_hygiene.verify_ruff_config(repo, _commit_all(repo, label))
    assert verify_hygiene.ruff_weakening(table)


def test_ruff_style_exception_requires_exact_fixture_and_code(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, "frozen_fixture")
    name = "tests/test_claude_code_plugin.py"
    fixture = repo / name
    fixture.parent.mkdir()
    fixture.write_bytes((ROOT / name).read_bytes())
    config = repo / "pyproject.toml"
    table = f'[tool.ruff.lint.per-file-ignores]\n"{name}" = ["SIM105"]\n'
    config.write_text(table, encoding="utf-8")
    pinned = _commit_all(repo, "reviewed fixture")
    assert verify_hygiene.verify_ruff_config(repo, pinned) == []

    for change in (
        table.replace("SIM105", "SIM"),
        table.replace("SIM105", "F401"),
        table.replace(name, "tests/*.py"),
        table + '"src/*.py" = ["SIM105"]\n',
    ):
        config.write_text(change, encoding="utf-8")
        assert verify_hygiene.verify_ruff_config(repo, _commit_all(repo, "expanded exception"))
    config.write_text(table, encoding="utf-8")
    fixture.write_bytes(fixture.read_bytes() + b"\n")
    assert verify_hygiene.verify_ruff_config(repo, _commit_all(repo, "changed fixture"))
    assert verify_hygiene.verify_ruff_config(repo, pinned) == []


def test_ruff_configuration_lives_in_one_file(tmp_path: Path) -> None:
    for name in ("ruff.toml", ".ruff.toml", "tools/ruff.toml", "tools/pyproject.toml"):
        repo = _init_repo(tmp_path, "one_" + name.replace("/", "_").replace(".", "_"))
        (repo / "pyproject.toml").write_text('[tool.ruff]\nline-length = 120\n', encoding="utf-8")
        target = repo / name
        target.parent.mkdir(exist_ok=True)
        body = '[tool.ruff]\nline-length = 200\n' if name.endswith("pyproject.toml") else "line-length = 200\n"
        target.write_text(body, encoding="utf-8")
        rev = _commit_all(repo, "extra config")
        errors = verify_hygiene.verify_ruff_config(repo, rev)
        assert len(errors) == 1 and errors[0].startswith(name + ":"), (name, errors)
        assert verify_hygiene.verify_directives(repo, rev) == errors
    assert verify_hygiene.verify_ruff_config(ROOT, "HEAD") == []


PIN = "3d3c42e5aac5ba805825da76410c181273ba90b1"


@pytest.mark.parametrize(
    ("label", "line"),
    [
        ("block", "      - uses: actions/checkout@v7\n"),
        ("flow", "      - {uses: actions/checkout@v7}\n"),
        ("flow_spaced", "      - { uses : actions/checkout@v7, with: {a: b} }\n"),
        ("json_key", '      - {"uses": "actions/checkout@v7"}\n'),
        ("quoted_key", "      - 'uses': actions/checkout@v7\n"),
        ("quoted_value", '      - uses: "actions/checkout@v7"\n'),
        ("job_level", "    uses: owner/repo/.github/workflows/w.yml@main\n"),
        ("docker", "      - uses: docker://alpine:3\n"),
        ("local", "      - uses: ./local-action\n"),
    ],
    ids=lambda value: value if "\n" not in value else "line",
)
def test_action_pins_see_every_uses_spelling(tmp_path: Path, label: str, line: str) -> None:
    repo = _init_repo(tmp_path, "uses_repo")
    flows = repo / ".github" / "workflows"
    flows.mkdir(parents=True)
    (flows / "ci.yml").write_text("jobs:\n  t:\n    steps:\n" + line, encoding="utf-8")
    assert verify_hygiene.verify_action_pins(repo, _commit_all(repo, label)), line
    refs, problems = verify_hygiene.workflow_uses("jobs:\n  t:\n    steps:\n" + line)
    assert refs or problems


def test_action_pins_fail_closed_on_what_they_cannot_read() -> None:
    head = "jobs:\n  t:\n    steps:\n"
    pinned = f"      - uses: actions/checkout@{PIN}\n"
    refs, problems = verify_hygiene.workflow_uses(head + pinned + f"      - {{uses: actions/checkout@{PIN}}}\n")
    assert [ref for _, ref in refs] == ["actions/checkout@" + PIN] * 2 and problems == []
    refs, problems = verify_hygiene.workflow_uses(head + "      # - uses: actions/checkout@v7\n" + pinned)
    assert [ref for _, ref in refs] == ["actions/checkout@" + PIN] and problems == []
    for text in (
        head + "      - uses:\n          actions/checkout@v7\n",
        head + "      - &step\n        uses: actions/checkout@v7\n      - *step\n",
        head + "      - <<: *step\n",
        head + '      - "\\u0075ses": actions/checkout@v7\n',
        head + "      - ? uses\n        : actions/checkout@v7\n",
    ):
        assert verify_hygiene.workflow_uses(text)[1], text
    # A shell glob in a run block is not YAML indirection.
    assert verify_hygiene.workflow_uses(head + pinned + '        run: test -z "$(find a -name *.whl)"\n')[1] == []


def test_spdx_header_is_an_exact_comment_line() -> None:
    spdx = "# SPDX-License-Identifier: Apache-2.0"
    assert verify_hygiene.has_spdx_header(spdx + "\n")
    assert verify_hygiene.has_spdx_header("#!/usr/bin/env python3\n# coding: utf-8\n" + spdx + "\nx = 1\n")
    for text in (
        '"""' + spdx + '"""\n',
        'NOTE = "' + spdx + '"\n',
        spdx + " OR MIT\n",
        spdx.replace("Apache-2.0", "MIT") + "\n",
        spdx + "-with-exception\n",
        "x = 1  " + spdx + "\n",
        "\n\n\n" + spdx + "\n",
        spdx.lower() + "\n",
        "",
    ):
        assert not verify_hygiene.has_spdx_header(text), text


# --- R1 remediation: complexity ceilings, Vulture ledger and custody policy ----------------------


def _spdx(body: str) -> str:
    return "# SPDX-License-Identifier: Apache-2.0\n" + body


def test_quality_reports_missing_tools_before_running_checks(monkeypatch, capsys):
    monkeypatch.setattr(importlib.util, "find_spec", lambda name: None)
    assert quality.main([]) == 2
    result = json.loads(capsys.readouterr().out)
    assert not result["ok"]
    assert "ruff" in result["error"] and "vulture" in result["error"]
    assert "python -m pip install --require-hashes" in result["error"]
    assert "tools/requirements.lock" in result["error"]


def test_new_functions_have_a_lower_complexity_limit(tmp_path: Path) -> None:
    path = tmp_path / "new.py"
    path.write_text(_make_branchy_func("new", 29), encoding="utf-8")
    assert quality.check_c901_isolated(tmp_path, [path.name]) == []
    path.write_text(_make_branchy_func("new", 30), encoding="utf-8")
    assert quality.check_c901_isolated(tmp_path, [path.name]) == [
        "c901:new.py:new: complexity 31 > 30"
    ]
    assert all(30 < score <= 35 for score in quality.BASELINE_C901_CEILINGS.values())


def test_repository_cannot_raise_the_old_complexity_cap(tmp_path: Path, monkeypatch):
    path = tmp_path / "new.py"
    path.write_text(_make_branchy_func("new", 35), encoding="utf-8")
    monkeypatch.setitem(quality.BASELINE_C901_CEILINGS, (path.name, "new"), 36)
    assert quality.check_c901_isolated(tmp_path, [path.name]) == [
        "c901: repository ceiling cannot exceed 35"
    ]


def test_c901_ceilings_are_exact_and_shrink(tmp_path: Path) -> None:
    case = tmp_path / "ceilings"
    (case / "src").mkdir(parents=True)
    (case / "src" / "big.py").write_text(_make_branchy_func("big", 39), encoding="utf-8")
    key = ("src/big.py", "big")
    run = quality.check_c901_isolated
    assert run(case, ["src/big.py"], max_complexity=35, ceilings={key: 40}) == []
    over = run(case, ["src/big.py"], max_complexity=35, ceilings={key: 39})
    assert len(over) == 1 and "exceeds ceiling 39" in over[0]
    # Headroom is not allowed: a ceiling above the measured score must be lowered to it.
    slack = run(case, ["src/big.py"], max_complexity=35, ceilings={key: 41})
    assert len(slack) == 1 and "lower it to 40" in slack[0]
    # A ceiling for a function that is gone, renamed or now under the limit is stale.
    (case / "src" / "big.py").write_text(_make_branchy_func("big", 10), encoding="utf-8")
    stale = run(case, ["src/big.py"], max_complexity=35, ceilings={key: 40})
    assert len(stale) == 1 and "stale ceiling" in stale[0]
    renamed = run(case, ["src/big.py"], max_complexity=35, ceilings={("src/big.py", "old_name"): 40})
    assert len(renamed) == 1 and "stale ceiling" in renamed[0]
    assert quality.check_c901_isolated(ROOT, quality._discover_python_files(ROOT, use_git=False)) == []


def _vulture_case(tmp_path: Path, baseline: str) -> tuple[Path, Path]:
    case = tmp_path / "ledger_case"
    for name in ("src", "plugins", "tools"):
        (case / name).mkdir(parents=True, exist_ok=True)
    (case / "tools" / "vulture_whitelist.py").write_text(
        _spdx(f"BASELINE_LEDGER = ({baseline})\nDISPOSITIONS = ()\n"), encoding="utf-8"
    )
    return case, case / "tools" / "vulture_whitelist.py"


def test_vulture_ledger_rejects_stale_and_unmatched_rows(tmp_path: Path) -> None:
    dead = _spdx("def dead_one():\n    return 1\n")
    _, frag = quality.resolve_qualname_and_fragment(dead.encode(), 2, "dead_one")
    row = f"('src/mod.py', 'function', 'dead_one', 60, '{frag}'),"
    case, wl = _vulture_case(tmp_path, row)
    (case / "src" / "mod.py").write_text(dead, encoding="utf-8")
    check = quality.check_vulture_two_pass
    assert check(case, wl, shipped_files=["src/mod.py"], today_iso="2026-12-20") == []
    # Stale-entry control: the finding is fixed but its row stays behind.
    (case / "src" / "mod.py").write_text(_spdx("def dead_one():\n    return 1\n\n\ndead_one()\n"), encoding="utf-8")
    stale = check(case, wl, shipped_files=["src/mod.py"], today_iso="2026-12-20")
    assert stale and all("stale ledger row" in e for e in stale), stale
    # A row whose fragment digest no longer matches is both a stale row and an unexpected finding.
    (case / "src" / "mod.py").write_text(_spdx("def dead_one():\n    return 2\n"), encoding="utf-8")
    drift = check(case, wl, shipped_files=["src/mod.py"], today_iso="2026-12-20")
    assert any("stale ledger row" in e for e in drift) and any("unexpected finding" in e for e in drift)
    # A duplicated row is one row too many.
    (case / "src" / "mod.py").write_text(dead, encoding="utf-8")
    wl.write_text(_spdx(f"BASELINE_LEDGER = ({row}{row})\nDISPOSITIONS = ()\n"), encoding="utf-8")
    assert any("stale ledger row" in e for e in check(case, wl, shipped_files=["src/mod.py"], today_iso="2026-12-20"))
    # A row may not point outside the shipped trees.
    wl.write_text(
        _spdx(f"BASELINE_LEDGER = ({row}('tests/x.py', 'function', 'f', 60, '{frag}'),)\nDISPOSITIONS = ()\n"),
        encoding="utf-8",
    )
    outside = check(case, wl, shipped_files=["src/mod.py"], today_iso="2026-12-20")
    assert any("outside src/ and plugins/" in e for e in outside)


def test_vulture_scans_each_tree_alone_and_together(tmp_path: Path) -> None:
    # The plugin uses the helper, so the union scan sees no dead code. Scanned alone, src does.
    helper = _spdx("def helper():\n    return 1\n")
    case, wl = _vulture_case(tmp_path, "")
    (case / "src" / "mod.py").write_text(helper, encoding="utf-8")
    (case / "plugins" / "use.py").write_text(_spdx("from mod import helper\n\nhelper()\n"), encoding="utf-8")
    shipped = ["src/mod.py", "plugins/use.py"]
    assert quality._run_vulture_raw(case, shipped) == []
    errors = quality.check_vulture_two_pass(case, wl, shipped_files=shipped, today_iso="2026-12-20")
    assert errors and all("pass1[src] unexpected finding" in e for e in errors), errors


def test_vulture_reads_every_line_it_prints(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    case, _ = _vulture_case(tmp_path, "")
    body = _spdx("def after():\n    return 1\n    print('never')\n\n\nafter()\n")
    (case / "src" / "mod.py").write_text(body, encoding="utf-8")
    found = quality._run_vulture_raw(case, ["src/mod.py"])
    assert [(f[0], f[1], f[3]) for f in found] == [("src/mod.py", "unreachable code after", 100)]

    class Printed:
        returncode = 3
        stderr = ""
        stdout = "src/mod.py:2: a finding in wording this gate has never seen\n"

    monkeypatch.setattr(quality.subprocess, "run", lambda *args, **kwargs: Printed())
    with pytest.raises(RuntimeError, match="cannot parse"):
        quality._run_vulture_raw(case, ["src/mod.py"])


def test_quality_gate_fails_closed_without_git(tmp_path: Path) -> None:
    with pytest.raises(RuntimeError, match="refusing to guess"):
        quality._discover_python_files(tmp_path, use_git=True)
    assert quality._discover_python_files(tmp_path, use_git=False) == []


def test_custody_policy_covers_every_reviewed_input(tmp_path: Path) -> None:
    assert set(quality.POLICY_NAMES) == {
        "privacy-allowlist.toml",
        "privacy-rules.toml",
        "quality.py",
        "vulture_whitelist.py",
    }
    tree, custody = tmp_path / "tree", tmp_path / "custody"
    (tree / "tools").mkdir(parents=True)
    custody.mkdir()
    for name in quality.POLICY_NAMES:
        (tree / "tools" / name).write_bytes(name.encode())
        (custody / name).write_bytes(name.encode())
    (custody / quality.POLICY_LEDGER).write_bytes(b"[]")
    quality.verify_policy(tree, custody)
    approved = quality.compute_policy_sha256(custody)
    for name in (*quality.POLICY_NAMES, quality.POLICY_LEDGER):
        original = (custody / name).read_bytes()
        (custody / name).write_bytes(original + b"\n")
        assert quality.compute_policy_sha256(custody) != approved, name
        if name != quality.POLICY_LEDGER:
            with pytest.raises(ValueError, match="unapproved policy: " + name):
                quality.verify_policy(tree, custody)
        (custody / name).write_bytes(original)
    assert quality.compute_policy_sha256(custody) == approved
    # Custody may keep the files flat or under tools/; the digest is the same either way.
    nested = tmp_path / "nested"
    (nested / "tools").mkdir(parents=True)
    for name in (*quality.POLICY_NAMES, quality.POLICY_LEDGER):
        (nested / "tools" / name).write_bytes((custody / name).read_bytes())
    assert quality.compute_policy_sha256(nested) == approved
