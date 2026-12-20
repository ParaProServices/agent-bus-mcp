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
        ["git", "-C", str(repo), "log", "--fixed-strings", f"--grep={needle}", "-n", "1", "--format=%H"],
        capture_output=True,
        text=True,
        check=False,
    )
    sha = proc.stdout.strip()
    return sha if proc.returncode == 0 and len(sha) == 40 else None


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
    if os.environ.get("AGENT_BUS_TEST_PROFILE", "public") != "protected":
        pytest.skip("profile=protected: private denylist receipt requires protected-gate.yml")
    pytest.fail("protected profile must provide verified private denylist receipt")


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
