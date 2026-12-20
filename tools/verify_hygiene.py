# SPDX-License-Identifier: Apache-2.0
"""Verify v0.3.0 baseline hygiene: scrub hashes, AST/token equivalence, directives, SPDX, pins."""

from __future__ import annotations

import argparse
import ast
import hashlib
import io
import json
import re
import subprocess
import sys
import tokenize
import tomllib
from pathlib import Path

SPDX_TAG = "SPDX-License-Identifier: Apache-2.0"
SCRUB_SPEC = {
    "src/agent_bus_mcp/poller.py": {
        "lines": (71, 960, 982),
        "comment_lines": frozenset({71, 960, 982}),
        "docstring_lines": frozenset(),
        "sha256": "b6937b2a74b0906adb8801f049f2f3ad3701d4d66ff076c33bd7249ad4ae8be9",
    },
    "tests/test_poller.py": {
        "lines": (458, 1199, 2313, 2348, 2386, 2463, 2472, 2492, 2505, 2521),
        "comment_lines": frozenset({458, 1199}),
        "docstring_lines": frozenset({2313, 2348, 2386, 2463, 2472, 2492, 2505, 2521}),
        "sha256": "2c9b79324ebf046599ce409434761ebd40752e652a82f7ae5ee9004fba6651c0",
    },
}
NOQA_RE = re.compile(r"#\s*noqa\b", re.IGNORECASE)
USES_RE = re.compile(r"^\s*-?\s*uses:\s*([^\s#]+)")
FULL_SHA_RE = re.compile(r"^[^@]+@[0-9a-f]{40}$")


def _git_bytes(repo: Path, *args: str) -> bytes:
    proc = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"git {' '.join(args)} failed (rc={proc.returncode})")
    return proc.stdout


def _tracked_files(repo: Path, rev: str) -> list[str]:
    raw = _git_bytes(repo, "ls-tree", "-rz", "--full-tree", "--name-only", rev)
    return sorted(p.decode("utf-8") for p in raw.split(b"\0") if p)


def _strip_docstrings(tree: ast.AST) -> ast.AST:
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.body and isinstance(node.body[0], ast.Expr):
                val = node.body[0].value
                if isinstance(val, ast.Constant) and isinstance(val.value, str):
                    val.value = ""
    return tree


def _docstring_line_set(blob: bytes) -> set[int]:
    lines: set[int] = set()
    tree = ast.parse(blob)
    for node in ast.walk(tree):
        if isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
            if node.body and isinstance(node.body[0], ast.Expr):
                val = node.body[0].value
                if isinstance(val, ast.Constant) and isinstance(val.value, str):
                    for ln in range(val.lineno, (val.end_lineno or val.lineno) + 1):
                        lines.add(ln)
    return lines


def _tokens_filtered(blob: bytes, exclude: set[int]) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    for tok in tokenize.tokenize(io.BytesIO(blob).readline):
        if tok.type in exclude:
            continue
        out.append((tok.type, tok.string))
    return out


def _check_one_scrub(repo: Path, base: str, head: str, rel: str, spec: dict) -> list[str]:
    errors: list[str] = []
    before = _git_bytes(repo, "show", f"{base}:{rel}")
    after = _git_bytes(repo, "show", f"{head}:{rel}")
    if hashlib.sha256(after).hexdigest() != spec["sha256"]:
        errors.append(f"{rel}: post-scrub SHA-256 mismatch")
    b_lines = before.splitlines(keepends=True)
    a_lines = after.splitlines(keepends=True)
    if len(b_lines) != len(a_lines):
        errors.append(f"{rel}: line count changed")
        return errors
    changed = [i + 1 for i, (x, y) in enumerate(zip(b_lines, a_lines, strict=True)) if x != y]
    if tuple(changed) != spec["lines"]:
        errors.append(f"{rel}: changed line set {changed} != {list(spec['lines'])}")
    for ln in changed:
        if a_lines[ln - 1].count(b"review") - b_lines[ln - 1].count(b"review") != 1:
            errors.append(f"{rel}:{ln}: expected exactly one replacement with 'review'")
    doc_lines = _docstring_line_set(after)
    tok_by_line = {
        tok.start[0]: tok.type
        for tok in tokenize.tokenize(io.BytesIO(after).readline)
        if tok.type in (tokenize.COMMENT, tokenize.STRING)
    }
    for ln in spec["comment_lines"]:
        if tok_by_line.get(ln) != tokenize.COMMENT:
            errors.append(f"{rel}:{ln}: expected COMMENT token")
    for ln in spec["docstring_lines"]:
        if ln not in doc_lines:
            errors.append(f"{rel}:{ln}: expected first-body docstring STRING token")
    ex = {tokenize.COMMENT, tokenize.STRING, tokenize.ENCODING}
    if _tokens_filtered(before, ex) != _tokens_filtered(after, ex):
        errors.append(f"{rel}: non-COMMENT/non-STRING token stream diverged")
    b_ast = ast.dump(_strip_docstrings(ast.parse(before)), include_attributes=False)
    a_ast = ast.dump(_strip_docstrings(ast.parse(after)), include_attributes=False)
    if b_ast != a_ast:
        errors.append(f"{rel}: executable AST diverged")
    return errors


def verify_scrub(repo: Path, base: str, head: str) -> list[str]:
    errors: list[str] = []
    diff_out = _git_bytes(repo, "diff", "--name-only", base, head).decode("utf-8")
    touched = sorted(line for line in diff_out.splitlines() if line)
    if touched != sorted(SCRUB_SPEC):
        errors.append(f"scrub touched unexpected files: {touched}")
    for rel, spec in SCRUB_SPEC.items():
        errors.extend(_check_one_scrub(repo, base, head, rel, spec))
    return errors


def verify_directives(repo: Path, rev: str, base: str | None = None) -> list[str]:
    errors: list[str] = []
    for rel in _tracked_files(repo, rev):
        if not rel.endswith(".py"):
            continue
        blob = _git_bytes(repo, "show", f"{rev}:{rel}")
        for tok in tokenize.tokenize(io.BytesIO(blob).readline):
            if tok.type == tokenize.COMMENT and NOQA_RE.search(tok.string):
                errors.append(f"{rel}:{tok.start[0]}: forbidden noqa directive")
        if base is not None:
            try:
                old_blob = _git_bytes(repo, "show", f"{base}:{rel}")
            except RuntimeError:
                continue
            if old_blob != blob:
                if ast.dump(ast.parse(old_blob), include_attributes=False) != ast.dump(
                    ast.parse(blob), include_attributes=False
                ):
                    errors.append(f"{rel}: directive cleanup altered AST")
                ex = {tokenize.COMMENT, tokenize.ENCODING}
                if _tokens_filtered(old_blob, ex) != _tokens_filtered(blob, ex):
                    errors.append(f"{rel}: directive cleanup altered non-comment tokens")
    pyproject = tomllib.loads(_git_bytes(repo, "show", f"{rev}:pyproject.toml").decode("utf-8"))
    ruff_lint = pyproject.get("tool", {}).get("ruff", {}).get("lint", {})
    if ruff_lint.get("per-file-ignores") or ruff_lint.get("ignore"):
        errors.append("pyproject.toml defines forbidden ruff ignore/per-file-ignores")
    return errors


def verify_spdx(repo: Path, rev: str) -> list[str]:
    errors: list[str] = []
    for rel in _tracked_files(repo, rev):
        if not rel.endswith(".py"):
            continue
        text = _git_bytes(repo, "show", f"{rev}:{rel}").decode("utf-8")
        if not any(SPDX_TAG in line for line in text.splitlines()[:3]):
            errors.append(f"{rel}: missing SPDX header in first 3 lines")
    return errors


def verify_action_pins(repo: Path, rev: str, lock_rel: str = "tools/toolchain.lock.json") -> list[str]:
    errors: list[str] = []
    lock_map: dict[str, str] = {}
    tracked = _tracked_files(repo, rev)
    if lock_rel in tracked:
        lock_data = json.loads(_git_bytes(repo, "show", f"{rev}:{lock_rel}").decode("utf-8"))
        lock_map = {k: str(v["commit"]) for k, v in lock_data.get("github_actions", {}).items()}
    for rel in tracked:
        if not rel.startswith(".github/workflows/") or not rel.endswith((".yml", ".yaml")):
            continue
        text = _git_bytes(repo, "show", f"{rev}:{rel}").decode("utf-8")
        for idx, line in enumerate(text.splitlines(), start=1):
            m = USES_RE.match(line)
            if not m:
                continue
            ref = m.group(1).strip("'\"")
            if ref.startswith("./"):
                errors.append(f"{rel}:{idx}: unpinned local/composite action ref")
                continue
            if not FULL_SHA_RE.match(ref):
                errors.append(f"{rel}:{idx}: action not pinned by 40-hex commit SHA: {ref}")
                continue
            action, sha = ref.rsplit("@", 1)
            if lock_map and lock_map.get(action) != sha:
                errors.append(f"{rel}:{idx}: action pin mismatch vs toolchain.lock.json: {action}")
    return errors


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Verify v0.3.0 repository hygiene controls.")
    parser.add_argument("--repo", default=".", help="Git repository root.")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_scrub = sub.add_parser("scrub")
    p_scrub.add_argument("--base", required=True)
    p_scrub.add_argument("--head", required=True)
    p_dir = sub.add_parser("directives")
    p_dir.add_argument("--rev", default="HEAD")
    p_dir.add_argument("--base", default=None)
    p_spdx = sub.add_parser("spdx")
    p_spdx.add_argument("--rev", default="HEAD")
    p_pins = sub.add_parser("action-pins")
    p_pins.add_argument("--rev", default="HEAD")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    repo = Path(args.repo).resolve()
    try:
        if args.cmd == "scrub":
            errors = verify_scrub(repo, args.base, args.head)
        elif args.cmd == "directives":
            errors = verify_directives(repo, args.rev, args.base)
        elif args.cmd == "spdx":
            errors = verify_spdx(repo, args.rev)
        else:
            errors = verify_action_pins(repo, args.rev)
    except Exception as exc:
        sys.stderr.write(f"verify_hygiene: {exc}\n")
        return 2
    print(json.dumps({"v": 1, "cmd": args.cmd, "ok": not errors, "error_count": len(errors), "errors": errors}))
    return 0 if not errors else 1


if __name__ == "__main__":
    raise SystemExit(main())
