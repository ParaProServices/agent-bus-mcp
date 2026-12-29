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
SPDX_LINE = "# " + SPDX_TAG
# The line-level directive and both file-level spellings (the ruff- and flake8-prefixed ones).
NOQA_RE = re.compile(r"#\s*(?:(?:ruff|flake8)\s*:\s*)?noqa\b", re.IGNORECASE)
# The key in every YAML spelling: block ("uses: x"), flow ("{uses: x}") and quoted ('"uses": x').
USES_KEY_RE = re.compile(r"""(?<![A-Za-z0-9_.-])(["']?)uses\1\s*:(?![^\s])""")
USES_VALUE_RE = re.compile(r"""\s*(?:"([^"]*)"|'([^']*)'|([^\s,}\]"']+))""")
USES_WORD_RE = re.compile(r"(?<![A-Za-z0-9_-])uses(?![A-Za-z0-9_-])")
YAML_INDIRECTION_RE = re.compile(
    r"(?:(?:^\s*-|:|[\[{,])\s+|^\s*)[&*][A-Za-z_][A-Za-z0-9_-]*(?:\s|[,}\]]|$)|(?:^|[\s{,])<<\s*:"
)
YAML_KEY_ESCAPE_RE = re.compile(r"\\[xuU0-7]")
FULL_SHA_RE = re.compile(r"^[^@]+@[0-9a-f]{40}$")
RUFF_CONFIG_NAMES = frozenset({"ruff.toml", ".ruff.toml"})
# These synthetic fixtures are bound to whole-file digests in privacy-allowlist.toml.
# Only these new style findings on the original bytes can be deferred. Remove the
# corresponding entry here and in pyproject.toml when a fixture is next reviewed.
FROZEN_FIXTURE_STYLES = {
    "tests/test_claude_code_plugin.py": (
        ["SIM105"],
        "7f8c087207287a9fda98527a49625addf59cfa6d1c6c10e0590de0be7eac69e8",
    ),
    "tests/test_poller.py": (
        ["SIM105", "SIM115"],
        "db2285ec86811ad8b73277863f68d11506e0727d97e39a2e1314a4da9cb8015b",
    ),
    "tests/test_v02_step1_auth_cli.py": (
        ["UP017"],
        "7209437082832ed3b07323be1af8016eaceee39ef4d6b69a4dd183cae6963afa",
    ),
}
RUFF_WEAKENING_KEYS = (
    "ignore",
    "extend-ignore",
    "per-file-ignores",
    "extend-per-file-ignores",
    "exclude",
    "extend-exclude",
    "extend",
)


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
        if (
            isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
            and node.body and isinstance(node.body[0], ast.Expr)
        ):
            val = node.body[0].value
            if isinstance(val, ast.Constant) and isinstance(val.value, str):
                val.value = ""
    return tree


def _docstring_line_set(blob: bytes) -> set[int]:
    lines: set[int] = set()
    tree = ast.parse(blob)
    for node in ast.walk(tree):
        if (
            isinstance(node, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
            and node.body and isinstance(node.body[0], ast.Expr)
        ):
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
    errors.extend(verify_ruff_config(repo, rev))
    return errors


def ruff_weakening(pyproject_text: str) -> list[str]:
    """Every key in a pyproject that silences a rule, skips a file or inherits another config."""
    ruff = tomllib.loads(pyproject_text).get("tool", {}).get("ruff", {})
    if not isinstance(ruff, dict):
        return ["tool.ruff"]
    lint = ruff.get("lint", {})
    found = [f"tool.ruff.{key}" for key in RUFF_WEAKENING_KEYS if key in ruff]
    if isinstance(lint, dict):
        found += [f"tool.ruff.lint.{key}" for key in RUFF_WEAKENING_KEYS if key in lint]
    return found


def _frozen_fixture_styles(repo: Path, rev: str, text: str) -> bool:
    ignores = tomllib.loads(text)["tool"]["ruff"]["lint"]["per-file-ignores"]
    if not isinstance(ignores, dict) or not ignores:
        return False
    for name, codes in ignores.items():
        expected = FROZEN_FIXTURE_STYLES.get(name)
        if expected is None or codes != expected[0]:
            return False
        try:
            blob = _git_bytes(repo, "show", f"{rev}:{name}")
        except RuntimeError:
            return False
        if hashlib.sha256(blob).hexdigest() != expected[1]:
            return False
    return True


def verify_ruff_config(repo: Path, rev: str) -> list[str]:
    """Require one root config. Only byte-pinned fixture styles can be ignored."""
    errors: list[str] = []
    for rel in _tracked_files(repo, rev):
        name = rel.rsplit("/", 1)[-1]
        if name in RUFF_CONFIG_NAMES:
            errors.append(f"{rel}: standalone ruff configuration file is forbidden")
        elif name == "pyproject.toml":
            text = _git_bytes(repo, "show", f"{rev}:{rel}").decode("utf-8")
            for key in ruff_weakening(text):
                if (
                    rel == "pyproject.toml"
                    and key == "tool.ruff.lint.per-file-ignores"
                    and _frozen_fixture_styles(repo, rev, text)
                ):
                    continue
                errors.append(f"{rel}: forbidden ruff setting {key}")
            if rel != "pyproject.toml" and "ruff" in tomllib.loads(text).get("tool", {}):
                errors.append(f"{rel}: nested ruff configuration is forbidden")
    return errors


def has_spdx_header(text: str) -> bool:
    """True when one of the first three lines is exactly the SPDX comment, nothing more."""
    return any(line.rstrip("\r") == SPDX_LINE for line in text.split("\n")[:3])


def verify_spdx(repo: Path, rev: str) -> list[str]:
    errors: list[str] = []
    for rel in _tracked_files(repo, rev):
        if not rel.endswith(".py"):
            continue
        text = _git_bytes(repo, "show", f"{rev}:{rel}").decode("utf-8")
        if not has_spdx_header(text):
            errors.append(f"{rel}: missing exact SPDX comment line in first 3 lines")
    return errors


def _strip_yaml_comment(line: str) -> str:
    quote = ""
    for index, char in enumerate(line):
        if quote:
            quote = "" if char == quote else quote
        elif char in "\"'":
            quote = char
        elif char == "#" and (index == 0 or line[index - 1].isspace()):
            return line[:index]
    return line


def workflow_uses(text: str) -> tuple[list[tuple[int, str]], list[str]]:
    """Every action reference in a workflow, and every line that could hide one.

    The lock holds no YAML parser, so this reads the key in each spelling YAML allows and
    refuses what it cannot read: a key with no inline value, an anchor, alias or merge key
    (which can splice a step in from elsewhere), an escaped key, and any appearance of the
    word that did not parse as a key. A refusal is an error, never a skip.
    """
    refs: list[tuple[int, str]] = []
    problems: list[str] = []
    for number, raw_line in enumerate(text.splitlines(), start=1):
        line = _strip_yaml_comment(raw_line)
        if YAML_INDIRECTION_RE.search(line):
            problems.append(f"{number}: YAML anchor, alias or merge key is not allowed in a workflow")
        parsed = 0
        for key in USES_KEY_RE.finditer(line):
            value = USES_VALUE_RE.match(line, key.end())
            if value is None:
                problems.append(f"{number}: uses key without an inline value")
            else:
                refs.append((number, next(group for group in value.groups() if group is not None)))
            parsed += 1
        if len(USES_WORD_RE.findall(line)) != parsed:
            problems.append(f"{number}: unparsed appearance of the uses key")
        if YAML_KEY_ESCAPE_RE.search(line) and ":" in line.split("\\", 1)[1]:
            problems.append(f"{number}: escaped text before a key separator")
    return refs, problems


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
        refs, problems = workflow_uses(text)
        errors.extend(f"{rel}:{problem}" for problem in problems)
        for idx, ref in refs:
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
    parser = argparse.ArgumentParser(description="Verify repository hygiene controls.")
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
