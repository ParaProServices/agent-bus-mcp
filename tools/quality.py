# SPDX-License-Identifier: Apache-2.0
"""Isolated Ruff C901, directive/SPDX, and two-pass Vulture 2.16 quality gate."""

from __future__ import annotations

import argparse
import ast
import hashlib
import io
import json
import re
import subprocess
import sys
import tempfile
import tokenize
from collections import Counter
from datetime import date
from pathlib import Path

SPDX_TAG = "SPDX-License-Identifier: Apache-2.0"
NOQA_RE = re.compile(r"#\s*noqa\b", re.IGNORECASE)
C901_MSG_RE = re.compile(r"`([^`]+)` is too complex \((\d+) > (\d+)\)")
VULTURE_RE = re.compile(r"^(.+?):(\d+):\s+unused\s+([a-z ]+?)\s+'([^']+)'\s+\((\d+)% confidence\)$")
DEFAULT_MAX_C901 = 35
BASELINE_C901_CEILINGS: dict[tuple[str, str], int] = {
    ("src/agent_bus_mcp/auth_admin.py", "_validate_and_mint"): 36,
    ("src/agent_bus_mcp/auth_server.py", "AuthKeyStore._parse_entries"): 51,
    ("src/agent_bus_mcp/auth_server.py", "AuthenticatedBusInstance._build_mcp"): 325,
    ("src/agent_bus_mcp/auth_server.py", "AuthenticatedBusInstance._build_mcp.send_message"): 39,
    ("src/agent_bus_mcp/auth_server.py", "AuthenticatedBusInstance._build_mcp.read_inbox"): 55,
    ("src/agent_bus_mcp/poller.py", "poll_once"): 37,
    ("src/agent_bus_mcp/poller.py", "main"): 36,
}

FindingKey = tuple[str, str, str, int, str]


def _load_whitelist_module(
    path: Path,
) -> tuple[tuple[FindingKey, ...], tuple[dict[str, object], ...]]:
    tree = ast.parse(path.read_text(encoding="utf-8", errors="strict"))
    baseline: tuple[FindingKey, ...] = ()
    dispositions: tuple[dict[str, object], ...] = ()
    for node in tree.body:
        target_name: str | None = None
        value_node: ast.AST | None = None
        if (
            isinstance(node, ast.Assign)
            and len(node.targets) == 1
            and isinstance(node.targets[0], ast.Name)
        ):
            target_name, value_node = node.targets[0].id, node.value
        elif (
            isinstance(node, ast.AnnAssign)
            and isinstance(node.target, ast.Name)
            and node.value is not None
        ):
            target_name, value_node = node.target.id, node.value
        if target_name == "BASELINE_LEDGER" and value_node is not None:
            baseline = tuple(ast.literal_eval(value_node))
        elif target_name == "DISPOSITIONS" and value_node is not None:
            dispositions = tuple(ast.literal_eval(value_node))
    return baseline, dispositions


def _discover_python_files(root: Path, use_git: bool) -> list[str]:
    if use_git:
        proc = subprocess.run(
            ["git", "-C", str(root), "ls-files", "-z"],
            capture_output=True,
            check=False,
        )
        if proc.returncode == 0:
            files = [p.decode("utf-8") for p in proc.stdout.split(b"\0") if p]
            return sorted(p for p in files if p.endswith(".py"))
    out: list[str] = []
    for top in ("src", "plugins", "tests", "tools"):
        base = root / top
        if not base.is_dir():
            continue
        for p in base.rglob("*.py"):
            out.append(p.relative_to(root).as_posix())
    return sorted(out)


def _find_stmt_at(body: list[ast.stmt], lineno: int) -> ast.stmt | None:
    for stmt in body:
        decs = getattr(stmt, "decorator_list", [])
        start = min([stmt.lineno] + [d.lineno for d in decs])
        end = stmt.end_lineno or stmt.lineno
        if start <= lineno <= end:
            return stmt
    return None


def _enclosing_chain(tree: ast.AST, lineno: int) -> list[ast.AST]:
    best: list[ast.AST] = []

    def walk(node: ast.AST, chain: list[ast.AST]) -> None:
        nonlocal best
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                start = min([child.lineno] + [d.lineno for d in child.decorator_list])
                end = child.end_lineno or child.lineno
                if start <= lineno <= end:
                    nxt = [*chain, child]
                    if len(nxt) >= len(best):
                        best = nxt
                    walk(child, nxt)
            else:
                walk(child, chain)

    walk(tree, [])
    return best


def resolve_qualname_and_fragment(src_bytes: bytes, lineno: int, symbol: str) -> tuple[str, str]:
    text = src_bytes.decode("utf-8", errors="strict").replace("\r\n", "\n")
    lines = text.splitlines(keepends=True)
    tree = ast.parse(text)
    chain = _enclosing_chain(tree, lineno)
    names = [getattr(n, "name", "") for n in chain]
    if names and names[-1] == symbol:
        qual = ".".join(names)
    elif names:
        qual = ".".join([*names, symbol])
    else:
        qual = symbol
    node_for_slice: ast.AST | None = None
    if chain:
        target = chain[-1]
        if isinstance(target, ast.ClassDef) and target.name != symbol:
            node_for_slice = _find_stmt_at(target.body, lineno) or target
        else:
            node_for_slice = target
    else:
        node_for_slice = _find_stmt_at(tree.body, lineno)
    if node_for_slice is not None:
        decs = getattr(node_for_slice, "decorator_list", [])
        start = min([getattr(node_for_slice, "lineno", lineno)] + [d.lineno for d in decs])
        end = getattr(node_for_slice, "end_lineno", None) or start
        frag = "".join(lines[start - 1 : end])
    else:
        frag = lines[lineno - 1]
    if not frag.endswith("\n"):
        frag += "\n"
    return qual, hashlib.sha256(frag.encode("utf-8")).hexdigest()


def check_noqa_and_spdx(root: Path, rel_paths: list[str]) -> list[str]:
    errors: list[str] = []
    for rel in rel_paths:
        raw = (root / rel).read_bytes()
        text = raw.decode("utf-8", errors="strict")
        if not any(SPDX_TAG in line for line in text.splitlines()[:3]):
            errors.append(f"spdx:{rel}: missing Apache-2.0 SPDX header in lines 1-3")
        for tok in tokenize.tokenize(io.BytesIO(raw).readline):
            if tok.type == tokenize.COMMENT and NOQA_RE.search(tok.string):
                errors.append(f"noqa:{rel}:{tok.start[0]}: forbidden inline noqa directive")
    return errors


def check_ruff_configured(root: Path, targets: list[str]) -> list[str]:
    existing = [t for t in targets if (root / t).exists()]
    if not existing:
        return []
    proc = subprocess.run(
        [sys.executable, "-m", "ruff", "check", "--no-cache", *existing],
        cwd=str(root),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode == 0:
        return []
    return [f"ruff:{line}" for line in proc.stdout.splitlines() if line.strip()] or [
        f"ruff:exit={proc.returncode}"
    ]


def check_c901_isolated(
    root: Path,
    rel_paths: list[str],
    *,
    max_complexity: int = DEFAULT_MAX_C901,
    ceilings: dict[tuple[str, str], int] | None = None,
) -> list[str]:
    if not rel_paths:
        return ["c901: no python files enumerated"]
    limits = BASELINE_C901_CEILINGS if ceilings is None else ceilings
    abs_paths = [str((root / rel).resolve()) for rel in rel_paths]
    with tempfile.TemporaryDirectory(prefix="abm_c901_") as empty_dir:
        proc = subprocess.run(
            [
                sys.executable,
                "-m",
                "ruff",
                "check",
                "--no-cache",
                "--isolated",
                "--ignore-noqa",
                "--no-respect-gitignore",
                "--select",
                "C901",
                "--config",
                f"lint.mccabe.max-complexity={max_complexity}",
                "--output-format",
                "json",
                *abs_paths,
            ],
            cwd=empty_dir,
            capture_output=True,
            text=True,
            check=False,
        )
    if proc.returncode not in (0, 1):
        return [f"c901: ruff exited {proc.returncode}: {proc.stderr.strip()}"]
    items = json.loads(proc.stdout or "[]")
    errors: list[str] = []
    for item in items:
        rel = Path(item["filename"]).resolve().relative_to(root.resolve()).as_posix()
        lineno = int(item["location"]["row"])
        m = C901_MSG_RE.search(item.get("message", ""))
        if not m:
            errors.append(f"c901:{rel}:{lineno}: unparsed complexity message")
            continue
        sym, score = m.group(1), int(m.group(2))
        qual, _ = resolve_qualname_and_fragment((root / rel).read_bytes(), lineno, sym)
        allowed = limits.get((rel, qual))
        if allowed is None:
            errors.append(f"c901:{rel}:{qual}: complexity {score} > {max_complexity}")
        elif score > allowed:
            errors.append(f"c901:{rel}:{qual}: complexity {score} exceeds ceiling {allowed}")
    return errors


def _run_vulture_raw(root: Path, targets: list[str]) -> list[FindingKey]:
    if not targets:
        return []
    proc = subprocess.run(
        [sys.executable, "-m", "vulture", "--min-confidence", "60", *targets],
        cwd=str(root),
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode not in (0, 3):
        raise RuntimeError(f"vulture exited {proc.returncode}: {proc.stderr.strip()}")
    findings: list[FindingKey] = []
    for line in proc.stdout.splitlines():
        m = VULTURE_RE.match(line.strip())
        if not m:
            continue
        rel = m.group(1).replace("\\", "/")
        ln = int(m.group(2))
        kind = m.group(3)
        sym = m.group(4)
        conf = int(m.group(5))
        qual, frag_sha = resolve_qualname_and_fragment((root / rel).read_bytes(), ln, sym)
        findings.append((rel, kind, qual, conf, frag_sha))
    return findings


def _validate_dispositions(
    dispositions: tuple[dict[str, object], ...],
    today_iso: str,
) -> tuple[Counter[FindingKey], list[str]]:
    errors: list[str] = []
    expected: Counter[FindingKey] = Counter()
    today = date.fromisoformat(today_iso)
    req_fields = {
        "rel_path",
        "kind",
        "qualname",
        "confidence",
        "source_fragment_sha256",
        "owner",
        "reason",
        "dynamic_consumer",
        "live_test_id",
        "expiry",
    }
    for idx, row in enumerate(dispositions):
        missing = req_fields - set(row)
        if missing:
            errors.append(f"vulture:disposition[{idx}] missing fields {sorted(missing)}")
            continue
        exp = date.fromisoformat(str(row["expiry"]))
        if exp < today:
            errors.append(f"vulture:disposition[{idx}] expired on {exp.isoformat()}")
            continue
        key: FindingKey = (
            str(row["rel_path"]),
            str(row["kind"]),
            str(row["qualname"]),
            int(str(row["confidence"])),
            str(row["source_fragment_sha256"]),
        )
        expected[key] += 1
    return expected, errors


def check_vulture_two_pass(
    root: Path,
    whitelist_path: Path,
    *,
    shipped_files: list[str],
    today_iso: str,
) -> list[str]:
    baseline, dispositions = _load_whitelist_module(whitelist_path)
    disp_counts, errors = _validate_dispositions(dispositions, today_iso)
    if not shipped_files:
        return [*errors, "vulture: no shipped production files enumerated"]
    src_files = [f for f in shipped_files if f.startswith("src/")]
    plugin_files = [f for f in shipped_files if f.startswith("plugins/")]
    all_prod = sorted(src_files + plugin_files)
    if not all_prod:
        return [*errors, "vulture: empty src/plugins scope"]
    # Pass 1: unwhitelisted raw scan over explicit shipped paths
    pass1 = Counter(_run_vulture_raw(root, all_prod))
    allowed = Counter(baseline) + disp_counts
    for key, count in pass1.items():
        if count > allowed.get(key, 0):
            errors.append(
                f"vulture:pass1 unexpected finding {key[0]}:{key[2]} ({key[1]}, frag={key[4][:12]})"
            )
    # Pass 2: whitelisted scan (whitelist file itself is policy input, not shipped code)
    wl_arg = whitelist_path.resolve().relative_to(root.resolve()).as_posix()
    pass2 = Counter(f for f in _run_vulture_raw(root, [*all_prod, wl_arg]) if f[0] != wl_arg)
    removed = pass1 - pass2
    if removed != disp_counts:
        errors.append("vulture:pass2 whitelist removals do not match approved DISPOSITIONS")
    base_counts = Counter(baseline)
    for key, count in pass2.items():
        if count > base_counts.get(key, 0):
            errors.append(f"vulture:pass2 unapproved finding {key[0]}:{key[2]} ({key[1]})")
    if sum(pass2.values()) > len(baseline):
        errors.append(f"vulture:pass2 total {sum(pass2.values())} exceeds baseline {len(baseline)}")
    return errors


def run_quality_gate(
    root: Path,
    *,
    whitelist_path: Path | None = None,
    use_git: bool = True,
    max_complexity: int = DEFAULT_MAX_C901,
    today_iso: str | None = None,
    run_configured_ruff: bool = True,
) -> dict[str, object]:
    wl = whitelist_path or (root / "tools" / "vulture_whitelist.py")
    today = today_iso or date.today().isoformat()
    py_files = _discover_python_files(root, use_git=use_git)
    errors: list[str] = []
    errors.extend(check_noqa_and_spdx(root, py_files))
    if run_configured_ruff:
        errors.extend(check_ruff_configured(root, ["src", "tests", "plugins", "tools"]))
    errors.extend(check_c901_isolated(root, py_files, max_complexity=max_complexity))
    shipped = [f for f in py_files if f.startswith(("src/", "plugins/"))]
    errors.extend(check_vulture_two_pass(root, wl, shipped_files=shipped, today_iso=today))
    return {
        "v": 1,
        "ok": not errors,
        "python_files": len(py_files),
        "shipped_files": len(shipped),
        "error_count": len(errors),
        "errors": errors,
    }


def _parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run v0.3.0 Ruff C901 + two-pass Vulture quality gate."
    )
    parser.add_argument("--root", default=".", help="Repository root directory.")
    parser.add_argument("--whitelist", default=None, help="Path to vulture_whitelist.py.")
    parser.add_argument("--max-c901", type=int, default=DEFAULT_MAX_C901)
    parser.add_argument("--today", default=None, help="Override ISO date for disposition expiry.")
    parser.add_argument("--no-git", action="store_true", help="Enumerate files from filesystem.")
    parser.add_argument("--skip-configured-ruff", action="store_true")
    parser.add_argument("--rev")
    parser.add_argument("--mode", choices=("public", "protected"))
    parser.add_argument("--policy", type=Path)
    return parser.parse_args(argv)


def verify_policy(root, policy):
    for name in ("vulture_whitelist.py", "privacy-rules.toml"):
        expected = policy / name
        if not expected.exists():
            expected = policy / "tools" / name
        if expected.read_bytes() != (root / "tools" / name).read_bytes():
            raise ValueError("unapproved policy: " + name)


def _check_revision(args, root):
    if args.mode or args.rev:
        if (
            args.no_git
            or args.whitelist
            or args.skip_configured_ruff
            or args.max_c901 != 35
            or args.today
        ):
            raise ValueError("gate mode must use tracked policy and defaults")

        def git(*flags):
            return subprocess.check_output(["git", "-C", str(root), *flags])

        rev = git(
            "rev-parse", "--verify", "--end-of-options", (args.rev or "HEAD") + "^{commit}"
        ).strip()
        if rev != git("rev-parse", "HEAD").strip() or git("diff", "--name-only", "HEAD", "--"):
            raise ValueError("gate requires a clean checkout of the requested revision")
        git("ls-files", "--error-unmatch", "tools/vulture_whitelist.py", "tools/privacy-rules.toml")
        if args.mode == "protected":
            if args.policy is None:
                raise ValueError("protected policy required")
            verify_policy(root, args.policy)
        elif args.policy:
            raise ValueError("policy requires protected mode")


def main(argv: list[str] | None = None) -> int:
    args = _parse_args(argv)
    root = Path(args.root).resolve()
    wl = Path(args.whitelist).resolve() if args.whitelist else None
    try:
        _check_revision(args, root)
        res = run_quality_gate(
            root,
            whitelist_path=wl,
            use_git=not args.no_git,
            max_complexity=args.max_c901,
            today_iso=args.today,
            run_configured_ruff=not args.skip_configured_ruff,
        )
    except Exception as exc:
        print(json.dumps({"v": 1, "ok": False, "error": str(exc)}))
        return 2
    print(json.dumps(res))
    return 0 if res["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
