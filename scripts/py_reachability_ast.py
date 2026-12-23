#!/usr/bin/env python3
"""Offline Python AST static reachability analyzer (NK-1056).

Uses only the Python standard library `ast` module (NK-962). Zero network calls.
Classifies target PyPI package/symbol pairs as:
- reachable
- potentially_reachable
- not_reachable_or_dev_only
"""

from __future__ import annotations

import argparse
import ast
import json
import sys
from collections import deque
from pathlib import Path
from typing import Any


def norm_pkg(name: str) -> str:
    return name.strip().lower().replace("-", "_").replace(".", "_")


def discover_entrypoints(root: Path) -> list[Path]:
    for rel in ("src/main.py", "src/app.py", "main.py", "app.py", "__main__.py"):
        cand = root / rel
        if cand.is_file():
            return [cand]
    return []


def resolve_local(root: Path, current: Path, level: int, module: str | None) -> Path | None:
    if level > 0:
        base = current.parent
        for _ in range(level - 1):
            base = base.parent
    else:
        base = root
    if not module:
        return None
    rel = Path(*module.split("."))
    f = base / rel.with_suffix(".py")
    if f.is_file():
        return f.resolve()
    init = base / rel / "__init__.py"
    if init.is_file():
        return init.resolve()
    return None


def analyze_file_ast(path: Path) -> dict[str, Any]:
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    imports: list[dict[str, Any]] = []
    calls: list[tuple[str, int]] = []
    dynamics: list[dict[str, Any]] = []

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                imports.append(
                    {
                        "line": node.lineno,
                        "module": alias.name,
                        "level": 0,
                        "names": [],
                        "module_aliases": [local],
                    }
                )
        elif isinstance(node, ast.ImportFrom):
            pairs = [(a.asname or a.name, a.name) for a in node.names]
            imports.append(
                {
                    "line": node.lineno,
                    "module": node.module or "",
                    "level": node.level,
                    "names": pairs,
                    "module_aliases": [],
                }
            )
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name):
                calls.append((node.func.id, node.lineno))
                if node.func.id in ("eval", "exec", "__import__"):
                    dynamics.append({"line": node.lineno, "kind": f"{node.func.id}()", "target": None})
                elif node.func.id == "getattr" and len(node.args) >= 2:
                    if not (isinstance(node.args[1], ast.Constant) and isinstance(node.args[1].value, str)):
                        tgt = node.args[0].id if isinstance(node.args[0], ast.Name) else None
                        dynamics.append({"line": node.lineno, "kind": "dynamic getattr()", "target": tgt})
            elif isinstance(node.func, ast.Attribute):
                if isinstance(node.func.value, ast.Name):
                    qualified = f"{node.func.value.id}.{node.func.attr}"
                    calls.append((qualified, node.lineno))
                    if qualified == "importlib.import_module":
                        dynamics.append(
                            {"line": node.lineno, "kind": "importlib.import_module()", "target": None}
                        )
    return {"imports": imports, "calls": calls, "dynamics": dynamics}


def analyze_project(
    root: Path,
    targets: list[dict[str, Any]],
    entrypoints: list[Path] | None = None,
) -> dict[str, Any]:
    root = root.resolve()
    entries = [p.resolve() for p in (entrypoints or discover_entrypoints(root)) if p.is_file()]
    parsed: dict[Path, dict[str, Any]] = {}
    parent: dict[Path, tuple[Path, int, str] | None] = {}
    q: deque[Path] = deque()

    for e in entries:
        parent[e] = None
        q.append(e)

    while q and len(parsed) < 2000:
        cur = q.popleft()
        info = analyze_file_ast(cur)
        parsed[cur] = info
        for imp in info["imports"]:
            tgt = resolve_local(root, cur, imp["level"], imp["module"])
            if tgt and tgt not in parent:
                sym = imp["names"][0][1] if imp["names"] else imp["module"]
                parent[tgt] = (cur, imp["line"], sym)
                q.append(tgt)

    def prefix(file_path: Path) -> list[str]:
        rev: list[str] = []
        cur: Path | None = file_path
        while cur is not None and len(rev) < 64:
            edge = parent.get(cur)
            if edge is None:
                break
            p, line, sym = edge
            rev.append(f"{p.relative_to(root).as_posix()}:{line} ({sym})")
            cur = p
        rev.reverse()
        return rev

    global_dyn = None
    for fpath, info in parsed.items():
        for d in info["dynamics"]:
            if d["target"] is None:
                global_dyn = (fpath, d)
                break
        if global_dyn:
            break

    results: list[dict[str, Any]] = []
    for t in targets:
        pkg = str(t["package"])
        norm_t = norm_pkg(pkg)
        syms = set(t.get("symbols") or [])
        dev_only = bool(t.get("dev_only", False))
        status = "not_reachable_or_dev_only"
        chain: list[str] = []
        reason = "Dev-only package." if dev_only else "Not imported from entrypoints."

        for fpath, info in parsed.items():
            rel = fpath.relative_to(root).as_posix()
            for imp in info["imports"]:
                if imp["level"] > 0:
                    continue
                mod_root = imp["module"].split(".")[0]
                if norm_pkg(mod_root) != norm_t:
                    continue
                for alias in imp["module_aliases"]:
                    for d in info["dynamics"]:
                        if d["target"] == alias and status != "reachable":
                            status = "potentially_reachable"
                            chain = prefix(fpath) + [f"{rel}:{d['line']} ({d['kind']})"]
                            reason = f"Dynamic getattr() on '{alias}' prevents static proof."
                if not syms:
                    status = "reachable"
                    chain = prefix(fpath) + [f"{rel}:{imp['line']} ({pkg})"]
                    reason = "Module-level import from entrypoint."
                    break
                for local, orig in imp["names"]:
                    if orig == "*" and status != "reachable":
                        status = "potentially_reachable"
                        chain = prefix(fpath) + [f"{rel}:{imp['line']} ({pkg}.*)"]
                        reason = "Wildcard import prevents symbol-level exclusion."
                    elif orig in syms:
                        call_line = next((ln for nm, ln in info["calls"] if nm == local), imp["line"])
                        status = "reachable"
                        chain = prefix(fpath) + [f"{rel}:{call_line} ({pkg}.{orig})"]
                        reason = f"Vulnerable symbol '{orig}' is statically reachable."
                        break
                if status == "reachable":
                    break
                for alias in imp["module_aliases"]:
                    for s in syms:
                        qual = f"{alias}.{s}"
                        call_line = next((ln for nm, ln in info["calls"] if nm == qual), None)
                        if call_line is not None:
                            status = "reachable"
                            chain = prefix(fpath) + [f"{rel}:{call_line} ({pkg}.{s})"]
                            reason = f"Vulnerable symbol '{s}' called via '{alias}'."
                            break
                    if status == "reachable":
                        break
            if status == "reachable":
                break

        if status == "not_reachable_or_dev_only" and global_dyn is not None:
            df, d = global_dyn
            status = "potentially_reachable"
            chain = prefix(df) + [f"{df.relative_to(root).as_posix()}:{d['line']} ({d['kind']})"]
            reason = f"Uncertain path due to {d['kind']} in reachable code."

        results.append(
            {
                "advisory_id": t.get("advisory_id", ""),
                "package": pkg,
                "status": status,
                "chain": " -> ".join(chain),
                "reason": reason,
            }
        )

    return {"files_analyzed": len(parsed), "results": results}


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Offline Python AST reachability analyzer.")
    parser.add_argument("--root", required=True, help="Project root directory.")
    parser.add_argument("--targets", required=True, help="JSON file describing advisory targets.")
    args = parser.parse_args(argv)
    targets = json.loads(Path(args.targets).read_text(encoding="utf-8"))
    report = analyze_project(Path(args.root), targets)
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
