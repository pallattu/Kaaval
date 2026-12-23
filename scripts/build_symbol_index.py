#!/usr/bin/env python3
"""Build an offline KVSIM1 CVE-to-symbol and module mapping index (NK-1054).

Uses only the Python standard library (NK-962). Reads local OSV JSON files
and/or unified fix-commit diffs with zero network access.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any

MAGIC = "KVSIM1"
SCHEMA_VERSION = "1.0.0"

SYMBOL_PATTERNS = [
    re.compile(r"^\s*(?:export\s+default\s+function|export\s+async\s+function|export\s+function|async\s+function|function|export\s+class|class|export\s+const|export\s+let|export\s+var)\s+([A-Za-z_$][A-Za-z0-9_$]*)"),
    re.compile(r"^\s*(?:async\s+def|def)\s+([A-Za-z_][A-Za-z0-9_]*)"),
    re.compile(r"^\s*(?:pub\(crate\)\s+async\s+fn|pub\s+async\s+fn|pub\(crate\)\s+fn|pub\s+fn|async\s+fn|fn)\s+([A-Za-z_][A-Za-z0-9_]*)"),
    re.compile(r"^\s*func\s+(?:\([^)]*\)\s*)?([A-Za-z_][A-Za-z0-9_]*)"),
]


def escape_tsv(value: str) -> str:
    return (
        value.replace("\\", "\\\\")
        .replace("\t", "\\t")
        .replace("\n", "\\n")
        .replace("\r", "\\r")
    )


def is_test_path(path: str) -> bool:
    low = path.lower()
    return (
        low.startswith("tests/")
        or low.startswith("test/")
        or "/tests/" in low
        or "/__tests__/" in low
        or ".test." in low
        or ".spec." in low
        or "_test." in low
    )


def extract_symbol(line: str) -> str | None:
    for pat in SYMBOL_PATTERNS:
        m = pat.match(line)
        if m:
            return m.group(1)
    return None


def extract_from_osv(record: dict[str, Any]) -> list[dict[str, Any]]:
    adv_id = str(record.get("id") or "").strip()
    if not adv_id:
        raise ValueError("OSV record missing id")
    out: list[dict[str, Any]] = []
    for aff in record.get("affected") or []:
        pkg = aff.get("package") or {}
        eco = str(pkg.get("ecosystem") or "").strip()
        name = str(pkg.get("name") or "").strip()
        if not eco or not name:
            continue
        imports = ((aff.get("ecosystem_specific") or {}).get("imports")) or []
        if not imports:
            out.append(
                {
                    "advisory_id": adv_id,
                    "ecosystem": eco,
                    "package": name,
                    "granularity": "module_only",
                    "module_path": name,
                    "symbols": [],
                    "source": "osv_imports",
                }
            )
            continue
        for imp in imports:
            mod_path = str(imp.get("path") or name).strip() or name
            syms = sorted({str(s).strip() for s in (imp.get("symbols") or []) if str(s).strip()})
            out.append(
                {
                    "advisory_id": adv_id,
                    "ecosystem": eco,
                    "package": name,
                    "granularity": "function_symbol" if syms else "module_only",
                    "module_path": mod_path,
                    "symbols": syms,
                    "source": "osv_imports",
                }
            )
    return out


def extract_from_diff(advisory_id: str, ecosystem: str, package: str, diff_text: str) -> list[dict[str, Any]]:
    by_file: dict[str, set[str]] = {}
    current_file: str | None = None
    for raw in diff_text.splitlines():
        if raw.startswith("+++ b/"):
            p = raw[6:].strip()
            if not p or p == "/dev/null" or is_test_path(p):
                current_file = None
            else:
                current_file = p
                by_file.setdefault(p, set())
            continue
        if raw.startswith("+++ ") or raw.startswith("--- "):
            continue
        if current_file is None:
            continue
        if raw.startswith("@@ "):
            parts = raw.split("@@")
            if len(parts) >= 3:
                sym = extract_symbol(parts[2])
                if sym:
                    by_file[current_file].add(sym)
            continue
        if raw.startswith("+") or raw.startswith("-"):
            sym = extract_symbol(raw[1:])
            if sym:
                by_file[current_file].add(sym)

    out: list[dict[str, Any]] = []
    for mod_path in sorted(by_file):
        syms = sorted(by_file[mod_path])
        out.append(
            {
                "advisory_id": advisory_id,
                "ecosystem": ecosystem,
                "package": package,
                "granularity": "function_symbol" if syms else "module_only",
                "module_path": mod_path,
                "symbols": syms,
                "source": "fix_commit_diff",
            }
        )
    return out


def serialize_index(mappings: list[dict[str, Any]], generated_at_unix: int) -> str:
    lines = [
        MAGIC,
        f"schema={SCHEMA_VERSION}",
        f"generated_at_unix={generated_at_unix}",
    ]
    for m in mappings:
        syms = ",".join(m["symbols"]) if m["symbols"] else "-"
        lines.append(
            "\t".join(
                [
                    "map",
                    escape_tsv(m["advisory_id"]),
                    escape_tsv(m["ecosystem"]),
                    escape_tsv(m["package"]),
                    m["granularity"],
                    escape_tsv(m["module_path"]),
                    escape_tsv(syms),
                    m["source"],
                ]
            )
        )
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build offline KVSIM1 symbol mapping index.")
    parser.add_argument("--osv", action="append", default=[], help="Local OSV JSON file path.")
    parser.add_argument(
        "--diff",
        action="append",
        default=[],
        help="Unified diff input formatted as advisory:ecosystem:package:path.",
    )
    parser.add_argument("--out", required=True, help="Output KVSIM1 file path.")
    parser.add_argument("--generated-at-unix", type=int, default=int(time.time()))
    args = parser.parse_args(argv)

    mappings: list[dict[str, Any]] = []
    for osv_file in args.osv:
        data = json.loads(Path(osv_file).read_text(encoding="utf-8"))
        mappings.extend(extract_from_osv(data))

    for spec in args.diff:
        parts = spec.split(":", 3)
        if len(parts) != 4:
            print(f"Error: invalid --diff spec '{spec}' (expected adv:eco:pkg:path)", file=sys.stderr)
            return 2
        adv_id, eco, pkg, diff_path = parts
        diff_text = Path(diff_path).read_text(encoding="utf-8")
        mappings.extend(extract_from_diff(adv_id, eco, pkg, diff_text))

    encoded = serialize_index(mappings, args.generated_at_unix)
    out_path = Path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = out_path.with_name(out_path.name + ".tmp")
    tmp_path.write_text(encoded, encoding="utf-8", newline="\n")
    os.replace(tmp_path, out_path)

    digest = hashlib.sha256(encoded.encode("utf-8")).hexdigest()
    sha_path = out_path.with_name(out_path.name + ".sha256")
    sha_path.write_text(f"{digest}  {out_path.name}\n", encoding="utf-8", newline="\n")
    print(f"Wrote {len(mappings)} symbol mapping(s) to {out_path} (sha256={digest[:12]}...)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
