#!/usr/bin/env python3
"""Offline CI advisory summary generator (NK-997).

Compares a local requirements/package list against a local advisories.json
snapshot without uploading any files or dependencies. Stdlib Python only.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def parse_packages(raw: str) -> list[tuple[str, str]]:
    pkgs: list[tuple[str, str]] = []
    for line in raw.splitlines():
        clean = line.strip()
        if not clean or clean.startswith("#"):
            continue
        if "==" in clean:
            name, ver = clean.split("==", 1)
            pkgs.append((name.strip(), ver.strip()))
        elif "@" in clean and not clean.startswith("@"):
            name, ver = clean.split("@", 1)
            pkgs.append((name.strip(), ver.strip()))
        else:
            pkgs.append((clean, ""))
    return pkgs


def summarize(catalog: dict, packages: list[tuple[str, str]]) -> dict:
    active = [a for a in catalog.get("advisories", []) if a.get("status") == "active"]
    findings = []
    for name, ver in packages:
        low = name.lower()
        for adv in active:
            pkg = adv.get("package", "").lower()
            if pkg == low or pkg.endswith(f":{low}"):
                findings.append(
                    {
                        "package": name,
                        "version": ver or None,
                        "advisory": adv["id"],
                        "kind": adv["kind"],
                        "severity": adv["severity"],
                        "fixedVersion": adv.get("fixedVersion"),
                    }
                )
    return {
        "catalogMode": catalog.get("catalogMode"),
        "checkedPackages": len(packages),
        "findingCount": len(findings),
        "findings": findings,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Summarize local package matches against Kaaval advisories.")
    parser.add_argument("--catalog", type=Path, required=True)
    parser.add_argument("--packages", type=Path, required=True)
    args = parser.parse_args()

    catalog = json.loads(args.catalog.read_text(encoding="utf-8"))
    packages = parse_packages(args.packages.read_text(encoding="utf-8"))
    report = summarize(catalog, packages)
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
