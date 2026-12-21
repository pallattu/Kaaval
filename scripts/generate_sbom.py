#!/usr/bin/env python3
"""Generate a CycloneDX 1.5 JSON SBOM and check dependency licenses (NK-501).

Uses Python stdlib only (zero third-party dependencies, per NK-962).
Reads `cargo metadata --locked --format-version 1` from stdin or subprocess.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import subprocess
import sys
from pathlib import Path

ALLOWED_LICENSE_TOKENS = {
    "Apache-2.0",
    "MIT",
    "BSD-2-Clause",
    "BSD-3-Clause",
    "ISC",
    "MPL-2.0",
    "Unicode-3.0",
    "Unicode-DFS-2016",
    "Zlib",
    "CC0-1.0",
    "0BSD",
    "BSL-1.0",
    "Unlicense",
}


def license_is_allowed(expr: str | None) -> bool:
    if not expr:
        return True
    # Split permissive OR / legacy slash expressions: accept if any branch is explicitly allowed.
    normalized = expr.replace("/", " OR ")
    for branch in normalized.split(" OR "):
        cleaned = branch.strip().strip("()")
        parts = [p.strip().strip("()") for p in cleaned.split(" AND ")]
        if all(p in ALLOWED_LICENSE_TOKENS or p == "OpenSSL" for p in parts):
            return True
    return False


def build_cyclonedx(metadata: dict) -> tuple[dict, list[str]]:
    packages = metadata.get("packages", [])
    components = []
    disallowed = []
    for pkg in sorted(packages, key=lambda p: (p["name"], p["version"])):
        lic = pkg.get("license")
        if not license_is_allowed(lic):
            disallowed.append(f"{pkg['name']} {pkg['version']} ({lic})")
        comp = {
            "type": "library",
            "name": pkg["name"],
            "version": pkg["version"],
            "purl": f"pkg:cargo/{pkg['name']}@{pkg['version']}",
        }
        if lic:
            comp["licenses"] = [{"expression": lic}]
        components.append(comp)

    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "component": {"type": "application", "name": "kaaval"},
        },
        "components": components,
    }
    return sbom, disallowed


def check_sbom_advisories(sbom: dict, catalog: dict) -> list[dict]:
    """Match CycloneDX Cargo components against a local advisories catalog (NK-501)."""
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import ingest_radar  # noqa: E402

    findings: list[dict] = []
    for comp in sbom.get("components", []):
        name = str(comp.get("name", "")).strip()
        ver = str(comp.get("version", "")).strip()
        if not name or not ver:
            continue
        for hit in ingest_radar.match_package_version(
            catalog.get("advisories", []), "crates.io", name, ver
        ):
            findings.append(hit)
    return findings


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate CycloneDX SBOM and check licenses.")
    parser.add_argument("--out", type=Path, help="Output CycloneDX JSON path.")
    parser.add_argument("--check-licenses", action="store_true")
    parser.add_argument("--advisories", type=Path, help="Optional local advisories.json for automated review (NK-501).")
    args = parser.parse_args()

    raw = subprocess.check_output(
        ["cargo", "metadata", "--locked", "--format-version", "1"], text=True
    )
    metadata = json.loads(raw)
    sbom, disallowed = build_cyclonedx(metadata)

    if args.out:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(sbom, indent=2) + "\n", encoding="utf-8")
        print(f"Wrote SBOM with {len(sbom['components'])} components to {args.out}")
    else:
        print(f"Checked {len(sbom['components'])} components.")

    if args.check_licenses and disallowed:
        print("Disallowed or unrecognized licenses:", file=sys.stderr)
        for item in disallowed:
            print(f"  - {item}", file=sys.stderr)
        return 1
    if args.advisories:
        catalog = json.loads(args.advisories.read_text(encoding="utf-8"))
        findings = check_sbom_advisories(sbom, catalog)
        if findings:
            print("Advisory matches found:", file=sys.stderr)
            for hit in findings:
                print(
                    f"  - {hit['package']} {hit['version']}: {hit['id']} (fix={hit['fixedVersion']})",
                    file=sys.stderr,
                )
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
