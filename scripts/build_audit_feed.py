#!/usr/bin/env python3
"""Build a local kaaval-audit-feed-v1 offline bundle from advisories.json (NK-1052).

Uses only the Python standard library (NK-962). Never makes network requests and
never reads repository source code.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any

FEED_BUNDLE_FORMAT = "kaaval-audit-feed-v1"
FEED_SCHEMA_VERSION = "1.0.0"
DEFAULT_STALE_AFTER_SECS = 7 * 86_400
DEFAULT_EXPIRES_IN_SECS = 14 * 86_400
HEADER = (
    "id\taliases\tkind\tseverity\tecosystem\tpackage\taffected_versions\t"
    "fixed_version\tkev\tkev_date_added\tepss_score\tepss_percentile\tepss_date\t"
    "sources\tstatus\tsummary\n"
)


def escape_tsv(value: str) -> str:
    return (
        value.replace("\\", "\\\\")
        .replace("\t", "\\t")
        .replace("\n", "\\n")
        .replace("\r", "\\r")
    )


def opt_tsv(value: Any) -> str:
    if value is None:
        return "-"
    s = str(value).strip()
    return escape_tsv(s) if s else "-"


def opt_float_tsv(value: Any) -> str:
    if value is None:
        return "-"
    try:
        num = float(value)
    except (TypeError, ValueError):
        return "-"
    if not (0.0 <= num <= 1.0):
        return "-"
    return f"{num:.6f}"


def parse_iso_unix(raw: str | None) -> int:
    if not raw:
        return int(dt.datetime.now(dt.timezone.utc).timestamp())
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed = dt.datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return int(parsed.timestamp())


def normalize_kind(adv: dict[str, Any]) -> str:
    adv_id = str(adv.get("id") or "").strip()
    raw = str(adv.get("kind") or "vulnerability").strip().lower()
    if adv_id.startswith("MAL-") or raw in ("malicious_package", "malicious", "mal"):
        return "malicious_package"
    if raw in ("ai_security", "ai", "mcp"):
        return "ai_security"
    if bool(adv.get("kev")) or raw in ("known_exploited", "kev"):
        return "known_exploited"
    return "vulnerability"


def normalize_severity(raw: Any) -> str:
    val = str(raw or "unknown").strip().lower()
    if val == "moderate":
        return "medium"
    if val in ("critical", "high", "medium", "low", "unknown"):
        return val
    return "unknown"


def build_bundle(
    catalog: dict[str, Any],
    *,
    stale_after_secs: int = DEFAULT_STALE_AFTER_SECS,
    expires_in_secs: int = DEFAULT_EXPIRES_IN_SECS,
) -> tuple[dict[str, Any], str]:
    rows = [HEADER]
    count = 0
    for adv in catalog.get("advisories") or []:
        adv_id = str(adv.get("id") or "").strip()
        ecosystem = str(adv.get("ecosystem") or "generic").strip() or "generic"
        package = str(adv.get("package") or adv.get("technology") or adv_id).strip()
        if not adv_id or not package:
            continue
        aliases = ",".join(str(x).strip() for x in (adv.get("aliases") or []) if str(x).strip())
        affected = ",".join(
            str(x).strip() for x in (adv.get("affectedVersions") or []) if str(x).strip()
        )
        sources = ",".join(str(x).strip() for x in (adv.get("sources") or []) if str(x).strip())
        epss = adv.get("epss") if isinstance(adv.get("epss"), dict) else {}
        status_raw = str(adv.get("status") or "active").strip().lower()
        status = "withdrawn" if status_raw in ("withdrawn", "retracted") else "active"
        kev = bool(adv.get("kev"))
        summary = str(adv.get("summary") or adv.get("title") or "").strip()

        cols = [
            escape_tsv(adv_id),
            escape_tsv(aliases),
            normalize_kind(adv),
            normalize_severity(adv.get("severity")),
            escape_tsv(ecosystem),
            escape_tsv(package),
            escape_tsv(affected),
            opt_tsv(adv.get("fixedVersion")),
            "true" if kev else "false",
            opt_tsv(adv.get("kevDateAdded")),
            opt_float_tsv(epss.get("score")),
            opt_float_tsv(epss.get("percentile")),
            opt_tsv(epss.get("date")),
            escape_tsv(sources),
            status,
            escape_tsv(summary),
        ]
        rows.append("\t".join(cols) + "\n")
        count += 1

    advisories_tsv = "".join(rows)
    digest = hashlib.sha256(advisories_tsv.encode("utf-8")).hexdigest()
    generated_at_unix = parse_iso_unix(catalog.get("generatedAt"))
    expires_at_unix = generated_at_unix + expires_in_secs if expires_in_secs > 0 else None

    src_list = []
    for s in catalog.get("sources") or []:
        sid = str(s.get("id") or "").strip()
        if not sid:
            continue
        src_list.append(
            {
                "id": sid,
                "name": str(s.get("name") or sid),
                "status": str(s.get("status") or "unknown"),
                "last_refresh": str(s.get("lastRefresh") or ""),
            }
        )

    manifest = {
        "bundle_format": FEED_BUNDLE_FORMAT,
        "schema_version": FEED_SCHEMA_VERSION,
        "catalog_mode": str(catalog.get("catalogMode") or "unknown"),
        "generated_at_unix": generated_at_unix,
        "stale_after_secs": stale_after_secs,
        "expires_at_unix": expires_at_unix,
        "advisory_file": "advisories.tsv",
        "advisory_count": count,
        "advisories_sha256": digest,
        "sources": src_list,
    }
    return manifest, advisories_tsv


def write_bundle_atomic(out_dir: Path, manifest: dict[str, Any], advisories_tsv: str) -> None:
    out_dir.mkdir(parents=True, exist_ok=True)
    tsv_tmp = out_dir / "advisories.tsv.tmp"
    man_tmp = out_dir / "manifest.json.tmp"
    tsv_dest = out_dir / "advisories.tsv"
    man_dest = out_dir / "manifest.json"

    tsv_tmp.write_text(advisories_tsv, encoding="utf-8", newline="\n")
    man_tmp.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8", newline="\n")
    os.replace(tsv_tmp, tsv_dest)
    os.replace(man_tmp, man_dest)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Build offline kaaval-audit-feed-v1 cache bundle.")
    parser.add_argument("--input", required=True, help="Path to local advisories.json snapshot.")
    parser.add_argument("--out", required=True, help="Output cache directory.")
    parser.add_argument("--stale-after-secs", type=int, default=DEFAULT_STALE_AFTER_SECS)
    parser.add_argument("--expires-in-secs", type=int, default=DEFAULT_EXPIRES_IN_SECS)
    args = parser.parse_args(argv)

    catalog = json.loads(Path(args.input).read_text(encoding="utf-8"))
    manifest, advisories_tsv = build_bundle(
        catalog,
        stale_after_secs=args.stale_after_secs,
        expires_in_secs=args.expires_in_secs,
    )
    write_bundle_atomic(Path(args.out), manifest, advisories_tsv)
    print(
        f"Wrote {manifest['advisory_count']} advisories to {args.out} "
        f"(sha256={manifest['advisories_sha256'][:12]}...)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
