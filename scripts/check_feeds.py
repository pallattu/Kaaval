#!/usr/bin/env python3
"""Check that every available protection-pack feed still downloads and looks like a domain list.

Reads the addresses from crates/web/src/feed_catalog.rs so the two cannot drift apart.
Uses only the Python standard library (NK-962). Prints counts, never domains.
"""

from __future__ import annotations

import re
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

CATALOG = Path(__file__).resolve().parent.parent / "crates/web/src/feed_catalog.rs"
MAX_BYTES = 8 * 1024 * 1024  # Matches MAX_FEED_BYTES in crates/web/src/https_feed.rs.
DOMAIN_RE = re.compile(r"^(?:[a-z0-9_-]{1,63}\.)+[a-z0-9-]{2,63}$", re.IGNORECASE)


def parse_catalog(source: str) -> list[dict]:
    """Return id, url, min_domains and availability for each CuratedPack entry."""
    packs = []
    for block in source.split("    CuratedPack {\n")[1:]:
        block = block.split("\n    },", 1)[0]
        packs.append(
            {
                "id": re.search(r'\bid: "([^"]+)"', block).group(1),
                "url": re.search(r'\burl: "([^"]+)"', block).group(1),
                "min_domains": int(re.search(r"\bmin_domains: ([\d_]+)", block).group(1)),
                "available": "unavailable: None" in block,
            }
        )
    return packs


def count_domains(text: str) -> int:
    """Count plain or hosts-style domain entries."""
    total = 0
    for raw in text.splitlines():
        fields = raw.split("#", 1)[0].split()
        if fields and DOMAIN_RE.match(fields[-1]) and not fields[-1].replace(".", "").isdigit():
            total += 1
    return total


def check(pack: dict) -> str | None:
    """Return a problem description, or None when the feed is usable."""
    request = urllib.request.Request(pack["url"], headers={"User-Agent": "Kaaval-Feed-Check/0.1"})
    try:
        with urllib.request.urlopen(request, timeout=40) as resp:  # nosec B310
            body = resp.read(MAX_BYTES + 1)
    except OSError as err:
        return f"download failed: {err}"
    if len(body) > MAX_BYTES:
        return f"larger than the {MAX_BYTES} byte limit"
    found = count_domains(body.decode("utf-8", errors="replace"))
    if found < pack["min_domains"]:
        return f"only {found} domains, expected at least {pack['min_domains']}"
    print(f"OK {pack['id']}: {found} domains")
    return None


def main() -> int:
    packs = parse_catalog(CATALOG.read_text(encoding="utf-8"))
    if not packs:
        print("No protection packs found in the catalog.", file=sys.stderr)
        return 1
    for pack in packs:
        if not pack["available"]:
            print(f"SKIP {pack['id']}: marked unavailable")
    available = [p for p in packs if p["available"]]
    with ThreadPoolExecutor(max_workers=4) as pool:
        problems = list(pool.map(check, available))
    for pack, problem in zip(available, problems):
        if problem:
            print(f"FAIL {pack['id']}: {problem}", file=sys.stderr)
    return 1 if any(problems) else 0


if __name__ == "__main__":
    raise SystemExit(main())
