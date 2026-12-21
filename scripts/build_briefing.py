#!/usr/bin/env python3
"""Generate a deduplicated daily security briefing digest (NK-994).

Pure offline stdlib script. Public browsing remains independent of briefings.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path


def build_briefing(
    *,
    catalog: dict,
    watchlist: list[dict],
    seen_ids: set[str],
    frequency: str = "daily",
    urgent_only: bool = False,
) -> dict:
    active = [a for a in catalog.get("advisories", []) if a.get("status") == "active"]
    items = []
    emitted: set[str] = set()
    for adv in active:
        aid = adv["id"]
        if aid in seen_ids or aid in emitted:
            continue
        is_urgent = bool(adv.get("kev")) or adv.get("severity") == "critical"
        if urgent_only and not is_urgent:
            continue
        matched = False
        for w in watchlist:
            term = str(w.get("name", "")).strip().lower()
            if not term:
                continue
            if (
                term in str(adv.get("package", "")).lower()
                or term in str(adv.get("technology", "")).lower()
                or any(term in str(t).lower() for t in adv.get("aiTools", []))
            ):
                matched = True
                break
        if watchlist and not matched:
            continue
        emitted.add(aid)
        items.append(
            {
                "id": aid,
                "title": adv.get("title"),
                "severity": adv.get("severity"),
                "kev": bool(adv.get("kev")),
                "fixedVersion": adv.get("fixedVersion"),
                "action": (
                    f"Upgrade {adv['package']} to {adv['fixedVersion']}"
                    if adv.get("fixAvailable") and adv.get("fixedVersion")
                    else "Review advisory and apply mitigation"
                ),
            }
        )
    return {
        "frequency": frequency,
        "urgentOnly": urgent_only,
        "itemCount": len(items),
        "newSeenIds": sorted(seen_ids | emitted),
        "items": items,
    }


def main() -> int:
    if len(sys.argv) < 2:
        print("Usage: build_briefing.py <advisories.json>", file=sys.stderr)
        return 2
    catalog = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
    print(json.dumps(build_briefing(catalog=catalog, watchlist=[], seen_ids=set()), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
