#!/usr/bin/env python3
"""Read-only Threat Radar Public API v1 query module (NK-996).

Stdlib Python only (zero third-party dependencies, per NK-962).
Implements the documented contract in docs/api-v1.md over a local advisories.json snapshot.
"""

from __future__ import annotations

import base64
from typing import Any

import ingest_radar

SCHEMA_VERSION = "1.0.0"
DEFAULT_HEADERS = {
    "Content-Type": "application/json",
    "Cache-Control": "public, max-age=300",
    "X-Kaaval-Schema": SCHEMA_VERSION,
}


def error_response(status: int, code: str, message: str, *, retry_after: int | None = None) -> tuple[int, dict[str, str], dict[str, Any]]:
    headers = dict(DEFAULT_HEADERS)
    if retry_after is not None:
        headers["Retry-After"] = str(retry_after)
    return (
        status,
        headers,
        {"error": {"code": code, "message": message}, "schemaVersion": SCHEMA_VERSION},
    )


def _encode_cursor(offset: int) -> str:
    return base64.urlsafe_b64encode(str(offset).encode("ascii")).decode("ascii")


def _decode_cursor(cursor: str | None) -> int | None:
    if not cursor:
        return 0
    try:
        val = int(base64.urlsafe_b64decode(cursor.encode("ascii")).decode("ascii"))
        return val if val >= 0 else None
    except Exception:
        return None


def query_advisories(
    catalog: dict[str, Any],
    *,
    q: str = "",
    eco: str = "",
    sev: str = "",
    status: str = "active",
    limit: int = 20,
    cursor: str | None = None,
    remaining_quota: int = 60,
) -> tuple[int, dict[str, str], dict[str, Any]]:
    if remaining_quota <= 0:
        return error_response(429, "rate_limited", "Rate limit exceeded (60 req/min)", retry_after=60)
    offset = _decode_cursor(cursor)
    if offset is None:
        return error_response(400, "invalid_cursor", "Cursor must be a valid non-negative pagination token")
    capped_limit = max(1, min(int(limit), 100))

    items = sorted(catalog.get("advisories", []), key=lambda a: str(a.get("id", "")))
    ql = q.strip().lower()
    filtered = []
    for adv in items:
        if status != "all" and adv.get("status") != status:
            continue
        if eco and str(adv.get("ecosystem", "")).lower() != eco.strip().lower():
            continue
        if sev and str(adv.get("severity", "")).lower() != sev.strip().lower():
            continue
        if ql:
            hay = " ".join(
                [
                    str(adv.get("id", "")),
                    " ".join(str(x) for x in (adv.get("aliases") or [])),
                    str(adv.get("package", "")),
                    str(adv.get("title", "")),
                ]
            ).lower()
            if ql not in hay:
                continue
        filtered.append(adv)

    page = filtered[offset : offset + capped_limit]
    next_offset = offset + capped_limit
    next_cursor = _encode_cursor(next_offset) if next_offset < len(filtered) else None
    return (
        200,
        dict(DEFAULT_HEADERS),
        {
            "schemaVersion": SCHEMA_VERSION,
            "catalogMode": catalog.get("catalogMode"),
            "total": len(filtered),
            "nextCursor": next_cursor,
            "items": page,
        },
    )


def query_advisory_by_id(
    catalog: dict[str, Any],
    advisory_id: str,
) -> tuple[int, dict[str, str], dict[str, Any]]:
    target = advisory_id.strip().upper()
    for adv in catalog.get("advisories", []):
        if str(adv.get("id", "")).upper() == target:
            return 200, dict(DEFAULT_HEADERS), {"schemaVersion": SCHEMA_VERSION, "item": adv}
        if any(str(a).upper() == target for a in (adv.get("aliases") or [])):
            return 200, dict(DEFAULT_HEADERS), {"schemaVersion": SCHEMA_VERSION, "item": adv}
    return error_response(404, "not_found", f"Advisory '{advisory_id}' not found")


def query_packages(
    catalog: dict[str, Any],
    *,
    ecosystem: str,
    name: str,
    version: str = "",
) -> tuple[int, dict[str, str], dict[str, Any]]:
    eco = ecosystem.strip()
    pkg = name.strip()
    if not eco or not pkg:
        return error_response(400, "invalid_request", "Both ecosystem and name are required")
    target_eco = ingest_radar.normalize_ecosystem(eco)
    target_pkg = pkg.lower()
    matches = []
    for adv in catalog.get("advisories", []):
        if adv.get("status") != "active":
            continue
        if ingest_radar.normalize_ecosystem(adv.get("ecosystem")) != target_eco:
            continue
        if str(adv.get("package", "")).strip().lower() != target_pkg:
            continue
        ver_status = ingest_radar.evaluate_version_status(adv, version) if version else "unknown"
        if version and ver_status == "unaffected":
            continue
        matches.append(
            {
                "id": adv["id"],
                "kind": adv.get("kind"),
                "versionStatus": ver_status,
                "fixedVersion": adv.get("fixedVersion"),
                "fixAvailable": bool(adv.get("fixAvailable")),
            }
        )
    return (
        200,
        dict(DEFAULT_HEADERS),
        {
            "schemaVersion": SCHEMA_VERSION,
            "ecosystem": target_eco,
            "package": pkg,
            "version": version or None,
            "matches": matches,
        },
    )


def query_changes(
    catalog: dict[str, Any],
    *,
    since: str = "",
    limit: int = 50,
) -> tuple[int, dict[str, str], dict[str, Any]]:
    capped_limit = max(1, min(int(limit), 200))
    since_date = since.strip()[:10]
    changed = []
    for adv in catalog.get("advisories", []):
        upd = str(adv.get("updated") or adv.get("published") or "")
        if since_date and upd[:10] < since_date:
            continue
        changed.append(
            {
                "id": adv["id"],
                "status": adv.get("status"),
                "updated": upd,
                "kind": adv.get("kind"),
            }
        )
    changed.sort(key=lambda r: (r["updated"], r["id"]))
    return (
        200,
        dict(DEFAULT_HEADERS),
        {
            "schemaVersion": SCHEMA_VERSION,
            "since": since_date or None,
            "total": len(changed),
            "items": changed[:capped_limit],
        },
    )
