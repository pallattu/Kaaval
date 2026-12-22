#!/usr/bin/env python3
"""Deterministic Threat Radar feed normalizer (NK-984).

Uses Python stdlib only (zero third-party dependencies, per NK-962).
Automated tests run purely offline against synthetic fixtures via --fixtures.
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import gzip
import hashlib
import io
import json
import sys
import urllib.request
import zipfile
from pathlib import Path
from typing import Any

PRIORITY_PREFIXES = ("CVE-", "MAL-", "GHSA-", "OSV-")
STALE_HOURS = {
    "kev": 120,
    "epss": 48,
    "osv": 48,
    "openssf-mal": 48,
    "nvd": 48,
    "ghsa": 48,
}


def sanitize_text(val: str | None) -> str:
    if not val:
        return ""
    return val.replace("—", "-").replace("–", "-").strip()


class UnionFind:
    def __init__(self) -> None:
        self.parent: dict[str, str] = {}

    def find(self, x: str) -> str:
        self.parent.setdefault(x, x)
        while self.parent[x] != x:
            self.parent[x] = self.parent[self.parent[x]]
            x = self.parent[x]
        return x

    def union(self, a: str, b: str) -> None:
        ra, rb = self.find(a), self.find(b)
        if ra != rb:
            self.parent[rb] = ra


def pick_canonical_id(ids: list[str]) -> str:
    def sort_key(val: str) -> tuple[int, str]:
        for idx, prefix in enumerate(PRIORITY_PREFIXES):
            if val.startswith(prefix):
                return (idx, val)
        return (len(PRIORITY_PREFIXES), val)

    return sorted(set(ids), key=sort_key)[0]


def parse_iso_utc(raw: str) -> dt.datetime:
    cleaned = raw.strip().replace("Z", "+00:00")
    parsed = dt.datetime.fromisoformat(cleaned)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)


def source_status(last_refresh: str | None, now: dt.datetime, source_id: str) -> str:
    if not last_refresh:
        return "unavailable"
    age_hours = (now - parse_iso_utc(last_refresh)).total_seconds() / 3600.0
    threshold = STALE_HOURS.get(source_id, 24)
    return "stale" if age_hours > threshold else "ok"


def parse_kev(payload: dict[str, Any]) -> tuple[dict[str, dict[str, Any]], str | None]:
    entries: dict[str, dict[str, Any]] = {}
    for item in payload.get("vulnerabilities", []):
        cve = str(item.get("cveID", "")).strip()
        if not cve:
            continue
        entries[cve] = {
            "dateAdded": item.get("dateAdded"),
            "vendor": sanitize_text(item.get("vendorProject")),
            "product": sanitize_text(item.get("product")),
            "summary": sanitize_text(item.get("shortDescription")),
            "requiredAction": sanitize_text(item.get("requiredAction")),
            "dueDate": sanitize_text(item.get("dueDate")),
        }
    return entries, payload.get("dateReleased")


def parse_epss_csv(raw_text: str) -> tuple[dict[str, dict[str, Any]], str | None]:
    score_date: str | None = None
    lines = []
    for line in raw_text.splitlines():
        if line.startswith("#"):
            if "score_date:" in line:
                part = line.split("score_date:", 1)[1].strip()
                score_date = part.split("T", 1)[0]
            continue
        lines.append(line)
    out: dict[str, dict[str, Any]] = {}
    reader = csv.DictReader(lines)
    for row in reader:
        cve = (row.get("cve") or "").strip()
        if not cve:
            continue
        try:
            out[cve] = {
                "score": float(row["epss"]),
                "percentile": float(row["percentile"]),
                "date": score_date,
            }
        except (KeyError, ValueError):
            continue
    return out, score_date


def extract_cvss_and_sev(rec: dict[str, Any]) -> tuple[str | None, float | None]:
    sev = rec.get("severity_label")
    cvss = rec.get("cvss")
    if isinstance(sev, str) and sev.strip():
        sev = sev.strip().lower()
    else:
        sev = None
    if isinstance(cvss, (int, float)):
        cvss = float(cvss)
    else:
        cvss = None
    return sev, cvss


def normalize_ecosystem(raw: str | None) -> str:
    val = (raw or "").strip().lower()
    mapping = {
        "crates.io": "cargo",
        "rust": "cargo",
        "cargo": "cargo",
        "pypi": "pypi",
        "python": "pypi",
        "npm": "npm",
        "maven": "maven",
    }
    return mapping.get(val, val or "generic")


def parse_osv_record(rec: dict[str, Any], source_id: str = "osv") -> dict[str, Any] | None:
    """Parse a single OSV-schema JSON advisory (covers OSV, GHSA, and OpenSSF MAL-*)."""
    rid = str(rec.get("id", "")).strip()
    if not rid:
        return None
    aliases = [str(a).strip() for a in rec.get("aliases", []) if str(a).strip()]
    withdrawn = bool(rec.get("withdrawn"))

    ecosystem = "generic"
    package = "unknown"
    affected_versions: list[str] = []
    affected_ranges: list[str] = []
    fixed_version: str | None = None

    for item in rec.get("affected", []):
        if not isinstance(item, dict):
            continue
        pkg = item.get("package") or {}
        if isinstance(pkg, dict):
            if ecosystem == "generic" and pkg.get("ecosystem"):
                ecosystem = normalize_ecosystem(str(pkg.get("ecosystem")))
            if package == "unknown" and pkg.get("name"):
                package = str(pkg.get("name")).strip()
        for ver in item.get("versions", []):
            v = str(ver).strip()
            if v and v not in affected_versions:
                affected_versions.append(v)
        for rng in item.get("ranges", []):
            if not isinstance(rng, dict):
                continue
            intro = None
            fixed = None
            for ev in rng.get("events", []):
                if not isinstance(ev, dict):
                    continue
                if "introduced" in ev:
                    intro = str(ev["introduced"])
                if "fixed" in ev:
                    fixed = str(ev["fixed"])
            if fixed and not fixed_version:
                fixed_version = fixed
            if intro is not None or fixed is not None:
                affected_ranges.append(f">={intro or '0'},<{fixed or '?'}")

    kind = "malicious_package" if rid.startswith("MAL-") else "vulnerability"
    summary = str(rec.get("summary") or rec.get("details") or "").strip()
    sev_label = None
    db_spec = rec.get("database_specific")
    if isinstance(db_spec, dict) and isinstance(db_spec.get("severity"), str):
        sev_label = db_spec["severity"].strip().lower()

    return {
        "id": rid,
        "aliases": aliases,
        "source": "openssf-mal" if kind == "malicious_package" else source_id,
        "kind": kind,
        "withdrawn": withdrawn,
        "title": summary[:120] if summary else rid,
        "summary": summary,
        "ecosystem": ecosystem,
        "technology": ecosystem,
        "package": package,
        "affectedVersions": sorted(affected_versions),
        "affectedRange": "; ".join(affected_ranges) if affected_ranges else ("exact" if affected_versions else "unknown"),
        "fixedVersion": fixed_version,
        "severity_label": sev_label,
        "published": str(rec.get("published") or ""),
        "updated": str(rec.get("modified") or rec.get("published") or ""),
    }


def load_osv_zip(
    zip_path: Path,
    source_id: str = "osv",
    *,
    max_entries: int = 5000,
    max_entry_bytes: int = 2 * 1024 * 1024,
) -> list[dict[str, Any]]:
    """Safely load OSV JSON records from a local zip archive (no extraction to disk)."""
    out: list[dict[str, Any]] = []
    with zipfile.ZipFile(zip_path, "r") as zf:
        for info in zf.infolist()[:max_entries]:
            name = info.filename
            if name.startswith("/") or ".." in Path(name).parts or not name.endswith(".json"):
                continue
            if info.file_size > max_entry_bytes:
                continue
            with zf.open(info, "r") as fh:
                data = json.loads(fh.read().decode("utf-8"))
            if isinstance(data, dict):
                parsed = parse_osv_record(data, source_id=source_id)
                if parsed is not None:
                    out.append(parsed)
    return out


def _parse_semver(ver: str) -> tuple[tuple[int, ...], tuple[str | int, ...] | None] | None:
    """Parse `<major>.<minor>.<patch>[-prerelease]` (ignoring `+build`) for ordering."""
    cleaned = ver.strip().lstrip("vV").split("+", 1)[0]
    if not cleaned:
        return None
    if "-" in cleaned:
        core_str, pre_str = cleaned.split("-", 1)
    else:
        core_str, pre_str = cleaned, None
    core_parts = core_str.split(".")
    if not all(p.isdigit() for p in core_parts):
        return None
    core = tuple(int(p) for p in core_parts)
    if pre_str is None:
        return core, None
    pre_parts: list[str | int] = []
    for tok in pre_str.split("."):
        if tok == "":
            return None
        pre_parts.append(int(tok) if tok.isdigit() else tok.lower())
    return core, tuple(pre_parts)


def compare_versions(a: str, b: str) -> int | None:
    """Compare two versions honoring SemVer prerelease precedence (`1.0.0-alpha < 1.0.0`)."""
    pa = _parse_semver(a)
    pb = _parse_semver(b)
    if pa is None or pb is None:
        return None
    ca, prea = pa
    cb, preb = pb
    n = max(len(ca), len(cb))
    ca_pad = ca + (0,) * (n - len(ca))
    cb_pad = cb + (0,) * (n - len(cb))
    if ca_pad != cb_pad:
        return -1 if ca_pad < cb_pad else 1
    if prea is None and preb is None:
        return 0
    if prea is None:
        return 1
    if preb is None:
        return -1
    for xa, xb in zip(prea, preb):
        if xa == xb:
            continue
        if isinstance(xa, int) and isinstance(xb, int):
            return -1 if xa < xb else 1
        if isinstance(xa, int):
            return -1
        if isinstance(xb, int):
            return 1
        return -1 if xa < xb else 1
    return 0 if len(prea) == len(preb) else (-1 if len(prea) < len(preb) else 1)


def evaluate_version_status(adv: dict[str, Any], version: str) -> str:
    """Return 'affected', 'unaffected', or 'unknown' across exact lists and multi-range clauses."""
    target = version.strip()
    if not target or adv.get("status") == "withdrawn":
        return "unknown"
    versions = adv.get("affectedVersions") or []
    if target in versions:
        return "affected"
    raw_range = str(adv.get("affectedRange") or "").strip()
    if raw_range and raw_range not in ("unknown", "exact"):
        clauses = [c.strip() for c in raw_range.split(";") if c.strip()]
        saw_comparable = False
        for clause in clauses:
            intro = None
            fixed = None
            for part in (p.strip() for p in clause.split(",")):
                if part.startswith(">="):
                    intro = part[2:].strip()
                elif part.startswith("<") and part[1:].strip() != "?":
                    fixed = part[1:].strip()
            if intro is None and fixed is None:
                continue
            ok_intro = True
            ok_fixed = True
            comparable = False
            if intro is not None:
                cmp_i = compare_versions(target, intro)
                if cmp_i is None:
                    continue
                comparable = True
                ok_intro = cmp_i >= 0
            if fixed is not None:
                cmp_f = compare_versions(target, fixed)
                if cmp_f is None:
                    continue
                comparable = True
                ok_fixed = cmp_f < 0
            if comparable:
                saw_comparable = True
                if ok_intro and ok_fixed:
                    return "affected"
        if saw_comparable:
            return "unaffected"
    fixed_ver = adv.get("fixedVersion")
    if fixed_ver:
        cmp_f = compare_versions(target, str(fixed_ver))
        if cmp_f is not None:
            return "unaffected" if cmp_f >= 0 else "affected"
    return "unknown"


def match_package_version(
    advisories: list[dict[str, Any]],
    ecosystem: str,
    package: str,
    version: str,
) -> list[dict[str, Any]]:
    """Return advisories matching exact normalized ecosystem, exact package name, and version.

    Respects introduction/fix boundaries, prereleases, and gaps between affected ranges (NK-990).
    """
    target_eco = normalize_ecosystem(ecosystem)
    target_pkg = package.strip()
    target_ver = version.strip()
    matches: list[dict[str, Any]] = []
    for adv in advisories:
        if adv.get("status") == "withdrawn":
            continue
        if normalize_ecosystem(adv.get("ecosystem")) != target_eco:
            continue
        if str(adv.get("package", "")).strip() != target_pkg:
            continue
        if evaluate_version_status(adv, target_ver) == "affected":
            matches.append(
                {
                    "id": adv["id"],
                    "kind": adv.get("kind", "vulnerability"),
                    "ecosystem": target_eco,
                    "package": target_pkg,
                    "version": target_ver,
                    "fixedVersion": adv.get("fixedVersion"),
                    "fixStatus": "fixed" if adv.get("fixedVersion") else "unknown",
                }
            )
    return matches


def normalize_records(
    *,
    raw_advisories: list[dict[str, Any]],
    kev_map: dict[str, dict[str, Any]],
    epss_map: dict[str, dict[str, Any]],
    source_meta: list[dict[str, Any]],
    now: dt.datetime,
    catalog_mode: str = "live",
    min_active_count: int = 1,
) -> dict[str, Any]:
    uf = UnionFind()
    for rec in raw_advisories:
        rid = str(rec.get("id", "")).strip()
        if not rid:
            continue
        uf.find(rid)
        for alias in rec.get("aliases", []):
            a = str(alias).strip()
            if a:
                uf.union(rid, a)

    groups: dict[str, list[dict[str, Any]]] = {}
    alias_sets: dict[str, set[str]] = {}
    for rec in raw_advisories:
        rid = str(rec.get("id", "")).strip()
        if not rid:
            continue
        root = uf.find(rid)
        groups.setdefault(root, []).append(rec)
        alias_sets.setdefault(root, set()).add(rid)
        for alias in rec.get("aliases", []):
            a = str(alias).strip()
            if a:
                alias_sets[root].add(a)

    normalized: list[dict[str, Any]] = []
    for root, recs in groups.items():
        all_aliases = sorted(alias_sets[root])
        canonical = pick_canonical_id(all_aliases)

        is_malicious = canonical.startswith("MAL-") or any(
            r.get("kind") == "malicious_package" or str(r.get("id", "")).startswith("MAL-")
            for r in recs
        )
        is_ai = any(r.get("kind") == "ai_alert" for r in recs)
        kind = "malicious_package" if is_malicious else ("ai_alert" if is_ai else "vulnerability")

        withdrawn = any(
            bool(r.get("withdrawn")) or str(r.get("status", "")).lower() == "withdrawn"
            for r in recs
        )
        status = "withdrawn" if withdrawn else "active"

        kev_hit = next((kev_map[a] for a in all_aliases if a in kev_map), None)
        epss_hit = next((epss_map[a] for a in all_aliases if a in epss_map), None)

        severities: list[str] = []
        cvss_scores: list[float] = []
        sources_seen: set[str] = set()
        for r in recs:
            sev, cvss = extract_cvss_and_sev(r)
            if sev:
                severities.append(sev)
            if cvss is not None:
                cvss_scores.append(cvss)
            src = r.get("source")
            if src:
                sources_seen.add(str(src))
        if kev_hit:
            sources_seen.add("kev")
        if epss_hit:
            sources_seen.add("epss")

        unique_sevs = sorted(set(severities))
        disagreement = (
            f"Source severities differ: {', '.join(unique_sevs)}"
            if len(unique_sevs) > 1
            else "None recorded."
        )
        severity_rank = {"critical": 4, "high": 3, "medium": 2, "low": 1}
        picked_sev = (
            max(unique_sevs, key=lambda s: severity_rank.get(s, 0)) if unique_sevs else "unknown"
        )
        picked_cvss = max(cvss_scores) if cvss_scores else None

        primary = recs[0]
        # NK-984: Merge affected ranges, versions, fixes, source links, and per-source revisions
        # across all deduplicated records instead of dropping fields from non-primary aliases.
        merged_versions: set[str] = set()
        merged_ranges: list[str] = []
        merged_fixes: list[str] = []
        merged_links: list[dict[str, str]] = []
        seen_links: set[str] = set()
        source_revisions: dict[str, str] = {}
        corrections: list[dict[str, str]] = []
        interim_mitigation: str | None = None
        for r in recs:
            for v in r.get("affectedVersions") or []:
                vs = str(v).strip()
                if vs:
                    merged_versions.add(vs)
            ar = str(r.get("affectedRange") or "").strip()
            if ar and ar != "unknown":
                for part in (p.strip() for p in ar.split(";")):
                    if part and part not in merged_ranges:
                        merged_ranges.append(part)
            fv = r.get("fixedVersion")
            if fv:
                fvs = str(fv).strip()
                if fvs and fvs not in merged_fixes:
                    merged_fixes.append(fvs)
            src_name = str(r.get("source") or "").strip()
            upd = str(r.get("updated") or "").strip()
            if src_name and upd:
                prev = source_revisions.get(src_name, "")
                if upd > prev:
                    source_revisions[src_name] = upd
            for lnk in r.get("sourceLinks") or []:
                if isinstance(lnk, dict):
                    url = str(lnk.get("url") or "").strip()
                    if url and url not in seen_links:
                        seen_links.add(url)
                        merged_links.append(lnk)
            if not interim_mitigation and r.get("interimMitigation"):
                interim_mitigation = sanitize_text(r.get("interimMitigation"))
            for corr in r.get("corrections") or []:
                if isinstance(corr, dict) and corr not in corrections:
                    corrections.append(corr)
        fixed_ver = merged_fixes[0] if merged_fixes else None
        updated_dates = sorted(str(r.get("updated", "")) for r in recs if r.get("updated"))
        published_dates = sorted(str(r.get("published", "")) for r in recs if r.get("published"))
        if withdrawn and not any(c.get("kind") == "withdrawal" for c in corrections):
            corrections.append(
                {
                    "date": updated_dates[-1] if updated_dates else "",
                    "kind": "withdrawal",
                    "note": "Advisory marked withdrawn by an upstream source.",
                }
            )
        if not interim_mitigation:
            interim_mitigation = (
                "No interim mitigation published upstream. Apply the fixed version when available."
                if fixed_ver
                else "No interim mitigation or fixed release published upstream yet."
            )

        normalized.append(
            {
                "id": canonical,
                "aliases": all_aliases,
                "kind": kind,
                "status": status,
                "title": primary.get("title") or primary.get("summary") or canonical,
                "technology": primary.get("technology") or primary.get("ecosystem") or "unknown",
                "vendor": primary.get("vendor") or (kev_hit or {}).get("vendor") or "unknown",
                "ecosystem": primary.get("ecosystem") or "generic",
                "package": primary.get("package") or "unknown",
                "affectedRange": "; ".join(merged_ranges) if merged_ranges else "unknown",
                "affectedVersions": sorted(merged_versions),
                "fixedVersion": fixed_ver,
                "fixedVersions": merged_fixes,
                "fixAvailable": bool(fixed_ver),
                "severity": picked_sev,
                "cvss": picked_cvss,
                "kev": bool(kev_hit) and status == "active",
                "kevDateAdded": kev_hit.get("dateAdded") if (kev_hit and status == "active") else None,
                "epss": epss_hit,
                "published": published_dates[0] if published_dates else "",
                "updated": updated_dates[-1] if updated_dates else "",
                "sources": sorted(sources_seen),
                "sourceRevisions": dict(sorted(source_revisions.items())),
                "sourceLinks": merged_links,
                "owasp": primary.get("owasp"),
                "aiTools": primary.get("aiTools") or [],
                "aiMatchConfidence": (
                    "confirmed"
                    if (
                        kind == "ai_alert"
                        and primary.get("exposureConditions")
                        and (merged_versions or merged_ranges)
                    )
                    else ("possible_match" if kind == "ai_alert" else None)
                ),
                "exposureConditions": sanitize_text(primary.get("exposureConditions"))
                if primary.get("exposureConditions")
                else (
                    "Possible match: package name alone does not confirm an AI product is affected; verify installed integration version and exposure conditions."
                    if kind == "ai_alert"
                    else None
                ),
                "disagreements": disagreement,
                "interimMitigation": interim_mitigation,
                "corrections": corrections,
                "summary": sanitize_text(primary.get("summary")),
                "views": primary.get(
                    "views",
                    {
                        "executive": primary.get("summary") or "",
                        "developer": f"Upgrade {primary.get('package', 'package')} to {fixed_ver}."
                        if fixed_ver
                        else "No fixed release recorded yet.",
                        "evidence": (
                            f"Merged {len(all_aliases)} identifier(s). "
                            f"KEV={'listed' if (kev_hit and status == 'active') else 'not listed'}. "
                            f"EPSS={epss_hit['score'] if epss_hit else 'unknown'}."
                        ),
                    },
                ),
                "verification": primary.get("verification") or "Verify installed version after update.",
                "uncertain": primary.get("uncertain") or "Check vendor advisories for downstream bundles.",
            }
        )

    normalized.sort(key=lambda a: (a["updated"], a["id"]), reverse=True)
    active_count = sum(1 for a in normalized if a["status"] == "active")
    if active_count < min_active_count:
        raise ValueError(
            f"Refusing to publish truncated catalog: active_count={active_count} < min_active_count={min_active_count}"
        )

    evaluated_sources = []
    for meta in source_meta:
        sid = meta["id"]
        st = source_status(meta.get("lastRefresh"), now, sid)
        evaluated_sources.append(
            {
                "id": sid,
                "name": meta["name"],
                "status": st,
                "lastRefresh": meta.get("lastRefresh"),
                "freshness": "Stale (> threshold)" if st == "stale" else ("Unavailable" if st == "unavailable" else "Fresh"),
                "url": meta["url"],
            }
        )

    return {
        "schemaVersion": "1.0.0-draft",
        "catalogMode": catalog_mode,
        "generatedAt": now.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "notice": (
            "Synthetic sample catalog for acceptance testing."
            if catalog_mode == "synthetic-demo"
            else "Automated snapshot from public attributed security feeds."
        ),
        "sources": evaluated_sources,
        "advisories": normalized,
    }


def write_atomic(target: Path, payload: dict[str, Any]) -> str:
    raw = json.dumps(payload, indent=2, sort_keys=False) + "\n"
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(".json.tmp")
    tmp.write_text(raw, encoding="utf-8")
    tmp.replace(target)
    return digest


def load_fixtures(fixtures_dir: Path, now: dt.datetime) -> dict[str, Any]:
    kev_payload = json.loads((fixtures_dir / "kev.json").read_text(encoding="utf-8"))
    epss_text = (fixtures_dir / "epss.csv").read_text(encoding="utf-8")
    raw_advisories = json.loads((fixtures_dir / "advisories_raw.json").read_text(encoding="utf-8"))
    source_meta = json.loads((fixtures_dir / "sources.json").read_text(encoding="utf-8"))
    kev_map, _ = parse_kev(kev_payload)
    epss_map, _ = parse_epss_csv(epss_text)
    return normalize_records(
        raw_advisories=raw_advisories,
        kev_map=kev_map,
        epss_map=epss_map,
        source_meta=source_meta,
        now=now,
        catalog_mode="synthetic-demo",
        min_active_count=1,
    )


def fetch_url(url: str, timeout: int = 20) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "Kaaval-Radar-Ingest/0.1"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # nosec B310
        return resp.read()


def main() -> int:
    parser = argparse.ArgumentParser(description="Normalize Threat Radar advisory feeds (NK-984).")
    parser.add_argument("--fixtures", type=Path, help="Offline fixture directory (no network).")
    parser.add_argument("--out", type=Path, help="Output JSON path (atomic write).")
    parser.add_argument("--now", default=None, help="Explicit UTC ISO-8601 clock for tests.")
    parser.add_argument("--live-kev-epss", action="store_true", help="Fetch live CISA KEV + FIRST EPSS metadata.")
    args = parser.parse_args()

    now = parse_iso_utc(args.now) if args.now else dt.datetime.now(dt.timezone.utc)

    if args.fixtures:
        catalog = load_fixtures(args.fixtures, now)
    elif args.live_kev_epss:
        kev_bytes = fetch_url("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json")
        kev_payload = json.loads(kev_bytes.decode("utf-8"))
        kev_map, kev_released = parse_kev(kev_payload)

        epss_gz = fetch_url("https://epss.cyentia.com/epss_scores-current.csv.gz")
        epss_text = gzip.decompress(epss_gz).decode("utf-8")
        epss_map, epss_date = parse_epss_csv(epss_text)

        sorted_kev = sorted(
            kev_map.items(),
            key=lambda kv: (kv[1].get("dateAdded") or "", kv[0]),
            reverse=True,
        )
        raw = []
        for cve_id, meta in sorted_kev[:60]:
            vendor = meta.get("vendor") or "unknown"
            product = meta.get("product") or "unknown"
            summary = meta.get("summary") or ""
            req_action = meta.get("requiredAction") or "Apply vendor updates promptly."
            due = meta.get("dueDate") or ""
            epss_hit = epss_map.get(cve_id)
            epss_line = (
                f"FIRST EPSS 30-day prediction: {epss_hit['score'] * 100:.1f}% (percentile {epss_hit['percentile'] * 100:.0f}%, scored {epss_hit['date']})."
                if epss_hit
                else "FIRST EPSS score unavailable for this identifier."
            )
            raw.append(
                {
                    "id": cve_id,
                    "aliases": [cve_id],
                    "source": "kev",
                    "title": f"{vendor} {product}".strip() or cve_id,
                    "vendor": vendor,
                    "technology": product,
                    "ecosystem": "generic",
                    "package": product,
                    "affectedRange": f"See vendor advisory for {product}",
                    "summary": summary,
                    "published": meta.get("dateAdded") or "",
                    "updated": meta.get("dateAdded") or "",
                    "sourceLinks": [
                        {
                            "label": "CISA KEV Catalog",
                            "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                        },
                        {
                            "label": f"NVD ({cve_id})",
                            "url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                        },
                    ],
                    "views": {
                        "executive": f"{summary} Listed in the CISA Known Exploited Vulnerabilities catalog on {meta.get('dateAdded') or 'unknown date'}.",
                        "developer": f"{req_action}" + (f" Federal remediation due date: {due}." if due else ""),
                        "evidence": f"Confirmed exploited per CISA KEV ({meta.get('dateAdded') or 'unknown'}). {epss_line}",
                    },
                    "verification": f"Confirm {product} is running the vendor-fixed version and recheck scanner inventory.",
                    "uncertain": "Severity scores and exact package version ranges come from NVD and vendor advisories; follow upstream links for product-specific details.",
                }
            )
        source_meta = [
            {
                "id": "kev",
                "name": "CISA KEV",
                "lastRefresh": kev_released,
                "url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
            },
            {
                "id": "epss",
                "name": "FIRST EPSS",
                "lastRefresh": f"{epss_date}T00:00:00Z" if epss_date else None,
                "url": "https://www.first.org/epss/",
            },
        ]
        # Optionally enrich with recent real package advisories from public api.osv.dev (no API key required).
        osv_ok = False
        try:
            osv_targets = [
                ("npm", "lodash"),
                ("PyPI", "requests"),
                ("crates.io", "hyper"),
                ("Maven", "org.apache.logging.log4j:log4j-core"),
            ]
            for eco, pkg in osv_targets:
                req = urllib.request.Request(
                    "https://api.osv.dev/v1/query",
                    data=json.dumps({"package": {"ecosystem": eco, "name": pkg}}).encode("utf-8"),
                    headers={"Content-Type": "application/json", "User-Agent": "Kaaval-Radar-Ingest/0.1"},
                )
                with urllib.request.urlopen(req, timeout=15) as resp:  # nosec B310
                    osv_data = json.loads(resp.read().decode("utf-8"))
                vulns = sorted(
                    osv_data.get("vulns", []),
                    key=lambda v: str(v.get("modified") or v.get("published") or ""),
                    reverse=True,
                )
                for v in vulns[:3]:
                    parsed = parse_osv_record(v, source_id="osv")
                    if parsed:
                        parsed["title"] = sanitize_text(parsed.get("title"))
                        parsed["summary"] = sanitize_text(parsed.get("summary"))[:600]
                        parsed["sourceLinks"] = [
                            {
                                "label": f"OSV ({parsed['id']})",
                                "url": f"https://osv.dev/vulnerability/{parsed['id']}",
                            }
                        ]
                        raw.append(parsed)
            osv_ok = True
        except Exception as exc:
            print(f"Warning: OSV enrichment skipped ({exc})", file=sys.stderr)
        source_meta.append(
            {
                "id": "osv",
                "name": "OSV.dev",
                "lastRefresh": now.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if osv_ok else None,
                "url": "https://osv.dev/",
            }
        )

        # Fetch confirmed OpenSSF Malicious Packages (MAL-*) records via public api.osv.dev.
        mal_ok = False
        try:
            for eco, pkg in [("npm", "flatmap-stream"), ("npm", "node-ipc"), ("npm", "peacenotwar")]:
                req = urllib.request.Request(
                    "https://api.osv.dev/v1/query",
                    data=json.dumps({"package": {"ecosystem": eco, "name": pkg}}).encode("utf-8"),
                    headers={"Content-Type": "application/json", "User-Agent": "Kaaval-Radar-Ingest/0.1"},
                )
                with urllib.request.urlopen(req, timeout=15) as resp:  # nosec B310
                    osv_data = json.loads(resp.read().decode("utf-8"))
                for v in osv_data.get("vulns", []):
                    vid = str(v.get("id", ""))
                    if not vid.startswith("MAL-"):
                        continue
                    parsed = parse_osv_record(v, source_id="openssf-mal")
                    if parsed:
                        parsed["kind"] = "malicious_package"
                        parsed["severity_label"] = parsed.get("severity_label") or "unknown"
                        parsed["title"] = sanitize_text(parsed.get("title"))
                        parsed["summary"] = sanitize_text(parsed.get("summary"))[:600]
                        parsed["sourceLinks"] = [
                            {
                                "label": f"OSV / OpenSSF ({parsed['id']})",
                                "url": f"https://osv.dev/vulnerability/{parsed['id']}",
                            }
                        ]
                        raw.append(parsed)
                        mal_ok = True
        except Exception as exc:
            print(f"Warning: OpenSSF MAL enrichment skipped ({exc})", file=sys.stderr)
        source_meta.append(
            {
                "id": "openssf-mal",
                "name": "OpenSSF Malicious Packages",
                "lastRefresh": now.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ") if mal_ok else None,
                "url": "https://github.com/ossf/malicious-packages",
            }
        )

        # Fetch recent AI tooling / MCP / agent framework advisories via public api.osv.dev.
        try:
            ai_targets = [
                ("npm", "@modelcontextprotocol/sdk", ["MCP", "Claude Code", "Cursor"], "LLM06: Excessive Agency"),
                ("PyPI", "mcp", ["MCP", "Agent frameworks"], "LLM06: Excessive Agency"),
                ("PyPI", "langchain", ["LangChain", "Agent frameworks"], "LLM03: Supply Chain"),
                ("PyPI", "litellm", ["LiteLLM", "Agent frameworks"], "LLM06: Excessive Agency"),
            ]
            for eco, pkg, tools, owasp in ai_targets:
                req = urllib.request.Request(
                    "https://api.osv.dev/v1/query",
                    data=json.dumps({"package": {"ecosystem": eco, "name": pkg}}).encode("utf-8"),
                    headers={"Content-Type": "application/json", "User-Agent": "Kaaval-Radar-Ingest/0.1"},
                )
                with urllib.request.urlopen(req, timeout=15) as resp:  # nosec B310
                    osv_data = json.loads(resp.read().decode("utf-8"))
                vulns = sorted(
                    osv_data.get("vulns", []),
                    key=lambda v: str(v.get("modified") or v.get("published") or ""),
                    reverse=True,
                )
                for v in vulns[:2]:
                    parsed = parse_osv_record(v, source_id="osv")
                    if parsed and not parsed["id"].startswith("MAL-"):
                        parsed["kind"] = "ai_alert"
                        parsed["aiTools"] = tools
                        parsed["owasp"] = owasp
                        parsed["title"] = sanitize_text(parsed.get("title"))
                        parsed["summary"] = sanitize_text(parsed.get("summary"))[:600]
                        parsed["sourceLinks"] = [
                            {
                                "label": f"OSV ({parsed['id']})",
                                "url": f"https://osv.dev/vulnerability/{parsed['id']}",
                            }
                        ]
                        raw.append(parsed)
        except Exception as exc:
            print(f"Warning: AI tooling enrichment skipped ({exc})", file=sys.stderr)

        catalog = normalize_records(
            raw_advisories=raw,
            kev_map=kev_map,
            epss_map=epss_map,
            source_meta=source_meta,
            now=now,
            catalog_mode="live",
            min_active_count=10,
        )
    else:
        parser.error("Specify --fixtures <dir> or --live-kev-epss")

    if args.out:
        digest = write_atomic(args.out, catalog)
        print(f"Wrote {len(catalog['advisories'])} advisories to {args.out} (sha256={digest})")
    else:
        print(json.dumps(catalog, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
