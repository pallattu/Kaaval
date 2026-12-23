#!/usr/bin/env python3
"""Offline verification checks for the kaaval.pallattu.dev static site.

Zero third-party dependencies (Python stdlib only, per NK-962).
Verifies NK-980, NK-981, NK-982, NK-985, and NK-999 invariants on site/.
"""

from __future__ import annotations

import json
import re
import sys
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SITE = ROOT / "site"
REQUIRED_NAV = [
    "Home",
    "Threat Radar",
    "Vulnerabilities",
    "AI Security",
    "Research",
    "Products",
    "Docs",
    "Download",
]


def fail(msg: str) -> None:
    print(f"FAIL: {msg}", file=sys.stderr)
    sys.exit(1)


def main() -> None:
    catalog = json.loads((SITE / "data" / "advisories.json").read_text(encoding="utf-8"))
    mode = catalog.get("catalogMode")
    if mode not in ("synthetic-demo", "live"):
        fail(f"Unexpected catalogMode: {mode}")

    # Verify alias deduplication and active vs withdrawn separation.
    seen_ids: set[str] = set()
    seen_aliases: set[str] = set()
    for adv in catalog["advisories"]:
        if adv["id"] in seen_ids:
            fail(f"Duplicate advisory id: {adv['id']}")
        seen_ids.add(adv["id"])
        for alias in adv.get("aliases", []):
            if alias in seen_aliases:
                fail(f"Alias mapped to multiple advisories: {alias}")
            seen_aliases.add(alias)
        if not (SITE / "cve" / adv["id"] / "index.html").is_file():
            fail(f"Missing permanent advisory page for {adv['id']}")

    active = [a for a in catalog["advisories"] if a["status"] == "active"]
    withdrawn = [a for a in catalog["advisories"] if a["status"] == "withdrawn"]
    if not active:
        fail("Expected at least one active advisory")
    if mode == "synthetic-demo" and not withdrawn:
        fail("Expected at least one withdrawn synthetic record for NK-999")
    if any(a["kev"] for a in withdrawn):
        fail("Withdrawn record must not be flagged KEV")

    # Verify SVGs and sitemap XML.
    for svg in ["favicon.svg", "og-image.svg", "chevron.svg"]:
        ET.parse(SITE / svg)
    sitemap_tree = ET.parse(SITE / "sitemap.xml")
    ns = {"s": "http://www.sitemaps.org/schemas/sitemap/0.9"}
    sitemap_locs = [el.text for el in sitemap_tree.findall(".//s:loc", ns)]
    if any("/radar/watchlist/" in (u or "") for u in sitemap_locs):
        fail("Private local watchlist must be excluded from sitemap.xml")
    if any("/404.html" in (u or "") for u in sitemap_locs):
        fail("404.html must be excluded from sitemap.xml")

    robots = (SITE / "robots.txt").read_text(encoding="utf-8")
    if "Disallow: /radar/watchlist/" not in robots:
        fail("robots.txt must disallow /radar/watchlist/")

    # Check every HTML file.
    html_files = sorted(SITE.rglob("*.html"))
    if len(html_files) < 15:
        fail(f"Expected >= 15 HTML pages, found {len(html_files)}")

    for path in html_files:
        text = path.read_text(encoding="utf-8")
        rel = path.relative_to(SITE)
        if not text.startswith("<!DOCTYPE html>"):
            fail(f"{rel}: missing doctype")
        if '<html lang="en">' not in text:
            fail(f"{rel}: missing lang='en'")
        if len(re.findall(r"<h1[\s>]", text)) != 1:
            fail(f"{rel}: must have exactly one <h1>")
        if 'name="color-scheme" content="light dark"' not in text:
            fail(f"{rel}: missing color-scheme meta")
        if 'rel="canonical"' not in text:
            fail(f"{rel}: missing canonical link")
        if "—" in text:
            fail(f"{rel}: contains forbidden em dash")
        if "data:image/svg+xml" in text:
            fail(f"{rel}: contains inline data:image/svg+xml URI")
        if ' style="' in text:
            fail(f"{rel}: contains inline style attribute violating style-src 'self' CSP")
        if "127.0.0.1:8080/api" in text or "kaaval.home" in text:
            fail(f"{rel}: public page references private household endpoint")

        # Exact ordered nav items.
        nav_match = re.search(r'<ul id="site-menu".*?</ul>', text, re.S)
        if not nav_match:
            fail(f"{rel}: missing primary nav menu")
        labels = re.findall(r"<a [^>]*>(.*?)</a>", nav_match.group(0))
        if labels != REQUIRED_NAV:
            fail(f"{rel}: nav labels mismatch: {labels} != {REQUIRED_NAV}")

        # Verify internal hrefs exist under site/.
        for href in re.findall(r'href="(/[^"#?]*)(?:[#?][^"]*)?"', text):
            candidate = SITE / href.lstrip("/")
            if href.endswith("/"):
                ok = (candidate / "index.html").is_file()
            else:
                ok = candidate.is_file()
            if not ok:
                fail(f"{rel}: broken internal link {href}")

    # Vulnerabilities and Supply Chain share the sub-nav tabs and active primary nav item.
    for sub_rel in ["cve/index.html", "supply-chain/index.html"]:
        sub_text = (SITE / sub_rel).read_text(encoding="utf-8")
        if '<nav class="subnav-tabs"' not in sub_text:
            fail(f"{sub_rel}: missing Vulnerabilities sub-nav tabs")
        if 'href="/cve/" aria-current="page"' not in sub_text:
            fail(f"{sub_rel}: primary nav must highlight Vulnerabilities")

    # Watchlist must have noindex.
    wl_text = (SITE / "radar" / "watchlist" / "index.html").read_text(encoding="utf-8")
    if 'name="robots" content="noindex"' not in wl_text:
        fail("Watchlist page missing noindex meta tag")

    # Stylesheet must not use data:image/svg+xml or em dashes.
    css = (SITE / "styles.css").read_text(encoding="utf-8")
    if "data:image/svg+xml" in css:
        fail("styles.css contains inline data:image/svg+xml URI violating CSP")
    if "—" in css:
        fail("styles.css contains em dash")

    catalog_bytes = (SITE / "data" / "advisories.json").read_bytes()
    api_bytes = (SITE / "api" / "v1" / "advisories.json").read_bytes()
    if catalog_bytes != api_bytes:
        fail("/api/v1/advisories.json does not match /data/advisories.json")

    defs_path = SITE / "data" / "kaaval.kvsig"
    defs_manifest_path = SITE / "data" / "kaaval-defs.json"
    if defs_path.is_file() or defs_manifest_path.is_file():
        import hashlib

        if not (defs_path.is_file() and defs_manifest_path.is_file()):
            fail("kaaval.kvsig and kaaval-defs.json must both exist")
        manifest = json.loads(defs_manifest_path.read_text(encoding="utf-8"))
        actual_sha = hashlib.sha256(defs_path.read_bytes()).hexdigest()
        if manifest.get("sha256") != actual_sha:
            fail("kaaval-defs.json sha256 does not match kaaval.kvsig")
        if manifest.get("format") != "KVSIG1":
            fail("kaaval-defs.json format must be KVSIG1")

    # NK-507 / NK-901: verify published install.sh matches packaging/linux/install-kaaval.sh
    # and /downloads/ exposes the unified accessible platform tabs.
    published_installer = SITE / "install.sh"
    source_installer = ROOT / "packaging" / "linux" / "install-kaaval.sh"
    if not published_installer.is_file():
        fail("Missing site/install.sh")
    if published_installer.read_bytes() != source_installer.read_bytes():
        fail("site/install.sh does not match packaging/linux/install-kaaval.sh")
    dl_html = (SITE / "downloads" / "index.html").read_text(encoding="utf-8")
    for token in (
        "https://kaaval.pallattu.dev/install.sh",
        'role="tablist"',
        'id="macos"',
        'id="windows"',
        'id="linux"',
        'id="rpi"',
        'id="headless"',
    ):
        if token not in dl_html:
            fail(f"downloads/index.html missing required install token: {token}")

    print(
        f"PASS: {len(html_files)} HTML pages, {len(active)} active + {len(withdrawn)} withdrawn {mode} advisories, "
        f"{len(sitemap_locs)} sitemap URLs, zero broken links, strict CSP assets."
    )


if __name__ == "__main__":
    main()
