#!/usr/bin/env python3
"""Generate pure static HTML pages and sitemap.xml for kaaval.pallattu.dev.

Zero third-party dependencies (Python stdlib only, per NK-962).
Output lives under site/ and requires no runtime build step on Cloudflare.
"""

from __future__ import annotations

import html
import json
import re
from pathlib import Path
from urllib.parse import quote

ROOT = Path(__file__).resolve().parent.parent
SITE = ROOT / "site"
BASE_URL = "https://kaaval.pallattu.dev"
CATALOG_PATH = SITE / "data" / "advisories.json"
# The release that the download links point to. Updated by scripts/set_site_release.py.
RELEASE_PATH = SITE / "data" / "release.json"
VERSION_PATTERN = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+")
VERSION_TOKEN = "@VERSION@"

NAV_ITEMS = [
    ("home_nav", "Home", "/"),
    ("radar", "Threat Radar", "/radar/"),
    ("cve", "Vulnerabilities", "/cve/"),
    ("ai-security", "AI Security", "/ai-security/"),
    ("research", "Research", "/research/"),
    ("products", "Products", "/products/"),
    ("docs", "Docs", "/docs/"),
]

BRAND_SVG = """<svg class="brand-mark" viewBox="0 0 64 64" width="32" height="32" aria-hidden="true">
  <rect x="2" y="2" width="60" height="60" rx="14" fill="#0f172a" stroke="#4ade80" stroke-opacity="0.38" stroke-width="2"/>
  <path d="M32 13L15.5 20.3v13c0 11.2 7 19.6 16.5 22.7 9.5-3.1 16.5-11.5 16.5-22.7v-13L32 13z" fill="#4ade80" fill-opacity="0.16" stroke="#4ade80" stroke-width="3.6" stroke-linejoin="round"/>
  <path d="M26.6 24.6v16.4M38.2 24.6L28.5 32.8l9.7 8.2" fill="none" stroke="#e6fff0" stroke-width="4.2" stroke-linecap="round" stroke-linejoin="round"/>
</svg>"""


def esc(value: str | None) -> str:
    return html.escape(value or "", quote=True)


def load_release_version() -> str:
    version = json.loads(RELEASE_PATH.read_text(encoding="utf-8"))["version"]
    if not VERSION_PATTERN.fullmatch(version):
        raise ValueError(f"invalid version in {RELEASE_PATH}: {version!r}")
    return version


def render_nav(active: str) -> str:
    links = []
    for key, label, href in NAV_ITEMS:
        current = ' aria-current="page"' if key == active else ""
        links.append(f'          <li><a href="{href}"{current}>{esc(label)}</a></li>')
    dl_current = ' aria-current="page"' if active == "downloads" else ""
    links.append(f'          <li><a class="nav-cta" href="/downloads/"{dl_current}>Download</a></li>')
    return "\n".join(links)


def render_layout(
    *,
    title: str,
    description: str,
    canonical_path: str,
    active_nav: str,
    body_html: str,
    noindex: bool = False,
    include_radar_js: bool = False,
) -> str:
    canonical = f"{BASE_URL}{canonical_path}"
    robots_meta = '\n  <meta name="robots" content="noindex">' if noindex else ""
    radar_script = '\n  <script src="/radar-app.js" defer></script>' if include_radar_js else ""
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <meta name="color-scheme" content="light dark">{robots_meta}
  <title>{esc(title)}</title>
  <meta name="description" content="{esc(description)}">
  <meta property="og:type" content="website">
  <meta property="og:url" content="{esc(canonical)}">
  <meta property="og:title" content="{esc(title)}">
  <meta property="og:description" content="{esc(description)}">
  <meta property="og:image" content="{BASE_URL}/og-image.svg">
  <link rel="canonical" href="{esc(canonical)}">
  <link rel="icon" type="image/svg+xml" href="/favicon.svg">
  <link rel="stylesheet" href="/styles.css">
  <script src="/site.js" defer></script>{radar_script}
</head>
<body id="top">
  <a href="#main-content" class="skip-link">Skip to main content</a>

  <header class="site-header">
    <div class="header-inner">
      <a class="site-logo" href="/">
        {BRAND_SVG}
        <span class="brand-name">Kaaval</span>
      </a>

      <nav class="site-nav" aria-label="Primary">
        <button
          class="menu-button"
          type="button"
          popovertarget="site-menu"
          popovertargetaction="toggle"
          aria-controls="site-menu"
        >
          <svg class="menu-icon" viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true">
            <line x1="4" y1="7" x2="20" y2="7"/>
            <line x1="4" y1="12" x2="20" y2="12"/>
            <line x1="4" y1="17" x2="20" y2="17"/>
          </svg>
          <span>Menu</span>
        </button>

        <ul id="site-menu" class="site-menu" popover="auto">
{render_nav(active_nav)}
        </ul>
      </nav>
    </div>
  </header>

  <main id="main-content">
{body_html}
  </main>

  <footer class="site-footer">
    <div class="container footer-inner">
      <div class="footer-brand">
        <a class="site-logo" href="/">
          {BRAND_SVG}
          <span class="brand-name">Kaaval</span>
        </a>
        <p>Open-source cybersecurity for households, developers, and AI-powered systems. Licensed under Apache-2.0.</p>
      </div>

      <nav class="footer-links" aria-label="Footer">
        <div>
          <h2>Explore</h2>
          <ul>
            <li><a href="/radar/">Threat Radar</a></li>
            <li><a href="/cve/">Vulnerabilities</a></li>
            <li><a href="/supply-chain/">Supply Chain</a></li>
            <li><a href="/ai-security/">AI Security</a></li>
            <li><a href="/radar/watchlist/">Watchlist (local)</a></li>
          </ul>
        </div>
        <div>
          <h2>Products &amp; Docs</h2>
          <ul>
            <li><a href="/home/">Kaaval Home</a></li>
            <li><a href="/products/">All Products</a></li>
            <li><a href="/downloads/">Downloads</a></li>
            <li><a href="/docs/">Documentation</a></li>
            <li><a href="/research/">Research</a></li>
          </ul>
        </div>
        <div>
          <h2>Project</h2>
          <ul>
            <li><a href="https://github.com/pallattu/Kaaval">GitHub repository</a></li>
            <li><a href="https://github.com/pallattu/Kaaval/releases">Releases</a></li>
            <li><a href="https://github.com/pallattu/Kaaval/blob/main/SECURITY.md">Report a vulnerability</a></li>
            <li><a href="https://github.com/pallattu/Kaaval/blob/main/LICENSE">Apache-2.0 License</a></li>
          </ul>
        </div>
      </nav>
    </div>
    <div class="container footer-bottom">
      <p>kaaval.pallattu.dev · Personal, noncommercial open-source project by Jacob George (Apache-2.0). No accounts, no tracking cookies, no third-party scripts. Cloudflare hosts the static site and processes standard network metadata. Advisory and CVE summaries are informational only and provided as-is.</p>
    </div>
  </footer>
</body>
</html>
"""


SAMPLE_NOTICE = """    <div class="notice-banner" role="note">
      <div><strong>Sample preview data:</strong> Records shown here use reserved demo IDs (<code>CVE-9999-*</code>, <code>MAL-9999-*</code>, <code>AI-9999-*</code>) while live NVD, OSV, GHSA, CISA KEV, FIRST EPSS, and OpenSSF feeds are being connected.</div>
      <a href="/docs/#radar-methodology">Methodology</a>
    </div>"""


def page_home() -> str:
    return """    <section class="hero" aria-labelledby="hero-title">
      <div class="container hero-grid">
        <div class="hero-copy">
          <p class="eyebrow">
            <span class="status-dot" aria-hidden="true"></span>
            <span>Kaaval by Pallattu · Apache-2.0 · Open source</span>
          </p>
          <h1 id="hero-title">Open-source cybersecurity for households, developers, and AI systems.</h1>
          <p class="hero-lede">
            Protect your home network locally with Kaaval Home, search public security advisories on Threat Radar, and track vulnerabilities without creating an account or sending private data to the cloud.
          </p>
          <form class="search-bar" action="/cve/" method="get" role="search" aria-label="Search security advisories">
            <label for="home-search" class="visually-hidden">Search CVEs, packages, vendors, or AI tools</label>
            <input id="home-search" name="q" type="search" placeholder="Search CVE, package, Spring Boot, npm, MCP...">
            <button type="submit" class="btn btn-primary">Search advisories</button>
          </form>
          <div class="hero-actions">
            <a class="btn btn-primary" href="/downloads/">Download Kaaval Home</a>
            <a class="btn btn-secondary" href="/radar/">Open Threat Radar</a>
          </div>
          <p class="hero-note">
            Local-first and open source. No cloud accounts, no tracking cookies, and full transparency under Apache-2.0.
          </p>
        </div>

        <figure class="preview-frame" aria-labelledby="preview-caption">
          <div class="window-chrome" aria-hidden="true">
            <span class="window-dots">
              <span></span><span></span><span></span>
            </span>
            <span class="window-title">Kaaval · Household overview</span>
            <span class="window-pill">Active</span>
          </div>
          <div class="preview-body">
            <div class="preview-sidebar" aria-hidden="true">
              <div class="preview-nav-item is-active">Home</div>
              <div class="preview-nav-item">Network Security</div>
              <div class="preview-nav-item">Antivirus &amp; Endpoint</div>
              <div class="preview-nav-item">Parental Controls</div>
              <div class="preview-nav-item">Device Management</div>
              <div class="preview-nav-item">Threat Detection</div>
              <div class="preview-nav-item">Privacy Protection</div>
              <div class="preview-nav-item">Activity &amp; Reports</div>
            </div>
            <div class="preview-main">
              <div class="preview-cards">
                <div class="mini-card">
                  <span class="mini-label">Network Security</span>
                  <strong class="mini-state state-good">Quad9 + 4 packs</strong>
                </div>
                <div class="mini-card">
                  <span class="mini-label">Parental Controls</span>
                  <strong class="mini-state">Kids profile ready</strong>
                </div>
                <div class="mini-card">
                  <span class="mini-label">Device Management</span>
                  <strong class="mini-state">LAN + Wi-Fi discovery</strong>
                </div>
                <div class="mini-card">
                  <span class="mini-label">Threat Detection</span>
                  <strong class="mini-state state-good">10m grouped alerts</strong>
                </div>
                <div class="mini-card">
                  <span class="mini-label">Privacy Protection</span>
                  <strong class="mini-state">Local SQLite · 24h</strong>
                </div>
                <div class="mini-card">
                  <span class="mini-label">Antivirus &amp; Endpoint</span>
                  <strong class="mini-state state-muted">In design</strong>
                </div>
              </div>
              <div class="preview-footer-bar">
                <span>Policy backups exclude browsing history</span>
                <span class="mono">127.0.0.1:5354</span>
              </div>
            </div>
          </div>
          <figcaption id="preview-caption" class="preview-caption">
            Illustrative layout of Kaaval Home's local, server-rendered dashboard across its six capabilities.
          </figcaption>
        </figure>
      </div>
    </section>

    <section class="principles" aria-label="Core principles">
      <div class="container principles-grid">
        <article class="principle">
          <h2>Zero cloud required</h2>
          <p>
            Kaaval Home runs entirely on your own Mac, Linux PC, or Raspberry Pi. Policy backups (<code>kaaval.db</code>) never include browsing history, and public pages never touch private home devices.
          </p>
        </article>
        <article class="principle">
          <h2>Evidence over hype</h2>
          <p>
            Threat Radar keeps CVSS severity, CISA KEV confirmed exploitation, and dated FIRST EPSS probability scores clearly separated. Missing or stale data is labeled honestly.
          </p>
        </article>
        <article class="principle">
          <h2>Open and reversible</h2>
          <p>
            Open source under Apache-2.0 with memory-safe defaults and built-in DNS rollback to restore your previous network settings anytime.
          </p>
        </article>
      </div>
    </section>

    <section id="capabilities" class="section" aria-labelledby="areas-title">
      <div class="container">
        <header class="section-header">
          <p class="section-eyebrow">One public origin</p>
          <h2 id="areas-title">Choose a product or research area</h2>
          <p class="section-lede">
            Available pre-release features and planned modules are clearly labeled so you always know what works today.
          </p>
        </header>

        <div class="cap-grid">
          <article class="cap-card">
            <div class="cap-head"><h3><a href="/home/">Kaaval Home</a></h3></div>
            <p>Local-first DNS filtering, parental controls, device discovery, alerts, and privacy controls for macOS, Windows, Ubuntu, and Raspberry Pi.</p>
            <p class="cap-status"><span class="badge badge-live">Pre-release</span></p>
          </article>
          <article class="cap-card">
            <div class="cap-head"><h3><a href="/radar/">Threat Radar</a></h3></div>
            <p>Public advisory overview covering critical CVEs, CISA KEV exploitation, malicious packages, AI tooling alerts, and source freshness.</p>
            <p class="cap-status"><span class="badge badge-staged">Synthetic preview</span></p>
          </article>
          <article class="cap-card">
            <div class="cap-head"><h3><a href="/cve/">Vulnerabilities</a></h3></div>
            <p>Search deduplicated CVE, GHSA, and OSV records by ID, package, ecosystem, version, severity, exploitation evidence, and fix status.</p>
            <p class="cap-status"><span class="badge badge-staged">Synthetic preview</span></p>
          </article>
          <article class="cap-card">
            <div class="cap-head"><h3><a href="/supply-chain/">Supply Chain</a></h3></div>
            <p>Check npm, PyPI, Maven, and Rust crates for confirmed malicious releases versus vulnerable versions and unknown fix states.</p>
            <p class="cap-status"><span class="badge badge-staged">Phase 2 preview</span></p>
          </article>
          <article class="cap-card">
            <div class="cap-head"><h3><a href="/ai-security/">AI Security</a></h3></div>
            <p>Track coding agents, MCP servers, plugins, and skills with OWASP categories, conditions, and safe configuration guidance.</p>
            <p class="cap-status"><span class="badge badge-staged">Phase 3 preview</span></p>
          </article>
          <article class="cap-card">
            <div class="cap-head"><h3><a href="/products/">Antivirus &amp; Endpoint</a></h3></div>
            <p>Private, offline file scanning and local definitions, kept separate from home network filtering.</p>
            <p class="cap-status"><span class="badge badge-staged">Pre-release (experimental)</span></p>
          </article>
        </div>
      </div>
    </section>

    <section id="download" class="section section-alt" aria-labelledby="download-title">
      <div class="container">
        <header class="section-header">
          <p class="section-eyebrow">Get Kaaval Home</p>
          <h2 id="download-title">Pre-release downloads for home hardware</h2>
          <p class="section-lede">
            Prebuilt installers with SHA-256 checksums are published on GitHub Releases. Visit <a href="/downloads/">Downloads</a> for checksum verification and source build commands.
          </p>
        </header>
        <div class="download-grid">
          <article class="download-card">
            <h3>macOS</h3>
            <p class="download-meta">Apple Silicon &amp; Intel · <code>.dmg</code></p>
            <p>Menu-bar shield, Dock app, Touch ID Keychain unlock, and native password prompts for background DNS protection.</p>
            <a class="btn btn-primary btn-block" href="/downloads/#macos">Get macOS build</a>
          </article>
          <article class="download-card">
            <h3>Windows</h3>
            <p class="download-meta">64-bit x86-64 · <code>.zip</code></p>
            <p>Standalone <code>kaaval.exe</code> with web dashboard and PowerShell startup task installer (no DNS changes without consent).</p>
            <a class="btn btn-secondary btn-block" href="/downloads/#windows">Get Windows build</a>
          </article>
          <article class="download-card">
            <h3>Raspberry Pi</h3>
            <p class="download-meta">64-bit OS · <code>.tar.gz</code></p>
            <p>Always-on low-power home DNS node managed by <code>systemd</code> with least-privilege binding.</p>
            <a class="btn btn-secondary btn-block" href="/downloads/#rpi">Raspberry Pi guide</a>
          </article>
          <article class="download-card">
            <h3>Ubuntu / Debian</h3>
            <p class="download-meta">x86-64 &amp; ARM64 · <code>.deb</code></p>
            <p>Upgrade-safe package with <code>WebKitGTK</code> window, <code>pkexec</code> elevation, and headless <code>systemd</code> service.</p>
            <a class="btn btn-secondary btn-block" href="/downloads/#linux">View .deb releases</a>
          </article>
        </div>
      </div>
    </section>

    <section id="faq" class="section" aria-labelledby="faq-title">
      <div class="container faq-container">
        <header class="section-header">
          <p class="section-eyebrow">Questions &amp; honest limits</p>
          <h2 id="faq-title">Frequently asked questions</h2>
        </header>
        <section class="accordion" aria-labelledby="faq-title">
          <details>
            <summary>Does Kaaval send my browsing history to the cloud?</summary>
            <div class="faq-body"><p>No. Recent domain activity stays on your own hardware in a local SQLite file (<code>activity.db</code>, WAL mode, <code>0600</code> on Unix, 24h retention). Policy backups never include browsing history.</p></div>
          </details>
          <details>
            <summary>Is Threat Radar live yet?</summary>
            <div class="faq-body"><p>Not yet. Current Radar and CVE pages run on a clearly labeled sample preview (<code>CVE-9999-*</code>) while live advisory feed ingestion is being connected.</p></div>
          </details>
          <details>
            <summary>What can DNS filtering not stop?</summary>
            <div class="faq-body"><p>DNS rules apply to new lookups. Cached answers, VPNs, app-level encrypted DNS, and existing streams can bypass DNS rules. See the <a href="https://github.com/pallattu/Kaaval/blob/main/docs/bypass-paths.md">bypass paths guide</a> for details.</p></div>
          </details>
          <details>
            <summary>Does Kaaval require any cloud account or subscription?</summary>
            <div class="faq-body"><p>No. Kaaval Home runs locally on your own hardware and Threat Radar is free to search and read with no registration or tracking cookies.</p></div>
          </details>
        </section>
      </div>
    </section>"""


def page_radar() -> str:
    return f"""    <section class="page-hero">
      <div class="container">
        <p class="section-eyebrow">Public security intelligence</p>
        <h1>Threat Radar</h1>
        <p>Track critical vulnerabilities, confirmed CISA KEV exploitation, malicious packages, and AI tooling alerts with explicit source freshness and honest uncertainty.</p>
{SAMPLE_NOTICE}
        <div class="notice-banner notice-stale" data-stale-banner hidden></div>
      </div>
    </section>

    <section class="section" data-radar-overview aria-labelledby="radar-metrics-title">
      <div class="container">
        <h2 id="radar-metrics-title" class="visually-hidden">Threat Radar summary metrics</h2>
        <div class="metric-grid">
          <a class="metric-card" href="/cve/?sev=critical&amp;status=active">
            <span class="metric-label">Critical CVEs (active)</span>
            <span class="metric-value" data-metric="critical">-</span>
            <span class="metric-sub">Excludes withdrawn &amp; malicious pkg</span>
          </a>
          <a class="metric-card" href="/cve/?kev=true&amp;status=active">
            <span class="metric-label">Known exploited (KEV)</span>
            <span class="metric-value" data-metric="kev">-</span>
            <span class="metric-sub">Observed exploitation only</span>
          </a>
          <a class="metric-card" href="/supply-chain/">
            <span class="metric-label">Malicious packages</span>
            <span class="metric-value" data-metric="malicious">-</span>
            <span class="metric-sub">Confirmed malicious releases</span>
          </a>
          <a class="metric-card" href="/ai-security/">
            <span class="metric-label">AI security alerts</span>
            <span class="metric-value" data-metric="ai">-</span>
            <span class="metric-sub">Agents, MCP servers &amp; plugins</span>
          </a>
        </div>

        <p class="results-meta" data-radar-summary>Loading catalog summary...</p>

        <h2>Recent advisories</h2>
        <div class="advisory-list" data-advisory-list>
          <p>Loading sample advisories...</p>
        </div>

        <h2 class="mt-2-5">Source status &amp; freshness</h2>
        <div class="sources-grid" data-sources-grid></div>
        <p class="table-footnote">
          Want to track specific technologies locally? Open your <a href="/radar/watchlist/">local technology watchlist</a> (stored only in this browser, no account).
        </p>
      </div>
    </section>"""


def page_cve_index() -> str:
    return f"""    <section class="page-hero">
      <div class="container">
        <p class="section-eyebrow">Advisory catalog</p>
        <h1>Vulnerabilities &amp; Advisory Search</h1>
        <p>Search deduplicated CVE, GHSA, and OSV records by ID, alias, package, version, vendor, framework, or AI tool. Filters update the URL so every public search is shareable.</p>
{SAMPLE_NOTICE}
        <div class="notice-banner notice-stale" data-stale-banner hidden></div>
      </div>
    </section>

    <section class="section" aria-label="Search and results">
      <div class="container">
{render_vuln_tabs("cve")}
        <form id="cve-search-form" class="filter-bar" role="search">
          <div class="filter-field">
            <label for="f-q">Query (ID, alias, package, version)</label>
            <input id="f-q" name="q" type="search" placeholder="e.g. CVE-2026-155117, lodash, requests">
          </div>
          <div class="filter-field">
            <label for="f-eco">Ecosystem</label>
            <select id="f-eco" name="eco">
              <option value="">All ecosystems</option>
              <option value="npm">npm</option>
              <option value="maven">Maven</option>
              <option value="pypi">PyPI</option>
              <option value="crates.io">Rust crates</option>
              <option value="generic">Generic / Cloud</option>
            </select>
          </div>
          <div class="filter-field">
            <label for="f-sev">Severity</label>
            <select id="f-sev" name="sev">
              <option value="">Any severity</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </div>
          <div class="filter-field">
            <label for="f-kev">Exploitation</label>
            <select id="f-kev" name="kev">
              <option value="">Any</option>
              <option value="true">CISA KEV listed</option>
              <option value="false">Not in KEV</option>
            </select>
          </div>
          <div class="filter-field">
            <label for="f-fix">Fix status</label>
            <select id="f-fix" name="fix">
              <option value="">Any</option>
              <option value="true">Fix available</option>
              <option value="false">Fix unknown / remove</option>
            </select>
          </div>
          <div class="filter-field">
            <label for="f-status">Record state</label>
            <select id="f-status" name="status">
              <option value="active">Active only</option>
              <option value="withdrawn">Withdrawn only</option>
              <option value="all">Include withdrawn</option>
            </select>
          </div>
          <div class="filter-field">
            <label for="f-version">Affected version</label>
            <input id="f-version" name="version" type="text" placeholder="e.g. 1.2.0">
          </div>
          <div class="filter-field">
            <label for="f-from">Updated from</label>
            <input id="f-from" name="from" type="date">
          </div>
          <div class="filter-field">
            <label for="f-to">Updated to</label>
            <input id="f-to" name="to" type="date">
          </div>
          <div class="filter-actions">
            <button type="submit" class="btn btn-primary">Search</button>
            <button type="button" class="btn btn-secondary" data-reset-filters>Reset</button>
          </div>
        </form>

        <div class="results-meta">
          <span data-results-meta>Loading catalog...</span>
          <button type="button" id="copy-search-link" class="btn btn-secondary">Copy shareable link</button>
        </div>
        <p id="search-copy-status" class="visually-hidden" role="status" aria-live="polite"></p>

        <div class="advisory-list" data-cve-results></div>
      </div>
    </section>"""


def render_vuln_tabs(active: str) -> str:
    cve_current = ' aria-current="page"' if active == "cve" else ""
    sc_current = ' aria-current="page"' if active == "supply-chain" else ""
    return (
        '        <nav class="subnav-tabs" aria-label="Vulnerabilities sections">\n'
        f'          <a class="subnav-tab" href="/cve/"{cve_current}>Advisories &amp; CVEs</a>\n'
        f'          <a class="subnav-tab" href="/supply-chain/"{sc_current}>Supply Chain &amp; Packages</a>\n'
        "        </nav>"
    )


def catalog_notice(catalog: dict) -> str:
    if catalog.get("catalogMode") == "live":
        gen = esc(catalog.get("generatedAt", ""))
        return (
            '    <div class="notice-banner" role="note">\n'
            f'      <div><strong>Live public feed snapshot:</strong> Showing real advisories fetched from CISA KEV, FIRST EPSS, OSV.dev, and OpenSSF Malicious Packages (generated <code>{gen}</code>). Check upstream links on each advisory for vendor patches.</div>\n'
            '    </div>'
        )
    return (
        '    <div class="notice-banner" role="note">\n'
        '      <div><strong>Sample preview data:</strong> Records shown here use reserved demo IDs (<code>CVE-9999-*</code>, <code>MAL-9999-*</code>, <code>AI-9999-*</code>) while live feeds are being connected.</div>\n'
        '    </div>'
    )


def page_advisory_detail(adv: dict, notice_html: str) -> str:
    aliases_html = ", ".join(f"<code>{esc(a)}</code>" for a in adv.get("aliases", [adv["id"]]))
    withdrawn_banner = ""
    if adv["status"] == "withdrawn":
        withdrawn_banner = (
            '        <div class="notice-banner notice-stale" role="note">'
            '<strong>Withdrawn advisory:</strong> This record is preserved for link permanence and transparency. '
            'It is excluded from active Threat Radar counts.</div>\n'
        )
    epss_text = (
        f"{adv['epss']['score'] * 100:.1f}% ({adv['epss']['date']}, 30-day prediction)"
        if adv.get("epss")
        else "Unknown (not available)"
    )
    cvss_text = f"{adv['cvss']:.1f}" if isinstance(adv.get("cvss"), (int, float)) else "Not assigned"
    kev_text = f"Listed ({adv['kevDateAdded']})" if adv.get("kev") else "Not listed (does not guarantee safety)"
    fix_text = (
        esc(adv["fixedVersion"])
        if adv.get("fixAvailable") and adv.get("fixedVersion")
        else ("Remove package" if adv["kind"] == "malicious_package" else "Unknown")
    )
    owasp_row = f"<dt>OWASP category</dt><dd>{esc(adv['owasp'])}</dd>" if adv.get("owasp") else ""
    ai_tools_row = (
        f"<dt>Tracked AI tools</dt><dd>{esc(', '.join(adv['aiTools']))}</dd>" if adv.get("aiTools") else ""
    )
    links = adv.get("sourceLinks") or []
    links_html = (
        "<dt>Upstream sources</dt><dd>"
        + ", ".join(
            f'<a href="{esc(l["url"])}" rel="noopener noreferrer">{esc(l["label"])}</a>'
            for l in links
            if isinstance(l, dict) and l.get("url", "").startswith("https://")
        )
        + "</dd>"
        if links
        else ""
    )
    mitigation_text = (
        adv.get("interimMitigation")
        or "No interim mitigation guidance published upstream yet. Monitor vendor updates or restrict exposure until a fixed release is available."
    )
    corrections = adv.get("corrections") or []
    corrections_html = (
        "<ul>"
        + "".join(
            f"<li><strong>{esc(str(c.get('date') or 'Undated'))}</strong> ({esc(str(c.get('kind') or 'update'))}): {esc(str(c.get('note') or ''))}</li>"
            for c in corrections
            if isinstance(c, dict)
        )
        + "</ul>"
        if corrections
        else "<p>No corrections or withdrawals recorded.</p>"
    )

    return f"""    <section class="page-hero">
      <div class="container">
        <p class="crumb"><a href="/radar/">Threat Radar</a> / <a href="/cve/">Vulnerabilities</a> / {esc(adv['id'])}</p>
        <h1>{esc(adv['id'])}: {esc(adv['title'])}</h1>
        <p>{esc(adv['summary'])}</p>
{notice_html}
{withdrawn_banner}      </div>
    </section>

    <section class="section">
      <div class="container detail-layout">
        <div>
          <div class="detail-panel">
            <div class="view-tabs" role="tablist" aria-label="Advisory explanation views">
              <button type="button" class="view-tab" role="tab" aria-selected="true" aria-controls="panel-exec" id="tab-exec" data-view="exec">Executive impact</button>
              <button type="button" class="view-tab" role="tab" aria-selected="false" aria-controls="panel-dev" id="tab-dev" data-view="dev">Developer remediation</button>
              <button type="button" class="view-tab" role="tab" aria-selected="false" aria-controls="panel-evid" id="tab-evid" data-view="evid">Security evidence</button>
            </div>
            <div id="panel-exec" role="tabpanel" aria-labelledby="tab-exec" data-view-panel="exec">
              <h2>Executive impact</h2>
              <p>{esc(adv['views']['executive'])}</p>
            </div>
            <div id="panel-dev" role="tabpanel" aria-labelledby="tab-dev" data-view-panel="dev" hidden>
              <h2>Developer remediation</h2>
              <p>{esc(adv['views']['developer'])}</p>
            </div>
            <div id="panel-evid" role="tabpanel" aria-labelledby="tab-evid" data-view-panel="evid" hidden>
              <h2>Security evidence</h2>
              <p>{esc(adv['views']['evidence'])}</p>
            </div>
          </div>

          <div class="detail-panel">
            <h2>Interim mitigation</h2>
            <p>{esc(mitigation_text)}</p>
            <h2>How to verify the fix</h2>
            <p>{esc(adv['verification'])}</p>
            <h2>What remains uncertain</h2>
            <p>{esc(adv['uncertain'])}</p>
            <h2>Source disagreements &amp; corrections</h2>
            <p>{esc(adv['disagreements'])}</p>
            <h3>Correction history</h3>
            {corrections_html}
          </div>
        </div>

        <aside class="detail-sidebar-card" aria-label="Advisory facts">
          <dl>
            <dt>Merged aliases</dt><dd>{aliases_html}</dd>
            <dt>Ecosystem &amp; package</dt><dd><code>{esc(adv['ecosystem'])}</code> · <code>{esc(adv['package'])}</code></dd>
            <dt>Affected range</dt><dd><code>{esc(adv['affectedRange'])}</code></dd>
            <dt>Fixed version</dt><dd>{fix_text}</dd>
            <dt>Severity / CVSS</dt><dd>{esc(adv['severity'].capitalize())} ({esc(cvss_text)})</dd>
            <dt>CISA KEV status</dt><dd>{esc(kev_text)}</dd>
            <dt>FIRST EPSS</dt><dd>{esc(epss_text)}</dd>
            {owasp_row}
            {ai_tools_row}
            <dt>Published / Updated</dt><dd>{esc(adv['published'])} / {esc(adv['updated'])}</dd>
            <dt>Sources</dt><dd>{esc(', '.join(s.upper() for s in adv.get('sources', [])))}</dd>
            {links_html}
          </dl>
        </aside>
      </div>
    </section>"""


def page_supply_chain() -> str:
    return f"""    <section class="page-hero">
      <div class="container">
        <p class="section-eyebrow">Phase 2 preview</p>
        <h1>Supply Chain &amp; Package Lookup</h1>
        <p>Check exact ecosystem, package name, and version across npm, PyPI, Maven, and Rust crates. Confirmed malicious releases are separated from ordinary vulnerabilities and unknown fix states.</p>
{SAMPLE_NOTICE}
      </div>
    </section>

    <section class="section">
      <div class="container">
{render_vuln_tabs("supply-chain")}
        <form id="pkg-lookup-form" class="watchlist-form" role="search" aria-label="Package version lookup">
          <div class="filter-field">
            <label for="pkg-eco">Ecosystem</label>
            <select id="pkg-eco" name="ecosystem">
              <option value="npm">npm</option>
              <option value="pypi">PyPI</option>
              <option value="maven">Maven</option>
              <option value="crates.io">Rust crates</option>
            </select>
          </div>
          <div class="filter-field">
            <label for="pkg-name">Exact package name</label>
            <input id="pkg-name" name="package" type="text" placeholder="e.g. lodash or requests">
          </div>
          <div class="filter-field">
            <label for="pkg-ver">Version (optional)</label>
            <input id="pkg-ver" name="version" type="text" placeholder="e.g. 1.6.2">
          </div>
          <button type="submit" class="btn btn-primary">Check package</button>
        </form>
        <div data-pkg-results></div>

        <h2 class="mt-2">Sample package advisories</h2>
        <div class="advisory-list" data-malicious-list></div>

        <section class="panel sbom-panel" aria-labelledby="sbom-title">
          <h2 id="sbom-title">Compare a local lockfile or SBOM (never uploaded)</h2>
          <p class="hint">Paste lines from a <code>requirements.txt</code>, <code>package.json</code>, SPDX, or CycloneDX JSON inventory. Parsing runs strictly inside your browser; no package lists or files leave this device.</p>
          <form id="sbom-form" class="sbom-form">
            <label for="sbom-input" class="visually-hidden">Paste lockfile or SBOM content</label>
            <textarea id="sbom-input" name="inventory" rows="6" placeholder="Example:&#10;requests==2.31.0&#10;lodash@4.17.20" class="sbom-textarea"></textarea>
            <div class="filter-actions">
              <button type="submit" class="btn btn-primary">Compare locally</button>
              <button type="button" class="btn btn-secondary" id="sbom-clear">Clear</button>
            </div>
          </form>
          <div data-sbom-results class="mt-1"></div>
        </section>

        <section class="panel mt-2" aria-labelledby="local-audit-tools-title">
          <h2 id="local-audit-tools-title">Local reachability triage &amp; editor tooling</h2>
          <p class="hint">Run the same Threat Radar catalogs offline on your project lockfiles and source code with zero uploads.</p>
          <div class="two-col mt-1">
            <article class="info-card">
              <h3><code>kaaval-audit</code> CLI &amp; GitHub Action</h3>
              <p>Deterministic static reachability for JS/TS, Python, and Rust with KEV/EPSS/<code>MAL-*</code> triage, OpenVEX v0.2.0 export, minimal safe upgrade hints, and exit codes <code>0</code> / <code>2</code> for CI gates.</p>
              <p><a href="https://github.com/pallattu/Kaaval/tree/main/packaging/github-action">GitHub Action docs</a></p>
            </article>
            <article class="info-card">
              <h3>VS Code Extension (<code>Pallattu</code>, MIT)</h3>
              <p>Offline-first extension with inline diagnostics on reachable import and call lines, a sidebar call-chain tree view, one-click OpenVEX export, safe-upgrade previews, and local MCP config checks.</p>
              <p><a href="https://github.com/pallattu/Kaaval/tree/main/packages/vscode">Extension source</a></p>
            </article>
          </div>
        </section>
      </div>
    </section>"""


def page_ai_security() -> str:
    return f"""    <section class="page-hero">
      <div class="container">
        <p class="section-eyebrow">Phase 3 preview</p>
        <h1>AI Agent &amp; Tooling Security</h1>
        <p>Track sourced advisories for Claude Code, Codex, GitHub Copilot, Cursor, Google Antigravity, MCP servers, plugins, skills, and agent frameworks.</p>
{SAMPLE_NOTICE}
      </div>
    </section>

    <section class="section">
      <div class="container">
        <h2>Tracked sample alerts</h2>
        <div class="advisory-list" data-ai-results></div>

        <div class="two-col mt-2">
          <article class="info-card">
            <h3>General hardening checklist (not incident reports)</h3>
            <ul>
              <li>Require approval before agents run shell commands or modify sensitive files.</li>
              <li>Pin MCP servers and extensions to trusted publishers and reviewed versions.</li>
              <li>Keep credentials, private prompts, and production tokens out of repository text.</li>
              <li>Review every new dependency for license, security, and maintainability before approving it.</li>
            </ul>
          </article>
          <article class="info-card">
            <h3>Local agent security self-assessment</h3>
            <p>Answers stay strictly in this browser. No prompts, credentials, or repository details are ever sent anywhere.</p>
            <form id="agent-assess-form" class="assess-form">
              <label class="assess-check"><input type="checkbox" name="check" value="approval"> <span>Require human approval before agents run shell commands or edit sensitive files.</span></label>
              <label class="assess-check"><input type="checkbox" name="check" value="trust"> <span>Use only reviewed, pinned MCP servers, plugins, and extensions.</span></label>
              <label class="assess-check"><input type="checkbox" name="check" value="secrets"> <span>Keep credentials, API tokens, and private customer data outside prompts and repos.</span></label>
              <label class="assess-check"><input type="checkbox" name="check" value="deps"> <span>Require explicit review before adding any new third-party dependency.</span></label>
              <label class="assess-check"><input type="checkbox" name="check" value="least_priv"> <span>Limit agent filesystem and network permissions to the active workspace only.</span></label>
              <div class="filter-actions mt-04">
                <button type="submit" class="btn btn-primary">Check readiness</button>
                <button type="button" class="btn btn-secondary" id="assess-reset">Reset</button>
              </div>
            </form>
            <div data-assess-result role="status" aria-live="polite" class="mt-065"></div>
          </article>
        </div>
      </div>
    </section>"""


def page_research() -> str:
    return """    <section class="page-hero">
      <div class="container">
        <p class="section-eyebrow">Phase 7 · Editorial &amp; disclosure</p>
        <h1>Kaaval Research &amp; Advisories</h1>
        <p>Original incident reviews, root-cause analyses, defensive guidance, and coordinated vulnerability disclosure for Kaaval.</p>
      </div>
    </section>

    <section class="section">
      <div class="container two-col">
        <article class="info-card">
          <h2>Report a vulnerability privately</h2>
          <p>Do not file public issues for suspected security bugs in Kaaval. Follow our private reporting process and coordinated disclosure guidelines.</p>
          <p><a class="btn btn-primary" href="https://github.com/pallattu/Kaaval/blob/main/SECURITY.md">Read SECURITY.md</a></p>
        </article>
        <article class="info-card">
          <h2>Editorial policy</h2>
          <ul>
            <li>Every published advisory cites upstream sources and records correction history.</li>
            <li>General security advice is separated from confirmed product incidents.</li>
            <li>Coordinated disclosure and advisory identifiers (<code>KSA-YYYY-NNNN</code>) are documented in <a href="https://github.com/pallattu/Kaaval/blob/main/docs/research-disclosure.md">research-disclosure.md</a>.</li>
          </ul>
        </article>
      </div>
      <div class="container mt-2">
        <article class="info-card">
          <h2>Published research</h2>
          <ul>
            <li><strong><a href="https://github.com/pallattu/Kaaval/blob/main/docs/advisories/KSA-2026-0001.md">KSA-2026-0001</a></strong> (2026-12-21): DNS Recovery and Policy Reload Hardening. Attributed timeline, root causes, defensive recommendations, and correction-reporting process.</li>
          </ul>
        </article>
      </div>
    </section>"""


def page_products(version: str) -> str:
    return """    <section class="page-hero">
      <div class="container">
        <p class="section-eyebrow">Product lineup</p>
        <h1>Kaaval Products</h1>
        <p>Clear status for every module under Kaaval by Pallattu. Pre-release software is available today; planned modules are labeled honestly.</p>
      </div>
    </section>

    <section class="section">
      <div class="container cap-grid">
        <article class="cap-card">
          <div class="cap-head"><h3><a href="/home/">Kaaval Home</a></h3></div>
          <p>Open-source household DNS filtering, parental controls, device discovery, alerts, and local privacy controls for macOS, Windows, Ubuntu, and Raspberry Pi.</p>
          <p class="cap-status"><span class="badge badge-live">Pre-release (v@VERSION@)</span></p>
        </article>
        <article class="cap-card">
          <div class="cap-head"><h3><a href="/radar/">Threat Radar</a></h3></div>
          <p>Public vulnerability search, CISA KEV / EPSS urgency context, supply-chain lookups, and AI tooling advisories with no account required.</p>
          <p class="cap-status"><span class="badge badge-staged">Synthetic preview</span></p>
        </article>
        <article class="cap-card">
          <div class="cap-head"><h3>Antivirus &amp; Endpoint</h3></div>
          <p>Private, offline file scanning, quarantine, and checksum-verified definitions (<code>kaaval.kvsig</code>), kept separate from home network filtering.</p>
          <p class="cap-status"><span class="badge badge-staged">Pre-release (experimental)</span></p>
        </article>
        <article class="cap-card">
          <div class="cap-head"><h3>Linux Gateway Mode</h3></div>
          <p>Optional routed gateway enforcement for internet pauses and quotas beyond DNS alone.</p>
          <p class="cap-status"><span class="badge badge-planned">Planned</span></p>
        </article>
        <article class="cap-card">
          <div class="cap-head"><h3><a href="/downloads/#windows">Windows</a></h3></div>
          <p>Standalone <code>kaaval.exe</code> CLI, web dashboard, and PowerShell startup task in <code>v@VERSION@</code>. Native desktop GUI and code-signed installer are planned.</p>
          <p class="cap-status"><span class="badge badge-live">Pre-release (v@VERSION@)</span></p>
        </article>
        <article class="cap-card">
          <div class="cap-head"><h3><a href="/supply-chain/">kaaval-audit CLI &amp; Action</a></h3></div>
          <p>Offline reachability-gated supply chain triage for JS/TS, Python, and Rust with KEV/EPSS/<code>MAL-*</code> prioritization, OpenVEX v0.2.0 export, and minimal safe upgrade checks.</p>
          <p class="cap-status"><span class="badge badge-staged">Source preview</span></p>
        </article>
        <article class="cap-card">
          <div class="cap-head"><h3><a href="https://github.com/pallattu/Kaaval/tree/main/packages/vscode">VS Code Extension (Pallattu)</a></h3></div>
          <p>Local, offline-first MIT extension surfacing reachable advisories inline, expandable call-chain sidebar views, OpenVEX export, safe-upgrade previews, and workspace MCP checks.</p>
          <p class="cap-status"><span class="badge badge-staged">Source preview</span></p>
        </article>
        <article class="cap-card">
          <div class="cap-head"><h3><a href="https://github.com/pallattu/Kaaval/blob/main/docs/mobile-companion.md">iOS &amp; Android Companions</a></h3></div>
          <p>Zero-dependency LAN admin apps with QR pairing, pinned TLS, biometric unlock, local discovery, and quick-pause widgets. Never runs a server on a phone; store builds are planned.</p>
          <p class="cap-status"><span class="badge badge-staged">Source / CI preview</span></p>
        </article>
      </div>
    </section>""".replace(VERSION_TOKEN, version)


def page_kaaval_home() -> str:
    return """    <section class="page-hero">
      <div class="container">
        <p class="section-eyebrow">Household security</p>
        <h1>Kaaval Home</h1>
        <p>One unified, local-first app protecting phones, laptops, TVs, and smart devices on your home network without requiring a cloud account or subscription.</p>
      </div>
    </section>

    <section class="section">
      <div class="container">
        <h2>Six household capabilities</h2>
        <div class="cap-grid mt-1-25">
          <article class="cap-card">
            <div class="cap-head"><h3>Network Security</h3></div>
            <p>Quad9 or Cloudflare Security upstreams (with optional DoT), SHA-256 verified feeds, wildcard rules, and rollback revisions.</p>
            <p class="cap-status"><span class="badge badge-live">Available</span></p>
          </article>
          <article class="cap-card">
            <div class="cap-head"><h3>Parental Controls</h3></div>
            <p>Family profiles, one-click Kids defaults, Safe Search, service groups (YouTube, TikTok, Roblox), bedtime schedules, and expiring overrides.</p>
            <p class="cap-status"><span class="badge badge-live">Available</span></p>
          </article>
          <article class="cap-card">
            <div class="cap-head"><h3>Device Management</h3></div>
            <p>LAN and Wi-Fi discovery with MAC, vendor, and hostname labels plus honest flags for private MACs and shared proxies.</p>
            <p class="cap-status"><span class="badge badge-live">Available</span></p>
          </article>
          <article class="cap-card">
            <div class="cap-head"><h3>Threat Detection</h3></div>
            <p>Grouped 10-minute alerts with workflow statuses and one-click 30-minute false-positive allow. DNS errors are never labeled as malware.</p>
            <p class="cap-status"><span class="badge badge-live">Available</span></p>
          </article>
          <article class="cap-card">
            <div class="cap-head"><h3>Privacy Protection</h3></div>
            <p>Encrypted upstream DNS checks, tracker pack controls, zero telemetry, and separate 24-hour local <code>activity.db</code>.</p>
            <p class="cap-status"><span class="badge badge-live">Available</span></p>
          </article>
          <article class="cap-card">
            <div class="cap-head"><h3>Antivirus &amp; Endpoint</h3></div>
            <p>Private, offline file scanning on your computer. The dashboard honestly shows <em>Not scanned yet</em> until a full scan completes.</p>
            <p class="cap-status"><span class="badge badge-staged">Pre-release (experimental)</span></p>
          </article>
        </div>

        <h2 class="mt-2-5">Four installation roles</h2>
        <div tabindex="0" role="region" aria-labelledby="roles-caption" class="table-wrapper">
          <table class="platform-table">
            <caption id="roles-caption" class="visually-hidden">Kaaval installation choices</caption>
            <thead>
              <tr><th scope="col">Choice in setup</th><th scope="col">What runs on this computer</th><th scope="col">Household access</th></tr>
            </thead>
            <tbody>
              <tr><th scope="row">Protect this computer</th><td><span>Local antivirus &amp; endpoint scanning (experimental)</span></td><td><span>Local settings only</span></td></tr>
              <tr><th scope="row">Protect my entire home network</th><td><span>Network filtering &amp; household policy service</span></td><td><span>Household administration</span></td></tr>
              <tr><th scope="row">Protect this computer and home network</th><td><span>Both local endpoint and network services</span></td><td><span>Household administration</span></td></tr>
              <tr><th scope="row">Connect to an existing household</th><td><span>Managed endpoint or management console only</span></td><td><span>Explicitly granted permissions</span></td></tr>
            </tbody>
          </table>
        </div>

        <div class="security-note">
          <h3>Honest limits of DNS filtering</h3>
          <p>DNS rules apply to new lookups sent to Kaaval. Cached answers, VPNs, encrypted DNS configured in browsers or apps, and already-open connections can bypass DNS rules. Smart TVs and consoles pointed at Kaaval DNS show DNS coverage only, never file scans.</p>
        </div>
      </div>
    </section>"""


def page_docs() -> str:
    return """    <section class="page-hero">
      <div class="container">
        <p class="section-eyebrow">Guides &amp; methodology</p>
        <h1>Documentation</h1>
        <p>Setup guides, compatibility tables, Threat Radar methodology, architecture decisions, and migration instructions.</p>
      </div>
    </section>

    <section class="section">
      <div class="container two-col">
        <article class="info-card">
          <h2>Setup &amp; compatibility</h2>
          <ul>
            <li><a href="/downloads/">Downloads &amp; SHA-256 verification</a></li>
            <li><a href="https://github.com/pallattu/Kaaval/blob/main/docs/platform-support.md">Platform support matrix</a></li>
            <li><a href="https://github.com/pallattu/Kaaval/blob/main/docs/raspberry-pi.md">Raspberry Pi installation guide</a></li>
            <li><a href="https://github.com/pallattu/Kaaval/blob/main/docs/packaging.md#windows-powershell--scheduled-task">Windows PowerShell &amp; scheduled task setup</a></li>
            <li><a href="https://github.com/pallattu/Kaaval/blob/main/docs/mobile-companion.md">iOS &amp; Android companion pairing guide</a></li>
            <li><a href="https://github.com/pallattu/Kaaval/blob/main/docs/lan-https.md">Optional LAN HTTPS setup</a></li>
          </ul>
        </article>
        <article class="info-card" id="radar-methodology">
          <h2>Threat Radar methodology</h2>
          <ul>
            <li><strong>CVSS severity:</strong> Technical severity score; never proof of active exploitation.</li>
            <li><strong>CISA KEV:</strong> Confirms known exploitation when listed. Absence from KEV does not prove safety.</li>
            <li><strong>FIRST EPSS:</strong> Dated 30-day probability estimate (prediction only, distinct from KEV).</li>
            <li><strong>Aliases &amp; withdrawals:</strong> Matching CVE/GHSA/OSV IDs deduplicate to one record; withdrawn items stay reachable via URL and are excluded from active counts.</li>
          </ul>
        </article>
        <article class="info-card">
          <h2>Architecture &amp; publishing</h2>
          <ul>
            <li><a href="https://github.com/pallattu/Kaaval/blob/main/docs/radar-architecture.md">Public site &amp; Threat Radar architecture</a></li>
            <li><a href="https://github.com/pallattu/Kaaval/blob/main/docs/bypass-paths.md">DNS bypass paths and limits</a></li>
            <li><a href="https://github.com/pallattu/Kaaval/blob/main/ROADMAP.md">Project roadmap</a></li>
            <li><a href="https://github.com/pallattu/Kaaval/blob/main/BACKLOG.md">Complete backlog</a></li>
          </ul>
        </article>
        <article class="info-card">
          <h2>Public API (<code>/api/v1</code>)</h2>
          <p>Read-only static JSON snapshots are published at <a href="/api/v1/advisories.json"><code>/api/v1/advisories.json</code></a>, <a href="/api/v1/changes.json"><code>/api/v1/changes.json</code></a>, and <a href="/api/v1/packages.json"><code>/api/v1/packages.json</code></a>. Dynamic query endpoints remain planned.</p>
          <p><span class="badge badge-live">Static snapshots live</span></p>
        </article>
      </div>
    </section>"""


def page_downloads(version: str) -> str:
    return """    <section class="page-hero">
      <div class="container">
        <p class="section-eyebrow">One install page · Checksums included</p>
        <h1>Install Kaaval</h1>
        <p>Choose your platform below. Prebuilt packages and SHA-256 checksums are published on GitHub Releases (current tag: <code>v@VERSION@</code> pre-release). All installers preserve existing settings and leave DNS unchanged until you choose to switch.</p>
      </div>
    </section>

    <section class="section">
      <div class="container">
        <div class="install-suggestion" id="suggested-install" role="status" aria-live="polite">
          <div>
            <strong>Choose your operating system below</strong>
            <p class="install-suggestion-detail">Pick macOS, Windows, Ubuntu / Debian, Raspberry Pi, or Headless Linux to see the matching installer and verification steps.</p>
          </div>
        </div>

        <div class="install-tabs">
          <div class="install-tablist" role="tablist" aria-label="Choose your platform">
            <button type="button" role="tab" id="tab-macos" aria-selected="true" tabindex="0" data-tab-panel="macos">macOS</button>
            <button type="button" role="tab" id="tab-windows" aria-selected="false" tabindex="-1" data-tab-panel="windows">Windows</button>
            <button type="button" role="tab" id="tab-linux" aria-selected="false" tabindex="-1" data-tab-panel="linux">Ubuntu / Debian</button>
            <button type="button" role="tab" id="tab-rpi" aria-selected="false" tabindex="-1" data-tab-panel="rpi">Raspberry Pi</button>
            <button type="button" role="tab" id="tab-headless" aria-selected="false" tabindex="-1" data-tab-panel="headless">Headless Linux</button>
          </div>

          <div class="install-panels">
            <div role="tabpanel" id="macos" aria-labelledby="tab-macos">
              <div class="install-panel-body">
                <h2>macOS</h2>
                <p class="download-meta">Apple Silicon (arm64) &amp; Intel (x86-64) · <code>.dmg</code> desktop app</p>
                <p>Open the <code>.dmg</code>, drag <strong>Kaaval.app</strong> to <strong>Applications</strong>, and launch it. Use the menu-bar shield to install the background service and protect Wi-Fi DNS through standard macOS password prompts.</p>
                <div class="install-action-row">
                  <a class="btn btn-primary" href="https://github.com/pallattu/Kaaval/releases/download/v@VERSION@/Kaaval-@VERSION@-macos-arm64.dmg">Download Apple Silicon (.dmg)</a>
                  <a class="btn btn-secondary" href="https://github.com/pallattu/Kaaval/releases/download/v@VERSION@/Kaaval-@VERSION@-macos-x86_64.dmg">Download Intel Mac (.dmg)</a>
                </div>
                <p class="download-submeta">
                  <a href="https://github.com/pallattu/Kaaval/releases/download/v@VERSION@/kaaval-macos-x86_64.tar.gz">Intel CLI (.tar.gz)</a> ·
                  <a href="https://github.com/pallattu/Kaaval/releases/tag/v@VERSION@">SHA-256 &amp; all assets</a> ·
                  <a href="https://github.com/pallattu/Kaaval/blob/main/docs/packaging.md">Packaging guide</a>
                </p>
              </div>
            </div>

            <div role="tabpanel" id="windows" aria-labelledby="tab-windows" hidden="until-found">
              <div class="install-panel-body">
                <h2>Windows (64-bit)</h2>
                <p class="download-meta">x86-64 · Pre-release bundle (code-signed single-file installer planned)</p>
                <p>Download and extract the bundle, then double-click <code>Install-Kaaval.cmd</code> to approve the standard Windows prompt and start the background service. Dashboard opens at <code>http://127.0.0.1:8080</code>. DNS settings are not modified automatically.</p>
                <div class="install-action-row">
                  <a class="btn btn-primary" href="https://github.com/pallattu/Kaaval/releases/download/v@VERSION@/kaaval-windows-x86_64.zip">Download Windows x86-64 (.zip)</a>
                </div>
                <p class="download-submeta">
                  <a href="https://github.com/pallattu/Kaaval/releases/download/v@VERSION@/kaaval-windows-x86_64.zip.sha256">SHA-256 checksum</a> ·
                  <a href="https://github.com/pallattu/Kaaval/blob/main/docs/packaging.md#windows-powershell--scheduled-task">Setup &amp; uninstall guide</a>
                </p>
              </div>
            </div>

            <div role="tabpanel" id="linux" aria-labelledby="tab-linux" hidden="until-found">
              <div class="install-panel-body">
                <h2>Ubuntu / Debian Desktop</h2>
                <p class="download-meta">x86-64 (amd64) &amp; ARM64 · Upgrade-safe <code>.deb</code></p>
                <p>Install the Debian package to preserve existing configs and rules across upgrades, run the <code>systemd</code> service, and open the thin <code>WebKitGTK</code> window from your application menu.</p>
                <div class="install-action-row">
                  <a class="btn btn-primary" href="https://github.com/pallattu/Kaaval/releases/download/v@VERSION@/kaaval_@VERSION@_amd64.deb">Download x86-64 (.deb)</a>
                  <a class="btn btn-secondary" href="https://github.com/pallattu/Kaaval/releases/download/v@VERSION@/kaaval_@VERSION@_arm64.deb">Download ARM64 (.deb)</a>
                </div>
                <p class="download-submeta">
                  <a href="https://github.com/pallattu/Kaaval/releases/tag/v@VERSION@">SHA-256 &amp; all assets</a> ·
                  <a href="https://github.com/pallattu/Kaaval/blob/main/docs/packaging.md">Setup guide</a>
                </p>
              </div>
            </div>

            <div role="tabpanel" id="rpi" aria-labelledby="tab-rpi" hidden="until-found">
              <div class="install-panel-body">
                <h2>Raspberry Pi (64-bit OS)</h2>
                <p class="download-meta"><code>aarch64</code> / ARM64 · Verified one-command install</p>
                <p>Detects Raspberry Pi OS 64-bit, downloads the latest matching bundle and <code>.sha256</code> file, verifies the checksum (and SLSA build provenance when <code>gh</code> is installed) strictly before calling <code>sudo</code>, then starts the least-privilege <code>systemd</code> service without changing DNS settings.</p>
                <figure class="source-box">
                  <figcaption id="rpi-caption" class="source-caption">
                    <span>One-command Raspberry Pi install</span>
                    <span class="copy">
                      <button type="button" class="copy-button" command="--copy" commandfor="rpi-cmd" aria-label="Copy Raspberry Pi install command">Copy command</button>
                    </span>
                  </figcaption>
                  <pre role="region" aria-labelledby="rpi-caption" tabindex="0"><code id="rpi-cmd">curl -fsSL https://kaaval.pallattu.dev/install.sh | bash</code></pre>
                </figure>
                <figure class="source-box install-secondary-box">
                  <figcaption id="rpi-inspect-caption" class="source-caption">
                    <span>Inspect first (recommended)</span>
                    <span class="copy">
                      <button type="button" class="copy-button" command="--copy" commandfor="rpi-inspect-cmd" aria-label="Copy inspect-first Raspberry Pi command">Copy command</button>
                    </span>
                  </figcaption>
                  <pre role="region" aria-labelledby="rpi-inspect-caption" tabindex="0"><code id="rpi-inspect-cmd">curl -fsSL https://kaaval.pallattu.dev/install.sh -o install-kaaval.sh
less install-kaaval.sh
bash install-kaaval.sh --platform rpi</code></pre>
                </figure>
                <p class="download-submeta">
                  <a href="/install.sh">View install.sh</a> ·
                  <a href="https://github.com/pallattu/Kaaval/releases/download/v@VERSION@/kaaval-rpi-@VERSION@-arm64.tar.gz">Direct ARM64 bundle (.tar.gz)</a> ·
                  <a href="https://github.com/pallattu/Kaaval/releases/download/v@VERSION@/kaaval-rpi-@VERSION@-arm64.tar.gz.sha256">SHA-256 checksum</a> ·
                  <a href="https://github.com/pallattu/Kaaval/blob/main/docs/raspberry-pi.md">Raspberry Pi guide</a>
                </p>
                <p class="install-note">After install: dashboard listens on <code>http://127.0.0.1:8080</code> (use <code>ssh -L 8080:127.0.0.1:8080 &lt;user&gt;@&lt;pi-ip&gt;</code> from a laptop). Uninstall anytime with <code>sudo /usr/local/share/kaaval/uninstall-kaaval.sh</code>.</p>
              </div>
            </div>

            <div role="tabpanel" id="headless" aria-labelledby="tab-headless" hidden="until-found">
              <div class="install-panel-body">
                <h2>Headless Linux (systemd)</h2>
                <p class="download-meta">64-bit <code>x86_64</code> &amp; <code>aarch64</code> · Verified one-command install</p>
                <p>Installs the matching Linux binary and least-privilege <code>systemd</code> service with <code>CAP_NET_BIND_SERVICE</code>. Verifies the SHA-256 checksum (and SLSA provenance when <code>gh</code> is installed) before requesting <code>sudo</code>, keeps existing <code>/etc/kaaval</code> settings, and leaves DNS untouched.</p>
                <figure class="source-box">
                  <figcaption id="linux-caption" class="source-caption">
                    <span>One-command headless Linux install</span>
                    <span class="copy">
                      <button type="button" class="copy-button" command="--copy" commandfor="linux-cmd" aria-label="Copy Linux install command">Copy command</button>
                    </span>
                  </figcaption>
                  <pre role="region" aria-labelledby="linux-caption" tabindex="0"><code id="linux-cmd">curl -fsSL https://kaaval.pallattu.dev/install.sh | bash -s -- --platform linux</code></pre>
                </figure>
                <p class="download-submeta">
                  <a href="/install.sh">View install.sh</a> ·
                  <a href="https://github.com/pallattu/Kaaval/releases/tag/v@VERSION@">All Linux archives &amp; SHA-256</a> ·
                  <a href="https://github.com/pallattu/Kaaval/blob/main/docs/packaging.md">Packaging guide</a>
                </p>
              </div>
            </div>
          </div>
          <p class="sr-status visually-hidden" role="status" aria-live="polite" id="copy-status"></p>
        </div>

        <p class="signing-note">
          Signing &amp; OS notes: Public macOS builds are currently ad-hoc signed until Developer ID notarization is enabled (on first open, allow the app in System Settings &gt; Privacy &amp; Security, or right-click &gt; Open). The macOS menu-bar app targets macOS 13.0+ on both Apple Silicon and Intel; older Intel Macs on macOS 10.12+ can run the standalone <code>kaaval-macos-x86_64.tar.gz</code> CLI. Windows builds are unsigned pre-releases and may show a SmartScreen warning until code signing is configured. For building and pairing the iOS and Android companion apps from source, see the <a href="https://github.com/pallattu/Kaaval/blob/main/docs/mobile-companion.md">mobile companion guide</a>.
        </p>

        <figure class="source-box">
          <figcaption id="source-caption" class="source-caption">
            <span>Run locally from source without sudo (loopback DNS on <code>127.0.0.1:5354</code>, dashboard on <code>http://127.0.0.1:8080</code>)</span>
            <span class="copy">
              <button type="button" class="copy-button" command="--copy" commandfor="source-cmd" aria-label="Copy source build commands">Copy commands</button>
            </span>
          </figcaption>
          <pre role="region" aria-labelledby="source-caption" tabindex="0"><code id="source-cmd">git clone https://github.com/pallattu/Kaaval.git
cd Kaaval
cargo test --workspace --locked
cargo build --locked --bin kaaval
./target/debug/kaaval init --dir ./kaaval-data
./target/debug/kaaval start --config ./kaaval-data/kaaval.conf</code></pre>
        </figure>
      </div>
    </section>""".replace(VERSION_TOKEN, version)


def page_watchlist() -> str:
    return f"""    <section class="page-hero">
      <div class="container">
        <p class="section-eyebrow">Local only · No account</p>
        <h1>Technology Watchlist</h1>
        <p>Save packages, frameworks, or AI tools strictly in this browser's <code>localStorage</code>. Nothing is uploaded, no account is needed, and this page is excluded from search indexing.</p>
{SAMPLE_NOTICE}
      </div>
    </section>

    <section class="section">
      <div class="container">
        <form id="watchlist-form" class="watchlist-form">
          <div class="filter-field">
            <label for="wl-eco">Ecosystem</label>
            <select id="wl-eco" name="ecosystem">
              <option value="maven">Maven / Java</option>
              <option value="npm">npm / Node.js</option>
              <option value="pypi">PyPI / Python</option>
              <option value="crates.io">Rust crates</option>
              <option value="ai">AI tooling</option>
              <option value="any">Any</option>
            </select>
          </div>
          <div class="filter-field">
            <label for="wl-name">Technology or package name</label>
            <input id="wl-name" name="name" type="text" required placeholder="e.g. lodash, requests, log4j-core, hyper">
          </div>
          <div class="filter-field">
            <label for="wl-ver">Version (optional)</label>
            <input id="wl-ver" name="version" type="text" placeholder="e.g. 3.2.7">
          </div>
          <button type="submit" class="btn btn-primary">Add to watchlist</button>
        </form>

        <div class="results-meta">
          <h2>Saved technologies (this browser only)</h2>
          <button type="button" id="clear-watchlist" class="btn btn-secondary">Clear all</button>
        </div>
        <div class="watchlist-items" data-watchlist-items></div>

        <h2>Sample catalog matches</h2>
        <div class="advisory-list" data-watchlist-matches></div>
      </div>
    </section>"""


def page_404() -> str:
    return """    <section class="page-hero">
      <div class="container">
        <p class="section-eyebrow">HTTP 404</p>
        <h1>Page not found</h1>
        <p>We could not find that page or advisory ID on kaaval.pallattu.dev. Try searching the advisory catalog or jump back to a main section.</p>
        <form class="search-bar" action="/cve/" method="get" role="search" aria-label="Search advisories">
          <label for="nf-search" class="visually-hidden">Search advisories</label>
          <input id="nf-search" name="q" type="search" placeholder="Search CVE ID, package, or product...">
          <button type="submit" class="btn btn-primary">Search</button>
        </form>
        <div class="hero-actions mt-1">
          <a class="btn btn-primary" href="/">Go home</a>
          <a class="btn btn-secondary" href="/radar/">Open Threat Radar</a>
          <a class="btn btn-secondary" href="/downloads/">Downloads</a>
        </div>
      </div>
    </section>"""


def write_page(rel_path: str, content: str) -> None:
    target = SITE / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")


def main() -> None:
    catalog = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
    pages = [
        ("index.html", "/", "home_nav", "Kaaval: Open-source cybersecurity for households, developers, and AI", "Local-first household cybersecurity and public Threat Radar advisory search by Pallattu. No cloud account, no subscription, Apache-2.0.", page_home(), False, False),
        ("radar/index.html", "/radar/", "radar", "Threat Radar | Kaaval", "Public vulnerability overview showing critical CVEs, CISA KEV status, malicious packages, AI alerts, and source freshness.", page_radar(), False, True),
        ("radar/watchlist/index.html", "/radar/watchlist/", "radar", "Local Watchlist | Kaaval Threat Radar", "Follow technologies and versions locally in your browser without an account.", page_watchlist(), True, True),
        ("cve/index.html", "/cve/", "cve", "Vulnerabilities & Advisory Search | Kaaval", "Search deduplicated CVE, GHSA, and OSV advisories by ID, package, version, ecosystem, severity, and fix status.", page_cve_index(), False, True),
        ("supply-chain/index.html", "/supply-chain/", "cve", "Supply Chain & Package Lookup | Kaaval", "Check npm, PyPI, Maven, and Rust crates for malicious packages and vulnerable releases.", page_supply_chain(), False, True),
        ("ai-security/index.html", "/ai-security/", "ai-security", "AI Agent Security | Kaaval", "Track advisories and safe configuration guidance for coding agents, MCP servers, plugins, and skills.", page_ai_security(), False, True),
        ("research/index.html", "/research/", "research", "Research & Coordinated Disclosure | Kaaval", "Kaaval incident reviews, editorial policy, and private vulnerability reporting guidance.", page_research(), False, False),
        ("products/index.html", "/products/", "products", "Products | Kaaval", "Explore Kaaval Home, Threat Radar, and planned endpoint and mobile capabilities.", page_products(load_release_version()), False, False),
        ("home/index.html", "/home/", "products", "Kaaval Home: Household Cybersecurity", "Six household capabilities, four installation roles, and honest limits of local-first DNS protection.", page_kaaval_home(), False, False),
        ("docs/index.html", "/docs/", "docs", "Documentation & Methodology | Kaaval", "Setup guides, compatibility matrix, Threat Radar methodology, and architecture notes.", page_docs(), False, False),
        ("downloads/index.html", "/downloads/", "downloads", "Downloads | Kaaval Home", "Download pre-release Kaaval Home builds for macOS, Windows, Raspberry Pi, and Ubuntu/Debian with checksums.", page_downloads(load_release_version()), False, False),
        ("404.html", "/404.html", "", "Page not found | Kaaval", "The requested page could not be found on kaaval.pallattu.dev.", page_404(), True, False),
    ]

    sitemap_urls: list[str] = []
    for rel, canonical, nav, title, desc, body, noindex, radar_js in pages:
        notice = catalog_notice(catalog)
        is_live = catalog.get("catalogMode") == "live"
        body = body.replace(SAMPLE_NOTICE, notice)
        if is_live:
            body = (
                body.replace("Synthetic preview", "Live feed snapshot")
                .replace("Loading sample advisories...", "Loading live advisories...")
                .replace("Sample package advisories", "Package advisories")
                .replace("Tracked sample alerts", "Tracked AI tooling alerts")
                .replace("Sample catalog matches", "Catalog matches")
                .replace(
                    "Not yet. Current Radar and CVE pages run on a clearly labeled sample preview (<code>CVE-9999-*</code>) while live advisory feed ingestion is being connected.",
                    "Yes. Threat Radar, Vulnerabilities, and Package Lookup currently serve live public snapshots from CISA KEV, FIRST EPSS, and OSV.dev.",
                )
            )
        write_page(
            rel,
            render_layout(
                title=title,
                description=desc,
                canonical_path=canonical,
                active_nav=nav,
                body_html=body,
                noindex=noindex,
                include_radar_js=radar_js,
            ),
        )
        if not noindex:
            sitemap_urls.append(f"{BASE_URL}{canonical}")

    import shutil

    # Publish the verified one-command Linux/Pi installer straight from packaging/.
    installer_src = ROOT / "packaging" / "linux" / "install-kaaval.sh"
    if installer_src.is_file():
        (SITE / "install.sh").write_bytes(installer_src.read_bytes())

    cve_root = SITE / "cve"
    if cve_root.is_dir():
        for child in list(cve_root.iterdir()):
            if child.is_dir() and child.name.startswith(("CVE-", "MAL-", "GHSA-", "OSV-", "AI-")):
                shutil.rmtree(child)

    notice = catalog_notice(catalog)
    for adv in catalog["advisories"]:
        adv_id = adv["id"]
        canonical = f"/cve/{quote(adv_id)}/"
        write_page(
            f"cve/{adv_id}/index.html",
            render_layout(
                title=f"{adv_id}: {adv['title']} | Kaaval",
                description=adv["summary"],
                canonical_path=canonical,
                active_nav="cve",
                body_html=page_advisory_detail(adv, notice),
                noindex=False,
                include_radar_js=True,
            ),
        )
        sitemap_urls.append(f"{BASE_URL}{canonical}")

    sitemap = ['<?xml version="1.0" encoding="UTF-8"?>', '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">']
    for url in sitemap_urls:
        sitemap.append(f"  <url><loc>{esc(url)}</loc><lastmod>2026-12-20</lastmod></url>")
    sitemap.append("</urlset>\n")
    (SITE / "sitemap.xml").write_text("\n".join(sitemap), encoding="utf-8")
    api_dir = SITE / "api" / "v1"
    api_dir.mkdir(parents=True, exist_ok=True)
    (api_dir / "advisories.json").write_bytes(CATALOG_PATH.read_bytes())
    import api_v1  # noqa: E402

    _, _, changes_payload = api_v1.query_changes(catalog, limit=200)
    (api_dir / "changes.json").write_text(json.dumps(changes_payload, indent=2) + "\n", encoding="utf-8")
    pkg_rows = [
        {
            "ecosystem": a.get("ecosystem"),
            "package": a.get("package"),
            "id": a["id"],
            "kind": a.get("kind"),
            "affectedRange": a.get("affectedRange"),
            "affectedVersions": a.get("affectedVersions") or [],
            "fixedVersion": a.get("fixedVersion"),
            "fixAvailable": bool(a.get("fixAvailable")),
        }
        for a in catalog.get("advisories", [])
        if a.get("status") == "active" and a.get("package") and a.get("package") != "unknown"
    ]
    (api_dir / "packages.json").write_text(
        json.dumps({"schemaVersion": api_v1.SCHEMA_VERSION, "catalogMode": catalog.get("catalogMode"), "items": pkg_rows}, indent=2) + "\n",
        encoding="utf-8",
    )
    print(f"Generated {len(pages)} core pages, {len(catalog['advisories'])} advisory pages, and sitemap ({len(sitemap_urls)} URLs).")


if __name__ == "__main__":
    main()
