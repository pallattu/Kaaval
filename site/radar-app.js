(() => {
  const CATALOG_URL = "/data/advisories.json";
  const WATCHLIST_KEY = "kaaval.radar.watchlist.v1";

  const el = (tag, attrs = {}, children = []) => {
    const node = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs)) {
      if (v === null || v === undefined || v === false) continue;
      if (k === "class") node.className = v;
      else if (k === "text") node.textContent = v;
      else node.setAttribute(k, v === true ? "" : String(v));
    }
    for (const child of Array.isArray(children) ? children : [children]) {
      if (child === null || child === undefined) continue;
      node.append(typeof child === "string" ? document.createTextNode(child) : child);
    }
    return node;
  };

  const severityLabel = (sev) => {
    switch (sev) {
      case "critical": return "Critical";
      case "high": return "High";
      case "medium": return "Medium";
      case "low": return "Low";
      default: return "Unknown";
    }
  };

  const kindLabel = (kind) => {
    switch (kind) {
      case "malicious_package": return "Malicious package";
      case "ai_alert": return "AI security";
      default: return "Vulnerability";
    }
  };

  const formatEpss = (epss) => {
    if (!epss || typeof epss.score !== "number") return "EPSS: unknown";
    return `EPSS ${Math.round(epss.score * 100)}% (${epss.date || "undated"})`;
  };

  const parseSemver = (raw) => {
    const cleaned = String(raw || "").trim().replace(/^v/i, "").split("+")[0];
    if (!cleaned) return null;
    const dash = cleaned.indexOf("-");
    const coreStr = dash === -1 ? cleaned : cleaned.slice(0, dash);
    const preStr = dash === -1 ? null : cleaned.slice(dash + 1);
    const coreParts = coreStr.split(".");
    if (coreParts.some((p) => !/^\d+$/.test(p))) return null;
    const core = coreParts.map((p) => parseInt(p, 10));
    if (preStr === null) return { core, pre: null };
    const preRaw = preStr.split(".");
    if (preRaw.some((p) => p === "")) return null;
    const pre = preRaw.map((p) => (/^\d+$/.test(p) ? parseInt(p, 10) : p.toLowerCase()));
    return { core, pre };
  };

  const compareSemver = (a, b) => {
    const pa = parseSemver(a);
    const pb = parseSemver(b);
    if (!pa || !pb) return null;
    const len = Math.max(pa.core.length, pb.core.length);
    for (let i = 0; i < len; i++) {
      const da = pa.core[i] || 0;
      const db = pb.core[i] || 0;
      if (da !== db) return da < db ? -1 : 1;
    }
    if (pa.pre === null && pb.pre === null) return 0;
    if (pa.pre === null) return 1;
    if (pb.pre === null) return -1;
    const plen = Math.min(pa.pre.length, pb.pre.length);
    for (let i = 0; i < plen; i++) {
      const xa = pa.pre[i];
      const xb = pb.pre[i];
      if (xa === xb) continue;
      if (typeof xa === "number" && typeof xb === "number") return xa < xb ? -1 : 1;
      if (typeof xa === "number") return -1;
      if (typeof xb === "number") return 1;
      return xa < xb ? -1 : 1;
    }
    return pa.pre.length === pb.pre.length ? 0 : (pa.pre.length < pb.pre.length ? -1 : 1);
  };

  const versionMatchesAdvisory = (adv, version) => {
    const target = String(version || "").trim();
    if (!target || adv.status === "withdrawn") return "unknown";
    if (Array.isArray(adv.affectedVersions) && adv.affectedVersions.includes(target)) {
      return "affected";
    }
    const rawRange = String(adv.affectedRange || "").trim();
    if (rawRange && rawRange !== "unknown" && rawRange !== "exact") {
      const clauses = rawRange.split(";").map((c) => c.trim()).filter(Boolean);
      let sawComparable = false;
      for (const clause of clauses) {
        let intro = null;
        let fixed = null;
        for (const part of clause.split(",").map((p) => p.trim())) {
          if (part.startsWith(">=")) intro = part.slice(2).trim();
          else if (part.startsWith("<") && part.slice(1).trim() !== "?") fixed = part.slice(1).trim();
        }
        if (intro === null && fixed === null) continue;
        let okIntro = true;
        let okFixed = true;
        let comparable = false;
        if (intro !== null) {
          const ci = compareSemver(target, intro);
          if (ci === null) continue;
          comparable = true;
          okIntro = ci >= 0;
        }
        if (fixed !== null) {
          const cf = compareSemver(target, fixed);
          if (cf === null) continue;
          comparable = true;
          okFixed = cf < 0;
        }
        if (comparable) {
          sawComparable = true;
          if (okIntro && okFixed) return "affected";
        }
      }
      if (sawComparable) return "unaffected";
    }
    if (adv.fixedVersion) {
      const cmp = compareSemver(target, adv.fixedVersion);
      if (cmp !== null) return cmp >= 0 ? "unaffected" : "affected";
    }
    return "unknown";
  };

  const renderBadgeRow = (adv) => {
    const row = el("div", { class: "advisory-card-top" }, [
      el("a", {
        class: "advisory-id",
        href: `/cve/${encodeURIComponent(adv.id)}/`,
        text: adv.id,
      }),
    ]);

    if (adv.status === "withdrawn") {
      row.append(el("span", { class: "badge badge-withdrawn", text: "Withdrawn" }));
      return row;
    }

    if (adv.kind === "malicious_package") {
      row.append(el("span", { class: "badge badge-malicious", text: "Confirmed malicious" }));
    } else if (adv.kind === "ai_alert") {
      const conf = adv.aiMatchConfidence === "confirmed" ? "AI alert (confirmed)" : "AI tooling (possible match)";
      row.append(el("span", { class: "badge badge-ai", text: conf }));
    }

    row.append(
      el("span", {
        class: `badge badge-${adv.severity || "low"}`,
        text: `${severityLabel(adv.severity)}${typeof adv.cvss === "number" ? ` · CVSS ${adv.cvss.toFixed(1)}` : ""}`,
      })
    );

    if (adv.kev) {
      row.append(el("span", { class: "badge badge-kev", text: "CISA KEV (exploited)" }));
    } else if (adv.epss) {
      row.append(el("span", { class: "badge badge-epss", text: `${formatEpss(adv.epss)} · prediction` }));
    }
    return row;
  };

  const renderAdvisoryCard = (adv) => {
    const meta = el("div", { class: "advisory-meta" }, [
      el("span", { text: `Ecosystem: ${adv.ecosystem}` }),
      el("span", { text: `Package: ${adv.package}` }),
      el("span", {
        text: adv.fixAvailable && adv.fixedVersion
          ? `Fixed in: ${adv.fixedVersion}`
          : adv.kind === "malicious_package"
            ? "Action: remove package"
            : "Fix: unknown",
      }),
      el("span", { text: `Updated: ${adv.updated}` }),
    ]);

    return el(
      "article",
      { class: `advisory-card${adv.status === "withdrawn" ? " is-withdrawn" : ""}` },
      [
        renderBadgeRow(adv),
        el("h3", {}, [
          el("a", { href: `/cve/${encodeURIComponent(adv.id)}/`, text: adv.title }),
        ]),
        el("p", { text: adv.summary }),
        meta,
      ]
    );
  };

  const fetchCatalog = async () => {
    const res = await fetch(CATALOG_URL, { headers: { Accept: "application/json" } });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    return res.json();
  };

  const renderSources = (container, sources) => {
    container.replaceChildren();
    for (const src of sources) {
      container.append(
        el("div", { class: `source-item${src.status === "stale" ? " is-stale" : ""}` }, [
          el("strong", { text: src.name }),
          el("div", { text: `Status: ${src.freshness}` }),
          el("div", { text: `Last refresh: ${src.lastRefresh}` }),
        ])
      );
    }
  };

  const renderStaleBanner = (container, sources) => {
    if (!container) return;
    const stale = sources.filter((s) => s.status === "stale" || s.status === "unavailable");
    if (!stale.length) {
      container.hidden = true;
      return;
    }
    container.hidden = false;
    container.replaceChildren(
      el("strong", { text: "Stale source notice: " }),
      document.createTextNode(
        `${stale.map((s) => s.name).join(", ")} is showing an older snapshot. Missing or stale scores are labeled clearly and are never treated as evidence of safety.`
      )
    );
  };

  const initRadarOverview = (data) => {
    const root = document.querySelector("[data-radar-overview]");
    if (!root) return;

    const WINDOW_DAYS = 365;
    const refMs = Date.parse(data.generatedAt || "") || Date.now();
    const cutoffIso = new Date(refMs - WINDOW_DAYS * 86400 * 1000).toISOString().slice(0, 10);
    const inWindow = (adv) => {
      const dateStr = String(adv.updated || adv.published || "").slice(0, 10);
      if (!dateStr) return true;
      return dateStr >= cutoffIso;
    };
    const active = data.advisories.filter((a) => a.status === "active");
    const windowed = active.filter(inWindow);
    const sources = Array.isArray(data.sources) ? data.sources : [];
    const sourceUnavailable = (id) => {
      const s = sources.find((x) => x.id === id);
      return s && (s.status === "unavailable" || s.status === "error");
    };

    const critical = windowed.filter((a) => a.severity === "critical" && a.kind === "vulnerability").length;
    const kev = sourceUnavailable("kev") ? "Unavailable" : windowed.filter((a) => a.kev === true).length;
    const malicious = sourceUnavailable("osv") && sourceUnavailable("openssf-mal")
      ? "Unavailable"
      : windowed.filter((a) => a.kind === "malicious_package").length;
    const ai = windowed.filter((a) => a.kind === "ai_alert").length;
    const withdrawn = data.advisories.filter((a) => a.status === "withdrawn").length;

    const setMetric = (name, val) => {
      const node = root.querySelector(`[data-metric="${name}"]`);
      if (node) node.textContent = String(val);
    };
    setMetric("critical", critical);
    setMetric("kev", kev);
    setMetric("malicious", malicious);
    setMetric("ai", ai);

    const summary = root.querySelector("[data-radar-summary]");
    if (summary) {
      const modeLabel = data.catalogMode === "live" ? "live public" : "sample";
      summary.textContent = `Showing ${windowed.length} active deduplicated ${modeLabel} records in the last ${WINDOW_DAYS} days (${active.length} total active${withdrawn ? `, ${withdrawn} withdrawn excluded` : ""}). Generated ${data.generatedAt}.`;
    }

    renderStaleBanner(document.querySelector("[data-stale-banner]"), data.sources);

    const sourcesEl = root.querySelector("[data-sources-grid]");
    if (sourcesEl) renderSources(sourcesEl, data.sources);

    const listEl = root.querySelector("[data-advisory-list]");
    if (listEl) {
      listEl.replaceChildren();
      const sorted = [...active].sort((a, b) => (b.updated || "").localeCompare(a.updated || ""));
      for (const adv of sorted) listEl.append(renderAdvisoryCard(adv));
    }
  };

  const initCveSearch = (data) => {
    const form = document.getElementById("cve-search-form");
    const listEl = document.querySelector("[data-cve-results]");
    const metaEl = document.querySelector("[data-results-meta]");
    const shareBtn = document.getElementById("copy-search-link");
    const shareStatus = document.getElementById("search-copy-status");
    if (!form || !listEl) return;

    renderStaleBanner(document.querySelector("[data-stale-banner]"), data.sources);

    const fields = {
      q: form.elements.namedItem("q"),
      eco: form.elements.namedItem("eco"),
      sev: form.elements.namedItem("sev"),
      kev: form.elements.namedItem("kev"),
      fix: form.elements.namedItem("fix"),
      status: form.elements.namedItem("status"),
      version: form.elements.namedItem("version"),
      from: form.elements.namedItem("from"),
      to: form.elements.namedItem("to"),
    };

    const params = new URLSearchParams(window.location.search);
    for (const [k, input] of Object.entries(fields)) {
      if (input && params.has(k)) input.value = params.get(k) || "";
    }

    const applyFilters = (syncUrl = true) => {
      const q = (fields.q?.value || "").trim().toLowerCase();
      const eco = fields.eco?.value || "";
      const sev = fields.sev?.value || "";
      const kev = fields.kev?.value || "";
      const fix = fields.fix?.value || "";
      const status = fields.status?.value || "active";
      const version = (fields.version?.value || "").trim();
      const fromDate = (fields.from?.value || "").trim();
      const toDate = (fields.to?.value || "").trim();

      if (syncUrl) {
        const next = new URLSearchParams();
        if (q) next.set("q", fields.q.value.trim());
        if (eco) next.set("eco", eco);
        if (sev) next.set("sev", sev);
        if (kev) next.set("kev", kev);
        if (fix) next.set("fix", fix);
        if (status && status !== "active") next.set("status", status);
        if (version) next.set("version", version);
        if (fromDate) next.set("from", fromDate);
        if (toDate) next.set("to", toDate);
        const qs = next.toString();
        window.history.replaceState(null, "", qs ? `?${qs}` : window.location.pathname);
      }

      const matches = data.advisories.filter((adv) => {
        if (status !== "all" && adv.status !== status) return false;
        if (eco && adv.ecosystem !== eco) return false;
        if (sev && adv.severity !== sev) return false;
        if (kev === "true" && !adv.kev) return false;
        if (kev === "false" && adv.kev) return false;
        if (fix === "true" && !adv.fixAvailable) return false;
        if (fix === "false" && adv.fixAvailable) return false;
        const advDate = String(adv.updated || adv.published || "").slice(0, 10);
        if (fromDate && (!advDate || advDate < fromDate)) return false;
        if (toDate && (!advDate || advDate > toDate)) return false;
        if (version && versionMatchesAdvisory(adv, version) !== "affected") return false;
        if (q) {
          const hay = [
            adv.id,
            ...(adv.aliases || []),
            adv.title,
            adv.technology,
            adv.vendor,
            adv.ecosystem,
            adv.package,
            adv.affectedRange,
            ...(adv.affectedVersions || []),
            adv.fixedVersion || "",
            ...(adv.aiTools || []),
            adv.owasp || "",
            adv.summary,
          ]
            .join(" ")
            .toLowerCase();
          if (!hay.includes(q)) return false;
        }
        return true;
      });

      listEl.replaceChildren();
      if (metaEl) {
        metaEl.textContent = `${matches.length} ${matches.length === 1 ? "advisory" : "advisories"} matched${q ? ` for "${fields.q.value.trim()}"` : ""}.`;
      }

      if (!matches.length) {
        listEl.append(
          el("div", { class: "empty-state" }, [
            el("p", { text: "No records in the loaded catalog matched your filters." }),
            el("p", { text: "Try clearing a filter, searching by alias (such as GHSA-demo-1001-aaaa), or checking whether live feed ingestion is enabled." }),
          ])
        );
        return;
      }

      for (const adv of matches) listEl.append(renderAdvisoryCard(adv));
    };

    form.addEventListener("submit", (e) => {
      e.preventDefault();
      applyFilters(true);
    });
    for (const input of Object.values(fields)) {
      if (input) input.addEventListener("change", () => applyFilters(true));
    }
    const resetBtn = form.querySelector("[data-reset-filters]");
    if (resetBtn) {
      resetBtn.addEventListener("click", () => {
        for (const [k, input] of Object.entries(fields)) {
          if (input) input.value = k === "status" ? "active" : "";
        }
        applyFilters(true);
      });
    }
    if (shareBtn) {
      shareBtn.addEventListener("click", async () => {
        try {
          await navigator.clipboard.writeText(window.location.href);
          if (shareStatus) shareStatus.textContent = "Search link copied.";
        } catch {
          if (shareStatus) shareStatus.textContent = "Copy the URL from your address bar.";
        }
      });
    }

    applyFilters(false);
  };

  const initSupplyChain = (data) => {
    const form = document.getElementById("pkg-lookup-form");
    const out = document.querySelector("[data-pkg-results]");
    const listEl = document.querySelector("[data-malicious-list]");
    if (listEl) {
      listEl.replaceChildren();
      for (const adv of data.advisories.filter((a) => a.kind === "malicious_package" || a.ecosystem !== "generic")) {
        if (adv.status === "active") listEl.append(renderAdvisoryCard(adv));
      }
    }
    if (!form || !out) return;

    const runLookup = () => {
      const eco = form.elements.namedItem("ecosystem")?.value || "";
      const name = (form.elements.namedItem("package")?.value || "").trim().toLowerCase();
      const version = (form.elements.namedItem("version")?.value || "").trim();

      if (!name) {
        out.replaceChildren();
        return;
      }

      const exact = data.advisories.filter(
        (a) => a.status === "active" && (!eco || a.ecosystem === eco) && a.package.toLowerCase() === name
      );

      out.replaceChildren();
      if (!exact.length) {
        out.append(
          el("div", { class: "empty-state" }, [
            el("p", { text: `No exact record found for ${eco || "any ecosystem"} package "${name}".` }),
            el("p", { text: "Absence from the current catalog does not mean a package is safe." }),
          ])
        );
        return;
      }

      for (const adv of exact) {
        const verdict = version ? versionMatchesAdvisory(adv, version) : "no-version";
        const label =
          verdict === "affected"
            ? `Version ${version} matches affected range (${adv.affectedRange})`
            : verdict === "unaffected"
              ? `Version ${version} is at or above fixed version (${adv.fixedVersion})`
              : verdict === "unknown"
                ? `Fix or range status for version ${version} is unknown; review manually`
                : `Enter a version to compare against ${adv.affectedRange}`;
        const cls = verdict === "affected" ? "notice-stale" : "";
        out.append(
          el("div", { class: `notice-banner ${cls}` }, [
            el("strong", { text: `${kindLabel(adv.kind)}: ${adv.package}` }),
            el("span", { text: label }),
            el("a", { href: `/cve/${encodeURIComponent(adv.id)}/`, text: `Open ${adv.id}` }),
          ])
        );
      }
    };

    form.addEventListener("submit", (e) => {
      e.preventDefault();
      runLookup();
    });
  };

  const initAiSecurity = (data) => {
    const listEl = document.querySelector("[data-ai-results]");
    if (!listEl) return;
    const ai = data.advisories.filter((a) => a.kind === "ai_alert" && a.status === "active");
    listEl.replaceChildren();
    for (const adv of ai) listEl.append(renderAdvisoryCard(adv));
  };

  const initAdvisoryTabs = () => {
    const tabs = [...document.querySelectorAll('[role="tab"][data-view]')];
    if (!tabs.length) return;
    const panels = [...document.querySelectorAll('[role="tabpanel"][data-view-panel]')];
    const select = (view) => {
      for (const t of tabs) {
        const active = t.getAttribute("data-view") === view;
        t.setAttribute("aria-selected", active ? "true" : "false");
      }
      for (const p of panels) {
        p.hidden = p.getAttribute("data-view-panel") !== view;
      }
    };
    for (const t of tabs) {
      t.addEventListener("click", () => select(t.getAttribute("data-view")));
    }
  };

  const initWatchlist = (data) => {
    const form = document.getElementById("watchlist-form");
    const listEl = document.querySelector("[data-watchlist-items]");
    const matchEl = document.querySelector("[data-watchlist-matches]");
    const clearBtn = document.getElementById("clear-watchlist");
    if (!form || !listEl || !matchEl) return;

    const load = () => {
      try {
        const raw = localStorage.getItem(WATCHLIST_KEY);
        const parsed = raw ? JSON.parse(raw) : [];
        return Array.isArray(parsed) ? parsed : [];
      } catch {
        return [];
      }
    };

    const save = (items) => {
      try {
        localStorage.setItem(WATCHLIST_KEY, JSON.stringify(items));
      } catch {
        // Ignore storage quota / privacy mode errors.
      }
    };

    const render = () => {
      const items = load();
      listEl.replaceChildren();
      matchEl.replaceChildren();

      if (!items.length) {
        listEl.append(
          el("div", { class: "empty-state" }, [
            el("p", { text: "No technologies saved yet. Add a package, framework, or AI tool above. Saved only in this browser." }),
          ])
        );
        return;
      }

      for (let i = 0; i < items.length; i++) {
        const item = items[i];
        const remove = el("button", { type: "button", class: "btn btn-secondary", text: "Remove" });
        remove.addEventListener("click", () => {
          const next = load().filter((_, idx) => idx !== i);
          save(next);
          render();
        });
        listEl.append(
          el("div", { class: "watchlist-row" }, [
            el("div", {}, [
              el("strong", { text: item.name }),
              document.createTextNode(` · ${item.ecosystem}${item.version ? ` · v${item.version}` : " · version not set"}`),
            ]),
            remove,
          ])
        );
      }

      const confirmed = [];
      const possible = [];
      for (const adv of data.advisories.filter((a) => a.status === "active")) {
        for (const item of items) {
          const itemEco = String(item.ecosystem || "any").toLowerCase();
          if (itemEco !== "any" && String(adv.ecosystem || "").toLowerCase() !== itemEco) continue;
          const term = item.name.toLowerCase();
          const hit =
            adv.package.toLowerCase().includes(term) ||
            adv.technology.toLowerCase().includes(term) ||
            (adv.aiTools || []).some((t) => t.toLowerCase().includes(term));
          if (!hit) continue;
          if (item.version) {
            const v = versionMatchesAdvisory(adv, item.version);
            if (v === "affected") confirmed.push({ adv, item });
            else if (v === "unknown") possible.push({ adv, item });
          } else {
            possible.push({ adv, item });
          }
        }
      }

      matchEl.append(el("h3", { text: `Confirmed version matches (${confirmed.length})` }));
      if (!confirmed.length) {
        matchEl.append(el("p", { text: "No confirmed version matches in the current catalog." }));
      } else {
        for (const m of confirmed) matchEl.append(renderAdvisoryCard(m.adv));
      }

      matchEl.append(el("h3", { text: `Possible exposure: version missing or range unknown (${possible.length})` }));
      if (!possible.length) {
        matchEl.append(el("p", { text: "No possible exposures flagged." }));
      } else {
        for (const m of possible) matchEl.append(renderAdvisoryCard(m.adv));
      }
    };

    form.addEventListener("submit", (e) => {
      e.preventDefault();
      const ecosystem = form.elements.namedItem("ecosystem")?.value || "any";
      const name = (form.elements.namedItem("name")?.value || "").trim();
      const version = (form.elements.namedItem("version")?.value || "").trim();
      if (!name) return;
      const items = load();
      items.push({ ecosystem, name, version });
      save(items);
      form.reset();
      render();
    });

    if (clearBtn) {
      clearBtn.addEventListener("click", () => {
        save([]);
        render();
      });
    }

    render();
  };

  initAdvisoryTabs();

  const needsCatalog =
    document.querySelector("[data-radar-overview]") ||
    document.getElementById("cve-search-form") ||
    document.getElementById("pkg-lookup-form") ||
    document.querySelector("[data-ai-results]") ||
    document.getElementById("watchlist-form");

  if (needsCatalog) {
    fetchCatalog()
      .then((data) => {
        initRadarOverview(data);
        initCveSearch(data);
        initSupplyChain(data);
        initAiSecurity(data);
        initWatchlist(data);
      })
      .catch(() => {
        const targets = document.querySelectorAll(
          "[data-advisory-list], [data-cve-results], [data-ai-results], [data-malicious-list]"
        );
        for (const t of targets) {
          t.replaceChildren(
            el("div", { class: "empty-state" }, [
              el("p", { text: "Advisory catalog is temporarily unavailable. This is not the same as zero vulnerabilities." }),
            ])
          );
        }
      });
  }
})();

(() => {
  // NK-992: Browser-local AI agent security self-assessment (no network requests).
  const ASSESS_KEY = "kaaval.ai.assess.v1";
  const assessForm = document.getElementById("agent-assess-form");
  const assessOut = document.querySelector("[data-assess-result]");
  const assessReset = document.getElementById("assess-reset");
  if (assessForm && assessOut) {
    const tips = {
      approval: "Turn off auto-approve for shell execution and file writes on untrusted repositories.",
      trust: "Audit and pin extension/MCP server versions before enabling them.",
      secrets: "Use environment secrets or vaults instead of storing keys inside repos or prompts.",
      deps: "Review new libraries for license, maintenance, and transitive impact before installing.",
      least_priv: "Restrict agent access to only the project folder and disable unnecessary network tools.",
    };
    const renderScore = () => {
      const checked = [...assessForm.querySelectorAll('input[name="check"]:checked')].map((i) => i.value);
      const total = Object.keys(tips).length;
      const missing = Object.keys(tips).filter((k) => !checked.includes(k));
      assessOut.replaceChildren();
      const summary = document.createElement("p");
      summary.textContent = `Completed ${checked.length} of ${total} controls.`;
      assessOut.append(summary);
      if (missing.length) {
        const ul = document.createElement("ul");
        for (const k of missing) {
          const li = document.createElement("li");
          li.textContent = `Suggested: ${tips[k]}`;
          ul.append(li);
        }
        assessOut.append(ul);
      } else {
        const ok = document.createElement("p");
        ok.textContent = "All listed baseline controls are enabled. Reassess whenever you add new tools or extensions.";
        assessOut.append(ok);
      }
      try {
        localStorage.setItem(ASSESS_KEY, JSON.stringify(checked));
      } catch {
        // Ignore storage errors.
      }
    };
    try {
      const saved = JSON.parse(localStorage.getItem(ASSESS_KEY) || "[]");
      if (Array.isArray(saved)) {
        for (const input of assessForm.querySelectorAll('input[name="check"]')) {
          input.checked = saved.includes(input.value);
        }
      }
    } catch {
      // Ignore storage errors.
    }
    assessForm.addEventListener("submit", (e) => {
      e.preventDefault();
      renderScore();
    });
    if (assessReset) {
      assessReset.addEventListener("click", () => {
        for (const input of assessForm.querySelectorAll('input[name="check"]')) input.checked = false;
        assessOut.replaceChildren();
        try {
          localStorage.removeItem(ASSESS_KEY);
        } catch {
          // Ignore.
        }
      });
    }
  }

  // NK-995: Browser-local lockfile / SPDX / CycloneDX inventory comparison.
  const sbomForm = document.getElementById("sbom-form");
  const sbomInput = document.getElementById("sbom-input");
  const sbomOut = document.querySelector("[data-sbom-results]");
  const sbomClear = document.getElementById("sbom-clear");
  if (sbomForm && sbomInput && sbomOut) {
    const ecoFromPurl = (purl) => {
      const m = String(purl || "").match(/^pkg:([a-z0-9.+-]+)\//i);
      if (!m) return "";
      const t = m[1].toLowerCase();
      if (t === "cargo") return "crates.io";
      return t;
    };

    const parseInventory = (raw) => {
      const trimmed = raw.trim();
      if (!trimmed) return { items: [], incomplete: false };
      if (trimmed.startsWith("{")) {
        try {
          const doc = JSON.parse(trimmed);
          const items = [];
          let incomplete = false;
          const parentOf = new Map();
          if (Array.isArray(doc.dependencies)) {
            for (const dep of doc.dependencies) {
              if (dep && dep.ref && Array.isArray(dep.dependsOn)) {
                for (const child of dep.dependsOn) {
                  if (!parentOf.has(child)) parentOf.set(child, String(dep.ref));
                }
              }
            }
          }
          if (Array.isArray(doc.components)) {
            for (const c of doc.components) {
              if (c && c.name) {
                const ver = c.version ? String(c.version) : "";
                if (!ver) incomplete = true;
                const ref = c["bom-ref"] || c.purl || c.name;
                const parent = parentOf.get(ref) || "";
                items.push({
                  name: String(c.name),
                  version: ver,
                  ecosystem: ecoFromPurl(c.purl),
                  path: parent ? `${parent} -> ${c.name}` : "",
                });
              } else {
                incomplete = true;
              }
            }
          } else if (Array.isArray(doc.packages)) {
            for (const p of doc.packages) {
              if (p && p.name) {
                const ver = p.versionInfo ? String(p.versionInfo) : "";
                if (!ver) incomplete = true;
                const purlRef = Array.isArray(p.externalRefs)
                  ? p.externalRefs.find((r) => r && r.referenceType === "purl")?.referenceLocator
                  : "";
                items.push({
                  name: String(p.name),
                  version: ver,
                  ecosystem: ecoFromPurl(purlRef),
                  path: "",
                });
              } else {
                incomplete = true;
              }
            }
          } else if (doc.dependencies && typeof doc.dependencies === "object") {
            for (const [name, meta] of Object.entries(doc.dependencies)) {
              const ver = meta && meta.version ? String(meta.version) : "";
              if (!ver) incomplete = true;
              items.push({ name, version: ver, ecosystem: "npm", path: "" });
            }
          } else {
            incomplete = true;
          }
          return { items, incomplete };
        } catch {
          return { items: [], incomplete: true };
        }
      }
      const items = [];
      let incomplete = false;
      for (const line of trimmed.split(/\r?\n/)) {
        const clean = line.trim();
        if (!clean || clean.startsWith("#")) continue;
        const eq = clean.match(/^([@a-zA-Z0-9._:/-]+)(?:==|@)([0-9][0-9a-zA-Z._+-]*)$/);
        if (eq) items.push({ name: eq[1], version: eq[2], ecosystem: "", path: "" });
        else {
          items.push({ name: clean, version: "", ecosystem: "", path: "" });
          incomplete = true;
        }
      }
      return { items, incomplete };
    };

    sbomForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      sbomOut.replaceChildren();
      const { items, incomplete } = parseInventory(sbomInput.value);
      if (!items.length) {
        const p = document.createElement("p");
        p.textContent = "Paste at least one package line or valid SPDX/CycloneDX JSON document.";
        sbomOut.append(p);
        return;
      }
      try {
        const res = await fetch("/data/advisories.json", { headers: { Accept: "application/json" } });
        if (!res.ok) throw new Error("catalog unavailable");
        const catalog = await res.json();
        const active = catalog.advisories.filter((a) => a.status === "active");
        const matches = [];
        for (const pkg of items) {
          const low = pkg.name.toLowerCase();
          for (const adv of active) {
            if (pkg.ecosystem && String(adv.ecosystem || "").toLowerCase() !== pkg.ecosystem) continue;
            if (adv.package.toLowerCase() === low || adv.package.toLowerCase().endsWith(":" + low)) {
              matches.push({ pkg, adv });
            }
          }
        }
        const meta = document.createElement("p");
        meta.textContent = `Checked ${items.length} package(s) locally: ${matches.length} advisory match(es)${incomplete ? " (inventory incomplete or some versions missing)" : ""}.`;
        sbomOut.append(meta);
        if (matches.length) {
          const ul = document.createElement("ul");
          for (const { pkg, adv } of matches) {
            const li = document.createElement("li");
            const link = document.createElement("a");
            link.href = `/cve/${encodeURIComponent(adv.id)}/`;
            link.textContent = adv.id;
            const pathNote = pkg.path ? ` [${pkg.path}]` : "";
            li.append(
              document.createTextNode(`${pkg.name}${pkg.version ? `@${pkg.version}` : " (version missing)"}${pathNote} -> `),
              link,
              document.createTextNode(` (${adv.fixAvailable && adv.fixedVersion ? `upgrade to ${adv.fixedVersion}` : adv.kind === "malicious_package" ? "remove package" : "fix unknown"})`)
            );
            ul.append(li);
          }
          sbomOut.append(ul);
        }
      } catch {
        const p = document.createElement("p");
        p.textContent = "Catalog temporarily unavailable. Unable to compare inventory right now.";
        sbomOut.append(p);
      }
    });
    if (sbomClear) {
      sbomClear.addEventListener("click", () => {
        sbomInput.value = "";
        sbomOut.replaceChildren();
      });
    }
  }
})();
