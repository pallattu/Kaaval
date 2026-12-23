(() => {
  const header = document.querySelector(".site-header");
  const inner = header?.querySelector(".header-inner");
  const menu = document.getElementById("site-menu");

  if (header && inner && menu) {
    let lastWidth = 0;
    const hasPopover = Object.hasOwn(HTMLElement.prototype, "popover");
    const isMenuOpen = () => hasPopover && menu.matches(":popover-open");

    const updateNavLayout = (force = false) => {
      const currentWidth = header.getBoundingClientRect().width;
      const isWideNow = header.classList.contains("is-wide");
      if (!force && !isWideNow && currentWidth <= lastWidth) {
        lastWidth = currentWidth;
        return;
      }
      lastWidth = currentWidth;

      const wasOpen = !isWideNow && isMenuOpen();
      header.classList.add("is-measuring", "is-wide");
      if (hasPopover) menu.removeAttribute("popover");

      const fitsInline = inner.scrollWidth <= inner.clientWidth + 1;
      if (!fitsInline) {
        header.classList.remove("is-wide");
        if (hasPopover) menu.setAttribute("popover", "auto");
        if (wasOpen && typeof menu.showPopover === "function") {
          menu.showPopover();
        }
      }

      requestAnimationFrame(() => header.classList.remove("is-measuring"));
    };

    const observer = new ResizeObserver(() => updateNavLayout(false));
    observer.observe(header);
    observer.observe(menu);
    updateNavLayout(true);

    menu.addEventListener("click", (event) => {
      if (
        event.target instanceof Element &&
        event.target.closest("a") &&
        !header.classList.contains("is-wide") &&
        typeof menu.hidePopover === "function" &&
        isMenuOpen()
      ) {
        menu.hidePopover();
      }
    });
  }

  // Accessible platform tabs and device suggestion on /downloads/ (NK-507, NK-901).
  const tablist = document.querySelector('.install-tablist[role="tablist"]');
  if (tablist) {
    const tabs = Array.from(tablist.querySelectorAll('[role="tab"]'));
    const panels = tabs
      .map((tab) => document.getElementById(tab.getAttribute("data-tab-panel") || ""))
      .filter(Boolean);

    const selectTab = (selected, moveFocus = false) => {
      for (const tab of tabs) {
        const active = tab === selected;
        tab.setAttribute("aria-selected", active ? "true" : "false");
        tab.setAttribute("tabindex", active ? "0" : "-1");
      }
      for (const panel of panels) {
        const matches = panel.id === selected.getAttribute("data-tab-panel");
        if (matches) {
          panel.removeAttribute("hidden");
        } else {
          panel.setAttribute("hidden", "until-found");
        }
      }
      selected.scrollIntoView({ block: "nearest", inline: "nearest" });
      if (moveFocus) selected.focus();
    };

    for (const tab of tabs) {
      tab.addEventListener("click", () => selectTab(tab, false));
      tab.addEventListener("keydown", (event) => {
        const idx = tabs.indexOf(tab);
        if (idx < 0) return;
        let nextIdx = -1;
        if (event.key === "ArrowRight") nextIdx = (idx + 1) % tabs.length;
        else if (event.key === "ArrowLeft") nextIdx = (idx - 1 + tabs.length) % tabs.length;
        else if (event.key === "Home") nextIdx = 0;
        else if (event.key === "End") nextIdx = tabs.length - 1;
        if (nextIdx >= 0) {
          event.preventDefault();
          selectTab(tabs[nextIdx], true);
        }
      });
    }

    for (const panel of panels) {
      panel.addEventListener("beforematch", () => {
        const owner = tabs.find((t) => t.getAttribute("data-tab-panel") === panel.id);
        if (owner) selectTab(owner, false);
      });
    }

    const detectSuggestion = () => {
      const ua = navigator.userAgent || "";
      const platformHint = (navigator.userAgentData?.platform || navigator.platform || "").toLowerCase();
      if (/mac/i.test(platformHint) || /Macintosh|Mac OS X/i.test(ua)) {
        return {
          tabId: "tab-macos",
          label: "Suggested for this device: macOS",
          detail: "Choose Apple Silicon (.dmg) for M-series Macs or Intel Mac (.dmg) for older Intel Macs.",
        };
      }
      if (/win/i.test(platformHint) || /Windows NT/i.test(ua)) {
        return {
          tabId: "tab-windows",
          label: "Suggested for this device: Windows (64-bit)",
          detail: "Download the Windows bundle below. Other platforms remain available in the tabs.",
        };
      }
      if (/linux/i.test(platformHint) || /Linux/i.test(ua)) {
        if (/aarch64|arm64|armv8/i.test(ua)) {
          return {
            tabId: "tab-rpi",
            label: "Suggested for this device: Raspberry Pi / ARM64 Linux",
            detail: "Use the verified one-command install below, or pick Ubuntu / Debian (.deb) for desktop.",
          };
        }
        return {
          tabId: "tab-linux",
          label: "Suggested for this device: Ubuntu / Debian (or Headless Linux)",
          detail: "Use the .deb installer for desktop or switch to Headless Linux for the one-command installer.",
        };
      }
      return null;
    };

    const suggestion = detectSuggestion();
    const banner = document.getElementById("suggested-install");
    if (suggestion && banner) {
      const title = banner.querySelector("strong");
      const detail = banner.querySelector(".install-suggestion-detail");
      if (title) title.textContent = suggestion.label;
      if (detail) detail.textContent = suggestion.detail;
    }

    const hashId = window.location.hash.replace(/^#/, "");
    const hashTab = hashId ? tabs.find((t) => t.getAttribute("data-tab-panel") === hashId) : null;
    if (hashTab) {
      selectTab(hashTab, false);
    } else if (suggestion) {
      const suggestedTab = document.getElementById(suggestion.tabId);
      if (suggestedTab) selectTab(suggestedTab, false);
    }
  }

  // Copy buttons using Invoker Commands (--copy) with click fallback when CommandEvent is absent.
  const copyStatus = document.getElementById("copy-status");
  const copyTimers = new WeakMap();
  let lastAnnouncement = "";

  const reportCopy = (button, ok, originalLabel) => {
    clearTimeout(copyTimers.get(button));
    button.removeAttribute("data-copied");
    button.removeAttribute("data-failed");
    const visibleText = ok ? "Copied" : "Copy failed";
    let announce = ok ? "Command copied to clipboard." : "Could not copy automatically. Please select and copy.";
    if (announce === lastAnnouncement) announce += "\u00A0";
    lastAnnouncement = announce;

    button.textContent = visibleText;
    button.setAttribute(ok ? "data-copied" : "data-failed", "");
    if (copyStatus) {
      copyStatus.textContent = "";
      requestAnimationFrame(() => {
        copyStatus.textContent = announce;
      });
    }
    copyTimers.set(
      button,
      setTimeout(() => {
        button.removeAttribute("data-copied");
        button.removeAttribute("data-failed");
        button.textContent = originalLabel;
        if (copyStatus) copyStatus.textContent = "";
      }, 2000),
    );
  };

  const legacyCopy = (text) => {
    const previousFocus = document.activeElement;
    const field = Object.assign(document.createElement("textarea"), { value: text });
    field.setAttribute("readonly", "");
    field.style.cssText = "position:fixed;inset-block-start:0;opacity:0";
    document.body.append(field);
    field.select();
    try {
      return document.execCommand("copy");
    } finally {
      field.remove();
      previousFocus?.focus?.({ preventScroll: true });
    }
  };

  const labelCache = new WeakMap();
  const performCopy = async (button, target) => {
    if (!button || !target) return;
    if (!labelCache.has(button)) labelCache.set(button, button.textContent || "Copy");
    const originalLabel = labelCache.get(button);
    const text = target.matches("input, textarea") ? target.value : (target.innerText || target.textContent || "").trim();
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      reportCopy(button, true, originalLabel);
    } catch {
      reportCopy(button, legacyCopy(text), originalLabel);
    }
  };

  if ("CommandEvent" in window) {
    document.addEventListener(
      "command",
      (event) => {
        if (event.command === "--copy") {
          performCopy(event.source, event.target);
        }
      },
      true,
    );
  } else {
    document.addEventListener("click", (event) => {
      if (event.defaultPrevented || !(event.target instanceof Element)) return;
      const button = event.target.closest('button[command="--copy"], button[data-copy-target]');
      if (!button) return;
      const targetId = button.getAttribute("commandfor") || button.getAttribute("data-copy-target");
      const target = targetId ? document.getElementById(targetId) : null;
      if (target) performCopy(button, target);
    });
  }
})();
