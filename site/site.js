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

  // Copy-command button with screen-reader status announcement.
  const copyStatus = document.getElementById("copy-status");
  for (const button of document.querySelectorAll("[data-copy-target]")) {
    button.addEventListener("click", async () => {
      const targetId = button.getAttribute("data-copy-target");
      const target = targetId ? document.getElementById(targetId) : null;
      if (!target) return;

      const text = target.textContent?.trim() ?? "";
      const originalLabel = button.textContent;
      try {
        await navigator.clipboard.writeText(text);
        button.textContent = "Copied";
        if (copyStatus) copyStatus.textContent = "Commands copied to clipboard.";
      } catch {
        button.textContent = "Select & copy";
        if (copyStatus) copyStatus.textContent = "Could not copy automatically. Please select and copy the commands.";
      }

      setTimeout(() => {
        button.textContent = originalLabel;
      }, 2000);
    });
  }
})();
