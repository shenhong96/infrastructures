(() => {
  let q = "";
  const apply = () => {
    document.querySelectorAll("li.service").forEach((li) => {
      const text = ((li.dataset.name || "") + " " + li.textContent).toLowerCase();
      li.style.display = !q || text.includes(q) ? "" : "none";
    });
    document.querySelectorAll(".services-group").forEach((g) => {
      const any = [...g.querySelectorAll("li.service")].some((li) => li.style.display !== "none");
      g.style.display = any ? "" : "none";
    });
  };

  document.addEventListener("input", (e) => {
    if (!e.target.closest(".information-widget-search")) return;
    q = e.target.value.trim().toLowerCase();
    apply();
  });
  // ponytail: re-filter when React re-renders cards (childList only, so our style edits don't loop)
  new MutationObserver(() => q && apply()).observe(document.documentElement, { childList: true, subtree: true });
})();

// The scroller is #inner_wrapper and scroll does not bubble, so the scroll listener must be capture-phase.
(() => {
  const root = document.documentElement;
  const rowEl = () => document.getElementById("information-widgets-right");
  const scrollY = () => {
    const iw = document.getElementById("inner_wrapper");
    return (iw ? iw.scrollTop : 0) || window.scrollY || 0;
  };
  let base = null;
  const measure = () => {
    const row = rowEl();
    const search = row && row.querySelector(".information-widget-search");
    if (!row || !search || root.classList.contains("hl-stuck")) return;
    root.style.removeProperty("--hl-row-h"); // avoid ratcheting on our own min-height
    const rect = search.getBoundingClientRect();
    base = rect.top + scrollY();
    root.style.setProperty("--hl-row-h", row.offsetHeight + "px");
    root.style.setProperty("--hl-s-left", Math.max(0, rect.left) + "px");
    root.style.setProperty("--hl-s-width", rect.width + "px");
  };
  let measurePending = false;
  let wasStuck = false;
  const onScroll = () => {
    const stuck = base !== null && scrollY() >= base;
    root.classList.toggle("hl-stuck", stuck);
    if (wasStuck && !stuck) measure();
    wasStuck = stuck;
  };
  const onResize = () => {
    root.classList.remove("hl-stuck");
    wasStuck = false;
    measure();
    onScroll();
  };
  const scheduleMeasure = () => {
    if (measurePending) return;
    measurePending = true;
    requestAnimationFrame(() => {
      measurePending = false;
      measure();
      onScroll();
    });
  };
  measure();
  onScroll();
  addEventListener("resize", onResize, { passive: true });
  document.addEventListener("scroll", onScroll, true);
  new MutationObserver(scheduleMeasure).observe(root, { childList: true, subtree: true });
})();
