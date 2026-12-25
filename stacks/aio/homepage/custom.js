// Typing in the header search widget also filters service cards (name/description)
// and hides empty groups. Enter still runs the web search when the query matches
// no service; while it matches services, Enter leaves the filter alone.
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
  const hasMatches = () => [...document.querySelectorAll("li.service")].some((li) => li.style.display !== "none");

  const searchForm = (node) => (node && node.closest ? node.closest(".information-widget-search") : null);

  // Read the widget's own input instead of trusting the event: desktop/Safari fire
  // `input`, but Android Chrome with Gboard keeps the word in IME composition and
  // fires only `compositionupdate` (sometimes no `input` event at all), so an
  // `input`-only listener never filters on Android. The per-frame check while the
  // field is focused covers any keyboard that emits none of these.
  const sync = (input) => {
    if (!input) return;
    const value = input.value.trim().toLowerCase();
    if (value === q) return;
    q = value;
    apply();
  };
  const onEdit = (e) => {
    const form = searchForm(e.target);
    if (form) sync(form.querySelector("input"));
  };
  for (const type of ["input", "compositionupdate", "compositionend", "change"]) {
    document.addEventListener(type, onEdit);
  }
  let raf = 0;
  const watch = (input) => {
    cancelAnimationFrame(raf);
    const tick = () => {
      if (document.activeElement !== input) return;
      sync(input);
      raf = requestAnimationFrame(tick);
    };
    raf = requestAnimationFrame(tick);
  };
  document.addEventListener("focusin", (e) => {
    // the form also holds the provider button; only the text input is watched
    if (searchForm(e.target) && e.target.matches("input")) watch(e.target);
  });

  // The widget's form has no action, so Enter's implicit submission reloads the
  // dashboard and drops the filter; headlessui's Enter handler opens the web
  // search. While the filter has matches both must stand down.
  document.addEventListener(
    "keydown",
    (e) => {
      if (e.key !== "Enter") return;
      const form = searchForm(e.target);
      if (!form) return;
      sync(form.querySelector("input"));
      if (q && hasMatches()) {
        e.preventDefault();
        e.stopImmediatePropagation();
      }
    },
    true,
  );
  document.addEventListener("submit", (e) => {
    if (searchForm(e.target)) e.preventDefault();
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
