/* A Elite Estrangeira: the active page is active from the first paint.
 * The design's sliding-highlight manager only sets itself up on the
 * window "load" event — that is why the header's resting pill used to
 * appear only when the page finished loading. This script runs right
 * after the header markup, while the document is still being parsed
 * (every stylesheet above it is already applied, so measurements are
 * real), and performs the manager's own setup for the header nav:
 * the same decoration attributes and the same resting move onto the
 * item marked aria-current="page", with the manager's own math.
 * It deliberately does NOT set the manager's "ready" flag: when the
 * manager loads, it registers as always (its handlers, observers and
 * dropdown bridge attach unchanged) and re-writes this same state. */
(function () {
  "use strict";
  var ul = document.querySelector("#header-wrapper .navigation-menu_list__1vwjh");
  if (!ul) return;

  ul.setAttribute("data-context-sliding-highlight", "");
  ul.setAttribute("data-context-highlight-variant", "header-nav");
  var items = Array.from(ul.children).map(function (li) {
    return li.querySelector(":scope > a, :scope > button");
  }).filter(Boolean);
  items.forEach(function (item) {
    item.setAttribute("data-sliding-highlight-item", "true");
  });

  var lastW = null;
  function move(target) {
    if (!target) return;
    var cr = ul.getBoundingClientRect();
    var tr = target.getBoundingClientRect();
    if (!tr.width || !tr.height) return;
    ul.style.setProperty("--context-highlight-x", (tr.left - cr.left + ul.scrollLeft).toFixed(2) + "px");
    ul.style.setProperty("--context-highlight-y", (tr.top - cr.top + ul.scrollTop).toFixed(2) + "px");
    ul.style.setProperty("--context-highlight-width", tr.width.toFixed(2) + "px");
    ul.style.setProperty("--context-highlight-height", tr.height.toFixed(2) + "px");
    ul.dataset.contextHighlightVisible = "true";
    items.forEach(function (item) {
      if (item === target) item.setAttribute("data-context-highlight-active", "true");
      else item.removeAttribute("data-context-highlight-active");
    });
    lastW = tr.width;
  }
  function resting() {
    return items.find(function (item) {
      return item.getAttribute("aria-current") === "page";
    }) || null;
  }
  move(resting());

  if (document.fonts && document.fonts.ready) {
    document.fonts.ready.then(function () {
      var target = resting();
      if (target && lastW !== null &&
          Math.abs(target.getBoundingClientRect().width - lastW) > 0.5) move(target);
    });
  }
})();
