/* A Elite Estrangeira — aviso que acompanha o ponteiro.
 * Componente original independente para zonas de navegação.
 * Não importa código nem recursos do Google Research.
 */
(() => {
  "use strict";
  if (window.EliteFloatingGuide) return;
  const registry = new WeakMap();
  const fallback = "Arraste para explorar ou use os controles de navegação.";

  function mount(input = {}) {
    const options = typeof input === "string" ? { target: input } : input;
    const stage = typeof options.target === "string"
      ? document.querySelector(options.target) : options.target;
    if (!stage || !stage.addEventListener) return null;
    if (registry.has(stage)) return registry.get(stage);

    const tooltip = document.createElement("div");
    tooltip.className = "efg-hint";
    tooltip.dataset.visible = "false";
    tooltip.setAttribute("aria-hidden", "true");
    tooltip.innerHTML = [
      '<span class="efg-hint__halo"></span>',
      '<span class="efg-hint__surface">',
      '<span class="efg-hint__icon">',
      '<svg viewBox="0 0 30 30" fill="none" aria-hidden="true">',
      '<circle cx="15" cy="15" r="12.75" stroke="currentColor" stroke-width="1.5"/>',
      '<path d="M15 5.8 10.9 19l4.1-2.4 4.1 2.4L15 5.8Z" fill="currentColor"/>',
      '</svg></span>',
      '<span class="efg-hint__label"></span>',
      '</span>'
    ].join("");
    const label = tooltip.querySelector(".efg-hint__label");
    label.textContent = String(options.text || stage.dataset.eliteFloatingGuide || fallback);
    document.body.appendChild(tooltip);

    let active = false;
    let running = false;
    let placed = false;
    let targetX = -1000;
    let targetY = -1000;
    let renderX = -1000;
    let renderY = -1000;
    let raf = 0;
    const motion = window.matchMedia("(prefers-reduced-motion: reduce)");

    function draw() {
      running = false;
      if (!active) return;
      const factor = motion.matches ? 1 : 0.22;
      renderX += (targetX - renderX) * factor;
      renderY += (targetY - renderY) * factor;
      tooltip.style.transform =
        "translate3d(" + renderX.toFixed(2) + "px," +
        renderY.toFixed(2) + "px,0)";
      if (Math.abs(renderX - targetX) > 0.2 || Math.abs(renderY - targetY) > 0.2) {
        schedule();
      }
    }
    function schedule() {
      if (running) return;
      running = true;
      raf = requestAnimationFrame(draw);
    }
    function move(event) {
      if (event.pointerType === "touch") return;
      if (event.buttons) return;
      const width = tooltip.offsetWidth || 264;
      const height = tooltip.offsetHeight || 64;
      const pad = 14;
      const cx = Math.max(pad + width / 2,
        Math.min(window.innerWidth - pad - width / 2, event.clientX));
      const ty = event.clientY + 27;
      targetX = cx - width / 2;
      targetY = ty + height + pad > window.innerHeight
        ? Math.max(pad, event.clientY - height - 27) : ty;
      if (!placed) {
        renderX = targetX;
        renderY = targetY;
        placed = true;
      }
      active = true;
      tooltip.dataset.visible = "true";
      schedule();
    }
    function hide() {
      active = false;
      placed = false;
      tooltip.dataset.visible = "false";
      if (raf) cancelAnimationFrame(raf);
      raf = 0;
      running = false;
    }
    function onVisibility() {
      if (document.hidden) hide();
    }
    stage.addEventListener("pointerenter", move);
    stage.addEventListener("pointermove", move, { passive: true });
    stage.addEventListener("pointerleave", hide);
    stage.addEventListener("pointerdown", hide);
    window.addEventListener("blur", hide);
    document.addEventListener("visibilitychange", onVisibility);

    const api = {
      element: tooltip,
      setText(text) { label.textContent = String(text); },
      hide,
      destroy() {
        hide();
        stage.removeEventListener("pointerenter", move);
        stage.removeEventListener("pointermove", move);
        stage.removeEventListener("pointerleave", hide);
        stage.removeEventListener("pointerdown", hide);
        window.removeEventListener("blur", hide);
        document.removeEventListener("visibilitychange", onVisibility);
        tooltip.remove();
        registry.delete(stage);
      }
    };
    registry.set(stage, api);
    return api;
  }
  function autoMount() {
    document.querySelectorAll("[data-elite-floating-guide]").forEach(stage => {
      mount({ target: stage });
    });
  }
  window.EliteFloatingGuide = Object.freeze({ mount });
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", autoMount, { once: true });
  } else {
    autoMount();
  }
})();
