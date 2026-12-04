// A Elite Estrangeira — pagina de vendas: guarda de envio + toggle do consentimento.
// Sem backend/destino de leads: o envio e travado (o submit nativo jogaria os
// dados na URL). O toggle aplica a MESMA troca de classes que o componente
// original faz ao marcar/desmarcar (medida na pagina de referencia).
(function () {
  "use strict";
  var SPAN_OFF = ["bg-clip-padding", "bg-[var(--unchecked-bg-color-override,var(--ds-gray-400))]"];
  var SPAN_ON = ["bg-clip-border", "bg-[var(--checked-bg-color-override,var(--geist-success))]"];
  var KNOB_OFF = [
    "translate-x-0",
    "bg-[var(--thumb-unchecked-bg-color-override,var(--ds-background-100))]",
    "dark-theme:bg-[var(--thumb-unchecked-bg-color-override,hsla(var(--ds-gray-1000-value),0.84))]",
    "[.dark_&]:bg-[var(--thumb-unchecked-bg-color-override,hsla(var(--ds-gray-1000-value),0.84))]",
    "[.invert-theme_&]:bg-[var(--thumb-unchecked-bg-color-override,hsla(var(--ds-gray-1000-value),0.84))]",
  ];
  var KNOB_ON = [
    "translate-x-[16px]",
    "!bg-[var(--ds-background-100)]",
    "dark-theme:!bg-[hsla(var(--ds-gray-1000-value),0.84)]",
    "[.dark_&]:!bg-[hsla(var(--ds-gray-1000-value),0.84)]",
    "[.invert-theme_&]:!bg-[hsla(var(--ds-gray-1000-value),0.84)]",
  ];
  function swap(el, off, on) {
    if (!el) return;
    el.classList.remove.apply(el.classList, off);
    el.classList.add.apply(el.classList, on);
  }
  function aplicar(input) {
    var label = document.getElementById("privacy-policy");
    if (!label) return;
    var span = label.querySelector("span");
    var knob = label.querySelector("div");
    if (input.checked) {
      swap(span, SPAN_OFF, SPAN_ON);
      swap(knob, KNOB_OFF, KNOB_ON);
    } else {
      swap(span, SPAN_ON, SPAN_OFF);
      swap(knob, KNOB_ON, KNOB_OFF);
    }
  }
  function init(root) {
    var form = (root || document).querySelector('form[data-testid="contact/sales/form"]');
    if (form && !form.hasAttribute("data-elite-sales-guard")) {
      form.setAttribute("data-elite-sales-guard", "1");
      form.addEventListener("submit", function (e) { e.preventDefault(); });
    }
    var input = document.getElementById("privacy-policy-input");
    if (input && !input.hasAttribute("data-elite-toggle")) {
      input.setAttribute("data-elite-toggle", "1");
      input.addEventListener("change", function () { aplicar(input); });
      aplicar(input);
    }
    if (window.EliteGoogleSelect) window.EliteGoogleSelect.enhanceAll(root || document);
  }
  window.ELITE_ROUTE_INIT = window.ELITE_ROUTE_INIT || {};
  window.ELITE_ROUTE_INIT.sales = init;
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", function () { init(document); });
  else init(document);
})();
