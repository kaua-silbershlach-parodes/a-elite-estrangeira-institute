// A Elite Estrangeira — pagina de empresas: guarda de envio do formulario.
// Sem backend/destino de leads: o envio e travado (o submit nativo jogaria os
// dados na URL), igual a guarda da pagina de vendas. Os selects chegam
// desabilitados do HTML da referencia (la, o JS da pagina os habilita ao
// montar); aqui a guarda os habilita, como a pagina real faz.
(function () {
  "use strict";
  function init(root) {
    var scope = (root || document).querySelector(".elite-enterprise-scope");
    if (!scope) return;
    scope.querySelectorAll("select[disabled]").forEach(function (sel) {
      sel.removeAttribute("disabled");
    });
    if (window.EliteGoogleSelect) window.EliteGoogleSelect.enhanceAll(scope);
    var form = scope.querySelector("form");
    if (form && !form.hasAttribute("data-elite-enterprise-guard")) {
      form.setAttribute("data-elite-enterprise-guard", "1");
      form.addEventListener("submit", function (e) { e.preventDefault(); });
    }
  }
  window.ELITE_ROUTE_INIT = window.ELITE_ROUTE_INIT || {};
  window.ELITE_ROUTE_INIT.enterprise = init;
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", function () { init(document); });
  else init(document);
})();
