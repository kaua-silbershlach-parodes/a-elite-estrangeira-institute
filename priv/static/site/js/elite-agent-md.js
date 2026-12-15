// A Elite Estrangeira — botao "Ver como Agente" do rodape:
// abre o .md da pagina atual em nova aba (padrao "View as Agent").
// No SPA, a pagina atual e a rota do roteador (history.state.eliteRoute);
// nas paginas standalone, o botao carrega data-agent-md com o destino.
(function () {
  "use strict";
  function urlDaRota(route) {
    var p = route.path || "/";
    if (p === "/") return "/index.md";
    if (/\.html$/.test(p)) return p.replace(/\.html$/, ".md");
    return p + ".md";
  }
  function urlAtual(btn) {
    var fixa = btn.getAttribute("data-agent-md");
    if (fixa) return fixa;
    try {
      var id = (history.state || {}).eliteRoute;
      var rotas = (window.ELITE_SPA_STATE || {}).routes || [];
      for (var i = 0; i < rotas.length; i++) if (rotas[i].id === id) return urlDaRota(rotas[i]);
    } catch (e) {}
    return "/index.md";
  }
  document.addEventListener("click", function (e) {
    var btn = e.target && e.target.closest ? e.target.closest("[data-footer-agent-icon]") : null;
    if (!btn) return;
    e.preventDefault();
    window.open(urlAtual(btn), "_blank", "noopener");
  });
})();
