
(function () {
  "use strict";
  const root = document.documentElement;
  const storageKey = "elite-academy-theme";
  const media = window.matchMedia ? window.matchMedia("(prefers-color-scheme: dark)") : null;
  let preference = "system";
  try {
    const saved = window.localStorage.getItem("zeit-theme") || window.localStorage.getItem(storageKey);
    if (saved === "system" || saved === "light" || saved === "dark") preference = saved;
  } catch (_) {}
  function applyTheme() {
    const resolved = preference === "system"
      ? (media && media.matches ? "dark" : "light")
      : preference;
    root.classList.toggle("dark-theme", resolved === "dark");
    root.classList.toggle("light-theme", resolved === "light");
    root.style.colorScheme = resolved;
    root.style.backgroundColor = resolved === "dark" ? "#000" : "#fff";
    document.querySelectorAll(".elite-pricing-scope, .elite-sales-scope, .elite-enterprise-scope").forEach(function (el) {
      el.classList.toggle("dark-theme", resolved === "dark");
      el.classList.toggle("light-theme", resolved === "light");
      el.classList.toggle("dark", resolved === "dark");
    });
    const radios = document.querySelectorAll('fieldset.theme-switcher_root__DrzBE input[type="radio"]');
    radios.forEach(function (radio) { radio.checked = radio.value === preference; });
  }
  applyTheme();
  try { document.cookie = storageKey + "=" + preference + "; path=/; max-age=31536000; samesite=lax"; } catch (_) {}
  // Paginas importadas (precos/vendas): o conteudo nasce num escopo que so
  // aparece depois, no corpo. Vigiar o nascimento dele e aplicar o tema na
  // hora, antes da primeira pintura — sem isto o meio da pagina pinta no
  // tema padrao e so corrige no DOMContentLoaded.
  const syncedScopes = new WeakSet();
  function syncNewScopes() {
    const resolved = preference === "system"
      ? (media && media.matches ? "dark" : "light")
      : preference;
    document.querySelectorAll(".elite-pricing-scope, .elite-sales-scope, .elite-enterprise-scope").forEach(function (el) {
      if (syncedScopes.has(el)) return;
      syncedScopes.add(el);
      el.classList.toggle("dark-theme", resolved === "dark");
      el.classList.toggle("light-theme", resolved === "light");
      el.classList.toggle("dark", resolved === "dark");
    });
  }
  // Pagina ativa no header: o gerenciador do destaque deslizante so roda no
  // fim da carga (script com defer), entao a pilula de repouso da pagina
  // ativa so aparecia no final. Fixar aqui, no nascimento da navegacao, o
  // mesmo estado que ele fixa — mesma matematica do pino do roteador SPA —
  // e ele assume daqui quando carregar.
  let navPinned = false;
  function pinNavEarly() {
    if (navPinned) return;
    const ul = document.querySelector("[data-context-highlight-variant='header-nav']");
    if (!ul) return;
    // Se a pagina ja veio do servidor com a geometria da pilula
    // assada (o servidor decide), nao se mede nada no cliente.
    if (ul.style.getPropertyValue("--context-highlight-width")) { navPinned = true; return; }
    const active = ul.querySelector("a[aria-current='page']");
    if (!active) return;
    const cr = ul.getBoundingClientRect();
    const tr = active.getBoundingClientRect();
    if (!tr.width) return;
    ul.querySelectorAll("[data-context-highlight-active]").forEach(function (el) {
      if (el !== active) el.removeAttribute("data-context-highlight-active");
    });
    ul.style.setProperty("--context-highlight-x", (tr.left - cr.left + ul.scrollLeft).toFixed(2) + "px");
    ul.style.setProperty("--context-highlight-y", (tr.top - cr.top + ul.scrollTop).toFixed(2) + "px");
    ul.style.setProperty("--context-highlight-width", tr.width.toFixed(2) + "px");
    ul.style.setProperty("--context-highlight-height", tr.height.toFixed(2) + "px");
    ul.setAttribute("data-context-highlight-visible", "true");
    active.setAttribute("data-context-highlight-active", "true");
    navPinned = true;
  }
  function onBirth() {
    syncNewScopes();
    pinNavEarly();
  }
  const scopeWatcher = new MutationObserver(onBirth);
  scopeWatcher.observe(document, { childList: true, subtree: true });
  function connect() {
    const fieldset = document.querySelector("fieldset.theme-switcher_root__DrzBE");
    if (fieldset) {
      fieldset.addEventListener("change", function (event) {
        const target = event.target;
        if (!(target instanceof HTMLInputElement) || !target.checked) return;
        if (!["system", "light", "dark"].includes(target.value)) return;
        preference = target.value;
        try { window.localStorage.setItem(storageKey, preference); document.cookie = storageKey + "=" + preference + "; path=/; max-age=31536000; samesite=lax"; } catch (_) {}
        applyTheme();
      });
    }
    const footer = document.querySelector("footer");
    if (footer) {
      function keepPlaceholderHere(event) {
        const target = event.target;
        const link = target instanceof Element ? target.closest('a[data-placeholder-link="true"]') : null;
        if (link && footer.contains(link)) event.preventDefault();
      }
      footer.addEventListener("click", keepPlaceholderHere, true);
      footer.addEventListener("auxclick", keepPlaceholderHere, true);
    }
    applyTheme();
    scopeWatcher.disconnect();
  }
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", connect, { once: true });
  } else {
    connect();
  }
  if (media) {
    const syncSystem = function () { if (preference === "system") applyTheme(); };
    if (media.addEventListener) media.addEventListener("change", syncSystem);
    else if (media.addListener) media.addListener(syncSystem);
  }

  // Sincronizacao entre documentos (correcao 2026-11-14): o tema
  // escolhido num lugar — a casca, uma janela preparada, outra aba —
  // vale para todos os documentos abertos. Sem isto, cada documento
  // lia a preferencia uma unica vez ao nascer: a janela de Empresas,
  // pre-aquecida antes da troca, ficava no tema antigo enquanto a
  // pagina inicial ja estava no novo (home clara, Empresas escura,
  // Precos clara). O evento storage avisa os outros documentos da
  // mesma origem quando a chave muda; o pageshow cobre o retorno do
  // cache de voltar/avancar, em que o script nem roda de novo.
  function resyncFromStorage() {
    let saved = null;
    try { saved = window.localStorage.getItem("zeit-theme") || window.localStorage.getItem(storageKey); } catch (_) {}
    if (saved === "system" || saved === "light" || saved === "dark") preference = saved;
    applyTheme();
  }
  window.EliteThemeResync = resyncFromStorage;
  window.addEventListener("storage", function (event) {
    if (event.key === "zeit-theme" || event.key === storageKey || event.key === null) resyncFromStorage();
  });
  window.addEventListener("pageshow", resyncFromStorage);
  document.addEventListener("visibilitychange", function () {
    if (!document.hidden) resyncFromStorage();
  });
  window.addEventListener("focus", resyncFromStorage);
  window.addEventListener("message", function (event) {
    if (event.origin === window.location.origin && event.data && event.data.type === "elite-theme-sync") resyncFromStorage();
  });
  // "Pergunte a IA" no celular: o painel abre ja focando o campo de
  // texto (o codigo do painel chama input.focus() ao abrir) — o
  // teclado sobe e a vista rola para o campo, sem deixar ver o topo
  // do que abriu. Em aparelho de toque, esse primeiro foco automatico
  // e desfeito e o painel volta ao topo; tocar no campo por vontade
  // propria continua focando normalmente. No desktop nada muda.
  const askAiPanel = () => document.querySelector("[data-ask-ai-panel]");
  let askAiOpenedAt = 0;
  let askAiUserTapped = false;
  document.addEventListener("pointerdown", function (event) {
    const p = askAiPanel();
    if (p && event.target instanceof Element && p.contains(event.target) &&
        event.target.closest("input, textarea")) askAiUserTapped = true;
  }, true);
  new MutationObserver(function () {
    if (!document.documentElement.hasAttribute("data-ask-ai-open")) return;
    askAiOpenedAt = Date.now();
    askAiUserTapped = false;
    const p = askAiPanel();
    if (p) [0, 60, 180].forEach(function (ms) {
      setTimeout(function () { p.scrollTop = 0; }, ms);
    });
  }).observe(document.documentElement, { attributes: true, attributeFilter: ["data-ask-ai-open"] });
  document.addEventListener("focusin", function (event) {
    if (!askAiOpenedAt || Date.now() - askAiOpenedAt > 900 || askAiUserTapped) return;
    if (!(window.matchMedia && window.matchMedia("(pointer: coarse)").matches)) return;
    const el = event.target;
    const p = askAiPanel();
    if (!p || !(el instanceof Element) || !p.contains(el)) return;
    if (!el.closest("input, textarea")) return;
    el.blur();
    p.scrollTop = 0;
  }, true);

  // Menus do cabecalho (Produtos/Recursos/Solucoes): passar o mouse ja
  // abre o painel. A logica do menu tambem abre pelo FOCO do gatilho —
  // entao o primeiro clique com o painel aberto focava o botao e
  // mandava abrir de novo, recarregando a exibicao (o segundo clique
  // ja nao, porque o botao ja estava focado). O state do proprio
  // gatilho diz se o painel ja esta aberto (aria-expanded/data-state):
  // estando aberto, nem o foco nem o clique chegam a logica do menu —
  // o painel fica exatamente como esta. Fechar continua por tirar o
  // mouse, Esc ou clicar fora; com o painel fechado, foco e clique
  // passam normalmente (o toque abre pelo foco, como o site faz).
  const menuTriggerOpen = (t) => t.getAttribute("aria-expanded") === "true" ||
    t.getAttribute("data-state") === "open";
  document.addEventListener("focus", function (event) {
    if (!(event.target instanceof Element)) return;
    if (!event.target.matches("button.navigation-menu_trigger__AmZ48")) return;
    if (menuTriggerOpen(event.target)) {
      event.stopPropagation();
      event.stopImmediatePropagation();
    }
  }, true);
  document.addEventListener("click", function (event) {
    if (!(event.target instanceof Element)) return;
    const trigger = event.target.closest("button.navigation-menu_trigger__AmZ48");
    if (!trigger) return;
    if (menuTriggerOpen(trigger)) {
      event.preventDefault();
      event.stopPropagation();
      event.stopImmediatePropagation();
    }
  }, true);

  // Janelas preparadas (precos/vendas) na casca: este script nasce no
  // <head>, muito antes do roteador SPA. Se o visitante clicar numa
  // janela antes de o roteador terminar de carregar, o clique nao se
  // perde: fica guardado e o roteador o executa assim que nasce. So
  // vale no documento da casca (a raiz) — nas paginas preparadas
  // abertas direto quem navega e o doc-nav, e dentro das janelas
  // idem; la este ouvinte nem se arma.
  if (window.location.pathname === "/" || window.location.pathname === "/index.html") {
    window.__eliteEarlyNav = window.__eliteEarlyNav || [];
    document.addEventListener("click", function (event) {
      if (window.__eliteRouterReady) return;
      const t = event.target;
      const link = t instanceof Element && t.closest ? t.closest("a[data-elite-target]") : null;
      if (!link) return;
      const target = link.getAttribute("data-elite-target");
      if (target !== "/pricing" && target !== "/contact/sales" && target !== "/enterprise") return;
      event.preventDefault();
      event.stopPropagation();
      window.__eliteEarlyNav.push(target);
    }, true);
  }
})();
