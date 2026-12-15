/* A Elite Estrangeira — troca de idioma do CONTEUDO do site
 * (pedido do Kaua, 2026-11-15). A escolha e a mesma das paginas de
 * conta (localStorage "elite-account-language"); aqui ela passa a
 * valer tambem para o texto da casca: cabecalho, paineis, hero,
 * rodape e painel de IA. Os dicionarios vivem em
 * /assets/i18n-site/<codigo>.json (chave = texto original da pagina,
 * valor = traducao) e sao carregados sob demanda, um por idioma.
 * pt-BR e a lingua-fonte: nada e trocado. O cartao de idiomas fica
 * de fora (os nomes dos idiomas sao os nomes deles mesmos) e as
 * vistas de conta tambem (elas tem a camada propria, em Shadow DOM).
 * Trocar de idioma nao recarrega a pagina: o texto original de cada
 * no fica guardado e a troca reaplica a partir dele. */
(function () {
  "use strict";
  if (window.__eliteSiteI18n) return;
  window.__eliteSiteI18n = true;

  var KEY = "elite-account-language";
  var SRC = "pt-BR";
  /* aria-label NAO entra: o pacote localiza botoes pelo aria-label
   * exato ("Account options", "Pergunte à IA") — traduzir o rotulo
   * faz a busca falhar e o menu do avatar morre quando ja existe um
   * idioma estrangeiro salvo (achado de 2026-11-15, no perfil que o
   * Kaua usa). Placeholder, title e alt nao sao chave de busca. */
  var ATTRS = ["placeholder", "title", "alt"];
  var cache = {};
  var originals = new WeakMap();
  var applied = SRC;
  var scheduled = false;

  function savedCode() {
    try { return localStorage.getItem(KEY) || SRC; } catch (e) { return SRC; }
  }

  function excluded(node) {
    var el = node.parentElement;
    while (el) {
      if (el.id === "elite-lang-card" || el.id === "elite-account-spa-host") return true;
      /* Os botoes que o pacote opera (avatar e Pergunte a IA) ficam
       * intocados por inteiro: nada dentro deles e traduzido. */
      if (el.hasAttribute && (el.hasAttribute("data-geist-menu-button") || el.hasAttribute("data-academy-ask-ai"))) return true;
      el = el.parentElement;
    }
    return false;
  }

  function norm(s) { return s.replace(/\s+/g, " ").trim(); }

  function applyText(dict) {
    var walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT, {
      acceptNode: function (n) {
        if (!n.nodeValue || !n.nodeValue.trim()) return NodeFilter.FILTER_REJECT;
        var p = n.parentElement;
        if (!p) return NodeFilter.FILTER_REJECT;
        var t = p.tagName;
        if (t === "SCRIPT" || t === "STYLE" || t === "NOSCRIPT") return NodeFilter.FILTER_REJECT;
        if (excluded(n)) return NodeFilter.FILTER_REJECT;
        return NodeFilter.FILTER_ACCEPT;
      }
    });
    var nodes = [];
    while (walker.nextNode()) nodes.push(walker.currentNode);
    nodes.forEach(function (n) {
      if (!originals.has(n)) originals.set(n, n.nodeValue);
      var orig = originals.get(n);
      if (!dict) { if (n.nodeValue !== orig) n.nodeValue = orig; return; }
      var hit = dict[norm(orig)];
      if (hit == null) { if (n.nodeValue !== orig) n.nodeValue = orig; return; }
      var lead = orig.match(/^\s*/)[0];
      var trail = orig.match(/\s*$/)[0];
      var next = lead + hit + trail;
      if (n.nodeValue !== next) n.nodeValue = next;
    });
  }

  function applyAttrs(dict) {
    var els = document.body.querySelectorAll("[placeholder],[aria-label],[title],[alt]");
    els.forEach(function (el) {
      if (el.closest && (el.closest("#elite-lang-card") || el.closest("#elite-account-spa-host") || el.closest("[data-geist-menu-button]") || el.closest("[data-academy-ask-ai]"))) return;
      var store = originals.get(el);
      if (!store) { store = {}; originals.set(el, store); }
      ATTRS.forEach(function (a) {
        if (!el.hasAttribute(a)) return;
        if (!(a in store)) store[a] = el.getAttribute(a);
        var orig = store[a];
        if (!dict) { if (el.getAttribute(a) !== orig) el.setAttribute(a, orig); return; }
        var hit = dict[norm(orig)];
        if (hit != null && el.getAttribute(a) !== hit) el.setAttribute(a, hit);
        else if (hit == null && el.getAttribute(a) !== orig) el.setAttribute(a, orig);
      });
    });
  }

  function applyAll(dict) {
    if (!document.body) return;
    applyText(dict);
    applyAttrs(dict);
  }

  function set(code) {
    if (!code) code = SRC;
    if (code === applied && code !== SRC) return;
    document.documentElement.setAttribute("lang", code);
    if (code === SRC) { applied = SRC; applyAll(null); return; }
    if (cache[code]) { applied = code; applyAll(cache[code]); return; }
    Promise.all([
      fetch("/assets/i18n-site/en.json?v=20261115-1").then(function(r){return r.json();}),
      fetch("/assets/i18n-site/" + encodeURIComponent(code) + ".json?v=20261115-1").then(function(r){if(!r.ok)throw new Error("http "+r.status);return r.json();})
    ]).then(function(pair){
        var en=pair[0], target=pair[1], dict={};
        Object.keys(en).forEach(function(k){ if(target[k]!=null) dict[en[k]]=target[k]; });
        Object.keys(target).forEach(function(k){ if(dict[k]==null) dict[k]=target[k]; });
        cache[code]=dict; if(savedCode()===code){applied=code;applyAll(dict);}
      })
      .catch(function () { /* sem dicionario, o conteudo fica na lingua-fonte */ });
  }

  function schedule() {
    if (scheduled || applied === SRC) return;
    scheduled = true;
    window.requestAnimationFrame(function () {
      scheduled = false;
      if (applied !== SRC && cache[applied]) applyAll(cache[applied]);
    });
  }

  function boot() {
    set(savedCode());
    if (document.body && typeof MutationObserver === "function") {
      new MutationObserver(schedule).observe(document.body, { childList: true, subtree: true });
    }
    /* A troca feita em OUTRO documento da mesma origem (a casca com
     * uma janela aberta, a janela avulsa, outra aba) chega pelo
     * evento storage e se aplica aqui tambem — casca, janelas e
     * abas passam a falar o mesmo idioma ao mesmo tempo. */
    window.addEventListener("storage", function (event) {
      if (event.key === KEY) set(event.newValue || SRC);
    });
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", boot, { once: true });
  else boot();

  window.EliteSiteI18n = { set: set };
})();
