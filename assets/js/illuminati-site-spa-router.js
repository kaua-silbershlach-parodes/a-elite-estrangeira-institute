/* A Elite Estrangeira: SPA router (WhatsApp pattern).
 * The app shell (header + footer) never reloads. Navigation links are
 * routes: this router swaps only the page region (the elements between
 * the header wrapper and the footer inside the content column), updates
 * the document title and keeps the address bar on the root. The route
 * inventory lives in illuminati-site-route-state.js (window.ELITE_SPA_STATE);
 * Back/Forward work through the History API, the same pattern the docs
 * SPA in the main bundle already uses. Route items carry no href at
 * all, only a data-elite-target attribute, so the browser status bar
 * never reveals a destination on hover.
 */
(() => {
  "use strict";
  var state = window.ELITE_SPA_STATE;
  if (!state || !state.routes) return;
  var byId = {};
  var byPath = {};
  state.routes.forEach(function (route) {
    byId[route.id] = route;
    byPath[route.path] = route;
  });
  byPath["/home"] = byId["home"];

  var main = document.querySelector("main");
  if (!main) return;
  var column = main.parentElement;
  var headerWrap = column.children[0];
  var footerEl = column.querySelector("footer");
  var footerWrap = null;
  var region = [];
  for (var i = 0; i < column.children.length; i++) {
    var el = column.children[i];
    if (footerEl && (el === footerEl || el.contains(footerEl))) footerWrap = el;
    if (el !== headerWrap && el !== footerWrap) region.push(el);
  }
  if (!region.length) return;
  /* The app chrome: header, footer and the left rail. A route that has
   * no content yet does not keep the chrome (Kaua's rule, after the
   * Pricing/Enterprise model): it renders as the themed empty page
   * only, like the standalone shells. Home restores everything. */
  var rail = null;
  var flexRoot = column.parentElement;
  if (flexRoot) {
    for (var j = 0; j < flexRoot.children.length; j++) {
      if (flexRoot.children[j] !== column) rail = flexRoot.children[j];
    }
  }
  var chrome = [headerWrap, footerWrap, rail].filter(Boolean);

  var mount = document.createElement("div");
  mount.id = "elite-spa-mount";
  mount.style.display = "none";
  column.insertBefore(mount, region[0]);

  /* The first page (Academia) is a route of the STATE like every
   * other: its title comes from its state entry, never from whatever
   * the document happens to say — so nothing can confuse it. */
  var homeTitle = (byId["home"] && byId["home"].title) || document.title;
  var current = "home";

  /* WhatsApp strategy: while the visitor is on any route other than
   * home, a page reload (or tab close) raises the browser's own
   * "Reload site? Changes you made may not be saved" warning. On home
   * there is no warning. A confirmed reload lands back on home, which
   * is this page's initial render. Internal route clicks use the
   * History API and never trigger the warning. */
  function guardUnload(event) {
    event.preventDefault();
    event.returnValue = "";
  }
  function syncUnloadGuard() {
    if (current === "home") window.removeEventListener("beforeunload", guardUnload);
    else window.addEventListener("beforeunload", guardUnload);
  }
  /* History entries merge with whatever the account layer keeps in
   * the same state object (its eliteAccountView key), never wiping it. */
  function pushRoute(id) {
    var st = {};
    try { st = Object.assign({}, history.state || {}); } catch (e) {}
    st.eliteRoute = id;
    history.pushState(st, "", "/");
  }
  /* Login and sign-up live in the account layer (window.EliteAccountSPA,
   * the page's own overlay system) and are routes of this SPA too: when
   * its overlay is on screen, the current route IS the account view —
   * the unload guard arms, and this router leaves the screen to it. */
  var ACCOUNT_CLASS = "elite-account-spa-active";
  function accountView() {
    if (!document.body.classList.contains(ACCOUNT_CLASS)) return null;
    return window.EliteAccountSPA ? window.EliteAccountSPA.getView() : null;
  }
  if (window.MutationObserver) {
    new MutationObserver(function () {
      var v = accountView();
      if (v === "login" || v === "signup") current = v;
      else if (current === "login" || current === "signup") current = "home";
      syncUnloadGuard();
      wireAccountShadow();
    }).observe(document.body, { attributes: true, attributeFilter: ["class"] });
  }

  /* Zero URL display in the account areas (Kaua's rule, the same one
   * the route items follow): the avatar menu's Entrar/Cadastrar-se
   * entries and every anchor inside the account views lose their href,
   * so the browser status bar shows nothing on hover. The clicks are
   * served here through the account layer's own public API
   * (window.EliteAccountSPA); the sign-up type options pass the chosen
   * type through the history state (never through the URL — no
   * parameter may ever appear, not even briefly) and the account
   * controller reads it from there. The drag notice pill stays visible
   * above the account overlay on desktop: the overlay's shell style
   * hides every body child except its host, so the pill is exempted,
   * with the site's own desktop breakpoint (1024px). */
  var accountStyle = document.createElement("style");
  accountStyle.id = "elite-spa-account-css";
  accountStyle.textContent = "@media (min-width:1024px){body." + ACCOUNT_CLASS + " > div#elite-original-drag-notice{display:block !important;z-index:2147483001 !important}}";
  document.head.appendChild(accountStyle);

  function setSignupTipo(tipo) {
    var st = {};
    try { st = Object.assign({}, history.state || {}); } catch (e) {}
    if (tipo) st.eliteSignupTipo = tipo;
    else delete st.eliteSignupTipo;
    history.replaceState(st, "", "/");
  }
  function openAccountView(view) {
    if (view === "signup") setSignupTipo(null);
    if (window.EliteAccountSPA) {
      if (view === "login") window.EliteAccountSPA.openLogin();
      else if (view === "signup") window.EliteAccountSPA.openSignup();
      else if (view === "home") window.EliteAccountSPA.backHome();
    } else if (view === "login" || view === "signup") location.assign("/" + view);
    else location.assign("/");
  }
  function tagAccountAnchor(a) {
    var href = a.getAttribute("href");
    if (!href) return;
    var url;
    try { url = new URL(href, location.href); } catch (e) { return; }
    if (url.origin !== location.origin) return;
    var view = null;
    var tipo = null;
    if (url.pathname === "/login" || url.pathname === "/login.html") view = "login";
    else if (url.pathname === "/signup" || url.pathname === "/signup.html") {
      var t = url.searchParams.get("tipo");
      if (t === "pessoal" || t === "crianca" || t === "empresa") tipo = t;
      else view = "signup";
    } else if (url.pathname === "/" || href === "#home") view = "home";
    if (!view && !tipo) return;
    if (tipo) a.setAttribute("data-elite-account-tipo", tipo);
    else a.setAttribute("data-elite-account-view", view);
    if (!a.hasAttribute("tabindex")) a.setAttribute("tabindex", "0");
    a.removeAttribute("href");
    fixCursor(a);
  }
  function tagAccountAnchors(root, menusOnly) {
    var scopes = menusOnly ? root.querySelectorAll('#profile-menu, [role="menu"]') : [root];
    scopes.forEach(function (scope) {
      scope.querySelectorAll("a[href]").forEach(tagAccountAnchor);
    });
    /* Anchors that arrive already tagged (the login page's own markup
     * carries the sign-up type options without href) only need the
     * hand cursor kept. */
    root.querySelectorAll("[data-elite-account-view], [data-elite-account-tipo]").forEach(fixCursor);
  }
  function accountTagged(node) {
    return node && node.closest ? node.closest("[data-elite-account-view], [data-elite-account-tipo]") : null;
  }
  function activateAccountTagged(el, event) {
    event.preventDefault();
    event.stopPropagation();
    var tipo = el.getAttribute("data-elite-account-tipo");
    if (tipo) {
      setSignupTipo(tipo);
      if (window.EliteAccountSPA) window.EliteAccountSPA.openSignup();
      else location.assign("/");
      return;
    }
    openAccountView(el.getAttribute("data-elite-account-view"));
  }
  var shadowWired = false;
  function wireAccountShadow() {
    if (shadowWired) return;
    var host = document.getElementById("elite-account-spa-host");
    if (!host || !host.shadowRoot) return;
    shadowWired = true;
    var sr = host.shadowRoot;
    tagAccountAnchors(sr, false);
    new MutationObserver(function () { tagAccountAnchors(sr, false); }).observe(sr, { childList: true, subtree: true });
    sr.addEventListener("click", function (event) {
      var el = accountTagged(event.target);
      if (el) activateAccountTagged(el, event);
    }, true);
    sr.addEventListener("keydown", function (event) {
      if (event.key !== "Enter" && event.key !== " ") return;
      var el = accountTagged(event.target);
      if (el) activateAccountTagged(el, event);
    }, true);
  }
  if (window.MutationObserver) {
    tagAccountAnchors(document, true);
    new MutationObserver(function () { tagAccountAnchors(document, true); }).observe(document.body, { childList: true, subtree: true });
  }

  /* Every clickable item shows the hand cursor, like a real link does
   * (Kaua's rule): an anchor without href loses the browser's default
   * pointer, and a few of the site's own classes never defined one
   * (measured: 4 of the 156 route items computed to cursor:auto — the
   * navigation-menu_menuSubLink cards). Wherever the computed cursor
   * is not already the hand, it is set inline, only on items this
   * router manages. */
  function fixCursor(el) {
    try {
      if (window.getComputedStyle(el).cursor !== "pointer") el.style.cursor = "pointer";
    } catch (e) {}
  }
  /* Route items are not links (no href at all), exactly like WhatsApp's
   * clickable rows: the browser status bar shows nothing on hover;
   * here we keep keyboard focus where none existed, plus the hand
   * cursor above. */
  document.querySelectorAll("a[data-elite-target]").forEach(function (link) {
    if (!link.hasAttribute("tabindex")) link.setAttribute("tabindex", "0");
    fixCursor(link);
  });
  document.querySelectorAll(".navigation-menu_trigger__AmZ48").forEach(function (t) {
    fixCursor(t);
  });
  document.addEventListener("keydown", function (event) {
    if (event.key !== "Enter" && event.key !== " ") return;
    var node = event.target;
    var tagged = accountTagged(node);
    if (tagged) { activateAccountTagged(tagged, event); return; }
    var link = node && node.closest ? node.closest("a[data-elite-target]") : null;
    if (!link) return;
    event.preventDefault();
    link.click();
  }, true);

  /* Routes may declare their content as a fragment file (contentUrl)
   * plus extra stylesheets (css): both load lazily on first visit and
   * are cached on the route object, the same fetch-a-fragment pattern
   * the bundle's docs SPA uses for its pages. */
  var cssLoaded = {};
  var cssReady = {};
  function ensureRouteCss(route) {
    var pendentes = [];
    (route.css || []).forEach(function (href) {
      if (!cssLoaded[href]) {
        var link = document.createElement("link");
        link.rel = "stylesheet";
        link.href = href;
        cssLoaded[href] = link;
        cssReady[href] = new Promise(function (resolve) {
          link.onload = resolve;
          link.onerror = resolve;
        });
        document.head.appendChild(link);
      }
      pendentes.push(cssReady[href]);
    });
    return Promise.all(pendentes);
  }
  /* A route's extra stylesheets belong to that route alone: leaving
   * the route removes them, so they can never restyle the home page
   * (header, footer, brand) after a visit to the content page. */
  function releaseRouteCss(route) {
    var keep = route.css || [];
    Object.keys(cssLoaded).forEach(function (href) {
      if (keep.indexOf(href) !== -1) return;
      cssLoaded[href].remove();
      delete cssLoaded[href];
      delete cssReady[href];
    });
  }
  /* A route with extra stylesheets confines them to the mount through
   * the .elite-pricing-scope class (the sheets are @scope-wrapped), so
   * they can never restyle the app header/footer. The mount mirrors
   * the page theme classes so the scoped sheets' .dark/.light-theme
   * variable rules resolve exactly as on the page itself. */
  /* The header item of the page being viewed is marked with
   * aria-current="page": the design's own sliding-highlight manager
   * treats that as its resting target, so the item keeps the full
   * original hover look (the sliding gray pill resting under it and
   * the gray-1000 text) for as long as its route is the active one.
   * The pin below writes the same state the manager writes on hover,
   * so the pill is already in place when the route opens; the manager
   * takes over from there (hover moves it, leaving returns it here). */
  function syncNavActive() {
    if (!headerWrap) return;
    headerWrap.querySelectorAll("a[data-elite-target]").forEach(function (a) {
      var r = byPath[a.getAttribute("data-elite-target")];
      var on = !!r && r.id === current && current !== "home";
      if (on) a.setAttribute("aria-current", "page");
      else a.removeAttribute("aria-current");
      a.style.removeProperty("color");
      a.style.removeProperty("background");
    });
    pinHighlight();
  }

  /* Writes the resting highlight state for whichever header item is
   * marked aria-current="page" right now — the same state the design's
   * sliding-highlight manager writes. Used after route renders and,
   * for full-page destinations, the instant the item is clicked, so
   * the active page shows as active before the browser leaves. */
  function pinHighlight() {
    if (!headerWrap) return;
    var ul = headerWrap.querySelector("[data-context-highlight-variant='header-nav']");
    if (!ul) return;
    var active = ul.querySelector("a[aria-current='page']");
    ul.querySelectorAll("[data-context-highlight-active]").forEach(function (el) {
      if (el !== active) el.removeAttribute("data-context-highlight-active");
    });
    if (!active) { ul.setAttribute("data-context-highlight-visible", "false"); return; }
    var cr = ul.getBoundingClientRect();
    var tr = active.getBoundingClientRect();
    if (!tr.width) { ul.setAttribute("data-context-highlight-visible", "false"); return; }
    ul.style.setProperty("--context-highlight-x", (tr.left - cr.left + ul.scrollLeft).toFixed(2) + "px");
    ul.style.setProperty("--context-highlight-y", (tr.top - cr.top + ul.scrollTop).toFixed(2) + "px");
    ul.style.setProperty("--context-highlight-width", tr.width.toFixed(2) + "px");
    ul.style.setProperty("--context-highlight-height", tr.height.toFixed(2) + "px");
    ul.setAttribute("data-context-highlight-visible", "true");
    active.setAttribute("data-context-highlight-active", "true");
  }

  function syncScopeTheme() {
    if (!mount.classList.contains("elite-pricing-scope") && !mount.classList.contains("elite-sales-scope")) return;
    var html = document.documentElement;
    ["dark", "dark-theme", "light-theme"].forEach(function (c) {
      mount.classList.toggle(c, html.classList.contains(c));
    });
  }
  if (window.MutationObserver) {
    new MutationObserver(syncScopeTheme).observe(document.documentElement, { attributes: true, attributeFilter: ["class"] });
  }

  function fetchRouteContent(route) {
    if (route.content || !route.contentUrl) return Promise.resolve();
    if (route._fetchPromise) return route._fetchPromise;
    route._fetchPromise = (window.__eliteBackoff ? window.__eliteBackoff(route.contentUrl) : fetch(route.contentUrl)).then(function (res) { return res.text(); }).then(function (html) {
      route.content = html;
      delete route._fetchPromise;
    }).catch(function () { delete route._fetchPromise; });
    return route._fetchPromise;
  }

  /* Atomic navigation: a content route is entered only when ALL of
   * it is ready — fragment fetched and stylesheets applied — so the
   * visitor never sees the shell (header/footer) waiting on an empty
   * or unstyled middle. Until then, the current page stays exactly
   * as it is. Preparing the stylesheets while another page is shown
   * is safe: they are @scope-confined to the route's mount and style
   * nothing outside it. */
  /* Prepared pages (Pricing, Sales) are complete documents, prepared
   * on the server. Following the WhatsApp pattern they open as
   * windows INSIDE this shell: the address stays on the root, the
   * shell's chrome gives way, and the prepared document lives in a
   * frame that was warmed up while the visitor was on home — so the
   * click lands on a page that is already loaded, never on a wait. */
  var frameHost = null;
  var frames = {};
  function ensureFrameHost() {
    if (frameHost && frameHost.isConnected) return frameHost;
    if (!frameHost) {
      frameHost = document.createElement("div");
      frameHost.id = "elite-frame-host";
      frameHost.style.cssText = "position:fixed;inset:0;z-index:2147481000;display:none;";
    }
    document.body.appendChild(frameHost);
    return frameHost;
  }
  function ensureFrame(route) {
    ensureFrameHost();
    if (frames[route.id]) return frames[route.id];
    var f = document.createElement("iframe");
    f.src = route.fullPage;
    f.title = route.title;
    f.style.cssText = "border:0;width:100%;height:100%;display:none;background:inherit;";
    frameHost.appendChild(f);
    frames[route.id] = f;
    return f;
  }

  /* Repasse do tema as janelas preparadas (correcao 2026-11-14): a
   * janela nasce com o tema gravado no momento em que carregou, e a
   * troca feita na casca nao chega sozinha a um frame oculto — o
   * relato do Kaua e duas verificacoes mostraram as janelas paradas
   * no tema do nascimento. Como toda exibicao (e cada reafirmacao do
   * assentamento) passa por applyFrame, e aqui que a casca entrega o
   * tema atual a janela, chamando a propria ressincronizacao dela. */
  function syncFrameTheme(f) {
    try {
      var w = f && f.contentWindow;
      if (!w) return;
      if (typeof w.EliteThemeResync === "function") { w.EliteThemeResync(); return; }
      var saved = null;
      try { saved = window.localStorage.getItem("zeit-theme"); } catch (_) {}
      if (saved && typeof w.setSiteTheme === "function") w.setSiteTheme(saved, false);
    } catch (_) {}
  }
  function applyFrame(route) {
    var host = ensureFrameHost();
    host.style.background = document.documentElement.style.backgroundColor || "#fff";
    var f = ensureFrame(route);
    syncFrameTheme(f);
    Object.keys(frames).forEach(function (k) {
      var want = frames[k] === f ? "block" : "none";
      if (frames[k].style.display !== want) frames[k].style.display = want;
    });
    if (host.style.display !== "block") host.style.display = "block";
    chrome.forEach(function (el) { if (el.style.display !== "none") el.style.display = "none"; });
    region.forEach(function (el) { if (el.style.display !== "none") el.style.display = "none"; });
    if (mount.style.display !== "none") mount.style.display = "none";
  }
  /* Self-healing view guard: while a prepared window is the current
   * route, any outside code that re-shows the shell's regions, hides
   * the window or detaches its host is corrected on the spot — style
   * and child-list mutations are watched directly, so no timer (and
   * no timer throttling) is involved. applyFrame writes only on
   * difference, so the guard cannot loop on its own corrections. */
  var viewGuard = null;
  function armViewGuard() {
    if (viewGuard || !window.MutationObserver) return;
    viewGuard = new MutationObserver(function () {
      var r = byId[current];
      if (r && r.fullPage) applyFrame(r);
    });
    chrome.concat(region, [mount]).forEach(function (el) {
      viewGuard.observe(el, { attributes: true, attributeFilter: ["style"] });
    });
    viewGuard.observe(document.body, { childList: true });
  }
  /* The shell's own bundle finishes starting up AFTER this router and
   * re-asserts the home regions it owns; a window opened by an early
   * click (before the page settles) could be painted over by that
   * startup pass. Until the page has settled, the window's state is
   * re-asserted a few times — idempotently, and only while its route
   * is still the current one. */
  function settleFrame() {
    [120, 500, 1500].forEach(function (ms) {
      setTimeout(function () {
        var r = byId[current];
        if (r && r.fullPage) applyFrame(r);
      }, ms);
    });
    if (document.readyState !== "complete") {
      window.addEventListener("load", function () {
        var r = byId[current];
        if (r && r.fullPage) applyFrame(r);
      });
    }
  }
  function openFrame(route) {
    current = route.id;
    applyFrame(route);
    document.title = route.title;
    syncNavActive();
    syncUnloadGuard();
    settleFrame();
    armViewGuard();
  }
  function closeFrame() {
    if (!frameHost) return;
    frameHost.style.display = "none";
    Object.keys(frames).forEach(function (k) { frames[k].style.display = "none"; });
  }
  /* Warm the prepared windows while the visitor is on home (the
   * Vercel prefetch idea): by the time a window is clicked, its
   * document has long finished loading inside the hidden frame. */
  var warmed = false;
  function warmFrames() {
    if (warmed) return;
    warmed = true;
    state.routes.forEach(function (route) { if (route.fullPage) ensureFrame(route); });
  }

  var navSeq = 0;
  function go(id) {
    var route = byId[id] || byId["home"];
    if (route.fullPage) { render(route.id); return; }
    if (!route.contentUrl) { render(route.id); return; }
    var seq = ++navSeq;
    Promise.all([fetchRouteContent(route), ensureRouteCss(route)]).then(function () {
      var st = {};
      try { st = history.state || {}; } catch (e) {}
      if (seq === navSeq && st.eliteRoute === route.id) render(route.id);
    });
  }

  function render(id) {
    var route = byId[id] || byId["home"];
    if (route.fullPage) { openFrame(route); return; }
    closeFrame();
    if (route.contentUrl && !route.content) { go(route.id); return; }
    current = route.id;
    releaseRouteCss(route);
    if (route.content === "account") { syncUnloadGuard(); return; }
    if (route.id === "home") {
      mount.classList.remove("elite-pricing-scope");
      mount.classList.remove("elite-sales-scope");
      chrome.forEach(function (el) { el.style.display = ""; });
      region.forEach(function (el) { el.style.display = ""; });
      mount.style.display = "none";
      mount.style.visibility = "";
      mount.innerHTML = "";
      document.title = homeTitle;
      /* Home owns no header item: the resting pill hides (the design's
       * own rule when nothing is current) instead of staying lit on
       * the last visited route. */
      if (headerWrap) headerWrap.querySelectorAll("a[data-elite-target][aria-current]").forEach(function (el) { el.removeAttribute("aria-current"); });
    } else {
      mount.classList.remove("elite-pricing-scope");
      mount.classList.remove("elite-sales-scope");
      if (route.scope) mount.classList.add(route.scope);
      syncScopeTheme();
      region.forEach(function (el) { el.style.display = "none"; });
      mount.innerHTML = route.content || "";
      (route.js || []).forEach(function (srcJs) {
        var iniciar = function () {
          var f = window.ELITE_ROUTE_INIT && window.ELITE_ROUTE_INIT[route.id];
          if (f) f(mount);
        };
        if (window.ELITE_ROUTE_INIT && window.ELITE_ROUTE_INIT[route.id]) { iniciar(); return; }
        if (!document.querySelector('script[data-elite-route-js="' + srcJs + '"]')) {
          var s = document.createElement("script");
          s.src = srcJs;
          s.dataset.eliteRouteJs = srcJs;
          s.onload = iniciar;
          document.head.appendChild(s);
        }
      });
      mount.style.display = "";
      if (route.css && route.css.length) {
        mount.style.visibility = "hidden";
        ensureRouteCss(route).then(function () {
          if (current === route.id) mount.style.visibility = "";
        });
      } else {
        mount.style.visibility = "";
      }
      chrome.forEach(function (el) { el.style.display = route.content ? "" : "none"; });
      document.title = route.title;
    }
    syncNavActive();
    syncUnloadGuard();
    window.scrollTo(0, 0);
  }

  document.addEventListener("click", function (event) {
    if (event.button !== 0 || event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    var node = event.target;
    var tagged = accountTagged(node);
    if (tagged) { activateAccountTagged(tagged, event); return; }
    var link = node && node.closest ? node.closest("a[data-elite-target]") : null;
    if (!link) return;
    var route = byPath[link.getAttribute("data-elite-target")];
    if (!route) return;
    event.preventDefault();
    if (route.fullPage) {
      var ul0 = headerWrap ? headerWrap.querySelector("[data-context-highlight-variant='header-nav']") : null;
      if (ul0) {
        var alvo = link.getAttribute("data-elite-target");
        ul0.querySelectorAll("a[data-elite-target]").forEach(function (a) {
          if (a.getAttribute("data-elite-target") === alvo) a.setAttribute("aria-current", "page");
          else a.removeAttribute("aria-current");
        });
        pinHighlight();
      }
      if (route.id !== current) { pushRoute(route.id); go(route.id); }
      return;
    }
    if (route.id === current) return;
    pushRoute(route.id);
    go(route.id);
  }, true);

  window.addEventListener("popstate", function (event) {
    var st = event.state || {};
    if (st.eliteAccountView === "login" || st.eliteAccountView === "signup") {
      current = st.eliteAccountView;
      syncUnloadGuard();
      return;
    }
    go(st.eliteRoute ? st.eliteRoute : "home");
  });

  /* A fresh load never restores the account view (Kaua's coherence
   * rule): reloading while on login or sign-up lands on home, exactly
   * like every other route. The account layer restores its view from
   * this same state object on DOMContentLoaded, and this router runs
   * before that, so the mark is scrubbed here first. The one planned
   * exception is the hand-off from the standalone login page, whose
   * sign-up type options pass the chosen type through sessionStorage
   * (never through the URL) and land here to open the sign-up view. */
  var bootState = {};
  try { bootState = Object.assign({}, history.state || {}); } catch (e) {}
  if (bootState.eliteAccountView === "login" || bootState.eliteAccountView === "signup") {
    delete bootState.eliteAccountView;
    delete bootState.eliteSignupTipo;
  }
  bootState.eliteRoute = "home";
  history.replaceState(bootState, "", "/");
  var handoffTipo = null;
  try {
    handoffTipo = sessionStorage.getItem("eliteSignupTipo");
    if (handoffTipo) sessionStorage.removeItem("eliteSignupTipo");
  } catch (e) {}
  /* Warm-up: while the home idles, the fragments of the content
   * routes are fetched into the route cache and their stylesheets
   * are preloaded (never applied here: applying them stays render's
   * job, route by route), so the first visit renders instantly and
   * complete instead of streaming in. */
  function warmRoutes() {
    state.routes.forEach(function (route) {
      if (!route.contentUrl || route.content || route.fullPage) return;
      (route.css || []).forEach(function (href) {
        var pre = document.createElement("link");
        pre.rel = "preload";
        pre.as = "style";
        pre.href = href;
        document.head.appendChild(pre);
      });
      fetchRouteContent(route);
    });
  }
  if (window.requestIdleCallback) requestIdleCallback(warmRoutes, { timeout: 3000 });
  else setTimeout(warmRoutes, 1500);
  /* Warm early, not only at idle: on a cold profile (a private tab,
   * a first visit) the first click can land before any idle warm-up
   * ran — by then the window must already be loading. A pointer over
   * a window's item starts that window at once (the intent signal). */
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", function () { setTimeout(warmFrames, 600); });
  else setTimeout(warmFrames, 600);
  if (window.requestIdleCallback) requestIdleCallback(warmFrames, { timeout: 4000 });
  else setTimeout(warmFrames, 2500);
  document.addEventListener("pointerover", function (event) {
    var a = event.target && event.target.closest ? event.target.closest("a[data-elite-target]") : null;
    if (!a) return;
    var r = byPath[a.getAttribute("data-elite-target")];
    if (r && r.fullPage) ensureFrame(r);
  }, true);

  /* The windows bridge: a prepared page living in a frame cannot
   * navigate the shell itself, so its route clicks arrive here as
   * messages and are served by this same router — another prepared
   * window swaps in, a shell route closes the window and renders, and
   * the address never leaves the root. The frame also reports its own
   * location when it moves on its own (Back/Forward inside it), and
   * the shell's notion of the current route follows. */
  var FRAME_PATHS = { "/pricing": "pricing", "/pricing.html": "pricing", "/sales.html": "sales", "/contact/sales": "sales", "/enterprise": "enterprise", "/enterprise.html": "enterprise" };
  window.addEventListener("message", function (event) {
    if (event.origin !== window.location.origin) return;
    var d = event.data || {};
    if (d.type === "elite-nav") {
      var route = byPath[d.target];
      if (!route) return;
      if (route.id === current) return;
      pushRoute(route.id);
      go(route.id);
    } else if (d.type === "elite-frame-path") {
      var rid = FRAME_PATHS[d.path];
      /* A window's location report only syncs while a window route is
       * the current one (Back/Forward inside the open window). The
       * warmed windows also report as they load — those reports must
       * never pull the shell off the route it is on, least of all off
       * the first page: the home state is the anchor and its title is
       * its own. */
      if (rid && byId[rid] && byId[rid].fullPage && rid !== current &&
          byId[current] && byId[current].fullPage) {
        current = rid;
        document.title = byId[rid].title;
        syncUnloadGuard();
      }
    }
  });

  /* The head boot script may have captured a window click that landed
   * before this router finished loading; it is executed now, as the
   * visitor's first navigation. From here on the boot listener steps
   * aside (the ready flag) and this router owns the clicks. */
  window.__eliteRouterReady = true;
  var earlyNav = window.__eliteEarlyNav || [];
  if (earlyNav.length) {
    var er = byPath[earlyNav[earlyNav.length - 1]];
    if (er && er.fullPage && er.id !== current) { pushRoute(er.id); go(er.id); }
  }

  if (handoffTipo === "pessoal" || handoffTipo === "crianca" || handoffTipo === "empresa") {
    setSignupTipo(handoffTipo);
    if (window.EliteAccountSPA) window.EliteAccountSPA.openSignup();
  }
})();
