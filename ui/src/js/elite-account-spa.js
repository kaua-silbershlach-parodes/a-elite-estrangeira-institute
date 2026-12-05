
/* CTI SPA: root URL, templates supplied by same-origin server, no credentials transmitted. */
(function(){
"use strict";
var HOST_ID="elite-account-spa-host";
var STATE_KEY="eliteAccountView";
var CLASS="elite-account-spa-active";
var VIEWS={login:"/login.html",signup:"/signup.html"};
var current="home",cache=new Map(),generation=0,homeScroll=0,homeTitle=document.title;
var host=null,shadow=null,previousFocus=null;
var media=window.matchMedia?window.matchMedia("(prefers-color-scheme: dark)"):null;
var style=document.createElement("style");
style.id="elite-account-spa-shell-css";
style.textContent='body.'+CLASS+'{min-height:100dvh!important;margin:0!important;}body.'+CLASS+' > :not(#'+HOST_ID+'){display:none!important;}body.'+CLASS+' > #'+HOST_ID+'{display:block!important;}#'+HOST_ID+'{width:100%;min-height:100dvh;position:relative;z-index:2147483000;contain:layout style;}';
(document.head||document.documentElement).appendChild(style);
function preference(){try{var saved=localStorage.getItem("elite-academy-theme");return ["light","dark","system"].includes(saved)?saved:"light"}catch(e){return "light"}}
function theme(){
 var p=preference();
 if(p==="dark")return "dark";
 if(p==="system")return media&&media.matches?"dark":"light";
 if(p==="light")return "light";
 return document.documentElement.classList.contains("dark-theme")?"dark":"light";
}
function syncTheme(){if(host)host.setAttribute("data-theme",theme())}
function ensureHost(){
 if(host)return;
 host=document.createElement("section");host.id=HOST_ID;host.setAttribute("aria-label","Acesso à A Elite Estrangeira");
 host.setAttribute("data-theme",theme());host.style.display="none";
 document.body.appendChild(host);
 shadow=host.attachShadow({mode:"open"});
 shadow.addEventListener("click",function(event){
  var t=event.target;var a=t&&t.closest?t.closest("a[href]"):null;
  if(a){
   var href=a.getAttribute("href");
   if(href==="/login"||href==="/signup"){event.preventDefault();transition(href.slice(1),true);return}
   if(href==="/"||href==="#home"){event.preventDefault();transition("home",true);return}
  }
 });
}
function scopedCss(css){
 return css.replace(/html\[data-theme="dark"\]/g,':host([data-theme="dark"])')
 .replace(/html\s*,\s*body\s*\{/g,':host{')
 .replace(/(^|[\s}])body\s*\{/g,'$1:host{')
 .replace(/:root/g,':host');
}
async function load(view){
 if(cache.has(view))return cache.get(view);
 var resp=await fetch(VIEWS[view],{credentials:"same-origin",cache:"no-store",headers:{"Accept":"text/html","X-Elite-View":"spa"}});
 if(!resp.ok)throw Error("HTTP "+resp.status);
 var doc=new DOMParser().parseFromString(await resp.text(),"text/html");
 var page=doc.querySelector(".page"),css=doc.querySelector("style");
 if(!page||!css||!doc.querySelector(".brand-icon"))throw Error("Template inválido");
 var template={markup:page.outerHTML,css:scopedCss(css.textContent),title:doc.title};
 cache.set(view,template);
 return template;
}
function placeholder(message){
 ensureHost();shadow.replaceChildren();
 var el=document.createElement("div");el.setAttribute("role","status");
 el.style.cssText="min-height:100dvh;display:flex;align-items:center;justify-content:center;background:#000;color:#fff;font:15px Arial,sans-serif;padding:24px;text-align:center";
 el.textContent=message;shadow.appendChild(el);
}
function render(template,view){
 ensureHost();
 var sheet=document.createElement("style");sheet.textContent=template.css;
 var parsed=new DOMParser().parseFromString(template.markup,"text/html");
 var element=parsed.querySelector(".page");
 if(!element)throw Error("Template sem conteúdo");
 var page=document.importNode(element,true);
 shadow.replaceChildren(sheet,page);
 if(!window.EliteAccount)throw Error("Controlador de contas indisponível");window.EliteAccount.mount(page);
 host.dataset.view=view;document.title=template.title||"A Elite Estrangeira";syncTheme();
 var heading=shadow.querySelector(".heading");
 if(heading)heading.focus({preventScroll:true});
}
async function open(view){
 var id=++generation;
 if(!document.body.classList.contains(CLASS)){homeScroll=scrollY||0;previousFocus=document.activeElement}
 ensureHost();document.body.classList.add(CLASS);host.style.display="block";syncTheme();
 if(!cache.has(view))placeholder("Abrindo "+(view==="login"?"Entrar":"Cadastrar-se")+"…");
 scrollTo(0,0);
 try{
  var template=await load(view);
  if(id!==generation||current!==view)return;
  render(template,view);
 }catch(e){
  if(id!==generation)return;
  console.error("[Elite SPA] Erro ao carregar a visualização",e);
  placeholder("Não foi possível abrir a interface. Use o botão Voltar do navegador.");
 }
}
function close(){
 generation++;document.body.classList.remove(CLASS);
 if(host){host.style.display="none";host.dataset.view="home"}
 document.title=homeTitle;scrollTo(0,homeScroll);
 if(previousFocus&&previousFocus.isConnected)try{previousFocus.focus({preventScroll:true})}catch(e){}
}
function transition(view,record){
 if(view!=="home"&&!Object.prototype.hasOwnProperty.call(VIEWS,view))return;
 if(!document.body||current===view)return;
 if(record){
  var old=history.state&&typeof history.state==="object"?history.state:{};
  history.pushState(Object.assign({},old,{[STATE_KEY]:view}),"",location.origin+"/");
 }
 current=view;
 if(view==="home")close();else open(view);
}
function menuView(anchor){
 if(!anchor)return null;
 var u;try{u=new URL(anchor.getAttribute("href"),location.href)}catch(e){return null}
 if(u.origin!==location.origin)return null;
 if(u.pathname==="/login"||u.pathname==="/login.html")return "login";
 if(u.pathname==="/signup"||u.pathname==="/signup.html")return "signup";
 return null;
}
document.addEventListener("click",function(event){
 if(event.defaultPrevented||event.button!==0||event.ctrlKey||event.metaKey||event.shiftKey||event.altKey)return;
 var t=event.target;
 var a=t&&t.closest?t.closest('a[href]'):null;
 if(!a||!a.closest('#profile-menu,[role="menu"]'))return;
 var view=menuView(a);if(!view)return;
 event.preventDefault();event.stopImmediatePropagation();transition(view,true);
},true);
window.addEventListener("popstate",function(event){
 var state=event.state&&event.state[STATE_KEY];
 transition(state==="login"||state==="signup"?state:"home",false);
});
window.addEventListener("storage",function(e){if(!e.key||e.key==="elite-academy-theme")syncTheme()});
if(media&&media.addEventListener)media.addEventListener("change",syncTheme);
if(window.MutationObserver){
 new MutationObserver(syncTheme).observe(document.documentElement,{attributes:true,attributeFilter:["class"]});
}
function boot(){
 var initial=history.state&&history.state[STATE_KEY];
 if(initial==="login"||initial==="signup")transition(initial,false);
 else{
  var previous=history.state&&typeof history.state==="object"?history.state:{};
  history.replaceState(Object.assign({},previous,{[STATE_KEY]:"home"}),"",location.origin+"/"+(location.hash.startsWith("#docs/")?location.hash:""));
 }
}
if(document.readyState==="loading")document.addEventListener("DOMContentLoaded",boot,{once:true});else boot();
window.EliteAccountSPA={getView:function(){return current},openLogin:function(){transition("login",true)},openSignup:function(){transition("signup",true)},backHome:function(){transition("home",true)}};
})();


/* Cartao de idioma do menu da conta (2026-11-15): segundo cartao sob
 * o menu do avatar, dentro do mesmo popper do menu, com a mesma
 * largura e 8px de espacamento — o mesmo respiro que o menu tem do
 * avatar. Globo e seta sao os icones do proprio site; a lista de
 * idiomas e a chave sao os mesmos das paginas de conta (localStorage
 * "elite-account-language"). E UM MODAL UNICO: a seta expande o
 * proprio cartao para baixo e a lista de idiomas cresce dentro
 * dele, sem segundo cartao nem segunda curva.
 * Viver dentro do popper mantem o menu aberto ao interagir (o pacote
 * fecha o menu ao pressionar ou focar fora dele). Mesmo modulo nas
 * paginas standalone (elite-doc-nav.js); a trava global impede
 * rodada dupla quando a camada de contas entra sob demanda. */
(function () {
  "use strict";
  if (window.__eliteLangCard) return;
  window.__eliteLangCard = true;

  var KEY = "elite-account-language";
  var LANGS = [["af","Afrikaans"],["az","azərbaycan"],["bs","bosanski"],["ca","català"],["cs","Čeština"],["cy","Cymraeg"],["da","Dansk"],["de","Deutsch"],["et","eesti"],["en-GB","English (United Kingdom)"],["en","English (United States)"],["es-ES","Español (España)"],["es","Español (Latinoamérica)"],["eu","euskara"],["fil","Filipino"],["fr-CA","Français (Canada)"],["fr","Français (France)"],["ga","Gaeilge"],["gl","galego"],["hr","Hrvatski"],["id","Indonesia"],["zu","isiZulu"],["is","íslenska"],["it","Italiano"],["sw","Kiswahili"],["lv","latviešu"],["lt","lietuvių"],["hu","magyar"],["ms","Melayu"],["nl","Nederlands"],["no","norsk"],["uz","o‘zbek"],["pl","polski"],["pt-BR","Português (Brasil)"],["pt-PT","Português (Portugal)"],["ro","română"],["sq","shqip"],["sk","Slovenčina"],["sl","slovenščina"],["sr-Latn","srpski (latinica)"],["fi","Suomi"],["sv","Svenska"],["vi","Tiếng Việt"],["tr","Türkçe"],["el","Ελληνικά"],["be","беларуская"],["bg","български"],["ky","кыргызча"],["kk","қазақ тілі"],["mk","македонски"],["mn","монгол"],["ru","Русский"],["sr","српски (ћирилица)"],["uk","Українська"],["ka","ქართული"],["hy","հայերեն"],["he","עברית"],["ur","اردو"],["ar","العربية"],["fa","فارسی"],["am","አማርኛ"],["ne","नेपाली"],["mr","मराठी"],["hi","हिन्दी"],["as","অসমীয়া"],["bn","বাংলা"],["pa","ਪੰਜਾਬੀ"],["gu","ગુજરાતી"],["or","ଓଡ଼ିଆ"],["ta","தமிழ்"],["te","తెలుగు"],["kn","ಕನ್ನಡ"],["ml","മലയാളം"],["si","සිංහල"],["th","ไทย"],["lo","ລາວ"],["my","မြန်မာ"],["km","ខ្មែរ"],["ko","한국어"],["zh-HK","中文（香港）"],["ja","日本語"],["zh-CN","简体中文"],["zh-TW","繁體中文"]];
  var GLOBE = '<svg viewBox="0 0 16 16" height="18" width="18" data-slot="geist-icon" data-glyph="circular" aria-hidden="true" style="flex:none"><path fill="currentColor" fill-rule="evenodd" clip-rule="evenodd" d="M10.27 14.1a6.5 6.5 0 0 0 3.67-3.45q-1.24.21-2.7.34-.31 1.83-.97 3.1M8 16A8 8 0 1 0 8 0a8 8 0 0 0 0 16m.48-1.52a7 7 0 0 1-.96 0H7.5a4 4 0 0 1-.84-1.32q-.38-.89-.63-2.08a40 40 0 0 0 3.92 0q-.25 1.2-.63 2.08a4 4 0 0 1-.84 1.31zm2.94-4.76q1.66-.15 2.95-.43a7 7 0 0 0 0-2.58q-1.3-.27-2.95-.43a18 18 0 0 1 0 3.44m-1.27-3.54a17 17 0 0 1 0 3.64 39 39 0 0 1-4.3 0 17 17 0 0 1 0-3.64 39 39 0 0 1 4.3 0m1.1-1.17q1.45.13 2.69.34a6.5 6.5 0 0 0-3.67-3.44q.65 1.26.98 3.1M8.48 1.5l.01.02q.41.37.84 1.31.38.89.63 2.08a40 40 0 0 0-3.92 0q.25-1.2.63-2.08a4 4 0 0 1 .85-1.32 7 7 0 0 1 .96 0m-2.75.4a6.5 6.5 0 0 0-3.67 3.44 29 29 0 0 1 2.7-.34q.31-1.83.97-3.1M4.58 6.28q-1.66.16-2.95.43a7 7 0 0 0 0 2.58q1.3.27 2.95.43a18 18 0 0 1 0-3.44m.17 4.71q-1.45-.12-2.69-.34a6.5 6.5 0 0 0 3.67 3.44q-.65-1.27-.98-3.1"></path></svg>';
  var CHEVRON = '<svg aria-hidden="true" data-testid="geist-icon" height="16" stroke-linejoin="round" viewBox="0 0 16 16" width="16" style="width:14px;height:14px;color:currentcolor"><path clip-rule="evenodd" fill="currentColor" fill-rule="evenodd" d="M12.0607 6.74999L11.5303 7.28032L8.7071 10.1035C8.31657 10.4941 7.68341 10.4941 7.29288 10.1035L4.46966 7.28032L3.93933 6.74999L4.99999 5.68933L5.53032 6.21966L7.99999 8.68933L10.4697 6.21966L11 5.68933L12.0607 6.74999Z"></path></svg>';
  var CARD = "m-0 text-sm p-2 overscroll-contain shadow-[var(--ds-shadow-menu)] rounded-[12px] outline-none bg-[var(--ds-background-100)] overflow-x-hidden";
  var ITEM = "link_link__hbWKh no-underline outline-none cursor-pointer flex items-center px-2 h-10 rounded-[6px] text-[var(--ds-gray-1000)] w-full";

  var style = document.createElement("style");
  style.id = "elite-lang-card-css";
  style.textContent = "#elite-lang-card .elite-lang-item:hover{background:var(--ds-gray-alpha-100)}#elite-lang-card .elite-lang-item[data-on='1']{background:var(--ds-gray-alpha-100)}#elite-lang-card ul{--context-highlight-background:var(--ds-gray-alpha-100)}#elite-lang-card ul::before{box-shadow:none}#elite-lang-card ul[data-context-sliding-highlight] .elite-lang-item:hover{background:transparent}#elite-lang-card ul[data-context-sliding-highlight] .elite-lang-item[data-on='1']{background:transparent}#elite-lang-card ul{scrollbar-width:none;-ms-overflow-style:none}#elite-lang-card ul::-webkit-scrollbar{display:none;width:0;height:0}";
  (document.head || document.documentElement).appendChild(style);

  function current() {
    var c = null;
    try { c = localStorage.getItem(KEY); } catch (e) {}
    for (var i = 0; i < LANGS.length; i++) if (LANGS[i][0] === c) return LANGS[i];
    return ["en", "English (United States)"];
  }

  var wrap = null, listEl = null, labelEl = null, chevEl = null, toggleEl = null;
  var menuEl = null, open = false, building = false;

  /* O cabecalho se re-renderiza no hover e o popper pode ser
   * recriado: as referencias sao sempre re-apontadas p/ o cartao
   * vivo no documento antes de qualquer uso. */
  function syncRefs() {
    var c = document.querySelector("#elite-lang-card");
    if (!c) { wrap = null; listEl = null; labelEl = null; chevEl = null; toggleEl = null; return null; }
    if (c !== wrap) {
      wrap = c;
      listEl = c.querySelector("ul");
      toggleEl = c.querySelector("button[aria-haspopup]");
      labelEl = toggleEl ? toggleEl.querySelector(".truncate") : null;
      chevEl = toggleEl ? toggleEl.lastElementChild : null;
      open = listEl ? !listEl.hidden : false;
    }
    return c;
  }

  function setLabel() {
    var cur = current();
    if (labelEl) labelEl.textContent = cur[1];
    if (listEl) listEl.querySelectorAll("button[data-code]").forEach(function (b) {
      if (b.getAttribute("data-code") === cur[0]) { b.setAttribute("data-on", "1"); b.setAttribute("aria-selected", "true"); b.setAttribute("aria-current", "page"); }
      else { b.removeAttribute("data-on"); b.setAttribute("aria-selected", "false"); b.removeAttribute("aria-current"); }
    });
  }

  /* Lista expandida ate o fim da tela (pedido do Kaua, 2026-11-15):
   * ao abrir, a lista cresce ate sobrar no fim da tela o MESMO
   * espaco que o cartao tem do header ate ele; o espaco fica fixo
   * na tela (o popper e fixo) mesmo rolando a pagina. So cresce —
   * nunca fica menor que os 264px de hoje. */
  function fitList() {
    if (!listEl || !wrap) return;
    var header = document.querySelector("#header-wrapper");
    var headerBottom = header ? header.getBoundingClientRect().bottom : 0;
    var cardTop = wrap.getBoundingClientRect().top;
    var gap = Math.max(0, cardTop - headerBottom);
    var r = listEl.getBoundingClientRect();
    var padB = Math.max(0, wrap.getBoundingClientRect().bottom - r.bottom);
    var target = window.innerHeight - gap - r.top - padB;
    listEl.style.maxHeight = (target > 264 ? target : 264) + "px";
  }

  window.addEventListener("resize", function () { if (open) fitList(); });

  function setOpen(v) {
    open = v;
    if (listEl) listEl.hidden = !v;
    if (toggleEl) toggleEl.setAttribute("aria-expanded", v ? "true" : "false");
    if (chevEl) chevEl.style.transform = v ? "rotate(180deg)" : "";
    if (v && listEl) {
      fitList();
      var sel = listEl.querySelector("button[data-on='1']");
      if (sel) {
        var delta = sel.getBoundingClientRect().top - listEl.getBoundingClientRect().top + listEl.scrollTop;
        listEl.scrollTop = Math.max(0, delta - 88);
      }
    }
  }

  function build(menu) {
    building = true;
    wrap = document.createElement("div");
    wrap.id = "elite-lang-card";
    wrap.className = CARD;
    wrap.style.cssText = "margin:8px 0 0";

    listEl = document.createElement("ul");
    listEl.setAttribute("role", "listbox");
    listEl.setAttribute("aria-label", "Idioma");
    listEl.style.cssText = "max-height:264px;overflow-y:auto;margin:0;padding:0;list-style:none";
    listEl.hidden = true;
    listEl.addEventListener("scroll", function (e) { e.stopPropagation(); });
    LANGS.forEach(function (pair) {
      var li = document.createElement("li");
      li.setAttribute("role", "presentation");
      li.style.listStyle = "none";
      var b = document.createElement("button");
      b.type = "button";
      b.className = ITEM + " elite-lang-item";
      b.setAttribute("role", "option");
      b.setAttribute("data-code", pair[0]);
      b.setAttribute("lang", pair[0]);
      b.style.cssText = "background:none;border:0;text-align:left;font:inherit";
      var s = document.createElement("span");
      s.className = "truncate";
      s.textContent = pair[1];
      b.appendChild(s);
      li.appendChild(b);
      listEl.appendChild(li);
    });

    var rowCard = document.createElement("div");
    toggleEl = document.createElement("button");
    toggleEl.type = "button";
    toggleEl.className = ITEM;
    toggleEl.setAttribute("aria-haspopup", "listbox");
    toggleEl.setAttribute("aria-expanded", "false");
    toggleEl.style.cssText = "background:none;border:0;font:inherit;--geist-icon-size:18px";
    var g = document.createElement("span");
    g.style.cssText = "display:inline-flex;flex:none";
    g.innerHTML = GLOBE;
    labelEl = document.createElement("span");
    labelEl.className = "truncate";
    labelEl.style.cssText = "flex:1;text-align:left;padding:0 8px";
    chevEl = document.createElement("span");
    chevEl.style.cssText = "display:inline-flex;flex:none;transition:transform .15s ease";
    chevEl.innerHTML = CHEVRON;
    toggleEl.appendChild(g);
    toggleEl.appendChild(labelEl);
    toggleEl.appendChild(chevEl);
    rowCard.appendChild(toggleEl);

    wrap.appendChild(rowCard);
    wrap.appendChild(listEl);
    (menu.parentElement || document.body).appendChild(wrap);
    setLabel();
    setOpen(false);
    building = false;
  }

  function destroy() {
    if (wrap) wrap.remove();
    wrap = null; listEl = null; labelEl = null; chevEl = null; toggleEl = null;
    open = false;
  }

  function scan() {
    if (building) return;
    var m = document.querySelector("#profile-menu");
    if (m && (m !== menuEl || !wrap || !wrap.isConnected)) { menuEl = m; destroy(); build(m); }
    else if (!m && menuEl) { menuEl = null; destroy(); }
  }

  /* O cartao vive dentro do popper, mas o foco nao pode sair do menu:
   * o pointerdown dentro do cartao perde o preventDefault (sem roubar
   * o foco) e nao propaga para os ouvintes de fora do pacote. */
  function onPress(e) {
    var card = syncRefs();
    if (!card || !card.contains(e.target)) return;
    e.stopPropagation();
    e.stopImmediatePropagation();
    if (e.type !== "pointerdown") return;
    e.preventDefault();
    var t = e.target;
    var langBtn = t.closest ? t.closest("button[data-code]") : null;
    if (langBtn) {
      var novoCodigo = langBtn.getAttribute("data-code");
      try { localStorage.setItem(KEY, novoCodigo); } catch (err) {}
      if (window.EliteSiteI18n && window.EliteSiteI18n.set) window.EliteSiteI18n.set(novoCodigo);
      setLabel();
      setOpen(false);
      return;
    }
    if (toggleEl && (t === toggleEl || toggleEl.contains(t))) setOpen(!open);
  }
  ["pointerdown", "mousedown", "click"].forEach(function (type) {
    window.addEventListener(type, onPress, true);
  });

  /* O gerenciador de overlays do pacote fecha o menu em qualquer
   * evento de rolagem que chega a janela — inclusive a rolagem da
   * propria lista de idiomas. Rolagem dentro do cartao para aqui. */
  window.addEventListener("scroll", function (e) {
    var c = document.querySelector("#elite-lang-card");
    if (c && e.target && e.target !== document && c.contains(e.target)) {
      e.stopPropagation();
      e.stopImmediatePropagation();
    }
  }, true);

  function arm() {
    if (window.MutationObserver && document.body) new MutationObserver(scan).observe(document.body, { childList: true, subtree: true });
    scan();
  }
  if (document.body) arm();
  else document.addEventListener("DOMContentLoaded", arm, { once: true });
})();
