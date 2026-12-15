/* Mega-menu: troca de abas da coluna esquerda dentro do painel clonado
   (delegacao no documento — o modulo de navegacao clona o painel a cada
   abertura), o botao "Explorar recursos" do trilho direito, que abre o
   painel de Recursos disparando o gatilho real do header, as setas do
   header, que rolam a lista de opcoes na horizontal (so quando a lista
   nao cabe inteira), e o painel de Solucoes aberto por padrao sobre o
   conteudo da home, como na imagem do Kaua. */
(function () {
  "use strict";
  document.addEventListener("click", function (ev) {
    var t = ev.target;
    if (!t || !t.closest) return;
    var arrow = t.closest("[data-eh-scroll]");
    if (arrow) {
      var list = document.querySelector(".navigation-menu_list__1vwjh");
      if (list) {
        var dir = parseInt(arrow.getAttribute("data-eh-scroll"), 10);
        var lis = list.querySelectorAll(":scope > li");
        if (lis.length) {
          var first = lis[0];
          var last = lis[lis.length - 1];
          var span = last.offsetLeft + last.offsetWidth - first.offsetLeft;
          if (span > list.clientWidth + 1) {
            var lr = list.getBoundingClientRect();
            var clipped =
              dir > 0
                ? last.getBoundingClientRect().right > lr.right + 1
                : first.getBoundingClientRect().left < lr.left - 1;
            if (clipped) {
              list.scrollBy({ left: 168 * dir, behavior: "smooth" });
            }
          }
        }
      }
      return;
    }
    var tab = t.closest(".emm-tab");
    if (tab) {
      var root = tab.closest(".emm");
      if (!root) return;
      var key = tab.getAttribute("data-emm-tab");
      var tabs = root.querySelectorAll(".emm-tab");
      for (var i = 0; i < tabs.length; i++) {
        tabs[i].classList.toggle("is-active", tabs[i] === tab);
      }
      var panes = root.querySelectorAll(".emm-pane");
      for (var j = 0; j < panes.length; j++) {
        panes[j].classList.toggle("is-active", panes[j].getAttribute("data-emm-pane") === key);
      }
      return;
    }
    var cta = t.closest(".emm-cta");
    if (cta) {
      var trigger = document.getElementById(
        "radix-_r_o_-trigger-" + (cta.getAttribute("data-emm-goto") || "resources")
      );
      if (trigger) {
        trigger.dispatchEvent(new MouseEvent("mouseenter", { bubbles: false, cancelable: true }));
        trigger.dispatchEvent(new MouseEvent("mouseover", { bubbles: true, cancelable: true }));
      }
    }
  });

  /* Na casca (home), o navigation faz parte da propria pagina: a secao
     fixa abaixo do header mostra o mega-menu exibido de padrao, e passar
     o mouse nos gatilhos TROCA o conteudo da secao — o painel suspenso
     do modulo nao abre (mouseenter/focus dos gatilhos interceptados em
     captura; sons de hover e a capsula usam pointerover e seguem
     intactos). Nas paginas standalone o comportamento nao muda. */
  if (document.querySelector('script[src*="elite-spa-router"]')) {
    var EMM_KEYS = {
      features: "products",
      resources: "resources",
      solutions: "solutions",
    };
    var emmSource = function (key) {
      return document.querySelector(
        '#elite-emm-store .emm[data-emm="' + key + '"]'
      );
    };
    /* O deposito NUNCA pode ficar dentro da caixa da secao: a troca
       substitui os filhos da caixa e o destruiria. Adota ele p/ o fim
       do body, fora da secao, aconteca o que acontecer. */
    var storeEl = document.getElementById("elite-emm-store");
    if (storeEl && storeEl.parentNode !== document.body) {
      document.body.appendChild(storeEl);
    }
    var switchSection = function (triggerId) {
      var key = EMM_KEYS[triggerId];
      if (!key) return;
      var box = document.querySelector(".elite-nav-box");
      if (!box || box.getAttribute("data-current") === key) return;
      var src = emmSource(key);
      if (!src) return;
      box.setAttribute("data-current", key);
      box.replaceChildren(src.cloneNode(true));
    };
    /* O modo manda a secao estar a vista: enquanto ela aparece na tela,
       o hover troca a secao e o painel suspenso nao abre; quando a
       secao sai da tela (pagina descida), o painel original volta a
       abrir pelo modulo, sem nenhuma interferencia. */
    var sectionVisible = function () {
      var sec = document.querySelector(".elite-nav-sec");
      if (!sec) return false;
      var r = sec.getBoundingClientRect();
      return r.bottom > 150 && r.top < window.innerHeight;
    };
    var triggerOf = function (t) {
      var el = t && t.closest ? t.closest('[id^="radix-_r_o_-trigger-"]') : null;
      return el ? el.id.slice("radix-_r_o_-trigger-".length) : null;
    };
    document.addEventListener(
      "pointerover",
      function (ev) {
        if (!sectionVisible()) return;
        var key = triggerOf(ev.target);
        if (key) switchSection(key);
      },
      true
    );
    ["mouseenter", "focus"].forEach(function (type) {
      document.addEventListener(
        type,
        function (ev) {
          if (!sectionVisible()) return;
          var key = triggerOf(ev.target);
          if (key) {
            switchSection(key);
            ev.stopPropagation();
          }
        },
        true
      );
    });
    /* Se uma rota reconstruir o <main>, a secao se repoe sozinha. */
    window.addEventListener("popstate", function () {      setTimeout(function () {
        if (document.querySelector(".elite-nav-box")) return;
        var main = document.querySelector("main");
        var src = emmSource("solutions");
        if (!main || !src) return;
        var sec = document.createElement("section");
        sec.className = "elite-nav-sec";
        sec.setAttribute("aria-label", "Navegação");
        var box = document.createElement("div");
        box.className = "elite-nav-box";
        box.setAttribute("data-current", "solutions");
        box.appendChild(src.cloneNode(true));
        sec.appendChild(box);
        main.parentNode.insertBefore(sec, main);
      }, 60);
    });
  }
  /* Guarda anti-deriva da faixa do header: os paineis-fonte moram dentro
     dos <li> dos gatilhos e inflam o scrollWidth da lista (medido no
     navegador: 1427 contra 572 visiveis), entao rolagem estranha
     deslocava a faixa mesmo cabendo tudo. Se os itens cabem, qualquer
     deslocamento volta a zero na hora. */
  var strip = document.querySelector(".navigation-menu_list__1vwjh");
  if (strip) {
    var stripSpan = function () {
      var lis = strip.querySelectorAll(":scope > li");
      if (!lis.length) return 0;
      var first = lis[0];
      var last = lis[lis.length - 1];
      return last.offsetLeft + last.offsetWidth - first.offsetLeft;
    };
    /* Cabendo tudo, a lista deixa de ser rolavel (overflow clip): nenhum
       mecanismo — seta, roda do mouse, foco — desloca a faixa. */
    var markFit = function () {
      strip.classList.toggle(
        "eh-fit",
        stripSpan() > 0 && stripSpan() <= strip.clientWidth + 1
      );
    };
    markFit();
    window.addEventListener("resize", markFit);
    window.addEventListener("load", function () {
      markFit();
      setTimeout(markFit, 600);
    });
    strip.addEventListener(
      "scroll",
      function () {
        if (strip.scrollLeft === 0) return;
        if (stripSpan() > 0 && stripSpan() <= strip.clientWidth + 1) {
          strip.scrollLeft = 0;
        }
      },
      { passive: true }
    );
  }
})();
