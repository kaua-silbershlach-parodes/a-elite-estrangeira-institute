/* A Elite Estrangeira: isolated site interaction styles and scripts. */
(function () {
  "use strict";

  var slidingHighlightGroups = [];
  var headerGroup = null;
  var observedBody = false;

  function visibleHighlightItem(item) {
    if (!item || !item.isConnected) return false;
    if (item.closest("[inert]")) return false;
    var style = window.getComputedStyle(item);
    if (style.display === "none" || style.visibility === "hidden") return false;
    var rect = item.getBoundingClientRect();
    return rect.width > 0 && rect.height > 0;
  }

  function moveSlidingHighlight(group, target) {
    if (!group || !group.container || !target || !visibleHighlightItem(target)) return false;

    var container = group.container;
    var containerRect = container.getBoundingClientRect();
    var targetRect = target.getBoundingClientRect();
    var x = targetRect.left - containerRect.left + container.scrollLeft;
    var y = targetRect.top - containerRect.top + container.scrollTop;

    container.style.setProperty("--context-highlight-x", x.toFixed(2) + "px");
    container.style.setProperty("--context-highlight-y", y.toFixed(2) + "px");
    container.style.setProperty("--context-highlight-width", targetRect.width.toFixed(2) + "px");
    container.style.setProperty("--context-highlight-height", targetRect.height.toFixed(2) + "px");
    container.dataset.contextHighlightVisible = "true";

    group.items.forEach(function (item) {
      if (item === target) item.setAttribute("data-context-highlight-active", "true");
      else item.removeAttribute("data-context-highlight-active");
    });

    group.current = target;
    return true;
  }

  function headerHighlightEngaged(trigger) {
    if (!trigger || !visibleHighlightItem(trigger)) return false;
    var parent = trigger.parentElement;
    if (!parent) return false;
    if (parent.dataset && parent.dataset.headerMenuEngaged === "true") return true;
    if (parent.matches && parent.matches(":hover")) return true;

    var contentId = trigger.getAttribute("aria-controls");
    var content = contentId && document.getElementById(contentId);
    return !!(content && content.matches && content.matches(":hover"));
  }

  function openHeaderHighlightTarget(group) {
    if (!group || group.variant !== "header-nav") return null;
    if (group.pinned && headerHighlightEngaged(group.pinned)) return group.pinned;
    group.pinned = null;

    return group.items.find(function (item) {
      return headerHighlightEngaged(item);
    }) || null;
  }

  function defaultSlidingHighlightTarget(group) {
    if (!group || group.variant === "sidebar") return null;
    var openHeader = openHeaderHighlightTarget(group);
    if (openHeader) return openHeader;

    return group.items.find(function (item) {
      return item.getAttribute("aria-current") === "page" && visibleHighlightItem(item);
    }) || null;
  }

  function hoveredSlidingHighlightTarget(group) {
    if (!group || group.suppressPointerHover) return null;
    return group.items.find(function (item) {
      return visibleHighlightItem(item) && item.matches && item.matches(":hover");
    }) || null;
  }

  function preferredSlidingHighlightTarget(group) {
    if (!group) return null;
    return hoveredSlidingHighlightTarget(group) || openHeaderHighlightTarget(group) ||
      defaultSlidingHighlightTarget(group);
  }

  function restoreSlidingHighlight(group) {
    if (!group || !group.container) return;
    var fallback = defaultSlidingHighlightTarget(group);
    if (fallback && moveSlidingHighlight(group, fallback)) return;

    group.current = null;
    group.container.dataset.contextHighlightVisible = "false";
    group.items.forEach(function (item) {
      item.removeAttribute("data-context-highlight-active");
    });
  }

  function refreshSlidingHighlights() {
    window.requestAnimationFrame(function () {
      slidingHighlightGroups.forEach(function (group) {
        if (!group.container.isConnected) return;
        var target = preferredSlidingHighlightTarget(group);
        if (target) moveSlidingHighlight(group, target);
        else restoreSlidingHighlight(group);
      });
    });
  }

  function registerSlidingHighlight(container, items, variant) {
    if (!container || container.dataset.slidingHighlightReady === "true") return null;
    items = Array.from(items || []).filter(Boolean);
    if (!items.length) return null;

    container.dataset.slidingHighlightReady = "true";
    container.setAttribute("data-context-sliding-highlight", "");
    container.setAttribute("data-context-highlight-variant", variant);
    items.forEach(function (item) {
      item.setAttribute("data-sliding-highlight-item", "true");
    });

    var group = {
      container: container,
      items: items,
      current: null,
      variant: variant,
      pinned: null,
      suppressPointerHover: false
    };
    slidingHighlightGroups.push(group);

    container.addEventListener("pointerover", function (event) {
      if (group.suppressPointerHover) group.suppressPointerHover = false;
      var origin = event.target && event.target.nodeType === 3
        ? event.target.parentElement
        : event.target;
      var item = origin && origin.closest
        ? origin.closest('[data-sliding-highlight-item="true"]')
        : null;

      if (!item || !container.contains(item) || items.indexOf(item) === -1) return;

      if (variant === "header-nav") {
        if (typeof group.cancelHeaderRelease === "function") group.cancelHeaderRelease();
        if (typeof group.clearHeaderEngagement === "function") {
          group.clearHeaderEngagement(item.classList.contains("navigation-menu_trigger__AmZ48") ? item : null);
        }
      }
      moveSlidingHighlight(group, item);
    });

    if (variant === "sidebar") {
      container.addEventListener("pointerout", function (event) {
        var next = event.relatedTarget;
        var item = next && next.closest && next.closest('[data-sliding-highlight-item="true"]');
        if (!item || items.indexOf(item) === -1) restoreSlidingHighlight(group);
      });
    }

    container.addEventListener("pointerleave", function () {
      if (variant === "header-nav" && group.pinned && typeof group.scheduleHeaderRelease === "function") {
        group.scheduleHeaderRelease(group.pinned);
      } else {
        restoreSlidingHighlight(group);
      }
    });

    if (typeof ResizeObserver === "function") {
      var observer = new ResizeObserver(function () {
        if (group.current) moveSlidingHighlight(group, group.current);
      });
      observer.observe(container);
      group.observer = observer;
    }

    restoreSlidingHighlight(group);
    return group;
  }

  function headerNavigationPanels(contentId) {
    if (!contentId) return [];
    return Array.from(document.querySelectorAll(".navigation-menu_content__VYOa5")).filter(function (panel) {
      return panel.id === contentId;
    });
  }

  function animateHeaderNavigationReveal(trigger) {
    if (!trigger) return;
    var contentId = trigger.getAttribute("aria-controls");
    var contents = headerNavigationPanels(contentId);

    contents.forEach(function (content) {
      var revealNodes = [];
      content.querySelectorAll(".navigation-menu_heading__osU8W").forEach(function (node) {
        revealNodes.push(node);
      });
      content.querySelectorAll(".navigation-menu_menuSubLink__jde_U").forEach(function (node) {
        revealNodes.push(node);
      });

      revealNodes.forEach(function (node, index) {
        node.style.setProperty("--globe-info-reveal-index", String(index));
        node.setAttribute("data-globe-info-reveal", index < 3 ? "title" : "item");
      });

      content.removeAttribute("data-globe-info-loading");
      void content.offsetWidth;
      content.setAttribute("data-globe-info-loading", "true");
    });
  }

  function resetHeaderNavigationReveal(contentOrId) {
    if (!contentOrId) return;
    var contentId = typeof contentOrId === "string" ? contentOrId : contentOrId.id;
    var contents = contentId ? headerNavigationPanels(contentId) : [contentOrId];

    contents.forEach(function (content) {
      content.removeAttribute("data-globe-info-loading");
      content.querySelectorAll("[data-globe-info-reveal]").forEach(function (node) {
        node.removeAttribute("data-globe-info-reveal");
        node.style.removeProperty("--globe-info-reveal-index");
      });
    });
  }

  function bridgeHeaderDropdownHighlight(group) {
    if (!group || group.variant !== "header-nav") return;

    var headerGapGraceMs = 160;
    var releaseTimer = null;
    var releaseToken = 0;

    function cancelHeaderRelease() {
      releaseToken += 1;
      if (!releaseTimer) return;
      window.clearTimeout(releaseTimer);
      releaseTimer = null;
    }

    function clearHeaderEngagement(exceptTrigger) {
      group.items.forEach(function (other) {
        if (other === exceptTrigger) return;
        var otherParent = other.parentElement;
        if (otherParent && otherParent.dataset) delete otherParent.dataset.headerMenuEngaged;
        other.removeAttribute("data-header-menu-engaged");

        var otherContentId = other.getAttribute && other.getAttribute("aria-controls");
        resetHeaderNavigationReveal(otherContentId);
      });

      if (group.pinned && group.pinned !== exceptTrigger) group.pinned = null;
    }

    function engageTrigger(trigger) {
      var parent = trigger && trigger.parentElement;
      if (!trigger || !parent) return;

      var wasEngaged = parent.dataset.headerMenuEngaged === "true";
      cancelHeaderRelease();
      clearHeaderEngagement(trigger);
      parent.dataset.headerMenuEngaged = "true";
      trigger.setAttribute("data-header-menu-engaged", "true");
      group.pinned = trigger;
      moveSlidingHighlight(group, trigger);

      if (!wasEngaged) {
        var contentId = trigger.getAttribute("aria-controls");
        animateHeaderNavigationReveal(trigger);
      }
    }

    function releaseTrigger(trigger, immediate) {
      var parent = trigger && trigger.parentElement;
      if (!trigger || !parent) return;

      cancelHeaderRelease();
      var token = releaseToken;
      releaseTimer = window.setTimeout(function () {
        releaseTimer = null;
        if (token !== releaseToken || group.pinned !== trigger) return;

        var contentId = trigger.getAttribute("aria-controls");
        var contents = headerNavigationPanels(contentId);
        var stillInside = (parent.matches && parent.matches(":hover")) ||
          contents.some(function (content) { return content.matches && content.matches(":hover"); });
        if (stillInside) return;

        delete parent.dataset.headerMenuEngaged;
        trigger.removeAttribute("data-header-menu-engaged");
        resetHeaderNavigationReveal(contentId);
        if (group.pinned === trigger) group.pinned = null;
        refreshSlidingHighlights();
      }, immediate ? 0 : headerGapGraceMs);
    }

    group.cancelHeaderRelease = cancelHeaderRelease;
    group.clearHeaderEngagement = clearHeaderEngagement;
    group.scheduleHeaderRelease = function (trigger) {
      releaseTrigger(trigger, false);
    };

    // The live Academy header portals Radix panels outside the trigger list.
    // Delegate pointer transitions at document level so the sliding pill stays
    // pinned to its trigger while the pointer moves into the actual panel.
    if (!group.documentBridgeReady) {
      group.documentBridgeReady = true;

      function triggerForPanel(panel) {
        if (!panel) return null;
        var labelledBy = panel.getAttribute("aria-labelledby");
        var trigger = labelledBy && document.getElementById(labelledBy);
        if (trigger && group.items.indexOf(trigger) !== -1) return trigger;
        return group.items.find(function (item) {
          return item.getAttribute("aria-controls") === panel.id;
        }) || null;
      }

      document.addEventListener("pointerover", function (event) {
        var origin = event.target && event.target.nodeType === 3
          ? event.target.parentElement
          : event.target;
        var panel = origin && origin.closest
          ? origin.closest(".navigation-menu_content__VYOa5")
          : null;
        if (!panel) return;
        var trigger = triggerForPanel(panel);
        if (trigger) engageTrigger(trigger);
      }, true);

      document.addEventListener("pointerout", function (event) {
        var origin = event.target && event.target.nodeType === 3
          ? event.target.parentElement
          : event.target;
        var panel = origin && origin.closest
          ? origin.closest(".navigation-menu_content__VYOa5")
          : null;
        if (!panel) return;

        var trigger = triggerForPanel(panel);
        if (!trigger) return;

        var next = event.relatedTarget;
        var parent = trigger.parentElement;
        if (next && ((panel.contains && panel.contains(next)) ||
            (parent && parent.contains && parent.contains(next)))) return;

        releaseTrigger(trigger, false);
      }, true);
    }

    group.items.forEach(function (trigger) {
      if (!trigger.classList.contains("navigation-menu_trigger__AmZ48")) return;

      var contentId = trigger.getAttribute("aria-controls");
      var content = contentId && document.getElementById(contentId);
      var parent = trigger.parentElement;
      if (!content || !parent || content.dataset.slidingHighlightBridgeReady === "true") return;
      content.dataset.slidingHighlightBridgeReady = "true";

      parent.addEventListener("pointerenter", function () {
        engageTrigger(trigger);
      }, { passive: true });

      parent.addEventListener("pointerleave", function (event) {
        var next = event.relatedTarget;
        if (next && ((parent.contains && parent.contains(next)) || (content.contains && content.contains(next)))) return;
        releaseTrigger(trigger, false);
      }, { passive: true });

      content.addEventListener("pointerenter", function () {
        engageTrigger(trigger);
      }, { passive: true });

      content.addEventListener("pointerleave", function (event) {
        var next = event.relatedTarget;
        if (next && ((parent.contains && parent.contains(next)) || (content.contains && content.contains(next)))) return;
        releaseTrigger(trigger, false);
      }, { passive: true });

      trigger.addEventListener("click", function () {
        window.requestAnimationFrame(function () {
          if (document.activeElement === trigger) trigger.blur();
          if (!(parent.matches && parent.matches(":hover")) &&
              !(content.matches && content.matches(":hover"))) {
            releaseTrigger(trigger, true);
          }
        });
      });
    });
  }

  function setupSlidingHighlights() {
    // FAQ da pagina de precos (pedido do Kaua, 2026-11-14): as linhas
    // das perguntas 01-14 ganham o MESMO sliding highlight do menu —
    // a superficie desliza de linha em linha no hover, em vez do
    // acende-apaga instantaneo que o hover delas tinha. O registro e
    // o do gerenciador original; a linha da pergunta ABERTA fica de
    // fora, igual ao hover original (que so acendia linha fechada).
    var faqList = document.querySelector("#pricing-faq");
    if (faqList) {
      var faqItems = Array.from(faqList.querySelectorAll("details > summary .faq-hit"));
      var faqGroup = registerSlidingHighlight(faqList, faqItems, "faq-list");
      if (faqGroup && faqList.dataset.faqHighlightSync !== "true") {
        faqList.dataset.faqHighlightSync = "true";
        faqList.addEventListener("toggle", function (event) {
          var details = event.target;
          if (!details || details.tagName !== "DETAILS") return;
          var hit = details.querySelector("summary .faq-hit");
          if (!hit) return;
          if (details.open) {
            hit.removeAttribute("data-sliding-highlight-item");
            if (faqGroup.current === hit) restoreSlidingHighlight(faqGroup);
          } else {
            hit.setAttribute("data-sliding-highlight-item", "true");
          }
        }, true);
        faqList.addEventListener("pointerover", function (event) {
          var hit = event.target && event.target.closest ? event.target.closest(".faq-hit") : null;
          if (hit && !hit.hasAttribute("data-sliding-highlight-item")) restoreSlidingHighlight(faqGroup);
        });
      }
    }

    // Opcoes de idioma do cartao do avatar (pedido do Kaua, 2026-11-15):
    // a lista de idiomas ganha o MESMO sliding highlight do menu — a
    // superficie desliza de idioma em idioma no hover. O cartao e
    // montado sob demanda (elite-account-spa.js) e reconstruido quando
    // o menu se re-renderiza; o observador do corpo re-roda esta
    // montagem a cada mutacao e o registro se refaz na lista viva.
    var langList = document.querySelector("#elite-lang-card ul");
    if (langList) {
      var langItems = Array.from(langList.querySelectorAll("button.elite-lang-item"));
      registerSlidingHighlight(langList, langItems, "lang-list");
    }

    // Itens Entrar/Cadastrar-se do menu do avatar (pedido do Kaua,
    // 2026-11-15): o MESMO sliding highlight do menu principal. O
    // menu da conta e montado pelo pacote sob demanda (e remontado
    // a cada abertura); o observador do corpo re-roda esta montagem
    // e o registro se refaz no menu vivo.
    var accountMenu = document.querySelector("#profile-menu");
    if (accountMenu) {
      var accountItems = Array.from(accountMenu.querySelectorAll("a"));
      registerSlidingHighlight(accountMenu, accountItems, "account-menu");
    }

    var headerList = document.querySelector("#header-wrapper .navigation-menu_list__1vwjh");
    if (!headerList) return;

    var headerItems = Array.from(headerList.children).map(function (item) {
      return item.querySelector(":scope > a, :scope > button");
    }).filter(Boolean);

    if (!headerGroup || headerGroup.container !== headerList) {
      headerGroup = registerSlidingHighlight(headerList, headerItems, "header-nav");
    }

    if (headerGroup) bridgeHeaderDropdownHighlight(headerGroup);
    refreshSlidingHighlights();
  }

  window.AEliteSlidingHighlight = Object.freeze({ register: registerSlidingHighlight });

  function init() {
    setupSlidingHighlights();

    if (!observedBody && document.body) {
      observedBody = true;
      var bodyObserver = new MutationObserver(function () {
        setupSlidingHighlights();
      });
      bodyObserver.observe(document.body, { childList: true, subtree: true });
    }

    window.addEventListener("resize", refreshSlidingHighlights, { passive: true });
  }

  if (document.readyState === "complete") {
    window.requestAnimationFrame(init);
  } else {
    window.addEventListener("load", function () {
      window.requestAnimationFrame(init);
    }, { once: true });
  }
})();
