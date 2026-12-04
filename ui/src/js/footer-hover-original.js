/* A Elite Estrangeira: isolated site interaction styles and scripts. */
(function () {
  "use strict";

  var socialLabels = new Set(["GitHub", "LinkedIn", "Instagram", "YouTube", "Discord"]);
  var observedFooters = new WeakSet();

  function wrapFooterLabelText(link) {
    var walker = document.createTreeWalker(link, NodeFilter.SHOW_TEXT);
    var textNodes = [];

    while (walker.nextNode()) {
      var node = walker.currentNode;
      if (!node.nodeValue || !node.nodeValue.trim()) continue;
      var parent = node.parentElement;
      if (!parent) continue;
      if (parent.closest("svg, script, style, .illuminati-footer-link-label, .illuminati-footer-hover-arrow")) continue;
      textNodes.push(node);
    }

    textNodes.forEach(function (node) {
      var label = document.createElement("span");
      label.className = "illuminati-footer-link-label";
      node.parentNode.insertBefore(label, node);
      label.appendChild(node);
    });
  }

  function setupFooterHoverArrows(footer) {
    footer.querySelectorAll("a").forEach(function (link) {
      if (link.dataset.footerHoverArrowReady === "true") {
        if (link.querySelector(".illuminati-footer-hover-arrow")) return;

        link.removeAttribute("data-footer-hover-arrow-ready");
        link.removeAttribute("data-footer-replace-icon");
        link.removeAttribute("data-footer-social-icon");

        var oldSlot = link.querySelector(".illuminati-footer-icon-slot");
        if (oldSlot) {
          var oldIcon = oldSlot.querySelector("svg");
          if (oldIcon) {
            oldIcon.classList.remove("illuminati-footer-base-icon");
            oldSlot.replaceWith(oldIcon);
          } else {
            oldSlot.remove();
          }
        }
      }

      wrapFooterLabelText(link);

      var labelNode = link.querySelector(".illuminati-footer-link-label");
      var label = String(labelNode ? labelNode.textContent : link.textContent || "").trim();
      if (!label) return;

      var existingIcon = Array.from(link.children).find(function (child) {
        return child && String(child.tagName || "").toLowerCase() === "svg";
      });

      if (existingIcon) {
        link.dataset.footerExistingIcon = "true";
        existingIcon.classList.add("illuminati-footer-base-icon");
      }

      var arrow = document.createElement("span");
      arrow.className = "illuminati-footer-hover-arrow";
      arrow.setAttribute("aria-hidden", "true");

      var arrowSwitch = document.createElement("span");
      arrowSwitch.className = "illuminati-arrow-switch";

      var sansArrow = document.createElement("span");
      sansArrow.className = "illuminati-arrow-sans";
      sansArrow.innerHTML = '<svg viewBox="0 0 32 32" aria-hidden="true"><path fill="currentColor" d="M24.35 18H0v-4h24.35L13.15 2.8 16 0l16 16-16 16-2.85-2.8z"></path></svg>';

      var legacyArrow = document.createElement("span");
      legacyArrow.className = "illuminati-arrow-legacy";
      legacyArrow.textContent = "↗";

      arrowSwitch.append(sansArrow, legacyArrow);
      arrow.appendChild(arrowSwitch);

      if (label === "A Elite Estrangeira" && existingIcon) {
        link.dataset.footerReplaceIcon = "true";

        var slot = document.createElement("span");
        slot.className = "illuminati-footer-icon-slot";
        slot.setAttribute("aria-hidden", "true");
        existingIcon.before(slot);
        slot.appendChild(existingIcon);
        slot.appendChild(arrow);
      } else {
        if (socialLabels.has(label) && existingIcon) {
          link.dataset.footerSocialIcon = "true";
        }
        link.appendChild(arrow);
      }

      link.dataset.footerHoverArrowReady = "true";
    });
  }

  function observeFooter(footer) {
    if (observedFooters.has(footer)) return;
    observedFooters.add(footer);
    setupFooterHoverArrows(footer);

    var footerObserver = new MutationObserver(function () {
      setupFooterHoverArrows(footer);
    });
    footerObserver.observe(footer, { childList: true, subtree: true });
  }

  function init() {
    function scanFooters() {
      document.querySelectorAll("footer").forEach(observeFooter);
    }

    scanFooters();

    if (document.body) {
      var bodyObserver = new MutationObserver(scanFooters);
      bodyObserver.observe(document.body, { childList: true, subtree: true });
    }
  }

  if (document.readyState === "complete") {
    window.requestAnimationFrame(init);
  } else {
    window.addEventListener("load", function () {
      window.requestAnimationFrame(init);
    }, { once: true });
  }
})();
