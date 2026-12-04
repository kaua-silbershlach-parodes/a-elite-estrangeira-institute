/* A Elite Estrangeira — proteção de conteúdo compartilhada por todas as páginas.
   Remove a seleção de texto, a cópia por arrastar/teclado e o arrastar de
   elementos (imagens, links e texto), SEM alterar layout, cores ou qualquer
   estilo visual da página: em repouso, nada muda na tela.
   Campos de formulário (input, textarea, select e áreas editáveis) continuam
   funcionando normalmente — selecionar e copiar dentro deles é permitido. */
(function () {
  "use strict";

  var css =
    "html{-webkit-user-select:none;-moz-user-select:none;user-select:none;-webkit-touch-callout:none}" +
    "input,textarea,select,[contenteditable]{-webkit-user-select:text;-moz-user-select:text;user-select:text;-webkit-touch-callout:default}";
  var style = document.createElement("style");
  style.id = "elite-no-copy-style";
  style.textContent = css;
  (document.head || document.documentElement).appendChild(style);

  function eventTouchesEditable(e) {
    var path = e.composedPath ? e.composedPath() : [e.target];
    for (var i = 0; i < path.length; i++) {
      var node = path[i];
      if (node && node.nodeType === 1) {
        if (
          node.tagName === "INPUT" ||
          node.tagName === "TEXTAREA" ||
          node.tagName === "SELECT" ||
          node.isContentEditable
        ) {
          return true;
        }
      }
    }
    return false;
  }

  function blockUnlessEditable(e) {
    if (!eventTouchesEditable(e)) {
      e.preventDefault();
    }
  }

  document.addEventListener("selectstart", blockUnlessEditable, true);
  document.addEventListener("copy", blockUnlessEditable, true);
  document.addEventListener("cut", blockUnlessEditable, true);
  document.addEventListener("dragstart", blockUnlessEditable, true);
})();
