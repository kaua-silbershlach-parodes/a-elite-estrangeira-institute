// Faixa fixa inferior: o botao de expandir alterna a tela cheia.
(function () {
  function wire() {
    var btn = document.querySelector(".elite-bottom-bar .ebb-expand");
    if (!btn || btn.dataset.eliteBarWired) return;
    btn.dataset.eliteBarWired = "1";
    btn.addEventListener("click", function () {
      if (document.fullscreenElement) {
        document.exitFullscreen();
      } else if (document.documentElement.requestFullscreen) {
        document.documentElement.requestFullscreen();
      }
    });
  }
  if (document.readyState === "loading") {
    document.addEventListener("DOMContentLoaded", wire);
  } else {
    wire();
  }
})();
