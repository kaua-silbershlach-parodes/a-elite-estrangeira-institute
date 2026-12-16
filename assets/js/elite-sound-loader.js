(function () {
  "use strict";
  var loaded = false;
  var nonce = document.currentScript ? document.currentScript.nonce : "";
  function src(name) {
    var meta = document.querySelector('meta[name="' + name + '"]');
    return meta ? meta.getAttribute("content") : null;
  }
  function loadScript(url, done) {
    if (!url) { done(); return; }
    var script = document.createElement("script");
    script.src = url;
    if (nonce) script.nonce = nonce;
    script.onload = done;
    script.onerror = done;
    document.head.appendChild(script);
  }
  function load() {
    if (loaded) return;
    loaded = true;
    loadScript(src("elite-audio-src"), function () {
      loadScript(src("elite-sound-toggle-src"), function () {});
    });
  }
  ["pointerdown", "keydown", "touchstart"].forEach(function (type) {
    window.addEventListener(type, load, { once: true, capture: true, passive: true });
  });
  var button = document.querySelector("[data-sound-toggle]");
  if (button) {
    button.addEventListener("pointerenter", load, { once: true });
    button.addEventListener("focus", load, { once: true });
  }
})();
