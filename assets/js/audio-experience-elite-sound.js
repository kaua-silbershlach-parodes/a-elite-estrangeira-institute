(function () {
  "use strict";

  var root = document.documentElement;
  if (root.dataset.eliteAudioReady === "true") return;
  root.dataset.eliteAudioReady = "true";

  var AUDIO_URLS = {
    ambient: "https://res.cloudinary.com/letxdnsv/video/upload/v1797352500/10bde3adfaa6a2a8df55bd716e59bd73e9f70854.mp3?v=20261107-audiofix2",
    headerHover: "https://res.cloudinary.com/letxdnsv/video/upload/v1797352501/42b6a9b08660d057fb6bf6da5c3d567435f5e895.mp3?v=20261107-audiofix2",
    footerHover: "https://res.cloudinary.com/letxdnsv/video/upload/v1797352502/700a27aebe55c422bf00ff0bd51a6b70d9feb626.mp3?v=20261107-audiofix2"
  };

  var audioRuntime = null;
  var SOUND_STORAGE_KEY = "aelite-sound-enabled";
  var audioEnabled = false;
  try { audioEnabled = localStorage.getItem(SOUND_STORAGE_KEY) === "on"; } catch (_) {}
  function soundAllowed() { return audioEnabled; }

  var ambientGestureListenersReady = false;
  var activeHeaderTarget = null;
  var activeFooterTextTarget = null;

  function decodeAudioAsset(context, url) {
    return fetch(url, {
      cache: "default",
      credentials: "same-origin"
    }).then(function (response) {
      if (!response.ok) throw new Error("audio asset failed: " + response.status + " (" + url + ")");
      return response.arrayBuffer();
    }).then(function (data) {
      return context.decodeAudioData(data);
    }).catch(function (error) {
      console.warn("A Elite audio asset could not be decoded:", error);
      return null;
    });
  }

  function ensureAudioRuntime() {
    if (audioRuntime) return audioRuntime;

    var AudioContextCtor = window.AudioContext || window.webkitAudioContext;
    if (!AudioContextCtor) return null;

    var context;
    try {
      context = new AudioContextCtor({ latencyHint: "interactive" });
    } catch (_) {
      context = new AudioContextCtor();
    }

    var master = context.createGain();
    master.gain.value = audioEnabled ? 0.78 : 0;
    master.connect(context.destination);

    var runtime = {
      context: context,
      master: master,
      ambient: null,
      headerHover: null,
      footerHover: null,
      ambientSource: null,
      mediaAmbient: null,
      mediaAmbientStarted: false,
      mediaAmbientStartPromise: null,
      lastAmbientMediaAttemptAt: -Infinity,
      lastAmbientMediaAttemptType: null,
      started: false,
      ambientStartPromise: null,
      lastHeaderHoverAt: 0,
      lastFooterHoverAt: 0,
      promises: {}
    };

    try {
      runtime.mediaAmbient = new Audio(AUDIO_URLS.ambient);
      runtime.mediaAmbient.loop = true;
      runtime.mediaAmbient.preload = "auto";
      runtime.mediaAmbient.volume = audioEnabled ? 0.13 : 0;
      runtime.mediaAmbient.playsInline = true;
    } catch (_) {
      runtime.mediaAmbient = null;
    }

    audioRuntime = runtime;

    // Otimizacao (2026-11-13): nada e decodificado na criacao do
    // runtime. Cada toque (header/footer) so e baixado e decodificado
    // no seu primeiro uso (ver playNavigationCue), e a musica de
    // fundo NUNCA e decodificada — ela toca so pelo elemento de
    // midia, em streaming (sem a copia decodificada em memoria).

    return runtime;
  }

  function resumeAudioContext(runtime, event) {
    if (!runtime) return Promise.resolve(false);
    if (runtime.context.state === "running") return Promise.resolve(true);

    var activation = navigator.userActivation;
    var previouslyActivated = activation
      ? (activation.isActive || activation.hasBeenActive)
      : !!(event && (
          event.type === "pointerdown" ||
          event.type === "keydown" ||
          event.type === "touchend"
        ));
    if (!previouslyActivated) return Promise.resolve(false);

    try {
      return runtime.context.resume().then(function () {
        return runtime.context.state === "running";
      }).catch(function () {
        return false;
      });
    } catch (_) {
      return Promise.resolve(false);
    }
  }

  function removeAmbientGestureListeners() {
    if (!ambientGestureListenersReady) return;
    window.removeEventListener("pointerover", onPotentialAudioGesture, true);
    window.removeEventListener("pointermove", onPotentialAudioGesture, true);
    window.removeEventListener("pointerdown", onPotentialAudioGesture, true);
    window.removeEventListener("keydown", onPotentialAudioGesture, true);
    window.removeEventListener("wheel", onDownwardWheelAudioGesture, true);
    window.removeEventListener("scroll", onDownwardScrollAudioGesture, true);
    window.removeEventListener("touchmove", onPotentialAudioGesture, true);
    ambientGestureListenersReady = false;
  }

  function startAmbientAudio(event) {
    if (!soundAllowed()) return Promise.resolve(false);
    var runtime = ensureAudioRuntime();
    if (!runtime) return Promise.resolve(false);
    if (runtime.ambientStartPromise) return runtime.ambientStartPromise;

    // Otimizacao (2026-11-13): a musica toca SOMENTE pelo elemento
    // de midia (streaming). O caminho antigo decodificava a musica
    // inteira no WebAudio (~35 MB em memoria) e ainda mantinha este
    // elemento como reserva — dois downloads e a copia decodificada.
    runtime.ambientStartPromise = (async function () {
      if (runtime.mediaAmbientStarted) {
        runtime.started = true;
        removeAmbientGestureListeners();
        return true;
      }
      if (!runtime.mediaAmbient) return false;

      var nowMs = performance.now();
      var attemptType = event && event.type ? event.type : "unknown";
      if (
        attemptType === runtime.lastAmbientMediaAttemptType &&
        nowMs - runtime.lastAmbientMediaAttemptAt < 900
      ) return false;
      runtime.lastAmbientMediaAttemptAt = nowMs;
      runtime.lastAmbientMediaAttemptType = attemptType;

      if (!runtime.mediaAmbientStartPromise) {
        runtime.mediaAmbientStartPromise = runtime.mediaAmbient.play().then(function () {
          runtime.mediaAmbientStarted = true;
          runtime.started = true;
          removeAmbientGestureListeners();
          return true;
        }).catch(function () {
          // NotAllowedError is an expected autoplay-policy outcome.
          // Keep the pointer/scroll listeners so later allowed attempts can work.
          return false;
        }).finally(function () {
          runtime.mediaAmbientStartPromise = null;
        });
      }

      return await runtime.mediaAmbientStartPromise;
    })().catch(function (error) {
      console.warn("A Elite ambient audio could not start:", error);
      return false;
    }).finally(function () {
      runtime.ambientStartPromise = null;
    });

    return runtime.ambientStartPromise;
  }

  function onPotentialAudioGesture(event) {
    if (!soundAllowed()) return;
    if (!event || event.isTrusted === false) return;
    startAmbientAudio(event);
  }

  function onDownwardWheelAudioGesture(event) {
    if (!event || event.isTrusted === false || event.deltaY <= 0) return;
    onPotentialAudioGesture(event);
  }

  var lastObservedScrollY = window.scrollY || 0;

  function onDownwardScrollAudioGesture(event) {
    var currentScrollY = window.scrollY || document.documentElement.scrollTop || 0;
    var movingDown = currentScrollY > lastObservedScrollY;
    lastObservedScrollY = currentScrollY;
    if (movingDown) onPotentialAudioGesture(event);
  }

  function setupAmbientAudioStart() {
    if (ambientGestureListenersReady) return;
    ambientGestureListenersReady = true;

    // and also covers a cursor that is already inside the page.
    window.addEventListener("pointerover", onPotentialAudioGesture, {
      capture: true,
      passive: true
    });
    window.addEventListener("pointermove", onPotentialAudioGesture, {
      capture: true,
      passive: true
    });

    // Downward mouse-wheel, actual downward page scroll, and touch scrolling
    // are additional first-interaction triggers for the ambient soundtrack.
    window.addEventListener("wheel", onDownwardWheelAudioGesture, {
      capture: true,
      passive: true
    });
    window.addEventListener("scroll", onDownwardScrollAudioGesture, {
      capture: true,
      passive: true
    });
    window.addEventListener("touchmove", onPotentialAudioGesture, {
      capture: true,
      passive: true
    });

    // Keep genuine activation fallbacks for browsers that block autoplay.
    window.addEventListener("pointerdown", onPotentialAudioGesture, {
      capture: true,
      passive: true
    });
    window.addEventListener("keydown", onPotentialAudioGesture, true);
  }

  async function playNavigationCue(kind) {
    if (!soundAllowed()) return false;
    var runtime = ensureAudioRuntime();
    if (!runtime) return false;

    var name = kind === "footerHover" ? "footerHover" : "headerHover";
    // Otimizacao (2026-11-13): o toque so e baixado e decodificado
    // no primeiro uso dele — 1 vez, e o buffer pronto e reusado em
    // todas as interacoes seguintes.
    if (!runtime[name] && !runtime.promises[name]) {
      runtime.promises[name] = decodeAudioAsset(runtime.context, AUDIO_URLS[name]).then(function (buffer) {
        runtime[name] = buffer;
        return buffer;
      });
    }
    if (!runtime[name] && runtime.promises[name]) {
      await runtime.promises[name];
    }
    if (!runtime[name]) return false;

    var resumed = await resumeAudioContext(runtime);
    if (!resumed) return false;

    var nowMs = performance.now();
    var stamp = name === "footerHover" ? "lastFooterHoverAt" : "lastHeaderHoverAt";
    if (nowMs - runtime[stamp] < 70) return false;
    runtime[stamp] = nowMs;

    try {
      var source = runtime.context.createBufferSource();
      var gain = runtime.context.createGain();
      source.buffer = runtime[name];
      gain.gain.value = name === "footerHover" ? 0.2 : 1.0;
      source.connect(gain);
      gain.connect(runtime.master);
      source.start(0);
      return true;
    } catch (error) {
      console.warn("A Elite hover audio could not play:", error);
      return false;
    }
  }

  var HEADER_HOVER_SELECTOR = ".navigation-menu_trigger__AmZ48, .navigation-menu_link__vSiGj";

  function setupHeaderHoverAudio() {
    document.addEventListener("pointerover", function (event) {
      var origin = event.target && event.target.nodeType === 3
        ? event.target.parentElement
        : event.target;
      var candidate = origin && origin.closest
        ? origin.closest(HEADER_HOVER_SELECTOR)
        : null;

      if (!candidate) {
        activeHeaderTarget = null;
        return;
      }

      var previous = event.relatedTarget;
      if (previous && candidate.contains(previous)) return;
      if (candidate === activeHeaderTarget) return;

      activeHeaderTarget = candidate;
      playNavigationCue("headerHover").then(function (played) {
        if (!played && activeHeaderTarget === candidate) {
          activeHeaderTarget = null;
        }
      });
    }, true);

    document.addEventListener("pointerout", function (event) {
      if (!activeHeaderTarget) return;
      var origin = event.target && event.target.nodeType === 3
        ? event.target.parentElement
        : event.target;
      if (!origin || !(origin === activeHeaderTarget || activeHeaderTarget.contains(origin))) return;

      var next = event.relatedTarget;
      if (!next || !activeHeaderTarget.contains(next)) activeHeaderTarget = null;
    }, true);
  }

  function pointerHitsRenderedText(element, event) {
    if (!element || !event) return false;

    var walker = document.createTreeWalker(element, NodeFilter.SHOW_TEXT);
    var node;
    while ((node = walker.nextNode())) {
      if (!node.nodeValue || !node.nodeValue.trim()) continue;
      var range = document.createRange();
      range.selectNodeContents(node);
      var rects = range.getClientRects();

      for (var index = 0; index < rects.length; index += 1) {
        var rect = rects[index];
        if (
          event.clientX >= rect.left &&
          event.clientX <= rect.right &&
          event.clientY >= rect.top &&
          event.clientY <= rect.bottom
        ) {
          return true;
        }
      }
    }

    return false;
  }

  function setupFooterTextHoverAudio() {
    document.addEventListener("pointermove", function (event) {
      var origin = event.target && event.target.nodeType === 3
        ? event.target.parentElement
        : event.target;
      var candidate = origin && origin.closest
        ? origin.closest("footer a, #profile-menu a, #elite-lang-card .elite-lang-item")
        : null;

      if (!candidate || !pointerHitsRenderedText(candidate, event)) {
        activeFooterTextTarget = null;
        return;
      }

      if (candidate === activeFooterTextTarget) return;
      activeFooterTextTarget = candidate;

      playNavigationCue("footerHover").then(function (played) {
        if (!played && activeFooterTextTarget === candidate) {
          activeFooterTextTarget = null;
        }
      });
    }, { passive: true });

    document.addEventListener("pointerout", function (event) {
      if (!activeFooterTextTarget) return;
      var next = event.relatedTarget;
      if (!next || !activeFooterTextTarget.contains(next)) {
        activeFooterTextTarget = null;
      }
    }, { passive: true });
  }

  function setupVisibilityAudioHandling() {
    document.addEventListener("visibilitychange", function () {
      if (!audioRuntime) return;
      if (document.hidden) {
        audioRuntime.context.suspend().catch(function () {});
        // A musica (elemento de midia) nao para com o contexto —
        // pausa junto, para nao tocar com a aba escondida.
        if (audioRuntime.mediaAmbient && audioRuntime.mediaAmbientStarted) {
          try { audioRuntime.mediaAmbient.pause(); } catch (_) {}
        }
      } else if (audioEnabled && audioRuntime.started) {
        // Resume a previously unlocked context after tab visibility changes.
        // Do not ask Chrome to resume an audio context that was never unlocked.
        var previouslyActivated = navigator.userActivation
          ? (navigator.userActivation.isActive || navigator.userActivation.hasBeenActive)
          : true;
        if (previouslyActivated) {
          audioRuntime.context.resume().catch(function () {});
        }
        if (audioRuntime.mediaAmbient && audioRuntime.mediaAmbientStarted) {
          audioRuntime.mediaAmbient.play().catch(function () {});
        }
      }
    });
  }

  function setSoundEnabled(nextValue, event) {
    var next = !!nextValue;
    if (next === audioEnabled) return audioEnabled;
    audioEnabled = next;
    try { localStorage.setItem(SOUND_STORAGE_KEY, next ? "on" : "off"); } catch (_) {}
    if (audioRuntime) {
      audioRuntime.master.gain.value = next ? 0.78 : 0;
      if (audioRuntime.mediaAmbient) {
        audioRuntime.mediaAmbient.volume = next ? 0.13 : 0;
        if (!next) {
          audioRuntime.mediaAmbient.pause();
          audioRuntime.mediaAmbientStarted = false;
        }
      }
    }
    if (next) {
      // The toggle click provides the browser user activation required for audio.
      startAmbientAudio(event).catch(function () {});
      playNavigationCue("headerHover").catch(function () {});
    }
    window.dispatchEvent(new CustomEvent("aelite:soundchange", { detail: { enabled: next } }));
    return audioEnabled;
  }
  window.AEliteSound = Object.freeze({
    enabled: function () { return soundAllowed(); },
    setEnabled: setSoundEnabled
  });

  setupAmbientAudioStart();
  setupHeaderHoverAudio();
  setupFooterTextHoverAudio();
  setupVisibilityAudioHandling();
})();
