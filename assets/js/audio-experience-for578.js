(function () {
  "use strict";

  var root = document.documentElement;
  if (root.dataset.eliteFor578AudioReady === "true") return;
  root.dataset.eliteFor578AudioReady = "true";

  var AUDIO_URLS = {
    ambient: "https://res.cloudinary.com/letxdnsv/video/upload/v1797352500/10bde3adfaa6a2a8df55bd716e59bd73e9f70854.mp3?v=20261107-audiofix2",
    headerHover: "https://res.cloudinary.com/letxdnsv/video/upload/v1797352501/42b6a9b08660d057fb6bf6da5c3d567435f5e895.mp3?v=20261107-audiofix2",
    footerHover: "https://res.cloudinary.com/letxdnsv/video/upload/v1797352502/700a27aebe55c422bf00ff0bd51a6b70d9feb626.mp3?v=20261107-audiofix2"
  };

  var audioRuntime = null;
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
    master.gain.value = 0.78;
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
      runtime.mediaAmbient.volume = 0.13;
      runtime.mediaAmbient.playsInline = true;
    } catch (_) {
      runtime.mediaAmbient = null;
    }

    audioRuntime = runtime;

    runtime.promises.headerHover = decodeAudioAsset(context, AUDIO_URLS.headerHover).then(function (buffer) {
      runtime.headerHover = buffer;
      return buffer;
    });
    runtime.promises.footerHover = decodeAudioAsset(context, AUDIO_URLS.footerHover).then(function (buffer) {
      runtime.footerHover = buffer;
      return buffer;
    });
    runtime.promises.ambient = decodeAudioAsset(context, AUDIO_URLS.ambient).then(function (buffer) {
      runtime.ambient = buffer;
      return buffer;
    });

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
    var runtime = ensureAudioRuntime();
    if (!runtime) return Promise.resolve(false);
    if (runtime.ambientStartPromise) return runtime.ambientStartPromise;

    runtime.ambientStartPromise = (async function () {
      var resumed = await resumeAudioContext(runtime, event);

      // Prefer the original FOR578 Web Audio path when the browser allows it.
      // If the context is still suspended, try the browser's native media path.
      // The browser remains in control: a rejected autoplay attempt is silent.
      if (runtime.context.state === "running") {
        if (runtime.mediaAmbientStarted) {
          runtime.started = true;
          removeAmbientGestureListeners();
          return true;
        }

        var ambient = runtime.ambient ||
          (runtime.promises.ambient && await runtime.promises.ambient);
        if (!ambient || runtime.context.state !== "running") return false;

        if (!runtime.ambientSource) {
          var source = runtime.context.createBufferSource();
          var gain = runtime.context.createGain();
          source.buffer = ambient;
          source.loop = true;
          gain.gain.value = 0.13;
          source.connect(gain);
          gain.connect(runtime.master);
          source.start(0);
          runtime.ambientSource = source;
        }

        runtime.started = true;
        removeAmbientGestureListeners();
        return true;
      }

      if (runtime.mediaAmbientStarted) return true;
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

    // First entry and first movement: matches the FOR578 pointerover behavior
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
    var runtime = ensureAudioRuntime();
    if (!runtime) return false;

    var name = kind === "footerHover" ? "footerHover" : "headerHover";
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
        ? origin.closest("footer a")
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
      } else if (audioRuntime.started) {
        // Resume a previously unlocked context after tab visibility changes.
        // Do not ask Chrome to resume an audio context that was never unlocked.
        var previouslyActivated = navigator.userActivation
          ? (navigator.userActivation.isActive || navigator.userActivation.hasBeenActive)
          : true;
        if (previouslyActivated) {
          audioRuntime.context.resume().catch(function () {});
        }
      }
    });
  }

  setupAmbientAudioStart();
  setupHeaderHoverAudio();
  setupFooterTextHoverAudio();
  setupVisibilityAudioHandling();
})();