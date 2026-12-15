/* elite-google-select.js — o seletor estilo Google das paginas de
   conta (criar conta: mes/dia/ano e genero), reusado nos formularios
   importados. Componente EXTRAIIDO do codigo real das contas
   (elite-account.js + CSS de signup.html) por gerar_google_select.py;
   nao e uma imitacao escrita a mao. API: window.EliteGoogleSelect
   .enhance(select) / .enhanceAll(raiz, seletor). O select nativo fica
   no formulario (oculto) como o modelo de dados: abrir, escolher e
   teclado sao os do componente original, e a escolha dispara
   input/change no select. */
(function () {
  "use strict";
  var CSS_TEXT = ".field-picker{--surface:#fff;--ink:#18181b;--muted:#52525b;--field:#71717a;--link:#0b57d0;--control-hover:#eaf1fd;--error:#b3261e}\n.dark-theme .field-picker{--surface:#141414;--ink:#f5f5f5;--muted:#b8b8b8;--field:#777;--link:#a8c7fa;--control-hover:#243044;--error:#ffb4ab}\n.locale-wrap{position:relative;width:min(200px,100%);flex:none;font-size:12px}\n.locale{width:100%;min-height:32px;display:flex;align-items:center;justify-content:space-between;gap:14px;padding:0 16px;border:0;border-radius:8px;background:transparent;color:var(--ink);text-align:start}\n.locale:hover,.locale[aria-expanded=\"true\"]{background:var(--control-hover)}\n.locale:focus-visible{outline:none}\n.locale[aria-expanded=\"true\"]{outline:2px solid var(--link);outline-offset:-2px}\n.locale::after{content:\"\";border:4px solid transparent;border-bottom:0;border-top-color:var(--muted)}\n.locale[aria-expanded=\"true\"]::after{transform:rotate(180deg)}\n.locale-list{position:absolute;z-index:5;inset-inline:0;margin:0;padding:0;overflow:auto;overscroll-behavior:contain;list-style:none;background:color-mix(in srgb,var(--surface) 98%,transparent);border-radius:5px;box-shadow:0 3px 12px #0004,0 0 0 1px #80808026}\n.locale-list::before{content:\"\";position:absolute;inset-inline:0;top:0;height:48px;border-radius:4px;background:color-mix(in srgb,var(--link) 16%,var(--surface));box-shadow:0 2px 6px #0002;transform:translate3d(var(--highlight-x,0px),var(--highlight-offset,0px),0);transition:transform 180ms cubic-bezier(.2,.8,.2,1);pointer-events:none}\n.locale-list[data-glass]::before{display:block}\n.locale-list[data-dragging]::before{transition:none}\n.locale-list[data-dragging],.locale-list[data-dragging] .locale-option{cursor:grabbing}\n.locale-glass{display:none;position:absolute;top:0;left:0;z-index:2;pointer-events:none;border-radius:4px;box-shadow:0 2px 7px #0003;will-change:transform}\n.locale-list[data-positioning]::before{transition:none}\n.locale-option{position:relative;display:block;width:100%;height:48px;padding:0 16px;border:0;background:transparent;color:var(--ink);text-align:start;font-size:12px;user-select:none}\n.locale-option[aria-selected=\"true\"]{font-weight:600}\n.locale-option:focus-visible{outline:none}\n.select-field:has(.field-picker)::after{display:none}\n.field-picker{width:100%;margin-top:5px}\n.field-picker .locale{min-height:48px;padding-inline:8px 14px;border:1px solid var(--field);background:var(--surface);font-size:14px}\n.field-picker .locale[aria-invalid=\"true\"]{border-color:var(--error)}\n.field-picker .locale-list{min-width:100%}\n.field-picker .locale-option{font-size:14px;padding-inline:8px}\n*,.locale-list::before{scroll-behavior:auto!important;transition:none!important}\n@media(prefers-reduced-motion:reduce){.locale-list::before{scroll-behavior:auto!important;transition:none!important}}";
  function ensureCss() {
    if (document.getElementById("elite-google-select-css")) return;
    var st = document.createElement("style");
    st.id = "elite-google-select-css";
    st.textContent = CSS_TEXT;
    document.head.appendChild(st);
  }
  let i;
  function s(e, t, a, n, o) {
    const r = t.querySelector(".locale"),
      s = t.querySelector(".locale-list"),
      c = window.matchMedia("(prefers-reduced-motion: reduce)");
    let d,
      l,
      u = a,
      m = 0,
      p = 0,
      g = 0,
      f = 0,
      h = 0,
      v = 0,
      y = !1;
    function b(e) {
      if (((m = 0), s.hidden || !s.isConnected)) return;
      const t = p ? Math.min(32, e - p) : 16,
        a = 1 - Math.exp(-t / (l?.active ? 24 : 48));
      ((p = e),
        (g += (h - g) * a),
        (f += (v - f) * a),
        Math.abs(h - g) + Math.abs(v - f) < 0.35
          ? ((g = h), (f = v), (p = 0))
          : (m = requestAnimationFrame(b)),
        d.draw(s, g, f));
    }
    function E(e, t, a = !1) {
      ((h = e),
        (v = t),
        s.style.setProperty("--highlight-x", e + "px"),
        s.style.setProperty("--highlight-offset", t + "px"),
        d &&
          (a || c.matches
            ? (cancelAnimationFrame(m),
              (m = 0),
              (p = 0),
              (g = h),
              (f = v),
              d.draw(s, g, f))
            : m || (g === h && f === v) || (m = requestAnimationFrame(b))));
    }
    function S(e) {
      return (
        e.getBoundingClientRect().top -
        s.getBoundingClientRect().top +
        s.scrollTop
      );
    }
    function A(e, t = !1) {
      e && !s.hidden && E(0, S(e), t);
    }
    function w(e) {
      if (!l || l.id !== e.pointerId) return;
      const t = l.active;
      ((l = null),
        t && ((y = !0), s.removeAttribute("data-dragging"), A(n() ?? u[0])));
    }
    function x(e) {
      s.hidden ||
        ((l = null),
        cancelAnimationFrame(m),
        (m = 0),
        (p = 0),
        s.removeAttribute("data-dragging"),
        d?.close(s),
        (d = null),
        r.setAttribute("aria-expanded", "false"),
        e && r.focus({ preventScroll: !0 }),
        (s.hidden = !0));
    }
    function C() {
      const e = n(),
        o = Math.max(0, a.indexOf(e)),
        c = Math.min(5, a.length),
        l = c % 2 == 0 ? c - 1 : c,
        m = e ? Math.floor(l / 2) : 0,
        p = (o - m + a.length) % a.length;
      u = [...a.slice(p), ...a.slice(0, p)];
      for (const e of u) s.append(e.parentElement);
      (s.setAttribute("data-positioning", ""),
        (s.hidden = !1),
        r.setAttribute("aria-expanded", "true"));
      const g = a[0].getBoundingClientRect().height,
        f = window.innerHeight,
        h = r.getBoundingClientRect(),
        v = Math.min(g * l, Math.max(g, f - 16)),
        y = (h.top + h.bottom - g) / 2 - m * g,
        b = Math.max(8, Math.min(y, f - v - 8));
      ((s.style.top = b - t.getBoundingClientRect().top + "px"),
        (s.style.maxHeight = v + "px"),
        (s.scrollTop = 0));
      const E = (function () {
        if (void 0 !== i) return i;
        const e = document.createElement("canvas");
        ((e.className = "locale-glass"), e.setAttribute("aria-hidden", "true"));
        const t = e.getContext("webgl", {
          alpha: !0,
          antialias: !1,
          premultipliedAlpha: !1,
        });
        if (!t) return (i = null);
        const a = t.createShader(t.VERTEX_SHADER);
        (t.shaderSource(
          a,
          "\n      attribute vec2 a_position;\n      varying vec2 v_uv;\n      void main() {\n        gl_Position = vec4(a_position, 0., 1.);\n        v_uv = vec2(a_position.x + 1., 1. - a_position.y) * .5;\n      }\n    ",
        ),
          t.compileShader(a));
        const n = t.createShader(t.FRAGMENT_SHADER);
        (t.shaderSource(
          n,
          "\n      precision mediump float;\n      varying vec2 v_uv;\n      uniform sampler2D u_scene;\n      uniform vec2 u_size;\n      uniform vec2 u_sceneSize;\n      uniform vec2 u_origin;\n      uniform float u_dark;\n      void main() {\n        vec2 point = v_uv * u_size;\n        vec2 centered = point - u_size * .5;\n        float radius = 4.;\n        vec2 inset = u_size * .5 - radius;\n        vec2 bounds = abs(centered) - inset;\n        vec2 radial = centered - clamp(centered, -inset, inset);\n        float distanceToEdge = length(max(bounds, 0.)) + min(max(bounds.x, bounds.y), 0.) - radius;\n        float alpha = 1. - smoothstep(-1., .3, distanceToEdge);\n        if (alpha <= 0.) discard;\n\n        vec2 normal = length(radial) > .01 ? normalize(radial) :\n          (bounds.x > bounds.y ? vec2(sign(centered.x), 0.) : vec2(0., sign(centered.y)));\n        float edge = smoothstep(-12., 0., distanceToEdge);\n        vec2 refracted = (u_origin + point - normal * edge * 6.5) / u_sceneSize;\n        vec2 dispersion = normal * edge * 1.15 / u_sceneSize;\n        vec3 color = vec3(texture2D(u_scene, refracted + dispersion).r,\n                          texture2D(u_scene, refracted).g,\n                          texture2D(u_scene, refracted - dispersion).b);\n\n        vec3 tint = mix(vec3(.43, .72, .98), vec3(.35, .59, .97), u_dark);\n        color = mix(color, tint, .11 + edge * .04);\n        float rim = smoothstep(-2.4, -.1, distanceToEdge);\n        float sweep = .18 + .65 * max(0., dot(normal, normalize(vec2(-.42, -1.))));\n        vec3 reflection = mix(vec3(1.), vec3(.76, .88, 1.), u_dark);\n        color = mix(color, reflection, rim * sweep * mix(.88, .52, u_dark));\n        gl_FragColor = vec4(color, alpha);\n      }\n    ",
        ),
          t.compileShader(n));
        const o = t.createProgram();
        if (
          (t.attachShader(o, a),
          t.attachShader(o, n),
          t.linkProgram(o),
          t.deleteShader(a),
          t.deleteShader(n),
          !t.getProgramParameter(o, t.LINK_STATUS))
        )
          return (t.deleteProgram(o), (i = null));
        t.useProgram(o);
        const r = t.createBuffer();
        (t.bindBuffer(t.ARRAY_BUFFER, r),
          t.bufferData(
            t.ARRAY_BUFFER,
            new Float32Array([-1, -1, 1, -1, -1, 1, 1, 1]),
            t.STATIC_DRAW,
          ));
        const s = t.getAttribLocation(o, "a_position");
        (t.enableVertexAttribArray(s),
          t.vertexAttribPointer(s, 2, t.FLOAT, !1, 0, 0));
        const c = t.createTexture();
        (t.bindTexture(t.TEXTURE_2D, c),
          t.texParameteri(t.TEXTURE_2D, t.TEXTURE_WRAP_S, t.CLAMP_TO_EDGE),
          t.texParameteri(t.TEXTURE_2D, t.TEXTURE_WRAP_T, t.CLAMP_TO_EDGE),
          t.texParameteri(t.TEXTURE_2D, t.TEXTURE_MIN_FILTER, t.LINEAR),
          t.texParameteri(t.TEXTURE_2D, t.TEXTURE_MAG_FILTER, t.LINEAR));
        const d = t.getUniformLocation(o, "u_size"),
          l = t.getUniformLocation(o, "u_sceneSize"),
          u = t.getUniformLocation(o, "u_origin"),
          m = t.getUniformLocation(o, "u_dark"),
          p = document.createElement("canvas"),
          g = p.getContext("2d");
        if (!g) return (i = null);
        let f,
          h = !1;
        return (
          e.addEventListener("webglcontextlost", () => {
            ((h = !0),
              f?.removeAttribute("data-glass"),
              e.remove(),
              (f = null));
          }),
          (i = {
            prepare(a, n, o) {
              if (h || !a.clientWidth) return !1;
              const r = getComputedStyle(a),
                i = a.clientWidth,
                s = o * n.length,
                c = Math.min(window.devicePixelRatio || 1, 2);
              ((p.width = Math.ceil(i * c)),
                (p.height = Math.ceil(s * c)),
                g.setTransform(c, 0, 0, c, 0, 0),
                (g.fillStyle = r.getPropertyValue("--surface").trim()),
                g.fillRect(0, 0, i, s),
                (g.textBaseline = "middle"),
                n.forEach((e, t) => {
                  const a = getComputedStyle(e);
                  ((g.font =
                    a.fontWeight + " " + a.fontSize + " " + a.fontFamily),
                    (g.fillStyle = a.color),
                    g.fillText(
                      e.textContent.trim(),
                      parseFloat(a.paddingLeft),
                      (t + 0.5) * o,
                    ));
                }),
                t.texImage2D(
                  t.TEXTURE_2D,
                  0,
                  t.RGBA,
                  t.RGBA,
                  t.UNSIGNED_BYTE,
                  p,
                ));
              const u = i,
                v = o;
              return (
                (e.width = Math.ceil(u * c)),
                (e.height = Math.ceil(v * c)),
                (e.style.width = u + "px"),
                (e.style.height = v + "px"),
                t.viewport(0, 0, e.width, e.height),
                t.uniform2f(d, u, v),
                t.uniform2f(l, i, s),
                t.uniform1f(m, "dark" === r.colorScheme ? 1 : 0),
                f?.removeAttribute("data-glass"),
                (f = a),
                a.append(e),
                a.setAttribute("data-glass", ""),
                !0
              );
            },
            draw(a, n, o) {
              h ||
                f !== a ||
                ((e.style.transform = "translate3d(" + n + "px," + o + "px,0)"),
                t.uniform2f(u, n, o),
                t.drawArrays(t.TRIANGLE_STRIP, 0, 4));
            },
            close(t) {
              f === t &&
                (t.removeAttribute("data-glass"), e.remove(), (f = null));
            },
          })
        );
      })();
      d = E?.prepare(s, u, g) ? E : null;
      const S = e ?? u[0];
      (A(S, !0),
        S.focus({ preventScroll: !0 }),
        s.getBoundingClientRect(),
        s.removeAttribute("data-positioning"));
    }
    r.addEventListener("click", () => {
      s.hidden ? C() : x(!0);
    });
    for (const e of a)
      (e.addEventListener("pointerenter", () => {
        l?.active || A(e);
      }),
        e.addEventListener("focus", () => A(e)),
        e.addEventListener("click", () => {
          (o(e), x(!0));
        }));
    (s.addEventListener("pointerleave", () => {
      l?.active || A(n() ?? u[0]);
    }),
      s.addEventListener("pointerdown", (e) => {
        if (((y = !1), 0 !== e.button || "touch" === e.pointerType)) return;
        const t = e.target.closest(".locale-option");
        t &&
          (l = {
            id: e.pointerId,
            x: e.clientX,
            y: e.clientY,
            offset: S(t),
            min: s.scrollTop,
            max: s.scrollTop + s.clientHeight - t.offsetHeight,
            active: !1,
          });
      }),
      s.addEventListener("pointermove", (e) => {
        if (!l || l.id !== e.pointerId) return;
        const t = e.clientX - l.x,
          a = e.clientY - l.y;
        if (!l.active) {
          if (Math.hypot(t, a) < 5) return;
          ((l.active = !0),
            s.setPointerCapture(e.pointerId),
            s.setAttribute("data-dragging", ""));
        }
        E(
          Math.max(-9, Math.min(9, 0.2 * t)),
          Math.max(l.min, Math.min(l.max, l.offset + a)),
        );
      }),
      s.addEventListener("pointerup", w),
      s.addEventListener("pointercancel", w),
      s.addEventListener("lostpointercapture", w),
      s.addEventListener(
        "click",
        (e) => {
          y && 0 !== e.detail && ((y = !1), e.stopPropagation());
        },
        !0,
      ),
      t.addEventListener("keydown", (e) => {
        if ("Escape" === e.key && !s.hidden)
          return (e.preventDefault(), void x(!0));
        if (!["ArrowDown", "ArrowUp", "Home", "End"].includes(e.key)) return;
        if ((e.preventDefault(), s.hidden)) return void C();
        const t = u.indexOf(e.target),
          a =
            "Home" === e.key
              ? 0
              : "End" === e.key
                ? u.length - 1
                : (t + ("ArrowDown" === e.key ? 1 : -1) + u.length) % u.length;
        u[a].focus();
      }),
      t.addEventListener("focusout", (e) => {
        e.relatedTarget && !t.contains(e.relatedTarget) && x(!1);
      }),
      e.addEventListener("pointerdown", (e) => {
        e.composedPath().includes(t) || x(!1);
      }));
  }
  var criarPicker = (function (e, t) {
          const a = document.createElement("div");
          a.className = "locale-wrap field-picker";
          const n = document.createElement("button");
          ((n.type = "button"), (n.className = "locale"));
          const o = (t.getAttribute("aria-label") || t.name || "");
          (n.setAttribute("aria-label", o),
            n.setAttribute("aria-haspopup", "listbox"),
            n.setAttribute("aria-expanded", "false"));
          const r = document.createElement("span");
          n.append(r);
          const i = document.createElement("ul");
          ((i.className = "locale-list"),
            (i.id = t.id + "-choices"),
            (i.hidden = !0),
            i.setAttribute("role", "listbox"),
            i.setAttribute("aria-label", o),
            n.setAttribute("aria-controls", i.id));
          const c = Array.from(t.options).filter((e) => e.value),
            d = c.map((e) => {
              const t = document.createElement("li");
              t.setAttribute("role", "presentation");
              const a = document.createElement("button");
              return (
                (a.type = "button"),
                (a.className = "locale-option"),
                (a.tabIndex = -1),
                (a.textContent = e.textContent),
                a.setAttribute("role", "option"),
                t.append(a),
                i.append(t),
                a
              );
            });
          (a.append(n, i), t.after(a), (t.hidden = !0));
          const l = () => d[c.indexOf(t.selectedOptions[0])];
          function u() {
            const e = l();
            ((r.textContent = t.selectedOptions[0]?.textContent ?? ""),
              n.setAttribute(
                "aria-invalid",
                "true" === t.getAttribute("aria-invalid") ? "true" : "false",
              ));
            for (const t of d) t.setAttribute("aria-selected", String(t === e));
          }
          return (
            s(e, a, d, l, (e) => {
              ((t.selectedIndex = c[d.indexOf(e)].index),
                t.dispatchEvent(new Event("input", { bubbles: !0 })),
                t.dispatchEvent(new Event("change", { bubbles: !0 })));
            }),
            t.addEventListener("change", u),
            t.form.addEventListener("reset", () => queueMicrotask(u)),
            u(),
            u
          );
        });
  function enhance(select) {
    if (!select || select.dataset.googlePicker) return;
    select.dataset.googlePicker = "1";
    ensureCss();
    var box = select.closest("[data-geist-select]") || select.parentElement;
    if (box) {
      box.querySelectorAll("svg").forEach(function (sv) { sv.style.display = "none"; });
      box.style.background = "transparent";
    }
    criarPicker(document, select);
    select.style.display = "none";
  }
  function enhanceAll(root, selector) {
    (root || document).querySelectorAll(selector || "select").forEach(enhance);
  }
  window.EliteGoogleSelect = { enhance: enhance, enhanceAll: enhanceAll };
})();
