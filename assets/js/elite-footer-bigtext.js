/* Texto grande do rodape + esqueleto da garra (desenhos do Kaua):
   passar o mouse num item de texto do rodape exibe o nome dele em
   texto grande dentro da pilula, a pilula se desloca p/ o centro
   exato do topo, e um braco-esqueleto desenhado (sem imagem) sai do
   botao do lado do item. O esqueleto tem TRES segmentos articulados
   resolvidos por FABRIK a cada quadro, mira a posicao REAL do item
   (acompanha inclusive a pilula deslizando) e termina numa UNHA
   unica afiada de garra — nao duas pontas. */
(function () {
  "use strict";
  var bar = document.querySelector(".elite-bigtext");
  var footer = document.querySelector("footer");
  if (!bar || !footer) return;
  var txt = bar.querySelector(".elite-bigtext-txt");
  var pill = document.querySelector(".eh-pill");
  if (!txt || !pill) return;

  /* ---------- pilula no centro exato do topo ---------- */
  var centered = false;
  var centerPill = function () {
    if (centered) return;
    var r = pill.getBoundingClientRect();
    var d = Math.round(window.innerWidth / 2 - (r.left + r.width / 2));
    pill.style.transform = "translateX(" + d + "px)";
    centered = true;
  };
  var uncenterPill = function () {
    if (!centered) return;
    pill.style.transform = "";
    centered = false;
  };

  /* ---------- esqueleto da garra: 3 segmentos, FABRIK, unha unica ---------- */
  var NS = "http://www.w3.org/2000/svg";
  function el(name, attrs, parent) {
    var e = document.createElementNS(NS, name);
    for (var k in attrs) e.setAttribute(k, attrs[k]);
    if (parent) parent.appendChild(e);
    return e;
  }
  function buildArm(side) {
    var svg = el("svg", {
      "class": "elite-arm-svg elite-arm-" + side,
      viewBox: "0 0 700 1200",
      "aria-hidden": "true",
    });
    var g = {
      cable: el("path", { fill: "none", stroke: "#8f1d26", "stroke-width": 7, "stroke-linecap": "round", opacity: "0.85" }, svg),
      s1a: el("line", { stroke: "#0b0b0e", "stroke-width": 30, "stroke-linecap": "round" }, svg),
      s1b: el("line", { stroke: "#222228", "stroke-width": 19, "stroke-linecap": "round" }, svg),
      s1c: el("line", { stroke: "#3d3d46", "stroke-width": 5, "stroke-linecap": "round" }, svg),
      s2a: el("line", { stroke: "#0b0b0e", "stroke-width": 24, "stroke-linecap": "round" }, svg),
      s2b: el("line", { stroke: "#222228", "stroke-width": 15, "stroke-linecap": "round" }, svg),
      s2c: el("line", { stroke: "#d92c34", "stroke-width": 4.5, "stroke-linecap": "round" }, svg),
      s3a: el("line", { stroke: "#0b0b0e", "stroke-width": 19, "stroke-linecap": "round" }, svg),
      s3b: el("line", { stroke: "#222228", "stroke-width": 12, "stroke-linecap": "round" }, svg),
      nail: el("path", { fill: "#15151a", stroke: "#000", "stroke-width": 1 }, svg),
      nailEdge: el("path", { fill: "none", stroke: "#ff3b47", "stroke-width": 2.4, "stroke-linecap": "round" }, svg),
      j0: el("circle", { r: 20, fill: "#101014", stroke: "#43434c", "stroke-width": 2 }, svg),
      j1o: el("circle", { r: 17, fill: "#101014", stroke: "#43434c", "stroke-width": 2 }, svg),
      j1i: el("circle", { r: 8.5, fill: "none", stroke: "#ff3b47", "stroke-width": 2.6 }, svg),
      j1c: el("circle", { r: 2.6, fill: "#d7d7db" }, svg),
      j2o: el("circle", { r: 13, fill: "#101014", stroke: "#43434c", "stroke-width": 2 }, svg),
      j2i: el("circle", { r: 6.5, fill: "none", stroke: "#ff3b47", "stroke-width": 2.2 }, svg),
      j3o: el("circle", { r: 10, fill: "#101014", stroke: "#43434c", "stroke-width": 2 }, svg),
      j3i: el("circle", { r: 4.5, fill: "none", stroke: "#ff3b47", "stroke-width": 2 }, svg),
      label: el("text", { fill: "#c9c9cf", "font-size": 13, "letter-spacing": 3, "font-weight": 600 }, svg),
    };
    g.label.textContent = side === "left" ? "CTI" : "";
    pill.appendChild(svg);
    var arm = {
      side: side, svg: svg, g: g,
      ox: 16, oy: 34, L: [330, 320, 310],
      pts: null, tCur: null, live: false, el: null,
    };
    arm.pts = [
      { x: arm.ox, y: arm.oy },
      { x: arm.ox + 60, y: arm.oy + 90 },
      { x: arm.ox + 40, y: arm.oy + 160 },
      { x: arm.ox + 46, y: arm.oy + 210 },
    ];
    arm.tCur = { x: arm.ox + 34, y: arm.oy + 50 };
    render(arm);
    return arm;
  }
  function place(p, anchor, len) {
    var dx = p.x - anchor.x, dy = p.y - anchor.y;
    var d = Math.hypot(dx, dy) || 1;
    p.x = anchor.x + (dx / d) * len;
    p.y = anchor.y + (dy / d) * len;
  }
  function fabrik(arm, tx, ty) {
    var pts = arm.pts, L = arm.L;
    var total = L[0] + L[1] + L[2];
    var dx = tx - arm.ox, dy = ty - arm.oy;
    var d = Math.hypot(dx, dy);
    if (d > total - 4) { tx = arm.ox + (dx / d) * (total - 4); ty = arm.oy + (dy / d) * (total - 4); }
    for (var it = 0; it < 10; it++) {
      pts[3].x = tx; pts[3].y = ty;
      place(pts[2], pts[3], L[2]);
      place(pts[1], pts[2], L[1]);
      place(pts[0], pts[1], L[0]);
      pts[0].x = arm.ox; pts[0].y = arm.oy;
      place(pts[1], pts[0], L[0]);
      place(pts[2], pts[1], L[1]);
      place(pts[3], pts[2], L[2]);
    }
  }
  function seg(line, a, b) {
    line.setAttribute("x1", a.x); line.setAttribute("y1", a.y);
    line.setAttribute("x2", b.x); line.setAttribute("y2", b.y);
  }
  function joint(o, i, c, p) {
    o.setAttribute("cx", p.x); o.setAttribute("cy", p.y);
    if (i) { i.setAttribute("cx", p.x); i.setAttribute("cy", p.y); }
    if (c) { c.setAttribute("cx", p.x); c.setAttribute("cy", p.y); }
  }
  function render(arm) {
    var g = arm.g, P = arm.pts;
    seg(g.s1a, P[0], P[1]); seg(g.s1b, P[0], P[1]); seg(g.s1c, P[0], P[1]);
    seg(g.s2a, P[1], P[2]); seg(g.s2b, P[1], P[2]); seg(g.s2c, P[1], P[2]);
    seg(g.s3a, P[2], P[3]); seg(g.s3b, P[2], P[3]);
    var d = "";
    for (var i = 0; i < 3; i++) {
      var mx = (P[i].x + P[i + 1].x) / 2, my = (P[i].y + P[i + 1].y) / 2 + 14;
      d += (i === 0 ? "M" + P[0].x + " " + P[0].y : "") + " Q" + mx + " " + my + " " + P[i + 1].x + " " + P[i + 1].y;
    }
    g.cable.setAttribute("d", d);
    /* unha unica afiada: lamina curva a partir do pulso, na direcao
       do ultimo segmento */
    var vx = P[3].x - P[2].x, vy = P[3].y - P[2].y;
    var vl = Math.hypot(vx, vy) || 1;
    vx /= vl; vy /= vl;
    var nx = -vy, ny = vx;
    var b1x = P[3].x + nx * 8, b1y = P[3].y + ny * 8;
    var b2x = P[3].x - nx * 8, b2y = P[3].y - ny * 8;
    var tipX = P[3].x + vx * 62 + nx * 7, tipY = P[3].y + vy * 62 + ny * 7;
    var c1x = P[3].x + vx * 34 + nx * 13, c1y = P[3].y + vy * 34 + ny * 13;
    var c2x = P[3].x + vx * 36 - nx * 3, c2y = P[3].y + vy * 36 - ny * 3;
    g.nail.setAttribute("d", "M" + b1x + " " + b1y + " Q" + c1x + " " + c1y + " " + tipX + " " + tipY + " Q" + c2x + " " + c2y + " " + b2x + " " + b2y + " Z");
    g.nailEdge.setAttribute("d", "M" + b1x + " " + b1y + " Q" + c1x + " " + c1y + " " + tipX + " " + tipY);
    joint(g.j0, null, null, P[0]);
    joint(g.j1o, g.j1i, g.j1c, P[1]);
    joint(g.j2o, g.j2i, null, P[2]);
    joint(g.j3o, g.j3i, null, P[3]);
    var la = Math.atan2(P[1].y - P[0].y, P[1].x - P[0].x) * 180 / Math.PI;
    var lx = (P[0].x + P[1].x) / 2, ly = (P[0].y + P[1].y) / 2;
    g.label.setAttribute("x", lx);
    g.label.setAttribute("y", ly + 4);
    g.label.setAttribute("text-anchor", "middle");
    g.label.setAttribute("transform", "rotate(" + la + " " + lx + " " + ly + ")");
  }
  var arms = { left: buildArm("left"), right: buildArm("right") };
  var rafId = null;
  function armTarget(arm) {
    if (arm.live && arm.el) {
      var r = arm.el.getBoundingClientRect();
      var sr = arm.svg.getBoundingClientRect();
      /* A unha NAO pousa em cima do item: a ponta mira o canto do
         texto com respiro, e o pulso para antes — a garra aponta de
         uma distancia coerente, sem tampo o item. */
      var tipX = arm.side === "left" ? r.left - 14 : r.right + 14;
      var tipY = r.top + r.height / 2;
      /* direcao real da unha neste instante (ultimo segmento): o
         pulso recua ao longo DELA, e a ponta converge p/ o ponto ao
         lado do texto — nem em cima, nem uma linha acima */
      var P = arm.pts;
      var ndx = P[3].x - P[2].x, ndy = P[3].y - P[2].y;
      var nl = Math.hypot(ndx, ndy);
      if (nl < 1) {
        var shX = arm.side === "left" ? sr.left + arm.ox : sr.right - arm.ox;
        var shY = sr.top + arm.oy;
        ndx = tipX - shX; ndy = tipY - shY;
        nl = Math.hypot(ndx, ndy) || 1;
      }
      ndx /= nl; ndy /= nl;
      var wx = tipX - ndx * 74;
      var wy = tipY - ndy * 74;
      var gx = arm.side === "left" ? wx - sr.left : sr.right - wx;
      var gy = wy - sr.top;
      /* correcao pelo erro real da ponta: mede onde a unha esta
         agora e desloca o alvo do pulso pelo erro (limitado),
         convergindo a ponta ao ponto ao lado do texto */
      var tipGoalX = arm.side === "left" ? tipX - sr.left : sr.right - tipX;
      var tipGoalY = tipY - sr.top;
      var curTipX = P[3].x + ndx * 62, curTipY = P[3].y + ndy * 62;
      gx += Math.max(-50, Math.min(50, tipGoalX - curTipX));
      gy += Math.max(-50, Math.min(50, tipGoalY - curTipY));
      return { x: gx, y: gy };
    }
    return { x: arm.ox + 34, y: arm.oy + 50 };
  }
  function tick() {
    var anyLive = false, anyMoving = false;
    ["left", "right"].forEach(function (side) {
      var arm = arms[side];
      var t = armTarget(arm);
      arm.tCur.x += (t.x - arm.tCur.x) * 0.14;
      arm.tCur.y += (t.y - arm.tCur.y) * 0.14;
      if (Math.abs(t.x - arm.tCur.x) > 0.5 || Math.abs(t.y - arm.tCur.y) > 0.5) anyMoving = true;
      fabrik(arm, arm.tCur.x, arm.tCur.y);
      render(arm);
      if (arm.live) anyLive = true;
      else if (!anyMoving) arm.svg.classList.remove("is-live");
    });
    if (anyLive || anyMoving) {
      rafId = requestAnimationFrame(tick);
    } else {
      rafId = null;
    }
  }
  function kick() { if (!rafId) rafId = requestAnimationFrame(tick); }
  function deploy(arm, linkEl) {
    arm.el = linkEl;
    arm.live = true;
    arm.svg.classList.add("is-live");
    kick();
  }
  function fold(arm) {
    arm.live = false;
    arm.el = null;
    kick();
  }

  /* ---------- o hover do rodape ---------- */
  var current = null;
  var show = function (a) {
    var s = (a.textContent || "").replace(/\s+/g, " ").trim();
    if (s.length < 2) return;
    current = a;
    txt.textContent = s;
    bar.classList.add("is-on");
    centerPill();
    var r = a.getBoundingClientRect();
    var frac = (r.left + r.width / 2) / window.innerWidth;
    if (frac < 0.5) {
      deploy(arms.left, a);
      fold(arms.right);
    } else {
      deploy(arms.right, a);
      fold(arms.left);
    }
  };
  var hide = function () {
    current = null;
    bar.classList.remove("is-on");
    uncenterPill();
    fold(arms.left);
    fold(arms.right);
  };
  footer.addEventListener("mouseover", function (ev) {
    var a = ev.target && ev.target.closest ? ev.target.closest("a") : null;
    if (!a && ev.target && ev.target.closest) {
      var li = ev.target.closest("li");
      if (li) a = li.querySelector("a");
    }
    if (!a && ev.target && ev.target.closest) {
      /* o vao entre duas linhas nao pertence a link nenhum (a caixa
         do link tem ~10 px; o passo da linha, ~38): resolve p/ o
         item mais proximo da mesma lista em vez de apagar o efeito */
      var ul = ev.target.closest("ul");
      if (ul) {
        var links = ul.querySelectorAll("a"), best = null, bd = 1e9;
        for (var i = 0; i < links.length; i++) {
          var r = links[i].getBoundingClientRect();
          var d = Math.abs(ev.clientY - (r.top + r.height / 2));
          if (d < bd) { bd = d; best = links[i]; }
        }
        if (best && bd <= 24) a = best;
      }
    }
    if (a) {
      if (a !== current) show(a);
    } else {
      hide();
    }
  });
  footer.addEventListener("mouseleave", hide);
  footer.addEventListener("click", hide);
  document.addEventListener("keydown", function (ev) {
    if (ev.key === "Escape") hide();
  });
})();
