// Busca de recursos da pagina de pricing — reproduz o comportamento da pagina
// original: filtra as linhas da tabela de comparacao pelo nome/descricao do
// recurso (nunca pelos valores dos planos), mantem o grupo inteiro quando o
// titulo do grupo combina, mantem a categoria inteira quando o titulo dela
// combina, e mostra "Nenhum recurso corresponde a “q”." quando nada combina.
(function () {
  "use strict";
  function norm(s) {
    return (s || "").toLowerCase().replace(/\s+/g, " ").trim();
  }
  function textoCelula(el) {
    return norm(el.textContent);
  }
  // Nome pesquisavel de uma celula: o texto do elemento de rotulo dela
  // (span.text-label-14 nas linhas/titulos, p.text-copy-14 nos sub-recursos).
  // Os valores dos planos (demais celulas do grupo de 4) nunca entram.
  function nomeCelula(celula) {
    const rotulo = celula.querySelector("span.text-label-14, p.text-copy-14");
    return norm((rotulo || celula).textContent);
  }
  function init(scopeRoot) {
    const inputs = [...scopeRoot.querySelectorAll('input[placeholder^="Buscar recurso"]')];
    if (!inputs.length) return false;
    let sec = inputs[0];
    while (sec && sec.tagName !== "SECTION") sec = sec.parentElement;
    if (!sec || sec.dataset.eliteSearchBound) return true;
    const cont = [...sec.querySelectorAll("div.relative")].find((d) =>
      [...d.children].some((c) => c.tagName === "SECTION" && c.className.toString().includes("AMTIxG_grid"))
    );
    if (!cont) return false;
    sec.dataset.eliteSearchBound = "1";
    const bandas = [...cont.children];
    // Classifica as bandas e monta os grupos.
    const grupos = [];
    let atual = null;
    const especiais = { fixas: [], rodape: null };
    bandas.forEach((b, idx) => {
      const cls = b.className.toString();
      if (idx <= 1 || cls.includes("sticky") || cls.includes("fixed")) { especiais.fixas.push(b); return; }
      const h3 = b.querySelector("h3");
      if (h3) {
        atual = { cabeca: b, titulo: norm(h3.textContent), itens: [] };
        grupos.push(atual);
        return;
      }
      const txt = norm(b.textContent);
      if (!atual) return;
      if (txt.startsWith("preços regionais")) { atual.rodape = b; return; }
      if (txt.startsWith("cadastre-se grátis")) { especiais.rodape = b; return; }
      // Banda de linhas: as celulas (fora os guias) vem em grupos de 4
      // (nome + 3 planos). 1 grupo = linha simples; mais grupos = categoria
      // (1o grupo e o titulo; os demais sao sub-recursos pesquisaveis).
      const celulas = [...b.children].filter((c) => !(c.classList && c.classList.contains("AMTIxG_guides")));
      const grupos4 = [];
      for (let k = 0; k < celulas.length; k += 4) grupos4.push(celulas.slice(k, k + 4));
      if (!grupos4.length) { atual.itens.push({ banda: b, tipo: "simples", corpus: "", celulas }); return; }
      if (grupos4.length === 1) { atual.itens.push({ banda: b, tipo: "simples", corpus: nomeCelula(grupos4[0][0]), celulas }); return; }
      atual.itens.push({
        banda: b, tipo: "categoria", titulo: nomeCelula(grupos4[0][0]), cabeca: grupos4[0],
        subs: grupos4.slice(1).map((g) => ({ celulas: g, corpus: nomeCelula(g[0]) })),
      });
    });
    // Bloco de "sem resultados" (mesmas classes do original).
    const semRes = document.createElement("div");
    semRes.className = "min-h-[60vh] pt-24";
    semRes.style.display = "none";
    const msg = document.createElement("div");
    msg.className = "sticky top-[calc(var(--header-height)+10rem)] px-6 text-center text-copy-16 text-gray-900";
    semRes.appendChild(msg);
    cont.insertBefore(semRes, bandas[2] || null);
    function mostrar(el, sim) { el.style.display = sim ? "" : "none"; }
    function aplicar(valorBruto) {
      const q = norm(valorBruto);
      inputs.forEach((i) => { if (i.value !== valorBruto) i.value = valorBruto; });
      if (!q) {
        bandas.forEach((b) => mostrar(b, true));
        cont.querySelectorAll("[data-elite-sub]").forEach((el) => mostrar(el, true));
        semRes.style.display = "none";
        return;
      }
      let algumGrupo = false;
      grupos.forEach((g) => {
        const tituloBate = g.titulo.includes(q);
        let grupoVisivel = tituloBate;
        g.itens.forEach((it) => {
          if (it.tipo === "simples") {
            const bate = tituloBate || it.corpus.includes(q);
            mostrar(it.banda, bate);
            if (bate) grupoVisivel = true;
          } else {
            const catBate = tituloBate || it.titulo.includes(q);
            let catVisivel = catBate;
            it.subs.forEach((s) => {
              const bate = catBate || s.corpus.includes(q);
              s.celulas.forEach((c) => { c.dataset.eliteSub = "1"; mostrar(c, bate); });
              if (bate) catVisivel = true;
            });
            mostrar(it.banda, catVisivel);
            if (catVisivel) grupoVisivel = true;
          }
        });
        mostrar(g.cabeca, grupoVisivel);
        if (g.rodape) mostrar(g.rodape, grupoVisivel);
        if (grupoVisivel) algumGrupo = true;
      });
      if (especiais.rodape) mostrar(especiais.rodape, algumGrupo);
      if (!algumGrupo) {
        msg.textContent = "Nenhum recurso corresponde a \u201C" + valorBruto + "\u201D.";
        semRes.style.display = "";
      } else {
        semRes.style.display = "none";
      }
    }
    inputs.forEach((i) => i.addEventListener("input", () => aplicar(i.value)));
    return true;
  }
  window.ElitePricingSearch = { init };
  window.ELITE_ROUTE_INIT = window.ELITE_ROUTE_INIT || {};
  window.ELITE_ROUTE_INIT.pricing = init;
  function auto() {
    const scope = document.querySelector(".elite-pricing-scope") || document.body;
    init(scope);
  }
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", auto);
  else auto();
})();
