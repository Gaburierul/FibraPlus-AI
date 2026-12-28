"use strict";

/* Central de Relatórios de Plantão (0 tokens de IA). */
(function (ns) {
  ns.createPlantao = function ({ el, esc, fmtBytes, renderMarkdown }) {
  const plantaoState = {
    lista: [],
    filtroTipo: "todos",
    filtroTexto: "",
    ativo: null,
    mostrarCompleto: false,
  };

  function badgeTipoPlantao(tipo) {
    if (tipo === "noturno") return `<span class="badge badge-neutral">Noturno</span>`;
    if (tipo === "diurno") return `<span class="badge badge-ok">Diurno</span>`;
    return `<span class="badge badge-neutral">Outro</span>`;
  }

  function renderEstruturaRelatorios() {
    el.quickPanelBody.innerHTML = `
      <div class="report-layout">
        <div class="report-list-col">
          <div class="report-list-toolbar">
            <input class="quick-input report-search" id="r-busca" placeholder="Filtrar data ou nome..." value="${esc(plantaoState.filtroTexto)}" />
            <div class="report-filter-pills">
              <button class="filter-pill ${plantaoState.filtroTipo === "todos" ? "active" : ""}" data-rtipo="todos" type="button">Todos</button>
              <button class="filter-pill ${plantaoState.filtroTipo === "noturno" ? "active" : ""}" data-rtipo="noturno" type="button">Noturno</button>
              <button class="filter-pill ${plantaoState.filtroTipo === "diurno" ? "active" : ""}" data-rtipo="diurno" type="button">Diurno</button>
            </div>
          </div>
          <ul class="report-list" id="r-lista"></ul>
        </div>
        <div class="report-viewer-col" id="r-viewer">
          <p class="report-placeholder">Selecione um relatório à esquerda ou clique em <strong>Gerar relatório</strong> acima.</p>
        </div>
      </div>`;

    const inpBusca = document.getElementById("r-busca");
    if (inpBusca) {
      inpBusca.oninput = () => {
        plantaoState.filtroTexto = inpBusca.value;
        renderListaRelatorios();
      };
    }
    el.quickPanelBody.querySelectorAll("[data-rtipo]").forEach((btn) => {
      btn.onclick = () => {
        plantaoState.filtroTipo = btn.dataset.rtipo;
        el.quickPanelBody.querySelectorAll("[data-rtipo]").forEach((b) =>
          b.classList.toggle("active", b.dataset.rtipo === plantaoState.filtroTipo)
        );
        renderListaRelatorios();
      };
    });
    renderListaRelatorios();
    if (plantaoState.ativo) {
      renderPreviewRelatorio(plantaoState.ativo);
    }
  }

  function renderListaRelatorios() {
    const ul = document.getElementById("r-lista");
    if (!ul) return;
    const termo = (plantaoState.filtroTexto || "").trim().toLowerCase();
    const filtrados = plantaoState.lista.filter((item) => {
      if (plantaoState.filtroTipo !== "todos" && item.tipo !== plantaoState.filtroTipo) {
        return false;
      }
      if (termo) {
        const hay = `${item.titulo} ${item.arquivo} ${item.periodo}`.toLowerCase();
        if (!hay.includes(termo)) return false;
      }
      return true;
    });

    if (!filtrados.length) {
      ul.innerHTML = `<li class="report-empty-item">Nenhum relatório encontrado para este filtro.</li>`;
      return;
    }

    ul.innerHTML = filtrados
      .map((r) => {
        const ativoCls = plantaoState.ativo && plantaoState.ativo.arquivo === r.arquivo ? "active" : "";
        const metaExtra = [
          r.eventos != null ? `${r.eventos} ev.` : null,
          r.ativos != null ? `${r.ativos} ativos` : null,
          fmtBytes(r.tamanho_bytes),
        ]
          .filter(Boolean)
          .join(" · ");
        return `
          <li class="report-item ${ativoCls}" data-arquivo="${esc(r.arquivo)}">
            <div class="report-item-top">
              <span class="report-item-title" title="${esc(r.titulo)}">${esc(r.titulo)}</span>
              ${badgeTipoPlantao(r.tipo)}
            </div>
            <div class="report-item-sub">${esc(r.periodo || r.modificado_fmt)}</div>
            <div class="report-item-foot">
              <span>${esc(metaExtra)}</span>
              <button class="report-del-btn" data-rdel="${esc(r.arquivo)}" type="button" title="Excluir relatório">Excluir</button>
            </div>
          </li>`;
      })
      .join("");

    ul.querySelectorAll(".report-item").forEach((li) => {
      li.onclick = (e) => {
        const del = e.target.closest("[data-rdel]");
        if (del) {
          e.stopPropagation();
          excluirRelatorioPlantao(del.dataset.rdel);
          return;
        }
        abrirRelatorioPlantao(li.dataset.arquivo);
      };
    });
  }

  function renderPreviewRelatorio(rel) {
    const viewer = document.getElementById("r-viewer");
    if (!viewer) return;
    const arqEnc = encodeURIComponent(rel.arquivo);
    const linhas = String(rel.conteudo_md || "").replace(/\r\n/g, "\n").split("\n");
    const limiteLinhas = 220;
    const truncado = !plantaoState.mostrarCompleto && linhas.length > limiteLinhas;
    const mdExibir = truncado ? linhas.slice(0, limiteLinhas).join("\n") : rel.conteudo_md;

    const avisoTrunc = truncado
      ? `<div class="report-trunc-bar">
           <span>Exibindo prévia (${limiteLinhas} de ${linhas.length} linhas). O download <strong>.md</strong> e o <strong>PDF</strong> incluem o relatório completo.</span>
           <button class="btn-secondary btn-sm" id="r-ver-tudo" type="button">Mostrar tudo</button>
         </div>`
      : "";

    viewer.innerHTML = `
      <div class="report-viewer-head">
        <div>
          <h3>${esc(rel.titulo)}</h3>
          <div class="report-viewer-meta">
            <span>${esc(rel.periodo || rel.modificado_fmt)}</span>
            <span>·</span>
            <span class="mono">${esc(rel.arquivo)}</span>
            <span>·</span>
            <span>${esc(fmtBytes(rel.tamanho_bytes))}</span>
          </div>
        </div>
        <div class="report-viewer-actions">
          <a class="btn-secondary btn-sm" href="/api/relatorios/${arqEnc}/download">Baixar .md</a>
          <a class="btn-primary btn-sm" href="/api/relatorios/${arqEnc}/imprimir?auto=1" target="_blank" rel="noopener">Salvar PDF / Imprimir</a>
        </div>
      </div>
      ${avisoTrunc}
      <div class="md-body report-md-body">${renderMarkdown(mdExibir)}</div>`;

    const btnTudo = document.getElementById("r-ver-tudo");
    if (btnTudo) {
      btnTudo.onclick = () => {
        plantaoState.mostrarCompleto = true;
        renderPreviewRelatorio(rel);
      };
    }
  }

  async function carregarRelatoriosPlantao(selecionarArquivo = null) {
    el.quickPanelBody.innerHTML = `<div class="live-status"><span class="spinner"></span>Carregando relatórios de plantão...</div>`;
    try {
      const resp = await fetch("/api/relatorios");
      const d = await resp.json();
      if (!resp.ok || !d.ok) throw new Error(d.detail || "Falha ao listar relatórios.");

      const inpData = document.getElementById("q-plantao-data");
      if (inpData && !inpData.value && d.hoje_iso) {
        inpData.value = d.hoje_iso;
      }
      const selTipo = document.getElementById("q-plantao-tipo");
      if (selTipo && !plantaoState.lista.length && d.tipo_sugerido) {
        selTipo.value = d.tipo_sugerido;
      }

      plantaoState.lista = d.relatorios || [];
      renderEstruturaRelatorios();

      const alvo = selecionarArquivo || (plantaoState.ativo && plantaoState.ativo.arquivo) || (plantaoState.lista[0] && plantaoState.lista[0].arquivo);
      if (alvo && plantaoState.lista.some((r) => r.arquivo === alvo)) {
        await abrirRelatorioPlantao(alvo);
      }
    } catch (err) {
      el.quickPanelBody.innerHTML = `<div class="error-banner">${esc(err.message)}</div>`;
    }
  }

  async function abrirRelatorioPlantao(arquivo) {
    const viewer = document.getElementById("r-viewer");
    if (viewer) {
      viewer.innerHTML = `<div class="live-status"><span class="spinner"></span>Abrindo ${esc(arquivo)}...</div>`;
    }
    try {
      const resp = await fetch(`/api/relatorios/${encodeURIComponent(arquivo)}`);
      const rel = await resp.json();
      if (!resp.ok) throw new Error(rel.detail || "Falha ao ler relatório.");
      plantaoState.ativo = rel;
      plantaoState.mostrarCompleto = false;
      renderListaRelatorios();
      renderPreviewRelatorio(rel);
    } catch (err) {
      if (viewer) viewer.innerHTML = `<div class="error-banner">${esc(err.message)}</div>`;
    }
  }

  async function gerarNovoRelatorioPlantao() {
    const tipo = document.getElementById("q-plantao-tipo")?.value || "noturno";
    const data = document.getElementById("q-plantao-data")?.value || null;
    const escopo = document.getElementById("q-plantao-escopo")?.value || "infra";
    const severidade_min = Number(document.getElementById("q-plantao-sev")?.value ?? 2);
    const btn = document.getElementById("q-plantao-gerar");

    if (btn) btn.disabled = true;
    const viewer = document.getElementById("r-viewer");
    const msgStatus = `<div class="live-status"><span class="spinner"></span>Consultando histórico do Zabbix para Plantão ${esc(tipo)} (${esc(data || "hoje")})...</div>`;
    if (viewer) {
      viewer.innerHTML = msgStatus;
    } else {
      el.quickPanelBody.innerHTML = msgStatus;
    }

    try {
      const resp = await fetch("/api/relatorios/gerar", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ tipo, data, escopo, severidade_min }),
      });
      const rel = await resp.json();
      if (!resp.ok) throw new Error(rel.detail || "Falha ao gerar relatório.");
      plantaoState.ativo = rel;
      plantaoState.mostrarCompleto = false;
      await carregarRelatoriosPlantao(rel.arquivo);
    } catch (err) {
      const errHtml = `<div class="error-banner">${esc(err.message)}</div>`;
      if (viewer) viewer.innerHTML = errHtml;
      else el.quickPanelBody.innerHTML = errHtml;
    } finally {
      if (btn) btn.disabled = false;
    }
  }

  async function excluirRelatorioPlantao(arquivo) {
    if (!window.confirm(`Excluir o relatório "${arquivo}"?`)) return;
    try {
      const resp = await fetch(`/api/relatorios/${encodeURIComponent(arquivo)}`, { method: "DELETE" });
      if (!resp.ok) return;
      if (plantaoState.ativo && plantaoState.ativo.arquivo === arquivo) {
        plantaoState.ativo = null;
      }
      await carregarRelatoriosPlantao();
    } catch (_) {
      // Silencioso
    }
  }


    return {
      carregarRelatoriosPlantao,
      abrirRelatorioPlantao,
      gerarNovoRelatorioPlantao,
      excluirRelatorioPlantao,
    };
  };
})(window.NocPainel = window.NocPainel || {});
