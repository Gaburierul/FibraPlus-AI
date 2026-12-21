/* FibraPlus NOC — Painel de Investigação (Vanilla JS, zero build) */
(function () {
  "use strict";

  const state = {
    conversaId: null,
    modelo: "gemini-4-hydrogen",
    modelos: [],
    conversas: [],
    streaming: false,
    abortCtrl: null,
    quickMode: null,
    quickPromptContext: "",
  };

  const el = {
    sidebar: document.getElementById("sidebar"),
    backdrop: document.getElementById("sidebar-backdrop"),
    btnMenuMobile: document.getElementById("btn-menu-mobile"),
    btnNovaConversa: document.getElementById("btn-nova-conversa"),
    btnExportarMd: document.getElementById("btn-exportar-md"),
    btnTema: document.getElementById("btn-tema"),
    btnPaleta: document.getElementById("btn-paleta"),
    paletteMenu: document.getElementById("palette-menu"),
    buscaConversas: document.getElementById("busca-conversas"),
    listaConversas: document.getElementById("lista-conversas"),
    historyCount: document.getElementById("history-count"),
    tituloAtivo: document.getElementById("titulo-ativo"),
    statusIntegracoes: document.getElementById("status-integracoes"),
    modelSwitch: document.querySelector(".model-switch"),
    chatFeed: document.getElementById("chat-feed"),
    emptyState: document.getElementById("empty-state"),
    messagesContainer: document.getElementById("messages-container"),
    formChat: document.getElementById("form-chat"),
    inputMensagem: document.getElementById("input-mensagem"),
    composerMeta: document.getElementById("composer-meta"),
    btnEnviar: document.getElementById("btn-enviar"),
    btnCancelar: document.getElementById("btn-cancelar"),
    quickPanel: document.getElementById("quick-panel"),
    quickPanelTitle: document.getElementById("quick-panel-title"),
    quickPanelSub: document.getElementById("quick-panel-sub"),
    quickPanelControls: document.getElementById("quick-panel-controls"),
    quickPanelBody: document.getElementById("quick-panel-body"),
    btnFecharQuick: document.getElementById("btn-fechar-quick"),
    btnQuickEnviarChat: document.getElementById("btn-quick-enviar-chat"),
    btnAbrirConsumo: document.getElementById("btn-abrir-consumo"),
    sidebarCostVal: document.getElementById("sidebar-cost-val"),
  };


  const { esc, nomeModeloCurto, fmtBrl, fmtDataCurta, fmtBytes, slugArquivo, renderMarkdown } =
    window.NocPainel.utils;
  const { carregarRelatoriosPlantao } = window.NocPainel.createPlantao({
    el,
    esc,
    fmtBytes,
    renderMarkdown,
  });
  const { abrirFiltrosAlertas } = window.NocPainel.createFiltrosAlertas({
    el,
    esc,
    fmtDataCurta,
  });
  let abrirQuickPanelRef = null;
  const { abrirFeedAlertas, fecharFeedAlertas } = window.NocPainel.createAlertasFeed({
    el,
    esc,
    fmtDataCurta,
    abrirFiltros: () => abrirQuickPanelRef && abrirQuickPanelRef("filtros"),
    investigarPrompt: (promptTexto) => {
      fecharQuickPanel();
      el.inputMensagem.value = promptTexto;
      el.inputMensagem.dispatchEvent(new Event("input"));
      el.inputMensagem.focus();
    },
  });
  const { fecharQuickPanel, abrirQuickPanel, carregarResumoConsumoBarra } =
    window.NocPainel.createQuickPanels({
      state,
      el,
      esc,
      fmtBrl,
      fecharSidebarMobile: () => fecharSidebarMobile(),
      carregarRelatoriosPlantao,
      abrirFiltrosAlertas,
      abrirFeedAlertas,
      fecharFeedAlertas,
    });
  abrirQuickPanelRef = abrirQuickPanel;

  function scrollToBottom() {
    el.chatFeed.scrollTop = el.chatFeed.scrollHeight;
  }

  /* ---------------------------------------------------------------------- */
  /* Tema Claro / Escuro & Seletor de Modelo                                */
  /* ---------------------------------------------------------------------- */

  function alternarTema() {
    const atual = document.documentElement.getAttribute("data-theme") || "light";
    const proximo = atual === "dark" ? "light" : "dark";
    document.documentElement.setAttribute("data-theme", proximo);
    localStorage.setItem("noc_theme", proximo);
  }

  function definirPaleta(paleta) {
    const validas = ["azul", "verde", "vermelho", "ambar", "roxo", "grafite"];
    const alvo = validas.includes(paleta) ? paleta : "azul";
    document.documentElement.setAttribute("data-palette", alvo);
    localStorage.setItem("noc_palette", alvo);
    if (el.paletteMenu) {
      el.paletteMenu.querySelectorAll("[data-set-palette]").forEach((btn) => {
        btn.classList.toggle("active", btn.dataset.setPalette === alvo);
      });
    }
  }

  function fecharMenuPaleta() {
    if (!el.paletteMenu || !el.btnPaleta) return;
    el.paletteMenu.classList.add("hidden");
    el.btnPaleta.setAttribute("aria-expanded", "false");
  }

  function definirAbaRapida(tabId) {
    const botoes = document.querySelectorAll(".quick-tab-btn[data-qtab]");
    const paineis = document.querySelectorAll("[data-qtab-panel]");
    if (!botoes.length) return;
    const existe = Array.from(botoes).some((b) => b.dataset.qtab === tabId);
    const ativa = existe ? tabId : "noc";
    botoes.forEach((b) => {
      const on = b.dataset.qtab === ativa;
      b.classList.toggle("active", on);
      b.setAttribute("aria-selected", on ? "true" : "false");
    });
    paineis.forEach((p) => {
      p.classList.toggle("hidden", p.dataset.qtabPanel !== ativa);
    });
    localStorage.setItem("noc_quick_tab", ativa);
  }

  function renderizarSeletorModelos(modelos) {
    if (!el.modelSwitch || !Array.isArray(modelos) || !modelos.length) return;
    el.modelSwitch.innerHTML = modelos
      .map((m) => {
        const id = m.id || "";
        const nome = (m.nome || nomeModeloCurto(id)).trim();
        const hintBruto = (
          m.hint ||
          (m.thinking_padrao === "medium" || m.thinking_padrao === "high" ? "Profundo" : "Rápido")
        ).trim();
        const mostrarHint = hintBruto && !nome.toLowerCase().includes(hintBruto.toLowerCase());
        return `<button class="model-opt" data-model="${esc(id)}" type="button" title="${esc(m.perfil || m.rotulo || id)}">
          <span class="model-name">${esc(nome)}</span>${mostrarHint ? `<span class="model-hint">${esc(hintBruto)}</span>` : ""}
        </button>`;
      })
      .join("");
    el.modelSwitch.querySelectorAll(".model-opt").forEach((btn) => {
      btn.addEventListener("click", () => definirModelo(btn.dataset.model));
    });
  }

  function definirModelo(modelId) {
    state.modelo = modelId;
    document.querySelectorAll(".model-opt").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.model === modelId);
    });
    const info = (state.modelos || []).find((m) => m.id === modelId);
    const perfil = info
      ? `${info.rotulo || info.nome} (${info.perfil || "ativo"})`
      : modelId.includes("neon")
        ? "Neon (raciocínio profundo)"
        : `${nomeModeloCurto(modelId)} (rápido e equilibrado)`;
    el.composerMeta.textContent = `Modelo ativo: ${perfil}`;
  }

  /* ---------------------------------------------------------------------- */
  /* API de Configuração & Conversas                                        */
  /* ---------------------------------------------------------------------- */

  async function carregarConfig() {
    try {
      const resp = await fetch("/api/config");
      if (!resp.ok) return;
      const cfg = await resp.json();
      if (Array.isArray(cfg.modelos) && cfg.modelos.length) {
        state.modelos = cfg.modelos;
        renderizarSeletorModelos(cfg.modelos);
      }
      if (cfg.modelo_padrao) definirModelo(cfg.modelo_padrao);
      const integ = cfg.integracoes || {};
      const nomes = [
        ["zabbix", "Zabbix"],
        ["ixc", "IXC"],
        ["ravicor", "Ravicor"],
        ["smartolt", "SmartOLT"],
        ["topologia", "Topologia"],
        integ.nvidia ? ["nvidia", "NVIDIA"] : ["gemini", "Gemini"],
      ];
      el.statusIntegracoes.innerHTML = nomes
        .map(
          ([k, label]) =>
            `<span class="status-pill ${integ[k] ? "ok" : "off"}"><span class="dot"></span>${label}</span>`
        )
        .join("");
    } catch (_) {
      // Silencioso no boot
    }
  }

  async function carregarConversas(busca = "") {
    const url = busca ? `/api/conversas?busca=${encodeURIComponent(busca)}` : "/api/conversas";
    const resp = await fetch(url);
    if (!resp.ok) return;
    const data = await resp.json();
    state.conversas = data.conversas || [];
    el.historyCount.textContent = String(state.conversas.length);
    renderListaConversas();
  }

  function renderListaConversas() {
    if (!state.conversas.length) {
      el.listaConversas.innerHTML =
        `<li style="padding:10px 6px;font-size:12px;color:var(--text-muted);">Nenhuma verificação salva ainda.</li>`;
      return;
    }
    el.listaConversas.innerHTML = state.conversas
      .map(
        (c) => `
      <li class="conv-item ${c.id === state.conversaId ? "active" : ""}" data-id="${esc(c.id)}">
        <div class="conv-info">
          <span class="conv-title" title="${esc(c.titulo)}">${esc(c.titulo)}</span>
          <span class="conv-meta">
            <span>${esc(nomeModeloCurto(c.modelo))}</span>
            <span>·</span>
            <span>${esc(fmtDataCurta(c.atualizada_em))}</span>
          </span>
        </div>
        <button class="conv-del" data-del="${esc(c.id)}" type="button" title="Excluir conversa" aria-label="Excluir conversa">
          <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
            <path d="M3 6h18M8 6V4h8v2M6 6l1 14h10l1-14" stroke-linecap="round" stroke-linejoin="round" />
          </svg>
        </button>
      </li>`
      )
      .join("");
  }

  async function abrirConversa(conversaId) {
    const resp = await fetch(`/api/conversas/${encodeURIComponent(conversaId)}`);
    if (!resp.ok) return;
    const conv = await resp.json();
    state.conversaId = conv.id;
    el.tituloAtivo.textContent = conv.titulo || "Verificação NOC";
    if (conv.modelo) definirModelo(conv.modelo);
    renderMensagens(conv.mensagens || []);
    renderListaConversas();
    fecharSidebarMobile();
  }

  function atualizarBotaoExportar() {
    if (!el.btnExportarMd) return;
    const temMsgs = Boolean(state.conversaId && el.messagesContainer.children.length > 0);
    el.btnExportarMd.classList.toggle("hidden", !temMsgs);
  }

  async function exportarConversaMarkdown() {
    if (!state.conversaId) return;
    try {
      const resp = await fetch(`/api/conversas/${encodeURIComponent(state.conversaId)}`);
      if (!resp.ok) return;
      const conv = await resp.json();
      const agora = new Date();
      const pad = (n) => String(n).padStart(2, "0");
      const stamp = `${agora.getFullYear()}${pad(agora.getMonth() + 1)}${pad(agora.getDate())}_${pad(agora.getHours())}${pad(agora.getMinutes())}`;
      const linhas = [
        `# ${conv.titulo || "Verificação NOC"}`,
        "",
        `- **Exportado em:** ${pad(agora.getDate())}/${pad(agora.getMonth() + 1)}/${agora.getFullYear()} ${pad(agora.getHours())}:${pad(agora.getMinutes())}`,
        `- **ID da conversa:** \`${conv.id}\``,
        "",
        "---",
        "",
      ];
      for (const m of conv.mensagens || []) {
        const autor = m.papel === "user" ? "Analista NOC" : `Verificação NOC (${nomeModeloCurto(m.modelo)})`;
        linhas.push(`## ${autor} — ${fmtDataCurta(m.criada_em)}`);
        linhas.push("");
        linhas.push(String(m.conteudo || "").trim());
        if (m.papel === "assistant" && m.tokens && m.tokens.total_tokens) {
          const custoTxt = m.custo_estimado && typeof m.custo_estimado.brl === "number"
            ? ` · Custo est.: ${fmtBrl(m.custo_estimado.brl)}`
            : "";
          linhas.push("");
          linhas.push(`> *Modelo: ${m.modelo || "-"} · Tokens: ${m.tokens.total_tokens}${custoTxt}*`);
        }
        linhas.push("");
        linhas.push("---");
        linhas.push("");
      }
      const blob = new Blob([linhas.join("\n")], { type: "text/markdown;charset=utf-8" });
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = `noc_${slugArquivo(conv.titulo)}_${stamp}.md`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (_) {
      // Silencioso em caso de cancelamento
    }
  }

  function aprofundarComNeon() {
    if (state.streaming) return;
    definirModelo("gemini-4-neon");
    enviarPergunta(
      "Aprofunde a análise anterior com o Neon: verifique métricas atuais e séries temporais dos equipamentos críticos ou pendentes, avalie correlações técnicas reais (enlaces, PONs ou IXC quando aplicável) e consolide o diagnóstico completo."
    );
  }

  function novaVerificacao() {
    state.conversaId = null;
    el.tituloAtivo.textContent = "Nova verificação";
    el.messagesContainer.innerHTML = "";
    el.emptyState.classList.remove("hidden");
    renderListaConversas();
    atualizarBotaoExportar();
    el.inputMensagem.focus();
    fecharSidebarMobile();
  }

  async function excluirConversa(conversaId) {
    const resp = await fetch(`/api/conversas/${encodeURIComponent(conversaId)}`, { method: "DELETE" });
    if (!resp.ok) return;
    if (state.conversaId === conversaId) {
      novaVerificacao();
    }
    await carregarConversas(el.buscaConversas.value);
  }

  /* ---------------------------------------------------------------------- */
  /* Renderização de Mensagens e Streaming SSE                              */
  /* ---------------------------------------------------------------------- */

  function criarHtmlFerramentas(ferramentas, aberto) {
    if (!ferramentas || !ferramentas.length) return "";
    const qtd = ferramentas.length;
    const rotuloQtd = qtd === 1 ? "1 consulta executada" : `${qtd} consultas executadas`;
    const itens = ferramentas
      .map((f) => {
        const cls = f.running ? "running" : f.ok === false ? "err" : "ok";
        const ms = f.duracao_ms != null ? `${f.duracao_ms} ms` : "";
        return `
        <div class="tool-step">
          <div class="tool-step-left">
            <span class="tool-dot ${cls}"></span>
            <span class="tool-name">${esc(f.rotulo || f.nome)}</span>
            <span class="tool-summary">${esc(f.resumo || "")}</span>
          </div>
          <span class="tool-ms">${esc(ms)}</span>
        </div>`;
      })
      .join("");
    return `
      <details class="tools-accordion" ${aberto ? "open" : ""}>
        <summary>
          <span>Etapas de consulta (${esc(rotuloQtd)})</span>
          <span style="font-size:11px;color:var(--text-muted);">Expandir / recolher</span>
        </summary>
        <div class="tools-list">${itens}</div>
      </details>`;
  }

  function criarCardMensagem(msg) {
    const card = document.createElement("article");
    card.className = `msg-card ${msg.papel === "user" ? "user" : "assistant"}`;
    const autor = msg.papel === "user" ? "Analista NOC" : "Verificação NOC";
    const chip = msg.papel === "assistant" && msg.modelo
      ? `<span class="model-chip">${esc(nomeModeloCurto(msg.modelo))}</span>`
      : "";
    const ehHydrogen = msg.papel === "assistant" && !(msg.modelo || "").includes("neon");
    const deepBtn = ehHydrogen
      ? `<button class="btn-copy-md btn-deep-neon" type="button" title="Reanalisar e aprofundar com Gemini 4 Neon">Aprofundar com Neon</button>`
      : "";
    const copyBtn = msg.papel === "assistant"
      ? `<button class="btn-copy-md btn-copy-only" type="button">Copiar</button>`
      : "";
    const ferrHtml = msg.papel === "assistant" ? criarHtmlFerramentas(msg.ferramentas, false) : "";
    const tok = msg.tokens || {};
    const custo = msg.custo_estimado || null;
    const custoTxt = custo && typeof custo.brl === "number"
      ? `<span>Custo est.: ${esc(fmtBrl(custo.brl))}</span>`
      : "";
    const thoughtTxt = tok.total_thought_tokens
      ? ` · raciocínio ${esc(tok.total_thought_tokens)}`
      : "";
    const footerHtml =
      msg.papel === "assistant" && tok.total_tokens
        ? `<div class="msg-footer">
             <span>Modelo: ${esc(msg.modelo || state.modelo)}</span>
             <span>Tokens: ${esc(tok.total_tokens)} (entrada ${esc(tok.total_input_tokens || 0)} · saída ${esc(tok.total_output_tokens || 0)}${thoughtTxt})</span>
             ${custoTxt}
           </div>`
        : "";

    card.innerHTML = `
      <div class="msg-header">
        <div class="msg-author"><span>${autor}</span>${chip}</div>
        <div class="msg-actions">
          <span>${esc(fmtDataCurta(msg.criada_em))}</span>
          ${deepBtn}
          ${copyBtn}
        </div>
      </div>
      ${ferrHtml}
      <div class="md-body">${msg.papel === "user" ? `<p>${esc(msg.conteudo).replace(/\n/g, "<br />")}</p>` : renderMarkdown(msg.conteudo)}</div>
      ${footerHtml}
    `;

    const btnDeep = card.querySelector(".btn-deep-neon");
    if (btnDeep) {
      btnDeep.addEventListener("click", aprofundarComNeon);
    }
    const btnCopy = card.querySelector(".btn-copy-only");
    if (btnCopy) {
      btnCopy.addEventListener("click", () => {
        navigator.clipboard.writeText(msg.conteudo || "").then(() => {
          btnCopy.textContent = "Copiado";
          setTimeout(() => (btnCopy.textContent = "Copiar"), 1500);
        });
      });
    }
    return card;
  }

  function renderMensagens(mensagens) {
    el.messagesContainer.innerHTML = "";
    if (!mensagens.length) {
      el.emptyState.classList.remove("hidden");
      atualizarBotaoExportar();
      return;
    }
    el.emptyState.classList.add("hidden");
    mensagens.forEach((m) => el.messagesContainer.appendChild(criarCardMensagem(m)));
    atualizarBotaoExportar();
    scrollToBottom();
  }

  async function enviarPergunta(textoBruto) {
    const pergunta = (textoBruto || "").trim();
    if (!pergunta || state.streaming) return;

    fecharQuickPanel();
    el.emptyState.classList.add("hidden");

    // Cria conversa no SQLite se for a primeira mensagem
    if (!state.conversaId) {
      const respCria = await fetch("/api/conversas", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ titulo: "Nova verificação", modelo: state.modelo }),
      });
      if (!respCria.ok) return;
      const nova = await respCria.json();
      state.conversaId = nova.id;
    }

    // Exibe mensagem do analista
    el.messagesContainer.appendChild(
      criarCardMensagem({ papel: "user", conteudo: pergunta, criada_em: new Date().toISOString() })
    );

    // Cria card vivo da resposta
    const card = document.createElement("article");
    card.className = "msg-card assistant";
    card.innerHTML = `
      <div class="msg-header">
        <div class="msg-author">
          <span>Verificação NOC</span>
          <span class="model-chip">${esc(nomeModeloCurto(state.modelo))}</span>
        </div>
        <div class="msg-actions">
          <button class="btn-copy-md btn-deep-neon hidden" type="button" title="Reanalisar e aprofundar com Gemini 4 Neon">Aprofundar com Neon</button>
          <button class="btn-copy-md btn-copy-only hidden" type="button">Copiar</button>
        </div>
      </div>
      <div class="live-status"><span class="spinner"></span><span class="live-status-text">Iniciando investigação...</span></div>
      <div class="live-tools-slot"></div>
      <details class="thought-box hidden"><summary>Resumo do raciocínio</summary><div class="thought-content"></div></details>
      <div class="md-body"></div>
      <div class="msg-footer hidden"></div>
    `;
    el.messagesContainer.appendChild(card);
    scrollToBottom();

    const statusEl = card.querySelector(".live-status");
    const statusTextEl = card.querySelector(".live-status-text");
    const toolsSlot = card.querySelector(".live-tools-slot");
    const thoughtBox = card.querySelector(".thought-box");
    const thoughtContent = card.querySelector(".thought-content");
    const mdBody = card.querySelector(".md-body");
    const footerEl = card.querySelector(".msg-footer");
    const deepBtn = card.querySelector(".btn-deep-neon");
    const copyBtn = card.querySelector(".btn-copy-only");

    const ferramentasAtivas = [];
    let textoAcumulado = "";
    let pensamentoAcumulado = "";

    state.streaming = true;
    state.abortCtrl = new AbortController();
    el.btnEnviar.disabled = true;
    el.btnCancelar.classList.remove("hidden");
    el.inputMensagem.value = "";
    ajustarAlturaTextarea();

    try {
      const resp = await fetch(`/api/conversas/${encodeURIComponent(state.conversaId)}/mensagens`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ conteudo: pergunta, modelo: state.modelo }),
        signal: state.abortCtrl.signal,
      });

      if (!resp.ok) {
        const errData = await resp.json().catch(() => ({}));
        throw new Error(errData.detail || `Erro HTTP ${resp.status}`);
      }

      const reader = resp.body.getReader();
      const decoder = new TextDecoder("utf-8");
      let buffer = "";

      while (true) {
        const { value, done } = await reader.read();
        if (done) break;
        buffer += decoder.decode(value, { stream: true });
        const blocos = buffer.split("\n\n");
        buffer = blocos.pop() || "";

        for (const bloco of blocos) {
          const linhas = bloco.split("\n").filter((l) => l.startsWith("data:"));
          for (const linha of linhas) {
            const payload = linha.slice(5).trim();
            if (!payload || payload === "[DONE]") continue;
            let ev;
            try {
              ev = JSON.parse(payload);
            } catch (_) {
              continue;
            }

            if (ev.tipo === "titulo" && ev.titulo) {
              el.tituloAtivo.textContent = ev.titulo;
            } else if (ev.tipo === "status") {
              statusTextEl.textContent = ev.texto || "Processando...";
            } else if (ev.tipo === "pensamento") {
              pensamentoAcumulado += ev.texto || "";
              thoughtBox.classList.remove("hidden");
              thoughtContent.textContent = pensamentoAcumulado;
            } else if (ev.tipo === "ferramenta_inicio") {
              ferramentasAtivas.push({
                call_id: ev.call_id || "",
                nome: ev.nome,
                rotulo: ev.rotulo,
                resumo: "consultando...",
                running: true,
              });
              statusTextEl.textContent = `${ev.rotulo || ev.nome}...`;
              toolsSlot.innerHTML = criarHtmlFerramentas(ferramentasAtivas, true);
              scrollToBottom();
            } else if (ev.tipo === "ferramenta_fim") {
              const alvo =
                (ev.call_id && ferramentasAtivas.find((f) => f.call_id === ev.call_id)) ||
                ferramentasAtivas.find((f) => f.nome === ev.nome && f.running);
              if (alvo) {
                alvo.running = false;
                alvo.ok = ev.ok;
                alvo.resumo = ev.resumo;
                alvo.duracao_ms = ev.duracao_ms;
              }
              toolsSlot.innerHTML = criarHtmlFerramentas(ferramentasAtivas, true);
              scrollToBottom();
            } else if (ev.tipo === "texto") {
              textoAcumulado += ev.delta || "";
              statusEl.classList.add("hidden");
              mdBody.innerHTML = renderMarkdown(textoAcumulado);
              scrollToBottom();
            } else if (ev.tipo === "concluido") {
              statusEl.classList.add("hidden");
              const chipEl = card.querySelector(".model-chip");
              if (chipEl && ev.modelo) {
                chipEl.textContent = nomeModeloCurto(ev.modelo);
              }
              if (ev.texto_completo) {
                textoAcumulado = ev.texto_completo;
                mdBody.innerHTML = renderMarkdown(textoAcumulado);
              }
              if (ferramentasAtivas.length) {
                toolsSlot.innerHTML = criarHtmlFerramentas(ferramentasAtivas, false);
              }
              if (ev.tokens && ev.tokens.total_tokens) {
                footerEl.classList.remove("hidden");
                const custoSpan = ev.custo_estimado && typeof ev.custo_estimado.brl === "number"
                  ? `<span>Custo est.: ${esc(fmtBrl(ev.custo_estimado.brl))}</span>`
                  : "";
                const thoughtSpan = ev.tokens.total_thought_tokens
                  ? ` · raciocínio ${esc(ev.tokens.total_thought_tokens)}`
                  : "";
                footerEl.innerHTML = `
                  <span>Modelo: ${esc(ev.modelo || state.modelo)}</span>
                  <span>Tokens: ${esc(ev.tokens.total_tokens)} (entrada ${esc(ev.tokens.total_input_tokens || 0)} · saída ${esc(ev.tokens.total_output_tokens || 0)}${thoughtSpan})</span>
                  ${custoSpan}`;
              }
              if (deepBtn && !(ev.modelo || state.modelo || "").includes("neon")) {
                deepBtn.classList.remove("hidden");
                deepBtn.onclick = aprofundarComNeon;
              }
              copyBtn.classList.remove("hidden");
              copyBtn.onclick = () => {
                navigator.clipboard.writeText(textoAcumulado).then(() => {
                  copyBtn.textContent = "Copiado";
                  setTimeout(() => (copyBtn.textContent = "Copiar"), 1500);
                });
              };
              atualizarBotaoExportar();
            } else if (ev.tipo === "erro") {
              statusEl.classList.add("hidden");
              mdBody.innerHTML = `<div class="error-banner">${esc(ev.mensagem || "Erro ao processar solicitação.")}</div>`;
            }
          }
        }
      }
    } catch (err) {
      statusEl.classList.add("hidden");
      if (err.name === "AbortError") {
        mdBody.innerHTML += `<p style="color:var(--text-muted);font-size:12.5px;"><em>Investigação interrompida pelo analista.</em></p>`;
      } else {
        mdBody.innerHTML = `<div class="error-banner">${esc(err.message || "Falha de comunicação com o painel local.")}</div>`;
      }
    } finally {
      state.streaming = false;
      state.abortCtrl = null;
      el.btnEnviar.disabled = false;
      el.btnCancelar.classList.add("hidden");
      await carregarConversas(el.buscaConversas.value);
      carregarResumoConsumoBarra();
      scrollToBottom();
    }
  }

  /* ---------------------------------------------------------------------- */
  /* Eventos e Inicialização                                                */
  /* ---------------------------------------------------------------------- */

  function ajustarAlturaTextarea() {
    el.inputMensagem.style.height = "auto";
    el.inputMensagem.style.height = Math.min(el.inputMensagem.scrollHeight, 180) + "px";
  }

  function fecharSidebarMobile() {
    el.sidebar.classList.remove("open");
    el.backdrop.classList.add("hidden");
  }

  el.btnMenuMobile.addEventListener("click", () => {
    el.sidebar.classList.toggle("open");
    el.backdrop.classList.toggle("hidden", !el.sidebar.classList.contains("open"));
  });
  el.backdrop.addEventListener("click", fecharSidebarMobile);

  el.btnTema.addEventListener("click", alternarTema);
  if (el.btnPaleta && el.paletteMenu) {
    el.btnPaleta.addEventListener("click", (e) => {
      e.stopPropagation();
      const abrir = el.paletteMenu.classList.contains("hidden");
      el.paletteMenu.classList.toggle("hidden", !abrir);
      el.btnPaleta.setAttribute("aria-expanded", abrir ? "true" : "false");
    });
    el.paletteMenu.querySelectorAll("[data-set-palette]").forEach((btn) => {
      btn.addEventListener("click", () => {
        definirPaleta(btn.dataset.setPalette);
        fecharMenuPaleta();
      });
    });
    document.addEventListener("click", (e) => {
      if (!el.paletteMenu.classList.contains("hidden") && !e.target.closest(".palette-wrap")) {
        fecharMenuPaleta();
      }
    });
    document.addEventListener("keydown", (e) => {
      if (e.key === "Escape") fecharMenuPaleta();
    });
  }
  document.querySelectorAll(".quick-tab-btn[data-qtab]").forEach((btn) => {
    btn.addEventListener("click", () => definirAbaRapida(btn.dataset.qtab));
  });
  if (el.btnExportarMd) el.btnExportarMd.addEventListener("click", exportarConversaMarkdown);
  el.btnNovaConversa.addEventListener("click", novaVerificacao);
  el.btnFecharQuick.addEventListener("click", fecharQuickPanel);

  el.btnQuickEnviarChat.addEventListener("click", () => {
    const prompt = state.quickPromptContext;
    fecharQuickPanel();
    if (prompt) {
      enviarPergunta(prompt);
    }
  });

  document.querySelectorAll(".model-opt").forEach((btn) => {
    btn.addEventListener("click", () => definirModelo(btn.dataset.model));
  });

  document.querySelectorAll(".quick-btn, .cost-pill-btn").forEach((btn) => {
    btn.addEventListener("click", () => {
      if (state.quickMode === btn.dataset.quick) {
        fecharQuickPanel();
      } else {
        abrirQuickPanel(btn.dataset.quick);
      }
    });
  });

  document.querySelectorAll(".starter-card").forEach((card) => {
    card.addEventListener("click", () => {
      if (card.dataset.prefill) {
        el.inputMensagem.value = card.dataset.prefill;
        ajustarAlturaTextarea();
        el.inputMensagem.focus();
        el.inputMensagem.setSelectionRange(el.inputMensagem.value.length, el.inputMensagem.value.length);
        return;
      }
      if (card.dataset.prompt) enviarPergunta(card.dataset.prompt);
    });
  });

  el.listaConversas.addEventListener("click", (e) => {
    const delBtn = e.target.closest("[data-del]");
    if (delBtn) {
      e.stopPropagation();
      excluirConversa(delBtn.dataset.del);
      return;
    }
    const item = e.target.closest(".conv-item");
    if (item && item.dataset.id) {
      abrirConversa(item.dataset.id);
    }
  });

  let debounceBusca = null;
  el.buscaConversas.addEventListener("input", () => {
    clearTimeout(debounceBusca);
    debounceBusca = setTimeout(() => carregarConversas(el.buscaConversas.value), 180);
  });

  el.inputMensagem.addEventListener("input", ajustarAlturaTextarea);
  el.inputMensagem.addEventListener("keydown", (e) => {
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      el.formChat.requestSubmit();
    }
  });

  el.formChat.addEventListener("submit", (e) => {
    e.preventDefault();
    enviarPergunta(el.inputMensagem.value);
  });

  el.btnCancelar.addEventListener("click", () => {
    if (state.abortCtrl) state.abortCtrl.abort();
  });

  // Boot
  definirPaleta(document.documentElement.getAttribute("data-palette") || localStorage.getItem("noc_palette") || "azul");
  definirAbaRapida(localStorage.getItem("noc_quick_tab") || "noc");
  definirModelo(state.modelo);
  carregarConfig();
  carregarConversas();
  carregarResumoConsumoBarra();
})();
