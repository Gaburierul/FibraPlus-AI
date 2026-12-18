/* FibraPlus NOC — Painel de Investigação (Vanilla JS, zero build) */
(function () {
  "use strict";

  const state = {
    conversaId: null,
    modelo: "gemini-4-hydrogen",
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
    buscaConversas: document.getElementById("busca-conversas"),
    listaConversas: document.getElementById("lista-conversas"),
    historyCount: document.getElementById("history-count"),
    tituloAtivo: document.getElementById("titulo-ativo"),
    statusIntegracoes: document.getElementById("status-integracoes"),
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

  /* ---------------------------------------------------------------------- */
  /* Utilitários seguros                                                    */
  /* ---------------------------------------------------------------------- */

  function esc(str) {
    return String(str == null ? "" : str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function nomeModeloCurto(id) {
    if (!id) return "Hydrogen";
    if (id.includes("neon")) return "Neon";
    if (id.includes("hydrogen")) return "Hydrogen";
    return id;
  }

  function fmtBrl(valor) {
    const num = Number(valor || 0);
    return "R$ " + num.toLocaleString("pt-BR", { minimumFractionDigits: 2, maximumFractionDigits: 2 });
  }

  function fmtDataCurta(iso) {
    if (!iso) return "";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso).slice(0, 16);
    const pad = (n) => String(n).padStart(2, "0");
    return `${pad(d.getDate())}/${pad(d.getMonth() + 1)} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
  }

  function scrollToBottom() {
    el.chatFeed.scrollTop = el.chatFeed.scrollHeight;
  }

  /* Renderizador Markdown seguro (com escape prévio de HTML e suporte a tabelas) */
  function renderMarkdown(raw) {
    const texto = String(raw || "").replace(/\r\n/g, "\n");
    const codeBlocks = [];
    const semBlocos = texto.replace(/```([a-zA-Z0-9_-]*)\n([\s\S]*?)```/g, (_, _lang, code) => {
      const idx = codeBlocks.length;
      codeBlocks.push(`<pre><code>${esc(code.replace(/\n$/, ""))}</code></pre>`);
      return `\u0000CODEBLOCK_${idx}\u0000`;
    });

    function inline(s) {
      let out = esc(s);
      out = out.replace(/`([^`]+)`/g, "<code>$1</code>");
      out = out.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
      out = out.replace(/(^|[\s(])\*([^*\n]+)\*(?=[\s).,;:]|$)/g, "$1<em>$2</em>");
      return out;
    }

    const lines = semBlocos.split("\n");
    const html = [];
    let i = 0;

    while (i < lines.length) {
      const line = lines[i];
      const trim = line.trim();

      if (!trim) {
        i++;
        continue;
      }

      if (/^\u0000CODEBLOCK_\d+\u0000$/.test(trim)) {
        const idx = Number(trim.match(/\d+/)[0]);
        html.push(codeBlocks[idx]);
        i++;
        continue;
      }

      // Separador horizontal (---, ***, ___)
      if (/^(?:-{3,}|\*{3,}|_{3,})$/.test(trim)) {
        html.push("<hr />");
        i++;
        continue;
      }

      // Cabeçalhos
      const hm = trim.match(/^(#{1,4})\s+(.+)$/);
      if (hm) {
        const lvl = hm[1].length;
        html.push(`<h${lvl}>${inline(hm[2])}</h${lvl}>`);
        i++;
        continue;
      }

      // Tabela Markdown (preservando pipes escapados \| dentro de células)
      if (trim.includes("|") && i + 1 < lines.length && /^\s*\|?[\s:-]+\|[\s|:-]*$/.test(lines[i + 1])) {
        const parseRow = (r) => {
          const sent = "\u0000PIPE\u0000";
          return r
            .trim()
            .replace(/\\\|/g, sent)
            .replace(/^\|/, "")
            .replace(/\|$/, "")
            .split("|")
            .map((c) => c.replace(new RegExp(sent, "g"), "|").trim());
        };
        const headers = parseRow(line);
        i += 2;
        const rows = [];
        while (i < lines.length && lines[i].trim().includes("|") && !lines[i].trim().startsWith("#")) {
          rows.push(parseRow(lines[i]));
          i++;
        }
        const th = headers.map((h) => `<th>${inline(h)}</th>`).join("");
        const trs = rows
          .map((r) => `<tr>${headers.map((_, ci) => `<td>${inline(r[ci] || "")}</td>`).join("")}</tr>`)
          .join("");
        html.push(`<div class="table-wrap"><table class="noc-table"><thead><tr>${th}</tr></thead><tbody>${trs}</tbody></table></div>`);
        continue;
      }

      // Citação
      if (trim.startsWith(">")) {
        const qLines = [];
        while (i < lines.length && lines[i].trim().startsWith(">")) {
          qLines.push(inline(lines[i].trim().replace(/^>\s?/, "")));
          i++;
        }
        html.push(`<blockquote>${qLines.join("<br />")}</blockquote>`);
        continue;
      }

      // Lista não ordenada
      if (/^[-*•]\s+/.test(trim)) {
        const items = [];
        while (i < lines.length && /^\s*[-*•]\s+/.test(lines[i])) {
          items.push(`<li>${inline(lines[i].trim().replace(/^[-*•]\s+/, ""))}</li>`);
          i++;
        }
        html.push(`<ul>${items.join("")}</ul>`);
        continue;
      }

      // Lista ordenada
      if (/^\d+\.\s+/.test(trim)) {
        const items = [];
        while (i < lines.length && /^\s*\d+\.\s+/.test(lines[i])) {
          items.push(`<li>${inline(lines[i].trim().replace(/^\d+\.\s+/, ""))}</li>`);
          i++;
        }
        html.push(`<ol>${items.join("")}</ol>`);
        continue;
      }

      // Parágrafo
      const pLines = [];
      while (
        i < lines.length &&
        lines[i].trim() &&
        !/^(?:-{3,}|\*{3,}|_{3,})$/.test(lines[i].trim()) &&
        !/^(#{1,4})\s+/.test(lines[i].trim()) &&
        !/^[-*•]\s+/.test(lines[i].trim()) &&
        !/^\d+\.\s+/.test(lines[i].trim()) &&
        !lines[i].trim().startsWith(">") &&
        !/^\u0000CODEBLOCK_\d+\u0000$/.test(lines[i].trim())
      ) {
        pLines.push(inline(lines[i].trim()));
        i++;
      }
      html.push(`<p>${pLines.join("<br />")}</p>`);
    }

    return html.join("\n");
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

  function definirModelo(modelId) {
    state.modelo = modelId;
    document.querySelectorAll(".model-opt").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.model === modelId);
    });
    const perfil = modelId.includes("neon")
      ? "Neon (raciocínio profundo)"
      : "Hydrogen (rápido e equilibrado)";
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
      if (cfg.modelo_padrao) definirModelo(cfg.modelo_padrao);
      const integ = cfg.integracoes || {};
      const nomes = [
        ["zabbix", "Zabbix"],
        ["ixc", "IXC"],
        ["ravicor", "Ravicor"],
        ["smartolt", "SmartOLT"],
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

  function slugArquivo(texto) {
    return String(texto || "verificacao")
      .normalize("NFD")
      .replace(/[\u0300-\u036f]/g, "")
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, "_")
      .replace(/^_+|_+$/g, "")
      .slice(0, 48) || "verificacao";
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
  /* Painel de Consultas Rápidas (0 tokens de IA)                           */
  /* ---------------------------------------------------------------------- */

  function fecharQuickPanel() {
    el.quickPanel.classList.add("hidden");
    el.quickPanel.classList.remove("quick-panel-tall");
    state.quickMode = null;
    document.querySelectorAll(".quick-btn, .cost-pill-btn").forEach((b) => b.classList.remove("active"));
  }

  function abrirQuickPanel(modo) {
    state.quickMode = modo;
    state.quickPromptContext = "";
    el.quickPanel.classList.remove("hidden");
    el.quickPanel.classList.toggle("quick-panel-tall", modo === "plantao");
    el.btnQuickEnviarChat.classList.toggle("hidden", modo === "consumo" || modo === "plantao");
    document.querySelectorAll(".quick-btn, .cost-pill-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.quick === modo);
    });
    fecharSidebarMobile();

    if (modo === "flow") {
      el.quickPanelTitle.textContent = "Ravicor Flow & Anti-DDoS (Sem IA)";
      el.quickPanelSub.textContent = "Tráfego agregado ao vivo, anomalias de baseline, eventos DDoS, mitigações e top ASNs.";
      el.quickPanelControls.innerHTML = `
        <div class="quick-subtabs" id="q-flow-tabs">
          <button class="filter-pill active" data-fmodo="resumo" type="button">Visão Geral</button>
          <button class="filter-pill" data-fmodo="ao_vivo" type="button">Ao Vivo (Interfaces)</button>
          <button class="filter-pill" data-fmodo="eventos" type="button">Eventos DDoS</button>
          <button class="filter-pill" data-fmodo="top" type="button">Top ASNs</button>
          <button class="filter-pill" data-fmodo="bgp" type="button">Peers BGP</button>
        </div>
        <input class="quick-input" id="q-flow-termo" placeholder="Filtrar interface, exporter, vetor ou IP (opcional)..." />
        <button class="btn-primary btn-sm" id="q-flow-go" type="button">Atualizar</button>`;
      let flowModo = "resumo";
      const rodarFlow = () => executarQuickFlow(flowModo);
      el.quickPanelControls.querySelectorAll("[data-fmodo]").forEach((btn) => {
        btn.onclick = () => {
          flowModo = btn.dataset.fmodo;
          el.quickPanelControls.querySelectorAll("[data-fmodo]").forEach((b) =>
            b.classList.toggle("active", b.dataset.fmodo === flowModo)
          );
          rodarFlow();
        };
      });
      document.getElementById("q-flow-go").onclick = rodarFlow;
      document.getElementById("q-flow-termo").onkeydown = (e) => {
        if (e.key === "Enter") rodarFlow();
      };
      rodarFlow();
    } else if (modo === "ravicor") {
      el.quickPanelTitle.textContent = "Ravicor NOC — OLTs, BRAS, RBL, DNS e Alertas (Sem IA)";
      el.quickPanelSub.textContent = "Consulta direta somente leitura nos módulos ativos do Ravicor v7.2.";
      el.quickPanelControls.innerHTML = `
        <div class="quick-subtabs" id="q-ravi-tabs">
          <button class="filter-pill active" data-rmodo="olts" type="button">OLTs &amp; Incidentes</button>
          <button class="filter-pill" data-rmodo="sinal_baixo" type="button">Sinal Baixo (RX)</button>
          <button class="filter-pill" data-rmodo="bras" type="button">BRAS / PPPoE</button>
          <button class="filter-pill" data-rmodo="rbl" type="button">IPs em RBL</button>
          <button class="filter-pill" data-rmodo="dns" type="button">DNS</button>
          <button class="filter-pill" data-rmodo="alertas" type="button">Alertas Sensores</button>
        </div>
        <input class="quick-input" id="q-ravi-termo" placeholder="Filtrar OLT, IP público, domínio ou dispositivo..." />
        <button class="btn-primary btn-sm" id="q-ravi-go" type="button">Atualizar</button>`;
      let raviModo = "olts";
      const rodarRavi = () => executarQuickRavicor(raviModo);
      el.quickPanelControls.querySelectorAll("[data-rmodo]").forEach((btn) => {
        btn.onclick = () => {
          raviModo = btn.dataset.rmodo;
          el.quickPanelControls.querySelectorAll("[data-rmodo]").forEach((b) =>
            b.classList.toggle("active", b.dataset.rmodo === raviModo)
          );
          rodarRavi();
        };
      });
      document.getElementById("q-ravi-go").onclick = rodarRavi;
      document.getElementById("q-ravi-termo").onkeydown = (e) => {
        if (e.key === "Enter") rodarRavi();
      };
      rodarRavi();
    } else if (modo === "smartolt") {
      el.quickPanelTitle.textContent = "SmartOLT — Quedas PON, OLTs e ONUs (Sem IA)";
      el.quickPanelSub.textContent = "Consulta direta somente leitura com cache em memória e proteção de cota (sem polling automático).";
      el.quickPanelControls.innerHTML = `
        <div class="quick-subtabs" id="q-so-tabs">
          <button class="filter-pill active" data-somodo="resumo" type="button">Quedas &amp; OLTs</button>
          <button class="filter-pill" data-somodo="sinal_baixo" type="button">Sinal Crítico</button>
          <button class="filter-pill" data-somodo="offline" type="button">ONUs Offline</button>
          <button class="filter-pill" data-somodo="nao_configuradas" type="button">Não Configuradas</button>
          <button class="filter-pill" data-somodo="buscar" type="button">Buscar ONU</button>
        </div>
        <select class="quick-select hidden" id="q-so-nivel" aria-label="Nível de sinal">
          <option value="critical">Sinal Crítico</option>
          <option value="warning">Sinal Alerta (Warning)</option>
        </select>
        <input class="quick-input" id="q-so-termo" placeholder="Filtrar por nome ou ID da OLT (opcional)..." />
        <button class="btn-primary btn-sm" id="q-so-go" type="button">Atualizar</button>`;
      let soModo = "resumo";
      const inpTermo = document.getElementById("q-so-termo");
      const selNivel = document.getElementById("q-so-nivel");
      const btnGo = document.getElementById("q-so-go");
      const atualizarControlesSo = () => {
        selNivel.classList.toggle("hidden", soModo !== "sinal_baixo");
        if (soModo === "buscar") {
          inpTermo.placeholder = "Serial (início/meio/fim, ex.: 71BF), nome/login, external_id ou CTO...";
          btnGo.textContent = "Buscar";
        } else {
          inpTermo.placeholder = "Filtrar por nome ou ID da OLT (opcional)...";
          btnGo.textContent = "Atualizar";
        }
      };
      const rodarSo = () => executarQuickSmartOlt(soModo);
      el.quickPanelControls.querySelectorAll("[data-somodo]").forEach((btn) => {
        btn.onclick = () => {
          soModo = btn.dataset.somodo;
          el.quickPanelControls.querySelectorAll("[data-somodo]").forEach((b) =>
            b.classList.toggle("active", b.dataset.somodo === soModo)
          );
          atualizarControlesSo();
          if (soModo === "buscar" && !inpTermo.value.trim()) {
            el.quickPanelBody.innerHTML = `<div class="live-status" style="color:var(--text-muted);">Informe o serial (SN), nome/login ou external_id de uma ONU e clique em <strong>Buscar</strong> (nenhuma requisição foi disparada ainda).</div>`;
            inpTermo.focus();
            return;
          }
          rodarSo();
        };
      });
      selNivel.onchange = rodarSo;
      btnGo.onclick = rodarSo;
      inpTermo.onkeydown = (e) => {
        if (e.key === "Enter") rodarSo();
      };
      atualizarControlesSo();
      rodarSo();
    } else if (modo === "plantao") {
      el.quickPanelTitle.textContent = "Relatórios de Plantão (Sem IA)";
      el.quickPanelSub.textContent = "Passagem de turno 08h–18h (Diurno) e 18h–08h (Noturno) direto do Zabbix, com download em .md e PDF.";
      el.quickPanelControls.innerHTML = `
        <select class="quick-select" id="q-plantao-tipo" aria-label="Turno do plantão">
          <option value="noturno">Noturno (18h–08h)</option>
          <option value="diurno">Diurno (08h–18h)</option>
        </select>
        <input class="quick-select" id="q-plantao-data" type="date" aria-label="Data de referência do plantão" />
        <select class="quick-select" id="q-plantao-escopo" aria-label="Escopo do relatório">
          <option value="infra" selected>Somente infraestrutura</option>
          <option value="todos">Todos (Infra + Clientes/ONU)</option>
          <option value="clientes">Somente clientes / ONU</option>
        </select>
        <select class="quick-select" id="q-plantao-sev" aria-label="Severidade mínima">
          <option value="2" selected>Severidade: Warning+ (2)</option>
          <option value="3">Severidade: Average+ (3)</option>
          <option value="4">Severidade: High+ (4)</option>
          <option value="0">Todas severidades (0)</option>
        </select>
        <button class="btn-primary btn-sm" id="q-plantao-gerar" type="button">Gerar relatório</button>
        <button class="btn-secondary btn-sm" id="q-plantao-atualizar" type="button">Atualizar lista</button>`;
      document.getElementById("q-plantao-gerar").onclick = () => gerarNovoRelatorioPlantao();
      document.getElementById("q-plantao-atualizar").onclick = () => carregarRelatoriosPlantao();
      carregarRelatoriosPlantao();
    } else if (modo === "consumo") {
      el.quickPanelTitle.textContent = "Consumo estimado de créditos Gemini (R$)";
      el.quickPanelSub.textContent = "Cálculo em tempo real a partir dos tokens gravados em logs/envios.jsonl e no histórico local do painel.";
      el.quickPanelControls.innerHTML = `<button class="btn-primary btn-sm" id="q-consumo-go" type="button">Atualizar</button>`;
      document.getElementById("q-consumo-go").onclick = () => executarQuickConsumo();
      executarQuickConsumo();
    } else if (modo === "infra") {
      el.quickPanelTitle.textContent = "Problemas ativos de infraestrutura (Zabbix)";
      el.quickPanelSub.textContent = "Leitura direta em tempo real, sem consumo de IA.";
      el.quickPanelControls.innerHTML = `
        <input class="quick-input" id="q-infra-termo" placeholder="Filtrar por cidade, host ou protocolo (opcional)..." />
        <select class="quick-select" id="q-infra-escopo">
          <option value="infra" selected>Somente infraestrutura</option>
          <option value="clientes">Somente clientes / ONUs</option>
          <option value="todos">Todos</option>
        </select>
        <button class="btn-primary btn-sm" id="q-infra-go" type="button">Atualizar</button>`;
      document.getElementById("q-infra-go").onclick = () => executarQuickInfra();
      document.getElementById("q-infra-termo").onkeydown = (e) => {
        if (e.key === "Enter") executarQuickInfra();
      };
      executarQuickInfra();
    } else if (modo === "saude") {
      el.quickPanelTitle.textContent = "Saúde operacional do NOC";
      el.quickPanelSub.textContent = "Conectividade Zabbix/IXC e últimos lotes do servidor webhook.";
      el.quickPanelControls.innerHTML = `<button class="btn-primary btn-sm" id="q-saude-go" type="button">Testar novamente</button>`;
      document.getElementById("q-saude-go").onclick = () => executarQuickSaude();
      executarQuickSaude();
    } else if (modo === "ixc") {
      el.quickPanelTitle.textContent = "Diagnóstico direto no IXC Provedor";
      el.quickPanelSub.textContent = "Busca sanitizada (LGPD) por login PPPoE, MAC, serial de ONU, IP ou #id_cliente + radacct.";
      el.quickPanelControls.innerHTML = `
        <input class="quick-input" id="q-ixc-termo" placeholder="Login (parcial/exato), serial/MAC (ex.: 71BF), IP, CTO ou #12345" />
        <button class="btn-primary btn-sm" id="q-ixc-go" type="button">Consultar IXC</button>`;
      el.quickPanelBody.innerHTML = `<p style="color:var(--text-muted);margin:0;">Informe um login, MAC, serial da ONU, IP ou <code>#id_cliente</code> acima e clique em <strong>Consultar IXC</strong>.</p>`;
      const inp = document.getElementById("q-ixc-termo");
      document.getElementById("q-ixc-go").onclick = () => executarQuickIxc(inp.value);
      inp.onkeydown = (e) => {
        if (e.key === "Enter") executarQuickIxc(inp.value);
      };
      inp.focus();
    } else if (modo === "olt") {
      el.quickPanelTitle.textContent = "Saúde PON a PON de OLT (Zabbix)";
      el.quickPanelSub.textContent = "Consolida ONUs provisionadas, online, LOSS (-80) e DyingGasp (-90) por porta PON.";
      el.quickPanelControls.innerHTML = `
        <select class="quick-select" id="q-olt-select"><option value="">Carregando OLTs do Zabbix...</option></select>
        <input class="quick-input" id="q-olt-input" placeholder="Ou digite o nome da OLT..." />
        <button class="btn-primary btn-sm" id="q-olt-go" type="button">Analisar OLT</button>`;
      el.quickPanelBody.innerHTML = `<p style="color:var(--text-muted);margin:0;">Selecione uma OLT na lista ou informe o nome do equipamento.</p>`;
      carregarListaOlts();
      const sel = document.getElementById("q-olt-select");
      const inp = document.getElementById("q-olt-input");
      document.getElementById("q-olt-go").onclick = () => executarQuickOlt(inp.value || sel.value);
      sel.onchange = () => {
        if (sel.value) {
          inp.value = sel.value;
          executarQuickOlt(sel.value);
        }
      };
    }
  }

  async function executarQuickInfra() {
    const termo = (document.getElementById("q-infra-termo")?.value || "").trim();
    const escopo = document.getElementById("q-infra-escopo")?.value || "infra";
    el.quickPanelBody.innerHTML = `<div class="live-status"><span class="spinner"></span>Consultando Zabbix...</div>`;
    try {
      const resp = await fetch(`/api/rapido/infra-ativa?escopo=${encodeURIComponent(escopo)}&termo=${encodeURIComponent(termo)}`);
      const d = await resp.json();
      if (!d.ok) throw new Error(d.erro || "Falha ao consultar Zabbix");
      const probs = d.problemas || [];
      state.quickPromptContext = `Analise os problemas ativos no Zabbix (escopo=${escopo}${termo ? `, filtro=${termo}` : ""}) e identifique prioridades e possíveis causas raízes.`;

      const sevBadge = (n, txt) => {
        if (n >= 4) return `<span class="badge badge-danger">${esc(txt)}</span>`;
        if (n === 3) return `<span class="badge badge-warn">${esc(txt)}</span>`;
        return `<span class="badge badge-neutral">${esc(txt)}</span>`;
      };

      const rows = probs.length
        ? probs
            .map(
              (p) => `<tr>
                <td>${sevBadge(p.severidade_num, p.severidade)}</td>
                <td class="mono">${esc(p.host)}</td>
                <td>${esc(p.problema)}</td>
                <td class="mono">${esc(p.desde)}</td>
              </tr>`
            )
            .join("")
        : `<tr><td colspan="4" style="color:var(--ok);font-weight:600;">Nenhum problema ativo para este filtro.</td></tr>`;

      el.quickPanelBody.innerHTML = `
        <div class="kpi-row">
          <div class="kpi-card"><span class="kpi-label">Infra ativa</span><span class="kpi-val">${esc(d.total_infra)}</span></div>
          <div class="kpi-card"><span class="kpi-label">Clientes / ONUs</span><span class="kpi-val">${esc(d.total_clientes)}</span></div>
          <div class="kpi-card"><span class="kpi-label">Atualizado</span><span class="kpi-val" style="font-size:13px;">${esc(d.consulta_em)}</span></div>
        </div>
        <div class="table-wrap">
          <table class="noc-table">
            <thead><tr><th>Severidade</th><th>Equipamento</th><th>Problema</th><th>Desde</th></tr></thead>
            <tbody>${rows}</tbody>
          </table>
        </div>`;
    } catch (err) {
      el.quickPanelBody.innerHTML = `<div class="error-banner">${esc(err.message)}</div>`;
    }
  }

  async function executarQuickSaude() {
    el.quickPanelBody.innerHTML = `<div class="live-status"><span class="spinner"></span>Testando APIs e lendo logs...</div>`;
    try {
      const resp = await fetch("/api/rapido/saude?testar_apis=true");
      const d = await resp.json();
      const apis = d.conectividade_apis || {};
      const zbx = apis.zabbix || {};
      const ixc = apis.ixc || {};
      const ravi = apis.ravicor || {};
      const so = apis.smartolt || {};
      state.quickPromptContext = "Verifique a saúde geral do NOC, conectividade das APIs e os últimos envios do webhook.";

      let soBadge = `<span class="badge badge-warn">Não configurada</span>`;
      if (so.configurado) {
        if (Number(so.cooldown_ativo_s || 0) > 0) {
          soBadge = `<span class="badge badge-danger">Pausa · ${esc(so.cooldown_ativo_s)}s</span>`;
        } else {
          const rem = so.x_ratelimit_remaining != null ? ` · rest. ${esc(so.x_ratelimit_remaining)}/${esc(so.x_ratelimit_limit ?? "?")}` : "";
          soBadge = `<span class="badge badge-ok">Ativa · sem heartbeat${rem}</span>`;
        }
      }

      const envios = (d.envios_recentes || []).slice().reverse();
      const rows = envios.length
        ? envios
            .map(
              (e) => `<tr>
                <td class="mono">${esc(e.quando || "-")}</td>
                <td>${esc((e.origens || []).join("/") || "-")}</td>
                <td class="mono">${esc(e.alertas ?? 0)}</td>
                <td>${esc(e.acao || "-")}</td>
                <td>${esc(e.origem || "-")}</td>
              </tr>`
            )
            .join("")
        : `<tr><td colspan="5">Nenhum registro recente em logs/envios.jsonl.</td></tr>`;

      el.quickPanelBody.innerHTML = `
        <div class="kpi-row">
          <div class="kpi-card">
            <span class="kpi-label">API Zabbix</span>
            <span class="kpi-val" style="font-size:14px;">${zbx.ok ? `<span class="badge badge-ok">Online · ${zbx.latencia_ms} ms</span>` : `<span class="badge badge-danger">Indisponível</span>`}</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label">API IXC (Leitura)</span>
            <span class="kpi-val" style="font-size:14px;">${ixc.ok ? `<span class="badge badge-ok">Online · ${ixc.latencia_ms} ms</span>` : `<span class="badge badge-danger">Indisponível</span>`}</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label">API Ravicor (Leitura)</span>
            <span class="kpi-val" style="font-size:14px;">${ravi.ok ? `<span class="badge badge-ok">Online · ${ravi.latencia_ms} ms</span>` : `<span class="badge badge-danger">Indisponível</span>`}</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label">API SmartOLT (Leitura)</span>
            <span class="kpi-val" style="font-size:14px;">${soBadge}</span>
          </div>
        </div>
        <div class="table-wrap">
          <table class="noc-table">
            <thead><tr><th>Data / Hora</th><th>Origem</th><th>Alertas</th><th>Ação</th><th>Análise</th></tr></thead>
            <tbody>${rows}</tbody>
          </table>
        </div>`;
    } catch (err) {
      el.quickPanelBody.innerHTML = `<div class="error-banner">${esc(err.message)}</div>`;
    }
  }

  async function executarQuickIxc(termoBruto) {
    const termo = (termoBruto || "").trim();
    if (!termo) return;
    el.quickPanelBody.innerHTML = `<div class="live-status"><span class="spinner"></span>Consultando IXC Provedor (${esc(termo)})...</div>`;
    try {
      const resp = await fetch(`/api/rapido/ixc?termo=${encodeURIComponent(termo)}`);
      const d = await resp.json();
      if (d.ok === false) throw new Error(d.erro || "Falha ao consultar IXC");
      state.quickPromptContext = `Faça uma investigação completa para o cliente/termo '${termo}' cruzando IXC (Radius, radacct, fibra, contrato e O.S.), SmartOLT (ONU, sinal, CTO e histórico), Ravicor BRAS e Zabbix.`;

      const stMap = {
        ONLINE_NORMAL: "badge-ok",
        FALHA_TECNICA_OFFLINE: "badge-danger",
        BLOQUEIO_ADMINISTRATIVO: "badge-warn",
        OS_EM_ANDAMENTO: "badge-warn",
      };
      const cls = stMap[d.status_operacional] || "badge-neutral";

      const loginsHtml = (d.logins || [])
        .map(
          (l) => `<tr>
            <td class="mono">${esc(l.login)}</td>
            <td>${l.online === "S" ? '<span class="badge badge-ok">ONLINE</span>' : '<span class="badge badge-danger">OFFLINE</span>'}</td>
            <td class="mono">${esc(l.ip || "-")}</td>
            <td class="mono">${esc(l.mac || "-")}</td>
            <td class="mono">${esc(l.ultima_conexao_final || "-")}</td>
          </tr>`
        )
        .join("");

      const fibraHtml = (d.fibra_onus || [])
        .map(
          (f) => `<tr>
            <td class="mono">${esc(f.serial || f.mac || "-")}</td>
            <td class="mono">${esc(f.ponid || `${f.slotno || "?"}/${f.ponno || "?"}`)}</td>
            <td class="mono">${esc(f.sinal_rx || "?")} dBm</td>
            <td class="mono">${esc(f.sinal_tx || "?")} dBm</td>
            <td>${esc(f.causa_ultima_queda || "-")}</td>
          </tr>`
        )
        .join("");

      const radHtml = (d.sessoes_radius || [])
        .map(
          (s) => `<tr>
            <td class="mono">${esc(s.username || "-")}</td>
            <td class="mono">${esc(s.framedipaddress || "-")}</td>
            <td class="mono">${esc(s.acctstarttime || "-")}</td>
            <td class="mono">${esc(s.acctstoptime || "ativa")}</td>
            <td>${esc(s.acctterminatecause || "-")}</td>
          </tr>`
        )
        .join("");

      const soOnu = d.smartolt_onu || null;
      const soCands = d.smartolt_candidatos || [];
      const soOut = d.smartolt_outage_pon || null;
      let smartoltHtml = "";
      if (soOnu) {
        const stLow = String(soOnu.status || "").toLowerCase();
        const stClsSo = stLow === "online" ? "badge-ok" : stLow === "los" ? "badge-danger" : "badge-warn";
        const outBadge = soOut
          ? `<div class="error-banner" style="margin:6px 0;padding:6px 10px;font-size:12px;">⚠ PON ${esc(soOut.pon)} em queda ativa no SmartOLT (${esc(String(soOut.causa || "").replace(/_/g, " ").toUpperCase())} — ${esc(soOut.los ?? 0)} LOS / ${esc(soOut.power_fail ?? 0)} PWR / ${esc(soOut.offline ?? 0)} OFF).</div>`
          : "";
        const acoesSo = soOnu.external_id
          ? `<button class="btn-secondary btn-sm" data-ixc-so-act="historico" data-ixc-so-eid="${esc(soOnu.external_id)}" type="button" style="padding:3px 7px;font-size:11px;">Hist. 24h</button>
             <button class="btn-secondary btn-sm" data-ixc-so-act="tempo_real" data-ixc-so-eid="${esc(soOnu.external_id)}" type="button" style="padding:3px 7px;font-size:11px;">Ao vivo</button>`
          : "-";
        smartoltHtml = `
          <h4 style="margin:10px 0 6px;font-size:13px;">SmartOLT (óptico / CTO)</h4>
          ${outBadge}
          <div class="table-wrap"><table class="noc-table">
            <thead><tr><th>OLT</th><th>PON/ONU</th><th>Serial</th><th>CTO / ODB</th><th>Status</th><th>Sinal 1310 / 1490</th><th>Última mudança</th><th>Ações</th></tr></thead>
            <tbody><tr>
              <td class="mono">${esc(soOnu.olt || soOnu.olt_id || "-")}</td>
              <td class="mono">${esc(soOnu.pon || "-")}/${esc(soOnu.onu ?? "-")}</td>
              <td class="mono">${esc(soOnu.sn || "-")}</td>
              <td class="mono">${esc(soOnu.odb || "-")}${soOnu.odb_port ? ` :${esc(soOnu.odb_port)}` : ""}</td>
              <td><span class="badge ${stClsSo}">${esc(soOnu.status || "-")}</span></td>
              <td class="mono">${esc(soOnu.signal_1310 || "-")} / ${esc(soOnu.signal_1490 || "-")}</td>
              <td class="mono">${esc(soOnu.ultima_mudanca || "-")}</td>
              <td>${acoesSo}</td>
            </tr></tbody>
          </table></div>
          <div id="q-ixc-so-detalhe"></div>`;
      } else if (soCands.length) {
        const candRows = soCands
          .map(
            (c) => `<tr>
              <td class="mono">${esc(c.olt || c.olt_id || "-")}</td>
              <td class="mono">${esc(c.pon || "-")}/${esc(c.onu ?? "-")}</td>
              <td class="mono">${esc(c.sn || "-")}</td>
              <td>${esc(c.nome || c.username || "-")}</td>
              <td class="mono">${esc(c.odb || "-")}</td>
              <td><span class="badge ${String(c.status || "").toLowerCase() === "online" ? "badge-ok" : "badge-warn"}">${esc(c.status || "-")}</span></td>
              <td><button class="btn-secondary btn-sm" data-ixc-pick="${esc(c.sn || c.username || c.nome || "")}" type="button" style="padding:3px 7px;font-size:11px;">Abrir</button></td>
            </tr>`
          )
          .join("");
        smartoltHtml = `
          <h4 style="margin:10px 0 6px;font-size:13px;">Múltiplas ONUs encontradas no SmartOLT (${soCands.length})</h4>
          <div class="table-wrap"><table class="noc-table">
            <thead><tr><th>OLT</th><th>PON/ONU</th><th>Serial</th><th>Nome / Login</th><th>CTO / ODB</th><th>Status</th><th></th></tr></thead>
            <tbody>${candRows}</tbody>
          </table></div>`;
      }

      el.quickPanelBody.innerHTML = `
        <div style="margin-bottom:10px;display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
          <span class="badge ${cls}">${esc(d.status_operacional)}</span>
          <strong>${esc(d.resumo || "")}</strong>
        </div>
        ${loginsHtml ? `<div class="table-wrap"><table class="noc-table"><thead><tr><th>Login</th><th>Radius</th><th>IP</th><th>MAC</th><th>Última queda</th></tr></thead><tbody>${loginsHtml}</tbody></table></div>` : ""}
        ${fibraHtml ? `<div class="table-wrap"><table class="noc-table"><thead><tr><th>ONU / Serial</th><th>PON</th><th>RX</th><th>TX</th><th>Causa última queda</th></tr></thead><tbody>${fibraHtml}</tbody></table></div>` : ""}
        ${smartoltHtml}
        ${radHtml ? `<div class="table-wrap"><table class="noc-table"><thead><tr><th>Usuário (radacct)</th><th>IP</th><th>Início</th><th>Fim</th><th>Motivo desconexão</th></tr></thead><tbody>${radHtml}</tbody></table></div>` : ""}`;

      if (soOnu) {
        const detEl = document.getElementById("q-ixc-so-detalhe");
        el.quickPanelBody.querySelectorAll("[data-ixc-so-act]").forEach((btn) => {
          btn.onclick = () => carregarDetalheOnuSmartOlt(btn.dataset.ixcSoAct, btn.dataset.ixcSoEid, detEl);
        });
      }
      el.quickPanelBody.querySelectorAll("[data-ixc-pick]").forEach((btn) => {
        btn.onclick = () => {
          const val = btn.dataset.ixcPick;
          const inp = document.getElementById("q-ixc-termo");
          if (inp && val) inp.value = val;
          if (val) executarQuickIxc(val);
        };
      });
    } catch (err) {
      el.quickPanelBody.innerHTML = `<div class="error-banner">${esc(err.message)}</div>`;
    }
  }

  async function carregarListaOlts() {
    const sel = document.getElementById("q-olt-select");
    if (!sel) return;
    try {
      const resp = await fetch("/api/rapido/hosts?busca=OLT");
      const d = await resp.json();
      const hosts = (d.hosts || []).sort((a, b) => (a.name || "").localeCompare(b.name || ""));
      sel.innerHTML =
        `<option value="">Selecione uma OLT (${hosts.length})...</option>` +
        hosts.map((h) => `<option value="${esc(h.name)}">${esc(h.name)}</option>`).join("");
    } catch (_) {
      sel.innerHTML = `<option value="">Não foi possível listar OLTs</option>`;
    }
  }

  async function executarQuickOlt(host) {
    const alvo = (host || "").trim();
    if (!alvo) return;
    el.quickPanelBody.innerHTML = `<div class="live-status"><span class="spinner"></span>Consolidando PONs de ${esc(alvo)}...</div>`;
    try {
      const resp = await fetch(`/api/rapido/olt-pon?host=${encodeURIComponent(alvo)}`);
      const d = await resp.json();
      if (!d.ok) throw new Error(d.erro || "Falha ao consultar OLT");
      const tot = d.totais || {};
      state.quickPromptContext = `Analise a saúde da OLT ${d.host}: cruze Zabbix (PONs com LOSS/DyingGasp e uplinks), SmartOLT (quedas ativas, CTOs, uptime/temperatura/bateria) e Ravicor, e verifique uma amostra de clientes afetados no IXC.`;

      const pons = d.pons_afetadas || [];
      const rows = pons.length
        ? pons
            .map(
              (p) => `<tr>
                <td class="mono">${esc(p.pon)}</td>
                <td class="mono">${esc(p.provisionadas)}</td>
                <td class="mono">${esc(p.online)}</td>
                <td class="mono">${p.loss ? `<span class="badge badge-danger">${esc(p.loss)}</span>` : "0"}</td>
                <td class="mono">${p.dyinggasp ? `<span class="badge badge-warn">${esc(p.dyinggasp)}</span>` : "0"}</td>
                <td class="mono">${esc(p.offline)}</td>
                <td class="mono">${esc(p.percentual_queda)}%</td>
              </tr>`
            )
            .join("")
        : `<tr><td colspan="7" style="color:var(--ok);font-weight:600;">Nenhuma porta PON com ONUs em LOSS/DyingGasp/Offline.</td></tr>`;

      const motivos = Object.entries(d.clientes_ativos_por_motivo || {})
        .map(([k, v]) => `<span class="badge badge-neutral">${esc(k)}: ${esc(v)}</span>`)
        .join(" ");

      const soOlt = d.smartolt_olt || null;
      const soOltBanner = soOlt
        ? `<div style="margin-bottom:10px;padding:7px 10px;border-radius:8px;background:var(--surface-subtle);border:1px solid var(--border);font-size:12px;display:flex;gap:8px;align-items:center;flex-wrap:wrap;">
            <strong>SmartOLT (${esc(soOlt.olt_name)}):</strong>
            <span>Uptime <span class="mono">${esc(soOlt.uptime || "-")}</span></span>
            <span>Temp. <span class="mono">${esc(soOlt.env_temp || "-")}</span></span>
            ${soOlt.voltage != null ? `<span>Tensão <span class="mono">${esc(soOlt.voltage)} V</span></span>` : ""}
            ${soOlt.power_state === "on_battery" ? '<span class="badge badge-danger">Em bateria</span>' : soOlt.power_state === "normal" ? '<span class="badge badge-ok">Energia normal</span>' : ""}
            <span class="badge ${Number(soOlt.outages_ativas || 0) ? "badge-danger" : "badge-ok"}">${esc(soOlt.outages_ativas ?? 0)} PON(s) em queda</span>
          </div>`
        : "";

      el.quickPanelBody.innerHTML = `
        ${soOltBanner}
        <div class="kpi-row">
          <div class="kpi-card"><span class="kpi-label">PONs</span><span class="kpi-val">${esc(tot.pons_monitoradas ?? 0)}</span></div>
          <div class="kpi-card"><span class="kpi-label">Online / Prov.</span><span class="kpi-val">${esc(tot.online ?? 0)} / ${esc(tot.provisionadas ?? 0)}</span></div>
          <div class="kpi-card"><span class="kpi-label">LOSS (-80)</span><span class="kpi-val" style="color:var(--danger);">${esc(tot.loss ?? 0)}</span></div>
          <div class="kpi-card"><span class="kpi-label">DyingGasp (-90)</span><span class="kpi-val" style="color:var(--warn);">${esc(tot.dyinggasp ?? 0)}</span></div>
        </div>
        ${motivos ? `<div style="margin-bottom:10px;display:flex;gap:6px;flex-wrap:wrap;">${motivos}</div>` : ""}
        <div class="table-wrap">
          <table class="noc-table">
            <thead><tr><th>Porta PON</th><th>Prov.</th><th>Online</th><th>LOSS</th><th>DyingGasp</th><th>Offline</th><th>Queda</th></tr></thead>
            <tbody>${rows}</tbody>
          </table>
        </div>`;
    } catch (err) {
      el.quickPanelBody.innerHTML = `<div class="error-banner">${esc(err.message)}</div>`;
    }
  }

  async function carregarResumoConsumoBarra() {
    if (!el.sidebarCostVal) return;
    try {
      const resp = await fetch("/api/rapido/consumo");
      if (!resp.ok) return;
      const c = await resp.json();
      el.sidebarCostVal.textContent = `${fmtBrl(c.hoje?.brl)} hoje · ${fmtBrl(c.ultimos_30d?.brl)}/30d`;
    } catch (_) {
      el.sidebarCostVal.textContent = "Indisponível";
    }
  }

  async function executarQuickConsumo() {
    el.quickPanelBody.innerHTML = `<div class="live-status"><span class="spinner"></span>Calculando consumo estimado...</div>`;
    try {
      const resp = await fetch("/api/rapido/consumo");
      const c = await resp.json();
      if (!c.ok) throw new Error("Não foi possível calcular o consumo.");
      if (el.sidebarCostVal) {
        el.sidebarCostVal.textContent = `${fmtBrl(c.hoje?.brl)} hoje · ${fmtBrl(c.ultimos_30d?.brl)}/30d`;
      }

      const modelosRows = (c.por_modelo_30d || []).length
        ? c.por_modelo_30d
            .map(
              (m) => `<tr>
                <td class="mono">${esc(m.modelo)}</td>
                <td>${String(m.regime || "").startsWith("Free Tier") || m.brl_economia_30d > 0 ? `<span class="badge badge-ok">Free Tier</span>` : `<span class="badge badge-neutral">Paid Tier</span>`}</td>
                <td class="mono">${esc(m.chamadas_30d)}</td>
                <td class="mono">${Number(m.tokens_30d || 0).toLocaleString("pt-BR")}</td>
                <td class="mono"><strong>${esc(fmtBrl(m.brl_30d))}</strong></td>
              </tr>`
            )
            .join("")
        : `<tr><td colspan="5">Nenhuma chamada com IA registrada nos últimos 30 dias.</td></tr>`;

      const diarioRows = (c.diario_14d || []).length
        ? c.diario_14d
            .map(
              (d) => `<tr>
                <td class="mono">${esc(d.data)}</td>
                <td class="mono">${esc(d.chamadas_webhook)}${c.webhook_free_tier && d.chamadas_webhook ? ' <span class="badge badge-ok">Grátis</span>' : ""}</td>
                <td class="mono">${esc(d.chamadas_painel)}</td>
                <td class="mono">${Number(d.tokens_total || 0).toLocaleString("pt-BR")}</td>
                <td class="mono"><strong>${esc(fmtBrl(d.brl))}</strong></td>
              </tr>`
            )
            .join("")
        : `<tr><td colspan="5">Sem dados nos últimos 14 dias.</td></tr>`;

      const sub30d = c.webhook_free_tier
        ? `Painel ${fmtBrl(c.ultimos_30d?.brl_painel)} · Webhook Free Tier`
        : `Webhook ${fmtBrl(c.ultimos_30d?.brl_webhook)} · Painel ${fmtBrl(c.ultimos_30d?.brl_painel)}`;

      el.quickPanelBody.innerHTML = `
        <div class="kpi-row">
          <div class="kpi-card">
            <span class="kpi-label">Hoje (faturado)</span>
            <span class="kpi-val">${esc(fmtBrl(c.hoje?.brl))}</span>
            <span class="kpi-label" style="margin-top:3px;text-transform:none;">${esc(c.hoje?.chamadas_painel || 0)} painel · ${esc(c.hoje?.chamadas_webhook || 0)} webhook</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label">Últimos 7 dias</span>
            <span class="kpi-val">${esc(fmtBrl(c.ultimos_7d?.brl))}</span>
            <span class="kpi-label" style="margin-top:3px;text-transform:none;">Média ${esc(fmtBrl(c.media_diaria_7d_brl))}/dia</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label">Últimos 30 dias</span>
            <span class="kpi-val">${esc(fmtBrl(c.ultimos_30d?.brl))}</span>
            <span class="kpi-label" style="margin-top:3px;text-transform:none;">${esc(sub30d)}</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label">Mês atual</span>
            <span class="kpi-val">${esc(fmtBrl(c.mes_atual?.brl))}</span>
            <span class="kpi-label" style="margin-top:3px;text-transform:none;">Câmbio R$ ${Number(c.cotacao_usd_brl || 5.85).toFixed(2)}/US$</span>
          </div>
        </div>
        <div class="table-wrap">
          <table class="noc-table">
            <thead><tr><th>Modelo (30 dias)</th><th>Regime</th><th>Chamadas</th><th>Tokens</th><th>Custo faturado</th></tr></thead>
            <tbody>${modelosRows}</tbody>
          </table>
        </div>
        <div class="table-wrap">
          <table class="noc-table">
            <thead><tr><th>Data (últimos 14 dias)</th><th>Webhook</th><th>Painel Chat</th><th>Tokens totais</th><th>Custo faturado</th></tr></thead>
            <tbody>${diarioRows}</tbody>
          </table>
        </div>`;
    } catch (err) {
      el.quickPanelBody.innerHTML = `<div class="error-banner">${esc(err.message)}</div>`;
    }
  }

  /* ---------------------------------------------------------------------- */
  /* Consultas Rápidas Ravicor Flow & NOC (0 tokens de IA)                  */
  /* ---------------------------------------------------------------------- */

  async function executarQuickFlow(modo = "resumo") {
    const termo = (document.getElementById("q-flow-termo")?.value || "").trim();
    el.quickPanelBody.innerHTML = `<div class="live-status"><span class="spinner"></span>Consultando Ravicor Flow (${esc(modo)})...</div>`;
    try {
      const resp = await fetch(
        `/api/rapido/flow?modo=${encodeURIComponent(modo)}&termo=${encodeURIComponent(termo)}`
      );
      const d = await resp.json();
      if (!d.ok) throw new Error(d.erro || "Falha ao consultar Ravicor Flow");

      state.quickPromptContext = `Analise o estado atual do Ravicor Flow (modo=${modo}${termo ? `, filtro=${termo}` : ""}), correlacione anomalias/eventos DDoS com interfaces do Zabbix e indique se há impacto real na borda.`;

      if (modo === "ao_vivo") {
        const blocos = (d.exporters || [])
          .map((exp) => {
            const rows = (exp.top_interfaces || [])
              .map(
                (it) => `<tr>
                  <td class="mono">${esc(it.nome)}</td>
                  <td class="mono">${esc(it.in)}</td>
                  <td class="mono">${esc(it.out)}</td>
                  <td class="mono">${esc(it.in_pps)} / ${esc(it.out_pps)}</td>
                </tr>`
              )
              .join("");
            return `
              <h4 style="margin:12px 0 6px;font-size:13px;">${esc(exp.nome)} <span class="badge badge-neutral">IN ${esc(exp.total_in)} · OUT ${esc(exp.total_out)}</span></h4>
              <div class="table-wrap"><table class="noc-table">
                <thead><tr><th>Interface</th><th>IN</th><th>OUT</th><th>PPS (IN/OUT)</th></tr></thead>
                <tbody>${rows || '<tr><td colspan="4">Sem interfaces para o filtro.</td></tr>'}</tbody>
              </table></div>`;
          })
          .join("");
        el.quickPanelBody.innerHTML = `
          <div class="kpi-row">
            <div class="kpi-card"><span class="kpi-label">Coletor</span><span class="kpi-val" style="font-size:14px;">${d.coletor_online ? '<span class="badge badge-ok">Online</span>' : '<span class="badge badge-danger">Offline</span>'}</span></div>
            <div class="kpi-card"><span class="kpi-label">Tráfego IN</span><span class="kpi-val">${esc(d.total_in || "-")}</span></div>
            <div class="kpi-card"><span class="kpi-label">Tráfego OUT</span><span class="kpi-val">${esc(d.total_out || "-")}</span></div>
            <div class="kpi-card"><span class="kpi-label">Flows/s</span><span class="kpi-val">${esc(d.flows_por_seg ?? "-")}</span></div>
          </div>${blocos || "<p>Nenhum exporter encontrado.</p>"}`;
        return;
      }

      if (modo === "eventos") {
        const rows = (d.eventos || [])
          .map((e) => {
            const stCls = String(e.status || "").toLowerCase() === "resolvido" ? "badge-ok" : "badge-danger";
            return `<tr>
              <td class="mono">${esc(e.inicio || "-")}</td>
              <td><strong>${esc(e.vetor || "-")}</strong> (${esc(e.proto || "-")})</td>
              <td class="mono">${esc(e.src_ip || "-")} → ${esc(e.dst_ip || "-")}${e.dst_porta ? `:${esc(e.dst_porta)}` : ""}</td>
              <td class="mono">${esc(e.pico_bps)} · ${esc(e.pico_pps)}</td>
              <td><span class="badge ${stCls}">${esc(e.status || "-")}</span>${e.mitigado ? ' <span class="badge badge-warn">Mitigado</span>' : ""}</td>
            </tr>`;
          })
          .join("");
        el.quickPanelBody.innerHTML = `
          <div class="kpi-row">
            <div class="kpi-card"><span class="kpi-label">Eventos DDoS listados</span><span class="kpi-val">${esc(d.total_encontrados ?? 0)}</span></div>
          </div>
          <div class="table-wrap"><table class="noc-table">
            <thead><tr><th>Início</th><th>Vetor</th><th>Origem → Destino</th><th>Pico</th><th>Status</th></tr></thead>
            <tbody>${rows || '<tr><td colspan="5">Nenhum evento DDoS encontrado.</td></tr>'}</tbody>
          </table></div>`;
        return;
      }

      if (modo === "top") {
        const topObj = d.top || {};
        const cats = Object.entries(topObj).filter(([, arr]) => Array.isArray(arr) && arr.length);
        const htmlCats = cats
          .slice(0, 4)
          .map(([cat, arr]) => {
            const rows = arr
              .slice(0, 8)
              .map(
                (it) => `<tr><td>${esc(it.valor)}</td><td class="mono">${esc(it.volume)}</td><td class="mono">${Number(it.pacotes || 0).toLocaleString("pt-BR")}</td></tr>`
              )
              .join("");
            return `<h4 style="margin:12px 0 6px;font-size:13px;text-transform:uppercase;">Top ${esc(cat)}</h4>
              <div class="table-wrap"><table class="noc-table">
                <thead><tr><th>Item</th><th>Volume</th><th>Pacotes</th></tr></thead>
                <tbody>${rows}</tbody>
              </table></div>`;
          })
          .join("");
        el.quickPanelBody.innerHTML = htmlCats || `<p style="color:var(--text-muted);">Aguardando próximo snapshot do coletor Flow (clique em Atualizar em 2 segundos).</p>`;
        return;
      }

      if (modo === "bgp") {
        const peers = d.route_peers || [];
        const rows = peers
          .map(
            (p) => `<tr>
              <td>${esc(p.nome)}</td>
              <td class="mono">${esc(p.neighbor_ip)}</td>
              <td class="mono">AS${esc(p.peer_asn)} (${esc(p.relacao)})</td>
              <td class="mono">${Number(p.prefixos_v4 || 0).toLocaleString("pt-BR")} v4 / ${Number(p.prefixos_v6 || 0).toLocaleString("pt-BR")} v6</td>
              <td>${p.status === 1 ? '<span class="badge badge-ok">Ativo</span>' : '<span class="badge badge-danger">Down</span>'}</td>
            </tr>`
          )
          .join("");
        el.quickPanelBody.innerHTML = `
          <div class="table-wrap"><table class="noc-table">
            <thead><tr><th>Roteador</th><th>Neighbor</th><th>ASN / Tipo</th><th>Prefixos</th><th>Status</th></tr></thead>
            <tbody>${rows || '<tr><td colspan="5">Nenhum peer BGP configurado no Flow.</td></tr>'}</tbody>
          </table></div>`;
        return;
      }

      // Visão Geral ("resumo")
      const anomsRows = (d.anomalias_ativas || [])
        .map(
          (a) => `<tr>
            <td>${esc(a.alvo)}</td>
            <td><span class="badge badge-neutral">${esc(a.direcao || "-")}</span></td>
            <td class="mono">${esc(a.baseline)} → <strong>${esc(a.atual)}</strong></td>
            <td class="mono">${esc(a.sigma)}σ</td>
            <td><span class="badge ${a.severidade === "critical" ? "badge-danger" : "badge-warn"}">${esc(a.severidade)}</span></td>
            <td class="mono">${esc(a.inicio || "-")}</td>
          </tr>`
        )
        .join("");

      const evsRows = (d.ultimos_eventos_ddos || [])
        .map(
          (e) => `<tr>
            <td class="mono">${esc(e.inicio || "-")}</td>
            <td><strong>${esc(e.vetor)}</strong> (${esc(e.proto)})</td>
            <td class="mono">${esc(e.dst_ip || "-")}${e.dst_porta ? `:${esc(e.dst_porta)}` : ""}</td>
            <td class="mono">${esc(e.pico_bps)} · ${esc(e.pico_pps)}</td>
            <td><span class="badge ${String(e.status || "").toLowerCase() === "resolvido" ? "badge-ok" : "badge-danger"}">${esc(e.status)}</span></td>
          </tr>`
        )
        .join("");

      el.quickPanelBody.innerHTML = `
        <div class="kpi-row">
          <div class="kpi-card"><span class="kpi-label">Tráfego IN / OUT</span><span class="kpi-val" style="font-size:15px;">${esc(d.trafego_in)} / ${esc(d.trafego_out)}</span></div>
          <div class="kpi-card"><span class="kpi-label">Exporters</span><span class="kpi-val">${esc(d.exporters_ativos)}</span></div>
          <div class="kpi-card"><span class="kpi-label">Anomalias ativas</span><span class="kpi-val" style="color:${d.anomalias_ativas_total ? "var(--warn)" : "var(--ok)"};">${esc(d.anomalias_ativas_total)}</span></div>
          <div class="kpi-card"><span class="kpi-label">DDoS ativos</span><span class="kpi-val" style="color:${d.eventos_ddos_ativos ? "var(--danger)" : "var(--ok)"};">${esc(d.eventos_ddos_ativos)}</span></div>
          <div class="kpi-card"><span class="kpi-label">Mitigações</span><span class="kpi-val">${esc(d.mitigacoes_ativas)}</span></div>
        </div>
        <h4 style="margin:8px 0 6px;font-size:13px;">Anomalias de tráfego ativas</h4>
        <div class="table-wrap"><table class="noc-table">
          <thead><tr><th>Interface / Alvo</th><th>Dir.</th><th>Baseline → Atual</th><th>Sigma</th><th>Sev.</th><th>Início</th></tr></thead>
          <tbody>${anomsRows || '<tr><td colspan="6" style="color:var(--ok);font-weight:600;">Nenhuma anomalia ativa no momento.</td></tr>'}</tbody>
        </table></div>
        <h4 style="margin:12px 0 6px;font-size:13px;">Últimos eventos DDoS detectados</h4>
        <div class="table-wrap"><table class="noc-table">
          <thead><tr><th>Início</th><th>Vetor</th><th>Destino</th><th>Pico</th><th>Status</th></tr></thead>
          <tbody>${evsRows || '<tr><td colspan="5">Nenhum evento recente.</td></tr>'}</tbody>
        </table></div>`;
    } catch (err) {
      el.quickPanelBody.innerHTML = `<div class="error-banner">${esc(err.message)}</div>`;
    }
  }

  async function executarQuickRavicor(modo = "olts") {
    const termo = (document.getElementById("q-ravi-termo")?.value || "").trim();
    el.quickPanelBody.innerHTML = `<div class="live-status"><span class="spinner"></span>Consultando Ravicor (${esc(modo)})...</div>`;
    try {
      let url;
      if (modo === "olts") {
        url = `/api/rapido/ravicor-olts?modo=resumo&olt=${encodeURIComponent(termo)}`;
      } else if (modo === "sinal_baixo") {
        url = `/api/rapido/ravicor-olts?modo=sinal_baixo&olt=${encodeURIComponent(termo)}`;
      } else {
        url = `/api/rapido/ravicor-rede?modo=${encodeURIComponent(modo)}&termo=${encodeURIComponent(termo)}`;
      }
      const resp = await fetch(url);
      const d = await resp.json();
      if (!d.ok) throw new Error(d.erro || "Falha ao consultar Ravicor");

      state.quickPromptContext = `Analise os dados do Ravicor (aba=${modo}${termo ? `, filtro=${termo}` : ""}) e destaque os principais pontos de atenção operacional para o NOC.`;

      if (modo === "olts") {
        const foraRows = (d.olts_fora || [])
          .map(
            (o) => `<tr><td class="mono">${esc(o.olt_name)}</td><td><span class="badge badge-danger">${esc(o.reason)}</span></td><td class="mono">${esc(o.last_collection)}</td></tr>`
          )
          .join("");
        const incRows = (d.incidentes_pon || [])
          .map(
            (i) => `<tr>
              <td class="mono">${esc(i.olt)}</td>
              <td class="mono">PON ${esc(i.pon)}</td>
              <td><span class="badge badge-warn">${esc(i.causa)}</span></td>
              <td class="mono">${esc(i.onts_afetadas)}/${esc(i.onts_total_pon)}</td>
              <td class="mono">${esc(i.detectado_em || "-")}</td>
            </tr>`
          )
          .join("");
        el.quickPanelBody.innerHTML = `
          <div class="kpi-row">
            <div class="kpi-card"><span class="kpi-label">OLTs monitoradas</span><span class="kpi-val">${esc(d.total_olts)}</span></div>
            <div class="kpi-card"><span class="kpi-label">OLTs fora coleta</span><span class="kpi-val" style="color:${(d.olts_fora || []).length ? "var(--danger)" : "var(--ok)"};">${esc((d.olts_fora || []).length)}</span></div>
            <div class="kpi-card"><span class="kpi-label">Incidentes PON</span><span class="kpi-val" style="color:${d.total_incidentes_pon ? "var(--warn)" : "var(--ok)"};">${esc(d.total_incidentes_pon)}</span></div>
          </div>
          ${foraRows ? `<h4 style="margin:8px 0 6px;font-size:13px;">OLTs fora de coleta</h4><div class="table-wrap"><table class="noc-table"><thead><tr><th>OLT</th><th>Motivo</th><th>Última coleta</th></tr></thead><tbody>${foraRows}</tbody></table></div>` : ""}
          <h4 style="margin:10px 0 6px;font-size:13px;">Incidentes de PON ativos no Ravicor</h4>
          <div class="table-wrap"><table class="noc-table">
            <thead><tr><th>OLT</th><th>PON</th><th>Causa</th><th>Afetadas</th><th>Detectado em</th></tr></thead>
            <tbody>${incRows || '<tr><td colspan="5" style="color:var(--ok);font-weight:600;">Nenhum incidente de PON ativo.</td></tr>'}</tbody>
          </table></div>`;
        return;
      }

      if (modo === "sinal_baixo") {
        const rows = (d.onts || [])
          .map(
            (o) => `<tr>
              <td class="mono">${esc(o.olt)}</td>
              <td class="mono">${esc(o.pon)}/${esc(o.ont)}</td>
              <td class="mono">${esc(o.serial || "-")}</td>
              <td>${esc(o.login_ou_desc || "-")}</td>
              <td class="mono"><span class="badge badge-danger">${esc(o.rx_ont_dbm)} dBm</span></td>
              <td class="mono">${esc(o.rx_olt_dbm)} dBm</td>
            </tr>`
          )
          .join("");
        el.quickPanelBody.innerHTML = `
          <div class="kpi-row">
            <div class="kpi-card"><span class="kpi-label">ONTs sinal baixo (rede)</span><span class="kpi-val">${esc(d.total_geral_servidor)}</span></div>
            <div class="kpi-card"><span class="kpi-label">No filtro atual</span><span class="kpi-val">${esc(d.total_filtrado)}</span></div>
          </div>
          <div class="table-wrap"><table class="noc-table">
            <thead><tr><th>OLT</th><th>PON/ONT</th><th>Serial</th><th>Descrição / Login</th><th>RX ONT</th><th>RX OLT</th></tr></thead>
            <tbody>${rows || '<tr><td colspan="6">Nenhuma ONT em sinal baixo para o filtro.</td></tr>'}</tbody>
          </table></div>`;
        return;
      }

      if (modo === "bras") {
        const topMap = {};
        (d.top_concentradoras || []).forEach((t) => (topMap[t.id] = t.usuarios_online));
        const rows = (d.concentradoras || [])
          .map(
            (c) => `<tr>
              <td class="mono"><strong>${esc(c.nome)}</strong></td>
              <td class="mono">${esc(c.ip)}</td>
              <td><span class="badge badge-ok">${esc(c.status)}</span></td>
              <td class="mono">${Number(topMap[c.id] ?? 0).toLocaleString("pt-BR")}</td>
              <td class="mono">${esc(c.ultima_sincronizacao || "-")}</td>
            </tr>`
          )
          .join("");
        el.quickPanelBody.innerHTML = `
          <div class="kpi-row">
            <div class="kpi-card"><span class="kpi-label">BRAS ativas</span><span class="kpi-val">${esc(d.total_concentradoras)}</span></div>
            <div class="kpi-card"><span class="kpi-label">PPPoE Online</span><span class="kpi-val" style="color:var(--ok);">${Number(d.usuarios_online || 0).toLocaleString("pt-BR")}</span></div>
            <div class="kpi-card"><span class="kpi-label">PPPoE Offline</span><span class="kpi-val" style="color:var(--warn);">${Number(d.usuarios_offline || 0).toLocaleString("pt-BR")}</span></div>
            <div class="kpi-card"><span class="kpi-label">Total PPPoE</span><span class="kpi-val">${Number(d.total_usuarios_pppoe || 0).toLocaleString("pt-BR")}</span></div>
          </div>
          <div class="table-wrap"><table class="noc-table">
            <thead><tr><th>Concentradora</th><th>IP</th><th>Status</th><th>Online</th><th>Última sincronização</th></tr></thead>
            <tbody>${rows}</tbody>
          </table></div>`;
        return;
      }

      if (modo === "rbl") {
        const bRows = (d.blocos || [])
          .map(
            (b) => `<tr>
              <td><strong>${esc(b.nome)}</strong></td>
              <td class="mono">${esc(b.cidr)}</td>
              <td class="mono">${esc(b.ips_usados)} / ${esc(b.total_ips)} (${esc(b.ocupacao_pct)}%)</td>
              <td class="mono">${esc(b.ultima_verificacao || "-")}</td>
            </tr>`
          )
          .join("");
        const iRows = (d.ips || [])
          .map(
            (ip) => `<tr>
              <td class="mono">${esc(ip.ip)}</td>
              <td>${esc(ip.bloco)}</td>
              <td>${ip.em_rbl ? '<span class="badge badge-danger">Em RBL</span>' : '<span class="badge badge-ok">Limpo</span>'}</td>
              <td>${esc(ip.status || "-")} · ${esc(ip.criticidade || "-")}</td>
              <td>${esc(ip.hostname || ip.uso || "-")}</td>
            </tr>`
          )
          .join("");
        el.quickPanelBody.innerHTML = `
          <div class="kpi-row">
            <div class="kpi-card"><span class="kpi-label">Blocos CIDR</span><span class="kpi-val">${esc(d.total_blocos)}</span></div>
            <div class="kpi-card"><span class="kpi-label">IPs em RBL (total)</span><span class="kpi-val" style="color:${d.total_ips_em_rbl_servidor ? "var(--danger)" : "var(--ok)"};">${esc(d.total_ips_em_rbl_servidor)}</span></div>
            <div class="kpi-card"><span class="kpi-label">No filtro</span><span class="kpi-val">${esc(d.total_filtrado)}</span></div>
          </div>
          <div class="table-wrap"><table class="noc-table">
            <thead><tr><th>Bloco</th><th>CIDR</th><th>Ocupação</th><th>Última verificação</th></tr></thead>
            <tbody>${bRows}</tbody>
          </table></div>
          <h4 style="margin:10px 0 6px;font-size:13px;">IPs listados em RBL / filtro</h4>
          <div class="table-wrap"><table class="noc-table">
            <thead><tr><th>IP</th><th>Bloco</th><th>RBL</th><th>Status / Crit.</th><th>Hostname / Uso</th></tr></thead>
            <tbody>${iRows || '<tr><td colspan="5">Nenhum IP encontrado para este filtro.</td></tr>'}</tbody>
          </table></div>`;
        return;
      }

      if (modo === "dns") {
        const st = d.recursivo_status || {};
        const met = d.recursivo_metricas || {};
        const domRows = (d.dominios_autoritativos || [])
          .map(
            (dom) => `<tr>
              <td class="mono"><strong>${esc(dom.dominio)}</strong></td>
              <td>${dom.dnssec ? '<span class="badge badge-ok">Ativo</span>' : '<span class="badge badge-neutral">Inativo</span>'}</td>
              <td class="mono">${esc(dom.total_registros)} registros</td>
            </tr>`
          )
          .join("");
        el.quickPanelBody.innerHTML = `
          <div class="kpi-row">
            <div class="kpi-card"><span class="kpi-label">Unbound Recursivo</span><span class="kpi-val" style="font-size:14px;">${st.unbound_active ? '<span class="badge badge-ok">Online</span>' : '<span class="badge badge-danger">Parado</span>'}</span></div>
            <div class="kpi-card"><span class="kpi-label">Consultas / seg</span><span class="kpi-val">${esc(met.queries_per_second ?? "-")}</span></div>
            <div class="kpi-card"><span class="kpi-label">Cache Hit</span><span class="kpi-val">${esc(met.cache_hit_ratio ?? "-")}%</span></div>
          </div>
          <div class="table-wrap"><table class="noc-table">
            <thead><tr><th>Domínio Autoritativo</th><th>DNSSEC</th><th>Registros</th></tr></thead>
            <tbody>${domRows || '<tr><td colspan="3">Nenhum domínio autoritativo listado.</td></tr>'}</tbody>
          </table></div>`;
        return;
      }

      // Alertas de sensores ("alertas")
      const sc = d.contagem_sensores || {};
      const aRows = (d.alertas || [])
        .map(
          (a) => `<tr>
            <td class="mono">${esc(a.data || "-")}</td>
            <td class="mono">${esc(a.dispositivo)} (${esc(a.ip || "-")})</td>
            <td>${esc(a.sensor)}</td>
            <td><span class="badge ${a.tipo === "Offline" ? "badge-danger" : "badge-warn"}">${esc(a.tipo)}</span></td>
            <td>${esc((a.mensagens || []).join("; ") || a.tag || "-")}</td>
          </tr>`
        )
        .join("");
      el.quickPanelBody.innerHTML = `
        <div class="kpi-row">
          <div class="kpi-card"><span class="kpi-label">Dispositivos</span><span class="kpi-val">${esc(d.total_dispositivos)}</span></div>
          <div class="kpi-card"><span class="kpi-label">Sensores OK</span><span class="kpi-val" style="color:var(--ok);">${esc(sc.ok ?? 0)}</span></div>
          <div class="kpi-card"><span class="kpi-label">Críticos / Offline</span><span class="kpi-val" style="color:var(--danger);">${esc((sc.critical || 0) + (sc.offline || 0))}</span></div>
          <div class="kpi-card"><span class="kpi-label">Alertas ativos</span><span class="kpi-val">${esc(d.total_alertas_ativos)}</span></div>
        </div>
        <div class="table-wrap"><table class="noc-table">
          <thead><tr><th>Data</th><th>Dispositivo</th><th>Sensor</th><th>Tipo</th><th>Detalhe</th></tr></thead>
          <tbody>${aRows || '<tr><td colspan="5">Nenhum alerta de sensor para este filtro.</td></tr>'}</tbody>
        </table></div>`;
    } catch (err) {
      el.quickPanelBody.innerHTML = `<div class="error-banner">${esc(err.message)}</div>`;
    }
  }

  /* ---------------------------------------------------------------------- */
  function renderBannerCotaSmartOlt(cota, meta, avisosExtra = []) {
    const c = cota || {};
    const partes = [
      `Cota local: ${esc(c.chamadas_ultima_hora ?? 0)}/${esc(c.limite_local_hora ?? 950)} req/h`,
      `Cache economizou: ${esc(c.chamadas_economizadas_cache ?? 0)}`,
    ];
    if (c.x_ratelimit_remaining != null) {
      partes.push(`Servidor restante: ${esc(c.x_ratelimit_remaining)}/${esc(c.x_ratelimit_limit ?? "?")}`);
    }
    if (meta && meta.from_cache) {
      partes.push(meta.stale ? `Origem: cache stale (${esc(meta.cache_age_s ?? 0)}s)` : `Origem: cache (${esc(meta.cache_age_s ?? 0)}s)`);
    }
    const alertas = [];
    if (Number(c.cooldown_ativo_s || 0) > 0) {
      alertas.push(`Pausa de proteção ativa (${esc(c.cooldown_ativo_s)}s — ${esc(c.cooldown_motivo || "rate limit")})`);
    }
    if (meta && meta.aviso) alertas.push(esc(meta.aviso));
    avisosExtra.forEach((a) => {
      if (a) alertas.push(esc(a));
    });
    const alertaHtml = alertas.length
      ? `<div style="margin-top:4px;color:var(--warn);font-weight:600;">⚠ ${alertas.join(" · ")}</div>`
      : "";
    return `<div style="margin-bottom:10px;padding:7px 10px;border-radius:8px;background:var(--surface-subtle);border:1px solid var(--border);font-size:12px;color:var(--text-muted);">${partes.join(" · ")}${alertaHtml}</div>`;
  }

  async function carregarDetalheOnuSmartOlt(modo, externalId, destinoEl) {
    if (!destinoEl || !externalId) return;
    destinoEl.innerHTML = `<div class="live-status" style="margin-top:8px;"><span class="spinner"></span>${modo === "tempo_real" ? "Consultando sinal/status ao vivo direto na OLT (1 ONU)..." : "Carregando histórico 24h do banco SmartOLT..."}</div>`;
    try {
      const resp = await fetch(`/api/rapido/smartolt?modo=${encodeURIComponent(modo)}&external_id=${encodeURIComponent(externalId)}`);
      const d = await resp.json();
      if (!d.ok) throw new Error(d.erro || "Falha ao consultar ONU");
      if (modo === "historico") {
        const s = d.summary || {};
        const sec = s.seconds || {};
        const fmtMin = (v) => `${Math.round(Number(v || 0) / 60)} min`;
        destinoEl.innerHTML = `
          <div style="margin-top:10px;padding:10px;border-radius:8px;border:1px solid var(--border);background:var(--surface-subtle);font-size:12.5px;">
            <strong>Histórico (${esc(d.from || "24h")} → ${esc(d.to || "agora")}) — <span class="mono">${esc(externalId)}</span></strong>
            <div style="margin-top:4px;">Online: <strong>${esc(s.online_percent ?? "-")}%</strong> · Interrupções: <strong>${esc(s.interruptions ?? 0)}</strong> · LOS: ${fmtMin(sec.los)} · Energia: ${fmtMin(sec.power_fail)} · Offline: ${fmtMin(sec.offline)}</div>
          </div>`;
        return;
      }
      const st = d.status_ao_vivo || {};
      const sig = d.sinal_ao_vivo || {};
      destinoEl.innerHTML = `
        <div style="margin-top:10px;padding:10px;border-radius:8px;border:1px solid var(--border);background:var(--surface-subtle);font-size:12.5px;">
          <strong>Leitura ao vivo (cache 60s) — <span class="mono">${esc(externalId)}</span></strong>
          <div style="margin-top:4px;">Status: <span class="badge ${String(st.onu_status || "").toLowerCase() === "online" ? "badge-ok" : "badge-danger"}">${esc(st.onu_status || "-")}</span> · Última mudança: <span class="mono">${esc(st.last_status_change || "-")}</span> · Sinal: <strong>${esc(sig.onu_signal || "-")}</strong> (<span class="mono">${esc(sig.onu_signal_1310 || "-")} / ${esc(sig.onu_signal_1490 || "-")}</span>)</div>
        </div>`;
    } catch (err) {
      destinoEl.innerHTML = `<div class="error-banner" style="margin-top:8px;">${esc(err.message)}</div>`;
    }
  }

  async function executarQuickSmartOlt(modo = "resumo") {
    const termo = (document.getElementById("q-so-termo")?.value || "").trim();
    const nivel = document.getElementById("q-so-nivel")?.value || "critical";
    if (modo === "buscar" && !termo) {
      el.quickPanelBody.innerHTML = `<div class="live-status" style="color:var(--text-muted);">Informe o serial (SN), nome/login ou external_id para buscar no SmartOLT.</div>`;
      return;
    }
    el.quickPanelBody.innerHTML = `<div class="live-status"><span class="spinner"></span>Consultando SmartOLT (${esc(modo)})...</div>`;
    try {
      const qs = new URLSearchParams({ modo });
      if (termo) qs.set(modo === "buscar" ? "termo" : "olt", termo);
      if (modo === "sinal_baixo") qs.set("nivel", nivel);
      const resp = await fetch(`/api/rapido/smartolt?${qs.toString()}`);
      const d = await resp.json();
      if (!d.ok) throw new Error(d.erro || "Falha ao consultar SmartOLT");

      state.quickPromptContext = `Analise os dados do SmartOLT (aba=${modo}${termo ? `, filtro=${termo}` : ""}) e destaque os principais pontos de atenção operacional para o NOC.`;
      const avisos = [];
      if ((d.olts_assinatura_vencida || []).length) {
        avisos.push(`OLTs com assinatura vencida: ${d.olts_assinatura_vencida.join(", ")}`);
      }
      if ((d.expired_olts || []).length) {
        avisos.push(`OLTs omitidas por assinatura vencida: ${d.expired_olts.map((x) => x.olt_name || x.olt_id).join(", ")}`);
      }
      const banner = renderBannerCotaSmartOlt(d.cota, d.meta, avisos);

      if (modo === "resumo") {
        const out = d.outages || {};
        const pons = out.pons || [];
        const pc = out.por_causa || {};
        const losTot = Number((pc.los || {}).pons ?? 0);
        const losParc = Number((pc.partial_los || {}).pons ?? 0);
        const pwrTot = Number((pc.power || {}).pons ?? 0);
        const badgeCausa = (c) => (c === "los" ? "badge-danger" : "badge-warn");
        const labelCausa = (c) => String(c || "").replace(/_/g, " ").toUpperCase();
        const outRows = pons
          .map(
            (p) => `<tr>
              <td><span class="badge ${badgeCausa(p.causa)}">${esc(labelCausa(p.causa))}</span></td>
              <td class="mono">${esc(p.olt_name)}</td>
              <td class="mono">PON ${esc(p.pon)}</td>
              <td>${esc(p.zona || p.descricao || "-")}</td>
              <td class="mono">${esc(p.los)} LOS / ${esc(p.power_fail)} PWR / ${esc(p.offline)} OFF</td>
              <td class="mono">${esc(p.odb_count || 0)}${p.odb_names ? ` (${esc(p.odb_names.slice(0, 42))})` : ""}</td>
              <td class="mono">${esc(p.desde || "-")}</td>
            </tr>`
          )
          .join("");
        const oltRows = (d.olts || [])
          .map((o) => {
            const pwr = o.power_state === "on_battery"
              ? `<span class="badge badge-danger">Bateria</span>`
              : o.power_state === "normal"
                ? `<span class="badge badge-ok">Normal</span>`
                : "-";
            return `<tr>
              <td class="mono">${esc(o.name)}${o.subscription_expired ? ' <span class="badge badge-warn">Vencida</span>' : ""}</td>
              <td>${esc(o.hardware || "-")}</td>
              <td class="mono">${esc(o.uptime || "-")}</td>
              <td class="mono">${esc(o.env_temp || "-")}</td>
              <td class="mono">${o.voltage != null ? `${esc(o.voltage)} V` : "-"}</td>
              <td>${pwr}</td>
            </tr>`;
          })
          .join("");
        const staleNota = Number(out.stale_pons_mais_7d || 0) > 0
          ? ` <span style="font-size:12px;color:var(--text-muted);">(+${esc(out.stale_pons_mais_7d)} PONs caídas há &gt;7 dias separadas)</span>`
          : "";
        el.quickPanelBody.innerHTML = `${banner}
          <div class="kpi-row">
            <div class="kpi-card"><span class="kpi-label">OLTs</span><span class="kpi-val">${esc(d.total_olts)}</span></div>
            <div class="kpi-card"><span class="kpi-label">PONs em queda</span><span class="kpi-val" style="color:${out.total_pons_outage ? "var(--danger)" : "var(--ok)"};">${esc(out.total_pons_outage ?? 0)}</span></div>
            <div class="kpi-card"><span class="kpi-label">LOS / Parcial / Energia</span><span class="kpi-val" style="font-size:15px;">${esc(losTot)} / ${esc(losParc)} / ${esc(pwrTot)}</span></div>
            <div class="kpi-card"><span class="kpi-label">OLTs em bateria</span><span class="kpi-val" style="color:${(d.olts_em_bateria || []).length ? "var(--danger)" : "var(--ok)"};">${esc((d.olts_em_bateria || []).length)}</span></div>
          </div>
          <h4 style="margin:8px 0 6px;font-size:13px;">Quedas ativas de PON${staleNota}</h4>
          <div class="table-wrap"><table class="noc-table">
            <thead><tr><th>Causa</th><th>OLT</th><th>PON</th><th>Zona / Desc.</th><th>Afetadas</th><th>CTOs / ODBs</th><th>Desde</th></tr></thead>
            <tbody>${outRows || '<tr><td colspan="7" style="color:var(--ok);font-weight:600;">Nenhuma queda ativa de PON no SmartOLT.</td></tr>'}</tbody>
          </table></div>
          <h4 style="margin:12px 0 6px;font-size:13px;">Saúde das OLTs (uptime, temperatura e energia)</h4>
          <div class="table-wrap"><table class="noc-table">
            <thead><tr><th>OLT</th><th>Modelo</th><th>Uptime</th><th>Temp.</th><th>Tensão</th><th>Energia</th></tr></thead>
            <tbody>${oltRows || '<tr><td colspan="6">Nenhuma OLT encontrada para o filtro.</td></tr>'}</tbody>
          </table></div>`;
        return;
      }

      if (modo === "nao_configuradas") {
        const rows = (d.onus || [])
          .map(
            (u) => `<tr>
              <td class="mono">${esc(u.olt_name || u.olt_id)}</td>
              <td class="mono">${esc(u.pon_type || "gpon").toUpperCase()} ${esc(u.board)}/${esc(u.port)}</td>
              <td class="mono">${esc(u.sn || "-")}</td>
              <td>${esc(u.onu_type_name || "-")}</td>
              <td>${esc(u.pon_description || "-")}</td>
            </tr>`
          )
          .join("");
        el.quickPanelBody.innerHTML = `${banner}
          <div class="kpi-row">
            <div class="kpi-card"><span class="kpi-label">Aguardando autorização</span><span class="kpi-val">${esc(d.total ?? 0)}</span></div>
          </div>
          <div class="table-wrap"><table class="noc-table">
            <thead><tr><th>OLT</th><th>PON</th><th>Serial (SN)</th><th>Modelo</th><th>Descrição PON</th></tr></thead>
            <tbody>${rows || '<tr><td colspan="5">Nenhuma ONU não configurada pendente.</td></tr>'}</tbody>
          </table></div>`;
        return;
      }

      // sinal_baixo, offline ou buscar
      const isBuscar = modo === "buscar";
      const rows = (d.onus || [])
        .map((o) => {
          const stLow = String(o.status || "").toLowerCase();
          const stCls = stLow === "online" ? "badge-ok" : stLow === "los" ? "badge-danger" : "badge-warn";
          const acoes = isBuscar && o.external_id
            ? `<td>
                <button class="btn-secondary btn-sm" data-so-act="historico" data-so-eid="${esc(o.external_id)}" type="button" style="padding:3px 7px;font-size:11px;">Hist. 24h</button>
                <button class="btn-secondary btn-sm" data-so-act="tempo_real" data-so-eid="${esc(o.external_id)}" type="button" style="padding:3px 7px;font-size:11px;">Ao vivo</button>
              </td>`
            : "";
          return `<tr>
            <td class="mono">${esc(o.olt || o.olt_id || "-")}</td>
            <td class="mono">${esc(o.pon || "-")}/${esc(o.onu ?? "-")}</td>
            <td class="mono">${esc(o.sn || "-")}</td>
            <td>${esc(o.nome || o.username || "-")}</td>
            <td class="mono">${esc(o.odb || "-")}</td>
            <td><span class="badge ${stCls}">${esc(o.status || "-")}</span></td>
            <td class="mono">${esc(o.signal_1310 || "-")}${o.signal ? ` (${esc(o.signal)})` : ""}</td>
            ${acoes}
          </tr>`;
        })
        .join("");
      const colSpan = isBuscar ? 8 : 7;
      const campoInfo = isBuscar && d.campo_encontrado
        ? `<div class="kpi-card"><span class="kpi-label">Encontrado por</span><span class="kpi-val" style="font-size:15px;">${esc(d.campo_encontrado)}</span></div>`
        : "";
      el.quickPanelBody.innerHTML = `${banner}
        <div class="kpi-row">
          <div class="kpi-card"><span class="kpi-label">Total encontrado (paginado)</span><span class="kpi-val">${esc(d.total_items ?? (d.onus || []).length)}</span></div>
          <div class="kpi-card"><span class="kpi-label">Exibindo</span><span class="kpi-val">${esc((d.onus || []).length)}</span></div>
          ${campoInfo}
        </div>
        <div class="table-wrap"><table class="noc-table">
          <thead><tr><th>OLT</th><th>PON/ONU</th><th>Serial</th><th>Nome / Login</th><th>CTO / ODB</th><th>Status</th><th>Sinal (1310)</th>${isBuscar ? "<th>Ações (1 ONU)</th>" : ""}</tr></thead>
          <tbody>${rows || `<tr><td colspan="${colSpan}">Nenhuma ONU encontrada para o filtro informado.</td></tr>`}</tbody>
        </table></div>
        <div id="q-so-onu-detalhe"></div>`;

      if (isBuscar) {
        const detEl = document.getElementById("q-so-onu-detalhe");
        el.quickPanelBody.querySelectorAll("[data-so-act]").forEach((btn) => {
          btn.onclick = () => carregarDetalheOnuSmartOlt(btn.dataset.soAct, btn.dataset.soEid, detEl);
        });
      }
    } catch (err) {
      el.quickPanelBody.innerHTML = `<div class="error-banner">${esc(err.message)}</div>`;
    }
  }

  /* ---------------------------------------------------------------------- */
  /* Relatórios de Plantão (0 tokens de IA — Diurno 08h–18h / Noturno 18h–08h) */
  /* ---------------------------------------------------------------------- */

  const plantaoState = {
    lista: [],
    filtroTipo: "todos",
    filtroTexto: "",
    ativo: null,
    mostrarCompleto: false,
  };

  function fmtBytes(bytes) {
    const n = Number(bytes || 0);
    if (n >= 1048576) return `${(n / 1048576).toFixed(1)} MB`;
    if (n >= 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${n} B`;
  }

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
  definirModelo(state.modelo);
  carregarConfig();
  carregarConversas();
  carregarResumoConsumoBarra();
})();
