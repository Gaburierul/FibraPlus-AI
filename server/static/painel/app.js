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

    if (modo === "plantao") {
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
        <input class="quick-input" id="q-ixc-termo" placeholder="Ex.: login_cliente, ZTEG..., 100.80.x.x ou #12345" />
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
      state.quickPromptContext = "Verifique a saúde geral do NOC, conectividade das APIs e os últimos envios do webhook.";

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
      state.quickPromptContext = `Faça uma investigação completa para o cliente/termo '${termo}' cruzando o IXC (Radius, radacct, fibra, contrato e O.S.) com o Zabbix.`;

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

      el.quickPanelBody.innerHTML = `
        <div style="margin-bottom:10px;display:flex;align-items:center;gap:10px;flex-wrap:wrap;">
          <span class="badge ${cls}">${esc(d.status_operacional)}</span>
          <strong>${esc(d.resumo || "")}</strong>
        </div>
        ${loginsHtml ? `<div class="table-wrap"><table class="noc-table"><thead><tr><th>Login</th><th>Radius</th><th>IP</th><th>MAC</th><th>Última queda</th></tr></thead><tbody>${loginsHtml}</tbody></table></div>` : ""}
        ${fibraHtml ? `<div class="table-wrap"><table class="noc-table"><thead><tr><th>ONU / Serial</th><th>PON</th><th>RX</th><th>TX</th><th>Causa última queda</th></tr></thead><tbody>${fibraHtml}</tbody></table></div>` : ""}
        ${radHtml ? `<div class="table-wrap"><table class="noc-table"><thead><tr><th>Usuário (radacct)</th><th>IP</th><th>Início</th><th>Fim</th><th>Motivo desconexão</th></tr></thead><tbody>${radHtml}</tbody></table></div>` : ""}`;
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
      state.quickPromptContext = `Analise a saúde da OLT ${d.host}: verifique PONs com mais LOSS ou DyingGasp, uplinks da OLT e cruze uma amostra de clientes afetados no IXC.`;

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

      el.quickPanelBody.innerHTML = `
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
    card.addEventListener("click", () => enviarPergunta(card.dataset.prompt));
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
