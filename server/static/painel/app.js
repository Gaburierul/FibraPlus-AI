/* Painel de Investigação NOC (Vanilla JS, zero build) */
(function () {
  "use strict";

  const state = {
    conversaId: null,
    modelo: "",
    modelos: [],
    conversas: [],
    streaming: false,
    viewerAbortCtrl: null,
    bgPollTimer: null,
    quickMode: null,
    quickPromptContext: "",
    auth: {
      habilitada: true,
      autenticado: false,
      usuario: "",
      papel: "user",
      permissoes: {},
    },
  };

  const el = {
    authOverlay: document.getElementById("auth-overlay"),
    formLogin: document.getElementById("form-login"),
    authUsuario: document.getElementById("auth-usuario"),
    authSenha: document.getElementById("auth-senha"),
    authErro: document.getElementById("auth-erro"),
    btnAuthEntrar: document.getElementById("btn-auth-entrar"),
    userSessionBar: document.getElementById("user-session-bar"),
    userSessionName: document.getElementById("user-session-name"),
    userRolePill: document.getElementById("user-role-pill"),
    btnTrocarSenha: document.getElementById("btn-trocar-senha"),
    btnLogout: document.getElementById("btn-logout"),
    senhaModal: document.getElementById("senha-modal"),
    formAlterarSenha: document.getElementById("form-alterar-senha"),
    senhaAtual: document.getElementById("senha-atual"),
    senhaNova: document.getElementById("senha-nova"),
    senhaConfirma: document.getElementById("senha-confirma"),
    senhaModalErro: document.getElementById("senha-modal-erro"),
    senhaModalOk: document.getElementById("senha-modal-ok"),
    btnFecharSenhaModal: document.getElementById("btn-fechar-senha-modal"),
    btnSalvarSenha: document.getElementById("btn-salvar-senha"),
    emptySubtitle: document.getElementById("empty-subtitle"),
    emptyKicker: document.getElementById("empty-kicker"),
    brandTitle: document.getElementById("brand-title"),
    brandSub: document.getElementById("brand-sub"),
    authTitle: document.getElementById("auth-title"),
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
  const { abrirGestaoUsuarios } = window.NocPainel.createUsuarios({
    el,
    esc,
    fmtDataCurta,
  });
  let abrirQuickPanelRef = null;
  const { abrirFeedAlertas, fecharFeedAlertas } = window.NocPainel.createAlertasFeed({
    el,
    esc,
    fmtDataCurta,
    podeConfigurarFiltros: () => Boolean(state.auth && state.auth.permissoes && state.auth.permissoes.filtros_telegram),
    abrirFiltros: () => abrirQuickPanelRef && abrirQuickPanelRef("filtros"),
    investigarPrompt: (promptTexto) => {
      fecharQuickPanel();
      novaVerificacao();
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
      abrirGestaoUsuarios,
    });
  abrirQuickPanelRef = abrirQuickPanel;

  function scrollToBottom() {
    el.chatFeed.scrollTop = el.chatFeed.scrollHeight;
  }

  function gerarTituloPreview(texto) {
    const limpo = String(texto || "").replace(/\s+/g, " ").trim().replace(/^[.?!;:\s]+|[.?!;:\s]+$/g, "");
    if (!limpo) return "Verificação NOC";
    if (limpo.length <= 58) return limpo;
    const recorte = limpo.slice(0, 58);
    const ultEsp = recorte.lastIndexOf(" ");
    return (ultEsp > 20 ? recorte.slice(0, ultEsp) : recorte) + "…";
  }

  function salvarConversaAtivaStorage(id) {
    try {
      if (id) {
        localStorage.setItem("noc_last_conversa_id", id);
        if (window.location.hash !== `#chat=${encodeURIComponent(id)}`) {
          window.history.replaceState(null, "", `#chat=${encodeURIComponent(id)}`);
        }
      } else {
        localStorage.removeItem("noc_last_conversa_id");
        if (window.location.hash) {
          window.history.replaceState(null, "", window.location.pathname + window.location.search);
        }
      }
    } catch (_) {
      // Ignora restrições de storage/history
    }
  }

  function obterConversaSalvaInicial() {
    const hash = String(window.location.hash || "");
    const m = hash.match(/^#chat=([a-zA-Z0-9_-]+)$/);
    if (m) return decodeURIComponent(m[1]);
    try {
      return localStorage.getItem("noc_last_conversa_id") || "";
    } catch (_) {
      return "";
    }
  }

  function desanexarStreamVisual() {
    if (state.viewerAbortCtrl) {
      state.viewerAbortCtrl.abort();
      state.viewerAbortCtrl = null;
    }
  }

  function pararPollBackground() {
    if (state.bgPollTimer) {
      clearInterval(state.bgPollTimer);
      state.bgPollTimer = null;
    }
  }

  function atualizarEstadoPollBackground() {
    const temAtiva = (state.conversas || []).some((c) => Boolean(c.em_andamento));
    if (!temAtiva) {
      pararPollBackground();
      return;
    }
    if (!state.bgPollTimer) {
      state.bgPollTimer = setInterval(async () => {
        if (!state.auth.autenticado || document.hidden) return;
        await carregarConversas(el.buscaConversas ? el.buscaConversas.value : "");
      }, 4000);
    }
  }

  /* ---------------------------------------------------------------------- */
  /* Autenticação e Permissões (User vs Admin)                              */
  /* ---------------------------------------------------------------------- */

  function ehAdmin() {
    return Boolean(state.auth && state.auth.papel === "admin");
  }

  function temPermissao(chave) {
    return Boolean(state.auth && state.auth.permissoes && state.auth.permissoes[chave]);
  }

  function exibirTelaLogin(mensagemErro = "") {
    desanexarStreamVisual();
    pararPollBackground();
    fecharQuickPanel();
    state.auth.autenticado = false;
    document.body.classList.add("auth-locked");
    if (el.authOverlay) el.authOverlay.classList.remove("hidden");
    if (el.authErro) {
      el.authErro.textContent = mensagemErro || "";
      el.authErro.classList.toggle("hidden", !mensagemErro);
    }
    if (el.authSenha) el.authSenha.value = "";
    if (el.authUsuario) {
      el.authUsuario.focus();
      el.authUsuario.select();
    }
  }

  function ocultarTelaLogin() {
    document.body.classList.remove("auth-locked");
    if (el.authOverlay) el.authOverlay.classList.add("hidden");
    if (el.authErro) {
      el.authErro.textContent = "";
      el.authErro.classList.add("hidden");
    }
  }

  function aplicarMarca(marca) {
    if (!marca || typeof marca !== "object") return;
    const nome = String(marca.nome || "AI NOC").trim() || "AI NOC";
    const sub = String(marca.subtitulo || "Operação · Somente leitura").trim();
    const sigla = String(marca.monograma || "AN").trim().slice(0, 2).toUpperCase();
    document.title = `${nome} — Painel de Investigação`;
    if (el.brandTitle) el.brandTitle.textContent = nome;
    if (el.brandSub) el.brandSub.textContent = sub;
    if (el.authTitle) el.authTitle.textContent = nome;
    if (el.emptyKicker) el.emptyKicker.textContent = `${nome.toUpperCase()} · INVESTIGAÇÃO OPERACIONAL`;
    document.querySelectorAll("[data-brand-monogram]").forEach((node) => {
      node.textContent = sigla;
    });
  }

  function aplicarPermissoesInterface() {
    const admin = ehAdmin();
    document.querySelectorAll('[data-admin-only="true"]').forEach((node) => {
      node.classList.toggle("hidden", !admin);
    });
    const abaSalva = localStorage.getItem("noc_quick_tab") || "noc";
    definirAbaRapida(!admin && abaSalva === "sistema" ? "noc" : abaSalva);
    if (el.emptySubtitle) {
      el.emptySubtitle.textContent = admin
        ? "Cruze Zabbix, IXC, Ravicor, SmartOLT e a base topológica em linguagem natural ou abra uma consulta direta pela barra lateral."
        : "Cruze Zabbix, IXC, Ravicor e SmartOLT em linguagem natural ou abra uma consulta direta pela barra lateral.";
    }
    if (el.userSessionBar) {
      const mostrarBarra = Boolean(state.auth.autenticado);
      el.userSessionBar.classList.toggle("hidden", !mostrarBarra);
      if (el.userSessionName) el.userSessionName.textContent = state.auth.usuario || "-";
      if (el.userRolePill) {
        el.userRolePill.textContent = admin ? "Admin" : "Suporte";
        el.userRolePill.classList.toggle("admin", admin);
      }
      if (el.btnLogout) {
        el.btnLogout.classList.toggle("hidden", !state.auth.habilitada);
      }
      if (el.btnTrocarSenha) {
        el.btnTrocarSenha.classList.toggle("hidden", !state.auth.habilitada);
      }
    }
  }

  async function inicializarSessao() {
    try {
      const resp = await fetch("/api/auth/me");
      if (!resp.ok) {
        exibirTelaLogin("Não foi possível verificar a sessão.");
        return;
      }
      const dados = await resp.json();
      if (dados.marca) aplicarMarca(dados.marca);
      state.auth = {
        habilitada: Boolean(dados.auth_habilitada),
        autenticado: Boolean(dados.autenticado),
        usuario: dados.usuario || "",
        papel: dados.papel || "user",
        permissoes: dados.permissoes || {},
      };
      if (!state.auth.autenticado) {
        exibirTelaLogin();
        return;
      }
      ocultarTelaLogin();
      aplicarPermissoesInterface();
      await carregarConfig();
      await carregarConversas();
      await restaurarConversaInicial();
      if (temPermissao("consumo")) {
        carregarResumoConsumoBarra();
      }
    } catch (_) {
      exibirTelaLogin("Falha de conexão com o servidor do painel.");
    }
  }

  async function realizarLogout() {
    try {
      await fetch("/api/auth/logout", { method: "POST" });
    } catch (_) {
      // ignora erro de rede ao limpar sessão local
    }
    state.conversaId = null;
    salvarConversaAtivaStorage(null);
    state.conversas = [];
    state.modelos = [];
    state.modelo = "";
    el.listaConversas.innerHTML = "";
    el.historyCount.textContent = "0";
    el.messagesContainer.innerHTML = "";
    el.emptyState.classList.remove("hidden");
    el.tituloAtivo.textContent = "Nova verificação";
    if (el.modelSwitch) el.modelSwitch.innerHTML = "";
    if (el.statusIntegracoes) el.statusIntegracoes.innerHTML = "";
    exibirTelaLogin();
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
    const bloqueada = tabId === "sistema" && !ehAdmin();
    const existe = !bloqueada && Array.from(botoes).some((b) => b.dataset.qtab === tabId);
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
        const hintBruto = (m.hint || "").trim();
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
    let alvo = modelId;
    if (Array.isArray(state.modelos) && state.modelos.length && !state.modelos.some((m) => m.id === alvo)) {
      alvo = state.modelos[0].id;
    }
    state.modelo = alvo;
    document.querySelectorAll(".model-opt").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.model === alvo);
    });
    const info = (state.modelos || []).find((m) => m.id === alvo);
    const perfil = info
      ? `${info.rotulo || info.nome} (${info.perfil || "ativo"})`
      : alvo.includes("neon")
        ? "Neon (raciocínio profundo)"
        : `${nomeModeloCurto(alvo)} (investigação unificada)`;
    el.composerMeta.textContent = `Modelo ativo: ${perfil}`;
  }

  /* ---------------------------------------------------------------------- */
  /* API de Configuração & Conversas                                        */
  /* ---------------------------------------------------------------------- */

  async function carregarConfig() {
    try {
      const resp = await fetch("/api/config");
      if (resp.status === 401) {
        exibirTelaLogin("Sessão expirada. Faça login novamente.");
        return;
      }
      if (!resp.ok) return;
      const cfg = await resp.json();
      if (cfg.marca) aplicarMarca(cfg.marca);
      if (cfg.papel) {
        state.auth.papel = cfg.papel;
        state.auth.usuario = cfg.usuario || state.auth.usuario;
        state.auth.permissoes = cfg.permissoes || state.auth.permissoes;
        state.auth.habilitada = cfg.auth_habilitada !== undefined ? Boolean(cfg.auth_habilitada) : state.auth.habilitada;
        aplicarPermissoesInterface();
      }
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
      ];
      if (ehAdmin() && "topologia" in integ) nomes.push(["topologia", "Topologia"]);
      nomes.push(integ.nvidia || !ehAdmin() ? ["nvidia", "NVIDIA"] : ["gemini", "Gemini"]);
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
    if (resp.status === 401) {
      exibirTelaLogin("Sessão expirada. Faça login novamente.");
      return;
    }
    if (!resp.ok) return;
    const data = await resp.json();
    state.conversas = data.conversas || [];
    el.historyCount.textContent = String(state.conversas.length);
    renderListaConversas();
    atualizarEstadoPollBackground();
  }

  async function restaurarConversaInicial() {
    const alvo = obterConversaSalvaInicial();
    if (!alvo) return;
    if ((state.conversas || []).some((c) => c.id === alvo)) {
      await abrirConversa(alvo);
    } else {
      salvarConversaAtivaStorage(null);
    }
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
      <li class="conv-item ${c.id === state.conversaId ? "active" : ""} ${c.em_andamento ? "running" : ""}" data-id="${esc(c.id)}">
        <div class="conv-info">
          <span class="conv-title" title="${esc(c.titulo)}">${esc(c.titulo)}</span>
          <span class="conv-meta">
            ${c.em_andamento ? `<span class="conv-running-pill"><span class="conv-running-dot"></span>Processando</span>` : `<span>${esc(nomeModeloCurto(c.modelo))}</span><span>·</span><span>${esc(fmtDataCurta(c.atualizada_em))}</span>`}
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

  async function abrirConversa(conversaId, { semReattach = false } = {}) {
    desanexarStreamVisual();
    state.conversaId = conversaId;
    const resp = await fetch(`/api/conversas/${encodeURIComponent(conversaId)}`);
    if (resp.status === 401) {
      exibirTelaLogin("Sessão expirada. Faça login novamente.");
      return;
    }
    if (!resp.ok) return;
    const conv = await resp.json();
    if (state.conversaId !== conversaId) return;
    state.conversaId = conv.id;
    salvarConversaAtivaStorage(conv.id);
    el.tituloAtivo.textContent = conv.titulo || "Verificação NOC";
    if (conv.modelo) definirModelo(conv.modelo);
    renderMensagens(conv.mensagens || []);
    fecharQuickPanel();
    renderListaConversas();
    fecharSidebarMobile();

    const exec = conv.execucao_ativa || null;
    if (exec && exec.status === "executando" && !semReattach) {
      await reconectarStreamConversa(conv.id, exec);
    } else {
      state.streaming = false;
      el.btnEnviar.disabled = false;
      el.btnCancelar.classList.add("hidden");
      if (exec && exec.status === "erro" && exec.erro) {
        const cardErr = criarCardLiveAssistente(exec.modelo || state.modelo, "");
        cardErr.querySelector(".live-status").classList.add("hidden");
        cardErr.querySelector(".md-body").innerHTML =
          `<div class="error-banner">${esc(exec.erro)}</div>`;
        el.messagesContainer.appendChild(cardErr);
        scrollToBottom();
      }
    }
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
    if (state.streaming || !temPermissao("modelos_pagos")) return;
    definirModelo("gemini-4-neon");
    enviarPergunta(
      "Aprofunde a análise anterior com o Neon: verifique métricas atuais e séries temporais dos equipamentos críticos ou pendentes, avalie correlações técnicas reais (enlaces, PONs ou IXC quando aplicável) e consolide o diagnóstico completo."
    );
  }

  function novaVerificacao() {
    desanexarStreamVisual();
    state.conversaId = null;
    state.streaming = false;
    salvarConversaAtivaStorage(null);
    el.btnEnviar.disabled = false;
    el.btnCancelar.classList.add("hidden");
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
    const podeNeon = temPermissao("modelos_pagos");
    const ehHydrogen = podeNeon && msg.papel === "assistant" && !(msg.modelo || "").includes("neon");
    const deepBtn = ehHydrogen
      ? `<button class="btn-copy-md btn-deep-neon" type="button" title="Reanalisar e aprofundar com Gemini 4 Neon">Aprofundar com Neon</button>`
      : "";
    const copyBtn = msg.papel === "assistant"
      ? `<button class="btn-copy-md btn-copy-only" type="button">Copiar</button>`
      : "";
    const ferrHtml = msg.papel === "assistant" ? criarHtmlFerramentas(msg.ferramentas, false) : "";
    const tok = msg.tokens || {};
    const custo = temPermissao("consumo") ? (msg.custo_estimado || null) : null;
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

  function criarCardLiveAssistente(modeloId, statusInicial = "Iniciando investigação...") {
    const card = document.createElement("article");
    card.className = "msg-card assistant";
    card.innerHTML = `
      <div class="msg-header">
        <div class="msg-author">
          <span>Verificação NOC</span>
          <span class="model-chip">${esc(nomeModeloCurto(modeloId || state.modelo))}</span>
        </div>
        <div class="msg-actions">
          <button class="btn-copy-md btn-deep-neon hidden" type="button" title="Reanalisar e aprofundar com Gemini 4 Neon">Aprofundar com Neon</button>
          <button class="btn-copy-md btn-copy-only hidden" type="button">Copiar</button>
        </div>
      </div>
      <div class="live-status"><span class="spinner"></span><span class="live-status-text">${esc(statusInicial)}</span></div>
      <div class="live-tools-slot"></div>
      <details class="thought-box hidden"><summary>Resumo do raciocínio</summary><div class="thought-content"></div></details>
      <div class="md-body"></div>
      <div class="msg-footer hidden"></div>
    `;
    return card;
  }

  /**
   * Atualiza o estado local de execução de uma conversa na lista lateral,
   * promovendo-a ao topo (espelhando ORDER BY atualizada_em DESC do SQLite).
   */
  function marcarConversaEmAndamentoLocal(conversaId, emAndamento, novoTitulo = null) {
    const lista = state.conversas || [];
    const idx = lista.findIndex((c) => c.id === conversaId);
    if (idx !== -1) {
      const item = lista[idx];
      item.em_andamento = Boolean(emAndamento);
      if (novoTitulo) item.titulo = novoTitulo;
      item.atualizada_em = new Date().toISOString();
      if (idx > 0) {
        lista.splice(idx, 1);
        lista.unshift(item);
      }
    }
    renderListaConversas();
    atualizarEstadoPollBackground();
  }

  /**
   * Consome eventos SSE de uma investigação (envio inicial ou reconexão via /stream)
   * garantindo isolamento visual: se o analista trocar de conversa durante o stream,
   * nunca sobrescreve cabeçalho/botões da nova conversa aberta.
   */
  async function consumirStreamNoCard(conversaAlvoId, resp, card, estadoInicial = null) {
    const statusEl = card.querySelector(".live-status");
    const statusTextEl = card.querySelector(".live-status-text");
    const toolsSlot = card.querySelector(".live-tools-slot");
    const thoughtBox = card.querySelector(".thought-box");
    const thoughtContent = card.querySelector(".thought-content");
    const mdBody = card.querySelector(".md-body");
    const footerEl = card.querySelector(".msg-footer");
    const deepBtn = card.querySelector(".btn-deep-neon");
    const copyBtn = card.querySelector(".btn-copy-only");

    let ferramentasAtivas = [];
    let textoAcumulado = "";
    let pensamentoAcumulado = "";
    let recarregarAposJaConcluido = false;

    const aplicarSnapshot = (snap) => {
      if (!snap) return;
      if (snap.modelo) {
        const chipEl = card.querySelector(".model-chip");
        if (chipEl) chipEl.textContent = nomeModeloCurto(snap.modelo);
      }
      if (snap.novo_titulo && state.conversaId === conversaAlvoId) {
        el.tituloAtivo.textContent = snap.novo_titulo;
      }
      if (Array.isArray(snap.ferramentas) && snap.ferramentas.length) {
        ferramentasAtivas = snap.ferramentas.map((f) => ({ ...f }));
        toolsSlot.innerHTML = criarHtmlFerramentas(ferramentasAtivas, true);
      }
      if (snap.pensamento) {
        pensamentoAcumulado = snap.pensamento;
        thoughtBox.classList.remove("hidden");
        thoughtContent.textContent = pensamentoAcumulado;
      }
      if (snap.texto) {
        textoAcumulado = snap.texto;
        statusEl.classList.add("hidden");
        mdBody.innerHTML = renderMarkdown(textoAcumulado);
      } else if (snap.status_texto) {
        statusTextEl.textContent = snap.status_texto;
      }
      if (state.conversaId === conversaAlvoId) scrollToBottom();
    };

    if (estadoInicial) aplicarSnapshot(estadoInicial);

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

          if (ev.tipo === "snapshot") {
            aplicarSnapshot(ev);
          } else if (ev.tipo === "ja_concluido") {
            recarregarAposJaConcluido = true;
          } else if (ev.tipo === "titulo" && ev.titulo) {
            marcarConversaEmAndamentoLocal(conversaAlvoId, true, ev.titulo);
            if (state.conversaId === conversaAlvoId) {
              el.tituloAtivo.textContent = ev.titulo;
            }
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
            if (state.conversaId === conversaAlvoId) scrollToBottom();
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
            if (state.conversaId === conversaAlvoId) scrollToBottom();
          } else if (ev.tipo === "texto") {
            textoAcumulado += ev.delta || "";
            statusEl.classList.add("hidden");
            mdBody.innerHTML = renderMarkdown(textoAcumulado);
            if (state.conversaId === conversaAlvoId) scrollToBottom();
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
              const custoSpan =
                temPermissao("consumo") && ev.custo_estimado && typeof ev.custo_estimado.brl === "number"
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
            if (deepBtn && temPermissao("modelos_pagos") && !(ev.modelo || state.modelo || "").includes("neon")) {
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
            marcarConversaEmAndamentoLocal(conversaAlvoId, false, ev.novo_titulo || null);
            if (state.conversaId === conversaAlvoId) atualizarBotaoExportar();
          } else if (ev.tipo === "cancelado") {
            statusEl.classList.add("hidden");
            if (ev.texto_completo) {
              textoAcumulado = ev.texto_completo;
              mdBody.innerHTML = renderMarkdown(textoAcumulado);
            } else {
              mdBody.innerHTML += `<p style="color:var(--text-muted);font-size:12.5px;"><em>Investigação interrompida pelo analista.</em></p>`;
            }
            marcarConversaEmAndamentoLocal(conversaAlvoId, false);
          } else if (ev.tipo === "erro") {
            statusEl.classList.add("hidden");
            mdBody.innerHTML = `<div class="error-banner">${esc(ev.mensagem || "Erro ao processar solicitação.")}</div>`;
            marcarConversaEmAndamentoLocal(conversaAlvoId, false);
          }
        }
      }
    }
    return { recarregarAposJaConcluido };
  }

  /**
   * Reconecta o navegador a uma investigação que já está em andamento em background
   * no servidor (GET /api/conversas/{id}/stream), hidratando o card com o snapshot atual.
   */
  async function reconectarStreamConversa(conversaAlvoId, snapshotInicial) {
    el.emptyState.classList.add("hidden");
    const card = criarCardLiveAssistente(
      (snapshotInicial && snapshotInicial.modelo) || state.modelo,
      (snapshotInicial && snapshotInicial.status_texto) || "Retomando investigação em andamento..."
    );
    el.messagesContainer.appendChild(card);
    scrollToBottom();

    const ctrl = new AbortController();
    state.viewerAbortCtrl = ctrl;
    state.streaming = true;
    el.btnEnviar.disabled = true;
    el.btnCancelar.classList.remove("hidden");

    try {
      const resp = await fetch(`/api/conversas/${encodeURIComponent(conversaAlvoId)}/stream`, {
        signal: ctrl.signal,
      });
      if (resp.status === 401) {
        exibirTelaLogin("Sessão expirada. Faça login novamente.");
        return;
      }
      if (!resp.ok) {
        throw new Error(`Erro HTTP ${resp.status}`);
      }
      const res = await consumirStreamNoCard(conversaAlvoId, resp, card, snapshotInicial);
      if (res.recarregarAposJaConcluido && state.conversaId === conversaAlvoId) {
        await abrirConversa(conversaAlvoId, { semReattach: true });
        await carregarConversas(el.buscaConversas.value);
        return;
      }
    } catch (err) {
      if (err.name !== "AbortError" && state.conversaId === conversaAlvoId) {
        card.querySelector(".live-status").classList.add("hidden");
        card.querySelector(".md-body").innerHTML =
          `<div class="error-banner">${esc(err.message || "Falha ao reconectar à investigação.")}</div>`;
      }
    } finally {
      if (state.viewerAbortCtrl === ctrl) {
        state.viewerAbortCtrl = null;
      }
      if (state.conversaId === conversaAlvoId) {
        state.streaming = false;
        el.btnEnviar.disabled = false;
        el.btnCancelar.classList.add("hidden");
        scrollToBottom();
      }
      await carregarConversas(el.buscaConversas.value);
      if (temPermissao("consumo")) carregarResumoConsumoBarra();
    }
  }

  async function enviarPergunta(textoBruto) {
    const pergunta = (textoBruto || "").trim();
    if (!pergunta || state.streaming) return;

    fecharQuickPanel();
    el.emptyState.classList.add("hidden");

    // Cria e exibe a conversa imediatamente no histórico lateral antes de iniciar o stream
    if (!state.conversaId) {
      const tituloPrev = gerarTituloPreview(pergunta);
      const respCria = await fetch("/api/conversas", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ titulo: tituloPrev, modelo: state.modelo }),
      });
      if (respCria.status === 401) {
        exibirTelaLogin("Sessão expirada. Faça login novamente.");
        return;
      }
      if (!respCria.ok) return;
      const nova = await respCria.json();
      state.conversaId = nova.id;
      salvarConversaAtivaStorage(nova.id);
      el.tituloAtivo.textContent = nova.titulo || tituloPrev;
      state.conversas = [
        { ...nova, em_andamento: true },
        ...(state.conversas || []).filter((c) => c.id !== nova.id),
      ];
      el.historyCount.textContent = String(state.conversas.length);
      renderListaConversas();
      atualizarEstadoPollBackground();
    } else {
      marcarConversaEmAndamentoLocal(state.conversaId, true);
    }

    const conversaAlvoId = state.conversaId;

    // Exibe mensagem do analista
    el.messagesContainer.appendChild(
      criarCardMensagem({ papel: "user", conteudo: pergunta, criada_em: new Date().toISOString() })
    );

    const card = criarCardLiveAssistente(state.modelo, "Iniciando investigação...");
    el.messagesContainer.appendChild(card);
    scrollToBottom();

    const ctrl = new AbortController();
    state.viewerAbortCtrl = ctrl;
    state.streaming = true;
    el.btnEnviar.disabled = true;
    el.btnCancelar.classList.remove("hidden");
    el.inputMensagem.value = "";
    ajustarAlturaTextarea();

    try {
      const resp = await fetch(`/api/conversas/${encodeURIComponent(conversaAlvoId)}/mensagens`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ conteudo: pergunta, modelo: state.modelo }),
        signal: ctrl.signal,
      });

      if (resp.status === 401) {
        exibirTelaLogin("Sessão expirada. Faça login novamente.");
        return;
      }
      if (!resp.ok) {
        const errData = await resp.json().catch(() => ({}));
        throw new Error(errData.detail || `Erro HTTP ${resp.status}`);
      }

      await consumirStreamNoCard(conversaAlvoId, resp, card);
    } catch (err) {
      if (err.name !== "AbortError" && state.conversaId === conversaAlvoId) {
        card.querySelector(".live-status").classList.add("hidden");
        card.querySelector(".md-body").innerHTML =
          `<div class="error-banner">${esc(err.message || "Falha de comunicação com o painel local.")}</div>`;
      }
    } finally {
      if (state.viewerAbortCtrl === ctrl) {
        state.viewerAbortCtrl = null;
      }
      if (state.conversaId === conversaAlvoId) {
        state.streaming = false;
        el.btnEnviar.disabled = false;
        el.btnCancelar.classList.add("hidden");
        scrollToBottom();
      }
      await carregarConversas(el.buscaConversas.value);
      if (temPermissao("consumo")) carregarResumoConsumoBarra();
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
      novaVerificacao();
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

  el.btnCancelar.addEventListener("click", async () => {
    if (!state.conversaId) return;
    el.btnCancelar.disabled = true;
    try {
      await fetch(`/api/conversas/${encodeURIComponent(state.conversaId)}/cancelar`, {
        method: "POST",
      });
    } catch (_) {
      desanexarStreamVisual();
    } finally {
      el.btnCancelar.disabled = false;
    }
  });

  if (el.formLogin) {
    el.formLogin.addEventListener("submit", async (e) => {
      e.preventDefault();
      const usuario = (el.authUsuario ? el.authUsuario.value : "").trim();
      const senha = el.authSenha ? el.authSenha.value : "";
      if (!usuario || !senha) return;
      if (el.btnAuthEntrar) el.btnAuthEntrar.disabled = true;
      if (el.authErro) el.authErro.classList.add("hidden");
      try {
        const resp = await fetch("/api/auth/login", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ usuario, senha }),
        });
        const dados = await resp.json().catch(() => ({}));
        if (!resp.ok) {
          if (el.authErro) {
            el.authErro.textContent = dados.detail || "Usuário ou senha inválidos.";
            el.authErro.classList.remove("hidden");
          }
          if (el.authSenha) {
            el.authSenha.value = "";
            el.authSenha.focus();
          }
          return;
        }
        state.auth = {
          habilitada: true,
          autenticado: true,
          usuario: dados.usuario || usuario,
          papel: dados.papel || "user",
          permissoes: dados.permissoes || {},
        };
        ocultarTelaLogin();
        aplicarPermissoesInterface();
        await carregarConfig();
        await carregarConversas();
        await restaurarConversaInicial();
        if (temPermissao("consumo")) carregarResumoConsumoBarra();
      } catch (_) {
        if (el.authErro) {
          el.authErro.textContent = "Erro de conexão ao autenticar.";
          el.authErro.classList.remove("hidden");
        }
      } finally {
        if (el.btnAuthEntrar) el.btnAuthEntrar.disabled = false;
      }
    });
  }

  if (el.btnLogout) {
    el.btnLogout.addEventListener("click", realizarLogout);
  }

  function abrirModalSenha() {
    if (!el.senhaModal) return;
    if (el.senhaAtual) el.senhaAtual.value = "";
    if (el.senhaNova) el.senhaNova.value = "";
    if (el.senhaConfirma) el.senhaConfirma.value = "";
    if (el.senhaModalErro) el.senhaModalErro.classList.add("hidden");
    if (el.senhaModalOk) el.senhaModalOk.classList.add("hidden");
    el.senhaModal.classList.remove("hidden");
    if (el.senhaAtual) el.senhaAtual.focus();
  }

  function fecharModalSenha() {
    if (el.senhaModal) el.senhaModal.classList.add("hidden");
  }

  if (el.btnTrocarSenha) el.btnTrocarSenha.addEventListener("click", abrirModalSenha);
  if (el.btnFecharSenhaModal) el.btnFecharSenhaModal.addEventListener("click", fecharModalSenha);
  if (el.formAlterarSenha) {
    el.formAlterarSenha.addEventListener("submit", async (e) => {
      e.preventDefault();
      const atual = el.senhaAtual ? el.senhaAtual.value : "";
      const nova = el.senhaNova ? el.senhaNova.value : "";
      const conf = el.senhaConfirma ? el.senhaConfirma.value : "";
      if (el.senhaModalErro) el.senhaModalErro.classList.add("hidden");
      if (el.senhaModalOk) el.senhaModalOk.classList.add("hidden");
      if (nova !== conf) {
        if (el.senhaModalErro) {
          el.senhaModalErro.textContent = "A confirmação da nova senha não confere.";
          el.senhaModalErro.classList.remove("hidden");
        }
        return;
      }
      if (el.btnSalvarSenha) el.btnSalvarSenha.disabled = true;
      try {
        const resp = await fetch("/api/auth/alterar-senha", {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ senha_atual: atual, nova_senha: nova }),
        });
        const dados = await resp.json().catch(() => ({}));
        if (!resp.ok) {
          if (el.senhaModalErro) {
            el.senhaModalErro.textContent = dados.detail || "Não foi possível atualizar a senha.";
            el.senhaModalErro.classList.remove("hidden");
          }
          return;
        }
        if (el.senhaModalOk) {
          el.senhaModalOk.textContent = "Senha atualizada com sucesso.";
          el.senhaModalOk.classList.remove("hidden");
        }
        setTimeout(fecharModalSenha, 900);
      } finally {
        if (el.btnSalvarSenha) el.btnSalvarSenha.disabled = false;
      }
    });
  }

  // Ao retornar para a aba do navegador, sincroniza a barra lateral e recarrega a
  // conversa ativa caso ela tenha continuado em background ou concluído enquanto oculta.
  document.addEventListener("visibilitychange", async () => {
    if (document.hidden || !state.auth.autenticado) return;
    await carregarConversas(el.buscaConversas ? el.buscaConversas.value : "");
    if (state.conversaId && !state.streaming) {
      const alvo = (state.conversas || []).find((c) => c.id === state.conversaId);
      if (!alvo) return;
      const exibidas = el.messagesContainer ? el.messagesContainer.children.length : 0;
      if (alvo.em_andamento) {
        await abrirConversa(state.conversaId);
      } else if (Number(alvo.total_mensagens || 0) > exibidas) {
        await abrirConversa(state.conversaId, { semReattach: true });
      }
    }
  });

  // Boot
  definirPaleta(document.documentElement.getAttribute("data-palette") || localStorage.getItem("noc_palette") || "azul");
  definirAbaRapida(localStorage.getItem("noc_quick_tab") || "noc");
  inicializarSessao();
})();
