/* Painel de Investigação NOC (Vanilla JS, zero build) */
(function () {
  "use strict";

  const state = {
    conversaId: null,
    modelo: "",
    modelos: [],
    conversas: [],
    pastas: [],
    filtroPastaId: "",
    pastaEditandoId: null,
    pastaCorSelecionada: "azul",
    streaming: false,
    viewerAbortCtrl: null,
    bgPollTimer: null,
    quickMode: null,
    quickPromptContext: "",
    filtroCategoria: "",
    slashAberto: false,
    slashItens: [],
    slashIndice: 0,
    cmdAberto: false,
    cmdItens: [],
    cmdIndice: 0,
    anexosConfig: {
      habilitado: true,
      max_por_mensagem: 3,
      max_bytes: 10 * 1024 * 1024,
      extensoes_aceitas: [
        ".png", ".jpg", ".jpeg", ".webp",
        ".txt", ".log", ".cfg", ".conf", ".ini", ".csv", ".tsv", ".json", ".jsonl", ".md", ".yaml", ".yml",
        ".pdf", ".xlsx",
      ],
    },
    anexosPendentes: [],
    criacaoConversaPromise: null,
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
    btnImprimirPdf: document.getElementById("btn-imprimir-pdf"),
    btnRenomearConv: document.getElementById("btn-renomear-conv"),
    selectPastaConv: document.getElementById("select-pasta-conv"),
    selectCategoriaConv: document.getElementById("select-categoria-conv"),
    filtroCategoriaConv: document.getElementById("filtro-categoria-conv"),
    btnNovaPasta: document.getElementById("btn-nova-pasta"),
    formPastaInline: document.getElementById("form-pasta-inline"),
    inputNomePasta: document.getElementById("input-nome-pasta"),
    folderColorPicker: document.getElementById("folder-color-picker"),
    btnCancelarPasta: document.getElementById("btn-cancelar-pasta"),
    listaPastas: document.getElementById("lista-pastas"),
    slashMenu: document.getElementById("slash-menu"),
    btnCmdPalette: document.getElementById("btn-cmd-palette"),
    cmdPalette: document.getElementById("cmd-palette"),
    cmdInput: document.getElementById("cmd-input"),
    cmdList: document.getElementById("cmd-list"),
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
    inputAnexos: document.getElementById("input-anexos"),
    btnAnexar: document.getElementById("btn-anexar"),
    attachCount: document.getElementById("attach-count"),
    composerAnexos: document.getElementById("composer-anexos"),
    composerAnexoErro: document.getElementById("composer-anexo-erro"),
    composerMeta: document.getElementById("composer-meta"),
    btnEnviar: document.getElementById("btn-enviar"),
    btnCancelar: document.getElementById("btn-cancelar"),
    anexoLightbox: document.getElementById("anexo-lightbox"),
    lightboxTitle: document.getElementById("lightbox-title"),
    lightboxImg: document.getElementById("lightbox-img"),
    lightboxDownload: document.getElementById("lightbox-download"),
    btnFecharLightbox: document.getElementById("btn-fechar-lightbox"),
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


  const {
    esc,
    nomeModeloCurto,
    fmtBrl,
    fmtDataCurta,
    fmtBytes,
    slugArquivo,
    rotuloCategoria,
    extrairTabelaCsv,
    gerarResumoOs,
    renderMarkdown,
  } = window.NocPainel.utils;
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
    onSessaoAtualizada: (novoLogin) => {
      if (!novoLogin) return;
      state.auth.usuario = novoLogin;
      if (el.userSessionName) el.userSessionName.textContent = novoLogin;
      carregarPastas();
      carregarConversas(el.buscaConversas ? el.buscaConversas.value : "");
    },
  });
  const { abrirAuditoria } = window.NocPainel.createAuditoria({
    el,
    esc,
    fmtDataCurta,
    extrairTabelaCsv,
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
      abrirAuditoria,
      investigarNoChat: (promptTexto) => {
        if (!promptTexto) return;
        fecharQuickPanel();
        novaVerificacao();
        enviarPergunta(promptTexto);
      },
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
      await carregarPastas();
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
    limparAnexosPendentes({ removerNoServidor: false });
    salvarConversaAtivaStorage(null);
    state.conversas = [];
    state.pastas = [];
    state.filtroPastaId = "";
    state.modelos = [];
    state.modelo = "";
    el.listaConversas.innerHTML = "";
    if (el.listaPastas) el.listaPastas.innerHTML = "";
    if (el.selectPastaConv) el.selectPastaConv.classList.add("hidden");
    if (el.selectCategoriaConv) el.selectCategoriaConv.classList.add("hidden");
    if (el.btnRenomearConv) el.btnRenomearConv.classList.add("hidden");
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
      if (cfg.anexos && typeof cfg.anexos === "object") {
        state.anexosConfig = { ...state.anexosConfig, ...cfg.anexos };
        if (el.inputAnexos && Array.isArray(cfg.anexos.extensoes_aceitas)) {
          el.inputAnexos.setAttribute("accept", cfg.anexos.extensoes_aceitas.join(","));
        }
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

  /* ---------------------------------------------------------------------- */
  /* Pastas Personalizadas & Renomeação Livre de Chats                      */
  /* ---------------------------------------------------------------------- */

  const CORES_PASTA_HEX = {
    azul: "#0b65da",
    verde: "#047857",
    vermelho: "#be123c",
    ambar: "#c2410c",
    roxo: "#6d28d9",
    grafite: "#475569",
  };

  function corHexPasta(cor) {
    return CORES_PASTA_HEX[String(cor || "").toLowerCase()] || CORES_PASTA_HEX.azul;
  }

  function atualizarSelectPastas(pastaSelecionada = null) {
    if (!el.selectPastaConv) return;
    const valorAtual = pastaSelecionada !== null ? (pastaSelecionada || "") : el.selectPastaConv.value;
    const opts = ['<option value="">Sem pasta</option>'];
    (state.pastas || []).forEach((p) => {
      opts.push(`<option value="${esc(p.id)}">${esc(p.nome)}</option>`);
    });
    el.selectPastaConv.innerHTML = opts.join("");
    el.selectPastaConv.value = valorAtual && (state.pastas || []).some((p) => p.id === valorAtual) ? valorAtual : "";
  }

  function renderListaPastas() {
    if (!el.listaPastas) return;
    const pastas = state.pastas || [];
    atualizarSelectPastas();
    if (!pastas.length) {
      el.listaPastas.innerHTML =
        `<li style="padding:3px 6px;font-size:11.5px;color:var(--text-muted);">Crie pastas para agrupar seus chats.</li>`;
      return;
    }
    const itens = [
      `<li class="folder-item ${state.filtroPastaId === "" ? "active" : ""}" data-folder-filter="">
        <div class="folder-item-left">
          <span class="folder-dot" style="background:var(--text-muted);"></span>
          <span class="folder-name">Todas as pastas</span>
        </div>
      </li>`,
      `<li class="folder-item ${state.filtroPastaId === "__sem_pasta__" ? "active" : ""}" data-folder-filter="__sem_pasta__" data-drop-folder="">
        <div class="folder-item-left">
          <span class="folder-dot" style="background:var(--border-strong);"></span>
          <span class="folder-name">Sem pasta</span>
        </div>
      </li>`,
    ];
    pastas.forEach((p) => {
      itens.push(`
        <li class="folder-item ${state.filtroPastaId === p.id ? "active" : ""}" data-folder-filter="${esc(p.id)}" data-drop-folder="${esc(p.id)}">
          <div class="folder-item-left">
            <span class="folder-dot" style="background:${corHexPasta(p.cor)};"></span>
            <span class="folder-name" title="${esc(p.nome)}">${esc(p.nome)}</span>
          </div>
          <div class="folder-item-right">
            <span class="folder-count">${esc(p.total_conversas ?? 0)}</span>
            <button class="folder-act-btn" data-folder-edit="${esc(p.id)}" type="button" title="Renomear pasta" aria-label="Renomear pasta">
              <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                <path d="M12 20h9M16.5 3.5a2.12 2.12 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z" stroke-linecap="round" stroke-linejoin="round" />
              </svg>
            </button>
            <button class="folder-act-btn danger" data-folder-del="${esc(p.id)}" type="button" title="Excluir pasta (mantém os chats)" aria-label="Excluir pasta">
              <svg width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                <path d="M3 6h18M8 6V4h8v2M6 6l1 14h10l1-14" stroke-linecap="round" stroke-linejoin="round" />
              </svg>
            </button>
          </div>
        </li>`);
    });
    el.listaPastas.innerHTML = itens.join("");
  }

  async function carregarPastas() {
    try {
      const resp = await fetch("/api/pastas");
      if (!resp.ok) return;
      const data = await resp.json();
      state.pastas = data.pastas || [];
      if (state.filtroPastaId && state.filtroPastaId !== "__sem_pasta__" && !state.pastas.some((p) => p.id === state.filtroPastaId)) {
        state.filtroPastaId = "";
      }
      renderListaPastas();
    } catch (_) {
      // Silencioso
    }
  }

  function definirCorEditorPasta(cor) {
    state.pastaCorSelecionada = CORES_PASTA_HEX[cor] ? cor : "azul";
    if (!el.folderColorPicker) return;
    el.folderColorPicker.querySelectorAll("[data-fcor]").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.fcor === state.pastaCorSelecionada);
    });
  }

  function abrirEditorPasta(pasta = null) {
    if (!el.formPastaInline || !el.inputNomePasta) return;
    state.pastaEditandoId = pasta ? pasta.id : null;
    el.inputNomePasta.value = pasta ? pasta.nome || "" : "";
    definirCorEditorPasta(pasta && pasta.cor ? pasta.cor : "azul");
    el.formPastaInline.classList.remove("hidden");
    el.inputNomePasta.focus();
    el.inputNomePasta.select();
  }

  function fecharEditorPasta() {
    state.pastaEditandoId = null;
    if (el.formPastaInline) el.formPastaInline.classList.add("hidden");
    if (el.inputNomePasta) el.inputNomePasta.value = "";
  }

  async function salvarPastaEditor(e) {
    if (e) e.preventDefault();
    const nome = (el.inputNomePasta ? el.inputNomePasta.value : "").trim();
    if (!nome) return;
    const isEdit = Boolean(state.pastaEditandoId);
    const url = isEdit ? `/api/pastas/${encodeURIComponent(state.pastaEditandoId)}` : "/api/pastas";
    const resp = await fetch(url, {
      method: isEdit ? "PATCH" : "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ nome, cor: state.pastaCorSelecionada }),
    });
    if (!resp.ok) return;
    fecharEditorPasta();
    await carregarPastas();
    renderListaConversas();
  }

  async function excluirPasta(pastaId) {
    const pasta = (state.pastas || []).find((p) => p.id === pastaId);
    const nome = pasta ? pasta.nome : "esta pasta";
    if (!window.confirm(`Excluir a pasta "${nome}"?\nOs chats dentro dela serão preservados em "Sem pasta".`)) {
      return;
    }
    const resp = await fetch(`/api/pastas/${encodeURIComponent(pastaId)}`, { method: "DELETE" });
    if (!resp.ok) return;
    if (state.filtroPastaId === pastaId) state.filtroPastaId = "";
    await carregarPastas();
    await carregarConversas(el.buscaConversas ? el.buscaConversas.value : "");
    if (el.selectPastaConv && el.selectPastaConv.value === pastaId) {
      el.selectPastaConv.value = "";
    }
  }

  async function moverConversaParaPasta(conversaId, pastaId) {
    if (!conversaId) return;
    const destino = pastaId ? String(pastaId).trim() : null;
    const resp = await fetch(`/api/conversas/${encodeURIComponent(conversaId)}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ pasta_id: destino }),
    });
    if (!resp.ok) return;
    if (state.conversaId === conversaId && el.selectPastaConv) {
      el.selectPastaConv.value = destino || "";
    }
    await carregarPastas();
    await carregarConversas(el.buscaConversas ? el.buscaConversas.value : "");
  }

  async function renomearConversa(conversaId, novoTitulo) {
    const limpo = String(novoTitulo || "").replace(/\s+/g, " ").trim().slice(0, 100);
    if (!conversaId || !limpo) return false;
    const resp = await fetch(`/api/conversas/${encodeURIComponent(conversaId)}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ titulo: limpo }),
    });
    if (!resp.ok) return false;
    const alvo = (state.conversas || []).find((c) => c.id === conversaId);
    if (alvo) alvo.titulo = limpo;
    if (state.conversaId === conversaId && el.tituloAtivo) {
      el.tituloAtivo.textContent = limpo;
    }
    renderListaConversas();
    return true;
  }

  function iniciarRenomeacaoNaSidebar(conversaId, itemEl) {
    const titleSpan = itemEl && itemEl.querySelector(".conv-title");
    if (!titleSpan || itemEl.querySelector(".conv-rename-input")) return;
    const original = titleSpan.textContent || "";
    const inp = document.createElement("input");
    inp.type = "text";
    inp.className = "conv-rename-input";
    inp.maxLength = 100;
    inp.value = original;
    titleSpan.replaceWith(inp);
    inp.focus();
    inp.select();
    let finalizado = false;
    const concluir = async (salvar) => {
      if (finalizado) return;
      finalizado = true;
      const val = inp.value.trim();
      if (salvar && val && val !== original) {
        await renomearConversa(conversaId, val);
      } else {
        renderListaConversas();
      }
    };
    inp.addEventListener("click", (e) => e.stopPropagation());
    inp.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        concluir(true);
      } else if (e.key === "Escape") {
        e.preventDefault();
        concluir(false);
      }
    });
    inp.addEventListener("blur", () => concluir(true));
  }

  function iniciarRenomeacaoNoCabecalho() {
    if (!state.conversaId || !el.tituloAtivo) return;
    const parent = el.tituloAtivo.parentElement;
    if (!parent || parent.querySelector(".topbar-rename-input")) return;
    const original = el.tituloAtivo.textContent || "";
    const inp = document.createElement("input");
    inp.type = "text";
    inp.className = "topbar-rename-input";
    inp.maxLength = 100;
    inp.value = original;
    el.tituloAtivo.classList.add("hidden");
    parent.insertBefore(inp, el.tituloAtivo);
    inp.focus();
    inp.select();
    let finalizado = false;
    const concluir = async (salvar) => {
      if (finalizado) return;
      finalizado = true;
      const val = inp.value.trim();
      inp.remove();
      el.tituloAtivo.classList.remove("hidden");
      if (salvar && val && val !== original) {
        await renomearConversa(state.conversaId, val);
      }
    };
    inp.addEventListener("keydown", (e) => {
      if (e.key === "Enter") {
        e.preventDefault();
        concluir(true);
      } else if (e.key === "Escape") {
        e.preventDefault();
        concluir(false);
      }
    });
    inp.addEventListener("blur", () => concluir(true));
  }

  async function carregarConversas(busca = "") {
    const qs = new URLSearchParams();
    if (busca && busca.trim()) qs.set("busca", busca.trim());
    if (state.filtroCategoria === "__pin__") {
      qs.set("somente_fixadas", "true");
    } else if (state.filtroCategoria) {
      qs.set("categoria", state.filtroCategoria);
    }
    if (state.filtroPastaId) {
      qs.set("pasta_id", state.filtroPastaId);
    }
    const url = qs.toString() ? `/api/conversas?${qs.toString()}` : "/api/conversas";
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

  async function alternarFixarConversa(conversaId) {
    const alvo = (state.conversas || []).find((c) => c.id === conversaId);
    const proximo = !(alvo && alvo.fixada);
    const resp = await fetch(`/api/conversas/${encodeURIComponent(conversaId)}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ fixada: proximo }),
    });
    if (!resp.ok) return;
    await carregarConversas(el.buscaConversas ? el.buscaConversas.value : "");
  }

  async function atualizarCategoriaConversaAtiva(categoria) {
    if (!state.conversaId) return;
    const catLimpa = String(categoria || "").trim().toLowerCase();
    const alvoLocal = (state.conversas || []).find((c) => c.id === state.conversaId);
    if (alvoLocal) alvoLocal.categoria = catLimpa;
    renderListaConversas();
    const resp = await fetch(`/api/conversas/${encodeURIComponent(state.conversaId)}`, {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ categoria: catLimpa }),
    });
    if (!resp.ok) return;
    await carregarConversas(el.buscaConversas ? el.buscaConversas.value : "");
  }

  function aplicarCategoriaLocal(conversaId, categoria) {
    const catLimpa = String(categoria || "").trim().toLowerCase();
    const item = (state.conversas || []).find((c) => c.id === conversaId);
    if (item) item.categoria = catLimpa;
    if (state.conversaId === conversaId && el.selectCategoriaConv) {
      el.selectCategoriaConv.value = catLimpa;
      el.selectCategoriaConv.classList.remove("hidden");
    }
    renderListaConversas();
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
        `<li style="padding:10px 6px;font-size:12px;color:var(--text-muted);">Nenhuma verificação para este filtro.</li>`;
      return;
    }
    const mapaPastas = new Map((state.pastas || []).map((p) => [p.id, p]));
    el.listaConversas.innerHTML = state.conversas
      .map((c) => {
        const catRotulo = rotuloCategoria(c.categoria);
        const catBadge = catRotulo ? `<span class="conv-cat-badge">${esc(catRotulo)}</span>` : "";
        const pastaObj = c.pasta_id ? mapaPastas.get(c.pasta_id) : null;
        const pastaBadge =
          pastaObj && !state.filtroPastaId
            ? `<span class="conv-folder-badge" title="Pasta: ${esc(pastaObj.nome)}"><span class="folder-dot" style="width:6px;height:6px;background:${corHexPasta(pastaObj.cor)};"></span>${esc(pastaObj.nome)}</span>`
            : "";
        const fixada = Boolean(c.fixada);
        return `
      <li class="conv-item ${c.id === state.conversaId ? "active" : ""} ${c.em_andamento ? "running" : ""} ${fixada ? "pinned" : ""}" data-id="${esc(c.id)}" draggable="true">
        <div class="conv-info">
          <span class="conv-title" title="${esc(c.titulo)}">${esc(c.titulo)}</span>
          <span class="conv-meta">
            ${pastaBadge}
            ${catBadge}
            ${c.em_andamento ? `<span class="conv-running-pill"><span class="conv-running-dot"></span>Processando</span>` : `<span>${esc(nomeModeloCurto(c.modelo))}</span><span>·</span><span>${esc(fmtDataCurta(c.atualizada_em))}</span>`}
          </span>
        </div>
        <div class="conv-actions">
          <button class="conv-pin" data-rename="${esc(c.id)}" type="button" title="Renomear conversa" aria-label="Renomear conversa">
            <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
              <path d="M12 20h9M16.5 3.5a2.12 2.12 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z" stroke-linecap="round" stroke-linejoin="round" />
            </svg>
          </button>
          <button class="conv-pin ${fixada ? "pinned" : ""}" data-pin="${esc(c.id)}" type="button" title="${fixada ? "Desafixar conversa" : "Fixar conversa no topo"}" aria-label="${fixada ? "Desafixar conversa" : "Fixar conversa"}">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="${fixada ? "currentColor" : "none"}" stroke="currentColor" stroke-width="2">
              <path d="M12 17v5M9 3h6l1 7 3 2v2H5v-2l3-2 1-7z" stroke-linecap="round" stroke-linejoin="round" />
            </svg>
          </button>
          <button class="conv-del" data-del="${esc(c.id)}" type="button" title="Excluir conversa" aria-label="Excluir conversa">
            <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
              <path d="M3 6h18M8 6V4h8v2M6 6l1 14h10l1-14" stroke-linecap="round" stroke-linejoin="round" />
            </svg>
          </button>
        </div>
      </li>`;
      })
      .join("");
  }

  async function abrirConversa(conversaId, { semReattach = false } = {}) {
    desanexarStreamVisual();
    if (state.conversaId !== conversaId) {
      limparAnexosPendentes({ removerNoServidor: true });
    }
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
    if (el.btnRenomearConv) el.btnRenomearConv.classList.remove("hidden");
    if (el.selectPastaConv) {
      atualizarSelectPastas(conv.pasta_id || "");
      el.selectPastaConv.classList.remove("hidden");
    }
    if (el.selectCategoriaConv) {
      el.selectCategoriaConv.value = conv.categoria || "";
      el.selectCategoriaConv.classList.remove("hidden");
    }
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
    const temMsgs = Boolean(state.conversaId && el.messagesContainer.children.length > 0);
    if (el.btnExportarMd) el.btnExportarMd.classList.toggle("hidden", !temMsgs);
    if (el.btnImprimirPdf) el.btnImprimirPdf.classList.toggle("hidden", !temMsgs);
    if (el.selectCategoriaConv) el.selectCategoriaConv.classList.toggle("hidden", !state.conversaId);
    if (el.selectPastaConv) el.selectPastaConv.classList.toggle("hidden", !state.conversaId);
    if (el.btnRenomearConv) el.btnRenomearConv.classList.toggle("hidden", !state.conversaId);
  }

  function imprimirConversaPdf() {
    if (!state.conversaId) return;
    window.open(
      `/api/conversas/${encodeURIComponent(state.conversaId)}/imprimir?auto_print=1`,
      "_blank",
      "noopener,noreferrer"
    );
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
        if (Array.isArray(m.anexos) && m.anexos.length) {
          const descAnexos = m.anexos
            .map((a) => `\`${a.nome_original || "anexo"}\` (${a.categoria || "arquivo"}, ${fmtBytes(a.tamanho_bytes || 0)})`)
            .join(", ");
          linhas.push(`> **Anexos:** ${descAnexos}`);
          linhas.push("");
        }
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
    limparAnexosPendentes({ removerNoServidor: true });
    state.conversaId = null;
    state.streaming = false;
    salvarConversaAtivaStorage(null);
    el.btnEnviar.disabled = false;
    if (el.btnAnexar) el.btnAnexar.disabled = false;
    el.btnCancelar.classList.add("hidden");
    el.tituloAtivo.textContent = "Nova verificação";
    if (el.selectCategoriaConv) {
      el.selectCategoriaConv.value = "";
      el.selectCategoriaConv.classList.add("hidden");
    }
    if (el.selectPastaConv) {
      el.selectPastaConv.value = "";
      el.selectPastaConv.classList.add("hidden");
    }
    if (el.btnRenomearConv) el.btnRenomearConv.classList.add("hidden");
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
    await carregarPastas();
    await carregarConversas(el.buscaConversas.value);
  }

  /* ---------------------------------------------------------------------- */
  /* Anexos Seguros (Upload, Ctrl+V, Drag & Drop, Previews e Lightbox)      */
  /* ---------------------------------------------------------------------- */

  function ehUrlAnexoSegura(url) {
    const u = String(url || "").trim();
    if (!u) return false;
    if (/^\/api\/conversas\/[A-Za-z0-9_-]{4,64}\/anexos\/[A-Za-z0-9_-]{4,64}$/.test(u)) return true;
    if (/^data:image\/(?:png|jpeg|webp);base64,[A-Za-z0-9+/=]+$/.test(u)) return true;
    return false;
  }

  function abrirLightboxImagem(url, titulo) {
    if (!el.anexoLightbox || !el.lightboxImg || !ehUrlAnexoSegura(url)) return;
    el.lightboxImg.src = url;
    if (el.lightboxTitle) el.lightboxTitle.textContent = titulo || "Imagem anexada";
    if (el.lightboxDownload) {
      el.lightboxDownload.href = url;
      el.lightboxDownload.setAttribute("download", titulo || "imagem.png");
    }
    el.anexoLightbox.classList.remove("hidden");
  }

  function fecharLightboxImagem() {
    if (!el.anexoLightbox) return;
    el.anexoLightbox.classList.add("hidden");
    if (el.lightboxImg) el.lightboxImg.src = "";
  }

  function mostrarErroAnexo(msg) {
    if (!el.composerAnexoErro) return;
    const texto = String(msg || "").trim();
    el.composerAnexoErro.textContent = texto;
    el.composerAnexoErro.classList.toggle("hidden", !texto);
  }

  function rotuloExtensaoAnexo(nome, categoria) {
    const m = String(nome || "").match(/\.([A-Za-z0-9]{1,5})$/);
    if (m) return m[1].toUpperCase();
    if (categoria === "documento") return "PDF";
    if (categoria === "planilha") return "XLSX";
    if (categoria === "imagem") return "IMG";
    return "TXT";
  }

  function criarHtmlAnexosMensagem(anexos) {
    if (!Array.isArray(anexos) || !anexos.length) return "";
    const itens = anexos
      .map((a) => {
        const nome = a.nome_original || a.nome || "anexo";
        const urlBruta = a.url || a.previewDataUrl || "";
        const url = ehUrlAnexoSegura(urlBruta) ? urlBruta : "";
        const cat = a.categoria || "texto";
        const tam = fmtBytes(a.tamanho_bytes || a.tamanho || 0);
        const meta = a.metadados || {};
        if (cat === "imagem" && url) {
          const dims = a.largura && a.altura ? `${a.largura}×${a.altura} · ` : "";
          return `
            <button class="msg-attach-img-btn" type="button" data-lightbox-url="${esc(url)}" data-lightbox-title="${esc(nome)}" title="Clique para ampliar ${esc(nome)}">
              <img src="${esc(url)}" alt="${esc(nome)}" loading="lazy" />
              <span class="msg-attach-img-cap">${esc(nome)} (${esc(dims)}${esc(tam)})</span>
            </button>`;
        }
        const ext = rotuloExtensaoAnexo(nome, cat);
        const extras = [];
        extras.push(tam);
        if (meta.total_paginas) extras.push(`${meta.total_paginas} pág.`);
        if (meta.segredos_mascarados) extras.push(`${meta.segredos_mascarados} segredo(s) oculto(s)`);
        if (meta.sem_texto_extraivel) extras.push("PDF escaneado");
        return `
          <a class="msg-attach-file" href="${esc(url || "#")}" download="${esc(nome)}" title="Baixar ${esc(nome)}">
            <span class="attach-icon-box">${esc(ext)}</span>
            <span class="attach-meta">
              <span class="attach-name">${esc(nome)}</span>
              <span class="attach-sub">${esc(extras.join(" · "))}</span>
            </span>
          </a>`;
      })
      .join("");
    return `<div class="msg-attachments">${itens}</div>`;
  }

  function atualizarEstadoBotoesAnexo() {
    const qtd = state.anexosPendentes.length;
    const maxQtd = Number(state.anexosConfig.max_por_mensagem || 3);
    const enviando = state.anexosPendentes.some((a) => a.status === "enviando");
    if (el.attachCount) {
      el.attachCount.textContent = `${qtd}/${maxQtd}`;
      el.attachCount.classList.toggle("hidden", qtd === 0);
    }
    if (el.btnAnexar) {
      el.btnAnexar.disabled = state.streaming || qtd >= maxQtd;
    }
    if (el.btnEnviar) {
      el.btnEnviar.disabled = state.streaming || enviando;
    }
  }

  function renderAnexosPendentes() {
    if (!el.composerAnexos) return;
    const lista = state.anexosPendentes || [];
    el.composerAnexos.classList.toggle("hidden", lista.length === 0);
    if (!lista.length) {
      el.composerAnexos.innerHTML = "";
      atualizarEstadoBotoesAnexo();
      return;
    }
    el.composerAnexos.innerHTML = lista
      .map((item) => {
        const ehImg = item.categoria === "imagem";
        const srcBruta = item.previewDataUrl || item.url || "";
        const previewSrc = ehUrlAnexoSegura(srcBruta) ? srcBruta : "";
        const icone = ehImg && previewSrc
          ? `<img class="attach-thumb" src="${esc(previewSrc)}" alt="${esc(item.nome)}" data-lightbox-url="${esc(previewSrc)}" data-lightbox-title="${esc(item.nome)}" />`
          : `<span class="attach-icon-box">${esc(rotuloExtensaoAnexo(item.nome, item.categoria))}</span>`;
        let sub = item.status === "enviando" ? "Enviando..." : fmtBytes(item.tamanho || 0);
        if (item.status === "pronto") {
          const detalhes = [fmtBytes(item.tamanho || 0)];
          const meta = item.metadados || {};
          if (item.largura && item.altura) detalhes.push(`${item.largura}×${item.altura}`);
          if (meta.total_paginas) detalhes.push(`${meta.total_paginas} pág.`);
          if (meta.segredos_mascarados) detalhes.push(`${meta.segredos_mascarados} segredo(s) oculto(s)`);
          if (meta.sem_texto_extraivel) detalhes.push("sem texto (escaneado)");
          sub = detalhes.join(" · ");
        }
        return `
          <div class="attach-chip ${item.status === "enviando" ? "uploading" : ""}" data-temp-id="${esc(item.tempId)}">
            ${icone}
            <div class="attach-meta">
              <span class="attach-name" title="${esc(item.nome)}">${esc(item.nome)}</span>
              <span class="attach-sub">${esc(sub)}</span>
            </div>
            <button class="attach-remove" type="button" data-remove-attach="${esc(item.tempId)}" title="Remover anexo" aria-label="Remover anexo">×</button>
          </div>`;
      })
      .join("");
    atualizarEstadoBotoesAnexo();
  }

  function limparAnexosPendentes({ removerNoServidor = false } = {}) {
    const antigos = state.anexosPendentes || [];
    state.anexosPendentes = [];
    mostrarErroAnexo("");
    renderAnexosPendentes();
    if (removerNoServidor) {
      antigos.forEach((item) => {
        if (item.id && item.conversaId) {
          fetch(
            `/api/conversas/${encodeURIComponent(item.conversaId)}/anexos/${encodeURIComponent(item.id)}`,
            { method: "DELETE" }
          ).catch(() => {});
        }
      });
    }
  }

  async function removerAnexoPendente(tempId) {
    const idx = state.anexosPendentes.findIndex((a) => a.tempId === tempId);
    if (idx === -1) return;
    const [removido] = state.anexosPendentes.splice(idx, 1);
    mostrarErroAnexo("");
    renderAnexosPendentes();
    if (removido && removido.id && removido.conversaId) {
      try {
        await fetch(
          `/api/conversas/${encodeURIComponent(removido.conversaId)}/anexos/${encodeURIComponent(removido.id)}`,
          { method: "DELETE" }
        );
      } catch (_) {
        // Silencioso; TTL de órfãos também garante limpeza
      }
    }
  }

  async function garantirConversaParaAnexo() {
    if (state.conversaId) return state.conversaId;
    if (state.criacaoConversaPromise) return state.criacaoConversaPromise;
    state.criacaoConversaPromise = (async () => {
      const pastaInicial =
        state.filtroPastaId && state.filtroPastaId !== "__sem_pasta__" ? state.filtroPastaId : null;
      const respCria = await fetch("/api/conversas", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ titulo: "Nova verificação", modelo: state.modelo, pasta_id: pastaInicial }),
      });
      if (respCria.status === 401) {
        exibirTelaLogin("Sessão expirada. Faça login novamente.");
        return null;
      }
      if (!respCria.ok) {
        throw new Error("Não foi possível preparar a conversa para receber anexos.");
      }
      const nova = await respCria.json();
      state.conversaId = nova.id;
      salvarConversaAtivaStorage(nova.id);
      state.conversas = [
        { ...nova, em_andamento: false },
        ...(state.conversas || []).filter((c) => c.id !== nova.id),
      ];
      el.historyCount.textContent = String(state.conversas.length);
      renderListaConversas();
      return nova.id;
    })();
    try {
      return await state.criacaoConversaPromise;
    } finally {
      state.criacaoConversaPromise = null;
    }
  }

  function lerPreviewImagemDataUrl(file) {
    return new Promise((resolve) => {
      if (!file || !String(file.type || "").startsWith("image/")) {
        resolve("");
        return;
      }
      const reader = new FileReader();
      reader.onload = () => resolve(typeof reader.result === "string" ? reader.result : "");
      reader.onerror = () => resolve("");
      reader.readAsDataURL(file);
    });
  }

  function normalizarNomeClipboard(file) {
    const raw = (file && file.name ? String(file.name) : "").trim();
    if (raw && raw.toLowerCase() !== "image.png" && raw.toLowerCase() !== "blob") {
      return raw;
    }
    const agora = new Date();
    const pad = (n) => String(n).padStart(2, "0");
    const ext = file && file.type === "image/jpeg" ? ".jpg" : file && file.type === "image/webp" ? ".webp" : ".png";
    return `print_${agora.getFullYear()}${pad(agora.getMonth() + 1)}${pad(agora.getDate())}_${pad(agora.getHours())}${pad(agora.getMinutes())}${pad(agora.getSeconds())}${ext}`;
  }

  async function adicionarArquivosPendentes(listaArquivos) {
    if (state.streaming) return;
    const arquivos = Array.from(listaArquivos || []).filter(Boolean);
    if (!arquivos.length) return;
    mostrarErroAnexo("");

    const maxQtd = Number(state.anexosConfig.max_por_mensagem || 3);
    const maxBytes = Number(state.anexosConfig.max_bytes || 10 * 1024 * 1024);
    const maxMb = Math.round(maxBytes / (1024 * 1024));

    let conversaAlvoId;
    try {
      conversaAlvoId = await garantirConversaParaAnexo();
    } catch (err) {
      mostrarErroAnexo(err.message || "Falha ao inicializar conversa para anexos.");
      return;
    }
    if (!conversaAlvoId) return;

    for (const file of arquivos) {
      if (state.anexosPendentes.length >= maxQtd) {
        mostrarErroAnexo(`Limite de ${maxQtd} anexos por mensagem atingido.`);
        break;
      }
      if (file.size <= 0) {
        mostrarErroAnexo(`Arquivo "${file.name || "anexo"}" está vazio.`);
        continue;
      }
      if (file.size > maxBytes) {
        mostrarErroAnexo(`"${file.name || "Arquivo"}" excede o limite máximo de ${maxMb} MB.`);
        continue;
      }

      const nomeSeguro = normalizarNomeClipboard(file);
      const tempId = `tmp_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
      const ehImg = String(file.type || "").startsWith("image/") || /\.(png|jpe?g|webp)$/i.test(nomeSeguro);
      const previewDataUrl = ehImg ? await lerPreviewImagemDataUrl(file) : "";

      const item = {
        tempId,
        id: null,
        conversaId: conversaAlvoId,
        nome: nomeSeguro,
        mime: file.type || "",
        categoria: ehImg ? "imagem" : "texto",
        tamanho: file.size,
        largura: null,
        altura: null,
        previewDataUrl,
        url: "",
        metadados: {},
        status: "enviando",
      };
      state.anexosPendentes.push(item);
      renderAnexosPendentes();

      const fd = new FormData();
      fd.append("arquivo", file, nomeSeguro);

      try {
        const resp = await fetch(`/api/conversas/${encodeURIComponent(conversaAlvoId)}/anexos`, {
          method: "POST",
          body: fd,
        });
        if (resp.status === 401) {
          exibirTelaLogin("Sessão expirada. Faça login novamente.");
          return;
        }
        const dados = await resp.json().catch(() => ({}));
        if (!resp.ok || !dados.anexo) {
          const idxFalha = state.anexosPendentes.findIndex((a) => a.tempId === tempId);
          if (idxFalha !== -1) state.anexosPendentes.splice(idxFalha, 1);
          mostrarErroAnexo(dados.detail || `Não foi possível anexar "${nomeSeguro}" (HTTP ${resp.status}).`);
          renderAnexosPendentes();
          continue;
        }
        // Se o usuário já trocou de conversa ou removeu o chip durante o upload, descarta no servidor
        const alvo = state.anexosPendentes.find((a) => a.tempId === tempId);
        if (!alvo || state.conversaId !== conversaAlvoId) {
          fetch(
            `/api/conversas/${encodeURIComponent(conversaAlvoId)}/anexos/${encodeURIComponent(dados.anexo.id)}`,
            { method: "DELETE" }
          ).catch(() => {});
          continue;
        }
        alvo.id = dados.anexo.id;
        alvo.nome = dados.anexo.nome_original || nomeSeguro;
        alvo.mime = dados.anexo.mime_type || alvo.mime;
        alvo.categoria = dados.anexo.categoria || alvo.categoria;
        alvo.tamanho = dados.anexo.tamanho_bytes || alvo.tamanho;
        alvo.largura = dados.anexo.largura || null;
        alvo.altura = dados.anexo.altura || null;
        alvo.url = dados.anexo.url || "";
        alvo.metadados = dados.anexo.metadados || {};
        alvo.status = "pronto";
        renderAnexosPendentes();
      } catch (_) {
        const idxErr = state.anexosPendentes.findIndex((a) => a.tempId === tempId);
        if (idxErr !== -1) state.anexosPendentes.splice(idxErr, 1);
        mostrarErroAnexo(`Falha de rede ao enviar "${nomeSeguro}".`);
        renderAnexosPendentes();
      }
    }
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

  function criarCardMensagem(msg, { ehUltimaUser = false, ehUltimaAssistant = false } = {}) {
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
    const editUserBtn = ehUltimaUser
      ? `<button class="btn-copy-md btn-edit-last" type="button" title="Editar esta pergunta e reexecutar">Editar</button>`
      : "";
    const regenBtn = ehUltimaAssistant
      ? `<button class="btn-copy-md btn-regen-last" type="button" title="Regenerar esta resposta com o modelo ativo">Regenerar</button>`
      : "";
    const osBtn = msg.papel === "assistant"
      ? `<button class="btn-copy-md btn-copy-os" type="button" title="Copiar resumo técnico limpo pronto para O.S. / WhatsApp de campo">Resumo O.S.</button>`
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

    const anexosHtml = msg.papel === "user" ? criarHtmlAnexosMensagem(msg.anexos) : "";
    card.innerHTML = `
      <div class="msg-header">
        <div class="msg-author"><span>${autor}</span>${chip}</div>
        <div class="msg-actions">
          <span>${esc(fmtDataCurta(msg.criada_em))}</span>
          ${editUserBtn}
          ${regenBtn}
          ${deepBtn}
          ${osBtn}
          ${copyBtn}
        </div>
      </div>
      ${ferrHtml}
      ${anexosHtml}
      <div class="md-body">${msg.papel === "user" ? `<p>${esc(msg.conteudo).replace(/\n/g, "<br />")}</p>` : renderMarkdown(msg.conteudo)}</div>
      ${footerHtml}
    `;

    const btnEdit = card.querySelector(".btn-edit-last");
    if (btnEdit) {
      btnEdit.addEventListener("click", () => abrirEditorUltimaPergunta(card, msg.conteudo || ""));
    }
    const btnRegen = card.querySelector(".btn-regen-last");
    if (btnRegen) {
      btnRegen.addEventListener("click", () => regenerarUltimaResposta(null));
    }
    const btnDeep = card.querySelector(".btn-deep-neon");
    if (btnDeep) {
      btnDeep.addEventListener("click", aprofundarComNeon);
    }
    const btnOs = card.querySelector(".btn-copy-os");
    if (btnOs) {
      btnOs.addEventListener("click", () => {
        const resumo = gerarResumoOs(msg.conteudo || "");
        navigator.clipboard.writeText(resumo).then(() => {
          btnOs.textContent = "Resumo copiado";
          setTimeout(() => (btnOs.textContent = "Resumo O.S."), 1600);
        });
      });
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
    let idxUltUser = -1;
    let idxUltAsst = -1;
    mensagens.forEach((m, i) => {
      if (m.papel === "user") idxUltUser = i;
      if (m.papel === "assistant") idxUltAsst = i;
    });
    mensagens.forEach((m, i) =>
      el.messagesContainer.appendChild(
        criarCardMensagem(m, {
          ehUltimaUser: i === idxUltUser,
          ehUltimaAssistant: i === idxUltAsst && i > idxUltUser,
        })
      )
    );
    atualizarBotaoExportar();
    scrollToBottom();
  }

  function abrirEditorUltimaPergunta(card, textoOriginal) {
    if (state.streaming || !state.conversaId) return;
    const mdBody = card.querySelector(".md-body");
    if (!mdBody || mdBody.querySelector(".inline-edit-box")) return;
    mdBody.innerHTML = `
      <div class="inline-edit-box">
        <textarea class="inline-edit-input"></textarea>
        <div class="inline-edit-actions">
          <button class="btn-secondary btn-sm btn-edit-cancel" type="button">Cancelar</button>
          <button class="btn-primary btn-sm btn-edit-save" type="button">Salvar e reenviar</button>
        </div>
      </div>`;
    const ta = mdBody.querySelector(".inline-edit-input");
    ta.value = textoOriginal;
    ta.focus();
    ta.setSelectionRange(ta.value.length, ta.value.length);
    mdBody.querySelector(".btn-edit-cancel").onclick = () => {
      mdBody.innerHTML = `<p>${esc(textoOriginal).replace(/\n/g, "<br />")}</p>`;
    };
    mdBody.querySelector(".btn-edit-save").onclick = () => {
      const novo = ta.value.trim();
      if (!novo) return;
      regenerarUltimaResposta(novo);
    };
  }

  async function regenerarUltimaResposta(novoTexto) {
    if (state.streaming || !state.conversaId) return;
    const conversaAlvoId = state.conversaId;

    // Remove visualmente a última resposta do assistente e atualiza texto da última pergunta se editado
    const cards = Array.from(el.messagesContainer.children);
    let ultUserCard = null;
    for (let i = cards.length - 1; i >= 0; i--) {
      if (cards[i].classList.contains("user")) {
        ultUserCard = cards[i];
        for (let j = cards.length - 1; j > i; j--) {
          cards[j].remove();
        }
        break;
      }
    }
    if (ultUserCard && novoTexto) {
      const body = ultUserCard.querySelector(".md-body");
      if (body) body.innerHTML = `<p>${esc(novoTexto).replace(/\n/g, "<br />")}</p>`;
    }

    marcarConversaEmAndamentoLocal(conversaAlvoId, true);
    const card = criarCardLiveAssistente(state.modelo, "Regenerando investigação...");
    el.messagesContainer.appendChild(card);
    scrollToBottom();

    const ctrl = new AbortController();
    state.viewerAbortCtrl = ctrl;
    state.streaming = true;
    el.btnEnviar.disabled = true;
    if (el.btnAnexar) el.btnAnexar.disabled = true;
    el.btnCancelar.classList.remove("hidden");

    try {
      const payload = { modelo: state.modelo };
      if (novoTexto !== null && novoTexto !== undefined) payload.conteudo = novoTexto;
      const resp = await fetch(`/api/conversas/${encodeURIComponent(conversaAlvoId)}/regenerar`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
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
          `<div class="error-banner">${esc(err.message || "Falha ao regenerar resposta.")}</div>`;
      }
    } finally {
      if (state.viewerAbortCtrl === ctrl) state.viewerAbortCtrl = null;
      if (state.conversaId === conversaAlvoId) {
        state.streaming = false;
        el.btnCancelar.classList.add("hidden");
        atualizarEstadoBotoesAnexo();
        scrollToBottom();
      }
      await carregarConversas(el.buscaConversas.value);
      if (temPermissao("consumo")) carregarResumoConsumoBarra();
    }
  }

  /* ---------------------------------------------------------------------- */
  /* Menu de Playbooks com / (Slash Commands)                               */
  /* ---------------------------------------------------------------------- */

  function obterPlaybooksSlash() {
    const lista = [
      {
        cmd: "/cliente",
        tag: "IXC · SmartOLT",
        desc: "Diagnóstico completo de cliente (login, serial, IP ou CTO)",
        prompt: "Diagnostique o cliente (IXC + SmartOLT + BRAS): ",
        enviar: false,
      },
      {
        cmd: "/queda-pon",
        tag: "FTTH",
        desc: "Investigar queda massiva ou atenuação em OLT / PON",
        prompt: "Investigue a queda de PON na OLT (cruze SmartOLT, Zabbix e Ravicor): ",
        enviar: false,
      },
      {
        cmd: "/infra",
        tag: "Zabbix",
        desc: "Problemas de infraestrutura ativos agora por POP e criticidade",
        prompt: "Quais são os problemas de infraestrutura ativos agora no Zabbix? Destaque os críticos por POP e traga as métricas atuais.",
        enviar: true,
      },
      {
        cmd: "/flapping",
        tag: "Zabbix · 2h",
        desc: "Oscilações (flapping) de infraestrutura nas últimas 2 horas",
        prompt: "Faça um levantamento dos eventos e oscilações (flapping) de infraestrutura das últimas 2 horas, separando o que segue ativo do que já normalizou.",
        enviar: true,
      },
      {
        cmd: "/sites",
        tag: "Ravicor",
        desc: "Sondas de sites externos, rotas de trânsito/IX/CDN, DNS e Downdetector",
        prompt: "Verifique o monitoramento de sites externos, rotas de trânsito/IX/CDN, DNS e Downdetector no Ravicor e aprofunde nas sondas com anomalia.",
        enviar: true,
      },
      {
        cmd: "/sinal",
        tag: "SmartOLT",
        desc: "Auditar ONUs com sinal óptico crítico por OLT ou PON",
        prompt: "Liste e analise as ONUs com sinal óptico crítico no SmartOLT/Ravicor (informe OLT ou PON se desejar filtrar): ",
        enviar: false,
      },
      {
        cmd: "/plantao",
        tag: "Turno · 6h",
        desc: "Resumo operacional das últimas 6 horas para passagem de turno",
        prompt: "Gere um resumo operacional das últimas 6 horas (infraestrutura Zabbix + quedas PON SmartOLT + anomalias relevantes) pronto para passagem de turno.",
        enviar: true,
      },
    ];
    if (ehAdmin()) {
      lista.splice(4, 0, {
        cmd: "/bgp",
        tag: "Admin · Borda",
        desc: "Borda BGP/OSPF, Ravicor Flow/DDoS e rotas alternativas na topologia",
        prompt: "Verifique sessões BGP/OSPF, anomalias no Ravicor Flow e rotas alternativas na topologia local para: ",
        enviar: false,
      });
    }
    return lista;
  }

  function fecharSlashMenu() {
    state.slashAberto = false;
    state.slashItens = [];
    state.slashIndice = 0;
    if (el.slashMenu) el.slashMenu.classList.add("hidden");
  }

  function renderSlashMenu(itens) {
    if (!el.slashMenu) return;
    if (!itens.length) {
      fecharSlashMenu();
      return;
    }
    state.slashAberto = true;
    state.slashItens = itens;
    state.slashIndice = Math.min(state.slashIndice, itens.length - 1);
    el.slashMenu.innerHTML =
      `<div class="slash-menu-head"><span>Playbooks NOC</span><span>↑↓ navegar · Enter aplicar · Esc fechar</span></div>` +
      itens
        .map(
          (p, i) => `
        <button class="slash-item ${i === state.slashIndice ? "active" : ""}" type="button" data-slash-idx="${i}">
          <span class="slash-cmd">${esc(p.cmd)}</span>
          <span class="slash-desc">${esc(p.desc)}</span>
          <span class="slash-tag">${esc(p.tag)}</span>
        </button>`
        )
        .join("");
    el.slashMenu.classList.remove("hidden");
  }

  function atualizarSlashMenuPeloInput() {
    const val = el.inputMensagem.value || "";
    if (!val.startsWith("/") || val.includes("\n") || val.includes(" ")) {
      fecharSlashMenu();
      return;
    }
    const termo = val.toLowerCase();
    const filtrados = obterPlaybooksSlash().filter(
      (p) => p.cmd.startsWith(termo) || p.desc.toLowerCase().includes(termo.slice(1))
    );
    renderSlashMenu(filtrados);
  }

  function aplicarPlaybookSlash(item) {
    if (!item) return;
    fecharSlashMenu();
    if (item.enviar) {
      el.inputMensagem.value = "";
      ajustarAlturaTextarea();
      enviarPergunta(item.prompt);
      return;
    }
    el.inputMensagem.value = item.prompt;
    ajustarAlturaTextarea();
    el.inputMensagem.focus();
    el.inputMensagem.setSelectionRange(el.inputMensagem.value.length, el.inputMensagem.value.length);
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
          <button class="btn-copy-md btn-regen-last hidden" type="button" title="Regenerar esta resposta com o modelo ativo">Regenerar</button>
          <button class="btn-copy-md btn-deep-neon hidden" type="button" title="Reanalisar e aprofundar com Gemini 4 Neon">Aprofundar com Neon</button>
          <button class="btn-copy-md btn-copy-os hidden" type="button" title="Copiar resumo técnico limpo pronto para O.S. / WhatsApp de campo">Resumo O.S.</button>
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
    const regenBtn = card.querySelector(".btn-regen-last");
    const osBtn = card.querySelector(".btn-copy-os");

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
          } else if (ev.tipo === "categoria" && ev.categoria) {
            aplicarCategoriaLocal(conversaAlvoId, ev.categoria);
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
            if (regenBtn) {
              regenBtn.classList.remove("hidden");
              regenBtn.onclick = () => regenerarUltimaResposta(null);
            }
            if (deepBtn && temPermissao("modelos_pagos") && !(ev.modelo || state.modelo || "").includes("neon")) {
              deepBtn.classList.remove("hidden");
              deepBtn.onclick = aprofundarComNeon;
            }
            if (osBtn) {
              osBtn.classList.remove("hidden");
              osBtn.onclick = () => {
                const resumo = gerarResumoOs(textoAcumulado);
                navigator.clipboard.writeText(resumo).then(() => {
                  osBtn.textContent = "Resumo copiado";
                  setTimeout(() => (osBtn.textContent = "Resumo O.S."), 1600);
                });
              };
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
    const textoDigitado = (textoBruto || "").trim();
    const enviandoAnexos = state.anexosPendentes.some((a) => a.status === "enviando");
    const anexosProntos = state.anexosPendentes.filter((a) => a.status === "pronto" && a.id);
    if (state.streaming || enviandoAnexos) return;
    if (!textoDigitado && !anexosProntos.length) return;

    const pergunta =
      textoDigitado ||
      "Analise os anexos enviados e relacione com os dados operacionais do NOC quando aplicável.";
    const anexosIds = anexosProntos.map((a) => a.id);
    const anexosSnapshot = anexosProntos.map((a) => ({
      id: a.id,
      nome_original: a.nome,
      mime_type: a.mime,
      categoria: a.categoria,
      tamanho_bytes: a.tamanho,
      largura: a.largura,
      altura: a.altura,
      url: a.url,
      previewDataUrl: a.previewDataUrl,
      metadados: a.metadados || {},
    }));

    fecharQuickPanel();
    el.emptyState.classList.add("hidden");
    mostrarErroAnexo("");

    // Cria e exibe a conversa imediatamente no histórico lateral antes de iniciar o stream
    if (!state.conversaId) {
      const tituloPrev = gerarTituloPreview(
        textoDigitado || (anexosSnapshot[0] ? `Análise de ${anexosSnapshot[0].nome_original}` : pergunta)
      );
      const pastaInicial =
        state.filtroPastaId && state.filtroPastaId !== "__sem_pasta__" ? state.filtroPastaId : null;
      const respCria = await fetch("/api/conversas", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ titulo: tituloPrev, modelo: state.modelo, pasta_id: pastaInicial }),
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
      if (el.btnRenomearConv) el.btnRenomearConv.classList.remove("hidden");
      if (el.selectPastaConv) {
        atualizarSelectPastas(nova.pasta_id || "");
        el.selectPastaConv.classList.remove("hidden");
      }
      if (el.selectCategoriaConv) {
        el.selectCategoriaConv.value = nova.categoria || "";
        el.selectCategoriaConv.classList.remove("hidden");
      }
      if (pastaInicial) carregarPastas();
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

    // Consome os anexos pendentes da barra de entrada antes do envio
    state.anexosPendentes = [];
    renderAnexosPendentes();

    // Exibe mensagem do analista (incluindo miniaturas/chips dos anexos e botão Editar)
    el.messagesContainer.querySelectorAll(".btn-edit-last, .btn-regen-last").forEach((b) => b.remove());
    el.messagesContainer.appendChild(
      criarCardMensagem(
        {
          papel: "user",
          conteudo: pergunta,
          anexos: anexosSnapshot,
          criada_em: new Date().toISOString(),
        },
        { ehUltimaUser: true }
      )
    );

    const card = criarCardLiveAssistente(state.modelo, "Iniciando investigação...");
    el.messagesContainer.appendChild(card);
    scrollToBottom();

    const ctrl = new AbortController();
    state.viewerAbortCtrl = ctrl;
    state.streaming = true;
    el.btnEnviar.disabled = true;
    if (el.btnAnexar) el.btnAnexar.disabled = true;
    el.btnCancelar.classList.remove("hidden");
    el.inputMensagem.value = "";
    ajustarAlturaTextarea();

    try {
      const resp = await fetch(`/api/conversas/${encodeURIComponent(conversaAlvoId)}/mensagens`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          conteudo: textoDigitado,
          modelo: state.modelo,
          anexo_ids: anexosIds,
        }),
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
        el.btnCancelar.classList.add("hidden");
        atualizarEstadoBotoesAnexo();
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
  if (el.btnImprimirPdf) el.btnImprimirPdf.addEventListener("click", imprimirConversaPdf);
  if (el.btnRenomearConv) el.btnRenomearConv.addEventListener("click", iniciarRenomeacaoNoCabecalho);
  if (el.tituloAtivo) el.tituloAtivo.addEventListener("dblclick", iniciarRenomeacaoNoCabecalho);
  if (el.selectPastaConv) {
    el.selectPastaConv.addEventListener("change", () =>
      moverConversaParaPasta(state.conversaId, el.selectPastaConv.value)
    );
  }
  if (el.btnNovaPasta) {
    el.btnNovaPasta.addEventListener("click", () => abrirEditorPasta(null));
  }
  if (el.btnCancelarPasta) {
    el.btnCancelarPasta.addEventListener("click", fecharEditorPasta);
  }
  if (el.formPastaInline) {
    el.formPastaInline.addEventListener("submit", salvarPastaEditor);
  }
  if (el.folderColorPicker) {
    el.folderColorPicker.addEventListener("click", (e) => {
      const btn = e.target.closest("[data-fcor]");
      if (btn) definirCorEditorPasta(btn.dataset.fcor);
    });
  }
  if (el.listaPastas) {
    el.listaPastas.addEventListener("click", (e) => {
      const editBtn = e.target.closest("[data-folder-edit]");
      if (editBtn) {
        e.stopPropagation();
        const pasta = (state.pastas || []).find((p) => p.id === editBtn.dataset.folderEdit);
        if (pasta) abrirEditorPasta(pasta);
        return;
      }
      const delBtn = e.target.closest("[data-folder-del]");
      if (delBtn) {
        e.stopPropagation();
        excluirPasta(delBtn.dataset.folderDel);
        return;
      }
      const item = e.target.closest("[data-folder-filter]");
      if (item) {
        state.filtroPastaId = item.dataset.folderFilter || "";
        renderListaPastas();
        carregarConversas(el.buscaConversas ? el.buscaConversas.value : "");
      }
    });
    el.listaPastas.addEventListener("dragover", (e) => {
      const target = e.target.closest("[data-drop-folder]");
      if (!target) return;
      e.preventDefault();
      e.dataTransfer.dropEffect = "move";
      target.classList.add("drop-target");
    });
    el.listaPastas.addEventListener("dragleave", (e) => {
      const target = e.target.closest("[data-drop-folder]");
      if (target) target.classList.remove("drop-target");
    });
    el.listaPastas.addEventListener("drop", (e) => {
      const target = e.target.closest("[data-drop-folder]");
      if (!target) return;
      e.preventDefault();
      target.classList.remove("drop-target");
      const cid = e.dataTransfer.getData("text/noc-conversa-id");
      if (cid) {
        moverConversaParaPasta(cid, target.dataset.dropFolder || "");
      }
    });
  }
  if (el.selectCategoriaConv) {
    el.selectCategoriaConv.addEventListener("change", () =>
      atualizarCategoriaConversaAtiva(el.selectCategoriaConv.value)
    );
  }
  if (el.filtroCategoriaConv) {
    el.filtroCategoriaConv.addEventListener("click", (e) => {
      const btn = e.target.closest("[data-hcat]");
      if (!btn) return;
      state.filtroCategoria = btn.dataset.hcat || "";
      el.filtroCategoriaConv.querySelectorAll("[data-hcat]").forEach((b) =>
        b.classList.toggle("active", b === btn)
      );
      carregarConversas(el.buscaConversas ? el.buscaConversas.value : "");
    });
  }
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
    const renBtn = e.target.closest("[data-rename]");
    if (renBtn) {
      e.stopPropagation();
      iniciarRenomeacaoNaSidebar(renBtn.dataset.rename, renBtn.closest(".conv-item"));
      return;
    }
    const pinBtn = e.target.closest("[data-pin]");
    if (pinBtn) {
      e.stopPropagation();
      alternarFixarConversa(pinBtn.dataset.pin);
      return;
    }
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

  el.listaConversas.addEventListener("dragstart", (e) => {
    const item = e.target.closest(".conv-item");
    if (!item || !item.dataset.id) return;
    e.dataTransfer.setData("text/noc-conversa-id", item.dataset.id);
    e.dataTransfer.effectAllowed = "move";
    item.classList.add("dragging");
  });
  el.listaConversas.addEventListener("dragend", (e) => {
    const item = e.target.closest(".conv-item");
    if (item) item.classList.remove("dragging");
    if (el.listaPastas) {
      el.listaPastas.querySelectorAll(".drop-target").forEach((n) => n.classList.remove("drop-target"));
    }
  });

  let debounceBusca = null;
  el.buscaConversas.addEventListener("input", () => {
    clearTimeout(debounceBusca);
    debounceBusca = setTimeout(() => carregarConversas(el.buscaConversas.value), 180);
  });

  el.inputMensagem.addEventListener("input", () => {
    ajustarAlturaTextarea();
    atualizarSlashMenuPeloInput();
  });
  el.inputMensagem.addEventListener("keydown", (e) => {
    if (state.slashAberto && state.slashItens.length) {
      if (e.key === "ArrowDown") {
        e.preventDefault();
        state.slashIndice = (state.slashIndice + 1) % state.slashItens.length;
        renderSlashMenu(state.slashItens);
        return;
      }
      if (e.key === "ArrowUp") {
        e.preventDefault();
        state.slashIndice = (state.slashIndice - 1 + state.slashItens.length) % state.slashItens.length;
        renderSlashMenu(state.slashItens);
        return;
      }
      if (e.key === "Tab" || (e.key === "Enter" && !e.shiftKey)) {
        e.preventDefault();
        aplicarPlaybookSlash(state.slashItens[state.slashIndice]);
        return;
      }
      if (e.key === "Escape") {
        e.preventDefault();
        fecharSlashMenu();
        return;
      }
    }
    if (e.key === "Enter" && !e.shiftKey) {
      e.preventDefault();
      el.formChat.requestSubmit();
    }
  });

  if (el.slashMenu) {
    el.slashMenu.addEventListener("click", (e) => {
      const btn = e.target.closest("[data-slash-idx]");
      if (!btn) return;
      const idx = Number(btn.dataset.slashIdx);
      if (Number.isInteger(idx) && state.slashItens[idx]) {
        aplicarPlaybookSlash(state.slashItens[idx]);
      }
    });
  }

  el.formChat.addEventListener("submit", (e) => {
    e.preventDefault();
    enviarPergunta(el.inputMensagem.value);
  });

  // Upload por botão clipe, remoção de chip, Ctrl+V (prints/arquivos), Drag & Drop e Lightbox
  if (el.btnAnexar && el.inputAnexos) {
    el.btnAnexar.addEventListener("click", () => {
      if (state.streaming) return;
      el.inputAnexos.value = "";
      el.inputAnexos.click();
    });
    el.inputAnexos.addEventListener("change", () => {
      if (el.inputAnexos.files && el.inputAnexos.files.length) {
        adicionarArquivosPendentes(el.inputAnexos.files);
      }
      el.inputAnexos.value = "";
    });
  }

  if (el.composerAnexos) {
    el.composerAnexos.addEventListener("click", (e) => {
      const remBtn = e.target.closest("[data-remove-attach]");
      if (remBtn) {
        e.stopPropagation();
        removerAnexoPendente(remBtn.dataset.removeAttach);
        return;
      }
      const zoomEl = e.target.closest("[data-lightbox-url]");
      if (zoomEl) {
        abrirLightboxImagem(zoomEl.dataset.lightboxUrl, zoomEl.dataset.lightboxTitle);
      }
    });
  }

  if (el.messagesContainer) {
    el.messagesContainer.addEventListener("click", (e) => {
      const zoomBtn = e.target.closest("[data-lightbox-url]");
      if (zoomBtn) {
        abrirLightboxImagem(zoomBtn.dataset.lightboxUrl, zoomBtn.dataset.lightboxTitle);
        return;
      }
      const codeBtn = e.target.closest(".code-copy-btn");
      if (codeBtn) {
        const wrap = codeBtn.closest(".code-block-wrap");
        const codeEl = wrap && wrap.querySelector("pre code");
        if (codeEl) {
          navigator.clipboard.writeText(codeEl.textContent || "").then(() => {
            codeBtn.textContent = "Copiado";
            setTimeout(() => (codeBtn.textContent = "Copiar"), 1500);
          });
        }
        return;
      }
      const csvBtn = e.target.closest(".table-csv-btn");
      if (csvBtn) {
        const wrap = csvBtn.closest(".table-wrap");
        const tableEl = wrap && wrap.querySelector("table");
        if (tableEl) {
          const csv = extrairTabelaCsv(tableEl);
          const blob = new Blob([csv], { type: "text/csv;charset=utf-8" });
          const url = URL.createObjectURL(blob);
          const a = document.createElement("a");
          a.href = url;
          a.download = `tabela_${slugArquivo(el.tituloAtivo ? el.tituloAtivo.textContent : "noc")}.csv`;
          document.body.appendChild(a);
          a.click();
          a.remove();
          setTimeout(() => URL.revokeObjectURL(url), 1000);
        }
      }
    });
  }

  if (el.btnFecharLightbox) {
    el.btnFecharLightbox.addEventListener("click", fecharLightboxImagem);
  }
  if (el.anexoLightbox) {
    el.anexoLightbox.addEventListener("click", (e) => {
      if (e.target === el.anexoLightbox) fecharLightboxImagem();
    });
  }
  document.addEventListener("keydown", (e) => {
    if (e.key === "Escape") fecharLightboxImagem();
  });

  // Colar prints/arquivos diretamente no campo do chat (Ctrl+V)
  el.inputMensagem.addEventListener("paste", (e) => {
    const dt = e.clipboardData;
    if (!dt || !dt.items) return;
    const arquivosColados = [];
    for (const item of dt.items) {
      if (item.kind === "file") {
        const f = item.getAsFile();
        if (f) arquivosColados.push(f);
      }
    }
    if (arquivosColados.length) {
      e.preventDefault();
      adicionarArquivosPendentes(arquivosColados);
    }
  });

  // Arrastar e soltar arquivos sobre o composer ou área do chat
  let dragDepth = 0;
  const alvosDrop = [el.formChat, el.chatFeed].filter(Boolean);
  alvosDrop.forEach((alvo) => {
    alvo.addEventListener("dragenter", (e) => {
      if (!e.dataTransfer || !Array.from(e.dataTransfer.types || []).includes("Files")) return;
      e.preventDefault();
      dragDepth += 1;
      el.formChat.classList.add("drag-over");
    });
    alvo.addEventListener("dragover", (e) => {
      if (!e.dataTransfer || !Array.from(e.dataTransfer.types || []).includes("Files")) return;
      e.preventDefault();
      e.dataTransfer.dropEffect = "copy";
    });
    alvo.addEventListener("dragleave", (e) => {
      if (!e.dataTransfer || !Array.from(e.dataTransfer.types || []).includes("Files")) return;
      dragDepth = Math.max(0, dragDepth - 1);
      if (dragDepth === 0) el.formChat.classList.remove("drag-over");
    });
    alvo.addEventListener("drop", (e) => {
      if (!e.dataTransfer || !e.dataTransfer.files || !e.dataTransfer.files.length) return;
      e.preventDefault();
      dragDepth = 0;
      el.formChat.classList.remove("drag-over");
      adicionarArquivosPendentes(e.dataTransfer.files);
    });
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
        await carregarPastas();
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

  /* ---------------------------------------------------------------------- */
  /* Paleta de Comandos (Ctrl+K / Cmd+K)                                    */
  /* ---------------------------------------------------------------------- */

  function normalizarBuscaCmd(s) {
    return String(s || "")
      .normalize("NFD")
      .replace(/[\u0300-\u036f]/g, "")
      .toLowerCase();
  }

  function montarItensPaleta(termoBruto) {
    const q = normalizarBuscaCmd(termoBruto).trim();
    const admin = ehAdmin();
    const itens = [];

    const add = (grupo, titulo, sub, tag, acao) => {
      if (q) {
        const hay = normalizarBuscaCmd(`${grupo} ${titulo} ${sub} ${tag}`);
        if (!hay.includes(q)) return;
      }
      itens.push({ grupo, titulo, sub, tag, acao });
    };

    // 1. Ações rápidas
    add("Ações", "Nova verificação", "Abrir conversa limpa no chat", "Chat", () => novaVerificacao());
    add("Ações", "Alternar tema claro / escuro", "Troca entre modo claro e escuro", "Visual", () => alternarTema());
    if (state.conversaId && el.messagesContainer.children.length > 0) {
      add("Ações", "Imprimir / Salvar conversa em PDF", "Abrir versão A4 limpa para PDF", "PDF", () => imprimirConversaPdf());
      add("Ações", "Exportar conversa em Markdown", "Baixar arquivo .md do histórico", ".md", () => exportarConversaMarkdown());
    }

    // 2. Consultas Rápidas (respeitando RBAC)
    const rapidas = [
      ["infra", "Infra Ativa (Zabbix)", "Problemas abertos em tempo real (0 tokens)", false],
      ["feed_alertas", "Alertas ao Vivo", "Espelho dos disparos do Telegram (#ALT)", false],
      ["ixc", "Cliente IXC", "Radius, sinal óptico, contrato e radacct", false],
      ["olt", "PON / OLT (SmartOLT + Zabbix)", "Saúde PON a PON por OLT", false],
      ["smartolt", "SmartOLT (Quedas & ONUs)", "Quedas PON, sinal crítico e busca de ONU", false],
      ["sites_externos", "Sites & Serviços Externos", "Sondas Ravicor (YouTube, WhatsApp, DNS) e Downdetector", false],
      ["ravicor", "Rede Ravicor", "OLTs, sinal baixo, BRAS, DNS e alertas", false],
      ["flow", "Flow / Anti-DDoS (Ravicor)", "Tráfego ao vivo, anomalias e eventos DDoS", true],
      ["plantao", "Relatórios de Plantão", "Gerar e baixar relatórios 08h–18h / 18h–08h", true],
      ["filtros", "Filtros do Telegram", "Configurar severidades e regras hot-reload", true],
      ["saude", "Saúde das APIs", "Conectividade Zabbix, IXC, Ravicor, SmartOLT e IA", true],
      ["consumo", "Consumo IA (R$)", "Tokens, gráficos 14d e custos por modelo", true],
      ["usuarios", "Usuários & Perfis", "Gerenciar contas Suporte e Administrador", true],
      ["auditoria", "Trilha de Auditoria", "Log de logins, ações admin e Helium/Neon", true],
    ];
    rapidas.forEach(([id, nome, desc, soAdmin]) => {
      if (soAdmin && !admin) return;
      add("Consultas Rápidas", nome, desc, "0 tokens", () => abrirQuickPanel(id));
    });

    // 3. Playbooks /
    obterPlaybooksSlash().forEach((p) => {
      add("Playbooks", `${p.cmd} — ${p.tag}`, p.desc, "Playbook", () => {
        fecharQuickPanel();
        aplicarPlaybookSlash(p);
      });
    });

    // 4. Pastas
    (state.pastas || []).forEach((p) => {
      add("Pastas", p.nome, `${p.total_conversas ?? 0} conversa(s) vinculada(s)`, "Pasta", () => {
        state.filtroPastaId = p.id;
        renderListaPastas();
        carregarConversas(el.buscaConversas ? el.buscaConversas.value : "");
      });
    });

    // 5. Conversas recentes
    (state.conversas || []).slice(0, 20).forEach((c) => {
      const cat = rotuloCategoria(c.categoria);
      add(
        "Conversas",
        c.titulo || "Verificação NOC",
        `${nomeModeloCurto(c.modelo)} · ${fmtDataCurta(c.atualizada_em)}`,
        cat || (c.fixada ? "Fixada" : "Chat"),
        () => abrirConversa(c.id)
      );
    });

    return itens.slice(0, 30);
  }

  function renderPaletaComandos() {
    if (!el.cmdList) return;
    const itens = montarItensPaleta(el.cmdInput ? el.cmdInput.value : "");
    state.cmdItens = itens;
    state.cmdIndice = Math.min(state.cmdIndice, Math.max(0, itens.length - 1));
    if (!itens.length) {
      el.cmdList.innerHTML = `<div style="padding:18px;text-align:center;font-size:12.5px;color:var(--text-muted);">Nenhum resultado encontrado.</div>`;
      return;
    }
    let grupoAtual = "";
    const html = [];
    itens.forEach((it, idx) => {
      if (it.grupo !== grupoAtual) {
        grupoAtual = it.grupo;
        html.push(`<div class="cmd-group-label">${esc(grupoAtual)}</div>`);
      }
      html.push(`
        <button class="cmd-item ${idx === state.cmdIndice ? "active" : ""}" type="button" data-cmd-idx="${idx}">
          <div class="cmd-item-main">
            <span class="cmd-item-title">${esc(it.titulo)}</span>
            <span class="cmd-item-sub">${esc(it.sub)}</span>
          </div>
          <span class="cmd-item-tag">${esc(it.tag)}</span>
        </button>`);
    });
    el.cmdList.innerHTML = html.join("");
    const ativo = el.cmdList.querySelector(".cmd-item.active");
    if (ativo && typeof ativo.scrollIntoView === "function") {
      ativo.scrollIntoView({ block: "nearest" });
    }
  }

  function abrirPaletaComandos() {
    if (!el.cmdPalette || !state.auth.autenticado) return;
    state.cmdAberto = true;
    state.cmdIndice = 0;
    if (el.cmdInput) el.cmdInput.value = "";
    el.cmdPalette.classList.remove("hidden");
    renderPaletaComandos();
    if (el.cmdInput) el.cmdInput.focus();
  }

  function fecharPaletaComandos() {
    state.cmdAberto = false;
    state.cmdItens = [];
    state.cmdIndice = 0;
    if (el.cmdPalette) el.cmdPalette.classList.add("hidden");
  }

  function executarItemPaleta(idx) {
    const item = state.cmdItens[idx];
    if (!item || typeof item.acao !== "function") return;
    fecharPaletaComandos();
    item.acao();
  }

  if (el.btnCmdPalette) {
    el.btnCmdPalette.addEventListener("click", abrirPaletaComandos);
  }
  if (el.cmdPalette) {
    el.cmdPalette.addEventListener("click", (e) => {
      if (e.target === el.cmdPalette) fecharPaletaComandos();
    });
  }
  if (el.cmdInput) {
    el.cmdInput.addEventListener("input", () => {
      state.cmdIndice = 0;
      renderPaletaComandos();
    });
    el.cmdInput.addEventListener("keydown", (e) => {
      if (!state.cmdAberto) return;
      if (e.key === "ArrowDown") {
        e.preventDefault();
        if (state.cmdItens.length) {
          state.cmdIndice = (state.cmdIndice + 1) % state.cmdItens.length;
          renderPaletaComandos();
        }
      } else if (e.key === "ArrowUp") {
        e.preventDefault();
        if (state.cmdItens.length) {
          state.cmdIndice = (state.cmdIndice - 1 + state.cmdItens.length) % state.cmdItens.length;
          renderPaletaComandos();
        }
      } else if (e.key === "Enter") {
        e.preventDefault();
        executarItemPaleta(state.cmdIndice);
      } else if (e.key === "Escape") {
        e.preventDefault();
        fecharPaletaComandos();
      }
    });
  }
  if (el.cmdList) {
    el.cmdList.addEventListener("click", (e) => {
      const btn = e.target.closest("[data-cmd-idx]");
      if (!btn) return;
      executarItemPaleta(Number(btn.dataset.cmdIdx));
    });
  }
  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && String(e.key || "").toLowerCase() === "k") {
      e.preventDefault();
      if (state.cmdAberto) fecharPaletaComandos();
      else abrirPaletaComandos();
    } else if (e.key === "Escape" && state.cmdAberto) {
      fecharPaletaComandos();
    }
  });

  // Boot
  definirPaleta(document.documentElement.getAttribute("data-palette") || localStorage.getItem("noc_palette") || "azul");
  definirAbaRapida(localStorage.getItem("noc_quick_tab") || "noc");
  inicializarSessao();
})();
