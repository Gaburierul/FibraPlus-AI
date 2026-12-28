"use strict";

/* Painéis de consulta rápida (0 tokens de IA): Zabbix, IXC, Ravicor, SmartOLT e Consumo. */
(function (ns) {
  ns.createQuickPanels = function ({
    state,
    el,
    esc,
    fmtBrl,
    fecharSidebarMobile,
    carregarRelatoriosPlantao,
    abrirFiltrosAlertas,
    abrirFeedAlertas,
    fecharFeedAlertas,
    abrirGestaoUsuarios,
    abrirAuditoria,
    investigarNoChat,
  }) {
  const { renderLineChartSvg, renderBarChartSvg, renderSegmentedBarSvg } = window.NocPainel.utils;
  // Delegação única para todos os botões "Investigar" por linha das Consultas Rápidas
  if (el.quickPanelBody && !el.quickPanelBody.dataset.investigarBound) {
    el.quickPanelBody.dataset.investigarBound = "1";
    el.quickPanelBody.addEventListener("click", (e) => {
      const btn = e.target.closest("[data-investigar-prompt]");
      if (!btn || typeof investigarNoChat !== "function") return;
      e.stopPropagation();
      const prompt = btn.dataset.investigarPrompt || "";
      if (prompt) investigarNoChat(prompt);
    });
  }

  function btnInvestigarLinha(promptTexto, titulo = "Abrir investigação focada neste item no chat") {
    return `<button class="btn-row-investigar" type="button" data-investigar-prompt="${esc(promptTexto)}" title="${esc(titulo)}">Investigar</button>`;
  }
  /* ---------------------------------------------------------------------- */
  /* Painel de Consultas Rápidas (0 tokens de IA)                           */
  /* ---------------------------------------------------------------------- */

  function fecharQuickPanel() {
    if (fecharFeedAlertas) fecharFeedAlertas();
    el.quickPanel.classList.add("hidden");
    el.quickPanel.classList.remove("quick-panel-tall");
    state.quickMode = null;
    document.querySelectorAll(".quick-btn, .cost-pill-btn").forEach((b) => b.classList.remove("active"));
  }

  function abrirQuickPanel(modo) {
    const adminModos = new Set(["filtros", "plantao", "flow", "consumo", "saude", "usuarios", "auditoria"]);
    const ehAdmin = Boolean(state.auth && state.auth.papel === "admin");
    if (adminModos.has(modo) && !ehAdmin) {
      return;
    }
    if (modo !== "feed_alertas" && fecharFeedAlertas) fecharFeedAlertas();
    state.quickMode = modo;
    state.quickPromptContext = "";
    el.quickPanel.classList.remove("hidden");
    el.quickPanel.classList.toggle(
      "quick-panel-tall",
      modo === "plantao" || modo === "filtros" || modo === "feed_alertas" || modo === "usuarios" || modo === "auditoria"
    );
    el.btnQuickEnviarChat.classList.toggle(
      "hidden",
      modo === "consumo" || modo === "plantao" || modo === "filtros" || modo === "feed_alertas" || modo === "usuarios" || modo === "auditoria"
    );
    document.querySelectorAll(".quick-btn, .cost-pill-btn").forEach((b) => {
      b.classList.toggle("active", b.dataset.quick === modo);
    });
    fecharSidebarMobile();

    if (modo === "sites_externos") {
      el.quickPanelTitle.textContent = "Sites & Serviços Externos (Ravicor)";
      el.quickPanelSub.textContent = "Sondas de latência/perda para sites, rotas e DNS externo + catálogo Downdetector (histórico sob demanda).";
      el.quickPanelControls.innerHTML = `
        <div class="quick-subtabs" id="q-ext-tabs">
          <button class="filter-pill active" data-emodo="sites_externos" type="button">Sondas (Sites · Rotas · DNS)</button>
          <button class="filter-pill" data-emodo="servicos" type="button">Catálogo Downdetector</button>
        </div>
        <input class="quick-input" id="q-ext-termo" placeholder="Filtrar site, rota, DNS ou serviço (ex.: YouTube, WhatsApp, PIX)..." />
        <button class="btn-primary btn-sm" id="q-ext-go" type="button">Atualizar</button>`;
      let extModo = "sites_externos";
      const rodarExt = () => executarQuickSitesExternos(extModo);
      el.quickPanelControls.querySelectorAll("[data-emodo]").forEach((btn) => {
        btn.onclick = () => {
          extModo = btn.dataset.emodo;
          el.quickPanelControls.querySelectorAll("[data-emodo]").forEach((b) =>
            b.classList.toggle("active", b.dataset.emodo === extModo)
          );
          rodarExt();
        };
      });
      document.getElementById("q-ext-go").onclick = rodarExt;
      document.getElementById("q-ext-termo").onkeydown = (e) => {
        if (e.key === "Enter") rodarExt();
      };
      rodarExt();
    } else if (modo === "flow") {
      el.quickPanelTitle.textContent = "Ravicor Flow & Anti-DDoS";
      el.quickPanelSub.textContent = "Tráfego ao vivo, anomalias de baseline, eventos DDoS, top ASNs, BGP e saúde do coletor.";
      el.quickPanelControls.innerHTML = `
        <div class="quick-subtabs" id="q-flow-tabs">
          <button class="filter-pill active" data-fmodo="resumo" type="button">Visão Geral</button>
          <button class="filter-pill" data-fmodo="ao_vivo" type="button">Ao Vivo (Interfaces)</button>
          <button class="filter-pill" data-fmodo="eventos" type="button">Eventos DDoS</button>
          <button class="filter-pill" data-fmodo="top" type="button">Top ASNs</button>
          <button class="filter-pill" data-fmodo="bgp" type="button">Peers BGP</button>
          <button class="filter-pill" data-fmodo="saude" type="button">Saúde Coletor</button>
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
      const podeRbl = Boolean(state.auth && state.auth.permissoes && state.auth.permissoes.rbl);
      el.quickPanelTitle.textContent = podeRbl
        ? "Rede Ravicor — OLTs, BRAS, RBL, DNS e Sensores"
        : "Rede Ravicor — OLTs, BRAS, DNS e Sensores";
      el.quickPanelSub.textContent = "Leitura seletiva por módulo nos dados operacionais do Ravicor v7.2.";
      el.quickPanelControls.innerHTML = `
        <div class="quick-subtabs" id="q-ravi-tabs">
          <button class="filter-pill active" data-rmodo="olts" type="button">OLTs &amp; Incidentes</button>
          <button class="filter-pill" data-rmodo="sinal_baixo" type="button">Sinal Baixo (RX)</button>
          <button class="filter-pill" data-rmodo="bras" type="button">BRAS / PPPoE</button>
          ${podeRbl ? '<button class="filter-pill" data-rmodo="rbl" type="button">IPs em RBL</button>' : ""}
          <button class="filter-pill" data-rmodo="dns" type="button">DNS</button>
          <button class="filter-pill" data-rmodo="alertas" type="button">Alertas Sensores</button>
        </div>
        <input class="quick-input" id="q-ravi-termo" placeholder="${podeRbl ? "Filtrar OLT, IP público, domínio ou dispositivo..." : "Filtrar OLT, domínio ou dispositivo..."}" />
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
      el.quickPanelTitle.textContent = "SmartOLT — Quedas PON, OLTs e ONUs";
      el.quickPanelSub.textContent = "Leitura com cache e proteção de cota (sem polling automático).";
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
        <input class="quick-input" id="q-so-pon" style="max-width:170px;" placeholder="PON/GPON (ex.: 1/4, gpon 2/1)" title="Filtra por board/port (ex.: 1/4 ou 1/2/4) ou tipo GPON/EPON" />
        <button class="btn-primary btn-sm" id="q-so-go" type="button">Atualizar</button>`;
      let soModo = "resumo";
      const inpTermo = document.getElementById("q-so-termo");
      const inpPon = document.getElementById("q-so-pon");
      const selNivel = document.getElementById("q-so-nivel");
      const btnGo = document.getElementById("q-so-go");
      const atualizarControlesSo = () => {
        selNivel.classList.toggle("hidden", soModo !== "sinal_baixo");
        if (soModo === "buscar") {
          inpTermo.placeholder = "Serial (completo ou trecho), nome/login, external_id ou CTO...";
          btnGo.textContent = "Buscar";
        } else {
          inpTermo.placeholder = "Filtrar por OLT SmartOLT (ex.: Central, POP-A)...";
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
          if (soModo === "buscar" && !inpTermo.value.trim() && !inpPon.value.trim()) {
            el.quickPanelBody.innerHTML = `<div class="live-status text-muted">Informe o serial (SN), nome/login, CTO ou filtro de PON e clique em <strong>Buscar</strong>.</div>`;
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
      inpPon.onkeydown = (e) => {
        if (e.key === "Enter") rodarSo();
      };
      atualizarControlesSo();
      rodarSo();
    } else if (modo === "plantao") {
      el.quickPanelTitle.textContent = "Relatórios de Plantão";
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
    } else if (modo === "feed_alertas") {
      el.quickPanelTitle.textContent = "Alertas ao Vivo (Espelho do Telegram)";
      el.quickPanelSub.textContent = "Exibe os mesmos alertas e a mesma formatação disparados no Telegram, com clique para copiar e filtrar por #ALT_XXXX.";
      if (abrirFeedAlertas) abrirFeedAlertas();
    } else if (modo === "filtros") {
      el.quickPanelTitle.textContent = "Filtros & Alertas do Telegram";
      el.quickPanelSub.textContent = "Sincronizado com config/filtros_alertas.json (hot-reload imediato no webhook) + histórico #ALT.";
      if (abrirFiltrosAlertas) abrirFiltrosAlertas();
    } else if (modo === "usuarios") {
      el.quickPanelTitle.textContent = "Usuários & Perfis de Acesso";
      el.quickPanelSub.textContent = "Crie contas de Suporte (somente NVIDIA) ou Administrador, redefina senhas e revogue sessões em tempo real.";
      if (abrirGestaoUsuarios) abrirGestaoUsuarios();
    } else if (modo === "auditoria") {
      el.quickPanelTitle.textContent = "Trilha de Auditoria & Segurança";
      el.quickPanelSub.textContent = "Log consolidado de logins, ações administrativas, filtros do Telegram, anexos e uso de Helium/Neon.";
      if (abrirAuditoria) abrirAuditoria();
    } else if (modo === "consumo") {
      el.quickPanelTitle.textContent = "Consumo estimado de IA (R$)";
      el.quickPanelSub.textContent = "Tokens e custos estimados de NVIDIA NIM e Gemini (logs/envios.jsonl + histórico do painel).";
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
        <input class="quick-input" id="q-ixc-termo" placeholder="Login (parcial/exato), serial/MAC, IP, CTO ou #12345" />
        <button class="btn-primary btn-sm" id="q-ixc-go" type="button">Consultar IXC</button>`;
      el.quickPanelBody.innerHTML = `<p class="text-muted m-0">Informe um login, MAC, serial da ONU, IP ou <code>#id_cliente</code> acima e clique em <strong>Consultar IXC</strong>.</p>`;
      const inp = document.getElementById("q-ixc-termo");
      document.getElementById("q-ixc-go").onclick = () => executarQuickIxc(inp.value);
      inp.onkeydown = (e) => {
        if (e.key === "Enter") executarQuickIxc(inp.value);
      };
      inp.focus();
    } else if (modo === "olt") {
      el.quickPanelTitle.textContent = "PON / OLT — SmartOLT & Zabbix";
      el.quickPanelSub.textContent = "Nomenclatura amigável SmartOLT com filtro por PON (slot/porta) e GPON/EPON, cruzada com LOSS/DyingGasp do Zabbix.";
      el.quickPanelControls.innerHTML = `
        <select class="quick-select" id="q-olt-select"><option value="">Carregando OLTs...</option></select>
        <input class="quick-input" id="q-olt-pon" style="max-width:165px;" placeholder="PON (ex.: 1/4, 2/1)" title="Filtra por board/port (ex.: 1/4 ou 1/2/4)" />
        <select class="quick-select" id="q-olt-tipo" aria-label="Tipo PON">
          <option value="">Todos (GPON/EPON)</option>
          <option value="GPON">Somente GPON</option>
          <option value="EPON">Somente EPON</option>
        </select>
        <label style="display:inline-flex;align-items:center;gap:5px;font-size:12px;color:var(--text-secondary);white-space:nowrap;">
          <input type="checkbox" id="q-olt-so-prob" /> Só com queda/offline
        </label>
        <button class="btn-primary btn-sm" id="q-olt-go" type="button">Analisar OLT</button>`;
      el.quickPanelBody.innerHTML = `<p class="text-muted m-0">Selecione uma OLT acima para inspecionar as portas PON/GPON (SmartOLT + Zabbix).</p>`;
      carregarListaOlts();
      const sel = document.getElementById("q-olt-select");
      const inpPon = document.getElementById("q-olt-pon");
      const selTipo = document.getElementById("q-olt-tipo");
      const chkProb = document.getElementById("q-olt-so-prob");
      const rodarOlt = () => {
        if (sel.value) executarQuickOlt(sel.value);
      };
      document.getElementById("q-olt-go").onclick = rodarOlt;
      sel.onchange = rodarOlt;
      selTipo.onchange = rodarOlt;
      chkProb.onchange = rodarOlt;
      inpPon.onkeydown = (e) => {
        if (e.key === "Enter") rodarOlt();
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

      const mostrarTipo = escopo === "todos";
      const rows = probs.length
        ? probs
            .map((p) => {
              const promptItem = `Investigue especificamente o incidente ativo no equipamento ${p.host}: "${p.problema}" (severidade ${p.severidade}, início ${p.desde}). Traga métricas atuais, histórico recente, possível causa raiz e correlações técnicas.`;
              return `<tr>
                <td>${sevBadge(p.severidade_num, p.severidade)}${mostrarTipo ? ` <span class="badge badge-neutral">${p.tipo === "cliente" ? "Cliente" : "Infra"}</span>` : ""}</td>
                <td class="mono">${esc(p.host)}</td>
                <td>${esc(p.problema)}</td>
                <td class="mono">${esc(p.desde)}</td>
                <td>${btnInvestigarLinha(promptItem)}</td>
              </tr>`;
            })
            .join("")
        : `<tr><td colspan="5" class="text-ok-bold">Nenhum problema ativo para este filtro.</td></tr>`;

      const notaOrdem = mostrarTipo
        ? `<div class="quick-strip">Ordenação cronológica ativa (incidentes mais recentes primeiro, combinando infraestrutura e clientes).</div>`
        : "";

      el.quickPanelBody.innerHTML = `
        <div class="kpi-row">
          <div class="kpi-card"><span class="kpi-label">Infra ativa</span><span class="kpi-val">${esc(d.total_infra)}</span></div>
          <div class="kpi-card"><span class="kpi-label">Clientes / ONUs</span><span class="kpi-val">${esc(d.total_clientes)}</span></div>
          <div class="kpi-card"><span class="kpi-label">Atualizado</span><span class="kpi-val" style="font-size:13px;">${esc(d.consulta_em)}</span></div>
        </div>
        ${notaOrdem}
        <div class="table-wrap">
          <table class="noc-table">
            <thead><tr><th>Severidade${mostrarTipo ? " / Tipo" : ""}</th><th>Equipamento</th><th>Problema</th><th>Horário</th><th>Ação</th></tr></thead>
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

      const topo = d.topologia || {};
      const provIa = d.provedores_ia || {};
      const iaLabel = provIa.nvidia_configurada
        ? `<span class="badge badge-ok">NVIDIA NIM</span>`
        : provIa.gemini_configurada
          ? `<span class="badge badge-neutral">Gemini</span>`
          : `<span class="badge badge-danger">Sem chave</span>`;
      const topoBadge = topo.disponivel
        ? `<span class="badge badge-ok">${esc(topo.equipamentos)} eq · ${esc(topo.enlaces_ospf)} OSPF</span>`
        : `<span class="badge badge-warn">Ausente</span>`;

      el.quickPanelBody.innerHTML = `
        <div class="kpi-row">
          <div class="kpi-card">
            <span class="kpi-label">API Zabbix</span>
            <span class="kpi-val kpi-val-sm">${zbx.ok ? `<span class="badge badge-ok">Online · ${zbx.latencia_ms} ms</span>` : `<span class="badge badge-danger">Indisponível</span>`}</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label">API IXC (Leitura)</span>
            <span class="kpi-val kpi-val-sm">${ixc.ok ? `<span class="badge badge-ok">Online · ${ixc.latencia_ms} ms</span>` : `<span class="badge badge-danger">Indisponível</span>`}</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label">API Ravicor (Leitura)</span>
            <span class="kpi-val kpi-val-sm">${ravi.ok ? `<span class="badge badge-ok">Online · ${ravi.latencia_ms} ms</span>` : `<span class="badge badge-danger">Indisponível</span>`}</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label">API SmartOLT (Leitura)</span>
            <span class="kpi-val kpi-val-sm">${soBadge}</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label">Base Topológica</span>
            <span class="kpi-val kpi-val-sm">${topoBadge}</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label">Provedor IA</span>
            <span class="kpi-val kpi-val-sm">${iaLabel}${provIa.fallback_gemini_ativo && provIa.nvidia_configurada ? ' <span class="badge badge-neutral">+ Fallback Gemini</span>' : ""}</span>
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
        ONLINE_COM_OS: "badge-warn",
        ONLINE_INSTAVEL: "badge-warn",
        ONLINE_SINAL_DEGRADADO: "badge-danger",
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
      const soVivo = d.smartolt_ao_vivo || null;
      const ctoCtx = d.contexto_cto_pon || null;
      const veredito = d.veredito || null;
      const estRad = d.analise_estabilidade || {};
      const soCands = d.smartolt_candidatos || [];
      const soOut = d.smartolt_outage_pon || null;

      let vereditoHtml = "";
      if (veredito && veredito.resumo_tecnico) {
        const vCls =
          veredito.causa_provavel === "NORMAL"
            ? "badge-ok"
            : ["BLOQUEIO_ADMINISTRATIVO", "FLAPPING_INSTABILIDADE", "PPPOE_ROTEADOR_OU_BRAS"].includes(veredito.causa_provavel)
            ? "badge-warn"
            : "badge-danger";
        const ctoChip = ctoCtx
          ? `<span>${esc(ctoCtx.escopo)} <code>${esc(ctoCtx.odb || ctoCtx.pon || "-")}</code>: <strong>${esc(ctoCtx.online)}/${esc(ctoCtx.total_amostra)}</strong> online (${esc(ctoCtx.los)} LOS · ${esc(ctoCtx.power_fail)} PWR${ctoCtx.rx_mediana_dbm !== null && ctoCtx.rx_mediana_dbm !== undefined ? ` · mediana ${esc(ctoCtx.rx_mediana_dbm)} dBm` : ""})</span>`
          : "";
        const radChip =
          estRad.sessoes_analisadas > 0
            ? `<span>Radius: <strong>${esc(estRad.quedas_24h ?? 0)}</strong> quedas/24h (${esc(estRad.quedas_2h ?? 0)} em 2h${estRad.ultima_causa_desconexao ? ` · ${esc(estRad.ultima_causa_desconexao)}` : ""})</span>`
            : "";
        const vivoChip = soVivo
          ? `<span class="badge badge-warn">Ao vivo OLT: ${esc(soVivo.status || "?")} (${esc(soVivo.signal_1310 || "-")})</span>`
          : "";
        vereditoHtml = `
          <div class="quick-detail-box" style="margin-bottom:10px;">
            <div class="quick-strip-flex">
              <span class="badge ${vCls}">${esc(veredito.causa_provavel)}</span>
              <span>Escopo: <strong>${esc(veredito.escopo)}</strong></span>
              <span>Confiança: <strong>${esc(veredito.confianca)}</strong></span>
              ${vivoChip}
            </div>
            <div class="mt-8"><strong>Veredito cruzado:</strong> ${esc(veredito.resumo_tecnico)}</div>
            ${ctoChip || radChip ? `<div class="quick-strip-flex mt-8 text-muted">${ctoChip}${radChip}</div>` : ""}
          </div>`;
      }

      let smartoltHtml = "";
      if (soOnu) {
        const stLow = String(soOnu.status || "").toLowerCase();
        const stClsSo = stLow === "online" ? "badge-ok" : stLow === "los" ? "badge-danger" : "badge-warn";
        const outBadge = soOut
          ? `<div class="error-banner" style="margin:6px 0;padding:6px 10px;font-size:12px;">⚠ PON ${esc(soOut.pon)} em queda ativa no SmartOLT (${esc(String(soOut.causa || "").replace(/_/g, " ").toUpperCase())} — ${esc(soOut.los ?? 0)} LOS / ${esc(soOut.power_fail ?? 0)} PWR / ${esc(soOut.offline ?? 0)} OFF).</div>`
          : "";
        const acoesSo = soOnu.external_id
          ? `<button class="btn-secondary btn-sm btn-xs" data-ixc-so-act="historico" data-ixc-so-eid="${esc(soOnu.external_id)}" type="button">Hist. 24h</button>
             <button class="btn-secondary btn-sm btn-xs" data-ixc-so-act="tempo_real" data-ixc-so-eid="${esc(soOnu.external_id)}" type="button">Ao vivo</button>`
          : "-";
        smartoltHtml = `
          <h4 class="quick-subhead">SmartOLT (óptico / CTO)</h4>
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
              <td><button class="btn-secondary btn-sm btn-xs" data-ixc-pick="${esc(c.sn || c.username || c.nome || "")}" type="button">Abrir</button></td>
            </tr>`
          )
          .join("");
        smartoltHtml = `
          <h4 class="quick-subhead">Múltiplas ONUs encontradas no SmartOLT (${soCands.length})</h4>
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
        ${vereditoHtml}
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
      const resp = await fetch("/api/rapido/olts-lista");
      const d = await resp.json();
      const olts = d.olts || [];
      const origemRotulo = d.fonte === "smartolt" ? "SmartOLT" : "Zabbix";
      sel.innerHTML =
        `<option value="">Selecione uma OLT (${olts.length} · ${origemRotulo})...</option>` +
        olts
          .map((o) => {
            const val = o.fonte === "smartolt" ? `id:${o.id}` : o.nome;
            const hw = o.hardware ? ` · ${o.hardware}` : "";
            const venc = o.vencida ? " [assinatura vencida]" : "";
            return `<option value="${esc(val)}">${esc(o.nome)}${esc(hw)}${venc}</option>`;
          })
          .join("");
    } catch (_) {
      sel.innerHTML = `<option value="">Não foi possível listar OLTs</option>`;
    }
  }

  async function executarQuickOlt(alvoBruto) {
    const alvo = (alvoBruto || "").trim();
    if (!alvo) return;
    const pon = (document.getElementById("q-olt-pon")?.value || "").trim();
    const ponType = (document.getElementById("q-olt-tipo")?.value || "").trim();
    const soProb = Boolean(document.getElementById("q-olt-so-prob")?.checked);
    el.quickPanelBody.innerHTML = `<div class="live-status"><span class="spinner"></span>Consultando PONs da OLT...</div>`;
    try {
      const qs = new URLSearchParams();
      if (alvo.startsWith("id:")) {
        qs.set("olt_id", alvo.slice(3));
      } else {
        qs.set("host", alvo);
      }
      if (pon) qs.set("pon", pon);
      if (ponType) qs.set("pon_type", ponType);
      if (soProb) qs.set("somente_problema", "true");

      const resp = await fetch(`/api/rapido/olt-pon?${qs.toString()}`);
      const d = await resp.json();
      if (!d.ok) throw new Error(d.erro || "Falha ao consultar OLT");

      if (d.fonte === "smartolt") {
        const olt = d.olt || {};
        const saude = d.saude || {};
        const tot = d.totais_pon || {};
        const pons = d.portas_pon || [];
        const out = d.outages || {};
        const zbxComp = d.zabbix_complemento || null;
        state.quickPromptContext = `Analise a OLT ${olt.name || d.host}${pon ? ` (PON ${pon})` : ""}${ponType ? ` (${ponType})` : ""}: cruze SmartOLT (portas PON, quedas, CTOs, sinal médio e saúde da OLT), Zabbix e IXC.`;

        const pwrBadge =
          saude.power_state === "on_battery"
            ? '<span class="badge badge-danger">Em bateria</span>'
            : saude.power_state === "normal"
              ? '<span class="badge badge-ok">Energia normal</span>'
              : "";
        const zbxNota = zbxComp
          ? `<span>Zabbix: <span class="mono">${esc(zbxComp.host)}</span> (${esc((zbxComp.totais || {}).loss ?? 0)} LOSS / ${esc((zbxComp.totais || {}).dyinggasp ?? 0)} DyingGasp)</span>`
          : "";
        const stripHtml = `<div class="quick-strip quick-strip-flex">
          <strong>${esc(olt.name || d.host)}</strong>
          ${olt.olt_hardware_version ? `<span class="badge badge-neutral">${esc(olt.olt_hardware_version)}</span>` : ""}
          <span>Uptime <span class="mono">${esc(saude.uptime || "-")}</span></span>
          <span>Temp. <span class="mono">${esc(saude.env_temp || "-")}</span></span>
          ${saude.voltage != null ? `<span>Tensão <span class="mono">${esc(saude.voltage)} V</span></span>` : ""}
          ${pwrBadge}
          ${zbxNota}
        </div>`;

        const rows = pons.length
          ? pons
              .map((p) => {
                const stUp = String(p.operational_status || "").toLowerCase() === "up";
                const outInfo = p.outage || null;
                const quedaHtml = outInfo
                  ? `<span class="badge ${outInfo.causa === "los" ? "badge-danger" : "badge-warn"}">${esc(String(outInfo.causa || "").replace(/_/g, " ").toUpperCase())}</span> <span class="mono">${esc(outInfo.los)}L/${esc(outInfo.power_fail)}P/${esc(outInfo.offline)}O</span>`
                  : Number(p.offline_onus_count || 0) > 0
                    ? `<span class="badge badge-warn">${esc(p.offline_onus_count)} off (${esc(p.percentual_queda)}%)</span>`
                    : `<span class="badge badge-ok">Normal</span>`;
                const sigVal = p.average_signal != null && p.average_signal !== "" ? `${p.average_signal} dBm` : "-";
                const ctoTxt = outInfo && outInfo.odb_names ? outInfo.odb_names.slice(0, 36) : p.description || "-";
                const promptPon = `Investigue especificamente a porta PON ${p.pon} (${p.pon_type || "GPON"}) da OLT ${olt.name || d.host}: verifique status, ONUs offline/LOS/Power fail, sinal óptico médio, CTOs afetadas e correlação com Zabbix e IXC.`;
                return `<tr>
                  <td class="mono"><strong>PON ${esc(p.pon)}</strong></td>
                  <td><span class="badge badge-neutral">${esc(p.pon_type || "GPON")}</span></td>
                  <td><span class="badge ${stUp ? "badge-ok" : "badge-danger"}">${esc(p.operational_status || "-")}</span></td>
                  <td class="mono">${esc(p.online_onus_count ?? 0)} / ${esc(p.onus_count ?? 0)}</td>
                  <td class="mono">${esc(sigVal)}</td>
                  <td class="mono">${esc(p.tx_power || "-")}</td>
                  <td>${quedaHtml}</td>
                  <td>${esc(ctoTxt)}</td>
                  <td>${btnInvestigarLinha(promptPon)}</td>
                </tr>`;
              })
              .join("")
          : `<tr><td colspan="9" class="text-ok-bold">Nenhuma porta PON encontrada para este filtro.</td></tr>`;

        el.quickPanelBody.innerHTML = `
          ${stripHtml}
          <div class="kpi-row">
            <div class="kpi-card"><span class="kpi-label">Portas PON</span><span class="kpi-val">${esc(tot.portas_filtradas ?? pons.length)} / ${esc(tot.portas_pon ?? pons.length)}</span></div>
            <div class="kpi-card"><span class="kpi-label">ONUs Online / Total</span><span class="kpi-val">${esc(tot.online_onus ?? 0)} / ${esc(tot.total_onus ?? 0)}</span></div>
            <div class="kpi-card"><span class="kpi-label">ONUs Offline</span><span class="kpi-val" style="color:${tot.offline_onus ? "var(--warn)" : "var(--ok)"};">${esc(tot.offline_onus ?? 0)}</span></div>
            <div class="kpi-card"><span class="kpi-label">PONs em queda</span><span class="kpi-val" style="color:${out.total_pons_outage ? "var(--danger)" : "var(--ok)"};">${esc(out.total_pons_outage ?? 0)}</span></div>
          </div>
          <div class="table-wrap">
            <table class="noc-table">
              <thead><tr><th>Porta PON</th><th>Tipo</th><th>Status</th><th>Online / Total</th><th>Sinal médio</th><th>TX OLT</th><th>Queda / Alerta</th><th>Descrição / CTOs</th><th>Ação</th></tr></thead>
              <tbody>${rows}</tbody>
            </table>
          </div>`;
        return;
      }

      // Fallback Zabbix
      const tot = d.totais || {};
      state.quickPromptContext = `Analise a saúde da OLT ${d.host}: cruze Zabbix (PONs com LOSS/DyingGasp e uplinks), SmartOLT e IXC.`;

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
        : `<tr><td colspan="7" class="text-ok-bold">Nenhuma porta PON com ONUs em LOSS/DyingGasp/Offline.</td></tr>`;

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
    if (state.auth && state.auth.permissoes && !state.auth.permissoes.consumo) return;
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
                <td>${String(m.regime || "").startsWith("NVIDIA") ? `<span class="badge badge-ok">NVIDIA NIM</span>` : String(m.regime || "").startsWith("Free Tier") || m.brl_economia_30d > 0 ? `<span class="badge badge-ok">Free Tier</span>` : `<span class="badge badge-neutral">Paid Tier</span>`}</td>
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

      const diasGraf = (c.diario_14d || []).slice().reverse();
      const temCusto = diasGraf.some((d) => Number(d.brl || 0) > 0);
      const chartConsumo = diasGraf.length
        ? renderBarChartSvg(
            diasGraf.map((d) => ({
              label: String(d.data || "").slice(0, 5),
              v: temCusto ? Number(d.brl || 0) : Number((d.chamadas_painel || 0) + (d.chamadas_webhook || 0)),
              tip: `${d.data}: ${fmtBrl(d.brl)} · ${d.chamadas_painel || 0} painel · ${d.chamadas_webhook || 0} webhook`,
            })),
            {
              titulo: temCusto
                ? "Custo diário estimado (últimos 14 dias)"
                : "Volume diário de chamadas IA (últimos 14 dias)",
              subtitulo: temCusto ? "R$ / dia" : "chamadas / dia",
              cor: "var(--primary)",
            }
          )
        : "";

      el.quickPanelBody.innerHTML = `
        <div class="kpi-row">
          <div class="kpi-card">
            <span class="kpi-label">Hoje (faturado)</span>
            <span class="kpi-val">${esc(fmtBrl(c.hoje?.brl))}</span>
            <span class="kpi-label kpi-sub">${esc(c.hoje?.chamadas_painel || 0)} painel · ${esc(c.hoje?.chamadas_webhook || 0)} webhook</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label">Últimos 7 dias</span>
            <span class="kpi-val">${esc(fmtBrl(c.ultimos_7d?.brl))}</span>
            <span class="kpi-label kpi-sub">Média ${esc(fmtBrl(c.media_diaria_7d_brl))}/dia</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label">Últimos 30 dias</span>
            <span class="kpi-val">${esc(fmtBrl(c.ultimos_30d?.brl))}</span>
            <span class="kpi-label kpi-sub">${esc(sub30d)}</span>
          </div>
          <div class="kpi-card">
            <span class="kpi-label">Mês atual</span>
            <span class="kpi-val">${esc(fmtBrl(c.mes_atual?.brl))}</span>
            <span class="kpi-label kpi-sub">Câmbio R$ ${Number(c.cotacao_usd_brl || 5.85).toFixed(2)}/US$</span>
          </div>
        </div>
        ${chartConsumo}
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
              <h4 class="quick-subhead quick-subhead-lg">${esc(exp.nome)} <span class="badge badge-neutral">IN ${esc(exp.total_in)} · OUT ${esc(exp.total_out)}</span></h4>
              <div class="table-wrap"><table class="noc-table">
                <thead><tr><th>Interface</th><th>IN</th><th>OUT</th><th>PPS (IN/OUT)</th></tr></thead>
                <tbody>${rows || '<tr><td colspan="4">Sem interfaces para o filtro.</td></tr>'}</tbody>
              </table></div>`;
          })
          .join("");
        el.quickPanelBody.innerHTML = `
          <div class="kpi-row">
            <div class="kpi-card"><span class="kpi-label">Coletor</span><span class="kpi-val kpi-val-sm">${d.coletor_online ? '<span class="badge badge-ok">Online</span>' : '<span class="badge badge-danger">Offline</span>'}</span></div>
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
        el.quickPanelBody.innerHTML = htmlCats || `<p class="text-muted">Aguardando próximo snapshot do coletor Flow (clique em Atualizar em 2 segundos).</p>`;
        return;
      }

      if (modo === "saude") {
        const h = d.health || {};
        const manRows = (d.ultimas_manutencoes || [])
          .map(
            (m) => `<tr>
              <td class="mono">${esc(m.inicio || "-")} → ${esc(m.fim || "-")}</td>
              <td>${esc(m.escopo || "-")}</td>
              <td>${esc(m.motivo || "-")}</td>
              <td>${Number(m.ativa) === 1 ? '<span class="badge badge-warn">Ativa</span>' : '<span class="badge badge-neutral">Encerrada</span>'}</td>
            </tr>`
          )
          .join("");
        el.quickPanelBody.innerHTML = `
          <div class="kpi-row">
            <div class="kpi-card"><span class="kpi-label">Coletor Flow</span><span class="kpi-val kpi-val-sm">${d.coletor_online ? '<span class="badge badge-ok">Online</span>' : '<span class="badge badge-danger">Offline</span>'}</span></div>
            <div class="kpi-card"><span class="kpi-label">Flows / s</span><span class="kpi-val">${Number(d.flows_por_seg || 0).toLocaleString("pt-BR")}</span></div>
            <div class="kpi-card"><span class="kpi-label">Drops kernel</span><span class="kpi-val">${esc(h.drops_kernel ?? 0)}</span></div>
            <div class="kpi-card"><span class="kpi-label">Regras DDoS ativas</span><span class="kpi-val">${esc(d.deteccoes_ativas ?? 0)} / ${esc(d.deteccoes_total ?? 0)}</span></div>
            <div class="kpi-card"><span class="kpi-label">RAM (RSS)</span><span class="kpi-val">${h.rss_mb != null ? `${Math.round(Number(h.rss_mb))} MB` : "-"}</span></div>
          </div>
          <h4 class="quick-subhead">Janelas de manutenção / silenciamento</h4>
          <div class="table-wrap"><table class="noc-table">
            <thead><tr><th>Janela</th><th>Escopo</th><th>Motivo</th><th>Status</th></tr></thead>
            <tbody>${manRows || '<tr><td colspan="4">Nenhuma janela de manutenção registrada.</td></tr>'}</tbody>
          </table></div>`;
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
          <div class="kpi-card"><span class="kpi-label">Tráfego IN / OUT</span><span class="kpi-val kpi-val-md">${esc(d.trafego_in)} / ${esc(d.trafego_out)}</span></div>
          <div class="kpi-card"><span class="kpi-label">Exporters</span><span class="kpi-val">${esc(d.exporters_ativos)}</span></div>
          <div class="kpi-card"><span class="kpi-label">Anomalias ativas</span><span class="kpi-val" style="color:${d.anomalias_ativas_total ? "var(--warn)" : "var(--ok)"};">${esc(d.anomalias_ativas_total)}</span></div>
          <div class="kpi-card"><span class="kpi-label">DDoS ativos</span><span class="kpi-val" style="color:${d.eventos_ddos_ativos ? "var(--danger)" : "var(--ok)"};">${esc(d.eventos_ddos_ativos)}</span></div>
          <div class="kpi-card"><span class="kpi-label">Mitigações</span><span class="kpi-val">${esc(d.mitigacoes_ativas)}</span></div>
        </div>
        <h4 class="quick-subhead">Anomalias de tráfego ativas</h4>
        <div class="table-wrap"><table class="noc-table">
          <thead><tr><th>Interface / Alvo</th><th>Dir.</th><th>Baseline → Atual</th><th>Sigma</th><th>Sev.</th><th>Início</th></tr></thead>
          <tbody>${anomsRows || '<tr><td colspan="6" class="text-ok-bold">Nenhuma anomalia ativa no momento.</td></tr>'}</tbody>
        </table></div>
        <h4 class="quick-subhead quick-subhead-lg">Últimos eventos DDoS detectados</h4>
        <div class="table-wrap"><table class="noc-table">
          <thead><tr><th>Início</th><th>Vetor</th><th>Destino</th><th>Pico</th><th>Status</th></tr></thead>
          <tbody>${evsRows || '<tr><td colspan="5">Nenhum evento recente.</td></tr>'}</tbody>
        </table></div>`;
    } catch (err) {
      el.quickPanelBody.innerHTML = `<div class="error-banner">${esc(err.message)}</div>`;
    }
  }

  async function carregarHistoricoSensorRavicor(sensorId, nomeAlvo, destinoEl) {
    if (!destinoEl || !sensorId) return;
    destinoEl.innerHTML = `<div class="live-status mt-8"><span class="spinner"></span>Carregando histórico (4h) de ${esc(nomeAlvo || `sensor ${sensorId}`)}...</div>`;
    try {
      const resp = await fetch(`/api/rapido/ravicor-rede?modo=historico_sensor&sensor_id=${encodeURIComponent(sensorId)}&horas=4`);
      const d = await resp.json();
      if (!d.ok) throw new Error(d.erro || "Falha ao carregar histórico do sensor");
      const lat = d.latencia_ms || null;
      const jit = d.jitter_ms || null;
      const per = d.perda_pacotes_pct || null;
      const deg = d.janelas_degradacao || [];
      const degHtml = deg.length
        ? `<div class="mt-8"><strong>Janelas de degradação:</strong> ${deg
            .map((w) => `<span class="badge badge-danger">${esc(w.status)} ${esc(w.inicio)}–${esc(w.fim)} (${esc(w.amostras)} min)</span>`)
            .join(" ")}</div>`
        : `<div class="mt-8 text-ok-bold">Sem quedas ou alertas nas últimas ${esc(d.janela_horas || 4)}h.</div>`;
      const latChart = renderLineChartSvg(d.serie_latencia, {
        titulo: `Latência — ${nomeAlvo || `Sensor #${sensorId}`}`,
        unidade: " ms",
        cor: "var(--primary)",
      });
      const perdaChart =
        Array.isArray(d.serie_perda) && d.serie_perda.some((p) => Number(p.v) > 0)
          ? renderLineChartSvg(d.serie_perda, {
              titulo: "Perda de pacotes",
              unidade: "%",
              cor: "var(--danger)",
              valorMin: 0,
            })
          : "";
      const chartsHtml = latChart || perdaChart ? `<div class="svg-charts-grid mt-8">${latChart}${perdaChart}</div>` : "";
      destinoEl.innerHTML = `
        <div class="quick-detail-box mt-8">
          <div class="quick-strip-flex">
            <strong>${esc(nomeAlvo || `Sensor #${sensorId}`)}</strong>
            <span>${esc(d.total_amostras || 0)} amostras (${esc(d.inicio_amostra || "-")} → ${esc(d.fim_amostra || "-")})</span>
          </div>
          <div class="quick-strip-flex mt-8">
            ${lat ? `<span>Latência: mín <strong>${esc(lat.min)} ms</strong> · média <strong>${esc(lat.media)} ms</strong> · p95 <strong>${esc(lat.p95)} ms</strong> · máx <strong>${esc(lat.max)} ms</strong></span>` : ""}
            ${jit ? `<span>Jitter: média <strong>${esc(jit.media)} ms</strong> · máx <strong>${esc(jit.max)} ms</strong></span>` : ""}
            ${per ? `<span>Perda: máx <strong>${esc(per.max)}%</strong> (${esc(per.amostras_com_perda)} amostra(s) com perda)</span>` : ""}
          </div>
          ${chartsHtml}
          ${degHtml}
        </div>`;
    } catch (err) {
      destinoEl.innerHTML = `<div class="error-banner mt-8">${esc(err.message)}</div>`;
    }
  }

  async function executarQuickSitesExternos(modo = "sites_externos", categoriaAtiva = "") {
    const termo = (document.getElementById("q-ext-termo")?.value || "").trim();
    el.quickPanelBody.innerHTML = `<div class="live-status"><span class="spinner"></span>Consultando monitoramento externo no Ravicor...</div>`;
    try {
      const qs = new URLSearchParams({ modo });
      if (termo) qs.set("termo", termo);
      if (modo === "servicos" && categoriaAtiva) qs.set("categoria", categoriaAtiva);
      const resp = await fetch(`/api/rapido/ravicor-rede?${qs.toString()}`);
      const d = await resp.json();
      if (!d.ok) throw new Error(d.erro || "Falha ao consultar serviços externos");

      state.quickPromptContext = `Analise o monitoramento externo do Ravicor (modo=${modo}${termo ? `, filtro=${termo}` : ""}${categoriaAtiva ? `, categoria=${categoriaAtiva}` : ""}), investigue eventuais falhas/latências em sites, rotas ou DNS e aponte se há impacto de borda ou serviço externo.`;

      if (modo === "servicos") {
        const cats = Object.entries(d.por_categoria || {});
        const pillsCats = [
          `<button class="filter-pill ${!categoriaAtiva ? "active" : ""}" data-dd-cat="" type="button">Todas (${esc(d.total_servicos ?? 0)})</button>`,
          ...cats.map(
            ([cat, qtd]) =>
              `<button class="filter-pill ${categoriaAtiva === cat ? "active" : ""}" data-dd-cat="${esc(cat)}" type="button">${esc(cat)} (${esc(qtd)})</button>`
          ),
        ].join("");

        const rows = (d.servicos || [])
          .map((s) => {
            const sonda = s.sonda_local || null;
            const sondaHtml = sonda
              ? `<span class="badge ${sonda.status === "OK" ? "badge-ok" : "badge-danger"}">${esc(sonda.status)} · ${esc(sonda.valor || "-")}</span>`
              : `<span class="text-muted">Sem sonda local</span>`;
            const acaoHtml = sonda && sonda.sensor_id
              ? `<button class="btn-secondary btn-sm btn-xs" data-ravi-hist="${esc(sonda.sensor_id)}" data-ravi-nome="${esc(s.nome)}" type="button">Histórico 4h</button>`
              : `<span class="mono text-muted">${esc(s.slug || "-")}</span>`;
            return `<tr>
              <td><strong>${esc(s.nome)}</strong></td>
              <td><span class="badge badge-neutral">${esc(s.categoria)}</span></td>
              <td><span class="badge ${s.escopo === "Local" ? "badge-ok" : "badge-neutral"}">${esc(s.escopo || "Global")}</span></td>
              <td>${sondaHtml}</td>
              <td>${acaoHtml}</td>
            </tr>`;
          })
          .join("");

        el.quickPanelBody.innerHTML = `
          <div class="kpi-row">
            <div class="kpi-card"><span class="kpi-label">Downdetector</span><span class="kpi-val kpi-val-sm">${d.monitoramento_ativo ? '<span class="badge badge-ok">Ativo</span>' : '<span class="badge badge-warn">Inativo</span>'}</span></div>
            <div class="kpi-card"><span class="kpi-label">Catálogo / Exibindo</span><span class="kpi-val">${esc(d.total_filtrado ?? 0)} / ${esc(d.total_servicos ?? 0)}</span></div>
            <div class="kpi-card"><span class="kpi-label">Alertas abertos (BR)</span><span class="kpi-val">${Number(d.alertas_abertos || 0).toLocaleString("pt-BR")}</span></div>
            <div class="kpi-card"><span class="kpi-label">Com sonda ao vivo</span><span class="kpi-val" style="color:var(--ok);">${esc(d.com_sonda_local ?? 0)}</span></div>
            <div class="kpi-card"><span class="kpi-label">UF / Alerta mín.</span><span class="kpi-val kpi-val-md">${esc(d.uf_referencia || "-")} · Nível ${esc(d.alerta_status_min || "-")}</span></div>
          </div>
          <div class="quick-subtabs" style="margin-bottom:8px;flex-wrap:wrap;">${pillsCats}</div>
          <div id="q-ext-hist-slot"></div>
          <div class="table-wrap"><table class="noc-table">
            <thead><tr><th>Serviço</th><th>Categoria</th><th>Escopo</th><th>Sonda local</th><th>Histórico / Slug</th></tr></thead>
            <tbody>${rows || '<tr><td colspan="5">Nenhum serviço encontrado para o filtro.</td></tr>'}</tbody>
          </table></div>`;

        el.quickPanelBody.querySelectorAll("[data-dd-cat]").forEach((btn) => {
          btn.onclick = () => executarQuickSitesExternos("servicos", btn.dataset.ddCat);
        });
        const slotDd = document.getElementById("q-ext-hist-slot");
        el.quickPanelBody.querySelectorAll("[data-ravi-hist]").forEach((btn) => {
          btn.onclick = () => carregarHistoricoSensorRavicor(btn.dataset.raviHist, btn.dataset.raviNome, slotDd);
        });
        return;
      }

      const dd = d.downdetector || {};
      const renderTabelaSondas = (titulo, lista) => {
        if (!lista || !lista.length) return "";
        const rows = lista
          .map((s) => {
            const cls = s.status === "OK" ? "badge-ok" : s.status === "Pausado" ? "badge-neutral" : s.status === "Alerta" ? "badge-warn" : "badge-danger";
            const btnHist = s.sensor_id
              ? `<button class="btn-secondary btn-sm btn-xs" data-ravi-hist="${esc(s.sensor_id)}" data-ravi-nome="${esc(s.nome)}" type="button">Histórico 4h</button>`
              : "";
            const promptSonda = `Investigue especificamente a sonda externa "${s.nome}" (${s.alvo || "-"}, status ${s.status}, leitura ${s.valor || "-"}) no Ravicor: consulte o histórico do sensor, verifique DNS/rotas e informe se há degradação local ou externa.`;
            return `<tr>
              <td><strong>${esc(s.nome)}</strong></td>
              <td class="mono">${esc(s.alvo || "-")}</td>
              <td><span class="badge ${cls}">${esc(s.status)}</span></td>
              <td class="mono">${esc(s.valor || "-")}</td>
              <td style="white-space:nowrap;">${btnHist} ${btnInvestigarLinha(promptSonda)}</td>
            </tr>`;
          })
          .join("");
        return `
          <h4 class="quick-subhead">${esc(titulo)} (${lista.length})</h4>
          <div class="table-wrap"><table class="noc-table">
            <thead><tr><th>Alvo</th><th>Domínio / IP</th><th>Status</th><th>Leitura atual</th><th>Sob demanda</th></tr></thead>
            <tbody>${rows}</tbody>
          </table></div>`;
      };

      const totalOk = Math.max(0, Number(d.total_sondas || 0) - Number(d.total_com_falha || 0));
      el.quickPanelBody.innerHTML = `
        <div class="kpi-row">
          <div class="kpi-card"><span class="kpi-label">Sondas externas</span><span class="kpi-val">${esc(d.total_sondas ?? 0)}</span></div>
          <div class="kpi-card"><span class="kpi-label">Saudáveis (OK)</span><span class="kpi-val" style="color:var(--ok);">${esc(totalOk)}</span></div>
          <div class="kpi-card"><span class="kpi-label">Com falha</span><span class="kpi-val" style="color:${d.total_com_falha ? "var(--danger)" : "var(--ok)"};">${esc(d.total_com_falha ?? 0)}</span></div>
          <div class="kpi-card"><span class="kpi-label">Downdetector (${esc(dd.uf_referencia || "BR")})</span><span class="kpi-val kpi-val-sm">${dd.ativo ? `<span class="badge badge-ok">${esc(dd.total_servicos_catalogo ?? 0)} serviços</span>` : '<span class="badge badge-neutral">-</span>'}</span></div>
        </div>
        <div id="q-ext-hist-slot"></div>
        ${renderTabelaSondas("Sites Externos", d.sites)}
        ${renderTabelaSondas("Rotas / Trânsito / IX / CDN", d.rotas)}
        ${renderTabelaSondas("Sondas DNS Externas", d.dns_externo)}`;

      const slot = document.getElementById("q-ext-hist-slot");
      el.quickPanelBody.querySelectorAll("[data-ravi-hist]").forEach((btn) => {
        btn.onclick = () => carregarHistoricoSensorRavicor(btn.dataset.raviHist, btn.dataset.raviNome, slot);
      });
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
          ${foraRows ? `<h4 class="quick-subhead">OLTs fora de coleta</h4><div class="table-wrap"><table class="noc-table"><thead><tr><th>OLT</th><th>Motivo</th><th>Última coleta</th></tr></thead><tbody>${foraRows}</tbody></table></div>` : ""}
          <h4 class="quick-subhead">Incidentes de PON ativos no Ravicor</h4>
          <div class="table-wrap"><table class="noc-table">
            <thead><tr><th>OLT</th><th>PON</th><th>Causa</th><th>Afetadas</th><th>Detectado em</th></tr></thead>
            <tbody>${incRows || '<tr><td colspan="5" class="text-ok-bold">Nenhum incidente de PON ativo.</td></tr>'}</tbody>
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
          <h4 class="quick-subhead">IPs listados em RBL / filtro</h4>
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
            <div class="kpi-card"><span class="kpi-label">Unbound Recursivo</span><span class="kpi-val kpi-val-sm">${st.unbound_active ? '<span class="badge badge-ok">Online</span>' : '<span class="badge badge-danger">Parado</span>'}</span></div>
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
    return `<div class="quick-strip">${partes.join(" · ")}${alertaHtml}</div>`;
  }

  async function carregarDetalheOnuSmartOlt(modo, externalId, destinoEl) {
    if (!destinoEl || !externalId) return;
    destinoEl.innerHTML = `<div class="live-status mt-8"><span class="spinner"></span>${modo === "tempo_real" ? "Consultando sinal/status ao vivo direto na OLT (1 ONU)..." : "Carregando histórico 24h do banco SmartOLT..."}</div>`;
    try {
      const resp = await fetch(`/api/rapido/smartolt?modo=${encodeURIComponent(modo)}&external_id=${encodeURIComponent(externalId)}`);
      const d = await resp.json();
      if (!d.ok) throw new Error(d.erro || "Falha ao consultar ONU");
      if (modo === "historico") {
        const s = d.summary || {};
        const sec = s.seconds || {};
        const fmtMin = (v) => `${Math.round(Number(v || 0) / 60)} min`;
        const barOnu = renderSegmentedBarSvg(
          [
            { label: "Online", valor: Number(sec.online || 0), cor: "var(--ok)" },
            { label: "LOS", valor: Number(sec.los || 0), cor: "var(--danger)" },
            { label: "Energia", valor: Number(sec.power_fail || 0), cor: "var(--warn)" },
            { label: "Offline", valor: Number(sec.offline || 0), cor: "var(--text-muted)" },
          ],
          { titulo: "Disponibilidade nas últimas 24h" }
        );
        destinoEl.innerHTML = `
          <div class="quick-detail-box">
            <strong>Histórico (${esc(d.from || "24h")} → ${esc(d.to || "agora")}) — <span class="mono">${esc(externalId)}</span></strong>
            <div style="margin-top:4px;">Online: <strong>${esc(s.online_percent ?? "-")}%</strong> · Interrupções: <strong>${esc(s.interruptions ?? 0)}</strong> · LOS: ${fmtMin(sec.los)} · Energia: ${fmtMin(sec.power_fail)} · Offline: ${fmtMin(sec.offline)}</div>
            ${barOnu}
          </div>`;
        return;
      }
      const st = d.status_ao_vivo || {};
      const sig = d.sinal_ao_vivo || {};
      destinoEl.innerHTML = `
        <div class="quick-detail-box">
          <strong>Leitura ao vivo (cache 60s) — <span class="mono">${esc(externalId)}</span></strong>
          <div style="margin-top:4px;">Status: <span class="badge ${String(st.onu_status || "").toLowerCase() === "online" ? "badge-ok" : "badge-danger"}">${esc(st.onu_status || "-")}</span> · Última mudança: <span class="mono">${esc(st.last_status_change || "-")}</span> · Sinal: <strong>${esc(sig.onu_signal || "-")}</strong> (<span class="mono">${esc(sig.onu_signal_1310 || "-")} / ${esc(sig.onu_signal_1490 || "-")}</span>)</div>
        </div>`;
    } catch (err) {
      destinoEl.innerHTML = `<div class="error-banner mt-8">${esc(err.message)}</div>`;
    }
  }

  async function executarQuickSmartOlt(modo = "resumo") {
    const termo = (document.getElementById("q-so-termo")?.value || "").trim();
    const ponFiltro = (document.getElementById("q-so-pon")?.value || "").trim();
    const nivel = document.getElementById("q-so-nivel")?.value || "critical";
    if (modo === "buscar" && !termo && !ponFiltro) {
      el.quickPanelBody.innerHTML = `<div class="live-status text-muted">Informe o serial (SN), nome/login, CTO ou filtro de PON para buscar no SmartOLT.</div>`;
      return;
    }
    el.quickPanelBody.innerHTML = `<div class="live-status"><span class="spinner"></span>Consultando SmartOLT (${esc(modo)})...</div>`;
    try {
      const qs = new URLSearchParams({ modo });
      if (termo) qs.set(modo === "buscar" ? "termo" : "olt", termo);
      if (ponFiltro) qs.set("pon", ponFiltro);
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
          .map((p) => {
            const promptOut = `Investigue a queda ativa na OLT ${p.olt_name}, PON ${p.pon} (causa ${labelCausa(p.causa)}, ${p.los} LOS / ${p.power_fail} PWR / ${p.offline} OFF, desde ${p.desde || "-"}). Cruze SmartOLT, Zabbix, Ravicor e CTOs afetadas (${p.odb_names || "-"}).`;
            return `<tr>
              <td><span class="badge ${badgeCausa(p.causa)}">${esc(labelCausa(p.causa))}</span></td>
              <td class="mono">${esc(p.olt_name)}</td>
              <td class="mono">PON ${esc(p.pon)}</td>
              <td>${esc(p.zona || p.descricao || "-")}</td>
              <td class="mono">${esc(p.los)} LOS / ${esc(p.power_fail)} PWR / ${esc(p.offline)} OFF</td>
              <td class="mono">${esc(p.odb_count || 0)}${p.odb_names ? ` (${esc(p.odb_names.slice(0, 42))})` : ""}</td>
              <td class="mono">${esc(p.desde || "-")}</td>
              <td>${btnInvestigarLinha(promptOut)}</td>
            </tr>`;
          })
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
            <div class="kpi-card"><span class="kpi-label">LOS / Parcial / Energia</span><span class="kpi-val kpi-val-md">${esc(losTot)} / ${esc(losParc)} / ${esc(pwrTot)}</span></div>
            <div class="kpi-card"><span class="kpi-label">OLTs em bateria</span><span class="kpi-val" style="color:${(d.olts_em_bateria || []).length ? "var(--danger)" : "var(--ok)"};">${esc((d.olts_em_bateria || []).length)}</span></div>
          </div>
          <h4 class="quick-subhead">Quedas ativas de PON${staleNota}</h4>
          <div class="table-wrap"><table class="noc-table">
            <thead><tr><th>Causa</th><th>OLT</th><th>PON</th><th>Zona / Desc.</th><th>Afetadas</th><th>CTOs / ODBs</th><th>Desde</th><th>Ação</th></tr></thead>
            <tbody>${outRows || '<tr><td colspan="8" class="text-ok-bold">Nenhuma queda ativa de PON no SmartOLT.</td></tr>'}</tbody>
          </table></div>
          <h4 class="quick-subhead quick-subhead-lg">Saúde das OLTs (uptime, temperatura e energia)</h4>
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
          const alvoOnu = o.sn || o.username || o.nome || o.external_id || "";
          const promptOnu = `Diagnostique especificamente a ONU ${alvoOnu} (OLT ${o.olt || o.olt_id || "-"}, PON ${o.pon || "-"}/${o.onu ?? "-"}, CTO ${o.odb || "-"}, status ${o.status || "-"}, sinal ${o.signal_1310 || "-"}): cruze IXC, SmartOLT e BRAS.`;
          const extrasBuscar = isBuscar && o.external_id
            ? `<button class="btn-secondary btn-sm btn-xs" data-so-act="historico" data-so-eid="${esc(o.external_id)}" type="button">Hist. 24h</button>
               <button class="btn-secondary btn-sm btn-xs" data-so-act="tempo_real" data-so-eid="${esc(o.external_id)}" type="button">Ao vivo</button> `
            : "";
          return `<tr>
            <td class="mono">${esc(o.olt || o.olt_id || "-")}</td>
            <td class="mono">${esc(o.pon || "-")}/${esc(o.onu ?? "-")}</td>
            <td class="mono">${esc(o.sn || "-")}</td>
            <td>${esc(o.nome || o.username || "-")}</td>
            <td class="mono">${esc(o.odb || "-")}</td>
            <td><span class="badge ${stCls}">${esc(o.status || "-")}</span></td>
            <td class="mono">${esc(o.signal_1310 || "-")}${o.signal ? ` (${esc(o.signal)})` : ""}</td>
            <td style="white-space:nowrap;">${extrasBuscar}${btnInvestigarLinha(promptOnu)}</td>
          </tr>`;
        })
        .join("");
      const colSpan = 8;
      const campoInfo = isBuscar && d.campo_encontrado
        ? `<div class="kpi-card"><span class="kpi-label">Encontrado por</span><span class="kpi-val kpi-val-md">${esc(d.campo_encontrado)}</span></div>`
        : "";
      el.quickPanelBody.innerHTML = `${banner}
        <div class="kpi-row">
          <div class="kpi-card"><span class="kpi-label">Total encontrado (paginado)</span><span class="kpi-val">${esc(d.total_items ?? (d.onus || []).length)}</span></div>
          <div class="kpi-card"><span class="kpi-label">Exibindo</span><span class="kpi-val">${esc((d.onus || []).length)}</span></div>
          ${campoInfo}
        </div>
        <div class="table-wrap"><table class="noc-table">
          <thead><tr><th>OLT</th><th>PON/ONU</th><th>Serial</th><th>Nome / Login</th><th>CTO / ODB</th><th>Status</th><th>Sinal (1310)</th><th>Ações</th></tr></thead>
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


    return {
      fecharQuickPanel,
      abrirQuickPanel,
      carregarResumoConsumoBarra,
    };
  };
})(window.NocPainel = window.NocPainel || {});
