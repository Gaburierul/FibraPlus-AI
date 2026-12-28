"use strict";

/* Painel de Filtros Dinâmicos do Telegram (config/filtros_alertas.json) + Simulador + Histórico #ALT. */
(function (ns) {
  ns.createFiltrosAlertas = function ({ el, esc, fmtDataCurta }) {
    const fState = {
      subtab: "regras",
      dados: null,
      draft: null,
      dirty: false,
      salvando: false,
      erroMsg: "",
      okMsg: "",
      conflitoEstado: null,
      simResultado: null,
      histDados: null,
      histStatus: "",
      histBusca: "",
    };

    function clonar(obj) {
      return JSON.parse(JSON.stringify(obj));
    }

    function parseLinhasRegras(texto) {
      return String(texto || "")
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean);
    }

    function validarDraftCliente(cfg) {
      const erros = [];
      if (!cfg || typeof cfg !== "object") {
        return ["Configuração ausente."];
      }
      if (!["texto", "html"].includes(cfg.formato_telegram)) {
        erros.push("Formato do Telegram deve ser 'texto' ou 'html'.");
      }
      const validarLista = (lista, rotulo) => {
        if (!Array.isArray(lista)) {
          erros.push(`${rotulo}: deve ser uma lista.`);
          return;
        }
        if (lista.length > 100) {
          erros.push(`${rotulo}: máximo de 100 regras (atual: ${lista.length}).`);
        }
        for (const item of lista) {
          if (item.length < 2 || item.length > 120) {
            erros.push(`${rotulo}: regra '${item}' deve ter entre 2 e 120 caracteres.`);
          } else if (item.toLowerCase().startsWith("re:")) {
            const padrao = item.slice(3).trim();
            if (!padrao) {
              erros.push(`${rotulo}: expressão regular vazia em '${item}'.`);
            } else {
              try {
                new RegExp(padrao, "i");
              } catch (e) {
                erros.push(`${rotulo}: regex inválido em '${item}' (${e.message}).`);
              }
            }
          }
        }
      };
      validarLista(cfg.silenciar_equipamentos || [], "Equipamentos silenciados");
      validarLista(cfg.silenciar_problemas || [], "Problemas silenciados");
      return erros;
    }

    function avisosDraft(cfg) {
      const avisos = [];
      if (!cfg) return avisos;
      if (!Object.values(cfg.origens || {}).some(Boolean)) {
        avisos.push("Todas as origens (ZABBIX e RAVI) estão desativadas: nenhum alerta será enviado.");
      }
      if (
        !Object.values(cfg.severidades || {}).some(Boolean) &&
        !cfg.permitir_severidade_desconhecida
      ) {
        avisos.push("Todas as severidades estão desmarcadas: nenhum alerta de problema será enviado.");
      }
      if (!Object.values(cfg.categorias || {}).some((c) => c && c.ativo)) {
        avisos.push("Todas as categorias estão desativadas: nenhum alerta será enviado.");
      }
      if (!Object.values(cfg.classificacoes || {}).some(Boolean)) {
        avisos.push("Todas as classificações (CRÍTICO, ALERTA, INFORMATIVO) estão desmarcadas.");
      }
      return avisos;
    }

    function renderControles() {
      el.quickPanelControls.innerHTML = `
        <div class="quick-subtabs" id="q-filtros-tabs">
          <button class="filter-pill ${fState.subtab === "regras" ? "active" : ""}" data-ftab="regras" type="button">Regras &amp; Checkboxes</button>
          <button class="filter-pill ${fState.subtab === "simular" ? "active" : ""}" data-ftab="simular" type="button">Testar Regra</button>
          <button class="filter-pill ${fState.subtab === "historico" ? "active" : ""}" data-ftab="historico" type="button">Histórico #ALT</button>
        </div>
        <button class="btn-secondary btn-sm" id="q-filtros-reload" type="button" title="Recarrega diretamente de config/filtros_alertas.json">Recarregar arquivo</button>
        <button class="btn-secondary btn-sm" id="q-filtros-reset" type="button">Restaurar padrão</button>
        <button class="btn-primary btn-sm" id="q-filtros-save" type="button" ${fState.salvando ? "disabled" : ""}>${fState.salvando ? "Salvando..." : "Salvar filtros"}</button>`;

      el.quickPanelControls.querySelectorAll("[data-ftab]").forEach((btn) => {
        btn.onclick = () => {
          fState.subtab = btn.dataset.ftab;
          renderControles();
          if (fState.subtab === "historico") {
            carregarHistoricoAlertas();
          } else {
            renderCorpo();
          }
        };
      });
      document.getElementById("q-filtros-reload").onclick = () => carregarFiltrosAlertas(true);
      document.getElementById("q-filtros-reset").onclick = () => resetarFiltrosAlertas();
      document.getElementById("q-filtros-save").onclick = () => salvarFiltrosAlertas(false);
    }

    async function carregarFiltrosAlertas(limparMsgs = false) {
      if (limparMsgs) {
        fState.erroMsg = "";
        fState.okMsg = "";
        fState.conflitoEstado = null;
      }
      renderControles();
      el.quickPanelBody.innerHTML = `<div class="live-status"><span class="spinner"></span>Carregando config/filtros_alertas.json...</div>`;
      try {
        const resp = await fetch("/api/filtros-alertas");
        const d = await resp.json();
        if (!resp.ok || !d.ok) throw new Error(d.detail || "Falha ao carregar filtros.");
        fState.dados = d;
        fState.draft = clonar(d.config);
        fState.dirty = false;
        fState.conflitoEstado = null;
        if (fState.subtab === "historico") {
          await carregarHistoricoAlertas();
        } else {
          renderCorpo();
        }
      } catch (err) {
        el.quickPanelBody.innerHTML = `<div class="error-banner">${esc(err.message)}</div>`;
      }
    }

    function coletarTextareasNoDraft() {
      const taEq = document.getElementById("flt-sil-eq");
      const taProb = document.getElementById("flt-sil-prob");
      if (taEq && fState.draft) {
        fState.draft.silenciar_equipamentos = parseLinhasRegras(taEq.value);
      }
      if (taProb && fState.draft) {
        fState.draft.silenciar_problemas = parseLinhasRegras(taProb.value);
      }
    }

    async function salvarFiltrosAlertas(forcar = false) {
      if (!fState.draft || fState.salvando) return;
      coletarTextareasNoDraft();
      const errosLocais = validarDraftCliente(fState.draft);
      if (errosLocais.length) {
        fState.erroMsg = errosLocais.join(" | ");
        fState.okMsg = "";
        renderCorpo();
        return;
      }
      fState.salvando = true;
      fState.erroMsg = "";
      fState.okMsg = "";
      fState.conflitoEstado = null;
      renderControles();
      try {
        const resp = await fetch("/api/filtros-alertas", {
          method: "PUT",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            config: fState.draft,
            versao_arquivo: fState.dados ? fState.dados.versao_arquivo : null,
            forcar,
          }),
        });
        const d = await resp.json();
        if (resp.status === 409 && d.conflito) {
          fState.conflitoEstado = d.estado_atual || null;
          fState.erroMsg = d.detail || "O arquivo foi alterado externamente.";
          renderCorpo();
          return;
        }
        if (!resp.ok || !d.ok) {
          const lista = Array.isArray(d.erros) && d.erros.length ? d.erros.join(" | ") : d.detail;
          throw new Error(lista || `Erro HTTP ${resp.status}`);
        }
        fState.dados = d;
        fState.draft = clonar(d.config);
        fState.dirty = false;
        fState.okMsg = "Filtros salvos em config/filtros_alertas.json. O webhook aplica automaticamente via hot-reload.";
        renderCorpo();
      } catch (err) {
        fState.erroMsg = err.message;
        renderCorpo();
      } finally {
        fState.salvando = false;
        renderControles();
      }
    }

    async function resetarFiltrosAlertas() {
      if (!window.confirm("Restaurar config/filtros_alertas.json para as configurações padrão?")) return;
      fState.salvando = true;
      fState.erroMsg = "";
      fState.okMsg = "";
      fState.conflitoEstado = null;
      renderControles();
      try {
        const resp = await fetch("/api/filtros-alertas/reset", { method: "POST" });
        const d = await resp.json();
        if (!resp.ok || !d.ok) throw new Error(d.detail || "Falha ao restaurar padrão.");
        fState.dados = d;
        fState.draft = clonar(d.config);
        fState.dirty = false;
        fState.okMsg = "Configuração padrão restaurada e salva em config/filtros_alertas.json.";
        renderCorpo();
      } catch (err) {
        fState.erroMsg = err.message;
        renderCorpo();
      } finally {
        fState.salvando = false;
        renderControles();
      }
    }

    async function carregarHistoricoAlertas() {
      el.quickPanelBody.innerHTML = `<div class="live-status"><span class="spinner"></span>Consultando histórico #ALT no SQLite...</div>`;
      try {
        const params = new URLSearchParams({ limite: "80" });
        if (fState.histStatus) params.set("status", fState.histStatus);
        if (fState.histBusca.trim()) params.set("busca", fState.histBusca.trim());
        const resp = await fetch(`/api/alertas-historico?${params.toString()}`);
        const d = await resp.json();
        if (!resp.ok || !d.ok) throw new Error(d.detail || "Falha ao ler histórico de alertas.");
        fState.histDados = d;
        renderCorpo();
      } catch (err) {
        el.quickPanelBody.innerHTML = `<div class="error-banner">${esc(err.message)}</div>`;
      }
    }

    function renderBarraSync() {
      const d = fState.dados || {};
      const badgeDirty = fState.dirty
        ? `<span class="badge badge-warn">Alterações não salvas</span>`
        : `<span class="badge badge-ok">Sincronizado</span>`;
      const atualizado = d.atualizado_em ? fmtDataCurta(d.atualizado_em) : "ainda não salvo";
      let banners = "";
      if (d.ultimo_erro_arquivo) {
        banners += `<div class="error-banner mt-8"><strong>Atenção no arquivo JSON:</strong> ${esc(d.ultimo_erro_arquivo)}</div>`;
      }
      if (fState.erroMsg) {
        const acoesConflito = fState.conflitoEstado
          ? `<div class="flt-conflict-actions">
               <button class="btn-secondary btn-sm" id="flt-conflito-recarregar" type="button">Carregar versão do disco</button>
               <button class="btn-primary btn-sm" id="flt-conflito-forcar" type="button">Sobrescrever com esta tela</button>
             </div>`
          : "";
        banners += `<div class="error-banner mt-8">${esc(fState.erroMsg)}${acoesConflito}</div>`;
      }
      if (fState.okMsg) {
        banners += `<div class="flt-ok-banner mt-8">${esc(fState.okMsg)}</div>`;
      }
      const avisos = avisosDraft(fState.draft);
      if (avisos.length) {
        banners += `<div class="flt-warn-banner mt-8">${avisos.map((a) => `<div>• ${esc(a)}</div>`).join("")}</div>`;
      }
      return `
        <div class="quick-strip quick-strip-flex">
          <span>Arquivo: <code class="mono">${esc(d.arquivo || "config/filtros_alertas.json")}</code></span>
          <span>Versão: <code class="mono">${esc(d.versao_arquivo || "-")}</code></span>
          <span>Atualizado: <strong>${esc(atualizado)}</strong></span>
          ${badgeDirty}
        </div>
        ${banners}`;
    }

    function renderSubtabRegras() {
      const d = fState.dados;
      const cfg = fState.draft;
      if (!d || !cfg) return "";

      const opcoesSevMin = (atual) => {
        const opts = [`<option value="" ${atual === null || atual === undefined ? "selected" : ""}>Seguir global</option>`];
        for (const s of d.catalogo_severidades || []) {
          const sel = Number(atual) === Number(s.codigo) && atual !== null && atual !== undefined ? "selected" : "";
          opts.push(`<option value="${s.codigo}" ${sel}>Mín. ${s.codigo} (${esc(s.rotulo)})</option>`);
        }
        return opts.join("");
      };

      const origensHtml = (d.origens_suportadas || ["ZABBIX", "RAVI"])
        .map((orig) => {
          const checked = cfg.origens[orig] ? "checked" : "";
          const sevMin = cfg.severidade_minima_por_origem ? cfg.severidade_minima_por_origem[orig] : null;
          return `
            <div class="flt-row-item">
              <label class="flt-check">
                <input type="checkbox" data-flt-origem="${esc(orig)}" ${checked} />
                <span><strong>${esc(orig)}</strong></span>
              </label>
              <select class="quick-select flt-mini-select" data-flt-sev-origem="${esc(orig)}" aria-label="Severidade mínima para ${esc(orig)}">
                ${opcoesSevMin(sevMin)}
              </select>
            </div>`;
        })
        .join("");

      const sevsHtml = (d.catalogo_severidades || [])
        .map((s) => {
          const checked = cfg.severidades[s.id] ? "checked" : "";
          return `
            <label class="flt-check-card ${checked ? "is-on" : ""}">
              <input type="checkbox" data-flt-sev="${esc(s.id)}" ${checked} />
              <div>
                <strong>${esc(s.codigo)} · ${esc(s.rotulo)}</strong>
                <span class="flt-desc">${esc(s.zabbix)}</span>
              </div>
            </label>`;
        })
        .join("");

      const catsHtml = (d.catalogo_categorias || [])
        .map((c) => {
          const regra = (cfg.categorias && cfg.categorias[c.id]) || { ativo: true, severidade_minima: null };
          const checked = regra.ativo ? "checked" : "";
          return `
            <div class="flt-cat-card ${checked ? "is-on" : ""}">
              <div class="flt-cat-top">
                <label class="flt-check">
                  <input type="checkbox" data-flt-cat="${esc(c.id)}" ${checked} />
                  <span><strong>${esc(c.rotulo)}</strong> <code class="mono">${esc(c.id)}</code></span>
                </label>
                <select class="quick-select flt-mini-select" data-flt-cat-sev="${esc(c.id)}" aria-label="Severidade mínima para ${esc(c.rotulo)}">
                  ${opcoesSevMin(regra.severidade_minima)}
                </select>
              </div>
              <div class="flt-desc">${esc(c.descricao)}</div>
            </div>`;
        })
        .join("");

      const classifHtml = (d.classificacoes_suportadas || ["CRITICO", "ALERTA", "INFORMATIVO"])
        .map((cls) => {
          const checked = cfg.classificacoes[cls] ? "checked" : "";
          return `
            <label class="flt-check">
              <input type="checkbox" data-flt-cls="${esc(cls)}" ${checked} />
              <span><strong>${esc(cls)}</strong></span>
            </label>`;
        })
        .join("");

      return `
        ${renderBarraSync()}
        <div class="flt-sections">
          <section class="flt-card">
            <div class="flt-card-head">
              <h3>1. Origens &amp; Formato no Telegram</h3>
            </div>
            <div class="flt-grid-2">
              <div class="flt-stack">${origensHtml}</div>
              <div class="flt-stack">
                <label class="flt-field-row">
                  <span>Formato das mensagens</span>
                  <select class="quick-select" id="flt-formato">
                    <option value="texto" ${cfg.formato_telegram === "texto" ? "selected" : ""}>Texto padrão (atual)</option>
                    <option value="html" ${cfg.formato_telegram === "html" ? "selected" : ""}>HTML redesenhado (escaneável)</option>
                  </select>
                </label>
                <label class="flt-check">
                  <input type="checkbox" id="flt-incluir-id" ${cfg.incluir_id_alerta ? "checked" : ""} />
                  <span>Incluir hashtag de rastreamento <code>#ALT_XXXX</code></span>
                </label>
                <label class="flt-check">
                  <input type="checkbox" id="flt-reply-norm" ${cfg.reply_normalizacao ? "checked" : ""} />
                  <span>Responder (reply) automaticamente na normalização</span>
                </label>
                <label class="flt-check">
                  <input type="checkbox" id="flt-norm-orfas" ${cfg.enviar_normalizacoes_orfas ? "checked" : ""} />
                  <span>Permitir normalizações sem abertura registrada no histórico</span>
                </label>
              </div>
            </div>
          </section>

          <section class="flt-card">
            <div class="flt-card-head">
              <h3>2. Severidades permitidas (problemas)</h3>
              <div class="flt-quick-links">
                <button class="btn-secondary btn-sm btn-xs" id="flt-sev-warn" type="button">Atenção+ (2–5)</button>
                <button class="btn-secondary btn-sm btn-xs" id="flt-sev-high" type="button">Alto+ (4–5)</button>
                <button class="btn-secondary btn-sm btn-xs" id="flt-sev-all" type="button">Todas (0–5)</button>
              </div>
            </div>
            <div class="flt-sev-grid">${sevsHtml}</div>
            <div class="flt-subrow">
              <label class="flt-check">
                <input type="checkbox" id="flt-sev-desc" ${cfg.permitir_severidade_desconhecida ? "checked" : ""} />
                <span>Permitir alertas sem severidade explícita (ex.: webhooks do Ravi sem nível)</span>
              </label>
            </div>
            <div class="flt-subrow flt-inline-checks">
              <span class="text-muted">Classificação final (tags/severidade):</span>
              ${classifHtml}
            </div>
          </section>

          <section class="flt-card">
            <div class="flt-card-head">
              <h3>3. Tipos de evento / Categorias</h3>
              <div class="flt-quick-links">
                <button class="btn-secondary btn-sm btn-xs" id="flt-cat-infra" type="button">Padrão Infra</button>
                <button class="btn-secondary btn-sm btn-xs" id="flt-cat-all" type="button">Marcar todas</button>
                <button class="btn-secondary btn-sm btn-xs" id="flt-cat-none" type="button">Desmarcar todas</button>
              </div>
            </div>
            <div class="flt-cat-grid">${catsHtml}</div>
          </section>

          <section class="flt-card">
            <div class="flt-card-head">
              <h3>4. Silenciamento / Exceções (1 regra por linha)</h3>
            </div>
            <p class="flt-desc m-0">Use texto simples (contém, sem diferenciar maiúsculas) ou <code>re:padrao</code> para expressão regular. Normalizações de alertas já abertos continuam passando para fechar o <code>#ALT_XXXX</code>.</p>
            <div class="flt-grid-2 mt-8">
              <label class="flt-textarea-wrap">
                <span>Equipamentos silenciados</span>
                <textarea class="flt-textarea" id="flt-sil-eq" rows="4" placeholder="Ex.:&#10;LAB-TESTE&#10;re:^SW-HOMOLOG-">${esc((cfg.silenciar_equipamentos || []).join("\n"))}</textarea>
              </label>
              <label class="flt-textarea-wrap">
                <span>Problemas silenciados</span>
                <textarea class="flt-textarea" id="flt-sil-prob" rows="4" placeholder="Ex.:&#10;ICMP response time&#10;re:fan.*speed">${esc((cfg.silenciar_problemas || []).join("\n"))}</textarea>
              </label>
            </div>
          </section>
        </div>`;
    }

    function renderSubtabSimular() {
      const res = fState.simResultado;
      let resHtml = "";
      if (res) {
        const badge = res.permitido
          ? (res.apenas_enriquecimento_cliente
            ? `<span class="badge badge-warn">SÓ ENRIQUECIMENTO IXC</span>`
            : `<span class="badge badge-ok">PERMITIDO (ENVIA)</span>`)
          : `<span class="badge badge-danger">BLOQUEADO</span>`;
        resHtml = `
          <div class="quick-detail-box mt-8">
            <div class="quick-strip-flex">
              ${badge}
              <span>Categoria: <code class="mono">${esc(res.categoria)}</code></span>
              <span>Classificação: <strong>${esc(res.classificacao)}</strong></span>
            </div>
            <div class="mt-8">Motivo: ${esc(res.motivo)}</div>
          </div>`;
      }
      return `
        ${renderBarraSync()}
        <section class="flt-card mt-8">
          <div class="flt-card-head">
            <h3>Simular alerta contra as regras atuais (inclui alterações não salvas)</h3>
          </div>
          <div class="flt-grid-2">
            <label class="flt-textarea-wrap">
              <span>Equipamento</span>
              <input class="quick-input" id="flt-sim-eq" value="POP-CENTRAL-ZTE-OLT01" />
            </label>
            <label class="flt-textarea-wrap">
              <span>Problema</span>
              <input class="quick-input" id="flt-sim-prob" value="Queda Massiva de ONUs (-50%): gpon_olt-1/2/4" />
            </label>
          </div>
          <div class="quick-strip-flex mt-8">
            <select class="quick-select" id="flt-sim-origem">
              <option value="ZABBIX">Origem: ZABBIX</option>
              <option value="RAVI">Origem: RAVI</option>
            </select>
            <select class="quick-select" id="flt-sim-status">
              <option value="PROBLEMA">Estado: PROBLEMA</option>
              <option value="RESOLVIDO">Estado: RESOLVIDO</option>
            </select>
            <select class="quick-select" id="flt-sim-sev">
              <option value="5">Sev 5 · Crítico (Disaster)</option>
              <option value="4">Sev 4 · Alto (High)</option>
              <option value="3" selected>Sev 3 · Médio (Average)</option>
              <option value="2">Sev 2 · Atenção (Warning)</option>
              <option value="1">Sev 1 · Informação</option>
              <option value="0">Sev 0 · Não classificada</option>
              <option value="-1">Sev -1 · Desconhecida (Ravi)</option>
            </select>
            <label class="flt-check">
              <input type="checkbox" id="flt-sim-aberto" />
              <span>Já existe #ALT aberto</span>
            </label>
            <button class="btn-primary btn-sm" id="flt-sim-go" type="button">Testar regra</button>
          </div>
          ${resHtml}
        </section>`;
    }

    function renderSubtabHistorico() {
      const h = fState.histDados || { contadores: {}, alertas: [] };
      const c = h.contadores || {};
      const rows = (h.alertas || [])
        .map((a) => {
          const stCls =
            a.status === "RESOLVIDO" ? "badge-ok" : a.status === "OSCILANDO" ? "badge-warn" : "badge-danger";
          return `<tr>
            <td class="mono"><strong>#${esc(a.codigo)}</strong></td>
            <td><span class="badge ${stCls}">${esc(a.status)}</span></td>
            <td>${esc(a.origem)}</td>
            <td class="mono">${esc(a.equipamento)}</td>
            <td><code class="mono">${esc(a.categoria)}</code></td>
            <td>${esc(a.problema)}</td>
            <td class="mono">${esc(a.duracao || "-")}</td>
            <td class="mono">${esc(a.telegram_message_id ?? "-")}</td>
          </tr>`;
        })
        .join("");
      return `
        <div class="kpi-row">
          <div class="kpi-card"><span class="kpi-label">Ativos</span><span class="kpi-val">${esc(c.ATIVO ?? 0)}</span></div>
          <div class="kpi-card"><span class="kpi-label">Oscilando</span><span class="kpi-val">${esc(c.OSCILANDO ?? 0)}</span></div>
          <div class="kpi-card"><span class="kpi-label">Resolvidos</span><span class="kpi-val">${esc(c.RESOLVIDO ?? 0)}</span></div>
          <div class="kpi-card"><span class="kpi-label">Total rastreado</span><span class="kpi-val">${esc(c.TOTAL ?? 0)}</span></div>
        </div>
        <div class="quick-strip-flex mt-8">
          <input class="quick-input" id="flt-hist-busca" value="${esc(fState.histBusca)}" placeholder="Buscar por #ALT_0042, equipamento, problema ou categoria..." />
          <select class="quick-select" id="flt-hist-status">
            <option value="" ${!fState.histStatus ? "selected" : ""}>Todos os status</option>
            <option value="ATIVO" ${fState.histStatus === "ATIVO" ? "selected" : ""}>ATIVO</option>
            <option value="OSCILANDO" ${fState.histStatus === "OSCILANDO" ? "selected" : ""}>OSCILANDO</option>
            <option value="RESOLVIDO" ${fState.histStatus === "RESOLVIDO" ? "selected" : ""}>RESOLVIDO</option>
          </select>
          <button class="btn-primary btn-sm" id="flt-hist-go" type="button">Filtrar</button>
        </div>
        <div class="table-wrap mt-8"><table class="noc-table">
          <thead><tr><th>ID</th><th>Status</th><th>Origem</th><th>Equipamento</th><th>Categoria</th><th>Problema</th><th>Duração</th><th>Msg TG</th></tr></thead>
          <tbody>${rows || '<tr><td colspan="8">Nenhum alerta registrado em logs/noc_alertas.sqlite3 ainda.</td></tr>'}</tbody>
        </table></div>`;
    }

    function ligarEventos() {
      const btnConfReload = document.getElementById("flt-conflito-recarregar");
      if (btnConfReload) btnConfReload.onclick = () => carregarFiltrosAlertas(true);
      const btnConfForcar = document.getElementById("flt-conflito-forcar");
      if (btnConfForcar) btnConfForcar.onclick = () => salvarFiltrosAlertas(true);

      const marcarDirty = () => {
        fState.dirty = true;
        fState.okMsg = "";
      };

      if (fState.subtab === "regras" && fState.draft) {
        const cfg = fState.draft;
        el.quickPanelBody.querySelectorAll("[data-flt-origem]").forEach((cb) => {
          cb.onchange = () => {
            cfg.origens[cb.dataset.fltOrigem] = cb.checked;
            marcarDirty();
            renderCorpo();
          };
        });
        el.quickPanelBody.querySelectorAll("[data-flt-sev-origem]").forEach((sel) => {
          sel.onchange = () => {
            cfg.severidade_minima_por_origem[sel.dataset.fltSevOrigem] =
              sel.value === "" ? null : Number(sel.value);
            marcarDirty();
          };
        });
        el.quickPanelBody.querySelectorAll("[data-flt-sev]").forEach((cb) => {
          cb.onchange = () => {
            cfg.severidades[cb.dataset.fltSev] = cb.checked;
            marcarDirty();
            renderCorpo();
          };
        });
        el.quickPanelBody.querySelectorAll("[data-flt-cat]").forEach((cb) => {
          cb.onchange = () => {
            cfg.categorias[cb.dataset.fltCat].ativo = cb.checked;
            marcarDirty();
            renderCorpo();
          };
        });
        el.quickPanelBody.querySelectorAll("[data-flt-cat-sev]").forEach((sel) => {
          sel.onchange = () => {
            cfg.categorias[sel.dataset.fltCatSev].severidade_minima =
              sel.value === "" ? null : Number(sel.value);
            marcarDirty();
          };
        });
        el.quickPanelBody.querySelectorAll("[data-flt-cls]").forEach((cb) => {
          cb.onchange = () => {
            cfg.classificacoes[cb.dataset.fltCls] = cb.checked;
            marcarDirty();
            renderCorpo();
          };
        });

        const bindCheck = (id, key) => {
          const node = document.getElementById(id);
          if (node) {
            node.onchange = () => {
              cfg[key] = node.checked;
              marcarDirty();
              renderCorpo();
            };
          }
        };
        bindCheck("flt-incluir-id", "incluir_id_alerta");
        bindCheck("flt-reply-norm", "reply_normalizacao");
        bindCheck("flt-norm-orfas", "enviar_normalizacoes_orfas");
        bindCheck("flt-sev-desc", "permitir_severidade_desconhecida");

        const selFmt = document.getElementById("flt-formato");
        if (selFmt) {
          selFmt.onchange = () => {
            cfg.formato_telegram = selFmt.value;
            marcarDirty();
          };
        }

        const bindTa = (id, key) => {
          const ta = document.getElementById(id);
          if (ta) {
            ta.oninput = () => {
              cfg[key] = parseLinhasRegras(ta.value);
              marcarDirty();
            };
          }
        };
        bindTa("flt-sil-eq", "silenciar_equipamentos");
        bindTa("flt-sil-prob", "silenciar_problemas");

        const setSevs = (minimo) => {
          for (const k of Object.keys(cfg.severidades)) {
            cfg.severidades[k] = Number(k) >= minimo;
          }
          marcarDirty();
          renderCorpo();
        };
        const bWarn = document.getElementById("flt-sev-warn");
        if (bWarn) bWarn.onclick = () => setSevs(2);
        const bHigh = document.getElementById("flt-sev-high");
        if (bHigh) bHigh.onclick = () => setSevs(4);
        const bAll = document.getElementById("flt-sev-all");
        if (bAll) bAll.onclick = () => setSevs(0);

        const bCatInfra = document.getElementById("flt-cat-infra");
        if (bCatInfra) {
          bCatInfra.onclick = () => {
            for (const k of Object.keys(cfg.categorias)) {
              cfg.categorias[k].ativo = k !== "CLIENTE";
            }
            marcarDirty();
            renderCorpo();
          };
        }
        const bCatAll = document.getElementById("flt-cat-all");
        if (bCatAll) {
          bCatAll.onclick = () => {
            for (const k of Object.keys(cfg.categorias)) cfg.categorias[k].ativo = true;
            marcarDirty();
            renderCorpo();
          };
        }
        const bCatNone = document.getElementById("flt-cat-none");
        if (bCatNone) {
          bCatNone.onclick = () => {
            for (const k of Object.keys(cfg.categorias)) cfg.categorias[k].ativo = false;
            marcarDirty();
            renderCorpo();
          };
        }
      } else if (fState.subtab === "simular") {
        const btnSim = document.getElementById("flt-sim-go");
        if (btnSim) {
          btnSim.onclick = async () => {
            const payload = {
              origem: document.getElementById("flt-sim-origem").value,
              equipamento: document.getElementById("flt-sim-eq").value.trim(),
              problema: document.getElementById("flt-sim-prob").value.trim(),
              severidade: Number(document.getElementById("flt-sim-sev").value),
              status: document.getElementById("flt-sim-status").value,
              tem_incidente_aberto: document.getElementById("flt-sim-aberto").checked,
              config: fState.draft,
            };
            if (!payload.equipamento || !payload.problema) {
              fState.erroMsg = "Informe equipamento e problema para simular.";
              renderCorpo();
              return;
            }
            fState.erroMsg = "";
            try {
              const resp = await fetch("/api/filtros-alertas/simular", {
                method: "POST",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify(payload),
              });
              const d = await resp.json();
              if (!resp.ok || !d.ok) throw new Error(d.detail || "Erro ao simular regra.");
              fState.simResultado = d;
              renderCorpo();
            } catch (err) {
              fState.erroMsg = err.message;
              renderCorpo();
            }
          };
        }
      } else if (fState.subtab === "historico") {
        const inp = document.getElementById("flt-hist-busca");
        const sel = document.getElementById("flt-hist-status");
        const btn = document.getElementById("flt-hist-go");
        const buscar = () => {
          fState.histBusca = inp ? inp.value : "";
          fState.histStatus = sel ? sel.value : "";
          carregarHistoricoAlertas();
        };
        if (btn) btn.onclick = buscar;
        if (sel) sel.onchange = buscar;
        if (inp) {
          inp.onkeydown = (e) => {
            if (e.key === "Enter") buscar();
          };
        }
      }
    }

    function renderCorpo() {
      if (fState.subtab === "regras") {
        el.quickPanelBody.innerHTML = renderSubtabRegras();
      } else if (fState.subtab === "simular") {
        el.quickPanelBody.innerHTML = renderSubtabSimular();
      } else {
        el.quickPanelBody.innerHTML = renderSubtabHistorico();
      }
      ligarEventos();
    }

    return {
      abrirFiltrosAlertas() {
        fState.subtab = "regras";
        carregarFiltrosAlertas(true);
      },
    };
  };
})(window.NocPainel = window.NocPainel || {});
