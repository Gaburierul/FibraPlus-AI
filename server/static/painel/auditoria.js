"use strict";

/* Trilha de Auditoria Administrativa (Exclusivo Admin — 0 tokens de IA). */
(function (ns) {
  ns.createAuditoria = function ({ el, esc, fmtDataCurta, extrairTabelaCsv }) {
    function badgeStatus(sucesso) {
      return sucesso
        ? '<span class="badge badge-ok">OK</span>'
        : '<span class="badge badge-danger">Falha</span>';
    }

    function badgeAcao(acao, rotulo) {
      const a = String(acao || "");
      let cls = "badge-neutral";
      if (a === "login_falha") cls = "badge-danger";
      else if (a === "modelo_pago_usado" || a.startsWith("filtros_") || a.startsWith("usuario_")) cls = "badge-warn";
      else if (a === "login_ok") cls = "badge-ok";
      return `<span class="badge ${cls}">${esc(rotulo || a)}</span>`;
    }

    async function carregarAuditoria() {
      const acao = (document.getElementById("q-aud-acao")?.value || "").trim();
      const usuario = (document.getElementById("q-aud-user")?.value || "").trim();
      const termo = (document.getElementById("q-aud-termo")?.value || "").trim();
      const soFalhas = Boolean(document.getElementById("q-aud-falhas")?.checked);

      el.quickPanelBody.innerHTML =
        `<div class="live-status"><span class="spinner"></span>Carregando trilha de auditoria...</div>`;

      try {
        const qs = new URLSearchParams({ limite: "150" });
        if (acao) qs.set("acao", acao);
        if (usuario) qs.set("usuario", usuario);
        if (termo) qs.set("termo", termo);
        if (soFalhas) qs.set("somente_falhas", "true");

        const resp = await fetch(`/api/admin/auditoria?${qs.toString()}`);
        const d = await resp.json();
        if (!resp.ok || !d.ok) {
          throw new Error(d.detail || d.erro || `Falha HTTP ${resp.status}`);
        }

        const selAcao = document.getElementById("q-aud-acao");
        if (selAcao && Array.isArray(d.acoes_disponiveis)) {
          const valAntes = selAcao.value;
          selAcao.innerHTML =
            '<option value="">Todas as ações</option>' +
            d.acoes_disponiveis
              .map((a) => `<option value="${esc(a.id)}">${esc(a.rotulo)}</option>`)
              .join("");
          selAcao.value = valAntes;
        }

        const r24 = d.resumo_24h || {};
        const eventos = d.eventos || [];
        const rows = eventos.length
          ? eventos
              .map(
                (ev) => `<tr>
                  <td class="mono">${esc(fmtDataCurta(ev.ocorrido_em))}</td>
                  <td>${badgeStatus(ev.sucesso)}</td>
                  <td>${badgeAcao(ev.acao, ev.acao_rotulo)}</td>
                  <td class="mono"><strong>${esc(ev.usuario)}</strong>${ev.papel ? ` <span class="text-muted">(${esc(ev.papel)})</span>` : ""}</td>
                  <td class="mono">${esc(ev.alvo || "-")}</td>
                  <td>${esc(ev.detalhe || "-")}</td>
                  <td class="mono">${esc(ev.ip || "-")}</td>
                </tr>`
              )
              .join("")
          : `<tr><td colspan="7" class="text-muted">Nenhum evento de auditoria encontrado para este filtro.</td></tr>`;

        el.quickPanelBody.innerHTML = `
          <div class="kpi-row">
            <div class="kpi-card">
              <span class="kpi-label">Eventos (24h)</span>
              <span class="kpi-val">${esc(r24.total ?? 0)}</span>
            </div>
            <div class="kpi-card">
              <span class="kpi-label">Falhas de login (24h)</span>
              <span class="kpi-val" style="color:${r24.falhas_login ? "var(--danger)" : "var(--ok)"};">${esc(r24.falhas_login ?? 0)}</span>
            </div>
            <div class="kpi-card">
              <span class="kpi-label">Ações admin (24h)</span>
              <span class="kpi-val">${esc(r24.acoes_admin ?? 0)}</span>
            </div>
            <div class="kpi-card">
              <span class="kpi-label">Helium / Neon (24h)</span>
              <span class="kpi-val">${esc(r24.modelos_pagos ?? 0)}</span>
            </div>
          </div>
          <div class="table-wrap">
            <div class="table-toolbar">
              <span class="table-toolbar-meta">${eventos.length} evento(s) exibido(s)</span>
              <button class="table-csv-btn" id="btn-aud-csv" type="button">Exportar CSV</button>
            </div>
            <table class="noc-table" id="tabela-auditoria">
              <thead>
                <tr><th>Horário</th><th>Status</th><th>Ação</th><th>Usuário</th><th>Alvo</th><th>Detalhe</th><th>IP</th></tr>
              </thead>
              <tbody>${rows}</tbody>
            </table>
          </div>`;

        const btnCsv = document.getElementById("btn-aud-csv");
        const tbl = document.getElementById("tabela-auditoria");
        if (btnCsv && tbl && typeof extrairTabelaCsv === "function") {
          btnCsv.onclick = () => {
            const csv = extrairTabelaCsv(tbl);
            const blob = new Blob([csv], { type: "text/csv;charset=utf-8" });
            const url = URL.createObjectURL(blob);
            const a = document.createElement("a");
            a.href = url;
            a.download = "auditoria_noc.csv";
            document.body.appendChild(a);
            a.click();
            a.remove();
            setTimeout(() => URL.revokeObjectURL(url), 1000);
          };
        }
      } catch (err) {
        el.quickPanelBody.innerHTML = `<div class="error-banner">${esc(err.message)}</div>`;
      }
    }

    function abrirAuditoria() {
      el.quickPanelControls.innerHTML = `
        <select class="quick-select" id="q-aud-acao" aria-label="Filtrar por ação">
          <option value="">Todas as ações</option>
        </select>
        <input class="quick-input" id="q-aud-user" style="max-width:170px;" placeholder="Usuário..." />
        <input class="quick-input" id="q-aud-termo" placeholder="Buscar alvo, IP ou detalhe..." />
        <label style="display:inline-flex;align-items:center;gap:5px;font-size:12px;color:var(--text-secondary);white-space:nowrap;">
          <input type="checkbox" id="q-aud-falhas" /> Só falhas
        </label>
        <button class="btn-primary btn-sm" id="q-aud-go" type="button">Atualizar</button>`;

      document.getElementById("q-aud-go").onclick = carregarAuditoria;
      document.getElementById("q-aud-acao").onchange = carregarAuditoria;
      document.getElementById("q-aud-falhas").onchange = carregarAuditoria;
      ["q-aud-user", "q-aud-termo"].forEach((id) => {
        const inp = document.getElementById(id);
        if (inp) {
          inp.onkeydown = (e) => {
            if (e.key === "Enter") carregarAuditoria();
          };
        }
      });
      carregarAuditoria();
    }

    return { abrirAuditoria };
  };
})(window.NocPainel = window.NocPainel || {});
