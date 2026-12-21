"use strict";

/* Gestão de Usuários (exclusivo Admin) no Painel NOC FibraPlus. */
(function (ns) {
  ns.createUsuarios = function ({ el, esc, fmtDataCurta }) {
    let usuariosCache = [];
    let usuarioAtual = "";
    let mensagemFeedback = null; // { tipo: "ok" | "erro", texto: string }
    let resetAlvo = null; // { id, usuario }

    function mostrarFeedback(tipo, texto) {
      mensagemFeedback = texto ? { tipo, texto } : null;
      const box = document.getElementById("usr-feedback");
      if (!box) return;
      if (!mensagemFeedback) {
        box.className = "hidden";
        box.textContent = "";
        return;
      }
      box.className = tipo === "erro" ? "error-banner" : "usr-ok-banner";
      box.textContent = texto;
    }

    function renderPainel() {
      const total = usuariosCache.length;
      const admins = usuariosCache.filter((u) => u.papel === "admin" && u.ativo).length;
      const suporte = usuariosCache.filter((u) => u.papel === "user" && u.ativo).length;
      const inativos = usuariosCache.filter((u) => !u.ativo).length;

      const fbHtml = mensagemFeedback
        ? `<div id="usr-feedback" class="${mensagemFeedback.tipo === "erro" ? "error-banner" : "usr-ok-banner"}">${esc(mensagemFeedback.texto)}</div>`
        : `<div id="usr-feedback" class="hidden"></div>`;

      const resetBoxHtml = resetAlvo
        ? `<div class="usr-reset-box" id="usr-reset-box">
             <div>
               <strong>Redefinir senha de <code>${esc(resetAlvo.usuario)}</code></strong>
               <span class="text-muted" style="font-size:12px;margin-left:6px;">Encerra sessões ativas desse usuário.</span>
             </div>
             <div class="usr-reset-row">
               <input class="quick-input" id="usr-reset-nova" type="password" minlength="6" maxlength="128" placeholder="Nova senha (mín. 6 caracteres)" autocomplete="new-password" />
               <button class="btn-primary btn-sm" id="usr-reset-salvar" type="button">Salvar nova senha</button>
               <button class="btn-secondary btn-sm" id="usr-reset-cancelar" type="button">Cancelar</button>
             </div>
           </div>`
        : "";

      const rows = usuariosCache
        .map((u) => {
          const ehProprio = u.usuario === usuarioAtual;
          const papelBadge =
            u.papel === "admin"
              ? `<span class="badge badge-info">Administrador</span>`
              : `<span class="badge badge-neutral">Suporte</span>`;
          const statusBadge = u.ativo
            ? `<span class="badge badge-ok">Ativo</span>`
            : `<span class="badge badge-danger">Inativo</span>`;
          const ultLogin = u.ultimo_login_em ? fmtDataCurta(u.ultimo_login_em) : "Nunca";
          const proxPapel = u.papel === "admin" ? "user" : "admin";
          const rotuloPapel = u.papel === "admin" ? "Tornar Suporte" : "Tornar Admin";
          const rotuloAtivo = u.ativo ? "Desativar" : "Ativar";
          return `<tr>
            <td class="mono"><strong>${esc(u.usuario)}</strong>${ehProprio ? ' <span class="badge badge-ok">Você</span>' : ""}</td>
            <td>${esc(u.nome_exibicao || u.usuario)}</td>
            <td>${papelBadge}</td>
            <td>${statusBadge}</td>
            <td class="mono">${esc(ultLogin)}</td>
            <td class="user-actions-cell">
              <button class="btn-secondary btn-sm btn-xs" data-usr-papel="${esc(u.id)}" data-novo-papel="${esc(proxPapel)}" type="button" ${ehProprio ? 'disabled title="Não é possível alterar o próprio perfil"' : ""}>${rotuloPapel}</button>
              <button class="btn-secondary btn-sm btn-xs" data-usr-ativo="${esc(u.id)}" data-novo-ativo="${u.ativo ? "0" : "1"}" type="button" ${ehProprio ? 'disabled title="Não é possível desativar a própria conta"' : ""}>${rotuloAtivo}</button>
              <button class="btn-secondary btn-sm btn-xs" data-usr-reset="${esc(u.id)}" data-usr-login="${esc(u.usuario)}" type="button">Senha</button>
              <button class="btn-secondary btn-sm btn-xs btn-danger-outline" data-usr-del="${esc(u.id)}" data-usr-login="${esc(u.usuario)}" type="button" ${ehProprio ? 'disabled title="Não é possível excluir a própria conta"' : ""}>Excluir</button>
            </td>
          </tr>`;
        })
        .join("");

      el.quickPanelBody.innerHTML = `
        <div class="kpi-row">
          <div class="kpi-card"><span class="kpi-label">Total de contas</span><span class="kpi-val">${esc(total)}</span></div>
          <div class="kpi-card"><span class="kpi-label">Administradores ativos</span><span class="kpi-val">${esc(admins)}</span></div>
          <div class="kpi-card"><span class="kpi-label">Suporte ativos</span><span class="kpi-val">${esc(suporte)}</span></div>
          <div class="kpi-card"><span class="kpi-label">Inativos</span><span class="kpi-val">${esc(inativos)}</span></div>
        </div>
        ${fbHtml}
        <form class="usr-create-card" id="form-criar-usuario" autocomplete="off">
          <div class="usr-create-title">Criar novo usuário</div>
          <div class="user-form-grid">
            <input class="quick-input" id="usr-novo-login" type="text" minlength="3" maxlength="32" placeholder="Login (ex.: suporte.joao)" required />
            <input class="quick-input" id="usr-novo-nome" type="text" maxlength="60" placeholder="Nome de exibição (ex.: João Silva)" />
            <input class="quick-input" id="usr-novo-senha" type="password" minlength="6" maxlength="128" placeholder="Senha inicial (mín. 6 caracteres)" autocomplete="new-password" required />
            <select class="quick-select" id="usr-novo-papel" aria-label="Perfil do novo usuário">
              <option value="user" selected>Suporte (NVIDIA · sem dados internos)</option>
              <option value="admin">Administrador (acesso completo + Hydrogen/Neon)</option>
            </select>
            <button class="btn-primary btn-sm" id="usr-btn-criar" type="submit">Criar usuário</button>
          </div>
        </form>
        ${resetBoxHtml}
        <div class="table-wrap">
          <table class="noc-table">
            <thead>
              <tr><th>Login</th><th>Nome</th><th>Perfil</th><th>Status</th><th>Último login</th><th>Ações</th></tr>
            </thead>
            <tbody>${rows || '<tr><td colspan="6">Nenhum usuário cadastrado.</td></tr>'}</tbody>
          </table>
        </div>`;

      const form = document.getElementById("form-criar-usuario");
      if (form) {
        form.onsubmit = async (e) => {
          e.preventDefault();
          const usuario = document.getElementById("usr-novo-login").value.trim().toLowerCase();
          const nome_exibicao = document.getElementById("usr-novo-nome").value.trim();
          const senha = document.getElementById("usr-novo-senha").value;
          const papel = document.getElementById("usr-novo-papel").value;
          const btn = document.getElementById("usr-btn-criar");
          if (btn) btn.disabled = true;
          try {
            const resp = await fetch("/api/usuarios", {
              method: "POST",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ usuario, nome_exibicao, senha, papel }),
            });
            const data = await resp.json().catch(() => ({}));
            if (!resp.ok) {
              mostrarFeedback("erro", data.detail || "Não foi possível criar o usuário.");
              return;
            }
            mensagemFeedback = { tipo: "ok", texto: `Usuário '${usuario}' criado com perfil ${papel === "admin" ? "Administrador" : "Suporte"}.` };
            await carregarUsuarios(false);
          } catch (err) {
            mostrarFeedback("erro", err.message || "Falha de conexão ao criar usuário.");
          } finally {
            if (btn) btn.disabled = false;
          }
        };
      }

      if (resetAlvo) {
        const btnSalvar = document.getElementById("usr-reset-salvar");
        const btnCancelar = document.getElementById("usr-reset-cancelar");
        const inpNova = document.getElementById("usr-reset-nova");
        if (inpNova) inpNova.focus();
        if (btnCancelar) {
          btnCancelar.onclick = () => {
            resetAlvo = null;
            renderPainel();
          };
        }
        if (btnSalvar) {
          btnSalvar.onclick = async () => {
            const nova_senha = (inpNova ? inpNova.value : "").trim();
            if (nova_senha.length < 6) {
              mostrarFeedback("erro", "A nova senha deve ter pelo menos 6 caracteres.");
              return;
            }
            btnSalvar.disabled = true;
            try {
              const alvoLogin = resetAlvo.usuario;
              const resp = await fetch(`/api/usuarios/${encodeURIComponent(resetAlvo.id)}`, {
                method: "PATCH",
                headers: { "Content-Type": "application/json" },
                body: JSON.stringify({ nova_senha }),
              });
              const data = await resp.json().catch(() => ({}));
              if (!resp.ok) {
                mostrarFeedback("erro", data.detail || "Falha ao redefinir senha.");
                return;
              }
              resetAlvo = null;
              mensagemFeedback = { tipo: "ok", texto: `Senha de '${alvoLogin}' redefinida e sessões antigas revogadas.` };
              await carregarUsuarios(false);
            } finally {
              btnSalvar.disabled = false;
            }
          };
        }
      }

      el.quickPanelBody.querySelectorAll("[data-usr-papel]").forEach((btn) => {
        btn.onclick = async () => {
          const uid = btn.dataset.usrPapel;
          const papel = btn.dataset.novoPapel;
          btn.disabled = true;
          try {
            const resp = await fetch(`/api/usuarios/${encodeURIComponent(uid)}`, {
              method: "PATCH",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ papel }),
            });
            const data = await resp.json().catch(() => ({}));
            if (!resp.ok) {
              mostrarFeedback("erro", data.detail || "Não foi possível alterar o perfil.");
              return;
            }
            mensagemFeedback = { tipo: "ok", texto: `Perfil de '${data.usuario?.usuario || uid}' atualizado para ${papel === "admin" ? "Administrador" : "Suporte"}.` };
            await carregarUsuarios(false);
          } finally {
            btn.disabled = false;
          }
        };
      });

      el.quickPanelBody.querySelectorAll("[data-usr-ativo]").forEach((btn) => {
        btn.onclick = async () => {
          const uid = btn.dataset.usrAtivo;
          const ativo = btn.dataset.novoAtivo === "1";
          btn.disabled = true;
          try {
            const resp = await fetch(`/api/usuarios/${encodeURIComponent(uid)}`, {
              method: "PATCH",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify({ ativo }),
            });
            const data = await resp.json().catch(() => ({}));
            if (!resp.ok) {
              mostrarFeedback("erro", data.detail || "Não foi possível alterar o status.");
              return;
            }
            mensagemFeedback = {
              tipo: "ok",
              texto: `Usuário '${data.usuario?.usuario || uid}' ${ativo ? "reativado" : "desativado (sessões revogadas)"}.`,
            };
            await carregarUsuarios(false);
          } finally {
            btn.disabled = false;
          }
        };
      });

      el.quickPanelBody.querySelectorAll("[data-usr-reset]").forEach((btn) => {
        btn.onclick = () => {
          resetAlvo = { id: btn.dataset.usrReset, usuario: btn.dataset.usrLogin };
          mensagemFeedback = null;
          renderPainel();
        };
      });

      el.quickPanelBody.querySelectorAll("[data-usr-del]").forEach((btn) => {
        btn.onclick = async () => {
          const uid = btn.dataset.usrDel;
          const login = btn.dataset.usrLogin;
          if (!window.confirm(`Deseja realmente excluir o usuário '${login}'?`)) return;
          btn.disabled = true;
          try {
            const resp = await fetch(`/api/usuarios/${encodeURIComponent(uid)}`, { method: "DELETE" });
            const data = await resp.json().catch(() => ({}));
            if (!resp.ok) {
              mostrarFeedback("erro", data.detail || "Não foi possível excluir o usuário.");
              return;
            }
            if (resetAlvo && String(resetAlvo.id) === String(uid)) resetAlvo = null;
            mensagemFeedback = { tipo: "ok", texto: `Usuário '${login}' removido.` };
            await carregarUsuarios(false);
          } finally {
            btn.disabled = false;
          }
        };
      });
    }

    async function carregarUsuarios(limparFeedback = true) {
      if (limparFeedback) {
        mensagemFeedback = null;
        resetAlvo = null;
      }
      el.quickPanelControls.innerHTML = `<button class="btn-primary btn-sm" id="usr-recarregar" type="button">Atualizar lista</button>`;
      document.getElementById("usr-recarregar").onclick = () => carregarUsuarios(true);
      el.quickPanelBody.innerHTML = `<div class="live-status"><span class="spinner"></span>Carregando usuários cadastrados...</div>`;
      try {
        const resp = await fetch("/api/usuarios");
        const data = await resp.json().catch(() => ({}));
        if (!resp.ok) throw new Error(data.detail || `Erro HTTP ${resp.status}`);
        usuariosCache = data.usuarios || [];
        usuarioAtual = data.usuario_atual || "";
        renderPainel();
      } catch (err) {
        el.quickPanelBody.innerHTML = `<div class="error-banner">${esc(err.message)}</div>`;
      }
    }

    return {
      abrirGestaoUsuarios: () => carregarUsuarios(true),
    };
  };
})(window.NocPainel = window.NocPainel || {});
