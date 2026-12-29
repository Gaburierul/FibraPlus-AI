"use strict";

/* Gestão completa de Usuários (criar, editar login/nome/perfil/status/senha, excluir — exclusivo Admin). */
(function (ns) {
  ns.createUsuarios = function ({ el, esc, fmtDataCurta, onSessaoAtualizada }) {
    let usuariosCache = [];
    let usuarioAtual = "";
    let mensagemFeedback = null; // { tipo: "ok" | "erro", texto: string }
    let editAlvo = null; // objeto usuário em edição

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

      let editBoxHtml = "";
      if (editAlvo) {
        const ehProprioEdit = editAlvo.usuario === usuarioAtual;
        editBoxHtml = `
          <form class="usr-edit-box" id="form-editar-usuario" autocomplete="off">
            <div class="usr-edit-head">
              <div>
                <strong>Editando usuário <code>${esc(editAlvo.usuario)}</code></strong>
                <span class="text-muted" style="font-size:12px;margin-left:6px;">Alterar login, perfil, status ou senha revoga sessões antigas.${ehProprioEdit ? " Sua sessão atual será renovada automaticamente." : ""}</span>
              </div>
              <button class="btn-secondary btn-xs" id="usr-edit-fechar" type="button">Fechar</button>
            </div>
            <div class="usr-edit-grid">
              <label class="usr-field">
                <span>Usuário (login)</span>
                <input class="quick-input" id="usr-edit-login" type="text" minlength="3" maxlength="32" value="${esc(editAlvo.usuario)}" required />
              </label>
              <label class="usr-field">
                <span>Nome de exibição</span>
                <input class="quick-input" id="usr-edit-nome" type="text" maxlength="60" value="${esc(editAlvo.nome_exibicao || editAlvo.usuario)}" placeholder="Nome completo ou apelido" />
              </label>
              <label class="usr-field">
                <span>Perfil de acesso</span>
                <select class="quick-select" id="usr-edit-papel" ${ehProprioEdit ? 'disabled title="Não é possível alterar o próprio perfil"' : ""}>
                  <option value="user" ${editAlvo.papel === "user" ? "selected" : ""}>Suporte (NVIDIA · sem dados internos)</option>
                  <option value="admin" ${editAlvo.papel === "admin" ? "selected" : ""}>Administrador (acesso completo + Helium/Neon)</option>
                </select>
              </label>
              <label class="usr-field">
                <span>Status da conta</span>
                <select class="quick-select" id="usr-edit-ativo" ${ehProprioEdit ? 'disabled title="Não é possível desativar a própria conta"' : ""}>
                  <option value="1" ${editAlvo.ativo ? "selected" : ""}>Ativo</option>
                  <option value="0" ${!editAlvo.ativo ? "selected" : ""}>Inativo (acesso bloqueado)</option>
                </select>
              </label>
              <label class="usr-field">
                <span>Nova senha (opcional)</span>
                <input class="quick-input" id="usr-edit-senha" type="password" minlength="8" maxlength="128" placeholder="Deixe vazio para manter a atual" autocomplete="new-password" />
              </label>
              <label class="usr-field">
                <span>Confirmar nova senha</span>
                <input class="quick-input" id="usr-edit-senha-conf" type="password" minlength="8" maxlength="128" placeholder="Repita apenas se for trocar" autocomplete="new-password" />
              </label>
            </div>
            <div class="usr-edit-foot">
              <span class="text-muted" style="font-size:11.5px;">Ao alterar o login, conversas, pastas e anexos do usuário são transferidos automaticamente.</span>
              <div class="usr-edit-actions">
                <button class="btn-secondary btn-sm" id="usr-edit-cancelar" type="button">Cancelar</button>
                <button class="btn-primary btn-sm" id="usr-edit-salvar" type="submit">Salvar alterações</button>
              </div>
            </div>
          </form>`;
      }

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
          const rotuloAtivo = u.ativo ? "Desativar" : "Ativar";
          const estaEditando = editAlvo && String(editAlvo.id) === String(u.id);
          return `<tr class="${estaEditando ? "usr-row-editing" : ""}">
            <td class="mono"><strong>${esc(u.usuario)}</strong>${ehProprio ? ' <span class="badge badge-ok">Você</span>' : ""}</td>
            <td>${esc(u.nome_exibicao || u.usuario)}</td>
            <td>${papelBadge}</td>
            <td>${statusBadge}</td>
            <td class="mono">${esc(ultLogin)}</td>
            <td class="user-actions-cell">
              <button class="btn-row-investigar" data-usr-edit="${esc(u.id)}" type="button" title="Editar login, nome, perfil, status e senha">Editar</button>
              <button class="btn-secondary btn-sm btn-xs" data-usr-ativo="${esc(u.id)}" data-novo-ativo="${u.ativo ? "0" : "1"}" type="button" ${ehProprio ? 'disabled title="Não é possível desativar a própria conta"' : ""}>${rotuloAtivo}</button>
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
        ${editBoxHtml}
        <form class="usr-create-card" id="form-criar-usuario" autocomplete="off">
          <div class="usr-create-title">Criar novo usuário</div>
          <div class="user-form-grid">
            <input class="quick-input" id="usr-novo-login" type="text" minlength="3" maxlength="32" placeholder="Login (ex.: suporte.joao)" required />
            <input class="quick-input" id="usr-novo-nome" type="text" maxlength="60" placeholder="Nome de exibição (ex.: João Silva)" />
            <input class="quick-input" id="usr-novo-senha" type="password" minlength="8" maxlength="128" placeholder="Senha inicial (mín. 8 caracteres)" autocomplete="new-password" required />
            <select class="quick-select" id="usr-novo-papel" aria-label="Perfil do novo usuário">
              <option value="user" selected>Suporte (NVIDIA · sem dados internos)</option>
              <option value="admin">Administrador (acesso completo + Helium/Neon)</option>
            </select>
            <button class="btn-primary btn-sm" id="usr-btn-criar" type="submit">Criar usuário</button>
          </div>
        </form>
        <div class="table-wrap">
          <table class="noc-table">
            <thead>
              <tr><th>Login</th><th>Nome</th><th>Perfil</th><th>Status</th><th>Último login</th><th>Ações</th></tr>
            </thead>
            <tbody>${rows || '<tr><td colspan="6">Nenhum usuário cadastrado.</td></tr>'}</tbody>
          </table>
        </div>`;

      // Formulário de criação
      const formCriar = document.getElementById("form-criar-usuario");
      if (formCriar) {
        formCriar.onsubmit = async (e) => {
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
            mensagemFeedback = {
              tipo: "ok",
              texto: `Usuário '${usuario}' criado com perfil ${papel === "admin" ? "Administrador" : "Suporte"}.`,
            };
            await carregarUsuarios(false);
          } catch (err) {
            mostrarFeedback("erro", err.message || "Falha de conexão ao criar usuário.");
          } finally {
            if (btn) btn.disabled = false;
          }
        };
      }

      // Formulário completo de edição
      const formEdit = document.getElementById("form-editar-usuario");
      if (formEdit && editAlvo) {
        const inpLogin = document.getElementById("usr-edit-login");
        const inpNome = document.getElementById("usr-edit-nome");
        const selPapel = document.getElementById("usr-edit-papel");
        const selAtivo = document.getElementById("usr-edit-ativo");
        const inpSenha = document.getElementById("usr-edit-senha");
        const inpConf = document.getElementById("usr-edit-senha-conf");
        const btnSalvar = document.getElementById("usr-edit-salvar");
        const fecharEdit = () => {
          editAlvo = null;
          renderPainel();
        };
        const btnFechar = document.getElementById("usr-edit-fechar");
        const btnCancelar = document.getElementById("usr-edit-cancelar");
        if (btnFechar) btnFechar.onclick = fecharEdit;
        if (btnCancelar) btnCancelar.onclick = fecharEdit;
        if (inpNome) inpNome.focus();

        formEdit.onsubmit = async (e) => {
          e.preventDefault();
          const novoLogin = (inpLogin ? inpLogin.value : "").trim().toLowerCase();
          const novoNome = (inpNome ? inpNome.value : "").trim();
          const novaSenha = inpSenha ? inpSenha.value : "";
          const confSenha = inpConf ? inpConf.value : "";
          const ehProprioEdit = editAlvo.usuario === usuarioAtual;

          if (!/^[a-z0-9][a-z0-9._-]{2,31}$/.test(novoLogin)) {
            mostrarFeedback("erro", "O login deve ter entre 3 e 32 caracteres (letras minúsculas, números, '.', '_' ou '-').");
            return;
          }
          if (novaSenha || confSenha) {
            if (novaSenha.length < 8) {
              mostrarFeedback("erro", "A nova senha deve ter no mínimo 8 caracteres.");
              return;
            }
            if (novaSenha !== confSenha) {
              mostrarFeedback("erro", "A confirmação da nova senha não confere.");
              return;
            }
          }

          const payload = {
            usuario: novoLogin,
            nome_exibicao: novoNome || novoLogin,
          };
          if (!ehProprioEdit) {
            if (selPapel) payload.papel = selPapel.value;
            if (selAtivo) payload.ativo = selAtivo.value === "1";
          }
          if (novaSenha) payload.nova_senha = novaSenha;

          if (btnSalvar) btnSalvar.disabled = true;
          try {
            const resp = await fetch(`/api/usuarios/${encodeURIComponent(editAlvo.id)}`, {
              method: "PATCH",
              headers: { "Content-Type": "application/json" },
              body: JSON.stringify(payload),
            });
            const data = await resp.json().catch(() => ({}));
            if (!resp.ok) {
              mostrarFeedback("erro", data.detail || "Não foi possível salvar as alterações.");
              return;
            }
            const loginAntes = editAlvo.usuario;
            const loginDepois = data.usuario?.usuario || novoLogin;
            if (data.sessao_atualizada && typeof onSessaoAtualizada === "function") {
              onSessaoAtualizada(loginDepois);
            }
            editAlvo = null;
            const notaLogin = loginAntes !== loginDepois ? ` (login alterado de '${loginAntes}' para '${loginDepois}')` : "";
            mensagemFeedback = {
              tipo: "ok",
              texto: `Usuário '${loginDepois}' atualizado com sucesso${notaLogin}.`,
            };
            await carregarUsuarios(false);
          } catch (err) {
            mostrarFeedback("erro", err.message || "Falha de conexão ao atualizar usuário.");
          } finally {
            if (btnSalvar) btnSalvar.disabled = false;
          }
        };
      }

      // Botão Editar em cada linha
      el.quickPanelBody.querySelectorAll("[data-usr-edit]").forEach((btn) => {
        btn.onclick = () => {
          const alvo = usuariosCache.find((u) => String(u.id) === String(btn.dataset.usrEdit));
          if (!alvo) return;
          editAlvo = { ...alvo };
          mensagemFeedback = null;
          renderPainel();
          const box = document.getElementById("form-editar-usuario");
          if (box && typeof box.scrollIntoView === "function") {
            box.scrollIntoView({ behavior: "smooth", block: "nearest" });
          }
        };
      });

      // Botão rápido Ativar / Desativar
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
            if (editAlvo && String(editAlvo.id) === String(uid)) {
              editAlvo.ativo = ativo;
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

      // Botão Excluir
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
            if (editAlvo && String(editAlvo.id) === String(uid)) editAlvo = null;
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
        editAlvo = null;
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
