"use strict";

/* Feed de Alertas ao Vivo no Painel Local — mesmo padrão visual HTML enviado ao Telegram. */
(function (ns) {
  ns.createAlertasFeed = function ({ el, esc, fmtDataCurta, podeConfigurarFiltros, abrirFiltros, investigarPrompt }) {
    const fState = {
      timer: null,
      aberto: false,
      autoRefresh: true,
      origem: "",
      classificacao: "",
      busca: "",
      incluirTestes: true,
      itens: [],
      contadores: {},
      ultimoId: 0,
      carregando: false,
    };

    /**
     * Renderiza o HTML da Bot API do Telegram com sanitização estrita por allowlist:
     * permite apenas <b>, <i>, <code>, <blockquote>, <blockquote expandable> e <a href="https://...">,
     * transforma #ALT_XXXX em chips filtráveis e <code> em chips copiáveis com 1 clique.
     */
    function renderTelegramHtmlSeguro(rawHtml, fallbackTexto) {
      const fonte = String(rawHtml || "").trim();
      if (!fonte) {
        return `<div class="tg-plain">${esc(fallbackTexto || "").replace(/\n/g, "<br />")}</div>`;
      }
      const tokens = [];
      const regex = /(<\/?(?:b|i|code|blockquote|a)\b[^>]*>)/gi;
      let pos = 0;
      let match;
      while ((match = regex.exec(fonte)) !== null) {
        if (match.index > pos) {
          tokens.push({ tipo: "txt", valor: fonte.slice(pos, match.index) });
        }
        tokens.push({ tipo: "tag", valor: match[1] });
        pos = regex.lastIndex;
      }
      if (pos < fonte.length) {
        tokens.push({ tipo: "txt", valor: fonte.slice(pos) });
      }

      const pilha = [];
      const saida = [];
      const formatarTexto = (txt) => {
        // Como a mensagem já vem escapada em HTML do backend, decodifica entidades básicas
        // apenas para re-escapar de forma uniforme e evitar injeção.
        const dec = txt
          .replace(/&lt;/g, "<")
          .replace(/&gt;/g, ">")
          .replace(/&quot;/g, '"')
          .replace(/&#39;/g, "'")
          .replace(/&amp;/g, "&");
        const seguro = esc(dec).replace(/\n/g, "<br />");
        return seguro.replace(
          /#(ALT_\d+)/gi,
          (_, cod) => `<button type="button" class="tg-hashtag" data-tg-tag="${esc(cod.toUpperCase())}">#${esc(cod.toUpperCase())}</button>`
        );
      };

      for (const tok of tokens) {
        if (tok.tipo === "txt") {
          saida.push(formatarTexto(tok.valor));
          continue;
        }
        const tagLow = tok.valor.toLowerCase();
        if (tagLow === "<b>") {
          pilha.push("b");
          saida.push("<b>");
        } else if (tagLow === "</b>" && pilha[pilha.length - 1] === "b") {
          pilha.pop();
          saida.push("</b>");
        } else if (tagLow === "<i>") {
          pilha.push("i");
          saida.push("<i>");
        } else if (tagLow === "</i>" && pilha[pilha.length - 1] === "i") {
          pilha.pop();
          saida.push("</i>");
        } else if (tagLow === "<code>") {
          pilha.push("code");
          saida.push('<code class="tg-code" title="Clique para copiar">');
        } else if (tagLow === "</code>" && pilha[pilha.length - 1] === "code") {
          pilha.pop();
          saida.push("</code>");
        } else if (tagLow.startsWith("<blockquote")) {
          const exp = tagLow.includes("expandable");
          pilha.push("blockquote");
          saida.push(exp ? '<blockquote class="tg-quote tg-quote-exp">' : '<blockquote class="tg-quote">');
        } else if (tagLow === "</blockquote>" && pilha[pilha.length - 1] === "blockquote") {
          pilha.pop();
          saida.push("</blockquote>");
        } else if (tagLow.startsWith("<a ")) {
          const mHref = tok.valor.match(/\bhref\s*=\s*"([^"]+)"/i);
          const hrefDec = mHref ? mHref[1].replace(/&amp;/g, "&").trim() : "";
          if (/^https?:\/\/[^\s"'<>]+$/i.test(hrefDec)) {
            pilha.push("a");
            saida.push(`<a class="tg-link" href="${esc(hrefDec)}" target="_blank" rel="noopener noreferrer">`);
          }
        } else if (tagLow === "</a>" && pilha[pilha.length - 1] === "a") {
          pilha.pop();
          saida.push("</a>");
        }
      }
      while (pilha.length) {
        saida.push(`</${pilha.pop()}>`);
      }
      return saida.join("");
    }

    function pararTimer() {
      if (fState.timer) {
        clearInterval(fState.timer);
        fState.timer = null;
      }
    }

    function agendarTimer() {
      pararTimer();
      if (fState.aberto && fState.autoRefresh) {
        fState.timer = setInterval(() => {
          if (fState.aberto && !document.hidden) {
            carregarFeed(true);
          }
        }, 5000);
      }
    }

    function renderControles() {
      const podeFiltros = typeof podeConfigurarFiltros === "function" ? Boolean(podeConfigurarFiltros()) : true;
      el.quickPanelControls.innerHTML = `
        <input class="quick-input" id="feed-busca" value="${esc(fState.busca)}" placeholder="Buscar #ALT_0042, equipamento, IP, PON ou texto..." />
        <select class="quick-select" id="feed-origem" aria-label="Origem">
          <option value="" ${!fState.origem ? "selected" : ""}>Todas origens</option>
          <option value="ZABBIX" ${fState.origem === "ZABBIX" ? "selected" : ""}>ZABBIX</option>
          <option value="RAVI" ${fState.origem === "RAVI" ? "selected" : ""}>RAVI</option>
        </select>
        <select class="quick-select" id="feed-cls" aria-label="Classificação">
          <option value="" ${!fState.classificacao ? "selected" : ""}>Todas severidades</option>
          <option value="CRITICO" ${fState.classificacao === "CRITICO" ? "selected" : ""}>🔴 Crítico</option>
          <option value="ALERTA" ${fState.classificacao === "ALERTA" ? "selected" : ""}>🟠 Alerta</option>
          <option value="INFORMATIVO" ${fState.classificacao === "INFORMATIVO" ? "selected" : ""}>🔵 Informativo</option>
          <option value="NORMALIZADO" ${fState.classificacao === "NORMALIZADO" ? "selected" : ""}>🟢 Normalizado</option>
        </select>
        ${podeFiltros ? `<label class="flt-check">
          <input type="checkbox" id="feed-testes" ${fState.incluirTestes ? "checked" : ""} />
          <span>Incluir modo teste</span>
        </label>` : ""}
        <label class="flt-check">
          <input type="checkbox" id="feed-auto" ${fState.autoRefresh ? "checked" : ""} />
          <span>Ao vivo (5s)</span>
        </label>
        <button class="btn-primary btn-sm" id="feed-atualizar" type="button">Atualizar</button>
        ${podeFiltros ? '<button class="btn-secondary btn-sm" id="feed-ir-filtros" type="button">Configurar filtros</button>' : ""}`;

      const inp = document.getElementById("feed-busca");
      const selOrig = document.getElementById("feed-origem");
      const selCls = document.getElementById("feed-cls");
      const cbTestes = document.getElementById("feed-testes");
      const cbAuto = document.getElementById("feed-auto");

      const recarregar = () => {
        fState.busca = inp.value.trim();
        fState.origem = selOrig.value;
        fState.classificacao = selCls.value;
        fState.incluirTestes = cbTestes ? cbTestes.checked : false;
        carregarFeed(false);
      };

      document.getElementById("feed-atualizar").onclick = recarregar;
      const btnFiltros = document.getElementById("feed-ir-filtros");
      if (btnFiltros) {
        btnFiltros.onclick = () => {
          if (abrirFiltros) abrirFiltros();
        };
      }
      selOrig.onchange = recarregar;
      selCls.onchange = recarregar;
      if (cbTestes) cbTestes.onchange = recarregar;
      cbAuto.onchange = () => {
        fState.autoRefresh = cbAuto.checked;
        agendarTimer();
      };
      inp.onkeydown = (e) => {
        if (e.key === "Enter") recarregar();
      };
    }

    function renderCorpo() {
      const c = fState.contadores || {};
      const filtroAtivoChip = fState.busca
        ? `<div class="quick-strip quick-strip-flex">
             <span>Filtro ativo: <strong>${esc(fState.busca)}</strong></span>
             <button class="btn-secondary btn-sm btn-xs" id="feed-limpar-busca" type="button">Limpar filtro</button>
           </div>`
        : "";

      const cards = (fState.itens || [])
        .map((it) => {
          const cls = String(it.classificacao || "ALERTA").toUpperCase();
          const clsCss =
            cls === "CRITICO"
              ? "tg-card-critico"
              : cls === "NORMALIZADO"
              ? "tg-card-ok"
              : cls === "INFORMATIVO"
              ? "tg-card-info"
              : "tg-card-alerta";

          const acaoBadge =
            it.acao === "enviado_telegram"
              ? `<span class="badge badge-ok">Enviado Telegram</span>`
              : it.acao === "teste"
              ? `<span class="badge badge-neutral">Modo teste</span>`
              : it.acao === "falha_envio"
              ? `<span class="badge badge-danger">Falha no envio</span>`
              : `<span class="badge badge-neutral">${esc(it.acao)}</span>`;

          const replyBanner =
            it.reply_para_codigos && it.reply_para_codigos.length
              ? `<div class="tg-reply-strip">↩ Em resposta a ${it.reply_para_codigos
                  .map((cod) => `<button type="button" class="tg-hashtag" data-tg-tag="${esc(cod)}">#${esc(cod)}</button>`)
                  .join(", ")}</div>`
              : it.reply_to_message_id
              ? `<div class="tg-reply-strip">↩ Em resposta à mensagem Telegram #${esc(it.reply_to_message_id)}</div>`
              : "";

          const origensTxt = (it.origens || []).join(" / ") || "MONITORAMENTO";
          const codigosStr = (it.codigos || []).map((x) => `#${x}`).join(", ");
          const corpoHtml = renderTelegramHtmlSeguro(it.mensagem_html, it.resumo_texto);

          return `
            <article class="tg-alert-card ${clsCss}" data-feed-id="${esc(it.id)}">
              <div class="tg-alert-head">
                <div class="tg-alert-meta">
                  <span class="mono">${esc(fmtDataCurta(it.enviado_em))}</span>
                  <span class="badge badge-neutral">${esc(origensTxt)}</span>
                  ${acaoBadge}
                  ${it.telegram_message_id ? `<span class="text-muted mono">msg #${esc(it.telegram_message_id)}</span>` : ""}
                </div>
                <button class="btn-secondary btn-sm btn-xs" data-feed-investigar="${esc(it.id)}" type="button">Investigar com IA</button>
              </div>
              ${replyBanner}
              <div class="tg-alert-body">${corpoHtml}</div>
              ${codigosStr ? `<div class="tg-alert-foot text-muted">IDs no lote: <span class="mono">${esc(codigosStr)}</span></div>` : ""}
            </article>`;
        })
        .join("");

      el.quickPanelBody.innerHTML = `
        <div class="kpi-row">
          <div class="kpi-card"><span class="kpi-label">Alertas ativos</span><span class="kpi-val">${esc(c.ATIVO ?? 0)}</span></div>
          <div class="kpi-card"><span class="kpi-label">Oscilando</span><span class="kpi-val">${esc(c.OSCILANDO ?? 0)}</span></div>
          <div class="kpi-card"><span class="kpi-label">Resolvidos</span><span class="kpi-val">${esc(c.RESOLVIDO ?? 0)}</span></div>
          <div class="kpi-card"><span class="kpi-label">No feed</span><span class="kpi-val">${esc((fState.itens || []).length)}</span></div>
        </div>
        ${filtroAtivoChip}
        <div class="tg-feed-list mt-8">
          ${cards || '<div class="quick-detail-box text-muted">Nenhum alerta registrado ainda para os filtros selecionados. Assim que o webhook processar um lote (Zabbix ou Ravi), ele aparecerá aqui no mesmo formato do Telegram.</div>'}
        </div>`;

      const btnLimpar = document.getElementById("feed-limpar-busca");
      if (btnLimpar) {
        btnLimpar.onclick = () => {
          fState.busca = "";
          const inp = document.getElementById("feed-busca");
          if (inp) inp.value = "";
          carregarFeed(false);
        };
      }

      el.quickPanelBody.querySelectorAll("[data-tg-tag]").forEach((btn) => {
        btn.onclick = () => {
          fState.busca = `#${btn.dataset.tgTag}`;
          const inp = document.getElementById("feed-busca");
          if (inp) inp.value = fState.busca;
          carregarFeed(false);
        };
      });

      el.quickPanelBody.querySelectorAll(".tg-code").forEach((codeEl) => {
        codeEl.onclick = async () => {
          const texto = codeEl.textContent || "";
          try {
            await navigator.clipboard.writeText(texto);
            codeEl.classList.add("copied");
            setTimeout(() => codeEl.classList.remove("copied"), 900);
          } catch (_) {
            // Ignora erro de clipboard
          }
        };
      });

      el.quickPanelBody.querySelectorAll("[data-feed-investigar]").forEach((btn) => {
        btn.onclick = () => {
          const alvo = (fState.itens || []).find((x) => String(x.id) === String(btn.dataset.feedInvestigar));
          if (!alvo || !investigarPrompt) return;
          const textoLimpo = (alvo.resumo_texto || alvo.mensagem_html || "")
            .replace(/<[^>]+>/g, " ")
            .replace(/\s+/g, " ")
            .trim()
            .slice(0, 500);
          const idsTxt = (alvo.codigos || []).map((c) => `#${c}`).join(", ");
          investigarPrompt(
            `Investigue este alerta recente do NOC${idsTxt ? ` (${idsTxt})` : ""} e verifique a situação atual no Zabbix, SmartOLT, IXC e Ravicor:\n${textoLimpo}`
          );
        };
      });
    }

    async function carregarFeed(silencioso = false) {
      if (fState.carregando) return;
      fState.carregando = true;
      if (!silencioso && !fState.itens.length) {
        el.quickPanelBody.innerHTML = `<div class="live-status"><span class="spinner"></span>Carregando feed de alertas...</div>`;
      }
      try {
        const params = new URLSearchParams({
          limite: "50",
          incluir_testes: fState.incluirTestes ? "true" : "false",
        });
        if (fState.origem) params.set("origem", fState.origem);
        if (fState.classificacao) params.set("classificacao", fState.classificacao);
        if (fState.busca) params.set("busca", fState.busca);
        const resp = await fetch(`/api/alertas-feed?${params.toString()}`);
        const d = await resp.json();
        if (!resp.ok || !d.ok) throw new Error(d.detail || "Falha ao carregar feed de alertas.");
        fState.contadores = d.contadores || {};
        fState.itens = d.itens || [];
        fState.ultimoId = d.ultimo_id || 0;
        if (fState.aberto) renderCorpo();
      } catch (err) {
        if (!silencioso && fState.aberto) {
          el.quickPanelBody.innerHTML = `<div class="error-banner">${esc(err.message)}</div>`;
        }
      } finally {
        fState.carregando = false;
      }
    }

    return {
      abrirFeedAlertas() {
        fState.aberto = true;
        renderControles();
        carregarFeed(false);
        agendarTimer();
      },
      fecharFeedAlertas() {
        fState.aberto = false;
        pararTimer();
      },
      renderTelegramHtmlSeguro,
    };
  };
})(window.NocPainel = window.NocPainel || {});
