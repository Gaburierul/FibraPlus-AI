"use strict";

/* Utilitários puros e renderizador Markdown do Painel NOC. */
(function (ns) {
  function esc(str) {
    return String(str == null ? "" : str)
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function nomeModeloCurto(id) {
    if (!id) return "NVIDIA NOC";
    const low = String(id).toLowerCase();
    if (low.includes("neon")) return "Neon";
    if (low.includes("helium")) return "Helium";
    if (low.includes("hydrogen")) return "Hydrogen";
    if (low.includes("nemotron")) return "NVIDIA NOC";
    if (low.includes("llama-3.3-70b")) return "Llama 3.3 70B";
    if (low.includes("deepseek")) return "DeepSeek";
    if (low.includes("qwen")) return "Qwen";
    if (String(id).includes("/")) return String(id).split("/").pop();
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

  function fmtBytes(bytes) {
    const n = Number(bytes || 0);
    if (n >= 1048576) return `${(n / 1048576).toFixed(1)} MB`;
    if (n >= 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${n} B`;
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

  const ROTULOS_CATEGORIA = {
    backbone: "Backbone",
    ftth: "FTTH",
    cliente: "Cliente",
    borda: "Borda",
    externo: "Externo",
  };

  function rotuloCategoria(cat) {
    return ROTULOS_CATEGORIA[String(cat || "").toLowerCase()] || "";
  }

  function extrairTabelaCsv(tableEl) {
    if (!tableEl) return "";
    const linhas = [];
    tableEl.querySelectorAll("tr").forEach((tr) => {
      const celulas = Array.from(tr.querySelectorAll("th, td")).map((td) => {
        const txt = (td.innerText || td.textContent || "").replace(/\s+/g, " ").trim();
        const escaped = txt.replace(/"/g, '""');
        return /[;"\n\r]/.test(escaped) ? `"${escaped}"` : escaped;
      });
      if (celulas.length) linhas.push(celulas.join(";"));
    });
    return "\uFEFF" + linhas.join("\r\n");
  }

  function gerarResumoOs(markdown) {
    const bruto = String(markdown || "").replace(/\r\n/g, "\n").trim();
    if (!bruto) return "";
    let limpo = bruto
      .replace(/```[\s\S]*?```/g, "")
      .replace(/^\s*\|?[\s:-]+\|[\s|:-]*$/gm, "")
      .replace(/^\s*\|(.+)\|\s*$/gm, (_, row) =>
        "• " + row.split("|").map((c) => c.trim()).filter(Boolean).join(" | ")
      )
      .replace(/^#{1,4}\s+(.+)$/gm, (_, h) => `\n${h.trim().toUpperCase()}:`)
      .replace(/\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/gi, "$1")
      .replace(/\*\*([^*]+)\*\*/g, "$1")
      .replace(/`([^`]+)`/g, "$1")
      .replace(/<br\s*\/?>/gi, " ")
      .replace(/\b\d{3}\.\d{3}\.\d{3}-\d{2}\b/g, "[CPF_OCULTADO]")
      .replace(/\n{3,}/g, "\n\n")
      .trim();

    if (limpo.length > 1400) {
      const rec = limpo.slice(0, 1380);
      const ultQuebra = rec.lastIndexOf("\n");
      limpo = (ultQuebra > 600 ? rec.slice(0, ultQuebra) : rec).trim() + "\n[... resumo truncado ...]";
    }
    return `[Resumo Técnico NOC]\n${limpo}`;
  }

  /* Renderizador Markdown seguro (com escape prévio de HTML e suporte a tabelas) */
  function renderMarkdown(raw) {
    const texto = String(raw || "").replace(/\r\n/g, "\n");
    const codeBlocks = [];
    const semBlocos = texto.replace(/```([a-zA-Z0-9_-]*)\n([\s\S]*?)```/g, (_, lang, code) => {
      const idx = codeBlocks.length;
      const rotuloLang = esc((lang || "código").trim());
      codeBlocks.push(
        `<div class="code-block-wrap">` +
          `<div class="code-block-head"><span class="code-lang">${rotuloLang}</span>` +
          `<button class="code-copy-btn" type="button">Copiar</button></div>` +
          `<pre><code>${esc(code.replace(/\n$/, ""))}</code></pre>` +
        `</div>`
      );
      return `\u0000CODEBLOCK_${idx}\u0000`;
    });

    function inline(s) {
      const codeSpans = [];
      const comMarcadores = String(s == null ? "" : s).replace(/`([^`]+)`/g, (_, code) => {
        const idx = codeSpans.length;
        codeSpans.push(`<code>${esc(code)}</code>`);
        return `\u0000ICODE_${idx}\u0000`;
      });
      let out = esc(comMarcadores);
      // Converte <br> / <br/> (comum em células de tabela Markdown) em quebra real sem abrir XSS
      out = out.replace(/&lt;br\s*\/?&gt;/gi, "<br />");
      // Links Markdown [texto](https://...) com validação estrita de protocolo
      out = out.replace(/\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/gi, (_, label, href) => {
        const hrefLimpo = href.replace(/&amp;/g, "&");
        return `<a class="tg-link" href="${esc(hrefLimpo)}" target="_blank" rel="noopener noreferrer">${label}</a>`;
      });
      out = out.replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>");
      out = out.replace(/(^|[\s(>])\*([^*\n]+)\*(?=[\s).,;:<]|$)/g, "$1<em>$2</em>");
      out = out.replace(/\u0000ICODE_(\d+)\u0000/g, (_, idx) => codeSpans[Number(idx)] || "");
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
        html.push(
          `<div class="table-wrap">` +
            `<div class="table-toolbar">` +
              `<span class="table-toolbar-meta">${rows.length} ${rows.length === 1 ? "linha" : "linhas"}</span>` +
              `<button class="table-csv-btn" type="button" title="Exportar esta tabela em CSV (Excel)">Baixar CSV</button>` +
            `</div>` +
            `<table class="noc-table"><thead><tr>${th}</tr></thead><tbody>${trs}</tbody></table>` +
          `</div>`
        );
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


  /* Mini-gráficos SVG inline (0 dependências externas, 100% compatível com CSP) */
  function renderLineChartSvg(pontos, opts = {}) {
    const lista = Array.isArray(pontos)
      ? pontos.filter((p) => p && Number.isFinite(Number(p.v)))
      : [];
    if (lista.length < 2) return "";
    const titulo = opts.titulo || "Série temporal";
    const unidade = opts.unidade || "";
    const cor = opts.cor || "var(--primary)";
    const W = 420;
    const H = Number(opts.altura || 96);
    const padL = 8;
    const padR = 8;
    const padT = 10;
    const padB = 18;
    const vals = lista.map((p) => Number(p.v));
    const minVal = opts.valorMin != null ? Number(opts.valorMin) : Math.min(...vals);
    const maxVal = opts.valorMax != null ? Number(opts.valorMax) : Math.max(...vals);
    const span = maxVal - minVal || 1;
    const avg = vals.reduce((acc, v) => acc + v, 0) / vals.length;

    const coords = lista.map((p, i) => {
      const x = padL + (i / (lista.length - 1)) * (W - padL - padR);
      const y = padT + (1 - (Number(p.v) - minVal) / span) * (H - padT - padB);
      return { x: Number(x.toFixed(1)), y: Number(y.toFixed(1)), t: String(p.t || ""), v: Number(p.v) };
    });
    const linePts = coords.map((c) => `${c.x},${c.y}`).join(" ");
    const baseY = H - padB;
    const areaPts = `${coords[0].x},${baseY} ${linePts} ${coords[coords.length - 1].x},${baseY}`;
    const firstT = esc(coords[0].t || "");
    const midT = esc(coords[Math.floor(coords.length / 2)].t || "");
    const lastT = esc(coords[coords.length - 1].t || "");
    const lastPt = coords[coords.length - 1];

    return `
      <div class="svg-chart-card">
        <div class="svg-chart-head">
          <span class="svg-chart-title">${esc(titulo)}</span>
          <span class="svg-chart-stats">mín ${esc(minVal.toFixed(1))}${esc(unidade)} · méd ${esc(avg.toFixed(1))}${esc(unidade)} · máx ${esc(maxVal.toFixed(1))}${esc(unidade)}</span>
        </div>
        <svg class="svg-chart-canvas" viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(titulo)}">
          <line x1="${padL}" y1="${baseY}" x2="${W - padR}" y2="${baseY}" stroke="var(--border)" stroke-width="1" />
          <polygon points="${areaPts}" fill="${esc(cor)}" fill-opacity="0.14" />
          <polyline points="${linePts}" fill="none" stroke="${esc(cor)}" stroke-width="2" stroke-linejoin="round" stroke-linecap="round" />
          <circle cx="${lastPt.x}" cy="${lastPt.y}" r="3.2" fill="${esc(cor)}">
            <title>${esc(lastPt.t)}: ${esc(lastPt.v)}${esc(unidade)}</title>
          </circle>
          <text x="${padL}" y="${H - 4}" class="svg-chart-axis">${firstT}</text>
          <text x="${W / 2}" y="${H - 4}" text-anchor="middle" class="svg-chart-axis">${midT}</text>
          <text x="${W - padR}" y="${H - 4}" text-anchor="end" class="svg-chart-axis">${lastT}</text>
        </svg>
      </div>`;
  }

  function renderBarChartSvg(itens, opts = {}) {
    const lista = Array.isArray(itens) ? itens.filter((it) => it && Number.isFinite(Number(it.v))) : [];
    if (!lista.length) return "";
    const titulo = opts.titulo || "Evolução diária";
    const subtitulo = opts.subtitulo || "";
    const cor = opts.cor || "var(--primary)";
    const W = 520;
    const H = Number(opts.altura || 110);
    const padL = 8;
    const padR = 8;
    const padT = 12;
    const padB = 20;
    const maxVal = Math.max(0.01, ...lista.map((it) => Number(it.v)));
    const slotW = (W - padL - padR) / lista.length;
    const barW = Math.max(6, Math.min(28, slotW * 0.68));
    const baseY = H - padB;

    const bars = lista
      .map((it, idx) => {
        const val = Number(it.v);
        const hBar = Math.max(val > 0 ? 3 : 1, (val / maxVal) * (H - padT - padB));
        const x = padL + idx * slotW + (slotW - barW) / 2;
        const y = baseY - hBar;
        const tip = esc(it.tip || `${it.label}: ${val}`);
        const mostrarEixo = lista.length <= 8 || idx === 0 || idx === lista.length - 1 || idx % 3 === 0;
        const label = mostrarEixo
          ? `<text x="${(x + barW / 2).toFixed(1)}" y="${H - 5}" text-anchor="middle" class="svg-chart-axis">${esc(it.label || "")}</text>`
          : "";
        return `
          <rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${barW.toFixed(1)}" height="${hBar.toFixed(1)}" rx="3" fill="${esc(cor)}" fill-opacity="${val > 0 ? "0.86" : "0.22"}">
            <title>${tip}</title>
          </rect>${label}`;
      })
      .join("");

    return `
      <div class="svg-chart-card">
        <div class="svg-chart-head">
          <span class="svg-chart-title">${esc(titulo)}</span>
          <span class="svg-chart-stats">${esc(subtitulo)}</span>
        </div>
        <svg class="svg-chart-canvas" viewBox="0 0 ${W} ${H}" role="img" aria-label="${esc(titulo)}">
          <line x1="${padL}" y1="${baseY}" x2="${W - padR}" y2="${baseY}" stroke="var(--border)" stroke-width="1" />
          ${bars}
        </svg>
      </div>`;
  }

  function renderSegmentedBarSvg(segmentos, opts = {}) {
    const validos = (Array.isArray(segmentos) ? segmentos : []).filter((s) => s && Number(s.valor) > 0);
    const total = validos.reduce((acc, s) => acc + Number(s.valor), 0);
    if (!validos.length || total <= 0) return "";
    const titulo = opts.titulo || "Distribuição";
    let x = 0;
    const W = 400;
    const rects = validos
      .map((s) => {
        const pct = (Number(s.valor) / total) * 100;
        const w = (Number(s.valor) / total) * W;
        const out = `<rect x="${x.toFixed(1)}" y="0" width="${Math.max(2, w).toFixed(1)}" height="12" fill="${esc(s.cor || "var(--primary)")}"><title>${esc(s.label)}: ${pct.toFixed(1)}%</title></rect>`;
        x += w;
        return out;
      })
      .join("");
    const legenda = validos
      .map((s) => {
        const pct = ((Number(s.valor) / total) * 100).toFixed(1);
        return `<span class="seg-legend-item"><span class="seg-dot" style="background:${esc(s.cor || "var(--primary)")};"></span>${esc(s.label)} <strong>${pct}%</strong></span>`;
      })
      .join("");
    return `
      <div class="seg-bar-wrap">
        <div class="seg-bar-head"><span>${esc(titulo)}</span></div>
        <svg class="seg-bar-svg" viewBox="0 0 ${W} 12" preserveAspectRatio="none" role="img" aria-label="${esc(titulo)}">
          ${rects}
        </svg>
        <div class="seg-legend">${legenda}</div>
      </div>`;
  }

  ns.utils = {
    esc,
    nomeModeloCurto,
    fmtBrl,
    fmtDataCurta,
    fmtBytes,
    slugArquivo,
    rotuloCategoria,
    extrairTabelaCsv,
    gerarResumoOs,
    renderLineChartSvg,
    renderBarChartSvg,
    renderSegmentedBarSvg,
    renderMarkdown,
  };
})(window.NocPainel = window.NocPainel || {});
