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
    renderMarkdown,
  };
})(window.NocPainel = window.NocPainel || {});
