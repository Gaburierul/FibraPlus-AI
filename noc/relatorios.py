"""
Geração, listagem, leitura e exportação (Markdown / HTML para PDF) de
Relatórios de Plantão do NOC — 100% determinístico (zero tokens de IA).

Janelas padrão (fuso configurado em ``noc.consulta``):
- Plantão Noturno: 18:00 do dia anterior até 07:59:59 da data de referência.
- Plantão Diurno:  08:00 até 17:59:59 da data de referência.
"""
from __future__ import annotations

import html
import re
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from noc.branding import monograma_marca, nome_marca
from noc.consulta import (
    ESCOPOS,
    FUSO,
    Resumo,
    agrupar,
    buscar_historico,
    filtrar,
    formatar_markdown,
)
from noc.parser import normalizar

RAIZ = Path(__file__).resolve().parent.parent
PASTA_RELATORIOS_PADRAO = RAIZ / "docs" / "relatorios"

PLANTOES: dict[str, tuple[int, int, int, int]] = {
    # tipo: (hora_inicio, delta_dias_inicio, hora_fim, delta_dias_fim)
    "noturno": (18, -1, 8, 0),
    "diurno": (8, 0, 18, 0),
}

_NOME_ARQUIVO_RE = re.compile(r"^[A-Za-z0-9._-]+\.md$")
_STAMP_ARQUIVO_RE = re.compile(r"(\d{8})_(\d{4})")
_DATE_DASH_RE = re.compile(r"(\d{4})-(\d{2})-(\d{2})")


def _slug(texto: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", normalizar(texto)).strip("_")[:60] or "relatorio"


def calcular_janela_plantao(
    tipo: str,
    data_ref: str | None = None,
    *,
    agora: datetime | None = None,
) -> tuple[datetime, datetime, str]:
    """Calcula ``(inicio, fim, titulo_base)`` do plantão no fuso America/Campo_Grande."""
    tipo_limpo = (tipo or "").strip().lower()
    if tipo_limpo not in PLANTOES:
        raise ValueError("Tipo de plantão inválido; use 'noturno' ou 'diurno'.")

    ref_agora = agora if agora is not None else datetime.now(FUSO)
    if ref_agora.tzinfo is None:
        ref_agora = ref_agora.replace(tzinfo=FUSO)

    if data_ref and data_ref.strip():
        bruto = data_ref.strip()
        base = None
        for fmt in ("%Y-%m-%d", "%d/%m/%Y"):
            try:
                base = datetime.strptime(bruto, fmt).replace(tzinfo=FUSO)
                break
            except ValueError:
                continue
        if base is None:
            raise ValueError(f"Data inválida: {bruto!r}. Use o formato AAAA-MM-DD.")
    else:
        base = ref_agora

    h_ini, d_ini, h_fim, d_fim = PLANTOES[tipo_limpo]
    dia = base.replace(hour=0, minute=0, second=0, microsecond=0)
    inicio = dia + timedelta(days=d_ini, hours=h_ini)
    fim_teorico = dia + timedelta(days=d_fim, hours=h_fim) - timedelta(seconds=1)

    if inicio > ref_agora:
        raise ValueError(
            f"O plantão {tipo_limpo} de {base:%d/%m/%Y} ainda não iniciou "
            f"(início previsto em {inicio:%d/%m/%Y %H:%M})."
        )

    fim = min(fim_teorico, ref_agora)
    titulo = f"Plantão {tipo_limpo}"
    return inicio, fim, titulo


def validar_caminho_relatorio(nome_arquivo: str, pasta: Path | None = None) -> Path:
    """Valida o nome do arquivo contra path traversal e garante extensão .md."""
    base = (pasta or PASTA_RELATORIOS_PADRAO).resolve()
    nome = (nome_arquivo or "").strip()
    if not nome or not _NOME_ARQUIVO_RE.match(nome) or ".." in nome:
        raise ValueError("Nome de arquivo de relatório inválido.")
    destino = (base / nome).resolve()
    if destino.parent != base:
        raise ValueError("Caminho de relatório fora do diretório permitido.")
    return destino


def _inferir_tipo(nome: str, titulo: str) -> str:
    txt = normalizar(f"{nome} {titulo}")
    if "noturno" in txt:
        return "noturno"
    if "diurno" in txt:
        return "diurno"
    return "outro"


def _chave_ordenacao_arquivo(nome: str, mtime: float) -> tuple[str, float]:
    m1 = _STAMP_ARQUIVO_RE.search(nome)
    if m1:
        return (f"{m1.group(1)}{m1.group(2)}", mtime)
    m2 = _DATE_DASH_RE.search(nome)
    if m2:
        return (f"{m2.group(1)}{m2.group(2)}{m2.group(3)}2359", mtime)
    return ("000000000000", mtime)


def extrair_metadados_markdown(arquivo: Path) -> dict[str, Any]:
    """Lê apenas o cabeçalho inicial (até 2 KB) de um relatório .md para listagem rápida."""
    st = arquivo.stat()
    with arquivo.open("rb") as f:
        cabecalho = f.read(2048).decode("utf-8", errors="replace")

    titulo = arquivo.stem
    periodo = ""
    eventos: int | None = None
    ativos: int | None = None

    for linha in cabecalho.splitlines()[:25]:
        s = linha.strip()
        if s.startswith("# ") and titulo == arquivo.stem:
            titulo = s[2:].strip()
        elif "**Período:**" in s:
            periodo = s.split("**Período:**", 1)[1].strip()
        elif "**Eventos analisados:**" in s:
            m = re.search(r"\d+", s.split("**Eventos analisados:**", 1)[1])
            if m:
                eventos = int(m.group(0))
        elif "**Problemas ativos no fim:**" in s:
            m = re.search(r"\d+", s.split("**Problemas ativos no fim:**", 1)[1])
            if m:
                ativos = int(m.group(0))

    mod_dt = datetime.fromtimestamp(st.st_mtime, FUSO)
    return {
        "arquivo": arquivo.name,
        "titulo": titulo,
        "tipo": _inferir_tipo(arquivo.name, titulo),
        "periodo": periodo,
        "eventos": eventos,
        "ativos": ativos,
        "tamanho_bytes": st.st_size,
        "modificado_em": mod_dt.isoformat(timespec="seconds"),
        "modificado_fmt": mod_dt.strftime("%d/%m/%Y %H:%M"),
    }


def listar_relatorios(pasta: Path | None = None, limite: int = 80) -> list[dict[str, Any]]:
    """Lista relatórios .md existentes em ``docs/relatorios/`` do mais recente ao mais antigo."""
    base = pasta or PASTA_RELATORIOS_PADRAO
    if not base.exists():
        return []
    arquivos = [p for p in base.iterdir() if p.is_file() and p.suffix.lower() == ".md"]
    itens: list[tuple[tuple[str, float], dict[str, Any]]] = []
    for arq in arquivos:
        try:
            meta = extrair_metadados_markdown(arq)
            chave = _chave_ordenacao_arquivo(arq.name, arq.stat().st_mtime)
            itens.append((chave, meta))
        except OSError:
            continue
    itens.sort(key=lambda pair: pair[0], reverse=True)
    return [meta for _, meta in itens[: max(1, min(limite, 200))]]


def ler_relatorio(nome_arquivo: str, pasta: Path | None = None) -> dict[str, Any]:
    """Lê metadados e conteúdo Markdown completo de um relatório existente."""
    caminho = validar_caminho_relatorio(nome_arquivo, pasta)
    if not caminho.exists():
        raise FileNotFoundError(f"Relatório não encontrado: {nome_arquivo}")
    meta = extrair_metadados_markdown(caminho)
    meta["conteudo_md"] = caminho.read_text(encoding="utf-8", errors="replace")
    return meta


def excluir_relatorio(nome_arquivo: str, pasta: Path | None = None) -> bool:
    """Exclui um relatório .md específico dentro de ``docs/relatorios/``."""
    caminho = validar_caminho_relatorio(nome_arquivo, pasta)
    if not caminho.exists():
        return False
    caminho.unlink()
    return True


def gerar_relatorio_plantao(
    *,
    tipo: str,
    data_ref: str | None = None,
    escopo: str = "infra",
    severidade_min: int = 2,
    termos: list[str] | None = None,
    pasta: Path | None = None,
    zabbix_client: Any = None,
    agora: datetime | None = None,
) -> dict[str, Any]:
    """Consulta o histórico do Zabbix para o plantão escolhido e salva o relatório .md (0 IA)."""
    escopo_limpo = (escopo or "infra").strip().lower()
    if escopo_limpo not in ESCOPOS:
        raise ValueError("Escopo inválido; use 'infra', 'todos' ou 'clientes'.")
    sev_min = max(0, min(int(severidade_min), 5))
    termos_lista = [str(t).strip() for t in (termos or []) if str(t).strip()]

    inicio, fim, titulo_base = calcular_janela_plantao(tipo, data_ref, agora=agora)

    extras: list[str] = []
    if termos_lista:
        extras.append("“" + " ".join(termos_lista) + "”")
    if escopo_limpo != "todos":
        extras.append(f"({escopo_limpo})")
    titulo = f"{titulo_base} — {' '.join(extras)}" if extras else titulo_base

    criado_aqui = zabbix_client is None
    if criado_aqui:
        from clients.zabbix import ZabbixClient
        zabbix_client = ZabbixClient()

    try:
        eventos, avisos = buscar_historico(
            zabbix_client,
            int(inicio.timestamp()),
            int(fim.timestamp()),
            severidade_min=sev_min,
        )
    finally:
        if criado_aqui and hasattr(zabbix_client, "close"):
            zabbix_client.close()

    selecionados = filtrar(eventos, termos_lista, [], escopo_limpo)
    grupos = agrupar(selecionados)
    resumo = Resumo(
        titulo=titulo,
        inicio=inicio,
        fim=fim,
        grupos=grupos,
        total_eventos=len(selecionados),
        avisos=avisos,
    )
    conteudo_md = formatar_markdown(resumo)

    base = pasta or PASTA_RELATORIOS_PADRAO
    base.mkdir(parents=True, exist_ok=True)
    sufixo_escopo = "" if escopo_limpo == "todos" else f"_{escopo_limpo}"
    sufixo_termos = f"_{_slug('_'.join(termos_lista))[:24]}" if termos_lista else ""
    nome_base = _slug(f"plantao_{tipo}_{fim:%Y%m%d_%H%M}{sufixo_escopo}{sufixo_termos}")
    destino = base / f"{nome_base}.md"
    destino.write_text(conteudo_md, encoding="utf-8")

    meta = extrair_metadados_markdown(destino)
    meta.update({
        "ok": True,
        "conteudo_md": conteudo_md,
        "estatisticas": {
            "eventos_lidos": len(eventos),
            "eventos_filtrados": len(selecionados),
            "total_grupos": len(grupos),
            "ativos": len(resumo.ativos),
            "flapping": len(resumo.flapping),
            "infra": sum(1 for g in grupos if not g.eh_cliente),
            "clientes": sum(1 for g in grupos if g.eh_cliente),
            "escopo": escopo_limpo,
            "severidade_min": sev_min,
        },
        "avisos": avisos,
    })
    return meta


# ---------------------------------------------------------------------------
# Renderização HTML limpa para impressão / Salvar como PDF no navegador
# ---------------------------------------------------------------------------

def _inline_md_html(texto: str) -> str:
    out = html.escape(texto)
    out = re.sub(r"`([^`]+)`", r"<code>\1</code>", out)
    out = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", out)
    out = re.sub(r"(^|[\s(])\*([^*\n]+)\*(?=[\s).,;:]|$)", r"\1<em>\2</em>", out)
    return out


def _markdown_para_html_impressao(raw_md: str) -> str:
    """Converte o Markdown do relatório de plantão para HTML seguro e pronto para PDF A4."""
    lines = raw_md.replace("\r\n", "\n").split("\n")
    out: list[str] = []
    i = 0
    n = len(lines)

    while i < n:
        line = lines[i]
        trim = line.strip()
        if not trim:
            i += 1
            continue

        if re.match(r"^(?:-{3,}|\*{3,}|_{3,})$", trim):
            out.append("<hr />")
            i += 1
            continue

        hm = re.match(r"^(#{1,4})\s+(.+)$", trim)
        if hm:
            lvl = len(hm.group(1))
            out.append(f"<h{lvl}>{_inline_md_html(hm.group(2))}</h{lvl}>")
            i += 1
            continue

        if "|" in trim and i + 1 < n and re.match(r"^\s*\|?[\s:-]+\|[\s|:-]*$", lines[i + 1]):
            def _parse_row(row: str) -> list[str]:
                # Suporta pipes escapados (\|) dentro das células
                sentinel = "\u0000PIPE\u0000"
                safe = row.strip().replace(r"\|", sentinel).strip("|")
                return [c.replace(sentinel, "|").strip() for c in safe.split("|")]

            headers = _parse_row(line)
            i += 2
            rows = []
            while i < n and "|" in lines[i].strip() and not lines[i].strip().startswith("#"):
                rows.append(_parse_row(lines[i]))
                i += 1
            th = "".join(f"<th>{_inline_md_html(h)}</th>" for h in headers)
            trs = "".join(
                "<tr>"
                + "".join(
                    f"<td>{_inline_md_html(r[ci] if ci < len(r) else '')}</td>"
                    for ci in range(len(headers))
                )
                + "</tr>"
                for r in rows
            )
            out.append(
                f'<table><thead><tr>{th}</tr></thead><tbody>{trs}</tbody></table>'
            )
            continue

        if trim.startswith(">"):
            q_lines = []
            while i < n and lines[i].strip().startswith(">"):
                q_lines.append(_inline_md_html(lines[i].strip().lstrip(">").strip()))
                i += 1
            out.append(f"<blockquote>{'<br />'.join(q_lines)}</blockquote>")
            continue

        if re.match(r"^[-*•]\s+", trim):
            items = []
            while i < n and re.match(r"^\s*[-*•]\s+", lines[i]):
                item_txt = re.sub(r"^[-*•]\s+", "", lines[i].strip())
                items.append(f"<li>{_inline_md_html(item_txt)}</li>")
                i += 1
            out.append(f"<ul>{''.join(items)}</ul>")
            continue

        p_lines = []
        while (
            i < n
            and lines[i].strip()
            and not re.match(r"^(#{1,4})\s+", lines[i].strip())
            and not re.match(r"^[-*•]\s+", lines[i].strip())
            and not lines[i].strip().startswith(">")
        ):
            p_lines.append(_inline_md_html(lines[i].strip()))
            i += 1
        out.append(f"<p>{'<br />'.join(p_lines)}</p>")

    return "\n".join(out)


def renderizar_html_impressao(relatorio: dict[str, Any], auto_print: bool = False) -> str:
    """Gera documento HTML corporativo limpo (A4) para visualizar e salvar como PDF."""
    marca = html.escape(nome_marca())
    sigla = html.escape(monograma_marca())
    titulo = html.escape(str(relatorio.get("titulo") or "Relatório de Plantão"))
    arquivo = html.escape(str(relatorio.get("arquivo") or ""))
    gerado_em = datetime.now(FUSO).strftime("%d/%m/%Y %H:%M")
    corpo_html = _markdown_para_html_impressao(str(relatorio.get("conteudo_md") or ""))
    auto_attr = ' data-auto-print="1"' if auto_print else ""

    return f"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>{titulo} — {marca}</title>
  <link rel="icon" type="image/svg+xml" href="/api/brand/favicon.svg" />
  <style>
    @page {{ size: A4; margin: 14mm 12mm; }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      padding: 24px;
      font-family: "Inter", -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      color: #0f172a;
      background: #f1f5f9;
      font-size: 12.5px;
      line-height: 1.5;
    }}
    .toolbar {{
      max-width: 980px;
      margin: 0 auto 14px;
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      background: #0a1428;
      color: #f8fafc;
      padding: 10px 16px;
      border-radius: 8px;
    }}
    .toolbar-info {{ font-size: 12.5px; opacity: 0.9; }}
    .toolbar-actions {{ display: flex; gap: 8px; }}
    .btn {{
      border: 1px solid rgba(255,255,255,0.2);
      background: #06bcf9;
      color: #061428;
      font-weight: 700;
      font-size: 12.5px;
      padding: 7px 14px;
      border-radius: 6px;
      cursor: pointer;
      text-decoration: none;
    }}
    .btn-ghost {{
      background: transparent;
      color: #e2e8f0;
    }}
    .sheet {{
      max-width: 980px;
      margin: 0 auto;
      background: #ffffff;
      padding: 28px 32px;
      border-radius: 10px;
      box-shadow: 0 4px 20px rgba(10, 20, 40, 0.08);
    }}
    .brand-bar {{
      display: flex;
      align-items: center;
      justify-content: space-between;
      border-bottom: 2px solid #0a1428;
      padding-bottom: 12px;
      margin-bottom: 18px;
    }}
    .brand-left {{ display: flex; align-items: center; gap: 10px; }}
    .brand-title {{ font-size: 15px; font-weight: 700; color: #0a1428; letter-spacing: -0.01em; }}
    .brand-sub {{ font-size: 11px; color: #64748b; }}
    .brand-meta {{ text-align: right; font-size: 11px; color: #475569; }}
    h1 {{ font-size: 20px; margin: 0 0 10px; color: #0a1428; }}
    h2 {{
      font-size: 14.5px;
      margin: 20px 0 8px;
      padding-bottom: 4px;
      border-bottom: 1px solid #cbd5e1;
      color: #0a1428;
      break-after: avoid;
    }}
    h3 {{ font-size: 13px; margin: 14px 0 6px; color: #1e293b; break-after: avoid; }}
    ul {{ margin: 6px 0 12px; padding-left: 18px; }}
    li {{ margin: 2px 0; }}
    blockquote {{
      margin: 10px 0;
      padding: 8px 12px;
      border-left: 3px solid #f59e0b;
      background: #fffbeb;
      color: #78350f;
      font-size: 12px;
    }}
    code {{
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 11px;
      background: #f1f5f9;
      padding: 1px 4px;
      border-radius: 3px;
    }}
    table {{
      width: 100%;
      border-collapse: collapse;
      margin: 8px 0 14px;
      font-size: 11px;
      table-layout: auto;
    }}
    thead {{ display: table-header-group; }}
    tr {{ break-inside: avoid; }}
    th, td {{
      border: 1px solid #cbd5e1;
      padding: 5px 7px;
      text-align: left;
      vertical-align: top;
      word-break: break-word;
    }}
    th {{
      background: #f1f5f9;
      color: #0f172a;
      font-weight: 700;
      white-space: nowrap;
    }}
    tbody tr:nth-child(even) {{ background: #f8fafc; }}
    hr {{ border: none; border-top: 1px solid #cbd5e1; margin: 14px 0; }}
    @media print {{
      body {{ background: #ffffff; padding: 0; font-size: 10.5px; }}
      .toolbar {{ display: none !important; }}
      .sheet {{ box-shadow: none; padding: 0; max-width: none; border-radius: 0; }}
      table {{ font-size: 9.5px; }}
      th, td {{ padding: 4px 5px; }}
    }}
  </style>
</head>
<body{auto_attr}>
  <div class="toolbar">
    <div class="toolbar-info">{marca} · Visualização de impressão / PDF (<code>{arquivo}</code>)</div>
    <div class="toolbar-actions">
      <a class="btn btn-ghost" href="/api/relatorios/{arquivo}/download">Baixar .md</a>
      <button class="btn" id="btn-print-report" type="button">Salvar como PDF / Imprimir</button>
    </div>
  </div>
  <main class="sheet">
    <header class="brand-bar">
      <div class="brand-left">
        <svg width="28" height="28" viewBox="0 0 32 32" aria-hidden="true">
          <rect width="32" height="32" rx="7" fill="#0a1428" />
          <text x="14.5" y="21.5" text-anchor="middle" fill="#ffffff" font-family="Inter,Segoe UI,Arial,sans-serif" font-size="14" font-weight="800" letter-spacing="-0.6">{sigla}</text>
          <circle cx="25.8" cy="22.4" r="2.6" fill="#06bcf9" />
        </svg>
        <div>
          <div class="brand-title">{marca} — Relatório de Plantão</div>
          <div class="brand-sub">Passagem de Turno · Operação &amp; Infraestrutura (Zabbix)</div>
        </div>
      </div>
      <div class="brand-meta">
        <div>Arquivo: <code>{arquivo}</code></div>
        <div>Exportado em: {gerado_em}</div>
      </div>
    </header>
    {corpo_html}
  </main>
  <script src="/static/print_init.js"></script>
</body>
</html>
"""
