"""
Formatação visual escaneável em HTML nativo da Bot API do Telegram.

Princípios:
- Usa apenas tags suportadas pelo Telegram (``<b>``, ``<i>``, ``<code>``,
  ``<blockquote>``, ``<blockquote expandable>``) com escape rigoroso via ``html.escape``.
- Hierarquia imediata na 1ª linha: ícone consistente de severidade + rótulo + categoria
  + hashtag clicável ``#ALT_XXXX``.
- Dados técnicos (equipamento, IP, interface/PON, horários) em ``<code>`` para cópia com 1 toque.
- Em lotes com múltiplos alertas (janela de debounce de 45s), preserva os grupos de
  correlação temporal (``Incidente``) em uma única mensagem consolidada, com cada
  ocorrência exibindo seu próprio ``#ALT_XXXX``.
"""
from __future__ import annotations

import html
import re
from datetime import datetime
from typing import Any, Optional

from noc.correlator import ORDEM_CLASSIFICACAO, Correlacao, Incidente, Ocorrencia

LIMITE_MENSAGEM_HTML = 3700
MAX_OCORRENCIAS_HTML = 20

EMOJI_CLASSIFICACAO = {
    "CRITICO": "🔴",
    "ALERTA": "🟠",
    "INFORMATIVO": "🔵",
    "NORMALIZADO": "🟢",
}
ROTULO_CLASSIFICACAO = {
    "CRITICO": "CRÍTICO",
    "ALERTA": "ALERTA",
    "INFORMATIVO": "INFORMATIVO",
    "NORMALIZADO": "NORMALIZADO",
}
EMOJI_ESTADO = {
    "ATIVO": "🔴",
    "OSCILANDO": "🟡",
    "RESOLVIDO": "🟢",
}
ROTULO_CATEGORIA = {
    "DISPONIBILIDADE": "INFRA",
    "LINK": "LINK",
    "BGP": "BGP",
    "OSPF": "OSPF",
    "ONU_PON": "ONU/PON",
    "OPTICO": "ÓPTICO",
    "CONGESTIONAMENTO": "BANDA/ERROS",
    "PPPOE/BNG": "PPPOE/BNG",
    "HARDWARE": "HARDWARE",
    "COLETA/SNMP": "COLETA",
    "CLIENTE": "CLIENTE",
    "OUTROS": "EVENTO",
}

_INTERFACE_RE = re.compile(
    r"(?:Interface\s+)?("
    r"(?:X?GigabitEthernet|100GE|40GE|25GE|10GE|GE|Eth-Trunk|Vlanif|ten-gigabit-ethernet|"
    r"gpon[-_]olt|epon[-_]olt|gpon|pon|port)[A-Za-z0-9_./:-]*(?:\([^)\n]{1,50}\))?"
    r")",
    re.IGNORECASE,
)


def _esc(texto: object, limite: int = 240) -> str:
    limpo = re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]+", " ", str(texto or ""))
    limpo = " ".join(limpo.split())
    if len(limpo) > limite:
        limpo = limpo[: limite - 1].rstrip() + "…"
    return html.escape(limpo, quote=False)


def _extrair_interface_ou_pon(ocorrencia: Ocorrencia) -> str:
    tags = ocorrencia.tags or {}
    for chave in ("pon", "interface", "ifname", "port", "item_chave"):
        val = str(tags.get(chave) or "").strip()
        if val and len(val) <= 80:
            return val
    m = _INTERFACE_RE.search(ocorrencia.problema or "")
    return m.group(1).strip() if m else ""


def _tag_id(codigo: str, *, incluir_id: bool) -> str:
    if not incluir_id or not codigo:
        return ""
    limpo = re.sub(r"[^A-Za-z0-9_]", "_", codigo.strip().lstrip("#")).upper()
    return f"#{limpo}" if limpo else ""


def _classificacao_lote(correlacao: Correlacao) -> str:
    ativos = [inc.classificacao for inc in correlacao.incidentes if inc.ativos]
    if not ativos:
        return "NORMALIZADO"
    return min(ativos, key=lambda c: ORDEM_CLASSIFICACAO[c])


def _duracao_ocorrencia(o: Ocorrencia) -> str:
    informadas = [str(d).strip() for d in (o.duracoes or []) if str(d).strip()]
    if len(informadas) == 1:
        return informadas[0]
    if informadas:
        exib = ", ".join(informadas[:3])
        return exib + (f" (+{len(informadas) - 3})" if len(informadas) > 3 else "")
    if o.estado == "RESOLVIDO" and o.inicio and o.ultima_resolucao:
        seg = max(0, int((o.ultima_resolucao - o.inicio).total_seconds()))
        horas, resto = divmod(seg, 3600)
        minutos, segs = divmod(resto, 60)
        partes = []
        if horas:
            partes.append(f"{horas}h")
        if minutos or horas:
            partes.append(f"{minutos}m")
        partes.append(f"{segs}s")
        return " ".join(partes)
    return ""


def _bloco_ia_html(analise: Optional[Any], motivo: str) -> str:
    if analise and getattr(analise, "causa_raiz_provavel", "") and getattr(analise, "evidencias", None):
        causa = analise.causa_raiz_provavel.strip()
        if not causa.lower().startswith("inconclusiv"):
            conf = _esc(getattr(analise, "confianca", "baixa"), 20)
            return (
                f"<blockquote expandable><b>💡 Hipótese IA (confiança: {conf} · não confirmada)</b>\n"
                f"{_esc(causa, 320)}</blockquote>"
            )
    elif motivo:
        return f"<i>IA indisponível ({_esc(motivo, 100)}); resumo determinístico.</i>"
    return ""


def _bloco_enriquecimento_html(correlacao: Correlacao) -> str:
    linhas_enr: list[str] = []
    if correlacao.clientes_filtrados:
        rot = "alerta de cliente omitido" if correlacao.clientes_filtrados == 1 else "alertas de clientes omitidos"
        linhas_enr.append(f"• Clientes: {correlacao.clientes_filtrados} {rot}")
    resumo_ixc = (getattr(correlacao, "resumo_ixc", "") or "").strip()
    if resumo_ixc:
        linhas_enr.append(f"• {_esc(resumo_ixc, 480)}")
    resumo_so = (getattr(correlacao, "resumo_smartolt", "") or "").strip()
    if resumo_so:
        linhas_enr.append(f"• {_esc(resumo_so, 480)}")
    if not linhas_enr:
        return ""
    return "<blockquote><b>Contexto operacional</b>\n" + "\n".join(linhas_enr) + "</blockquote>"


def _formatar_ocorrencia_unica_html(
    correlacao: Correlacao,
    o: Ocorrencia,
    fonte: str,
    analise: Optional[Any],
    motivo: str,
    *,
    incluir_id: bool,
) -> str:
    eh_res = o.estado == "RESOLVIDO"
    eh_osc = o.estado == "OSCILANDO"
    if eh_res:
        icone, rot_cls = "🟢", "NORMALIZADO"
    elif eh_osc:
        icone, rot_cls = "🟡", f"OSCILANDO · {ROTULO_CLASSIFICACAO.get(o.classificacao, 'ALERTA')}"
    else:
        icone = EMOJI_CLASSIFICACAO.get(o.classificacao, "🟠")
        rot_cls = ROTULO_CLASSIFICACAO.get(o.classificacao, "ALERTA")

    cat_rot = ROTULO_CATEGORIA.get(o.categoria, o.categoria or "EVENTO")
    id_tag = _tag_id(o.codigo_alerta, incluir_id=incluir_id)
    suf_id = f"  {id_tag}" if id_tag else ""

    sub_partes = [f"Origem: {_esc(fonte, 40)}"]
    if o.peso:
        sub_partes.append(f"Tag: {_esc(o.peso[1], 40)}")
    elif o.site and o.site not in {"?", "DESCONHECIDO"}:
        sub_partes.append(f"Site: {_esc(o.site, 40)}")
    if eh_res and o.reply_to_message_id:
        sub_partes.append("Encerramento vinculado")

    linhas: list[str] = [
        f"{icone} <b>{rot_cls} · {_esc(cat_rot, 30)}</b>{suf_id}",
        f"<i>{' · '.join(sub_partes)}</i>",
        "",
    ]

    rot_equip = "OLT" if (o.funcao or "").upper() == "OLT" or o.categoria == "ONU_PON" else "Equipamento"
    linhas.append(f"<b>{rot_equip}:</b> <code>{_esc(o.equipamento, 100)}</code>")
    if o.ip:
        linhas.append(f"<b>IP:</b> <code>{_esc(o.ip, 60)}</code>")

    iface = _extrair_interface_ou_pon(o)
    if iface:
        rot_if = "PON" if ("pon" in iface.lower() or o.categoria == "ONU_PON") else "Interface"
        linhas.append(f"<b>{rot_if}:</b> <code>{_esc(iface, 80)}</code>")

    evento_txt = _esc(o.problema, 260)
    if eh_res:
        linhas.append(f"<b>Evento:</b> {evento_txt} — <b>restabelecido</b>")
    else:
        linhas.append(f"<b>Evento:</b> {evento_txt}")

    detalhes: list[str] = []
    nivel_valido = o.nivel and o.nivel not in {"Desconhecido", "Not classified"}
    estado_txt = f"{o.estado} ({o.vezes}x no lote)" if o.vezes > 1 else o.estado
    if not eh_res:
        partes_st = []
        if nivel_valido:
            partes_st.append(f"Severidade: <b>{_esc(o.nivel, 30)}</b>")
        partes_st.append(f"Estado: <b>{_esc(estado_txt, 30)}</b>")
        detalhes.append("• " + " · ".join(partes_st))

    if o.inicio:
        detalhes.append(f"• Início: <code>{o.inicio.strftime('%d/%m %H:%M:%S')}</code>")
    if o.ultima_resolucao:
        detalhes.append(f"• Fim: <code>{o.ultima_resolucao.strftime('%d/%m %H:%M:%S')}</code>")
    dur = _duracao_ocorrencia(o)
    if dur:
        detalhes.append(f"• Duração: <b>{_esc(dur, 60)}</b>")

    if detalhes:
        titulo_det = "Linha do tempo" if eh_res else "Detalhes técnicos"
        linhas.append("")
        linhas.append(f"<blockquote><b>{titulo_det}</b>\n" + "\n".join(detalhes) + "</blockquote>")

    irmaos = getattr(o, "irmaos_abertos", None) or []
    if eh_res and irmaos:
        tags_irm = ", ".join(_tag_id(c, incluir_id=True) for c in irmaos[:6] if c)
        suf_irm = f" (+{len(irmaos) - 6})" if len(irmaos) > 6 else ""
        if tags_irm:
            linhas.append(f"<i>ℹ️ Ainda abertos do lote original: {tags_irm}{suf_irm}</i>")

    enr = _bloco_enriquecimento_html(correlacao)
    if enr:
        linhas.append("")
        linhas.append(enr)

    ia_txt = _bloco_ia_html(analise, motivo)
    if ia_txt:
        linhas.append("")
        linhas.append(ia_txt)

    return "\n".join(linhas)


def _formatar_grupo_html(
    inc: Incidente,
    numero: int,
    *,
    hipotese_grupo: Optional[Any] = None,
    incluir_id: bool = True,
) -> tuple[str, list[str]]:
    if inc.inicio:
        horario = inc.inicio.strftime("%d/%m %H:%M:%S")
        if inc.fim and inc.fim != inc.inicio:
            fim_fmt = "%H:%M:%S" if inc.fim.date() == inc.inicio.date() else "%d/%m %H:%M:%S"
            horario += f"–{inc.fim.strftime(fim_fmt)}"
    elif inc.fim:
        horario = f"resolvido às {inc.fim.strftime('%d/%m %H:%M:%S')}"
    else:
        horario = "horário desconhecido"

    locais = ", ".join(
        _esc(site, 50) for site in inc.sites if site and site not in {"?", "DESCONHECIDO"}
    )
    cls = inc.classificacao
    icone = EMOJI_CLASSIFICACAO.get(cls, "🟠")
    rot = ROTULO_CLASSIFICACAO.get(cls, "ALERTA")
    if numero > 0:
        cab = f"{icone} <b>Grupo {numero} · {rot}</b> · <code>{_esc(horario, 40)}</code>"
        if locais:
            cab += f" · <i>{locais}</i>"
    else:
        cab = f"📍 <b>{locais}</b> · <code>{_esc(horario, 40)}</code>" if locais else f"📍 <code>{_esc(horario, 40)}</code>"

    if hipotese_grupo is not None:
        causa = _esc(getattr(hipotese_grupo, "causa_raiz_provavel", ""), 240)
        conf = _esc(getattr(hipotese_grupo, "confianca", "baixa"), 20)
        if causa:
            cab += f"\n<blockquote><b>💡 Hipótese IA ({conf}):</b> {causa}</blockquote>"

    itens: list[str] = []
    ordenadas = sorted(inc.ocorrencias, key=lambda o: (o.inicio or datetime.max, o.equipamento.casefold()))
    for o in ordenadas:
        st_ico = EMOJI_ESTADO.get(o.estado, "⚪")
        id_tag = _tag_id(o.codigo_alerta, incluir_id=incluir_id)
        id_pref = f"{id_tag} " if id_tag else ""
        cat_rot = ROTULO_CATEGORIA.get(o.categoria, o.categoria or "EVENTO")
        ip_txt = f" · <code>{_esc(o.ip, 45)}</code>" if o.ip else ""
        vezes_txt = f" <b>({o.vezes}x)</b>" if o.vezes > 1 else ""
        peso_txt = f" [{_esc(o.peso[1], 30)}]" if o.peso else ""

        meta: list[str] = []
        if o.inicio:
            meta.append(f"início {o.inicio.strftime('%H:%M:%S')}")
        if o.ultima_resolucao:
            meta.append(f"fim {o.ultima_resolucao.strftime('%H:%M:%S')}")
        dur = _duracao_ocorrencia(o)
        if dur:
            meta.append(f"duração {dur}")
        meta_str = f" <i>({_esc(' · '.join(meta), 90)})</i>" if meta else ""

        st_badge = " <b>[NORMALIZADO]</b>" if o.estado == "RESOLVIDO" else (
            " <b>[OSCILANDO]</b>" if o.estado == "OSCILANDO" else ""
        )
        itens.append(
            f"{st_ico} {id_pref}<b>{_esc(cat_rot, 24)}</b>{st_badge} · <code>{_esc(o.equipamento, 90)}</code>{ip_txt}{vezes_txt}{peso_txt}\n"
            f"   {_esc(o.problema, 220)}{meta_str}"
        )
    return cab, itens


def formatar_mensagem_html(
    correlacao: Correlacao,
    analise: Optional[Any] = None,
    motivo: str = "",
    *,
    incluir_id: bool = True,
) -> str:
    """Renderiza o lote correlacionado em HTML limpo e escaneável para a Bot API do Telegram."""
    if not correlacao.incidentes:
        return "🟢 <b>NORMALIZADO</b> — nenhum alerta de infraestrutura no lote analisado."

    origens = sorted(
        {
            origem.strip().upper()
            for o in correlacao.ocorrencias
            for origem in getattr(o, "origens", [])
            if origem.strip()
        }
    )
    fonte = "/".join(origens) if origens else "MONITORAMENTO"
    incidentes = sorted(
        correlacao.incidentes,
        key=lambda inc: (ORDEM_CLASSIFICACAO[inc.classificacao], inc.inicio or datetime.max),
    )
    total_ocorrencias = sum(len(inc.ocorrencias) for inc in incidentes)

    if total_ocorrencias == 1:
        return _formatar_ocorrencia_unica_html(
            correlacao,
            incidentes[0].ocorrencias[0],
            fonte,
            analise,
            motivo,
            incluir_id=incluir_id,
        )

    classificacao = _classificacao_lote(correlacao)
    total_ativos = sum(len(inc.ativos) for inc in incidentes)
    total_resolvidos = max(0, total_ocorrencias - total_ativos)
    num_grupos = len(incidentes)

    if total_ativos == 0:
        contagem = f"{total_resolvidos} alerta(s) normalizado(s)"
    elif total_resolvidos > 0:
        contagem = f"{total_ativos} ativo(s) · {total_resolvidos} normalizado(s) (de {total_ocorrencias} alertas)"
    else:
        contagem = f"{total_ocorrencias} alertas ativos"
    suf_grupos = f" · {num_grupos} grupos temporais" if num_grupos > 1 else ""

    linhas: list[str] = [
        f"{EMOJI_CLASSIFICACAO[classificacao]} <b>{ROTULO_CLASSIFICACAO[classificacao]} · {_esc(fonte, 40)}</b>",
        f"<i>{contagem}{suf_grupos}</i>",
    ]

    enr = _bloco_enriquecimento_html(correlacao)
    if enr:
        linhas.append("")
        linhas.append(enr)

    hipoteses_mapa: dict[int, Any] = {}
    if analise and getattr(analise, "hipoteses_por_grupo", None):
        for hg in analise.hipoteses_por_grupo:
            causa_hg = (getattr(hg, "causa_raiz_provavel", "") or "").strip()
            if causa_hg and getattr(hg, "evidencias", None) and not causa_hg.lower().startswith("inconclusiv"):
                hipoteses_mapa[hg.incidente] = hg

    usar_hp_por_grupo = num_grupos > 1 and bool(hipoteses_mapa)
    if not usar_hp_por_grupo:
        ia_txt = _bloco_ia_html(analise, motivo)
        if ia_txt:
            linhas.append("")
            linhas.append(ia_txt)

    nota_grupos = (
        "<i>Grupos preservados por proximidade temporal; causa comum não confirmada.</i>"
        if num_grupos > 1
        else ""
    )
    reserva_rodape = 90 + (len(nota_grupos) + 2 if nota_grupos else 0)
    orcamento = LIMITE_MENSAGEM_HTML - reserva_rodape
    tamanho_atual = len("\n".join(linhas))

    grupos_prep: list[tuple[str, list[str]]] = []
    for idx, inc in enumerate(incidentes, start=1):
        cab, dets = _formatar_grupo_html(
            inc,
            idx if num_grupos > 1 else 0,
            hipotese_grupo=hipoteses_mapa.get(inc.id) if usar_hp_por_grupo else None,
            incluir_id=incluir_id,
        )
        if dets:
            grupos_prep.append((cab, dets))

    custos_min = [2 + len(cab) + 1 + len(dets[0]) for cab, dets in grupos_prep]
    exibidas = 0
    for idx_g, (cab, dets) in enumerate(grupos_prep):
        if exibidas >= MAX_OCORRENCIAS_HTML:
            break
        reserva_chars = sum(custos_min[idx_g + 1 :])
        reserva_slots = len(grupos_prep) - (idx_g + 1)
        orc_grupo = orcamento - reserva_chars
        lim_slots = max(exibidas + 1, MAX_OCORRENCIAS_HTML - reserva_slots)

        if exibidas > 0 and tamanho_atual + custos_min[idx_g] > orcamento:
            break

        linhas.append("")
        linhas.append(cab)
        tamanho_atual += 2 + len(cab)

        for pos, det in enumerate(dets):
            if pos > 0:
                if exibidas >= lim_slots:
                    break
                if tamanho_atual + 1 + len(det) > orc_grupo:
                    break
            linhas.append(det)
            tamanho_atual += 1 + len(det)
            exibidas += 1

    if total_ocorrencias > exibidas:
        omitidas = total_ocorrencias - exibidas
        linhas.append("")
        linhas.append(f"<i>… +{omitidas} ocorrência(s) omitida(s) por limite de tamanho.</i>")

    if nota_grupos:
        linhas.append(nota_grupos)

    return "\n".join(linhas)


def gerar_modelos_exemplo_html() -> list[dict[str, Any]]:
    """Retorna os 4 modelos funcionais prontos para teste visual no Telegram."""
    return [
        {
            "nome": "1. Estrutura / Crítico (#ALT_0042)",
            "reply_to_modelo": None,
            "html": (
                "🔴 <b>CRÍTICO · LINK</b>  #ALT_0042\n"
                "<i>Origem: ZABBIX · Tag: backbone=1</i>\n\n"
                "<b>Equipamento:</b> <code>POP-CENTRAL-HUAWEI-PE01</code>\n"
                "<b>IP:</b> <code>192.0.2.10</code>\n"
                "<b>Interface:</b> <code>XGigabitEthernet0/0/14(MPLS-SUL)</code>\n"
                "<b>Evento:</b> Link down (status operacional = 2)\n\n"
                "<blockquote><b>Detalhes técnicos</b>\n"
                "• Severidade: <b>High</b> · Estado: <b>ATIVO</b>\n"
                "• Início: <code>21/12 08:12:44</code></blockquote>\n\n"
                "<blockquote expandable><b>💡 Hipótese IA (confiança: média · não confirmada)</b>\n"
                "Queda física do enlace MPLS-SUL sem perda de gerência do PE; avaliar atenuação óptica ou rompimento de fibra no trecho.</blockquote>"
            ),
        },
        {
            "nome": "2. Queda de ONU / GPON (#ALT_0043)",
            "reply_to_modelo": None,
            "html": (
                "🟠 <b>ALERTA · ONU/PON</b>  #ALT_0043\n"
                "<i>Origem: ZABBIX · Acesso FTTH</i>\n\n"
                "<b>OLT:</b> <code>POP-NORTE-ZTE-OLT01</code>\n"
                "<b>IP:</b> <code>192.0.2.25</code>\n"
                "<b>PON:</b> <code>gpon_olt-1/2/4</code>\n"
                "<b>Evento:</b> Queda massiva de ONUs (-50%)\n\n"
                "<blockquote><b>Contexto operacional</b>\n"
                "• SmartOLT: <b>28/42 offline</b> (24 Power fail · 4 LOS) · CTOs: CTO-04, CTO-07\n"
                "• Sinal médio restante: <code>-20.4 dBm</code> · Predomínio de <b>DyingGasp</b> (indício de energia)</blockquote>\n\n"
                "<blockquote><b>Detalhes técnicos</b>\n"
                "• Severidade: <b>Average</b> · Estado: <b>ATIVO</b>\n"
                "• Início: <code>21/12 08:15:10</code></blockquote>"
            ),
        },
        {
            "nome": "3. Aviso Informativo (#ALT_0044)",
            "reply_to_modelo": None,
            "html": (
                "🔵 <b>INFORMATIVO · BANDA/ERROS</b>  #ALT_0044\n"
                "<i>Origem: ZABBIX · Tag: edge=3</i>\n\n"
                "<b>Equipamento:</b> <code>POP-BORDA-HUAWEI-EDGE01</code>\n"
                "<b>IP:</b> <code>192.0.2.5</code>\n"
                "<b>Interface:</b> <code>100GE0/1/0(TRANSITO-A)</code>\n"
                "<b>Evento:</b> Utilização de banda &gt;= 75% (atual: <code>78.4 Gbps</code>)\n\n"
                "<blockquote><b>Detalhes técnicos</b>\n"
                "• Severidade: <b>Information</b> · Estado: <b>ATIVO</b>\n"
                "• Início: <code>21/12 08:18:02</code></blockquote>"
            ),
        },
        {
            "nome": "4. Normalização com Reply (#ALT_0042)",
            "reply_to_modelo": 0,
            "html": (
                "🟢 <b>NORMALIZADO · LINK</b>  #ALT_0042\n"
                "<i>Origem: ZABBIX · Encerramento vinculado</i>\n\n"
                "<b>Equipamento:</b> <code>POP-CENTRAL-HUAWEI-PE01</code>\n"
                "<b>Interface:</b> <code>XGigabitEthernet0/0/14(MPLS-SUL)</code>\n"
                "<b>Evento:</b> Link down — <b>restabelecido</b>\n\n"
                "<blockquote><b>Linha do tempo</b>\n"
                "• Início: <code>21/12 08:12:44</code>\n"
                "• Fim: <code>21/12 08:27:19</code>\n"
                "• Duração: <b>14m 35s</b></blockquote>"
            ),
        },
    ]
