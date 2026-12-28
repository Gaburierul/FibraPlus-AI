"""
Formatação visual escaneável em HTML nativo da Bot API do Telegram.

Princípios:
- Usa apenas tags suportadas pelo Telegram (``<b>``, ``<i>``, ``<code>``, ``<a>``,
  ``<blockquote>``, ``<blockquote expandable>``) com escape rigoroso via ``html.escape``.
- Escala visual imediata por severidade/estado (em alertas isolados e agrupados):
  ``🔴`` Crítico/Alta/Desastre · ``🟠`` Média · ``🟡`` Atenção · ``🔵`` Informação · ``🟢`` Normalizado.
- Dados técnicos (equipamento, IP, interface/PON, rotas, horários) em ``<code>`` para
  cópia com 1 toque, além de link direto ``Abrir evento no Zabbix`` (preview desativado).
- Em lotes com múltiplos alertas (janela de debounce de 45s), preserva os grupos de
  correlação temporal (``Incidente``) em uma única mensagem consolidada, ordenados por
  criticidade e com cada ocorrência exibindo seu próprio ``#ALT_XXXX`` e badge de severidade.
"""
from __future__ import annotations

import html
import os
import re
from datetime import datetime
from typing import Any, Optional
from urllib.parse import urlsplit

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
ROTULO_SEVERIDADE_ZABBIX = {
    5: "Desastre",
    4: "Alta",
    3: "Média",
    2: "Atenção",
    1: "Informação",
    0: "Não classificado",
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


def _estilo_severidade_ocorrencia(o: Ocorrencia) -> tuple[str, str, int]:
    """Retorna ``(icone, badge_severidade, ordem_prioridade)`` distintos por severidade/estado.

    Escala visual imediata (para leitura rápida em alertas isolados e agrupados):
    - ``🔴`` Crítico / Desastre / Alta (ou tag ``backbone=1`` / ``edge=1``)
    - ``🟠`` Média (Average)
    - ``🟡`` Atenção (Warning)
    - ``🔵`` Informação (Information / ``backbone=3``)
    - ``🟢`` Normalizado (Resolvido)
    """
    if o.estado == "RESOLVIDO":
        return "🟢", "NORMALIZADO", 50
    sev = int(getattr(o, "severidade", -1))
    cls = (getattr(o, "classificacao", "") or "ALERTA").upper()
    if cls == "CRITICO" or sev >= 4:
        if sev == 5:
            return "🔴", "CRÍTICO · DESASTRE", 0
        if sev == 4:
            return "🔴", "CRÍTICO · ALTA", 1
        return "🔴", "CRÍTICO", 2
    if cls == "INFORMATIVO" or sev in {0, 1}:
        return "🔵", "INFORMAÇÃO", 40
    if sev == 3:
        return "🟠", "MÉDIA", 10
    if sev == 2:
        return "🟡", "ATENÇÃO", 20
    return "🟠", "ALERTA", 15


def _resumo_severidades_ativos(incidentes: list[Incidente]) -> str:
    """Gera contagem compacta de severidades ativas para o cabeçalho de lotes agrupados."""
    cont = {"CRITICO": 0, "MEDIA": 0, "ATENCAO": 0, "INFO": 0}
    for inc in incidentes:
        for o in inc.ocorrencias:
            if o.estado == "RESOLVIDO":
                continue
            ico, _, _ = _estilo_severidade_ocorrencia(o)
            if ico == "🔴":
                cont["CRITICO"] += 1
            elif ico == "🟠":
                cont["MEDIA"] += 1
            elif ico == "🟡":
                cont["ATENCAO"] += 1
            elif ico == "🔵":
                cont["INFO"] += 1
    partes: list[str] = []
    if cont["CRITICO"]:
        partes.append(f"🔴 {cont['CRITICO']} Crítico")
    if cont["MEDIA"]:
        partes.append(f"🟠 {cont['MEDIA']} Média")
    if cont["ATENCAO"]:
        partes.append(f"🟡 {cont['ATENCAO']} Atenção")
    if cont["INFO"]:
        partes.append(f"🔵 {cont['INFO']} Info")
    return " · ".join(partes)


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


def _url_evento_zabbix(o: Ocorrencia) -> str:
    """Monta link direto do evento no Zabbix (tr_events.php) quando trigger_id e event_id existem."""
    trig = str(getattr(o, "trigger_id", "") or "").strip()
    ev = str(getattr(o, "event_id", "") or "").strip()
    if not (trig.isdigit() and ev.isdigit()):
        return ""
    zbx_url = os.getenv("ZABBIX_URL", "").strip()
    if not zbx_url:
        return ""
    partes = urlsplit(zbx_url)
    if partes.scheme not in {"http", "https"} or not partes.hostname or partes.username or partes.password:
        return ""
    caminho = re.sub(r"/api_jsonrpc\.php$", "", partes.path or "", flags=re.IGNORECASE).rstrip("/")
    base = f"{partes.scheme}://{partes.netloc}{caminho}"
    return f"{base}/tr_events.php?triggerid={trig}&eventid={ev}"


def _formatar_alcance_texto(alcance: dict[str, Any] | None) -> str:
    pontas = (alcance or {}).get("pontas") or []
    if not pontas:
        return ""
    partes: list[str] = []
    for p in pontas[:2]:
        host = _esc(p.get("host_curto") or p.get("host") or "", 40)
        if not host:
            continue
        st = "online" if p.get("online") else "offline"
        hora = _esc(p.get("horario") or "", 12)
        antes = " (<i>antes do alerta</i>)" if p.get("antes_do_alerta") else ""
        partes.append(f"{host} {st} às <code>{hora}</code>{antes}" if hora else f"{host} {st}{antes}")
    return " · ".join(partes)


def _linhas_topologia_cabecalho_html(o: Ocorrencia) -> list[str]:
    """Linhas curtas de rota, portador, BGP, OLTs dependentes e alcance para o card individual."""
    ctx = getattr(o, "contexto_topologico", None) or {}
    linhas: list[str] = []

    rota = ctx.get("rota_afetada") or {}
    if rota:
        pa = _esc(rota.get("ponta_a_curto") or rota.get("ponta_a") or "", 40)
        pb = _esc(rota.get("ponta_b_curto") or rota.get("ponta_b") or "", 40)
        oper = _esc(rota.get("operadora") or "", 30)
        gbps = _esc(rota.get("capacidade_gbps") or "", 12)
        ia = _esc(rota.get("interface_a") or "", 40)
        ib = _esc(rota.get("interface_b") or "", 40)
        meta_rota = " ".join(p for p in (oper, f"{gbps} Gbps" if gbps else "") if p)
        ifaces_txt = f"<code>{ia} ↔ {ib}</code>" if (ia and ib) else (f"<code>{ia}</code>" if ia else "")
        pedacos = [f"<code>{pa} × {pb}</code>"]
        if meta_rota:
            pedacos.append(meta_rota)
        if ifaces_txt:
            pedacos.append(ifaces_txt)
        linhas.append(f"<b>Rota:</b> {' · '.join(pedacos)}")

    portador = str(ctx.get("portador") or "").strip()
    if portador:
        linhas.append(f"<b>Portador:</b> <code>{_esc(portador, 40)}</code>")

    grp_bgp = ctx.get("grupo_bgp") or {}
    if grp_bgp:
        p_bgp: list[str] = []
        if grp_bgp.get("operadora"):
            p_bgp.append(_esc(grp_bgp["operadora"], 30))
        if grp_bgp.get("capacidade_gbps"):
            p_bgp.append(f"{_esc(grp_bgp['capacidade_gbps'], 12)} Gbps")
        if grp_bgp.get("asn"):
            p_bgp.append(f"AS{_esc(grp_bgp['asn'], 15)}")
        if grp_bgp.get("idle_admin"):
            p_bgp.append("<b>Idle(Admin) na base</b>")
        if p_bgp:
            linhas.append(f"<b>Sessão BGP:</b> {' · '.join(p_bgp)}")

    circ = ctx.get("circuito_capacidade") or {}
    if circ:
        p_circ: list[str] = []
        if circ.get("id"):
            p_circ.append(f"<code>{_esc(circ['id'], 24)}</code>")
        oper_c = _esc(circ.get("operadora") or "", 30)
        gbps_c = _esc(circ.get("capacidade_gbps") or "", 12)
        if oper_c or gbps_c:
            p_circ.append(" ".join(x for x in (oper_c, f"{gbps_c} Gbps" if gbps_c else "") if x))
        if circ.get("escopo"):
            p_circ.append(_esc(circ["escopo"], 24))
        if p_circ:
            linhas.append(f"<b>Circuito:</b> {' · '.join(p_circ)}")

    olts_dep = ctx.get("olts_pppoe_dependentes") or []
    if olts_dep:
        linhas.append(f"<b>OLTs dependentes:</b> {_esc(', '.join(olts_dep[:4]), 140)}")

    alc_txt = _formatar_alcance_texto(getattr(o, "alcance", None))
    if alc_txt:
        linhas.append(f"<b>Alcance:</b> {alc_txt}")
    return linhas


def _bloco_analise_rapida_html(o: Ocorrencia) -> str:
    """Blockquote determinístico com contingência OSPF (N-1 + SPOF), motivo provável e ação sugerida."""
    if o.estado == "RESOLVIDO":
        return ""
    ctx = getattr(o, "contexto_topologico", None) or {}
    diag = getattr(o, "diagnostico_deterministico", None) or {}
    cont = ctx.get("contingencia_ospf") or {}
    linhas: list[str] = []

    alts = cont.get("alternativas") or []
    if alts:
        tot_alt = int(cont.get("total_alternativas") or len(alts))
        linhas.append(f"• <b>Alternativas OSPF ({tot_alt}):</b> {_esc(' / '.join(alts[:4]), 220)}")
        restam = int(cont.get("restam_se_outra_cair") or 0)
        nos_spof = cont.get("nos_compartilhados") or []
        nota_n1 = f"Se outra cair: restam <b>{restam}</b> alternativa(s) lógica(s)"
        if nos_spof:
            nota_n1 += f" · ⚠️ compartilham <code>{_esc(', '.join(nos_spof[:2]), 60)}</code> (independência física a confirmar)"
        linhas.append(f"• <i>{nota_n1}</i>")

    if diag.get("motivo_suspeito"):
        linhas.append(f"• <b>Motivo provável:</b> {_esc(diag['motivo_suspeito'], 180)}")
    if diag.get("acao_recomendada"):
        linhas.append(f"• <b>Ação sugerida:</b> {_esc(diag['acao_recomendada'], 200)}")

    if not linhas:
        return ""
    return "<blockquote><b>Análise rápida</b>\n" + "\n".join(linhas) + "</blockquote>"


def _bloco_ja_ativos_area_html(
    correlacao: Correlacao, *, incluir_id: bool, eh_normalizacao: bool = False
) -> str:
    ativos_area = getattr(correlacao, "ja_ativos_mesma_area", None) or []
    if not ativos_area:
        return ""
    linhas: list[str] = []
    for item in ativos_area[:4]:
        cod = _tag_id(str(item.get("codigo") or ""), incluir_id=incluir_id)
        cod_pref = f"{cod} · " if cod else ""
        eq = _esc(item.get("equipamento") or "", 60)
        prob = _esc(item.get("problema") or "", 120)
        desde = str(item.get("aberto_em") or "").strip()
        desde_fmt = f" <i>(desde {_esc(desde[11:16], 10)})</i>" if len(desde) >= 16 else ""
        linhas.append(f"• {cod_pref}<code>{eq}</code> · {prob}{desde_fmt}")
    if not linhas:
        return ""
    titulo = "Ainda ativo na mesma área" if eh_normalizacao else "Já ativo antes na mesma área"
    return f"<blockquote><b>{titulo}</b>\n" + "\n".join(linhas) + "</blockquote>"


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
    icone_sev, badge_sev, _ = _estilo_severidade_ocorrencia(o)
    if eh_res:
        icone, rot_cls = "🟢", "NORMALIZADO"
    elif eh_osc:
        icone = icone_sev
        rot_cls = f"OSCILANDO · {badge_sev}"
    elif o.classificacao == "CRITICO":
        icone, rot_cls = "🔴", "CRÍTICO"
    elif o.classificacao == "INFORMATIVO":
        icone, rot_cls = "🔵", "INFORMATIVO"
    elif badge_sev in {"MÉDIA", "ATENÇÃO"}:
        icone, rot_cls = icone_sev, f"ALERTA ({badge_sev})"
    else:
        icone = EMOJI_CLASSIFICACAO.get(o.classificacao, "🟠")
        rot_cls = ROTULO_CLASSIFICACAO.get(o.classificacao, "ALERTA")

    cat_rot = ROTULO_CATEGORIA.get(o.categoria, o.categoria or "EVENTO")
    id_tag = _tag_id(o.codigo_alerta, incluir_id=incluir_id)
    suf_id = f"  {id_tag}" if id_tag else ""

    sub_partes = [f"Origem: {_esc(fonte, 40)}"]
    sev_pt = ROTULO_SEVERIDADE_ZABBIX.get(int(getattr(o, "severidade", -1)), "")
    if sev_pt and not eh_res:
        sub_partes.append(f"Severidade: {sev_pt}")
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

    linhas.extend(_linhas_topologia_cabecalho_html(o))

    analise_rapida = _bloco_analise_rapida_html(o)
    if analise_rapida:
        linhas.append("")
        linhas.append(analise_rapida)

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

    ja_area = _bloco_ja_ativos_area_html(correlacao, incluir_id=incluir_id, eh_normalizacao=eh_res)
    if ja_area:
        linhas.append("")
        linhas.append(ja_area)

    enr = _bloco_enriquecimento_html(correlacao)
    if enr:
        linhas.append("")
        linhas.append(enr)

    ia_txt = _bloco_ia_html(analise, motivo)
    if ia_txt:
        linhas.append("")
        linhas.append(ia_txt)

    url_zbx = _url_evento_zabbix(o)
    if url_zbx:
        linhas.append("")
        linhas.append(f'🔗 <a href="{html.escape(url_zbx, quote=True)}">Abrir evento no Zabbix</a>')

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
    # Ordena do mais severo/crítico ativo para o menos severo, deixando normalizados ao final
    ordenadas = sorted(
        inc.ocorrencias,
        key=lambda o: (
            _estilo_severidade_ocorrencia(o)[2],
            o.inicio or datetime.max,
            o.equipamento.casefold(),
        ),
    )
    for o in ordenadas:
        st_ico, badge_sev, _ = _estilo_severidade_ocorrencia(o)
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

        if o.estado == "RESOLVIDO":
            sev_badge = "<b>[NORMALIZADO]</b>"
        elif o.estado == "OSCILANDO":
            sev_badge = f"<b>[{_esc(badge_sev, 24)} · OSCILANDO]</b>"
        else:
            sev_badge = f"<b>[{_esc(badge_sev, 24)}]</b>"
        url_zbx = _url_evento_zabbix(o)
        link_txt = f' · <a href="{html.escape(url_zbx, quote=True)}">Zabbix</a>' if url_zbx else ""

        sublinhas: list[str] = []
        ctx = getattr(o, "contexto_topologico", None) or {}
        rota = ctx.get("rota_afetada") or {}
        if rota:
            pa = _esc(rota.get("ponta_a_curto") or rota.get("ponta_a") or "", 35)
            pb = _esc(rota.get("ponta_b_curto") or rota.get("ponta_b") or "", 35)
            oper = _esc(rota.get("operadora") or "", 25)
            gbps = _esc(rota.get("capacidade_gbps") or "", 10)
            ia = _esc(rota.get("interface_a") or "", 30)
            ib = _esc(rota.get("interface_b") or "", 30)
            meta_r = " ".join(p for p in (oper, f"{gbps} Gbps" if gbps else "") if p)
            if_r = f" ({ia} ↔ {ib})" if (ia and ib) else ""
            sublinhas.append(
                f"   ↳ <b>Rota:</b> <code>{pa} × {pb}</code>"
                + (f" · {meta_r}" if meta_r else "")
                + if_r
            )
        elif ctx.get("portador"):
            sublinhas.append(f"   ↳ <b>Portador:</b> <code>{_esc(ctx['portador'], 35)}</code>")
        elif ctx.get("circuito_capacidade"):
            circ = ctx["circuito_capacidade"]
            cid = _esc(circ.get("id") or "", 24)
            oper_c = _esc(circ.get("operadora") or "", 25)
            gbps_c = _esc(circ.get("capacidade_gbps") or "", 10)
            esc_c = _esc(circ.get("escopo") or "", 20)
            meta_c = " ".join(x for x in (oper_c, f"{gbps_c} Gbps" if gbps_c else "") if x)
            partes_c = [p for p in (f"<code>{cid}</code>" if cid else "", meta_c, esc_c) if p]
            if partes_c:
                sublinhas.append(f"   ↳ <b>Circuito:</b> {' · '.join(partes_c)}")

        alc_txt = _formatar_alcance_texto(getattr(o, "alcance", None))
        if alc_txt:
            sublinhas.append(f"   ↳ <b>Alcance:</b> {alc_txt}")

        cont = ctx.get("contingencia_ospf") or {}
        alts = cont.get("alternativas") or []
        if o.estado != "RESOLVIDO" and alts:
            tot_a = int(cont.get("total_alternativas") or len(alts))
            rest = int(cont.get("restam_se_outra_cair") or 0)
            exib_a = " / ".join(alts[:3]) + (f" (+{tot_a - 3})" if tot_a > 3 else "")
            spof_n = cont.get("nos_compartilhados") or []
            spof_txt = f" · ⚠️ via <code>{_esc(spof_n[0], 30)}</code>" if spof_n else ""
            sublinhas.append(
                f"   ↳ <b>Alt. OSPF ({tot_a}):</b> {_esc(exib_a, 140)} · <i>se outra cair: {rest}</i>{spof_txt}"
            )

        diag = getattr(o, "diagnostico_deterministico", None) or {}
        if o.estado != "RESOLVIDO" and diag.get("motivo_suspeito"):
            acao_curta = f" · <i>Ação:</i> {_esc(diag['acao_recomendada'], 130)}" if diag.get("acao_recomendada") else ""
            sublinhas.append(f"   ↳ <i>Motivo:</i> {_esc(diag['motivo_suspeito'], 120)}{acao_curta}")

        bloco_item = (
            f"{st_ico} {id_pref}{sev_badge} · <b>{_esc(cat_rot, 24)}</b> · <code>{_esc(o.equipamento, 90)}</code>{ip_txt}{vezes_txt}{peso_txt}\n"
            f"   {_esc(o.problema, 220)}{meta_str}{link_txt}"
        )
        if sublinhas:
            bloco_item += "\n" + "\n".join(sublinhas)
        itens.append(bloco_item)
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

    resumo_sev = _resumo_severidades_ativos(incidentes)
    suf_sev = f" · {resumo_sev}" if resumo_sev else ""
    linhas: list[str] = [
        f"{EMOJI_CLASSIFICACAO[classificacao]} <b>{ROTULO_CLASSIFICACAO[classificacao]} · {_esc(fonte, 40)}</b>",
        f"<i>{contagem}{suf_grupos}{suf_sev}</i>",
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

    ja_area = _bloco_ja_ativos_area_html(
        correlacao, incluir_id=incluir_id, eh_normalizacao=(total_ativos == 0)
    )
    nota_grupos = (
        "<i>Grupos preservados por proximidade temporal; causa comum não confirmada.</i>"
        if num_grupos > 1
        else ""
    )
    reserva_rodape = (
        90
        + (len(ja_area) + 2 if ja_area else 0)
        + (len(nota_grupos) + 2 if nota_grupos else 0)
    )
    orcamento = max(900, LIMITE_MENSAGEM_HTML - reserva_rodape)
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
            custo_sep = 2 if pos > 0 else 1
            if pos > 0:
                if exibidas >= lim_slots:
                    break
                if tamanho_atual + custo_sep + len(det) > orc_grupo:
                    break
                linhas.append("")
            linhas.append(det)
            tamanho_atual += custo_sep + len(det)
            exibidas += 1

    if total_ocorrencias > exibidas:
        omitidas = total_ocorrencias - exibidas
        linhas.append("")
        linhas.append(f"<i>… +{omitidas} ocorrência(s) omitida(s) por limite de tamanho.</i>")

    if ja_area:
        linhas.append("")
        linhas.append(ja_area)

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
