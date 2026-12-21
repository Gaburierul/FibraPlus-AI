"""
Enriquecimento opcional das ocorrências com dados ao vivo do Zabbix e do IXC Provedor.

Para cada equipamento citado nos alertas, consulta o Zabbix e traz:
* As TAGS do problema (backbone/edge = 1/2/3), que não vêm na mensagem do WhatsApp.
* Se o problema ainda está ATIVO no Zabbix neste momento.

Para logins/circuitos de clientes, ``cruzar_com_ixc`` consulta o IXC Provedor em modo
somente leitura (Radius, ONU/sinal, contrato/bloqueio e O.S. abertas).

É totalmente tolerante a falhas: se o Zabbix ou o IXC estiverem fora, a análise
segue sem travar nem derrubar o fluxo principal.
"""
from __future__ import annotations

import re
import threading
import time
from collections.abc import Iterable
from typing import TYPE_CHECKING, Any

from noc.correlator import Correlacao, Ocorrencia, decompor_hostname
from noc.parser import PROBLEMA, normalizar

if TYPE_CHECKING:
    from clients.ixc import DiagnosticoIXC, IXCClient

_MACRO_RE = re.compile(r"\{[A-Z#$][A-Z0-9_.#:]*\}")
_CACHE_IXC: dict[str, tuple[float, DiagnosticoIXC]] = {}
_CACHE_LOCK = threading.Lock()
_MAX_ITENS_CACHE_IXC = 500


def _padrao_nome(problema: str) -> re.Pattern:
    """Converte o nome (que pode ter macros não resolvidas) em regex de comparação."""
    partes = _MACRO_RE.split(problema)
    regex = ".*".join(re.escape(normalizar(p)) for p in partes)
    return re.compile(f"^{regex}$")


def enriquecer_com_zabbix(correlacao: Correlacao, zabbix_client=None) -> list[str]:
    """
    Preenche `tags` e `ativo_no_zabbix` das ocorrências. Retorna lista de mensagens de log.
    """
    logs: list[str] = []
    try:
        if zabbix_client is None:
            from clients.zabbix import ZabbixClient
            zabbix_client = ZabbixClient()
    except Exception as exc:  # noqa: BLE001
        return [f"Enriquecimento Zabbix desativado: {exc}"]

    ocorrencias = correlacao.ocorrencias
    nomes_hosts = sorted({o.equipamento for o in ocorrencias})
    if not nomes_hosts:
        return logs

    try:
        hosts = zabbix_client._call("host.get", {
            "output": ["hostid", "host", "name"],
            "filter": {"host": nomes_hosts},
        })
    except Exception as exc:  # noqa: BLE001
        return [f"Falha ao consultar hosts no Zabbix: {exc}"]

    id_por_nome = {h["host"].lower(): h["hostid"] for h in hosts}
    id_por_nome.update({h["name"].lower(): h["hostid"] for h in hosts})
    nao_encontrados = [n for n in nomes_hosts if n.lower() not in id_por_nome]
    if nao_encontrados:
        logs.append(f"Hosts não encontrados no Zabbix: {', '.join(nao_encontrados)}")
    if not hosts:
        return logs

    try:
        problemas = zabbix_client._call("problem.get", {
            "output": ["eventid", "name", "severity", "clock", "objectid"],
            "hostids": list({h["hostid"] for h in hosts}),
            "selectTags": "extend",
            "recent": True,
        })
        gatilhos = zabbix_client._call("trigger.get", {
            "output": ["triggerid"],
            "triggerids": list({p["objectid"] for p in problemas}) or ["0"],
            "selectHosts": ["hostid"],
        }) if problemas else []
    except Exception as exc:  # noqa: BLE001
        return logs + [f"Falha ao consultar problemas no Zabbix: {exc}"]

    host_por_trigger = {t["triggerid"]: t["hosts"][0]["hostid"] for t in gatilhos if t.get("hosts")}
    problemas_por_host: dict[str, list[dict]] = {}
    for p in problemas:
        hid = host_por_trigger.get(p["objectid"])
        if hid:
            problemas_por_host.setdefault(hid, []).append(p)

    casados = 0
    for o in ocorrencias:
        hid = id_por_nome.get(o.equipamento.lower())
        if not hid:
            continue
        padrao = _padrao_nome(o.problema)
        candidatos = [p for p in problemas_por_host.get(hid, []) if padrao.match(normalizar(p["name"]))]
        o.ativo_no_zabbix = bool(candidatos)
        if candidatos:
            casados += 1
            for p in candidatos:
                for t in p.get("tags", []):
                    o.tags.setdefault(t["tag"].lower(), t["value"])
        else:
            _tags_da_trigger(zabbix_client, hid, padrao, o, logs)

    logs.append(f"Zabbix: {casados}/{len(ocorrencias)} ocorrências ainda ativas e enriquecidas com tags.")
    return logs


def _tags_da_trigger(zabbix_client, hostid: str, padrao: re.Pattern,
                     o: Ocorrencia, logs: list[str]) -> None:
    """Se o problema já resolveu, ainda tenta buscar as tags na definição da trigger."""
    try:
        triggers = zabbix_client._call("trigger.get", {
            "output": ["description"],
            "hostids": [hostid],
            "selectTags": "extend",
            "expandDescription": True,
            "limit": 500,
        })
    except Exception:  # noqa: BLE001
        return
    for t in triggers:
        if padrao.match(normalizar(t.get("description", ""))):
            for tag in t.get("tags", []):
                o.tags.setdefault(tag["tag"].lower(), tag["value"])
            return


def limpar_cache_ixc() -> None:
    """Limpa o cache em memória de diagnósticos do IXC."""
    with _CACHE_LOCK:
        _CACHE_IXC.clear()


def _plural(n: int, singular: str, plural: str) -> str:
    return f"{n} {singular if n == 1 else plural}"


def _diagnosticar_com_cache(
    ixc_client: IXCClient,
    termo: str,
    usar_cache: bool = False,
    ttl_s: float = 600.0,
) -> DiagnosticoIXC:
    chave = termo.strip().lower()
    agora = time.monotonic()
    if usar_cache and ttl_s > 0:
        with _CACHE_LOCK:
            item = _CACHE_IXC.get(chave)
            if item is not None and (agora - item[0]) < ttl_s:
                return item[1]

    diag = ixc_client.diagnosticar(termo)
    # Não guarda resultados parciais (com avisos de falha), para não fixar um diagnóstico
    # incompleto por 10 minutos depois de uma instabilidade momentânea do IXC.
    if usar_cache and ttl_s > 0 and not diag.avisos:
        with _CACHE_LOCK:
            if len(_CACHE_IXC) >= _MAX_ITENS_CACHE_IXC:
                expirados = [k for k, (ts, _) in _CACHE_IXC.items() if (agora - ts) >= ttl_s]
                for k in expirados:
                    _CACHE_IXC.pop(k, None)
                if len(_CACHE_IXC) >= _MAX_ITENS_CACHE_IXC:
                    mais_antigo = min(_CACHE_IXC, key=lambda k: _CACHE_IXC[k][0])
                    _CACHE_IXC.pop(mais_antigo, None)
            _CACHE_IXC[chave] = (agora, diag)
    return diag


def cruzar_com_ixc(
    termos: Iterable[str],
    ixc_client: IXCClient | None = None,
    limite: int = 5,
    *,
    usar_cache: bool = False,
    ttl_cache_s: float = 600.0,
    prazo_max_s: float | None = None,
) -> tuple[list[DiagnosticoIXC], list[str]]:
    """Cruza uma lista de logins/MACs/seriais/alertas no IXC com tolerância total a falhas.

    Retorna ``(diagnosticos, avisos)``. Nunca propaga exceção caso o IXC esteja
    indisponível ou não configurado.
    """
    avisos: list[str] = []
    diagnosticos: list[DiagnosticoIXC] = []
    try:
        from clients.ixc import extrair_termo_busca
    except Exception as exc:  # noqa: BLE001
        return [], [f"Enriquecimento IXC indisponível: {exc}"]

    unicos: list[str] = []
    vistos: set[str] = set()
    for t in termos:
        chave = extrair_termo_busca(t)
        if chave and chave.lower() not in vistos:
            vistos.add(chave.lower())
            unicos.append(chave)

    if not unicos:
        return diagnosticos, avisos

    criado_aqui = ixc_client is None
    try:
        if ixc_client is None:
            from clients.ixc import IXCClient as _IXCClient
            ixc_client = _IXCClient()
    except Exception as exc:  # noqa: BLE001
        return [], [f"Enriquecimento IXC indisponível: {exc}"]

    limite_efetivo = max(1, min(limite, 20))
    inicio_lote = time.monotonic()
    try:
        for idx, termo in enumerate(unicos[:limite_efetivo]):
            if prazo_max_s is not None and idx > 0 and (time.monotonic() - inicio_lote) >= prazo_max_s:
                avisos.append(
                    f"Tempo máximo do IXC ({prazo_max_s:g} s) atingido; "
                    f"{_plural(idx, 'consulta concluída', 'consultas concluídas')}."
                )
                break
            falha_conexao = getattr(ixc_client, "_falha_conexao", "")
            if isinstance(falha_conexao, str) and falha_conexao:
                avisos.append("IXC sem resposta; as consultas restantes deste lote foram canceladas.")
                break
            try:
                diagnosticos.append(
                    _diagnosticar_com_cache(
                        ixc_client, termo, usar_cache=usar_cache, ttl_s=ttl_cache_s
                    )
                )
            except Exception as exc:  # noqa: BLE001
                avisos.append(f"Falha ao consultar '{termo}' no IXC: {exc}")
    finally:
        if criado_aqui:
            ixc_client.close()

    if len(unicos) > limite_efetivo:
        avisos.append(
            f"Cruzamento IXC limitado aos primeiros {limite_efetivo} de {len(unicos)} itens "
            "para preservar o desempenho (máximo de 20)."
        )
    return diagnosticos, avisos


def formatar_resumo_ixc_lote(
    diagnosticos: list[DiagnosticoIXC],
    total_relacionados: int | None = None,
) -> str:
    """Gera uma frase única, gramaticalmente completa e sem abreviações para o Telegram."""
    if not diagnosticos:
        return ""

    consultados = len(diagnosticos)
    total = max(total_relacionados or consultados, consultados)
    if consultados == 1 and total == 1:
        prefixo = "🔎 Diagnóstico IXC (1 cliente verificado)"
    elif consultados == total:
        prefixo = f"🔎 Diagnóstico IXC ({consultados} clientes verificados)"
    else:
        prefixo = f"🔎 Diagnóstico IXC (amostra de {consultados} de {total} clientes)"

    contagem: dict[str, int] = {}
    causas_queda: list[str] = []
    for d in diagnosticos:
        st = d.status_operacional
        contagem[st] = contagem.get(st, 0) + 1
        if st == "FALHA_TECNICA_OFFLINE":
            for f in d.fibra_onus:
                causa = (f.get("causa_ultima_queda") or "").strip()
                if causa and causa not in {"-", "?"} and causa not in causas_queda:
                    causas_queda.append(causa)
            if not causas_queda:
                for lg in d.logins:
                    motivo = (lg.get("motivo_desconexao") or "").strip()
                    if motivo and motivo not in {"-", "?"} and motivo not in causas_queda:
                        causas_queda.append(motivo)

    partes: list[str] = []
    if n := contagem.get("FALHA_TECNICA_OFFLINE", 0):
        texto_falha = "1 cliente com falha técnica" if n == 1 else f"{n} clientes com falha técnica"
        if len(causas_queda) == 1:
            texto_falha += f" (última queda: {causas_queda[0]})"
        elif len(causas_queda) > 1:
            texto_falha += f" (últimas quedas: {', '.join(causas_queda[:2])})"
        partes.append(texto_falha)

    if n := contagem.get("OS_EM_ANDAMENTO", 0):
        partes.append(
            "1 cliente com Ordem de Serviço em andamento"
            if n == 1
            else f"{n} clientes com Ordens de Serviço em andamento"
        )

    if n := contagem.get("BLOQUEIO_ADMINISTRATIVO", 0):
        partes.append(
            "1 cliente com bloqueio administrativo"
            if n == 1
            else f"{n} clientes com bloqueio administrativo"
        )

    if n := contagem.get("ONLINE_SINAL_DEGRADADO", 0):
        partes.append(
            "1 cliente online com sinal óptico crítico"
            if n == 1
            else f"{n} clientes online com sinal óptico crítico"
        )

    if n := contagem.get("ONLINE_INSTAVEL", 0):
        partes.append(
            "1 cliente online instável (flapping Radius)"
            if n == 1
            else f"{n} clientes online instáveis (flapping Radius)"
        )

    if n := contagem.get("ONLINE_COM_OS", 0):
        partes.append(
            "1 cliente online com O.S. em aberto"
            if n == 1
            else f"{n} clientes online com O.S. em aberto"
        )

    if n := contagem.get("ONLINE_NORMAL", 0):
        partes.append(
            "1 cliente online no Radius"
            if n == 1
            else f"{n} clientes online no Radius"
        )

    if n := contagem.get("CADASTRO_LOCALIZADO", 0):
        partes.append(
            "1 cliente localizado no cadastro"
            if n == 1
            else f"{n} clientes localizados no cadastro"
        )

    if n := contagem.get("BUSCA_AMBIGUA", 0):
        partes.append(
            "1 login com mais de um cadastro correspondente"
            if n == 1
            else f"{n} logins com mais de um cadastro correspondente"
        )

    if n := contagem.get("NAO_ENCONTRADO", 0):
        partes.append(
            "1 login não localizado no cadastro"
            if n == 1
            else f"{n} logins não localizados no cadastro"
        )

    if not partes:
        return ""
    return f"{prefixo}: {' · '.join(partes)}."


def _extrair_pons_triplas_raw(correlacao: Correlacao) -> list[str]:
    """Extrai identificadores ``frame/slot/port`` literais (ex.: ``'1/1/10'``) para busca no IXC."""
    vistos: set[str] = set()
    saida: list[str] = []
    for o in correlacao.ocorrencias:
        for m in _PON_TRIPLA_RE.finditer(o.problema or ""):
            pon = f"{int(m.group(1))}/{int(m.group(2))}/{int(m.group(3))}"
            if pon not in vistos:
                vistos.add(pon)
                saida.append(pon)
    return saida


def _termos_localidade_olt(correlacao: Correlacao) -> list[str]:
    """Extrai nomes de localidade/OLT limpos (SmartOLT + site Zabbix) para busca de O.S. no IXC."""
    termos: list[str] = []
    vistos: set[str] = set()
    ignorar = {"LOJA", "POP", "CENTRAL", "SEDE", "IDC", "ZTE", "HUAWEI", "OLT", "OLT01", "OLT02", "CPE", "RRP", "NAAD", "ATD"}

    def _add(cand: str) -> None:
        c = cand.strip()
        if len(c) >= 4 and c.upper() not in ignorar and c.lower() not in vistos:
            vistos.add(c.lower())
            termos.append(c)

    det_so = getattr(correlacao, "detalhes_smartolt", None) or {}
    for nome_so in det_so.get("olts") or []:
        bruto = str(nome_so or "").strip()
        if not bruto:
            continue
        _add(bruto)
        for p in re.split(r"[-_\s]+", bruto):
            _add(p)

    ocorrencias_ref = [o for o in correlacao.ocorrencias if o.estado != "RESOLVIDO"] or correlacao.ocorrencias
    for o in ocorrencias_ref:
        st = (o.site or "").strip()
        for p in re.split(r"[-_\s]+", st):
            _add(p)
    return termos


def enriquecer_lote_com_ixc(
    correlacao: Correlacao,
    ixc_client: IXCClient | None = None,
    limite: int = 5,
    ttl_cache_s: float = 600.0,
    prazo_max_s: float = 6.0,
) -> list[str]:
    """Cruza clientes do lote com o IXC (mesmo equipamento/POP) e, em quedas de OLT/PON,
    verifica uma amostra das ONUs offline da PON (via SmartOLT ou fibra IXC) e O.S. regionais.

    Preenche ``correlacao.resumo_ixc`` e ``correlacao.detalhes_ixc`` (sem PII) e retorna logs.
    Nunca correlaciona quedas de clientes de cidades/POPs diferentes da ocorrência de infraestrutura.
    """
    logs: list[str] = []
    if not correlacao.incidentes:
        return logs

    try:
        from clients.ixc import extrair_termo_busca
    except Exception as exc:  # noqa: BLE001
        return [f"Enriquecimento IXC indisponível: {exc}"]

    logins_relacionados: list[str] = []
    if correlacao.alertas_clientes:
        ocorrencias_infra = [o for o in correlacao.ocorrencias if o.estado != "RESOLVIDO"] or correlacao.ocorrencias
        equipamentos_infra = {
            o.equipamento.strip().lower()
            for o in ocorrencias_infra
            if o.equipamento and o.equipamento.strip()
        }
        sites_infra = {
            o.site.strip().upper()
            for o in ocorrencias_infra
            if o.site and o.site.strip().upper() not in {"", "?", "DESCONHECIDO"}
        }
        cidades_infra = {
            s.split("-")[0] for s in sites_infra if len(s.split("-")[0]) >= 3 and s.split("-")[0] != "CPE"
        }

        vistos: set[str] = set()
        ignorados_outro_site = 0
        # Clientes que caíram e já voltaram dentro do mesmo lote não precisam de consulta.
        chaves_resolvidas = {a.chave for a in correlacao.alertas_clientes if a.status != PROBLEMA}
        for alerta in correlacao.alertas_clientes:
            if alerta.status != PROBLEMA or alerta.chave in chaves_resolvidas:
                continue
            eq_cliente = (alerta.equipamento or "").strip().lower()
            site_cliente, _, _ = decompor_hostname(alerta.equipamento or "")
            site_cliente_norm = site_cliente.strip().upper()
            cidade_cliente = site_cliente_norm.split("-")[0] if site_cliente_norm else ""

            mesmo_equipamento = bool(eq_cliente and eq_cliente in equipamentos_infra)
            mesmo_site = bool(
                site_cliente_norm
                and site_cliente_norm not in {"", "?", "DESCONHECIDO"}
                and (site_cliente_norm in sites_infra or (cidade_cliente and cidade_cliente in cidades_infra))
            )
            if not (mesmo_equipamento or mesmo_site):
                ignorados_outro_site += 1
                continue

            login = extrair_termo_busca(alerta.problema)
            if login and login.lower() not in vistos:
                vistos.add(login.lower())
                logins_relacionados.append(login)

        if ignorados_outro_site:
            logs.append(
                "IXC: "
                + _plural(
                    ignorados_outro_site,
                    "alerta de cliente ignorado por pertencer a outro site ou equipamento",
                    "alertas de clientes ignorados por pertencerem a outros sites ou equipamentos",
                )
                + "."
            )

    # 1) Se há clientes individuais correlacionados no mesmo equipamento/site, diagnostica-os no IXC
    if logins_relacionados:
        diagnosticos, avisos = cruzar_com_ixc(
            logins_relacionados,
            ixc_client=ixc_client,
            limite=limite,
            usar_cache=True,
            ttl_cache_s=ttl_cache_s,
            prazo_max_s=prazo_max_s,
        )
        logs.extend(avisos)
        if diagnosticos:
            correlacao.diagnosticos_ixc = list(diagnosticos)
            correlacao.resumo_ixc = formatar_resumo_ixc_lote(
                diagnosticos, total_relacionados=len(logins_relacionados)
            )
            cont_st: dict[str, int] = {}
            flapping_n = 0
            sinal_crit_n = 0
            for d in diagnosticos:
                cont_st[d.status_operacional] = cont_st.get(d.status_operacional, 0) + 1
                if (getattr(d, "analise_estabilidade", None) or {}).get("flapping"):
                    flapping_n += 1
                if (getattr(d, "qualidade_optica", None) or {}).get("nivel") == "CRITICO":
                    sinal_crit_n += 1
            correlacao.detalhes_ixc = {
                "modo": "clientes_lote",
                "consultados": len(diagnosticos),
                "relacionados": len(logins_relacionados),
                "por_status": cont_st,
                "com_flapping": flapping_n,
                "com_sinal_critico": sinal_crit_n,
            }
            logs.append(
                f"IXC: {len(diagnosticos)} de "
                + _plural(
                    len(logins_relacionados),
                    "cliente do mesmo site ou equipamento verificado",
                    "clientes do mesmo site ou equipamento verificados",
                )
                + "."
            )
        return logs

    # 2) Queda em OLT/PON sem alertas individuais de cliente do mesmo site:
    #    cruza amostra de ONUs offline identificadas pelo SmartOLT na(s) PON(s) afetada(s)
    #    e verifica O.S. abertas na localidade (rápido, somente leitura, sem PII).
    if not _lote_tem_contexto_olt(correlacao):
        return logs

    det_so = getattr(correlacao, "detalhes_smartolt", None) or {}
    amostra_pon: list[str] = [
        str(s).strip()
        for s in (det_so.get("onus_offline_pon_amostra") or [])
        if str(s).strip()
    ]
    total_off_pon = int(det_so.get("total_onus_offline_amostra") or len(amostra_pon))
    pons_rotulo = ", ".join((det_so.get("pons_citadas") or [])[:3])
    termos_site = _termos_localidade_olt(correlacao)

    criado_aqui = ixc_client is None
    inicio_ixc = time.monotonic()
    try:
        if ixc_client is None:
            from clients.ixc import IXCClient as _IXCClient
            ixc_client = _IXCClient(timeout=min(4.5, prazo_max_s))

        # 2a. Se não veio amostra do SmartOLT, tenta descobrir logins na PON diretamente em radpop_radio_cliente_fibra
        if not amostra_pon:
            pons_triplas = _extrair_pons_triplas_raw(correlacao)
            if pons_triplas and hasattr(ixc_client, "buscar_fibra_por_pon_ou_local"):
                try:
                    fibs = ixc_client.buscar_fibra_por_pon_ou_local(ponid=pons_triplas[0], rp=10)
                    for f in fibs:
                        ident = str(f.get("mac") or f.get("nome") or "").strip()
                        if ident and ident not in amostra_pon:
                            amostra_pon.append(ident)
                        if len(amostra_pon) >= 2:
                            break
                    if fibs and not pons_rotulo:
                        pons_rotulo = pons_triplas[0]
                    if fibs:
                        total_off_pon = max(total_off_pon, len(fibs))
                except Exception as exc:  # noqa: BLE001
                    logs.append(f"IXC fibra por PON ignorado ({type(exc).__name__}).")

        diags_pon: list[DiagnosticoIXC] = []
        if amostra_pon:
            diags_pon, avisos_pon = cruzar_com_ixc(
                amostra_pon,
                ixc_client=ixc_client,
                limite=min(limite, 3),
                usar_cache=True,
                ttl_cache_s=ttl_cache_s,
                prazo_max_s=max(2.0, prazo_max_s - (time.monotonic() - inicio_ixc)),
            )
            logs.extend(avisos_pon)

        chamados_hit: list[dict[str, Any]] = []
        termo_usado = termos_site[0] if termos_site else ""
        if termo_usado and (time.monotonic() - inicio_ixc) < prazo_max_s:
            try:
                chamados_hit = ixc_client.buscar_chamados_recentes(
                    status="A", termo_titulo=termo_usado, rp=10
                )
            except Exception as exc:  # noqa: BLE001
                logs.append(f"IXC chamados regionais ignorado ({type(exc).__name__}).")

        if diags_pon:
            correlacao.diagnosticos_ixc = list(diags_pon)
            resumo_base = formatar_resumo_ixc_lote(diags_pon, total_relacionados=total_off_pon or len(diags_pon))
            if pons_rotulo and resumo_base.startswith("🔎 Diagnóstico IXC ("):
                resumo_base = resumo_base.replace("🔎 Diagnóstico IXC (", f"🔎 Diagnóstico IXC (PON {pons_rotulo} · ", 1)
            if chamados_hit:
                n_os = len(chamados_hit)
                rot_os = "1 O.S. aberta" if n_os == 1 else f"{n_os} O.S. abertas"
                resumo_base = resumo_base.rstrip(".") + f" · {rot_os} na localidade {termo_usado}."
            correlacao.resumo_ixc = resumo_base
            cont_st = {}
            for d in diags_pon:
                cont_st[d.status_operacional] = cont_st.get(d.status_operacional, 0) + 1
            correlacao.detalhes_ixc = {
                "modo": "amostra_pon",
                "pons": det_so.get("pons_citadas") or [],
                "consultados": len(diags_pon),
                "total_referencia": total_off_pon or len(diags_pon),
                "por_status": cont_st,
                "chamados_regiao": len(chamados_hit),
                "localidade": termo_usado or None,
            }
            logs.append(f"IXC: amostra PON ({len(diags_pon)} ONUs verificadas, {len(chamados_hit)} O.S. na região).")
        elif chamados_hit:
            n_os = len(chamados_hit)
            rot_os = "1 O.S. aberta" if n_os == 1 else f"{n_os} O.S. abertas"
            correlacao.resumo_ixc = f"🔎 IXC (localidade {termo_usado}): {rot_os} relacionadas no momento."
            correlacao.detalhes_ixc = {
                "modo": "chamados_regiao",
                "localidade": termo_usado,
                "chamados_abertos": n_os,
            }
            logs.append(f"IXC: {rot_os} encontradas para localidade '{termo_usado}'.")
    except Exception as exc:  # noqa: BLE001
        logs.append(f"Enriquecimento IXC indisponível ({type(exc).__name__}).")
    finally:
        if criado_aqui and ixc_client is not None:
            try:
                ixc_client.close()
            except Exception:  # noqa: BLE001
                pass
    return logs


_RX_DBM_RE = re.compile(r"-?\d+(?:[.,]\d+)?")
_IPV4_SIMPLE_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_PALAVRAS_OLT_RE = re.compile(
    r"(?:^|[^a-z0-9])(?:olt\d*|gpon(?:[-_]?olt)?|epon(?:[-_]?olt)?|pon\d*|onus?|onts?)(?:[^a-z]|$)",
    re.IGNORECASE,
)
_PON_TRIPLA_RE = re.compile(r"(?:gpon|epon|pon)?[-_\s:]*(\d{1,2})/(\d{1,2})/(\d{1,2})\b", re.IGNORECASE)
_PON_DUPLA_RE = re.compile(r"\b(?:gpon|epon|pon)[-_:\s]+(\d{1,2})/(\d{1,2})(?!/\d)\b", re.IGNORECASE)
_TEMP_C_RE = re.compile(r"(\d+(?:[.,]\d+)?)\s*°?\s*C?\b", re.IGNORECASE)


def _extrair_pons_da_ocorrencia(o: Ocorrencia) -> set[tuple[str, str]]:
    """Extrai pares ``(board, port)`` de uma ocorrência (ex.: ``gpon_1/5/8`` -> ``('5', '8')``)."""
    pons: set[tuple[str, str]] = set()
    fontes = [o.problema or ""]
    for k in ("pon", "interface", "port", "item_chave"):
        v = (o.tags or {}).get(k)
        if v:
            fontes.append(str(v))
    for txt in fontes:
        for m in _PON_TRIPLA_RE.finditer(txt):
            pons.add((str(int(m.group(2))), str(int(m.group(3)))))
        for m in _PON_DUPLA_RE.finditer(txt):
            pons.add((str(int(m.group(1))), str(int(m.group(2)))))
    return pons


def _extrair_pons_dos_alertas(correlacao: Correlacao) -> set[tuple[str, str]]:
    """Extrai pares ``(board, port)`` citados nos alertas de OLT/PON (ex.: ``gpon_olt-1/2/4`` -> ``('2', '4')``)."""
    pons: set[tuple[str, str]] = set()
    for o in correlacao.ocorrencias:
        pons.update(_extrair_pons_da_ocorrencia(o))
    return pons


def _parse_uptime_minutos(uptime_txt: Any) -> int | None:
    """Interpreta strings usuais de uptime do SmartOLT (ex.: ``'0 days, 0:18'``, ``'14 min'``)."""
    texto = str(uptime_txt or "").strip().lower()
    if not texto or texto in {"n/a", "-", "?"}:
        return None
    dias = horas = mins = 0
    encontrou = False
    m_d = re.search(r"(\d+)\s*(?:day|dia|d\b)", texto)
    if m_d:
        dias = int(m_d.group(1))
        encontrou = True
    m_hm = re.search(r"(\d{1,2}):(\d{2})(?::\d{2})?", texto)
    if m_hm:
        horas = int(m_hm.group(1))
        mins = int(m_hm.group(2))
        encontrou = True
    else:
        m_h = re.search(r"(\d+)\s*(?:hour|hora|h\b)", texto)
        if m_h:
            horas = int(m_h.group(1))
            encontrou = True
        m_m = re.search(r"(\d+)\s*(?:min|m\b)", texto)
        if m_m:
            mins = int(m_m.group(1))
            encontrou = True
    return (dias * 1440 + horas * 60 + mins) if encontrou else None


def _parse_temp_celsius(temp_txt: Any) -> float | None:
    texto = str(temp_txt or "").strip()
    if not texto or texto.upper() in {"N/A", "-"}:
        return None
    m = _TEMP_C_RE.search(texto)
    if not m:
        return None
    try:
        v = float(m.group(1).replace(",", "."))
        return v if -20.0 <= v <= 130.0 else None
    except ValueError:
        return None


def _formatar_quebra_causas_pon(p: dict[str, Any]) -> str:
    los = int(p.get("los") or 0)
    pwr = int(p.get("power_fail") or 0)
    off = int(p.get("offline") or 0)
    partes_c: list[str] = []
    if pwr:
        partes_c.append(f"{pwr} energia")
    if los:
        partes_c.append(f"{los} LOS")
    if off:
        partes_c.append(f"{off} offline")
    if partes_c:
        return " · ".join(partes_c)
    return _formatar_causa_outage(str(p.get("causa") or "queda"))


def extrair_rx_dbm(valor: Any) -> float | None:
    """Extrai o valor numérico em dBm de textos como ``'-28.45 dBm'``."""
    if isinstance(valor, (int, float)):
        return float(valor)
    texto = str(valor or "").strip()
    if not texto or texto in {"-", "N/A", "?", "0"}:
        return None
    m = _RX_DBM_RE.search(texto)
    if not m:
        return None
    try:
        return float(m.group(0).replace(",", "."))
    except ValueError:
        return None


def encontrar_olt_smartolt(
    olts: list[dict[str, Any]],
    *,
    ip: str | None = None,
    ips: Iterable[str] | None = None,
    nome: str | None = None,
    site: str | None = None,
) -> dict[str, Any] | None:
    """Localiza a OLT correspondente no SmartOLT priorizando IP (match ~100% com Zabbix/Ravicor)."""
    if not olts:
        return None

    alvo_nome = (nome or "").strip()
    if alvo_nome.isdigit():
        for o in olts:
            if str(o.get("id") or o.get("olt_id") or "") == alvo_nome:
                return o

    candidatos_ip: list[str] = []
    if ip and str(ip).strip():
        candidatos_ip.append(str(ip).strip())
    if alvo_nome and _IPV4_SIMPLE_RE.fullmatch(alvo_nome):
        candidatos_ip.append(alvo_nome)
    if ips:
        for item in ips:
            s = str(item or "").strip()
            if s and s not in candidatos_ip:
                candidatos_ip.append(s)
    if candidatos_ip:
        ip_set = set(candidatos_ip)
        for o in olts:
            o_ip = str(o.get("ip") or "").strip()
            if o_ip and o_ip in ip_set:
                return o

    if alvo_nome:
        n_norm = normalizar(alvo_nome)
        n_esp = re.sub(r"[-_]+", " ", n_norm).strip()
        for o in olts:
            o_norm = normalizar(str(o.get("name") or o.get("olt_name") or ""))
            o_esp = re.sub(r"[-_]+", " ", o_norm).strip()
            if o_norm == n_norm or (o_esp and o_esp == n_esp):
                return o
        parciais = []
        for o in olts:
            o_norm = normalizar(str(o.get("name") or o.get("olt_name") or ""))
            o_esp = re.sub(r"[-_]+", " ", o_norm).strip()
            if not o_esp:
                continue
            if n_norm in o_norm or n_esp in o_esp or (len(o_esp) >= 4 and (o_norm in n_norm or o_esp in n_esp)):
                parciais.append(o)
                continue
            # Casamento por palavras principais (>= 4 letras, ex.: "prudencio" em "NAAD-PRUDENCIO_TOMAZ-ZTE-OLT01")
            palavras_o = [p for p in o_esp.split() if len(p) >= 4]
            if palavras_o and all(p in n_esp for p in palavras_o):
                parciais.append(o)
        if parciais:
            parciais.sort(key=lambda o: len(str(o.get("name") or o.get("olt_name") or "")))
            return parciais[0]

    site_limpo = normalizar(str(site or ""))
    if site_limpo and len(site_limpo) >= 3 and site_limpo not in {"desconhecido", "cpe"}:
        hits_site = [
            o for o in olts
            if re.search(rf"\b{re.escape(site_limpo)}\b", normalizar(str(o.get("name") or o.get("olt_name") or "")))
        ]
        if len(hits_site) == 1:
            return hits_site[0]
    return None


def _extrair_sn_diagnostico_ixc(diag: DiagnosticoIXC) -> str:
    for f in getattr(diag, "fibra_onus", None) or []:
        if not isinstance(f, dict):
            continue
        for campo in ("serial", "mac"):
            val = re.sub(r"[^0-9A-Za-z]", "", str(f.get(campo) or "").strip())
            if len(val) >= 8:
                return val
    return ""


def _lote_tem_contexto_olt(correlacao: Correlacao) -> bool:
    for o in correlacao.ocorrencias:
        funcao = (o.funcao or "").strip().upper()
        if funcao == "OLT" or funcao.startswith("OLT"):
            return True
        if (o.categoria or "").upper() == "ONU_PON":
            return True
        if _PALAVRAS_OLT_RE.search(f"{o.equipamento} {o.problema}"):
            return True
    return False


def _formatar_causa_outage(causa: str) -> str:
    mapa = {
        "los": "LOS",
        "partial_los": "LOS parcial",
        "power": "energia",
        "offline": "offline",
    }
    return mapa.get((causa or "").strip().lower(), (causa or "queda").strip().upper())


def _ips_zabbix_para_equipamento(nome_host: str, *, aquecer_catalogo: bool = False) -> list[str]:
    """Resolve IPs de uma OLT via cache de hosts do Zabbix para casamento 100% no SmartOLT."""
    if not nome_host:
        return []
    try:
        from noc.tools.zabbix import _buscar_ips_host_zabbix_cache, _obter_catalogo_hosts_zabbix

        ips = _buscar_ips_host_zabbix_cache(nome_host)
        if ips or not aquecer_catalogo:
            return ips
        import os

        if not (os.getenv("ZABBIX_URL", "").strip() and os.getenv("ZABBIX_TOKEN", "").strip()):
            return []
        from clients.zabbix import ZabbixClient

        with ZabbixClient() as zbx:
            _obter_catalogo_hosts_zabbix(zbx)
        return _buscar_ips_host_zabbix_cache(nome_host)
    except Exception:  # noqa: BLE001
        return []


def enriquecer_lote_com_smartolt(
    correlacao: Correlacao,
    smartolt_client: Any | None = None,
    *,
    limite_onus: int = 3,
    prazo_max_s: float = 8.0,
) -> list[str]:
    """Enriquece ``correlacao.resumo_smartolt`` para o Telegram com dados do SmartOLT (somente leitura).

    Combina:
    1. Casamento das OLTs do Zabbix/Ravicor -> SmartOLT por IP (incluindo lookup no cache de hosts Zabbix).
    2. Cruzamento das ONUs dos clientes com falha técnica/O.S. já verificados no IXC (via ``sn``
       paginado no banco — nunca toca a OLT ao vivo).
    3. Quedas ativas de PON (``get_outage_pons``, cache 90s), detalhe das portas PON citadas
       (``get_olt_pon_ports_details``, cache 5 min — online/total, RX médio, status) e quebra de
       causas (``Power fail`` vs ``LOS`` + CTOs/ODBs + amostra de seriais para o IXC).
    4. Saúde/bateria/temperatura/reboot das OLTs afetadas.

    Totalmente tolerante a falhas e estritamente sem dados pessoais (PII) na saída.
    """
    logs: list[str] = []
    if not correlacao.incidentes:
        return logs

    diags_ixc = list(getattr(correlacao, "diagnosticos_ixc", None) or [])
    elegiveis_ixc = [
        d for d in diags_ixc
        if getattr(d, "status_operacional", "") in {"FALHA_TECNICA_OFFLINE", "OS_EM_ANDAMENTO", "CADASTRO_LOCALIZADO"}
    ]
    tem_olt = _lote_tem_contexto_olt(correlacao)
    if not elegiveis_ixc and not tem_olt:
        return logs

    criado_aqui = smartolt_client is None
    try:
        if smartolt_client is None:
            from clients.smartolt import SmartOLTClient, smartolt_configurado
            if not smartolt_configurado():
                return logs
            smartolt_client = SmartOLTClient(timeout=max(4.0, min(8.0, prazo_max_s)))
    except Exception as exc:  # noqa: BLE001
        return [f"SmartOLT indisponível: {type(exc).__name__}"]

    inicio = time.monotonic()
    limite_efetivo = max(1, min(int(limite_onus), 10))
    onus_cruzadas: list[dict[str, Any]] = []
    olts_afetadas: dict[str, dict[str, Any]] = {}
    pons_por_olt: dict[str, set[tuple[str, str]]] = {}

    try:
        # 1. Catálogo de OLTs (cache 30 min) para casar Zabbix/Ravicor -> SmartOLT por IP/nome
        olts_cat: list[dict[str, Any]] = []
        try:
            olts_cat = smartolt_client.listar_olts() or []
        except Exception as exc:  # noqa: BLE001
            logs.append(f"SmartOLT catálogo OLTs ignorado ({type(exc).__name__}).")

        ocorrencias_ref = [o for o in correlacao.ocorrencias if o.estado != "RESOLVIDO"] or correlacao.ocorrencias
        zbx_aquecido = False
        for o in ocorrencias_ref:
            ips_extra: list[str] = []
            hit = encontrar_olt_smartolt(olts_cat, ip=o.ip, nome=o.equipamento, site=o.site)
            if hit is None and not (o.ip or "").strip() and o.equipamento:
                ips_extra = _ips_zabbix_para_equipamento(o.equipamento, aquecer_catalogo=criado_aqui and not zbx_aquecido)
                if criado_aqui:
                    zbx_aquecido = True
                if ips_extra:
                    hit = encontrar_olt_smartolt(olts_cat, ips=ips_extra, nome=o.equipamento, site=o.site)
            if hit and hit.get("id") is not None:
                oid_hit = str(hit["id"])
                olts_afetadas[oid_hit] = hit
                pons_oc = _extrair_pons_da_ocorrencia(o)
                if pons_oc:
                    pons_por_olt.setdefault(oid_hit, set()).update(pons_oc)
        # Inicia o orçamento de tempo das consultas SmartOLT após eventual aquecimento único do cache Zabbix
        inicio = time.monotonic()

        # 2. Cruza amostra de clientes com falha técnica/O.S. do IXC (paginado, 0 chamadas ao vivo)
        sns_vistos: set[str] = set()
        consultas_onu = 0
        for diag in elegiveis_ixc:
            if consultas_onu >= limite_efetivo:
                break
            if consultas_onu > 0 and (time.monotonic() - inicio) >= prazo_max_s:
                logs.append("SmartOLT: tempo máximo do lote atingido; cruzamento de ONUs encerrado.")
                break
            sn = _extrair_sn_diagnostico_ixc(diag)
            chave_busca = sn.lower()
            if not sn:
                logins = getattr(diag, "logins", None) or []
                login = str(logins[0].get("login") or "").strip() if logins and isinstance(logins[0], dict) else ""
                if not login:
                    continue
                chave_busca = f"login:{login.lower()}"
            if chave_busca in sns_vistos:
                continue
            sns_vistos.add(chave_busca)
            consultas_onu += 1
            try:
                if sn:
                    res = smartolt_client.listar_onus(page=1, page_size=1, sn=sn)
                else:
                    res = smartolt_client.listar_onus(page=1, page_size=2, name=login)
                lista = res.get("onus") or []
                if sn and lista:
                    onu = lista[0]
                elif not sn and len(lista) == 1:
                    onu = lista[0]
                else:
                    continue
                onus_cruzadas.append(onu)
                oid = str(onu.get("olt_id") or "").strip()
                if oid and oid not in olts_afetadas:
                    hit_id = encontrar_olt_smartolt(olts_cat, nome=oid)
                    olts_afetadas[oid] = hit_id or {"id": oid, "name": onu.get("olt_name") or oid}
            except Exception as exc:  # noqa: BLE001
                logs.append(f"SmartOLT ONU ignorada ({type(exc).__name__}).")
                if "RateLimit" in type(exc).__name__:
                    break

        if not onus_cruzadas and not olts_afetadas:
            return logs

        # 3. Quedas ativas de PON (cache 90s) priorizando PONs citadas no alerta e energia/saúde das OLTs
        pons_citadas = _extrair_pons_dos_alertas(correlacao)
        pons_onu = {
            (str(u.get("olt_id") or ""), str(u.get("board") or ""), str(u.get("port") or ""))
            for u in onus_cruzadas
            if u.get("olt_id") is not None
        }
        outages_casadas: list[dict[str, Any]] = []
        pons_citadas_encontradas: set[tuple[str, str]] = set()
        if (time.monotonic() - inicio) < prazo_max_s + 1.5:
            try:
                out_res = smartolt_client.obter_outages_pon() or {}
                for sec in out_res.get("sections") or []:
                    causa = str(sec.get("key") or "offline")
                    for grp in sec.get("groups") or []:
                        for p in grp.get("pons") or []:
                            oid_p = str(p.get("olt_id") or "")
                            bp = (str(p.get("board") or ""), str(p.get("port") or ""))
                            chave_p = (oid_p, bp[0], bp[1])
                            if oid_p in olts_afetadas or chave_p in pons_onu:
                                citou = bp in pons_citadas
                                if citou:
                                    pons_citadas_encontradas.add(bp)
                                prio = 0 if citou else (1 if chave_p in pons_onu else 2)
                                los_n = int(p.get("los_count") or 0)
                                pwr_n = int(p.get("power_count") or 0)
                                off_n = int(p.get("offline_count") or 0)
                                total_n = int(p.get("total_onus") or 0)
                                afetadas_n = los_n + pwr_n + off_n
                                outages_casadas.append({
                                    "causa": causa,
                                    "olt_id": oid_p,
                                    "olt_name": str(p.get("olt_name") or (olts_afetadas.get(oid_p) or {}).get("name") or oid_p),
                                    "pon": f"{bp[0]}/{bp[1]}",
                                    "total": total_n,
                                    "afetadas": afetadas_n,
                                    "los": los_n,
                                    "power_fail": pwr_n,
                                    "offline": off_n,
                                    "odb_names": str(p.get("odb_names") or p.get("odb_name") or "").strip(),
                                    "prioridade": prio,
                                })
                outages_casadas.sort(key=lambda x: (x["prioridade"], -x["afetadas"]))
            except Exception as exc:  # noqa: BLE001
                logs.append(f"SmartOLT outages ignorado ({type(exc).__name__}).")

        # 3b. Para cada OLT com PON(s) citada(s) que não apareceram em get_outage_pons (ex.: queda parcial -30 ONUs
        #     ou normalização), lê a tabela cacheada de portas PON (pon_port) e, havendo ONUs offline, faz 1 consulta
        #     paginada de banco para separar Power fail (energia) vs LOS + CTOs e coletar amostra de seriais para o IXC.
        portas_pon_detalhe: list[dict[str, Any]] = []
        amostra_serials_pon: list[str] = []
        total_off_amostra = 0
        if not pons_por_olt and pons_citadas and len(olts_afetadas) == 1:
            pons_por_olt[next(iter(olts_afetadas))] = set(pons_citadas)

        chaves_outage = {(p["olt_id"], p["pon"]) for p in outages_casadas}
        for oid_olt, pons_olt in list(pons_por_olt.items())[:3]:
            pons_faltantes_olt = {bp for bp in pons_olt if (oid_olt, f"{bp[0]}/{bp[1]}") not in chaves_outage}
            if (
                not pons_faltantes_olt
                or (time.monotonic() - inicio) >= prazo_max_s
                or not hasattr(smartolt_client, "obter_portas_pon_olt")
            ):
                continue
            olt_nome_curto = str((olts_afetadas.get(oid_olt) or {}).get("name") or oid_olt)
            try:
                portas_olt = smartolt_client.obter_portas_pon_olt(oid_olt) or []
                for porta in portas_olt:
                    b_str = str(porta.get("board") or "").strip()
                    p_str = str(porta.get("pon_port") or porta.get("port") or "").strip()
                    if not b_str or not p_str:
                        continue
                    try:
                        bp_p = (str(int(b_str)), str(int(p_str)))
                    except ValueError:
                        bp_p = (b_str, p_str)
                    if bp_p in pons_faltantes_olt:
                        tot_p = int(porta.get("onus_count") or 0)
                        on_p = int(porta.get("online_onus_count") or 0)
                        portas_pon_detalhe.append({
                            "olt_id": oid_olt,
                            "olt_name": olt_nome_curto,
                            "board": bp_p[0],
                            "port": bp_p[1],
                            "pon": f"{bp_p[0]}/{bp_p[1]}",
                            "pon_type": str(porta.get("pon_type") or "GPON").upper(),
                            "status_operacional": str(porta.get("operational_status") or "?"),
                            "total": tot_p,
                            "online": on_p,
                            "offline": max(0, tot_p - on_p),
                            "sinal_medio": porta.get("average_signal"),
                            "tx_power": porta.get("tx_power"),
                        })
            except Exception as exc:  # noqa: BLE001
                logs.append(f"SmartOLT detalhe PON ({olt_nome_curto}) ignorado ({type(exc).__name__}).")

        portas_pon_detalhe.sort(key=lambda x: (-x["offline"], x["pon"]))

        # 3c. Quebra de causas (Power fail vs LOS + CTOs) e amostra de seriais via banco SmartOLT
        #     para as PONs com ONUs offline. Para outages_casadas (que já trazem quebra LOS/energia),
        #     só coleta amostra de seriais quando ainda não há diagnósticos do IXC no lote.
        pons_para_quebra: list[dict[str, Any]] = [pd for pd in portas_pon_detalhe if pd["offline"] > 0][:3]
        if not diags_ixc:
            for out_p in outages_casadas[:2]:
                if len(amostra_serials_pon) >= 3:
                    break
                bp_partes = out_p["pon"].split("/")
                if len(bp_partes) == 2 and not any(
                    pd["olt_id"] == out_p["olt_id"] and pd["pon"] == out_p["pon"] for pd in pons_para_quebra
                ):
                    pons_para_quebra.append({
                        "olt_id": out_p["olt_id"],
                        "board": bp_partes[0],
                        "port": bp_partes[1],
                        "pon": out_p["pon"],
                        "offline": out_p["afetadas"] or out_p["total"],
                        "_somente_amostra": True,
                    })

        if pons_para_quebra and hasattr(smartolt_client, "listar_onus"):
            for pd in pons_para_quebra[:3]:
                if (time.monotonic() - inicio) >= prazo_max_s:
                    break
                try:
                    res_off = smartolt_client.listar_onus(
                        page=1,
                        page_size=40,
                        olt_id=pd["olt_id"],
                        board=pd["board"],
                        port=pd["port"],
                        status="los,pwrfail,offline",
                    )
                    lista_off = res_off.get("onus") or []
                    if not lista_off:
                        continue
                    pwr_n = los_n = off_n = 0
                    ctos_p: list[str] = []
                    for u in lista_off:
                        st_u = str(u.get("status") or "").strip().lower()
                        if "power" in st_u or "pwr" in st_u:
                            pwr_n += 1
                        elif "los" in st_u:
                            los_n += 1
                        else:
                            off_n += 1
                        odb = str(u.get("odb_name") or "").strip()
                        if odb and odb not in ctos_p:
                            ctos_p.append(odb)
                        if len(amostra_serials_pon) < 3:
                            ident = str(u.get("sn") or u.get("name") or "").strip()
                            if ident and ident not in amostra_serials_pon:
                                amostra_serials_pon.append(ident)
                    total_off_amostra += int(res_off.get("total_items") or len(lista_off))
                    if not pd.get("_somente_amostra"):
                        pd["power_fail"] = pwr_n
                        pd["los"] = los_n
                        pd["offline_outros"] = off_n
                        pd["ctos"] = ctos_p[:4]
                except Exception as exc:  # noqa: BLE001
                    logs.append(f"SmartOLT causas PON {pd['pon']} ignorado ({type(exc).__name__}).")
                    if "RateLimit" in type(exc).__name__:
                        break

        alertas_saude_olt: list[str] = []
        if olts_afetadas and (time.monotonic() - inicio) < prazo_max_s + 2.0:
            try:
                up_res = smartolt_client.obter_olts_uptime_e_temperatura() or {}
                for u in up_res.get("olts") or []:
                    oid_u = str(u.get("olt_id") or "")
                    if oid_u not in olts_afetadas:
                        continue
                    nome_u = str(u.get("olt_name") or olts_afetadas[oid_u].get("name") or oid_u)
                    if u.get("power_state") == "on_battery":
                        detalhes_v = []
                        if u.get("voltage") is not None:
                            detalhes_v.append(f"{u['voltage']} V")
                        if u.get("env_temp"):
                            detalhes_v.append(str(u["env_temp"]))
                        suf = f" ({', '.join(detalhes_v)})" if detalhes_v else ""
                        alertas_saude_olt.append(f"OLT {nome_u} em bateria{suf}")
                    elif str(u.get("uptime") or "").strip().upper() == "N/A":
                        alertas_saude_olt.append(f"OLT {nome_u} sem resposta SNMP")
                    else:
                        temp_c = _parse_temp_celsius(u.get("env_temp"))
                        if temp_c is not None and temp_c >= 55.0:
                            alertas_saude_olt.append(f"OLT {nome_u} temp alta ({temp_c:.0f} °C)")
                        up_min = _parse_uptime_minutos(u.get("uptime"))
                        if up_min is not None and up_min < 60:
                            alertas_saude_olt.append(f"OLT {nome_u} reboot recente (uptime {u.get('uptime')})")
            except Exception as exc:  # noqa: BLE001
                logs.append(f"SmartOLT uptime/energia ignorado ({type(exc).__name__}).")

        # 4. Monta frase detalhada (causas separadas, total da PON e CTOs) e sem PII para o Telegram
        partes: list[str] = []
        onus_resumo_dict: dict[str, Any] = {}
        if onus_cruzadas:
            cont_st: dict[str, int] = {}
            ctos: list[str] = []
            rx_vals: list[float] = []
            for u in onus_cruzadas:
                st = str(u.get("status") or "").strip()
                if st:
                    cont_st[st] = cont_st.get(st, 0) + 1
                odb = str(u.get("odb_name") or "").strip()
                if odb and odb not in ctos:
                    ctos.append(odb)
                rx = extrair_rx_dbm(u.get("signal_1310"))
                if rx is not None:
                    rx_vals.append(rx)
            if cont_st:
                st_txt = ", ".join(
                    f"{cnt} {st}" for st, cnt in sorted(cont_st.items(), key=lambda kv: -kv[1])[:3]
                )
                partes.append(st_txt)
            if ctos:
                ctos_txt = ", ".join(ctos[:3]) + (f" (+{len(ctos) - 3})" if len(ctos) > 3 else "")
                partes.append(f"CTO: {ctos_txt}")
            if rx_vals:
                pior_rx = min(rx_vals)
                partes.append(f"pior RX: {pior_rx:.1f} dBm")
            onus_resumo_dict = {
                "total": len(onus_cruzadas),
                "por_status": cont_st,
                "ctos": ctos[:5],
                "pior_rx_dbm": round(min(rx_vals), 2) if rx_vals else None,
            }

        if outages_casadas:
            itens_out: list[str] = []
            for p in outages_casadas[:3]:
                qtd = p["afetadas"] or p["total"]
                tot = p["total"]
                frac = f"{qtd}/{tot} offline" if tot and p["afetadas"] else f"{qtd} ONUs"
                quebra = _formatar_quebra_causas_pon(p)
                tipo_out = _formatar_causa_outage(p["causa"])
                cto_info = ""
                if p["odb_names"] and not onus_cruzadas:
                    primeiras = [c.strip() for c in p["odb_names"].split(",") if c.strip()][:2]
                    if primeiras:
                        cto_info = f", CTOs: {', '.join(primeiras)}"
                det_causa = f"{tipo_out}: {quebra}" if quebra != tipo_out else tipo_out
                itens_out.append(f"PON {p['pon']} ({frac} — {det_causa}{cto_info})")
            extra = f" (+{len(outages_casadas) - 3})" if len(outages_casadas) > 3 else ""
            rot = "PON em queda ativa" if len(outages_casadas) == 1 else f"{len(outages_casadas)} PONs em queda"
            partes.append(f"{rot}: {'; '.join(itens_out)}{extra}")

        if portas_pon_detalhe:
            itens_pd: list[str] = []
            multi_olt = len({pd.get("olt_id") for pd in portas_pon_detalhe}) > 1
            for pd in portas_pon_detalhe[:4]:
                pref_olt = f"{pd['olt_name']} " if multi_olt and pd.get("olt_name") else ""
                causas_pd: list[str] = []
                if pd.get("power_fail"):
                    causas_pd.append(f"{pd['power_fail']} energia")
                if pd.get("los"):
                    causas_pd.append(f"{pd['los']} LOS")
                if pd.get("offline_outros"):
                    causas_pd.append(f"{pd['offline_outros']} offline")
                det_off = f" · {pd['offline']} offline" if pd["offline"] else ""
                if causas_pd:
                    det_off += f" ({' · '.join(causas_pd)})"
                cto_pd = f", CTOs: {', '.join(pd['ctos'][:2])}" if pd.get("ctos") else ""
                rx_pd = f", RX médio {pd['sinal_medio']}" if pd.get("sinal_medio") else ""
                itens_pd.append(
                    f"{pref_olt}PON {pd['pon']} ({pd['online']}/{pd['total']} online{det_off}{cto_pd}{rx_pd})"
                )
            extra_pd = f" (+{len(portas_pon_detalhe) - 4})" if len(portas_pon_detalhe) > 4 else ""
            partes.append("; ".join(itens_pd) + extra_pd)

        if alertas_saude_olt:
            partes.append(" · ".join(alertas_saude_olt[:2]))

        if not partes:
            return logs

        if onus_cruzadas:
            n_onus = len(onus_cruzadas)
            rot_onu = "1 ONU cruzada" if n_onus == 1 else f"{n_onus} ONUs cruzadas"
            prefixo = f"📡 SmartOLT ({rot_onu})"
        else:
            nomes_olt = [str(o.get("name") or o.get("id")) for o in list(olts_afetadas.values())[:2]]
            prefixo = f"📡 SmartOLT ({', '.join(nomes_olt)})"

        correlacao.resumo_smartolt = f"{prefixo}: {' · '.join(partes)}."
        correlacao.detalhes_smartolt = {
            "olts": [str(o.get("name") or o.get("id")) for o in list(olts_afetadas.values())[:4]],
            "pons_citadas": sorted(f"{b}/{pt}" for b, pt in pons_citadas),
            "outages_pon": [
                {
                    "olt": p["olt_name"],
                    "pon": p["pon"],
                    "causa": p["causa"],
                    "total": p["total"],
                    "afetadas": p["afetadas"],
                    "los": p["los"],
                    "power_fail": p["power_fail"],
                    "offline": p["offline"],
                }
                for p in outages_casadas[:5]
            ],
            "portas_pon_detalhe": portas_pon_detalhe[:6],
            "alertas_saude_olt": alertas_saude_olt[:4],
            "onus_cruzadas": onus_resumo_dict or None,
            "onus_offline_pon_amostra": amostra_serials_pon,
            "total_onus_offline_amostra": total_off_amostra,
        }
        logs.append(
            f"SmartOLT: {len(onus_cruzadas)} ONU(s) cruzada(s), "
            f"{len(outages_casadas)} PON(s) em queda, {len(portas_pon_detalhe)} porta(s) detalhada(s) "
            f"e {len(alertas_saude_olt)} alerta(s) de saúde OLT."
        )
        return logs
    finally:
        if criado_aqui:
            smartolt_client.close()


# ---------------------------------------------------------------------------
# Enriquecimento determinístico de Topologia VIAMS, Alcance Zabbix e
# diagnóstico operacional (motivo provável + ação sugerida)
# ---------------------------------------------------------------------------


def diagnosticar_ocorrencia_deterministico(o: Ocorrencia) -> dict[str, str]:
    """Deriva motivo provável e ação recomendada estritamente da assinatura verificada do alerta.

    Determinístico (0 tokens, sem alucinação). Aplicado apenas a ocorrências ativas/oscilantes.
    """
    if o.estado == "RESOLVIDO":
        return {}
    prob_low = normalizar(o.problema or "")
    cat = (o.categoria or "").upper()
    ctx_topo = getattr(o, "contexto_topologico", None) or {}

    if any(k in prob_low for k in ("inbound error", "input error", "crc", "erro de entrada", "erros de entrada")):
        return {
            "motivo_suspeito": "degradação física, sujeira de conector ou sinal óptico no limite",
            "acao_recomendada": "Conferir contadores de CRC, potência RX/TX e erros físicos nas duas pontas.",
        }
    if any(k in prob_low for k in ("outbound discard", "output discard", "descarte de saida", "descartes de saida")):
        return {
            "motivo_suspeito": "pressão nas filas de saída, microburst ou limitação por QoS",
            "acao_recomendada": "Comparar filas de saída, pico de tráfego e descartes por membro do enlace.",
        }
    if any(k in prob_low for k in ("inbound discard", "input discard")):
        return {
            "motivo_suspeito": "sobrecarga de recepção ou buffer de entrada na interface",
            "acao_recomendada": "Verificar taxa de entrada, fila de recepção e capacidade efetiva da porta.",
        }
    if any(k in prob_low for k in ("bandwidth", "banda", "trafego", "saturac", "utilizacao")):
        if "90%" in prob_low or ">= 90" in prob_low or "satura" in prob_low:
            return {
                "motivo_suspeito": "demanda acima do limiar crítico (ou desvio de tráfego por rota vizinha)",
                "acao_recomendada": "Conferir tráfego sustentado, limite configurado e desvios OSPF/BGP ativos.",
            }
        return {
            "motivo_suspeito": "demanda elevada acima do limiar configurado",
            "acao_recomendada": "Acompanhar tendência de tráfego e margem de capacidade do enlace.",
        }
    if cat == "OSPF":
        return {
            "motivo_suspeito": "instabilidade do enlace ou da troca de pacotes de controle OSPF",
            "acao_recomendada": "Verificar último motivo da queda de adjacência, interface física e convergência.",
        }
    if cat == "BGP":
        grp_bgp = ctx_topo.get("grupo_bgp") or {}
        if grp_bgp.get("idle_admin"):
            return {
                "motivo_suspeito": "sessão registrada como Idle(Admin) na base topológica",
                "acao_recomendada": "Confirmar se o peer permanece em shutdown administrativo planejado.",
            }
        if "prefix" in prob_low:
            return {
                "motivo_suspeito": "variação ou perda de anúncios recebidos do peer BGP",
                "acao_recomendada": "Validar estado da sessão, filtros/políticas e prefixos anunciados pelo peer.",
            }
        return {
            "motivo_suspeito": "instabilidade da sessão BGP ou do transporte até o peer",
            "acao_recomendada": "Conferir estado do peer, último notification/reset e alcance até o vizinho.",
        }
    if cat == "OPTICO":
        return {
            "motivo_suspeito": "atenuação óptica ou degradação de transceptor/fibra",
            "acao_recomendada": "Verificar potência RX/TX nas duas pontas, conectores, patch cord e módulo óptico.",
        }
    if cat == "LINK":
        return {
            "motivo_suspeito": "queda física ou lógica do enlace",
            "acao_recomendada": "Validar status operacional da porta, sinal óptico e transceptor nas duas pontas.",
        }
    if cat == "DISPONIBILIDADE":
        return {
            "motivo_suspeito": "perda de alcance ICMP/gerência ou indisponibilidade do equipamento",
            "acao_recomendada": "Confirmar se o ativo caiu ou se houve perda de rota até o IP de gerência.",
        }
    if cat == "COLETA/SNMP":
        return {
            "motivo_suspeito": "falha de coleta/monitoramento (não confirma indisponibilidade de tráfego)",
            "acao_recomendada": "Validar resposta SNMP/ICMP e conectividade do proxy de monitoramento.",
        }
    if cat == "HARDWARE":
        return {
            "motivo_suspeito": "sobrecarga de recurso ou alerta térmico/elétrico do equipamento",
            "acao_recomendada": "Verificar CPU, memória, temperatura, ventoinhas e fontes de energia.",
        }
    return {}


def _consultar_alcance_hosts_zabbix(
    nomes_hosts: list[str],
    zabbix_client: Any | None = None,
    *,
    timeout_s: float = 3.0,
) -> dict[str, dict[str, Any]]:
    """Consulta rapidamente (somente leitura) o último icmpping no Zabbix para até 6 hosts de rota."""
    import os
    from datetime import datetime as _dt

    alvos = list(dict.fromkeys(n.strip() for n in nomes_hosts if n and n.strip()))[:6]
    if not alvos:
        return {}

    criado_aqui = zabbix_client is None
    if criado_aqui:
        if not (os.getenv("ZABBIX_URL", "").strip() and os.getenv("ZABBIX_TOKEN", "").strip()):
            return {}
        try:
            from clients.zabbix import ZabbixClient

            zabbix_client = ZabbixClient()
            zabbix_client.timeout = min(float(getattr(zabbix_client, "timeout", timeout_s)), timeout_s)
        except Exception:  # noqa: BLE001
            return {}

    try:
        hosts = zabbix_client._call("host.get", {
            "output": ["hostid", "host", "name"],
            "filter": {"host": alvos},
        }) or []
        encontrados_low = {str(h.get("host") or "").lower() for h in hosts}
        faltantes = [n for n in alvos if n.lower() not in encontrados_low]
        if faltantes:
            extras = zabbix_client._call("host.get", {
                "output": ["hostid", "host", "name"],
                "filter": {"name": faltantes},
            }) or []
            hosts.extend(extras)
        if not hosts:
            return {}

        id_para_nomes: dict[str, list[str]] = {}
        for h in hosts:
            hid = str(h.get("hostid") or "")
            if not hid:
                continue
            nomes_h = [str(h.get("host") or "").strip(), str(h.get("name") or "").strip()]
            id_para_nomes[hid] = [n for n in nomes_h if n]

        itens = zabbix_client._call("item.get", {
            "output": ["hostid", "key_", "lastvalue", "lastclock"],
            "hostids": list(id_para_nomes),
            "search": {"key_": "icmpping"},
            "filter": {"status": "0"},
        }) or []

        # Mantém apenas itens de alcance real (icmpping ou icmpping[...]), ignorando loss/sec
        melhor_por_hid: dict[str, dict[str, Any]] = {}
        for it in itens:
            k = str(it.get("key_") or "").strip().lower()
            if not (k == "icmpping" or k.startswith("icmpping[")):
                continue
            hid = str(it.get("hostid") or "")
            try:
                clock = int(it.get("lastclock") or 0)
            except (TypeError, ValueError):
                clock = 0
            if clock <= 0:
                continue
            prev = melhor_por_hid.get(hid)
            if prev is None or (k == "icmpping" and prev["key"] != "icmpping") or clock > prev["clock"]:
                val_raw = str(it.get("lastvalue") or "").strip()
                melhor_por_hid[hid] = {
                    "key": k,
                    "online": val_raw in {"1", "1.0", "1.0000"},
                    "clock": clock,
                    "horario": _dt.fromtimestamp(clock).strftime("%H:%M:%S"),
                }

        saida: dict[str, dict[str, Any]] = {}
        for hid, info in melhor_por_hid.items():
            registro = {
                "online": info["online"],
                "clock": info["clock"],
                "horario": info["horario"],
            }
            for nome_h in id_para_nomes.get(hid, []):
                saida[nome_h.lower()] = registro
        return saida
    except Exception:  # noqa: BLE001
        return {}
    finally:
        if criado_aqui and zabbix_client is not None:
            try:
                zabbix_client.close()
            except Exception:  # noqa: BLE001
                pass


def enriquecer_lote_com_topologia_e_alcance(
    correlacao: Correlacao,
    *,
    alert_store: Any | None = None,
    zabbix_client: Any | None = None,
    consultar_alcance: bool = True,
    base_topologia: Any | None = None,
) -> list[str]:
    """Enriquece cada ocorrência do lote com topologia VIAMS (rota, N-1, SPOF), diagnóstico
    determinístico, outros alertas já ativos na mesma área e alcance ICMP das pontas (Zabbix).

    Totalmente tolerante a falhas e estritamente somente leitura.
    """
    logs: list[str] = []
    if not correlacao.incidentes:
        return logs

    from noc.topologia import _curto_host, analisar_ocorrencia_topologia

    com_rota = 0
    pontas_consulta: list[str] = []
    for o in correlacao.ocorrencias:
        try:
            ctx = analisar_ocorrencia_topologia(
                o.equipamento,
                o.problema,
                ip=o.ip,
                tags=o.tags,
                categoria=o.categoria,
                base=base_topologia,
            )
        except Exception:  # noqa: BLE001
            ctx = {}
        if ctx:
            o.contexto_topologico = ctx
            rota = ctx.get("rota_afetada") or {}
            if rota:
                com_rota += 1
                for p_key in ("ponta_a", "ponta_b"):
                    p_nome = str(rota.get(p_key) or "").strip()
                    if p_nome and p_nome not in pontas_consulta:
                        pontas_consulta.append(p_nome)

        diag_det = diagnosticar_ocorrencia_deterministico(o)
        if diag_det:
            o.diagnostico_deterministico = diag_det

    if com_rota:
        logs.append(f"Topologia VIAMS: {com_rota} ocorrência(s) mapeada(s) em rotas de backbone/OSPF.")

    # Consulta outros alertas já abertos na mesma área (mesmos equipamentos ou sites)
    if alert_store is not None and hasattr(alert_store, "buscar_ativos_mesma_area"):
        try:
            eqs_lote: list[str] = []
            sites_lote: list[str] = []
            cods_lote: list[str] = []
            for o in correlacao.ocorrencias:
                if o.equipamento:
                    eqs_lote.append(o.equipamento)
                rota = (o.contexto_topologico or {}).get("rota_afetada") or {}
                for pk in ("ponta_a", "ponta_b"):
                    if rota.get(pk):
                        eqs_lote.append(str(rota[pk]))
                if o.site and o.site not in {"?", "DESCONHECIDO"}:
                    sites_lote.append(o.site)
                if o.codigo_alerta:
                    cods_lote.append(o.codigo_alerta)
            relacionados = alert_store.buscar_ativos_mesma_area(
                equipamentos=eqs_lote,
                sites=sites_lote,
                excluir_codigos=cods_lote,
                limite=5,
            )
            if relacionados:
                correlacao.ja_ativos_mesma_area = relacionados
                logs.append(f"AlertStore: {len(relacionados)} alerta(s) já ativo(s) antes na mesma área.")
        except Exception as exc:  # noqa: BLE001
            logs.append(f"Busca de ativos na mesma área ignorada ({type(exc).__name__}).")

    # Alcance ICMP rápido nas pontas de rotas de backbone afetadas (com marcação honesta "antes do alerta")
    if consultar_alcance and pontas_consulta:
        alcance_mapa = _consultar_alcance_hosts_zabbix(pontas_consulta, zabbix_client=zabbix_client)
        if alcance_mapa:
            verificados = 0
            for o in correlacao.ocorrencias:
                rota = (o.contexto_topologico or {}).get("rota_afetada") or {}
                if not rota:
                    continue
                ref_dt = o.ultima_resolucao if (o.estado == "RESOLVIDO" and o.ultima_resolucao) else o.inicio
                ref_ts = ref_dt.timestamp() if ref_dt is not None else None
                bloco_alc: list[dict[str, Any]] = []
                for p_key in ("ponta_a", "ponta_b"):
                    p_nome = str(rota.get(p_key) or "").strip()
                    info = alcance_mapa.get(p_nome.lower())
                    if not info:
                        continue
                    antes = bool(ref_ts is not None and info["clock"] < ref_ts)
                    bloco_alc.append({
                        "host": p_nome,
                        "host_curto": _curto_host(p_nome),
                        "online": info["online"],
                        "horario": info["horario"],
                        "antes_do_alerta": antes,
                    })
                if bloco_alc:
                    o.alcance = {"pontas": bloco_alc}
                    verificados += 1
            if verificados:
                logs.append(f"Zabbix alcance: {verificados} rota(s) com leitura ICMP das pontas.")
    return logs
