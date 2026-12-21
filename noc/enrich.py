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


def enriquecer_lote_com_ixc(
    correlacao: Correlacao,
    ixc_client: IXCClient | None = None,
    limite: int = 5,
    ttl_cache_s: float = 600.0,
    prazo_max_s: float = 6.0,
) -> list[str]:
    """Cruza clientes do lote com o IXC (mesmo equipamento/POP) e verifica O.S. regionais em quedas de OLT/PON.

    Preenche ``correlacao.resumo_ixc`` e ``correlacao.detalhes_ixc`` (sem PII) e retorna logs.
    Nunca correlaciona quedas de clientes de cidades/POPs diferentes da ocorrência de infraestrutura.
    """
    logs: list[str] = []
    if not correlacao.incidentes:
        return logs

    if not correlacao.alertas_clientes:
        if not _lote_tem_contexto_olt(correlacao):
            return logs
        # Queda em OLT/PON sem alertas individuais "Cliente:" no lote: consulta rápida
        # de O.S. abertas mencionando o site/localidade afetada (máx 1 chamada, sem PII).
        ocorrencias_ref = [o for o in correlacao.ocorrencias if o.estado != "RESOLVIDO"] or correlacao.ocorrencias
        termos_site: list[str] = []
        for o in ocorrencias_ref:
            st = (o.site or "").strip()
            partes_st = [p for p in re.split(r"[-_\s]+", st) if len(p) >= 4 and p.upper() not in {"LOJA", "POP", "CENTRAL", "SEDE", "IDC"}]
            candidato = partes_st[0] if partes_st else (st if len(st) >= 4 else "")
            if candidato and candidato.lower() not in {t.lower() for t in termos_site}:
                termos_site.append(candidato)
        if not termos_site:
            return logs

        criado_aqui = ixc_client is None
        try:
            if ixc_client is None:
                from clients.ixc import IXCClient as _IXCClient
                ixc_client = _IXCClient(timeout=min(4.0, prazo_max_s))
            chamados_hit: list[dict[str, Any]] = []
            termo_usado = termos_site[0]
            try:
                chamados_hit = ixc_client.buscar_chamados_recentes(
                    status="A", termo_titulo=termo_usado, rp=10
                )
            except Exception as exc:  # noqa: BLE001
                logs.append(f"IXC chamados regionais ignorado ({type(exc).__name__}).")
                return logs
            if chamados_hit:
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

    try:
        from clients.ixc import extrair_termo_busca
    except Exception as exc:  # noqa: BLE001
        return [f"Enriquecimento IXC indisponível: {exc}"]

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

    logins_relacionados: list[str] = []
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

        mesmo_equipamento = bool(eq_cliente and eq_cliente in equipamentos_infra)
        mesmo_site = bool(
            site_cliente_norm
            and site_cliente_norm not in {"", "?", "DESCONHECIDO"}
            and site_cliente_norm in sites_infra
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
    if not logins_relacionados:
        return logs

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


_RX_DBM_RE = re.compile(r"-?\d+(?:[.,]\d+)?")
_IPV4_SIMPLE_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_PALAVRAS_OLT_RE = re.compile(
    r"(?:^|[^a-z0-9])(?:olt\d*|gpon(?:[-_]?olt)?|epon(?:[-_]?olt)?|pon\d*|onus?|onts?)(?:[^a-z]|$)",
    re.IGNORECASE,
)
_PON_TRIPLA_RE = re.compile(r"(?:gpon|epon|pon)?[-_\s:]*(\d{1,2})/(\d{1,2})/(\d{1,2})\b", re.IGNORECASE)
_PON_DUPLA_RE = re.compile(r"\b(?:gpon|epon|pon)[-_:\s]+(\d{1,2})/(\d{1,2})\b", re.IGNORECASE)
_TEMP_C_RE = re.compile(r"(\d+(?:[.,]\d+)?)\s*°?\s*C?\b", re.IGNORECASE)


def _extrair_pons_dos_alertas(correlacao: Correlacao) -> set[tuple[str, str]]:
    """Extrai pares ``(board, port)`` citados nos alertas de OLT/PON (ex.: ``gpon_olt-1/2/4`` -> ``('2', '4')``)."""
    pons: set[tuple[str, str]] = set()
    for o in correlacao.ocorrencias:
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
        for o in olts:
            if normalizar(str(o.get("name") or o.get("olt_name") or "")) == n_norm:
                return o
        parciais = [
            o for o in olts
            if n_norm and (
                n_norm in normalizar(str(o.get("name") or o.get("olt_name") or ""))
                or (
                    len(normalizar(str(o.get("name") or o.get("olt_name") or ""))) >= 4
                    and normalizar(str(o.get("name") or o.get("olt_name") or "")) in n_norm
                )
            )
        ]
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


def enriquecer_lote_com_smartolt(
    correlacao: Correlacao,
    smartolt_client: Any | None = None,
    *,
    limite_onus: int = 3,
    prazo_max_s: float = 4.0,
) -> list[str]:
    """Enriquece ``correlacao.resumo_smartolt`` para o Telegram com dados do SmartOLT (somente leitura).

    Combina:
    1. Cruzamento das ONUs dos clientes com falha técnica/O.S. já verificados no IXC (via ``sn``
       paginado no banco — nunca toca a OLT ao vivo).
    2. Quedas ativas de PON (``get_outage_pons``, cache 90s) e saúde/bateria da OLT
       (``get_olts_uptime_and_env_temperature``, cache 3 min), casando a OLT por IP.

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
            smartolt_client = SmartOLTClient()
    except Exception as exc:  # noqa: BLE001
        return [f"SmartOLT indisponível: {type(exc).__name__}"]

    inicio = time.monotonic()
    limite_efetivo = max(1, min(int(limite_onus), 10))
    onus_cruzadas: list[dict[str, Any]] = []
    olts_afetadas: dict[str, dict[str, Any]] = {}

    try:
        # 1. Catálogo de OLTs (cache 30 min) para casar Zabbix/Ravicor -> SmartOLT por IP/nome
        olts_cat: list[dict[str, Any]] = []
        try:
            olts_cat = smartolt_client.listar_olts() or []
        except Exception as exc:  # noqa: BLE001
            logs.append(f"SmartOLT catálogo OLTs ignorado ({type(exc).__name__}).")

        ocorrencias_ref = [o for o in correlacao.ocorrencias if o.estado != "RESOLVIDO"] or correlacao.ocorrencias
        for o in ocorrencias_ref:
            hit = encontrar_olt_smartolt(olts_cat, ip=o.ip, nome=o.equipamento, site=o.site)
            if hit and hit.get("id") is not None:
                olts_afetadas[str(hit["id"])] = hit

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

        # 3b. Se o alerta citou PON(s) específica(s) que não estão em get_outage_pons (ex.: queda parcial),
        # faz 1 leitura cacheada da tabela de portas PON da OLT para trazer online/total e sinal médio.
        portas_pon_detalhe: list[dict[str, Any]] = []
        pons_faltantes = pons_citadas - pons_citadas_encontradas
        if (
            pons_faltantes
            and len(olts_afetadas) == 1
            and (time.monotonic() - inicio) < prazo_max_s
            and hasattr(smartolt_client, "obter_portas_pon_olt")
        ):
            oid_unica = next(iter(olts_afetadas))
            try:
                portas_olt = smartolt_client.obter_portas_pon_olt(oid_unica) or []
                for porta in portas_olt:
                    bp_p = (str(porta.get("board") or ""), str(porta.get("port") or ""))
                    if bp_p in pons_faltantes:
                        tot_p = int(porta.get("onus_count") or 0)
                        on_p = int(porta.get("online_onus_count") or 0)
                        portas_pon_detalhe.append({
                            "pon": f"{bp_p[0]}/{bp_p[1]}",
                            "status_operacional": str(porta.get("operational_status") or "?"),
                            "total": tot_p,
                            "online": on_p,
                            "offline": max(0, tot_p - on_p),
                            "sinal_medio": porta.get("average_signal"),
                        })
            except Exception as exc:  # noqa: BLE001
                logs.append(f"SmartOLT detalhe PON ignorado ({type(exc).__name__}).")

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
            itens_pd = [
                f"PON {pd['pon']} ({pd['online']}/{pd['total']} online, status {pd['status_operacional']}"
                + (f", RX médio {pd['sinal_medio']}" if pd.get("sinal_medio") else "")
                + ")"
                for pd in portas_pon_detalhe[:2]
            ]
            partes.append("Portas citadas: " + "; ".join(itens_pd))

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
            "portas_pon_detalhe": portas_pon_detalhe[:4],
            "alertas_saude_olt": alertas_saude_olt[:4],
            "onus_cruzadas": onus_resumo_dict or None,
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
