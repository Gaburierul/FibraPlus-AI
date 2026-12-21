"""
Catálogo de ferramentas somente leitura (Read-Only) do NOC FibraPlus.

Fachada de compatibilidade sobre o subpacote modular ``noc.tools``
(Zabbix, IXC Provedor, Ravicor v7.2, SmartOLT e diagnóstico unificado).
"""
from __future__ import annotations

import json
from typing import Any

from noc.tools.comum import MAX_CHARS_RETORNO_FERRAMENTA, RAIZ, _truncar_saida
from noc.tools.ixc import (
    _tool_ixc_chamados_recentes,
    _tool_ixc_clientes_fibra,
    _tool_ixc_diagnosticar_cliente,
    _tool_ixc_historico_radius,
)
from noc.tools.ravicor import (
    _tool_ravicor_concentradoras,
    _tool_ravicor_consultar,
    _tool_ravicor_flow,
    _tool_ravicor_infra_servicos,
    _tool_ravicor_olts,
)
from noc.tools.schemas import ROTULOS_FERRAMENTAS, TOOLS_DECLARATIONS
from noc.tools.smartolt import (
    _tool_smartolt_olts,
    _tool_smartolt_onu,
    obter_resumo_smartolt_para_host,
)
from noc.tools.unificado import (
    _tool_noc_consultar_topologia,
    _tool_noc_diagnosticar_cliente,
    _tool_noc_saude_e_logs,
)
from noc.tools.zabbix import (
    _buscar_ips_host_zabbix_cache,
    _filtrar_eventos_inteligente,
    _obter_catalogo_hosts_zabbix,
    _tool_zabbix_buscar_hosts,
    _tool_zabbix_historico_eventos,
    _tool_zabbix_historico_metrica,
    _tool_zabbix_metricas_host,
    _tool_zabbix_problemas_ativos,
    _tool_zabbix_resumo_olt_pon,
    limpar_cache_hosts_zabbix,
)

__all__ = [
    "MAX_CHARS_RETORNO_FERRAMENTA",
    "RAIZ",
    "ROTULOS_FERRAMENTAS",
    "TOOLS_DECLARATIONS",
    "_HANDLERS",
    "_buscar_ips_host_zabbix_cache",
    "_filtrar_eventos_inteligente",
    "_obter_catalogo_hosts_zabbix",
    "_resumir_execucao",
    "_truncar_saida",
    "executar_ferramenta",
    "limpar_cache_hosts_zabbix",
    "obter_resumo_smartolt_para_host",
]


_HANDLERS = {
    "zabbix_problemas_ativos": _tool_zabbix_problemas_ativos,
    "zabbix_historico_eventos": _tool_zabbix_historico_eventos,
    "zabbix_buscar_hosts": _tool_zabbix_buscar_hosts,
    "zabbix_metricas_host": _tool_zabbix_metricas_host,
    "zabbix_historico_metrica": _tool_zabbix_historico_metrica,
    "zabbix_resumo_olt_pon": _tool_zabbix_resumo_olt_pon,
    "ixc_diagnosticar_cliente": _tool_ixc_diagnosticar_cliente,
    "ixc_historico_radius": _tool_ixc_historico_radius,
    "ixc_clientes_fibra": _tool_ixc_clientes_fibra,
    "ixc_chamados_recentes": _tool_ixc_chamados_recentes,
    "ravicor_consultar": _tool_ravicor_consultar,
    "ravicor_olts": _tool_ravicor_olts,
    "ravicor_flow": _tool_ravicor_flow,
    "ravicor_concentradoras": _tool_ravicor_concentradoras,
    "ravicor_infra_servicos": _tool_ravicor_infra_servicos,
    "smartolt_olts": _tool_smartolt_olts,
    "smartolt_onu": _tool_smartolt_onu,
    "noc_diagnosticar_cliente": _tool_noc_diagnosticar_cliente,
    "noc_saude_e_logs": _tool_noc_saude_e_logs,
    "noc_consultar_topologia": _tool_noc_consultar_topologia,
}


def executar_ferramenta(nome: str, argumentos: dict[str, Any] | None = None) -> tuple[bool, str, str]:
    """Executa uma ferramenta somente leitura do catálogo e retorna ``(ok, json_resultado, resumo_curto)``."""
    handler = _HANDLERS.get(nome)
    if handler is None:
        erro_json = json.dumps({"ok": False, "erro": f"Ferramenta desconhecida: {nome!r}"}, ensure_ascii=False)
        return False, erro_json, f"Ferramenta desconhecida: {nome}"

    args_seguros = argumentos if isinstance(argumentos, dict) else {}
    try:
        dados = handler(args_seguros)
        ok = bool(dados.get("ok", True))
        resumo = _resumir_execucao(nome, dados)
        return ok, _truncar_saida(dados), resumo
    except Exception as exc:  # noqa: BLE001
        msg = f"{type(exc).__name__}: {str(exc)[:220]}"
        erro_json = json.dumps({"ok": False, "erro": msg}, ensure_ascii=False)
        return False, erro_json, msg


def _resumir_execucao(nome: str, dados: dict[str, Any]) -> str:
    if not dados.get("ok", True):
        return str(dados.get("erro", "Falha na consulta"))[:140]
    if nome == "zabbix_problemas_ativos":
        return f"{dados.get('total_infra', 0)} infra / {dados.get('total_clientes', 0)} clientes ativos"
    if nome == "zabbix_historico_eventos":
        return f"{dados.get('total_grupos', 0)} grupos ({dados.get('ativos_na_janela', 0)} ativos)"
    if nome == "zabbix_buscar_hosts":
        return f"{dados.get('total', 0)} hosts encontrados"
    if nome == "zabbix_metricas_host":
        if dados.get("modo") == "lote":
            ok_cnt = sum(1 for r in (dados.get("resultados") or []) if r.get("ok"))
            return f"Métricas coletadas em {ok_cnt}/{dados.get('total_hosts', 0)} equipamentos"
        return f"{dados.get('total_encontradas', 0)} métricas em {dados.get('host', '?')}"
    if nome == "zabbix_historico_metrica":
        return f"{len(dados.get('series') or [])} séries analisadas em {dados.get('host', '?')}"
    if nome == "zabbix_resumo_olt_pon":
        tot = dados.get("totais") or {}
        return f"{dados.get('host', '?')}: {tot.get('online', 0)}/{tot.get('provisionadas', 0)} online, {tot.get('loss', 0)} LOSS"
    if nome == "ixc_diagnosticar_cliente":
        return f"{dados.get('status_operacional', '?')} — {dados.get('termo_buscado', '?')}"
    if nome == "ixc_historico_radius":
        return f"{dados.get('total', 0)} sessões radacct"
    if nome == "ixc_clientes_fibra":
        return f"{dados.get('total', 0)} registros de fibra"
    if nome == "ixc_chamados_recentes":
        return f"{dados.get('total', 0)} Ordens de Serviço"
    if nome == "ravicor_consultar":
        if "total" in dados:
            return f"{dados.get('total', 0)} registros encontrados no Ravicor"
        return (
            f"{dados.get('total_concentradoras', 0)} concentradoras, "
            f"{dados.get('total_olts', 0)} OLTs e {dados.get('total_grupos', 0)} grupos"
        )
    if nome == "ravicor_olts":
        m = dados.get("modo")
        if m == "olt":
            return f"{(dados.get('olt') or {}).get('name', '?')}: {dados.get('total_onts', 0)} ONTs"
        if m == "onts_down":
            return f"{dados.get('total_filtrado', 0)} ONTs down (total servidor {dados.get('total_geral_servidor', 0)})"
        if m == "sinal_baixo":
            return f"{dados.get('total_filtrado', 0)} ONTs em sinal baixo"
        if m == "buscar_ont":
            return f"{dados.get('total', 0)} ONTs localizadas no Ravicor"
        return (
            f"{dados.get('total_olts', 0)} OLTs, "
            f"{dados.get('total_incidentes_pon', 0)} incidentes PON e "
            f"{len(dados.get('olts_fora') or [])} OLT(s) fora"
        )
    if nome == "ravicor_flow":
        m = dados.get("modo")
        if m == "anomalias":
            return f"{dados.get('total_encontradas', 0)} anomalias no Flow"
        if m == "eventos":
            return f"{dados.get('total_encontrados', 0)} eventos DDoS no Flow"
        if m == "ao_vivo":
            return f"Flow ao vivo: {dados.get('total_in', '-')} IN / {dados.get('total_out', '-')} OUT"
        if m == "top":
            return "Ranking Top tráfego/ASNs no Flow"
        if m == "bgp":
            return f"{len(dados.get('route_peers') or [])} peers BGP no Flow"
        if m == "saude":
            return f"Coletor Flow {'online' if dados.get('coletor_online') else 'offline'} · {dados.get('flows_por_seg', 0)} flows/s · {dados.get('deteccoes_ativas', 0)} detecções ativas"
        if m == "detalhe_evento":
            return f"Detalhes do evento DDoS #{dados.get('event_id', '?')}"
        if m == "exporters":
            return f"{dados.get('total', 0)} exporters sFlow/NetFlow"
        return (
            f"Flow {dados.get('trafego_in', '-')} IN · "
            f"{dados.get('anomalias_ativas_total', 0)} anomalias · "
            f"{dados.get('eventos_ddos_ativos', 0)} eventos DDoS ativos"
        )
    if nome == "ravicor_concentradoras":
        m = dados.get("modo")
        if m == "usuario":
            return f"{dados.get('total_encontrados', 0)} sessão(ões) localizada(s) para {dados.get('username_buscado', '?')}"
        if m == "offline":
            return f"{dados.get('total_offline_filtrado', 0)} usuários PPPoE offline"
        return (
            f"{dados.get('total_concentradoras', 0)} BRAS · "
            f"{dados.get('usuarios_online', 0)} online / {dados.get('usuarios_offline', 0)} offline"
        )
    if nome == "ravicor_infra_servicos":
        m = dados.get("modo")
        if m == "sites_externos":
            return f"{dados.get('total_sondas', 0)} sondas externas · {dados.get('total_com_falha', 0)} com falha"
        if m == "historico_sensor":
            lat = (dados.get("latencia_ms") or {}).get("media")
            alvo = (dados.get("alvo") or {}).get("dispositivo") or f"sensor {dados.get('sensor_id', '?')}"
            return f"Histórico {alvo}: {dados.get('total_amostras', 0)} amostras" + (f" (média {lat} ms)" if lat is not None else "")
        if m == "dispositivo":
            return f"{dados.get('total_dispositivos', 1)} dispositivo(s) detalhado(s) no Ravicor"
        if m == "topologia":
            return f"{dados.get('total_grupos', 0)} grupos · {len(dados.get('sensores_com_falha') or [])} sensor(es) com falha"
        if m == "ipdocs_rbl":
            return f"{dados.get('total_blocos', 0)} blocos CIDR · {dados.get('total_ips_em_rbl_servidor', 0)} IPs em RBL"
        if m == "dns":
            return f"DNS Unbound + {len(dados.get('dominios_autoritativos') or [])} domínios autoritativos"
        if m == "servicos":
            return f"{dados.get('total_servicos', 0)} serviços monitorados ({dados.get('alertas_abertos', 0)} alertas)"
        return (
            f"{dados.get('total_dispositivos', 0)} dispositivos · "
            f"{dados.get('total_alertas_ativos', 0)} alertas ativos"
        )
    if nome == "smartolt_olts":
        m = dados.get("modo")
        if m == "cota":
            c = dados.get("cota") or {}
            return f"Cota SmartOLT: {c.get('chamadas_ultima_hora', 0)}/{c.get('limite_local_hora', '?')} req/h (cache={c.get('chamadas_economizadas_cache', 0)})"
        if m == "outages":
            return f"{dados.get('total_pons_outage', 0)} PON(s) em queda ativa no SmartOLT"
        if m == "olt":
            t = dados.get("totais_pon") or {}
            return f"{(dados.get('olt') or {}).get('name', '?')}: {t.get('online_onus', 0)}/{t.get('total_onus', 0)} ONUs online"
        if m == "nao_configuradas":
            return f"{dados.get('total', 0)} ONU(s) aguardando autorização"
        if m in {"sinal_baixo", "offline"}:
            return f"{len(dados.get('onus') or [])} de {dados.get('total_items', 0)} ONUs ({m})"
        out = dados.get("outages") or {}
        return f"{dados.get('total_olts', 0)} OLTs · {out.get('total_pons_outage', 0)} PON(s) em queda ativa"
    if nome == "smartolt_onu":
        m = dados.get("modo")
        if m == "buscar":
            return f"{len(dados.get('onus') or [])} ONU(s) localizada(s) no SmartOLT"
        if m == "historico":
            pct = (dados.get("summary") or {}).get("online_percent")
            return f"Histórico {dados.get('external_id', '?')}: {pct}% online"
        if m == "tempo_real":
            st = (dados.get("status_ao_vivo") or {}).get("onu_status")
            sig = (dados.get("sinal_ao_vivo") or {}).get("onu_signal_1310")
            return f"Ao vivo {dados.get('external_id', '?')}: {st} ({sig or '-'})"
        if m == "mac":
            return f"{len(dados.get('matches') or [])} correspondência(s) para MAC {dados.get('mac_address', '?')}"
        return f"Detalhes da ONU {dados.get('external_id', '?')}"
    if nome == "noc_diagnosticar_cliente":
        fontes = "+".join(dados.get("fontes_consultadas") or []) or "nenhuma"
        st_ixc = (dados.get("ixc") or {}).get("status_operacional") or "?"
        st_so = (dados.get("smartolt") or {}).get("status")
        extra_so = f" / SO:{st_so}" if st_so else ""
        return f"[{fontes}] {st_ixc}{extra_so} — {dados.get('termo', '?')}"
    if nome == "noc_saude_e_logs":
        return f"{len(dados.get('envios_recentes') or [])} lotes recentes do webhook"
    if nome == "noc_consultar_topologia":
        if dados.get("equipamento"):
            eq = dados["equipamento"]
            return f"{eq.get('nome', '?')} ({eq.get('papel', '?')}, {len(dados.get('ospf_saida') or [])} OSPF)"
        if dados.get("regra"):
            return f"{dados['regra'].get('codigo', '?')} — {dados['regra'].get('titulo', '')[:60]}"
        return f"Base {dados.get('data_base', 'VIAMS')} consultada"
    return "Consulta concluída"

