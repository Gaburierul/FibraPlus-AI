"""Ferramentas somente leitura do Zabbix e cache em memória de hosts/hostgroups."""
from __future__ import annotations

import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from typing import Any

from noc.consulta import FUSO, SEVERIDADES, agrupar, buscar_ativos, buscar_historico
from noc.parser import normalizar
from noc.tools.comum import _fmt_clock, _fmt_valor_metrica, _parse_data_hora_local


_CACHE_HOSTS_LOCK = threading.Lock()


_CACHE_HOSTS_TS: float = 0.0


_CACHE_HOSTS_DATA: list[dict[str, Any]] = []


_CACHE_HOSTS_TTL_S = 300.0


def limpar_cache_hosts_zabbix() -> None:
    """Limpa o cache em memória do catálogo de hosts/grupos do Zabbix."""
    global _CACHE_HOSTS_TS, _CACHE_HOSTS_DATA
    with _CACHE_HOSTS_LOCK:
        _CACHE_HOSTS_TS = 0.0
        _CACHE_HOSTS_DATA = []


def _obter_catalogo_hosts_zabbix(zbx: Any) -> list[dict[str, Any]]:
    """Carrega e mantém em cache (5 min) todos os hosts com interfaces e hostgroups (cidades/POPs)."""
    global _CACHE_HOSTS_TS, _CACHE_HOSTS_DATA
    agora = time.monotonic()
    with _CACHE_HOSTS_LOCK:
        if _CACHE_HOSTS_DATA and (agora - _CACHE_HOSTS_TS) < _CACHE_HOSTS_TTL_S:
            return _CACHE_HOSTS_DATA

    brutos = zbx.get_hosts(search=None, limit=2000, with_interfaces=True, with_groups=True)
    catalogo: list[dict[str, Any]] = []
    for h in brutos or []:
        ips = sorted({
            str(iface.get("ip", "")).strip()
            for iface in (h.get("interfaces") or [])
            if iface.get("ip") and iface.get("ip") != "127.0.0.1"
        })
        grupos = [
            str(g.get("name", "")).strip()
            for g in (h.get("hostgroups") or h.get("groups") or [])
            if g.get("name")
        ]
        nome = str(h.get("name") or h.get("host") or "")
        host_tec = str(h.get("host") or "")
        texto_norm = normalizar(" ".join([nome, host_tec, *ips, *grupos]))
        catalogo.append({
            "hostid": h.get("hostid"),
            "name": nome,
            "host": host_tec,
            "monitorado": str(h.get("status", "0")) == "0",
            "ips": ips,
            "grupos": grupos,
            "_texto_norm": texto_norm,
        })

    with _CACHE_HOSTS_LOCK:
        _CACHE_HOSTS_TS = agora
        _CACHE_HOSTS_DATA = catalogo
    return catalogo


def _buscar_ips_host_zabbix_cache(alvo: str = "", hostid: str | None = None) -> list[str]:
    """Lê IPs do catálogo em memória do Zabbix sem fazer requisição HTTP."""
    with _CACHE_HOSTS_LOCK:
        catalogo = list(_CACHE_HOSTS_DATA)
    if not catalogo:
        return []
    if hostid:
        hid = str(hostid).strip()
        for h in catalogo:
            if str(h.get("hostid") or "") == hid:
                return list(h.get("ips") or [])
    t = (alvo or "").strip()
    if not t:
        return []
    t_low = t.lower()
    for h in catalogo:
        if str(h.get("host") or "").lower() == t_low or str(h.get("name") or "").lower() == t_low:
            return list(h.get("ips") or [])
    t_norm = normalizar(t)
    parciais = [
        h for h in catalogo
        if t_norm and (t_norm == normalizar(str(h.get("name") or "")) or t_norm == normalizar(str(h.get("host") or "")))
    ]
    if len(parciais) == 1:
        return list(parciais[0].get("ips") or [])
    return []


def _filtrar_eventos_inteligente(
    eventos: list[Any],
    *,
    termos: list[str],
    excluir: list[str],
    escopo: str,
    qualquer_termo: bool,
    grupos_por_host: dict[str, str],
) -> list[Any]:
    """Filtra eventos por escopo, inclusão (AND ou OR) e exclusão considerando também os hostgroups (cidades)."""
    incluir_n = [normalizar(t) for t in termos if t.strip()]
    excluir_n = [normalizar(t) for t in excluir if t.strip()]
    resultado = []
    for e in eventos:
        if escopo == "infra" and e.eh_cliente:
            continue
        if escopo == "clientes" and not e.eh_cliente:
            continue
        texto = e.texto_busca()
        extra_grupos = grupos_por_host.get(e.host.lower()) or grupos_por_host.get(e.host_tecnico.lower()) or ""
        if extra_grupos:
            texto = f"{texto} {extra_grupos}"
        if incluir_n:
            casou = any(t in texto for t in incluir_n) if qualquer_termo else all(t in texto for t in incluir_n)
            if not casou:
                continue
        if excluir_n and any(t in texto for t in excluir_n):
            continue
        resultado.append(e)
    return resultado


def _mapa_grupos_por_host(zbx: Any) -> dict[str, str]:
    try:
        catalogo = _obter_catalogo_hosts_zabbix(zbx)
    except Exception:  # noqa: BLE001
        return {}
    mapa: dict[str, str] = {}
    for h in catalogo:
        g_norm = normalizar(" ".join(h.get("grupos") or []))
        if not g_norm:
            continue
        if h.get("name"):
            mapa[h["name"].lower()] = g_norm
        if h.get("host"):
            mapa[h["host"].lower()] = g_norm
    return mapa


def _tool_zabbix_problemas_ativos(args: dict[str, Any]) -> dict[str, Any]:
    from clients.zabbix import ZabbixClient

    termos = [str(t) for t in (args.get("termos") or []) if str(t).strip()]
    excluir = [str(t) for t in (args.get("excluir") or []) if str(t).strip()]
    qualquer_termo = bool(args.get("qualquer_termo", False))
    escopo = str(args.get("escopo") or "infra").strip().lower()
    if escopo not in {"infra", "clientes", "todos"}:
        escopo = "infra"
    sev_min = max(0, min(int(args.get("severidade_min", 2)), 5))
    limite = max(1, min(int(args.get("limite", 60)), 150))

    with ZabbixClient() as zbx:
        eventos, avisos = buscar_ativos(zbx, severidade_min=sev_min)
        grupos_mapa = _mapa_grupos_por_host(zbx) if (termos or excluir) else {}
    selecionados = _filtrar_eventos_inteligente(
        eventos,
        termos=termos,
        excluir=excluir,
        escopo=escopo,
        qualquer_termo=qualquer_termo,
        grupos_por_host=grupos_mapa,
    )
    grupos = agrupar(selecionados)
    ordenar = str(args.get("ordenar") or ("horario" if escopo == "todos" else "severidade")).strip().lower()
    if ordenar == "horario":
        grupos.sort(key=lambda g: (-g.ultimo.clock, -g.severidade))
    else:
        grupos.sort(key=lambda g: (-g.severidade, -g.ultimo.clock))

    infra_total = sum(1 for g in grupos if not g.eh_cliente)
    clientes_total = sum(1 for g in grupos if g.eh_cliente)
    itens = []
    for g in grupos[:limite]:
        item: dict[str, Any] = {
            "host": g.host,
            "problema": g.problema,
            "severidade": SEVERIDADES.get(g.severidade, str(g.severidade)),
            "severidade_num": g.severidade,
            "tipo": "cliente" if g.eh_cliente else "infra",
            "clock": g.ultimo.clock,
            "desde": g.ultimo.horario.strftime("%d/%m/%Y %H:%M:%S"),
        }
        if g.ultimo.tags:
            item["tags"] = g.ultimo.tags
        itens.append(item)
    return {
        "ok": True,
        "consulta_em": datetime.now(FUSO).strftime("%d/%m/%Y %H:%M:%S"),
        "escopo": escopo,
        "ordenacao": ordenar,
        "total_grupos": len(grupos),
        "total_infra": infra_total,
        "total_clientes": clientes_total,
        "exibindo": len(itens),
        "avisos": avisos,
        "problemas": itens,
    }


def _tool_zabbix_historico_eventos(args: dict[str, Any]) -> dict[str, Any]:
    from clients.zabbix import ZabbixClient

    agora_ts = int(time.time())
    desde_str = str(args.get("desde") or "").strip()
    ate_str = str(args.get("ate") or "").strip()
    if desde_str:
        inicio_ts = _parse_data_hora_local(desde_str)
        fim_ts = _parse_data_hora_local(ate_str) if ate_str else agora_ts
    else:
        horas = float(args.get("horas", 2))
        horas = max(0.1, min(horas, 168.0))
        fim_ts = agora_ts
        inicio_ts = int(fim_ts - horas * 3600)

    if fim_ts < inicio_ts:
        raise ValueError("A data final ('ate') deve ser posterior à data inicial ('desde').")
    if (fim_ts - inicio_ts) > 14 * 86400:
        raise ValueError("Janela máxima permitida para histórico de eventos é de 14 dias.")

    termos = [str(t) for t in (args.get("termos") or []) if str(t).strip()]
    excluir = [str(t) for t in (args.get("excluir") or []) if str(t).strip()]
    qualquer_termo = bool(args.get("qualquer_termo", False))
    escopo = str(args.get("escopo") or "infra").strip().lower()
    if escopo not in {"infra", "clientes", "todos"}:
        escopo = "infra"
    sev_min = max(0, min(int(args.get("severidade_min", 2)), 5))
    limite = max(1, min(int(args.get("limite", 60)), 150))

    with ZabbixClient() as zbx:
        eventos, avisos = buscar_historico(zbx, inicio_ts, fim_ts, severidade_min=sev_min)
        grupos_mapa = _mapa_grupos_por_host(zbx) if (termos or excluir) else {}
    selecionados = _filtrar_eventos_inteligente(
        eventos,
        termos=termos,
        excluir=excluir,
        escopo=escopo,
        qualquer_termo=qualquer_termo,
        grupos_por_host=grupos_mapa,
    )
    grupos = agrupar(selecionados)
    grupos.sort(key=lambda g: (not g.ativo, -g.severidade, -g.problemas, -g.ultimo.clock))

    flapping = [
        {
            "host": g.host,
            "problema": g.problema,
            "quedas": g.problemas,
            "resolucoes": g.resolucoes,
            "ativo": g.ativo,
            "primeira": g.primeiro.horario.strftime("%d/%m %H:%M:%S"),
            "ultima": g.ultimo.horario.strftime("%d/%m %H:%M:%S"),
        }
        for g in sorted((x for x in grupos if x.flapping), key=lambda x: -x.problemas)[:20]
    ]

    cont_host: dict[str, int] = {}
    for g in grupos:
        cont_host[g.host] = cont_host.get(g.host, 0) + g.problemas
    top_hosts = [
        {"host": h, "quedas": q}
        for h, q in sorted(cont_host.items(), key=lambda item: -item[1])[:12]
    ]

    itens = []
    for g in grupos[:limite]:
        item: dict[str, Any] = {
            "host": g.host,
            "problema": g.problema,
            "severidade": SEVERIDADES.get(g.severidade, str(g.severidade)),
            "status": "ATIVO" if g.ativo else "RESOLVIDO",
            "quedas": g.problemas,
            "resolucoes": g.resolucoes,
            "primeiro": g.primeiro.horario.strftime("%d/%m %H:%M:%S"),
            "ultimo": g.ultimo.horario.strftime("%d/%m %H:%M:%S"),
        }
        if not g.ativo:
            item["duracao_aprox_s"] = max(0, g.ultimo.clock - g.primeiro.clock)
        if g.ultimo.tags:
            item["tags"] = g.ultimo.tags
        itens.append(item)
    ativos_cnt = sum(1 for g in grupos if g.ativo)
    return {
        "ok": True,
        "periodo": f"{_fmt_clock(inicio_ts, '%d/%m/%Y %H:%M')} até {_fmt_clock(fim_ts, '%d/%m/%Y %H:%M')}",
        "escopo": escopo,
        "eventos_lidos": len(eventos),
        "eventos_filtrados": len(selecionados),
        "total_grupos": len(grupos),
        "ativos_na_janela": ativos_cnt,
        "resolvidos_na_janela": len(grupos) - ativos_cnt,
        "flapping": flapping,
        "top_hosts": top_hosts,
        "grupos": itens,
        "avisos": avisos,
    }


def _tool_zabbix_buscar_hosts(args: dict[str, Any]) -> dict[str, Any]:
    from clients.zabbix import ZabbixClient

    busca_unica = str(args.get("busca") or "").strip()
    buscas_lista = [str(b).strip() for b in (args.get("buscas") or []) if str(b).strip()]
    if busca_unica and busca_unica not in buscas_lista:
        buscas_lista.insert(0, busca_unica)
    termos_norm = [normalizar(t) for t in buscas_lista if normalizar(t)]
    limite = max(1, min(int(args.get("limite", 50)), 200))

    with ZabbixClient() as zbx:
        catalogo = _obter_catalogo_hosts_zabbix(zbx)

    lista = []
    for h in catalogo:
        if termos_norm and not any(t in h["_texto_norm"] for t in termos_norm):
            continue
        lista.append({
            "hostid": h["hostid"],
            "name": h["name"],
            "host": h["host"],
            "monitorado": h["monitorado"],
            "ips": h["ips"],
            "grupos": h["grupos"],
        })
    lista.sort(key=lambda x: (x["name"] or "").lower())
    return {
        "ok": True,
        "buscas": buscas_lista or ["*"],
        "total": len(lista),
        "exibindo": min(len(lista), limite),
        "hosts": lista[:limite],
    }


def _resolver_host_com_cache(zbx: Any, host_alvo: str) -> dict[str, Any] | None:
    """Resolve host via catálogo em cache (0 ms de rede) com fallback para zbx.resolve_host."""
    termo = (host_alvo or "").strip()
    if not termo:
        return None
    try:
        catalogo = _obter_catalogo_hosts_zabbix(zbx)
    except Exception:  # noqa: BLE001
        catalogo = []

    if catalogo:
        if termo.isdigit():
            for h in catalogo:
                if str(h.get("hostid") or "") == termo:
                    return {"hostid": h["hostid"], "name": h["name"], "host": h["host"]}
        termo_norm = normalizar(termo)
        for h in catalogo:
            if normalizar(h.get("name") or "") == termo_norm or normalizar(h.get("host") or "") == termo_norm:
                return {"hostid": h["hostid"], "name": h["name"], "host": h["host"]}
        parciais = [
            h for h in catalogo
            if termo_norm and (
                termo_norm in normalizar(h.get("name") or "")
                or termo_norm in normalizar(h.get("host") or "")
            )
        ]
        if parciais:
            parciais.sort(
                key=lambda h: (
                    not normalizar(h.get("name") or "").startswith(termo_norm),
                    len(h.get("name") or ""),
                )
            )
            escolhido = parciais[0]
            return {"hostid": escolhido["hostid"], "name": escolhido["name"], "host": escolhido["host"]}

    return zbx.resolve_host(termo)


def _coletar_metricas_unico_host(
    zbx: Any,
    host_alvo: str,
    filtros_raw: list[Any],
    filtro_chave: str | None,
    limite: int,
) -> dict[str, Any]:
    filtros = [normalizar(str(f)) for f in filtros_raw if str(f).strip()]
    host = _resolver_host_com_cache(zbx, host_alvo)
    if not host:
        return {"ok": False, "host_solicitado": host_alvo, "erro": f"Host não encontrado no Zabbix: {host_alvo!r}"}
    itens = zbx.get_items(host["hostid"], search_key=filtro_chave, limit=5000)

    filtrados = []
    for it in sorted(itens, key=lambda x: x.get("name", "")):
        nome = it.get("name", "")
        if filtros and not any(p in normalizar(nome) for p in filtros):
            continue
        val_fmt = _fmt_valor_metrica(nome, it.get("lastvalue"), it.get("units", ""))
        item: dict[str, Any] = {
            "nome": nome,
            "valor": val_fmt,
            "atualizado_em": _fmt_clock(it.get("lastclock")),
        }
        if str(it.get("lastvalue", "")).strip() and val_fmt != str(it.get("lastvalue", "")).strip():
            item["valor_bruto"] = it.get("lastvalue")
        filtrados.append(item)
    return {
        "ok": True,
        "host": host.get("name") or host.get("host"),
        "hostid": host.get("hostid"),
        "total_encontradas": len(filtrados),
        "exibindo": min(len(filtrados), limite),
        "metricas": filtrados[:limite],
    }


def _tool_zabbix_metricas_host(args: dict[str, Any]) -> dict[str, Any]:
    from clients.zabbix import ZabbixClient

    consultas_raw = args.get("consultas")
    hosts_raw = args.get("hosts")
    filtros_padrao = list(args.get("filtros") or [])
    filtro_chave_padrao = str(args.get("filtro_chave") or "").strip() or None

    lote: list[tuple[str, list[Any], str | None]] = []
    if isinstance(consultas_raw, list) and consultas_raw:
        for item in consultas_raw[:8]:
            if isinstance(item, dict) and str(item.get("host") or "").strip():
                h_nome = str(item["host"]).strip()
                f_item = list(item.get("filtros") or filtros_padrao)
                fk_item = str(item.get("filtro_chave") or "").strip() or filtro_chave_padrao
                lote.append((h_nome, f_item, fk_item))
    elif isinstance(hosts_raw, list) and hosts_raw:
        for h_nome in hosts_raw[:8]:
            if str(h_nome).strip():
                lote.append((str(h_nome).strip(), filtros_padrao, filtro_chave_padrao))

    if lote:
        limite_lote = max(1, min(int(args.get("limite", 35)), 80))
        # Aquece o cache de hosts uma única vez antes de disparar o pool paralelo
        with ZabbixClient() as zbx_warm:
            try:
                _obter_catalogo_hosts_zabbix(zbx_warm)
            except Exception:  # noqa: BLE001
                pass

        def _exec_item(pedido: tuple[str, list[Any], str | None]) -> dict[str, Any]:
            h_nome, f_item, fk_item = pedido
            with ZabbixClient() as zbx_local:
                return _coletar_metricas_unico_host(zbx_local, h_nome, f_item, fk_item, limite_lote)

        if len(lote) > 1:
            with ThreadPoolExecutor(max_workers=min(5, len(lote))) as pool:
                resultados = list(pool.map(_exec_item, lote))
        else:
            resultados = [_exec_item(lote[0])]
        return {
            "ok": any(r.get("ok") for r in resultados),
            "modo": "lote",
            "total_hosts": len(resultados),
            "resultados": resultados,
        }

    host_alvo = str(args.get("host") or "").strip()
    if not host_alvo:
        return {"ok": False, "erro": "Informe 'host', 'hosts' ou 'consultas' em zabbix_metricas_host."}
    limite = max(1, min(int(args.get("limite", 80)), 180))
    with ZabbixClient() as zbx:
        return _coletar_metricas_unico_host(zbx, host_alvo, filtros_padrao, filtro_chave_padrao, limite)


def _tool_zabbix_historico_metrica(args: dict[str, Any]) -> dict[str, Any]:
    from clients.zabbix import ZabbixClient

    host_alvo = str(args.get("host") or "").strip()
    filtros = [normalizar(str(f)) for f in (args.get("filtros_metrica") or []) if str(f).strip()]
    if not filtros:
        return {"ok": False, "erro": "Informe ao menos um trecho em 'filtros_metrica'."}

    agora_ts = int(time.time())
    desde_str = str(args.get("desde") or "").strip()
    ate_str = str(args.get("ate") or "").strip()
    if desde_str:
        inicio_ts = _parse_data_hora_local(desde_str)
        fim_ts = _parse_data_hora_local(ate_str) if ate_str else agora_ts
    else:
        horas = max(0.25, min(float(args.get("horas", 3)), 168.0))
        fim_ts = agora_ts
        inicio_ts = int(fim_ts - horas * 3600)

    max_itens = max(1, min(int(args.get("max_itens", 8)), 15))
    janela_s = fim_ts - inicio_ts
    usar_trends = janela_s > 48 * 3600

    with ZabbixClient() as zbx:
        host = _resolver_host_com_cache(zbx, host_alvo)
        if not host:
            return {"ok": False, "erro": f"Host não encontrado no Zabbix: {host_alvo!r}"}
        todos_itens = zbx.get_items(host["hostid"], limit=5000)

        casados = [
            it for it in sorted(todos_itens, key=lambda x: x.get("name", ""))
            if any(p in normalizar(it.get("name", "") + " " + it.get("key_", "")) for p in filtros)
        ]
        series = []
        for it in casados[:max_itens]:
            nome = it.get("name", "")
            units = it.get("units", "")
            vtype = int(it.get("value_type", 0))
            pontos_resumo: list[dict[str, str]] = []
            estatisticas: dict[str, Any] = {}

            if usar_trends and vtype in (0, 3):
                tr = zbx.get_trends(it["itemid"], time_from=inicio_ts, time_till=fim_ts, limit=500)
                if tr:
                    mins = [float(x["value_min"]) for x in tr]
                    maxs = [float(x["value_max"]) for x in tr]
                    avgs = [float(x["value_avg"]) for x in tr]
                    estatisticas = {
                        "fonte": "trend.get",
                        "pontos": len(tr),
                        "min": _fmt_valor_metrica(nome, min(mins), units),
                        "max": _fmt_valor_metrica(nome, max(maxs), units),
                        "media": _fmt_valor_metrica(nome, sum(avgs) / len(avgs), units),
                    }
                    passo = max(1, len(tr) // 16)
                    for x in tr[::passo][:16]:
                        pontos_resumo.append({
                            "hora": _fmt_clock(x["clock"], "%d/%m %H:%M"),
                            "media": _fmt_valor_metrica(nome, x["value_avg"], units),
                            "max": _fmt_valor_metrica(nome, x["value_max"], units),
                        })
            else:
                hist = zbx.get_history(
                    it["itemid"], value_type=vtype, time_from=inicio_ts, time_till=fim_ts, limit=1500
                )
                if hist:
                    if vtype in (0, 3):
                        vals = [float(x["value"]) for x in hist]
                        estatisticas = {
                            "fonte": "history.get",
                            "pontos": len(hist),
                            "min": _fmt_valor_metrica(nome, min(vals), units),
                            "max": _fmt_valor_metrica(nome, max(vals), units),
                            "media": _fmt_valor_metrica(nome, sum(vals) / len(vals), units),
                        }
                    else:
                        estatisticas = {"fonte": "history.get", "pontos": len(hist)}
                    passo = max(1, len(hist) // 18)
                    for x in hist[::passo][:18]:
                        pontos_resumo.append({
                            "hora": _fmt_clock(x["clock"], "%d/%m %H:%M"),
                            "valor": _fmt_valor_metrica(nome, x["value"], units),
                        })

            series.append({
                "nome": nome,
                "chave": it.get("key_"),
                "agora": _fmt_valor_metrica(nome, it.get("lastvalue"), units),
                "estatisticas": estatisticas or {"pontos": 0},
                "amostra_linha_do_tempo": pontos_resumo,
            })

    return {
        "ok": True,
        "host": host.get("name") or host.get("host"),
        "periodo": f"{_fmt_clock(inicio_ts, '%d/%m/%Y %H:%M')} até {_fmt_clock(fim_ts, '%d/%m/%Y %H:%M')}",
        "total_itens_casados": len(casados),
        "series": series,
    }


def _tool_zabbix_resumo_olt_pon(args: dict[str, Any]) -> dict[str, Any]:
    from clients.zabbix import ZabbixClient

    host_olt = str(args.get("host_olt") or "").strip()
    with ZabbixClient() as zbx:
        resumo = zbx.get_pon_summary(host_olt)
    resumo["ok"] = True
    resumo["ultimo_dado_horario"] = _fmt_clock(resumo.get("ultimo_dado_clock"))
    for trig in resumo.get("triggers_infra_ativas", []):
        trig["desde"] = _fmt_clock(trig.get("lastchange"))
    for cli in resumo.get("clientes_ativos_amostra_recente", []):
        cli["desde"] = _fmt_clock(cli.get("lastchange"))
    return resumo

