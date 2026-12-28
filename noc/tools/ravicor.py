"""Ferramentas somente leitura do Ravicor v7.2 (OLTs, Flow/Anti-DDoS, BRAS, RBL, DNS e Serviços)."""
from __future__ import annotations

import os
from datetime import datetime, timedelta
from typing import Any

from noc.parser import normalizar
from noc.tools.comum import _fmt_bps, _fmt_bytes, _fmt_pps

_STATUS_SENSOR_RAVICOR = {
    1: "Offline",
    2: "Pausado",
    3: "Alerta",
    4: "Crítico",
    6: "OK",
}


def _classificar_grupo_externo(nome_grupo: str) -> str | None:
    gn = normalizar(nome_grupo)
    if "site" in gn:
        return "sites"
    if gn == "rotas" or gn.startswith("rota "):
        return "rotas"
    if gn == "dns":
        return "dns_externo"
    return None


def _parse_float_seguro(valor: Any) -> float | None:
    if valor is None:
        return None
    txt = str(valor).strip().replace(",", ".")
    if not txt:
        return None
    try:
        return float(txt)
    except ValueError:
        return None


def _resumir_historico_sensor(hist: dict[str, Any], *, horas: int = 4) -> dict[str, Any]:
    """Compacta série minuto a minuto de um sensor Ravicor em estatísticas + janelas fora."""
    pontos_raw = hist.get("data") if isinstance(hist, dict) else []
    if not isinstance(pontos_raw, list):
        pontos_raw = []

    pontos_parsed: list[tuple[datetime | None, dict[str, Any]]] = []
    for p in pontos_raw:
        if not isinstance(p, dict):
            continue
        ts_raw = str(p.get("timestamp") or "").strip()
        dt = None
        if ts_raw:
            try:
                dt = datetime.strptime(ts_raw[:19], "%Y-%m-%d %H:%M:%S")
            except ValueError:
                dt = None
        pontos_parsed.append((dt, p))

    dts_validos = [dt for dt, _ in pontos_parsed if dt is not None]
    if dts_validos and horas > 0:
        ref_fim = max(dts_validos)
        corte = ref_fim - timedelta(hours=horas)
        pontos = [p for dt, p in pontos_parsed if dt is None or dt >= corte]
    else:
        pontos = [p for _, p in pontos_parsed]

    latencias: list[float] = []
    jitters: list[float] = []
    perdas: list[float] = []
    serie_lat_raw: list[dict[str, Any]] = []
    serie_perda_raw: list[dict[str, Any]] = []
    por_status: dict[str, int] = {}
    incidentes: list[dict[str, Any]] = []
    inc_aberto: dict[str, Any] | None = None
    ultimas: list[dict[str, Any]] = []

    for p in pontos:
        st_cod = int(p.get("status") or 0)
        st_txt = str(p.get("status_text") or _STATUS_SENSOR_RAVICOR.get(st_cod, f"Status {st_cod}"))
        por_status[st_txt] = por_status.get(st_txt, 0) + 1
        ts = str(p.get("timestamp") or "")
        hora_curta = ts[11:16] if len(ts) >= 16 else ts

        vals_dict: dict[str, str] = {}
        for v in (p.get("values") or []):
            if not isinstance(v, dict):
                continue
            vname = str(v.get("name") or "")
            vnorm = normalizar(vname)
            vnum = _parse_float_seguro(v.get("value"))
            if v.get("value") not in (None, ""):
                vals_dict[vname] = f"{v.get('value')}{v.get('unit') or ''}".strip()
            if vnum is None:
                continue
            if "latencia" in vnorm or "ping" in vnorm:
                latencias.append(vnum)
                serie_lat_raw.append({"t": hora_curta, "v": round(vnum, 2)})
            elif "jitter" in vnorm:
                jitters.append(vnum)
            elif "perda" in vnorm or "loss" in vnorm:
                perdas.append(vnum)
                serie_perda_raw.append({"t": hora_curta, "v": round(vnum, 2)})

        ruim = st_cod not in {6, 2}
        if ruim:
            if inc_aberto is None:
                inc_aberto = {"inicio": ts, "fim": ts, "status": st_txt, "amostras": 1}
            else:
                inc_aberto["fim"] = ts
                inc_aberto["amostras"] += 1
        elif inc_aberto is not None:
            incidentes.append(inc_aberto)
            inc_aberto = None

        ultimas.append({"timestamp": ts, "status": st_txt, "valores": vals_dict})

    if inc_aberto is not None:
        incidentes.append(inc_aberto)

    def _stats(arr: list[float]) -> dict[str, float] | None:
        if not arr:
            return None
        ord_arr = sorted(arr)
        p95_idx = min(len(ord_arr) - 1, int(round(0.95 * (len(ord_arr) - 1))))
        return {
            "min": round(ord_arr[0], 2),
            "media": round(sum(ord_arr) / len(ord_arr), 2),
            "p95": round(ord_arr[p95_idx], 2),
            "max": round(ord_arr[-1], 2),
            "ultima": round(arr[-1], 2),
        }

    def _amostrar_serie(arr: list[dict[str, Any]], max_pts: int = 48) -> list[dict[str, Any]]:
        if len(arr) <= max_pts:
            return arr
        passo = (len(arr) - 1) / float(max_pts - 1)
        return [arr[int(round(i * passo))] for i in range(max_pts)]

    return {
        "sensor_id": hist.get("sensor_id"),
        "sensor_nome": hist.get("sensor_name"),
        "sensor_tag": hist.get("sensor_tag"),
        "janela_horas": horas,
        "inicio_amostra": pontos[0].get("timestamp") if pontos else None,
        "fim_amostra": pontos[-1].get("timestamp") if pontos else None,
        "total_amostras": len(pontos),
        "por_status": por_status,
        "latencia_ms": _stats(latencias),
        "jitter_ms": _stats(jitters),
        "perda_pacotes_pct": {
            **(_stats(perdas) or {}),
            "amostras_com_perda": sum(1 for x in perdas if x > 0),
        }
        if perdas
        else None,
        "serie_latencia": _amostrar_serie(serie_lat_raw),
        "serie_perda": _amostrar_serie(serie_perda_raw),
        "janelas_degradacao": incidentes[-10:],
        "ultimas_leituras": ultimas[-10:],
    }


def _tool_ravicor_consultar(args: dict[str, Any]) -> dict[str, Any]:
    from clients.ravicor import RavicorClient

    busca = str(args.get("busca") or "").strip()
    limite = max(1, min(int(args.get("limite", 25)), 50))

    with RavicorClient() as ravi:
        if busca:
            encontrados = ravi.search_devices(busca, limite=limite)
            return {"ok": True, "busca": busca, "total": len(encontrados), "itens": encontrados}
        concentradoras = [
            {
                "id": c.get("id"),
                "nome": c.get("nome") or c.get("name"),
                "ip": c.get("ip"),
                "status": c.get("status_descricao") or c.get("status"),
                "usuarios_online": c.get("usuarios_online"),
                "total_usuarios": c.get("total_usuarios"),
                "ultima_sincronizacao": c.get("ultima_sincronizacao"),
            }
            for c in ravi.list_concentradoras()
            if isinstance(c, dict)
        ]
        olts = ravi.list_olts()
        grupos = ravi.list_device_groups()
        return {
            "ok": True,
            "total_concentradoras": len(concentradoras),
            "concentradoras": concentradoras[:20],
            "total_olts": len(olts),
            "olts": olts[:25],
            "total_grupos": len(grupos),
            "grupos": grupos[:25],
        }


def _resolver_olt_ravicor(ravi: Any, alvo: str) -> dict[str, Any] | None:
    termo = (alvo or "").strip()
    if not termo:
        return None
    olts = ravi.list_olts()
    if termo.isdigit():
        for o in olts:
            if str(o.get("id")) == termo:
                return o
    t_norm = normalizar(termo)
    for o in olts:
        if normalizar(str(o.get("name") or "")) == t_norm:
            return o
    parciais = [o for o in olts if t_norm and t_norm in normalizar(str(o.get("name") or ""))]
    if parciais:
        parciais.sort(key=lambda o: len(str(o.get("name") or "")))
        return parciais[0]
    return None


def _resumir_incidente_olt(inc: dict[str, Any]) -> dict[str, Any]:
    onts = inc.get("onts") or []
    por_estado: dict[str, int] = {}
    amostra: list[dict[str, Any]] = []
    for o in onts:
        if not isinstance(o, dict):
            continue
        st = str(o.get("state") or "unknown")
        por_estado[st] = por_estado.get(st, 0) + 1
        if len(amostra) < 5:
            amostra.append({
                "ont": o.get("ont"),
                "serial": o.get("serial"),
                "state": st,
                "login_ou_desc": o.get("description") or o.get("name"),
            })
    return {
        "id": inc.get("id"),
        "olt_id": inc.get("olt_id"),
        "olt": inc.get("olt_name"),
        "pon": f"{inc.get('slot')}/{inc.get('pon')}",
        "causa": inc.get("cause"),
        "status": inc.get("status"),
        "detectado_em": inc.get("detected_at"),
        "resolvido_em": inc.get("resolved_at"),
        "onts_afetadas": inc.get("onts_affected"),
        "onts_total_pon": inc.get("onts_total"),
        "estados_atuais": por_estado,
        "amostra_onts": amostra,
    }


def _tool_ravicor_olts(args: dict[str, Any]) -> dict[str, Any]:
    from clients.ravicor import RavicorClient

    modo = str(args.get("modo") or "resumo").strip().lower()
    if modo not in {"resumo", "olt", "onts_down", "sinal_baixo", "buscar_ont"}:
        modo = "resumo"
    olt_alvo = str(args.get("olt") or "").strip()
    limite = max(1, min(int(args.get("limite", 25)), 80))

    with RavicorClient() as ravi:
        if modo == "olt":
            if not olt_alvo:
                return {"ok": False, "erro": "Informe o parâmetro 'olt' (nome ou ID) para modo='olt'."}
            olt_obj = _resolver_olt_ravicor(ravi, olt_alvo)
            nome_busca = olt_obj["name"] if olt_obj else olt_alvo
            resumo_olt = ravi.olt_status_summary(nome_busca)
            if "msg" in resumo_olt and "total_onts" not in resumo_olt:
                return {"ok": False, "erro": resumo_olt["msg"], "olt_solicitada": olt_alvo}
            inc_raw = ravi.olt_incidents()
            inc_olt = [
                _resumir_incidente_olt(i)
                for i in (inc_raw.get("incidents") or [])
                if isinstance(i, dict) and normalizar(str(i.get("olt_name") or "")) == normalizar(str(nome_busca))
            ]
            return {
                "ok": True,
                "modo": "olt",
                "olt": olt_obj or {"name": nome_busca},
                "total_onts": resumo_olt.get("total_onts", 0),
                "contagem_status": resumo_olt.get("status_counts") or {},
                "incidentes_ativos": inc_olt[:limite],
            }

        if modo == "onts_down":
            causa_filtro = normalizar(str(args.get("causa") or ""))
            olt_filtro = normalizar(olt_alvo)
            slot_filtro = str(args.get("slot") or "").strip()
            pon_filtro = str(args.get("pon") or "").strip()
            # Quando há filtro local, busca lote maior para não perder registros da OLT desejada
            fetch_lim = 500 if (olt_filtro or causa_filtro or slot_filtro or pon_filtro) else limite
            bruto = ravi.onts_down(limit=fetch_lim, offset=0)
            itens = []
            por_olt: dict[str, int] = {}
            por_causa: dict[str, int] = {}
            for o in bruto.get("onts") or []:
                if not isinstance(o, dict):
                    continue
                olt_nome = str(o.get("olt_name") or "")
                causa = str(o.get("cause") or "")
                if olt_filtro and olt_filtro not in normalizar(olt_nome):
                    continue
                if causa_filtro and causa_filtro not in normalizar(causa):
                    continue
                if slot_filtro and str(o.get("slot") or "") != slot_filtro:
                    continue
                if pon_filtro and str(o.get("pon") or "") != pon_filtro:
                    continue
                por_olt[olt_nome] = por_olt.get(olt_nome, 0) + 1
                por_causa[causa or "desconhecida"] = por_causa.get(causa or "desconhecida", 0) + 1
                if len(itens) < limite:
                    itens.append({
                        "olt": olt_nome,
                        "pon": f"{o.get('slot')}/{o.get('pon')}",
                        "ont": o.get("ont"),
                        "serial": o.get("serial"),
                        "mac": o.get("mac"),
                        "causa": causa,
                        "offline_desde": o.get("offline_since"),
                    })
            return {
                "ok": True,
                "modo": "onts_down",
                "total_geral_servidor": bruto.get("total", len(itens)),
                "olts_inacessiveis": len(bruto.get("olts_unreachable") or [])
                if isinstance(bruto.get("olts_unreachable"), list)
                else bruto.get("olts_unreachable", 0),
                "total_filtrado": sum(por_olt.values()),
                "por_causa": por_causa,
                "top_olts": [
                    {"olt": k, "qtd": v}
                    for k, v in sorted(por_olt.items(), key=lambda kv: -kv[1])[:10]
                ],
                "onts": itens,
            }

        if modo == "sinal_baixo":
            threshold = args.get("threshold")
            olt_filtro = normalizar(olt_alvo)
            slot_filtro = str(args.get("slot") or "").strip()
            pon_filtro = str(args.get("pon") or "").strip()
            fetch_lim = 500 if (olt_filtro or slot_filtro or pon_filtro) else limite
            bruto = ravi.olt_low_signal(
                limit=fetch_lim,
                offset=0,
                threshold=float(threshold) if threshold is not None else None,
            )
            itens = []
            por_olt: dict[str, int] = {}
            for o in bruto.get("onts") or []:
                if not isinstance(o, dict):
                    continue
                olt_nome = str(o.get("olt_name") or "")
                if olt_filtro and olt_filtro not in normalizar(olt_nome):
                    continue
                if slot_filtro and str(o.get("slot") or "") != slot_filtro:
                    continue
                if pon_filtro and str(o.get("pon") or "") != pon_filtro:
                    continue
                por_olt[olt_nome] = por_olt.get(olt_nome, 0) + 1
                if len(itens) < limite:
                    itens.append({
                        "olt": olt_nome,
                        "pon": f"{o.get('slot')}/{o.get('pon')}",
                        "ont": o.get("ont"),
                        "serial": o.get("ns"),
                        "login_ou_desc": o.get("description") or o.get("name"),
                        "rx_ont_dbm": o.get("rx_ont"),
                        "tx_ont_dbm": o.get("tx_ont"),
                        "rx_olt_dbm": o.get("rx_olt"),
                        "distancia_m": o.get("distance"),
                        "status": o.get("status"),
                    })
            return {
                "ok": True,
                "modo": "sinal_baixo",
                "total_geral_servidor": bruto.get("total", len(itens)),
                "total_filtrado": sum(por_olt.values()),
                "top_olts": [
                    {"olt": k, "qtd": v}
                    for k, v in sorted(por_olt.items(), key=lambda kv: -kv[1])[:10]
                ],
                "onts": itens,
            }

        if modo == "buscar_ont":
            serial = str(args.get("serial") or "").strip() or None
            mac = str(args.get("mac") or "").strip() or None
            slot = str(args.get("slot") or "").strip() or None
            pon = str(args.get("pon") or "").strip() or None
            if not any((serial, mac, slot)):
                return {
                    "ok": False,
                    "erro": "Para modo='buscar_ont', informe ao menos 'serial', 'mac' ou 'slot'.",
                }
            olt_obj = _resolver_olt_ravicor(ravi, olt_alvo) if olt_alvo else None
            bruto = ravi.search_ont(
                ns=serial,
                mac=mac,
                slot=slot,
                pon=pon,
                name=olt_obj["name"] if olt_obj else (olt_alvo or None),
            )
            if "msg" in bruto and "onts" not in bruto and "data" not in bruto:
                return {"ok": False, "erro": bruto["msg"]}
            onts_raw = bruto.get("onts", bruto.get("data", []))
            if not isinstance(onts_raw, list):
                onts_raw = [onts_raw] if onts_raw else []
            limpos = []
            for o in onts_raw[:limite]:
                if not isinstance(o, dict):
                    continue
                limpos.append({
                    k: v
                    for k, v in o.items()
                    if k not in {"subscriber", "cpf", "cnpj", "telefone", "endereco"}
                })
            return {"ok": True, "modo": "buscar_ont", "total": len(onts_raw), "onts": limpos}

        # modo == "resumo"
        olts = ravi.list_olts()
        down = ravi.olts_down()
        incs = ravi.olt_incidents()
        inc_lista = [_resumir_incidente_olt(i) for i in (incs.get("incidents") or []) if isinstance(i, dict)]
        if olt_alvo:
            t_olt = normalizar(olt_alvo)
            olts = [o for o in olts if t_olt in normalizar(str(o.get("name") or ""))]
            inc_lista = [i for i in inc_lista if t_olt in normalizar(str(i.get("olt") or ""))]
        return {
            "ok": True,
            "modo": "resumo",
            "total_olts": len(olts),
            "olts_fora": down.get("olts") or [],
            "total_incidentes_pon": len(inc_lista),
            "incidentes_pon": inc_lista[:limite],
            "olts": [
                {
                    "id": o.get("id"),
                    "nome": o.get("name"),
                    "ip": o.get("ip"),
                    "fabricante": o.get("brand"),
                    "ultima_coleta": o.get("sync_date"),
                }
                for o in olts[:limite]
            ],
        }


def _fmt_anomalia_flow(a: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": a.get("id"),
        "tipo": a.get("tipo"),
        "direcao": a.get("direcao"),
        "alvo": a.get("label"),
        "baseline": _fmt_bps(a.get("baseline_bps")),
        "atual": _fmt_bps(a.get("atual_bps")),
        "sigma": round(float(a.get("sigma") or 0), 2),
        "severidade": a.get("severidade"),
        "status": a.get("status"),
        "inicio": a.get("inicio"),
        "fim": a.get("fim"),
    }


def _fmt_evento_flow(e: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": e.get("id"),
        "exportador_id": e.get("exportador_id"),
        "vetor": e.get("vetor") or e.get("tipo"),
        "direcao": e.get("direcao"),
        "proto": e.get("proto"),
        "src_ip": e.get("src_ip"),
        "dst_ip": e.get("dst_ip"),
        "dst_porta": e.get("dst_porta"),
        "pico_bps": _fmt_bps(e.get("peak_bps")),
        "pico_pps": _fmt_pps(e.get("peak_pps")),
        "severidade": e.get("severidade"),
        "status": e.get("status"),
        "mitigado": bool(e.get("mitigado")),
        "inicio": e.get("inicio") or e.get("detected_at") or e.get("created_at"),
        "fim": e.get("fim") or e.get("resolved_at"),
    }


def _tool_ravicor_flow(args: dict[str, Any]) -> dict[str, Any]:
    from clients.ravicor import RavicorClient

    modo = str(args.get("modo") or "resumo").strip().lower()
    if modo not in {"resumo", "anomalias", "eventos", "ao_vivo", "top", "bgp", "exporters", "saude", "detalhe_evento"}:
        modo = "resumo"
    termo = normalizar(str(args.get("termo") or ""))
    limite = max(1, min(int(args.get("limite", 20)), 60))

    with RavicorClient() as ravi:
        if modo == "saude":
            saude = ravi.flow_health()
            manut = ravi.flow_maintenance()
            manut_ativas = [m for m in manut if isinstance(m, dict) and int(m.get("ativa") or 0) == 1]
            dets = ravi.flow_detections()
            dets_ativas = [d for d in dets if isinstance(d, dict) and int(d.get("ativo") or 0) == 1]
            return {
                "ok": True,
                "modo": "saude",
                "coletor_online": saude.get("collector_online"),
                "idade_snapshot_s": saude.get("snapshot_age_sec"),
                "flows_por_seg": saude.get("fps"),
                "pps": saude.get("pps"),
                "health": saude.get("health") or {},
                "deteccoes_ativas": len(dets_ativas),
                "deteccoes_total": len(dets),
                "manutencoes_ativas": manut_ativas[:10],
                "ultimas_manutencoes": manut[:5],
            }

        if modo == "detalhe_evento":
            ev_id = args.get("event_id")
            if ev_id is None or not str(ev_id).strip().isdigit():
                return {"ok": False, "erro": "Informe 'event_id' numérico para modo='detalhe_evento'."}
            det = ravi.flow_event(int(ev_id))
            return {"ok": True, "modo": "detalhe_evento", "event_id": int(ev_id), "evento": det}
        if modo == "anomalias":
            somente_ativas = bool(args.get("somente_ativos", True))
            brutas = ravi.flow_anomalies()
            filtradas = []
            for a in brutas:
                if not isinstance(a, dict):
                    continue
                if somente_ativas and str(a.get("status") or "").lower() not in {"ativa", "active", "open"}:
                    continue
                if termo and termo not in normalizar(f"{a.get('label', '')} {a.get('tipo', '')} {a.get('severidade', '')}"):
                    continue
                filtradas.append(_fmt_anomalia_flow(a))
            return {
                "ok": True,
                "modo": "anomalias",
                "somente_ativas": somente_ativas,
                "total_encontradas": len(filtradas),
                "anomalias": filtradas[:limite],
            }

        if modo == "eventos":
            somente_ativos = bool(args.get("somente_ativos", False))
            brutos = ravi.flow_events()
            filtrados = []
            for e in brutos:
                if not isinstance(e, dict):
                    continue
                st = str(e.get("status") or "").lower()
                if somente_ativos and st in {"resolvido", "resolved", "closed", "encerrado"}:
                    continue
                if termo:
                    hay = normalizar(
                        f"{e.get('vetor', '')} {e.get('tipo', '')} {e.get('src_ip', '')} "
                        f"{e.get('dst_ip', '')} {e.get('proto', '')}"
                    )
                    if termo not in hay:
                        continue
                filtrados.append(_fmt_evento_flow(e))
            return {
                "ok": True,
                "modo": "eventos",
                "somente_ativos": somente_ativos,
                "total_encontrados": len(filtrados),
                "eventos": filtrados[:limite],
            }

        if modo == "ao_vivo":
            live = ravi.flow_live()
            exps_out = []
            for exp in live.get("exporters") or []:
                if not isinstance(exp, dict):
                    continue
                exp_nome = str(exp.get("nome") or "")
                ifaces = []
                for itf in exp.get("interfaces") or []:
                    if not isinstance(itf, dict):
                        continue
                    itf_nome = str(itf.get("nome") or "")
                    if termo and termo not in normalizar(f"{exp_nome} {itf_nome}"):
                        continue
                    in_b = float(itf.get("in_bps") or 0)
                    out_b = float(itf.get("out_bps") or 0)
                    ifaces.append({
                        "nome": itf_nome,
                        "in": _fmt_bps(in_b),
                        "out": _fmt_bps(out_b),
                        "in_pps": _fmt_pps(itf.get("in_pps")),
                        "out_pps": _fmt_pps(itf.get("out_pps")),
                        "_max_bps": max(in_b, out_b),
                    })
                ifaces.sort(key=lambda x: -x["_max_bps"])
                if termo and not ifaces and termo not in normalizar(exp_nome):
                    continue
                exps_out.append({
                    "id": exp.get("id"),
                    "nome": exp_nome,
                    "total_in": _fmt_bps(exp.get("total_in_bps")),
                    "total_out": _fmt_bps(exp.get("total_out_bps")),
                    "top_interfaces": [
                        {k: v for k, v in it.items() if k != "_max_bps"}
                        for it in ifaces[: max(5, min(limite, 15))]
                    ],
                })
            return {
                "ok": True,
                "modo": "ao_vivo",
                "coletor_online": live.get("collector_online"),
                "flows_por_seg": live.get("flows_per_sec"),
                "total_in": _fmt_bps(live.get("total_in_bps")),
                "total_out": _fmt_bps(live.get("total_out_bps")),
                "exporters": exps_out,
            }

        if modo == "top":
            top_raw = ravi.flow_top()
            res_top: dict[str, list[dict[str, Any]]] = {}
            for cat, lista in top_raw.items():
                if not isinstance(lista, list):
                    continue
                itens_cat = []
                for item in lista:
                    if not isinstance(item, dict):
                        continue
                    val = str(item.get("valor") or item.get("nome") or "")
                    if termo and termo not in normalizar(val):
                        continue
                    itens_cat.append({
                        "valor": val,
                        "volume": _fmt_bytes(item.get("bytes")),
                        "pacotes": item.get("packets"),
                    })
                    if len(itens_cat) >= min(limite, 12):
                        break
                res_top[cat] = itens_cat
            return {"ok": True, "modo": "top", "top": res_top}

        if modo == "bgp":
            bgp = ravi.flow_bgp()
            return {"ok": True, "modo": "bgp", **bgp}

        if modo == "exporters":
            exps = ravi.flow_exporters()
            return {"ok": True, "modo": "exporters", "total": len(exps), "exporters": exps[:limite]}

        # modo == "resumo"
        ov = ravi.flow_overview()
        anoms_ativas = [
            _fmt_anomalia_flow(a)
            for a in ravi.flow_anomalies()
            if isinstance(a, dict) and str(a.get("status") or "").lower() in {"ativa", "active", "open"}
        ]
        evs_raw = [e for e in ravi.flow_events() if isinstance(e, dict)]
        evs_ativos = [
            _fmt_evento_flow(e)
            for e in evs_raw
            if str(e.get("status") or "").lower() not in {"resolvido", "resolved", "closed", "encerrado"}
        ]
        evs_recentes = [_fmt_evento_flow(e) for e in evs_raw[:8]]
        mits = ravi.flow_mitigations()
        return {
            "ok": True,
            "modo": "resumo",
            "coletor_online": ov.get("collector_online"),
            "versao": ov.get("collector_version"),
            "idade_snapshot_s": ov.get("snapshot_age_sec"),
            "flows_por_seg": ov.get("flows_per_sec"),
            "trafego_in": _fmt_bps(ov.get("total_in_bps")),
            "trafego_out": _fmt_bps(ov.get("total_out_bps")),
            "exporters_ativos": f"{ov.get('exporters_active', 0)}/{ov.get('exporters_total', 0)}",
            "prefixos_monitorados": ov.get("prefixes_monitored", 0),
            "eventos_ddos_ativos": len(evs_ativos),
            "mitigacoes_ativas": len(mits),
            "anomalias_ativas_total": len(anoms_ativas),
            "anomalias_ativas": anoms_ativas[:limite],
            "eventos_ativos": evs_ativos[:limite],
            "mitigacoes": mits[:10],
            "ultimos_eventos_ddos": evs_recentes,
        }


def _resolver_concentradora_ravicor(
    concs: list[dict[str, Any]], alvo: str
) -> list[dict[str, Any]]:
    termo = (alvo or "").strip()
    if not termo:
        return concs
    if termo.isdigit():
        return [c for c in concs if str(c.get("id")) == termo]
    t_norm = normalizar(termo)
    return [
        c for c in concs
        if t_norm in normalizar(f"{c.get('nome', '')} {c.get('ip', '')}")
    ]


def _tool_ravicor_concentradoras(args: dict[str, Any]) -> dict[str, Any]:
    from clients.ravicor import RavicorClient

    modo = str(args.get("modo") or "resumo").strip().lower()
    if modo not in {"resumo", "usuario", "offline"}:
        modo = "resumo"
    conc_alvo = str(args.get("concentradora") or "").strip()
    termo = normalizar(str(args.get("termo") or ""))
    limite = max(1, min(int(args.get("limite", 25)), 60))

    with RavicorClient() as ravi:
        concs = [c for c in ravi.list_concentradoras() if isinstance(c, dict)]

        if modo == "usuario":
            username = str(args.get("username") or "").strip()
            if not username:
                return {"ok": False, "erro": "Informe o parâmetro 'username' para modo='usuario'."}
            alvos = _resolver_concentradora_ravicor(concs, conc_alvo)
            if not alvos:
                return {"ok": False, "erro": f"Concentradora não encontrada: {conc_alvo!r}"}

            candidatos_user = [username]
            realm_pppoe = os.getenv("NOC_PPPOE_REALM", "").strip().lstrip("@")
            if realm_pppoe and "@" not in username:
                candidatos_user.append(f"{username}@{realm_pppoe}")

            encontrados = []
            for c in alvos:
                cid = c.get("id")
                if cid is None:
                    continue
                for uname in candidatos_user:
                    try:
                        det_resp = ravi.concentradora_user_details(uname, int(cid))
                    except Exception:  # noqa: BLE001
                        continue
                    det = det_resp.get("data") if isinstance(det_resp, dict) else None
                    if det_resp.get("success") and isinstance(det, dict) and det.get("username"):
                        hist_itens = []
                        try:
                            hist_resp = ravi.concentradora_user_history(uname, int(cid))
                            raw_hist = hist_resp.get("data") if isinstance(hist_resp, dict) else []
                            if isinstance(raw_hist, list):
                                hist_itens = raw_hist[: min(limite, 15)]
                        except Exception:  # noqa: BLE001
                            pass
                        trafego_vivo = None
                        if bool(args.get("incluir_trafego", False)):
                            try:
                                tr_resp = ravi.concentradora_user_traffic(uname, int(cid))
                                trafego_vivo = tr_resp.get("data", tr_resp) if isinstance(tr_resp, dict) else None
                            except Exception:  # noqa: BLE001
                                trafego_vivo = None
                        encontrados.append({
                            "concentradora_id": det.get("concentradora_id", cid),
                            "concentradora": det.get("concentradora_nome") or c.get("nome"),
                            "username": det.get("username"),
                            "status": det.get("status"),
                            "ip": det.get("ip"),
                            "vlan": det.get("vlan"),
                            "download": _fmt_bytes(det.get("download_bytes")),
                            "upload": _fmt_bytes(det.get("upload_bytes")),
                            "ping_ms": det.get("ping_ms"),
                            "jitter_ms": det.get("jitter_ms"),
                            "packet_loss": det.get("packet_loss"),
                            "quedas_linkdown": det.get("linkdown_count"),
                            "data_desconexao": det.get("data_desconexao"),
                            **({"trafego_ao_vivo": trafego_vivo} if trafego_vivo else {}),
                            "historico_sessoes": hist_itens,
                        })
                        break
            return {
                "ok": True,
                "modo": "usuario",
                "username_buscado": username,
                "total_encontrados": len(encontrados),
                "sessoes": encontrados,
            }

        if modo == "offline":
            alvos = _resolver_concentradora_ravicor(concs, conc_alvo)
            if not alvos:
                return {"ok": False, "erro": f"Concentradora não encontrada: {conc_alvo!r}"}
            offline_lista = []
            totais_por_bras: dict[str, int] = {}
            for c in alvos:
                cid = c.get("id")
                cnome = str(c.get("nome") or cid)
                if cid is None:
                    continue
                usuarios = ravi.concentradora_users(int(cid), status="offline")
                cont_bras = 0
                for u in usuarios:
                    if not isinstance(u, dict):
                        continue
                    if termo:
                        hay = normalizar(f"{u.get('username', '')} {u.get('ip', '')} {u.get('vlan', '')}")
                        if termo not in hay:
                            continue
                    cont_bras += 1
                    if len(offline_lista) < limite:
                        offline_lista.append({
                            "concentradora": cnome,
                            "username": u.get("username"),
                            "ip": u.get("ip"),
                            "vlan": u.get("vlan"),
                            "data_desconexao": u.get("data_desconexao"),
                            "download": _fmt_bytes(u.get("download_bytes")),
                            "upload": _fmt_bytes(u.get("upload_bytes")),
                        })
                totais_por_bras[cnome] = cont_bras
            return {
                "ok": True,
                "modo": "offline",
                "total_offline_filtrado": sum(totais_por_bras.values()),
                "por_concentradora": totais_por_bras,
                "usuarios_offline": offline_lista,
            }

        # modo == "resumo"
        stats = ravi.concentradora_statistics()
        return {
            "ok": True,
            "modo": "resumo",
            "total_concentradoras": stats.get("total_concentradoras", len(concs)),
            "total_usuarios_pppoe": stats.get("total_usuarios_pppoe"),
            "usuarios_online": stats.get("usuarios_online"),
            "usuarios_offline": stats.get("usuarios_offline"),
            "top_concentradoras": stats.get("top_concentradoras") or [],
            "concentradoras": [
                {
                    "id": c.get("id"),
                    "nome": c.get("nome"),
                    "ip": c.get("ip"),
                    "status": c.get("status_descricao") or c.get("status"),
                    "ultima_sincronizacao": c.get("ultima_sincronizacao"),
                    "alerta_pppoe_ativo": c.get("alerta_pppoe_ativo"),
                }
                for c in concs
            ],
        }


def _tool_ravicor_infra_servicos(args: dict[str, Any]) -> dict[str, Any]:
    from clients.ravicor import RavicorClient

    modo = str(args.get("modo") or "alertas").strip().lower()
    if modo not in {
        "alertas",
        "dispositivo",
        "topologia",
        "ipdocs_rbl",
        "dns",
        "servicos",
        "sites_externos",
        "historico_sensor",
    }:
        modo = "alertas"
    termo_raw = str(args.get("termo") or "").strip()
    termo = normalizar(termo_raw)
    max_lim = 150 if modo == "servicos" else 60
    limite = max(1, min(int(args.get("limite", 25)), max_lim))

    with RavicorClient() as ravi:
        if modo == "sites_externos":
            topo = ravi.device_topology()
            grupos_raw = topo.get("groups") if isinstance(topo, dict) else []
            sondas: dict[str, list[dict[str, Any]]] = {"sites": [], "rotas": [], "dns_externo": []}
            com_falha: list[dict[str, Any]] = []

            for g in grupos_raw or []:
                if not isinstance(g, dict):
                    continue
                bucket = _classificar_grupo_externo(str(g.get("name") or ""))
                if not bucket:
                    continue
                for d in g.get("devices") or []:
                    if not isinstance(d, dict):
                        continue
                    dnome = str(d.get("name") or "")
                    dip = str(d.get("ip") or "")
                    if termo and termo not in normalizar(f"{dnome} {dip} {g.get('name', '')}"):
                        continue
                    for s in d.get("sensors") or []:
                        if not isinstance(s, dict):
                            continue
                        st_cod = int(s.get("status") or 0)
                        pausado = int(s.get("pausar") or 0) == 1
                        st_txt = "Pausado" if pausado else _STATUS_SENSOR_RAVICOR.get(st_cod, f"Status {st_cod}")
                        item_sonda = {
                            "categoria": bucket,
                            "grupo": g.get("name"),
                            "device_id": d.get("id"),
                            "sensor_id": s.get("id"),
                            "nome": dnome,
                            "alvo": dip,
                            "sensor": s.get("name"),
                            "status_cod": st_cod,
                            "status": st_txt,
                            "valor": s.get("value"),
                        }
                        sondas[bucket].append(item_sonda)
                        if not pausado and st_cod not in {6, 2}:
                            com_falha.append(item_sonda)

            downdetector: dict[str, Any] = {}
            try:
                svcs_resp = ravi.services_list()
                cfg = ravi.services_config()
                match_svcs = []
                if termo:
                    for s in svcs_resp.get("data") or []:
                        if not isinstance(s, dict):
                            continue
                        if termo in normalizar(f"{s.get('nome', '')} {s.get('categoria', '')} {s.get('slug', '')}"):
                            match_svcs.append({
                                "id": s.get("id"),
                                "nome": s.get("nome"),
                                "categoria": s.get("categoria"),
                                "slug": s.get("slug"),
                            })
                            if len(match_svcs) >= min(limite, 20):
                                break
                downdetector = {
                    "ativo": bool(svcs_resp.get("ativo")),
                    "uf_referencia": cfg.get("minha_uf"),
                    "total_servicos_catalogo": svcs_resp.get("total", 0),
                    "alertas_abertos": svcs_resp.get("alertas_abertos", 0),
                    **({"servicos_filtrados": match_svcs} if termo else {}),
                }
            except Exception as exc:  # noqa: BLE001
                downdetector = {"erro": str(exc)[:140]}

            return {
                "ok": True,
                "modo": "sites_externos",
                "total_sondas": sum(len(v) for v in sondas.values()),
                "total_com_falha": len(com_falha),
                "com_falha": com_falha,
                "sites": sondas["sites"],
                "rotas": sondas["rotas"],
                "dns_externo": sondas["dns_externo"],
                "downdetector": downdetector,
            }

        if modo == "historico_sensor":
            sensor_id = args.get("sensor_id")
            horas = max(1, min(int(args.get("horas", 4)), 24))
            data_ini = str(args.get("data_inicio") or "").strip() or None
            data_fim = str(args.get("data_fim") or "").strip() or None
            alvo_meta: dict[str, Any] = {}

            if sensor_id is None:
                if not termo:
                    return {
                        "ok": False,
                        "erro": "Para modo='historico_sensor', informe 'sensor_id' ou 'termo' (ex.: 'YOUTUBE', 'WHATSAPP', 'VIVO').",
                    }
                topo = ravi.device_topology()
                candidatos: list[tuple[int, dict[str, Any]]] = []
                for g in (topo.get("groups") or []):
                    if not isinstance(g, dict):
                        continue
                    prio = 0 if _classificar_grupo_externo(str(g.get("name") or "")) else 1
                    for d in g.get("devices") or []:
                        if not isinstance(d, dict):
                            continue
                        hay = normalizar(f"{d.get('name', '')} {d.get('ip', '')} {g.get('name', '')}")
                        if termo not in hay:
                            continue
                        for s in d.get("sensors") or []:
                            if isinstance(s, dict) and s.get("id") is not None:
                                candidatos.append((
                                    prio,
                                    {
                                        "sensor_id": s["id"],
                                        "dispositivo": d.get("name"),
                                        "alvo": d.get("ip"),
                                        "grupo": g.get("name"),
                                        "sensor": s.get("name"),
                                    },
                                ))
                if not candidatos:
                    return {"ok": False, "erro": f"Nenhum sensor encontrado para o termo '{termo_raw}'."}
                candidatos.sort(key=lambda x: x[0])
                alvo_meta = candidatos[0][1]
                sensor_id = alvo_meta["sensor_id"]

            hist = ravi.device_sensor_history(int(sensor_id), start_date=data_ini, end_date=data_fim)
            resumo = _resumir_historico_sensor(hist, horas=horas)
            return {
                "ok": True,
                "modo": "historico_sensor",
                **({"alvo": alvo_meta} if alvo_meta else {}),
                **resumo,
            }
        if modo == "dispositivo":
            dev_id = args.get("device_id")
            if dev_id is not None:
                det = ravi.get_device(int(dev_id))
                sensores = ravi.device_list_sensors(int(dev_id))
                return {
                    "ok": True,
                    "modo": "dispositivo",
                    "dispositivo": det.get("device", det),
                    "total_sensores": len(sensores),
                    "sensores": sensores[:limite],
                }
            if len(termo_raw) < 2:
                return {
                    "ok": False,
                    "erro": "Para modo='dispositivo', informe 'termo' (>= 2 caracteres) ou 'device_id'.",
                }
            busca = ravi.device_search(termo_raw)
            res = busca.get("results") if isinstance(busca, dict) else {}
            devs = [d for d in (res.get("devices") or []) if isinstance(d, dict)]
            grupos = [g for g in (res.get("groups") or []) if isinstance(g, dict)]
            detalhados = []
            for d in devs[:3]:
                did = d.get("id")
                sens = ravi.device_list_sensors(int(did)) if did is not None else []
                detalhados.append({
                    "id": did,
                    "nome": d.get("name"),
                    "ip": d.get("ip"),
                    "equipamento": d.get("equipment"),
                    "total_sensores": len(sens),
                    "sensores": [
                        {
                            "id": s.get("id"),
                            "nome": s.get("name"),
                            "status": s.get("status_text") or s.get("status"),
                            "valor": s.get("value"),
                            "tag": s.get("tag"),
                        }
                        for s in sens[:25]
                    ],
                })
            return {
                "ok": True,
                "modo": "dispositivo",
                "termo": termo_raw,
                "grupos_encontrados": grupos[:15],
                "total_dispositivos": len(devs),
                "dispositivos": detalhados,
            }

        if modo == "topologia":
            topo = ravi.device_topology()
            grupos_raw = topo.get("groups") if isinstance(topo, dict) else []
            grupos_resumo = []
            sensores_problema = []
            for g in grupos_raw or []:
                if not isinstance(g, dict):
                    continue
                gnome = str(g.get("name") or "")
                devs_g = g.get("devices") or []
                g_casa = not termo or termo in normalizar(gnome)
                devs_ok = 0
                devs_prob = 0
                for d in devs_g:
                    if not isinstance(d, dict):
                        continue
                    dnome = str(d.get("name") or "")
                    dip = str(d.get("ip") or "")
                    d_casa = g_casa or (termo in normalizar(f"{dnome} {dip}"))
                    if not d_casa:
                        continue
                    sens = d.get("sensors") or []
                    # No Ravicor: status 6 = OK, status 2 = Paused; 1/3/4 = Offline/Alert/Critical
                    ruins = [
                        s for s in sens
                        if isinstance(s, dict)
                        and int(s.get("pausar") or 0) == 0
                        and int(s.get("status") or 6) not in {6, 2}
                    ]
                    if ruins:
                        devs_prob += 1
                        for sr in ruins:
                            if len(sensores_problema) < limite:
                                sensores_problema.append({
                                    "grupo": gnome,
                                    "dispositivo": dnome,
                                    "ip": dip,
                                    "sensor": sr.get("name"),
                                    "status_cod": sr.get("status"),
                                    "valor": sr.get("value"),
                                })
                    else:
                        devs_ok += 1
                if devs_ok or devs_prob:
                    grupos_resumo.append({
                        "grupo": gnome,
                        "dispositivos_ok": devs_ok,
                        "dispositivos_com_falha": devs_prob,
                    })
            return {
                "ok": True,
                "modo": "topologia",
                "total_grupos": len(grupos_resumo),
                "grupos": grupos_resumo[:30],
                "sensores_com_falha": sensores_problema,
            }

        if modo == "ipdocs_rbl":
            ip_especifico = str(args.get("ip") or "").strip()
            somente_rbl = bool(args.get("somente_rbl", True))
            blocos_resp = ravi.ipdocs_list()
            blocos = [b for b in (blocos_resp.get("data") or []) if isinstance(b, dict)]
            ips_filtrados = []
            detalhe_ip = None
            for b in blocos:
                bid = b.get("id")
                bnome = f"{b.get('nome', '')} ({b.get('bloco', '')}/{b.get('mascara', '')})"
                if bid is None:
                    continue
                for item in ravi.ipdocs_ips(int(bid)):
                    if not isinstance(item, dict):
                        continue
                    end = str(item.get("ip") or "")
                    em_rbl = bool(item.get("em_rbl"))
                    if ip_especifico:
                        if end == ip_especifico or ip_especifico in end:
                            if end == ip_especifico and item.get("id") is not None:
                                try:
                                    detalhe_ip = ravi.ipdocs_ip_get(int(item["id"]))
                                except Exception:  # noqa: BLE001
                                    detalhe_ip = item
                            ips_filtrados.append({
                                "bloco": bnome,
                                "ip": end,
                                "em_rbl": em_rbl,
                                "status": item.get("status"),
                                "criticidade": item.get("criticidade"),
                                "hostname": item.get("hostname"),
                                "uso": item.get("uso"),
                                "equipamento": item.get("equipamento"),
                            })
                        continue
                    if somente_rbl and not em_rbl:
                        continue
                    if termo and termo not in normalizar(
                        f"{end} {item.get('hostname', '')} {item.get('equipamento', '')} {item.get('uso', '')} {bnome}"
                    ):
                        continue
                    ips_filtrados.append({
                        "bloco": bnome,
                        "ip": end,
                        "em_rbl": em_rbl,
                        "status": item.get("status"),
                        "criticidade": item.get("criticidade"),
                        "hostname": item.get("hostname"),
                        "uso": item.get("uso"),
                    })
            return {
                "ok": True,
                "modo": "ipdocs_rbl",
                "total_blocos": len(blocos),
                "total_ips_em_rbl_servidor": blocos_resp.get("ips_em_rbl", 0),
                "blocos": [
                    {
                        "id": b.get("id"),
                        "nome": b.get("nome"),
                        "cidr": f"{b.get('bloco')}/{b.get('mascara')}",
                        "total_ips": b.get("total_ips"),
                        "ips_usados": b.get("ips_usados"),
                        "ocupacao_pct": b.get("ocupacao"),
                        "ultima_verificacao": b.get("ultima_verificacao"),
                    }
                    for b in blocos
                ],
                "total_filtrado": len(ips_filtrados),
                "detalhe_ip": detalhe_ip,
                "ips": ips_filtrados[:limite],
            }

        if modo == "dns":
            rec = ravi.dns_recursive()
            auth = ravi.dns_authoritative()
            dominios_out = []
            for dom in (auth.get("authoritative") or []):
                if not isinstance(dom, dict):
                    continue
                dname = str(dom.get("domain") or "")
                entries = [
                    {
                        "nome": e.get("name"),
                        "tipo": e.get("type"),
                        "valor": e.get("value"),
                    }
                    for e in (dom.get("entries") or [])
                    if isinstance(e, dict)
                    and (not termo or termo in normalizar(f"{dname} {e.get('name', '')} {e.get('value', '')}"))
                ]
                if termo and not entries and termo not in normalizar(dname):
                    continue
                dominios_out.append({
                    "dominio": dname,
                    "dnssec": bool((dom.get("dnssec") or {}).get("keytag")),
                    "total_registros": len(entries),
                    "registros": entries[: min(limite, 25)],
                })
            return {
                "ok": True,
                "modo": "dns",
                "recursivo_status": rec.get("service_status"),
                "recursivo_metricas": rec.get("current_metrics"),
                "recursivo_seguranca": rec.get("security_metrics"),
                "recursivo_cache": rec.get("cache_metrics"),
                "autoritativo_servico": auth.get("servico"),
                "dominios_autoritativos": dominios_out,
            }

        if modo == "servicos":
            svcs_resp = ravi.services_list()
            cfg = ravi.services_config()
            cat_filtro = normalizar(str(args.get("categoria") or ""))

            # Cruza em 0 chamadas extras (via cache de device_topology) quais serviços têm sonda local ativa
            sondas_por_chave: dict[str, dict[str, Any]] = {}
            try:
                topo = ravi.device_topology()
                for g in (topo.get("groups") or []):
                    if not isinstance(g, dict) or not _classificar_grupo_externo(str(g.get("name") or "")):
                        continue
                    for d in g.get("devices") or []:
                        if not isinstance(d, dict):
                            continue
                        s0 = next((s for s in (d.get("sensors") or []) if isinstance(s, dict)), None)
                        if not s0:
                            continue
                        st_cod = int(s0.get("status") or 0)
                        sonda_info = {
                            "sensor_id": s0.get("id"),
                            "nome": d.get("name"),
                            "alvo": d.get("ip"),
                            "status": _STATUS_SENSOR_RAVICOR.get(st_cod, f"Status {st_cod}"),
                            "valor": s0.get("value"),
                        }
                        chave_d = normalizar(str(d.get("name") or ""))
                        if chave_d:
                            sondas_por_chave[chave_d] = sonda_info
                        if "cloud fire" in chave_d or "1.1.1.1" in str(d.get("ip") or ""):
                            sondas_por_chave["cloudflare"] = sonda_info
                        if "8.8.8.8" in str(d.get("ip") or ""):
                            sondas_por_chave["google dns"] = sonda_info
            except Exception:  # noqa: BLE001
                pass

            itens = []
            por_cat: dict[str, int] = {}
            com_sonda = 0
            for s in (svcs_resp.get("data") or []):
                if not isinstance(s, dict):
                    continue
                cat = str(s.get("categoria") or "Outros")
                por_cat[cat] = por_cat.get(cat, 0) + 1
                if cat_filtro and cat_filtro != normalizar(cat):
                    continue
                nome_s = str(s.get("nome") or "")
                slug_s = str(s.get("slug") or "")
                if termo and termo not in normalizar(f"{nome_s} {cat} {slug_s}"):
                    continue
                n_norm = normalizar(nome_s)
                sonda = sondas_por_chave.get(n_norm)
                if sonda is None:
                    for ch_s, info_s in sondas_por_chave.items():
                        if len(ch_s) >= 4 and (ch_s == n_norm or n_norm.startswith(ch_s + " ") or ch_s == slug_s.lower()):
                            sonda = info_s
                            break
                if sonda:
                    com_sonda += 1
                if len(itens) < limite:
                    itens.append({
                        "id": s.get("id"),
                        "nome": nome_s,
                        "categoria": cat,
                        "slug": slug_s,
                        "escopo": "Local" if int(s.get("local") or 0) == 1 else "Global",
                        "sonda_local": sonda,
                    })
            # Prioriza na visualização serviços que possuem sonda ao vivo local para fácil diagnóstico
            itens.sort(key=lambda x: (0 if x.get("sonda_local") else 1, x["categoria"], x["nome"]))
            return {
                "ok": True,
                "modo": "servicos",
                "monitoramento_ativo": bool(svcs_resp.get("ativo")),
                "uf_referencia": cfg.get("minha_uf"),
                "alerta_regional": cfg.get("alerta_regional"),
                "alerta_status_min": cfg.get("alerta_status_min"),
                "locais_configurados": len(cfg.get("locais") or []) if isinstance(cfg.get("locais"), list) else 0,
                "total_servicos": svcs_resp.get("total", len(itens)),
                "total_filtrado": len(itens),
                "com_sonda_local": com_sonda,
                "alertas_abertos": svcs_resp.get("alertas_abertos", 0),
                "por_categoria": dict(sorted(por_cat.items(), key=lambda kv: (-kv[1], kv[0]))),
                "servicos": itens,
            }

        # modo == "alertas" (padrão)
        resumo_dev = ravi.device_status_summary()
        alertas_raw = ravi.device_alerts()
        lista_alertas = []
        for a in (alertas_raw.get("alerts") or []):
            if not isinstance(a, dict):
                continue
            if termo:
                hay = normalizar(
                    f"{a.get('device_name', '')} {a.get('device_ip', '')} "
                    f"{a.get('sensor_name', '')} {a.get('type_text', '')} {a.get('tag', '')}"
                )
                if termo not in hay:
                    continue
            lista_alertas.append({
                "id": a.get("id"),
                "data": a.get("date"),
                "dispositivo": a.get("device_name"),
                "ip": a.get("device_ip"),
                "sensor": a.get("sensor_name"),
                "tipo": a.get("type_text"),
                "tag": a.get("tag"),
                "mensagens": (a.get("messages") or [])[:2],
            })
        return {
            "ok": True,
            "modo": "alertas",
            "total_dispositivos": resumo_dev.get("total_devices", 0),
            "total_sensores": resumo_dev.get("total_sensors", 0),
            "contagem_sensores": resumo_dev.get("status_counts") or {},
            "total_alertas_ativos": alertas_raw.get("active_count", len(lista_alertas)),
            "total_filtrado": len(lista_alertas),
            "alertas": lista_alertas[:limite],
        }

