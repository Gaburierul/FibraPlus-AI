"""Ferramentas somente leitura do SmartOLT (OLTs, quedas PON, sinais, busca flexível e histórico)."""
from __future__ import annotations

import re
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from noc.parser import normalizar
from noc.tools.zabbix import _buscar_ips_host_zabbix_cache, _obter_catalogo_hosts_zabbix


def _resolver_olt_smartolt(cli: Any, alvo: str, ip: str = "") -> dict[str, Any] | None:
    from noc.correlator import decompor_hostname
    from noc.enrich import encontrar_olt_smartolt

    termo = (alvo or "").strip()
    ip_limpo = (ip or "").strip()
    if not termo and not ip_limpo:
        return None
    olts = cli.listar_olts()
    ips_cache = _buscar_ips_host_zabbix_cache(termo) if termo and not ip_limpo else []
    site = ""
    if termo and "-" in termo:
        site, _, _ = decompor_hostname(termo)
    return encontrar_olt_smartolt(olts, ip=ip_limpo or None, ips=ips_cache, nome=termo or None, site=site or None)


def obter_resumo_smartolt_para_host(
    host: str,
    *,
    hostid: str | None = None,
    ip: str | None = None,
) -> dict[str, Any] | None:
    """Retorna saúde/outages do SmartOLT para uma OLT do Zabbix (casando por IP; 0 chamadas pesadas)."""
    from clients.smartolt import SmartOLTClient, smartolt_configurado
    from noc.correlator import decompor_hostname
    from noc.enrich import encontrar_olt_smartolt

    if not smartolt_configurado():
        return None
    ips_cache = _buscar_ips_host_zabbix_cache(host, hostid=hostid)
    if not ips_cache and not ip:
        try:
            from clients.zabbix import ZabbixClient
            with ZabbixClient() as zbx:
                _obter_catalogo_hosts_zabbix(zbx)
            ips_cache = _buscar_ips_host_zabbix_cache(host, hostid=hostid)
        except Exception:  # noqa: BLE001
            ips_cache = []
    site = decompor_hostname(host)[0] if host and "-" in host else ""

    with SmartOLTClient() as so:
        olts = so.listar_olts()
        olt_obj = encontrar_olt_smartolt(olts, ip=ip, ips=ips_cache, nome=host, site=site)
        if not olt_obj or olt_obj.get("id") is None:
            return None
        oid = str(olt_obj["id"])
        def _ler_uptime() -> dict[str, Any]:
            try:
                for u in (so.obter_olts_uptime_e_temperatura().get("olts") or []):
                    if str(u.get("olt_id") or "") == oid:
                        return u
            except Exception:  # noqa: BLE001
                return {}
            return {}

        def _ler_outages() -> list[dict[str, Any]]:
            try:
                out_raw = so.obter_outages_pon()
                ach = _achatar_outages_smartolt(out_raw, limite=30)
                return [p for p in ach.get("pons") or [] if str(p.get("olt_id") or "") == oid]
            except Exception:  # noqa: BLE001
                return []

        with ThreadPoolExecutor(max_workers=2) as pool:
            fut_up = pool.submit(_ler_uptime)
            fut_out = pool.submit(_ler_outages)
            up_info = fut_up.result()
            outages_olt = fut_out.result()
        return {
            "olt_id": oid,
            "olt_name": olt_obj.get("name"),
            "hardware": olt_obj.get("olt_hardware_version"),
            "subscription_expired": bool(olt_obj.get("subscription_expired")),
            "uptime": up_info.get("uptime"),
            "env_temp": up_info.get("env_temp"),
            "voltage": up_info.get("voltage"),
            "power_state": up_info.get("power_state"),
            "outages_ativas": len(outages_olt),
            "pons_outage": outages_olt[:10],
        }


def _parsear_filtro_pon(pon_bruto: str = "", pon_type_bruto: str = "") -> tuple[str | None, str | None, str | None]:
    """Interpreta filtros flexíveis de PON/GPON (ex.: '1/4', '1/2/4', 'gpon 2/4', 'gpon').

    Retorna ``(board, port, pon_type)``. Em formato ZTE ``frame/slot/port`` (3 números,
    como ``1/2/4``), usa os dois últimos números como ``board/port`` do SmartOLT.
    """
    txt = (pon_bruto or "").strip()
    ptype = (pon_type_bruto or "").strip().upper()
    if ptype not in {"GPON", "EPON", "XG-PON", "XGS-PON"}:
        ptype = ""

    if not ptype and txt:
        m_tipo = re.search(r"\b(xgs?-?pon|gpon|epon)\b", txt, re.IGNORECASE)
        if m_tipo:
            ptype = m_tipo.group(1).upper()

    board: str | None = None
    port: str | None = None
    if txt:
        m3 = re.search(r"\b\d+\s*/\s*(\d+)\s*/\s*(\d+)\b", txt)
        m2 = re.search(r"\b(\d+)\s*/\s*(\d+)\b", txt)
        m_slot = re.search(r"(?:slot|board|placa)\s*[:=]?\s*(\d+)", txt, re.IGNORECASE)
        m_b_only = re.fullmatch(r"(\d+)\s*/?", txt)
        if m3:
            board, port = m3.group(1), m3.group(2)
        elif m2:
            board, port = m2.group(1), m2.group(2)
        elif m_slot:
            board = m_slot.group(1)
        elif m_b_only:
            board = m_b_only.group(1)
    return board, port, (ptype or None)


def _achatar_outages_smartolt(
    dados: dict[str, Any],
    filtro_olt_norm: str = "",
    limite: int = 40,
    *,
    board: str | None = None,
    port: str | None = None,
) -> dict[str, Any]:
    resumo_causas: dict[str, dict[str, int]] = {}
    pons_ativas: list[dict[str, Any]] = []
    for sec in dados.get("sections") or []:
        if not isinstance(sec, dict):
            continue
        causa = str(sec.get("key") or "unknown").lower()
        resumo_causas[causa] = {
            "pons": int(sec.get("pon_count") or 0),
            "assinantes": int(sec.get("subscribers") or 0),
        }
        for grp in sec.get("groups") or []:
            if not isinstance(grp, dict):
                continue
            for p in grp.get("pons") or []:
                if not isinstance(p, dict):
                    continue
                olt_nome = str(p.get("olt_name") or "")
                if filtro_olt_norm and filtro_olt_norm not in normalizar(olt_nome):
                    continue
                b_val = str(p.get("board") or "").strip()
                p_val = str(p.get("port") or "").strip()
                if board and b_val != str(board).strip():
                    continue
                if port and p_val != str(port).strip():
                    continue
                pons_ativas.append({
                    "causa": causa,
                    "olt_id": p.get("olt_id"),
                    "olt_name": olt_nome,
                    "board": b_val,
                    "port": p_val,
                    "pon": f"{b_val or '?'}/{p_val or '?'}",
                    "zona": p.get("zone_name") or grp.get("sublabel") or "",
                    "descricao": p.get("pon_description") or grp.get("label") or "",
                    "total_onus": int(p.get("total_onus") or 0),
                    "los": int(p.get("los_count") or 0),
                    "power_fail": int(p.get("power_count") or 0),
                    "offline": int(p.get("offline_count") or 0),
                    "odb_count": int(p.get("odb_count") or 0),
                    "odb_names": str(p.get("odb_names") or p.get("odb_name") or "")[:180],
                    "desde": p.get("latest_status_change") or grp.get("since") or "",
                })
    stale = dados.get("stale") if isinstance(dados.get("stale"), dict) else {}
    return {
        "total_pons_outage": len(pons_ativas) if (filtro_olt_norm or board or port) else int(dados.get("total_pons") or len(pons_ativas)),
        "por_causa": resumo_causas,
        "pons": pons_ativas[:limite],
        "stale_pons_mais_7d": int(stale.get("pon_count") or 0),
        "stale_assinantes_mais_7d": int(stale.get("subscribers") or 0),
        "unreachable_olts": dados.get("unreachable_olts") or [],
        "expired_olts": dados.get("expired_olts") or [],
    }


def _resumir_onu_smartolt(o: dict[str, Any]) -> dict[str, Any]:
    return {
        "external_id": o.get("unique_external_id"),
        "sn": o.get("sn"),
        "nome": o.get("name"),
        "olt_id": o.get("olt_id"),
        "olt": o.get("olt_name"),
        "pon": f"{o.get('board', '?')}/{o.get('port', '?')}",
        "onu": o.get("onu"),
        "zona": o.get("zone_name"),
        "odb": o.get("odb_name"),
        "odb_port": o.get("odb_port"),
        "modelo": o.get("onu_type_name"),
        "status": o.get("status"),
        "admin_status": o.get("administrative_status"),
        "ultima_mudanca": o.get("last_status_change"),
        "signal": o.get("signal"),
        "signal_1310": o.get("signal_1310"),
        "signal_1490": o.get("signal_1490"),
        "modo": o.get("mode"),
        "wan_mode": o.get("wan_mode"),
        "username": o.get("username"),
    }


def _tool_smartolt_olts(args: dict[str, Any]) -> dict[str, Any]:
    from clients.smartolt import SmartOLTClient, obter_telemetria_smartolt

    modo = str(args.get("modo") or "resumo").strip().lower()
    if modo not in {"resumo", "outages", "olt", "sinal_baixo", "offline", "nao_configuradas", "cota"}:
        modo = "resumo"

    if modo == "cota":
        return {"ok": True, "modo": "cota", "cota": obter_telemetria_smartolt()}

    olt_alvo = str(args.get("olt") or "").strip()
    ip_alvo = str(args.get("ip") or "").strip()
    max_lim = 160 if modo == "olt" else 60
    limite = max(1, min(int(args.get("limite", 128 if modo == "olt" else 25)), max_lim))
    pagina = max(1, int(args.get("pagina", 1)))
    pon_b, pon_p, pon_tipo = _parsear_filtro_pon(
        str(args.get("pon") or ""),
        str(args.get("pon_type") or ""),
    )
    board_f = str(args.get("board") or "").strip() or pon_b
    port_f = str(args.get("port") or "").strip() or pon_p

    with SmartOLTClient() as so:
        olt_obj: dict[str, Any] | None = None
        if olt_alvo or ip_alvo:
            olt_obj = _resolver_olt_smartolt(so, olt_alvo, ip=ip_alvo)
            if olt_obj is None and modo in {"olt", "sinal_baixo", "offline"}:
                if olt_alvo.isdigit():
                    olt_obj = {"id": olt_alvo, "name": olt_alvo}
                else:
                    return {
                        "ok": False,
                        "erro": f"OLT '{olt_alvo}' não encontrada no SmartOLT.",
                        "cota": so.telemetria(),
                    }

        if modo == "outages":
            oid = olt_obj["id"] if olt_obj else None
            bruto = so.obter_outages_pon(olt_id=oid)
            res = _achatar_outages_smartolt(
                bruto,
                filtro_olt_norm="" if oid else normalizar(olt_alvo),
                limite=limite,
                board=board_f,
                port=port_f,
            )
            return {"ok": True, "modo": "outages", **res, "meta": bruto.get("meta"), "cota": so.telemetria()}

        if modo == "resumo":
            with ThreadPoolExecutor(max_workers=3) as pool:
                f_olts = pool.submit(so.listar_olts)
                f_up = pool.submit(so.obter_olts_uptime_e_temperatura)
                f_out = pool.submit(so.obter_outages_pon)
                olts_cat = f_olts.result()
                up_res = f_up.result()
                out_res = f_out.result()
            mapa_up = {str(u.get("olt_id")): u for u in (up_res.get("olts") or []) if u.get("olt_id") is not None}
            filtro_norm = normalizar(olt_alvo)
            olts_out: list[dict[str, Any]] = []
            em_bateria: list[str] = []
            expiradas: list[str] = []
            for o in olts_cat:
                oid = str(o.get("id") or "")
                nome = str(o.get("name") or "")
                if filtro_norm and filtro_norm not in normalizar(nome):
                    continue
                up = mapa_up.get(oid, {})
                pstate = up.get("power_state")
                if pstate == "on_battery":
                    em_bateria.append(nome or oid)
                if o.get("subscription_expired"):
                    expiradas.append(nome or oid)
                olts_out.append({
                    "id": oid,
                    "name": nome,
                    "hardware": o.get("olt_hardware_version"),
                    "subscription_expired": bool(o.get("subscription_expired")),
                    "uptime": up.get("uptime"),
                    "env_temp": up.get("env_temp"),
                    "voltage": up.get("voltage"),
                    "power_state": pstate,
                })
            outages = _achatar_outages_smartolt(
                out_res, filtro_olt_norm=filtro_norm, limite=limite, board=board_f, port=port_f
            )
            return {
                "ok": True,
                "modo": "resumo",
                "total_olts": len(olts_out),
                "total_olts_rede": len(olts_cat),
                "olts_em_bateria": em_bateria,
                "olts_assinatura_vencida": expiradas,
                "olts": olts_out[:60],
                "outages": outages,
                "cota": so.telemetria(),
            }

        if modo == "olt":
            if not olt_obj:
                return {"ok": False, "erro": "Informe o parâmetro 'olt' (nome ou ID) para modo='olt'."}
            oid = str(olt_obj["id"])
            with ThreadPoolExecutor(max_workers=4) as pool:
                f_up = pool.submit(so.obter_olt_uptime_e_temperatura, oid)
                f_pons = pool.submit(so.obter_portas_pon_olt, oid)
                f_out = pool.submit(so.obter_outages_pon, oid)
                f_upl = pool.submit(so.obter_uplinks_olt, oid) if bool(args.get("incluir_uplinks", True)) else None
                f_plc = pool.submit(so.obter_placas_olt, oid) if bool(args.get("incluir_placas", False)) else None
                uptime = f_up.result()
                pons = f_pons.result()
                out_res = f_out.result()
                uplinks = f_upl.result() if f_upl else []
                placas = f_plc.result() if f_plc else []

            outages_flat = _achatar_outages_smartolt(out_res, limite=40)
            outage_por_pon = {p["pon"]: p for p in (outages_flat.get("pons") or [])}

            total_onus = sum(int(p.get("onus_count") or 0) for p in pons)
            online_onus = sum(int(p.get("online_onus_count") or 0) for p in pons)
            pon_desc_q = normalizar(str(args.get("termo") or ""))

            pons_filtradas = []
            for p in pons:
                b_val = str(p.get("board") or "").strip()
                p_val = str(p.get("pon_port") or p.get("port") or "").strip()
                pt_val = str(p.get("pon_type") or "GPON").strip().upper()
                pon_chave = f"{b_val}/{p_val}"
                if board_f and b_val != board_f:
                    continue
                if port_f and p_val != port_f:
                    continue
                if pon_tipo and pon_tipo not in pt_val:
                    continue
                tot_p = int(p.get("onus_count") or 0)
                on_p = int(p.get("online_onus_count") or 0)
                off_p = max(0, tot_p - on_p)
                st_op = str(p.get("operational_status") or "")
                out_p = outage_por_pon.get(pon_chave)
                if bool(args.get("somente_com_problema", False)):
                    if st_op.lower() == "up" and off_p == 0 and not out_p:
                        continue
                if pon_desc_q and pon_desc_q not in normalizar(f"{pon_chave} {pt_val} {p.get('description', '')}"):
                    continue
                pons_filtradas.append({
                    **p,
                    "pon": pon_chave,
                    "pon_type": pt_val,
                    "offline_onus_count": off_p,
                    "percentual_queda": round(100.0 * off_p / tot_p, 1) if tot_p else 0.0,
                    "outage": out_p,
                })

            pons_filtradas.sort(
                key=lambda p: (
                    0 if p.get("outage") else 1,
                    -int(p.get("offline_onus_count") or 0),
                    int(p.get("board") or 0) if str(p.get("board") or "").isdigit() else 999,
                    int(p.get("pon_port") or 0) if str(p.get("pon_port") or "").isdigit() else 999,
                )
            )
            return {
                "ok": True,
                "modo": "olt",
                "olt": olt_obj,
                "saude": uptime,
                "totais_pon": {
                    "portas_pon": len(pons),
                    "portas_filtradas": len(pons_filtradas),
                    "total_onus": total_onus,
                    "online_onus": online_onus,
                    "offline_onus": max(0, total_onus - online_onus),
                },
                "portas_pon": pons_filtradas[:limite],
                "uplinks": uplinks[:30],
                "placas": placas[:30],
                "outages": outages_flat,
                "cota": so.telemetria(),
            }

        if modo == "nao_configuradas":
            oid = olt_obj["id"] if olt_obj else None
            bruto = so.listar_onus_nao_configuradas(olt_id=oid)
            mapa_nomes = {str(o.get("id")): o.get("name") for o in so.listar_olts()}
            itens = []
            for u in bruto.get("onus") or []:
                b_val = str(u.get("board") or "").strip()
                p_val = str(u.get("port") or "").strip()
                pt_val = str(u.get("pon_type") or "GPON").strip().upper()
                if board_f and b_val != board_f:
                    continue
                if port_f and p_val != port_f:
                    continue
                if pon_tipo and pon_tipo not in pt_val:
                    continue
                item = dict(u)
                item["olt_name"] = mapa_nomes.get(str(u.get("olt_id")), str(u.get("olt_id") or ""))
                itens.append(item)
            return {
                "ok": True,
                "modo": "nao_configuradas",
                "total": len(itens),
                "onus": itens[:limite],
                "expired_olts": bruto.get("expired_olts") or [],
                "meta": bruto.get("meta"),
                "cota": so.telemetria(),
            }

        # sinal_baixo / offline — SEMPRE paginado via get_all_onus_details
        comuns: dict[str, Any] = {
            "page": pagina,
            "page_size": limite,
            "olt_id": olt_obj["id"] if olt_obj else None,
            "board": board_f,
            "port": port_f,
            "zone": args.get("zona") or args.get("zone"),
            "odb": args.get("odb"),
        }
        if modo == "sinal_baixo":
            nivel = str(args.get("nivel") or "critical").strip().lower()
            if nivel not in {"critical", "warning", "very_good"}:
                nivel = "critical"
            bruto = so.listar_onus(signal=nivel, **comuns)
            return {
                "ok": True,
                "modo": "sinal_baixo",
                "nivel": nivel,
                "page": bruto["page"],
                "total_pages": bruto["total_pages"],
                "total_items": bruto["total_items"],
                "onus": [_resumir_onu_smartolt(o) for o in bruto["onus"]],
                "expired_olts": bruto.get("expired_olts") or [],
                "meta": bruto.get("meta"),
                "cota": so.telemetria(),
            }

        causa = str(args.get("causa") or "los,pwrfail,offline").strip().lower()
        bruto = so.listar_onus(status=causa, **comuns)
        return {
            "ok": True,
            "modo": "offline",
            "causa": causa,
            "page": bruto["page"],
            "total_pages": bruto["total_pages"],
            "total_items": bruto["total_items"],
            "onus": [_resumir_onu_smartolt(o) for o in bruto["onus"]],
            "expired_olts": bruto.get("expired_olts") or [],
            "meta": bruto.get("meta"),
            "cota": so.telemetria(),
        }


def _parece_trecho_serial(texto: str) -> bool:
    """Identifica se o termo parece um serial GPON/EPON ou MAC (completo ou trecho como ``71BF``)."""
    bruto = (texto or "").strip()
    if not bruto or " " in bruto:
        return False
    compacto = re.sub(r"[^0-9A-Za-z]", "", bruto)
    if not 3 <= len(compacto) <= 20:
        return False
    if "." in bruto or "@" in bruto or "_" in bruto:
        return False
    # MAC/serial com separadores (AA:BB:CC, E4-71-BF)
    if (":" in bruto or "-" in bruto) and all(c in "0123456789abcdefABCDEF:-" for c in bruto):
        return len(compacto) >= 4
    # Prefixo de fabricante GPON (ZTEG, HWTC, FHTT, ALCL...) + dígitos
    if len(compacto) >= 6 and compacto[:4].isalpha() and any(c.isdigit() for c in compacto[4:]):
        return True
    # Trecho hexadecimal contendo ao menos 1 dígito e 1 letra hex (ex.: 71BF, D14E71BF, 4E71)
    if all(c in "0123456789abcdefABCDEF" for c in compacto):
        tem_dig = any(c.isdigit() for c in compacto)
        tem_hex = any(c.isalpha() for c in compacto)
        return (tem_dig and tem_hex and len(compacto) >= 4) or len(compacto) in {12, 16}
    return False


def _buscar_onus_smartolt_flexivel(
    so: Any,
    termo_bruto: str,
    *,
    limite: int = 20,
    filtros_extra: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], str | None, str, list[str]]:
    """Busca ONUs no SmartOLT (paginado) tentando ``sn``, ``name``, ``external_id`` e ``odb`` na melhor ordem."""
    from clients.ixc import extrair_termo_busca

    termo = extrair_termo_busca(termo_bruto)
    sn_compacto = re.sub(r"[^0-9A-Za-z]", "", termo)
    extra = {k: v for k, v in (filtros_extra or {}).items() if v is not None and str(v).strip() != ""}
    odb_valido = bool(termo and len(termo) >= 2 and re.fullmatch(r"[A-Za-z0-9 _-]+", termo))

    tentativas: list[tuple[str, str]] = []
    if _parece_trecho_serial(termo):
        tentativas.append(("sn", sn_compacto))
        tentativas.append(("name", termo))
        tentativas.append(("external_id", termo))
        if odb_valido:
            tentativas.append(("odb", termo))
    else:
        tentativas.append(("name", termo))
        if " " not in termo and len(sn_compacto) >= 3:
            tentativas.append(("sn", sn_compacto))
        tentativas.append(("external_id", termo))
        if odb_valido:
            tentativas.append(("odb", termo))

    campos_tentados: list[str] = []
    ultimo_bruto: dict[str, Any] = {"page": 1, "page_size": limite, "total_items": 0, "total_pages": 1, "onus": [], "expired_olts": [], "meta": {}}
    vistos: set[tuple[str, str]] = set()
    for campo, valor in tentativas:
        if not valor or (campo, valor) in vistos or campo in extra:
            continue
        vistos.add((campo, valor))
        campos_tentados.append(campo)
        try:
            bruto = so.listar_onus(page=1, page_size=limite, **extra, **{campo: valor})
        except Exception:  # noqa: BLE001
            continue
        ultimo_bruto = bruto
        if bruto.get("onus"):
            return bruto, campo, termo, campos_tentados
    return ultimo_bruto, None, termo, campos_tentados


def _resolver_external_id_onu(so: Any, args: dict[str, Any]) -> tuple[str | None, dict[str, Any] | None]:
    from clients.ixc import extrair_termo_busca

    eid = str(args.get("external_id") or "").strip()
    if eid:
        return eid, None
    sn = re.sub(r"[^0-9A-Za-z]", "", extrair_termo_busca(str(args.get("sn") or "")))
    if sn:
        achados = so.listar_onus(page=1, page_size=5, sn=sn)
        onus = achados.get("onus") or []
        if len(onus) == 1:
            return str(onus[0].get("unique_external_id") or ""), onus[0]
        if len(onus) > 1:
            return None, None
        por_sn = so.buscar_onu_por_sn(sn)
        onus_sn = por_sn.get("onus") or []
        if len(onus_sn) == 1:
            return str(onus_sn[0].get("unique_external_id") or ""), onus_sn[0]
    termo = str(args.get("nome") or args.get("termo") or "").strip()
    if termo:
        bruto, _, _, _ = _buscar_onus_smartolt_flexivel(so, termo, limite=5)
        onus = bruto.get("onus") or []
        if len(onus) == 1:
            return str(onus[0].get("unique_external_id") or ""), onus[0]
    return None, None


def _tool_smartolt_onu(args: dict[str, Any]) -> dict[str, Any]:
    from clients.smartolt import SmartOLTClient

    modo = str(args.get("modo") or "buscar").strip().lower()
    if modo not in {"buscar", "detalhes", "historico", "tempo_real", "mac"}:
        modo = "buscar"
    limite = max(1, min(int(args.get("limite", 20)), 50))
    olt_alvo = str(args.get("olt") or "").strip()

    with SmartOLTClient() as so:
        olt_obj = _resolver_olt_smartolt(so, olt_alvo) if olt_alvo else None
        oid = olt_obj["id"] if olt_obj else (olt_alvo if olt_alvo.isdigit() else None)

        if modo == "mac":
            mac = str(args.get("mac") or args.get("termo") or "").strip()
            if not mac:
                return {"ok": False, "erro": "Informe o endereço 'mac' para modo='mac'."}
            if not oid:
                return {
                    "ok": False,
                    "erro": "Por proteção de cota do SmartOLT, informe também 'olt' (nome ou ID) ao buscar por MAC.",
                }
            res = so.buscar_onu_por_mac(mac, oid)
            return {"ok": True, "modo": "mac", **res, "cota": so.telemetria()}

        if modo == "buscar":
            from clients.ixc import extrair_termo_busca

            sn_raw = str(args.get("sn") or "").strip()
            sn = re.sub(r"[^0-9A-Za-z]", "", extrair_termo_busca(sn_raw)) if sn_raw else None
            eid = str(args.get("external_id") or "").strip() or None
            nome = str(args.get("nome") or "").strip() or None
            termo = str(args.get("termo") or "").strip()
            zona = str(args.get("zona") or args.get("zone") or "").strip() or None
            odb = str(args.get("odb") or "").strip() or None
            vlan = str(args.get("vlan") or "").strip() or None
            pb, pp, ptype = _parsear_filtro_pon(str(args.get("pon") or ""), str(args.get("pon_type") or ""))
            board_f = str(args.get("board") or "").strip() or pb
            port_f = str(args.get("port") or "").strip() or pp

            def _filtrar_tipo_pon(lista_onus: list[dict[str, Any]]) -> list[dict[str, Any]]:
                if not ptype:
                    return lista_onus
                return [
                    o for o in lista_onus
                    if str(o.get("pon_type") or "").strip().upper() == ptype
                ]

            filtros_extra = {
                "olt_id": oid,
                "board": board_f,
                "port": port_f,
                "zone": zona,
                "odb": odb,
                "vlan": vlan,
            }
            if termo and not (sn or eid or nome):
                bruto, campo_hit, termo_limpo, campos_tentados = _buscar_onus_smartolt_flexivel(
                    so, termo, limite=limite, filtros_extra=filtros_extra
                )
                onus_res = _filtrar_tipo_pon([_resumir_onu_smartolt(o) for o in bruto["onus"]])
                return {
                    "ok": True,
                    "modo": "buscar",
                    "termo_limpo": termo_limpo,
                    "campo_encontrado": campo_hit,
                    "campos_tentados": campos_tentados,
                    "filtro_pon": {"board": board_f, "port": port_f, "pon_type": ptype},
                    "total_items": len(onus_res) if ptype else bruto["total_items"],
                    "onus": onus_res,
                    "expired_olts": bruto.get("expired_olts") or [],
                    "meta": bruto.get("meta"),
                    "cota": so.telemetria(),
                }
            if not any((sn, eid, nome, oid, zona, odb, vlan, board_f, port_f, ptype)):
                return {
                    "ok": False,
                    "erro": "Informe ao menos um filtro (termo, sn, external_id, nome, olt, pon/GPON, zona, odb ou vlan).",
                }
            bruto = so.listar_onus(
                page=1,
                page_size=limite,
                olt_id=oid,
                board=board_f,
                port=port_f,
                zone=zona,
                odb=odb,
                sn=sn,
                external_id=eid,
                name=nome,
                vlan=vlan,
            )
            onus_res = _filtrar_tipo_pon([_resumir_onu_smartolt(o) for o in bruto["onus"]])
            return {
                "ok": True,
                "modo": "buscar",
                "filtro_pon": {"board": board_f, "port": port_f, "pon_type": ptype},
                "total_items": len(onus_res) if ptype else bruto["total_items"],
                "onus": onus_res,
                "expired_olts": bruto.get("expired_olts") or [],
                "meta": bruto.get("meta"),
                "cota": so.telemetria(),
            }

        eid_resolvido, _ = _resolver_external_id_onu(so, args)
        if not eid_resolvido:
            return {
                "ok": False,
                "erro": (
                    "ONU não localizada de forma única. Informe 'external_id' ou 'sn' "
                    "(ou use modo='buscar' primeiro para obter o external_id exato)."
                ),
                "cota": so.telemetria(),
            }

        if modo == "detalhes":
            det = so.obter_onu_detalhes(eid_resolvido)
            perfis = {}
            try:
                perfis = so.obter_perfis_velocidade_onu(eid_resolvido)
            except Exception:  # noqa: BLE001
                perfis = {}
            return {
                "ok": True,
                "modo": "detalhes",
                "external_id": eid_resolvido,
                "onu": det,
                "perfis_velocidade": perfis,
                "cota": so.telemetria(),
            }

        if modo == "historico":
            hist = so.obter_historico_status_onu(
                eid_resolvido,
                data_inicio=args.get("data_inicio"),
                data_fim=args.get("data_fim"),
            )
            return {"ok": True, "modo": "historico", **hist, "cota": so.telemetria()}

        # tempo_real — leitura AO VIVO para 1 única ONU (com cache 60-90s e semáforo)
        st = so.obter_onu_status_ao_vivo(eid_resolvido)
        sig = so.obter_onu_sinal_ao_vivo(eid_resolvido)
        saida: dict[str, Any] = {
            "ok": True,
            "modo": "tempo_real",
            "external_id": eid_resolvido,
            "status_ao_vivo": {
                "onu_status": st.get("onu_status"),
                "last_status_change": st.get("last_status_change"),
                "meta": st.get("meta"),
            },
            "sinal_ao_vivo": {
                "onu_signal": sig.get("onu_signal"),
                "onu_signal_value": sig.get("onu_signal_value"),
                "onu_signal_1310": sig.get("onu_signal_1310"),
                "onu_signal_1490": sig.get("onu_signal_1490"),
                "meta": sig.get("meta"),
            },
        }
        if modo == "tempo_real" and bool(args.get("incluir_completo", False)):
            full = so.obter_onu_status_completo_ao_vivo(eid_resolvido)
            saida["status_completo_cli"] = full.get("full_status_info")
            saida["meta_completo"] = full.get("meta")
        saida["cota"] = so.telemetria()
        return saida

