"""Ferramentas unificadas do NOC (diagnóstico cruzado de cliente e saúde/logs)."""
from __future__ import annotations

import json
import statistics
import time
from datetime import datetime
from pathlib import Path
from typing import Any

from noc.consulta import FUSO
from noc.tools.comum import RAIZ
from noc.tools.ravicor import _tool_ravicor_concentradoras
from noc.tools.smartolt import (
    _achatar_outages_smartolt,
    _buscar_onus_smartolt_flexivel,
    _resumir_onu_smartolt,
)


def _obter_contexto_vizinhos_smartolt(so: Any, onu_bruta: dict[str, Any]) -> dict[str, Any] | None:
    """Consulta 1 página no banco SmartOLT para a mesma CTO (odb) ou PON e isola o escopo da falha."""
    from noc.enrich import extrair_rx_dbm

    oid = onu_bruta.get("olt_id")
    odb = str(onu_bruta.get("odb_name") or "").strip()
    board = onu_bruta.get("board")
    port = onu_bruta.get("port")
    if oid is None:
        return None

    escopo = "CTO" if odb else "PON"
    try:
        if odb:
            res = so.listar_onus(page=1, page_size=32, olt_id=oid, odb=odb)
        elif board is not None and port is not None:
            res = so.listar_onus(page=1, page_size=64, olt_id=oid, board=board, port=port)
        else:
            return None
    except Exception:  # noqa: BLE001
        return None

    onus = res.get("onus") or []
    if not onus:
        return None

    online = los = pwr = offline = critico = alerta = 0
    rx_vals: list[float] = []
    for u in onus:
        st = str(u.get("status") or "").strip().lower()
        if st == "online":
            online += 1
        elif "los" in st:
            los += 1
        elif "power" in st or "pwr" in st or "dying" in st:
            pwr += 1
        else:
            offline += 1
        sig = str(u.get("signal") or "").strip().lower()
        rx = extrair_rx_dbm(u.get("signal_1310"))
        if rx is not None:
            rx_vals.append(rx)
        if sig == "critical" or (rx is not None and rx <= -28.0):
            critico += 1
        elif sig == "warning" or (rx is not None and rx <= -25.0):
            alerta += 1

    total = len(onus)
    total_off = los + pwr + offline
    return {
        "escopo": escopo,
        "odb": odb or None,
        "pon": f"{board}/{port}" if board is not None and port is not None else None,
        "total_amostra": total,
        "total_real": int(res.get("total_items") or total),
        "online": online,
        "los": los,
        "power_fail": pwr,
        "offline": offline,
        "total_offline": total_off,
        "pct_offline": round((total_off / total) * 100, 1) if total else 0.0,
        "sinal_critico": critico,
        "sinal_alerta": alerta,
        "rx_mediana_dbm": round(statistics.median(rx_vals), 2) if rx_vals else None,
        "rx_pior_dbm": round(min(rx_vals), 2) if rx_vals else None,
    }


def _construir_veredito_cruzado(
    ixc_dict: dict[str, Any],
    smartolt_onu: dict[str, Any] | None,
    smartolt_ao_vivo: dict[str, Any] | None,
    contexto_vizinhos: dict[str, Any] | None,
    outage_pon: dict[str, Any] | None,
    historico_24h: dict[str, Any] | None,
) -> dict[str, Any]:
    """Cruza IXC + SmartOLT (banco, ao vivo, CTO/PON e 24h) em um veredito objetivo de camada."""
    from noc.enrich import extrair_rx_dbm

    st_ixc = str(ixc_dict.get("status_operacional") or "")
    est = ixc_dict.get("analise_estabilidade") or {}
    opt_ixc = ixc_dict.get("qualidade_optica") or {}
    logins = ixc_dict.get("logins") or []
    ixc_online = any(str(lg.get("online") or "").upper() == "S" for lg in logins if isinstance(lg, dict))

    status_so_db = str((smartolt_onu or {}).get("status") or "").strip()
    status_so_vivo = str(((smartolt_ao_vivo or {}).get("status") or "")).strip()
    status_so = status_so_vivo or status_so_db
    so_low = status_so.lower()
    so_online = so_low == "online"
    so_los = "los" in so_low
    so_pwr = "power" in so_low or "pwr" in so_low or "dying" in so_low

    rx_so = extrair_rx_dbm((smartolt_ao_vivo or {}).get("signal_1310") or (smartolt_onu or {}).get("signal_1310"))
    rx_ref = rx_so if rx_so is not None else opt_ixc.get("rx_dbm")
    divergencia = bool(logins and status_so and (ixc_online != so_online))

    evidencias: list[str] = []
    if st_ixc:
        evidencias.append(f"IXC={st_ixc}")
    if status_so:
        evidencias.append(f"SmartOLT={'ao_vivo:' if status_so_vivo else ''}{status_so}")
    if rx_ref is not None:
        evidencias.append(f"RX={rx_ref:.1f} dBm")
    if est.get("ultima_causa_desconexao"):
        evidencias.append(f"Radius={est['ultima_causa_desconexao']}")
    if est.get("flapping"):
        evidencias.append(f"Flapping={est.get('quedas_24h', 0)}/24h")
    if historico_24h and isinstance(historico_24h.get("summary"), dict):
        s24 = historico_24h["summary"]
        if int(s24.get("interruptions") or 0) > 0:
            evidencias.append(f"ONU_24h={s24.get('interruptions')} quedas")

    if st_ixc == "BLOQUEIO_ADMINISTRATIVO":
        return {
            "causa_provavel": "BLOQUEIO_ADMINISTRATIVO",
            "escopo": "ADMINISTRATIVO",
            "confianca": "alta",
            "divergencia_ixc_smartolt": divergencia,
            "resumo_tecnico": f"Restrição administrativa/contratual no IXC ({ixc_dict.get('resumo') or 'bloqueio ativo'}).",
            "evidencias": evidencias,
        }

    if outage_pon:
        return {
            "causa_provavel": "PON_MASSIVA",
            "escopo": "PON",
            "confianca": "alta",
            "divergencia_ixc_smartolt": divergencia,
            "resumo_tecnico": (
                f"Falha massiva confirmada na PON {outage_pon.get('pon')} ({outage_pon.get('causa')}: "
                f"{outage_pon.get('los', 0)} LOS / {outage_pon.get('power_fail', 0)} energia / "
                f"{outage_pon.get('offline', 0)} offline)."
            ),
            "evidencias": evidencias,
        }

    if contexto_vizinhos and contexto_vizinhos.get("escopo") == "CTO":
        off_cto = int(contexto_vizinhos.get("total_offline") or 0)
        tot_cto = int(contexto_vizinhos.get("total_amostra") or 0)
        los_cto = int(contexto_vizinhos.get("los") or 0)
        pwr_cto = int(contexto_vizinhos.get("power_fail") or 0)
        odb = contexto_vizinhos.get("odb") or "CTO"
        if tot_cto >= 2 and off_cto >= 2 and (off_cto / tot_cto) >= 0.4:
            if pwr_cto > los_cto:
                return {
                    "causa_provavel": "CTO_PARCIAL_ENERGIA",
                    "escopo": "CTO",
                    "confianca": "alta",
                    "divergencia_ixc_smartolt": divergencia,
                    "resumo_tecnico": (
                        f"Queda coletiva por energia na {odb}: {off_cto}/{tot_cto} ONUs offline "
                        f"({pwr_cto} Power fail · {los_cto} LOS)."
                    ),
                    "evidencias": evidencias,
                }
            return {
                "causa_provavel": "CTO_PARCIAL_OPTICA",
                "escopo": "CTO",
                "confianca": "alta",
                "divergencia_ixc_smartolt": divergencia,
                "resumo_tecnico": (
                    f"Falha óptica coletiva na {odb}: {off_cto}/{tot_cto} ONUs fora "
                    f"({los_cto} LOS · {pwr_cto} Power fail; mediana RX vizinhos: {contexto_vizinhos.get('rx_mediana_dbm')} dBm)."
                ),
                "evidencias": evidencias,
            }

    viz_txt = ""
    if contexto_vizinhos and contexto_vizinhos.get("total_amostra"):
        viz_txt = (
            f" ({contexto_vizinhos.get('escopo')} {contexto_vizinhos.get('odb') or contexto_vizinhos.get('pon')}: "
            f"{contexto_vizinhos.get('online')}/{contexto_vizinhos.get('total_amostra')} online"
            + (
                f", mediana RX {contexto_vizinhos['rx_mediana_dbm']} dBm"
                if contexto_vizinhos.get("rx_mediana_dbm") is not None
                else ""
            )
            + ")"
        )

    if so_los:
        return {
            "causa_provavel": "CAMADA_OPTICA_CLIENTE",
            "escopo": "CLIENTE",
            "confianca": "alta",
            "divergencia_ixc_smartolt": divergencia,
            "resumo_tecnico": f"Queda isolada na camada óptica (LOS na ONU){viz_txt}; provável rompimento/conector no drop do cliente.",
            "evidencias": evidencias,
        }
    if so_pwr:
        return {
            "causa_provavel": "ENERGIA_LOCAL_CLIENTE",
            "escopo": "CLIENTE",
            "confianca": "alta",
            "divergencia_ixc_smartolt": divergencia,
            "resumo_tecnico": f"ONU sem energia (Power fail / DyingGasp){viz_txt}; cliente sem alimentação elétrica ou fonte desligada.",
            "evidencias": evidencias,
        }
    if so_online and logins and not ixc_online:
        causa_r = est.get("ultima_causa_desconexao") or "sem causa registrada"
        return {
            "causa_provavel": "PPPOE_ROTEADOR_OU_BRAS",
            "escopo": "CLIENTE",
            "confianca": "alta" if status_so_vivo else "media",
            "divergencia_ixc_smartolt": True,
            "resumo_tecnico": (
                f"ONU online no SmartOLT{f' (RX {rx_ref:.1f} dBm)' if rx_ref is not None else ''}, porém PPPoE OFFLINE no IXC "
                f"(causa Radius: {causa_r}) — indica problema no roteador do cliente, cabo LAN/WAN ou sessão PPPoE."
            ),
            "evidencias": evidencias,
        }
    if rx_ref is not None and (rx_ref <= -28.0 or rx_ref >= -7.0):
        return {
            "causa_provavel": "SINAL_DEGRADADO",
            "escopo": "CLIENTE",
            "confianca": "alta",
            "divergencia_ixc_smartolt": divergencia,
            "resumo_tecnico": f"Cliente conectado com sinal óptico crítico ({rx_ref:.2f} dBm){viz_txt}; risco iminente de queda/perda de pacotes.",
            "evidencias": evidencias,
        }
    if est.get("flapping") or (
        historico_24h and isinstance(historico_24h.get("summary"), dict) and int(historico_24h["summary"].get("interruptions") or 0) >= 4
    ):
        q_rad = est.get("quedas_24h", 0)
        q_so = (historico_24h or {}).get("summary", {}).get("interruptions", 0)
        return {
            "causa_provavel": "FLAPPING_INSTABILIDADE",
            "escopo": "CLIENTE",
            "confianca": "alta",
            "divergencia_ixc_smartolt": divergencia,
            "resumo_tecnico": (
                f"Conexão instável (flapping): {q_rad} desconexões Radius/24h e {q_so} interrupções ONU/24h{viz_txt}."
            ),
            "evidencias": evidencias,
        }
    if ixc_online and (so_online or not smartolt_onu):
        return {
            "causa_provavel": "NORMAL",
            "escopo": "CLIENTE",
            "confianca": "alta",
            "divergencia_ixc_smartolt": divergencia,
            "resumo_tecnico": f"Sessão PPPoE e camada óptica sem anomalias críticas no momento{viz_txt}.",
            "evidencias": evidencias,
        }
    return {
        "causa_provavel": "INDETERMINADO",
        "escopo": "INDETERMINADO",
        "confianca": "baixa",
        "divergencia_ixc_smartolt": divergencia,
        "resumo_tecnico": ixc_dict.get("resumo") or "Dados parciais; validar status ao vivo na OLT/BRAS.",
        "evidencias": evidencias,
    }


def _tool_noc_diagnosticar_cliente(args: dict[str, Any]) -> dict[str, Any]:
    """Cruza IXC (Radius + radacct + óptica) + SmartOLT (ONU + vizinhos CTO/PON + outage + 24h + ao vivo se divergir) + BRAS."""
    import os

    from clients.ixc import IXCClient, extrair_termo_busca
    from clients.smartolt import SmartOLTClient, smartolt_configurado
    from noc.enrich import _extrair_sn_diagnostico_ixc

    termo_bruto = str(args.get("termo") or "").strip()
    if not termo_bruto:
        return {"ok": False, "erro": "Informe o parâmetro 'termo' (login, IP, MAC, serial ou '#id_cliente')."}
    termo = extrair_termo_busca(termo_bruto)
    incluir_hist = bool(args.get("incluir_historico_onu", True))
    incluir_bras = bool(args.get("incluir_bras", False))
    incluir_ao_vivo = bool(args.get("incluir_ao_vivo", False))

    fontes: list[str] = []
    avisos: list[str] = []
    ixc_dict: dict[str, Any] = {}
    sn_candidato = ""
    login_candidato = ""

    try:
        with IXCClient() as ixc:
            diag = ixc.diagnosticar(termo)
        ixc_dict = diag.to_dict()
        fontes.append("ixc")
        if diag.status_operacional != "BUSCA_AMBIGUA":
            sn_candidato = _extrair_sn_diagnostico_ixc(diag)
            if diag.logins and isinstance(diag.logins[0], dict):
                login_candidato = str(diag.logins[0].get("login") or "").strip()
    except Exception as exc:  # noqa: BLE001
        avisos.append(f"IXC indisponível ({type(exc).__name__}): {str(exc)[:140]}")

    smartolt_onu: dict[str, Any] | None = None
    smartolt_candidatos: list[dict[str, Any]] = []
    outage_pon: dict[str, Any] | None = None
    historico_24h: dict[str, Any] | None = None
    contexto_vizinhos: dict[str, Any] | None = None
    smartolt_ao_vivo: dict[str, Any] | None = None
    cota_so: dict[str, Any] | None = None

    if smartolt_configurado():
        try:
            with SmartOLTClient() as so:
                achados: list[dict[str, Any]] = []
                if sn_candidato:
                    achados = so.listar_onus(page=1, page_size=5, sn=sn_candidato).get("onus") or []
                if not achados and login_candidato:
                    bruto_l, _, _, _ = _buscar_onus_smartolt_flexivel(so, login_candidato, limite=5)
                    achados = bruto_l.get("onus") or []
                if not achados and termo:
                    bruto_t, _, _, _ = _buscar_onus_smartolt_flexivel(so, termo, limite=10)
                    achados = bruto_t.get("onus") or []
                fontes.append("smartolt")
                if len(achados) > 1 and not sn_candidato:
                    smartolt_candidatos = [_resumir_onu_smartolt(o) for o in achados[:10]]
                elif achados:
                    onu_bruta = achados[0]
                    smartolt_onu = _resumir_onu_smartolt(onu_bruta)
                    # Ponte reversa: se IXC não localizou antes (ex.: busca por CTO ou trecho no SmartOLT),
                    # reconsulta o IXC com o serial/username exato devolvido pelo SmartOLT.
                    if ixc_dict.get("status_operacional") in {None, "NAO_ENCONTRADO"} and (
                        smartolt_onu.get("sn") or smartolt_onu.get("username")
                    ):
                        chave_rev = str(smartolt_onu.get("sn") or smartolt_onu.get("username"))
                        try:
                            with IXCClient() as ixc_rev:
                                diag_rev = ixc_rev.diagnosticar(chave_rev)
                            if diag_rev.encontrado:
                                ixc_dict = diag_rev.to_dict()
                                if "ixc" not in fontes:
                                    fontes.insert(0, "ixc")
                                if diag_rev.logins and isinstance(diag_rev.logins[0], dict):
                                    login_candidato = str(diag_rev.logins[0].get("login") or "").strip()
                        except Exception:  # noqa: BLE001
                            pass

                    oid = str(onu_bruta.get("olt_id") or "")
                    pon_str = f"{onu_bruta.get('board', '?')}/{onu_bruta.get('port', '?')}"
                    try:
                        out_raw = so.obter_outages_pon()
                        ach_out = _achatar_outages_smartolt(out_raw, limite=40)
                        for p in ach_out.get("pons") or []:
                            if str(p.get("olt_id") or "") == oid and p.get("pon") == pon_str:
                                outage_pon = p
                                break
                    except Exception:  # noqa: BLE001
                        pass

                    # 1 chamada paginada no banco para checar vizinhos da mesma CTO/PON (zero toque OLT)
                    contexto_vizinhos = _obter_contexto_vizinhos_smartolt(so, onu_bruta)

                    eid = str(onu_bruta.get("unique_external_id") or "").strip()
                    if incluir_hist and eid:
                        try:
                            h = so.obter_historico_status_onu(eid)
                            historico_24h = {
                                "from": h.get("from"),
                                "to": h.get("to"),
                                "summary": h.get("summary"),
                                "transicoes_recentes": (h.get("periods") or [])[-12:],
                            }
                        except Exception as exc:  # noqa: BLE001
                            avisos.append(f"Histórico SmartOLT indisponível ({type(exc).__name__}).")

                    # Leitura ao vivo seletiva (apenas 1 ONU) quando há divergência IXC x banco SmartOLT
                    logins_ixc = ixc_dict.get("logins") or []
                    ixc_on = any(str(lg.get("online") or "").upper() == "S" for lg in logins_ixc if isinstance(lg, dict))
                    so_on_db = str(smartolt_onu.get("status") or "").strip().lower() == "online"
                    divergiu = bool(logins_ixc and smartolt_onu.get("status") and (ixc_on != so_on_db))
                    if eid and (incluir_ao_vivo or divergiu):
                        try:
                            st_v = so.obter_onu_status_ao_vivo(eid)
                            sig_v = so.obter_onu_sinal_ao_vivo(eid)
                            smartolt_ao_vivo = {
                                "status": st_v.get("onu_status"),
                                "ultima_mudanca": st_v.get("last_status_change"),
                                "signal": sig_v.get("onu_signal"),
                                "signal_1310": sig_v.get("onu_signal_1310") or sig_v.get("onu_signal_value"),
                                "signal_1490": sig_v.get("onu_signal_1490"),
                                "motivo_consulta": "divergencia_ixc_smartolt" if divergiu else "solicitado",
                            }
                        except Exception as exc:  # noqa: BLE001
                            avisos.append(f"Leitura ao vivo SmartOLT ignorada ({type(exc).__name__}).")

                cota_so = so.telemetria()
        except Exception as exc:  # noqa: BLE001
            avisos.append(f"SmartOLT indisponível ({type(exc).__name__}): {str(exc)[:140]}")

    ravicor_bras: dict[str, Any] | None = None
    if incluir_bras and login_candidato and os.getenv("RAVICOR_URL") and os.getenv("RAVICOR_TOKEN"):
        try:
            r_bras = _tool_ravicor_concentradoras({"modo": "usuario", "username": login_candidato})
            if r_bras.get("ok"):
                ravicor_bras = r_bras
                fontes.append("ravicor")
        except Exception as exc:  # noqa: BLE001
            avisos.append(f"Ravicor BRAS indisponível ({type(exc).__name__}).")

    veredito = (
        _construir_veredito_cruzado(
            ixc_dict, smartolt_onu, smartolt_ao_vivo, contexto_vizinhos, outage_pon, historico_24h
        )
        if (ixc_dict or smartolt_onu) and not smartolt_candidatos
        else None
    )

    # Monta conclusão cruzada objetiva
    partes_conc: list[str] = []
    if veredito and veredito.get("resumo_tecnico"):
        partes_conc.append(f"Veredito [{veredito['causa_provavel']}]: {veredito['resumo_tecnico']}")
    if ixc_dict.get("resumo"):
        partes_conc.append(f"IXC: {ixc_dict['resumo']}")
    if smartolt_onu:
        cto_txt = f" · CTO {smartolt_onu['odb']}" if smartolt_onu.get("odb") else ""
        st_exib = (smartolt_ao_vivo or {}).get("status") or smartolt_onu.get("status") or "?"
        rx_exib = (smartolt_ao_vivo or {}).get("signal_1310") or smartolt_onu.get("signal_1310") or "-"
        partes_conc.append(
            f"SmartOLT: {st_exib} em {smartolt_onu.get('olt') or '?'} "
            f"PON {smartolt_onu.get('pon')}/{smartolt_onu.get('onu')}{cto_txt} "
            f"(RX 1310: {rx_exib})"
        )
    if outage_pon:
        partes_conc.append(
            f"PON EM QUEDA ATIVA ({outage_pon.get('causa')}, "
            f"{outage_pon.get('los', 0)} LOS / {outage_pon.get('power_fail', 0)} PWR)"
        )
    if historico_24h and isinstance(historico_24h.get("summary"), dict):
        s = historico_24h["summary"]
        partes_conc.append(f"24h: {s.get('online_percent', '?')}% online ({s.get('interruptions', 0)} interrupções)")

    if smartolt_candidatos:
        partes_conc.append(f"SmartOLT: {len(smartolt_candidatos)} ONUs candidatas para '{termo}'")

    return {
        "ok": bool(fontes),
        "termo": termo,
        "fontes_consultadas": fontes,
        "conclusao_cruzada": " | ".join(partes_conc) if partes_conc else "Nenhum registro localizado nas fontes consultadas.",
        "veredito": veredito,
        "ixc": ixc_dict or None,
        "smartolt": smartolt_onu,
        "smartolt_ao_vivo": smartolt_ao_vivo,
        "contexto_cto_pon": contexto_vizinhos,
        "smartolt_candidatos": smartolt_candidatos,
        "em_outage_pon": outage_pon,
        "historico_onu_24h": historico_24h,
        "ravicor_bras": ravicor_bras,
        "cota_smartolt": cota_so,
        "avisos": avisos,
    }


def _ler_ultimas_linhas(caminho: Path, max_bytes: int = 131_072) -> list[str]:
    """Lê apenas o trecho final de arquivos de log grandes sem carregá-los inteiros na RAM."""
    if not caminho.exists():
        return []
    tamanho = caminho.stat().st_size
    with caminho.open("rb") as f:
        if tamanho > max_bytes:
            f.seek(tamanho - max_bytes)
            f.readline()  # descarta primeira linha potencialmente cortada ao meio
        return f.read().decode("utf-8", errors="replace").splitlines()


def _tool_noc_saude_e_logs(args: dict[str, Any]) -> dict[str, Any]:
    ultimos = max(1, min(int(args.get("ultimos_envios", 10)), 30))
    testar_apis = bool(args.get("testar_apis", False))

    envios_path = RAIZ / "logs" / "envios.jsonl"
    envios: list[dict[str, Any]] = []
    for linha in _ler_ultimas_linhas(envios_path)[-ultimos:]:
        try:
            envios.append(json.loads(linha))
        except ValueError:
            continue

    webhook_path = RAIZ / "logs" / "webhook.log"
    ultimos_eventos: list[str] = []
    for linha in reversed(_ler_ultimas_linhas(webhook_path, max_bytes=262_144)):
        if "Recebido" in linha and ("PROBLEMA" in linha or "RESOLVIDO" in linha):
            partes = linha.split("INFO noc.webhook:")
            ultimos_eventos.append(partes[1].strip() if len(partes) > 1 else linha.strip())
            if len(ultimos_eventos) >= 12:
                break
    ultimos_eventos.reverse()

    resultado: dict[str, Any] = {
        "ok": True,
        "verificado_em": datetime.now(FUSO).strftime("%d/%m/%Y %H:%M:%S"),
        "envios_recentes": envios,
        "ultimos_alertas_webhook": ultimos_eventos,
    }

    if testar_apis:
        apis: dict[str, dict[str, Any]] = {}
        try:
            from clients.zabbix import ZabbixClient
            t0 = time.monotonic()
            with ZabbixClient() as zbx:
                zbx.get_hosts(limit=1)
            apis["zabbix"] = {"ok": True, "latencia_ms": round((time.monotonic() - t0) * 1000)}
        except Exception as exc:  # noqa: BLE001
            apis["zabbix"] = {"ok": False, "erro": str(exc)[:180]}

        try:
            from clients.ixc import IXCClient
            t0 = time.monotonic()
            with IXCClient() as ixc:
                ixc.listar("radusuarios", "id", "1", oper="=", rp=1)
            apis["ixc"] = {"ok": True, "latencia_ms": round((time.monotonic() - t0) * 1000)}
        except Exception as exc:  # noqa: BLE001
            apis["ixc"] = {"ok": False, "erro": str(exc)[:180]}

        try:
            from clients.ravicor import RavicorClient
            t0 = time.monotonic()
            with RavicorClient() as ravi:
                caps = ravi.get_capabilities()
            apis["ravicor"] = {
                "ok": True,
                "latencia_ms": round((time.monotonic() - t0) * 1000),
                "versao": caps.get("versao_sistema"),
                "somente_leitura": bool(caps.get("somente_leitura", True)),
            }
        except Exception as exc:  # noqa: BLE001
            apis["ravicor"] = {"ok": False, "erro": str(exc)[:180]}

        # SmartOLT: NUNCA dispara heartbeat (get_olts) em health check — reporta só config e cota local.
        try:
            from clients.smartolt import obter_telemetria_smartolt, smartolt_configurado
            tel = obter_telemetria_smartolt()
            if smartolt_configurado():
                apis["smartolt"] = {
                    "ok": int(tel.get("cooldown_ativo_s") or 0) == 0,
                    "configurado": True,
                    "modo": "sem_heartbeat",
                    "host": tel.get("host"),
                    "chamadas_ultima_hora": tel.get("chamadas_ultima_hora", 0),
                    "limite_local_hora": tel.get("limite_local_hora"),
                    "chamadas_economizadas_cache": tel.get("chamadas_economizadas_cache", 0),
                    "x_ratelimit_remaining": tel.get("x_ratelimit_remaining"),
                    "x_ratelimit_limit": tel.get("x_ratelimit_limit"),
                    "cooldown_ativo_s": tel.get("cooldown_ativo_s", 0),
                    "cooldown_motivo": tel.get("cooldown_motivo"),
                    "ultimo_sucesso_em": tel.get("ultimo_sucesso_em"),
                    "ultimo_erro": tel.get("ultimo_erro"),
                }
            else:
                apis["smartolt"] = {
                    "ok": False,
                    "configurado": False,
                    "erro": "SmartOLT não configurado no .env (defina SMARTOLT_SUBDOMAIN/BASE_URL e SMARTOLT_API_KEY).",
                }
        except Exception as exc:  # noqa: BLE001
            apis["smartolt"] = {"ok": False, "erro": str(exc)[:180]}

        resultado["conectividade_apis"] = apis

    try:
        from noc.llm_provider import (
            fallback_gemini_ativo,
            gemini_configurada,
            modelo_nvidia_webhook,
            nvidia_configurada,
            provedor_chat,
            provedor_webhook,
        )
        from noc.topologia import carregar_topologia

        topo = carregar_topologia()
        resultado["topologia"] = {
            "disponivel": topo.disponivel,
            "equipamentos": len(topo.equipamentos),
            "enlaces_ospf": len(topo.ospf_links),
            "regras": len(topo.regras),
        }
        resultado["provedores_ia"] = {
            "webhook_preferencial": provedor_webhook(),
            "chat_preferencial": provedor_chat(),
            "nvidia_configurada": nvidia_configurada(),
            "nvidia_modelo_webhook": modelo_nvidia_webhook(),
            "gemini_configurada": gemini_configurada(chat=True),
            "fallback_gemini_ativo": fallback_gemini_ativo(),
        }
    except Exception:  # noqa: BLE001
        pass

    return resultado


def _tool_noc_consultar_topologia(args: dict[str, Any]) -> dict[str, Any]:
    """Consulta determinística (0 chamadas externas) à base topológica VIAMS/FibraPlus."""
    from noc.topologia import (
        carregar_topologia,
        consultar_equipamento,
        consultar_pppoe,
        consultar_regra,
        consultar_servicos,
        consultar_uplinks,
    )

    modo = str(args.get("modo") or "equipamento").strip().lower()
    termo = str(args.get("termo") or "").strip()

    if modo == "equipamento":
        if not termo:
            base = carregar_topologia()
            return {
                "ok": base.disponivel,
                "data_base": base.data_consolidacao,
                "asn": base.asn,
                "total_equipamentos": len(base.equipamentos),
                "equipamentos": base.equipamentos[:60],
                "aliases": base.aliases,
                "router_ids_duplicados": base.router_ids_duplicados,
            }
        return consultar_equipamento(termo)
    if modo == "uplinks":
        return consultar_uplinks(termo)
    if modo == "pppoe":
        return consultar_pppoe(termo)
    if modo == "servicos":
        return consultar_servicos(termo)
    if modo == "regra":
        return consultar_regra(termo)

    base = carregar_topologia()
    return {
        "ok": base.disponivel,
        "data_base": base.data_consolidacao,
        "asn": base.asn,
        "totais": {
            "equipamentos": len(base.equipamentos),
            "enlaces_ospf": len(base.ospf_links),
            "capacidades_uplink": len(base.capacidades),
            "peers_bgp_externos": len(base.bgp_peers),
            "servicos_pppoe_olt": len(base.pppoe_olts),
            "regras_correlacao": len(base.regras),
        },
        "aliases": base.aliases,
        "router_ids_duplicados": base.router_ids_duplicados,
    }

