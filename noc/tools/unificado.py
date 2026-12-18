"""Ferramentas unificadas do NOC (diagnóstico cruzado de cliente e saúde/logs)."""
from __future__ import annotations

import json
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


def _tool_noc_diagnosticar_cliente(args: dict[str, Any]) -> dict[str, Any]:
    """Cruza IXC + SmartOLT (ONU + outage PON + histórico 24h) + opcionalmente Ravicor BRAS em 1 chamada."""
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

    # Monta conclusão cruzada objetiva
    partes_conc: list[str] = []
    if ixc_dict.get("resumo"):
        partes_conc.append(f"IXC: {ixc_dict['resumo']}")
    if smartolt_onu:
        cto_txt = f" · CTO {smartolt_onu['odb']}" if smartolt_onu.get("odb") else ""
        partes_conc.append(
            f"SmartOLT: {smartolt_onu.get('status') or '?'} em {smartolt_onu.get('olt') or '?'} "
            f"PON {smartolt_onu.get('pon')}/{smartolt_onu.get('onu')}{cto_txt} "
            f"(RX 1310: {smartolt_onu.get('signal_1310') or '-'})"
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
        "ixc": ixc_dict or None,
        "smartolt": smartolt_onu,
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

    return resultado

