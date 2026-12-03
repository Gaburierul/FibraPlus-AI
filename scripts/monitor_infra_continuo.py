"""
Monitoramento Contínuo de Infraestrutura e Incidentes - FibraPlus AI NOC
Fuso Horário Oficial: America/Campo_Grande (UTC-4)

Execução periódica para:
1. Consultar a API do Zabbix (problemas da janela recente e ativos) via ``noc.consulta``.
2. Cruzar dados de equipamentos com o Ravicor.
3. Separar quedas de clientes (ONUs) de incidentes de infraestrutura (Backbone, PE, OLT, Switches).
4. Correlacionar eventos temporais diretamente a partir dos eventos estruturados.
5. Diagnosticar causa raiz com IA (Gemini) e fallback determinístico.
6. Gravar histórico em logs/monitor_historico.jsonl.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))

for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8")
    except (AttributeError, OSError):
        pass

from dotenv import load_dotenv  # noqa: E402

load_dotenv(RAIZ / ".env")

from clients.ravicor import RavicorClient  # noqa: E402
from clients.zabbix import ZabbixClient  # noqa: E402
from noc.analyzer import MODELO_PADRAO, THINKING_NIVEIS, THINKING_PADRAO, analisar  # noqa: E402
from noc.consulta import FUSO, SEVERIDADES, agrupar, buscar_ativos, para_alertas  # noqa: E402
from noc.correlator import correlacionar  # noqa: E402

PASTA_LOGS = RAIZ / "logs"
PASTA_LOGS.mkdir(exist_ok=True)
HISTORICO_PATH = PASTA_LOGS / "monitor_historico.jsonl"


def carregar_base_ravicor(r_client: RavicorClient) -> dict[str, dict]:
    """Carrega mapa de hosts para cruzamento rápido."""
    ravi_db: dict[str, dict] = {}
    try:
        for c in r_client.list_concentradoras():
            if not isinstance(c, dict):
                continue
            nome = str(c.get("nome") or c.get("name") or "").strip().lower()
            if nome:
                ravi_db[nome] = {"tipo": "Concentradora", "ip": c.get("ip", "N/A"), "dados": c}

        for g in r_client.list_device_groups():
            if not isinstance(g, dict):
                continue
            for d in r_client.list_devices(group_id=g.get("id")):
                if not isinstance(d, dict):
                    continue
                nome = str(d.get("name") or d.get("nome") or "").strip().lower()
                if nome:
                    ravi_db[nome] = {
                        "tipo": "Dispositivo",
                        "ip": d.get("ip", "N/A"),
                        "grupo": g.get("name"),
                        "dados": d,
                    }
    except Exception as exc:  # noqa: BLE001
        print(f"⚠️ Aviso ao carregar base Ravicor: {exc}")
    return ravi_db


def executar_monitoramento(
    janela_min: int = 30,
    usar_ia: bool = True,
    modelo: str = MODELO_PADRAO,
    thinking: str = THINKING_PADRAO,
):
    agora_local = datetime.now(FUSO)
    agora_ts = int(time.time())
    inicio_janela_ts = agora_ts - (janela_min * 60)
    inicio_local = datetime.fromtimestamp(inicio_janela_ts, FUSO)

    print("=" * 75)
    print("📡 [FIBRAPLUS AI NOC] MONITORAMENTO DE INFRAESTRUTURA")
    print(f"🕒 Data/Hora Local: {agora_local.strftime('%Y-%m-%d %H:%M:%S (%Z %z)')}")
    print(f"⏱️  Janela de Análise: Últimos {janela_min} minutos (desde {inicio_local.strftime('%H:%M:%S')})")
    print("=" * 75)

    ravi_db: dict[str, dict] = {}
    try:
        with RavicorClient() as ravicor:
            ravi_db = carregar_base_ravicor(ravicor)
    except Exception as exc:  # noqa: BLE001
        print(f"⚠️ Ravicor indisponível nesta checagem: {exc}")

    print("🔍 Consultando problemas ativos e recentes no Zabbix...")
    with ZabbixClient() as zabbix:
        todos_eventos, avisos = buscar_ativos(zabbix, severidade_min=2)

    for av in avisos:
        print(f"⚠️ {av}")

    eventos_janela = [e for e in todos_eventos if e.clock >= inicio_janela_ts]
    eventos_clientes = [e for e in eventos_janela if e.eh_cliente]
    eventos_infra = [e for e in eventos_janela if not e.eh_cliente]

    print(f"📊 Total de eventos na janela: {len(eventos_janela)}")
    print(f"   ├─ Clientes (ONUs / FTTH): {len(eventos_clientes)}")
    print(f"   └─ Infraestrutura (Backbone / PEs / OLTs / Switches): {len(eventos_infra)}")

    if not eventos_infra and not eventos_clientes:
        print("\n✅ NENHUM INCIDENTE DETECTADO! Toda a infraestrutura está operando normalmente.")
        resultado_log = {
            "timestamp": agora_local.isoformat(),
            "fuso": "America/Campo_Grande",
            "janela_min": janela_min,
            "status": "NORMAL",
            "infra_count": 0,
            "clientes_count": 0,
            "mensagem": "Nenhum incidente detectado na janela.",
        }
        with open(HISTORICO_PATH, "a", encoding="utf-8") as f:
            f.write(json.dumps(resultado_log, ensure_ascii=False) + "\n")
        return resultado_log

    detalhes_infra = []
    for e in sorted(eventos_infra, key=lambda x: x.clock):
        ravi_info = ravi_db.get(e.host_tecnico.lower()) or ravi_db.get(e.host.lower())
        detalhes_infra.append({
            "equipamento": e.host,
            "problema": e.problema,
            "nivel": SEVERIDADES.get(e.severidade, "Average"),
            "horario": e.horario.strftime("%H:%M:%S em %Y.%m.%d"),
            "ravicor": ravi_info,
        })

    if eventos_clientes:
        print(f"\n👥 Detecção de Clientes Isolados: {len(eventos_clientes)} quedas registradas no período.")

    if eventos_infra:
        alertas = para_alertas(agrupar(eventos_infra))
        correlacao = correlacionar(alertas, janela_min=10)

        print("\n🧠 Analisando causa raiz e correlação de incidentes com a IA...")
        analise = analisar(correlacao, usar_ia=usar_ia, modelo=modelo, thinking=thinking)

        print("\n" + "-" * 75)
        print("📋 DIAGNÓSTICO DO INCIDENTE (FIBRAPLUS AI NOC)")
        print("-" * 75)
        print(analise.mensagem)
        print("-" * 75)

        resultado_log = {
            "timestamp": agora_local.isoformat(),
            "fuso": "America/Campo_Grande",
            "janela_min": janela_min,
            "status": "INCIDENTES_DETECTADOS",
            "infra_count": len(eventos_infra),
            "clientes_count": len(eventos_clientes),
            "detalhes": detalhes_infra,
            "origem_analise": analise.origem,
            "mensagem": analise.mensagem,
        }
    else:
        print("\nℹ️ Apenas incidentes pontuais de clientes identificados (sem impacto em infraestrutura central).")
        resultado_log = {
            "timestamp": agora_local.isoformat(),
            "fuso": "America/Campo_Grande",
            "janela_min": janela_min,
            "status": "APENAS_CLIENTES",
            "infra_count": 0,
            "clientes_count": len(eventos_clientes),
            "mensagem": f"{len(eventos_clientes)} cliente(s) com queda pontual.",
        }

    with open(HISTORICO_PATH, "a", encoding="utf-8") as f:
        f.write(json.dumps(resultado_log, ensure_ascii=False) + "\n")

    print(f"\n💾 Registro salvo com sucesso em: {HISTORICO_PATH}")
    return resultado_log


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Monitoramento Contínuo de Infraestrutura e Incidentes")
    parser.add_argument("--janela", type=int, default=30, help="Janela de análise em minutos (padrão: 30)")
    parser.add_argument("--offline", action="store_true", help="Desativar IA e rodar em modo determinístico")
    parser.add_argument("--modelo", type=str, default=MODELO_PADRAO, help="Modelo do Gemini")
    parser.add_argument("--thinking", choices=THINKING_NIVEIS, default=THINKING_PADRAO,
                        help="Nível de raciocínio do Gemini")
    args = parser.parse_args()

    executar_monitoramento(
        janela_min=args.janela,
        usar_ia=not args.offline,
        modelo=args.modelo,
        thinking=args.thinking,
    )
