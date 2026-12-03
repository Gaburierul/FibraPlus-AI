"""Gera resumo correlacionado dos problemas ativos de infraestrutura no Zabbix."""
from __future__ import annotations

import argparse
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from clients.mensageiro import enviar_mensagem
from clients.zabbix import ZabbixClient
from noc.analyzer import MODELO_PADRAO, THINKING_NIVEIS, THINKING_PADRAO, analisar
from noc.consulta import agrupar, buscar_ativos, para_alertas
from noc.correlator import correlacionar


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")
        except (AttributeError, OSError):
            pass

    parser = argparse.ArgumentParser(description="Gera relatório de incidentes ativos no Zabbix.")
    parser.add_argument("--horas", type=float, default=0, help="Filtra problemas iniciados nas últimas X horas.")
    parser.add_argument("--enviar", action="store_true",
                        help="Envia explicitamente o relatório ao mensageiro configurado.")
    modo_ia = parser.add_mutually_exclusive_group()
    modo_ia.add_argument("--usar-ia", action="store_true",
                         help="Autoriza uma chamada ao Gemini para acrescentar hipótese breve.")
    modo_ia.add_argument("--offline", action="store_true",
                         help="Compatibilidade: não chama o Gemini; gera resumo determinístico.")
    parser.add_argument("--modelo", default=MODELO_PADRAO, help="Modelo Gemini.")
    parser.add_argument("--thinking", default=THINKING_PADRAO, choices=THINKING_NIVEIS,
                        help="Nível de raciocínio do Gemini.")
    args = parser.parse_args()
    if args.horas < 0:
        parser.error("--horas deve ser zero ou positivo.")

    try:
        with ZabbixClient() as client:
            if args.horas > 0:
                print(f"Buscando problemas ativos no Zabbix das últimas {args.horas:g} horas (Severity >= 2)...")
            else:
                print("Buscando todos os problemas ativos no Zabbix (Severity >= 2)...")
            eventos, avisos = buscar_ativos(client, severidade_min=2)
    except Exception as exc:
        print(f"Erro ao consultar Zabbix: {exc}", file=sys.stderr)
        return 2

    if args.horas > 0:
        limite_ts = int(time.time() - (args.horas * 3600))
        eventos = [e for e in eventos if e.clock >= limite_ts]

    for aviso in avisos:
        print(f"AVISO: {aviso}")

    if not eventos:
        print("✅ Nenhum problema ativo encontrado no Zabbix no momento.")
        return 0

    print(f"Encontrados {len(eventos)} problema(s) ativo(s).")
    grupos = agrupar(eventos)
    correlacao = correlacionar(para_alertas(grupos), janela_min=10)
    print(f"Correlacionado em {len(correlacao.incidentes)} incidente(s) lógico(s).\n")

    resultado = analisar(correlacao, usar_ia=args.usar_ia, modelo=args.modelo, thinking=args.thinking)
    print(resultado.mensagem)
    if not args.usar_ia:
        print("\nGemini não foi chamado. Use --usar-ia para pedir uma hipótese breve.")
    print("\n" + "=" * 50)

    if not args.enviar:
        print("Relatório não enviado. Use --enviar para autorizar o envio desta execução.")
        return 0

    try:
        usado = enviar_mensagem(resultado.mensagem)
        print(f"Relatório enviado via {usado} com sucesso!")
    except Exception as exc:
        print(f"Erro ao enviar relatório: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
