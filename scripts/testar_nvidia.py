"""
Script de validação da integração NVIDIA NIM (Build / integrate.api.nvidia.com).

Executa testes rápidos (somente leitura) para confirmar quando a ``NVIDIA_API_KEY``
estiver configurada no ``.env``:
1. Chamada estruturada em JSON (compatível com o webhook ``noc/analyzer.py``).
2. Chamada em streaming SSE + Function Calling (compatível com ``noc/agente_investigacao.py``).

Uso:
    python scripts/testar_nvidia.py
    python scripts/testar_nvidia.py --profundo
    python scripts/testar_nvidia.py --modelo meta/llama-3.3-70b-instruct
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
if str(RAIZ) not in sys.path:
    sys.path.insert(0, str(RAIZ))

from dotenv import load_dotenv  # noqa: E402

load_dotenv(RAIZ / ".env")

from noc.analyzer import AnaliseNOC  # noqa: E402
from noc.ferramentas_noc import TOOLS_DECLARATIONS, executar_ferramenta  # noqa: E402
from noc.llm_provider import (  # noqa: E402
    NVIDIA_MODELO_CHAT_PROFUNDO,
    NvidiaErro,
    chamar_nvidia_json,
    converter_tools_para_openai,
    fallback_gemini_ativo,
    gemini_configurada,
    modelo_nvidia_webhook,
    nvidia_configurada,
    obter_nvidia_base_url,
    provedor_chat,
    provedor_webhook,
    stream_nvidia_chat,
)


def _teste_json(modelo: str) -> bool:
    print(f"\n[1/2] Teste JSON estruturado (Webhook) — modelo: {modelo}")
    entrada = json.dumps(
        {
            "incidentes": [
                {
                    "incidente": 1,
                    "classificacao_regra": "CRITICO",
                    "ocorrencias": [
                        {
                            "equipamento": "EQUIPAMENTO_1",
                            "problema": "Interface XGE0/0/1: Link down",
                            "site": "SITE_1",
                            "estado_no_lote": "ATIVO",
                        }
                    ],
                }
            ]
        },
        ensure_ascii=False,
    )
    sys_msg = (
        "Você é um analista de NOC. Responda somente JSON seguindo o schema fornecido, "
        "citando EQUIPAMENTO_1 em evidencias."
    )
    t0 = time.monotonic()
    try:
        bruto, usage = chamar_nvidia_json(
            entrada,
            system_instruction=sys_msg,
            schema=AnaliseNOC.model_json_schema(),
            modelo=modelo,
            max_tokens=1024,
            retries=0,
        )
        analise = AnaliseNOC.model_validate_json(bruto)
        ms = round((time.monotonic() - t0) * 1000)
        print(f"  PASS ({ms} ms) | tokens={usage.get('total_tokens', 0)}")
        print(f"  Hipótese: {analise.causa_raiz_provavel}")
        print(f"  Confiança: {analise.confianca} | Evidências: {analise.evidencias}")
        return True
    except Exception as exc:  # noqa: BLE001
        ms = round((time.monotonic() - t0) * 1000)
        print(f"  FAIL ({ms} ms) — {type(exc).__name__}: {exc}")
        return False


def _teste_streaming_tools(modelo: str, *, enable_thinking: bool = False) -> bool:
    modo_txt = "com raciocínio" if enable_thinking else "rápido"
    print(f"\n[2/2] Teste Streaming SSE + Function Calling ({modo_txt}) — modelo: {modelo}")
    sub_tools = [t for t in TOOLS_DECLARATIONS if t.get("name") == "noc_consultar_topologia"]
    tools_openai = converter_tools_para_openai(sub_tools)
    max_tok_r1 = 4096 if enable_thinking else 2048
    max_tok_r2 = 4096 if enable_thinking else 2048
    messages = [
        {
            "role": "system",
            "content": (
                "Você é um assistente NOC. Use a ferramenta noc_consultar_topologia para responder "
                "com precisão sobre a topologia da rede."
            ),
        },
        {
            "role": "user",
            "content": "Consulte o resumo geral da base topológica VIAMS/FibraPlus usando noc_consultar_topologia.",
        },
    ]

    t0 = time.monotonic()
    try:
        fim_r1 = {}
        pensamentos = 0
        for ev in stream_nvidia_chat(
            messages,
            tools_openai=tools_openai,
            modelo=modelo,
            max_tokens=max_tok_r1,
            enable_thinking=enable_thinking,
        ):
            if ev["tipo"] == "pensamento":
                pensamentos += 1
            elif ev["tipo"] == "fim_rodada":
                fim_r1 = ev

        tool_calls = fim_r1.get("tool_calls") or []
        ms1 = round((time.monotonic() - t0) * 1000)
        print(
            f"  Rodada 1 ({ms1} ms): tool_calls={len(tool_calls)} | "
            f"chunks_raciocinio={pensamentos} | tokens={fim_r1.get('usage', {}).get('total_tokens', 0)}"
        )

        if not tool_calls:
            conteudo = str(fim_r1.get("content") or "").strip()
            print(f"  AVISO: o modelo respondeu direto sem invocar ferramenta ({len(conteudo)} chars).")
            return bool(conteudo)

        tc = tool_calls[0]
        try:
            args = json.loads(tc.get("arguments_raw") or "{}")
            if not isinstance(args, dict):
                args = {}
        except ValueError:
            args = {}
        ok_t, res_json, resumo = executar_ferramenta(tc["name"], args)
        print(f"  Ferramenta executada: {tc['name']}({args}) -> ok={ok_t} ({resumo})")

        messages.append({
            "role": "assistant",
            "content": fim_r1.get("content") or "",
            "tool_calls": [
                {
                    "id": tc["id"],
                    "type": "function",
                    "function": {"name": tc["name"], "arguments": tc.get("arguments_raw") or "{}"},
                }
            ],
        })
        messages.append({
            "role": "tool",
            "tool_call_id": tc["id"],
            "name": tc["name"],
            "content": res_json,
        })

        t1 = time.monotonic()
        texto_final: list[str] = []
        fim_r2 = {}
        for ev in stream_nvidia_chat(
            messages,
            tools_openai=[],
            modelo=modelo,
            max_tokens=max_tok_r2,
            enable_thinking=enable_thinking,
        ):
            if ev["tipo"] == "texto":
                texto_final.append(ev.get("delta", ""))
            elif ev["tipo"] == "fim_rodada":
                fim_r2 = ev
        ms2 = round((time.monotonic() - t1) * 1000)
        resp_txt = "".join(texto_final).strip()
        print(f"  PASS Rodada 2 ({ms2} ms) | tokens={fim_r2.get('usage', {}).get('total_tokens', 0)}")
        print(f"  Prévia da resposta: {resp_txt[:220]}")
        return bool(resp_txt)
    except NvidiaErro as exc:
        ms = round((time.monotonic() - t0) * 1000)
        print(f"  FAIL ({ms} ms) — {exc}")
        return False
    except Exception as exc:  # noqa: BLE001
        ms = round((time.monotonic() - t0) * 1000)
        print(f"  FAIL ({ms} ms) — {type(exc).__name__}: {exc}")
        return False


def main() -> int:
    parser = argparse.ArgumentParser(description="Testa conectividade, JSON e Function Calling na NVIDIA NIM.")
    parser.add_argument("--modelo", default="", help="Slug do modelo NVIDIA (ex.: nvidia/nemotron-3.5-lightning-30b-a3b).")
    parser.add_argument("--profundo", action="store_true", help="Usa NVIDIA_CHAT_MODEL_DEEP com raciocínio ativado.")
    parser.add_argument("--listar-modelos", action="store_true", help="Lista os modelos ativos na sua chave NVIDIA NIM.")
    parser.add_argument("--so-json", action="store_true", help="Executa apenas o teste de JSON estruturado.")
    parser.add_argument("--so-tools", action="store_true", help="Executa apenas o teste de streaming + tools.")
    args = parser.parse_args()

    print("=== Diagnóstico Provedor IA — NVIDIA NIM + Fallback Gemini ===")
    print(f"Base URL NVIDIA       : {obter_nvidia_base_url()}")
    print(f"Provedor Webhook      : {provedor_webhook()} | Chat: {provedor_chat()}")
    print(f"Fallback Gemini ativo : {fallback_gemini_ativo()} | Gemini configurada: {gemini_configurada(chat=True)}")
    print(f"NVIDIA_API_KEY        : {'CONFIGURADA' if nvidia_configurada() else 'AUSENTE'}")

    if not nvidia_configurada():
        print(
            "\nNenhuma chave NVIDIA_API_KEY encontrada no .env.\n"
            "Enquanto estiver vazia, o sistema opera normalmente usando o Gemini como fallback automático.\n\n"
            "Para ativar a NVIDIA NIM:\n"
            "  1. Gere uma chave em https://build.nvidia.com/ (formato nvapi-...)\n"
            "  2. Adicione no arquivo .env:\n"
            "       NVIDIA_API_KEY=nvapi-...\n"
            "       NOC_AI_PROVIDER=nvidia\n"
            "       NOC_CHAT_PROVIDER=nvidia\n"
            "       NOC_AI_FALLBACK_GEMINI=true\n"
            "  3. Execute novamente: .\\.venv\\Scripts\\python.exe scripts\\testar_nvidia.py"
        )
        return 2

    if args.listar_modelos:
        import requests
        from noc.llm_provider import obter_nvidia_api_key

        resp = requests.get(
            f"{obter_nvidia_base_url()}/models",
            headers={"Authorization": f"Bearer {obter_nvidia_api_key()}"},
            timeout=20,
        )
        if not resp.ok:
            print(f"\nFalha ao listar catálogo (HTTP {resp.status_code}).")
            return 1
        ids = sorted(m.get("id", "") for m in (resp.json().get("data") or []) if isinstance(m, dict) and m.get("id"))
        print(f"\nModelos ativos na conta ({len(ids)}):")
        for mid in ids:
            print(f"  - {mid}")
        return 0

    if args.modelo.strip():
        modelo = args.modelo.strip()
    elif args.profundo:
        modelo = os.getenv("NVIDIA_CHAT_MODEL_DEEP", "").strip() or NVIDIA_MODELO_CHAT_PROFUNDO
    else:
        modelo = modelo_nvidia_webhook()

    usar_thinking = args.profundo or ("reasoning" in modelo.lower())
    ok_all = True
    if not args.so_tools:
        ok_all = _teste_json(modelo) and ok_all
    if not args.so_json:
        ok_all = _teste_streaming_tools(modelo, enable_thinking=usar_thinking) and ok_all

    print("\nResultado geral:", "PASS ✅" if ok_all else "FAIL ❌")
    return 0 if ok_all else 1


if __name__ == "__main__":
    raise SystemExit(main())
