"""
Agente investigativo interativo do NOC FibraPlus (Interactions API + Function Calling + SSE).

Opera estritamente sobre o catálogo de ferramentas somente leitura em
``noc.ferramentas_noc``, com suporte a streaming em tempo real e alternância
entre ``gemini-4-hydrogen`` (padrão rápido/equilibrado) e ``gemini-4-neon``
(investigações profundas) dentro da mesma conversa.
"""
from __future__ import annotations

import functools
import json
import os
import time
from collections.abc import Iterator
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

from noc.consulta import FUSO
from noc.custos import calcular_custo_tokens
from noc.ferramentas_noc import (
    ROTULOS_FERRAMENTAS,
    TOOLS_DECLARATIONS,
    executar_ferramenta,
)

RAIZ = Path(__file__).resolve().parent.parent
load_dotenv(RAIZ / ".env")

REGRAS_TAGS = RAIZ / "docs" / "regras_tags_zabbix.md"

MODELO_CHAT_PADRAO = os.getenv("NOC_CHAT_MODEL", "").strip() or "gemini-4-hydrogen"
MODELO_CHAT_PROFUNDO = os.getenv("NOC_CHAT_MODEL_DEEP", "").strip() or "gemini-4-neon"

MODELOS_DISPONIVEIS: dict[str, dict[str, str]] = {
    "gemini-4-hydrogen": {
        "id": "gemini-4-hydrogen",
        "nome": "Hydrogen",
        "rotulo": "Gemini 4 Hydrogen",
        "perfil": "Rápido e equilibrado para verificações do dia a dia",
        "thinking_padrao": "low",
    },
    "gemini-4-neon": {
        "id": "gemini-4-neon",
        "nome": "Neon",
        "rotulo": "Gemini 4 Neon",
        "perfil": "Raciocínio profundo para correlações complexas",
        "thinking_padrao": "medium",
    },
}

def _int_env(nome: str, padrao: int, minimo: int, maximo: int) -> int:
    bruto = os.getenv(nome, "").strip()
    if not bruto:
        return padrao
    try:
        val = int(bruto)
        return max(minimo, min(val, maximo))
    except ValueError:
        return padrao


# max_output_tokens inclui tokens de raciocínio (thinking) + resposta final.
# 16.384 evita cortes no meio da frase/tabela no Neon/Hydrogen sem encarecer respostas curtas.
MAX_RODADAS = _int_env("NOC_CHAT_MAX_ROUNDS", 14, 4, 30)
MAX_CHAMADAS_FERRAMENTA = _int_env("NOC_CHAT_MAX_TOOLS", 28, 6, 60)
MAX_OUTPUT_TOKENS = _int_env("NOC_CHAT_MAX_OUTPUT_TOKENS", 16_384, 4096, 65_536)
MAX_MENSAGENS_HISTORICO = 16

try:
    CHAT_TIMEOUT_MS = int(float(os.getenv("GEMINI_TIMEOUT_S", "90")) * 1000)
except ValueError:
    CHAT_TIMEOUT_MS = 90_000
CHAT_TIMEOUT_MS = max(15_000, min(CHAT_TIMEOUT_MS, 240_000))


def resolver_modelo(modelo_solicitado: str | None = None) -> tuple[str, str]:
    """Retorna ``(model_id, thinking_level)`` validados dentro da allowlist de modelos do painel."""
    escolha = (modelo_solicitado or "").strip().lower()
    if escolha in {"hydrogen", "rapido", "rápido"}:
        escolha = "gemini-4-hydrogen"
    elif escolha in {"neon", "profundo"}:
        escolha = "gemini-4-neon"
    if escolha not in MODELOS_DISPONIVEIS:
        escolha = MODELO_CHAT_PADRAO if MODELO_CHAT_PADRAO in MODELOS_DISPONIVEIS else "gemini-4-hydrogen"
    return escolha, MODELOS_DISPONIVEIS[escolha]["thinking_padrao"]


@functools.lru_cache(maxsize=2)
def _instrucao_sistema_chat_cache(mtime_regras: float) -> str:
    del mtime_regras  # usado apenas para invalidar o cache se o arquivo de regras mudar
    regras = REGRAS_TAGS.read_text(encoding="utf-8") if REGRAS_TAGS.exists() else ""
    return f"""
Você é o assistente técnico de investigação de incidentes do NOC da FibraPlus.
Fuso horário oficial: America/Campo_Grande (UTC-4). A data e hora atuais acompanham a pergunta do turno.

## Seu papel
Ajudar o analista de NOC a investigar incidentes, checar equipamentos, analisar histórico de
métricas/tráfego/sinal óptico, auditar OLTs PON a PON e cruzar clientes com o IXC Provedor, o
Ravicor e o SmartOLT usando EXCLUSIVAMENTE as ferramentas somente leitura disponíveis.

## Regras de severidade da rede FibraPlus
{regras}

## Diretrizes de investigação e precisão
1. **Sempre consulte dados reais antes de responder.** Nunca invente nomes de hosts, IPs,
   horários, sinais ópticos, causas de queda, contratos ou protocolos. Se uma ferramenta não
   retornar evidência suficiente, diga explicitamente o que foi checado e o que faltou.
2. **Não correlacione eventos aleatoriamente.** Só aponte causa comum entre equipamentos ou
   POPs distintos quando houver vínculo técnico explícito nos dados (mesmo enlace/interface,
   sessão BGP/OSPF compartilhada, mesma OLT/PON ou queda simultânea documentada no mesmo site).
3. **Diferencie falhas físicas de administrativas e elétricas:**
   - Em OLTs ZTE/Zabbix: valor `-80` indica **LOS / rompimento óptico**; `-90` indica
     **DyingGasp / falta de energia elétrica**; `Sinal acima` indica atenuação óptica.
   - No IXC Provedor: diferencie claramente **falha técnica** (contrato ativo/liberado e login
     offline) de **bloqueio administrativo/financeiro** (`CA`, `CM`, `FA`, `D`, contrato
     Negativado/Inativo) e sinalize sempre que já existir **Ordem de Serviço aberta**.
4. **Eficiência e profundidade nas ferramentas:**
   - **Cidades, POPs e múltiplos alvos:** passe os **nomes completos das cidades** diretamente em `zabbix_buscar_hosts(buscas=["Cidade A", "Cidade B"])` (uma única chamada busca sem acento em nomes, IPs e *hostgroups* de cidades do Zabbix — não desperdice chamadas chutando siglas). Para problemas ou histórico de várias cidades/hosts simultaneamente, use `termos=[...]` com `qualquer_termo=true` em `zabbix_problemas_ativos` e `zabbix_historico_eventos`.
   - **Chamadas em paralelo:** quando precisar checar métricas/séries/PONs de vários equipamentos independentes, emita múltiplas chamadas de ferramenta na mesma rodada (elas são executadas em paralelo). Evite repetir consultas idênticas que já retornaram vazio.
   - Comece amplo (ex.: `zabbix_problemas_ativos` ou `zabbix_historico_eventos`) e **separe explicitamente o que continua ATIVO agora do que já RESOLVEU na janela** (citando horário de resolução e duração). Nunca apresente eventos já resolvidos (`status="RESOLVIDO"`) como se ainda estivessem ativos.
   - **Playbook de correlação unificada (4 fontes: Zabbix + IXC + Ravicor + SmartOLT):**
     * **Ronda geral / incidentes recentes:** emita em paralelo na 1ª rodada `zabbix_problemas_ativos` + `smartolt_olts(modo='outages')` + `ravicor_flow(modo='resumo')` (e aprofunde na 2ª rodada com `zabbix_metricas_host(consultas=[...])` nos equipamentos críticos/ativos para nunca deixar métricas `—`).
     * **Cliente / login / serial / IP / MAC:** use **`noc_diagnosticar_cliente`** (1 chamada já cruza IXC + SmartOLT + outage PON + histórico 24h; passe `incluir_bras=true` quando o cliente estiver online com reclamação de lentidão/perda para ler ping/jitter/packet_loss na BRAS). Só chame `smartolt_onu(modo='tempo_real')` para **1 única ONU** quando precisar da leitura ao vivo direto na OLT (NUNCA em loop).
     * **OLT / PON / queda massiva FTTH:** cruze `zabbix_resumo_olt_pon` + `smartolt_olts(modo='resumo'|'olt'|'outages')` + `ravicor_olts` para confirmar `los` vs `partial_los` vs `power` vs `on_battery` (tensão/temperatura) e listar CTOs/ODBs afetadas. **Importante:** no SmartOLT os nomes das OLTs são amigáveis por cidade/POP (ex.: `RRP - Central`), diferentes dos hostnames do Zabbix — passe o `ip` da OLT (ou o hostname completo do Zabbix) que a ferramenta faz o casamento automático por IP. Se alguma resposta listar `expired_olts` ou `unreachable_olts`, informe explicitamente ao analista.
     * **Saturação de banda (`>= 90%`), descartes ou instabilidade de borda/BGP:** cruze `zabbix_metricas_host` com `ravicor_flow` (anomalias/eventos DDoS) e `ravicor_infra_servicos` (sensores, IPs públicos em blacklist RBL, DNS Unbound/autoritativo ou downdetector de serviços externos).
5. **Privacidade / LGPD:** jamais peça ou tente inferir CPF, CNPJ, telefone, endereço
   residencial ou dados de faturas; trabalhe somente com dados técnicos operacionais.
6. **Formato da resposta:** escreva em português claro, sem abreviações obscuras, com
   concordância correta e estrutura objetiva em Markdown:
   - **Resumo executivo** (2–4 linhas direto ao ponto).
   - **Evidências encontradas** (use tabelas Markdown compactas para PONs, interfaces, séries ou
     múltiplos alertas).
   - **Diagnóstico / Próximas verificações sugeridas** (separando fatos confirmados de hipóteses).
""".strip()


def _instrucao_sistema_chat() -> str:
    """Retorna a instrução de sistema estática (preserva o cache implícito de prefixo do Gemini)."""
    try:
        mtime = REGRAS_TAGS.stat().st_mtime if REGRAS_TAGS.exists() else 0.0
    except OSError:
        mtime = 0.0
    return _instrucao_sistema_chat_cache(mtime)


def _montar_historico_inicial(
    historico_mensagens: list[dict[str, Any]],
    pergunta_atual: str,
    *,
    agora: datetime | None = None,
) -> list[dict[str, Any]]:
    """Converte mensagens salvas no SQLite para o formato ``input`` da Interactions API.

    O carimbo de data/hora vai apenas na pergunta atual para manter ``system_instruction``,
    ``tools`` e os turnos anteriores 100% estáveis no cache de prefixo do modelo.
    """
    steps: list[dict[str, Any]] = []
    for msg in historico_mensagens[-MAX_MENSAGENS_HISTORICO:]:
        papel = msg.get("papel", "")
        texto = str(msg.get("conteudo") or "").strip()
        if not texto:
            continue
        if papel == "user":
            steps.append({"type": "user_input", "content": [{"type": "text", "text": texto}]})
        elif papel == "assistant":
            steps.append({"type": "model_output", "content": [{"type": "text", "text": texto}]})
    ref = agora if agora is not None else datetime.now(FUSO)
    carimbo = ref.strftime("%d/%m/%Y %H:%M (America/Campo_Grande, UTC-4)")
    texto_atual = f"[Data/hora atual: {carimbo}]\n{pergunta_atual.strip()}"
    steps.append({"type": "user_input", "content": [{"type": "text", "text": texto_atual}]})
    return steps


def _acumular_tokens(acumulado: dict[str, int], usage: Any) -> None:
    if not usage:
        return
    dados = usage.model_dump(exclude_none=True) if hasattr(usage, "model_dump") else (
        dict(usage) if isinstance(usage, dict) else {}
    )
    for k in (
        "total_input_tokens",
        "total_output_tokens",
        "total_thought_tokens",
        "total_tool_use_tokens",
        "total_cached_tokens",
        "total_tokens",
    ):
        v = dados.get(k)
        if isinstance(v, (int, float)):
            acumulado[k] = acumulado.get(k, 0) + int(v)


def _eh_erro_transitorio_chat(exc: Exception) -> bool:
    codigo = getattr(exc, "status_code", None) or getattr(exc, "code", None)
    if codigo in {400, 401, 402, 403, 404}:
        return False
    if codigo in {429, 500, 502, 503, 504}:
        return True
    nome = type(exc).__name__
    if nome in {"InternalServerError", "ServiceUnavailableError", "RateLimitError", "APIConnectionError"}:
        return True
    txt = str(exc).lower()
    return any(s in txt for s in ("503", "429", "service unavailable", "high demand", "overloaded"))


def _formatar_erro_api(exc: Exception, modelo: str) -> str:
    codigo = getattr(exc, "status_code", None) or getattr(exc, "code", None)
    texto = str(exc)
    low = texto.lower()
    if codigo == 402 or "prepayment credits" in low or "billing" in low:
        return (
            f"Os créditos pré-pagos da chave Gemini (GEMINI_API_KEY) estão esgotados (HTTP 402) para o modelo "
            f"{modelo}. Recarregue os créditos no Google AI Studio ou use as Consultas Rápidas (sem IA) na barra lateral."
        )
    if codigo == 429 or "rate limit" in low or "quota" in low:
        return (
            f"Limite de requisições da API Gemini atingido (HTTP 429) para {modelo}. "
            "Aguarde alguns segundos e tente novamente, ou alterne para o modelo Hydrogen."
        )
    if codigo == 503 or "high demand" in low or "overloaded" in low:
        return (
            f"O modelo {modelo} está temporariamente sobrecarregado nos servidores do Google (HTTP 503). "
            "Tente novamente em instantes ou alterne de modelo."
        )
    if codigo in {401, 403}:
        return "A chave GEMINI_API_KEY foi recusada pela API do Google (HTTP 401/403). Verifique o arquivo .env."
    return f"Falha ao consultar {modelo} ({type(exc).__name__}): {texto[:220]}"


def _criar_cliente_genai():
    from google import genai
    from google.genai import types

    api_key = (
        os.getenv("GEMINI_CHAT_API_KEY", "").strip()
        or os.getenv("GEMINI_API_KEY", "").strip()
    )
    if not api_key:
        raise ValueError("GEMINI_CHAT_API_KEY ou GEMINI_API_KEY não configurada no arquivo .env.")
    return genai.Client(
        api_key=api_key,
        http_options=types.HttpOptions(
            timeout=CHAT_TIMEOUT_MS,
            retry_options=types.HttpRetryOptions(attempts=1),
        ),
    )


def _reconstruir_steps_stream(
    step_buffers: dict[int, dict[str, Any]],
) -> list[dict[str, Any]]:
    """Reconstrói lista de steps a partir dos deltas de streaming quando ``interaction.steps`` não vier populado."""
    resultado: list[dict[str, Any]] = []
    for idx in sorted(step_buffers):
        buf = step_buffers[idx]
        tipo = buf.get("type")
        if tipo == "thought":
            step_dict: dict[str, Any] = {"type": "thought"}
            if buf.get("signature"):
                step_dict["signature"] = buf["signature"]
            if buf.get("summary"):
                step_dict["summary"] = [{"type": "text", "text": buf["summary"]}]
            resultado.append(step_dict)
        elif tipo == "function_call":
            args_raw = buf.get("arguments_raw", "")
            args_dict = buf.get("arguments_initial") or {}
            if args_raw:
                try:
                    parsed = json.loads(args_raw)
                    if isinstance(parsed, dict):
                        args_dict = parsed
                except ValueError:
                    pass
            resultado.append({
                "type": "function_call",
                "id": buf.get("id", f"call_{idx}"),
                "name": buf.get("name", ""),
                "arguments": args_dict,
            })
        elif tipo == "model_output":
            txt = buf.get("text", "")
            if txt:
                resultado.append({
                    "type": "model_output",
                    "content": [{"type": "text", "text": txt}],
                })
    return resultado


def investigar_streaming(
    pergunta: str,
    *,
    historico_mensagens: list[dict[str, Any]] | None = None,
    modelo: str | None = None,
    client: Any = None,
) -> Iterator[dict[str, Any]]:
    """Executa investigação multi-etapas com Function Calling e streaming SSE.

    Emite dicionários com a chave ``tipo``:
    ``status``, ``pensamento``, ``ferramenta_inicio``, ``ferramenta_fim``,
    ``texto``, ``concluido`` ou ``erro``.
    """
    model_id, thinking_level = resolver_modelo(modelo)
    nome_amigavel = MODELOS_DISPONIVEIS[model_id]["rotulo"]

    try:
        genai_client = client if client is not None else _criar_cliente_genai()
    except Exception as exc:  # noqa: BLE001
        yield {"tipo": "erro", "mensagem": str(exc)}
        return

    history = _montar_historico_inicial(historico_mensagens or [], pergunta)
    system_instruction = _instrucao_sistema_chat()

    tokens_totais: dict[str, int] = {}
    ferramentas_log: list[dict[str, Any]] = []
    chamadas_realizadas = 0
    texto_final_acumulado: list[str] = []

    yield {"tipo": "status", "texto": f"Analisando solicitação com {nome_amigavel}..."}

    for rodada in range(1, MAX_RODADAS + 2):
        step_buffers: dict[int, dict[str, Any]] = {}
        assembled_steps: list[dict[str, Any]] | None = None
        status_interacao = ""
        texto_rodada: list[str] = []

        for tentativa in range(1, 3):
            step_buffers = {}
            assembled_steps = None
            status_interacao = ""
            texto_rodada = []
            emitiu_algo = False
            try:
                stream = genai_client.interactions.create(
                    model=model_id,
                    input=history,
                    system_instruction=system_instruction,
                    tools=TOOLS_DECLARATIONS,
                    store=False,
                    stream=True,
                    generation_config={
                        "thinking_level": thinking_level,
                        "thinking_summaries": "auto",
                        "max_output_tokens": MAX_OUTPUT_TOKENS,
                    },
                )

                for event in stream:
                    etype = getattr(event, "event_type", None)
                    if etype == "error":
                        err_obj = getattr(event, "error", None)
                        msg_err = getattr(err_obj, "message", None) or str(err_obj or "Erro no streaming Gemini.")
                        yield {"tipo": "erro", "mensagem": msg_err}
                        return

                    if etype == "step.start":
                        idx = getattr(event, "index", len(step_buffers))
                        step = getattr(event, "step", None)
                        stype = getattr(step, "type", None) or ""
                        buf: dict[str, Any] = {"type": stype}
                        if stype == "function_call":
                            buf["id"] = getattr(step, "id", "") or ""
                            buf["name"] = getattr(step, "name", "") or ""
                            buf["arguments_initial"] = getattr(step, "arguments", None) or {}
                            buf["arguments_raw"] = ""
                        step_buffers[idx] = buf

                    elif etype == "step.delta":
                        idx = getattr(event, "index", 0)
                        delta = getattr(event, "delta", None)
                        dtype = getattr(delta, "type", None)
                        buf = step_buffers.setdefault(idx, {})

                        if dtype == "text":
                            chunk = getattr(delta, "text", "") or ""
                            if chunk:
                                emitiu_algo = True
                                buf["text"] = buf.get("text", "") + chunk
                                texto_rodada.append(chunk)
                                texto_final_acumulado.append(chunk)
                                yield {"tipo": "texto", "delta": chunk}
                        elif dtype == "thought_summary":
                            content = getattr(delta, "content", None)
                            chunk = getattr(content, "text", "") if content is not None else getattr(delta, "text", "")
                            if chunk:
                                emitiu_algo = True
                                buf["summary"] = buf.get("summary", "") + chunk
                                yield {"tipo": "pensamento", "texto": chunk}
                        elif dtype == "thought_signature":
                            sig = getattr(delta, "signature", "") or ""
                            if sig:
                                buf["signature"] = buf.get("signature", "") + sig
                        elif dtype == "arguments_delta":
                            frag = getattr(delta, "arguments", "") or ""
                            if frag:
                                buf["arguments_raw"] = buf.get("arguments_raw", "") + frag

                    elif etype == "interaction.completed":
                        inter = getattr(event, "interaction", None)
                        if inter is not None:
                            status_interacao = str(getattr(inter, "status", "") or "")
                            _acumular_tokens(tokens_totais, getattr(inter, "usage", None))
                            steps_inter = getattr(inter, "steps", None)
                            if steps_inter:
                                assembled_steps = [
                                    s.model_dump(exclude_none=True) if hasattr(s, "model_dump") else dict(s)
                                    for s in steps_inter
                                ]
                break
            except Exception as exc:  # noqa: BLE001
                if tentativa < 2 and not emitiu_algo and _eh_erro_transitorio_chat(exc):
                    yield {
                        "tipo": "status",
                        "texto": f"{nome_amigavel} temporariamente instável; tentando novamente...",
                    }
                    time.sleep(1.8)
                    continue
                yield {"tipo": "erro", "mensagem": _formatar_erro_api(exc, nome_amigavel)}
                return

        steps_turno = assembled_steps if assembled_steps is not None else _reconstruir_steps_stream(step_buffers)
        function_calls = [s for s in steps_turno if s.get("type") == "function_call"]

        if not function_calls:
            # Caso o modelo tenha retornado texto apenas no step montado sem delta (ex.: mocks)
            if not texto_rodada:
                for s in steps_turno:
                    if s.get("type") == "model_output":
                        for parte in s.get("content") or []:
                            if isinstance(parte, dict) and parte.get("type") == "text" and parte.get("text"):
                                texto_final_acumulado.append(parte["text"])
                                yield {"tipo": "texto", "delta": parte["text"]}
            if status_interacao == "incomplete":
                nota_inc = (
                    "\n\n> Aviso: a resposta atingiu o limite máximo de tokens de saída configurado "
                    f"({MAX_OUTPUT_TOKENS}). Peça 'continue' se precisar do restante."
                )
                texto_final_acumulado.append(nota_inc)
                yield {"tipo": "texto", "delta": nota_inc}
            yield {
                "tipo": "concluido",
                "modelo": model_id,
                "modelo_rotulo": nome_amigavel,
                "texto_completo": "".join(texto_final_acumulado),
                "ferramentas_usadas": ferramentas_log,
                "tokens": tokens_totais,
                "custo_estimado": calcular_custo_tokens(model_id, tokens_totais),
            }
            return

        # Na rodada extra de fechamento (MAX_RODADAS + 1), não executa novas consultas
        if rodada > MAX_RODADAS:
            break

        # Preserva exatamente os steps do modelo (incluindo thought + signature + function_call)
        history.extend(steps_turno)

        # Prepara lote de ferramentas da rodada (executando em paralelo quando houver >=2)
        executar_lote: list[tuple[str, str, str, dict[str, Any]]] = []
        bloqueadas_lote: list[tuple[str, str]] = []
        for idx_fc, fc in enumerate(function_calls):
            nome_tool = str(fc.get("name") or "")
            call_id = str(fc.get("id") or f"call_{rodada}_{chamadas_realizadas + idx_fc}")
            raw_args = fc.get("arguments")
            if isinstance(raw_args, str):
                try:
                    args_dict = json.loads(raw_args)
                except ValueError:
                    args_dict = {}
            elif isinstance(raw_args, dict):
                args_dict = raw_args
            else:
                args_dict = {}

            if chamadas_realizadas >= MAX_CHAMADAS_FERRAMENTA:
                bloqueadas_lote.append((nome_tool, call_id))
                continue

            chamadas_realizadas += 1
            rotulo = ROTULOS_FERRAMENTAS.get(nome_tool, f"Executando {nome_tool}")
            executar_lote.append((nome_tool, call_id, rotulo, args_dict))
            yield {
                "tipo": "ferramenta_inicio",
                "call_id": call_id,
                "nome": nome_tool,
                "rotulo": rotulo,
                "argumentos": args_dict,
            }

        def _rodar_uma(item: tuple[str, str, str, dict[str, Any]]) -> tuple[str, str, str, dict[str, Any], bool, str, str, int]:
            n_tool, cid, rot, adict = item
            t0 = time.monotonic()
            ok_r, r_json, res_txt = executar_ferramenta(n_tool, adict)
            return n_tool, cid, rot, adict, ok_r, r_json, res_txt, round((time.monotonic() - t0) * 1000)

        if len(executar_lote) > 1:
            with ThreadPoolExecutor(max_workers=min(5, len(executar_lote))) as pool:
                resultados_lote = list(pool.map(_rodar_uma, executar_lote))
        else:
            resultados_lote = [_rodar_uma(it) for it in executar_lote]

        for nome_tool, call_id, rotulo, args_dict, ok, res_json, resumo, duracao_ms in resultados_lote:
            registro_tool = {
                "nome": nome_tool,
                "rotulo": rotulo,
                "argumentos": args_dict,
                "ok": ok,
                "resumo": resumo,
                "duracao_ms": duracao_ms,
            }
            ferramentas_log.append(registro_tool)
            yield {"tipo": "ferramenta_fim", "call_id": call_id, **registro_tool}

            history.append({
                "type": "function_result",
                "name": nome_tool,
                "call_id": call_id,
                "is_error": not ok,
                "result": [{"type": "text", "text": res_json}],
            })

        for nome_tool, call_id in bloqueadas_lote:
            res_json = json.dumps(
                {
                    "ok": False,
                    "erro": (
                        f"Limite de {MAX_CHAMADAS_FERRAMENTA} consultas por turno atingido. "
                        "Consolide a resposta com as evidências já coletadas."
                    ),
                },
                ensure_ascii=False,
            )
            history.append({
                "type": "function_result",
                "name": nome_tool,
                "call_id": call_id,
                "is_error": True,
                "result": [{"type": "text", "text": res_json}],
            })

        # Se acabamos de concluir a última rodada de consultas, orienta o modelo a fechar na próxima
        if rodada == MAX_RODADAS and history and history[-1].get("type") == "function_result":
            history[-1]["result"].append({
                "type": "text",
                "text": (
                    "[SISTEMA: limite de rodadas de consulta atingido neste turno. "
                    "Responda agora ao analista consolidando todas as evidências já coletadas, "
                    "sem chamar novas ferramentas.]"
                ),
            })

        yield {"tipo": "status", "texto": f"Correlacionando evidências com {nome_amigavel}..."}

    # Limite de rodadas atingido
    aviso_limite = (
        "\n\n> Limite máximo de rodadas de investigação atingido neste turno. "
        "Caso precise aprofundar em um equipamento ou cliente específico, envie uma nova pergunta direcionada."
    )
    texto_final_acumulado.append(aviso_limite)
    yield {"tipo": "texto", "delta": aviso_limite}
    yield {
        "tipo": "concluido",
        "modelo": model_id,
        "modelo_rotulo": nome_amigavel,
        "texto_completo": "".join(texto_final_acumulado),
        "ferramentas_usadas": ferramentas_log,
        "tokens": tokens_totais,
        "custo_estimado": calcular_custo_tokens(model_id, tokens_totais),
    }
