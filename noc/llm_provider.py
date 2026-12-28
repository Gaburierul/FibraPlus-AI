"""
Camada de abstração de provedores de IA: NVIDIA NIM (principal) + Google Gemini (fallback).

A API hospedada da NVIDIA (``https://integrate.api.nvidia.com/v1``) segue o padrão
OpenAI Chat Completions, com suporte a:
- Chamadas estruturadas em JSON (para o webhook em ``noc/analyzer.py``).
- Streaming SSE + Function Calling multi-etapas (para o painel em ``noc/agente_investigacao.py``).
- Separação automática de raciocínio (``reasoning_content`` ou blocos ``<think>...</think>``).

Usa ``requests`` diretamente (sem novas dependências obrigatórias), nunca vaza a chave
``NVIDIA_API_KEY`` em logs/exceções e permite fallback automático para o Gemini sempre
que ``NOC_AI_FALLBACK_GEMINI=true`` e a chave da NVIDIA estiver ausente ou falhar.
"""
from __future__ import annotations

import json
import os
import re
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import requests
from dotenv import load_dotenv

RAIZ = Path(__file__).resolve().parent.parent
load_dotenv(RAIZ / ".env")

NVIDIA_BASE_URL_PADRAO = "https://integrate.api.nvidia.com/v1"
NVIDIA_MODELO_WEBHOOK_PADRAO = "nvidia/nemotron-3.5-lightning-30b-a3b"
NVIDIA_MODELO_CHAT_PADRAO = "nvidia/nemotron-3.5-super-vl-120b-a12b"
# Mantido como alias por compatibilidade com .env/conversas antigas (IA unificada no painel)
NVIDIA_MODELO_CHAT_PROFUNDO = NVIDIA_MODELO_CHAT_PADRAO

_THINK_BLOCK_RE = re.compile(r"<think>.*?</think>", re.IGNORECASE | re.DOTALL)
_CODE_FENCE_RE = re.compile(r"```(?:json)?\s*(.*?)```", re.IGNORECASE | re.DOTALL)


class NvidiaErro(RuntimeError):
    """Erro seguro da API NVIDIA NIM (nunca contém a chave de API)."""

    def __init__(
        self,
        mensagem: str,
        *,
        status_code: int | None = None,
        transitorio: bool = False,
        visao_indisponivel: bool = False,
    ):
        super().__init__(mensagem)
        self.status_code = status_code
        self.transitorio = transitorio
        self.visao_indisponivel = visao_indisponivel


def _bool_env(nome: str, padrao: bool) -> bool:
    raw = os.getenv(nome)
    if raw is None or not raw.strip():
        return padrao
    val = raw.strip().lower()
    if val in {"1", "true", "sim", "yes"}:
        return True
    if val in {"0", "false", "nao", "não", "no"}:
        return False
    return padrao


def obter_nvidia_api_key() -> str:
    """Lê a chave NVIDIA_API_KEY do ambiente sem espaços nas pontas."""
    return os.getenv("NVIDIA_API_KEY", "").strip()


def nvidia_configurada() -> bool:
    """Indica se a integração com a NVIDIA NIM possui chave configurada."""
    return bool(obter_nvidia_api_key())


def gemini_configurada(*, chat: bool = False) -> bool:
    """Indica se há chave Gemini válida para webhook ou painel (``chat=True``)."""
    if chat:
        return bool(os.getenv("GEMINI_CHAT_API_KEY", "").strip() or os.getenv("GEMINI_API_KEY", "").strip())
    return bool(os.getenv("GEMINI_API_KEY", "").strip())


def fallback_gemini_ativo() -> bool:
    """Controla se falhas da NVIDIA NIM podem acionar fallback automático para Gemini."""
    return _bool_env("NOC_AI_FALLBACK_GEMINI", True)


def provedor_webhook() -> str:
    """Retorna o provedor principal configurado para o webhook (``nvidia`` ou ``gemini``)."""
    val = os.getenv("NOC_AI_PROVIDER", "nvidia").strip().lower()
    return val if val in {"nvidia", "gemini"} else "nvidia"


def provedor_chat() -> str:
    """Retorna o provedor principal configurado para o chat do painel (``nvidia`` ou ``gemini``)."""
    val = os.getenv("NOC_CHAT_PROVIDER", os.getenv("NOC_AI_PROVIDER", "nvidia")).strip().lower()
    return val if val in {"nvidia", "gemini"} else "nvidia"


def obter_nvidia_base_url() -> str:
    """Valida e retorna a URL base OpenAI-compatible da NVIDIA NIM."""
    bruto = (os.getenv("NVIDIA_BASE_URL", "") or NVIDIA_BASE_URL_PADRAO).strip().rstrip("/")
    partes = urlsplit(bruto)
    if partes.scheme not in {"http", "https"} or not partes.hostname or partes.username or partes.password:
        raise NvidiaErro("NVIDIA_BASE_URL inválida (use uma URL HTTP/HTTPS limpa sem credenciais).")
    return bruto


def obter_nvidia_timeout_s() -> float:
    """Retorna o timeout HTTP (10s..180s) das requisições para a NVIDIA NIM."""
    bruto = os.getenv("NVIDIA_TIMEOUT_S", "60").strip()
    try:
        val = float(bruto)
    except ValueError:
        val = 60.0
    return max(10.0, min(val, 180.0))


def modelo_nvidia_webhook() -> str:
    """Retorna o modelo rápido da NVIDIA NIM utilizado no pipeline do webhook Telegram."""
    return os.getenv("NVIDIA_AI_MODEL", "").strip() or NVIDIA_MODELO_WEBHOOK_PADRAO


def modelo_nvidia_chat() -> str:
    """Retorna o modelo unificado de investigação do Painel na NVIDIA NIM."""
    return os.getenv("NVIDIA_CHAT_MODEL", "").strip() or NVIDIA_MODELO_CHAT_PADRAO


def modelos_nvidia_chat() -> dict[str, dict[str, str]]:
    """Retorna a IA unificada do painel na NVIDIA NIM (sem divisão Rápido vs. Profundo)."""
    unico = modelo_nvidia_chat()
    curto = unico.split("/")[-1]
    return {
        unico: {
            "id": unico,
            "provider": "nvidia",
            "nome": "NVIDIA NOC",
            "hint": "",
            "rotulo": f"NVIDIA NOC ({curto})",
            "perfil": "IA unificada via NVIDIA NIM · correlação aprofundada · fallback automático Gemini",
            "thinking_padrao": "medium",
        },
    }


def eh_modelo_nvidia(model_id: str) -> bool:
    chave = (model_id or "").strip().lower()
    if not chave:
        return False
    if chave.startswith(("gemini-", "models/gemini-")):
        return False
    return "/" in chave or chave.startswith(("nvidia", "meta", "qwen", "deepseek", "mistral", "moonshot"))


def converter_tools_para_openai(tools_declarations: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Converte declarações no formato Gemini Interactions para OpenAI Chat Completions ``tools``."""
    convertidas: list[dict[str, Any]] = []
    for t in tools_declarations or []:
        if not isinstance(t, dict) or not t.get("name"):
            continue
        convertidas.append({
            "type": "function",
            "function": {
                "name": str(t["name"]),
                "description": str(t.get("description") or ""),
                "parameters": t.get("parameters") or {"type": "object", "properties": {}},
            },
        })
    return convertidas


def extrair_json_resposta(texto: str) -> str:
    """Remove blocos ``<think>...</think>`` e cercas Markdown e extrai o objeto JSON principal."""
    limpo = _THINK_BLOCK_RE.sub("", texto or "").strip()
    m_fence = _CODE_FENCE_RE.search(limpo)
    if m_fence:
        limpo = m_fence.group(1).strip()
    if limpo.startswith("{") and limpo.endswith("}"):
        return limpo
    ini = limpo.find("{")
    fim = limpo.rfind("}")
    if ini != -1 and fim > ini:
        return limpo[ini : fim + 1].strip()
    return limpo


def normalizar_usage_openai(usage: dict[str, Any] | None) -> dict[str, int]:
    if not isinstance(usage, dict):
        return {}
    tin = int(usage.get("prompt_tokens") or 0)
    tout = int(usage.get("completion_tokens") or 0)
    ttot = int(usage.get("total_tokens") or (tin + tout))
    det_in = usage.get("prompt_tokens_details") or {}
    det_out = usage.get("completion_tokens_details") or {}
    tcached = int(det_in.get("cached_tokens") or 0) if isinstance(det_in, dict) else 0
    tthought = int(det_out.get("reasoning_tokens") or 0) if isinstance(det_out, dict) else 0
    return {
        "total_input_tokens": tin,
        "total_output_tokens": tout,
        "total_thought_tokens": tthought,
        "total_cached_tokens": tcached,
        "total_tokens": ttot,
    }


def _tratar_erro_http(resp: requests.Response) -> NvidiaErro:
    code = resp.status_code
    detalhe = ""
    try:
        corpo = resp.json()
        if isinstance(corpo, dict):
            err = corpo.get("error")
            if isinstance(err, dict):
                detalhe = str(err.get("message") or err.get("detail") or "")[:180]
            elif isinstance(err, str):
                detalhe = err[:180]
            elif corpo.get("detail"):
                detalhe = str(corpo["detail"])[:180]
    except ValueError:
        pass
    det_low = detalhe.lower()
    visao_indisponivel = (
        ("content safety screening" in det_low or "safety screening" in det_low)
        or (code in {400, 422, 503} and "image" in det_low and any(k in det_low for k in ("unavailable", "unsupported", "not supported")))
    )
    transitorio = (code in {429, 500, 502, 503, 504}) and not visao_indisponivel
    msg = f"NVIDIA NIM recusou a requisição (HTTP {code})" + (f": {detalhe}" if detalhe else ".")
    return NvidiaErro(msg, status_code=code, transitorio=transitorio, visao_indisponivel=visao_indisponivel)


def chamar_nvidia_json(
    entrada: str,
    *,
    system_instruction: str,
    schema: dict[str, Any] | None = None,
    modelo: str | None = None,
    max_tokens: int = 2048,
    timeout_s: float | None = None,
    retries: int = 1,
    session: requests.Session | None = None,
) -> tuple[str, dict[str, int]]:
    """Solicita resposta JSON estruturada via NVIDIA NIM (usado no webhook ``noc/analyzer.py``)."""
    api_key = obter_nvidia_api_key()
    if not api_key:
        raise NvidiaErro("NVIDIA_API_KEY ausente no .env")

    base_url = obter_nvidia_base_url()
    url = f"{base_url}/chat/completions"
    model_id = (modelo or modelo_nvidia_webhook()).strip()
    timeout = timeout_s if timeout_s is not None else obter_nvidia_timeout_s()

    sys_txt = system_instruction.strip()
    if schema:
        sys_txt += (
            "\n\n## Formato obrigatório de saída\n"
            "Responda EXCLUSIVAMENTE com um objeto JSON válido (sem texto extra nem markdown) "
            "seguindo este JSON Schema:\n"
            + json.dumps(schema, ensure_ascii=False)
        )

    payload_base: dict[str, Any] = {
        "model": model_id,
        "messages": [
            {"role": "system", "content": sys_txt},
            {"role": "user", "content": entrada},
        ],
        "temperature": 0.1,
        "max_tokens": max_tokens,
        "stream": False,
        "response_format": {"type": "json_object"},
        # Desativa thinking longo em modelos de raciocínio (ex.: Nemotron 3.5) para JSON curto e rápido no webhook.
        "chat_template_kwargs": {"enable_thinking": False},
    }
    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
        "Accept": "application/json",
    }

    http = session or requests.Session()
    fechar = session is None
    usar_response_format = True
    usar_chat_template = True
    try:
        tentativas_max = 1 + max(0, min(retries, 2))
        tentativa_rede = 0
        while tentativa_rede < tentativas_max:
            tentativa_rede += 1
            payload = dict(payload_base)
            if not usar_response_format:
                payload.pop("response_format", None)
            if not usar_chat_template:
                payload.pop("chat_template_kwargs", None)
            try:
                resp = http.post(url, json=payload, headers=headers, timeout=timeout, allow_redirects=False)
            except requests.RequestException as exc:
                if tentativa_rede >= tentativas_max:
                    raise NvidiaErro(
                        f"Falha de comunicação com NVIDIA NIM ({type(exc).__name__}).",
                        transitorio=True,
                    ) from None
                time.sleep(1.5 * tentativa_rede)
                continue

            if 300 <= resp.status_code < 400:
                raise NvidiaErro(
                    f"NVIDIA NIM retornou redirecionamento HTTP {resp.status_code} (bloqueado por segurança).",
                    status_code=resp.status_code,
                    transitorio=False,
                )

            if resp.status_code == 400 and (usar_response_format or usar_chat_template):
                # Alguns modelos do catálogo NVIDIA recusam response_format ou chat_template_kwargs; degrada sem gastar retry de rede.
                if usar_response_format:
                    usar_response_format = False
                elif usar_chat_template:
                    usar_chat_template = False
                tentativa_rede -= 1
                continue

            if not resp.ok:
                erro = _tratar_erro_http(resp)
                if erro.transitorio and tentativa_rede < tentativas_max:
                    time.sleep(1.5 * tentativa_rede)
                    continue
                raise erro

            try:
                dados = resp.json()
            except ValueError:
                raise NvidiaErro("NVIDIA NIM retornou resposta não-JSON.", transitorio=True) from None

            choices = dados.get("choices") or []
            msg = choices[0].get("message") if choices and isinstance(choices[0], dict) else {}
            conteudo = str((msg or {}).get("content") or "")
            if not conteudo.strip():
                raise NvidiaErro("NVIDIA NIM retornou resposta vazia.", transitorio=True)
            return extrair_json_resposta(conteudo), normalizar_usage_openai(dados.get("usage"))

        raise NvidiaErro("Falha ao obter resposta JSON da NVIDIA NIM.", transitorio=True)
    finally:
        if fechar:
            http.close()


class _SplitterThinkStream:
    """Separa em streaming blocos ``<think>...</think>`` do texto final visível."""

    def __init__(self) -> None:
        self._dentro_think = False
        self._buf = ""

    def alimentar(self, chunk: str) -> list[tuple[str, str]]:
        if not chunk:
            return []
        self._buf += chunk
        eventos: list[tuple[str, str]] = []
        while self._buf:
            if not self._dentro_think:
                idx = self._buf.lower().find("<think>")
                if idx == -1:
                    # Preserva possível prefixo parcial "<thi" no fim do buffer
                    guarda = 0
                    for k in range(1, min(len("<think>"), len(self._buf)) + 1):
                        if "<think>".startswith(self._buf[-k:].lower()):
                            guarda = k
                    emitir = self._buf[: len(self._buf) - guarda]
                    if emitir:
                        eventos.append(("texto", emitir))
                    self._buf = self._buf[len(self._buf) - guarda :]
                    break
                if idx > 0:
                    eventos.append(("texto", self._buf[:idx]))
                self._buf = self._buf[idx + len("<think>") :]
                self._dentro_think = True
            else:
                idx = self._buf.lower().find("</think>")
                if idx == -1:
                    guarda = 0
                    for k in range(1, min(len("</think>"), len(self._buf)) + 1):
                        if "</think>".startswith(self._buf[-k:].lower()):
                            guarda = k
                    emitir = self._buf[: len(self._buf) - guarda]
                    if emitir:
                        eventos.append(("pensamento", emitir))
                    self._buf = self._buf[len(self._buf) - guarda :]
                    break
                if idx > 0:
                    eventos.append(("pensamento", self._buf[:idx]))
                self._buf = self._buf[idx + len("</think>") :]
                self._dentro_think = False
        return eventos

    def finalizar(self) -> list[tuple[str, str]]:
        if not self._buf:
            return []
        tipo = "pensamento" if self._dentro_think else "texto"
        restante, self._buf = self._buf, ""
        return [(tipo, restante)]


def stream_nvidia_chat(
    messages: list[dict[str, Any]],
    *,
    tools_openai: list[dict[str, Any]],
    modelo: str,
    max_tokens: int = 16384,
    timeout_s: float | None = None,
    enable_thinking: bool | None = None,
    cancel_event: Any | None = None,
    session: requests.Session | None = None,
) -> Iterator[dict[str, Any]]:
    """Executa uma rodada SSE de Chat Completions com Function Calling na NVIDIA NIM."""
    api_key = obter_nvidia_api_key()
    if not api_key:
        raise NvidiaErro("NVIDIA_API_KEY ausente no .env")

    base_url = obter_nvidia_base_url()
    url = f"{base_url}/chat/completions"
    timeout = timeout_s if timeout_s is not None else obter_nvidia_timeout_s()

    payload: dict[str, Any] = {
        "model": modelo,
        "messages": messages,
        "temperature": 0.2,
        "max_tokens": max_tokens,
        "stream": True,
        "stream_options": {"include_usage": True},
    }
    if enable_thinking is not None:
        payload["chat_template_kwargs"] = {"enable_thinking": bool(enable_thinking)}
    if tools_openai:
        payload["tools"] = tools_openai
        payload["tool_choice"] = "auto"

    headers = {
        "Authorization": f"Bearer {api_key}",
        "Content-Type": "application/json",
        "Accept": "text/event-stream",
    }

    http = session or requests.Session()
    fechar = session is None
    try:
        try:
            resp = http.post(url, json=payload, headers=headers, timeout=timeout, stream=True, allow_redirects=False)
        except requests.RequestException as exc:
            raise NvidiaErro(
                f"Falha de conexão com NVIDIA NIM ({type(exc).__name__}).",
                transitorio=True,
            ) from None

        # Se o modelo rejeitar chat_template_kwargs (HTTP 400), repete 1x sem esse campo
        if resp.status_code == 400 and "chat_template_kwargs" in payload:
            payload_sem_tpl = dict(payload)
            payload_sem_tpl.pop("chat_template_kwargs", None)
            try:
                resp = http.post(
                    url,
                    json=payload_sem_tpl,
                    headers=headers,
                    timeout=timeout,
                    stream=True,
                    allow_redirects=False,
                )
            except requests.RequestException as exc:
                raise NvidiaErro(
                    f"Falha de conexão com NVIDIA NIM ({type(exc).__name__}).",
                    transitorio=True,
                ) from None

        if 300 <= resp.status_code < 400:
            raise NvidiaErro(
                f"NVIDIA NIM retornou redirecionamento HTTP {resp.status_code} (bloqueado por segurança).",
                status_code=resp.status_code,
                transitorio=False,
            )

        if not resp.ok:
            raise _tratar_erro_http(resp)

        splitter = _SplitterThinkStream()
        texto_acum: list[str] = []
        pensamento_acum: list[str] = []
        tool_buffers: dict[int, dict[str, str]] = {}
        usage_final: dict[str, int] = {}
        finish_reason = ""

        for raw_line in resp.iter_lines(decode_unicode=False):
            if cancel_event is not None and cancel_event.is_set():
                break
            if not raw_line:
                continue
            linha = (
                raw_line.decode("utf-8", errors="replace").strip()
                if isinstance(raw_line, (bytes, bytearray))
                else str(raw_line).strip()
            )
            if not linha.startswith("data:"):
                continue
            dado = linha[5:].strip()
            if dado == "[DONE]":
                break
            try:
                ev = json.loads(dado)
            except ValueError:
                continue

            if isinstance(ev.get("usage"), dict):
                usage_final = normalizar_usage_openai(ev["usage"])

            choices = ev.get("choices") or []
            if not choices or not isinstance(choices[0], dict):
                continue
            ch0 = choices[0]
            if ch0.get("finish_reason"):
                finish_reason = str(ch0["finish_reason"])
            delta = ch0.get("delta") or {}
            if not isinstance(delta, dict):
                continue

            rc = delta.get("reasoning_content")
            if isinstance(rc, str) and rc:
                pensamento_acum.append(rc)
                yield {"tipo": "pensamento", "texto": rc}

            content = delta.get("content")
            if isinstance(content, str) and content:
                for kind, part in splitter.alimentar(content):
                    if kind == "pensamento":
                        pensamento_acum.append(part)
                        yield {"tipo": "pensamento", "texto": part}
                    else:
                        texto_acum.append(part)
                        yield {"tipo": "texto", "delta": part}

            for tc in delta.get("tool_calls") or []:
                if not isinstance(tc, dict):
                    continue
                idx = int(tc.get("index") or 0)
                buf = tool_buffers.setdefault(idx, {"id": "", "name": "", "arguments": ""})
                if tc.get("id"):
                    buf["id"] = str(tc["id"])
                fn = tc.get("function") or {}
                if isinstance(fn, dict):
                    if fn.get("name"):
                        buf["name"] += str(fn["name"])
                    if fn.get("arguments"):
                        buf["arguments"] += str(fn["arguments"])

        for kind, part in splitter.finalizar():
            if kind == "pensamento":
                pensamento_acum.append(part)
                yield {"tipo": "pensamento", "texto": part}
            else:
                texto_acum.append(part)
                yield {"tipo": "texto", "delta": part}

        tool_calls_out: list[dict[str, Any]] = []
        for idx in sorted(tool_buffers):
            b = tool_buffers[idx]
            if not b["name"]:
                continue
            tool_calls_out.append({
                "id": b["id"] or f"call_{idx}",
                "name": b["name"],
                "arguments_raw": b["arguments"],
            })

        yield {
            "tipo": "fim_rodada",
            "content": "".join(texto_acum),
            "reasoning": "".join(pensamento_acum),
            "tool_calls": tool_calls_out,
            "usage": usage_final,
            "finish_reason": finish_reason,
        }
    finally:
        if fechar:
            http.close()
