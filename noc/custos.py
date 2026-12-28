"""
Cálculo e agregação de consumo estimado de tokens e custos (USD / BRL) da API Gemini.

Lê os registros reais gravados localmente em:
- ``logs/envios.jsonl`` (envios automáticos do webhook NOC)
- ``logs/painel_chat.sqlite3`` (investigações realizadas no Painel Local)

Os preços seguem a tabela padrão oficial do Google AI Studio
(https://ai.google.dev/gemini-api/docs/pricing) em USD por 1 milhão de tokens.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
from collections import defaultdict
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from dotenv import load_dotenv

from noc.consulta import FUSO

RAIZ = Path(__file__).resolve().parent.parent
load_dotenv(RAIZ / ".env")
ENVIOS_PATH_PADRAO = RAIZ / "logs" / "envios.jsonl"
CHAT_DB_PADRAO = RAIZ / "logs" / "painel_chat.sqlite3"

_ENVIOS_CACHE_LOCK = threading.Lock()
_ENVIOS_CACHE: dict[tuple[str, str], dict[str, Any]] = {}


def limpar_cache_custos() -> None:
    """Limpa o cache incremental em memória da leitura de envios.jsonl."""
    with _ENVIOS_CACHE_LOCK:
        _ENVIOS_CACHE.clear()

# Preços oficiais Paid Tier (USD por 1M tokens).
# Tokens de raciocínio (thinking) são faturados na mesma tarifa de saída.
PRECOS_USD_POR_1M: dict[str, dict[str, float]] = {
    "gemini-3.5-flash-lite": {"in": 0.30, "out": 2.50, "cache": 0.30},
    "gemini-3.1-flash-lite": {"in": 0.10, "out": 0.40, "cache": 0.10},
    "gemini-3.5-flash": {"in": 0.50, "out": 3.00, "cache": 0.05},
    "gemini-3.8-flash": {"in": 0.50, "out": 3.00, "cache": 0.05},
    "gemini-4-helium": {"in": 1.50, "out": 7.50, "cache": 0.075},
    "gemini-helium": {"in": 1.50, "out": 7.50, "cache": 0.075},
    "gemini-4-hydrogen": {"in": 1.50, "out": 7.50, "cache": 0.075},
    "gemini-4-neon": {"in": 3.00, "out": 15.00, "cache": 0.15},
    "gemini-4-argon": {"in": 2.00, "out": 12.00, "cache": 0.10},
    "gemini-4-carbon": {"in": 5.00, "out": 25.00, "cache": 0.25},
}

_PRECO_FALLBACK = PRECOS_USD_POR_1M["gemini-3.5-flash-lite"]


def obter_cotacao_usd_brl() -> float:
    bruto = os.getenv("NOC_USD_BRL", "5.85").strip().replace(",", ".")
    try:
        val = float(bruto)
        return val if 1.0 <= val <= 30.0 else 5.85
    except ValueError:
        return 5.85


def _tabela_modelo(modelo: str) -> dict[str, float]:
    from noc.llm_provider import eh_modelo_nvidia

    chave = (modelo or "").strip().lower().removeprefix("models/")
    if eh_modelo_nvidia(chave):
        return {"in": 0.0, "out": 0.0, "cache": 0.0}
    if chave in PRECOS_USD_POR_1M:
        return PRECOS_USD_POR_1M[chave]
    for conhecido, precos in PRECOS_USD_POR_1M.items():
        if chave.startswith(conhecido):
            return precos
    return _PRECO_FALLBACK


def calcular_custo_tokens(
    modelo: str,
    tokens: dict[str, Any] | None,
    usd_brl: float | None = None,
) -> dict[str, float]:
    """Calcula o custo estimado (USD e BRL) a partir do dicionário ``usage`` da API Gemini."""
    if not tokens or not isinstance(tokens, dict):
        return {"usd": 0.0, "brl": 0.0}
    cotacao = usd_brl if usd_brl is not None else obter_cotacao_usd_brl()
    precos = _tabela_modelo(modelo)

    tin = int(tokens.get("total_input_tokens") or 0)
    tout = int(tokens.get("total_output_tokens") or 0)
    tthought = int(tokens.get("total_thought_tokens") or 0)
    tcached = int(tokens.get("total_cached_tokens") or 0)

    # Caso só exista total_tokens (registros muito antigos), assume proporção conservadora
    if tin == 0 and tout == 0 and int(tokens.get("total_tokens") or 0) > 0:
        total = int(tokens["total_tokens"])
        tin = int(total * 0.85)
        tout = total - tin

    in_sem_cache = max(0, tin - tcached)
    usd = (
        in_sem_cache * precos["in"]
        + tcached * precos["cache"]
        + (tout + tthought) * precos["out"]
    ) / 1_000_000.0
    return {
        "usd": round(usd, 6),
        "brl": round(usd * cotacao, 4),
    }


def _parse_data_iso(valor: str) -> datetime | None:
    texto = (valor or "").strip()
    if not texto:
        return None
    try:
        dt = datetime.fromisoformat(texto)
        return dt if dt.tzinfo is not None else dt.replace(tzinfo=FUSO)
    except ValueError:
        return None


def _parse_linha_envio(linha: str, modelo_padrao_webhook: str) -> dict[str, Any] | None:
    if not linha.strip():
        return None
    try:
        d = json.loads(linha)
    except ValueError:
        return None
    if d.get("origem") != "ia":
        return None
    tok = d.get("tokens")
    if not isinstance(tok, dict) or not tok:
        return None
    dt = _parse_data_iso(str(d.get("quando") or ""))
    if dt is None:
        return None
    modelo = str(d.get("modelo") or modelo_padrao_webhook).strip()
    return {
        "dt": dt,
        "fonte": "webhook",
        "modelo": modelo,
        "tokens": tok,
    }


def _ler_arquivo_envios_cached(arquivo: Path, modelo_padrao_webhook: str) -> list[dict[str, Any]]:
    if not arquivo.exists():
        return []
    try:
        st = arquivo.stat()
    except OSError:
        return []

    chave = (str(arquivo.resolve()), modelo_padrao_webhook)
    with _ENVIOS_CACHE_LOCK:
        entrada = _ENVIOS_CACHE.get(chave)
        if entrada and entrada["tamanho"] == st.st_size and entrada["mtime_ns"] == st.st_mtime_ns:
            return list(entrada["itens"])

        if entrada and st.st_size >= entrada["offset"]:
            offset_inicial = entrada["offset"]
            itens = list(entrada["itens"])
        else:
            offset_inicial = 0
            itens = []

        try:
            with arquivo.open("rb") as f:
                f.seek(offset_inicial)
                bruto = f.read()
        except OSError:
            return itens

        # Processa apenas linhas completas (ou EOF); preserva offset exato do último \n
        ultimo_nl = bruto.rfind(b"\n")
        if ultimo_nl != -1:
            bloco = bruto[: ultimo_nl + 1]
            novo_offset = offset_inicial + len(bloco)
            resto = bruto[ultimo_nl + 1 :]
        else:
            bloco = b""
            novo_offset = offset_inicial
            resto = bruto

        for linha in bloco.decode("utf-8", errors="replace").splitlines():
            ev = _parse_linha_envio(linha, modelo_padrao_webhook)
            if ev is not None:
                itens.append(ev)

        # Caso a última linha do arquivo ainda não termine em \n, inclui na lista retornada
        # sem avançar o offset até a quebra de linha definitiva.
        extras: list[dict[str, Any]] = []
        if resto.strip():
            ev_fim = _parse_linha_envio(resto.decode("utf-8", errors="replace"), modelo_padrao_webhook)
            if ev_fim is not None:
                extras.append(ev_fim)

        _ENVIOS_CACHE[chave] = {
            "offset": novo_offset,
            "tamanho": st.st_size,
            "mtime_ns": st.st_mtime_ns,
            "itens": itens,
        }
        return itens + extras


def _carregar_eventos_webhook(envios_path: Path, modelo_padrao_webhook: str) -> list[dict[str, Any]]:
    arquivos: list[Path] = []
    # Inclui arquivos rotacionados (envios_*.jsonl) recentes do mesmo diretório para preservar a janela de 30d
    if envios_path.parent.exists():
        limite_mtime = datetime.now().timestamp() - 45 * 86400
        for rot in sorted(envios_path.parent.glob(f"{envios_path.stem}_*.jsonl")):
            try:
                if rot.stat().st_mtime >= limite_mtime:
                    arquivos.append(rot)
            except OSError:
                continue
    if envios_path.exists():
        arquivos.append(envios_path)

    itens: list[dict[str, Any]] = []
    for arq in arquivos:
        itens.extend(_ler_arquivo_envios_cached(arq, modelo_padrao_webhook))
    return itens


def _carregar_eventos_chat(chat_db_path: Path) -> list[dict[str, Any]]:
    if not chat_db_path.exists():
        return []
    itens: list[dict[str, Any]] = []
    try:
        conn = sqlite3.connect(chat_db_path, timeout=5)
        try:
            rows = conn.execute(
                """
                SELECT modelo, tokens_json, criada_em
                FROM mensagens
                WHERE papel = 'assistant' AND tokens_json != '{}' AND tokens_json != ''
                """
            ).fetchall()
        finally:
            conn.close()
    except sqlite3.Error:
        return []

    for modelo, tokens_json, criada_em in rows:
        try:
            tok = json.loads(tokens_json or "{}")
        except ValueError:
            continue
        if not isinstance(tok, dict) or not tok:
            continue
        dt = _parse_data_iso(str(criada_em or ""))
        if dt is None:
            continue
        itens.append({
            "dt": dt,
            "fonte": "painel",
            "modelo": str(modelo or "gemini-4-helium").strip(),
            "tokens": tok,
        })
    return itens


def webhook_em_free_tier() -> bool:
    """Retorna True quando o Webhook usa chave de projeto Free Tier separada do Painel."""
    flag = os.getenv("NOC_WEBHOOK_FREE_TIER", "").strip().lower()
    if flag in {"1", "true", "yes", "sim"}:
        return True
    if flag in {"0", "false", "no", "nao", "não"}:
        return False
    k_w = os.getenv("GEMINI_API_KEY", "").strip()
    k_c = os.getenv("GEMINI_CHAT_API_KEY", "").strip()
    return bool(k_w and k_c and k_w != k_c)


def _bucket_vazio() -> dict[str, Any]:
    return {
        "chamadas": 0,
        "chamadas_webhook": 0,
        "chamadas_painel": 0,
        "tokens_entrada": 0,
        "tokens_saida": 0,
        "tokens_total": 0,
        "usd": 0.0,
        "brl": 0.0,
        "brl_webhook": 0.0,
        "brl_webhook_economia": 0.0,
        "brl_painel": 0.0,
    }


def _somar_bucket(
    bucket: dict[str, Any],
    fonte: str,
    tok: dict[str, Any],
    custo: dict[str, float],
    *,
    webhook_gratis: bool = False,
) -> None:
    tin = int(tok.get("total_input_tokens") or 0)
    tout = int(tok.get("total_output_tokens") or 0) + int(tok.get("total_thought_tokens") or 0)
    ttot = int(tok.get("total_tokens") or (tin + tout))
    bucket["chamadas"] += 1
    if fonte == "webhook":
        bucket["chamadas_webhook"] += 1
        if webhook_gratis:
            bucket["brl_webhook_economia"] += custo["brl"]
            custo_efetivo_usd = 0.0
            custo_efetivo_brl = 0.0
        else:
            bucket["brl_webhook"] += custo["brl"]
            custo_efetivo_usd = custo["usd"]
            custo_efetivo_brl = custo["brl"]
    else:
        bucket["chamadas_painel"] += 1
        bucket["brl_painel"] += custo["brl"]
        custo_efetivo_usd = custo["usd"]
        custo_efetivo_brl = custo["brl"]
    bucket["tokens_entrada"] += tin
    bucket["tokens_saida"] += tout
    bucket["tokens_total"] += ttot
    bucket["usd"] += custo_efetivo_usd
    bucket["brl"] += custo_efetivo_brl


def _arredondar_bucket(b: dict[str, Any]) -> dict[str, Any]:
    return {
        **b,
        "usd": round(b["usd"], 4),
        "brl": round(b["brl"], 2),
        "brl_webhook": round(b["brl_webhook"], 2),
        "brl_webhook_economia": round(b["brl_webhook_economia"], 2),
        "brl_painel": round(b["brl_painel"], 2),
    }


def resumo_consumo(
    *,
    envios_path: Path | None = None,
    chat_db_path: Path | None = None,
    usd_brl: float | None = None,
    agora: datetime | None = None,
    webhook_gratis: bool | None = None,
) -> dict[str, Any]:
    """Consolida o consumo estimado (hoje, 7 dias, 30 dias, mês atual, por modelo e diário)."""
    cotacao = usd_brl if usd_brl is not None else obter_cotacao_usd_brl()
    ref = agora if agora is not None else datetime.now(FUSO)
    if ref.tzinfo is None:
        ref = ref.replace(tzinfo=FUSO)
    wh_free = webhook_em_free_tier() if webhook_gratis is None else webhook_gratis

    modelo_webhook = os.getenv("NOC_AI_MODEL", "gemini-3.5-flash-lite").strip() or "gemini-3.5-flash-lite"
    eventos = _carregar_eventos_webhook(envios_path or ENVIOS_PATH_PADRAO, modelo_webhook)
    eventos.extend(_carregar_eventos_chat(chat_db_path or CHAT_DB_PADRAO))

    hoje_data = ref.date()
    inicio_7d = (ref - timedelta(days=6)).replace(hour=0, minute=0, second=0, microsecond=0)
    inicio_30d = (ref - timedelta(days=29)).replace(hour=0, minute=0, second=0, microsecond=0)
    inicio_14d = (ref - timedelta(days=13)).replace(hour=0, minute=0, second=0, microsecond=0)

    b_hoje = _bucket_vazio()
    b_7d = _bucket_vazio()
    b_30d = _bucket_vazio()
    b_mes = _bucket_vazio()
    b_total = _bucket_vazio()

    por_modelo: dict[str, dict[str, Any]] = defaultdict(lambda: {
        "modelo": "",
        "regime": "Paid Tier",
        "chamadas_30d": 0,
        "tokens_30d": 0,
        "usd_30d": 0.0,
        "brl_30d": 0.0,
        "brl_economia_30d": 0.0,
    })
    por_dia: dict[str, dict[str, Any]] = {}

    from noc.llm_provider import eh_modelo_nvidia

    for ev in eventos:
        dt: datetime = ev["dt"]
        fonte: str = ev["fonte"]
        modelo: str = ev["modelo"]
        tok: dict[str, Any] = ev["tokens"]
        eh_nvidia = eh_modelo_nvidia(modelo)
        custo = calcular_custo_tokens(modelo, tok, usd_brl=cotacao)
        gratis_ev = (fonte == "webhook" and wh_free and not eh_nvidia)

        _somar_bucket(b_total, fonte, tok, custo, webhook_gratis=wh_free)
        if dt.date() == hoje_data:
            _somar_bucket(b_hoje, fonte, tok, custo, webhook_gratis=wh_free)
        if dt >= inicio_7d:
            _somar_bucket(b_7d, fonte, tok, custo, webhook_gratis=wh_free)
        if dt >= inicio_30d:
            _somar_bucket(b_30d, fonte, tok, custo, webhook_gratis=wh_free)
            chave_mod = f"{modelo} (Webhook Free Tier)" if gratis_ev else modelo
            m = por_modelo[chave_mod]
            m["modelo"] = chave_mod
            if eh_nvidia:
                m["regime"] = "NVIDIA NIM (R$ 0,00)"
            elif gratis_ev:
                m["regime"] = "Free Tier (R$ 0,00)"
            else:
                m["regime"] = "Paid Tier"
            m["chamadas_30d"] += 1
            m["tokens_30d"] += int(tok.get("total_tokens") or 0)
            if gratis_ev:
                m["brl_economia_30d"] += custo["brl"]
            else:
                m["usd_30d"] += custo["usd"]
                m["brl_30d"] += custo["brl"]
        if dt.year == ref.year and dt.month == ref.month:
            _somar_bucket(b_mes, fonte, tok, custo, webhook_gratis=wh_free)
        if dt >= inicio_14d:
            chave_dia = dt.strftime("%Y-%m-%d")
            if chave_dia not in por_dia:
                por_dia[chave_dia] = {
                    "data": dt.strftime("%d/%m/%Y"),
                    "iso": chave_dia,
                    "chamadas_webhook": 0,
                    "chamadas_painel": 0,
                    "tokens_total": 0,
                    "brl": 0.0,
                    "brl_economia": 0.0,
                }
            row = por_dia[chave_dia]
            if fonte == "webhook":
                row["chamadas_webhook"] += 1
                if wh_free:
                    row["brl_economia"] += custo["brl"]
                else:
                    row["brl"] += custo["brl"]
            else:
                row["chamadas_painel"] += 1
                row["brl"] += custo["brl"]
            row["tokens_total"] += int(tok.get("total_tokens") or 0)

    modelos_lista = [
        {
            **m,
            "usd_30d": round(m["usd_30d"], 4),
            "brl_30d": round(m["brl_30d"], 2),
            "brl_economia_30d": round(m["brl_economia_30d"], 2),
        }
        for m in sorted(por_modelo.values(), key=lambda x: (-x["brl_30d"], -x["chamadas_30d"]))
    ]

    dias_lista = [
        {
            **d,
            "brl": round(d["brl"], 2),
            "brl_economia": round(d["brl_economia"], 2),
        }
        for d in sorted(por_dia.values(), key=lambda x: x["iso"], reverse=True)
    ]

    media_diaria_7d = round(b_7d["brl"] / 7.0, 2)
    projecao_mensal = round((b_30d["brl"] / 30.0) * 30.0, 2)

    return {
        "ok": True,
        "atualizado_em": ref.strftime("%d/%m/%Y %H:%M:%S"),
        "cotacao_usd_brl": cotacao,
        "webhook_free_tier": wh_free,
        "hoje": _arredondar_bucket(b_hoje),
        "ultimos_7d": _arredondar_bucket(b_7d),
        "ultimos_30d": _arredondar_bucket(b_30d),
        "mes_atual": _arredondar_bucket(b_mes),
        "historico_total": _arredondar_bucket(b_total),
        "media_diaria_7d_brl": media_diaria_7d,
        "projecao_mensal_brl": projecao_mensal,
        "por_modelo_30d": modelos_lista,
        "diario_14d": dias_lista,
    }
