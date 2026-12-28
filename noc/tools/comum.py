"""Utilitários compartilhados de formatação, data/hora e truncamento para ferramentas NOC."""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from typing import Any

from noc.consulta import FUSO

RAIZ = Path(__file__).resolve().parent.parent.parent
MAX_CHARS_RETORNO_FERRAMENTA = 28_000


def _parse_data_hora_local(texto: str) -> int:
    """Converte 'YYYY-MM-DD HH:MM[:SS]', 'DD/MM/YYYY HH:MM[:SS]' ou 'YYYY-MM-DD' em Unix timestamp."""
    bruto = (texto or "").strip()
    if not bruto:
        raise ValueError("Data/hora vazia.")
    formatos = (
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%dT%H:%M",
        "%d/%m/%Y %H:%M:%S",
        "%d/%m/%Y %H:%M",
        "%Y-%m-%d",
        "%d/%m/%Y",
    )
    for fmt in formatos:
        try:
            dt = datetime.strptime(bruto, fmt).replace(tzinfo=FUSO)
            return int(dt.timestamp())
        except ValueError:
            continue
    raise ValueError(
        f"Formato de data/hora inválido: {bruto!r}. Use 'YYYY-MM-DD HH:MM' ou 'DD/MM/YYYY HH:MM'."
    )


def _fmt_clock(clock: Any, formato: str = "%d/%m %H:%M:%S") -> str:
    try:
        ts = int(float(clock))
    except (TypeError, ValueError):
        return "-"
    if ts <= 0:
        return "-"
    return datetime.fromtimestamp(ts, FUSO).strftime(formato)


def _fmt_valor_metrica(nome: str, valor: Any, unidades: str = "") -> str:
    bruto = str(valor if valor is not None else "").strip()
    if not bruto:
        return "-"
    u = (unidades or "").strip()
    nome_low = (nome or "").lower()
    if "bits" in nome_low or u.lower() in {"bps", "b"}:
        try:
            fv = float(bruto)
            if abs(fv) >= 1e9:
                return f"{fv / 1e9:.2f} Gbps"
            if abs(fv) >= 1e6:
                return f"{fv / 1e6:.2f} Mbps"
            if abs(fv) >= 1e3:
                return f"{fv / 1e3:.1f} Kbps"
            return f"{fv:.0f} bps"
        except ValueError:
            pass
    if u:
        return f"{bruto} {u}"
    return bruto


def _truncar_saida(dados: dict[str, Any]) -> str:
    texto = json.dumps(dados, ensure_ascii=False, separators=(",", ":"))
    if len(texto) <= MAX_CHARS_RETORNO_FERRAMENTA:
        return texto
    # Reduz listas grandes progressivamente preservando o máximo de dados válidos
    for limite_lista in (70, 45, 30, 20, 12):
        enxuto = dict(dados)
        reduziu = False
        for chave, val in list(enxuto.items()):
            if isinstance(val, list) and len(val) > limite_lista:
                enxuto[chave] = val[:limite_lista]
                enxuto[f"{chave}_truncado"] = f"Exibindo {limite_lista} de {len(val)} itens."
                reduziu = True
        if reduziu:
            texto = json.dumps(enxuto, ensure_ascii=False, separators=(",", ":"))
            if len(texto) <= MAX_CHARS_RETORNO_FERRAMENTA:
                return texto
    return texto[: MAX_CHARS_RETORNO_FERRAMENTA - 80] + ' ... [saída truncada por limite de tamanho]"}'


def _fmt_bps(valor: Any) -> str:
    try:
        fv = float(valor)
    except (TypeError, ValueError):
        return "-"
    if abs(fv) >= 1e9:
        return f"{fv / 1e9:.2f} Gbps"
    if abs(fv) >= 1e6:
        return f"{fv / 1e6:.2f} Mbps"
    if abs(fv) >= 1e3:
        return f"{fv / 1e3:.1f} Kbps"
    return f"{fv:.0f} bps"


def _fmt_bytes(valor: Any) -> str:
    try:
        fv = float(valor)
    except (TypeError, ValueError):
        return "-"
    if abs(fv) >= 1e12:
        return f"{fv / 1e12:.2f} TB"
    if abs(fv) >= 1e9:
        return f"{fv / 1e9:.2f} GB"
    if abs(fv) >= 1e6:
        return f"{fv / 1e6:.1f} MB"
    if abs(fv) >= 1e3:
        return f"{fv / 1e3:.1f} KB"
    return f"{fv:.0f} B"


def _fmt_pps(valor: Any) -> str:
    try:
        fv = float(valor)
    except (TypeError, ValueError):
        return "-"
    if abs(fv) >= 1e6:
        return f"{fv / 1e6:.2f} Mpps"
    if abs(fv) >= 1e3:
        return f"{fv / 1e3:.1f} kpps"
    return f"{fv:.0f} pps"

