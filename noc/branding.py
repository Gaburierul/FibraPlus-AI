"""
Configuração dinâmica de identidade visual (marca) e metadados do ambiente via ``.env``.

Mantém padrões 100% genéricos no código-fonte público (``AI NOC``), permitindo que
cada empresa personalize nome, subtítulo, sigla/monograma, ASN e arquivo local de
topologia sem alterar nenhum arquivo versionado no repositório.

Variáveis de ambiente opcionais:
    NOC_BRAND_NAME      Ex.: "AI NOC" (padrão) ou "SuaEmpresa NOC"
    NOC_BRAND_SUBTITLE  Ex.: "Monitoramento · Somente leitura"
    NOC_BRAND_MONOGRAM  2 letras para a marca/favicon (ex.: "AN", "FP")
    NOC_ASN             Número do ASN da operação (ex.: "64512"); omitido se vazio
    NOC_TOPOLOGY_FILE   Caminho para o documento Markdown de topologia (padrão: autodescoberta em docs/topologia/)
"""
from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

RAIZ = Path(__file__).resolve().parent.parent
PASTA_TOPOLOGIA_PADRAO = RAIZ / "docs" / "topologia"


def nome_marca() -> str:
    """Retorna o nome configurável da operação (padrão genérico ``AI NOC``)."""
    val = " ".join(os.getenv("NOC_BRAND_NAME", "").split()).strip()
    return val[:48] if val else "AI NOC"


def asn_operacao() -> str:
    """Retorna o ASN numérico configurado no ambiente ou string vazia."""
    bruto = os.getenv("NOC_ASN", "").strip()
    digitos = re.sub(r"\D+", "", bruto)
    return digitos[:10]


def subtitulo_marca() -> str:
    """Retorna o subtítulo exibido na barra lateral do painel."""
    custom = " ".join(os.getenv("NOC_BRAND_SUBTITLE", "").split()).strip()
    if custom:
        return custom[:64]
    asn = asn_operacao()
    return f"ASN {asn} · Somente leitura" if asn else "Operação · Somente leitura"


def monograma_marca() -> str:
    """Retorna sigla de 2 caracteres (ex.: ``AN``) usada no emblema da interface."""
    custom = re.sub(r"[^A-Za-z0-9]", "", os.getenv("NOC_BRAND_MONOGRAM", "").strip()).upper()
    if len(custom) >= 2:
        return custom[:2]
    palavras = re.findall(r"[A-Za-z0-9]+", nome_marca())
    if len(palavras) >= 2:
        return (palavras[0][0] + palavras[1][0]).upper()
    if palavras:
        return palavras[0][:2].upper()
    return "AN"


def contexto_operacao_prompt() -> str:
    """Descrição curta da operação para prompts da IA (sem dados hardcoded de empresa)."""
    marca = nome_marca()
    asn = asn_operacao()
    return f"{marca} (ASN {asn})" if asn else marca


def resolver_caminho_topologia(caminho_explicito: Path | str | None = None) -> Path | None:
    """Localiza o documento Markdown local de topologia (ignorado pelo Git).

    Ordem de busca:
    1. ``caminho_explicito`` passado em código/testes.
    2. Variável de ambiente ``NOC_TOPOLOGY_FILE`` (relativa à raiz ou absoluta).
    3. ``docs/topologia/topologia_rede.md`` ou o primeiro ``*.md`` encontrado em ``docs/topologia/``.
    """
    if caminho_explicito is not None:
        return Path(caminho_explicito)

    env_path = os.getenv("NOC_TOPOLOGY_FILE", "").strip()
    if env_path:
        p = Path(env_path)
        return p if p.is_absolute() else (RAIZ / p)

    padrao = PASTA_TOPOLOGIA_PADRAO / "topologia_rede.md"
    if padrao.exists():
        return padrao
    if PASTA_TOPOLOGIA_PADRAO.exists():
        candidatos = sorted(p for p in PASTA_TOPOLOGIA_PADRAO.glob("*.md") if p.is_file())
        if candidatos:
            return candidatos[0]
    return padrao


def info_marca_publica() -> dict[str, Any]:
    """Dicionário seguro exposto pela API do painel (inclusive antes do login)."""
    return {
        "nome": nome_marca(),
        "subtitulo": subtitulo_marca(),
        "monograma": monograma_marca(),
        "asn": asn_operacao(),
    }
