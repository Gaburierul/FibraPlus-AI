"""
Envio de texto ao mensageiro configurado (Telegram ou Evolution/WhatsApp).

Centraliza a escolha por ``NOC_MENSAGEIRO`` e o destino padrão do ``.env`` para
que webhook e scripts não repitam essa lógica.

Variáveis de ambiente (.env):
    NOC_MENSAGEIRO        "telegram" (padrão) ou "evolution"
    TELEGRAM_CHAT_ID      destino quando NOC_MENSAGEIRO=telegram
    EVOLUTION_GROUP_JID   destino quando NOC_MENSAGEIRO=evolution
"""
from __future__ import annotations

import html
import os
import re
from typing import Any, Optional

MENSAGEIROS = ("telegram", "evolution")
LIMITE_TEXTO = 4000  # margem para o limite de 4096 caracteres do Telegram


def mensageiro_configurado() -> str:
    mensageiro = os.getenv("NOC_MENSAGEIRO", "telegram").strip().lower()
    if mensageiro not in MENSAGEIROS:
        raise RuntimeError(f"NOC_MENSAGEIRO inválido: {mensageiro!r}. Use telegram ou evolution.")
    return mensageiro


def _sanitizar_limite(texto: str, parse_mode: Optional[str]) -> tuple[str, Optional[str]]:
    if len(texto) <= LIMITE_TEXTO:
        return texto, parse_mode
    if parse_mode == "HTML":
        texto = html.unescape(re.sub(r"<[^>]+>", "", texto))
        parse_mode = None
    return texto[: LIMITE_TEXTO - 40].rstrip() + "\n\n[mensagem truncada]", parse_mode


def enviar_mensagem_detalhado(
    texto: str,
    mensageiro: Optional[str] = None,
    *,
    parse_mode: Optional[str] = None,
    reply_to_message_id: Optional[int] = None,
) -> dict[str, Any]:
    """Envia ``texto`` e retorna metadados do disparo (incluindo ``message_id`` no Telegram)."""
    mensageiro = mensageiro or mensageiro_configurado()
    texto_envio, modo_envio = _sanitizar_limite(texto, parse_mode)

    if mensageiro == "evolution":
        from clients.whatsapp import EvolutionClient

        destino = os.getenv("EVOLUTION_GROUP_JID", "").strip()
        if not destino:
            raise RuntimeError("EVOLUTION_GROUP_JID ausente no .env")
        texto_whats = html.unescape(re.sub(r"<[^>]+>", "", texto_envio)) if modo_envio == "HTML" else texto_envio
        with EvolutionClient() as cli:
            resp = cli.enviar_texto(destino, texto_whats)
        return {"mensageiro": mensageiro, "message_id": None, "resposta": resp}

    if mensageiro == "telegram":
        from clients.telegram import TelegramClient

        destino = os.getenv("TELEGRAM_CHAT_ID", "").strip()
        if not destino:
            raise RuntimeError("TELEGRAM_CHAT_ID ausente no .env")
        with TelegramClient() as cli:
            resp = cli.enviar_texto(
                destino,
                texto_envio,
                parse_mode=modo_envio,
                reply_to_message_id=reply_to_message_id,
            )
        msg_id = None
        if isinstance(resp, dict) and isinstance(resp.get("result"), dict):
            bruto_id = resp["result"].get("message_id")
            if isinstance(bruto_id, int):
                msg_id = bruto_id
        return {"mensageiro": mensageiro, "message_id": msg_id, "resposta": resp}

    raise RuntimeError(f"Mensageiro desconhecido: {mensageiro!r}")


def enviar_mensagem(texto: str, mensageiro: Optional[str] = None) -> str:
    """Envia ``texto`` ao destino padrão e devolve o nome do mensageiro usado.

    Mantida por compatibilidade; novos fluxos que precisam de ``parse_mode`` ou
    ``message_id`` devem usar :func:`enviar_mensagem_detalhado`.
    """
    return str(enviar_mensagem_detalhado(texto, mensageiro)["mensageiro"])
