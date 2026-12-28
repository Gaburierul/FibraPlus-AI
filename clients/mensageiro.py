"""
Envio de notificações ao mensageiro configurado (Telegram Bot API).

Centraliza a leitura do destino padrão (`TELEGRAM_CHAT_ID`) e o truncamento seguro
dentro do limite de 4096 caracteres da Bot API do Telegram.

Variáveis de ambiente (.env):
    NOC_MENSAGEIRO        "telegram" (padrão)
    TELEGRAM_BOT_TOKEN    token do bot no @BotFather
    TELEGRAM_CHAT_ID      ID do grupo/chat destino
"""
from __future__ import annotations

import html
import os
import re
from typing import Any, Optional

MENSAGEIROS = ("telegram",)
LIMITE_TEXTO = 4000  # margem para o limite de 4096 caracteres do Telegram


def mensageiro_configurado() -> str:
    mensageiro = os.getenv("NOC_MENSAGEIRO", "telegram").strip().lower() or "telegram"
    if mensageiro not in MENSAGEIROS:
        raise RuntimeError(f"NOC_MENSAGEIRO inválido: {mensageiro!r}. Use 'telegram'.")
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
    """Envia ``texto`` ao Telegram e retorna metadados do disparo (incluindo ``message_id``)."""
    mensageiro = (mensageiro or mensageiro_configurado()).strip().lower()
    if mensageiro not in MENSAGEIROS:
        raise RuntimeError(f"Mensageiro desconhecido: {mensageiro!r}. Use 'telegram'.")

    texto_envio, modo_envio = _sanitizar_limite(texto, parse_mode)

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


def enviar_mensagem(texto: str, mensageiro: Optional[str] = None) -> str:
    """Envia ``texto`` ao destino padrão e devolve o nome do mensageiro usado."""
    return str(enviar_mensagem_detalhado(texto, mensageiro)["mensageiro"])
