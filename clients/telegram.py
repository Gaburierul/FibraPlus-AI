"""
Cliente mínimo do Telegram (usado para homologação do NOC IA).

Variáveis de ambiente (.env):
    TELEGRAM_BOT_TOKEN   Token do bot (criado no @BotFather)
    TELEGRAM_CHAT_ID     ID do seu chat ou do grupo (pode ser negativo para grupos)
"""
from __future__ import annotations

import html
import os
import re
import time
from pathlib import Path
from typing import Any, Optional

import requests
from dotenv import load_dotenv

RAIZ = Path(__file__).resolve().parent.parent
load_dotenv(RAIZ / ".env")


class TelegramErro(RuntimeError):
    pass


class TelegramClient:
    def __init__(self, token: Optional[str] = None, timeout: Optional[float] = None):
        self.token = token or os.getenv("TELEGRAM_BOT_TOKEN", "")
        try:
            self.timeout = float(timeout if timeout is not None else os.getenv("MESSAGING_TIMEOUT_S", "20"))
        except (TypeError, ValueError) as exc:
            raise TelegramErro("MESSAGING_TIMEOUT_S deve ser numérico.") from exc
        if not self.token:
            raise TelegramErro("TELEGRAM_BOT_TOKEN ausente no .env")
        if not 0 < self.timeout <= 120:
            raise TelegramErro("MESSAGING_TIMEOUT_S deve estar entre 0 e 120 segundos.")
        self._session = requests.Session()

    def close(self) -> None:
        self._session.close()

    def __enter__(self) -> TelegramClient:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def __repr__(self) -> str:
        return f"TelegramClient(timeout={self.timeout:g})"

    def enviar_texto(
        self,
        destino: str,
        texto: str,
        tentativas: int = 3,
        *,
        parse_mode: Optional[str] = None,
        reply_to_message_id: Optional[int] = None,
        fallback_texto_puro: bool = True,
    ) -> dict[str, Any]:
        """Envia texto; repete 429 e falhas de conexão, nunca timeouts de leitura.

        Aceita ``parse_mode`` ("HTML" ou "MarkdownV2") e ``reply_to_message_id``.
        Se o Telegram recusar marcação com HTTP 400 e ``fallback_texto_puro=True``,
        reenvia automaticamente em texto puro para nunca perder um alerta operacional.
        """
        if not isinstance(destino, str) or not destino.strip():
            raise TelegramErro("Destino vazio ou inválido.")
        if not isinstance(texto, str) or not texto.strip():
            raise TelegramErro("Mensagem vazia ou inválida.")
        if len(texto) > 4096:
            raise TelegramErro("Mensagem excede o limite de 4096 caracteres do Telegram.")
        if not 1 <= tentativas <= 5:
            raise TelegramErro("tentativas deve estar entre 1 e 5.")
        if parse_mode is not None and parse_mode not in {"HTML", "MarkdownV2"}:
            raise TelegramErro("parse_mode deve ser 'HTML', 'MarkdownV2' ou None.")
        if reply_to_message_id is not None:
            if isinstance(reply_to_message_id, bool) or not isinstance(reply_to_message_id, int) or reply_to_message_id <= 0:
                raise TelegramErro("reply_to_message_id deve ser um inteiro positivo.")

        url = f"https://api.telegram.org/bot{self.token}/sendMessage"
        payload: dict[str, Any] = {
            "chat_id": destino,
            "text": texto,
            "disable_web_page_preview": True,
            "link_preview_options": {"is_disabled": True},
        }
        if parse_mode:
            payload["parse_mode"] = parse_mode
        if reply_to_message_id is not None:
            payload["reply_to_message_id"] = reply_to_message_id
            payload["allow_sending_without_reply"] = True

        for tentativa in range(1, tentativas + 1):
            try:
                resp = self._session.post(url, json=payload, timeout=self.timeout, allow_redirects=False)
            except requests.ConnectionError as exc:
                # Exceções HTTP podem incluir a URL completa, que contém o token do bot:
                # só o nome da classe é propagado.
                if tentativa >= tentativas:
                    raise TelegramErro(
                        f"{type(exc).__name__}; falha de conexão após {tentativas} tentativas."
                    ) from None
                time.sleep(2 * tentativa)
                continue
            except requests.RequestException as exc:
                raise TelegramErro(
                    f"{type(exc).__name__}; resultado do envio incerto, não foi repetido para evitar duplicata."
                ) from None
            else:
                if 300 <= resp.status_code < 400:
                    raise TelegramErro(f"Telegram retornou redirecionamento inesperado (HTTP {resp.status_code}).")
                if resp.ok:
                    try:
                        dados = resp.json()
                    except ValueError:
                        raise TelegramErro("Telegram retornou resposta inválida após o envio.") from None
                    if isinstance(dados, dict) and dados.get("ok") is True:
                        return dados
                    raise TelegramErro("Telegram não confirmou o envio.")
                if resp.status_code == 400 and parse_mode and fallback_texto_puro:
                    texto_limpo = _remover_tags_html(texto)[:4096].strip() or "Alerta NOC"
                    return self.enviar_texto(
                        destino,
                        texto_limpo,
                        tentativas=1,
                        parse_mode=None,
                        reply_to_message_id=reply_to_message_id,
                        fallback_texto_puro=False,
                    )
                if resp.status_code in {502, 503, 504}:
                    if tentativa >= tentativas:
                        raise TelegramErro(
                            f"Telegram temporariamente indisponível (HTTP {resp.status_code}); tentativas esgotadas."
                        )
                    time.sleep(2 * tentativa)
                    continue
                if resp.status_code != 429:
                    raise TelegramErro(f"Telegram recusou o envio (HTTP {resp.status_code}).")
                if tentativa >= tentativas:
                    raise TelegramErro("Telegram limitou o envio (HTTP 429); tentativas esgotadas.")
                _aguardar_429(resp.headers.get("Retry-After"), tentativa)
        raise TelegramErro("Telegram não confirmou o envio.")


def _remover_tags_html(texto: str) -> str:
    sem_links = re.sub(
        r'<a\s+href="([^"]+)"[^>]*>([^<]*)</a>',
        lambda m: f"{m.group(2)} ({m.group(1)})" if m.group(2).strip() else m.group(1),
        texto or "",
        flags=re.IGNORECASE,
    )
    return html.unescape(re.sub(r"<[^>]+>", "", sem_links))


def _aguardar_429(retry_after: Optional[str], tentativa: int) -> None:
    try:
        espera = float(retry_after) if retry_after else 2 * tentativa
    except ValueError:
        espera = 2 * tentativa
    time.sleep(max(0, min(espera, 30)))
