"""
Script para testar o envio de mensagem pelo Telegram de forma avulsa.

Uso:
  python scripts/testar_telegram.py                               # prepara teste simples
  python scripts/testar_telegram.py --enviar                      # envia teste simples
  python scripts/testar_telegram.py --modelos                     # lista/prepara os 4 modelos HTML
  python scripts/testar_telegram.py --modelos --enviar --chat-id <SEU_CHAT_PRIVADO>
"""
from __future__ import annotations

import argparse
import os
import sys
import time
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(RAIZ))

from dotenv import load_dotenv  # noqa: E402

load_dotenv(RAIZ / ".env")

from clients.telegram import TelegramClient  # noqa: E402
from noc.telegram_format import gerar_modelos_exemplo_html  # noqa: E402


def _enviar_modelos(destino: str, enviar: bool, destino_padrao_env: bool, confirmar_grupo: bool) -> None:
    modelos = gerar_modelos_exemplo_html()
    if not enviar:
        print(f"4 modelos HTML preparados (destino: {'TELEGRAM_CHAT_ID do .env' if destino_padrao_env else 'chat-id informado'}):")
        for idx, m in enumerate(modelos, 1):
            reply_info = f" (reply automático ao modelo {m['reply_to_modelo'] + 1})" if m["reply_to_modelo"] is not None else ""
            print(f"  {idx}. {m['nome']} — {len(m['html'])} chars{reply_info}")
        print("\nPara disparar no seu chat privado/de teste sem poluir o grupo de produção:")
        print("  .\\.venv\\Scripts\\python.exe scripts\\testar_telegram.py --modelos --enviar --chat-id <SEU_CHAT_ID>")
        return

    # Trava de segurança: evita enviar os 4 exemplos acidentalmente para o grupo de produção.
    if destino_padrao_env and destino.startswith("-") and not confirmar_grupo:
        print("Bloqueado por segurança: TELEGRAM_CHAT_ID aponta para um grupo (ID negativo).")
        print("Informe um chat privado/teste com --chat-id <ID>, ou use --confirmar-grupo para enviar ao grupo.")
        return

    ids_enviados: dict[int, int] = {}
    with TelegramClient() as cliente:
        for idx, m in enumerate(modelos):
            reply_id = None
            ref = m.get("reply_to_modelo")
            if isinstance(ref, int) and ref in ids_enviados:
                reply_id = ids_enviados[ref]
            res = cliente.enviar_texto(
                destino,
                m["html"],
                parse_mode="HTML",
                reply_to_message_id=reply_id,
            )
            msg_id = None
            if isinstance(res.get("result"), dict):
                msg_id = res["result"].get("message_id")
                if isinstance(msg_id, int):
                    ids_enviados[idx] = msg_id
            suf_reply = f" (reply_to={reply_id})" if reply_id else ""
            print(f"[OK] {m['nome']} -> message_id={msg_id}{suf_reply}")
            if idx + 1 < len(modelos):
                time.sleep(0.8)
    print("\nTodos os 4 modelos foram enviados com sucesso! Confira no Telegram (celular e desktop).")


def main() -> None:
    parser = argparse.ArgumentParser(description="Prepara ou envia testes para o Telegram.")
    parser.add_argument("--enviar", action="store_true", help="Executa o envio real ao Telegram.")
    parser.add_argument(
        "--modelos",
        action="store_true",
        help="Usa os 4 modelos visuais HTML (Crítico, ONU/PON, Informativo e Normalização com reply).",
    )
    parser.add_argument(
        "--chat-id",
        default="",
        help="Chat ID de destino (recomendado usar seu chat privado ou grupo de teste com --modelos).",
    )
    parser.add_argument(
        "--confirmar-grupo",
        action="store_true",
        help="Autoriza explicitamente o envio de --modelos ao grupo configurado em TELEGRAM_CHAT_ID.",
    )
    args = parser.parse_args()

    try:
        chat_override = args.chat_id.strip()
        destino = chat_override or os.getenv("TELEGRAM_CHAT_ID", "").strip()
        if not destino:
            print("Defina a variável TELEGRAM_CHAT_ID no .env ou informe --chat-id <ID>.")
            return

        if args.modelos:
            _enviar_modelos(
                destino=destino,
                enviar=args.enviar,
                destino_padrao_env=not bool(chat_override),
                confirmar_grupo=args.confirmar_grupo,
            )
            return

        from noc.branding import nome_marca

        texto = f"✅ Teste do {nome_marca()}\nSe você recebeu esta mensagem, a integração com o Telegram está funcionando!"
        if not args.enviar:
            print(f"Teste preparado para destino configurado ({len(texto)} caracteres). Não enviado.")
            print("Use --enviar para enviar o teste simples, ou --modelos para testar os 4 layouts HTML.")
            return
        with TelegramClient() as cliente:
            res = cliente.enviar_texto(destino, texto)
        msg_id = res.get("result", {}).get("message_id") if isinstance(res.get("result"), dict) else None
        print(f"Sucesso! Telegram confirmou o envio (message_id={msg_id}).")
    except Exception as e:
        print(f"Erro ao enviar ({type(e).__name__}): {e}")


if __name__ == "__main__":
    main()
