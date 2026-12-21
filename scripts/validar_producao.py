"""
Validador pré-deploy (somente leitura) para o servidor de produção da Fibra Plus.

Verifica de forma segura (sem disparar alertas reais ao grupo do Telegram e sem
heartbeat no SmartOLT):
1. Variáveis obrigatórias de ambiente e segurança operacional no ``.env``.
2. Permissões de escrita em ``logs/``, ``config/filtros_alertas.json`` e integridade
   dos bancos SQLite (``PRAGMA quick_check``).
3. Base topológica VIAMS/FibraPlus (``docs/topologia/conhecimento_viams_fibraplus.md``).
4. Conectividade e latência das integrações: Zabbix, IXC, Ravicor (incluindo
   Sites Externos), SmartOLT (somente cota/config), NVIDIA NIM (modelos ativos),
   fallback Gemini e Telegram (``getMe``, sem envio).

Uso:
    python scripts/validar_producao.py
    python scripts/validar_producao.py --sem-rede
"""
from __future__ import annotations

import argparse
import os
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any

import requests
from dotenv import load_dotenv

RAIZ = Path(__file__).resolve().parent.parent
if str(RAIZ) not in sys.path:
    sys.path.insert(0, str(RAIZ))

load_dotenv(RAIZ / ".env")


class _Relatorio:
    def __init__(self) -> None:
        self.ok = 0
        self.warn = 0
        self.fail = 0

    def registrar(self, nivel: str, item: str, detalhe: str) -> None:
        tag = {"OK": "[OK]  ", "WARN": "[WARN]", "FAIL": "[FAIL]"}[nivel]
        if nivel == "OK":
            self.ok += 1
        elif nivel == "WARN":
            self.warn += 1
        else:
            self.fail += 1
        print(f"  {tag} {item:30s} | {detalhe}")


def _checar_env(rel: _Relatorio) -> None:
    print("\n1. Configuração & Variáveis de Ambiente (.env)")
    obrigatorias = [
        ("RAVI_WEBHOOK_TOKEN", "Token webhook Ravi"),
        ("ZABBIX_WEBHOOK_TOKEN", "Token webhook Zabbix"),
        ("ZABBIX_URL", "URL API Zabbix"),
        ("ZABBIX_TOKEN", "Token API Zabbix"),
        ("TELEGRAM_BOT_TOKEN", "Token bot Telegram"),
        ("TELEGRAM_CHAT_ID", "Chat ID destino Telegram"),
    ]
    for var, desc in obrigatorias:
        val = os.getenv(var, "").strip()
        if val:
            rel.registrar("OK", desc, f"{var} definida ({len(val)} chars)")
        else:
            rel.registrar("FAIL", desc, f"{var} ausente no .env")

    t_ravi = os.getenv("RAVI_WEBHOOK_TOKEN", "").strip()
    t_zbx = os.getenv("ZABBIX_WEBHOOK_TOKEN", "").strip()
    if t_ravi and t_zbx and t_ravi == t_zbx:
        rel.registrar("WARN", "Separação de tokens webhook", "RAVI_WEBHOOK_TOKEN e ZABBIX_WEBHOOK_TOKEN são idênticos")
    elif t_ravi and t_zbx:
        rel.registrar("OK", "Separação de tokens webhook", "Tokens distintos por origem")

    modo_teste = os.getenv("MODO_TESTE", "true").strip().lower()
    ia_auto = os.getenv("NOC_AI_AUTO_SEND", "false").strip().lower()
    if modo_teste in {"true", "1", "sim", "yes"}:
        rel.registrar("WARN", "MODO_TESTE", "Ativo (true) — mude para false quando liberar envios reais")
    else:
        rel.registrar("OK", "MODO_TESTE", f"false (produção) · NOC_AI_AUTO_SEND={ia_auto}")

    from noc.llm_provider import (
        fallback_gemini_ativo,
        gemini_configurada,
        modelo_nvidia_webhook,
        modelos_nvidia_chat,
        nvidia_configurada,
        provedor_chat,
        provedor_webhook,
    )

    nv_ok = nvidia_configurada()
    gem_ok = gemini_configurada(chat=True)
    fb_ok = fallback_gemini_ativo()
    if nv_ok and gem_ok and fb_ok:
        rel.registrar(
            "OK",
            "Provedores de IA",
            f"NVIDIA principal ({provedor_webhook()}/{provedor_chat()}) + fallback Gemini ativo",
        )
    elif nv_ok or gem_ok:
        rel.registrar(
            "WARN",
            "Provedores de IA",
            f"nvidia={nv_ok}, gemini={gem_ok}, fallback={fb_ok} (sem redundância completa)",
        )
    else:
        rel.registrar("FAIL", "Provedores de IA", "Nenhuma chave NVIDIA_API_KEY nem GEMINI_API_KEY configurada")
    rel.registrar(
        "OK",
        "Modelos NVIDIA configurados",
        f"webhook={modelo_nvidia_webhook()} | chat={', '.join(modelos_nvidia_chat().keys())}",
    )

    from noc.auth import auth_habilitada, usando_senha_padrao_admin

    if not auth_habilitada():
        rel.registrar("WARN", "Login do Painel (RBAC)", "NOC_AUTH_ENABLED=false — habilite true antes de expor no servidor")
    elif usando_senha_padrao_admin():
        rel.registrar(
            "WARN",
            "Login do Painel (RBAC)",
            "Ativo (user/admin), mas NOC_ADMIN_PASSWORD ainda usa a senha padrão; altere no servidor",
        )
    else:
        rel.registrar("OK", "Login do Painel (RBAC)", "Ativo com senha de administrador personalizada")


def _checar_arquivos_e_sqlite(rel: _Relatorio) -> None:
    print("\n2. Persistência, Filtros e Base Topológica")
    pasta_logs = RAIZ / "logs"
    try:
        pasta_logs.mkdir(exist_ok=True)
        probe = pasta_logs / ".write_probe"
        probe.write_text("ok", encoding="utf-8")
        probe.unlink()
        rel.registrar("OK", "Diretório logs/", f"Gravável ({pasta_logs})")
    except OSError as exc:
        rel.registrar("FAIL", "Diretório logs/", f"Sem permissão de escrita: {exc}")

    from noc.filtros_alertas import GerenciadorFiltrosAlertas

    try:
        mgr = GerenciadorFiltrosAlertas()
        cfg = mgr.obter(criar_se_ausente=True)
        rel.registrar(
            "OK",
            "config/filtros_alertas.json",
            f"Válido (formato={cfg.formato_telegram}, reply={cfg.reply_normalizacao})",
        )
    except Exception as exc:  # noqa: BLE001
        rel.registrar("FAIL", "config/filtros_alertas.json", f"Inválido: {exc}")

    from noc.topologia import carregar_topologia

    topo = carregar_topologia()
    if topo.disponivel:
        rel.registrar(
            "OK",
            "Base topológica VIAMS",
            f"{len(topo.equipamentos)} eq · {len(topo.ospf_links)} OSPF · {len(topo.bgp_peers)} BGP · {len(topo.regras)} regras",
        )
    else:
        rel.registrar("WARN", "Base topológica VIAMS", "docs/topologia/conhecimento_viams_fibraplus.md ausente")

    for nome_db in ("noc_alertas.sqlite3", "painel_chat.sqlite3", "painel_usuarios.sqlite3", "zabbix_poller.sqlite3"):
        caminho = pasta_logs / nome_db
        if not caminho.exists():
            rel.registrar("OK", nome_db, "Ainda não criado (será inicializado no boot)")
            continue
        try:
            conn = sqlite3.connect(caminho, timeout=5)
            try:
                chk = conn.execute("PRAGMA quick_check").fetchone()
                mode = conn.execute("PRAGMA journal_mode").fetchone()
            finally:
                conn.close()
            st = chk[0] if chk else "?"
            jm = mode[0] if mode else "?"
            if st == "ok":
                kb = round(caminho.stat().st_size / 1024, 1)
                rel.registrar("OK", nome_db, f"Integro ({st}, {jm}, {kb} KB)")
            else:
                rel.registrar("FAIL", nome_db, f"PRAGMA quick_check retornou: {st}")
        except sqlite3.Error as exc:
            rel.registrar("FAIL", nome_db, f"Erro SQLite: {exc}")


def _checar_rede(rel: _Relatorio) -> None:
    print("\n3. Conectividade Somente Leitura das Integrações")

    # Zabbix
    try:
        from clients.zabbix import ZabbixClient

        t0 = time.monotonic()
        with ZabbixClient() as zbx:
            hosts = zbx.get_hosts(limit=1)
        ms = round((time.monotonic() - t0) * 1000)
        rel.registrar("OK", "Zabbix API", f"Online ({ms} ms, amostra={len(hosts)} host)")
    except Exception as exc:  # noqa: BLE001
        rel.registrar("FAIL", "Zabbix API", str(exc)[:140])

    # IXC
    if os.getenv("IXC_BASE_URL") and os.getenv("IXC_API_HASH"):
        try:
            from clients.ixc import IXCClient

            t0 = time.monotonic()
            with IXCClient() as ixc:
                ixc.listar("radusuarios", "id", "1", oper="=", rp=1)
            ms = round((time.monotonic() - t0) * 1000)
            rel.registrar("OK", "IXC Provedor (leitura)", f"Online ({ms} ms)")
        except Exception as exc:  # noqa: BLE001
            rel.registrar("FAIL", "IXC Provedor (leitura)", str(exc)[:140])
    else:
        rel.registrar("WARN", "IXC Provedor", "Não configurado no .env")

    # Ravicor (capabilities + sites externos)
    if os.getenv("RAVICOR_URL") and os.getenv("RAVICOR_TOKEN"):
        try:
            from clients.ravicor import RavicorClient
            from noc.tools.ravicor import _tool_ravicor_infra_servicos

            t0 = time.monotonic()
            with RavicorClient() as ravi:
                caps = ravi.get_capabilities()
            ext = _tool_ravicor_infra_servicos({"modo": "sites_externos"})
            ms = round((time.monotonic() - t0) * 1000)
            rel.registrar(
                "OK",
                "Ravicor v7.2 + Sites",
                f"Online ({ms} ms, v{caps.get('versao_sistema', '?')}, {ext.get('total_sondas', 0)} sondas externas)",
            )
        except Exception as exc:  # noqa: BLE001
            rel.registrar("FAIL", "Ravicor v7.2", str(exc)[:140])
    else:
        rel.registrar("WARN", "Ravicor v7.2", "Não configurado no .env")

    # SmartOLT (sem heartbeat!)
    from clients.smartolt import obter_telemetria_smartolt, smartolt_configurado

    if smartolt_configurado():
        tel = obter_telemetria_smartolt()
        rel.registrar(
            "OK",
            "SmartOLT (sem heartbeat)",
            f"Configurado ({tel.get('host')}, cota local {tel.get('chamadas_ultima_hora', 0)}/{tel.get('limite_local_hora')}/h)",
        )
    else:
        rel.registrar("WARN", "SmartOLT", "Não configurado no .env")

    # NVIDIA NIM (/models check — valida chave + modelos configurados ativos)
    from noc.llm_provider import (
        modelo_nvidia_webhook,
        modelos_nvidia_chat,
        nvidia_configurada,
        obter_nvidia_api_key,
        obter_nvidia_base_url,
    )

    if nvidia_configurada():
        try:
            t0 = time.monotonic()
            resp = requests.get(
                f"{obter_nvidia_base_url()}/models",
                headers={"Authorization": f"Bearer {obter_nvidia_api_key()}"},
                timeout=15,
            )
            ms = round((time.monotonic() - t0) * 1000)
            if not resp.ok:
                rel.registrar("FAIL", "NVIDIA NIM (/models)", f"HTTP {resp.status_code} ({ms} ms)")
            else:
                ativos = {m.get("id") for m in (resp.json().get("data") or []) if isinstance(m, dict)}
                esperados = {modelo_nvidia_webhook(), *modelos_nvidia_chat().keys()}
                faltando = sorted(m for m in esperados if m not in ativos)
                if faltando:
                    rel.registrar("FAIL", "NVIDIA NIM (/models)", f"Modelos fora do catálogo ativo: {faltando}")
                else:
                    rel.registrar("OK", "NVIDIA NIM (/models)", f"Online ({ms} ms, todos os modelos configurados ativos)")
        except Exception as exc:  # noqa: BLE001
            rel.registrar("FAIL", "NVIDIA NIM (/models)", f"Erro de conexão: {type(exc).__name__}")
    else:
        rel.registrar("WARN", "NVIDIA NIM", "NVIDIA_API_KEY ausente (operando via Gemini)")

    # Telegram getMe (estritamente somente leitura — NÃO envia mensagem)
    bot_tok = os.getenv("TELEGRAM_BOT_TOKEN", "").strip()
    if bot_tok:
        try:
            t0 = time.monotonic()
            resp = requests.get(f"https://api.telegram.org/bot{bot_tok}/getMe", timeout=10)
            ms = round((time.monotonic() - t0) * 1000)
            dados: dict[str, Any] = resp.json() if resp.ok else {}
            if resp.ok and dados.get("ok"):
                uname = (dados.get("result") or {}).get("username", "?")
                rel.registrar("OK", "Telegram Bot (getMe)", f"Online @{uname} ({ms} ms)")
            else:
                rel.registrar("FAIL", "Telegram Bot (getMe)", f"HTTP {resp.status_code}")
        except Exception as exc:  # noqa: BLE001
            rel.registrar("FAIL", "Telegram Bot (getMe)", f"Erro de conexão: {type(exc).__name__}")


def main() -> int:
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8")
        except (AttributeError, OSError):
            pass
    parser = argparse.ArgumentParser(description="Validação pré-deploy do FibraPlus NOC (somente leitura).")
    parser.add_argument("--sem-rede", action="store_true", help="Valida apenas .env, filtros, topologia e SQLite.")
    args = parser.parse_args()

    print("=== Validação Pré-Deploy — FibraPlus NOC ===")
    rel = _Relatorio()
    _checar_env(rel)
    _checar_arquivos_e_sqlite(rel)
    if not args.sem_rede:
        _checar_rede(rel)

    print(f"\nResumo: {rel.ok} OK | {rel.warn} WARN | {rel.fail} FAIL")
    return 0 if rel.fail == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
