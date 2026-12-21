"""
Servidor que recebe alertas do Ravi e do Zabbix, analisa cada origem em lotes separados e envia ao mensageiro.

Fluxo:
    Ravi --POST /ravi/webhook--> fila Ravi --+
                                            +--> correlator --> IA (NVIDIA NIM / fallback Gemini) --> mensageiro
    Zabbix --POST /zabbix/webhook--> fila Zabbix --+

Executar (na pasta do projeto):
    uvicorn server.webhook:app --host 127.0.0.1 --port 8089

Variáveis de ambiente (.env) — ver README, seção "Webhook":
    RAVI_WEBHOOK_TOKEN     segredo Ravi; query string permanece aceita quando necessário
    ZABBIX_WEBHOOK_TOKEN   segredo Zabbix; enviado no cabeçalho X-Webhook-Token
    NOC_WEBHOOK_MAX_BODY_BYTES limite de corpo JSON (padrão 1 MiB)
    MODO_TESTE             "true" (padrão) só registra; "false" envia ao mensageiro configurado
    DEBOUNCE_SILENCIO_S    segundos sem alerta novo para fechar o lote (padrão 45)
    DEBOUNCE_MAX_S         tempo máximo de um lote (padrão 180)
    NOC_SEVERIDADE_MINIMA  0..5; descarta alertas abaixo disso (padrão: não filtra)
    NOC_USAR_IA            "false" para usar só o resumo determinístico (padrão true)
    NOC_AI_IN_TEST_MODE    "true" para chamar IA em modo de teste (padrão false)
    NOC_AI_AUTO_SEND       "true" para incluir hipótese da IA em envios reais (padrão false)
    + NVIDIA_API_KEY / GEMINI_API_KEY / NOC_AI_PROVIDER e mensageiro (ver .env.example)
"""
from __future__ import annotations

import asyncio
import hmac
import json
import logging
import os
import re
import threading
import time
from contextlib import asynccontextmanager
from datetime import datetime
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from fastapi import FastAPI, Header, HTTPException, Request
from fastapi.responses import JSONResponse

RAIZ = Path(__file__).resolve().parent.parent
load_dotenv(RAIZ / ".env")

from clients.mensageiro import enviar_mensagem_detalhado  # noqa: E402
from noc.alert_store import AlertStore  # noqa: E402
from noc.analyzer import ResultadoAnalise, analisar, mensagem_fallback  # noqa: E402  (precisa do .env carregado)
from noc.correlator import ORDEM_CLASSIFICACAO, correlacionar  # noqa: E402
from noc.debounce import AgrupadorAlertas  # noqa: E402
from noc.enrich import (  # noqa: E402
    enriquecer_lote_com_ixc,
    enriquecer_lote_com_smartolt,
    enriquecer_lote_com_topologia_e_alcance,
)
from noc.filtros_alertas import GerenciadorFiltrosAlertas, avaliar_alerta  # noqa: E402
from noc.parser import Alerta  # noqa: E402
from noc.ravi_event import (chave_evento_ravi, payload_para_alerta_ravi,  # noqa: E402
                            PayloadRaviIgnorado, PayloadRaviInvalido)
from noc.telegram_format import formatar_mensagem_html  # noqa: E402
from noc.zabbix_event import (PayloadInvalido, chave_evento, eh_atualizacao,  # noqa: E402
                              payload_para_alerta)

PASTA_LOGS = RAIZ / "logs"
PASTA_LOGS.mkdir(exist_ok=True)

logging.basicConfig(
    level=os.getenv("LOG_LEVEL", "INFO"),
    format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    handlers=[logging.StreamHandler(),
              RotatingFileHandler(PASTA_LOGS / "webhook.log", maxBytes=5_000_000,
                                  backupCount=5, encoding="utf-8")],
)
log = logging.getLogger("noc.webhook")


class _RedigirTokenQuery(logging.Filter):
    """Evita registrar em claro o token do Ravi enviado como query string."""
    def filter(self, record: logging.LogRecord) -> bool:
        if record.name == "uvicorn.access" and isinstance(record.args, tuple) and len(record.args) >= 3:
            argumentos = list(record.args)
            argumentos[2] = re.sub(
                r"([?&]token=)[^&\s]+", r"\1[REDACTED]", str(argumentos[2]), flags=re.IGNORECASE
            )
            record.args = tuple(argumentos)
        return True


logging.getLogger("uvicorn.access").addFilter(_RedigirTokenQuery())


def _bool_env(nome: str, padrao: bool) -> bool:
    valor = os.getenv(nome)
    if valor is None or not valor.strip():
        return padrao
    valor = valor.strip().lower()
    if valor in {"1", "true", "sim", "yes"}:
        return True
    if valor in {"0", "false", "não", "nao", "no"}:
        return False
    raise RuntimeError(f"{nome} inválido; use true ou false.")


def _float_env(nome: str, padrao: float, minimo: float, maximo: float) -> float:
    bruto = os.getenv(nome)
    if bruto is None or not bruto.strip():
        return padrao
    try:
        valor = float(bruto)
    except ValueError as exc:
        raise RuntimeError(f"{nome} deve ser numérico.") from exc
    if not minimo <= valor <= maximo:
        raise RuntimeError(f"{nome} deve estar entre {minimo:g} e {maximo:g}.")
    return valor


def _int_env(nome: str, padrao: int, minimo: int, maximo: int) -> int:
    bruto = os.getenv(nome)
    if bruto is None or not bruto.strip():
        return padrao
    try:
        valor = int(bruto)
    except ValueError as exc:
        raise RuntimeError(f"{nome} deve ser um inteiro.") from exc
    if not minimo <= valor <= maximo:
        raise RuntimeError(f"{nome} deve estar entre {minimo} e {maximo}.")
    return valor


_RAVI_TOKEN = os.getenv("RAVI_WEBHOOK_TOKEN", "").strip()
_ZABBIX_TOKEN = os.getenv("ZABBIX_WEBHOOK_TOKEN", "").strip()
RAVI_WEBHOOK_TOKENS = (_RAVI_TOKEN,) if _RAVI_TOKEN else ()
ZABBIX_WEBHOOK_TOKENS = (_ZABBIX_TOKEN,) if _ZABBIX_TOKEN else ()
MAX_WEBHOOK_BODY_BYTES = _int_env("NOC_WEBHOOK_MAX_BODY_BYTES", 1_048_576, 1_024, 10_485_760)
MODO_TESTE = _bool_env("MODO_TESTE", True)
USAR_IA = _bool_env("NOC_USAR_IA", True)
IA_AUTO_ENVIO = _bool_env("NOC_AI_AUTO_SEND", False)
IA_NO_TESTE = _bool_env("NOC_AI_IN_TEST_MODE", False)
MENSAGEIRO = os.getenv("NOC_MENSAGEIRO", "telegram").strip().lower()
SILENCIO_S = _float_env("DEBOUNCE_SILENCIO_S", 45, 1, 3600)
ESPERA_MAX_S = _float_env("DEBOUNCE_MAX_S", 180, 1, 3600)
IXC_ENRIQUECER_WEBHOOK = _bool_env("IXC_ENRIQUECER_WEBHOOK", True)
IXC_WEBHOOK_LIMITE = _int_env("IXC_WEBHOOK_LIMITE", 5, 1, 20)
SMARTOLT_ENRIQUECER_WEBHOOK = _bool_env("SMARTOLT_ENRIQUECER_WEBHOOK", True)
SMARTOLT_WEBHOOK_LIMITE = _int_env("SMARTOLT_WEBHOOK_LIMITE", 3, 1, 10)
ALCANCE_ZABBIX_WEBHOOK = _bool_env("NOC_ENRIQUECER_ALCANCE_ZABBIX", True)
_sev = os.getenv("NOC_SEVERIDADE_MINIMA", "").strip()
if _sev and (not _sev.isdigit() or not 0 <= int(_sev) <= 5):
    raise RuntimeError("NOC_SEVERIDADE_MINIMA deve ser um inteiro de 0 a 5.")
SEVERIDADE_MINIMA = int(_sev) if _sev else None

if not RAVI_WEBHOOK_TOKENS or not ZABBIX_WEBHOOK_TOKENS:
    raise RuntimeError(
        "Defina RAVI_WEBHOOK_TOKEN e ZABBIX_WEBHOOK_TOKEN no .env."
    )
if not MODO_TESTE:
    if MENSAGEIRO not in {"telegram", "evolution"}:
        raise RuntimeError("NOC_MENSAGEIRO deve ser telegram ou evolution.")
    if MENSAGEIRO == "telegram":
        from clients.telegram import TelegramClient
        TelegramClient()  # valida token e timeout sem abrir conexão
        if not os.getenv("TELEGRAM_CHAT_ID", "").strip():
            raise RuntimeError("TELEGRAM_CHAT_ID ausente no .env.")
    else:
        from clients.whatsapp import EvolutionClient
        EvolutionClient()  # valida URL, instância, chave e timeout sem abrir conexão
        if not os.getenv("EVOLUTION_GROUP_JID", "").strip():
            raise RuntimeError("EVOLUTION_GROUP_JID ausente no .env.")


_ENVIO_LOCK = threading.Lock()
MAX_ENVIOS_LOG_BYTES = _int_env("NOC_ENVIOS_MAX_BYTES", 10_485_760, 102_400, 104_857_600)
MAX_ENVIOS_BACKUPS = _int_env("NOC_ENVIOS_BACKUP_COUNT", 12, 1, 60)
_INICIADO_MONOTONIC = time.monotonic()
alert_store = AlertStore()
filtros_store = GerenciadorFiltrosAlertas()


def _registrar_envio(registro: dict[str, Any]) -> None:
    destino = PASTA_LOGS / "envios.jsonl"
    with _ENVIO_LOCK:
        try:
            if destino.exists() and destino.stat().st_size >= MAX_ENVIOS_LOG_BYTES:
                carimbo = datetime.now().strftime("%Y%m%d_%H%M%S")
                arquivo_rot = PASTA_LOGS / f"envios_{carimbo}.jsonl"
                destino.replace(arquivo_rot)
                log.info("Rotação automática de envios.jsonl -> %s", arquivo_rot.name)
                rotacionados = sorted(PASTA_LOGS.glob("envios_*.jsonl"))
                for antigo in rotacionados[:-MAX_ENVIOS_BACKUPS]:
                    try:
                        antigo.unlink()
                        log.info("Backup antigo removido: %s", antigo.name)
                    except OSError:
                        pass
        except OSError as exc:
            log.warning("Falha ao rotacionar envios.jsonl (%s); mantendo arquivo atual", type(exc).__name__)
        with open(destino, "a", encoding="utf-8") as f:
            f.write(json.dumps(registro, ensure_ascii=False, default=str) + "\n")


def _processar_lote_sincrono(alertas: list[Alerta]) -> None:
    """Roda em thread separada: correlator, enriquecimento e chamada de IA fazem I/O bloqueante."""
    origens_lista = sorted({a.origem.strip().upper() for a in alertas if a.origem.strip()})
    cfg_filtros = filtros_store.obter()
    incluir_clientes = bool(cfg_filtros.categorias["CLIENTE"].ativo)
    formato_msg = cfg_filtros.formato_telegram if MENSAGEIRO == "telegram" else "texto"
    incluir_id = bool(cfg_filtros.incluir_id_alerta)

    try:
        correlacao = correlacionar(alertas, janela_min=10, incluir_clientes=incluir_clientes)
    except Exception as exc:  # noqa: BLE001
        log.error("Falha ao correlacionar alertas (%s)", type(exc).__name__, exc_info=True)
        correlacao = None

    registro: dict[str, Any] = {
        "quando": datetime.now().isoformat(timespec="seconds"),
        "alertas": len(alertas),
        "incidentes": len(correlacao.incidentes) if correlacao is not None else 0,
        "clientes_filtrados": correlacao.clientes_filtrados if correlacao is not None else 0,
        "modo_teste": MODO_TESTE,
        "origens": origens_lista,
        "formato": formato_msg,
    }
    if correlacao is not None and not correlacao.incidentes:
        log.info("Lote sem infraestrutura | origens=%s | alertas de clientes=%d; nada a enviar",
                 "/".join(registro["origens"]) or "desconhecida", correlacao.clientes_filtrados)
        registro["acao"] = "ignorado_sem_infra"
        _registrar_envio(registro)
        return

    vinculo: dict[str, Any] = {"codigos": [], "vinculados_existentes": [], "reply_to_message_id": None}
    if correlacao is not None:
        try:
            vinculo = alert_store.vincular_correlacao(correlacao)
            if vinculo["codigos"]:
                registro["codigos_alerta"] = vinculo["codigos"]
        except Exception as exc:  # noqa: BLE001
            log.warning("Persistência de IDs #ALT ignorada por erro (%s)", type(exc).__name__)

        try:
            logs_topo = enriquecer_lote_com_topologia_e_alcance(
                correlacao,
                alert_store=alert_store,
                consultar_alcance=ALCANCE_ZABBIX_WEBHOOK,
            )
            for msg_topo in logs_topo:
                log.info("Enriquecimento Topologia/Alcance: %s", msg_topo)
        except Exception as exc:  # noqa: BLE001
            log.warning("Enriquecimento Topologia/Alcance ignorado por erro (%s)", type(exc).__name__)

    if correlacao is not None and IXC_ENRIQUECER_WEBHOOK and correlacao.alertas_clientes:
        try:
            logs_ixc = enriquecer_lote_com_ixc(correlacao, limite=IXC_WEBHOOK_LIMITE)
            for msg_ixc in logs_ixc:
                log.info("Enriquecimento IXC: %s", msg_ixc)
            if correlacao.resumo_ixc:
                registro["resumo_ixc"] = correlacao.resumo_ixc
        except Exception as exc:  # noqa: BLE001
            log.warning("Enriquecimento IXC ignorado por erro (%s)", type(exc).__name__)

    if correlacao is not None and SMARTOLT_ENRIQUECER_WEBHOOK:
        try:
            logs_so = enriquecer_lote_com_smartolt(correlacao, limite_onus=SMARTOLT_WEBHOOK_LIMITE)
            for msg_so in logs_so:
                log.info("Enriquecimento SmartOLT: %s", msg_so)
            if correlacao.resumo_smartolt:
                registro["resumo_smartolt"] = correlacao.resumo_smartolt
        except Exception as exc:  # noqa: BLE001
            log.warning("Enriquecimento SmartOLT ignorado por erro (%s)", type(exc).__name__)

    # Em quedas de OLT/PON sem alertas individuais do mesmo site, cruza no IXC a amostra de
    # ONUs offline identificada pelo SmartOLT na PON afetada + O.S. regionais abertas.
    if correlacao is not None and IXC_ENRIQUECER_WEBHOOK and not correlacao.resumo_ixc:
        try:
            logs_ixc_pon = enriquecer_lote_com_ixc(correlacao, limite=IXC_WEBHOOK_LIMITE)
            for msg_ixc in logs_ixc_pon:
                log.info("Enriquecimento IXC (PON/OLT): %s", msg_ixc)
            if correlacao.resumo_ixc:
                registro["resumo_ixc"] = correlacao.resumo_ixc
        except Exception as exc:  # noqa: BLE001
            log.warning("Enriquecimento IXC (PON/OLT) ignorado por erro (%s)", type(exc).__name__)

    usar_ia_no_lote = USAR_IA and ((MODO_TESTE and IA_NO_TESTE) or (not MODO_TESTE and IA_AUTO_ENVIO))
    if correlacao is not None:
        try:
            resultado = analisar(
                correlacao,
                usar_ia=usar_ia_no_lote,
                formato=formato_msg,
                incluir_id=incluir_id,
            )
        except Exception as exc:  # noqa: BLE001
            log.error("Falha na análise (%s); usando fallback", type(exc).__name__, exc_info=True)
            resultado = ResultadoAnalise(
                mensagem=mensagem_fallback(
                    correlacao, "falha interna na análise", formato=formato_msg, incluir_id=incluir_id
                ),
                origem="fallback",
                erros=[type(exc).__name__],
            )
    else:
        origem_str = "/".join(origens_lista) or "MONITORAMENTO"
        msg = f"⚠️ Falha ao resumir {len(alertas)} alertas de {origem_str}; consulte o painel de monitoramento."
        resultado = ResultadoAnalise(mensagem=msg, origem="fallback", erros=["falha_correlacao"])

    registro.update(origem=resultado.origem, erros=resultado.erros, tokens=resultado.tokens,
                    caracteres_mensagem=len(resultado.mensagem))
    if getattr(resultado, "modelo", ""):
        registro["modelo"] = resultado.modelo
    if getattr(resultado, "provedor", ""):
        registro["provedor"] = resultado.provedor
    if MODO_TESTE and USAR_IA and not IA_NO_TESTE:
        registro["ia_no_teste"] = "desativada; habilite NOC_AI_IN_TEST_MODE=true para permitir chamadas de IA"
        log.info("Modo de teste sem chamada de IA; defina NOC_AI_IN_TEST_MODE=true para habilitar")
    if USAR_IA and not MODO_TESTE and not IA_AUTO_ENVIO:
        registro["ia_auto_envio"] = "desativada; resumo determinístico enviado"
        log.info("Hipótese da IA não incluída no envio real; use NOC_AI_AUTO_SEND=true após validar o fluxo")
    for aviso in getattr(resultado, "avisos", None) or []:
        if "fallback" in aviso.lower():
            registro["fallback_ia_acionado"] = True
            log.warning("Fallback de IA acionado: %s", aviso)
        else:
            log.debug("Análise (info): %s", aviso)
    for erro in resultado.erros:
        log.warning("Análise: %s", erro)

    telegram_msg_id: int | None = None
    reply_id: int | None = (
        vinculo.get("reply_to_message_id")
        if (MENSAGEIRO == "telegram" and cfg_filtros.reply_normalizacao)
        else None
    )

    if MODO_TESTE:
        log.info("MODO_TESTE — mensagem NÃO enviada (%s/%s, %d caracteres, ids=%s)",
                 resultado.origem, resultado.provedor or "-", len(resultado.mensagem),
                 ",".join(vinculo["codigos"]) or "-")
        registro["acao"] = "teste"
    else:
        try:
            parse_mode = "HTML" if (MENSAGEIRO == "telegram" and formato_msg == "html") else None
            envio = enviar_mensagem_detalhado(
                resultado.mensagem,
                MENSAGEIRO,
                parse_mode=parse_mode,
                reply_to_message_id=reply_id,
            )
            telegram_msg_id = envio.get("message_id")
            if telegram_msg_id is not None:
                registro["telegram_message_id"] = telegram_msg_id
            if reply_id is not None:
                registro["reply_to_message_id"] = reply_id
            registro["acao"] = f"enviado_{MENSAGEIRO}"
            log.info(
                "Mensagem enviada via %s ao grupo (%s/%s, %d caracteres, ids=%s, msg_id=%s)",
                MENSAGEIRO, resultado.origem, resultado.provedor or "-", len(resultado.mensagem),
                ",".join(vinculo["codigos"]) or "-", telegram_msg_id,
            )
        except Exception as exc:  # noqa: BLE001
            registro["acao"] = "falha_envio"
            registro["erro_envio"] = type(exc).__name__
            # As mensagens dos clientes do projeto nunca incluem token/URL; outras
            # exceções podem incluir, então só o nome da classe é registrado.
            detalhe = str(exc)[:200] if type(exc).__name__ in {"TelegramErro", "EvolutionErro"} else ""
            if detalhe:
                registro["erro_envio_detalhe"] = detalhe
            log.error("Falha ao enviar notificação (%s)%s", type(exc).__name__,
                      f": {detalhe}" if detalhe else "")

    try:
        if correlacao is not None:
            ativos_n = sum(len(inc.ativos) for inc in correlacao.incidentes)
            total_n = len(correlacao.ocorrencias)
            res_n = max(0, total_n - ativos_n)
            ativos_cls = [inc.classificacao for inc in correlacao.incidentes if inc.ativos]
            cls_lote = (
                min(ativos_cls, key=lambda c: ORDEM_CLASSIFICACAO[c])
                if ativos_cls
                else "NORMALIZADO"
            )
            html_feed = (
                resultado.mensagem
                if formato_msg == "html"
                else formatar_mensagem_html(
                    correlacao,
                    analise=resultado.analise,
                    incluir_id=incluir_id,
                )
            )
        else:
            ativos_n, total_n, res_n, cls_lote = len(alertas), len(alertas), 0, "ALERTA"
            html_feed = ""

        alert_store.registrar_envio(
            origens=origens_lista,
            codigos=vinculo["codigos"],
            codigos_resolvidos=vinculo.get("codigos_resolvidos") or [],
            acao=str(registro.get("acao") or "desconhecido"),
            formato=formato_msg,
            classificacao=cls_lote,
            total_alertas=total_n,
            ativos=ativos_n,
            resolvidos=res_n,
            telegram_message_id=telegram_msg_id,
            reply_to_message_id=reply_id,
            texto=resultado.mensagem,
            mensagem_html=html_feed,
        )
    except Exception as exc:  # noqa: BLE001
        log.warning("Falha ao salvar envio no histórico SQLite (%s)", type(exc).__name__)
    _registrar_envio(registro)


async def _processar_lote(alertas: list[Alerta]) -> None:
    await asyncio.to_thread(_processar_lote_sincrono, alertas)


AGRUPADORES = {
    "RAVI": AgrupadorAlertas(_processar_lote, silencio_s=SILENCIO_S,
                             espera_max_s=ESPERA_MAX_S, nome="RAVI"),
    "ZABBIX": AgrupadorAlertas(_processar_lote, silencio_s=SILENCIO_S,
                               espera_max_s=ESPERA_MAX_S, nome="ZABBIX"),
}


async def _loop_manutencao_sqlite() -> None:
    """Compacta WAL e limpa histórico antigo de alertas a cada 24h (nunca apaga ativos)."""
    while True:
        await asyncio.sleep(86_400)
        try:
            res = await asyncio.to_thread(alert_store.manutencao_periodica)
            if res["envios_removidos"] or res["incidentes_removidos"]:
                log.info(
                    "Manutenção diária SQLite: %d envio(s) e %d incidente(s) resolvido(s) antigo(s) removidos",
                    res["envios_removidos"],
                    res["incidentes_removidos"],
                )
        except Exception as exc:  # noqa: BLE001
            log.warning("Falha na manutenção diária do SQLite (%s)", type(exc).__name__)


@asynccontextmanager
async def _ciclo_de_vida(_: FastAPI):
    log.info("Webhook iniciado | modo_teste=%s | ia=%s | ia_no_teste=%s | ia_auto_envio=%s | "
             "silêncio=%ss | máx=%ss | sev_min=%s",
             MODO_TESTE, USAR_IA, IA_NO_TESTE, IA_AUTO_ENVIO,
             SILENCIO_S, ESPERA_MAX_S, SEVERIDADE_MINIMA)
    try:
        res_init = await asyncio.to_thread(alert_store.manutencao_periodica)
        if res_init["envios_removidos"] or res_init["incidentes_removidos"]:
            log.info("Manutenção inicial SQLite: %s", res_init)
    except Exception as exc:  # noqa: BLE001
        log.warning("Manutenção inicial SQLite ignorada (%s)", type(exc).__name__)
    tarefa_manut = asyncio.create_task(_loop_manutencao_sqlite())
    try:
        yield
    finally:
        tarefa_manut.cancel()
        for origem, agrupador in AGRUPADORES.items():
            log.info("Encerrando: processando lote pendente | origem=%s | %d alerta(s)",
                     origem, agrupador.pendentes)
            await agrupador.descarregar()


app = FastAPI(
    title="FibraPlus NOC IA",
    lifespan=_ciclo_de_vida,
    docs_url="/docs" if MODO_TESTE else None,
    redoc_url="/redoc" if MODO_TESTE else None,
    openapi_url="/openapi.json" if MODO_TESTE else None,
)


@app.get("/health")
async def health() -> dict[str, Any]:
    # O poller só precisa de status/modo_teste; métricas extras auxiliam monitoramento externo.
    from noc.llm_provider import fallback_gemini_ativo, nvidia_configurada, provedor_webhook

    prov = provedor_webhook()
    return {
        "status": "ok",
        "modo_teste": MODO_TESTE,
        "mensageiro": MENSAGEIRO,
        "ia_provedor": "nvidia" if (prov == "nvidia" and nvidia_configurada()) else "gemini",
        "ia_fallback_gemini": fallback_gemini_ativo(),
        "uptime_s": round(time.monotonic() - _INICIADO_MONOTONIC),
        "pendentes_ravi": AGRUPADORES["RAVI"].pendentes,
        "pendentes_zabbix": AGRUPADORES["ZABBIX"].pendentes,
    }


async def _ler_payload_json(request: Request) -> dict[str, Any]:
    tamanho = request.headers.get("content-length", "").strip()
    if tamanho:
        try:
            tamanho_declarado = int(tamanho)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail="Content-Length inválido") from exc
        if tamanho_declarado < 0:
            raise HTTPException(status_code=400, detail="Content-Length inválido")
        if tamanho_declarado > MAX_WEBHOOK_BODY_BYTES:
            raise HTTPException(status_code=413, detail="corpo excede o limite configurado")

    corpo = bytearray()
    async for bloco in request.stream():
        if len(corpo) + len(bloco) > MAX_WEBHOOK_BODY_BYTES:
            raise HTTPException(status_code=413, detail="corpo excede o limite configurado")
        corpo.extend(bloco)
    try:
        payload = json.loads(corpo)
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise HTTPException(status_code=400, detail="corpo não é JSON UTF-8 válido") from exc
    if not isinstance(payload, dict):
        raise HTTPException(status_code=400, detail="JSON deve ser um objeto")
    return payload


def _token_valido_para_origem(token: str, permitidos: tuple[str, ...]) -> bool:
    candidato = token.encode("utf-8")
    valido = False
    for esperado in permitidos:
        valido = hmac.compare_digest(candidato, esperado.encode("utf-8")) or valido
    return valido


@app.post("/ravi/webhook", status_code=202)
async def receber_ravi(request: Request, token: str = "", x_webhook_token: str = Header(default="")) -> JSONResponse:
    bruto_token = token or x_webhook_token
    provided_token = bruto_token.strip()
    if not _token_valido_para_origem(provided_token, RAVI_WEBHOOK_TOKENS):
        esperado_len = len(RAVI_WEBHOOK_TOKENS[0]) if RAVI_WEBHOOK_TOKENS else 0
        via = "query" if token else ("header" if x_webhook_token else "ausente")
        ravicor_api = os.getenv("RAVICOR_TOKEN", "").strip()
        parece_api_ravi = bool(
            provided_token
            and ravicor_api
            and hmac.compare_digest(provided_token.encode("utf-8"), ravicor_api.encode("utf-8"))
        )
        parece_zabbix = _token_valido_para_origem(provided_token, ZABBIX_WEBHOOK_TOKENS)
        log.warning(
            "401 em /ravi/webhook | via=%s | len_recebido=%d | len_esperado=%d | "
            "parece_RAVICOR_TOKEN=%s | parece_ZABBIX_WEBHOOK_TOKEN=%s",
            via,
            len(provided_token),
            esperado_len,
            parece_api_ravi,
            parece_zabbix,
        )
        raise HTTPException(status_code=401, detail="token inválido")
    payload = await _ler_payload_json(request)

    try:
        alerta = payload_para_alerta_ravi(payload)
        cfg_filtros = filtros_store.obter()
        res_filtro = avaliar_alerta(
            alerta,
            cfg_filtros,
            tem_incidente_aberto=alert_store.tem_incidente_aberto(alerta),
        )
        if not res_filtro.permitido:
            log.info("Ignorado por filtro | origem=RAVI | categoria=%s | motivo=%s",
                     res_filtro.categoria, res_filtro.motivo)
            return JSONResponse(
                {"status": "ignorado", "motivo": res_filtro.motivo, "categoria": res_filtro.categoria},
                status_code=202,
            )
        agrupador = AGRUPADORES["RAVI"]
        novo = await agrupador.adicionar(alerta, chave=chave_evento_ravi(payload))
        log.info("%s | origem=RAVI | estado=%s | severidade=%s | categoria=%s | no_lote=%d",
                 "Recebido" if novo else "Duplicado", alerta.status,
                 alerta.nivel, res_filtro.categoria, agrupador.pendentes)
        if not novo:
            return JSONResponse({"status": "duplicado", "alertas_no_lote": agrupador.pendentes}, status_code=202)
        return JSONResponse({"status": "na_fila_ravi", "alertas_no_lote": agrupador.pendentes}, status_code=202)
    except PayloadRaviIgnorado as exc:
        return JSONResponse({"status": "ignorado", "motivo": str(exc)}, status_code=202)
    except PayloadRaviInvalido as exc:
        log.warning("Payload Ravi ignorado/inválido: %s", exc)
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    except Exception as exc:
        log.error("Falha inesperada no parser do Ravi (%s)", type(exc).__name__)
        return JSONResponse({"status": "erro_interno"}, status_code=500)

@app.post("/zabbix/webhook", status_code=202)
async def receber(request: Request, x_webhook_token: str = Header(default="")) -> JSONResponse:
    if not _token_valido_para_origem(x_webhook_token, ZABBIX_WEBHOOK_TOKENS):
        raise HTTPException(status_code=401, detail="token inválido")
    payload = await _ler_payload_json(request)

    if eh_atualizacao(payload):
        return JSONResponse({"status": "ignorado", "motivo": "evento de atualização"}, status_code=202)
    try:
        alerta = payload_para_alerta(payload)
    except PayloadInvalido as exc:
        log.warning("Payload inválido: %s", exc)
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    cfg_filtros = filtros_store.obter()
    res_filtro = avaliar_alerta(
        alerta,
        cfg_filtros,
        tem_incidente_aberto=alert_store.tem_incidente_aberto(alerta),
        sev_env_minima=SEVERIDADE_MINIMA,
    )
    if not res_filtro.permitido:
        log.info("Ignorado por filtro | origem=ZABBIX | categoria=%s | motivo=%s",
                 res_filtro.categoria, res_filtro.motivo)
        return JSONResponse(
            {"status": "ignorado", "motivo": res_filtro.motivo, "categoria": res_filtro.categoria},
            status_code=202,
        )

    agrupador = AGRUPADORES["ZABBIX"]
    novo = await agrupador.adicionar(alerta, chave=chave_evento(payload))
    log.info("%s | origem=ZABBIX | estado=%s | severidade=%s | categoria=%s | no_lote=%d",
             "Recebido" if novo else "Duplicado", alerta.status,
             alerta.nivel, res_filtro.categoria, agrupador.pendentes)
    return JSONResponse({"status": "na_fila" if novo else "duplicado",
                         "alertas_no_lote": agrupador.pendentes}, status_code=202)
