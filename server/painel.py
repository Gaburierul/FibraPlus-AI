"""
Painel Web Local de Investigação de Incidentes — FibraPlus NOC.

Roda em processo e porta separados (padrão 127.0.0.1:8090) do servidor de
webhook (porta 8089 / Ngrok), garantindo que a interface de consulta fique
estritamente acessível localmente sem exposição à internet.

Execução:
    uvicorn server.painel:app --host 127.0.0.1 --port 8090
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import sys
import threading
from datetime import datetime
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any

from dotenv import load_dotenv
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, ValidationError

RAIZ = Path(__file__).resolve().parent.parent
if str(RAIZ) not in sys.path:
    sys.path.insert(0, str(RAIZ))

load_dotenv(RAIZ / ".env")

from clients.smartolt import smartolt_configurado  # noqa: E402
from noc.agente_investigacao import (  # noqa: E402
    investigar_streaming,
    modelo_chat_padrao_ativo,
    obter_modelos_disponiveis,
    resolver_modelo,
)
from noc.llm_provider import (  # noqa: E402
    fallback_gemini_ativo,
    nvidia_configurada,
    provedor_chat,
)
from noc.topologia import carregar_topologia  # noqa: E402
from noc.alert_store import AlertStore  # noqa: E402
from noc.chat_store import ChatStore  # noqa: E402
from noc.consulta import FUSO  # noqa: E402
from noc.custos import calcular_custo_tokens, resumo_consumo  # noqa: E402
from noc.ferramentas_noc import executar_ferramenta, obter_resumo_smartolt_para_host  # noqa: E402
from noc.filtros_alertas import (  # noqa: E402
    ConfigFiltrosAlertas,
    ConflitoVersaoFiltros,
    GerenciadorFiltrosAlertas,
    avaliar_alerta,
)
from noc.parser import PROBLEMA, RESOLVIDO, Alerta  # noqa: E402
from noc.relatorios import (  # noqa: E402
    PASTA_RELATORIOS_PADRAO,
    excluir_relatorio,
    gerar_relatorio_plantao,
    ler_relatorio,
    listar_relatorios,
    renderizar_html_impressao,
)

PASTA_ESTATICOS = Path(__file__).resolve().parent / "static" / "painel"
PASTA_RELATORIOS = PASTA_RELATORIOS_PADRAO
PASTA_LOGS_PAINEL = RAIZ / "logs"
PASTA_LOGS_PAINEL.mkdir(exist_ok=True)
log_painel = logging.getLogger("noc.painel")
if not log_painel.handlers:
    _fh_painel = RotatingFileHandler(
        PASTA_LOGS_PAINEL / "painel.log", maxBytes=5_000_000, backupCount=5, encoding="utf-8"
    )
    _fh_painel.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    log_painel.addHandler(_fh_painel)
    log_painel.setLevel(os.getenv("LOG_LEVEL", "INFO").upper())
store = ChatStore()
filtros_alertas_store = GerenciadorFiltrosAlertas()
alertas_store = AlertStore()

app = FastAPI(
    title="FibraPlus NOC — Painel de Investigação",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)

if PASTA_ESTATICOS.exists():
    app.mount("/static", StaticFiles(directory=str(PASTA_ESTATICOS)), name="static")


# ---------------------------------------------------------------------------
# Schemas de requisição
# ---------------------------------------------------------------------------

class NovaConversaReq(BaseModel):
    titulo: str = Field(default="Nova verificação", max_length=100)
    modelo: str | None = Field(default=None, max_length=120)


class AtualizarConversaReq(BaseModel):
    titulo: str | None = Field(default=None, max_length=100)
    modelo: str | None = Field(default=None, max_length=120)


class NovaMensagemReq(BaseModel):
    conteudo: str = Field(..., min_length=1, max_length=32000)
    modelo: str | None = Field(default=None, max_length=120)


class GerarRelatorioReq(BaseModel):
    tipo: str = Field(default="noturno", pattern="^(noturno|diurno)$")
    data: str | None = Field(default=None, max_length=20)
    escopo: str = Field(default="infra", pattern="^(infra|todos|clientes)$")
    severidade_min: int = Field(default=2, ge=0, le=5)
    termo: str = Field(default="", max_length=120)


class SalvarFiltrosAlertasReq(BaseModel):
    config: dict[str, Any]
    versao_arquivo: str | None = Field(default=None, max_length=64)
    forcar: bool = False


class SimularFiltroReq(BaseModel):
    origem: str = Field(default="ZABBIX", pattern="^(ZABBIX|RAVI)$")
    equipamento: str = Field(..., min_length=1, max_length=200)
    problema: str = Field(..., min_length=1, max_length=500)
    severidade: int = Field(default=3, ge=-1, le=5)
    status: str = Field(default=PROBLEMA, pattern="^(PROBLEMA|RESOLVIDO)$")
    tags: dict[str, str] = Field(default_factory=dict)
    tem_incidente_aberto: bool = False
    config: dict[str, Any] | None = None


# ---------------------------------------------------------------------------
# Páginas e metadados
# ---------------------------------------------------------------------------

@app.get("/")
async def pagina_inicial():
    index_path = PASTA_ESTATICOS / "index.html"
    if not index_path.exists():
        raise HTTPException(status_code=404, detail="Interface do painel não encontrada.")
    return FileResponse(index_path)


@app.get("/favicon.ico", include_in_schema=False)
async def favicon():
    icon_path = PASTA_ESTATICOS / "favicon.svg"
    if not icon_path.exists():
        raise HTTPException(status_code=404, detail="Favicon não encontrado.")
    return FileResponse(icon_path, media_type="image/svg+xml")


@app.get("/api/health")
async def health() -> dict[str, Any]:
    return {"status": "ok", "servico": "painel_noc_local"}


@app.get("/api/config")
async def obter_config() -> dict[str, Any]:
    modelo_padrao = modelo_chat_padrao_ativo()
    modelos = list(obter_modelos_disponiveis().values())
    nv_ok = nvidia_configurada()
    topo_ok = carregar_topologia().disponivel
    return {
        "modelo_padrao": modelo_padrao,
        "modelos": modelos,
        "provedor_ativo": "nvidia" if (provedor_chat() == "nvidia" and nv_ok) else "gemini",
        "fallback_gemini": fallback_gemini_ativo(),
        "integracoes": {
            "zabbix": bool(os.getenv("ZABBIX_URL") and os.getenv("ZABBIX_TOKEN")),
            "ixc": bool(os.getenv("IXC_BASE_URL") and os.getenv("IXC_API_HASH")),
            "ravicor": bool(os.getenv("RAVICOR_URL") and os.getenv("RAVICOR_TOKEN")),
            "smartolt": smartolt_configurado(),
            "nvidia": nv_ok,
            "gemini": bool(os.getenv("GEMINI_CHAT_API_KEY") or os.getenv("GEMINI_API_KEY")),
            "topologia": topo_ok,
        },
    }


# ---------------------------------------------------------------------------
# Conversas (SQLite local)
# ---------------------------------------------------------------------------

@app.get("/api/conversas")
async def listar_conversas(busca: str = Query(default="", max_length=120)) -> dict[str, Any]:
    return {"conversas": store.listar_conversas(busca=busca)}


@app.post("/api/conversas", status_code=201)
async def criar_conversa(req: NovaConversaReq) -> dict[str, Any]:
    model_id, _ = resolver_modelo(req.modelo)
    return store.criar_conversa(titulo=req.titulo, modelo=model_id)


@app.get("/api/conversas/{conversa_id}")
async def obter_conversa(conversa_id: str) -> dict[str, Any]:
    conv = store.obter_conversa(conversa_id)
    if conv is None:
        raise HTTPException(status_code=404, detail="Conversa não encontrada.")
    for msg in conv.get("mensagens") or []:
        if msg.get("papel") == "assistant" and msg.get("tokens"):
            msg["custo_estimado"] = calcular_custo_tokens(msg.get("modelo", ""), msg["tokens"])
    return conv


@app.patch("/api/conversas/{conversa_id}")
async def atualizar_conversa(conversa_id: str, req: AtualizarConversaReq) -> dict[str, Any]:
    modelo_validado = resolver_modelo(req.modelo)[0] if req.modelo else None
    atualizou = store.atualizar_conversa(conversa_id, titulo=req.titulo, modelo=modelo_validado)
    if not atualizou:
        raise HTTPException(status_code=404, detail="Conversa não encontrada.")
    conv = store.obter_conversa(conversa_id)
    return conv or {"id": conversa_id}


@app.delete("/api/conversas/{conversa_id}")
async def excluir_conversa(conversa_id: str) -> dict[str, Any]:
    if not store.excluir_conversa(conversa_id):
        raise HTTPException(status_code=404, detail="Conversa não encontrada.")
    return {"ok": True, "id": conversa_id}


# ---------------------------------------------------------------------------
# Chat Investigativo com Streaming SSE (Hydrogen / Neon)
# ---------------------------------------------------------------------------

def _gerar_titulo_automatico(texto: str) -> str:
    limpo = " ".join(texto.split()).strip(" .?!;:")
    if len(limpo) <= 58:
        return limpo or "Verificação NOC"
    corte = limpo[:58].rsplit(" ", 1)[0]
    return (corte or limpo[:58]) + "…"


@app.post("/api/conversas/{conversa_id}/mensagens")
async def enviar_mensagem_chat(conversa_id: str, req: NovaMensagemReq):
    conv = store.obter_conversa(conversa_id)
    if conv is None:
        raise HTTPException(status_code=404, detail="Conversa não encontrada.")

    pergunta = req.conteudo.strip()
    if not pergunta:
        raise HTTPException(status_code=400, detail="A mensagem não pode estar vazia.")

    model_id, _ = resolver_modelo(req.modelo or conv.get("modelo"))
    historico_anterior = list(conv.get("mensagens") or [])

    # Salva a pergunta do analista imediatamente e renomeia se ainda estiver com título padrão
    store.salvar_mensagem(conversa_id, "user", pergunta, modelo=model_id)
    novo_titulo: str | None = None
    if not historico_anterior and conv.get("titulo") in {"Nova verificação", "Nova conversa"}:
        novo_titulo = _gerar_titulo_automatico(pergunta)
        store.atualizar_conversa(conversa_id, titulo=novo_titulo, modelo=model_id)

    loop = asyncio.get_running_loop()
    fila: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()

    def _executar_agente() -> None:
        try:
            for evento in investigar_streaming(
                pergunta,
                historico_mensagens=historico_anterior,
                modelo=model_id,
            ):
                if evento.get("tipo") == "concluido":
                    texto_final = str(evento.get("texto_completo") or "").strip()
                    if texto_final:
                        msg_salva = store.salvar_mensagem(
                            conversa_id,
                            "assistant",
                            texto_final,
                            modelo=str(evento.get("modelo") or model_id),
                            ferramentas=evento.get("ferramentas_usadas") or [],
                            tokens=evento.get("tokens") or {},
                        )
                        evento = {**evento, "mensagem_id": msg_salva["id"]}
                    if novo_titulo:
                        evento = {**evento, "novo_titulo": novo_titulo}
                loop.call_soon_threadsafe(fila.put_nowait, evento)
        except Exception as exc:  # noqa: BLE001
            log_painel.exception("Erro interno na thread do agente investigativo (%s)", type(exc).__name__)
            loop.call_soon_threadsafe(
                fila.put_nowait,
                {"tipo": "erro", "mensagem": f"Erro interno na investigação ({type(exc).__name__})."},
            )
        finally:
            loop.call_soon_threadsafe(fila.put_nowait, None)

    threading.Thread(target=_executar_agente, daemon=True).start()

    async def _stream_sse():
        if novo_titulo:
            yield f"data: {json.dumps({'tipo': 'titulo', 'titulo': novo_titulo}, ensure_ascii=False)}\n\n"
        while True:
            item = await fila.get()
            if item is None:
                break
            yield f"data: {json.dumps(item, ensure_ascii=False)}\n\n"
        yield "data: [DONE]\n\n"

    return StreamingResponse(
        _stream_sse(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


# ---------------------------------------------------------------------------
# Atalhos Rápidos (0 tokens de IA — consulta direta às ferramentas Python)
# ---------------------------------------------------------------------------

def _executar_rapido_json(nome_tool: str, args: dict[str, Any]) -> JSONResponse:
    ok, raw_json, _ = executar_ferramenta(nome_tool, args)
    try:
        dados = json.loads(raw_json)
    except ValueError:
        dados = {"ok": False, "erro": raw_json}
    return JSONResponse(dados, status_code=200 if ok else 502)


@app.get("/api/rapido/infra-ativa")
async def rapido_infra_ativa(
    escopo: str = Query(default="infra", pattern="^(infra|clientes|todos)$"),
    severidade_min: int = Query(default=2, ge=0, le=5),
    termo: str = Query(default="", max_length=80),
) -> JSONResponse:
    args: dict[str, Any] = {"escopo": escopo, "severidade_min": severidade_min, "limite": 60}
    if termo.strip():
        if "," in termo or ";" in termo:
            partes = [p.strip() for p in termo.replace(";", ",").split(",") if p.strip()]
            args["termos"] = partes
            args["qualquer_termo"] = True
        else:
            args["termos"] = termo.strip().split()
    return await asyncio.to_thread(_executar_rapido_json, "zabbix_problemas_ativos", args)


@app.get("/api/rapido/saude")
async def rapido_saude(testar_apis: bool = Query(default=True)) -> JSONResponse:
    return await asyncio.to_thread(
        _executar_rapido_json,
        "noc_saude_e_logs",
        {"ultimos_envios": 10, "testar_apis": testar_apis},
    )


@app.get("/api/rapido/ixc")
async def rapido_ixc(termo: str = Query(..., min_length=1, max_length=120)) -> JSONResponse:
    def _consultar() -> JSONResponse:
        ok, raw_unif, _ = executar_ferramenta(
            "noc_diagnosticar_cliente",
            {"termo": termo, "incluir_historico_onu": False, "incluir_bras": False},
        )
        dados_unif = json.loads(raw_unif) if raw_unif else {}
        diag = dict(dados_unif.get("ixc") or {})
        if not diag:
            diag = {
                "ok": bool(dados_unif.get("ok")),
                "termo_buscado": termo,
                "encontrado": bool(dados_unif.get("smartolt") or dados_unif.get("smartolt_candidatos")),
                "status_operacional": "NAO_ENCONTRADO",
                "resumo": dados_unif.get("conclusao_cruzada") or "Nenhum registro encontrado.",
                "logins": [],
                "fibra_onus": [],
                "contratos": [],
                "clientes": [],
                "chamados_abertos": [],
                "sessoes_radius": [],
                "avisos": dados_unif.get("avisos") or [],
            }
        else:
            diag["ok"] = True
            if dados_unif.get("avisos"):
                diag["avisos"] = list(diag.get("avisos") or []) + list(dados_unif["avisos"])

        # Fallback de radacct por IP se o usuário pesquisou um IP sem login encontrado
        if not diag.get("sessoes_radius") and "." in termo and termo.replace(".", "").isdigit():
            ok_rad, raw_rad, _ = executar_ferramenta(
                "ixc_historico_radius",
                {"ip": termo, "prefixo_ip": termo.endswith("."), "limite": 10},
            )
            if ok_rad:
                diag["sessoes_radius"] = json.loads(raw_rad).get("sessoes") or []

        diag["smartolt_onu"] = dados_unif.get("smartolt")
        diag["smartolt_ao_vivo"] = dados_unif.get("smartolt_ao_vivo")
        diag["contexto_cto_pon"] = dados_unif.get("contexto_cto_pon")
        diag["smartolt_candidatos"] = dados_unif.get("smartolt_candidatos") or []
        diag["smartolt_outage_pon"] = dados_unif.get("em_outage_pon")
        diag["veredito"] = dados_unif.get("veredito")
        return JSONResponse(diag, status_code=200 if (ok or diag.get("encontrado")) else 502)

    return await asyncio.to_thread(_consultar)


@app.get("/api/rapido/olt-pon")
async def rapido_olt_pon(host: str = Query(..., min_length=2, max_length=120)) -> JSONResponse:
    def _consultar_olt() -> JSONResponse:
        ok, raw_json, _ = executar_ferramenta("zabbix_resumo_olt_pon", {"host_olt": host})
        try:
            dados = json.loads(raw_json)
        except ValueError:
            dados = {"ok": False, "erro": raw_json}
        if ok and smartolt_configurado():
            try:
                dados["smartolt_olt"] = obter_resumo_smartolt_para_host(
                    str(dados.get("host") or host),
                    hostid=str(dados.get("hostid") or "") or None,
                )
            except Exception:  # noqa: BLE001
                dados["smartolt_olt"] = None
        return JSONResponse(dados, status_code=200 if ok else 502)

    return await asyncio.to_thread(_consultar_olt)


@app.get("/api/rapido/hosts")
async def rapido_hosts(busca: str = Query(default="OLT", max_length=80)) -> JSONResponse:
    return await asyncio.to_thread(
        _executar_rapido_json,
        "zabbix_buscar_hosts",
        {"busca": busca, "limite": 40},
    )


@app.get("/api/rapido/consumo")
async def rapido_consumo() -> dict[str, Any]:
    return await asyncio.to_thread(resumo_consumo, chat_db_path=store.caminho)


@app.get("/api/rapido/flow")
async def rapido_flow(
    modo: str = Query(default="resumo", pattern="^(resumo|anomalias|eventos|ao_vivo|top|bgp|exporters|saude)$"),
    termo: str = Query(default="", max_length=100),
    somente_ativos: bool = Query(default=False),
) -> JSONResponse:
    args: dict[str, Any] = {"modo": modo, "limite": 30}
    if termo.strip():
        args["termo"] = termo.strip()
    if modo in {"anomalias", "eventos"}:
        args["somente_ativos"] = True if (modo == "anomalias" and not termo.strip() and not somente_ativos) else somente_ativos
    return await asyncio.to_thread(_executar_rapido_json, "ravicor_flow", args)


@app.get("/api/rapido/ravicor-olts")
async def rapido_ravicor_olts(
    modo: str = Query(default="resumo", pattern="^(resumo|olt|onts_down|sinal_baixo)$"),
    olt: str = Query(default="", max_length=100),
) -> JSONResponse:
    args: dict[str, Any] = {"modo": modo, "limite": 40}
    if olt.strip():
        args["olt"] = olt.strip()
    return await asyncio.to_thread(_executar_rapido_json, "ravicor_olts", args)


@app.get("/api/rapido/ravicor-rede")
async def rapido_ravicor_rede(
    modo: str = Query(default="bras", pattern="^(bras|rbl|dns|alertas|servicos|sites_externos|historico_sensor)$"),
    termo: str = Query(default="", max_length=100),
    sensor_id: int | None = Query(default=None, ge=1),
    horas: int = Query(default=4, ge=1, le=24),
) -> JSONResponse:
    if modo == "bras":
        return await asyncio.to_thread(
            _executar_rapido_json,
            "ravicor_concentradoras",
            {"modo": "resumo"},
        )
    if modo == "rbl":
        t = termo.strip()
        args_rbl: dict[str, Any] = {"modo": "ipdocs_rbl", "limite": 45, "somente_rbl": True}
        if t and "." in t and t.replace(".", "").isdigit():
            args_rbl["ip"] = t
        elif t:
            args_rbl["termo"] = t
        return await asyncio.to_thread(_executar_rapido_json, "ravicor_infra_servicos", args_rbl)
    if modo == "historico_sensor":
        args_hist: dict[str, Any] = {"modo": "historico_sensor", "horas": horas}
        if sensor_id is not None:
            args_hist["sensor_id"] = sensor_id
        if termo.strip():
            args_hist["termo"] = termo.strip()
        return await asyncio.to_thread(_executar_rapido_json, "ravicor_infra_servicos", args_hist)
    args_infra: dict[str, Any] = {"modo": modo, "limite": 35}
    if termo.strip():
        args_infra["termo"] = termo.strip()
    return await asyncio.to_thread(_executar_rapido_json, "ravicor_infra_servicos", args_infra)


@app.get("/api/rapido/smartolt")
async def rapido_smartolt(
    modo: str = Query(
        default="resumo",
        pattern="^(resumo|outages|olt|sinal_baixo|offline|nao_configuradas|buscar|historico|tempo_real|cota)$",
    ),
    olt: str = Query(default="", max_length=100),
    termo: str = Query(default="", max_length=120),
    external_id: str = Query(default="", max_length=120),
    nivel: str = Query(default="critical", pattern="^(critical|warning|very_good)$"),
    pagina: int = Query(default=1, ge=1, le=200),
    incluir_completo: bool = Query(default=False),
) -> JSONResponse:
    if modo in {"buscar", "historico", "tempo_real"}:
        args_onu: dict[str, Any] = {"modo": modo, "limite": 30}
        if external_id.strip():
            args_onu["external_id"] = external_id.strip()
        if termo.strip():
            args_onu["termo"] = termo.strip()
        if olt.strip():
            args_onu["olt"] = olt.strip()
        if modo == "tempo_real" and incluir_completo:
            args_onu["incluir_completo"] = True
        return await asyncio.to_thread(_executar_rapido_json, "smartolt_onu", args_onu)

    args_olt: dict[str, Any] = {"modo": modo, "limite": 40, "pagina": pagina}
    if olt.strip():
        args_olt["olt"] = olt.strip()
    elif termo.strip():
        args_olt["olt"] = termo.strip()
    if modo == "sinal_baixo":
        args_olt["nivel"] = nivel
    return await asyncio.to_thread(_executar_rapido_json, "smartolt_olts", args_olt)


# ---------------------------------------------------------------------------
# Relatórios de Plantão (0 tokens de IA — Zabbix histórico + .md / PDF)
# ---------------------------------------------------------------------------

@app.get("/api/relatorios")
async def api_listar_relatorios(limite: int = Query(default=60, ge=1, le=200)) -> dict[str, Any]:
    itens = await asyncio.to_thread(listar_relatorios, PASTA_RELATORIOS, limite)
    agora = datetime.now(FUSO)
    return {
        "ok": True,
        "hoje_iso": agora.strftime("%Y-%m-%d"),
        "tipo_sugerido": "noturno" if agora.hour < 14 else "diurno",
        "relatorios": itens,
    }


@app.post("/api/relatorios/gerar", status_code=201)
async def api_gerar_relatorio(req: GerarRelatorioReq) -> dict[str, Any]:
    termos = [p for p in req.termo.strip().split() if p] if req.termo.strip() else []
    try:
        return await asyncio.to_thread(
            gerar_relatorio_plantao,
            tipo=req.tipo,
            data_ref=req.data,
            escopo=req.escopo,
            severidade_min=req.severidade_min,
            termos=termos,
            pasta=PASTA_RELATORIOS,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    except Exception as exc:  # noqa: BLE001
        raise HTTPException(
            status_code=502,
            detail=f"Falha ao gerar relatório no Zabbix ({type(exc).__name__}): {str(exc)[:180]}",
        ) from None


@app.get("/api/relatorios/{arquivo}")
async def api_ler_relatorio(arquivo: str) -> dict[str, Any]:
    try:
        return await asyncio.to_thread(ler_relatorio, arquivo, PASTA_RELATORIOS)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="Relatório não encontrado.") from None


@app.get("/api/relatorios/{arquivo}/download")
async def api_baixar_relatorio(arquivo: str) -> Response:
    try:
        dados = await asyncio.to_thread(ler_relatorio, arquivo, PASTA_RELATORIOS)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="Relatório não encontrado.") from None
    return Response(
        content=dados["conteudo_md"].encode("utf-8"),
        media_type="text/markdown; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{dados["arquivo"]}"'},
    )


@app.get("/api/relatorios/{arquivo}/imprimir")
async def api_imprimir_relatorio(
    arquivo: str,
    auto: bool = Query(default=False),
) -> HTMLResponse:
    try:
        dados = await asyncio.to_thread(ler_relatorio, arquivo, PASTA_RELATORIOS)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="Relatório não encontrado.") from None
    html_doc = renderizar_html_impressao(dados, auto_print=auto)
    return HTMLResponse(content=html_doc)


@app.delete("/api/relatorios/{arquivo}")
async def api_excluir_relatorio(arquivo: str) -> dict[str, Any]:
    try:
        apagou = await asyncio.to_thread(excluir_relatorio, arquivo, PASTA_RELATORIOS)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    if not apagou:
        raise HTTPException(status_code=404, detail="Relatório não encontrado.")
    return {"ok": True, "arquivo": arquivo}


# ---------------------------------------------------------------------------
# Filtros Dinâmicos do Telegram (config/filtros_alertas.json) & Histórico #ALT
# ---------------------------------------------------------------------------

def _formatar_erros_pydantic(exc: ValidationError) -> list[str]:
    saidas: list[str] = []
    for err in exc.errors()[:10]:
        local = ".".join(str(p) for p in err.get("loc") or ())
        msg = str(err.get("msg") or "valor inválido").removeprefix("Value error, ")
        saidas.append(f"{local}: {msg}" if local else msg)
    return saidas


@app.get("/api/filtros-alertas")
async def api_obter_filtros_alertas() -> dict[str, Any]:
    return await asyncio.to_thread(filtros_alertas_store.estado_completo, criar_se_ausente=True)


@app.put("/api/filtros-alertas")
async def api_salvar_filtros_alertas(req: SalvarFiltrosAlertasReq) -> JSONResponse:
    try:
        estado = await asyncio.to_thread(
            filtros_alertas_store.salvar,
            req.config,
            versao_esperada=req.versao_arquivo,
            forcar=req.forcar,
        )
        return JSONResponse(estado, status_code=200)
    except ValidationError as exc:
        erros = _formatar_erros_pydantic(exc)
        return JSONResponse(
            {"ok": False, "detail": erros[0] if erros else "Configuração inválida.", "erros": erros},
            status_code=422,
        )
    except ValueError as exc:
        return JSONResponse({"ok": False, "detail": str(exc), "erros": [str(exc)]}, status_code=422)
    except ConflitoVersaoFiltros as exc:
        return JSONResponse(
            {"ok": False, "conflito": True, "detail": str(exc), "estado_atual": exc.estado_atual},
            status_code=409,
        )


@app.post("/api/filtros-alertas/reset")
async def api_resetar_filtros_alertas() -> dict[str, Any]:
    return await asyncio.to_thread(filtros_alertas_store.restaurar_padrao)


@app.post("/api/filtros-alertas/simular")
async def api_simular_filtro_alerta(req: SimularFiltroReq) -> JSONResponse:
    try:
        cfg = (
            ConfigFiltrosAlertas.model_validate(req.config)
            if req.config is not None
            else await asyncio.to_thread(filtros_alertas_store.obter, criar_se_ausente=True)
        )
    except ValidationError as exc:
        erros = _formatar_erros_pydantic(exc)
        return JSONResponse(
            {"ok": False, "detail": erros[0] if erros else "Configuração inválida.", "erros": erros},
            status_code=422,
        )

    alerta = Alerta(
        status=RESOLVIDO if req.status == RESOLVIDO else PROBLEMA,
        equipamento=req.equipamento.strip(),
        problema=req.problema.strip(),
        severidade=req.severidade,
        tags={str(k).strip().lower(): str(v).strip() for k, v in (req.tags or {}).items() if str(k).strip()},
        origem=req.origem,
    )
    res = avaliar_alerta(alerta, cfg, tem_incidente_aberto=req.tem_incidente_aberto)
    return JSONResponse(
        {
            "ok": True,
            "permitido": res.permitido,
            "motivo": res.motivo,
            "categoria": res.categoria,
            "classificacao": res.classificacao,
            "apenas_enriquecimento_cliente": res.apenas_enriquecimento_cliente,
        },
        status_code=200,
    )


@app.get("/api/alertas-historico")
async def api_alertas_historico(
    limite: int = Query(default=60, ge=1, le=200),
    status: str | None = Query(default=None, pattern="^(ATIVO|OSCILANDO|RESOLVIDO)$"),
    busca: str = Query(default="", max_length=120),
) -> dict[str, Any]:
    contadores = await asyncio.to_thread(alertas_store.resumo_contadores)
    itens = await asyncio.to_thread(
        alertas_store.listar_recentes, limite=limite, status=status, busca=busca
    )
    return {"ok": True, "contadores": contadores, "alertas": itens}


@app.get("/api/alertas-feed")
async def api_alertas_feed(
    limite: int = Query(default=40, ge=1, le=150),
    desde_id: int = Query(default=0, ge=0),
    origem: str = Query(default="", max_length=20),
    classificacao: str = Query(default="", max_length=20),
    busca: str = Query(default="", max_length=120),
    incluir_testes: bool = Query(default=True),
) -> dict[str, Any]:
    contadores = await asyncio.to_thread(alertas_store.resumo_contadores)
    itens = await asyncio.to_thread(
        alertas_store.listar_feed_envios,
        limite=limite,
        desde_id=desde_id,
        origem=origem,
        classificacao=classificacao,
        busca=busca,
        incluir_testes=incluir_testes,
    )
    ultimo_id = max((int(it["id"]) for it in itens), default=desde_id)
    return {
        "ok": True,
        "contadores": contadores,
        "ultimo_id": ultimo_id,
        "itens": itens,
    }


if __name__ == "__main__":
    import uvicorn

    host = os.getenv("NOC_PAINEL_HOST", "127.0.0.1").strip() or "127.0.0.1"
    porta = int(os.getenv("NOC_PAINEL_PORT", "8090"))
    uvicorn.run("server.painel:app", host=host, port=porta, reload=False)
