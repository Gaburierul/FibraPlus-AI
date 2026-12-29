"""
Painel Web de Investigação de Incidentes — AI NOC.

Roda em processo e porta separados (padrão 127.0.0.1:8090) do servidor de
webhook (porta 8089), garantindo isolamento entre a interface operacional e os
endpoints de recepção de alertas.

Execução:
    uvicorn server.painel:app --host 127.0.0.1 --port 8090
"""
from __future__ import annotations

import asyncio
import html
import inspect
import json
import logging
import os
import re
import sys
from datetime import datetime
from logging.handlers import RotatingFileHandler
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, File, HTTPException, Query, Request, UploadFile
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
from noc.anexos import (  # noqa: E402
    MAX_ANEXOS_POR_CONVERSA,
    MAX_ANEXOS_POR_MENSAGEM,
    MAX_BYTES_ANEXO,
    PASTA_ANEXOS_PADRAO,
    TTL_ORFAO_SEGUNDOS,
    AnexoErro,
    ler_bytes_anexo,
    limite_disco_anexos_bytes,
    processar_e_salvar_anexo,
    remover_arquivo_anexo,
    remover_pasta_conversa,
    resumo_config_anexos,
    validar_id_seguro,
)
from noc.branding import info_marca_publica, monograma_marca, nome_marca  # noqa: E402
from noc.llm_provider import (  # noqa: E402
    fallback_gemini_ativo,
    nvidia_configurada,
    provedor_chat,
)
from noc.topologia import carregar_topologia  # noqa: E402
from noc.alert_store import AlertStore  # noqa: E402
from noc.auditoria import AuditStore  # noqa: E402
from noc.auth import (  # noqa: E402
    COOKIE_SESSAO,
    LimitadorLogin,
    SessaoUsuario,
    UserStore,
    auth_habilitada,
    cookie_secure_ativo,
    criar_token_sessao,
    eh_modelo_pago,
    permissoes_para_papel,
    ttl_sessao_segundos,
    validar_token_sessao,
)
from noc.chat_jobs import (  # noqa: E402
    ExecucaoJaAtivaError,
    GerenciadorExecucoesChat,
    LimiteExecucoesError,
)
from noc.chat_store import ChatStore, classificar_categoria_automatica  # noqa: E402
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
PASTA_ANEXOS = PASTA_ANEXOS_PADRAO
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
chat_jobs = GerenciadorExecucoesChat()
filtros_alertas_store = GerenciadorFiltrosAlertas()
alertas_store = AlertStore()
user_store = UserStore()
audit_store = AuditStore()
login_limiter = LimitadorLogin(max_falhas=10, janela_s=300)

app = FastAPI(
    title=f"{nome_marca()} — Painel de Investigação",
    docs_url=None,
    redoc_url=None,
    openapi_url=None,
)

_METODOS_MUTACAO = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_CSP_PAINEL = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "frame-ancestors 'none'; "
    "base-uri 'self'; "
    "form-action 'self'"
)


def _origem_mesmo_host(url_origem: str, host_esperado: str) -> bool:
    if not url_origem or url_origem.lower() == "null" or not host_esperado:
        return False
    partes = urlsplit(url_origem)
    if partes.scheme not in {"http", "https"} or not partes.netloc:
        return False
    return partes.netloc.lower() == host_esperado.lower()


@app.middleware("http")
async def _seguranca_http_e_csrf(request: Request, call_next):
    # 1. Proteção CSRF (Origin / Referer / Sec-Fetch-Site) para mutações autenticadas por cookie
    if request.method in _METODOS_MUTACAO:
        sec_fetch = (request.headers.get("sec-fetch-site") or "").strip().lower()
        if sec_fetch == "cross-site":
            return JSONResponse(
                {"detail": "Requisição cross-site bloqueada por política de segurança (CSRF)."},
                status_code=403,
            )
        host_req = (request.headers.get("host") or "").split(",")[0].strip()
        origin = (request.headers.get("origin") or "").strip()
        referer = (request.headers.get("referer") or "").strip()
        if origin:
            if not _origem_mesmo_host(origin, host_req):
                return JSONResponse(
                    {"detail": "Origem inválida para esta operação (CSRF)."},
                    status_code=403,
                )
        elif referer and not _origem_mesmo_host(referer, host_req):
            return JSONResponse(
                {"detail": "Referer inválido para esta operação (CSRF)."},
                status_code=403,
            )

    resp = await call_next(request)

    # 2. Headers HTTP de defesa em profundidade
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("Referrer-Policy", "no-referrer")
    resp.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=()")
    resp.headers.setdefault("Content-Security-Policy", _CSP_PAINEL)
    if request.url.path.startswith("/api/") and "text/event-stream" not in (resp.headers.get("content-type") or ""):
        resp.headers.setdefault("Cache-Control", "no-store")
    return resp


if PASTA_ESTATICOS.exists():
    app.mount("/static", StaticFiles(directory=str(PASTA_ESTATICOS)), name="static")


# ---------------------------------------------------------------------------
# Schemas de requisição
# ---------------------------------------------------------------------------

class LoginReq(BaseModel):
    usuario: str = Field(..., min_length=1, max_length=64)
    senha: str = Field(..., min_length=1, max_length=128)


class AlterarSenhaReq(BaseModel):
    senha_atual: str = Field(..., min_length=1, max_length=128)
    nova_senha: str = Field(..., min_length=8, max_length=128)


class CriarUsuarioReq(BaseModel):
    usuario: str = Field(..., min_length=3, max_length=32)
    nome_exibicao: str = Field(default="", max_length=60)
    senha: str = Field(..., min_length=8, max_length=128)
    papel: str = Field(default="user", pattern="^(admin|user)$")


class AtualizarUsuarioReq(BaseModel):
    usuario: str | None = Field(default=None, min_length=3, max_length=32)
    nome_exibicao: str | None = Field(default=None, max_length=60)
    papel: str | None = Field(default=None, pattern="^(admin|user)$")
    ativo: bool | None = None
    nova_senha: str | None = Field(default=None, max_length=128)


class NovaPastaReq(BaseModel):
    nome: str = Field(..., min_length=1, max_length=50)
    cor: str = Field(default="", max_length=20)


class AtualizarPastaReq(BaseModel):
    nome: str | None = Field(default=None, min_length=1, max_length=50)
    cor: str | None = Field(default=None, max_length=20)


class NovaConversaReq(BaseModel):
    titulo: str = Field(default="Nova verificação", max_length=100)
    modelo: str | None = Field(default=None, max_length=120)
    categoria: str = Field(default="", max_length=32)
    pasta_id: str | None = Field(default=None, max_length=64)


class AtualizarConversaReq(BaseModel):
    titulo: str | None = Field(default=None, max_length=100)
    modelo: str | None = Field(default=None, max_length=120)
    fixada: bool | None = None
    categoria: str | None = Field(default=None, max_length=32)
    pasta_id: str | None = Field(default=None, max_length=64)


class NovaMensagemReq(BaseModel):
    conteudo: str = Field(default="", max_length=32000)
    modelo: str | None = Field(default=None, max_length=120)
    anexo_ids: list[str] = Field(default_factory=list, max_length=MAX_ANEXOS_POR_MENSAGEM)


class RegenerarMensagemReq(BaseModel):
    conteudo: str | None = Field(default=None, max_length=32000)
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
# Autenticação & Controle de Acesso (RBAC validado no backend)
# ---------------------------------------------------------------------------

def _ip_cliente(request: Request) -> str:
    return (request.client.host if request.client else "") or "local"


def _obter_sessao_opcional(request: Request) -> SessaoUsuario | None:
    if not auth_habilitada():
        return SessaoUsuario(usuario="admin", papel="admin", nome_exibicao="Administrador NOC")
    sessao_tok = validar_token_sessao(request.cookies.get(COOKIE_SESSAO))
    if sessao_tok is None:
        return None
    return user_store.validar_sessao_ativa(sessao_tok)


def exigir_autenticado(request: Request) -> SessaoUsuario:
    sessao = _obter_sessao_opcional(request)
    if sessao is None:
        raise HTTPException(
            status_code=401,
            detail="Sessão ausente ou expirada. Faça login para continuar.",
        )
    return sessao


DEP_AUTENTICADO = Depends(exigir_autenticado)


def exigir_admin(sessao: SessaoUsuario = DEP_AUTENTICADO) -> SessaoUsuario:
    if not sessao.eh_admin:
        raise HTTPException(
            status_code=403,
            detail="Acesso restrito ao perfil administrador.",
        )
    return sessao


DEP_ADMIN = Depends(exigir_admin)


def _verificar_dono_conversa(conv: dict[str, Any] | None, sessao: SessaoUsuario) -> dict[str, Any]:
    if conv is None:
        raise HTTPException(status_code=404, detail="Conversa não encontrada.")
    dono = str(conv.get("dono") or "admin")
    if not sessao.eh_admin and dono != sessao.usuario:
        raise HTTPException(
            status_code=403,
            detail="Acesso negado: esta conversa pertence a outro usuário.",
        )
    return conv


def _resolver_modelo_com_rbac(modelo_solicitado: str | None, sessao: SessaoUsuario) -> tuple[str, str]:
    if not sessao.eh_admin and eh_modelo_pago(modelo_solicitado):
        raise HTTPException(
            status_code=403,
            detail="Os modelos Gemini Helium e Neon são exclusivos do perfil administrador.",
        )
    try:
        return resolver_modelo(modelo_solicitado, papel=sessao.papel)
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from None


@app.get("/api/auth/me")
async def auth_me(request: Request) -> dict[str, Any]:
    habilitada = auth_habilitada()
    sessao = _obter_sessao_opcional(request)
    marca = info_marca_publica()
    if sessao is None:
        return {
            "auth_habilitada": habilitada,
            "autenticado": False,
            "usuario": None,
            "nome_exibicao": None,
            "papel": None,
            "permissoes": {},
            "marca": marca,
        }
    return {
        "auth_habilitada": habilitada,
        "autenticado": True,
        "usuario": sessao.usuario,
        "nome_exibicao": sessao.nome_exibicao or sessao.usuario,
        "papel": sessao.papel,
        "permissoes": permissoes_para_papel(sessao.papel),
        "marca": marca,
    }


def _emitir_cookie_sessao(resp: JSONResponse, sessao: SessaoUsuario) -> JSONResponse:
    token = criar_token_sessao(sessao.usuario, sessao.papel, token_versao=sessao.token_versao)
    resp.set_cookie(
        key=COOKIE_SESSAO,
        value=token,
        max_age=ttl_sessao_segundos(),
        httponly=True,
        samesite="lax",
        secure=cookie_secure_ativo(),
        path="/",
    )
    return resp


@app.post("/api/auth/login")
async def auth_login(req: LoginReq, request: Request) -> JSONResponse:
    ip = _ip_cliente(request)
    if login_limiter.bloqueado(ip):
        raise HTTPException(
            status_code=429,
            detail="Muitas tentativas de login sem sucesso. Aguarde alguns minutos e tente novamente.",
        )
    sessao = await asyncio.to_thread(user_store.autenticar, req.usuario, req.senha)
    if sessao is None:
        login_limiter.registrar_falha(ip)
        log_painel.warning("Falha de login no painel | usuario=%s | ip=%s", req.usuario.strip()[:32], ip)
        audit_store.registrar(
            "login_falha",
            usuario=req.usuario.strip()[:32] or "desconhecido",
            detalhe="Credenciais inválidas ou conta inativa",
            ip=ip,
            sucesso=False,
        )
        raise HTTPException(status_code=401, detail="Usuário ou senha inválidos.")

    login_limiter.limpar(ip)
    log_painel.info("Login realizado no painel | usuario=%s | papel=%s | ip=%s", sessao.usuario, sessao.papel, ip)
    audit_store.registrar(
        "login_ok",
        usuario=sessao.usuario,
        papel=sessao.papel,
        detalhe="Sessão iniciada",
        ip=ip,
        sucesso=True,
    )
    resp = JSONResponse(
        {
            "ok": True,
            "autenticado": True,
            "usuario": sessao.usuario,
            "nome_exibicao": sessao.nome_exibicao or sessao.usuario,
            "papel": sessao.papel,
            "permissoes": permissoes_para_papel(sessao.papel),
        }
    )
    return _emitir_cookie_sessao(resp, sessao)


@app.post("/api/auth/logout")
async def auth_logout(request: Request) -> JSONResponse:
    sessao = _obter_sessao_opcional(request)
    if sessao is not None:
        audit_store.registrar(
            "logout",
            usuario=sessao.usuario,
            papel=sessao.papel,
            detalhe="Sessão encerrada",
            ip=_ip_cliente(request),
        )
    resp = JSONResponse({"ok": True, "autenticado": False})
    resp.delete_cookie(
        key=COOKIE_SESSAO,
        path="/",
        httponly=True,
        samesite="lax",
        secure=cookie_secure_ativo(),
    )
    return resp


@app.post("/api/auth/alterar-senha")
async def auth_alterar_senha(
    req: AlterarSenhaReq,
    request: Request,
    sessao: SessaoUsuario = DEP_AUTENTICADO,
) -> JSONResponse:
    try:
        nova_sessao = await asyncio.to_thread(
            user_store.alterar_propria_senha,
            sessao.usuario,
            req.senha_atual,
            req.nova_senha,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    log_painel.info("Senha alterada pelo próprio usuário | usuario=%s", sessao.usuario)
    audit_store.registrar(
        "senha_alterada",
        usuario=sessao.usuario,
        papel=sessao.papel,
        alvo=sessao.usuario,
        detalhe="Própria senha atualizada",
        ip=_ip_cliente(request),
    )
    resp = JSONResponse({"ok": True, "mensagem": "Senha atualizada com sucesso."})
    return _emitir_cookie_sessao(resp, nova_sessao)


# ---------------------------------------------------------------------------
# Gestão de Usuários (Exclusivo Administrador — SQLite + PBKDF2-SHA256)
# ---------------------------------------------------------------------------

@app.get("/api/usuarios")
async def api_listar_usuarios(sessao: SessaoUsuario = DEP_ADMIN) -> dict[str, Any]:
    usuarios = await asyncio.to_thread(user_store.listar_usuarios)
    return {"ok": True, "usuario_atual": sessao.usuario, "usuarios": usuarios}


@app.post("/api/usuarios", status_code=201)
async def api_criar_usuario(
    req: CriarUsuarioReq,
    request: Request,
    sessao: SessaoUsuario = DEP_ADMIN,
) -> dict[str, Any]:
    try:
        criado = await asyncio.to_thread(
            user_store.criar_usuario,
            req.usuario,
            req.senha,
            papel=req.papel,
            nome_exibicao=req.nome_exibicao,
        )
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    log_painel.info("Usuário criado | por=%s | novo=%s | papel=%s", sessao.usuario, criado["usuario"], criado["papel"])
    audit_store.registrar(
        "usuario_criado",
        usuario=sessao.usuario,
        papel=sessao.papel,
        alvo=criado["usuario"],
        detalhe=f"Perfil: {criado['papel']}",
        ip=_ip_cliente(request),
    )
    return {"ok": True, "usuario": criado}


@app.patch("/api/usuarios/{usuario_id}")
async def api_atualizar_usuario(
    usuario_id: int,
    req: AtualizarUsuarioReq,
    request: Request,
    sessao: SessaoUsuario = DEP_ADMIN,
) -> JSONResponse:
    alvo_antes = await asyncio.to_thread(user_store.obter_usuario_por_id, usuario_id)
    login_anterior = str(alvo_antes["usuario"]) if alvo_antes else None
    try:
        atualizado = await asyncio.to_thread(
            user_store.atualizar_usuario,
            usuario_id,
            usuario=req.usuario,
            nome_exibicao=req.nome_exibicao,
            papel=req.papel,
            ativo=req.ativo,
            nova_senha=req.nova_senha,
            ator_usuario=sessao.usuario,
        )
    except KeyError:
        raise HTTPException(status_code=404, detail="Usuário não encontrado.") from None
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None

    login_novo = str(atualizado["usuario"])
    renomeou_login = bool(login_anterior and login_anterior != login_novo)
    if renomeou_login and login_anterior:
        await asyncio.to_thread(store.transferir_dono, login_anterior, login_novo)

    log_painel.info(
        "Usuário atualizado | por=%s | alvo=%s | papel=%s | ativo=%s | senha_redefinida=%s | login_alterado=%s",
        sessao.usuario, login_novo, atualizado["papel"], atualizado["ativo"], bool(req.nova_senha), renomeou_login,
    )
    campos_alt = []
    if renomeou_login:
        campos_alt.append(f"login={login_anterior}->{login_novo}")
    if req.papel is not None:
        campos_alt.append(f"papel={atualizado['papel']}")
    if req.ativo is not None:
        campos_alt.append(f"ativo={atualizado['ativo']}")
    if req.nova_senha:
        campos_alt.append("senha_redefinida")
    if req.nome_exibicao is not None:
        campos_alt.append("nome_atualizado")
    audit_store.registrar(
        "usuario_atualizado",
        usuario=sessao.usuario,
        papel=sessao.papel,
        alvo=login_novo,
        detalhe=", ".join(campos_alt) or "dados atualizados",
        ip=_ip_cliente(request),
    )

    editou_propria = bool(login_anterior and login_anterior == sessao.usuario)
    resp = JSONResponse(
        {
            "ok": True,
            "usuario": atualizado,
            "sessao_atualizada": editou_propria,
            "usuario_atual": login_novo if editou_propria else sessao.usuario,
        }
    )
    if editou_propria:
        nova_sessao = await asyncio.to_thread(user_store.obter_sessao_por_id, usuario_id)
        if nova_sessao is not None:
            _emitir_cookie_sessao(resp, nova_sessao)
    return resp


@app.delete("/api/usuarios/{usuario_id}")
async def api_excluir_usuario(
    usuario_id: int,
    request: Request,
    sessao: SessaoUsuario = DEP_ADMIN,
) -> dict[str, Any]:
    alvo_antes = await asyncio.to_thread(user_store.obter_usuario_por_id, usuario_id)
    login_excluido = str(alvo_antes["usuario"]) if alvo_antes else ""
    try:
        removido = await asyncio.to_thread(user_store.excluir_usuario, usuario_id, ator_usuario=sessao.usuario)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from None
    if not removido:
        raise HTTPException(status_code=404, detail="Usuário não encontrado.")
    if login_excluido:
        # Isola dados residuais em namespace inválido para login, evitando vazamento se o login for reutilizado no futuro.
        await asyncio.to_thread(store.transferir_dono, login_excluido, f"excluido#{usuario_id}:{login_excluido}")
    log_painel.info("Usuário excluído | por=%s | alvo=%s | alvo_id=%s", sessao.usuario, login_excluido or f"id:{usuario_id}", usuario_id)
    audit_store.registrar(
        "usuario_atualizado",
        usuario=sessao.usuario,
        papel=sessao.papel,
        alvo=login_excluido or f"id:{usuario_id}",
        detalhe=f"conta removida (id={usuario_id})",
        ip=_ip_cliente(request),
    )
    return {"ok": True, "id": usuario_id}


@app.get("/api/admin/auditoria")
async def api_listar_auditoria(
    acao: str = Query(default="", max_length=48),
    usuario: str = Query(default="", max_length=64),
    termo: str = Query(default="", max_length=120),
    somente_falhas: bool = Query(default=False),
    limite: int = Query(default=120, ge=1, le=500),
    _: SessaoUsuario = DEP_ADMIN,
) -> dict[str, Any]:
    """Consulta a trilha de auditoria administrativa e de segurança (exclusivo Admin)."""
    return await asyncio.to_thread(
        audit_store.listar,
        acao=acao,
        usuario=usuario,
        termo=termo,
        somente_falhas=somente_falhas,
        limite=limite,
    )


# ---------------------------------------------------------------------------
# Páginas e metadados
# ---------------------------------------------------------------------------

@app.get("/")
async def pagina_inicial():
    index_path = PASTA_ESTATICOS / "index.html"
    if not index_path.exists():
        raise HTTPException(status_code=404, detail="Interface do painel não encontrada.")
    return FileResponse(index_path)


def _gerar_favicon_svg() -> str:
    sigla = html.escape(monograma_marca())
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
        '<rect width="32" height="32" rx="8" fill="#0a1428"/>'
        '<text x="14.5" y="21.5" text-anchor="middle" fill="#ffffff" '
        'font-family="Inter,Segoe UI,Arial,sans-serif" font-size="14" font-weight="800" '
        f'letter-spacing="-0.6">{sigla}</text>'
        '<circle cx="25.8" cy="22.4" r="2.6" fill="#06bcf9"/>'
        "</svg>"
    )


@app.get("/favicon.ico", include_in_schema=False)
@app.get("/api/brand/favicon.svg", include_in_schema=False)
async def favicon() -> Response:
    return Response(
        content=_gerar_favicon_svg(),
        media_type="image/svg+xml",
        headers={"Cache-Control": "no-cache, max-age=0, must-revalidate"},
    )


@app.get("/api/health")
async def health() -> dict[str, Any]:
    return {"status": "ok", "servico": "painel_noc_local"}


@app.get("/api/config")
async def obter_config(sessao: SessaoUsuario = DEP_AUTENTICADO) -> dict[str, Any]:
    modelo_padrao = modelo_chat_padrao_ativo(papel=sessao.papel)
    modelos = list(obter_modelos_disponiveis(papel=sessao.papel).values())
    nv_ok = nvidia_configurada()
    integracoes: dict[str, bool] = {
        "zabbix": bool(os.getenv("ZABBIX_URL") and os.getenv("ZABBIX_TOKEN")),
        "ixc": bool(os.getenv("IXC_BASE_URL") and os.getenv("IXC_API_HASH")),
        "ravicor": bool(os.getenv("RAVICOR_URL") and os.getenv("RAVICOR_TOKEN")),
        "smartolt": smartolt_configurado(),
        "nvidia": nv_ok,
    }
    if sessao.eh_admin:
        integracoes["gemini"] = bool(os.getenv("GEMINI_CHAT_API_KEY") or os.getenv("GEMINI_API_KEY"))
        integracoes["topologia"] = carregar_topologia().disponivel
    return {
        "auth_habilitada": auth_habilitada(),
        "usuario": sessao.usuario,
        "papel": sessao.papel,
        "permissoes": permissoes_para_papel(sessao.papel),
        "marca": info_marca_publica(),
        "modelo_padrao": modelo_padrao,
        "modelos": modelos,
        "provedor_ativo": "nvidia" if (not sessao.eh_admin or (provedor_chat() == "nvidia" and nv_ok)) else "gemini",
        "fallback_gemini": fallback_gemini_ativo() if sessao.eh_admin else False,
        "integracoes": integracoes,
        "anexos": resumo_config_anexos(),
    }


# ---------------------------------------------------------------------------
# Pastas Personalizadas (SQLite local — isoladas por usuário)
# ---------------------------------------------------------------------------

def _verificar_dono_pasta(pasta: dict[str, Any] | None, sessao: SessaoUsuario) -> dict[str, Any]:
    if pasta is None:
        raise HTTPException(status_code=404, detail="Pasta não encontrada.")
    if not sessao.eh_admin and (pasta.get("dono") or "admin") != sessao.usuario:
        raise HTTPException(status_code=403, detail="Acesso negado a esta pasta.")
    return pasta


def _validar_pasta_destino(pasta_id: str | None, sessao: SessaoUsuario) -> str | None:
    limpo = (pasta_id or "").strip()
    if not limpo:
        return None
    pasta = store.obter_pasta(limpo)
    _verificar_dono_pasta(pasta, sessao)
    return limpo


@app.get("/api/pastas")
async def listar_pastas(
    sessao: SessaoUsuario = DEP_AUTENTICADO,
) -> dict[str, Any]:
    filtro_dono = None if sessao.eh_admin else sessao.usuario
    return {"pastas": store.listar_pastas(dono=filtro_dono)}


@app.post("/api/pastas", status_code=201)
async def criar_pasta(
    req: NovaPastaReq,
    sessao: SessaoUsuario = DEP_AUTENTICADO,
) -> dict[str, Any]:
    try:
        pasta = store.criar_pasta(req.nome, dono=sessao.usuario, cor=req.cor)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    return {"pasta": pasta}


@app.patch("/api/pastas/{pasta_id}")
async def atualizar_pasta(
    pasta_id: str,
    req: AtualizarPastaReq,
    sessao: SessaoUsuario = DEP_AUTENTICADO,
) -> dict[str, Any]:
    _verificar_dono_pasta(store.obter_pasta(pasta_id), sessao)
    try:
        atualizada = store.atualizar_pasta(pasta_id, nome=req.nome, cor=req.cor)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    if atualizada is None:
        raise HTTPException(status_code=404, detail="Pasta não encontrada.")
    return {"pasta": atualizada}


@app.delete("/api/pastas/{pasta_id}")
async def excluir_pasta(
    pasta_id: str,
    sessao: SessaoUsuario = DEP_AUTENTICADO,
) -> dict[str, Any]:
    _verificar_dono_pasta(store.obter_pasta(pasta_id), sessao)
    if not store.excluir_pasta(pasta_id):
        raise HTTPException(status_code=404, detail="Pasta não encontrada.")
    return {"ok": True, "id": pasta_id}


# ---------------------------------------------------------------------------
# Conversas (SQLite local — isoladas por usuário)
# ---------------------------------------------------------------------------

@app.get("/api/conversas")
async def listar_conversas(
    busca: str = Query(default="", max_length=120),
    categoria: str = Query(default="", max_length=32),
    somente_fixadas: bool = Query(default=False),
    pasta_id: str = Query(default="", max_length=64),
    sessao: SessaoUsuario = DEP_AUTENTICADO,
) -> dict[str, Any]:
    filtro_dono = None if sessao.eh_admin else sessao.usuario
    em_andamento = chat_jobs.listar_ids_em_andamento()
    conversas = store.listar_conversas(
        busca=busca,
        dono=filtro_dono,
        categoria=categoria,
        somente_fixadas=somente_fixadas,
        pasta_id=pasta_id,
    )
    for c in conversas:
        c["em_andamento"] = c.get("id") in em_andamento
    return {"conversas": conversas}


@app.post("/api/conversas", status_code=201)
async def criar_conversa(
    req: NovaConversaReq,
    sessao: SessaoUsuario = DEP_AUTENTICADO,
) -> dict[str, Any]:
    model_id, _ = _resolver_modelo_com_rbac(req.modelo, sessao)
    pid = _validar_pasta_destino(req.pasta_id, sessao)
    return store.criar_conversa(
        titulo=req.titulo,
        modelo=model_id,
        dono=sessao.usuario,
        categoria=req.categoria,
        pasta_id=pid,
    )


@app.get("/api/conversas/{conversa_id}")
async def obter_conversa(
    conversa_id: str,
    sessao: SessaoUsuario = DEP_AUTENTICADO,
) -> dict[str, Any]:
    conv = _verificar_dono_conversa(store.obter_conversa(conversa_id), sessao)
    if sessao.eh_admin:
        for msg in conv.get("mensagens") or []:
            if msg.get("papel") == "assistant" and msg.get("tokens"):
                msg["custo_estimado"] = calcular_custo_tokens(msg.get("modelo", ""), msg["tokens"])
    snap = chat_jobs.obter_snapshot(conversa_id)
    conv["em_andamento"] = bool(snap and snap.get("status") == "executando")
    conv["execucao_ativa"] = snap
    return conv


@app.patch("/api/conversas/{conversa_id}")
async def atualizar_conversa(
    conversa_id: str,
    req: AtualizarConversaReq,
    sessao: SessaoUsuario = DEP_AUTENTICADO,
) -> dict[str, Any]:
    _verificar_dono_conversa(store.obter_conversa(conversa_id), sessao)
    modelo_validado = _resolver_modelo_com_rbac(req.modelo, sessao)[0] if req.modelo else None
    kwargs_upd: dict[str, Any] = {
        "titulo": req.titulo,
        "modelo": modelo_validado,
        "fixada": req.fixada,
        "categoria": req.categoria,
    }
    if "pasta_id" in req.model_fields_set:
        kwargs_upd["pasta_id"] = _validar_pasta_destino(req.pasta_id, sessao)
    atualizou = store.atualizar_conversa(conversa_id, **kwargs_upd)
    if not atualizou:
        raise HTTPException(status_code=404, detail="Conversa não encontrada.")
    conv = store.obter_conversa(conversa_id)
    return conv or {"id": conversa_id}


@app.get("/api/conversas/{conversa_id}/imprimir", response_class=HTMLResponse)
async def imprimir_conversa_pdf(
    conversa_id: str,
    auto_print: bool = Query(default=False),
    sessao: SessaoUsuario = DEP_AUTENTICADO,
) -> HTMLResponse:
    """Renderiza a investigação em HTML A4 limpo para impressão ou salvamento em PDF."""
    conv = _verificar_dono_conversa(store.obter_conversa(conversa_id), sessao)
    linhas = [
        f"# {conv.get('titulo') or 'Verificação NOC'}",
        "",
        f"- **ID da conversa:** `{conv.get('id')}`",
        f"- **Categoria:** {conv.get('categoria') or 'Geral'}",
        f"- **Criada em:** {conv.get('criada_em') or '-'}",
        "",
        "---",
        "",
    ]
    for m in conv.get("mensagens") or []:
        autor = "Analista NOC" if m.get("papel") == "user" else f"Verificação NOC ({m.get('modelo') or 'IA'})"
        linhas.append(f"## {autor} — {m.get('criada_em') or ''}")
        linhas.append("")
        anexos = m.get("anexos") or []
        if anexos:
            desc = ", ".join(
                f"`{a.get('nome_original') or 'anexo'}` ({a.get('categoria') or 'arquivo'})"
                for a in anexos
            )
            linhas.append(f"> **Anexos:** {desc}")
            linhas.append("")
        linhas.append(str(m.get("conteudo") or "").strip())
        linhas.append("")
        linhas.append("---")
        linhas.append("")

    html_doc = renderizar_html_impressao(
        {
            "titulo": conv.get("titulo") or "Verificação NOC",
            "arquivo": f"conversa_{conv.get('id')}.pdf",
            "conteudo_md": "\n".join(linhas),
        },
        auto_print=auto_print,
    )
    return HTMLResponse(content=html_doc, headers={"Cache-Control": "private, no-store"})


@app.delete("/api/conversas/{conversa_id}")
async def excluir_conversa(
    conversa_id: str,
    request: Request,
    sessao: SessaoUsuario = DEP_AUTENTICADO,
) -> dict[str, Any]:
    conv = _verificar_dono_conversa(store.obter_conversa(conversa_id), sessao)
    chat_jobs.limpar_conversa(conversa_id)
    if not store.excluir_conversa(conversa_id):
        raise HTTPException(status_code=404, detail="Conversa não encontrada.")
    remover_pasta_conversa(conversa_id, base_dir=PASTA_ANEXOS)
    audit_store.registrar(
        "conversa_excluida",
        usuario=sessao.usuario,
        papel=sessao.papel,
        alvo=conversa_id,
        detalhe=str(conv.get("titulo") or "")[:100],
        ip=_ip_cliente(request),
    )
    return {"ok": True, "id": conversa_id}


# ---------------------------------------------------------------------------
# Anexos Seguros de Chat (imagens + logs/configs/CSV/PDF/XLSX)
# ---------------------------------------------------------------------------

def _nome_disposition_seguro(nome: str) -> str:
    limpo = re.sub(r"[^A-Za-z0-9._ -]", "_", str(nome or "anexo")).strip(" .")
    return (limpo[:100] or "anexo")


def _limpar_orfaos_silencioso() -> None:
    try:
        caminhos = store.limpar_anexos_orfaos(TTL_ORFAO_SEGUNDOS)
        for rel in caminhos:
            remover_arquivo_anexo(rel, base_dir=PASTA_ANEXOS)
    except Exception:  # noqa: BLE001
        log_painel.debug("Falha silenciosa ao limpar anexos órfãos.", exc_info=True)


UPLOAD_ARQUIVO = File(...)


@app.post("/api/conversas/{conversa_id}/anexos", status_code=201)
async def enviar_anexo_chat(
    conversa_id: str,
    request: Request,
    arquivo: UploadFile = UPLOAD_ARQUIVO,
    sessao: SessaoUsuario = DEP_AUTENTICADO,
) -> dict[str, Any]:
    """Valida, higieniza e armazena um anexo vinculado à conversa antes do envio da mensagem."""
    _verificar_dono_conversa(store.obter_conversa(conversa_id), sessao)
    _limpar_orfaos_silencioso()

    if store.contar_anexos_conversa(conversa_id) >= MAX_ANEXOS_POR_CONVERSA:
        raise HTTPException(
            status_code=400,
            detail=f"Limite máximo de {MAX_ANEXOS_POR_CONVERSA} anexos por conversa atingido. Crie uma nova verificação.",
        )

    cota_disco = limite_disco_anexos_bytes()
    uso_atual = store.total_bytes_anexos()
    if uso_atual >= cota_disco:
        raise HTTPException(
            status_code=507,
            detail="Cota global de armazenamento de anexos atingida no servidor. Exclua conversas antigas para liberar espaço.",
        )

    # Leitura em chunks com teto rígido para evitar consumo excessivo de RAM antes da validação
    buf = bytearray()
    try:
        while True:
            bloco = await arquivo.read(65_536)
            if not bloco:
                break
            buf.extend(bloco)
            if len(buf) > MAX_BYTES_ANEXO:
                mb = MAX_BYTES_ANEXO // (1024 * 1024)
                raise HTTPException(status_code=413, detail=f"Arquivo excede o limite máximo de {mb} MB.")
    finally:
        await arquivo.close()

    if (uso_atual + len(buf)) > cota_disco:
        raise HTTPException(
            status_code=507,
            detail="Este arquivo ultrapassaria a cota global de armazenamento de anexos do servidor.",
        )

    try:
        proc = await asyncio.to_thread(
            processar_e_salvar_anexo,
            conversa_id=conversa_id,
            nome_arquivo=arquivo.filename,
            dados=bytes(buf),
            base_dir=PASTA_ANEXOS,
        )
    except AnexoErro as exc:
        raise HTTPException(status_code=exc.status_code, detail=str(exc)) from None

    try:
        registro = store.salvar_anexo(
            anexo_id=proc.id,
            conversa_id=proc.conversa_id,
            dono=sessao.usuario,
            nome_original=proc.nome_original,
            mime_type=proc.mime_type,
            categoria=proc.categoria,
            tamanho_bytes=proc.tamanho_bytes,
            largura=proc.largura,
            altura=proc.altura,
            caminho_relativo=proc.caminho_relativo,
            texto_extraido=proc.texto_extraido,
            metadados=proc.metadados,
        )
    except Exception:
        remover_arquivo_anexo(proc.caminho_relativo, base_dir=PASTA_ANEXOS)
        raise

    audit_store.registrar(
        "anexo_enviado",
        usuario=sessao.usuario,
        papel=sessao.papel,
        alvo=f"{conversa_id}/{proc.nome_original}"[:140],
        detalhe=f"{proc.categoria} ({proc.tamanho_bytes} B)",
        ip=_ip_cliente(request),
    )
    return {"anexo": registro}


@app.get("/api/conversas/{conversa_id}/anexos/{anexo_id}")
async def baixar_anexo_chat(
    conversa_id: str,
    anexo_id: str,
    sessao: SessaoUsuario = DEP_AUTENTICADO,
) -> Response:
    """Entrega o anexo somente ao dono da conversa (ou admin), com headers de isolamento."""
    try:
        validar_id_seguro(conversa_id, "conversa_id")
        validar_id_seguro(anexo_id, "anexo_id")
    except AnexoErro as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    _verificar_dono_conversa(store.obter_conversa(conversa_id), sessao)
    anexo = store.obter_anexo(anexo_id, conversa_id=conversa_id, incluir_interno=True)
    if anexo is None:
        raise HTTPException(status_code=404, detail="Anexo não encontrado.")
    dados = ler_bytes_anexo(anexo.get("caminho_relativo", ""), base_dir=PASTA_ANEXOS)
    if dados is None:
        raise HTTPException(status_code=404, detail="Arquivo do anexo indisponível.")

    eh_imagem_segura = anexo.get("categoria") == "imagem" and anexo.get("mime_type") in {
        "image/png",
        "image/jpeg",
        "image/webp",
    }
    nome_disp = _nome_disposition_seguro(anexo.get("nome_original", "anexo"))
    disposition = f'inline; filename="{nome_disp}"' if eh_imagem_segura else f'attachment; filename="{nome_disp}"'
    return Response(
        content=dados,
        media_type=anexo.get("mime_type") or "application/octet-stream",
        headers={
            "Content-Disposition": disposition,
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "private, no-store",
        },
    )


@app.delete("/api/conversas/{conversa_id}/anexos/{anexo_id}")
async def excluir_anexo_pendente_chat(
    conversa_id: str,
    anexo_id: str,
    sessao: SessaoUsuario = DEP_AUTENTICADO,
) -> dict[str, Any]:
    """Remove um anexo pendente (ainda não enviado em mensagem) da conversa."""
    try:
        validar_id_seguro(conversa_id, "conversa_id")
        validar_id_seguro(anexo_id, "anexo_id")
    except AnexoErro as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    _verificar_dono_conversa(store.obter_conversa(conversa_id), sessao)
    removido = store.excluir_anexo(anexo_id, conversa_id, somente_livre=True)
    if removido is None:
        raise HTTPException(status_code=404, detail="Anexo pendente não encontrado.")
    remover_arquivo_anexo(removido.get("caminho_relativo", ""), base_dir=PASTA_ANEXOS)
    return {"ok": True, "id": anexo_id}


# ---------------------------------------------------------------------------
# Chat Investigativo em Segundo Plano + Streaming SSE (NVIDIA NOC / Admin: Helium & Neon)
# ---------------------------------------------------------------------------

def _gerar_titulo_automatico(texto: str) -> str:
    """Deriva um título curto (até 58 chars) a partir da primeira pergunta do analista."""
    limpo = " ".join(texto.split()).strip(" .?!;:")
    if len(limpo) <= 58:
        return limpo or "Verificação NOC"
    corte = limpo[:58].rsplit(" ", 1)[0]
    return (corte or limpo[:58]) + "…"


def _chamar_investigador(
    pergunta: str,
    *,
    historico_anterior: list[dict[str, Any]],
    model_id: str,
    papel: str,
    cancel_event: Any,
    anexos_atuais: list[dict[str, Any]] | None = None,
):
    """Encaminha a investigação ao agente passando ``cancel_event`` e ``anexos_atuais`` quando suportados."""
    kwargs: dict[str, Any] = {
        "historico_mensagens": historico_anterior,
        "modelo": model_id,
        "papel": papel,
    }
    try:
        sig = inspect.signature(investigar_streaming)
        tem_varkw = any(p.kind == inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())
        if "cancel_event" in sig.parameters or tem_varkw:
            kwargs["cancel_event"] = cancel_event
        if anexos_atuais and ("anexos_atuais" in sig.parameters or tem_varkw):
            kwargs["anexos_atuais"] = anexos_atuais
    except (TypeError, ValueError):
        pass
    return investigar_streaming(pergunta, **kwargs)


@app.post("/api/conversas/{conversa_id}/mensagens")
async def enviar_mensagem_chat(
    conversa_id: str,
    req: NovaMensagemReq,
    request: Request,
    sessao: SessaoUsuario = DEP_AUTENTICADO,
):
    """Persiste a pergunta, vincula eventuais anexos e inicia a investigação em background via SSE."""
    conv = _verificar_dono_conversa(store.obter_conversa(conversa_id), sessao)

    anexo_ids_unicos = list(dict.fromkeys(str(aid).strip() for aid in (req.anexo_ids or []) if str(aid).strip()))
    if len(anexo_ids_unicos) > MAX_ANEXOS_POR_MENSAGEM:
        raise HTTPException(
            status_code=400,
            detail=f"Máximo de {MAX_ANEXOS_POR_MENSAGEM} anexos por mensagem.",
        )

    anexos_validos: list[dict[str, Any]] = []
    if anexo_ids_unicos:
        anexos_validos = store.obter_anexos_por_ids(
            conversa_id,
            anexo_ids_unicos,
            somente_livres=True,
            incluir_interno=True,
        )
        if len(anexos_validos) != len(anexo_ids_unicos):
            raise HTTPException(
                status_code=400,
                detail="Um ou mais anexos informados são inválidos, já foram enviados ou não pertencem a esta conversa.",
            )
        for ax in anexos_validos:
            ax["base_dir"] = str(PASTA_ANEXOS)

    pergunta = req.conteudo.strip()
    if not pergunta and not anexos_validos:
        raise HTTPException(status_code=400, detail="Envie uma mensagem ou ao menos um anexo.")
    if not pergunta and anexos_validos:
        pergunta = "Analise os anexos enviados e relacione com os dados operacionais do NOC quando aplicável."

    modelo_escolhido = req.modelo if req.modelo is not None else (
        None if (not sessao.eh_admin and eh_modelo_pago(conv.get("modelo"))) else conv.get("modelo")
    )
    model_id, _ = _resolver_modelo_com_rbac(modelo_escolhido, sessao)
    # Isolamento estrito: carrega exclusivamente as mensagens pertencentes a esta conversa_id
    historico_anterior = list(conv.get("mensagens") or [])

    novo_titulo: str | None = None
    if not historico_anterior and conv.get("titulo") in {"Nova verificação", "Nova conversa"}:
        if req.conteudo.strip():
            novo_titulo = _gerar_titulo_automatico(req.conteudo.strip())
        elif anexos_validos:
            novo_titulo = _gerar_titulo_automatico(f"Análise de {anexos_validos[0].get('nome_original', 'anexo')}")

    nova_categoria: str | None = None
    if not (conv.get("categoria") or "").strip():
        inferida = classificar_categoria_automatica(req.conteudo.strip() or pergunta, anexos_validos)
        if inferida:
            nova_categoria = inferida

    def _persistir_pergunta_inicial() -> None:
        msg_salva = store.salvar_mensagem(conversa_id, "user", pergunta, modelo=model_id)
        if anexo_ids_unicos and msg_salva.get("id") is not None:
            store.vincular_anexos_mensagem(conversa_id, int(msg_salva["id"]), anexo_ids_unicos)
        if novo_titulo or nova_categoria:
            store.atualizar_conversa(
                conversa_id,
                titulo=novo_titulo,
                modelo=model_id,
                categoria=nova_categoria,
            )
        if eh_modelo_pago(model_id):
            audit_store.registrar(
                "modelo_pago_usado",
                usuario=sessao.usuario,
                papel=sessao.papel,
                alvo=model_id,
                detalhe=f"conversa={conversa_id} anexos={len(anexos_validos)}",
                ip=_ip_cliente(request),
            )

    loop = asyncio.get_running_loop()
    try:
        _, fila = chat_jobs.iniciar_e_assinar(
            conversa_id=conversa_id,
            model_id=model_id,
            novo_titulo=novo_titulo,
            dono=sessao.usuario,
            loop=loop,
            antes_de_iniciar=_persistir_pergunta_inicial,
            gerador_fn=lambda cancel_ev: _chamar_investigador(
                pergunta,
                historico_anterior=historico_anterior,
                model_id=model_id,
                papel=sessao.papel,
                cancel_event=cancel_ev,
                anexos_atuais=anexos_validos,
            ),
            store=store,
            logger=log_painel,
        )
    except ExecucaoJaAtivaError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    except LimiteExecucoesError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from None

    async def _stream_sse():
        try:
            if novo_titulo:
                yield f"data: {json.dumps({'tipo': 'titulo', 'titulo': novo_titulo}, ensure_ascii=False)}\n\n"
            if nova_categoria:
                yield f"data: {json.dumps({'tipo': 'categoria', 'categoria': nova_categoria}, ensure_ascii=False)}\n\n"
            while True:
                item = await fila.get()
                if item is None:
                    break
                yield f"data: {json.dumps(item, ensure_ascii=False)}\n\n"
            yield "data: [DONE]\n\n"
        finally:
            # Desconectar o navegador nunca cancela a thread em segundo plano
            chat_jobs.desassinar(conversa_id, fila)

    return StreamingResponse(
        _stream_sse(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@app.get("/api/conversas/{conversa_id}/stream")
async def reconectar_stream_chat(
    conversa_id: str,
    sessao: SessaoUsuario = DEP_AUTENTICADO,
):
    """Reconecta o navegador a uma investigação em segundo plano sem perder o progresso."""
    _verificar_dono_conversa(store.obter_conversa(conversa_id), sessao)
    loop = asyncio.get_running_loop()
    snapshot, fila = chat_jobs.assinar(conversa_id, loop)

    async def _stream_reattach():
        try:
            if snapshot is not None:
                yield f"data: {json.dumps({'tipo': 'snapshot', **snapshot}, ensure_ascii=False)}\n\n"
            if fila is None:
                yield f"data: {json.dumps({'tipo': 'ja_concluido'}, ensure_ascii=False)}\n\n"
                yield "data: [DONE]\n\n"
                return
            while True:
                item = await fila.get()
                if item is None:
                    break
                yield f"data: {json.dumps(item, ensure_ascii=False)}\n\n"
            yield "data: [DONE]\n\n"
        finally:
            if fila is not None:
                chat_jobs.desassinar(conversa_id, fila)

    return StreamingResponse(
        _stream_reattach(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@app.post("/api/conversas/{conversa_id}/regenerar")
async def regenerar_ultima_mensagem_chat(
    conversa_id: str,
    req: RegenerarMensagemReq,
    sessao: SessaoUsuario = DEP_AUTENTICADO,
):
    """Edita (opcionalmente) a última pergunta do usuário e regenera a resposta mantendo anexos."""
    conv = _verificar_dono_conversa(store.obter_conversa(conversa_id), sessao)
    if req.conteudo is not None and not req.conteudo.strip():
        raise HTTPException(status_code=400, detail="O novo texto da mensagem não pode estar vazio.")

    modelo_escolhido = req.modelo if req.modelo is not None else (
        None if (not sessao.eh_admin and eh_modelo_pago(conv.get("modelo"))) else conv.get("modelo")
    )
    model_id, _ = _resolver_modelo_com_rbac(modelo_escolhido, sessao)

    snap_ativo = chat_jobs.obter_snapshot(conversa_id)
    if snap_ativo and snap_ativo.get("status") == "executando":
        raise HTTPException(
            status_code=409,
            detail="Já existe uma investigação em andamento nesta conversa. Interrompa-a antes de regenerar.",
        )

    preparado = store.preparar_regeneracao_ultimo_turno(
        conversa_id,
        novo_conteudo=req.conteudo,
        modelo=model_id,
    )
    if preparado is None:
        raise HTTPException(status_code=400, detail="Não há pergunta anterior do analista para regenerar.")

    pergunta = str(preparado["pergunta"])
    historico_anterior = list(preparado["historico_anterior"])
    anexos_atuais = list(preparado["anexos_atuais"])
    for ax in anexos_atuais:
        ax["base_dir"] = str(PASTA_ANEXOS)

    novo_titulo: str | None = None
    nova_categoria: str | None = None
    if not historico_anterior and req.conteudo is not None and req.conteudo.strip():
        novo_titulo = _gerar_titulo_automatico(pergunta)
        if not (conv.get("categoria") or "").strip():
            inferida = classificar_categoria_automatica(pergunta, anexos_atuais)
            if inferida:
                nova_categoria = inferida
        store.atualizar_conversa(
            conversa_id,
            titulo=novo_titulo,
            modelo=model_id,
            categoria=nova_categoria,
        )

    loop = asyncio.get_running_loop()
    try:
        _, fila = chat_jobs.iniciar_e_assinar(
            conversa_id=conversa_id,
            model_id=model_id,
            novo_titulo=novo_titulo,
            dono=sessao.usuario,
            loop=loop,
            gerador_fn=lambda cancel_ev: _chamar_investigador(
                pergunta,
                historico_anterior=historico_anterior,
                model_id=model_id,
                papel=sessao.papel,
                cancel_event=cancel_ev,
                anexos_atuais=anexos_atuais,
            ),
            store=store,
            logger=log_painel,
        )
    except ExecucaoJaAtivaError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from None
    except LimiteExecucoesError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from None

    async def _stream_sse():
        try:
            if novo_titulo:
                yield f"data: {json.dumps({'tipo': 'titulo', 'titulo': novo_titulo}, ensure_ascii=False)}\n\n"
            if nova_categoria:
                yield f"data: {json.dumps({'tipo': 'categoria', 'categoria': nova_categoria}, ensure_ascii=False)}\n\n"
            while True:
                item = await fila.get()
                if item is None:
                    break
                yield f"data: {json.dumps(item, ensure_ascii=False)}\n\n"
            yield "data: [DONE]\n\n"
        finally:
            chat_jobs.desassinar(conversa_id, fila)

    return StreamingResponse(
        _stream_sse(),
        media_type="text/event-stream",
        headers={
            "Cache-Control": "no-cache",
            "Connection": "keep-alive",
            "X-Accel-Buffering": "no",
        },
    )


@app.post("/api/conversas/{conversa_id}/cancelar")
async def cancelar_execucao_chat(
    conversa_id: str,
    sessao: SessaoUsuario = DEP_AUTENTICADO,
) -> dict[str, Any]:
    """Interrompe explicitamente a investigação em segundo plano desta conversa."""
    _verificar_dono_conversa(store.obter_conversa(conversa_id), sessao)
    cancelado = chat_jobs.cancelar(conversa_id)
    return {"ok": True, "conversa_id": conversa_id, "cancelado": cancelado}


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
    _: SessaoUsuario = DEP_AUTENTICADO,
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
async def rapido_saude(
    testar_apis: bool = Query(default=True),
    _: SessaoUsuario = DEP_ADMIN,
) -> JSONResponse:
    return await asyncio.to_thread(
        _executar_rapido_json,
        "noc_saude_e_logs",
        {"ultimos_envios": 10, "testar_apis": testar_apis},
    )


@app.get("/api/rapido/ixc")
async def rapido_ixc(
    termo: str = Query(..., min_length=1, max_length=120),
    _: SessaoUsuario = DEP_AUTENTICADO,
) -> JSONResponse:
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


@app.get("/api/rapido/olts-lista")
async def rapido_olts_lista(_: SessaoUsuario = DEP_AUTENTICADO) -> JSONResponse:
    """Lista OLTs priorizando a nomenclatura amigável da SmartOLT com vínculo automático ao Zabbix."""
    def _listar() -> JSONResponse:
        if smartolt_configurado():
            try:
                from clients.smartolt import SmartOLTClient

                with SmartOLTClient() as so:
                    olts = so.listar_olts()
                itens = [
                    {
                        "id": str(o.get("id") or ""),
                        "nome": str(o.get("name") or ""),
                        "hardware": str(o.get("olt_hardware_version") or ""),
                        "ip": str(o.get("ip") or ""),
                        "vencida": bool(o.get("subscription_expired")),
                        "fonte": "smartolt",
                    }
                    for o in olts
                    if isinstance(o, dict) and o.get("id") is not None
                ]
                itens.sort(key=lambda x: x["nome"].lower())
                return JSONResponse({"ok": True, "fonte": "smartolt", "olts": itens})
            except Exception:  # noqa: BLE001
                pass

        ok, raw, _ = executar_ferramenta("zabbix_buscar_hosts", {"busca": "OLT", "limite": 50})
        try:
            d = json.loads(raw)
        except ValueError:
            d = {"ok": False, "hosts": []}
        itens = [
            {
                "id": str(h.get("hostid") or ""),
                "nome": str(h.get("name") or h.get("host") or ""),
                "hardware": "",
                "ip": (h.get("ips") or [""])[0],
                "vencida": False,
                "fonte": "zabbix",
            }
            for h in (d.get("hosts") or [])
            if isinstance(h, dict)
        ]
        itens.sort(key=lambda x: x["nome"].lower())
        return JSONResponse({"ok": bool(ok), "fonte": "zabbix", "olts": itens}, status_code=200 if ok else 502)

    return await asyncio.to_thread(_listar)


@app.get("/api/rapido/olt-pon")
async def rapido_olt_pon(
    host: str = Query(default="", max_length=120),
    olt_id: str = Query(default="", max_length=40),
    pon: str = Query(default="", max_length=40),
    pon_type: str = Query(default="", max_length=20),
    somente_problema: bool = Query(default=False),
    _: SessaoUsuario = DEP_AUTENTICADO,
) -> JSONResponse:
    alvo = (olt_id or host).strip()
    if len(alvo) < 1:
        raise HTTPException(status_code=400, detail="Informe o nome ou ID da OLT.")

    def _consultar_olt() -> JSONResponse:
        # 1) Prioriza SmartOLT (nomenclatura amigável + GPON/EPON + sinal médio + TX + CTOs)
        if smartolt_configurado():
            args_so: dict[str, Any] = {
                "modo": "olt",
                "olt": alvo,
                "incluir_uplinks": False,
                "incluir_placas": False,
                "somente_com_problema": somente_problema,
                "limite": 160,
            }
            if pon.strip():
                args_so["pon"] = pon.strip()
            if pon_type.strip():
                args_so["pon_type"] = pon_type.strip()
            ok_so, raw_so, _ = executar_ferramenta("smartolt_olts", args_so)
            try:
                so_dados = json.loads(raw_so)
            except ValueError:
                so_dados = {"ok": False}

            if ok_so and so_dados.get("ok"):
                olt_meta = so_dados.get("olt") or {}
                olt_ip = str(olt_meta.get("ip") or "").strip()
                zbx_resumo = None
                if olt_ip:
                    try:
                        ok_zh, raw_zh, _ = executar_ferramenta("zabbix_buscar_hosts", {"busca": olt_ip, "limite": 5})
                        if ok_zh:
                            zh = (json.loads(raw_zh).get("hosts") or [])
                            if zh:
                                ok_zp, raw_zp, _ = executar_ferramenta(
                                    "zabbix_resumo_olt_pon", {"host_olt": zh[0].get("name") or zh[0].get("host")}
                                )
                                if ok_zp:
                                    zbx_resumo = json.loads(raw_zp)
                    except Exception:  # noqa: BLE001
                        zbx_resumo = None
                return JSONResponse({
                    "ok": True,
                    "fonte": "smartolt",
                    "host": str(olt_meta.get("name") or alvo),
                    "olt": olt_meta,
                    "saude": so_dados.get("saude") or {},
                    "totais_pon": so_dados.get("totais_pon") or {},
                    "portas_pon": so_dados.get("portas_pon") or [],
                    "outages": so_dados.get("outages") or {},
                    "cota": so_dados.get("cota") or {},
                    "zabbix_complemento": zbx_resumo,
                })

        # 2) Fallback Zabbix (quando SmartOLT não configurada ou OLT apenas no Zabbix)
        ok, raw_json, _ = executar_ferramenta("zabbix_resumo_olt_pon", {"host_olt": host or alvo})
        try:
            dados = json.loads(raw_json)
        except ValueError:
            dados = {"ok": False, "erro": raw_json}
        dados["fonte"] = "zabbix"
        if ok and smartolt_configurado():
            try:
                dados["smartolt_olt"] = obter_resumo_smartolt_para_host(
                    str(dados.get("host") or alvo),
                    hostid=str(dados.get("hostid") or "") or None,
                )
            except Exception:  # noqa: BLE001
                dados["smartolt_olt"] = None
        return JSONResponse(dados, status_code=200 if ok else 502)

    return await asyncio.to_thread(_consultar_olt)


@app.get("/api/rapido/hosts")
async def rapido_hosts(
    busca: str = Query(default="OLT", max_length=80),
    _: SessaoUsuario = DEP_AUTENTICADO,
) -> JSONResponse:
    return await asyncio.to_thread(
        _executar_rapido_json,
        "zabbix_buscar_hosts",
        {"busca": busca, "limite": 40},
    )


@app.get("/api/rapido/consumo")
async def rapido_consumo(_: SessaoUsuario = DEP_ADMIN) -> dict[str, Any]:
    return await asyncio.to_thread(resumo_consumo, chat_db_path=store.caminho)


@app.get("/api/rapido/flow")
async def rapido_flow(
    modo: str = Query(default="resumo", pattern="^(resumo|anomalias|eventos|ao_vivo|top|bgp|exporters|saude)$"),
    termo: str = Query(default="", max_length=100),
    somente_ativos: bool = Query(default=False),
    _: SessaoUsuario = DEP_ADMIN,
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
    _: SessaoUsuario = DEP_AUTENTICADO,
) -> JSONResponse:
    args: dict[str, Any] = {"modo": modo, "limite": 40}
    if olt.strip():
        args["olt"] = olt.strip()
    return await asyncio.to_thread(_executar_rapido_json, "ravicor_olts", args)


@app.get("/api/rapido/ravicor-rede")
async def rapido_ravicor_rede(
    modo: str = Query(default="bras", pattern="^(bras|rbl|dns|alertas|servicos|sites_externos|historico_sensor)$"),
    termo: str = Query(default="", max_length=100),
    categoria: str = Query(default="", max_length=60),
    sensor_id: int | None = Query(default=None, ge=1),
    horas: int = Query(default=4, ge=1, le=24),
    sessao: SessaoUsuario = DEP_AUTENTICADO,
) -> JSONResponse:
    if modo == "rbl" and not sessao.eh_admin:
        raise HTTPException(
            status_code=403,
            detail="A consulta de blocos CIDR/RBL é restrita ao perfil administrador.",
        )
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
    limite_padrao = 150 if modo == "servicos" else 35
    args_infra: dict[str, Any] = {"modo": modo, "limite": limite_padrao}
    if termo.strip():
        args_infra["termo"] = termo.strip()
    if modo == "servicos" and categoria.strip():
        args_infra["categoria"] = categoria.strip()
    return await asyncio.to_thread(_executar_rapido_json, "ravicor_infra_servicos", args_infra)


@app.get("/api/rapido/smartolt")
async def rapido_smartolt(
    modo: str = Query(
        default="resumo",
        pattern="^(resumo|outages|olt|sinal_baixo|offline|nao_configuradas|buscar|historico|tempo_real|cota)$",
    ),
    olt: str = Query(default="", max_length=100),
    pon: str = Query(default="", max_length=40),
    board: str = Query(default="", max_length=16),
    port: str = Query(default="", max_length=16),
    pon_type: str = Query(default="", max_length=20),
    termo: str = Query(default="", max_length=120),
    external_id: str = Query(default="", max_length=120),
    nivel: str = Query(default="critical", pattern="^(critical|warning|very_good)$"),
    pagina: int = Query(default=1, ge=1, le=200),
    incluir_completo: bool = Query(default=False),
    _: SessaoUsuario = DEP_AUTENTICADO,
) -> JSONResponse:
    from noc.tools.smartolt import _parsear_filtro_pon

    pb, pp, pt = _parsear_filtro_pon(pon, pon_type)
    board_ef = board.strip() or pb
    port_ef = port.strip() or pp

    if modo in {"buscar", "historico", "tempo_real"}:
        args_onu: dict[str, Any] = {"modo": modo, "limite": 30}
        if external_id.strip():
            args_onu["external_id"] = external_id.strip()
        if termo.strip():
            args_onu["termo"] = termo.strip()
        if olt.strip():
            args_onu["olt"] = olt.strip()
        if pon.strip():
            args_onu["pon"] = pon.strip()
        if board_ef:
            args_onu["board"] = board_ef
        if port_ef:
            args_onu["port"] = port_ef
        if pt:
            args_onu["pon_type"] = pt
        if modo == "tempo_real" and incluir_completo:
            args_onu["incluir_completo"] = True
        return await asyncio.to_thread(_executar_rapido_json, "smartolt_onu", args_onu)

    args_olt: dict[str, Any] = {"modo": modo, "limite": 40, "pagina": pagina}
    if olt.strip():
        args_olt["olt"] = olt.strip()
    elif termo.strip():
        args_olt["olt"] = termo.strip()
    if pon.strip():
        args_olt["pon"] = pon.strip()
    if board_ef:
        args_olt["board"] = board_ef
    if port_ef:
        args_olt["port"] = port_ef
    if pt:
        args_olt["pon_type"] = pt
    if modo == "sinal_baixo":
        args_olt["nivel"] = nivel
    return await asyncio.to_thread(_executar_rapido_json, "smartolt_olts", args_olt)


# ---------------------------------------------------------------------------
# Relatórios de Plantão (0 tokens de IA — Zabbix histórico + .md / PDF)
# ---------------------------------------------------------------------------

@app.get("/api/relatorios")
async def api_listar_relatorios(
    limite: int = Query(default=60, ge=1, le=200),
    _: SessaoUsuario = DEP_ADMIN,
) -> dict[str, Any]:
    itens = await asyncio.to_thread(listar_relatorios, PASTA_RELATORIOS, limite)
    agora = datetime.now(FUSO)
    return {
        "ok": True,
        "hoje_iso": agora.strftime("%Y-%m-%d"),
        "tipo_sugerido": "noturno" if agora.hour < 14 else "diurno",
        "relatorios": itens,
    }


@app.post("/api/relatorios/gerar", status_code=201)
async def api_gerar_relatorio(
    req: GerarRelatorioReq,
    request: Request,
    sessao: SessaoUsuario = DEP_ADMIN,
) -> dict[str, Any]:
    termos = [p for p in req.termo.strip().split() if p] if req.termo.strip() else []
    try:
        res = await asyncio.to_thread(
            gerar_relatorio_plantao,
            tipo=req.tipo,
            data_ref=req.data,
            escopo=req.escopo,
            severidade_min=req.severidade_min,
            termos=termos,
            pasta=PASTA_RELATORIOS,
        )
        audit_store.registrar(
            "relatorio_gerado",
            usuario=sessao.usuario,
            papel=sessao.papel,
            alvo=str(res.get("arquivo") or req.tipo),
            detalhe=f"turno={req.tipo} escopo={req.escopo}",
            ip=_ip_cliente(request),
        )
        return res
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    except Exception as exc:  # noqa: BLE001
        log_painel.exception("Falha ao gerar relatório de plantão no Zabbix (%s)", type(exc).__name__)
        raise HTTPException(
            status_code=502,
            detail=f"Falha ao gerar relatório no Zabbix ({type(exc).__name__}). Consulte os logs do painel.",
        ) from None


@app.get("/api/relatorios/{arquivo}")
async def api_ler_relatorio(
    arquivo: str,
    _: SessaoUsuario = DEP_ADMIN,
) -> dict[str, Any]:
    try:
        return await asyncio.to_thread(ler_relatorio, arquivo, PASTA_RELATORIOS)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="Relatório não encontrado.") from None


@app.get("/api/relatorios/{arquivo}/download")
async def api_baixar_relatorio(
    arquivo: str,
    _: SessaoUsuario = DEP_ADMIN,
) -> Response:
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
    _: SessaoUsuario = DEP_ADMIN,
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
async def api_excluir_relatorio(
    arquivo: str,
    request: Request,
    sessao: SessaoUsuario = DEP_ADMIN,
) -> dict[str, Any]:
    try:
        apagou = await asyncio.to_thread(excluir_relatorio, arquivo, PASTA_RELATORIOS)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from None
    if not apagou:
        raise HTTPException(status_code=404, detail="Relatório não encontrado.")
    audit_store.registrar(
        "relatorio_excluido",
        usuario=sessao.usuario,
        papel=sessao.papel,
        alvo=arquivo,
        detalhe="Relatório removido",
        ip=_ip_cliente(request),
    )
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
async def api_obter_filtros_alertas(_: SessaoUsuario = DEP_ADMIN) -> dict[str, Any]:
    return await asyncio.to_thread(filtros_alertas_store.estado_completo, criar_se_ausente=True)


@app.put("/api/filtros-alertas")
async def api_salvar_filtros_alertas(
    req: SalvarFiltrosAlertasReq,
    request: Request,
    sessao: SessaoUsuario = DEP_ADMIN,
) -> JSONResponse:
    try:
        estado = await asyncio.to_thread(
            filtros_alertas_store.salvar,
            req.config,
            versao_esperada=req.versao_arquivo,
            forcar=req.forcar,
        )
        audit_store.registrar(
            "filtros_salvos",
            usuario=sessao.usuario,
            papel=sessao.papel,
            alvo="config/filtros_alertas.json",
            detalhe="Regras de envio do Telegram atualizadas",
            ip=_ip_cliente(request),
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
async def api_resetar_filtros_alertas(
    request: Request,
    sessao: SessaoUsuario = DEP_ADMIN,
) -> dict[str, Any]:
    res = await asyncio.to_thread(filtros_alertas_store.restaurar_padrao)
    audit_store.registrar(
        "filtros_reset",
        usuario=sessao.usuario,
        papel=sessao.papel,
        alvo="config/filtros_alertas.json",
        detalhe="Filtros restaurados para o padrão",
        ip=_ip_cliente(request),
    )
    return res


@app.post("/api/filtros-alertas/simular")
async def api_simular_filtro_alerta(
    req: SimularFiltroReq,
    _: SessaoUsuario = DEP_ADMIN,
) -> JSONResponse:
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
    _: SessaoUsuario = DEP_ADMIN,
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
    sessao: SessaoUsuario = DEP_AUTENTICADO,
) -> dict[str, Any]:
    contadores = await asyncio.to_thread(alertas_store.resumo_contadores)
    itens = await asyncio.to_thread(
        alertas_store.listar_feed_envios,
        limite=limite,
        desde_id=desde_id,
        origem=origem,
        classificacao=classificacao,
        busca=busca,
        incluir_testes=incluir_testes if sessao.eh_admin else False,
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
