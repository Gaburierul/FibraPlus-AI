"""
Gerenciador de execuções em segundo plano para o chat do Painel NOC.

Desacopla o processamento do agente investigativo da conexão HTTP/SSE do navegador:
- A resposta continua sendo processada em background mesmo se o analista trocar de
  conversa, abrir uma consulta rápida, mudar de aba ou recarregar a página.
- Ao concluir, a resposta final é persistida automaticamente no SQLite (``ChatStore``),
  mesmo sem nenhum navegador conectado naquele instante.
- Permite reconexão transparente ao fluxo em andamento (``assinar`` entrega snapshot
  atômico + novos deltas em tempo real sem duplicar nem perder eventos).
- Permite cancelamento cooperativo explícito apenas da conversa escolhida (``cancelar``).
"""
from __future__ import annotations

import asyncio
import copy
import logging
import sqlite3
import threading
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any

from noc.chat_store import ChatStore


def _salvar_mensagem_segura(
    store: ChatStore,
    conversa_id: str,
    conteudo: str,
    *,
    modelo: str,
    ferramentas: list[dict[str, Any]],
    tokens: dict[str, Any],
) -> dict[str, Any] | None:
    """Persiste resposta do assistente ignorando graciosamente se a conversa foi excluída no meio."""
    try:
        return store.salvar_mensagem(
            conversa_id,
            "assistant",
            conteudo,
            modelo=modelo,
            ferramentas=ferramentas,
            tokens=tokens,
        )
    except sqlite3.IntegrityError:
        # Conversa removida pelo usuário (DELETE /api/conversas/{id}) enquanto a thread finalizava
        return None


class ExecucaoJaAtivaError(RuntimeError):
    """Tentativa de iniciar nova execução em conversa que já está processando."""


class LimiteExecucoesError(RuntimeError):
    """Limite de investigações simultâneas por usuário ou global atingido."""


@dataclass
class ExecucaoChat:
    """Estado vivo de uma execução de chat em segundo plano."""

    conversa_id: str
    modelo: str
    novo_titulo: str | None = None
    dono: str = ""
    status: str = "executando"  # executando | concluido | erro | cancelado
    status_texto: str = "Iniciando investigação..."
    ferramentas: list[dict[str, Any]] = field(default_factory=list)
    pensamento: str = ""
    texto: str = ""
    erro: str = ""
    tokens: dict[str, Any] = field(default_factory=dict)
    custo_estimado: dict[str, Any] | None = None
    iniciado_em: float = field(default_factory=time.monotonic)
    finalizado_em: float | None = None
    cancel_event: threading.Event = field(default_factory=threading.Event)
    assinantes: list[tuple[asyncio.AbstractEventLoop, asyncio.Queue[dict[str, Any] | None]]] = field(
        default_factory=list
    )

    def snapshot(self) -> dict[str, Any]:
        return {
            "conversa_id": self.conversa_id,
            "modelo": self.modelo,
            "novo_titulo": self.novo_titulo,
            "status": self.status,
            "status_texto": self.status_texto,
            "ferramentas": copy.deepcopy(self.ferramentas),
            "pensamento": self.pensamento,
            "texto": self.texto,
            "erro": self.erro,
            "tokens": copy.deepcopy(self.tokens),
            "custo_estimado": copy.deepcopy(self.custo_estimado),
        }


class GerenciadorExecucoesChat:
    """Registro thread-safe de investigações de chat em execução e recém-finalizadas."""

    def __init__(
        self,
        *,
        retencao_finalizadas_s: float = 600.0,
        max_finalizadas: int = 50,
        max_por_usuario: int = 3,
        max_globais: int = 10,
    ):
        self._lock = threading.Lock()
        self._jobs: dict[str, ExecucaoChat] = {}
        self._retencao_s = max(30.0, float(retencao_finalizadas_s))
        self._max_finalizadas = max(5, int(max_finalizadas))
        self._max_por_usuario = max(1, int(max_por_usuario))
        self._max_globais = max(self._max_por_usuario, int(max_globais))

    def _limpar_expiradas_locked(self) -> None:
        agora = time.monotonic()
        finalizadas = [
            (cid, job)
            for cid, job in self._jobs.items()
            if job.status != "executando" and job.finalizado_em is not None
        ]
        for cid, job in finalizadas:
            if (agora - (job.finalizado_em or agora)) > self._retencao_s:
                self._jobs.pop(cid, None)
        restantes = [
            (cid, job)
            for cid, job in self._jobs.items()
            if job.status != "executando" and job.finalizado_em is not None
        ]
        if len(restantes) > self._max_finalizadas:
            restantes.sort(key=lambda item: item[1].finalizado_em or 0.0)
            for cid, _ in restantes[: len(restantes) - self._max_finalizadas]:
                self._jobs.pop(cid, None)

    def _notificar_locked(self, job: ExecucaoChat, evento: dict[str, Any] | None) -> None:
        vivos: list[tuple[asyncio.AbstractEventLoop, asyncio.Queue[dict[str, Any] | None]]] = []
        for loop, fila in job.assinantes:
            if loop.is_closed():
                continue
            try:
                loop.call_soon_threadsafe(fila.put_nowait, evento)
                vivos.append((loop, fila))
            except RuntimeError:
                continue
        job.assinantes = vivos if evento is not None else []

    def iniciar_e_assinar(
        self,
        *,
        conversa_id: str,
        model_id: str,
        novo_titulo: str | None,
        loop: asyncio.AbstractEventLoop,
        gerador_fn: Callable[[threading.Event], Iterator[dict[str, Any]]],
        store: ChatStore,
        dono: str = "",
        antes_de_iniciar: Callable[[], None] | None = None,
        logger: logging.Logger | None = None,
    ) -> tuple[ExecucaoChat, asyncio.Queue[dict[str, Any] | None]]:
        """Inicia execução desacoplada em background e devolve a fila SSE do chamador inicial.

        Reserva o slot da conversa sob lock antes de rodar ``antes_de_iniciar`` (que persiste
        a pergunta do usuário no SQLite), evitando mensagens duplicadas em cliques simultâneos
        e respeitando limites de concorrência por usuário e global.
        """
        fila_inicial: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()
        dono_norm = (dono or "").strip().lower()
        with self._lock:
            self._limpar_expiradas_locked()
            anterior = self._jobs.get(conversa_id)
            if anterior is not None and anterior.status == "executando":
                raise ExecucaoJaAtivaError("Já existe uma investigação em andamento nesta conversa.")
            ativas = [j for j in self._jobs.values() if j.status == "executando"]
            if len(ativas) >= self._max_globais:
                raise LimiteExecucoesError(
                    f"Limite global de {self._max_globais} investigações simultâneas atingido. Aguarde concluir."
                )
            if dono_norm and sum(1 for j in ativas if j.dono == dono_norm) >= self._max_por_usuario:
                raise LimiteExecucoesError(
                    f"Limite de {self._max_por_usuario} investigações simultâneas por usuário atingido. Aguarde concluir."
                )
            job = ExecucaoChat(
                conversa_id=conversa_id,
                modelo=model_id,
                novo_titulo=novo_titulo,
                dono=dono_norm,
                assinantes=[(loop, fila_inicial)],
            )
            self._jobs[conversa_id] = job

        if antes_de_iniciar is not None:
            try:
                antes_de_iniciar()
            except Exception:
                with self._lock:
                    if self._jobs.get(conversa_id) is job:
                        self._jobs.pop(conversa_id, None)
                raise

        def _executar() -> None:
            persistiu_resposta = False
            try:
                for evento in gerador_fn(job.cancel_event):
                    if not isinstance(evento, dict):
                        continue
                    tipo = str(evento.get("tipo") or "")
                    evento_emit = evento

                    if tipo == "concluido":
                        texto_final = str(evento.get("texto_completo") or "").strip()
                        modelo_final = str(evento.get("modelo") or job.modelo)
                        ferr_finais = evento.get("ferramentas_usadas") or []
                        tok_finais = evento.get("tokens") or {}
                        if texto_final:
                            msg_salva = _salvar_mensagem_segura(
                                store,
                                conversa_id,
                                texto_final,
                                modelo=modelo_final,
                                ferramentas=ferr_finais,
                                tokens=tok_finais,
                            )
                            if msg_salva is not None:
                                persistiu_resposta = True
                                evento_emit = {**evento, "mensagem_id": msg_salva["id"]}
                        if novo_titulo:
                            evento_emit = {**evento_emit, "novo_titulo": novo_titulo}

                        with self._lock:
                            job.modelo = modelo_final
                            if texto_final:
                                job.texto = texto_final
                            job.tokens = dict(tok_finais)
                            job.custo_estimado = evento.get("custo_estimado")
                            job.status = "concluido"
                            job.finalizado_em = time.monotonic()
                            self._notificar_locked(job, evento_emit)
                        continue

                    if tipo == "cancelado":
                        texto_parc = str(evento.get("texto_completo") or job.texto or "").strip()
                        ferr_parc = evento.get("ferramentas_usadas") or job.ferramentas
                        tok_parc = evento.get("tokens") or {}
                        if len(texto_parc) >= 20 and not persistiu_resposta:
                            texto_salvo = texto_parc + "\n\n_Investigação interrompida pelo analista._"
                            msg_salva = _salvar_mensagem_segura(
                                store,
                                conversa_id,
                                texto_salvo,
                                modelo=str(evento.get("modelo") or job.modelo),
                                ferramentas=ferr_parc,
                                tokens=tok_parc,
                            )
                            if msg_salva is not None:
                                persistiu_resposta = True
                                evento_emit = {**evento, "texto_completo": texto_salvo, "mensagem_id": msg_salva["id"]}
                        with self._lock:
                            job.status = "cancelado"
                            job.finalizado_em = time.monotonic()
                            self._notificar_locked(job, evento_emit)
                        continue

                    if tipo == "erro":
                        msg_err = str(evento.get("mensagem") or "Erro ao processar solicitação.")
                        with self._lock:
                            job.status = "erro"
                            job.erro = msg_err
                            job.finalizado_em = time.monotonic()
                            self._notificar_locked(job, evento_emit)
                        continue

                    with self._lock:
                        if tipo == "status":
                            job.status_texto = str(evento.get("texto") or "Processando...")
                        elif tipo == "pensamento":
                            job.pensamento += str(evento.get("texto") or "")
                        elif tipo == "texto":
                            job.texto += str(evento.get("delta") or "")
                        elif tipo == "ferramenta_inicio":
                            job.status_texto = f"{evento.get('rotulo') or evento.get('nome') or 'Consultando'}..."
                            job.ferramentas.append({
                                "call_id": evento.get("call_id") or "",
                                "nome": evento.get("nome") or "",
                                "rotulo": evento.get("rotulo") or evento.get("nome") or "",
                                "resumo": "consultando...",
                                "running": True,
                            })
                        elif tipo == "ferramenta_fim":
                            cid_fc = evento.get("call_id") or ""
                            nome_fc = evento.get("nome") or ""
                            alvo = next(
                                (f for f in job.ferramentas if cid_fc and f.get("call_id") == cid_fc),
                                None,
                            ) or next(
                                (f for f in job.ferramentas if f.get("nome") == nome_fc and f.get("running")),
                                None,
                            )
                            if alvo is not None:
                                alvo["running"] = False
                                alvo["ok"] = evento.get("ok", True)
                                alvo["resumo"] = evento.get("resumo") or ""
                                alvo["duracao_ms"] = evento.get("duracao_ms")
                        self._notificar_locked(job, evento_emit)
            except Exception as exc:  # noqa: BLE001
                if logger is not None:
                    logger.exception("Erro interno na thread do agente investigativo (%s)", type(exc).__name__)
                msg_err = f"Erro interno na investigação ({type(exc).__name__})."
                with self._lock:
                    job.status = "erro"
                    job.erro = msg_err
                    job.finalizado_em = time.monotonic()
                    self._notificar_locked(job, {"tipo": "erro", "mensagem": msg_err})
            finally:
                with self._lock:
                    if job.status == "executando":
                        if job.cancel_event.is_set():
                            job.status = "cancelado"
                        else:
                            job.status = "concluido"
                        job.finalizado_em = time.monotonic()
                    self._notificar_locked(job, None)

        threading.Thread(target=_executar, daemon=True, name=f"noc-chat-{conversa_id[:8]}").start()
        return job, fila_inicial

    def assinar(
        self, conversa_id: str, loop: asyncio.AbstractEventLoop
    ) -> tuple[dict[str, Any] | None, asyncio.Queue[dict[str, Any] | None] | None]:
        """Retorna ``(snapshot, fila_live)`` atomicamente para reconectar a uma execução em andamento.

        Se não houver execução em andamento, devolve ``(snapshot_ou_none, None)``.
        """
        with self._lock:
            self._limpar_expiradas_locked()
            job = self._jobs.get(conversa_id)
            if job is None:
                return None, None
            snap = job.snapshot()
            if job.status != "executando":
                return snap, None
            fila: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()
            job.assinantes.append((loop, fila))
            return snap, fila

    def desassinar(self, conversa_id: str, fila: asyncio.Queue[dict[str, Any] | None]) -> None:
        """Remove apenas um assinante SSE desconectado sem interromper a execução em background."""
        with self._lock:
            job = self._jobs.get(conversa_id)
            if job is None:
                return
            job.assinantes = [(lp, q) for lp, q in job.assinantes if q is not fila]

    def cancelar(self, conversa_id: str) -> bool:
        """Solicita encerramento cooperativo de uma execução ativa específica."""
        with self._lock:
            job = self._jobs.get(conversa_id)
            if job is None or job.status != "executando":
                return False
            job.cancel_event.set()
            return True

    def obter_snapshot(self, conversa_id: str) -> dict[str, Any] | None:
        """Retorna snapshot quando a conversa está em andamento ou terminou com erro recente."""
        with self._lock:
            self._limpar_expiradas_locked()
            job = self._jobs.get(conversa_id)
            if job is None:
                return None
            if job.status == "executando":
                return job.snapshot()
            # Erro recente fica visível por até 120s caso o analista tenha saído e voltado
            if job.status == "erro" and job.finalizado_em is not None:
                if (time.monotonic() - job.finalizado_em) <= 120.0:
                    return job.snapshot()
            return None

    def listar_ids_em_andamento(self) -> set[str]:
        """Retorna os IDs das conversas que possuem investigação ativa no momento."""
        with self._lock:
            self._limpar_expiradas_locked()
            return {cid for cid, job in self._jobs.items() if job.status == "executando"}

    def limpar_conversa(self, conversa_id: str) -> None:
        """Remove o estado da conversa e sinaliza cancelamento se ainda estiver em execução."""
        with self._lock:
            job = self._jobs.pop(conversa_id, None)
            if job is not None and job.status == "executando":
                job.cancel_event.set()
