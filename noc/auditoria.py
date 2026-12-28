"""
Trilha de Auditoria Administrativa e de Segurança do Painel NOC (SQLite WAL).

Registra eventos operacionais e de governança em ``logs/painel_auditoria.sqlite3``
sem jamais armazenar senhas, tokens, credenciais ou dados pessoais sensíveis (LGPD):
- Autenticação: ``login_ok``, ``login_falha``, ``logout``, ``senha_alterada``
- Gestão de contas: ``usuario_criado``, ``usuario_atualizado``
- Configuração de alertas: ``filtros_salvos``, ``filtros_reset``
- Operação e custo: ``modelo_pago_usado``, ``anexo_enviado``, ``conversa_excluida``,
  ``relatorio_gerado``, ``relatorio_excluido``
"""
from __future__ import annotations

import logging
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from noc.consulta import FUSO

RAIZ = Path(__file__).resolve().parent.parent
CAMINHO_DB_AUDITORIA_PADRAO = RAIZ / "logs" / "painel_auditoria.sqlite3"
MAX_REGISTROS_AUDITORIA = 5000

log_audit = logging.getLogger("noc.auditoria")

ROTULOS_ACOES: dict[str, str] = {
    "login_ok": "Login realizado",
    "login_falha": "Falha de login",
    "logout": "Logout",
    "senha_alterada": "Senha alterada",
    "usuario_criado": "Usuário criado",
    "usuario_atualizado": "Usuário atualizado",
    "filtros_salvos": "Filtros Telegram salvos",
    "filtros_reset": "Filtros Telegram restaurados",
    "relatorio_gerado": "Relatório de plantão gerado",
    "relatorio_excluido": "Relatório de plantão excluído",
    "modelo_pago_usado": "Modelo pago Gemini (Helium/Neon)",
    "anexo_enviado": "Anexo enviado no chat",
    "conversa_excluida": "Conversa excluída",
}

_ACOES_ADMIN = frozenset({
    "usuario_criado",
    "usuario_atualizado",
    "filtros_salvos",
    "filtros_reset",
    "relatorio_gerado",
    "relatorio_excluido",
})


def _agora_iso() -> str:
    return datetime.now(FUSO).isoformat(timespec="seconds")


class AuditStore:
    """Persistência thread-safe e podada automaticamente para trilha de auditoria."""

    def __init__(self, caminho: Path | str | None = None, *, max_registros: int = MAX_REGISTROS_AUDITORIA):
        self.caminho = Path(caminho) if caminho is not None else CAMINHO_DB_AUDITORIA_PADRAO
        self.caminho.parent.mkdir(parents=True, exist_ok=True)
        self._max_registros = max(100, int(max_registros))
        self._lock = threading.Lock()
        self._inicializar()

    @contextmanager
    def _conectar(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.caminho, timeout=10)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=8000")
        conn.execute("PRAGMA synchronous=NORMAL")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()

    def _inicializar(self) -> None:
        with self._lock, self._conectar() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS auditoria (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ocorrido_em TEXT NOT NULL,
                    usuario TEXT NOT NULL,
                    papel TEXT NOT NULL DEFAULT '',
                    acao TEXT NOT NULL,
                    alvo TEXT NOT NULL DEFAULT '',
                    detalhe TEXT NOT NULL DEFAULT '',
                    ip TEXT NOT NULL DEFAULT '',
                    sucesso INTEGER NOT NULL DEFAULT 1
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_data ON auditoria(ocorrido_em DESC)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_acao ON auditoria(acao, ocorrido_em DESC)")
            conn.execute("CREATE INDEX IF NOT EXISTS idx_audit_usuario ON auditoria(usuario, ocorrido_em DESC)")
            conn.commit()

    def registrar(
        self,
        acao: str,
        *,
        usuario: str,
        papel: str = "",
        alvo: str = "",
        detalhe: str = "",
        ip: str = "",
        sucesso: bool = True,
    ) -> None:
        """Grava um evento na trilha sem nunca interromper o fluxo principal em caso de erro de I/O."""
        try:
            agora = _agora_iso()
            acao_limpa = str(acao or "evento").strip()[:48]
            usr_limpo = str(usuario or "anonimo").strip()[:64]
            papel_limpo = str(papel or "").strip()[:16]
            alvo_limpo = " ".join(str(alvo or "").split())[:140]
            det_limpo = " ".join(str(detalhe or "").split())[:280]
            ip_limpo = str(ip or "").strip()[:64]
            suc_int = 1 if sucesso else 0

            with self._lock, self._conectar() as conn:
                conn.execute(
                    """
                    INSERT INTO auditoria (ocorrido_em, usuario, papel, acao, alvo, detalhe, ip, sucesso)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (agora, usr_limpo, papel_limpo, acao_limpa, alvo_limpo, det_limpo, ip_limpo, suc_int),
                )
                # Poda leve mantendo teto de registros
                total_row = conn.execute("SELECT COUNT(1) AS total FROM auditoria").fetchone()
                if total_row and int(total_row["total"]) > self._max_registros:
                    excesso = int(total_row["total"]) - self._max_registros
                    conn.execute(
                        "DELETE FROM auditoria WHERE id IN (SELECT id FROM auditoria ORDER BY id ASC LIMIT ?)",
                        (excesso,),
                    )
                conn.commit()
        except Exception:  # noqa: BLE001
            log_audit.debug("Falha silenciosa ao gravar registro de auditoria.", exc_info=True)

    def listar(
        self,
        *,
        acao: str = "",
        usuario: str = "",
        termo: str = "",
        somente_falhas: bool = False,
        limite: int = 120,
    ) -> dict[str, Any]:
        """Consulta eventos recentes filtrados + resumo consolidado das últimas 24 horas."""
        lim = max(1, min(int(limite), 500))
        conds: list[str] = []
        params: list[Any] = []

        if acao.strip():
            conds.append("acao = ?")
            params.append(acao.strip())
        if usuario.strip():
            conds.append("LOWER(usuario) LIKE ?")
            params.append(f"%{usuario.strip().lower()}%")
        if somente_falhas:
            conds.append("sucesso = 0")
        if termo.strip():
            like = f"%{termo.strip().lower()}%"
            conds.append(
                "(LOWER(usuario) LIKE ? OR LOWER(acao) LIKE ? OR LOWER(alvo) LIKE ? "
                "OR LOWER(detalhe) LIKE ? OR LOWER(ip) LIKE ?)"
            )
            params.extend([like, like, like, like, like])

        where_sql = f"WHERE {' AND '.join(conds)}" if conds else ""
        corte_24h = (datetime.now(FUSO) - timedelta(hours=24)).isoformat(timespec="seconds")

        with self._lock, self._conectar() as conn:
            rows = conn.execute(
                f"""
                SELECT id, ocorrido_em, usuario, papel, acao, alvo, detalhe, ip, sucesso
                FROM auditoria
                {where_sql}
                ORDER BY id DESC
                LIMIT ?
                """,
                [*params, lim],
            ).fetchall()

            rows_24h = conn.execute(
                "SELECT acao, sucesso FROM auditoria WHERE ocorrido_em >= ?",
                (corte_24h,),
            ).fetchall()

            acoes_rows = conn.execute(
                "SELECT DISTINCT acao FROM auditoria ORDER BY acao ASC"
            ).fetchall()

        total_24h = len(rows_24h)
        falhas_login_24h = sum(1 for r in rows_24h if r["acao"] == "login_falha")
        acoes_admin_24h = sum(1 for r in rows_24h if r["acao"] in _ACOES_ADMIN)
        modelos_pagos_24h = sum(1 for r in rows_24h if r["acao"] == "modelo_pago_usado")

        eventos = []
        for r in rows:
            ev = dict(r)
            ev["sucesso"] = bool(ev.get("sucesso"))
            ev["acao_rotulo"] = ROTULOS_ACOES.get(ev["acao"], ev["acao"])
            eventos.append(ev)

        acoes_disp = [
            {"id": str(r["acao"]), "rotulo": ROTULOS_ACOES.get(str(r["acao"]), str(r["acao"]))}
            for r in acoes_rows
        ]

        return {
            "ok": True,
            "eventos": eventos,
            "total_exibido": len(eventos),
            "resumo_24h": {
                "total": total_24h,
                "falhas_login": falhas_login_24h,
                "acoes_admin": acoes_admin_24h,
                "modelos_pagos": modelos_pagos_24h,
            },
            "acoes_disponiveis": acoes_disp,
        }
