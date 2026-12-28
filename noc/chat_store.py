"""
Armazenamento local em SQLite (modo WAL) para conversas do Painel de Investigação NOC.

Salva histórico de sessões isoladas por ``conversa_id`` e ``dono``, mensagens,
modelo utilizado (NVIDIA NOC ou Gemini Hydrogen/Neon para admin), ferramentas acionadas
e consumo de tokens em ``logs/painel_chat.sqlite3``.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from noc.consulta import FUSO

RAIZ = Path(__file__).resolve().parent.parent
CAMINHO_DB_PADRAO = RAIZ / "logs" / "painel_chat.sqlite3"


def _agora_iso() -> str:
    return datetime.now(FUSO).isoformat(timespec="seconds")


class ChatStore:
    """Persistência thread-safe de conversas do painel NOC em SQLite."""

    def __init__(self, caminho: Path | str | None = None):
        self.caminho = Path(caminho) if caminho is not None else CAMINHO_DB_PADRAO
        self.caminho.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._inicializar()

    @contextmanager
    def _conectar(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.caminho, timeout=15)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=10000")
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA foreign_keys=ON")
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
                CREATE TABLE IF NOT EXISTS conversas (
                    id TEXT PRIMARY KEY,
                    titulo TEXT NOT NULL,
                    modelo TEXT NOT NULL,
                    dono TEXT NOT NULL DEFAULT 'admin',
                    criada_em TEXT NOT NULL,
                    atualizada_em TEXT NOT NULL
                )
                """
            )
            # Migração idempotente para bases criadas antes do controle de acesso por perfil.
            colunas = {r["name"] for r in conn.execute("PRAGMA table_info(conversas)").fetchall()}
            if "dono" not in colunas:
                conn.execute("ALTER TABLE conversas ADD COLUMN dono TEXT NOT NULL DEFAULT 'admin'")
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS mensagens (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    conversa_id TEXT NOT NULL,
                    papel TEXT NOT NULL,
                    conteudo TEXT NOT NULL,
                    modelo TEXT NOT NULL DEFAULT '',
                    ferramentas_json TEXT NOT NULL DEFAULT '[]',
                    tokens_json TEXT NOT NULL DEFAULT '{}',
                    criada_em TEXT NOT NULL,
                    FOREIGN KEY (conversa_id) REFERENCES conversas(id) ON DELETE CASCADE
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_mensagens_conversa ON mensagens(conversa_id, id)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_conversas_dono ON conversas(dono, atualizada_em DESC)"
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS anexos (
                    id TEXT PRIMARY KEY,
                    conversa_id TEXT NOT NULL,
                    mensagem_id INTEGER,
                    dono TEXT NOT NULL DEFAULT 'admin',
                    nome_original TEXT NOT NULL,
                    mime_type TEXT NOT NULL,
                    categoria TEXT NOT NULL,
                    tamanho_bytes INTEGER NOT NULL,
                    largura INTEGER,
                    altura INTEGER,
                    caminho_relativo TEXT NOT NULL,
                    texto_extraido TEXT NOT NULL DEFAULT '',
                    metadados_json TEXT NOT NULL DEFAULT '{}',
                    criada_em TEXT NOT NULL,
                    FOREIGN KEY (conversa_id) REFERENCES conversas(id) ON DELETE CASCADE,
                    FOREIGN KEY (mensagem_id) REFERENCES mensagens(id) ON DELETE CASCADE
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_anexos_conversa ON anexos(conversa_id, criada_em)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_anexos_mensagem ON anexos(mensagem_id)"
            )
            conn.commit()

    def criar_conversa(
        self,
        titulo: str = "Nova verificação",
        modelo: str = "gemini-4-hydrogen",
        *,
        dono: str = "admin",
    ) -> dict[str, Any]:
        cid = uuid.uuid4().hex[:12]
        agora = _agora_iso()
        titulo_limpo = " ".join((titulo or "Nova verificação").split())[:100] or "Nova verificação"
        dono_limpo = (dono or "admin").strip() or "admin"
        with self._lock, self._conectar() as conn:
            conn.execute(
                "INSERT INTO conversas (id, titulo, modelo, dono, criada_em, atualizada_em) VALUES (?, ?, ?, ?, ?, ?)",
                (cid, titulo_limpo, modelo, dono_limpo, agora, agora),
            )
            conn.commit()
        return {
            "id": cid,
            "titulo": titulo_limpo,
            "modelo": modelo,
            "dono": dono_limpo,
            "criada_em": agora,
            "atualizada_em": agora,
            "total_mensagens": 0,
        }

    def listar_conversas(
        self,
        busca: str = "",
        limite: int = 60,
        *,
        dono: str | None = None,
    ) -> list[dict[str, Any]]:
        termo = (busca or "").strip().lower()
        lim = max(1, min(limite, 200))
        filtro_dono = (dono or "").strip() if dono is not None else ""
        conds: list[str] = []
        params: list[Any] = []
        if filtro_dono:
            conds.append("c.dono = ?")
            params.append(filtro_dono)
        if termo:
            like = f"%{termo}%"
            conds.append(
                "(LOWER(c.titulo) LIKE ? OR EXISTS ("
                "SELECT 1 FROM mensagens m2 WHERE m2.conversa_id = c.id AND LOWER(m2.conteudo) LIKE ?))"
            )
            params.extend([like, like])
        where_sql = f"WHERE {' AND '.join(conds)}" if conds else ""
        params.append(lim)
        with self._lock, self._conectar() as conn:
            rows = conn.execute(
                f"""
                SELECT c.id, c.titulo, c.modelo, c.dono, c.criada_em, c.atualizada_em,
                       COUNT(m.id) AS total_mensagens
                FROM conversas c
                LEFT JOIN mensagens m ON m.conversa_id = c.id
                {where_sql}
                GROUP BY c.id
                ORDER BY c.atualizada_em DESC
                LIMIT ?
                """,
                params,
            ).fetchall()
        return [dict(r) for r in rows]

    @staticmethod
    def _serializar_anexo(row: sqlite3.Row, *, incluir_interno: bool = False) -> dict[str, Any]:
        try:
            meta = json.loads(row["metadados_json"] or "{}")
            if not isinstance(meta, dict):
                meta = {}
        except ValueError:
            meta = {}
        dados: dict[str, Any] = {
            "id": row["id"],
            "conversa_id": row["conversa_id"],
            "mensagem_id": row["mensagem_id"],
            "nome_original": row["nome_original"],
            "mime_type": row["mime_type"],
            "categoria": row["categoria"],
            "tamanho_bytes": int(row["tamanho_bytes"] or 0),
            "largura": row["largura"],
            "altura": row["altura"],
            "metadados": meta,
            "criada_em": row["criada_em"],
            "url": f"/api/conversas/{row['conversa_id']}/anexos/{row['id']}",
        }
        if incluir_interno:
            dados["dono"] = row["dono"]
            dados["caminho_relativo"] = row["caminho_relativo"]
            dados["texto_extraido"] = row["texto_extraido"] or ""
        return dados

    def obter_conversa(self, conversa_id: str) -> dict[str, Any] | None:
        with self._lock, self._conectar() as conn:
            row = conn.execute(
                "SELECT id, titulo, modelo, dono, criada_em, atualizada_em FROM conversas WHERE id = ?",
                (conversa_id,),
            ).fetchone()
            if row is None:
                return None
            msgs = conn.execute(
                """
                SELECT id, papel, conteudo, modelo, ferramentas_json, tokens_json, criada_em
                FROM mensagens
                WHERE conversa_id = ?
                ORDER BY id ASC
                """,
                (conversa_id,),
            ).fetchall()
            anexos_rows = conn.execute(
                """
                SELECT id, conversa_id, mensagem_id, dono, nome_original, mime_type, categoria,
                       tamanho_bytes, largura, altura, caminho_relativo, texto_extraido,
                       metadados_json, criada_em
                FROM anexos
                WHERE conversa_id = ? AND mensagem_id IS NOT NULL
                ORDER BY criada_em ASC, id ASC
                """,
                (conversa_id,),
            ).fetchall()

        anexos_por_msg: dict[int, list[dict[str, Any]]] = {}
        for ar in anexos_rows:
            mid = ar["mensagem_id"]
            if mid is not None:
                anexos_por_msg.setdefault(int(mid), []).append(
                    self._serializar_anexo(ar, incluir_interno=False)
                )

        mensagens = []
        for m in msgs:
            try:
                ferramentas = json.loads(m["ferramentas_json"] or "[]")
            except ValueError:
                ferramentas = []
            try:
                tokens = json.loads(m["tokens_json"] or "{}")
            except ValueError:
                tokens = {}
            mensagens.append({
                "id": m["id"],
                "papel": m["papel"],
                "conteudo": m["conteudo"],
                "modelo": m["modelo"],
                "ferramentas": ferramentas,
                "tokens": tokens,
                "anexos": anexos_por_msg.get(int(m["id"]), []),
                "criada_em": m["criada_em"],
            })

        dados = dict(row)
        dados["mensagens"] = mensagens
        return dados

    def atualizar_conversa(
        self,
        conversa_id: str,
        *,
        titulo: str | None = None,
        modelo: str | None = None,
    ) -> bool:
        campos: list[str] = []
        valores: list[Any] = []
        if titulo is not None:
            limpo = " ".join(titulo.split())[:100]
            if limpo:
                campos.append("titulo = ?")
                valores.append(limpo)
        if modelo is not None:
            campos.append("modelo = ?")
            valores.append(modelo)
        if not campos:
            return False
        campos.append("atualizada_em = ?")
        valores.append(_agora_iso())
        valores.append(conversa_id)
        with self._lock, self._conectar() as conn:
            cur = conn.execute(
                f"UPDATE conversas SET {', '.join(campos)} WHERE id = ?",
                valores,
            )
            conn.commit()
            return cur.rowcount > 0

    def excluir_conversa(self, conversa_id: str) -> bool:
        with self._lock, self._conectar() as conn:
            cur = conn.execute("DELETE FROM conversas WHERE id = ?", (conversa_id,))
            conn.commit()
            return cur.rowcount > 0

    def salvar_mensagem(
        self,
        conversa_id: str,
        papel: str,
        conteudo: str,
        *,
        modelo: str = "",
        ferramentas: list[dict[str, Any]] | None = None,
        tokens: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        agora = _agora_iso()
        ferr_json = json.dumps(ferramentas or [], ensure_ascii=False)
        tok_json = json.dumps(tokens or {}, ensure_ascii=False)
        with self._lock, self._conectar() as conn:
            cur = conn.execute(
                """
                INSERT INTO mensagens (conversa_id, papel, conteudo, modelo, ferramentas_json, tokens_json, criada_em)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (conversa_id, papel, conteudo, modelo, ferr_json, tok_json, agora),
            )
            msg_id = cur.lastrowid
            if modelo:
                conn.execute(
                    "UPDATE conversas SET atualizada_em = ?, modelo = ? WHERE id = ?",
                    (agora, modelo, conversa_id),
                )
            else:
                conn.execute(
                    "UPDATE conversas SET atualizada_em = ? WHERE id = ?",
                    (agora, conversa_id),
                )
            conn.commit()
        return {
            "id": msg_id,
            "papel": papel,
            "conteudo": conteudo,
            "modelo": modelo,
            "ferramentas": ferramentas or [],
            "tokens": tokens or {},
            "anexos": [],
            "criada_em": agora,
        }

    # ------------------------------------------------------------------
    # Anexos de conversa/mensagem
    # ------------------------------------------------------------------

    def salvar_anexo(
        self,
        *,
        anexo_id: str,
        conversa_id: str,
        dono: str,
        nome_original: str,
        mime_type: str,
        categoria: str,
        tamanho_bytes: int,
        caminho_relativo: str,
        largura: int | None = None,
        altura: int | None = None,
        texto_extraido: str = "",
        metadados: dict[str, Any] | None = None,
        mensagem_id: int | None = None,
    ) -> dict[str, Any]:
        agora = _agora_iso()
        meta_json = json.dumps(metadados or {}, ensure_ascii=False)
        with self._lock, self._conectar() as conn:
            conn.execute(
                """
                INSERT INTO anexos (
                    id, conversa_id, mensagem_id, dono, nome_original, mime_type, categoria,
                    tamanho_bytes, largura, altura, caminho_relativo, texto_extraido,
                    metadados_json, criada_em
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    anexo_id,
                    conversa_id,
                    mensagem_id,
                    (dono or "admin").strip() or "admin",
                    nome_original,
                    mime_type,
                    categoria,
                    int(tamanho_bytes),
                    largura,
                    altura,
                    caminho_relativo,
                    texto_extraido or "",
                    meta_json,
                    agora,
                ),
            )
            row = conn.execute(
                """
                SELECT id, conversa_id, mensagem_id, dono, nome_original, mime_type, categoria,
                       tamanho_bytes, largura, altura, caminho_relativo, texto_extraido,
                       metadados_json, criada_em
                FROM anexos
                WHERE id = ?
                """,
                (anexo_id,),
            ).fetchone()
            conn.commit()
        return self._serializar_anexo(row, incluir_interno=False) if row else {}

    def contar_anexos_conversa(self, conversa_id: str) -> int:
        with self._lock, self._conectar() as conn:
            row = conn.execute(
                "SELECT COUNT(1) AS total FROM anexos WHERE conversa_id = ?",
                (conversa_id,),
            ).fetchone()
        return int(row["total"]) if row else 0

    def total_bytes_anexos(self) -> int:
        with self._lock, self._conectar() as conn:
            row = conn.execute(
                "SELECT COALESCE(SUM(tamanho_bytes), 0) AS total FROM anexos"
            ).fetchone()
        return int(row["total"]) if row else 0

    def obter_anexo(
        self,
        anexo_id: str,
        *,
        conversa_id: str | None = None,
        incluir_interno: bool = False,
    ) -> dict[str, Any] | None:
        sql = (
            "SELECT id, conversa_id, mensagem_id, dono, nome_original, mime_type, categoria, "
            "tamanho_bytes, largura, altura, caminho_relativo, texto_extraido, metadados_json, criada_em "
            "FROM anexos WHERE id = ?"
        )
        params: list[Any] = [anexo_id]
        if conversa_id is not None:
            sql += " AND conversa_id = ?"
            params.append(conversa_id)
        with self._lock, self._conectar() as conn:
            row = conn.execute(sql, params).fetchone()
        if row is None:
            return None
        return self._serializar_anexo(row, incluir_interno=incluir_interno)

    def obter_anexos_por_ids(
        self,
        conversa_id: str,
        anexo_ids: list[str],
        *,
        somente_livres: bool = False,
        incluir_interno: bool = False,
    ) -> list[dict[str, Any]]:
        ids_limpos = list(dict.fromkeys(str(i).strip() for i in anexo_ids if str(i).strip()))
        if not ids_limpos:
            return []
        placeholders = ",".join("?" for _ in ids_limpos)
        cond_livre = " AND mensagem_id IS NULL" if somente_livres else ""
        sql = (
            "SELECT id, conversa_id, mensagem_id, dono, nome_original, mime_type, categoria, "
            "tamanho_bytes, largura, altura, caminho_relativo, texto_extraido, metadados_json, criada_em "
            f"FROM anexos WHERE conversa_id = ? AND id IN ({placeholders}){cond_livre}"
        )
        with self._lock, self._conectar() as conn:
            rows = conn.execute(sql, [conversa_id, *ids_limpos]).fetchall()
        por_id = {r["id"]: self._serializar_anexo(r, incluir_interno=incluir_interno) for r in rows}
        return [por_id[i] for i in ids_limpos if i in por_id]

    def vincular_anexos_mensagem(
        self,
        conversa_id: str,
        mensagem_id: int,
        anexo_ids: list[str],
    ) -> list[dict[str, Any]]:
        ids_limpos = list(dict.fromkeys(str(i).strip() for i in anexo_ids if str(i).strip()))
        if not ids_limpos:
            return []
        placeholders = ",".join("?" for _ in ids_limpos)
        with self._lock, self._conectar() as conn:
            conn.execute(
                f"""
                UPDATE anexos
                SET mensagem_id = ?
                WHERE conversa_id = ? AND mensagem_id IS NULL AND id IN ({placeholders})
                """,
                [int(mensagem_id), conversa_id, *ids_limpos],
            )
            rows = conn.execute(
                f"""
                SELECT id, conversa_id, mensagem_id, dono, nome_original, mime_type, categoria,
                       tamanho_bytes, largura, altura, caminho_relativo, texto_extraido,
                       metadados_json, criada_em
                FROM anexos
                WHERE conversa_id = ? AND mensagem_id = ? AND id IN ({placeholders})
                """,
                [conversa_id, int(mensagem_id), *ids_limpos],
            ).fetchall()
            conn.commit()
        por_id = {r["id"]: self._serializar_anexo(r, incluir_interno=True) for r in rows}
        return [por_id[i] for i in ids_limpos if i in por_id]

    def excluir_anexo(
        self,
        anexo_id: str,
        conversa_id: str,
        *,
        somente_livre: bool = True,
    ) -> dict[str, Any] | None:
        cond = " AND mensagem_id IS NULL" if somente_livre else ""
        with self._lock, self._conectar() as conn:
            row = conn.execute(
                f"""
                SELECT id, conversa_id, mensagem_id, dono, nome_original, mime_type, categoria,
                       tamanho_bytes, largura, altura, caminho_relativo, texto_extraido,
                       metadados_json, criada_em
                FROM anexos
                WHERE id = ? AND conversa_id = ?{cond}
                """,
                (anexo_id, conversa_id),
            ).fetchone()
            if row is None:
                return None
            conn.execute("DELETE FROM anexos WHERE id = ? AND conversa_id = ?", (anexo_id, conversa_id))
            conn.commit()
        return self._serializar_anexo(row, incluir_interno=True)

    def limpar_anexos_orfaos(self, ttl_segundos: int = 7200) -> list[str]:
        """Remove anexos pendentes (sem mensagem vinculada) mais antigos que ``ttl_segundos``."""
        corte = (datetime.now(FUSO) - timedelta(seconds=max(60, int(ttl_segundos)))).isoformat(
            timespec="seconds"
        )
        with self._lock, self._conectar() as conn:
            rows = conn.execute(
                """
                SELECT id, caminho_relativo
                FROM anexos
                WHERE mensagem_id IS NULL AND criada_em < ?
                """,
                (corte,),
            ).fetchall()
            if not rows:
                return []
            ids = [r["id"] for r in rows]
            placeholders = ",".join("?" for _ in ids)
            conn.execute(f"DELETE FROM anexos WHERE id IN ({placeholders})", ids)
            conn.commit()
        return [str(r["caminho_relativo"]) for r in rows if r["caminho_relativo"]]
