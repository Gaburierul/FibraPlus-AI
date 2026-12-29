"""
Armazenamento local em SQLite (modo WAL) para conversas do Painel de Investigação NOC.

Salva histórico de sessões isoladas por ``conversa_id`` e ``dono``, mensagens,
modelo utilizado (NVIDIA NOC ou Gemini Helium/Neon para admin), ferramentas acionadas
e consumo de tokens em ``logs/painel_chat.sqlite3``.
"""
from __future__ import annotations

import json
import re
import sqlite3
import threading
import unicodedata
import uuid
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from noc.consulta import FUSO

RAIZ = Path(__file__).resolve().parent.parent
CAMINHO_DB_PADRAO = RAIZ / "logs" / "painel_chat.sqlite3"


CATEGORIAS_CONVERSA_VALIDAS = frozenset({"", "backbone", "ftth", "cliente", "borda", "externo"})
CORES_PASTA_VALIDAS = frozenset({"", "azul", "verde", "vermelho", "ambar", "roxo", "grafite"})
MAX_PASTAS_POR_USUARIO = 30
_NAO_INFORMADO = object()

_REGRAS_AUTOCATEGORIA: tuple[tuple[str, tuple[tuple[str, int], ...]], ...] = (
    (
        "borda",
        (
            (r"\bbgp\b", 5),
            (r"\bddos\b", 5),
            (r"\bflow\b", 4),
            (r"\brbl\b|\bblacklist\b", 5),
            (r"\bix\.?br\b|\bix-?sp\b|\btransito\b", 4),
            (r"\bedge\d*\b|\bborda\b|\brr0\d\b", 4),
            (r"\basn\b|\bas\d{4,6}\b|\bprefixo[s]?\b|\bpeer[s]?\b|\brpki\b", 3),
        ),
    ),
    (
        "cliente",
        (
            (r"\bixc\b|\bradacct\b|\bradius\b|\bassinante\b", 5),
            (r"\bcliente[s]?\b|\bcontrato\b|\bfatura\b|\bbloqueio\b", 4),
            (r"\bpppoe\b|\bbras\b|\blogin\b", 3),
            (r"\b(?:zteg|hwtc|fhtt|alcl)[0-9a-f]{4,}\b", 5),
            (r"\bserial\b|\bgpon\s*sn\b|#\d{3,}\b|\bo\.?s\.?\b", 3),
        ),
    ),
    (
        "ftth",
        (
            (r"\bsmartolt\b|\bgpon\b|\bepon\b|\bftth\b", 5),
            (r"\bolt\b|\bpon[s]?\b|\bonu[s]?\b|\bont[s]?\b", 4),
            (r"\bcto[s]?\b|\bodb[s]?\b|\bsplitter\b|\bdying\s*gasp\b", 4),
            (r"\blos\b|\bsinal\s*optico\b|\b1310\b|\b1490\b|\b-80\b|\b-90\b", 3),
        ),
    ),
    (
        "externo",
        (
            (r"\bdowndetector\b|\bsites?\s+externos?\b|\bservicos?\s+externos?\b", 5),
            (r"\byoutube\b|\bwhatsapp\b|\binstagram\b|\bfacebook\b|\btiktok\b|\bnetflix\b|\bpix\b", 4),
            (r"\bgoogle\b|\bcloudflare\b|\buol\b|\bglobo\b|\bunbound\b|\bdns\b|\bsonda[s]?\b", 3),
        ),
    ),
    (
        "backbone",
        (
            (r"\bbackbone\b|\bospf\b|\bmpls\b|\bcwdm\b|\bdwdm\b", 5),
            (r"\bflapping\b|\boscilac", 4),
            (r"\beth-?trunk\b|\bvlanif\b|\bx?gigabitethernet\b|\b100ge\b", 4),
            (r"\bpe0\d\b|\bpop[s]?\b|\banel\b|\bqsfp\b|\bsfp\b|\bcrc\b|\bdescarte[s]?\b|\bsaturac", 3),
            (r"\binfraestrutura\b|\binfra\b|\bzabbix\b|\bplantao\b|\bturno\b|\broteador\b|\bswitch\b", 2),
        ),
    ),
)


def _normalizar_sem_acento(texto: str) -> str:
    nfkd = unicodedata.normalize("NFKD", texto or "")
    return "".join(ch for ch in nfkd if not unicodedata.combining(ch)).lower()


def classificar_categoria_automatica(
    texto: str,
    anexos: list[dict[str, Any]] | None = None,
) -> str:
    """Infere automaticamente a categoria técnica mais provável da solicitação do chat."""
    partes = [str(texto or "")]
    for ax in anexos or []:
        if isinstance(ax, dict):
            partes.append(str(ax.get("nome_original") or ""))
    alvo = _normalizar_sem_acento(" ".join(partes))
    if not alvo.strip():
        return ""

    melhor_cat = ""
    melhor_score = 0
    for cat, regras in _REGRAS_AUTOCATEGORIA:
        score = 0
        for padrao, peso in regras:
            if re.search(padrao, alvo):
                score += peso
        if score > melhor_score:
            melhor_score = score
            melhor_cat = cat
    return melhor_cat if melhor_score >= 2 else ""


def _agora_iso() -> str:
    return datetime.now(FUSO).isoformat(timespec="seconds")


def normalizar_categoria_conversa(valor: str | None) -> str:
    limpo = (valor or "").strip().lower()
    return limpo if limpo in CATEGORIAS_CONVERSA_VALIDAS else ""


def normalizar_cor_pasta(valor: str | None) -> str:
    limpo = (valor or "").strip().lower()
    return limpo if limpo in CORES_PASTA_VALIDAS else ""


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
                CREATE TABLE IF NOT EXISTS pastas (
                    id TEXT PRIMARY KEY,
                    nome TEXT NOT NULL,
                    cor TEXT NOT NULL DEFAULT '',
                    dono TEXT NOT NULL DEFAULT 'admin',
                    criada_em TEXT NOT NULL,
                    atualizada_em TEXT NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS conversas (
                    id TEXT PRIMARY KEY,
                    titulo TEXT NOT NULL,
                    modelo TEXT NOT NULL,
                    dono TEXT NOT NULL DEFAULT 'admin',
                    fixada INTEGER NOT NULL DEFAULT 0,
                    categoria TEXT NOT NULL DEFAULT '',
                    pasta_id TEXT DEFAULT NULL,
                    criada_em TEXT NOT NULL,
                    atualizada_em TEXT NOT NULL
                )
                """
            )
            # Migração idempotente para bases criadas antes do controle de acesso por perfil, pin/tags e pastas.
            colunas = {r["name"] for r in conn.execute("PRAGMA table_info(conversas)").fetchall()}
            if "dono" not in colunas:
                conn.execute("ALTER TABLE conversas ADD COLUMN dono TEXT NOT NULL DEFAULT 'admin'")
            if "fixada" not in colunas:
                conn.execute("ALTER TABLE conversas ADD COLUMN fixada INTEGER NOT NULL DEFAULT 0")
            if "categoria" not in colunas:
                conn.execute("ALTER TABLE conversas ADD COLUMN categoria TEXT NOT NULL DEFAULT ''")
            if "pasta_id" not in colunas:
                conn.execute("ALTER TABLE conversas ADD COLUMN pasta_id TEXT DEFAULT NULL")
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
                "CREATE INDEX IF NOT EXISTS idx_conversas_pasta ON conversas(pasta_id)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_pastas_dono ON pastas(dono, nome)"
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

    # ------------------------------------------------------------------
    # Pastas personalizadas para organização de chats
    # ------------------------------------------------------------------

    def contar_pastas(self, dono: str) -> int:
        with self._lock, self._conectar() as conn:
            row = conn.execute(
                "SELECT COUNT(1) AS total FROM pastas WHERE dono = ?",
                ((dono or "admin").strip() or "admin",),
            ).fetchone()
        return int(row["total"]) if row else 0

    def criar_pasta(
        self,
        nome: str,
        *,
        dono: str = "admin",
        cor: str = "",
    ) -> dict[str, Any]:
        nome_limpo = " ".join((nome or "").split())[:50].strip()
        if not nome_limpo:
            raise ValueError("O nome da pasta não pode estar vazio.")
        dono_limpo = (dono or "admin").strip() or "admin"
        cor_limpa = normalizar_cor_pasta(cor)
        pid = f"fld_{uuid.uuid4().hex[:10]}"
        agora = _agora_iso()
        with self._lock, self._conectar() as conn:
            total = conn.execute(
                "SELECT COUNT(1) AS total FROM pastas WHERE dono = ?",
                (dono_limpo,),
            ).fetchone()
            if total and int(total["total"]) >= MAX_PASTAS_POR_USUARIO:
                raise ValueError(f"Limite máximo de {MAX_PASTAS_POR_USUARIO} pastas atingido.")
            conn.execute(
                "INSERT INTO pastas (id, nome, cor, dono, criada_em, atualizada_em) VALUES (?, ?, ?, ?, ?, ?)",
                (pid, nome_limpo, cor_limpa, dono_limpo, agora, agora),
            )
            conn.commit()
        return {
            "id": pid,
            "nome": nome_limpo,
            "cor": cor_limpa,
            "dono": dono_limpo,
            "criada_em": agora,
            "atualizada_em": agora,
            "total_conversas": 0,
        }

    def listar_pastas(self, *, dono: str | None = None) -> list[dict[str, Any]]:
        filtro_dono = (dono or "").strip() if dono is not None else ""
        where_sql = "WHERE p.dono = ?" if filtro_dono else ""
        params: list[Any] = [filtro_dono] if filtro_dono else []
        with self._lock, self._conectar() as conn:
            rows = conn.execute(
                f"""
                SELECT p.id, p.nome, p.cor, p.dono, p.criada_em, p.atualizada_em,
                       COUNT(c.id) AS total_conversas
                FROM pastas p
                LEFT JOIN conversas c ON c.pasta_id = p.id
                {where_sql}
                GROUP BY p.id
                ORDER BY LOWER(p.nome) ASC, p.criada_em ASC
                """,
                params,
            ).fetchall()
        return [dict(r) for r in rows]

    def obter_pasta(self, pasta_id: str) -> dict[str, Any] | None:
        with self._lock, self._conectar() as conn:
            row = conn.execute(
                """
                SELECT p.id, p.nome, p.cor, p.dono, p.criada_em, p.atualizada_em,
                       COUNT(c.id) AS total_conversas
                FROM pastas p
                LEFT JOIN conversas c ON c.pasta_id = p.id
                WHERE p.id = ?
                GROUP BY p.id
                """,
                (pasta_id,),
            ).fetchone()
        return dict(row) if row is not None else None

    def atualizar_pasta(
        self,
        pasta_id: str,
        *,
        nome: str | None = None,
        cor: str | None = None,
    ) -> dict[str, Any] | None:
        campos: list[str] = []
        valores: list[Any] = []
        if nome is not None:
            nome_limpo = " ".join(nome.split())[:50].strip()
            if not nome_limpo:
                raise ValueError("O nome da pasta não pode estar vazio.")
            campos.append("nome = ?")
            valores.append(nome_limpo)
        if cor is not None:
            campos.append("cor = ?")
            valores.append(normalizar_cor_pasta(cor))
        if not campos:
            return self.obter_pasta(pasta_id)
        campos.append("atualizada_em = ?")
        valores.append(_agora_iso())
        valores.append(pasta_id)
        with self._lock, self._conectar() as conn:
            cur = conn.execute(
                f"UPDATE pastas SET {', '.join(campos)} WHERE id = ?",
                valores,
            )
            conn.commit()
            if cur.rowcount == 0:
                return None
        return self.obter_pasta(pasta_id)

    def excluir_pasta(self, pasta_id: str) -> bool:
        """Exclui a pasta preservando todas as conversas (desvinculadas para ``pasta_id = NULL``)."""
        with self._lock, self._conectar() as conn:
            conn.execute("UPDATE conversas SET pasta_id = NULL WHERE pasta_id = ?", (pasta_id,))
            cur = conn.execute("DELETE FROM pastas WHERE id = ?", (pasta_id,))
            conn.commit()
            return cur.rowcount > 0

    # ------------------------------------------------------------------
    # Conversas
    # ------------------------------------------------------------------

    def criar_conversa(
        self,
        titulo: str = "Nova verificação",
        modelo: str = "gemini-4-helium",
        *,
        dono: str = "admin",
        categoria: str = "",
        fixada: bool = False,
        pasta_id: str | None = None,
    ) -> dict[str, Any]:
        cid = uuid.uuid4().hex[:12]
        agora = _agora_iso()
        titulo_limpo = " ".join((titulo or "Nova verificação").split())[:100] or "Nova verificação"
        dono_limpo = (dono or "admin").strip() or "admin"
        cat_limpa = normalizar_categoria_conversa(categoria)
        fix_int = 1 if fixada else 0
        pid = (pasta_id or "").strip() or None
        with self._lock, self._conectar() as conn:
            conn.execute(
                "INSERT INTO conversas (id, titulo, modelo, dono, fixada, categoria, pasta_id, criada_em, atualizada_em) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (cid, titulo_limpo, modelo, dono_limpo, fix_int, cat_limpa, pid, agora, agora),
            )
            conn.commit()
        return {
            "id": cid,
            "titulo": titulo_limpo,
            "modelo": modelo,
            "dono": dono_limpo,
            "fixada": bool(fix_int),
            "categoria": cat_limpa,
            "pasta_id": pid,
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
        categoria: str = "",
        somente_fixadas: bool = False,
        pasta_id: str = "",
    ) -> list[dict[str, Any]]:
        termo = (busca or "").strip().lower()
        lim = max(1, min(limite, 200))
        filtro_dono = (dono or "").strip() if dono is not None else ""
        filtro_cat = normalizar_categoria_conversa(categoria)
        filtro_pasta = (pasta_id or "").strip()
        conds: list[str] = []
        params: list[Any] = []
        if filtro_dono:
            conds.append("c.dono = ?")
            params.append(filtro_dono)
        if filtro_cat:
            conds.append("c.categoria = ?")
            params.append(filtro_cat)
        if somente_fixadas:
            conds.append("c.fixada = 1")
        if filtro_pasta == "__sem_pasta__":
            conds.append("(c.pasta_id IS NULL OR c.pasta_id = '')")
        elif filtro_pasta:
            conds.append("c.pasta_id = ?")
            params.append(filtro_pasta)
        if termo:
            like = f"%{termo}%"
            conds.append(
                "(LOWER(c.titulo) LIKE ? OR LOWER(c.categoria) LIKE ? OR EXISTS ("
                "SELECT 1 FROM mensagens m2 WHERE m2.conversa_id = c.id AND LOWER(m2.conteudo) LIKE ?))"
            )
            params.extend([like, like, like])
        where_sql = f"WHERE {' AND '.join(conds)}" if conds else ""
        params.append(lim)
        with self._lock, self._conectar() as conn:
            rows = conn.execute(
                f"""
                SELECT c.id, c.titulo, c.modelo, c.dono, c.fixada, c.categoria, c.pasta_id,
                       c.criada_em, c.atualizada_em,
                       COUNT(m.id) AS total_mensagens
                FROM conversas c
                LEFT JOIN mensagens m ON m.conversa_id = c.id
                {where_sql}
                GROUP BY c.id
                ORDER BY c.fixada DESC, c.atualizada_em DESC
                LIMIT ?
                """,
                params,
            ).fetchall()
        saida = []
        for r in rows:
            item = dict(r)
            item["fixada"] = bool(item.get("fixada"))
            item["categoria"] = str(item.get("categoria") or "")
            item["pasta_id"] = item.get("pasta_id") or None
            saida.append(item)
        return saida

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
                "SELECT id, titulo, modelo, dono, fixada, categoria, pasta_id, criada_em, atualizada_em "
                "FROM conversas WHERE id = ?",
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
        dados["fixada"] = bool(dados.get("fixada"))
        dados["categoria"] = str(dados.get("categoria") or "")
        dados["pasta_id"] = dados.get("pasta_id") or None
        dados["mensagens"] = mensagens
        return dados

    def atualizar_conversa(
        self,
        conversa_id: str,
        *,
        titulo: str | None = None,
        modelo: str | None = None,
        fixada: bool | None = None,
        categoria: str | None = None,
        pasta_id: Any = _NAO_INFORMADO,
    ) -> bool:
        campos: list[str] = []
        valores: list[Any] = []
        tocar_timestamp = False
        if titulo is not None:
            limpo = " ".join(titulo.split())[:100]
            if limpo:
                campos.append("titulo = ?")
                valores.append(limpo)
                tocar_timestamp = True
        if modelo is not None:
            campos.append("modelo = ?")
            valores.append(modelo)
            tocar_timestamp = True
        if fixada is not None:
            campos.append("fixada = ?")
            valores.append(1 if fixada else 0)
        if categoria is not None:
            campos.append("categoria = ?")
            valores.append(normalizar_categoria_conversa(categoria))
        if pasta_id is not _NAO_INFORMADO:
            pid = (str(pasta_id).strip() if pasta_id else "") or None
            campos.append("pasta_id = ?")
            valores.append(pid)
        if not campos:
            return False
        if tocar_timestamp:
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

    def preparar_regeneracao_ultimo_turno(
        self,
        conversa_id: str,
        *,
        novo_conteudo: str | None = None,
        modelo: str | None = None,
    ) -> dict[str, Any] | None:
        """Remove respostas posteriores à última pergunta do usuário e opcionalmente edita o texto dela.

        Preserva eventuais anexos já vinculados àquela última mensagem do usuário e retorna
        o histórico anterior + pergunta + anexos internos prontos para reexecução.
        """
        agora = _agora_iso()
        with self._lock, self._conectar() as conn:
            msgs = conn.execute(
                """
                SELECT id, papel, conteudo, modelo, ferramentas_json, tokens_json, criada_em
                FROM mensagens
                WHERE conversa_id = ?
                ORDER BY id ASC
                """,
                (conversa_id,),
            ).fetchall()
            idx_ult_user = -1
            for idx, m in enumerate(msgs):
                if m["papel"] == "user":
                    idx_ult_user = idx
            if idx_ult_user == -1:
                return None

            ult_user = msgs[idx_ult_user]
            ult_user_id = int(ult_user["id"])
            pergunta_final = (
                novo_conteudo.strip()
                if (novo_conteudo is not None and novo_conteudo.strip())
                else str(ult_user["conteudo"] or "").strip()
            )
            if not pergunta_final:
                return None

            # Apaga mensagens posteriores (respostas antigas do assistente do último turno)
            conn.execute(
                "DELETE FROM mensagens WHERE conversa_id = ? AND id > ?",
                (conversa_id, ult_user_id),
            )
            if novo_conteudo is not None and novo_conteudo.strip():
                conn.execute(
                    "UPDATE mensagens SET conteudo = ?, modelo = COALESCE(NULLIF(?, ''), modelo) WHERE id = ?",
                    (pergunta_final, modelo or "", ult_user_id),
                )
            elif modelo:
                conn.execute(
                    "UPDATE mensagens SET modelo = ? WHERE id = ?",
                    (modelo, ult_user_id),
                )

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
            conn.commit()

        anexos_por_msg_pub: dict[int, list[dict[str, Any]]] = {}
        anexos_ult_interno: list[dict[str, Any]] = []
        for ar in anexos_rows:
            mid = int(ar["mensagem_id"])
            if mid == ult_user_id:
                anexos_ult_interno.append(self._serializar_anexo(ar, incluir_interno=True))
            elif mid < ult_user_id:
                anexos_por_msg_pub.setdefault(mid, []).append(
                    self._serializar_anexo(ar, incluir_interno=False)
                )

        historico_anterior: list[dict[str, Any]] = []
        for m in msgs[:idx_ult_user]:
            try:
                ferramentas = json.loads(m["ferramentas_json"] or "[]")
            except ValueError:
                ferramentas = []
            try:
                tokens = json.loads(m["tokens_json"] or "{}")
            except ValueError:
                tokens = {}
            historico_anterior.append({
                "id": m["id"],
                "papel": m["papel"],
                "conteudo": m["conteudo"],
                "modelo": m["modelo"],
                "ferramentas": ferramentas,
                "tokens": tokens,
                "anexos": anexos_por_msg_pub.get(int(m["id"]), []),
                "criada_em": m["criada_em"],
            })

        return {
            "mensagem_user_id": ult_user_id,
            "pergunta": pergunta_final,
            "historico_anterior": historico_anterior,
            "anexos_atuais": anexos_ult_interno,
        }

    def excluir_conversa(self, conversa_id: str) -> bool:
        with self._lock, self._conectar() as conn:
            cur = conn.execute("DELETE FROM conversas WHERE id = ?", (conversa_id,))
            conn.commit()
            return cur.rowcount > 0

    def transferir_dono(self, dono_antigo: str, dono_novo: str) -> dict[str, int]:
        """Transfere conversas, pastas e anexos ao renomear o login de um usuário."""
        antigo = (dono_antigo or "").strip()
        novo = (dono_novo or "").strip()
        if not antigo or not novo or antigo == novo:
            return {"conversas": 0, "pastas": 0, "anexos": 0}
        with self._lock, self._conectar() as conn:
            c1 = conn.execute("UPDATE conversas SET dono = ? WHERE dono = ?", (novo, antigo)).rowcount
            c2 = conn.execute("UPDATE pastas SET dono = ? WHERE dono = ?", (novo, antigo)).rowcount
            c3 = conn.execute("UPDATE anexos SET dono = ? WHERE dono = ?", (novo, antigo)).rowcount
            conn.commit()
        return {"conversas": int(c1), "pastas": int(c2), "anexos": int(c3)}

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
