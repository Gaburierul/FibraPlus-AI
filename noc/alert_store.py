"""
Persistência local em SQLite (modo WAL) para alertas enviados ao Telegram.

Responsabilidades:
- Gerar códigos sequenciais únicos e rastreáveis (``ALT_0001``, ``ALT_0002``, ...)
  para exibição como hashtag clicável no Telegram (``#ALT_0042``).
- Vincular automaticamente problemas abertos com suas atualizações e normalizações
  (incluindo o ``telegram_message_id`` da mensagem original para ``reply_to_message_id``).
- Manter histórico pesquisável de incidentes e envios em ``logs/noc_alertas.sqlite3``.
"""
from __future__ import annotations

import json
import sqlite3
import threading
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from noc.consulta import FUSO
from noc.correlator import Correlacao, Ocorrencia
from noc.parser import Alerta, normalizar

RAIZ = Path(__file__).resolve().parent.parent
CAMINHO_ALERTAS_DB_PADRAO = RAIZ / "logs" / "noc_alertas.sqlite3"


def _agora_iso() -> str:
    return datetime.now(FUSO).isoformat(timespec="seconds")


def chave_alerta(alerta: Alerta) -> str:
    """Chave canônica usada para casar abertura e normalização de um mesmo alerta."""
    origem = (alerta.origem or "ZABBIX").strip().upper() or "ZABBIX"
    equip = (alerta.equipamento or "").strip().lower()
    ident = alerta.tags.get("item_chave") or alerta.problema or ""
    return f"{origem}|{equip}|{normalizar(ident)}"


def chave_ocorrencia(ocorrencia: Ocorrencia) -> str:
    """Chave canônica equivalente à de ``chave_alerta`` para uma ``Ocorrencia`` consolidada."""
    origens = getattr(ocorrencia, "origens", None) or []
    origem = (origens[0] if origens else "ZABBIX").strip().upper() or "ZABBIX"
    equip = (ocorrencia.equipamento or "").strip().lower()
    ident = (ocorrencia.tags or {}).get("item_chave") or ocorrencia.problema or ""
    return f"{origem}|{equip}|{normalizar(ident)}"


def formatar_codigo_alerta(numero: int) -> str:
    return f"ALT_{numero:04d}"


def _formatar_duracao_segundos(segundos: float) -> str:
    total = max(0, int(round(segundos)))
    dias, resto = divmod(total, 86400)
    horas, resto = divmod(resto, 3600)
    minutos, segs = divmod(resto, 60)
    partes: list[str] = []
    if dias:
        partes.append(f"{dias}d")
    if horas:
        partes.append(f"{horas}h")
    if minutos:
        partes.append(f"{minutos}m")
    if segs or not partes:
        partes.append(f"{segs}s")
    return " ".join(partes)


class AlertStore:
    """Repositório thread-safe em SQLite para rastreamento de alertas `#ALT_XXXX`."""

    def __init__(self, caminho: Path | str | None = None):
        self.caminho = Path(caminho) if caminho is not None else CAMINHO_ALERTAS_DB_PADRAO
        self.caminho.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._inicializar()

    @contextmanager
    def _conectar(self) -> Iterator[sqlite3.Connection]:
        conn = sqlite3.connect(self.caminho, timeout=15)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=10000")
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
                CREATE TABLE IF NOT EXISTS sequencia (
                    chave TEXT PRIMARY KEY,
                    ultimo_numero INTEGER NOT NULL
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS alertas_incidentes (
                    codigo TEXT PRIMARY KEY,
                    chave TEXT NOT NULL,
                    origem TEXT NOT NULL,
                    equipamento TEXT NOT NULL,
                    ip TEXT NOT NULL DEFAULT '',
                    problema TEXT NOT NULL,
                    categoria TEXT NOT NULL DEFAULT 'OUTROS',
                    severidade INTEGER NOT NULL DEFAULT -1,
                    classificacao TEXT NOT NULL DEFAULT 'ALERTA',
                    status TEXT NOT NULL,
                    ocorrencias_acumuladas INTEGER NOT NULL DEFAULT 1,
                    aberto_em TEXT NOT NULL,
                    atualizado_em TEXT NOT NULL,
                    resolvido_em TEXT,
                    duracao TEXT NOT NULL DEFAULT '',
                    telegram_message_id INTEGER,
                    ultimo_telegram_message_id INTEGER
                )
                """
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_alertas_chave_status ON alertas_incidentes(chave, status)"
            )
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_alertas_atualizado ON alertas_incidentes(atualizado_em DESC)"
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS alertas_envios (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    enviado_em TEXT NOT NULL,
                    origens_json TEXT NOT NULL DEFAULT '[]',
                    codigos_json TEXT NOT NULL DEFAULT '[]',
                    codigos_resolvidos_json TEXT NOT NULL DEFAULT '[]',
                    acao TEXT NOT NULL,
                    formato TEXT NOT NULL DEFAULT 'html',
                    classificacao TEXT NOT NULL DEFAULT 'ALERTA',
                    total_alertas INTEGER NOT NULL DEFAULT 1,
                    ativos INTEGER NOT NULL DEFAULT 0,
                    resolvidos INTEGER NOT NULL DEFAULT 0,
                    telegram_message_id INTEGER,
                    reply_to_message_id INTEGER,
                    caracteres INTEGER NOT NULL DEFAULT 0,
                    resumo_texto TEXT NOT NULL DEFAULT '',
                    mensagem_html TEXT NOT NULL DEFAULT ''
                )
                """
            )
            colunas_envios = {
                str(r["name"])
                for r in conn.execute("PRAGMA table_info(alertas_envios)").fetchall()
            }
            migracoes = [
                ("codigos_resolvidos_json", "TEXT NOT NULL DEFAULT '[]'"),
                ("classificacao", "TEXT NOT NULL DEFAULT 'ALERTA'"),
                ("total_alertas", "INTEGER NOT NULL DEFAULT 1"),
                ("ativos", "INTEGER NOT NULL DEFAULT 0"),
                ("resolvidos", "INTEGER NOT NULL DEFAULT 0"),
                ("mensagem_html", "TEXT NOT NULL DEFAULT ''"),
            ]
            for col, definicao in migracoes:
                if col not in colunas_envios:
                    conn.execute(f"ALTER TABLE alertas_envios ADD COLUMN {col} {definicao}")
            conn.execute(
                "CREATE INDEX IF NOT EXISTS idx_envios_data ON alertas_envios(enviado_em DESC)"
            )

    def _proximo_codigo(self, conn: sqlite3.Connection) -> str:
        row = conn.execute(
            "SELECT ultimo_numero FROM sequencia WHERE chave = 'ALT'"
        ).fetchone()
        proximo = (int(row["ultimo_numero"]) + 1) if row else 1
        conn.execute(
            "INSERT OR REPLACE INTO sequencia (chave, ultimo_numero) VALUES ('ALT', ?)",
            (proximo,),
        )
        return formatar_codigo_alerta(proximo)

    def buscar_aberto_por_chave(self, chave: str) -> dict[str, Any] | None:
        if not chave:
            return None
        with self._lock, self._conectar() as conn:
            row = conn.execute(
                """
                SELECT * FROM alertas_incidentes
                WHERE chave = ? AND status != 'RESOLVIDO'
                ORDER BY aberto_em DESC, rowid DESC
                LIMIT 1
                """,
                (chave,),
            ).fetchone()
            return dict(row) if row else None

    def tem_incidente_aberto(self, alerta: Alerta) -> bool:
        return self.buscar_aberto_por_chave(chave_alerta(alerta)) is not None

    def obter_por_codigo(self, codigo: str) -> dict[str, Any] | None:
        alvo = (codigo or "").strip().lstrip("#").upper()
        if not alvo:
            return None
        with self._lock, self._conectar() as conn:
            row = conn.execute(
                "SELECT * FROM alertas_incidentes WHERE codigo = ?",
                (alvo,),
            ).fetchone()
            return dict(row) if row else None

    def buscar_ativos_mesma_area(
        self,
        equipamentos: list[str],
        sites: list[str] | None = None,
        *,
        excluir_codigos: set[str] | None = None,
        limite: int = 5,
    ) -> list[dict[str, Any]]:
        """Retorna incidentes já abertos anteriormente no mesmo equipamento ou POP/site."""
        eqs_norm = {e.strip().lower() for e in (equipamentos or []) if (e or "").strip()}
        prefixos_site = {
            s.strip().upper()
            for s in (sites or [])
            if (s or "").strip() and s.strip().upper() not in {"?", "DESCONHECIDO", "CPE"}
        }
        excl = {c.strip().lstrip("#").upper() for c in (excluir_codigos or set()) if c}
        if not eqs_norm and not prefixos_site:
            return []

        with self._lock, self._conectar() as conn:
            rows = conn.execute(
                """
                SELECT codigo, equipamento, problema, categoria, status, aberto_em, atualizado_em
                FROM alertas_incidentes
                WHERE status != 'RESOLVIDO'
                  AND UPPER(COALESCE(categoria, '')) != 'CLIENTE'
                  AND LOWER(COALESCE(problema, '')) NOT LIKE 'cliente:%'
                ORDER BY atualizado_em DESC, codigo DESC
                LIMIT 120
                """
            ).fetchall()

        achados: list[dict[str, Any]] = []
        for r in rows:
            cod = str(r["codigo"] or "").upper()
            if cod in excl:
                continue
            eq = str(r["equipamento"] or "")
            eq_low = eq.strip().lower()
            eq_up = eq.strip().upper()
            mesmo_eq = eq_low in eqs_norm
            mesmo_site = any(
                eq_up.startswith(pref + "-") or eq_up == pref
                for pref in prefixos_site
            )
            if not (mesmo_eq or mesmo_site):
                continue
            achados.append({
                "codigo": cod,
                "equipamento": eq,
                "problema": str(r["problema"] or ""),
                "categoria": str(r["categoria"] or ""),
                "status": str(r["status"] or "ATIVO"),
                "aberto_em": str(r["aberto_em"] or ""),
                "mesmo_equipamento": mesmo_eq,
            })
            if len(achados) >= max(1, min(limite, 10)):
                break
        # Prioriza incidentes do mesmo equipamento antes de outros equipamentos do mesmo POP
        achados.sort(key=lambda x: (0 if x["mesmo_equipamento"] else 1, x["aberto_em"]), reverse=False)
        return achados[:limite]

    def vincular_correlacao(self, correlacao: Correlacao) -> dict[str, Any]:
        """Atribui/reutiliza códigos ``ALT_XXXX`` para cada ocorrência do lote.

        Atualiza ``o.codigo_alerta`` e ``o.reply_to_message_id`` in-place e retorna
        um resumo com os códigos vinculados e o ``reply_to_message_id`` sugerido
        para o envio consolidado no Telegram.
        """
        agora = _agora_iso()
        codigos: list[str] = []
        codigos_reabertos_ou_resolvidos: list[str] = []
        reply_candidatos_resolvidos: list[int] = []
        reply_candidatos_ativos: list[int] = []

        with self._lock, self._conectar() as conn:
            for o in correlacao.ocorrencias:
                chave = chave_ocorrencia(o)
                origens = getattr(o, "origens", None) or []
                origem = (origens[0] if origens else "ZABBIX").strip().upper() or "ZABBIX"
                inicio_iso = o.inicio.isoformat(timespec="seconds") if o.inicio else agora
                fim_iso = o.ultima_resolucao.isoformat(timespec="seconds") if o.ultima_resolucao else (
                    agora if o.estado == "RESOLVIDO" else None
                )
                duracao_txt = (o.duracoes[-1] if o.duracoes else "") or ""

                existente = conn.execute(
                    """
                    SELECT * FROM alertas_incidentes
                    WHERE chave = ? AND status != 'RESOLVIDO'
                    ORDER BY aberto_em DESC, rowid DESC
                    LIMIT 1
                    """,
                    (chave,),
                ).fetchone()

                if existente is not None:
                    codigo = str(existente["codigo"])
                    msg_id_abertura = existente["telegram_message_id"]
                    if not duracao_txt and o.estado == "RESOLVIDO":
                        try:
                            dt_ab = datetime.fromisoformat(str(existente["aberto_em"]))
                            dt_fim = datetime.fromisoformat(fim_iso or agora)
                            if dt_ab.tzinfo is None and dt_fim.tzinfo is not None:
                                dt_ab = dt_ab.replace(tzinfo=dt_fim.tzinfo)
                            elif dt_ab.tzinfo is not None and dt_fim.tzinfo is None:
                                dt_fim = dt_fim.replace(tzinfo=dt_ab.tzinfo)
                            duracao_txt = _formatar_duracao_segundos((dt_fim - dt_ab).total_seconds())
                        except ValueError:
                            duracao_txt = ""

                    novo_status = (
                        "RESOLVIDO"
                        if o.estado == "RESOLVIDO"
                        else ("OSCILANDO" if o.estado == "OSCILANDO" else "ATIVO")
                    )
                    conn.execute(
                        """
                        UPDATE alertas_incidentes
                        SET status = ?,
                            ocorrencias_acumuladas = ocorrencias_acumuladas + ?,
                            atualizado_em = ?,
                            resolvido_em = CASE WHEN ? = 'RESOLVIDO' THEN COALESCE(?, ?) ELSE resolvido_em END,
                            duracao = CASE WHEN ? != '' THEN ? ELSE duracao END,
                            severidade = CASE WHEN ? >= 0 THEN ? ELSE severidade END,
                            classificacao = ?
                        WHERE codigo = ?
                        """,
                        (
                            novo_status,
                            max(1, int(o.vezes or 1)),
                            agora,
                            novo_status,
                            fim_iso,
                            agora,
                            duracao_txt,
                            duracao_txt,
                            int(o.severidade),
                            int(o.severidade),
                            o.classificacao,
                            codigo,
                        ),
                    )
                    o.codigo_alerta = codigo
                    o.reply_to_message_id = int(msg_id_abertura) if msg_id_abertura is not None else None
                    codigos_reabertos_ou_resolvidos.append(codigo)
                    if o.reply_to_message_id is not None:
                        if o.estado == "RESOLVIDO":
                            reply_candidatos_resolvidos.append(o.reply_to_message_id)
                        else:
                            reply_candidatos_ativos.append(o.reply_to_message_id)
                else:
                    codigo = self._proximo_codigo(conn)
                    conn.execute(
                        """
                        INSERT INTO alertas_incidentes (
                            codigo, chave, origem, equipamento, ip, problema, categoria,
                            severidade, classificacao, status, ocorrencias_acumuladas,
                            aberto_em, atualizado_em, resolvido_em, duracao
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            codigo,
                            chave,
                            origem,
                            (o.equipamento or "")[:200],
                            (o.ip or "")[:100],
                            (o.problema or "")[:500],
                            (o.categoria or "OUTROS")[:40],
                            int(o.severidade),
                            o.classificacao,
                            o.estado,
                            max(1, int(o.vezes or 1)),
                            inicio_iso,
                            agora,
                            fim_iso if o.estado == "RESOLVIDO" else None,
                            duracao_txt[:80],
                        ),
                    )
                    o.codigo_alerta = codigo
                    o.reply_to_message_id = None

                if codigo not in codigos:
                    codigos.append(codigo)

            # Para ocorrências resolvidas vinculadas a uma mensagem consolidada anterior,
            # verifica quais outros #ALT_XXXX daquele mesmo lote ainda permanecem abertos.
            codigos_lote_resolvidos = {
                o.codigo_alerta for o in correlacao.ocorrencias if o.estado == "RESOLVIDO" and o.codigo_alerta
            }
            for o in correlacao.ocorrencias:
                if o.estado == "RESOLVIDO" and o.reply_to_message_id is not None:
                    rows_irm = conn.execute(
                        """
                        SELECT codigo FROM alertas_incidentes
                        WHERE telegram_message_id = ?
                          AND status != 'RESOLVIDO'
                          AND codigo != ?
                        ORDER BY codigo ASC
                        """,
                        (o.reply_to_message_id, o.codigo_alerta),
                    ).fetchall()
                    o.irmaos_abertos = [
                        str(r["codigo"]) for r in rows_irm if str(r["codigo"]) not in codigos_lote_resolvidos
                    ]
                else:
                    o.irmaos_abertos = []

        # Prioriza responder à mensagem de abertura quando houver normalização vinculada;
        # em lote misto, só faz reply se todas as referências apontarem para a mesma mensagem
        # ou se o lote for puramente de normalização.
        reply_escolhido: int | None = None
        unicos_res = list(dict.fromkeys(reply_candidatos_resolvidos))
        if len(unicos_res) == 1:
            reply_escolhido = unicos_res[0]
        elif unicos_res and all(o.estado == "RESOLVIDO" for o in correlacao.ocorrencias):
            reply_escolhido = unicos_res[0]
        elif not unicos_res:
            unicos_at = list(dict.fromkeys(reply_candidatos_ativos))
            if len(unicos_at) == 1:
                reply_escolhido = unicos_at[0]

        return {
            "codigos": codigos,
            "codigos_resolvidos": [
                o.codigo_alerta for o in correlacao.ocorrencias if o.estado == "RESOLVIDO" and o.codigo_alerta
            ],
            "vinculados_existentes": codigos_reabertos_ou_resolvidos,
            "reply_to_message_id": reply_escolhido,
        }

    def registrar_envio(
        self,
        *,
        origens: list[str],
        codigos: list[str],
        acao: str,
        formato: str = "html",
        telegram_message_id: int | None = None,
        reply_to_message_id: int | None = None,
        texto: str = "",
        mensagem_html: str = "",
        classificacao: str = "ALERTA",
        total_alertas: int = 1,
        ativos: int = 0,
        resolvidos: int = 0,
        codigos_resolvidos: list[str] | None = None,
    ) -> int:
        """Persiste o disparo e vincula ``telegram_message_id`` aos incidentes do lote."""
        agora = _agora_iso()
        preview = (texto or "").strip()[:1200]
        html_salvo = (mensagem_html or "").strip()[:4096]
        with self._lock, self._conectar() as conn:
            cur = conn.execute(
                """
                INSERT INTO alertas_envios (
                    enviado_em, origens_json, codigos_json, codigos_resolvidos_json,
                    acao, formato, classificacao, total_alertas, ativos, resolvidos,
                    telegram_message_id, reply_to_message_id, caracteres,
                    resumo_texto, mensagem_html
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    agora,
                    json.dumps(origens, ensure_ascii=False),
                    json.dumps(codigos, ensure_ascii=False),
                    json.dumps(codigos_resolvidos or [], ensure_ascii=False),
                    acao,
                    formato,
                    (classificacao or "ALERTA").upper(),
                    max(0, int(total_alertas)),
                    max(0, int(ativos)),
                    max(0, int(resolvidos)),
                    telegram_message_id,
                    reply_to_message_id,
                    len(texto or html_salvo),
                    preview,
                    html_salvo,
                ),
            )
            if telegram_message_id is not None and codigos:
                for codigo in codigos:
                    conn.execute(
                        """
                        UPDATE alertas_incidentes
                        SET telegram_message_id = COALESCE(telegram_message_id, ?),
                            ultimo_telegram_message_id = ?
                        WHERE codigo = ?
                        """,
                        (telegram_message_id, telegram_message_id, codigo),
                    )
            return int(cur.lastrowid or 0)

    def listar_feed_envios(
        self,
        *,
        limite: int = 50,
        desde_id: int = 0,
        origem: str = "",
        classificacao: str = "",
        busca: str = "",
        incluir_testes: bool = True,
    ) -> list[dict[str, Any]]:
        """Retorna os alertas formatados enviados (para o Feed ao Vivo do Painel Local)."""
        lim = max(1, min(int(limite), 150))
        clausulas: list[str] = []
        params: list[Any] = []
        if desde_id > 0:
            clausulas.append("id > ?")
            params.append(int(desde_id))
        if not incluir_testes:
            clausulas.append("acao != 'teste'")
        orig = (origem or "").strip().upper()
        if orig in {"ZABBIX", "RAVI"}:
            clausulas.append("origens_json LIKE ?")
            params.append(f'%"{orig}"%')
        cls = (classificacao or "").strip().upper()
        if cls in {"CRITICO", "ALERTA", "INFORMATIVO", "NORMALIZADO"}:
            clausulas.append("classificacao = ?")
            params.append(cls)
        termo = (busca or "").strip().lstrip("#")
        if termo:
            like = f"%{termo}%"
            clausulas.append("(codigos_json LIKE ? OR mensagem_html LIKE ? OR resumo_texto LIKE ?)")
            params.extend([like, like, like])
        where = f"WHERE {' AND '.join(clausulas)}" if clausulas else ""

        with self._lock, self._conectar() as conn:
            rows = conn.execute(
                f"""
                SELECT id, enviado_em, origens_json, codigos_json, codigos_resolvidos_json,
                       acao, formato, classificacao, total_alertas, ativos, resolvidos,
                       telegram_message_id, reply_to_message_id, caracteres,
                       resumo_texto, mensagem_html
                FROM alertas_envios
                {where}
                ORDER BY id DESC
                LIMIT ?
                """,
                (*params, lim),
            ).fetchall()

            # Resolve referências de reply para mostrar no card do painel ("Em resposta a #ALT_XXXX")
            reply_ids = {int(r["reply_to_message_id"]) for r in rows if r["reply_to_message_id"] is not None}
            reply_mapa: dict[int, list[str]] = {}
            if reply_ids:
                placeholders = ",".join("?" for _ in reply_ids)
                ref_rows = conn.execute(
                    f"""
                    SELECT telegram_message_id, codigo FROM alertas_incidentes
                    WHERE telegram_message_id IN ({placeholders})
                    ORDER BY codigo ASC
                    """,
                    tuple(reply_ids),
                ).fetchall()
                for rr in ref_rows:
                    mid = int(rr["telegram_message_id"])
                    reply_mapa.setdefault(mid, []).append(str(rr["codigo"]))

            itens: list[dict[str, Any]] = []
            for r in rows:
                try:
                    origens_l = json.loads(r["origens_json"] or "[]")
                except ValueError:
                    origens_l = []
                try:
                    codigos_l = json.loads(r["codigos_json"] or "[]")
                except ValueError:
                    codigos_l = []
                try:
                    cod_res_l = json.loads(r["codigos_resolvidos_json"] or "[]")
                except ValueError:
                    cod_res_l = []
                rmid = r["reply_to_message_id"]
                itens.append({
                    "id": int(r["id"]),
                    "enviado_em": str(r["enviado_em"]),
                    "origens": origens_l,
                    "codigos": codigos_l,
                    "codigos_resolvidos": cod_res_l,
                    "acao": str(r["acao"]),
                    "formato": str(r["formato"]),
                    "classificacao": str(r["classificacao"]),
                    "total_alertas": int(r["total_alertas"] or 0),
                    "ativos": int(r["ativos"] or 0),
                    "resolvidos": int(r["resolvidos"] or 0),
                    "telegram_message_id": r["telegram_message_id"],
                    "reply_to_message_id": rmid,
                    "reply_para_codigos": reply_mapa.get(int(rmid), []) if rmid is not None else [],
                    "caracteres": int(r["caracteres"] or 0),
                    "resumo_texto": str(r["resumo_texto"] or ""),
                    "mensagem_html": str(r["mensagem_html"] or ""),
                })
            return itens

    def listar_recentes(
        self,
        *,
        limite: int = 50,
        status: str | None = None,
        busca: str = "",
    ) -> list[dict[str, Any]]:
        lim = max(1, min(int(limite), 200))
        clausulas: list[str] = []
        params: list[Any] = []
        if status and status.strip().upper() in {"ATIVO", "OSCILANDO", "RESOLVIDO"}:
            clausulas.append("status = ?")
            params.append(status.strip().upper())
        termo = (busca or "").strip().lstrip("#")
        if termo:
            like = f"%{termo}%"
            clausulas.append("(codigo LIKE ? OR equipamento LIKE ? OR problema LIKE ? OR categoria LIKE ?)")
            params.extend([like, like, like, like])
        where = f"WHERE {' AND '.join(clausulas)}" if clausulas else ""
        with self._lock, self._conectar() as conn:
            rows = conn.execute(
                f"""
                SELECT codigo, origem, equipamento, ip, problema, categoria,
                       severidade, classificacao, status, ocorrencias_acumuladas,
                       aberto_em, atualizado_em, resolvido_em, duracao,
                       telegram_message_id, ultimo_telegram_message_id
                FROM alertas_incidentes
                {where}
                ORDER BY atualizado_em DESC, rowid DESC
                LIMIT ?
                """,
                (*params, lim),
            ).fetchall()
            return [dict(r) for r in rows]

    def resumo_contadores(self) -> dict[str, int]:
        with self._lock, self._conectar() as conn:
            rows = conn.execute(
                "SELECT status, COUNT(*) AS qtd FROM alertas_incidentes GROUP BY status"
            ).fetchall()
            cont = {"ATIVO": 0, "OSCILANDO": 0, "RESOLVIDO": 0, "TOTAL": 0}
            for r in rows:
                st = str(r["status"])
                qtd = int(r["qtd"])
                if st in cont:
                    cont[st] = qtd
                cont["TOTAL"] += qtd
            return cont

    def manutencao_periodica(
        self,
        *,
        retencao_envios_dias: int = 90,
        retencao_incidentes_dias: int = 180,
    ) -> dict[str, int]:
        """Remove envios antigos e incidentes já resolvidos antigos (nunca apaga ativos) e compacta WAL."""
        agora = datetime.now(FUSO)
        corte_envios = (agora - timedelta(days=max(7, retencao_envios_dias))).isoformat(timespec="seconds")
        corte_inc = (agora - timedelta(days=max(14, retencao_incidentes_dias))).isoformat(timespec="seconds")
        with self._lock, self._conectar() as conn:
            cur_env = conn.execute(
                "DELETE FROM alertas_envios WHERE enviado_em < ?",
                (corte_envios,),
            )
            cur_inc = conn.execute(
                "DELETE FROM alertas_incidentes WHERE status = 'RESOLVIDO' AND atualizado_em < ?",
                (corte_inc,),
            )
            try:
                conn.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            except sqlite3.Error:
                pass
            return {
                "envios_removidos": int(cur_env.rowcount or 0),
                "incidentes_removidos": int(cur_inc.rowcount or 0),
            }
