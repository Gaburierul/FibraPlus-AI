"""
Autenticação por sessão assinada (cookie HttpOnly), gestão persistente de usuários
(SQLite + PBKDF2-HMAC-SHA256) e controle de acesso (RBAC) para o Painel Web NOC.

Perfis suportados:
- ``admin``: acesso completo (incluindo gestão de usuários, Gemini Hydrogen/Neon,
  base topológica local, Flow/Anti-DDoS, RBL/IPDocs, Filtros do Telegram,
  Relatórios de Plantão, Consumo IA e Saúde/Logs do servidor).
- ``user``: perfil operacional padrão (suporte N1/N2), restrito exclusivamente aos
  modelos NVIDIA NIM, ferramentas operacionais de atendimento (Zabbix, IXC, SmartOLT,
  Sites Externos/Downdetector, OLTs/BRAS/DNS) e às próprias conversas.

Toda validação de permissão é imposta no backend (rotas FastAPI e loop de ferramentas
do agente), nunca dependendo apenas de ocultação na interface.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import os
import re
import secrets
import sqlite3
import threading
import time
from collections import deque
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from noc.consulta import FUSO

log_auth = logging.getLogger("noc.auth")

RAIZ = Path(__file__).resolve().parent.parent
CAMINHO_SEGREDO_PADRAO = RAIZ / "logs" / ".session_secret"
CAMINHO_DB_USUARIOS_PADRAO = RAIZ / "logs" / "painel_usuarios.sqlite3"
CAMINHO_SENHA_INICIAL = RAIZ / "logs" / ".initial_admin_password"

COOKIE_SESSAO = "noc_session"
PAPEIS_VALIDOS = frozenset({"admin", "user"})
_USUARIO_RE = re.compile(r"^[a-z0-9._-]{3,32}$")
_PBKDF2_ITERS = 200_000
_SENHA_MIN_CHARS = 8
_SENHAS_FRACAS: frozenset[str] = frozenset({
    "admin",
    "admin123",
    "administrator",
    "123456",
    "12345678",
    "123456789",
    "password",
    "password123",
    "senha123",
    "senha1234",
    "qwerty123",
    "noc12345",
    "user1234",
    "changeme",
    "trocar123",
})

# Ferramentas do agente liberadas para o perfil operacional padrão (user).
# Bloqueia explicitamente: noc_consultar_topologia (arquitetura/IPs internos),
# ravicor_flow (Anti-DDoS/BGP/ASNs), ravicor_consultar (inventário completo de ativos)
# e noc_saude_e_logs (logs do servidor webhook e saúde interna).
FERRAMENTAS_PERMITIDAS_USER: frozenset[str] = frozenset({
    "zabbix_problemas_ativos",
    "zabbix_historico_eventos",
    "zabbix_buscar_hosts",
    "zabbix_metricas_host",
    "zabbix_historico_metrica",
    "zabbix_resumo_olt_pon",
    "ixc_diagnosticar_cliente",
    "ixc_historico_radius",
    "ixc_clientes_fibra",
    "ixc_chamados_recentes",
    "ravicor_olts",
    "ravicor_concentradoras",
    "ravicor_infra_servicos",
    "smartolt_olts",
    "smartolt_onu",
    "noc_diagnosticar_cliente",
})

# Modos de ravicor_infra_servicos liberados para o perfil user (exclui ipdocs_rbl,
# topologia interna de rede e detalhes de dispositivo de núcleo).
MODOS_RAVICOR_INFRA_USER: frozenset[str] = frozenset({
    "sites_externos",
    "historico_sensor",
    "alertas",
    "dns",
    "servicos",
})


@dataclass(frozen=True)
class SessaoUsuario:
    """Identidade autenticada extraída do cookie de sessão assinado."""

    usuario: str
    papel: str  # "admin" | "user"
    expira_em: int = 0
    token_versao: int = 1
    nome_exibicao: str = ""

    @property
    def eh_admin(self) -> bool:
        return self.papel == "admin"


def _agora_iso() -> str:
    return datetime.now(FUSO).isoformat(timespec="seconds")


def auth_habilitada() -> bool:
    """Indica se a autenticação do painel está ativa (padrão: True em produção)."""
    bruto = os.getenv("NOC_AUTH_ENABLED", "true").strip().lower()
    return bruto not in {"0", "false", "nao", "não", "no", "off"}


def cookie_secure_ativo() -> bool:
    """Define flag Secure no cookie quando o painel estiver atrás de HTTPS."""
    bruto = os.getenv("NOC_COOKIE_SECURE", "false").strip().lower()
    return bruto in {"1", "true", "sim", "yes", "on"}


def ttl_sessao_segundos() -> int:
    """Tempo de validade da sessão em segundos (padrão 12h, limites 1h..168h)."""
    try:
        horas = int(os.getenv("NOC_SESSION_TTL_H", "12").strip() or "12")
    except ValueError:
        horas = 12
    return max(1, min(horas, 168)) * 3600


def hash_senha(senha: str, *, iteracoes: int = _PBKDF2_ITERS) -> str:
    """Gera hash salgado PBKDF2-HMAC-SHA256 seguro para persistência em disco."""
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", senha.encode("utf-8"), salt, iteracoes)
    return f"pbkdf2_sha256${iteracoes}${salt.hex()}${dk.hex()}"


def verificar_senha(senha: str, hash_armazenado: str) -> bool:
    """Valida senha contra hash PBKDF2-HMAC-SHA256 em tempo constante."""
    try:
        alg, iters_str, salt_hex, dk_hex = str(hash_armazenado or "").split("$", 3)
        if alg != "pbkdf2_sha256":
            return False
        iters = int(iters_str)
        if not 10_000 <= iters <= 2_000_000:
            return False
        salt = bytes.fromhex(salt_hex)
        esperado = bytes.fromhex(dk_hex)
    except (ValueError, TypeError):
        return False
    calculado = hashlib.pbkdf2_hmac("sha256", (senha or "").encode("utf-8"), salt, iters)
    return hmac.compare_digest(calculado, esperado)


def _validar_nome_usuario(usuario: str) -> str:
    u = (usuario or "").strip().lower()
    if not _USUARIO_RE.fullmatch(u):
        raise ValueError(
            "O usuário deve ter entre 3 e 32 caracteres (apenas letras minúsculas, números, '.', '_' ou '-')."
        )
    return u


def _validar_senha(senha: str) -> str:
    s = senha or ""
    if not s.strip():
        raise ValueError("A senha não pode conter apenas espaços em branco.")
    if len(s) < _SENHA_MIN_CHARS or len(s) > 128:
        raise ValueError(f"A senha deve ter entre {_SENHA_MIN_CHARS} e 128 caracteres.")
    if s.strip().lower() in _SENHAS_FRACAS:
        raise ValueError("Escolha uma senha mais forte (não use senhas padrão ou triviais).")
    return s


def _validar_papel(papel: str) -> str:
    p = (papel or "").strip().lower()
    if p not in PAPEIS_VALIDOS:
        raise ValueError("Perfil inválido; use 'admin' ou 'user'.")
    return p


class UserStore:
    """Persistência thread-safe de usuários do painel NOC em SQLite (WAL)."""

    def __init__(self, caminho: Path | str | None = None):
        self.caminho = Path(caminho) if caminho is not None else CAMINHO_DB_USUARIOS_PADRAO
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
                CREATE TABLE IF NOT EXISTS usuarios (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    usuario TEXT NOT NULL UNIQUE,
                    nome_exibicao TEXT NOT NULL DEFAULT '',
                    papel TEXT NOT NULL CHECK (papel IN ('admin', 'user')),
                    senha_hash TEXT NOT NULL,
                    ativo INTEGER NOT NULL DEFAULT 1,
                    token_versao INTEGER NOT NULL DEFAULT 1,
                    criado_em TEXT NOT NULL,
                    atualizado_em TEXT NOT NULL,
                    ultimo_login_em TEXT NOT NULL DEFAULT ''
                )
                """
            )
            conn.execute("CREATE INDEX IF NOT EXISTS idx_usuarios_login ON usuarios(usuario)")
            qtd = conn.execute("SELECT COUNT(*) FROM usuarios").fetchone()[0]
            if qtd == 0:
                self._semear_iniciais(conn)
            conn.commit()

    def _semear_iniciais(self, conn: sqlite3.Connection) -> None:
        """Cria as contas iniciais a partir do ``.env`` na primeira inicialização do banco.

        Nunca utiliza senha fraca hardcoded: se ``NOC_ADMIN_PASSWORD`` não for informada,
        gera uma senha aleatória forte (14+ chars) e grava em arquivo protegido ``0o600``
        ao lado do banco SQLite (diretório ``logs/``, ignorado pelo Git). A conta ``user``
        só é semeada quando ``NOC_USER_PASSWORD`` estiver explicitamente preenchida.
        """
        agora = _agora_iso()
        admin_u = (os.getenv("NOC_ADMIN_USER", "admin") or "admin").strip().lower()
        admin_p = os.getenv("NOC_ADMIN_PASSWORD", "").strip()
        user_u = (os.getenv("NOC_USER_USER", "user") or "user").strip().lower()
        user_p = os.getenv("NOC_USER_PASSWORD", "").strip()

        if admin_u and not admin_p:
            admin_p = secrets.token_urlsafe(14)
            arquivo_cred = self.caminho.parent / ".initial_admin_password"
            try:
                arquivo_cred.write_text(
                    f"usuario={admin_u}\nsenha={admin_p}\ngerado_em={agora}\n",
                    encoding="utf-8",
                )
                try:
                    os.chmod(arquivo_cred, 0o600)
                except OSError:
                    pass
                log_auth.warning(
                    "NOC_ADMIN_PASSWORD não definida no .env; senha forte inicial gerada em %s "
                    "(altere-a no painel e remova esse arquivo).",
                    arquivo_cred.name,
                )
            except OSError:
                log_auth.warning(
                    "NOC_ADMIN_PASSWORD não definida no .env; não foi possível gravar %s.",
                    arquivo_cred.name,
                )

        iniciais: list[tuple[str, str, str, str]] = []
        if admin_u and admin_p:
            iniciais.append((admin_u, "Administrador NOC", "admin", admin_p))
        if user_u and user_p and user_u != admin_u:
            iniciais.append((user_u, "Suporte Operacional", "user", user_p))

        for u, nome, papel, senha in iniciais:
            conn.execute(
                """
                INSERT OR IGNORE INTO usuarios
                    (usuario, nome_exibicao, papel, senha_hash, ativo, token_versao, criado_em, atualizado_em)
                VALUES (?, ?, ?, ?, 1, 1, ?, ?)
                """,
                (u, nome, papel, hash_senha(senha), agora, agora),
            )

    @staticmethod
    def _row_publico(row: sqlite3.Row) -> dict[str, Any]:
        return {
            "id": int(row["id"]),
            "usuario": str(row["usuario"]),
            "nome_exibicao": str(row["nome_exibicao"] or row["usuario"]),
            "papel": str(row["papel"]),
            "ativo": bool(row["ativo"]),
            "criado_em": str(row["criado_em"] or ""),
            "atualizado_em": str(row["atualizado_em"] or ""),
            "ultimo_login_em": str(row["ultimo_login_em"] or ""),
        }

    def listar_usuarios(self) -> list[dict[str, Any]]:
        with self._lock, self._conectar() as conn:
            rows = conn.execute(
                """
                SELECT id, usuario, nome_exibicao, papel, ativo, criado_em, atualizado_em, ultimo_login_em
                FROM usuarios
                ORDER BY CASE WHEN papel = 'admin' THEN 0 ELSE 1 END, usuario ASC
                """
            ).fetchall()
        return [self._row_publico(r) for r in rows]

    def obter_por_id(self, usuario_id: int) -> dict[str, Any] | None:
        with self._lock, self._conectar() as conn:
            row = conn.execute(
                """
                SELECT id, usuario, nome_exibicao, papel, ativo, criado_em, atualizado_em, ultimo_login_em
                FROM usuarios WHERE id = ?
                """,
                (int(usuario_id),),
            ).fetchone()
        return self._row_publico(row) if row is not None else None

    def autenticar(self, usuario: str, senha: str) -> SessaoUsuario | None:
        u_limpo = (usuario or "").strip().lower()
        if not u_limpo or not (senha or ""):
            return None
        with self._lock, self._conectar() as conn:
            row = conn.execute(
                """
                SELECT id, usuario, nome_exibicao, papel, senha_hash, ativo, token_versao
                FROM usuarios WHERE usuario = ?
                """,
                (u_limpo,),
            ).fetchone()
            if row is None:
                # Mantém custo equivalente ao de um usuário real para evitar enumeração por timing.
                hashlib.pbkdf2_hmac("sha256", b"dummy", b"0123456789abcdef", _PBKDF2_ITERS)
                return None
            if not bool(row["ativo"]) or not verificar_senha(senha, str(row["senha_hash"])):
                return None
            agora = _agora_iso()
            conn.execute("UPDATE usuarios SET ultimo_login_em = ? WHERE id = ?", (agora, row["id"]))
            conn.commit()
            return SessaoUsuario(
                usuario=str(row["usuario"]),
                papel=str(row["papel"]),
                token_versao=int(row["token_versao"]),
                nome_exibicao=str(row["nome_exibicao"] or row["usuario"]),
            )

    def validar_sessao_ativa(self, sessao: SessaoUsuario) -> SessaoUsuario | None:
        """Confirma que o usuário ainda existe, está ativo e com a mesma ``token_versao``."""
        with self._lock, self._conectar() as conn:
            row = conn.execute(
                "SELECT usuario, nome_exibicao, papel, ativo, token_versao FROM usuarios WHERE usuario = ?",
                (sessao.usuario.strip().lower(),),
            ).fetchone()
        if row is None or not bool(row["ativo"]):
            return None
        if int(row["token_versao"]) != int(sessao.token_versao):
            return None
        return SessaoUsuario(
            usuario=str(row["usuario"]),
            papel=str(row["papel"]),
            expira_em=sessao.expira_em,
            token_versao=int(row["token_versao"]),
            nome_exibicao=str(row["nome_exibicao"] or row["usuario"]),
        )

    def criar_usuario(
        self,
        usuario: str,
        senha: str,
        *,
        papel: str = "user",
        nome_exibicao: str = "",
    ) -> dict[str, Any]:
        u = _validar_nome_usuario(usuario)
        s = _validar_senha(senha)
        p = _validar_papel(papel)
        nome = " ".join((nome_exibicao or "").split())[:60] or u
        agora = _agora_iso()
        with self._lock, self._conectar() as conn:
            existe = conn.execute("SELECT 1 FROM usuarios WHERE usuario = ?", (u,)).fetchone()
            if existe is not None:
                raise ValueError(f"O usuário '{u}' já existe.")
            try:
                cur = conn.execute(
                    """
                    INSERT INTO usuarios
                        (usuario, nome_exibicao, papel, senha_hash, ativo, token_versao, criado_em, atualizado_em)
                    VALUES (?, ?, ?, ?, 1, 1, ?, ?)
                    """,
                    (u, nome, p, hash_senha(s), agora, agora),
                )
            except sqlite3.IntegrityError as exc:
                raise ValueError(f"O usuário '{u}' já existe.") from exc
            uid = int(cur.lastrowid)
            row = conn.execute(
                """
                SELECT id, usuario, nome_exibicao, papel, ativo, criado_em, atualizado_em, ultimo_login_em
                FROM usuarios WHERE id = ?
                """,
                (uid,),
            ).fetchone()
            conn.commit()
        return self._row_publico(row)

    def _contar_admins_ativos(self, conn: sqlite3.Connection, *, excluir_id: int | None = None) -> int:
        if excluir_id is not None:
            row = conn.execute(
                "SELECT COUNT(*) FROM usuarios WHERE papel = 'admin' AND ativo = 1 AND id != ?",
                (int(excluir_id),),
            ).fetchone()
        else:
            row = conn.execute(
                "SELECT COUNT(*) FROM usuarios WHERE papel = 'admin' AND ativo = 1"
            ).fetchone()
        return int(row[0])

    def obter_usuario_por_id(self, usuario_id: int) -> dict[str, Any] | None:
        uid = int(usuario_id)
        with self._lock, self._conectar() as conn:
            row = conn.execute(
                """
                SELECT id, usuario, nome_exibicao, papel, ativo, criado_em, atualizado_em, ultimo_login_em
                FROM usuarios WHERE id = ?
                """,
                (uid,),
            ).fetchone()
        return self._row_publico(row) if row is not None else None

    def obter_sessao_por_id(self, usuario_id: int) -> SessaoUsuario | None:
        uid = int(usuario_id)
        with self._lock, self._conectar() as conn:
            row = conn.execute(
                "SELECT usuario, nome_exibicao, papel, ativo, token_versao FROM usuarios WHERE id = ?",
                (uid,),
            ).fetchone()
        if row is None or not bool(row["ativo"]):
            return None
        return SessaoUsuario(
            usuario=str(row["usuario"]),
            papel=str(row["papel"]),
            token_versao=int(row["token_versao"]),
            nome_exibicao=str(row["nome_exibicao"] or row["usuario"]),
        )

    def atualizar_usuario(
        self,
        usuario_id: int,
        *,
        usuario: str | None = None,
        nome_exibicao: str | None = None,
        papel: str | None = None,
        ativo: bool | None = None,
        nova_senha: str | None = None,
        ator_usuario: str | None = None,
    ) -> dict[str, Any]:
        uid = int(usuario_id)
        with self._lock, self._conectar() as conn:
            alvo = conn.execute(
                "SELECT id, usuario, nome_exibicao, papel, ativo, token_versao FROM usuarios WHERE id = ?",
                (uid,),
            ).fetchone()
            if alvo is None:
                raise KeyError("Usuário não encontrado.")

            alvo_login = str(alvo["usuario"])
            ator = (ator_usuario or "").strip().lower()
            papel_atual = str(alvo["papel"])
            ativo_atual = bool(alvo["ativo"])

            novo_login = _validar_nome_usuario(usuario) if usuario is not None else alvo_login
            novo_papel = _validar_papel(papel) if papel is not None else papel_atual
            novo_ativo = bool(ativo) if ativo is not None else ativo_atual

            if ator and ator == alvo_login:
                if not novo_ativo:
                    raise ValueError("Você não pode desativar a própria conta.")
                if papel_atual == "admin" and novo_papel != "admin":
                    raise ValueError("Você não pode remover o perfil administrador da própria conta.")

            deixa_de_ser_admin_ativo = (papel_atual == "admin" and ativo_atual) and not (
                novo_papel == "admin" and novo_ativo
            )
            if deixa_de_ser_admin_ativo and self._contar_admins_ativos(conn, excluir_id=uid) == 0:
                raise ValueError("Não é possível desativar ou rebaixar o único administrador ativo.")

            campos: list[str] = []
            valores: list[Any] = []
            rotacionar_token = False

            if novo_login != alvo_login:
                conflito = conn.execute(
                    "SELECT 1 FROM usuarios WHERE usuario = ? AND id != ?",
                    (novo_login, uid),
                ).fetchone()
                if conflito is not None:
                    raise ValueError(f"O usuário '{novo_login}' já existe.")
                campos.append("usuario = ?")
                valores.append(novo_login)
                rotacionar_token = True

            if nome_exibicao is not None:
                nome_limpo = " ".join(nome_exibicao.split())[:60] or novo_login
                campos.append("nome_exibicao = ?")
                valores.append(nome_limpo)
            if papel is not None and novo_papel != papel_atual:
                campos.append("papel = ?")
                valores.append(novo_papel)
                rotacionar_token = True
            if ativo is not None and novo_ativo != ativo_atual:
                campos.append("ativo = ?")
                valores.append(1 if novo_ativo else 0)
                rotacionar_token = True
            if nova_senha is not None and nova_senha != "":
                s_val = _validar_senha(nova_senha)
                campos.append("senha_hash = ?")
                valores.append(hash_senha(s_val))
                rotacionar_token = True

            if rotacionar_token:
                campos.append("token_versao = token_versao + 1")

            if campos:
                campos.append("atualizado_em = ?")
                valores.append(_agora_iso())
                valores.append(uid)
                try:
                    conn.execute(f"UPDATE usuarios SET {', '.join(campos)} WHERE id = ?", valores)
                except sqlite3.IntegrityError as exc:
                    raise ValueError(f"O usuário '{novo_login}' já existe.") from exc

            row = conn.execute(
                """
                SELECT id, usuario, nome_exibicao, papel, ativo, criado_em, atualizado_em, ultimo_login_em
                FROM usuarios WHERE id = ?
                """,
                (uid,),
            ).fetchone()
            conn.commit()
        return self._row_publico(row)

    def excluir_usuario(self, usuario_id: int, *, ator_usuario: str | None = None) -> bool:
        uid = int(usuario_id)
        with self._lock, self._conectar() as conn:
            alvo = conn.execute(
                "SELECT id, usuario, papel, ativo FROM usuarios WHERE id = ?",
                (uid,),
            ).fetchone()
            if alvo is None:
                return False
            if ator_usuario and ator_usuario.strip().lower() == str(alvo["usuario"]):
                raise ValueError("Você não pode excluir a própria conta em uso.")
            if str(alvo["papel"]) == "admin" and bool(alvo["ativo"]):
                if self._contar_admins_ativos(conn, excluir_id=uid) == 0:
                    raise ValueError("Não é possível excluir o único administrador ativo.")
            cur = conn.execute("DELETE FROM usuarios WHERE id = ?", (uid,))
            conn.commit()
            return cur.rowcount > 0

    def alterar_propria_senha(self, usuario: str, senha_atual: str, nova_senha: str) -> SessaoUsuario:
        u = (usuario or "").strip().lower()
        nova = _validar_senha(nova_senha)
        with self._lock, self._conectar() as conn:
            row = conn.execute(
                "SELECT id, usuario, nome_exibicao, papel, senha_hash, ativo, token_versao FROM usuarios WHERE usuario = ?",
                (u,),
            ).fetchone()
            if row is None or not bool(row["ativo"]):
                raise ValueError("Usuário inativo ou não encontrado.")
            if not verificar_senha(senha_atual, str(row["senha_hash"])):
                raise PermissionError("A senha atual informada está incorreta.")
            nova_tv = int(row["token_versao"]) + 1
            conn.execute(
                "UPDATE usuarios SET senha_hash = ?, token_versao = ?, atualizado_em = ? WHERE id = ?",
                (hash_senha(nova), nova_tv, _agora_iso(), row["id"]),
            )
            conn.commit()
            return SessaoUsuario(
                usuario=str(row["usuario"]),
                papel=str(row["papel"]),
                token_versao=nova_tv,
                nome_exibicao=str(row["nome_exibicao"] or row["usuario"]),
            )

    def algum_admin_com_senha_padrao(self) -> bool:
        """Retorna True se algum administrador ativo ainda usar senha fraca/trivial conhecida."""
        with self._lock, self._conectar() as conn:
            rows = conn.execute(
                "SELECT senha_hash FROM usuarios WHERE papel = 'admin' AND ativo = 1"
            ).fetchall()
        for r in rows:
            h = str(r["senha_hash"])
            if any(verificar_senha(s, h) for s in _SENHAS_FRACAS):
                return True
        return False


def usando_senha_padrao_admin(user_store: UserStore | None = None) -> bool:
    """Verifica se a conta admin ainda usa senha fraca/vazia (SQLite ou ``.env``)."""
    try:
        if user_store is not None:
            return user_store.algum_admin_com_senha_padrao()
        if CAMINHO_DB_USUARIOS_PADRAO.exists():
            return UserStore(CAMINHO_DB_USUARIOS_PADRAO).algum_admin_com_senha_padrao()
    except Exception:  # noqa: BLE001
        pass
    env_pwd = os.getenv("NOC_ADMIN_PASSWORD", "").strip()
    if not env_pwd or len(env_pwd) < _SENHA_MIN_CHARS:
        return True
    return env_pwd.lower() in _SENHAS_FRACAS


_LOCK_SEGREDO = threading.Lock()
_SEGREDO_CACHE: bytes | None = None


def _obter_segredo_sessao() -> bytes:
    """Retorna chave HMAC-SHA256 para assinar cookies de sessão.

    Prioridade: ``NOC_SESSION_SECRET`` no ambiente; se vazio, carrega ou gera
    persistentemente em ``logs/.session_secret`` para sobreviver a reinícios.
    """
    global _SEGREDO_CACHE

    env_secret = os.getenv("NOC_SESSION_SECRET", "").strip()
    if env_secret:
        return env_secret.encode("utf-8")

    with _LOCK_SEGREDO:
        if _SEGREDO_CACHE is not None:
            return _SEGREDO_CACHE
        caminho = CAMINHO_SEGREDO_PADRAO
        try:
            if caminho.exists():
                lido = caminho.read_text(encoding="utf-8").strip()
                if len(lido) >= 32:
                    _SEGREDO_CACHE = lido.encode("utf-8")
                    return _SEGREDO_CACHE
        except OSError:
            pass

        gerado = secrets.token_hex(32)
        try:
            caminho.parent.mkdir(parents=True, exist_ok=True)
            caminho.write_text(gerado, encoding="utf-8")
            try:
                os.chmod(caminho, 0o600)
            except OSError:
                pass
        except OSError:
            pass
        _SEGREDO_CACHE = gerado.encode("utf-8")
        return _SEGREDO_CACHE


def _b64u_encode(dados: bytes) -> str:
    return base64.urlsafe_b64encode(dados).rstrip(b"=").decode("ascii")


def _b64u_decode(texto: str) -> bytes:
    pad = "=" * (-len(texto) % 4)
    return base64.urlsafe_b64decode((texto + pad).encode("ascii"))


def criar_token_sessao(
    usuario: str,
    papel: str,
    *,
    token_versao: int = 1,
    ttl_s: int | None = None,
) -> str:
    """Gera token assinado (HMAC-SHA256) no formato ``payload.assinatura``."""
    papel_norm = papel if papel in PAPEIS_VALIDOS else "user"
    agora = int(time.time())
    exp = agora + (ttl_s if ttl_s is not None else ttl_sessao_segundos())
    payload = json.dumps(
        {"u": usuario, "r": papel_norm, "tv": int(token_versao), "iat": agora, "exp": exp},
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    payload_b64 = _b64u_encode(payload)
    assinatura = hmac.new(_obter_segredo_sessao(), payload_b64.encode("ascii"), hashlib.sha256).digest()
    return f"{payload_b64}.{_b64u_encode(assinatura)}"


def validar_token_sessao(token: str | None) -> SessaoUsuario | None:
    """Valida assinatura e expiração do token de sessão. Retorna None se inválido."""
    bruto = (token or "").strip()
    if not bruto or "." not in bruto:
        return None
    partes = bruto.split(".", 1)
    if len(partes) != 2 or not partes[0] or not partes[1]:
        return None
    payload_b64, sig_b64 = partes
    try:
        esperada = hmac.new(_obter_segredo_sessao(), payload_b64.encode("ascii"), hashlib.sha256).digest()
        recebida = _b64u_decode(sig_b64)
        if not hmac.compare_digest(esperada, recebida):
            return None
        dados = json.loads(_b64u_decode(payload_b64).decode("utf-8"))
    except Exception:  # noqa: BLE001
        return None

    if not isinstance(dados, dict):
        return None
    usuario = str(dados.get("u") or "").strip()
    papel = str(dados.get("r") or "").strip()
    exp = dados.get("exp")
    tv = dados.get("tv", 1)
    if not usuario or papel not in PAPEIS_VALIDOS or not isinstance(exp, int) or not isinstance(tv, int):
        return None
    if int(time.time()) >= exp:
        return None
    return SessaoUsuario(usuario=usuario, papel=papel, expira_em=exp, token_versao=tv)


def eh_modelo_pago(modelo: str | None) -> bool:
    """Retorna True se o identificador se referir a modelos pagos Gemini (Helium/Hydrogen/Neon)."""
    chave = (modelo or "").strip().lower()
    if not chave:
        return False
    if chave in {
        "helium",
        "hydrogen",
        "neon",
        "gemini",
        "gemini-helium",
        "gemini-4-helium",
        "gemini-4-hydrogen",
        "gemini-4-neon",
    }:
        return True
    return chave.startswith("gemini-") or "helium" in chave or "hydrogen" in chave or "neon" in chave


def permissoes_para_papel(papel: str) -> dict[str, bool]:
    """Mapa explícito de capacidades operacionais exposto ao frontend e checado no backend."""
    admin = papel == "admin"
    return {
        "modelos_pagos": admin,
        "topologia": admin,
        "flow": admin,
        "rbl": admin,
        "filtros_telegram": admin,
        "relatorios": admin,
        "consumo": admin,
        "saude_sistema": admin,
        "gerenciar_usuarios": admin,
        "ver_todas_conversas": admin,
    }


def ferramenta_permitida_para_papel(
    nome_tool: str,
    args: dict[str, Any] | None,
    papel: str,
) -> tuple[bool, str]:
    """Valida se o perfil pode executar uma ferramenta (e modo específico) no agente."""
    if papel == "admin":
        return True, ""
    if nome_tool not in FERRAMENTAS_PERMITIDAS_USER:
        return (
            False,
            f"A ferramenta '{nome_tool}' é restrita ao perfil administrador por política de segurança.",
        )
    if nome_tool == "ravicor_infra_servicos":
        modo = str((args or {}).get("modo") or "sites_externos").strip().lower()
        if modo not in MODOS_RAVICOR_INFRA_USER:
            return (
                False,
                f"O modo '{modo}' de ravicor_infra_servicos é restrito ao perfil administrador.",
            )
    return True, ""


class LimitadorLogin:
    """Proteção contra força bruta por IP com janela deslizante e limite de memória."""

    def __init__(self, max_falhas: int = 10, janela_s: int = 300, max_ips: int = 2000):
        self.max_falhas = max_falhas
        self.janela_s = janela_s
        self.max_ips = max(64, int(max_ips))
        self._lock = threading.Lock()
        self._falhas: dict[str, deque[float]] = {}

    def _podar_expirados(self, agora: float) -> None:
        corte = agora - self.janela_s
        vazios: list[str] = []
        for chave, fila in self._falhas.items():
            while fila and fila[0] < corte:
                fila.popleft()
            if not fila:
                vazios.append(chave)
        for chave in vazios:
            self._falhas.pop(chave, None)
        if len(self._falhas) > self.max_ips:
            # Remove os IPs com tentativa mais antiga para limitar uso de RAM sob ataque distribuído
            ordenados = sorted(self._falhas.items(), key=lambda it: it[1][-1] if it[1] else 0.0)
            excesso = len(self._falhas) - self.max_ips
            for chave, _ in ordenados[:excesso]:
                self._falhas.pop(chave, None)

    def _limpar_e_obter(self, ip: str, agora: float) -> deque[float]:
        if len(self._falhas) >= self.max_ips:
            self._podar_expirados(agora)
        fila = self._falhas.get(ip)
        if fila is None:
            return deque()
        corte = agora - self.janela_s
        while fila and fila[0] < corte:
            fila.popleft()
        if not fila:
            self._falhas.pop(ip, None)
            return deque()
        return fila

    def bloqueado(self, ip: str) -> bool:
        agora = time.monotonic()
        with self._lock:
            fila = self._limpar_e_obter(ip, agora)
            return len(fila) >= self.max_falhas

    def registrar_falha(self, ip: str) -> None:
        agora = time.monotonic()
        with self._lock:
            if len(self._falhas) >= self.max_ips:
                self._podar_expirados(agora)
            fila = self._falhas.setdefault(ip, deque())
            corte = agora - self.janela_s
            while fila and fila[0] < corte:
                fila.popleft()
            fila.append(agora)

    def limpar(self, ip: str) -> None:
        with self._lock:
            self._falhas.pop(ip, None)

    def resetar(self) -> None:
        with self._lock:
            self._falhas.clear()
