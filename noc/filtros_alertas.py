"""
Configuração dinâmica e validação de filtros de alertas do Telegram.

Persiste em ``config/filtros_alertas.json`` com:
- Validação estrita via Pydantic v2 (rejeita chaves desconhecidas, regex inválidos e tipos incorretos).
- Escrita atômica (arquivo temporário + revalidação + ``os.replace``) e trava otimista por hash.
- Hot-reload automático por ``mtime_ns``/tamanho no servidor de webhook, mantendo a última
  configuração válida em memória se o JSON em disco for editado manualmente com erro.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import threading
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, Field, ValidationError, field_validator

from noc.consulta import FUSO
from noc.correlator import (
    CLASSIFICACAO_POR_PESO,
    categorizar,
    classificar_por_severidade_zabbix,
    peso_topologico,
)
from noc.parser import RESOLVIDO, Alerta

log = logging.getLogger("noc.filtros")

RAIZ = Path(__file__).resolve().parent.parent
CAMINHO_FILTROS_PADRAO = RAIZ / "config" / "filtros_alertas.json"

ORIGENS_SUPORTADAS: tuple[str, ...] = ("ZABBIX", "RAVI")
CLASSIFICACOES_SUPORTADAS: tuple[str, ...] = ("CRITICO", "ALERTA", "INFORMATIVO")

CATALOGO_SEVERIDADES: list[dict[str, Any]] = [
    {"id": "0", "codigo": 0, "rotulo": "Não classificada", "zabbix": "Not classified", "padrao": False},
    {"id": "1", "codigo": 1, "rotulo": "Informação", "zabbix": "Information", "padrao": False},
    {"id": "2", "codigo": 2, "rotulo": "Atenção / Baixo", "zabbix": "Warning", "padrao": True},
    {"id": "3", "codigo": 3, "rotulo": "Médio", "zabbix": "Average", "padrao": True},
    {"id": "4", "codigo": 4, "rotulo": "Alto", "zabbix": "High", "padrao": True},
    {"id": "5", "codigo": 5, "rotulo": "Crítico / Desastre", "zabbix": "Disaster", "padrao": True},
]

CATALOGO_CATEGORIAS: list[dict[str, Any]] = [
    {
        "id": "DISPONIBILIDADE",
        "rotulo": "Disponibilidade / Infra",
        "descricao": "Host offline, perda de ICMP/ping, roteador/OLT/POP indisponível.",
        "padrao": True,
    },
    {
        "id": "LINK",
        "rotulo": "Link / Interfaces",
        "descricao": "Link down, queda de porta física, subinterface ou Eth-Trunk.",
        "padrao": True,
    },
    {
        "id": "BGP",
        "rotulo": "Roteamento BGP",
        "descricao": "Queda de sessões BGP, peers IX/CDN/trânsito e prefixos.",
        "padrao": True,
    },
    {
        "id": "OSPF",
        "rotulo": "Roteamento OSPF",
        "descricao": "Perda de adjacência ou oscilação de vizinhos OSPF.",
        "padrao": True,
    },
    {
        "id": "ONU_PON",
        "rotulo": "Quedas de ONU / PON (FTTH)",
        "descricao": "Queda massiva de ONUs, PON down, LOS ou DyingGasp em OLT.",
        "padrao": True,
    },
    {
        "id": "OPTICO",
        "rotulo": "Sinal Óptico / Transceiver",
        "descricao": "Atenuação RX/TX, SFP/QSFP e degradação de potência óptica.",
        "padrao": True,
    },
    {
        "id": "CONGESTIONAMENTO",
        "rotulo": "Banda, Descartes e Erros",
        "descricao": "Uso de banda >= 75%/90%, descartes de pacotes, erros CRC/inbound.",
        "padrao": True,
    },
    {
        "id": "PPPOE/BNG",
        "rotulo": "PPPoE / BNG",
        "descricao": "Queda de sessões PPPoE ou anomalias em concentradores BNG.",
        "padrao": True,
    },
    {
        "id": "HARDWARE",
        "rotulo": "Hardware / Energia",
        "descricao": "CPU, memória, temperatura, ventoinhas, fontes e reboots.",
        "padrao": True,
    },
    {
        "id": "COLETA/SNMP",
        "rotulo": "Coleta / SNMP / No Data",
        "descricao": "Falhas de coleta SNMP, Zabbix Agent ou ausência de dados.",
        "padrao": True,
    },
    {
        "id": "OUTROS",
        "rotulo": "Outros eventos de infra",
        "descricao": "Eventos operacionais que não se enquadram nas demais categorias.",
        "padrao": True,
    },
    {
        "id": "CLIENTE",
        "rotulo": "Clientes individuais",
        "descricao": "Alertas individuais iniciados por 'Cliente:' (desligado por padrão; quando desligado ainda auxilia no cruzamento IXC de lotes de infra).",
        "padrao": False,
    },
]

CATEGORIAS_IDS: tuple[str, ...] = tuple(item["id"] for item in CATALOGO_CATEGORIAS)
SEVERIDADES_IDS: tuple[str, ...] = tuple(item["id"] for item in CATALOGO_SEVERIDADES)


class RegraCategoria(BaseModel):
    model_config = {"extra": "forbid"}

    ativo: bool = True
    severidade_minima: int | None = Field(default=None, ge=0, le=5)


def _severidades_padrao() -> dict[str, bool]:
    return {item["id"]: bool(item["padrao"]) for item in CATALOGO_SEVERIDADES}


def _categorias_padrao() -> dict[str, RegraCategoria]:
    return {item["id"]: RegraCategoria(ativo=bool(item["padrao"])) for item in CATALOGO_CATEGORIAS}


_REGEX_QUANTIFICADOR_ANINHADO_RE = re.compile(
    r"\((?:[^()\\]|\\.)*[+*](?:[^()\\]|\\.)*\)\s*(?:[+*]|\{\s*\d+\s*,)"
)


def _validar_lista_silencio(valores: list[str], campo: str) -> list[str]:
    if len(valores) > 100:
        raise ValueError(f"{campo} permite no máximo 100 regras.")
    limpos: list[str] = []
    vistos: set[str] = set()
    for bruto in valores:
        if not isinstance(bruto, str):
            raise ValueError(f"Cada item de {campo} deve ser texto.")
        item = bruto.strip()
        if not item:
            continue
        if len(item) < 2 or len(item) > 120:
            raise ValueError(f"Regra inválida em {campo}: '{item}' (use entre 2 e 120 caracteres).")
        if item.lower().startswith("re:"):
            padrao = item[3:].strip()
            if not padrao:
                raise ValueError(f"Expressão regular vazia em {campo}: '{item}'.")
            if _REGEX_QUANTIFICADOR_ANINHADO_RE.search(padrao):
                raise ValueError(
                    f"Regex rejeitado em {campo} ('{item}'): quantificadores aninhados podem causar lentidão (ReDoS)."
                )
            try:
                re.compile(padrao, re.IGNORECASE)
            except re.error as exc:
                raise ValueError(f"Regex inválido em {campo} ('{item}'): {exc}") from None
            item = f"re:{padrao}"
        chave = item.casefold()
        if chave not in vistos:
            vistos.add(chave)
            limpos.append(item)
    return limpos


class ConfigFiltrosAlertas(BaseModel):
    model_config = {"extra": "forbid"}

    versao: Literal[1] = 1
    formato_telegram: Literal["texto", "html"] = "html"
    incluir_id_alerta: bool = True
    reply_normalizacao: bool = True
    enviar_normalizacoes_orfas: bool = True
    permitir_severidade_desconhecida: bool = True
    origens: dict[str, bool] = Field(default_factory=lambda: {"ZABBIX": True, "RAVI": True})
    severidades: dict[str, bool] = Field(default_factory=_severidades_padrao)
    severidade_minima_por_origem: dict[str, int | None] = Field(
        default_factory=lambda: {"ZABBIX": None, "RAVI": None}
    )
    classificacoes: dict[str, bool] = Field(
        default_factory=lambda: {"CRITICO": True, "ALERTA": True, "INFORMATIVO": True}
    )
    categorias: dict[str, RegraCategoria] = Field(default_factory=_categorias_padrao)
    silenciar_equipamentos: list[str] = Field(default_factory=list)
    silenciar_problemas: list[str] = Field(default_factory=list)

    @field_validator("origens")
    @classmethod
    def _val_origens(cls, v: dict[str, bool]) -> dict[str, bool]:
        norm = {str(k).strip().upper(): bool(val) for k, val in v.items()}
        esperadas = set(ORIGENS_SUPORTADAS)
        if set(norm.keys()) != esperadas:
            raise ValueError(f"origens deve conter exatamente as chaves {sorted(esperadas)}.")
        return {k: norm[k] for k in ORIGENS_SUPORTADAS}

    @field_validator("severidades")
    @classmethod
    def _val_severidades(cls, v: dict[str, bool]) -> dict[str, bool]:
        norm = {str(k).strip(): bool(val) for k, val in v.items()}
        esperadas = set(SEVERIDADES_IDS)
        if set(norm.keys()) != esperadas:
            raise ValueError(f"severidades deve conter exatamente os níveis {sorted(esperadas)}.")
        return {k: norm[k] for k in SEVERIDADES_IDS}

    @field_validator("severidade_minima_por_origem")
    @classmethod
    def _val_sev_origem(cls, v: dict[str, int | None]) -> dict[str, int | None]:
        norm: dict[str, int | None] = {}
        for k, val in v.items():
            ku = str(k).strip().upper()
            if val is None or val == "":
                norm[ku] = None
            else:
                if isinstance(val, bool) or not isinstance(val, int) or not 0 <= val <= 5:
                    raise ValueError(f"severidade_minima_por_origem[{ku}] deve ser null ou inteiro de 0 a 5.")
                norm[ku] = val
        esperadas = set(ORIGENS_SUPORTADAS)
        if set(norm.keys()) != esperadas:
            raise ValueError(f"severidade_minima_por_origem deve conter exatamente {sorted(esperadas)}.")
        return {k: norm[k] for k in ORIGENS_SUPORTADAS}

    @field_validator("classificacoes")
    @classmethod
    def _val_classificacoes(cls, v: dict[str, bool]) -> dict[str, bool]:
        norm = {str(k).strip().upper(): bool(val) for k, val in v.items()}
        esperadas = set(CLASSIFICACOES_SUPORTADAS)
        if set(norm.keys()) != esperadas:
            raise ValueError(f"classificacoes deve conter exatamente {sorted(esperadas)}.")
        return {k: norm[k] for k in CLASSIFICACOES_SUPORTADAS}

    @field_validator("categorias")
    @classmethod
    def _val_categorias(cls, v: dict[str, RegraCategoria]) -> dict[str, RegraCategoria]:
        norm = {str(k).strip().upper(): val for k, val in v.items()}
        esperadas = set(CATEGORIAS_IDS)
        desconhecidas = set(norm.keys()) - esperadas
        faltantes = esperadas - set(norm.keys())
        if desconhecidas:
            raise ValueError(f"Categorias desconhecidas: {', '.join(sorted(desconhecidas))}.")
        if faltantes:
            raise ValueError(f"Categorias obrigatórias ausentes: {', '.join(sorted(faltantes))}.")
        return {k: norm[k] for k in CATEGORIAS_IDS}

    @field_validator("silenciar_equipamentos")
    @classmethod
    def _val_sil_eq(cls, v: list[str]) -> list[str]:
        return _validar_lista_silencio(v, "silenciar_equipamentos")

    @field_validator("silenciar_problemas")
    @classmethod
    def _val_sil_prob(cls, v: list[str]) -> list[str]:
        return _validar_lista_silencio(v, "silenciar_problemas")


def config_padrao() -> ConfigFiltrosAlertas:
    return ConfigFiltrosAlertas()


def severidade_minima_efetiva_origem(cfg: ConfigFiltrosAlertas, origem: str = "ZABBIX") -> int | None:
    """Retorna a menor severidade (0..5) habilitada para ``origem`` ou None se todas bloqueadas."""
    orig = (origem or "ZABBIX").strip().upper()
    if orig in cfg.origens and not cfg.origens[orig]:
        return None
    habilitadas = [int(k) for k, ativo in cfg.severidades.items() if ativo and k.isdigit()]
    if not habilitadas:
        return None
    min_global = min(habilitadas)
    min_orig = cfg.severidade_minima_por_origem.get(orig)
    if min_orig is not None:
        return max(min_global, int(min_orig))
    return min_global


def avisos_configuracao(cfg: ConfigFiltrosAlertas) -> list[str]:
    """Aponta combinações válidas, mas que podem silenciar alertas inesperadamente."""
    avisos: list[str] = []
    if not any(cfg.origens.values()):
        avisos.append("Todas as origens (ZABBIX e RAVI) estão desativadas: nenhum alerta será enviado.")
    if not any(cfg.severidades.values()) and not cfg.permitir_severidade_desconhecida:
        avisos.append("Todas as severidades estão desmarcadas: nenhum alerta de problema será enviado.")
    if not any(regra.ativo for regra in cfg.categorias.values()):
        avisos.append("Todas as categorias de evento estão desativadas: nenhum alerta será enviado.")
    if not any(cfg.classificacoes.values()):
        avisos.append("Todas as classificações (CRÍTICO, ALERTA, INFORMATIVO) estão desmarcadas.")
    return avisos


def _hash_bytes(conteudo: bytes) -> str:
    return hashlib.sha256(conteudo).hexdigest()[:16]


def _casou_regra_silencio(texto: str, regras: list[str]) -> str | None:
    if not texto or not regras:
        return None
    texto_low = texto.casefold()
    for regra in regras:
        if regra.lower().startswith("re:"):
            padrao = regra[3:]
            try:
                if re.search(padrao, texto, re.IGNORECASE):
                    return regra
            except re.error:
                continue
        elif regra.casefold() in texto_low:
            return regra
    return None


@dataclass(frozen=True)
class ResultadoFiltro:
    permitido: bool
    motivo: str
    categoria: str
    classificacao: str
    apenas_enriquecimento_cliente: bool = False


def avaliar_alerta(
    alerta: Alerta,
    cfg: ConfigFiltrosAlertas,
    *,
    tem_incidente_aberto: bool = False,
    sev_env_minima: int | None = None,
) -> ResultadoFiltro:
    """Decide se um alerta deve entrar no envio do Telegram conforme ``cfg``."""
    origem = (alerta.origem or "ZABBIX").strip().upper() or "ZABBIX"
    categoria = categorizar(alerta.problema or "")
    peso = peso_topologico(alerta.tags or {})
    classificacao = (
        CLASSIFICACAO_POR_PESO[peso[0]]
        if peso
        else classificar_por_severidade_zabbix(int(alerta.severidade))
    )

    # 1. Normalização de incidente já aberto e rastreado sempre fecha o #ALT_XXXX correspondente.
    if alerta.status == RESOLVIDO and tem_incidente_aberto:
        return ResultadoFiltro(
            permitido=True,
            motivo="normalizacao_de_alerta_aberto",
            categoria=categoria,
            classificacao=classificacao,
        )

    # 2. Origem
    if origem in cfg.origens and not cfg.origens[origem]:
        return ResultadoFiltro(
            permitido=False,
            motivo=f"origem {origem} desativada nos filtros",
            categoria=categoria,
            classificacao=classificacao,
        )

    # 3. Categoria (tratamento especial para CLIENTE quando desativado: mantém cruzamento IXC no lote)
    regra_cat = cfg.categorias.get(categoria) or RegraCategoria(ativo=True)
    if not regra_cat.ativo:
        if categoria == "CLIENTE":
            return ResultadoFiltro(
                permitido=True,
                motivo="cliente_apenas_enriquecimento_ixc",
                categoria=categoria,
                classificacao=classificacao,
                apenas_enriquecimento_cliente=True,
            )
        return ResultadoFiltro(
            permitido=False,
            motivo=f"categoria {categoria} desativada nos filtros",
            categoria=categoria,
            classificacao=classificacao,
        )

    # 4. Regras de silenciamento por equipamento ou problema
    hit_eq = _casou_regra_silencio(alerta.equipamento or "", cfg.silenciar_equipamentos)
    if hit_eq:
        return ResultadoFiltro(
            permitido=False,
            motivo=f"equipamento silenciado pela regra '{hit_eq}'",
            categoria=categoria,
            classificacao=classificacao,
        )
    hit_prob = _casou_regra_silencio(alerta.problema or "", cfg.silenciar_problemas)
    if hit_prob:
        return ResultadoFiltro(
            permitido=False,
            motivo=f"problema silenciado pela regra '{hit_prob}'",
            categoria=categoria,
            classificacao=classificacao,
        )

    # 5. Normalizações sem abertura prévia registrada
    if alerta.status == RESOLVIDO:
        if not cfg.enviar_normalizacoes_orfas:
            return ResultadoFiltro(
                permitido=False,
                motivo="normalização sem alerta aberto correspondente (órfã bloqueada)",
                categoria=categoria,
                classificacao=classificacao,
            )
        return ResultadoFiltro(
            permitido=True,
            motivo="normalizacao_permitida",
            categoria=categoria,
            classificacao=classificacao,
        )

    # 6. Severidade (para PROBLEMA)
    sev = int(alerta.severidade)
    if sev < 0:
        if not cfg.permitir_severidade_desconhecida:
            return ResultadoFiltro(
                permitido=False,
                motivo="severidade desconhecida bloqueada nos filtros",
                categoria=categoria,
                classificacao=classificacao,
            )
    else:
        if sev_env_minima is not None and sev < sev_env_minima:
            return ResultadoFiltro(
                permitido=False,
                motivo=f"severidade {sev} abaixo de NOC_SEVERIDADE_MINIMA ({sev_env_minima})",
                categoria=categoria,
                classificacao=classificacao,
            )
        if not cfg.severidades.get(str(sev), False):
            return ResultadoFiltro(
                permitido=False,
                motivo=f"severidade {sev} desmarcada nos filtros",
                categoria=categoria,
                classificacao=classificacao,
            )
        sev_orig = cfg.severidade_minima_por_origem.get(origem)
        if sev_orig is not None and sev < sev_orig:
            return ResultadoFiltro(
                permitido=False,
                motivo=f"severidade {sev} abaixo do mínimo ({sev_orig}) para {origem}",
                categoria=categoria,
                classificacao=classificacao,
            )
        if regra_cat.severidade_minima is not None and sev < regra_cat.severidade_minima:
            return ResultadoFiltro(
                permitido=False,
                motivo=f"severidade {sev} abaixo do mínimo ({regra_cat.severidade_minima}) da categoria {categoria}",
                categoria=categoria,
                classificacao=classificacao,
            )

    # 7. Classificação final (CRITICO / ALERTA / INFORMATIVO)
    if not cfg.classificacoes.get(classificacao, True):
        return ResultadoFiltro(
            permitido=False,
            motivo=f"classificação {classificacao} desmarcada nos filtros",
            categoria=categoria,
            classificacao=classificacao,
        )

    return ResultadoFiltro(
        permitido=True,
        motivo="permitido",
        categoria=categoria,
        classificacao=classificacao,
    )


class ConflitoVersaoFiltros(RuntimeError):
    """Indica que o arquivo foi alterado externamente antes de salvar pela UI."""

    def __init__(self, estado_atual: dict[str, Any]):
        super().__init__(
            "O arquivo config/filtros_alertas.json foi modificado externamente desde o último carregamento."
        )
        self.estado_atual = estado_atual


class GerenciadorFiltrosAlertas:
    """Carregador thread-safe com hot-reload automático por mtime/tamanho e escrita atômica."""

    def __init__(self, caminho: Path | str | None = None):
        self.caminho = Path(caminho) if caminho is not None else CAMINHO_FILTROS_PADRAO
        self._lock = threading.Lock()
        self._config: ConfigFiltrosAlertas = config_padrao()
        self._mtime_ns: int = -1
        self._tamanho: int = -1
        self._versao_arquivo: str = "padrao"
        self._atualizado_em: str | None = None
        self._ultimo_erro_arquivo: str | None = None
        self._carregado: bool = False

    def _escrever_atomico(self, cfg: ConfigFiltrosAlertas) -> tuple[bytes, os.stat_result]:
        self.caminho.parent.mkdir(parents=True, exist_ok=True)
        texto = json.dumps(cfg.model_dump(mode="json"), ensure_ascii=False, indent=2) + "\n"
        dados = texto.encode("utf-8")
        # Valida o próprio texto serializado antes de substituir o arquivo em produção.
        ConfigFiltrosAlertas.model_validate_json(dados)

        tmp = self.caminho.with_name(
            f".{self.caminho.name}.{os.getpid()}.{threading.get_ident()}.tmp"
        )
        try:
            with tmp.open("wb") as f:
                f.write(dados)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, self.caminho)
        finally:
            if tmp.exists():
                try:
                    tmp.unlink()
                except OSError:
                    pass
        return dados, self.caminho.stat()

    def _sincronizar_sem_lock(self, *, criar_se_ausente: bool = False) -> None:
        if not self.caminho.exists():
            if criar_se_ausente:
                try:
                    dados, st = self._escrever_atomico(self._config)
                    self._mtime_ns = st.st_mtime_ns
                    self._tamanho = st.st_size
                    self._versao_arquivo = _hash_bytes(dados)
                    self._atualizado_em = datetime.fromtimestamp(st.st_mtime, FUSO).isoformat(timespec="seconds")
                    self._ultimo_erro_arquivo = None
                    self._carregado = True
                    return
                except OSError as exc:
                    self._ultimo_erro_arquivo = f"Falha ao criar arquivo padrão: {exc}"
            self._versao_arquivo = "inexistente"
            self._atualizado_em = None
            self._carregado = True
            return

        try:
            st = self.caminho.stat()
        except OSError as exc:
            self._ultimo_erro_arquivo = f"Falha ao ler metadados do arquivo: {exc}"
            return

        if self._carregado and st.st_mtime_ns == self._mtime_ns and st.st_size == self._tamanho:
            return

        try:
            bruto = self.caminho.read_bytes()
            nova = ConfigFiltrosAlertas.model_validate_json(bruto.decode("utf-8"))
        except (OSError, UnicodeDecodeError, ValidationError, ValueError) as exc:
            self._mtime_ns = st.st_mtime_ns
            self._tamanho = st.st_size
            self._ultimo_erro_arquivo = f"Arquivo inválido (mantendo última configuração válida): {exc}"
            log.error("Erro ao recarregar %s: %s", self.caminho, exc)
            self._carregado = True
            return

        alterou = self._carregado and self._versao_arquivo != _hash_bytes(bruto)
        self._config = nova
        self._mtime_ns = st.st_mtime_ns
        self._tamanho = st.st_size
        self._versao_arquivo = _hash_bytes(bruto)
        self._atualizado_em = datetime.fromtimestamp(st.st_mtime, FUSO).isoformat(timespec="seconds")
        self._ultimo_erro_arquivo = None
        self._carregado = True
        if alterou:
            log.info("Filtros de alertas recarregados via hot-reload (%s).", self.caminho.name)

    def obter(self, *, criar_se_ausente: bool = False) -> ConfigFiltrosAlertas:
        """Retorna a configuração ativa (recarregando automaticamente se o arquivo mudou)."""
        with self._lock:
            self._sincronizar_sem_lock(criar_se_ausente=criar_se_ausente)
            return self._config

    def estado_completo(self, *, criar_se_ausente: bool = True) -> dict[str, Any]:
        with self._lock:
            self._sincronizar_sem_lock(criar_se_ausente=criar_se_ausente)
            return self._montar_estado_sem_lock()

    def _montar_estado_sem_lock(self) -> dict[str, Any]:
        try:
            rel = str(self.caminho.resolve().relative_to(RAIZ.resolve())).replace("\\", "/")
        except ValueError:
            rel = str(self.caminho)
        return {
            "ok": True,
            "config": self._config.model_dump(mode="json"),
            "avisos": avisos_configuracao(self._config),
            "arquivo": rel,
            "versao_arquivo": self._versao_arquivo,
            "atualizado_em": self._atualizado_em,
            "ultimo_erro_arquivo": self._ultimo_erro_arquivo,
            "catalogo_severidades": CATALOGO_SEVERIDADES,
            "catalogo_categorias": CATALOGO_CATEGORIAS,
            "origens_suportadas": list(ORIGENS_SUPORTADAS),
            "classificacoes_suportadas": list(CLASSIFICACOES_SUPORTADAS),
        }

    def salvar(
        self,
        dados: dict[str, Any] | ConfigFiltrosAlertas,
        *,
        versao_esperada: str | None = None,
        forcar: bool = False,
    ) -> dict[str, Any]:
        """Valida e grava a nova configuração atomicamente, checando conflito de versão."""
        nova = dados if isinstance(dados, ConfigFiltrosAlertas) else ConfigFiltrosAlertas.model_validate(dados)
        with self._lock:
            self._sincronizar_sem_lock(criar_se_ausente=False)
            if (
                versao_esperada
                and not forcar
                and self._versao_arquivo not in {"inexistente", "padrao"}
                and versao_esperada != self._versao_arquivo
            ):
                raise ConflitoVersaoFiltros(self._montar_estado_sem_lock())
            raw, st = self._escrever_atomico(nova)
            self._config = nova
            self._mtime_ns = st.st_mtime_ns
            self._tamanho = st.st_size
            self._versao_arquivo = _hash_bytes(raw)
            self._atualizado_em = datetime.fromtimestamp(st.st_mtime, FUSO).isoformat(timespec="seconds")
            self._ultimo_erro_arquivo = None
            self._carregado = True
            log.info("Filtros de alertas salvos em %s (versão %s).", self.caminho.name, self._versao_arquivo)
            return self._montar_estado_sem_lock()

    def restaurar_padrao(self) -> dict[str, Any]:
        return self.salvar(config_padrao(), forcar=True)


# Instância padrão compartilhada (webhook e painel compartilham o mesmo arquivo JSON).
filtros_padrao = GerenciadorFiltrosAlertas()
