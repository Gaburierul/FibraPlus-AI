"""
Correlação determinística de alertas (sem IA).

Faz o "trabalho braçal" antes de chamar a IA, para que ela receba dados já
organizados e para termos um diagnóstico de fallback caso a IA esteja indisponível:

* Casa problemas com suas resoluções e detecta oscilação (flapping).
* Extrai o site/POP e a função do equipamento a partir do hostname.
* Classifica cada alerta em uma categoria técnica (BGP, OSPF, PPPoE, SNMP...).
* Agrupa alertas próximos no tempo em "incidentes" (janelas).
* Aplica a regra de negócio das tags (backbone/edge = 1 Crítico, 2 Alerta, 3 Informativo).
"""
from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Optional

from noc.parser import PROBLEMA, RESOLVIDO, Alerta, normalizar

# --------------------------------------------------------------------------- #
# Regras de negócio
# --------------------------------------------------------------------------- #
CLASSIFICACAO_POR_PESO = {1: "CRITICO", 2: "ALERTA", 3: "INFORMATIVO"}
ORDEM_CLASSIFICACAO = {"CRITICO": 0, "ALERTA": 1, "INFORMATIVO": 2, "NORMALIZADO": 3}

# Tags que NÃO representam custo topológico, mesmo que tenham valor 1..3
_TAGS_NAO_TOPOLOGICAS = {
    "scope", "component", "interface", "neighbor", "class", "target", "port",
    "vlan", "ifindex", "item", "application", "service", "olt", "pon", "slot",
}

_FABRICANTES = {
    "HUAWEI", "DATACOM", "ZTE", "RAISECOM", "MIKROTIK", "JUNIPER", "CISCO",
    "NOKIA", "FIBERHOME", "PARKS", "INTELBRAS", "UBIQUITI", "TPLINK", "VSOL", "CDATA",
}
_FUNCOES_CONHECIDAS = {"ROTAS", "BACKBONE", "BORDA", "CGNAT", "CORE", "BGP", "DISTRIBUICAO"}
_TIPOS_GENERICOS = {"SWITCH", "SW", "OLT", "ROUTER", "ROTEADOR", "SERVER", "SERVIDOR"}

_CATEGORIAS: list[tuple[str, re.Pattern]] = [
    ("CLIENTE", re.compile(r"^cliente\b")),
    (
        "ONU_PON",
        re.compile(
            r"\bonu(?:s)?\b|\bont(?:s)?\b|(?<![a-z])(?:gpon|epon)(?:[-_]?olt)?|pon\s*(?:afetada|restaurada|down|offline)|queda massiva|\bdying\s*gasp\b|\blos\b"
        ),
    ),
    ("BGP", re.compile(r"\bbgp\b|established|peer")),
    ("LINK", re.compile(r"link down|operational status")),
    ("OSPF", re.compile(r"\bospf\b|adjacen")),
    ("PPPOE/BNG", re.compile(r"pppoe|sess(oes|ao|ion)s? (pppoe|ativas)|\bbng\b")),
    ("OPTICO", re.compile(r"atenua|rx power|tx power|optic|optica|\bdbm\b|gbic|sfp|transceiver")),
    ("LINK", re.compile(r"interface .* down|\bport\b.*down")),
    ("COLETA/SNMP", re.compile(r"snmp|no data|missing data|nodata|zabbix agent|sem coleta|items have been")),
    ("DISPONIBILIDADE", re.compile(r"icmp|ping|unreachable|unavailable|indisponi|esta down|is down|sem resposta")),
    ("HARDWARE", re.compile(r"\bcpu\b|memor|temperat|\bfan\b|ventoinha|power supply|fonte|disk|disco|reboot|reinici|uptime")),
    ("CONGESTIONAMENTO", re.compile(r"discard|errors?\b|erros?\b|utiliza|bandwidth|banda|saturac|crc")),
]


def categorizar(problema: str) -> str:
    texto = normalizar(problema)
    for nome, padrao in _CATEGORIAS:
        if padrao.search(texto):
            return nome
    return "OUTROS"


def decompor_hostname(host: str) -> tuple[str, str, Optional[str]]:
    """
    Separa o hostname no padrão FibraPlus em (site, funcao, fabricante).

    Ex.: 'CPE-EXEMPLO-HUAWEI-VS02-RR01' -> ('CPE-EXEMPLO', 'VS02-RR01', 'HUAWEI')
         'EXEMPLO-POP-DATACOM-PE01'     -> ('EXEMPLO-POP', 'PE01', 'DATACOM')
         'SWITCH 6730 (ITAPORA - ITP)'   -> ('ITAPORA-ITP', 'SWITCH-6730', None)
    """
    limpo = re.sub(r"[*~`'\"_]+", " ", host).strip()

    m = re.search(r"\(([^)]+)\)", limpo)
    if m:
        conteudo_paren = m.group(1).strip()
        fora = re.sub(r"\([^)]+\)", " ", limpo).strip()
        partes_paren = [p for p in re.split(r"[-_\s]+", conteudo_paren.upper()) if p]
        partes_fora = [p for p in re.split(r"[-_\s]+", fora.upper()) if p]
        fabricante = next((p for p in partes_fora + partes_paren if p in _FABRICANTES), None)

        eh_funcao_no_paren = (
            conteudo_paren.upper() in _FUNCOES_CONHECIDAS
            or (partes_paren and partes_paren[0] in _FUNCOES_CONHECIDAS)
        )
        eh_site_no_paren = not eh_funcao_no_paren and (
            (partes_fora and partes_fora[0] in _TIPOS_GENERICOS)
            or "-" in conteudo_paren
            or any("POP" in p for p in partes_paren)
        )
        if eh_site_no_paren:
            site = "-".join(partes_paren) or (partes_paren[0] if partes_paren else "?")
            funcao = "-".join(partes_fora) or "?"
            return site, funcao, fabricante

        site = "-".join(partes_fora) or limpo.upper()
        funcao = "-".join(partes_paren) or "?"
        return site, funcao, fabricante

    partes = [p.strip("()") for p in re.split(r"[-_\s]+", limpo.upper()) if p.strip("()")]
    for i, parte in enumerate(partes):
        if parte in _FABRICANTES:
            site = "-".join(partes[:i]) or partes[0]
            funcao = "-".join(partes[i + 1:]) or "?"
            return site, funcao, parte
    if len(partes) >= 2 and partes[0] in _TIPOS_GENERICOS:
        return "-".join(partes[1:]), partes[0], None
    if len(partes) >= 2:
        return "-".join(partes[:-1]), partes[-1], None
    return limpo.upper(), "?", None


def peso_topologico(tags: dict[str, str]) -> Optional[tuple[int, str]]:
    """Retorna (peso, 'tag=valor') da tag topológica mais crítica (1 é o mais crítico)."""
    melhor: Optional[tuple[int, str]] = None
    for chave, valor in tags.items():
        if chave in _TAGS_NAO_TOPOLOGICAS:
            continue
        v = valor.strip()
        if v in {"1", "2", "3"}:
            peso = int(v)
            if melhor is None or peso < melhor[0]:
                melhor = (peso, f"{chave}={v}")
    return melhor


def classificar_por_severidade_zabbix(sev: int) -> str:
    if sev < 0:
        return "ALERTA"  # nível desconhecido: conservador, nunca descartar como informativo
    if sev >= 4:
        return "CRITICO"
    if sev >= 2:
        return "ALERTA"
    return "INFORMATIVO"


# --------------------------------------------------------------------------- #
# Estruturas
# --------------------------------------------------------------------------- #
@dataclass
class Ocorrencia:
    """Estado consolidado de um mesmo (equipamento, problema) dentro do lote."""

    equipamento: str
    problema: str
    ip: Optional[str]
    nivel: str
    severidade: int
    categoria: str
    site: str
    funcao: str
    fabricante: Optional[str]
    inicio: Optional[datetime]
    estado: str  # ATIVO | RESOLVIDO | OSCILANDO
    vezes: int
    ultima_resolucao: Optional[datetime]
    duracoes: list[str]
    tags: dict[str, str]
    avisos: list[str]
    ultimo_evento: Optional[datetime] = None  # último início/resolução visto no lote
    ativo_no_zabbix: Optional[bool] = None  # preenchido pelo enriquecimento
    origens: list[str] = field(default_factory=list)
    codigo_alerta: str = ""
    reply_to_message_id: Optional[int] = None
    irmaos_abertos: list[str] = field(default_factory=list)
    event_id: str = ""
    trigger_id: str = ""
    contexto_topologico: dict[str, Any] = field(default_factory=dict)
    alcance: dict[str, Any] = field(default_factory=dict)
    diagnostico_deterministico: dict[str, str] = field(default_factory=dict)

    @property
    def peso(self) -> Optional[tuple[int, str]]:
        return peso_topologico(self.tags)

    @property
    def classificacao(self) -> str:
        p = self.peso
        return CLASSIFICACAO_POR_PESO[p[0]] if p else classificar_por_severidade_zabbix(self.severidade)

    def to_dict(self) -> dict:
        p = self.peso
        return {
            "equipamento": self.equipamento,
            "ip": self.ip,
            "site": self.site,
            "funcao": self.funcao,
            "fabricante": self.fabricante,
            "problema": self.problema,
            "categoria": self.categoria,
            "nivel_zabbix": self.nivel,
            "estado_no_lote": self.estado,
            "ocorrencias_no_lote": self.vezes,
            "inicio": self.inicio.strftime("%Y-%m-%d %H:%M:%S") if self.inicio else None,
            "ultima_resolucao": self.ultima_resolucao.strftime("%H:%M:%S") if self.ultima_resolucao else None,
            "duracoes": self.duracoes,
            "tags": self.tags,
            "peso_topologico": p[1] if p else None,
            "classificacao_regra": self.classificacao,
            "classificacao_origem": "tag" if p else "severidade_zabbix",
            "ativo_no_zabbix_agora": self.ativo_no_zabbix,
            "origens": self.origens,
            "avisos": self.avisos,
            **({"contexto_topologico": self.contexto_topologico} if self.contexto_topologico else {}),
            **({"alcance": self.alcance} if self.alcance else {}),
        }


@dataclass
class Incidente:
    """Grupo de ocorrências próximas no tempo (provável evento único)."""

    id: int
    ocorrencias: list[Ocorrencia] = field(default_factory=list)

    @property
    def inicio(self) -> Optional[datetime]:
        datas = [o.inicio for o in self.ocorrencias if o.inicio]
        return min(datas) if datas else None

    @property
    def fim(self) -> Optional[datetime]:
        datas = [o.ultimo_evento or o.inicio for o in self.ocorrencias if o.ultimo_evento or o.inicio]
        return max(datas) if datas else None

    @property
    def ativos(self) -> list[Ocorrencia]:
        return [o for o in self.ocorrencias if o.estado != "RESOLVIDO"]

    @property
    def classificacao(self) -> str:
        if not self.ativos:
            return "NORMALIZADO"
        return min((o.classificacao for o in self.ativos), key=lambda c: ORDEM_CLASSIFICACAO[c])

    @property
    def sites(self) -> list[str]:
        return sorted({o.site for o in self.ocorrencias})

    @property
    def categorias(self) -> list[str]:
        return sorted({o.categoria for o in self.ocorrencias})

    def to_dict(self) -> dict:
        return {
            "incidente": self.id,
            "janela": {
                "inicio": self.inicio.strftime("%Y-%m-%d %H:%M:%S") if self.inicio else None,
                "fim": self.fim.strftime("%Y-%m-%d %H:%M:%S") if self.fim else None,
            },
            "classificacao_regra": self.classificacao,
            "sites": self.sites,
            "categorias": self.categorias,
            "total_ocorrencias": len(self.ocorrencias),
            "ativos": len(self.ativos),
            "ocorrencias": [o.to_dict() for o in sorted(
                self.ocorrencias, key=lambda o: o.inicio or datetime.min)],
        }


@dataclass
class Correlacao:
    incidentes: list[Incidente]
    clientes_filtrados: int
    observacoes: list[str]
    alertas_clientes: list[Alerta] = field(default_factory=list)
    resumo_ixc: str = ""
    resumo_smartolt: str = ""
    detalhes_ixc: dict[str, Any] = field(default_factory=dict)
    detalhes_smartolt: dict[str, Any] = field(default_factory=dict)
    diagnosticos_ixc: list[Any] = field(default_factory=list, repr=False)
    ja_ativos_mesma_area: list[dict[str, Any]] = field(default_factory=list)

    @property
    def ocorrencias(self) -> list[Ocorrencia]:
        return [o for inc in self.incidentes for o in inc.ocorrencias]


# --------------------------------------------------------------------------- #
# Lógica principal
# --------------------------------------------------------------------------- #
def _consolidar(alertas: list[Alerta]) -> list[Ocorrencia]:
    por_chave: dict[tuple[str, str], list[Alerta]] = defaultdict(list)
    for a in alertas:
        por_chave[a.chave].append(a)

    ocorrencias: list[Ocorrencia] = []
    for grupo in por_chave.values():
        problemas = [a for a in grupo if a.status == PROBLEMA]
        resolucoes = [a for a in grupo if a.status == RESOLVIDO]
        inicios_todos = {a.inicio for a in grupo if a.inicio}

        # 1) Casamento exato pelo timestamp de início do problema (padrão Zabbix).
        inicios_resolvidos = {r.inicio for r in resolucoes if r.inicio}
        # 2) Resoluções genéricas (ex.: Ravi com apenas timestamp de fim ou sem início)
        #    são consumidas 1-para-1 em ordem cronológica para não fechar múltiplos problemas.
        res_genericas = sorted(
            resolucoes,
            key=lambda r: (r.fim or r.inicio) is None,
        )
        usadas: set[int] = set()
        pendentes = []
        for p in problemas:
            if p.inicio and p.inicio in inicios_resolvidos:
                continue
            resolvido = False
            for idx, r in enumerate(res_genericas):
                if idx in usadas:
                    continue
                t_r = r.fim or r.inicio
                if p.inicio and t_r and t_r >= p.inicio:
                    usadas.add(idx)
                    resolvido = True
                    break
                if not p.inicio and t_r is not None:
                    usadas.add(idx)
                    resolvido = True
                    break
            if not resolvido:
                pendentes.append(p)

        vezes = max(len(inicios_todos), len(problemas), 1)
        if vezes >= 2:
            estado = "OSCILANDO" if pendentes else "RESOLVIDO"
            if not pendentes and vezes >= 3:
                estado = "OSCILANDO"
        else:
            estado = "ATIVO" if pendentes else "RESOLVIDO"

        base = max(grupo, key=lambda a: (a.severidade, a.status == PROBLEMA))
        site, funcao, fabricante = decompor_hostname(base.equipamento)
        tags: dict[str, str] = {}
        avisos: list[str] = []
        for a in grupo:
            tags.update(a.tags)
            for av in a.avisos:
                if av not in avisos:
                    avisos.append(av)

        datas_validas = [a.inicio for a in grupo if a.inicio]
        fins = [r.fim for r in resolucoes if r.fim]
        # Preserva event_id/trigger_id mais recente (priorizando problema para link Zabbix)
        ev_ref = next((a for a in reversed(problemas) if a.event_id), None) or next(
            (a for a in reversed(grupo) if a.event_id), None
        )
        trig_ref = next((a.trigger_id for a in reversed(grupo) if a.trigger_id), "")
        ocorrencias.append(Ocorrencia(
            equipamento=base.equipamento,
            problema=base.problema,
            ip=next((a.ip for a in grupo if a.ip), None),
            nivel=base.nivel,
            severidade=base.severidade,
            categoria=categorizar(base.problema),
            site=site, funcao=funcao, fabricante=fabricante,
            inicio=min(datas_validas) if datas_validas else None,
            estado=estado,
            vezes=vezes if datas_validas else len(grupo),
            ultima_resolucao=max(fins) if fins else None,
            duracoes=[a.duracao for a in grupo if a.duracao],
            tags=tags,
            avisos=avisos,
            ultimo_evento=max(datas_validas + fins) if (datas_validas or fins) else None,
            origens=sorted({a.origem.strip().upper() for a in grupo if a.origem.strip()}),
            event_id=ev_ref.event_id if ev_ref else "",
            trigger_id=trig_ref,
        ))
    return ocorrencias


def _agrupar_por_tempo(ocorrencias: list[Ocorrencia], janela_min: int) -> list[Incidente]:
    com_data = sorted((o for o in ocorrencias if o.inicio), key=lambda o: o.inicio)
    sem_data = [o for o in ocorrencias if not o.inicio]

    incidentes: list[Incidente] = []
    inicio_janela: Optional[datetime] = None
    for o in com_data:
        if inicio_janela is None or (o.inicio - inicio_janela).total_seconds() > janela_min * 60:
            incidentes.append(Incidente(id=len(incidentes) + 1))
            inicio_janela = o.inicio
        incidentes[-1].ocorrencias.append(o)
    if sem_data:
        incidentes.append(Incidente(id=len(incidentes) + 1, ocorrencias=sem_data))
    return incidentes


def correlacionar(alertas: list[Alerta], janela_min: int = 10,
                  incluir_clientes: bool = False) -> Correlacao:
    observacoes: list[str] = []
    clientes = [a for a in alertas if categorizar(a.problema) == "CLIENTE"]
    if not incluir_clientes:
        alertas = [a for a in alertas if categorizar(a.problema) != "CLIENTE"]

    ocorrencias = _consolidar(alertas)

    # Macro não resolvida faz itens diferentes colapsarem no mesmo nome
    for o in ocorrencias:
        if any("Macro não resolvida" in av for av in o.avisos) and o.vezes >= 2:
            observacoes.append(
                f"{o.equipamento}: '{o.problema}' contém macro não resolvida; as {o.vezes} "
                "ocorrências podem ser itens DIFERENTES (ex.: interfaces/slots distintos) "
                "com o mesmo nome — não necessariamente oscilação do mesmo item."
            )

    incidentes = _agrupar_por_tempo(ocorrencias, janela_min)
    incidentes.sort(key=lambda i: (ORDEM_CLASSIFICACAO[i.classificacao],
                                   i.inicio or datetime.max))
    for n, inc in enumerate(incidentes, 1):
        inc.id = n
    return Correlacao(incidentes=incidentes,
                      clientes_filtrados=0 if incluir_clientes else len(clientes),
                      observacoes=observacoes,
                      alertas_clientes=[] if incluir_clientes else clientes)
