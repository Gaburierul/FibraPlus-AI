"""
Catálogo de ferramentas somente leitura (Read-Only) do NOC FibraPlus.

Centraliza todas as consultas que o agente investigativo (Hydrogen/Neon) e os
atalhos rápidos do painel web podem executar sobre Zabbix, IXC Provedor,
Ravicor e logs locais do webhook.

Diretrizes de segurança:
- 100% somente leitura: nenhuma ferramenta altera hosts, triggers, contratos,
  cadastros, arquivos ou executa comandos de shell.
- Dados sensíveis de clientes (CPF/CNPJ, nome civil, telefone, e-mail, endereço,
  senhas e faturas) continuam removidos/mascarados na camada ``clients/ixc.py``.
- Todas as saídas são estruturadas, resumidas e limitadas em tamanho para não
  estourar a janela de contexto do modelo.
"""
from __future__ import annotations

import json
import re
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path
from typing import Any

from noc.consulta import (
    FUSO,
    SEVERIDADES,
    agrupar,
    buscar_ativos,
    buscar_historico,
)
from noc.parser import normalizar

RAIZ = Path(__file__).resolve().parent.parent
MAX_CHARS_RETORNO_FERRAMENTA = 28_000

_CACHE_HOSTS_LOCK = threading.Lock()
_CACHE_HOSTS_TS: float = 0.0
_CACHE_HOSTS_DATA: list[dict[str, Any]] = []
_CACHE_HOSTS_TTL_S = 300.0


def limpar_cache_hosts_zabbix() -> None:
    """Limpa o cache em memória do catálogo de hosts/grupos do Zabbix."""
    global _CACHE_HOSTS_TS, _CACHE_HOSTS_DATA
    with _CACHE_HOSTS_LOCK:
        _CACHE_HOSTS_TS = 0.0
        _CACHE_HOSTS_DATA = []


def _obter_catalogo_hosts_zabbix(zbx: Any) -> list[dict[str, Any]]:
    """Carrega e mantém em cache (5 min) todos os hosts com interfaces e hostgroups (cidades/POPs)."""
    global _CACHE_HOSTS_TS, _CACHE_HOSTS_DATA
    agora = time.monotonic()
    with _CACHE_HOSTS_LOCK:
        if _CACHE_HOSTS_DATA and (agora - _CACHE_HOSTS_TS) < _CACHE_HOSTS_TTL_S:
            return _CACHE_HOSTS_DATA

    brutos = zbx.get_hosts(search=None, limit=2000, with_interfaces=True, with_groups=True)
    catalogo: list[dict[str, Any]] = []
    for h in brutos or []:
        ips = sorted({
            str(iface.get("ip", "")).strip()
            for iface in (h.get("interfaces") or [])
            if iface.get("ip") and iface.get("ip") != "127.0.0.1"
        })
        grupos = [
            str(g.get("name", "")).strip()
            for g in (h.get("hostgroups") or h.get("groups") or [])
            if g.get("name")
        ]
        nome = str(h.get("name") or h.get("host") or "")
        host_tec = str(h.get("host") or "")
        texto_norm = normalizar(" ".join([nome, host_tec, *ips, *grupos]))
        catalogo.append({
            "hostid": h.get("hostid"),
            "name": nome,
            "host": host_tec,
            "monitorado": str(h.get("status", "0")) == "0",
            "ips": ips,
            "grupos": grupos,
            "_texto_norm": texto_norm,
        })

    with _CACHE_HOSTS_LOCK:
        _CACHE_HOSTS_TS = agora
        _CACHE_HOSTS_DATA = catalogo
    return catalogo


def _filtrar_eventos_inteligente(
    eventos: list[Any],
    *,
    termos: list[str],
    excluir: list[str],
    escopo: str,
    qualquer_termo: bool,
    grupos_por_host: dict[str, str],
) -> list[Any]:
    """Filtra eventos por escopo, inclusão (AND ou OR) e exclusão considerando também os hostgroups (cidades)."""
    incluir_n = [normalizar(t) for t in termos if t.strip()]
    excluir_n = [normalizar(t) for t in excluir if t.strip()]
    resultado = []
    for e in eventos:
        if escopo == "infra" and e.eh_cliente:
            continue
        if escopo == "clientes" and not e.eh_cliente:
            continue
        texto = e.texto_busca()
        extra_grupos = grupos_por_host.get(e.host.lower()) or grupos_por_host.get(e.host_tecnico.lower()) or ""
        if extra_grupos:
            texto = f"{texto} {extra_grupos}"
        if incluir_n:
            casou = any(t in texto for t in incluir_n) if qualquer_termo else all(t in texto for t in incluir_n)
            if not casou:
                continue
        if excluir_n and any(t in texto for t in excluir_n):
            continue
        resultado.append(e)
    return resultado


def _parse_data_hora_local(texto: str) -> int:
    """Converte 'YYYY-MM-DD HH:MM[:SS]', 'DD/MM/YYYY HH:MM[:SS]' ou 'YYYY-MM-DD' em Unix timestamp."""
    bruto = (texto or "").strip()
    if not bruto:
        raise ValueError("Data/hora vazia.")
    formatos = (
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d %H:%M",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%dT%H:%M",
        "%d/%m/%Y %H:%M:%S",
        "%d/%m/%Y %H:%M",
        "%Y-%m-%d",
        "%d/%m/%Y",
    )
    for fmt in formatos:
        try:
            dt = datetime.strptime(bruto, fmt).replace(tzinfo=FUSO)
            return int(dt.timestamp())
        except ValueError:
            continue
    raise ValueError(
        f"Formato de data/hora inválido: {bruto!r}. Use 'YYYY-MM-DD HH:MM' ou 'DD/MM/YYYY HH:MM'."
    )


def _fmt_clock(clock: Any, formato: str = "%d/%m %H:%M:%S") -> str:
    try:
        ts = int(float(clock))
    except (TypeError, ValueError):
        return "-"
    if ts <= 0:
        return "-"
    return datetime.fromtimestamp(ts, FUSO).strftime(formato)


def _fmt_valor_metrica(nome: str, valor: Any, unidades: str = "") -> str:
    bruto = str(valor if valor is not None else "").strip()
    if not bruto:
        return "-"
    u = (unidades or "").strip()
    nome_low = (nome or "").lower()
    if "bits" in nome_low or u.lower() in {"bps", "b"}:
        try:
            fv = float(bruto)
            if abs(fv) >= 1e9:
                return f"{fv / 1e9:.2f} Gbps"
            if abs(fv) >= 1e6:
                return f"{fv / 1e6:.2f} Mbps"
            if abs(fv) >= 1e3:
                return f"{fv / 1e3:.1f} Kbps"
            return f"{fv:.0f} bps"
        except ValueError:
            pass
    if u:
        return f"{bruto} {u}"
    return bruto


def _truncar_saida(dados: dict[str, Any]) -> str:
    texto = json.dumps(dados, ensure_ascii=False, separators=(",", ":"))
    if len(texto) <= MAX_CHARS_RETORNO_FERRAMENTA:
        return texto
    # Reduz listas grandes progressivamente preservando o máximo de dados válidos
    for limite_lista in (70, 45, 30, 20, 12):
        enxuto = dict(dados)
        reduziu = False
        for chave, val in list(enxuto.items()):
            if isinstance(val, list) and len(val) > limite_lista:
                enxuto[chave] = val[:limite_lista]
                enxuto[f"{chave}_truncado"] = f"Exibindo {limite_lista} de {len(val)} itens."
                reduziu = True
        if reduziu:
            texto = json.dumps(enxuto, ensure_ascii=False, separators=(",", ":"))
            if len(texto) <= MAX_CHARS_RETORNO_FERRAMENTA:
                return texto
    return texto[: MAX_CHARS_RETORNO_FERRAMENTA - 80] + ' ... [saída truncada por limite de tamanho]"}'


# ---------------------------------------------------------------------------
# Rótulos amigáveis para feedback em tempo real na interface (SSE)
# ---------------------------------------------------------------------------

ROTULOS_FERRAMENTAS: dict[str, str] = {
    "zabbix_problemas_ativos": "Consultando problemas ativos no Zabbix",
    "zabbix_historico_eventos": "Consultando histórico de eventos no Zabbix",
    "zabbix_buscar_hosts": "Buscando equipamentos no Zabbix",
    "zabbix_metricas_host": "Lendo métricas e interfaces no Zabbix",
    "zabbix_historico_metrica": "Analisando série temporal de métricas no Zabbix",
    "zabbix_resumo_olt_pon": "Consolidando saúde PON a PON da OLT no Zabbix",
    "ixc_diagnosticar_cliente": "Consultando diagnóstico do cliente no IXC",
    "ixc_historico_radius": "Verificando histórico de sessões Radius (radacct) no IXC",
    "ixc_clientes_fibra": "Cruzando ONUs/fibra por PON ou localidade no IXC",
    "ixc_chamados_recentes": "Consultando Ordens de Serviço no IXC",
    "ravicor_consultar": "Consultando equipamentos e OLTs no Ravicor",
    "ravicor_olts": "Consultando OLTs, incidentes de PON e sinal óptico no Ravicor",
    "ravicor_flow": "Analisando tráfego, anomalias e eventos Anti-DDoS no Ravicor Flow",
    "ravicor_concentradoras": "Consultando concentradoras BNG e sessões PPPoE no Ravicor",
    "ravicor_infra_servicos": "Consultando sensores, RBL, DNS e serviços no Ravicor",
    "smartolt_olts": "Consultando OLTs, quedas de PON e sinais no SmartOLT",
    "smartolt_onu": "Consultando ONU específica e histórico no SmartOLT",
    "noc_diagnosticar_cliente": "Executando diagnóstico unificado do cliente (IXC + SmartOLT + BRAS)",
    "noc_saude_e_logs": "Verificando saúde do NOC e logs recentes do webhook",
}


# ---------------------------------------------------------------------------
# Declarações JSON Schema para a Gemini Interactions API (Function Calling)
# ---------------------------------------------------------------------------

TOOLS_DECLARATIONS: list[dict[str, Any]] = [
    {
        "type": "function",
        "name": "zabbix_problemas_ativos",
        "description": (
            "Lista problemas atualmente abertos no Zabbix, com filtros opcionais por "
            "equipamento, cidade, protocolo, escopo (infra, clientes ou todos) e severidade mínima."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "termos": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": (
                        "Filtros por nome completo da cidade/hostgroup (ex.: 'Cidade A', 'Cidade B'), "
                        "sigla do POP, host, protocolo ou tag."
                    ),
                },
                "qualquer_termo": {
                    "type": "boolean",
                    "description": (
                        "Se true, usa lógica OU (basta casar UM dos termos — ideal para consultar "
                        "várias cidades ou equipamentos em uma única chamada). Padrão false (E)."
                    ),
                },
                "excluir": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Termos para excluir do resultado.",
                },
                "escopo": {
                    "type": "string",
                    "enum": ["infra", "clientes", "todos"],
                    "description": "Padrão 'infra' para focar em backbone/PE/switch/OLT; use 'clientes' ou 'todos' quando precisar de ONUs.",
                },
                "severidade_min": {
                    "type": "integer",
                    "description": "Severidade mínima Zabbix de 0 a 5 (padrão 2 = Warning).",
                },
                "limite": {
                    "type": "integer",
                    "description": "Máximo de grupos retornados (padrão 60, máx 150).",
                },
            },
        },
    },
    {
        "type": "function",
        "name": "zabbix_historico_eventos",
        "description": (
            "Busca histórico de transições (problemas e resoluções) no Zabbix em uma janela "
            "de tempo, identificando oscilações (flapping) e hosts com mais quedas."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "horas": {
                    "type": "number",
                    "description": "Últimas N horas até agora (padrão 2; máx 168). Ignorado se desde/ate forem informados.",
                },
                "desde": {
                    "type": "string",
                    "description": "Início da janela no fuso America/Campo_Grande, ex.: '2026-11-18 05:30'.",
                },
                "ate": {
                    "type": "string",
                    "description": "Fim da janela no fuso America/Campo_Grande (padrão: agora).",
                },
                "termos": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Filtros de inclusão (nome da cidade/hostgroup, sigla, host, protocolo ou tag).",
                },
                "qualquer_termo": {
                    "type": "boolean",
                    "description": "Se true, usa lógica OU para consultar várias cidades/hosts em uma só chamada (padrão false).",
                },
                "excluir": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Filtros de exclusão.",
                },
                "escopo": {
                    "type": "string",
                    "enum": ["infra", "clientes", "todos"],
                    "description": "Padrão 'infra'.",
                },
                "severidade_min": {
                    "type": "integer",
                    "description": "Severidade mínima de 0 a 5 (padrão 2).",
                },
                "limite": {
                    "type": "integer",
                    "description": "Máximo de grupos detalhados (padrão 60, máx 150).",
                },
            },
        },
    },
    {
        "type": "function",
        "name": "zabbix_buscar_hosts",
        "description": (
            "Procura hosts cadastrados no Zabbix comparando sem acento contra nome, IP e grupos de hosts "
            "(inclui nomes completos das cidades/POPs cadastrados como hostgroups). "
            "Aceita uma lista em 'buscas' para localizar várias cidades/POPs em uma única chamada."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "busca": {
                    "type": "string",
                    "description": "Trecho do nome do equipamento, cidade, sigla do POP ou IP (vazio para listar resumo).",
                },
                "buscas": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Lista de cidades/siglas/equipamentos para buscar de uma só vez (lógica OU, ex.: ['Cidade A', 'Cidade B', 'OLT']).",
                },
                "limite": {
                    "type": "integer",
                    "description": "Máximo de hosts (padrão 50, máx 200).",
                },
            },
        },
    },
    {
        "type": "function",
        "name": "zabbix_metricas_host",
        "description": (
            "Consulta valores atuais de métricas (item.get) de um ou vários hosts no Zabbix: tráfego de interfaces "
            "(Bits), utilização, erros, descartes, status operacional, sinal óptico, temperatura, CPU, uptime ou VLANs. "
            "Para checar vários equipamentos com interfaces diferentes de uma só vez, use 'consultas'."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "host": {
                    "type": "string",
                    "description": "Nome exato, parcial ou hostid de um único equipamento no Zabbix.",
                },
                "hosts": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Opcional: lista de até 8 equipamentos para consultar com os mesmos 'filtros'.",
                },
                "consultas": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "host": {"type": "string", "description": "Nome ou hostid do equipamento."},
                            "filtros": {
                                "type": "array",
                                "items": {"type": "string"},
                                "description": "Trechos de métricas deste equipamento.",
                            },
                            "filtro_chave": {"type": "string"},
                        },
                        "required": ["host"],
                    },
                    "description": "Opcional: lote de até 8 equipamentos com filtros individuais em uma única chamada paralela.",
                },
                "filtros": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Lista de trechos de nome de métrica para filtrar (qualquer um casa, ex.: ['Eth-Trunk', 'Temperatura', 'Uptime']).",
                },
                "filtro_chave": {
                    "type": "string",
                    "description": "Opcional: filtro parcial por key_ do Zabbix (ex.: 'onu.rx', 'onu.status').",
                },
                "limite": {
                    "type": "integer",
                    "description": "Máximo de métricas por host (padrão 80 em consulta única; padrão 35 em lote; máx 180).",
                },
            },
        },
    },
    {
        "type": "function",
        "name": "zabbix_historico_metrica",
        "description": (
            "Consulta série temporal (history.get ou trend.get) de métricas específicas de um host "
            "em uma janela de tempo, retornando mínimo, máximo, média e pontos amostrados na linha do tempo."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "host": {
                    "type": "string",
                    "description": "Nome exato, parcial ou hostid do equipamento no Zabbix.",
                },
                "filtros_metrica": {
                    "type": "array",
                    "items": {"type": "string"},
                    "description": "Trechos para selecionar os itens desejados (ex.: ['Vlanif617', 'Bits'] ou ['onu.rx']).",
                },
                "horas": {
                    "type": "number",
                    "description": "Últimas N horas até agora (padrão 3). Ignorado se 'desde' for informado.",
                },
                "desde": {
                    "type": "string",
                    "description": "Início no fuso America/Campo_Grande, ex.: '2026-11-18 05:30'.",
                },
                "ate": {
                    "type": "string",
                    "description": "Fim no fuso America/Campo_Grande (padrão: agora).",
                },
                "max_itens": {
                    "type": "integer",
                    "description": "Máximo de métricas consultadas (padrão 8, máx 15).",
                },
            },
            "required": ["host", "filtros_metrica"],
        },
    },
    {
        "type": "function",
        "name": "zabbix_resumo_olt_pon",
        "description": (
            "Faz diagnóstico consolidado de uma OLT (ZTE GPON ou VSOL EPON): mostra totais de ONUs "
            "provisionadas, online, LOSS, DyingGasp e offline por porta PON, além das triggers de infra e "
            "distribuição das quedas de clientes por motivo (-80 LOS vs -90 DyingGasp/Energia vs Sinal alto)."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "host_olt": {
                    "type": "string",
                    "description": "Nome exato, parcial ou hostid da OLT no Zabbix (ex.: 'LAB-POP-ZTE-OLT01').",
                },
            },
            "required": ["host_olt"],
        },
    },
    {
        "type": "function",
        "name": "ixc_diagnosticar_cliente",
        "description": (
            "Consulta completa e sanitizada (LGPD) de um cliente no IXC Provedor por login PPPoE, "
            "MAC, serial da ONU, IP ou #id_cliente. Retorna status Radius, sinal óptico RX/TX e porta PON, "
            "situação contratual (diferenciando falha técnica de bloqueio financeiro/administrativo) e Ordens de Serviço abertas."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "termo": {
                    "type": "string",
                    "description": "Login PPPoE, MAC, serial de ONU (ex.: 'ZTEG...'), IP ou '#id_cliente'.",
                },
            },
            "required": ["termo"],
        },
    },
    {
        "type": "function",
        "name": "ixc_historico_radius",
        "description": (
            "Consulta o histórico de sessões Radius na tabela radacct do IXC por login, IP exato, "
            "prefixo de IP (ex.: '198.51.100.') ou MAC. Útil para ver horários de queda, motivo de desconexão "
            "(acctterminatecause), NAS e qual login usava determinado IP."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "username": {
                    "type": "string",
                    "description": "Login PPPoE exato para buscar sessões recentes.",
                },
                "ip": {
                    "type": "string",
                    "description": "IPv4 exato ou prefixo (se prefixo_ip=true, ex.: '198.51.100.').",
                },
                "prefixo_ip": {
                    "type": "boolean",
                    "description": "Quando true, usa busca por prefixo (operador LIKE 'L') no campo framedipaddress.",
                },
                "mac": {
                    "type": "string",
                    "description": "MAC do roteador/CPE (callingstationid).",
                },
                "limite": {
                    "type": "integer",
                    "description": "Quantidade de sessões (padrão 20, máx 50).",
                },
            },
        },
    },
    {
        "type": "function",
        "name": "ixc_clientes_fibra",
        "description": (
            "Consulta ONUs/fibra sincronizadas no IXC (radpop_radio_cliente_fibra) por porta PON "
            "(ponid), bairro, id_transmissor ou serial/MAC."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "ponid": {"type": "string", "description": "Identificador da porta PON no IXC (ex.: '1/8/13')."},
                "bairro": {"type": "string", "description": "Nome do bairro (busca parcial)."},
                "id_transmissor": {"type": "string", "description": "ID numérico do transmissor/OLT no IXC."},
                "serial_ou_mac": {"type": "string", "description": "Serial da ONU ou MAC."},
                "limite": {"type": "integer", "description": "Máximo de registros (padrão 30, máx 80)."},
            },
        },
    },
    {
        "type": "function",
        "name": "ixc_chamados_recentes",
        "description": (
            "Lista Ordens de Serviço recentes no IXC (su_oss_chamado), já sanitizadas (sem CPF/telefone/e-mail), "
            "filtrando por status (A=Aberto, EN=Encaminhado, AG=Agendado, EX=Em Execução, F=Finalizado) ou termo no título."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "status": {
                    "type": "string",
                    "description": "Código de status da O.S. (ex.: 'A', 'EN', 'AG', 'EX', 'F').",
                },
                "termo_titulo": {
                    "type": "string",
                    "description": "Trecho para buscar no título da O.S.",
                },
                "limite": {
                    "type": "integer",
                    "description": "Máximo de chamados (padrão 20, máx 40).",
                },
            },
        },
    },
    {
        "type": "function",
        "name": "ravicor_consultar",
        "description": "Busca dispositivos, concentradoras ou OLTs cadastrados no Ravicor por nome, IP ou grupo.",
        "parameters": {
            "type": "object",
            "properties": {
                "busca": {
                    "type": "string",
                    "description": "Nome, sigla da cidade ou IP (vazio para listar resumo de OLTs e grupos).",
                },
                "limite": {
                    "type": "integer",
                    "description": "Máximo de registros (padrão 25, máx 50).",
                },
            },
        },
    },
    {
        "type": "function",
        "name": "ravicor_olts",
        "description": (
            "Consulta monitoramento GPON/OLT no Ravicor v7.2 (somente leitura): incidentes de PON ativos, "
            "OLTs fora de coleta, resumo de ONTs por OLT (online/offline/break/low-signal), ONTs caídas, "
            "ranking de ONTs com sinal óptico degradado (low_signal) e busca de ONT por serial/MAC/slot."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "modo": {
                    "type": "string",
                    "enum": ["resumo", "olt", "onts_down", "sinal_baixo", "buscar_ont"],
                    "description": (
                        "'resumo' (padrão: OLTs fora + incidentes de PON ativos + lista de OLTs), "
                        "'olt' (saúde detalhada de uma OLT), 'onts_down' (ONTs desconectadas), "
                        "'sinal_baixo' (ranking de RX degradado), 'buscar_ont' (por serial/MAC/slot)."
                    ),
                },
                "olt": {
                    "type": "string",
                    "description": "Nome exato, trecho ou ID da OLT (aceita nome da cidade sem acento).",
                },
                "serial": {
                    "type": "string",
                    "description": "Número de série (ns) da ONT para modo='buscar_ont' (ex.: 'ZTEG...').",
                },
                "mac": {
                    "type": "string",
                    "description": "MAC da ONT para modo='buscar_ont'.",
                },
                "slot": {
                    "type": "string",
                    "description": "Slot da OLT para filtrar ou buscar ONTs.",
                },
                "pon": {
                    "type": "string",
                    "description": "Porta PON da OLT para filtrar ou buscar ONTs.",
                },
                "causa": {
                    "type": "string",
                    "description": "Opcional em modo='onts_down': filtra por causa (ex.: 'power_off', 'break', 'los').",
                },
                "threshold": {
                    "type": "number",
                    "description": "Opcional em modo='sinal_baixo': limiar de RX em dBm (ex.: -27).",
                },
                "limite": {
                    "type": "integer",
                    "description": "Máximo de registros retornados (padrão 25, máx 80).",
                },
            },
        },
    },
    {
        "type": "function",
        "name": "ravicor_flow",
        "description": (
            "Consulta o módulo Flow & Anti-DDoS do Ravicor v7.2 (somente leitura): tráfego agregado em Gbps, "
            "anomalias de tráfego ativas, eventos de ataque DDoS (vetor, IP alvo, pico bps/pps), mitigações, "
            "tráfego ao vivo por exporter/interface, top ASNs/conteúdo e peers BGP do Flow."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "modo": {
                    "type": "string",
                    "enum": ["resumo", "anomalias", "eventos", "ao_vivo", "top", "bgp", "exporters"],
                    "description": (
                        "'resumo' (padrão: overview + anomalias ativas + eventos DDoS ativos/recentes + mitigações), "
                        "'anomalias', 'eventos', 'ao_vivo' (tráfego por exporter/interface), 'top' (top ASNs/conteúdo), "
                        "'bgp' (peers BGP do Flow) ou 'exporters'."
                    ),
                },
                "somente_ativos": {
                    "type": "boolean",
                    "description": "Quando true, retorna apenas anomalias/eventos atualmente ativos (padrão true em anomalias).",
                },
                "termo": {
                    "type": "string",
                    "description": "Filtro parcial opcional (nome de exporter, interface, vetor de ataque, ASN ou IP).",
                },
                "limite": {
                    "type": "integer",
                    "description": "Máximo de itens retornados (padrão 20, máx 60).",
                },
            },
        },
    },
    {
        "type": "function",
        "name": "ravicor_concentradoras",
        "description": (
            "Consulta concentradoras BNG/BRAS e sessões PPPoE no Ravicor v7.2 (somente leitura): "
            "estatísticas globais (online/offline por BRAS), diagnóstico de um usuário PPPoE "
            "(IP, VLAN, tráfego, ping_ms, jitter_ms, packet_loss, quedas e histórico) e lista de usuários offline."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "modo": {
                    "type": "string",
                    "enum": ["resumo", "usuario", "offline"],
                    "description": (
                        "'resumo' (padrão: estatísticas das BRAS e contagem online/offline), "
                        "'usuario' (detalhes de sessão + ping/jitter/perda + histórico de um login PPPoE), "
                        "'offline' (lista sessões desconectadas filtrável por concentradora ou termo)."
                    ),
                },
                "username": {
                    "type": "string",
                    "description": "Login PPPoE do usuário para modo='usuario' (com ou sem '@dominio').",
                },
                "concentradora": {
                    "type": "string",
                    "description": "Opcional: nome parcial ou ID da concentradora (ex.: 'SPIPE', 'ALT', '2').",
                },
                "termo": {
                    "type": "string",
                    "description": "Filtro opcional em modo='offline' (trecho de username, IP ou VLAN).",
                },
                "limite": {
                    "type": "integer",
                    "description": "Máximo de registros retornados (padrão 25, máx 60).",
                },
            },
        },
    },
    {
        "type": "function",
        "name": "ravicor_infra_servicos",
        "description": (
            "Consulta módulos complementares do Ravicor v7.2 (somente leitura): alertas/sensores/topologia "
            "dos dispositivos monitorados, verificação de blocos CIDR e IPs em RBL/blacklist (IP Docs), "
            "saúde do DNS (Unbound recursivo e zonas autoritativas) e monitoramento de Serviços externos."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "modo": {
                    "type": "string",
                    "enum": ["alertas", "dispositivo", "topologia", "ipdocs_rbl", "dns", "servicos"],
                    "description": (
                        "'alertas' (resumo de dispositivos/sensores + alertas ativos no Ravicor), "
                        "'dispositivo' (busca equipamento e lê sensores atuais), "
                        "'topologia' (árvore de grupos/sensores com foco em falhas), "
                        "'ipdocs_rbl' (blocos CIDR, ocupação e consulta de IPs em blacklist RBL), "
                        "'dns' (Unbound recursivo + domínios autoritativos) ou "
                        "'servicos' (downdetector de serviços externos)."
                    ),
                },
                "termo": {
                    "type": "string",
                    "description": "Filtro opcional (nome de dispositivo, grupo, IP, domínio ou serviço).",
                },
                "ip": {
                    "type": "string",
                    "description": "Opcional em modo='ipdocs_rbl': IP público específico para consultar status e RBL.",
                },
                "somente_rbl": {
                    "type": "boolean",
                    "description": "Em modo='ipdocs_rbl', quando true (padrão) lista apenas IPs em blacklist RBL.",
                },
                "device_id": {
                    "type": "integer",
                    "description": "Opcional em modo='dispositivo': ID numérico direto do dispositivo no Ravicor.",
                },
                "limite": {
                    "type": "integer",
                    "description": "Máximo de itens retornados (padrão 25, máx 60).",
                },
            },
        },
    },
    {
        "type": "function",
        "name": "smartolt_olts",
        "description": (
            "Consulta infraestrutura GPON/OLT no SmartOLT (estritamente somente leitura, com cache e proteção de cota). "
            "Use 'resumo' para visão geral de quedas de PON (pré-agrupadas por LOS/energia/offline + CTOs) e "
            "uptime/temperatura/tensão/bateria das OLTs; 'outages' para focar apenas nas quedas ativas; "
            "'olt' para detalhar 1 OLT (portas PON, uplinks, placas e quedas); 'sinal_baixo' para listar ONUs "
            "paginadas em sinal critical/warning; 'offline' para listar ONUs paginadas em los/pwrfail/offline; "
            "'nao_configuradas' para ONUs pendentes de autorização; e 'cota' (0 requisições HTTP) para ver o saldo "
            "de requisições/cache restante."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "modo": {
                    "type": "string",
                    "enum": ["resumo", "outages", "olt", "sinal_baixo", "offline", "nao_configuradas", "cota"],
                    "description": "Tipo de consulta no SmartOLT (padrão 'resumo').",
                },
                "olt": {
                    "type": "string",
                    "description": "Nome exato, trecho, hostname Zabbix, IP ou ID da OLT (aceita sem acento).",
                },
                "ip": {
                    "type": "string",
                    "description": "IP opcional da OLT (usado para casar automaticamente com o nome no SmartOLT).",
                },
                "board": {
                    "type": "string",
                    "description": "Board/slot opcional para filtrar em 'sinal_baixo' ou 'offline' (exige 'olt').",
                },
                "port": {
                    "type": "string",
                    "description": "Porta PON opcional para filtrar em 'sinal_baixo' ou 'offline' (exige 'olt' e 'board').",
                },
                "zona": {
                    "type": "string",
                    "description": "Nome da zona opcional para filtrar em 'sinal_baixo' ou 'offline'.",
                },
                "odb": {
                    "type": "string",
                    "description": "Nome da caixa/splitter (ODB/CTO) opcional em 'sinal_baixo' ou 'offline'.",
                },
                "nivel": {
                    "type": "string",
                    "enum": ["critical", "warning", "very_good"],
                    "description": "Nível de sinal em modo='sinal_baixo' (padrão 'critical').",
                },
                "causa": {
                    "type": "string",
                    "description": "Filtro em modo='offline': 'los', 'pwrfail', 'offline' ou combinação separada por vírgula.",
                },
                "incluir_placas": {
                    "type": "boolean",
                    "description": "Em modo='olt', inclui placas/slots (cache 30 min). Padrão false para economizar cota.",
                },
                "incluir_uplinks": {
                    "type": "boolean",
                    "description": "Em modo='olt', inclui portas de uplink (cache 3 min). Padrão true.",
                },
                "somente_com_problema": {
                    "type": "boolean",
                    "description": "Em modo='olt', prioriza PONs com ONUs offline ou status Down. Padrão false.",
                },
                "pagina": {
                    "type": "integer",
                    "description": "Página (1..N) para modos paginados ('sinal_baixo', 'offline'). Padrão 1.",
                },
                "limite": {
                    "type": "integer",
                    "description": "Máximo de itens retornados (padrão 25, máx 60).",
                },
            },
        },
    },
    {
        "type": "function",
        "name": "smartolt_onu",
        "description": (
            "Consulta e depura ONU específica no SmartOLT (estritamente somente leitura, sanitizada LGPD). "
            "Prefira 'buscar' (paginado no banco — aceita TRECHOS de serial/GPON/MAC como início, meio ou fim, "
            "ex.: '71BF', 'D14E', 'ZTEG...', além de nome/login parcial, external_id e CTO/ODB), "
            "'detalhes' (config/perfis no banco) e 'historico' (disponibilidade % e transições LOS/power_fail/offline "
            "lidas do banco, até 365 dias). "
            "ATENÇÃO DE COTA: use 'tempo_real' APENAS para depurar 1 única ONU sob demanda — NUNCA chame em loop "
            "para múltiplas ONUs. Para 'mac' (search_by_mac), o parâmetro 'olt' é obrigatório."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "modo": {
                    "type": "string",
                    "enum": ["buscar", "detalhes", "historico", "tempo_real", "mac"],
                    "description": "Operação sobre ONU no SmartOLT (padrão 'buscar').",
                },
                "external_id": {
                    "type": "string",
                    "description": "unique_external_id da ONU no SmartOLT (preferencial em detalhes/historico/tempo_real).",
                },
                "sn": {
                    "type": "string",
                    "description": "Número de série (SN) da ONU (ex.: 'ZTEG...', 'HWTC...').",
                },
                "nome": {
                    "type": "string",
                    "description": "Nome/login/identificador da ONU em modo='buscar'.",
                },
                "termo": {
                    "type": "string",
                    "description": (
                        "Termo livre em modo='buscar' (aceita serial/MAC parcial — início, meio ou fim, ex.: '71BF' —, "
                        "prefixos como 'GPON SN final 71BF', nome/login parcial, external_id ou nome da CTO/ODB). "
                        "A ferramenta testa automaticamente sn, name, external_id e odb na ordem mais provável."
                    ),
                },
                "mac": {
                    "type": "string",
                    "description": "Endereço MAC (12 hex) em modo='mac' (exige 'olt').",
                },
                "olt": {
                    "type": "string",
                    "description": "Nome ou ID da OLT (opcional em 'buscar'; obrigatório em 'mac').",
                },
                "board": {"type": "string", "description": "Slot/board opcional em 'buscar'."},
                "port": {"type": "string", "description": "Porta PON opcional em 'buscar'."},
                "zona": {"type": "string", "description": "Zona opcional em 'buscar'."},
                "odb": {"type": "string", "description": "Splitter/CTO (ODB) opcional em 'buscar'."},
                "vlan": {"type": "string", "description": "VLAN opcional em 'buscar'."},
                "data_inicio": {
                    "type": "string",
                    "description": "Em modo='historico', data inicial YYYY-MM-DD (deixe vazio para últimas 24h).",
                },
                "data_fim": {
                    "type": "string",
                    "description": "Em modo='historico', data final YYYY-MM-DD (obrigatório junto com data_inicio).",
                },
                "incluir_completo": {
                    "type": "boolean",
                    "description": "Em modo='tempo_real', quando true consulta também a saída CLI completa (~5s, cache 90s).",
                },
                "limite": {
                    "type": "integer",
                    "description": "Máximo de itens em modo='buscar' (padrão 20, máx 50).",
                },
            },
        },
    },
    {
        "type": "function",
        "name": "noc_diagnosticar_cliente",
        "description": (
            "Diagnóstico UNIFICADO em 1 chamada para um cliente/login/IP/serial/MAC: cruza IXC Provedor "
            "(Radius, radpop fibra, contrato/bloqueio e O.S. abertas) + SmartOLT (ONU por SN/login via banco "
            "paginado, sinal 1310/1490, CTO/ODB, status, se a PON está em queda ativa e histórico 24h) + "
            "opcionalmente Ravicor BRAS (ping/jitter/perda de pacote da sessão PPPoE). Preferir esta ferramenta "
            "sempre que o analista pedir para verificar um cliente específico."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "termo": {
                    "type": "string",
                    "description": (
                        "Login PPPoE (exato ou parcial), IP, MAC, serial/GPON da ONU (completo ou trecho — "
                        "início, meio ou fim, ex.: '71BF'), '#id_cliente', CTO ou texto de alerta."
                    ),
                },
                "incluir_historico_onu": {
                    "type": "boolean",
                    "description": "Quando true (padrão), inclui disponibilidade e quedas das últimas 24h no SmartOLT (lido do banco).",
                },
                "incluir_bras": {
                    "type": "boolean",
                    "description": "Quando true, consulta também ping/jitter/perda e sessão PPPoE no Ravicor BRAS (padrão false).",
                },
            },
            "required": ["termo"],
        },
    },
    {
        "type": "function",
        "name": "noc_saude_e_logs",
        "description": (
            "Consulta o histórico recente do servidor webhook do NOC (logs/envios.jsonl e logs/webhook.log) "
            "e opcionalmente testa a conectividade atual com Zabbix, IXC e Ravicor (SmartOLT exibe apenas "
            "status de configuração e cota local, sem disparar heartbeat)."
        ),
        "parameters": {
            "type": "object",
            "properties": {
                "ultimos_envios": {
                    "type": "integer",
                    "description": "Quantos lotes recentes do webhook retornar (padrão 10, máx 30).",
                },
                "testar_apis": {
                    "type": "boolean",
                    "description": "Quando true, executa ping de leitura nas APIs do Zabbix e do IXC.",
                },
            },
        },
    },
]


# ---------------------------------------------------------------------------
# Implementações das ferramentas
# ---------------------------------------------------------------------------

def _mapa_grupos_por_host(zbx: Any) -> dict[str, str]:
    try:
        catalogo = _obter_catalogo_hosts_zabbix(zbx)
    except Exception:  # noqa: BLE001
        return {}
    mapa: dict[str, str] = {}
    for h in catalogo:
        g_norm = normalizar(" ".join(h.get("grupos") or []))
        if not g_norm:
            continue
        if h.get("name"):
            mapa[h["name"].lower()] = g_norm
        if h.get("host"):
            mapa[h["host"].lower()] = g_norm
    return mapa


def _tool_zabbix_problemas_ativos(args: dict[str, Any]) -> dict[str, Any]:
    from clients.zabbix import ZabbixClient

    termos = [str(t) for t in (args.get("termos") or []) if str(t).strip()]
    excluir = [str(t) for t in (args.get("excluir") or []) if str(t).strip()]
    qualquer_termo = bool(args.get("qualquer_termo", False))
    escopo = str(args.get("escopo") or "infra").strip().lower()
    if escopo not in {"infra", "clientes", "todos"}:
        escopo = "infra"
    sev_min = max(0, min(int(args.get("severidade_min", 2)), 5))
    limite = max(1, min(int(args.get("limite", 60)), 150))

    with ZabbixClient() as zbx:
        eventos, avisos = buscar_ativos(zbx, severidade_min=sev_min)
        grupos_mapa = _mapa_grupos_por_host(zbx) if (termos or excluir) else {}
    selecionados = _filtrar_eventos_inteligente(
        eventos,
        termos=termos,
        excluir=excluir,
        escopo=escopo,
        qualquer_termo=qualquer_termo,
        grupos_por_host=grupos_mapa,
    )
    grupos = agrupar(selecionados)
    grupos.sort(key=lambda g: (-g.severidade, -g.ultimo.clock))

    infra_total = sum(1 for g in grupos if not g.eh_cliente)
    clientes_total = sum(1 for g in grupos if g.eh_cliente)
    itens = []
    for g in grupos[:limite]:
        item: dict[str, Any] = {
            "host": g.host,
            "problema": g.problema,
            "severidade": SEVERIDADES.get(g.severidade, str(g.severidade)),
            "severidade_num": g.severidade,
            "tipo": "cliente" if g.eh_cliente else "infra",
            "desde": g.ultimo.horario.strftime("%d/%m/%Y %H:%M:%S"),
        }
        if g.ultimo.tags:
            item["tags"] = g.ultimo.tags
        itens.append(item)
    return {
        "ok": True,
        "consulta_em": datetime.now(FUSO).strftime("%d/%m/%Y %H:%M:%S"),
        "escopo": escopo,
        "total_grupos": len(grupos),
        "total_infra": infra_total,
        "total_clientes": clientes_total,
        "exibindo": len(itens),
        "avisos": avisos,
        "problemas": itens,
    }


def _tool_zabbix_historico_eventos(args: dict[str, Any]) -> dict[str, Any]:
    from clients.zabbix import ZabbixClient

    agora_ts = int(time.time())
    desde_str = str(args.get("desde") or "").strip()
    ate_str = str(args.get("ate") or "").strip()
    if desde_str:
        inicio_ts = _parse_data_hora_local(desde_str)
        fim_ts = _parse_data_hora_local(ate_str) if ate_str else agora_ts
    else:
        horas = float(args.get("horas", 2))
        horas = max(0.1, min(horas, 168.0))
        fim_ts = agora_ts
        inicio_ts = int(fim_ts - horas * 3600)

    if fim_ts < inicio_ts:
        raise ValueError("A data final ('ate') deve ser posterior à data inicial ('desde').")
    if (fim_ts - inicio_ts) > 14 * 86400:
        raise ValueError("Janela máxima permitida para histórico de eventos é de 14 dias.")

    termos = [str(t) for t in (args.get("termos") or []) if str(t).strip()]
    excluir = [str(t) for t in (args.get("excluir") or []) if str(t).strip()]
    qualquer_termo = bool(args.get("qualquer_termo", False))
    escopo = str(args.get("escopo") or "infra").strip().lower()
    if escopo not in {"infra", "clientes", "todos"}:
        escopo = "infra"
    sev_min = max(0, min(int(args.get("severidade_min", 2)), 5))
    limite = max(1, min(int(args.get("limite", 60)), 150))

    with ZabbixClient() as zbx:
        eventos, avisos = buscar_historico(zbx, inicio_ts, fim_ts, severidade_min=sev_min)
        grupos_mapa = _mapa_grupos_por_host(zbx) if (termos or excluir) else {}
    selecionados = _filtrar_eventos_inteligente(
        eventos,
        termos=termos,
        excluir=excluir,
        escopo=escopo,
        qualquer_termo=qualquer_termo,
        grupos_por_host=grupos_mapa,
    )
    grupos = agrupar(selecionados)
    grupos.sort(key=lambda g: (not g.ativo, -g.severidade, -g.problemas, -g.ultimo.clock))

    flapping = [
        {
            "host": g.host,
            "problema": g.problema,
            "quedas": g.problemas,
            "resolucoes": g.resolucoes,
            "ativo": g.ativo,
            "primeira": g.primeiro.horario.strftime("%d/%m %H:%M:%S"),
            "ultima": g.ultimo.horario.strftime("%d/%m %H:%M:%S"),
        }
        for g in sorted((x for x in grupos if x.flapping), key=lambda x: -x.problemas)[:20]
    ]

    cont_host: dict[str, int] = {}
    for g in grupos:
        cont_host[g.host] = cont_host.get(g.host, 0) + g.problemas
    top_hosts = [
        {"host": h, "quedas": q}
        for h, q in sorted(cont_host.items(), key=lambda item: -item[1])[:12]
    ]

    itens = []
    for g in grupos[:limite]:
        item: dict[str, Any] = {
            "host": g.host,
            "problema": g.problema,
            "severidade": SEVERIDADES.get(g.severidade, str(g.severidade)),
            "status": "ATIVO" if g.ativo else "RESOLVIDO",
            "quedas": g.problemas,
            "resolucoes": g.resolucoes,
            "primeiro": g.primeiro.horario.strftime("%d/%m %H:%M:%S"),
            "ultimo": g.ultimo.horario.strftime("%d/%m %H:%M:%S"),
        }
        if not g.ativo:
            item["duracao_aprox_s"] = max(0, g.ultimo.clock - g.primeiro.clock)
        if g.ultimo.tags:
            item["tags"] = g.ultimo.tags
        itens.append(item)
    ativos_cnt = sum(1 for g in grupos if g.ativo)
    return {
        "ok": True,
        "periodo": f"{_fmt_clock(inicio_ts, '%d/%m/%Y %H:%M')} até {_fmt_clock(fim_ts, '%d/%m/%Y %H:%M')}",
        "escopo": escopo,
        "eventos_lidos": len(eventos),
        "eventos_filtrados": len(selecionados),
        "total_grupos": len(grupos),
        "ativos_na_janela": ativos_cnt,
        "resolvidos_na_janela": len(grupos) - ativos_cnt,
        "flapping": flapping,
        "top_hosts": top_hosts,
        "grupos": itens,
        "avisos": avisos,
    }


def _tool_zabbix_buscar_hosts(args: dict[str, Any]) -> dict[str, Any]:
    from clients.zabbix import ZabbixClient

    busca_unica = str(args.get("busca") or "").strip()
    buscas_lista = [str(b).strip() for b in (args.get("buscas") or []) if str(b).strip()]
    if busca_unica and busca_unica not in buscas_lista:
        buscas_lista.insert(0, busca_unica)
    termos_norm = [normalizar(t) for t in buscas_lista if normalizar(t)]
    limite = max(1, min(int(args.get("limite", 50)), 200))

    with ZabbixClient() as zbx:
        catalogo = _obter_catalogo_hosts_zabbix(zbx)

    lista = []
    for h in catalogo:
        if termos_norm and not any(t in h["_texto_norm"] for t in termos_norm):
            continue
        lista.append({
            "hostid": h["hostid"],
            "name": h["name"],
            "host": h["host"],
            "monitorado": h["monitorado"],
            "ips": h["ips"],
            "grupos": h["grupos"],
        })
    lista.sort(key=lambda x: (x["name"] or "").lower())
    return {
        "ok": True,
        "buscas": buscas_lista or ["*"],
        "total": len(lista),
        "exibindo": min(len(lista), limite),
        "hosts": lista[:limite],
    }


def _resolver_host_com_cache(zbx: Any, host_alvo: str) -> dict[str, Any] | None:
    """Resolve host via catálogo em cache (0 ms de rede) com fallback para zbx.resolve_host."""
    termo = (host_alvo or "").strip()
    if not termo:
        return None
    try:
        catalogo = _obter_catalogo_hosts_zabbix(zbx)
    except Exception:  # noqa: BLE001
        catalogo = []

    if catalogo:
        if termo.isdigit():
            for h in catalogo:
                if str(h.get("hostid") or "") == termo:
                    return {"hostid": h["hostid"], "name": h["name"], "host": h["host"]}
        termo_norm = normalizar(termo)
        for h in catalogo:
            if normalizar(h.get("name") or "") == termo_norm or normalizar(h.get("host") or "") == termo_norm:
                return {"hostid": h["hostid"], "name": h["name"], "host": h["host"]}
        parciais = [
            h for h in catalogo
            if termo_norm and (
                termo_norm in normalizar(h.get("name") or "")
                or termo_norm in normalizar(h.get("host") or "")
            )
        ]
        if parciais:
            parciais.sort(
                key=lambda h: (
                    not normalizar(h.get("name") or "").startswith(termo_norm),
                    len(h.get("name") or ""),
                )
            )
            escolhido = parciais[0]
            return {"hostid": escolhido["hostid"], "name": escolhido["name"], "host": escolhido["host"]}

    return zbx.resolve_host(termo)


def _coletar_metricas_unico_host(
    zbx: Any,
    host_alvo: str,
    filtros_raw: list[Any],
    filtro_chave: str | None,
    limite: int,
) -> dict[str, Any]:
    filtros = [normalizar(str(f)) for f in filtros_raw if str(f).strip()]
    host = _resolver_host_com_cache(zbx, host_alvo)
    if not host:
        return {"ok": False, "host_solicitado": host_alvo, "erro": f"Host não encontrado no Zabbix: {host_alvo!r}"}
    itens = zbx.get_items(host["hostid"], search_key=filtro_chave, limit=5000)

    filtrados = []
    for it in sorted(itens, key=lambda x: x.get("name", "")):
        nome = it.get("name", "")
        if filtros and not any(p in normalizar(nome) for p in filtros):
            continue
        val_fmt = _fmt_valor_metrica(nome, it.get("lastvalue"), it.get("units", ""))
        item: dict[str, Any] = {
            "nome": nome,
            "valor": val_fmt,
            "atualizado_em": _fmt_clock(it.get("lastclock")),
        }
        if str(it.get("lastvalue", "")).strip() and val_fmt != str(it.get("lastvalue", "")).strip():
            item["valor_bruto"] = it.get("lastvalue")
        filtrados.append(item)
    return {
        "ok": True,
        "host": host.get("name") or host.get("host"),
        "hostid": host.get("hostid"),
        "total_encontradas": len(filtrados),
        "exibindo": min(len(filtrados), limite),
        "metricas": filtrados[:limite],
    }


def _tool_zabbix_metricas_host(args: dict[str, Any]) -> dict[str, Any]:
    from clients.zabbix import ZabbixClient

    consultas_raw = args.get("consultas")
    hosts_raw = args.get("hosts")
    filtros_padrao = list(args.get("filtros") or [])
    filtro_chave_padrao = str(args.get("filtro_chave") or "").strip() or None

    lote: list[tuple[str, list[Any], str | None]] = []
    if isinstance(consultas_raw, list) and consultas_raw:
        for item in consultas_raw[:8]:
            if isinstance(item, dict) and str(item.get("host") or "").strip():
                h_nome = str(item["host"]).strip()
                f_item = list(item.get("filtros") or filtros_padrao)
                fk_item = str(item.get("filtro_chave") or "").strip() or filtro_chave_padrao
                lote.append((h_nome, f_item, fk_item))
    elif isinstance(hosts_raw, list) and hosts_raw:
        for h_nome in hosts_raw[:8]:
            if str(h_nome).strip():
                lote.append((str(h_nome).strip(), filtros_padrao, filtro_chave_padrao))

    if lote:
        limite_lote = max(1, min(int(args.get("limite", 35)), 80))
        # Aquece o cache de hosts uma única vez antes de disparar o pool paralelo
        with ZabbixClient() as zbx_warm:
            try:
                _obter_catalogo_hosts_zabbix(zbx_warm)
            except Exception:  # noqa: BLE001
                pass

        def _exec_item(pedido: tuple[str, list[Any], str | None]) -> dict[str, Any]:
            h_nome, f_item, fk_item = pedido
            with ZabbixClient() as zbx_local:
                return _coletar_metricas_unico_host(zbx_local, h_nome, f_item, fk_item, limite_lote)

        if len(lote) > 1:
            with ThreadPoolExecutor(max_workers=min(5, len(lote))) as pool:
                resultados = list(pool.map(_exec_item, lote))
        else:
            resultados = [_exec_item(lote[0])]
        return {
            "ok": any(r.get("ok") for r in resultados),
            "modo": "lote",
            "total_hosts": len(resultados),
            "resultados": resultados,
        }

    host_alvo = str(args.get("host") or "").strip()
    if not host_alvo:
        return {"ok": False, "erro": "Informe 'host', 'hosts' ou 'consultas' em zabbix_metricas_host."}
    limite = max(1, min(int(args.get("limite", 80)), 180))
    with ZabbixClient() as zbx:
        return _coletar_metricas_unico_host(zbx, host_alvo, filtros_padrao, filtro_chave_padrao, limite)


def _tool_zabbix_historico_metrica(args: dict[str, Any]) -> dict[str, Any]:
    from clients.zabbix import ZabbixClient

    host_alvo = str(args.get("host") or "").strip()
    filtros = [normalizar(str(f)) for f in (args.get("filtros_metrica") or []) if str(f).strip()]
    if not filtros:
        return {"ok": False, "erro": "Informe ao menos um trecho em 'filtros_metrica'."}

    agora_ts = int(time.time())
    desde_str = str(args.get("desde") or "").strip()
    ate_str = str(args.get("ate") or "").strip()
    if desde_str:
        inicio_ts = _parse_data_hora_local(desde_str)
        fim_ts = _parse_data_hora_local(ate_str) if ate_str else agora_ts
    else:
        horas = max(0.25, min(float(args.get("horas", 3)), 168.0))
        fim_ts = agora_ts
        inicio_ts = int(fim_ts - horas * 3600)

    max_itens = max(1, min(int(args.get("max_itens", 8)), 15))
    janela_s = fim_ts - inicio_ts
    usar_trends = janela_s > 48 * 3600

    with ZabbixClient() as zbx:
        host = _resolver_host_com_cache(zbx, host_alvo)
        if not host:
            return {"ok": False, "erro": f"Host não encontrado no Zabbix: {host_alvo!r}"}
        todos_itens = zbx.get_items(host["hostid"], limit=5000)

        casados = [
            it for it in sorted(todos_itens, key=lambda x: x.get("name", ""))
            if any(p in normalizar(it.get("name", "") + " " + it.get("key_", "")) for p in filtros)
        ]
        series = []
        for it in casados[:max_itens]:
            nome = it.get("name", "")
            units = it.get("units", "")
            vtype = int(it.get("value_type", 0))
            pontos_resumo: list[dict[str, str]] = []
            estatisticas: dict[str, Any] = {}

            if usar_trends and vtype in (0, 3):
                tr = zbx.get_trends(it["itemid"], time_from=inicio_ts, time_till=fim_ts, limit=500)
                if tr:
                    mins = [float(x["value_min"]) for x in tr]
                    maxs = [float(x["value_max"]) for x in tr]
                    avgs = [float(x["value_avg"]) for x in tr]
                    estatisticas = {
                        "fonte": "trend.get",
                        "pontos": len(tr),
                        "min": _fmt_valor_metrica(nome, min(mins), units),
                        "max": _fmt_valor_metrica(nome, max(maxs), units),
                        "media": _fmt_valor_metrica(nome, sum(avgs) / len(avgs), units),
                    }
                    passo = max(1, len(tr) // 16)
                    for x in tr[::passo][:16]:
                        pontos_resumo.append({
                            "hora": _fmt_clock(x["clock"], "%d/%m %H:%M"),
                            "media": _fmt_valor_metrica(nome, x["value_avg"], units),
                            "max": _fmt_valor_metrica(nome, x["value_max"], units),
                        })
            else:
                hist = zbx.get_history(
                    it["itemid"], value_type=vtype, time_from=inicio_ts, time_till=fim_ts, limit=1500
                )
                if hist:
                    if vtype in (0, 3):
                        vals = [float(x["value"]) for x in hist]
                        estatisticas = {
                            "fonte": "history.get",
                            "pontos": len(hist),
                            "min": _fmt_valor_metrica(nome, min(vals), units),
                            "max": _fmt_valor_metrica(nome, max(vals), units),
                            "media": _fmt_valor_metrica(nome, sum(vals) / len(vals), units),
                        }
                    else:
                        estatisticas = {"fonte": "history.get", "pontos": len(hist)}
                    passo = max(1, len(hist) // 18)
                    for x in hist[::passo][:18]:
                        pontos_resumo.append({
                            "hora": _fmt_clock(x["clock"], "%d/%m %H:%M"),
                            "valor": _fmt_valor_metrica(nome, x["value"], units),
                        })

            series.append({
                "nome": nome,
                "chave": it.get("key_"),
                "agora": _fmt_valor_metrica(nome, it.get("lastvalue"), units),
                "estatisticas": estatisticas or {"pontos": 0},
                "amostra_linha_do_tempo": pontos_resumo,
            })

    return {
        "ok": True,
        "host": host.get("name") or host.get("host"),
        "periodo": f"{_fmt_clock(inicio_ts, '%d/%m/%Y %H:%M')} até {_fmt_clock(fim_ts, '%d/%m/%Y %H:%M')}",
        "total_itens_casados": len(casados),
        "series": series,
    }


def _tool_zabbix_resumo_olt_pon(args: dict[str, Any]) -> dict[str, Any]:
    from clients.zabbix import ZabbixClient

    host_olt = str(args.get("host_olt") or "").strip()
    with ZabbixClient() as zbx:
        resumo = zbx.get_pon_summary(host_olt)
    resumo["ok"] = True
    resumo["ultimo_dado_horario"] = _fmt_clock(resumo.get("ultimo_dado_clock"))
    for trig in resumo.get("triggers_infra_ativas", []):
        trig["desde"] = _fmt_clock(trig.get("lastchange"))
    for cli in resumo.get("clientes_ativos_amostra_recente", []):
        cli["desde"] = _fmt_clock(cli.get("lastchange"))
    return resumo


def _tool_ixc_diagnosticar_cliente(args: dict[str, Any]) -> dict[str, Any]:
    from clients.ixc import IXCClient

    termo = str(args.get("termo") or "").strip()
    with IXCClient() as ixc:
        diag = ixc.diagnosticar(termo)
    dados = diag.to_dict()
    dados["ok"] = True
    return dados


def _tool_ixc_historico_radius(args: dict[str, Any]) -> dict[str, Any]:
    from clients.ixc import IXCClient

    username = str(args.get("username") or "").strip() or None
    ip = str(args.get("ip") or "").strip() or None
    mac = str(args.get("mac") or "").strip() or None
    prefixo_ip = bool(args.get("prefixo_ip", False))
    limite = max(1, min(int(args.get("limite", 20)), 50))
    if not (username or ip or mac):
        return {"ok": False, "erro": "Informe ao menos 'username', 'ip' ou 'mac'."}

    with IXCClient() as ixc:
        sessoes = ixc.buscar_sessoes_radius(
            username=username, ip=ip, mac=mac, prefixo_ip=prefixo_ip, rp=limite
        )
    return {
        "ok": True,
        "total": len(sessoes),
        "sessoes": sessoes,
    }


def _tool_ixc_clientes_fibra(args: dict[str, Any]) -> dict[str, Any]:
    from clients.ixc import IXCClient

    ponid = str(args.get("ponid") or "").strip() or None
    bairro = str(args.get("bairro") or "").strip() or None
    id_transmissor = str(args.get("id_transmissor") or "").strip() or None
    serial_ou_mac = str(args.get("serial_ou_mac") or "").strip() or None
    limite = max(1, min(int(args.get("limite", 30)), 80))

    with IXCClient() as ixc:
        if serial_ou_mac:
            registros = ixc.buscar_fibra(serial_ou_mac=serial_ou_mac, rp=limite)
        else:
            registros = ixc.buscar_fibra_por_pon_ou_local(
                ponid=ponid, bairro=bairro, id_transmissor=id_transmissor, rp=limite
            )
    return {"ok": True, "total": len(registros), "registros": registros}


def _tool_ixc_chamados_recentes(args: dict[str, Any]) -> dict[str, Any]:
    from clients.ixc import IXCClient

    status = str(args.get("status") or "").strip() or None
    termo = str(args.get("termo_titulo") or "").strip() or None
    limite = max(1, min(int(args.get("limite", 20)), 40))

    with IXCClient() as ixc:
        chamados = ixc.buscar_chamados_recentes(status=status, termo_titulo=termo, rp=limite)
    return {"ok": True, "total": len(chamados), "chamados": chamados}


def _tool_ravicor_consultar(args: dict[str, Any]) -> dict[str, Any]:
    from clients.ravicor import RavicorClient

    busca = str(args.get("busca") or "").strip()
    limite = max(1, min(int(args.get("limite", 25)), 50))

    with RavicorClient() as ravi:
        if busca:
            encontrados = ravi.search_devices(busca, limite=limite)
            return {"ok": True, "busca": busca, "total": len(encontrados), "itens": encontrados}
        concentradoras = [
            {
                "id": c.get("id"),
                "nome": c.get("nome") or c.get("name"),
                "ip": c.get("ip"),
                "status": c.get("status_descricao") or c.get("status"),
                "usuarios_online": c.get("usuarios_online"),
                "total_usuarios": c.get("total_usuarios"),
                "ultima_sincronizacao": c.get("ultima_sincronizacao"),
            }
            for c in ravi.list_concentradoras()
            if isinstance(c, dict)
        ]
        olts = ravi.list_olts()
        grupos = ravi.list_device_groups()
        return {
            "ok": True,
            "total_concentradoras": len(concentradoras),
            "concentradoras": concentradoras[:20],
            "total_olts": len(olts),
            "olts": olts[:25],
            "total_grupos": len(grupos),
            "grupos": grupos[:25],
        }


def _fmt_bps(valor: Any) -> str:
    try:
        fv = float(valor)
    except (TypeError, ValueError):
        return "-"
    if abs(fv) >= 1e9:
        return f"{fv / 1e9:.2f} Gbps"
    if abs(fv) >= 1e6:
        return f"{fv / 1e6:.2f} Mbps"
    if abs(fv) >= 1e3:
        return f"{fv / 1e3:.1f} Kbps"
    return f"{fv:.0f} bps"


def _fmt_bytes(valor: Any) -> str:
    try:
        fv = float(valor)
    except (TypeError, ValueError):
        return "-"
    if abs(fv) >= 1e12:
        return f"{fv / 1e12:.2f} TB"
    if abs(fv) >= 1e9:
        return f"{fv / 1e9:.2f} GB"
    if abs(fv) >= 1e6:
        return f"{fv / 1e6:.1f} MB"
    if abs(fv) >= 1e3:
        return f"{fv / 1e3:.1f} KB"
    return f"{fv:.0f} B"


def _fmt_pps(valor: Any) -> str:
    try:
        fv = float(valor)
    except (TypeError, ValueError):
        return "-"
    if abs(fv) >= 1e6:
        return f"{fv / 1e6:.2f} Mpps"
    if abs(fv) >= 1e3:
        return f"{fv / 1e3:.1f} kpps"
    return f"{fv:.0f} pps"


def _resolver_olt_ravicor(ravi: Any, alvo: str) -> dict[str, Any] | None:
    termo = (alvo or "").strip()
    if not termo:
        return None
    olts = ravi.list_olts()
    if termo.isdigit():
        for o in olts:
            if str(o.get("id")) == termo:
                return o
    t_norm = normalizar(termo)
    for o in olts:
        if normalizar(str(o.get("name") or "")) == t_norm:
            return o
    parciais = [o for o in olts if t_norm and t_norm in normalizar(str(o.get("name") or ""))]
    if parciais:
        parciais.sort(key=lambda o: len(str(o.get("name") or "")))
        return parciais[0]
    return None


def _resumir_incidente_olt(inc: dict[str, Any]) -> dict[str, Any]:
    onts = inc.get("onts") or []
    por_estado: dict[str, int] = {}
    amostra: list[dict[str, Any]] = []
    for o in onts:
        if not isinstance(o, dict):
            continue
        st = str(o.get("state") or "unknown")
        por_estado[st] = por_estado.get(st, 0) + 1
        if len(amostra) < 5:
            amostra.append({
                "ont": o.get("ont"),
                "serial": o.get("serial"),
                "state": st,
                "login_ou_desc": o.get("description") or o.get("name"),
            })
    return {
        "id": inc.get("id"),
        "olt_id": inc.get("olt_id"),
        "olt": inc.get("olt_name"),
        "pon": f"{inc.get('slot')}/{inc.get('pon')}",
        "causa": inc.get("cause"),
        "status": inc.get("status"),
        "detectado_em": inc.get("detected_at"),
        "resolvido_em": inc.get("resolved_at"),
        "onts_afetadas": inc.get("onts_affected"),
        "onts_total_pon": inc.get("onts_total"),
        "estados_atuais": por_estado,
        "amostra_onts": amostra,
    }


def _tool_ravicor_olts(args: dict[str, Any]) -> dict[str, Any]:
    from clients.ravicor import RavicorClient

    modo = str(args.get("modo") or "resumo").strip().lower()
    if modo not in {"resumo", "olt", "onts_down", "sinal_baixo", "buscar_ont"}:
        modo = "resumo"
    olt_alvo = str(args.get("olt") or "").strip()
    limite = max(1, min(int(args.get("limite", 25)), 80))

    with RavicorClient() as ravi:
        if modo == "olt":
            if not olt_alvo:
                return {"ok": False, "erro": "Informe o parâmetro 'olt' (nome ou ID) para modo='olt'."}
            olt_obj = _resolver_olt_ravicor(ravi, olt_alvo)
            nome_busca = olt_obj["name"] if olt_obj else olt_alvo
            resumo_olt = ravi.olt_status_summary(nome_busca)
            if "msg" in resumo_olt and "total_onts" not in resumo_olt:
                return {"ok": False, "erro": resumo_olt["msg"], "olt_solicitada": olt_alvo}
            inc_raw = ravi.olt_incidents()
            inc_olt = [
                _resumir_incidente_olt(i)
                for i in (inc_raw.get("incidents") or [])
                if isinstance(i, dict) and normalizar(str(i.get("olt_name") or "")) == normalizar(str(nome_busca))
            ]
            return {
                "ok": True,
                "modo": "olt",
                "olt": olt_obj or {"name": nome_busca},
                "total_onts": resumo_olt.get("total_onts", 0),
                "contagem_status": resumo_olt.get("status_counts") or {},
                "incidentes_ativos": inc_olt[:limite],
            }

        if modo == "onts_down":
            causa_filtro = normalizar(str(args.get("causa") or ""))
            olt_filtro = normalizar(olt_alvo)
            slot_filtro = str(args.get("slot") or "").strip()
            pon_filtro = str(args.get("pon") or "").strip()
            # Quando há filtro local, busca lote maior para não perder registros da OLT desejada
            fetch_lim = 500 if (olt_filtro or causa_filtro or slot_filtro or pon_filtro) else limite
            bruto = ravi.onts_down(limit=fetch_lim, offset=0)
            itens = []
            por_olt: dict[str, int] = {}
            por_causa: dict[str, int] = {}
            for o in bruto.get("onts") or []:
                if not isinstance(o, dict):
                    continue
                olt_nome = str(o.get("olt_name") or "")
                causa = str(o.get("cause") or "")
                if olt_filtro and olt_filtro not in normalizar(olt_nome):
                    continue
                if causa_filtro and causa_filtro not in normalizar(causa):
                    continue
                if slot_filtro and str(o.get("slot") or "") != slot_filtro:
                    continue
                if pon_filtro and str(o.get("pon") or "") != pon_filtro:
                    continue
                por_olt[olt_nome] = por_olt.get(olt_nome, 0) + 1
                por_causa[causa or "desconhecida"] = por_causa.get(causa or "desconhecida", 0) + 1
                if len(itens) < limite:
                    itens.append({
                        "olt": olt_nome,
                        "pon": f"{o.get('slot')}/{o.get('pon')}",
                        "ont": o.get("ont"),
                        "serial": o.get("serial"),
                        "mac": o.get("mac"),
                        "causa": causa,
                        "offline_desde": o.get("offline_since"),
                    })
            return {
                "ok": True,
                "modo": "onts_down",
                "total_geral_servidor": bruto.get("total", len(itens)),
                "olts_inacessiveis": len(bruto.get("olts_unreachable") or [])
                if isinstance(bruto.get("olts_unreachable"), list)
                else bruto.get("olts_unreachable", 0),
                "total_filtrado": sum(por_olt.values()),
                "por_causa": por_causa,
                "top_olts": [
                    {"olt": k, "qtd": v}
                    for k, v in sorted(por_olt.items(), key=lambda kv: -kv[1])[:10]
                ],
                "onts": itens,
            }

        if modo == "sinal_baixo":
            threshold = args.get("threshold")
            olt_filtro = normalizar(olt_alvo)
            slot_filtro = str(args.get("slot") or "").strip()
            pon_filtro = str(args.get("pon") or "").strip()
            fetch_lim = 500 if (olt_filtro or slot_filtro or pon_filtro) else limite
            bruto = ravi.olt_low_signal(
                limit=fetch_lim,
                offset=0,
                threshold=float(threshold) if threshold is not None else None,
            )
            itens = []
            por_olt: dict[str, int] = {}
            for o in bruto.get("onts") or []:
                if not isinstance(o, dict):
                    continue
                olt_nome = str(o.get("olt_name") or "")
                if olt_filtro and olt_filtro not in normalizar(olt_nome):
                    continue
                if slot_filtro and str(o.get("slot") or "") != slot_filtro:
                    continue
                if pon_filtro and str(o.get("pon") or "") != pon_filtro:
                    continue
                por_olt[olt_nome] = por_olt.get(olt_nome, 0) + 1
                if len(itens) < limite:
                    itens.append({
                        "olt": olt_nome,
                        "pon": f"{o.get('slot')}/{o.get('pon')}",
                        "ont": o.get("ont"),
                        "serial": o.get("ns"),
                        "login_ou_desc": o.get("description") or o.get("name"),
                        "rx_ont_dbm": o.get("rx_ont"),
                        "tx_ont_dbm": o.get("tx_ont"),
                        "rx_olt_dbm": o.get("rx_olt"),
                        "distancia_m": o.get("distance"),
                        "status": o.get("status"),
                    })
            return {
                "ok": True,
                "modo": "sinal_baixo",
                "total_geral_servidor": bruto.get("total", len(itens)),
                "total_filtrado": sum(por_olt.values()),
                "top_olts": [
                    {"olt": k, "qtd": v}
                    for k, v in sorted(por_olt.items(), key=lambda kv: -kv[1])[:10]
                ],
                "onts": itens,
            }

        if modo == "buscar_ont":
            serial = str(args.get("serial") or "").strip() or None
            mac = str(args.get("mac") or "").strip() or None
            slot = str(args.get("slot") or "").strip() or None
            pon = str(args.get("pon") or "").strip() or None
            if not any((serial, mac, slot)):
                return {
                    "ok": False,
                    "erro": "Para modo='buscar_ont', informe ao menos 'serial', 'mac' ou 'slot'.",
                }
            olt_obj = _resolver_olt_ravicor(ravi, olt_alvo) if olt_alvo else None
            bruto = ravi.search_ont(
                ns=serial,
                mac=mac,
                slot=slot,
                pon=pon,
                name=olt_obj["name"] if olt_obj else (olt_alvo or None),
            )
            if "msg" in bruto and "onts" not in bruto and "data" not in bruto:
                return {"ok": False, "erro": bruto["msg"]}
            onts_raw = bruto.get("onts", bruto.get("data", []))
            if not isinstance(onts_raw, list):
                onts_raw = [onts_raw] if onts_raw else []
            limpos = []
            for o in onts_raw[:limite]:
                if not isinstance(o, dict):
                    continue
                limpos.append({
                    k: v
                    for k, v in o.items()
                    if k not in {"subscriber", "cpf", "cnpj", "telefone", "endereco"}
                })
            return {"ok": True, "modo": "buscar_ont", "total": len(onts_raw), "onts": limpos}

        # modo == "resumo"
        olts = ravi.list_olts()
        down = ravi.olts_down()
        incs = ravi.olt_incidents()
        inc_lista = [_resumir_incidente_olt(i) for i in (incs.get("incidents") or []) if isinstance(i, dict)]
        if olt_alvo:
            t_olt = normalizar(olt_alvo)
            olts = [o for o in olts if t_olt in normalizar(str(o.get("name") or ""))]
            inc_lista = [i for i in inc_lista if t_olt in normalizar(str(i.get("olt") or ""))]
        return {
            "ok": True,
            "modo": "resumo",
            "total_olts": len(olts),
            "olts_fora": down.get("olts") or [],
            "total_incidentes_pon": len(inc_lista),
            "incidentes_pon": inc_lista[:limite],
            "olts": [
                {
                    "id": o.get("id"),
                    "nome": o.get("name"),
                    "ip": o.get("ip"),
                    "fabricante": o.get("brand"),
                    "ultima_coleta": o.get("sync_date"),
                }
                for o in olts[:limite]
            ],
        }


def _fmt_anomalia_flow(a: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": a.get("id"),
        "tipo": a.get("tipo"),
        "direcao": a.get("direcao"),
        "alvo": a.get("label"),
        "baseline": _fmt_bps(a.get("baseline_bps")),
        "atual": _fmt_bps(a.get("atual_bps")),
        "sigma": round(float(a.get("sigma") or 0), 2),
        "severidade": a.get("severidade"),
        "status": a.get("status"),
        "inicio": a.get("inicio"),
        "fim": a.get("fim"),
    }


def _fmt_evento_flow(e: dict[str, Any]) -> dict[str, Any]:
    return {
        "id": e.get("id"),
        "exportador_id": e.get("exportador_id"),
        "vetor": e.get("vetor") or e.get("tipo"),
        "direcao": e.get("direcao"),
        "proto": e.get("proto"),
        "src_ip": e.get("src_ip"),
        "dst_ip": e.get("dst_ip"),
        "dst_porta": e.get("dst_porta"),
        "pico_bps": _fmt_bps(e.get("peak_bps")),
        "pico_pps": _fmt_pps(e.get("peak_pps")),
        "severidade": e.get("severidade"),
        "status": e.get("status"),
        "mitigado": bool(e.get("mitigado")),
        "inicio": e.get("inicio") or e.get("detected_at") or e.get("created_at"),
        "fim": e.get("fim") or e.get("resolved_at"),
    }


def _tool_ravicor_flow(args: dict[str, Any]) -> dict[str, Any]:
    from clients.ravicor import RavicorClient

    modo = str(args.get("modo") or "resumo").strip().lower()
    if modo not in {"resumo", "anomalias", "eventos", "ao_vivo", "top", "bgp", "exporters"}:
        modo = "resumo"
    termo = normalizar(str(args.get("termo") or ""))
    limite = max(1, min(int(args.get("limite", 20)), 60))

    with RavicorClient() as ravi:
        if modo == "anomalias":
            somente_ativas = bool(args.get("somente_ativos", True))
            brutas = ravi.flow_anomalies()
            filtradas = []
            for a in brutas:
                if not isinstance(a, dict):
                    continue
                if somente_ativas and str(a.get("status") or "").lower() not in {"ativa", "active", "open"}:
                    continue
                if termo and termo not in normalizar(f"{a.get('label', '')} {a.get('tipo', '')} {a.get('severidade', '')}"):
                    continue
                filtradas.append(_fmt_anomalia_flow(a))
            return {
                "ok": True,
                "modo": "anomalias",
                "somente_ativas": somente_ativas,
                "total_encontradas": len(filtradas),
                "anomalias": filtradas[:limite],
            }

        if modo == "eventos":
            somente_ativos = bool(args.get("somente_ativos", False))
            brutos = ravi.flow_events()
            filtrados = []
            for e in brutos:
                if not isinstance(e, dict):
                    continue
                st = str(e.get("status") or "").lower()
                if somente_ativos and st in {"resolvido", "resolved", "closed", "encerrado"}:
                    continue
                if termo:
                    hay = normalizar(
                        f"{e.get('vetor', '')} {e.get('tipo', '')} {e.get('src_ip', '')} "
                        f"{e.get('dst_ip', '')} {e.get('proto', '')}"
                    )
                    if termo not in hay:
                        continue
                filtrados.append(_fmt_evento_flow(e))
            return {
                "ok": True,
                "modo": "eventos",
                "somente_ativos": somente_ativos,
                "total_encontrados": len(filtrados),
                "eventos": filtrados[:limite],
            }

        if modo == "ao_vivo":
            live = ravi.flow_live()
            exps_out = []
            for exp in live.get("exporters") or []:
                if not isinstance(exp, dict):
                    continue
                exp_nome = str(exp.get("nome") or "")
                ifaces = []
                for itf in exp.get("interfaces") or []:
                    if not isinstance(itf, dict):
                        continue
                    itf_nome = str(itf.get("nome") or "")
                    if termo and termo not in normalizar(f"{exp_nome} {itf_nome}"):
                        continue
                    in_b = float(itf.get("in_bps") or 0)
                    out_b = float(itf.get("out_bps") or 0)
                    ifaces.append({
                        "nome": itf_nome,
                        "in": _fmt_bps(in_b),
                        "out": _fmt_bps(out_b),
                        "in_pps": _fmt_pps(itf.get("in_pps")),
                        "out_pps": _fmt_pps(itf.get("out_pps")),
                        "_max_bps": max(in_b, out_b),
                    })
                ifaces.sort(key=lambda x: -x["_max_bps"])
                if termo and not ifaces and termo not in normalizar(exp_nome):
                    continue
                exps_out.append({
                    "id": exp.get("id"),
                    "nome": exp_nome,
                    "total_in": _fmt_bps(exp.get("total_in_bps")),
                    "total_out": _fmt_bps(exp.get("total_out_bps")),
                    "top_interfaces": [
                        {k: v for k, v in it.items() if k != "_max_bps"}
                        for it in ifaces[: max(5, min(limite, 15))]
                    ],
                })
            return {
                "ok": True,
                "modo": "ao_vivo",
                "coletor_online": live.get("collector_online"),
                "flows_por_seg": live.get("flows_per_sec"),
                "total_in": _fmt_bps(live.get("total_in_bps")),
                "total_out": _fmt_bps(live.get("total_out_bps")),
                "exporters": exps_out,
            }

        if modo == "top":
            top_raw = ravi.flow_top()
            res_top: dict[str, list[dict[str, Any]]] = {}
            for cat, lista in top_raw.items():
                if not isinstance(lista, list):
                    continue
                itens_cat = []
                for item in lista:
                    if not isinstance(item, dict):
                        continue
                    val = str(item.get("valor") or item.get("nome") or "")
                    if termo and termo not in normalizar(val):
                        continue
                    itens_cat.append({
                        "valor": val,
                        "volume": _fmt_bytes(item.get("bytes")),
                        "pacotes": item.get("packets"),
                    })
                    if len(itens_cat) >= min(limite, 12):
                        break
                res_top[cat] = itens_cat
            return {"ok": True, "modo": "top", "top": res_top}

        if modo == "bgp":
            bgp = ravi.flow_bgp()
            return {"ok": True, "modo": "bgp", **bgp}

        if modo == "exporters":
            exps = ravi.flow_exporters()
            return {"ok": True, "modo": "exporters", "total": len(exps), "exporters": exps[:limite]}

        # modo == "resumo"
        ov = ravi.flow_overview()
        anoms_ativas = [
            _fmt_anomalia_flow(a)
            for a in ravi.flow_anomalies()
            if isinstance(a, dict) and str(a.get("status") or "").lower() in {"ativa", "active", "open"}
        ]
        evs_raw = [e for e in ravi.flow_events() if isinstance(e, dict)]
        evs_ativos = [
            _fmt_evento_flow(e)
            for e in evs_raw
            if str(e.get("status") or "").lower() not in {"resolvido", "resolved", "closed", "encerrado"}
        ]
        evs_recentes = [_fmt_evento_flow(e) for e in evs_raw[:8]]
        mits = ravi.flow_mitigations()
        return {
            "ok": True,
            "modo": "resumo",
            "coletor_online": ov.get("collector_online"),
            "versao": ov.get("collector_version"),
            "idade_snapshot_s": ov.get("snapshot_age_sec"),
            "flows_por_seg": ov.get("flows_per_sec"),
            "trafego_in": _fmt_bps(ov.get("total_in_bps")),
            "trafego_out": _fmt_bps(ov.get("total_out_bps")),
            "exporters_ativos": f"{ov.get('exporters_active', 0)}/{ov.get('exporters_total', 0)}",
            "prefixos_monitorados": ov.get("prefixes_monitored", 0),
            "eventos_ddos_ativos": len(evs_ativos),
            "mitigacoes_ativas": len(mits),
            "anomalias_ativas_total": len(anoms_ativas),
            "anomalias_ativas": anoms_ativas[:limite],
            "eventos_ativos": evs_ativos[:limite],
            "mitigacoes": mits[:10],
            "ultimos_eventos_ddos": evs_recentes,
        }


def _resolver_concentradora_ravicor(
    concs: list[dict[str, Any]], alvo: str
) -> list[dict[str, Any]]:
    termo = (alvo or "").strip()
    if not termo:
        return concs
    if termo.isdigit():
        return [c for c in concs if str(c.get("id")) == termo]
    t_norm = normalizar(termo)
    return [
        c for c in concs
        if t_norm in normalizar(f"{c.get('nome', '')} {c.get('ip', '')}")
    ]


def _tool_ravicor_concentradoras(args: dict[str, Any]) -> dict[str, Any]:
    from clients.ravicor import RavicorClient

    modo = str(args.get("modo") or "resumo").strip().lower()
    if modo not in {"resumo", "usuario", "offline"}:
        modo = "resumo"
    conc_alvo = str(args.get("concentradora") or "").strip()
    termo = normalizar(str(args.get("termo") or ""))
    limite = max(1, min(int(args.get("limite", 25)), 60))

    with RavicorClient() as ravi:
        concs = [c for c in ravi.list_concentradoras() if isinstance(c, dict)]

        if modo == "usuario":
            username = str(args.get("username") or "").strip()
            if not username:
                return {"ok": False, "erro": "Informe o parâmetro 'username' para modo='usuario'."}
            alvos = _resolver_concentradora_ravicor(concs, conc_alvo)
            if not alvos:
                return {"ok": False, "erro": f"Concentradora não encontrada: {conc_alvo!r}"}

            candidatos_user = [username]
            if "@" not in username:
                candidatos_user.append(f"{username}@fibraplus")

            encontrados = []
            for c in alvos:
                cid = c.get("id")
                if cid is None:
                    continue
                for uname in candidatos_user:
                    try:
                        det_resp = ravi.concentradora_user_details(uname, int(cid))
                    except Exception:  # noqa: BLE001
                        continue
                    det = det_resp.get("data") if isinstance(det_resp, dict) else None
                    if det_resp.get("success") and isinstance(det, dict) and det.get("username"):
                        hist_itens = []
                        try:
                            hist_resp = ravi.concentradora_user_history(uname, int(cid))
                            raw_hist = hist_resp.get("data") if isinstance(hist_resp, dict) else []
                            if isinstance(raw_hist, list):
                                hist_itens = raw_hist[: min(limite, 15)]
                        except Exception:  # noqa: BLE001
                            pass
                        encontrados.append({
                            "concentradora_id": det.get("concentradora_id", cid),
                            "concentradora": det.get("concentradora_nome") or c.get("nome"),
                            "username": det.get("username"),
                            "status": det.get("status"),
                            "ip": det.get("ip"),
                            "vlan": det.get("vlan"),
                            "download": _fmt_bytes(det.get("download_bytes")),
                            "upload": _fmt_bytes(det.get("upload_bytes")),
                            "ping_ms": det.get("ping_ms"),
                            "jitter_ms": det.get("jitter_ms"),
                            "packet_loss": det.get("packet_loss"),
                            "quedas_linkdown": det.get("linkdown_count"),
                            "data_desconexao": det.get("data_desconexao"),
                            "historico_sessoes": hist_itens,
                        })
                        break
            return {
                "ok": True,
                "modo": "usuario",
                "username_buscado": username,
                "total_encontrados": len(encontrados),
                "sessoes": encontrados,
            }

        if modo == "offline":
            alvos = _resolver_concentradora_ravicor(concs, conc_alvo)
            if not alvos:
                return {"ok": False, "erro": f"Concentradora não encontrada: {conc_alvo!r}"}
            offline_lista = []
            totais_por_bras: dict[str, int] = {}
            for c in alvos:
                cid = c.get("id")
                cnome = str(c.get("nome") or cid)
                if cid is None:
                    continue
                usuarios = ravi.concentradora_users(int(cid), status="offline")
                cont_bras = 0
                for u in usuarios:
                    if not isinstance(u, dict):
                        continue
                    if termo:
                        hay = normalizar(f"{u.get('username', '')} {u.get('ip', '')} {u.get('vlan', '')}")
                        if termo not in hay:
                            continue
                    cont_bras += 1
                    if len(offline_lista) < limite:
                        offline_lista.append({
                            "concentradora": cnome,
                            "username": u.get("username"),
                            "ip": u.get("ip"),
                            "vlan": u.get("vlan"),
                            "data_desconexao": u.get("data_desconexao"),
                            "download": _fmt_bytes(u.get("download_bytes")),
                            "upload": _fmt_bytes(u.get("upload_bytes")),
                        })
                totais_por_bras[cnome] = cont_bras
            return {
                "ok": True,
                "modo": "offline",
                "total_offline_filtrado": sum(totais_por_bras.values()),
                "por_concentradora": totais_por_bras,
                "usuarios_offline": offline_lista,
            }

        # modo == "resumo"
        stats = ravi.concentradora_statistics()
        return {
            "ok": True,
            "modo": "resumo",
            "total_concentradoras": stats.get("total_concentradoras", len(concs)),
            "total_usuarios_pppoe": stats.get("total_usuarios_pppoe"),
            "usuarios_online": stats.get("usuarios_online"),
            "usuarios_offline": stats.get("usuarios_offline"),
            "top_concentradoras": stats.get("top_concentradoras") or [],
            "concentradoras": [
                {
                    "id": c.get("id"),
                    "nome": c.get("nome"),
                    "ip": c.get("ip"),
                    "status": c.get("status_descricao") or c.get("status"),
                    "ultima_sincronizacao": c.get("ultima_sincronizacao"),
                    "alerta_pppoe_ativo": c.get("alerta_pppoe_ativo"),
                }
                for c in concs
            ],
        }


def _tool_ravicor_infra_servicos(args: dict[str, Any]) -> dict[str, Any]:
    from clients.ravicor import RavicorClient

    modo = str(args.get("modo") or "alertas").strip().lower()
    if modo not in {"alertas", "dispositivo", "topologia", "ipdocs_rbl", "dns", "servicos"}:
        modo = "alertas"
    termo_raw = str(args.get("termo") or "").strip()
    termo = normalizar(termo_raw)
    limite = max(1, min(int(args.get("limite", 25)), 60))

    with RavicorClient() as ravi:
        if modo == "dispositivo":
            dev_id = args.get("device_id")
            if dev_id is not None:
                det = ravi.get_device(int(dev_id))
                sensores = ravi.device_list_sensors(int(dev_id))
                return {
                    "ok": True,
                    "modo": "dispositivo",
                    "dispositivo": det.get("device", det),
                    "total_sensores": len(sensores),
                    "sensores": sensores[:limite],
                }
            if len(termo_raw) < 2:
                return {
                    "ok": False,
                    "erro": "Para modo='dispositivo', informe 'termo' (>= 2 caracteres) ou 'device_id'.",
                }
            busca = ravi.device_search(termo_raw)
            res = busca.get("results") if isinstance(busca, dict) else {}
            devs = [d for d in (res.get("devices") or []) if isinstance(d, dict)]
            grupos = [g for g in (res.get("groups") or []) if isinstance(g, dict)]
            detalhados = []
            for d in devs[:3]:
                did = d.get("id")
                sens = ravi.device_list_sensors(int(did)) if did is not None else []
                detalhados.append({
                    "id": did,
                    "nome": d.get("name"),
                    "ip": d.get("ip"),
                    "equipamento": d.get("equipment"),
                    "total_sensores": len(sens),
                    "sensores": [
                        {
                            "id": s.get("id"),
                            "nome": s.get("name"),
                            "status": s.get("status_text") or s.get("status"),
                            "valor": s.get("value"),
                            "tag": s.get("tag"),
                        }
                        for s in sens[:25]
                    ],
                })
            return {
                "ok": True,
                "modo": "dispositivo",
                "termo": termo_raw,
                "grupos_encontrados": grupos[:15],
                "total_dispositivos": len(devs),
                "dispositivos": detalhados,
            }

        if modo == "topologia":
            topo = ravi.device_topology()
            grupos_raw = topo.get("groups") if isinstance(topo, dict) else []
            grupos_resumo = []
            sensores_problema = []
            for g in grupos_raw or []:
                if not isinstance(g, dict):
                    continue
                gnome = str(g.get("name") or "")
                devs_g = g.get("devices") or []
                g_casa = not termo or termo in normalizar(gnome)
                devs_ok = 0
                devs_prob = 0
                for d in devs_g:
                    if not isinstance(d, dict):
                        continue
                    dnome = str(d.get("name") or "")
                    dip = str(d.get("ip") or "")
                    d_casa = g_casa or (termo in normalizar(f"{dnome} {dip}"))
                    if not d_casa:
                        continue
                    sens = d.get("sensors") or []
                    # No Ravicor: status 6 = OK, status 2 = Paused; 1/3/4 = Offline/Alert/Critical
                    ruins = [
                        s for s in sens
                        if isinstance(s, dict)
                        and int(s.get("pausar") or 0) == 0
                        and int(s.get("status") or 6) not in {6, 2}
                    ]
                    if ruins:
                        devs_prob += 1
                        for sr in ruins:
                            if len(sensores_problema) < limite:
                                sensores_problema.append({
                                    "grupo": gnome,
                                    "dispositivo": dnome,
                                    "ip": dip,
                                    "sensor": sr.get("name"),
                                    "status_cod": sr.get("status"),
                                    "valor": sr.get("value"),
                                })
                    else:
                        devs_ok += 1
                if devs_ok or devs_prob:
                    grupos_resumo.append({
                        "grupo": gnome,
                        "dispositivos_ok": devs_ok,
                        "dispositivos_com_falha": devs_prob,
                    })
            return {
                "ok": True,
                "modo": "topologia",
                "total_grupos": len(grupos_resumo),
                "grupos": grupos_resumo[:30],
                "sensores_com_falha": sensores_problema,
            }

        if modo == "ipdocs_rbl":
            ip_especifico = str(args.get("ip") or "").strip()
            somente_rbl = bool(args.get("somente_rbl", True))
            blocos_resp = ravi.ipdocs_list()
            blocos = [b for b in (blocos_resp.get("data") or []) if isinstance(b, dict)]
            ips_filtrados = []
            detalhe_ip = None
            for b in blocos:
                bid = b.get("id")
                bnome = f"{b.get('nome', '')} ({b.get('bloco', '')}/{b.get('mascara', '')})"
                if bid is None:
                    continue
                for item in ravi.ipdocs_ips(int(bid)):
                    if not isinstance(item, dict):
                        continue
                    end = str(item.get("ip") or "")
                    em_rbl = bool(item.get("em_rbl"))
                    if ip_especifico:
                        if end == ip_especifico or ip_especifico in end:
                            if end == ip_especifico and item.get("id") is not None:
                                try:
                                    detalhe_ip = ravi.ipdocs_ip_get(int(item["id"]))
                                except Exception:  # noqa: BLE001
                                    detalhe_ip = item
                            ips_filtrados.append({
                                "bloco": bnome,
                                "ip": end,
                                "em_rbl": em_rbl,
                                "status": item.get("status"),
                                "criticidade": item.get("criticidade"),
                                "hostname": item.get("hostname"),
                                "uso": item.get("uso"),
                                "equipamento": item.get("equipamento"),
                            })
                        continue
                    if somente_rbl and not em_rbl:
                        continue
                    if termo and termo not in normalizar(
                        f"{end} {item.get('hostname', '')} {item.get('equipamento', '')} {item.get('uso', '')} {bnome}"
                    ):
                        continue
                    ips_filtrados.append({
                        "bloco": bnome,
                        "ip": end,
                        "em_rbl": em_rbl,
                        "status": item.get("status"),
                        "criticidade": item.get("criticidade"),
                        "hostname": item.get("hostname"),
                        "uso": item.get("uso"),
                    })
            return {
                "ok": True,
                "modo": "ipdocs_rbl",
                "total_blocos": len(blocos),
                "total_ips_em_rbl_servidor": blocos_resp.get("ips_em_rbl", 0),
                "blocos": [
                    {
                        "id": b.get("id"),
                        "nome": b.get("nome"),
                        "cidr": f"{b.get('bloco')}/{b.get('mascara')}",
                        "total_ips": b.get("total_ips"),
                        "ips_usados": b.get("ips_usados"),
                        "ocupacao_pct": b.get("ocupacao"),
                        "ultima_verificacao": b.get("ultima_verificacao"),
                    }
                    for b in blocos
                ],
                "total_filtrado": len(ips_filtrados),
                "detalhe_ip": detalhe_ip,
                "ips": ips_filtrados[:limite],
            }

        if modo == "dns":
            rec = ravi.dns_recursive()
            auth = ravi.dns_authoritative()
            dominios_out = []
            for dom in (auth.get("authoritative") or []):
                if not isinstance(dom, dict):
                    continue
                dname = str(dom.get("domain") or "")
                entries = [
                    {
                        "nome": e.get("name"),
                        "tipo": e.get("type"),
                        "valor": e.get("value"),
                    }
                    for e in (dom.get("entries") or [])
                    if isinstance(e, dict)
                    and (not termo or termo in normalizar(f"{dname} {e.get('name', '')} {e.get('value', '')}"))
                ]
                if termo and not entries and termo not in normalizar(dname):
                    continue
                dominios_out.append({
                    "dominio": dname,
                    "dnssec": bool((dom.get("dnssec") or {}).get("keytag")),
                    "total_registros": len(entries),
                    "registros": entries[: min(limite, 25)],
                })
            return {
                "ok": True,
                "modo": "dns",
                "recursivo_status": rec.get("service_status"),
                "recursivo_metricas": rec.get("current_metrics"),
                "recursivo_seguranca": rec.get("security_metrics"),
                "recursivo_cache": rec.get("cache_metrics"),
                "autoritativo_servico": auth.get("servico"),
                "dominios_autoritativos": dominios_out,
            }

        if modo == "servicos":
            svcs_resp = ravi.services_list()
            cfg = ravi.services_config()
            itens = []
            por_cat: dict[str, int] = {}
            for s in (svcs_resp.get("data") or []):
                if not isinstance(s, dict):
                    continue
                cat = str(s.get("categoria") or "Outros")
                if termo and termo not in normalizar(f"{s.get('nome', '')} {cat} {s.get('slug', '')}"):
                    continue
                por_cat[cat] = por_cat.get(cat, 0) + 1
                if len(itens) < limite:
                    itens.append({
                        "id": s.get("id"),
                        "nome": s.get("nome"),
                        "categoria": cat,
                        "slug": s.get("slug"),
                    })
            return {
                "ok": True,
                "modo": "servicos",
                "monitoramento_ativo": bool(svcs_resp.get("ativo")),
                "uf_referencia": cfg.get("minha_uf"),
                "total_servicos": svcs_resp.get("total", len(itens)),
                "alertas_abertos": svcs_resp.get("alertas_abertos", 0),
                "por_categoria": por_cat,
                "servicos": itens,
            }

        # modo == "alertas" (padrão)
        resumo_dev = ravi.device_status_summary()
        alertas_raw = ravi.device_alerts()
        lista_alertas = []
        for a in (alertas_raw.get("alerts") or []):
            if not isinstance(a, dict):
                continue
            if termo:
                hay = normalizar(
                    f"{a.get('device_name', '')} {a.get('device_ip', '')} "
                    f"{a.get('sensor_name', '')} {a.get('type_text', '')} {a.get('tag', '')}"
                )
                if termo not in hay:
                    continue
            lista_alertas.append({
                "id": a.get("id"),
                "data": a.get("date"),
                "dispositivo": a.get("device_name"),
                "ip": a.get("device_ip"),
                "sensor": a.get("sensor_name"),
                "tipo": a.get("type_text"),
                "tag": a.get("tag"),
                "mensagens": (a.get("messages") or [])[:2],
            })
        return {
            "ok": True,
            "modo": "alertas",
            "total_dispositivos": resumo_dev.get("total_devices", 0),
            "total_sensores": resumo_dev.get("total_sensors", 0),
            "contagem_sensores": resumo_dev.get("status_counts") or {},
            "total_alertas_ativos": alertas_raw.get("active_count", len(lista_alertas)),
            "total_filtrado": len(lista_alertas),
            "alertas": lista_alertas[:limite],
        }


def _buscar_ips_host_zabbix_cache(alvo: str = "", hostid: str | None = None) -> list[str]:
    """Lê IPs do catálogo em memória do Zabbix sem fazer requisição HTTP."""
    with _CACHE_HOSTS_LOCK:
        catalogo = list(_CACHE_HOSTS_DATA)
    if not catalogo:
        return []
    if hostid:
        hid = str(hostid).strip()
        for h in catalogo:
            if str(h.get("hostid") or "") == hid:
                return list(h.get("ips") or [])
    t = (alvo or "").strip()
    if not t:
        return []
    t_low = t.lower()
    for h in catalogo:
        if str(h.get("host") or "").lower() == t_low or str(h.get("name") or "").lower() == t_low:
            return list(h.get("ips") or [])
    t_norm = normalizar(t)
    parciais = [
        h for h in catalogo
        if t_norm and (t_norm == normalizar(str(h.get("name") or "")) or t_norm == normalizar(str(h.get("host") or "")))
    ]
    if len(parciais) == 1:
        return list(parciais[0].get("ips") or [])
    return []


def _resolver_olt_smartolt(cli: Any, alvo: str, ip: str = "") -> dict[str, Any] | None:
    from noc.correlator import decompor_hostname
    from noc.enrich import encontrar_olt_smartolt

    termo = (alvo or "").strip()
    ip_limpo = (ip or "").strip()
    if not termo and not ip_limpo:
        return None
    olts = cli.listar_olts()
    ips_cache = _buscar_ips_host_zabbix_cache(termo) if termo and not ip_limpo else []
    site = ""
    if termo and "-" in termo:
        site, _, _ = decompor_hostname(termo)
    return encontrar_olt_smartolt(olts, ip=ip_limpo or None, ips=ips_cache, nome=termo or None, site=site or None)


def obter_resumo_smartolt_para_host(
    host: str,
    *,
    hostid: str | None = None,
    ip: str | None = None,
) -> dict[str, Any] | None:
    """Retorna saúde/outages do SmartOLT para uma OLT do Zabbix (casando por IP; 0 chamadas pesadas)."""
    from clients.smartolt import SmartOLTClient, smartolt_configurado
    from noc.correlator import decompor_hostname
    from noc.enrich import encontrar_olt_smartolt

    if not smartolt_configurado():
        return None
    ips_cache = _buscar_ips_host_zabbix_cache(host, hostid=hostid)
    if not ips_cache and not ip:
        try:
            from clients.zabbix import ZabbixClient
            with ZabbixClient() as zbx:
                _obter_catalogo_hosts_zabbix(zbx)
            ips_cache = _buscar_ips_host_zabbix_cache(host, hostid=hostid)
        except Exception:  # noqa: BLE001
            ips_cache = []
    site = decompor_hostname(host)[0] if host and "-" in host else ""

    with SmartOLTClient() as so:
        olts = so.listar_olts()
        olt_obj = encontrar_olt_smartolt(olts, ip=ip, ips=ips_cache, nome=host, site=site)
        if not olt_obj or olt_obj.get("id") is None:
            return None
        oid = str(olt_obj["id"])
        up_info: dict[str, Any] = {}
        try:
            for u in (so.obter_olts_uptime_e_temperatura().get("olts") or []):
                if str(u.get("olt_id") or "") == oid:
                    up_info = u
                    break
        except Exception:  # noqa: BLE001
            up_info = {}
        outages_olt: list[dict[str, Any]] = []
        try:
            out_raw = so.obter_outages_pon()
            ach = _achatar_outages_smartolt(out_raw, limite=30)
            outages_olt = [p for p in ach.get("pons") or [] if str(p.get("olt_id") or "") == oid]
        except Exception:  # noqa: BLE001
            outages_olt = []
        return {
            "olt_id": oid,
            "olt_name": olt_obj.get("name"),
            "hardware": olt_obj.get("olt_hardware_version"),
            "subscription_expired": bool(olt_obj.get("subscription_expired")),
            "uptime": up_info.get("uptime"),
            "env_temp": up_info.get("env_temp"),
            "voltage": up_info.get("voltage"),
            "power_state": up_info.get("power_state"),
            "outages_ativas": len(outages_olt),
            "pons_outage": outages_olt[:10],
        }


def _achatar_outages_smartolt(dados: dict[str, Any], filtro_olt_norm: str = "", limite: int = 40) -> dict[str, Any]:
    resumo_causas: dict[str, dict[str, int]] = {}
    pons_ativas: list[dict[str, Any]] = []
    for sec in dados.get("sections") or []:
        if not isinstance(sec, dict):
            continue
        causa = str(sec.get("key") or "unknown").lower()
        resumo_causas[causa] = {
            "pons": int(sec.get("pon_count") or 0),
            "assinantes": int(sec.get("subscribers") or 0),
        }
        for grp in sec.get("groups") or []:
            if not isinstance(grp, dict):
                continue
            for p in grp.get("pons") or []:
                if not isinstance(p, dict):
                    continue
                olt_nome = str(p.get("olt_name") or "")
                if filtro_olt_norm and filtro_olt_norm not in normalizar(olt_nome):
                    continue
                pons_ativas.append({
                    "causa": causa,
                    "olt_id": p.get("olt_id"),
                    "olt_name": olt_nome,
                    "pon": f"{p.get('board', '?')}/{p.get('port', '?')}",
                    "zona": p.get("zone_name") or grp.get("sublabel") or "",
                    "descricao": p.get("pon_description") or grp.get("label") or "",
                    "total_onus": int(p.get("total_onus") or 0),
                    "los": int(p.get("los_count") or 0),
                    "power_fail": int(p.get("power_count") or 0),
                    "offline": int(p.get("offline_count") or 0),
                    "odb_count": int(p.get("odb_count") or 0),
                    "odb_names": str(p.get("odb_names") or p.get("odb_name") or "")[:180],
                    "desde": p.get("latest_status_change") or grp.get("since") or "",
                })
    stale = dados.get("stale") if isinstance(dados.get("stale"), dict) else {}
    return {
        "total_pons_outage": int(dados.get("total_pons") or len(pons_ativas)),
        "por_causa": resumo_causas,
        "pons": pons_ativas[:limite],
        "stale_pons_mais_7d": int(stale.get("pon_count") or 0),
        "stale_assinantes_mais_7d": int(stale.get("subscribers") or 0),
        "unreachable_olts": dados.get("unreachable_olts") or [],
        "expired_olts": dados.get("expired_olts") or [],
    }


def _resumir_onu_smartolt(o: dict[str, Any]) -> dict[str, Any]:
    return {
        "external_id": o.get("unique_external_id"),
        "sn": o.get("sn"),
        "nome": o.get("name"),
        "olt_id": o.get("olt_id"),
        "olt": o.get("olt_name"),
        "pon": f"{o.get('board', '?')}/{o.get('port', '?')}",
        "onu": o.get("onu"),
        "zona": o.get("zone_name"),
        "odb": o.get("odb_name"),
        "odb_port": o.get("odb_port"),
        "modelo": o.get("onu_type_name"),
        "status": o.get("status"),
        "admin_status": o.get("administrative_status"),
        "ultima_mudanca": o.get("last_status_change"),
        "signal": o.get("signal"),
        "signal_1310": o.get("signal_1310"),
        "signal_1490": o.get("signal_1490"),
        "modo": o.get("mode"),
        "wan_mode": o.get("wan_mode"),
        "username": o.get("username"),
    }


def _tool_smartolt_olts(args: dict[str, Any]) -> dict[str, Any]:
    from clients.smartolt import SmartOLTClient, obter_telemetria_smartolt

    modo = str(args.get("modo") or "resumo").strip().lower()
    if modo not in {"resumo", "outages", "olt", "sinal_baixo", "offline", "nao_configuradas", "cota"}:
        modo = "resumo"

    if modo == "cota":
        return {"ok": True, "modo": "cota", "cota": obter_telemetria_smartolt()}

    olt_alvo = str(args.get("olt") or "").strip()
    ip_alvo = str(args.get("ip") or "").strip()
    limite = max(1, min(int(args.get("limite", 25)), 60))
    pagina = max(1, int(args.get("pagina", 1)))

    with SmartOLTClient() as so:
        olt_obj: dict[str, Any] | None = None
        if olt_alvo or ip_alvo:
            olt_obj = _resolver_olt_smartolt(so, olt_alvo, ip=ip_alvo)
            if olt_obj is None and modo in {"olt", "sinal_baixo", "offline"}:
                if olt_alvo.isdigit():
                    olt_obj = {"id": olt_alvo, "name": olt_alvo}
                else:
                    return {
                        "ok": False,
                        "erro": f"OLT '{olt_alvo}' não encontrada no SmartOLT.",
                        "cota": so.telemetria(),
                    }

        if modo == "outages":
            oid = olt_obj["id"] if olt_obj else None
            bruto = so.obter_outages_pon(olt_id=oid)
            res = _achatar_outages_smartolt(
                bruto,
                filtro_olt_norm="" if oid else normalizar(olt_alvo),
                limite=limite,
            )
            return {"ok": True, "modo": "outages", **res, "meta": bruto.get("meta"), "cota": so.telemetria()}

        if modo == "resumo":
            olts_cat = so.listar_olts()
            up_res = so.obter_olts_uptime_e_temperatura()
            out_res = so.obter_outages_pon()
            mapa_up = {str(u.get("olt_id")): u for u in (up_res.get("olts") or []) if u.get("olt_id") is not None}
            filtro_norm = normalizar(olt_alvo)
            olts_out: list[dict[str, Any]] = []
            em_bateria: list[str] = []
            expiradas: list[str] = []
            for o in olts_cat:
                oid = str(o.get("id") or "")
                nome = str(o.get("name") or "")
                if filtro_norm and filtro_norm not in normalizar(nome):
                    continue
                up = mapa_up.get(oid, {})
                pstate = up.get("power_state")
                if pstate == "on_battery":
                    em_bateria.append(nome or oid)
                if o.get("subscription_expired"):
                    expiradas.append(nome or oid)
                olts_out.append({
                    "id": oid,
                    "name": nome,
                    "hardware": o.get("olt_hardware_version"),
                    "subscription_expired": bool(o.get("subscription_expired")),
                    "uptime": up.get("uptime"),
                    "env_temp": up.get("env_temp"),
                    "voltage": up.get("voltage"),
                    "power_state": pstate,
                })
            outages = _achatar_outages_smartolt(out_res, filtro_olt_norm=filtro_norm, limite=limite)
            return {
                "ok": True,
                "modo": "resumo",
                "total_olts": len(olts_out),
                "total_olts_rede": len(olts_cat),
                "olts_em_bateria": em_bateria,
                "olts_assinatura_vencida": expiradas,
                "olts": olts_out[:60],
                "outages": outages,
                "cota": so.telemetria(),
            }

        if modo == "olt":
            if not olt_obj:
                return {"ok": False, "erro": "Informe o parâmetro 'olt' (nome ou ID) para modo='olt'."}
            oid = str(olt_obj["id"])
            uptime = so.obter_olt_uptime_e_temperatura(oid)
            pons = so.obter_portas_pon_olt(oid)
            out_res = so.obter_outages_pon(oid)
            uplinks = so.obter_uplinks_olt(oid) if bool(args.get("incluir_uplinks", True)) else []
            placas = so.obter_placas_olt(oid) if bool(args.get("incluir_placas", False)) else []

            total_onus = sum(int(p.get("onus_count") or 0) for p in pons)
            online_onus = sum(int(p.get("online_onus_count") or 0) for p in pons)
            pons_filtradas = pons
            if bool(args.get("somente_com_problema", False)):
                pons_filtradas = [
                    p for p in pons
                    if str(p.get("operational_status") or "").lower() != "up"
                    or int(p.get("onus_count") or 0) > int(p.get("online_onus_count") or 0)
                ]
            pons_filtradas = sorted(
                pons_filtradas,
                key=lambda p: -(int(p.get("onus_count") or 0) - int(p.get("online_onus_count") or 0)),
            )
            return {
                "ok": True,
                "modo": "olt",
                "olt": olt_obj,
                "saude": uptime,
                "totais_pon": {
                    "portas_pon": len(pons),
                    "total_onus": total_onus,
                    "online_onus": online_onus,
                    "offline_onus": max(0, total_onus - online_onus),
                },
                "portas_pon": pons_filtradas[:limite],
                "uplinks": uplinks[:30],
                "placas": placas[:30],
                "outages": _achatar_outages_smartolt(out_res, limite=25),
                "cota": so.telemetria(),
            }

        if modo == "nao_configuradas":
            oid = olt_obj["id"] if olt_obj else None
            bruto = so.listar_onus_nao_configuradas(olt_id=oid)
            mapa_nomes = {str(o.get("id")): o.get("name") for o in so.listar_olts()}
            itens = []
            for u in bruto.get("onus") or []:
                item = dict(u)
                item["olt_name"] = mapa_nomes.get(str(u.get("olt_id")), str(u.get("olt_id") or ""))
                itens.append(item)
            return {
                "ok": True,
                "modo": "nao_configuradas",
                "total": len(itens),
                "onus": itens[:limite],
                "expired_olts": bruto.get("expired_olts") or [],
                "meta": bruto.get("meta"),
                "cota": so.telemetria(),
            }

        # sinal_baixo / offline — SEMPRE paginado via get_all_onus_details
        comuns: dict[str, Any] = {
            "page": pagina,
            "page_size": limite,
            "olt_id": olt_obj["id"] if olt_obj else None,
            "board": args.get("board"),
            "port": args.get("port"),
            "zone": args.get("zona") or args.get("zone"),
            "odb": args.get("odb"),
        }
        if modo == "sinal_baixo":
            nivel = str(args.get("nivel") or "critical").strip().lower()
            if nivel not in {"critical", "warning", "very_good"}:
                nivel = "critical"
            bruto = so.listar_onus(signal=nivel, **comuns)
            return {
                "ok": True,
                "modo": "sinal_baixo",
                "nivel": nivel,
                "page": bruto["page"],
                "total_pages": bruto["total_pages"],
                "total_items": bruto["total_items"],
                "onus": [_resumir_onu_smartolt(o) for o in bruto["onus"]],
                "expired_olts": bruto.get("expired_olts") or [],
                "meta": bruto.get("meta"),
                "cota": so.telemetria(),
            }

        causa = str(args.get("causa") or "los,pwrfail,offline").strip().lower()
        bruto = so.listar_onus(status=causa, **comuns)
        return {
            "ok": True,
            "modo": "offline",
            "causa": causa,
            "page": bruto["page"],
            "total_pages": bruto["total_pages"],
            "total_items": bruto["total_items"],
            "onus": [_resumir_onu_smartolt(o) for o in bruto["onus"]],
            "expired_olts": bruto.get("expired_olts") or [],
            "meta": bruto.get("meta"),
            "cota": so.telemetria(),
        }


def _parece_trecho_serial(texto: str) -> bool:
    """Identifica se o termo parece um serial GPON/EPON ou MAC (completo ou trecho como ``71BF``)."""
    bruto = (texto or "").strip()
    if not bruto or " " in bruto:
        return False
    compacto = re.sub(r"[^0-9A-Za-z]", "", bruto)
    if not 3 <= len(compacto) <= 20:
        return False
    if "." in bruto or "@" in bruto or "_" in bruto:
        return False
    # MAC/serial com separadores (AA:BB:CC, E4-71-BF)
    if (":" in bruto or "-" in bruto) and all(c in "0123456789abcdefABCDEF:-" for c in bruto):
        return len(compacto) >= 4
    # Prefixo de fabricante GPON (ZTEG, HWTC, FHTT, ALCL...) + dígitos
    if len(compacto) >= 6 and compacto[:4].isalpha() and any(c.isdigit() for c in compacto[4:]):
        return True
    # Trecho hexadecimal contendo ao menos 1 dígito e 1 letra hex (ex.: 71BF, D14E71BF, 4E71)
    if all(c in "0123456789abcdefABCDEF" for c in compacto):
        tem_dig = any(c.isdigit() for c in compacto)
        tem_hex = any(c.isalpha() for c in compacto)
        return (tem_dig and tem_hex and len(compacto) >= 4) or len(compacto) in {12, 16}
    return False


# Alias mantido para compatibilidade interna
_parece_serial_onu = _parece_trecho_serial


def _buscar_onus_smartolt_flexivel(
    so: Any,
    termo_bruto: str,
    *,
    limite: int = 20,
    filtros_extra: dict[str, Any] | None = None,
) -> tuple[dict[str, Any], str | None, str, list[str]]:
    """Busca ONUs no SmartOLT (paginado) tentando ``sn``, ``name``, ``external_id`` e ``odb`` na melhor ordem."""
    from clients.ixc import extrair_termo_busca

    termo = extrair_termo_busca(termo_bruto)
    sn_compacto = re.sub(r"[^0-9A-Za-z]", "", termo)
    extra = {k: v for k, v in (filtros_extra or {}).items() if v is not None and str(v).strip() != ""}
    odb_valido = bool(termo and len(termo) >= 2 and re.fullmatch(r"[A-Za-z0-9 _-]+", termo))

    tentativas: list[tuple[str, str]] = []
    if _parece_trecho_serial(termo):
        tentativas.append(("sn", sn_compacto))
        tentativas.append(("name", termo))
        tentativas.append(("external_id", termo))
        if odb_valido:
            tentativas.append(("odb", termo))
    else:
        tentativas.append(("name", termo))
        if " " not in termo and len(sn_compacto) >= 3:
            tentativas.append(("sn", sn_compacto))
        tentativas.append(("external_id", termo))
        if odb_valido:
            tentativas.append(("odb", termo))

    campos_tentados: list[str] = []
    ultimo_bruto: dict[str, Any] = {"page": 1, "page_size": limite, "total_items": 0, "total_pages": 1, "onus": [], "expired_olts": [], "meta": {}}
    vistos: set[tuple[str, str]] = set()
    for campo, valor in tentativas:
        if not valor or (campo, valor) in vistos or campo in extra:
            continue
        vistos.add((campo, valor))
        campos_tentados.append(campo)
        try:
            bruto = so.listar_onus(page=1, page_size=limite, **extra, **{campo: valor})
        except Exception:  # noqa: BLE001
            continue
        ultimo_bruto = bruto
        if bruto.get("onus"):
            return bruto, campo, termo, campos_tentados
    return ultimo_bruto, None, termo, campos_tentados


def _resolver_external_id_onu(so: Any, args: dict[str, Any]) -> tuple[str | None, dict[str, Any] | None]:
    from clients.ixc import extrair_termo_busca

    eid = str(args.get("external_id") or "").strip()
    if eid:
        return eid, None
    sn = re.sub(r"[^0-9A-Za-z]", "", extrair_termo_busca(str(args.get("sn") or "")))
    if sn:
        achados = so.listar_onus(page=1, page_size=5, sn=sn)
        onus = achados.get("onus") or []
        if len(onus) == 1:
            return str(onus[0].get("unique_external_id") or ""), onus[0]
        if len(onus) > 1:
            return None, None
        por_sn = so.buscar_onu_por_sn(sn)
        onus_sn = por_sn.get("onus") or []
        if len(onus_sn) == 1:
            return str(onus_sn[0].get("unique_external_id") or ""), onus_sn[0]
    termo = str(args.get("nome") or args.get("termo") or "").strip()
    if termo:
        bruto, _, _, _ = _buscar_onus_smartolt_flexivel(so, termo, limite=5)
        onus = bruto.get("onus") or []
        if len(onus) == 1:
            return str(onus[0].get("unique_external_id") or ""), onus[0]
    return None, None


def _tool_smartolt_onu(args: dict[str, Any]) -> dict[str, Any]:
    from clients.smartolt import SmartOLTClient

    modo = str(args.get("modo") or "buscar").strip().lower()
    if modo not in {"buscar", "detalhes", "historico", "tempo_real", "mac"}:
        modo = "buscar"
    limite = max(1, min(int(args.get("limite", 20)), 50))
    olt_alvo = str(args.get("olt") or "").strip()

    with SmartOLTClient() as so:
        olt_obj = _resolver_olt_smartolt(so, olt_alvo) if olt_alvo else None
        oid = olt_obj["id"] if olt_obj else (olt_alvo if olt_alvo.isdigit() else None)

        if modo == "mac":
            mac = str(args.get("mac") or args.get("termo") or "").strip()
            if not mac:
                return {"ok": False, "erro": "Informe o endereço 'mac' para modo='mac'."}
            if not oid:
                return {
                    "ok": False,
                    "erro": "Por proteção de cota do SmartOLT, informe também 'olt' (nome ou ID) ao buscar por MAC.",
                }
            res = so.buscar_onu_por_mac(mac, oid)
            return {"ok": True, "modo": "mac", **res, "cota": so.telemetria()}

        if modo == "buscar":
            from clients.ixc import extrair_termo_busca

            sn_raw = str(args.get("sn") or "").strip()
            sn = re.sub(r"[^0-9A-Za-z]", "", extrair_termo_busca(sn_raw)) if sn_raw else None
            eid = str(args.get("external_id") or "").strip() or None
            nome = str(args.get("nome") or "").strip() or None
            termo = str(args.get("termo") or "").strip()
            zona = str(args.get("zona") or args.get("zone") or "").strip() or None
            odb = str(args.get("odb") or "").strip() or None
            vlan = str(args.get("vlan") or "").strip() or None
            filtros_extra = {
                "olt_id": oid,
                "board": args.get("board"),
                "port": args.get("port"),
                "zone": zona,
                "odb": odb,
                "vlan": vlan,
            }
            if termo and not (sn or eid or nome):
                bruto, campo_hit, termo_limpo, campos_tentados = _buscar_onus_smartolt_flexivel(
                    so, termo, limite=limite, filtros_extra=filtros_extra
                )
                return {
                    "ok": True,
                    "modo": "buscar",
                    "termo_limpo": termo_limpo,
                    "campo_encontrado": campo_hit,
                    "campos_tentados": campos_tentados,
                    "total_items": bruto["total_items"],
                    "onus": [_resumir_onu_smartolt(o) for o in bruto["onus"]],
                    "expired_olts": bruto.get("expired_olts") or [],
                    "meta": bruto.get("meta"),
                    "cota": so.telemetria(),
                }
            if not any((sn, eid, nome, oid, zona, odb, vlan, args.get("board"), args.get("port"))):
                return {
                    "ok": False,
                    "erro": "Informe ao menos um filtro (termo, sn, external_id, nome, olt, zona, odb ou vlan).",
                }
            bruto = so.listar_onus(
                page=1,
                page_size=limite,
                olt_id=oid,
                board=args.get("board"),
                port=args.get("port"),
                zone=zona,
                odb=odb,
                sn=sn,
                external_id=eid,
                name=nome,
                vlan=vlan,
            )
            return {
                "ok": True,
                "modo": "buscar",
                "total_items": bruto["total_items"],
                "onus": [_resumir_onu_smartolt(o) for o in bruto["onus"]],
                "expired_olts": bruto.get("expired_olts") or [],
                "meta": bruto.get("meta"),
                "cota": so.telemetria(),
            }

        eid_resolvido, _ = _resolver_external_id_onu(so, args)
        if not eid_resolvido:
            return {
                "ok": False,
                "erro": (
                    "ONU não localizada de forma única. Informe 'external_id' ou 'sn' "
                    "(ou use modo='buscar' primeiro para obter o external_id exato)."
                ),
                "cota": so.telemetria(),
            }

        if modo == "detalhes":
            det = so.obter_onu_detalhes(eid_resolvido)
            perfis = {}
            try:
                perfis = so.obter_perfis_velocidade_onu(eid_resolvido)
            except Exception:  # noqa: BLE001
                perfis = {}
            return {
                "ok": True,
                "modo": "detalhes",
                "external_id": eid_resolvido,
                "onu": det,
                "perfis_velocidade": perfis,
                "cota": so.telemetria(),
            }

        if modo == "historico":
            hist = so.obter_historico_status_onu(
                eid_resolvido,
                data_inicio=args.get("data_inicio"),
                data_fim=args.get("data_fim"),
            )
            return {"ok": True, "modo": "historico", **hist, "cota": so.telemetria()}

        # tempo_real — leitura AO VIVO para 1 única ONU (com cache 60-90s e semáforo)
        st = so.obter_onu_status_ao_vivo(eid_resolvido)
        sig = so.obter_onu_sinal_ao_vivo(eid_resolvido)
        saida: dict[str, Any] = {
            "ok": True,
            "modo": "tempo_real",
            "external_id": eid_resolvido,
            "status_ao_vivo": {
                "onu_status": st.get("onu_status"),
                "last_status_change": st.get("last_status_change"),
                "meta": st.get("meta"),
            },
            "sinal_ao_vivo": {
                "onu_signal": sig.get("onu_signal"),
                "onu_signal_value": sig.get("onu_signal_value"),
                "onu_signal_1310": sig.get("onu_signal_1310"),
                "onu_signal_1490": sig.get("onu_signal_1490"),
                "meta": sig.get("meta"),
            },
        }
        if modo == "tempo_real" and bool(args.get("incluir_completo", False)):
            full = so.obter_onu_status_completo_ao_vivo(eid_resolvido)
            saida["status_completo_cli"] = full.get("full_status_info")
            saida["meta_completo"] = full.get("meta")
        saida["cota"] = so.telemetria()
        return saida


def _tool_noc_diagnosticar_cliente(args: dict[str, Any]) -> dict[str, Any]:
    """Cruza IXC + SmartOLT (ONU + outage PON + histórico 24h) + opcionalmente Ravicor BRAS em 1 chamada."""
    import os

    from clients.ixc import IXCClient, extrair_termo_busca
    from clients.smartolt import SmartOLTClient, smartolt_configurado
    from noc.enrich import _extrair_sn_diagnostico_ixc

    termo_bruto = str(args.get("termo") or "").strip()
    if not termo_bruto:
        return {"ok": False, "erro": "Informe o parâmetro 'termo' (login, IP, MAC, serial ou '#id_cliente')."}
    termo = extrair_termo_busca(termo_bruto)
    incluir_hist = bool(args.get("incluir_historico_onu", True))
    incluir_bras = bool(args.get("incluir_bras", False))

    fontes: list[str] = []
    avisos: list[str] = []
    ixc_dict: dict[str, Any] = {}
    sn_candidato = ""
    login_candidato = ""

    try:
        with IXCClient() as ixc:
            diag = ixc.diagnosticar(termo)
        ixc_dict = diag.to_dict()
        fontes.append("ixc")
        if diag.status_operacional != "BUSCA_AMBIGUA":
            sn_candidato = _extrair_sn_diagnostico_ixc(diag)
            if diag.logins and isinstance(diag.logins[0], dict):
                login_candidato = str(diag.logins[0].get("login") or "").strip()
    except Exception as exc:  # noqa: BLE001
        avisos.append(f"IXC indisponível ({type(exc).__name__}): {str(exc)[:140]}")

    smartolt_onu: dict[str, Any] | None = None
    smartolt_candidatos: list[dict[str, Any]] = []
    outage_pon: dict[str, Any] | None = None
    historico_24h: dict[str, Any] | None = None
    cota_so: dict[str, Any] | None = None

    if smartolt_configurado():
        try:
            with SmartOLTClient() as so:
                achados: list[dict[str, Any]] = []
                if sn_candidato:
                    achados = so.listar_onus(page=1, page_size=5, sn=sn_candidato).get("onus") or []
                if not achados and login_candidato:
                    bruto_l, _, _, _ = _buscar_onus_smartolt_flexivel(so, login_candidato, limite=5)
                    achados = bruto_l.get("onus") or []
                if not achados and termo:
                    bruto_t, _, _, _ = _buscar_onus_smartolt_flexivel(so, termo, limite=10)
                    achados = bruto_t.get("onus") or []
                fontes.append("smartolt")
                if len(achados) > 1 and not sn_candidato:
                    smartolt_candidatos = [_resumir_onu_smartolt(o) for o in achados[:10]]
                elif achados:
                    onu_bruta = achados[0]
                    smartolt_onu = _resumir_onu_smartolt(onu_bruta)
                    # Ponte reversa: se IXC não localizou antes (ex.: busca por CTO ou trecho no SmartOLT),
                    # reconsulta o IXC com o serial/username exato devolvido pelo SmartOLT.
                    if ixc_dict.get("status_operacional") in {None, "NAO_ENCONTRADO"} and (
                        smartolt_onu.get("sn") or smartolt_onu.get("username")
                    ):
                        chave_rev = str(smartolt_onu.get("sn") or smartolt_onu.get("username"))
                        try:
                            with IXCClient() as ixc_rev:
                                diag_rev = ixc_rev.diagnosticar(chave_rev)
                            if diag_rev.encontrado:
                                ixc_dict = diag_rev.to_dict()
                                if "ixc" not in fontes:
                                    fontes.insert(0, "ixc")
                                if diag_rev.logins and isinstance(diag_rev.logins[0], dict):
                                    login_candidato = str(diag_rev.logins[0].get("login") or "").strip()
                        except Exception:  # noqa: BLE001
                            pass
                    oid = str(onu_bruta.get("olt_id") or "")
                    pon_str = f"{onu_bruta.get('board', '?')}/{onu_bruta.get('port', '?')}"
                    try:
                        out_raw = so.obter_outages_pon()
                        ach_out = _achatar_outages_smartolt(out_raw, limite=40)
                        for p in ach_out.get("pons") or []:
                            if str(p.get("olt_id") or "") == oid and p.get("pon") == pon_str:
                                outage_pon = p
                                break
                    except Exception:  # noqa: BLE001
                        pass
                    eid = str(onu_bruta.get("unique_external_id") or "").strip()
                    if incluir_hist and eid:
                        try:
                            h = so.obter_historico_status_onu(eid)
                            historico_24h = {
                                "from": h.get("from"),
                                "to": h.get("to"),
                                "summary": h.get("summary"),
                                "transicoes_recentes": (h.get("periods") or [])[-12:],
                            }
                        except Exception as exc:  # noqa: BLE001
                            avisos.append(f"Histórico SmartOLT indisponível ({type(exc).__name__}).")
                cota_so = so.telemetria()
        except Exception as exc:  # noqa: BLE001
            avisos.append(f"SmartOLT indisponível ({type(exc).__name__}): {str(exc)[:140]}")

    ravicor_bras: dict[str, Any] | None = None
    if incluir_bras and login_candidato and os.getenv("RAVICOR_URL") and os.getenv("RAVICOR_TOKEN"):
        try:
            r_bras = _tool_ravicor_concentradoras({"modo": "usuario", "username": login_candidato})
            if r_bras.get("ok"):
                ravicor_bras = r_bras
                fontes.append("ravicor")
        except Exception as exc:  # noqa: BLE001
            avisos.append(f"Ravicor BRAS indisponível ({type(exc).__name__}).")

    # Monta conclusão cruzada objetiva
    partes_conc: list[str] = []
    if ixc_dict.get("resumo"):
        partes_conc.append(f"IXC: {ixc_dict['resumo']}")
    if smartolt_onu:
        cto_txt = f" · CTO {smartolt_onu['odb']}" if smartolt_onu.get("odb") else ""
        partes_conc.append(
            f"SmartOLT: {smartolt_onu.get('status') or '?'} em {smartolt_onu.get('olt') or '?'} "
            f"PON {smartolt_onu.get('pon')}/{smartolt_onu.get('onu')}{cto_txt} "
            f"(RX 1310: {smartolt_onu.get('signal_1310') or '-'})"
        )
    if outage_pon:
        partes_conc.append(
            f"PON EM QUEDA ATIVA ({outage_pon.get('causa')}, "
            f"{outage_pon.get('los', 0)} LOS / {outage_pon.get('power_fail', 0)} PWR)"
        )
    if historico_24h and isinstance(historico_24h.get("summary"), dict):
        s = historico_24h["summary"]
        partes_conc.append(f"24h: {s.get('online_percent', '?')}% online ({s.get('interruptions', 0)} interrupções)")

    if smartolt_candidatos:
        partes_conc.append(f"SmartOLT: {len(smartolt_candidatos)} ONUs candidatas para '{termo}'")

    return {
        "ok": bool(fontes),
        "termo": termo,
        "fontes_consultadas": fontes,
        "conclusao_cruzada": " | ".join(partes_conc) if partes_conc else "Nenhum registro localizado nas fontes consultadas.",
        "ixc": ixc_dict or None,
        "smartolt": smartolt_onu,
        "smartolt_candidatos": smartolt_candidatos,
        "em_outage_pon": outage_pon,
        "historico_onu_24h": historico_24h,
        "ravicor_bras": ravicor_bras,
        "cota_smartolt": cota_so,
        "avisos": avisos,
    }


def _ler_ultimas_linhas(caminho: Path, max_bytes: int = 131_072) -> list[str]:
    """Lê apenas o trecho final de arquivos de log grandes sem carregá-los inteiros na RAM."""
    if not caminho.exists():
        return []
    tamanho = caminho.stat().st_size
    with caminho.open("rb") as f:
        if tamanho > max_bytes:
            f.seek(tamanho - max_bytes)
            f.readline()  # descarta primeira linha potencialmente cortada ao meio
        return f.read().decode("utf-8", errors="replace").splitlines()


def _tool_noc_saude_e_logs(args: dict[str, Any]) -> dict[str, Any]:
    ultimos = max(1, min(int(args.get("ultimos_envios", 10)), 30))
    testar_apis = bool(args.get("testar_apis", False))

    envios_path = RAIZ / "logs" / "envios.jsonl"
    envios: list[dict[str, Any]] = []
    for linha in _ler_ultimas_linhas(envios_path)[-ultimos:]:
        try:
            envios.append(json.loads(linha))
        except ValueError:
            continue

    webhook_path = RAIZ / "logs" / "webhook.log"
    ultimos_eventos: list[str] = []
    for linha in reversed(_ler_ultimas_linhas(webhook_path, max_bytes=262_144)):
        if "Recebido" in linha and ("PROBLEMA" in linha or "RESOLVIDO" in linha):
            partes = linha.split("INFO noc.webhook:")
            ultimos_eventos.append(partes[1].strip() if len(partes) > 1 else linha.strip())
            if len(ultimos_eventos) >= 12:
                break
    ultimos_eventos.reverse()

    resultado: dict[str, Any] = {
        "ok": True,
        "verificado_em": datetime.now(FUSO).strftime("%d/%m/%Y %H:%M:%S"),
        "envios_recentes": envios,
        "ultimos_alertas_webhook": ultimos_eventos,
    }

    if testar_apis:
        apis: dict[str, dict[str, Any]] = {}
        try:
            from clients.zabbix import ZabbixClient
            t0 = time.monotonic()
            with ZabbixClient() as zbx:
                zbx.get_hosts(limit=1)
            apis["zabbix"] = {"ok": True, "latencia_ms": round((time.monotonic() - t0) * 1000)}
        except Exception as exc:  # noqa: BLE001
            apis["zabbix"] = {"ok": False, "erro": str(exc)[:180]}

        try:
            from clients.ixc import IXCClient
            t0 = time.monotonic()
            with IXCClient() as ixc:
                ixc.listar("radusuarios", "id", "1", oper="=", rp=1)
            apis["ixc"] = {"ok": True, "latencia_ms": round((time.monotonic() - t0) * 1000)}
        except Exception as exc:  # noqa: BLE001
            apis["ixc"] = {"ok": False, "erro": str(exc)[:180]}

        try:
            from clients.ravicor import RavicorClient
            t0 = time.monotonic()
            with RavicorClient() as ravi:
                caps = ravi.get_capabilities()
            apis["ravicor"] = {
                "ok": True,
                "latencia_ms": round((time.monotonic() - t0) * 1000),
                "versao": caps.get("versao_sistema"),
                "somente_leitura": bool(caps.get("somente_leitura", True)),
            }
        except Exception as exc:  # noqa: BLE001
            apis["ravicor"] = {"ok": False, "erro": str(exc)[:180]}

        # SmartOLT: NUNCA dispara heartbeat (get_olts) em health check — reporta só config e cota local.
        try:
            from clients.smartolt import obter_telemetria_smartolt, smartolt_configurado
            tel = obter_telemetria_smartolt()
            if smartolt_configurado():
                apis["smartolt"] = {
                    "ok": int(tel.get("cooldown_ativo_s") or 0) == 0,
                    "configurado": True,
                    "modo": "sem_heartbeat",
                    "host": tel.get("host"),
                    "chamadas_ultima_hora": tel.get("chamadas_ultima_hora", 0),
                    "limite_local_hora": tel.get("limite_local_hora"),
                    "chamadas_economizadas_cache": tel.get("chamadas_economizadas_cache", 0),
                    "x_ratelimit_remaining": tel.get("x_ratelimit_remaining"),
                    "x_ratelimit_limit": tel.get("x_ratelimit_limit"),
                    "cooldown_ativo_s": tel.get("cooldown_ativo_s", 0),
                    "cooldown_motivo": tel.get("cooldown_motivo"),
                    "ultimo_sucesso_em": tel.get("ultimo_sucesso_em"),
                    "ultimo_erro": tel.get("ultimo_erro"),
                }
            else:
                apis["smartolt"] = {
                    "ok": False,
                    "configurado": False,
                    "erro": "SmartOLT não configurado no .env (defina SMARTOLT_SUBDOMAIN/BASE_URL e SMARTOLT_API_KEY).",
                }
        except Exception as exc:  # noqa: BLE001
            apis["smartolt"] = {"ok": False, "erro": str(exc)[:180]}

        resultado["conectividade_apis"] = apis

    return resultado


_HANDLERS = {
    "zabbix_problemas_ativos": _tool_zabbix_problemas_ativos,
    "zabbix_historico_eventos": _tool_zabbix_historico_eventos,
    "zabbix_buscar_hosts": _tool_zabbix_buscar_hosts,
    "zabbix_metricas_host": _tool_zabbix_metricas_host,
    "zabbix_historico_metrica": _tool_zabbix_historico_metrica,
    "zabbix_resumo_olt_pon": _tool_zabbix_resumo_olt_pon,
    "ixc_diagnosticar_cliente": _tool_ixc_diagnosticar_cliente,
    "ixc_historico_radius": _tool_ixc_historico_radius,
    "ixc_clientes_fibra": _tool_ixc_clientes_fibra,
    "ixc_chamados_recentes": _tool_ixc_chamados_recentes,
    "ravicor_consultar": _tool_ravicor_consultar,
    "ravicor_olts": _tool_ravicor_olts,
    "ravicor_flow": _tool_ravicor_flow,
    "ravicor_concentradoras": _tool_ravicor_concentradoras,
    "ravicor_infra_servicos": _tool_ravicor_infra_servicos,
    "smartolt_olts": _tool_smartolt_olts,
    "smartolt_onu": _tool_smartolt_onu,
    "noc_diagnosticar_cliente": _tool_noc_diagnosticar_cliente,
    "noc_saude_e_logs": _tool_noc_saude_e_logs,
}


def executar_ferramenta(nome: str, argumentos: dict[str, Any] | None = None) -> tuple[bool, str, str]:
    """Executa uma ferramenta somente leitura do catálogo e retorna ``(ok, json_resultado, resumo_curto)``."""
    handler = _HANDLERS.get(nome)
    if handler is None:
        erro_json = json.dumps({"ok": False, "erro": f"Ferramenta desconhecida: {nome!r}"}, ensure_ascii=False)
        return False, erro_json, f"Ferramenta desconhecida: {nome}"

    args_seguros = argumentos if isinstance(argumentos, dict) else {}
    try:
        dados = handler(args_seguros)
        ok = bool(dados.get("ok", True))
        resumo = _resumir_execucao(nome, dados)
        return ok, _truncar_saida(dados), resumo
    except Exception as exc:  # noqa: BLE001
        msg = f"{type(exc).__name__}: {str(exc)[:220]}"
        erro_json = json.dumps({"ok": False, "erro": msg}, ensure_ascii=False)
        return False, erro_json, msg


def _resumir_execucao(nome: str, dados: dict[str, Any]) -> str:
    if not dados.get("ok", True):
        return str(dados.get("erro", "Falha na consulta"))[:140]
    if nome == "zabbix_problemas_ativos":
        return f"{dados.get('total_infra', 0)} infra / {dados.get('total_clientes', 0)} clientes ativos"
    if nome == "zabbix_historico_eventos":
        return f"{dados.get('total_grupos', 0)} grupos ({dados.get('ativos_na_janela', 0)} ativos)"
    if nome == "zabbix_buscar_hosts":
        return f"{dados.get('total', 0)} hosts encontrados"
    if nome == "zabbix_metricas_host":
        if dados.get("modo") == "lote":
            ok_cnt = sum(1 for r in (dados.get("resultados") or []) if r.get("ok"))
            return f"Métricas coletadas em {ok_cnt}/{dados.get('total_hosts', 0)} equipamentos"
        return f"{dados.get('total_encontradas', 0)} métricas em {dados.get('host', '?')}"
    if nome == "zabbix_historico_metrica":
        return f"{len(dados.get('series') or [])} séries analisadas em {dados.get('host', '?')}"
    if nome == "zabbix_resumo_olt_pon":
        tot = dados.get("totais") or {}
        return f"{dados.get('host', '?')}: {tot.get('online', 0)}/{tot.get('provisionadas', 0)} online, {tot.get('loss', 0)} LOSS"
    if nome == "ixc_diagnosticar_cliente":
        return f"{dados.get('status_operacional', '?')} — {dados.get('termo_buscado', '?')}"
    if nome == "ixc_historico_radius":
        return f"{dados.get('total', 0)} sessões radacct"
    if nome == "ixc_clientes_fibra":
        return f"{dados.get('total', 0)} registros de fibra"
    if nome == "ixc_chamados_recentes":
        return f"{dados.get('total', 0)} Ordens de Serviço"
    if nome == "ravicor_consultar":
        if "total" in dados:
            return f"{dados.get('total', 0)} registros encontrados no Ravicor"
        return (
            f"{dados.get('total_concentradoras', 0)} concentradoras, "
            f"{dados.get('total_olts', 0)} OLTs e {dados.get('total_grupos', 0)} grupos"
        )
    if nome == "ravicor_olts":
        m = dados.get("modo")
        if m == "olt":
            return f"{(dados.get('olt') or {}).get('name', '?')}: {dados.get('total_onts', 0)} ONTs"
        if m == "onts_down":
            return f"{dados.get('total_filtrado', 0)} ONTs down (total servidor {dados.get('total_geral_servidor', 0)})"
        if m == "sinal_baixo":
            return f"{dados.get('total_filtrado', 0)} ONTs em sinal baixo"
        if m == "buscar_ont":
            return f"{dados.get('total', 0)} ONTs localizadas no Ravicor"
        return (
            f"{dados.get('total_olts', 0)} OLTs, "
            f"{dados.get('total_incidentes_pon', 0)} incidentes PON e "
            f"{len(dados.get('olts_fora') or [])} OLT(s) fora"
        )
    if nome == "ravicor_flow":
        m = dados.get("modo")
        if m == "anomalias":
            return f"{dados.get('total_encontradas', 0)} anomalias no Flow"
        if m == "eventos":
            return f"{dados.get('total_encontrados', 0)} eventos DDoS no Flow"
        if m == "ao_vivo":
            return f"Flow ao vivo: {dados.get('total_in', '-')} IN / {dados.get('total_out', '-')} OUT"
        if m == "top":
            return "Ranking Top tráfego/ASNs no Flow"
        if m == "bgp":
            return f"{len(dados.get('route_peers') or [])} peers BGP no Flow"
        if m == "exporters":
            return f"{dados.get('total', 0)} exporters sFlow/NetFlow"
        return (
            f"Flow {dados.get('trafego_in', '-')} IN · "
            f"{dados.get('anomalias_ativas_total', 0)} anomalias · "
            f"{dados.get('eventos_ddos_ativos', 0)} eventos DDoS ativos"
        )
    if nome == "ravicor_concentradoras":
        m = dados.get("modo")
        if m == "usuario":
            return f"{dados.get('total_encontrados', 0)} sessão(ões) localizada(s) para {dados.get('username_buscado', '?')}"
        if m == "offline":
            return f"{dados.get('total_offline_filtrado', 0)} usuários PPPoE offline"
        return (
            f"{dados.get('total_concentradoras', 0)} BRAS · "
            f"{dados.get('usuarios_online', 0)} online / {dados.get('usuarios_offline', 0)} offline"
        )
    if nome == "ravicor_infra_servicos":
        m = dados.get("modo")
        if m == "dispositivo":
            return f"{dados.get('total_dispositivos', 1)} dispositivo(s) detalhado(s) no Ravicor"
        if m == "topologia":
            return f"{dados.get('total_grupos', 0)} grupos · {len(dados.get('sensores_com_falha') or [])} sensor(es) com falha"
        if m == "ipdocs_rbl":
            return f"{dados.get('total_blocos', 0)} blocos CIDR · {dados.get('total_ips_em_rbl_servidor', 0)} IPs em RBL"
        if m == "dns":
            return f"DNS Unbound + {len(dados.get('dominios_autoritativos') or [])} domínios autoritativos"
        if m == "servicos":
            return f"{dados.get('total_servicos', 0)} serviços monitorados ({dados.get('alertas_abertos', 0)} alertas)"
        return (
            f"{dados.get('total_dispositivos', 0)} dispositivos · "
            f"{dados.get('total_alertas_ativos', 0)} alertas ativos"
        )
    if nome == "smartolt_olts":
        m = dados.get("modo")
        if m == "cota":
            c = dados.get("cota") or {}
            return f"Cota SmartOLT: {c.get('chamadas_ultima_hora', 0)}/{c.get('limite_local_hora', '?')} req/h (cache={c.get('chamadas_economizadas_cache', 0)})"
        if m == "outages":
            return f"{dados.get('total_pons_outage', 0)} PON(s) em queda ativa no SmartOLT"
        if m == "olt":
            t = dados.get("totais_pon") or {}
            return f"{(dados.get('olt') or {}).get('name', '?')}: {t.get('online_onus', 0)}/{t.get('total_onus', 0)} ONUs online"
        if m == "nao_configuradas":
            return f"{dados.get('total', 0)} ONU(s) aguardando autorização"
        if m in {"sinal_baixo", "offline"}:
            return f"{len(dados.get('onus') or [])} de {dados.get('total_items', 0)} ONUs ({m})"
        out = dados.get("outages") or {}
        return f"{dados.get('total_olts', 0)} OLTs · {out.get('total_pons_outage', 0)} PON(s) em queda ativa"
    if nome == "smartolt_onu":
        m = dados.get("modo")
        if m == "buscar":
            return f"{len(dados.get('onus') or [])} ONU(s) localizada(s) no SmartOLT"
        if m == "historico":
            pct = (dados.get("summary") or {}).get("online_percent")
            return f"Histórico {dados.get('external_id', '?')}: {pct}% online"
        if m == "tempo_real":
            st = (dados.get("status_ao_vivo") or {}).get("onu_status")
            sig = (dados.get("sinal_ao_vivo") or {}).get("onu_signal_1310")
            return f"Ao vivo {dados.get('external_id', '?')}: {st} ({sig or '-'})"
        if m == "mac":
            return f"{len(dados.get('matches') or [])} correspondência(s) para MAC {dados.get('mac_address', '?')}"
        return f"Detalhes da ONU {dados.get('external_id', '?')}"
    if nome == "noc_diagnosticar_cliente":
        fontes = "+".join(dados.get("fontes_consultadas") or []) or "nenhuma"
        st_ixc = (dados.get("ixc") or {}).get("status_operacional") or "?"
        st_so = (dados.get("smartolt") or {}).get("status")
        extra_so = f" / SO:{st_so}" if st_so else ""
        return f"[{fontes}] {st_ixc}{extra_so} — {dados.get('termo', '?')}"
    if nome == "noc_saude_e_logs":
        return f"{len(dados.get('envios_recentes') or [])} lotes recentes do webhook"
    return "Consulta concluída"
