"""Rótulos SSE e declarações JSON Schema das ferramentas somente leitura (Gemini Interactions API)."""
from __future__ import annotations

from typing import Any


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
    "noc_consultar_topologia": "Consultando base topológica VIAMS/FibraPlus",
}


TOOLS_DECLARATIONS: list[dict[str, Any]] = [
    {
        "type": "function",
        "name": "zabbix_problemas_ativos",
        "description": "Lista problemas abertos no Zabbix por host, cidade/hostgroup, protocolo, escopo ou severidade.",
        "parameters": {
            "type": "object",
            "properties": {
                "termos": {"type": "array", "items": {"type": "string"}, "description": "Cidade/hostgroup, sigla, host, protocolo ou tag."},
                "qualquer_termo": {"type": "boolean", "description": "true=OU (várias cidades/hosts); padrão false (E)."},
                "excluir": {"type": "array", "items": {"type": "string"}, "description": "Termos a excluir."},
                "escopo": {"type": "string", "enum": ["infra", "clientes", "todos"], "description": "Padrão 'infra' (em 'todos' ordena cronologicamente do mais recente)."},
                "ordenar": {"type": "string", "enum": ["horario", "severidade"], "description": "Opcional: 'horario' (mais recente primeiro) ou 'severidade'."},
                "severidade_min": {"type": "integer", "description": "0..5 (padrão 2=Warning)."},
                "limite": {"type": "integer", "description": "Máx grupos (padrão 60, máx 150)."},
            },
        },
    },
    {
        "type": "function",
        "name": "zabbix_historico_eventos",
        "description": "Histórico de problemas/resoluções e flapping no Zabbix em uma janela de tempo.",
        "parameters": {
            "type": "object",
            "properties": {
                "horas": {"type": "number", "description": "Últimas N horas (padrão 2, máx 168); ignorado com desde/ate."},
                "desde": {"type": "string", "description": "Início UTC-4 (ex.: '2026-11-18 05:30')."},
                "ate": {"type": "string", "description": "Fim UTC-4 (padrão: agora)."},
                "termos": {"type": "array", "items": {"type": "string"}, "description": "Filtros de inclusão."},
                "qualquer_termo": {"type": "boolean", "description": "true=OU; padrão false (E)."},
                "excluir": {"type": "array", "items": {"type": "string"}, "description": "Filtros de exclusão."},
                "escopo": {"type": "string", "enum": ["infra", "clientes", "todos"], "description": "Padrão 'infra'."},
                "severidade_min": {"type": "integer", "description": "0..5 (padrão 2)."},
                "limite": {"type": "integer", "description": "Máx grupos (padrão 60, máx 150)."},
            },
        },
    },
    {
        "type": "function",
        "name": "zabbix_buscar_hosts",
        "description": "Busca hosts Zabbix sem acento em nome, IP e hostgroups (cidades/POPs).",
        "parameters": {
            "type": "object",
            "properties": {
                "busca": {"type": "string", "description": "Trecho de nome, cidade, sigla ou IP."},
                "buscas": {"type": "array", "items": {"type": "string"}, "description": "Lista OU de cidades/hosts em 1 chamada."},
                "limite": {"type": "integer", "description": "Padrão 50, máx 200."},
            },
        },
    },
    {
        "type": "function",
        "name": "zabbix_metricas_host",
        "description": "Lê valores atuais (item.get) de 1 ou vários hosts (tráfego, %, erros, descartes, status, RX/TX, CPU, temp, uptime). Use 'consultas' para lote com filtros distintos.",
        "parameters": {
            "type": "object",
            "properties": {
                "host": {"type": "string", "description": "Nome ou hostid."},
                "hosts": {"type": "array", "items": {"type": "string"}, "description": "Até 8 hosts com mesmos filtros."},
                "consultas": {
                    "type": "array",
                    "description": "Lote paralelo de até 8 hosts com filtros individuais.",
                    "items": {
                        "type": "object",
                        "properties": {
                            "host": {"type": "string"},
                            "filtros": {"type": "array", "items": {"type": "string"}},
                            "filtro_chave": {"type": "string"},
                        },
                        "required": ["host"],
                    },
                },
                "filtros": {"type": "array", "items": {"type": "string"}, "description": "Trechos OU do nome do item."},
                "filtro_chave": {"type": "string", "description": "Filtro parcial em key_ (ex.: 'onu.rx')."},
                "limite": {"type": "integer", "description": "Por host (padrão 80 único / 35 lote, máx 180)."},
            },
        },
    },
    {
        "type": "function",
        "name": "zabbix_historico_metrica",
        "description": "Série temporal (history/trend.get) de métricas de um host (mín, máx, média e pontos).",
        "parameters": {
            "type": "object",
            "properties": {
                "host": {"type": "string", "description": "Nome ou hostid."},
                "filtros_metrica": {"type": "array", "items": {"type": "string"}, "description": "Trechos dos itens."},
                "horas": {"type": "number", "description": "Últimas N horas (padrão 3)."},
                "desde": {"type": "string", "description": "Início UTC-4."},
                "ate": {"type": "string", "description": "Fim UTC-4."},
                "max_itens": {"type": "integer", "description": "Padrão 8, máx 15."},
            },
            "required": ["host", "filtros_metrica"],
        },
    },
    {
        "type": "function",
        "name": "zabbix_resumo_olt_pon",
        "description": "Saúde PON a PON de OLT no Zabbix (provisionadas, online, LOSS -80, DyingGasp -90, offline e triggers).",
        "parameters": {
            "type": "object",
            "properties": {
                "host_olt": {"type": "string", "description": "Nome ou hostid da OLT."},
            },
            "required": ["host_olt"],
        },
    },
    {
        "type": "function",
        "name": "ixc_diagnosticar_cliente",
        "description": "Diagnóstico IXC (LGPD): Radius, fibra, contrato/bloqueio e O.S. abertas. Aceita login/serial parcial.",
        "parameters": {
            "type": "object",
            "properties": {
                "termo": {"type": "string", "description": "Login, MAC, serial (completo ou trecho, ex.: '71BF'), IP ou '#id'."},
            },
            "required": ["termo"],
        },
    },
    {
        "type": "function",
        "name": "ixc_historico_radius",
        "description": "Histórico radacct no IXC (quedas, acctterminatecause, NAS, IP).",
        "parameters": {
            "type": "object",
            "properties": {
                "username": {"type": "string", "description": "Login PPPoE exato."},
                "ip": {"type": "string", "description": "IPv4 exato ou prefixo."},
                "prefixo_ip": {"type": "boolean", "description": "true para busca por prefixo (operador L)."},
                "mac": {"type": "string", "description": "MAC callingstationid."},
                "limite": {"type": "integer", "description": "Padrão 20, máx 50."},
            },
        },
    },
    {
        "type": "function",
        "name": "ixc_clientes_fibra",
        "description": "ONUs/fibra no IXC (radpop_radio_cliente_fibra) por PON, bairro, transmissor ou serial/MAC.",
        "parameters": {
            "type": "object",
            "properties": {
                "ponid": {"type": "string", "description": "Ex.: '1/8/13'."},
                "bairro": {"type": "string", "description": "Busca parcial."},
                "id_transmissor": {"type": "string", "description": "ID da OLT no IXC."},
                "serial_ou_mac": {"type": "string", "description": "Serial/MAC."},
                "limite": {"type": "integer", "description": "Padrão 30, máx 80."},
            },
        },
    },
    {
        "type": "function",
        "name": "ixc_chamados_recentes",
        "description": "O.S. recentes no IXC (LGPD) por status (A, EN, AG, EX, F) ou trecho no título.",
        "parameters": {
            "type": "object",
            "properties": {
                "status": {"type": "string"},
                "termo_titulo": {"type": "string"},
                "limite": {"type": "integer", "description": "Padrão 20, máx 40."},
            },
        },
    },
    {
        "type": "function",
        "name": "ravicor_consultar",
        "description": "Busca dispositivos, concentradoras ou OLTs no Ravicor por nome, IP ou grupo.",
        "parameters": {
            "type": "object",
            "properties": {
                "busca": {"type": "string", "description": "Nome, sigla ou IP (vazio=resumo)."},
                "limite": {"type": "integer", "description": "Padrão 25, máx 50."},
            },
        },
    },
    {
        "type": "function",
        "name": "ravicor_olts",
        "description": "OLTs/ONTs no Ravicor v7.2: incidentes PON, OLTs fora, resumo por OLT, ONTs down, sinal baixo e busca.",
        "parameters": {
            "type": "object",
            "properties": {
                "modo": {"type": "string", "enum": ["resumo", "olt", "onts_down", "sinal_baixo", "buscar_ont"]},
                "olt": {"type": "string", "description": "Nome, trecho ou ID (sem acento)."},
                "serial": {"type": "string", "description": "SN para buscar_ont (exige olt no Ravicor)."},
                "mac": {"type": "string"},
                "slot": {"type": "string"},
                "pon": {"type": "string"},
                "causa": {"type": "string", "description": "Ex.: power_off, break, los."},
                "threshold": {"type": "number", "description": "Limiar RX dBm (ex.: -27)."},
                "limite": {"type": "integer", "description": "Padrão 25, máx 80."},
            },
        },
    },
    {
        "type": "function",
        "name": "ravicor_flow",
        "description": "Flow & Anti-DDoS Ravicor (seletivo sob demanda): Gbps, anomalias, eventos DDoS, detalhe_evento, mitigações, ao vivo, top ASNs, BGP, exporters e saúde do coletor.",
        "parameters": {
            "type": "object",
            "properties": {
                "modo": {"type": "string", "enum": ["resumo", "anomalias", "eventos", "detalhe_evento", "ao_vivo", "top", "bgp", "exporters", "saude"]},
                "somente_ativos": {"type": "boolean", "description": "Padrão true em anomalias."},
                "event_id": {"type": "integer", "description": "ID do evento para modo='detalhe_evento'."},
                "termo": {"type": "string", "description": "Exporter, interface, vetor, ASN ou IP."},
                "limite": {"type": "integer", "description": "Padrão 20, máx 60."},
            },
        },
    },
    {
        "type": "function",
        "name": "ravicor_concentradoras",
        "description": "BRAS/PPPoE no Ravicor: estatísticas, usuário (ping/jitter/packet_loss/histórico e tráfego opcional) e offline.",
        "parameters": {
            "type": "object",
            "properties": {
                "modo": {"type": "string", "enum": ["resumo", "usuario", "offline"]},
                "username": {"type": "string", "description": "Login PPPoE para modo='usuario'."},
                "concentradora": {"type": "string", "description": "Nome parcial ou ID."},
                "incluir_trafego": {"type": "boolean", "description": "Em usuario, busca tráfego atual sob demanda (padrão false)."},
                "termo": {"type": "string", "description": "Filtro em offline (user/IP/VLAN)."},
                "limite": {"type": "integer", "description": "Padrão 25, máx 60."},
            },
        },
    },
    {
        "type": "function",
        "name": "ravicor_infra_servicos",
        "description": "Ravicor (seletivo sob demanda): sites_externos (YouTube/Google/WhatsApp/Instagram/Facebook/UOL, rotas VIVO/PTT SP4/ALT/CDN e DNS 1.1.1.1/8.8.8.8 + Downdetector), historico_sensor (latência/jitter/perda), alertas, dispositivo, topologia, ipdocs_rbl, dns e servicos.",
        "parameters": {
            "type": "object",
            "properties": {
                "modo": {"type": "string", "enum": ["sites_externos", "historico_sensor", "alertas", "dispositivo", "topologia", "ipdocs_rbl", "dns", "servicos"]},
                "termo": {"type": "string", "description": "Site/serviço/rota (ex.: YOUTUBE, WHATSAPP, VIVO), domínio ou dispositivo."},
                "categoria": {"type": "string", "description": "Categoria no catálogo Downdetector em modo='servicos' (ex.: bancos, streaming)."},
                "sensor_id": {"type": "integer", "description": "ID do sensor para modo='historico_sensor'."},
                "horas": {"type": "integer", "description": "Janela em horas para historico_sensor (padrão 4, máx 24)."},
                "data_inicio": {"type": "string", "description": "YYYY-MM-DD opcional em historico_sensor."},
                "data_fim": {"type": "string", "description": "YYYY-MM-DD opcional em historico_sensor."},
                "ip": {"type": "string", "description": "IP público para ipdocs_rbl."},
                "somente_rbl": {"type": "boolean", "description": "Padrão true em ipdocs_rbl."},
                "device_id": {"type": "integer"},
                "limite": {"type": "integer", "description": "Padrão 25, máx 60."},
            },
        },
    },
    {
        "type": "function",
        "name": "smartolt_olts",
        "description": "SmartOLT OLTs (somente leitura, com cache): quedas PON (los/partial_los/power/offline + CTOs), uptime/temp/tensão/bateria, detalhes de 1 OLT, listas paginadas (sinal_baixo/offline), não configuradas e cota (0 HTTP).",
        "parameters": {
            "type": "object",
            "properties": {
                "modo": {"type": "string", "enum": ["resumo", "outages", "olt", "sinal_baixo", "offline", "nao_configuradas", "cota"]},
                "olt": {"type": "string", "description": "Nome amigável SmartOLT (ex.: 'Terenos', 'RRP - Central'), hostname Zabbix, IP ou ID."},
                "ip": {"type": "string", "description": "IP da OLT para match exato."},
                "pon": {"type": "string", "description": "Filtro PON/GPON (ex.: '1/4', '1/2/4', 'gpon 2/4', 'slot 2')."},
                "pon_type": {"type": "string", "enum": ["GPON", "EPON", "XG-PON", "XGS-PON"], "description": "Filtra portas/ONUs por tecnologia PON."},
                "board": {"type": "string"},
                "port": {"type": "string"},
                "zona": {"type": "string"},
                "odb": {"type": "string", "description": "CTO/splitter."},
                "nivel": {"type": "string", "enum": ["critical", "warning", "very_good"], "description": "Para sinal_baixo (padrão critical)."},
                "causa": {"type": "string", "description": "Para offline: los,pwrfail,offline."},
                "incluir_placas": {"type": "boolean", "description": "Em olt (padrão false)."},
                "incluir_uplinks": {"type": "boolean", "description": "Em olt (padrão true)."},
                "somente_com_problema": {"type": "boolean", "description": "Em olt (padrão false)."},
                "pagina": {"type": "integer", "description": "Padrão 1."},
                "limite": {"type": "integer", "description": "Padrão 25, máx 60."},
            },
        },
    },
    {
        "type": "function",
        "name": "smartolt_onu",
        "description": "SmartOLT ONU (LGPD): buscar (paginado; aceita trecho SN início/meio/fim ex. '71BF', nome, external_id, CTO), detalhes, historico (banco, até 365d), tempo_real (APENAS 1 ONU sob demanda, NUNCA em loop) e mac (exige olt).",
        "parameters": {
            "type": "object",
            "properties": {
                "modo": {"type": "string", "enum": ["buscar", "detalhes", "historico", "tempo_real", "mac"]},
                "termo": {"type": "string", "description": "Termo livre (testa sn/name/external_id/odb; limpa prefixo 'GPON SN final')."},
                "external_id": {"type": "string"},
                "sn": {"type": "string"},
                "nome": {"type": "string"},
                "mac": {"type": "string", "description": "12 hex; exige olt."},
                "olt": {"type": "string", "description": "Nome SmartOLT ou ID (obrigatório em mac)."},
                "pon": {"type": "string", "description": "Filtro PON/GPON (ex.: '1/4', '1/2/4', 'gpon 2/4')."},
                "pon_type": {"type": "string", "enum": ["GPON", "EPON", "XG-PON", "XGS-PON"]},
                "board": {"type": "string"},
                "port": {"type": "string"},
                "zona": {"type": "string"},
                "odb": {"type": "string"},
                "vlan": {"type": "string"},
                "data_inicio": {"type": "string", "description": "YYYY-MM-DD (vazio=24h)."},
                "data_fim": {"type": "string", "description": "YYYY-MM-DD (junto com data_inicio)."},
                "incluir_completo": {"type": "boolean", "description": "Em tempo_real, traz CLI sanitizada."},
                "limite": {"type": "integer", "description": "Padrão 20, máx 50."},
            },
        },
    },
    {
        "type": "function",
        "name": "noc_diagnosticar_cliente",
        "description": "Diagnóstico UNIFICADO em 1 chamada: IXC + SmartOLT (ONU, sinal, CTO, outage PON, histórico 24h) + opcional Ravicor BRAS. Preferir sempre para consultar um cliente.",
        "parameters": {
            "type": "object",
            "properties": {
                "termo": {"type": "string", "description": "Login/SN parcial ou completo (ex.: '71BF'), IP, MAC, '#id' ou CTO."},
                "incluir_historico_onu": {"type": "boolean", "description": "Padrão true."},
                "incluir_bras": {"type": "boolean", "description": "Padrão false; true para ping/jitter/perda."},
            },
            "required": ["termo"],
        },
    },
    {
        "type": "function",
        "name": "noc_saude_e_logs",
        "description": "Logs recentes do webhook e saúde das APIs Zabbix/IXC/Ravicor (SmartOLT só exibe config/cota, sem heartbeat).",
        "parameters": {
            "type": "object",
            "properties": {
                "ultimos_envios": {"type": "integer", "description": "Padrão 10, máx 30."},
                "testar_apis": {"type": "boolean"},
            },
        },
    },
    {
        "type": "function",
        "name": "noc_consultar_topologia",
        "description": "Consulta local (0 chamadas externas) à base topológica VIAMS/FibraPlus (ASN 61622): equipamento (OSPF/aliases/router-id), uplinks (capacidades BGP/grupos C01..C31/C06-SP4/TR-*), pppoe (PE/porta/S-VLAN/C-VLAN/PW/BNGs), servicos (RUI/A10/Proxmox/Zabbix/Casa) e regra (R01–R15).",
        "parameters": {
            "type": "object",
            "properties": {
                "modo": {"type": "string", "enum": ["equipamento", "uplinks", "pppoe", "servicos", "regra", "resumo"]},
                "termo": {"type": "string", "description": "Hostname, alias, IP, VLAN/PW, operadora/grupo (ex.: C06-SP4), cidade ou código R01–R15."},
            },
        },
    },
]

