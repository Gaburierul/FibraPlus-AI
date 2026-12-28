from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import MagicMock, patch

from clients.telegram import TelegramClient, _remover_tags_html
from noc.alert_store import AlertStore
from noc.analyzer import AnaliseNOC, HipoteseGrupo, _sanitizar, _validar_resposta_ia, analisar
from noc.correlator import correlacionar
from noc.enrich import diagnosticar_ocorrencia_deterministico, enriquecer_lote_com_topologia_e_alcance
from noc.parser import PROBLEMA, RESOLVIDO, Alerta
from noc.telegram_format import formatar_mensagem_html
from noc.topologia import BaseTopologica, analisar_ocorrencia_topologia
from noc.zabbix_event import payload_para_alerta
from scripts.poller_zabbix import evento_para_payload


def _base_topologica_teste() -> BaseTopologica:
    return BaseTopologica(
        disponivel=True,
        equipamentos=[
            {"ip": "192.0.2.10", "nome": "CPE-COREA-HUAWEI-PE01", "papel": "PE"},
            {"ip": "192.0.2.20", "nome": "DC1-POP-HUAWEI-PE01", "papel": "PE"},
            {"ip": "192.0.2.30", "nome": "POPB-HUB-HUAWEI-PE01", "papel": "PE"},
            {"ip": "192.0.2.40", "nome": "POPC-REG-HUAWEI-PE01", "papel": "PE"},
            {"ip": "192.0.2.50", "nome": "CPE-COREA-HUAWEI-EDGE01", "papel": "EDGE"},
        ],
        aliases={"corea-pe01": "CPE-COREA-HUAWEI-PE01"},
        ospf_links=[
            # Direto 1: Operadora Alpha (Eth-Trunk7 <-> Eth-Trunk1)
            {
                "origem": "CPE-COREA-HUAWEI-PE01",
                "interface": "Eth-Trunk7",
                "vizinho": "DC1-POP-HUAWEI-PE01",
                "custo": "10",
                "descricao": "OP-ALPHA 50G",
            },
            {
                "origem": "DC1-POP-HUAWEI-PE01",
                "interface": "Eth-Trunk1",
                "vizinho": "CPE-COREA-HUAWEI-PE01",
                "custo": "10",
                "descricao": "OP-ALPHA 50G",
            },
            # Direto 2: Operadora Beta (Vlanif672 <-> Vlanif672)
            {
                "origem": "CPE-COREA-HUAWEI-PE01",
                "interface": "Vlanif672",
                "vizinho": "DC1-POP-HUAWEI-PE01",
                "custo": "20",
                "descricao": "OP-BETA 50G",
            },
            {
                "origem": "DC1-POP-HUAWEI-PE01",
                "interface": "Vlanif672",
                "vizinho": "CPE-COREA-HUAWEI-PE01",
                "custo": "20",
                "descricao": "OP-BETA 50G",
            },
            # Direto 3: Operadora Gamma (Vlanif812)
            {
                "origem": "CPE-COREA-HUAWEI-PE01",
                "interface": "Vlanif812",
                "vizinho": "DC1-POP-HUAWEI-PE01",
                "custo": "30",
                "descricao": "OP-GAMMA 40G",
            },
            # Indireto 1: via POPB-HUB-HUAWEI-PE01
            {
                "origem": "CPE-COREA-HUAWEI-PE01",
                "interface": "Vlanif826",
                "vizinho": "POPB-HUB-HUAWEI-PE01",
                "custo": "20",
                "descricao": "OP-GAMMA",
            },
            {
                "origem": "POPB-HUB-HUAWEI-PE01",
                "interface": "Vlanif827",
                "vizinho": "DC1-POP-HUAWEI-PE01",
                "custo": "20",
                "descricao": "OP-GAMMA",
            },
            # Indireto 2: via POPC-REG -> POPB-HUB (compartilha POPB-HUB -> SPOF!)
            {
                "origem": "CPE-COREA-HUAWEI-PE01",
                "interface": "Vlanif900",
                "vizinho": "POPC-REG-HUAWEI-PE01",
                "custo": "20",
                "descricao": "OP-DELTA",
            },
            {
                "origem": "POPC-REG-HUAWEI-PE01",
                "interface": "Vlanif901",
                "vizinho": "POPB-HUB-HUAWEI-PE01",
                "custo": "20",
                "descricao": "OP-DELTA",
            },
        ],
        links_sem_lldp=[
            {
                "ponta_a": "CPE-COREA-HUAWEI-PE01 Vlanif672",
                "portador_a": "Eth-Trunk16",
                "ponta_b": "DC1-POP-HUAWEI-PE01 Vlanif672",
                "portador_b": "Eth-Trunk2",
            },
            {
                "ponta_a": "DC1-POP-HUAWEI-PE01 Eth-Trunk1",
                "portador_a": "Eth-Trunk1",
                "ponta_b": "CPE-COREA-HUAWEI-PE01 Eth-Trunk7",
                "portador_b": "Eth-Trunk7",
            },
        ],
        bgp_peers=[
            {
                "edge": "CPE-COREA-HUAWEI-EDGE01",
                "peer": "198.51.100.1",
                "asn": "64500",
                "descricao": "OPERADORA-TESTE",
                "interface": "Eth-Trunk10.500",
                "grupo": "CAP-01",
                "estado": "Idle(Admin)",
            }
        ],
        capacidades=[
            {"id": "CAP-01", "operadora": "OP-BETA", "gbps": "50"},
            {"id": "CAP-02", "operadora": "OP-ALPHA", "gbps": "50"},
            {"id": "CAP-03", "operadora": "OP-GAMMA", "gbps": "40"},
            {"id": "CAP-IX2", "categoria": "IX", "operadora": "IX-DEMO", "escopo": "DC2", "gbps": "100", "entrega": "VLANs 4034, 4035"},
        ],
        pppoe_olts=[
            {
                "referencia": "OLT-COREA-CENTRO-01",
                "pe_ip": "192.0.2.10",
                "vlan_transporte": "672",
                "svlan": "3000",
                "porta": "Vlanif672",
            }
        ],
    )


def test_poller_trigger_id_propaga_para_alerta_ocorrencia_e_link_zabbix(monkeypatch):
    monkeypatch.setenv("ZABBIX_URL", "https://zabbix.exemplo.local/api_jsonrpc.php")
    ev = {
        "eventid": "1395216",
        "objectid": "75968",
        "value": "1",
        "name": "Interface Vlanif672(DC1-OP-BETA): High bandwidth usage (>= 90%)",
        "severity": "4",
        "clock": str(int(datetime(2026, 12, 21, 13, 52, 0).timestamp())),
        "hosts": [{"name": "CPE-COREA-HUAWEI-PE01", "ip": "192.0.2.10"}],
        "tags": [{"tag": "backbone", "value": "1"}],
    }
    payload = evento_para_payload(ev)
    assert payload["event_id"] == "1395216"
    assert payload["trigger_id"] == "75968"

    alerta = payload_para_alerta(payload)
    assert alerta.event_id == "1395216"
    assert alerta.trigger_id == "75968"

    corr = correlacionar([alerta])
    assert corr.ocorrencias[0].event_id == "1395216"
    assert corr.ocorrencias[0].trigger_id == "75968"

    html_msg = formatar_mensagem_html(corr)
    assert 'href="https://zabbix.exemplo.local/tr_events.php?triggerid=75968&amp;eventid=1395216"' in html_msg
    assert "Abrir evento no Zabbix" in html_msg


def test_telegram_client_desativa_preview_de_links_e_preserva_url_no_fallback():
    resp = MagicMock()
    resp.ok = True
    resp.status_code = 200
    resp.headers = {}
    resp.json.return_value = {"ok": True, "result": {"message_id": 123}}

    with TelegramClient(token="123:FAKE_TOKEN", timeout=5) as cli:
        cli._session.post = MagicMock(return_value=resp)
        cli.enviar_texto("-1001", '<a href="https://zabbix.local/tr_events.php?triggerid=1&amp;eventid=2">Abrir</a>', parse_mode="HTML")
        enviado = cli._session.post.call_args.kwargs["json"]
        assert enviado["disable_web_page_preview"] is True
        assert enviado["link_preview_options"] == {"is_disabled": True}

    limpo = _remover_tags_html('<b>Alerta</b> 🔗 <a href="https://zabbix.local/tr_events.php?triggerid=1&amp;eventid=2">Abrir</a>')
    assert "https://zabbix.local/tr_events.php?triggerid=1&eventid=2" in limpo
    assert "<a " not in limpo


def test_topologia_analisar_ocorrencia_rota_n1_spof_portador_bgp_e_pppoe():
    base = _base_topologica_teste()

    # 1) Vlanif672 em COREA-PE01 -> rota OP-BETA 50 Gbps, 4 alternativas, SPOF POPB-HUB, portador Eth-Trunk16, OLT dependente
    ctx_vlan = analisar_ocorrencia_topologia(
        "CPE-COREA-HUAWEI-PE01",
        "Interface Vlanif672(DC1-OP-BETA): High bandwidth usage (>= 90%)",
        base=base,
    )
    rota = ctx_vlan["rota_afetada"]
    assert rota["ponta_a_curto"] == "COREA-PE01"
    assert rota["ponta_b_curto"] == "DC1-POP-PE01"
    assert rota["operadora"] == "OP-BETA"
    assert rota["capacidade_gbps"] == "50"
    assert rota["interface_a"] == "Vlanif672"
    assert rota["interface_b"] == "Vlanif672"
    assert ctx_vlan["portador"] == "Eth-Trunk16"
    assert ctx_vlan["olts_pppoe_dependentes"] == ["OLT-COREA-CENTRO-01"]

    cont = ctx_vlan["contingencia_ospf"]
    assert cont["total_alternativas"] == 4
    assert cont["restam_se_outra_cair"] == 3
    assert "POPB-HUB-PE01" in cont["nos_compartilhados"]

    # 2) Eth-Trunk1 em DC1-POP -> NÃO duplica portador="Eth-Trunk1" quando a interface já é Eth-Trunk1
    ctx_trunk = analisar_ocorrencia_topologia(
        "DC1-POP-HUAWEI-PE01",
        "OSPF: Vizinho 203.0.113.58 em Eth-Trunk1 reiniciou a adjacencia",
        base=base,
    )
    assert ctx_trunk["rota_afetada"]["interface_b"] == "Eth-Trunk7"
    assert "portador" not in ctx_trunk

    # 3) Sessão BGP Idle(Admin)
    ctx_bgp = analisar_ocorrencia_topologia(
        "CPE-COREA-HUAWEI-EDGE01",
        "BGP peer 198.51.100.1 fora de ESTABLISHED",
        categoria="BGP",
        base=base,
    )
    assert ctx_bgp["grupo_bgp"]["idle_admin"] is True
    assert ctx_bgp["grupo_bgp"]["operadora"] == "OP-BETA"

    # 4) Circuito de capacidade por VLAN (ex.: Vlanif4035 -> CAP-IX2 IX-DEMO 100 Gbps)
    ctx_ix = analisar_ocorrencia_topologia(
        "POPB-HUB-HUAWEI-PE01",
        "Interface Vlanif4035(IX-DEMO-IPV6): High bandwidth usage (>= 90%)",
        base=base,
    )
    assert ctx_ix["circuito_capacidade"]["id"] == "CAP-IX2"
    assert ctx_ix["circuito_capacidade"]["operadora"] == "IX-DEMO"
    assert ctx_ix["circuito_capacidade"]["capacidade_gbps"] == "100"


def test_enriquecer_topologia_alcance_antes_do_alerta_e_mesma_area(tmp_path: Path, monkeypatch):
    monkeypatch.setenv("ZABBIX_URL", "https://zabbix.exemplo.local/api_jsonrpc.php")
    base = _base_topologica_teste()
    store = AlertStore(tmp_path / "alertas.sqlite3")
    t0 = datetime(2026, 12, 21, 13, 45, 0)
    t1 = datetime(2026, 12, 21, 13, 52, 0)

    # Alerta prévio na mesma área (#ALT_0001) + alerta de CLIENTE que NÃO deve vazar na mesma área
    a_prev = Alerta(
        status=PROBLEMA,
        equipamento="CPE-COREA-HUAWEI-PE01",
        ip="192.0.2.10",
        problema="OSPF: Adjacencia com 203.0.113.58 nao estabelecida",
        nivel="Average",
        severidade=3,
        inicio=t0,
        origem="ZABBIX",
    )
    a_cli_prev = Alerta(
        status=PROBLEMA,
        equipamento="CPE-COREA-ZTE-OLT01",
        ip="192.0.2.99",
        problema="Cliente: assinante.sigiloso -> Esta down : -80",
        nivel="Average",
        severidade=3,
        inicio=t0,
        origem="ZABBIX",
    )
    store.vincular_correlacao(correlacionar([a_prev, a_cli_prev], incluir_clientes=True))

    # Alerta novo de saturação (#ALT_0002)
    a_novo = Alerta(
        status=PROBLEMA,
        equipamento="CPE-COREA-HUAWEI-PE01",
        ip="192.0.2.10",
        problema="Interface Vlanif672(DC1-OP-BETA): High bandwidth usage (>= 90%)",
        nivel="High",
        severidade=4,
        inicio=t1,
        tags={"backbone": "1"},
        origem="ZABBIX",
        event_id="1395216",
        trigger_id="75968",
    )
    corr = correlacionar([a_novo])
    store.vincular_correlacao(corr)

    # Fake ZabbixClient: COREA online depois do alerta, DC1-POP online ANTES do alerta; inclui icmppingloss que deve ser ignorado
    fake_zbx = MagicMock()

    def _fake_call(method: str, params: dict):
        if method == "host.get":
            return [
                {"hostid": "10", "host": "CPE-COREA-HUAWEI-PE01", "name": "CPE-COREA-HUAWEI-PE01"},
                {"hostid": "20", "host": "DC1-POP-HUAWEI-PE01", "name": "DC1-POP-HUAWEI-PE01"},
            ]
        if method == "item.get":
            return [
                {"hostid": "10", "key_": "icmppingloss", "lastvalue": "0", "lastclock": str(int((t1 + timedelta(seconds=20)).timestamp()))},
                {"hostid": "10", "key_": "icmpping", "lastvalue": "1", "lastclock": str(int((t1 + timedelta(seconds=10)).timestamp()))},
                {"hostid": "20", "key_": "icmpping", "lastvalue": "1", "lastclock": str(int((t1 - timedelta(seconds=30)).timestamp()))},
            ]
        return []

    fake_zbx._call.side_effect = _fake_call
    enriquecer_lote_com_topologia_e_alcance(
        corr,
        alert_store=store,
        zabbix_client=fake_zbx,
        consultar_alcance=True,
        base_topologia=base,
    )

    oc = corr.ocorrencias[0]
    assert oc.contexto_topologico["rota_afetada"]["operadora"] == "OP-BETA"
    assert oc.diagnostico_deterministico["motivo_suspeito"]
    assert len(corr.ja_ativos_mesma_area) == 1
    assert corr.ja_ativos_mesma_area[0]["codigo"] == "ALT_0001"
    pontas = {p["host_curto"]: p for p in oc.alcance["pontas"]}
    assert pontas["COREA-PE01"]["online"] is True
    assert pontas["COREA-PE01"]["antes_do_alerta"] is False
    assert pontas["DC1-POP-PE01"]["online"] is True
    assert pontas["DC1-POP-PE01"]["antes_do_alerta"] is True

    html_msg = formatar_mensagem_html(corr)
    assert "<b>Rota:</b> <code>COREA-PE01 × DC1-POP-PE01</code>" in html_msg
    assert "<b>Alternativas OSPF (4):</b>" in html_msg
    assert "compartilham <code>POPB-HUB-PE01</code>" in html_msg
    assert "(<i>antes do alerta</i>)" in html_msg
    assert "Já ativo antes na mesma área" in html_msg
    assert "#ALT_0001" in html_msg
    assert "assinante.sigiloso" not in html_msg
    assert "Abrir evento no Zabbix" in html_msg

    # Normalização usa título "Ainda ativo na mesma área"
    a_res = Alerta(
        status=RESOLVIDO,
        equipamento="DC1-POP-HUAWEI-PE01",
        ip="192.0.2.20",
        problema="OSPF: Vizinho 203.0.113.58 em Eth-Trunk1 reiniciou a adjacencia",
        inicio=t1,
        fim=t1 + timedelta(minutes=10),
        duracao="10m 0s",
        origem="ZABBIX",
    )
    corr_res = correlacionar([a_res])
    enriquecer_lote_com_topologia_e_alcance(corr_res, alert_store=store, consultar_alcance=False, base_topologia=base)
    assert diagnosticar_ocorrencia_deterministico(corr_res.ocorrencias[0]) == {}
    html_res = formatar_mensagem_html(corr_res)
    assert "Ainda ativo na mesma área" in html_res
    assert "<b>Rota:</b> <code>DC1-POP-PE01 × COREA-PE01</code>" in html_res


def test_antialucinacao_permite_evidencias_enriquecidas_e_bloqueia_entidades_e_causas_inventadas():
    t0 = datetime(2026, 12, 21, 14, 0, 0)
    a = Alerta(
        status=PROBLEMA,
        equipamento="CPE-COREA-HUAWEI-PE01",
        ip="192.0.2.10",
        problema="Interface Vlanif672(DC1-OP-BETA): High outbound discard rate (> 2 eps sustentado)",
        nivel="Average",
        severidade=3,
        inicio=t0,
        tags={"backbone": "2"},
        origem="ZABBIX",
    )
    corr = correlacionar([a])
    corr.ocorrencias[0].codigo_alerta = "ALT_0010"
    corr.ocorrencias[0].contexto_topologico = {
        "equipamento_canonico": "CPE-COREA-HUAWEI-PE01",
        "rota_afetada": {
            "ponta_a": "CPE-COREA-HUAWEI-PE01",
            "ponta_b": "DC1-POP-HUAWEI-PE01",
            "ponta_a_curto": "COREA-PE01",
            "ponta_b_curto": "DC1-POP-PE01",
            "interface_a": "Vlanif672",
            "interface_b": "Vlanif672",
            "operadora": "OP-BETA",
        },
    }
    corr.ja_ativos_mesma_area = [
        {"codigo": "ALT_0009", "equipamento": "CPE-COREA-HUAWEI-PE01", "problema": "OSPF adjacencia down", "site": "CPE-COREA"}
    ]

    # 1) Evidências enriquecidas válidas (tag + rota + alerta da mesma área) NÃO geram descarte
    an_ok = AnaliseNOC(
        causa_raiz_provavel="Pressão na fila de saída da Vlanif672 entre COREA-PE01 e DC1-POP-PE01 associada ao #ALT_0009.",
        confianca="media",
        evidencias=["backbone=2", "Vlanif672", "DC1-POP-PE01", "#ALT_0009"],
        dados_faltantes=["Contador de fila QoS"],
    )
    avisos_ok = _sanitizar(an_ok, corr)
    assert avisos_ok == []
    assert an_ok.causa_raiz_provavel != ""
    assert len(an_ok.evidencias) == 4

    # 2) IP inventado -> bloqueado!
    an_ip = AnaliseNOC(
        causa_raiz_provavel="Falha causada pelo vizinho 198.51.100.99 na Vlanif672.",
        confianca="alta",
        evidencias=["CPE-COREA-HUAWEI-PE01"],
        dados_faltantes=[],
    )
    avisos_ip = _sanitizar(an_ip, corr)
    assert an_ip.causa_raiz_provavel == ""
    assert any("anti-alucinação" in av and "198.51.100.99" in av for av in avisos_ip)

    # 3) Interface inventada -> bloqueado!
    an_if = AnaliseNOC(
        causa_raiz_provavel="Saturação reflexo da queda da interface Vlanif999.",
        confianca="alta",
        evidencias=["CPE-COREA-HUAWEI-PE01"],
        dados_faltantes=[],
    )
    avisos_if = _sanitizar(an_if, corr)
    assert an_if.causa_raiz_provavel == ""
    assert any("Vlanif999" in av for av in avisos_if)

    # 4) Equipamento inventado -> bloqueado!
    an_host = AnaliseNOC(
        causa_raiz_provavel="Evento originado no roteador FAKE-CORE-HUAWEI-PE99.",
        confianca="alta",
        evidencias=["CPE-COREA-HUAWEI-PE01"],
        dados_faltantes=[],
    )
    avisos_host = _sanitizar(an_host, corr)
    assert an_host.causa_raiz_provavel == ""
    assert any("FAKE-CORE-HUAWEI-PE99" in av for av in avisos_host)

    # 5) Afirmação de rompimento de fibra sem evidência óptica/LOS -> bloqueado!
    an_fibra = AnaliseNOC(
        causa_raiz_provavel="Provável rompimento de fibra na rota OP-BETA.",
        confianca="alta",
        evidencias=["CPE-COREA-HUAWEI-PE01"],
        dados_faltantes=[],
    )
    avisos_fibra = _sanitizar(an_fibra, corr)
    assert an_fibra.causa_raiz_provavel == ""
    assert any("rompimento de fibra" in av for av in avisos_fibra)

    # 6) Afirmação de falta de energia sem DyingGasp/Power fail/bateria -> bloqueado!
    an_pwr = AnaliseNOC(
        causa_raiz_provavel="Descartes causados por falta de energia no POP.",
        confianca="alta",
        evidencias=["CPE-COREA-HUAWEI-PE01"],
        dados_faltantes=[],
    )
    avisos_pwr = _sanitizar(an_pwr, corr)
    assert an_pwr.causa_raiz_provavel == ""
    assert any("falta de energia" in av for av in avisos_pwr)

    # 7) Em lote com SmartOLT Power fail, hipótese de falta de energia É permitida!
    corr_olt = correlacionar([
        Alerta(
            status=PROBLEMA,
            equipamento="POPC-REG-ZTE-OLT01",
            problema="Queda Massiva de ONUs (-50%): gpon_olt-1/2/4",
            inicio=t0,
            origem="ZABBIX",
        )
    ])
    corr_olt.resumo_smartolt = "SmartOLT (POP Sul): PON 2/4 (28/42 offline — energia: 24 energia · 4 LOS)."
    an_olt = AnaliseNOC(
        causa_raiz_provavel="Indício forte de falta de energia na região da PON 2/4 (predomínio de 24 ONUs por energia no SmartOLT).",
        confianca="alta",
        evidencias=["POPC-REG-ZTE-OLT01"],
        dados_faltantes=[],
    )
    avisos_olt = _sanitizar(an_olt, corr_olt)
    assert avisos_olt == []
    assert "falta de energia" in an_olt.causa_raiz_provavel

    # 8) Hipótese de grupo com #ALT inexistente -> descartada individualmente
    an_grp = AnaliseNOC(
        causa_raiz_provavel="Inconclusivo com os dados atuais.",
        confianca="baixa",
        evidencias=["CPE-COREA-HUAWEI-PE01"],
        dados_faltantes=[],
        hipoteses_por_grupo=[
            HipoteseGrupo(
                incidente=1,
                causa_raiz_provavel="Relacionado ao alerta #ALT_9999.",
                confianca="media",
                evidencias=["CPE-COREA-HUAWEI-PE01"],
            )
        ],
    )
    avisos_grp = _sanitizar(an_grp, corr)
    assert an_grp.hipoteses_por_grupo == []
    assert any("#ALT_9999" in av for av in avisos_grp)


def test_validar_resposta_ia_apara_listas_longas_sem_disparar_fallback_nvidia(monkeypatch):
    bruto_excesso = json.dumps(
        {
            "causa_raiz_provavel": "A" * 350,
            "confianca": "media",
            "evidencias": ["E1", "E2", "E3", "E4", "E5", "E6", "E7", "E8"],
            "dados_faltantes": ["D1", "D2", "D3", "D4", "D5", "D6"],
            "hipoteses_por_grupo": [
                {
                    "incidente": 1,
                    "causa_raiz_provavel": "B" * 290,
                    "confianca": "media",
                    "evidencias": ["E1", "E2", "E3", "E4", "E5", "E6"],
                }
            ],
        }
    )
    validada = _validar_resposta_ia(bruto_excesso)
    assert len(validada.causa_raiz_provavel) == 300
    assert len(validada.evidencias) == 6
    assert len(validada.dados_faltantes) == 5
    assert len(validada.hipoteses_por_grupo[0].evidencias) == 4
    assert len(validada.hipoteses_por_grupo[0].causa_raiz_provavel) == 240

    # Confirma que analisar() com NVIDIA retornando 5 evidências no grupo NÃO cai para fallback Gemini
    corr = correlacionar([
        Alerta(
            status=PROBLEMA,
            equipamento="CPE-COREA-HUAWEI-PE01",
            ip="192.0.2.10",
            problema="Interface Vlanif672: High bandwidth usage (>= 90%)",
            inicio=datetime(2026, 12, 21, 14, 0, 0),
            tags={"backbone": "1"},
            origem="ZABBIX",
        )
    ])
    resp_nv = json.dumps(
        {
            "causa_raiz_provavel": "Saturação de tráfego na Vlanif672 do EQUIPAMENTO_1.",
            "confianca": "media",
            "evidencias": ["EQUIPAMENTO_1", "Vlanif672"],
            "dados_faltantes": ["Histórico de banda"],
            "hipoteses_por_grupo": [
                {
                    "incidente": 1,
                    "causa_raiz_provavel": "Saturação de tráfego na Vlanif672.",
                    "confianca": "media",
                    "evidencias": ["EQUIPAMENTO_1", "Vlanif672", "IP_1", "backbone=1", "SITE_1"],
                }
            ],
        }
    )
    monkeypatch.setenv("NVIDIA_API_KEY", "test-nvidia-fake")
    monkeypatch.setenv("NOC_AI_PROVIDER", "nvidia")
    with patch("noc.llm_provider.chamar_nvidia_json", return_value=(resp_nv, {"total_tokens": 120})):
        res = analisar(corr, usar_ia=True, formato="html")
    assert res.origem == "ia"
    assert res.provedor == "nvidia"
    assert res.erros == []
    assert "Hipótese IA" in res.mensagem


def test_distincao_visual_severidades_em_lote_agrupado():
    t0 = datetime(2026, 12, 22, 10, 15, 0)
    # Chegam fora de ordem: Informação primeiro, Atenção, Média, Normalizado, e Crítico por último
    alertas = [
        Alerta(
            status=PROBLEMA,
            equipamento="DC1-POP-HUAWEI-PE01",
            ip="192.0.2.20",
            problema="OSPF: Vizinho reiniciou adjacencia",
            nivel="Information",
            severidade=1,
            inicio=t0,
            tags={"backbone": "3"},
            origem="ZABBIX",
        ),
        Alerta(
            status=PROBLEMA,
            equipamento="POPA-CENTRAL-HUAWEI-PE01",
            ip="192.0.2.1",
            problema="Interface XGigabitEthernet0/0/43: High outbound discard rate (> 2 eps)",
            nivel="Warning",
            severidade=2,
            inicio=t0 + timedelta(seconds=5),
            tags={"backbone": "2"},
            origem="ZABBIX",
        ),
        Alerta(
            status=PROBLEMA,
            equipamento="POPD-IDC-HUAWEI-PE01",
            ip="192.0.2.16",
            problema="Interface XGigabitEthernet0/0/15: Link down",
            nivel="Average",
            severidade=3,
            inicio=t0 + timedelta(seconds=10),
            tags={"backbone": "2"},
            origem="ZABBIX",
        ),
        Alerta(
            status=RESOLVIDO,
            equipamento="POPE-IDC-HUAWEI-PE01",
            ip="192.0.2.4",
            problema="Interface XGigabitEthernet0/0/8: High outbound discard rate",
            nivel="Warning",
            severidade=2,
            inicio=t0,
            fim=t0 + timedelta(minutes=2),
            origem="ZABBIX",
        ),
        Alerta(
            status=PROBLEMA,
            equipamento="DC2-POP-HUAWEI-PE01",
            ip="192.0.2.29",
            problema="Interface Vlanif4035: High bandwidth usage (>= 90%)",
            nivel="High",
            severidade=4,
            inicio=t0 + timedelta(seconds=15),
            tags={"backbone": "1"},
            origem="ZABBIX",
        ),
    ]
    corr = correlacionar(alertas)
    mapa_cod = {
        "DC1-POP-HUAWEI-PE01": "ALT_0001",
        "POPA-CENTRAL-HUAWEI-PE01": "ALT_0002",
        "POPD-IDC-HUAWEI-PE01": "ALT_0003",
        "POPE-IDC-HUAWEI-PE01": "ALT_0004",
        "DC2-POP-HUAWEI-PE01": "ALT_0005",
    }
    for oc in corr.ocorrencias:
        oc.codigo_alerta = mapa_cod[oc.equipamento]

    msg = formatar_mensagem_html(corr)

    # Cabeçalho mostra resumo das classes ativas
    assert "🔴 1 Crítico · 🟠 1 Média · 🟡 1 Atenção · 🔵 1 Info" in msg

    # Cada severidade tem ícone e badge próprio inconfundíveis
    assert "🔴 #ALT_0005 <b>[CRÍTICO · ALTA]</b>" in msg
    assert "🟠 #ALT_0003 <b>[MÉDIA]</b>" in msg
    assert "🟡 #ALT_0002 <b>[ATENÇÃO]</b>" in msg
    assert "🔵 #ALT_0001 <b>[INFORMAÇÃO]</b>" in msg
    assert "🟢 #ALT_0004 <b>[NORMALIZADO]</b>" in msg

    # Ordenação por criticidade (Crítico -> Média -> Atenção -> Informação -> Normalizado)
    pos_crit = msg.index("[CRÍTICO · ALTA]")
    pos_med = msg.index("[MÉDIA]")
    pos_ate = msg.index("[ATENÇÃO]")
    pos_inf = msg.index("[INFORMAÇÃO]")
    pos_norm = msg.index("[NORMALIZADO]")
    assert pos_crit < pos_med < pos_ate < pos_inf < pos_norm
