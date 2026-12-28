from __future__ import annotations

import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from clients.smartolt import (
    SmartOLTClient,
    SmartOLTErro,
    SmartOLTRateLimitErro,
    limpar_estado_smartolt,
    obter_telemetria_smartolt,
    smartolt_configurado,
)
from noc.ferramentas_noc import executar_ferramenta


def _resp_json(payload: dict, status_code: int = 200, headers: dict | None = None) -> MagicMock:
    resp = MagicMock()
    resp.status_code = status_code
    resp.ok = 200 <= status_code < 300
    resp.headers = headers or {}
    resp.json.return_value = payload
    return resp


@pytest.fixture(autouse=True)
def _reset_smartolt():
    limpar_estado_smartolt()
    yield
    limpar_estado_smartolt()


def test_smartolt_normalizacao_url_e_validacao():
    c1 = SmartOLTClient(base_url="FibraDemo", api_key="tok_ok")
    assert c1.base_url == "https://fibrademo.smartolt.com"
    assert "tok_ok" not in repr(c1)

    c2 = SmartOLTClient(base_url="https://fibrademo.smartolt.com/api/system/get_olts", api_key="tok_ok")
    assert c2.base_url == "https://fibrademo.smartolt.com"

    with pytest.raises(SmartOLTErro):
        SmartOLTClient(base_url="https://user:pass@fibrademo.smartolt.com", api_key="tok_ok")
    with pytest.raises(SmartOLTErro):
        SmartOLTClient(base_url="https://fibrademo.smartolt.com?a=1", api_key="tok_ok")
    with pytest.raises(SmartOLTErro):
        SmartOLTClient(base_url="fibrademo", api_key="")
    with pytest.raises(SmartOLTErro):
        SmartOLTClient(base_url="fibrademo", api_key="tok com espaco")
    with pytest.raises(SmartOLTErro):
        SmartOLTClient(base_url="fibrademo", api_key="tok_ok", timeout=200)


def test_smartolt_allowlist_e_paginacao_obrigatoria():
    cli = SmartOLTClient(base_url="demo", api_key="tok_ok")

    # Bloqueia qualquer rota fora da allowlist (ex.: escrita, GPS, WiFi, running_config)
    for rota_proibida in (
        "/api/onu/reboot/123",
        "/api/onu/disable/123",
        "/api/onu/get_onu_wifi_ports/123",
        "/api/onu/get_running_config/123",
        "/api/onu/get_all_onus_gps_coordinates",
        "/api/user/get_users",
    ):
        with pytest.raises(SmartOLTErro):
            cli._get_json(rota_proibida, "get_olts")

    # listar_onus sempre envia page >= 1 e page_size <= 100 (nunca dispara exportação 15/h)
    chamadas = []

    def falso_get(url, params=None, timeout=None, **_kwargs):
        chamadas.append((url, params))
        return _resp_json({"status": True, "page": 1, "page_size": 100, "total_items": 1, "total_pages": 1, "onus": []})

    with patch.object(cli._session, "get", side_effect=falso_get):
        cli.listar_onus(page=0, page_size=500, status="los,pwrfail,invalido")

    assert len(chamadas) == 1
    assert chamadas[0][1]["page"] == 1
    assert chamadas[0][1]["page_size"] == 100
    assert chamadas[0][1]["status"] == "los,pwrfail"


def test_smartolt_sanitizacao_lgpd_e_segredos():
    cli = SmartOLTClient(base_url="demo", api_key="tok_ok")
    payload_onu = {
        "status": True,
        "onu_details": {
            "unique_external_id": "ext-10",
            "sn": "ZTEG12345678",
            "name": "Cliente CPF 123.456.789-00 tel (67) 99999-1234",
            "address": "Rua Secreta 123",
            "contact": "67999991234",
            "password": "senha_super_secreta",
            "latitude": "-20.46",
            "longitude": "-54.62",
            "wifi_ports": [{"ssid": "Casa", "password": "wifi_password"}],
            "voip_ports": [{"password": "sip"}],
            "olt_name": "OLT-LAB-01",
            "board": "1",
            "port": "2",
            "onu": "5",
            "status": "Online",
            "signal_1310": "-21.3 dBm",
        },
    }
    payload_cli = {
        "status": True,
        "full_status_info": "Rx optical power: -22.1 dBm\npppoe password cipher ABC12345\nEmail: teste@example.com\n",
    }

    with patch.object(cli._session, "get", side_effect=[_resp_json(payload_onu), _resp_json(payload_cli)]):
        det = cli.obter_onu_detalhes("ext-10")
        cli_info = cli.obter_onu_status_completo_ao_vivo("ext-10")

    for sensivel in ("address", "contact", "password", "latitude", "longitude", "wifi_ports", "voip_ports"):
        assert sensivel not in det
    assert "123.456.789-00" not in det["name"]
    assert "[DOC_REDACTED]" in det["name"]
    assert "ABC12345" not in cli_info["full_status_info"]
    assert "[LINHA_SENSIVEL_OMITIDA]" in cli_info["full_status_info"]
    assert "teste@example.com" not in cli_info["full_status_info"]


def test_smartolt_cache_e_single_flight():
    cli1 = SmartOLTClient(base_url="demo", api_key="tok_ok")
    cli2 = SmartOLTClient(base_url="demo", api_key="tok_ok")
    contador = {"n": 0}
    barreira = threading.Event()

    def falso_get(url, params=None, timeout=None, **_kwargs):
        contador["n"] += 1
        time.sleep(0.08)
        barreira.set()
        return _resp_json(
            {"status": True, "response": [{"id": "1", "name": "OLT-A", "telnet_port": "23", "subscription_expired": False}]},
            headers={"X-RateLimit-Limit": "1000", "X-RateLimit-Remaining": "995", "X-RateLimit-Reset": "3600"},
        )

    with patch("clients.smartolt.requests.Session.get", side_effect=falso_get):
        with ThreadPoolExecutor(max_workers=4) as pool:
            futs = [pool.submit(cli1.listar_olts) for _ in range(4)]
            resultados = [f.result() for f in futs]
        # Segunda instância compartilha o mesmo guard/cache
        r_extra = cli2.listar_olts()

    assert contador["n"] == 1
    assert all(r[0]["name"] == "OLT-A" for r in resultados)
    assert "telnet_port" not in r_extra[0]
    tel = cli1.telemetria()
    assert tel["total_chamadas_http"] == 1
    assert tel["chamadas_economizadas_cache"] == 4
    assert tel["x_ratelimit_remaining"] == 995


def test_smartolt_429_respeita_retry_after_e_devolve_stale():
    cli = SmartOLTClient(base_url="demo", api_key="tok_ok")
    ok_resp = _resp_json({"status": True, "response": {"total_pons": 2, "sections": [], "stale": {}, "unreachable_olts": []}})
    err_429 = _resp_json(
        {"response_code": "rate_limit_exceeded", "violation_type": "per_10min", "retry_after": 120, "response": "Too many"},
        status_code=429,
        headers={"Retry-After": "120"},
    )

    with patch.object(cli._session, "get", side_effect=[ok_resp, err_429]) as mock_get:
        r1 = cli.obter_outages_pon()
        assert r1["total_pons"] == 2
        # Expira apenas a validade fresca (mantém janela stale)
        for ent in cli._guard.cache.values():
            ent.expires_mono = time.monotonic() - 1
        r2 = cli.obter_outages_pon()
        assert r2["total_pons"] == 2
        assert r2["meta"]["stale"] is True
        # Sem retry automático (2 chamadas no total) e cooldown global ativo
        assert mock_get.call_count == 2
        assert cli.telemetria()["cooldown_ativo_s"] > 0

        # Novo endpoint sem cache stale falha rápido sem chamar HTTP
        with pytest.raises(SmartOLTRateLimitErro):
            cli.listar_olts()
        assert mock_get.call_count == 2


def test_smartolt_reserva_margem_ratelimit_e_403_expirada_vs_401():
    cli = SmartOLTClient(base_url="demo", api_key="tok_ok", min_remaining_budget=100)

    # 403 forbidden (OLT com assinatura vencida) NÃO trava o disjuntor global
    resp_403 = _resp_json({"status": False, "error_code": "forbidden", "error": "Renew subscription"}, status_code=403)
    resp_ok_low = _resp_json(
        {"status": True, "response": []},
        headers={"X-RateLimit-Limit": "1000", "X-RateLimit-Remaining": "50", "X-RateLimit-Reset": "900"},
    )
    with patch.object(cli._session, "get", side_effect=[resp_403, resp_ok_low]) as mock_get:
        with pytest.raises(SmartOLTErro) as exc403:
            cli.obter_outages_pon("2")
        assert exc403.value.error_code == "forbidden"
        assert cli.telemetria()["cooldown_ativo_s"] == 0

        # Próxima chamada ainda funciona e reporta X-RateLimit-Remaining=50 (<= 100)
        cli.listar_zonas()
        # A chamada seguinte é bloqueada localmente pela reserva de margem
        with pytest.raises(SmartOLTRateLimitErro) as exc_res:
            cli.listar_olts()
        assert exc_res.value.error_code == "budget_reserve"
        assert mock_get.call_count == 2

    # 401 dispara cooldown global de autenticação
    limpar_estado_smartolt()
    cli_auth = SmartOLTClient(base_url="demo", api_key="tok_ruim")
    with patch.object(cli_auth._session, "get", return_value=_resp_json({}, status_code=401)):
        with pytest.raises(SmartOLTErro) as exc401:
            cli_auth.listar_zonas()
        assert exc401.value.status_code == 401
        assert cli_auth.telemetria()["cooldown_ativo_s"] > 0


def test_smartolt_search_by_mac_exige_olt_e_espacamento():
    cli = SmartOLTClient(base_url="demo", api_key="tok_ok")
    with pytest.raises(SmartOLTErro):
        cli.buscar_onu_por_mac("AA:BB:CC:DD:EE:FF", "")
    with pytest.raises(SmartOLTErro):
        cli.buscar_onu_por_mac("invalido", "1")

    ok_mac = _resp_json({"mac_address": "aabbccddeeff", "verified": True, "olts_queried": 1, "olts_answered": 1, "matches": []})
    with patch.object(cli._session, "get", return_value=ok_mac):
        cli.buscar_onu_por_mac("AA:BB:CC:DD:EE:FF", "1")
        with pytest.raises(SmartOLTRateLimitErro) as exc_sp:
            cli.buscar_onu_por_mac("11:22:33:44:55:66", "1")
        assert exc_sp.value.error_code == "endpoint_spacing"


def test_ferramentas_smartolt_e_saude_sem_heartbeat(monkeypatch):
    monkeypatch.delenv("SMARTOLT_SUBDOMAIN", raising=False)
    monkeypatch.delenv("SMARTOLT_BASE_URL", raising=False)
    monkeypatch.delenv("SMARTOLT_API_KEY", raising=False)
    monkeypatch.delenv("SMARTOLT_TOKEN", raising=False)
    assert smartolt_configurado() is False
    assert obter_telemetria_smartolt()["configurado"] is False

    monkeypatch.setenv("SMARTOLT_SUBDOMAIN", "fibra-lab")
    monkeypatch.setenv("SMARTOLT_API_KEY", "tok_test")
    assert smartolt_configurado() is True

    # Modo 'cota' faz 0 chamadas HTTP
    with patch("clients.smartolt.requests.Session.get") as mock_get:
        ok_c, raw_c, _ = executar_ferramenta("smartolt_olts", {"modo": "cota"})
        assert ok_c is True
        assert json.loads(raw_c)["cota"]["configurado"] is True
        assert mock_get.call_count == 0

    # noc_saude_e_logs NÃO faz heartbeat no SmartOLT (0 chamadas HTTP)
    with (
        patch("clients.smartolt.requests.Session.get") as mock_so,
        patch("clients.zabbix.ZabbixClient", side_effect=RuntimeError("skip")),
        patch("clients.ixc.IXCClient", side_effect=RuntimeError("skip")),
        patch("clients.ravicor.RavicorClient", side_effect=RuntimeError("skip")),
    ):
        ok_s, raw_s, _ = executar_ferramenta("noc_saude_e_logs", {"testar_apis": True})
        assert ok_s is True
        so_info = json.loads(raw_s)["conectividade_apis"]["smartolt"]
        assert so_info["configurado"] is True
        assert so_info["modo"] == "sem_heartbeat"
        assert mock_so.call_count == 0

    # Fluxo smartolt_olts resumo + smartolt_onu buscar/historico/tempo_real
    fake_so = MagicMock()
    fake_so.__enter__.return_value = fake_so
    fake_so.telemetria.return_value = {"chamadas_ultima_hora": 3, "limite_local_hora": 400, "chamadas_economizadas_cache": 1}
    fake_so.listar_olts.return_value = [
        {"id": "1", "name": "OLT-Centro", "olt_hardware_version": "ZTE-C600", "subscription_expired": False},
        {"id": "2", "name": "OLT-Antiga", "olt_hardware_version": "Huawei", "subscription_expired": True},
    ]
    fake_so.obter_olts_uptime_e_temperatura.return_value = {
        "olts": [{"olt_id": "1", "uptime": "10d", "env_temp": "28°C", "voltage": 48.2, "power_state": "on_battery"}],
        "expired_olts": [{"olt_id": 2, "olt_name": "OLT-Antiga"}],
        "meta": {"from_cache": False},
    }
    fake_so.obter_outages_pon.return_value = {
        "total_pons": 1,
        "sections": [{
            "key": "los",
            "pon_count": 1,
            "subscribers": 14,
            "groups": [{
                "label": "Bairro Sul",
                "sublabel": "SUL",
                "since": "2026-12-18 09:00:00",
                "pons": [{
                    "olt_id": "1",
                    "olt_name": "OLT-Centro",
                    "board": "1",
                    "port": "3",
                    "total_onus": "14",
                    "los_count": "14",
                    "power_count": "0",
                    "offline_count": "0",
                    "odb_count": 4,
                    "odb_names": "CTO-1, CTO-2",
                }],
            }],
        }],
        "stale": {"pon_count": 2, "subscribers": 5},
        "unreachable_olts": [],
        "expired_olts": [{"olt_id": 2, "olt_name": "OLT-Antiga"}],
        "meta": {"from_cache": False},
    }
    fake_so.listar_onus.return_value = {
        "page": 1,
        "page_size": 20,
        "total_items": 1,
        "total_pages": 1,
        "onus": [{"unique_external_id": "ext-1", "sn": "ZTEG11112222", "name": "cliente.teste", "olt_name": "OLT-Centro", "board": "1", "port": "3", "onu": "7", "status": "LOS", "signal_1310": "-28.4 dBm"}],
        "expired_olts": [],
        "meta": {"from_cache": False},
    }
    fake_so.obter_historico_status_onu.return_value = {
        "onu_external_id": "ext-1",
        "from": "2026-12-17 09:00:00",
        "to": "2026-12-18 09:00:00",
        "summary": {"online_percent": 95.5, "interruptions": 1, "seconds": {"online": 82512, "los": 3888, "power_fail": 0, "offline": 0}},
        "periods": [],
        "days": [],
        "meta": {"from_cache": False},
    }
    fake_so.obter_onu_status_ao_vivo.return_value = {"onu_status": "LOS", "last_status_change": "2026-12-18 09:00:00", "meta": {"from_cache": False}}
    fake_so.obter_onu_sinal_ao_vivo.return_value = {"onu_signal": "Critical", "onu_signal_1310": "-", "onu_signal_1490": "-", "meta": {"from_cache": False}}

    with patch("clients.smartolt.SmartOLTClient", return_value=fake_so):
        ok1, raw1, res1 = executar_ferramenta("smartolt_olts", {"modo": "resumo"})
        assert ok1 is True
        d1 = json.loads(raw1)
        assert d1["olts_em_bateria"] == ["OLT-Centro"]
        assert d1["olts_assinatura_vencida"] == ["OLT-Antiga"]
        assert d1["outages"]["stale_pons_mais_7d"] == 2
        assert "1 PON(s)" in res1

        ok2, raw2, _ = executar_ferramenta("smartolt_onu", {"modo": "buscar", "termo": "ZTEG11112222"})
        assert ok2 is True
        assert json.loads(raw2)["onus"][0]["external_id"] == "ext-1"

        ok3, raw3, _ = executar_ferramenta("smartolt_onu", {"modo": "historico", "external_id": "ext-1"})
        assert ok3 is True and json.loads(raw3)["summary"]["online_percent"] == 95.5

        ok4, raw4, _ = executar_ferramenta("smartolt_onu", {"modo": "tempo_real", "external_id": "ext-1"})
        assert ok4 is True and json.loads(raw4)["status_ao_vivo"]["onu_status"] == "LOS"


def test_painel_rotas_smartolt_e_config(monkeypatch):
    import server.painel as painel

    monkeypatch.setenv("SMARTOLT_SUBDOMAIN", "fibra-lab")
    monkeypatch.setenv("SMARTOLT_API_KEY", "tok_test")

    def falso_exec(nome, args):
        return True, json.dumps({"ok": True, "tool": nome, "args": args}), "ok"

    monkeypatch.setattr(painel, "executar_ferramenta", falso_exec)
    client = TestClient(painel.app)

    cfg = client.get("/api/config").json()
    assert cfg["integracoes"]["smartolt"] is True

    r1 = client.get("/api/rapido/smartolt?modo=resumo&olt=Centro")
    assert r1.status_code == 200 and r1.json()["tool"] == "smartolt_olts"

    r2 = client.get("/api/rapido/smartolt?modo=sinal_baixo&nivel=warning&pagina=2")
    assert r2.status_code == 200 and r2.json()["args"]["nivel"] == "warning" and r2.json()["args"]["pagina"] == 2

    r3 = client.get("/api/rapido/smartolt?modo=buscar&termo=ZTEG12345678")
    assert r3.status_code == 200 and r3.json()["tool"] == "smartolt_onu"

    r4 = client.get("/api/rapido/smartolt?modo=tempo_real&external_id=ext-1")
    assert r4.status_code == 200 and r4.json()["tool"] == "smartolt_onu"

    # Modos de escrita são rejeitados pelo FastAPI (422)
    assert client.get("/api/rapido/smartolt?modo=reboot").status_code == 422
    assert client.get("/api/rapido/smartolt?modo=disable").status_code == 422


def test_smartolt_orcamento_olt_pesado_10min_por_olt():
    from clients.smartolt import _OLT_HEAVY_MAX_PER_10MIN

    cli = SmartOLTClient(base_url="demo", api_key="tok_ok", max_calls_per_sec=100, max_calls_per_hour=1000)
    assert cli.min_remaining_budget == 20 or cli.min_remaining_budget >= 0

    ok_list = _resp_json({"status": True, "response": []})
    with patch.object(cli._session, "get", return_value=ok_list):
        # Preenche o balde de 10 min da OLT 10 usando cards/pon/uplink alternados
        agora = time.monotonic()
        for _ in range(_OLT_HEAVY_MAX_PER_10MIN - 1):
            cli._guard.olt_heavy_timestamps.setdefault("10", __import__("collections").deque()).append(agora)

        # 28ª chamada na OLT 10 passa
        cli.obter_placas_olt("10")
        # 29ª (outro endpoint pesado na MESMA OLT 10) é bloqueada
        with pytest.raises(SmartOLTRateLimitErro) as exc_olt:
            cli.obter_portas_pon_olt("10")
        assert exc_olt.value.error_code == "olt_heavy_10min_limit"

        # Mas a OLT 20 continua liberada (balde independente por OLT!)
        cli.obter_uplinks_olt("20")
        uso = cli.telemetria()["olt_heavy_uso_10min"]
        assert uso["10"] == _OLT_HEAVY_MAX_PER_10MIN
        assert uso["20"] == 1


def test_enriquecer_telegram_ixc_com_smartolt_por_ip_e_sem_pii():
    from datetime import datetime

    from clients.ixc import DiagnosticoIXC
    from noc.analyzer import LIMITE_MENSAGEM, _mensagem_deterministica, _montar_entrada
    from noc.correlator import correlacionar
    from noc.enrich import enriquecer_lote_com_ixc, enriquecer_lote_com_smartolt, limpar_cache_ixc
    from noc.parser import PROBLEMA, Alerta

    limpar_cache_ixc()
    t0 = datetime(2026, 12, 18, 10, 0, 0)
    alertas = [
        Alerta(
            status=PROBLEMA,
            equipamento="POP-A-CENTRAL-ZTE-OLT01",
            problema="Interface gpon-olt_1/3: Link down",
            ip="192.0.2.10",
            nivel="High",
            severidade=4,
            inicio=t0,
            origem="ZABBIX",
        ),
        Alerta(
            status=PROBLEMA,
            equipamento="POP-A-CENTRAL-ZTE-OLT01",
            problema="Cliente: cliente_pop01 -> Esta down : -80",
            nivel="Average",
            severidade=3,
            inicio=t0,
            origem="ZABBIX",
        ),
        Alerta(
            status=PROBLEMA,
            equipamento="POP-A-CENTRAL-ZTE-OLT01",
            problema="Cliente: cliente_bloq -> Esta down : -80",
            nivel="Average",
            severidade=3,
            inicio=t0,
            origem="ZABBIX",
        ),
    ]
    correlacao = correlacionar(alertas)

    ixc_mock = MagicMock()
    ixc_mock.diagnosticar.side_effect = [
        DiagnosticoIXC(
            termo_buscado="cliente_rrp01",
            encontrado=True,
            status_operacional="FALHA_TECNICA_OFFLINE",
            fibra_onus=[{"mac": "ZTEG12345678", "causa_ultima_queda": "LOS"}],
        ),
        DiagnosticoIXC(
            termo_buscado="cliente_bloq",
            encontrado=True,
            status_operacional="BLOQUEIO_ADMINISTRATIVO",
            fibra_onus=[{"mac": "ZTEG99999999"}],
        ),
    ]
    enriquecer_lote_com_ixc(correlacao, ixc_client=ixc_mock, limite=5)
    assert len(correlacao.diagnosticos_ixc) == 2

    so_mock = MagicMock()
    # Nome amigável no SmartOLT diferente do hostname Zabbix — casa pelo IP!
    so_mock.listar_olts.return_value = [{"id": "8", "name": "RRP - Central", "ip": "192.0.2.10"}]
    so_mock.listar_onus.return_value = {
        "onus": [{
            "unique_external_id": "ext-8",
            "sn": "ZTEG12345678",
            "name": "Nome Secreto Assinante",
            "olt_id": "8",
            "olt_name": "RRP - Central",
            "board": "1",
            "port": "3",
            "onu": "12",
            "odb_name": "CTO-12",
            "status": "LOS",
            "signal_1310": "-29.4 dBm",
        }]
    }
    so_mock.obter_outages_pon.return_value = {
        "sections": [{
            "key": "partial_los",
            "groups": [{
                "pons": [{
                    "olt_id": "8",
                    "olt_name": "RRP - Central",
                    "board": "1",
                    "port": "3",
                    "total_onus": "14",
                    "los_count": "10",
                    "power_count": "0",
                    "offline_count": "0",
                    "odb_names": "CTO-12, CTO-13",
                }]
            }],
        }]
    }
    so_mock.obter_olts_uptime_e_temperatura.return_value = {
        "olts": [{"olt_id": "8", "olt_name": "RRP - Central", "uptime": "50d", "env_temp": "31°C", "voltage": 48.2, "power_state": "on_battery"}]
    }

    enriquecer_lote_com_smartolt(correlacao, smartolt_client=so_mock, limite_onus=3)
    # Apenas o cliente com falha técnica (não o bloqueado!) foi consultado no SmartOLT
    so_mock.listar_onus.assert_called_once_with(page=1, page_size=1, sn="ZTEG12345678")
    assert "CTO-12" in correlacao.resumo_smartolt
    assert "-29.4 dBm" in correlacao.resumo_smartolt
    assert "LOS parcial" in correlacao.resumo_smartolt
    assert "em bateria" in correlacao.resumo_smartolt
    # Nenhum dado pessoal do assinante no resumo nem no prompt da IA
    assert "Nome Secreto" not in correlacao.resumo_smartolt
    entrada_ia, _, _ = _montar_entrada(correlacao)
    assert "cliente_rrp01" not in entrada_ia
    assert "Nome Secreto" not in entrada_ia

    msg = _mensagem_deterministica(correlacao)
    assert len(msg) <= LIMITE_MENSAGEM
    assert "🔎 Diagnóstico IXC" in msg
    assert "📡 SmartOLT" in msg


def test_noc_diagnosticar_cliente_unificado_e_rotas_enriquecidas(monkeypatch):
    from clients.ixc import DiagnosticoIXC
    import server.painel as painel

    monkeypatch.setenv("SMARTOLT_SUBDOMAIN", "fibra-lab")
    monkeypatch.setenv("SMARTOLT_API_KEY", "tok_test")

    fake_ixc = MagicMock()
    fake_ixc.__enter__.return_value = fake_ixc
    fake_ixc.diagnosticar.return_value = DiagnosticoIXC(
        termo_buscado="cli.teste",
        encontrado=True,
        status_operacional="FALHA_TECNICA_OFFLINE",
        resumo="Offline no Radius",
        logins=[{"login": "cli.teste", "online": "N"}],
        fibra_onus=[{"mac": "ZTEG55556666", "sinal_rx": "-28"}],
    )
    fake_so = MagicMock()
    fake_so.__enter__.return_value = fake_so
    fake_so.listar_onus.return_value = {
        "onus": [{
            "unique_external_id": "ext-55",
            "sn": "ZTEG55556666",
            "olt_id": "8",
            "olt_name": "RRP - Central",
            "board": "1",
            "port": "2",
            "onu": "4",
            "odb_name": "CTO-05",
            "status": "LOS",
            "signal_1310": "-28.8 dBm",
        }]
    }
    fake_so.obter_outages_pon.return_value = {"sections": []}
    fake_so.obter_historico_status_onu.return_value = {
        "from": "2026-12-17",
        "to": "2026-12-18",
        "summary": {"online_percent": 92.0, "interruptions": 2},
        "periods": [],
    }
    fake_so.telemetria.return_value = {"chamadas_ultima_hora": 3, "limite_local_hora": 950}

    with (
        patch("clients.ixc.IXCClient", return_value=fake_ixc),
        patch("clients.smartolt.SmartOLTClient", return_value=fake_so),
    ):
        ok, raw, resumo = executar_ferramenta("noc_diagnosticar_cliente", {"termo": "cli.teste"})
        assert ok is True
        dados = json.loads(raw)
        assert dados["fontes_consultadas"] == ["ixc", "smartolt"]
        assert dados["smartolt"]["odb"] == "CTO-05"
        assert dados["historico_onu_24h"]["summary"]["online_percent"] == 92.0
        assert "CTO-05" in dados["conclusao_cruzada"]
        assert "SO:LOS" in resumo

    # Rota /api/rapido/ixc enriquecida com smartolt_onu + /api/rapido/olt-pon com smartolt_olt
    def falso_exec(nome, args):
        if nome == "noc_diagnosticar_cliente":
            return (
                True,
                json.dumps({
                    "ok": True,
                    "ixc": {"ok": True, "encontrado": True, "status_operacional": "FALHA_TECNICA_OFFLINE", "logins": [{"login": "cli.teste"}], "fibra_onus": [{"mac": "ZTEG55556666"}], "sessoes_radius": []},
                    "smartolt": {"sn": "ZTEG55556666", "olt_id": "8", "pon": "1/2", "odb": "CTO-05"},
                    "smartolt_candidatos": [],
                    "em_outage_pon": {"olt_id": "8", "pon": "1/2", "causa": "los"},
                    "veredito": {"causa_provavel": "PON_MASSIVA", "escopo": "PON", "confianca": "alta", "resumo_tecnico": "PON em queda."},
                }),
                "ok",
            )
        if nome == "zabbix_resumo_olt_pon":
            return True, json.dumps({"ok": True, "host": "POP-A-CENTRAL-ZTE-OLT01", "hostid": "101", "totais": {}}), "ok"
        return False, json.dumps({"ok": False}), "err"

    monkeypatch.setattr(painel, "executar_ferramenta", falso_exec)
    monkeypatch.setattr(painel, "obter_resumo_smartolt_para_host", lambda host, hostid=None: {"olt_name": "POP-A - Central", "power_state": "normal", "outages_ativas": 1})
    client = TestClient(painel.app)

    r_ixc = client.get("/api/rapido/ixc?termo=cli.teste")
    assert r_ixc.status_code == 200
    assert r_ixc.json()["smartolt_onu"]["odb"] == "CTO-05"
    assert r_ixc.json()["smartolt_outage_pon"]["causa"] == "los"

    r_olt = client.get("/api/rapido/olt-pon?host=POP-A-CENTRAL-ZTE-OLT01")
    assert r_olt.status_code == 200
    assert r_olt.json()["smartolt_olt"]["olt_name"] == "POP-A - Central"


def test_smartolt_busca_flexivel_sufixo_sn_e_fallback_odb():
    fake_so = MagicMock()
    fake_so.__enter__.return_value = fake_so
    fake_so.telemetria.return_value = {"chamadas_ultima_hora": 1, "limite_local_hora": 950}

    chamadas = []

    def falso_listar(**kwargs):
        chamadas.append(kwargs)
        if kwargs.get("sn") == "71BF":
            return {"page": 1, "page_size": 20, "total_items": 1, "total_pages": 1, "onus": [{"unique_external_id": "e1", "sn": "ZTEGD14E71BF", "olt_name": "RRP"}], "expired_olts": [], "meta": {}}
        if kwargs.get("odb") == "CTO-42":
            return {"page": 1, "page_size": 20, "total_items": 1, "total_pages": 1, "onus": [{"unique_external_id": "e2", "sn": "HWTC00001111", "odb_name": "CTO-42"}], "expired_olts": [], "meta": {}}
        return {"page": 1, "page_size": 20, "total_items": 0, "total_pages": 1, "onus": [], "expired_olts": [], "meta": {}}

    fake_so.listar_onus.side_effect = falso_listar

    with patch("clients.smartolt.SmartOLTClient", return_value=fake_so):
        ok1, raw1, _ = executar_ferramenta("smartolt_onu", {"modo": "buscar", "termo": "GPON SN final 71BF"})
        d1 = json.loads(raw1)
        assert ok1 is True
        assert d1["campo_encontrado"] == "sn"
        assert d1["termo_limpo"] == "71BF"
        assert d1["onus"][0]["sn"] == "ZTEGD14E71BF"
        # Apenas 1 chamada HTTP para '71BF' (já começou por sn!)
        assert len(chamadas) == 1

        chamadas.clear()
        ok2, raw2, _ = executar_ferramenta("smartolt_onu", {"modo": "buscar", "termo": "CTO-42"})
        d2 = json.loads(raw2)
        assert ok2 is True
        assert d2["campo_encontrado"] == "odb"
        assert d2["onus"][0]["odb"] == "CTO-42"



