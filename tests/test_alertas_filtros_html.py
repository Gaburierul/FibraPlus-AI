from __future__ import annotations

import json
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import MagicMock

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from clients.telegram import TelegramClient, TelegramErro
from noc.alert_store import AlertStore
from noc.analyzer import AnaliseNOC, analisar
from noc.correlator import categorizar, correlacionar
from noc.filtros_alertas import (
    ConfigFiltrosAlertas,
    ConflitoVersaoFiltros,
    GerenciadorFiltrosAlertas,
    avaliar_alerta,
    config_padrao,
)
from noc.parser import PROBLEMA, RESOLVIDO, Alerta
from noc.telegram_format import formatar_mensagem_html, gerar_modelos_exemplo_html
from server import painel


def _alerta(
    equipamento: str = "POP-CENTRAL-HUAWEI-PE01",
    problema: str = "Interface XGigabitEthernet0/0/14(MPLS-SUL): Link down",
    *,
    status: str = PROBLEMA,
    severidade: int = 4,
    nivel: str = "High",
    ip: str | None = "192.0.2.10",
    origem: str = "ZABBIX",
    inicio: datetime | None = None,
    fim: datetime | None = None,
    tags: dict[str, str] | None = None,
) -> Alerta:
    return Alerta(
        status=status,
        equipamento=equipamento,
        problema=problema,
        ip=ip,
        nivel=nivel,
        severidade=severidade,
        inicio=inicio or datetime(2026, 12, 21, 8, 12, 44),
        fim=fim,
        tags=tags or {},
        origem=origem,
    )


# ---------------------------------------------------------------------------
# 1. AlertStore (IDs #ALT_XXXX + persistência SQLite + reply_to_message_id)
# ---------------------------------------------------------------------------


def test_alert_store_ids_sequenciais_e_reply_na_normalizacao(tmp_path: Path):
    store = AlertStore(tmp_path / "alertas.sqlite3")

    t0 = datetime(2026, 12, 21, 8, 10, 0)
    corr_abre = correlacionar([_alerta(inicio=t0, tags={"backbone": "1"})])
    v1 = store.vincular_correlacao(corr_abre)
    assert v1["codigos"] == ["ALT_0001"]
    assert v1["reply_to_message_id"] is None
    assert corr_abre.ocorrencias[0].codigo_alerta == "ALT_0001"

    store.registrar_envio(
        origens=["ZABBIX"],
        codigos=v1["codigos"],
        acao="enviado_telegram",
        formato="html",
        telegram_message_id=777,
        texto="abertura",
    )

    # Segundo alerta distinto recebe ALT_0002
    corr_outro = correlacionar(
        [_alerta("POP-NORTE-ZTE-OLT01", "Queda Massiva de ONUs (-50%): gpon_olt-1/2/4", inicio=t0)]
    )
    v2 = store.vincular_correlacao(corr_outro)
    assert v2["codigos"] == ["ALT_0002"]

    # Normalização do primeiro reutiliza ALT_0001 e aponta reply_to_message_id=777
    corr_res = correlacionar(
        [_alerta(status=RESOLVIDO, inicio=t0, fim=t0 + timedelta(minutes=14, seconds=35))]
    )
    v3 = store.vincular_correlacao(corr_res)
    assert v3["codigos"] == ["ALT_0001"]
    assert v3["reply_to_message_id"] == 777
    assert corr_res.ocorrencias[0].codigo_alerta == "ALT_0001"
    assert corr_res.ocorrencias[0].reply_to_message_id == 777

    reg = store.obter_por_codigo("#ALT_0001")
    assert reg is not None
    assert reg["status"] == "RESOLVIDO"
    assert reg["telegram_message_id"] == 777
    assert reg["duracao"] == "14m 35s"

    # Nova ocorrência depois de fechado abre ALT_0003
    corr_reabre = correlacionar([_alerta(inicio=t0 + timedelta(hours=1))])
    v4 = store.vincular_correlacao(corr_reabre)
    assert v4["codigos"] == ["ALT_0003"]

    cont = store.resumo_contadores()
    assert cont == {"ATIVO": 2, "OSCILANDO": 0, "RESOLVIDO": 1, "TOTAL": 3}
    assert len(store.listar_recentes(busca="ALT_0002")) == 1
    assert len(store.listar_recentes(status="RESOLVIDO")) == 1


# ---------------------------------------------------------------------------
# 2. Filtros de alertas (validação Pydantic, hot-reload, conflito e avaliação)
# ---------------------------------------------------------------------------


def test_categorizar_onu_pon_e_cliente():
    assert categorizar("Queda Massiva de ONUs (-50%): gpon_olt-1/2/4") == "ONU_PON"
    assert categorizar("PON Afetada: 1/1/8 (LOS)") == "ONU_PON"
    assert categorizar("Cliente: joao.silva -> Esta down : -80") == "CLIENTE"


def test_filtros_validacao_estrita_rejeita_config_invalida():
    base = config_padrao().model_dump(mode="json")

    with pytest.raises(ValidationError):
        ConfigFiltrosAlertas.model_validate({**base, "campo_desconhecido": True})

    with pytest.raises(ValidationError):
        ConfigFiltrosAlertas.model_validate({**base, "formato_telegram": "markdown"})

    with pytest.raises(ValidationError):
        ConfigFiltrosAlertas.model_validate({**base, "silenciar_problemas": ["re:[regex-quebrado"]})

    with pytest.raises(ValidationError):
        ConfigFiltrosAlertas.model_validate({**base, "silenciar_equipamentos": ["a"]})

    cats_bad = dict(base["categorias"])
    cats_bad["INEXISTENTE"] = {"ativo": True, "severidade_minima": None}
    with pytest.raises(ValidationError):
        ConfigFiltrosAlertas.model_validate({**base, "categorias": cats_bad})


def test_filtros_hot_reload_conflito_e_resiliencia_json_corrompido(tmp_path: Path):
    arq = tmp_path / "filtros_alertas.json"
    mgr = GerenciadorFiltrosAlertas(arq)

    estado1 = mgr.estado_completo(criar_se_ausente=True)
    assert arq.exists()
    assert estado1["config"]["formato_telegram"] == "html"
    v1 = estado1["versao_arquivo"]

    # Salva alteração válida pela UI
    novo = dict(estado1["config"])
    novo["formato_telegram"] = "texto"
    novo["silenciar_equipamentos"] = ["LAB-TESTE", "re:^SW-HOMOLOG-"]
    estado2 = mgr.salvar(novo, versao_esperada=v1)
    assert estado2["config"]["formato_telegram"] == "texto"
    assert estado2["versao_arquivo"] != v1

    # Tentativa de salvar com versão antiga dispara ConflitoVersaoFiltros
    with pytest.raises(ConflitoVersaoFiltros):
        mgr.salvar(novo, versao_esperada=v1)

    # Hot-reload ao editar arquivo diretamente no disco
    dados_disco = json.loads(arq.read_text(encoding="utf-8"))
    dados_disco["categorias"]["COLETA/SNMP"]["ativo"] = False
    arq.write_text(json.dumps(dados_disco, indent=2), encoding="utf-8")
    cfg_reloaded = mgr.obter()
    assert cfg_reloaded.categorias["COLETA/SNMP"].ativo is False

    # JSON corrompido no disco não derruba o serviço e preserva última config válida
    arq.write_text("{json quebrado!!!", encoding="utf-8")
    cfg_segura = mgr.obter()
    assert cfg_segura.categorias["COLETA/SNMP"].ativo is False
    estado_erro = mgr.estado_completo()
    assert estado_erro["ultimo_erro_arquivo"] is not None


def test_avaliar_alerta_severidades_categorias_silencio_e_normalizacao():
    cfg = config_padrao()
    cfg.categorias["COLETA/SNMP"].ativo = False
    cfg.categorias["CONGESTIONAMENTO"].severidade_minima = 4
    cfg.silenciar_equipamentos = ["LAB-TESTE"]
    cfg.silenciar_problemas = ["re:fan.*speed"]

    # Severidade 1 desmarcada por padrão
    r_info = avaliar_alerta(_alerta(severidade=1, nivel="Information"), cfg)
    assert r_info.permitido is False
    assert "severidade 1" in r_info.motivo

    # Categoria desativada bloqueia problema...
    r_snmp = avaliar_alerta(_alerta(problema="SNMP agent unavailable", severidade=4), cfg)
    assert r_snmp.permitido is False
    assert r_snmp.categoria == "COLETA/SNMP"

    # ...mas normalização de incidente já aberto SEMPRE passa para fechar o #ALT_XXXX
    r_snmp_res = avaliar_alerta(
        _alerta(problema="SNMP agent unavailable", status=RESOLVIDO, severidade=0),
        cfg,
        tem_incidente_aberto=True,
    )
    assert r_snmp_res.permitido is True

    # Severidade mínima por categoria
    r_banda_avg = avaliar_alerta(_alerta(problema="High bandwidth usage (>= 75%)", severidade=3), cfg)
    assert r_banda_avg.permitido is False
    r_banda_high = avaliar_alerta(_alerta(problema="High bandwidth usage (>= 90%)", severidade=4), cfg)
    assert r_banda_high.permitido is True

    # Silenciamento por substring e por regex
    assert avaliar_alerta(_alerta(equipamento="SW-LAB-TESTE-01"), cfg).permitido is False
    assert avaliar_alerta(_alerta(problema="Chassis Fan 2 speed low"), cfg).permitido is False

    # CLIENTE desativado mantém passthrough apenas para enriquecimento IXC
    r_cli = avaliar_alerta(_alerta(problema="Cliente: teste -> Esta down : -80"), cfg)
    assert r_cli.permitido is True
    assert r_cli.apenas_enriquecimento_cliente is True


# ---------------------------------------------------------------------------
# 3. Formatação HTML, modelos de exemplo e fallback seguro no TelegramClient
# ---------------------------------------------------------------------------


def test_formatar_mensagem_html_unica_e_lote_consolidado_temporal():
    t0 = datetime(2026, 12, 21, 8, 12, 44)
    a1 = _alerta(
        equipamento="POP-CENTRAL-HUAWEI-PE01",
        problema="Interface XGigabitEthernet0/0/14(MPLS-SUL): Link down <critico & urgente>",
        inicio=t0,
        tags={"backbone": "1"},
    )
    corr1 = correlacionar([a1])
    corr1.ocorrencias[0].codigo_alerta = "ALT_0042"
    analise_mock = AnaliseNOC(
        causa_raiz_provavel="Possível rompimento óptico no trecho MPLS-SUL.",
        confianca="media",
        evidencias=["POP-CENTRAL-HUAWEI-PE01"],
        dados_faltantes=["Nível RX"],
    )
    html_unico = formatar_mensagem_html(corr1, analise=analise_mock)
    assert "#ALT_0042" in html_unico
    assert "<code>POP-CENTRAL-HUAWEI-PE01</code>" in html_unico
    assert "<code>192.0.2.10</code>" in html_unico
    assert "&lt;critico &amp; urgente&gt;" in html_unico
    assert "<blockquote expandable>" in html_unico

    # Lote com 2 grupos temporais (>10 min de distância) preservados em 1 mensagem consolidada
    a2 = _alerta(
        equipamento="POP-NORTE-ZTE-OLT01",
        problema="Queda Massiva de ONUs (-50%): gpon_olt-1/2/4",
        severidade=3,
        nivel="Average",
        inicio=t0 + timedelta(minutes=25),
    )
    corr_multi = correlacionar([a1, a2], janela_min=10)
    corr_multi.ocorrencias[0].codigo_alerta = "ALT_0042"
    corr_multi.ocorrencias[1].codigo_alerta = "ALT_0043"
    html_multi = formatar_mensagem_html(corr_multi)
    assert "Grupo 1" in html_multi and "Grupo 2" in html_multi
    assert "#ALT_0042" in html_multi and "#ALT_0043" in html_multi
    assert "ONU/PON" in html_multi

    # analisar(..., formato="html") delega ao renderizador HTML
    res_an = analisar(corr1, usar_ia=False, formato="html")
    assert "<b>CRÍTICO · LINK</b>" in res_an.mensagem

    # 4 modelos prontos para testar, sendo o 4º reply ao 1º
    modelos = gerar_modelos_exemplo_html()
    assert len(modelos) == 4
    assert modelos[3]["reply_to_modelo"] == 0
    assert all(len(m["html"]) < 4096 for m in modelos)


def test_telegram_client_html_reply_e_fallback_http_400():
    def _resp(ok: bool, status: int, payload: object = None) -> MagicMock:
        r = MagicMock()
        r.ok = ok
        r.status_code = status
        r.headers = {}
        r.json.return_value = payload
        return r

    with TelegramClient(token="123:FAKE_TOKEN", timeout=5) as cli:
        with pytest.raises(TelegramErro, match="parse_mode"):
            cli.enviar_texto("-1001", "oi", parse_mode="INVALIDO")
        with pytest.raises(TelegramErro, match="reply_to_message_id"):
            cli.enviar_texto("-1001", "oi", reply_to_message_id=0)

        # Sucesso com parse_mode="HTML" e reply_to_message_id
        cli._session.post = MagicMock(return_value=_resp(True, 200, {"ok": True, "result": {"message_id": 90}}))
        out = cli.enviar_texto("-1001", "<b>Alerta</b>", parse_mode="HTML", reply_to_message_id=42)
        assert out["result"]["message_id"] == 90
        enviado = cli._session.post.call_args.kwargs["json"]
        assert enviado["parse_mode"] == "HTML"
        assert enviado["reply_to_message_id"] == 42
        assert enviado["allow_sending_without_reply"] is True

        # HTTP 400 no HTML faz fallback automático para texto puro
        cli._session.post = MagicMock(
            side_effect=[
                _resp(False, 400),
                _resp(True, 200, {"ok": True, "result": {"message_id": 91}}),
            ]
        )
        out_fb = cli.enviar_texto("-1001", "<b>Quebrado &amp; teste</b>", parse_mode="HTML")
        assert out_fb["result"]["message_id"] == 91
        assert cli._session.post.call_count == 2
        segunda_chamada = cli._session.post.call_args_list[1].kwargs["json"]
        assert "parse_mode" not in segunda_chamada
        assert segunda_chamada["text"] == "Quebrado & teste"


# ---------------------------------------------------------------------------
# 4. Endpoints do Painel Local (/api/filtros-alertas e /api/alertas-historico)
# ---------------------------------------------------------------------------


def test_painel_api_filtros_alertas_e_historico(tmp_path: Path, monkeypatch):
    monkeypatch.setattr(painel, "filtros_alertas_store", GerenciadorFiltrosAlertas(tmp_path / "filtros.json"))
    al_store = AlertStore(tmp_path / "alertas.sqlite3")
    corr = correlacionar([_alerta(tags={"backbone": "1"})])
    al_store.vincular_correlacao(corr)
    monkeypatch.setattr(painel, "alertas_store", al_store)

    client = TestClient(painel.app)

    r_get = client.get("/api/filtros-alertas")
    assert r_get.status_code == 200
    dados = r_get.json()
    assert dados["ok"] is True
    assert dados["config"]["formato_telegram"] == "html"
    v1 = dados["versao_arquivo"]

    # Validação 422 com regex quebrado
    cfg_bad = dict(dados["config"])
    cfg_bad["silenciar_problemas"] = ["re:([invalido"]
    r_bad = client.put("/api/filtros-alertas", json={"config": cfg_bad, "versao_arquivo": v1})
    assert r_bad.status_code == 422

    # Salvamento válido
    cfg_ok = dict(dados["config"])
    cfg_ok["formato_telegram"] = "texto"
    cfg_ok["categorias"]["ONU_PON"]["ativo"] = False
    r_put = client.put("/api/filtros-alertas", json={"config": cfg_ok, "versao_arquivo": v1})
    assert r_put.status_code == 200
    assert r_put.json()["config"]["formato_telegram"] == "texto"

    # Conflito 409 ao reutilizar versão antiga
    r_conf = client.put("/api/filtros-alertas", json={"config": cfg_ok, "versao_arquivo": v1})
    assert r_conf.status_code == 409
    assert r_conf.json()["conflito"] is True

    # Simulador confirma bloqueio de ONU_PON
    r_sim = client.post(
        "/api/filtros-alertas/simular",
        json={
            "origem": "ZABBIX",
            "equipamento": "POP-NORTE-ZTE-OLT01",
            "problema": "Queda Massiva de ONUs (-50%): gpon_olt-1/2/4",
            "severidade": 3,
            "status": "PROBLEMA",
        },
    )
    assert r_sim.status_code == 200
    sim = r_sim.json()
    assert sim["categoria"] == "ONU_PON"
    assert sim["permitido"] is False

    # Reset restaura padrão
    r_rst = client.post("/api/filtros-alertas/reset")
    assert r_rst.status_code == 200
    assert r_rst.json()["config"]["formato_telegram"] == "html"
    assert r_rst.json()["config"]["categorias"]["ONU_PON"]["ativo"] is True

    # Histórico #ALT
    r_hist = client.get("/api/alertas-historico?busca=ALT_0001")
    assert r_hist.status_code == 200
    h = r_hist.json()
    assert h["contadores"]["TOTAL"] == 1
    assert h["alertas"][0]["codigo"] == "ALT_0001"


def test_webhook_lote_vincula_id_envia_html_e_faz_reply_na_normalizacao(tmp_path: Path, monkeypatch):
    import os

    monkeypatch.setenv("MODO_TESTE", "true")
    monkeypatch.setenv("RAVI_WEBHOOK_TOKEN", "test-ravi")
    monkeypatch.setenv("ZABBIX_WEBHOOK_TOKEN", "test-zbx")
    from server import webhook

    al_store = AlertStore(tmp_path / "wh_alertas.sqlite3")
    flt_store = GerenciadorFiltrosAlertas(tmp_path / "wh_filtros.json")
    cfg = config_padrao()
    cfg.formato_telegram = "html"
    flt_store.salvar(cfg, forcar=True)

    envios_mock: list[dict[str, object]] = []
    chamada_num = 0

    def _fake_enviar(texto: str, mensageiro=None, *, parse_mode=None, reply_to_message_id=None):
        nonlocal chamada_num
        chamada_num += 1
        envios_mock.append(
            {
                "texto": texto,
                "mensageiro": mensageiro,
                "parse_mode": parse_mode,
                "reply_to_message_id": reply_to_message_id,
            }
        )
        return {"mensageiro": "telegram", "message_id": 500 + chamada_num, "resposta": {"ok": True}}

    monkeypatch.setattr(webhook, "alert_store", al_store)
    monkeypatch.setattr(webhook, "filtros_store", flt_store)
    monkeypatch.setattr(webhook, "PASTA_LOGS", tmp_path)
    monkeypatch.setattr(webhook, "MODO_TESTE", False)
    monkeypatch.setattr(webhook, "USAR_IA", False)
    monkeypatch.setattr(webhook, "MENSAGEIRO", "telegram")
    monkeypatch.setattr(webhook, "IXC_ENRIQUECER_WEBHOOK", False)
    monkeypatch.setattr(webhook, "SMARTOLT_ENRIQUECER_WEBHOOK", False)
    monkeypatch.setattr(webhook, "enviar_mensagem_detalhado", _fake_enviar)

    t0 = datetime(2026, 12, 21, 9, 0, 0)
    webhook._processar_lote_sincrono([_alerta(inicio=t0, tags={"backbone": "1"})])
    webhook._processar_lote_sincrono(
        [_alerta(status=RESOLVIDO, inicio=t0, fim=t0 + timedelta(minutes=5))]
    )

    assert len(envios_mock) == 2
    assert envios_mock[0]["parse_mode"] == "HTML"
    assert envios_mock[0]["reply_to_message_id"] is None
    assert "#ALT_0001" in str(envios_mock[0]["texto"])

    assert envios_mock[1]["parse_mode"] == "HTML"
    assert envios_mock[1]["reply_to_message_id"] == 501
    assert "#ALT_0001" in str(envios_mock[1]["texto"])
    assert "NORMALIZADO" in str(envios_mock[1]["texto"])
    assert os.path.exists(tmp_path / "envios.jsonl")


def test_lote_consolidado_resolucao_individual_e_feed_painel(tmp_path: Path, monkeypatch):
    al_store = AlertStore(tmp_path / "lote_ind.sqlite3")
    t0 = datetime(2026, 12, 21, 9, 0, 0)
    a1 = _alerta("POP-A-PE01", "Interface XGE0/0/1: Link down", inicio=t0, tags={"backbone": "1"})
    a2 = _alerta("POP-B-PE01", "Interface XGE0/0/2: Link down", inicio=t0 + timedelta(seconds=10), tags={"backbone": "1"})
    a3 = _alerta("POP-C-OLT01", "Queda Massiva de ONUs (-50%): gpon_olt-1/2/4", inicio=t0 + timedelta(seconds=20))

    corr_abre = correlacionar([a1, a2, a3])
    v_abre = al_store.vincular_correlacao(corr_abre)
    assert v_abre["codigos"] == ["ALT_0001", "ALT_0002", "ALT_0003"]
    html_abre = formatar_mensagem_html(corr_abre)
    al_store.registrar_envio(
        origens=["ZABBIX"],
        codigos=v_abre["codigos"],
        acao="enviado_telegram",
        formato="html",
        classificacao="CRITICO",
        total_alertas=3,
        ativos=3,
        resolvidos=0,
        telegram_message_id=900,
        mensagem_html=html_abre,
        texto=html_abre,
    )

    # Resolve APENAS a2 (#ALT_0002): a1 e a3 devem continuar ATIVOS e aparecer como irmaos_abertos
    corr_res2 = correlacionar(
        [_alerta("POP-B-PE01", "Interface XGE0/0/2: Link down", status=RESOLVIDO, inicio=t0, fim=t0 + timedelta(minutes=8))]
    )
    v_res2 = al_store.vincular_correlacao(corr_res2)
    assert v_res2["codigos"] == ["ALT_0002"]
    assert v_res2["reply_to_message_id"] == 900
    assert corr_res2.ocorrencias[0].irmaos_abertos == ["ALT_0001", "ALT_0003"]

    html_res2 = formatar_mensagem_html(corr_res2)
    assert "#ALT_0002" in html_res2
    assert "Ainda abertos do lote original: #ALT_0001, #ALT_0003" in html_res2

    al_store.registrar_envio(
        origens=["ZABBIX"],
        codigos=v_res2["codigos"],
        codigos_resolvidos=v_res2["codigos_resolvidos"],
        acao="enviado_telegram",
        formato="html",
        classificacao="NORMALIZADO",
        total_alertas=1,
        ativos=0,
        resolvidos=1,
        telegram_message_id=901,
        reply_to_message_id=900,
        mensagem_html=html_res2,
        texto=html_res2,
    )

    # Confirma que a1 e a3 continuam ATIVOS no banco
    assert al_store.obter_por_codigo("ALT_0001")["status"] == "ATIVO"
    assert al_store.obter_por_codigo("ALT_0002")["status"] == "RESOLVIDO"
    assert al_store.obter_por_codigo("ALT_0003")["status"] == "ATIVO"

    # Lote misto (1 resolvido + 1 ativo) NÃO é rotulado como NORMALIZADO no cabeçalho
    corr_misto = correlacionar([
        _alerta("POP-A-PE01", "Interface XGE0/0/1: Link down", status=RESOLVIDO, inicio=t0, fim=t0 + timedelta(minutes=12)),
        _alerta("POP-D-PE01", "BGP peer down", status=PROBLEMA, inicio=t0 + timedelta(minutes=12), tags={"edge": "1"}),
    ])
    al_store.vincular_correlacao(corr_misto)
    html_misto = formatar_mensagem_html(corr_misto)
    assert "<b>CRÍTICO" in html_misto
    assert "1 ativo(s) · 1 normalizado(s)" in html_misto
    assert "<b>[NORMALIZADO]</b>" in html_misto

    # API /api/alertas-feed devolve os cards formatados e reply_para_codigos
    monkeypatch.setattr(painel, "alertas_store", al_store)
    client = TestClient(painel.app)
    r_feed = client.get("/api/alertas-feed?busca=ALT_0002")
    assert r_feed.status_code == 200
    feed = r_feed.json()
    assert feed["ok"] is True
    assert len(feed["itens"]) == 2
    assert feed["itens"][0]["reply_to_message_id"] == 900
    assert "ALT_0001" in feed["itens"][0]["reply_para_codigos"]


def test_poller_severidade_minima_efetiva_origem():
    from noc.filtros_alertas import severidade_minima_efetiva_origem

    cfg = config_padrao()
    assert severidade_minima_efetiva_origem(cfg, "ZABBIX") == 2
    cfg.severidades["1"] = True
    assert severidade_minima_efetiva_origem(cfg, "ZABBIX") == 1
    cfg.severidade_minima_por_origem["ZABBIX"] = 4
    assert severidade_minima_efetiva_origem(cfg, "ZABBIX") == 4
    cfg.origens["ZABBIX"] = False
    assert severidade_minima_efetiva_origem(cfg, "ZABBIX") is None


def test_bloco_a_ixc_flapping_sinal_critico_e_veredito_cruzado():
    from clients.ixc import DiagnosticoIXC, _analisar_estabilidade_radius, _avaliar_qualidade_optica, _classificar_diagnostico
    from noc.tools.unificado import _construir_veredito_cruzado

    agora = datetime(2026, 12, 21, 10, 0, 0)
    sessoes_flap = [
        {"acctstoptime": (agora - timedelta(minutes=15 * i)).strftime("%Y-%m-%d %H:%M:%S"),
         "acctsessiontime": "420",
         "acctterminatecause": "Lost-Carrier"}
        for i in range(1, 5)
    ]
    est = _analisar_estabilidade_radius(sessoes_flap, [{"id": "99", "status": "F"}], agora=agora)
    assert est["flapping"] is True
    assert est["quedas_2h"] == 4
    assert est["ultima_causa_desconexao"] == "Lost-Carrier"
    assert est["reincidencia_os_14d"] == 1

    # Online com sinal crítico -> ONLINE_SINAL_DEGRADADO (não mais ONLINE_NORMAL!)
    d_sig = DiagnosticoIXC(
        termo_buscado="cli.teste",
        encontrado=True,
        logins=[{"login": "cli.teste", "online": "S", "ip": "100.64.0.10", "id_contrato": "1"}],
        fibra_onus=[{"sinal_rx": "-29.40", "sinal_tx": "2.1"}],
        contratos=[{"id": "1", "status": "A", "status_internet": "A"}],
        qualidade_optica=_avaliar_qualidade_optica([{"sinal_rx": "-29.40", "sinal_tx": "2.1"}]),
        analise_estabilidade={"flapping": False},
    )
    st_sig, res_sig = _classificar_diagnostico(d_sig)
    assert st_sig == "ONLINE_SINAL_DEGRADADO"
    assert "-29.40" in res_sig

    # Online com flapping -> ONLINE_INSTAVEL
    d_flp = DiagnosticoIXC(
        termo_buscado="cli.flap",
        encontrado=True,
        logins=[{"login": "cli.flap", "online": "S", "ip": "100.64.0.11", "id_contrato": "2"}],
        contratos=[{"id": "2", "status": "A", "status_internet": "A"}],
        qualidade_optica={"nivel": "NORMAL", "rx_dbm": -19.5},
        analise_estabilidade=est,
    )
    st_flp, _ = _classificar_diagnostico(d_flp)
    assert st_flp == "ONLINE_INSTAVEL"

    # Veredito cruzado: CTO parcial óptica
    ver_cto = _construir_veredito_cruzado(
        {"status_operacional": "FALHA_TECNICA_OFFLINE", "logins": [{"online": "N"}], "analise_estabilidade": est},
        {"status": "LOS", "odb": "CTO-04", "signal_1310": "-"},
        None,
        {"escopo": "CTO", "odb": "CTO-04", "total_amostra": 8, "online": 2, "los": 5, "power_fail": 1, "total_offline": 6, "rx_mediana_dbm": -20.1},
        None,
        None,
    )
    assert ver_cto["causa_provavel"] == "CTO_PARCIAL_OPTICA"
    assert ver_cto["escopo"] == "CTO"

    # Veredito cruzado: ONU online no SmartOLT + PPPoE offline no IXC -> PPPOE_ROTEADOR_OU_BRAS
    ver_div = _construir_veredito_cruzado(
        {"status_operacional": "FALHA_TECNICA_OFFLINE", "logins": [{"online": "N"}], "analise_estabilidade": {"ultima_causa_desconexao": "User-Request"}},
        {"status": "Online", "signal_1310": "-19.4 dBm"},
        {"status": "Online", "signal_1310": "-19.4 dBm"},
        {"escopo": "CTO", "odb": "CTO-04", "total_amostra": 8, "online": 8, "los": 0, "power_fail": 0, "total_offline": 0, "rx_mediana_dbm": -19.8},
        None,
        None,
    )
    assert ver_div["causa_provavel"] == "PPPOE_ROTEADOR_OU_BRAS"
    assert ver_div["divergencia_ixc_smartolt"] is True


def test_bloco_b_smartolt_pon_citada_saude_olt_e_injecao_prompt_ia():
    from noc.analyzer import _montar_entrada
    from noc.enrich import enriquecer_lote_com_ixc, enriquecer_lote_com_smartolt

    al = _alerta(
        "NAAD-LOJA-ZTE-OLT01",
        "Queda Massiva de ONUs (-50%): gpon_olt-1/2/4",
        ip="192.0.2.50",
    )
    corr = correlacionar([al])

    fake_so = MagicMock()
    fake_so.listar_olts.return_value = [{"id": "7", "name": "Nova Alvorada", "ip": "192.0.2.50"}]
    fake_so.obter_outages_pon.return_value = {
        "sections": [
            {
                "key": "power",
                "groups": [
                    {
                        "pons": [
                            {"olt_id": "7", "olt_name": "Nova Alvorada", "board": 1, "port": 1, "total_onus": 60, "los_count": 0, "power_count": 50, "offline_count": 0, "odb_names": "CTO-99"},
                            {"olt_id": "7", "olt_name": "Nova Alvorada", "board": 2, "port": 4, "total_onus": 42, "los_count": 4, "power_count": 24, "offline_count": 0, "odb_names": "CTO-04, CTO-07"},
                        ]
                    }
                ],
            }
        ]
    }
    fake_so.obter_olts_uptime_e_temperatura.return_value = {
        "olts": [{"olt_id": "7", "olt_name": "Nova Alvorada", "power_state": "normal", "env_temp": "58 C", "uptime": "0 days, 0:14"}]
    }

    enriquecer_lote_com_smartolt(corr, smartolt_client=fake_so)
    # PON citada (2/4) deve aparecer PRIMEIRO com quebra de causas e saude da OLT (temp + reboot)
    assert "PON 2/4 (28/42 offline" in corr.resumo_smartolt
    assert "24 energia · 4 LOS" in corr.resumo_smartolt
    assert "temp alta (58 °C)" in corr.resumo_smartolt
    assert "reboot recente" in corr.resumo_smartolt
    assert corr.detalhes_smartolt["pons_citadas"] == ["2/4"]

    # IXC em lote OLT/PON sem alertas de clientes consulta chamados regionais com tolerancia a falhas
    fake_ixc = MagicMock()
    fake_ixc.buscar_chamados_recentes.return_value = [{"id": "1001", "status": "A", "titulo": "Sem sinal NAAD"}]
    enriquecer_lote_com_ixc(corr, ixc_client=fake_ixc)
    assert "1 O.S. aberta" in corr.resumo_ixc
    assert corr.detalhes_ixc["chamados_abertos"] == 1

    # Prompt enviado ao Gemini inclui enriquecimento_smartolt e enriquecimento_ixc!
    entrada_txt, _, _ = _montar_entrada(corr)
    assert "enriquecimento_smartolt" in entrada_txt
    assert "enriquecimento_ixc" in entrada_txt
    assert "24 energia" in entrada_txt
