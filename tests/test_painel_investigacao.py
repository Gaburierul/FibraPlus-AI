from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

from fastapi.testclient import TestClient

from clients.ixc import IXCClient
from clients.zabbix import ZabbixClient
from noc.agente_investigacao import investigar_streaming, resolver_modelo
from noc.chat_store import ChatStore


def test_chat_store_crud_e_busca(tmp_path):
    store = ChatStore(tmp_path / "chat.sqlite3")
    c1 = store.criar_conversa("Queda POP Exemplo", modelo="gemini-4-hydrogen")
    store.salvar_mensagem(c1["id"], "user", "Verifica a OLT LAB-POP-ZTE-OLT01")
    store.salvar_mensagem(
        c1["id"],
        "assistant",
        "Resumo: 2 PONs em LOSS.",
        modelo="gemini-4-neon",
        ferramentas=[{"nome": "zabbix_resumo_olt_pon", "ok": True, "duracao_ms": 210}],
        tokens={"total_tokens": 540},
    )

    conv = store.obter_conversa(c1["id"])
    assert conv is not None
    assert conv["modelo"] == "gemini-4-neon"
    assert len(conv["mensagens"]) == 2
    assert conv["mensagens"][1]["ferramentas"][0]["nome"] == "zabbix_resumo_olt_pon"
    assert conv["mensagens"][1]["tokens"]["total_tokens"] == 540

    achadas = store.listar_conversas(busca="LAB-POP-ZTE")
    assert len(achadas) == 1
    assert achadas[0]["id"] == c1["id"]

    assert store.atualizar_conversa(c1["id"], titulo="Incidente POP GPON")
    assert store.obter_conversa(c1["id"])["titulo"] == "Incidente POP GPON"

    assert store.excluir_conversa(c1["id"])
    assert store.obter_conversa(c1["id"]) is None


def test_ixc_radacct_somente_leitura_e_prefixo_ip():
    cliente = IXCClient(base_url="https://ixc.example.com.br", user_id="10", api_hash="hash_ok")

    def falso_post(url, headers, data, timeout, **_kwargs):
        assert url.endswith("/radacct")
        assert headers["ixcsoft"] == "listar"
        payload = json.loads(data)
        assert payload["qtype"] == "radacct.framedipaddress"
        assert payload["oper"] == "L"
        assert payload["sortname"] == "radacct.radacctid"
        resp = MagicMock()
        resp.ok = True
        resp.status_code = 200
        resp.json.return_value = {
            "registros": [{
                "radacctid": "999",
                "username": "cliente_dedicado",
                "framedipaddress": "198.51.100.25",
                "acctstarttime": "2026-11-18 06:00:00",
                "acctstoptime": "2026-11-18 06:15:00",
                "acctterminatecause": "Lost-Carrier",
                "nasipaddress": "192.0.2.1",
                "cnpj_cpf": "123.456.789-00",
                "senha": "segredo",
            }]
        }
        return resp

    with patch("clients.ixc.requests.Session.post", side_effect=falso_post):
        sessoes = cliente.buscar_sessoes_radius(ip="198.51.100.", prefixo_ip=True, rp=10)

    assert len(sessoes) == 1
    assert sessoes[0]["username"] == "cliente_dedicado"
    assert sessoes[0]["acctterminatecause"] == "Lost-Carrier"
    assert "cnpj_cpf" not in sessoes[0]
    assert "senha" not in sessoes[0]


def test_zabbix_pon_summary_classifica_loss_e_dyinggasp():
    zbx = ZabbixClient.__new__(ZabbixClient)

    def falso_call(method, params):
        if method == "host.get":
            return [{"hostid": "101", "host": "LAB-ZTE-OLT01", "name": "LAB-ZTE-OLT01", "status": "0"}]
        if method == "item.get":
            return [
                {"itemid": "1", "name": "PON gpon_1/1/1: ONUs PROVISIONADAS", "lastvalue": "40", "lastclock": "1700000000"},
                {"itemid": "2", "name": "PON gpon_1/1/1: ONUs ONLINE", "lastvalue": "30", "lastclock": "1700000000"},
                {"itemid": "3", "name": "PON gpon_1/1/1: ONUs LOSS", "lastvalue": "8", "lastclock": "1700000000"},
                {"itemid": "4", "name": "PON gpon_1/1/1: ONUs DYINGGASP", "lastvalue": "2", "lastclock": "1700000000"},
                {"itemid": "5", "name": "PON gpon_1/1/1: ONUs OFFLINE", "lastvalue": "0", "lastclock": "1700000000"},
            ]
        if method == "trigger.get":
            return [
                {
                    "triggerid": "t1",
                    "description": "Cliente: cli_los -> Esta down : -80",
                    "priority": "3",
                    "lastchange": "1700000000",
                    "items": [{"lastvalue": "-80"}],
                },
                {
                    "triggerid": "t2",
                    "description": "Cliente: cli_energia -> Esta down : -90",
                    "priority": "3",
                    "lastchange": "1700000000",
                    "items": [{"lastvalue": "-90"}],
                },
            ]
        return []

    zbx._call = falso_call
    res = zbx.get_pon_summary("LAB-ZTE-OLT01")
    assert res["totais"]["provisionadas"] == 40
    assert res["totais"]["loss"] == 8
    assert res["totais"]["dyinggasp"] == 2
    assert res["pons_afetadas"][0]["percentual_queda"] == 25.0
    assert res["clientes_ativos_por_motivo"]["LOS / Rompimento (-80)"] == 1
    assert res["clientes_ativos_por_motivo"]["DyingGasp / Energia (-90)"] == 1


def test_zabbix_pon_summary_infere_total_sem_item_provisionadas():
    zbx = ZabbixClient.__new__(ZabbixClient)

    def falso_call(method, params):
        if method == "host.get":
            return [{"hostid": "102", "host": "LAB-ZTE-OLT02", "name": "LAB-ZTE-OLT02", "status": "0"}]
        if method == "item.get":
            return [
                {"itemid": "1", "name": "PON gpon_olt-1/1/9: ONUs ONLINE", "lastvalue": "0", "lastclock": "1700000000"},
                {"itemid": "2", "name": "PON gpon_olt-1/1/9: ONUs LOSS", "lastvalue": "2", "lastclock": "1700000000"},
                {"itemid": "3", "name": "PON gpon_olt-1/1/9: ONUs DYINGGASP", "lastvalue": "1", "lastclock": "1700000000"},
                {"itemid": "4", "name": "PON gpon_olt-1/1/9: ONUs OFFLINE", "lastvalue": "1", "lastclock": "1700000000"},
            ]
        return []

    zbx._call = falso_call
    res = zbx.get_pon_summary("LAB-ZTE-OLT02")
    assert res["totais"]["provisionadas"] == 4
    assert res["pons_afetadas"][0]["provisionadas"] == 4
    assert res["pons_afetadas"][0]["percentual_queda"] == 100.0


def test_agente_streaming_function_calling_stateless_preserva_steps(monkeypatch):
    monkeypatch.delenv("NVIDIA_API_KEY", raising=False)
    assert resolver_modelo("helium")[0] == "gemini-4-helium"
    assert resolver_modelo("hydrogen")[0] == "gemini-4-helium"
    assert resolver_modelo("neon")[0] == "gemini-4-neon"
    assert resolver_modelo("invalido")[0] == "gemini-4-helium"

    chamadas_input = []

    def falso_create(**kwargs):
        # Copia profunda do input para validar histórico stateless entre rodadas
        chamadas_input.append(json.loads(json.dumps(kwargs["input"])))
        assert kwargs["store"] is False
        assert kwargs["stream"] is True

        if len(chamadas_input) == 1:
            return iter([
                SimpleNamespace(event_type="step.start", index=0, step=SimpleNamespace(type="thought")),
                SimpleNamespace(
                    event_type="step.delta",
                    index=0,
                    delta=SimpleNamespace(type="thought_summary", content=SimpleNamespace(text="Vou checar o IXC.")),
                ),
                SimpleNamespace(
                    event_type="step.delta",
                    index=0,
                    delta=SimpleNamespace(type="thought_signature", signature="sig_abc"),
                ),
                SimpleNamespace(
                    event_type="step.start",
                    index=1,
                    step=SimpleNamespace(type="function_call", id="fc_1", name="ixc_diagnosticar_cliente", arguments={}),
                ),
                SimpleNamespace(
                    event_type="step.delta",
                    index=1,
                    delta=SimpleNamespace(type="arguments_delta", arguments='{"termo": "cliente_teste"}'),
                ),
                SimpleNamespace(
                    event_type="interaction.completed",
                    interaction=SimpleNamespace(
                        status="requires_action",
                        steps=None,
                        usage={"total_input_tokens": 120, "total_output_tokens": 30, "total_tokens": 150},
                    ),
                ),
            ])
        return iter([
            SimpleNamespace(event_type="step.start", index=0, step=SimpleNamespace(type="model_output")),
            SimpleNamespace(
                event_type="step.delta",
                index=0,
                delta=SimpleNamespace(type="text", text="Cliente **online** no Radius."),
            ),
            SimpleNamespace(
                event_type="interaction.completed",
                interaction=SimpleNamespace(
                    status="completed",
                    steps=None,
                    usage={"total_input_tokens": 200, "total_output_tokens": 20, "total_tokens": 220},
                ),
            ),
        ])

    fake_client = SimpleNamespace(interactions=SimpleNamespace(create=falso_create))
    fake_tool_result = (True, json.dumps({"ok": True, "status_operacional": "ONLINE_NORMAL"}), "ONLINE_NORMAL")

    with patch("noc.agente_investigacao.executar_ferramenta", return_value=fake_tool_result) as mock_exec:
        eventos = list(
            investigar_streaming("Verifica cliente_teste", modelo="gemini-4-neon", client=fake_client)
        )

    mock_exec.assert_called_once_with("ixc_diagnosticar_cliente", {"termo": "cliente_teste"})
    tipos = [e["tipo"] for e in eventos]
    assert "pensamento" in tipos
    assert "ferramenta_inicio" in tipos
    assert "ferramenta_fim" in tipos
    assert "texto" in tipos
    concluido = next(e for e in eventos if e["tipo"] == "concluido")
    assert concluido["modelo"] == "gemini-4-neon"
    assert concluido["texto_completo"] == "Cliente **online** no Radius."
    assert concluido["tokens"]["total_tokens"] == 370

    # Verifica que na 2ª rodada o histórico stateless manteve thought+signature, function_call e function_result
    tipos_hist_r2 = [s["type"] for s in chamadas_input[1]]
    assert tipos_hist_r2 == ["user_input", "thought", "function_call", "function_result"]
    assert chamadas_input[1][1]["signature"] == "sig_abc"


def test_agente_trata_erro_402_com_mensagem_clara():
    class Fake402Error(Exception):
        status_code = 402

    def falha(**_kwargs):
        raise Fake402Error("Your prepayment credits are depleted.")

    fake_client = SimpleNamespace(interactions=SimpleNamespace(create=falha))
    eventos = list(investigar_streaming("Status agora", modelo="gemini-4-hydrogen", client=fake_client))
    erro = next(e for e in eventos if e["tipo"] == "erro")
    assert "HTTP 402" in erro["mensagem"]
    assert "Consultas Rápidas" in erro["mensagem"]


def test_painel_fastapi_rotas_e_sse(tmp_path, monkeypatch):
    import server.painel as painel

    monkeypatch.delenv("NVIDIA_API_KEY", raising=False)
    monkeypatch.setattr(painel, "store", ChatStore(tmp_path / "painel_test.sqlite3"))

    def falso_agente(pergunta, *, historico_mensagens=None, modelo=None, client=None, papel="admin"):
        yield {"tipo": "status", "texto": "Consultando..."}
        yield {"tipo": "texto", "delta": "Diagnóstico concluído."}
        yield {
            "tipo": "concluido",
            "modelo": modelo or "gemini-4-hydrogen",
            "texto_completo": "Diagnóstico concluído.",
            "ferramentas_usadas": [],
            "tokens": {"total_tokens": 90},
        }

    monkeypatch.setattr(painel, "investigar_streaming", falso_agente)

    client = TestClient(painel.app)
    assert client.get("/").status_code == 200
    fav = client.get("/favicon.ico")
    assert fav.status_code == 200
    assert "svg" in fav.headers.get("content-type", "")
    assert client.get("/api/health").json()["status"] == "ok"

    cfg = client.get("/api/config").json()
    assert cfg["modelo_padrao"] == "gemini-4-helium"
    assert {m["id"] for m in cfg["modelos"]} == {"gemini-4-helium", "gemini-4-neon"}

    criada = client.post("/api/conversas", json={"modelo": "gemini-4-helium"}).json()
    cid = criada["id"]

    with client.stream(
        "POST",
        f"/api/conversas/{cid}/mensagens",
        json={"conteudo": "Como está o POP Norte agora?", "modelo": "gemini-4-neon"},
    ) as resp:
        assert resp.status_code == 200
        linhas = [ln for ln in resp.iter_lines() if ln.startswith("data:")]

    assert any("Diagnóstico concluído." in ln for ln in linhas)
    conv_final = client.get(f"/api/conversas/{cid}").json()
    assert conv_final["titulo"] == "Como está o POP Norte agora"
    assert len(conv_final["mensagens"]) == 2
    assert conv_final["mensagens"][1]["conteudo"] == "Diagnóstico concluído."


def test_custos_calculo_tokens_e_agregacao_webhook_e_chat(tmp_path):
    from datetime import datetime
    from noc.consulta import FUSO
    from noc.custos import calcular_custo_tokens, resumo_consumo

    # Hydrogen: 100k in (40k em cache) + 2k out + 1k thought
    c = calcular_custo_tokens(
        "gemini-4-hydrogen",
        {
            "total_input_tokens": 100_000,
            "total_cached_tokens": 40_000,
            "total_output_tokens": 2_000,
            "total_thought_tokens": 1_000,
        },
        usd_brl=5.0,
    )
    # 60k * 1.50/1M = 0.09 | 40k * 0.075/1M = 0.003 | 3k * 7.50/1M = 0.0225 -> total 0.1155 USD -> R$ 0.5775
    assert abs(c["usd"] - 0.1155) < 1e-6
    assert abs(c["brl"] - 0.5775) < 1e-4

    # Agrega envios.jsonl + SQLite do chat
    envios = tmp_path / "envios.jsonl"
    envios.write_text(
        json.dumps({
            "quando": "2026-11-19T09:00:00",
            "origem": "ia",
            "tokens": {"total_input_tokens": 2000, "total_output_tokens": 200, "total_tokens": 2200},
        }) + "\n",
        encoding="utf-8",
    )
    store = ChatStore(tmp_path / "chat.sqlite3")
    conv = store.criar_conversa("Teste", modelo="gemini-4-neon")
    store.salvar_mensagem(
        conv["id"],
        "assistant",
        "OK",
        modelo="gemini-4-neon",
        tokens={"total_input_tokens": 10_000, "total_output_tokens": 500, "total_tokens": 10_500},
    )

    ref = datetime(2026, 11, 19, 10, 0, 0, tzinfo=FUSO)
    res_paid = resumo_consumo(
        envios_path=envios, chat_db_path=store.caminho, usd_brl=5.85, agora=ref, webhook_gratis=False
    )
    assert res_paid["ok"] is True
    assert res_paid["hoje"]["chamadas_webhook"] == 1
    assert res_paid["ultimos_30d"]["brl_webhook"] > 0
    assert res_paid["ultimos_30d"]["brl_painel"] > 0

    res_free = resumo_consumo(
        envios_path=envios, chat_db_path=store.caminho, usd_brl=5.85, agora=ref, webhook_gratis=True
    )
    assert res_free["webhook_free_tier"] is True
    assert res_free["ultimos_30d"]["brl_webhook"] == 0.0
    assert res_free["ultimos_30d"]["brl_webhook_economia"] > 0
    assert res_free["ultimos_30d"]["brl"] == res_free["ultimos_30d"]["brl_painel"]


def test_zabbix_buscar_hosts_por_hostgroup_sem_acento_e_multiplas_cidades():
    from noc.ferramentas_noc import executar_ferramenta, limpar_cache_hosts_zabbix

    limpar_cache_hosts_zabbix()
    fake_hosts = [
        {
            "hostid": "1",
            "host": "LAB-CA-ZTE-OLT01",
            "name": "LAB-CA-ZTE-OLT01",
            "status": "0",
            "interfaces": [{"ip": "198.51.100.10"}],
            "hostgroups": [{"name": "CIDADE ALFA"}, {"name": "OLT"}],
        },
        {
            "hostid": "2",
            "host": "LAB-PE-HW-PE01",
            "name": "LAB-PE-HW-PE01",
            "status": "0",
            "interfaces": [{"ip": "198.51.100.20"}],
            "hostgroups": [{"name": "PARAISO EXEMPLO"}, {"name": "BACKBONE"}],
        },
        {
            "hostid": "3",
            "host": "LAB-OT-HW-PE01",
            "name": "LAB-OT-HW-PE01",
            "status": "0",
            "interfaces": [{"ip": "198.51.100.30"}],
            "hostgroups": [{"name": "OUTRA LOCALIDADE"}],
        },
    ]

    fake_zbx = MagicMock()
    fake_zbx.__enter__.return_value = fake_zbx
    fake_zbx.get_hosts.return_value = fake_hosts

    with patch("clients.zabbix.ZabbixClient", return_value=fake_zbx):
        ok, raw, _ = executar_ferramenta(
            "zabbix_buscar_hosts",
            {"buscas": ["Cidade Álfá", "Paraíso Exemplo"]},
        )
        assert ok is True
        dados = json.loads(raw)
        nomes = [h["name"] for h in dados["hosts"]]
        assert nomes == ["LAB-CA-ZTE-OLT01", "LAB-PE-HW-PE01"]
        assert fake_zbx.get_hosts.call_count == 1

        # Segunda chamada deve reutilizar o cache em memória
        ok2, raw2, _ = executar_ferramenta("zabbix_buscar_hosts", {"busca": "Outra Localidade"})
        assert ok2 is True
        assert [h["name"] for h in json.loads(raw2)["hosts"]] == ["LAB-OT-HW-PE01"]
        assert fake_zbx.get_hosts.call_count == 1

    limpar_cache_hosts_zabbix()


def test_filtrar_eventos_inteligente_qualquer_termo_e_hostgroup():
    from noc.consulta import Evento
    from noc.ferramentas_noc import _filtrar_eventos_inteligente

    e1 = Evento(
        eventid="1",
        objectid="101",
        clock=1700000000,
        problema_ativo=True,
        severidade=4,
        host="LAB-CA-HW-PE01",
        host_tecnico="LAB-CA-HW-PE01",
        problema="Interface Eth-Trunk1 down",
        tags={"backbone": "1"},
    )
    e2 = Evento(
        eventid="2",
        objectid="102",
        clock=1700000010,
        problema_ativo=True,
        severidade=3,
        host="LAB-PE-ZTE-OLT01",
        host_tecnico="LAB-PE-ZTE-OLT01",
        problema="Atenuacao optica RX",
        tags={"backbone": "2"},
    )
    grupos_mapa = {
        "lab-ca-hw-pe01": "cidade alfa backbone",
        "lab-pe-zte-olt01": "paraiso exemplo olt",
    }

    # Lógica OU (qualquer_termo=True) casa ambas as cidades via hostgroup sem acento
    res_or = _filtrar_eventos_inteligente(
        [e1, e2],
        termos=["Cidade Alfa", "Paraíso Exemplo"],
        excluir=[],
        escopo="infra",
        qualquer_termo=True,
        grupos_por_host=grupos_mapa,
    )
    assert len(res_or) == 2

    # Lógica E (qualquer_termo=False) exige todos os termos no mesmo evento
    res_and = _filtrar_eventos_inteligente(
        [e1, e2],
        termos=["Cidade Alfa", "Paraíso Exemplo"],
        excluir=[],
        escopo="infra",
        qualquer_termo=False,
        grupos_por_host=grupos_mapa,
    )
    assert res_and == []


def test_truncar_saida_progressivo_preserva_mais_itens():
    from noc.ferramentas_noc import MAX_CHARS_RETORNO_FERRAMENTA, _truncar_saida

    itens = [
        {"idx": i, "host": f"LAB-HOST-{i:03d}", "detalhe": "X" * 350}
        for i in range(90)
    ]
    raw = _truncar_saida({"ok": True, "grupos": itens})
    assert len(raw) <= MAX_CHARS_RETORNO_FERRAMENTA
    parsed = json.loads(raw)
    assert parsed["ok"] is True
    # Preserva muito mais do que o antigo corte brusco de 15 itens
    assert len(parsed["grupos"]) >= 45
    assert "grupos_truncado" in parsed


def test_agente_execucao_paralela_e_aviso_incomplete():
    from noc.agente_investigacao import (
        MAX_CHAMADAS_FERRAMENTA,
        MAX_OUTPUT_TOKENS,
        MAX_RODADAS,
    )

    assert MAX_OUTPUT_TOKENS >= 16_384
    assert MAX_CHAMADAS_FERRAMENTA >= 24
    assert MAX_RODADAS >= 12

    chamadas_input = []

    def falso_create(**kwargs):
        assert kwargs["generation_config"]["max_output_tokens"] == MAX_OUTPUT_TOKENS
        chamadas_input.append(json.loads(json.dumps(kwargs["input"])))
        if len(chamadas_input) == 1:
            return iter([
                SimpleNamespace(
                    event_type="step.start",
                    index=0,
                    step=SimpleNamespace(
                        type="function_call",
                        id="fc_a",
                        name="zabbix_metricas_host",
                        arguments={"host": "LAB-HOST-A"},
                    ),
                ),
                SimpleNamespace(
                    event_type="step.start",
                    index=1,
                    step=SimpleNamespace(
                        type="function_call",
                        id="fc_b",
                        name="zabbix_metricas_host",
                        arguments={"host": "LAB-HOST-B"},
                    ),
                ),
                SimpleNamespace(
                    event_type="interaction.completed",
                    interaction=SimpleNamespace(
                        status="requires_action",
                        steps=None,
                        usage={"total_input_tokens": 100, "total_output_tokens": 40, "total_tokens": 140},
                    ),
                ),
            ])
        return iter([
            SimpleNamespace(event_type="step.start", index=0, step=SimpleNamespace(type="model_output")),
            SimpleNamespace(
                event_type="step.delta",
                index=0,
                delta=SimpleNamespace(type="text", text="Diagnóstico parcial..."),
            ),
            SimpleNamespace(
                event_type="interaction.completed",
                interaction=SimpleNamespace(
                    status="incomplete",
                    steps=None,
                    usage={"total_input_tokens": 200, "total_output_tokens": 50, "total_tokens": 250},
                ),
            ),
        ])

    fake_client = SimpleNamespace(interactions=SimpleNamespace(create=falso_create))

    def fake_exec(nome, args):
        return True, json.dumps({"ok": True, "host": args.get("host")}), f"ok {args.get('host')}"

    with patch("noc.agente_investigacao.executar_ferramenta", side_effect=fake_exec):
        eventos = list(
            investigar_streaming("Compare LAB-HOST-A e LAB-HOST-B", modelo="gemini-4-neon", client=fake_client)
        )

    fims = [e for e in eventos if e["tipo"] == "ferramenta_fim"]
    assert [f["call_id"] for f in fims] == ["fc_a", "fc_b"]
    # Ordem dos function_result no histórico deve respeitar fc_a depois fc_b
    fresults = [s for s in chamadas_input[1] if s.get("type") == "function_result"]
    assert [r["call_id"] for r in fresults] == ["fc_a", "fc_b"]

    concluido = next(e for e in eventos if e["tipo"] == "concluido")
    assert "limite máximo de tokens de saída" in concluido["texto_completo"]


def test_custos_cache_incremental_e_arquivo_rotacionado(tmp_path):
    from datetime import datetime
    from noc.consulta import FUSO
    from noc.custos import limpar_cache_custos, resumo_consumo

    limpar_cache_custos()
    envios = tmp_path / "envios.jsonl"
    rot = tmp_path / "envios_20261115_000000.jsonl"
    linha1 = json.dumps({
        "quando": "2026-11-18T10:00:00",
        "origem": "ia",
        "tokens": {"total_input_tokens": 1000, "total_output_tokens": 200, "total_tokens": 1200},
    })
    linha2 = json.dumps({
        "quando": "2026-11-19T10:00:00",
        "origem": "ia",
        "tokens": {"total_input_tokens": 2000, "total_output_tokens": 300, "total_tokens": 2300},
    })
    linha_rot = json.dumps({
        "quando": "2026-11-15T09:00:00",
        "origem": "ia",
        "tokens": {"total_input_tokens": 1500, "total_output_tokens": 100, "total_tokens": 1600},
    })

    envios.write_text(linha1 + "\n", encoding="utf-8")
    rot.write_text(linha_rot + "\n", encoding="utf-8")
    ref = datetime(2026, 11, 19, 12, 0, 0, tzinfo=FUSO)

    r1 = resumo_consumo(envios_path=envios, chat_db_path=tmp_path / "none.sqlite3", agora=ref, webhook_gratis=False)
    assert r1["ultimos_30d"]["chamadas_webhook"] == 2  # rot + linha1

    # Append incremental sem recriar arquivo
    with envios.open("a", encoding="utf-8") as f:
        f.write(linha2 + "\n")

    r2 = resumo_consumo(envios_path=envios, chat_db_path=tmp_path / "none.sqlite3", agora=ref, webhook_gratis=False)
    assert r2["ultimos_30d"]["chamadas_webhook"] == 3  # rot + linha1 + linha2
    assert r2["hoje"]["chamadas_webhook"] == 1
    limpar_cache_custos()


def test_zabbix_metricas_host_lote_e_cache_resolve_host():
    from noc.ferramentas_noc import executar_ferramenta, limpar_cache_hosts_zabbix

    limpar_cache_hosts_zabbix()
    fake_hosts = [
        {"hostid": "10", "host": "LAB-PE01", "name": "LAB-PE01", "status": "0", "interfaces": [], "hostgroups": []},
        {"hostid": "20", "host": "LAB-PE02", "name": "LAB-PE02", "status": "0", "interfaces": [], "hostgroups": []},
    ]
    fake_items = {
        "10": [{"name": "Interface XGE0/0/1: Bits sent", "lastvalue": "500000000", "units": "bps", "lastclock": "1700000000"}],
        "20": [{"name": "Interface XGE0/0/2: Outbound discards", "lastvalue": "42", "units": "eps", "lastclock": "1700000000"}],
    }

    fake_zbx = MagicMock()
    fake_zbx.__enter__.return_value = fake_zbx
    fake_zbx.get_hosts.return_value = fake_hosts
    fake_zbx.get_items.side_effect = lambda hid, **_kw: fake_items.get(str(hid), [])

    with patch("clients.zabbix.ZabbixClient", return_value=fake_zbx):
        ok, raw, resumo = executar_ferramenta(
            "zabbix_metricas_host",
            {
                "consultas": [
                    {"host": "LAB-PE01", "filtros": ["XGE0/0/1"]},
                    {"host": "LAB-PE02", "filtros": ["XGE0/0/2"]},
                ]
            },
        )
        assert ok is True
        dados = json.loads(raw)
        assert dados["modo"] == "lote"
        assert dados["total_hosts"] == 2
        assert dados["resultados"][0]["metricas"][0]["valor"] == "500.00 Mbps"
        assert dados["resultados"][1]["metricas"][0]["valor"] == "42 eps"
        assert "2/2" in resumo
        # resolve_host na rede não deve ser chamado porque ambos estavam no cache
        fake_zbx.resolve_host.assert_not_called()

    limpar_cache_hosts_zabbix()


def test_agente_retry_503_antes_de_emitir_texto():
    class Fake503(Exception):
        status_code = 503

    tentativas = {"n": 0}

    def falso_create(**_kwargs):
        tentativas["n"] += 1
        if tentativas["n"] == 1:
            raise Fake503("503 Service Unavailable")
        return iter([
            SimpleNamespace(event_type="step.start", index=0, step=SimpleNamespace(type="model_output")),
            SimpleNamespace(event_type="step.delta", index=0, delta=SimpleNamespace(type="text", text="Recuperado com sucesso.")),
            SimpleNamespace(
                event_type="interaction.completed",
                interaction=SimpleNamespace(
                    status="completed",
                    steps=None,
                    usage={"total_input_tokens": 50, "total_output_tokens": 10, "total_tokens": 60},
                ),
            ),
        ])

    fake_client = SimpleNamespace(interactions=SimpleNamespace(create=falso_create))
    with patch("noc.agente_investigacao.time.sleep") as mock_sleep:
        eventos = list(investigar_streaming("Teste retry", modelo="gemini-4-hydrogen", client=fake_client))

    assert tentativas["n"] == 2
    mock_sleep.assert_called_once()
    concluido = next(e for e in eventos if e["tipo"] == "concluido")
    assert concluido["texto_completo"] == "Recuperado com sucesso."


def test_poller_limpar_abertos_antigos_e_slug_consultar(tmp_path):
    import time
    from scripts.consultar import _slug
    from scripts.poller_zabbix import EstadoPoller

    assert _slug("Plantão noturno_20261203_0759") == "plantao_noturno_20261203_0759"
    assert _slug("Plantão diurno") == "plantao_diurno"

    est = EstadoPoller(tmp_path / "poller.sqlite3", lookback_min=5)
    agora = int(time.time())
    est.salvar_problema_aberto("old_1", {"_event_clock": agora - 45 * 86400, "event_name": "Antigo"})
    est.salvar_problema_aberto("new_1", {"_event_clock": agora - 3600, "event_name": "Recente"})

    removidos = est.limpar_abertos_antigos(max_idade_dias=30)
    assert removidos == 1
    assert est.problema_aberto("old_1") is None
    assert est.problema_aberto("new_1") is not None
    est.fechar()


def test_relatorios_plantao_janelas_e_path_traversal(tmp_path):
    from datetime import datetime
    import pytest
    from noc.consulta import FUSO
    from noc.relatorios import calcular_janela_plantao, validar_caminho_relatorio

    ref = datetime(2026, 12, 3, 14, 15, 0, tzinfo=FUSO)
    ini_n, fim_n, tit_n = calcular_janela_plantao("noturno", "2026-12-03", agora=ref)
    assert tit_n == "Plantão noturno"
    assert ini_n.strftime("%Y-%m-%d %H:%M:%S") == "2026-12-02 18:00:00"
    assert fim_n.strftime("%Y-%m-%d %H:%M:%S") == "2026-12-03 07:59:59"

    ini_d, fim_d, tit_d = calcular_janela_plantao("diurno", "2026-12-03", agora=ref)
    assert tit_d == "Plantão diurno"
    assert ini_d.strftime("%Y-%m-%d %H:%M:%S") == "2026-12-03 08:00:00"
    assert fim_d == ref  # limitado a agora pois o plantão diurno ainda está em andamento

    with pytest.raises(ValueError, match="ainda não iniciou"):
        calcular_janela_plantao("diurno", "2026-12-05", agora=ref)

    for invalido in ("../.env", "..\\segredo.md", "sub/rel.md", "arquivo.txt", ""):
        with pytest.raises(ValueError):
            validar_caminho_relatorio(invalido, tmp_path)


def test_painel_relatorios_plantao_gerar_listar_download_imprimir_excluir(tmp_path, monkeypatch):
    from datetime import datetime
    import server.painel as painel
    from noc.consulta import Evento, FUSO

    monkeypatch.setattr(painel, "PASTA_RELATORIOS", tmp_path)

    ts_ev = int(datetime(2026, 12, 3, 9, 30, 0, tzinfo=FUSO).timestamp())
    fake_eventos = [
        Evento(
            eventid="1001",
            objectid="5001",
            clock=ts_ev,
            problema_ativo=True,
            severidade=4,
            host="LAB-CORE-PE01",
            host_tecnico="LAB-CORE-PE01",
            problema="Interface Eth-Trunk1 | Uplink: Link down",
            tags={"backbone": "1"},
        ),
        Evento(
            eventid="1002",
            objectid="5002",
            clock=ts_ev + 60,
            problema_ativo=True,
            severidade=3,
            host="LAB-OLT01",
            host_tecnico="LAB-OLT01",
            problema="Cliente: cli_teste -> Esta down : -80",
            tags={},
        ),
    ]

    fake_zbx = MagicMock()
    client = TestClient(painel.app)

    with patch("clients.zabbix.ZabbixClient", return_value=fake_zbx):
        with patch("noc.relatorios.buscar_historico", return_value=(fake_eventos, [])):
            resp_gen = client.post(
                "/api/relatorios/gerar",
                json={"tipo": "diurno", "data": "2026-12-03", "escopo": "infra", "severidade_min": 2},
            )
    assert resp_gen.status_code == 201
    criado = resp_gen.json()
    arquivo = criado["arquivo"]
    assert arquivo.startswith("plantao_diurno_")
    assert arquivo.endswith("_infra.md")
    assert criado["estatisticas"]["infra"] == 1
    assert criado["estatisticas"]["clientes"] == 0

    # Listagem
    lista = client.get("/api/relatorios").json()
    assert lista["ok"] is True
    assert any(r["arquivo"] == arquivo for r in lista["relatorios"])

    # Leitura
    lido = client.get(f"/api/relatorios/{arquivo}").json()
    assert "LAB-CORE-PE01" in lido["conteudo_md"]
    assert "cli_teste" not in lido["conteudo_md"]

    # Download .md
    dl = client.get(f"/api/relatorios/{arquivo}/download")
    assert dl.status_code == 200
    assert "attachment" in dl.headers.get("content-disposition", "")
    assert "LAB-CORE-PE01" in dl.text

    # Impressão / PDF (sem script inline — compatível com CSP script-src 'self')
    imp = client.get(f"/api/relatorios/{arquivo}/imprimir?auto=1")
    assert imp.status_code == 200
    assert "text/html" in imp.headers.get("content-type", "")
    assert "@media print" in imp.text
    assert 'data-auto-print="1"' in imp.text
    assert '/static/print_init.js' in imp.text
    assert "LAB-CORE-PE01" in imp.text
    assert "Interface Eth-Trunk1 | Uplink: Link down" in imp.text

    # Bloqueio de arquivo inválido
    assert client.get("/api/relatorios/invalido.txt").status_code == 400

    # Exclusão
    assert client.delete(f"/api/relatorios/{arquivo}").status_code == 200
    assert client.get(f"/api/relatorios/{arquivo}").status_code == 404


def test_ravicor_olts_ferramenta_resumo_e_olt_sem_acento():
    from noc.ferramentas_noc import executar_ferramenta

    fake_ravi = MagicMock()
    fake_ravi.__enter__.return_value = fake_ravi
    fake_ravi.list_olts.return_value = [
        {"id": 10, "name": "OLT CIDADE EXEMPLO", "ip": "198.51.100.10", "brand": "ZTE", "sync_date": "2026-12-14 10:00:00"}
    ]
    fake_ravi.olts_down.return_value = {"total": 0, "olts": []}
    fake_ravi.olt_incidents.return_value = {
        "total": 1,
        "incidents": [{
            "id": 99,
            "olt_id": 10,
            "olt_name": "OLT CIDADE EXEMPLO",
            "slot": 1,
            "pon": 4,
            "cause": "power_off",
            "status": "open",
            "detected_at": "2026-12-14T08:00:00-04:00",
            "resolved_at": None,
            "onts_affected": 2,
            "onts_total": 30,
            "onts": [
                {"ont": "1", "serial": "ZTEG00000001", "state": "power_off", "description": "cli_lab1"},
                {"ont": "2", "serial": "ZTEG00000002", "state": "offline", "description": "cli_lab2"},
            ],
        }],
    }
    fake_ravi.olt_status_summary.return_value = {
        "total_onts": 300,
        "status_counts": {"online": 280, "offline": 10, "break": 5, "low-signal": 5},
    }
    fake_ravi.olt_low_signal.return_value = {
        "total": 1,
        "onts": [{
            "olt_name": "OLT CIDADE EXEMPLO",
            "slot": 1,
            "pon": 4,
            "ont": "3",
            "ns": "ZTEG00000003",
            "description": "cli_lab3",
            "rx_ont": -29.5,
            "tx_ont": 2.1,
            "rx_olt": -28.0,
            "distance": 4200,
            "status": "low-signal",
        }],
    }

    with patch("clients.ravicor.RavicorClient", return_value=fake_ravi):
        ok1, raw1, res1 = executar_ferramenta("ravicor_olts", {"modo": "resumo"})
        assert ok1 is True
        d1 = json.loads(raw1)
        assert d1["total_olts"] == 1
        assert d1["incidentes_pon"][0]["estados_atuais"] == {"power_off": 1, "offline": 1}
        assert "1 OLTs" in res1

        ok2, raw2, _ = executar_ferramenta("ravicor_olts", {"modo": "olt", "olt": "Cidáde Exemplo"})
        assert ok2 is True
        d2 = json.loads(raw2)
        assert d2["total_onts"] == 300
        assert d2["contagem_status"]["break"] == 5

        ok3, raw3, _ = executar_ferramenta("ravicor_olts", {"modo": "sinal_baixo", "olt": "Cidade Exemplo"})
        assert ok3 is True
        d3 = json.loads(raw3)
        assert d3["total_filtrado"] == 1
        assert d3["onts"][0]["rx_ont_dbm"] == -29.5


def test_ravicor_flow_ferramenta_resumo_filtra_ativas_e_formata_bps():
    from noc.ferramentas_noc import executar_ferramenta

    fake_ravi = MagicMock()
    fake_ravi.__enter__.return_value = fake_ravi
    fake_ravi.flow_overview.return_value = {
        "collector_online": True,
        "collector_version": "1.5.7",
        "snapshot_age_sec": 1,
        "flows_per_sec": 3000,
        "total_in_bps": 55_000_000_000,
        "total_out_bps": 54_000_000_000,
        "exporters_active": 5,
        "exporters_total": 5,
        "prefixes_monitored": 37,
    }
    fake_ravi.flow_anomalies.return_value = [
        {
            "id": 1, "tipo": "interface", "direcao": "out", "label": "LAB-EDGE01 · UPLINK",
            "baseline_bps": 100_000_000, "atual_bps": 500_000_000, "sigma": 9.5,
            "severidade": "warning", "status": "ativa", "inicio": "2026-12-14 10:00:00", "fim": None,
        },
        {
            "id": 2, "tipo": "interface", "direcao": "in", "label": "LAB-EDGE01 · OLD",
            "baseline_bps": 100_000_000, "atual_bps": 150_000_000, "sigma": 3.0,
            "severidade": "info", "status": "resolvida", "inicio": "2026-12-13 10:00:00", "fim": "2026-12-13 10:15:00",
        },
    ]
    fake_ravi.flow_events.return_value = [
        {
            "id": 50, "exportador_id": 1, "vetor": "udp_flood", "direcao": "entrada", "proto": "UDP",
            "src_ip": "198.51.100.5", "dst_ip": "203.0.113.10", "dst_porta": 53,
            "peak_bps": 1_200_000_000, "peak_pps": 300_000, "severidade": "critical",
            "status": "resolvido", "mitigado": True, "inicio": "2026-12-14 09:00:00",
        }
    ]
    fake_ravi.flow_mitigations.return_value = []

    with patch("clients.ravicor.RavicorClient", return_value=fake_ravi):
        ok, raw, resumo = executar_ferramenta("ravicor_flow", {"modo": "resumo"})
        assert ok is True
        d = json.loads(raw)
        assert d["trafego_in"] == "55.00 Gbps"
        # Só anomalias ativas no resumo (não mistura resolvida!)
        assert d["anomalias_ativas_total"] == 1
        assert d["anomalias_ativas"][0]["atual"] == "500.00 Mbps"
        assert d["ultimos_eventos_ddos"][0]["pico_bps"] == "1.20 Gbps"
        assert d["ultimos_eventos_ddos"][0]["pico_pps"] == "300.0 kpps"
        assert "55.00 Gbps" in resumo


def test_ravicor_concentradoras_resumo_usuario_e_offline():
    from noc.ferramentas_noc import executar_ferramenta

    fake_ravi = MagicMock()
    fake_ravi.__enter__.return_value = fake_ravi
    fake_ravi.list_concentradoras.return_value = [
        {"id": 2, "nome": "LAB-BRAS-01", "ip": "198.51.100.3", "status_descricao": "Normal", "ultima_sincronizacao": "2026-12-14 10:40:00"}
    ]
    fake_ravi.concentradora_statistics.return_value = {
        "total_concentradoras": 1,
        "total_usuarios_pppoe": 1000,
        "usuarios_online": 980,
        "usuarios_offline": 20,
        "top_concentradoras": [{"id": 2, "nome": "LAB-BRAS-01", "usuarios_online": 980}],
    }
    fake_ravi.concentradora_user_details.side_effect = lambda u, cid: (
        {
            "success": True,
            "data": {
                "concentradora_id": cid,
                "concentradora_nome": "LAB-BRAS-01",
                "username": u,
                "status": "online",
                "ip": "100.64.0.10",
                "vlan": "100",
                "download_bytes": 500_000_000,
                "upload_bytes": 120_000_000,
                "ping_ms": 4.2,
                "jitter_ms": 0.5,
                "packet_loss": 0.0,
                "linkdown_count": 1,
                "data_desconexao": None,
            },
        }
        if u == "cli_lab@provedor"
        else {"success": False}
    )
    fake_ravi.concentradora_user_history.return_value = {"success": True, "data": [{"inicio": "2026-12-14 08:00:00"}]}
    fake_ravi.concentradora_users.return_value = [
        {"username": "cli_off@provedor", "ip": "100.64.0.11", "vlan": "101", "data_desconexao": "2026-12-14 09:00:00", "download_bytes": 1000, "upload_bytes": 500}
    ]

    with patch.dict("os.environ", {"NOC_PPPOE_REALM": "provedor"}), \
         patch("clients.ravicor.RavicorClient", return_value=fake_ravi):
        ok1, raw1, res1 = executar_ferramenta("ravicor_concentradoras", {"modo": "resumo"})
        assert ok1 is True
        assert json.loads(raw1)["usuarios_online"] == 980
        assert "980 online" in res1

        ok2, raw2, _ = executar_ferramenta("ravicor_concentradoras", {"modo": "usuario", "username": "cli_lab"})
        assert ok2 is True
        d2 = json.loads(raw2)
        assert d2["total_encontrados"] == 1
        assert d2["sessoes"][0]["ping_ms"] == 4.2
        assert d2["sessoes"][0]["download"] == "500.0 MB"

        ok3, raw3, _ = executar_ferramenta("ravicor_concentradoras", {"modo": "offline", "termo": "cli_off"})
        assert ok3 is True
        assert json.loads(raw3)["total_offline_filtrado"] == 1


def test_ravicor_infra_servicos_alertas_ipdocs_dns_e_servicos():
    from noc.ferramentas_noc import executar_ferramenta

    fake_ravi = MagicMock()
    fake_ravi.__enter__.return_value = fake_ravi
    fake_ravi.device_status_summary.return_value = {"total_devices": 50, "total_sensors": 500, "status_counts": {"ok": 490, "critical": 10}}
    fake_ravi.device_alerts.return_value = {
        "active_count": 1,
        "alerts": [{"id": 1, "date": "2026-12-14 10:00:00", "device_name": "LAB-SW01", "device_ip": "198.51.100.1", "sensor_name": "Ping", "type_text": "Offline", "tag": "ping", "messages": ["Sem resposta"]}],
    }
    fake_ravi.ipdocs_list.return_value = {
        "success": True, "total": 1, "ips_em_rbl": 1,
        "data": [{"id": 1, "nome": "LAB-AS", "bloco": "203.0.113.0", "mascara": "24", "total_ips": 256, "ips_usados": 10, "ocupacao": 3.9, "ultima_verificacao": "2026-12-14 06:00:00"}],
    }
    fake_ravi.ipdocs_ips.return_value = [
        {"id": 7, "ip": "203.0.113.5", "em_rbl": 1, "status": "ativo", "criticidade": "alta", "hostname": "mail.example", "uso": "cgnat"},
        {"id": 8, "ip": "203.0.113.6", "em_rbl": 0, "status": "ativo", "criticidade": "baixa", "hostname": "", "uso": ""},
    ]
    fake_ravi.ipdocs_ip_get.return_value = {"id": 7, "endereco_ip": "203.0.113.5", "em_rbl": 1}
    fake_ravi.dns_recursive.return_value = {"service_status": {"unbound_active": True}, "current_metrics": {"queries_per_second": 25.0}}
    fake_ravi.dns_authoritative.return_value = {
        "servico": "unbound",
        "authoritative": [{"domain": "example.net.br", "dnssec": {"keytag": ""}, "entries": [{"name": "ns1", "type": "A", "value": "203.0.113.10"}]}],
    }
    fake_ravi.services_list.return_value = {
        "success": True, "ativo": 1, "total": 2, "alertas_abertos": 3,
        "data": [{"id": 1, "nome": "PIX Exemplo", "categoria": "Pagamentos", "slug": "pix"}],
    }
    fake_ravi.services_config.return_value = {"minha_uf": "MS"}

    with patch("clients.ravicor.RavicorClient", return_value=fake_ravi):
        ok1, raw1, _ = executar_ferramenta("ravicor_infra_servicos", {"modo": "alertas"})
        assert ok1 is True and json.loads(raw1)["total_alertas_ativos"] == 1

        ok2, raw2, _ = executar_ferramenta("ravicor_infra_servicos", {"modo": "ipdocs_rbl", "ip": "203.0.113.5"})
        assert ok2 is True
        d2 = json.loads(raw2)
        assert d2["detalhe_ip"]["endereco_ip"] == "203.0.113.5"
        assert d2["total_filtrado"] == 1

        ok3, raw3, _ = executar_ferramenta("ravicor_infra_servicos", {"modo": "dns"})
        assert ok3 is True and json.loads(raw3)["recursivo_status"]["unbound_active"] is True

        ok4, raw4, _ = executar_ferramenta("ravicor_infra_servicos", {"modo": "servicos", "termo": "pix"})
        assert ok4 is True and json.loads(raw4)["servicos"][0]["slug"] == "pix"


def test_painel_rotas_rapidas_flow_e_ravicor(monkeypatch):
    import server.painel as painel

    chamadas = []

    def falso_exec(nome, args):
        chamadas.append((nome, args))
        return True, json.dumps({"ok": True, "tool": nome, "args": args}), "ok"

    monkeypatch.setattr(painel, "executar_ferramenta", falso_exec)
    client = TestClient(painel.app)

    r1 = client.get("/api/rapido/flow?modo=ao_vivo&termo=EDGE")
    assert r1.status_code == 200 and r1.json()["tool"] == "ravicor_flow"

    r2 = client.get("/api/rapido/ravicor-olts?modo=sinal_baixo&olt=LAB")
    assert r2.status_code == 200 and r2.json()["tool"] == "ravicor_olts"

    r3 = client.get("/api/rapido/ravicor-rede?modo=bras")
    assert r3.status_code == 200 and r3.json()["tool"] == "ravicor_concentradoras"

    r4 = client.get("/api/rapido/ravicor-rede?modo=rbl&termo=203.0.113.5")
    assert r4.status_code == 200 and r4.json()["tool"] == "ravicor_infra_servicos"
    assert r4.json()["args"]["ip"] == "203.0.113.5"

    # Modo inválido rejeitado pelo FastAPI (422)
    assert client.get("/api/rapido/flow?modo=mitigate").status_code == 422


def test_system_prompt_estatico_para_prefix_cache_e_schemas_intactos():
    from datetime import datetime
    from noc.agente_investigacao import _instrucao_sistema_chat, _montar_historico_inicial
    from noc.ferramentas_noc import ROTULOS_FERRAMENTAS, TOOLS_DECLARATIONS, _HANDLERS

    s1 = _instrucao_sistema_chat()
    s2 = _instrucao_sistema_chat()
    assert s1 == s2
    assert "Data e hora atuais:" not in s1

    hist = [
        {"papel": "user", "conteudo": "Pergunta antiga"},
        {"papel": "assistant", "conteudo": "Resposta antiga"},
    ]
    steps = _montar_historico_inicial(hist, "Pergunta nova", agora=datetime(2026, 12, 18, 14, 30))
    assert steps[0]["content"][0]["text"] == "Pergunta antiga"
    assert steps[1]["content"][0]["text"] == "Resposta antiga"
    assert steps[2]["content"][0]["text"].startswith("[Data/hora atual: 18/12/2026 14:30")
    assert steps[2]["content"][0]["text"].endswith("Pergunta nova")

    nomes = {t["name"] for t in TOOLS_DECLARATIONS}
    assert nomes == set(_HANDLERS) == set(ROTULOS_FERRAMENTAS)
    assert len(nomes) == 20


def test_ravicor_cache_erros_sanitizados_e_disjuntor(monkeypatch):
    import pytest
    import requests
    from clients.ravicor import RavicorClient, RavicorErro, limpar_cache_ravicor

    limpar_cache_ravicor()
    monkeypatch.setenv("RAVICOR_URL", "https://ravi-interno.example.com/api/api.php")
    monkeypatch.setenv("RAVICOR_TOKEN", "segredo_ravi_123")

    ok_resp = MagicMock(status_code=200, ok=True)
    ok_resp.json.return_value = {"olts": [{"id": 1, "name": "OLT-1"}]}

    with patch("clients.ravicor.requests.Session.post", return_value=ok_resp) as post:
        with RavicorClient() as c1, RavicorClient() as c2:
            assert len(c1.list_olts()) == 1
            assert len(c2.list_olts()) == 1
        assert post.call_count == 1

    # Erro 500 e timeout não vazam URL nem token; após 3 falhas abre disjuntor
    limpar_cache_ravicor()
    err_resp = MagicMock(status_code=502, ok=False)
    with patch("clients.ravicor.requests.Session.post", side_effect=[err_resp, requests.Timeout("x"), requests.Timeout("y")]) as post_err:
        with RavicorClient() as cli:
            for _ in range(3):
                with pytest.raises(RavicorErro) as exc:
                    cli.get_capabilities()
                assert "ravi-interno" not in str(exc.value)
                assert "segredo_ravi_123" not in str(exc.value)
            # 4ª chamada bloqueada pelo disjuntor sem bater na rede
            with pytest.raises(RavicorErro) as exc_cd:
                cli.get_capabilities()
            assert "pausa" in str(exc_cd.value)
        assert post_err.call_count == 3
    limpar_cache_ravicor()


def test_zabbix_erros_sanitizados_disjuntor_e_telegram_repr(monkeypatch):
    import pytest
    import requests
    from clients.telegram import TelegramClient
    from clients.zabbix import ZabbixErro, limpar_estado_zabbix

    limpar_estado_zabbix()
    monkeypatch.setenv("ZABBIX_URL", "https://zbx-interno.example.com/api_jsonrpc.php")
    monkeypatch.setenv("ZABBIX_TOKEN", "segredo_zbx_456")

    with patch("clients.zabbix.requests.Session.post", side_effect=requests.Timeout("t")) as post_z:
        with ZabbixClient() as zbx:
            for _ in range(3):
                with pytest.raises(ZabbixErro) as exc:
                    zbx.get_hosts(limit=1)
                assert "zbx-interno" not in str(exc.value)
                assert "segredo_zbx_456" not in str(exc.value)
            with pytest.raises(ZabbixErro) as exc_cd:
                zbx.get_hosts(limit=1)
            assert "pausa" in str(exc_cd.value)
        assert post_z.call_count == 3
    limpar_estado_zabbix()

    tg = TelegramClient(token="123456:SEGREDO_TG")
    assert "SEGREDO_TG" not in repr(tg)

