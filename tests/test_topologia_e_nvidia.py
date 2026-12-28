from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from noc import agente_investigacao, analyzer, custos, llm_provider, topologia
from noc.correlator import correlacionar
from noc.ferramentas_noc import TOOLS_DECLARATIONS, executar_ferramenta
from noc.parser import PROBLEMA, Alerta
from server import painel


MD_TOPOLOGIA_SINTETICA = """# Base de Conhecimento — Operadora Exemplo
Data de consolidação: **20/12/2026**
ASN principal **64512**

## 4. Inventário de equipamentos
| Equipamento | IP | Papel | Validação |
|---|---|---|---|
| CORE-A-HUAWEI-PE01 | 192.0.2.1 | PE | OK |
| CORE-A-HUAWEI-EDGE01 | 192.0.2.21 | EDGE | OK |
| POP-B-HUAWEI-PE01 | 192.0.2.11 | PE | OK |
| POP-C-HUAWEI-PE01 | 192.0.2.40 | PE | OK |

## 5. Adjacências OSPF e enlaces
| Origem | Interface | Descrição | Vizinho | Custo | Estado |
|---|---|---|---|---|---|
| POP-B-HUAWEI-PE01 | Eth-Trunk6 | MPLS-POPB-CWDM | CORE-A-HUAWEI-PE01 | 10 | Full |
| POP-B-HUAWEI-PE01 | XGigabitEthernet0/0/2 | BACKUP-POPC | POP-C-HUAWEI-PE01 | 50 | Full |

### 5.1 Ligações sem LLDP comprovado
| Ponta A | Portador A | Ponta B | Portador B | Base | Full bilateral |
|---|---|---|---|---|---|
| POP-B-HUAWEI-PE01 | Eth-Trunk6 | CORE-A-HUAWEI-PE01 | 100GE0/1/1 | OSPF | Sim |

## 6. Bordas, BGP e Capacidades
### 6.1 Capacidades e grupos compartilhados
| ID | Categoria | Operadora | Escopo | Gbps | Porta até Gbps | Entrega | Registros BGP |
|---|---|---|---|---|---|---|---|
| CAP-IX1 | IX | IX Exemplo | DC1 | 100 | 100 | Vlanif672 | 2 |

### 6.2 Sessões BGP externas
| EDGE | AF | Peer | ASN | Descrição | Interface | Grupo | Estado |
|---|---|---|---|---|---|---|---|
| CORE-A-HUAWEI-EDGE01 | IPv4 | 203.0.113.1 | 64500 | IX Exemplo RS1 | Eth-Trunk10.672 | CAP-IX1 | Established |
| CORE-A-HUAWEI-EDGE01 | IPv4 | 198.51.100.2 | 65001 | Peer Admin | Eth-Trunk10.900 | — | Idle(Admin) |

## 7. Serviços críticos e PPPoE
### 7.1 PPPoE e OLTs
| Referência | PE IP | Porta | VLAN transporte | PW | S-VLAN | C-VLAN | BNGs |
|---|---|---|---|---|---|---|---|
| POP-C Norte | 192.0.2.40 | XGE0/0/10 | 618 | 618 | 618 | 100 | BNG-A, BNG-B, BNG-C (futuro) |
| POP-B Central | 192.0.2.11 | XGE0/0/20 | 301 | 301 | 301 | 200 | BNG-A, BNG-B |

| BNG IP | BAS | User VLAN | Virtual-Template |
|---|---|---|---|
| 198.51.100.4 | Eth-Trunk1.618 | 618 | 1 |

### 7.2 CGNAT A10
- **VRID1**: BNG-A ativo
- **VRID2**: BNG-B ativo

## 8. Regras práticas de correlação
### R01 — Prioridade de camada física
- **Regra**: Queda óptica ou física explica queda OSPF e BGP no mesmo enlace.
- **Não concluir**: Não culpar protocolo sem checar camada física.

### R08 — Visibilidade não é queda
- **Regra**: Nodata ou falha SNMP indica monitoramento sem leitura.
- **Não concluir**: Não declarar equipamento fora sem teste complementar.

## 10. Pendências e aliases
| Tipo | Equipamento | Detalhe |
|---|---|---|
| inventory_name_changed | CORE-A-HUAWEI-EDGE01 | {"old": "OLD-EDGE-HUAWEI-01", "observed": "CORE-A-HUAWEI-EDGE01"} |
| duplicate_bgp_router_id | CORE-A-HUAWEI-PE01 | {"router_id": "192.0.2.1", "devices": ["192.0.2.1", "192.0.2.11"]} |
"""


# ---------------------------------------------------------------------------
# noc/topologia.py + ferramenta noc_consultar_topologia
# ---------------------------------------------------------------------------


def test_topologia_parser_consultas_e_correlacao(tmp_path: Path):
    topologia.limpar_cache_topologia()
    arq = tmp_path / "topo.md"
    arq.write_text(MD_TOPOLOGIA_SINTETICA, encoding="utf-8")

    try:
        base = topologia.carregar_topologia(arq)
        assert base.disponivel is True
        assert base.data_consolidacao == "20/12/2026"
        assert base.asn == "64512"
        assert len(base.equipamentos) == 4
        assert len(base.ospf_links) == 2
        assert len(base.links_sem_lldp) == 1
        assert len(base.capacidades) == 1
        assert len(base.bgp_peers) == 2
        assert len(base.pppoe_olts) == 2
        assert len(base.bng_bas) == 1
        assert "R01" in base.regras and "R08" in base.regras
        assert base.aliases.get("old-edge-huawei-01") == "CORE-A-HUAWEI-EDGE01"

        # Consulta de equipamento por hostname e por alias registrado na tabela de pendências
        eq_pop = topologia.consultar_equipamento("POP-B-HUAWEI-PE01", base=base)
        assert eq_pop["ok"] is True
        assert eq_pop["equipamento"]["ip"] == "192.0.2.11"
        assert len(eq_pop["ospf_saida"]) == 2
        assert len(eq_pop["router_id_duplicado"]) == 1

        eq_old = topologia.consultar_equipamento("OLD-EDGE-HUAWEI-01", base=base)
        assert eq_old["ok"] is True
        assert eq_old["equipamento"]["nome"] == "CORE-A-HUAWEI-EDGE01"
        assert "Alias histórico" in eq_old["nota_alias"]

        # Uplinks / capacidades / BGP
        upl = topologia.consultar_uplinks("CAP-IX1", base=base)
        assert upl["ok"] is True
        assert len(upl["capacidades"]) == 1
        assert upl["total_peers_encontrados"] == 1

        # PPPoE com BNG futuro
        pp = topologia.consultar_pppoe("POP-C Norte", base=base)
        assert pp["ok"] is True
        assert pp["total"] == 1
        assert pp["servicos_pppoe"][0]["tls_futuro"] is True
        assert pp["servicos_pppoe"][0]["bngs_ativos"] == ["BNG-A", "BNG-B"]

        # Regras e serviços
        regra = topologia.consultar_regra("R08", base=base)
        assert regra["ok"] is True
        assert regra["regra"]["codigo"] == "R08"

        serv = topologia.consultar_servicos("A10", base=base)
        assert serv["ok"] is True
        assert serv["total"] == 1

        # Contexto para correlação de incidente (OSPF + peer Idle(Admin) + Router-ID duplicado)
        corr = correlacionar([
            Alerta(
                status=PROBLEMA,
                equipamento="POP-B-HUAWEI-PE01",
                ip="192.0.2.11",
                problema="Interface Eth-Trunk6: High inbound error rate",
                inicio=datetime(2026, 12, 21, 9, 0, 0),
                tags={"backbone": "1"},
                origem="ZABBIX",
            ),
            Alerta(
                status=PROBLEMA,
                equipamento="OLD-EDGE-HUAWEI-01",
                ip="192.0.2.21",
                problema="BGP peer 198.51.100.2 down",
                inicio=datetime(2026, 12, 21, 9, 0, 5),
                tags={"edge": "1"},
                origem="ZABBIX",
            ),
        ])
        ctx = topologia.contexto_topologico_para_correlacao(corr, base=base)
        assert ctx
        assert any(d["nome"] == "POP-B-HUAWEI-PE01" for d in ctx["dispositivos"])
        assert any(e["vizinho"] == "CORE-A-HUAWEI-PE01" for e in ctx["enlaces_ospf"])
        assert any("Idle(Admin)" in a for a in ctx["alertas_topologia"])
        assert any("Router-ID duplicado" in a for a in ctx["alertas_topologia"])

        # Base ausente degrada de forma segura
        ausente = topologia.carregar_topologia(tmp_path / "nao_existe.md")
        assert ausente.disponivel is False
        assert topologia.contexto_topologico_para_correlacao(corr, base=ausente) == {}
    finally:
        topologia.limpar_cache_topologia()


def test_ferramenta_noc_consultar_topologia_integrada(tmp_path: Path, monkeypatch):
    topologia.limpar_cache_topologia()
    arq = tmp_path / "topo.md"
    arq.write_text(MD_TOPOLOGIA_SINTETICA, encoding="utf-8")
    monkeypatch.setenv("NOC_TOPOLOGY_FILE", str(arq))
    try:
        ok, raw, resumo = executar_ferramenta("noc_consultar_topologia", {"modo": "resumo"})
        assert ok is True
        dados = json.loads(raw)
        assert dados["ok"] is True
        assert dados["totais"]["equipamentos"] == 4
        assert resumo

        ok2, raw2, _ = executar_ferramenta(
            "noc_consultar_topologia",
            {"modo": "equipamento", "termo": "POP-B-HUAWEI-PE01"},
        )
        assert ok2 is True
        assert json.loads(raw2)["ok"] is True
    finally:
        topologia.limpar_cache_topologia()


# ---------------------------------------------------------------------------
# noc/llm_provider.py
# ---------------------------------------------------------------------------


def test_llm_provider_tools_json_e_splitter():
    convertidas = llm_provider.converter_tools_para_openai(TOOLS_DECLARATIONS)
    assert len(convertidas) == len(TOOLS_DECLARATIONS)
    assert all(t["type"] == "function" and "name" in t["function"] for t in convertidas)

    bruto = "<think>raciocinio interno\nseguro</think>\n```json\n{\"causa_raiz_provavel\": \"ok\"}\n```"
    assert llm_provider.extrair_json_resposta(bruto) == '{"causa_raiz_provavel": "ok"}'

    uso = llm_provider.normalizar_usage_openai({
        "prompt_tokens": 120,
        "completion_tokens": 45,
        "total_tokens": 165,
        "prompt_tokens_details": {"cached_tokens": 20},
        "completion_tokens_details": {"reasoning_tokens": 15},
    })
    assert uso["total_input_tokens"] == 120
    assert uso["total_output_tokens"] == 45
    assert uso["total_cached_tokens"] == 20
    assert uso["total_thought_tokens"] == 15
    assert uso["total_tokens"] == 165


def test_chamar_nvidia_json_fallback_response_format_e_segredo_protegido(monkeypatch):
    segredo = "test-nvidia-secret-key-unit-999"
    monkeypatch.setenv("NVIDIA_API_KEY", segredo)
    monkeypatch.setenv("NVIDIA_BASE_URL", "https://integrate.api.nvidia.com/v1")

    payloads_enviados: list[dict] = []

    def falso_post(url, json, headers, timeout, allow_redirects=True):  # noqa: A002
        assert allow_redirects is False
        assert headers["Authorization"] == f"Bearer {segredo}"
        payloads_enviados.append(dict(json))
        resp = MagicMock()
        if len(payloads_enviados) == 1:
            # 1ª tentativa retorna 400 por response_format -> deve repetir sem response_format
            resp.ok = False
            resp.status_code = 400
            resp.json.return_value = {"error": {"message": "response_format unsupported"}}
            return resp
        resp.ok = True
        resp.status_code = 200
        resp.json.return_value = {
            "choices": [{"message": {"content": '<think>ok</think>{"causa_raiz_provavel":"ok"}'}}],
            "usage": {"prompt_tokens": 50, "completion_tokens": 10, "total_tokens": 60},
        }
        return resp

    sess = MagicMock()
    sess.post.side_effect = falso_post

    txt, usage = llm_provider.chamar_nvidia_json(
        "teste",
        system_instruction="sys",
        modelo="meta/llama-3.3-70b-instruct",
        retries=1,
        session=sess,
    )
    assert txt == '{"causa_raiz_provavel":"ok"}'
    assert usage["total_tokens"] == 60
    assert "response_format" in payloads_enviados[0]
    assert "response_format" not in payloads_enviados[1]

    # Erro HTTP nunca vaza a chave
    resp_err = MagicMock()
    resp_err.ok = False
    resp_err.status_code = 401
    resp_err.json.return_value = {"error": {"message": "Unauthorized"}}
    sess_err = MagicMock()
    sess_err.post.return_value = resp_err
    with pytest.raises(llm_provider.NvidiaErro) as exc_info:
        llm_provider.chamar_nvidia_json("teste", system_instruction="sys", retries=0, session=sess_err)
    assert segredo not in str(exc_info.value)
    assert exc_info.value.status_code == 401


def test_stream_nvidia_chat_sse_think_e_tool_calls(monkeypatch):
    monkeypatch.setenv("NVIDIA_API_KEY", "nvapi-test-stream")

    linhas_sse = [
        'data: {"choices":[{"delta":{"content":"<thi"}}]}'.encode("utf-8"),
        'data: {"choices":[{"delta":{"content":"nk>analisando</thi"}}]}'.encode("utf-8"),
        'data: {"choices":[{"delta":{"content":"nk>Diagnóstico óptico."}}]}'.encode("utf-8"),
        (
            'data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_nv_1",'
            '"function":{"name":"noc_consultar_topologia","arguments":"{\\"modo\\": "}}]}}]}'
        ).encode("utf-8"),
        (
            'data: {"choices":[{"delta":{"tool_calls":[{"index":0,'
            '"function":{"arguments":"\\"resumo\\"}"}}]},"finish_reason":"tool_calls"}]}'
        ).encode("utf-8"),
        'data: {"choices":[],"usage":{"prompt_tokens":100,"completion_tokens":25,"total_tokens":125}}'.encode("utf-8"),
        b"data: [DONE]",
    ]

    resp = MagicMock()
    resp.ok = True
    resp.status_code = 200
    resp.iter_lines.return_value = iter(linhas_sse)
    sess = MagicMock()
    sess.post.return_value = resp

    eventos = list(
        llm_provider.stream_nvidia_chat(
            [{"role": "user", "content": "oi"}],
            tools_openai=[],
            modelo="meta/llama-3.3-70b-instruct",
            session=sess,
        )
    )
    pens = "".join(e["texto"] for e in eventos if e["tipo"] == "pensamento")
    txt = "".join(e["delta"] for e in eventos if e["tipo"] == "texto")
    fim = next(e for e in eventos if e["tipo"] == "fim_rodada")

    assert pens == "analisando"
    assert txt == "Diagnóstico óptico."
    assert len(fim["tool_calls"]) == 1
    assert fim["tool_calls"][0]["name"] == "noc_consultar_topologia"
    assert json.loads(fim["tool_calls"][0]["arguments_raw"]) == {"modo": "resumo"}
    assert fim["usage"]["total_tokens"] == 125


# ---------------------------------------------------------------------------
# noc/analyzer.py — NVIDIA principal + fallback automático para Gemini
# ---------------------------------------------------------------------------


def _correlacao_exemplo():
    return correlacionar([
        Alerta(
            status=PROBLEMA,
            equipamento="LAB-PE-01",
            ip="192.0.2.10",
            problema="Interface XGE0/0/1: Link down",
            inicio=datetime(2026, 12, 21, 9, 0, 0),
            tags={"backbone": "1"},
            origem="ZABBIX",
        )
    ])


def test_analyzer_usa_nvidia_principal_quando_configurada(monkeypatch):
    monkeypatch.setenv("NOC_AI_PROVIDER", "nvidia")
    monkeypatch.setenv("NVIDIA_API_KEY", "nvapi-fake-key")
    monkeypatch.setenv("GEMINI_API_KEY", "gem-fake-key")
    monkeypatch.setenv("NOC_AI_FALLBACK_GEMINI", "true")

    json_ok = json.dumps({
        "causa_raiz_provavel": "Possível queda de enlace físico no EQUIPAMENTO_1.",
        "confianca": "media",
        "evidencias": ["EQUIPAMENTO_1"],
        "dados_faltantes": ["Sinal óptico atual"],
        "hipoteses_por_grupo": [],
    })
    with (
        patch("noc.llm_provider.chamar_nvidia_json", return_value=(json_ok, {"total_tokens": 80})) as mock_nv,
        patch("noc.analyzer._chamar_gemini") as mock_gem,
    ):
        res = analyzer.analisar(_correlacao_exemplo(), usar_ia=True)

    assert res.origem == "ia"
    assert res.provedor == "nvidia"
    assert res.modelo == llm_provider.modelo_nvidia_webhook()
    assert res.tokens == {"total_tokens": 80}
    assert mock_nv.call_count == 1
    assert mock_gem.call_count == 0


def test_analyzer_fallback_automatico_nvidia_para_gemini(monkeypatch):
    monkeypatch.setenv("NOC_AI_PROVIDER", "nvidia")
    monkeypatch.setenv("NVIDIA_API_KEY", "nvapi-fake-key")
    monkeypatch.setenv("GEMINI_API_KEY", "gem-fake-key")
    monkeypatch.setenv("NOC_AI_FALLBACK_GEMINI", "true")

    fake_gem = SimpleNamespace(
        output_text=json.dumps({
            "causa_raiz_provavel": "Queda de interface física no EQUIPAMENTO_1.",
            "confianca": "media",
            "evidencias": ["EQUIPAMENTO_1"],
            "dados_faltantes": [],
            "hipoteses_por_grupo": [],
        }),
        usage={"total_input_tokens": 90, "total_output_tokens": 20, "total_tokens": 110},
    )
    with (
        patch(
            "noc.llm_provider.chamar_nvidia_json",
            side_effect=llm_provider.NvidiaErro("HTTP 429", status_code=429, transitorio=True),
        ),
        patch("noc.analyzer._chamar_gemini", return_value=fake_gem) as mock_gem,
    ):
        res = analyzer.analisar(_correlacao_exemplo(), usar_ia=True)

    assert res.origem == "ia"
    assert res.provedor == "gemini"
    assert mock_gem.call_count == 1
    assert any("fallback Gemini" in av for av in res.avisos)


def test_analyzer_sem_nvidia_key_cai_silenciosamente_para_gemini(monkeypatch):
    monkeypatch.setenv("NOC_AI_PROVIDER", "nvidia")
    monkeypatch.delenv("NVIDIA_API_KEY", raising=False)
    monkeypatch.setenv("GEMINI_API_KEY", "gem-fake-key")
    monkeypatch.setenv("NOC_AI_FALLBACK_GEMINI", "true")

    fake_gem = SimpleNamespace(
        output_text=json.dumps({
            "causa_raiz_provavel": "Queda física no EQUIPAMENTO_1.",
            "confianca": "media",
            "evidencias": ["EQUIPAMENTO_1"],
            "dados_faltantes": [],
            "hipoteses_por_grupo": [],
        }),
        usage={"total_tokens": 100},
    )
    with patch("noc.analyzer._chamar_gemini", return_value=fake_gem) as mock_gem:
        res = analyzer.analisar(_correlacao_exemplo(), usar_ia=True)

    assert res.origem == "ia"
    assert res.provedor == "gemini"
    assert res.erros == []
    assert mock_gem.call_count == 1


# ---------------------------------------------------------------------------
# noc/agente_investigacao.py — NVIDIA streaming + fallback automático Gemini
# ---------------------------------------------------------------------------


def test_agente_nvidia_streaming_com_tool_calling_e_custo_zero(monkeypatch):
    monkeypatch.setenv("NOC_CHAT_PROVIDER", "nvidia")
    monkeypatch.setenv("NVIDIA_API_KEY", "nvapi-chat-test")
    monkeypatch.setenv("NOC_AI_FALLBACK_GEMINI", "true")

    chamadas = {"n": 0}

    def falso_stream_nv(
        messages, *, tools_openai, modelo, max_tokens=8192, timeout_s=None, enable_thinking=None, session=None
    ):
        chamadas["n"] += 1
        if chamadas["n"] == 1:
            yield {"tipo": "pensamento", "texto": "Checando topologia."}
            yield {
                "tipo": "fim_rodada",
                "content": "",
                "reasoning": "Checando topologia.",
                "tool_calls": [
                    {"id": "call_1", "name": "noc_consultar_topologia", "arguments_raw": '{"modo":"resumo"}'}
                ],
                "usage": {"total_input_tokens": 150, "total_output_tokens": 30, "total_tokens": 180},
                "finish_reason": "tool_calls",
            }
            return
        # Verifica que o resultado da tool foi enviado no histórico OpenAI
        assert any(m.get("role") == "tool" and m.get("tool_call_id") == "call_1" for m in messages)
        yield {"tipo": "texto", "delta": "Topologia confirmada via NVIDIA."}
        yield {
            "tipo": "fim_rodada",
            "content": "Topologia confirmada via NVIDIA.",
            "reasoning": "",
            "tool_calls": [],
            "usage": {"total_input_tokens": 220, "total_output_tokens": 25, "total_tokens": 245},
            "finish_reason": "stop",
        }

    with (
        patch("noc.llm_provider.stream_nvidia_chat", side_effect=falso_stream_nv),
        patch(
            "noc.agente_investigacao.executar_ferramenta",
            return_value=(True, '{"ok": true, "totais": {"equipamentos": 53}}', "53 eq"),
        ) as mock_tool,
    ):
        eventos = list(agente_investigacao.investigar_streaming("Resumo da topologia"))

    mock_tool.assert_called_once_with("noc_consultar_topologia", {"modo": "resumo"})
    concluido = next(e for e in eventos if e["tipo"] == "concluido")
    assert concluido["provedor"] == "nvidia"
    assert concluido["texto_completo"] == "Topologia confirmada via NVIDIA."
    assert concluido["tokens"]["total_tokens"] == 425
    assert concluido["custo_estimado"] == {"usd": 0.0, "brl": 0.0}


def test_agente_nvidia_falha_aciona_fallback_gemini(monkeypatch):
    monkeypatch.setenv("NOC_CHAT_PROVIDER", "nvidia")
    monkeypatch.setenv("NVIDIA_API_KEY", "nvapi-chat-test")
    monkeypatch.setenv("GEMINI_API_KEY", "gem-fallback-test")
    monkeypatch.setenv("NOC_AI_FALLBACK_GEMINI", "true")

    def falha_nv(*_args, **_kwargs):
        raise llm_provider.NvidiaErro("HTTP 503", status_code=503, transitorio=False)
        yield  # pragma: no cover

    def falso_gemini_create(**_kwargs):
        return iter([
            SimpleNamespace(event_type="step.start", index=0, step=SimpleNamespace(type="model_output")),
            SimpleNamespace(
                event_type="step.delta",
                index=0,
                delta=SimpleNamespace(type="text", text="Respondido pelo fallback Gemini."),
            ),
            SimpleNamespace(
                event_type="interaction.completed",
                interaction=SimpleNamespace(
                    status="completed",
                    steps=None,
                    usage={"total_input_tokens": 80, "total_output_tokens": 15, "total_tokens": 95},
                ),
            ),
        ])

    fake_gem_client = SimpleNamespace(interactions=SimpleNamespace(create=falso_gemini_create))

    with (
        patch("noc.llm_provider.stream_nvidia_chat", side_effect=falha_nv),
        patch("noc.agente_investigacao._criar_cliente_genai", return_value=fake_gem_client),
    ):
        eventos = list(agente_investigacao.investigar_streaming("Verifique o backbone"))

    status_msgs = [e["texto"] for e in eventos if e["tipo"] == "status"]
    assert any("alternando automaticamente" in s for s in status_msgs)
    concluido = next(e for e in eventos if e["tipo"] == "concluido")
    assert concluido["provedor"] == "gemini"
    assert concluido["modelo"] == "gemini-4-hydrogen"
    assert concluido["texto_completo"] == "Respondido pelo fallback Gemini."


# ---------------------------------------------------------------------------
# noc/custos.py + server/painel.py (/api/config dinâmico)
# ---------------------------------------------------------------------------


def test_custos_nvidia_zero_e_painel_config_dinamico(monkeypatch):
    c_nv = custos.calcular_custo_tokens(
        "meta/llama-3.3-70b-instruct",
        {"total_input_tokens": 500_000, "total_output_tokens": 50_000},
        usd_brl=5.85,
    )
    assert c_nv == {"usd": 0.0, "brl": 0.0}

    client = TestClient(painel.app)

    # Sem NVIDIA_API_KEY -> Gemini como padrão
    monkeypatch.delenv("NVIDIA_API_KEY", raising=False)
    cfg_sem = client.get("/api/config").json()
    assert cfg_sem["provedor_ativo"] == "gemini"
    assert cfg_sem["modelo_padrao"] == "gemini-4-hydrogen"
    assert cfg_sem["integracoes"]["nvidia"] is False
    assert "topologia" in cfg_sem["integracoes"]

    # Com NVIDIA_API_KEY -> NVIDIA vira padrão e expõe NVIDIA + fallback Gemini no seletor
    monkeypatch.setenv("NVIDIA_API_KEY", "nvapi-test-ui")
    monkeypatch.setenv("NOC_CHAT_PROVIDER", "nvidia")
    cfg_com = client.get("/api/config").json()
    assert cfg_com["provedor_ativo"] == "nvidia"
    assert cfg_com["modelo_padrao"] == llm_provider.NVIDIA_MODELO_CHAT_PADRAO
    assert cfg_com["integracoes"]["nvidia"] is True
    ids = {m["id"] for m in cfg_com["modelos"]}
    assert llm_provider.NVIDIA_MODELO_CHAT_PADRAO in ids
    assert "gemini-4-hydrogen" in ids
    assert "gemini-4-neon" in ids
    # Garante IA NVIDIA unificada (1 modelo NVIDIA) e nenhum modelo repetindo hint no nome
    nv_list = [m for m in cfg_com["modelos"] if m.get("provider") == "nvidia"]
    assert len(nv_list) == 1
    assert nv_list[0]["nome"] == "NVIDIA NOC"
    for m in cfg_com["modelos"]:
        assert m.get("hint") in {"", "Rápido", "Profundo"}
        if m.get("hint"):
            assert m["hint"].lower() not in m["nome"].lower()


# ---------------------------------------------------------------------------
# Ravicor sites externos + historico_sensor + robustez pré-deploy
# ---------------------------------------------------------------------------


def test_ravicor_sites_externos_e_historico_sensor():
    from noc.tools import ravicor as ravi_tools

    fake_ravi = MagicMock()
    fake_ravi.__enter__.return_value = fake_ravi
    fake_ravi.__exit__.return_value = None
    fake_ravi.device_topology.return_value = {
        "groups": [
            {
                "id": 5,
                "name": "MONITORAMENTO SITES",
                "devices": [
                    {
                        "id": 193,
                        "name": "YOUTUBE",
                        "ip": "www.youtube.com",
                        "sensors": [{"id": 2831, "name": "Ping", "status": 6, "pausar": 0, "value": "18 ms / 0%"}],
                    },
                ],
            },
            {
                "id": 15,
                "name": "ROTAS",
                "devices": [
                    {
                        "id": 210,
                        "name": "PEER1",
                        "ip": "172.17.2.176",
                        "sensors": [{"id": 3444, "name": "Ping", "status": 1, "pausar": 0, "value": "Offline"}],
                    },
                ],
            },
            {
                "id": 95,
                "name": "DNS",
                "devices": [
                    {
                        "id": 190,
                        "name": "CLOUD FIRE",
                        "ip": "1.1.1.1",
                        "sensors": [{"id": 2808, "name": "Ping", "status": 6, "pausar": 0, "value": "15 ms / 0%"}],
                    },
                ],
            },
        ]
    }
    fake_ravi.services_list.return_value = {
        "ativo": 1,
        "total": 129,
        "alertas_abertos": 42,
        "data": [{"id": 21, "nome": "Banco Central (PIX)", "categoria": "Pagamentos", "slug": "bcb-pix"}],
    }
    fake_ravi.services_config.return_value = {"minha_uf": "MS"}
    fake_ravi.device_sensor_history.return_value = {
        "sensor_id": 2831,
        "sensor_name": "Ping",
        "sensor_tag": "ping",
        "data": [
            {
                "timestamp": "2026-12-21 10:00:00",
                "status": 6,
                "status_text": "OK",
                "values": [
                    {"name": "Ping (Latência)", "value": "15.0", "unit": " ms"},
                    {"name": "Jitter", "value": "0.2", "unit": " ms"},
                    {"name": "Perda de pacotes", "value": "0", "unit": "%"},
                ],
            },
            {
                "timestamp": "2026-12-21 10:01:00",
                "status": 1,
                "status_text": "Offline",
                "values": [
                    {"name": "Ping (Latência)", "value": "45.0", "unit": " ms"},
                    {"name": "Jitter", "value": "5.0", "unit": " ms"},
                    {"name": "Perda de pacotes", "value": "100", "unit": "%"},
                ],
            },
        ],
    }

    with patch("clients.ravicor.RavicorClient", return_value=fake_ravi):
        res_ext = ravi_tools._tool_ravicor_infra_servicos({"modo": "sites_externos"})
        assert res_ext["ok"] is True
        assert res_ext["total_sondas"] == 3
        assert res_ext["total_com_falha"] == 1
        assert res_ext["com_falha"][0]["nome"] == "PEER1"
        assert res_ext["downdetector"]["uf_referencia"] == "MS"

        res_hist = ravi_tools._tool_ravicor_infra_servicos({"modo": "historico_sensor", "termo": "YOUTUBE", "horas": 4})
        assert res_hist["ok"] is True
        assert res_hist["total_amostras"] == 2
        assert res_hist["latencia_ms"]["min"] == 15.0
        assert res_hist["latencia_ms"]["max"] == 45.0
        assert res_hist["perda_pacotes_pct"]["amostras_com_perda"] == 1
        assert len(res_hist["janelas_degradacao"]) == 1


def test_pre_deploy_ixc_filtro_disjuntor_alert_store_manutencao_e_ui(tmp_path: Path):
    import requests
    from clients.ixc import IXCClient, IXCErro, limpar_estado_ixc
    from clients.telegram import TelegramClient
    from noc.alert_store import AlertStore

    # 1) ixc_clientes_fibra sem filtro avisa claramente em vez de silenciar
    ok_f, raw_f, _ = executar_ferramenta("ixc_clientes_fibra", {})
    assert ok_f is False
    assert "Informe ao menos" in json.loads(raw_f)["erro"]

    # 2) Disjuntor compartilhado do IXCClient abre após 3 timeouts consecutivos
    limpar_estado_ixc()
    try:
        for _ in range(3):
            with IXCClient(base_url="https://ixc-breaker.example.com", user_id="1", api_hash="tok", timeout=2) as cli:
                cli._session.post = MagicMock(side_effect=requests.Timeout("slow"))
                with pytest.raises(IXCErro):
                    cli.listar("radusuarios", "id", "1", rp=1)
        with IXCClient(base_url="https://ixc-breaker.example.com", user_id="1", api_hash="tok", timeout=2) as cli2:
            with pytest.raises(IXCErro, match="temporariamente em pausa"):
                cli2.listar("radusuarios", "id", "1", rp=1)
    finally:
        limpar_estado_ixc()

    # 3) AlertStore.manutencao_periodica remove apenas antigos resolvidos e preserva ativos
    st = AlertStore(tmp_path / "alertas_manut.sqlite3")
    with st._conectar() as conn:
        conn.execute(
            """
            INSERT INTO alertas_incidentes
                (codigo, chave, origem, equipamento, problema, status, aberto_em, atualizado_em, resolvido_em)
            VALUES
                ('ALT_0001', 'Z|R1|p1', 'ZABBIX', 'R1', 'p1', 'RESOLVIDO', '2025-01-01T00:00:00-04:00', '2025-01-01T01:00:00-04:00', '2025-01-01T01:00:00-04:00'),
                ('ALT_0002', 'Z|R2|p2', 'ZABBIX', 'R2', 'p2', 'ATIVO', '2025-01-01T00:00:00-04:00', '2025-01-01T01:00:00-04:00', NULL)
            """
        )
        conn.execute(
            "INSERT INTO alertas_envios (enviado_em, acao) VALUES ('2025-01-01T00:00:00-04:00', 'enviado_telegram')"
        )
    res_m = st.manutencao_periodica(retencao_envios_dias=30, retencao_incidentes_dias=30)
    assert res_m["envios_removidos"] == 1
    assert res_m["incidentes_removidos"] == 1
    assert st.obter_por_codigo("ALT_0001") is None
    assert st.obter_por_codigo("ALT_0002") is not None

    # 4) TelegramClient repete HTTP 503 transitório e entrega com sucesso
    r503 = MagicMock(ok=False, status_code=503, headers={})
    r200 = MagicMock(ok=True, status_code=200, headers={})
    r200.json.return_value = {"ok": True, "result": {"message_id": 77}}
    with patch("clients.telegram.time.sleep"):
        with TelegramClient(token="111:TEST_503", timeout=5) as tg:
            tg._session.post = MagicMock(side_effect=[r503, r200])
            env = tg.enviar_texto("-1001", "alerta")
            assert env["result"]["message_id"] == 77
            assert tg._session.post.call_count == 2

    # 5) UI do painel traz paletas de cor, abas de consultas rápidas e marca configurável genérica
    client = TestClient(painel.app)
    html = client.get("/").text
    assert 'data-set-palette="vermelho"' in html
    assert 'data-set-palette="verde"' in html
    assert 'data-qtab="ravicor"' in html
    assert 'data-quick="sites_externos"' in html
    assert "AI NOC" in html
    assert "data-brand-monogram" in html

