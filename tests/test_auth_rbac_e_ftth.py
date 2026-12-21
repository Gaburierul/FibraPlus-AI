"""Testes de autenticação/RBAC (user vs admin), restrição Hydrogen/Neon,
NVIDIA principal + fallback Gemini no webhook, ordenação cronológica Infra Ativa,
Downdetector enriquecido e filtros FTTH/SmartOLT (PON/GPON).
"""
from __future__ import annotations

import json
import sys
from pathlib import Path
from unittest.mock import patch

import pytest
from fastapi.testclient import TestClient

RAIZ = Path(__file__).resolve().parent.parent
if str(RAIZ) not in sys.path:
    sys.path.insert(0, str(RAIZ))

import server.painel as painel  # noqa: E402
from noc.agente_investigacao import (  # noqa: E402
    _ferramentas_para_papel,
    _instrucao_sistema_chat,
    investigar_streaming,
    obter_modelos_disponiveis,
    resolver_modelo,
)
from noc.analyzer import analisar  # noqa: E402
from noc.auth import (  # noqa: E402
    UserStore,
    eh_modelo_pago,
    ferramenta_permitida_para_papel,
)
from noc.chat_store import ChatStore  # noqa: E402
from noc.correlator import correlacionar  # noqa: E402
from noc.filtros_alertas import GerenciadorFiltrosAlertas  # noqa: E402
from noc.llm_provider import NvidiaErro  # noqa: E402
from noc.parser import PROBLEMA, Alerta  # noqa: E402
from noc.tools.ravicor import _tool_ravicor_infra_servicos  # noqa: E402
from noc.tools.smartolt import _achatar_outages_smartolt, _parsear_filtro_pon  # noqa: E402
from noc.tools.zabbix import _tool_zabbix_problemas_ativos  # noqa: E402


@pytest.fixture()
def ambiente_auth(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    """Instancia ambiente isolado do painel com autenticação ATIVA."""
    monkeypatch.setenv("NOC_AUTH_ENABLED", "true")
    monkeypatch.setenv("NOC_ADMIN_USER", "admin")
    monkeypatch.setenv("NOC_ADMIN_PASSWORD", "fibraplus")
    monkeypatch.setenv("NOC_USER_USER", "user")
    monkeypatch.setenv("NOC_USER_PASSWORD", "fibraplus")
    monkeypatch.setenv("NOC_SESSION_SECRET", "segredo-teste-rbac-64-caracteres-seguros-1234567890abcdef")
    monkeypatch.setenv("NVIDIA_API_KEY", "nvapi-teste")
    monkeypatch.setenv("GEMINI_API_KEY", "gem-teste")
    monkeypatch.setenv("NOC_CHAT_PROVIDER", "nvidia")
    monkeypatch.setenv("NOC_AI_FALLBACK_GEMINI", "true")

    chat_db = tmp_path / "chat.sqlite3"
    user_db = tmp_path / "usuarios.sqlite3"
    filtros_json = tmp_path / "filtros.json"
    rel_dir = tmp_path / "relatorios"
    rel_dir.mkdir()

    monkeypatch.setattr(painel, "store", ChatStore(chat_db))
    monkeypatch.setattr(painel, "user_store", UserStore(user_db))
    monkeypatch.setattr(painel, "filtros_alertas_store", GerenciadorFiltrosAlertas(filtros_json))
    monkeypatch.setattr(painel, "PASTA_RELATORIOS", rel_dir)
    painel.login_limiter.resetar()
    return tmp_path


def _login(cli: TestClient, usuario: str, senha: str):
    return cli.post("/api/auth/login", json={"usuario": usuario, "senha": senha})


# ---------------------------------------------------------------------------
# 1. Autenticação, Rate Limit e Controle de Acesso (Backend RBAC)
# ---------------------------------------------------------------------------

def test_rotas_exigem_login_quando_auth_ativa(ambiente_auth):
    cli = TestClient(painel.app)

    assert cli.get("/api/health").status_code == 200
    me = cli.get("/api/auth/me").json()
    assert me["auth_habilitada"] is True
    assert me["autenticado"] is False

    rotas_protegidas = [
        ("GET", "/api/config"),
        ("GET", "/api/conversas"),
        ("POST", "/api/conversas"),
        ("GET", "/api/rapido/infra-ativa"),
        ("GET", "/api/rapido/olts-lista"),
        ("GET", "/api/rapido/consumo"),
        ("GET", "/api/rapido/saude"),
        ("GET", "/api/rapido/flow"),
        ("GET", "/api/filtros-alertas"),
        ("GET", "/api/relatorios"),
        ("GET", "/api/alertas-feed"),
    ]
    for metodo, rota in rotas_protegidas:
        resp = cli.request(metodo, rota, json={"titulo": "x"} if metodo == "POST" else None)
        assert resp.status_code == 401, f"{metodo} {rota} deveria retornar 401, retornou {resp.status_code}"


def test_login_senha_errada_e_rate_limit(ambiente_auth):
    cli = TestClient(painel.app)
    for _ in range(10):
        r = _login(cli, "admin", "errada")
        assert r.status_code == 401
    # 11ª tentativa no mesmo IP deve ser bloqueada por força bruta (HTTP 429)
    r_bloq = _login(cli, "admin", "fibraplus")
    assert r_bloq.status_code == 429


def test_perfil_user_bloqueia_hydrogen_neon_e_rotas_admin(ambiente_auth):
    cli_admin = TestClient(painel.app)
    assert _login(cli_admin, "admin", "fibraplus").status_code == 200
    conv_admin = cli_admin.post("/api/conversas", json={"titulo": "Auditoria BGP", "modelo": "gemini-4-neon"})
    assert conv_admin.status_code == 201
    conv_admin_id = conv_admin.json()["id"]

    cli_user = TestClient(painel.app)
    res_login = _login(cli_user, "user", "fibraplus")
    assert res_login.status_code == 200
    assert res_login.json()["papel"] == "user"
    assert res_login.json()["permissoes"]["modelos_pagos"] is False
    assert "noc_session=" in res_login.headers.get("set-cookie", "")
    assert "httponly" in res_login.headers.get("set-cookie", "").lower()

    # /api/config para user NÃO pode expor Hydrogen/Neon nem topologia/gemini
    cfg = cli_user.get("/api/config").json()
    ids_modelos = [m["id"] for m in cfg["modelos"]]
    assert ids_modelos
    assert all(not eh_modelo_pago(mid) for mid in ids_modelos)
    assert cfg["fallback_gemini"] is False
    assert "topologia" not in cfg["integracoes"]
    assert "gemini" not in cfg["integracoes"]

    # Bloqueio backend para modelos pagos (Hydrogen / Neon) na criação, patch e envio
    for modelo_proibido in ("gemini-4-hydrogen", "gemini-4-neon", "hydrogen", "neon"):
        r_cria = cli_user.post("/api/conversas", json={"titulo": "Teste", "modelo": modelo_proibido})
        assert r_cria.status_code == 403, f"user não deveria criar conversa com {modelo_proibido}"

    # Criação normal (NVIDIA) funciona para user
    r_ok = cli_user.post("/api/conversas", json={"titulo": "Cliente sem sinal"})
    assert r_ok.status_code == 201
    cid_user = r_ok.json()["id"]
    assert not eh_modelo_pago(r_ok.json()["modelo"])

    # Tentar trocar conversa para Neon ou enviar mensagem com Hydrogen -> 403
    assert cli_user.patch(f"/api/conversas/{cid_user}", json={"modelo": "gemini-4-neon"}).status_code == 403
    assert cli_user.post(
        f"/api/conversas/{cid_user}/mensagens",
        json={"conteudo": "teste", "modelo": "gemini-4-hydrogen"},
    ).status_code == 403

    # Isolamento de conversas: user NÃO vê nem acessa conversas do admin
    lista_user = cli_user.get("/api/conversas").json()["conversas"]
    assert all(c["id"] != conv_admin_id for c in lista_user)
    assert cli_user.get(f"/api/conversas/{conv_admin_id}").status_code == 403
    assert cli_user.patch(f"/api/conversas/{conv_admin_id}", json={"titulo": "Invadir"}).status_code == 403
    assert cli_user.delete(f"/api/conversas/{conv_admin_id}").status_code == 403
    assert cli_user.post(
        f"/api/conversas/{conv_admin_id}/mensagens",
        json={"conteudo": "Invadir"},
    ).status_code == 403

    # Endpoints sensíveis/administrativos -> 403 para user
    rotas_admin = [
        ("GET", "/api/rapido/consumo", None),
        ("GET", "/api/rapido/saude", None),
        ("GET", "/api/rapido/flow", None),
        ("GET", "/api/rapido/ravicor-rede?modo=rbl", None),
        ("GET", "/api/filtros-alertas", None),
        ("PUT", "/api/filtros-alertas", {"config": {}}),
        ("POST", "/api/filtros-alertas/reset", None),
        ("GET", "/api/alertas-historico", None),
        ("GET", "/api/relatorios", None),
        ("POST", "/api/relatorios/gerar", {"tipo": "noturno"}),
    ]
    for metodo, rota, corpo in rotas_admin:
        resp = cli_user.request(metodo, rota, json=corpo)
        assert resp.status_code == 403, f"user deveria levar 403 em {metodo} {rota}, levou {resp.status_code}"

    # Logout encerra a sessão
    assert cli_user.post("/api/auth/logout").status_code == 200
    assert cli_user.get("/api/config").status_code == 401


def test_perfil_admin_tem_acesso_completo(ambiente_auth):
    cli = TestClient(painel.app)
    assert _login(cli, "admin", "fibraplus").status_code == 200

    cfg = cli.get("/api/config").json()
    ids_modelos = [m["id"] for m in cfg["modelos"]]
    assert "gemini-4-hydrogen" in ids_modelos
    assert "gemini-4-neon" in ids_modelos
    assert cfg["permissoes"]["modelos_pagos"] is True
    assert cli.get("/api/rapido/consumo").status_code == 200
    assert cli.get("/api/filtros-alertas").status_code == 200
    assert cli.get("/api/relatorios").status_code == 200


# ---------------------------------------------------------------------------
# 2. Defesa em profundidade no Agente (prompt, tools e ZERO fallback Gemini para user)
# ---------------------------------------------------------------------------

def test_agente_user_remove_topologia_tools_restritas_e_desativa_fallback_gemini(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("NVIDIA_API_KEY", "nvapi-teste")
    monkeypatch.setenv("GEMINI_API_KEY", "gem-teste")
    monkeypatch.setenv("NOC_AI_FALLBACK_GEMINI", "true")

    # Catálogo e resolução para user
    assert all(not eh_modelo_pago(mid) for mid in obter_modelos_disponiveis(papel="user"))
    with pytest.raises(PermissionError):
        resolver_modelo("gemini-4-neon", papel="user")
    with pytest.raises(PermissionError):
        resolver_modelo("hydrogen", papel="user")

    # Prompt do perfil user não inclui regras confidenciais VIAMS nem noc_consultar_topologia
    prompt_user = _instrucao_sistema_chat(papel="user")
    assert "noc_consultar_topologia" not in prompt_user
    assert "ravicor_flow" not in prompt_user
    assert "Casa Ritielle" not in prompt_user

    # Ferramentas declaradas e validação em tempo de execução
    nomes_user = {t["name"] for t in _ferramentas_para_papel("user")}
    assert "noc_consultar_topologia" not in nomes_user
    assert "ravicor_flow" not in nomes_user
    assert "noc_saude_e_logs" not in nomes_user
    assert "ravicor_consultar" not in nomes_user
    assert "noc_diagnosticar_cliente" in nomes_user
    assert "smartolt_olts" in nomes_user

    ok_topo, _ = ferramenta_permitida_para_papel("noc_consultar_topologia", {"modo": "resumo"}, "user")
    ok_rbl, _ = ferramenta_permitida_para_papel("ravicor_infra_servicos", {"modo": "ipdocs_rbl"}, "user")
    ok_sites, _ = ferramenta_permitida_para_papel("ravicor_infra_servicos", {"modo": "sites_externos"}, "user")
    assert ok_topo is False
    assert ok_rbl is False
    assert ok_sites is True

    # Falha da NVIDIA no perfil user NÃO pode acionar fallback pago para Gemini!
    with patch("noc.llm_provider.stream_nvidia_chat", side_effect=NvidiaErro("HTTP 503", status_code=503, transitorio=False)), \
         patch("noc.agente_investigacao._criar_cliente_genai") as mock_gemini:
        eventos = list(investigar_streaming("Status geral", papel="user"))
    assert not mock_gemini.called
    assert any(ev.get("tipo") == "erro" for ev in eventos)


# ---------------------------------------------------------------------------
# 3. Telegram Webhook: NVIDIA principal + fallback Gemini apenas em erro
# ---------------------------------------------------------------------------

def test_webhook_nvidia_principal_e_fallback_gemini_somente_em_erro(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.setenv("NOC_AI_PROVIDER", "nvidia")
    monkeypatch.setenv("NOC_AI_FALLBACK_GEMINI", "true")
    monkeypatch.setenv("NVIDIA_API_KEY", "nvapi-teste")
    monkeypatch.setenv("GEMINI_API_KEY", "gem-teste")

    alerta = Alerta(
        status=PROBLEMA,
        equipamento="CPE-MSD-HUAWEI-PE01",
        problema="Interface Vlanif672: High bandwidth usage (>= 90%)",
        severidade=4,
        ip="172.16.0.10",
        tags={"backbone": "1"},
        origem="ZABBIX",
    )
    corr = correlacionar([alerta])
    json_ok = json.dumps({
        "causa_raiz_provavel": "Saturação na interface Vlanif672 acima de 90%",
        "confianca": "alta",
        "evidencias": ["EQUIPAMENTO_1"],
        "dados_faltantes": ["Tráfego em Mbps"],
    })

    # 1) NVIDIA responde -> Gemini NUNCA é chamado
    with patch("noc.llm_provider.chamar_nvidia_json", return_value=(json_ok, {"total_tokens": 100})), \
         patch("noc.analyzer._chamar_gemini") as mock_gem:
        res_nv = analisar(corr, usar_ia=True, formato="html")
    assert res_nv.origem == "ia"
    assert res_nv.provedor == "nvidia"
    assert not mock_gem.called

    # 2) NVIDIA falha -> aciona fallback automático Gemini com aviso registrado
    class _FakeInter:
        output_text = json_ok
        usage = {"total_tokens": 90}

    with patch("noc.llm_provider.chamar_nvidia_json", side_effect=NvidiaErro("503", status_code=503, transitorio=True)), \
         patch("noc.analyzer._chamar_gemini", return_value=_FakeInter()) as mock_gem2:
        res_fb = analisar(corr, usar_ia=True, formato="html")
    assert mock_gem2.called
    assert res_fb.origem == "ia"
    assert res_fb.provedor == "gemini"
    assert any("fallback" in av.lower() for av in res_fb.avisos)


# ---------------------------------------------------------------------------
# 4. Ordenação cronológica Infra Ativa ("Todos"), Downdetector, Favicon e FTTH SmartOLT
# ---------------------------------------------------------------------------

def test_infra_ativa_todos_ordena_cronologicamente():
    from noc.consulta import Evento

    ev_infra_antigo = Evento(
        eventid="1",
        objectid="101",
        clock=1700000100,
        problema_ativo=True,
        severidade=5,
        host="CPE-MSD-PE01",
        host_tecnico="CPE-MSD-PE01",
        problema="BGP peer down",
        tags={"edge": "1"},
    )
    ev_cliente_recente = Evento(
        eventid="2",
        objectid="202",
        clock=1700000900,
        problema_ativo=True,
        severidade=2,
        host="TRN-OLT01",
        host_tecnico="TRN-OLT01",
        problema="ONU ZTEG12345678 esta down : -80",
        tags={},
    )

    class _FakeZbx:
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False

    with patch("clients.zabbix.ZabbixClient", return_value=_FakeZbx()), \
         patch("noc.tools.zabbix.buscar_ativos", return_value=([ev_infra_antigo, ev_cliente_recente], [])):
        res_todos = _tool_zabbix_problemas_ativos({"escopo": "todos"})
    assert res_todos["ok"] is True
    assert res_todos["ordenacao"] == "horario"
    # O evento de cliente mais recente (clock 1700000900) DEVE aparecer antes do infra antigo (1700000100)
    assert res_todos["problemas"][0]["host"] == "TRN-OLT01"
    assert res_todos["problemas"][1]["host"] == "CPE-MSD-PE01"


def test_downdetector_enriquecido_com_categoria_e_sonda_local():
    class _FakeRavi:
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False
        def services_list(self):
            return {
                "ativo": True,
                "total": 2,
                "alertas_abertos": 0,
                "data": [
                    {"id": 1, "nome": "YouTube", "categoria": "streaming", "slug": "youtube", "local": 0},
                    {"id": 2, "nome": "PIX", "categoria": "bancos", "slug": "pix", "local": 1},
                ],
            }
        def services_config(self):
            return {"minha_uf": "MS", "alerta_regional": True, "alerta_status_min": "warning", "locais": ["Campo Grande"]}
        def device_topology(self):
            return {
                "groups": [
                    {
                        "name": "SITES",
                        "devices": [
                            {
                                "id": 99,
                                "name": "YOUTUBE",
                                "ip": "142.250.0.1",
                                "sensors": [{"id": 501, "status": 6, "value": "12.4 ms"}],
                            }
                        ],
                    }
                ]
            }

    with patch("clients.ravicor.RavicorClient", return_value=_FakeRavi()):
        res = _tool_ravicor_infra_servicos({"modo": "servicos", "categoria": "streaming"})
    assert res["ok"] is True
    assert res["total_servicos"] == 2
    assert res["total_filtrado"] == 1
    yt = res["servicos"][0]
    assert yt["nome"] == "YouTube"
    assert yt["escopo"] == "Global"
    assert yt["sonda_local"]["sensor_id"] == 501
    assert yt["sonda_local"]["valor"] == "12.4 ms"


def test_smartolt_parser_pon_gpon_e_rotas_ftth(monkeypatch: pytest.MonkeyPatch):
    assert _parsear_filtro_pon("1/4") == ("1", "4", None)
    assert _parsear_filtro_pon("1/2/4") == ("2", "4", None)
    assert _parsear_filtro_pon("gpon 2/8") == ("2", "8", "GPON")
    assert _parsear_filtro_pon("", "epon") == (None, None, "EPON")
    assert _parsear_filtro_pon("slot 3") == ("3", None, None)

    out_raw = {
        "sections": [
            {
                "key": "los",
                "pon_count": 2,
                "subscribers": 20,
                "groups": [
                    {
                        "pons": [
                            {"olt_id": "1", "olt_name": "Terenos", "board": "1", "port": "4", "total_count": 10},
                            {"olt_id": "1", "olt_name": "Terenos", "board": "2", "port": "8", "total_count": 10},
                        ]
                    }
                ],
            }
        ]
    }
    ach = _achatar_outages_smartolt(out_raw, board="2", port="8")
    assert len(ach["pons"]) == 1
    assert ach["pons"][0]["pon"] == "2/8"

    # Favicon novo FP com Cache-Control no-cache
    cli = TestClient(painel.app)
    fav = cli.get("/favicon.ico")
    assert fav.status_code == 200
    assert "image/svg+xml" in fav.headers.get("content-type", "")
    assert "no-cache" in fav.headers.get("cache-control", "")
    assert "25.8" in fav.text

    # /api/rapido/olts-lista priorizando nomes amigáveis da SmartOLT
    class _FakeSO:
        def __enter__(self):
            return self
        def __exit__(self, *a):
            return False
        def listar_olts(self):
            return [
                {"id": "10", "name": "Terenos", "olt_hardware_version": "ZTE-C320", "ip": "10.0.0.10", "subscription_expired": False},
                {"id": "2", "name": "2 Irmãos", "olt_hardware_version": "ZTE-C300", "ip": "10.0.0.2", "subscription_expired": False},
            ]

    with patch("server.painel.smartolt_configurado", return_value=True), \
         patch("clients.smartolt.SmartOLTClient", return_value=_FakeSO()):
        r_olts = cli.get("/api/rapido/olts-lista")
    assert r_olts.status_code == 200
    dados_olts = r_olts.json()
    assert dados_olts["fonte"] == "smartolt"
    assert [o["nome"] for o in dados_olts["olts"]] == ["2 Irmãos", "Terenos"]


# ---------------------------------------------------------------------------
# 5. Gestão de Usuários (SQLite + PBKDF2 + Revogação imediata) & Enriquecimento ONU/PON
# ---------------------------------------------------------------------------

def test_gestao_usuarios_crud_revogacao_e_protecao_ultimo_admin(ambiente_auth):
    cli_user = TestClient(painel.app)
    assert _login(cli_user, "user", "fibraplus").status_code == 200
    # Perfil user NÃO pode listar nem criar usuários
    assert cli_user.get("/api/usuarios").status_code == 403
    assert cli_user.post(
        "/api/usuarios",
        json={"usuario": "hack", "senha": "password123", "papel": "admin"},
    ).status_code == 403

    cli_admin = TestClient(painel.app)
    assert _login(cli_admin, "admin", "fibraplus").status_code == 200

    # Cria novo usuário de suporte
    r_cria = cli_admin.post(
        "/api/usuarios",
        json={"usuario": "suporte.joao", "nome_exibicao": "João Suporte", "senha": "senha123", "papel": "user"},
    )
    assert r_cria.status_code == 201
    joao = r_cria.json()["usuario"]
    assert joao["usuario"] == "suporte.joao"
    assert "senha_hash" not in joao

    # Novo usuário faz login e consegue usar /api/config (sem Hydrogen/Neon)
    cli_joao = TestClient(painel.app)
    assert _login(cli_joao, "suporte.joao", "senha123").status_code == 200
    assert cli_joao.get("/api/config").status_code == 200
    assert cli_joao.post("/api/conversas", json={"modelo": "gemini-4-neon"}).status_code == 403

    # Admin desativa suporte.joao -> cookie já emitido perde validade IMEDIATAMENTE (401)
    r_desat = cli_admin.patch(f"/api/usuarios/{joao['id']}", json={"ativo": False})
    assert r_desat.status_code == 200
    assert cli_joao.get("/api/config").status_code == 401
    assert _login(cli_joao, "suporte.joao", "senha123").status_code == 401

    # Admin reativa e redefine senha -> senha antiga falha, nova funciona
    assert cli_admin.patch(
        f"/api/usuarios/{joao['id']}",
        json={"ativo": True, "nova_senha": "nova456"},
    ).status_code == 200
    assert _login(cli_joao, "suporte.joao", "senha123").status_code == 401
    assert _login(cli_joao, "suporte.joao", "nova456").status_code == 200

    # Próprio usuário troca sua senha e continua autenticado com novo cookie
    r_troca = cli_joao.post(
        "/api/auth/alterar-senha",
        json={"senha_atual": "nova456", "nova_senha": "minhasenha789"},
    )
    assert r_troca.status_code == 200
    assert cli_joao.get("/api/config").status_code == 200

    # Proteção contra bloqueio: admin não pode excluir nem desativar a si mesmo / último admin
    lista = cli_admin.get("/api/usuarios").json()["usuarios"]
    id_admin = next(u["id"] for u in lista if u["usuario"] == "admin")
    assert cli_admin.patch(f"/api/usuarios/{id_admin}", json={"ativo": False}).status_code == 422
    assert cli_admin.patch(f"/api/usuarios/{id_admin}", json={"papel": "user"}).status_code == 422
    assert cli_admin.delete(f"/api/usuarios/{id_admin}").status_code == 422

    # Admin exclui suporte.joao -> sessão revogada
    assert cli_admin.delete(f"/api/usuarios/{joao['id']}").status_code == 200
    assert cli_joao.get("/api/config").status_code == 401


def test_enriquecimento_smartolt_e_ixc_em_queda_onu_pon_com_pon_port_e_causas():
    from clients.ixc import DiagnosticoIXC
    from noc.enrich import (
        _extrair_pons_dos_alertas,
        enriquecer_lote_com_ixc,
        enriquecer_lote_com_smartolt,
    )

    alertas = [
        Alerta(
            status=PROBLEMA,
            equipamento="NAAD-PRUDENCIO_TOMAZ-ZTE-OLT01",
            problema="Possível Queda de ONUs Onlines (-30): gpon_1/1/10",
            severidade=3,
            ip="10.60.8.3",
            origem="ZABBIX",
        ),
        Alerta(
            status=PROBLEMA,
            equipamento="RRP-ESTORIL-ZTE-OLT01",
            problema="Possível Queda de ONUs Onlines (-30): gpon_1/4/2",
            severidade=3,
            ip="10.60.1.4",
            origem="ZABBIX",
        ),
    ]
    corr = correlacionar(alertas)
    # Garante que _PON_DUPLA_RE não captura '1/1' dentro de 'gpon_1/1/10' nem '1/4' dentro de 'gpon_1/4/2'
    assert _extrair_pons_dos_alertas(corr) == {("1", "10"), ("4", "2")}

    class _FakeSmartOLT:
        def listar_olts(self):
            return [
                {"id": "28", "name": "Prudencio Tomas", "ip": "10.60.8.3"},
                {"id": "26", "name": "RRP-Estoril", "ip": "10.60.1.4"},
            ]

        def obter_outages_pon(self):
            return {"sections": []}

        def obter_portas_pon_olt(self, olt_id):
            if str(olt_id) == "28":
                return [
                    {"board": "1", "pon_port": "10", "pon_type": "GPON", "operational_status": "up", "onus_count": 40, "online_onus_count": 10, "average_signal": "-22.4"},
                ]
            return [
                {"board": "4", "pon_port": "2", "pon_type": "GPON", "operational_status": "up", "onus_count": 34, "online_onus_count": 0, "average_signal": "-24.1"},
            ]

        def listar_onus(self, *, olt_id=None, board=None, port=None, status=None, **kw):
            if str(olt_id) == "28":
                return {
                    "total_items": 30,
                    "onus": [
                        {"sn": "ZTEGAAA00001", "status": "Power fail", "odb_name": "CTO-PT01"},
                        {"sn": "ZTEGAAA00002", "status": "Power fail", "odb_name": "CTO-PT01"},
                        {"sn": "ZTEGAAA00003", "status": "LOS", "odb_name": "CTO-PT02"},
                    ],
                }
            return {
                "total_items": 34,
                "onus": [
                    {"sn": "ZTEGBBB00001", "status": "LOS", "odb_name": "CTO-EST04"},
                ],
            }

        def obter_olts_uptime_e_temperatura(self):
            return {"olts": []}

    enriquecer_lote_com_smartolt(corr, smartolt_client=_FakeSmartOLT())
    assert "PON 4/2" in corr.resumo_smartolt
    assert "PON 1/10" in corr.resumo_smartolt
    assert "2 energia" in corr.resumo_smartolt
    assert "CTO-PT01" in corr.resumo_smartolt
    assert corr.detalhes_smartolt["onus_offline_pon_amostra"]

    class _FakeIXC:
        def diagnosticar(self, termo):
            return DiagnosticoIXC(
                termo_buscado=termo,
                encontrado=True,
                status_operacional="FALHA_TECNICA_OFFLINE",
                fibra_onus=[{"causa_ultima_queda": "Power fail"}],
            )

        def buscar_chamados_recentes(self, *, status=None, termo_titulo=None, rp=10):
            return [{"id": "999", "status": "A"}]

    enriquecer_lote_com_ixc(corr, ixc_client=_FakeIXC())
    assert "Diagnóstico IXC" in corr.resumo_ixc
    assert "falha técnica" in corr.resumo_ixc
    assert "1 O.S. aberta" in corr.resumo_ixc
