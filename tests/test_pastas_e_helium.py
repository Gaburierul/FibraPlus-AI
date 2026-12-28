"""
Testes automatizados para Pastas Personalizadas, Renomeação Livre de Chats e Migração Hydrogen -> Helium.
"""
from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from noc.agente_investigacao import resolver_modelo
from noc.auth import UserStore, eh_modelo_pago
from noc.chat_jobs import GerenciadorExecucoesChat
from noc.chat_store import ChatStore
from noc.custos import calcular_custo_tokens


def _setup_painel(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    import server.painel as painel

    monkeypatch.setenv("NOC_AUTH_ENABLED", "true")
    monkeypatch.setenv("NOC_AUTH_SECRET", "segredo-testes-pastas-helium-123456")
    monkeypatch.setenv("NOC_ADMIN_USER", "admin")
    monkeypatch.setenv("NOC_ADMIN_PASSWORD", "AdminSenha123!")

    monkeypatch.setattr(painel, "store", ChatStore(tmp_path / "chat.sqlite3"))
    monkeypatch.setattr(painel, "user_store", UserStore(tmp_path / "users.sqlite3"))
    monkeypatch.setattr(painel, "chat_jobs", GerenciadorExecucoesChat())
    monkeypatch.setattr(painel, "PASTA_ANEXOS", tmp_path / "anexos")

    painel.user_store.criar_usuario("usr1", "SenhaUsuario1!", papel="user")
    painel.user_store.criar_usuario("usr2", "SenhaUsuario2!", papel="user")
    return painel, TestClient(painel.app)


def _logar(client: TestClient, usuario: str, senha: str) -> None:
    r = client.post("/api/auth/login", json={"usuario": usuario, "senha": senha})
    assert r.status_code == 200, r.text


def test_crud_pastas_mover_renomear_chats_e_isolamento_rbac(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    painel, cli1 = _setup_painel(tmp_path, monkeypatch)
    _logar(cli1, "usr1", "SenhaUsuario1!")

    # 1. Criar e renomear pasta
    r_p1 = cli1.post("/api/pastas", json={"nome": "Incidentes Borda", "cor": "vermelho"})
    assert r_p1.status_code == 201
    p1 = r_p1.json()["pasta"]
    assert p1["nome"] == "Incidentes Borda"
    assert p1["cor"] == "vermelho"

    r_ren_p = cli1.patch(f"/api/pastas/{p1['id']}", json={"nome": "Borda BGP", "cor": "azul"})
    assert r_ren_p.status_code == 200
    assert r_ren_p.json()["pasta"]["nome"] == "Borda BGP"
    assert r_ren_p.json()["pasta"]["cor"] == "azul"

    # 2. Criar chat já dentro da pasta e chat na raiz
    c_in = cli1.post("/api/conversas", json={"titulo": "Chat BGP", "pasta_id": p1["id"]}).json()
    c_out = cli1.post("/api/conversas", json={"titulo": "Chat Raiz"}).json()
    assert c_in["pasta_id"] == p1["id"]
    assert c_out["pasta_id"] is None

    # 3. Filtrar por pasta e por __sem_pasta__
    da_pasta = cli1.get(f"/api/conversas?pasta_id={p1['id']}").json()["conversas"]
    assert [c["id"] for c in da_pasta] == [c_in["id"]]
    sem_pasta = cli1.get("/api/conversas?pasta_id=__sem_pasta__").json()["conversas"]
    assert [c["id"] for c in sem_pasta] == [c_out["id"]]

    # 4. Renomear chat livremente e mover entre pastas (e voltar para raiz com pasta_id=null)
    r_ren_c = cli1.patch(f"/api/conversas/{c_out['id']}", json={"titulo": "Título Personalizado NOC"})
    assert r_ren_c.status_code == 200
    assert r_ren_c.json()["titulo"] == "Título Personalizado NOC"
    assert r_ren_c.json()["pasta_id"] is None  # não altera pasta quando campo não enviado

    r_mov = cli1.patch(f"/api/conversas/{c_out['id']}", json={"pasta_id": p1["id"]})
    assert r_mov.status_code == 200
    assert r_mov.json()["pasta_id"] == p1["id"]

    # Contador da pasta atualizou para 2
    pastas = cli1.get("/api/pastas").json()["pastas"]
    assert pastas[0]["total_conversas"] == 2

    # Mover de volta para raiz com pasta_id=None
    r_raiz = cli1.patch(f"/api/conversas/{c_out['id']}", json={"pasta_id": None})
    assert r_raiz.status_code == 200
    assert r_raiz.json()["pasta_id"] is None

    # 5. Isolamento entre usuários: usr2 não vê, não edita, não exclui e não vincula chat na pasta de usr1
    cli2 = TestClient(painel.app)
    _logar(cli2, "usr2", "SenhaUsuario2!")
    assert cli2.get("/api/pastas").json()["pastas"] == []
    assert cli2.patch(f"/api/pastas/{p1['id']}", json={"nome": "Invasão"}).status_code == 403
    assert cli2.delete(f"/api/pastas/{p1['id']}").status_code == 403
    assert cli2.post("/api/conversas", json={"titulo": "Invasão", "pasta_id": p1["id"]}).status_code == 403

    # 6. Excluir pasta preserva os chats (apenas zera pasta_id)
    assert cli1.delete(f"/api/pastas/{p1['id']}").status_code == 200
    conv_preservada = cli1.get(f"/api/conversas/{c_in['id']}").json()
    assert conv_preservada["id"] == c_in["id"]
    assert conv_preservada["pasta_id"] is None


def test_migracao_hydrogen_para_helium_custos_e_rbac(monkeypatch: pytest.MonkeyPatch):
    monkeypatch.delenv("NVIDIA_API_KEY", raising=False)

    # Aliases legados e novos resolvem para gemini-4-helium no admin
    for alias in ("helium", "gemini-helium", "gemini-4-helium", "hydrogen", "gemini-4-hydrogen"):
        assert resolver_modelo(alias, papel="admin")[0] == "gemini-4-helium"

    # RBAC: bloqueio rigoroso para user em todos os nomes de Helium/Hydrogen/Neon
    for pago in ("helium", "gemini-helium", "gemini-4-helium", "hydrogen", "gemini-4-hydrogen", "neon"):
        assert eh_modelo_pago(pago) is True
        with pytest.raises(PermissionError):
            resolver_modelo(pago, papel="user")

    # Tarifa idêntica (US$ 1.50/1M in, US$ 7.50/1M out, US$ 0.075/1M cache)
    tok = {
        "total_input_tokens": 100_000,
        "total_cached_tokens": 40_000,
        "total_output_tokens": 2_000,
        "total_thought_tokens": 1_000,
    }
    c_he = calcular_custo_tokens("gemini-4-helium", tok, usd_brl=5.85)
    c_hy = calcular_custo_tokens("gemini-4-hydrogen", tok, usd_brl=5.85)
    assert c_he == c_hy
    assert c_he["usd"] > 0
