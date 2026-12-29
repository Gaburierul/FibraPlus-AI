"""
Testes automatizados do Pacote 3 — Trilha de Auditoria Admin, Séries SVG e RBAC.
"""
from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from noc.auditoria import AuditStore
from noc.auth import UserStore
from noc.chat_jobs import GerenciadorExecucoesChat
from noc.chat_store import ChatStore
from noc.tools.ravicor import _resumir_historico_sensor


def _setup_painel(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    import server.painel as painel

    monkeypatch.setenv("NOC_AUTH_ENABLED", "true")
    monkeypatch.setenv("NOC_AUTH_SECRET", "segredo-testes-pacote3-1234567890")
    monkeypatch.setenv("NOC_ADMIN_USER", "admin")
    monkeypatch.setenv("NOC_ADMIN_PASSWORD", "AdminSenha123!")

    monkeypatch.setattr(painel, "store", ChatStore(tmp_path / "chat.sqlite3"))
    monkeypatch.setattr(painel, "user_store", UserStore(tmp_path / "users.sqlite3"))
    monkeypatch.setattr(painel, "audit_store", AuditStore(tmp_path / "audit.sqlite3"))
    monkeypatch.setattr(painel, "chat_jobs", GerenciadorExecucoesChat())
    monkeypatch.setattr(painel, "PASTA_ANEXOS", tmp_path / "anexos")

    painel.user_store.criar_usuario("suporte3", "SuporteTres123!", papel="user")
    return painel, TestClient(painel.app)


def test_audit_store_poda_e_filtros(tmp_path: Path):
    audit = AuditStore(tmp_path / "audit.sqlite3", max_registros=100)
    for i in range(115):
        audit.registrar("login_ok", usuario=f"user{i}", papel="user", ip="127.0.0.1", sucesso=True)
    audit.registrar("login_falha", usuario="invasor", detalhe="Senha incorreta", ip="10.0.0.9", sucesso=False)

    res_all = audit.listar(limite=200)
    assert res_all["total_exibido"] == 100  # poda respeitou max_registros=100
    assert res_all["resumo_24h"]["falhas_login"] == 1

    so_falhas = audit.listar(somente_falhas=True)
    assert len(so_falhas["eventos"]) == 1
    assert so_falhas["eventos"][0]["usuario"] == "invasor"
    assert so_falhas["eventos"][0]["sucesso"] is False


def test_auditoria_api_rbac_e_eventos_sem_vazar_senhas(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    painel, cli = _setup_painel(tmp_path, monkeypatch)

    def _falso_investigar(pergunta: str, *, modelo=None, **_kwargs):
        yield {"tipo": "texto", "delta": f"OK {pergunta}"}
        yield {
            "tipo": "concluido",
            "modelo": modelo or "gemini-4-helium",
            "texto_completo": f"OK {pergunta}",
            "ferramentas_usadas": [],
            "tokens": {"total_tokens": 60},
        }

    monkeypatch.setattr(painel, "investigar_streaming", _falso_investigar)

    # 1. Tentativa de login inválida -> registrada como login_falha
    r_bad = cli.post("/api/auth/login", json={"usuario": "admin", "senha": "SenhaErradaNaoPodeVazar!"})
    assert r_bad.status_code == 401

    # 2. Login como user -> bloqueado na rota de auditoria (HTTP 403)
    cli_user = TestClient(painel.app)
    assert cli_user.post("/api/auth/login", json={"usuario": "suporte3", "senha": "SuporteTres123!"}).status_code == 200
    assert cli_user.get("/api/admin/auditoria").status_code == 403

    # 3. Login como admin, cria usuário, envia anexo, usa modelo pago Helium e exclui conversa
    assert cli.post("/api/auth/login", json={"usuario": "admin", "senha": "AdminSenha123!"}).status_code == 200
    assert cli.post(
        "/api/usuarios",
        json={"usuario": "novo.noc", "senha": "SenhaUltraSecreta999!", "papel": "user"},
    ).status_code == 201

    cid = cli.post("/api/conversas", json={"titulo": "Teste Auditoria", "modelo": "gemini-4-helium"}).json()["id"]
    assert cli.post(
        f"/api/conversas/{cid}/anexos",
        files={"arquivo": ("router.log", b"interface up\n", "text/plain")},
    ).status_code == 201
    assert cli.post(
        f"/api/conversas/{cid}/mensagens",
        json={"conteudo": "Verifique status", "modelo": "gemini-4-helium"},
    ).status_code == 200
    assert cli.delete(f"/api/conversas/{cid}").status_code == 200

    # 4. Consulta trilha de auditoria como Admin
    r_aud = cli.get("/api/admin/auditoria?limite=50")
    assert r_aud.status_code == 200
    dados = r_aud.json()
    acoes = {e["acao"] for e in dados["eventos"]}
    assert {"login_falha", "login_ok", "usuario_criado", "anexo_enviado", "modelo_pago_usado", "conversa_excluida"} <= acoes
    assert dados["resumo_24h"]["falhas_login"] >= 1
    assert dados["resumo_24h"]["acoes_admin"] >= 1
    assert dados["resumo_24h"]["modelos_pagos"] >= 1

    # Garantia LGPD/segurança: nenhuma senha jamais aparece na trilha
    texto_aud = r_aud.text
    assert "SenhaErradaNaoPodeVazar!" not in texto_aud
    assert "SenhaUltraSecreta999!" not in texto_aud
    assert "AdminSenha123!" not in texto_aud


def test_resumir_historico_sensor_gera_series_amostradas_para_svg():
    # Simula 240 amostras (4h minuto a minuto)
    pontos = []
    for i in range(240):
        hh = 10 + (i // 60)
        mm = i % 60
        pontos.append({
            "timestamp": f"2026-12-28 {hh:02d}:{mm:02d}:00",
            "status": 6,
            "status_text": "OK",
            "values": [
                {"name": "Latência", "value": str(12.5 + (i % 7)), "unit": "ms"},
                {"name": "Perda de pacotes", "value": "0" if i != 100 else "5", "unit": "%"},
            ],
        })
    res = _resumir_historico_sensor({"sensor_id": 10, "sensor_name": "YouTube", "data": pontos}, horas=4)
    assert len(res["serie_latencia"]) == 48
    assert len(res["serie_perda"]) == 48
    assert res["serie_latencia"][0]["t"] == "10:00"
    assert res["serie_latencia"][-1]["t"] == "13:59"
    assert res["latencia_ms"]["min"] == 12.5


def test_edicao_completa_usuario_login_nome_senha_transfere_dados_e_renova_sessao(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    painel, cli_admin = _setup_painel(tmp_path, monkeypatch)

    # Usuário suporte3 cria uma pasta e uma conversa antes de ter o login renomeado
    cli_u = TestClient(painel.app)
    assert cli_u.post("/api/auth/login", json={"usuario": "suporte3", "senha": "SuporteTres123!"}).status_code == 200
    pasta_u = cli_u.post("/api/pastas", json={"nome": "Meus Chamados"}).json()["pasta"]
    conv_u = cli_u.post("/api/conversas", json={"titulo": "Incidente 1", "pasta_id": pasta_u["id"]}).json()

    # Admin loga e busca o ID de suporte3
    assert cli_admin.post("/api/auth/login", json={"usuario": "admin", "senha": "AdminSenha123!"}).status_code == 200
    lista = cli_admin.get("/api/usuarios").json()["usuarios"]
    alvo = next(u for u in lista if u["usuario"] == "suporte3")
    admin_row = next(u for u in lista if u["usuario"] == "admin")

    # Tentar renomear para um login já existente ('admin') -> HTTP 422
    r_dup = cli_admin.patch(f"/api/usuarios/{alvo['id']}", json={"usuario": "admin"})
    assert r_dup.status_code == 422

    # Senha composta apenas por espaços deve ser rejeitada -> HTTP 422
    r_esp = cli_admin.patch(f"/api/usuarios/{alvo['id']}", json={"nova_senha": "        "})
    assert r_esp.status_code == 422

    # Edita TUDO de suporte3: login, nome, perfil e senha
    r_edit = cli_admin.patch(
        f"/api/usuarios/{alvo['id']}",
        json={
            "usuario": "suporte.novo",
            "nome_exibicao": "João Suporte N2",
            "papel": "admin",
            "ativo": True,
            "nova_senha": "NovaSenhaForte99!",
        },
    )
    assert r_edit.status_code == 200, r_edit.text
    editado = r_edit.json()["usuario"]
    assert editado["usuario"] == "suporte.novo"
    assert editado["nome_exibicao"] == "João Suporte N2"
    assert editado["papel"] == "admin"

    # Sessão antiga de suporte3 foi revogada (401) e login antigo falha (401)
    assert cli_u.get("/api/config").status_code == 401
    assert cli_u.post("/api/auth/login", json={"usuario": "suporte3", "senha": "SuporteTres123!"}).status_code == 401

    # Novo login + nova senha autenticam e enxergam a pasta e conversa transferidas
    cli_novo = TestClient(painel.app)
    assert cli_novo.post(
        "/api/auth/login", json={"usuario": "suporte.novo", "senha": "NovaSenhaForte99!"}
    ).status_code == 200
    assert any(p["id"] == pasta_u["id"] for p in cli_novo.get("/api/pastas").json()["pastas"])
    assert cli_novo.get(f"/api/conversas/{conv_u['id']}").status_code == 200

    # Próprio admin pode editar o próprio nome e login sem perder a sessão (cookie renovado)
    r_self = cli_admin.patch(
        f"/api/usuarios/{admin_row['id']}",
        json={"usuario": "admin.noc", "nome_exibicao": "Admin Principal"},
    )
    assert r_self.status_code == 200
    assert r_self.json()["sessao_atualizada"] is True
    assert r_self.json()["usuario_atual"] == "admin.noc"
    # Continua autenticado imediatamente usando o novo cookie
    me = cli_admin.get("/api/auth/me").json()
    assert me["autenticado"] is True
    assert me["usuario"] == "admin.noc"

    # Trilha de auditoria registrou a troca de login sem vazar a nova senha
    r_aud = cli_admin.get("/api/admin/auditoria?acao=usuario_atualizado")
    assert r_aud.status_code == 200
    assert "login=suporte3->suporte.novo" in r_aud.text
    assert "NovaSenhaForte99!" not in r_aud.text

    # Hardening contra reutilização de login após exclusão: novo usuário com mesmo login não herda dados antigos
    assert cli_admin.delete(f"/api/usuarios/{alvo['id']}").status_code == 200
    r_rec = cli_admin.post(
        "/api/usuarios",
        json={"usuario": "suporte.novo", "nome_exibicao": "Outro Operador", "papel": "user", "senha": "OutraSenhaForte1!"},
    )
    assert r_rec.status_code == 201
    cli_rec = TestClient(painel.app)
    assert cli_rec.post("/api/auth/login", json={"usuario": "suporte.novo", "senha": "OutraSenhaForte1!"}).status_code == 200
    assert cli_rec.get("/api/pastas").json()["pastas"] == []
    assert cli_rec.get(f"/api/conversas/{conv_u['id']}").status_code == 403
