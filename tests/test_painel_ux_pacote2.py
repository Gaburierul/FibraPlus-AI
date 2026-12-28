"""
Testes automatizados do Pacote 2 — UX de Chat & Produtividade NOC.

Cobre:
- Fixar (Pin) e etiquetar conversas por categoria, ordenação prioritária e filtros na listagem.
- Editar última pergunta e regenerar resposta preservando anexos e respeitando RBAC/posse.
- Exportação de conversa em HTML A4 para impressão/PDF (escape anti-XSS e isolamento por dono).
"""
from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from noc.auth import UserStore
from noc.chat_jobs import GerenciadorExecucoesChat
from noc.chat_store import ChatStore


def _setup_painel(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    import server.painel as painel

    monkeypatch.setenv("NOC_AUTH_ENABLED", "true")
    monkeypatch.setenv("NOC_AUTH_SECRET", "segredo-testes-pacote2-1234567890")
    monkeypatch.setenv("NOC_ADMIN_USER", "admin")
    monkeypatch.setenv("NOC_ADMIN_PASSWORD", "AdminSenha123!")

    monkeypatch.setattr(painel, "store", ChatStore(tmp_path / "chat.sqlite3"))
    monkeypatch.setattr(painel, "user_store", UserStore(tmp_path / "users.sqlite3"))
    monkeypatch.setattr(painel, "chat_jobs", GerenciadorExecucoesChat())
    monkeypatch.setattr(painel, "PASTA_ANEXOS", tmp_path / "anexos")

    painel.user_store.criar_usuario("analista1", "AnalistaUm123!", papel="user")
    painel.user_store.criar_usuario("analista2", "AnalistaDois123!", papel="user")
    return painel, TestClient(painel.app)


def _logar(client: TestClient, usuario: str, senha: str) -> None:
    r = client.post("/api/auth/login", json={"usuario": usuario, "senha": senha})
    assert r.status_code == 200, r.text


def test_pin_categorias_ordenacao_e_filtros(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    _, client = _setup_painel(tmp_path, monkeypatch)
    _logar(client, "analista1", "AnalistaUm123!")

    c1 = client.post("/api/conversas", json={"titulo": "Queda PON Central", "categoria": "ftth"}).json()
    c2 = client.post("/api/conversas", json={"titulo": "Saturação PE01", "categoria": "backbone"}).json()
    c3 = client.post("/api/conversas", json={"titulo": "Cliente sem sinal", "categoria": "cliente"}).json()

    # Fixa a conversa mais antiga (c1) -> deve aparecer no topo
    r_pin = client.patch(f"/api/conversas/{c1['id']}", json={"fixada": True})
    assert r_pin.status_code == 200
    assert r_pin.json()["fixada"] is True

    lista = client.get("/api/conversas").json()["conversas"]
    assert lista[0]["id"] == c1["id"]
    assert lista[0]["fixada"] is True

    # Filtro somente fixadas
    fixadas = client.get("/api/conversas?somente_fixadas=true").json()["conversas"]
    assert [c["id"] for c in fixadas] == [c1["id"]]

    # Filtro por categoria
    so_bb = client.get("/api/conversas?categoria=backbone").json()["conversas"]
    assert [c["id"] for c in so_bb] == [c2["id"]]

    # Categoria inválida é normalizada para vazio (nunca grava lixo arbitrário)
    r_inv = client.patch(f"/api/conversas/{c3['id']}", json={"categoria": "<script>x</script>"})
    assert r_inv.status_code == 200
    assert r_inv.json()["categoria"] == ""


def test_editar_e_regenerar_ultimo_turno_preservando_anexos_e_rbac(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    painel, client = _setup_painel(tmp_path, monkeypatch)

    chamadas: list[dict[str, Any]] = []

    def _falso_investigar(pergunta: str, *, historico_mensagens=None, anexos_atuais=None, **_kwargs):
        chamadas.append({
            "pergunta": pergunta,
            "historico_len": len(historico_mensagens or []),
            "anexos": list(anexos_atuais or []),
        })
        resp_txt = f"Resposta #{len(chamadas)} para: {pergunta}"
        yield {"tipo": "texto", "delta": resp_txt}
        yield {
            "tipo": "concluido",
            "modelo": "nvidia/nemotron-3.5-super-vl-120b-a12b",
            "texto_completo": resp_txt,
            "ferramentas_usadas": [],
            "tokens": {"total_tokens": 90},
        }

    monkeypatch.setattr(painel, "investigar_streaming", _falso_investigar)

    _logar(client, "analista1", "AnalistaUm123!")
    cid = client.post("/api/conversas", json={"titulo": "Nova verificação"}).json()["id"]

    # Anexa um log e envia o 1º turno
    anx = client.post(
        f"/api/conversas/{cid}/anexos",
        files={"arquivo": ("bgp.log", b"BGP peer 10.0.0.1 DOWN\n", "text/plain")},
    ).json()["anexo"]

    r1 = client.post(
        f"/api/conversas/{cid}/mensagens",
        json={"conteudo": "Verifique esse log BGP", "anexo_ids": [anx["id"]]},
    )
    assert r1.status_code == 200
    assert "Resposta #1" in r1.text
    assert len(chamadas[0]["anexos"]) == 1

    # Regenera SEM alterar texto -> apaga Resposta #1 e preserva o anexo no agente
    r2 = client.post(f"/api/conversas/{cid}/regenerar", json={})
    assert r2.status_code == 200
    assert "Resposta #2" in r2.text
    assert len(chamadas[1]["anexos"]) == 1
    assert chamadas[1]["pergunta"] == "Verifique esse log BGP"

    # Edita a última pergunta e reexecuta -> atualiza pergunta, título e mantém anexo
    r3 = client.post(
        f"/api/conversas/{cid}/regenerar",
        json={"conteudo": "Analise a queda do peer 10.0.0.1 no log"},
    )
    assert r3.status_code == 200
    assert "Resposta #3" in r3.text
    assert len(chamadas[2]["anexos"]) == 1

    conv = client.get(f"/api/conversas/{cid}").json()
    assert len(conv["mensagens"]) == 2
    assert conv["mensagens"][0]["conteudo"] == "Analise a queda do peer 10.0.0.1 no log"
    assert len(conv["mensagens"][0]["anexos"]) == 1
    assert "Resposta #3" in conv["mensagens"][1]["conteudo"]
    assert "10.0.0.1" in conv["titulo"]

    # Perfil user NÃO pode regenerar com modelo pago (Neon/Hydrogen)
    r_pago = client.post(f"/api/conversas/{cid}/regenerar", json={"modelo": "gemini-4-neon"})
    assert r_pago.status_code == 403

    # Outro usuário NÃO pode regenerar, fixar nem imprimir conversa de terceiro
    client2 = TestClient(painel.app)
    _logar(client2, "analista2", "AnalistaDois123!")
    assert client2.post(f"/api/conversas/{cid}/regenerar", json={}).status_code == 403
    assert client2.patch(f"/api/conversas/{cid}", json={"fixada": True}).status_code == 403
    assert client2.get(f"/api/conversas/{cid}/imprimir").status_code == 403


def test_imprimir_conversa_pdf_escape_xss_e_headers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    painel, client = _setup_painel(tmp_path, monkeypatch)
    _logar(client, "analista1", "AnalistaUm123!")

    cid = client.post("/api/conversas", json={"titulo": "Incidente <script>alert(1)</script>"}).json()["id"]
    painel.store.salvar_mensagem(cid, "user", "Checar <img src=x onerror=alert(1)>")
    painel.store.salvar_mensagem(cid, "assistant", "### Diagnóstico\nSem falhas.")

    r = client.get(f"/api/conversas/{cid}/imprimir?auto_print=1")
    assert r.status_code == 200
    assert "private, no-store" in r.headers["cache-control"]
    assert "<script>alert(1)</script>" not in r.text
    assert "<img src=x" not in r.text
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in r.text
    assert 'data-auto-print="1"' in r.text
    assert "/static/print_init.js" in r.text


def test_autoclassificacao_categoria_e_preservacao_escolha_manual(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    from noc.chat_store import classificar_categoria_automatica

    assert classificar_categoria_automatica("Queda de sessões BGP e anomalia DDoS no Flow da borda") == "borda"
    assert classificar_categoria_automatica("Diagnostique o cliente joao.silva no IXC serial ZTEGD14E71BF") == "cliente"
    assert classificar_categoria_automatica("Queda massiva de ONUs em LOS na PON 1/2/4 da OLT SmartOLT") == "ftth"
    assert classificar_categoria_automatica("YouTube e WhatsApp lentos, verificar Downdetector e DNS externo") == "externo"
    assert classificar_categoria_automatica("Flapping na Eth-Trunk6 e OSPF do PE01 no Zabbix") == "backbone"

    painel, client = _setup_painel(tmp_path, monkeypatch)

    def _falso_investigar(pergunta: str, **_kwargs):
        yield {"tipo": "texto", "delta": f"OK: {pergunta}"}
        yield {
            "tipo": "concluido",
            "modelo": "nvidia/nemotron-3.5-super-vl-120b-a12b",
            "texto_completo": f"OK: {pergunta}",
            "ferramentas_usadas": [],
            "tokens": {"total_tokens": 50},
        }

    monkeypatch.setattr(painel, "investigar_streaming", _falso_investigar)
    _logar(client, "analista1", "AnalistaUm123!")

    # 1. Sem categoria prévia -> sistema classifica automaticamente como 'ftth' e envia evento SSE
    cid_auto = client.post("/api/conversas", json={"titulo": "Nova verificação"}).json()["id"]
    r_auto = client.post(
        f"/api/conversas/{cid_auto}/mensagens",
        json={"conteudo": "Investigue a queda de PON 1/2/4 na OLT SmartOLT com 20 ONUs em LOS"},
    )
    assert r_auto.status_code == 200
    assert '"tipo": "categoria"' in r_auto.text
    assert '"categoria": "ftth"' in r_auto.text
    assert client.get(f"/api/conversas/{cid_auto}").json()["categoria"] == "ftth"

    # 2. Usuário altera manualmente -> mudança persiste e novas mensagens NÃO sobrescrevem
    r_man = client.patch(f"/api/conversas/{cid_auto}", json={"categoria": "cliente"})
    assert r_man.status_code == 200
    assert r_man.json()["categoria"] == "cliente"
    r_seg = client.post(
        f"/api/conversas/{cid_auto}/mensagens",
        json={"conteudo": "Verifique também o BGP da borda no Flow"},
    )
    assert r_seg.status_code == 200
    assert client.get(f"/api/conversas/{cid_auto}").json()["categoria"] == "cliente"
