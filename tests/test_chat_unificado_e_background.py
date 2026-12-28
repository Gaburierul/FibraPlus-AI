from __future__ import annotations

import asyncio
import json
import threading
import time
from pathlib import Path

from fastapi.testclient import TestClient

from noc import agente_investigacao, llm_provider
from noc.auth import UserStore
from noc.chat_jobs import GerenciadorExecucoesChat
from noc.chat_store import ChatStore
from server import painel


def _setup_painel(tmp_path: Path, monkeypatch, *, auth: bool = False):
    store = ChatStore(tmp_path / "chat.sqlite3")
    jobs = GerenciadorExecucoesChat()
    monkeypatch.setattr(painel, "store", store)
    monkeypatch.setattr(painel, "chat_jobs", jobs)
    monkeypatch.setenv("NOC_AUTH_ENABLED", "true" if auth else "false")
    if auth:
        monkeypatch.setenv("NOC_SESSION_SECRET", "segredo-test-chat-unificado-bg-0123456789")
        monkeypatch.setenv("NOC_ADMIN_USER", "admin")
        monkeypatch.setenv("NOC_ADMIN_PASSWORD", "admin1234")
        monkeypatch.setenv("NOC_USER_USER", "suporte")
        monkeypatch.setenv("NOC_USER_PASSWORD", "suporte1234")
        ustore = UserStore(tmp_path / "users.sqlite3")
        monkeypatch.setattr(painel, "user_store", ustore)
    return store, jobs


def test_ia_unificada_nvidia_sem_divisao_rapido_profundo(monkeypatch):
    monkeypatch.setenv("NVIDIA_API_KEY", "nvapi-fake")
    monkeypatch.setenv("NOC_CHAT_PROVIDER", "nvidia")
    monkeypatch.delenv("NVIDIA_CHAT_MODEL", raising=False)

    nv_map = llm_provider.modelos_nvidia_chat()
    assert len(nv_map) == 1
    modelo_unico = next(iter(nv_map.keys()))
    assert modelo_unico == llm_provider.NVIDIA_MODELO_CHAT_PADRAO
    assert nv_map[modelo_unico]["nome"] == "NVIDIA NOC"
    assert nv_map[modelo_unico]["thinking_padrao"] == "medium"

    # Perfil user recebe exclusivamente 1 IA unificada (sem Rápido vs Profundo nem Gemini)
    cat_user = agente_investigacao.obter_modelos_disponiveis(papel="user")
    assert list(cat_user.keys()) == [modelo_unico]

    # Perfil admin recebe a IA unificada NVIDIA como padrão + bônus Hydrogen/Neon
    cat_admin = agente_investigacao.obter_modelos_disponiveis(papel="admin")
    assert agente_investigacao.modelo_chat_padrao_ativo(papel="admin") == modelo_unico
    assert list(cat_admin.keys()) == [modelo_unico, "gemini-4-hydrogen", "gemini-4-neon"]

    # Aliases antigos continuam resolvendo limpo para a IA unificada (compatibilidade)
    for alias in (
        "nvidia",
        "nvidia_rapido",
        "nvidia_profundo",
        "rapido",
        "profundo",
        "nvidia/nemotron-3-nano-omni-30b-a3b-reasoning",
    ):
        assert agente_investigacao.resolver_modelo(alias, papel="user")[0] == modelo_unico
        assert agente_investigacao.resolver_modelo(alias, papel="admin")[0] == modelo_unico


def test_isolamento_estrito_entre_conversas(tmp_path: Path, monkeypatch):
    _setup_painel(tmp_path, monkeypatch, auth=False)
    monkeypatch.setenv("NVIDIA_API_KEY", "nvapi-fake")
    monkeypatch.setenv("NOC_CHAT_PROVIDER", "nvidia")

    historicos_vistos: list[tuple[str, list[dict]]] = []

    def falso_agente(pergunta, *, historico_mensagens=None, modelo=None, papel="admin", cancel_event=None):
        historicos_vistos.append((pergunta, list(historico_mensagens or [])))
        yield {"tipo": "texto", "delta": f"Resposta para: {pergunta}"}
        yield {
            "tipo": "concluido",
            "modelo": modelo or llm_provider.NVIDIA_MODELO_CHAT_PADRAO,
            "provedor": "nvidia",
            "texto_completo": f"Resposta para: {pergunta}",
            "ferramentas_usadas": [],
            "tokens": {"total_tokens": 50},
        }

    monkeypatch.setattr(painel, "investigar_streaming", falso_agente)
    client = TestClient(painel.app)

    c1 = client.post("/api/conversas", json={"titulo": "Chat A"}).json()["id"]
    c2 = client.post("/api/conversas", json={"titulo": "Chat B"}).json()["id"]

    # Envia 2 turnos no Chat A e 1 turno no Chat B
    assert client.post(f"/api/conversas/{c1}/mensagens", json={"conteudo": "Queda na OLT-ALFA"}).status_code == 200
    assert client.post(f"/api/conversas/{c1}/mensagens", json={"conteudo": "Cheque sinal da PON 1/1/2"}).status_code == 200
    assert client.post(f"/api/conversas/{c2}/mensagens", json={"conteudo": "Status BGP Borda Beta"}).status_code == 200

    # Turno 1 do Chat A: histórico vazio
    assert historicos_vistos[0][0] == "Queda na OLT-ALFA"
    assert historicos_vistos[0][1] == []

    # Turno 2 do Chat A: contém apenas mensagens do Chat A
    assert len(historicos_vistos[1][1]) == 2
    assert all("OLT-ALFA" in m["conteudo"] for m in historicos_vistos[1][1])

    # Turno 1 do Chat B: histórico ESTRITAMENTE vazio (zero vazamento do Chat A)
    assert historicos_vistos[2][0] == "Status BGP Borda Beta"
    assert historicos_vistos[2][1] == []

    # Prompt de sistema reforça isolamento explícito em ambos os perfis
    assert "EXCLUSIVAMENTE nas mensagens deste chat atual" in agente_investigacao._instrucao_sistema_chat(papel="admin")
    assert "EXCLUSIVAMENTE nas mensagens deste chat atual" in agente_investigacao._instrucao_sistema_chat(papel="user")


def test_background_persiste_apos_desconexao_e_permite_reattach(tmp_path: Path, monkeypatch):
    store, jobs = _setup_painel(tmp_path, monkeypatch, auth=False)
    conv = store.criar_conversa("Investigação bg", modelo=llm_provider.NVIDIA_MODELO_CHAT_PADRAO)
    cid = conv["id"]
    store.salvar_mensagem(cid, "user", "Analise flapping na borda")

    ev_meio = threading.Event()
    ev_liberar = threading.Event()

    def gerador_lento(cancel_ev):
        yield {"tipo": "status", "texto": "Consultando Zabbix..."}
        yield {
            "tipo": "ferramenta_inicio",
            "call_id": "tc1",
            "nome": "zabbix_problemas_ativos",
            "rotulo": "Zabbix: ativos",
        }
        yield {
            "tipo": "ferramenta_fim",
            "call_id": "tc1",
            "nome": "zabbix_problemas_ativos",
            "rotulo": "Zabbix: ativos",
            "ok": True,
            "resumo": "2 problemas",
            "duracao_ms": 42,
        }
        yield {"tipo": "texto", "delta": "Parte 1 da análise. "}
        ev_meio.set()
        ev_liberar.wait(timeout=5.0)
        yield {"tipo": "texto", "delta": "Parte 2 concluída."}
        yield {
            "tipo": "concluido",
            "modelo": llm_provider.NVIDIA_MODELO_CHAT_PADRAO,
            "provedor": "nvidia",
            "texto_completo": "Parte 1 da análise. Parte 2 concluída.",
            "ferramentas_usadas": [{"nome": "zabbix_problemas_ativos", "ok": True, "resumo": "2 problemas"}],
            "tokens": {"total_tokens": 180},
        }

    loop = asyncio.new_event_loop()
    try:
        _, fila_inicial = jobs.iniciar_e_assinar(
            conversa_id=cid,
            model_id=llm_provider.NVIDIA_MODELO_CHAT_PADRAO,
            novo_titulo=None,
            loop=loop,
            gerador_fn=gerador_lento,
            store=store,
        )
        assert ev_meio.wait(timeout=3.0)
        time.sleep(0.05)

        # Simula navegador fechando/saindo da tela: desassina sem cancelar background!
        jobs.desassinar(cid, fila_inicial)

        # Enquanto roda em background, API lista como em_andamento e expõe snapshot vivo
        client = TestClient(painel.app)
        lista = client.get("/api/conversas").json()["conversas"]
        alvo = next(c for c in lista if c["id"] == cid)
        assert alvo["em_andamento"] is True

        detalhe = client.get(f"/api/conversas/{cid}").json()
        assert detalhe["em_andamento"] is True
        assert detalhe["execucao_ativa"]["texto"] == "Parte 1 da análise. "
        assert len(detalhe["execucao_ativa"]["ferramentas"]) == 1

        # Enviar 2ª mensagem enquanto ainda processa devolve HTTP 409 sem duplicar mensagem do usuário
        r_409 = client.post(f"/api/conversas/{cid}/mensagens", json={"conteudo": "outra"})
        assert r_409.status_code == 409
        assert len(store.obter_conversa(cid)["mensagens"]) == 1

        # Reconecta via /stream enquanto conclui em background
        def _liberar_depois():
            time.sleep(0.1)
            ev_liberar.set()

        threading.Thread(target=_liberar_depois, daemon=True).start()
        r_stream = client.get(f"/api/conversas/{cid}/stream")
        assert r_stream.status_code == 200
        eventos_reattach = [
            json.loads(line[5:].strip())
            for line in r_stream.text.splitlines()
            if line.startswith("data:") and line[5:].strip() != "[DONE]"
        ]
        tipos = [e["tipo"] for e in eventos_reattach]
        assert tipos[0] == "snapshot"
        assert eventos_reattach[0]["texto"] == "Parte 1 da análise. "
        assert "concluido" in tipos

        # Resposta final persistida no SQLite e em_andamento volta para False
        detalhe_final = client.get(f"/api/conversas/{cid}").json()
        assert detalhe_final["em_andamento"] is False
        assert len(detalhe_final["mensagens"]) == 2
        assert detalhe_final["mensagens"][1]["conteudo"] == "Parte 1 da análise. Parte 2 concluída."

        # Chamar /stream depois de concluído responde ja_concluido imediatamente
        r_pos = client.get(f"/api/conversas/{cid}/stream")
        assert '"ja_concluido"' in r_pos.text
    finally:
        loop.close()


def test_cancelamento_explicito_e_rbac_endpoints_stream_cancelar(tmp_path: Path, monkeypatch):
    store, jobs = _setup_painel(tmp_path, monkeypatch, auth=True)
    monkeypatch.setenv("NVIDIA_API_KEY", "nvapi-fake")

    cli_admin = TestClient(painel.app)
    cli_user = TestClient(painel.app)
    assert cli_admin.post("/api/auth/login", json={"usuario": "admin", "senha": "admin1234"}).status_code == 200
    assert cli_user.post("/api/auth/login", json={"usuario": "suporte", "senha": "suporte1234"}).status_code == 200

    cid_admin = cli_admin.post("/api/conversas", json={"titulo": "Privada Admin"}).json()["id"]
    store.salvar_mensagem(cid_admin, "user", "Checar backbone")

    # Perfil user NÃO pode reconectar stream nem cancelar conversa do admin (403)
    assert cli_user.get(f"/api/conversas/{cid_admin}/stream").status_code == 403
    assert cli_user.post(f"/api/conversas/{cid_admin}/cancelar").status_code == 403

    ev_rodando = threading.Event()
    ev_fim = threading.Event()

    def gerador_cancelavel(cancel_ev):
        yield {"tipo": "texto", "delta": "Diagnóstico parcial suficientemente longo para persistir."}
        ev_rodando.set()
        for _ in range(100):
            if cancel_ev.is_set():
                yield {
                    "tipo": "cancelado",
                    "modelo": llm_provider.NVIDIA_MODELO_CHAT_PADRAO,
                    "texto_completo": "Diagnóstico parcial suficientemente longo para persistir.",
                    "ferramentas_usadas": [],
                    "tokens": {},
                }
                ev_fim.set()
                return
            time.sleep(0.02)

    loop = asyncio.new_event_loop()
    try:
        jobs.iniciar_e_assinar(
            conversa_id=cid_admin,
            model_id=llm_provider.NVIDIA_MODELO_CHAT_PADRAO,
            novo_titulo=None,
            loop=loop,
            gerador_fn=gerador_cancelavel,
            store=store,
        )
        assert ev_rodando.wait(timeout=3.0)

        r_cancel = cli_admin.post(f"/api/conversas/{cid_admin}/cancelar")
        assert r_cancel.status_code == 200
        assert r_cancel.json()["cancelado"] is True
        assert ev_fim.wait(timeout=3.0)
        time.sleep(0.05)

        det = cli_admin.get(f"/api/conversas/{cid_admin}").json()
        assert det["em_andamento"] is False
        assert len(det["mensagens"]) == 2
        assert "interrompida pelo analista" in det["mensagens"][1]["conteudo"]
    finally:
        loop.close()


def test_excluir_conversa_durante_execucao_em_background_nao_quebra(tmp_path: Path, monkeypatch):
    store, jobs = _setup_painel(tmp_path, monkeypatch, auth=False)
    conv = store.criar_conversa("Será excluída", modelo=llm_provider.NVIDIA_MODELO_CHAT_PADRAO)
    cid = conv["id"]
    ev_iniciou = threading.Event()
    ev_concluir = threading.Event()
    ev_terminou = threading.Event()

    def gerador_pos_delete(_cancel_ev):
        ev_iniciou.set()
        ev_concluir.wait(timeout=3.0)
        yield {
            "tipo": "concluido",
            "modelo": llm_provider.NVIDIA_MODELO_CHAT_PADRAO,
            "provedor": "nvidia",
            "texto_completo": "Texto após exclusão da conversa.",
            "ferramentas_usadas": [],
            "tokens": {},
        }
        ev_terminou.set()

    loop = asyncio.new_event_loop()
    try:
        jobs.iniciar_e_assinar(
            conversa_id=cid,
            model_id=llm_provider.NVIDIA_MODELO_CHAT_PADRAO,
            novo_titulo=None,
            loop=loop,
            gerador_fn=gerador_pos_delete,
            store=store,
        )
        assert ev_iniciou.wait(timeout=3.0)
        client = TestClient(painel.app)
        assert client.delete(f"/api/conversas/{cid}").status_code == 200
        ev_concluir.set()
        assert ev_terminou.wait(timeout=3.0)
        assert store.obter_conversa(cid) is None
        assert cid not in jobs.listar_ids_em_andamento()
    finally:
        loop.close()

