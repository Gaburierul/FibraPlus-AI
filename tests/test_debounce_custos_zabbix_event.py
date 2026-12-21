from __future__ import annotations

import asyncio
import json
from datetime import datetime, timedelta
from pathlib import Path
from unittest.mock import MagicMock

import pytest
import requests
from fastapi.testclient import TestClient

import clients.telegram as telegram_mod
from clients.telegram import TelegramClient, TelegramErro
from noc import ferramentas_noc
from noc.chat_store import ChatStore
from noc.consulta import FUSO
from noc.custos import (
    calcular_custo_tokens,
    limpar_cache_custos,
    obter_cotacao_usd_brl,
    resumo_consumo,
    webhook_em_free_tier,
)
from noc.debounce import AgrupadorAlertas
from noc.parser import PROBLEMA, RESOLVIDO, Alerta
from noc.zabbix_event import (
    PayloadInvalido,
    chave_evento,
    eh_atualizacao,
    payload_para_alerta,
    resumo_curto,
    severidade_minima_ok,
)
from server import painel


def _alerta(nome: str = "LAB-PE01", problema: str = "Link down", status: str = PROBLEMA) -> Alerta:
    return Alerta(status=status, equipamento=nome, problema=problema)


# ---------------------------------------------------------------------------
# noc/debounce.py
# ---------------------------------------------------------------------------


def test_debounce_parametros_invalidos():
    async def noop(_alertas: list[Alerta]) -> None:
        return None

    with pytest.raises(ValueError, match="silencio_s"):
        AgrupadorAlertas(noop, silencio_s=0, espera_max_s=10)
    with pytest.raises(ValueError, match="silencio_s"):
        AgrupadorAlertas(noop, silencio_s=-1, espera_max_s=10)
    with pytest.raises(ValueError, match="silencio_s"):
        AgrupadorAlertas(noop, silencio_s=10, espera_max_s=5)


def test_debounce_deduplica_e_fecha_por_silencio():
    async def _run() -> list[list[Alerta]]:
        lotes: list[list[Alerta]] = []

        async def processar(alertas: list[Alerta]) -> None:
            lotes.append(list(alertas))

        ag = AgrupadorAlertas(processar, silencio_s=0.05, espera_max_s=1.0, nome="teste")
        assert ag.pendentes == 0
        assert await ag.adicionar(_alerta("R1", "P1"), chave=("1", "1")) is True
        assert await ag.adicionar(_alerta("R1", "P1"), chave=("1", "1")) is False
        assert await ag.adicionar(_alerta("R2", "P2"), chave=("2", "1")) is True
        # Sem chave permite duplicatas
        assert await ag.adicionar(_alerta("R2", "P2")) is True
        assert ag.pendentes == 3

        await asyncio.sleep(0.18)
        assert ag.pendentes == 0
        return lotes

    lotes = asyncio.run(_run())
    assert len(lotes) == 1
    assert [a.equipamento for a in lotes[0]] == ["R1", "R2", "R2"]


def test_debounce_max_alertas_e_descarregar():
    async def _run() -> tuple[list[list[Alerta]], int]:
        lotes: list[list[Alerta]] = []

        async def processar(alertas: list[Alerta]) -> None:
            await asyncio.sleep(0.02)
            lotes.append(list(alertas))

        ag = AgrupadorAlertas(processar, silencio_s=10.0, espera_max_s=30.0, max_alertas=2, nome="lote")
        assert await ag.adicionar(_alerta("A")) is True
        assert await ag.adicionar(_alerta("B")) is True
        # Atingiu max_alertas: fechou imediatamente sem esperar 10s
        pendentes_apos_fechar = ag.pendentes

        assert await ag.adicionar(_alerta("C")) is True
        await ag.descarregar()
        return lotes, pendentes_apos_fechar

    lotes, pendentes_apos_fechar = asyncio.run(_run())
    assert pendentes_apos_fechar == 0
    assert len(lotes) == 2
    assert [a.equipamento for a in lotes[0]] == ["A", "B"]
    assert [a.equipamento for a in lotes[1]] == ["C"]


def test_debounce_espera_maxima():
    async def _run() -> list[list[Alerta]]:
        lotes: list[list[Alerta]] = []

        async def processar(alertas: list[Alerta]) -> None:
            lotes.append(list(alertas))

        ag = AgrupadorAlertas(processar, silencio_s=0.06, espera_max_s=0.10, nome="max")
        await ag.adicionar(_alerta("A"))
        await asyncio.sleep(0.04)
        await ag.adicionar(_alerta("B"))
        await asyncio.sleep(0.14)
        await ag.descarregar()
        return lotes

    lotes = asyncio.run(_run())
    assert len(lotes) == 1
    assert len(lotes[0]) == 2


def test_debounce_isola_excecao_do_callback():
    async def _run() -> list[str]:
        recebidos: list[str] = []
        chamadas = 0

        async def processar(alertas: list[Alerta]) -> None:
            nonlocal chamadas
            chamadas += 1
            if chamadas == 1:
                raise RuntimeError("falha simulada")
            recebidos.extend(a.equipamento for a in alertas)

        ag = AgrupadorAlertas(processar, silencio_s=10.0, espera_max_s=20.0, nome="erro")
        await ag.adicionar(_alerta("FAIL"))
        await ag.descarregar()

        await ag.adicionar(_alerta("OK"))
        await ag.descarregar()
        return recebidos

    assert asyncio.run(_run()) == ["OK"]


# ---------------------------------------------------------------------------
# noc/custos.py
# ---------------------------------------------------------------------------


def test_obter_cotacao_usd_brl(monkeypatch):
    monkeypatch.delenv("NOC_USD_BRL", raising=False)
    assert obter_cotacao_usd_brl() == 5.85

    monkeypatch.setenv("NOC_USD_BRL", "6,15")
    assert obter_cotacao_usd_brl() == 6.15

    for invalido in ("0.5", "31", "abc", ""):
        monkeypatch.setenv("NOC_USD_BRL", invalido)
        assert obter_cotacao_usd_brl() == 5.85


def test_calcular_custo_tokens_modelos_cache_e_fallback():
    assert calcular_custo_tokens("gemini-4-hydrogen", None, usd_brl=6.0) == {"usd": 0.0, "brl": 0.0}
    assert calcular_custo_tokens("gemini-4-hydrogen", {}, usd_brl=6.0) == {"usd": 0.0, "brl": 0.0}

    # Hydrogen: in=1.50, out=7.50, cache=0.075
    c_hydro = calcular_custo_tokens(
        "gemini-4-hydrogen",
        {
            "total_input_tokens": 1_000_000,
            "total_cached_tokens": 200_000,
            "total_output_tokens": 100_000,
            "total_thought_tokens": 50_000,
        },
        usd_brl=6.0,
    )
    assert c_hydro == {"usd": 2.34, "brl": 14.04}

    # Prefixo models/ + variante do Neon (in=3.00, out=15.00)
    c_neon = calcular_custo_tokens(
        "models/gemini-4-neon-exp",
        {"total_input_tokens": 500_000, "total_output_tokens": 100_000},
        usd_brl=5.0,
    )
    assert c_neon == {"usd": 3.0, "brl": 15.0}

    # Modelo desconhecido cai no fallback gemini-3.5-flash-lite (in=0.30, out=2.50)
    c_desc = calcular_custo_tokens(
        "modelo-inexistente",
        {"total_input_tokens": 1_000_000, "total_output_tokens": 0},
        usd_brl=5.0,
    )
    assert c_desc == {"usd": 0.3, "brl": 1.5}

    # Registro legado com apenas total_tokens (85% entrada / 15% saida)
    c_legado = calcular_custo_tokens("gemini-3.5-flash-lite", {"total_tokens": 1_000_000}, usd_brl=5.0)
    esperado_usd = round((850_000 * 0.30 + 150_000 * 2.50) / 1_000_000.0, 6)
    assert c_legado["usd"] == esperado_usd

    # Cached maior que input e limitado a zero em in_sem_cache
    c_clamp = calcular_custo_tokens(
        "gemini-4-hydrogen",
        {"total_input_tokens": 100_000, "total_cached_tokens": 300_000},
        usd_brl=5.0,
    )
    assert c_clamp["usd"] == round(300_000 * 0.075 / 1_000_000.0, 6)


def test_webhook_em_free_tier(monkeypatch):
    monkeypatch.setenv("NOC_WEBHOOK_FREE_TIER", "true")
    assert webhook_em_free_tier() is True

    monkeypatch.setenv("NOC_WEBHOOK_FREE_TIER", "nao")
    assert webhook_em_free_tier() is False

    monkeypatch.delenv("NOC_WEBHOOK_FREE_TIER", raising=False)
    monkeypatch.setenv("GEMINI_API_KEY", "chave-a")
    monkeypatch.setenv("GEMINI_CHAT_API_KEY", "chave-b")
    assert webhook_em_free_tier() is True

    monkeypatch.setenv("GEMINI_CHAT_API_KEY", "chave-a")
    assert webhook_em_free_tier() is False


def test_resumo_consumo_incremental_rotacao_e_sqlite(tmp_path: Path):
    limpar_cache_custos()
    try:
        agora = datetime(2026, 12, 18, 12, 0, 0, tzinfo=FUSO)
        envios = tmp_path / "envios.jsonl"
        rotacionado = tmp_path / "envios_2026-12.jsonl"
        chat_db = tmp_path / "painel_chat.sqlite3"

        def _linha(quando: datetime, modelo: str, tin: int, tout: int) -> str:
            return json.dumps({
                "origem": "ia",
                "quando": quando.isoformat(timespec="seconds"),
                "modelo": modelo,
                "tokens": {
                    "total_input_tokens": tin,
                    "total_output_tokens": tout,
                    "total_tokens": tin + tout,
                },
            })

        # Arquivo rotacionado com 1 evento de 3 dias atras e 1 de 40 dias atras
        rotacionado.write_text(
            "\n".join([
                _linha(agora - timedelta(days=3), "gemini-3.5-flash-lite", 100_000, 10_000),
                _linha(agora - timedelta(days=40), "gemini-3.5-flash-lite", 100_000, 10_000),
            ]) + "\n",
            encoding="utf-8",
        )

        # envios.jsonl com linhas invalidas + 1 valida hoje
        envios.write_text(
            "\n".join([
                "",
                "{json quebrado",
                json.dumps({"origem": "manual", "quando": agora.isoformat(), "tokens": {"total_tokens": 10}}),
                json.dumps({"origem": "ia", "quando": agora.isoformat(), "tokens": {}}),
                json.dumps({"origem": "ia", "quando": "data-invalida", "tokens": {"total_tokens": 10}}),
                _linha(agora - timedelta(hours=1), "gemini-3.5-flash", 200_000, 50_000),
            ]) + "\n",
            encoding="utf-8",
        )

        # SQLite via ChatStore com 1 assistant valido, 1 user ignorado e 1 assistant sem tokens
        store = ChatStore(chat_db)
        conv = store.criar_conversa("Teste", modelo="gemini-4-hydrogen")
        with store._conectar() as conn:
            conn.execute(
                """
                INSERT INTO mensagens (conversa_id, papel, conteudo, modelo, tokens_json, criada_em)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    conv["id"],
                    "assistant",
                    "diag",
                    "gemini-4-hydrogen",
                    json.dumps({"total_input_tokens": 100_000, "total_output_tokens": 20_000, "total_tokens": 120_000}),
                    agora.isoformat(timespec="seconds"),
                ),
            )
            conn.execute(
                """
                INSERT INTO mensagens (conversa_id, papel, conteudo, modelo, tokens_json, criada_em)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (conv["id"], "user", "oi", "", json.dumps({"total_tokens": 999}), agora.isoformat(timespec="seconds")),
            )
            conn.execute(
                """
                INSERT INTO mensagens (conversa_id, papel, conteudo, modelo, tokens_json, criada_em)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (conv["id"], "assistant", "sem tok", "gemini-4-hydrogen", "{}", agora.isoformat(timespec="seconds")),
            )
            conn.commit()

        pago = resumo_consumo(envios_path=envios, chat_db_path=chat_db, usd_brl=5.0, agora=agora, webhook_gratis=False)
        assert pago["ok"] is True
        assert pago["hoje"]["chamadas"] == 2
        assert pago["hoje"]["chamadas_webhook"] == 1
        assert pago["hoje"]["chamadas_painel"] == 1
        assert pago["ultimos_7d"]["chamadas"] == 3
        assert pago["historico_total"]["chamadas"] == 4
        assert pago["hoje"]["brl_webhook"] > 0
        assert pago["hoje"]["brl_painel"] > 0

        gratis = resumo_consumo(envios_path=envios, chat_db_path=chat_db, usd_brl=5.0, agora=agora, webhook_gratis=True)
        assert gratis["hoje"]["brl_webhook"] == 0.0
        assert gratis["hoje"]["brl_webhook_economia"] == pago["hoje"]["brl_webhook"]
        assert gratis["hoje"]["brl"] == gratis["hoje"]["brl_painel"]

        # Append incremental sem newline final -> contabiliza sem duplicar anteriores
        extra = _linha(agora, "gemini-3.5-flash", 10_000, 1_000)
        with envios.open("a", encoding="utf-8") as f:
            f.write(extra)
        r_parcial = resumo_consumo(envios_path=envios, chat_db_path=chat_db, usd_brl=5.0, agora=agora, webhook_gratis=False)
        assert r_parcial["hoje"]["chamadas_webhook"] == 2

        # Fecha a linha parcial e acrescenta mais uma
        with envios.open("a", encoding="utf-8") as f:
            f.write("\n" + _linha(agora, "gemini-3.5-flash", 10_000, 1_000) + "\n")
        r_inc = resumo_consumo(envios_path=envios, chat_db_path=chat_db, usd_brl=5.0, agora=agora, webhook_gratis=False)
        assert r_inc["hoje"]["chamadas_webhook"] == 3

        # Truncamento (ex.: rotacao) reinicia offset do cache
        envios.write_text(_linha(agora, "gemini-3.5-flash", 10_000, 1_000) + "\n", encoding="utf-8")
        r_trunc = resumo_consumo(envios_path=envios, chat_db_path=chat_db, usd_brl=5.0, agora=agora, webhook_gratis=False)
        assert r_trunc["hoje"]["chamadas_webhook"] == 1
    finally:
        limpar_cache_custos()


# ---------------------------------------------------------------------------
# noc/zabbix_event.py
# ---------------------------------------------------------------------------


def _payload_base(**overrides: object) -> dict[str, object]:
    base: dict[str, object] = {
        "event_id": "123456",
        "event_value": "1",
        "event_update_status": "0",
        "host_name": "LAB-POP-HUAWEI-PE01",
        "host_ip": "10.0.0.1",
        "event_name": "Interface XGE0/0/1: Link down",
        "event_nseverity": "4",
        "event_severity": "High",
        "event_date": "2026.12.18",
        "event_time": "10:15:30",
        "event_tags_json": json.dumps([{"tag": "Backbone", "value": "1"}, {"tag": "Scope", "value": "availability"}]),
    }
    base.update(overrides)
    return base


def test_zabbix_event_problema_tags_e_macros():
    alerta = payload_para_alerta(_payload_base())
    assert alerta.status == PROBLEMA
    assert alerta.equipamento == "LAB-POP-HUAWEI-PE01"
    assert alerta.ip == "10.0.0.1"
    assert alerta.severidade == 4
    assert alerta.nivel == "High"
    assert alerta.inicio is not None
    assert alerta.tags == {"backbone": "1", "scope": "availability"}
    assert alerta.avisos == []
    assert resumo_curto(alerta) == "PROBLEMA | LAB-POP-HUAWEI-PE01 | Interface XGE0/0/1: Link down | High"

    # Tags como dict, lista e JSON invalido; macro isolada vira None; macro no nome gera aviso
    a_dict = payload_para_alerta(
        _payload_base(
            host_ip="{HOST.IP}",
            event_name="Queda em {ITEM.VALUE}",
            event_nseverity="99",
            event_tags_json={"Edge": "2"},
        )
    )
    assert a_dict.ip is None
    assert a_dict.tags == {"edge": "2"}
    assert any("Macro não resolvida" in av for av in a_dict.avisos)
    assert any("Severidade numérica" in av for av in a_dict.avisos)

    a_lista = payload_para_alerta(_payload_base(event_tags_json=[{"tag": "OLT", "value": "1"}]))
    assert a_lista.tags == {"olt": "1"}

    a_invalido = payload_para_alerta(_payload_base(event_tags_json="{invalido"))
    assert a_invalido.tags == {}


def test_zabbix_event_resolvido_e_validacoes():
    res = payload_para_alerta(
        _payload_base(
            event_value="0",
            recovery_date="2026.12.18",
            recovery_time="10:20:30",
            event_duration="5m",
            event_nseverity="0",
        )
    )
    assert res.status == RESOLVIDO
    assert res.fim is not None
    assert res.duracao == "5m"
    assert res.avisos == []
    assert resumo_curto(res).startswith("RESOLVIDO | ")
    # Resolucao sempre passa mesmo com severidade abaixo da minima
    assert severidade_minima_ok(res, 4) is True

    res_sem_fim = payload_para_alerta(_payload_base(event_value="0", recovery_date="{EVENT.RECOVERY.DATE}", recovery_time=""))
    assert res_sem_fim.fim is None
    assert any("término" in av for av in res_sem_fim.avisos)

    prob = payload_para_alerta(_payload_base(event_nseverity="3"))
    assert severidade_minima_ok(prob, 4) is False
    assert severidade_minima_ok(prob, 3) is True
    assert severidade_minima_ok(prob, None) is True

    for campo in (
        {"event_id": "abc"},
        {"host_name": ""},
        {"event_name": ""},
        {"event_value": "2"},
    ):
        with pytest.raises(PayloadInvalido):
            payload_para_alerta(_payload_base(**campo))


def test_zabbix_event_chave_e_atualizacao():
    assert chave_evento({"event_id": "999", "event_value": "1"}) == ("999", "1")
    with pytest.raises(PayloadInvalido):
        chave_evento({"event_id": "xyz", "event_value": "1"})
    with pytest.raises(PayloadInvalido):
        chave_evento({"event_id": "999", "event_value": "9"})

    assert eh_atualizacao({"event_update_status": "1"}) is True
    assert eh_atualizacao({"event_update_status": "0"}) is False
    assert eh_atualizacao({}) is False


# ---------------------------------------------------------------------------
# clients/telegram.py
# ---------------------------------------------------------------------------


def _resp_mock(ok: bool, status_code: int, payload: object = None, headers: dict[str, str] | None = None) -> MagicMock:
    r = MagicMock()
    r.ok = ok
    r.status_code = status_code
    r.headers = headers or {}
    if isinstance(payload, Exception):
        r.json.side_effect = payload
    else:
        r.json.return_value = payload
    return r


def test_telegram_validacao_e_repr_sem_token(monkeypatch):
    segredo = "123456:SEGREDO_FAKE_BOT_TOKEN"
    monkeypatch.delenv("TELEGRAM_BOT_TOKEN", raising=False)
    with pytest.raises(TelegramErro, match="TELEGRAM_BOT_TOKEN"):
        TelegramClient(token="")
    with pytest.raises(TelegramErro, match="numérico"):
        TelegramClient(token=segredo, timeout="abc")  # type: ignore[arg-type]
    with pytest.raises(TelegramErro, match="entre 0 e 120"):
        TelegramClient(token=segredo, timeout=0)
    with pytest.raises(TelegramErro, match="entre 0 e 120"):
        TelegramClient(token=segredo, timeout=121)

    with TelegramClient(token=segredo, timeout=10) as cli:
        assert segredo not in repr(cli)
        with pytest.raises(TelegramErro, match="Destino"):
            cli.enviar_texto("   ", "oi")
        with pytest.raises(TelegramErro, match="Mensagem vazia"):
            cli.enviar_texto("-1001", "   ")
        with pytest.raises(TelegramErro, match="4096"):
            cli.enviar_texto("-1001", "x" * 4097)
        with pytest.raises(TelegramErro, match="tentativas"):
            cli.enviar_texto("-1001", "oi", tentativas=6)


def test_telegram_retries_connection_error_e_429_sem_vazar_token(monkeypatch):
    segredo = "999999:SUPER_SECRET_TOKEN_XYZ"
    dormidas: list[float] = []
    monkeypatch.setattr(telegram_mod.time, "sleep", dormidas.append)

    cli = TelegramClient(token=segredo, timeout=5)
    try:
        # 1) ConnectionError -> retry -> sucesso
        cli._session.post = MagicMock(
            side_effect=[
                requests.ConnectionError(f"failed https://api.telegram.org/bot{segredo}/sendMessage"),
                _resp_mock(True, 200, {"ok": True, "result": {"message_id": 1}}),
            ]
        )
        assert cli.enviar_texto("-1001", "teste")["ok"] is True
        assert cli._session.post.call_count == 2

        # 2) ConnectionError esgotado -> nao vaza token
        cli._session.post = MagicMock(
            side_effect=requests.ConnectionError(f"https://api.telegram.org/bot{segredo}/sendMessage")
        )
        with pytest.raises(TelegramErro) as exc_conn:
            cli.enviar_texto("-1001", "teste", tentativas=2)
        assert segredo not in str(exc_conn.value)
        assert cli._session.post.call_count == 2

        # 3) HTTP 429 com Retry-After > 30 (limitado a 30s) -> sucesso
        dormidas.clear()
        cli._session.post = MagicMock(
            side_effect=[
                _resp_mock(False, 429, headers={"Retry-After": "999"}),
                _resp_mock(True, 200, {"ok": True}),
            ]
        )
        assert cli.enviar_texto("-1001", "teste")["ok"] is True
        assert dormidas == [30.0]

        # 4) HTTP 429 esgotado
        cli._session.post = MagicMock(return_value=_resp_mock(False, 429))
        with pytest.raises(TelegramErro, match="429"):
            cli.enviar_texto("-1001", "teste", tentativas=2)
    finally:
        cli.close()


def test_telegram_nao_repete_read_timeout_nem_http_400(monkeypatch):
    segredo = "777777:OUTRO_SEGREDO_ABC"
    monkeypatch.setattr(telegram_mod.time, "sleep", lambda _s: None)

    with TelegramClient(token=segredo, timeout=5) as cli:
        cli._session.post = MagicMock(
            side_effect=requests.ReadTimeout(f"timeout https://api.telegram.org/bot{segredo}/sendMessage")
        )
        with pytest.raises(TelegramErro) as exc_to:
            cli.enviar_texto("-1001", "alerta", tentativas=3)
        assert cli._session.post.call_count == 1
        assert segredo not in str(exc_to.value)
        assert "não foi repetido" in str(exc_to.value)

        cli._session.post = MagicMock(return_value=_resp_mock(False, 400))
        with pytest.raises(TelegramErro, match="HTTP 400"):
            cli.enviar_texto("-1001", "alerta", tentativas=3)
        assert cli._session.post.call_count == 1

        cli._session.post = MagicMock(return_value=_resp_mock(True, 200, ValueError("bad json")))
        with pytest.raises(TelegramErro, match="resposta inválida"):
            cli.enviar_texto("-1001", "alerta")

        cli._session.post = MagicMock(return_value=_resp_mock(True, 200, {"ok": False}))
        with pytest.raises(TelegramErro, match="não confirmou"):
            cli.enviar_texto("-1001", "alerta")


# ---------------------------------------------------------------------------
# Estaticos modulares do painel e fachada noc/ferramentas_noc.py
# ---------------------------------------------------------------------------


def test_painel_serve_assets_modulares_sem_google_fonts():
    client = TestClient(painel.app)
    resp_home = client.get("/")
    assert resp_home.status_code == 200
    html = resp_home.text
    assert "fonts.googleapis.com" not in html
    assert "fonts.gstatic.com" not in html

    ordem = [
        "/static/utils.js",
        "/static/plantao.js",
        "/static/filtros_alertas.js",
        "/static/alertas_feed.js",
        "/static/quick_panels.js",
        "/static/app.js",
    ]
    posicoes = [html.find(src) for src in ordem]
    assert all(p != -1 for p in posicoes)
    assert posicoes == sorted(posicoes)

    for rota in ["/static/styles.css", *ordem]:
        r = client.get(rota)
        assert r.status_code == 200, f"Falha em {rota}: {r.status_code}"
        assert len(r.text) > 0


def test_fachada_ferramentas_noc_alinhada():
    assert ferramentas_noc.RAIZ == Path(__file__).resolve().parent.parent
    declaradas = {t["name"] for t in ferramentas_noc.TOOLS_DECLARATIONS}
    assert len(declaradas) == 19
    assert set(ferramentas_noc._HANDLERS.keys()) == declaradas
    assert callable(ferramentas_noc.executar_ferramenta)
