"""
Testes unitários e de integração do Pacote 1 — Anexos Seguros (Arquivos + Imagens) no Painel NOC.

Cobre:
- Validação por magic bytes, allowlist fechada e bloqueio de SVG/HTML/macros/zip bomb/extensão falsa.
- Re-encoding de imagens via Pillow (remoção de EXIF e redimensionamento <= 1600px).
- Extração de texto para logs/configs/CSV/JSON/PDF/XLSX e higienização de credenciais de rede e CPF.
- Persistência no ChatStore, isolamento de posse entre usuários (RBAC), headers HTTP seguros e limpeza em disco.
- Integração multimodal na NVIDIA NIM (com tratamento de HTTP 503 de triagem de imagem para user/admin) e no Gemini.
"""
from __future__ import annotations

import io
import zipfile
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient
from PIL import Image

from noc.agente_investigacao import (
    _montar_historico_inicial,
    _montar_mensagens_openai,
    investigar_streaming,
)
from noc.anexos import (
    MAX_BYTES_ANEXO,
    MAX_DIMENSAO_IMAGEM_PX,
    AnexoErro,
    higienizar_texto_anexo,
    ler_bytes_anexo,
    processar_e_salvar_anexo,
    recortar_texto_inteligente,
)
from noc.auth import UserStore
from noc.chat_jobs import GerenciadorExecucoesChat
from noc.chat_store import ChatStore
from noc.llm_provider import NvidiaErro, _tratar_erro_http


def _gerar_png_bytes(w: int = 80, h: int = 60, cor: tuple[int, int, int] = (20, 110, 220)) -> bytes:
    buf = io.BytesIO()
    img = Image.new("RGB", (w, h), cor)
    img.save(buf, format="PNG")
    return buf.getvalue()


def _gerar_jpeg_com_exif(w: int = 2200, h: int = 1100) -> bytes:
    buf = io.BytesIO()
    img = Image.new("RGB", (w, h), (30, 80, 140))
    exif = Image.Exif()
    exif[0x010F] = "CameraSecreta"
    exif[0x0131] = "GPS-Leak-Test"
    img.save(buf, format="JPEG", exif=exif.tobytes())
    return buf.getvalue()


def _gerar_pdf_com_texto(texto: str) -> bytes:
    from pypdf import PdfWriter
    from pypdf.generic import DecodedStreamObject, DictionaryObject, NameObject

    writer = PdfWriter()
    page = writer.add_blank_page(width=300, height=200)
    font = DictionaryObject({
        NameObject("/Type"): NameObject("/Font"),
        NameObject("/Subtype"): NameObject("/Type1"),
        NameObject("/BaseFont"): NameObject("/Helvetica"),
    })
    page[NameObject("/Resources")] = DictionaryObject({
        NameObject("/Font"): DictionaryObject({NameObject("/F1"): writer._add_object(font)}),
    })
    seguro = texto.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    stream = DecodedStreamObject()
    stream.set_data(f"BT /F1 12 Tf 20 150 Td ({seguro}) Tj ET".encode("latin-1"))
    page[NameObject("/Contents")] = writer._add_object(stream)
    out = io.BytesIO()
    writer.write(out)
    return out.getvalue()


def _gerar_xlsx_bytes() -> bytes:
    from openpyxl import Workbook

    wb = Workbook()
    ws = wb.active
    ws.title = "ONUs"
    ws.append(["OLT", "PON", "Serial", "RX_dBm"])
    ws.append(["OLT-TESTE-01", "1/1/4", "ZTEGD14E71BF", "-19.4"])
    ws.append(["OLT-TESTE-01", "1/1/4", "HWTC11223344", "-28.9"])
    out = io.BytesIO()
    wb.save(out)
    return out.getvalue()


def _gerar_xlsx_com_macro() -> bytes:
    base = _gerar_xlsx_bytes()
    out = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(base), "r") as zin, zipfile.ZipFile(out, "w") as zout:
        for item in zin.infolist():
            zout.writestr(item, zin.read(item.filename))
        zout.writestr("xl/vbaProject.bin", b"FAKE_VBA_MACRO")
    return out.getvalue()


# ---------------------------------------------------------------------------
# Testes unitários de noc/anexos.py
# ---------------------------------------------------------------------------

def test_imagem_jpeg_reencode_remove_exif_e_redimensiona(tmp_path: Path):
    bruto = _gerar_jpeg_com_exif(2200, 1100)
    proc = processar_e_salvar_anexo(
        conversa_id="conv1234",
        nome_arquivo="foto_cto.jpg",
        dados=bruto,
        base_dir=tmp_path,
    )
    assert proc.categoria == "imagem"
    assert proc.mime_type == "image/jpeg"
    assert proc.largura is not None and proc.altura is not None
    assert max(proc.largura, proc.altura) <= MAX_DIMENSAO_IMAGEM_PX
    assert proc.metadados["exif_removido"] is True
    assert proc.metadados["redimensionada"] is True

    salvo = ler_bytes_anexo(proc.caminho_relativo, base_dir=tmp_path)
    assert salvo is not None
    with Image.open(io.BytesIO(salvo)) as img_limpa:
        assert len(img_limpa.getexif()) == 0


def test_higienizacao_segredos_roteador_e_cpf():
    cfg = (
        "sysname PE01-TESTE\n"
        "local-user admin password irreversible-cipher $1c$SuperSecreto123$\n"
        "snmp-agent community read cipher MinhaCommunityPrivada\n"
        "enable secret 5 $1$abc$xyz\n"
        "Authorization: Bearer tok_super_secreto_998877\n"
        "Cliente CPF: 123.456.789-01\n"
        "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQE...\n-----END RSA PRIVATE KEY-----\n"
    )
    limpo, qtd = higienizar_texto_anexo(cfg)
    assert qtd >= 6
    assert "SuperSecreto123" not in limpo
    assert "MinhaCommunityPrivada" not in limpo
    assert "tok_super_secreto_998877" not in limpo
    assert "123.456.789-01" not in limpo
    assert "MIIEowIBAAKCAQE" not in limpo
    assert "[CPF_OCULTADO]" in limpo
    assert "[COMMUNITY_OCULTADA]" in limpo
    assert "[CHAVE_PRIVADA_OCULTADA]" in limpo


def test_recorte_inteligente_preserva_inicio_e_fim():
    linhas = [f"linha {i:04d} evento rede" for i in range(1500)]
    texto = "\n".join(linhas)
    recortado, trunc = recortar_texto_inteligente(texto, limite=3000)
    assert trunc is True
    assert "linha 0000 evento rede" in recortado
    assert "linha 1499 evento rede" in recortado
    assert "omitidos do meio do arquivo" in recortado


@pytest.mark.parametrize(
    "nome,dados",
    [
        ("malicioso.svg", b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>"),
        ("pagina.html", b"<!doctype html><html><script>alert(1)</script></html>"),
        ("disfarcado.txt", b"<svg onload=alert(1)>"),
        ("binario.exe", b"MZ\x90\x00\x03\x00\x00\x00"),
        ("falsa_img.png", b"isto nao e um png de verdade"),
        ("png_como_txt.txt", _gerar_png_bytes()),
        ("macro.xlsm", _gerar_xlsx_bytes()),
        ("xlsx_com_vba.xlsx", _gerar_xlsx_com_macro()),
        ("vazio.txt", b""),
    ],
)
def test_bloqueio_arquivos_perigosos_ou_invalidos(tmp_path: Path, nome: str, dados: bytes):
    with pytest.raises(AnexoErro):
        processar_e_salvar_anexo(
            conversa_id="convsec1",
            nome_arquivo=nome,
            dados=dados,
            base_dir=tmp_path,
        )


def test_limite_10mb_rejeitado(tmp_path: Path):
    grande = b"A" * (MAX_BYTES_ANEXO + 1)
    with pytest.raises(AnexoErro) as exc_info:
        processar_e_salvar_anexo(
            conversa_id="conv10mb",
            nome_arquivo="log_enorme.log",
            dados=grande,
            base_dir=tmp_path,
        )
    assert exc_info.value.status_code == 413


def test_extracao_pdf_e_xlsx(tmp_path: Path):
    pdf_bytes = _gerar_pdf_com_texto("Relatorio NOC PE01 interface Vlanif672 status UP")
    proc_pdf = processar_e_salvar_anexo(
        conversa_id="convdocs",
        nome_arquivo="relatorio.pdf",
        dados=pdf_bytes,
        base_dir=tmp_path,
    )
    assert proc_pdf.categoria == "documento"
    assert proc_pdf.mime_type == "application/pdf"
    assert "Vlanif672" in proc_pdf.texto_extraido
    assert proc_pdf.metadados["total_paginas"] == 1
    assert proc_pdf.metadados["sem_texto_extraivel"] is False

    xlsx_bytes = _gerar_xlsx_bytes()
    proc_xlsx = processar_e_salvar_anexo(
        conversa_id="convdocs",
        nome_arquivo="onus_sinal.xlsx",
        dados=xlsx_bytes,
        base_dir=tmp_path,
    )
    assert proc_xlsx.categoria == "planilha"
    assert "ZTEGD14E71BF" in proc_xlsx.texto_extraido
    assert "[Aba: ONUs]" in proc_xlsx.texto_extraido


def test_path_traversal_bloqueado(tmp_path: Path):
    assert ler_bytes_anexo("../../.env", base_dir=tmp_path) is None
    with pytest.raises(AnexoErro):
        processar_e_salvar_anexo(
            conversa_id="../fora",
            nome_arquivo="ok.txt",
            dados=b"teste",
            base_dir=tmp_path,
        )


# ---------------------------------------------------------------------------
# Testes de integração multimodal (NVIDIA NIM + Gemini + 503 de triagem)
# ---------------------------------------------------------------------------

def test_montar_payloads_multimodais_nvidia_e_gemini(tmp_path: Path):
    proc_img = processar_e_salvar_anexo(
        conversa_id="convmm01",
        nome_arquivo="grafico.png",
        dados=_gerar_png_bytes(40, 40),
        base_dir=tmp_path,
    )
    proc_log = processar_e_salvar_anexo(
        conversa_id="convmm01",
        nome_arquivo="pe01.log",
        dados=b"Dec 28 10:00:01 PE01 OSPF neighbor 172.29.64.57 DOWN\n",
        base_dir=tmp_path,
    )
    proc_pdf = processar_e_salvar_anexo(
        conversa_id="convmm01",
        nome_arquivo="laudo.pdf",
        dados=_gerar_pdf_com_texto("OSPF flap em Eth-Trunk7"),
        base_dir=tmp_path,
    )

    anexos = [
        {
            "id": proc_img.id,
            "nome_original": proc_img.nome_original,
            "mime_type": proc_img.mime_type,
            "categoria": proc_img.categoria,
            "tamanho_bytes": proc_img.tamanho_bytes,
            "largura": proc_img.largura,
            "altura": proc_img.altura,
            "caminho_relativo": proc_img.caminho_relativo,
            "texto_extraido": "",
            "metadados": proc_img.metadados,
            "base_dir": str(tmp_path),
        },
        {
            "id": proc_log.id,
            "nome_original": proc_log.nome_original,
            "mime_type": proc_log.mime_type,
            "categoria": proc_log.categoria,
            "tamanho_bytes": proc_log.tamanho_bytes,
            "caminho_relativo": proc_log.caminho_relativo,
            "texto_extraido": proc_log.texto_extraido,
            "metadados": proc_log.metadados,
            "base_dir": str(tmp_path),
        },
        {
            "id": proc_pdf.id,
            "nome_original": proc_pdf.nome_original,
            "mime_type": proc_pdf.mime_type,
            "categoria": proc_pdf.categoria,
            "tamanho_bytes": proc_pdf.tamanho_bytes,
            "caminho_relativo": proc_pdf.caminho_relativo,
            "texto_extraido": proc_pdf.texto_extraido,
            "metadados": proc_pdf.metadados,
            "base_dir": str(tmp_path),
        },
    ]

    hist_ant = [
        {
            "papel": "user",
            "conteudo": "Turno anterior",
            "anexos": [{"nome_original": "antigo.png", "categoria": "imagem"}],
        },
        {"papel": "assistant", "conteudo": "Resposta anterior"},
    ]

    # OpenAI / NVIDIA NIM: imagem via image_url data URI + log e texto extraído do PDF no texto
    msgs_nv = _montar_mensagens_openai(hist_ant, "Analise tudo", "SYS", anexos_atuais=anexos)
    assert "antigo.png" in msgs_nv[1]["content"]
    ultimo_nv = msgs_nv[-1]["content"]
    assert isinstance(ultimo_nv, list)
    assert ultimo_nv[0]["type"] == "text"
    assert "172.29.64.57 DOWN" in ultimo_nv[0]["text"]
    assert "Eth-Trunk7" in ultimo_nv[0]["text"]
    assert ultimo_nv[1]["type"] == "image_url"
    assert ultimo_nv[1]["image_url"]["url"].startswith("data:image/png;base64,")

    # Gemini Interactions API: imagem nativa + PDF nativo (document) + log em texto
    steps_gem = _montar_historico_inicial(hist_ant, "Analise tudo", anexos_atuais=anexos)
    ultimo_gem = steps_gem[-1]["content"]
    tipos = [p["type"] for p in ultimo_gem]
    assert tipos == ["text", "image", "document"]
    assert "172.29.64.57 DOWN" in ultimo_gem[0]["text"]
    assert ultimo_gem[1]["mime_type"] == "image/png"
    assert ultimo_gem[2]["mime_type"] == "application/pdf"


def test_nvidia_503_content_safety_screening_mensagem_amigavel_user_e_fallback_admin(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    class _Resp503:
        status_code = 503

        def json(self):
            return {"error": {"message": "content safety screening is temporarily unavailable"}}

    err = _tratar_erro_http(_Resp503())  # type: ignore[arg-type]
    assert err.visao_indisponivel is True
    assert err.transitorio is False

    proc_img = processar_e_salvar_anexo(
        conversa_id="conv503x",
        nome_arquivo="print.png",
        dados=_gerar_png_bytes(32, 32),
        base_dir=tmp_path,
    )
    anexo = {
        "id": proc_img.id,
        "nome_original": proc_img.nome_original,
        "mime_type": proc_img.mime_type,
        "categoria": "imagem",
        "tamanho_bytes": proc_img.tamanho_bytes,
        "caminho_relativo": proc_img.caminho_relativo,
        "texto_extraido": "",
        "metadados": proc_img.metadados,
        "base_dir": str(tmp_path),
    }

    monkeypatch.setenv("NVIDIA_API_KEY", "nvapi-fake-test")
    monkeypatch.setenv("GEMINI_API_KEY", "gem-fake-test")
    monkeypatch.setenv("NOC_AI_FALLBACK_GEMINI", "true")

    def _falso_stream_nvidia(*_args, **_kwargs):
        raise NvidiaErro(
            "NVIDIA NIM recusou a requisição (HTTP 503): content safety screening is temporarily unavailable",
            status_code=503,
            transitorio=False,
            visao_indisponivel=True,
        )

    import noc.llm_provider as llm_mod

    monkeypatch.setattr(llm_mod, "stream_nvidia_chat", _falso_stream_nvidia)

    # Perfil USER: nunca usa Gemini pago e recebe aviso amigável sobre triagem de imagem
    evs_user = list(
        investigar_streaming(
            "Veja esse print",
            papel="user",
            anexos_atuais=[anexo],
        )
    )
    erros_user = [e for e in evs_user if e.get("tipo") == "erro"]
    assert len(erros_user) == 1
    assert "triagem de imagem" in erros_user[0]["mensagem"].lower()
    assert "503" in erros_user[0]["mensagem"]

    # Perfil ADMIN: aciona fallback automático para Gemini quando NVIDIA dá 503 de visão
    chamou_gemini = {"ok": False}

    class _FakeGenAI:
        class interactions:
            @staticmethod
            def create(**kwargs):
                chamou_gemini["ok"] = True
                # Confirma que a imagem chegou nativamente no payload do Gemini
                ultimo = kwargs["input"][-1]["content"]
                assert any(p.get("type") == "image" for p in ultimo)
                yield type("Ev", (), {
                    "event_type": "step.delta",
                    "index": 0,
                    "delta": type("D", (), {"type": "text", "text": "Imagem analisada via fallback Gemini."})(),
                })()
                yield type("Ev", (), {
                    "event_type": "interaction.completed",
                    "interaction": type("I", (), {"status": "completed", "usage": {}, "steps": None})(),
                })()

    import noc.agente_investigacao as ag_mod

    monkeypatch.setattr(ag_mod, "_criar_cliente_genai", lambda: _FakeGenAI())
    evs_admin = list(
        investigar_streaming(
            "Veja esse print",
            papel="admin",
            anexos_atuais=[anexo],
        )
    )
    assert chamou_gemini["ok"] is True
    assert any(e.get("tipo") == "concluido" and "fallback Gemini" in e.get("texto_completo", "") for e in evs_admin)


# ---------------------------------------------------------------------------
# Testes de API do Painel (Upload, Download, Isolamento RBAC, Envio e Cascade)
# ---------------------------------------------------------------------------

def _criar_painel_isolado(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    import server.painel as painel

    monkeypatch.setenv("NOC_AUTH_ENABLED", "true")
    monkeypatch.setenv("NOC_AUTH_SECRET", "segredo-testes-anexos-1234567890")
    monkeypatch.setenv("NOC_ADMIN_USER", "admin")
    monkeypatch.setenv("NOC_ADMIN_PASSWORD", "AdminSenha123!")
    monkeypatch.setenv("NOC_USER_NAME", "suporte1")
    monkeypatch.setenv("NOC_USER_PASSWORD", "SuporteSenha123!")

    db_chat = tmp_path / "chat.sqlite3"
    db_users = tmp_path / "users.sqlite3"
    pasta_anx = tmp_path / "anexos"

    monkeypatch.setattr(painel, "store", ChatStore(db_chat))
    monkeypatch.setattr(painel, "user_store", UserStore(db_users))
    monkeypatch.setattr(painel, "chat_jobs", GerenciadorExecucoesChat())
    monkeypatch.setattr(painel, "PASTA_ANEXOS", pasta_anx)

    # Cria dois usuários comuns para validar fluxo operacional e isolamento entre usuários
    painel.user_store.criar_usuario("suporte1", "SuporteSenha123!", papel="user")
    painel.user_store.criar_usuario("suporte2", "SuporteDois123!", papel="user")
    return painel, TestClient(painel.app), pasta_anx


def _logar(client: TestClient, usuario: str, senha: str) -> None:
    r = client.post("/api/auth/login", json={"usuario": usuario, "senha": senha})
    assert r.status_code == 200, r.text


def test_fluxo_completo_anexos_no_painel_e_isolamento_usuarios(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    painel, client, pasta_anx = _criar_painel_isolado(tmp_path, monkeypatch)

    recebido_agente: dict[str, Any] = {}

    def _falso_investigar(pergunta: str, *, anexos_atuais=None, **_kwargs):
        recebido_agente["pergunta"] = pergunta
        recebido_agente["anexos"] = list(anexos_atuais or [])
        yield {"tipo": "texto", "delta": "Diagnóstico com anexos concluído."}
        yield {
            "tipo": "concluido",
            "modelo": "nvidia/nemotron-3.5-super-vl-120b-a12b",
            "texto_completo": "Diagnóstico com anexos concluído.",
            "ferramentas_usadas": [],
            "tokens": {"total_tokens": 120},
        }

    monkeypatch.setattr(painel, "investigar_streaming", _falso_investigar)

    _logar(client, "suporte1", "SuporteSenha123!")

    # 1. /api/config informa os limites aprovados
    cfg = client.get("/api/config").json()
    assert cfg["anexos"]["max_por_mensagem"] == 3
    assert cfg["anexos"]["max_bytes"] == 10 * 1024 * 1024

    # 2. Cria conversa e sobe 1 imagem PNG + 1 config Huawei com senha
    conv = client.post("/api/conversas", json={"titulo": "Nova verificação"}).json()
    cid = conv["id"]

    r_img = client.post(
        f"/api/conversas/{cid}/anexos",
        files={"arquivo": ("print_zabbix.png", _gerar_png_bytes(64, 48), "image/png")},
    )
    assert r_img.status_code == 201, r_img.text
    anx_img = r_img.json()["anexo"]
    assert anx_img["categoria"] == "imagem"
    assert "caminho_relativo" not in anx_img  # nunca vaza path do servidor

    r_cfg = client.post(
        f"/api/conversas/{cid}/anexos",
        files={"arquivo": ("pe01.cfg", b"snmp-agent community read cipher Segredo999\n", "text/plain")},
    )
    assert r_cfg.status_code == 201, r_cfg.text
    anx_cfg = r_cfg.json()["anexo"]
    assert anx_cfg["metadados"]["segredos_mascarados"] >= 1

    # 3. Upload malicioso (SVG) é rejeitado com 415
    r_svg = client.post(
        f"/api/conversas/{cid}/anexos",
        files={"arquivo": ("xss.svg", b"<svg><script>alert(1)</script></svg>", "image/svg+xml")},
    )
    assert r_svg.status_code == 415

    # 4. Headers de download: imagem inline, arquivo texto attachment + nosniff + no-store
    dl_img = client.get(anx_img["url"])
    assert dl_img.status_code == 200
    assert dl_img.headers["x-content-type-options"] == "nosniff"
    assert "private, no-store" in dl_img.headers["cache-control"]
    assert dl_img.headers["content-disposition"].startswith("inline;")

    dl_cfg = client.get(anx_cfg["url"])
    assert dl_cfg.status_code == 200
    assert dl_cfg.headers["content-disposition"].startswith("attachment;")

    # 5. Envio de mensagem somente com anexos (texto vazio) funciona e vincula
    r_msg = client.post(
        f"/api/conversas/{cid}/mensagens",
        json={"conteudo": "", "anexo_ids": [anx_img["id"], anx_cfg["id"]]},
    )
    assert r_msg.status_code == 200, r_msg.text
    assert "Diagnóstico com anexos concluído." in r_msg.text
    assert len(recebido_agente["anexos"]) == 2
    assert "Segredo999" not in recebido_agente["anexos"][1]["texto_extraido"]

    # 6. Histórico retorna os anexos vinculados na mensagem do usuário
    conv_cheia = client.get(f"/api/conversas/{cid}").json()
    msg_user = conv_cheia["mensagens"][0]
    assert msg_user["papel"] == "user"
    assert len(msg_user["anexos"]) == 2
    assert conv_cheia["titulo"].startswith("Análise de print_zabbix.png")

    # 7. Reutilizar anexo já vinculado é bloqueado (HTTP 400)
    r_reuse = client.post(
        f"/api/conversas/{cid}/mensagens",
        json={"conteudo": "Reusar", "anexo_ids": [anx_img["id"]]},
    )
    assert r_reuse.status_code == 400

    # 8. Exclusão de anexo pendente funciona e remove do disco
    r_temp = client.post(
        f"/api/conversas/{cid}/anexos",
        files={"arquivo": ("temp.log", b"linha temporaria\n", "text/plain")},
    )
    temp_id = r_temp.json()["anexo"]["id"]
    r_del_temp = client.delete(f"/api/conversas/{cid}/anexos/{temp_id}")
    assert r_del_temp.status_code == 200
    assert client.get(f"/api/conversas/{cid}/anexos/{temp_id}").status_code == 404

    # 9. Outro usuário (suporte2) NÃO pode acessar nem baixar anexos do suporte1
    client_outro = TestClient(painel.app)
    _logar(client_outro, "suporte2", "SuporteDois123!")
    assert client_outro.get(anx_img["url"]).status_code == 403
    assert client_outro.post(
        f"/api/conversas/{cid}/anexos",
        files={"arquivo": ("invasao.txt", b"oi", "text/plain")},
    ).status_code == 403

    # 10. Excluir a conversa apaga também a pasta física dos anexos em disco
    pasta_conv = pasta_anx / cid
    assert pasta_conv.is_dir()
    r_del_conv = client.delete(f"/api/conversas/{cid}")
    assert r_del_conv.status_code == 200
    assert not pasta_conv.exists()


def test_cota_global_disco_e_id_anexo_invalido(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    painel, client, _ = _criar_painel_isolado(tmp_path, monkeypatch)
    _logar(client, "suporte1", "SuporteSenha123!")
    conv = client.post("/api/conversas", json={"titulo": "Teste cota"}).json()
    cid = conv["id"]

    # anexo_id com caracteres inválidos retorna HTTP 400
    assert client.get(f"/api/conversas/{cid}/anexos/invalido!@").status_code == 400
    assert client.delete(f"/api/conversas/{cid}/anexos/invalido!@").status_code == 400

    # Simula cota global atingida -> HTTP 507
    monkeypatch.setattr(painel, "limite_disco_anexos_bytes", lambda: 50)
    r_cota = client.post(
        f"/api/conversas/{cid}/anexos",
        files={"arquivo": ("grande.txt", b"X" * 120, "text/plain")},
    )
    assert r_cota.status_code == 507
