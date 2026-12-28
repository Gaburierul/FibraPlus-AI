"""
Processamento, validação de segurança e armazenamento de anexos do Painel NOC.

Garante defesa em profundidade para upload de imagens e arquivos no chat:
- Allowlist fechada validada por *magic bytes* (nunca confia na extensão ou no Content-Type).
- Bloqueio estrito de tipos perigosos (SVG, HTML, JS, executáveis, compactados e Office com macros).
- Re-encoding obrigatório de imagens via Pillow (restrito a PNG/JPEG/WebP, com limite de pixels
  contra decompression bomb, remoção de metadados EXIF/GPS e redimensionamento para <= 1600px).
- Validação anti-zip-bomb e anti-macro (vbaProject.bin) para planilhas ``.xlsx``.
- Extração local de texto para logs, configs, CSV/TSV, JSON, PDF e XLSX com higienização
  automática de credenciais de rede (cipher/simple/community/password/chaves PEM) e CPF.
- Armazenamento isolado em ``logs/anexos/{conversa_id}/`` (fora de ``/static/``), com
  proteção contra path traversal e limpeza de órfãos/exclusão em cascata.
"""
from __future__ import annotations

import base64
import csv
import io
import json
import os
import re
import shutil
import uuid
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

RAIZ = Path(__file__).resolve().parent.parent
PASTA_ANEXOS_PADRAO = RAIZ / "logs" / "anexos"

# Limites operacionais e de segurança (alinhados ao escopo aprovado)
MAX_ANEXOS_POR_MENSAGEM = 3
MAX_ANEXOS_POR_CONVERSA = 30
MAX_BYTES_ANEXO = 10 * 1024 * 1024  # 10 MB por arquivo
MAX_BYTES_DISCO_ANEXOS_PADRAO = 500 * 1024 * 1024  # 500 MB globais (anti-exaustão de disco)
MAX_DIMENSAO_IMAGEM_PX = 1600
MAX_PIXELS_IMAGEM = 25_000_000  # Proteção contra decompression bomb
MAX_BYTES_XLSX_DESCOMPRIMIDO = 45 * 1024 * 1024
MAX_ENTRADAS_ZIP_XLSX = 250
MAX_CHARS_POR_ARQUIVO = 24_000
MAX_CHARS_TOTAL_TURNO = 42_000
MAX_PAGINAS_PDF = 25
MAX_ABAS_XLSX = 6
MAX_LINHAS_XLSX_POR_ABA = 250
TTL_ORFAO_SEGUNDOS = 7200  # 2 horas

EXTENSOES_IMAGEM = frozenset({".png", ".jpg", ".jpeg", ".webp"})
EXTENSOES_TEXTO = frozenset({
    ".txt",
    ".log",
    ".cfg",
    ".conf",
    ".ini",
    ".csv",
    ".tsv",
    ".json",
    ".jsonl",
    ".md",
    ".yaml",
    ".yml",
})
EXTENSOES_DOCUMENTO = frozenset({".pdf"})
EXTENSOES_PLANILHA = frozenset({".xlsx"})
EXTENSOES_PERMITIDAS = EXTENSOES_IMAGEM | EXTENSOES_TEXTO | EXTENSOES_DOCUMENTO | EXTENSOES_PLANILHA

EXTENSOES_PROIBIDAS = frozenset({
    ".svg",
    ".svgz",
    ".html",
    ".htm",
    ".xhtml",
    ".js",
    ".mjs",
    ".cjs",
    ".css",
    ".xml",
    ".xsl",
    ".exe",
    ".dll",
    ".msi",
    ".bat",
    ".cmd",
    ".ps1",
    ".sh",
    ".vbs",
    ".jar",
    ".apk",
    ".zip",
    ".rar",
    ".7z",
    ".tar",
    ".gz",
    ".tgz",
    ".bz2",
    ".xz",
    ".xlsm",
    ".xlsb",
    ".docm",
    ".pptm",
    ".dotm",
    ".tif",
    ".tiff",
})

_ID_SEGURO_RE = re.compile(r"^[A-Za-z0-9_-]{4,64}$")
_CARACTERES_CONTROLE_RE = re.compile(r"[\x00-\x1f\x7f]")

# Padrões de higienização de segredos de rede (Huawei, Datacom, ZTE, Cisco, MikroTik) e LGPD
_PADROES_SEGREDOS: tuple[tuple[re.Pattern[str], str], ...] = (
    # Chaves privadas PEM completas
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
            re.DOTALL | re.IGNORECASE,
        ),
        "[CHAVE_PRIVADA_OCULTADA]",
    ),
    # Huawei / Datacom / ZTE: password/passphrase/key cipher|simple|irreversible-cipher <valor>
    (
        re.compile(
            r"(?im)(\b(?:password|passphrase|pre-shared-key|shared-key|key-string|authentication-key|privacy-key|local-key|super\s+password|set\s+authentication\s+password)\b[^\n]{0,40}?\b(?:irreversible-cipher|cipher|simple|md5|sha256|aes)\s+)(\S+)"
        ),
        r"\1[SEGREDO_OCULTADO]",
    ),
    # SNMP communities (Huawei / Cisco / ZTE / Datacom)
    (
        re.compile(
            r"(?im)(\bsnmp-agent\s+community\s+(?:read|write)\s+(?:cipher\s+|simple\s+)?)(\S+)"
        ),
        r"\1[COMMUNITY_OCULTADA]",
    ),
    (
        re.compile(r"(?im)(\bsnmp-server\s+community\s+)(\S+)"),
        r"\1[COMMUNITY_OCULTADA]",
    ),
    # Cisco / MikroTik / genérico: secret 5/7/8/9, password 0/7, key= / token= / password=
    (
        re.compile(r"(?im)(\benable\s+secret\s+(?:\d+\s+)?)(\S+)"),
        r"\1[SEGREDO_OCULTADO]",
    ),
    (
        re.compile(
            r"(?im)(\b(?:api[_-]?key|api[_-]?hash|access[_-]?token|auth[_-]?token|bearer|secret[_-]?key|client[_-]?secret|password|passwd|senha|pwd)\b\s*[:=]\s*[\"']?)([^\s\"',;}{]{4,})"
        ),
        r"\1[SEGREDO_OCULTADO]",
    ),
    (
        re.compile(r"(?i)\b(Authorization\s*:\s*Bearer\s+)([A-Za-z0-9._~+/=-]{8,})"),
        r"\1[TOKEN_OCULTADO]",
    ),
    # CPF formatado (LGPD)
    (
        re.compile(r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b"),
        "[CPF_OCULTADO]",
    ),
)


class AnexoErro(ValueError):
    """Erro de validação segura ou processamento de anexo (mensagem segura para o usuário)."""

    def __init__(self, mensagem: str, *, status_code: int = 400):
        super().__init__(mensagem)
        self.status_code = status_code


@dataclass
class AnexoProcessado:
    """Resultado validado pronto para persistência em disco e SQLite."""

    id: str
    conversa_id: str
    nome_original: str
    mime_type: str
    categoria: str  # imagem | texto | documento | planilha
    tamanho_bytes: int
    largura: int | None
    altura: int | None
    caminho_relativo: str
    texto_extraido: str = ""
    metadados: dict[str, Any] = field(default_factory=dict)


def sanitizar_nome_arquivo(nome: str | None) -> str:
    """Normaliza o nome original removendo caminhos, caracteres de controle e excesso de tamanho."""
    bruto = str(nome or "").replace("\\", "/").split("/")[-1]
    limpo = _CARACTERES_CONTROLE_RE.sub("", bruto).strip()
    limpo = re.sub(r"\s+", " ", limpo)
    if not limpo or limpo in {".", ".."}:
        limpo = "anexo"
    if len(limpo) > 120:
        stem, ext = os.path.splitext(limpo)
        ext = ext[:16]
        limpo = stem[: 120 - len(ext)] + ext
    return limpo


def validar_id_seguro(valor: str, rotulo: str = "identificador") -> str:
    """Valida IDs usados em caminhos de diretório/arquivo contra path traversal."""
    limpo = (valor or "").strip()
    if not _ID_SEGURO_RE.match(limpo):
        raise AnexoErro(f"{rotulo.capitalize()} inválido.", status_code=400)
    return limpo


def higienizar_texto_anexo(texto: str) -> tuple[str, int]:
    """Mascara credenciais de roteadores, tokens, chaves PEM e CPFs antes de enviar à IA."""
    if not texto:
        return "", 0
    total = 0
    atual = texto
    for padrao, substituto in _PADROES_SEGREDOS:
        atual, n = padrao.subn(substituto, atual)
        total += n
    return atual, total


def recortar_texto_inteligente(texto: str, limite: int = MAX_CHARS_POR_ARQUIVO) -> tuple[str, bool]:
    """Preserva início (60%) e fim (40%) de arquivos longos para manter contexto e eventos recentes."""
    if len(texto) <= limite:
        return texto, False
    cabeca = int(limite * 0.60)
    cauda = max(500, limite - cabeca - 180)
    omitidos_chars = len(texto) - cabeca - cauda
    omitidos_linhas = texto[cabeca : len(texto) - cauda].count("\n")
    marcador = (
        f"\n\n[... {omitidos_chars:,} caracteres (~{omitidos_linhas:,} linhas) omitidos do meio do arquivo "
        f"para preservar o limite de contexto ...]\n\n"
    )
    return texto[:cabeca].rstrip() + marcador + texto[-cauda:].lstrip(), True


def _detectar_imagem_por_magic(dados: bytes) -> tuple[str, str, str] | None:
    """Retorna ``(formato_pillow, mime_type, extensao)`` a partir dos magic bytes reais."""
    if len(dados) >= 8 and dados[:8] == b"\x89PNG\r\n\x1a\n":
        return "PNG", "image/png", ".png"
    if len(dados) >= 3 and dados[:3] == b"\xff\xd8\xff":
        return "JPEG", "image/jpeg", ".jpg"
    if len(dados) >= 12 and dados[:4] == b"RIFF" and dados[8:12] == b"WEBP":
        return "WEBP", "image/webp", ".webp"
    return None


def _eh_pdf_por_magic(dados: bytes) -> bool:
    return dados[:5] == b"%PDF-"


def _eh_zip_por_magic(dados: bytes) -> bool:
    return len(dados) >= 4 and dados[:4] in {b"PK\x03\x04", b"PK\x05\x06"}


def _parece_texto_seguro(dados: bytes) -> bool:
    """Rejeita binários arbitrários verificando bytes nulos e excesso de controles."""
    if not dados:
        return False
    amostra = dados[:8192]
    if b"\x00" in amostra:
        return False
    controles = sum(1 for b in amostra if b < 32 and b not in (9, 10, 13))
    return (controles / len(amostra)) <= 0.03


def _reencodar_imagem_segura(dados: bytes) -> tuple[bytes, str, str, int, int, bool]:
    """Decodifica apenas PNG/JPEG/WebP via Pillow, remove EXIF/GPS e redimensiona se necessário."""
    try:
        from PIL import Image, ImageOps, UnidentifiedImageError
    except ImportError as exc:
        raise AnexoErro(
            "Suporte a imagens indisponível no servidor (dependência Pillow não instalada).",
            status_code=503,
        ) from exc

    Image.MAX_IMAGE_PIXELS = MAX_PIXELS_IMAGEM
    try:
        with Image.open(io.BytesIO(dados), formats=("PNG", "JPEG", "WEBP")) as img:
            img.load()
            fmt_orig = (img.format or "PNG").upper()
            # Aplica orientação EXIF antes de descartar todos os metadados EXIF/GPS
            img = ImageOps.exif_transpose(img)
            w_orig, h_orig = img.size
            if w_orig <= 0 or h_orig <= 0 or (w_orig * h_orig) > MAX_PIXELS_IMAGEM:
                raise AnexoErro("Imagem excede a resolução máxima segura permitida.")

            redimensionada = False
            if max(w_orig, h_orig) > MAX_DIMENSAO_IMAGEM_PX:
                img.thumbnail((MAX_DIMENSAO_IMAGEM_PX, MAX_DIMENSAO_IMAGEM_PX), Image.Resampling.LANCZOS)
                redimensionada = True

            largura, altura = img.size
            tem_alfa = img.mode in {"RGBA", "LA"} or (img.mode == "P" and "transparency" in img.info)

            # Cria canvas limpo descartando info/EXIF/ICC/comentários residuais
            if tem_alfa:
                limpa = img.convert("RGBA")
                out = io.BytesIO()
                limpa.save(out, format="PNG", optimize=True)
                return out.getvalue(), "image/png", ".png", largura, altura, redimensionada

            limpa = img.convert("RGB")
            out = io.BytesIO()
            if fmt_orig == "PNG":
                limpa.save(out, format="PNG", optimize=True)
                bytes_png = out.getvalue()
                # Se print PNG ficou muito grande (> 2 MB), re-encoda em JPEG alta qualidade para eficiência
                if len(bytes_png) > 2 * 1024 * 1024:
                    out_jpg = io.BytesIO()
                    limpa.save(out_jpg, format="JPEG", quality=88, optimize=True)
                    return out_jpg.getvalue(), "image/jpeg", ".jpg", largura, altura, redimensionada
                return bytes_png, "image/png", ".png", largura, altura, redimensionada

            if fmt_orig == "WEBP":
                limpa.save(out, format="WEBP", quality=88, method=4)
                return out.getvalue(), "image/webp", ".webp", largura, altura, redimensionada

            limpa.save(out, format="JPEG", quality=88, optimize=True)
            return out.getvalue(), "image/jpeg", ".jpg", largura, altura, redimensionada
    except AnexoErro:
        raise
    except Image.DecompressionBombError as exc:
        raise AnexoErro("Imagem recusada por proteção contra decompression bomb (resolução excessiva).") from exc
    except (UnidentifiedImageError, OSError, ValueError) as exc:
        raise AnexoErro("Arquivo de imagem inválido ou corrompido.") from exc


def _extrair_texto_pdf(dados: bytes) -> tuple[str, dict[str, Any]]:
    """Extrai texto selecionável de PDFs (até MAX_PAGINAS_PDF) para uso na NVIDIA e auditoria."""
    try:
        from pypdf import PdfReader
    except ImportError as exc:
        raise AnexoErro(
            "Leitura de PDF indisponível no servidor (dependência pypdf não instalada).",
            status_code=503,
        ) from exc

    try:
        reader = PdfReader(io.BytesIO(dados))
    except Exception as exc:  # noqa: BLE001
        raise AnexoErro("Arquivo PDF inválido ou corrompido.") from exc

    if reader.is_encrypted:
        raise AnexoErro("PDF protegido por senha não é suportado.")

    total_paginas = len(reader.pages)
    paginas_lidas = min(total_paginas, MAX_PAGINAS_PDF)
    partes: list[str] = []
    for idx in range(paginas_lidas):
        try:
            txt = (reader.pages[idx].extract_text() or "").strip()
        except Exception:  # noqa: BLE001
            txt = ""
        if txt:
            partes.append(f"[Página {idx + 1}/{total_paginas}]\n{txt}")

    texto_bruto = "\n\n".join(partes)
    meta: dict[str, Any] = {
        "total_paginas": total_paginas,
        "paginas_extraidas": paginas_lidas,
        "paginas_omitidas": max(0, total_paginas - paginas_lidas),
        "sem_texto_extraivel": not bool(texto_bruto.strip()),
    }
    return texto_bruto, meta


def _extrair_texto_xlsx(dados: bytes) -> tuple[str, dict[str, Any]]:
    """Valida zip-bomb/macros e extrai abas de planilhas ``.xlsx`` em formato tabular limpo."""
    try:
        with zipfile.ZipFile(io.BytesIO(dados)) as zf:
            infos = zf.infolist()
            if len(infos) > MAX_ENTRADAS_ZIP_XLSX:
                raise AnexoErro("Planilha XLSX recusada (excesso de entradas internas).")
            total_descomp = 0
            nomes_internos: set[str] = set()
            for info in infos:
                nome_low = info.filename.lower()
                if "vbaproject" in nome_low or nome_low.endswith(".bin") and "vba" in nome_low:
                    raise AnexoErro("Planilhas com macros VBA não são permitidas por segurança.")
                if info.file_size < 0:
                    raise AnexoErro("Planilha XLSX malformada.")
                total_descomp += info.file_size
                if total_descomp > MAX_BYTES_XLSX_DESCOMPRIMIDO:
                    raise AnexoErro("Planilha XLSX recusada por proteção contra zip bomb.")
                nomes_internos.add(nome_low)
            if not any(n.startswith("xl/") for n in nomes_internos):
                raise AnexoErro("Arquivo não é uma planilha XLSX válida.")
    except AnexoErro:
        raise
    except zipfile.BadZipFile as exc:
        raise AnexoErro("Arquivo XLSX inválido ou corrompido.") from exc

    try:
        from openpyxl import load_workbook
    except ImportError as exc:
        raise AnexoErro(
            "Leitura de planilhas XLSX indisponível no servidor (dependência openpyxl não instalada).",
            status_code=503,
        ) from exc

    try:
        wb = load_workbook(io.BytesIO(dados), read_only=True, data_only=True)
    except Exception as exc:  # noqa: BLE001
        raise AnexoErro("Não foi possível ler a planilha XLSX.") from exc

    try:
        nomes_abas = list(wb.sheetnames)
        abas_processadas = nomes_abas[:MAX_ABAS_XLSX]
        blocos: list[str] = []
        total_linhas_lidas = 0
        truncou_linhas = False

        for nome_aba in abas_processadas:
            ws = wb[nome_aba]
            linhas_aba: list[str] = []
            for idx, row in enumerate(ws.iter_rows(values_only=True)):
                if idx >= MAX_LINHAS_XLSX_POR_ABA:
                    truncou_linhas = True
                    break
                celulas = [
                    str(v).replace("\t", " ").replace("\r", " ").replace("\n", " ").strip()
                    if v is not None
                    else ""
                    for v in row[:30]
                ]
                if any(celulas):
                    linhas_aba.append(" | ".join(celulas).rstrip(" |"))
                    total_linhas_lidas += 1
            if linhas_aba:
                blocos.append(f"[Aba: {nome_aba}]\n" + "\n".join(linhas_aba))

        meta: dict[str, Any] = {
            "total_abas": len(nomes_abas),
            "abas_extraidas": len(abas_processadas),
            "linhas_extraidas": total_linhas_lidas,
            "truncado_planilha": truncou_linhas or (len(nomes_abas) > MAX_ABAS_XLSX),
        }
        return "\n\n".join(blocos), meta
    finally:
        wb.close()


def _extrair_texto_plano(dados: bytes, ext: str) -> tuple[str, dict[str, Any]]:
    """Decodifica texto/log/config/CSV/JSON com resumo estrutural leve."""
    if not _parece_texto_seguro(dados):
        raise AnexoErro("Arquivo contém dados binários incompatíveis com o formato de texto selecionado.")

    try:
        texto = dados.decode("utf-8-sig")
    except UnicodeDecodeError:
        texto = dados.decode("latin-1", errors="replace")
    texto = texto.replace("\r\n", "\n").replace("\r", "\n")

    linhas = texto.count("\n") + (1 if texto else 0)
    meta: dict[str, Any] = {"linhas": linhas}

    if ext in {".csv", ".tsv"}:
        delim = "\t" if ext == ".tsv" else ","
        try:
            leitor = csv.reader(io.StringIO(texto[:64_000]), delimiter=delim)
            cabecalho = next(leitor, None)
            if cabecalho:
                meta["colunas"] = len(cabecalho)
        except csv.Error:
            pass
    elif ext == ".json" and len(texto) <= 120_000:
        try:
            obj = json.loads(texto)
            texto = json.dumps(obj, ensure_ascii=False, indent=2)
        except ValueError:
            pass

    return texto, meta


def _garantir_caminho_interno(base_dir: Path, relativo: str) -> Path:
    """Resolve ``relativo`` sob ``base_dir`` garantindo ausência de path traversal."""
    base_res = base_dir.resolve()
    alvo = (base_res / relativo).resolve()
    if not alvo.is_relative_to(base_res):
        raise AnexoErro("Caminho de anexo inválido.", status_code=400)
    return alvo


def processar_e_salvar_anexo(
    *,
    conversa_id: str,
    nome_arquivo: str | None,
    dados: bytes,
    base_dir: Path | str | None = None,
) -> AnexoProcessado:
    """Valida, sanitiza, extrai conteúdo e grava o anexo de forma segura em disco."""
    cid = validar_id_seguro(conversa_id, "conversa_id")
    if not dados:
        raise AnexoErro("O arquivo enviado está vazio.")
    if len(dados) > MAX_BYTES_ANEXO:
        mb = MAX_BYTES_ANEXO // (1024 * 1024)
        raise AnexoErro(f"Arquivo excede o limite máximo de {mb} MB.", status_code=413)

    nome_seguro = sanitizar_nome_arquivo(nome_arquivo)
    ext_orig = Path(nome_seguro).suffix.lower()
    if ext_orig in EXTENSOES_PROIBIDAS:
        raise AnexoErro(
            f"Tipo de arquivo '{ext_orig}' bloqueado por política de segurança.",
            status_code=415,
        )

    base = Path(base_dir) if base_dir is not None else PASTA_ANEXOS_PADRAO
    anexo_id = uuid.uuid4().hex[:16]

    bytes_para_gravar: bytes
    mime_final: str
    ext_final: str
    categoria: str
    largura: int | None = None
    altura: int | None = None
    texto_extraido = ""
    metadados: dict[str, Any] = {}

    # 1. Validação por magic bytes primeiro (nunca confia na extensão)
    img_info = _detectar_imagem_por_magic(dados)
    if img_info is not None:
        if ext_orig and ext_orig not in EXTENSOES_IMAGEM:
            raise AnexoErro("Extensão não corresponde ao conteúdo real da imagem.", status_code=415)
        bytes_para_gravar, mime_final, ext_final, largura, altura, redim = _reencodar_imagem_segura(dados)
        categoria = "imagem"
        metadados = {
            "exif_removido": True,
            "redimensionada": redim,
            "tamanho_original_bytes": len(dados),
        }
        if not ext_orig:
            nome_seguro = f"{nome_seguro}{ext_final}"

    elif _eh_pdf_por_magic(dados):
        if ext_orig and ext_orig != ".pdf":
            raise AnexoErro("Extensão não corresponde ao conteúdo PDF.", status_code=415)
        texto_bruto, meta_pdf = _extrair_texto_pdf(dados)
        texto_limpo, n_seg = higienizar_texto_anexo(texto_bruto)
        texto_recortado, trunc = recortar_texto_inteligente(texto_limpo)
        bytes_para_gravar = dados
        mime_final = "application/pdf"
        ext_final = ".pdf"
        categoria = "documento"
        texto_extraido = texto_recortado
        metadados = {
            **meta_pdf,
            "segredos_mascarados": n_seg,
            "truncado": trunc,
            "chars_extraidos": len(texto_recortado),
        }
        if not ext_orig:
            nome_seguro = f"{nome_seguro}.pdf"

    elif ext_orig == ".xlsx" and _eh_zip_por_magic(dados):
        texto_bruto, meta_xlsx = _extrair_texto_xlsx(dados)
        texto_limpo, n_seg = higienizar_texto_anexo(texto_bruto)
        texto_recortado, trunc = recortar_texto_inteligente(texto_limpo)
        bytes_para_gravar = dados
        mime_final = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        ext_final = ".xlsx"
        categoria = "planilha"
        texto_extraido = texto_recortado
        metadados = {
            **meta_xlsx,
            "segredos_mascarados": n_seg,
            "truncado": trunc or bool(meta_xlsx.get("truncado_planilha")),
            "chars_extraidos": len(texto_recortado),
        }

    elif ext_orig in EXTENSOES_TEXTO:
        # Bloqueia conteúdo HTML/SVG disfarçado com extensão .txt/.log
        cabeca_low = dados[:512].lstrip().lower()
        if cabeca_low.startswith((b"<svg", b"<!doctype html", b"<html", b"<script")):
            raise AnexoErro("Conteúdo HTML/SVG não é permitido por política de segurança.", status_code=415)
        texto_bruto, meta_txt = _extrair_texto_plano(dados, ext_orig)
        texto_limpo, n_seg = higienizar_texto_anexo(texto_bruto)
        texto_recortado, trunc = recortar_texto_inteligente(texto_limpo)
        bytes_para_gravar = dados
        mime_final = {
            ".csv": "text/csv",
            ".tsv": "text/tab-separated-values",
            ".json": "application/json",
            ".jsonl": "application/x-ndjson",
            ".md": "text/markdown",
        }.get(ext_orig, "text/plain")
        ext_final = ext_orig
        categoria = "texto"
        texto_extraido = texto_recortado
        metadados = {
            **meta_txt,
            "segredos_mascarados": n_seg,
            "truncado": trunc,
            "chars_extraidos": len(texto_recortado),
        }

    else:
        raise AnexoErro(
            "Formato não suportado. Envie imagens (PNG, JPEG, WebP), logs/configs/texto "
            "(.txt, .log, .cfg, .conf, .csv, .tsv, .json, .md), PDF ou planilha .xlsx.",
            status_code=415,
        )

    relativo = f"{cid}/{anexo_id}{ext_final}"
    destino = _garantir_caminho_interno(base, relativo)
    destino.parent.mkdir(parents=True, exist_ok=True)
    destino.write_bytes(bytes_para_gravar)

    return AnexoProcessado(
        id=anexo_id,
        conversa_id=cid,
        nome_original=nome_seguro,
        mime_type=mime_final,
        categoria=categoria,
        tamanho_bytes=len(bytes_para_gravar),
        largura=largura,
        altura=altura,
        caminho_relativo=relativo,
        texto_extraido=texto_extraido,
        metadados=metadados,
    )


def ler_bytes_anexo(caminho_relativo: str, *, base_dir: Path | str | None = None) -> bytes | None:
    """Lê os bytes de um anexo persistido garantindo confinamento em ``base_dir``."""
    if not caminho_relativo:
        return None
    base = Path(base_dir) if base_dir is not None else PASTA_ANEXOS_PADRAO
    try:
        alvo = _garantir_caminho_interno(base, caminho_relativo)
    except AnexoErro:
        return None
    if not alvo.is_file():
        return None
    return alvo.read_bytes()


def ler_base64_anexo(caminho_relativo: str, *, base_dir: Path | str | None = None) -> str | None:
    """Retorna o conteúdo de um anexo codificado em base64 ASCII (para envio multimodal)."""
    dados = ler_bytes_anexo(caminho_relativo, base_dir=base_dir)
    if dados is None:
        return None
    return base64.b64encode(dados).decode("ascii")


def remover_arquivo_anexo(caminho_relativo: str, *, base_dir: Path | str | None = None) -> bool:
    """Remove um arquivo de anexo específico do disco, limpando pasta vazia se necessário."""
    if not caminho_relativo:
        return False
    base = Path(base_dir) if base_dir is not None else PASTA_ANEXOS_PADRAO
    try:
        alvo = _garantir_caminho_interno(base, caminho_relativo)
    except AnexoErro:
        return False
    if not alvo.exists():
        return False
    try:
        alvo.unlink()
        pai = alvo.parent
        if pai != base.resolve() and pai.is_dir() and not any(pai.iterdir()):
            pai.rmdir()
        return True
    except OSError:
        return False


def remover_pasta_conversa(conversa_id: str, *, base_dir: Path | str | None = None) -> bool:
    """Remove todos os anexos em disco vinculados a uma conversa excluída."""
    try:
        cid = validar_id_seguro(conversa_id, "conversa_id")
    except AnexoErro:
        return False
    base = Path(base_dir) if base_dir is not None else PASTA_ANEXOS_PADRAO
    try:
        pasta = _garantir_caminho_interno(base, cid)
    except AnexoErro:
        return False
    if not pasta.is_dir():
        return False
    try:
        shutil.rmtree(pasta, ignore_errors=True)
        return True
    except OSError:
        return False


def formatar_blocos_texto_anexos(
    anexos: list[dict[str, Any]],
    *,
    incluir_texto_pdf: bool = True,
    limite_total: int = MAX_CHARS_TOTAL_TURNO,
) -> str:
    """Monta blocos delimitados com o conteúdo extraído dos anexos dentro do orçamento de contexto."""
    if not anexos:
        return ""

    blocos: list[str] = []
    restante = max(2000, int(limite_total))

    for ax in anexos:
        nome = str(ax.get("nome_original") or "anexo")
        cat = str(ax.get("categoria") or "arquivo")
        mime = str(ax.get("mime_type") or "")
        tam_kb = max(0.1, (int(ax.get("tamanho_bytes") or 0)) / 1024.0)
        meta = ax.get("metadados") if isinstance(ax.get("metadados"), dict) else {}
        n_seg = int(meta.get("segredos_mascarados") or 0)
        nota_seg = f" · {n_seg} segredo(s)/CPF mascarado(s)" if n_seg else ""

        if cat == "imagem":
            dims = f"{ax.get('largura')}x{ax.get('altura')} px" if ax.get("largura") and ax.get("altura") else mime
            blocos.append(f"[IMAGEM ANEXADA: {nome} ({dims}, {tam_kb:.1f} KB)]")
            continue

        if cat == "documento" and mime == "application/pdf" and not incluir_texto_pdf:
            pags = meta.get("total_paginas")
            pags_txt = f", {pags} pág." if pags else ""
            blocos.append(f"[PDF ANEXADO NATIVAMENTE: {nome} ({tam_kb:.1f} KB{pags_txt})]")
            continue

        texto = str(ax.get("texto_extraido") or "").strip()
        if not texto:
            if cat == "documento" and meta.get("sem_texto_extraivel"):
                blocos.append(
                    f"[PDF ANEXADO SEM TEXTO SELECIONÁVEL: {nome} ({tam_kb:.1f} KB, "
                    f"{meta.get('total_paginas', '?')} pág.) — este arquivo parece ser escaneado/imagem; "
                    f"informe ao analista caso seja necessário analisar via Gemini (Admin) ou enviar como print/imagem.]"
                )
            else:
                blocos.append(f"[ANEXO SEM CONTEÚDO TEXTUAL LEGÍVEL: {nome} ({cat}, {tam_kb:.1f} KB)]")
            continue

        if restante <= 250:
            blocos.append(f"[ANEXO OMITIDO POR LIMITE DE CONTEXTO DO TURNO: {nome}]")
            continue

        trecho, trunc_turno = recortar_texto_inteligente(texto, limite=min(MAX_CHARS_POR_ARQUIVO, restante))
        restante -= len(trecho)
        nota_trunc = " · conteúdo recortado" if (trunc_turno or meta.get("truncado")) else ""
        blocos.append(
            f"--- INÍCIO DO ANEXO: {nome} ({cat} · {tam_kb:.1f} KB{nota_seg}{nota_trunc}) ---\n"
            f"{trecho}\n"
            f"--- FIM DO ANEXO: {nome} ---"
        )

    return "\n\n".join(blocos)


def limite_disco_anexos_bytes() -> int:
    """Retorna a cota global de disco para anexos (padrão 500 MB, ajustável via NOC_ANEXOS_MAX_DISCO_MB)."""
    bruto = os.getenv("NOC_ANEXOS_MAX_DISCO_MB", "").strip()
    if not bruto:
        return MAX_BYTES_DISCO_ANEXOS_PADRAO
    try:
        mb = int(bruto)
    except ValueError:
        return MAX_BYTES_DISCO_ANEXOS_PADRAO
    mb = max(50, min(mb, 5000))
    return mb * 1024 * 1024


def resumo_config_anexos() -> dict[str, Any]:
    """Metadados públicos dos limites de anexos enviados em ``GET /api/config``."""
    return {
        "habilitado": True,
        "max_por_mensagem": MAX_ANEXOS_POR_MENSAGEM,
        "max_por_conversa": MAX_ANEXOS_POR_CONVERSA,
        "max_bytes": MAX_BYTES_ANEXO,
        "max_disco_bytes": limite_disco_anexos_bytes(),
        "extensoes_aceitas": sorted(EXTENSOES_PERMITIDAS),
        "extensoes_imagem": sorted(EXTENSOES_IMAGEM),
    }
