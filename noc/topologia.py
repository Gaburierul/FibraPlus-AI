"""
Índice determinístico (0 tokens de IA) da base topológica VIAMS / FibraPlus.

Lê ``docs/topologia/conhecimento_viams_fibraplus.md`` (ignorado pelo Git para não
expor IPs internos, contratos ou clientes) e mantém em memória — com hot-reload
por ``mtime_ns``/tamanho — o grafo estruturado de:
- 53 equipamentos (PE, EDGE, RR, BNG, FRR) + aliases históricos + Router-IDs duplicados
- Adjacências OSPF direcionais, custos e ligações lógicas sem LLDP comprovado
- Capacidades BGP / grupos compartilhados (C01..C31, C06-SP2, C06-SP4, BR-MULTI-PTT, TR-*)
- Sessões BGP externas por EDGE / AF / peer / interface / grupo
- Dependências PPPoE/OLT (PE, porta, VLAN transporte, PW, S-VLAN, C-VLAN, BNGs)
- Serviços críticos (RUI EMPIRE/SPIPE, CGNAT A10, Proxmox, Caches PE03, Zabbix, Casa Ritielle)
- Regras práticas de correlação R01–R15

Uso:
1. Enriquecimento determinístico no webhook/correlator (injeta apenas o subgrafo do incidente).
2. Ferramenta ``noc_consultar_topologia`` no Painel Investigativo.
3. Regras compactas fixas (``resumo_regras_prompt``) para o ``system_instruction`` da IA.
"""
from __future__ import annotations

import json
import re
import threading
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from noc.parser import normalizar

RAIZ = Path(__file__).resolve().parent.parent
CAMINHO_BASE_PADRAO = RAIZ / "docs" / "topologia" / "conhecimento_viams_fibraplus.md"

_LOCK = threading.Lock()
_CACHE: dict[str, tuple[int, int, BaseTopologica]] = {}

_VLAN_RE = re.compile(r"(?:vlanif|vlan|eth-trunk\d+\.|virtual-ethernet[\d/]+\.|ve[\d/]+\.)(\d{2,4})\b", re.IGNORECASE)
_IFACE_RE = re.compile(
    r"\b((?:Vlanif|VLAN|Eth-Trunk|Virtual-Ethernet|VE|XGigabitEthernet|100GE|40GE|10GE|ten-gigabit-ethernet)[A-Za-z0-9_./:-]*)\b",
    re.IGNORECASE,
)
_IP_PEER_RE = re.compile(
    r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])|(?<![0-9a-f:])(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{0,4}(?![0-9a-f:])",
    re.IGNORECASE,
)


@dataclass
class BaseTopologica:
    disponivel: bool = False
    data_consolidacao: str = ""
    asn: str = "61622"
    tenant_id: str = "viams-fibraplus"
    equipamentos: list[dict[str, str]] = field(default_factory=list)
    aliases: dict[str, str] = field(default_factory=dict)  # old_lower -> canonical_name
    ospf_links: list[dict[str, str]] = field(default_factory=list)
    links_sem_lldp: list[dict[str, str]] = field(default_factory=list)
    capacidades: list[dict[str, str]] = field(default_factory=list)
    bgp_peers: list[dict[str, str]] = field(default_factory=list)
    pppoe_olts: list[dict[str, Any]] = field(default_factory=list)
    bng_bas: list[dict[str, str]] = field(default_factory=list)
    servicos: dict[str, dict[str, Any]] = field(default_factory=dict)
    regras: dict[str, dict[str, str]] = field(default_factory=dict)
    pendencias: list[dict[str, Any]] = field(default_factory=list)
    router_ids_duplicados: list[dict[str, Any]] = field(default_factory=list)

    # Índices rápidos
    por_nome: dict[str, dict[str, str]] = field(default_factory=dict)
    por_ip: dict[str, dict[str, str]] = field(default_factory=dict)


def _limpar_celula(valor: str) -> str:
    txt = valor.strip()
    return "" if txt in {"—", "-", "–"} else txt


def _extrair_tabelas_secao(texto: str) -> list[tuple[list[str], list[list[str]]]]:
    tabelas: list[tuple[list[str], list[list[str]]]] = []
    linhas = texto.splitlines()
    i = 0
    while i < len(linhas):
        ln = linhas[i].strip()
        if ln.startswith("|") and ln.endswith("|") and i + 1 < len(linhas):
            sep = linhas[i + 1].strip()
            if sep.startswith("|") and "---" in sep:
                headers = [c.strip() for c in ln.strip("|").split("|")]
                rows: list[list[str]] = []
                i += 2
                while i < len(linhas):
                    row_ln = linhas[i].strip()
                    if not (row_ln.startswith("|") and row_ln.endswith("|")):
                        break
                    cells = [c.strip() for c in row_ln.strip("|").split("|")]
                    if len(cells) == len(headers):
                        rows.append(cells)
                    i += 1
                tabelas.append((headers, rows))
                continue
        i += 1
    return tabelas


def _fatiar_secoes_h2(texto: str) -> dict[str, str]:
    secoes: dict[str, str] = {}
    atual = "_cabecalho"
    buf: list[str] = []
    for ln in texto.splitlines():
        if ln.startswith("## "):
            secoes[atual] = "\n".join(buf)
            atual = ln[3:].strip()
            buf = []
        else:
            buf.append(ln)
    secoes[atual] = "\n".join(buf)
    return secoes


def _fatiar_subsecoes_h3(texto: str) -> dict[str, str]:
    sub: dict[str, str] = {}
    atual = "_intro"
    buf: list[str] = []
    for ln in texto.splitlines():
        if ln.startswith("### "):
            sub[atual] = "\n".join(buf)
            atual = ln[4:].strip()
            buf = []
        else:
            buf.append(ln)
    sub[atual] = "\n".join(buf)
    return sub


def _parse_markdown_topologia(texto: str) -> BaseTopologica:
    base = BaseTopologica(disponivel=True)
    m_data = re.search(r"Data de consolida[cç][aã]o:\s*\*\*([^*]+)\*\*", texto)
    if m_data:
        base.data_consolidacao = m_data.group(1).strip()
    m_asn = re.search(r"ASN principal\s*\*\*(\d+)\*\*", texto)
    if m_asn:
        base.asn = m_asn.group(1).strip()

    secoes = _fatiar_secoes_h2(texto)

    # Seção 4: Inventário
    for titulo, corpo in secoes.items():
        if titulo.startswith("4."):
            tabelas = _extrair_tabelas_secao(corpo)
            if tabelas:
                _, rows = tabelas[0]
                for r in rows:
                    if len(r) < 4:
                        continue
                    item = {
                        "nome": r[0],
                        "ip": _limpar_celula(r[1]),
                        "papel": r[2].upper(),
                        "validacao": r[3],
                    }
                    base.equipamentos.append(item)
                    base.por_nome[item["nome"].lower()] = item
                    if item["ip"]:
                        base.por_ip[item["ip"]] = item

        elif titulo.startswith("5."):
            subs = _fatiar_subsecoes_h3(corpo)
            t_ospf = _extrair_tabelas_secao(subs.get("_intro", ""))
            if t_ospf:
                for r in t_ospf[0][1]:
                    if len(r) < 6:
                        continue
                    base.ospf_links.append({
                        "origem": r[0],
                        "interface": r[1],
                        "descricao": _limpar_celula(r[2]),
                        "vizinho": r[3],
                        "custo": _limpar_celula(r[4]),
                        "estado": r[5],
                    })
            for sub_t, sub_c in subs.items():
                if sub_t.startswith("5.1"):
                    t_lldp = _extrair_tabelas_secao(sub_c)
                    if t_lldp:
                        for r in t_lldp[0][1]:
                            if len(r) < 6:
                                continue
                            base.links_sem_lldp.append({
                                "ponta_a": r[0],
                                "portador_a": _limpar_celula(r[1]),
                                "ponta_b": r[2],
                                "portador_b": _limpar_celula(r[3]),
                                "base_pareamento": _limpar_celula(r[4]),
                                "full_bilateral": _limpar_celula(r[5]),
                            })

        elif titulo.startswith("6."):
            subs = _fatiar_subsecoes_h3(corpo)
            for sub_t, sub_c in subs.items():
                if sub_t.startswith("6.1"):
                    t_cap = _extrair_tabelas_secao(sub_c)
                    if t_cap:
                        for r in t_cap[0][1]:
                            if len(r) < 8:
                                continue
                            base.capacidades.append({
                                "id": r[0],
                                "categoria": r[1],
                                "operadora": r[2],
                                "escopo": r[3],
                                "gbps": _limpar_celula(r[4]),
                                "porta_ate_gbps": _limpar_celula(r[5]),
                                "entrega": _limpar_celula(r[6]),
                                "registros_bgp": _limpar_celula(r[7]),
                            })
                elif sub_t.startswith("6.2"):
                    t_bgp = _extrair_tabelas_secao(sub_c)
                    if t_bgp:
                        for r in t_bgp[0][1]:
                            if len(r) < 8:
                                continue
                            base.bgp_peers.append({
                                "edge": r[0],
                                "af": r[1],
                                "peer": r[2],
                                "asn": r[3],
                                "descricao": r[4],
                                "interface": _limpar_celula(r[5]),
                                "grupo": _limpar_celula(r[6]),
                                "estado": r[7],
                            })

        elif titulo.startswith("7."):
            subs = _fatiar_subsecoes_h3(corpo)
            for sub_t, sub_c in subs.items():
                if "PPPoE e OLTs" in sub_t:
                    t_pppoe = _extrair_tabelas_secao(sub_c)
                    if t_pppoe:
                        for r in t_pppoe[0][1]:
                            if len(r) < 8:
                                continue
                            bngs_raw = r[7]
                            tls_fut = "futuro" in bngs_raw.lower()
                            bngs_ativos = [
                                b.strip()
                                for b in bngs_raw.split(",")
                                if b.strip() and "futuro" not in b.lower()
                            ]
                            base.pppoe_olts.append({
                                "referencia": r[0],
                                "pe_ip": _limpar_celula(r[1]),
                                "pe_nome": (base.por_ip.get(_limpar_celula(r[1])) or {}).get("nome", ""),
                                "porta": _limpar_celula(r[2]),
                                "vlan_transporte": _limpar_celula(r[3]),
                                "pw": _limpar_celula(r[4]),
                                "svlan": _limpar_celula(r[5]),
                                "cvlan": _limpar_celula(r[6]),
                                "bngs_ativos": bngs_ativos,
                                "tls_futuro": tls_fut,
                            })
                    if len(t_pppoe) >= 2:
                        for r in t_pppoe[1][1]:
                            if len(r) < 4:
                                continue
                            base.bng_bas.append({
                                "bng_ip": r[0],
                                "bas": r[1],
                                "user_vlan": r[2],
                                "virtual_template": r[3],
                            })
                elif sub_t != "_intro":
                    campos: dict[str, Any] = {}
                    linhas_livres: list[str] = []
                    for ln in sub_c.splitlines():
                        m_kv = re.match(r"^\s*-\s+\*\*([^*]+)\*\*:\s*(.+)$", ln)
                        if m_kv:
                            k = m_kv.group(1).strip()
                            v_raw = m_kv.group(2).strip()
                            try:
                                campos[k] = json.loads(v_raw)
                            except ValueError:
                                campos[k] = v_raw
                        elif ln.strip():
                            linhas_livres.append(ln.strip())
                    base.servicos[sub_t] = {
                        "nome": sub_t,
                        "atributos": campos,
                        **({"notas": " ".join(linhas_livres)[:600]} if linhas_livres else {}),
                    }

        elif titulo.startswith("8."):
            subs = _fatiar_subsecoes_h3(corpo)
            for sub_t, sub_c in subs.items():
                m_r = re.match(r"^(R\d{2})\s*[—–-]\s*(.+)$", sub_t)
                if not m_r:
                    continue
                cod, nome_r = m_r.group(1).upper(), m_r.group(2).strip()
                regra: dict[str, str] = {"codigo": cod, "titulo": nome_r}
                for ln in sub_c.splitlines():
                    m_b = re.match(r"^\s*-\s+\*\*([^*]+)\*\*\s*[—–:-]\s*(.+)$", ln)
                    if m_b:
                        regra[normalizar(m_b.group(1)).replace(" ", "_")] = m_b.group(2).strip()
                base.regras[cod] = regra

        elif titulo.startswith("10."):
            t_pend = _extrair_tabelas_secao(corpo)
            if t_pend:
                for r in t_pend[0][1]:
                    if len(r) < 3:
                        continue
                    tipo, equip, det_raw = r[0], r[1], r[2]
                    try:
                        det = json.loads(det_raw)
                    except ValueError:
                        det = {"raw": det_raw}
                    item_p = {"tipo": tipo, "equipamento": equip, "detalhe": det}
                    base.pendencias.append(item_p)
                    if tipo == "inventory_name_changed" and isinstance(det, dict):
                        antigo = str(det.get("old") or "").strip()
                        atual = str(det.get("observed") or equip).strip()
                        if antigo and atual:
                            base.aliases[antigo.lower()] = atual
                    elif tipo == "duplicate_bgp_router_id" and isinstance(det, dict):
                        base.router_ids_duplicados.append(det)

    # Preenche pe_nome em pppoe_olts caso a seção 4 tenha sido lida depois (garantia)
    for p in base.pppoe_olts:
        if not p.get("pe_nome") and p.get("pe_ip") in base.por_ip:
            p["pe_nome"] = base.por_ip[p["pe_ip"]]["nome"]

    return base


def carregar_topologia(caminho: Path | str | None = None) -> BaseTopologica:
    """Carrega a base topológica com cache em memória e hot-reload por mtime/tamanho."""
    arq = Path(caminho) if caminho is not None else CAMINHO_BASE_PADRAO
    chave = str(arq.resolve())
    if not arq.exists():
        return BaseTopologica(disponivel=False)
    try:
        st = arq.stat()
    except OSError:
        return BaseTopologica(disponivel=False)

    with _LOCK:
        hit = _CACHE.get(chave)
        if hit and hit[0] == st.st_mtime_ns and hit[1] == st.st_size:
            return hit[2]
        texto = arq.read_text(encoding="utf-8")
        base = _parse_markdown_topologia(texto)
        _CACHE[chave] = (st.st_mtime_ns, st.st_size, base)
        return base


def limpar_cache_topologia() -> None:
    with _LOCK:
        _CACHE.clear()


def resolver_equipamento(base: BaseTopologica, termo: str) -> tuple[dict[str, str] | None, str | None]:
    """Resolve hostname atual, alias histórico ou IP de acesso. Retorna ``(equipamento, nota_alias)``."""
    limpo = (termo or "").strip()
    if not limpo:
        return None, None
    low = limpo.lower()
    if limpo in base.por_ip:
        return base.por_ip[limpo], None
    if low in base.por_nome:
        return base.por_nome[low], None
    if low in base.aliases:
        canon = base.aliases[low]
        return base.por_nome.get(canon.lower()), f"Alias histórico '{limpo}' -> '{canon}'"

    # Alias parcial para nomes do Zabbix (ex.: CPE-EMPIRE-VIAMS-HUAWEI-EDGE01 -> CPE-MSD-VIAMS-HUAWEI-EDGE01)
    if "empire" in low and "edge" in low:
        eq = base.por_nome.get("cpe-msd-viams-huawei-edge01")
        if eq:
            return eq, f"Alias operacional '{limpo}' -> '{eq['nome']}'"
    if "empire" in low and "bng" in low:
        eq = base.por_nome.get("cpe-msd-huawei-bng01")
        if eq:
            return eq, f"Alias operacional '{limpo}' -> '{eq['nome']}'"

    norm = normalizar(limpo)
    parciais = [eq for eq in base.equipamentos if norm and norm in normalizar(eq["nome"])]
    if len(parciais) == 1:
        return parciais[0], None
    return None, None


def consultar_equipamento(termo: str, *, base: BaseTopologica | None = None) -> dict[str, Any]:
    b = base or carregar_topologia()
    if not b.disponivel:
        return {"ok": False, "erro": "Base topológica local não encontrada em docs/topologia/."}
    eq, nota_alias = resolver_equipamento(b, termo)
    if eq is None:
        norm = normalizar(termo)
        cands = [
            e["nome"]
            for e in b.equipamentos
            if norm and (norm in normalizar(e["nome"]) or norm in e["ip"])
        ][:10]
        return {
            "ok": False,
            "erro": f"Equipamento '{termo}' não encontrado de forma única na base topológica.",
            "candidatos": cands,
        }

    nome = eq["nome"]
    ip = eq["ip"]
    ospf_saida = [lk for lk in b.ospf_links if lk["origem"].lower() == nome.lower()]
    ospf_entrada = [lk for lk in b.ospf_links if lk["vizinho"].lower() == nome.lower()]
    peers = [p for p in b.bgp_peers if p["edge"].lower() == nome.lower()]
    pppoe = [p for p in b.pppoe_olts if p["pe_ip"] == ip or p["pe_nome"].lower() == nome.lower()]
    rid_dup = [r for r in b.router_ids_duplicados if ip and ip in (r.get("devices") or [])]
    pend = [p for p in b.pendencias if p["equipamento"].lower() == nome.lower()]

    return {
        "ok": True,
        "data_base": b.data_consolidacao,
        "equipamento": eq,
        **({"nota_alias": nota_alias} if nota_alias else {}),
        "ospf_saida": ospf_saida,
        "ospf_entrada": ospf_entrada,
        "bgp_peers_total": len(peers),
        "bgp_peers_grupos": sorted({p["grupo"] for p in peers if p["grupo"]}),
        "bgp_peers_amostra": peers[:25],
        "pppoe_olts": pppoe,
        "router_id_duplicado": rid_dup,
        "pendencias": pend,
    }


def consultar_uplinks(termo: str = "", *, base: BaseTopologica | None = None) -> dict[str, Any]:
    b = base or carregar_topologia()
    if not b.disponivel:
        return {"ok": False, "erro": "Base topológica local não encontrada."}
    q = normalizar(termo)
    caps = [
        c for c in b.capacidades
        if not q or q in normalizar(" ".join(c.values()))
    ]
    peers = [
        p for p in b.bgp_peers
        if not q or q in normalizar(" ".join(p.values()))
    ]
    return {
        "ok": True,
        "data_base": b.data_consolidacao,
        "nota_capacidade": "Trânsito soma 200 Gbps nominais; IX soma 220 Gbps (contando cada shared_capacity_group uma única vez; nunca somar IPv4+IPv6).",
        "capacidades": caps,
        "total_peers_encontrados": len(peers),
        "peers": peers[:35],
    }


def consultar_pppoe(termo: str = "", *, base: BaseTopologica | None = None) -> dict[str, Any]:
    b = base or carregar_topologia()
    if not b.disponivel:
        return {"ok": False, "erro": "Base topológica local não encontrada."}
    q = normalizar(termo)
    itens = [
        p for p in b.pppoe_olts
        if not q
        or q in normalizar(
            f"{p['referencia']} {p['pe_ip']} {p['pe_nome']} {p['porta']} "
            f"{p['vlan_transporte']} {p['pw']} {p['svlan']} {p['cvlan']}"
        )
    ]
    return {
        "ok": True,
        "data_base": b.data_consolidacao,
        "nota_r13": "C-VLAN isolada pode repetir entre localidades; sempre cruzar PE + porta + S-VLAN + C-VLAN + PW. Selvíria (VLAN 618) ainda não usa TLS (futuro).",
        "total": len(itens),
        "servicos_pppoe": itens[:40],
        "bng_bas": b.bng_bas,
    }


def consultar_regra(termo: str = "", *, base: BaseTopologica | None = None) -> dict[str, Any]:
    b = base or carregar_topologia()
    if not b.disponivel:
        return {"ok": False, "erro": "Base topológica local não encontrada."}
    t = (termo or "").strip().upper()
    if t in b.regras:
        return {"ok": True, "regra": b.regras[t]}
    q = normalizar(termo)
    achadas = [
        r for r in b.regras.values()
        if not q or q in normalizar(" ".join(r.values()))
    ]
    return {
        "ok": True,
        "total": len(achadas),
        "regras": achadas if q else [{"codigo": r["codigo"], "titulo": r["titulo"]} for r in achadas],
    }


def consultar_servicos(termo: str = "", *, base: BaseTopologica | None = None) -> dict[str, Any]:
    b = base or carregar_topologia()
    if not b.disponivel:
        return {"ok": False, "erro": "Base topológica local não encontrada."}
    q = normalizar(termo)
    achados = [
        s for s in b.servicos.values()
        if not q or q in normalizar(json.dumps(s, ensure_ascii=False))
    ]
    return {"ok": True, "data_base": b.data_consolidacao, "total": len(achados), "servicos": achados}


def resumo_regras_prompt(*, base: BaseTopologica | None = None) -> str:
    """Bloco enxuto (~500 tokens) com contrato e regras-chave VIAMS/FibraPlus para system_instruction."""
    b = base or carregar_topologia()
    data_ref = b.data_consolidacao or "20/12/2026"
    return (
        f"## Base Topológica VIAMS / FibraPlus (ASN {b.asn} · snapshot {data_ref})\n"
        "- **Tenant e contrato:** operar estritamente sobre `viams-fibraplus` (nunca misturar com outros tenants). "
        "Prioridade: evidência ao vivo atual > config atual > relato datado > snapshot histórico.\n"
        "- **Visibilidade ≠ queda (R08):** `nodata`, falha SNMP/SSH ou item unsupported indicam falha de monitoramento/coleta, não serviço down.\n"
        "- **Controle ≠ tráfego (R05):** BGP Established / LDP / PW / VSI up não provam entrega fim a fim sem validar FIB/tráfego.\n"
        "- **Arquitetura física vs lógica:** em EMPIRE e SPIPE a física é **estrela no PE** (EDGE, BNG e A10 ligam no PE; falha do PE derruba múltiplas funções do site). "
        "LLDP/OSPF/VPLS/PW não provam fibra direta; VLAN reutilizada não implica mesmo circuito (R15).\n"
        "- **Bordas, RRs e capacidades (R03/R04/R14):** 3 EDGEs em `EDGE-MESH` (SPIPE `.21.1`, EMPIRE/MSD `.21.2`, TLS-ALT `.21.3`); "
        "2 RRs Huawei (`172.20.20.250` MSD e `.251` SPIPE) distintos do Route-Server FRR (`45.174.222.211`). "
        "Perda de 1 RR reduz redundância e afeta clientes eBGP multihop nele, mas não derruba toda a Internet. "
        "Nunca somar IPv4+IPv6 ou contar duas vezes grupos compartilhados (`C06-SP4` 100G, `C06-SP2` 100G, `BR-MULTI-PTT` 20G, `C01` Alt 50G). "
        "Peers `Idle(Admin)` não são incidente; 0 prefixos em cache/coletor pode ser normal.\n"
        "- **RUI, A10 e PPPoE (R06/R07/R13):** par RUI é **apenas EMPIRE (`10.1.1.4`) + SPIPE (`10.1.1.3`)** — TLS (`10.1.1.5`) está fora (e Selvíria VLAN 618 ainda não usa TLS). "
        "Não somar sessões locais+remotas do RUI. A10 usa VRID1 (EMPIRE ativo) e VRID2 (SPIPE ativo) sem split-brain; RUI não replica estado NAT do A10. "
        "C-VLAN isolada não identifica OLT; cruzar PE + porta + S-VLAN + C-VLAN + PW.\n"
        "- **IPv6 e identidades:** rede híbrida (IPv6 nativo + 6PE); não inferir IPv6 do IPv4. "
        "Router-IDs BGP duplicados conhecidos: `172.20.20.1` (5 PEs) e `172.20.20.7` (2 PEs) — distinguir por IP de sessão/hostid. "
        "Aliases históricos: `ANC→AUA`, `DOR→DUI`, `DSR→DIB`, `NAV→NAAD`, `RBH-IDC→RBH-FLEXTEL`."
    )


def contexto_topologico_para_correlacao(correlacao: Any, *, base: BaseTopologica | None = None) -> dict[str, Any]:
    """Extrai apenas o subgrafo topológico relevante às ocorrências do lote (0 tokens de IA)."""
    b = base or carregar_topologia()
    if not b.disponivel or not getattr(correlacao, "ocorrencias", None):
        return {}

    dispositivos_hit: dict[str, dict[str, Any]] = {}
    enlaces_hit: list[dict[str, Any]] = []
    enlaces_vistos: set[tuple[str, str, str]] = set()
    grupos_bgp_hit: dict[str, dict[str, Any]] = {}
    pppoe_hit: list[dict[str, Any]] = []
    pppoe_vistos: set[tuple[str, str]] = set()
    regras_aplicaveis: set[str] = set()
    alertas_topologia: list[str] = []

    for o in correlacao.ocorrencias:
        eq, nota_alias = resolver_equipamento(b, o.equipamento)
        if eq is None and o.ip:
            eq, nota_alias = resolver_equipamento(b, o.ip)

        texto_prob = f"{o.problema or ''} " + " ".join(str(v) for v in (o.tags or {}).values())
        ifaces_mencionadas = {m.group(1).lower() for m in _IFACE_RE.finditer(texto_prob)}
        vlans_mencionadas = {m.group(1) for m in _VLAN_RE.finditer(texto_prob)}
        ips_mencionados = {m.group(0).lower() for m in _IP_PEER_RE.finditer(texto_prob)}

        # Regras por categoria/sintoma
        cat = (o.categoria or "").upper()
        if cat == "COLETA/SNMP":
            regras_aplicaveis.add("R08")
        elif cat == "BGP":
            regras_aplicaveis.update({"R03", "R14"})
        elif cat in {"LINK", "OSPF", "OPTICO"}:
            regras_aplicaveis.update({"R01", "R15"})
        elif cat in {"PPPOE/BNG", "ONU_PON"}:
            regras_aplicaveis.add("R13")
        if "eth-trunk" in texto_prob.lower() and any(k in texto_prob.lower() for k in ("xgigabit", "100ge", "10ge", "membro")):
            regras_aplicaveis.add("R02")

        if eq is not None:
            nome = eq["nome"]
            ip = eq["ip"]
            papel = eq["papel"]
            if nome not in dispositivos_hit:
                dispositivos_hit[nome] = {"nome": nome, "ip": ip, "papel": papel}
                if nota_alias:
                    alertas_topologia.append(nota_alias)
                if papel == "RR":
                    regras_aplicaveis.add("R04")
                elif papel == "BNG":
                    regras_aplicaveis.add("R06")
                elif nome in {"CPE-MSD-HUAWEI-PE01", "CPE-SPIPE-CALARGE-HUAWEI-PE01"}:
                    alertas_topologia.append(
                        f"{nome} é agregador estrela do site (EDGE, BNG e A10 conectam nele)."
                    )
                for rdup in b.router_ids_duplicados:
                    if ip and ip in (rdup.get("devices") or []):
                        alertas_topologia.append(
                            f"{nome} ({ip}) compartilha BGP Router-ID duplicado {rdup.get('router_id')} — confirmar por IP de sessão."
                        )

            # Enlaces OSPF deste equipamento (prioriza interface/VLAN citada no alerta)
            for lk in b.ospf_links:
                if lk["origem"].lower() != nome.lower() and lk["vizinho"].lower() != nome.lower():
                    continue
                if_low = lk["interface"].lower()
                bate_if = any(m in if_low or if_low in m for m in ifaces_mencionadas)
                bate_vlan = any(f"vlanif{v}" == if_low or if_low.endswith(f".{v}") or f"vlan{v}" == if_low for v in vlans_mencionadas)
                if bate_if or bate_vlan or (cat in {"OSPF", "DISPONIBILIDADE"} and len(enlaces_hit) < 6):
                    chave_e = (lk["origem"], lk["interface"], lk["vizinho"])
                    if chave_e not in enlaces_vistos:
                        enlaces_vistos.add(chave_e)
                        enlaces_hit.append(lk)

            # Serviços PPPoE/OLT neste PE
            for pp in b.pppoe_olts:
                if pp["pe_ip"] != ip:
                    continue
                bate_v = (
                    pp["vlan_transporte"] in vlans_mencionadas
                    or pp["svlan"] in vlans_mencionadas
                    or (pp["porta"] and any(p.strip().lstrip("? ").lower() in texto_prob.lower() for p in pp["porta"].split(",")))
                )
                if bate_v or cat in {"DISPONIBILIDADE", "PPPOE/BNG"}:
                    ck = (pp["pe_ip"], pp["vlan_transporte"])
                    if ck not in pppoe_vistos:
                        pppoe_vistos.add(ck)
                        pppoe_hit.append({
                            "localidade": pp["referencia"],
                            "pe": nome,
                            "vlan": pp["vlan_transporte"],
                            "pw": pp["pw"],
                            "bngs_ativos": pp["bngs_ativos"],
                            **({"tls_futuro": True} if pp["tls_futuro"] else {}),
                        })

        # Cruzamento de peers BGP citados no problema
        if ips_mencionados or vlans_mencionadas:
            for peer in b.bgp_peers:
                if eq is not None and eq["papel"] == "EDGE" and peer["edge"].lower() != eq["nome"].lower():
                    continue
                bate_peer = peer["peer"].lower() in ips_mencionados
                bate_subif = peer["interface"] and any(peer["interface"].endswith(f".{v}") for v in vlans_mencionadas)
                if bate_peer or (cat == "BGP" and bate_subif):
                    if peer["estado"] == "Idle(Admin)":
                        alertas_topologia.append(
                            f"Peer {peer['peer']} ({peer['descricao']}) consta como Idle(Admin) no snapshot — verificar antes de tratar como queda."
                        )
                    if peer["grupo"]:
                        grp_id = peer["grupo"]
                        if grp_id not in grupos_bgp_hit:
                            cap = next((c for c in b.capacidades if c["id"] == grp_id), None)
                            grupos_bgp_hit[grp_id] = {
                                "grupo": grp_id,
                                "operadora": (cap or {}).get("operadora", ""),
                                "gbps": (cap or {}).get("gbps", ""),
                                "entrega": (cap or {}).get("entrega", ""),
                                "peers_afetados": [],
                            }
                        if peer["peer"] not in grupos_bgp_hit[grp_id]["peers_afetados"]:
                            grupos_bgp_hit[grp_id]["peers_afetados"].append(peer["peer"])

    if not (dispositivos_hit or enlaces_hit or grupos_bgp_hit or pppoe_hit):
        return {}

    regras_resumo = [
        {"codigo": cod, "titulo": b.regras[cod]["titulo"], "nao_concluir": b.regras[cod].get("nao_concluir", "")}
        for cod in sorted(regras_aplicaveis)
        if cod in b.regras
    ]
    return {
        "data_base": b.data_consolidacao,
        "dispositivos": list(dispositivos_hit.values())[:6],
        "enlaces_ospf": enlaces_hit[:8],
        "grupos_bgp": list(grupos_bgp_hit.values())[:6],
        "pppoe_dependentes": pppoe_hit[:8],
        "regras_aplicaveis": regras_resumo[:6],
        "alertas_topologia": list(dict.fromkeys(alertas_topologia))[:5],
    }


def _curto_host(nome: str) -> str:
    """Abrevia o nome longo apenas para exibição compacta em rotas (mantém identificação única)."""
    n = (nome or "").strip()
    n = re.sub(r"-VIAMS-", "-", n, flags=re.IGNORECASE)
    n = re.sub(r"-HUAWEI-", "-", n, flags=re.IGNORECASE)
    n = re.sub(r"-DATACOM-", "-", n, flags=re.IGNORECASE)
    n = re.sub(r"^CPE-", "", n, flags=re.IGNORECASE)
    return n


def _extrair_operadora_e_capacidade(
    base: BaseTopologica,
    descricao: str,
    interface: str,
) -> tuple[str, str]:
    """Identifica operadora e capacidade nominal (Gbps) a partir da descrição OSPF + tabela de capacidades."""
    txt = normalizar(f"{descricao} {interface}")
    pistas: list[tuple[tuple[str, ...], str, str]] = [
        (("br-digital", "br digital", "brdigital"), "BR Digital", "br digital"),
        (("digitalnet", "sp4-digital", "digital"), "DigitalNet", "digital"),
        (("maza",), "Maza", "maza"),
        (("vivo",), "Vivo", "vivo"),
        (("algar",), "Algar", "algar"),
        (("alt",), "Alt", "alt"),
        (("sonda",), "Sonda", "sonda"),
        (("freeway",), "Freeway", "freeway"),
        (("ix-sp", "ix.br", "ptt"), "IX-SP", "ix-sp"),
    ]
    oper_rot = ""
    chave_cap = ""
    for tokens, rot, ch in pistas:
        if any(t in txt for t in tokens):
            oper_rot = rot
            chave_cap = ch
            break

    gbps = ""
    if chave_cap:
        for c in base.capacidades:
            if chave_cap in normalizar(c.get("operadora", "")):
                gbps = str(c.get("gbps") or "").strip()
                break
    return oper_rot, gbps


def _encontrar_interface_reversa(
    base: BaseTopologica,
    origem: str,
    vizinho: str,
    iface_origem: str,
    desc_origem: str,
) -> str:
    """Localiza a interface correspondente na ponta remota (vizinho -> origem) na tabela OSPF."""
    cand = [
        lk for lk in base.ospf_links
        if lk["origem"].lower() == vizinho.lower() and lk["vizinho"].lower() == origem.lower()
    ]
    if not cand:
        return ""
    if len(cand) == 1:
        return cand[0]["interface"]

    # 1) Mesma VLAN (ex.: Vlanif672 <-> Vlanif672, Vlanif812 <-> Vlanif812)
    m_v = _VLAN_RE.search(iface_origem)
    if m_v:
        v = m_v.group(1)
        for lk in cand:
            if f"vlanif{v}" == lk["interface"].lower() or lk["interface"].lower().endswith(f".{v}"):
                return lk["interface"]

    # 2) Mesma operadora na descrição (ex.: BR-DIGITAL <-> BR-DIGITAL)
    oper_orig, _ = _extrair_operadora_e_capacidade(base, desc_origem, iface_origem)
    if oper_orig:
        for lk in cand:
            oper_rev, _ = _extrair_operadora_e_capacidade(base, lk.get("descricao", ""), lk.get("interface", ""))
            if oper_rev == oper_orig:
                return lk["interface"]

    # 3) Mesmo custo OSPF ou mesmo tipo de portador (Eth-Trunk <-> Eth-Trunk)
    eh_trunk = iface_origem.lower().startswith("eth-trunk")
    for lk in cand:
        if eh_trunk and lk["interface"].lower().startswith("eth-trunk"):
            return lk["interface"]
    return cand[0]["interface"]


def _buscar_alternativas_ospf(
    base: BaseTopologica,
    ponta_a: str,
    ponta_b: str,
    *,
    excluir_iface_a: str = "",
    excluir_iface_b: str = "",
    max_saltos: int = 4,
    max_caminhos: int = 4,
) -> dict[str, Any]:
    """Calcula caminhos alternativos OSPF entre ponta_a e ponta_b excluindo o enlace afetado (N-1 + SPOF)."""
    a_low = ponta_a.lower()
    b_low = ponta_b.lower()
    if not a_low or not b_low or a_low == b_low:
        return {}

    ex_a = (excluir_iface_a or "").strip().lower()
    ex_b = (excluir_iface_b or "").strip().lower()

    # Constrói adjacência de saída (evitando arestas excluídas e consolidando arestas paralelas)
    adj: dict[str, list[dict[str, Any]]] = {}
    arestas_vistas: set[tuple[str, str, str]] = set()

    def _add_aresta(u: str, v: str, iface: str, desc: str, custo_str: str) -> None:
        ul, vl, il = u.lower(), v.lower(), iface.lower()
        if ul == vl:
            return
        # Remove o enlace afetado nos dois sentidos
        if ul == a_low and vl == b_low and ex_a and il == ex_a:
            return
        if ul == b_low and vl == a_low and ex_b and il == ex_b:
            return
        if ul == a_low and vl == b_low and not ex_a and ex_b and il == ex_b:
            return
        chave = (ul, vl, il)
        if chave in arestas_vistas:
            return
        arestas_vistas.add(chave)
        try:
            custo = int(re.sub(r"[^\d]", "", custo_str or "") or "10")
        except ValueError:
            custo = 10
        oper, _ = _extrair_operadora_e_capacidade(base, desc, iface)
        adj.setdefault(ul, []).append({
            "origem": u,
            "destino": v,
            "destino_low": vl,
            "interface": iface,
            "operadora": oper,
            "descricao": desc,
            "custo": custo,
        })

    for lk in base.ospf_links:
        _add_aresta(lk["origem"], lk["vizinho"], lk["interface"], lk.get("descricao", ""), lk.get("custo", ""))
        # Se o vizinho não listou a volta explicitamente na tabela, adiciona aresta reversa lógica
        rev_existe = any(
            r["origem"].lower() == lk["vizinho"].lower() and r["vizinho"].lower() == lk["origem"].lower()
            for r in base.ospf_links
        )
        if not rev_existe:
            _add_aresta(lk["vizinho"], lk["origem"], lk["interface"], lk.get("descricao", ""), lk.get("custo", ""))

    # Busca caminhos simples (até max_saltos) priorizando saltos menores e menor custo
    caminhos_brutos: list[tuple[int, int, list[str], list[dict[str, Any]]]] = []

    def _dfs(atual_low: str, visitados: list[str], arestas: list[dict[str, Any]], custo_acum: int) -> None:
        if len(arestas) > max_saltos:
            return
        if atual_low == b_low and arestas:
            caminhos_brutos.append((len(arestas), custo_acum, list(visitados), list(arestas)))
            return
        if len(arestas) == max_saltos:
            return
        for ar in adj.get(atual_low, []):
            prox = ar["destino_low"]
            if prox in visitados:
                continue
            visitados.append(prox)
            arestas.append(ar)
            _dfs(prox, visitados, arestas, custo_acum + ar["custo"])
            arestas.pop()
            visitados.pop()

    _dfs(a_low, [a_low], [], 0)
    caminhos_brutos.sort(key=lambda item: (item[0], item[1]))

    alternativas: list[str] = []
    intermediarios_por_caminho: list[set[str]] = []
    assinaturas_vistas: set[tuple[str, ...]] = set()

    for saltos, _, _, arestas in caminhos_brutos:
        if saltos == 1:
            ar0 = arestas[0]
            sig = ("direto", ar0["interface"].lower())
            if sig in assinaturas_vistas:
                continue
            assinaturas_vistas.add(sig)
            rot = f"{ar0['operadora']} {ar0['interface']}" if ar0["operadora"] else ar0["interface"]
            alternativas.append(rot)
            intermediarios_por_caminho.append(set())
        else:
            inter = [ar["destino"] for ar in arestas[:-1]]
            sig = tuple(n.lower() for n in inter)
            if sig in assinaturas_vistas:
                continue
            assinaturas_vistas.add(sig)
            oper_tag = next((ar["operadora"] for ar in arestas if ar["operadora"]), "")
            rota_txt = "via " + " → ".join(_curto_host(n) for n in inter)
            if oper_tag:
                rota_txt += f" ({oper_tag})"
            alternativas.append(rota_txt)
            intermediarios_por_caminho.append({_curto_host(n) for n in inter})
        if len(alternativas) >= max_caminhos:
            break

    # Detecta SPOF / nó de trânsito compartilhado entre caminhos indiretos (ou entre todos)
    cont_nos: dict[str, int] = {}
    for conj in intermediarios_por_caminho:
        for no in conj:
            cont_nos[no] = cont_nos.get(no, 0) + 1
    nos_compartilhados = [no for no, qtd in sorted(cont_nos.items(), key=lambda kv: (-kv[1], kv[0])) if qtd >= 2]

    return {
        "alternativas": alternativas,
        "total_alternativas": len(alternativas),
        "restam_se_outra_cair": max(0, len(alternativas) - 1),
        "nos_compartilhados": nos_compartilhados[:2],
    }


def analisar_ocorrencia_topologia(
    equipamento: str,
    problema: str,
    *,
    ip: str | None = None,
    tags: dict[str, str] | None = None,
    categoria: str = "",
    base: BaseTopologica | None = None,
) -> dict[str, Any]:
    """Análise topológica determinística (0 tokens) de 1 ocorrência para enriquecer o alerta Telegram.

    Retorna dicionário compacto com:
    - ``rota_afetada`` (ponta_a, ponta_b, interface_a, interface_b, operadora, capacidade_gbps, custo_ospf)
    - ``alternativas_ospf`` / ``restam_se_outra_cair`` / ``nos_compartilhados`` (análise N-1 e SPOF)
    - ``membro_trunk`` (quando o problema/descrição ou link sem LLDP associa portador)
    - ``grupo_bgp`` (quando sessão BGP casa com capacidade/operadora)
    - ``pppoe_dependentes`` (quando interface/PE impacta OLTs PPPoE)
    """
    b = base or carregar_topologia()
    if not b.disponivel:
        return {}

    eq, nota_alias = resolver_equipamento(b, equipamento)
    if eq is None and ip:
        eq, nota_alias = resolver_equipamento(b, ip)
    if eq is None:
        return {}

    nome = eq["nome"]
    eq_ip = eq["ip"]
    texto_prob = f"{problema or ''} " + " ".join(str(v) for v in (tags or {}).values())
    ifaces_menc = [m.group(1) for m in _IFACE_RE.finditer(texto_prob)]
    ifaces_low = {i.lower() for i in ifaces_menc}
    vlans_menc = {m.group(1) for m in _VLAN_RE.finditer(texto_prob)}
    ips_menc = {m.group(0).lower() for m in _IP_PEER_RE.finditer(texto_prob)}

    resultado: dict[str, Any] = {
        "equipamento_canonico": nome,
        "papel": eq["papel"],
    }
    if nota_alias:
        resultado["nota_alias"] = nota_alias

    # 1. Enlace OSPF específico citado na interface/VLAN do alerta
    lk_hit: dict[str, str] | None = None
    for lk in b.ospf_links:
        if lk["origem"].lower() != nome.lower():
            continue
        if_low = lk["interface"].lower()
        bate_if = any(if_low == m or m.startswith(if_low + ".") or if_low in m for m in ifaces_low)
        bate_vlan = any(f"vlanif{v}" == if_low or if_low.endswith(f".{v}") for v in vlans_menc)
        if bate_if or bate_vlan:
            lk_hit = lk
            break

    if lk_hit is not None:
        viz = lk_hit["vizinho"]
        iface_a = lk_hit["interface"]
        iface_b = _encontrar_interface_reversa(b, nome, viz, iface_a, lk_hit.get("descricao", ""))
        oper, gbps = _extrair_operadora_e_capacidade(b, lk_hit.get("descricao", ""), iface_a)
        resultado["rota_afetada"] = {
            "ponta_a": nome,
            "ponta_b": viz,
            "ponta_a_curto": _curto_host(nome),
            "ponta_b_curto": _curto_host(viz),
            "interface_a": iface_a,
            "interface_b": iface_b,
            "operadora": oper,
            "capacidade_gbps": gbps,
            "custo_ospf": lk_hit.get("custo", ""),
            "descricao": lk_hit.get("descricao", ""),
        }
        alt = _buscar_alternativas_ospf(
            b,
            nome,
            viz,
            excluir_iface_a=iface_a,
            excluir_iface_b=iface_b,
        )
        if alt:
            resultado["contingencia_ospf"] = alt

    # 2. Portador / Eth-Trunk em links_sem_lldp (ex.: Vlanif/subinterface sobre Eth-Trunk)
    iface_rota_low = ((resultado.get("rota_afetada") or {}).get("interface_a") or "").strip().lower()
    for lsl in b.links_sem_lldp:
        pa_low = lsl["ponta_a"].lower()
        port_a = (lsl.get("portador_a") or "").strip()
        if nome.lower() in pa_low and port_a:
            if any(i in pa_low for i in ifaces_low) or any(f"vlan {v}" in pa_low for v in vlans_menc):
                if port_a.lower() not in ifaces_low and port_a.lower() != iface_rota_low:
                    resultado["portador"] = port_a
                break

    # 3. Contexto BGP (operadora + capacidade compartilhada + Idle(Admin))
    if (categoria or "").upper() == "BGP" or ips_menc:
        for peer in b.bgp_peers:
            if eq["papel"] == "EDGE" and peer["edge"].lower() != nome.lower():
                continue
            bate_peer = peer["peer"].lower() in ips_menc
            bate_subif = peer["interface"] and any(peer["interface"].endswith(f".{v}") for v in vlans_menc)
            if bate_peer or ((categoria or "").upper() == "BGP" and bate_subif):
                cap = next((c for c in b.capacidades if c["id"] == peer.get("grupo")), None)
                resultado["grupo_bgp"] = {
                    "peer": peer["peer"],
                    "asn": peer["asn"],
                    "descricao": peer["descricao"],
                    "grupo": peer.get("grupo", ""),
                    "operadora": (cap or {}).get("operadora", ""),
                    "capacidade_gbps": (cap or {}).get("gbps", ""),
                    "idle_admin": peer.get("estado") == "Idle(Admin)",
                }
                break

    # 3b. Circuito / grupo de capacidade compartilhada casado por VLAN (ex.: Vlanif4035 -> C06-SP2 IX-SP 100G)
    if vlans_menc and "rota_afetada" not in resultado and "grupo_bgp" not in resultado:
        for cap in b.capacidades:
            entrega = str(cap.get("entrega") or "")
            if any(re.search(rf"\b{re.escape(v)}\b", entrega) for v in vlans_menc):
                resultado["circuito_capacidade"] = {
                    "id": cap.get("id", ""),
                    "categoria": cap.get("categoria", ""),
                    "operadora": cap.get("operadora", ""),
                    "escopo": cap.get("escopo", ""),
                    "capacidade_gbps": cap.get("gbps", ""),
                    "entrega": entrega,
                }
                break

    # 4. Dependências PPPoE/OLT neste PE (se interface/VLAN bater)
    olts_dep: list[str] = []
    for pp in b.pppoe_olts:
        if pp["pe_ip"] != eq_ip:
            continue
        bate_v = (
            pp["vlan_transporte"] in vlans_menc
            or pp["svlan"] in vlans_menc
            or (pp["porta"] and any(p.strip().lstrip("? ").lower() in texto_prob.lower() for p in pp["porta"].split(",")))
        )
        if bate_v and pp["referencia"] not in olts_dep:
            olts_dep.append(pp["referencia"])
    if olts_dep:
        resultado["olts_pppoe_dependentes"] = olts_dep[:4]

    # Se não encontrou nenhum vínculo específico além do equipamento, evita ruído
    if len(resultado) <= 2 and "nota_alias" not in resultado:
        return {}
    return resultado
