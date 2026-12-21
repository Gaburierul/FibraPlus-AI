"""Ferramentas somente leitura (LGPD) do IXC Provedor."""
from __future__ import annotations

from typing import Any


def _tool_ixc_diagnosticar_cliente(args: dict[str, Any]) -> dict[str, Any]:
    from clients.ixc import IXCClient

    termo = str(args.get("termo") or "").strip()
    with IXCClient() as ixc:
        diag = ixc.diagnosticar(termo)
    dados = diag.to_dict()
    dados["ok"] = True
    return dados


def _tool_ixc_historico_radius(args: dict[str, Any]) -> dict[str, Any]:
    from clients.ixc import IXCClient

    username = str(args.get("username") or "").strip() or None
    ip = str(args.get("ip") or "").strip() or None
    mac = str(args.get("mac") or "").strip() or None
    prefixo_ip = bool(args.get("prefixo_ip", False))
    limite = max(1, min(int(args.get("limite", 20)), 50))
    if not (username or ip or mac):
        return {"ok": False, "erro": "Informe ao menos 'username', 'ip' ou 'mac'."}

    with IXCClient() as ixc:
        sessoes = ixc.buscar_sessoes_radius(
            username=username, ip=ip, mac=mac, prefixo_ip=prefixo_ip, rp=limite
        )
    return {
        "ok": True,
        "total": len(sessoes),
        "sessoes": sessoes,
    }


def _tool_ixc_clientes_fibra(args: dict[str, Any]) -> dict[str, Any]:
    from clients.ixc import IXCClient

    ponid = str(args.get("ponid") or "").strip() or None
    bairro = str(args.get("bairro") or "").strip() or None
    id_transmissor = str(args.get("id_transmissor") or "").strip() or None
    serial_ou_mac = str(args.get("serial_ou_mac") or "").strip() or None
    limite = max(1, min(int(args.get("limite", 30)), 80))

    if not (ponid or bairro or id_transmissor or serial_ou_mac):
        return {
            "ok": False,
            "erro": "Informe ao menos 'ponid', 'bairro', 'id_transmissor' ou 'serial_ou_mac'.",
        }

    with IXCClient() as ixc:
        if serial_ou_mac:
            registros = ixc.buscar_fibra(serial_ou_mac=serial_ou_mac, rp=limite)
        else:
            registros = ixc.buscar_fibra_por_pon_ou_local(
                ponid=ponid, bairro=bairro, id_transmissor=id_transmissor, rp=limite
            )
    return {"ok": True, "total": len(registros), "registros": registros}


def _tool_ixc_chamados_recentes(args: dict[str, Any]) -> dict[str, Any]:
    from clients.ixc import IXCClient

    status = str(args.get("status") or "").strip() or None
    termo = str(args.get("termo_titulo") or "").strip() or None
    limite = max(1, min(int(args.get("limite", 20)), 40))

    with IXCClient() as ixc:
        chamados = ixc.buscar_chamados_recentes(status=status, termo_titulo=termo, rp=limite)
    return {"ok": True, "total": len(chamados), "chamados": chamados}

