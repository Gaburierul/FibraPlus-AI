"""
Cliente API para o Ravicor v7.2+ (estritamente somente leitura).

Usa exclusivamente operações de leitura da API pública (`/api/api.php`) e
nunca invoca comandos de escrita, provisionamento, mitigação ou envio.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Optional
from urllib.parse import urlsplit

import requests
from dotenv import load_dotenv

RAIZ = Path(__file__).resolve().parent.parent
load_dotenv(dotenv_path=RAIZ / ".env")


def _limpar_data(valor: Any) -> str:
    return str(valor or "").strip().strip("'").strip('"')


class RavicorClient:
    def __init__(self):
        self.url = os.getenv("RAVICOR_URL")
        self.token = os.getenv("RAVICOR_TOKEN")
        try:
            self.timeout = float(os.getenv("RAVICOR_TIMEOUT_S", "15"))
        except ValueError as exc:
            raise ValueError("RAVICOR_TIMEOUT_S deve ser um número positivo.") from exc

        if not self.url or not self.token:
            raise ValueError("RAVICOR_URL e RAVICOR_TOKEN devem estar no .env")
        partes_url = urlsplit(self.url)
        if (partes_url.scheme not in {"http", "https"} or not partes_url.hostname
                or partes_url.username or partes_url.password):
            raise ValueError("RAVICOR_URL deve ser uma URL HTTP(S) válida, sem credenciais embutidas.")
        if not 0 < self.timeout <= 120:
            raise ValueError("RAVICOR_TIMEOUT_S deve estar entre 0 e 120 segundos.")
        self._session = requests.Session()

    def close(self) -> None:
        """Libera as conexões HTTP mantidas pela sessão."""
        self._session.close()

    def __enter__(self) -> RavicorClient:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def __repr__(self) -> str:
        return f"RavicorClient(timeout={self.timeout:g})"

    def _call(self, action: str, operation: Optional[str] = None, **extra_params: Any) -> dict[str, Any]:
        """Faz a chamada POST com form-data padrão do Ravicor."""
        data: dict[str, Any] = {
            "token": self.token,
            "action": action,
        }
        if operation:
            data["operation"] = operation
        for k, v in extra_params.items():
            if v is not None:
                data[k] = v

        response = self._session.post(self.url, data=data, timeout=self.timeout)
        response.raise_for_status()
        resultado = response.json()
        if not isinstance(resultado, dict):
            raise ValueError("Resposta inválida da API Ravicor: esperado um objeto JSON.")
        return resultado

    def _call_get(self, action: str, operation: Optional[str] = None, **extra_params: Any) -> dict[str, Any]:
        """Faz chamada GET com token seguro no header Bearer (usado por endpoints como concentradora)."""
        params: dict[str, Any] = {"action": action}
        if operation:
            params["operation"] = operation
        for k, v in extra_params.items():
            if v is not None:
                params[k] = v

        response = self._session.get(
            self.url,
            params=params,
            headers={"Authorization": f"Bearer {self.token}"},
            timeout=self.timeout,
        )
        response.raise_for_status()
        resultado = response.json()
        if not isinstance(resultado, dict):
            raise ValueError("Resposta inválida da API Ravicor: esperado um objeto JSON.")
        return resultado

    def get_capabilities(self) -> dict[str, Any]:
        """Consulta permissões e operações liberadas para a chave atual."""
        res = self._call("capabilities")
        return res.get("data", res)

    # ------------------------------------------------------------------
    # Dispositivos e Concentradoras (base existente)
    # ------------------------------------------------------------------

    def list_device_groups(self) -> list[dict[str, Any]]:
        """Lista os grupos de dispositivos cadastrados."""
        res = self._call("dispositivo", "list_groups")
        return res.get("groups", [])

    def list_devices(self, group_id: Optional[int] = None) -> list[dict[str, Any]]:
        """Lista os dispositivos. Pode filtrar por group_id."""
        params: dict[str, Any] = {}
        if group_id is not None:
            params["group_id"] = group_id

        res = self._call("dispositivo", "list_devices", **params)
        return res.get("devices", [])

    def get_device(self, device_id: int) -> dict[str, Any]:
        """Obtém os detalhes de um dispositivo específico."""
        return self._call("dispositivo", "get_device", id=device_id)

    def device_status_summary(self) -> dict[str, Any]:
        """Resumo consolidado dos dispositivos e sensores monitorados no Ravicor."""
        return self._call("dispositivo", "status_summary")

    def device_alerts(self) -> dict[str, Any]:
        """Lista alertas ativos dos sensores de dispositivos no Ravicor."""
        return self._call("dispositivo", "alerts")

    def device_search(self, query: str) -> dict[str, Any]:
        """Busca grupos, dispositivos e sensores no Ravicor por trecho (>= 2 chars)."""
        q = (query or "").strip()
        if len(q) < 2:
            raise ValueError("A busca de dispositivos no Ravicor exige ao menos 2 caracteres.")
        return self._call("dispositivo", "search", query=q)

    def device_list_sensors(self, device_id: int) -> list[dict[str, Any]]:
        """Lista todos os sensores e leituras atuais de um dispositivo específico."""
        res = self._call("dispositivo", "list_sensors", device_id=int(device_id))
        sensores = res.get("sensors", [])
        return sensores if isinstance(sensores, list) else []

    def device_topology(self) -> dict[str, Any]:
        """Obtém a topologia hierárquica de grupos, dispositivos e sensores."""
        res = self._call("dispositivo", "topology")
        return res.get("topology", res)

    def list_concentradoras(self) -> list[dict[str, Any]]:
        """Lista as concentradoras cadastradas no Ravicor."""
        res = self._call("concentradora", "list")
        return res.get("data", res.get("concentradoras", []))

    def concentradora_statistics(self) -> dict[str, Any]:
        """Estatísticas globais de concentradoras e sessões PPPoE online/offline."""
        res = self._call_get("concentradora", "statistics")
        return res.get("data", res)

    def concentradora_get(self, concentradora_id: int) -> dict[str, Any]:
        """Detalhes de configuração e sincronização de uma concentradora."""
        res = self._call_get("concentradora", "get", id=int(concentradora_id))
        return res.get("data", res)

    def concentradora_users(self, concentradora_id: int, status: str = "offline") -> list[dict[str, Any]]:
        """Lista sessões PPPoE de uma concentradora filtradas por status (offline/online/all)."""
        st = (status or "offline").strip().lower()
        if st not in {"offline", "online", "all"}:
            st = "offline"
        res = self._call_get("concentradora", "get_users", id=int(concentradora_id), status=st)
        dados = res.get("data", [])
        return dados if isinstance(dados, list) else []

    def concentradora_user_details(self, username: str, concentradora_id: int) -> dict[str, Any]:
        """Detalhes atuais da sessão PPPoE (IP, VLAN, tráfego, ping, jitter, packet_loss)."""
        return self._call_get(
            "concentradora",
            "get_user_details",
            username=username.strip(),
            concentradora_id=int(concentradora_id),
        )

    def concentradora_user_history(self, username: str, concentradora_id: int) -> dict[str, Any]:
        """Histórico de sessões e tráfego do usuário PPPoE na concentradora."""
        return self._call_get(
            "concentradora",
            "get_user_history",
            username=username.strip(),
            concentradora_id=int(concentradora_id),
        )

    # ------------------------------------------------------------------
    # Serviços (Downdetector), IP Docs (RBL) e DNS (v7.2 — somente leitura)
    # ------------------------------------------------------------------

    def services_list(self) -> dict[str, Any]:
        """Lista os serviços externos monitorados (downdetector privado) e contagem de alertas."""
        return self._call("services", "list")

    def services_config(self) -> dict[str, Any]:
        """Configuração regional/UF do monitoramento de serviços."""
        res = self._call("services", "config_get")
        return res.get("data", res)

    def ipdocs_list(self) -> dict[str, Any]:
        """Lista blocos CIDR cadastrados no IP Docs com ocupação e contagem de IPs em RBL."""
        return self._call("ipdocs", "list")

    def ipdocs_ips(self, bloco_id: int) -> list[dict[str, Any]]:
        """Lista os IPs de um bloco CIDR no IP Docs (inclui flag ``em_rbl``)."""
        res = self._call("ipdocs", "ips", bloco_id=int(bloco_id))
        dados = res.get("data", [])
        return dados if isinstance(dados, list) else []

    def ipdocs_ip_get(self, ip_id: int) -> dict[str, Any]:
        """Detalhes de um IP específico no IP Docs (status, criticidade, notas, RBL)."""
        res = self._call("ipdocs", "ip_get", id=int(ip_id))
        return res.get("data", res)

    def dns_recursive(self) -> dict[str, Any]:
        """Métricas do DNS recursivo (Unbound: QPS, cache hit, latência, blocklists)."""
        res = self._call("dns", "recursive")
        return res.get("recursive", res)

    def dns_authoritative(self) -> dict[str, Any]:
        """Domínios e registros do DNS autoritativo no Ravicor."""
        return self._call("dns", "authoritative")

    def dns_search_subdomain(self, domain: str, subdomain: str, record_type: str = "A") -> dict[str, Any]:
        """Busca um registro/subdomínio específico no DNS autoritativo."""
        return self._call(
            "dns",
            "search_subdomain",
            domain=domain.strip(),
            subdomain=subdomain.strip(),
            type=record_type.strip().upper() or "A",
        )

    # ------------------------------------------------------------------
    # OLTs & ONTs (v7.2 — somente leitura)
    # ------------------------------------------------------------------

    def list_olts(self) -> list[dict[str, Any]]:
        """Lista as OLTs monitoradas no Ravicor via ``olt.search_olt``."""
        res = self._call("olt", "search_olt")
        olts = res.get("olts", res.get("data", []))
        if not isinstance(olts, list):
            return []
        normalizadas: list[dict[str, Any]] = []
        for o in olts:
            if not isinstance(o, dict):
                continue
            item = dict(o)
            if "sync_date" in item:
                item["sync_date"] = _limpar_data(item["sync_date"])
            normalizadas.append(item)
        return normalizadas

    def olt_status_summary(self, nome_ou_id: str | int) -> dict[str, Any]:
        """Retorna contagem de ONTs (online, offline, break, low-signal, signal-alert) de uma OLT."""
        valor = str(nome_ou_id).strip()
        if not valor:
            raise ValueError("Informe o nome ou ID da OLT.")
        params: dict[str, Any] = {"id": int(valor)} if valor.isdigit() else {"name": valor}
        return self._call("olt", "status_summary", **params)

    def olt_incidents(self) -> dict[str, Any]:
        """Lista incidentes de PON abertos/recentes detectados nas OLTs pelo Ravicor."""
        return self._call("olt", "incidents")

    def olts_down(self) -> dict[str, Any]:
        """Lista OLTs sem coleta ou inacessíveis no Ravicor."""
        return self._call("olt", "olts_down")

    def onts_down(self, limit: int = 50, offset: int = 0) -> dict[str, Any]:
        """Lista ONTs atualmente desconectadas com slot, PON, serial, causa e horário."""
        lim = max(1, min(int(limit), 500))
        off = max(0, int(offset))
        return self._call("olt", "onts_down", limit=lim, offset=off)

    def olt_low_signal(
        self,
        limit: int = 50,
        offset: int = 0,
        threshold: Optional[float] = None,
        include_alert: bool = False,
    ) -> dict[str, Any]:
        """Lista ONTs com sinal óptico degradado (RX baixo), ordenadas do pior para o melhor."""
        lim = max(1, min(int(limit), 500))
        off = max(0, int(offset))
        params: dict[str, Any] = {"limit": lim, "offset": off}
        if threshold is not None:
            params["threshold"] = threshold
        if include_alert:
            params["include_alert"] = 1
        return self._call("olt", "low_signal", **params)

    def search_ont(
        self,
        *,
        ns: Optional[str] = None,
        mac: Optional[str] = None,
        slot: Optional[str | int] = None,
        pon: Optional[str | int] = None,
        name: Optional[str] = None,
    ) -> dict[str, Any]:
        """Busca ONTs por número de série (``ns``), ``mac`` ou ``slot``/``pon``."""
        if not any(v is not None and str(v).strip() for v in (ns, mac, slot)):
            raise ValueError("Informe ao menos um parâmetro: 'ns' (serial), 'mac' ou 'slot'.")
        params: dict[str, Any] = {}
        if ns and str(ns).strip():
            params["ns"] = str(ns).strip()
        if mac and str(mac).strip():
            params["mac"] = str(mac).strip()
        if slot is not None and str(slot).strip():
            params["slot"] = str(slot).strip()
        if pon is not None and str(pon).strip():
            params["pon"] = str(pon).strip()
        if name and str(name).strip():
            params["name"] = str(name).strip()
        return self._call("olt", "search_ont", **params)

    # ------------------------------------------------------------------
    # Flow & Anti-DDoS (v7.2 — somente leitura)
    # ------------------------------------------------------------------

    def flow_overview(self) -> dict[str, Any]:
        """Visão geral do coletor Flow/Anti-DDoS (Gbps IN/OUT, flows/s, anomalias e eventos ativos)."""
        res = self._call("flow", "overview")
        return res.get("data", res)

    def flow_health(self) -> dict[str, Any]:
        """Saúde interna do coletor NetFlow/sFlow (uptime, pps, drops e lag)."""
        res = self._call("flow", "health")
        return res.get("data", res)

    def flow_exporters(self) -> list[dict[str, Any]]:
        """Lista roteadores/CGNATs exportadores de fluxo (sFlow/NetFlow/IPFIX)."""
        res = self._call("flow", "exporters")
        data = res.get("data", res)
        exps = data.get("exporters", []) if isinstance(data, dict) else []
        return exps if isinstance(exps, list) else []

    def flow_anomalies(self) -> list[dict[str, Any]]:
        """Lista anomalias de tráfego detectadas pelo baseline do Flow."""
        res = self._call("flow", "anomalies")
        data = res.get("data", res)
        anoms = data.get("anomalies", []) if isinstance(data, dict) else []
        return anoms if isinstance(anoms, list) else []

    def flow_events(self) -> list[dict[str, Any]]:
        """Lista eventos de ataque/DDoS detectados pelo Flow."""
        res = self._call("flow", "events")
        data = res.get("data", res)
        evs = data.get("events", []) if isinstance(data, dict) else []
        return evs if isinstance(evs, list) else []

    def flow_mitigations(self) -> list[dict[str, Any]]:
        """Lista mitigações Anti-DDoS (FlowSpec/RTBH) ativas."""
        res = self._call("flow", "mitigations")
        data = res.get("data", res)
        mits = data.get("mitigations", []) if isinstance(data, dict) else []
        return mits if isinstance(mits, list) else []

    def flow_top(self) -> dict[str, Any]:
        """Ranking de top conteúdo/ASNs, protocolos e tráfego no Flow."""
        res = self._call("flow", "top")
        data = res.get("data", res)
        top = data.get("top", data) if isinstance(data, dict) else {}
        return top if isinstance(top, dict) else {}

    def flow_live(self) -> dict[str, Any]:
        """Retrato ao vivo de tráfego por exporter e por interface."""
        res = self._call("flow", "live")
        data = res.get("data", res)
        return data if isinstance(data, dict) else {}

    def flow_bgp(self) -> dict[str, Any]:
        """Status dos peers BGP e contagem de prefixos recebidos no módulo Flow."""
        res = self._call("flow", "bgp")
        data = res.get("data", res)
        return data if isinstance(data, dict) else {}

    def flow_prefixes(self) -> list[dict[str, Any]]:
        """Lista prefixos monitorados pelo módulo Flow/Anti-DDoS."""
        res = self._call("flow", "prefixes")
        data = res.get("data", res)
        prefs = data.get("prefixes", []) if isinstance(data, dict) else []
        return prefs if isinstance(prefs, list) else []

    # ------------------------------------------------------------------
    # Busca unificada
    # ------------------------------------------------------------------

    def search_devices(self, termo: str, limite: int = 30) -> list[dict[str, Any]]:
        """Busca unificada por nome ou IP entre concentradoras, OLTs e dispositivos."""
        alvo = (termo or "").strip().lower()
        encontrados: list[dict[str, Any]] = []

        def _casa(item: dict[str, Any]) -> bool:
            if not alvo:
                return True
            texto = " ".join(
                str(item.get(k, "")) for k in ("name", "nome", "ip", "host", "modelo", "fabricante", "brand")
            ).lower()
            return alvo in texto

        for c in self.list_concentradoras():
            if isinstance(c, dict) and _casa(c):
                encontrados.append({
                    "tipo": "concentradora",
                    "id": c.get("id"),
                    "nome": c.get("nome") or c.get("name"),
                    "ip": c.get("ip"),
                    "status": c.get("status_descricao") or c.get("status"),
                    "usuarios_online": c.get("usuarios_online"),
                    "total_usuarios": c.get("total_usuarios"),
                    "ultima_sincronizacao": c.get("ultima_sincronizacao"),
                })

        for olt in self.list_olts():
            if isinstance(olt, dict) and _casa(olt):
                encontrados.append({
                    "tipo": "olt",
                    "id": olt.get("id"),
                    "nome": olt.get("nome") or olt.get("name"),
                    "ip": olt.get("ip"),
                    "fabricante": olt.get("brand") or olt.get("fabricante") or olt.get("vendor"),
                    "ultima_sincronizacao": olt.get("sync_date"),
                })

        for g in self.list_device_groups():
            if not isinstance(g, dict):
                continue
            gid = g.get("id")
            gname = g.get("name") or ""
            for d in self.list_devices(group_id=gid):
                if isinstance(d, dict) and (_casa(d) or (alvo and alvo in gname.lower())):
                    encontrados.append({
                        "tipo": "dispositivo",
                        "id": d.get("id"),
                        "nome": d.get("name") or d.get("nome"),
                        "ip": d.get("ip"),
                        "grupo": gname,
                        "status": d.get("status"),
                    })
                if len(encontrados) >= limite:
                    return encontrados[:limite]
        return encontrados[:limite]
