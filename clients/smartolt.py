"""
Cliente Somente Leitura (Read-Only) para a API REST do SmartOLT.

Diretrizes de Segurança, Proteção de Cota e LGPD (baseadas em https://api.smartolt.com
e no OpenAPI oficial ``https://www.smartolt.com/openapi.json``):

1. Estritamente somente leitura:
   - Executa EXCLUSIVAMENTE ``GET`` HTTP sobre uma allowlist explícita de rotas de leitura.
   - Não possui métodos POST/PUT/PATCH/DELETE, provisionamento, ``async=1``, reboot ou resync.
   - Exclui endpoints com risco de vazamento de credenciais/PII ou cota extrema
     (``get_onu_wifi_ports``, ``get_running_config``, ``get_all_onus_gps_coordinates``,
     ``get_users``, ``get_billing_details``, ``get_onus_traffic_usage``,
     ``get_onu_router_hosts``, ``get_onu_macs`` e exportação completa sem paginação).

2. Proteção contra rate limit e sobrecarga nas OLTs (cota padrão da conta: 1.000 req/h, 15 req/s):
   - Estado compartilhado em nível de processo (thread-safe) por ``base_url``:
     * Cache em memória com TTL por categoria (30 min para ``get_olts``/zonas/placas/VLANs;
       90s para ``get_outage_pons``; 6 min para ``get_onus_statuses``; 20 min para ``get_onus_signals``;
       60–90s para leituras ao vivo de 1 ONU).
     * Coalescência single-flight: chamadas paralelas idênticas viram 1 única requisição HTTP.
     * Fallback para cache expirado (stale) em caso de HTTP 429, cota baixa ou falha transitória.
     * Limite local alinhado ao orçamento da chave exclusiva (padrão 950/1.000 req/h e 10 req/s,
       sem encostar na rajada bloqueada de >15 req/s) + margem mínima de 20 em ``X-RateLimit-Remaining``.
     * Orçamento separado de 30 req/10 min por OLT (teto local 28/10 min) compartilhado entre
       ``get_olt_cards_details``, ``get_olt_pon_ports_details`` e ``get_olt_uplink_ports_details``.
     * ``get_all_onus_details`` exige paginação (``page >= 1``, ``page_size <= 100``), evitando
       o teto restrito de 15 req/h da exportação integral do banco.
     * Respeita ``Retry-After`` em HTTP 429 sem retry automático em loop.
     * Semáforo (máx. 1 chamada simultânea) e teto horário próprio para consultas ao vivo na OLT
       (``get_onu_status``, ``get_onu_signal``, ``get_onu_full_status_info``) e ``search_by_mac``
       (que exige ``olt_id`` obrigatório e espaçamento mínimo de 12s).
     * Disjuntor (cooldown de 60s) em HTTP 401 ou >= 3 erros consecutivos (5xx/timeout/rede).
       HTTP 403 com ``error_code="forbidden"`` (OLT com assinatura vencida) NÃO dispara o disjuntor global.
     * Nunca usa ``get_olts`` como heartbeat.

3. Sanitização LGPD / segredos:
   - Allowlist + denylist removem ``password``, ``address``, ``contact``, ``latitude``, ``longitude``,
     ``wifi_ports``, ``voip_ports``, ``telnet_port``, ``snmp_port``, tokens e chaves.
   - Campos de texto livre (``name``, ``full_status_info``, ``error``) passam por mascaramento de
     CPF/CNPJ, e-mail, telefone e linhas com ``password``/``secret``.
"""
from __future__ import annotations

import os
import re
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import quote, urlsplit

import requests
from dotenv import load_dotenv

from clients.ixc import _mascarar_texto_livre

RAIZ = Path(__file__).resolve().parent.parent
load_dotenv(RAIZ / ".env")

_MAX_CACHE_ENTRIES = 256
_DEFAULT_MAX_CALLS_PER_HOUR = 950
_DEFAULT_MAX_CALLS_PER_SEC = 10
_DEFAULT_MIN_REMAINING_BUDGET = 20
_OLT_HEAVY_MAX_PER_10MIN = 28  # Oficial: 30 chamadas / 10 min por OLT (cards + pon_ports + uplink_ports)
_OLT_HEAVY_WINDOW_S = 600.0
_MAX_LIVE_TEXT_CHARS = 6_000
_CONSECUTIVE_ERROR_THRESHOLD = 3
_ERROR_COOLDOWN_S = 60.0
_AUTH_COOLDOWN_S = 60.0

# Allowlist estrita de caminhos GET permitidos (sem query string)
_ENDPOINTS_PERMITIDOS: tuple[re.Pattern[str], ...] = (
    re.compile(r"^/api/system/get_olts$"),
    re.compile(r"^/api/system/get_zones$"),
    re.compile(r"^/api/system/get_odbs/[^/]+$"),
    re.compile(r"^/api/system/get_olt_cards_details/[^/]+$"),
    re.compile(r"^/api/system/get_olt_pon_ports_details/[^/]+$"),
    re.compile(r"^/api/system/get_olt_uplink_ports_details/[^/]+$"),
    re.compile(r"^/api/system/get_outage_pons(?:/[^/]+)?$"),
    re.compile(r"^/api/olt/get_olts_uptime_and_env_temperature$"),
    re.compile(r"^/api/olt/get_olt_uptime_and_env_temperature/[^/]+$"),
    re.compile(r"^/api/olt/get_vlans/[^/]+$"),
    re.compile(r"^/api/onu/get_all_onus_details$"),
    re.compile(r"^/api/onu/get_onus_details_by_sn/[^/]+$"),
    re.compile(r"^/api/onu/get_onu_details/[^/]+$"),
    re.compile(r"^/api/onu/get_onu_speed_profiles/[^/]+$"),
    re.compile(r"^/api/onu/get_onu_status_history/[^/]+$"),
    re.compile(r"^/api/onu/get_onus_statuses$"),
    re.compile(r"^/api/onu/get_onus_signals$"),
    re.compile(r"^/api/onu/unconfigured_onus$"),
    re.compile(r"^/api/onu/unconfigured_onus_for_olt/[^/]+$"),
    # Endpoints ao vivo (1 ONU por vez, protegidos por semáforo + cache + teto horário próprio)
    re.compile(r"^/api/onu/get_onu_status/[^/]+$"),
    re.compile(r"^/api/onu/get_onu_signal/[^/]+$"),
    re.compile(r"^/api/onu/get_onu_full_status_info/[^/]+$"),
    re.compile(r"^/api/onu/search_by_mac$"),
)

# Política por categoria de endpoint: TTL, janela stale, teto horário próprio, espaçamento, modo live e balde OLT pesado
@dataclass(frozen=True)
class _PoliticaEndpoint:
    ttl_s: float
    stale_s: float = 1800.0
    max_por_hora: int | None = None
    espacamento_min_s: float = 0.0
    ao_vivo: bool = False
    pesado_por_olt: bool = False


_POLITICAS: dict[str, _PoliticaEndpoint] = {
    "get_olts": _PoliticaEndpoint(ttl_s=1800.0, stale_s=7200.0),
    "get_zones": _PoliticaEndpoint(ttl_s=1800.0, stale_s=7200.0),
    "get_odbs": _PoliticaEndpoint(ttl_s=1800.0, stale_s=7200.0),
    "get_vlans": _PoliticaEndpoint(ttl_s=1800.0, stale_s=7200.0),
    # Orçamento separado oficial: 30 req / 10 min por OLT (compartilhado entre os 3 endpoints)
    "get_olt_cards": _PoliticaEndpoint(ttl_s=1800.0, stale_s=7200.0, pesado_por_olt=True),
    "get_olt_pon_ports": _PoliticaEndpoint(ttl_s=180.0, stale_s=1800.0, pesado_por_olt=True),
    "get_olt_uplink_ports": _PoliticaEndpoint(ttl_s=180.0, stale_s=1800.0, pesado_por_olt=True),
    "get_outage_pons": _PoliticaEndpoint(ttl_s=90.0, stale_s=900.0),
    # Limites oficiais distintos na tabela da API: 70/h cada (folga de 2)
    "get_olts_uptime": _PoliticaEndpoint(ttl_s=180.0, stale_s=1800.0, max_por_hora=68),
    "get_olt_uptime": _PoliticaEndpoint(ttl_s=180.0, stale_s=1800.0, max_por_hora=68),
    "unconfigured_onus": _PoliticaEndpoint(ttl_s=120.0, stale_s=1200.0),
    "get_onus_statuses": _PoliticaEndpoint(ttl_s=360.0, stale_s=1800.0),
    "get_onus_signals": _PoliticaEndpoint(ttl_s=1200.0, stale_s=3600.0),
    "get_all_onus_details": _PoliticaEndpoint(ttl_s=180.0, stale_s=1800.0),
    "get_onu_details": _PoliticaEndpoint(ttl_s=180.0, stale_s=1800.0),
    "get_onu_by_sn": _PoliticaEndpoint(ttl_s=180.0, stale_s=1800.0, max_por_hora=300),
    "get_onu_speed": _PoliticaEndpoint(ttl_s=300.0, stale_s=1800.0),
    "get_onu_status_history": _PoliticaEndpoint(ttl_s=300.0, stale_s=1800.0),
    # Consultas ao vivo diretamente na OLT (1 por vez via semáforo + limites oficiais com folga)
    "live_onu_status": _PoliticaEndpoint(ttl_s=60.0, stale_s=300.0, max_por_hora=480, ao_vivo=True),
    "live_onu_signal": _PoliticaEndpoint(ttl_s=60.0, stale_s=300.0, max_por_hora=480, ao_vivo=True),
    "live_onu_full_status": _PoliticaEndpoint(ttl_s=90.0, stale_s=300.0, max_por_hora=280, ao_vivo=True),
    # search_by_mac é por CONTA SmartOLT: 1 a cada 10s / 100/h com olt_id (mantemos 11s e 80/h)
    "search_by_mac": _PoliticaEndpoint(
        ttl_s=120.0, stale_s=600.0, max_por_hora=80, espacamento_min_s=11.0, ao_vivo=True
    ),
}

_CAMPOS_OLT_PERMITIDOS = frozenset({
    "id", "name", "olt_hardware_version", "ip", "subscription_expired",
    "olt_id", "olt_name", "uptime", "env_temp", "color_class",
    "voltage", "voltage_read_at", "power_state",
})

_CAMPOS_CARD_PERMITIDOS = frozenset({
    "slot", "type", "real_type", "ports", "software_version",
    "status", "role", "info_updated",
})

_CAMPOS_PON_PORT_PERMITIDOS = frozenset({
    "board", "pon_port", "pon_type", "admin_status", "operational_status",
    "description", "min_range", "max_range", "tx_power",
    "onus_count", "online_onus_count", "average_signal",
})

_CAMPOS_UPLINK_PERMITIDOS = frozenset({
    "name", "mode", "vlan_tag", "negotiation_auto", "status", "mtu",
    "type", "wavelength", "description", "temperature", "pvid", "admin_status",
})

_CAMPOS_ONU_PERMITIDOS = frozenset({
    "unique_external_id", "sn", "olt_id", "olt_name", "pon_type", "gpon_channel",
    "board", "port", "onu", "onu_type_id", "onu_type_name",
    "zone_id", "zone_name", "name", "odb_id", "odb_name", "odb_port", "seal_number",
    "mode", "wan_mode", "ip_address", "mgmt_ip_address", "mgmt_ip_mode",
    "mgmt_ip_vlan", "username", "administrative_status", "status",
    "last_status_change", "authorization_date", "signal", "signal_1310", "signal_1490",
    "tr069", "tr069_profile", "catv", "iptv", "iptv_vlan",
    "is_failed_resync_config", "is_synced_after_import",
    "applied_configuration_preset", "custom_template_name",
    "service_ports", "ethernet_ports",
})

_CAMPOS_UNCONF_PERMITIDOS = frozenset({
    "pon_type", "board", "port", "pon_description", "onu", "sn",
    "onu_type_name", "onu_type_id", "olt_id", "is_disabled",
    "old_location", "new_location", "external_id",
})

_CAMPOS_SERVICE_PORT_PERMITIDOS = frozenset({
    "service_port", "vlan", "cvlan", "svlan", "tag_transform_mode",
    "upload_speed", "download_speed", "user_vlan",
})

_CAMPOS_ETH_PORT_PERMITIDOS = frozenset({
    "port", "admin_status", "mode", "dhcp_mode", "vlan", "speed", "status",
})

_CHAVE_SENSIVEL_RE = re.compile(
    r"(password|passwd|senha|secret|token|key|hash|address|contact|phone|fone|"
    r"celular|whatsapp|email|e_mail|cpf|cnpj|rg|latitude|longitude|gps|wifi_ports|"
    r"voip_ports|telnet_port|snmp_port)",
    re.IGNORECASE,
)

_LINHA_SEGREDO_CLI_RE = re.compile(
    r"(?im)^.*(?:password|passwd|cipher|secret|pre-shared|community|wpa-psk).*$",
)

_SUBDOMINIO_RE = re.compile(r"^[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$")
_MAC_RE = re.compile(r"^[0-9A-Fa-f]{12}$")
_DATA_ISO_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")

_STATUS_ONU_VALIDOS = frozenset({"online", "pwrfail", "los", "offline"})
_SIGNAL_ONU_VALIDOS = frozenset({"very_good", "warning", "critical"})
_ADMIN_STATUS_VALIDOS = frozenset({"enabled", "disabled"})


class SmartOLTErro(RuntimeError):
    """Erro operacional ou de configuração no cliente SmartOLT (sem expor segredos)."""

    def __init__(
        self,
        mensagem: str,
        *,
        status_code: int | None = None,
        error_code: str | None = None,
        retry_after_s: float | None = None,
    ):
        super().__init__(mensagem)
        self.status_code = status_code
        self.error_code = error_code
        self.retry_after_s = retry_after_s


class SmartOLTRateLimitErro(SmartOLTErro):
    """Chamada bloqueada para proteger a cota/OLTs (HTTP 429 ou teto local)."""


@dataclass
class _EntradaCache:
    stored_mono: float
    expires_mono: float
    stale_until_mono: float
    payload: dict[str, Any]
    fetched_at: str


class _SmartOLTGuard:
    """Controle compartilhado (thread-safe) de cache, single-flight, rate limit e disjuntor."""

    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.live_semaphore = threading.Semaphore(1)
        self.cache: OrderedDict[str, _EntradaCache] = OrderedDict()
        self.inflight: dict[str, threading.Event] = {}
        self.call_timestamps: deque[float] = deque()
        self.sec_timestamps: deque[float] = deque()
        self.endpoint_timestamps: dict[str, deque[float]] = {}
        self.olt_heavy_timestamps: dict[str, deque[float]] = {}
        self.endpoint_last_call: dict[str, float] = {}
        self.global_cooldown_until: float = 0.0
        self.global_cooldown_motivo: str = ""
        self.endpoint_cooldown: dict[str, tuple[float, str]] = {}
        self.consecutive_errors: int = 0
        self.x_ratelimit_limit: int | None = None
        self.x_ratelimit_remaining: int | None = None
        self.x_ratelimit_reset_until: float | None = None
        self.cache_hits: int = 0
        self.stale_hits: int = 0
        self.total_calls: int = 0
        self.total_errors: int = 0
        self.ultimo_sucesso_em: str | None = None
        self.ultimo_erro: str | None = None
        self.ultima_latencia_ms: int | None = None

    def _podar_janelas(self, agora: float) -> None:
        while self.call_timestamps and (agora - self.call_timestamps[0]) >= 3600.0:
            self.call_timestamps.popleft()
        while self.sec_timestamps and (agora - self.sec_timestamps[0]) >= 1.0:
            self.sec_timestamps.popleft()
        for dq in self.endpoint_timestamps.values():
            while dq and (agora - dq[0]) >= 3600.0:
                dq.popleft()
        for dq in self.olt_heavy_timestamps.values():
            while dq and (agora - dq[0]) >= _OLT_HEAVY_WINDOW_S:
                dq.popleft()
        if self.x_ratelimit_reset_until is not None and agora >= self.x_ratelimit_reset_until:
            self.x_ratelimit_remaining = None
            self.x_ratelimit_reset_until = None

    def snapshot(self, limite_local_hora: int, min_remaining: int) -> dict[str, Any]:
        agora = time.monotonic()
        with self.lock:
            self._podar_janelas(agora)
            cd_global = max(0, round(self.global_cooldown_until - agora))
            reset_s = (
                max(0, round(self.x_ratelimit_reset_until - agora))
                if self.x_ratelimit_reset_until is not None
                else None
            )
            return {
                "chamadas_ultima_hora": len(self.call_timestamps),
                "limite_local_hora": limite_local_hora,
                "margem_minima_servidor": min_remaining,
                "total_chamadas_http": self.total_calls,
                "chamadas_economizadas_cache": self.cache_hits,
                "respostas_cache_stale": self.stale_hits,
                "total_erros": self.total_errors,
                "erros_consecutivos": self.consecutive_errors,
                "itens_cache": len(self.cache),
                "x_ratelimit_limit": self.x_ratelimit_limit,
                "x_ratelimit_remaining": self.x_ratelimit_remaining,
                "x_ratelimit_reset_s": reset_s,
                "cooldown_ativo_s": cd_global,
                "cooldown_motivo": self.global_cooldown_motivo if cd_global > 0 else None,
                "ultimo_sucesso_em": self.ultimo_sucesso_em,
                "ultima_latencia_ms": self.ultima_latencia_ms,
                "ultimo_erro": self.ultimo_erro,
                "olt_heavy_limite_10min": _OLT_HEAVY_MAX_PER_10MIN,
                "olt_heavy_uso_10min": {
                    oid: len(dq) for oid, dq in self.olt_heavy_timestamps.items() if dq
                },
            }


_GUARDS_LOCK = threading.Lock()
_GUARDS: dict[str, _SmartOLTGuard] = {}


def _obter_guard(base_url: str) -> _SmartOLTGuard:
    with _GUARDS_LOCK:
        guard = _GUARDS.get(base_url)
        if guard is None:
            guard = _SmartOLTGuard()
            _GUARDS[base_url] = guard
        return guard


def limpar_estado_smartolt() -> None:
    """Limpa caches, contadores de rate limit e cooldowns do SmartOLT (útil em testes)."""
    with _GUARDS_LOCK:
        _GUARDS.clear()


def _resolver_base_url_env() -> str:
    bruta = os.getenv("SMARTOLT_BASE_URL", "").strip()
    if bruta:
        return bruta
    sub = os.getenv("SMARTOLT_SUBDOMAIN", "").strip()
    if sub:
        return sub
    return ""


def _resolver_token_env() -> str:
    return (
        os.getenv("SMARTOLT_API_KEY", "").strip()
        or os.getenv("SMARTOLT_TOKEN", "").strip()
    )


def _normalizar_base_url(url_ou_sub: str) -> str:
    bruto = (url_ou_sub or "").strip().rstrip("/")
    if not bruto:
        raise SmartOLTErro("SMARTOLT_BASE_URL (ou SMARTOLT_SUBDOMAIN) ausente no .env.")

    # Aceita subdomínio puro (ex.: "minhaempresa")
    if "://" not in bruto and "/" not in bruto and "." not in bruto:
        if not _SUBDOMINIO_RE.fullmatch(bruto):
            raise SmartOLTErro("SMARTOLT_SUBDOMAIN contém caracteres inválidos.")
        return f"https://{bruto.lower()}.smartolt.com"

    if "://" not in bruto:
        bruto = f"https://{bruto}"

    partes = urlsplit(bruto)
    if (
        partes.scheme not in {"https", "http"}
        or not partes.hostname
        or partes.username
        or partes.password
        or partes.query
        or partes.fragment
    ):
        raise SmartOLTErro("SMARTOLT_BASE_URL deve ser uma URL HTTPS válida, sem credenciais ou query.")

    caminho = re.sub(r"/api(?:/.*)?$", "", partes.path or "", flags=re.IGNORECASE).rstrip("/")
    host_port = partes.hostname.lower()
    if partes.port:
        host_port = f"{host_port}:{partes.port}"
    return f"{partes.scheme}://{host_port}{caminho}"


def smartolt_configurado() -> bool:
    """Retorna True se URL/subdomínio e chave da API SmartOLT estiverem preenchidos no .env."""
    base = _resolver_base_url_env()
    token = _resolver_token_env()
    if not base or not token:
        return False
    try:
        _normalizar_base_url(base)
        return True
    except SmartOLTErro:
        return False


def _int_env(nome: str, padrao: int, minimo: int, maximo: int) -> int:
    bruto = os.getenv(nome, "").strip()
    if not bruto:
        return padrao
    try:
        return max(minimo, min(int(bruto), maximo))
    except ValueError:
        return padrao


def obter_telemetria_smartolt(base_url: str | None = None) -> dict[str, Any]:
    """Retorna telemetria local de cota e cache sem fazer nenhuma requisição HTTP."""
    lim_h = _int_env("SMARTOLT_MAX_CALLS_PER_HOUR", _DEFAULT_MAX_CALLS_PER_HOUR, 10, 1000)
    min_rem = _int_env("SMARTOLT_MIN_REMAINING_BUDGET", _DEFAULT_MIN_REMAINING_BUDGET, 0, 500)
    bruta = base_url if base_url is not None else _resolver_base_url_env()
    if not bruta:
        return {
            "configurado": False,
            "chamadas_ultima_hora": 0,
            "limite_local_hora": lim_h,
            "margem_minima_servidor": min_rem,
        }
    try:
        norm = _normalizar_base_url(bruta)
    except SmartOLTErro:
        return {"configurado": False, "erro_config": "URL/subdomínio SmartOLT inválido."}
    host = urlsplit(norm).hostname or ""
    snap = _obter_guard(norm).snapshot(lim_h, min_rem)
    snap["configurado"] = bool(_resolver_token_env())
    snap["host"] = host
    return snap


def _agora_iso_utc() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _validar_segmento(valor: str | int, nome: str) -> str:
    texto = str(valor if valor is not None else "").strip()
    if not texto or len(texto) > 120 or "\n" in texto or "\r" in texto:
        raise SmartOLTErro(f"Parâmetro '{nome}' inválido.")
    return quote(texto, safe="")


def _validar_caminho_permitido(caminho: str) -> None:
    for padrao in _ENDPOINTS_PERMITIDOS:
        if padrao.fullmatch(caminho):
            return
    raise SmartOLTErro(f"Endpoint não autorizado (allowlist somente leitura): {caminho!r}")


def _filtrar_dict(bruto: dict[str, Any], allowlist: frozenset[str]) -> dict[str, Any]:
    if not isinstance(bruto, dict):
        return {}
    limpo: dict[str, Any] = {}
    for k, v in bruto.items():
        ks = str(k).strip()
        if ks not in allowlist or _CHAVE_SENSIVEL_RE.search(ks):
            continue
        if v is None:
            limpo[ks] = None
        elif ks in {"name", "description", "pon_description"} and isinstance(v, str):
            limpo[ks] = _mascarar_texto_livre(v, limite=140)
        elif isinstance(v, str):
            limpo[ks] = v.strip()[:200]
        elif isinstance(v, (bool, int, float)):
            limpo[ks] = v
        elif ks == "service_ports" and isinstance(v, list):
            limpo[ks] = [
                _filtrar_dict(sp, _CAMPOS_SERVICE_PORT_PERMITIDOS)
                for sp in v[:16]
                if isinstance(sp, dict)
            ]
        elif ks == "ethernet_ports" and isinstance(v, list):
            limpo[ks] = [
                _filtrar_dict(ep, _CAMPOS_ETH_PORT_PERMITIDOS)
                for ep in v[:16]
                if isinstance(ep, dict)
            ]
    return limpo


def _sanitizar_expired_olts(bruto: Any) -> list[dict[str, Any]]:
    if not isinstance(bruto, list):
        return []
    saida: list[dict[str, Any]] = []
    for item in bruto[:50]:
        if isinstance(item, dict):
            saida.append({
                "olt_id": item.get("olt_id"),
                "olt_name": str(item.get("olt_name") or "").strip()[:120],
            })
    return saida


def _sanitizar_cli_status(texto: str) -> str:
    linhas_limpas: list[str] = []
    total = 0
    for linha in str(texto or "").splitlines():
        if _LINHA_SEGREDO_CLI_RE.match(linha):
            segura = "[LINHA_SENSIVEL_OMITIDA]"
        else:
            segura = _mascarar_texto_livre(linha, limite=400)
        linhas_limpas.append(segura)
        total += len(segura) + 1
        if total >= _MAX_LIVE_TEXT_CHARS:
            break
    return "\n".join(linhas_limpas)[:_MAX_LIVE_TEXT_CHARS]


def _extrair_int_header(headers: Any, nome: str) -> int | None:
    if not headers:
        return None
    val = headers.get(nome)
    if val is None:
        return None
    try:
        return int(float(str(val).strip()))
    except (TypeError, ValueError):
        return None


def _extrair_float(val: Any) -> float | None:
    if val is None:
        return None
    try:
        return float(str(val).strip())
    except (TypeError, ValueError):
        return None


class SmartOLTClient:
    """Cliente REST estritamente somente leitura para a API do SmartOLT."""

    def __init__(
        self,
        base_url: str | None = None,
        api_key: str | None = None,
        timeout: float | None = None,
        max_calls_per_hour: int | None = None,
        max_calls_per_sec: int | None = None,
        min_remaining_budget: int | None = None,
    ):
        self.base_url = _normalizar_base_url(
            base_url if base_url is not None else _resolver_base_url_env()
        )
        self._token = (api_key if api_key is not None else _resolver_token_env()).strip()
        if not self._token:
            raise SmartOLTErro("SMARTOLT_API_KEY ausente no .env.")
        if any(c.isspace() for c in self._token):
            raise SmartOLTErro("SMARTOLT_API_KEY contém espaços ou quebras de linha inválidos.")

        try:
            self.timeout = float(
                timeout if timeout is not None else os.getenv("SMARTOLT_TIMEOUT_S", "20")
            )
        except (TypeError, ValueError) as exc:
            raise SmartOLTErro("SMARTOLT_TIMEOUT_S deve ser um número positivo.") from exc
        if not 3 <= self.timeout <= 120:
            raise SmartOLTErro("SMARTOLT_TIMEOUT_S deve estar entre 3 e 120 segundos.")

        self.max_calls_per_hour = (
            max(1, int(max_calls_per_hour))
            if max_calls_per_hour is not None
            else _int_env("SMARTOLT_MAX_CALLS_PER_HOUR", _DEFAULT_MAX_CALLS_PER_HOUR, 10, 1000)
        )
        self.max_calls_per_sec = (
            max(1, int(max_calls_per_sec))
            if max_calls_per_sec is not None
            else _int_env("SMARTOLT_MAX_CALLS_PER_SEC", _DEFAULT_MAX_CALLS_PER_SEC, 1, 14)
        )
        self.min_remaining_budget = (
            max(0, int(min_remaining_budget))
            if min_remaining_budget is not None
            else _int_env("SMARTOLT_MIN_REMAINING_BUDGET", _DEFAULT_MIN_REMAINING_BUDGET, 0, 500)
        )

        self._guard = _obter_guard(self.base_url)
        self._session = requests.Session()
        self._session.headers.update({
            "X-Token": self._token,
            "Accept": "application/json",
            "User-Agent": "AI-NOC/1.1 (read-only)",
        })
        self._tls = threading.local()

    def close(self) -> None:
        self._session.close()

    def __enter__(self) -> SmartOLTClient:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def __repr__(self) -> str:
        return f"SmartOLTClient(base_url={self.base_url!r}, timeout={self.timeout:g})"

    @property
    def host(self) -> str:
        return urlsplit(self.base_url).hostname or ""

    @property
    def ultima_meta(self) -> dict[str, Any]:
        meta = getattr(self._tls, "ultima_meta", None)
        return dict(meta) if isinstance(meta, dict) else {}

    def _definir_meta(self, **kwargs: Any) -> None:
        self._tls.ultima_meta = kwargs

    def telemetria(self) -> dict[str, Any]:
        snap = self._guard.snapshot(self.max_calls_per_hour, self.min_remaining_budget)
        snap["configurado"] = True
        snap["host"] = self.host
        return snap

    def _chave_cache(self, caminho: str, params: dict[str, Any] | None) -> str:
        if not params:
            return caminho
        pares = "&".join(f"{k}={params[k]}" for k in sorted(params) if params[k] is not None)
        return f"{caminho}?{pares}" if pares else caminho

    def _atualizar_headers_cota(self, headers: Any, agora: float) -> None:
        lim = _extrair_int_header(headers, "X-RateLimit-Limit")
        rem = _extrair_int_header(headers, "X-RateLimit-Remaining")
        rst = _extrair_int_header(headers, "X-RateLimit-Reset")
        if lim is not None:
            self._guard.x_ratelimit_limit = lim
        if rem is not None:
            self._guard.x_ratelimit_remaining = rem
        if rst is not None and rst >= 0:
            self._guard.x_ratelimit_reset_until = agora + rst

    def _buscar_stale(self, chave: str, agora: float, motivo: str) -> dict[str, Any] | None:
        with self._guard.lock:
            ent = self._guard.cache.get(chave)
            if ent is not None and agora <= ent.stale_until_mono:
                self._guard.stale_hits += 1
                self._guard.cache.move_to_end(chave)
                idade = max(0, round(agora - ent.stored_mono))
                self._definir_meta(
                    from_cache=True,
                    stale=True,
                    cache_age_s=idade,
                    fetched_at=ent.fetched_at,
                    aviso=f"Exibindo cache recente ({idade}s) porque a API não pôde ser consultada: {motivo}",
                )
                return ent.payload
        return None

    def _verificar_e_reservar_cota(
        self,
        categoria: str,
        politica: _PoliticaEndpoint,
        olt_scope: str | None = None,
    ) -> None:
        """Verifica cooldowns e tetos locais; só registra timestamps após TODAS as checagens passarem."""
        agora = time.monotonic()
        with self._guard.lock:
            g = self._guard
            g._podar_janelas(agora)

            if agora < g.global_cooldown_until:
                espera = max(1, round(g.global_cooldown_until - agora))
                raise SmartOLTRateLimitErro(
                    f"SmartOLT em pausa de proteção por mais {espera}s ({g.global_cooldown_motivo}).",
                    status_code=429,
                    error_code="local_cooldown",
                    retry_after_s=float(espera),
                )

            cd_ep = g.endpoint_cooldown.get(categoria)
            if cd_ep and agora < cd_ep[0]:
                espera = max(1, round(cd_ep[0] - agora))
                raise SmartOLTRateLimitErro(
                    f"Endpoint '{categoria}' em pausa de proteção por mais {espera}s ({cd_ep[1]}).",
                    status_code=429,
                    error_code="endpoint_cooldown",
                    retry_after_s=float(espera),
                )

            chave_olt_heavy = f"olt_heavy:{olt_scope}" if (politica.pesado_por_olt and olt_scope) else None
            if chave_olt_heavy:
                cd_olt = g.endpoint_cooldown.get(chave_olt_heavy)
                if cd_olt and agora < cd_olt[0]:
                    espera = max(1, round(cd_olt[0] - agora))
                    raise SmartOLTRateLimitErro(
                        f"Detalhes pesados da OLT {olt_scope} em pausa por mais {espera}s ({cd_olt[1]}).",
                        status_code=429,
                        error_code="olt_heavy_cooldown",
                        retry_after_s=float(espera),
                    )
                dq_olt = g.olt_heavy_timestamps.get(str(olt_scope))
                if dq_olt and len(dq_olt) >= _OLT_HEAVY_MAX_PER_10MIN:
                    espera = max(1, round(_OLT_HEAVY_WINDOW_S - (agora - dq_olt[0])))
                    raise SmartOLTRateLimitErro(
                        f"Limite de {_OLT_HEAVY_MAX_PER_10MIN}/10min atingido para detalhes pesados "
                        f"(cards/PON/uplink) na OLT {olt_scope}. Aguarde ~{espera}s.",
                        status_code=429,
                        error_code="olt_heavy_10min_limit",
                        retry_after_s=float(espera),
                    )

            if (
                g.x_ratelimit_remaining is not None
                and g.x_ratelimit_remaining <= self.min_remaining_budget
            ):
                espera = (
                    max(1, round(g.x_ratelimit_reset_until - agora))
                    if g.x_ratelimit_reset_until is not None
                    else 60
                )
                raise SmartOLTRateLimitErro(
                    f"Cota restante do SmartOLT ({g.x_ratelimit_remaining}) atingiu a reserva de segurança "
                    f"({self.min_remaining_budget}). Aguarde ~{espera}s pelo reset.",
                    status_code=429,
                    error_code="budget_reserve",
                    retry_after_s=float(espera),
                )

            if len(g.call_timestamps) >= self.max_calls_per_hour:
                espera = max(1, round(3600.0 - (agora - g.call_timestamps[0])))
                raise SmartOLTRateLimitErro(
                    f"Teto local de {self.max_calls_per_hour} req/hora atingido no SmartOLT. "
                    f"Aguarde ~{espera}s.",
                    status_code=429,
                    error_code="local_hourly_limit",
                    retry_after_s=float(espera),
                )

            if len(g.sec_timestamps) >= self.max_calls_per_sec:
                raise SmartOLTRateLimitErro(
                    f"Teto local de {self.max_calls_per_sec} req/s atingido no SmartOLT. Aguarde 1s.",
                    status_code=429,
                    error_code="local_second_limit",
                    retry_after_s=1.0,
                )

            if politica.espacamento_min_s > 0:
                ultimo = g.endpoint_last_call.get(categoria, 0.0)
                if ultimo and (agora - ultimo) < politica.espacamento_min_s:
                    espera = max(1, round(politica.espacamento_min_s - (agora - ultimo)))
                    raise SmartOLTRateLimitErro(
                        f"Aguarde {espera}s antes de repetir a consulta '{categoria}' no SmartOLT.",
                        status_code=429,
                        error_code="endpoint_spacing",
                        retry_after_s=float(espera),
                    )

            dq_ep: deque[float] | None = None
            if politica.max_por_hora is not None:
                dq_ep = g.endpoint_timestamps.setdefault(categoria, deque())
                if len(dq_ep) >= politica.max_por_hora:
                    espera = max(1, round(3600.0 - (agora - dq_ep[0])))
                    raise SmartOLTRateLimitErro(
                        f"Limite local de {politica.max_por_hora}/hora atingido para '{categoria}'. "
                        f"Aguarde ~{espera}s.",
                        status_code=429,
                        error_code="endpoint_hourly_limit",
                        retry_after_s=float(espera),
                    )

            # Todas as validações passaram: registra a reserva atomicamente
            if dq_ep is not None:
                dq_ep.append(agora)
            if chave_olt_heavy and olt_scope:
                g.olt_heavy_timestamps.setdefault(str(olt_scope), deque()).append(agora)
            g.call_timestamps.append(agora)
            g.sec_timestamps.append(agora)
            g.endpoint_last_call[categoria] = agora
            g.total_calls += 1

    def _get_json(
        self,
        caminho: str,
        categoria: str,
        *,
        params: dict[str, Any] | None = None,
        permitir_stale: bool = True,
        timeout_override: float | None = None,
        olt_scope: str | None = None,
    ) -> dict[str, Any]:
        """Executa GET somente leitura com cache TTL, single-flight, rate limit e stale fallback."""
        _validar_caminho_permitido(caminho)
        politica = _POLITICAS[categoria]
        params_limpos = {k: v for k, v in (params or {}).items() if v is not None and str(v) != ""}
        chave = self._chave_cache(caminho, params_limpos)

        # 1. Cache fresco ou single-flight (espera requisição paralela idêntica)
        evento_proprio: threading.Event | None = None
        while True:
            agora = time.monotonic()
            evento_espera: threading.Event | None = None
            with self._guard.lock:
                ent = self._guard.cache.get(chave)
                if ent is not None and agora < ent.expires_mono:
                    self._guard.cache_hits += 1
                    self._guard.cache.move_to_end(chave)
                    idade = max(0, round(agora - ent.stored_mono))
                    self._definir_meta(
                        from_cache=True,
                        stale=False,
                        cache_age_s=idade,
                        ttl_s=int(politica.ttl_s),
                        fetched_at=ent.fetched_at,
                    )
                    return ent.payload
                evento_espera = self._guard.inflight.get(chave)
                if evento_espera is None:
                    evento_proprio = threading.Event()
                    self._guard.inflight[chave] = evento_proprio
                    break
            evento_espera.wait(timeout=max(5.0, self.timeout))

        try:
            # 2. Verifica cota/cooldown local (e devolve stale se bloqueado)
            try:
                self._verificar_e_reservar_cota(categoria, politica, olt_scope=olt_scope)
            except SmartOLTRateLimitErro as exc:
                if permitir_stale:
                    stale = self._buscar_stale(chave, time.monotonic(), str(exc))
                    if stale is not None:
                        return stale
                raise

            # 3. Chamada HTTP GET (com semáforo de 1 em voo para consultas ao vivo na OLT)
            url = f"{self.base_url}{caminho}"
            t_req = timeout_override if timeout_override is not None else self.timeout
            t0 = time.monotonic()

            if politica.ao_vivo:
                with self._guard.live_semaphore:
                    resp = self._executar_http_get(url, params_limpos, t_req, caminho)
            else:
                resp = self._executar_http_get(url, params_limpos, t_req, caminho)

            agora_fim = time.monotonic()
            lat_ms = round((agora_fim - t0) * 1000)

            if 300 <= resp.status_code < 400:
                raise SmartOLTErro(
                    f"SmartOLT retornou redirecionamento HTTP {resp.status_code} "
                    "(bloqueado por segurança para proteger X-Token; verifique SMARTOLT_BASE_URL).",
                    status_code=resp.status_code,
                    error_code="redirect_blocked",
                )

            try:
                corpo = resp.json()
            except ValueError:
                corpo = None

            with self._guard.lock:
                self._atualizar_headers_cota(getattr(resp, "headers", None), agora_fim)

            if resp.status_code == 429:
                retry_hdr = _extrair_float(getattr(resp, "headers", {}).get("Retry-After"))
                retry_body = _extrair_float(corpo.get("retry_after")) if isinstance(corpo, dict) else None
                espera = max(5.0, min(retry_hdr or retry_body or 60.0, 3600.0))
                vtype = str(corpo.get("violation_type") or "") if isinstance(corpo, dict) else ""
                ecode = str(corpo.get("error_code") or corpo.get("response_code") or "rate_limit_exceeded") if isinstance(corpo, dict) else "rate_limit_exceeded"
                msg_raw = (
                    (corpo.get("error") or corpo.get("response") or "Limite de requisições excedido")
                    if isinstance(corpo, dict)
                    else "Limite de requisições excedido"
                )
                msg = _mascarar_texto_livre(str(msg_raw), limite=200)
                with self._guard.lock:
                    self._guard.total_errors += 1
                    self._guard.ultimo_erro = f"HTTP 429 ({ecode}): {msg}"
                    if politica.pesado_por_olt and olt_scope and vtype not in {"per_hour", "per_second"}:
                        self._guard.endpoint_cooldown[f"olt_heavy:{olt_scope}"] = (agora_fim + espera, vtype or ecode)
                    elif ecode not in {"", "rate_limit_exceeded"} and vtype not in {"per_hour", "per_10min", "per_second"}:
                        self._guard.endpoint_cooldown[categoria] = (agora_fim + espera, ecode)
                    else:
                        self._guard.global_cooldown_until = max(
                            self._guard.global_cooldown_until, agora_fim + espera
                        )
                        self._guard.global_cooldown_motivo = f"HTTP 429 ({vtype or ecode})"
                erro_429 = SmartOLTRateLimitErro(
                    f"SmartOLT retornou HTTP 429 ({vtype or ecode}). Aguarde {round(espera)}s: {msg}",
                    status_code=429,
                    error_code=ecode,
                    retry_after_s=espera,
                )
                if permitir_stale:
                    stale = self._buscar_stale(chave, agora_fim, str(erro_429))
                    if stale is not None:
                        return stale
                raise erro_429

            if resp.status_code == 401:
                with self._guard.lock:
                    self._guard.total_errors += 1
                    self._guard.global_cooldown_until = max(
                        self._guard.global_cooldown_until, agora_fim + _AUTH_COOLDOWN_S
                    )
                    self._guard.global_cooldown_motivo = "HTTP 401 (X-Token inválido)"
                    self._guard.ultimo_erro = "Autenticação recusada (HTTP 401)."
                raise SmartOLTErro(
                    "Chave SMARTOLT_API_KEY recusada pelo SmartOLT (HTTP 401). Verifique o .env.",
                    status_code=401,
                    error_code="unauthorized",
                )

            if resp.status_code == 403:
                ecode = str(corpo.get("error_code") or "forbidden") if isinstance(corpo, dict) else "forbidden"
                msg = (
                    _mascarar_texto_livre(str(corpo.get("error") or "Acesso negado"), limite=200)
                    if isinstance(corpo, dict)
                    else "Acesso negado"
                )
                # OLT com assinatura vencida (error_code=forbidden) NÃO dispara disjuntor global
                if ecode != "forbidden":
                    with self._guard.lock:
                        self._guard.total_errors += 1
                        self._guard.ultimo_erro = f"HTTP 403 ({ecode})"
                raise SmartOLTErro(
                    f"SmartOLT recusou acesso (HTTP 403 / {ecode}): {msg}",
                    status_code=403,
                    error_code=ecode,
                )

            if resp.status_code == 404:
                ecode = str(corpo.get("error_code") or "not_found") if isinstance(corpo, dict) else "not_found"
                msg = (
                    _mascarar_texto_livre(str(corpo.get("error") or "Recurso não encontrado"), limite=200)
                    if isinstance(corpo, dict)
                    else "Recurso não encontrado"
                )
                raise SmartOLTErro(
                    f"Recurso não encontrado no SmartOLT (HTTP 404): {msg}",
                    status_code=404,
                    error_code=ecode,
                )

            if resp.status_code >= 500:
                self._registrar_erro_transitorio(f"HTTP {resp.status_code}", agora_fim)
                err_5xx = SmartOLTErro(
                    f"SmartOLT retornou HTTP {resp.status_code} em {categoria}.",
                    status_code=resp.status_code,
                    error_code="server_error",
                )
                if permitir_stale:
                    stale = self._buscar_stale(chave, agora_fim, str(err_5xx))
                    if stale is not None:
                        return stale
                raise err_5xx

            if not resp.ok:
                ecode = str(corpo.get("error_code") or "") if isinstance(corpo, dict) else ""
                msg = (
                    _mascarar_texto_livre(str(corpo.get("error") or corpo.get("response") or f"HTTP {resp.status_code}"), limite=200)
                    if isinstance(corpo, dict)
                    else f"HTTP {resp.status_code}"
                )
                raise SmartOLTErro(
                    f"SmartOLT retornou HTTP {resp.status_code} em {categoria}: {msg}",
                    status_code=resp.status_code,
                    error_code=ecode or None,
                )

            if not isinstance(corpo, dict):
                self._registrar_erro_transitorio("JSON inválido", agora_fim)
                raise SmartOLTErro(f"Resposta inválida do SmartOLT em {categoria}: esperado JSON.")

            if corpo.get("status") is False:
                ecode = str(corpo.get("error_code") or "")
                msg = _mascarar_texto_livre(str(corpo.get("error") or "Erro reportado pela API"), limite=200)
                raise SmartOLTErro(
                    f"Erro reportado pelo SmartOLT em {categoria}: {msg}",
                    status_code=resp.status_code,
                    error_code=ecode or None,
                )

            fetched_at = _agora_iso_utc()
            with self._guard.lock:
                self._guard.consecutive_errors = 0
                self._guard.ultimo_sucesso_em = fetched_at
                self._guard.ultima_latencia_ms = lat_ms
                self._guard.cache[chave] = _EntradaCache(
                    stored_mono=agora_fim,
                    expires_mono=agora_fim + politica.ttl_s,
                    stale_until_mono=agora_fim + max(politica.stale_s, politica.ttl_s),
                    payload=corpo,
                    fetched_at=fetched_at,
                )
                self._guard.cache.move_to_end(chave)
                while len(self._guard.cache) > _MAX_CACHE_ENTRIES:
                    self._guard.cache.popitem(last=False)

            self._definir_meta(
                from_cache=False,
                stale=False,
                cache_age_s=0,
                ttl_s=int(politica.ttl_s),
                latencia_ms=lat_ms,
                fetched_at=fetched_at,
            )
            return corpo
        except SmartOLTErro as exc:
            if permitir_stale and exc.status_code is None and exc.error_code in {"timeout", "network"}:
                stale = self._buscar_stale(chave, time.monotonic(), str(exc))
                if stale is not None:
                    return stale
            raise
        finally:
            if evento_proprio is not None:
                with self._guard.lock:
                    self._guard.inflight.pop(chave, None)
                    evento_proprio.set()

    def _executar_http_get(
        self,
        url: str,
        params: dict[str, Any],
        timeout: float,
        caminho: str,
    ) -> requests.Response:
        try:
            return self._session.get(url, params=params or None, timeout=timeout, allow_redirects=False)
        except requests.Timeout:
            self._registrar_erro_transitorio(f"timeout ({timeout:g}s)", time.monotonic())
            raise SmartOLTErro(
                f"Timeout ({timeout:g}s) ao consultar {caminho} no SmartOLT.",
                error_code="timeout",
            ) from None
        except requests.RequestException as exc:
            nome = type(exc).__name__
            self._registrar_erro_transitorio(nome, time.monotonic())
            raise SmartOLTErro(
                f"Falha de conexão com o SmartOLT ({nome}).",
                error_code="network",
            ) from None

    def _registrar_erro_transitorio(self, motivo: str, agora: float) -> None:
        with self._guard.lock:
            self._guard.total_errors += 1
            self._guard.consecutive_errors += 1
            self._guard.ultimo_erro = motivo
            if self._guard.consecutive_errors >= _CONSECUTIVE_ERROR_THRESHOLD:
                self._guard.global_cooldown_until = max(
                    self._guard.global_cooldown_until, agora + _ERROR_COOLDOWN_S
                )
                self._guard.global_cooldown_motivo = (
                    f"{self._guard.consecutive_errors} erros consecutivos ({motivo})"
                )

    # ------------------------------------------------------------------
    # Sistema & OLTs (somente leitura, com cache)
    # ------------------------------------------------------------------

    def listar_olts(self) -> list[dict[str, Any]]:
        """Lista OLTs cadastradas (cache 30 min — nunca usar como heartbeat)."""
        res = self._get_json("/api/system/get_olts", "get_olts")
        itens = res.get("response") or []
        if not isinstance(itens, list):
            return []
        return [_filtrar_dict(o, _CAMPOS_OLT_PERMITIDOS) for o in itens if isinstance(o, dict)]

    def listar_zonas(self) -> list[dict[str, Any]]:
        """Lista zonas cadastradas (cache 30 min)."""
        res = self._get_json("/api/system/get_zones", "get_zones")
        itens = res.get("response") or []
        if not isinstance(itens, list):
            return []
        return [
            {"id": str(z.get("id", "")), "name": _mascarar_texto_livre(str(z.get("name", "")), limite=120)}
            for z in itens
            if isinstance(z, dict)
        ]

    def listar_odbs(self, zone_id: str | int) -> list[dict[str, Any]]:
        """Lista splitters/CTOs (ODBs) de uma zona sem expor GPS (cache 30 min)."""
        zid = _validar_segmento(zone_id, "zone_id")
        res = self._get_json(f"/api/system/get_odbs/{zid}", "get_odbs")
        itens = res.get("response") or []
        if not isinstance(itens, list):
            return []
        saida: list[dict[str, Any]] = []
        for item in itens:
            if not isinstance(item, dict):
                continue
            saida.append({
                "id": item.get("id"),
                "name": _mascarar_texto_livre(str(item.get("name") or ""), limite=120),
                "external_id": item.get("external_id"),
                "zone_id": item.get("zone_id"),
                "zone_name": _mascarar_texto_livre(str(item.get("zone_name") or ""), limite=120),
            })
        return saida

    def obter_olts_uptime_e_temperatura(self) -> dict[str, Any]:
        """Uptime, temperatura, tensão e estado de energia (normal/on_battery) de todas as OLTs (cache 3 min)."""
        res = self._get_json("/api/olt/get_olts_uptime_and_env_temperature", "get_olts_uptime")
        itens = res.get("response") or []
        olts = (
            [_filtrar_dict(o, _CAMPOS_OLT_PERMITIDOS) for o in itens if isinstance(o, dict)]
            if isinstance(itens, list)
            else []
        )
        return {
            "olts": olts,
            "expired_olts": _sanitizar_expired_olts(res.get("expired_olts")),
            "meta": self.ultima_meta,
        }

    def obter_olt_uptime_e_temperatura(self, olt_id: str | int) -> dict[str, Any]:
        """Uptime, temperatura e tensão de uma OLT específica (cache 3 min; limite 70/h)."""
        oid = _validar_segmento(olt_id, "olt_id")
        res = self._get_json(f"/api/olt/get_olt_uptime_and_env_temperature/{oid}", "get_olt_uptime")
        return _filtrar_dict(res, _CAMPOS_OLT_PERMITIDOS)

    def obter_placas_olt(self, olt_id: str | int) -> list[dict[str, Any]]:
        """Placas (slots/cards) de uma OLT (cache 30 min; balde 30/10min por OLT)."""
        oid = _validar_segmento(olt_id, "olt_id")
        res = self._get_json(f"/api/system/get_olt_cards_details/{oid}", "get_olt_cards", olt_scope=oid)
        itens = res.get("response") or []
        return (
            [_filtrar_dict(c, _CAMPOS_CARD_PERMITIDOS) for c in itens if isinstance(c, dict)]
            if isinstance(itens, list)
            else []
        )

    def obter_portas_pon_olt(self, olt_id: str | int) -> list[dict[str, Any]]:
        """Portas PON de uma OLT (TX, contagem de ONUs, online e sinal médio; cache 3 min; balde 30/10min por OLT)."""
        oid = _validar_segmento(olt_id, "olt_id")
        res = self._get_json(f"/api/system/get_olt_pon_ports_details/{oid}", "get_olt_pon_ports", olt_scope=oid)
        itens = res.get("response") or []
        return (
            [_filtrar_dict(p, _CAMPOS_PON_PORT_PERMITIDOS) for p in itens if isinstance(p, dict)]
            if isinstance(itens, list)
            else []
        )

    def obter_uplinks_olt(self, olt_id: str | int) -> list[dict[str, Any]]:
        """Portas de uplink de uma OLT (cache 3 min; balde 30/10min por OLT)."""
        oid = _validar_segmento(olt_id, "olt_id")
        res = self._get_json(f"/api/system/get_olt_uplink_ports_details/{oid}", "get_olt_uplink_ports", olt_scope=oid)
        itens = res.get("response") or []
        return (
            [_filtrar_dict(u, _CAMPOS_UPLINK_PERMITIDOS) for u in itens if isinstance(u, dict)]
            if isinstance(itens, list)
            else []
        )

    def obter_vlans_olt(self, olt_id: str | int) -> list[dict[str, Any]]:
        """VLANs configuradas em uma OLT (cache 30 min)."""
        oid = _validar_segmento(olt_id, "olt_id")
        res = self._get_json(f"/api/olt/get_vlans/{oid}", "get_vlans")
        itens = res.get("response") or []
        if not isinstance(itens, list):
            return []
        return [
            {
                "id": v.get("id"),
                "vlan": v.get("vlan"),
                "description": _mascarar_texto_livre(str(v.get("description") or ""), limite=100),
                "scope": v.get("scope"),
            }
            for v in itens
            if isinstance(v, dict)
        ]

    def obter_outages_pon(self, olt_id: str | int | None = None) -> dict[str, Any]:
        """PONs em queda ativa pré-agrupadas por causa (los/power/offline) + stale (>7d) (cache 90s)."""
        caminho = "/api/system/get_outage_pons"
        if olt_id is not None and str(olt_id).strip():
            caminho = f"{caminho}/{_validar_segmento(olt_id, 'olt_id')}"
        res = self._get_json(caminho, "get_outage_pons")
        dados = res.get("response") if isinstance(res.get("response"), dict) else {}
        return {
            "total_pons": int(dados.get("total_pons") or 0),
            "sections": dados.get("sections") if isinstance(dados.get("sections"), list) else [],
            "stale": dados.get("stale") if isinstance(dados.get("stale"), dict) else {"pon_count": 0, "subscribers": 0, "groups": []},
            "unreachable_olts": dados.get("unreachable_olts") if isinstance(dados.get("unreachable_olts"), list) else [],
            "expired_olts": _sanitizar_expired_olts(res.get("expired_olts")),
            "meta": self.ultima_meta,
        }

    # ------------------------------------------------------------------
    # ONUs (consultas em banco/paginadas — não tocam a OLT)
    # ------------------------------------------------------------------

    def listar_onus(
        self,
        *,
        page: int = 1,
        page_size: int = 25,
        olt_id: str | int | None = None,
        board: str | int | None = None,
        port: str | int | None = None,
        zone: str | None = None,
        odb: str | None = None,
        sn: str | None = None,
        external_id: str | None = None,
        name: str | None = None,
        vlan: str | None = None,
        mode: str | None = None,
        wan_mode: str | None = None,
        administrative_status: str | None = None,
        status: str | None = None,
        signal: str | None = None,
        status_changed_after: str | None = None,
    ) -> dict[str, Any]:
        """Lista ONUs via ``get_all_onus_details`` SEMPRE paginado (nunca consome o teto de 15/h)."""
        pg = max(1, int(page))
        ps = max(1, min(int(page_size), 100))
        params: dict[str, Any] = {"page": pg, "page_size": ps}

        if olt_id is not None and str(olt_id).strip():
            params["olt_id"] = str(olt_id).strip()
        if board is not None and str(board).strip():
            params["board"] = str(board).strip()
        if port is not None and str(port).strip():
            params["port"] = str(port).strip()
        if zone and zone.strip():
            params["zone"] = zone.strip()
        if odb and odb.strip():
            params["odb"] = odb.strip()
        if sn and sn.strip():
            params["sn"] = sn.strip()
        if external_id and external_id.strip():
            params["external_id"] = external_id.strip()
        if name and name.strip():
            params["name"] = name.strip()
        if vlan and str(vlan).strip():
            params["vlan"] = str(vlan).strip()
        if mode and mode.strip() in {"Bridging", "Routing"}:
            params["mode"] = mode.strip()
        if wan_mode and wan_mode.strip():
            params["wan_mode"] = wan_mode.strip()
        if administrative_status:
            adm = administrative_status.strip().lower()
            if adm in _ADMIN_STATUS_VALIDOS:
                params["administrative_status"] = adm
        if status:
            partes = [p.strip().lower() for p in status.split(",") if p.strip().lower() in _STATUS_ONU_VALIDOS]
            if partes:
                params["status"] = ",".join(dict.fromkeys(partes))
        if signal:
            sig = signal.strip().lower()
            if sig in _SIGNAL_ONU_VALIDOS:
                params["signal"] = sig
        if status_changed_after and status_changed_after.strip():
            params["status_changed_after"] = status_changed_after.strip()

        res = self._get_json("/api/onu/get_all_onus_details", "get_all_onus_details", params=params)
        brutas = res.get("onus") or []
        onus = (
            [_filtrar_dict(o, _CAMPOS_ONU_PERMITIDOS) for o in brutas if isinstance(o, dict)]
            if isinstance(brutas, list)
            else []
        )
        return {
            "page": int(res.get("page") or pg),
            "page_size": int(res.get("page_size") or ps),
            "total_items": int(res.get("total_items") if res.get("total_items") is not None else len(onus)),
            "total_pages": int(res.get("total_pages") or 1),
            "onus": onus,
            "expired_olts": _sanitizar_expired_olts(res.get("expired_olts")),
            "meta": self.ultima_meta,
        }

    def obter_onu_detalhes(self, onu_external_id: str) -> dict[str, Any]:
        """Detalhes cadastrais/técnicos sanitizados de 1 ONU (cache 3 min)."""
        eid = _validar_segmento(onu_external_id, "onu_external_id")
        res = self._get_json(f"/api/onu/get_onu_details/{eid}", "get_onu_details")
        det = res.get("onu_details") if isinstance(res.get("onu_details"), dict) else {}
        return _filtrar_dict(det, _CAMPOS_ONU_PERMITIDOS)

    def buscar_onu_por_sn(self, onu_sn: str) -> dict[str, Any]:
        """Busca detalhes de ONU por serial (uso pontual sob demanda; cache 3 min)."""
        sn = _validar_segmento(onu_sn, "onu_sn")
        res = self._get_json(f"/api/onu/get_onus_details_by_sn/{sn}", "get_onu_by_sn")
        brutas = res.get("onus") or []
        onus = (
            [_filtrar_dict(o, _CAMPOS_ONU_PERMITIDOS) for o in brutas if isinstance(o, dict)]
            if isinstance(brutas, list)
            else []
        )
        return {
            "onus": onus,
            "expired_olts": _sanitizar_expired_olts(res.get("expired_olts")),
            "meta": self.ultima_meta,
        }

    def obter_perfis_velocidade_onu(self, onu_external_id: str) -> dict[str, Any]:
        """Perfis de upload/download configurados em 1 ONU (cache 5 min)."""
        eid = _validar_segmento(onu_external_id, "onu_external_id")
        res = self._get_json(f"/api/onu/get_onu_speed_profiles/{eid}", "get_onu_speed")
        return {
            "upload_speed_profile_name": res.get("upload_speed_profile_name"),
            "download_speed_profile_name": res.get("download_speed_profile_name"),
        }

    def obter_historico_status_onu(
        self,
        onu_external_id: str,
        *,
        data_inicio: str | None = None,
        data_fim: str | None = None,
    ) -> dict[str, Any]:
        """Histórico de status (online/LOS/power_fail/offline) lido do banco SmartOLT (não toca OLT)."""
        eid = _validar_segmento(onu_external_id, "onu_external_id")
        params: dict[str, Any] = {}
        if data_inicio or data_fim:
            if not (data_inicio and data_fim):
                raise SmartOLTErro("Informe 'data_inicio' e 'data_fim' juntos no formato YYYY-MM-DD.")
            di, df = data_inicio.strip(), data_fim.strip()
            if not (_DATA_ISO_RE.fullmatch(di) and _DATA_ISO_RE.fullmatch(df)):
                raise SmartOLTErro("Datas do histórico devem estar no formato YYYY-MM-DD.")
            params["from"] = di
            params["to"] = df

        res = self._get_json(
            f"/api/onu/get_onu_status_history/{eid}",
            "get_onu_status_history",
            params=params,
        )
        return {
            "onu_external_id": res.get("onu_external_id") or onu_external_id,
            "from": res.get("from"),
            "to": res.get("to"),
            "timezone": res.get("timezone"),
            "detail": res.get("detail"),
            "summary": res.get("summary") if isinstance(res.get("summary"), dict) else {},
            "periods": (res.get("periods") or [])[-80:] if isinstance(res.get("periods"), list) else [],
            "days": (res.get("days") or [])[-90:] if isinstance(res.get("days"), list) else [],
            "meta": self.ultima_meta,
        }

    def listar_onus_nao_configuradas(
        self,
        *,
        olt_id: str | int | None = None,
        sn: str | None = None,
        onu_type: str | None = None,
    ) -> dict[str, Any]:
        """Lista ONUs aguardando autorização (cache 2 min)."""
        if olt_id is not None and str(olt_id).strip():
            oid = _validar_segmento(olt_id, "olt_id")
            caminho = f"/api/onu/unconfigured_onus_for_olt/{oid}"
        else:
            caminho = "/api/onu/unconfigured_onus"
        params: dict[str, Any] = {}
        if sn and sn.strip():
            params["sn"] = sn.strip()
        if onu_type and onu_type.strip():
            params["onu_type"] = onu_type.strip()

        res = self._get_json(caminho, "unconfigured_onus", params=params)
        brutas = res.get("response") or []
        onus = (
            [_filtrar_dict(o, _CAMPOS_UNCONF_PERMITIDOS) for o in brutas if isinstance(o, dict)]
            if isinstance(brutas, list)
            else []
        )
        return {
            "onus": onus,
            "expired_olts": _sanitizar_expired_olts(res.get("expired_olts")),
            "meta": self.ultima_meta,
        }

    def listar_status_onus_lote(
        self,
        *,
        olt_id: str | int | None = None,
        board: str | int | None = None,
        port: str | int | None = None,
        zone: str | None = None,
    ) -> dict[str, Any]:
        """Snapshot em lote de status (cache 6 min, conforme diretriz de 5–7 min do SmartOLT)."""
        params: dict[str, Any] = {}
        if olt_id is not None and str(olt_id).strip():
            params["olt_id"] = str(olt_id).strip()
        if board is not None and str(board).strip():
            params["board"] = str(board).strip()
        if port is not None and str(port).strip():
            params["port"] = str(port).strip()
        if zone and zone.strip():
            params["zone"] = zone.strip()
        res = self._get_json("/api/onu/get_onus_statuses", "get_onus_statuses", params=params)
        brutas = res.get("response") or []
        onus = (
            [_filtrar_dict(o, _CAMPOS_ONU_PERMITIDOS) for o in brutas if isinstance(o, dict)]
            if isinstance(brutas, list)
            else []
        )
        return {
            "onus": onus,
            "expired_olts": _sanitizar_expired_olts(res.get("expired_olts")),
            "meta": self.ultima_meta,
        }

    def listar_sinais_onus_lote(
        self,
        *,
        olt_id: str | int | None = None,
        board: str | int | None = None,
        port: str | int | None = None,
        zone: str | None = None,
    ) -> dict[str, Any]:
        """Snapshot em lote de sinais (cache 20 min, conforme diretriz de 15–30 min do SmartOLT)."""
        params: dict[str, Any] = {}
        if olt_id is not None and str(olt_id).strip():
            params["olt_id"] = str(olt_id).strip()
        if board is not None and str(board).strip():
            params["board"] = str(board).strip()
        if port is not None and str(port).strip():
            params["port"] = str(port).strip()
        if zone and zone.strip():
            params["zone"] = zone.strip()
        res = self._get_json("/api/onu/get_onus_signals", "get_onus_signals", params=params)
        brutas = res.get("response") or []
        onus = (
            [_filtrar_dict(o, _CAMPOS_ONU_PERMITIDOS) for o in brutas if isinstance(o, dict)]
            if isinstance(brutas, list)
            else []
        )
        return {
            "onus": onus,
            "expired_olts": _sanitizar_expired_olts(res.get("expired_olts")),
            "meta": self.ultima_meta,
        }

    # ------------------------------------------------------------------
    # Leituras AO VIVO na OLT (1 ONU por vez, semáforo + cache + teto)
    # ------------------------------------------------------------------

    def obter_onu_status_ao_vivo(self, onu_external_id: str) -> dict[str, Any]:
        """Consulta status ao vivo de 1 ONU direto na OLT (cache 60s, máx. 1 simultânea)."""
        eid = _validar_segmento(onu_external_id, "onu_external_id")
        res = self._get_json(f"/api/onu/get_onu_status/{eid}", "live_onu_status")
        return {
            "onu_external_id": onu_external_id,
            "onu_status": res.get("onu_status"),
            "last_status_change": res.get("last_status_change"),
            "meta": self.ultima_meta,
        }

    def obter_onu_sinal_ao_vivo(self, onu_external_id: str) -> dict[str, Any]:
        """Consulta sinal óptico ao vivo de 1 ONU direto na OLT (cache 60s, máx. 1 simultânea)."""
        eid = _validar_segmento(onu_external_id, "onu_external_id")
        res = self._get_json(f"/api/onu/get_onu_signal/{eid}", "live_onu_signal")
        return {
            "onu_external_id": onu_external_id,
            "onu_signal": res.get("onu_signal"),
            "onu_signal_value": res.get("onu_signal_value"),
            "onu_signal_1310": res.get("onu_signal_1310"),
            "onu_signal_1490": res.get("onu_signal_1490"),
            "meta": self.ultima_meta,
        }

    def obter_onu_status_completo_ao_vivo(self, onu_external_id: str) -> dict[str, Any]:
        """Saída CLI completa (sanitizada) de 1 ONU direto na OLT (~5s; cache 90s, máx. 30/h)."""
        eid = _validar_segmento(onu_external_id, "onu_external_id")
        res = self._get_json(f"/api/onu/get_onu_full_status_info/{eid}", "live_onu_full_status")
        return {
            "onu_external_id": onu_external_id,
            "full_status_info": _sanitizar_cli_status(str(res.get("full_status_info") or "")),
            "meta": self.ultima_meta,
        }

    def buscar_onu_por_mac(self, mac_address: str, olt_id: str | int) -> dict[str, Any]:
        """Localiza ONU por MAC em 1 OLT específica (olt_id obrigatório; evita varredura de 4 min / 10/h)."""
        oid = str(olt_id if olt_id is not None else "").strip()
        if not oid:
            raise SmartOLTErro(
                "Por proteção de cota (10/h global e até 4 min), 'olt_id' é obrigatório em search_by_mac."
            )
        mac_limpo = re.sub(r"[^0-9A-Fa-f]", "", str(mac_address or "")).lower()
        if not _MAC_RE.fullmatch(mac_limpo):
            raise SmartOLTErro("Endereço MAC inválido. Informe 12 dígitos hexadecimais.")

        res = self._get_json(
            "/api/onu/search_by_mac",
            "search_by_mac",
            params={"mac_address": mac_limpo, "olt_id": oid},
            permitir_stale=True,
            timeout_override=max(self.timeout, 45.0),
        )
        matches = res.get("matches") if isinstance(res.get("matches"), list) else []
        limpos = [
            {
                "olt_id": m.get("olt_id"),
                "olt_name": m.get("olt_name"),
                "mac_address": m.get("mac_address"),
                "pon_type": m.get("pon_type"),
                "board": m.get("board"),
                "port": m.get("port"),
                "onu": m.get("onu"),
                "vlan": m.get("vlan"),
                "onu_external_id": m.get("onu_external_id"),
                "sn": m.get("sn"),
                "matched_in_smartolt": m.get("matched_in_smartolt"),
            }
            for m in matches[:20]
            if isinstance(m, dict)
        ]
        return {
            "mac_address": mac_limpo,
            "verified": res.get("verified"),
            "olts_queried": res.get("olts_queried"),
            "olts_answered": res.get("olts_answered"),
            "matches": limpos,
            "meta": self.ultima_meta,
        }
