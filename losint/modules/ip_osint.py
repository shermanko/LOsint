"""IP Address OSINT module (HTTPS-only external endpoints)."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from typing import Any
from urllib.parse import quote

import aiohttp

from losint.config import Config
from losint.modules.base import (
    DEFAULT_TIMEOUT,
    SourceTask,
    make_result,
    query_json_source,
    run_tasks,
)


async def _reverse_dns(ip: str) -> dict[str, Any]:
    addr = ipaddress.ip_address(ip)
    loop = asyncio.get_running_loop()
    ptr = "Не найден (нет PTR записи)"
    try:
        host, _, _ = await loop.run_in_executor(None, socket.gethostbyaddr, ip)
        ptr = host
    except Exception:
        pass

    data = {
        "IP": str(addr),
        "Версия": f"IPv{addr.version}",
        "Приватный": addr.is_private,
        "Глобальный": addr.is_global,
        "Loopback / Reserved": addr.is_loopback or addr.is_reserved,
        "Reverse DNS (PTR)": ptr,
    }
    return make_result("IP Classification & Reverse DNS", "ok", data=data, raw=data)


def _parse_ipapi_co(data: dict[str, Any]) -> dict[str, Any] | tuple[str, dict[str, Any], str | None]:
    if data.get("error"):
        return "error", {}, str(data.get("reason") or "Ошибка ipapi.co")
    asn_raw = str(data.get("asn") or "").upper().lstrip("AS")
    parsed: dict[str, Any] = {
        "Страна": data.get("country_name") or "—",
        "Код страны": data.get("country_code") or "—",
        "Регион": data.get("region") or "—",
        "Город": data.get("city") or "—",
        "Координаты": f"{data.get('latitude')}, {data.get('longitude')}",
        "Часовой пояс": data.get("timezone"),
        "ISP": data.get("org"),
        "Сеть": data.get("network"),
    }
    if asn_raw.isdigit():
        parsed["ASN"] = int(asn_raw)
    return parsed


async def _ip_api(session: aiohttp.ClientSession, ip: str) -> dict[str, Any]:
    safe_ip = quote(ip, safe="")
    return await query_json_source(
        session,
        source="ipapi.co (HTTPS)",
        url=f"https://ipapi.co/{safe_ip}/json/",
        parser=_parse_ipapi_co,
    )


def _parse_ipwhois(data: dict[str, Any]) -> dict[str, Any] | tuple[str, dict[str, Any], str | None]:
    if not data.get("success", True):
        return "error", {}, str(data.get("message") or "Ошибка ipwho.is")
    conn = data.get("connection") or {}
    tz = data.get("timezone") or {}
    return {
        "Континент": data.get("continent") or "—",
        "Страна": data.get("country") or "—",
        "Код страны": data.get("country_code") or "—",
        "Город": data.get("city") or "—",
        "ASN": conn.get("asn"),
        "ISP": conn.get("isp"),
        "Домен провайдера": conn.get("domain"),
        "Часовой пояс": tz.get("id"),
    }


async def _ipwhois(session: aiohttp.ClientSession, ip: str) -> dict[str, Any]:
    return await query_json_source(
        session,
        source="ipwho.is",
        url=f"https://ipwho.is/{quote(ip, safe='')}",
        parser=_parse_ipwhois,
    )


async def _shodan_internetdb(session: aiohttp.ClientSession, ip: str) -> dict[str, Any]:
    return await query_json_source(
        session,
        source="Shodan InternetDB (Free)",
        url=f"https://internetdb.shodan.io/{quote(ip, safe='')}",
        not_found_error="Открытых портов в базе Shodan не найдено",
        parser=lambda data: {
            "Открытые порты": data.get("ports") or [],
            "Hostnames": data.get("hostnames") or [],
            "Теги": data.get("tags") or [],
            "CPEs": data.get("cpes") or [],
            "Уязвимости (CVE)": data.get("vulns") or [],
        },
    )


async def _shodan_api(session: aiohttp.ClientSession, ip: str, cfg: Config) -> dict[str, Any]:
    safe_ip = quote(ip, safe="")
    return await query_json_source(
        session,
        source="Shodan API",
        url=f"https://api.shodan.io/shodan/host/{safe_ip}",
        fallback_url=f"https://www.shodan.io/host/{safe_ip}",
        cfg=cfg,
        key_name="SHODAN_API_KEY",
        key_required=True,
        params=lambda k: {"key": k},
        not_found_error="Хост не найден в Shodan",
        parser=lambda data: {
            "Организация": data.get("org"),
            "ISP": data.get("isp"),
            "ОС": data.get("os"),
            "Открытые порты": data.get("ports") or [],
            "Hostnames": data.get("hostnames") or [],
            "Домены": data.get("domains") or [],
            "CVE": list(data.get("vulns") or []),
            "Последнее обновление": data.get("last_update"),
        },
    )


async def _abuseipdb(session: aiohttp.ClientSession, ip: str, cfg: Config) -> dict[str, Any]:
    def _parse(payload: dict[str, Any]) -> dict[str, Any]:
        d = payload.get("data") or {}
        return {
            "Уровень угроз (Score)": f"{d.get('abuseConfidenceScore', 0)}%",
            "Всего жалоб (90 дн.)": d.get("totalReports"),
            "Уникальных репортеров": d.get("numDistinctUsers"),
            "Tor Exit Node": d.get("isTor"),
            "Тип использования": d.get("usageType"),
            "ISP": d.get("isp"),
            "Домен": d.get("domain"),
            "Последняя жалоба": d.get("lastReportedAt"),
        }

    return await query_json_source(
        session,
        source="AbuseIPDB",
        url="https://api.abuseipdb.com/api/v2/check",
        fallback_url=f"https://www.abuseipdb.com/check/{quote(ip, safe='')}",
        cfg=cfg,
        key_name="ABUSEIPDB_API_KEY",
        key_required=True,
        headers=lambda k: {"Key": k, "Accept": "application/json"},
        params={"ipAddress": ip, "maxAgeInDays": 90},
        parser=_parse,
    )


async def _virustotal_ip(session: aiohttp.ClientSession, ip: str, cfg: Config) -> dict[str, Any]:
    safe_ip = quote(ip, safe="")

    def _parse(payload: dict[str, Any]) -> dict[str, Any]:
        attrs = (payload.get("data") or {}).get("attributes") or {}
        stats = attrs.get("last_analysis_stats") or {}
        return {
            "Вредоносных детектов": stats.get("malicious", 0),
            "Подозрительных": stats.get("suspicious", 0),
            "Безопасных": stats.get("harmless", 0),
            "Репутация": attrs.get("reputation"),
            "AS Owner": attrs.get("as_owner"),
            "ASN": attrs.get("asn"),
            "Код страны": attrs.get("country"),
            "Сеть": attrs.get("network"),
        }

    return await query_json_source(
        session,
        source="VirusTotal IP",
        url=f"https://www.virustotal.com/api/v3/ip_addresses/{safe_ip}",
        fallback_url=f"https://www.virustotal.com/gui/ip-address/{safe_ip}",
        cfg=cfg,
        key_name="VIRUSTOTAL_API_KEY",
        key_required=True,
        headers=lambda k: {"x-apikey": k},
        parser=_parse,
    )


async def _ipinfo(session: aiohttp.ClientSession, ip: str, cfg: Config) -> dict[str, Any]:
    safe_ip = quote(ip, safe="")
    return await query_json_source(
        session,
        source="IPinfo.io",
        url=f"https://ipinfo.io/{safe_ip}/json",
        fallback_url=f"https://ipinfo.io/{safe_ip}",
        cfg=cfg,
        key_name="IPINFO_API_KEY",
        key_required=True,
        params=lambda k: {"token": k},
        parser=lambda data: {
            "Hostname": data.get("hostname"),
            "Город": data.get("city") or "—",
            "Регион": data.get("region") or "—",
            "Код страны": data.get("country") or "—",
            "Координаты": data.get("loc"),
            "Организация": data.get("org"),
            "Часовой пояс": data.get("timezone"),
            "Privacy": data.get("privacy"),
        },
    )


async def _greynoise(session: aiohttp.ClientSession, ip: str, cfg: Config) -> dict[str, Any]:
    safe_ip = quote(ip, safe="")
    return await query_json_source(
        session,
        source="GreyNoise",
        url=f"https://api.greynoise.io/v3/community/{safe_ip}",
        fallback_url=f"https://viz.greynoise.io/ip/{safe_ip}",
        cfg=cfg,
        key_name="GREYNOISE_API_KEY",
        key_required=True,
        headers=lambda k: {"key": k},
        not_found_error="IP не замечен в массовом сканировании (GreyNoise)",
        parser=lambda data: {
            "Шум (Noise)": data.get("noise"),
            "RIOT (легитимный сервис)": data.get("riot"),
            "Классификация": data.get("classification"),
            "Имя": data.get("name"),
            "Последняя активность": data.get("last_seen"),
            "Ссылка": data.get("link"),
        },
    )


async def _ripe_network_info(session: aiohttp.ClientSession, ip: str) -> dict[str, Any]:
    def _parse(payload: dict[str, Any]) -> dict[str, Any] | tuple[str, dict[str, Any], str | None]:
        data = payload.get("data")
        if not isinstance(data, dict):
            return "error", {}, "Ответ RIPEstat не содержит данных"
        if not data.get("prefix"):
            return "not_found", {}, "Маршрут BGP не найден"
        asns = data.get("asns") or []
        asn_val: Any = int(asns[0]) if len(asns) == 1 and str(asns[0]).isdigit() else asns
        return {"Префикс BGP": data["prefix"], "ASN": asn_val}

    return await query_json_source(
        session,
        source="RIPEstat Network Info",
        url="https://stat.ripe.net/data/network-info/data.json",
        params={"resource": ip},
        parser=_parse,
    )


async def investigate_ip(raw_ip: str, cfg: Config) -> list[dict[str, Any]]:
    try:
        canonical_ip = str(ipaddress.ip_address(raw_ip.strip()))
    except ValueError:
        return [make_result("Validation", "error", error="Некорректный IPv4 или IPv6 адрес")]

    async with aiohttp.ClientSession(timeout=DEFAULT_TIMEOUT) as session:
        return await run_tasks(
            [
                SourceTask("IP Classification & Reverse DNS", lambda: _reverse_dns(canonical_ip)),
                SourceTask("ipapi.co (HTTPS)", lambda: _ip_api(session, canonical_ip)),
                SourceTask("ipwho.is", lambda: _ipwhois(session, canonical_ip)),
                SourceTask("RIPEstat Network Info", lambda: _ripe_network_info(session, canonical_ip)),
                SourceTask("Shodan InternetDB (Free)", lambda: _shodan_internetdb(session, canonical_ip)),
                SourceTask("Shodan API", lambda: _shodan_api(session, canonical_ip, cfg)),
                SourceTask("AbuseIPDB", lambda: _abuseipdb(session, canonical_ip, cfg)),
                SourceTask("VirusTotal IP", lambda: _virustotal_ip(session, canonical_ip, cfg)),
                SourceTask("IPinfo.io", lambda: _ipinfo(session, canonical_ip, cfg)),
                SourceTask("GreyNoise", lambda: _greynoise(session, canonical_ip, cfg)),
            ],
            stage="ip",
            target=canonical_ip,
        )
