"""Tab 4: IP Address OSINT module."""

from __future__ import annotations

import asyncio
import ipaddress
import socket
from typing import Any

import aiohttp

from losint.config import Config
from losint.modules.base import DEFAULT_TIMEOUT, fetch_json, make_result, no_key_result, run_tasks


async def _reverse_dns(ip: str) -> dict[str, Any]:
    addr = ipaddress.ip_address(ip)
    loop = asyncio.get_running_loop()
    ptr = "—"
    try:
        host, _, _ = await loop.run_in_executor(None, socket.gethostbyaddr, ip)
        ptr = host
    except Exception:
        ptr = "Не найден (нет PTR записи)"

    return make_result(
        "IP Classification & Reverse DNS",
        "ok",
        data={
            "IP": str(addr),
            "Версия": f"IPv{addr.version}",
            "Приватный": addr.is_private,
            "Глобальный": addr.is_global,
            "Loopback / Reserved": addr.is_loopback or addr.is_reserved,
            "Reverse DNS (PTR)": ptr,
        },
    )


async def _ip_api(session: aiohttp.ClientSession, ip: str) -> dict[str, Any]:
    status, data, err = await fetch_json(
        session,
        f"http://ip-api.com/json/{ip}",
        params={"fields": "status,message,country,countryCode,regionName,city,zip,lat,lon,timezone,isp,org,as,reverse,mobile,proxy,hosting"},
    )
    if err or status != 200 or not isinstance(data, dict):
        return make_result("ip-api.com", "error", error=err or f"HTTP {status}")
    if data.get("status") != "success":
        return make_result("ip-api.com", "error", error=data.get("message", "Ошибка ip-api"))

    return make_result(
        "ip-api.com",
        "ok",
        data={
            "Страна": f"{data.get('country', '—')} ({data.get('countryCode', '—')})",
            "Регион / Город": f"{data.get('regionName', '—')} / {data.get('city', '—')}",
            "Координаты": f"{data.get('lat')}, {data.get('lon')}",
            "Часовой пояс": data.get("timezone"),
            "ISP": data.get("isp"),
            "Организация": data.get("org"),
            "AS": data.get("as"),
            "Proxy / VPN": data.get("proxy"),
            "Хостинг / Датацентр": data.get("hosting"),
            "Мобильная сеть": data.get("mobile"),
        },
    )


async def _ipwhois(session: aiohttp.ClientSession, ip: str) -> dict[str, Any]:
    status, data, err = await fetch_json(session, f"https://ipwho.is/{ip}")
    if err or status != 200 or not isinstance(data, dict):
        return make_result("ipwho.is", "error", error=err or f"HTTP {status}")
    if not data.get("success", True):
        return make_result("ipwho.is", "error", error=data.get("message", "Ошибка ipwho.is"))

    conn = data.get("connection") or {}
    tz = data.get("timezone") or {}
    return make_result(
        "ipwho.is",
        "ok",
        data={
            "Континент / Страна": f"{data.get('continent', '—')} / {data.get('country', '—')}",
            "Город": data.get("city"),
            "ASN": conn.get("asn"),
            "Провайдер": conn.get("isp"),
            "Домен провайдера": conn.get("domain"),
            "Часовой пояс": tz.get("id"),
        },
    )


async def _shodan_internetdb(session: aiohttp.ClientSession, ip: str) -> dict[str, Any]:
    """Free, no-key Shodan InternetDB endpoint (ports, CPEs, vulns, tags)."""
    status, data, err = await fetch_json(session, f"https://internetdb.shodan.io/{ip}")
    if status == 404:
        return make_result("Shodan InternetDB (Free)", "not_found", error="Открытых портов в базе Shodan не найдено")
    if err or status != 200 or not isinstance(data, dict):
        return make_result("Shodan InternetDB (Free)", "error", error=err or f"HTTP {status}")

    return make_result(
        "Shodan InternetDB (Free)",
        "ok",
        data={
            "Открытые порты": data.get("ports") or [],
            "Hostnames": data.get("hostnames") or [],
            "Теги": data.get("tags") or [],
            "CPEs": data.get("cpes") or [],
            "Уязвимости (CVE)": data.get("vulns") or [],
        },
    )


async def _shodan_api(session: aiohttp.ClientSession, ip: str, cfg: Config) -> dict[str, Any]:
    key = cfg.get("SHODAN_API_KEY")
    if not key:
        return no_key_result("Shodan API", "SHODAN_API_KEY")

    status, data, err = await fetch_json(
        session,
        f"https://api.shodan.io/shodan/host/{ip}",
        params={"key": key},
    )
    if status == 404:
        return make_result("Shodan API", "not_found", error="Хост не найден в Shodan", requires_key=True, key_name="SHODAN_API_KEY")
    if err or status != 200 or not isinstance(data, dict):
        return make_result("Shodan API", "error", error=err or f"HTTP {status}", requires_key=True, key_name="SHODAN_API_KEY")

    return make_result(
        "Shodan API",
        "ok",
        data={
            "Организация": data.get("org"),
            "ISP": data.get("isp"),
            "ОС": data.get("os"),
            "Порты": data.get("ports") or [],
            "Hostnames": data.get("hostnames") or [],
            "Домены": data.get("domains") or [],
            "CVE": list(data.get("vulns") or []),
            "Последнее обновление": data.get("last_update"),
        },
        requires_key=True,
        key_name="SHODAN_API_KEY",
    )


async def _abuseipdb(session: aiohttp.ClientSession, ip: str, cfg: Config) -> dict[str, Any]:
    key = cfg.get("ABUSEIPDB_API_KEY")
    if not key:
        return no_key_result("AbuseIPDB", "ABUSEIPDB_API_KEY")

    status, data, err = await fetch_json(
        session,
        "https://api.abuseipdb.com/api/v2/check",
        headers={"Key": key, "Accept": "application/json"},
        params={"ipAddress": ip, "maxAgeInDays": 90},
    )
    if err or status != 200 or not isinstance(data, dict):
        return make_result("AbuseIPDB", "error", error=err or f"HTTP {status}", requires_key=True, key_name="ABUSEIPDB_API_KEY")

    d = data.get("data") or {}
    return make_result(
        "AbuseIPDB",
        "ok",
        data={
            "Уровень угроз (Score)": f"{d.get('abuseConfidenceScore', 0)}%",
            "Всего жалоб (90 дн.)": d.get("totalReports"),
            "Уникальных репортеров": d.get("numDistinctUsers"),
            "Tor Exit Node": d.get("isTor"),
            "Тип использования": d.get("usageType"),
            "ISP": d.get("isp"),
            "Домен": d.get("domain"),
            "Последняя жалоба": d.get("lastReportedAt"),
        },
        requires_key=True,
        key_name="ABUSEIPDB_API_KEY",
    )


async def _virustotal_ip(session: aiohttp.ClientSession, ip: str, cfg: Config) -> dict[str, Any]:
    key = cfg.get("VIRUSTOTAL_API_KEY")
    if not key:
        return no_key_result("VirusTotal IP", "VIRUSTOTAL_API_KEY")

    status, data, err = await fetch_json(
        session,
        f"https://www.virustotal.com/api/v3/ip_addresses/{ip}",
        headers={"x-apikey": key},
    )
    if err or status != 200 or not isinstance(data, dict):
        return make_result("VirusTotal IP", "error", error=err or f"HTTP {status}", requires_key=True, key_name="VIRUSTOTAL_API_KEY")

    attrs = (data.get("data") or {}).get("attributes") or {}
    stats = attrs.get("last_analysis_stats") or {}
    return make_result(
        "VirusTotal IP",
        "ok",
        data={
            "Вредоносных детектов": stats.get("malicious", 0),
            "Подозрительных": stats.get("suspicious", 0),
            "Безопасных": stats.get("harmless", 0),
            "Репутация": attrs.get("reputation"),
            "AS Owner": attrs.get("as_owner"),
            "ASN": attrs.get("asn"),
            "Страна": attrs.get("country"),
            "Сеть": attrs.get("network"),
        },
        requires_key=True,
        key_name="VIRUSTOTAL_API_KEY",
    )


async def _ipinfo(session: aiohttp.ClientSession, ip: str, cfg: Config) -> dict[str, Any]:
    key = cfg.get("IPINFO_API_KEY")
    if not key:
        return no_key_result("IPinfo.io", "IPINFO_API_KEY")

    status, data, err = await fetch_json(
        session,
        f"https://ipinfo.io/{ip}/json",
        params={"token": key},
    )
    if err or status != 200 or not isinstance(data, dict):
        return make_result("IPinfo.io", "error", error=err or f"HTTP {status}", requires_key=True, key_name="IPINFO_API_KEY")

    return make_result(
        "IPinfo.io",
        "ok",
        data={
            "Hostname": data.get("hostname"),
            "Город / Регион / Страна": f"{data.get('city', '—')}, {data.get('region', '—')}, {data.get('country', '—')}",
            "Координаты": data.get("loc"),
            "Организация": data.get("org"),
            "Часовой пояс": data.get("timezone"),
            "Privacy": data.get("privacy"),
        },
        requires_key=True,
        key_name="IPINFO_API_KEY",
    )


async def _greynoise(session: aiohttp.ClientSession, ip: str, cfg: Config) -> dict[str, Any]:
    key = cfg.get("GREYNOISE_API_KEY")
    if not key:
        return no_key_result("GreyNoise", "GREYNOISE_API_KEY")

    status, data, err = await fetch_json(
        session,
        f"https://api.greynoise.io/v3/community/{ip}",
        headers={"key": key},
    )
    if status == 404:
        return make_result("GreyNoise", "not_found", error="IP не замечен в массовом сканировании (GreyNoise)", requires_key=True, key_name="GREYNOISE_API_KEY")
    if err or status != 200 or not isinstance(data, dict):
        return make_result("GreyNoise", "error", error=err or f"HTTP {status}", requires_key=True, key_name="GREYNOISE_API_KEY")

    return make_result(
        "GreyNoise",
        "ok",
        data={
            "Шум (Noise)": data.get("noise"),
            "RIOT (легитимный сервис)": data.get("riot"),
            "Классификация": data.get("classification"),
            "Имя": data.get("name"),
            "Последняя активность": data.get("last_seen"),
            "Ссылка": data.get("link"),
        },
        requires_key=True,
        key_name="GREYNOISE_API_KEY",
    )


async def _ripe_network_info(session: aiohttp.ClientSession, ip: str) -> dict[str, Any]:
    source = "RIPEstat Network Info"
    status, payload, error = await fetch_json(
        session, "https://stat.ripe.net/data/network-info/data.json", params={"resource": ip}
    )
    data = payload.get("data") if isinstance(payload, dict) else None
    if error or status != 200 or not isinstance(data, dict):
        return make_result(source, "error", error=error or f"Ответ RIPEstat (HTTP {status}) не содержит данных")
    if not data.get("prefix"):
        return make_result(source, "not_found", error="Маршрут BGP не найден")
    return make_result(source, "ok", data={"Префикс BGP": data["prefix"], "ASN": data.get("asns") or []})


async def investigate_ip(raw_ip: str, cfg: Config) -> list[dict[str, Any]]:
    ip = raw_ip.strip()
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return [make_result("Validation", "error", error="Некорректный IPv4 или IPv6 адрес")]

    async with aiohttp.ClientSession(timeout=DEFAULT_TIMEOUT) as session:
        return await run_tasks(
            [
                _reverse_dns(ip),
                _ip_api(session, ip),
                _ipwhois(session, ip),
                _ripe_network_info(session, ip),
                _shodan_internetdb(session, ip),
                _shodan_api(session, ip, cfg),
                _abuseipdb(session, ip, cfg),
                _virustotal_ip(session, ip, cfg),
                _ipinfo(session, ip, cfg),
                _greynoise(session, ip, cfg),
            ]
        )
