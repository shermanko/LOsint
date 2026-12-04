"""Tab 5: Domain OSINT module."""

from __future__ import annotations

import asyncio
import re
import socket
import ssl
from typing import Any
from urllib.parse import urlparse

import aiohttp

from losint.config import Config
from losint.modules.base import DEFAULT_TIMEOUT, fetch_json, make_result, no_key_result, run_tasks

_DOMAIN_RE = re.compile(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$")


def normalize_domain(raw: str) -> str:
    val = raw.strip().lower()
    if "://" in val:
        val = urlparse(val).hostname or ""
    else:
        val = val.split("/")[0].split(":")[0]
    return val.strip(".")


async def _dns_records(session: aiohttp.ClientSession, domain: str) -> dict[str, Any]:
    record_types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]
    out: dict[str, list[str]] = {}

    async def _query(rtype: str) -> tuple[str, list[str]]:
        st, data, _ = await fetch_json(
            session,
            "https://cloudflare-dns.com/dns-query",
            headers={"Accept": "application/dns-json"},
            params={"name": domain, "type": rtype},
        )
        if st == 200 and isinstance(data, dict):
            vals = [str(a.get("data", "")).strip('"') for a in data.get("Answer", []) if a.get("data")]
            return rtype, vals
        return rtype, []

    pairs = await asyncio.gather(*[_query(rt) for rt in record_types])
    for rtype, vals in pairs:
        if vals:
            out[rtype] = vals

    return make_result(
        "DNS Records (Cloudflare DoH)",
        "ok" if out else "not_found",
        data=out,
        error=None if out else "DNS записи не найдены",
    )


async def _dnssec_records(session: aiohttp.ClientSession, domain: str) -> dict[str, Any]:
    source = "DNSSEC (Google Public DNS)"
    queries = {"DS": 43, "DNSKEY": 48}
    responses = await asyncio.gather(*(
        fetch_json(session, "https://dns.google/resolve", params={"name": domain, "type": record})
        for record in queries
    ))
    data: dict[str, Any] = {}
    errors = []
    for (record, record_type), (status, payload, error) in zip(queries.items(), responses):
        if error or status != 200 or not isinstance(payload, dict):
            errors.append(f"{record}: {error or f'HTTP {status}'}")
            continue
        dns_status = payload.get("Status")
        if dns_status not in (0, 3):
            errors.append(f"{record}: DNS {dns_status}")
            continue
        records = [
            answer["data"] for answer in (payload.get("Answer") or [])
            if isinstance(answer, dict) and answer.get("type") == record_type and "data" in answer
        ]
        if records:
            data[record] = records
    if data or errors:
        return make_result(source, "ok" if data else "error", data=data, error=" / ".join(errors) or None)
    return make_result(source, "not_found", error="Записи DS и DNSKEY не найдены")


async def _rdap_whois(session: aiohttp.ClientSession, domain: str) -> dict[str, Any]:
    status, data, err = await fetch_json(session, f"https://rdap.org/domain/{domain}")
    if status == 404:
        return make_result("RDAP WHOIS", "not_found", error="Домен не найден в RDAP")
    if err or status != 200 or not isinstance(data, dict):
        return make_result("RDAP WHOIS", "error", error=err or f"HTTP {status}")

    events = {e.get("eventAction"): e.get("eventDate") for e in (data.get("events") or [])}
    nameservers = [ns.get("ldhName") for ns in (data.get("nameservers") or []) if ns.get("ldhName")]

    registrar = "—"
    for ent in data.get("entities") or []:
        if "registrar" in (ent.get("roles") or []):
            vcard = ent.get("vcardArray")
            if isinstance(vcard, list) and len(vcard) > 1:
                for field in vcard[1]:
                    if isinstance(field, list) and field and field[0] == "fn" and len(field) >= 4:
                        registrar = str(field[3])
                        break

    return make_result(
        "RDAP WHOIS",
        "ok",
        data={
            "Домен": data.get("ldhName", domain),
            "Регистратор": registrar,
            "Статус": data.get("status") or [],
            "Дата регистрации": events.get("registration"),
            "Обновлен": events.get("last changed"),
            "Истекает": events.get("expiration"),
            "NS серверы": nameservers,
        },
    )


async def _ssl_certificate(domain: str) -> dict[str, Any]:
    loop = asyncio.get_running_loop()

    def _fetch_cert() -> dict[str, Any]:
        ctx = ssl.create_default_context()
        with socket.create_connection((domain, 443), timeout=6) as sock:
            with ctx.wrap_socket(sock, server_hostname=domain) as ssock:
                return ssock.getpeercert() or {}

    try:
        cert = await loop.run_in_executor(None, _fetch_cert)
    except Exception as exc:
        return make_result("SSL/TLS Certificate", "error", error=f"Не удалось получить сертификат: {exc}")

    subject = dict(x[0] for x in cert.get("subject", ()) if x)
    issuer = dict(x[0] for x in cert.get("issuer", ()) if x)
    sans = [v for k, v in cert.get("subjectAltName", ()) if k == "DNS"]

    return make_result(
        "SSL/TLS Certificate",
        "ok",
        data={
            "Common Name": subject.get("commonName"),
            "Издатель (Issuer)": issuer.get("organizationName") or issuer.get("commonName"),
            "Действителен с": cert.get("notBefore"),
            "Действителен до": cert.get("notAfter"),
            "SAN домены": sans[:20],
        },
    )


async def _crtsh_subdomains(session: aiohttp.ClientSession, domain: str) -> dict[str, Any]:
    status, data, err = await fetch_json(
        session,
        "https://crt.sh/",
        params={"q": f"%.{domain}", "output": "json"},
        timeout_sec=14.0,
    )
    if err or status != 200 or not isinstance(data, list):
        return make_result("crt.sh (Certificate Transparency)", "error", error=err or f"HTTP {status}")

    subs: set[str] = set()
    for row in data:
        name_val = str(row.get("name_value") or "")
        for entry in name_val.splitlines():
            e = entry.strip().lower().lstrip("*.")
            if e.endswith(domain) and e != domain:
                subs.add(e)

    sorted_subs = sorted(subs)
    return make_result(
        "crt.sh (Certificate Transparency)",
        "ok" if sorted_subs else "not_found",
        data={
            "Найдено поддоменов": len(sorted_subs),
            "Поддомены": sorted_subs[:50],
        },
        error=None if sorted_subs else "Поддомены в crt.sh не найдены",
    )


async def _http_fingerprint(session: aiohttp.ClientSession, domain: str) -> dict[str, Any]:
    url = f"https://{domain}"
    try:
        async with session.get(url, allow_redirects=True, timeout=aiohttp.ClientTimeout(total=8)) as resp:
            hdrs = resp.headers
            return make_result(
                "HTTP / Security Headers",
                "ok",
                data={
                    "Финальный URL": str(resp.url),
                    "HTTP Статус": resp.status,
                    "Server": hdrs.get("Server"),
                    "X-Powered-By": hdrs.get("X-Powered-By"),
                    "Strict-Transport-Security": bool(hdrs.get("Strict-Transport-Security")),
                    "Content-Security-Policy": bool(hdrs.get("Content-Security-Policy")),
                    "X-Frame-Options": hdrs.get("X-Frame-Options"),
                },
            )
    except Exception as exc:
        return make_result("HTTP / Security Headers", "error", error=f"Ошибка HTTP: {exc}")


async def _urlscan(session: aiohttp.ClientSession, domain: str, cfg: Config) -> dict[str, Any]:
    key = cfg.get("URLSCAN_API_KEY")
    headers = {"API-Key": key} if key else {}
    status, data, err = await fetch_json(
        session,
        "https://urlscan.io/api/v1/search/",
        headers=headers,
        params={"q": f"domain:{domain}", "size": 5},
    )
    if err or status != 200 or not isinstance(data, dict):
        return make_result("URLScan.io", "error", error=err or f"HTTP {status}", requires_key=bool(key), key_name="URLSCAN_API_KEY")

    results = data.get("results") or []
    if not results:
        return make_result("URLScan.io", "not_found", error="Сканов домена в URLScan.io не найдено")

    scans = [
        {
            "ip": (r.get("page") or {}).get("ip"),
            "server": (r.get("page") or {}).get("server"),
            "country": (r.get("page") or {}).get("country"),
            "report": r.get("result"),
        }
        for r in results[:5]
    ]
    return make_result(
        "URLScan.io",
        "ok",
        data={"Всего сканов": data.get("total", len(scans)), "Последние сканы": scans},
        requires_key=bool(key),
        key_name="URLSCAN_API_KEY",
    )


async def _virustotal_domain(session: aiohttp.ClientSession, domain: str, cfg: Config) -> dict[str, Any]:
    key = cfg.get("VIRUSTOTAL_API_KEY")
    if not key:
        return no_key_result("VirusTotal Domain", "VIRUSTOTAL_API_KEY")

    status, data, err = await fetch_json(
        session,
        f"https://www.virustotal.com/api/v3/domains/{domain}",
        headers={"x-apikey": key},
    )
    if err or status != 200 or not isinstance(data, dict):
        return make_result("VirusTotal Domain", "error", error=err or f"HTTP {status}", requires_key=True, key_name="VIRUSTOTAL_API_KEY")

    attrs = (data.get("data") or {}).get("attributes") or {}
    stats = attrs.get("last_analysis_stats") or {}
    return make_result(
        "VirusTotal Domain",
        "ok",
        data={
            "Вредоносных детектов": stats.get("malicious", 0),
            "Подозрительных": stats.get("suspicious", 0),
            "Безопасных": stats.get("harmless", 0),
            "Репутация": attrs.get("reputation"),
            "Регистратор": attrs.get("registrar"),
            "Категории": attrs.get("categories"),
        },
        requires_key=True,
        key_name="VIRUSTOTAL_API_KEY",
    )


async def _securitytrails(session: aiohttp.ClientSession, domain: str, cfg: Config) -> dict[str, Any]:
    key = cfg.get("SECURITYTRAILS_API_KEY")
    if not key:
        return no_key_result("SecurityTrails", "SECURITYTRAILS_API_KEY")

    status, data, err = await fetch_json(
        session,
        f"https://api.securitytrails.com/v1/domain/{domain}/subdomains",
        headers={"APIKEY": key},
    )
    if err or status != 200 or not isinstance(data, dict):
        return make_result("SecurityTrails", "error", error=err or f"HTTP {status}", requires_key=True, key_name="SECURITYTRAILS_API_KEY")

    subs = [f"{s}.{domain}" for s in (data.get("subdomains") or [])]
    return make_result(
        "SecurityTrails",
        "ok",
        data={"Всего поддоменов": len(subs), "Поддомены": subs[:50]},
        requires_key=True,
        key_name="SECURITYTRAILS_API_KEY",
    )


async def _shodan_domain(session: aiohttp.ClientSession, domain: str, cfg: Config) -> dict[str, Any]:
    key = cfg.get("SHODAN_API_KEY")
    if not key:
        return no_key_result("Shodan Domain", "SHODAN_API_KEY")

    status, data, err = await fetch_json(
        session,
        f"https://api.shodan.io/dns/domain/{domain}",
        params={"key": key},
    )
    if err or status != 200 or not isinstance(data, dict):
        return make_result("Shodan Domain", "error", error=err or f"HTTP {status}", requires_key=True, key_name="SHODAN_API_KEY")

    subs = [f"{s}.{domain}" for s in (data.get("subdomains") or [])]
    return make_result(
        "Shodan Domain",
        "ok",
        data={"Поддомены": subs[:50], "Теги": data.get("tags") or []},
        requires_key=True,
        key_name="SHODAN_API_KEY",
    )


async def _hunter_domain(session: aiohttp.ClientSession, domain: str, cfg: Config) -> dict[str, Any]:
    key = cfg.get("HUNTER_API_KEY")
    if not key:
        return no_key_result("Hunter.io Domain", "HUNTER_API_KEY")

    status, data, err = await fetch_json(
        session,
        "https://api.hunter.io/v2/domain-search",
        params={"domain": domain, "api_key": key, "limit": 10},
    )
    if err or status != 200 or not isinstance(data, dict):
        return make_result("Hunter.io Domain", "error", error=err or f"HTTP {status}", requires_key=True, key_name="HUNTER_API_KEY")

    d = data.get("data") or {}
    emails = [
        {"email": e.get("value"), "type": e.get("type"), "confidence": e.get("confidence")}
        for e in (d.get("emails") or [])[:10]
    ]
    return make_result(
        "Hunter.io Domain",
        "ok",
        data={
            "Организация": d.get("organization"),
            "Паттерн email": d.get("pattern"),
            "Найдено почт": len(emails),
            "Почты": emails,
        },
        requires_key=True,
        key_name="HUNTER_API_KEY",
    )


async def investigate_domain(raw_domain: str, cfg: Config) -> list[dict[str, Any]]:
    domain = normalize_domain(raw_domain)
    if not _DOMAIN_RE.match(domain):
        return [make_result("Validation", "error", error="Некорректное доменное имя (пример: example.com)")]

    async with aiohttp.ClientSession(timeout=DEFAULT_TIMEOUT) as session:
        return await run_tasks(
            [
                _dns_records(session, domain),
                _dnssec_records(session, domain),
                _rdap_whois(session, domain),
                _ssl_certificate(domain),
                _crtsh_subdomains(session, domain),
                _http_fingerprint(session, domain),
                _urlscan(session, domain, cfg),
                _virustotal_domain(session, domain, cfg),
                _securitytrails(session, domain, cfg),
                _shodan_domain(session, domain, cfg),
                _hunter_domain(session, domain, cfg),
            ]
        )
