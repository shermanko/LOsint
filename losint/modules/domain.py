"""Domain OSINT module with SSRF protection on direct TLS/HTTP probes."""

from __future__ import annotations

import asyncio
import re
import socket
import ssl
import time
from typing import Any
from urllib.parse import quote, urljoin, urlparse

import aiohttp

from losint.config import Config
from losint.modules.base import (
    DEFAULT_TIMEOUT,
    SourceTask,
    fetch_json_ex,
    make_result,
    query_json_source,
    run_tasks,
    verify_public_hostname,
)

_DOMAIN_RE = re.compile(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:[a-zA-Z]{2,63}|xn--[a-zA-Z0-9-]{2,59})$")


def normalize_domain(raw: str) -> str:
    val = raw.strip().lower()
    if "://" in val:
        val = urlparse(val).hostname or ""
    else:
        val = val.split("/")[0].split(":")[0]
    val = val.strip(".")
    if not val:
        return ""
    try:
        return val.encode("idna").decode("ascii")
    except UnicodeError:
        return val


async def _dns_records(session: aiohttp.ClientSession, domain: str) -> dict[str, Any]:
    record_types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME", "SOA"]
    out_data: dict[str, list[str]] = {}
    raw_answers: dict[str, Any] = {}
    errors: list[str] = []

    async def _query(rtype: str) -> tuple[str, list[str], Any, str | None]:
        res = await fetch_json_ex(
            session,
            "https://cloudflare-dns.com/dns-query",
            headers={"Accept": "application/dns-json"},
            params={"name": domain, "type": rtype},
        )
        if res.status == 200 and isinstance(res.payload, dict):
            vals = [str(a.get("data", "")).strip('"') for a in res.payload.get("Answer", []) if a.get("data")]
            return rtype, vals, res.payload, None
        return rtype, [], res.payload, res.error or f"HTTP {res.status}"

    for rtype, vals, payload, err in await asyncio.gather(*[_query(rt) for rt in record_types]):
        if payload is not None:
            raw_answers[rtype] = payload
        if vals:
            out_data[rtype] = vals
        elif err:
            errors.append(f"{rtype}: {err}")

    ref_url = f"https://cloudflare-dns.com/dns-query?name={quote(domain, safe='')}"
    if not out_data and errors:
        return make_result("DNS Records (Cloudflare DoH)", "error", error=errors[0], url=ref_url, raw=raw_answers)
    return make_result(
        "DNS Records (Cloudflare DoH)",
        "ok" if out_data else "not_found",
        data=out_data,
        error=None if out_data else "DNS-записи не найдены",
        url=ref_url,
        raw=raw_answers,
    )


async def _dnssec_records(session: aiohttp.ClientSession, domain: str) -> dict[str, Any]:
    source = "DNSSEC (Google Public DNS)"
    queries = {"DS": 43, "DNSKEY": 48}
    outcomes = await asyncio.gather(*(
        fetch_json_ex(session, "https://dns.google/resolve", params={"name": domain, "type": record})
        for record in queries
    ))
    data: dict[str, Any] = {}
    raw_map: dict[str, Any] = {}
    errors: list[str] = []
    for (record, record_type), out in zip(queries.items(), outcomes):
        raw_map[record] = out.payload
        if out.error or out.status != 200 or not isinstance(out.payload, dict):
            errors.append(f"{record}: {out.error or f'HTTP {out.status}'}")
            continue
        dns_status = out.payload.get("Status")
        if dns_status not in (0, 3):
            errors.append(f"{record}: DNS {dns_status}")
            continue
        records = [
            answer["data"] for answer in (out.payload.get("Answer") or [])
            if isinstance(answer, dict) and answer.get("type") == record_type and "data" in answer
        ]
        if records:
            data[record] = records

    ref_url = f"https://dns.google/resolve?name={quote(domain, safe='')}&type=DS"
    if data or errors:
        return make_result(source, "ok" if data else "error", data=data, error=" / ".join(errors) or None, url=ref_url, raw=raw_map)
    return make_result(source, "not_found", error="Записи DS и DNSKEY не найдены", url=ref_url, raw=raw_map)


def _parse_rdap(data: dict[str, Any], domain: str) -> dict[str, Any]:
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
    return {
        "Домен": data.get("ldhName", domain),
        "Регистратор": registrar,
        "Статус": data.get("status") or [],
        "Дата регистрации": events.get("registration"),
        "Обновлен": events.get("last changed"),
        "Истекает": events.get("expiration"),
        "NS серверы": nameservers,
    }


async def _rdap_whois(session: aiohttp.ClientSession, domain: str) -> dict[str, Any]:
    return await query_json_source(
        session,
        source="RDAP WHOIS",
        url=f"https://rdap.org/domain/{quote(domain, safe='')}",
        not_found_error="Домен не найден в RDAP",
        parser=lambda d: _parse_rdap(d, domain),
    )


async def _ssl_certificate(domain: str) -> dict[str, Any]:
    started = time.perf_counter()
    try:
        safe_host = await verify_public_hostname(domain, 443)
    except ValueError as exc:
        return make_result("SSL/TLS Certificate", "error", error=str(exc), url=f"https://{domain}", duration_ms=0)

    def _fetch_cert() -> dict[str, Any]:
        ctx = ssl.create_default_context()
        with socket.create_connection((safe_host, 443), timeout=6) as sock:
            with ctx.wrap_socket(sock, server_hostname=safe_host) as ssock:
                return ssock.getpeercert() or {}

    loop = asyncio.get_running_loop()
    try:
        cert = await loop.run_in_executor(None, _fetch_cert)
    except ssl.SSLCertVerificationError:
        elapsed = int((time.perf_counter() - started) * 1000)
        return make_result(
            "SSL/TLS Certificate",
            "error",
            error="Сертификат SSL не прошёл проверку доверия (просрочен, самоподписан или неверный хост)",
            url=f"https://{safe_host}",
            duration_ms=elapsed,
        )
    except TimeoutError:
        elapsed = int((time.perf_counter() - started) * 1000)
        return make_result(
            "SSL/TLS Certificate",
            "error",
            error="Превышено время ожидания TLS-соединения (порт 443)",
            url=f"https://{safe_host}",
            duration_ms=elapsed,
        )
    except Exception as exc:
        elapsed = int((time.perf_counter() - started) * 1000)
        return make_result(
            "SSL/TLS Certificate",
            "error",
            error=f"Не удалось получить сертификат ({type(exc).__name__})",
            url=f"https://{safe_host}",
            duration_ms=elapsed,
        )

    elapsed = int((time.perf_counter() - started) * 1000)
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
        url=f"https://{safe_host}",
        raw={"subject": subject, "issuer": issuer, "notBefore": cert.get("notBefore"), "notAfter": cert.get("notAfter"), "san_count": len(sans)},
        duration_ms=elapsed,
    )


async def _crtsh_subdomains(session: aiohttp.ClientSession, domain: str) -> dict[str, Any]:
    def _parse(rows: list[dict[str, Any]]) -> dict[str, Any] | tuple[str, dict[str, Any], str | None]:
        subs = {
            e
            for row in rows
            for line in str(row.get("name_value") or "").splitlines()
            if (e := line.strip().lower().lstrip("*.")).endswith(domain) and e != domain
        }
        sorted_subs = sorted(subs)
        data = {"Найдено поддоменов": len(sorted_subs), "Поддомены": sorted_subs[:50]}
        if not sorted_subs:
            return "not_found", data, "Поддомены в crt.sh не найдены"
        return data

    return await query_json_source(
        session,
        source="crt.sh (Certificate Transparency)",
        url="https://crt.sh/",
        params={"q": f"%.{domain}", "output": "json"},
        expected_type=list,
        timeout_sec=14.0,
        parser=_parse,
    )


async def _http_fingerprint(session: aiohttp.ClientSession, domain: str) -> dict[str, Any]:
    started = time.perf_counter()
    current_url = f"https://{domain}"

    for _ in range(4):
        parsed = urlparse(current_url)
        if parsed.scheme not in ("https", "http") or not parsed.hostname:
            return make_result("HTTP / Security Headers", "error", error="Недопустимый URL редиректа", url=current_url)
        try:
            await verify_public_hostname(parsed.hostname, parsed.port or (443 if parsed.scheme == "https" else 80))
        except ValueError as exc:
            return make_result("HTTP / Security Headers", "error", error=str(exc), url=current_url)

        try:
            async with session.get(
                current_url,
                allow_redirects=False,
                timeout=aiohttp.ClientTimeout(total=8, connect=5),
            ) as resp:
                if resp.status in (301, 302, 303, 307, 308) and resp.headers.get("Location"):
                    current_url = urljoin(current_url, resp.headers["Location"])
                    continue

                elapsed = int((time.perf_counter() - started) * 1000)
                hdrs = resp.headers
                header_keys = ("Server", "X-Powered-By", "Strict-Transport-Security", "Content-Security-Policy", "X-Frame-Options")
                raw_hdrs = {k: hdrs.get(k) for k in header_keys if hdrs.get(k)}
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
                    url=str(resp.url),
                    raw={"status": resp.status, "headers": raw_hdrs},
                    duration_ms=elapsed,
                )
        except asyncio.TimeoutError:
            elapsed = int((time.perf_counter() - started) * 1000)
            return make_result("HTTP / Security Headers", "error", error="Превышено время ожидания (timeout)", url=current_url, duration_ms=elapsed)
        except Exception as exc:
            elapsed = int((time.perf_counter() - started) * 1000)
            return make_result("HTTP / Security Headers", "error", error=f"Ошибка HTTP ({type(exc).__name__})", url=current_url, duration_ms=elapsed)

    return make_result("HTTP / Security Headers", "error", error="Слишком много HTTP-перенаправлений", url=current_url)


async def _urlscan(session: aiohttp.ClientSession, domain: str, cfg: Config) -> dict[str, Any]:
    def _parse(data: dict[str, Any]) -> dict[str, Any] | tuple[str, dict[str, Any], str | None]:
        results = data.get("results") or []
        if not results:
            return "not_found", {}, "Сканов домена в URLScan.io не найдено"
        scans = [
            {
                "ip": (r.get("page") or {}).get("ip"),
                "server": (r.get("page") or {}).get("server"),
                "country": (r.get("page") or {}).get("country"),
                "report": r.get("result"),
            }
            for r in results[:5]
        ]
        return {"Всего сканов": data.get("total", len(scans)), "Последние сканы": scans}

    return await query_json_source(
        session,
        source="URLScan.io",
        url="https://urlscan.io/api/v1/search/",
        cfg=cfg,
        key_name="URLSCAN_API_KEY",
        key_required=False,
        headers=lambda k: {"API-Key": k} if k else {},
        params={"q": f"domain:{domain}", "size": 5},
        parser=_parse,
    )


async def _virustotal_domain(session: aiohttp.ClientSession, domain: str, cfg: Config) -> dict[str, Any]:
    safe_dom = quote(domain, safe="")

    def _parse(payload: dict[str, Any]) -> dict[str, Any]:
        attrs = (payload.get("data") or {}).get("attributes") or {}
        stats = attrs.get("last_analysis_stats") or {}
        return {
            "Вредоносных детектов": stats.get("malicious", 0),
            "Подозрительных": stats.get("suspicious", 0),
            "Безопасных": stats.get("harmless", 0),
            "Репутация": attrs.get("reputation"),
            "Регистратор": attrs.get("registrar"),
            "Категории": attrs.get("categories"),
        }

    return await query_json_source(
        session,
        source="VirusTotal Domain",
        url=f"https://www.virustotal.com/api/v3/domains/{safe_dom}",
        fallback_url=f"https://www.virustotal.com/gui/domain/{safe_dom}",
        cfg=cfg,
        key_name="VIRUSTOTAL_API_KEY",
        key_required=True,
        headers=lambda k: {"x-apikey": k},
        parser=_parse,
    )


async def _securitytrails(session: aiohttp.ClientSession, domain: str, cfg: Config) -> dict[str, Any]:
    safe_dom = quote(domain, safe="")
    return await query_json_source(
        session,
        source="SecurityTrails",
        url=f"https://api.securitytrails.com/v1/domain/{safe_dom}/subdomains",
        fallback_url=f"https://securitytrails.com/domain/{safe_dom}",
        cfg=cfg,
        key_name="SECURITYTRAILS_API_KEY",
        key_required=True,
        headers=lambda k: {"APIKEY": k},
        parser=lambda data: {
            "Всего поддоменов": len(data.get("subdomains") or []),
            "Поддомены": [f"{s}.{domain}" for s in (data.get("subdomains") or [])[:50]],
        },
    )


async def _shodan_domain(session: aiohttp.ClientSession, domain: str, cfg: Config) -> dict[str, Any]:
    safe_dom = quote(domain, safe="")
    return await query_json_source(
        session,
        source="Shodan Domain",
        url=f"https://api.shodan.io/dns/domain/{safe_dom}",
        fallback_url=f"https://www.shodan.io/domain/{safe_dom}",
        cfg=cfg,
        key_name="SHODAN_API_KEY",
        key_required=True,
        params=lambda k: {"key": k},
        parser=lambda data: {
            "Поддомены": [f"{s}.{domain}" for s in (data.get("subdomains") or [])[:50]],
            "Теги": data.get("tags") or [],
        },
    )


async def _hunter_domain(session: aiohttp.ClientSession, domain: str, cfg: Config) -> dict[str, Any]:
    def _parse(payload: dict[str, Any]) -> dict[str, Any]:
        d = payload.get("data") or {}
        emails = [
            {"email": e.get("value"), "type": e.get("type"), "confidence": e.get("confidence")}
            for e in (d.get("emails") or [])[:10]
        ]
        return {
            "Организация": d.get("organization"),
            "Паттерн email": d.get("pattern"),
            "Найдено почт": len(emails),
            "Почты": emails,
        }

    return await query_json_source(
        session,
        source="Hunter.io Domain",
        url="https://api.hunter.io/v2/domain-search",
        fallback_url="https://hunter.io/search",
        cfg=cfg,
        key_name="HUNTER_API_KEY",
        key_required=True,
        params=lambda k: {"domain": domain, "api_key": k, "limit": 10},
        parser=_parse,
    )


async def investigate_domain(raw_domain: str, cfg: Config) -> list[dict[str, Any]]:
    domain = normalize_domain(raw_domain)
    if not _DOMAIN_RE.match(domain):
        return [make_result("Validation", "error", error="Некорректное доменное имя (пример: example.com)")]

    async with aiohttp.ClientSession(timeout=DEFAULT_TIMEOUT) as session:
        return await run_tasks(
            [
                SourceTask("DNS Records (Cloudflare DoH)", lambda: _dns_records(session, domain)),
                SourceTask("DNSSEC (Google Public DNS)", lambda: _dnssec_records(session, domain)),
                SourceTask("RDAP WHOIS", lambda: _rdap_whois(session, domain)),
                SourceTask("SSL/TLS Certificate", lambda: _ssl_certificate(domain)),
                SourceTask("crt.sh (Certificate Transparency)", lambda: _crtsh_subdomains(session, domain)),
                SourceTask("HTTP / Security Headers", lambda: _http_fingerprint(session, domain)),
                SourceTask("URLScan.io", lambda: _urlscan(session, domain, cfg)),
                SourceTask("VirusTotal Domain", lambda: _virustotal_domain(session, domain, cfg)),
                SourceTask("SecurityTrails", lambda: _securitytrails(session, domain, cfg)),
                SourceTask("Shodan Domain", lambda: _shodan_domain(session, domain, cfg)),
                SourceTask("Hunter.io Domain", lambda: _hunter_domain(session, domain, cfg)),
            ],
            stage="domain",
            target=domain,
        )
