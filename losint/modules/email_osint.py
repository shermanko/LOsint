"""Email OSINT module."""

from __future__ import annotations

import asyncio
import hashlib
import re
from typing import Any
from urllib.parse import quote

import aiohttp

from losint.config import Config
from losint.modules.base import (
    DEFAULT_TIMEOUT,
    SourceTask,
    fetch_json_ex,
    make_result,
    query_json_source,
    run_tasks,
)

_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.(?:[A-Za-z]{2,63}|xn--[A-Za-z0-9-]{2,59})$")

_DISPOSABLE_DOMAINS = {
    "10minutemail.com", "guerrillamail.com", "mailinator.com", "tempmail.com",
    "temp-mail.org", "yopmail.com", "throwawaymail.com", "trashmail.com",
    "sharklasers.com", "getnada.com", "dispostable.com", "mohmal.com",
}

_FREE_PROVIDERS = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com",
    "yahoo.com", "icloud.com", "me.com", "proton.me", "protonmail.com",
    "mail.ru", "bk.ru", "list.ru", "inbox.ru", "yandex.ru", "ya.ru", "rambler.ru", "ukr.net",
}


async def _dns_email_checks(session: aiohttp.ClientSession, email: str) -> dict[str, Any]:
    local_part, domain = email.rsplit("@", 1)
    domain_l = domain.lower()
    doh_headers = {"Accept": "application/dns-json"}

    out_mx, out_txt, out_dm = await asyncio.gather(
        fetch_json_ex(session, "https://cloudflare-dns.com/dns-query", headers=doh_headers, params={"name": domain_l, "type": "MX"}),
        fetch_json_ex(session, "https://cloudflare-dns.com/dns-query", headers=doh_headers, params={"name": domain_l, "type": "TXT"}),
        fetch_json_ex(session, "https://cloudflare-dns.com/dns-query", headers=doh_headers, params={"name": f"_dmarc.{domain_l}", "type": "TXT"}),
    )

    mx_records = [
        a.get("data", "") for a in (out_mx.payload.get("Answer", []) if out_mx.status == 200 and isinstance(out_mx.payload, dict) else [])
        if a.get("data")
    ]
    spf_records = [
        str(ans.get("data", "")).strip('"')
        for ans in (out_txt.payload.get("Answer", []) if out_txt.status == 200 and isinstance(out_txt.payload, dict) else [])
        if "v=spf1" in str(ans.get("data", "")).lower()
    ]
    dmarc_records = [
        str(ans.get("data", "")).strip('"')
        for ans in (out_dm.payload.get("Answer", []) if out_dm.status == 200 and isinstance(out_dm.payload, dict) else [])
        if "v=dmarc1" in str(ans.get("data", "")).lower()
    ]

    return make_result(
        "Email Syntax & DNS (MX / SPF / DMARC)",
        "ok",
        data={
            "Локальная часть": local_part,
            "Домен": domain_l,
            "Одноразовый домен": domain_l in _DISPOSABLE_DOMAINS,
            "Бесплатный провайдер": domain_l in _FREE_PROVIDERS,
            "MX записи": mx_records or ["Не найдены"],
            "SPF": spf_records or ["Отсутствует"],
            "DMARC": dmarc_records or ["Отсутствует"],
        },
        url=out_mx.url,
        raw={"mx": out_mx.payload, "txt": out_txt.payload, "dmarc": out_dm.payload},
        duration_ms=max(out_mx.duration_ms, out_txt.duration_ms, out_dm.duration_ms),
    )


def _parse_gravatar(data: dict[str, Any]) -> dict[str, Any] | tuple[str, dict[str, Any], str | None]:
    entries = data.get("entry") or []
    if not entries:
        return "not_found", {}, "Пустой ответ Gravatar"
    profile = entries[0]
    accounts = [f"{a.get('shortname')}: {a.get('url')}" for a in profile.get("accounts", [])]
    return {
        "Никнейм": profile.get("preferredUsername"),
        "Отображаемое имя": profile.get("displayName"),
        "Профиль": profile.get("profileUrl"),
        "Локация": profile.get("currentLocation"),
        "О себе": profile.get("aboutMe"),
        "Связанные аккаунты": accounts,
    }


async def _gravatar_lookup(session: aiohttp.ClientSession, email: str) -> dict[str, Any]:
    sha256_hash = hashlib.sha256(email.strip().lower().encode("utf-8")).hexdigest()
    return await query_json_source(
        session,
        source="Gravatar",
        url=f"https://en.gravatar.com/{sha256_hash}.json",
        not_found_error="Профиль Gravatar не найден",
        parser=_parse_gravatar,
    )


def _parse_github_email(data: dict[str, Any]) -> dict[str, Any] | tuple[str, dict[str, Any], str | None]:
    items = data.get("items") or []
    if not items:
        return "not_found", {}, "Аккаунты GitHub с публичным email не найдены"
    users = [{"login": u.get("login"), "url": u.get("html_url"), "type": u.get("type")} for u in items[:10]]
    return {"Найдено аккаунтов": data.get("total_count", len(users)), "Профили": users}


async def _github_email_search(session: aiohttp.ClientSession, email: str, cfg: Config) -> dict[str, Any]:
    return await query_json_source(
        session,
        source="GitHub Email Search",
        url="https://api.github.com/search/users",
        cfg=cfg,
        key_name="GITHUB_TOKEN",
        key_required=False,
        headers=lambda k: {"Accept": "application/vnd.github+json", **({"Authorization": f"Bearer {k}"} if k else {})},
        params={"q": f"{email} in:email"},
        anon_403_error="Превышен анонимный лимит GitHub Search API (HTTP 403). Добавьте GITHUB_TOKEN для повышения лимита.",
        parser=_parse_github_email,
    )


async def _emailrep(session: aiohttp.ClientSession, email: str, cfg: Config) -> dict[str, Any]:
    def _parse(data: dict[str, Any]) -> dict[str, Any]:
        details = data.get("details") or {}
        return {
            "Репутация": data.get("reputation"),
            "Подозрительный": data.get("suspicious"),
            "Упоминаний": data.get("references"),
            "Утечки данных": details.get("data_breach"),
            "Утечка паролей": details.get("credentials_leaked"),
            "Спам / Blacklist": details.get("blacklisted"),
            "Одноразовый": details.get("disposable"),
            "Найденные профили": details.get("profiles") or [],
            "Первое появление": details.get("first_seen"),
            "Последнее появление": details.get("last_seen"),
        }

    return await query_json_source(
        session,
        source="EmailRep.io",
        url=f"https://emailrep.io/{quote(email, safe='')}",
        fallback_url="https://emailrep.io/",
        cfg=cfg,
        key_name="EMAILREP_API_KEY",
        key_required=True,
        headers=lambda k: {"User-Agent": "LOsint-OSINT-Tool", "Key": k},
        parser=_parse,
    )


async def _hibp(session: aiohttp.ClientSession, email: str, cfg: Config) -> dict[str, Any]:
    def _parse(data: list[dict[str, Any]]) -> dict[str, Any]:
        breaches = [
            {
                "name": b.get("Name"),
                "date": b.get("BreachDate"),
                "domain": b.get("Domain"),
                "data_classes": ", ".join((b.get("DataClasses") or [])[:4]),
            }
            for b in data
        ]
        return {"Всего утечек": len(breaches), "Список утечек": breaches}

    return await query_json_source(
        session,
        source="Have I Been Pwned",
        url=f"https://haveibeenpwned.com/api/v3/breachedaccount/{quote(email, safe='')}",
        fallback_url="https://haveibeenpwned.com/",
        cfg=cfg,
        key_name="HIBP_API_KEY",
        key_required=True,
        headers=lambda k: {"hibp-api-key": k, "user-agent": "LOsint-OSINT-Toolkit"},
        params={"truncateResponse": "false"},
        expected_type=list,
        not_found_ok_data={"Утечки": "Не обнаружено (чисто)"},
        parser=_parse,
    )


async def _hunter_email(session: aiohttp.ClientSession, email: str, cfg: Config) -> dict[str, Any]:
    def _parse(data: dict[str, Any]) -> dict[str, Any]:
        d = data.get("data") or {}
        return {
            "Статус": d.get("status"),
            "Результат": d.get("result"),
            "Score": d.get("score"),
            "SMTP проверка": d.get("smtp_check"),
            "MX записи": d.get("mx_records"),
            "Одноразовый": d.get("disposable"),
            "Webmail": d.get("webmail"),
            "Источников найдено": len(d.get("sources") or []),
        }

    return await query_json_source(
        session,
        source="Hunter.io",
        url="https://api.hunter.io/v2/email-verifier",
        cfg=cfg,
        key_name="HUNTER_API_KEY",
        key_required=True,
        params=lambda k: {"email": email, "api_key": k},
        parser=_parse,
    )


async def _abstract_email(session: aiohttp.ClientSession, email: str, cfg: Config) -> dict[str, Any]:
    return await query_json_source(
        session,
        source="AbstractAPI Email",
        url="https://emailvalidation.abstractapi.com/v1/",
        cfg=cfg,
        key_name="ABSTRACT_EMAIL_API_KEY",
        key_required=True,
        params=lambda k: {"api_key": k, "email": email},
        parser=lambda data: {
            "Доставляемость": data.get("deliverability"),
            "Quality Score": data.get("quality_score"),
            "Валидный формат": (data.get("is_valid_format") or {}).get("value"),
            "Одноразовый": (data.get("is_disposable_email") or {}).get("value"),
            "Ролевой ящик": (data.get("is_role_email") or {}).get("value"),
            "SMTP валиден": (data.get("is_smtp_valid") or {}).get("value"),
        },
    )


async def _leakcheck(session: aiohttp.ClientSession, email: str, cfg: Config) -> dict[str, Any]:
    def _parse(data: dict[str, Any]) -> dict[str, Any]:
        entries = data.get("result") or []
        sources = [
            {"source": (e.get("source") or {}).get("name"), "date": (e.get("source") or {}).get("breach_date")}
            for e in entries[:15]
        ]
        return {"Найдено записей": data.get("found", 0), "Источники утечек": sources}

    return await query_json_source(
        session,
        source="LeakCheck",
        url=f"https://leakcheck.io/api/v2/query/{quote(email, safe='')}",
        fallback_url="https://leakcheck.io/",
        cfg=cfg,
        key_name="LEAKCHECK_API_KEY",
        key_required=True,
        headers=lambda k: {"X-API-Key": k},
        parser=_parse,
    )


async def investigate_email(raw_email: str, cfg: Config) -> list[dict[str, Any]]:
    email = raw_email.strip()
    if "@" in email:
        local_part, domain_part = email.rsplit("@", 1)
        try:
            email = f"{local_part}@{domain_part.lower().encode('idna').decode('ascii')}"
        except UnicodeError:
            pass
    if not _EMAIL_RE.match(email):
        return [make_result("Validation", "error", error="Некорректный формат email-адреса")]

    async with aiohttp.ClientSession(timeout=DEFAULT_TIMEOUT) as session:
        return await run_tasks(
            [
                SourceTask("Email Syntax & DNS (MX / SPF / DMARC)", lambda: _dns_email_checks(session, email)),
                SourceTask("Gravatar", lambda: _gravatar_lookup(session, email)),
                SourceTask("GitHub Email Search", lambda: _github_email_search(session, email, cfg)),
                SourceTask("EmailRep.io", lambda: _emailrep(session, email, cfg)),
                SourceTask("Have I Been Pwned", lambda: _hibp(session, email, cfg)),
                SourceTask("Hunter.io", lambda: _hunter_email(session, email, cfg)),
                SourceTask("AbstractAPI Email", lambda: _abstract_email(session, email, cfg)),
                SourceTask("LeakCheck", lambda: _leakcheck(session, email, cfg)),
            ],
            stage="email",
            target=email,
        )
