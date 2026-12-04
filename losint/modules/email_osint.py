"""Tab 2: Email OSINT module."""

from __future__ import annotations

import hashlib
import re
from typing import Any
from urllib.parse import quote

import aiohttp

from losint.config import Config
from losint.modules.base import DEFAULT_TIMEOUT, fetch_json, make_result, no_key_result, run_tasks

_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")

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

    # Query MX and TXT (SPF/DMARC) via Cloudflare DoH
    mx_records: list[str] = []
    spf_records: list[str] = []
    dmarc_records: list[str] = []

    st_mx, data_mx, _ = await fetch_json(
        session,
        "https://cloudflare-dns.com/dns-query",
        headers={"Accept": "application/dns-json"},
        params={"name": domain_l, "type": "MX"},
    )
    if st_mx == 200 and isinstance(data_mx, dict):
        mx_records = [a.get("data", "") for a in data_mx.get("Answer", []) if a.get("data")]

    st_txt, data_txt, _ = await fetch_json(
        session,
        "https://cloudflare-dns.com/dns-query",
        headers={"Accept": "application/dns-json"},
        params={"name": domain_l, "type": "TXT"},
    )
    if st_txt == 200 and isinstance(data_txt, dict):
        for ans in data_txt.get("Answer", []):
            val = str(ans.get("data", "")).strip('"')
            if "v=spf1" in val.lower():
                spf_records.append(val)

    st_dm, data_dm, _ = await fetch_json(
        session,
        "https://cloudflare-dns.com/dns-query",
        headers={"Accept": "application/dns-json"},
        params={"name": f"_dmarc.{domain_l}", "type": "TXT"},
    )
    if st_dm == 200 and isinstance(data_dm, dict):
        for ans in data_dm.get("Answer", []):
            val = str(ans.get("data", "")).strip('"')
            if "v=dmarc1" in val.lower():
                dmarc_records.append(val)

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
    )


async def _gravatar_lookup(session: aiohttp.ClientSession, email: str) -> dict[str, Any]:
    md5_hash = hashlib.md5(email.strip().lower().encode("utf-8")).hexdigest()
    status, data, err = await fetch_json(session, f"https://en.gravatar.com/{md5_hash}.json")
    if status == 404:
        return make_result("Gravatar", "not_found", error="Профиль Gravatar не найден")
    if err or status != 200 or not isinstance(data, dict):
        return make_result("Gravatar", "error", error=err or f"HTTP {status}")

    entries = data.get("entry") or []
    if not entries:
        return make_result("Gravatar", "not_found", error="Пустой ответ Gravatar")

    profile = entries[0]
    accounts = [f"{a.get('shortname')}: {a.get('url')}" for a in profile.get("accounts", [])]
    return make_result(
        "Gravatar",
        "ok",
        data={
            "Никнейм": profile.get("preferredUsername"),
            "Отображаемое имя": profile.get("displayName"),
            "Профиль": profile.get("profileUrl"),
            "Локация": profile.get("currentLocation"),
            "О себе": profile.get("aboutMe"),
            "Связанные аккаунты": accounts,
        },
    )


async def _github_email_search(session: aiohttp.ClientSession, email: str, cfg: Config) -> dict[str, Any]:
    headers: dict[str, str] = {"Accept": "application/vnd.github+json"}
    token = cfg.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = f"Bearer {token}"

    status, data, err = await fetch_json(
        session,
        "https://api.github.com/search/users",
        headers=headers,
        params={"q": f"{email} in:email"},
    )
    if err or status != 200 or not isinstance(data, dict):
        return make_result("GitHub Email Search", "error", error=err or f"HTTP {status}")

    items = data.get("items") or []
    if not items:
        return make_result("GitHub Email Search", "not_found", error="Аккаунты GitHub с публичным email не найдены")

    users = [
        {"login": u.get("login"), "url": u.get("html_url"), "type": u.get("type")}
        for u in items[:10]
    ]
    return make_result(
        "GitHub Email Search",
        "ok",
        data={"Найдено аккаунтов": data.get("total_count", len(users)), "Профили": users},
    )


async def _emailrep(session: aiohttp.ClientSession, email: str, cfg: Config) -> dict[str, Any]:
    key = cfg.get("EMAILREP_API_KEY")
    headers: dict[str, str] = {"User-Agent": "LOsint-OSINT-Tool"}
    if key:
        headers["Key"] = key

    status, data, err = await fetch_json(
        session,
        f"https://emailrep.io/{quote(email)}",
        headers=headers,
    )
    if status == 429:
        if not key:
            return no_key_result("EmailRep.io", "EMAILREP_API_KEY")
        return make_result("EmailRep.io", "error", error="Превышен лимит запросов (429)", requires_key=True, key_name="EMAILREP_API_KEY")
    if err or status != 200 or not isinstance(data, dict):
        return make_result("EmailRep.io", "error", error=err or f"HTTP {status}", requires_key=bool(key), key_name="EMAILREP_API_KEY")

    details = data.get("details") or {}
    return make_result(
        "EmailRep.io",
        "ok",
        data={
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
        },
        requires_key=bool(key),
        key_name="EMAILREP_API_KEY",
    )


async def _hibp(session: aiohttp.ClientSession, email: str, cfg: Config) -> dict[str, Any]:
    key = cfg.get("HIBP_API_KEY")
    if not key:
        return no_key_result("Have I Been Pwned", "HIBP_API_KEY")

    status, data, err = await fetch_json(
        session,
        f"https://haveibeenpwned.com/api/v3/breachedaccount/{quote(email)}",
        headers={"hibp-api-key": key, "user-agent": "LOsint-OSINT-Toolkit"},
        params={"truncateResponse": "false"},
    )
    if status == 404:
        return make_result("Have I Been Pwned", "ok", data={"Утечки": "Не обнаружено (чисто)"}, requires_key=True, key_name="HIBP_API_KEY")
    if err or status != 200 or not isinstance(data, list):
        return make_result("Have I Been Pwned", "error", error=err or f"HTTP {status}", requires_key=True, key_name="HIBP_API_KEY")

    breaches = [
        {
            "name": b.get("Name"),
            "date": b.get("BreachDate"),
            "domain": b.get("Domain"),
            "data_classes": ", ".join((b.get("DataClasses") or [])[:4]),
        }
        for b in data
    ]
    return make_result(
        "Have I Been Pwned",
        "ok",
        data={"Всего утечек": len(breaches), "Список утечек": breaches},
        requires_key=True,
        key_name="HIBP_API_KEY",
    )


async def _hunter_email(session: aiohttp.ClientSession, email: str, cfg: Config) -> dict[str, Any]:
    key = cfg.get("HUNTER_API_KEY")
    if not key:
        return no_key_result("Hunter.io", "HUNTER_API_KEY")

    status, data, err = await fetch_json(
        session,
        "https://api.hunter.io/v2/email-verifier",
        params={"email": email, "api_key": key},
    )
    if err or status != 200 or not isinstance(data, dict):
        return make_result("Hunter.io", "error", error=err or f"HTTP {status}", requires_key=True, key_name="HUNTER_API_KEY")

    d = data.get("data") or {}
    return make_result(
        "Hunter.io",
        "ok",
        data={
            "Статус": d.get("status"),
            "Результат": d.get("result"),
            "Score": d.get("score"),
            "SMTP проверка": d.get("smtp_check"),
            "MX записи": d.get("mx_records"),
            "Одноразовый": d.get("disposable"),
            "Webmail": d.get("webmail"),
            "Источников найдено": len(d.get("sources") or []),
        },
        requires_key=True,
        key_name="HUNTER_API_KEY",
    )


async def _abstract_email(session: aiohttp.ClientSession, email: str, cfg: Config) -> dict[str, Any]:
    key = cfg.get("ABSTRACT_EMAIL_API_KEY")
    if not key:
        return no_key_result("AbstractAPI Email", "ABSTRACT_EMAIL_API_KEY")

    status, data, err = await fetch_json(
        session,
        "https://emailvalidation.abstractapi.com/v1/",
        params={"api_key": key, "email": email},
    )
    if err or status != 200 or not isinstance(data, dict):
        return make_result("AbstractAPI Email", "error", error=err or f"HTTP {status}", requires_key=True, key_name="ABSTRACT_EMAIL_API_KEY")

    return make_result(
        "AbstractAPI Email",
        "ok",
        data={
            "Доставляемость": data.get("deliverability"),
            "Quality Score": data.get("quality_score"),
            "Валидный формат": (data.get("is_valid_format") or {}).get("value"),
            "Одноразовый": (data.get("is_disposable_email") or {}).get("value"),
            "Ролевой ящик": (data.get("is_role_email") or {}).get("value"),
            "SMTP валиден": (data.get("is_smtp_valid") or {}).get("value"),
        },
        requires_key=True,
        key_name="ABSTRACT_EMAIL_API_KEY",
    )


async def _leakcheck(session: aiohttp.ClientSession, email: str, cfg: Config) -> dict[str, Any]:
    key = cfg.get("LEAKCHECK_API_KEY")
    if not key:
        return no_key_result("LeakCheck", "LEAKCHECK_API_KEY")

    status, data, err = await fetch_json(
        session,
        f"https://leakcheck.io/api/v2/query/{quote(email)}",
        headers={"X-API-Key": key},
    )
    if err or status != 200 or not isinstance(data, dict):
        return make_result("LeakCheck", "error", error=err or f"HTTP {status}", requires_key=True, key_name="LEAKCHECK_API_KEY")

    found = data.get("found", 0)
    entries = data.get("result") or []
    sources = [
        {"source": (e.get("source") or {}).get("name"), "date": (e.get("source") or {}).get("breach_date")}
        for e in entries[:15]
    ]
    return make_result(
        "LeakCheck",
        "ok",
        data={"Найдено записей": found, "Источники утечек": sources},
        requires_key=True,
        key_name="LEAKCHECK_API_KEY",
    )


async def investigate_email(raw_email: str, cfg: Config) -> list[dict[str, Any]]:
    email = raw_email.strip()
    if not _EMAIL_RE.match(email):
        return [make_result("Validation", "error", error="Некорректный формат email адреса")]

    async with aiohttp.ClientSession(timeout=DEFAULT_TIMEOUT) as session:
        return await run_tasks(
            [
                _dns_email_checks(session, email),
                _gravatar_lookup(session, email),
                _github_email_search(session, email, cfg),
                _emailrep(session, email, cfg),
                _hibp(session, email, cfg),
                _hunter_email(session, email, cfg),
                _abstract_email(session, email, cfg),
                _leakcheck(session, email, cfg),
            ]
        )
