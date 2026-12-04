"""Automated Google Dorks OSINT module."""

from __future__ import annotations

import asyncio
import html
import re
import time
from typing import Any
from urllib.parse import parse_qs, quote_plus, unquote, urlparse, urlsplit

import aiohttp

from losint.config import Config
from losint.modules.domain import normalize_domain
from losint.modules.base import (
    DEFAULT_TIMEOUT,
    SourceTask,
    fetch_json_ex,
    format_api_error,
    make_result,
    no_key_result,
    run_tasks,
)

_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.(?:[A-Za-z]{2,63}|xn--[A-Za-z0-9-]{2,59})$")
_PHONE_RE = re.compile(r"^\+?\d[\d\s\-()]{6,18}\d$")
_DOMAIN_RE = re.compile(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+(?:[a-zA-Z]{2,63}|xn--[a-zA-Z0-9-]{2,59})$")

_DDG_LINK_RE = re.compile(
    r'<a[^>]+class="result__a"[^>]+href="([^"]+)"[^>]*>(.*?)</a>',
    re.IGNORECASE | re.DOTALL,
)
_TAG_RE = re.compile(r"<[^>]+>")


def detect_target_kind(target: str) -> str:
    t = target.strip()
    if _EMAIL_RE.match(t):
        return "email"
    if _PHONE_RE.match(t):
        return "phone"
    if _DOMAIN_RE.match(t.lower()):
        return "domain"
    return "general"


def build_dorks(target: str, preset: str = "1") -> list[tuple[str, str]]:
    """Build curated OSINT dork queries: returns list of (label, query)."""
    t = target.strip()
    kind = detect_target_kind(t)

    if preset == "2":  # Соцсети и упоминания
        return [
            ("Соцсети (VK/TG/IG/X)", f'"{t}" (site:t.me OR site:vk.com OR site:instagram.com OR site:x.com)'),
            ("Форумы и блоги", f'"{t}" (site:reddit.com OR site:habr.com OR site:pikabu.ru OR site:medium.com)'),
            ("GitHub / Pastebin", f'"{t}" (site:github.com OR site:pastebin.com OR site:gitlab.com)'),
            ("Точное упоминание", f'"{t}"'),
        ]

    if preset == "3":  # Документы и утечки
        return [
            ("Документы (PDF/DOCX/XLSX)", f'"{t}" (filetype:pdf OR filetype:docx OR filetype:xlsx OR filetype:csv)'),
            ("Тексты и логи (TXT/LOG/SQL)", f'"{t}" (filetype:txt OR filetype:log OR filetype:sql OR filetype:json)'),
            ("Пасты и утечки", f'"{t}" (site:pastebin.com OR site:ghostbin.com OR site:github.com "password" OR "leak")'),
            ("Индексы директорий", f'intitle:"index of" "{t}"'),
        ]

    if preset == "4":  # Домен / админки / конфиги
        dom = normalize_domain(t) or t.lower()
        return [
            ("Поддомены", f"site:*.{dom} -www.{dom}"),
            ("Панели входа / админки", f"site:{dom} (inurl:admin OR inurl:login OR inurl:dashboard OR inurl:panel)"),
            ("Конфиги и бэкапы", f"site:{dom} (ext:env OR ext:bak OR ext:sql OR ext:log OR ext:xml OR ext:conf)"),
            ("Документы на домене", f"site:{dom} (filetype:pdf OR filetype:xlsx OR filetype:docx)"),
            ("Открытые директории", f'site:{dom} intitle:"index of"'),
        ]

    # Preset 1: Авто-подбор по типу цели
    if kind == "phone":
        digits = re.sub(r"\D", "", t)
        alt = f"+{digits}"
        return [
            ("Точное совпадение", f'"{alt}" OR "{digits}"'),
            ("Соцсети и мессенджеры", f'("{alt}" OR "{digits}") (site:t.me OR site:vk.com OR site:facebook.com OR site:instagram.com)'),
            ("Объявления и отзывы", f'("{alt}" OR "{digits}") (site:avito.ru OR site:olx.ua OR site:truecaller.com OR "отзывы")'),
            ("Документы и таблицы", f'("{alt}" OR "{digits}") (filetype:pdf OR filetype:xlsx OR filetype:docx OR filetype:txt)'),
        ]

    if kind == "email":
        local_part = t.split("@")[0]
        return [
            ("Точное упоминание email", f'"{t}"'),
            ("Утечки и пасты", f'"{t}" (site:pastebin.com OR site:github.com OR filetype:txt OR filetype:sql)'),
            ("Документы (PDF/DOC/XLS)", f'"{t}" (filetype:pdf OR filetype:docx OR filetype:xlsx OR filetype:csv)'),
            ("Связанный никнейм", f'"{local_part}" (site:github.com OR site:reddit.com OR site:t.me OR site:vk.com)'),
        ]

    if kind == "domain":
        dom = t.lower()
        return [
            ("Поддомены", f"site:*.{dom} -www.{dom}"),
            ("Админки и логины", f"site:{dom} (inurl:admin OR inurl:login OR inurl:wp-admin OR inurl:signin)"),
            ("Чувствительные файлы", f"site:{dom} (ext:env OR ext:sql OR ext:bak OR ext:log OR ext:json)"),
            ("Документы", f"site:{dom} (filetype:pdf OR filetype:docx OR filetype:xlsx)"),
        ]

    return [
        ("Точное совпадение", f'"{t}"'),
        ("Соцсети", f'"{t}" (site:t.me OR site:vk.com OR site:instagram.com OR site:x.com OR site:reddit.com)'),
        ("Код и пасты", f'"{t}" (site:github.com OR site:gitlab.com OR site:pastebin.com)'),
        ("Документы (PDF/DOCX)", f'"{t}" (filetype:pdf OR filetype:docx OR filetype:xlsx)'),
    ]


def _extract_ddg_url(raw_href: str) -> str:
    href = html.unescape(raw_href)
    if "uddg=" in href:
        qs = parse_qs(urlparse(href).query)
        if "uddg" in qs and qs["uddg"]:
            return unquote(qs["uddg"][0])
    if href.startswith("//"):
        return "https:" + href
    return href


async def _ddg_dork_search(
    session: aiohttp.ClientSession,
    dorks: list[tuple[str, str]],
) -> dict[str, Any]:
    """Automatically execute dork queries via DuckDuckGo HTML endpoint (no API key required)."""
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
        ),
        "Accept-Language": "ru-RU,ru;q=0.9,en-US;q=0.8,en;q=0.7",
    }
    started = time.perf_counter()

    async def _run_one(label: str, query: str) -> tuple[list[dict[str, str]], str | None]:
        try:
            async with session.post(
                "https://html.duckduckgo.com/html/",
                data={"q": query},
                headers=headers,
                timeout=aiohttp.ClientTimeout(total=10, connect=5),
            ) as resp:
                if resp.status in (202, 403, 429):
                    return [], f"HTTP {resp.status} — DuckDuckGo ограничил авто-поиск (капча/лимит)"
                if resp.status != 200:
                    return [], f"HTTP {resp.status}"
                body = await resp.text(errors="replace")
                lower = body.lower()
                if "anomaly.js" in lower or "captcha" in lower or "botnet" in lower:
                    return [], "DuckDuckGo запросил капчу при автоматическом поиске"
                found: list[dict[str, str]] = []
                for href, raw_title in _DDG_LINK_RE.findall(body)[:4]:
                    url = _extract_ddg_url(href)
                    title = html.unescape(_TAG_RE.sub("", raw_title)).strip()
                    if url.startswith("http") and title:
                        found.append({"title": f"[{label}] {title}", "link": url})
                return found, None
        except asyncio.TimeoutError:
            return [], "Превышено время ожидания (timeout)"
        except Exception as exc:
            return [], f"Сетевая ошибка ({type(exc).__name__})"

    batches = await asyncio.gather(*[_run_one(lbl, q) for lbl, q in dorks])
    elapsed = int((time.perf_counter() - started) * 1000)
    seen: set[str] = set()
    hits: list[dict[str, str]] = []
    errors: list[str] = []
    for found_list, err in batches:
        if err and err not in errors:
            errors.append(err)
        for item in found_list:
            if item["link"] not in seen:
                seen.add(item["link"])
                hits.append(item)

    if not hits and errors:
        return make_result(
            "Авто-поиск по доркам (DuckDuckGo)",
            "error",
            data={"Выполнено запросов": len(dorks), "Найдено ссылок": 0, "Найденные результаты": []},
            error=f"{errors[0]}. Откройте готовые ссылки Google вручную.",
            url="https://html.duckduckgo.com/html/",
            raw={"errors": errors},
            duration_ms=elapsed,
        )

    return make_result(
        "Авто-поиск по доркам (DuckDuckGo)",
        "ok" if hits else "not_found",
        data={
            "Выполнено запросов": len(dorks),
            "Найдено ссылок": len(hits),
            "Найденные результаты": hits,
        },
        error=None if hits else "Авто-поиск не вернул ссылок; откройте готовые Google-ссылки ниже",
        url="https://html.duckduckgo.com/html/",
        raw={"hits": hits, "errors": errors},
        duration_ms=elapsed,
    )


async def _serpapi_dork_search(
    session: aiohttp.ClientSession,
    dorks: list[tuple[str, str]],
    cfg: Config,
) -> dict[str, Any]:
    key = cfg.get("SERPAPI_API_KEY")
    if not key:
        return no_key_result("SerpAPI (Google Dorks)", "SERPAPI_API_KEY", url="https://serpapi.com/")

    hits: list[dict[str, str]] = []
    seen: set[str] = set()
    errors: list[str] = []
    started = time.perf_counter()

    for label, query in dorks[:3]:
        out = await fetch_json_ex(
            session,
            "https://serpapi.com/search.json",
            params={"engine": "google", "q": query, "num": 5, "api_key": key},
        )
        if out.status == 200 and isinstance(out.payload, dict):
            for r in (out.payload.get("organic_results") or [])[:5]:
                link = r.get("link") or ""
                if link and link not in seen:
                    seen.add(link)
                    hits.append({"title": f"[{label}] {r.get('title', '')}", "link": link})
        else:
            msg = format_api_error(out.status, out.error, key_name="SERPAPI_API_KEY", requires_key=True, retry_after=out.retry_after)
            if msg not in errors:
                errors.append(msg)
            if out.status in (401, 403, 429):
                break

    elapsed = int((time.perf_counter() - started) * 1000)
    if not hits and errors:
        return make_result(
            "SerpAPI (Google Dorks)",
            "error",
            error=errors[0],
            requires_key=True,
            key_name="SERPAPI_API_KEY",
            url="https://serpapi.com/search.json",
            raw={"errors": errors},
            duration_ms=elapsed,
        )

    return make_result(
        "SerpAPI (Google Dorks)",
        "ok" if hits else "not_found",
        data={"Найдено в Google": len(hits), "Результаты": hits},
        error=None if hits else "В Google по данным доркам ничего не найдено",
        requires_key=True,
        key_name="SERPAPI_API_KEY",
        url="https://serpapi.com/search.json",
        raw={"hits": hits},
        duration_ms=elapsed,
    )


def _sanitize_search_matches(hits: list[dict[str, str]]) -> list[dict[str, str]]:
    matches: list[dict[str, str]] = []
    seen: set[str] = set()
    for hit in hits:
        title = hit.get("title")
        link = hit.get("link")
        if not isinstance(title, str) or not title.strip() or not isinstance(link, str) or link in seen:
            continue
        try:
            url = urlsplit(link)
        except ValueError:
            continue
        if url.scheme not in ("http", "https") or not url.hostname or url.username is not None:
            continue
        seen.add(link)
        matches.append({"title": title[:200], "url": link})
    return matches


async def search_public_mentions(phrases: list[str], cfg: Config) -> dict[str, Any]:
    """Search public web mentions via DuckDuckGo (and SerpAPI fallback), preserving error states."""
    links: list[dict[str, str]] = []
    for index, query in enumerate(phrases, start=1):
        encoded = quote_plus(query)
        suffix = f" · запрос {index}" if len(phrases) > 1 else ""
        links.extend([
            {"title": f"Google{suffix}", "url": f"https://www.google.com/search?q={encoded}"},
            {"title": f"DuckDuckGo{suffix}", "url": f"https://duckduckgo.com/?q={encoded}"},
        ])
    queries = [(f"Запрос {index}", query) for index, query in enumerate(phrases, start=1)]
    source = "DuckDuckGo"
    ddg_error: str | None = None
    serp_error: str | None = None

    async with aiohttp.ClientSession(timeout=DEFAULT_TIMEOUT) as session:
        ddg_res = await _ddg_dork_search(session, queries)
        if ddg_res.get("status") == "error":
            ddg_error = str(ddg_res.get("error") or "")
        matches = _sanitize_search_matches((ddg_res.get("data") or {}).get("Найденные результаты", []))

        if not matches and cfg.has("SERPAPI_API_KEY"):
            source = "Google через SerpAPI"
            serp_res = await _serpapi_dork_search(session, queries, cfg)
            if serp_res.get("status") == "error":
                serp_error = str(serp_res.get("error") or "")
            matches = _sanitize_search_matches((serp_res.get("data") or {}).get("Результаты", []))

    if matches:
        status = "ok"
        summary = f"{source} · запросов — {len(phrases)} · ссылок из выдачи — {len(matches)}."
        err_msg = None
    elif serp_error or ddg_error:
        status = "error"
        err_msg = serp_error or ddg_error
        summary = f"{err_msg} Откройте готовые ссылки ниже для ручной проверки."
    else:
        status = "not_found"
        err_msg = None
        summary = "Автоматический поиск не вернул ссылок. Тот же запрос можно открыть вручную."

    return {
        "status": status,
        "error": err_msg,
        "mentions": summary,
        "matches": matches,
        "links": links,
        "queries": phrases,
    }


async def investigate_dorks(raw_target: str, cfg: Config, preset: str = "1") -> list[dict[str, Any]]:
    target = raw_target.strip()
    if len(target) < 2:
        return [make_result("Validation", "error", error="Введите цель длиной от 2 символов")]

    dorks = build_dorks(target, preset=preset)
    google_links = [
        {
            "title": label,
            "query": query,
            "url": f"https://www.google.com/search?q={quote_plus(query)}",
        }
        for label, query in dorks
    ]

    async def _generated() -> dict[str, Any]:
        return make_result(
            "Сгенерированные Google Dorks",
            "ok",
            data={
                "Тип цели": detect_target_kind(target),
                "Всего дорков": len(google_links),
                "Готовые ссылки": google_links,
            },
            url=google_links[0]["url"] if google_links else "",
            raw={"dorks": google_links},
        )

    async with aiohttp.ClientSession(timeout=DEFAULT_TIMEOUT) as session:
        return await run_tasks(
            [
                SourceTask("Сгенерированные Google Dorks", _generated),
                SourceTask("Авто-поиск по доркам (DuckDuckGo)", lambda: _ddg_dork_search(session, dorks)),
                SourceTask("SerpAPI (Google Dorks)", lambda: _serpapi_dork_search(session, dorks, cfg)),
            ],
            stage="dorks",
            target=target,
        )
