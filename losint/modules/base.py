"""Shared async HTTP helpers and normalized result builders."""

from __future__ import annotations

import asyncio
from typing import Any, Awaitable

import aiohttp

DEFAULT_USER_AGENT = "LOsint/1.0 (OSINT Automation Toolkit; +https://github.com/)"
DEFAULT_TIMEOUT = aiohttp.ClientTimeout(total=15, connect=6)


def make_result(
    source: str,
    status: str,
    data: dict[str, Any] | None = None,
    error: str | None = None,
    requires_key: bool = False,
    key_name: str = "",
) -> dict[str, Any]:
    """Build a uniform result dictionary for UI rendering and JSON export."""
    return {
        "source": source,
        "status": status,  # "ok" | "not_found" | "no_key" | "error"
        "requires_key": requires_key,
        "key_name": key_name,
        "data": data or {},
        "error": error,
    }


def no_key_result(source: str, key_name: str) -> dict[str, Any]:
    return make_result(
        source=source,
        status="no_key",
        error=f"Не задан API ключ ({key_name})",
        requires_key=True,
        key_name=key_name,
    )


def _clean_http_error(status: int, body: str) -> str:
    """Turn raw HTTP/HTML error responses into concise, readable Russian messages."""
    lower = body.lower()
    if status == 401:
        return "HTTP 401 — неверный или истёкший API ключ"
    if status == 403:
        if "<html" in lower or "<body" in lower or "cloudflare" in lower or "blocked" in lower:
            return "HTTP 403 — доступ ограничен сервисом (антибот / блокировка)"
        return "HTTP 403 — доступ запрещён"
    if status == 404:
        return "HTTP 404 — данные не найдены"
    if status == 429:
        return "HTTP 429 — превышен лимит запросов (rate limit)"
    if status >= 500:
        return f"HTTP {status} — временная ошибка на стороне сервера"
    if "<html" in lower or "<body" in lower or "<style" in lower or "<!doctype" in lower:
        return f"HTTP {status} — сервер вернул HTML вместо JSON"
    snippet = " ".join(body.split())[:100]
    return f"HTTP {status}: {snippet}" if snippet else f"HTTP {status}"


async def fetch_json(
    session: aiohttp.ClientSession,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    params: dict[str, Any] | None = None,
    timeout_sec: float = 12.0,
) -> tuple[int, Any, str | None]:
    """Perform an async GET request and decode JSON safely."""
    merged_headers = {"User-Agent": DEFAULT_USER_AGENT, "Accept": "application/json"}
    if headers:
        merged_headers.update(headers)
    try:
        async with session.get(
            url,
            headers=merged_headers,
            params=params,
            timeout=aiohttp.ClientTimeout(total=timeout_sec),
        ) as resp:
            status = resp.status
            try:
                payload = await resp.json(content_type=None)
            except Exception:
                text = await resp.text(errors="replace")
                return status, None, _clean_http_error(status, text)
            return status, payload, None
    except asyncio.TimeoutError:
        return 0, None, "Превышено время ожидания (timeout)"
    except aiohttp.ClientError as exc:
        return 0, None, f"Сетевая ошибка ({type(exc).__name__})"
    except (UnicodeError, ValueError) as exc:
        return 0, None, f"Некорректный ответ источника ({type(exc).__name__})"


async def run_tasks(tasks: list[Awaitable[dict[str, Any]]]) -> list[dict[str, Any]]:
    """Run all OSINT checks concurrently and catch any unexpected exception."""
    raw = await asyncio.gather(*tasks, return_exceptions=True)
    out: list[dict[str, Any]] = []
    for item in raw:
        if isinstance(item, Exception):
            out.append(make_result("Internal", "error", error=str(item)))
        else:
            out.append(item)
    return out
