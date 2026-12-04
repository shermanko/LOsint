"""Shared async HTTP helpers, SSRF guards, real-time progress reporting, and source runners."""

from __future__ import annotations

import asyncio
import inspect
import ipaddress
import json
import secrets
import socket
import time
from contextlib import contextmanager, suppress
from contextvars import ContextVar
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Awaitable, Callable, Iterator
from urllib.parse import urlencode

import aiohttp

from losint.config import Config, redact_secrets, redact_text, sanitize_url

DEFAULT_USER_AGENT = "LOsint/1.0 (OSINT Automation Toolkit; +https://github.com/)"
DEFAULT_TIMEOUT = aiohttp.ClientTimeout(total=15, connect=6)
MAX_RESPONSE_BYTES = 4 * 1024 * 1024  # 4 MiB safety cap against giant JSON/HTML dumps
_TRANSIENT_HTTP_STATUSES = frozenset({408, 502, 503, 504})
_TRANSIENT_CLIENT_ERRORS = (
    aiohttp.ServerConnectionError,
    aiohttp.ServerTimeoutError,
    aiohttp.ClientOSError,
    aiohttp.ClientPayloadError,
)
_BLOCKED_HOST_SUFFIXES = (".local", ".localhost", ".internal", ".home.arpa")

ProgressCallback = Callable[[dict[str, Any]], Any]
_PROGRESS_CB: ContextVar[ProgressCallback | None] = ContextVar("losint_progress_cb", default=None)

PROGRESS_LABELS: dict[str, str] = {
    "queued": "в очереди",
    "running": "проверяется",
    "ok": "найдено",
    "not_found": "нет данных",
    "no_key": "нужен ключ",
    "error": "ошибка",
}


@dataclass(frozen=True)
class FetchOutcome:
    status: int
    payload: Any
    error: str | None
    url: str
    duration_ms: int
    retry_after: str | None = None


TaskCallableOrCoro = Callable[[], Awaitable[dict[str, Any]]] | Awaitable[dict[str, Any]]


@dataclass(frozen=True)
class SourceTask:
    name: str
    coro: TaskCallableOrCoro
    stage: str = ""
    target: str = ""


def is_public_ip_address(value: str) -> bool:
    """Return True strictly for globally routable public IPv4/IPv6 addresses."""
    try:
        addr = ipaddress.ip_address(value)
    except ValueError:
        return False
    return bool(
        addr.is_global
        and not addr.is_loopback
        and not addr.is_private
        and not addr.is_link_local
        and not addr.is_multicast
        and not addr.is_reserved
        and not addr.is_unspecified
    )


async def verify_public_hostname(hostname: str, port: int = 443) -> str:
    """Resolve hostname and ensure every returned address is a public global IP (SSRF defense)."""
    host = hostname.strip().lower().rstrip(".")
    if not host or host == "localhost" or host.endswith(_BLOCKED_HOST_SUFFIXES):
        raise ValueError("Запросы к локальным и внутренним хостам запрещены.")
    try:
        # If hostname is already an IP literal, validate directly
        ipaddress.ip_address(host)
        if not is_public_ip_address(host):
            raise ValueError("Запросы к непубличным IP-адресам запрещены.")
        return host
    except ValueError as exc:
        if "запрещены" in str(exc):
            raise

    loop = asyncio.get_running_loop()
    try:
        infos = await loop.run_in_executor(
            None,
            lambda: socket.getaddrinfo(host, port, type=socket.SOCK_STREAM),
        )
    except socket.gaierror:
        raise ValueError("Не удалось разрешить DNS-имя хоста.") from None

    if not infos:
        raise ValueError("DNS не вернул адресов для хоста.")

    for info in infos:
        sockaddr = info[4]
        ip_str = str(sockaddr[0]).split("%")[0]
        if not is_public_ip_address(ip_str):
            raise ValueError("Домен указывает на внутренний или зарезервированный IP-адрес (SSRF заблокирован).")
    return host


def _retry_delay(attempt: int) -> float:
    return 0.3 * (attempt + 1) + (secrets.randbelow(120) / 1000.0)


@contextmanager
def progress_scope(callback: ProgressCallback | None) -> Iterator[None]:
    """Bind a progress callback for all nested OSINT checks in the current async context."""
    token = _PROGRESS_CB.set(callback)
    try:
        yield
    finally:
        _PROGRESS_CB.reset(token)


async def emit_progress(
    source: str,
    state: str,
    *,
    stage: str = "",
    target: str = "",
    detail: str = "",
    duration_ms: int | None = None,
    url: str = "",
) -> None:
    """Emit a real-time progress event to the active listener, if any."""
    cb = _PROGRESS_CB.get()
    if cb is None:
        return
    label = PROGRESS_LABELS.get(state, state)
    clean_detail = redact_text(detail) if detail else ""
    if state == "error" and clean_detail:
        label = clean_detail
    event = {
        "source": source,
        "state": state,
        "label": label,
        "stage": stage,
        "target": target,
        "detail": clean_detail,
        "duration_ms": duration_ms,
        "url": sanitize_url(url) if url else "",
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
    }
    res = cb(event)
    if inspect.isawaitable(res):
        await res


def _truncate_raw(value: Any, *, depth: int = 0) -> Any:
    """Bound raw source payloads so reports stay readable and compact."""
    if value is None or isinstance(value, (bool, int, float)):
        return value
    if isinstance(value, str):
        return value if len(value) <= 1200 else value[:1200] + "…"
    if depth >= 4:
        return "…"
    if isinstance(value, list):
        items = [_truncate_raw(v, depth=depth + 1) for v in value[:25]]
        if len(value) > 25:
            items.append(f"… (+{len(value) - 25})")
        return items
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for idx, (k, v) in enumerate(value.items()):
            if idx >= 40:
                out["_truncated"] = f"+{len(value) - 40} keys"
                break
            out[str(k)] = _truncate_raw(v, depth=depth + 1)
        return out
    return str(value)[:500]


def make_result(
    source: str,
    status: str,
    data: dict[str, Any] | None = None,
    error: str | None = None,
    requires_key: bool = False,
    key_name: str = "",
    *,
    url: str = "",
    raw: Any = None,
    checked_at: str | None = None,
    duration_ms: int | None = None,
) -> dict[str, Any]:
    """Build a uniform result dictionary for UI rendering and JSON/HTML export."""
    clean_url = sanitize_url(url) if url else ""
    clean_error = redact_text(error) if error else None
    clean_data = redact_secrets(data or {})
    clean_raw = redact_secrets(_truncate_raw(raw)) if raw is not None else None
    return {
        "source": source,
        "status": status,  # "ok" | "not_found" | "no_key" | "error"
        "checked_at": checked_at or datetime.now(timezone.utc).isoformat(),
        "duration_ms": duration_ms,
        "url": clean_url,
        "requires_key": requires_key,
        "key_name": key_name,
        "data": clean_data,
        "raw": clean_raw,
        "error": clean_error,
    }


def no_key_result(source: str, key_name: str, *, url: str = "") -> dict[str, Any]:
    return make_result(
        source=source,
        status="no_key",
        error=f"Не задан API-ключ ({key_name}). Добавьте его в разделе «API-ключи».",
        requires_key=True,
        key_name=key_name,
        url=url,
    )


def format_api_error(
    status: int,
    err: str | None,
    *,
    key_name: str = "",
    requires_key: bool = False,
    retry_after: str | None = None,
) -> str:
    """Return a clear Russian explanation for HTTP/API failures, especially key and limit errors."""
    if status == 401 and key_name:
        return f"Неверный или отозванный API-ключ ({key_name}). Проверьте ключ в разделе «API-ключи»."
    if status == 403 and requires_key and key_name:
        return f"Ключ {key_name} отклонён или тариф не поддерживает этот запрос (HTTP 403)."
    if status == 429:
        if retry_after:
            return f"Превышен лимит запросов (HTTP 429). Повторите через {retry_after} сек."
        return "Превышен лимит запросов (HTTP 429). Попробуйте позже или подключите API-ключ."
    return err or f"HTTP {status}"


def _clean_http_error(status: int, body: str, retry_after: str | None = None) -> str:
    """Turn raw HTTP/HTML error responses into concise, readable Russian messages."""
    lower = body.lower()
    if status == 401:
        return "HTTP 401 — неверный или истёкший API-ключ"
    if status == 403:
        if "<html" in lower or "<body" in lower or "cloudflare" in lower or "blocked" in lower:
            return "HTTP 403 — доступ ограничен сервисом (антибот / блокировка)"
        return "HTTP 403 — доступ запрещён"
    if status == 404:
        return "HTTP 404 — данные не найдены"
    if status == 429:
        if retry_after:
            return f"HTTP 429 — превышен лимит запросов (повторите через {retry_after} сек.)"
        return "HTTP 429 — превышен лимит запросов (rate limit)"
    if status >= 500:
        return f"HTTP {status} — временная ошибка на стороне сервера"
    if "<html" in lower or "<body" in lower or "<style" in lower or "<!doctype" in lower:
        return f"HTTP {status} — сервер вернул HTML вместо JSON"
    snippet = redact_text(" ".join(body.split())[:100])
    return f"HTTP {status}: {snippet}" if snippet else f"HTTP {status}"


def _build_full_url(url: str, params: dict[str, Any] | None) -> str:
    if not params:
        return sanitize_url(url)
    sep = "&" if "?" in url else "?"
    return sanitize_url(f"{url}{sep}{urlencode(params, doseq=True)}")


async def _read_json_bounded(resp: aiohttp.ClientResponse) -> tuple[Any, str | None]:
    """Decode JSON safely across chunked streams while guarding against multi-megabyte responses."""
    content = getattr(resp, "content", None)
    if content is not None and hasattr(content, "read"):
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = await content.read(65536)
            if not chunk:
                break
            total += len(chunk)
            if total > MAX_RESPONSE_BYTES:
                return None, "Ответ источника превысил допустимый размер (4 МБ)"
            chunks.append(chunk)
        raw_bytes = b"".join(chunks)
        text = raw_bytes.decode(resp.charset or "utf-8", errors="replace")
        try:
            return json.loads(text), None
        except ValueError:
            return None, text
    try:
        return await resp.json(content_type=None), None
    except Exception:
        text = await resp.text(errors="replace")
        return None, text


async def fetch_json_ex(
    session: aiohttp.ClientSession,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    params: dict[str, Any] | None = None,
    timeout_sec: float = 12.0,
    retries: int = 2,
) -> FetchOutcome:
    """Perform an async GET request with timeouts, jittered transient retries, and bounded JSON decoding."""
    merged_headers = {"User-Agent": DEFAULT_USER_AGENT, "Accept": "application/json"}
    if headers:
        merged_headers.update(headers)

    safe_url = _build_full_url(url, params)
    started = time.perf_counter()
    last_outcome: FetchOutcome | None = None

    for attempt in range(max(0, retries) + 1):
        try:
            async with session.get(
                url,
                headers=merged_headers,
                params=params,
                timeout=aiohttp.ClientTimeout(total=timeout_sec, connect=min(6.0, timeout_sec)),
            ) as resp:
                status = resp.status
                retry_after = resp.headers.get("Retry-After")
                final_url = sanitize_url(str(resp.url))
                elapsed = int((time.perf_counter() - started) * 1000)

                if status in _TRANSIENT_HTTP_STATUSES and attempt < retries:
                    await asyncio.sleep(_retry_delay(attempt))
                    continue

                payload, raw_err = await _read_json_bounded(resp)
                if raw_err is not None:
                    err_msg = (
                        raw_err
                        if raw_err.startswith("Ответ источника превысил")
                        else _clean_http_error(status, raw_err, retry_after=retry_after)
                    )
                    return FetchOutcome(
                        status=status,
                        payload=None,
                        error=err_msg,
                        url=final_url,
                        duration_ms=elapsed,
                        retry_after=retry_after,
                    )

                err = None
                if status == 429:
                    err = _clean_http_error(status, "", retry_after=retry_after)
                elif status == 401:
                    err = _clean_http_error(status, "")
                return FetchOutcome(
                    status=status,
                    payload=payload,
                    error=err,
                    url=final_url,
                    duration_ms=elapsed,
                    retry_after=retry_after,
                )
        except asyncio.TimeoutError:
            elapsed = int((time.perf_counter() - started) * 1000)
            last_outcome = FetchOutcome(0, None, "Превышено время ожидания (timeout)", safe_url, elapsed)
            if attempt < retries:
                await asyncio.sleep(_retry_delay(attempt))
                continue
            return last_outcome
        except _TRANSIENT_CLIENT_ERRORS as exc:
            elapsed = int((time.perf_counter() - started) * 1000)
            last_outcome = FetchOutcome(0, None, f"Сетевая ошибка ({type(exc).__name__})", safe_url, elapsed)
            if attempt < retries:
                await asyncio.sleep(_retry_delay(attempt))
                continue
            return last_outcome
        except aiohttp.ClientError as exc:
            elapsed = int((time.perf_counter() - started) * 1000)
            return FetchOutcome(0, None, f"Ошибка HTTP-клиента ({type(exc).__name__})", safe_url, elapsed)
        except (UnicodeError, ValueError) as exc:
            elapsed = int((time.perf_counter() - started) * 1000)
            return FetchOutcome(0, None, f"Некорректный ответ источника ({type(exc).__name__})", safe_url, elapsed)

    return last_outcome or FetchOutcome(0, None, "Неизвестная ошибка запроса", safe_url, 0)


async def fetch_json(
    session: aiohttp.ClientSession,
    url: str,
    *,
    headers: dict[str, str] | None = None,
    params: dict[str, Any] | None = None,
    timeout_sec: float = 12.0,
    retries: int = 2,
) -> tuple[int, Any, str | None]:
    """Backwards-compatible wrapper returning (status, payload, error)."""
    outcome = await fetch_json_ex(session, url, headers=headers, params=params, timeout_sec=timeout_sec, retries=retries)
    return outcome.status, outcome.payload, outcome.error


ParsedPayload = dict[str, Any] | tuple[str, dict[str, Any], str | None]


async def query_json_source(
    session: aiohttp.ClientSession,
    *,
    source: str,
    url: str | Callable[[str], str],
    parser: Callable[[Any], ParsedPayload],
    cfg: Config | None = None,
    key_name: str = "",
    key_required: bool = False,
    fallback_url: str = "",
    headers: dict[str, str] | Callable[[str], dict[str, str]] | None = None,
    params: dict[str, Any] | Callable[[str], dict[str, Any]] | None = None,
    expected_type: type | tuple[type, ...] = dict,
    not_found_error: str | None = None,
    not_found_ok_data: dict[str, Any] | None = None,
    anon_403_error: str | None = None,
    timeout_sec: float = 12.0,
    retries: int = 2,
) -> dict[str, Any]:
    """Unified JSON OSINT source runner eliminating duplicate key/error/metadata boilerplate."""
    key = cfg.get(key_name) if (cfg is not None and key_name) else ""
    if key_required and not key:
        ref_url = fallback_url or (url("") if callable(url) else url)
        return no_key_result(source, key_name, url=ref_url)

    has_key = key_required or bool(key)
    resolved_url = url(key) if callable(url) else url
    resolved_headers = headers(key) if callable(headers) else headers
    resolved_params = params(key) if callable(params) else params

    out = await fetch_json_ex(
        session,
        resolved_url,
        headers=resolved_headers,
        params=resolved_params,
        timeout_sec=timeout_sec,
        retries=retries,
    )

    if out.status == 404:
        if not_found_ok_data is not None:
            return make_result(
                source, "ok", data=not_found_ok_data, requires_key=has_key,
                key_name=key_name, url=out.url, raw=[], duration_ms=out.duration_ms,
            )
        if not_found_error is not None:
            return make_result(
                source, "not_found", error=not_found_error, requires_key=has_key,
                key_name=key_name, url=out.url, duration_ms=out.duration_ms,
            )

    if out.status == 403 and anon_403_error and not key:
        return make_result(
            source, "error", error=anon_403_error, requires_key=False,
            key_name=key_name, url=out.url, raw=out.payload, duration_ms=out.duration_ms,
        )

    if out.error or out.status != 200 or not isinstance(out.payload, expected_type):
        return make_result(
            source,
            "error",
            error=format_api_error(
                out.status, out.error, key_name=key_name, requires_key=has_key, retry_after=out.retry_after,
            ),
            requires_key=has_key,
            key_name=key_name,
            url=out.url,
            raw=out.payload,
            duration_ms=out.duration_ms,
        )

    parsed = parser(out.payload)
    if isinstance(parsed, tuple):
        res_status, res_data, res_err = parsed
    else:
        res_status, res_data, res_err = "ok", parsed, None

    custom_url = res_data.get("URL") or res_data.get("Профиль") or res_data.get("Ссылка")
    final_url = str(custom_url) if isinstance(custom_url, str) and custom_url.startswith("https://") else out.url
    return make_result(
        source,
        res_status,
        data=res_data,
        error=res_err,
        requires_key=has_key,
        key_name=key_name,
        url=final_url,
        raw=out.payload,
        duration_ms=out.duration_ms,
    )


def _close_if_coro(obj: Any) -> None:
    if inspect.iscoroutine(obj):
        with suppress(RuntimeError):
            obj.close()


async def run_tasks(
    tasks: list[SourceTask | Awaitable[dict[str, Any]]],
    *,
    stage: str = "",
    target: str = "",
) -> list[dict[str, Any]]:
    """Run all OSINT checks concurrently with real-time per-source progress events."""
    semaphore = asyncio.Semaphore(8)
    normalized: list[tuple[str, TaskCallableOrCoro, str, str]] = []
    for idx, item in enumerate(tasks):
        if isinstance(item, SourceTask):
            normalized.append((item.name, item.coro, item.stage or stage, item.target or target))
        else:
            normalized.append((f"Источник #{idx + 1}", item, stage, target))

    started_flags = [False] * len(normalized)
    results: list[dict[str, Any] | None] = [None] * len(normalized)

    try:
        for name, _, item_stage, item_target in normalized:
            await emit_progress(name, "queued", stage=item_stage, target=item_target)

        async def _run_one(
            index: int,
            name: str,
            factory_or_coro: TaskCallableOrCoro,
            item_stage: str,
            item_target: str,
        ) -> None:
            async with semaphore:
                started_flags[index] = True
                await emit_progress(name, "running", stage=item_stage, target=item_target)
                started = time.perf_counter()
                try:
                    awaitable = factory_or_coro() if callable(factory_or_coro) else factory_or_coro
                    res = await awaitable
                except Exception as exc:
                    elapsed = int((time.perf_counter() - started) * 1000)
                    res = make_result(
                        name,
                        "error",
                        error=f"Внутренняя ошибка источника ({type(exc).__name__})",
                        duration_ms=elapsed,
                    )
                else:
                    elapsed = int((time.perf_counter() - started) * 1000)
                    if res.get("duration_ms") is None:
                        res["duration_ms"] = elapsed
                    if not res.get("checked_at"):
                        res["checked_at"] = datetime.now(timezone.utc).isoformat()

                if item_stage and not res.get("stage"):
                    res["stage"] = item_stage
                if item_target and not res.get("target"):
                    res["target"] = item_target

                results[index] = res
                status = res.get("status", "error")
                detail = res.get("error") or ""
                await emit_progress(
                    res.get("source") or name,
                    status if status in ("ok", "not_found", "no_key", "error") else "error",
                    stage=res.get("stage") or item_stage,
                    target=res.get("target") or item_target,
                    detail=str(detail) if status == "error" else "",
                    duration_ms=res.get("duration_ms"),
                    url=res.get("url") or "",
                )

        await asyncio.gather(
            *(_run_one(i, name, fn, st, tgt) for i, (name, fn, st, tgt) in enumerate(normalized))
        )
    finally:
        for i, (_, fn, _, _) in enumerate(normalized):
            if not started_flags[i]:
                _close_if_coro(fn)

    return [r for r in results if r is not None]
