"""Loopback-only search interface for the interactive terminal."""

from __future__ import annotations

import asyncio
import json
import secrets
from collections import OrderedDict
from contextlib import asynccontextmanager
from html import escape
from pathlib import Path
from typing import Any, AsyncIterator

from aiohttp import web

from losint.ai import (
    AIError,
    PROVIDERS,
    SYSTEM_PROMPT,
    active_connection,
    chat_turn,
    complete,
    provider_settings,
    save_connection,
)
from losint.config import API_KEY_SPECS, Config, validate_api_key
from losint.exporter import build_report_payload, export_results_json
from losint.modules.base import progress_scope
from losint.search import (
    DORK_PRESETS,
    MODES,
    MODES_BY_KEY,
    QUERY_TYPE_ORDER,
    QUERY_TYPES,
    DetectedQuery,
    chain_steps_for,
    coerce_query,
    detect_query_info,
    run_search,
)
from losint.ui.logo import render_logo
from losint.ui.theme import strip_ansi

_ASSETS = Path(__file__).with_name("web_assets")
_OSINT_KEYS = {spec.env_var: spec for spec in API_KEY_SPECS}


def _create_app(cfg: Config, token: str) -> web.Application:
    reports: OrderedDict[str, tuple[str, str, str, list[dict[str, Any]], dict[str, Any] | None]] = OrderedDict()
    search_lock = asyncio.Lock()
    chat_lock = asyncio.Lock()
    logo = "\n".join(strip_ansi(line).rstrip() for line in render_logo(0))
    page = (_ASSETS / "index.html").read_text(encoding="utf-8")
    page = page.replace("{{token}}", token).replace("{{logo}}", escape(logo))

    @web.middleware
    async def protect_local_interface(request: web.Request, handler) -> web.StreamResponse:
        address, port = request.transport.get_extra_info("sockname")[:2]
        host = f"{address}:{port}"
        if request.host != host:
            raise web.HTTPForbidden()
        if request.path.startswith("/api/"):
            origin = request.headers.get("Origin")
            if origin is not None and origin != f"http://{host}":
                raise web.HTTPForbidden()
            if request.headers.get("X-LOsint-Token") != token:
                raise web.HTTPForbidden()
        return await handler(request)

    async def secure_response(request: web.Request, response: web.StreamResponse) -> None:
        response.headers["Cache-Control"] = "no-store"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Content-Security-Policy"] = (
            "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
            "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
        )

    async def index(request: web.Request) -> web.Response:
        return web.Response(text=page, content_type="text/html")

    async def stylesheet(request: web.Request) -> web.FileResponse:
        return web.FileResponse(_ASSETS / "style.css")

    async def script(request: web.Request) -> web.Response:
        return web.Response(
            text=(_ASSETS / "search.js").read_text(encoding="utf-8"),
            content_type="text/javascript",
        )

    async def read_payload(request: web.Request) -> dict[str, Any]:
        try:
            body = await request.json() if request.content_type == "application/json" else None
        except (ValueError, UnicodeError):
            body = None
        if not isinstance(body, dict):
            raise web.HTTPBadRequest(text="Ожидался JSON-объект.")
        return body

    async def settings(request: web.Request) -> web.Response:
        return web.json_response({
            "export_directory": str(cfg.export_directory),
            "show_search_progress": cfg.show_search_progress,
            "api_keys": [
                {
                    "id": spec.env_var,
                    "name": spec.service,
                    "category": spec.category,
                    "description": spec.description,
                    "url": spec.url,
                    "has_key": cfg.has(spec.env_var),
                }
                for spec in API_KEY_SPECS
            ],
            "ai": provider_settings(cfg),
            "modes": [
                {
                    "key": mode.key,
                    "title": mode.title,
                    "short_desc": mode.short_desc,
                    "placeholder": mode.placeholder,
                    "instruction": mode.instruction,
                    "tools_hint": mode.tools_hint,
                }
                for mode in MODES.values()
            ],
            "query_types": [
                {
                    "key": QUERY_TYPES[k].key,
                    "title": QUERY_TYPES[k].title,
                    "placeholder": QUERY_TYPES[k].placeholder,
                    "instruction": QUERY_TYPES[k].instruction,
                }
                for k in QUERY_TYPE_ORDER
            ],
            "dork_presets": list(DORK_PRESETS),
        })

    async def save_settings(request: web.Request) -> web.Response:
        body = await read_payload(request)
        directory = body.get("export_directory")
        progress = body.get("show_search_progress")
        if directory is not None and (not isinstance(directory, str) or len(directory) > 4096):
            raise web.HTTPBadRequest(text="Укажите корректный путь к папке отчётов.")
        if progress is not None and not isinstance(progress, bool):
            raise web.HTTPBadRequest(text="Некорректное состояние переключателя прогресса.")
        if directory is None and progress is None:
            raise web.HTTPBadRequest(text="Передайте хотя бы одну настройку для сохранения.")
        try:
            updated = await asyncio.to_thread(
                cfg.update_settings,
                export_directory=directory,
                show_search_progress=progress,
                confine_to_base=True,
            )
        except (OSError, ValueError, RuntimeError) as exc:
            msg = str(exc) if isinstance(exc, ValueError) else "Не удалось открыть или создать папку по указанному пути."
            raise web.HTTPBadRequest(text=msg) from None
        return web.json_response(updated)

    async def save_osint_key(request: web.Request) -> web.Response:
        body = await read_payload(request)
        name = body.get("id")
        if not isinstance(name, str) or name not in _OSINT_KEYS:
            raise web.HTTPBadRequest(text="Выберите API-сервис в списке.")
        is_remove = bool(body.get("remove")) or body.get("key") == ""
        try:
            value = validate_api_key(body.get("key", ""), allow_empty=is_remove)
        except ValueError as exc:
            raise web.HTTPBadRequest(text=str(exc)) from None
        try:
            await asyncio.to_thread(cfg.set_key, name, value)
        except OSError:
            raise web.HTTPInternalServerError(text="Не удалось записать настройки в .env.") from None
        return web.json_response({"has_key": bool(value)})

    async def save_ai(request: web.Request) -> web.Response:
        body = await read_payload(request)
        provider, model = body.get("provider"), body.get("model")
        if not isinstance(provider, str) or provider not in PROVIDERS:
            raise web.HTTPBadRequest(text="Выберите провайдера ИИ.")
        if body.get("remove_key") is True:
            try:
                await asyncio.to_thread(cfg.set_key, f"LOSINT_AI_{provider.upper()}_API_KEY", "")
            except OSError:
                raise web.HTTPInternalServerError(text="Не удалось записать настройки в .env.") from None
            return web.json_response(provider_settings(cfg))
        try:
            key = body["key"] if "key" in body else None
            if "key" in body and not isinstance(key, str):
                raise ValueError("Введите API-ключ.")
            await asyncio.to_thread(save_connection, cfg, provider, model, body.get("base_url"), key)
        except ValueError as exc:
            raise web.HTTPBadRequest(text=str(exc)) from None
        except OSError:
            raise web.HTTPInternalServerError(text="Не удалось записать настройки в .env.") from None
        return web.json_response(provider_settings(cfg))

    async def ai_chat(request: web.Request) -> web.Response:
        body = await read_payload(request)
        message = body.get("message")
        history = body.get("history", [])
        if not isinstance(message, str) or not 0 < len(message.strip()) <= 1800:
            raise web.HTTPBadRequest(text="Введите сообщение длиной до 1800 символов.")
        if not isinstance(history, list) or len(history) > 4 or any(
            not isinstance(item, dict)
            or item.get("role") not in ("user", "assistant")
            or not isinstance(item.get("content"), str)
            or len(item["content"]) > 1200
            for item in history
        ):
            raise web.HTTPBadRequest(text="Некорректная история чата.")
        try:
            connection = active_connection(cfg, body.get("provider") or "")
            if connection.provider == "custom" and connection.base_url != body.get("base_url"):
                raise AIError("Адрес провайдера изменился. Обновите страницу перед отправкой.")
        except AIError as exc:
            raise web.HTTPBadRequest(text=str(exc)) from None
        if chat_lock.locked():
            raise web.HTTPTooManyRequests(text="Дождитесь завершения текущего ответа.")

        message = message.strip()
        messages = [{"role": item["role"], "content": item["content"]} for item in history]
        async with chat_lock:
            try:
                if request.path == "/api/ai/test":
                    messages.append({"role": "user", "content": message})
                    await complete(connection, SYSTEM_PROMPT, messages, max_tokens=512)
                    return web.json_response({"ok": True})
                return web.json_response(await chat_turn(cfg, connection, message, messages))
            except AIError as exc:
                raise web.HTTPBadGateway(text=str(exc)) from None

    async def detect(request: web.Request) -> web.Response:
        body = await read_payload(request)
        raw_target = body.get("target")
        override_type = body.get("query_type")
        if not isinstance(raw_target, str) or not raw_target.strip():
            return web.json_response({"detected": None})
        try:
            if isinstance(override_type, str) and override_type in QUERY_TYPES:
                spec, norm = coerce_query(raw_target[:512], override_type)
                info = DetectedQuery(
                    query_type=spec.key,
                    title=spec.title,
                    target=norm,
                    raw=raw_target[:512],
                    reason="Тип выбран пользователем",
                    steps=chain_steps_for(spec.key, norm),
                )
            else:
                info = detect_query_info(raw_target[:512])
        except ValueError as exc:
            return web.json_response({"detected": None, "error": str(exc)})
        return web.json_response({"detected": info.to_dict()})

    def _parse_search_request(body: dict[str, Any]) -> tuple[str, str, str | None, str]:
        mode = body.get("mode") or body.get("category") or "search"
        target = body.get("target")
        query_type = body.get("query_type")
        dorks_preset = body.get("preset") or "1"

        if not isinstance(target, str) or not 0 < len(target.strip()) <= 512:
            raise web.HTTPBadRequest(text="Введите запрос длиной до 512 символов.")

        # Support both unified mode keys ('search', 'chain', 'dorks') and direct query_type keys
        if mode in QUERY_TYPES:
            query_type = mode
            mode = "search"
        elif mode == "auto":
            mode = "search"
        elif mode not in MODES_BY_KEY:
            raise web.HTTPBadRequest(text="Выберите корректный режим поиска.")

        if query_type is not None and (not isinstance(query_type, str) or query_type not in QUERY_TYPES):
            raise web.HTTPBadRequest(text="Выбран неизвестный тип запроса.")
        if not isinstance(dorks_preset, str) or dorks_preset not in ("1", "2", "3", "4"):
            dorks_preset = "1"
        return mode, target.strip(), query_type, dorks_preset

    def _store_and_build_response(
        category_key: str,
        category_title: str,
        target: str,
        results: list[dict[str, Any]],
        detected: DetectedQuery | None,
    ) -> dict[str, Any]:
        detected_dict = detected.to_dict() if detected else None
        report_id = secrets.token_urlsafe(18)
        reports[report_id] = (category_key, category_title, target, results, detected_dict)
        if len(reports) > 12:
            reports.popitem(last=False)
        payload = build_report_payload(
            category_key=category_key,
            category_title=category_title,
            target=target,
            results=results,
            detected=detected_dict,
            secrets=cfg.all_secret_values(),
        )
        return {
            "id": report_id,
            "title": category_title,
            "target": target,
            "detected": detected_dict,
            "summary": payload["summary"],
            "facts": payload["facts"],
            "conflicts": payload["conflicts"],
            "results": payload["results"],
            "limitations": payload["limitations"],
        }

    async def search(request: web.Request) -> web.Response:
        body = await read_payload(request)
        mode, target, query_type, dorks_preset = _parse_search_request(body)
        if search_lock.locked():
            raise web.HTTPTooManyRequests(text="Дождитесь завершения текущего поиска.")
        async with search_lock:
            try:
                category_key, category_title, norm_target, results, detected = await run_search(
                    mode, target, cfg, query_type=query_type, dorks_preset=dorks_preset
                )
            except ValueError as exc:
                raise web.HTTPBadRequest(text=str(exc)) from None
        return web.json_response(_store_and_build_response(category_key, category_title, norm_target, results, detected))

    async def search_stream(request: web.Request) -> web.StreamResponse:
        body = await read_payload(request)
        mode, target, query_type, dorks_preset = _parse_search_request(body)
        if search_lock.locked():
            raise web.HTTPTooManyRequests(text="Дождитесь завершения текущего поиска.")

        response = web.StreamResponse(
            status=200,
            headers={"Content-Type": "application/x-ndjson; charset=utf-8"},
        )
        await response.prepare(request)

        queue: asyncio.Queue[dict[str, Any] | None] = asyncio.Queue()

        async def _on_event(event: dict[str, Any]) -> None:
            await queue.put({"type": "progress", "event": event})

        async def _worker() -> None:
            try:
                async with search_lock:
                    with progress_scope(_on_event):
                        category_key, category_title, norm_target, results, detected = await run_search(
                            mode, target, cfg, query_type=query_type, dorks_preset=dorks_preset
                        )
                payload = _store_and_build_response(category_key, category_title, norm_target, results, detected)
                await queue.put({"type": "complete", "payload": payload})
            except ValueError as exc:
                await queue.put({"type": "error", "error": str(exc)})
            except Exception as exc:
                await queue.put({"type": "error", "error": f"Ошибка поиска ({type(exc).__name__})"})
            finally:
                await queue.put(None)

        task = asyncio.create_task(_worker())
        try:
            while True:
                item = await queue.get()
                if item is None:
                    break
                line = (json.dumps(item, ensure_ascii=False) + "\n").encode("utf-8")
                await response.write(line)
        finally:
            if not task.done():
                task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            await response.write_eof()
        return response

    async def save_report(request: web.Request) -> web.Response:
        report = reports.get(request.match_info["report_id"])
        if report is None:
            raise web.HTTPNotFound(text="Отчёт больше не доступен. Повторите поиск.")
        category_key, category_title, target, results, detected = report
        try:
            path = await asyncio.to_thread(
                export_results_json,
                category_key,
                category_title,
                target,
                results,
                default_directory=cfg.export_directory,
                detected=detected,
                secrets=cfg.all_secret_values(),
            )
        except (OSError, ValueError, RuntimeError):
            raise web.HTTPBadRequest(text="Не удалось сохранить отчёт. Проверьте путь и доступ к папке.") from None
        return web.json_response({"path": str(path), "html_path": str(path.with_suffix(".html"))})

    app = web.Application(middlewares=[protect_local_interface], client_max_size=64 * 1024)
    app.on_response_prepare.append(secure_response)
    app.add_routes([
        web.get("/", index),
        web.get("/style.css", stylesheet),
        web.get("/search.js", script),
        web.get("/api/settings", settings),
        web.post("/api/settings", save_settings),
        web.post("/api/settings/keys", save_osint_key),
        web.post("/api/settings/ai", save_ai),
        web.post("/api/ai/test", ai_chat),
        web.post("/api/ai/chat", ai_chat),
        web.post("/api/detect", detect),
        web.post("/api/search", search),
        web.post("/api/search/stream", search_stream),
        web.post("/api/reports/{report_id}/save", save_report),
    ])
    return app


@asynccontextmanager
async def serve_search(cfg: Config) -> AsyncIterator[str]:
    runner = web.AppRunner(_create_app(cfg, secrets.token_urlsafe(32)), access_log=None, shutdown_timeout=2)
    await runner.setup()
    try:
        await web.TCPSite(runner, "127.0.0.1", 0).start()
        yield f"http://127.0.0.1:{runner.addresses[0][1]}/"
    finally:
        await runner.cleanup()
