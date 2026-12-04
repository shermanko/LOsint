"""Loopback-only search interface for the interactive terminal."""

from __future__ import annotations

import asyncio
import secrets
from collections import OrderedDict
from contextlib import asynccontextmanager
from html import escape
from pathlib import Path
from typing import Any, AsyncIterator

from aiohttp import web

from losint.ai import (
    AIError, PROVIDERS, SYSTEM_PROMPT, active_connection, chat_turn, complete,
    provider_settings, save_connection,
)
from losint.config import API_KEY_SPECS, Config, validate_api_key
from losint.exporter import export_results_json
from losint.search import TABS, TabSpec
from losint.ui.logo import render_logo
from losint.ui.theme import strip_ansi

_ASSETS = Path(__file__).with_name("web_assets")
_BROWSER_TABS = {tab.key: tab for tab in TABS.values() if tab.key != "dorks"}
_OSINT_KEYS = {spec.env_var: spec for spec in API_KEY_SPECS}


def _create_app(cfg: Config, token: str) -> web.Application:
    reports: OrderedDict[str, tuple[TabSpec, str, list[dict[str, Any]]]] = OrderedDict()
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
            "api_keys": [
                {
                    "id": spec.env_var, "name": spec.service, "category": spec.category,
                    "url": spec.url, "has_key": cfg.has(spec.env_var),
                }
                for spec in API_KEY_SPECS
            ],
            "ai": provider_settings(cfg),
            "tabs": [
                {"key": tab.key, "title": tab.title, "placeholder": tab.placeholder, "instruction": tab.instruction}
                for tab in _BROWSER_TABS.values()
            ],
        })

    async def save_settings(request: web.Request) -> web.Response:
        body = await read_payload(request)
        directory = body.get("export_directory")
        if not isinstance(directory, str) or len(directory) > 4096:
            raise web.HTTPBadRequest(text="Укажите корректный путь к папке.")
        try:
            saved = await asyncio.to_thread(cfg.set_export_directory, directory)
        except (OSError, ValueError, RuntimeError):
            raise web.HTTPBadRequest(text="Не удалось открыть или создать папку по указанному пути.") from None
        return web.json_response({"export_directory": str(saved)})

    def read_key(value: Any) -> str:
        try:
            return validate_api_key(value)
        except ValueError as exc:
            raise web.HTTPBadRequest(text=str(exc)) from None

    async def save_osint_key(request: web.Request) -> web.Response:
        body = await read_payload(request)
        name = body.get("id")
        if not isinstance(name, str) or name not in _OSINT_KEYS:
            raise web.HTTPBadRequest(text="Выберите API-сервис в списке.")
        value = read_key(body.get("key"))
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

    async def search(request: web.Request) -> web.Response:
        body = await read_payload(request)
        category = body.get("category")
        tab = _BROWSER_TABS.get(category) if isinstance(category, str) else None
        target = body.get("target")
        if tab is None or not isinstance(target, str) or not 0 < len(target.strip()) <= 512:
            raise web.HTTPBadRequest(text="Выберите вкладку и введите запрос длиной до 512 символов.")
        if search_lock.locked():
            raise web.HTTPTooManyRequests(text="Дождитесь завершения текущего поиска.")
        target = target.strip()
        async with search_lock:
            results = await tab.handler(target, cfg)
        report_id = secrets.token_urlsafe(18)
        reports[report_id] = (tab, target, results)
        if len(reports) > 12:
            reports.popitem(last=False)
        return web.json_response({"id": report_id, "results": results})

    async def save_report(request: web.Request) -> web.Response:
        report = reports.get(request.match_info["report_id"])
        if report is None:
            raise web.HTTPNotFound(text="Отчёт больше не доступен. Повторите поиск.")
        tab, target, results = report
        try:
            path = await asyncio.to_thread(
                export_results_json, tab.key, tab.title, target, results,
                default_directory=cfg.export_directory,
            )
        except (OSError, ValueError, RuntimeError):
            raise web.HTTPBadRequest(text="Не удалось сохранить JSON. Проверьте путь и доступ к папке.") from None
        return web.json_response({"path": str(path)})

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
        web.post("/api/search", search),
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
