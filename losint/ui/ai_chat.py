"""Interactive terminal view for the shared AI chat."""

from __future__ import annotations

import re
import warnings
from getpass import GetPassWarning, getpass

from losint.ai import AIError, PROVIDERS, active_connection, chat_turn, provider_settings, save_connection
from losint.config import Config
from losint.ui.terminal import format_value, print_box, print_header, prompt_centered, run_with_spinner
from losint.ui.theme import GRAY, SILVER, WHITE, strip_ansi

_CONTROL = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f]")


def _terminal_text(text: str) -> str:
    return _CONTROL.sub("", strip_ansi(text)).replace("\t", " ")


def handle_ai_settings(cfg: Config) -> bool:
    settings = provider_settings(cfg)
    profiles = {str(index): profile for index, profile in enumerate(settings["providers"], 1)}
    lines = []
    for index, profile in profiles.items():
        current = " · выбран" if profile["id"] == settings["active"] else ""
        key_state = "ключ сохранён" if profile["has_key"] else "ключ не задан"
        lines.append(f"{WHITE}{index} · {profile['name']}{GRAY} · {key_state}{current}")
    lines.extend(["", f"{GRAY}0 — назад"])
    print_box("ПОДКЛЮЧЕНИЕ ИИ", lines)

    while True:
        choice = prompt_centered("Провайдер (0 — назад)")
        if choice in ("0", ""):
            return False
        profile = profiles.get(choice)
        if profile is None:
            continue

        model = profile["model"]
        model_hint = f" (Enter — {_terminal_text(model)})" if model else ""
        model = prompt_centered(f"Имя модели{model_hint}") or model
        if not model:
            print_box("ПОДКЛЮЧЕНИЕ ИИ", ["Укажите имя модели из кабинета провайдера."])
            continue

        base_url = profile["base_url"]
        if profile["id"] == "custom":
            hint = f" (Enter — {_terminal_text(base_url)})" if base_url else ""
            base_url = prompt_centered(f"Базовый HTTPS-адрес API{hint}") or base_url
        print_box(profile["name"], [_terminal_text(base_url), "Ввод API-ключа скрыт."])
        key_hint = " (Enter — оставить сохранённый)" if profile["has_key"] else ""
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("error", GetPassWarning)
                key = getpass(f"API-ключ{key_hint}: ").strip()
        except GetPassWarning:
            print_box("ПОДКЛЮЧЕНИЕ ИИ", ["Скрытый ввод недоступен. Запустите LOsint в интерактивном терминале."])
            prompt_centered("Enter — назад")
            return False
        if not key and not profile["has_key"]:
            print_box("ПОДКЛЮЧЕНИЕ ИИ", ["Для этого провайдера нужен API-ключ."])
            continue
        try:
            save_connection(cfg, profile["id"], model, base_url, key or None)
        except ValueError as exc:
            print_box("ПОДКЛЮЧЕНИЕ ИИ", [str(exc)])
            continue
        except OSError:
            print_box("ПОДКЛЮЧЕНИЕ ИИ", ["Не удалось записать настройки в .env."])
            prompt_centered("Enter — назад")
            return False

        print_box("ПОДКЛЮЧЕНИЕ ИИ", [
            f"{profile['name']} · {_terminal_text(model)}",
            "Подключение сохранено для терминального и браузерного чатов.",
        ])
        return True


async def handle_ai_chat(cfg: Config) -> None:
    print_header("ВКЛАДКА [5] · ЧАТ С ИИ", *cfg.counts())
    while True:
        try:
            connection = active_connection(cfg)
            break
        except AIError as exc:
            print_box("ПОДКЛЮЧЕНИЕ ИИ", [str(exc), "1 — настроить подключение · 0 — назад"])
            if prompt_centered("Действие") != "1" or not handle_ai_settings(cfg):
                return

    provider = PROVIDERS[connection.provider].name
    print_box("ЧАТ С ИИ", [
        f"{WHITE}{provider} · {_terminal_text(connection.model)}",
        f"{SILVER}Запросы отправляются на {_terminal_text(connection.base_url)}",
        f"{GRAY}0 — назад · /clear — очистить контекст",
    ])
    history: list[dict[str, str]] = []
    while True:
        message = prompt_centered("Вы")
        if message == "0":
            return
        if message == "/clear":
            history.clear()
            print_box("ЧАТ С ИИ", ["Контекст очищен."])
            continue
        if not message:
            continue
        if len(message) > 1800:
            print_box("ЧАТ С ИИ", ["Введите сообщение длиной до 1800 символов."])
            continue

        try:
            turn = await run_with_spinner("Готовим ответ", chat_turn(cfg, connection, message, history))
        except AIError as exc:
            print_box(provider, [_terminal_text(str(exc))])
            continue

        reply = turn.get("reply")
        if reply is None:
            print_box(provider, [_terminal_text(turn["provider_error"])])
        else:
            lines = [reply["summary"]]
            for title, field in (("Что найдено", "findings"), ("Что важно учесть", "limits")):
                if reply[field]:
                    lines.extend(["", title, *(f"• {item}" for item in reply[field])])
            print_box(provider, [_terminal_text(line) for line in lines])
            context = "\n".join([reply["summary"], *reply["findings"], *reply["limits"]])
            history.extend([
                {"role": "user", "content": message[:1200]},
                {"role": "assistant", "content": context[:1200]},
            ])
            del history[:-4]

        report = turn.get("report")
        if report is not None:
            details = []
            statuses = {"ok": "Найдено", "not_found": "Нет данных", "no_key": "Нужен API-ключ", "error": "Ошибка"}
            for check in report["checks"]:
                details.append(f"{check['source']} · {statuses[check['status']]}")
                details.extend(f"  {name} — {format_value(value)}" for name, value in check["data"].items())
            if report["mentions"]:
                details.extend(["", report["mentions"]])
            details.extend(f"Запрос · {query}" for query in report.get("queries", []))
            details.extend(f"{link['title']} · {link['url']}" for link in report["matches"])
            details.extend(f"{link['title']} · {link['url']}" for link in report["links"])
            title = (
                f"ПУБЛИЧНЫЕ УПОМИНАНИЯ · {report['name']}" if "name" in report
                else f"ПРОВЕРКА LOsint · {report['phone']}"
            )
            print_box(title, [_terminal_text(line) for line in details])
