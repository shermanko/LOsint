"""LOsint — Main interactive CLI entry point."""

from __future__ import annotations

import asyncio
import sys
import webbrowser

from losint.ai import PROVIDERS
from losint.config import API_KEY_SPECS, Config
from losint.exporter import export_results_json
from losint.modules.dorks import investigate_dorks
from losint.search import TABS, TabSpec
from losint.ui.ai_chat import handle_ai_chat, handle_ai_settings
from losint.web import serve_search
from losint.ui.terminal import (
    ensure_fullscreen_notice,
    get_term_size,
    init_terminal,
    print_box,
    print_header,
    prompt_centered,
    render_scan_results,
    run_with_spinner,
)
from losint.ui.theme import (
    BADGE_ACTIVE,
    BADGE_MUTED,
    BG_BLACK,
    BOLD,
    DARK_GRAY,
    GRAY,
    RESET,
    SILVER,
    WHITE,
    center_line,
)


def render_main_menu(cfg: Config) -> None:
    configured, total = cfg.counts()
    print_header("OSINT AUTOMATION SUITE", configured, total)

    menu_lines: list[str] = [
        f"{GRAY}Выберите вкладку, введя соответствующую цифру и нажав Enter:",
        "",
    ]
    for digit in ("1", "2", "3", "4", "5", "6"):
        tab = TABS[digit]
        menu_lines.append(
            f"  {BADGE_ACTIVE} {digit} {RESET}{BG_BLACK}  {WHITE}{BOLD}{tab.title:<13}{RESET}{BG_BLACK} "
            f"{DARK_GRAY}│ {SILVER}{tab.short_desc}"
        )
        menu_lines.append(f"         {DARK_GRAY}{tab.tools_hint}")
        menu_lines.append("")

    menu_lines.append(
        f"  {BADGE_ACTIVE} 7 {RESET}{BG_BLACK}  {WHITE}{BOLD}Поиск в браузере{RESET}{BG_BLACK} "
        f"{DARK_GRAY}│ {SILVER}Открыть локальную страницу поиска"
    )
    menu_lines.append(f"         {DARK_GRAY}Localhost · Номер · Почта · Соцсети · IP · Домен")
    menu_lines.append("")
    menu_lines.append(
        f"  {BADGE_ACTIVE} 8 {RESET}{BG_BLACK}  {WHITE}{BOLD}{'Чат с ИИ':<13}{RESET}{BG_BLACK} "
        f"{DARK_GRAY}│ {SILVER}Переписка с ИИ прямо в терминале"
    )
    providers = " · ".join(profile.name for key, profile in PROVIDERS.items() if key != "custom")
    menu_lines.append(f"         {DARK_GRAY}{providers}")
    menu_lines.append("")
    menu_lines.append(
        f"  {BADGE_MUTED} 9 {RESET}{BG_BLACK}  {SILVER}{BOLD}{'API Ключи':<13}{RESET}{BG_BLACK} "
        f"{DARK_GRAY}│ {GRAY}Управление API ключами ({configured}/{total} настроено)"
    )
    menu_lines.append(
        f"  {BADGE_MUTED}10 {RESET}{BG_BLACK}  {SILVER}{BOLD}{'Настройки':<13}{RESET}{BG_BLACK} "
        f"{DARK_GRAY}│ {GRAY}Папка сохранения JSON и подключение ИИ"
    )
    menu_lines.append(
        f"  {BADGE_MUTED} 0 {RESET}{BG_BLACK}  {GRAY}{'Выход':<13}{RESET}{BG_BLACK} "
        f"{DARK_GRAY}│ {DARK_GRAY}Завершить работу LOsint"
    )

    print_box("ГЛАВНОЕ МЕНЮ · ВКЛАДКИ", menu_lines)
    print()


def handle_api_keys_menu(cfg: Config) -> None:
    while True:
        configured, total = cfg.counts()
        print_header("НАСТРОЙКА API КЛЮЧЕЙ", configured, total)

        lines: list[str] = [
            f"{GRAY}Введите номер ключа для добавления/изменения, или {WHITE}0{GRAY} для возврата в главное меню.",
            f"{DARK_GRAY}Ключи сохраняются локально в файл .env в корне проекта.",
            "",
        ]
        for idx, spec in enumerate(API_KEY_SPECS, start=1):
            is_set = cfg.has(spec.env_var)
            badge = f"{BADGE_ACTIVE} OK {RESET}{BG_BLACK}" if is_set else f"{BADGE_MUTED} -- {RESET}{BG_BLACK}"
            lines.append(
                f"  {WHITE}{idx:>2}.{RESET}{BG_BLACK} {badge} "
                f"{WHITE}{spec.service:<20} {DARK_GRAY}[{spec.category:<13}] {GRAY}{spec.env_var}"
            )

        print_box("API КЛЮЧИ ПОПУЛЯРНЫХ OSINT ИНСТРУМЕНТОВ", lines)
        print()

        choice = prompt_centered("Номер ключа (0 — назад)")
        if choice in ("0", "", "q", "back"):
            return
        if not choice.isdigit():
            continue
        num = int(choice)
        if not (1 <= num <= len(API_KEY_SPECS)):
            continue

        spec = API_KEY_SPECS[num - 1]
        print()
        print_box(
            spec.service,
            [
                f"{GRAY}Переменная: {WHITE}{spec.env_var}",
                f"{GRAY}Категория:  {SILVER}{spec.category}",
                f"{GRAY}Описание:   {SILVER}{spec.description}",
                f"{GRAY}Получить:   {WHITE}{spec.url}",
                "",
                f"{DARK_GRAY}Оставьте пустым и нажмите Enter, чтобы очистить ключ, или введите 'c' для отмены.",
            ],
        )
        print()
        new_val = prompt_centered(f"Введите ключ для {spec.service}")
        if new_val.lower() == "c":
            continue
        cfg.set_key(spec.env_var, new_val)


async def handle_category_tab(tab: TabSpec, cfg: Config) -> None:
    while True:
        configured, total = cfg.counts()
        print_header(f"ВКЛАДКА [{tab.digit}] · {tab.title.upper()}", configured, total)

        inst_lines = [
            f"{WHITE}{BOLD}Инструкция:{RESET}{BG_BLACK} {SILVER}{tab.instruction}",
            f"{GRAY}Инструменты: {DARK_GRAY}{tab.tools_hint}",
        ]
        if tab.key == "dorks":
            inst_lines.extend(
                [
                    "",
                    f"{SILVER}Режимы дорков (выберете после ввода цели):",
                    f"  {WHITE}1{DARK_GRAY} — Авто-подбор (телефон / почта / домен / никнейм)",
                    f"  {WHITE}2{DARK_GRAY} — Соцсети, форумы, GitHub и пасты",
                    f"  {WHITE}3{DARK_GRAY} — Документы (PDF/DOCX/XLSX) и утечки",
                    f"  {WHITE}4{DARK_GRAY} — Домен: поддомены, админки, конфиги",
                ]
            )
        inst_lines.extend(["", f"{DARK_GRAY}Введите 0 для возврата в главное меню."])

        print_box(f"{tab.digit}. {tab.title.upper()}", inst_lines)
        print()

        target = prompt_centered(tab.placeholder)
        if not target or target == "0":
            return

        preset = "1"
        if tab.key == "dorks":
            chosen = prompt_centered("Режим дорков (1-4, Enter = 1 Авто)")
            if chosen in ("1", "2", "3", "4"):
                preset = chosen

        print()
        coro = (
            investigate_dorks(target, cfg, preset=preset)
            if tab.key == "dorks"
            else tab.handler(target, cfg)
        )
        results = await run_with_spinner(
            f"Запуск всех инструментов ({tab.title}) для «{target}»",
            coro,
        )

        render_scan_results(tab.title, target, results)

        action_lines = [
            f"  {BADGE_ACTIVE} 1 {RESET}{BG_BLACK}  {WHITE}Скачать / сохранить результат в JSON",
            f"  {BADGE_MUTED} 2 {RESET}{BG_BLACK}  {SILVER}Новый поиск во вкладке «{tab.title}»",
        ]
        if tab.key == "dorks":
            action_lines.append(
                f"  {BADGE_MUTED} 3 {RESET}{BG_BLACK}  {SILVER}Открыть все Google Dorks в браузере"
            )
        action_lines.append(
            f"  {BADGE_MUTED} 0 {RESET}{BG_BLACK}  {GRAY}Вернуться в главное меню"
        )
        print_box("ДЕЙСТВИЯ", action_lines)
        print()

        while True:
            prompt_opts = "1 / 2 / 3 / 0" if tab.key == "dorks" else "1 / 2 / 0"
            act = prompt_centered(f"Выберите действие ({prompt_opts})")
            if act == "1":
                directory = cfg.export_directory
                custom = prompt_centered(f"Путь для JSON (Enter = {directory})")
                try:
                    saved_path = export_results_json(
                        category_key=tab.key,
                        category_title=tab.title,
                        target=target,
                        results=results,
                        custom_path=custom or None,
                        default_directory=directory,
                    )
                except (OSError, ValueError, RuntimeError) as exc:
                    print(f"Не удалось сохранить JSON. {exc}")
                    continue
                cols, _ = get_term_size()
                print()
                print(
                    center_line(
                        f"{BADGE_ACTIVE} SAVED {RESET}{BG_BLACK} {WHITE}JSON сохранен: {SILVER}{saved_path}",
                        cols,
                    )
                )
                print()
            elif act == "3" and tab.key == "dorks":
                urls: list[str] = []
                for res in results:
                    for item in (res.get("data") or {}).get("Готовые ссылки", []):
                        if isinstance(item, dict) and item.get("url"):
                            urls.append(item["url"])
                for u in urls:
                    webbrowser.open_new_tab(u)
                cols, _ = get_term_size()
                print()
                print(
                    center_line(
                        f"{BADGE_ACTIVE} OPENED {RESET}{BG_BLACK} {WHITE}Открыто вкладок в браузере: {len(urls)}",
                        cols,
                    )
                )
                print()
            elif act == "2":
                break
            elif act in ("0", ""):
                return


async def open_browser_search(cfg: Config) -> None:
    try:
        async with serve_search(cfg) as url:
            print(f"Поиск в браузере · {url}")
            await asyncio.to_thread(webbrowser.open, url)
            await asyncio.to_thread(prompt_centered, "Enter — остановить страницу и вернуться в главное меню")
    except OSError as exc:
        print(f"Ошибка локального веб-режима. {exc}")
        prompt_centered("Enter — вернуться в главное меню")


def handle_settings_menu(cfg: Config) -> None:
    while True:
        print_header("ВКЛАДКА [10] · НАСТРОЙКИ", *cfg.counts())
        print_box("НАСТРОЙКИ", [
            f"{WHITE}1 · Папка для JSON",
            f"{WHITE}2 · Подключение ИИ",
            f"{GRAY}0 — назад",
        ])
        choice = prompt_centered("Настройки (1–2, 0 — назад)")
        if choice in ("0", ""):
            return
        if choice == "2":
            if handle_ai_settings(cfg):
                prompt_centered("Enter — вернуться к настройкам")
        elif choice == "1":
            print_box("ПАПКА ДЛЯ JSON", [str(cfg.export_directory)])
            value = prompt_centered("Новая папка (Enter — оставить, 0 — сбросить в exports)")
            if value:
                try:
                    print(f"Папка для JSON · {cfg.set_export_directory('' if value == '0' else value)}")
                except (OSError, ValueError, RuntimeError) as exc:
                    print(f"Не удалось изменить папку. {exc}")
                prompt_centered("Enter — вернуться к настройкам")


async def main_loop() -> None:
    init_terminal()
    ensure_fullscreen_notice(interactive=True)
    cfg = Config()

    while True:
        render_main_menu(cfg)
        try:
            choice = prompt_centered("Введите номер вкладки (1–10, 0 — выход)")
        except (EOFError, KeyboardInterrupt):
            break

        if choice in TABS:
            try:
                await handle_category_tab(TABS[choice], cfg)
            except KeyboardInterrupt:
                continue
        elif choice == "7":
            try:
                await open_browser_search(cfg)
            except (EOFError, KeyboardInterrupt):
                break
        elif choice == "8":
            try:
                await handle_ai_chat(cfg)
            except KeyboardInterrupt:
                continue
            except EOFError:
                break
        elif choice == "9":
            try:
                handle_api_keys_menu(cfg)
            except KeyboardInterrupt:
                continue
        elif choice == "10":
            try:
                handle_settings_menu(cfg)
            except KeyboardInterrupt:
                continue
            except EOFError:
                break
        elif choice in ("0", "q", "exit"):
            break

    sys.stdout.write(f"{RESET}\n")
    sys.stdout.flush()


def main() -> None:
    try:
        asyncio.run(main_loop())
    except KeyboardInterrupt:
        sys.stdout.write(f"{RESET}\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
