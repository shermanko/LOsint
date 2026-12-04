"""LOsint — Main interactive CLI entry point."""

from __future__ import annotations

import argparse
import asyncio
import sys
import webbrowser

from losint.ai import PROVIDERS
from losint.config import API_KEY_SPECS, Config, validate_api_key
from losint.exporter import export_results_json
from losint.search import (
    DORK_PRESETS,
    MODES,
    QUERY_TYPE_ORDER,
    QUERY_TYPES,
    ModeSpec,
    coerce_query,
    detect_query_info,
    run_search,
)
from losint.ui.ai_chat import handle_ai_chat, handle_ai_settings
from losint.ui.terminal import (
    ensure_fullscreen_notice,
    get_term_size,
    init_terminal,
    print_box,
    print_header,
    prompt_centered,
    render_scan_results,
    run_with_live_progress,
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
from losint.web import serve_search


def render_main_menu(cfg: Config) -> None:
    configured, total = cfg.counts()
    print_header("OSINT AUTOMATION SUITE", configured, total)

    menu_lines: list[str] = [
        f"{GRAY}ПОИСК И ПРОВЕРКИ · Введите номер пункта или сразу поисковый запрос:",
        "",
    ]
    for digit in ("1", "2", "3"):
        mode = MODES[digit]
        menu_lines.append(
            f"  {BADGE_ACTIVE} {digit} {RESET}{BG_BLACK}  {WHITE}{BOLD}{mode.title:<18}{RESET}{BG_BLACK} "
            f"{DARK_GRAY}│ {SILVER}{mode.short_desc}"
        )
        menu_lines.append(f"         {DARK_GRAY}{mode.tools_hint}")
        menu_lines.append("")

    menu_lines.append(f"{GRAY}ИНТЕРФЕЙСЫ И ПОМОЩНИК")
    menu_lines.append(
        f"  {BADGE_ACTIVE} 4 {RESET}{BG_BLACK}  {WHITE}{BOLD}{'Поиск в браузере':<18}{RESET}{BG_BLACK} "
        f"{DARK_GRAY}│ {SILVER}Локальная страница с теми же режимами поиска, ИИ и настройками"
    )
    menu_lines.append(f"         {DARK_GRAY}127.0.0.1 · Поиск · Цепочка проверок · Поиск по доркам · Чат с ИИ")
    menu_lines.append("")
    menu_lines.append(
        f"  {BADGE_ACTIVE} 5 {RESET}{BG_BLACK}  {WHITE}{BOLD}{'Чат с ИИ':<18}{RESET}{BG_BLACK} "
        f"{DARK_GRAY}│ {SILVER}Переписка с ИИ, проверка номеров и сводки по публичной выдаче"
    )
    providers = " · ".join(profile.name for key, profile in PROVIDERS.items() if key != "custom")
    menu_lines.append(f"         {DARK_GRAY}{providers}")
    menu_lines.append("")
    menu_lines.append(f"{GRAY}ПОДКЛЮЧЕНИЯ И НАСТРОЙКИ")
    menu_lines.append(
        f"  {BADGE_MUTED} 6 {RESET}{BG_BLACK}  {SILVER}{BOLD}{'API-ключи':<18}{RESET}{BG_BLACK} "
        f"{DARK_GRAY}│ {GRAY}Управление ключами источников ({configured}/{total} настроено)"
    )
    menu_lines.append(
        f"  {BADGE_MUTED} 7 {RESET}{BG_BLACK}  {SILVER}{BOLD}{'Настройки':<18}{RESET}{BG_BLACK} "
        f"{DARK_GRAY}│ {GRAY}Папка отчётов, подробный ход поиска ({'ВКЛ' if cfg.show_search_progress else 'ВЫКЛ'}) и ИИ"
    )
    menu_lines.append(
        f"  {BADGE_MUTED} 0 {RESET}{BG_BLACK}  {GRAY}{'Выход':<18}{RESET}{BG_BLACK} "
        f"{DARK_GRAY}│ {DARK_GRAY}Завершить работу LOsint"
    )

    print_box("ГЛАВНОЕ МЕНЮ · ФУНКЦИИ", menu_lines)
    print()


def handle_api_keys_menu(cfg: Config) -> None:
    while True:
        configured, total = cfg.counts()
        print_header("ВКЛАДКА [6] · API-КЛЮЧИ", configured, total)

        lines: list[str] = [
            f"{GRAY}Введите номер ключа для добавления/изменения, или {WHITE}0{GRAY} для возврата в главное меню.",
            f"{DARK_GRAY}Ключи сохраняются локально в .env и никогда не включаются в отчёты и логи.",
            "",
        ]
        for idx, spec in enumerate(API_KEY_SPECS, start=1):
            is_set = cfg.has(spec.env_var)
            badge = f"{BADGE_ACTIVE} OK {RESET}{BG_BLACK}" if is_set else f"{BADGE_MUTED} -- {RESET}{BG_BLACK}"
            lines.append(
                f"  {WHITE}{idx:>2}.{RESET}{BG_BLACK} {badge} "
                f"{WHITE}{spec.service:<20} {DARK_GRAY}[{spec.category:<13}] {GRAY}{spec.env_var}"
            )

        print_box("API-КЛЮЧИ OSINT-ИСТОЧНИКОВ", lines)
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
        has_existing = cfg.has(spec.env_var)
        print()
        print_box(
            spec.service,
            [
                f"{GRAY}Переменная: {WHITE}{spec.env_var}",
                f"{GRAY}Категория:  {SILVER}{spec.category}",
                f"{GRAY}Статус:     {WHITE}{'Ключ задан' if has_existing else 'Ключ не задан'}",
                f"{GRAY}Описание:   {SILVER}{spec.description}",
                f"{GRAY}Получить:   {WHITE}{spec.url}",
                "",
                f"{DARK_GRAY}Введите новый ключ, 'del' чтобы удалить текущий, или 'c' для отмены.",
            ],
        )
        print()
        new_val = prompt_centered(f"API-ключ для {spec.service}")
        if new_val.lower() == "c":
            continue
        if new_val.lower() in ("del", "clear", "удалить"):
            if not has_existing:
                print_box(spec.service, ["Ключ уже пустой — удалять нечего."])
                prompt_centered("Enter — продолжить")
                continue
            cfg.set_key(spec.env_var, "")
            print_box(spec.service, ["Ключ удалён."])
            prompt_centered("Enter — продолжить")
            continue
        try:
            validated = validate_api_key(new_val, allow_empty=False)
            cfg.set_key(spec.env_var, validated)
            print_box(spec.service, ["API-ключ сохранён."])
        except ValueError as exc:
            print_box(spec.service, [str(exc)])
        except OSError as exc:
            print_box(spec.service, [f"Не удалось сохранить .env: {exc}"])
        prompt_centered("Enter — продолжить")


def _confirm_or_override_type(raw_target: str, mode: ModeSpec) -> tuple[str, str] | None:
    """Show what type was detected and let the user immediately confirm or correct it."""
    detected = detect_query_info(raw_target)
    type_options = "  ".join(
        f"{WHITE}{idx}{DARK_GRAY}-{SILVER}{QUERY_TYPES[key].title}"
        for idx, key in enumerate(QUERY_TYPE_ORDER, start=1)
    )
    box_lines = [
        f"{GRAY}Распознано: {WHITE}{BOLD}{detected.title}{RESET}{BG_BLACK} {DARK_GRAY}→ {WHITE}{detected.target}",
        f"{GRAY}Причина:    {SILVER}{detected.reason}",
    ]
    if mode.key == "chain":
        box_lines.append("")
        box_lines.append(f"{SILVER}Шаги цепочки:")
        for step in detected.steps:
            box_lines.append(f"  {GRAY}{step}")
    box_lines.extend([
        "",
        f"{GRAY}Нажмите {WHITE}Enter{GRAY} чтобы запустить, или выберите другой тип:",
        f"  {type_options}",
        f"{DARK_GRAY}0 — отмена и новый ввод",
    ])
    print_box("ПРОВЕРКА ТИПА ЗАПРОСА", box_lines)
    print()

    override = prompt_centered(f"Enter = {detected.title} | 1–{len(QUERY_TYPE_ORDER)} сменить тип | 0 отмена")
    if override == "0":
        return None
    if override == "":
        return detected.query_type, detected.target
    if override.isdigit():
        idx = int(override)
        if 1 <= idx <= len(QUERY_TYPE_ORDER):
            chosen_key = QUERY_TYPE_ORDER[idx - 1]
            _, coerced = coerce_query(raw_target, chosen_key)
            return chosen_key, coerced
    if override.lower() in QUERY_TYPES:
        chosen_key = override.lower()
        _, coerced = coerce_query(raw_target, chosen_key)
        return chosen_key, coerced
    return detected.query_type, detected.target


async def handle_mode(mode: ModeSpec, cfg: Config, first_query: str = "") -> None:
    while True:
        configured, total = cfg.counts()
        print_header(f"ВКЛАДКА [{mode.digit}] · {mode.title.upper()}", configured, total)

        inst_lines = [
            f"{WHITE}{BOLD}Инструкция:{RESET}{BG_BLACK} {SILVER}{mode.instruction}",
            f"{GRAY}Возможности: {DARK_GRAY}{mode.tools_hint}",
        ]
        if mode.key == "dorks":
            inst_lines.extend(["", f"{SILVER}Режимы дорков (выберете после ввода цели):"])
            for preset in DORK_PRESETS:
                inst_lines.append(f"  {WHITE}{preset['id']}{DARK_GRAY} — {SILVER}{preset['title']}")
        inst_lines.extend(["", f"{DARK_GRAY}Введите 0 для возврата в главное меню."])

        print_box(f"{mode.digit}. {mode.title.upper()}", inst_lines)
        print()

        raw_target = first_query or prompt_centered(mode.placeholder)
        first_query = ""
        if not raw_target or raw_target == "0":
            return

        chosen_type: str | None = None
        dorks_preset = "1"

        if mode.key in ("search", "chain"):
            try:
                confirmed = _confirm_or_override_type(raw_target, mode)
            except ValueError as exc:
                print_box("ОШИБКА ВВОДА", [str(exc)])
                prompt_centered("Enter — повторить ввод")
                continue
            if confirmed is None:
                continue
            chosen_type, normalized_preview = confirmed
            label_target = normalized_preview
        else:
            chosen = prompt_centered("Режим дорков (1–4, Enter = 1 Авто)")
            if chosen in ("1", "2", "3", "4"):
                dorks_preset = chosen
            label_target = raw_target

        print()
        coro = run_search(
            mode.key,
            raw_target,
            cfg,
            query_type=chosen_type,
            dorks_preset=dorks_preset,
        )
        run_label = f"{mode.title} для «{label_target}»"
        if cfg.show_search_progress:
            category_key, category_title, target, results, detected = await run_with_live_progress(run_label, coro)
        else:
            category_key, category_title, target, results, detected = await run_with_spinner(run_label, coro)

        render_scan_results(category_title, target, results)

        action_lines = [
            f"  {BADGE_ACTIVE} 1 {RESET}{BG_BLACK}  {WHITE}Сохранить отчёт (HTML + JSON)",
            f"  {BADGE_MUTED} 2 {RESET}{BG_BLACK}  {SILVER}Новый запрос в режиме «{mode.title}»",
        ]
        if mode.key == "dorks":
            action_lines.append(
                f"  {BADGE_MUTED} 3 {RESET}{BG_BLACK}  {SILVER}Открыть все Google Dorks в браузере"
            )
        action_lines.append(
            f"  {BADGE_MUTED} 0 {RESET}{BG_BLACK}  {GRAY}Вернуться в главное меню"
        )
        print_box("ДЕЙСТВИЯ", action_lines)
        print()

        while True:
            prompt_opts = "1 / 2 / 3 / 0" if mode.key == "dorks" else "1 / 2 / 0"
            act = prompt_centered(f"Выберите действие ({prompt_opts})")
            if act == "1":
                directory = cfg.export_directory
                custom = prompt_centered(f"Путь для отчёта (Enter = {directory})")
                try:
                    saved_path = export_results_json(
                        category_key=category_key,
                        category_title=category_title,
                        target=target,
                        results=results,
                        custom_path=custom or None,
                        default_directory=directory,
                        detected=detected.to_dict() if detected else None,
                        secrets=cfg.all_secret_values(),
                    )
                except (OSError, ValueError, RuntimeError) as exc:
                    print(f"Не удалось сохранить отчёт. {exc}")
                    continue
                cols, _ = get_term_size()
                print()
                print(
                    center_line(
                        f"{BADGE_ACTIVE} SAVED {RESET}{BG_BLACK} {WHITE}HTML + JSON сохранены: {SILVER}{saved_path}",
                        cols,
                    )
                )
                print()
            elif act == "3" and mode.key == "dorks":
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
        print_header("ВКЛАДКА [7] · НАСТРОЙКИ", *cfg.counts())
        print_box("НАСТРОЙКИ", [
            f"{WHITE}1 · Папка отчётов (HTML + JSON): {SILVER}{cfg.export_directory}",
            f"{WHITE}2 · Подключение ИИ",
            f"{WHITE}3 · Подробный ход поиска: {'ВКЛ' if cfg.show_search_progress else 'ВЫКЛ'}",
            f"{GRAY}0 — назад",
        ])
        choice = prompt_centered("Настройки (1–3, 0 — назад)")
        if choice in ("0", ""):
            return
        if choice == "3":
            cfg.set_show_search_progress(not cfg.show_search_progress)
        elif choice == "2":
            if handle_ai_settings(cfg):
                prompt_centered("Enter — вернуться к настройкам")
        elif choice == "1":
            print_box("ПАПКА ОТЧЁТОВ", [str(cfg.export_directory)])
            value = prompt_centered("Новая папка (Enter — оставить, 0 — сбросить в exports)")
            if value:
                try:
                    saved = cfg.set_export_directory("" if value == "0" else value)
                    print(f"Папка отчётов · {saved}")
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
            choice = prompt_centered("Введите запрос или номер пункта (0 — выход)")
        except (EOFError, KeyboardInterrupt):
            break

        if choice in MODES:
            try:
                await handle_mode(MODES[choice], cfg)
            except KeyboardInterrupt:
                continue
        elif choice == "4":
            try:
                await open_browser_search(cfg)
            except (EOFError, KeyboardInterrupt):
                break
        elif choice == "5":
            try:
                await handle_ai_chat(cfg)
            except KeyboardInterrupt:
                continue
            except EOFError:
                break
        elif choice == "6":
            try:
                handle_api_keys_menu(cfg)
            except KeyboardInterrupt:
                continue
        elif choice == "7":
            try:
                handle_settings_menu(cfg)
            except KeyboardInterrupt:
                continue
            except EOFError:
                break
        elif choice in ("0", "q", "exit"):
            break
        elif choice:
            try:
                await handle_mode(MODES["1"], cfg, first_query=choice)
            except KeyboardInterrupt:
                continue

    sys.stdout.write(f"{RESET}\n")
    sys.stdout.flush()


async def run_cli_once(args: argparse.Namespace) -> int:
    """Execute a single non-interactive CLI search, optionally showing live progress and exporting."""
    init_terminal()
    cfg = Config()
    show_progress = True if args.progress else cfg.show_search_progress

    try:
        info = detect_query_info(args.query)
        print(f"Распознано: {info.title} -> {info.target} ({info.reason})")
        if args.type and args.type != info.query_type:
            spec, coerced = coerce_query(args.query, args.type)
            print(f"Тип переопределён пользователем: {spec.title} -> {coerced}")
    except ValueError as exc:
        if args.mode != "dorks":
            print(f"Ошибка ввода: {exc}", file=sys.stderr)
            return 2

    coro = run_search(
        args.mode,
        args.query,
        cfg,
        query_type=args.type,
        dorks_preset=args.preset,
    )
    label = f"Проверка «{args.query}» ({args.mode})"
    if show_progress:
        category_key, category_title, target, results, detected = await run_with_live_progress(label, coro)
    else:
        category_key, category_title, target, results, detected = await run_with_spinner(label, coro)

    render_scan_results(category_title, target, results)

    if args.export:
        custom_out = None if args.export is True else args.export
        saved_path = export_results_json(
            category_key=category_key,
            category_title=category_title,
            target=target,
            results=results,
            custom_path=custom_out,
            default_directory=cfg.export_directory,
            detected=detected.to_dict() if detected else None,
            secrets=cfg.all_secret_values(),
        )
        print(f"Отчёт сохранён: {saved_path} и {saved_path.with_suffix('.html')}")
    sys.stdout.write(f"{RESET}\n")
    sys.stdout.flush()
    return 0


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="LOsint — OSINT-инструмент для терминала и браузера")
    parser.add_argument("-q", "--query", help="Запрос для однократной проверки без интерактивного меню")
    parser.add_argument(
        "-m", "--mode",
        choices=("search", "chain", "dorks"),
        default="search",
        help="Режим проверки: search (основной), chain (цепочка), dorks (дорки)",
    )
    parser.add_argument(
        "-t", "--type",
        choices=QUERY_TYPE_ORDER,
        default=None,
        help="Принудительно задать тип цели",
    )
    parser.add_argument("--preset", choices=("1", "2", "3", "4"), default="1", help="Набор дорков (для --mode dorks)")
    parser.add_argument("--progress", action="store_true", help="Показать ход проверки каждого источника в реальном времени")
    parser.add_argument(
        "--export",
        nargs="?",
        const=True,
        default=False,
        help="Сохранить HTML + JSON отчёт (можно указать путь)",
    )
    return parser


def main() -> None:
    parser = _build_arg_parser()
    args = parser.parse_args()
    try:
        if args.query is not None:
            raise SystemExit(asyncio.run(run_cli_once(args)))
        asyncio.run(main_loop())
    except KeyboardInterrupt:
        sys.stdout.write(f"{RESET}\n")
        sys.stdout.flush()


if __name__ == "__main__":
    main()
