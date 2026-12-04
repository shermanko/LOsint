"""Fullscreen terminal utilities, layout, and rendering."""

from __future__ import annotations

import asyncio
import ctypes
import os
import shutil
import sys
from typing import Any

from losint import __version__
from losint.ui.logo import render_logo
from losint.ui.theme import (
    ACCENT,
    BADGE_ACTIVE,
    BADGE_MUTED,
    BG_BLACK,
    BOLD,
    BORDER,
    BRIGHT,
    CHARCOAL,
    DARK_GRAY,
    GRAY,
    RESET,
    SILVER,
    TITLE,
    WHITE,
    center_line,
    hline,
    pad_right,
    sanitize_single_line,
    style,
    wrap_ansi,
)

MIN_FULLSCREEN_COLS = 96
MIN_FULLSCREEN_ROWS = 26


def init_terminal() -> None:
    """Configure UTF-8 and ANSI VT100 mode, and maximize on Windows."""
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass
    if hasattr(sys.stdin, "reconfigure"):
        try:
            sys.stdin.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    if os.name == "nt":
        try:
            kernel32 = ctypes.windll.kernel32
            handle = kernel32.GetStdHandle(-11)  # STD_OUTPUT_HANDLE
            mode = ctypes.c_ulong()
            if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                kernel32.SetConsoleMode(handle, mode.value | 0x0004)
            kernel32.SetConsoleTitleW(f"LOsint v{__version__} — OSINT Automation Suite")
            hwnd = kernel32.GetConsoleWindow()
            if hwnd:
                ctypes.windll.user32.ShowWindow(hwnd, 3)  # SW_MAXIMIZE
        except Exception:
            pass


def get_term_size() -> tuple[int, int]:
    """Return (columns, rows) of the current terminal."""
    size = shutil.get_terminal_size(fallback=(120, 36))
    return size.columns, size.lines


def clear_screen() -> None:
    """Clear the viewport and scrollback with the graphite background."""
    if os.name == "nt":
        os.system("cls")
    sys.stdout.write(f"{RESET}{BG_BLACK}{BRIGHT}\033[3J\033[2J\033[H")
    sys.stdout.flush()


def ensure_fullscreen_notice(interactive: bool = True) -> None:
    """If the terminal window is too small, ask the user to maximize it to fullscreen."""
    if not interactive or not sys.stdin.isatty():
        return
    while True:
        cols, rows = get_term_size()
        if cols >= MIN_FULLSCREEN_COLS and rows >= MIN_FULLSCREEN_ROWS:
            return
        clear_screen()
        pad_top = max(1, (rows - 10) // 2)
        print("\n" * pad_top)
        print(center_line(style("╔══════════════════════════════════════════════════════╗", DARK_GRAY), cols))
        print(center_line(style("║         ОТКРОЙТЕ ОКНО ТЕРМИНАЛА НА ВЕСЬ ЭКРАН        ║", BOLD, WHITE), cols))
        print(center_line(style("╚══════════════════════════════════════════════════════╝", DARK_GRAY), cols))
        print()
        info = f"Текущий размер: {cols}x{rows}  |  Рекомендуется: >= {MIN_FULLSCREEN_COLS}x{MIN_FULLSCREEN_ROWS}"
        print(center_line(style(info, GRAY), cols))
        print(center_line(style("Разверните окно (F11 / Alt+Enter / кнопка Развернуть) и нажмите Enter", SILVER), cols))
        print(center_line(style("Или введите 's' чтобы продолжить в текущем размере", DARK_GRAY), cols))
        print()
        try:
            ans = input(center_line(style("> ", WHITE), cols - 10)).strip().lower()
        except (EOFError, KeyboardInterrupt):
            return
        if ans == "s":
            return


def content_width(cols: int, max_width: int = 104) -> int:
    """Compute a balanced centered content width for fullscreen display."""
    return max(64, min(cols - 6, max_width))


def print_header(subtitle: str = "OSINT AUTOMATION FRAMEWORK", configured_keys: int = 0, total_keys: int = 0) -> None:
    """Clear screen completely and render the centered LOsint ASCII logo header."""
    clear_screen()
    cols, _ = get_term_size()
    w = content_width(cols)

    print()
    for line in render_logo(cols):
        print(line)
    print()

    sub = f"  {subtitle}  ·  v{__version__}  "
    if total_keys > 0:
        sub += f"·  API: {configured_keys}/{total_keys}  "
    print(center_line(style(sub, SILVER), cols))
    print(center_line(hline(w, "━"), cols))
    print()


def print_box(title: str, lines: list[str], width: int | None = None) -> None:
    """Render a centered bordered panel with ANSI-safe wrapping."""
    cols, _ = get_term_size()
    w = width or content_width(cols)
    inner = w - 4

    safe_title = sanitize_single_line(title)[: max(10, w - 8)]
    title_str = f" {safe_title} "
    top_fill = max(0, w - 3 - len(title_str))
    top = (
        f"{BORDER}┌─{RESET}{BG_BLACK}{TITLE}{title_str}"
        f"{RESET}{BG_BLACK}{BORDER}{'─' * top_fill}┐{RESET}{BG_BLACK}{BRIGHT}"
    )
    bottom = f"{BORDER}└{'─' * (w - 2)}┘{RESET}{BG_BLACK}{BRIGHT}"

    print(center_line(top, cols))
    for line in lines:
        for wrapped in wrap_ansi(line, inner):
            row = (
                f"{BORDER}│ {RESET}{BG_BLACK}{BRIGHT}"
                f"{pad_right(wrapped, inner)}"
                f"{RESET}{BG_BLACK}{BORDER} │{RESET}{BG_BLACK}{BRIGHT}"
            )
            print(center_line(row, cols))
    print(center_line(bottom, cols))


def prompt_centered(label: str) -> str:
    """Render a centered input prompt and read user input."""
    cols, _ = get_term_size()
    w = content_width(cols)
    margin = " " * max(0, (cols - w) // 2)
    prompt_str = f"{margin}{TITLE}❯ {RESET}{BG_BLACK}{SILVER}{label}{WHITE}: {RESET}{BG_BLACK}{WHITE}"
    return input(prompt_str).strip()


async def run_with_spinner(label: str, coro: Any) -> Any:
    """Run an async coroutine with a progress spinner."""
    frames = ["[■□□□□]", "[□■□□□]", "[□□■□□]", "[□□□■□]", "[□□□□■]", "[□□□■□]", "[□□■□□]", "[□■□□□]"]
    cols, _ = get_term_size()
    w = content_width(cols)
    margin = " " * max(0, (cols - w) // 2)
    done = False

    async def _spin() -> None:
        idx = 0
        while not done:
            frame = frames[idx % len(frames)]
            sys.stdout.write(
                f"\r{margin}{ACCENT}{frame}{RESET}{BG_BLACK} {SILVER}{label}{GRAY} ...   {RESET}{BG_BLACK}"
            )
            sys.stdout.flush()
            idx += 1
            await asyncio.sleep(0.1)

    spinner_task = asyncio.create_task(_spin())
    try:
        result = await coro
    finally:
        done = True
        spinner_task.cancel()
        try:
            await spinner_task
        except asyncio.CancelledError:
            pass
        sys.stdout.write(
            f"\r{margin}{ACCENT}[■■■■■]{RESET}{BG_BLACK} {WHITE}{BOLD}{label} — готово!{' ' * 16}{RESET}{BG_BLACK}\n"
        )
        sys.stdout.flush()
    return result


def format_value(val: Any, max_len: int = 86) -> str:
    """Format any JSON-like value into a clean single-line string without raw newlines."""
    if val is None or val == "":
        return "—"
    if isinstance(val, bool):
        return "Да" if val else "Нет"
    if isinstance(val, list):
        if not val:
            return "—"
        items = [sanitize_single_line(str(x)) for x in val[:8]]
        suffix = f" (+{len(val) - 8})" if len(val) > 8 else ""
        text = ", ".join(items) + suffix
    elif isinstance(val, dict):
        pairs = [f"{k}: {sanitize_single_line(str(v))}" for k, v in list(val.items())[:5]]
        text = "; ".join(pairs)
    else:
        text = sanitize_single_line(str(val))
    if len(text) > max_len:
        return text[: max_len - 1] + "…"
    return text


def _format_record_row(sub: dict[str, Any], inner: int) -> str:
    """Render structured list records cleanly (profiles, dorks, breaches, scans)."""
    if "platform" in sub and "url" in sub:
        plat = sanitize_single_line(str(sub["platform"]))
        url = sanitize_single_line(str(sub["url"]))
        return f"  {DARK_GRAY}• {WHITE}{plat:<14} {DARK_GRAY}→  {SILVER}{url}"

    if "query" in sub and "url" in sub:
        title = sanitize_single_line(str(sub.get("title") or sub["query"]))
        url = sanitize_single_line(str(sub["url"]))
        return f"  {DARK_GRAY}• {WHITE}{title}  {DARK_GRAY}→  {SILVER}{url}"

    if "title" in sub and "link" in sub:
        title = sanitize_single_line(str(sub["title"]))
        link = sanitize_single_line(str(sub["link"]))
        return f"  {DARK_GRAY}• {WHITE}{title}  {DARK_GRAY}→  {SILVER}{link}"

    parts = [
        f"{sk}: {sanitize_single_line(str(sv))}"
        for sk, sv in sub.items()
        if sv not in (None, "", [])
    ]
    return f"  {DARK_GRAY}• {SILVER}{' · '.join(parts)}"


def render_scan_results(category_title: str, target: str, results: list[dict[str, Any]]) -> None:
    """Display all OSINT tool outputs in structured panels."""
    cols, _ = get_term_size()
    w = content_width(cols)
    inner = w - 4

    ok_count = sum(1 for r in results if r.get("status") == "ok")
    skip_count = sum(1 for r in results if r.get("status") == "no_key")
    err_count = sum(1 for r in results if r.get("status") in ("error", "not_found"))

    summary_line = (
        f"{WHITE}{BOLD}Цель:{RESET}{BG_BLACK} {WHITE}{sanitize_single_line(target)}   "
        f"{DARK_GRAY}│   "
        f"{WHITE}Найдено источников: {BOLD}{ok_count}{RESET}{BG_BLACK}   "
        f"{GRAY}Без ключа: {skip_count}   "
        f"{DARK_GRAY}Нет данных/ошибки: {err_count}"
    )
    print()
    print_box(f"РЕЗУЛЬТАТЫ · {category_title.upper()}", [summary_line], width=w)
    print()

    for item in results:
        status = item.get("status", "error")
        source = item.get("source", "Unknown")
        requires_key = item.get("requires_key", False)
        key_name = item.get("key_name", "")

        if status == "no_key":
            continue

        if status == "ok":
            badge = f"{BADGE_ACTIVE} OK {RESET}{BG_BLACK}"
        elif status == "not_found":
            badge = f"{BADGE_MUTED} EMPTY {RESET}{BG_BLACK}"
        else:
            badge = f"{BADGE_MUTED} ERR {RESET}{BG_BLACK}"

        key_tag = f" {DARK_GRAY}[API: {key_name}]" if requires_key else f" {GRAY}[FREE]"
        header_line = f"{badge} {WHITE}{BOLD}{source}{RESET}{BG_BLACK}{key_tag}"

        body_lines: list[str] = [header_line, hline(inner, "─", CHARCOAL)]
        data = item.get("data")
        error_msg = item.get("error")

        if error_msg and status != "ok":
            body_lines.append(f"{GRAY}{sanitize_single_line(str(error_msg))}")
        elif isinstance(data, dict) and data:
            for k, v in data.items():
                if isinstance(v, list) and v and isinstance(v[0], dict):
                    body_lines.append(f"{SILVER}{k}: {WHITE}{len(v)}")
                    for sub in v[:15]:
                        body_lines.append(_format_record_row(sub, inner))
                    if len(v) > 15:
                        body_lines.append(f"  {GRAY}… и ещё {len(v) - 15} (см. полный экспорт JSON)")
                elif isinstance(v, list) and len(v) > 4:
                    body_lines.append(f"{SILVER}{k}: {WHITE}{len(v)} шт.")
                    chunk = ", ".join(sanitize_single_line(str(x)) for x in v[:15])
                    if len(v) > 15:
                        chunk += f" … (+{len(v) - 15})"
                    body_lines.append(f"  {GRAY}{chunk}")
                else:
                    val_str = format_value(v, max_len=max(28, inner - len(str(k)) - 4))
                    body_lines.append(f"{GRAY}{k}: {WHITE}{val_str}")
        else:
            body_lines.append(f"{GRAY}Нет данных")

        print_box(source, body_lines, width=w)
        print()

    skipped = [r for r in results if r.get("status") == "no_key"]
    if skipped:
        skip_lines = [
            f"{GRAY}Следующие API-инструменты пропущены (добавьте ключ во вкладке [9] API Ключи):"
        ]
        for s in skipped:
            skip_lines.append(
                f"  {DARK_GRAY}• {SILVER}{s['source']:<24} {DARK_GRAY}→  {GRAY}{s.get('key_name', '')}"
            )
        print_box("ДОПОЛНИТЕЛЬНЫЕ API (ТРЕБУЕТСЯ КЛЮЧ)", skip_lines, width=w)
        print()
