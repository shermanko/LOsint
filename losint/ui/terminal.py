"""Fullscreen terminal utilities, layout, and rendering."""

from __future__ import annotations

import asyncio
from contextlib import suppress
import ctypes
import os
import shutil
import sys
from typing import Any

from losint import __version__
from losint.modules.base import progress_scope
from losint.ui.logo import render_logo
from losint.workflow import analyze_results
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
    """Run an async coroutine with a progress spinner without swallowing CancelledError."""
    frames = ["[■□□□□]", "[□■□□□]", "[□□■□□]", "[□□□■□]", "[□□□□■]", "[□□□■□]", "[□□■□□]", "[□■□□□]"]
    cols, _ = get_term_size()
    w = content_width(cols)
    margin = " " * max(0, (cols - w) // 2)
    stop_event = asyncio.Event()

    async def _spin() -> None:
        idx = 0
        while not stop_event.is_set():
            frame = frames[idx % len(frames)]
            sys.stdout.write(
                f"\r{margin}{ACCENT}{frame}{RESET}{BG_BLACK} {SILVER}{label}{GRAY} ...   {RESET}{BG_BLACK}"
            )
            sys.stdout.flush()
            idx += 1
            with suppress(TimeoutError):
                await asyncio.wait_for(stop_event.wait(), timeout=0.1)

    spinner_task = asyncio.create_task(_spin())
    try:
        result = await coro
    finally:
        stop_event.set()
        await spinner_task
        sys.stdout.write(
            f"\r{margin}{ACCENT}[■■■■■]{RESET}{BG_BLACK} {WHITE}{BOLD}{label} — готово!{' ' * 16}{RESET}{BG_BLACK}\n"
        )
        sys.stdout.flush()
    return result


async def run_with_live_progress(label: str, coro: Any) -> Any:
    """Run an async OSINT coroutine while rendering real-time per-source progress."""
    cols, rows = get_term_size()
    w = content_width(cols)
    margin = " " * max(0, (cols - w) // 2)
    is_tty = sys.stdout.isatty()
    max_visible = max(6, rows - 8)

    order: list[str] = []
    states: dict[str, dict[str, Any]] = {}
    rendered_lines = 0

    state_badges = {
        "queued": f"{DARK_GRAY}[в очереди]   {RESET}{BG_BLACK}",
        "running": f"{ACCENT}[проверяется] {RESET}{BG_BLACK}",
        "ok": f"{BADGE_ACTIVE} НАЙДЕНО {RESET}{BG_BLACK}    ",
        "not_found": f"{BADGE_MUTED} НЕТ ДАННЫХ {RESET}{BG_BLACK} ",
        "no_key": f"{BADGE_MUTED} НУЖЕН КЛЮЧ {RESET}{BG_BLACK} ",
        "error": f"{BADGE_MUTED} ОШИБКА {RESET}{BG_BLACK}     ",
    }

    sys.stdout.write(f"{margin}{WHITE}{BOLD}{label}{RESET}{BG_BLACK}\n")
    sys.stdout.flush()

    def _format_event_line(key: str) -> str:
        ev = states[key]
        st = ev["state"]
        badge = state_badges.get(st, f"{GRAY}[{st}]{RESET}{BG_BLACK} ")
        src = sanitize_single_line(ev["source"])
        target_suffix = (
            f" ({sanitize_single_line(ev['target'])})"
            if ev.get("target") and ev["target"] not in label
            else ""
        )
        ms = f" · {ev['duration_ms']} мс" if isinstance(ev.get("duration_ms"), int) and st not in ("queued", "running") else ""
        detail = f" — {sanitize_single_line(ev['detail'])[:64]}" if st == "error" and ev.get("detail") else ""
        line = f"{margin}  {badge} {WHITE}{src}{GRAY}{target_suffix}{ms}{detail}{RESET}{BG_BLACK}"
        return line

    def _select_visible_keys() -> list[str]:
        if len(order) <= max_visible:
            return order
        # Prioritize running items, then most recently updated items, keeping stable order
        running_keys = [k for k in order if states[k]["state"] == "running"]
        other_keys = [k for k in order if states[k]["state"] != "running"]
        keep = set(running_keys[:max_visible] + other_keys[-(max_visible - min(len(running_keys), max_visible)):])
        return [k for k in order if k in keep][:max_visible]

    def _on_event(event: dict[str, Any]) -> None:
        nonlocal rendered_lines
        key = f"{event.get('stage', '')}|{event.get('target', '')}|{event['source']}"
        if key not in states:
            order.append(key)
        states[key] = event

        if not is_tty:
            st = event["state"]
            label_txt = event.get("label") or st
            src = sanitize_single_line(event["source"])
            target_suffix = (
                f" ({sanitize_single_line(event['target'])})"
                if event.get("target") and event["target"] not in label
                else ""
            )
            ms = f" ({event['duration_ms']} мс)" if isinstance(event.get("duration_ms"), int) and st not in ("queued", "running") else ""
            sys.stdout.write(f"  [{label_txt}] {src}{target_suffix}{ms}\n")
            sys.stdout.flush()
            return

        if rendered_lines > 0:
            sys.stdout.write(f"\033[{rendered_lines}A")

        visible = _select_visible_keys()
        lines_out = [_format_event_line(k) for k in visible]
        if len(order) > len(visible):
            done_cnt = sum(1 for k in order if states[k]["state"] not in ("queued", "running"))
            run_cnt = sum(1 for k in order if states[k]["state"] == "running")
            lines_out.append(
                f"{margin}  {DARK_GRAY}Всего шагов: {len(order)} · Выполнено: {done_cnt} · Проверяется: {run_cnt}{RESET}{BG_BLACK}"
            )

        for row in lines_out:
            sys.stdout.write(f"\r\033[K{row}\n")
        rendered_lines = len(lines_out)
        sys.stdout.flush()

    with progress_scope(_on_event):
        return await coro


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
    """Display OSINT summary, merged facts, conflicts, source outputs, and limitations."""
    cols, _ = get_term_size()
    w = content_width(cols)
    inner = w - 4

    checks = [r for r in results if r.get("kind") != "plan"]
    ok_count = sum(1 for r in checks if r.get("status") == "ok")
    empty_count = sum(1 for r in checks if r.get("status") == "not_found")
    skip_count = sum(1 for r in checks if r.get("status") == "no_key")
    err_count = sum(1 for r in checks if r.get("status") == "error")
    facts, conflicts = analyze_results(results, default_target=target)

    summary_line = (
        f"{WHITE}{BOLD}Цель:{RESET}{BG_BLACK} {WHITE}{sanitize_single_line(target)}   "
        f"{DARK_GRAY}│   "
        f"{WHITE}Найдено: {BOLD}{ok_count}{RESET}{BG_BLACK}   "
        f"{GRAY}Нет данных: {empty_count}   "
        f"{GRAY}Нужен ключ: {skip_count}   "
        f"{DARK_GRAY}Ошибки: {err_count}   "
        f"{WHITE}Расхождения: {len(conflicts)}"
    )
    print()
    print_box(f"РЕЗУЛЬТАТЫ · {category_title.upper()}", [summary_line], width=w)
    print()

    # Highlight multi-source facts first
    multi_facts = [f for f in facts if f.get("confidence") == "multi_source"]
    if multi_facts:
        fact_lines = [
            f"{GRAY}Значения, подтверждённые несколькими источниками:"
        ]
        for f in multi_facts[:12]:
            srcs = ", ".join(f["sources"])
            fact_lines.append(
                f"  {DARK_GRAY}• {SILVER}{f['field']}: {WHITE}{format_value(f['value'], 48)}  {DARK_GRAY}[{srcs}]"
            )
        print_box("ОБЪЕДИНЁННЫЕ ФАКТЫ", fact_lines, width=w)
        print()

    # Show divergent/conflicting values side-by-side without turning them into confirmed facts
    if conflicts:
        conflict_lines = [
            f"{GRAY}Источники вернули разные значения (показаны рядом, не подтверждены как факт):"
        ]
        for c in conflicts[:12]:
            parts = "  │  ".join(
                f"{WHITE}{format_value(v['value'], 28)} {DARK_GRAY}({', '.join(v['sources'])})"
                for v in c["values"]
            )
            conflict_lines.append(f"  {DARK_GRAY}• {SILVER}{c['field']}: {parts}")
        print_box("НЕСОВПАДАЮЩИЕ ДАННЫЕ", conflict_lines, width=w)
        print()

    for item in results:
        status = item.get("status", "error")
        source = item.get("source", "Unknown")
        requires_key = item.get("requires_key", False)
        key_name = item.get("key_name", "")

        if status == "no_key":
            continue

        if status == "ok":
            badge = f"{BADGE_ACTIVE} НАЙДЕНО {RESET}{BG_BLACK}"
        elif status == "not_found":
            badge = f"{BADGE_MUTED} НЕТ ДАННЫХ {RESET}{BG_BLACK}"
        else:
            badge = f"{BADGE_MUTED} ОШИБКА {RESET}{BG_BLACK}"

        key_tag = f" {DARK_GRAY}[API: {key_name}]" if requires_key else f" {GRAY}[FREE]"
        ms_tag = f" {DARK_GRAY}· {item['duration_ms']} мс" if isinstance(item.get("duration_ms"), int) else ""
        header_line = f"{badge} {WHITE}{BOLD}{source}{RESET}{BG_BLACK}{key_tag}{ms_tag}"

        body_lines: list[str] = [header_line]
        if item.get("url"):
            body_lines.append(f"{DARK_GRAY}URL: {GRAY}{sanitize_single_line(str(item['url']))[: max(30, inner - 6)]}")
        body_lines.append(hline(inner, "─", CHARCOAL))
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
                        body_lines.append(f"  {GRAY}… и ещё {len(v) - 15} (см. полный экспорт JSON/HTML)")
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

    skipped = [r for r in checks if r.get("status") == "no_key"]
    if skipped:
        skip_lines = [
            f"{GRAY}Пропущенные источники (добавьте ключ в разделе [6] API-ключи):"
        ]
        for s in skipped:
            skip_lines.append(
                f"  {DARK_GRAY}• {SILVER}{s['source']:<24} {DARK_GRAY}→  {GRAY}{s.get('key_name', '')}"
            )
        print_box("ОГРАНИЧЕНИЯ · НУЖЕН API-КЛЮЧ", skip_lines, width=w)
        print()
