"""ANSI styling helpers for the graphite and olive LOsint palette."""

from __future__ import annotations

import re

# Reset
RESET = "\033[0m"
BOLD = "\033[1m"
DIM = "\033[2m"

# TrueColor values shared visually with the web interface.
WHITE = "\033[38;2;238;239;232m"
BRIGHT = WHITE
SILVER = "\033[38;2;204;208;194m"
GRAY = "\033[38;2;169;173;159m"
DARK_GRAY = "\033[38;2;143;150;132m"
CHARCOAL = "\033[38;2;102;107;91m"
BLACK = "\033[38;2;25;27;18m"
ACCENT = "\033[38;2;210;225;135m"
ACCENT_BRIGHT = "\033[38;2;227;238;171m"
ACCENT_MUTED = "\033[38;2;140;156;89m"

BG_BLACK = "\033[48;2;17;18;16m"
BG_DARK = "\033[48;2;24;26;22m"
BG_PANEL = "\033[48;2;32;34;29m"
BG_ACCENT = "\033[48;2;210;225;135m"

TITLE = f"{BOLD}{ACCENT}"
LABEL = f"{SILVER}"
MUTED = f"{GRAY}"
BORDER = CHARCOAL
BADGE_ACTIVE = f"{BG_ACCENT}{BLACK}{BOLD}"
BADGE_MUTED = f"{BG_PANEL}{GRAY}"

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_ANSI_TOKEN_RE = re.compile(r"(\x1b\[[0-9;]*[A-Za-z])")


def strip_ansi(text: str) -> str:
    """Remove ANSI escape sequences for accurate width calculation."""
    return _ANSI_RE.sub("", text)


def visible_len(text: str) -> int:
    """Return printable character width of a string containing ANSI codes."""
    return len(strip_ansi(text))


def style(text: str, *codes: str) -> str:
    """Wrap text in ANSI codes and restore the page palette."""
    return f"{''.join(codes)}{text}{RESET}{BG_BLACK}{BRIGHT}"


def sanitize_single_line(text: str) -> str:
    """Collapse newlines/tabs into clean single spaces so box rows never break."""
    return re.sub(r"[\r\n\t]+", " ", text).strip()


def wrap_ansi(text: str, width: int) -> list[str]:
    """Wrap an ANSI-styled string to fit strictly within `width` visible characters."""
    if width <= 4:
        return [strip_ansi(text)[:width]]

    # First split on real newlines if any exist
    raw_lines = text.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    result: list[str] = []

    for raw_line in raw_lines:
        if visible_len(raw_line) <= width:
            result.append(raw_line)
            continue

        tokens = _ANSI_TOKEN_RE.split(raw_line)
        active_sgr: list[str] = []
        current_buf: list[str] = []
        current_len = 0

        def _flush() -> None:
            nonlocal current_buf, current_len
            result.append("".join(current_buf) + f"{RESET}{BG_BLACK}{BRIGHT}")
            current_buf = list(active_sgr)
            current_len = 0

        for tok in tokens:
            if not tok:
                continue
            if _ANSI_RE.fullmatch(tok):
                if tok == RESET or tok == "\033[0m" or tok == "\x1b[0m":
                    active_sgr.clear()
                else:
                    active_sgr.append(tok)
                current_buf.append(tok)
                continue

            # Regular visible text chunk: wrap character/word-safely
            idx = 0
            n = len(tok)
            while idx < n:
                rem = width - current_len
                if rem <= 0:
                    _flush()
                    rem = width
                chunk = tok[idx : idx + rem]
                # Try breaking cleanly on a space if we're overflowing
                if idx + rem < n and " " in chunk and current_len + len(chunk) >= width:
                    last_sp = chunk.rfind(" ")
                    if last_sp > 0:
                        current_buf.append(chunk[:last_sp])
                        current_len += last_sp
                        idx += last_sp + 1
                        _flush()
                        continue
                current_buf.append(chunk)
                current_len += len(chunk)
                idx += len(chunk)

        if current_len > 0 or not result:
            result.append("".join(current_buf) + f"{RESET}{BG_BLACK}{BRIGHT}")

    return result or [""]


def pad_right(text: str, width: int) -> str:
    """Pad an ANSI-styled string on the right to the target visible width."""
    diff = width - visible_len(text)
    if diff <= 0:
        return text
    return text + (" " * diff)


def center_line(text: str, width: int) -> str:
    """Center an ANSI-styled string within a given terminal width."""
    vlen = visible_len(text)
    if vlen >= width:
        return text
    left = (width - vlen) // 2
    return (" " * left) + text


def hline(width: int, char: str = "─", color: str = BORDER) -> str:
    """Build a horizontal divider line."""
    return f"{color}{char * width}{RESET}{BG_BLACK}{BRIGHT}"
