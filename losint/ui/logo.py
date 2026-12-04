"""Centered LOsint ANSI art logo (exact user-provided art)."""

from __future__ import annotations

import re

from losint.ui.theme import (
    ACCENT, ACCENT_BRIGHT, ACCENT_MUTED, BG_ACCENT, BG_BLACK, BLACK, BRIGHT, RESET, center_line,
)

# Raw ANSI art lines provided by the user (using \x1b escape sequences).
_LOGO_RAW: list[str] = [
    "[0;37m             ▄▄▄▄          ▄▄▄          ▄[0;90m▌[0;37m     ▄▄▄          [0;97m▄▄[0;37m▄[0;90m▄[0;37m   [0m",
    "[0;37m   ▄█[0;90m▌[0;37m     ▄██[0;97;47m░▒[0;37m█[0;97;47m░[0;37m█▄     ▄██[0;97;47m░[0;37m█[0;97;47m░[0;37m▄      ▄█[0;97;47m░[0;90m▌[0;37m   ▄██▀█[0;97;47m░[0;37m▄     [0;90m▄[0;97;47m▓▒░▒░[0;37m██▄ [0m",
    "[0;37m ▄█[0;97;47m▒░[0;90m▌[0;37m    ▄[0;97;47m▒░▒[0;37m▀  ▀[0;97;47m░▒░[0;37m▄  ▐[0;97;47m▒░▒[0;37m▀ ▀[0;97;47m░[0;37m▌   ▄█[0;97;47m▒░[0;37m█▌ ▄█[0;97;47m▒░[0;37m▌  ▀[0;97;47m░▒[0;37m    [0;97;47m░▒[0;37m▀[0;97;47m▒░[0;90;47m▐[0;37m [0;90m▀[0;37m▀▌[0m",
    "[0;37m▀█[0;97;47m░░▒[0;37m▌    ▀[0;97;47m░▒[0;37m█     [0;97;47m▓▓▓[0;37m  ▐[0;97;47m░▒[0;37m█  ■▀   ▀█[0;97;47m░░▒[0;37m█[0;90m▌[0;37m▀█[0;97;47m░░▒[0;37m█   [0;97m▐[0;97;47m▓[0;97m▌[0;37m   [0;90;47m▄[0;90m▀[0;37m [0;97;47m░▒[0;37m█  [0;90m▀[0;37m [0m",
    "[0;37m  [0;97m▀█[0;97;47m▓[0;37m▌     ▀[0;97;47m▓[0;97m█[0;37m    [0;97m▐██[0;37m▌   ▀[0;97m▀[0;97;47m▄▓[0;97m▄[0;37m       [0;90m▀[0;37m▀[0;97;47m▓[0;97m█[0;90m▌[0;37m   [0;97m▐[0;97;47m▓[0;97m█[0;37m   [0;97m▐██[0;37m      [0;97m▐[0;97;47m▓░[0;37m    [0m",
    "[0;37m    [0;90m▄▌[0;37m     [0;90m▀▄[0;97m▀[0;37m▌   [0;97m▀[0;37m▀[0;90m▄[0;37m    [0;90m▄[0;37m  [0;90m▀[0;90;47m▄[0;90m▀[0;37m [0;90m▄■[0;37m     [0;90m▄[0;97m▀[0;37m     [0;90m▄[0;97m▀[0;37m    [0;90m▄[0;97m▀[0;37m     [0;90m■▄▄[0;97m▀[0;90m▄■[0;37m  [0m",
    "[0;37m  [0;90m▐[0;90;47m▓▓[0;90m▄[0;37m    [0;90m▐[0;90;47m▓▓[0;90m▄[0;37m    [0;90m█[0;90;47m▓▒▀[0;37m [0;90m▄[0;90;47m▀[0;90m▄▀[0;37m   [0;90m▄█[0;90;47m▓[0;90m▄[0;37m   [0;90m▐[0;90;47m▓▓[0;90m▄[0;37m   [0;90m▐[0;90;47m▓▓[0;90m▄[0;37m   [0;90m█[0;90;47m▓▒[0;90m▄[0;90;47m▓[0;90m▄[0;37m  [0;90m▐[0;90;47m▓▓[0;90m█▌[0;37m   [0m",
    "[0;37m ▄[0;90;47m▒░░▓[0;90m█[0;37m ▄[0;90;47m▐▒░░▒[0;90m▌[0;37m   [0;90m▐[0;90;47m▒░░[0;90m▐[0;90;47m▓░░▒[0;90m▄[0;37m [0;90m▄[0;90;47m▒░░▓[0;90m▌[0;37m ▄[0;90;47m▒░░▓[0;37m  ▄[0;90;47m▒░░▓[0;90m█[0;37m  [0;90;47m▓▒░░▒[0;37m   [0;90;47m▒░░▓[0;90m▌[0;37m   [0m",
    "[0;37m▐██[0;90;47m░[0;37m███[0;90;47m▄[0;37m▀[0;90m▀▀[0;90;47m▄[0;37m██[0;90;47m░▓[0;90m▄[0;90;47m▀░░▄[0;90m▀[0;37m [0;90;47m▄[0;37m█[0;90;47m░[0;37m█████[0;90;47m░[0;37m█[0;90;47m▄[0;37m ▐██[0;90;47m░[0;37m█[0;90m▀[0;37m ▐██[0;90;47m░[0;37m██▀  ▀[0;90;47m░░[0;37m█   ▐█[0;90;47m░[0;37m█[0;90;47m▄[0;37m    [0m",
    "[0;37m ▀▀▀[0;90m▀[0;37m        [0;90m▀▀▀▀▀[0;37m       ▀▀▀▀▀▀▀    ▀▀▀[0;90m▀[0;37m   ▀▀        ▀     [0;90m▀[0;37m▀      [0m",
]

_SGR_RE = re.compile(r"\[([0-9;]*)m")
_LOGO_COLORS = {
    "0": f"{RESET}{BG_BLACK}{BRIGHT}",
    "0;37": BG_BLACK + ACCENT,
    "0;90": BG_BLACK + ACCENT_MUTED,
    "0;97": BG_BLACK + ACCENT_BRIGHT,
    "0;90;47": BG_ACCENT + BLACK,
    "0;97;47": BG_ACCENT + ACCENT_BRIGHT,
}


def _activate_ansi(raw_line: str) -> str:
    """Map the original art's ANSI tones to the LOsint palette."""
    return _SGR_RE.sub(lambda match: _LOGO_COLORS[match.group(1)], raw_line)


_LOGO_LINES: list[str] = [_activate_ansi(line) for line in _LOGO_RAW]


def render_logo(term_width: int) -> list[str]:
    """Return the centered LOsint ANSI logo lines."""
    return [center_line(line, term_width) for line in _LOGO_LINES]
