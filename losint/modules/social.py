"""Tab 3: Social Media & Username OSINT module."""

from __future__ import annotations

import asyncio
import re
from typing import Any
from urllib.parse import quote

import aiohttp

from losint.config import Config
from losint.modules.base import DEFAULT_TIMEOUT, DEFAULT_USER_AGENT, fetch_json, make_result, no_key_result, run_tasks

# Reliable platform checks:
# (Platform Name, Profile URL, Check URL [optional API], mode, marker)
# Modes:
#   "status_200"    -> exists iff HTTP 200 (for reliable endpoints that return 404 on missing users)
#   "json_nonempty" -> exists iff HTTP 200 and JSON list/dict is non-empty
#   "must_contain"  -> exists iff HTTP 200 and marker substring is in HTML
#   "must_not_have" -> exists iff HTTP 200 and marker substring is NOT in HTML
_PLATFORMS: list[tuple[str, str, str | None, str, str | None]] = [
    ("GitHub", "https://github.com/{u}", None, "status_200", None),
    ("GitLab", "https://gitlab.com/{u}", "https://gitlab.com/api/v4/users?username={u}", "json_nonempty", None),
    ("Telegram", "https://t.me/{u}", None, "must_contain", "tgme_page_title"),
    ("Steam", "https://steamcommunity.com/id/{u}", None, "must_not_have", "The specified profile could not be found"),
    ("Habr", "https://habr.com/ru/users/{u}/", None, "status_200", None),
    ("Pikabu", "https://pikabu.ru/@{u}", None, "status_200", None),
    ("Dev.to", "https://dev.to/{u}", "https://dev.to/api/users/by_username?url={u}", "status_200", None),
    ("HackerNews", "https://news.ycombinator.com/user?id={u}", "https://hacker-news.firebaseio.com/v0/user/{u}.json", "json_nonempty", None),
    ("Chess.com", "https://www.chess.com/member/{u}", "https://api.chess.com/pub/player/{u}", "status_200", None),
    ("Lichess", "https://lichess.org/@/{u}", "https://lichess.org/api/user/{u}", "status_200", None),
    ("PyPI", "https://pypi.org/user/{u}/", None, "status_200", None),
    ("npm", "https://www.npmjs.com/~{u}", None, "status_200", None),
    ("DockerHub", "https://hub.docker.com/u/{u}", "https://hub.docker.com/v2/users/{u}/", "status_200", None),
    ("Keybase", "https://keybase.io/{u}", None, "status_200", None),
    ("Pastebin", "https://pastebin.com/u/{u}", None, "status_200", None),
    ("Linktree", "https://linktr.ee/{u}", None, "status_200", None),
    ("Medium", "https://medium.com/@{u}", None, "status_200", None),
    ("SoundCloud", "https://soundcloud.com/{u}", None, "status_200", None),
    ("Behance", "https://www.behance.net/{u}", None, "status_200", None),
    ("Dribbble", "https://dribbble.com/{u}", None, "status_200", None),
    ("YouTube", "https://www.youtube.com/@{u}", None, "status_200", None),
    ("VK", "https://vk.com/{u}", None, "must_not_have", "404 Not Found"),
    ("Roblox", "https://www.roblox.com/search/users?keyword={u}", "https://users.roblox.com/v1/users/search?keyword={u}&limit=10", "roblox_exact", None),
]


async def _check_platform(
    session: aiohttp.ClientSession,
    sem: asyncio.Semaphore,
    name: str,
    profile_tpl: str,
    check_tpl: str | None,
    mode: str,
    marker: str | None,
    username: str,
) -> dict[str, Any] | None:
    profile_url = profile_tpl.format(u=quote(username))
    check_url = (check_tpl or profile_tpl).format(u=quote(username))
    headers = {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
            "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
        ),
        "Accept-Language": "en-US,en;q=0.9,ru;q=0.8",
    }
    async with sem:
        try:
            async with session.get(
                check_url,
                headers=headers,
                allow_redirects=True,
                timeout=aiohttp.ClientTimeout(total=8),
            ) as resp:
                if resp.status != 200:
                    return None

                if mode == "status_200":
                    return {"platform": name, "url": profile_url}

                if mode == "json_nonempty":
                    data = await resp.json(content_type=None)
                    if isinstance(data, list) and len(data) > 0:
                        return {"platform": name, "url": profile_url}
                    if isinstance(data, dict) and len(data) > 0:
                        return {"platform": name, "url": profile_url}
                    return None

                if mode == "roblox_exact":
                    data = await resp.json(content_type=None)
                    for entry in (data or {}).get("data", []):
                        if str(entry.get("name", "")).lower() == username.lower():
                            uid = entry.get("id")
                            return {
                                "platform": name,
                                "url": f"https://www.roblox.com/users/{uid}/profile",
                            }
                    return None

                text = await resp.text(errors="replace")
                if mode == "must_contain" and marker:
                    if marker.lower() in text.lower():
                        return {"platform": name, "url": profile_url}
                    return None

                if mode == "must_not_have" and marker:
                    if marker.lower() not in text.lower():
                        return {"platform": name, "url": profile_url}
                    return None

                return None
        except Exception:
            return None


async def _username_sweep(session: aiohttp.ClientSession, username: str) -> dict[str, Any]:
    sem = asyncio.Semaphore(12)
    checks = [
        _check_platform(session, sem, name, ptpl, ctpl, mode, marker, username)
        for name, ptpl, ctpl, mode, marker in _PLATFORMS
    ]
    raw = await asyncio.gather(*checks, return_exceptions=True)
    found = [r for r in raw if isinstance(r, dict)]
    return make_result(
        f"Username Scan ({len(_PLATFORMS)} площадок)",
        "ok" if found else "not_found",
        data={
            "Проверено площадок": len(_PLATFORMS),
            "Найдено профилей": len(found),
            "Профили": found,
        },
        error=None if found else "Подтверждённые профили с таким никнеймом не найдены",
    )


async def _github_profile(session: aiohttp.ClientSession, username: str, cfg: Config) -> dict[str, Any]:
    token = cfg.get("GITHUB_TOKEN")
    headers = {"Accept": "application/vnd.github+json", "User-Agent": DEFAULT_USER_AGENT}
    if token:
        headers["Authorization"] = f"Bearer {token}"

    status, data, err = await fetch_json(
        session,
        f"https://api.github.com/users/{quote(username)}",
        headers=headers,
    )
    if status == 404:
        return make_result("GitHub Profile API", "not_found", error="Пользователь GitHub не найден")
    if err or status != 200 or not isinstance(data, dict):
        return make_result("GitHub Profile API", "error", error=err or f"HTTP {status}")

    return make_result(
        "GitHub Profile API",
        "ok",
        data={
            "Логин": data.get("login"),
            "Имя": data.get("name"),
            "Компания": data.get("company"),
            "Локация": data.get("location"),
            "Email (публичный)": data.get("email"),
            "Twitter / X": data.get("twitter_username"),
            "Блог / Сайт": data.get("blog"),
            "Био": data.get("bio"),
            "Репозитории / Подписчики": f"{data.get('public_repos', 0)} / {data.get('followers', 0)}",
            "Создан": data.get("created_at"),
            "URL": data.get("html_url"),
        },
        requires_key=bool(token),
        key_name="GITHUB_TOKEN",
    )


async def _reddit_profile(session: aiohttp.ClientSession, username: str) -> dict[str, Any]:
    status, data, err = await fetch_json(
        session,
        f"https://www.reddit.com/user/{quote(username)}/about.json",
        headers={"User-Agent": "windows:losint.osint.cli:v1.0 (by /u/losint_tool)"},
    )
    if status == 404:
        return make_result("Reddit Profile API", "not_found", error="Пользователь Reddit не найден")
    if status == 403:
        return make_result("Reddit Profile API", "not_found", error="Reddit ограничил анонимный API-запрос (403)")
    if err or status != 200 or not isinstance(data, dict):
        return make_result("Reddit Profile API", "error", error=err or f"HTTP {status}")

    d = data.get("data") or {}
    return make_result(
        "Reddit Profile API",
        "ok",
        data={
            "Имя": d.get("name"),
            "ID": d.get("id"),
            "Link Karma": d.get("link_karma"),
            "Comment Karma": d.get("comment_karma"),
            "Верифицирован email": d.get("has_verified_email"),
            "Модератор": d.get("is_mod"),
            "URL": f"https://www.reddit.com/user/{d.get('name', username)}",
        },
    )


async def _serpapi_dorks(session: aiohttp.ClientSession, username: str, cfg: Config) -> dict[str, Any]:
    key = cfg.get("SERPAPI_API_KEY")
    if not key:
        return no_key_result("SerpAPI (Google OSINT)", "SERPAPI_API_KEY")

    status, data, err = await fetch_json(
        session,
        "https://serpapi.com/search.json",
        params={"engine": "google", "q": f'"{username}"', "num": 10, "api_key": key},
    )
    if err or status != 200 or not isinstance(data, dict):
        return make_result("SerpAPI (Google OSINT)", "error", error=err or f"HTTP {status}", requires_key=True, key_name="SERPAPI_API_KEY")

    organic = data.get("organic_results") or []
    hits = [{"title": r.get("title"), "link": r.get("link")} for r in organic[:10]]
    return make_result(
        "SerpAPI (Google OSINT)",
        "ok" if hits else "not_found",
        data={"Результатов": len(hits), "Ссылки": hits},
        error=None if hits else "Упоминаний в Google не найдено",
        requires_key=True,
        key_name="SERPAPI_API_KEY",
    )


async def _pdl_lookup(session: aiohttp.ClientSession, username: str, cfg: Config) -> dict[str, Any]:
    key = cfg.get("PDL_API_KEY")
    if not key:
        return no_key_result("People Data Labs", "PDL_API_KEY")

    status, data, err = await fetch_json(
        session,
        "https://api.peopledatalabs.com/v5/person/enrich",
        headers={"X-Api-Key": key},
        params={"profile": f"github.com/{username}"},
    )
    if status == 404:
        return make_result("People Data Labs", "not_found", error="Профиль в базе PDL не найден", requires_key=True, key_name="PDL_API_KEY")
    if err or status != 200 or not isinstance(data, dict):
        return make_result("People Data Labs", "error", error=err or f"HTTP {status}", requires_key=True, key_name="PDL_API_KEY")

    d = data.get("data") or {}
    profiles = [p.get("url") for p in (d.get("profiles") or []) if p.get("url")]
    return make_result(
        "People Data Labs",
        "ok",
        data={
            "Полное имя": d.get("full_name"),
            "Должность": d.get("job_title"),
            "Компания": d.get("job_company_name"),
            "Локация": d.get("location_name"),
            "Соцпрофили": profiles,
        },
        requires_key=True,
        key_name="PDL_API_KEY",
    )


async def investigate_social(raw_username: str, cfg: Config) -> list[dict[str, Any]]:
    username = raw_username.strip().lstrip("@")
    if not username or not re.match(r"^[A-Za-z0-9._-]{2,64}$", username):
        return [make_result("Validation", "error", error="Некорректный никнейм (допустимы латиница, цифры, . _ -)")]

    async with aiohttp.ClientSession(timeout=DEFAULT_TIMEOUT) as session:
        return await run_tasks(
            [
                _username_sweep(session, username),
                _github_profile(session, username, cfg),
                _reddit_profile(session, username),
                _serpapi_dorks(session, username, cfg),
                _pdl_lookup(session, username, cfg),
            ]
        )
