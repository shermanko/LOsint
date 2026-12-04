"""Social Media & Username OSINT module."""

from __future__ import annotations

import asyncio
import re
from typing import Any
from urllib.parse import quote

import aiohttp

from losint.config import Config
from losint.modules.base import (
    DEFAULT_TIMEOUT,
    DEFAULT_USER_AGENT,
    SourceTask,
    fetch_json_ex,
    format_api_error,
    make_result,
    query_json_source,
    run_tasks,
)

# Reliable platform checks:
# (Platform Name, Profile URL, Check URL [optional API], mode, marker)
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
) -> tuple[str, dict[str, Any] | str | None]:
    """Return ('found', profile_dict) | ('not_found', None) | ('blocked', reason)."""
    safe_user = quote(username, safe="")
    profile_url = profile_tpl.format(u=safe_user)
    check_url = (check_tpl or profile_tpl).format(u=safe_user)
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
                timeout=aiohttp.ClientTimeout(total=8, connect=5),
            ) as resp:
                if resp.status in (403, 429) or resp.status >= 500:
                    return ("blocked", f"{name} (HTTP {resp.status})")
                if resp.status != 200:
                    return ("not_found", None)

                if mode == "status_200":
                    return ("found", {"platform": name, "url": profile_url})

                if mode == "json_nonempty":
                    data = await resp.json(content_type=None)
                    return ("found", {"platform": name, "url": profile_url}) if data else ("not_found", None)

                if mode == "roblox_exact":
                    data = await resp.json(content_type=None)
                    for entry in (data or {}).get("data", []):
                        if str(entry.get("name", "")).lower() == username.lower():
                            uid = entry.get("id")
                            return ("found", {"platform": name, "url": f"https://www.roblox.com/users/{uid}/profile"})
                    return ("not_found", None)

                text = await resp.text(errors="replace")
                if mode == "must_contain" and marker:
                    return ("found", {"platform": name, "url": profile_url}) if marker.lower() in text.lower() else ("not_found", None)

                if mode == "must_not_have" and marker:
                    if name == "VK":
                        final_u = str(resp.url).lower()
                        if "/404" in final_u or "страница удалена" in text.lower():
                            return ("not_found", None)
                        if "login" in final_u:
                            return ("blocked", "VK (требует авторизацию)")
                    return ("found", {"platform": name, "url": profile_url}) if marker.lower() not in text.lower() else ("not_found", None)

                return ("not_found", None)
        except asyncio.TimeoutError:
            return ("blocked", f"{name} (timeout)")
        except aiohttp.ClientError:
            return ("blocked", f"{name} (сетевая ошибка)")
        except Exception:
            return ("blocked", f"{name} (ошибка разбора)")


async def _username_sweep(session: aiohttp.ClientSession, username: str) -> dict[str, Any]:
    sem = asyncio.Semaphore(12)
    checks = [
        _check_platform(session, sem, name, ptpl, ctpl, mode, marker, username)
        for name, ptpl, ctpl, mode, marker in _PLATFORMS
    ]
    raw = await asyncio.gather(*checks, return_exceptions=True)
    found = [item[1] for item in raw if isinstance(item, tuple) and item[0] == "found" and isinstance(item[1], dict)]
    blocked = [item[1] for item in raw if isinstance(item, tuple) and item[0] == "blocked" and isinstance(item[1], str)]

    data: dict[str, Any] = {
        "Проверено площадок": len(_PLATFORMS),
        "Найдено профилей": len(found),
        "Профили": found,
    }
    if blocked:
        data["Ограничено или недоступно"] = blocked

    return make_result(
        f"Username Scan ({len(_PLATFORMS)} площадок)",
        "ok" if found else "not_found",
        data=data,
        raw={"found": found, "blocked": blocked},
        error=None if found else "Подтверждённые профили с таким никнеймом не найдены",
    )


async def _github_profile(session: aiohttp.ClientSession, username: str, cfg: Config) -> dict[str, Any]:
    return await query_json_source(
        session,
        source="GitHub Profile API",
        url=f"https://api.github.com/users/{quote(username, safe='')}",
        cfg=cfg,
        key_name="GITHUB_TOKEN",
        key_required=False,
        headers=lambda k: {"Accept": "application/vnd.github+json", "User-Agent": DEFAULT_USER_AGENT, **({"Authorization": f"Bearer {k}"} if k else {})},
        not_found_error="Пользователь GitHub не найден",
        anon_403_error="Превышен анонимный лимит GitHub API (HTTP 403). Добавьте GITHUB_TOKEN.",
        parser=lambda data: {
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
    )


async def _reddit_profile(session: aiohttp.ClientSession, username: str) -> dict[str, Any]:
    safe_user = quote(username, safe="")
    out = await fetch_json_ex(
        session,
        f"https://www.reddit.com/user/{safe_user}/about.json",
        headers={"User-Agent": "windows:losint.osint.cli:v1.0 (by /u/losint_tool)"},
    )
    if out.status == 404:
        return make_result("Reddit Profile API", "not_found", error="Пользователь Reddit не найден", url=out.url, duration_ms=out.duration_ms)
    if out.status == 403:
        return make_result(
            "Reddit Profile API",
            "error",
            error="Reddit заблокировал анонимный API-запрос (HTTP 403). Проверьте профиль вручную в браузере.",
            url=f"https://www.reddit.com/user/{safe_user}",
            raw=out.payload,
            duration_ms=out.duration_ms,
        )
    if out.error or out.status != 200 or not isinstance(out.payload, dict):
        return make_result(
            "Reddit Profile API",
            "error",
            error=format_api_error(out.status, out.error, retry_after=out.retry_after),
            url=out.url,
            raw=out.payload,
            duration_ms=out.duration_ms,
        )

    d = out.payload.get("data") or {}
    profile_url = f"https://www.reddit.com/user/{quote(str(d.get('name') or username), safe='')}"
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
            "URL": profile_url,
        },
        url=profile_url,
        raw=d,
        duration_ms=out.duration_ms,
    )


async def _serpapi_dorks(session: aiohttp.ClientSession, username: str, cfg: Config) -> dict[str, Any]:
    def _parse(data: dict[str, Any]) -> dict[str, Any] | tuple[str, dict[str, Any], str | None]:
        hits = [{"title": r.get("title"), "link": r.get("link")} for r in (data.get("organic_results") or [])[:10]]
        if not hits:
            return "not_found", {"Результатов": 0, "Ссылки": []}, "Упоминаний в Google не найдено"
        return {"Результатов": len(hits), "Ссылки": hits}

    return await query_json_source(
        session,
        source="SerpAPI (Google OSINT)",
        url="https://serpapi.com/search.json",
        fallback_url="https://serpapi.com/",
        cfg=cfg,
        key_name="SERPAPI_API_KEY",
        key_required=True,
        params=lambda k: {"engine": "google", "q": f'"{username}"', "num": 10, "api_key": k},
        parser=_parse,
    )


async def _pdl_lookup(session: aiohttp.ClientSession, username: str, cfg: Config) -> dict[str, Any]:
    def _parse(payload: dict[str, Any]) -> dict[str, Any]:
        d = payload.get("data") or {}
        profiles = [p.get("url") for p in (d.get("profiles") or []) if p.get("url")]
        return {
            "Полное имя": d.get("full_name"),
            "Должность": d.get("job_title"),
            "Компания": d.get("job_company_name"),
            "Локация": d.get("location_name"),
            "Соцпрофили": profiles,
        }

    return await query_json_source(
        session,
        source="People Data Labs",
        url="https://api.peopledatalabs.com/v5/person/enrich",
        fallback_url="https://api.peopledatalabs.com/",
        cfg=cfg,
        key_name="PDL_API_KEY",
        key_required=True,
        headers=lambda k: {"X-Api-Key": k},
        params={"profile": f"github.com/{username}"},
        not_found_error="Профиль в базе PDL не найден",
        parser=_parse,
    )


async def investigate_social(raw_username: str, cfg: Config) -> list[dict[str, Any]]:
    username = raw_username.strip().lstrip("@")
    if not username or not re.match(r"^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$", username):
        return [make_result("Validation", "error", error="Некорректный никнейм (допустимы латиница, цифры, . _ -)")]

    async with aiohttp.ClientSession(timeout=DEFAULT_TIMEOUT) as session:
        return await run_tasks(
            [
                SourceTask(f"Username Scan ({len(_PLATFORMS)} площадок)", lambda: _username_sweep(session, username)),
                SourceTask("GitHub Profile API", lambda: _github_profile(session, username, cfg)),
                SourceTask("Reddit Profile API", lambda: _reddit_profile(session, username)),
                SourceTask("SerpAPI (Google OSINT)", lambda: _serpapi_dorks(session, username, cfg)),
                SourceTask("People Data Labs", lambda: _pdl_lookup(session, username, cfg)),
            ],
            stage="social",
            target=username,
        )
