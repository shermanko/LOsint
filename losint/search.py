"""Unified search modes, query detection, type override, and chain helpers."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass
from typing import Any, Awaitable, Callable
from urllib.parse import urlsplit

from losint.config import Config
from losint.modules.base import SourceTask, make_result, run_tasks
from losint.modules.domain import investigate_domain, normalize_domain
from losint.modules.dorks import investigate_dorks, search_public_mentions
from losint.modules.email_osint import investigate_email
from losint.modules.ip_osint import investigate_ip
from losint.modules.phone import investigate_phone, normalize_phone
from losint.modules.social import investigate_social
from losint.workflow import investigate_chain as domain_chain


@dataclass(frozen=True)
class QueryTypeSpec:
    key: str
    title: str
    short_desc: str
    instruction: str
    placeholder: str
    tools_hint: str
    handler: Callable[[str, Config], Awaitable[list[dict[str, Any]]]]


@dataclass(frozen=True)
class ModeSpec:
    digit: str
    key: str
    title: str
    short_desc: str
    instruction: str
    placeholder: str
    tools_hint: str


@dataclass(frozen=True)
class DetectedQuery:
    query_type: str
    title: str
    target: str
    raw: str
    reason: str
    steps: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "query_type": self.query_type,
            "title": self.title,
            "target": self.target,
            "raw": self.raw,
            "reason": self.reason,
            "steps": list(self.steps),
        }


async def search_mentions(target: str, cfg: Config) -> list[dict[str, Any]]:
    async def _run() -> dict[str, Any]:
        try:
            mentions = await search_public_mentions([f'"{target}"'], cfg)
            status = str(mentions.get("status") or ("ok" if mentions.get("matches") else "not_found"))
            error = mentions.get("error") or (None if status == "ok" else mentions.get("mentions"))
            clean_data = {k: v for k, v in mentions.items() if k not in ("status", "error")}
            return make_result(
                "Публичные упоминания",
                status,
                data=clean_data,
                error=error,
                url=(mentions.get("links") or [{}])[0].get("url", ""),
                raw=mentions,
            )
        except Exception as exc:
            return make_result("Публичные упоминания", "error", error=f"Ошибка поиска упоминаний ({type(exc).__name__})")

    return await run_tasks([SourceTask("Публичные упоминания", _run, stage="mentions", target=target)])


QUERY_TYPES: dict[str, QueryTypeSpec] = {
    "phone": QueryTypeSpec(
        key="phone",
        title="Телефон",
        short_desc="Формат номера и код страны локально; оператор, тип линии и риск — по API-ключам",
        instruction="Введите номер телефона в международном формате (например: +380501234567 или +14155552671).",
        placeholder="Номер телефона (+...)",
        tools_hint="Бесплатно: Local Parser · По ключу: Numverify, AbstractAPI, Veriphone, IPQualityScore",
        handler=investigate_phone,
    ),
    "email": QueryTypeSpec(
        key="email",
        title="Электронная почта",
        short_desc="MX/SPF/DMARC, Gravatar, GitHub; утечки и репутация — по API-ключам",
        instruction="Введите email-адрес (например: example@gmail.com).",
        placeholder="Email-адрес",
        tools_hint="Бесплатно: DNS/MX/SPF/DMARC, Gravatar, GitHub · По ключу: EmailRep, HIBP, Hunter, AbstractAPI, LeakCheck",
        handler=investigate_email,
    ),
    "social": QueryTypeSpec(
        key="social",
        title="Никнейм",
        short_desc="Поиск профилей по 23 площадкам, GitHub API; Reddit может ограничивать анонимные запросы",
        instruction="Введите никнейм без @ или с @ (например: torvalds или @durov).",
        placeholder="Никнейм (username)",
        tools_hint="Бесплатно: 23 площадки, GitHub API, Reddit (возможен блок 403) · По ключу: SerpAPI, People Data Labs",
        handler=investigate_social,
    ),
    "ip": QueryTypeSpec(
        key="ip",
        title="IP-адрес",
        short_desc="rDNS, ipapi.co, ipwho.is, RIPEstat, Shodan InternetDB; угрозы и расширенный анализ — по ключам",
        instruction="Введите IPv4 или IPv6 адрес (например: 8.8.8.8 или 1.1.1.1).",
        placeholder="IP-адрес",
        tools_hint="Бесплатно: rDNS, ipapi.co, ipwho.is, RIPEstat, Shodan InternetDB · По ключу: Shodan, AbuseIPDB, VirusTotal, IPinfo, GreyNoise",
        handler=investigate_ip,
    ),
    "domain": QueryTypeSpec(
        key="domain",
        title="Домен",
        short_desc="DNS (DoH), DNSSEC, RDAP, TLS-сертификат, crt.sh, HTTP-заголовки, URLScan",
        instruction="Введите доменное имя или URL (например: github.com или https://example.com).",
        placeholder="Домен или URL",
        tools_hint="Бесплатно: Cloudflare DoH, Google DNSSEC, RDAP, SSL/TLS, crt.sh, HTTP, URLScan · По ключу: VirusTotal, SecurityTrails, Shodan, Hunter",
        handler=investigate_domain,
    ),
    "mentions": QueryTypeSpec(
        key="mentions",
        title="Имя / упоминания",
        short_desc="Поиск публичных упоминаний по точной фразе (DuckDuckGo + резерв SerpAPI + ручные ссылки)",
        instruction="Введите имя, фамилию или фразу для поиска публичных упоминаний.",
        placeholder="Имя, фамилия или фраза",
        tools_hint="Бесплатно: DuckDuckGo (возможны лимиты), ручные ссылки Google/DDG · По ключу: SerpAPI",
        handler=search_mentions,
    ),
}

QUERY_TYPE_ORDER: tuple[str, ...] = ("phone", "email", "social", "ip", "domain", "mentions")

DORK_PRESETS: tuple[dict[str, str], ...] = (
    {"id": "1", "title": "Авто-подбор по типу цели"},
    {"id": "2", "title": "Соцсети, форумы, GitHub и пасты"},
    {"id": "3", "title": "Документы (PDF/DOCX/XLSX) и утечки"},
    {"id": "4", "title": "Домен: поддомены, админки, конфиги"},
)

# Canonical search modes shared identically between terminal and browser
MODES: dict[str, ModeSpec] = {
    "1": ModeSpec(
        digit="1",
        key="search",
        title="Поиск",
        short_desc="Одно поле для ника, имени, телефона, почты, IP или домена с проверкой типа",
        instruction="Введите ник, имя, телефон (+...), почту, IP или домен. Тип определится автоматически и его можно сразу поправить.",
        placeholder="Ник, имя, телефон, почта, IP или домен",
        tools_hint="Телефон · Почта · Никнейм · IP-адрес · Домен · Имя / упоминания",
    ),
    "2": ModeSpec(
        digit="2",
        key="chain",
        title="Цепочка проверок",
        short_desc="Пошаговая проверка: домен → DNS → до 4 публичных IP, либо профиль + упоминания",
        instruction="Введите цель для пошаговой цепочки: домен, URL, телефон (+...), почту, @ник, IP или имя.",
        placeholder="Цель для цепочки проверок",
        tools_hint="Пошаговый маршрут · Слияние фактов · Разделение расхождений",
    ),
    "3": ModeSpec(
        digit="3",
        key="dorks",
        title="Поиск по доркам",
        short_desc="Генерация OSINT-дорков (4 режима), авто-поиск и готовые ссылки Google",
        instruction="Введите никнейм, телефон, email, домен или имя для построения OSINT-дорков.",
        placeholder="Цель для OSINT-дорков",
        tools_hint="Генератор дорков · DuckDuckGo (возможны лимиты) · SerpAPI (по ключу) · Ссылки Google",
    ),
}

MODES_BY_KEY: dict[str, ModeSpec] = {spec.key: spec for spec in MODES.values()}

_EMAIL_IN_TEXT_RE = re.compile(r"(?<![\w.+%-])[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}(?![\w-])")
_USERNAME_RE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.-]{1,38}")
_DOMAIN_RE = re.compile(r"(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?[.])+(?:[a-zA-Z]{2,63}|xn--[a-zA-Z0-9-]{2,59})")


def chain_steps_for(query_type: str, target: str) -> tuple[str, ...]:
    if query_type == "domain":
        return (
            f"1. Проверка домена {target} (DNS, DNSSEC, RDAP, TLS, crt.sh, HTTP и API)",
            "2. Извлечение до 4 публичных IP-адресов из записей A / AAAA",
            "3. Проверка каждого найденного IP (rDNS, геолокация, ASN и репутация)",
            "4. Сводка фактов и выделение расхождений между источниками",
        )
    if query_type == "mentions":
        return (
            f"1. Поиск публичных упоминаний по фразе «{target}»",
            "2. Подготовка ссылок для ручной проверки",
        )
    label = QUERY_TYPES[query_type].title
    return (
        f"1. Профильная проверка ({label}: {target})",
        f"2. Поиск публичных упоминаний для «{target}»",
        "3. Сводка фактов и выделение расхождений между источниками",
    )


def _clean_input(raw: str) -> str:
    value = raw.strip().strip('«»"“”').strip()
    return value.replace("\u200b", "").replace("\ufeff", "")


def detect_query_info(raw_value: str) -> DetectedQuery:
    """Detect the most likely query type and return a structured explanation."""
    value = _clean_input(raw_value)
    if not value:
        raise ValueError("Введите ник, имя, телефон, почту, IP или домен.")

    no_mailto = value.removeprefix("mailto:").strip()
    addresses = _EMAIL_IN_TEXT_RE.findall(no_mailto)
    if len(addresses) == 1:
        addr = addresses[0]
        return DetectedQuery(
            query_type="email",
            title=QUERY_TYPES["email"].title,
            target=addr,
            raw=raw_value,
            reason="Найден email-адрес",
            steps=chain_steps_for("email", addr),
        )

    if value.startswith("@") and _USERNAME_RE.fullmatch(value[1:]):
        nick = value[1:]
        return DetectedQuery(
            query_type="social",
            title=QUERY_TYPES["social"].title,
            target=nick,
            raw=raw_value,
            reason="Указан никнейм с префиксом @",
            steps=chain_steps_for("social", nick),
        )

    try:
        ip_str = str(ipaddress.ip_address(value))
        return DetectedQuery(
            query_type="ip",
            title=QUERY_TYPES["ip"].title,
            target=ip_str,
            raw=raw_value,
            reason="Распознан IP-адрес",
            steps=chain_steps_for("ip", ip_str),
        )
    except ValueError:
        pass

    if re.fullmatch(r"[^@ /\s]+@[^@ /\s]+[.][^@ /\s]+", no_mailto):
        return DetectedQuery(
            query_type="email",
            title=QUERY_TYPES["email"].title,
            target=no_mailto,
            raw=raw_value,
            reason="Распознан email-адрес",
            steps=chain_steps_for("email", no_mailto),
        )

    if re.fullmatch(r"(?:\+|00)[0-9 ()-]+", value):
        digits = re.sub(r"[^0-9]", "", value)
        if value.startswith("00"):
            digits = digits[2:]
        if 7 <= len(digits) <= 15:
            phone = "+" + digits
            return DetectedQuery(
                query_type="phone",
                title=QUERY_TYPES["phone"].title,
                target=phone,
                raw=raw_value,
                reason="Распознан международный номер телефона",
                steps=chain_steps_for("phone", phone),
            )

    if "://" in value or ("." in value and " " not in value):
        url = urlsplit(value if "://" in value else "//" + value)
        raw_host = (url.hostname or "").lower().rstrip(".")
        try:
            ascii_host = raw_host.encode("idna").decode("ascii") if raw_host else ""
        except UnicodeError:
            ascii_host = raw_host
        if url.scheme in ("", "http", "https") and not url.username and not url.password:
            if ascii_host and _DOMAIN_RE.fullmatch(ascii_host):
                return DetectedQuery(
                    query_type="domain",
                    title=QUERY_TYPES["domain"].title,
                    target=ascii_host,
                    raw=raw_value,
                    reason="Распознано доменное имя или URL",
                    steps=chain_steps_for("domain", ascii_host),
                )

    if _USERNAME_RE.fullmatch(value) and not value.isdigit():
        return DetectedQuery(
            query_type="social",
            title=QUERY_TYPES["social"].title,
            target=value,
            raw=raw_value,
            reason="Одно слово латиницей — вероятно никнейм",
            steps=chain_steps_for("social", value),
        )

    if any(char.isalnum() for char in value):
        return DetectedQuery(
            query_type="mentions",
            title=QUERY_TYPES["mentions"].title,
            target=value,
            raw=raw_value,
            reason="Имя или фраза — поиск публичных упоминаний",
            steps=chain_steps_for("mentions", value),
        )

    raise ValueError("Введите ник, имя, телефон, почту, IP или домен.")


def detect_query(value: str) -> tuple[QueryTypeSpec, str]:
    """Return (QueryTypeSpec, normalized_target) for a raw user query."""
    info = detect_query_info(value)
    return QUERY_TYPES[info.query_type], info.target


def coerce_query(raw_value: str, query_type: str) -> tuple[QueryTypeSpec, str]:
    """Normalize raw_value according to an explicitly chosen query type."""
    if query_type not in QUERY_TYPES:
        raise ValueError("Неизвестный тип запроса.")
    value = _clean_input(raw_value)
    if not value:
        raise ValueError("Введите значение для поиска.")

    spec = QUERY_TYPES[query_type]
    if query_type == "phone":
        return spec, normalize_phone(value)
    if query_type == "email":
        cleaned = value.removeprefix("mailto:").strip()
        addresses = _EMAIL_IN_TEXT_RE.findall(cleaned)
        return spec, addresses[0] if len(addresses) == 1 else cleaned
    if query_type == "social":
        return spec, value.lstrip("@").strip()
    if query_type == "ip":
        return spec, value.strip()
    if query_type == "domain":
        return spec, normalize_domain(value) or value
    return spec, value


async def run_search(
    mode_key: str,
    raw_target: str,
    cfg: Config,
    *,
    query_type: str | None = None,
    dorks_preset: str = "1",
) -> tuple[str, str, str, list[dict[str, Any]], DetectedQuery | None]:
    """Execute a search in one of the unified modes: 'search', 'chain', or 'dorks'.

    Returns: (category_key, category_title, normalized_target, results, detected_info)
    """
    if mode_key == "dorks":
        target = _clean_input(raw_target)
        results = await investigate_dorks(target, cfg, preset=dorks_preset)
        return "dorks", MODES_BY_KEY["dorks"].title, target, results, None

    if mode_key == "chain":
        detected = detect_query_info(raw_target)
        if query_type and query_type in QUERY_TYPES and query_type != detected.query_type:
            spec, target = coerce_query(raw_target, query_type)
            detected = DetectedQuery(
                query_type=spec.key,
                title=spec.title,
                target=target,
                raw=raw_target,
                reason="Тип задан пользователем",
                steps=chain_steps_for(spec.key, target),
            )
        results = await investigate_chain(detected.target, cfg, query_type=detected.query_type)
        return "chain", f"Цепочка проверок · {detected.title}", detected.target, results, detected

    # Default primary scenario: "search" (or direct query_type key)
    if query_type and query_type in QUERY_TYPES:
        spec, target = coerce_query(raw_target, query_type)
        detected = DetectedQuery(
            query_type=spec.key,
            title=spec.title,
            target=target,
            raw=raw_target,
            reason="Тип выбран пользователем",
            steps=chain_steps_for(spec.key, target),
        )
    else:
        detected = detect_query_info(raw_target)
        spec = QUERY_TYPES[detected.query_type]
        target = detected.target

    results = await spec.handler(target, cfg)
    for row in results:
        if not row.get("target"):
            row["target"] = target
        if not row.get("stage"):
            row["stage"] = spec.key
    return spec.key, spec.title, target, results, detected


async def investigate_chain(value: str, cfg: Config, *, query_type: str | None = None) -> list[dict[str, Any]]:
    value = _clean_input(value)
    if query_type and query_type in QUERY_TYPES:
        spec, target = coerce_query(value, query_type)
    else:
        try:
            spec, target = detect_query(value)
        except ValueError:
            return [make_result("Ввод", "error", error="Введите значение для поиска.")]

    if spec.key == "domain":
        return await domain_chain(target, cfg)

    rows: list[dict[str, Any]] = []
    if spec.key != "mentions":
        primary = await spec.handler(target, cfg)
        for row in primary:
            row.setdefault("target", target)
            row.setdefault("stage", spec.key)
        rows.extend(primary)

    mention_rows = await search_mentions(target, cfg)
    rows.extend(mention_rows)

    plan = make_result(
        "План цепочки",
        "ok",
        data={
            "Цель": target,
            "Тип цели": spec.title,
            "Шаги": list(chain_steps_for(spec.key, target)),
        },
    )
    plan["kind"] = "plan"
    plan["target"] = target
    plan["stage"] = "plan"
    rows.append(plan)
    return rows
