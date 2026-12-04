"""Search categories shared by the terminal and browser."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Awaitable, Callable

from losint.config import Config
from losint.modules.domain import investigate_domain
from losint.modules.dorks import investigate_dorks
from losint.modules.email_osint import investigate_email
from losint.modules.ip_osint import investigate_ip
from losint.modules.phone import investigate_phone
from losint.modules.social import investigate_social


@dataclass(frozen=True)
class TabSpec:
    digit: str
    key: str
    title: str
    short_desc: str
    instruction: str
    placeholder: str
    tools_hint: str
    handler: Callable[[str, Config], Awaitable[list[dict[str, Any]]]]


TABS: dict[str, TabSpec] = {
    "1": TabSpec(
        digit="1",
        key="phone",
        title="Номер",
        short_desc="Анализ номера телефона, страна, оператор, валидность, fraud-риск",
        instruction="Введите номер телефона в международном формате (например: +380501234567 или +14155552671).",
        placeholder="Номер телефона",
        tools_hint="Local Parser · Numverify · AbstractAPI · Veriphone · IPQualityScore",
        handler=investigate_phone,
    ),
    "2": TabSpec(
        digit="2",
        key="email",
        title="Почта",
        short_desc="DNS (MX/SPF/DMARC), Gravatar, GitHub, утечки, репутация",
        instruction="Введите email адрес для проверки (например: example@gmail.com).",
        placeholder="Email адрес",
        tools_hint="DNS/MX/SPF/DMARC · Gravatar · GitHub · EmailRep · HIBP · Hunter.io · AbstractAPI · LeakCheck",
        handler=investigate_email,
    ),
    "3": TabSpec(
        digit="3",
        key="social",
        title="Соцсети",
        short_desc="Поиск никнейма по 23+ площадкам, GitHub/Reddit API, SerpAPI",
        instruction="Напишите никнейм / username без символа @ (например: torvalds или durov).",
        placeholder="Никнейм (username)",
        tools_hint="23+ платформ · GitHub API · Reddit API · SerpAPI · People Data Labs",
        handler=investigate_social,
    ),
    "4": TabSpec(
        digit="4",
        key="ip",
        title="IP",
        short_desc="Геолокация, ASN/ISP, Reverse DNS, открытые порты, угрозы и репутация",
        instruction="Введите IPv4 или IPv6 адрес (например: 8.8.8.8 или 1.1.1.1).",
        placeholder="IP адрес",
        tools_hint="rDNS · ip-api · ipwho.is · RIPEstat · Shodan · AbuseIPDB · VirusTotal · IPinfo · GreyNoise",
        handler=investigate_ip,
    ),
    "5": TabSpec(
        digit="5",
        key="domain",
        title="Домен",
        short_desc="DNS, RDAP WHOIS, SSL сертификат, поддомены crt.sh, заголовки, репутация",
        instruction="Введите доменное имя или URL (например: github.com или openai.com).",
        placeholder="Домен",
        tools_hint="DoH DNS · Google DNSSEC · RDAP WHOIS · SSL/TLS · crt.sh · HTTP · URLScan · VirusTotal · SecurityTrails · Shodan · Hunter",
        handler=investigate_domain,
    ),
    "6": TabSpec(
        digit="6",
        key="dorks",
        title="Google Dorks",
        short_desc="Авто-генерация и автоматический поиск по OSINT-доркам + открытие в браузере",
        instruction="Введите цель: никнейм, телефон, email, домен или ФИО.",
        placeholder="Цель для Google Dorks",
        tools_hint="Авто-генератор дорков · DuckDuckGo авто-поиск · SerpAPI (Google) · Открытие в браузере",
        handler=investigate_dorks,
    ),
}
