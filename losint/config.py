"""API key configuration and .env persistence for LOsint."""

from __future__ import annotations

import json
import os
import shutil
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from tempfile import NamedTemporaryFile
from threading import RLock

from dotenv import load_dotenv, set_key

BASE_DIR = Path(__file__).resolve().parent.parent
ENV_FILE = BASE_DIR / ".env"
EXPORTS_DIR = BASE_DIR / "exports"


def validate_api_key(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError("Введите API-ключ.")
    value = value.strip()
    if len(value) > 4096 or "${" in value or not all(33 <= ord(char) <= 126 for char in value):
        raise ValueError("Укажите ключ одной строкой без пробелов и подстановок переменных.")
    return value


@dataclass(frozen=True)
class ApiKeySpec:
    env_var: str
    service: str
    category: str
    description: str
    url: str


API_KEY_SPECS: list[ApiKeySpec] = [
    # 1. Phone (Номер)
    ApiKeySpec(
        "NUMVERIFY_API_KEY",
        "Numverify",
        "Номер",
        "Валидация номера, оператор, страна, тип линии",
        "https://numverify.com/product",
    ),
    ApiKeySpec(
        "ABSTRACT_PHONE_API_KEY",
        "AbstractAPI Phone",
        "Номер",
        "Детальная информация о номере, оператор и регион",
        "https://www.abstractapi.com/api/phone-validation-api",
    ),
    ApiKeySpec(
        "VERIPHONE_API_KEY",
        "Veriphone",
        "Номер",
        "Проверка оператора, типа телефона и валидности",
        "https://veriphone.io/",
    ),
    ApiKeySpec(
        "IPQS_API_KEY",
        "IPQualityScore",
        "Номер",
        "Fraud Score, VoIP/burner проверка, спам-риск",
        "https://www.ipqualityscore.com/create-account",
    ),
    # 2. Email (Почта)
    ApiKeySpec(
        "HIBP_API_KEY",
        "Have I Been Pwned",
        "Почта",
        "Поиск утечек баз данных и паст по email",
        "https://haveibeenpwned.com/API/Key",
    ),
    ApiKeySpec(
        "HUNTER_API_KEY",
        "Hunter.io",
        "Почта / Домен",
        "Верификация email и поиск корпоративных почт домена",
        "https://hunter.io/api-keys",
    ),
    ApiKeySpec(
        "EMAILREP_API_KEY",
        "EmailRep.io",
        "Почта",
        "Репутация email, утечки, соцпрофили, подозрительность",
        "https://emailrep.io/key",
    ),
    ApiKeySpec(
        "ABSTRACT_EMAIL_API_KEY",
        "AbstractAPI Email",
        "Почта",
        "Доставляемость, одноразовость, quality score",
        "https://www.abstractapi.com/api/email-verification-validation-api",
    ),
    ApiKeySpec(
        "LEAKCHECK_API_KEY",
        "LeakCheck",
        "Почта",
        "Проверка email по базам утечек LeakCheck",
        "https://leakcheck.io/",
    ),
    # 3. Social (Соцсети)
    ApiKeySpec(
        "GITHUB_TOKEN",
        "GitHub Token",
        "Соцсети",
        "Повышенный лимит GitHub API, расширенные данные профиля",
        "https://github.com/settings/tokens",
    ),
    ApiKeySpec(
        "SERPAPI_API_KEY",
        "SerpAPI",
        "Соцсети",
        "Поиск упоминаний никнейма в Google (OSINT dorks)",
        "https://serpapi.com/manage-api-key",
    ),
    ApiKeySpec(
        "PDL_API_KEY",
        "People Data Labs",
        "Соцсети",
        "Обогащение профиля человека и связанных соцсетей",
        "https://dashboard.peopledatalabs.com/",
    ),
    # 4. IP & 5. Domain (IP / Домен)
    ApiKeySpec(
        "SHODAN_API_KEY",
        "Shodan",
        "IP / Домен",
        "Открытые порты, сервисы, CVE, баннеры, поддомены",
        "https://account.shodan.io/",
    ),
    ApiKeySpec(
        "ABUSEIPDB_API_KEY",
        "AbuseIPDB",
        "IP",
        "Уровень угроз, жалобы на IP, Tor/VPN, ISP",
        "https://www.abuseipdb.com/account/api",
    ),
    ApiKeySpec(
        "VIRUSTOTAL_API_KEY",
        "VirusTotal",
        "IP / Домен",
        "Репутация, антивирусные детекты, категории, DNS",
        "https://www.virustotal.com/gui/my-apikey",
    ),
    ApiKeySpec(
        "IPINFO_API_KEY",
        "IPinfo.io",
        "IP",
        "Геолокация, ASN, компания, privacy/VPN детекция",
        "https://ipinfo.io/account/token",
    ),
    ApiKeySpec(
        "GREYNOISE_API_KEY",
        "GreyNoise",
        "IP",
        "Анализ сканеров интернета, RIOT и вредоносной активности",
        "https://viz.greynoise.io/account/api-key",
    ),
    ApiKeySpec(
        "SECURITYTRAILS_API_KEY",
        "SecurityTrails",
        "Домен",
        "История DNS, поддомены, связанные домены",
        "https://securitytrails.com/app/account/credentials",
    ),
    ApiKeySpec(
        "URLSCAN_API_KEY",
        "URLScan.io",
        "Домен",
        "Сканы сайта, вердикты, скриншоты, связанные IP",
        "https://urlscan.io/user/profile/",
    ),
]


class Config:
    """Manages API keys loaded from environment variables and .env file."""

    def __init__(self, env_path: Path = ENV_FILE) -> None:
        self.env_path = env_path
        self.settings_path = env_path.with_name("settings.json")
        self._env_lock = RLock()
        self.reload()

    @property
    def export_directory(self) -> Path:
        try:
            settings = json.loads(self.settings_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return EXPORTS_DIR
        directory = settings.get("export_directory") if isinstance(settings, dict) else None
        return Path(directory) if isinstance(directory, str) and directory else EXPORTS_DIR

    def set_export_directory(self, value: str) -> Path:
        value = value.strip()
        if "\x00" in value:
            raise ValueError("Некорректный путь к папке")
        directory = (BASE_DIR / Path(value).expanduser()).resolve() if value else EXPORTS_DIR
        directory.mkdir(parents=True, exist_ok=True)

        temp_path = None
        try:
            with NamedTemporaryFile(
                mode="w", encoding="utf-8", dir=self.settings_path.parent, delete=False
            ) as temp_file:
                temp_path = Path(temp_file.name)
                json.dump({"export_directory": str(directory)}, temp_file, ensure_ascii=False, indent=2)
            temp_path.replace(self.settings_path)
        finally:
            if temp_path is not None:
                with suppress(OSError):
                    temp_path.unlink(missing_ok=True)
        return directory

    def reload(self) -> None:
        if self.env_path.exists():
            load_dotenv(self.env_path, override=True)

    def get(self, env_var: str) -> str:
        return (os.getenv(env_var) or "").strip()

    def has(self, env_var: str) -> bool:
        return bool(self.get(env_var))

    def counts(self) -> tuple[int, int]:
        configured = sum(1 for spec in API_KEY_SPECS if self.has(spec.env_var))
        return configured, len(API_KEY_SPECS)

    def set_key(self, env_var: str, value: str) -> None:
        self._save_env({env_var: value.strip()})

    def ai_connection(self, provider: str | None = None) -> tuple[str, str, str, str]:
        with self._env_lock:
            provider = provider or self.get("LOSINT_AI_PROVIDER") or "openai"
            prefix = f"LOSINT_AI_{provider.upper()}"
            return (
                provider, self.get(f"{prefix}_BASE_URL"),
                self.get(f"{prefix}_MODEL"), self.get(f"{prefix}_API_KEY"),
            )

    def set_ai_connection(self, provider: str, base_url: str, model: str, key: str | None = None) -> None:
        with self._env_lock:
            _, old_base, _, old_key = self.ai_connection(provider)
            if provider == "custom" and key is None and old_key and old_base.rstrip("/") != base_url:
                raise ValueError("Для нового адреса введите его ключ или выберите «Удалить ключ».")
            prefix = f"LOSINT_AI_{provider.upper()}"
            values = {"LOSINT_AI_PROVIDER": provider, f"{prefix}_MODEL": model}
            if provider == "custom":
                values[f"{prefix}_BASE_URL"] = base_url
            if key is not None:
                values[f"{prefix}_API_KEY"] = key
            self._save_env(values)

    def _save_env(self, values: dict[str, str]) -> None:
        with self._env_lock, NamedTemporaryFile(dir=self.env_path.parent, delete=False) as temp:
            temp_path = Path(temp.name)
            temp.close()
            try:
                if self.env_path.exists():
                    shutil.copyfile(self.env_path, temp_path)
                for name, value in values.items():
                    set_key(temp_path, name, value, encoding="utf-8")
                temp_path.replace(self.env_path)
                os.environ.update(values)
            finally:
                with suppress(OSError):
                    temp_path.unlink(missing_ok=True)
