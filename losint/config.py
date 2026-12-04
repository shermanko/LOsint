"""Isolated API key configuration, atomic settings persistence, and secret redaction."""

from __future__ import annotations

import json
import os
import re
import shutil
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from tempfile import NamedTemporaryFile
from threading import RLock
from typing import Any, Iterable
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from dotenv import dotenv_values, set_key

BASE_DIR = Path(__file__).resolve().parent.parent
ENV_FILE = BASE_DIR / ".env"
EXPORTS_DIR = BASE_DIR / "exports"

_SENSITIVE_QUERY_KEYS = frozenset({
    "api_key",
    "apikey",
    "access_key",
    "key",
    "token",
    "auth",
    "secret",
    "x-api-key",
})
_SENSITIVE_FIELD_NAMES = frozenset({
    "api_key",
    "apikey",
    "access_key",
    "authorization",
    "hibp-api-key",
    "x-api-key",
    "x-apikey",
})
_IPQS_PATH_RE = re.compile(r"(/api/json/phone/)([^/]+)(/)", re.IGNORECASE)
_QUERY_SECRET_RE = re.compile(
    r"([?&](?:api_key|apikey|access_key|key|token|auth|secret)=)([^&#\s]+)",
    re.IGNORECASE,
)
_AUTH_HEADER_RE = re.compile(r"\b(Bearer\s+)([A-Za-z0-9._\-+/=]{6,})", re.IGNORECASE)


def validate_api_key(value: object, *, allow_empty: bool = True) -> str:
    if not isinstance(value, str):
        raise ValueError("Введите API-ключ строкой.")
    value = value.strip()
    if not value:
        if allow_empty:
            return ""
        raise ValueError("Ключ не указан. Введите API-ключ из личного кабинета сервиса.")
    if any(char.isspace() for char in value):
        raise ValueError(
            "Ключ не должен содержать пробелы или переносы строк. Скопируйте ключ целиком без лишних символов."
        )
    if len(value) > 4096 or "${" in value or not all(33 <= ord(char) <= 126 for char in value):
        raise ValueError("Ключ содержит недопустимые символы. Укажите ключ одной строкой без подстановок переменных.")
    if len(value) < 4:
        raise ValueError("Ключ выглядит слишком коротким. Проверьте, что вы скопировали его полностью.")
    return value


def sanitize_url(url: str, secrets: Iterable[str] = ()) -> str:
    """Remove API keys and tokens from URLs before storing them in results or reports."""
    if not url:
        return ""
    try:
        parts = urlsplit(url)
        clean_path = _IPQS_PATH_RE.sub(r"\1***\3", parts.path)
        if parts.query:
            pairs = parse_qsl(parts.query, keep_blank_values=True)
            redacted_pairs = [
                (k, "***" if k.lower() in _SENSITIVE_QUERY_KEYS and v else v)
                for k, v in pairs
            ]
            clean_query = urlencode(redacted_pairs, doseq=True, safe="*")
        else:
            clean_query = ""
        cleaned = urlunsplit((parts.scheme, parts.netloc, clean_path, clean_query, parts.fragment))
    except ValueError:
        cleaned = _QUERY_SECRET_RE.sub(r"\1***", _IPQS_PATH_RE.sub(r"\1***\3", url))
    return redact_text(cleaned, secrets)


def redact_text(text: str, secrets: Iterable[str] = ()) -> str:
    """Redact known secrets and common token patterns from any text string."""
    if not text:
        return text
    cleaned = _IPQS_PATH_RE.sub(r"\1***\3", text)
    cleaned = _QUERY_SECRET_RE.sub(r"\1***", cleaned)
    cleaned = _AUTH_HEADER_RE.sub(r"\1***", cleaned)
    for secret in sorted({s for s in secrets if isinstance(s, str) and len(s) >= 4}, key=len, reverse=True):
        if secret in cleaned:
            cleaned = cleaned.replace(secret, "***")
    return cleaned


def redact_secrets(value: Any, secrets: Iterable[str] = ()) -> Any:
    """Recursively redact secrets from nested dicts/lists/strings."""
    secret_list = tuple(sorted({s for s in secrets if isinstance(s, str) and len(s) >= 4}, key=len, reverse=True))
    if isinstance(value, str):
        return redact_text(value, secret_list)
    if isinstance(value, dict):
        out: dict[Any, Any] = {}
        for k, v in value.items():
            key_l = str(k).lower()
            if key_l in _SENSITIVE_FIELD_NAMES and isinstance(v, str) and v.strip():
                out[k] = "***"
            else:
                out[k] = redact_secrets(v, secret_list)
        return out
    if isinstance(value, list):
        return [redact_secrets(item, secret_list) for item in value]
    if isinstance(value, tuple):
        return [redact_secrets(item, secret_list) for item in value]
    return value


@dataclass(frozen=True)
class ApiKeySpec:
    env_var: str
    service: str
    category: str
    description: str
    url: str


API_KEY_SPECS: list[ApiKeySpec] = [
    # Телефон
    ApiKeySpec(
        "NUMVERIFY_API_KEY",
        "Numverify",
        "Телефон",
        "Требуется ключ: валидация номера, оператор, страна, тип линии (HTTPS — на платных тарифах)",
        "https://numverify.com/product",
    ),
    ApiKeySpec(
        "ABSTRACT_PHONE_API_KEY",
        "AbstractAPI Phone",
        "Телефон",
        "Требуется ключ: оператор, регион и тип телефонной линии",
        "https://www.abstractapi.com/api/phone-validation-api",
    ),
    ApiKeySpec(
        "VERIPHONE_API_KEY",
        "Veriphone",
        "Телефон",
        "Требуется ключ: проверка оператора, типа телефона и валидности",
        "https://veriphone.io/",
    ),
    ApiKeySpec(
        "IPQS_API_KEY",
        "IPQualityScore",
        "Телефон",
        "Требуется ключ: Fraud Score, VoIP/burner-проверка, спам-риск",
        "https://www.ipqualityscore.com/create-account",
    ),
    # Электронная почта
    ApiKeySpec(
        "HIBP_API_KEY",
        "Have I Been Pwned",
        "Почта",
        "Платный ключ: проверка email по базам утечек HIBP v3",
        "https://haveibeenpwned.com/API/Key",
    ),
    ApiKeySpec(
        "HUNTER_API_KEY",
        "Hunter.io",
        "Почта / Домен",
        "Требуется ключ: верификация email и поиск корпоративных адресов домена",
        "https://hunter.io/api-keys",
    ),
    ApiKeySpec(
        "EMAILREP_API_KEY",
        "EmailRep.io",
        "Почта",
        "Требуется ключ: репутация email, утечки и связанные профили",
        "https://emailrep.io/key",
    ),
    ApiKeySpec(
        "ABSTRACT_EMAIL_API_KEY",
        "AbstractAPI Email",
        "Почта",
        "Требуется ключ: доставляемость, одноразовый домен, SMTP-проверка",
        "https://www.abstractapi.com/api/email-verification-validation-api",
    ),
    ApiKeySpec(
        "LEAKCHECK_API_KEY",
        "LeakCheck",
        "Почта",
        "Требуется ключ: поиск email по базам утечек LeakCheck API v2",
        "https://leakcheck.io/",
    ),
    # Никнейм / Соцсети
    ApiKeySpec(
        "GITHUB_TOKEN",
        "GitHub Token",
        "Никнейм / Почта",
        "Опционально: повышает лимит запросов к GitHub API (5000/ч вместо 60/ч)",
        "https://github.com/settings/tokens",
    ),
    ApiKeySpec(
        "SERPAPI_API_KEY",
        "SerpAPI",
        "Никнейм / Дорки",
        "Требуется ключ: автоматический поиск Google Dorks и упоминаний без капчи",
        "https://serpapi.com/manage-api-key",
    ),
    ApiKeySpec(
        "PDL_API_KEY",
        "People Data Labs",
        "Никнейм",
        "Требуется ключ: обогащение публичного профиля по GitHub-аккаунту",
        "https://dashboard.peopledatalabs.com/",
    ),
    # IP-адрес и Домен
    ApiKeySpec(
        "SHODAN_API_KEY",
        "Shodan",
        "IP / Домен",
        "Требуется ключ: полный отчёт по хосту и поддоменам (InternetDB работает бесплатно)",
        "https://account.shodan.io/",
    ),
    ApiKeySpec(
        "ABUSEIPDB_API_KEY",
        "AbuseIPDB",
        "IP-адрес",
        "Требуется ключ: жалобы на IP, Tor/VPN, уверенность в вредоносности",
        "https://www.abuseipdb.com/account/api",
    ),
    ApiKeySpec(
        "VIRUSTOTAL_API_KEY",
        "VirusTotal",
        "IP / Домен",
        "Требуется ключ: детекты антивирусов, репутация, пассивный DNS",
        "https://www.virustotal.com/gui/my-apikey",
    ),
    ApiKeySpec(
        "IPINFO_API_KEY",
        "IPinfo.io",
        "IP-адрес",
        "Требуется ключ: геолокация, ASN, hostname и метаданные провайдера",
        "https://ipinfo.io/account/token",
    ),
    ApiKeySpec(
        "GREYNOISE_API_KEY",
        "GreyNoise",
        "IP-адрес",
        "Требуется ключ (Community): проверка IP на массовое сканирование и RIOT",
        "https://viz.greynoise.io/account/api-key",
    ),
    ApiKeySpec(
        "SECURITYTRAILS_API_KEY",
        "SecurityTrails",
        "Домен",
        "Требуется ключ: список поддоменов из базы SecurityTrails",
        "https://securitytrails.com/app/account/credentials",
    ),
    ApiKeySpec(
        "URLSCAN_API_KEY",
        "URLScan.io",
        "Домен",
        "Опционально: публичный поиск работает без ключа, ключ повышает лимит",
        "https://urlscan.io/user/profile/",
    ),
]


class Config:
    """Thread-safe, instance-isolated configuration manager for .env keys and settings.json."""

    def __init__(self, env_path: Path = ENV_FILE, *, use_process_env: bool | None = None) -> None:
        self.env_path = env_path.resolve()
        self.settings_path = self.env_path.with_name("settings.json")
        self._default_exports_dir = (
            EXPORTS_DIR if self.env_path == ENV_FILE.resolve() else self.env_path.parent / "exports"
        )
        self._use_process_env = (self.env_path == ENV_FILE.resolve()) if use_process_env is None else use_process_env
        self._env_lock = RLock()
        self._settings_lock = RLock()
        self._env_values: dict[str, str] = {}
        self._settings_cache: dict[str, Any] = {}
        self._settings_mtime_ns: int | None = None
        self.reload()

    def reload(self) -> None:
        with self._env_lock:
            loaded: dict[str, str] = {}
            if self.env_path.exists():
                for k, v in dotenv_values(self.env_path, encoding="utf-8").items():
                    if k and v is not None:
                        loaded[k] = v.strip()
            self._env_values = loaded

    def read_settings(self) -> dict[str, Any]:
        with self._settings_lock:
            try:
                stat = self.settings_path.stat()
            except OSError:
                self._settings_cache = {}
                self._settings_mtime_ns = None
                return {}
            if self._settings_mtime_ns == stat.st_mtime_ns:
                return dict(self._settings_cache)
            try:
                parsed = json.loads(self.settings_path.read_text(encoding="utf-8"))
            except (OSError, ValueError):
                parsed = {}
            self._settings_cache = parsed if isinstance(parsed, dict) else {}
            self._settings_mtime_ns = stat.st_mtime_ns
            return dict(self._settings_cache)

    def update_settings(
        self,
        *,
        export_directory: str | None = None,
        show_search_progress: bool | None = None,
        confine_to_base: bool = False,
    ) -> dict[str, Any]:
        with self._settings_lock:
            settings = self.read_settings()
            if export_directory is not None:
                if not isinstance(export_directory, str):
                    raise ValueError("Некорректный путь к папке")
                raw_dir = export_directory.strip()
                if "\x00" in raw_dir:
                    raise ValueError("Некорректный путь к папке")
                base = self.env_path.parent.resolve()
                if not raw_dir:
                    directory = self._default_exports_dir.resolve()
                else:
                    candidate = Path(raw_dir)
                    if ".." in candidate.parts:
                        raise ValueError("Путь к папке не должен содержать переходы вверх ('..').")
                    if confine_to_base:
                        if candidate.is_absolute():
                            resolved = candidate.resolve()
                        else:
                            resolved = (base / candidate).resolve()
                        if not resolved.is_relative_to(base):
                            raise ValueError("В веб-интерфейсе папка отчётов должна находиться внутри папки проекта.")
                        directory = resolved
                    else:
                        directory = (base / candidate.expanduser()).resolve()
                if directory.exists() and directory.is_symlink():
                    raise ValueError("Символические ссылки для папки отчётов запрещены.")
                directory.mkdir(parents=True, exist_ok=True)
                settings["export_directory"] = str(directory)
            if show_search_progress is not None:
                if not isinstance(show_search_progress, bool):
                    raise ValueError("Ожидалось значение переключателя.")
                settings["show_search_progress"] = show_search_progress

            self.settings_path.parent.mkdir(parents=True, exist_ok=True)
            temp_path: Path | None = None
            try:
                with NamedTemporaryFile(
                    mode="w", encoding="utf-8", dir=self.settings_path.parent, delete=False
                ) as temp_file:
                    temp_path = Path(temp_file.name)
                    json.dump(settings, temp_file, ensure_ascii=False, indent=2)
                temp_path.replace(self.settings_path)
                self._settings_cache = dict(settings)
                with suppress(OSError):
                    self._settings_mtime_ns = self.settings_path.stat().st_mtime_ns
            finally:
                if temp_path is not None:
                    with suppress(OSError):
                        temp_path.unlink(missing_ok=True)
            return {
                "export_directory": str(self.export_directory),
                "show_search_progress": self.show_search_progress,
            }

    @property
    def export_directory(self) -> Path:
        settings = self.read_settings()
        directory = settings.get("export_directory")
        return Path(directory) if isinstance(directory, str) and directory else self._default_exports_dir

    @property
    def show_search_progress(self) -> bool:
        settings = self.read_settings()
        return bool(settings.get("show_search_progress"))

    def set_show_search_progress(self, enabled: bool) -> None:
        self.update_settings(show_search_progress=enabled)

    def set_export_directory(self, value: str) -> Path:
        self.update_settings(export_directory=value)
        return self.export_directory

    def get(self, env_var: str) -> str:
        with self._env_lock:
            if env_var in self._env_values:
                return self._env_values[env_var]
            if self._use_process_env:
                return (os.getenv(env_var) or "").strip()
            return ""

    def has(self, env_var: str) -> bool:
        return bool(self.get(env_var))

    def counts(self) -> tuple[int, int]:
        configured = sum(1 for spec in API_KEY_SPECS if self.has(spec.env_var))
        return configured, len(API_KEY_SPECS)

    def all_secret_values(self) -> list[str]:
        """Return all configured non-empty API keys for redaction in logs, AI prompts, and reports."""
        values: list[str] = []
        for spec in API_KEY_SPECS:
            val = self.get(spec.env_var)
            if val:
                values.append(val)
        for provider in ("OPENAI", "OPENROUTER", "CLAUDE", "GEMINI", "GROK", "DEEPSEEK", "CUSTOM"):
            val = self.get(f"LOSINT_AI_{provider}_API_KEY")
            if val:
                values.append(val)
        return values

    def set_key(self, env_var: str, value: str) -> None:
        cleaned = validate_api_key(value, allow_empty=True)
        self._save_env({env_var: cleaned})

    def ai_connection(self, provider: str | None = None) -> tuple[str, str, str, str]:
        with self._env_lock:
            provider = provider or self.get("LOSINT_AI_PROVIDER") or "openai"
            prefix = f"LOSINT_AI_{provider.upper()}"
            return (
                provider,
                self.get(f"{prefix}_BASE_URL"),
                self.get(f"{prefix}_MODEL"),
                self.get(f"{prefix}_API_KEY"),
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
        self.env_path.parent.mkdir(parents=True, exist_ok=True)
        with self._env_lock, NamedTemporaryFile(dir=self.env_path.parent, delete=False) as temp:
            temp_path = Path(temp.name)
            temp.close()
            try:
                if self.env_path.exists():
                    shutil.copyfile(self.env_path, temp_path)
                for name, value in values.items():
                    set_key(temp_path, name, value, encoding="utf-8")
                temp_path.replace(self.env_path)
                for name, value in values.items():
                    self._env_values[name] = value
            finally:
                with suppress(OSError):
                    temp_path.unlink(missing_ok=True)
