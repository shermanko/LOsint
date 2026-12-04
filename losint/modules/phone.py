"""Tab 1: Phone Number OSINT module."""

from __future__ import annotations

import re
from typing import Any

import aiohttp

from losint.config import Config
from losint.modules.base import DEFAULT_TIMEOUT, fetch_json, make_result, no_key_result, run_tasks

# Built-in international dialing codes table (fallback when phonenumbers is not installed)
_COUNTRY_CODES: dict[str, tuple[str, str]] = {
    "380": ("Украина", "UA"),
    "375": ("Беларусь", "BY"),
    "374": ("Армения", "AM"),
    "373": ("Молдова", "MD"),
    "372": ("Эстония", "EE"),
    "371": ("Латвия", "LV"),
    "370": ("Литва", "LT"),
    "995": ("Грузия", "GE"),
    "994": ("Азербайджан", "AZ"),
    "998": ("Узбекистан", "UZ"),
    "996": ("Кыргызстан", "KG"),
    "992": ("Таджикистан", "TJ"),
    "993": ("Туркменистан", "TM"),
    "77": ("Казахстан", "KZ"),
    "7": ("Россия / Казахстан", "RU/KZ"),
    "1": ("США / Канада", "US/CA"),
    "44": ("Великобритания", "GB"),
    "49": ("Германия", "DE"),
    "33": ("Франция", "FR"),
    "39": ("Италия", "IT"),
    "34": ("Испания", "ES"),
    "48": ("Польша", "PL"),
    "420": ("Чехия", "CZ"),
    "31": ("Нидерланды", "NL"),
    "41": ("Швейцария", "CH"),
    "43": ("Австрия", "AT"),
    "46": ("Швеция", "SE"),
    "47": ("Норвегия", "NO"),
    "358": ("Финляндия", "FI"),
    "90": ("Турция", "TR"),
    "972": ("Израиль", "IL"),
    "971": ("ОАЭ", "AE"),
    "86": ("Китай", "CN"),
    "81": ("Япония", "JP"),
    "82": ("Южная Корея", "KR"),
    "91": ("Индия", "IN"),
    "55": ("Бразилия", "BR"),
    "61": ("Австралия", "AU"),
}


def normalize_phone(raw: str) -> str:
    digits = re.sub(r"[^\d+]", "", raw.strip())
    if not digits:
        return ""
    if digits.startswith("00"):
        digits = "+" + digits[2:]
    elif not digits.startswith("+"):
        digits = "+" + digits
    return digits


async def _local_phone_analysis(phone: str) -> dict[str, Any]:
    clean_digits = re.sub(r"\D", "", phone)
    valid_len = 7 <= len(clean_digits) <= 15

    # Try optional Google phonenumbers library if available
    try:
        import phonenumbers  # type: ignore
        from phonenumbers import carrier, geocoder, timezone  # type: ignore

        parsed = phonenumbers.parse(phone, None)
        is_valid = phonenumbers.is_valid_number(parsed)
        is_possible = phonenumbers.is_possible_number(parsed)
        e164 = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164)
        intl = phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL)
        region_code = phonenumbers.region_code_for_number(parsed) or "—"
        location = geocoder.description_for_number(parsed, "ru") or geocoder.description_for_number(parsed, "en") or "—"
        op = carrier.name_for_number(parsed, "ru") or carrier.name_for_number(parsed, "en") or "—"
        tzs = list(timezone.time_zones_for_number(parsed))
        num_type = str(phonenumbers.number_type(parsed)).split(".")[-1]
        return make_result(
            source="Local Phone Parser (libphonenumber)",
            status="ok",
            data={
                "E.164": e164,
                "Международный формат": intl,
                "Валидный": is_valid,
                "Возможный": is_possible,
                "Код страны (ISO)": region_code,
                "Регион": location,
                "Оператор": op,
                "Тип номера": num_type,
                "Часовые пояса": tzs,
            },
        )
    except Exception:
        pass

    # Pure-Python fallback
    matched_code = "—"
    matched_country = "Не определена"
    matched_iso = "—"
    for code in sorted(_COUNTRY_CODES.keys(), key=len, reverse=True):
        if clean_digits.startswith(code):
            matched_code = f"+{code}"
            matched_country, matched_iso = _COUNTRY_CODES[code]
            break

    return make_result(
        source="Local Phone Parser",
        status="ok",
        data={
            "E.164": f"+{clean_digits}",
            "Количество цифр": len(clean_digits),
            "Валидность длины (7–15)": valid_len,
            "Код страны": matched_code,
            "Страна": matched_country,
            "ISO": matched_iso,
            "Примечание": "Для проверки оператора, активности и спам-риска добавьте ключи в настройках API.",
        },
    )


async def _numverify(session: aiohttp.ClientSession, phone: str, cfg: Config) -> dict[str, Any]:
    key = cfg.get("NUMVERIFY_API_KEY")
    if not key:
        return no_key_result("Numverify", "NUMVERIFY_API_KEY")

    digits = re.sub(r"\D", "", phone)
    status, data, err = await fetch_json(
        session,
        "https://apilayer.net/api/validate",
        params={"access_key": key, "number": digits, "format": 1},
    )
    if err or status != 200 or not isinstance(data, dict):
        return make_result("Numverify", "error", error=err or "Некорректный ответ", requires_key=True, key_name="NUMVERIFY_API_KEY")
    if data.get("success") is False:
        msg = data.get("error", {}).get("info", "Ошибка API Numverify")
        return make_result("Numverify", "error", error=msg, requires_key=True, key_name="NUMVERIFY_API_KEY")

    return make_result(
        "Numverify",
        "ok",
        data={
            "Валидный": data.get("valid"),
            "Страна": f"{data.get('country_name', '—')} ({data.get('country_code', '—')})",
            "Регион": data.get("location") or "—",
            "Оператор": data.get("carrier") or "—",
            "Тип линии": data.get("line_type") or "—",
            "Международный": data.get("international_format") or "—",
        },
        requires_key=True,
        key_name="NUMVERIFY_API_KEY",
    )


async def _abstract_phone(session: aiohttp.ClientSession, phone: str, cfg: Config) -> dict[str, Any]:
    key = cfg.get("ABSTRACT_PHONE_API_KEY")
    if not key:
        return no_key_result("AbstractAPI Phone", "ABSTRACT_PHONE_API_KEY")

    status, data, err = await fetch_json(
        session,
        "https://phonevalidation.abstractapi.com/v1/",
        params={"api_key": key, "phone": phone},
    )
    if err or status != 200 or not isinstance(data, dict):
        return make_result("AbstractAPI Phone", "error", error=err or f"HTTP {status}", requires_key=True, key_name="ABSTRACT_PHONE_API_KEY")

    country = data.get("country") or {}
    fmt = data.get("format") or {}
    return make_result(
        "AbstractAPI Phone",
        "ok",
        data={
            "Валидный": data.get("valid"),
            "Международный": fmt.get("international"),
            "Страна": f"{country.get('name', '—')} ({country.get('code', '—')})",
            "Локация": data.get("location") or "—",
            "Оператор": data.get("carrier") or "—",
            "Тип": data.get("type") or "—",
        },
        requires_key=True,
        key_name="ABSTRACT_PHONE_API_KEY",
    )


async def _veriphone(session: aiohttp.ClientSession, phone: str, cfg: Config) -> dict[str, Any]:
    key = cfg.get("VERIPHONE_API_KEY")
    if not key:
        return no_key_result("Veriphone", "VERIPHONE_API_KEY")

    status, data, err = await fetch_json(
        session,
        "https://api.veriphone.io/v2/verify",
        params={"phone": phone, "key": key},
    )
    if err or status != 200 or not isinstance(data, dict):
        return make_result("Veriphone", "error", error=err or f"HTTP {status}", requires_key=True, key_name="VERIPHONE_API_KEY")

    return make_result(
        "Veriphone",
        "ok",
        data={
            "Валидный": data.get("phone_valid"),
            "Тип": data.get("phone_type"),
            "Регион": data.get("phone_region"),
            "Страна": f"{data.get('country', '—')} ({data.get('country_code', '—')})",
            "Оператор": data.get("carrier") or "—",
            "E.164": data.get("e164"),
        },
        requires_key=True,
        key_name="VERIPHONE_API_KEY",
    )


async def _ipqs_phone(session: aiohttp.ClientSession, phone: str, cfg: Config) -> dict[str, Any]:
    key = cfg.get("IPQS_API_KEY")
    if not key:
        return no_key_result("IPQualityScore Phone", "IPQS_API_KEY")

    digits = re.sub(r"\D", "", phone)
    status, data, err = await fetch_json(
        session,
        f"https://www.ipqualityscore.com/api/json/phone/{key}/{digits}",
    )
    if err or status != 200 or not isinstance(data, dict):
        return make_result("IPQualityScore Phone", "error", error=err or f"HTTP {status}", requires_key=True, key_name="IPQS_API_KEY")
    if data.get("success") is False:
        return make_result("IPQualityScore Phone", "error", error=data.get("message", "API error"), requires_key=True, key_name="IPQS_API_KEY")

    return make_result(
        "IPQualityScore Phone",
        "ok",
        data={
            "Валидный": data.get("valid"),
            "Активен": data.get("active"),
            "Fraud Score": data.get("fraud_score"),
            "VoIP": data.get("VOIP"),
            "Спам / Risky": data.get("risky"),
            "Prepaid": data.get("prepaid"),
            "Оператор": data.get("carrier") or "—",
            "Страна / Город": f"{data.get('country', '—')} / {data.get('city', '—')}",
            "Имя (если найдено)": data.get("name") or "—",
        },
        requires_key=True,
        key_name="IPQS_API_KEY",
    )


async def investigate_phone(raw_phone: str, cfg: Config) -> list[dict[str, Any]]:
    phone = normalize_phone(raw_phone)
    if not phone or len(re.sub(r"\D", "", phone)) < 6:
        return [make_result("Validation", "error", error="Некорректный формат номера телефона")]

    async with aiohttp.ClientSession(timeout=DEFAULT_TIMEOUT) as session:
        return await run_tasks(
            [
                _local_phone_analysis(phone),
                _numverify(session, phone, cfg),
                _abstract_phone(session, phone, cfg),
                _veriphone(session, phone, cfg),
                _ipqs_phone(session, phone, cfg),
            ]
        )
