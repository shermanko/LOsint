"""Phone Number OSINT module."""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import quote

import aiohttp

from losint.config import Config
from losint.modules.base import (
    DEFAULT_TIMEOUT,
    SourceTask,
    make_result,
    query_json_source,
    run_tasks,
)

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
    cleaned = raw.strip()
    if cleaned.startswith("00"):
        cleaned = cleaned[2:]
    elif cleaned.startswith("+"):
        cleaned = cleaned[1:]
    digits = re.sub(r"\D", "", cleaned)
    return f"+{digits}" if digits else ""


async def _local_phone_analysis(phone: str) -> dict[str, Any]:
    clean_digits = re.sub(r"\D", "", phone)
    valid_len = 7 <= len(clean_digits) <= 15

    try:
        import phonenumbers  # type: ignore
        from phonenumbers import carrier, geocoder, timezone  # type: ignore

        parsed = phonenumbers.parse(phone, None)
        data = {
            "E.164": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.E164),
            "Международный формат": phonenumbers.format_number(parsed, phonenumbers.PhoneNumberFormat.INTERNATIONAL),
            "Валидный": phonenumbers.is_valid_number(parsed),
            "Возможный": phonenumbers.is_possible_number(parsed),
            "Код страны (ISO)": phonenumbers.region_code_for_number(parsed) or "—",
            "Регион": geocoder.description_for_number(parsed, "ru") or geocoder.description_for_number(parsed, "en") or "—",
            "Оператор": carrier.name_for_number(parsed, "ru") or carrier.name_for_number(parsed, "en") or "—",
            "Тип номера": str(phonenumbers.number_type(parsed)).split(".")[-1],
            "Часовые пояса": list(timezone.time_zones_for_number(parsed)),
        }
        return make_result(source="Local Phone Parser (libphonenumber)", status="ok", data=data, raw=data)
    except Exception:
        pass

    matched_code, matched_country, matched_iso = "—", "Не определена", "—"
    for code in sorted(_COUNTRY_CODES.keys(), key=len, reverse=True):
        if clean_digits.startswith(code):
            matched_code = f"+{code}"
            matched_country, matched_iso = _COUNTRY_CODES[code]
            break

    data = {
        "E.164": f"+{clean_digits}",
        "Количество цифр": len(clean_digits),
        "Валидность длины (7–15)": valid_len,
        "Код страны": matched_code,
        "Страна": matched_country,
        "ISO": matched_iso,
        "Примечание": "Локальный разбор не проверяет активность и текущего оператора — для этого нужны API-ключи.",
    }
    return make_result(source="Local Phone Parser", status="ok", data=data, raw=data)


def _parse_numverify(data: dict[str, Any]) -> dict[str, Any] | tuple[str, dict[str, Any], str | None]:
    if data.get("success") is False:
        err_obj = data.get("error") or {}
        code = err_obj.get("code")
        if code == 101:
            msg = "Неверный API-ключ Numverify (NUMVERIFY_API_KEY)."
        elif code == 105:
            msg = "Бесплатный тариф Numverify не поддерживает HTTPS. Проверьте тарифный план ключа."
        else:
            msg = err_obj.get("info", "Ошибка API Numverify")
        return "error", {}, msg
    return {
        "Валидный": data.get("valid"),
        "Страна": f"{data.get('country_name', '—')} ({data.get('country_code', '—')})",
        "Регион": data.get("location") or "—",
        "Оператор": data.get("carrier") or "—",
        "Тип линии": data.get("line_type") or "—",
        "Международный": data.get("international_format") or "—",
    }


def _parse_abstract_phone(data: dict[str, Any]) -> dict[str, Any]:
    country = data.get("country") or {}
    fmt = data.get("format") or {}
    return {
        "Валидный": data.get("valid"),
        "Международный": fmt.get("international"),
        "Страна": f"{country.get('name', '—')} ({country.get('code', '—')})",
        "Регион": data.get("location") or "—",
        "Оператор": data.get("carrier") or "—",
        "Тип линии": data.get("type") or "—",
    }


def _parse_veriphone(data: dict[str, Any]) -> dict[str, Any]:
    return {
        "Валидный": data.get("phone_valid"),
        "Тип линии": data.get("phone_type"),
        "Регион": data.get("phone_region"),
        "Страна": f"{data.get('country', '—')} ({data.get('country_code', '—')})",
        "Оператор": data.get("carrier") or "—",
        "E.164": data.get("e164"),
    }


def _parse_ipqs_phone(data: dict[str, Any]) -> dict[str, Any] | tuple[str, dict[str, Any], str | None]:
    if data.get("success") is False:
        return "error", {}, str(data.get("message") or "Ошибка API IPQualityScore")
    return {
        "Валидный": data.get("valid"),
        "Активен": data.get("active"),
        "Fraud Score": data.get("fraud_score"),
        "VoIP": data.get("VOIP"),
        "Спам / Risky": data.get("risky"),
        "Prepaid": data.get("prepaid"),
        "Оператор": data.get("carrier") or "—",
        "Страна": data.get("country") or "—",
        "Город": data.get("city") or "—",
        "Имя (если найдено)": data.get("name") or "—",
    }


async def _numverify(session: aiohttp.ClientSession, phone: str, cfg: Config) -> dict[str, Any]:
    digits = re.sub(r"\D", "", phone)
    return await query_json_source(
        session,
        source="Numverify",
        url="https://apilayer.net/api/validate",
        cfg=cfg,
        key_name="NUMVERIFY_API_KEY",
        key_required=True,
        params=lambda k: {"access_key": k, "number": digits, "format": 1},
        parser=_parse_numverify,
    )


async def _abstract_phone(session: aiohttp.ClientSession, phone: str, cfg: Config) -> dict[str, Any]:
    return await query_json_source(
        session,
        source="AbstractAPI Phone",
        url="https://phonevalidation.abstractapi.com/v1/",
        cfg=cfg,
        key_name="ABSTRACT_PHONE_API_KEY",
        key_required=True,
        params=lambda k: {"api_key": k, "phone": phone},
        parser=_parse_abstract_phone,
    )


async def _veriphone(session: aiohttp.ClientSession, phone: str, cfg: Config) -> dict[str, Any]:
    return await query_json_source(
        session,
        source="Veriphone",
        url="https://api.veriphone.io/v2/verify",
        cfg=cfg,
        key_name="VERIPHONE_API_KEY",
        key_required=True,
        params=lambda k: {"phone": phone, "key": k},
        parser=_parse_veriphone,
    )


async def _ipqs_phone(session: aiohttp.ClientSession, phone: str, cfg: Config) -> dict[str, Any]:
    digits = quote(re.sub(r"\D", "", phone), safe="")
    return await query_json_source(
        session,
        source="IPQualityScore Phone",
        url=lambda k: f"https://www.ipqualityscore.com/api/json/phone/{quote(k, safe='')}/{digits}",
        fallback_url="https://www.ipqualityscore.com/api/json/phone",
        cfg=cfg,
        key_name="IPQS_API_KEY",
        key_required=True,
        parser=_parse_ipqs_phone,
    )


async def investigate_phone(raw_phone: str, cfg: Config) -> list[dict[str, Any]]:
    phone = normalize_phone(raw_phone)
    digits = re.sub(r"\D", "", phone)
    if not phone or not (7 <= len(digits) <= 15):
        return [make_result("Validation", "error", error="Некорректный формат номера телефона (ожидается 7–15 цифр, E.164)")]

    async with aiohttp.ClientSession(timeout=DEFAULT_TIMEOUT) as session:
        return await run_tasks(
            [
                SourceTask("Local Phone Parser", lambda: _local_phone_analysis(phone)),
                SourceTask("Numverify", lambda: _numverify(session, phone, cfg)),
                SourceTask("AbstractAPI Phone", lambda: _abstract_phone(session, phone, cfg)),
                SourceTask("Veriphone", lambda: _veriphone(session, phone, cfg)),
                SourceTask("IPQualityScore Phone", lambda: _ipqs_phone(session, phone, cfg)),
            ],
            stage="phone",
            target=phone,
        )
