"""Bounded investigation chains and provenance-preserving fact/conflict analysis."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import re
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlsplit

from losint.modules.base import make_result
from losint.modules.domain import investigate_domain, normalize_domain
from losint.modules.ip_osint import investigate_ip

_IGNORED_FIELDS = frozenset({
    "Примечание",
    "Готовые ссылки",
    "links",
    "queries",
    "mentions",
    "Проверено площадок",
    "Выполнено запросов",
    "Всего дорков",
    "Найдено ссылок",
    "Найдено профилей",
    "Найдено в Google",
    "Результатов",
    "Найдено аккаунтов",
    "Всего сканов",
    "Всего поддоменов",
    "Найдено поддоменов",
    "Найдено почт",
    "Всего утечек",
    "Источников найдено",
    "Ограничено или недоступно",
})
_EMPTY_MARKERS = frozenset({"", "—", "-", "none", "null", "n/a", "не определена", "не найден (нет ptr записи)"})
_ASN_RE = re.compile(r"^(?:AS)?(\d+)$", re.IGNORECASE)


def _normalize_scalar_key(field: str, value: Any) -> str:
    if isinstance(value, bool):
        return f"bool:{value}"
    if field.upper() == "ASN":
        m = _ASN_RE.match(str(value).strip())
        if m:
            return f"asn:{int(m.group(1))}"
    if isinstance(value, (int, float)):
        return f"num:{value}"
    if isinstance(value, str):
        norm = " ".join(value.split()).casefold().rstrip(".,;")
        return f"str:{norm}"
    return json.dumps(value, ensure_ascii=False, sort_keys=True)


def _is_meaningful(value: Any) -> bool:
    if value is None:
        return False
    if isinstance(value, str) and value.strip().casefold() in _EMPTY_MARKERS:
        return False
    if isinstance(value, (list, dict)) and not value:
        return False
    return True


def _summarize_record_dict(rec: dict[str, Any]) -> str | None:
    """Turn a structured list item (profile, breach, email, scan) into one coherent string."""
    if rec.get("platform") and rec.get("url"):
        return f"{rec['platform']}: {rec['url']}"
    if rec.get("login") and rec.get("url"):
        return f"{rec['login']}: {rec['url']}"
    if rec.get("title") and (rec.get("link") or rec.get("url")):
        return f"{rec['title']} — {rec.get('link') or rec.get('url')}"
    if rec.get("name") and rec.get("date"):
        return f"{rec['name']} ({rec['date']})"
    if rec.get("source") and rec.get("date"):
        return f"{rec['source']} ({rec['date']})"
    if rec.get("email"):
        extra = rec.get("type")
        return f"{rec['email']} ({extra})" if extra else str(rec["email"])
    parts = [f"{k}: {v}" for k, v in rec.items() if _is_meaningful(v)]
    return " · ".join(parts) if parts else None


def analyze_results(
    results: list[dict[str, Any]],
    default_target: str = "",
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Separate consistent merged facts from conflicting values across sources.

    - Identical values from multiple sources are merged into one fact with `sources: [...]`.
    - When different sources report different scalar values for the same (target, field),
      they are placed in `conflicts` side-by-side instead of being promoted as a confirmed fact.
    """
    groups: dict[tuple[str, str], dict[str, Any]] = {}

    def record(target: str, field: str, value: Any, source: str, from_list: bool) -> None:
        if not field or field in _IGNORED_FIELDS or not _is_meaningful(value):
            return
        group_key = (target, field)
        group = groups.setdefault(group_key, {"list_mode": False, "by_value": {}, "source_counts": {}})
        if from_list:
            group["list_mode"] = True
        norm_key = _normalize_scalar_key(field, value)
        entry = group["by_value"].setdefault(norm_key, {"value": value, "sources": []})
        if source and source not in entry["sources"]:
            entry["sources"].append(source)
        group["source_counts"][source] = group["source_counts"].get(source, 0) + 1
        if group["source_counts"][source] > 1:
            group["list_mode"] = True

    def walk(value: Any, field: str, source: str, target: str, from_list: bool = False) -> None:
        if field in _IGNORED_FIELDS:
            return
        if isinstance(value, dict):
            if from_list:
                summary = _summarize_record_dict(value)
                if summary:
                    record(target, field, summary, source, from_list=True)
                return
            for key, item in value.items():
                if str(key) in _IGNORED_FIELDS:
                    continue
                next_field = f"{field}.{key}" if field else str(key)
                walk(item, next_field, source, target, from_list=False)
        elif isinstance(value, list):
            for item in value:
                walk(item, field, source, target, from_list=True)
        else:
            record(target, field, value, source, from_list=from_list)

    for result in results:
        if result.get("status") != "ok" or result.get("kind") == "plan":
            continue
        source = str(result.get("source") or "")
        target = str(result.get("target") or default_target)
        walk(result.get("data") or {}, "", source, target)

    facts: list[dict[str, Any]] = []
    conflicts: list[dict[str, Any]] = []

    for (target, field), group in groups.items():
        entries = list(group["by_value"].values())
        all_sources = {src for entry in entries for src in entry["sources"]}

        if not group["list_mode"] and len(entries) >= 2 and len(all_sources) >= 2:
            conflicts.append({
                "target": target,
                "field": field,
                "values": [
                    {"value": entry["value"], "sources": entry["sources"]}
                    for entry in entries
                ],
            })
        else:
            for entry in entries:
                sources = entry["sources"]
                facts.append({
                    "target": target,
                    "field": field,
                    "value": entry["value"],
                    "sources": sources,
                    "confidence": "multi_source" if len(sources) >= 2 else "single_source",
                })

    # Put multi-source confirmed facts first so the most reliable findings stand out immediately
    facts.sort(key=lambda f: (0 if f.get("confidence") == "multi_source" else 1, f["target"], f["field"]))
    return facts, conflicts


def merge_results(results: list[dict[str, Any]], default_target: str = "") -> list[dict[str, Any]]:
    """Return consistent merged facts (backwards-compatible helper)."""
    facts, _ = analyze_results(results, default_target=default_target)
    return facts


async def investigate_chain(target: str, cfg: Any) -> list[dict[str, Any]]:
    """Bounded domain investigation chain: domain -> DNS -> up to 4 public IPs."""
    domain = normalize_domain(target) or (urlsplit(target if "://" in target else "//" + target).hostname or "").lower().rstrip(".")
    started = datetime.now(timezone.utc).isoformat()
    results = await investigate_domain(domain, cfg)
    for result in results:
        result.setdefault("target", domain)
        result.setdefault("stage", "domain")
        result.setdefault("checked_at", started)

    addresses: set[str] = set()
    for result in results:
        if result.get("status") != "ok" or result.get("source") != "DNS Records (Cloudflare DoH)":
            continue
        for kind in ("A", "AAAA"):
            for value in result.get("data", {}).get(kind, []):
                try:
                    address = ipaddress.ip_address(value)
                    if address.is_global:
                        addresses.add(str(address))
                except ValueError:
                    pass

    selected = sorted(addresses)[:4]
    semaphore = asyncio.Semaphore(2)

    async def check(address: str) -> list[dict[str, Any]]:
        async with semaphore:
            try:
                items = await investigate_ip(address, cfg)
            except Exception as exc:
                items = [make_result("IP chain", "error", error=f"Ошибка проверки IP ({type(exc).__name__})")]
            for item in items:
                item["target"] = address
                item["stage"] = "ip"
                item["parent"] = domain
                item.setdefault("checked_at", datetime.now(timezone.utc).isoformat())
            return items

    batches = await asyncio.gather(*(check(address) for address in selected))
    for batch in batches:
        results.extend(batch)

    plan = make_result(
        "План цепочки",
        "ok",
        data={
            "Домен": domain,
            "Проверенные публичные IP": selected,
            "Пропущено из-за лимита": max(0, len(addresses) - len(selected)),
            "Порядок": "Домен → DNS → до 4 публичных IP → геолокация, ASN и репутация",
        },
    )
    plan["kind"] = "plan"
    plan["target"] = domain
    plan["stage"] = "plan"
    results.append(plan)
    return results
