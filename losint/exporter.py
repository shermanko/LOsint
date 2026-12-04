"""Unified JSON and HTML OSINT report builder and exporter."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from typing import Any, Iterable

from losint import __app_name__, __version__
from losint.config import EXPORTS_DIR, redact_secrets
from losint.workflow import analyze_results

_STATUS_LABELS = {
    "ok": "Найдено",
    "not_found": "Нет данных",
    "no_key": "Нужен ключ",
    "error": "Ошибка",
}


def _sanitize_filename(value: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9а-яА-ЯёЁ._-]+", "_", value.strip())
    return cleaned.strip("._-")[:60] or "target"


def build_report_payload(
    category_key: str,
    category_title: str,
    target: str,
    results: list[dict[str, Any]],
    *,
    detected: dict[str, Any] | None = None,
    timestamp: datetime | None = None,
    secrets: Iterable[str] = (),
) -> dict[str, Any]:
    """Build the single canonical dataset shared by both JSON and HTML reports."""
    now = timestamp or datetime.now(timezone.utc)
    clean_results = redact_secrets(results, secrets)
    checks = [r for r in clean_results if r.get("kind") != "plan"]
    facts, conflicts = analyze_results(clean_results, default_target=target)

    missing_keys = [
        {
            "source": r.get("source", "Источник"),
            "key_name": r.get("key_name", ""),
            "reason": r.get("error") or f"Не задан API-ключ ({r.get('key_name', '')})",
        }
        for r in checks
        if r.get("status") == "no_key"
    ]
    errors = [
        {
            "source": r.get("source", "Источник"),
            "target": r.get("target") or target,
            "error": r.get("error") or "Ошибка источника",
            "url": r.get("url") or "",
        }
        for r in checks
        if r.get("status") == "error"
    ]

    notes = [
        "Отсутствие данных в открытых источниках не подтверждает отсутствие объекта.",
        "Одинаковые значения из нескольких источников объединены со списком источников.",
        "Несовпадающие данные между источниками показаны рядом и не считаются подтверждённым фактом.",
    ]
    if missing_keys:
        notes.append(f"Часть источников ({len(missing_keys)}) пропущена, так как не заданы API-ключи.")
    if errors:
        notes.append(f"Некоторые источники ({len(errors)}) вернули ошибку, ограничение доступа или тайм-аут.")

    payload: dict[str, Any] = {
        "tool": __app_name__,
        "version": __version__,
        "timestamp_utc": now.isoformat(),
        "category": {
            "key": category_key,
            "title": category_title,
        },
        "target": target,
        "detected": redact_secrets(detected, secrets) if detected else None,
        "summary": {
            "total_sources": len(checks),
            "ok": sum(1 for r in checks if r.get("status") == "ok"),
            "not_found": sum(1 for r in checks if r.get("status") == "not_found"),
            "skipped_no_key": len(missing_keys),
            "errors": len(errors),
            "facts": len(facts),
            "conflicts": len(conflicts),
        },
        "facts": facts,
        "conflicts": conflicts,
        "results": clean_results,
        "limitations": {
            "notes": notes,
            "missing_keys": missing_keys,
            "errors": errors,
        },
    }
    return redact_secrets(payload, secrets)


def render_report_html(payload: dict[str, Any]) -> str:
    """Render a clean human-readable HTML report from the exact same payload as JSON."""
    category_title = str(payload["category"]["title"])
    target = str(payload["target"])
    timestamp = str(payload["timestamp_utc"])
    summary = payload["summary"]
    facts = payload["facts"]
    conflicts = payload["conflicts"]
    results = payload["results"]
    limitations = payload["limitations"]

    # 1. Facts table
    if facts:
        fact_rows = "".join(
            "<tr>"
            f"<td>{escape(str(f['target']))}</td>"
            f"<td>{escape(str(f['field']))}</td>"
            f"<td>{escape(str(f['value']))}</td>"
            f"<td>{escape(', '.join(f['sources']))}</td>"
            f"<td>{'Несколько источников' if f.get('confidence') == 'multi_source' else 'Один источник'}</td>"
            "</tr>"
            for f in facts
        )
        facts_html = (
            "<table><thead><tr><th>Цель</th><th>Поле</th><th>Значение</th><th>Источники</th><th>Статус</th></tr></thead>"
            f"<tbody>{fact_rows}</tbody></table>"
        )
    else:
        facts_html = "<p class='muted'>Подтверждённых фактов из источников не получено.</p>"

    # 2. Conflicts table (side-by-side)
    if conflicts:
        conflict_rows = "".join(
            "<tr>"
            f"<td>{escape(str(c['target']))}</td>"
            f"<td>{escape(str(c['field']))}</td>"
            "<td>"
            + "<div class='conflict-values'>"
            + "".join(
                f"<div class='conflict-chip'><strong>{escape(str(v['value']))}</strong>"
                f"<span class='muted'> · {escape(', '.join(v['sources']))}</span></div>"
                for v in c["values"]
            )
            + "</div></td>"
            "</tr>"
            for c in conflicts
        )
        conflicts_html = (
            "<h2>Несовпадающие данные (не подтверждены)</h2>"
            "<p class='muted'>Разные источники вернули отличающиеся значения. Они показаны рядом для ручной оценки.</p>"
            "<table><thead><tr><th>Цель</th><th>Поле</th><th>Варианты по источникам</th></tr></thead>"
            f"<tbody>{conflict_rows}</tbody></table>"
        )
    else:
        conflicts_html = ""

    # 3. Sources & raw responses
    source_blocks: list[str] = []
    for r in results:
        status = str(r.get("status") or "error")
        status_label = _STATUS_LABELS.get(status, status)
        source_name = str(r.get("source") or "Источник")
        checked_at = str(r.get("checked_at") or "")
        duration = f"{r['duration_ms']} мс" if isinstance(r.get("duration_ms"), int) else ""
        url = str(r.get("url") or "")
        meta_parts = [p for p in (status_label, checked_at, duration) if p]
        meta_html = f"<p class='muted'>{' · '.join(escape(p) for p in meta_parts)}</p>"
        if url.startswith(("http://", "https://")):
            meta_html += f"<p class='muted'>Ссылка: <a href='{escape(url)}' target='_blank' rel='noopener noreferrer'>{escape(url)}</a></p>"
        err_html = f"<p class='err'>{escape(str(r['error']))}</p>" if r.get("error") else ""
        data_html = (
            f"<h4>Разобранные данные</h4><pre>{escape(json.dumps(r.get('data') or {}, ensure_ascii=False, indent=2))}</pre>"
            if r.get("data")
            else ""
        )
        raw_payload = r.get("raw") if r.get("raw") is not None else r.get("data")
        raw_html = (
            f"<details class='raw'><summary>Исходный ответ источника</summary>"
            f"<pre>{escape(json.dumps(raw_payload, ensure_ascii=False, indent=2))}</pre></details>"
            if raw_payload is not None
            else ""
        )
        open_attr = " open" if status == "ok" and r.get("kind") != "plan" else ""
        source_blocks.append(
            f"<details class='source status-{escape(status)}'{open_attr}>"
            f"<summary><span>{escape(source_name)}</span><span class='badge'>{escape(status_label)}</span></summary>"
            f"<div class='source-body'>{meta_html}{err_html}{data_html}{raw_html}</div>"
            "</details>"
        )

    # 4. Limitations & errors
    lim_items = "".join(f"<li>{escape(note)}</li>" for note in limitations["notes"])
    err_list_html = ""
    if limitations["errors"]:
        err_rows = "".join(
            f"<li><strong>{escape(str(e['source']))}</strong>: {escape(str(e['error']))}</li>"
            for e in limitations["errors"]
        )
        err_list_html = f"<h3>Ошибки источников</h3><ul>{err_rows}</ul>"

    key_list_html = ""
    if limitations["missing_keys"]:
        key_rows = "".join(
            f"<li><strong>{escape(str(k['source']))}</strong> ({escape(str(k['key_name']))}) — {escape(str(k['reason']))}</li>"
            for k in limitations["missing_keys"]
        )
        key_list_html = f"<h3>Пропущено без API-ключа</h3><ul>{key_rows}</ul>"

    return (
        '<!doctype html><html lang="ru"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f'<title>LOsint — отчёт · {escape(target)}</title>'
        "<style>"
        "body{background:#111210;color:#eceee5;font:15px/1.55 'Segoe UI',system-ui,sans-serif;max-width:1120px;margin:32px auto;padding:0 20px 64px}"
        "h1,h2,h3,h4{color:#d2e187;margin:1.5rem 0 .5rem}h1{margin-top:0}a{color:#d2e187}"
        ".muted{color:#a9ad9f;font-size:.9rem}.err{color:#f2a6a6}"
        ".cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:10px;margin:16px 0 24px}"
        ".card{background:#181a16;border:1px solid #373a31;border-radius:6px;padding:12px}"
        ".card strong{display:block;font-size:1.35rem;color:#eceee5}"
        "table{width:100%;border-collapse:collapse;margin:12px 0 24px;background:#181a16;border:1px solid #373a31}"
        "td,th{border-bottom:1px solid #373a31;padding:10px 12px;text-align:left;vertical-align:top;overflow-wrap:anywhere}"
        "th{color:#d2e187;font-size:.85rem;text-transform:uppercase;letter-spacing:.03em}"
        ".conflict-values{display:flex;flex-wrap:wrap;gap:8px}"
        ".conflict-chip{background:#20221d;border:1px solid #666b5b;border-radius:4px;padding:4px 8px}"
        "details.source{border:1px solid #373a31;border-radius:6px;margin-bottom:10px;background:#181a16}"
        "details.source>summary{display:flex;justify-content:space-between;gap:12px;padding:10px 14px;cursor:pointer;font-weight:600}"
        ".source-body{padding:0 14px 14px;border-top:1px solid #2b2e26}"
        ".badge{font:600 .8rem Consolas,monospace;color:#a9ad9f}.status-ok .badge{color:#d2e187}.status-error .badge{color:#f2a6a6}"
        "pre{white-space:pre-wrap;overflow-wrap:anywhere;background:#111210;border:1px solid #2b2e26;padding:10px;border-radius:4px;font:13px/1.45 Consolas,monospace}"
        "details.raw{margin-top:8px}details.raw>summary{cursor:pointer;color:#a9ad9f;font-size:.9rem}"
        "</style></head><body>"
        f"<h1>LOsint · {escape(category_title)}</h1>"
        f"<p><strong>Цель:</strong> {escape(target)} · <strong>Время (UTC):</strong> {escape(timestamp)}</p>"
        "<div class='cards'>"
        f"<div class='card'><span class='muted'>Источников</span><strong>{summary['total_sources']}</strong></div>"
        f"<div class='card'><span class='muted'>Найдено</span><strong>{summary['ok']}</strong></div>"
        f"<div class='card'><span class='muted'>Нет данных</span><strong>{summary['not_found']}</strong></div>"
        f"<div class='card'><span class='muted'>Нужен ключ</span><strong>{summary['skipped_no_key']}</strong></div>"
        f"<div class='card'><span class='muted'>Ошибок</span><strong>{summary['errors']}</strong></div>"
        f"<div class='card'><span class='muted'>Фактов / Расхождений</span><strong>{summary['facts']} / {summary['conflicts']}</strong></div>"
        "</div>"
        "<h2>Найденные факты</h2>"
        f"{facts_html}"
        f"{conflicts_html}"
        "<h2>Источники и исходные ответы</h2>"
        f"{''.join(source_blocks)}"
        "<h2>Ограничения и ошибки</h2>"
        f"<ul>{lim_items}</ul>"
        f"{err_list_html}"
        f"{key_list_html}"
        "</body></html>"
    )


def export_results_json(
    category_key: str,
    category_title: str,
    target: str,
    results: list[dict[str, Any]],
    custom_path: str | None = None,
    *,
    default_directory: Path = EXPORTS_DIR,
    detected: dict[str, Any] | None = None,
    secrets: Iterable[str] = (),
) -> Path:
    """Save scan results as structured UTF-8 JSON + HTML reports from the exact same dataset."""
    now = datetime.now(timezone.utc)
    timestamp = now.strftime("%Y%m%d_%H%M%S_%f")

    safe_stem = f"{_sanitize_filename(category_key)}_{_sanitize_filename(target)}_{timestamp}"
    if custom_path:
        raw_custom = Path(custom_path).expanduser()
        if ".." in raw_custom.parts:
            raise ValueError("Путь сохранения не должен содержать '..'.")
        if raw_custom.exists() and raw_custom.is_dir():
            base_dir = raw_custom.resolve()
            out_path = (base_dir / f"{safe_stem}.json").resolve()
        else:
            base_dir = raw_custom.parent.resolve()
            safe_name = _sanitize_filename(raw_custom.stem) + ".json"
            out_path = (base_dir / safe_name).resolve()
        if not out_path.is_relative_to(base_dir):
            raise ValueError("Некорректный путь сохранения отчёта.")
        base_dir.mkdir(parents=True, exist_ok=True)
    else:
        base_dir = default_directory.resolve()
        base_dir.mkdir(parents=True, exist_ok=True)
        out_path = (base_dir / f"{safe_stem}.json").resolve()
        if not out_path.is_relative_to(base_dir):
            raise ValueError("Некорректный путь сохранения отчёта.")

    html_path = out_path.with_suffix(".html")
    if not html_path.resolve().is_relative_to(base_dir):
        raise ValueError("Некорректный путь сохранения HTML-отчёта.")

    payload = build_report_payload(
        category_key=category_key,
        category_title=category_title,
        target=target,
        results=results,
        detected=detected,
        timestamp=now,
        secrets=secrets,
    )

    out_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    html_path.write_text(render_report_html(payload), encoding="utf-8")
    return out_path
