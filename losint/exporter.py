"""Export OSINT scan results to formatted JSON files."""

from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from losint import __app_name__, __version__
from losint.config import EXPORTS_DIR


def _sanitize_filename(value: str) -> str:
    cleaned = re.sub(r"[^a-zA-Z0-9а-яА-ЯёЁ._-]+", "_", value.strip())
    return cleaned.strip("_")[:60] or "target"


def export_results_json(
    category_key: str,
    category_title: str,
    target: str,
    results: list[dict[str, Any]],
    custom_path: str | None = None,
    *,
    default_directory: Path = EXPORTS_DIR,
) -> Path:
    """Save scan results as a structured, UTF-8 JSON report and return its Path."""
    now = datetime.now(timezone.utc)
    timestamp = now.strftime("%Y%m%d_%H%M%S_%f")

    if custom_path:
        out_path = Path(custom_path).expanduser()
        if out_path.is_dir():
            out_path = out_path / f"{category_key}_{_sanitize_filename(target)}_{timestamp}.json"
        elif out_path.suffix.lower() != ".json":
            out_path = out_path.with_suffix(".json")
        out_path.parent.mkdir(parents=True, exist_ok=True)
    else:
        default_directory.mkdir(parents=True, exist_ok=True)
        out_path = default_directory / f"{category_key}_{_sanitize_filename(target)}_{timestamp}.json"

    payload = {
        "tool": __app_name__,
        "version": __version__,
        "timestamp_utc": now.isoformat(),
        "category": {
            "key": category_key,
            "title": category_title,
        },
        "target": target,
        "summary": {
            "total_sources": len(results),
            "ok": sum(1 for r in results if r.get("status") == "ok"),
            "not_found": sum(1 for r in results if r.get("status") == "not_found"),
            "skipped_no_key": sum(1 for r in results if r.get("status") == "no_key"),
            "errors": sum(1 for r in results if r.get("status") == "error"),
        },
        "results": results,
    }

    out_path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")
    return out_path
