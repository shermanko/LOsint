"""Tests for unified JSON/HTML export, secret redaction, and settings persistence."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from losint.config import Config, validate_api_key
from losint.exporter import export_results_json
from losint.modules.base import make_result, no_key_result


class TestExportAndSettings(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.cfg = Config(self.root / ".env")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def test_settings_preserve_all_fields_together(self) -> None:
        exports_dir = self.root / "my_reports"
        self.cfg.set_export_directory(str(exports_dir))
        self.cfg.set_show_search_progress(True)
        self.assertEqual(self.cfg.export_directory, exports_dir.resolve())
        self.assertTrue(self.cfg.show_search_progress)

        # Updating export directory must NOT wipe show_search_progress
        other_dir = self.root / "other_reports"
        self.cfg.set_export_directory(str(other_dir))
        self.assertEqual(self.cfg.export_directory, other_dir.resolve())
        self.assertTrue(self.cfg.show_search_progress)

        # Updating show_search_progress must NOT wipe export_directory
        self.cfg.set_show_search_progress(False)
        self.assertEqual(self.cfg.export_directory, other_dir.resolve())
        self.assertFalse(self.cfg.show_search_progress)

    def test_validate_api_key_messages(self) -> None:
        with self.assertRaises(ValueError) as ctx_empty:
            validate_api_key("   ", allow_empty=False)
        self.assertIn("Ключ не указан", str(ctx_empty.exception))

        with self.assertRaises(ValueError) as ctx_space:
            validate_api_key("abc def 123")
        self.assertIn("пробел", str(ctx_space.exception).lower())

        with self.assertRaises(ValueError) as ctx_short:
            validate_api_key("ab")
        self.assertIn("коротк", str(ctx_short.exception).lower())

        self.assertEqual(validate_api_key("valid_key_12345"), "valid_key_12345")

    def test_export_json_and_html_share_same_data_and_redact_secrets(self) -> None:
        secret = "TOP_SECRET_SHODAN_TOKEN_777"
        self.cfg.set_key("SHODAN_API_KEY", secret)
        results = [
            make_result(
                "ipapi.co (HTTPS)",
                "ok",
                data={"Страна": "США", "Город": "Ашберн"},
                url=f"https://ipapi.co/1.1.1.1/json/?key={secret}",
                raw={"country": "США", "debug_token": secret},
            ),
            make_result("ipwho.is", "ok", data={"Страна": "США", "Город": "Сидней"}),
            no_key_result("AbuseIPDB", "ABUSEIPDB_API_KEY"),
            make_result("GreyNoise", "error", error=f"Ошибка авторизации с ключом {secret}"),
        ]

        json_path = export_results_json(
            category_key="ip",
            category_title="IP-адрес",
            target="1.1.1.1",
            results=results,
            default_directory=self.root / "exports",
            secrets=self.cfg.all_secret_values(),
        )
        html_path = json_path.with_suffix(".html")
        self.assertTrue(json_path.exists())
        self.assertTrue(html_path.exists())

        json_text = json_path.read_text(encoding="utf-8")
        html_text = html_path.read_text(encoding="utf-8")

        # Secret must NEVER appear in JSON or HTML
        self.assertNotIn(secret, json_text)
        self.assertNotIn(secret, html_text)

        payload = json.loads(json_text)
        self.assertEqual(payload["summary"]["ok"], 2)
        self.assertEqual(payload["summary"]["skipped_no_key"], 1)
        self.assertEqual(payload["summary"]["errors"], 1)
        self.assertEqual(payload["summary"]["conflicts"], 1)
        self.assertEqual(len(payload["limitations"]["missing_keys"]), 1)
        self.assertEqual(len(payload["limitations"]["errors"]), 1)

        # HTML contains all 4 sections in human-friendly order
        idx_facts = html_text.index("Найденные факты")
        idx_conflicts = html_text.index("Несовпадающие данные")
        idx_sources = html_text.index("Источники и исходные ответы")
        idx_limits = html_text.index("Ограничения и ошибки")
        self.assertLess(idx_facts, idx_conflicts)
        self.assertLess(idx_conflicts, idx_sources)
        self.assertLess(idx_sources, idx_limits)


if __name__ == "__main__":
    unittest.main()
