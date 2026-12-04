"""Integration tests for local web server endpoints, streaming search, and settings."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import aiohttp

from losint.config import Config
from losint.modules.base import SourceTask, make_result, run_tasks
from losint.search import MODES
from losint.web import serve_search


class TestWebInterface(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.cfg = Config(self.root / ".env")
        self.cfg.set_export_directory(str(self.root / "exports"))
        self.cfg.set_show_search_progress(True)

    def tearDown(self) -> None:
        self._tmp.cleanup()

    async def _get_token(self, session: aiohttp.ClientSession, base_url: str) -> str:
        async with session.get(base_url) as resp:
            self.assertEqual(resp.status, 200)
            html = await resp.text()
        marker = 'name="losint-token" content="'
        start = html.index(marker) + len(marker)
        end = html.index('"', start)
        return html[start:end]

    async def test_settings_detect_stream_search_and_save_report(self) -> None:
        async def fake_ip_handler(target: str, cfg: Config):
            async def src1():
                return make_result("ip-api.com", "ok", data={"Страна": "США", "Город": "Ашберн"})
            async def src2():
                return make_result("ipwho.is", "ok", data={"Страна": "США", "Город": "Нью-Йорк"})
            return await run_tasks([SourceTask("ip-api.com", src1()), SourceTask("ipwho.is", src2())], stage="ip", target=target)

        async with serve_search(self.cfg) as base_url:
            async with aiohttp.ClientSession() as session:
                token = await self._get_token(session, base_url)
                headers = {"X-LOsint-Token": token}

                # 1. Settings return unified modes matching terminal MODES
                async with session.get(base_url + "api/settings", headers=headers) as resp:
                    self.assertEqual(resp.status, 200)
                    settings = await resp.json()
                self.assertEqual([m["title"] for m in settings["modes"]], [m.title for m in MODES.values()])
                self.assertTrue(settings["show_search_progress"])

                # 2. Detect endpoint recognizes target and returns steps
                async with session.post(base_url + "api/detect", headers=headers, json={"target": "example.com"}) as resp:
                    self.assertEqual(resp.status, 200)
                    det = await resp.json()
                self.assertEqual(det["detected"]["query_type"], "domain")
                self.assertEqual(det["detected"]["target"], "example.com")

                # 3. Streaming search emits progress events and final complete payload
                with patch.dict("losint.search.QUERY_TYPES", {}, clear=False):
                    from losint.search import QUERY_TYPES, QueryTypeSpec
                    orig_ip = QUERY_TYPES["ip"]
                    QUERY_TYPES["ip"] = QueryTypeSpec(
                        orig_ip.key, orig_ip.title, orig_ip.short_desc, orig_ip.instruction,
                        orig_ip.placeholder, orig_ip.tools_hint, fake_ip_handler,
                    )
                    try:
                        async with session.post(
                            base_url + "api/search/stream",
                            headers=headers,
                            json={"mode": "search", "target": "1.1.1.1"},
                        ) as resp:
                            self.assertEqual(resp.status, 200)
                            lines = [json.loads(line) for line in (await resp.text()).splitlines() if line.strip()]
                    finally:
                        QUERY_TYPES["ip"] = orig_ip

                progress_events = [item["event"] for item in lines if item["type"] == "progress"]
                complete_items = [item["payload"] for item in lines if item["type"] == "complete"]
                self.assertTrue(any(e["state"] == "queued" for e in progress_events))
                self.assertTrue(any(e["state"] == "running" for e in progress_events))
                self.assertTrue(any(e["state"] == "ok" for e in progress_events))
                self.assertEqual(len(complete_items), 1)
                report_payload = complete_items[0]
                self.assertEqual(len(report_payload["conflicts"]), 1)

                # 4. Save report creates both JSON and HTML
                report_id = report_payload["id"]
                async with session.post(base_url + f"api/reports/{report_id}/save", headers=headers, json={}) as resp:
                    self.assertEqual(resp.status, 200)
                    saved = await resp.json()
                self.assertTrue(Path(saved["path"]).exists())
                self.assertTrue(Path(saved["html_path"]).exists())

                # 5. Invalid API key returns 400 with clear Russian message
                async with session.post(
                    base_url + "api/settings/keys",
                    headers=headers,
                    json={"id": "SHODAN_API_KEY", "key": "bad key with spaces"},
                ) as resp:
                    self.assertEqual(resp.status, 400)
                    msg = await resp.text()
                self.assertIn("пробел", msg.lower())


if __name__ == "__main__":
    unittest.main()
