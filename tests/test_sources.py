"""Tests for HTTP retries, rate limits, key errors, and source response handling."""

from __future__ import annotations

import asyncio
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from losint.config import Config
from losint.modules.base import FetchOutcome, fetch_json_ex
from losint.modules.dorks import _ddg_dork_search
from losint.modules.ip_osint import _ip_api, _shodan_api
from losint.modules.phone import _ipqs_phone, _local_phone_analysis
from losint.modules.social import _reddit_profile


class _FakeResponse:
    def __init__(self, status: int, payload=None, text_body: str = "", headers: dict[str, str] | None = None, url: str = "https://example.test/api"):
        self.status = status
        self._payload = payload
        self._text = text_body
        self.headers = headers or {}
        self.url = url

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False

    async def json(self, content_type=None):
        if isinstance(self._payload, Exception):
            raise self._payload
        return self._payload

    async def text(self, errors="replace"):
        return self._text


class _SequencedSession:
    def __init__(self, responses):
        self._responses = list(responses)
        self.calls = 0

    def get(self, url, **kwargs):
        item = self._responses[min(self.calls, len(self._responses) - 1)]
        self.calls += 1
        if isinstance(item, Exception):
            raise item
        return item

    def post(self, url, **kwargs):
        return self.get(url, **kwargs)


class TestSourcesAndHttp(unittest.IsolatedAsyncioTestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.cfg = Config(Path(self._tmp.name) / ".env")

    def tearDown(self) -> None:
        self._tmp.cleanup()

    async def test_fetch_json_ex_retries_transient_503_and_succeeds(self) -> None:
        session = _SequencedSession([
            _FakeResponse(503, text_body="Service Unavailable"),
            _FakeResponse(200, payload={"ok": True}, url="https://example.test/data?api_key=SECRET12345"),
        ])
        out = await fetch_json_ex(session, "https://example.test/data", retries=2)
        self.assertEqual(session.calls, 2)
        self.assertEqual(out.status, 200)
        self.assertEqual(out.payload, {"ok": True})
        self.assertNotIn("SECRET12345", out.url)
        self.assertIn("api_key=***", out.url)

    async def test_fetch_json_ex_does_not_retry_429_and_parses_retry_after(self) -> None:
        session = _SequencedSession([
            _FakeResponse(429, payload={"error": "rate limit"}, headers={"Retry-After": "45"}),
        ])
        out = await fetch_json_ex(session, "https://example.test/data", retries=2)
        self.assertEqual(session.calls, 1)
        self.assertEqual(out.status, 429)
        self.assertEqual(out.retry_after, "45")
        self.assertIn("45", out.error or "")

    async def test_fetch_json_ex_timeout_retries_then_returns_clear_error(self) -> None:
        session = _SequencedSession([asyncio.TimeoutError(), asyncio.TimeoutError()])
        out = await fetch_json_ex(session, "https://example.test/slow", retries=1)
        self.assertEqual(session.calls, 2)
        self.assertEqual(out.status, 0)
        self.assertIn("timeout", (out.error or "").lower())

    async def test_shodan_invalid_key_message_and_no_secret_leak(self) -> None:
        self.cfg.set_key("SHODAN_API_KEY", "SHODAN_SECRET_KEY_999")
        fake = FetchOutcome(401, None, "HTTP 401 — неверный или истёкший API-ключ", "https://api.shodan.io/shodan/host/1.1.1.1?key=***", 55)
        with patch("losint.modules.base.fetch_json_ex", return_value=fake):
            res = await _shodan_api(None, "1.1.1.1", self.cfg)  # type: ignore[arg-type]
        self.assertEqual(res["status"], "error")
        self.assertIn("SHODAN_API_KEY", res["error"])
        self.assertNotIn("SHODAN_SECRET_KEY_999", str(res))

    async def test_ipqs_phone_scrubs_path_secret_from_url(self) -> None:
        self.cfg.set_key("IPQS_API_KEY", "SUPERSECRETIPQS99")
        fake = FetchOutcome(
            200,
            {"success": True, "valid": True, "active": True, "fraud_score": 10, "carrier": "TestTel", "country": "US", "city": "NYC"},
            None,
            "https://www.ipqualityscore.com/api/json/phone/SUPERSECRETIPQS99/14155552671",
            42,
        )
        with patch("losint.modules.base.fetch_json_ex", return_value=fake):
            res = await _ipqs_phone(None, "+14155552671", self.cfg)  # type: ignore[arg-type]
        self.assertEqual(res["status"], "ok")
        self.assertNotIn("SUPERSECRETIPQS99", res["url"])
        self.assertIn("/phone/***/", res["url"])
        self.assertEqual(res["raw"]["carrier"], "TestTel")

    async def test_reddit_403_reports_error_not_false_not_found(self) -> None:
        fake = FetchOutcome(403, None, "HTTP 403 — доступ ограничен", "https://www.reddit.com/user/torvalds/about.json", 30)
        with patch("losint.modules.social.fetch_json_ex", return_value=fake):
            res = await _reddit_profile(None, "torvalds")  # type: ignore[arg-type]
        self.assertEqual(res["status"], "error")
        self.assertIn("403", res["error"])

    async def test_ddg_captcha_reports_error_honestly(self) -> None:
        session = _SequencedSession([
            _FakeResponse(202, text_body="<html>anomaly.js captcha</html>"),
        ])
        res = await _ddg_dork_search(session, [("Точное", '"example"')])  # type: ignore[arg-type]
        self.assertEqual(res["status"], "error")
        self.assertIn("DuckDuckGo", res["error"])

    async def test_local_phone_parser_works_offline(self) -> None:
        res = await _local_phone_analysis("+380501234567")
        self.assertEqual(res["status"], "ok")
        self.assertEqual(res["data"]["E.164"], "+380501234567")
        self.assertTrue(res["checked_at"])

    async def test_chunked_stream_reader_reassembles_json_properly(self) -> None:
        class _ChunkedContent:
            def __init__(self, parts: list[bytes]):
                self._parts = list(parts)

            async def read(self, _n: int = -1) -> bytes:
                return self._parts.pop(0) if self._parts else b""

        resp = _FakeResponse(200, url="https://example.test/chunked")
        resp.content = _ChunkedContent([b'{"hello": ', b'"world", "items": [1, 2, 3]}'])  # type: ignore[attr-defined]
        resp.charset = "utf-8"  # type: ignore[attr-defined]
        session = _SequencedSession([resp])
        out = await fetch_json_ex(session, "https://example.test/chunked", retries=0)  # type: ignore[arg-type]
        self.assertEqual(out.status, 200)
        self.assertEqual(out.payload, {"hello": "world", "items": [1, 2, 3]})


if __name__ == "__main__":
    unittest.main()
