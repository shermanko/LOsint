"""Security, SSRF, Path Traversal, and Static Code Quality regression tests."""

from __future__ import annotations

import socket
import tempfile
import unittest
from collections import Counter
from pathlib import Path
from unittest.mock import patch

from losint.ai import validate_base_url
from losint.config import BASE_DIR, Config
from losint.exporter import export_results_json
from losint.modules.base import is_public_ip_address, verify_public_hostname
from losint.modules.domain import _http_fingerprint


class _RedirectResponse:
    def __init__(self, status: int, location: str, url: str):
        self.status = status
        self.headers = {"Location": location}
        self.url = url

    async def __aenter__(self):
        return self

    async def __aexit__(self, exc_type, exc, tb):
        return False


class _RedirectSession:
    def get(self, url, **kwargs):
        return _RedirectResponse(302, "http://169.254.169.254/latest/meta-data/", url)


class TestSecurityAndCodeQuality(unittest.IsolatedAsyncioTestCase):
    def test_public_ip_guard_blocks_internal_ranges(self) -> None:
        for blocked in ("127.0.0.1", "10.0.0.1", "192.168.1.1", "172.16.5.4", "169.254.169.254", "::1", "fe80::1"):
            self.assertFalse(is_public_ip_address(blocked), blocked)
        for allowed in ("1.1.1.1", "8.8.8.8", "2606:4700:4700::1111"):
            self.assertTrue(is_public_ip_address(allowed), allowed)

    async def test_verify_public_hostname_blocks_localhost_and_dns_rebinding(self) -> None:
        for bad_host in ("localhost", "api.internal", "printer.local", "127.0.0.1", "169.254.169.254"):
            with self.assertRaises(ValueError):
                await verify_public_hostname(bad_host)

        # Simulate DNS resolving a domain to AWS metadata IP 169.254.169.254
        fake_addrinfo = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", 443))]
        with patch("socket.getaddrinfo", return_value=fake_addrinfo):
            with self.assertRaises(ValueError):
                await verify_public_hostname("evil-rebind.example.com")

    async def test_http_fingerprint_blocks_ssrf_redirect_to_metadata_ip(self) -> None:
        public_addrinfo = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
        with patch("socket.getaddrinfo", return_value=public_addrinfo):
            res = await _http_fingerprint(_RedirectSession(), "example.com")  # type: ignore[arg-type]
        self.assertEqual(res["status"], "error")
        self.assertIn("непубличным", res["error"])

    def test_ai_validate_base_url_blocks_local_and_private_targets(self) -> None:
        for bad_url in (
            "http://api.example.com/v1",
            "https://localhost:8080/v1",
            "https://127.0.0.1/v1",
            "https://169.254.169.254/v1",
            "https://internal.local/v1",
        ):
            with self.assertRaises(ValueError):
                validate_base_url(bad_url)
        self.assertEqual(validate_base_url("https://api.example.com/v1/"), "https://api.example.com/v1")

    def test_path_traversal_blocked_in_config_and_exporter(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            cfg = Config(root / ".env")
            with self.assertRaises(ValueError):
                cfg.update_settings(export_directory="../outside", confine_to_base=True)
            with self.assertRaises(ValueError):
                cfg.update_settings(export_directory="C:\\Windows\\System32", confine_to_base=True)
            with self.assertRaises(ValueError):
                export_results_json("ip", "IP", "1.1.1.1", [], custom_path="../escape.json", default_directory=root)

    def test_no_cleartext_http_md5_os_system_or_random_in_codebase(self) -> None:
        py_files = [BASE_DIR / "main.py", *sorted((BASE_DIR / "losint").rglob("*.py"))]
        for path in py_files:
            text = path.read_text(encoding="utf-8")
            self.assertNotIn("hashlib.md5", text, f"Weak MD5 found in {path.name}")
            self.assertNotIn("os.system(", text, f"os.system found in {path.name}")
            self.assertNotIn("import random", text, f"Non-crypto random found in {path.name}")
            if path.parent.name == "modules":
                self.assertNotIn('"http://', text, f"Cleartext HTTP endpoint in {path.name}")
                self.assertNotIn("'http://", text, f"Cleartext HTTP endpoint in {path.name}")

    def test_low_code_duplication_across_production_sources(self) -> None:
        py_files = [BASE_DIR / "main.py", *sorted((BASE_DIR / "losint").rglob("*.py"))]
        window = 10
        blocks: list[tuple[str, ...]] = []
        total_lines = 0
        for path in py_files:
            lines = [
                ln.strip()
                for ln in path.read_text(encoding="utf-8").splitlines()
                if ln.strip() and not ln.strip().startswith(("#", '"""', "'''"))
            ]
            total_lines += len(lines)
            for i in range(max(0, len(lines) - window + 1)):
                blocks.append(tuple(lines[i : i + window]))

        counts = Counter(blocks)
        duplicated_windows = sum(cnt - 1 for cnt in counts.values() if cnt > 1)
        dup_ratio = duplicated_windows / max(1, total_lines)
        self.assertLess(dup_ratio, 0.02, f"Duplication ratio too high: {dup_ratio:.1%}")


if __name__ == "__main__":
    unittest.main()
