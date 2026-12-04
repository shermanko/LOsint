"""Tests for unified query detection, normalization, and manual type overrides."""

from __future__ import annotations

import unittest

from losint.search import MODES, QUERY_TYPES, coerce_query, detect_query_info


class TestQueryDetection(unittest.TestCase):
    def test_detects_phone_variants(self) -> None:
        info = detect_query_info("+380 (50) 123-45-67")
        self.assertEqual(info.query_type, "phone")
        self.assertEqual(info.target, "+380501234567")

        info_00 = detect_query_info("0014155552671")
        self.assertEqual(info_00.query_type, "phone")
        self.assertEqual(info_00.target, "+14155552671")

    def test_detects_email_and_mailto_and_pasted_sentence(self) -> None:
        self.assertEqual(detect_query_info("user@example.com").query_type, "email")
        mailto = detect_query_info("mailto:alice@example.org")
        self.assertEqual(mailto.query_type, "email")
        self.assertEqual(mailto.target, "alice@example.org")

        pasted = detect_query_info("Контакт: bob.smith@company.io (срочно)")
        self.assertEqual(pasted.query_type, "email")
        self.assertEqual(pasted.target, "bob.smith@company.io")

    def test_detects_ip_v4_and_v6(self) -> None:
        ip4 = detect_query_info("8.8.8.8")
        self.assertEqual(ip4.query_type, "ip")
        self.assertEqual(ip4.target, "8.8.8.8")

        ip6 = detect_query_info("2001:4860:4860::8888")
        self.assertEqual(ip6.query_type, "ip")
        self.assertEqual(ip6.target, "2001:4860:4860::8888")

    def test_detects_domain_and_url(self) -> None:
        dom = detect_query_info("github.com")
        self.assertEqual(dom.query_type, "domain")
        self.assertEqual(dom.target, "github.com")
        self.assertTrue(any("до 4 публичных IP" in s for s in dom.steps))

        url = detect_query_info("https://Sub.Example.COM/path?x=1")
        self.assertEqual(url.query_type, "domain")
        self.assertEqual(url.target, "sub.example.com")

        idn = detect_query_info("пример.рф")
        self.assertEqual(idn.query_type, "domain")
        self.assertEqual(idn.target, "xn--e1afmkfd.xn--p1ai")

    def test_detects_username_and_full_name(self) -> None:
        at_nick = detect_query_info("@torvalds")
        self.assertEqual(at_nick.query_type, "social")
        self.assertEqual(at_nick.target, "torvalds")

        plain_nick = detect_query_info("linus_dev")
        self.assertEqual(plain_nick.query_type, "social")
        self.assertEqual(plain_nick.target, "linus_dev")

        full_name = detect_query_info("Ада Лавлейс")
        self.assertEqual(full_name.query_type, "mentions")
        self.assertEqual(full_name.target, "Ада Лавлейс")

    def test_invalid_empty_inputs_raise_clear_error(self) -> None:
        for bad in ("", "   ", "!!!", "«»"):
            with self.assertRaises(ValueError):
                detect_query_info(bad)

    def test_manual_override_coerces_target(self) -> None:
        # User typed "torvalds" (detected as social) but overrides to mentions
        spec, target = coerce_query("@torvalds", "social")
        self.assertEqual(spec.key, "social")
        self.assertEqual(target, "torvalds")

        spec_m, target_m = coerce_query("torvalds", "mentions")
        self.assertEqual(spec_m.key, "mentions")
        self.assertEqual(target_m, "torvalds")

        spec_d, target_d = coerce_query("https://Example.com/test", "domain")
        self.assertEqual(spec_d.key, "domain")
        self.assertEqual(target_d, "example.com")

        with self.assertRaises(ValueError):
            coerce_query("test", "unknown_type")

    def test_unified_modes_exist(self) -> None:
        self.assertEqual([m.key for m in MODES.values()], ["search", "chain", "dorks"])
        self.assertEqual(set(QUERY_TYPES.keys()), {"phone", "email", "social", "ip", "domain", "mentions"})


if __name__ == "__main__":
    unittest.main()
