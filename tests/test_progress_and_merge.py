"""Tests for real-time progress streaming and fact vs conflict separation."""

from __future__ import annotations

import asyncio
import unittest

from losint.modules.base import SourceTask, make_result, progress_scope, run_tasks
from losint.workflow import analyze_results


class TestProgressAndMerge(unittest.IsolatedAsyncioTestCase):
    async def test_live_progress_emits_queued_running_and_incremental_completions(self) -> None:
        events: list[dict] = []

        async def fast_source() -> dict:
            await asyncio.sleep(0.01)
            return make_result("FastSource", "ok", data={"Страна": "США"})

        async def slow_source() -> dict:
            await asyncio.sleep(0.06)
            return make_result("SlowSource", "error", error="HTTP 429 — лимит")

        with progress_scope(events.append):
            results = await run_tasks([
                SourceTask("SlowSource", slow_source()),
                SourceTask("FastSource", fast_source()),
            ])

        # Results preserve original task order
        self.assertEqual([r["source"] for r in results], ["SlowSource", "FastSource"])

        # Events start with queued for both
        self.assertEqual(events[0]["state"], "queued")
        self.assertEqual(events[1]["state"], "queued")

        # FastSource finishes BEFORE SlowSource in the live event stream
        completion_order = [e["source"] for e in events if e["state"] in ("ok", "error", "not_found", "no_key")]
        self.assertEqual(completion_order, ["FastSource", "SlowSource"])

        # Specific error message is included in progress event
        err_event = next(e for e in events if e["source"] == "SlowSource" and e["state"] == "error")
        self.assertIn("429", err_event["detail"])

    def test_analyze_results_merges_same_values_and_separates_conflicts(self) -> None:
        results = [
            make_result("ip-api.com", "ok", data={"Страна": "США", "Город": "Ашберн", "ASN": 13335}),
            make_result("ipwho.is", "ok", data={"Страна": "сша", "Город": "Лос-Анджелес", "ASN": 13335}),
            make_result("RIPEstat", "ok", data={"ASN": 13335}),
        ]
        facts, conflicts = analyze_results(results, default_target="1.1.1.1")

        # Страна and ASN agree -> merged into facts with all agreeing sources
        country_facts = [f for f in facts if f["field"] == "Страна"]
        self.assertEqual(len(country_facts), 1)
        self.assertEqual(country_facts[0]["sources"], ["ip-api.com", "ipwho.is"])
        self.assertEqual(country_facts[0]["confidence"], "multi_source")

        asn_facts = [f for f in facts if f["field"] == "ASN"]
        self.assertEqual(len(asn_facts), 1)
        self.assertEqual(asn_facts[0]["sources"], ["ip-api.com", "ipwho.is", "RIPEstat"])

        # Город disagrees -> placed in conflicts, NOT in facts!
        city_facts = [f for f in facts if f["field"] == "Город"]
        self.assertEqual(city_facts, [])
        self.assertEqual(len(conflicts), 1)
        self.assertEqual(conflicts[0]["field"], "Город")
        values_map = {v["value"]: v["sources"] for v in conflicts[0]["values"]}
        self.assertEqual(values_map, {"Ашберн": ["ip-api.com"], "Лос-Анджелес": ["ipwho.is"]})

    def test_list_fields_from_single_source_are_not_conflicts(self) -> None:
        results = [
            make_result("DNS Records (Cloudflare DoH)", "ok", data={"A": ["1.1.1.1", "1.0.0.1"]}),
        ]
        facts, conflicts = analyze_results(results, default_target="example.com")
        self.assertEqual(conflicts, [])
        self.assertEqual(len(facts), 2)

    def test_asn_variants_merge_and_structured_lists_stay_coherent(self) -> None:
        results = [
            make_result("SourceA", "ok", data={"ASN": "AS13335", "Проверено площадок": 23}),
            make_result("SourceB", "ok", data={"ASN": 13335, "Профили": [{"platform": "GitHub", "url": "https://github.com/torvalds"}]}),
        ]
        facts, conflicts = analyze_results(results, default_target="1.1.1.1")
        self.assertEqual(conflicts, [])
        asn_facts = [f for f in facts if f["field"] == "ASN"]
        self.assertEqual(len(asn_facts), 1)
        self.assertEqual(asn_facts[0]["sources"], ["SourceA", "SourceB"])
        # Meta-counter excluded, structured profile kept as one coherent string
        self.assertFalse(any(f["field"] == "Проверено площадок" for f in facts))
        prof_facts = [f for f in facts if f["field"] == "Профили"]
        self.assertEqual(len(prof_facts), 1)
        self.assertEqual(prof_facts[0]["value"], "GitHub: https://github.com/torvalds")


if __name__ == "__main__":
    unittest.main()
