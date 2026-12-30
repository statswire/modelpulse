import io
import os
import unittest
import urllib.error
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from tracker import health
from tracker import scanners as sc_mod


class PostDeploymentHealthAndApiFixTests(unittest.TestCase):
    def test_legacy_scanner_recovers_from_sticky_stale_health_status(self) -> None:
        """Legacy scanners without explicit health_status must not stay permanently stuck in stale."""
        now = datetime(2026, 12, 30, 6, 0, tzinfo=timezone.utc)
        old_iso = (now - timedelta(hours=12)).isoformat()
        fresh_iso = (now - timedelta(seconds=10)).isoformat()

        previous = {
            "arena": {
                "status": "stale",
                "health_status": "stale",
                "stale": True,
                "last_attempt": old_iso,
                "last_success": old_iso,
                "poll_interval_seconds": 180,
            }
        }
        incoming = {
            "arena": {
                "status": "ok",
                "last_attempt": fresh_iso,
                "last_success": fresh_iso,
                "poll_interval_seconds": 180,
            }
        }
        merged = health.merge_health(previous, incoming)
        self.assertNotIn("health_status", merged["arena"])
        summary = health.summarize(merged, now)
        self.assertEqual(merged["arena"]["status"], "ok")
        self.assertEqual(merged["arena"]["health_status"], "healthy")
        self.assertFalse(merged["arena"]["stale"])
        self.assertEqual(summary["sources_ok"], 1)
        self.assertEqual(summary["sources_total"], 1)
        self.assertEqual(summary["detailed_status_counts"]["healthy"], 1)

        # Also verify already-persisted sticky row heals on summarize() directly
        persisted = {
            "npm": {
                "status": "ok",
                "health_status": "stale",
                "stale": False,
                "last_attempt": fresh_iso,
                "last_success": fresh_iso,
                "poll_interval_seconds": 120,
            }
        }
        s2 = health.summarize(persisted, now)
        self.assertEqual(persisted["npm"]["status"], "ok")
        self.assertEqual(persisted["npm"]["health_status"], "healthy")
        self.assertEqual(s2["sources_ok"], 1)

    def test_detailed_status_taxonomy_and_disabled_exclusion(self) -> None:
        now = datetime(2026, 12, 30, 6, 0, tzinfo=timezone.utc)
        fresh = (now - timedelta(seconds=15)).isoformat()
        old = (now - timedelta(hours=3)).isoformat()

        rows = {
            "s-ok": {"status": "ok", "last_success": fresh, "poll_interval_seconds": 120},
            "s-partial": {
                "status": "ok",
                "last_success": fresh,
                "coverage_completeness": 0.5,
                "poll_interval_seconds": 120,
            },
            "s-stale": {"status": "ok", "last_success": old, "poll_interval_seconds": 120},
            "s-failed": {"status": "failed", "last_attempt": fresh, "poll_interval_seconds": 120},
            "s-429": {"status": "rate_limited", "last_attempt": fresh, "last_success": fresh, "poll_interval_seconds": 1800},
            "s-unavail": {"status": "unavailable", "last_attempt": fresh, "poll_interval_seconds": 120},
            "s-skipped": {"status": "skipped", "poll_interval_seconds": 600},
            "s-disabled": {"status": "disabled", "poll_interval_seconds": 600},
            "s-parent-all-disabled-kids": {
                "status": "ok",
                "last_success": fresh,
                "poll_interval_seconds": 120,
                "subsources": {
                    "frontend": {"status": "disabled", "checked_at": fresh},
                },
            },
        }
        summary = health.summarize(rows, now)
        # Disabled and skipped top-level sources excluded from active denominator (9 - 2 = 7)
        self.assertEqual(summary["sources_total"], 7)
        # s-ok + s-parent-all-disabled-kids are both healthy (disabled child does not degrade parent)
        self.assertEqual(summary["sources_ok"], 2)
        self.assertEqual(rows["s-partial"]["status"], "degraded")
        self.assertEqual(rows["s-429"]["status"], "rate_limited")
        self.assertEqual(rows["s-429"]["health_status"], "degraded")
        self.assertEqual(rows["s-unavail"]["status"], "unavailable")
        self.assertEqual(rows["s-unavail"]["health_status"], "unavailable")
        self.assertEqual(summary["detailed_status_counts"], {
            "healthy": 2,
            "degraded": 1,
            "stale": 1,
            "failed": 1,
            "rate_limited": 1,
            "unavailable": 1,
            "skipped": 1,
            "disabled": 1,
        })

    def test_artificial_analysis_retry_after_304_and_exponential_backoff(self) -> None:
        scanner = sc_mod.HighAlphaLeakChannelsScanner()
        baselines: dict = {
            "artificial_analysis_top20": {"model-1": {"rank": 1, "score": 70.0}},
            "aa_etag": '"etag-v1"',
        }

        # 1. Conditional 304 Not Modified -> ok, resets backoff
        err_304 = urllib.error.HTTPError("https://artificialanalysis.ai/api/v2/language/models/free", 304, "Not Modified", {}, None)
        seen_headers = {}

        def fake_304(url, timeout=15, extra_headers=None):
            seen_headers.update(extra_headers or {})
            raise err_304

        try:
            with patch.dict(os.environ, {"ARTIFICIAL_ANALYSIS_API_KEY": "aa-key"}, clear=False), \
                 patch.object(sc_mod, "_http_get_json", side_effect=fake_304):
                cards, ch = scanner._scan_artificial_analysis(baselines)
            self.assertEqual(cards, [])
            self.assertTrue(ch)
            self.assertEqual(seen_headers.get("If-None-Match"), '"etag-v1"')
            self.assertEqual(scanner.source_health["artificial-analysis"]["status"], "ok")
            self.assertEqual(scanner.source_health["artificial-analysis"]["reason"], "304_not_modified")
        finally:
            err_304.close()

        # 2. HTTP 429 with numeric Retry-After=4200 -> rate_limited + respects Retry-After + increments streak
        baselines.pop("aa_last_checked", None)
        err_429 = urllib.error.HTTPError(
            "https://artificialanalysis.ai/api/v2/language/models/free",
            429,
            "Too Many Requests",
            {"Retry-After": "4200"},
            None,
        )
        try:
            with patch.dict(os.environ, {"ARTIFICIAL_ANALYSIS_API_KEY": "aa-key"}, clear=False), \
                 patch.object(sc_mod, "_http_get_json", side_effect=err_429):
                scanner._scan_artificial_analysis(baselines)
            self.assertEqual(scanner.source_health["artificial-analysis"]["status"], "rate_limited")
            self.assertIn("backoff=4200s", scanner.source_health["artificial-analysis"]["reason"])
            self.assertEqual(baselines["aa_429_streak"], 1)
            self.assertIn("aa_backoff_until", baselines)
        finally:
            err_429.close()

        # 3. Second consecutive 429 without Retry-After -> exponential backoff (3600s)
        baselines.pop("aa_last_checked", None)
        baselines.pop("aa_backoff_until", None)
        err_429_2 = urllib.error.HTTPError(
            "https://artificialanalysis.ai/api/v2/language/models/free",
            429,
            "Too Many Requests",
            {},
            None,
        )
        try:
            with patch.dict(os.environ, {"ARTIFICIAL_ANALYSIS_API_KEY": "aa-key"}, clear=False), \
                 patch.object(sc_mod, "_http_get_json", side_effect=err_429_2):
                scanner._scan_artificial_analysis(baselines)
            self.assertEqual(baselines["aa_429_streak"], 2)
            self.assertIn("backoff=3600s", scanner.source_health["artificial-analysis"]["reason"])
        finally:
            err_429_2.close()

    def test_xai_403_marks_unavailable_and_persists_auth_backoff(self) -> None:
        scanner = sc_mod.HighAlphaLeakChannelsScanner()
        baselines: dict = {"live_provider_api_models": {"xai": ["grok-4"]}}
        perm_403 = urllib.error.HTTPError(
            "https://api.x.ai/v1/models",
            403,
            "Forbidden",
            {},
            io.BytesIO(b'{"code":"permission-denied","error":"Your team has no credits"}'),
        )
        try:
            with patch.dict(os.environ, {"XAI_API_KEY": "xai-test-key"}, clear=True), \
                 patch.object(sc_mod, "_http_get_json", side_effect=perm_403), \
                 patch.object(sc_mod, "_http_get_json_browser", side_effect=perm_403):
                cards, changed = scanner._scan_live_provider_apis(baselines, fast_only=True)
            self.assertEqual(cards, [])
            self.assertTrue(changed)
            self.assertEqual(scanner.source_health["live-api-xai"]["status"], "unavailable")
            self.assertIn("insufficient_permissions", scanner.source_health["live-api-xai"]["reason"])
            self.assertIn("xai", baselines.get("live_provider_api_backoff_until", {}))

            # Immediate subsequent fast-lane poll must respect backoff rather than hammering xAI
            with patch.dict(os.environ, {"XAI_API_KEY": "xai-test-key"}, clear=True), \
                 patch.object(sc_mod, "_http_get_json", side_effect=AssertionError("should back off on 403")):
                scanner._scan_live_provider_apis(baselines, fast_only=True)
            self.assertEqual(scanner.source_health["live-api-xai"]["status"], "skipped")
        finally:
            perm_403.close()

    def test_ide_insiders_seeds_proto_tokens_even_when_legacy_tokens_exist(self) -> None:
        sc = sc_mod.AntigravityIdeScanner()
        baselines = {
            "ag_ide_insiders_seen_features": {
                "latest_version": "1.0.20261228 (IDE Insiders)",
                "tokens": ["VOICE_ISH"],
            }
        }
        older = {"version": "2.10.0", "channel": "stable", "feed_url": "https://example/f", "archive_url": "https://example/a"}
        newer = {"version": "1.0.20261229 (IDE Insiders)", "channel": "insiders", "feed_url": "https://example/f", "archive_url": "https://example/a"}
        snap = {"upcoming_rpcs": [], "upcoming_flags": ["VOICE_ISH"], "model_enums": ["MODEL_TEST_A"], "config_messages": ["TestConfig"]}
        card, dirty = sc._emit_channel_insights(
            older=older, newer=newer, old_snap=snap, new_snap=snap, baselines=baselines, pub_iso="2026-12-30T00:00:00Z", backfill=True, skip_discord=True
        )
        self.assertTrue(dirty)
        self.assertIsNone(card)
        self.assertEqual(baselines["ag_ide_insiders_seen_features"]["proto_tokens"], ["MODEL_TEST_A", "TestConfig"])


if __name__ == "__main__":
    unittest.main()
