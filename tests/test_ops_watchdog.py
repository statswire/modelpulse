"""Deterministic unit tests for tracker.ops_watchdog (retry circuit breaker & health watchdog)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import os
import unittest
from unittest.mock import patch

from tracker import ops_watchdog as wd


class TestOpsWatchdog(unittest.TestCase):
    NOW = datetime(2026, 12, 26, 11, 30, 0, tzinfo=timezone.utc)

    def _run(self, rid: int, conclusion: str, mins_ago: int) -> dict:
        ts = (self.NOW - timedelta(minutes=mins_ago)).isoformat()
        return {"id": rid, "status": "completed", "conclusion": conclusion, "updated_at": ts}

    def test_redispatch_blocks_immediately_on_unit_test_failure(self) -> None:
        decision = wd.evaluate_redispatch(
            job_status="failure",
            tests_outcome="failure",
            daemon_outcome="skipped",
            completed_runs=[self._run(100, "success", 35)],
            now=self.NOW,
        )
        self.assertFalse(decision["allow"])
        self.assertEqual(decision["reason"], "unit_tests_failed")

    def test_redispatch_allows_healthy_loop_continuation(self) -> None:
        decision = wd.evaluate_redispatch(
            job_status="success",
            tests_outcome="success",
            daemon_outcome="success",
            completed_runs=[self._run(101, "failure", 120), self._run(100, "failure", 125)],
            now=self.NOW,
        )
        self.assertTrue(decision["allow"])
        self.assertEqual(decision["reason"], "healthy_loop_continuation")
        self.assertEqual(decision["consecutive_failures"], 0)

    def test_redispatch_allows_single_transient_daemon_failure_then_opens_circuit_breaker(self) -> None:
        # First transient failure after a healthy run -> allowed once
        d1 = wd.evaluate_redispatch(
            job_status="failure",
            tests_outcome="success",
            daemon_outcome="failure",
            completed_runs=[self._run(100, "success", 40)],
            now=self.NOW,
        )
        self.assertTrue(d1["allow"])
        self.assertEqual(d1["reason"], "transient_failure_retry")
        self.assertEqual(d1["consecutive_failures"], 1)

        # Second consecutive failure -> circuit breaker opens (stops runaway loop)
        d2 = wd.evaluate_redispatch(
            job_status="failure",
            tests_outcome="success",
            daemon_outcome="failure",
            completed_runs=[self._run(101, "failure", 5), self._run(100, "success", 40)],
            now=self.NOW,
        )
        self.assertFalse(d2["allow"])
        self.assertEqual(d2["reason"], "circuit_breaker_open")
        self.assertEqual(d2["consecutive_failures"], 2)

    def test_redispatch_ignores_cancelled_runs_and_skips_if_self_cancelled(self) -> None:
        d_self = wd.evaluate_redispatch(
            job_status="cancelled",
            tests_outcome="success",
            daemon_outcome="cancelled",
            completed_runs=[],
            now=self.NOW,
        )
        self.assertFalse(d_self["allow"])
        self.assertEqual(d_self["reason"], "run_cancelled")

        # Cancelled run between failures does not reset consecutive streak
        d_streak = wd.evaluate_redispatch(
            job_status="failure",
            tests_outcome="success",
            daemon_outcome="failure",
            completed_runs=[
                self._run(102, "cancelled", 2),
                self._run(101, "failure", 8),
                self._run(100, "success", 50),
            ],
            now=self.NOW,
        )
        self.assertFalse(d_streak["allow"])
        self.assertEqual(d_streak["reason"], "circuit_breaker_open")

    def test_health_check_healthy_when_heartbeat_fresh_and_runs_green(self) -> None:
        fresh_iso = (self.NOW - timedelta(minutes=3)).isoformat()
        report = wd.evaluate_scanner_health(
            completed_runs=[self._run(200, "success", 10)],
            heartbeat_status={"scan_completed_at": fresh_iso, "sources_ok": 24},
            feed_manifest={"scan_completed_at": (self.NOW - timedelta(minutes=25)).isoformat()},
            source_health={
                "npm": {
                    "status": "ok",
                    "execution_status": "ok",
                    "poll_interval_seconds": 120,
                    "last_success": fresh_iso,
                }
            },
            now=self.NOW,
        )
        self.assertTrue(report["healthy"])
        self.assertEqual(report["reasons"], [])
        self.assertEqual(report["consecutive_failures"], 0)
        self.assertAlmostEqual(report["scan_age_minutes"], 3.0, places=1)

    def test_health_check_alerts_on_repeated_failures_and_stale_heartbeat(self) -> None:
        stale_iso = (self.NOW - timedelta(minutes=95)).isoformat()
        report = wd.evaluate_scanner_health(
            completed_runs=[
                self._run(303, "failure", 3),
                self._run(302, "failure", 6),
                self._run(301, "failure", 9),
                self._run(300, "success", 100),
            ],
            heartbeat_status={"scan_completed_at": stale_iso, "sources_ok": 22},
            now=self.NOW,
        )
        self.assertFalse(report["healthy"])
        self.assertEqual(report["consecutive_failures"], 3)
        self.assertGreaterEqual(len(report["reasons"]), 2)
        self.assertTrue(any("Repeated workflow failures" in r for r in report["reasons"]))
        self.assertTrue(any("Stale scan timestamp" in r for r in report["reasons"]))

    def test_health_check_alerts_when_all_sources_stale_or_missing_heartbeat(self) -> None:
        report = wd.evaluate_scanner_health(
            completed_runs=[self._run(400, "success", 5)],
            heartbeat_status=None,
            feed_manifest=None,
            now=self.NOW,
        )
        self.assertFalse(report["healthy"])
        self.assertTrue(any("Missing scan timestamp" in r for r in report["reasons"]))

    def test_health_check_clears_failure_streak_once_fresh_heartbeat_supersedes_last_failure(self) -> None:
        fresh_iso = (self.NOW - timedelta(minutes=2)).isoformat()
        report = wd.evaluate_scanner_health(
            completed_runs=[
                self._run(503, "failure", 15),
                self._run(502, "failure", 20),
                self._run(501, "failure", 25),
            ],
            heartbeat_status={"scan_completed_at": fresh_iso, "sources_ok": 24},
            now=self.NOW,
        )
        self.assertTrue(report["healthy"])
        self.assertEqual(report["reasons"], [])

    def test_sanitize_ops_text_redacts_secrets_and_never_uses_public_discord_webhook(self) -> None:
        leaked = (
            "Error posting to https://discord.com/api/webhooks/123456/secretTokenHere "
            "with ghp_1234567890abcdef123456 and Bearer eyJhbGciOiJIUzI1NiJ9"
        )
        cleaned = wd.sanitize_ops_text(leaked)
        self.assertNotIn("secretTokenHere", cleaned)
        self.assertNotIn("ghp_1234567890abcdef123456", cleaned)
        self.assertNotIn("eyJhbGciOiJIUzI1NiJ9", cleaned)
        self.assertIn("<redacted>", cleaned)

        # send_ops_webhook with empty explicit url must never touch DISCORD_WEBHOOK_URL
        with patch.dict(os.environ, {"DISCORD_WEBHOOK_URL": "https://discord.com/api/webhooks/1/public"}, clear=False):
            with patch("urllib.request.urlopen") as mock_open:
                ok = wd.send_ops_webhook({"healthy": False, "checked_at": self.NOW.isoformat(), "reasons": ["stale"]}, webhook_url="")
        self.assertFalse(ok)
        mock_open.assert_not_called()


if __name__ == "__main__":
    unittest.main()
