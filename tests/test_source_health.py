"""Deterministic unit tests for tracker.source_health."""

from __future__ import annotations

import unittest

from tracker.source_health import (
    VALID_HEALTH_STATUSES,
    SourceHealthRecord,
    build_health_record,
    evaluate_scanner_anomalies,
    should_advance_baseline,
)


class SourceHealthTests(unittest.TestCase):
    def test_record_has_all_ten_required_fields_and_validates_status(self) -> None:
        rec = SourceHealthRecord(
            last_attempted_check="2026-12-29T12:00:00Z",
            last_successful_check="2026-12-29T12:00:00Z",
            last_meaningful_change="2026-12-28T09:00:00Z",
            current_observed_version="1.6.5",
            last_successfully_processed_version="1.6.5",
            consecutive_failures=0,
            error_category="",
            coverage_completeness=1.0,
            baseline_age_seconds=3600.0,
            health_status="healthy",
        )
        d = rec.to_dict()
        required = {
            "last_attempted_check",
            "last_successful_check",
            "last_meaningful_change",
            "current_observed_version",
            "last_successfully_processed_version",
            "consecutive_failures",
            "error_category",
            "coverage_completeness",
            "baseline_age_seconds",
            "health_status",
        }
        self.assertTrue(required.issubset(d.keys()))
        self.assertEqual(VALID_HEALTH_STATUSES, ("healthy", "degraded", "stale", "unavailable"))

        with self.assertRaises(ValueError):
            SourceHealthRecord(health_status="bogus")

    def test_clamps_completeness_and_rejects_negative_failures(self) -> None:
        rec = SourceHealthRecord(consecutive_failures=-5, coverage_completeness=1.7, baseline_age_seconds=-2.0)
        self.assertEqual(rec.consecutive_failures, 0)
        self.assertEqual(rec.coverage_completeness, 1.0)
        self.assertEqual(rec.baseline_age_seconds, 0.0)

    def test_anomaly_detection_covers_all_failure_modes(self) -> None:
        # Silently stuck on old version & unchanged state behind upstream
        stuck = evaluate_scanner_anomalies(
            {
                "current_observed_version": "1.5.2",
                "last_successfully_processed_version": "1.5.2",
                "consecutive_failures": 0,
                "error_category": "",
                "coverage_completeness": 1.0,
            },
            upstream_version="1.6.5",
        )
        self.assertIn("unchanged_state_behind_upstream", stuck)
        self.assertIn("silently_stuck_old_version", stuck)

        # Distribution format shift (.zip -> .tar.gz)
        fmt = evaluate_scanner_anomalies(
            {"current_observed_version": "1.0", "last_successfully_processed_version": "1.0"},
            expected_format=".zip",
            observed_format=".tar.gz",
        )
        self.assertIn("distribution_format_migration", fmt)

        # Unexpected empty results, truncated download, parser failure, missing baseline
        combo = evaluate_scanner_anomalies(
            {
                "current_observed_version": "1.0",
                "last_successfully_processed_version": "1.0",
                "coverage_completeness": 0.5,
            },
            result_count=0,
            baseline_exists=False,
            truncated=True,
            parse_error="JSONDecodeError",
        )
        for expected in (
            "unexpected_empty_results",
            "missing_baseline",
            "truncated_download",
            "parser_failure",
            "incomplete_coverage",
        ):
            self.assertIn(expected, combo)

        # Repeated auth and network failures
        auth = evaluate_scanner_anomalies(
            {"consecutive_failures": 3, "error_category": "auth_error"},
            auth_error=True,
        )
        self.assertIn("repeated_auth_failure", auth)

        net = evaluate_scanner_anomalies(
            {"consecutive_failures": 2, "error_category": "timeout"},
        )
        self.assertIn("repeated_network_failure", net)

    def test_build_health_record_derives_status(self) -> None:
        healthy = build_health_record(
            last_attempted_check="2026-12-29T12:00:00Z",
            last_successful_check="2026-12-29T12:00:00Z",
            current_observed_version="2.43.1",
            last_successfully_processed_version="2.43.1",
            baseline_age_seconds=60.0,
        )
        self.assertEqual(healthy.health_status, "healthy")

        stale = build_health_record(
            last_attempted_check="2026-12-29T12:00:00Z",
            last_successful_check="2026-12-29T12:00:00Z",
            current_observed_version="2.43.1",
            last_successfully_processed_version="2.43.1",
            baseline_age_seconds=10 * 86400.0,
        )
        self.assertEqual(stale.health_status, "stale")

        degraded = build_health_record(
            last_attempted_check="2026-12-29T12:00:00Z",
            last_successful_check="2026-12-28T12:00:00Z",
            current_observed_version="2.43.1",
            last_successfully_processed_version="2.43.0",
            truncated=True,
        )
        self.assertEqual(degraded.health_status, "degraded")
        self.assertIn("truncated_download", degraded.anomalies)

        unavailable = build_health_record(
            last_attempted_check="2026-12-29T12:00:00Z",
            last_successful_check="",
            consecutive_failures=4,
            error_category="network_error",
            coverage_completeness=0.0,
        )
        self.assertEqual(unavailable.health_status, "unavailable")

    def test_should_advance_baseline_preserves_state_on_failure(self) -> None:
        self.assertTrue(should_advance_baseline(ok=True))
        self.assertFalse(should_advance_baseline(ok=False))
        self.assertFalse(should_advance_baseline(ok=True, complete=False))
        self.assertFalse(should_advance_baseline(ok=True, truncated=True))
        self.assertFalse(should_advance_baseline(ok=True, parse_error="malformed json"))
        self.assertFalse(should_advance_baseline(ok=True, error_category="timeout"))

    def test_deep_inspection_clamping_and_new_fields(self) -> None:
        # metadata OK + required deep inspection FAILED -> degraded, <=0.5, deep_inspection_failed
        partial = build_health_record(
            last_attempted_check="2026-12-29T12:00:00Z",
            last_successful_check="2026-12-29T12:00:00Z",
            current_observed_version="2.43.1",
            last_successfully_processed_version="2.43.1",
            coverage_completeness=1.0,
            health_status="healthy",
            metadata_check_ok=True,
            deep_inspection_ok=False,
            deep_inspection_required=True,
            fallback_events=2,
        )
        d_partial = partial.to_dict()
        self.assertEqual(partial.health_status, "degraded")
        self.assertLessEqual(partial.coverage_completeness, 0.5)
        self.assertIn("deep_inspection_failed", partial.anomalies)
        self.assertTrue(d_partial["metadata_check_ok"])
        self.assertFalse(d_partial["deep_inspection_ok"])
        self.assertTrue(d_partial["deep_inspection_required"])
        self.assertEqual(d_partial["fallback_events"], 2)

        # metadata NOT OK + required deep inspection FAILED -> unavailable, 0.0
        down = SourceHealthRecord(
            coverage_completeness=1.0,
            health_status="healthy",
            metadata_check_ok=False,
            deep_inspection_ok=False,
            deep_inspection_required=True,
        )
        self.assertEqual(down.health_status, "unavailable")
        self.assertEqual(down.coverage_completeness, 0.0)
        self.assertIn("deep_inspection_failed", down.anomalies)

        # Required deep inspection succeeded -> stays healthy at 1.0
        ok_deep = build_health_record(
            last_attempted_check="2026-12-29T12:00:00Z",
            last_successful_check="2026-12-29T12:00:00Z",
            current_observed_version="2.43.1",
            last_successfully_processed_version="2.43.1",
            metadata_check_ok=True,
            deep_inspection_ok=True,
            deep_inspection_required=True,
            fallback_events=1,
        )
        self.assertEqual(ok_deep.health_status, "healthy")
        self.assertEqual(ok_deep.coverage_completeness, 1.0)
        self.assertNotIn("deep_inspection_failed", ok_deep.anomalies)
        self.assertEqual(ok_deep.fallback_events, 1)


if __name__ == "__main__":
    unittest.main()
