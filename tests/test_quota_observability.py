"""Regression tests for Vertex AI quota scanner observability, freshness, and false-retirement guards.

Covers all 9 required polling and failure-mode scenarios:
  1. Successful poll with zero changes (no metadata rewrite, no alert, freshness updated)
  2. Successful poll with new model (added_model_count=1, single alert, zero duplicates on repeat)
  3. Complete poll with removed model (verified retirement after full auth + pagination + completeness)
  4. Partial pagination (page limit / repeated nextPageToken / split CloudQuotas-vs-ServiceUsage failure)
  5. HTTP 403 error (sanitized error, failure counters, zero false retirements)
  6. HTTP 429 error (sanitized error, failure counters, zero false retirements)
  7. Timeout error (TimeoutError / socket.timeout, zero false retirements)
  8. Empty response (empty payload when prior models existed -> failed completeness, zero retirements)
  9. Recovery after failure (consecutive_failures resets to 0, last_failure_at preserved, no duplicates)
Plus P1 model freshness distinction (first_observed vs last_confirmed_present vs
last_structural_change vs last_successful_source_poll) verified on `gemini-4-neon-2-qcd`.
"""

from __future__ import annotations

import io
import pathlib
import socket
import tempfile
import unittest
from contextlib import ExitStack
from typing import Any, Dict, List
from unittest.mock import patch
import urllib.error

from tracker import health as health_mod
from tracker import quota_metadata as qm
from tracker.scanners import HighAlphaLeakChannelsScanner


REQUIRED_HEALTH_FIELDS = (
    "last_attempt_at",
    "last_success_at",
    "last_failure_at",
    "last_change_at",
    "execution_status",
    "consecutive_failures",
    "duration_ms",
    "services_checked",
    "complete_services",
    "pagination_complete",
    "pages_fetched",
    "records_received",
    "active_model_count",
    "added_model_count",
    "removed_model_count",
    "error_category",
    "sanitized_error_message",
)


def _cq_payload(
    service: str,
    models: List[str],
    *,
    next_page_token: str = "",
) -> Dict[str, Any]:
    dim_key = "base_model" if service == "aiplatform.googleapis.com" else "model"
    doc: Dict[str, Any] = {
        "quotaInfos": [
            {
                "metric": f"{service}/generate_content_input_tokens_per_minute",
                "quotaId": "GenerateContentInputTokensPerMinute",
                "metricUnit": "1/min/{project}/{model}",
                "dimensionsInfos": [
                    {
                        "dimensions": {dim_key: mid, "location": "global"},
                        "details": {"value": "1000000"},
                    }
                    for mid in models
                ],
            }
        ]
    }
    if next_page_token:
        doc["nextPageToken"] = next_page_token
    return doc


_TEST_PROJ = "example-gcp-proj"
_TEST_BEARER = "ya29." + "testplaceholder0000"


def _su_payload(
    service: str,
    models: List[str],
    *,
    next_page_token: str = "",
) -> Dict[str, Any]:
    dim_key = "base_model" if service == "aiplatform.googleapis.com" else "model"
    doc: Dict[str, Any] = {
        "metrics": [
            {
                "metric": f"{service}/generate_content_input_tokens_per_minute",
                "displayName": "Generate content input tokens",
                "consumerQuotaLimits": [
                    {
                        "metric": f"{service}/generate_content_input_tokens_per_minute",
                        "unit": "1/min/{project}/{model}",
                        "name": f"projects/{_TEST_PROJ}/services/{service}/consumerQuotaMetrics/m/limits/TPM",
                        "quotaBuckets": [
                            {
                                "defaultLimit": "1000000",
                                "effectiveLimit": "1000000",
                                "dimensions": {dim_key: mid, "location": "global"},
                            }
                            for mid in models
                        ],
                    }
                ],
            }
        ]
    }
    if next_page_token:
        doc["nextPageToken"] = next_page_token
    return doc


class VertexQuotaObservabilityTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.tmp_dir = pathlib.Path(self.tmp.name)
        self.meta_path = self.tmp_dir / "gcp_quota_metadata.json"
        self.fresh_path = self.tmp_dir / "gcp_quota_freshness.json"
        self.ev_dir = self.tmp_dir / "evidence"
        self.scanner = HighAlphaLeakChannelsScanner()

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def _seed_initial_state(
        self,
        *,
        aiplatform_models: List[str] | None = None,
        genlang_models: List[str] | None = None,
        seed_time: str = "2026-12-21T21:08:23+00:00",
    ) -> Dict[str, Any]:
        ai_models = list(aiplatform_models or ["gemini-4-neon-2-qcd", "gemini-4-helium"])
        gl_models = list(genlang_models or ["gemini-4-hydrogen"])
        acc: Dict[str, List[Dict[str, Any]]] = {}
        qm.collect_quota_metadata_from_json(_su_payload("aiplatform.googleapis.com", ai_models), "aiplatform.googleapis.com", acc, project_id=_TEST_PROJ)
        qm.collect_quota_metadata_from_json(_su_payload("generativelanguage.googleapis.com", gl_models), "generativelanguage.googleapis.com", acc, project_id=_TEST_PROJ)
        profs = qm.build_model_quota_profiles(acc, now_iso=seed_time)
        store, _ = qm.merge_and_diff_quota_store(
            {},
            profs,
            source_mode="serviceusage-quotas-api",
            now_iso=seed_time,
            complete_services={"aiplatform.googleapis.com", "generativelanguage.googleapis.com"},
        )
        qm.save_quota_metadata_store(store, self.meta_path)
        all_models = sorted(set(ai_models) | set(gl_models))
        return {
            "vertex_ai_quotas": {
                "seen_base_models": all_models,
                "current_live_models": all_models,
                "last_source_mode": "serviceusage-quotas-api",
                "seeded_services": ["aiplatform.googleapis.com", "generativelanguage.googleapis.com"],
            }
        }

    def _run_scan(
        self,
        baselines: Dict[str, Any],
        fake_get_json,
        *,
        token_pair=(_TEST_BEARER, _TEST_PROJ),
        known_canon=None,
    ):
        with ExitStack() as stack:
            stack.enter_context(patch.object(self.scanner, "_mint_gcp_bearer_token", return_value=token_pair))
            stack.enter_context(patch("tracker.scanners._http_get_json", side_effect=fake_get_json))
            stack.enter_context(patch("tracker.scanners._http_get_text", return_value=""))
            stack.enter_context(patch.object(qm, "QUOTA_METADATA_FILE", self.meta_path))
            stack.enter_context(patch.object(qm, "QUOTA_FRESHNESS_FILE", self.fresh_path))
            stack.enter_context(patch.object(qm, "QUOTA_INTELLIGENCE_DIR", self.ev_dir))
            return self.scanner._scan_vertex_ai_quotas(baselines, set(known_canon or ()))

    def _assert_all_health_fields(self, h: Dict[str, Any]) -> None:
        for field in REQUIRED_HEALTH_FIELDS:
            self.assertIn(field, h, f"Missing required source_health field: {field}")

    # 1. Successful poll with zero changes
    def test_01_successful_poll_zero_changes_updates_health_and_freshness_without_rewriting_metadata(self) -> None:
        baselines = self._seed_initial_state()
        raw_before = self.meta_path.read_text(encoding="utf-8")
        updated_before = qm.load_quota_metadata_store(self.meta_path)["updated_at"]

        def fake_json(url: str, **kwargs):
            if "aiplatform.googleapis.com" in url:
                return _su_payload("aiplatform.googleapis.com", ["gemini-4-neon-2-qcd", "gemini-4-helium"]) if "consumerQuotaMetrics" in url else {}
            if "generativelanguage.googleapis.com" in url:
                return _su_payload("generativelanguage.googleapis.com", ["gemini-4-hydrogen"]) if "consumerQuotaMetrics" in url else {}
            return {}

        cards, _ = self._run_scan(baselines, fake_json)
        self.assertEqual(cards, [])

        # gcp_quota_metadata.json MUST remain untouched (updated_at = last structural change)
        self.assertEqual(self.meta_path.read_text(encoding="utf-8"), raw_before)
        self.assertEqual(qm.load_quota_metadata_store(self.meta_path)["updated_at"], updated_before)

        # Dedicated vertex-ai-quotas source_health has all 17 fields populated cleanly
        h = self.scanner.source_health["vertex-ai-quotas"]
        self._assert_all_health_fields(h)
        self.assertEqual(h["status"], "ok")
        self.assertEqual(h["execution_status"], "ok")
        self.assertEqual(h["consecutive_failures"], 0)
        self.assertIsNotNone(h["last_attempt_at"])
        self.assertEqual(h["last_success_at"], h["last_attempt_at"])
        self.assertIsNone(h["last_failure_at"])
        self.assertEqual(h["last_change_at"], updated_before)
        self.assertEqual(h["services_checked"], ["aiplatform.googleapis.com", "generativelanguage.googleapis.com"])
        self.assertEqual(h["complete_services"], ["aiplatform.googleapis.com", "generativelanguage.googleapis.com"])
        self.assertTrue(h["pagination_complete"])
        self.assertEqual(h["pages_fetched"], 4)
        self.assertEqual(h["records_received"], 3)
        self.assertEqual(h["active_model_count"], 3)
        self.assertEqual(h["added_model_count"], 0)
        self.assertEqual(h["removed_model_count"], 0)
        self.assertIsNone(h["error_category"])
        self.assertEqual(h["sanitized_error_message"], "")

        # P1 Freshness: Neon 2 distinguishes first_observed, last_structural_change, last_confirmed_present, last_successful_source_poll
        fresh = qm.load_quota_freshness_store(self.fresh_path)
        report = qm.get_model_quota_freshness(
            "gemini-4-neon-2-qcd",
            metadata_store=qm.load_quota_metadata_store(self.meta_path),
            freshness_store=fresh,
            source_health=h,
        )
        self.assertEqual(report["status"], "active")
        self.assertEqual(report["first_observed"], updated_before)
        self.assertEqual(report["last_structural_change"], updated_before)
        self.assertEqual(report["last_confirmed_present"], h["last_success_at"])
        self.assertEqual(report["last_successful_source_poll"], h["last_success_at"])
        self.assertTrue(report["present_in_latest_successful_poll"])
        self.assertNotEqual(report["last_confirmed_present"], report["last_structural_change"])

    # 2. Successful poll with new model (and zero duplicate alerts on repeat poll)
    def test_02_successful_poll_with_new_model_and_no_duplicates(self) -> None:
        baselines = self._seed_initial_state()

        def fake_json(url: str, **kwargs):
            if "aiplatform.googleapis.com" in url:
                return _su_payload("aiplatform.googleapis.com", ["gemini-4-neon-2-qcd", "gemini-4-helium", "gemini-4-krypton-qcd"]) if "consumerQuotaMetrics" in url else {}
            if "generativelanguage.googleapis.com" in url:
                return _su_payload("generativelanguage.googleapis.com", ["gemini-4-hydrogen"]) if "consumerQuotaMetrics" in url else {}
            return {}

        cards1, changed1 = self._run_scan(baselines, fake_json)
        self.assertTrue(changed1)
        self.assertEqual(len(cards1), 1)
        self.assertEqual([m["id"] for m in cards1[0]["models"]], ["gemini-4-krypton-qcd"])

        h1 = self.scanner.source_health["vertex-ai-quotas"]
        self._assert_all_health_fields(h1)
        self.assertEqual(h1["execution_status"], "ok")
        self.assertEqual(h1["active_model_count"], 4)
        self.assertEqual(h1["added_model_count"], 1)
        self.assertEqual(h1["removed_model_count"], 0)
        self.assertEqual(h1["last_change_at"], h1["last_attempt_at"])

        saved = qm.load_quota_metadata_store(self.meta_path)
        self.assertIn("gemini-4-krypton-qcd", saved["models"])
        self.assertEqual(saved["updated_at"], h1["last_change_at"])

        # Immediate repeat poll emits ZERO duplicate alerts and does not rewrite metadata
        raw_after_first = self.meta_path.read_text(encoding="utf-8")
        cards2, _ = self._run_scan(baselines, fake_json)
        self.assertEqual(cards2, [])
        self.assertEqual(self.meta_path.read_text(encoding="utf-8"), raw_after_first)
        h2 = self.scanner.source_health["vertex-ai-quotas"]
        self.assertEqual(h2["added_model_count"], 0)
        self.assertEqual(h2["removed_model_count"], 0)
        self.assertEqual(h2["last_change_at"], h1["last_change_at"])

    # 3. Complete poll with removed model
    def test_03_complete_poll_with_removed_model_retires_cleanly(self) -> None:
        baselines = self._seed_initial_state()

        def fake_json(url: str, **kwargs):
            if "aiplatform.googleapis.com" in url:
                # gemini-4-neon-2-qcd genuinely absent from complete ServiceUsage + CloudQuotas response
                return _su_payload("aiplatform.googleapis.com", ["gemini-4-helium"]) if "consumerQuotaMetrics" in url else {}
            if "generativelanguage.googleapis.com" in url:
                return _su_payload("generativelanguage.googleapis.com", ["gemini-4-hydrogen"]) if "consumerQuotaMetrics" in url else {}
            return {}

        cards, changed = self._run_scan(baselines, fake_json)
        self.assertEqual(cards, [])
        self.assertTrue(changed)

        h = self.scanner.source_health["vertex-ai-quotas"]
        self._assert_all_health_fields(h)
        self.assertEqual(h["execution_status"], "ok")
        self.assertTrue(h["pagination_complete"])
        self.assertEqual(h["active_model_count"], 2)
        self.assertEqual(h["removed_model_count"], 1)
        self.assertEqual(h["last_change_at"], h["last_attempt_at"])

        saved = qm.load_quota_metadata_store(self.meta_path)
        self.assertNotIn("gemini-4-neon-2-qcd", saved["models"])
        self.assertIn("gemini-4-neon-2-qcd", saved["retired_models"])
        self.assertIn("gemini-4-neon-2-qcd", baselines["vertex_ai_quotas"]["ephemeral_removed_models"])

        report = qm.get_model_quota_freshness(
            "gemini-4-neon-2-qcd",
            metadata_store=saved,
            freshness_store=qm.load_quota_freshness_store(self.fresh_path),
            source_health=h,
        )
        self.assertEqual(report["status"], "retired")
        self.assertFalse(report["present_in_latest_successful_poll"])

    # 4. Partial pagination (page limit exhausted / repeated token / split CQ vs SU failure)
    def test_04_partial_pagination_prevents_false_retirement(self) -> None:
        baselines = self._seed_initial_state()
        raw_before = self.meta_path.read_text(encoding="utf-8")

        # 4a. ServiceUsage returns unique nextPageToken on every page until max page limit -> partial_pagination
        su_page_counter = {"n": 0}

        def fake_truncated_pagination(url: str, **kwargs):
            if "aiplatform.googleapis.com" in url and "consumerQuotaMetrics" in url:
                su_page_counter["n"] += 1
                # Only earlier pages have gemini-4-helium; neon-2 would have been on a later truncated page
                return _su_payload("aiplatform.googleapis.com", ["gemini-4-helium"], next_page_token=f"tok-{su_page_counter['n']}")
            if "generativelanguage.googleapis.com" in url and "consumerQuotaMetrics" in url:
                return _su_payload("generativelanguage.googleapis.com", ["gemini-4-hydrogen"])
            return {}

        cards, _ = self._run_scan(baselines, fake_truncated_pagination)
        self.assertEqual(cards, [])
        h = self.scanner.source_health["vertex-ai-quotas"]
        self._assert_all_health_fields(h)
        self.assertFalse(h["pagination_complete"])
        self.assertEqual(h["error_category"], "partial_pagination")
        self.assertIn("aiplatform.googleapis.com", h["services_checked"])
        self.assertNotIn("aiplatform.googleapis.com", h["complete_services"])
        self.assertEqual(h["removed_model_count"], 0)
        self.assertGreaterEqual(h["pages_fetched"], self.scanner.VERTEX_QUOTA_MAX_PAGES)
        self.assertEqual(h["consecutive_failures"], 1)

        # Zero false retirements in BOTH gcp_quota_metadata.json and baselines!
        saved = qm.load_quota_metadata_store(self.meta_path)
        self.assertIn("gemini-4-neon-2-qcd", saved["models"])
        self.assertNotIn("gemini-4-neon-2-qcd", saved.get("retired_models", {}))
        self.assertEqual(self.meta_path.read_text(encoding="utf-8"), raw_before)
        self.assertNotIn("gemini-4-neon-2-qcd", baselines["vertex_ai_quotas"].get("ephemeral_removed_models", []))
        self.assertIn("gemini-4-neon-2-qcd", baselines["vertex_ai_quotas"]["current_live_models"])

        # 4b. Repeated nextPageToken loop is detected early and prevents false retirement
        def fake_repeated_token(url: str, **kwargs):
            if "aiplatform.googleapis.com" in url and "consumerQuotaMetrics" in url:
                return _su_payload("aiplatform.googleapis.com", ["gemini-4-helium"], next_page_token="stuck-token")
            if "generativelanguage.googleapis.com" in url and "consumerQuotaMetrics" in url:
                return _su_payload("generativelanguage.googleapis.com", ["gemini-4-hydrogen"])
            return {}

        cards_rep, _ = self._run_scan(baselines, fake_repeated_token)
        self.assertEqual(cards_rep, [])
        h_rep = self.scanner.source_health["vertex-ai-quotas"]
        self.assertFalse(h_rep["pagination_complete"])
        self.assertEqual(h_rep["error_category"], "partial_pagination")
        self.assertIn("repeated nextPageToken", h_rep["sanitized_error_message"])
        self.assertEqual(h_rep["removed_model_count"], 0)
        self.assertIn("gemini-4-neon-2-qcd", qm.load_quota_metadata_store(self.meta_path)["models"])

        # 4c. Split endpoint failure: CloudQuotas succeeds with subset while ServiceUsage fails with HTTP 500
        def fake_split_failure(url: str, **kwargs):
            if "aiplatform.googleapis.com" in url:
                if "quotaInfos" in url:
                    return _cq_payload("aiplatform.googleapis.com", ["gemini-4-helium"])
                raise urllib.error.HTTPError(url, 500, "Internal Server Error", {}, io.BytesIO(b"upstream err"))
            if "generativelanguage.googleapis.com" in url and "consumerQuotaMetrics" in url:
                return _su_payload("generativelanguage.googleapis.com", ["gemini-4-hydrogen"])
            return {}

        cards2, _ = self._run_scan(baselines, fake_split_failure)
        self.assertEqual(cards2, [])
        h2 = self.scanner.source_health["vertex-ai-quotas"]
        self.assertNotIn("aiplatform.googleapis.com", h2["complete_services"])
        self.assertEqual(h2["removed_model_count"], 0)
        self.assertIn("gemini-4-neon-2-qcd", qm.load_quota_metadata_store(self.meta_path)["models"])
        self.assertNotIn("gemini-4-neon-2-qcd", qm.load_quota_metadata_store(self.meta_path).get("retired_models", {}))

    # 5. HTTP 403 error
    def test_05_http_403_sanitizes_secrets_and_prevents_false_retirement(self) -> None:
        baselines = self._seed_initial_state()
        raw_before = self.meta_path.read_text(encoding="utf-8")

        def fake_403(url: str, **kwargs):
            raise urllib.error.HTTPError(
                url,
                403,
                f"Forbidden for projects/{_TEST_PROJ} Bearer {_TEST_BEARER} admin@corp.example",
                {},
                io.BytesIO(b"forbidden"),
            )

        cards, _ = self._run_scan(baselines, fake_403)
        self.assertEqual(cards, [])
        h = self.scanner.source_health["vertex-ai-quotas"]
        self._assert_all_health_fields(h)
        self.assertEqual(h["execution_status"], "failed")
        self.assertEqual(h["status"], "failed")
        self.assertEqual(h["error_category"], "http_403")
        self.assertEqual(h["consecutive_failures"], 1)
        self.assertEqual(h["complete_services"], [])
        self.assertFalse(h["pagination_complete"])
        self.assertEqual(h["removed_model_count"], 0)
        self.assertIsNotNone(h["last_failure_at"])
        # Secrets / project IDs / emails MUST be redacted
        msg = h["sanitized_error_message"]
        self.assertNotIn(_TEST_PROJ, msg)
        self.assertNotIn(_TEST_BEARER, msg)
        self.assertNotIn("admin@corp.example", msg)
        # Zero false retirements
        self.assertEqual(self.meta_path.read_text(encoding="utf-8"), raw_before)
        self.assertIn("gemini-4-neon-2-qcd", qm.load_quota_metadata_store(self.meta_path)["models"])
        self.assertNotIn("gemini-4-neon-2-qcd", baselines["vertex_ai_quotas"].get("ephemeral_removed_models", []))

    # 6. HTTP 429 error
    def test_06_http_429_rate_limit_prevents_false_retirement(self) -> None:
        baselines = self._seed_initial_state()
        raw_before = self.meta_path.read_text(encoding="utf-8")

        def fake_429(url: str, **kwargs):
            raise urllib.error.HTTPError(url, 429, "Too Many Requests", {}, io.BytesIO(b"rate limit"))

        cards, _ = self._run_scan(baselines, fake_429)
        self.assertEqual(cards, [])
        h = self.scanner.source_health["vertex-ai-quotas"]
        self._assert_all_health_fields(h)
        self.assertEqual(h["execution_status"], "failed")
        self.assertEqual(h["error_category"], "http_429")
        self.assertEqual(h["consecutive_failures"], 1)
        self.assertEqual(h["complete_services"], [])
        self.assertFalse(h["pagination_complete"])
        self.assertEqual(h["removed_model_count"], 0)
        self.assertEqual(self.meta_path.read_text(encoding="utf-8"), raw_before)
        self.assertIn("gemini-4-neon-2-qcd", qm.load_quota_metadata_store(self.meta_path)["models"])

    # 7. Timeout error
    def test_07_timeout_prevents_false_retirement(self) -> None:
        baselines = self._seed_initial_state()
        raw_before = self.meta_path.read_text(encoding="utf-8")

        def fake_timeout(url: str, **kwargs):
            raise socket.timeout("The read operation timed out")

        cards, _ = self._run_scan(baselines, fake_timeout)
        self.assertEqual(cards, [])
        h = self.scanner.source_health["vertex-ai-quotas"]
        self._assert_all_health_fields(h)
        self.assertEqual(h["execution_status"], "failed")
        self.assertEqual(h["error_category"], "timeout")
        self.assertEqual(h["consecutive_failures"], 1)
        self.assertEqual(h["complete_services"], [])
        self.assertFalse(h["pagination_complete"])
        self.assertEqual(h["removed_model_count"], 0)
        self.assertEqual(self.meta_path.read_text(encoding="utf-8"), raw_before)
        self.assertIn("gemini-4-neon-2-qcd", qm.load_quota_metadata_store(self.meta_path)["models"])

    # 8. Empty response
    def test_08_empty_response_fails_completeness_and_prevents_false_retirement(self) -> None:
        baselines = self._seed_initial_state()
        raw_before = self.meta_path.read_text(encoding="utf-8")

        cards, _ = self._run_scan(baselines, lambda url, **kwargs: {})
        self.assertEqual(cards, [])
        h = self.scanner.source_health["vertex-ai-quotas"]
        self._assert_all_health_fields(h)
        self.assertEqual(h["execution_status"], "failed")
        self.assertEqual(h["error_category"], "empty_response")
        self.assertEqual(h["complete_services"], [])
        self.assertEqual(h["active_model_count"], 0)
        self.assertEqual(h["removed_model_count"], 0)
        self.assertEqual(h["consecutive_failures"], 1)
        self.assertEqual(self.meta_path.read_text(encoding="utf-8"), raw_before)
        self.assertIn("gemini-4-neon-2-qcd", qm.load_quota_metadata_store(self.meta_path)["models"])
        self.assertNotIn("gemini-4-neon-2-qcd", baselines["vertex_ai_quotas"].get("ephemeral_removed_models", []))

    # 9. Recovery after failure (including across scanner restart & merge_health)
    def test_09_recovery_after_failures_resets_counter_preserves_history_and_emits_no_duplicates(self) -> None:
        baselines = self._seed_initial_state()

        # Two consecutive failures (403 then timeout)
        self._run_scan(
            baselines,
            lambda url, **kw: (_ for _ in ()).throw(urllib.error.HTTPError(url, 403, "Forbidden", {}, io.BytesIO(b""))),
        )
        self.assertEqual(self.scanner.source_health["vertex-ai-quotas"]["consecutive_failures"], 1)

        # Simulate runner restart (fresh scanner instance restores counters from baselines["vertex_ai_quotas"]["health"])
        self.scanner = HighAlphaLeakChannelsScanner()
        self._run_scan(
            baselines,
            lambda url, **kw: (_ for _ in ()).throw(TimeoutError("timed out")),
        )
        h_fail = self.scanner.source_health["vertex-ai-quotas"]
        self.assertEqual(h_fail["consecutive_failures"], 2)
        self.assertEqual(h_fail["error_category"], "timeout")
        first_fail_ts = h_fail["last_failure_at"]
        self.assertIsNotNone(first_fail_ts)

        # Clean recovery poll with unchanged models
        def fake_ok(url: str, **kwargs):
            if "aiplatform.googleapis.com" in url:
                return _su_payload("aiplatform.googleapis.com", ["gemini-4-neon-2-qcd", "gemini-4-helium"]) if "consumerQuotaMetrics" in url else {}
            if "generativelanguage.googleapis.com" in url:
                return _su_payload("generativelanguage.googleapis.com", ["gemini-4-hydrogen"]) if "consumerQuotaMetrics" in url else {}
            return {}

        cards, _ = self._run_scan(baselines, fake_ok)
        self.assertEqual(cards, [])
        h_ok = self.scanner.source_health["vertex-ai-quotas"]
        self._assert_all_health_fields(h_ok)
        self.assertEqual(h_ok["execution_status"], "ok")
        self.assertEqual(h_ok["status"], "ok")
        self.assertEqual(h_ok["consecutive_failures"], 0)
        self.assertEqual(h_ok["last_failure_at"], first_fail_ts)
        self.assertEqual(h_ok["last_success_at"], h_ok["last_attempt_at"])
        self.assertIsNone(h_ok["error_category"])
        self.assertEqual(h_ok["sanitized_error_message"], "")
        self.assertEqual(h_ok["removed_model_count"], 0)

        # Verify tracker.health.merge_health preserves all 17 fields & monotonic timestamps
        merged = health_mod.merge_health(
            {"high-alpha": {"status": "ok", "subsources": {"vertex-ai-quotas": h_fail}}},
            {"high-alpha": {"status": "ok", "subsources": {"vertex-ai-quotas": h_ok}}},
        )
        merged_vq = merged["high-alpha"]["subsources"]["vertex-ai-quotas"]
        self._assert_all_health_fields(merged_vq)
        self.assertEqual(merged_vq["execution_status"], "ok")
        self.assertEqual(merged_vq["consecutive_failures"], 0)
        self.assertEqual(merged_vq["last_failure_at"], first_fail_ts)
        self.assertEqual(merged_vq["last_success_at"], h_ok["last_success_at"])

    # 10. Server digest gating + missing-credentials vs auth-error distinction
    def test_10_volatile_health_timestamps_and_auth_error_classification(self) -> None:
        import json
        import server as server_mod

        root = self.tmp_dir / "digest_check"
        (root / "data").mkdir(parents=True, exist_ok=True)
        base_feed = {
            "source_health": {
                "high-alpha": {
                    "subsources": {
                        "vertex-ai-quotas": {
                            "status": "ok",
                            "execution_status": "ok",
                            "consecutive_failures": 0,
                            "last_attempt_at": "2026-12-23T13:00:00+00:00",
                            "last_success_at": "2026-12-23T13:00:00+00:00",
                            "last_failure_at": None,
                            "last_change_at": "2026-12-21T21:08:23+00:00",
                            "duration_ms": 420,
                            "active_model_count": 335,
                            "error_category": None,
                        }
                    }
                }
            }
        }
        (root / "data" / "feed.json").write_text(json.dumps(base_feed), encoding="utf-8")
        d1 = server_mod._feed_content_digest(root, ["data/feed.json"])

        # Routine unchanged poll bumps only volatile timing fields -> digest unchanged (no empty commit)
        base_feed["source_health"]["high-alpha"]["subsources"]["vertex-ai-quotas"].update(
            last_attempt_at="2026-12-23T13:03:00+00:00",
            last_success_at="2026-12-23T13:03:00+00:00",
            duration_ms=515,
        )
        (root / "data" / "feed.json").write_text(json.dumps(base_feed), encoding="utf-8")
        d2 = server_mod._feed_content_digest(root, ["data/feed.json"])
        self.assertEqual(d1, d2)

        # Transition to failure IS substantive -> digest changes
        base_feed["source_health"]["high-alpha"]["subsources"]["vertex-ai-quotas"].update(
            status="failed",
            execution_status="failed",
            consecutive_failures=1,
            last_failure_at="2026-12-23T13:06:00+00:00",
            error_category="http_403",
        )
        (root / "data" / "feed.json").write_text(json.dumps(base_feed), encoding="utf-8")
        d3 = server_mod._feed_content_digest(root, ["data/feed.json"])
        self.assertNotEqual(d2, d3)

        # Missing credentials vs configured-credentials auth failure
        baselines = self._seed_initial_state()
        with patch.object(self.scanner, "_has_gcp_quota_credentials", return_value=False):
            self._run_scan(baselines, lambda url, **kw: {}, token_pair=(None, None))
        h_disabled = self.scanner.source_health["vertex-ai-quotas"]
        self.assertEqual(h_disabled["execution_status"], "disabled")
        self.assertEqual(h_disabled["error_category"], "missing_credentials")
        self.assertEqual(h_disabled["consecutive_failures"], 0)

        with patch.object(self.scanner, "_has_gcp_quota_credentials", return_value=True):
            self._run_scan(baselines, lambda url, **kw: {}, token_pair=(None, None))
        h_auth_fail = self.scanner.source_health["vertex-ai-quotas"]
        self.assertEqual(h_auth_fail["execution_status"], "failed")
        self.assertEqual(h_auth_fail["error_category"], "auth_error")
        self.assertEqual(h_auth_fail["consecutive_failures"], 1)


if __name__ == "__main__":
    unittest.main()
