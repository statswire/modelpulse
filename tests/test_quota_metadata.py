"""Unit tests for Google Cloud Quotas / Service Usage Metadata Intelligence."""

import pathlib
import tempfile
import unittest
from unittest.mock import patch

from tracker.quota_metadata import (
    build_model_quota_profiles,
    classify_endpoints,
    classify_limit_kind,
    classify_tiers,
    collect_quota_metadata_from_json,
    find_similar_quota_profiles,
    load_quota_metadata_store,
    merge_and_diff_quota_store,
    sanitize_quota_text,
    save_quota_metadata_store,
    save_sanitized_evidence_snapshot,
    summarize_model_quota_evidence,
)
from tracker.scanners import HighAlphaLeakChannelsScanner


class QuotaMetadataTests(unittest.TestCase):
    def test_collect_cloudquotas_and_serviceusage_payloads(self) -> None:
        cq_doc = {
            "quotaInfos": [
                {
                    "metric": "generativelanguage.googleapis.com/generate_content_free_tier_requests",
                    "quotaId": "GenerateContentRequestsPerMinutePerProjectPerModel-FreeTier",
                    "metricDisplayName": "Generate content free tier requests",
                    "metricUnit": "1/min/{project}/{model}",
                    "dimensionsInfos": [
                        {"dimensions": {"model": "m7v4xp9k2q", "location": "global"}, "details": {"value": "15"}},
                        {"dimensions": {"model": "gemini-4-hydrogen", "location": "global"}, "details": {"value": "15"}},
                    ],
                },
                {
                    "metric": "generativelanguage.googleapis.com/generate_content_paid_tier_input_token_count",
                    "quotaId": "GenerateContentInputTokensPerModelPerMinute-PaidTier1",
                    "metricDisplayName": "Generate content paid tier input tokens",
                    "metricUnit": "1/min/{project}/{model}",
                    "dimensionsInfos": [
                        {"dimensions": {"model": "m7v4xp9k2q", "location": "us-central1"}, "details": {"value": "4000000"}},
                        {"dimensions": {"model": "m7v4xp9k2q", "location": "europe-west4"}, "details": {"value": "4000000"}},
                        {"dimensions": {"model": "gemini-4-hydrogen", "location": "us-central1"}, "details": {"value": "4000000"}},
                    ],
                },
                {
                    "metric": "generativelanguage.googleapis.com/batch_generate_content_requests",
                    "quotaId": "BatchGenerateContentRequestsPerMinute-Priority",
                    "metricUnit": "1/min/{project}/{model}",
                    "dimensionsInfos": [
                        {"dimensions": {"model": "m7v4xp9k2q", "location": "global"}, "details": {"value": "500"}},
                        {"dimensions": {"model": "gemini-4-hydrogen", "location": "global"}, "details": {"value": "500"}},
                    ],
                },
            ]
        }
        su_doc = {
            "metrics": [
                {
                    "metric": "aiplatform.googleapis.com/online_prediction_requests_per_base_model",
                    "displayName": "Online prediction requests per base model",
                    "consumerQuotaLimits": [
                        {
                            "metric": "aiplatform.googleapis.com/online_prediction_requests_per_base_model",
                            "unit": "1/min/{project}/{region}/{base_model}",
                            "name": "projects/1/services/aiplatform.googleapis.com/consumerQuotaMetrics/x/limits/OnlinePredictionRPM",
                            "quotaBuckets": [
                                {
                                    "defaultLimit": "60",
                                    "effectiveLimit": "120",
                                    "dimensions": {"base_model": "lyria-4", "region": "us-central1"},
                                }
                            ],
                        }
                    ],
                }
            ]
        }

        acc = {}
        c1 = collect_quota_metadata_from_json(cq_doc, "generativelanguage.googleapis.com", acc)
        c2 = collect_quota_metadata_from_json(su_doc, "aiplatform.googleapis.com", acc)
        self.assertEqual(c1, 7)
        self.assertEqual(c2, 1)

        profiles = build_model_quota_profiles(acc, now_iso="2026-12-15T13:30:00+00:00")
        m7 = profiles["m7v4xp9k2q"]
        self.assertEqual(m7["services"], ["generativelanguage.googleapis.com"])
        self.assertIn("GenerateContent", m7["endpoints"])
        self.assertIn("Batch", m7["endpoints"])
        self.assertEqual(m7["tiers"], ["Free", "Paid", "PaidTier1", "Priority"])
        self.assertEqual(m7["metric_count"], 3)
        self.assertEqual(m7["region_count"], 3)
        # Paid token metric collapsed across us-central1 + europe-west4 into 1 row with region_count=2
        tok_row = next(r for r in m7["metrics"] if r["kind"] == "TPM")
        self.assertEqual(tok_row["region_count"], 2)
        self.assertEqual(tok_row["effective_limit"], "4000000")

        # Similarity check matches m7v4xp9k2q cleanly against gemini-4-hydrogen over lyria-4
        sims = find_similar_quota_profiles("m7v4xp9k2q", profiles)
        self.assertTrue(sims)
        self.assertEqual(sims[0]["model"], "gemini-4-hydrogen")
        self.assertEqual(sims[0]["similarity"], 1.0)

        ev = summarize_model_quota_evidence("m7v4xp9k2q", m7)
        self.assertIn("GenerateContent", ev)
        self.assertIn("Free, Paid, PaidTier1, Priority", ev)

    def test_merge_and_diff_tracks_added_removed_tiers_and_limits(self) -> None:
        base_profiles = {
            "m7v4xp9k2q": {
                "first_seen_at": "2026-12-15T03:47:00+00:00",
                "last_seen_at": "2026-12-15T03:47:00+00:00",
                "services": ["generativelanguage.googleapis.com"],
                "endpoints": ["GenerateContent"],
                "tiers": ["Free"],
                "region_count": 1,
                "regions": ["global"],
                "metric_count": 1,
                "metrics": [
                    {
                        "service": "generativelanguage.googleapis.com",
                        "metric": "generativelanguage.googleapis.com/generate_content_free_tier_requests",
                        "quota_id": "FreeRPM",
                        "unit": "1/min/{project}/{model}",
                        "kind": "RPM",
                        "default_limit": "15",
                        "effective_limit": "15",
                        "region_count": 1,
                        "regions": ["global"],
                    }
                ],
            },
            "old-stealth-id": {
                "first_seen_at": "2026-12-15T03:47:00+00:00",
                "last_seen_at": "2026-12-15T03:47:00+00:00",
                "services": ["generativelanguage.googleapis.com"],
                "endpoints": ["GenerateContent"],
                "tiers": ["Free"],
                "region_count": 1,
                "regions": ["global"],
                "metric_count": 1,
                "metrics": [],
            },
        }
        # 1. Seed run produces no change log spam
        store1, ch1 = merge_and_diff_quota_store({}, base_profiles, source_mode="cloudquotas-api", now_iso="2026-12-15T03:47:00+00:00")
        self.assertEqual(ch1, [])
        self.assertEqual(store1["model_count"], 2)

        # 2. Next run: m7v4xp9k2q gains Paid+Priority & raises FreeRPM 15->30; old-stealth-id removed; lyria-4 added
        next_profiles = {
            "m7v4xp9k2q": {
                **base_profiles["m7v4xp9k2q"],
                "endpoints": ["GenerateContent", "Batch"],
                "tiers": ["Free", "Paid", "Priority"],
                "metrics": [
                    {
                        **base_profiles["m7v4xp9k2q"]["metrics"][0],
                        "effective_limit": "30",
                    }
                ],
            },
            "lyria-4": {
                "first_seen_at": "2026-12-15T08:00:00+00:00",
                "last_seen_at": "2026-12-15T08:00:00+00:00",
                "services": ["generativelanguage.googleapis.com"],
                "endpoints": ["Music"],
                "tiers": ["Paid"],
                "region_count": 1,
                "regions": ["global"],
                "metric_count": 1,
                "metrics": [],
            },
        }
        store2, ch2 = merge_and_diff_quota_store(store1, next_profiles, source_mode="cloudquotas-api", now_iso="2026-12-15T08:00:00+00:00")
        # first_seen_at preserved immutably!
        self.assertEqual(store2["models"]["m7v4xp9k2q"]["first_seen_at"], "2026-12-15T03:47:00+00:00")
        # old-stealth-id preserved in retired_models
        self.assertIn("old-stealth-id", store2["retired_models"])
        self.assertEqual(store2["retired_models"]["old-stealth-id"]["removed_at"], "2026-12-15T08:00:00+00:00")
        change_types = {c["type"] for c in ch2}
        self.assertEqual(change_types, {"tiers_changed", "endpoints_changed", "limits_changed", "model_added", "model_removed"})

    def test_vertex_quota_scanner_persists_metadata_and_attaches_evidence(self) -> None:
        scanner = HighAlphaLeakChannelsScanner()
        baselines = {
            "vertex_ai_quotas": {
                "seen_base_models": ["gemini-4-hydrogen"],
                "current_live_models": ["gemini-4-hydrogen"],
                "last_source_mode": "cloudquotas-api",
                "seeded_services": ["aiplatform.googleapis.com", "generativelanguage.googleapis.com"],
            }
        }
        cq_gemini = {
            "quotaInfos": [
                {
                    "metric": "generativelanguage.googleapis.com/generate_content_free_tier_requests",
                    "quotaId": "GenerateContentRequestsPerMinute-FreeTier",
                    "metricUnit": "1/min/{project}/{model}",
                    "dimensionsInfos": [
                        {"dimensions": {"model": "gemini-4-hydrogen", "location": "global"}, "details": {"value": "15"}},
                        {"dimensions": {"model": "m7v4xp9k2q", "location": "global"}, "details": {"value": "15"}},
                    ],
                },
                {
                    "metric": "generativelanguage.googleapis.com/generate_content_priority_requests",
                    "quotaId": "GenerateContentRequestsPerMinute-Priority",
                    "metricUnit": "1/min/{project}/{model}",
                    "dimensionsInfos": [
                        {"dimensions": {"model": "m7v4xp9k2q", "location": "global"}, "details": {"value": "1000"}},
                    ],
                },
            ]
        }

        def fake_get_json(url: str, **kwargs):
            if "generativelanguage.googleapis.com/quotaInfos" in url:
                return cq_gemini
            return {}

        with tempfile.TemporaryDirectory() as tmp:
            meta_path = pathlib.Path(tmp) / "gcp_quota_metadata.json"
            with (
                patch.object(scanner, "_mint_gcp_bearer_token", return_value=("tok", "proj-1")),
                patch("tracker.scanners._http_get_json", side_effect=fake_get_json),
                patch("tracker.scanners._http_get_text", return_value=""),
                patch("tracker.quota_metadata.QUOTA_METADATA_FILE", meta_path),
                patch(
                    "tracker.quota_metadata.load_quota_metadata_store",
                    side_effect=lambda path=meta_path: load_quota_metadata_store(meta_path),
                ),
                patch(
                    "tracker.quota_metadata.save_quota_metadata_store",
                    side_effect=lambda st, path=meta_path: save_quota_metadata_store(st, meta_path),
                ),
            ):
                cards, changed = scanner._scan_vertex_ai_quotas(baselines, set())

            self.assertTrue(changed)
            self.assertEqual(len(cards), 1)
            card = cards[0]
            self.assertIn("m7v4xp9k2q", card.get("quota_metadata", {}))
            qm = card["quota_metadata"]["m7v4xp9k2q"]
            self.assertEqual(qm["endpoints"], ["GenerateContent"])
            self.assertEqual(qm["tiers"], ["Free", "Priority"])
            self.assertIn("GenerateContent", card.get("evidence_diff", ""))
            self.assertTrue(meta_path.is_file())
            saved = load_quota_metadata_store(meta_path)
            self.assertIn("m7v4xp9k2q", saved["models"])

    def test_classifiers_cover_key_modalities_and_units(self) -> None:
        self.assertEqual(classify_limit_kind("generate_content_input_token_count", "", "1/min/{project}"), "TPM")
        self.assertEqual(classify_limit_kind("generate_content_requests", "", "1/d/{project}"), "RPD")
        self.assertEqual(classify_limit_kind("live_active_sessions_concurrent", "", "1/{project}"), "Concurrency")
        self.assertIn("Decisions", classify_endpoints(["decisions_input_token_count"]))
        self.assertIn("Flex", classify_tiers(["GenerateContent-Flex"]))

    def test_profile_captures_limit_kinds_token_types_serving_modes_and_region_deltas(self) -> None:
        acc = {}
        collect_quota_metadata_from_json(
            {
                "quotaInfos": [
                    {
                        "metric": "generativelanguage.googleapis.com/generate_content_paid_tier_input_token_count",
                        "quotaId": "GenerateContentInputTokensPerModelPerMinute-Priority",
                        "metricUnit": "1/min/{project}/{model}",
                        "dimensionsInfos": [
                            {"dimensions": {"model": "gemini-4-neon", "location": "us-central1"}, "details": {"value": "1000000"}},
                        ],
                    }
                ]
            },
            "generativelanguage.googleapis.com",
            acc,
        )
        p1 = build_model_quota_profiles(acc, now_iso="2026-12-18T01:00:00+00:00")
        neon = p1["gemini-4-neon"]
        self.assertEqual(neon["limit_kinds"], ["TPM"])
        self.assertIn("input", neon["token_types"])
        self.assertIn("priority", neon["serving_modes"])
        s1, _ = merge_and_diff_quota_store({}, p1, source_mode="cloudquotas-api", now_iso="2026-12-18T01:00:00+00:00")
        p2 = {"gemini-4-neon": {**neon, "regions": ["europe-west4", "us-central1"]}}
        _, ch2 = merge_and_diff_quota_store(s1, p2, source_mode="cloudquotas-api", now_iso="2026-12-18T02:00:00+00:00")
        reg_diff = next(c for c in ch2 if c["type"] == "regions_changed")
        self.assertEqual(reg_diff["added_regions"], ["europe-west4"])

    def test_six_safeguards_privacy_overrides_false_retirement_history_and_explanations(self) -> None:
        # 1. Privacy sanitization strips project IDs & emails
        cleaned = sanitize_quota_text(
            "projects/my-secret-proj-999/services/generativelanguage.googleapis.com owner@example.com",
            project_id="my-secret-proj-999",
        )
        self.assertNotIn("my-secret-proj-999", cleaned)
        self.assertNotIn("owner@example.com", cleaned)
        self.assertIn("projects/<redacted>", cleaned)

        # 2. applicableLocations + default vs project-override limits
        acc = {}
        collect_quota_metadata_from_json(
            {
                "quotaInfos": [
                    {
                        "metric": "generativelanguage.googleapis.com/generate_content_free_tier_requests",
                        "quotaId": "FreeRPM",
                        "metricUnit": "1/min/{project}/{model}",
                        "dimensionsInfos": [
                            {
                                "dimensions": {"model": "m7v4xp9k2q"},
                                "applicableLocations": ["us-central1", "europe-west4"],
                                "details": {"value": "15"},
                            }
                        ],
                    }
                ],
                "metrics": [
                    {
                        "metric": "generativelanguage.googleapis.com/generate_content_paid_tier_requests",
                        "consumerQuotaLimits": [
                            {
                                "unit": "1/min/{project}/{model}",
                                "name": "projects/my-secret-proj-999/limits/PaidRPM",
                                "quotaBuckets": [
                                    {
                                        "defaultLimit": "1000",
                                        "effectiveLimit": "5000",
                                        "consumerOverride": {"name": "projects/my-secret-proj-999/override"},
                                        "dimensions": {"model": "m7v4xp9k2q", "location": "global"},
                                    }
                                ],
                            }
                        ],
                    }
                ],
            },
            "generativelanguage.googleapis.com",
            acc,
            project_id="my-secret-proj-999",
        )
        profs = build_model_quota_profiles(acc, now_iso="2026-12-15T13:50:00+00:00")
        m7 = profs["m7v4xp9k2q"]
        self.assertTrue(m7["has_project_overrides"])
        self.assertEqual(m7["regions"], ["europe-west4", "global", "us-central1"])
        paid_row = next(r for r in m7["metrics"] if r["quota_id"] == "PaidRPM")
        self.assertEqual(paid_row["default_limit"], "1000")
        self.assertEqual(paid_row["effective_limit"], "5000")
        self.assertTrue(paid_row["has_project_override"])

        # 3. False-retirement prevention when service did NOT complete cleanly
        store1, _ = merge_and_diff_quota_store(
            {},
            profs,
            source_mode="serviceusage-quotas-api",
            now_iso="2026-12-15T13:50:00+00:00",
            complete_services={"generativelanguage.googleapis.com"},
        )
        # Next poll fails for generativelanguage.googleapis.com (complete_services excludes it)
        store2, ch2 = merge_and_diff_quota_store(
            store1,
            {},
            source_mode="serviceusage-quotas-api",
            now_iso="2026-12-15T13:55:00+00:00",
            complete_services={"aiplatform.googleapis.com"},
        )
        self.assertIn("m7v4xp9k2q", store2["models"])
        self.assertNotIn("m7v4xp9k2q", store2["retired_models"])
        self.assertEqual(ch2, [])

        # 4. Similarity explanations & caveat
        profs["gemini-4-hydrogen"] = dict(m7)
        sims = find_similar_quota_profiles("m7v4xp9k2q", profs)
        self.assertEqual(sims[0]["matched_endpoints"], ["GenerateContent"])
        self.assertEqual(sims[0]["matched_tiers"], ["Free", "Paid"])
        self.assertIn("does not establish model identity", sims[0]["caveat"])

        # 5. Evidence snapshot writer
        with tempfile.TemporaryDirectory() as tmp:
            snap = save_sanitized_evidence_snapshot(store1, now_iso="2026-12-15T13:50:00+00:00", evidence_dir=pathlib.Path(tmp))
            self.assertIsNotNone(snap)
            assert snap is not None
            self.assertTrue(snap.is_file())


if __name__ == "__main__":
    unittest.main()
