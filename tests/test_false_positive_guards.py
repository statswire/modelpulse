"""Regression tests for Discord false-positive guards (PR scrubs, Docker tags, HF org mirrors)."""

from __future__ import annotations

from datetime import datetime, timezone
import unittest
from unittest.mock import patch

from tracker import engine, scanners


class TestDocumentAnchors(unittest.TestCase):
    def test_section_names_are_not_model_ids_but_model_paths_and_examples_still_count(self):
        slug = "gemini-4-caching-pricing-changes"
        doc = (f"[Upcoming pricing changes](/docs/caching#{slug})\n"
               f'<h3 id="{slug}">Pricing details</h3>\n'
               f'## Pricing changes {{% id="{slug}" %}}\n'
               '[Model](/docs/models/gemini-4-example#limits) and `gemini-4-preview`.')
        self.assertEqual(scanners._document_model_ids(doc), {"gemini-4-example", "gemini-4-preview"})
        self.assertTrue(engine._is_retired_card({"scanner": "docs-radar", "models": [{"id": slug}]}))


class TestDockerHubFalsePositiveGuards(unittest.TestCase):
    def test_blocks_dev_and_gpu_tags_for_known_models_while_keeping_unreleased(self) -> None:
        known_canon = {
            scanners._canonical_model_slug("glm-5.3"),
            scanners._canonical_model_slug("glm-5.3-flash"),
            scanners._canonical_model_slug("deepseek-v4.1-flash"),
        }
        check = scanners.HighAlphaLeakChannelsScanner._is_novel_docker_model_tag

        # False positives observed Dec 10, 2026
        self.assertFalse(check("glm53-fp8kv-rubin-c569263", known_canon))
        self.assertFalse(check("dev-cu13-glm53-flash-agentx", known_canon))
        self.assertFalse(check("dev-glm53-flash-agentx", known_canon))
        self.assertFalse(check("nightly-dsv41-flash-mi355x-fp4", known_canon))
        self.assertFalse(check("dev-cu128-qwen-nightly", known_canon))

        # Genuine day-0 unreleased model tags must still fire
        self.assertTrue(check("v0.5.9-cu128-glm6-preview", known_canon))
        self.assertTrue(check("nightly-deepseek-v5-fp8", known_canon))
        self.assertTrue(check("vllm-qwen4-max-b200", known_canon))


class TestHuggingFaceMirrorGuard(unittest.TestCase):
    def test_suppresses_official_org_mirror_of_older_personal_repo(self) -> None:
        scanner = scanners.HuggingFaceOpenSourceScanner()
        older_matches = [
            {"id": "Ruicheng/moge-3-vitg", "createdAt": "2026-08-18T07:43:02.000Z"},
            {"id": "microsoft/moge-3-vitg", "createdAt": "2026-12-11T02:53:07.000Z"},
        ]
        with patch.object(scanners, "_http_get_json", return_value=older_matches):
            self.assertTrue(
                scanner._is_existing_hf_mirror("microsoft/moge-3-vitg", "2026-12-11T02:53:07.000Z")
            )

    def test_distinguishes_new_from_inconclusive_mirror_lookup(self) -> None:
        scanner = scanners.HuggingFaceOpenSourceScanner()
        only_self = [{"id": "deepseek-ai/DeepSeek-V5", "createdAt": "2026-12-11T03:00:00.000Z"}]
        with patch.object(scanners, "_http_get_json", return_value=only_self):
            self.assertIs(scanner._is_existing_hf_mirror(only_self[0]["id"], only_self[0]["createdAt"]), False)
        with patch.object(scanners, "_http_get_json", side_effect=RuntimeError("timeout")):
            self.assertIsNone(
                scanner._is_existing_hf_mirror("deepseek-ai/DeepSeek-V5", "2026-12-11T03:00:00.000Z")
            )
        for rows in ({}, [], [{"id": "person/DeepSeek-V5"}, *only_self]):
            with self.subTest(rows=rows), patch.object(scanners, "_http_get_json", return_value=rows):
                self.assertIsNone(scanner._is_existing_hf_mirror(only_self[0]["id"], only_self[0]["createdAt"]))

    def test_retry_after_lookup_failure_preserves_backfill_and_prior_absence(self) -> None:
        scanner = scanners.HuggingFaceOpenSourceScanner()
        rid = "example/Model-V5"
        created = datetime.now(timezone.utc).isoformat()
        for bootstrap in (False, True):
            baseline = {"hf_last_checked_at": "2026-01-01T00:00:00Z"}
            if not bootstrap:
                baseline["hf_seen_repos_v2"] = {"example": []}
            listings = [{rid: {"id": rid, "createdAt": created}}, {}, {}]
            with self.subTest(bootstrap=bootstrap), \
                 patch.object(scanner, "WATCHED_ORGS", [("example", "Example", "example", "#fff")]), \
                 patch.object(scanner, "_list_org_repos", side_effect=listings), \
                 patch.object(scanner, "_is_existing_hf_mirror", side_effect=[None, False]), \
                 patch.object(scanners, "_load_baselines", return_value=baseline), \
                 patch.object(scanners, "_save_baselines"):
                self.assertEqual(scanner.scan(), [])
                self.assertNotIn(rid, baseline["hf_seen_repos_v2"]["example"])
                card, = scanner.scan()
                self.assertEqual(bool(card.get("backfill")), bootstrap)
                if not bootstrap:
                    self.assertEqual(card["prior_absent_at"], "2026-01-01T00:00:00Z")
                self.assertEqual(scanner.scan(), [])


class TestRetiredNoisyCards(unittest.TestCase):
    def test_only_verified_document_links_survive_provider_scanner_migration(self) -> None:
        old = {"id": "openapi-spec-legacy", "scanner": "provider-openapi"}
        self.assertTrue(engine._is_retired_card(old))
        self.assertFalse(engine._is_retired_card({**old, "provider_evidence_kind": "official_model_document_link"}))

    def test_retracted_claim_cannot_resurface_under_another_source(self) -> None:
        for alias in ("gemini-cw-1", "google/Gemini-CW-200", "models/gemini-cw-1"):
            with self.subTest(alias=alias):
                self.assertTrue(engine._is_retired_card({
                    "id": "different-id", "scanner": "gateway-radar",
                    "models": [{"id": "other-model"}, {"id": alias}],
                }))
        self.assertFalse(engine._is_retired_card({
            "id": "near-match", "scanner": "gateway-radar", "models": [{"id": "gemini-cw-100"}],
        }))

    def test_retires_overnight_false_positive_cards_only(self) -> None:
        self.assertTrue(engine._is_retired_card({"id": "gh-scrub-a06189a64b", "scanner": "github-pr-scrub"}))
        self.assertTrue(engine._is_retired_card({"id": "gh-scrub-dc76bf8da8", "scanner": "github-pr-scrub"}))
        self.assertTrue(engine._is_retired_card({"id": "gh-scrub-ebf4ca0916", "scanner": "github-pr-scrub"}))
        self.assertTrue(engine._is_retired_card({"id": "gh-scrub-7869944197", "scanner": "github-pr-scrub"}))
        self.assertTrue(
            engine._is_retired_card(
                {
                    "id": "gh-scrub-999999",
                    "scanner": "github-pr-scrub",
                    "models": [{"id": "gemini-cw-1"}, {"id": "gemini-cw-200"}],
                }
            )
        )
        self.assertTrue(
            engine._is_retired_card(
                {"id": "gh-scrub-123456", "scanner": "github-pr-scrub", "models": [{"id": "gemini-code"}]}
            )
        )
        self.assertTrue(
            engine._is_retired_card(
                {"id": "gh-scrub-654321", "scanner": "github-pr-scrub", "models": [{"id": "gemini-vertex"}]}
            )
        )
        self.assertTrue(engine._is_retired_card({"id": "hf-microsoft_moge-3-vitg", "scanner": "huggingface"}))
        self.assertTrue(engine._is_retired_card({"id": "hf-microsoft_moge-3-vitl", "scanner": "huggingface"}))
        self.assertTrue(
            engine._is_retired_card(
                {
                    "id": "docker-hub-lmsysorg_sglang-abc123",
                    "scanner": "docker-hub",
                    "models": [{"id": "glm53-fp8kv-rubin-c569263"}],
                }
            )
        )
        self.assertTrue(engine._is_retired_card({"id": "gh-scrub-ab6d29aa07", "scanner": "github-pr-scrub"}))
        self.assertTrue(engine._is_retired_card({"id": "gh-scrub-any-future-id", "scanner": "github-pr-scrub"}))
        self.assertTrue(engine._is_retired_card({"id": "gh-code-leak-12345678", "scanner": "github-code-leak"}))
        # Genuine card remains untouched
        self.assertFalse(
            engine._is_retired_card(
                {
                    "id": "live-api-gemini-dcdcbcf4",
                    "scanner": "live-api-diff",
                    "models": [{"id": "gemini-transcribe-1"}],
                }
            )
        )

    def test_github_pr_scrub_not_scheduled_in_scan(self) -> None:
        scanner = scanners.HighAlphaLeakChannelsScanner()
        scheduled_names = []

        def _fake_run(baselines, tasks, max_workers=8, log_prefix=""):
            scheduled_names.extend(name for name, _ in tasks)
            return [], False

        with patch.object(scanners, "_load_baselines", return_value={}), patch.object(
            scanner, "_run_parallel_subscanners", side_effect=_fake_run
        ):
            scanner.scan()

        self.assertNotIn("github-pr-scrub", scheduled_names)
        self.assertNotIn("github-code-leaks", scheduled_names)

    def test_prune_retired_source_health_clears_stale_scrub_and_degraded_parent(self) -> None:
        from tracker.health import summarize

        now_iso = datetime.now(timezone.utc).isoformat()
        source_health = {
            "high-alpha": {
                "status": "ok",
                "execution_status": "ok",
                "last_success": now_iso,
                "poll_interval_seconds": 120,
                "subsources": {
                    "amp-cli": {"status": "ok", "checked_at": now_iso},
                    "github-pr-scrub": {"status": "ok", "checked_at": "2026-12-10T22:45:31Z", "stale": True},
                    "github-code-leaks": {"status": "failed", "checked_at": "2026-12-10T22:45:31Z", "stale": True},
                },
            },
            "github-pr-scrub": {"status": "ok", "checked_at": "2026-12-10T22:45:31Z", "stale": True},
        }
        engine._prune_retired_source_health(source_health)
        self.assertNotIn("github-pr-scrub", source_health)
        self.assertNotIn("github-pr-scrub", source_health["high-alpha"]["subsources"])
        self.assertNotIn("github-code-leaks", source_health["high-alpha"]["subsources"])
        counts = summarize(source_health, datetime.now(timezone.utc))
        self.assertEqual(source_health["high-alpha"]["status"], "ok")
        self.assertEqual(counts["children_ok"], 1)
        self.assertEqual(counts["children_total"], 1)

    def test_factory_droid_cli_reports_ok_on_unchanged_and_recovers_prior_failure(self) -> None:
        scanner = scanners.HighAlphaLeakChannelsScanner()
        scanner.source_health["factory-droid-cli"] = {
            "status": "failed",
            "scheduled_at": "2026-12-25T04:07:27+00:00",
            "reason": "HTTPError",
        }
        baselines = {"factory_droid_cli": {"version": "1.42.0", "current_models": ["gpt-5"], "seen_models": ["gpt-5"]}}
        with patch.object(scanners, "_http_get_json", return_value={"version": "1.42.0"}):
            cards, changed = scanner._scan_factory_droid_cli(baselines, set())
        self.assertEqual(cards, [])
        self.assertFalse(changed)
        self.assertEqual(scanner.source_health["factory-droid-cli"]["status"], "ok")
        self.assertEqual(scanner.source_health["factory-droid-cli"]["reason"], "v1.42.0 unchanged")

        # Also verify _run_parallel_subscanners auto-recovers a stale failed marker when task returns cleanly
        scanner2 = scanners.HighAlphaLeakChannelsScanner()
        scanner2.source_health["sample-sub"] = {
            "status": "failed",
            "scheduled_at": "2026-12-25T04:07:27+00:00",
            "reason": "HTTPError",
        }
        scanner2._run_parallel_subscanners({}, [("sample-sub", lambda b: ([], False))], max_workers=1, log_prefix="Test")
        self.assertEqual(scanner2.source_health["sample-sub"]["status"], "ok")
        self.assertEqual(scanner2.source_health["sample-sub"]["reason"], "recovered")

    def test_dec20_audit_retired_cards_and_vllm_schema_filter(self) -> None:
        self.assertTrue(engine._is_retired_card({"id": "vllm-arch-3cdbbd469b", "scanner": "vllm-registry"}))
        self.assertTrue(engine._is_retired_card({"id": "vertex-quota-google-658ec557", "scanner": "vertex-ai-quotas"}))
        self.assertTrue(
            engine._is_retired_card(
                {"id": "ag-2.42.0-1.0.20261220110037__Insiders_-gemini-transcribe-1", "scanner": "antigravity"}
            )
        )
        self.assertTrue(
            engine._is_retired_card(
                {
                    "id": "vllm-arch-deadbeef01",
                    "scanner": "vllm-registry",
                    "models": [{"id": "Clef2 Joint Schema"}],
                }
            )
        )
        self.assertTrue(scanners.KimiCodeAndRouterScanner.VLLM_NON_MODEL_ARCH_RE.search("Clef2JointSchema"))
        self.assertIsNone(scanners.KimiCodeAndRouterScanner.VLLM_NON_MODEL_ARCH_RE.search("MistralForCausalLM"))

    def test_dec20_audit_provider_attribution(self) -> None:
        from tracker.extractor import infer_provider
        from tracker.pricing import PricingCatalog
        from tracker.stories import build_stories

        self.assertEqual(infer_provider("prime-intellect/intellect-4:free")["slug"], "prime-intellect")
        self.assertEqual(infer_provider("meshy-7.1-v2")["slug"], "meshy")
        self.assertEqual(infer_provider("seedream-5.5")["name"], "BYTEDANCE")

        chutes_card = {
            "id": "chutes-gateway-diff-00671676",
            "category": "cli-sdk-diff",
            "scanner": "gateway-radar",
            "gateway_name": "Chutes",
            "header": "CHUTES PUBLIC CATALOG DIFF · LIVE MODELS",
            "title": "New Model on Chutes: sn120/SN120-I-9B-TEE",
            "models": [{"id": "sn120/SN120-I-9B-TEE", "name": "SN120 I 9B TEE"}],
            "provider_name": "CHUTES",
            "provider_slug": "openrouter",
            "detected_at": "2026-12-19T15:14:00+00:00",
        }
        with patch("tracker.stories.get_pricing_catalog", return_value=PricingCatalog({})):
            stories = build_stories([chutes_card], catalog=None, now=datetime(2026, 12, 19, 16, 0, tzinfo=timezone.utc))
        self.assertEqual(len(stories), 1)
        self.assertNotEqual(stories[0]["provider_slug"], "openrouter")
        self.assertEqual(stories[0]["provider_slug"], "sn120")

    def test_vertex_qcd_alias_suppressed_for_known_base_model(self) -> None:
        scanner = scanners.HighAlphaLeakChannelsScanner()
        baselines = {
            "vertex_ai_quotas": {
                "seen_base_models": ["gemini-helium", "gemini-4-neon"],
                "current_live_models": ["gemini-helium", "gemini-4-neon"],
                "last_source_mode": "serviceusage-quotas-api",
                "seeded_services": ["aiplatform.googleapis.com", "generativelanguage.googleapis.com"],
            }
        }

        def _fake_http_json(url, *args, **kwargs):
            if "aiplatform.googleapis.com" in url and "consumerQuotaMetrics" in url:
                return {
                    "metrics": [
                        {
                            "metric": "aiplatform.googleapis.com/generate_content_requests",
                            "consumerQuotaLimits": [
                                {
                                    "quotaBuckets": [
                                        {"dimensions": {"base_model": "gemini-helium"}},
                                        {"dimensions": {"base_model": "gemini-4-neon"}},
                                        {"dimensions": {"base_model": "gemini-4-helium-qcd"}},
                                        {"dimensions": {"base_model": "gemini-4-neon-2-qcd"}},
                                    ]
                                }
                            ],
                        }
                    ]
                }
            return {"metrics": []}

        with patch.object(scanner, "_mint_gcp_bearer_token", return_value=("tok", "proj-test")), patch.object(
            scanners, "_http_get_json", side_effect=_fake_http_json
        ), patch.object(scanners, "_http_get_text", side_effect=RuntimeError("skip public docs")), patch(
            "tracker.quota_metadata.save_quota_metadata_store"
        ), patch("tracker.quota_metadata.save_sanitized_evidence_snapshot"), patch(
            "tracker.quota_metadata.save_quota_freshness_store"
        ):
            cards, _ = scanner._scan_vertex_ai_quotas(baselines, set())
        emitted_ids = [m["id"] for c in cards for m in c.get("models", [])]
        self.assertNotIn("gemini-4-helium-qcd", emitted_ids)
        self.assertIn("gemini-4-neon-2-qcd", emitted_ids)

    def test_openrouter_diff_followup_suppressed_even_with_extra_historical_sources(self) -> None:
        import json
        from pathlib import Path
        import tempfile

        pulse = engine.TrackerEngine()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = Path(tmp)
            ed_dir = tmp_path / "editorial"
            ed_dir.mkdir()
            (ed_dir / "follow-ups.json").write_text(
                json.dumps(
                    {
                        "follow_ups": [
                            {
                                "identifier": "deepseek/deepseek-v4.1-flash-1214",
                                "follow_up_type": "pricing_change",
                                "before_value": "$0.07 / $0.30 per 1M",
                                "after_value": "$0.03 / $0.60 per 1M",
                                "sources": ["gateway-radar", "models-dev-api", "openrouter", "openrouter-diff"],
                                "observed_at": "2026-12-21T03:23:17+00:00",
                            },
                            {
                                "identifier": "deepseek/deepseek-v4.1-flash",
                                "follow_up_type": "pricing_change",
                                "before_value": "$0.05 / $0.20 per 1M",
                                "after_value": "$0.13 / $0.59 per 1M",
                                "sources": ["https://docs.arcee.ai/get-started/pricing.md", "openrouter-diff"],
                                "observed_at": "2026-12-21T01:06:04+00:00",
                            },
                            {
                                "identifier": "google/gemini-titanium",
                                "follow_up_type": "pricing_change",
                                "before_value": "$6.00 / $30.00 per 1M",
                                "after_value": "$5.00 / $25.00 per 1M",
                                "sources": ["cloud-billing", "openrouter-diff"],
                                "observed_at": "2026-12-21T04:00:00+00:00",
                            },
                        ]
                    }
                ),
                encoding="utf-8",
            )
            delivered_ids = []
            seen_ids = {engine.FOLLOWUP_ALERT_VERSION}
            with patch("tracker.engine.DOCS_DATA_DIR", tmp_path), patch.object(
                pulse, "_deliver_item", side_effect=lambda d, *a, **k: (delivered_ids.append(d["identifier"]), True)[1]
            ):
                pulse.notify_verified_follow_ups(True, seen_ids, datetime(2026, 12, 21, 5, 0, tzinfo=timezone.utc))
            self.assertEqual(delivered_ids, ["google/gemini-titanium"])

    def test_billing_summary_treats_deferred_as_batch_and_prefers_global_over_regional(self) -> None:
        skus = [
            {"skuId": "1", "serviceId": "C7E2-9256-1C43", "serviceName": "Vertex AI", "rawDescription": "Gemini Titanium Regional Text Output - Priority Predictions", "description": "Gemini Titanium Regional Text Output - Priority Predictions (59.4 USD per 1,000,000 count)"},
            {"skuId": "2", "serviceId": "C7E2-9256-1C43", "serviceName": "Vertex AI", "rawDescription": "Gemini Titanium Global Text Output - Deferred Predictions", "description": "Gemini Titanium Global Text Output - Deferred Predictions (15 USD per 1,000,000 count)"},
            {"skuId": "3", "serviceId": "C7E2-9256-1C43", "serviceName": "Vertex AI", "rawDescription": "Gemini Titanium Regional Multimodal Input - Batch Predictions", "description": "Gemini Titanium Regional Multimodal Input - Batch Predictions (3.3 USD per 1,000,000 count)"},
            {"skuId": "4", "serviceId": "C7E2-9256-1C43", "serviceName": "Vertex AI", "rawDescription": "Gemini Titanium Global Multimodal Input - Online Predictions", "description": "Gemini Titanium Global Multimodal Input - Online Predictions (6 USD per 1,000,000 count)"},
            {"skuId": "5", "serviceId": "C7E2-9256-1C43", "serviceName": "Vertex AI", "rawDescription": "Gemini Titanium Global Text Output - Online Predictions", "description": "Gemini Titanium Global Text Output - Online Predictions (30 USD per 1,000,000 count)"},
            {"skuId": "6", "serviceId": "C7E2-9256-1C43", "serviceName": "Vertex AI", "rawDescription": "Gemini Titanium Global Cached Input - Deferred Predictions", "description": "Gemini Titanium Global Cached Input - Deferred Predictions (0.15 USD per 1,000,000 count)"},
            {"skuId": "7", "serviceId": "C7E2-9256-1C43", "serviceName": "Vertex AI", "rawDescription": "Gemini Titanium Global Cached Input - Online Predictions", "description": "Gemini Titanium Global Cached Input - Online Predictions (0.3 USD per 1,000,000 count)"},
            {"skuId": "8", "serviceId": "C7E2-9256-1C43", "serviceName": "Vertex AI", "rawDescription": "Gemini Titanium Global Multimodal Input - Batch Predictions", "description": "Gemini Titanium Global Multimodal Input - Batch Predictions (3 USD per 1,000,000 count)"},
            {"skuId": "9", "serviceId": "C7E2-9256-1C43", "serviceName": "Vertex AI", "rawDescription": "Gemini Titanium Global Multimodal Input - Priority Predictions", "description": "Gemini Titanium Global Multimodal Input - Priority Predictions (10.8 USD per 1,000,000 count)"},
            {"skuId": "10", "serviceId": "C7E2-9256-1C43", "serviceName": "Vertex AI", "rawDescription": "Gemini Titanium Global Text Output - Priority Predictions", "description": "Gemini Titanium Global Text Output - Priority Predictions (54 USD per 1,000,000 count)"},
        ]
        bp = scanners.HighAlphaLeakChannelsScanner._summarize_billing_skus(skus, "gemini-titanium")
        self.assertEqual(bp["headline_price"], "$6.00 / $30.00 per 1M")
        std_row = next(r["text"] for r in bp["rows"] if r["label"] == "Standard")
        batch_row = next(r["text"] for r in bp["rows"] if r["label"] == "Batch / Flex")
        self.assertIn("$6.00 / $30.00", std_row)
        self.assertIn("$0.30", std_row)
        self.assertIn("$3.00 / $15.00", batch_row)
        self.assertIn("Priority `$10.80 / $54.00`", batch_row)

    def test_intelligence_skips_vscode_nls_localization_files(self) -> None:
        import json
        from tracker import intelligence

        nls_payload = json.dumps(
            {
                "keys": {"vs/workbench/contrib/localModel/browser/localModel": ["localModel.badge.active", "localModel.badge.off"]},
                "messages": {"vs/workbench/contrib/localModel/browser/localModel": ["Active", "Off"]},
            }
        ).encode("utf-8")
        self.assertEqual(intelligence.extract_registry(nls_payload, "Devin/resources/app/out/nls.metadata.json"), {})
        self.assertEqual(intelligence.extract_registry(nls_payload, "Devin/resources/app/package.nls.json"), {})
        self.assertEqual(intelligence.extract_registry(nls_payload, "Devin/resources/app/i18n/en.json"), {})

    def test_retired_card_purges_devin_desktop_nls_spam_but_keeps_real_models(self) -> None:
        spam_card = {
            "id": "intel-e5fb6f86ba0781f6fc20",
            "scanner": "devin-desktop",
            "title": "active",
            "family": "active",
            "registry_evidence": [
                {"id": "Active", "file_path": "Devin/resources/app/out/nls.metadata.json"},
                {"id": "localModel.badge.active", "file_path": "Devin/resources/app/out/nls.metadata.json"},
            ],
        }
        css_spam_card = {
            "id": "intel-839ce8637f0389f55913",
            "scanner": "devin-desktop",
            "title": "max-w",
            "family": "max-w",
            "registry_evidence": [{"id": "max-w-high", "file_path": "Devin/resources/app/out/chunk.js"}],
        }
        real_card = {
            "id": "intel-6ac604501a049cb1f6f9",
            "scanner": "devin-desktop",
            "title": "devin-swe-2-flash",
            "family": "devin-swe-2-flash",
            "registry_evidence": [
                {"id": "devin-swe-2-flash-high", "file_path": "Devin/resources/app/out/vs/workbench/devin-webapp-host/assets/chunk-pt.js"}
            ],
        }
        self.assertTrue(engine._is_retired_card(spam_card))
        self.assertTrue(engine._is_retired_card(css_spam_card))
        self.assertFalse(engine._is_retired_card(real_card))


if __name__ == "__main__":
    unittest.main()
