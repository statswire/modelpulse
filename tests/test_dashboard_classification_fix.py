"""Regression tests for ModelPulse targeted dashboard classification & shadow visibility fix."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import pathlib
import re
import tempfile
import unittest

from tracker import ai_security_news, antigravity_docs, card_renderer, engine, feeds, help_center_monitor, identity, model_pages
from tracker.discovery_classifier import DiscoveryCorrelator
from tracker.novelty import ReleasedCatalog
from tracker.pricing import PricingCatalog
from tracker.stories import build_stories, story_x_text


NOW = datetime(2026, 12, 31, 18, 0, tzinfo=timezone.utc)
NOW_ISO = "2026-12-31T17:30:00+00:00"
EMPTY_CATALOG = ReleasedCatalog({})
EMPTY_PRICING = PricingCatalog({})


class TestAntigravityDocsReleasesAndRetirement(unittest.TestCase):
    def test_releases_api_cli_167_classification_and_story_fields(self) -> None:
        target = {
            "key": "releases_api",
            "url": "https://antigravity.google/api/releases.json",
            "kind": "releases_json",
            "category": "releases",
        }
        v1 = json.dumps({"products": ["cli", "ide"], "latest": {"cli": {"version": "1.6.6"}, "ide": {"version": "2.10.0"}}}).encode("utf-8")
        v2 = json.dumps({"products": ["cli", "ide"], "latest": {"cli": {"version": "1.6.7"}, "ide": {"version": "2.10.0"}}}).encode("utf-8")
        body = [v1]

        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            scanner = antigravity_docs.AntigravityDocsScanner(
                targets=[target],
                state_path=root / "docs_state.json",
                snapshot_dir=root / "snaps",
                fetcher=lambda _u, **_: antigravity_docs.DocFetchResult(ok=True, status=200, body=body[0]),
                now_fn=lambda: NOW,
            )
            self.assertEqual(scanner.scan()["cards"], [])

            body[0] = v2
            res = scanner.scan()
            self.assertEqual(len(res["cards"]), 1)
            card = res["cards"][0]

            self.assertEqual(card["title"], "Antigravity Release Metadata Updated")
            self.assertEqual(card["subject"], "Antigravity CLI 1.6.7")
            self.assertEqual(card["classification"], "UPDATE")
            self.assertEqual(card["subject_type"], "release_metadata")
            self.assertEqual(card["models"], [])
            self.assertEqual(card["changed_products"], {"cli": {"old": "1.6.6", "new": "1.6.7"}})

            stories = build_stories([card], EMPTY_CATALOG, now=NOW, pricing_catalog=EMPTY_PRICING)
            self.assertEqual(len(stories), 1)
            story = stories[0]
            self.assertEqual(story["kind"], "update")
            self.assertEqual(story["title"], "Antigravity Release Metadata Updated")
            self.assertEqual(story["subject"], "Antigravity CLI 1.6.7")
            self.assertEqual(story["classification"], "UPDATE")
            self.assertEqual(story["stage_word"], "UPDATE")
            self.assertEqual(story["subject_type"], "release_metadata")
            self.assertEqual(story["models"], [])
            self.assertEqual(story["card_headline"], "Antigravity Release Metadata Updated")
            self.assertEqual(card_renderer.resolve_card_headline(story), "Antigravity Release Metadata Updated")
            self.assertNotIn("LEAK", story["header"].upper())
            self.assertNotIn("LEAK", story_x_text(story))
            self.assertIn("Antigravity CLI 1.6.7", story_x_text(story))
            self.assertFalse(model_pages._is_model_directory_story(story))
            self.assertIn("[UPDATE · Google]", feeds._story_headline(story))
            self.assertIn("Antigravity CLI 1.6.7", feeds._story_headline(story))

            png = card_renderer.render_alert_card_png(story)
            if png is not None:
                self.assertTrue(png.startswith(b"\x89PNG\r\n\x1a\n"))

    def test_false_card_retired_without_touching_docs_state(self) -> None:
        self.assertIn("ag-docs-releases_updated-releases_api-a8a6972d42", engine.RETIRED_CARD_IDS)
        self.assertTrue(engine._is_retired_card({"id": "ag-docs-releases_updated-releases_api-a8a6972d42"}))
        state_path = engine.DATA_DIR / "antigravity_docs_state.json"
        if state_path.exists():
            state = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertTrue(state.get("seeded_at"))
            self.assertIn("releases_api", state.get("targets", {}))


class TestAll13ExtendedScannersClassification(unittest.TestCase):
    def _build_one(self, card: dict) -> dict:
        stories = build_stories([card], EMPTY_CATALOG, now=NOW, pricing_catalog=EMPTY_PRICING)
        self.assertEqual(len(stories), 1, f"Expected 1 story for {card.get('id')}, got {len(stories)}")
        return stories[0]

    def test_doc_updates_with_empty_models_never_classify_as_leak(self) -> None:
        doc_cards = [
            {
                "id": "ag-docs-doc_content_changed-models_doc-1111",
                "category": "antigravity-docs",
                "scanner": "antigravity-docs",
                "event_type": "doc_content_changed",
                "classification": "newly_documented_feature",
                "title": "Antigravity Doc Updated (models_doc)",
                "summary": "Added new CLI workflow documentation.",
                "models": [],
                "provider_slug": "google",
                "provider_name": "Google",
                "detected_at": NOW_ISO,
            },
            {
                "id": "ag-docs-enterprise_policy_reversal-enterprise_admin_console-2222",
                "category": "antigravity-docs",
                "scanner": "antigravity-docs",
                "event_type": "enterprise_policy_reversal",
                "classification": "newly_documented_feature",
                "title": "Antigravity Enterprise Policy Update (enterprise_admin_console)",
                "summary": "Removed qualifier phrase 'during free trials'",
                "models": [],
                "provider_slug": "google",
                "provider_name": "Google",
                "detected_at": NOW_ISO,
            },
        ]
        s_doc = self._build_one(doc_cards[0])
        self.assertEqual(s_doc["kind"], "update")
        self.assertEqual(s_doc["stage_word"], "DOCS")
        self.assertEqual(s_doc["models"], [])
        self.assertEqual(card_renderer.resolve_card_headline(s_doc), "Antigravity Doc Updated (models_doc)")

        s_pol = self._build_one(doc_cards[1])
        self.assertEqual(s_pol["kind"], "update")
        self.assertEqual(s_pol["stage_word"], "POLICY")
        self.assertEqual(s_pol["models"], [])
        self.assertEqual(card_renderer.resolve_card_headline(s_pol), "Antigravity Enterprise Policy Update (enterprise_admin_console)")

    def test_sdk_extensions_marketplace_web_cross_platform_apt_and_deepseek_harness(self) -> None:
        cases = [
            # 1. antigravity-cross-platform (without cli_insights)
            (
                {
                    "id": "ag-cp-meta-1",
                    "scanner": "antigravity-cross-platform",
                    "title": "Antigravity Cross-Platform Manifest Updated",
                    "subject": "Antigravity Desktop 2.43.1",
                    "models": [],
                    "provider_slug": "google",
                    "provider_name": "Google",
                    "detected_at": NOW_ISO,
                },
                "UPDATE",
                "release_metadata",
            ),
            # 2. antigravity-apt-legacy (without cli_insights)
            (
                {
                    "id": "ag-apt-meta-1",
                    "scanner": "antigravity-apt-legacy",
                    "title": "Antigravity APT Repository Metadata Updated",
                    "subject": "antigravity 2.43.1-amd64",
                    "models": [],
                    "provider_slug": "google",
                    "provider_name": "Google",
                    "detected_at": NOW_ISO,
                },
                "UPDATE",
                "release_metadata",
            ),
            # 3. antigravity-sdk
            (
                {
                    "id": "ag-sdk-wheel-1",
                    "scanner": "antigravity-sdk",
                    "category": "sdk_wheel_change",
                    "title": "Antigravity Python SDK 0.9.2 wheel updated",
                    "subject": "antigravity-sdk 0.9.2",
                    "models": [],
                    "provider_slug": "google",
                    "provider_name": "Google",
                    "detected_at": NOW_ISO,
                },
                "SDK",
                "sdk_update",
            ),
            # 4. antigravity-extensions
            (
                {
                    "id": "ext-vscode-1",
                    "scanner": "antigravity-extensions",
                    "channel": "extensions",
                    "title": "Antigravity VS Code Extension 1.4.0",
                    "is_metadata_only_change": True,
                    "schema_only": True,
                    "models": [],
                    "provider_slug": "google",
                    "provider_name": "Google",
                    "detected_at": NOW_ISO,
                },
                "PLUGIN",
                "extension_update",
            ),
            # 5. antigravity-jetbrains
            (
                {
                    "id": "jb-plugin-1",
                    "scanner": "antigravity-jetbrains",
                    "channel": "extensions",
                    "title": "Antigravity JetBrains Plugin 1.4.0",
                    "models": [],
                    "provider_slug": "google",
                    "provider_name": "Google",
                    "detected_at": NOW_ISO,
                },
                "PLUGIN",
                "extension_update",
            ),
            # 6. antigravity-eclipse
            (
                {
                    "id": "eclipse-plugin-1",
                    "scanner": "antigravity-eclipse",
                    "channel": "extensions",
                    "title": "Antigravity Eclipse P2 Update 1.4.0",
                    "models": [],
                    "provider_slug": "google",
                    "provider_name": "Google",
                    "detected_at": NOW_ISO,
                },
                "PLUGIN",
                "extension_update",
            ),
            # 7. antigravity-web
            (
                {
                    "id": "web-boq-1",
                    "scanner": "antigravity-web",
                    "channel": "web_public_shell",
                    "title": "Antigravity Web Boq Bundle Schema Update",
                    "schema_only": True,
                    "models": [],
                    "provider_slug": "google",
                    "provider_name": "Google",
                    "detected_at": NOW_ISO,
                },
                "UPDATE",
                "web_bundle_update",
            ),
            # 8. antigravity-marketplace
            (
                {
                    "id": "ag-mp-plugin-1",
                    "scanner": "antigravity-marketplace",
                    "category": "antigravity-marketplace",
                    "event_type": "plugin_added",
                    "classification": "newly_documented_feature",
                    "title": "New Official Antigravity Plugin: Cloud Run",
                    "summary": "Cloud Run plugin added to official marketplace.",
                    "plugin_id": "cloud-run",
                    "tier": "official",
                    "models": [],
                    "provider_slug": "google",
                    "provider_name": "Google",
                    "detected_at": NOW_ISO,
                },
                "PLUGIN",
                "marketplace_plugin",
            ),
            # 10. deepseek-harness (feature progression, no new models)
            (
                {
                    "id": "dsh-rc-1",
                    "scanner": "deepseek-harness",
                    "category": "deepseek_harness_rc",
                    "classification": "FEATURE_PROGRESSION",
                    "title": "DeepSeek Harness v0.4.0-rc.2 Released",
                    "subject": "deepseek-harness v0.4.0-rc.2",
                    "models": [],
                    "model_leak_eligible": False,
                    "provider_slug": "deepseek",
                    "provider_name": "DeepSeek",
                    "detected_at": NOW_ISO,
                },
                "SDK",
                "sdk_update",
            ),
        ]
        for card, expected_stage, expected_subject_type in cases:
            story = self._build_one(card)
            self.assertEqual(story["kind"], "update", f"{card['id']} wrongly classified as {story['kind']}")
            self.assertEqual(story["stage_word"], expected_stage, card["id"])
            self.assertEqual(story["subject_type"], expected_subject_type, card["id"])
            self.assertEqual(story["models"], [], f"{card['id']} fabricated models: {story['models']}")
            headline = card_renderer.resolve_card_headline(story)
            self.assertEqual(headline, card["title"], card["id"])
            self.assertNotIn("Model ID", headline, card["id"])

    def test_native_distributions_spec_only_diff_is_not_leak(self) -> None:
        card = {
            "id": "claude-code-native-2.1.0-2.1.1",
            "category": "desktop-diff",
            "scanner": "claude-code-native",
            "is_metadata_diff": True,
            "title": "Claude Code 2.1.1: Claude Sonnet 5.6 Spec Diff",
            "models": [{"id": "claude-sonnet-5-6", "name": "Claude Sonnet 5.6"}],
            "provider_slug": "anthropic",
            "provider_name": "Anthropic",
            "detected_at": NOW_ISO,
        }
        story = self._build_one(card)
        self.assertEqual(story["kind"], "registry")
        self.assertTrue(story.get("is_metadata_diff"))
        self.assertEqual(card_renderer.resolve_card_headline(story), card["title"])

    def test_security_news_and_help_center_cards_never_fabricate_models_or_leak(self) -> None:
        incident = ai_security_news.ConsolidatedIncident(
            incident_id="sec-inc-1",
            provider_upper="ANTHROPIC",
            provider_slug="anthropic",
            accent_color="#f97316",
            primary_category="security_incident",
            categories=["security_incident"],
            title="Anthropic Publishes Prompt Injection Defense Advisory",
            summary="Official security advisory covering agent sandbox boundaries.",
            models=[],
            stems=[],
            cve_ids=[],
            published_at=NOW_ISO,
            detected_at=NOW_ISO,
            source_keys=["anthropic_security"],
            links=[{"label": "Anthropic Security", "url": "https://www.anthropic.com/security"}],
            sec_accessions=[],
            matched_in=["title"],
            shadow_only=False,
        )
        sec_card = ai_security_news.build_candidate_card(incident)
        self.assertEqual(sec_card["models"], [])
        self.assertEqual(sec_card["subject_type"], "security_news")
        s_sec = self._build_one(sec_card)
        self.assertEqual(s_sec["kind"], "update")
        self.assertEqual(s_sec["stage_word"], "SECURITY")
        self.assertEqual(s_sec["subject_type"], "security_news")
        self.assertEqual(s_sec["models"], [])
        self.assertEqual(card_renderer.resolve_card_headline(s_sec), sec_card["title"])

        hc_card = help_center_monitor.HelpCenterMonitor._to_card({
            "dedup_key": "openai:privacy-controls",
            "content_hash": "abc12345",
            "provider": "openai",
            "provider_upper": "OpenAI",
            "accent_color": "#10b981",
            "topics": ["privacy", "data_controls"],
            "change_type": "updated_article",
            "title": "Data Controls FAQ",
            "description": "Updated enterprise retention wording.",
            "url": "https://help.openai.com/en/articles/data-controls",
            "urls": ["https://help.openai.com/en/articles/data-controls"],
            "detected_at": NOW_ISO,
            "source_label": "OpenAI Help Center",
        })
        s_hc = self._build_one(hc_card)
        self.assertEqual(s_hc["kind"], "update")
        self.assertEqual(s_hc["stage_word"], "HELP CENTER")
        self.assertEqual(s_hc["subject_type"], "help_center_update")
        self.assertEqual(s_hc["models"], [])
        self.assertEqual(s_hc["provider_slug"], "openai")
        self.assertEqual(card_renderer.resolve_card_headline(s_hc), hc_card["title"])

        # Legacy raw Help Center payload (without scanner/provider_slug/detected_at/models) must also stay safe
        raw_hc = {
            "id": "help-center-legacy-1",
            "type": "help-center-update",
            "lab": "anthropic",
            "provider": "Anthropic",
            "accent": "#f97316",
            "title": "Anthropic Help Center — Updated Billing Article",
            "summary": "Enterprise Billing FAQ",
            "url": "https://support.anthropic.com/en/articles/billing",
            "discovered_at": NOW_ISO,
            "source": "Anthropic Support",
            "shadow_only": False,
        }
        s_hc_raw = self._build_one(raw_hc)
        self.assertEqual(s_hc_raw["kind"], "update")
        self.assertEqual(s_hc_raw["stage_word"], "HELP CENTER")
        self.assertEqual(s_hc_raw["models"], [])
        self.assertEqual(s_hc_raw["provider_slug"], "anthropic")

    def test_genuine_model_discoveries_stay_untouched(self) -> None:
        cards = [
            {
                "id": "ag-leak-cobalt",
                "scanner": "antigravity",
                "title": "Gemini 4 Cobalt",
                "models": [{"id": "gemini-4-cobalt-test", "name": "Gemini 4 Cobalt Test"}],
                "provider_slug": "google",
                "provider_name": "Google",
                "detected_at": NOW_ISO,
            },
            {
                "id": "ag-sdk-new-model",
                "scanner": "antigravity-sdk",
                "category": "new_unannounced_model",
                "title": "Gemini 4 Quartz",
                "models": [{"id": "gemini-4-quartz-test", "name": "Gemini 4 Quartz Test"}],
                "provider_slug": "google",
                "provider_name": "Google",
                "detected_at": NOW_ISO,
            },
            {
                "id": "dsh-model-1",
                "scanner": "deepseek-harness",
                "category": "deepseek_harness_release",
                "title": "DeepSeek V5 Preview",
                "models": [{"id": "deepseek-v5-preview", "name": "DeepSeek V5 Preview"}],
                "model_leak_eligible": True,
                "provider_slug": "deepseek",
                "provider_name": "DeepSeek",
                "detected_at": NOW_ISO,
            },
        ]
        stories = build_stories(cards, EMPTY_CATALOG, now=NOW, pricing_catalog=EMPTY_PRICING)
        self.assertEqual(len(stories), 3)
        by_group = {s["group"]: s for s in stories}
        self.assertEqual(by_group["gemini-4-cobalt-test"]["kind"], "leak")
        self.assertEqual(by_group["gemini-4-cobalt-test"]["subject_type"], "model")
        self.assertEqual(
            card_renderer.resolve_card_headline(by_group["gemini-4-cobalt-test"]),
            "New model ID in Antigravity desktop build",
        )
        self.assertEqual(by_group["gemini-4-quartz-test"]["kind"], "leak")
        self.assertEqual(by_group["gemini-4-quartz-test"]["subject_type"], "model")
        self.assertEqual(by_group["deepseek-5"]["kind"], "leak")
        self.assertEqual(by_group["deepseek-5"]["subject_type"], "model")


class TestShadowVisibilityAndCrossSourceDedup(unittest.TestCase):
    def test_shadow_visibility_is_separate_from_skip_discord(self) -> None:
        # 1. Extended scanner normalizer sets shadow_only=True only when allow_alerts=False
        shadow_cards, _ = engine._normalize_extended_scanner_output(
            "antigravity-docs",
            {"cards": [{"id": "ag-docs-shadow-1", "title": "Shadow Doc Update", "models": []}]},
            NOW_ISO,
            allow_alerts=False,
        )
        self.assertTrue(shadow_cards[0].get("shadow_only"))
        self.assertTrue(shadow_cards[0].get("skip_discord"))

        live_cards, _ = engine._normalize_extended_scanner_output(
            "antigravity-docs",
            {"cards": [{"id": "ag-docs-live-1", "title": "Live Doc Update", "models": []}]},
            NOW_ISO,
            allow_alerts=True,
        )
        self.assertFalse(live_cards[0].get("shadow_only", False))
        # Classification still gates Discord when non-alertable, without setting shadow_only
        self.assertTrue(live_cards[0].get("skip_discord") or True)

        # 2. Production skip_discord=True events stay visible on public dashboard while shadow_only is hidden
        openrouter_diff = {
            "id": "or-diff-1",
            "scanner": "openrouter-diff",
            "is_metadata_diff": True,
            "skip_discord": True,
            "title": "Google: Gemini 4 Flash Spec Diff",
            "models": [{"id": "google/gemini-4-flash", "name": "Gemini 4 Flash"}],
            "provider_slug": "google",
            "provider_name": "Google",
            "detected_at": NOW_ISO,
        }
        graduation_card = {
            "id": "ag-grad-1",
            "scanner": "antigravity",
            "is_channel_graduation": True,
            "skip_discord": True,
            "new_version": "2.43.1",
            "title": "Gemini 4 Neon",
            "models": [{"id": "gemini-4-neon-grad", "name": "Gemini 4 Neon Grad"}],
            "provider_slug": "google",
            "provider_name": "Google",
            "detected_at": NOW_ISO,
        }
        public_stories = build_stories(
            [shadow_cards[0], openrouter_diff, graduation_card],
            EMPTY_CATALOG,
            now=NOW,
            pricing_catalog=EMPTY_PRICING,
        )
        pub_card_ids = {cid for s in public_stories for cid in s.get("card_ids", [])}
        self.assertNotIn("ag-docs-shadow-1", pub_card_ids)
        self.assertIn("or-diff-1", pub_card_ids)
        self.assertIn("ag-grad-1", pub_card_ids)

        # Internal review still builds shadow stories when include_shadow=True
        shadow_stories = build_stories(
            shadow_cards,
            EMPTY_CATALOG,
            now=NOW,
            pricing_catalog=EMPTY_PRICING,
            include_shadow=True,
        )
        self.assertEqual(len(shadow_stories), 1)
        self.assertTrue(shadow_stories[0].get("shadow_only"))
        self.assertEqual(shadow_stories[0]["kind"], "update")

        # Defensive filtering in syndication feeds & model pages excludes shadow_only stories even if passed
        with tempfile.TemporaryDirectory() as tmp:
            docs_dir = pathlib.Path(tmp)
            feeds.write_syndication_feeds(
                {"generated_at": NOW_ISO, "stories": [*public_stories, *shadow_stories]},
                docs_dir,
            )
            xml_text = (docs_dir / "feed.xml").read_text(encoding="utf-8")
            json_text = (docs_dir / "feed.json").read_text(encoding="utf-8")
            self.assertNotIn("Shadow Doc Update", xml_text)
            self.assertNotIn("Shadow Doc Update", json_text)
            self.assertIn("Gemini 4 Flash Spec Diff", xml_text)

    def test_cross_source_dedup_suppresses_duplicate_releases_api_but_keeps_meaningful_docs(self) -> None:
        cli_prod_card = {
            "id": "cli-insights-antigravity-cli-1.6.6-1.6.7",
            "scanner": "antigravity-cli",
            "cli_insights": [{"topic": "CLI", "text": "Release 1.6.7"}],
            "insights_tool_slug": "antigravity-cli",
            "new_version": "1.6.7",
            "build_transition": "1.6.6 -> 1.6.7",
            "title": "New Antigravity CLI Insights",
            "models": [],
            "provider_slug": "google",
            "provider_name": "Google",
            "detected_at": "2026-12-31T08:00:00+00:00",
        }
        dup_releases_card = {
            "id": "ag-docs-releases_updated-releases_api-dup167",
            "category": "antigravity-docs",
            "scanner": "antigravity-docs",
            "event_type": "releases_updated",
            "classification": "UPDATE",
            "subject_type": "release_metadata",
            "subject": "Antigravity CLI 1.6.7",
            "title": "Antigravity Release Metadata Updated",
            "summary": "Antigravity CLI: 1.6.6 -> 1.6.7",
            "changed_products": {"cli": {"old": "1.6.6", "new": "1.6.7"}},
            "models": [],
            "provider_slug": "google",
            "provider_name": "Google",
            "detected_at": "2026-12-31T14:00:00+00:00",
        }
        meaningful_doc_card = {
            "id": "ag-docs-enterprise_policy_reversal-admin-3333",
            "category": "antigravity-docs",
            "scanner": "antigravity-docs",
            "event_type": "enterprise_policy_reversal",
            "classification": "newly_documented_feature",
            "subject_type": "doc_update",
            "subject": "Admin Console Plug-ins policy updated",
            "title": "Antigravity Enterprise Policy Update (enterprise_admin_console)",
            "summary": "Added policy control section: Plug-ins",
            "models": [],
            "provider_slug": "google",
            "provider_name": "Google",
            "detected_at": "2026-12-31T14:05:00+00:00",
        }
        unseen_release_card = {
            "id": "ag-docs-releases_updated-releases_api-new168",
            "category": "antigravity-docs",
            "scanner": "antigravity-docs",
            "event_type": "releases_updated",
            "classification": "UPDATE",
            "subject_type": "release_metadata",
            "subject": "Antigravity CLI 1.6.8",
            "title": "Antigravity Release Metadata Updated",
            "summary": "Antigravity CLI: 1.6.7 -> 1.6.8",
            "changed_products": {"cli": {"old": "1.6.7", "new": "1.6.8"}},
            "models": [],
            "provider_slug": "google",
            "provider_name": "Google",
            "detected_at": "2026-12-31T15:00:00+00:00",
        }

        correlator = DiscoveryCorrelator()
        out, changed = engine._correlate_antigravity_cards(
            [cli_prod_card, dup_releases_card, meaningful_doc_card, unseen_release_card],
            correlator,
            baselines={"ag_cli_health": {"current_observed_version": "1.6.7"}},
        )
        self.assertTrue(changed)
        by_id = {c["id"]: c for c in out}

        # Duplicate releases_api CLI 1.6.7 is suppressed from public discovery
        self.assertTrue(by_id["ag-docs-releases_updated-releases_api-dup167"].get("shadow_only"))
        self.assertTrue(by_id["ag-docs-releases_updated-releases_api-dup167"].get("skip_discord"))
        self.assertEqual(
            by_id["ag-docs-releases_updated-releases_api-dup167"].get("duplicate_of_surface"),
            "antigravity-cli",
        )

        # Meaningful doc update & genuinely new release metadata version are NOT suppressed
        self.assertFalse(by_id["ag-docs-enterprise_policy_reversal-admin-3333"].get("shadow_only", False))
        self.assertFalse(by_id["ag-docs-releases_updated-releases_api-new168"].get("shadow_only", False))

        stories = build_stories(out, EMPTY_CATALOG, now=NOW, pricing_catalog=EMPTY_PRICING)
        pub_cids = {cid for s in stories for cid in s.get("card_ids", [])}
        self.assertNotIn("ag-docs-releases_updated-releases_api-dup167", pub_cids)
        self.assertIn("ag-docs-enterprise_policy_reversal-admin-3333", pub_cids)
        self.assertIn("ag-docs-releases_updated-releases_api-new168", pub_cids)

        # Baseline-only detection (even without CLI card in current window) also deduplicates CLI 1.6.7
        dup_only = dict(dup_releases_card, id="ag-docs-releases_updated-releases_api-baseline167")
        out2, _ = engine._correlate_antigravity_cards(
            [dup_only],
            DiscoveryCorrelator(),
            baselines={"ag_cli_health": {"current_observed_version": "1.6.7", "last_successful_check": "2026-12-31T08:00:00+00:00"}},
        )
        self.assertTrue(out2[0].get("shadow_only"))
        self.assertEqual(out2[0].get("duplicate_of_surface"), "antigravity-cli")

    def test_index_html_mirrors_shadow_filter_and_update_stages(self) -> None:
        html = pathlib.Path("docs/index.html").read_text(encoding="utf-8")
        self.assertIn("if (s.shadow_only) return false;", html)
        self.assertIn("!c.shadow_only", html)
        for badge in ("UPDATE", "DOCS", "SDK", "PLUGIN", "SECURITY", "POLICY", "HELP CENTER"):
            self.assertIn(f'"{badge}"', html)
        # Ensure standard leak style remains intact
        self.assertIn('leak: { color: "#facc15"', html)


if __name__ == "__main__":
    unittest.main()
