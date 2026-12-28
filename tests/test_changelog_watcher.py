import unittest
from unittest import mock

from tracker.card_renderer import render_alert_card_png
from tracker.changelog_watcher import (
    OFFICIAL_API_CHANGELOGS,
    OfficialChangelogScanner,
    classify_changelog_entry,
    parse_aistudio_changelog,
    parse_anthropic_changelog,
    parse_anthropic_deprecations,
    parse_cerebras_changelog,
    parse_cohere_changelog,
    parse_elevenlabs_changelog,
    parse_fireworks_changelog,
    parse_groq_changelog,
    parse_openai_changelog,
    parse_openai_deprecations,
    parse_perplexity_changelog,
    parse_xai_release_notes,
)
from tracker.engine import _is_duplicate_insights_story
from tracker.notifiers import build_story_embed
from tracker.stories import build_stories


SAMPLE_AISTUDIO_MD = """# Release notes

This page documents updates to the Gemini API.

## December 15, 2026 {#12-15-2026}

*   **Gemini 4 Argon deprecation**: `gemini-4-argon` is
    [deprecated](/docs/deprecations#gemini-4-models) and is no longer available
    for new projects.

*   **Lyria 4 (`lyria-4`) generally available (GA)**: Released
    [Lyria 4](/docs/models/lyria-4) with 48 kHz stereo music generation. See
    [Pricing](/docs/pricing#lyria-4).

*   **Lyria RealTime shutdown**: `lyria-realtime-exp` has been shut down.
"""

SAMPLE_AISTUDIO_MD_V2 = """# Release notes

## December 16, 2026 {#12-16-2026}

*   **Gemini Live 1 (`gemini-live-1`) generally available (GA)**: Released
    [Gemini Live 1](/docs/models/gemini-live-1) on both Free and Paid tiers.

*   **Live Interactions API (WebRTC and WebSocket)**: Added real-time WebRTC
    (`/v1beta/interactions/{id}:webrtc`) support.

## December 15, 2026 {#12-15-2026}

*   **Gemini 4 Argon deprecation**: `gemini-4-argon` is
    [deprecated](/docs/deprecations#gemini-4-models) and is no longer available
    for new projects.
"""

SAMPLE_AISTUDIO_MD_V3_SAME_DAY = """# Release notes

## December 16, 2026 {#12-16-2026}

*   **Gemini 4 Helium deprecation**: `gemini-4-helium` is deprecated and
    scheduled for removal.

*   **Gemini Live 1 (`gemini-live-1`) generally available (GA)**: Released
    [Gemini Live 1](/docs/models/gemini-live-1) on both Free and Paid tiers.
"""

SAMPLE_OPENAI_MD = """# Changelog

## December, 2026

### Dec 15

Feature · API: v1/organization/webhook_endpoints · API: v1/organization/webhook_event_types

Use an Admin API key to [list the webhook event types](https://developers.openai.com/api/reference) available to your organization.

### Dec 15

Update · API: v1/fine_tuning

The [self-serve fine-tuning API](https://developers.openai.com/api/docs/deprecations) shut down. You can no longer create jobs or retrieve job history.

### Dec 11

Feature · Model: gpt-6.3-astra · API: v1/responses

[GPT-6.3 Astra](https://developers.openai.com/api/docs/models/gpt-6.3-astra) is available in the Responses API.
"""

SAMPLE_ANTHROPIC_MD = """---
title: Claude Platform release notes
---

### December 16, 2026

* [OpenTelemetry export](https://platform.claude.com/docs/en/manage-claude/opentelemetry) is out of beta, and no longer requires the `telemetry-destinations-2026-08-11` beta header.
* We've launched support for [signing in with Claude](https://platform.claude.com/docs/en/manage-claude/oauth-apps/sign-in-with-claude) in beta.
* `claude-3-legacy` is deprecated and scheduled for removal on January 15, 2027.
"""


class OfficialChangelogWatcherTests(unittest.TestCase):
    def test_parse_aistudio_changelog_extracts_dates_anchors_and_topics(self) -> None:
        entries = parse_aistudio_changelog(SAMPLE_AISTUDIO_MD)
        self.assertEqual(len(entries), 3)
        self.assertEqual(entries[0]["date"], "December 15, 2026")
        self.assertEqual(entries[0]["anchor"], "12-15-2026")
        self.assertIn("`gemini-4-argon`", entries[0]["text"])
        self.assertEqual(entries[0]["topic"], "Deprecation")
        self.assertEqual(entries[1]["topic"], "GA Launch")
        self.assertEqual(entries[2]["topic"], "Shutdown")
        # Trailing "See Pricing." boilerplate stripped
        self.assertNotIn("See Pricing", entries[1]["text"])

    def test_negated_shutdown_does_not_misclassify_ga_launch(self) -> None:
        topic = classify_changelog_entry(
            "Gemini Live 1 (`gemini-live-1`) generally available (GA)",
            "Released Gemini Live 1. `gemini-4-live` remains active with no announced shutdown date.",
        )
        self.assertEqual(topic, "GA Launch")

    def test_parse_xai_and_open_weight_changelogs(self) -> None:
        xai_md = "## November\n\n### grok-build-0.1 end of life\n\n`grok-build-0.1` reached end of life on November 19, 2026.\n"
        xai = parse_xai_release_notes(xai_md)
        self.assertEqual(len(xai), 1)
        self.assertEqual(xai[0]["topic"], "Shutdown")
        self.assertIn("`grok-build-0.1`", xai[0]["text"])

        fw_md = "**2026-12-14**\n\nTraining\n\n# Serverless Training deprecation: GLM 5.3\n\n**GLM 5.3** is removed effective December 14, 2026.\n"
        fw = parse_fireworks_changelog(fw_md)
        self.assertEqual(len(fw), 1)
        self.assertEqual(fw[0]["topic"], "Deprecation")

        cb_md = "**2026-12-14**\n\n**Higher rate limits for Inkling 2 Small**\n\nPay as You Go rate limits are now 750 RPM.\n"
        cb = parse_cerebras_changelog(cb_md)
        self.assertEqual(len(cb), 1)
        self.assertEqual(cb[0]["topic"], "Pricing / Limits")

        px_md = "**December 2026**\n\n**List prices for DeepSeek V4.1 Flash**\n\nThe Orchestrator API now bills at list prices.\n"
        px = parse_perplexity_changelog(px_md)
        self.assertEqual(len(px), 1)
        self.assertEqual(px[0]["topic"], "Pricing / Limits")

        el_md = "## December 14, 2026\n\n### Voice Changer v2\n\n`eleven_voice_changer_v2` is available to every workspace.\n"
        el = parse_elevenlabs_changelog(el_md)
        self.assertEqual(len(el), 1)
        self.assertIn("`eleven_voice_changer_v2`", el[0]["text"])

        co_md = "## Announcing Cohere Parse 5.1\n\nWe released Parse 5.1 for document parsing.\n\n## Technical details\n\n| Col | Val |\n| --- | --- |\n"
        co = parse_cohere_changelog(co_md)
        self.assertEqual(len(co), 1)
        self.assertEqual(co[0]["topic"], "New Launch")

        gq_md = "Sep 21\n\n### Deprecated[Qwen 3.6 27B](#qwen-36-27b)\n\n`qwen/qwen3.6-27b` is deprecated.\n"
        gq = parse_groq_changelog(gq_md)
        self.assertEqual(len(gq), 1)
        self.assertEqual(gq[0]["topic"], "Deprecation")
        self.assertEqual(gq[0]["anchor"], "qwen-36-27b")

    def test_parse_openai_and_anthropic_deprecation_tables(self) -> None:
        oa_md = (
            "## Upcoming deprecations\n"
            "| Shutdown date | Affected model | Status | Recommended replacement | Notice date |\n"
            "| --- | --- | --- | --- | --- |\n"
            "| **Jan 6, 2027** | <a id=\"x\"></a>`tts-1` | Deprecated | `gpt-realtime-2.1-mini` | Oct 1, 2026 |\n"
        )
        oa = parse_openai_deprecations(oa_md)
        self.assertEqual(len(oa), 1)
        self.assertEqual(oa[0]["topic"], "Deprecation")
        self.assertIn("`tts-1`", oa[0]["text"])
        self.assertIn("Jan 6, 2027", oa[0]["text"])

        an_md = (
            "## Model status\n"
            "| API model name | Current state | Deprecated | Tentative retirement date |\n"
            "| :---- | :---- | :---- | :---- |\n"
            "| claude-opus-5-5 | Active | N/A | Not sooner than September 22, 2027 |\n"
            "| claude-mythos-preview | Deprecated | June 9, 2026 | To be announced |\n"
            "| claude-3-opus | Retired | June 30, 2025 | January 5, 2026 |\n"
        )
        an = parse_anthropic_deprecations(an_md)
        self.assertEqual(len(an), 2)
        self.assertEqual(an[0]["topic"], "Deprecation")
        self.assertEqual(an[1]["topic"], "Shutdown")
        self.assertIn("`claude-mythos-preview`", an[0]["text"])

    def test_parse_openai_changelog_extracts_year_tags_and_shutdown(self) -> None:
        entries = parse_openai_changelog(SAMPLE_OPENAI_MD)
        self.assertEqual(len(entries), 3)
        self.assertEqual(entries[0]["date"], "Dec 15, 2026")
        self.assertEqual(entries[0]["topic"], "API Update")
        self.assertEqual(entries[1]["topic"], "Shutdown")
        self.assertIn("`v1/fine_tuning`", entries[1]["text"])
        self.assertEqual(entries[2]["date"], "Dec 11, 2026")
        self.assertEqual(entries[2]["topic"], "New Launch")

    def test_parse_anthropic_changelog_extracts_bullets_and_topics(self) -> None:
        entries = parse_anthropic_changelog(SAMPLE_ANTHROPIC_MD)
        self.assertEqual(len(entries), 3)
        self.assertEqual(entries[0]["date"], "December 16, 2026")
        self.assertEqual(entries[0]["topic"], "GA Launch")
        self.assertEqual(entries[1]["topic"], "New Launch")
        self.assertEqual(entries[2]["topic"], "Deprecation")

    def test_classify_pricing_entry(self) -> None:
        topic = classify_changelog_entry(
            "Upcoming Gemini 4 prompt caching updates and pricing changes",
            "Effective January 12, 2027, prompt caching rates will change.",
        )
        self.assertEqual(topic, "Pricing / Limits")

    def test_scanner_silent_seed_then_emit_card_and_same_day_update(self) -> None:
        target = [OFFICIAL_API_CHANGELOGS[0]]
        scanner = OfficialChangelogScanner(targets=target)
        fake_baselines = {}

        def _fake_load():
            return dict(fake_baselines)

        def _fake_save(data):
            snap = dict(data)
            fake_baselines.clear()
            fake_baselines.update(snap)

        with (
            mock.patch("tracker.changelog_watcher._load_baselines", side_effect=_fake_load),
            mock.patch("tracker.changelog_watcher._save_baselines", side_effect=_fake_save),
        ):
            # 1. Initial seed: silent (0 cards)
            with mock.patch(
                "tracker.changelog_watcher._http_get_text_etag",
                return_value=(200, SAMPLE_AISTUDIO_MD, '"etag-v1"'),
            ):
                cards = scanner.scan()
                self.assertEqual(cards, [])
                self.assertIn("official_api_changelogs", fake_baselines)

            # 2. 304 Not Modified: still 0 cards
            with mock.patch(
                "tracker.changelog_watcher._http_get_text_etag",
                return_value=(304, "", '"etag-v1"'),
            ):
                self.assertEqual(scanner.scan(), [])

            # 3. New date section arrives -> emits Google AI Studio Changelog card
            with mock.patch(
                "tracker.changelog_watcher._http_get_text_etag",
                return_value=(200, SAMPLE_AISTUDIO_MD_V2, '"etag-v2"'),
            ):
                cards_v2 = scanner.scan()
                self.assertEqual(len(cards_v2), 1)
                card = cards_v2[0]
                self.assertEqual(card["title"], "Google AI Studio Changelog")
                self.assertEqual(card["insights_subtitle"], "API Changelog")
                self.assertEqual(card["build_label"], "Published")
                self.assertEqual(card["build_transition"], "December 16, 2026")
                self.assertEqual(card["links"][0]["url"], "https://aistudio.google.com/docs/changelog#12-16-2026")
                self.assertEqual(len(card["cli_insights"]), 2)

                # Verify stories + Discord embed + PNG renderer all handle API Changelog cards cleanly
                stories = build_stories([card])
                self.assertEqual(len(stories), 1)
                st = stories[0]
                self.assertEqual(st["insights_subtitle"], "API Changelog")
                self.assertEqual(st["build_label"], "Published")
                self.assertTrue(st["header"].startswith("API CHANGELOG"))

                embed = build_story_embed(st)
                self.assertEqual(embed["title"], "Google AI Studio Changelog")
                self.assertIn("**Published:** `December 16, 2026`", embed["description"])

                png_bytes = render_alert_card_png(st)
                self.assertIsNotNone(png_bytes)
                self.assertTrue(png_bytes.startswith(b"\x89PNG"))

            # 4. Same-day second bullet arrives -> distinct card_id & not suppressed as duplicate
            st["discord_alerted_at"] = "2026-12-16T18:00:00+00:00"
            with mock.patch(
                "tracker.changelog_watcher._http_get_text_etag",
                return_value=(200, SAMPLE_AISTUDIO_MD_V3_SAME_DAY, '"etag-v3"'),
            ):
                cards_v3 = scanner.scan()
                self.assertEqual(len(cards_v3), 1)
                card3 = cards_v3[0]
                self.assertNotEqual(card3["id"], card["id"])
                st3 = build_stories([card3])[0]
                self.assertFalse(_is_duplicate_insights_story(st3, [st]))

    def test_retroactive_old_changelog_edit_is_suppressed_and_discord_flood_guards(self) -> None:
        import json
        import pathlib
        import tempfile
        from datetime import datetime, timezone
        from tracker.engine import FOLLOWUP_ALERT_VERSION, TrackerEngine, _is_retired_card
        from tracker.observe import SOURCE_DISCOVERY_PROFILES

        # 1. Retroactive wording edit on an older date (>7d behind newest doc date) emits 0 cards
        md_seed = """# Release notes
## December 18, 2026 {#12-18-2026}
* **Gemini Helium GA**: Released `gemini-helium`.
## December 1, 2026 {#12-01-2026}
* **Gemini 4 Carbon and Gemini 4 Argon standard pricing**: Introductory pricing ended Nov 30.
"""
        md_retro_edit = """# Release notes
## December 18, 2026 {#12-18-2026}
* **Gemini Helium GA**: Released `gemini-helium`.
## December 1, 2026 {#12-01-2026}
* **Gemini Carbon and Gemini 4 Argon standard pricing**: Introductory pricing ended Nov 30.
"""
        scanner = OfficialChangelogScanner(targets=[OFFICIAL_API_CHANGELOGS[0]])
        fake_baselines = {}
        with (
            mock.patch("tracker.changelog_watcher._load_baselines", side_effect=lambda: dict(fake_baselines)),
            mock.patch("tracker.changelog_watcher._save_baselines", side_effect=lambda d: (fake_baselines.clear(), fake_baselines.update(dict(d)))),
        ):
            with mock.patch("tracker.changelog_watcher._http_get_text_etag", return_value=(200, md_seed, '"e1"')):
                self.assertEqual(scanner.scan(), [])
            with mock.patch("tracker.changelog_watcher._http_get_text_etag", return_value=(200, md_retro_edit, '"e2"')):
                self.assertEqual(scanner.scan(), [])

        # 2. antigravity-releases & s08 demoted, retired, and skipped
        self.assertEqual(SOURCE_DISCOVERY_PROFILES["antigravity-releases"]["role"], "enrichment_only")
        self.assertEqual(SOURCE_DISCOVERY_PROFILES["s08"]["role"], "enrichment_only")
        self.assertTrue(_is_retired_card({"id": "obs-antigravity-releases-antigravity-zed-892510a2", "scanner": "obs-antigravity-releases"}))
        self.assertTrue(_is_retired_card({"id": "obs-s08-Gemini-Argon-3eb69c14", "scanner": "obs-s08"}))
        self.assertTrue(_is_retired_card({"id": "hf-kyutai_helium-1-fasttext-edu-classifier"}))
        self.assertTrue(_is_retired_card({"id": "cli-insights-google-aistudio-changelog-init-December_1__2026-1c2d34e7"}))

        # 3. Kyutai helium-1 never collides with Google; StepAudio maps to StepFun (not OpenRouter)
        from tracker.extractor import infer_provider
        self.assertEqual(infer_provider("kyutai/helium-1-fasttext-edu-classifier")["slug"], "opensource")
        self.assertEqual(infer_provider("helium-1-fasttext-combined-classifier")["slug"], "opensource")
        self.assertEqual(infer_provider("gemini-helium")["slug"], "google")
        self.assertEqual(infer_provider("stepaudio-3-chat")["slug"], "stepfun")
        sf_stories = build_stories([{
            "id": "provider-discovery-stepfun-c4e2c215",
            "scanner": "gateway-radar",
            "title": "New Model on StepFun: StepAudio 3 Chat",
            "provider_slug": "openrouter",
            "provider_name": "OPENROUTER",
            "models": [{"id": "stepaudio-3-chat", "name": "StepAudio 3 Chat"}],
            "detected_at": "2026-12-18T17:22:00+00:00",
        }], now=datetime(2026, 12, 18, 18, 0, tzinfo=timezone.utc))
        self.assertEqual(sf_stories[0]["provider_slug"], "stepfun")
        self.assertEqual(sf_stories[0]["provider_name"], "StepFun")

        engine = TrackerEngine()
        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            obs_file = tmp_path / "observations.json"
            obs_file.write_text(
                json.dumps({
                    "promotable_events": [
                        {"source": "antigravity-releases", "identifier": "antigravity-zed", "kind": "client_build", "event": "changed", "observed": "2026-12-19T00:52:00+00:00"},
                        {"source": "antigravity-models", "identifier": "antigravity-custom-slot", "kind": "model", "event": "first_observed", "observed": "2026-12-19T00:52:00+00:00"},
                    ]
                }),
                encoding="utf-8",
            )
            ed_dir = tmp_path / "editorial"
            ed_dir.mkdir()
            (ed_dir / "follow-ups.json").write_text(
                json.dumps({
                    "follow_ups": [
                        {"identifier": "qwen/qwen3.5-9b", "follow_up_type": "pricing_change", "before_value": "$0.10", "after_value": "$0.12", "sources": ["openrouter-diff"], "observed_at": "2026-12-19T01:00:00+00:00"},
                        {"identifier": "bytedance/seed", "follow_up_type": "pricing_change", "before_value": "$0 / $2500.00", "after_value": "$0.00 / $2500.00", "sources": ["s11"], "observed_at": "2026-12-19T01:00:00+00:00"},
                        {"identifier": "google/gemini-helium", "follow_up_type": "pricing_change", "before_value": "$2.00 / $10.00", "after_value": "$1.50 / $7.50", "sources": ["s11"], "observed_at": "2026-12-19T01:00:00+00:00"},
                    ]
                }),
                encoding="utf-8",
            )
            with mock.patch("tracker.engine.DOCS_DATA_DIR", tmp_path):
                obs_cards = engine._load_promoted_observation_cards()
                self.assertEqual(len(obs_cards), 1)
                self.assertEqual(obs_cards[0]["provider_slug"], "google")

                delivered_ids = []
                seen_ids = {FOLLOWUP_ALERT_VERSION}
                with mock.patch.object(engine, "_deliver_item", side_effect=lambda d, *a, **k: (delivered_ids.append(d["identifier"]), True)[1]):
                    engine.notify_verified_follow_ups(True, seen_ids, datetime(2026, 12, 19, 5, 0, tzinfo=timezone.utc))
                self.assertEqual(delivered_ids, ["google/gemini-helium"])

    def test_perplexity_api_changelog_disabled(self) -> None:
        from tracker.engine import _is_retired_card

        keys = [cfg["key"] for cfg in OFFICIAL_API_CHANGELOGS]
        self.assertNotIn("perplexity-api-changelog", keys)
        self.assertTrue(_is_retired_card({"id": "cli-insights-perplexity-api-changelog-init-December_2026-5860afbf"}))
        self.assertTrue(_is_retired_card({"id": "other", "insights_tool_slug": "perplexity-api-changelog"}))


if __name__ == "__main__":
    unittest.main()
