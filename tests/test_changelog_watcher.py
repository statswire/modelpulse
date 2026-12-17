import unittest
from unittest import mock

from tracker.card_renderer import render_alert_card_png
from tracker.changelog_watcher import (
    OFFICIAL_API_CHANGELOGS,
    OfficialChangelogScanner,
    classify_changelog_entry,
    parse_aistudio_changelog,
    parse_anthropic_changelog,
    parse_openai_changelog,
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


if __name__ == "__main__":
    unittest.main()
