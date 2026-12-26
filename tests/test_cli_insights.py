"""Unit tests for Multi-CLI Insights extraction, story aggregation, Discord embeds, and PNG card rendering."""

from __future__ import annotations

from datetime import datetime, timezone
import io
import pathlib
import tempfile
import unittest
from unittest.mock import patch

from PIL import Image

from tracker.card_renderer import render_alert_card_png
from tracker.cli_insights import (
    build_cli_insights_card,
    extract_agy_embedded_changelog,
    extract_markdown_changelog_sections,
    summarize_cli_insights,
)
from tracker import novelty
from tracker.feeds import _story_headline, _story_summary_text
from tracker.notifiers import build_story_embed
from tracker.novelty import ReleasedCatalog
from tracker.pricing import PricingCatalog
from tracker.scanners import (
    AntigravityAcpScanner,
    AntigravityDesktopScanner,
    CliInsightsScanner,
    NpmCliAndSdkScanner,
    extract_antigravity_upcoming_features,
    extract_claude_code_upcoming_features,
)
from tracker.stories import build_stories


SAMPLE_CHANGELOG = """
## 1.5.20

- Added `agy conversations compact` to shrink idle saved conversations by deduplicating repeated turn metadata while keeping the original files as backups.
- Improved custom models (`customModels` entries and model URLs such as `gemini-api://...`) to accept `xhigh` and `max` reasoning efforts via `--effort` and `thinkingLevel`.
- Fixed a typo in a rarely seen help string on legacy terminals.

## 1.5.19

- Added `agy conversations list` to show saved conversations and their disk usage.
"""


class CliInsightsTests(unittest.TestCase):
    def test_extract_markdown_and_embedded_binary_changelog(self) -> None:
        sections = extract_markdown_changelog_sections(SAMPLE_CHANGELOG)
        self.assertIn("1.5.20", sections)
        self.assertIn("1.5.19", sections)
        self.assertEqual(len(sections["1.5.20"]), 3)

        fake_bin = b"\x00\x01ELF_HEADER" + SAMPLE_CHANGELOG.encode("ascii") + b"\x00\x00BINARY_TAIL"
        bin_sections = extract_agy_embedded_changelog(fake_bin)
        self.assertIn("1.5.20", bin_sections)
        self.assertTrue(any("agy conversations compact" in b for b in bin_sections["1.5.20"]))

    def test_summarize_filters_bugfix_noise_and_classifies_topics(self) -> None:
        sections = extract_markdown_changelog_sections(SAMPLE_CHANGELOG)
        insights = summarize_cli_insights(
            tool_name="Antigravity CLI",
            old_ver="1.5.20",
            new_ver="1.5.21",
            raw_bullets=sections["1.5.20"],
            max_items=3,
            use_llm=False,
        )
        self.assertEqual(len(insights), 2)
        joined = " ".join(i["text"] for i in insights)
        self.assertIn("agy conversations compact", joined)
        self.assertIn("gemini-api://", joined)
        self.assertNotIn("typo", joined)

    def test_end_to_end_story_embed_feed_and_png_card(self) -> None:
        card = build_cli_insights_card(
            tool_slug="antigravity-cli",
            tool_name="Antigravity CLI",
            provider_slug="google",
            provider_name="Google",
            accent_color="#4285F4",
            old_version="1.5.24",
            new_version="1.5.25",
            insights=[
                {
                    "topic": "Conversation Maintenance",
                    "text": "The new `agy conversations compact` command **deduplicates turn metadata to shrink idle storage** while preserving original files as backups.",
                },
                {
                    "topic": "Extended Reasoning Control",
                    "text": "Custom models and `gemini-api://` endpoints now support `xhigh` and `max` `--effort` settings to **allocate maximum thinking budgets**.",
                },
            ],
            evidence="cli_linux_x64.tar.gz (agy binary + embedded changelog)",
            source_text="official public Antigravity CLI releases.",
            links=[{"label": "CLI release feed", "url": "https://antigravity.google/docs/changelog.md"}],
            detected_at="2026-12-07T09:00:00+00:00",
            icon_slug="antigravity",
        )
        stories = build_stories(
            [card],
            catalog=ReleasedCatalog({}, set()),
            now=datetime(2026, 12, 7, 10, 0, tzinfo=timezone.utc),
            pricing_catalog=PricingCatalog({}),
        )
        self.assertEqual(len(stories), 1)
        story = stories[0]
        self.assertTrue(story.get("is_cli_insights"))
        self.assertEqual(story.get("title"), "New Antigravity CLI Insights")
        self.assertEqual(story.get("insights_icon_slug"), "antigravity")
        self.assertEqual(story.get("build_transition"), "1.5.24 -> 1.5.25")

        self.assertEqual(_story_headline(story), "New Antigravity CLI Insights")
        summary = _story_summary_text(story)
        self.assertIn("1.5.24 -> 1.5.25", summary)
        self.assertIn("Conversation Maintenance", summary)

        embed = build_story_embed(story, github_user="statswire")
        self.assertEqual(embed["title"], "New Antigravity CLI Insights")
        self.assertIn("1.5.24 -> 1.5.25", embed["description"])
        self.assertIn("antigravity.png", embed["thumbnail"]["url"])
        self.assertIn("statswire.github.io/modelpulse", embed["description"])

        png = render_alert_card_png(story)
        self.assertIsNotNone(png)
        assert png is not None
        im = Image.open(io.BytesIO(png))
        self.assertEqual(im.width, 1200)
        self.assertGreaterEqual(im.height, 630)

    def test_acp_scanner_accepts_canonical_registry_version_jump(self) -> None:
        scanner = AntigravityAcpScanner()
        cands = scanner._candidate_versions(["1.4.1", "1.4.4"], registry_vers=["1.5.2"])
        self.assertIn("1.5.2", cands)
        self.assertIn("1.5.3", cands)

    def test_extract_antigravity_upcoming_features_and_zero_model_diff_dedup(self) -> None:
        old_rodata = (
            b"/exa.language_server_pb.LanguageServerService/Login\x00"
            b"/google.gca.aicode.v1main.JetskiRemoteAgentProxyService/FetchQuotaStatus\x00"
            b"gemini-3-pro\x00"
        )
        new_rodata = (
            old_rodata
            + b"/google.gca.aicode.v1main.JetskiRemoteAgentProxyService/GenerateAgentAvatars\x00"
            + b"/google.gca.aicode.v1main.JetskiRemoteAgentProxyService/CreateUserPlugin\x00"
            + b"/exa.language_server_pb.LanguageServerService/JjSyncBuildState\x00"
            + b"/google.gca.aicode.v1main.JetskiRemoteAgentProxyService/DeleteRemoteControlCacheidx\x00"
            + b"DeleteRemoteControlCache\x00"
            + b"AGY_CLI_SWARM_BEE\x00G1_ULTRA_LITE_TIER\x00"
        )
        feats = extract_antigravity_upcoming_features(new_rodata)
        self.assertIn("GenerateAgentAvatars", feats["rpcs"])
        self.assertIn("CreateUserPlugin", feats["rpcs"])
        self.assertIn("JjSyncBuildState", feats["rpcs"])
        self.assertIn("DeleteRemoteControlCache", feats["rpcs"])
        self.assertNotIn("Login", feats["rpcs"])
        self.assertNotIn("FetchQuotaStatus", feats["rpcs"])
        self.assertIn("AGY_CLI_SWARM_BEE", feats["flags"])
        self.assertIn("G1_ULTRA_LITE_TIER", feats["flags"])

        # End-to-end diff_two_builds with 0 new model IDs still emits a rich Insights card once
        scanner = AntigravityDesktopScanner()
        old_b = {"version": "2.38.0", "channel": "stable", "binary_url": "https://example/old", "feed_url": "https://example/feed"}
        new_b1 = {"version": "1.0.20261207 (Insiders)", "channel": "insiders", "binary_url": "https://example/new1", "feed_url": "https://example/feed"}
        new_b2 = {"version": "1.0.20261208 (Insiders)", "channel": "insiders", "binary_url": "https://example/new2", "feed_url": "https://example/feed"}

        with tempfile.TemporaryDirectory() as tmp:
            bl_file = pathlib.Path(tmp) / "baselines.json"
            with patch("tracker.scanners.BASELINES_FILE", bl_file), \
                 patch.object(scanner, "get_build_timestamp", return_value="2026-12-07T09:00:00+00:00"), \
                 patch.object(scanner, "get_rodata_for_build", side_effect=lambda b: old_rodata if b["channel"] == "stable" else new_rodata), \
                 patch.object(scanner, "get_full_rodata_for_build", side_effect=lambda b: old_rodata if b["channel"] == "stable" else new_rodata):
                cards1 = scanner.diff_two_builds(old_b, new_b1, include_feature_rpcs=True, include_feature_insights=True)
                ins_cards1 = [c for c in cards1 if c.get("cli_insights")]
                self.assertEqual(len(ins_cards1), 1)
                self.assertEqual(ins_cards1[0]["title"], "New Antigravity Insiders Insights")
                self.assertEqual(ins_cards1[0]["scanner"], "antigravity")
                self.assertGreaterEqual(len(ins_cards1[0]["cli_insights"]), 3)

                # Next daily Insiders build with same features reuses prior card ID (no duplicate spam!)
                cards2 = scanner.diff_two_builds(old_b, new_b2, include_feature_rpcs=True, include_feature_insights=True)
                ins_cards2 = [c for c in cards2 if c.get("cli_insights")]
                self.assertEqual(len(ins_cards2), 1)
                self.assertEqual(ins_cards2[0]["id"], ins_cards1[0]["id"])

    def test_novelty_apply_never_strips_claude_code_v2_cli_insights(self) -> None:
        card = build_cli_insights_card(
            tool_slug="claude-code",
            tool_name="Claude Code",
            provider_slug="anthropic",
            provider_name="Anthropic",
            accent_color="#f97316",
            old_version="2.1.336",
            new_version="2.1.337",
            insights=[{"topic": "Hooks, Plugins & MCP", "text": "Added `/plugin install <git address>`."}],
            evidence="anthropics/claude-code CHANGELOG.md",
            source_text="official Anthropic Claude Code changelog.",
            links=[{"label": "CHANGELOG", "url": "https://github.com/anthropics/claude-code/blob/main/CHANGELOG.md"}],
            detected_at="2026-12-07T09:48:00+00:00",
            icon_slug="anthropic",
        )
        # Catalog containing Claude 4.7 (would otherwise flag "claude-code@2.1.337" as claude 2 superseded!)
        cat = ReleasedCatalog({"claude-4-7-opus": "2026-11-01"}, {"claude-4-7-opus"})
        kept = novelty.apply([card], catalog=cat)
        self.assertEqual(len(kept), 1)
        self.assertEqual(kept[0]["id"], card["id"])

    def test_codex_alpha_and_features_disabled_and_retired(self) -> None:
        from tracker.engine import _is_retired_card
        from tracker.extractor import clean_go_model_id

        scanner = CliInsightsScanner()
        with tempfile.TemporaryDirectory() as tmp:
            bl_file = pathlib.Path(tmp) / "baselines.json"
            with (
                patch("tracker.scanners.BASELINES_FILE", bl_file),
                patch.object(scanner, "_fetch_claude_code_latest", return_value=None),
                patch.object(scanner, "_fetch_github_releases_latest", return_value=None),
                patch.object(scanner, "_fetch_codex_alpha_upcoming") as mock_alpha,
                patch.object(scanner, "_scan_codex_feature_flags") as mock_feats,
                patch.object(scanner, "_scan_cursor_changelog_insights", return_value=(None, False)),
            ):
                cards = scanner.scan()

        self.assertEqual(cards, [])
        mock_alpha.assert_not_called()
        mock_feats.assert_not_called()

        # Existing codex-alpha, codex-features, claude-code-binary, and gemini-credentials.json cards must be retired
        self.assertTrue(_is_retired_card({"id": "cli-insights-codex-alpha-0.179.0-alpha.4-0.179.0-alpha.5"}))
        self.assertTrue(_is_retired_card({"id": "cli-insights-claude-code-binary-2.1.351-2.1.352"}))
        self.assertTrue(_is_retired_card({"id": "any", "scanner": "claude-code-binary-insights"}))
        self.assertTrue(_is_retired_card({"id": "any", "insights_tool_slug": "claude-code-binary"}))
        self.assertTrue(_is_retired_card({"id": "cli-insights-codex-features-2026.12.15-2026.12.16", "scanner": "codex-features-insights"}))
        self.assertTrue(_is_retired_card({"id": "ag-ide-1", "models": [{"id": "gemini-credentials.jsonunsupported"}]}))
        self.assertTrue(_is_retired_card({"id": "ag-cli-1", "models": [{"id": "gemini-4f"}]}))
        self.assertTrue(_is_retired_card({"id": "ag-cli-2", "models": [{"id": "gemini-dirlocations"}]}))
        self.assertTrue(_is_retired_card({"id": "engine-pr-sgl-project_sglang-58942", "models": [{"id": "Gemma4Renoise"}]}))
        self.assertFalse(_is_retired_card({"id": "cli-insights-codex-0.178.0-0.179.0", "insights_tool_slug": "codex"}))

        # Extractor must block Go .rodata filename/credentials & x86_64 NOP-byte artifacts while keeping real models
        self.assertEqual(clean_go_model_id("gemini-credentials.jsonunsupported", allow_unknown_tail=True), "")
        self.assertEqual(clean_go_model_id("gemini-config.yaml", allow_unknown_tail=True), "")
        self.assertEqual(clean_go_model_id("gemini-4f", allow_unknown_tail=True), "")
        self.assertEqual(clean_go_model_id("gemini-dirlocations", allow_unknown_tail=True), "")
        self.assertEqual(clean_go_model_id("gemini-4-neon", allow_unknown_tail=True), "gemini-4-neon")
        self.assertEqual(clean_go_model_id("gemini-3.8-flash", allow_unknown_tail=True), "gemini-3.8-flash")

    def test_extract_claude_code_upcoming_features_filters_noise(self) -> None:
        sample_bin = (
            b"ELF_HEADER_STUFF"
            b'const b1="subagent-review-2026-11-17";const b2="web-search-results-only-2026-11-15";'
            b'const c1={type:"local-jsx",name:"advisor",description:"Ask advisor"};'
            b'const c2={type:"prompt",name:"autofix-pr"};'
            b'process.env.CLAUDE_CODE_ENABLE_DESIGN_SYNC;'
            b'process.env.CLAUDE_CODE_EXPERIMENTAL_AGENT_TEAMS;'
            b'process.env.CLAUDE_CODE_ENABLE_INTERNAL_DEBUG;'
            b'b("tengu_skills_dashboard_enabled",!1);'
            b'b("tengu_kairos_push_notifications",!0);'
            b'b("tengu_wobbly_sundae",!1);'
            b'b("tengu_bridge_selfheal_heartbeats",!1);'
            b'l("tengu_skills_dashboard_shown",{});'
            b'b("tengu_mcp_auto_background_killswitch",!1);'
        )
        feats = extract_claude_code_upcoming_features(sample_bin)
        self.assertEqual(
            feats["beta_headers"],
            ["subagent-review-2026-11-17", "web-search-results-only-2026-11-15"],
        )
        self.assertEqual(feats["slash_commands"], ["/advisor", "/autofix-pr"])
        self.assertIn("CLAUDE_CODE_ENABLE_DESIGN_SYNC", feats["feature_flags"])
        self.assertIn("CLAUDE_CODE_EXPERIMENTAL_AGENT_TEAMS", feats["feature_flags"])
        self.assertNotIn("CLAUDE_CODE_ENABLE_INTERNAL_DEBUG", feats["feature_flags"])
        self.assertIn("tengu_skills_dashboard_enabled", feats["feature_flags"])
        self.assertIn("tengu_kairos_push_notifications", feats["feature_flags"])
        # Noise must be excluded
        self.assertNotIn("tengu_wobbly_sundae", feats["feature_flags"])
        self.assertNotIn("tengu_bridge_selfheal_heartbeats", feats["feature_flags"])
        self.assertNotIn("tengu_skills_dashboard_shown", feats["feature_flags"])
        self.assertNotIn("tengu_mcp_auto_background_killswitch", feats["feature_flags"])

    def test_claude_code_binary_insights_seed_diff_and_never_forget(self) -> None:
        scanner = NpmCliAndSdkScanner()
        cfg = next(c for c in NpmCliAndSdkScanner.PACKAGES if c.get("mode") == "claude_binary")
        feat_state: dict = {}

        v1_feats = {
            "beta_headers": ["subagent-review-2026-11-17"],
            "slash_commands": ["/advisor"],
            "feature_flags": ["CLAUDE_CODE_ENABLE_AUTO_MODE"],
        }
        v2_feats = {
            "beta_headers": ["subagent-review-2026-11-17", "computer-use-2026-12-20"],
            "slash_commands": ["/advisor", "/memory-sync"],
            "feature_flags": ["CLAUDE_CODE_ENABLE_AUTO_MODE", "CLAUDE_CODE_ENABLE_COMPUTER_USE"],
        }
        # v3 removes a token and re-keeps existing ones — zero brand-new tokens
        v3_feats = {
            "beta_headers": ["computer-use-2026-12-20"],
            "slash_commands": ["/advisor", "/memory-sync"],
            "feature_flags": ["CLAUDE_CODE_ENABLE_AUTO_MODE"],
        }

        versions_dict = {
            "2.1.346": {"dist": {"tarball": "https://registry.npmjs.org/cc-2.1.346.tgz"}},
            "2.1.347": {"dist": {"tarball": "https://registry.npmjs.org/cc-2.1.347.tgz"}},
            "2.1.348": {"dist": {"tarball": "https://registry.npmjs.org/cc-2.1.348.tgz"}},
        }
        times = {
            "2.1.346": "2026-12-11T18:48:00Z",
            "2.1.347": "2026-12-14T12:00:00Z",
            "2.1.348": "2026-12-15T12:00:00Z",
        }

        with (
            patch.object(scanner, "_get_claude_binary_features", side_effect=[v1_feats, v2_feats, v3_feats]) as mock_get,
            patch("tracker.cli_insights._llm_polish_insights", return_value=None),
        ):
            # 1. Initial seed: records baseline, emits ZERO alert cards
            c_seed = scanner._scan_claude_code_binary_insights(cfg, versions_dict, ["2.1.346"], times, feat_state)
            self.assertEqual(c_seed, [])
            self.assertEqual(feat_state["latest_version"], "2.1.346")
            self.assertIn("subagent-review-2026-11-17", feat_state["seen_tokens"])

            # 2. Same version repeat: zero network calls, zero cards
            c_repeat = scanner._scan_claude_code_binary_insights(cfg, versions_dict, ["2.1.346"], times, feat_state)
            self.assertEqual(c_repeat, [])
            self.assertEqual(mock_get.call_count, 1)

            # 3. New release 2.1.347 with genuinely new beta header, slash command, and feature flag
            c_new = scanner._scan_claude_code_binary_insights(cfg, versions_dict, ["2.1.346", "2.1.347"], times, feat_state)
            self.assertEqual(len(c_new), 1)
            card = c_new[0]
            self.assertEqual(card["insights_tool_slug"], "claude-code-binary")
            self.assertEqual(card["scanner"], "claude-code-binary-insights")
            self.assertEqual(card["build_transition"], "2.1.346 -> 2.1.347")
            combined_txt = " ".join(it["text"] for it in card["cli_insights"])
            self.assertIn("computer-use-2026-12-20", combined_txt)
            self.assertIn("/memory-sync", combined_txt)
            self.assertIn("CLAUDE_CODE_ENABLE_COMPUTER_USE", combined_txt)
            self.assertNotIn("subagent-review-2026-11-17", combined_txt)

            # Verify Discord Retina PNG card renders cleanly
            png = render_alert_card_png(card)
            self.assertIsNotNone(png)
            img = Image.open(io.BytesIO(png))
            self.assertEqual(img.width, 1200)

            # 4. Subsequent build 2.1.348 with no brand-new tokens re-emits previous card (no duplicate alert)
            c_no_new = scanner._scan_claude_code_binary_insights(cfg, versions_dict, ["2.1.347", "2.1.348"], times, feat_state)
            self.assertEqual(len(c_no_new), 1)
            self.assertEqual(c_no_new[0]["id"], card["id"])

    def test_native_agent_memory_topic_classification(self) -> None:
        insights = summarize_cli_insights(
            tool_name="Antigravity Hub",
            old_ver="2.39.0",
            new_ver="2.40.0",
            raw_bullets=[],
            binary_deltas={"feature_rpcs": ["DeleteNativeMemory", "GetNativeMemory", "PutNativeMemory"]},
            max_items=4,
            use_llm=False,
        )
        self.assertEqual(len(insights), 1)
        self.assertEqual(insights[0]["topic"], "Native Agent Memory")

    def test_livekit_commit_card_is_dashboard_only_with_livekit_icon_and_clean_prose(self) -> None:
        import json
        from tracker.github_watch import COMMIT_WATCH_TARGETS, DIR_WATCH_TARGETS, GitHubWatchScanner

        lk_dir = next(t for t in DIR_WATCH_TARGETS if t["key"] == "livekit_plugins")
        lk_commit = next(t for t in COMMIT_WATCH_TARGETS if t["key"] == "livekit_realtime_commits")
        self.assertEqual(lk_dir.get("icon_slug"), "livekit")
        self.assertFalse(bool(lk_dir.get("skip_discord")))
        self.assertEqual(lk_commit.get("icon_slug"), "livekit")
        self.assertTrue(bool(lk_commit.get("skip_discord")))

        scanner = GitHubWatchScanner()
        state = {"livekit_realtime_commits": {"seen_shas": ["03f2f4a945"], "latest_version": "03f2f4a"}}
        fake_commits = [
            {
                "sha": "8f235172d6bfc296f5c81406113e96bf067d5760",
                "html_url": "https://github.com/livekit/agents/commit/8f23517",
                "commit": {
                    "message": "feat(google): support manual endpointing in Gemini STT (#9138)",
                    "committer": {"date": "2026-12-15T12:51:43Z"},
                },
            }
        ]
        body = json.dumps(fake_commits).encode("utf-8")
        with patch("tracker.github_watch._http_get", return_value=(200, body, "etag-2")):
            card, changed = scanner._scan_commit_target(lk_commit, state)
        self.assertTrue(changed)
        self.assertIsNotNone(card)
        assert card is not None
        self.assertTrue(card.get("skip_discord"))
        self.assertEqual(card.get("insights_icon_slug"), "livekit")
        txt = card["cli_insights"][0]["text"]
        self.assertNotIn("`feat(google):", txt)
        self.assertIn("feat(google): support manual endpointing in Gemini STT (#9138) (`8f23517`).", txt)

        # Render both new livekit card and legacy opensource-icon gh-livekit card cleanly
        png = render_alert_card_png(card)
        self.assertIsNotNone(png)
        img = Image.open(io.BytesIO(png))
        self.assertEqual(img.width, 1200)

        legacy = dict(card, insights_icon_slug="opensource", cli_insights=[{
            "topic": "Realtime Voice & Avatar Integration",
            "text": "Merged Realtime Integration Commit: `feat(google): support manual endpointing in Gemini STT (#9138) with an unusually long code span` (`8f23517`).",
        }])
        png2 = render_alert_card_png(legacy)
        self.assertIsNotNone(png2)
        self.assertEqual(Image.open(io.BytesIO(png2)).width, 1200)

    def test_grok_cli_rodata_glued_tokens_filtered(self) -> None:
        from tracker.scanners import (
            _filter_fresh_grok_tokens,
            extract_grok_cli_upcoming_features,
        )

        # Simulate Rust .rodata packed non-NUL strings from Grok CLI 1.0.114
        raw = (
            b"\x00GROK_APPEARANCE\x00"
            b"GROK_APPEARANCELC_GROK_APPEARANCE\x00"
            b"GROK_SKILLS_BASE_URLGROK_CODE_BACKEND_URLF\x00"
            b"GROK_AUTH_PROVIDER_COMMAND\x00"
            b"GROK_AUTH_PROVIDER_COMMANDV\x00"
            b"GROK_CURSOR_WORKER_API_BASE\x00"
            b"GROK_CURSOR_WORKER_API_BASEF\x00"
            b"GROK_AGEH3\x00GROK_SESI3E\x00GROK_AUTH_PROVIDER_\x00"
            b"GROK_COMPUTER_USE\x00"
            b" --computer-use "
        )
        feats = extract_grok_cli_upcoming_features(raw)["feature_flags"]
        self.assertIn("GROK_APPEARANCE", feats)
        self.assertIn("GROK_AUTH_PROVIDER_COMMAND", feats)
        self.assertIn("GROK_COMPUTER_USE", feats)
        self.assertIn("--computer-use", feats)
        self.assertNotIn("GROK_APPEARANCELC_GROK_APPEARANCE", feats)
        self.assertNotIn("GROK_SKILLS_BASE_URLGROK_CODE_BACKEND_URLF", feats)
        self.assertNotIn("GROK_AUTH_PROVIDER_COMMANDV", feats)
        self.assertNotIn("GROK_CURSOR_WORKER_API_BASEF", feats)
        self.assertNotIn("GROK_AGEH3", feats)
        self.assertNotIn("GROK_SESI3E", feats)
        self.assertNotIn("GROK_AUTH_PROVIDER_", feats)

        # Cross-version diff must suppress Rust .rodata tail shifts while keeping genuinely new flags
        prev_seen = {
            "GROK_APPEARANCE",
            "GROK_AUTH_PROVIDER_COMMANDI",
            "GROK_CURSOR_WORKER_API_BASE",
            "GROK_WORKFLOW_MAX_CONCURRENT_AGENTSR",
            "GROK_DOCK_V1",
        }
        curr_flags = {
            "GROK_APPEARANCE",
            "GROK_AUTH_PROVIDER_COMMANDV",
            "GROK_CURSOR_WORKER_API_BASEF",
            "GROK_WORKFLOW_MAX_CONCURRENT_AGENTS",
            "GROK_DOCK_V2",
            "GROK_COMPUTER_USE",
            "--computer-use",
        }
        fresh = _filter_fresh_grok_tokens(curr_flags, prev_seen)
        self.assertEqual(fresh, ["--computer-use", "GROK_COMPUTER_USE", "GROK_DOCK_V2"])

    def test_merged_pulled_live_api_story_renders_pulled_headline(self) -> None:
        from tracker.card_renderer import resolve_card_headline
        from tracker.stories import build_stories

        # Reproduces story-lyria-realtime: older LiteLLM card + newer live-api-diff pull card
        cards = [
            {
                "id": "litellm-lyria-realtime",
                "scanner": "litellm-intelligence",
                "provider_slug": "google",
                "provider_name": "Google",
                "title": "lyria-realtime-exp",
                "models": [{"id": "lyria-realtime-exp", "name": "Lyria Realtime Exp"}],
                "detected_at": "2026-12-08T18:33:05+00:00",
                "links": [{"label": "LiteLLM", "url": "https://example.com/litellm"}],
            },
            {
                "id": "live-api-pull-gemini-1234",
                "scanner": "live-api-diff",
                "provider_slug": "google",
                "provider_name": "Google",
                "title": "Pulled GOOGLE Staging Model: lyria-realtime-exp",
                "models": [{"id": "lyria-realtime-exp", "name": "Lyria Realtime Exp"}],
                "detected_at": "2026-12-15T17:00:17+00:00",
                "account_visible": True,
                "pulled_from_api": True,
                "is_removal": True,
                "card_notes": ["Account-visible listing."],
                "links": [{"label": "Gemini Models Docs", "url": "https://ai.google.dev/gemini-api/docs/models"}],
            },
        ]
        stories = build_stories(cards, now=datetime(2026, 12, 16, 0, 0, tzinfo=timezone.utc))
        self.assertEqual(len(stories), 1)
        st = stories[0]
        self.assertTrue(st.get("is_removal"))
        self.assertTrue(st.get("pulled_from_api"))
        self.assertFalse(bool(st.get("account_visible")))
        self.assertEqual(resolve_card_headline(st), "Pulled Google Model")
        # Also verify fallback when only is_removal=True is set on an older serialized story
        legacy_story = dict(st)
        legacy_story.pop("pulled_from_api", None)
        self.assertEqual(resolve_card_headline(legacy_story), "Pulled Google Model")

    def test_azure_foundry_retired_and_codex_filters_mcp_autocomplete_noise(self) -> None:
        import json
        from tracker.engine import _is_retired_card
        from tracker.github_watch import COMMIT_WATCH_TARGETS
        from tracker.cli_insights import summarize_cli_insights
        from tracker.scanners import CliInsightsScanner

        # Azure AI Foundry commit watch removed & all Azure Foundry cards retired
        self.assertFalse(any(t["key"] == "azure_foundry_commits" for t in COMMIT_WATCH_TARGETS))
        self.assertTrue(_is_retired_card({"id": "cloud-catalog-azure-d761ffd2"}))
        self.assertTrue(_is_retired_card({"id": "docs-diff-azure-foundry-direct-1234"}))
        self.assertTrue(_is_retired_card({"id": "cli-insights-gh-azure-foundry-1-2", "insights_tool_slug": "gh-azure-foundry"}))

        # Trivial MCP autocomplete line must be dropped by summarize_cli_insights
        self.assertEqual(
            summarize_cli_insights(
                tool_name="OpenAI Codex CLI",
                old_ver="0.178.0",
                new_ver="0.179.0",
                raw_bullets=["Autocomplete MCP server names when using `/mcp login`."],
                max_items=3,
                use_llm=False,
            ),
            [],
        )

        # Codex CLI Insights scanner drops routine MCP-only release notes and keeps major model/reasoning releases
        scanner = CliInsightsScanner()
        with tempfile.TemporaryDirectory() as tmp:
            bl_file = pathlib.Path(tmp) / "baselines.json"
            bl_file.write_text(json.dumps({"cli_insights_baselines": {"codex": {"version": "0.178.0"}}}), encoding="utf-8")
            with patch("tracker.scanners.BASELINES_FILE", bl_file), \
                 patch.object(scanner, "_fetch_claude_code_latest", return_value=None), \
                 patch.object(
                     scanner,
                     "_fetch_github_releases_latest",
                     side_effect=lambda repo: (
                         ("0.178.0", "0.179.0", ["Added streaming HTTP transport for MCP servers."], "2026-12-18T12:00:00Z", "https://github.com/openai/codex/releases/tag/v0.179.0")
                         if repo == "openai/codex" else None
                     ),
                 ), \
                 patch.object(scanner, "_scan_cursor_changelog_insights", return_value=(None, False)):
                cards_mcp_only = scanner.scan()
            self.assertEqual(cards_mcp_only, [])

            with patch("tracker.scanners.BASELINES_FILE", bl_file), \
                 patch.object(scanner, "_fetch_claude_code_latest", return_value=None), \
                 patch.object(
                     scanner,
                     "_fetch_github_releases_latest",
                     side_effect=lambda repo: (
                         ("0.179.0", "0.180.0", ["Added `gpt-6.3` model support with `xhigh` reasoning effort."], "2026-12-18T13:00:00Z", "https://github.com/openai/codex/releases/tag/v0.180.0")
                         if repo == "openai/codex" else None
                     ),
                 ), \
                 patch.object(scanner, "_scan_cursor_changelog_insights", return_value=(None, False)):
                cards_major = scanner.scan()
            self.assertEqual(len(cards_major), 1)
            self.assertEqual(cards_major[0]["insights_tool_slug"], "codex")

    def test_antigravity_desktop_scanner_memoizes_parsed_rodata_slices(self) -> None:
        scanner = AntigravityDesktopScanner()
        rodata = b"gemini-4-helium-medium\x00/google.internal.cloud.code.v1internal.PredictionService/TestNewRpc\x00"
        build = {"version": "2.42.0", "channel": "stable", "binary_url": "https://example/bin"}
        with tempfile.TemporaryDirectory() as tmp:
            with (
                patch("tracker.scanners.CACHE_DIR", pathlib.Path(tmp)),
                patch.object(scanner, "get_rodata_for_build", return_value=rodata),
            ):
                m1 = scanner.get_models_for_build(build)
                r1 = scanner.get_feature_rpcs_for_build(build)
                with (
                    patch("tracker.scanners.extract_models_from_bytes", side_effect=AssertionError("cache miss")),
                    patch("tracker.scanners.extract_antigravity_feature_rpcs", side_effect=AssertionError("cache miss")),
                ):
                    m2 = scanner.get_models_for_build(build)
                    r2 = scanner.get_feature_rpcs_for_build(build)
                self.assertEqual(m1, m2)
                self.assertEqual(r1, r2)

    def test_github_watch_rejects_legacy_nomic_bert_and_indexer_helpers_and_retires_card(self) -> None:
        import json
        from tracker.engine import RETIRED_CARD_IDS, _is_retired_card
        from tracker.github_watch import DIR_WATCH_TARGETS, GitHubWatchScanner, filter_dir_entries

        sglang_cfg = next(t for t in DIR_WATCH_TARGETS if t["key"] == "sglang_models")
        filtered = filter_dir_entries(
            [
                {"name": "nomic_bert.py", "type": "file"},
                {"name": "modernbert.py", "type": "file"},
                {"name": "mistral_large_5_indexer.py", "type": "file"},
                {"name": "llama3_8b.py", "type": "file"},
                {"name": "gemma5.py", "type": "file"},
            ],
            sglang_cfg,
        )
        self.assertEqual(filtered, ["gemma5"])

        # Cached 304 latest_card carrying only noisy/legacy stems is cleared instead of re-emitted
        scanner = GitHubWatchScanner()
        stale_card = {
            "id": "cli-insights-gh-sglang-2026.12.24-2026.12.25",
            "scanner": "github-watch",
            "cli_insights": [{"topic": "New Inference Architecture", "text": "nomic_bert"}],
            "identifiers_added": ["nomic_bert"],
        }
        state = {"sglang_models": {"etag": '"e1"', "seen": ["gemma4"], "latest_card": stale_card}}
        with patch("tracker.github_watch._http_get", return_value=(304, b"", '"e1"')):
            c_304, ch = scanner._scan_dir_target(sglang_cfg, state)
        self.assertIsNone(c_304)
        self.assertFalse(ch)
        self.assertIn("cli-insights-gh-sglang-2026.12.24-2026.12.25", RETIRED_CARD_IDS)
        self.assertTrue(_is_retired_card(stale_card))
        self.assertTrue(
            _is_retired_card(
                {
                    "id": "cli-insights-gh-sglang-future-noise",
                    "scanner": "github-watch",
                    "identifiers_added": ["nomic_bert", "foo_indexer"],
                }
            )
        )

    def test_lmarena_scanner_suppresses_released_display_variants_and_splits_families(self) -> None:
        from tracker.novelty import ReleasedCatalog
        from tracker.scanners import LmArenaScanner

        scanner = LmArenaScanner()
        fake_baselines = {
            "arena_leaderboard_models_v2": ["Existing-Model-1"],
            "arena_leaderboard_seeded_configs": [cfg for cfg, _ in LmArenaScanner.HF_ARENA_CONFIGS],
            "litellm_keys": ["anthropic/claude-opus-5-6", "claude-sonnet-5-6"],
            "models_dev": [],
            "openrouter_models_v2": {},
        }
        fake_rows = {
            "rows": [
                {"row": {"model_name": "Existing-Model-1", "category": "overall"}},
                {"row": {"model_name": "Claude Opus 5.6 (Medium)", "category": "overall"}},
                {"row": {"model_name": "Claude Sonnet 5.6 (Max)", "category": "overall"}},
                {"row": {"model_name": "Claude Mythos 6.0 (High)", "category": "overall"}},
                {"row": {"model_name": "Dreamina Seedance 3.0 (720p)", "category": "overall"}},
            ]
        }

        def fake_get_json(url: str, timeout: int = 15):
            if "api/datasets/" in url:
                return {"lastModified": "2026-12-25T04:03:00.000Z"}
            if "config=text&" in url and "offset=0" in url:
                return fake_rows
            return {"rows": []}

        with tempfile.TemporaryDirectory() as tmp:
            cat_cache = pathlib.Path(tmp) / "released_catalog.json"
            cat_cache.write_text('{"release": {"claude-opus-5-6": "2026-12-21"}}', encoding="utf-8")
            with (
                patch("tracker.scanners._load_baselines", return_value=fake_baselines),
                patch("tracker.scanners._save_baselines"),
                patch.object(scanner, "_scan_live_initial_models", return_value=([], False)),
                patch("tracker.scanners._http_get_json", side_effect=fake_get_json),
                patch("tracker.novelty.CATALOG_CACHE", cat_cache),
            ):
                cards = scanner.scan()

        # Released Opus/Sonnet 5.6 variants suppressed; 2 genuinely new unrelated models split into 2 cards
        self.assertEqual(len(cards), 2)
        all_emitted = [m["id"] for c in cards for m in c["models"]]
        self.assertNotIn("Claude Opus 5.6 (Medium)", all_emitted)
        self.assertNotIn("Claude Sonnet 5.6 (Max)", all_emitted)
        self.assertIn("Claude Mythos 6.0 (High)", all_emitted)
        self.assertIn("Dreamina Seedance 3.0 (720p)", all_emitted)
        for c in cards:
            self.assertEqual(len(c["models"]), 1)

    def test_release_story_not_hijacked_by_post_release_lmarena_listing(self) -> None:
        from datetime import datetime, timezone
        from tracker.card_renderer import resolve_card_headline
        from tracker.engine import RETIRED_CARD_IDS, _is_retired_card
        from tracker.novelty import ReleasedCatalog
        from tracker.stories import build_stories

        for bad_id in ("lmarena-lb-diff-3df932a4", "lmarena-lb-diff-2c4f0b5b", "lmarena-lb-diff-5b88f528"):
            self.assertIn(bad_id, RETIRED_CARD_IDS)
            self.assertTrue(_is_retired_card({"id": bad_id, "scanner": "lmarena"}))

        catalog = ReleasedCatalog({"claude-opus-5-6": "2026-12-21"})
        live_api_card = {
            "id": "live-api-anthropic-opus56",
            "scanner": "live-api-diff",
            "header": "LIVE API · ANTHROPIC",
            "title": "Claude Opus 5.6",
            "provider_name": "Anthropic",
            "provider_slug": "anthropic",
            "accent_color": "#f97316",
            "models": [{"id": "claude-opus-5-6", "name": "Claude Opus 5.6"}],
            "links": [{"label": "Anthropic Docs", "url": "https://docs.anthropic.com"}],
            "detected_at": "2026-12-21T18:00:00Z",
        }
        late_arena_card = {
            "id": "lmarena-lb-diff-future",
            "scanner": "lmarena",
            "header": "ARENA.AI NEW MODEL DIFF · ANTHROPIC",
            "title": "New Model(s) Added to Arena (Claude Opus 5.6 (Medium))",
            "provider_name": "Anthropic",
            "provider_slug": "anthropic",
            "accent_color": "#f97316",
            "models": [{"id": "Claude Opus 5.6 (Medium)", "name": "Claude Opus 5.6 (Medium) (Text)"}],
            "links": [{"label": "LMArena Dataset", "url": "https://huggingface.co/datasets/lmarena-ai/leaderboard-dataset"}],
            "detected_at": "2026-12-25T04:03:00Z",
        }
        stories = build_stories(
            [live_api_card, late_arena_card],
            catalog,
            now=datetime(2026, 12, 25, 7, 0, tzinfo=timezone.utc),
        )
        self.assertEqual(len(stories), 1)
        st = stories[0]
        self.assertEqual(st["kind"], "release")
        self.assertNotEqual(st["active_source"]["scanner"], "lmarena")
        self.assertFalse(st.get("is_benchmark"))
        self.assertNotIn("Listed on LMArena", resolve_card_headline(st))


if __name__ == "__main__":
    unittest.main()
