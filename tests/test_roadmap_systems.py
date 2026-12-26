"""Regression tests for ModelPulse 2.0 roadmap systems:
1. Codex FeatureSpec & Grok CLI binary feature diffs
2. Structured API Schema Capability Diffs (Google, OpenAI, Anthropic)
3. Daily Historical Snapshots & Benchmark/Pricing Outlier Finder
4. Cursor Changelog Insights & Hugging Face Weight Lifecycle States
5. Dark-Mode Bar Chart & Subscription Comparison PNG Renderer
"""

from __future__ import annotations

from datetime import datetime, timezone
import io
import json
import pathlib
import tempfile
import unittest
from unittest.mock import patch

from PIL import Image

import server
from tracker.api_schema_diff import (
    ApiSchemaCapabilityScanner,
    extract_anthropic_sdk_capabilities,
    extract_google_discovery_capabilities,
    extract_openai_openapi_capabilities,
)
from tracker.github_watch import (
    COMMIT_WATCH_TARGETS,
    DIR_WATCH_TARGETS,
    PARTNER_CATALOG_FILES,
    GitHubWatchScanner,
    filter_dir_entries,
    filter_high_signal_commits,
)
from tracker.card_renderer import render_alert_card_png
from tracker.chart_renderer import render_bar_chart_png, render_subscription_comparison_png
from tracker.history import (
    detect_benchmark_outliers,
    detect_pricing_and_context_changes,
    extract_pricing_snapshot,
    run_daily_history_snapshot,
)
from tracker.scanners import (
    CliInsightsScanner,
    HuggingFaceOpenSourceScanner,
    NpmCliAndSdkScanner,
    extract_codex_feature_specs,
    extract_cursor_changelog_entries,
    extract_grok_cli_upcoming_features,
)


class RoadmapSystemsTests(unittest.TestCase):
    def test_codex_feature_specs_parse_seed_and_promotion(self) -> None:
        rust_v1 = """
        FeatureSpec {
            id: Feature::BrowserUse,
            key: "browser_use",
            stage: Stage::UnderDevelopment,
        }
        FeatureSpec {
            id: Feature::Noise,
            key: "internal_killswitch",
            stage: Stage::UnderDevelopment,
        }
        FeatureSpec {
            id: Feature::Old,
            key: "legacy_flag",
            stage: Stage::Removed,
        }
        """
        rust_v2 = """
        FeatureSpec {
            id: Feature::BrowserUse,
            key: "browser_use",
            stage: Stage::Experimental {
                name: "Browser Use",
                description: "Allow Codex agents to control a live browser session",
            },
        }
        FeatureSpec {
            id: Feature::PersistentReasoning,
            key: "persistent_reasoning",
            stage: Stage::UnderDevelopment,
        }
        """
        specs1 = extract_codex_feature_specs(rust_v1)
        self.assertEqual(list(specs1.keys()), ["browser_use"])
        self.assertEqual(specs1["browser_use"]["stage"], "UnderDevelopment")

        scanner = CliInsightsScanner()
        baselines: dict = {}
        with (
            patch("tracker.scanners._http_get_text", side_effect=[rust_v1, rust_v2]),
            patch("tracker.cli_insights._llm_polish_insights", return_value=None),
        ):
            c_seed, ch1 = scanner._scan_codex_feature_flags(baselines)
            self.assertIsNone(c_seed)
            self.assertTrue(ch1)
            c_diff, ch2 = scanner._scan_codex_feature_flags(baselines)
            self.assertIsNotNone(c_diff)
            self.assertTrue(ch2)
            self.assertEqual(c_diff["insights_tool_slug"], "codex-features")
            joined = " ".join(it["text"] for it in c_diff["cli_insights"])
            self.assertIn("persistent_reasoning", joined)
            self.assertIn("browser_use", joined)
            png = render_alert_card_png(c_diff)
            self.assertIsNotNone(png)

    def test_grok_cli_binary_extractor_and_scanner(self) -> None:
        raw = (
            b"GROK_ENABLE_VOICE_AGENT\x00XAI_COMPUTER_USE_MODE\x00"
            b"XAI_API_KEY\x00GROK_DEBUG\x00--enable-swarm\x00--computer-use\x00"
        )
        feats = extract_grok_cli_upcoming_features(raw)
        self.assertIn("GROK_ENABLE_VOICE_AGENT", feats["feature_flags"])
        self.assertIn("XAI_COMPUTER_USE_MODE", feats["feature_flags"])
        self.assertIn("--enable-swarm", feats["feature_flags"])
        self.assertIn("--computer-use", feats["feature_flags"])
        self.assertNotIn("XAI_API_KEY", feats["feature_flags"])
        self.assertNotIn("GROK_DEBUG", feats["feature_flags"])

        scanner = NpmCliAndSdkScanner()
        cfg = next(c for c in NpmCliAndSdkScanner.PACKAGES if c.get("mode") == "grok_binary")
        state: dict = {}
        versions = {
            "1.0.111": {"dist": {"tarball": "https://example/111.tgz"}},
            "1.0.112": {"dist": {"tarball": "https://example/112.tgz"}},
        }
        with (
            patch.object(
                scanner,
                "_get_grok_binary_features",
                side_effect=[
                    {"feature_flags": ["--enable-swarm"]},
                    {"feature_flags": ["--enable-swarm", "XAI_COMPUTER_USE_MODE"]},
                ],
            ),
            patch("tracker.cli_insights._llm_polish_insights", return_value=None),
        ):
            self.assertEqual(scanner._scan_grok_cli_binary_insights(cfg, versions, ["1.0.111"], {}, state), [])
            cards = scanner._scan_grok_cli_binary_insights(cfg, versions, ["1.0.111", "1.0.112"], {}, state)
            self.assertEqual(len(cards), 1)
            self.assertEqual(cards[0]["insights_tool_slug"], "grok-cli-binary")
            self.assertIn("XAI_COMPUTER_USE_MODE", cards[0]["cli_insights"][0]["text"])

    def test_structured_api_schema_extractors_and_diff(self) -> None:
        g_doc = {
            "schemas": {
                "ThinkingConfig": {"properties": {"thinkingLevel": {"enum": ["LOW", "HIGH", "XHIGH", "THINKING_LEVEL_UNSPECIFIED"]}}},
                "Tool": {"properties": {"googleSearch": {}, "computerUse": {}}},
                "GenerationConfig": {"properties": {"responseModalities": {"items": {"enum": ["TEXT", "AUDIO"]}}}},
                "GenerateContentRequest": {"properties": {"contents": {}, "cacheControl": {}}},
            }
        }
        gcaps = extract_google_discovery_capabilities(g_doc)
        self.assertEqual(gcaps["reasoning_enums"], ["HIGH", "LOW", "XHIGH"])
        self.assertEqual(gcaps["tool_types"], ["computerUse", "googleSearch"])
        self.assertEqual(gcaps["modalities"], ["AUDIO", "TEXT"])

        oa_yaml = """paths:
  /responses:
    post: {}
  /agents/memory_stores:
    post: {}
components:
  schemas:
    ReasoningEffort:
      type: string
      enum:
        - low
        - high
        - persistent
    Tool:
      anyOf:
        - $ref: '#/components/schemas/ComputerTool'
        - $ref: '#/components/schemas/ApplyPatchToolParam'
    CreateResponse:
      properties:
        reasoning:
          type: object
        prompt_cache_retention:
          type: string
"""
        ocaps = extract_openai_openapi_capabilities(oa_yaml)
        self.assertIn("persistent", ocaps["reasoning_enums"])
        self.assertIn("ComputerTool", ocaps["tool_types"])
        self.assertIn("responses.prompt_cache_retention", ocaps["request_params"])
        self.assertIn("/agents/memory_stores", ocaps["endpoints"])

        acaps = extract_anthropic_sdk_capabilities(
            {
                "beta/messages.d.ts": (
                    "export type Beta = 'subagent-review-2026-11-17';\n"
                    "type: 'memory_toolset_20261030';\n"
                    "export type EffortLevel = 'low' | 'high' | 'max';\n"
                    "export interface BetaMessageCreateParamsBase {\n  thinking?: object;\n  effort?: string;\n}\n"
                )
            }
        )
        self.assertIn("subagent-review-2026-11-17", acaps["beta_headers"])
        self.assertIn("memory_toolset_20261030", acaps["tool_types"])
        self.assertIn("max", acaps["reasoning_enums"])
        self.assertIn("messages.effort", acaps["request_params"])

        # Verify silent seed + diff card + PNG render
        sc = ApiSchemaCapabilityScanner()
        state: dict = {}
        c1, ch1 = sc._diff_provider(
            state=state,
            prov_key="openai",
            tool_slug="openai-api-schema",
            tool_name="OpenAI API Schema",
            provider_slug="openai",
            provider_name="OpenAI",
            accent_color="#10b981",
            evidence="openapi.yaml",
            source_text="OpenAI OpenAPI",
            link_label="spec",
            link_url="https://example/spec",
            version_label="2.3.0",
            extracted={"reasoning_enums": ["low", "high"], "tool_types": [], "request_params": [], "endpoints": []},
        )
        self.assertIsNone(c1)
        self.assertTrue(ch1)
        c2, ch2 = sc._diff_provider(
            state=state,
            prov_key="openai",
            tool_slug="openai-api-schema",
            tool_name="OpenAI API Schema",
            provider_slug="openai",
            provider_name="OpenAI",
            accent_color="#10b981",
            evidence="openapi.yaml",
            source_text="OpenAI OpenAPI",
            link_label="spec",
            link_url="https://example/spec",
            version_label="2.4.0",
            extracted={"reasoning_enums": ["low", "high", "persistent"], "tool_types": [], "request_params": [], "endpoints": []},
        )
        self.assertIsNotNone(c2)
        self.assertTrue(ch2)
        self.assertIn("persistent", c2["cli_insights"][0]["text"])
        self.assertIsNotNone(render_alert_card_png(c2))

    def test_daily_history_and_outlier_discovery(self) -> None:
        day1_api = {
            "google": {"models": {"gemini-4-hydrogen": {"name": "Gemini 4 Hydrogen", "cost": {"input": 1.0, "output": 4.0}, "limit": {"context": 200000, "output": 65536}}}},
            "openai": {"models": {"gpt-6-3-astra": {"name": "GPT-6.3 Astra", "cost": {"input": 10.0, "output": 40.0}, "limit": {"context": 400000, "output": 128000}}}},
        }
        day2_api = {
            "google": {"models": {"gemini-4-hydrogen": {"name": "Gemini 4 Hydrogen", "cost": {"input": 0.5, "output": 2.0}, "limit": {"context": 1000000, "output": 65536}}}},
            "openai": {"models": {"gpt-6-3-astra": {"name": "GPT-6.3 Astra", "cost": {"input": 10.0, "output": 40.0}, "limit": {"context": 400000, "output": 128000}}}},
        }
        p1 = extract_pricing_snapshot(day1_api)
        p2 = extract_pricing_snapshot(day2_api)
        changes = detect_pricing_and_context_changes(p1, p2)
        kinds = {c["kind"] for c in changes}
        self.assertIn("price_drop", kinds)
        self.assertIn("context_jump", kinds)

        boards = {
            "Terminal-Bench": [
                {"rank": 1, "model": "Gemini 4 Hydrogen (high)", "score": 82.0, "unit": "%"},
                {"rank": 2, "model": "Gemini 4 Hydrogen (xhigh)", "score": 80.5, "unit": "%"},
                {"rank": 3, "model": "GPT-6.3 Astra (high)", "score": 79.0, "unit": "%"},
            ]
        }
        outliers = detect_benchmark_outliers(boards, p2)
        okinds = {o["kind"] for o in outliers}
        self.assertIn("lower_effort_beats_higher", okinds)
        self.assertIn("cheaper_beats_expensive", okinds)

        with tempfile.TemporaryDirectory() as tmp:
            td = pathlib.Path(tmp)
            with (
                patch("tracker.history.PRICING_HISTORY_FILE", td / "pricing_daily.jsonl"),
                patch("tracker.history.BENCHMARKS_HISTORY_FILE", td / "benchmarks_daily.jsonl"),
                patch("tracker.history.OPENROUTER_HISTORY_FILE", td / "openrouter_daily.jsonl"),
                patch("tracker.history.OUTLIERS_OUTPUT_FILE", td / "insights-outliers.json"),
            ):
                stories = [{"leaderboard_source": "Terminal-Bench", "leaderboard_unit": "%", "leaderboard_top20": boards["Terminal-Bench"]}]
                r1 = run_daily_history_snapshot(stories, models_dev_api=day1_api, openrouter_models=[{"id": "google/gemini-4-hydrogen"}], date_str="2026-12-12")
                self.assertTrue(r1["wrote"]["pricing"])
                # Same day repeat must be idempotent
                r1_dup = run_daily_history_snapshot(stories, models_dev_api=day1_api, openrouter_models=[{"id": "google/gemini-4-hydrogen"}], date_str="2026-12-12")
                self.assertFalse(r1_dup["wrote"]["pricing"])
                # Day 2 appends and surfaces price drop + context jump + benchmark outliers
                r2 = run_daily_history_snapshot(stories, models_dev_api=day2_api, openrouter_models=[{"id": "google/gemini-4-hydrogen"}], date_str="2026-12-13")
                self.assertTrue(r2["wrote"]["pricing"])
                self.assertGreaterEqual(r2["outliers_count"], 3)
                written = json.loads((td / "insights-outliers.json").read_text(encoding="utf-8"))
                self.assertEqual(written["history_days"]["pricing"], 2)

    def test_cursor_changelog_parser_and_hf_weight_lifecycle(self) -> None:
        html = (
            '<a href="/changelog/voice-chat">Voice Chat with Agents</a>'
            '<h2><a href="#start">#</a>Start a call</h2>'
            '<h2><a href="#grok">#</a>Powered by Grok Voice</h2>'
            '<a href="/changelog/multiplayer-slack">Multiplayer Agents</a>'
        )
        entries = extract_cursor_changelog_entries(html)
        self.assertEqual(len(entries), 2)
        self.assertEqual(entries[0]["slug"], "voice-chat")
        self.assertIn("Powered by Grok Voice", entries[0]["highlights"])

        empty = HuggingFaceOpenSourceScanner.classify_repo_weights({"siblings": [{"rfilename": "README.md"}, {"rfilename": "config.json"}]})
        self.assertEqual(empty["state"], "empty_placeholder")
        self.assertTrue(empty["has_config"])

        live = HuggingFaceOpenSourceScanner.classify_repo_weights(
            {"siblings": [{"rfilename": "model-00001-of-00004.safetensors"}], "safetensors": {"total": 36_170_000_000}}
        )
        self.assertEqual(live["state"], "weights_live")
        self.assertEqual(live["weight_files"], 1)
        self.assertEqual(live["params_b"], 36.17)

    def test_dark_chart_renderer_and_rebase_conflict_whitelist(self) -> None:
        bar_png = render_bar_chart_png(
            "Terminal-Bench — Price vs Performance",
            "Top models by score",
            [
                {"label": "Gemini 4 Hydrogen", "value": 82.0, "color": "#4285F4", "note": "$1.25/1M"},
                {"label": "GPT-6.3 Astra", "value": 79.0, "color": "#10b981", "note": "$17.50/1M"},
            ],
            unit="%",
            source_note="Terminal-Bench",
        )
        self.assertIsNotNone(bar_png)
        img1 = Image.open(io.BytesIO(bar_png))
        self.assertEqual(img1.width, 1200)

        sub_png = render_subscription_comparison_png()
        self.assertIsNotNone(sub_png)
        img2 = Image.open(io.BytesIO(sub_png))
        self.assertEqual(img2.width, 1200)

        self.assertTrue(
            server._data_only_conflict(
                ["data/history/pricing_daily.jsonl", "docs/insights-outliers.json"]
            )
        )

    def test_github_watch_scanner_modes_filters_and_silent_seed(self) -> None:
        # 1. Architecture dir/file filtering rejects internal helper/renderer/parser noise
        sglang_cfg = next(c for c in DIR_WATCH_TARGETS if c["key"] == "sglang_models")
        entries = filter_dir_entries(
            [
                {"name": "deepseek_v4.py", "type": "file"},
                {"name": "__init__.py", "type": "file"},
                {"name": "registry.py", "type": "file"},
                {"name": "qwen_renderer.py", "type": "file"},
                {"name": "tool_parser.py", "type": "file"},
                {"name": "README.md", "type": "file"},
            ],
            sglang_cfg,
        )
        self.assertEqual(entries, ["deepseek_v4"])

        # 2. High-signal commit filtering (LiveKit & Azure Foundry)
        lk = filter_high_signal_commits(
            [
                {"sha": "1111111111", "commit": {"message": "feat(google): publish Gemini Live avatars with AvatarSession (#7858)", "committer": {"date": "2026-12-11T20:38:00Z"}}, "html_url": "https://example/1"},
                {"sha": "2222222222", "commit": {"message": "fix: cancel preemptive replies (#9172)", "committer": {"date": "2026-12-12T23:42:00Z"}}, "html_url": "https://example/2"},
            ],
            "livekit",
        )
        self.assertEqual(len(lk), 1)
        self.assertEqual(lk[0]["sha"], "1111111111")

        af = filter_high_signal_commits(
            [
                {"sha": "aaaaaaaaaa", "commit": {"message": "Foundry December Release snap. (#48783)", "committer": {"date": "2026-12-11T01:15:00Z"}}, "html_url": "https://example/a"},
                {"sha": "bbbbbbbbbb", "commit": {"message": "Enable linter rule for no-query-in-point-op (#48571)", "committer": {"date": "2026-12-11T03:51:00Z"}}, "html_url": "https://example/b"},
            ],
            "foundry",
        )
        self.assertEqual(len(af), 1)
        self.assertEqual(af[0]["sha"], "aaaaaaaaaa")

        # 3. Silent seed -> 304 no-op -> genuine new architecture card + PNG render
        scanner = GitHubWatchScanner()
        state: dict = {}
        listing_v1 = json.dumps([{"name": "gemma4.py", "type": "file"}]).encode()
        listing_v2 = json.dumps([{"name": "gemma4.py", "type": "file"}, {"name": "gemma5.py", "type": "file"}]).encode()
        with patch(
            "tracker.github_watch._http_get",
            side_effect=[(200, listing_v1, '"e1"'), (304, b"", '"e1"'), (200, listing_v2, '"e2"')],
        ):
            c_seed, ch1 = scanner._scan_dir_target(sglang_cfg, state)
            self.assertIsNone(c_seed)
            self.assertTrue(ch1)
            c_304, ch2 = scanner._scan_dir_target(sglang_cfg, state)
            self.assertIsNone(c_304)
            self.assertFalse(ch2)
            c_new, ch3 = scanner._scan_dir_target(sglang_cfg, state)
            self.assertIsNotNone(c_new)
            self.assertTrue(ch3)
            self.assertIn("gemma5", c_new["cli_insights"][0]["text"])
            self.assertIsNotNone(render_alert_card_png(c_new))

        # 4. Partner catalog suppresses already-known LiteLLM IDs and alerts only on brand-new IDs
        pcfg = next(c for c in PARTNER_CATALOG_FILES if c["key"] == "vercel_google")
        pstate: dict = {}
        txt_v1 = b'export const MODELS = ["gemini-4-neon"];'
        txt_v2 = b'export const MODELS = ["gemini-4-neon", "gemini-4-hydrogen", "gemini-4-xenon"];'
        with patch(
            "tracker.github_watch._http_get",
            side_effect=[(200, txt_v1, '"p1"'), (200, txt_v2, '"p2"')],
        ):
            p_seed, _ = scanner._scan_partner_catalog(pcfg, pstate, {"gemini4hydrogen"})
            self.assertIsNone(p_seed)
            p_card, ch = scanner._scan_partner_catalog(pcfg, pstate, {"gemini4hydrogen"})
            self.assertIsNotNone(p_card)
            self.assertTrue(ch)
            mids = [m["id"] for m in p_card["models"]]
            self.assertEqual(mids, ["gemini-4-xenon"])

    def test_deepseek_public_api_docs_and_changelog_wired(self) -> None:
        from tracker.scanners import DocsAndGlobalRegistryScanner, HighAlphaLeakChannelsScanner, _document_model_ids

        doc_map = {t["key"]: t for t in DocsAndGlobalRegistryScanner.DOCS_TARGETS}
        self.assertIn("deepseek-api-news", doc_map)
        self.assertIn("deepseek-api-models", doc_map)
        self.assertEqual(doc_map["deepseek-api-news"].get("sitemap_url"), "https://api-docs.deepseek.com/sitemap.xml")
        cl_keys = {row[0] for row in HighAlphaLeakChannelsScanner.OFFICIAL_CHANGELOG_FEEDS}
        self.assertIn("deepseek-api-updates", cl_keys)
        extracted = _document_model_ids("DeepSeek API news: deepseek-v4.1-flash-1214 now live.")
        self.assertIn("deepseek-v4.1-flash-1214", extracted)

    def test_novelty_keeps_new_dated_snapshot_of_existing_family(self) -> None:
        from datetime import datetime, timezone
        from tracker import novelty

        cat = novelty.ReleasedCatalog({"deepseek-4-1-flash": "2026-09-10"})
        det = datetime(2026, 12, 14, 11, 41, tzinfo=timezone.utc)
        self.assertIsNone(novelty.is_old_model("deepseek-v4.1-flash-1214", det, cat))
        self.assertIsNotNone(novelty.is_old_model("deepseek-v4.1-flash-1017", det, cat))

    def test_benchmark_table_card_renderer(self) -> None:
        from tracker.chart_renderer import render_benchmark_table_png

        png = render_benchmark_table_png(
            title="DeepSeek-V4.1-Flash-1214",
            subtitle="Agentic benchmarks vs the field",
            models=[("DeepSeek-V4.1-", "Flash-1214"), ("1017",), ("Claude", "Opus 5.5")],
            rows=[
                {"name": "Terminal-Bench 4.1", "scores": [61.1, 39.2, 66.4]},
                {"name": "SWE-sweep", "scores": [13.1, 4.9, 10.1]},
            ],
            provider_slug="deepseek",
            delta_label="vs 1017",
            delta_base_col=1,
        )
        self.assertIsNotNone(png)
        self.assertTrue(png.startswith(b"\x89PNG"))

    def test_trim_go_rodata_method_does_not_overtrim_request_suffix(self) -> None:
        from tracker.scanners import _trim_go_rodata_method

        rodata = b"/exa.language_server_pb.LanguageServerService/FulfillAgentBrowserRequestPRIMARY_ENCRYPTION_RESOURCE"
        trimmed = _trim_go_rodata_method(
            "FulfillAgentBrowserRequestPRIMARY_ENCRYPTION_RESOURCE",
            ["FulfillAgentBrowserRequestPRIMARY_ENCRYPTION_RESOURCE"],
            rodata,
        )
        self.assertEqual(trimmed, "FulfillAgentBrowserRequest")

    def test_minimax_and_sensetime_docs_targets_and_mixed_case_extraction(self) -> None:
        from tracker.extractor import infer_provider
        from tracker.scanners import DocsAndGlobalRegistryScanner, _document_model_ids

        doc_map = {t["key"]: t for t in DocsAndGlobalRegistryScanner.DOCS_TARGETS}
        self.assertIn("minimax-api-overview", doc_map)
        self.assertEqual(
            doc_map["minimax-api-overview"]["url"],
            "https://platform.minimax.io/docs/api-reference/api-overview",
        )
        self.assertIn(
            "https://platform.minimaxi.com/docs/api-reference/api-overview",
            doc_map["minimax-api-overview"].get("fallback_urls") or [],
        )
        self.assertIn("sensetime-news", doc_map)
        self.assertEqual(doc_map["sensetime-news"]["url"], "https://www.sensetime.com/cn/news")

        extracted = _document_model_ids(
            "MiniMax API Overview: MiniMax-M4-Highspeed, MiniMax-M4. "
            "SenseTime launches SenseNova-6.9 and SenseNova-6.9-Flash. "
            "DeepSeek-V4.1-Flash-1214 now live. Legacy DeepSeek-V3.1-Think ignored."
        )
        for mid in ("minimax-m4-highspeed", "minimax-m4", "sensenova-6.9", "sensenova-6.9-flash", "deepseek-v4.1-flash-1214"):
            self.assertIn(mid, extracted)
        self.assertNotIn("deepseek-v3.1-think", extracted)
        self.assertEqual(infer_provider("minimax-m4-highspeed")["slug"], "minimax")
        self.assertEqual(infer_provider("sensenova-6.9-flash")["slug"], "sensetime")

    def test_models_dev_fresh_release_promotion_filters_old_resellers(self) -> None:
        import re
        from tracker.scanners import DocsAndGlobalRegistryScanner
        from tracker.stories import build_stories

        primary = {"openai", "minimax", "deepseek", "sensetime"}
        tune_re = re.compile(r"(?:uncensored|abliterat|heretic|roleplay|nsfw|venice-edition)", re.I)
        prev_canon = {"gpt-audio-1.5", "minimax-m4"}

        # Brand-new fresh release (<=3d) on an early aggregator -> PROMOTED
        self.assertTrue(
            DocsAndGlobalRegistryScanner._should_emit_models_dev_entry(
                "nano-gpt/minimax/minimax-m4-highspeed",
                {"prov_id": "nano-gpt", "name": "MiniMax M4 Highspeed", "canonical": "minimax-m4-highspeed", "release_date": "2026-12-14"},
                prev_canon, primary, "2026-11-14", "2026-12-11", tune_re,
            )
        )
        # Aggregator listing an older model (>3d release_date) -> REJECTED
        self.assertFalse(
            DocsAndGlobalRegistryScanner._should_emit_models_dev_entry(
                "keln/amazon-fmr/ergo",
                {"prov_id": "keln", "name": "Amazon Ergo 1.0", "canonical": "ergo-1.0", "release_date": "2026-12-07"},
                prev_canon, primary, "2026-11-14", "2026-12-11", tune_re,
            )
        )
        # Aggregator listing an undated model -> REJECTED
        self.assertFalse(
            DocsAndGlobalRegistryScanner._should_emit_models_dev_entry(
                "orcarouter/openai/gpt-audio-1.5",
                {"prov_id": "orcarouter", "name": "GPT Audio 1.5", "canonical": "gpt-audio-1.5", "release_date": ""},
                prev_canon, primary, "2026-11-14", "2026-12-11", tune_re,
            )
        )
        # Community tune -> REJECTED even with today's date
        self.assertFalse(
            DocsAndGlobalRegistryScanner._should_emit_models_dev_entry(
                "venice/gemma-4-uncensored",
                {"prov_id": "venice", "name": "Gemma 4 Uncensored", "canonical": "gemma-4-uncensored", "release_date": "2026-12-14"},
                prev_canon, primary, "2026-11-14", "2026-12-11", tune_re,
            )
        )
        # Story built from promoted models-dev card is NOT muted as registry/intelligence_only
        from tracker.novelty import ReleasedCatalog
        from tracker.pricing import PricingCatalog

        stories = build_stories([{
            "id": "models-dev-diff-deadbeef",
            "scanner": "models-dev",
            "title": "1 New Model(s) Added to models.dev",
            "provider_slug": "modelsdev",
            "provider_name": "MODELS.DEV",
            "detected_at": "2026-12-14T14:43:00+00:00",
            "models": [{
                "id": "nano-gpt/minimax/minimax-m4-highspeed",
                "name": "MiniMax M4 Highspeed (NanoGPT · release: 2026-12-14)",
                "released_on": "2026-12-14",
            }],
            "links": [{"label": "models.dev API", "url": "https://models.dev/api.json?type=all"}],
        }], catalog=ReleasedCatalog({}), now=datetime(2026, 12, 14, 15, 0, tzinfo=timezone.utc), pricing_catalog=PricingCatalog({}))
        self.assertEqual(len(stories), 1)
        self.assertFalse(stories[0].get("intelligence_only"))
        self.assertNotEqual(stories[0].get("kind"), "registry")
        self.assertEqual(stories[0].get("provider_slug"), "minimax")

    def test_expanded_official_lab_docs_targets_and_extractors(self) -> None:
        from tracker.extractor import infer_provider
        from tracker.scanners import DocsAndGlobalRegistryScanner, _document_model_ids

        doc_map = {t["key"]: t for t in DocsAndGlobalRegistryScanner.DOCS_TARGETS}
        for key in (
            "alibaba-model-studio",
            "bigmodel-glm-docs",
            "moonshot-api-pricing",
            "mistral-models-docs",
            "mistral-release-notes",
            "cohere-models-docs",
            "cohere-changelog",
            "perplexity-models-docs",
            "bfl-flux-docs",
            "elevenlabs-models-docs",
            "bytedance-seed-sitemap",
            "cerebras-models-docs",
            "groq-models-docs",
        ):
            self.assertIn(key, doc_map)

        sample = (
            "Alibaba: qwen-audio-3.1-live, wan2.6-video. "
            "BigModel: [GLM-5.4](https://docs.bigmodel.cn/glm-5.4.md). "
            "Mistral: mistral-large-4, voxtral-3, mai-2026-002-supply-chain. "
            "Cohere: command-a-plus-05-2026, command-r-plus. "
            "BFL: flux-3-max, flux-3.1-image, flux-1.0-dev. "
            "ElevenLabs: eleven-v4-turbo, eleven-v2-base. "
            "Seed: https://seed.bytedance.com/en/introducing-seedance-2-5 https://seed.bytedance.com/en/introducing-seedream-5-5. "
            "Cerebras & Groq: inkling-2-small, gpt-oss-120b, gpt-oss-120b-limits, gpt-oss-120b-price."
        )
        extracted = _document_model_ids(sample)
        for expected in (
            "qwen-audio-3.1-live",
            "wan2.6-video",
            "glm-5.4",
            "mistral-large-4",
            "voxtral-3",
            "command-a-plus-05-2026",
            "flux-3-max",
            "flux-3.1-image",
            "eleven-v4-turbo",
            "seedance-2-5",
            "seedream-5-5",
            "inkling-2-small",
            "gpt-oss-120b",
        ):
            self.assertIn(expected, extracted)
        for blocked in ("mai-2026-002-supply-chain", "command-r-plus", "flux-1.0-dev", "eleven-v2-base", "gpt-oss-120b-limits", "gpt-oss-120b-price"):
            self.assertNotIn(blocked, extracted)
        self.assertEqual(infer_provider("flux-3-max")["slug"], "bfl")
        self.assertEqual(infer_provider("eleven-v4-turbo")["slug"], "elevenlabs")
        self.assertEqual(infer_provider("inkling-2-small")["slug"], "thinkingmachines")
        self.assertEqual(infer_provider("wan2.6-video")["slug"], "qwen")

    def test_cli_insights_filters_codex_alpha_plumbing_and_uses_accurate_topics(self) -> None:
        from tracker.cli_insights import summarize_cli_insights

        # Pure internal plumbing commits from Codex alpha cuts must be dropped
        noisy = summarize_cli_insights(
            tool_name="OpenAI Codex Alpha",
            old_ver="0.179.0-alpha.2",
            new_ver="0.179.0-alpha.3",
            raw_bullets=[
                "Encode local plugin mentions as links in TUI prompts.",
                "Report remote plugin archive download failures separately from verification.",
                "Tag MCP discovery metrics with the session protocol flag and transport.",
            ],
            max_items=3,
            use_llm=False,
        )
        self.assertEqual(noisy, [])

        # Real feature commits get crisp, accurate topics (not generic "MCP Hook Metadata")
        real = summarize_cli_insights(
            tool_name="OpenAI Codex Alpha",
            old_ver="0.179.0-alpha.3",
            new_ver="0.179.0-alpha.4",
            raw_bullets=[
                "Added streaming HTTP transport for external MCP servers.",
                "Added persistent mode with a 24h deadline in Codex CLI.",
            ],
            max_items=3,
            use_llm=False,
        )
        topics = [it["topic"] for it in real]
        self.assertIn("MCP Support", topics)
        self.assertNotIn("MCP Hook Metadata", topics)
        self.assertIn("Persistent & Long-Horizon Mode", topics)


if __name__ == "__main__":
    unittest.main()
