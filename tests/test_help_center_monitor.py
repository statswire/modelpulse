import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from tracker.help_center_monitor import (
    HELP_CENTER_SOURCES,
    SHADOW_ALERT_ENV_VAR,
    HelpCenterMonitor,
    HelpCenterSourceSpec,
    classify_help_article,
    compute_meaningful_diff,
    extract_article_metadata,
    extract_dedup_key,
    parse_google_support_index,
    parse_intercom_collection,
    parse_intercom_sitemap,
    scan_official_help_centers,
)


class HelpCenterMonitorTests(unittest.TestCase):
    def test_default_sources_cover_anthropic_openai_google_xai(self) -> None:
        providers = {s.provider_slug for s in HELP_CENTER_SOURCES}
        self.assertTrue({"anthropic", "openai", "google", "xai"}.issubset(providers))
        anthropic_urls = [s.url for s in HELP_CENTER_SOURCES if s.provider_slug == "anthropic"]
        openai_urls = [s.url for s in HELP_CENTER_SOURCES if s.provider_slug == "openai"]
        self.assertIn("https://support.claude.com/sitemap.xml", anthropic_urls)
        self.assertIn("https://privacy.claude.com/sitemap.xml", anthropic_urls)
        self.assertGreaterEqual(len(openai_urls), 8)

    def test_eight_category_classification_and_noise_suppression(self) -> None:
        self.assertIn("privacy", classify_help_article("Is my data used for model training?", "https://privacy.claude.com/en/articles/7996868-training"))
        self.assertIn("security", classify_help_article("Codex security and cyber safeguards", "https://help.openai.com/en/articles/20001107-codex-security"))
        both = classify_help_article("ChatGPT Business — Models and Limits", "https://help.openai.com/en/articles/12003714-chatgpt-business-models-and-limits")
        self.assertTrue({"usage_limits", "model_availability", "subscriptions"}.issubset(set(both)))
        self.assertIn("pricing", classify_help_article("Claude Max Plan Pricing ($100/month)", "https://support.claude.com/en/articles/999-pricing"))
        self.assertIn("new_features", classify_help_article("Introducing Remote Agents and MCP Apps", "https://support.claude.com/en/articles/998-new"))
        self.assertIn("deprecated_features", classify_help_article("Model Retirement and Legacy Feature Deprecation", "https://support.claude.com/en/articles/997-retire"))

        # Low-signal support noise suppressed
        self.assertEqual(classify_help_article("The Japanese consumption tax on your OpenAI invoices", "https://help.openai.com/en/articles/10242647-japanese-consumption-tax"), [])
        self.assertEqual(classify_help_article("Forgot my password", "https://help.openai.com/en/articles/1111111-forgot-my-password"), [])

    def test_formatting_and_timestamp_only_edits_produce_zero_detections(self) -> None:
        html_v1 = """
        <html><body>
          <nav>All Collections > Privacy</nav>
          <h1>Data Retention Policy</h1>
          <p>Updated over a week ago</p>
          <p><strong>Zero data retention</strong> applies to eligible enterprise API tiers.</p>
          <p>Last updated: December 20, 2026</p>
          <footer>Did this answer your question?</footer>
        </body></html>"""
        html_v2 = """
        <html><body>
          <nav>All Collections > Privacy > Overview</nav>
          <h1 class="title-lg">Data   Retention   Policy</h1>
          <p>Updated 5 minutes ago</p>
          <p><b>Zero data retention</b> applies to eligible enterprise API tiers.</p>
          <p>Last updated: December 30, 2026</p>
          <footer>Was this article helpful?</footer>
        </body></html>"""
        m1 = extract_article_metadata(html_v1, "https://privacy.claude.com/en/articles/7996866-retention")
        m2 = extract_article_metadata(html_v2, "https://privacy.claude.com/en/articles/7996866-retention")
        self.assertEqual(m1["content_hash"], m2["content_hash"])
        diff = compute_meaningful_diff(m1["lines"], m2["lines"])
        self.assertEqual(diff, {"added": [], "removed": []})

    def test_cross_domain_intercom_dedup_key_and_parsers(self) -> None:
        self.assertEqual(
            extract_dedup_key("anthropic", "https://support.claude.com/en/articles/7996862-dpa"),
            extract_dedup_key("anthropic", "https://privacy.claude.com/en/articles/7996862-dpa"),
        )
        sitemap = "<urlset><url><loc>https://support.claude.com/en/articles/7996862-dpa</loc><lastmod>2026-12-30T01:00:00Z</lastmod></url></urlset>"
        self.assertEqual(len(parse_intercom_sitemap(sitemap, "https://support.claude.com")), 1)
        self.assertEqual(len(parse_intercom_collection('<a href="/en/articles/12003714-models-and-limits">Models &amp; limits</a>', "https://help.openai.com")), 1)
        self.assertEqual(len(parse_google_support_index('<a href="/gemini/answer/13594961?hl=en">Gemini Apps Privacy Hub</a>', "https://support.google.com")), 1)

    def test_historical_replays_codex_anthropic_gemini_and_umber_finch(self) -> None:
        """Replay all 4 required historical scenarios + negative formatting/timestamp control."""
        sources = (
            HelpCenterSourceSpec("openai-help-codex", "OPENAI", "openai", "#10b981", "intercom_collection", "https://help.openai.com/en/collections/14937394-codex", "OpenAI Help — Codex", "https://help.openai.com", ("usage_limits", "model_availability")),
            HelpCenterSourceSpec("anthropic-support-sitemap", "ANTHROPIC", "anthropic", "#d97706", "intercom_sitemap", "https://support.claude.com/sitemap.xml", "Anthropic Support", "https://support.claude.com"),
            HelpCenterSourceSpec("anthropic-privacy-sitemap", "ANTHROPIC", "anthropic", "#d97706", "intercom_sitemap", "https://privacy.claude.com/sitemap.xml", "Anthropic Privacy", "https://privacy.claude.com", ("privacy",)),
            HelpCenterSourceSpec("google-gemini-help", "GOOGLE", "google", "#eab308", "google_support_index", "https://support.google.com/gemini/?hl=en", "Google Gemini Help", "https://support.google.com"),
        )

        phase = {"step": 1}
        clock = {"now": datetime(2026, 12, 20, 10, 0, tzinfo=timezone.utc)}

        bodies_v1 = {
            "https://help.openai.com/en/articles/11369540-using-codex-with-your-chatgpt-plan": (
                "<html><body><h1>Using Codex with your ChatGPT plan</h1>"
                "<p>Updated 2 weeks ago</p>"
                "<p>ChatGPT Plus includes 30 to 150 local Codex messages every 5 hours and standard weekly limits.</p></body></html>"
            ),
            "https://support.claude.com/en/articles/9797557-usage-limit-best-practices": (
                "<html><body><h1>Claude Pro and Max Usage Limits</h1>"
                "<p>Claude Pro sessions reset every 5 hours with standard session limits.</p></body></html>"
            ),
            "https://support.claude.com/en/articles/7996868-is-my-data-used-for-model-training": (
                "<html><body><h1>Is my data used for model training?</h1>"
                "<p>Anthropic does not train generative models on consumer chats by default unless opted in.</p></body></html>"
            ),
            "https://privacy.claude.com/en/articles/7996868-is-my-data-used-for-model-training": (
                "<html><body><h1>Is my data used for model training?</h1>"
                "<p>Anthropic does not train generative models on consumer chats by default unless opted in.</p></body></html>"
            ),
            "https://support.google.com/gemini/answer/14517446": (
                "<html><body><h1>Google AI Pro and Ultra Plan Limits</h1>"
                "<p>Google AI Pro includes Gemini 4 Hydrogen access for $19.99 per month.</p></body></html>"
            ),
            "https://support.claude.com/en/articles/8888888-formatting-only-article": (
                "<html><body><h1>Claude Security Overview</h1>"
                "<p>Updated 4 days ago</p>"
                "<p><strong>SOC 2 Type II</strong> certification is maintained annually.</p></body></html>"
            ),
        }

        bodies_v2 = {
            # Replay 1: OpenAI Codex quota changes
            "https://help.openai.com/en/articles/11369540-using-codex-with-your-chatgpt-plan": (
                "<html><body><h1>Using Codex with your ChatGPT plan</h1>"
                "<p>Updated 1 hour ago</p>"
                "<p>ChatGPT Plus includes 45 to 225 local Codex messages every 5 hours plus revised weekly cloud task quotas.</p></body></html>"
            ),
            # Replay 2: Anthropic usage-limit changes
            "https://support.claude.com/en/articles/9797557-usage-limit-best-practices": (
                "<html><body><h1>Claude Pro and Max Usage Limits</h1>"
                "<p>Claude Pro sessions reset every 5 hours and now include weekly usage caps and optional extra usage overage.</p></body></html>"
            ),
            # Replay 4: Anthropic Umber Finch privacy/data-handling response (mirrored across both domains!)
            "https://support.claude.com/en/articles/7996868-is-my-data-used-for-model-training": (
                "<html><body><h1>Is my data used for model training?</h1>"
                "<p>Following the Umber Finch privacy clarification, users can opt out of model training and extended 5-year retention at any time in Privacy Settings.</p></body></html>"
            ),
            "https://privacy.claude.com/en/articles/7996868-is-my-data-used-for-model-training": (
                "<html><body><h1>Is my data used for model training?</h1>"
                "<p>Following the Umber Finch privacy clarification, users can opt out of model training and extended 5-year retention at any time in Privacy Settings.</p></body></html>"
            ),
            # Replay 3: Gemini plan changes
            "https://support.google.com/gemini/answer/14517446": (
                "<html><body><h1>Google AI Pro and Ultra Plan Limits</h1>"
                "<p>Google AI Ultra ($249.99/month) adds highest Gemini 4 Neon limits and priority model availability.</p></body></html>"
            ),
            # Negative control: formatting & timestamp-only change -> MUST NOT fire!
            "https://support.claude.com/en/articles/8888888-formatting-only-article": (
                "<html><body><h1>Claude Security Overview</h1>"
                "<p>Updated 2 minutes ago</p>"
                "<p><b>SOC 2 Type II</b> certification is maintained annually.</p></body></html>"
            ),
        }

        def fake_get(url: str, timeout: float, max_bytes: int):
            if url == "https://help.openai.com/en/collections/14937394-codex":
                return 200, url, '<a href="/en/articles/11369540-using-codex-with-your-chatgpt-plan">Using Codex with your ChatGPT plan</a>'
            if url == "https://support.google.com/gemini/?hl=en":
                return 200, url, '<a href="/gemini/answer/14517446?hl=en">Google AI Pro and Ultra Plan Limits</a>'
            if url == "https://support.claude.com/sitemap.xml":
                lm = "2026-12-20T00:00:00Z" if phase["step"] < 3 else "2026-12-30T05:00:00Z"
                return 200, url, (
                    f"<urlset>"
                    f"<url><loc>https://support.claude.com/en/articles/9797557-usage-limit-best-practices</loc><lastmod>{lm}</lastmod></url>"
                    f"<url><loc>https://support.claude.com/en/articles/7996868-is-my-data-used-for-model-training</loc><lastmod>{lm}</lastmod></url>"
                    f"<url><loc>https://support.claude.com/en/articles/8888888-formatting-only-article</loc><lastmod>{lm}</lastmod></url>"
                    f"</urlset>"
                )
            if url == "https://privacy.claude.com/sitemap.xml":
                lm = "2026-12-20T00:00:00Z" if phase["step"] < 3 else "2026-12-30T05:00:00Z"
                return 200, url, f"<urlset><url><loc>https://privacy.claude.com/en/articles/7996868-is-my-data-used-for-model-training</loc><lastmod>{lm}</lastmod></url></urlset>"
            src = bodies_v1 if phase["step"] < 3 else bodies_v2
            return 200, url, src[url]

        with tempfile.TemporaryDirectory() as tmpdir:
            state_path = Path(tmpdir) / "replay.json"
            mon = HelpCenterMonitor(
                state_path=state_path,
                sources=sources,
                http_get=fake_get,
                max_workers=2,
                max_body_fetches=10,
                content_recheck_interval_seconds=3600,
                now_fn=lambda: clock["now"],
            )
            with mock.patch.dict(os.environ, {SHADOW_ALERT_ENV_VAR: "0"}, clear=False):
                # Step 1: initial index seed -> 0 detections, 0 live cards
                self.assertEqual(mon.scan(), [])
                self.assertEqual(mon.last_detections, [])

                # Step 2: initial content snapshot capture for rolling sources + prime sitemap snapshots -> 0 false detections
                phase["step"] = 2
                clock["now"] += timedelta(hours=2)
                # Prime formatting-only & anthropic baseline snapshots too
                self.assertEqual(mon.scan(), [])
                self.assertEqual(mon.last_detections, [])
                # Manually seed initial snapshot of formatting-only article so Step 3 tests formatting-only update
                st = json.loads(state_path.read_text(encoding="utf-8"))
                fmt_url = "https://support.claude.com/en/articles/8888888-formatting-only-article"
                m_fmt = extract_article_metadata(bodies_v1[fmt_url], fmt_url)
                st["known_articles"][fmt_url]["content_hash"] = m_fmt["content_hash"]
                st["article_snapshots"][fmt_url] = [{"captured_at": clock["now"].isoformat(), "content_hash": m_fmt["content_hash"], "lines": m_fmt["lines"]}]
                state_path.write_text(json.dumps(st), encoding="utf-8")

                # Step 3: advance >1h so rolling checks fire AND sitemap lastmod advances -> all 4 meaningful updates detected, formatting-only ignored, 0 live cards!
                phase["step"] = 3
                clock["now"] += timedelta(hours=2)
                live_cards = mon.scan()
                self.assertEqual(live_cards, [])  # Shadow mode strictly enforced!

                by_key = {d["dedup_key"]: d for d in mon.last_detections}
                # Formatting-only edit MUST NOT appear
                self.assertNotIn("anthropic:intercom:8888888", by_key)
                # All 4 replays MUST appear with exact diffs & topics
                self.assertIn("openai:intercom:11369540", by_key)
                self.assertIn("usage_limits", by_key["openai:intercom:11369540"]["topics"])
                self.assertTrue(any("225" in ln for ln in by_key["openai:intercom:11369540"]["diff_added"]))

                self.assertIn("anthropic:intercom:9797557", by_key)
                self.assertIn("usage_limits", by_key["anthropic:intercom:9797557"]["topics"])

                self.assertIn("anthropic:intercom:7996868", by_key)
                self.assertIn("privacy", by_key["anthropic:intercom:7996868"]["topics"])
                # Cross-domain dedup preserved both official Anthropic links
                self.assertEqual(len(by_key["anthropic:intercom:7996868"]["urls"]), 2)

                self.assertIn("google:google-answer:14517446", by_key)
                self.assertTrue({"pricing", "subscriptions", "model_availability"}.issubset(set(by_key["google:google-answer:14517446"]["topics"])))
                self.assertTrue(any("249.99" in ln for ln in by_key["google:google-answer:14517446"]["diff_added"]))

    def test_queue_saturation_never_drops_important_changes(self) -> None:
        """When pending_body_queue is full, high-priority changes preempt low-priority rechecks and spill to overflow_backlog."""
        sources = (
            HelpCenterSourceSpec("anthropic-support-sitemap", "ANTHROPIC", "anthropic", "#d97706", "intercom_sitemap", "https://support.claude.com/sitemap.xml", "Anthropic Support", "https://support.claude.com"),
        )
        cycle = {"n": 1}

        def fake_get(url: str, timeout: float, max_bytes: int):
            if url.endswith("sitemap.xml"):
                if cycle["n"] == 1:
                    return 200, url, "<urlset><url><loc>https://support.claude.com/en/articles/1-base</loc><lastmod>2026-12-01T00:00:00Z</lastmod></url></urlset>"
                # Enqueue 4 critical articles into a capacity-2 active queue
                urls = "".join(
                    f"<url><loc>https://support.claude.com/en/articles/{i}-security-pricing-update</loc><lastmod>2026-12-30T05:00:00Z</lastmod></url>"
                    for i in (101, 102, 103, 104)
                )
                return 200, url, f"<urlset>{urls}</urlset>"
            return 200, url, f"<html><body><h1>Security and Pricing Policy {url[-30:]}</h1><p>Updated pricing and security safeguards.</p></body></html>"

        with tempfile.TemporaryDirectory() as tmpdir:
            mon = HelpCenterMonitor(
                state_path=Path(tmpdir) / "sat.json",
                sources=sources,
                http_get=fake_get,
                max_workers=1,
                max_body_fetches=1,
                max_pending_queue_size=2,
                now_fn=lambda: datetime(2026, 12, 30, 6, 0, tzinfo=timezone.utc),
            )
            with mock.patch.dict(os.environ, {SHADOW_ALERT_ENV_VAR: "0"}, clear=False):
                mon.scan()
                cycle["n"] = 2
                seen_urls = set()
                for _ in range(5):
                    mon.scan()
                    for d in mon.last_detections:
                        seen_urls.add(d["url"])
                # ALL 4 critical articles must eventually be processed (0 dropped despite max_pending_queue_size=2)
                self.assertEqual(len(seen_urls), 4)
                self.assertEqual(mon.last_queue_stats["overflow_backlog"], 0)
                self.assertEqual(mon.last_queue_stats["pending"], 0)

    def test_workflow_pins_all_shadow_env_vars_and_throttling(self) -> None:
        wf_path = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "model-tracker.yml"
        wf_text = wf_path.read_text(encoding="utf-8")
        for line in (
            'MODELPULSE_EXTENDED_SCANNERS: "1"',
            'MODELPULSE_EXTENDED_ALERTS: "0"',
            'MODELPULSE_ENABLE_AI_SECURITY_NEWS_ALERTS: "0"',
            'MODELPULSE_ENABLE_HELP_CENTER_ALERTS: "0"',
        ):
            self.assertIn(line, wf_text)

        sources = (
            HelpCenterSourceSpec("anthropic-privacy-sitemap", "ANTHROPIC", "anthropic", "#d97706", "intercom_sitemap", "https://privacy.claude.com/sitemap.xml", "Anthropic Privacy", "https://privacy.claude.com"),
        )
        calls = {"n": 0}

        def fake_get(url: str, timeout: float, max_bytes: int):
            calls["n"] += 1
            return 200, url, "<urlset><url><loc>https://privacy.claude.com/en/articles/7996868-training</loc></url></urlset>"

        with tempfile.TemporaryDirectory() as tmpdir:
            baselines = {}
            t0 = datetime(2026, 12, 30, 6, 0, tzinfo=timezone.utc)
            res1 = scan_official_help_centers(baselines, shadow_log_path=Path(tmpdir) / "s.json", sources=sources, http_get=fake_get, now_fn=lambda: t0)
            self.assertEqual(res1["cards"], [])
            self.assertEqual(res1["aggregate_health"][0], "ok")
            res2 = scan_official_help_centers(baselines, shadow_log_path=Path(tmpdir) / "s.json", sources=sources, http_get=fake_get, now_fn=lambda: t0)
            self.assertEqual(res2["aggregate_health"][0], "skipped")
            self.assertEqual(calls["n"], 1)


if __name__ == "__main__":
    unittest.main()
