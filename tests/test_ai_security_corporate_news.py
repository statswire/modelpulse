"""Deterministic tests, queue verification & multi-incident historical replay for AI Security & Corporate News."""

from __future__ import annotations

import json
import os
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

from tracker.ai_security_news import (
    AI_SECURITY_NEWS_SOURCES,
    RawNewsEntry,
    SHADOW_ALERT_ENV_VAR,
    classify_ai_news_item,
    deduplicate_incidents,
    is_ai_security_news_live_enabled,
    scan_ai_security_and_corporate_news,
)
from tracker.scanners import HighAlphaLeakChannelsScanner


GOOGLE_INCIDENT_BLOG_URL = (
    "https://blog.google/innovation-and-ai/technology/safety-security/"
    "unauthorized-exfiltration-testing-environment/"
)
GOOGLE_INCIDENT_8K_URL = (
    "https://www.sec.gov/Archives/edgar/data/1652044/000165204426000091/goog-20261224.htm"
)
ANTHROPIC_UMBER_FINCH_URL = (
    "https://www.anthropic.com/news/removing-a-fraud-prevention-test-from-claude"
)

GOOGLE_INCIDENT_BLOG_HTML = """<!doctype html>
<html><head><title>Unauthorized exfiltration from a testing environment</title></head>
<body>
<article>
<h1>Unauthorized exfiltration from a testing environment</h1>
<p>On December 24 and 25, 2026, Google identified a cyber intrusion into a standalone cloud
testing environment hosting Gemini models. An attacker exploited a vulnerability involving
an employee credential to obtain copies of code from versions of two widely available AI
models — Gemini 4 Hydrogen and Gemini 4 Carbon.</p>
<p>Google's security teams blocked the attacker's access. There are no signs of model
tampering, insider involvement, or unauthorized access to customer, user, or training data,
and no indication of access to unreleased next-generation offerings.</p>
</article>
</body></html>
"""

ALPHABET_INCIDENT_8K_HTML = """<!doctype html>
<html><body>
<h2>FORM 8-K</h2>
<p>Item 1.05 Material Cybersecurity Incidents.</p>
<p>On December 24 and 25, 2026, Alphabet Inc. detected unauthorized access to a standalone
cloud testing environment hosting Gemini models. An external actor exploited a vulnerability
involving an employee credential and obtained copies of code from versions of two widely
available AI models - Gemini 4 Hydrogen and Gemini 4 Carbon.</p>
<p>Access was blocked and products continue to operate normally. There is no indication of
unauthorized access to customer, user, or training data.</p>
</body></html>
"""

ANTHROPIC_UMBER_FINCH_HTML = """<!doctype html>
<html><head><title>Removing a fraud prevention test from Claude</title></head>
<body>
<article>
<h1>Removing a fraud prevention test from Claude</h1>
<p>Between December 15 and December 27, Anthropic ran a remotely triggered fraud prevention
test in Claude Desktop and mobile apps that performed device fingerprinting checks to combat
bulk account farms. We acknowledge the system fingerprinting code was broader than the test
required. We have disabled the mechanism, shipped clean builds, and are deleting the collected
data.</p>
</article>
</body></html>
"""


def _rss_doc(items: list[tuple[str, str, str, str]]) -> bytes:
    parts = ['<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel><title>Feed</title>']
    for title, link, pub, desc in items:
        parts.append(
            f"<item><title>{title}</title><link>{link}</link>"
            f"<pubDate>{pub}</pubDate><description>{desc}</description></item>"
        )
    parts.append("</channel></rss>")
    return "".join(parts).encode("utf-8")


def _sec_submissions(company: str, filings: list[dict]) -> bytes:
    rec = {
        "form": [f["form"] for f in filings],
        "accessionNumber": [f["acc"] for f in filings],
        "filingDate": [f["fdate"] for f in filings],
        "acceptanceDateTime": [f["adt"] for f in filings],
        "primaryDocument": [f["pdoc"] for f in filings],
        "items": [f["items"] for f in filings],
        "primaryDocDescription": [f.get("pdesc", "8-K") for f in filings],
    }
    return json.dumps({"name": company, "filings": {"recent": rec}}).encode("utf-8")


class AiSecurityCorporateNewsTests(unittest.TestCase):
    def test_source_registry_and_workflow_shadow_flags(self) -> None:
        by_key = {s.key: s for s in AI_SECURITY_NEWS_SOURCES}
        required_keys = {
            "google-main-rss",
            "google-safety-security-rss",
            "google-company-news-rss",
            "google-cloud-blog-rss",
            "google-cloud-security-bulletins",
            "deepmind-blog-rss",
            "sec-alphabet",
            "openai-news-rss",
            "openai-status-json",
            "anthropic-news-html",
            "claude-status-json",
            "msft-official-blog-rss",
            "msft-security-blog-rss",
            "sec-microsoft",
            "meta-newsroom-rss",
            "meta-engineering-rss",
            "sec-meta",
            "xai-news-html",
            "xai-status-rss",
            "aws-security-bulletins-rss",
            "sec-amazon",
            "nvidia-blog-rss",
            "sec-nvidia",
        }
        self.assertTrue(required_keys.issubset(set(by_key.keys())))
        self.assertEqual(by_key["sec-alphabet"].cik, "0001652044")

        # Verify workflow pins all three shadow flags safely
        wf_path = Path(__file__).resolve().parent.parent / ".github" / "workflows" / "model-tracker.yml"
        wf_text = wf_path.read_text(encoding="utf-8")
        self.assertIn('MODELPULSE_EXTENDED_SCANNERS: "1"', wf_text)
        self.assertIn('MODELPULSE_EXTENDED_ALERTS: "0"', wf_text)
        self.assertIn('MODELPULSE_ENABLE_AI_SECURITY_NEWS_ALERTS: "0"', wf_text)

    def test_default_shadow_mode_is_enabled_unless_explicitly_opted_in(self) -> None:
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop(SHADOW_ALERT_ENV_VAR, None)
            self.assertFalse(is_ai_security_news_live_enabled())
        with mock.patch.dict(os.environ, {SHADOW_ALERT_ENV_VAR: "0"}, clear=False):
            self.assertFalse(is_ai_security_news_live_enabled())
        with mock.patch.dict(os.environ, {SHADOW_ALERT_ENV_VAR: "1"}, clear=False):
            self.assertTrue(is_ai_security_news_live_enabled())

    def test_multi_incident_historical_replay_google_anthropic_openai_claude_and_decoys(self) -> None:
        """
        Replay simultaneously:
        1. Google Dec 29 Gemini security incident (3 RSS feeds + SEC 8-K Item 1.05 -> 1 deduped incident)
        2. Anthropic Umber Finch official response ("Removing a fraud prevention test from Claude")
        3. Major historical OpenAI & Claude service disruptions (major/critical pass; minor suppressed)
        4. Unrelated corporate & regulatory decoys (Search resolutions, Chrome partners, Android PQC,
           Apigee v1.16.18, Meta dividend, routine Alphabet 8-K Item 2.02 -> 100% rejected)
        """
        replay_sources = [
            s for s in AI_SECURITY_NEWS_SOURCES
            if s.key in (
                "google-main-rss",
                "google-safety-security-rss",
                "google-company-news-rss",
                "google-cloud-blog-rss",
                "sec-alphabet",
                "anthropic-news-html",
                "claude-status-json",
                "openai-status-json",
                "meta-newsroom-rss",
            )
        ]

        seed_blog = _rss_doc([
            (
                "6 ways to stick to your 2027 resolutions with Search",
                "https://blog.google/products/search/new-years-resolutions-tips-2027/",
                "Mon, 28 Dec 2026 16:00:00 +0000",
                "Helpful tips for sticking to your goals with Google Search.",
            ),
        ])
        seed_map = {
            "https://blog.google/rss/": seed_blog,
            "https://blog.google/technology/safety-security/rss/": seed_blog,
            "https://blog.google/company-news/rss/": seed_blog,
            "https://cloudblog.withgoogle.com/rss/": _rss_doc([
                (
                    "Celebrating our Google Intelligent Endpoints Champions and Partners",
                    "https://cloud.google.com/blog/products/chrome-enterprise/champions-and-partners/",
                    "Mon, 28 Dec 2026 08:00:00 +0000",
                    "Recognizing Chrome Enterprise partner excellence.",
                ),
            ]),
            "https://data.sec.gov/submissions/CIK0001652044.json": _sec_submissions("Alphabet Inc.", []),
            "https://www.anthropic.com/news": b'<html><body><a href="/news/prior-post">Prior Post</a></body></html>',
            "https://status.claude.com/api/v2/incidents.json": json.dumps({"incidents": []}).encode("utf-8"),
            "https://status.openai.com/api/v2/incidents.json": json.dumps({"incidents": []}).encode("utf-8"),
            "https://about.fb.com/news/feed/": _rss_doc([
                ("Old Meta post", "https://about.fb.com/news/old/", "Mon, 28 Dec 2026 10:00:00 +0000", "Old post.")
            ]),
        }

        baselines: dict = {}
        t0 = datetime(2026, 12, 29, 13, 0, 0, tzinfo=timezone.utc)
        res_seed = scan_ai_security_and_corporate_news(
            baselines,
            sources=replay_sources,
            fetch_fn=lambda u, h, t, m: seed_map[u],
            now_dt=t0,
            shadow_mode=True,
            max_workers=1,
        )
        self.assertEqual(res_seed["cards"], [])
        self.assertEqual(res_seed["incidents"], [])
        self.assertEqual(res_seed["aggregate_health"][0], "ok")

        incident_rss_item = (
            "Unauthorized exfiltration from a testing environment",
            GOOGLE_INCIDENT_BLOG_URL,
            "Tue, 29 Dec 2026 14:00:00 +0000",
            "An update from our security teams on a recent incident.",
        )
        decoy_android = (
            "Securing Android's network connections for the quantum era",
            "https://blog.google/technology/safety-security/android-quantum-tls/",
            "Tue, 29 Dec 2026 16:14:07 +0000",
            "Rolling out hybrid TLS 1.3 post-quantum cryptography X25519MLKEM768 for Android 12+.",
        )
        decoy_apigee = (
            "Apigee hybrid v1.16.18 release notes and partner updates",
            "https://cloudblog.withgoogle.com/apigee-hybrid-v1-16-18/",
            "Tue, 29 Dec 2026 14:05:00 +0000",
            "Routine maintenance patch for Apigee hybrid.",
        )
        decoy_routine_8k_url = "https://www.sec.gov/Archives/edgar/data/1652044/000165204426000090/goog-dividend.htm"

        replay_map = {
            "https://blog.google/rss/": _rss_doc([incident_rss_item, decoy_android]),
            "https://blog.google/technology/safety-security/rss/": _rss_doc([incident_rss_item, decoy_android]),
            "https://blog.google/company-news/rss/": _rss_doc([incident_rss_item]),
            "https://cloudblog.withgoogle.com/rss/": _rss_doc([decoy_apigee]),
            "https://data.sec.gov/submissions/CIK0001652044.json": _sec_submissions("Alphabet Inc.", [
                {
                    "form": "8-K",
                    "acc": "0001652044-26-000091",
                    "fdate": "2026-12-29",
                    "adt": "2026-12-29T14:24:27Z",
                    "pdoc": "goog-20261224.htm",
                    "items": ["1.05"],
                    "pdesc": "8-K Item 1.05",
                },
                {
                    "form": "8-K",
                    "acc": "0001652044-26-000090",
                    "fdate": "2026-12-29",
                    "adt": "2026-12-29T14:10:00Z",
                    "pdoc": "goog-dividend.htm",
                    "items": ["8.01"],
                    "pdesc": "Quarterly cash dividend",
                },
            ]),
            "https://www.anthropic.com/news": (
                b'<html><body>'
                b'<a href="/news/removing-a-fraud-prevention-test-from-claude">'
                b'Removing a fraud prevention test from Claude</a>'
                b'<a href="/news/holiday-office-hours">Holiday Office Hours</a>'
                b'</body></html>'
            ),
            "https://status.claude.com/api/v2/incidents.json": json.dumps({
                "incidents": [
                    {
                        "id": "claude-major-2026",
                        "name": "Elevated errors across Claude API and Claude.ai",
                        "impact": "major",
                        "shortlink": "https://status.claude.com/incidents/claude-major-2026",
                        "created_at": "2026-12-29T14:15:00Z",
                        "incident_updates": [{"body": "Widespread elevated errors across Claude Sonnet and Opus endpoints."}],
                    },
                    {
                        "id": "claude-minor-2026",
                        "name": "Brief console latency",
                        "impact": "minor",
                        "shortlink": "https://status.claude.com/incidents/claude-minor-2026",
                        "created_at": "2026-12-29T14:16:00Z",
                        "incident_updates": [{"body": "Minor transient delay."}],
                    },
                ]
            }).encode("utf-8"),
            "https://status.openai.com/api/v2/incidents.json": json.dumps({
                "incidents": [
                    {
                        "id": "openai-crit-2026",
                        "name": "ChatGPT and OpenAI API Global Outage",
                        "impact": "critical",
                        "shortlink": "https://status.openai.com/incidents/openai-crit-2026",
                        "created_at": "2026-12-29T14:20:00Z",
                        "incident_updates": [{"body": "Complete outage impacting ChatGPT and API completions."}],
                    },
                    {
                        "id": "openai-minor-2026",
                        "name": "Minor billing portal blip",
                        "impact": "minor",
                        "shortlink": "https://status.openai.com/incidents/openai-minor-2026",
                        "created_at": "2026-12-29T14:21:00Z",
                        "incident_updates": [{"body": "Brief dashboard slowdown."}],
                    },
                ]
            }).encode("utf-8"),
            "https://about.fb.com/news/feed/": _rss_doc([
                (
                    "Meta declares quarterly cash dividend and share repurchase program",
                    "https://about.fb.com/news/2026/12/dividend/",
                    "Tue, 29 Dec 2026 14:10:00 +0000",
                    "Board approves quarterly dividend for shareholders.",
                )
            ]),
            GOOGLE_INCIDENT_BLOG_URL: GOOGLE_INCIDENT_BLOG_HTML.encode("utf-8"),
            GOOGLE_INCIDENT_8K_URL: ALPHABET_INCIDENT_8K_HTML.encode("utf-8"),
            ANTHROPIC_UMBER_FINCH_URL: ANTHROPIC_UMBER_FINCH_HTML.encode("utf-8"),
            decoy_routine_8k_url: b"<html><body>Alphabet declared a quarterly cash dividend on Class A shares.</body></html>",
            "https://blog.google/technology/safety-security/android-quantum-tls/": b"<html><body>Android TLS 1.3 post-quantum encryption rollout.</body></html>",
        }

        with tempfile.TemporaryDirectory() as tmpdir:
            shadow_path = Path(tmpdir) / "shadow_ai_security_news.json"
            t1 = datetime(2026, 12, 29, 14, 30, 0, tzinfo=timezone.utc)
            res = scan_ai_security_and_corporate_news(
                baselines,
                sources=replay_sources,
                fetch_fn=lambda u, h, t, m: replay_map[u],
                now_dt=t1,
                shadow_mode=True,
                shadow_log_path=shadow_path,
                max_workers=1,
            )

            # Shadow mode emits ZERO live cards
            self.assertEqual(res["cards"], [])
            self.assertTrue(res["shadow_mode"])

            # Expect EXACTLY 4 consolidated incidents:
            # 1) Google Dec 29 disclosure (3 RSS + SEC 8-K merged)
            # 2) Anthropic Umber Finch official response (privacy_controversy)
            # 3) Anthropic major Claude outage (service_disruption; minor suppressed)
            # 4) OpenAI critical outage (service_disruption; minor suppressed)
            # And ZERO decoys (Android PQC, Apigee, routine 8-K, Meta dividend, Anthropic holiday hours)
            self.assertEqual(len(res["incidents"]), 4)
            by_prov_cat = {(i["provider_slug"], i["primary_category"]): i for i in res["incidents"]}
            self.assertIn(("google", "model_theft"), by_prov_cat)
            self.assertIn(("anthropic", "privacy_controversy"), by_prov_cat)
            self.assertIn(("anthropic", "service_disruption"), by_prov_cat)
            self.assertIn(("openai", "service_disruption"), by_prov_cat)

            g_inc = by_prov_cat[("google", "model_theft")]
            self.assertEqual(g_inc["models"], ["gemini-4-carbon", "gemini-4-hydrogen"])
            self.assertEqual(
                {l["url"] for l in g_inc["links"]},
                {GOOGLE_INCIDENT_BLOG_URL, GOOGLE_INCIDENT_8K_URL},
            )
            self.assertEqual(g_inc["sec_accessions"], ["0001652044-26-000091"])

            uf_inc = by_prov_cat[("anthropic", "privacy_controversy")]
            self.assertIn("device-fingerprinting", uf_inc["stems"])
            self.assertIn("body", uf_inc["matched_in"])

            # Repeat poll produces 0 duplicates
            res_repeat = scan_ai_security_and_corporate_news(
                baselines,
                sources=replay_sources,
                fetch_fn=lambda u, h, t, m: replay_map[u],
                now_dt=t1 + timedelta(minutes=30),
                shadow_mode=True,
                max_workers=1,
            )
            self.assertEqual(res_repeat["incidents"], [])
            self.assertEqual(res_repeat["corroborated_incidents"], [])

    def test_persistent_pending_body_fetch_queue_drains_overflow_and_retries_failures(self) -> None:
        """
        Verify >6 candidate articles requiring body inspection are NOT permanently dropped:
        - Poll 1 (max_body_fetches=6) receives 9 blind-title candidates:
          * Items 1-5 are non-AI security posts (fetched & rejected on Poll 1)
          * Item 6 fails transiently on Poll 1 -> stays queued for retry (attempt 1)
          * Items 7-9 exceed the 6-fetch cap -> persisted in pending_body_queue
            (Item 8 is a real blind-title Gemini exfiltration post!)
        - Poll 2 drains Item 6 (succeeds on retry!) + Items 7-9 -> detects Item 8 & Item 6 cleanly!
        - Also verify permanent failure after 3 retries records in failed_body_fetches.
        """
        src = [s for s in AI_SECURITY_NEWS_SOURCES if s.key == "google-safety-security-rss"]
        baselines: dict = {}

        # Seed
        scan_ai_security_and_corporate_news(
            baselines,
            sources=src,
            fetch_fn=lambda u, h, t, m: _rss_doc([
                ("Old", "https://blog.google/sec/old/", "Mon, 28 Dec 2026 00:00:00 +0000", "Old.")
            ]),
            now_dt=datetime(2026, 12, 29, 10, 0, 0, tzinfo=timezone.utc),
            shadow_mode=True,
            max_workers=1,
        )

        # Build 9 blind-title security candidates in Poll 1
        items = []
        bodies: dict[str, bytes] = {}
        for idx in range(1, 10):
            u = f"https://blog.google/sec/item-{idx}/"
            items.append((
                f"Security incident update #{idx}",
                u,
                f"Tue, 29 Dec 2026 11:0{idx}:00 +0000",
                "Investigation into unauthorized access in a testing environment.",
            ))
            if idx == 6:
                bodies[u] = (
                    b"<html><body>Critical vulnerability CVE-2026-77777 in Vertex AI agent sandbox "
                    b"caused a sandbox escape on Gemini 4 Neon.</body></html>"
                )
            elif idx == 8:
                bodies[u] = GOOGLE_INCIDENT_BLOG_HTML.encode("utf-8")
            else:
                bodies[u] = b"<html><body>Routine corporate Wi-Fi router credential update (non-AI).</body></html>"

        # Add a 10th item that permanently fails HTTP fetch across all 3 retries
        perm_fail_url = "https://blog.google/sec/item-10-broken/"
        items.append((
            "Security intrusion notice #10",
            perm_fail_url,
            "Tue, 29 Dec 2026 11:10:00 +0000",
            "Investigation into unauthorized access.",
        ))

        rss_bytes = _rss_doc(items)
        item6_url = "https://blog.google/sec/item-6/"
        item6_attempts = {"n": 0}

        def fetch_burst(url: str, hdrs: dict, timeout: int, mb: int) -> bytes:
            if url == "https://blog.google/technology/safety-security/rss/":
                return rss_bytes
            if url == item6_url:
                item6_attempts["n"] += 1
                if item6_attempts["n"] == 1:
                    raise TimeoutError("transient read timeout on poll 1")
                return bodies[url]
            if url == perm_fail_url:
                raise OSError("permanent 503 failure")
            return bodies[url]

        # Poll 1: fetches items 1-6 (item 6 fails transiently -> stays queued); items 7-10 stay queued!
        t1 = datetime(2026, 12, 29, 11, 30, 0, tzinfo=timezone.utc)
        res1 = scan_ai_security_and_corporate_news(
            baselines,
            sources=src,
            fetch_fn=fetch_burst,
            now_dt=t1,
            shadow_mode=True,
            max_body_fetches=6,
            max_body_retries=3,
            max_workers=1,
        )
        self.assertEqual(res1["incidents"], [])
        self.assertEqual(res1["queue_stats"]["pending_count"], 5)  # item-6 (retry) + items 7,8,9,10
        self.assertEqual(res1["queue_stats"]["retries_total"], 1)
        self.assertIn("5 pending body", res1["aggregate_health"][1])

        # Poll 2: drains item-6 (succeeds on retry!), item-7, item-8 (Gemini exfiltration!), item-9, item-10 (fail #1)
        t2 = t1 + timedelta(minutes=20)
        res2 = scan_ai_security_and_corporate_news(
            baselines,
            sources=src,
            fetch_fn=fetch_burst,
            now_dt=t2,
            shadow_mode=True,
            max_body_fetches=6,
            max_body_retries=3,
            max_workers=1,
        )
        # BOTH item-6 (Vertex AI CVE) and item-8 (Gemini exfiltration) MUST be detected and kept separate!
        self.assertEqual(len(res2["incidents"]), 2)
        detected_urls = {l["url"] for inc in res2["incidents"] for l in inc["links"]}
        self.assertEqual(detected_urls, {item6_url, "https://blog.google/sec/item-8/"})
        self.assertEqual(res2["queue_stats"]["pending_count"], 1)  # only item-10 remains for retry

        # Poll 3 & Poll 4: item-10 exhausts 3 retries -> moved to failed_body_fetches, queue becomes empty!
        res3 = scan_ai_security_and_corporate_news(
            baselines,
            sources=src,
            fetch_fn=fetch_burst,
            now_dt=t2 + timedelta(minutes=20),
            shadow_mode=True,
            max_body_fetches=6,
            max_body_retries=3,
            max_workers=1,
        )
        self.assertEqual(res3["queue_stats"]["pending_count"], 1)
        res4 = scan_ai_security_and_corporate_news(
            baselines,
            sources=src,
            fetch_fn=fetch_burst,
            now_dt=t2 + timedelta(minutes=40),
            shadow_mode=True,
            max_body_fetches=6,
            max_body_retries=3,
            max_workers=1,
        )
        self.assertEqual(res4["queue_stats"]["pending_count"], 0)
        self.assertEqual(res4["queue_stats"]["failed_permanently_total"], 1)
        self.assertEqual(len(res4["failed_body_fetches"]), 1)
        self.assertEqual(res4["failed_body_fetches"][0]["url"], perm_fail_url)

    def test_unrelated_security_incidents_same_company_within_72h_are_not_merged(self) -> None:
        """
        Verify two UNRELATED Google security incidents within 24 hours BOTH mentioning
        `gemini-4-carbon` remain strictly separate, while an Alphabet SEC Form 8-K
        corroborating Incident A merges ONLY with Incident A (preserving both links).
        """
        by_key = {s.key: s for s in AI_SECURITY_NEWS_SOURCES}

        # Incident A (Blog): Dec 29 14:00Z testing-environment exfiltration mentioning Gemini 4 Hydrogen & Carbon
        inc_a_blog = classify_ai_news_item(
            RawNewsEntry(
                source=by_key["google-safety-security-rss"],
                entry_id=GOOGLE_INCIDENT_BLOG_URL,
                url=GOOGLE_INCIDENT_BLOG_URL,
                title="Unauthorized exfiltration from a testing environment",
                description="Cyber intrusion involving an employee credential.",
                body="Attacker obtained copies of code from versions of Gemini 4 Hydrogen and Gemini 4 Carbon in a standalone cloud testing environment.",
                published_at="2026-12-29T14:00:00+00:00",
            )
        )
        # Incident A (SEC 8-K): Dec 29 14:24Z same incident
        inc_a_sec = classify_ai_news_item(
            RawNewsEntry(
                source=by_key["sec-alphabet"],
                entry_id="sec:0001652044:0001652044-26-000091",
                url=GOOGLE_INCIDENT_8K_URL,
                title="Alphabet Inc. SEC Form 8-K (Item 1.05 Material Cybersecurity Incident)",
                description="SEC EDGAR Form 8-K Item 1.05",
                body="Unauthorized access to a standalone cloud testing environment via an employee credential obtained copies of code from Gemini 4 Hydrogen and Gemini 4 Carbon.",
                published_at="2026-12-29T14:24:27+00:00",
                sec_form="8-K",
                sec_items=("1.05",),
                sec_accession="0001652044-26-000091",
            )
        )
        # Incident B (Unrelated CVE): Dec 30 09:00Z (19h later!) ALSO mentioning Gemini 4 Carbon!
        inc_b_url = "https://cloud.google.com/support/bulletins#gcp-2026-999"
        inc_b_cve = classify_ai_news_item(
            RawNewsEntry(
                source=by_key["google-cloud-security-bulletins"],
                entry_id=inc_b_url,
                url=inc_b_url,
                title="GCP-2026-999: Prompt injection and sandbox escape CVE-2026-99999 in Gemini 4 Carbon tool runner",
                description="Critical vulnerability CVE-2026-99999 allowing prompt injection sandbox escape in Vertex AI Gemini 4 Carbon.",
                published_at="2026-12-30T09:00:00+00:00",
            )
        )
        # Incident C (Second unrelated CVE): Dec 30 12:00Z (3h after Incident B) with a DIFFERENT CVE ID!
        inc_c_url = "https://cloud.google.com/support/bulletins#gcp-2026-1000"
        inc_c_cve = classify_ai_news_item(
            RawNewsEntry(
                source=by_key["google-cloud-security-bulletins"],
                entry_id=inc_c_url,
                url=inc_c_url,
                title="GCP-2026-1000: Remote code execution CVE-2026-88888 in Vertex AI Notebook runtime",
                description="Critical vulnerability CVE-2026-88888 remote code execution affecting Gemini 4 Carbon notebooks.",
                published_at="2026-12-30T12:00:00+00:00",
            )
        )

        self.assertIsNotNone(inc_a_blog)
        self.assertIsNotNone(inc_a_sec)
        self.assertIsNotNone(inc_b_cve)
        self.assertIsNotNone(inc_c_cve)

        merged = deduplicate_incidents(
            [inc_a_blog, inc_a_sec, inc_b_cve, inc_c_cve],
            now_iso="2026-12-30T12:15:00+00:00",
            shadow_only=True,
        )
        # Must produce EXACTLY 3 distinct incidents (A merged with SEC 8-K; B separate; C separate)
        self.assertEqual(len(merged), 3)
        inc_a = next(m for m in merged if GOOGLE_INCIDENT_BLOG_URL in {l["url"] for l in m.links})
        self.assertEqual({l["url"] for l in inc_a.links}, {GOOGLE_INCIDENT_BLOG_URL, GOOGLE_INCIDENT_8K_URL})
        inc_b = next(m for m in merged if inc_b_url in {l["url"] for l in m.links})
        self.assertEqual(inc_b.cve_ids, ("CVE-2026-99999",))
        inc_c = next(m for m in merged if inc_c_url in {l["url"] for l in m.links})
        self.assertEqual(inc_c.cve_ids, ("CVE-2026-88888",))

        # Also verify two unrelated OpenAI major outages within 24h are NOT merged
        out1 = classify_ai_news_item(
            RawNewsEntry(
                source=by_key["openai-status-json"],
                entry_id="status:openai:out1",
                url="https://status.openai.com/incidents/out1",
                title="OPENAI Major Service Disruption: Elevated API Completions Error Rates",
                description="[MAJOR outage] API completions returning 500 errors.",
                published_at="2028-06-15T08:00:00+00:00",
                status_impact="major",
            )
        )
        out2 = classify_ai_news_item(
            RawNewsEntry(
                source=by_key["openai-status-json"],
                entry_id="status:openai:out2",
                url="https://status.openai.com/incidents/out2",
                title="OPENAI Critical Service Disruption: ChatGPT Login Authentication Unavailable",
                description="[CRITICAL outage] Users unable to sign in to ChatGPT web.",
                published_at="2028-06-15T20:00:00+00:00",
                status_impact="critical",
            )
        )
        out_merged = deduplicate_incidents([out1, out2], now_iso="2028-06-15T21:00:00+00:00", shadow_only=True)
        self.assertEqual(len(out_merged), 2)

    def test_cross_poll_corroboration_enriches_blog_incident_with_later_sec_8k(self) -> None:
        sources = [s for s in AI_SECURITY_NEWS_SOURCES if s.key in ("google-safety-security-rss", "sec-alphabet")]
        baselines: dict = {}

        seed_map = {
            "https://blog.google/technology/safety-security/rss/": _rss_doc([
                ("Older post", "https://blog.google/old/", "Mon, 28 Dec 2026 10:00:00 +0000", "Old post.")
            ]),
            "https://data.sec.gov/submissions/CIK0001652044.json": _sec_submissions("Alphabet Inc.", []),
        }
        scan_ai_security_and_corporate_news(
            baselines,
            sources=sources,
            fetch_fn=lambda u, h, t, m: seed_map[u],
            now_dt=datetime(2026, 12, 29, 13, 0, 0, tzinfo=timezone.utc),
            shadow_mode=True,
            max_workers=1,
        )

        poll1_map = {
            "https://blog.google/technology/safety-security/rss/": _rss_doc([
                (
                    "Unauthorized exfiltration from a testing environment",
                    GOOGLE_INCIDENT_BLOG_URL,
                    "Tue, 29 Dec 2026 14:00:00 +0000",
                    "Security update.",
                )
            ]),
            "https://data.sec.gov/submissions/CIK0001652044.json": _sec_submissions("Alphabet Inc.", []),
            GOOGLE_INCIDENT_BLOG_URL: GOOGLE_INCIDENT_BLOG_HTML.encode("utf-8"),
        }
        res1 = scan_ai_security_and_corporate_news(
            baselines,
            sources=sources,
            fetch_fn=lambda u, h, t, m: poll1_map[u],
            now_dt=datetime(2026, 12, 29, 14, 5, 0, tzinfo=timezone.utc),
            shadow_mode=True,
            max_workers=1,
        )
        self.assertEqual(len(res1["incidents"]), 1)
        inc_id = res1["incidents"][0]["incident_id"]

        poll2_map = dict(poll1_map)
        poll2_map["https://data.sec.gov/submissions/CIK0001652044.json"] = _sec_submissions("Alphabet Inc.", [
            {
                "form": "8-K",
                "acc": "0001652044-26-000091",
                "fdate": "2026-12-29",
                "adt": "2026-12-29T14:24:27Z",
                "pdoc": "goog-20261224.htm",
                "items": ["1.05"],
                "pdesc": "Item 1.05",
            }
        ])
        poll2_map[GOOGLE_INCIDENT_8K_URL] = ALPHABET_INCIDENT_8K_HTML.encode("utf-8")
        res2 = scan_ai_security_and_corporate_news(
            baselines,
            sources=sources,
            fetch_fn=lambda u, h, t, m: poll2_map[u],
            now_dt=datetime(2026, 12, 29, 14, 30, 0, tzinfo=timezone.utc),
            shadow_mode=True,
            max_workers=1,
        )
        self.assertEqual(res2["incidents"], [])
        self.assertEqual(res2["corroborated_incidents"], [inc_id])
        stored = baselines["ai_security_corporate_news"]["shadow_detections"][0]
        self.assertEqual(
            {l["url"] for l in stored["links"]},
            {GOOGLE_INCIDENT_BLOG_URL, GOOGLE_INCIDENT_8K_URL},
        )
        self.assertIn("regulatory_disclosure", stored["categories"])
        self.assertEqual(stored["sec_accessions"], ["0001652044-26-000091"])

    def test_six_category_classifier_and_unrelated_corporate_rejection(self) -> None:
        by_key = {s.key: s for s in AI_SECURITY_NEWS_SOURCES}

        # Privacy controversy (Meta AI)
        meta_priv = classify_ai_news_item(
            RawNewsEntry(
                source=by_key["meta-newsroom-rss"],
                entry_id="https://about.fb.com/news/meta-ai-gdpr",
                url="https://about.fb.com/news/meta-ai-gdpr",
                title="Update on European Data Protection Authority inquiry into Meta AI training data",
                description="GDPR investigation regarding unauthorized collection of user data for Llama 4 training.",
                published_at="2028-06-15T10:00:00+00:00",
            )
        )
        self.assertIsNotNone(meta_priv)
        self.assertIn("privacy_controversy", meta_priv.categories)

        # Major corporate AI announcement (Microsoft)
        msft_corp = classify_ai_news_item(
            RawNewsEntry(
                source=by_key["msft-official-blog-rss"],
                entry_id="https://blogs.microsoft.com/ai-deal",
                url="https://blogs.microsoft.com/ai-deal",
                title="Microsoft signs multi-billion-dollar AI infrastructure partnership with OpenAI",
                description="Expanded strategic AI partnership for frontier models on Azure AI.",
                published_at="2028-06-15T10:00:00+00:00",
            )
        )
        self.assertIsNotNone(msft_corp)
        self.assertIn("major_corporate", msft_corp.categories)

        # Non-AI AWS EC2 kernel patch rejected; AWS Bedrock CVE accepted
        self.assertIsNone(
            classify_ai_news_item(
                RawNewsEntry(
                    source=by_key["aws-security-bulletins-rss"],
                    entry_id="https://aws.amazon.com/security/bulletins/aws-2028-001",
                    url="https://aws.amazon.com/security/bulletins/aws-2028-001",
                    title="AWS-2028-001: Linux kernel CVE-2028-12345 on EC2",
                    description="Security advisory for Linux kernel on Amazon EC2 instances.",
                    published_at="2028-06-15T10:00:00+00:00",
                )
            )
        )
        aws_ai_sec = classify_ai_news_item(
            RawNewsEntry(
                source=by_key["aws-security-bulletins-rss"],
                entry_id="https://aws.amazon.com/security/bulletins/aws-2028-002",
                url="https://aws.amazon.com/security/bulletins/aws-2028-002",
                title="AWS-2028-002: Critical vulnerability CVE-2028-99999 in Amazon Bedrock agent runtime",
                description="Sandbox escape in Amazon Bedrock code execution tool.",
                published_at="2028-06-15T10:00:00+00:00",
            )
        )
        self.assertIsNotNone(aws_ai_sec)
        self.assertIn("security_incident", aws_ai_sec.categories)

    def test_source_health_partial_failure_cooldown_and_live_opt_in(self) -> None:
        sources = [s for s in AI_SECURITY_NEWS_SOURCES if s.key in ("openai-status-json", "anthropic-news-html")]
        baselines: dict = {}

        def seed_fetch(url: str, hdrs: dict, timeout: int, mb: int) -> bytes:
            if "status.openai.com" in url:
                return json.dumps({"incidents": []}).encode("utf-8")
            raise OSError("simulated transient timeout")

        t0 = datetime(2028, 3, 1, 10, 0, 0, tzinfo=timezone.utc)
        res_seed = scan_ai_security_and_corporate_news(
            baselines,
            sources=sources,
            fetch_fn=seed_fetch,
            now_dt=t0,
            shadow_mode=True,
            max_workers=1,
        )
        self.assertEqual(res_seed["aggregate_health"][0], "ok")
        self.assertEqual(res_seed["source_health"]["openai-status-json"]["status"], "ok")
        self.assertEqual(res_seed["source_health"]["anthropic-news-html"]["status"], "failed")

        res_cd = scan_ai_security_and_corporate_news(
            baselines,
            sources=sources,
            fetch_fn=seed_fetch,
            now_dt=t0 + timedelta(seconds=120),
            shadow_mode=True,
            max_workers=1,
        )
        self.assertEqual(res_cd["aggregate_health"], ("skipped", "cooldown"))

        def live_fetch(url: str, hdrs: dict, timeout: int, mb: int) -> bytes:
            if "status.openai.com" in url:
                return json.dumps({
                    "incidents": [{
                        "id": "inc-major-2028",
                        "name": "Global API & ChatGPT Outage",
                        "impact": "critical",
                        "shortlink": "https://status.openai.com/incidents/inc-major-2028",
                        "created_at": "2028-03-01T10:20:00Z",
                        "incident_updates": [{"body": "Widespread outage affecting GPT-6 API."}],
                    }]
                }).encode("utf-8")
            return b'<html><body><a href="/news/safety-update">Anthropic Safety</a></body></html>'

        res_live = scan_ai_security_and_corporate_news(
            baselines,
            sources=sources,
            fetch_fn=live_fetch,
            now_dt=t0 + timedelta(minutes=25),
            shadow_mode=False,
            max_workers=1,
        )
        self.assertEqual(len(res_live["cards"]), 1)
        self.assertEqual(res_live["cards"][0]["scanner"], "ai-security-corporate-news")
        self.assertFalse(res_live["cards"][0]["shadow_only"])

    def test_high_alpha_scanner_wrapper_records_health_and_respects_shadow_mode(self) -> None:
        scanner = HighAlphaLeakChannelsScanner()
        baselines: dict = {}
        fake_res = {
            "cards": [],
            "changed": True,
            "shadow_mode": True,
            "incidents": [],
            "corroborated_incidents": [],
            "pending_body_queue": [],
            "queue_stats": {"pending_count": 0},
            "aggregate_health": ("ok", "shadow: 23/23 sources ok; 0 new, 0 corroborated"),
            "source_health": {},
        }
        with mock.patch("tracker.scanners.scan_ai_security_and_corporate_news", return_value=fake_res):
            cards, changed = scanner._scan_ai_security_and_corporate_news(baselines)
        self.assertEqual(cards, [])
        self.assertTrue(changed)
        self.assertEqual(scanner.source_health["ai-security-corporate-news"]["status"], "ok")
        self.assertIn("shadow:", scanner.source_health["ai-security-corporate-news"]["reason"])


if __name__ == "__main__":
    unittest.main()
