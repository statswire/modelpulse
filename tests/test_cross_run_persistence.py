"""Cross-runner state persistence, cache resilience, and IDE cooldown tests."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch
import urllib.error
import zipfile

import yaml

import server as server_mod
from tracker import scanners
from tracker.ai_security_news import NewsSourceSpec, scan_ai_security_and_corporate_news
from tracker.antigravity_sdk import (
    GITHUB_CHANGELOG_URL,
    GITHUB_TAGS_URL,
    GITHUB_TREE_URL,
    PYPI_PACKAGE_URL,
    AntigravitySdkScanner,
)
from tracker.artifact_extractor import ConditionalFetcher
from tracker.deepseek_harness import (
    GITHUB_RELEASES_URL,
    NPM_REGISTRY_URL,
    DeepSeekHarnessScanner,
)
from tracker.discovery_classifier import DiscoveryCorrelator
from tracker.help_center_monitor import (
    HelpCenterMonitor,
    HelpCenterSourceSpec,
    scan_official_help_centers,
)
from tracker.novelty_db import load_novelty_db


class _FakeHttpResp:
    def __init__(self, body: bytes, status: int = 200, headers: dict | None = None) -> None:
        self._buf = io.BytesIO(body)
        self.status = status
        self.headers = headers or {}

    def getcode(self) -> int:
        return self.status

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)

    def __enter__(self) -> "_FakeHttpResp":
        return self

    def __exit__(self, *args) -> None:
        return None


def _make_wheel(version: str, model_id: str) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "google/antigravity/models.py",
            f'DEFAULT_MODEL = "{model_id}"\nMODEL_ENUM = "MODEL_TEST_{version.replace(".", "_")}"\n',
        )
        zf.writestr(
            f"google_antigravity-{version}.dist-info/METADATA",
            f"Metadata-Version: 2.1\nName: google-antigravity\nVersion: {version}\n",
        )
    return buf.getvalue()


def _make_pypi_json(version: str, wheel_url: str, wheel_bytes: bytes) -> bytes:
    sha = hashlib.sha256(wheel_bytes).hexdigest()
    fn = f"google_antigravity-{version}-cp312-cp312-manylinux_2_17_x86_64.whl"
    return json.dumps({
        "info": {"name": "google-antigravity", "version": version},
        "urls": [{
            "filename": fn,
            "packagetype": "bdist_wheel",
            "url": wheel_url,
            "size": len(wheel_bytes),
            "digests": {"sha256": sha},
        }],
        "releases": {
            version: [{
                "filename": fn,
                "packagetype": "bdist_wheel",
                "url": wheel_url,
                "size": len(wheel_bytes),
                "digests": {"sha256": sha},
            }]
        },
    }).encode("utf-8")


class TestCrossRunPersistence(unittest.TestCase):
    def test_server_persists_all_extended_and_shadow_state_files(self) -> None:
        expected = {
            "data/antigravity_sdk_state.json",
            "data/antigravity_extensions_state.json",
            "data/antigravity_jetbrains_state.json",
            "data/antigravity_eclipse_state.json",
            "data/antigravity_web_state.json",
            "data/antigravity_marketplace_state.json",
            "data/antigravity_docs_state.json",
            "data/deepseek_harness_state.json",
            "data/antigravity_discovery_correlator.json",
            "data/help_center_state.json",
            "data/feature_lifecycle.json",
        }
        self.assertTrue(expected.issubset(set(server_mod._PERSISTED_EXTENDED_STATE_PATHS)))

        # Digest ignores volatile health timestamps but changes on ETag / queue / version change
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            state_p = root / "data" / "antigravity_sdk_state.json"
            state_p.parent.mkdir(parents=True, exist_ok=True)
            base = {
                "pypi": {"processed_version": "0.1.24", "etag": '"e1"'},
                "health": {"antigravity_sdk": {"last_attempted_check": "2026-12-30T01:00:00Z", "baseline_age_seconds": 1.0}},
            }
            state_p.write_text(json.dumps(base), encoding="utf-8")
            d1 = server_mod._feed_content_digest(root, ["data/antigravity_sdk_state.json"])

            base["health"]["antigravity_sdk"]["last_attempted_check"] = "2026-12-30T02:00:00Z"
            base["health"]["antigravity_sdk"]["baseline_age_seconds"] = 99.0
            state_p.write_text(json.dumps(base), encoding="utf-8")
            d2 = server_mod._feed_content_digest(root, ["data/antigravity_sdk_state.json"])
            self.assertEqual(d1, d2)

            base["pypi"]["etag"] = '"e2"'
            state_p.write_text(json.dumps(base), encoding="utf-8")
            d3 = server_mod._feed_content_digest(root, ["data/antigravity_sdk_state.json"])
            self.assertNotEqual(d1, d3)

    def test_workflow_cancellation_safe_cache_restore_and_save(self) -> None:
        wf_path = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "model-tracker.yml"
        wf = yaml.safe_load(wf_path.read_text(encoding="utf-8"))
        steps = wf["jobs"]["scan-and-publish"]["steps"]

        restore_steps = [s for s in steps if str(s.get("uses") or "").startswith("actions/cache/restore@")]
        save_steps = [s for s in steps if str(s.get("uses") or "").startswith("actions/cache/save@")]
        self.assertEqual(len(restore_steps), 1)
        self.assertEqual(len(save_steps), 1)
        self.assertEqual(save_steps[0].get("if"), "always()")
        self.assertIn(".cache", str(restore_steps[0]["with"]["path"]))
        self.assertIn(".cache", str(save_steps[0]["with"]["path"]))
        self.assertIn("data/intelligence", str(save_steps[0]["with"]["path"]))

        step_ids = {s.get("id"): s for s in steps if s.get("id")}
        daemon_env = step_ids["daemon"]["env"]
        self.assertEqual(str(daemon_env["MODELPULSE_EXTENDED_SCANNERS"]), "1")
        self.assertEqual(str(daemon_env["MODELPULSE_EXTENDED_ALERTS"]), "0")
        self.assertEqual(str(daemon_env["MODELPULSE_ENABLE_AI_SECURITY_NEWS_ALERTS"]), "0")
        self.assertEqual(str(daemon_env["MODELPULSE_ENABLE_HELP_CENTER_ALERTS"]), "0")

    def test_cross_runner_restart_missing_corrupt_cache_and_inter_session_release(self) -> None:
        """Verify normal restart, missing cache, corrupted cache, and new release between sessions."""
        w1 = _make_wheel("0.1.24", "gemini-3.5-pro")
        w2 = _make_wheel("0.1.25", "gemini-3.6-pro")
        url_w1 = "https://files.pythonhosted.org/packages/google_antigravity-0.1.24.whl"
        url_w2 = "https://files.pythonhosted.org/packages/google_antigravity-0.1.25.whl"
        pypi_v1 = _make_pypi_json("0.1.24", url_w1, w1)
        pypi_v2 = _make_pypi_json("0.1.25", url_w2, w2)
        tags_b = json.dumps([{"name": "v0.1.24"}]).encode("utf-8")
        tree_b = json.dumps({"tree": [{"path": "proto/a.proto", "sha": "abc", "type": "blob"}]}).encode("utf-8")

        gh_v1 = json.dumps([{
            "tag_name": "dsh-v0.4.0-rc.1",
            "name": "dsh-v0.4.0-rc.1",
            "published_at": "2026-12-26T16:14:27Z",
            "prerelease": True,
            "draft": False,
            "html_url": "https://github.com/deepseek-ai/deepseek-harness/releases/tag/dsh-v0.4.0-rc.1",
            "body": "Baseline with deepseek-v4.1-flash #11100",
        }]).encode("utf-8")
        gh_v2 = json.dumps([
            json.loads(gh_v1)[0],
            {
                "tag_name": "dsh-v0.4.0-rc.2",
                "name": "dsh-v0.4.0-rc.2",
                "published_at": "2026-12-30T05:00:00Z",
                "prerelease": True,
                "draft": False,
                "html_url": "https://github.com/deepseek-ai/deepseek-harness/releases/tag/dsh-v0.4.0-rc.2",
                "body": "Retains deepseek-v4.1-flash and adds deepseek-v4.2-pro #11555",
            },
        ]).encode("utf-8")
        npm_v1 = json.dumps({
            "name": "@deepseek-ai/dsh",
            "dist-tags": {"latest": "0.4.0-rc.1"},
            "versions": {"0.4.0-rc.1": {"name": "@deepseek-ai/dsh", "version": "0.4.0-rc.1", "dist": {}}},
            "time": {"0.4.0-rc.1": "2026-12-26T16:31:22Z"},
        }).encode("utf-8")
        npm_v2 = json.dumps({
            "name": "@deepseek-ai/dsh",
            "dist-tags": {"latest": "0.4.0-rc.2"},
            "versions": {
                "0.4.0-rc.1": {"name": "@deepseek-ai/dsh", "version": "0.4.0-rc.1", "dist": {}},
                "0.4.0-rc.2": {"name": "@deepseek-ai/dsh", "version": "0.4.0-rc.2", "dist": {}},
            },
            "time": {"0.4.0-rc.1": "2026-12-26T16:31:22Z", "0.4.0-rc.2": "2026-12-30T05:05:00Z"},
        }).encode("utf-8")

        phase = {"mode": "v1"}

        def sdk_transport(req, timeout, ctx):
            u = req.full_url
            if u == GITHUB_CHANGELOG_URL:
                raise urllib.error.HTTPError(u, 404, "Not Found", {}, None)
            if phase["mode"] == "304":
                raise urllib.error.HTTPError(u, 304, "Not Modified", {}, None)
            if u == PYPI_PACKAGE_URL:
                if phase["mode"] == "v2":
                    return _FakeHttpResp(pypi_v2, 200, {"ETag": '"pypi-2"'})
                return _FakeHttpResp(pypi_v1, 200, {"ETag": '"pypi-1"'})
            if u == url_w1:
                return _FakeHttpResp(w1, 200, {"Content-Length": str(len(w1))})
            if u == url_w2:
                return _FakeHttpResp(w2, 200, {"Content-Length": str(len(w2))})
            if u == GITHUB_TAGS_URL:
                return _FakeHttpResp(tags_b, 200, {"ETag": '"tags-1"'})
            if u == GITHUB_TREE_URL:
                return _FakeHttpResp(tree_b, 200, {"ETag": '"tree-1"'})
            raise AssertionError(f"Unexpected SDK URL: {u}")

        def dsh_transport(req, timeout, ctx):
            u = req.full_url
            if phase["mode"] == "304":
                raise urllib.error.HTTPError(u, 304, "Not Modified", {}, None)
            if u == GITHUB_RELEASES_URL:
                return _FakeHttpResp(gh_v2 if phase["mode"] == "v2" else gh_v1, 200, {"ETag": f'"gh-{phase["mode"]}"'})
            if u == NPM_REGISTRY_URL:
                return _FakeHttpResp(npm_v2 if phase["mode"] == "v2" else npm_v1, 200, {"ETag": f'"npm-{phase["mode"]}"'})
            raise AssertionError(f"Unexpected DSH URL: {u}")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            sdk_state = root / "data" / "antigravity_sdk_state.json"
            dsh_state = root / "data" / "deepseek_harness_state.json"
            nov_path = root / "data" / "novelty_db.json"
            sdk_cache = root / ".cache" / "antigravity_sdk"
            dsh_cache = root / ".cache" / "deepseek_harness"

            def make_sdk() -> AntigravitySdkScanner:
                return AntigravitySdkScanner(
                    state_path=sdk_state,
                    cache_dir=sdk_cache,
                    novelty_db_path=nov_path,
                    opener=lambda req, timeout=20.0: sdk_transport(req, timeout, None),
                    now_fn=lambda: datetime(2026, 12, 30, 6, 0, 0, tzinfo=timezone.utc),
                )

            def make_dsh() -> DeepSeekHarnessScanner:
                return DeepSeekHarnessScanner(
                    state_path=dsh_state,
                    cache_dir=dsh_cache,
                    novelty_db_path=nov_path,
                    transport=dsh_transport,
                    now_fn=lambda: datetime(2026, 12, 30, 6, 0, 0, tzinfo=timezone.utc),
                )

            # Runner 1: Initial seed (silent, 0 alerts)
            r1_sdk = make_sdk().scan(backfill=False, skip_discord=True)
            r1_dsh = make_dsh().scan(backfill=False, skip_discord=True)
            self.assertEqual(r1_sdk["alerts"], [])
            self.assertEqual(r1_dsh["alerts"], [])
            self.assertTrue(sdk_state.is_file() and dsh_state.is_file())

            # Runner 2: Normal restart with intact Git state + cache -> 304, 0 alerts, 0 bytes
            phase["mode"] = "304"
            r2_sdk = make_sdk().scan(backfill=False, skip_discord=True)
            r2_dsh = make_dsh().scan(backfill=False, skip_discord=True)
            self.assertEqual(r2_sdk["alerts"], [])
            self.assertEqual(r2_dsh["alerts"], [])
            self.assertEqual(r2_dsh["metrics"]["bytes_downloaded"], 0)
            self.assertEqual(r2_sdk["status"], "healthy")
            self.assertEqual(r2_dsh["status"], "healthy")

            # Runner 3: Cancelled workflow / missing cache (evicted .cache/), unchanged upstream -> rebuilds cleanly, 0 duplicates
            shutil.rmtree(sdk_cache, ignore_errors=True)
            shutil.rmtree(dsh_cache, ignore_errors=True)
            phase["mode"] = "v1"
            r3_sdk = make_sdk().scan(backfill=False, skip_discord=True)
            r3_dsh = make_dsh().scan(backfill=False, skip_discord=True)
            self.assertEqual(r3_sdk["alerts"], [])
            self.assertEqual(r3_dsh["alerts"], [])
            self.assertEqual(r3_sdk["status"], "healthy")
            self.assertEqual(r3_dsh["status"], "healthy")

            # Runner 4: Corrupted cache files (.json.gz filled with garbage), unchanged upstream -> heals cleanly, 0 duplicates
            for p in list(sdk_cache.rglob("*.json.gz")) + list(dsh_cache.rglob("*.json.gz")):
                p.write_bytes(b"corrupted-not-gzip-bytes")
            r4_sdk = make_sdk().scan(backfill=False, skip_discord=True)
            r4_dsh = make_dsh().scan(backfill=False, skip_discord=True)
            self.assertEqual(r4_sdk["alerts"], [])
            self.assertEqual(r4_dsh["alerts"], [])

            # Runner 5: NEW RELEASE published between runner sessions WITH missing .cache/!
            # MUST detect the new release (NOT silently absorbed into a fresh baseline!)
            shutil.rmtree(sdk_cache, ignore_errors=True)
            shutil.rmtree(dsh_cache, ignore_errors=True)
            phase["mode"] = "v2"
            r5_sdk = make_sdk().scan(backfill=False, skip_discord=True)
            r5_dsh = make_dsh().scan(backfill=False, skip_discord=True)

            self.assertEqual(len(r5_sdk["alerts"]), 1, "SDK 0.1.25 must be detected across missing-cache restart")
            self.assertIn("0.1.25", r5_sdk["alerts"][0]["subject"])
            self.assertTrue(r5_sdk["alerts"][0]["skip_discord"])
            self.assertTrue(r5_sdk["alerts"][0]["diff"].get("cache_rebuilt"))

            rc_alerts = [a for a in r5_dsh["alerts"] if a["category"] == "deepseek_harness_rc"]
            self.assertEqual(len(rc_alerts), 1, "DeepSeek Harness rc.2 must be detected across missing-cache restart")
            added_mids = [m["id"] for m in rc_alerts[0]["models"]]
            self.assertIn("deepseek-v4.2-pro", added_mids)
            # Prior baseline model deepseek-v4.1-flash must NOT be falsely re-flagged as newly added!
            self.assertNotIn("deepseek-v4.1-flash", added_mids)

    def test_pending_article_queues_survive_runner_restart_and_drain(self) -> None:
        """Verify pending queues in AI Security News & Help-Center Monitor survive restarts & cache loss."""
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)

            # 1. Help-Center Monitor: legacy mirror migration + overflow/pending queue + cache loss
            hc_state = root / "data" / "help_center_state.json"
            hc_mirror = root / "data" / "intelligence" / "shadow_help_centers.json"
            hc_cache = root / ".cache" / "help_center_snapshots"
            src = HelpCenterSourceSpec(
                "anthropic-privacy-sitemap",
                "ANTHROPIC",
                "anthropic",
                "#d97706",
                "intercom_sitemap",
                "https://privacy.claude.com/sitemap.xml",
                "Anthropic Privacy",
                "https://privacy.claude.com",
                ("privacy",),
            )
            urls = [f"https://privacy.claude.com/en/articles/{100 + i}-privacy-policy" for i in range(4)]
            sitemap_v1 = "<urlset>" + "".join(
                f"<url><loc>{u}</loc><lastmod>2026-12-29T00:00:00Z</lastmod></url>" for u in urls[:1]
            ) + "</urlset>"
            sitemap_v2 = (
                "<urlset>"
                f"<url><loc>{urls[0]}</loc><lastmod>2026-12-29T00:00:00Z</lastmod></url>"
                + "".join(
                    f"<url><loc>{u}</loc><lastmod>2026-12-30T01:00:00Z</lastmod></url>" for u in urls[1:]
                )
                + "</urlset>"
            )
            phase = {"n": 1}

            def hc_http(url: str, timeout: float, max_bytes: int):
                if url.endswith("sitemap.xml"):
                    return 200, url, (sitemap_v1 if phase["n"] == 1 else sitemap_v2)
                idx = int(url.rsplit("/", 1)[-1].split("-")[0]) - 100
                body = f"<html><body><h1>Claude Privacy Update {idx}</h1><p>Zero data retention tier {idx} active.</p></body></html>"
                return 200, url, body

            # Runner 1: Seed 1 article
            m1 = HelpCenterMonitor(
                state_path=hc_state,
                mirror_path=hc_mirror,
                snapshot_cache_dir=hc_cache,
                sources=(src,),
                http_get=hc_http,
                max_body_fetches=1,
                now_fn=lambda: datetime(2026, 12, 30, 1, 0, 0, tzinfo=timezone.utc),
            )
            m1.scan(persist=True)
            self.assertTrue(hc_state.is_file() and hc_mirror.is_file())

            # Runner 2: 3 new articles arrive -> max_body_fetches=1 processes 1, queues 2 in durable data/help_center_state.json
            phase["n"] = 2
            m2 = HelpCenterMonitor(
                state_path=hc_state,
                mirror_path=hc_mirror,
                snapshot_cache_dir=hc_cache,
                sources=(src,),
                http_get=hc_http,
                max_body_fetches=1,
                now_fn=lambda: datetime(2026, 12, 30, 2, 0, 0, tzinfo=timezone.utc),
            )
            m2.scan(persist=True)
            self.assertEqual(len(m2.last_detections), 1)
            self.assertEqual(m2.last_queue_stats["pending"], 2)

            # Simulate runner restart with wiped .cache/ AND wiped data/intelligence/ (only Git data/help_center_state.json survives)
            shutil.rmtree(hc_cache, ignore_errors=True)
            hc_mirror.unlink(missing_ok=True)

            # Runner 3: Fresh HelpCenterMonitor drains remaining 2 queued articles!
            m3 = HelpCenterMonitor(
                state_path=hc_state,
                mirror_path=hc_mirror,
                snapshot_cache_dir=hc_cache,
                sources=(src,),
                http_get=hc_http,
                max_body_fetches=2,
                now_fn=lambda: datetime(2026, 12, 30, 3, 0, 0, tzinfo=timezone.utc),
            )
            m3.scan(persist=True)
            self.assertEqual(len(m3.last_detections), 2)
            self.assertEqual(m3.last_queue_stats["pending"], 0)

            # Runner 4: No duplicate detections on subsequent restart
            m4 = HelpCenterMonitor(
                state_path=hc_state,
                mirror_path=hc_mirror,
                snapshot_cache_dir=hc_cache,
                sources=(src,),
                http_get=hc_http,
                max_body_fetches=2,
                now_fn=lambda: datetime(2026, 12, 30, 4, 0, 0, tzinfo=timezone.utc),
            )
            m4.scan(persist=True)
            self.assertEqual(m4.last_detections, [])

            # 2. AI Security & Corporate News: pending_body_queue persists in baselines (data/source_baselines.json)
            ai_src = NewsSourceSpec(
                key="google-safety-security-rss",
                provider_upper="GOOGLE",
                provider_slug="google",
                accent_color="#eab308",
                source_type="rss",
                url="https://blog.google/technology/safety-security/rss/",
                label="Google Safety & Security Blog",
                pure_ai_lab=False,
            )
            rss_v1 = (
                "<rss><channel><item><title>Initial post</title><link>https://blog.google/sec/init</link>"
                "<pubDate>Tue, 29 Dec 2026 10:00:00 +0000</pubDate><guid>g0</guid></item></channel></rss>"
            )
            rss_v2 = (
                "<rss><channel>"
                "<item><title>Initial post</title><link>https://blog.google/sec/init</link>"
                "<pubDate>Tue, 29 Dec 2026 10:00:00 +0000</pubDate><guid>g0</guid></item>"
                "<item><title>Security incident update #1</title><link>https://blog.google/sec/sec-1</link>"
                "<pubDate>Wed, 30 Dec 2026 01:05:00 +0000</pubDate><guid>g1</guid>"
                "<description>Investigation into unauthorized access in a testing environment.</description></item>"
                "<item><title>Security incident update #2</title><link>https://blog.google/sec/sec-2</link>"
                "<pubDate>Wed, 30 Dec 2026 01:10:00 +0000</pubDate><guid>g2</guid>"
                "<description>Investigation into unauthorized access in a testing environment.</description></item>"
                "</channel></rss>"
            )
            ai_phase = {"n": 1}

            def ai_fetch(url: str, hdrs: dict, timeout: float, max_bytes: int) -> bytes:
                if url.endswith("rss/"):
                    return (rss_v1 if ai_phase["n"] == 1 else rss_v2).encode("utf-8")
                if "sec-1" in url:
                    return b"<html><body>Routine corporate Wi-Fi router credential update (non-AI).</body></html>"
                return (
                    b"<html><body>Critical vulnerability CVE-2026-99922 in Vertex AI agent sandbox "
                    b"caused a sandbox escape on Gemini 4 Neon.</body></html>"
                )

            bl_file = root / "data" / "source_baselines.json"
            bl1: dict = {}
            scan_ai_security_and_corporate_news(
                bl1,
                sources=(ai_src,),
                fetch_fn=ai_fetch,
                max_body_fetches=1,
                shadow_mode=True,
                now_dt=datetime(2026, 12, 30, 1, 0, 0, tzinfo=timezone.utc),
            )
            bl_file.write_text(json.dumps(bl1), encoding="utf-8")

            # Runner 2: 2 security items arrive; max_body_fetches=1 processes 1 and queues 1 in source_baselines.json
            ai_phase["n"] = 2
            bl2 = json.loads(bl_file.read_text(encoding="utf-8"))
            r_ai2 = scan_ai_security_and_corporate_news(
                bl2,
                sources=(ai_src,),
                fetch_fn=ai_fetch,
                max_body_fetches=1,
                shadow_mode=True,
                now_dt=datetime(2026, 12, 30, 2, 0, 0, tzinfo=timezone.utc),
            )
            bl_file.write_text(json.dumps(bl2), encoding="utf-8")
            self.assertEqual(r_ai2["cards"], [])  # Shadow mode
            self.assertEqual(len(r_ai2["pending_body_queue"]), 1)

            # Runner 3: Reloads source_baselines.json after restart -> drains queued item cleanly!
            bl3 = json.loads(bl_file.read_text(encoding="utf-8"))
            r_ai3 = scan_ai_security_and_corporate_news(
                bl3,
                sources=(ai_src,),
                fetch_fn=ai_fetch,
                max_body_fetches=2,
                shadow_mode=True,
                now_dt=datetime(2026, 12, 30, 3, 0, 0, tzinfo=timezone.utc),
            )
            self.assertEqual(len(r_ai3["pending_body_queue"]), 0)
            self.assertEqual(len(r_ai3["incidents"]), 1)

    def test_duplicate_prevention_first_seen_and_structured_rebase_merge(self) -> None:
        """Verify DiscoveryCorrelator & server rebase conflict merge preserve earliest first_seen & queues."""
        c1 = DiscoveryCorrelator()
        res1 = c1.record(
            "ag-model:gemini-x",
            surface="antigravity",
            version="1.0",
            observed_at="2026-12-28T10:00:00Z",
            classification="new_model_checkpoint",
        )
        self.assertFalse(res1["is_duplicate"])

        # Reload across restart -> same model on second surface keeps earliest first_seen_at & marks duplicate
        c2 = DiscoveryCorrelator.from_dict(c1.to_dict())
        res2 = c2.record(
            "ag-model:gemini-x",
            surface="antigravity-sdk",
            version="0.1.24",
            observed_at="2026-12-29T12:00:00Z",
            classification="new_model_checkpoint",
        )
        self.assertTrue(res2["is_duplicate"])
        self.assertEqual(res2["first_seen_at"], "2026-12-28T10:00:00Z")
        self.assertEqual(res2["first_seen_surface"], "antigravity")
        self.assertEqual(set(res2["correlated_surfaces"]), {"antigravity", "antigravity-sdk"})

        # Verify _merge_baselines_payloads preserves ai_security_corporate_news queues & seen_ids + IDE cooldown
        up_bl = {
            "ai_security_corporate_news": {
                "seen_ids": {"openai-news-rss": ["id-1"]},
                "pending_body_queue": [{"url": "https://openai.com/news/a"}],
                "seen_incidents": [{"incident_id": "inc-1"}],
            },
            "ag_ide_health": {
                "failed_extraction_cooldown": {"stable:2.10.0:e1": {"attempted_epoch": 100}},
            },
        }
        loc_bl = {
            "ai_security_corporate_news": {
                "seen_ids": {"openai-news-rss": ["id-2"]},
                "pending_body_queue": [{"url": "https://openai.com/news/b"}],
                "seen_incidents": [{"incident_id": "inc-2"}],
            },
            "ag_ide_health": {
                "failed_extraction_cooldown": {"insiders:1.0:e2": {"attempted_epoch": 200}},
            },
        }
        merged = server_mod._merge_baselines_payloads(up_bl, loc_bl)
        self.assertEqual(merged["ai_security_corporate_news"]["seen_ids"]["openai-news-rss"], ["id-1", "id-2"])
        self.assertEqual(len(merged["ai_security_corporate_news"]["pending_body_queue"]), 2)
        self.assertEqual(len(merged["ai_security_corporate_news"]["seen_incidents"]), 2)
        self.assertEqual(
            set(merged["ag_ide_health"]["failed_extraction_cooldown"].keys()),
            {"stable:2.10.0:e1", "insiders:1.0:e2"},
        )

    def test_ide_failed_extraction_cooldown_skips_repeat_download_and_preserves_baseline(self) -> None:
        builds = [
            {
                "version": "1.0.20261230000000 (IDE Insiders)",
                "raw_version": "1.0.20261230000000",
                "channel": "insiders",
                "execution_id": "1.0.20261230000000",
                "archive_url": "https://example.invalid/insiders.tar.gz",
                "feed_url": "https://example.invalid/insiders",
            },
            {
                "version": "2.10.0",
                "channel": "stable",
                "execution_id": "exec-210",
                "archive_url": "https://example.invalid/stable.tar.gz",
                "feed_url": "https://example.invalid/stable",
            },
        ]
        calls = {"n": 0}
        fail_mode = {"fail": True}

        def fake_snap(b):
            calls["n"] += 1
            if fail_mode["fail"] and b["channel"] == "insiders":
                raise ValueError(f"[truncated_download] Truncated IDE archive for {b['version']}")
            return {
                "version": b["version"],
                "channel": b["channel"],
                "execution_id": b["execution_id"],
                "detected_at": "2026-12-30T05:00:00+00:00",
                "complete": True,
                "compressed_bytes": 1000,
                "models": ["gemini-3.5-pro"],
                "upcoming_rpcs": ["RpcOne"],
                "upcoming_flags": ["flag_one"],
                "proto_files": ["a.proto"],
                "model_enums": ["MODEL_A"],
                "config_messages": ["CfgA"],
                "reasoning_controls": [],
                "_cache_hit": False,
                "_bytes_downloaded": 1000,
            }

        with tempfile.TemporaryDirectory() as td:
            bl_file = Path(td) / "source_baselines.json"
            bl_file.write_text(json.dumps({
                "ag_ide_health": {
                    "last_successfully_processed_version": "2.10.0",
                    "last_successful_check": "2026-12-29T18:00:00+00:00",
                    "consecutive_failures": 0,
                }
            }), encoding="utf-8")

            sc = scanners.AntigravityIdeScanner()
            self.assertEqual(sc.FAILED_EXTRACTION_COOLDOWN_SECONDS, 3600)

            with (
                patch.object(scanners, "BASELINES_FILE", bl_file),
                patch.object(sc, "list_available_builds", return_value=builds),
                patch.object(sc, "get_snapshot_for_build", side_effect=fake_snap),
            ):
                # 1st scan fails on Insiders -> records cooldown & preserves last_successfully_processed_version
                sc.scan(max_stable=2, backfill=True, skip_discord=True)
                calls_after_first = calls["n"]
                saved1 = json.loads(bl_file.read_text(encoding="utf-8"))
                self.assertEqual(saved1["ag_ide_health"]["last_successfully_processed_version"], "2.10.0")
                self.assertFalse(saved1["ag_ide_health"]["deep_inspection_ok"])
                self.assertIn("insiders:1.0.20261230000000 (IDE Insiders):1.0.20261230000000", saved1["ag_ide_health"]["failed_extraction_cooldown"])

                # 2nd scan immediately within cooldown -> skips download completely!
                sc.scan(max_stable=2, backfill=True, skip_discord=True)
                self.assertEqual(calls["n"], calls_after_first)
                saved2 = json.loads(bl_file.read_text(encoding="utf-8"))
                self.assertEqual(saved2["ag_ide_health"]["last_successfully_processed_version"], "2.10.0")
                self.assertIn("failed_extraction_cooldown_active", saved2["ag_ide_health"]["anomalies"])
                self.assertFalse(saved2["ag_ide_health"]["deep_inspection_ok"])
                self.assertLessEqual(saved2["ag_ide_health"]["coverage_completeness"], 0.5)

                # Simulate cooldown expiry + upstream recovery -> succeeds and clears cooldown!
                saved2["ag_ide_health"]["failed_extraction_cooldown"]["insiders:1.0.20261230000000 (IDE Insiders):1.0.20261230000000"]["attempted_epoch"] = 0.0
                bl_file.write_text(json.dumps(saved2), encoding="utf-8")
                fail_mode["fail"] = False
                sc.scan(max_stable=2, backfill=True, skip_discord=True)
                saved3 = json.loads(bl_file.read_text(encoding="utf-8"))
                self.assertEqual(saved3["ag_ide_health"]["health_status"], "healthy")
                self.assertEqual(saved3["ag_ide_health"]["coverage_completeness"], 1.0)
                self.assertEqual(saved3["ag_ide_health"]["failed_extraction_cooldown"], {})


if __name__ == "__main__":
    unittest.main()
