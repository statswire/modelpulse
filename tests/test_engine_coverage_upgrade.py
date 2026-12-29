"""Offline unit & integration tests for Wave 2 coverage upgrade wiring in engine.py and health.py."""

from __future__ import annotations

import contextlib
import datetime as dt
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from tracker import engine, health
from tracker.antigravity_docs import AntigravityDocsScanner
from tracker.antigravity_extensions import (
    AntigravityEclipseScanner,
    AntigravityExtensionsScanner,
    AntigravityJetBrainsScanner,
)
from tracker.antigravity_marketplace import AntigravityMarketplaceScanner
from tracker.antigravity_sdk import AntigravitySdkScanner
from tracker.antigravity_web import AntigravityWebScanner
from tracker.deepseek_harness import DeepSeekHarnessScanner
from tracker.discovery_classifier import DiscoveryCorrelator
from tracker.novelty import ReleasedCatalog
from tracker.pricing import PricingCatalog
from tracker.scanners import AntigravityAptScanner, AntigravityCrossPlatformScanner
from tracker.source_health import VALID_HEALTH_STATUSES, build_health_record

ALL_10_HEALTH_FIELDS = (
    "last_attempted_check",
    "last_successful_check",
    "last_meaningful_change",
    "current_observed_version",
    "last_successfully_processed_version",
    "consecutive_failures",
    "error_category",
    "coverage_completeness",
    "baseline_age_seconds",
    "health_status",
)

EXISTING_SCANNER_ATTRS = (
    "npm_scanner",
    "ag_acp_scanner",
    "docs_scanner",
    "high_alpha_scanner",
    "ag_scanner",
    "ag_ide_scanner",
    "ag_cli_scanner",
    "cli_insights_scanner",
    "kimi_router_scanner",
    "code_ref_scanner",
    "arena_scanner",
    "hf_scanner",
    "openai_spec_scanner",
    "api_schema_scanner",
    "official_changelog_scanner",
    "github_watch_scanner",
    "native_dist_scanner",
)


def _iso(hour: int, minute: int = 0) -> str:
    return dt.datetime(2026, 12, 29, hour, minute, tzinfo=dt.timezone.utc).isoformat()


class TestHealthUpgrade(unittest.TestCase):
    def test_merge_health_preserves_10_fields_and_blocks_failed_advancement(self) -> None:
        t1 = _iso(10, 0)
        t2 = _iso(11, 0)
        t3 = _iso(12, 0)
        prev = {
            "antigravity-ide": build_health_record(
                last_attempted_check=t1,
                last_successful_check=t1,
                last_meaningful_change=t1,
                current_observed_version="1.0.0",
                last_successfully_processed_version="1.0.0",
                consecutive_failures=0,
                error_category="",
                coverage_completeness=1.0,
                baseline_age_seconds=12.5,
                health_status="healthy",
                anomalies=[],
            ).to_dict()
        }
        # Newer failed attempt falsely carrying bumped success timestamp & processed version
        failed_bumped = {
            "antigravity-ide": {
                "last_attempted_check": t2,
                "last_successful_check": t2,
                "last_meaningful_change": t2,
                "current_observed_version": "1.1.0",
                "last_successfully_processed_version": "1.1.0",
                "consecutive_failures": 1,
                "error_category": "network_error",
                "coverage_completeness": 0.0,
                "baseline_age_seconds": 3612.5,
                "health_status": "unavailable",
                "anomalies": ["repeated_network_failure"],
                "status": "failed",
            }
        }
        merged = health.merge_health(prev, failed_bumped)
        row = merged["antigravity-ide"]
        for field in ALL_10_HEALTH_FIELDS:
            self.assertIn(field, row)
        self.assertEqual(row["last_attempted_check"], t2)
        self.assertEqual(row["last_successful_check"], t1)
        self.assertEqual(row["last_meaningful_change"], t1)
        self.assertEqual(row["last_successfully_processed_version"], "1.0.0")
        self.assertEqual(row["current_observed_version"], "1.1.0")
        self.assertEqual(row["consecutive_failures"], 1)
        self.assertEqual(row["error_category"], "network_error")
        self.assertEqual(row["health_status"], "unavailable")
        self.assertEqual(row["anomalies"], ["repeated_network_failure"])

        # Newer failed attempt clearing success fields must still retain prior valid baseline
        failed_cleared = {
            "antigravity-ide": {
                "last_attempted_check": t2,
                "last_successful_check": "",
                "last_successfully_processed_version": "",
                "current_observed_version": "",
                "consecutive_failures": 2,
                "error_category": "timeout",
                "coverage_completeness": 0.0,
                "health_status": "degraded",
            }
        }
        merged_cleared = health.merge_health(prev, failed_cleared)
        rc = merged_cleared["antigravity-ide"]
        self.assertEqual(rc["last_successful_check"], t1)
        self.assertEqual(rc["last_successfully_processed_version"], "1.0.0")
        self.assertEqual(rc["current_observed_version"], "1.0.0")

        # Out-of-order late older arrival must not roll back newer state
        late_old = {
            "antigravity-ide": {
                "last_attempted_check": t1,
                "last_successful_check": t1,
                "last_successfully_processed_version": "0.9.0",
                "consecutive_failures": 0,
                "health_status": "healthy",
            }
        }
        merged_ooo = health.merge_health(merged, late_old)
        self.assertEqual(merged_ooo["antigravity-ide"]["last_attempted_check"], t2)
        self.assertEqual(merged_ooo["antigravity-ide"]["consecutive_failures"], 1)
        self.assertEqual(merged_ooo["antigravity-ide"]["health_status"], "unavailable")

        # First-ever failed attempt with bogus success timestamp matching attempt time clears it
        bogus_first = health.merge_health(
            {},
            {
                "new-src": {
                    "last_attempted_check": t2,
                    "last_successful_check": t2,
                    "last_successfully_processed_version": "2.0.0",
                    "consecutive_failures": 1,
                    "error_category": "parse_error",
                    "health_status": "degraded",
                }
            },
        )["new-src"]
        self.assertEqual(bogus_first["last_successful_check"], "")
        self.assertEqual(bogus_first["last_successfully_processed_version"], "")

        # Healthy recovery advances normally and clears stale anomalies
        recovered = health.merge_health(
            merged,
            {
                "antigravity-ide": {
                    "last_attempted_check": t3,
                    "last_successful_check": t3,
                    "last_meaningful_change": t3,
                    "current_observed_version": "1.1.0",
                    "last_successfully_processed_version": "1.1.0",
                    "consecutive_failures": 0,
                    "error_category": "",
                    "coverage_completeness": 1.0,
                    "health_status": "healthy",
                    "anomalies": [],
                    "status": "ok",
                }
            },
        )["antigravity-ide"]
        self.assertEqual(recovered["last_successful_check"], t3)
        self.assertEqual(recovered["last_successfully_processed_version"], "1.1.0")
        self.assertEqual(recovered["anomalies"], [])

    def test_summarize_maps_health_status_and_preserves_legacy_keys(self) -> None:
        now = dt.datetime(2026, 12, 29, 12, 0, tzinfo=dt.timezone.utc)
        now_iso = now.isoformat()
        stale_iso = (now - dt.timedelta(hours=2)).isoformat()
        data = {
            "ok-legacy": {
                "status": "ok",
                "last_success": now_iso,
                "poll_interval_seconds": 120,
            },
            "ok-10field": {
                "last_attempted_check": now_iso,
                "last_successful_check": now_iso,
                "health_status": "healthy",
                "coverage_completeness": 1.0,
                "poll_interval_seconds": 3600,
            },
            "degraded-src": {
                "status": "ok",
                "last_success": now_iso,
                "health_status": "healthy",
                "coverage_completeness": 0.5,
                "anomalies": ["incomplete_coverage"],
                "poll_interval_seconds": 120,
            },
            "stale-src": {
                "status": "ok",
                "last_success": stale_iso,
                "poll_interval_seconds": 120,
            },
            "unavail-src": {
                "status": "ok",
                "last_success": now_iso,
                "health_status": "unavailable",
                "error_category": "auth_error",
                "poll_interval_seconds": 120,
            },
            "parent-degraded-child": {
                "status": "ok",
                "last_success": now_iso,
                "poll_interval_seconds": 120,
                "subsources": {
                    "c1": {"status": "ok", "checked_at": now_iso, "health_status": "healthy"},
                    "c2": {"status": "ok", "checked_at": now_iso, "health_status": "degraded"},
                },
            },
            "skipped-src": {"status": "skipped", "poll_interval_seconds": 120},
        }
        summary = health.summarize(data, now)
        for key in (
            "sources_ok",
            "sources_total",
            "children_ok",
            "children_total",
            "health_version",
            "health_status_counts",
        ):
            self.assertIn(key, summary)
        self.assertEqual(summary["health_version"], 2)
        self.assertEqual(summary["sources_total"], 6)
        self.assertEqual(summary["sources_ok"], 2)
        self.assertEqual(summary["children_total"], 2)
        self.assertEqual(summary["children_ok"], 1)
        self.assertEqual(set(summary["health_status_counts"].keys()), set(VALID_HEALTH_STATUSES))
        self.assertEqual(
            summary["health_status_counts"],
            {"healthy": 2, "degraded": 2, "stale": 1, "unavailable": 1},
        )
        self.assertEqual(data["ok-legacy"]["health_status"], "healthy")
        self.assertEqual(data["ok-10field"]["status"], "ok")
        self.assertEqual(data["degraded-src"]["health_status"], "degraded")
        self.assertEqual(data["stale-src"]["status"], "stale")
        self.assertEqual(data["stale-src"]["health_status"], "stale")
        self.assertEqual(data["unavail-src"]["status"], "failed")
        self.assertEqual(data["unavail-src"]["health_status"], "unavailable")
        self.assertEqual(data["parent-degraded-child"]["status"], "degraded")
        self.assertEqual(data["parent-degraded-child"]["health_status"], "degraded")
        self.assertIn("execution_status", data["ok-legacy"])
        self.assertIn("stale", data["ok-legacy"])

    def test_deep_inspection_failure_clamps_health_and_preserves_new_fields(self) -> None:
        now = dt.datetime(2026, 12, 29, 12, 0, tzinfo=dt.timezone.utc)
        t1 = _iso(10, 0)
        t2 = _iso(12, 0)
        prev = {
            "sdk": {
                "last_attempted_check": t1,
                "last_successful_check": t1,
                "last_success": t1,
                "last_meaningful_change": t1,
                "last_successfully_processed_version": "0.1.23",
                "metadata_check_ok": True,
                "deep_inspection_ok": True,
                "deep_inspection_required": True,
                "fallback_events": 0,
                "coverage_completeness": 1.0,
                "health_status": "healthy",
                "status": "ok",
            }
        }
        incoming_meta_ok_deep_fail = {
            "sdk": {
                "last_attempted_check": t2,
                "last_successful_check": t2,
                "last_success": t2,
                "last_meaningful_change": t2,
                "last_successfully_processed_version": "0.1.24",
                "current_observed_version": "0.1.24",
                "metadata_check_ok": True,
                "deep_inspection_ok": False,
                "deep_inspection_required": True,
                "fallback_events": 2,
                "coverage_completeness": 1.0,
                "health_status": "healthy",
                "status": "ok",
                "poll_interval_seconds": 3600,
            }
        }
        merged = health.merge_health(prev, incoming_meta_ok_deep_fail)
        row = merged["sdk"]
        self.assertEqual(row["last_successful_check"], t1)
        self.assertEqual(row["last_success"], t1)
        self.assertEqual(row["last_successfully_processed_version"], "0.1.23")
        self.assertEqual(row["last_meaningful_change"], t1)
        self.assertEqual(row["fallback_events"], 2)
        self.assertTrue(row["metadata_check_ok"])
        self.assertFalse(row["deep_inspection_ok"])
        self.assertTrue(row["deep_inspection_required"])

        summary = health.summarize(merged, now)
        self.assertEqual(summary["sources_ok"], 0)
        self.assertEqual(row["status"], "degraded")
        self.assertEqual(row["health_status"], "degraded")
        self.assertLessEqual(row["coverage_completeness"], 0.5)
        self.assertIn("deep_inspection_failed", row["anomalies"])

        # When metadata_check_ok is False and deep inspection failed -> unavailable & 0.0
        unavail = {
            "eclipse": {
                "last_attempted_check": t2,
                "metadata_check_ok": False,
                "deep_inspection_ok": False,
                "deep_inspection_required": True,
                "fallback_events": 1,
                "coverage_completeness": 1.0,
                "health_status": "healthy",
                "status": "ok",
                "poll_interval_seconds": 86400,
            }
        }
        s2 = health.summarize(unavail, now)
        self.assertEqual(s2["sources_ok"], 0)
        self.assertEqual(unavail["eclipse"]["status"], "failed")
        self.assertEqual(unavail["eclipse"]["health_status"], "unavailable")
        self.assertEqual(unavail["eclipse"]["coverage_completeness"], 0.0)
        self.assertEqual(unavail["eclipse"]["fallback_events"], 1)
        self.assertIn("deep_inspection_failed", unavail["eclipse"]["anomalies"])


class TestEngineCoverageUpgrade(unittest.TestCase):
    def test_authoritative_scanners_and_all_9_new_scanners_registered(self) -> None:
        self.assertIn("antigravity-ide", engine.AUTHORITATIVE_SCANNERS)
        self.assertIn("antigravity-ide", engine.REFRESH_TIMESTAMP_SCANNERS)

        pulse = engine.TrackerEngine()
        expected = {
            "ag_cross_platform_scanner": AntigravityCrossPlatformScanner,
            "ag_apt_scanner": AntigravityAptScanner,
            "ag_sdk_scanner": AntigravitySdkScanner,
            "ag_extensions_scanner": AntigravityExtensionsScanner,
            "ag_jetbrains_scanner": AntigravityJetBrainsScanner,
            "ag_eclipse_scanner": AntigravityEclipseScanner,
            "ag_web_scanner": AntigravityWebScanner,
            "ag_marketplace_scanner": AntigravityMarketplaceScanner,
            "ag_docs_scanner": AntigravityDocsScanner,
            "deepseek_harness_scanner": DeepSeekHarnessScanner,
        }
        self.assertIn("deepseek-harness", engine.EXTENDED_SCANNER_NAMES)
        for attr, cls in expected.items():
            self.assertTrue(hasattr(pulse, attr), f"Missing TrackerEngine.{attr}")
            self.assertIsInstance(getattr(pulse, attr), cls)

    def _run_mocked_engine(
        self,
        stack: contextlib.ExitStack,
        root: Path,
        *,
        ext_env: dict[str, str],
        scanner_returns: dict[str, object] | None = None,
        scanner_health: dict[str, dict] | None = None,
        seen_seed: list[str] | None = None,
        notify_discord: bool = True,
        prior_feed: dict | None = None,
        prior_health: dict | None = None,
    ) -> tuple[dict, list[dict]]:
        docs_data = root / "docs" / "data"
        docs_data.mkdir(parents=True, exist_ok=True)
        (root / "intelligence").mkdir(parents=True, exist_ok=True)
        (root / "seen.json").write_text(json.dumps(seen_seed or ["story-seed"]), encoding="utf-8")
        if prior_feed is not None:
            (root / "feed.json").write_text(json.dumps(prior_feed), encoding="utf-8")
        if prior_health is not None:
            (root / "intelligence" / "source_health.json").write_text(
                json.dumps(prior_health), encoding="utf-8"
            )

        stack.enter_context(
            patch.multiple(
                engine,
                DATA_DIR=root,
                DOCS_DATA_DIR=docs_data,
                FEED_FILE=root / "feed.json",
                DOCS_FEED_FILE=docs_data / "feed.json",
                SEEN_FILE=root / "seen.json",
                SCANNER_RUNS_FILE=root / "runs.json",
            )
        )
        stack.enter_context(patch("tracker.scanners.BASELINES_FILE", root / "source_baselines.json"))
        stack.enter_context(patch.object(engine, "_public_names_snapshot", return_value=[]))
        stack.enter_context(patch.object(engine.novelty, "get_catalog", return_value=ReleasedCatalog({})))
        stack.enter_context(patch.object(engine.pricing_mod, "get_pricing_catalog", return_value=PricingCatalog({})))
        stack.enter_context(patch.object(engine, "reconcile_identities", return_value={}))

        pulse = engine.TrackerEngine()
        stack.enter_context(patch.object(pulse, "intelligence_scanners", []))

        returns = scanner_returns or {}
        hmap = scanner_health or {}
        for attr in EXISTING_SCANNER_ATTRS:
            sc = getattr(pulse, attr)
            if attr in hmap:
                if attr == "native_dist_scanner":
                    sc.last_health_records = dict(hmap[attr])
                else:
                    sc.last_health = dict(hmap[attr])
            stack.enter_context(patch.object(sc, "scan", return_value=returns.get(attr, [])))

        new_attrs = (
            "ag_cross_platform_scanner",
            "ag_apt_scanner",
            "ag_sdk_scanner",
            "ag_extensions_scanner",
            "ag_jetbrains_scanner",
            "ag_eclipse_scanner",
            "ag_web_scanner",
            "ag_marketplace_scanner",
            "ag_docs_scanner",
            "deepseek_harness_scanner",
        )
        for attr in new_attrs:
            sc = getattr(pulse, attr)
            default_ret: object = []
            if attr in ("ag_sdk_scanner", "deepseek_harness_scanner"):
                default_ret = {"status": "healthy", "alerts": [], "health": {}}
            elif attr in ("ag_marketplace_scanner", "ag_docs_scanner"):
                default_ret = {"cards": [], "health": {}}
            if attr in hmap:
                if attr in ("ag_extensions_scanner", "ag_jetbrains_scanner", "ag_eclipse_scanner", "ag_web_scanner"):
                    sc.last_health = dict(hmap[attr])
                elif attr in ("ag_sdk_scanner", "deepseek_harness_scanner"):
                    sc.last_health_records = dict(hmap[attr])
                else:
                    sc.last_health = dict(hmap[attr])
            stack.enter_context(patch.object(sc, "scan", return_value=returns.get(attr, default_ret)))

        delivered: list[dict] = []

        def fake_send(items, **kwargs):
            for it in items:
                delivered.append(dict(it))
            return {it["id"]: f"m-{len(delivered)}" for it in items}

        env = {"DISCORD_WEBHOOK_URL": "https://example.invalid/webhook", **ext_env}
        stack.enter_context(patch.dict(os.environ, env, clear=False))
        stack.enter_context(patch.object(engine, "send_discord_webhook", side_effect=fake_send))

        feed = pulse.run_all_scans(notify_discord=notify_discord, fast_only=False)
        return feed, delivered

    def test_all_9_new_scanners_integrate_and_propagate_10_field_health(self) -> None:
        now_iso = dt.datetime.now(dt.timezone.utc).isoformat()
        t_old = (dt.datetime.now(dt.timezone.utc) - dt.timedelta(hours=3)).isoformat()

        def mk_rec(status: str = "healthy", **kw):
            return build_health_record(
                last_attempted_check=now_iso,
                last_successful_check=now_iso if status == "healthy" else t_old,
                last_meaningful_change=t_old,
                current_observed_version=kw.pop("current_observed_version", "2.0.0"),
                last_successfully_processed_version=kw.pop("last_successfully_processed_version", "2.0.0"),
                consecutive_failures=kw.pop("consecutive_failures", 0),
                error_category=kw.pop("error_category", ""),
                coverage_completeness=kw.pop("coverage_completeness", 1.0),
                baseline_age_seconds=60.0,
                health_status=status,
                anomalies=kw.pop("anomalies", []),
            ).to_dict()

        prior_ide_card = {
            "id": "ag-ide-retained-1",
            "scanner": "antigravity-ide",
            "title": "Retained IDE discovery",
            "models": [{"id": "gemini-4-retained-test", "name": "Gemini 4 Retained Test"}],
            "provider_slug": "google",
            "provider_name": "Google",
            "detected_at": t_old,
        }
        prior_health = {
            "antigravity-ide": {
                "last_success": t_old,
                "last_successful_check": t_old,
                "last_successfully_processed_version": "20261228",
            }
        }
        scanner_returns = {
            "ag_cross_platform_scanner": [
                {
                    "id": "ag-cp-1",
                    "scanner": "antigravity-cross-platform",
                    "title": "Platform skew",
                    "models": [],
                    "detected_at": now_iso,
                }
            ],
            "ag_apt_scanner": [],
            "ag_sdk_scanner": {
                "status": "healthy",
                "alerts": [
                    {
                        "category": "sdk_wheel_change",
                        "subject": "google-antigravity 1.0 -> 1.1",
                        "provider_slug": "google",
                        "provider_name": "Google",
                        "observed_at": now_iso,
                        "wheel_sha256": "a" * 64,
                        "skip_discord": True,
                    }
                ],
                "health": {
                    "antigravity_sdk": mk_rec("healthy"),
                    "pypi:google-antigravity": mk_rec("healthy"),
                    "github:google-antigravity/antigravity-sdk-python": mk_rec("healthy"),
                },
            },
            "ag_extensions_scanner": [
                {
                    "id": "ext-vs-1",
                    "source": "antigravity_vscode_marketplace",
                    "title": "VS Code ext 1.2.3",
                    "observed_at": now_iso,
                    "sha256": "b" * 64,
                    "is_metadata_only_change": True,
                    "should_alert_new_model": False,
                }
            ],
            "ag_jetbrains_scanner": [],
            "ag_eclipse_scanner": [],
            "ag_web_scanner": [
                {
                    "id": "web-boq-1",
                    "source": "antigravity_web_boq",
                    "title": "Boq build",
                    "observed_at": now_iso,
                    "bundle_sha256": "c" * 64,
                    "schema_only": True,
                    "should_alert_new_model": False,
                }
            ],
            "ag_marketplace_scanner": {
                "cards": [
                    {
                        "id": "ag-mp-1",
                        "scanner": "antigravity-marketplace",
                        "title": "Plugin discovered in feed",
                        "classification": "staged_feature",
                        "detected_at": now_iso,
                    }
                ],
                "health": {**mk_rec("healthy"), "subsources": {"official": mk_rec("healthy"), "partner": mk_rec("healthy"), "docs": mk_rec("healthy")}},
            },
            "ag_docs_scanner": {
                "cards": [
                    {
                        "id": "ag-docs-1",
                        "scanner": "antigravity-docs",
                        "title": "Docs updated",
                        "classification": "newly_documented_feature",
                        "detected_at": now_iso,
                    }
                ],
                "health": {**mk_rec("healthy"), "subsources": {"sitemap": mk_rec("healthy")}},
            },
        }
        scanner_health = {
            "ag_ide_scanner": mk_rec(
                "unavailable",
                current_observed_version="20261229",
                last_successfully_processed_version="20261228",
                consecutive_failures=3,
                error_category="network_error",
                coverage_completeness=0.0,
                anomalies=["repeated_network_failure"],
            ),
            "ag_cross_platform_scanner": mk_rec("healthy"),
            "ag_apt_scanner": mk_rec("healthy"),
            "ag_extensions_scanner": {
                "antigravity_vscode_marketplace": mk_rec("healthy"),
                "antigravity_openvsx": mk_rec("degraded", error_category="http_500", consecutive_failures=1, coverage_completeness=0.0),
                "antigravity_visual_studio": mk_rec("healthy"),
            },
            "ag_jetbrains_scanner": {
                "antigravity_jetbrains_35302": mk_rec("healthy"),
                "antigravity_jetbrains_35301": mk_rec("healthy"),
            },
            "ag_eclipse_scanner": {"antigravity_eclipse_p2": mk_rec("healthy")},
            "ag_web_scanner": {"antigravity_web_boq": mk_rec("healthy")},
            "native_dist_scanner": {
                "ios_app_store": mk_rec("healthy"),
                "android_play_store": mk_rec("degraded", error_category="timeout", consecutive_failures=1, coverage_completeness=0.0),
            },
        }

        with tempfile.TemporaryDirectory() as tmpdir, contextlib.ExitStack() as stack:
            feed, delivered = self._run_mocked_engine(
                stack,
                Path(tmpdir),
                ext_env={"MODELPULSE_EXTENDED_SCANNERS": "1", "MODELPULSE_EXTENDED_ALERTS": "0"},
                scanner_returns=scanner_returns,
                scanner_health=scanner_health,
                prior_feed={"cards": [prior_ide_card], "stories": []},
                prior_health=prior_health,
                seen_seed=[
                    "story-seed",
                    engine.STORY_ALERT_VERSION,
                    "ag-ide-retained-1",
                    "story-gemini-4-retained-test",
                    "story-gemini-4-retained-test#evidence:ag-ide-retained-1",
                    "story-gemini-4-retained-test#model:gemini-4-retained-test",
                ],
            )

        # Shadow-mode default keeps all extended scanner cards silent
        self.assertEqual(delivered, [])
        sh = feed["source_health"]
        for name in (
            "antigravity-cross-platform",
            "antigravity-apt-legacy",
            "antigravity-sdk",
            "antigravity-extensions",
            "antigravity-jetbrains",
            "antigravity-eclipse",
            "antigravity-web",
            "antigravity-marketplace",
            "antigravity-docs",
        ):
            self.assertIn(name, sh, f"Missing source_health[{name}]")
            for field in ALL_10_HEALTH_FIELDS:
                self.assertIn(field, sh[name], f"Missing {field} in source_health[{name}]")

        # Failing antigravity-ide must NEVER report ok/healthy or advance baseline/last_success
        ide_h = sh["antigravity-ide"]
        self.assertEqual(ide_h["status"], "failed")
        self.assertEqual(ide_h["health_status"], "unavailable")
        self.assertEqual(ide_h["last_success"], t_old)
        self.assertEqual(ide_h["last_successful_check"], t_old)
        self.assertEqual(ide_h["last_successfully_processed_version"], "20261228")
        self.assertIn("repeated_network_failure", ide_h["anomalies"])
        # Because antigravity-ide failed, its carried authoritative card must remain retained
        self.assertIn("ag-ide-retained-1", {c["id"] for c in feed["cards"]})

        # Partial child failure marks parent degraded
        self.assertEqual(sh["antigravity-extensions"]["status"], "degraded")
        self.assertEqual(sh["antigravity-extensions"]["health_status"], "degraded")
        self.assertEqual(sh["native-distributions"]["status"], "degraded")
        self.assertEqual(sh["native-distributions"]["health_status"], "degraded")

        # Healthy weekly APT remains healthy
        self.assertEqual(sh["antigravity-apt-legacy"]["health_status"], "healthy")
        self.assertEqual(sh["antigravity-sdk"]["health_status"], "healthy")
        self.assertEqual(sh["antigravity-marketplace"]["health_status"], "healthy")
        self.assertEqual(sh["antigravity-docs"]["health_status"], "healthy")

        # Stats carry health_status_counts while keeping legacy keys
        self.assertIn("health_status_counts", feed["stats"])
        self.assertIn("sources_ok", feed["stats"])
        self.assertIn("sources_total", feed["stats"])

        # Cards from dict- and list-returning extended scanners are normalized with skip_discord=True
        by_id = {c["id"]: c for c in feed["cards"]}
        for cid in ("ag-cp-1", "ext-vs-1", "web-boq-1", "ag-mp-1", "ag-docs-1"):
            self.assertIn(cid, by_id)
            self.assertTrue(by_id[cid].get("skip_discord"))
        sdk_cards = [c for c in feed["cards"] if c.get("scanner") == "antigravity-sdk"]
        self.assertEqual(len(sdk_cards), 1)
        self.assertTrue(sdk_cards[0].get("skip_discord"))

    def test_discovery_correlator_cross_surface_dedupe_and_earliest_first_seen(self) -> None:
        t_early = "2026-12-29T08:00:00+00:00"
        t_late = "2026-12-29T10:30:00+00:00"
        cards = [
            {
                "id": "ag-later-sdk",
                "scanner": "antigravity-sdk",
                "title": "Later SDK sighting",
                "models": [{"id": "gemini-4-cobalt-test", "name": "Gemini 4 Cobalt Test"}],
                "detected_at": t_late,
            },
            {
                "id": "ag-early-ide",
                "scanner": "antigravity-ide",
                "title": "Early IDE sighting",
                "models": [{"id": "gemini-4-cobalt-test", "name": "Gemini 4 Cobalt Test"}],
                "detected_at": t_early,
            },
            {
                "id": "ext-later-ovx",
                "scanner": "antigravity-jetbrains",
                "sha256": "d" * 64,
                "title": "Duplicate artifact late",
                "models": [],
                "detected_at": t_late,
            },
            {
                "id": "ext-early-vs",
                "scanner": "antigravity-extensions",
                "sha256": "d" * 64,
                "title": "Original artifact early",
                "models": [],
                "detected_at": t_early,
            },
        ]
        correlator = DiscoveryCorrelator()
        out, changed = engine._correlate_antigravity_cards(cards, correlator)
        self.assertTrue(changed)
        by_id = {c["id"]: c for c in out}

        self.assertFalse(by_id["ag-early-ide"].get("skip_discord", False))
        self.assertEqual(by_id["ag-early-ide"]["first_seen_at"], t_early)
        self.assertEqual(by_id["ag-early-ide"]["first_seen_surface"], "antigravity-ide")

        self.assertTrue(by_id["ag-later-sdk"]["skip_discord"])
        self.assertEqual(by_id["ag-later-sdk"]["first_seen_at"], t_early)
        self.assertEqual(by_id["ag-later-sdk"]["first_seen_surface"], "antigravity-ide")
        self.assertEqual(by_id["ag-later-sdk"]["duplicate_of_surface"], "antigravity-ide")
        self.assertCountEqual(
            by_id["ag-later-sdk"]["correlated_surfaces"],
            ["antigravity-ide", "antigravity-sdk"],
        )

        self.assertFalse(by_id["ext-early-vs"].get("skip_discord", False))
        self.assertTrue(by_id["ext-later-ovx"]["skip_discord"])
        self.assertEqual(by_id["ext-later-ovx"]["first_seen_surface"], "antigravity-extensions")

        # Re-observing the SAME surface must NOT suppress itself as a cross-surface duplicate
        replay = [
            {
                "id": "ag-early-ide",
                "scanner": "antigravity-ide",
                "title": "Early IDE sighting",
                "models": [{"id": "gemini-4-cobalt-test", "name": "Gemini 4 Cobalt Test"}],
                "detected_at": t_late,
            }
        ]
        replay_out, _ = engine._correlate_antigravity_cards(replay, correlator)
        self.assertFalse(replay_out[0].get("skip_discord", False))
        self.assertEqual(replay_out[0]["first_seen_at"], t_early)

    def test_backfill_and_skip_discord_strictly_suppressed(self) -> None:
        now_iso = dt.datetime.now(dt.timezone.utc).isoformat()
        backfill_card = {
            "id": "bf-card-1",
            "scanner": "live-api-diff",
            "title": "Backfill release",
            "models": [{"id": "gemini-4-backfill-only", "name": "Gemini 4 Backfill Only"}],
            "provider_slug": "google",
            "provider_name": "Google",
            "detected_at": now_iso,
            "backfill": True,
        }
        skip_card = {
            "id": "skip-card-1",
            "scanner": "live-api-diff",
            "title": "Muted release",
            "models": [{"id": "gemini-4-muted-only", "name": "Gemini 4 Muted Only"}],
            "provider_slug": "google",
            "provider_name": "Google",
            "detected_at": now_iso,
            "skip_discord": True,
        }
        with tempfile.TemporaryDirectory() as tmpdir, contextlib.ExitStack() as stack:
            feed, delivered = self._run_mocked_engine(
                stack,
                Path(tmpdir),
                ext_env={"MODELPULSE_EXTENDED_SCANNERS": "0"},
                scanner_returns={"high_alpha_scanner": [backfill_card, skip_card]},
                notify_discord=True,
            )
        self.assertEqual(delivered, [])
        self.assertIn("bf-card-1", {c["id"] for c in feed["cards"]})
        self.assertIn("skip-card-1", {c["id"] for c in feed["cards"]})

    def test_shadow_mode_blocks_all_9_new_scanners_and_backfill_from_alerting(self) -> None:
        now_iso = dt.datetime.now(dt.timezone.utc).isoformat()

        def _alertable(cid: str, scanner: str, model_id: str) -> dict:
            return {
                "id": cid,
                "scanner": scanner,
                "title": f"Alertable {model_id}",
                "classification": "new_model_checkpoint",
                "should_alert_new_model": True,
                "skip_discord": False,
                "models": [{"id": model_id, "name": model_id}],
                "provider_slug": "google",
                "provider_name": "Google",
                "detected_at": now_iso,
            }

        scanner_returns = {
            "high_alpha_scanner": [{**_alertable("bf-shadow", "live-api-diff", "gemini-4-shadow-bf"), "backfill": True}],
            "ag_cross_platform_scanner": [_alertable("cp-shadow", "antigravity-cross-platform", "gemini-4-shadow-cp")],
            "ag_apt_scanner": [_alertable("apt-shadow", "antigravity-apt-legacy", "gemini-4-shadow-apt")],
            "ag_sdk_scanner": {
                "status": "healthy",
                "alerts": [_alertable("sdk-shadow", "antigravity-sdk", "gemini-4-shadow-sdk")],
                "health": {},
            },
            "ag_extensions_scanner": [_alertable("ext-shadow", "antigravity-extensions", "gemini-4-shadow-ext")],
            "ag_jetbrains_scanner": [_alertable("jb-shadow", "antigravity-jetbrains", "gemini-4-shadow-jb")],
            "ag_eclipse_scanner": [_alertable("ecl-shadow", "antigravity-eclipse", "gemini-4-shadow-ecl")],
            "ag_web_scanner": [_alertable("web-shadow", "antigravity-web", "gemini-4-shadow-web")],
            "ag_marketplace_scanner": {
                "cards": [_alertable("mp-shadow", "antigravity-marketplace", "gemini-4-shadow-mp")],
                "health": {},
            },
            "ag_docs_scanner": {
                "cards": [_alertable("docs-shadow", "antigravity-docs", "gemini-4-shadow-docs")],
                "health": {},
            },
            "deepseek_harness_scanner": {
                "status": "healthy",
                "alerts": [_alertable("dsh-shadow", "deepseek-harness", "deepseek-v5-shadow-rc")],
                "health": {
                    "deepseek-harness": build_health_record(
                        last_attempted_check=now_iso,
                        last_successful_check=now_iso,
                        current_observed_version="dsh-v0.4.0-rc.2",
                        last_successfully_processed_version="dsh-v0.4.0-rc.2",
                        health_status="healthy",
                    ).to_dict(),
                    "github:deepseek-ai/deepseek-harness": build_health_record(
                        last_attempted_check=now_iso,
                        last_successful_check=now_iso,
                        current_observed_version="dsh-v0.4.0-rc.2",
                        last_successfully_processed_version="dsh-v0.4.0-rc.2",
                        health_status="healthy",
                    ).to_dict(),
                    "npm:@deepseek-ai/dsh": build_health_record(
                        last_attempted_check=now_iso,
                        last_successful_check=now_iso,
                        current_observed_version="0.4.0-rc.2",
                        last_successfully_processed_version="0.4.0-rc.2",
                        health_status="healthy",
                    ).to_dict(),
                },
            },
        }
        with tempfile.TemporaryDirectory() as tmpdir, contextlib.ExitStack() as stack:
            feed, delivered = self._run_mocked_engine(
                stack,
                Path(tmpdir),
                ext_env={"MODELPULSE_EXTENDED_SCANNERS": "1", "MODELPULSE_EXTENDED_ALERTS": "0"},
                scanner_returns=scanner_returns,
                notify_discord=True,
            )
            disk_sh = json.loads((Path(tmpdir) / "intelligence" / "source_health.json").read_text(encoding="utf-8"))
        self.assertEqual(len(delivered), 0)
        by_id = {c["id"]: c for c in feed["cards"]}
        for cid in (
            "bf-shadow",
            "cp-shadow",
            "apt-shadow",
            "sdk-shadow",
            "ext-shadow",
            "jb-shadow",
            "ecl-shadow",
            "web-shadow",
            "mp-shadow",
            "docs-shadow",
            "dsh-shadow",
        ):
            self.assertIn(cid, by_id)
            if cid != "bf-shadow":
                self.assertTrue(by_id[cid].get("skip_discord"), f"{cid} was not suppressed")
        self.assertIn("deepseek-harness", disk_sh)
        dsh_h = disk_sh["deepseek-harness"]
        for field in ALL_10_HEALTH_FIELDS:
            self.assertIn(field, dsh_h)
        self.assertEqual(dsh_h["health_status"], "healthy")
        self.assertEqual(
            set(dsh_h.get("subsources", {}).keys()),
            {"github:deepseek-ai/deepseek-harness", "npm:@deepseek-ai/dsh"},
        )
        for sub in dsh_h["subsources"].values():
            for field in ALL_10_HEALTH_FIELDS:
                self.assertIn(field, sub)

    def test_extended_scanners_flag_zero_cleanly_rolls_back_all_9(self) -> None:
        new_attrs = (
            "ag_cross_platform_scanner",
            "ag_apt_scanner",
            "ag_sdk_scanner",
            "ag_extensions_scanner",
            "ag_jetbrains_scanner",
            "ag_eclipse_scanner",
            "ag_web_scanner",
            "ag_marketplace_scanner",
            "ag_docs_scanner",
            "deepseek_harness_scanner",
        )
        with tempfile.TemporaryDirectory() as tmpdir, contextlib.ExitStack() as stack:
            root = Path(tmpdir)
            docs_data = root / "docs" / "data"
            docs_data.mkdir(parents=True, exist_ok=True)
            (root / "intelligence").mkdir(parents=True, exist_ok=True)
            (root / "seen.json").write_text(json.dumps(["story-seed"]), encoding="utf-8")
            stack.enter_context(
                patch.multiple(
                    engine,
                    DATA_DIR=root,
                    DOCS_DATA_DIR=docs_data,
                    FEED_FILE=root / "feed.json",
                    DOCS_FEED_FILE=docs_data / "feed.json",
                    SEEN_FILE=root / "seen.json",
                    SCANNER_RUNS_FILE=root / "runs.json",
                )
            )
            stack.enter_context(patch("tracker.scanners.BASELINES_FILE", root / "source_baselines.json"))
            stack.enter_context(patch.object(engine, "_public_names_snapshot", return_value=[]))
            stack.enter_context(patch.object(engine.novelty, "get_catalog", return_value=ReleasedCatalog({})))
            stack.enter_context(patch.object(engine.pricing_mod, "get_pricing_catalog", return_value=PricingCatalog({})))
            stack.enter_context(patch.object(engine, "reconcile_identities", return_value={}))
            pulse = engine.TrackerEngine()
            stack.enter_context(patch.object(pulse, "intelligence_scanners", []))
            for attr in EXISTING_SCANNER_ATTRS:
                stack.enter_context(patch.object(getattr(pulse, attr), "scan", return_value=[]))
            mocks = {
                attr: stack.enter_context(
                    patch.object(getattr(pulse, attr), "scan", side_effect=AssertionError(f"{attr} should not run"))
                )
                for attr in new_attrs
            }
            stack.enter_context(patch.dict(os.environ, {"MODELPULSE_EXTENDED_SCANNERS": "0"}, clear=False))
            feed = pulse.run_all_scans(notify_discord=False, fast_only=False)
        for attr, m in mocks.items():
            m.assert_not_called()
        for name in engine.EXTENDED_SCANNER_NAMES:
            self.assertNotIn(name, feed["source_health"])

    def test_docs_scanner_default_snapshot_dir_is_in_gitignored_cache(self) -> None:
        pulse = engine.TrackerEngine()
        snap_root = Path(pulse.ag_docs_scanner.snapshots.root_dir)
        self.assertIn(".cache", snap_root.parts)
        self.assertNotIn("data", snap_root.parts)

    def test_model_tracker_workflow_shadow_mode_and_ide_cold_seed(self) -> None:
        import yaml

        wf_path = Path(__file__).resolve().parents[1] / ".github" / "workflows" / "model-tracker.yml"
        wf = yaml.safe_load(wf_path.read_text(encoding="utf-8"))
        self.assertIsInstance(wf, dict)
        # Note: PyYAML parses bare YAML `on:` key as boolean True in YAML 1.1
        on_section = wf.get("on") if "on" in wf else wf.get(True)
        self.assertIsInstance(on_section, dict)
        inputs = on_section["workflow_dispatch"]["inputs"]
        self.assertIn("ide_cold_seed", inputs)
        self.assertEqual(inputs["ide_cold_seed"]["type"], "boolean")
        self.assertIs(inputs["ide_cold_seed"]["default"], False)

        steps = wf["jobs"]["scan-and-publish"]["steps"]
        step_ids = {s.get("id"): s for s in steps if s.get("id")}
        daemon_env = step_ids["daemon"]["env"]
        self.assertEqual(str(daemon_env["MODELPULSE_EXTENDED_SCANNERS"]), "1")
        self.assertEqual(str(daemon_env["MODELPULSE_EXTENDED_ALERTS"]), "0")

        ide_steps = [s for s in steps if "ide_cold_seed" in str(s.get("if", ""))]
        self.assertEqual(len(ide_steps), 1)
        ide_step = ide_steps[0]
        self.assertEqual(str(ide_step["env"]["MODELPULSE_EXTENDED_SCANNERS"]), "1")
        self.assertEqual(str(ide_step["env"]["MODELPULSE_EXTENDED_ALERTS"]), "0")
        self.assertIn("skip_discord=True", ide_step["run"])
        self.assertIn("backfill=True", ide_step["run"])
        self.assertLess(steps.index(ide_step), steps.index(step_ids["daemon"]))
        raw_wf = wf_path.read_text(encoding="utf-8")
        self.assertNotIn("git add -A", raw_wf)

    def test_reentrant_scan_overlap_lock_is_safe_and_creates_lockfile(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            target = Path(tmpdir) / "scanner_runs.json"
            with engine._reentrant_scan_overlap_lock(target, scope="scan_full"):
                # Re-entrant acquisition in same thread must not deadlock on Windows msvcrt
                with engine._reentrant_scan_overlap_lock(target, scope="scan_full"):
                    lock_file = Path(tmpdir) / ".locks" / "scanner_runs.json.scan_full"
                    self.assertTrue(lock_file.exists())
                self.assertTrue(lock_file.exists())
            # Also confirm run_all_scans can run inside an outer held lock without deadlock
            with contextlib.ExitStack() as stack:
                stack.enter_context(engine._reentrant_scan_overlap_lock(target, scope="scan_full"))
                feed, _ = self._run_mocked_engine(
                    stack,
                    Path(tmpdir),
                    ext_env={"MODELPULSE_EXTENDED_SCANNERS": "0"},
                    notify_discord=False,
                )
                self.assertIn("stats", feed)


if __name__ == "__main__":
    unittest.main()
