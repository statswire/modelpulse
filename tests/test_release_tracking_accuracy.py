import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from tracker import scanners as sc_mod
from tracker.antigravity_docs import parse_releases_json
from tracker.artifact_extractor import FetchResponse


class ReleaseTrackingAccuracyTests(unittest.TestCase):
    def _fake_head_resp(self, headers: dict):
        resp = MagicMock()
        resp.headers = headers
        resp.__enter__.return_value = resp
        resp.__exit__.return_value = False
        return resp

    def test_parse_releases_json_preserves_official_release_dates(self) -> None:
        raw = json.dumps({
            "contentHash": "sha256:volatile",
            "products": ["hub", "cli"],
            "latest": {
                "hub": {"version": "2.43.1", "date": "2026-12-24", "isPatch": True},
                "cli": {"version": "1.6.6", "date": "2026-12-30"},
            },
            "releases": [
                {"version": "2.43.0", "date": "2026-12-22"},
            ],
        }).encode("utf-8")
        parsed = parse_releases_json(raw)
        self.assertEqual(parsed["latest"]["hub"], "2.43.1")
        self.assertEqual(parsed["latest_dates"]["hub"], "2026-12-24")
        self.assertEqual(parsed["latest_dates"]["cli"], "2026-12-30")
        self.assertEqual(parsed["version_dates"]["2.43.1"], "2026-12-24")
        self.assertEqual(parsed["version_dates"]["2.43.0"], "2026-12-22")

    def test_desktop_2430_to_2431_replay_advances_baseline_without_false_alert(self) -> None:
        """Replay Dec 24 Desktop 2.43.0 -> 2.43.1 feature-less patch across runner restarts."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            bl_file = tmp / "source_baselines.json"
            cache_dir = tmp / "cache"
            cache_dir.mkdir()

            # Pre-seed Dec 22 baseline (2.43.0) + historical lifecycle first-seen record
            seed_baselines = {
                "ag_stable_seen_features": {
                    "latest_version": "2.43.0",
                    "tokens": ["VOICE_ISH"],
                    "proto_tokens": [],
                    "cfg_tokens": [],
                    "latest_card": {
                        "id": "cli-insights-antigravity-hub-2.42.0-2.43.0",
                        "cli_insights": True,
                        "new_version": "2.43.0",
                        "detected_at": "2026-12-22T21:57:11+00:00",
                    },
                },
                "antigravity_lifecycle": {
                    "gemini-4-neon": {
                        "channels": {
                            "stable": {
                                "version": "2.42.0",
                                "published_at": "2026-12-15T00:00:00+00:00",
                                "binary_url": "https://example/2.42.0",
                            }
                        }
                    }
                },
            }
            bl_file.write_text(json.dumps(seed_baselines), encoding="utf-8")

            # Seed existing valid legacy rodata cache for 2.43.0 to confirm cache preservation
            (cache_dir / "ag_rodata_full_2.43.0.bin").write_bytes(b"gemini-4-neon\x00VOICE_ISH\x00")

            builds = [
                {
                    "version": "1.0.20261230010045 (Insiders)",
                    "raw_version": "1.0.20261230010045",
                    "channel": "insiders",
                    "binary_url": "https://example/insiders/30010045/ls",
                    "feed_url": "https://example/insiders.yml",
                },
                {
                    "version": "2.43.1",
                    "channel": "stable",
                    "execution_id": "4643048328658944",
                    "binary_url": "https://example/stable/2.43.1-4643048328658944/ls",
                    "feed_url": "https://example/releases",
                },
                {
                    "version": "2.43.0",
                    "channel": "stable",
                    "execution_id": "5263520628080640",
                    "binary_url": "https://example/stable/2.43.0-5263520628080640/ls",
                    "feed_url": "https://example/releases",
                },
            ]

            head_map = {
                "https://example/stable/2.43.1-4643048328658944/ls": {
                    "Last-Modified": "Thu, 24 Dec 2026 02:55:03 GMT",
                    "ETag": '"etag-2431-v1"',
                    "x-goog-generation": "1798080903210583",
                    "x-goog-metageneration": "1",
                    "Content-Length": "284931048",
                },
                "https://example/stable/2.43.0-5263520628080640/ls": {
                    "Last-Modified": "Tue, 22 Dec 2026 21:57:11 GMT",
                    "ETag": '"etag-2430-v1"',
                    "x-goog-generation": "1797976631658563",
                    "x-goog-metageneration": "1",
                    "Content-Length": "284931048",
                },
                "https://example/insiders/30010045/ls": {
                    "Last-Modified": "Wed, 30 Dec 2026 03:12:14 GMT",
                    "ETag": '"etag-ins-3001"',
                    "x-goog-generation": "1798600334000000",
                    "x-goog-metageneration": "1",
                    "Content-Length": "290000000",
                },
            }

            releases_json_bytes = json.dumps({
                "products": ["hub"],
                "latest": {"hub": {"version": "2.43.1", "date": "2026-12-24"}},
                "releases": [{"version": "2.43.0", "date": "2026-12-22"}],
            }).encode("utf-8")

            rollout_stage = {"body": b"Antigravity Hub auto updater is running. Stable Version: 2.43.1. Rolled out to 25%"}

            def fake_get_conditional(url, etag=None, last_modified=None, **kwargs):
                if "releases.json" in url:
                    return FetchResponse(ok=True, status=200, url=url, body=releases_json_bytes, etag='"r1"')
                return FetchResponse(ok=True, status=200, url=url, body=rollout_stage["body"], etag='"u1"')

            def fake_urlopen(req, timeout=10):
                return self._fake_head_resp(head_map[req.full_url])

            rodata_fetches = []

            def fake_extract_rodata(url, **kwargs):
                rodata_fetches.append(url)
                return b"gemini-4-neon\x00VOICE_ISH\x00"

            with patch.object(sc_mod, "BASELINES_FILE", bl_file), \
                 patch.object(sc_mod, "CACHE_DIR", cache_dir), \
                 patch("urllib.request.urlopen", side_effect=fake_urlopen), \
                 patch.object(sc_mod, "extract_elf_rodata_full", side_effect=fake_extract_rodata):

                # --- Run 1: Partial rollout (25%) of 2.43.1 ---
                sc1 = sc_mod.AntigravityDesktopScanner()
                with patch.object(sc1, "list_available_builds", return_value=[dict(b) for b in builds]), \
                     patch.object(sc1.fetcher, "get_conditional", side_effect=fake_get_conditional):
                    cards1 = sc1.scan()

                # Existing 2.43.0 legacy cache was reused (not re-fetched!)
                self.assertNotIn("https://example/stable/2.43.0-5263520628080640/ls", rodata_fetches)
                # No new Dec 30 release card generated for 2.43.1 (only carried 2.43.0 feature card)
                new_2431_cards = [c for c in cards1 if c.get("new_version") == "2.43.1"]
                self.assertEqual(new_2431_cards, [])

                bl_after1 = json.loads(bl_file.read_text(encoding="utf-8"))
                st_seen = bl_after1["ag_stable_seen_features"]
                # Processed baseline advanced to 2.43.1 while last_feature_card_version stays 2.43.0!
                self.assertEqual(st_seen["last_scanned_version"], "2.43.1")
                self.assertEqual(st_seen["latest_version"], "2.43.1")
                self.assertEqual(st_seen["last_successfully_processed_version"], "2.43.1")
                self.assertEqual(st_seen["last_feature_card_version"], "2.43.0")

                # Independent Stable & Insiders health reported
                dh = bl_after1["ag_desktop_health"]
                self.assertEqual(dh["stable_observed_version"], "2.43.1")
                self.assertEqual(dh["stable_processed_version"], "2.43.1")
                self.assertEqual(dh["insiders_observed_version"], "1.0.20261230010045 (Insiders)")
                self.assertEqual(dh["insiders_processed_version"], "1.0.20261230010045 (Insiders)")
                self.assertEqual(dh["channels"]["stable"]["official_release_date"], "2026-12-24")
                self.assertEqual(dh["channels"]["stable"]["published_at"], "2026-12-24T02:55:03+00:00")
                self.assertEqual(dh["channels"]["stable"]["rollout_percent"], 25.0)
                self.assertFalse(dh["channels"]["stable"]["is_full_rollout"])

                # 4 separate timestamps & historical first_seen preserved
                id_2431 = bl_after1["ag_desktop_build_identities"]["stable"]["2.43.1"]
                orig_first_seen = id_2431["first_seen_at"]
                self.assertTrue(orig_first_seen)
                self.assertEqual(id_2431["published_at"], "2026-12-24T02:55:03+00:00")
                self.assertEqual(id_2431["official_release_date"], "2026-12-24")
                self.assertEqual(bl_after1["ag_desktop_rollout_state"]["versions"]["2.43.1"]["last_event_type"], "partial_rollout")
                self.assertEqual(
                    bl_after1["antigravity_lifecycle"]["gemini-4-neon"]["channels"]["stable"]["version"],
                    "2.42.0",
                )

                # --- Run 2 (simulated runner restart): Full rollout (100%) tracked separately ---
                rollout_stage["body"] = b"Antigravity Hub auto updater is running. Stable Version: 2.43.1. Rolled out to 100%"
                sc2 = sc_mod.AntigravityDesktopScanner()
                with patch.object(sc2, "list_available_builds", return_value=[dict(b) for b in builds]), \
                     patch.object(sc2.fetcher, "get_conditional", side_effect=fake_get_conditional):
                    sc2.scan()

                bl_after2 = json.loads(bl_file.read_text(encoding="utf-8"))
                rv2 = bl_after2["ag_desktop_rollout_state"]["versions"]["2.43.1"]
                self.assertEqual(rv2["last_event_type"], "full_rollout")
                self.assertTrue(rv2["is_full_rollout"])
                self.assertTrue(rv2["partial_rollout_at"])
                self.assertTrue(rv2["full_rollout_at"])
                self.assertEqual(bl_after2["ag_desktop_build_identities"]["stable"]["2.43.1"]["first_seen_at"], orig_first_seen)

                # --- Run 3 (simulated runner restart): Same-version rebuild (new execution_id & generation) ---
                rodata_fetches.clear()
                rebuilt_builds = [dict(b) for b in builds]
                rebuilt_builds[1]["execution_id"] = "9999999999999999"
                rebuilt_builds[1]["binary_url"] = "https://example/stable/2.43.1-9999999999999999/ls"
                head_map["https://example/stable/2.43.1-9999999999999999/ls"] = {
                    "Last-Modified": "Wed, 30 Dec 2026 09:00:00 GMT",
                    "ETag": '"etag-2431-v2-rebuilt"',
                    "x-goog-generation": "1798621200000000",
                    "x-goog-metageneration": "1",
                    "Content-Length": "284935000",
                }
                sc3 = sc_mod.AntigravityDesktopScanner()
                with patch.object(sc3, "list_available_builds", return_value=rebuilt_builds), \
                     patch.object(sc3.fetcher, "get_conditional", side_effect=fake_get_conditional):
                    cards3 = sc3.scan()

                # Rebuild bypassed stale 2.43.1 cache and re-fetched fresh rodata!
                self.assertIn("https://example/stable/2.43.1-9999999999999999/ls", rodata_fetches)
                bl_after3 = json.loads(bl_file.read_text(encoding="utf-8"))
                id3 = bl_after3["ag_desktop_build_identities"]["stable"]["2.43.1"]
                self.assertEqual(id3["rebuild_count"], 1)
                self.assertEqual(id3["rebuilds"][0]["prev_execution_id"], "4643048328658944")
                self.assertEqual(id3["rebuilds"][0]["new_execution_id"], "9999999999999999")
                # Historical first_seen_at untouched
                self.assertEqual(id3["first_seen_at"], orig_first_seen)
                self.assertEqual(bl_after3["ag_desktop_rollout_state"]["versions"]["2.43.1"]["last_event_type"], "same_version_rebuild")
                # No un-suppressed duplicate release alert emitted for the rebuild
                for c in cards3:
                    if c.get("new_version") == "2.43.1":
                        self.assertTrue(c.get("is_same_version_rebuild"))
                        self.assertTrue(c.get("skip_discord"))

    def test_failed_metadata_request_never_uses_now_and_suppresses_alert(self) -> None:
        """Failed HEAD on cold cache must return '' (not now()) and mark cards timestamp_invalid + skip_discord."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            bl_file = tmp / "source_baselines.json"
            cache_dir = tmp / "cache"
            cache_dir.mkdir()
            bl_file.write_text("{}", encoding="utf-8")

            old_b = {"version": "2.43.0", "channel": "stable", "execution_id": "111", "binary_url": "https://example/old", "feed_url": "https://example/f"}
            new_b = {"version": "2.43.1", "channel": "stable", "execution_id": "222", "binary_url": "https://example/new", "feed_url": "https://example/f"}

            with patch.object(sc_mod, "BASELINES_FILE", bl_file), \
                 patch.object(sc_mod, "CACHE_DIR", cache_dir), \
                 patch("urllib.request.urlopen", side_effect=OSError("network down")):
                sc = sc_mod.AntigravityDesktopScanner()
                ts = sc.get_build_timestamp(new_b)
                self.assertEqual(ts, "")

                with patch.object(sc, "get_models_for_build", side_effect=[{"gemini-4-neon"}, {"gemini-4-neon", "gemini-4-krypton"}]):
                    cards = sc.diff_two_builds(old_b, new_b)
                self.assertEqual(len(cards), 1)
                self.assertEqual(cards[0]["detected_at"], "")
                self.assertTrue(cards[0]["publication_time_unknown"])
                self.assertTrue(cards[0]["timestamp_invalid"])
                self.assertTrue(cards[0]["skip_discord"])

    def test_incomplete_inspection_does_not_advance_processed_baseline(self) -> None:
        """If Stable .rodata inspection fails, Stable processed version stays at 2.43.0 while Insiders still advances."""
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            bl_file = tmp / "source_baselines.json"
            cache_dir = tmp / "cache"
            cache_dir.mkdir()
            bl_file.write_text(json.dumps({
                "ag_stable_seen_features": {
                    "latest_version": "2.43.0",
                    "last_successfully_processed_version": "2.43.0",
                    "last_scanned_version": "2.43.0",
                },
            }), encoding="utf-8")

            builds = [
                {"version": "1.0.20261230010045 (Insiders)", "raw_version": "1.0.20261230010045", "channel": "insiders", "binary_url": "https://example/ins", "feed_url": "https://example/i"},
                {"version": "2.43.1", "channel": "stable", "execution_id": "4643", "binary_url": "https://example/2431", "feed_url": "https://example/r"},
                {"version": "2.43.0", "channel": "stable", "execution_id": "5263", "binary_url": "https://example/2430", "feed_url": "https://example/r"},
            ]

            def fake_extract(url, **kwargs):
                if "2431" in url:
                    return b""  # Incomplete / failed rodata extraction for Stable 2.43.1
                return b"gemini-4-neon\x00"

            with patch.object(sc_mod, "BASELINES_FILE", bl_file), \
                 patch.object(sc_mod, "CACHE_DIR", cache_dir), \
                 patch("urllib.request.urlopen", side_effect=OSError("no head")), \
                 patch.object(sc_mod, "extract_elf_rodata_full", side_effect=fake_extract):
                sc = sc_mod.AntigravityDesktopScanner()
                with patch.object(sc, "list_available_builds", return_value=builds), \
                     patch.object(sc.fetcher, "get_conditional", return_value=FetchResponse(ok=False, status=0, url="", error="offline")):
                    sc.scan()

            bl = json.loads(bl_file.read_text(encoding="utf-8"))
            # Stable processed baseline MUST NOT advance to 2.43.1
            self.assertEqual(bl["ag_stable_seen_features"]["last_successfully_processed_version"], "2.43.0")
            self.assertEqual(bl["ag_desktop_health"]["stable_observed_version"], "2.43.1")
            self.assertEqual(bl["ag_desktop_health"]["stable_processed_version"], "2.43.0")
            self.assertFalse(bl["ag_desktop_health"]["channels"]["stable"]["complete"])
            # Insiders processed independently and succeeded
            self.assertEqual(bl["ag_desktop_health"]["insiders_observed_version"], "1.0.20261230010045 (Insiders)")
            self.assertEqual(bl["ag_desktop_health"]["insiders_processed_version"], "1.0.20261230010045 (Insiders)")
            self.assertTrue(bl["ag_desktop_health"]["channels"]["insiders"]["complete"])


if __name__ == "__main__":
    unittest.main()
