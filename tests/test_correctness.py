"""Offline acceptance cases for durable observations and reversible projections."""
import datetime as dt
from dataclasses import replace
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from tracker import engine, health, identity, model_pages, scanners, stories
from tracker.intelligence import IdentityLedger
from tracker.novelty import ReleasedCatalog
from tracker.pricing import PricingCatalog

NOW = dt.datetime(2026, 12, 17, 18, tzinfo=dt.timezone.utc)
STAMP = NOW.isoformat()


def project(cards, associations=None):
    return stories.build_stories(cards, ReleasedCatalog({}), NOW, PricingCatalog({}), associations=associations)


def card(identifier, scanner="openrouter", owner="lab", **extra):
    return {"id": f"{scanner}-{owner}-{identifier}", "title": identifier,
            "models": [{"id": identifier, "name": identifier}], "scanner": scanner,
            "provider_slug": owner, "detected_at": STAMP, **extra}


class BillingTests(unittest.TestCase):
    def test_nonterminal_duplicate_can_recover_but_never_commits_early(self):
        scanner = scanners.HighAlphaLeakChannelsScanner()
        service = scanner.VERTEX_BILLING_SERVICE_ID

        def page(cursor, sku, price="2 USD"):
            data = [cursor, [[service, "Vertex AI", [[sku, "Gemini 4 Neon", [], [price]]]]]]
            return io.BytesIO(json.dumps([["wrb.fr", "jBDUmc", json.dumps(data)]]).encode())

        for response in (io.BytesIO(b"bad"), page("A", "B"), page("B", "B", "3 USD"),
                         page(12, "C"), page("B", "C")):
            with self.subTest(response=response), patch("urllib.request.urlopen", side_effect=[page("A", "B"), response]):
                with self.assertRaises(ValueError):
                    scanner._fetch_keyless_query_pages("https://example.invalid/", "test", "q", {service}, 2)
        with patch("urllib.request.urlopen", side_effect=[page("A", "B"), page("B", "B"), page("", "C")]):
            rows = scanner._fetch_keyless_query_pages("https://example.invalid/", "test", "q", {service}, 3)
        self.assertEqual([r["skuId"] for r in rows], ["B", "C"])

    def test_invalid_http_cannot_advance_even_existing_exact_family(self):
        scanner = scanners.HighAlphaLeakChannelsScanner()
        for headers in ({"Age": "301"}, {"Content-Length": "98"}, {"Retry-After": "10"}, {"Content-Range": "bytes 1-5/10"}):
            response = io.BytesIO(b"{}")
            response.headers = headers
            with self.subTest(headers=headers), patch("urllib.request.urlopen", return_value=response):
                with self.assertRaises(scanners.IncompleteBilling):
                    scanners._billing_body(response)
        old = {"cloud_billing_skus": {"seen_model_families": ["gemini-4-neon"]}}
        row = {"skuId": "x", "rawDescription": "Gemini 4 Helium Global Text Input - Online Predictions"}
        with patch.object(scanner, "_fetch_keyless_public_skus", side_effect=[[row], [dict(row, skuId="y")]]):
            self.assertEqual(scanner._scan_public_cloud_billing_skus(old, set()), ([], False))
        self.assertEqual(old, {"cloud_billing_skus": {"seen_model_families": ["gemini-4-neon"]}})

    def test_http_rate_limit_and_stale_date_stop_pagination(self):
        scanner = scanners.HighAlphaLeakChannelsScanner()
        for headers, status in (({}, 429), ({"Date": "Mon, 01 Jan 2024 00:00:01 GMT"}, 200)):
            response = io.BytesIO(b"{}")
            response.headers = headers
            response.status = status
            with patch("urllib.request.urlopen", return_value=response) as fetch:
                with self.assertRaises(scanners.IncompleteBilling):
                    scanner._fetch_keyless_query_pages("https://example.invalid/", "test", "q", set(), 2)
                fetch.assert_called_once()


class StorageTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "baseline.json"
        switch = patch.object(scanners, "BASELINES_FILE", self.path)
        switch.start()
        self.addCleanup(switch.stop)
        scanners._save_baselines({"price": 10, "openrouter_models_v2": ["A"], "foo_checked_at": STAMP})

    def test_stale_price_delete_and_regressing_clock_fail_atomically(self):
        first = scanners._load_baselines()
        latest = scanners._load_baselines()
        latest["price"] = 20
        scanners._save_baselines(latest)
        first["extra"] = "not committed"
        first["price"] = 5
        with self.assertRaises(scanners.BaselineConflict):
            scanners._save_baselines(first)
        del first["price"]
        with self.assertRaises(scanners.BaselineConflict):
            scanners._save_baselines(first)
        stale = scanners._load_baselines()
        stale["foo_checked_at"] = "2026-12-17T19:00:00+05:30"
        with self.assertRaises(scanners.BaselineConflict):
            scanners._save_baselines(stale)
        self.assertEqual(scanners._load_baselines(), latest)

    def test_conflicting_processes_then_interrupted_replace(self):
        program = """
import sys, os
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from tracker import scanners as s
s.BASELINES_FILE = Path(sys.argv[2])
state = s._load_baselines()
state['openrouter_models_v2'].append(sys.argv[3])
print('ready', flush=True)
input()
if sys.argv[3] == 'interrupt':
    os.replace = lambda *a: os._exit(27)
s._save_baselines(state)
"""
        def child(label):
            return subprocess.Popen([sys.executable, "-I", "-B", "-c", program,
                                     str(Path(__file__).resolve().parents[1]), str(self.path), label],
                                    stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)

        with child("B") as slow, child("C") as fast:
            try:
                for proc in (slow, fast):
                    self.assertEqual(proc.stdout.readline().strip(), "ready")
                for proc in (fast, slow):
                    proc.communicate("\n", timeout=20)
                    self.assertEqual(proc.returncode, 0)
            finally:
                for proc in (fast, slow):
                    if proc.poll() is None:
                        proc.kill()
        with child("interrupt") as crash:
            crash.communicate("\n", timeout=20)
            self.assertEqual(crash.returncode, 27)
        recovered = scanners._load_baselines()
        self.assertEqual(recovered["openrouter_models_v2"], ["A", "B", "C"])
        recovered["price"] = 25
        scanners._save_baselines(recovered)
        self.assertEqual(scanners._load_baselines()["price"], 25)

    def test_router_250_new_rows_survive_restart_and_acknowledgement(self):
        scanner = scanners.KimiCodeAndRouterScanner()
        initial = [f"lab/base-{n}" for n in range(60)]
        state = scanners._load_baselines()
        state.update(openrouter_models_v2=initial, openrouter_frontend_models=initial,
                     openrouter_all_modalities_seeded=True)
        scanners._save_baselines(state)
        def payload(url, **kwargs):
            prefix = "front" if url == scanner.OPENROUTER_FRONTEND_URL else "model"
            return {"data": [{"id": mid, "name": mid, "slug": mid}
                             for mid in initial + [f"lab/{prefix}-{n}" for n in range(125)]]}
        with patch.object(scanners, "_http_get_json", side_effect=payload):
            additions = scanner.scan_openrouter_only()
            self.assertEqual(len(additions), 250)
            self.assertEqual(scanners.KimiCodeAndRouterScanner().scan_openrouter_only(), [])
        pending = scanners.pending_discoveries()
        self.assertEqual(set(pending), {c["id"] for c in additions})
        scanners.acknowledge_discoveries(dict(list(pending.items())[:20]))
        self.assertEqual(len(scanners.pending_discoveries()), 230)
        scanners.acknowledge_discoveries(pending)
        self.assertEqual(scanners.pending_discoveries(), {})

    def test_router_malformed_late_row_does_not_consume_batch(self):
        scanner = scanners.KimiCodeAndRouterScanner()
        state = {"openrouter_models_v2": ["lab/previous"], "openrouter_all_modalities_seeded": True}
        rows = [{"id": f"lab/orbit-{n:03d}"} for n in range(100)]
        rows[-1]["context_length"] = "not an integer"
        with patch.object(scanners, "_http_get_json", side_effect=[{"data": rows}, {}]):
            self.assertEqual(scanner._scan_openrouter(state, STAMP), [])
        self.assertEqual(state["openrouter_models_v2"], ["lab/previous"])

    def test_reused_snapshots_and_conflicting_nested_subtasks(self):
        x, y = scanners._load_baselines(), scanners._load_baselines()
        for snap, name in ((x, "X"), (y, "Y"), (y, "Z")):
            snap["openrouter_models_v2"].append(name)
            scanners._save_baselines(snap)
        self.assertEqual(scanners._load_baselines()["openrouter_models_v2"], ["A", "X", "Y", "Z"])
        tasks = [("a", lambda b: ([], not b.update(price=11))),
                 ("b", lambda b: ([], not b.update(price=12)))]
        with self.assertRaises(scanners.BaselineConflict):
            scanners.HighAlphaLeakChannelsScanner()._run_parallel_subscanners(y, tasks, 2, "test")
        self.assertEqual(scanners._load_baselines()["price"], 10)

    def test_modelscope_does_not_mark_the_burst_tail_seen_without_evidence(self):
        scanner = scanners.HighAlphaLeakChannelsScanner()
        rows = [{"id": f"Qwen/Orion-{n}-Pro", "name": f"Orion-{n}-Pro", "raw": {}} for n in range(10, 30)]
        state = {"modelscope_seen_repos": {"Qwen": ["Qwen/Old"]}}
        with patch.object(scanner, "_fetch_modelscope_org_models", side_effect=lambda org: rows if org == "Qwen" else []):
            additions, _ = scanner._scan_modelscope_orgs(state, set())
            self.assertEqual(len(additions), len(rows))
            state.pop("modelscope_last_checked_at")
            self.assertEqual(scanner._scan_modelscope_orgs(state, set())[0], [])

    def test_failed_feed_publication_keeps_original_pending_observations(self):
        pulse = engine.TrackerEngine()
        root = self.path.parent
        event = card("lab/orbit-4-flash")
        event["detected_at"] = dt.datetime.now(dt.timezone.utc).isoformat()
        scanners._commit_router_scan(scanners._load_baselines(), [event])
        with patch.multiple(engine, DATA_DIR=root, DOCS_DATA_DIR=root / "docs" / "data",
                            FEED_FILE=root / "feed.json", DOCS_FEED_FILE=root / "docs" / "data" / "feed.json",
                            SEEN_FILE=root / "seen.json", SCANNER_RUNS_FILE=root / "runs.json"), \
                patch.object(pulse.kimi_router_scanner, "scan_openrouter_only", return_value=[]), \
                patch.object(pulse.high_alpha_scanner, "scan_fast", return_value=[]), \
                patch.object(engine.novelty, "get_catalog", return_value=ReleasedCatalog({})), \
                patch.object(engine.pricing_mod, "get_pricing_catalog", return_value=PricingCatalog({})), \
                patch.object(engine, "send_discord_webhook") as notify:
            replace_text = engine.replace_text

            def interrupt(path, text):
                if path == engine.DOCS_FEED_FILE:
                    raise OSError("interrupted publication")
                replace_text(path, text)

            with patch.object(engine, "replace_text", side_effect=interrupt), self.assertRaisesRegex(OSError, "interrupted"):
                pulse.run_all_scans(notify_discord=False, fast_only=True)
            self.assertEqual(scanners.pending_discoveries(), {event["id"]: event})
            pulse.run_all_scans(notify_discord=False, fast_only=True)
            for path in (engine.FEED_FILE, engine.DOCS_FEED_FILE):
                data = json.loads(path.read_bytes())
                self.assertEqual([c["id"] for c in data["cards"]], [event["id"]])
            self.assertFalse(scanners.pending_discoveries())
            notify.assert_not_called()

    def test_lineage_is_not_alias_evidence(self):
        ledger = IdentityLedger(self.path.parent)
        ledger.ingest("lab", {"orbit-4": {"metadata": {"base_model": "orbit-3", "aliases": ["orbit-four"]}}},
                      {"version": "v1", "published_at": STAMP}, "registry.json", STAMP)
        edges = json.loads((self.path.parent / "identities.json").read_bytes())["edges"]
        self.assertEqual({e["to"]: e["relation"] for e in edges},
                         {"orbit-3": "derived_from", "orbit-four": "declared_alias"})


class ProjectionTests(unittest.TestCase):
    def test_public_mistral_projection_evidence_and_reversal(self):
        fixture = Path(__file__).parent / "fixtures" / "mistral-public.json"
        cards = json.loads(fixture.read_bytes())["cards"]
        groups = project(cards)
        self.assertCountEqual([g["group"] for g in groups], ["mistral-5-flash", "mistral-5-nano"])
        self.assertEqual({cid for g in groups for cid in g["card_ids"]}, {c["id"] for c in cards})
        self.assertEqual({(r["id"], r["tracker_observed_at"]) for g in groups for r in g["observations"]},
                         {(c["id"], c["tracker_observed_at"]) for c in cards})
        self.assertEqual(len(project(list(reversed(cards)))), 2)
        self.assertEqual(len(project(cards, ())), 4)
        self.assertEqual(cards, json.loads(fixture.read_bytes())["cards"])
        with tempfile.TemporaryDirectory() as directory:
            pages = Path(directory) / "models"
            pages.mkdir()
            for old in ("mistral-5", "nemochonk-nano", "nemochonk-flash"):
                (pages / f"{old}.html").write_text("old")
            model_pages.write_model_pages(groups, Path(directory))
            family = (pages / "mistral-5.html").read_text()
            for variant in ("flash", "nano"):
                artifact = (pages / f"nemochonk-{variant}.html").read_text()
                self.assertIn(f"mistral-5-{variant}.html", family)
                self.assertIn(f"mistral-5-{variant}.html", artifact)
                self.assertEqual(artifact.count("href="), 1)

    def test_prior_marks_follow_identity_not_unseen_evidence(self):
        earlier = {"id": "story-artifact", "group": "artifact", "models": [{"id": "r"}],
                   "kind": "release", "card_ids": ["a"], "discord_alerted_at": STAMP}
        current = dict(earlier, id="story-orbit", group="orbit", previous_groups=["artifact"])
        del current["discord_alerted_at"]
        seen = engine._story_alert_marks(earlier)
        engine._carry_identity_marks([current], [earlier], seen)
        self.assertEqual(current["discord_alerted_at"], STAMP)
        self.assertTrue(engine._story_alert_marks(current) <= seen)
        updated = dict(current, card_ids=["a", "b"])
        engine._carry_identity_marks([updated], [earlier], seen)
        self.assertNotIn("story-orbit#evidence:b", seen)

    def test_publisher_link_import_and_mixed_subjects(self):
        row = {"provider": "lab", "proof": "https://publisher.example/orbit", "observed_at": STAMP,
               "variant": "orbit-4", "offered_as": ["lab/orbit-latest"]}
        with self.assertRaises(ValueError):
            identity.publisher_links([row], {"lab": {"other.example"}})
        edges = identity.publisher_links([row], {"lab": {"publisher.example"}})
        offer = card("lab/orbit-latest")
        offer["models"].append({"id": "subscription:orbit-pro"})
        groups = project([offer, card("orbit-4", "docs-radar")], edges)
        self.assertEqual({g["subject_type"] for g in groups}, {"model_variant", "subscription_identifier"})
        self.assertEqual(len(groups), 2)

    def test_unrelated_publisher_scope_conflict_and_retraction(self):
        artifact = card("lab/Comet-33B-Preview", "huggingface", links=[{"url": "https://example.org/weights"}])
        offer = card("lab/orbit-4-flash")
        edge = identity.Association("lab", artifact["models"][0]["id"], "orbit-4-flash",
                                    "https://example.org/models/orbit-4-flash", STAMP)
        self.assertEqual(len(project([artifact, offer], [edge])), 1)
        for other in ([replace(edge, provider="lab2")], [replace(edge, revoked_at=STAMP)],
                      [edge, replace(edge, variant="orbit-4-nano")], [replace(edge, valid_until=STAMP)]):
            self.assertEqual(len(project([artifact, offer], other)), 2)
        self.assertEqual(len(project([offer, card("lab/orbit-4-flash", owner="publisher2")])), 2)

    def test_non_models_and_variants_never_share_a_release(self):
        cases = ["reasoning_capability", "subscription_identifier", "product_release", "feature_flag", "model_family"]
        cards = [card(f"orbit-{n}", "docs-radar", subject_type=role) for n, role in enumerate(cases)]
        cards += [card("orbit-4-pro", subject_type="model_variant"), card("orbit-4-max", subject_type="model_variant")]
        groups = project(cards)
        self.assertEqual({g["subject_type"] for g in groups if g["kind"] == "signal"}, set(cases))
        self.assertEqual(len([g for g in groups if model_pages._is_model_directory_story(g)]), 2)

    def test_announcement_requires_review_and_an_observation_clock(self):
        proof = {"subject": "orbit", "reviewed": True, "published_at": "2026-12-17T18:30:00Z",
                 "url": "https://example.org/release"}
        row = {"group": "orbit", "observations": [{"tracker_observed_at": STAMP}], "verified_announcement": proof}
        self.assertEqual(model_pages.announcement_hours(row), 0.5)
        for change in ({"subject": "other"}, {"published_at": "2026-12-17"}, {"reviewed": False}):
            self.assertIsNone(model_pages.announcement_hours(dict(row, verified_announcement={**proof, **change})))

    def test_out_of_order_children_and_later_failure(self):
        old = "2026-12-17T17:59:00Z"
        latest = {"source": {"status": "ok", "last_attempt": STAMP, "last_success": STAMP,
                             "subsources": {"a": {"last_attempt": STAMP, "status": "failed"}}}}
        prior = {"source": {"status": "ok", "last_attempt": old, "last_success": old,
                            "subsources": {"a": {"last_attempt": old, "status": "ok"},
                                           "b": {"last_attempt": old, "status": "ok"}}}}
        merged = health.merge_health(latest, prior)
        stats = health.summarize(merged, NOW)
        self.assertEqual((stats["sources_ok"], stats["children_ok"], stats["children_total"]), (0, 1, 2))
        self.assertEqual(merged["source"]["status"], "degraded")
        self.assertEqual(merged["source"]["last_success"], STAMP)

    def test_promoted_observations_and_followup_migration_have_zero_flood_and_deliver_new_items(self):
        import contextlib
        import os

        with tempfile.TemporaryDirectory() as tmpdir, contextlib.ExitStack() as stack:
            root = Path(tmpdir)
            docs_data = root / "docs" / "data"
            (docs_data / "editorial").mkdir(parents=True, exist_ok=True)
            now_iso = dt.datetime.now(dt.timezone.utc).isoformat()
            (docs_data / "observations.json").write_text(json.dumps({
                "promotable_events": [
                    {
                        "source": "anthropic-models",
                        "identifier": "claude-5-promoted",
                        "scope": "ModelParam",
                        "kind": "sdk_literal",
                        "event": "first_observed",
                        "event_category": "new_model",
                        "observed": now_iso,
                        "metadata": {"sdk_type": "ModelParam"},
                        "changed_fields": ["sdk_type"],
                        "source_url": "https://raw.githubusercontent.com/anthropics/anthropic-sdk-python/main/model_param.py",
                    },
                    {
                        "source": "anthropic-models",
                        "identifier": "claude-seed-ignored",
                        "scope": "ModelParam",
                        "kind": "sdk_literal",
                        "event": "seed",
                        "observed": now_iso,
                    },
                ]
            }), encoding="utf-8")
            fu1 = {
                "identifier": "lab/old-followup",
                "follow_up_type": "pricing_change",
                "changed_fields": ["pricing"],
                "before_value": "$1 / $2",
                "after_value": "$0.5 / $1",
                "release_status": "official_release",
                "sources": ["https://example.test/p"],
                "observed_at": now_iso,
            }
            (docs_data / "editorial" / "follow-ups.json").write_text(json.dumps({"follow_ups": [fu1]}), encoding="utf-8")
            (root / "seen.json").write_text(json.dumps(["story-bootstrap"]), encoding="utf-8")

            pulse = engine.TrackerEngine()
            sent_titles = []

            def fake_webhook(items, **kwargs):
                for it in items:
                    sent_titles.append(it.get("title") or it.get("identifier"))
                return {it["id"]: f"msg-{len(sent_titles)}" for it in items}

            stack.enter_context(patch.multiple(
                engine, DATA_DIR=root, DOCS_DATA_DIR=docs_data,
                FEED_FILE=root / "feed.json", DOCS_FEED_FILE=docs_data / "feed.json",
                SEEN_FILE=root / "seen.json", SCANNER_RUNS_FILE=root / "runs.json",
            ))
            stack.enter_context(patch("tracker.scanners.BASELINES_FILE", root / "source_baselines.json"))
            stack.enter_context(patch.object(pulse, "intelligence_scanners", []))
            for attr in (
                "npm_scanner", "ag_acp_scanner", "docs_scanner", "high_alpha_scanner",
                "ag_scanner", "ag_ide_scanner", "ag_cli_scanner", "cli_insights_scanner",
                "kimi_router_scanner", "code_ref_scanner", "arena_scanner", "hf_scanner",
                "openai_spec_scanner", "api_schema_scanner", "official_changelog_scanner",
                "github_watch_scanner", "native_dist_scanner",
            ):
                stack.enter_context(patch.object(getattr(pulse, attr), "scan", return_value=[]))
            stack.enter_context(patch.object(engine, "_public_names_snapshot", return_value=[]))
            stack.enter_context(patch.object(engine.novelty, "get_catalog", return_value=ReleasedCatalog({})))
            stack.enter_context(patch.object(engine.pricing_mod, "get_pricing_catalog", return_value=PricingCatalog({})))
            stack.enter_context(patch.object(engine, "reconcile_identities", return_value={}))
            stack.enter_context(patch.dict(os.environ, {"DISCORD_WEBHOOK_URL": "https://example.invalid/webhook"}))
            stack.enter_context(patch.object(engine, "send_discord_webhook", side_effect=fake_webhook))
            feed1 = pulse.run_all_scans(notify_discord=True, fast_only=False)
            card_models = {m["id"] for c in feed1["cards"] for m in c.get("models", [])}
            self.assertIn("claude-5-promoted", card_models)
            self.assertNotIn("claude-seed-ignored", card_models)
            self.assertEqual(len(sent_titles), 1)
            self.assertIn("claude 5 promoted", sent_titles[0].lower())

            # Second run with a brand-new verified follow-up delivers ONLY fu2 and never re-sends the story
            fu2 = dict(fu1, identifier="lab/new-followup", follow_up_type="context_window_change", changed_fields=["context_length"])
            (docs_data / "editorial" / "follow-ups.json").write_text(json.dumps({"follow_ups": [fu1, fu2]}), encoding="utf-8")
            pulse.run_all_scans(notify_discord=True, fast_only=False)
            self.assertEqual(len(sent_titles), 2)
            self.assertEqual(sent_titles[1], "lab/new-followup")
