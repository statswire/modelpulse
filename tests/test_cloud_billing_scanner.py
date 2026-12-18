import concurrent.futures
import copy
import json
import pathlib
import tempfile
import threading
import unittest
import urllib.parse
from unittest.mock import patch

from tracker.card_renderer import render_alert_card_png
from tracker.pricing import PricingCatalog
from tracker.scanners import HighAlphaLeakChannelsScanner, IncompleteBilling, _billing_frame, _load_baselines, _save_baselines
from tracker.stories import build_stories


FIXTURE_PATH = pathlib.Path(__file__).resolve().parent / "fixtures" / "cloud_billing_skus_sample.json"


def _load_cached_skus():
    data = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    return data["skus"]


def _wrap_jbdumc_response(next_token, service_groups):
    """Build a realistic Google Cloud batchexecute jBDUmc HTTP response body."""
    inner_json = json.dumps([next_token, service_groups], separators=(",", ":"))
    outer = json.dumps([["wrb.fr", "jBDUmc", inner_json, None, None, None, "generic"]], separators=(",", ":"))
    return (")]}'\n\n" + outer + "\n").encode("utf-8")


class _FakeHttpResponse:
    def __init__(self, body: bytes):
        self._body = body

    def read(self) -> bytes:
        return self._body

    def __enter__(self):
        return self

    def __exit__(self, exc_type, exc, tb):
        return False


class PublicBillingWireTests(unittest.TestCase):
    def test_many_single_page_queries_complete_with_bounded_passes(self):
        cls = HighAlphaLeakChannelsScanner
        service = cls.VERTEX_BILLING_SERVICE_ID
        calls = []

        def fetch(req, timeout):
            params = json.loads(json.loads(urllib.parse.parse_qs(req.data.decode())["f.req"][0])[0][0][1])
            calls.append(params[0])
            row = [params[0], "Gemini Input", [], ["$1"]]
            return _FakeHttpResponse(_wrap_jbdumc_response("", [[service, "Vertex", [row]]]))

        with tempfile.TemporaryDirectory() as tmp, patch("urllib.request.urlopen", fetch), patch("time.sleep"):
            args = ("https://example.invalid", "test", [f"q{i}" for i in range(7)],
                    {service}, pathlib.Path(tmp) / "cursor.json")
            for _ in range(12):
                before = len(calls)
                try:
                    result = cls()._resume_public_catalog(*args, budget=2)
                except IncompleteBilling as exc:
                    self.assertIn("collecting", str(exc))
                else:
                    self.assertEqual({row["skuId"] for row in result}, set(args[2]))
                    break
                finally:
                    self.assertLessEqual(len(calls) - before, 2)
            else:
                self.fail("query plan did not complete")

    def test_completed_query_and_resumed_cursor_are_revalidated(self):
        cls = HighAlphaLeakChannelsScanner
        service = cls.VERTEX_BILLING_SERVICE_ID
        changed = False

        def fetch(req, timeout):
            params = json.loads(json.loads(urllib.parse.parse_qs(req.data.decode())["f.req"][0])[0][0][1])
            query, cursor = params[0], params[2] if len(params) == 3 else ""
            row = [query + cursor, "Gemini Input", [], ["$1"]]
            token = ("new-token" if changed else "old-token") if query == "second" and not cursor else ""
            return _FakeHttpResponse(_wrap_jbdumc_response(token, [[service, "Vertex", [row]]]))

        with tempfile.TemporaryDirectory() as tmp, patch("urllib.request.urlopen", fetch), patch("time.sleep"):
            path = pathlib.Path(tmp) / "cursor.json"
            args = ("https://example.invalid", "test", ["first", "second"], {service}, path)
            with self.assertRaisesRegex(IncompleteBilling, "collecting"):
                cls()._resume_public_catalog(*args, budget=2)
            changed = True
            with self.assertRaisesRegex(IncompleteBilling, "catalog_changed"):
                cls()._resume_public_catalog(*args, budget=3)
            self.assertEqual(json.loads(path.read_bytes()), {})

    def test_completed_query_change_and_corrupt_checkpoint_fail_closed(self):
        cls = HighAlphaLeakChannelsScanner
        service = cls.VERTEX_BILLING_SERVICE_ID
        changed = False

        def fetch(req, timeout):
            params = json.loads(json.loads(urllib.parse.parse_qs(req.data.decode())["f.req"][0])[0][0][1])
            query = params[0]
            row = [query, "Changed" if changed and query == "first" else "Gemini Input", [], ["$1"]]
            return _FakeHttpResponse(_wrap_jbdumc_response("", [[service, "Vertex", [row]]]))

        with tempfile.TemporaryDirectory() as tmp, patch("urllib.request.urlopen", fetch), patch("time.sleep"):
            path = pathlib.Path(tmp) / "cursor.json"
            args = ("https://example.invalid", "test", ["first", "second", "third"], {service}, path)
            with self.assertRaisesRegex(IncompleteBilling, "collecting"):
                cls()._resume_public_catalog(*args, budget=2)
            changed = True
            with self.assertRaisesRegex(IncompleteBilling, "catalog_changed"):
                cls()._resume_public_catalog(*args, budget=4)
            self.assertEqual(json.loads(path.read_bytes()), {})

            changed = False
            with self.assertRaisesRegex(IncompleteBilling, "collecting"):
                cls()._resume_public_catalog(*args, budget=2)
            saved = json.loads(path.read_bytes())
            saved["parts"]["first"]["rows"][0]["price"] = "$999"
            path.write_text(json.dumps(saved), encoding="utf-8")
            with self.assertRaisesRegex(IncompleteBilling, "checkpoint"):
                cls()._resume_public_catalog(*args, budget=4)
            self.assertEqual(json.loads(path.read_bytes()), {})

    def test_resume_across_restarts_without_publishing_intermediate_pages(self):
        cls = HighAlphaLeakChannelsScanner
        service = cls.VERTEX_BILLING_SERVICE_ID
        calls = []

        def fetch(req, timeout):
            freq = json.loads(urllib.parse.parse_qs(req.data.decode())["f.req"][0])
            params = json.loads(freq[0][0][1])
            n = int(params[2]) if len(params) == 3 else 0
            calls.append(n)
            row = [str(n), "Gemini Helium Input", [], ["$1"]]
            return _FakeHttpResponse(_wrap_jbdumc_response(
                str(n + 1) if n < 75 else "", [[service, "Vertex", [row]]]))

        with tempfile.TemporaryDirectory() as tmp, patch("urllib.request.urlopen", fetch), patch("time.sleep"):
            path = pathlib.Path(tmp) / "cursor.json"
            args = ("https://example.invalid", "test", ["Gemini"], {service}, path)
            for count in (32, 63):
                with self.assertRaisesRegex(IncompleteBilling, f"collecting:{count}_pages"):
                    cls()._resume_public_catalog(*args)
                self.assertEqual(len(json.loads(path.read_bytes())["parts"]["Gemini"]["rows"]), count)
            result = cls()._resume_public_catalog(*args)
            self.assertEqual({r["skuId"] for r in result}, {str(i) for i in range(76)})
            self.assertEqual(calls.count(0), 4)
            self.assertEqual(json.loads(path.read_bytes()), {})
            with self.assertRaisesRegex(IncompleteBilling, "collecting"):
                cls()._resume_public_catalog(*args, budget=2)
            with patch("urllib.request.urlopen", return_value=_FakeHttpResponse(_wrap_jbdumc_response("1", []))):
                with self.assertRaisesRegex(IncompleteBilling, "catalog_changed"):
                    cls()._resume_public_catalog(*args)
            self.assertEqual(json.loads(path.read_bytes()), {})

    def test_counted_frames_include_both_lf_bytes_and_end_with_total_wire_size(self):
        def chunk(parts):
            line = json.dumps(parts, ensure_ascii=False, separators=(",", ":"))
            return f"{len(line.encode()) + 2}\n{line}\n"

        payload = ["next", [["service", "Mod\u00e8le", []]]]
        rpc = chunk([["wrb.fr", "jBDUmc", json.dumps(payload, ensure_ascii=False)]])
        prefix = ")]}'\n\n" + rpc + chunk([["di", 2], ["af.httprm", 1]])
        size = len((prefix + chunk([["e", 4, None, None, 100]])).encode())
        wire = prefix + chunk([["e", 4, None, None, size]])
        self.assertEqual(_billing_frame(wire), payload)
        for bad in (prefix, wire[:-1], wire + "\n", wire.replace("next", "nex"),
                    wire.replace(str(size) + "]]", str(size - 1) + "]]"),
                    wire.replace(rpc, rpc.partition("\n")[2])):
            with self.subTest(bad=bad[-28:]), self.assertRaises(IncompleteBilling):
                _billing_frame(bad)


class CloudBillingUpgradeTests(unittest.TestCase):
    def test_first_complete_public_reconciliation_is_silent(self):
        scanner = HighAlphaLeakChannelsScanner()
        scanner._billing_checkpoint = pathlib.Path("unused.json")
        state = {"cloud_billing_skus": {"seen_model_families": ["prior"]}}
        with patch.object(scanner, "_fetch_keyless_public_skus", return_value=self.cached_skus):
            self.assertEqual(scanner._scan_public_cloud_billing_skus(state, set()), ([], True))
            self.assertIn("public_complete_at", state["cloud_billing_skus"])
            self.assertIn("prior", state["cloud_billing_skus"]["seen_model_families"])
            self.assertIn("gemini-titanium", state["cloud_billing_skus"]["seen_model_families"])
            self.assertEqual(scanner._scan_public_cloud_billing_skus(state, set())[0], [])

    def setUp(self):
        self.cached_skus = _load_cached_skus()

    def test_keyless_broad_and_targeted_queries_discover_generationless_and_deduplicate_by_sku_id(self):
        scanner = HighAlphaLeakChannelsScanner()
        seen_queries = []
        seen_lock = threading.Lock()

        hydrogen_sku = next(s for s in self.cached_skus if "4 hydrogen" in s["rawDescription"].lower())
        titanium_sku = next(s for s in self.cached_skus if "titanium" in s["rawDescription"].lower())
        argon_sku = next(s for s in self.cached_skus if "4 argon" in s["rawDescription"].lower())

        def fake_urlopen(req, timeout=12):
            url = req.full_url if hasattr(req, "full_url") else str(req)
            if url == "https://cloud.google.com/skus":
                return _FakeHttpResponse(b'<html><script>{"cfb2h":"boq_test_bl"}</script></html>')
            parsed_body = urllib.parse.parse_qs((req.data or b"").decode("utf-8"))
            freq = json.loads(parsed_body["f.req"][0])
            inner = json.loads(freq[0][0][1])
            query = inner[0]
            page_tok = inner[2] if len(inner) > 2 else ""
            with seen_lock:
                seen_queries.append((query, page_tok))

            if query == "Gemini Online Predictions":
                # Broad Vertex AI query discovers generation-less Titanium + Hydrogen across 2 pages
                if not page_tok:
                    return _FakeHttpResponse(
                        _wrap_jbdumc_response(
                            "tok-p2",
                            [
                                [
                                    titanium_sku["serviceId"],
                                    titanium_sku["serviceName"],
                                    [
                                        [titanium_sku["skuId"], titanium_sku["rawDescription"], ["global"], [titanium_sku["price"]]],
                                        # Duplicate SKU ID on same page must be deduplicated
                                        [titanium_sku["skuId"], titanium_sku["rawDescription"], ["global"], [titanium_sku["price"]]],
                                    ],
                                ],
                                # Non-target service must be ignored
                                ["AAAA-0000-0000", "BigQuery", [["BQ-1", "Gemini in BigQuery", ["global"], ["5.00 USD"]]]],
                            ],
                        )
                    )
                return _FakeHttpResponse(
                    _wrap_jbdumc_response(
                        "",
                        [
                            [
                                hydrogen_sku["serviceId"],
                                hydrogen_sku["serviceName"],
                                [[hydrogen_sku["skuId"], hydrogen_sku["rawDescription"], ["global"], [hydrogen_sku["price"]]]],
                            ]
                        ],
                    )
                )
            if query == "Gemini 4":
                # Targeted query also returns overlapping Hydrogen SKU ID + Argon SKU
                return _FakeHttpResponse(
                    _wrap_jbdumc_response(
                        "",
                        [
                            [
                                hydrogen_sku["serviceId"],
                                hydrogen_sku["serviceName"],
                                [
                                    [hydrogen_sku["skuId"], hydrogen_sku["rawDescription"], ["global"], [hydrogen_sku["price"]]],
                                    [argon_sku["skuId"], argon_sku["rawDescription"], ["global"], [argon_sku["price"]]],
                                ],
                            ]
                        ],
                    )
                )
            return _FakeHttpResponse(_wrap_jbdumc_response("", []))

        with patch("urllib.request.urlopen", side_effect=fake_urlopen):
            skus = scanner._fetch_keyless_public_skus()

        queried_terms = {q for q, _ in seen_queries}
        # Broad Gemini queries are issued
        for broad_q in HighAlphaLeakChannelsScanner.KEYLESS_BROAD_GEMINI_QUERIES:
            self.assertIn(broad_q, queried_terms)
        # Existing targeted queries are preserved
        for targeted_q in ("Gemini 4", "Gemini 5", "Gemini Decision", "Gemini Nano Banana", "Claude", "DeepSeek", "Veo 4", "Lyria 4"):
            self.assertIn(targeted_q, queried_terms)

        # Deduplicated by skuId across pages and overlapping queries
        sku_ids = [s["skuId"] for s in skus]
        self.assertEqual(len(sku_ids), len(set(sku_ids)))
        self.assertEqual(set(sku_ids), {titanium_sku["skuId"], hydrogen_sku["skuId"], argon_sku["skuId"]})

    def test_dynamic_extraction_covers_cached_known_families_and_rejects_noise(self):
        extracted = set()
        for sku in self.cached_skus:
            extracted.update(HighAlphaLeakChannelsScanner._extract_billing_model_families(sku["rawDescription"]))

        for expected in (
            "gemini-4-hydrogen",
            "gemini-4-carbon",
            "gemini-4-carbon-cyber-permissive",
            "gemini-4-neon",
            "gemini-4-argon",
            "gemini-titanium",
            "gemini-nano-banana-3",
            "gemini-decision-2",
            "gemini-live-1",
            "gemini-live-duplex-1",
            "gemini-transcribe-1",
            "gemini-omni-flash",
            "gemini-robotics-er-2",
            "gemini-3.8-live",
            "gemini-3.5-transcribe",
        ):
            self.assertIn(expected, extracted, f"Missing expected family: {expected}")

        # Legacy generations and grounding rows from cached fixture must be rejected
        for forbidden in ("gemini-2.5-flash", "gemini-3-pro", "gemini-3-paid-one", "gemini-pro"):
            self.assertNotIn(forbidden, extracted)

        # Non-model Google Cloud Gemini SaaS / billing descriptions must never match
        noise_descriptions = [
            "Gemini Code Assist Enterprise Monthly Subscription",
            "Gemini Cloud Assist Investigations",
            "Gemini in BigQuery Data Analytics Usage",
            "Gemini Enterprise Grounding with Google Search",
            "Gemini 4 with Google Maps Grounding",
            "Gemini Pro Output Tokens",
            "Gemini Global Text Input - Online Predictions",
            "Gemini Batch Predictions",
            "Gemini API Storage",
        ]
        for desc in noise_descriptions:
            with self.subTest(desc=desc):
                self.assertEqual(HighAlphaLeakChannelsScanner._extract_billing_model_families(desc), [])

    def test_dynamic_extraction_discovers_synthetic_unannounced_models_without_hardcoding(self):
        cases = [
            ("Gemini Starlight Global Text Input - Online Predictions", ["gemini-starlight"]),
            ("Gemini Zephyr Medium Regional Multimodal Input - Batch Predictions", ["gemini-zephyr-medium"]),
            ("Generate content input token count gemini aurora preview text", ["gemini-aurora-preview"]),
            ("Gemini Quantum Nova 2 Global Text Output - Priority Predictions", ["gemini-quantum-nova-2"]),
            ("Bidi_generate_content audio input token count for gemini_kestrel_fast", ["gemini-kestrel-fast"]),
        ]
        for desc, expected in cases:
            with self.subTest(desc=desc):
                self.assertEqual(HighAlphaLeakChannelsScanner._extract_billing_model_families(desc), expected)

    def test_cached_existing_models_bootstrap_and_v1_migration_emit_zero_alerts(self):
        scanner = HighAlphaLeakChannelsScanner()
        baselines = {}

        # 1) Initial bootstrap against full cached response seeds silently with zero alerts
        with patch.object(scanner, "_fetch_keyless_public_skus", return_value=self.cached_skus):
            cards, changed = scanner._scan_public_cloud_billing_skus(baselines, set())
        self.assertEqual(cards, [])
        self.assertTrue(changed)
        cb = baselines["cloud_billing_skus"]
        self.assertEqual(cb["schema_version"], 2)
        for fam in ("gemini-4-hydrogen", "gemini-4-carbon", "gemini-4-neon", "gemini-4-argon", "gemini-titanium"):
            self.assertIn(fam, cb["seen_model_families"])
        self.assertGreater(len(cb["skus"]), 40)

        # 2) Repeat scan with identical cached SKUs emits zero alerts and does not rewrite baseline
        with patch.object(scanner, "_fetch_keyless_public_skus", return_value=self.cached_skus):
            cards2, changed2 = scanner._scan_public_cloud_billing_skus(baselines, set())
        self.assertEqual(cards2, [])
        self.assertFalse(changed2)

        # 3) Legacy v1 baseline (seen_model_families only, no skus map) migrates silently with zero alerts
        v1_baselines = {
            "cloud_billing_skus": {
                "seen_model_families": list(cb["seen_model_families"]),
                "sku_counts": dict(cb["sku_counts"]),
            }
        }
        with patch.object(scanner, "_fetch_keyless_public_skus", return_value=self.cached_skus):
            cards3, changed3 = scanner._scan_public_cloud_billing_skus(v1_baselines, set())
        self.assertEqual(cards3, [])
        self.assertTrue(changed3)
        self.assertIn("skus", v1_baselines["cloud_billing_skus"])

    def test_synthetic_unannounced_family_emits_alert_deduplicates_skus_and_preserves_discord_card_format(self):
        scanner = HighAlphaLeakChannelsScanner()
        baselines = {}
        with patch.object(scanner, "_fetch_keyless_public_skus", return_value=self.cached_skus):
            boot_cards, _ = scanner._scan_public_cloud_billing_skus(baselines, set())
        self.assertEqual(boot_cards, [])

        # Inject synthetic unannounced model SKUs (including a duplicate skuId) into an isolated in-memory run
        synthetic_skus = [
            {
                "skuId": "SYN-STAR-0001",
                "serviceId": HighAlphaLeakChannelsScanner.GEMINI_API_BILLING_SERVICE_ID,
                "serviceName": "Gemini API",
                "rawDescription": "Generate content input token count gemini starlight text",
                "description": "Generate content input token count gemini starlight text (0.50 USD per 1,000,000 count)",
                "price": "0.50 USD per 1,000,000 count",
            },
            # Exact duplicate skuId must be deduplicated
            {
                "skuId": "SYN-STAR-0001",
                "serviceId": HighAlphaLeakChannelsScanner.GEMINI_API_BILLING_SERVICE_ID,
                "serviceName": "Gemini API",
                "rawDescription": "Generate content input token count gemini starlight text",
                "description": "Generate content input token count gemini starlight text (0.50 USD per 1,000,000 count)",
                "price": "0.50 USD per 1,000,000 count",
            },
            {
                "skuId": "SYN-STAR-0002",
                "serviceId": HighAlphaLeakChannelsScanner.VERTEX_BILLING_SERVICE_ID,
                "serviceName": "Vertex AI",
                "rawDescription": "Gemini Starlight Global Text Output - Online Predictions",
                "description": "Gemini Starlight Global Text Output - Online Predictions (2.00 USD per 1,000,000 count)",
                "price": "2.00 USD per 1,000,000 count",
            },
            {
                "skuId": "SYN-STAR-0003",
                "serviceId": HighAlphaLeakChannelsScanner.VERTEX_BILLING_SERVICE_ID,
                "serviceName": "Vertex AI",
                "rawDescription": "Gemini Starlight Global Text Input - Batch Predictions",
                "description": "Gemini Starlight Global Text Input - Batch Predictions (0.25 USD per 1,000,000 count)",
                "price": "0.25 USD per 1,000,000 count",
            },
            {
                "skuId": "SYN-STAR-0004",
                "serviceId": HighAlphaLeakChannelsScanner.VERTEX_BILLING_SERVICE_ID,
                "serviceName": "Vertex AI",
                "rawDescription": "Gemini Starlight Global Text Output - Batch Predictions",
                "description": "Gemini Starlight Global Text Output - Batch Predictions (1.00 USD per 1,000,000 count)",
                "price": "1.00 USD per 1,000,000 count",
            },
        ]

        def fake_fetch(custom_queries=None):
            if custom_queries:
                return synthetic_skus
            return self.cached_skus + synthetic_skus

        with patch.object(scanner, "_fetch_keyless_public_skus", side_effect=fake_fetch):
            cards, changed = scanner._scan_public_cloud_billing_skus(baselines, set())

        self.assertTrue(changed)
        self.assertEqual(len(cards), 1)
        card = cards[0]
        self.assertEqual(card["billing_event"], "new_model_family")
        self.assertTrue(card["id"].startswith("cloud-billing-vertex-"))
        self.assertEqual(card["header"], "CLOUD BILLING PRICING · GOOGLE")
        self.assertEqual(card["models"][0]["id"], "gemini-starlight")
        self.assertEqual(baselines["cloud_billing_skus"]["sku_counts"]["gemini-starlight"], 4)
        self.assertEqual(card["billing_pricing"]["total_skus"], 4)
        self.assertEqual(card["billing_pricing"]["services_label"], "Gemini API & Vertex AI")
        self.assertEqual(card["billing_pricing"]["headline_price"], "$0.50 / $2.00 per 1M")

        # Story grouping keeps it separate under story-billing-* and preserves Discord PNG card format
        stories = build_stories([card], None, pricing_catalog=PricingCatalog({}))
        self.assertEqual(len(stories), 1)
        story = stories[0]
        self.assertTrue(story["id"].startswith("story-billing-"))
        self.assertTrue(story["is_billing"])
        png = render_alert_card_png(story)
        self.assertIsNotNone(png)
        self.assertTrue(png.startswith(b"\x89PNG\r\n\x1a\n"))

        # Re-scanning the same catalog emits zero duplicate alerts
        with patch.object(scanner, "_fetch_keyless_public_skus", side_effect=fake_fetch):
            cards_repeat, changed_repeat = scanner._scan_public_cloud_billing_skus(baselines, set())
        self.assertEqual(cards_repeat, [])
        self.assertFalse(changed_repeat)

    def test_separate_alerts_for_new_skus_pricing_changes_and_pagination_resilience(self):
        scanner = HighAlphaLeakChannelsScanner()
        baselines = {}
        with patch.object(scanner, "_fetch_keyless_public_skus", return_value=self.cached_skus):
            cards0, _ = scanner._scan_public_cloud_billing_skus(baselines, set())
        self.assertEqual(cards0, [])

        titanium_skus = [s for s in self.cached_skus if "titanium" in s["rawDescription"].lower()]
        self.assertGreaterEqual(len(titanium_skus), 2)
        tracked_ti_sku = titanium_skus[0]

        # 1) Partial pagination omits one Titanium SKU, then returns it next cycle -> ZERO false alerts
        partial_catalog = [s for s in self.cached_skus if s["skuId"] != tracked_ti_sku["skuId"]]
        with patch.object(scanner, "_fetch_keyless_public_skus", return_value=partial_catalog):
            cards_partial, _ = scanner._scan_public_cloud_billing_skus(baselines, set())
        self.assertEqual(cards_partial, [])
        with patch.object(scanner, "_fetch_keyless_public_skus", return_value=self.cached_skus):
            cards_return, _ = scanner._scan_public_cloud_billing_skus(baselines, set())
        self.assertEqual(cards_return, [])

        # 2) Formatting-only price change (e.g. 6.00 -> 6.0) must NOT fire a price-change alert
        reformatted = copy.deepcopy(self.cached_skus)
        for s in reformatted:
            if s["skuId"] == tracked_ti_sku["skuId"] and s["price"]:
                s["price"] = s["price"].replace("3.00", "3.0").replace("6.00", "6.0").replace("30.00", "30.0").replace("15.00", "15.0")
                s["description"] = f"{s['rawDescription']} ({s['price']})"
        with patch.object(scanner, "_fetch_keyless_public_skus", return_value=reformatted):
            cards_fmt, _ = scanner._scan_public_cloud_billing_skus(baselines, set())
        self.assertEqual(cards_fmt, [])

        # 3) Non-exact-hydrated keyless family silently absorbs pagination-drift SKUs with ZERO false new_skus alerts,
        # while STILL firing price_change alerts for existing tracked SKU IDs!
        drift_catalog = copy.deepcopy(self.cached_skus)
        drift_catalog.append(
            {
                "skuId": "SYN-TI-DRIFT-0001",
                "serviceId": HighAlphaLeakChannelsScanner.VERTEX_BILLING_SERVICE_ID,
                "serviceName": "Vertex AI",
                "rawDescription": "Gemini Titanium Global Text Input - Batch Predictions",
                "description": "Gemini Titanium Global Text Input - Batch Predictions (3.00 USD per 1,000,000 count)",
                "price": "3.00 USD per 1,000,000 count",
            }
        )
        with patch.object(scanner, "_fetch_keyless_public_skus", return_value=drift_catalog):
            cards_drift, changed_drift = scanner._scan_public_cloud_billing_skus(baselines, set())
        self.assertEqual(cards_drift, [])
        self.assertTrue(changed_drift)
        self.assertIn("SYN-TI-DRIFT-0001", baselines["cloud_billing_skus"]["skus"])

        # 4) Once a family IS exact-hydrated (complete SKU baseline), simultaneously adding a new SKU AND
        # changing an existing SKU's price emits two separate alerts: new_skus + price_change!
        baselines["cloud_billing_skus"]["exact_sku_families"] = ["gemini-titanium"]
        mutated = copy.deepcopy(drift_catalog)
        for s in mutated:
            if s["skuId"] == tracked_ti_sku["skuId"]:
                s["price"] = "4.25 USD per 1,000,000 count"
                s["description"] = f"{s['rawDescription']} (4.25 USD per 1,000,000 count)"
        mutated.append(
            {
                "skuId": "SYN-TI-NEW-9999",
                "serviceId": HighAlphaLeakChannelsScanner.VERTEX_BILLING_SERVICE_ID,
                "serviceName": "Vertex AI",
                "rawDescription": "Gemini Titanium Global Image Output - Online Predictions",
                "description": "Gemini Titanium Global Image Output - Online Predictions (40.00 USD per 1,000,000 count)",
                "price": "40.00 USD per 1,000,000 count",
            }
        )

        with patch.object(scanner, "_fetch_keyless_public_skus", return_value=mutated):
            cards_mut, changed_mut = scanner._scan_public_cloud_billing_skus(baselines, set())

        self.assertTrue(changed_mut)
        self.assertEqual(len(cards_mut), 2)
        by_event = {c["billing_event"]: c for c in cards_mut}
        self.assertEqual(set(by_event.keys()), {"new_skus", "price_change"})

        new_sku_card = by_event["new_skus"]
        self.assertEqual(new_sku_card["header"], "CLOUD BILLING NEW SKUS · GOOGLE")
        self.assertEqual(new_sku_card["new_sku_ids"], ["SYN-TI-NEW-9999"])
        self.assertIn("SYN-TI-NEW-9999", new_sku_card["evidence_diff"])

        price_card = by_event["price_change"]
        self.assertEqual(price_card["header"], "CLOUD BILLING PRICE CHANGE · GOOGLE")
        self.assertEqual(len(price_card["price_changes"]), 1)
        self.assertEqual(price_card["price_changes"][0]["skuId"], tracked_ti_sku["skuId"])
        self.assertEqual(price_card["price_changes"][0]["new_price"], "4.25 USD per 1,000,000 count")
        self.assertIn("4.25 USD", price_card["evidence_diff"])
        self.assertNotEqual(new_sku_card["id"], price_card["id"])
        self.assertNotEqual(new_sku_card["header"], price_card["header"])

        # Both separate alert cards group cleanly under story-billing-gemini-titanium and render valid Discord PNGs
        for sub_card in (new_sku_card, price_card):
            sub_stories = build_stories([sub_card], None, pricing_catalog=PricingCatalog({}))
            self.assertEqual(len(sub_stories), 1)
            self.assertEqual(sub_stories[0]["id"], "story-billing-gemini-titanium")
            self.assertTrue(sub_stories[0]["is_billing"])
            png = render_alert_card_png(sub_stories[0])
            self.assertIsNotNone(png)
            self.assertTrue(png.startswith(b"\x89PNG\r\n\x1a\n"))

        # Subsequent repeat scan with mutated catalog emits zero alerts
        with patch.object(scanner, "_fetch_keyless_public_skus", return_value=mutated):
            cards_after, changed_after = scanner._scan_public_cloud_billing_skus(baselines, set())
        self.assertEqual(cards_after, [])
        self.assertFalse(changed_after)

    def test_authenticated_rest_pricing_info_detects_price_changes(self):
        scanner = HighAlphaLeakChannelsScanner()
        baselines = {}

        def make_rest_page(units_val):
            return {
                "skus": [
                    {
                        "name": "services/C7E2-9256-1C43/skus/REST-TI-001",
                        "skuId": "REST-TI-001",
                        "description": "Gemini Titanium Global Text Output - Online Predictions",
                        "pricingInfo": [
                            {
                                "pricingExpression": {
                                    "usageUnit": "1",
                                    "usageUnitDescription": "count",
                                    "displayQuantity": 1000000,
                                    "tieredRates": [
                                        {"unitPrice": {"currencyCode": "USD", "units": "0", "nanos": units_val}}
                                    ],
                                }
                            }
                        ],
                    }
                ]
            }

        # Seed bootstrap (30 USD per 1,000,000 count -> 30_000 nanos per 1 count)
        with (
            patch.object(scanner, "_mint_gcp_bearer_token", return_value=("tok", "test")),
            patch("tracker.scanners._http_get_json", return_value=make_rest_page(30000)),
        ):
            cards0, changed0 = scanner._scan_cloud_billing_skus(baselines, set())
        self.assertEqual(cards0, [])
        self.assertTrue(changed0)

        # Price drops to 20 USD per 1,000,000 count (20_000 nanos per 1 count)
        with (
            patch.object(scanner, "_mint_gcp_bearer_token", return_value=("tok", "test")),
            patch("tracker.scanners._http_get_json", return_value=make_rest_page(20000)),
        ):
            cards1, changed1 = scanner._scan_cloud_billing_skus(baselines, set())
        self.assertTrue(changed1)
        self.assertEqual(len(cards1), 1)
        self.assertEqual(cards1[0]["billing_event"], "price_change")
        self.assertEqual(cards1[0]["price_changes"][0]["skuId"], "REST-TI-001")

    def test_thread_safe_concurrent_baseline_reads_and_writes(self):
        scanner = HighAlphaLeakChannelsScanner()
        shared_baselines = {
            "cloud_billing_skus": {
                "schema_version": 2,
                "seen_model_families": ["gemini-4-argon"],
                "sku_counts": {"gemini-4-argon": 1},
                "skus": {
                    "ARG-001": {
                        "family": "gemini-4-argon",
                        "service_id": HighAlphaLeakChannelsScanner.VERTEX_BILLING_SERVICE_ID,
                        "service_name": "Vertex AI",
                        "description": "Gemini 4 Argon Global Text Input - Online Predictions",
                        "price": "1.00 USD per 1,000,000 count",
                        "price_value": 1.0,
                        "price_unit": "1,000,000 count",
                    }
                },
            }
        }
        barrier = threading.Barrier(8)

        def worker(i: int):
            fam = f"gemini-syn-worker-{i}"
            sku_id = f"SYN-CONC-{i:03d}"
            sku = {
                "skuId": sku_id,
                "serviceId": HighAlphaLeakChannelsScanner.VERTEX_BILLING_SERVICE_ID,
                "serviceName": "Vertex AI",
                "rawDescription": f"Gemini Syn Worker {i} Global Text Input - Online Predictions",
                "description": f"Gemini Syn Worker {i} Global Text Input - Online Predictions (1.{i}0 USD per 1,000,000 count)",
                "price": f"1.{i}0 USD per 1,000,000 count",
            }
            counts, samples, records, obs = {}, {}, {}, {}
            scanner._accumulate_billing_sku_models([sku], counts, samples, records, observed_skus=obs)
            barrier.wait(timeout=5)
            return scanner._finalize_cloud_billing_skus(
                shared_baselines, set(), counts, samples, keyless=False, sku_records_by_model=records, observed_skus=obs
            )

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            results = list(pool.map(worker, range(8)))

        self.assertEqual(len(results), 8)
        cb = shared_baselines["cloud_billing_skus"]
        for i in range(8):
            self.assertIn(f"gemini-syn-worker-{i}", cb["seen_model_families"])
            self.assertIn(f"SYN-CONC-{i:03d}", cb["skus"])

        # Verify _load_baselines / _save_baselines atomic delta merge preserves disjoint keys under concurrency
        with tempfile.TemporaryDirectory() as td:
            tmp_file = pathlib.Path(td) / "source_baselines.json"
            tmp_file.write_text(json.dumps({"existing_key": {"ok": True}}), encoding="utf-8")
            file_barrier = threading.Barrier(6)

            def file_worker(i: int):
                snap = _load_baselines()
                file_barrier.wait(timeout=5)
                snap[f"worker_{i}"] = {"id": i}
                _save_baselines(snap)

            with patch("tracker.scanners.BASELINES_FILE", tmp_file):
                with concurrent.futures.ThreadPoolExecutor(max_workers=6) as pool:
                    list(pool.map(file_worker, range(6)))

            final = json.loads(tmp_file.read_text(encoding="utf-8"))
            self.assertEqual(final["existing_key"], {"ok": True})
            for i in range(6):
                self.assertEqual(final[f"worker_{i}"], {"id": i})

    def test_concurrent_updates_to_the_same_sku_and_same_family_emit_single_alert(self):
        scanner = HighAlphaLeakChannelsScanner()
        shared_baselines = {
            "cloud_billing_skus": {
                "schema_version": 2,
                "seen_model_families": ["gemini-titanium"],
                "sku_counts": {"gemini-titanium": 1},
                "skus": {
                    "TI-SAME-001": {
                        "family": "gemini-titanium",
                        "service_id": HighAlphaLeakChannelsScanner.VERTEX_BILLING_SERVICE_ID,
                        "service_name": "Vertex AI",
                        "description": "Gemini Titanium Global Multimodal Input - Online Predictions",
                        "price": "6.00 USD per 1,000,000 count",
                        "price_value": 6.0,
                        "price_unit": "1,000,000 count",
                    }
                },
            }
        }

        # A) 8 threads concurrently apply the exact same price change to the exact same SKU
        barrier_a = threading.Barrier(8)

        def race_price(_i: int):
            sku = {
                "skuId": "TI-SAME-001",
                "serviceId": HighAlphaLeakChannelsScanner.VERTEX_BILLING_SERVICE_ID,
                "serviceName": "Vertex AI",
                "rawDescription": "Gemini Titanium Global Multimodal Input - Online Predictions",
                "description": "Gemini Titanium Global Multimodal Input - Online Predictions (4.50 USD per 1,000,000 count)",
                "price": "4.50 USD per 1,000,000 count",
            }
            counts, samples, records, obs = {}, {}, {}, {}
            scanner._accumulate_billing_sku_models([sku], counts, samples, records, observed_skus=obs)
            barrier_a.wait(timeout=5)
            return scanner._finalize_cloud_billing_skus(
                shared_baselines, set(), counts, samples, keyless=False, sku_records_by_model=records, observed_skus=obs
            )

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            res_a = list(pool.map(race_price, range(8)))
        cards_a = [c for cards, _ in res_a for c in cards]
        self.assertEqual(len(cards_a), 1)
        self.assertEqual(cards_a[0]["billing_event"], "price_change")
        self.assertEqual(shared_baselines["cloud_billing_skus"]["skus"]["TI-SAME-001"]["price_value"], 4.5)

        # B) 8 threads concurrently add the exact same new SKU ID to the same family
        barrier_b = threading.Barrier(8)

        def race_new_sku(_i: int):
            sku = {
                "skuId": "TI-NEW-RACE-001",
                "serviceId": HighAlphaLeakChannelsScanner.VERTEX_BILLING_SERVICE_ID,
                "serviceName": "Vertex AI",
                "rawDescription": "Gemini Titanium Global Image Output - Online Predictions",
                "description": "Gemini Titanium Global Image Output - Online Predictions (30.00 USD per 1,000,000 count)",
                "price": "30.00 USD per 1,000,000 count",
            }
            counts, samples, records, obs = {}, {}, {}, {}
            scanner._accumulate_billing_sku_models([sku], counts, samples, records, observed_skus=obs)
            barrier_b.wait(timeout=5)
            return scanner._finalize_cloud_billing_skus(
                shared_baselines, set(), counts, samples, keyless=False, sku_records_by_model=records, observed_skus=obs
            )

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            res_b = list(pool.map(race_new_sku, range(8)))
        cards_b = [c for cards, _ in res_b for c in cards]
        self.assertEqual(len(cards_b), 1)
        self.assertEqual(cards_b[0]["billing_event"], "new_skus")
        self.assertEqual(cards_b[0]["new_sku_ids"], ["TI-NEW-RACE-001"])
        self.assertEqual(shared_baselines["cloud_billing_skus"]["sku_counts"]["gemini-titanium"], 2)

        # C) 8 threads concurrently discover the exact same new model family
        barrier_c = threading.Barrier(8)

        def race_new_family(_i: int):
            sku = {
                "skuId": "SYN-RACE-FAM-001",
                "serviceId": HighAlphaLeakChannelsScanner.VERTEX_BILLING_SERVICE_ID,
                "serviceName": "Vertex AI",
                "rawDescription": "Gemini Race Nova Global Text Input - Online Predictions",
                "description": "Gemini Race Nova Global Text Input - Online Predictions (1.00 USD per 1,000,000 count)",
                "price": "1.00 USD per 1,000,000 count",
            }
            counts, samples, records, obs = {}, {}, {}, {}
            scanner._accumulate_billing_sku_models([sku], counts, samples, records, observed_skus=obs)
            barrier_c.wait(timeout=5)
            return scanner._finalize_cloud_billing_skus(
                shared_baselines, set(), counts, samples, keyless=False, sku_records_by_model=records, observed_skus=obs
            )

        with concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
            res_c = list(pool.map(race_new_family, range(8)))
        cards_c = [c for cards, _ in res_c for c in cards]
        self.assertEqual(len(cards_c), 1)
        self.assertEqual(cards_c[0]["billing_event"], "new_model_family")
        self.assertEqual(cards_c[0]["models"][0]["id"], "gemini-race-nova")

    def test_partial_responses_rate_limits_timeouts_and_pagination_limits_cannot_corrupt_baseline(self):
        import io
        import urllib.error

        scanner = HighAlphaLeakChannelsScanner()
        initial_baseline = {
            "cloud_billing_skus": {
                "schema_version": 2,
                "seen_model_families": ["gemini-4-neon", "gemini-titanium"],
                "sku_counts": {"gemini-4-neon": 35, "gemini-titanium": 22},
                "skus": {
                    "NEON-1": {
                        "family": "gemini-4-neon",
                        "service_id": HighAlphaLeakChannelsScanner.VERTEX_BILLING_SERVICE_ID,
                        "service_name": "Vertex AI",
                        "description": "Gemini 4 Neon Global Text Input - Online Predictions",
                        "price": "2.00 USD per 1,000,000 count",
                        "price_value": 2.0,
                        "price_unit": "1,000,000 count",
                    }
                },
            }
        }

        # 1) Even a single query hitting HTTP 429 fails closed & preserves baseline (no partial snapshot!)
        def fake_partial_rate_limit(req, timeout=12):
            url = req.full_url if hasattr(req, "full_url") else str(req)
            if url == "https://cloud.google.com/skus":
                return _FakeHttpResponse(b'<html><script>{"cfb2h":"boq_rl"}</script></html>')
            parsed_body = urllib.parse.parse_qs((req.data or b"").decode("utf-8"))
            freq = json.loads(parsed_body["f.req"][0])
            query = json.loads(freq[0][0][1])[0]
            if query == "Claude":
                raise urllib.error.HTTPError(url, 429, "Too Many Requests", {}, io.BytesIO(b"rate limited"))
            return _FakeHttpResponse(_wrap_jbdumc_response("", []))

        b_rl = copy.deepcopy(initial_baseline)
        with patch("time.sleep"), patch("urllib.request.urlopen", side_effect=fake_partial_rate_limit):
            cards_rl, changed_rl = scanner._scan_public_cloud_billing_skus(b_rl, set())
        self.assertEqual((cards_rl, changed_rl), ([], False))
        self.assertEqual(b_rl, initial_baseline)
        self.assertEqual(scanner.source_health["cloud-billing-public"]["status"], "failed")

        # 2) Timeouts fail closed & preserve baseline
        def fake_timeout(req, timeout=12):
            url = req.full_url if hasattr(req, "full_url") else str(req)
            if url == "https://cloud.google.com/skus":
                return _FakeHttpResponse(b'<html><script>{"cfb2h":"boq_to"}</script></html>')
            raise TimeoutError("timed out")

        b_to = copy.deepcopy(initial_baseline)
        with patch("time.sleep"), patch("urllib.request.urlopen", side_effect=fake_timeout):
            cards_to, changed_to = scanner._scan_public_cloud_billing_skus(b_to, set())
        self.assertEqual((cards_to, changed_to), ([], False))
        self.assertEqual(b_to, initial_baseline)

        # 3) Repeated pagination token & max_pages cap stop cleanly without infinite loops
        call_count = 0

        def fake_repeated_tok(req, timeout=12):
            nonlocal call_count
            call_count += 1
            return _FakeHttpResponse(
                _wrap_jbdumc_response(
                    "same-tok",
                    [
                        [
                            HighAlphaLeakChannelsScanner.VERTEX_BILLING_SERVICE_ID,
                            "Vertex AI",
                            [[f"SKU-P-{call_count}", "Gemini 4 Neon Global Text Input - Online Predictions", ["global"], ["2.00 USD per 1,000,000 count"]]],
                        ]
                    ],
                )
            )

        with patch("urllib.request.urlopen", side_effect=fake_repeated_tok), self.assertRaisesRegex(ValueError, "repeated_cursor"):
            scanner._fetch_keyless_query_pages(
                "https://cloud.google.com/_/batchexecute",
                "ua",
                "Gemini",
                {HighAlphaLeakChannelsScanner.VERTEX_BILLING_SERVICE_ID},
                max_pages=10,
            )
        self.assertEqual(call_count, 2)

        # 4) Partial catalog response (only 1 Neon SKU returned) never lowers sku_counts or removes existing SKUs
        b_partial = copy.deepcopy(initial_baseline)
        partial_sku = [
            {
                "skuId": "NEON-1",
                "serviceId": HighAlphaLeakChannelsScanner.VERTEX_BILLING_SERVICE_ID,
                "serviceName": "Vertex AI",
                "rawDescription": "Gemini 4 Neon Global Text Input - Online Predictions",
                "description": "Gemini 4 Neon Global Text Input - Online Predictions (2.00 USD per 1,000,000 count)",
                "price": "2.00 USD per 1,000,000 count",
            }
        ]
        with patch.object(scanner, "_fetch_keyless_public_skus", return_value=partial_sku):
            cards_p, changed_p = scanner._scan_public_cloud_billing_skus(b_partial, set())
        self.assertEqual((cards_p, changed_p), ([], False))
        self.assertEqual(b_partial["cloud_billing_skus"]["sku_counts"]["gemini-4-neon"], 35)
        self.assertIn("gemini-titanium", b_partial["cloud_billing_skus"]["seen_model_families"])

    def test_targeted_four_family_seed_suppresses_existing_without_hiding_genuinely_new_models(self):
        scanner = HighAlphaLeakChannelsScanner()
        # Simulate production v1 baseline with ONLY the 4 confirmed existing families added
        v1_seeded = {
            "cloud_billing_skus": {
                "seen_model_families": [
                    "gemini-3.5-transcribe",
                    "gemini-3.5-transcribe-live",
                    "gemini-3.8-live",
                    "gemini-4-argon",
                    "gemini-4-carbon",
                    "gemini-4-carbon-cyber-permissive",
                    "gemini-4-hydrogen",
                    "gemini-4-neon",
                    "gemini-decision-2",
                    "gemini-er1.6",
                    "gemini-live-1",
                    "gemini-live-duplex-1",
                    "gemini-mm-embedding",
                    "gemini-nano-banana-3",
                    "gemini-omni-flash",
                    "gemini-robotics-er-2",
                    "gemini-titanium",
                    "gemini-transcribe-1",
                ],
                "sku_counts": {"gemini-4-argon": 32, "gemini-4-neon": 35},
            }
        }
        new_model_sku = {
            "skuId": "SYN-HELIUM-0001",
            "serviceId": HighAlphaLeakChannelsScanner.VERTEX_BILLING_SERVICE_ID,
            "serviceName": "Vertex AI",
            "rawDescription": "Gemini Helium Global Text Input - Online Predictions",
            "description": "Gemini Helium Global Text Input - Online Predictions (0.50 USD per 1,000,000 count)",
            "price": "0.50 USD per 1,000,000 count",
        }
        catalog_with_new = self.cached_skus + [new_model_sku]

        def fake_fetch(custom_queries=None):
            if custom_queries:
                return [new_model_sku]
            return catalog_with_new

        with patch.object(scanner, "_fetch_keyless_public_skus", side_effect=fake_fetch):
            cards, changed = scanner._scan_public_cloud_billing_skus(v1_seeded, set())

        self.assertTrue(changed)
        # Existing models (Hydrogen, Carbon, Neon, Argon, Titanium, etc.) emit ZERO alerts,
        # while a genuinely new model appearing before migration STILL fires immediately!
        self.assertEqual(len(cards), 1)
        self.assertEqual(cards[0]["billing_event"], "new_model_family")
        self.assertEqual(cards[0]["models"][0]["id"], "gemini-helium")
        self.assertIn("skus", v1_seeded["cloud_billing_skus"])

    def test_checkpoint_survives_ten_hour_restart_window(self):
        import time as time_mod
        cls = HighAlphaLeakChannelsScanner
        service = cls.VERTEX_BILLING_SERVICE_ID

        def fetch(req, timeout):
            freq = json.loads(urllib.parse.parse_qs(req.data.decode())["f.req"][0])
            params = json.loads(freq[0][0][1])
            n = int(params[2]) if len(params) == 3 else 0
            row = [str(n), "Gemini Helium Input", [], ["$1"]]
            return _FakeHttpResponse(_wrap_jbdumc_response(
                str(n + 1) if n < 40 else "", [[service, "Vertex", [row]]]))

        with tempfile.TemporaryDirectory() as tmp, patch("urllib.request.urlopen", fetch), patch("time.sleep"):
            cp = pathlib.Path(tmp) / "cursor.json"
            args = ("https://example.invalid", "test", ["Gemini"], {service}, cp)
            base_t = time_mod.time()
            with patch("time.time", return_value=base_t):
                with self.assertRaisesRegex(IncompleteBilling, "collecting:32_pages"):
                    cls()._resume_public_catalog(*args, budget=32)
            # 10 hours later (< 12h durability window): resumes instead of resetting to 0
            with patch("time.time", return_value=base_t + 10 * 3600):
                result = cls()._resume_public_catalog(*args, budget=32)
            self.assertEqual(len(result), 41)


if __name__ == "__main__":
    unittest.main()
