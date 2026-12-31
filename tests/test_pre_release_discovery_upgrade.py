"""Comprehensive unit, regression, and historical replay tests for ModelPulse's
pre-release model discovery upgrade (Phases 2-9).
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import io
import json
import pathlib
import struct
import tempfile
import unittest
import urllib.error

from tracker.native_distributions import (
    ANTIGRAVITY_IOS_REGIONS,
    CLAUDE_MODEL_CATALOG_CONTEXT,
    CLAUDE_SIGNED_MODEL_CATALOG,
    CLAUDE_SIGNED_MODEL_CATALOG_SCHEMA,
    DISTRIBUTION_SIZE_LIMITS,
    NativeDistributionScanner,
    build_high_priority_alert,
    parse_claude_code_manifest,
    parse_claude_desktop_mac_manifest,
    parse_claude_desktop_win_releases,
    parse_claude_model_catalog,
    parse_google_play_listing,
    parse_itunes_lookup,
    parse_pypi_release,
    parse_sparkle_appcast,
    prune_probe_cache,
    sanitize_public_summary,
    verify_signed_catalog_payload,
)
from tracker.card_renderer import render_alert_card_png
from tracker.notifiers import build_publication_safe_x_post, build_x_post_text
from tracker.novelty_db import (
    classify_global_novelty,
    load_novelty_db,
    mark_alerted,
    save_novelty_db,
    should_alert,
    upsert_finding,
)
from tracker.probe_reliability import (
    ConditionalHttpClient,
    ProbeState,
    compute_backoff_seconds,
    mark_parser_failure,
)
from tracker.static_analyzer import (
    MAX_NATIVE_BINARY_BYTES,
    analyze_artifact,
    analyze_artifact_file,
    diff_artifact_analyses,
    extract_go_elf_sections,
    is_plausible_model_id,
    is_valid_provider_mapped_model_id,
    parse_claude_catalog_models,
    parse_electron_asar,
    sanitize_artifact_analysis,
    verify_artifact_checksum,
)


class _FakeResponse:
    def __init__(self, body: bytes, status: int = 200, headers: dict | None = None) -> None:
        self._buf = io.BytesIO(body)
        self.status = status
        self.headers = headers or {}

    def read(self, n: int = -1) -> bytes:
        return self._buf.read(n)

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *args) -> None:
        return None


def _build_synthetic_asar(files_map: dict[str, bytes]) -> bytes:
    """Build a valid Electron ASAR binary buffer in memory for read-only parser testing."""
    data_chunks: list[bytes] = []
    tree: dict[str, dict] = {}
    offset = 0
    for rel_path, content in files_map.items():
        parts = rel_path.split("/")
        node = tree
        for seg in parts[:-1]:
            node = node.setdefault(seg, {"files": {}})["files"]
        node[parts[-1]] = {"size": len(content), "offset": str(offset)}
        data_chunks.append(content)
        offset += len(content)
    header_json = json.dumps({"files": tree}).encode("utf-8")
    pad = (4 - (len(header_json) % 4)) % 4
    padded_json = header_json + (b"\x00" * pad)
    hdr_pickle_size = 4 + len(padded_json)
    header_size = 4 + hdr_pickle_size
    prefix = struct.pack("<IIII", 4, header_size, hdr_pickle_size, len(header_json))
    return prefix + padded_json + b"".join(data_chunks)


def _build_synthetic_elf64(rodata: bytes) -> bytes:
    """Build a minimal valid ELF64 binary with .shstrtab and .rodata sections."""
    shstrtab = b"\x00.shstrtab\x00.rodata\x00"
    rodata_off = 64
    shstr_off = rodata_off + len(rodata)
    shoff = shstr_off + len(shstrtab)
    ehdr = bytearray(64)
    ehdr[0:6] = b"\x7fELF\x02\x01"
    struct.pack_into("<Q", ehdr, 40, shoff)
    struct.pack_into("<HHH", ehdr, 58, 64, 3, 1)  # shentsize=64, shnum=3, shstrndx=1
    null_shdr = b"\x00" * 64
    shstr_shdr = struct.pack("<IIQQQQIIQQ", 1, 3, 0, 0, shstr_off, len(shstrtab), 0, 0, 1, 0)
    rodata_shdr = struct.pack("<IIQQQQIIQQ", 11, 1, 2, 0x400000, rodata_off, len(rodata), 0, 0, 1, 0)
    return bytes(ehdr) + rodata + shstrtab + null_shdr + shstr_shdr + rodata_shdr


class TestProbeReliability(unittest.TestCase):
    def test_explicit_states_and_conditional_304(self) -> None:
        seen_headers: list[dict] = []

        def opener(req, timeout=15.0):
            seen_headers.append(dict(req.header_items()))
            if req.get_header("If-none-match") == '"v1"':
                raise urllib.error.HTTPError(req.full_url, 304, "Not Modified", {}, None)
            return _FakeResponse(b"2.1.355", 200, {"ETag": '"v1"', "Last-Modified": "Tue, 22 Dec 2026 05:54:17 GMT"})

        with tempfile.TemporaryDirectory() as td:
            client = ConditionalHttpClient(cache_dir=pathlib.Path(td), opener=opener)
            r1 = client.fetch("cc_latest", "https://example.test/latest")
            self.assertEqual(r1.state, ProbeState.REACHABLE_NEW_EVIDENCE)
            self.assertTrue(r1.is_healthy)
            self.assertFalse(r1.confirms_absence)

            r2 = client.fetch("cc_latest", "https://example.test/latest")
            self.assertEqual(r2.state, ProbeState.REACHABLE_UNCHANGED)
            self.assertEqual(r2.http_status, 304)
            self.assertTrue(r2.from_cache)
            self.assertEqual(r2.payload, b"2.1.355")

    def test_network_failure_never_confirms_absence_vs_404(self) -> None:
        def opener_timeout(req, timeout=15.0):
            raise TimeoutError("timed out")

        def opener_404(req, timeout=15.0):
            raise urllib.error.HTTPError(req.full_url, 404, "Not Found", {}, None)

        def opener_403(req, timeout=15.0):
            raise urllib.error.HTTPError(req.full_url, 403, "Forbidden", {}, None)

        c_net = ConditionalHttpClient(opener=opener_timeout)
        r_net = c_net.fetch("src_net", "https://example.test/x")
        self.assertEqual(r_net.state, ProbeState.NETWORK_FAILURE)
        self.assertFalse(r_net.confirms_absence)
        self.assertTrue(c_net.in_backoff("src_net"))

        c_404 = ConditionalHttpClient(opener=opener_404)
        r_404 = c_404.fetch("src_404", "https://example.test/missing")
        self.assertEqual(r_404.state, ProbeState.ARTIFACT_NOT_FOUND)
        self.assertTrue(r_404.confirms_absence)

        c_403 = ConditionalHttpClient(opener=opener_403)
        r_403 = c_403.fetch("src_403", "https://example.test/denied")
        self.assertEqual(r_403.state, ProbeState.ACCESS_DENIED)
        self.assertFalse(r_403.confirms_absence)

    def test_stale_cache_fallback_and_parser_failure(self) -> None:
        calls = {"n": 0}

        def opener(req, timeout=15.0):
            calls["n"] += 1
            if calls["n"] == 1:
                return _FakeResponse(b'{"version":"1.0"}', 200, {"ETag": '"e1"'})
            raise urllib.error.URLError("dns down")

        with tempfile.TemporaryDirectory() as td:
            client = ConditionalHttpClient(cache_dir=pathlib.Path(td), opener=opener)
            r1 = client.fetch("s", "https://example.test/m.json")
            self.assertEqual(r1.state, ProbeState.REACHABLE_NEW_EVIDENCE)
            pf = mark_parser_failure(r1, "bad json schema")
            self.assertEqual(pf.state, ProbeState.PARSER_FAILURE)

            r2 = client.fetch("s", "https://example.test/m.json", allow_stale_cache=True)
            self.assertEqual(r2.state, ProbeState.STALE_CACHED_RESPONSE)
            self.assertTrue(r2.from_cache)
            self.assertEqual(r2.payload, b'{"version":"1.0"}')
            self.assertEqual(compute_backoff_seconds(3), 120)


class TestHistoricalNoveltyDB(unittest.TestCase):
    def test_idempotency_transitions_and_false_positive_suppression(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            db_path = pathlib.Path(td) / "novelty_db.json"
            db = load_novelty_db(db_path)

            ev1 = upsert_finding(
                db,
                finding_id="model:claude-opus-5-6",
                subject="claude-opus-5-6",
                classification="NEW_IMPLEMENTATION",
                observed_at="2026-12-21T18:00:00Z",
                artifact="claude-code-native:2.1.354",
                current_values={"context_window": 1000000},
                provenance={"source": "claude-code-native-gcs", "url": "https://example.test/manifest.json"},
                confidence="high",
            )
            self.assertIsNotNone(ev1)
            self.assertTrue(should_alert(db, "model:claude-opus-5-6"))

            # Re-observing unchanged finding must NOT trigger a duplicate alert
            ev_dup = upsert_finding(
                db,
                finding_id="model:claude-opus-5-6",
                subject="claude-opus-5-6",
                classification="NEW_IMPLEMENTATION",
                observed_at="2026-12-21T18:05:00Z",
                artifact="claude-code-native:2.1.354",
                current_values={"context_window": 1000000},
                provenance={"source": "claude-code-native-gcs", "url": "https://example.test/manifest.json"},
                confidence="high",
            )
            self.assertIsNone(ev_dup)
            mark_alerted(db, "model:claude-opus-5-6", alert_status="alerted", statswire_status="drafted")
            self.assertFalse(should_alert(db, "model:claude-opus-5-6"))

            # Material progression emits update and preserves previous_values
            ev_prog = upsert_finding(
                db,
                finding_id="model:claude-opus-5-6",
                subject="claude-opus-5-6",
                classification="PUBLICLY_ANNOUNCED",
                observed_at="2026-12-22T00:00:00Z",
                artifact="anthropic-changelog",
                current_values={"context_window": 1000000, "pricing": "$15/$75"},
                provenance={"source": "official-changelog", "url": "https://platform.claude.com"},
                public_announcement_status="announced",
            )
            self.assertIsNotNone(ev_prog)
            self.assertEqual(ev_prog["previous_values"], {"context_window": 1000000})

            # FALSE_POSITIVE never alerts
            ev_fp = upsert_finding(
                db,
                finding_id="noise:max-w",
                subject="max-w",
                classification="FALSE_POSITIVE",
                observed_at="2026-12-22T06:00:00Z",
                artifact="devin-desktop:3.18.2",
                current_values={"id": "max-w"},
                provenance={"source": "devin-desktop"},
            )
            self.assertIsNone(ev_fp)
            self.assertFalse(should_alert(db, "noise:max-w"))

            save_novelty_db(db, db_path)
            reloaded = load_novelty_db(db_path)
            self.assertIn("model:claude-opus-5-6", reloaded["findings"])
            self.assertEqual(len(reloaded["findings"]["model:claude-opus-5-6"]["history"]), 2)


class TestStaticAnalyzerAndSpecs(unittest.TestCase):
    def test_checksum_verification_blocks_tampered_payload(self) -> None:
        raw = b"hello modelpulse"
        good_sha = hashlib.sha256(raw).hexdigest()
        self.assertTrue(verify_artifact_checksum(raw, expected_sha256=good_sha)["verified"])
        with self.assertRaises(ValueError):
            analyze_artifact(raw, filename="test.js", expected_sha256="0" * 64)

    def test_unknown_model_discovery_and_false_positive_rejection(self) -> None:
        # Completely unknown codename not in any lab watchlist + effort cluster
        js_bundle = (
            'const catalog = [{id: "nebula-quasar-7", contextWindow: 500000, maxOutputTokens: 64000, '
            'inputCost: 2.5, outputCost: 12.0, cacheReadCost: 0.25, effortLevels: ["low","medium","high","xhigh"], '
            'defaultEffort: "medium", fastMode: true, toolCalling: true, dataRetention: "zero-data-retention", '
            'subscriptionTier: "pro,ultra"}];\n'
            'const modes = ["solstice-9-low", "solstice-9-high", "solstice-9-xhigh"];\n'
            'const uiNoise = [{id: "max-w-lg", family: "css"}, {id: "Qwen3Renderer", family: "internal"}, '
            '{id: "computer_use_readyenable", family: "glued"}, {id: "gemini-pluginits", family: "glued"}];\n'
        ).encode("utf-8")

        res = analyze_artifact(js_bundle, filename="bundle.js")
        models = res["models"]
        self.assertIn("nebula-quasar-7", models)
        specs = models["nebula-quasar-7"]["specs"]
        self.assertEqual(specs["context_window"]["value"], 500000)
        self.assertEqual(specs["max_output_tokens"]["value"], 64000)
        self.assertEqual(specs["input_price_per_mtok"]["value"], 2.5)
        self.assertEqual(specs["output_price_per_mtok"]["value"], 12.0)
        self.assertEqual(specs["cache_read_price_per_mtok"]["value"], 0.25)
        self.assertEqual(specs["default_reasoning_effort"]["value"], "medium")
        self.assertEqual(specs["fast_mode"]["value"], True)
        self.assertEqual(specs["data_retention"]["value"], "zero-data-retention")
        self.assertIn("solstice-9-xhigh", models)

        # False positives strictly excluded
        for bad in (
            "max-w-lg", "Qwen3Renderer", "computer_use_readyenable", "gemini-pluginits",
            "edge-animation", "DeepSeekParser", "ws-request-access", "openaiconverter.isKeepalivePing",
        ):
            self.assertNotIn(bad, models)
            self.assertFalse(is_plausible_model_id(bad))

    def test_electron_asar_and_go_elf_extraction(self) -> None:
        asar_bytes = _build_synthetic_asar({
            "dist/models.json": json.dumps({"id": "claude-opus-5-6", "contextWindow": 1000000, "provider": "anthropic"}).encode("utf-8"),
            "out/nls.metadata.json": json.dumps({"localModel": {"active": "Active", "pause": "Pause"}}).encode("utf-8"),
        })
        members = parse_electron_asar(asar_bytes)
        self.assertIn("dist/models.json", members)
        self.assertNotIn("out/nls.metadata.json", members)

        res_asar = analyze_artifact(asar_bytes, filename="app.asar")
        self.assertIn("claude-opus-5-6", res_asar["models"])

        rodata = b'\x00{"id":"gemini-helium-xhigh","contextWindow":2000000,"effortLevels":["low","medium","high","xhigh"]}\x00'
        elf_bytes = _build_synthetic_elf64(rodata)
        secs = extract_go_elf_sections(elf_bytes)
        self.assertIn(".rodata", secs)
        res_elf = analyze_artifact(elf_bytes, filename="language_server", artifact_format="go_elf")
        self.assertIn("gemini-helium-xhigh", res_elf["models"])


class TestParsersAndOpsecSanitizer(unittest.TestCase):
    def test_native_manifest_parsers(self) -> None:
        cc = parse_claude_code_manifest(json.dumps({
            "version": "2.1.355",
            "commit": "19164ba72eec",
            "buildDate": "2026-12-22T02:55:04Z",
            "platforms": {"linux-x64": {"binary": "claude", "checksum": "a" * 64, "size": 90000000}},
        }).encode("utf-8"))
        self.assertEqual(cc["version"], "2.1.355")
        self.assertEqual(cc["linux_x64_checksum"], "a" * 64)

        cd_mac = parse_claude_desktop_mac_manifest(json.dumps({
            "currentRelease": "19.39161.7",
            "releases": [{"version": "19.39161.7", "updateTo": {"pub_date": "2026-12-21T05:34:22Z", "url": "https://downloads.claude.ai/a.zip"}}],
        }).encode("utf-8"))
        self.assertEqual(cd_mac["version"], "19.39161.7")

        cd_win = parse_claude_desktop_win_releases(b"5AA7DAE42DCC922D186F802FFD5A0E4A7994F62B AnthropicClaude-19.39161.7-full.nupkg 296891379\n")
        self.assertEqual(cd_win["version"], "19.39161.7")
        self.assertEqual(cd_win["size"], 296891379)

        cgpt = parse_sparkle_appcast(
            b'<?xml version="1.0"?><rss xmlns:sparkle="http://www.andymatuschak.org/xml-namespaces/sparkle">'
            b'<channel><item><sparkle:shortVersionString>1.2026.350</sparkle:shortVersionString>'
            b'<sparkle:version>1797600000</sparkle:version><enclosure url="https://example.test/cgpt.zip"/></item></channel></rss>'
        )
        self.assertEqual(cgpt["version"], "1.2026.350")

        pypi = parse_pypi_release(json.dumps({
            "info": {"version": "0.95.0"},
            "urls": [{"packagetype": "bdist_wheel", "url": "https://files.pythonhosted.org/a.whl", "digests": {"sha256": "b" * 64}}],
        }).encode("utf-8"))
        self.assertEqual(pypi["version"], "0.95.0")

        ios = parse_itunes_lookup(json.dumps({
            "resultCount": 1,
            "results": [{"trackId": 6825611661, "bundleId": "com.google.Antigravity", "version": "1.0", "sellerName": "Google LLC"}],
        }).encode("utf-8"))
        self.assertTrue(ios["listed"])
        self.assertEqual(ios["track_id"], "6825611661")

    def test_opsec_sanitizer_strips_private_methods_and_hype(self) -> None:
        alert = build_high_priority_alert(
            category="new_unannounced_model",
            subject="claude-opus-5-6",
            provider_name="Anthropic",
            provider_slug="anthropic",
            summary_headline="🚨 BREAKING: Claude Opus 5.6 found in .rodata at offset 0x4f2a10 inside app.asar",
            verified_facts=[
                "1M context window, 128k max output, $15/$75 per MTok",
                "Source https://storage.googleapis.com/secret-bucket/bin and b/581816623",
            ],
            private_evidence={"offset": "0x4f2a10", "section": ".rodata"},
        )
        pub = alert["public_summary"]
        self.assertNotIn("🚨", pub)
        self.assertNotIn("BREAKING", pub)
        self.assertNotIn(".rodata", pub)
        self.assertNotIn("0x4f2a10", pub)
        self.assertNotIn("app.asar", pub)
        self.assertNotIn("storage.googleapis.com", pub)
        self.assertNotIn("b/581816623", pub)
        self.assertIn("1M context window", pub)
        self.assertEqual(alert["private_evidence"]["offset"], "0x4f2a10")

        x_post = build_publication_safe_x_post({"public_summary": pub})
        self.assertIn("Tracked by @StatsWire", x_post)
        self.assertNotIn("🚨", x_post)

        # Legacy build_x_post_text must ALSO sanitize private discovery details
        legacy = build_x_post_text({
            "header": "🚨 BREAKING: NATIVE DIFF",
            "title": "Claude Opus 5.6 in .rodata at 0x4f2a10",
            "build_label": "Claude Code",
            "build_transition": "2.1.353 -> 2.1.354",
            "models": [{"id": "claude-opus-5-6", "name": "Claude Opus 5.6"}],
            "evidence": "app.asar offset 0x4f2a10",
            "source_text": "official release https://storage.googleapis.com/secret/bin",
        })
        for forbidden in ("🚨", "BREAKING", ".rodata", "0x4f2a10", "app.asar", "storage.googleapis.com"):
            self.assertNotIn(forbidden, legacy)

        # Verify Retina PNG generation for native discovery cards
        png = render_alert_card_png({
            "id": "claude-code-native-2.1.353-2.1.354",
            "kind": "leak",
            "title": "Claude Opus 5.6",
            "provider_slug": "anthropic",
            "provider_name": "Anthropic",
            "accent_color": "#f97316",
            "detected_at": "2026-12-21T16:00:00+00:00",
            "first_source": "Claude Code Native",
            "models": [{"id": "claude-opus-5-6", "name": "Claude Opus 5.6"}],
        })
        self.assertIsNotNone(png)
        self.assertTrue(png.startswith(b"\x89PNG\r\n\x1a\n"))


class TestRound2ValidationHardening(unittest.TestCase):
    def test_pricing_contamination_inherited_defaults_and_conflicts(self) -> None:
        # Adjacent Opus 5.5 ($15/$75) MUST NOT contaminate Opus 5.6 ($4/$20, $0.20 cache read)
        # or Sonnet 5.6 ($2/$10, $0.10 cache read).
        js = (
            'const MODELS = [\n'
            '  {id: "claude-opus-5-5", family: "opus", inputCost: 15, outputCost: 75, cacheReadCost: 1.50},\n'
            '  {id: "claude-opus-5-6", family: "opus", inputCost: 4, outputCost: 20, cacheReadCost: 0.20, contextWindow: 1000000},\n'
            '  {id: "claude-sonnet-5-6", family: "sonnet", inputCost: 2, outputCost: 10, cacheReadCost: 0.10, contextWindow: 1000000},\n'
            '  {id: "claude-draft-inherited", family: "opus", defaultPricing: true, inputCost: 15, outputCost: 75},\n'
            '  {id: "claude-conflict-model", family: "opus", inputCost: 4, outputCost: 20},\n'
            '  {id: "claude-conflict-model", family: "opus", inputCost: 15, outputCost: 75}\n'
            '];\n'
        ).encode("utf-8")
        res = analyze_artifact(js, filename="pricing.js")
        m = res["models"]
        self.assertEqual(m["claude-opus-5-6"]["specs"]["input_price_per_mtok"]["value"], 4.0)
        self.assertEqual(m["claude-opus-5-6"]["specs"]["output_price_per_mtok"]["value"], 20.0)
        self.assertEqual(m["claude-opus-5-6"]["specs"]["cache_read_price_per_mtok"]["value"], 0.20)
        self.assertEqual(m["claude-sonnet-5-6"]["specs"]["input_price_per_mtok"]["value"], 2.0)
        self.assertEqual(m["claude-sonnet-5-6"]["specs"]["output_price_per_mtok"]["value"], 10.0)
        self.assertEqual(m["claude-sonnet-5-6"]["specs"]["cache_read_price_per_mtok"]["value"], 0.10)
        self.assertEqual(m["claude-draft-inherited"]["specs"]["input_price_per_mtok"]["provenance"], "inherited_default")
        self.assertEqual(m["claude-conflict-model"]["specs"]["input_price_per_mtok"]["provenance"], "conflicting")
        self.assertEqual(m["claude-conflict-model"]["specs"]["input_price_per_mtok"]["conflicting_values"], [4.0, 15.0])

        diff = diff_artifact_analyses({"models": {}}, res)
        self.assertTrue(any(c["model_id"] == "claude-conflict-model" for c in diff["conflicting_specs"]))

    def test_signed_model_catalog_ed25519_and_independent_updates(self) -> None:
        import base64
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        priv = Ed25519PrivateKey.generate()
        pub_bytes = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)

        cat_v1 = json.dumps({"models": [{"id": "claude-opus-5-6", "inputCost": 4, "outputCost": 20, "contextWindow": 1000000}]}).encode("utf-8")
        cat_v2 = json.dumps({"models": [{"id": "claude-opus-5-6", "inputCost": 4, "outputCost": 20, "contextWindow": 1000000}, {"id": "claude-haiku-5-6", "inputCost": 0.5, "outputCost": 2.5, "contextWindow": 1000000}]}).encode("utf-8")
        sig_v1 = base64.b64encode(priv.sign(cat_v1)).decode("ascii")
        sig_v2 = base64.b64encode(priv.sign(cat_v2)).decode("ascii")

        # Tampered payload fails closed
        bad_verify = verify_signed_catalog_payload(cat_v2, signature_b64=sig_v1, public_key_bytes=pub_bytes)
        self.assertFalse(bad_verify["verified"])

        # Valid signed catalog detects model addition independently of app version
        cur = {"payload": cat_v1, "sig": sig_v1}

        def opener(req, timeout=15.0):
            return _FakeResponse(cur["payload"], 200)

        with tempfile.TemporaryDirectory() as td:
            client = ConditionalHttpClient(cache_dir=pathlib.Path(td), opener=opener)
            state: dict = {}
            db = load_novelty_db(pathlib.Path(td) / "nov.json")
            scanner = NativeDistributionScanner(http_client=client, baseline_store=state)
            cfgs = [{"id": "anthropic-signed", "url": "https://example.test/catalog.json", "provider": "Anthropic", "provider_slug": "anthropic", "signature_b64": cur["sig"], "public_key_bytes": pub_bytes}]
            scanner.scan_signed_model_catalogs(state, db, catalogs=cfgs)
            self.assertEqual(len(scanner.last_alerts), 0)

            cur["payload"] = cat_v2
            cfgs[0]["signature_b64"] = sig_v2
            scanner.scan_signed_model_catalogs(state, db, catalogs=cfgs)
            self.assertEqual(len(scanner.last_alerts), 1)
            self.assertEqual(scanner.last_alerts[0]["category"], "model_catalog_change")
            self.assertIn("claude-haiku-5-6", scanner.last_alerts[0]["public_summary"])

    def test_global_model_novelty_and_mobile_regions_and_resource_limits(self) -> None:
        db = {"schema_version": 1, "findings": {}}
        self.assertEqual(
            classify_global_novelty("gemini-helium-high", source="antigravity-cli", db=db, announced_models={"gemini-helium"}),
            "CLIENT_INTEGRATION_PROGRESSION",
        )
        self.assertEqual(
            classify_global_novelty("nebula-quasar-7", source="antigravity-cli", db=db, announced_models={"gemini-helium"}),
            "NEW_UNANNOUNCED_FOUNDATION_MODEL",
        )

        # Android Google Play parser
        play_html = b"<html><head><title>Google Antigravity - Apps on Google Play</title></head><body>Updated on</div><div>Dec 21, 2026</div>" + (b"x" * 600) + b"</body></html>"
        parsed_play = parse_google_play_listing(play_html)
        self.assertTrue(parsed_play["listed"])
        self.assertEqual(parsed_play["updated_on"], "Dec 21, 2026")

        # Zip-bomb guard (200KB of zeros compressed to <1KB -> >200x ratio)
        import gzip
        bomb = gzip.compress(b"\x00" * 300_000)
        with self.assertRaises(ValueError):
            analyze_artifact(bomb, filename="bomb.gz", artifact_format="compressed_binary")

        # Cache retention pruning
        with tempfile.TemporaryDirectory() as td:
            pdir = pathlib.Path(td)
            for idx in range(10):
                (pdir / f"probe_{idx}.bin").write_bytes(b"ok")
            removed = prune_probe_cache(pdir, max_age_days=7, max_files=4)
            self.assertEqual(removed, 6)
            self.assertEqual(len(list(pdir.iterdir())), 4)


class TestRound3SpecsCatalogAndE2E(unittest.TestCase):
    """Round 3 hardening: full-field anti-contamination, real Claude catalog schema,
    bounded streamed file analysis, Poland storefront baseline vs launch, and full E2E.
    """

    def test_full_spec_anti_contamination_across_all_fields(self) -> None:
        # Verify zero cross-model bleeding across reasoning_levels, default_reasoning_effort
        # (Sonnet 5.6 default 'medium' vs Opus 5.6 'high'), context_window, max_output_tokens,
        # fast_mode, data_retention, safety_restrictions, AND pricing — for both JS and JSON
        # objects and outer wrapper objects containing sibling fallback blocks.
        js_and_json = (
            'const MODEL_CONFIG = {\n'
            '  primary: {"id": "claude-opus-5-6", "family": "opus", "contextWindow": 1000000, '
            '"maxOutputTokens": 128000, "effortLevels": ["low", "medium", "high", "xhigh", "max"], '
            '"defaultEffort": "high", "fastMode": true, "dataRetention": "zero-data-retention", '
            '"safetyRestrictions": "cyber-approval-required", "inputCost": 4, "outputCost": 20, "cacheReadCost": 0.20},\n'
            '  siblingFallback: {"defaultEffort": "low", "fastMode": false, "dataRetention": "90-day-log", '
            '"safetyRestrictions": "unrestricted", "inputCost": 99, "outputCost": 199}\n'
            '};\n'
            'const ADJACENT = [\n'
            '  {id: "claude-sonnet-5-6", family: "sonnet", contextWindow: 200000, maxOutputTokens: 64000, '
            'effortLevels: ["low", "medium", "high"], defaultEffort: "medium", fastMode: false, '
            'dataRetention: "standard-30-day", safetyRestrictions: "standard", '
            'inputCost: 2, outputCost: 10, cacheReadCost: 0.10},\n'
            '  {id: "claude-haiku-5-5", family: "haiku", contextWindow: 200000, maxOutputTokens: 32000, '
            'effortLevels: ["low", "medium"], defaultEffort: "low", fastMode: true, '
            'dataRetention: "zero-data-retention", safetyRestrictions: "none", '
            'inputCost: 0.8, outputCost: 4.0, cacheReadCost: 0.08}\n'
            '];\n'
        ).encode("utf-8")

        res = analyze_artifact(js_and_json, filename="specs_matrix.js")
        m = res["models"]

        opus = m["claude-opus-5-6"]["specs"]
        sonnet = m["claude-sonnet-5-6"]["specs"]
        haiku = m["claude-haiku-5-5"]["specs"]

        # Opus 5.6 keeps its exact specs with ZERO contamination from siblingFallback or Sonnet 5.6
        self.assertEqual(opus["reasoning_levels"]["value"], ["low", "medium", "high", "xhigh", "max"])
        self.assertEqual(opus["default_reasoning_effort"]["value"], "high")
        self.assertEqual(opus["context_window"]["value"], 1000000)
        self.assertEqual(opus["max_output_tokens"]["value"], 128000)
        self.assertIs(opus["fast_mode"]["value"], True)
        self.assertEqual(opus["data_retention"]["value"], "zero-data-retention")
        self.assertEqual(opus["safety_restrictions"]["value"], "cyber-approval-required")
        self.assertEqual(opus["input_price_per_mtok"]["value"], 4.0)
        self.assertEqual(opus["output_price_per_mtok"]["value"], 20.0)
        self.assertEqual(opus["cache_read_price_per_mtok"]["value"], 0.20)
        self.assertEqual(opus["default_reasoning_effort"]["provenance"], "confirmed")

        # Sonnet 5.6 keeps default 'medium', 200k ctx, fast_mode False, standard retention/safety, $2/$10
        self.assertEqual(sonnet["reasoning_levels"]["value"], ["low", "medium", "high"])
        self.assertEqual(sonnet["default_reasoning_effort"]["value"], "medium")
        self.assertEqual(sonnet["context_window"]["value"], 200000)
        self.assertEqual(sonnet["max_output_tokens"]["value"], 64000)
        self.assertIs(sonnet["fast_mode"]["value"], False)
        self.assertEqual(sonnet["data_retention"]["value"], "standard-30-day")
        self.assertEqual(sonnet["safety_restrictions"]["value"], "standard")
        self.assertEqual(sonnet["input_price_per_mtok"]["value"], 2.0)
        self.assertEqual(sonnet["output_price_per_mtok"]["value"], 10.0)
        self.assertEqual(sonnet["cache_read_price_per_mtok"]["value"], 0.10)

        # Haiku 5.5 keeps its own distinct specs
        self.assertEqual(haiku["reasoning_levels"]["value"], ["low", "medium"])
        self.assertEqual(haiku["default_reasoning_effort"]["value"], "low")
        self.assertIs(haiku["fast_mode"]["value"], True)
        self.assertEqual(haiku["max_output_tokens"]["value"], 32000)
        self.assertEqual(haiku["input_price_per_mtok"]["value"], 0.8)

    def test_analyze_artifact_file_bounded_size_and_checksum(self) -> None:
        self.assertEqual(MAX_NATIVE_BINARY_BYTES, 512 * 1024 * 1024)
        payload = (
            b'const M=[{id:"claude-opus-5-6",contextWindow:1000000,defaultEffort:"high",fastMode:true}];'
        )
        sha = hashlib.sha256(payload).hexdigest()
        with tempfile.TemporaryDirectory() as td:
            fpath = pathlib.Path(td) / "claude-linux-x64"
            fpath.write_bytes(payload)

            # Normal bounded read succeeds
            res = analyze_artifact_file(fpath, expected_sha256=sha)
            self.assertIn("claude-opus-5-6", res["models"])
            self.assertEqual(res["integrity"]["sha256"], sha)

            # Tight max_bytes cap rejects oversized files before loading
            with self.assertRaises(ValueError):
                analyze_artifact_file(fpath, max_bytes=len(payload) - 1)

            # Checksum mismatch fails closed
            with self.assertRaises(ValueError):
                analyze_artifact_file(fpath, expected_sha256="f" * 64)

            # Streamed download helper enforces max_bytes, SHA-256, and cleans up temp files on error
            stream_dir = pathlib.Path(td) / "stream_tmp"
            stream_dir.mkdir()
            client = ConditionalHttpClient(
                cache_dir=pathlib.Path(td) / "cache",
                opener=lambda req, timeout=15.0: _FakeResponse(payload, 200, {"Content-Length": str(len(payload))}),
            )
            ok_probe, ok_path = client.fetch_streamed_to_temp(
                "cc_bin_ok", "https://example.test/claude", max_bytes=1024, expected_sha256=sha, temp_dir=stream_dir
            )
            self.assertTrue(ok_probe.is_healthy)
            self.assertIsNotNone(ok_path)
            self.assertTrue(ok_path.is_file())
            streamed_res = analyze_artifact_file(ok_path, expected_sha256=sha)
            self.assertIn("claude-opus-5-6", streamed_res["models"])
            ok_path.unlink()

            # Overflow max_bytes aborts and leaves zero leaked temp files
            over_probe, over_path = client.fetch_streamed_to_temp(
                "cc_bin_over", "https://example.test/claude", max_bytes=len(payload) - 1, temp_dir=stream_dir
            )
            self.assertFalse(over_probe.is_healthy)
            self.assertIsNone(over_path)
            self.assertEqual(list(stream_dir.iterdir()), [])

            # Bad SHA-256 aborts and leaves zero leaked temp files
            bad_probe, bad_path = client.fetch_streamed_to_temp(
                "cc_bin_bad", "https://example.test/claude", max_bytes=1024, expected_sha256="0" * 64, temp_dir=stream_dir
            )
            self.assertFalse(bad_probe.is_healthy)
            self.assertIsNone(bad_path)
            self.assertEqual(list(stream_dir.iterdir()), [])

    def test_real_claude_catalog_schema_parsing(self) -> None:
        """Schema/real-catalog verification against the exact `downloads.claude.ai/model-catalog/v1/catalog.json`
        structure (version 8569, schema_version 1, surfaces cc/chat). Clearly labeled as real-catalog
        schema verification, distinct from synthetic binary fixtures.
        """
        real_schema_catalog = {
            "$schema": "https://downloads.claude.ai/model-catalog/v1/schema.json",
            "schema_version": 1,
            "version": 8569,
            "issued_at": "2026-12-22T12:07:18Z",
            "expires_at": "2026-12-29T12:07:18Z",
            "key_id": "claude-code-release-signing-key",
            "surfaces": {
                "cc": {
                    "model_selector_state": [
                        {
                            "id": "cc",
                            "model": "claude-opus-5-6",
                            "thinking": {"type": "effort", "effort": "medium"},
                            "thinking_by_model": [
                                {"id": "claude-opus-5-6", "thinking": {"type": "effort", "effort": "medium"}},
                                {"id": "claude-sonnet-5-6", "thinking": {"type": "effort", "effort": "medium"}},
                                {"id": "claude-opus-4-7", "thinking": {"type": "effort", "effort": "xhigh"}},
                                {"id": "claude-opus-4-6", "thinking": {"type": "effort", "effort": "high"}},
                            ],
                            "selection_source": "global_default",
                        }
                    ],
                    "model_selector_config": [
                        {
                            "id": "cc",
                            "models": [
                                {
                                    "id": "claude-opus-5-6",
                                    "name": "Opus 5.6",
                                    "short_name": "Opus",
                                    "capabilities": {"compass": True, "mm_images": True, "web_search": True},
                                    "runtime": {
                                        "max_input_tokens": 1000000,
                                        "max_output_tokens": 128000,
                                        "effort_levels": ["low", "medium", "high", "xhigh", "max"],
                                        "default_effort": "medium",
                                        "capabilities": ["adaptive_thinking", "rejects_disabled_thinking", "tool_loaded_text"],
                                        "family": "opus",
                                    },
                                    "offered_on": ["first_party", "bedrock", "vertex", "foundry"],
                                },
                                {
                                    "id": "claude-sonnet-5-6",
                                    "name": "Sonnet 5.6",
                                    "short_name": "Sonnet",
                                    "capabilities": {"compass": True, "mm_images": True, "web_search": True},
                                    "runtime": {
                                        "max_input_tokens": 1000000,
                                        "max_output_tokens": 128000,
                                        "effort_levels": ["low", "medium", "high", "xhigh", "max"],
                                        "default_effort": "medium",
                                        "capabilities": ["adaptive_thinking", "rejects_disabled_thinking", "tool_loaded_text"],
                                        "family": "sonnet",
                                    },
                                    "offered_on": ["first_party", "bedrock", "vertex"],
                                },
                                {
                                    "id": "claude-opus-5-5",
                                    "name": "Opus 5.5",
                                    "short_name": "Opus",
                                    "fast_mode": {
                                        "type": "toggle",
                                        "name": "Fast mode",
                                        "options": [{"id": "fast", "name": "Enable fast mode"}, {"id": "off", "name": "Off"}],
                                    },
                                    "capabilities": {"compass": True, "mm_images": True},
                                    "runtime": {
                                        "max_input_tokens": 1000000,
                                        "max_output_tokens": 128000,
                                        "effort_levels": ["low", "medium", "high", "xhigh", "max"],
                                        "default_effort": "medium",
                                        "capabilities": ["compass", "mm_images"],
                                        "family": "opus",
                                    },
                                    "offered_on": ["first_party", "bedrock"],
                                },
                                {
                                    "id": "claude-opus-4-6",
                                    "name": "Opus 4.6",
                                    "runtime": {
                                        "max_input_tokens": 1000000,
                                        "max_output_tokens": 64000,
                                        "effort_levels": ["low", "medium", "high", "max"],
                                        "default_effort": "high",
                                        "capabilities": ["compass"],
                                        "family": "opus",
                                    },
                                },
                            ],
                        }
                    ],
                },
                "chat": {
                    "model_selector_state": [
                        {
                            "id": "chat",
                            "model": "claude-opus-5-6",
                            "thinking_by_model": [
                                {"id": "claude-opus-4-6", "thinking": {"type": "effort", "effort": "medium"}},
                            ],
                        }
                    ],
                    "model_selector_config": [
                        {
                            "id": "chat",
                            "models": [
                                {"id": "claude-opus-5-6", "name": "Opus 5.6", "supports_fast_mode": True},
                                {"id": "claude-sonnet-5-6", "name": "Sonnet 5.6"},
                            ],
                        }
                    ],
                },
            },
        }

        # Direct parser call + automatic invocation via analyze_artifact() + native envelope parser
        raw_cat = json.dumps(real_schema_catalog).encode("utf-8")
        parsed_env = parse_claude_model_catalog(
            raw_cat,
            now=datetime(2026, 12, 22, 18, 0, 0, tzinfo=timezone.utc),
        )
        self.assertEqual(parsed_env["version"], 8569)
        self.assertEqual(parsed_env["key_id"], "claude-code-release-signing-key")
        self.assertTrue(parsed_env["schema_valid"])
        self.assertFalse(parsed_env["is_expired"])
        self.assertEqual(parsed_env["signature_status"]["status"], "pending_trusted_public_key")
        self.assertEqual(parsed_env["signature_status"]["mode"], "detached_sibling_file")

        direct = parse_claude_catalog_models(real_schema_catalog)
        via_artifact = analyze_artifact(
            raw_cat,
            filename="catalog.json",
            artifact_format="text",
        )
        self.assertEqual(set(direct.keys()), set(via_artifact["models"].keys()))
        models = via_artifact["models"]

        self.assertEqual(models["claude-opus-5-6"]["display_name"], "Opus 5.6")
        self.assertEqual(models["claude-opus-5-6"]["specs"]["context_window"]["value"], 1000000)
        self.assertEqual(models["claude-opus-5-6"]["specs"]["max_output_tokens"]["value"], 128000)
        self.assertEqual(models["claude-opus-5-6"]["specs"]["reasoning_levels"]["value"], ["low", "medium", "high", "xhigh", "max"])
        self.assertEqual(models["claude-opus-5-6"]["specs"]["default_reasoning_effort"]["value"], "medium")
        self.assertIs(models["claude-opus-5-6"]["specs"]["fast_mode"]["value"], True)
        self.assertIn("adaptive_thinking", models["claude-opus-5-6"]["specs"]["capabilities"]["value"])
        self.assertIn("aws_bedrock", models["claude-opus-5-6"]["specs"]["providers"]["value"])

        # Sonnet 5.6 MUST NOT inherit fast_mode from Opus 5.6 or Opus 5.5
        self.assertEqual(models["claude-sonnet-5-6"]["display_name"], "Sonnet 5.6")
        self.assertEqual(models["claude-sonnet-5-6"]["specs"]["default_reasoning_effort"]["value"], "medium")
        self.assertNotIn("fast_mode", models["claude-sonnet-5-6"]["specs"])

        # Opus 5.5 detects toggle-dict fast_mode without bleeding into Sonnet 5.6
        self.assertIs(models["claude-opus-5-5"]["specs"]["fast_mode"]["value"], True)
        self.assertNotIn("adaptive_thinking", models["claude-opus-5-5"]["specs"]["capabilities"]["value"])

        # Opus 4.7 from thinking_by_model preserves xhigh; Opus 4.6 preserves cc=high & per-surface map
        self.assertEqual(models["claude-opus-4-7"]["specs"]["default_reasoning_effort"]["value"], "xhigh")
        self.assertEqual(models["claude-opus-4-6"]["specs"]["default_reasoning_effort"]["value"], "high")
        self.assertEqual(models["claude-opus-4-6"]["default_effort_by_surface"], {"cc": "high", "chat": "medium"})

    def test_poland_mobile_storefront_initial_baseline_vs_post_baseline_launch(self) -> None:
        self.assertIn("pl", ANTIGRAVITY_IOS_REGIONS)
        listed_regions = {"us": "1.0"}

        def opener(req, timeout=15.0):
            u = req.full_url
            if "itunes.apple.com" in u:
                for reg in ("us", "pl"):
                    if f"country={reg}" in u:
                        if reg in listed_regions:
                            return _FakeResponse(json.dumps({
                                "resultCount": 1,
                                "results": [{
                                    "trackId": 6825611661,
                                    "bundleId": "com.google.Antigravity",
                                    "version": listed_regions[reg],
                                    "sellerName": "Google LLC",
                                }],
                            }).encode("utf-8"), 200)
                        return _FakeResponse(json.dumps({"resultCount": 0, "results": []}).encode("utf-8"), 200)
            raise urllib.error.HTTPError(u, 404, "Not Found", {}, None)

        with tempfile.TemporaryDirectory() as td:
            client = ConditionalHttpClient(cache_dir=pathlib.Path(td), opener=opener)
            state: dict = {}
            db = load_novelty_db(pathlib.Path(td) / "nov.json")
            scanner = NativeDistributionScanner(http_client=client, baseline_store=state)

            # Cycle 1: Initial baseline seed (US already listed, PL unlisted) -> 0 launch alerts
            scanner.scan_mobile_storefronts(state, db, ios_regions=("us", "pl"))
            ios_state = state["mobile_storefronts"]["antigravity_ios_regions"]
            self.assertTrue(ios_state["us"]["listed"])
            self.assertFalse(ios_state["pl"]["listed"])
            self.assertEqual(db["findings"]["mobile:antigravity_ios:us:1.0"]["classification"], "NEWLY_DISCOVERED_HISTORICAL")
            self.assertEqual(len(scanner.last_alerts), 0)

            # Cycle 2: Genuine post-baseline launch in Poland (False -> True) -> NEW_IMPLEMENTATION + alert
            listed_regions["pl"] = "1.1"
            scanner.last_alerts = []
            scanner.scan_mobile_storefronts(state, db, ios_regions=("us", "pl"))
            self.assertTrue(ios_state["pl"]["listed"])
            self.assertEqual(ios_state["pl"]["version"], "1.1")
            self.assertEqual(db["findings"]["mobile:antigravity_ios:pl:1.1"]["classification"], "NEW_IMPLEMENTATION")
            self.assertEqual(len(scanner.last_alerts), 1)
            self.assertEqual(scanner.last_alerts[0]["category"], "new_native_release")
            self.assertIn("PL", scanner.last_alerts[0]["public_summary"])

            # Cycle 3: Unchanged re-scan emits 0 duplicate alerts
            scanner.last_alerts = []
            scanner.scan_mobile_storefronts(state, db, ios_regions=("us", "pl"))
            self.assertEqual(len(scanner.last_alerts), 0)

    def test_full_e2e_multi_cycle_discovery_stream_analysis_novelty_opsec_png_restart(self) -> None:
        """Full offline end-to-end multi-cycle test (mocked HTTP, ZERO public alerts sent):
        discovery -> streamed download + SHA-256 -> static analysis -> model-specific extraction
        -> global novelty classification -> private evidence + OPSEC-safe alert + Retina PNG
        -> duplicate suppression on cycle 2 -> persistence & reload across simulated runner restart.
        """
        self.assertGreaterEqual(DISTRIBUTION_SIZE_LIMITS["claude_code_native"], 512 * 1024 * 1024)

        bin_354 = (
            b"Bun!" + b"\x01\x00\x00\x80abc\x00"
            + b'const M=[{id:"claude-opus-5-6",family:"opus",contextWindow:1000000,maxOutputTokens:128000,'
            + b'effortLevels:["low","medium","high","xhigh","max"],defaultEffort:"high",fastMode:true,'
            + b'inputCost:4,outputCost:20}];'
        )
        bin_355 = (
            b"Bun!" + b"\x01\x00\x00\x80abc\x00"
            + b'const M=[{id:"claude-opus-5-6",family:"opus",contextWindow:1000000,maxOutputTokens:128000,'
            + b'effortLevels:["low","medium","high","xhigh","max"],defaultEffort:"high",fastMode:true,'
            + b'inputCost:4,outputCost:20},'
            + b'{id:"claude-nebula-6",family:"sonnet",contextWindow:1000000,maxOutputTokens:128000,'
            + b'effortLevels:["low","medium","high"],defaultEffort:"medium",fastMode:false,'
            + b'dataRetention:"zero-data-retention",safetyRestrictions:"standard",inputCost:3,outputCost:15}];'
        )
        sha_354 = hashlib.sha256(bin_354).hexdigest()
        sha_355 = hashlib.sha256(bin_355).hexdigest()
        phase = {"ver": "2.1.354"}

        def opener(req, timeout=15.0):
            u = req.full_url
            if u.endswith("/stable"):
                return _FakeResponse(b"2.1.353", 200)
            if u.endswith("/latest"):
                return _FakeResponse(phase["ver"].encode("utf-8"), 200)
            if u.endswith("/2.1.354/manifest.json"):
                return _FakeResponse(json.dumps({
                    "version": "2.1.354", "commit": "ccc354", "buildDate": "2026-12-21T16:00:00Z",
                    "platforms": {"linux-x64": {"binary": "claude", "checksum": sha_354, "size": len(bin_354)}},
                }).encode("utf-8"), 200)
            if u.endswith("/2.1.355/manifest.json"):
                return _FakeResponse(json.dumps({
                    "version": "2.1.355", "commit": "ddd355", "buildDate": "2026-12-22T02:55:04Z",
                    "platforms": {"linux-x64": {"binary": "claude", "checksum": sha_355, "size": len(bin_355)}},
                }).encode("utf-8"), 200)
            if u.endswith("/2.1.354/linux-x64/claude"):
                return _FakeResponse(bin_354, 200, {"Content-Length": str(len(bin_354))})
            if u.endswith("/2.1.355/linux-x64/claude"):
                return _FakeResponse(bin_355, 200, {"Content-Length": str(len(bin_355))})
            raise urllib.error.HTTPError(u, 404, "Not Found", {}, None)

        with tempfile.TemporaryDirectory() as td:
            root = pathlib.Path(td)
            state_path = root / "native_state.json"
            db_path = root / "novelty_db.json"
            cache_dir = root / "cache"

            # Cycle 0: Initial baseline seed (2.1.354)
            client_1 = ConditionalHttpClient(cache_dir=cache_dir, opener=opener)
            scanner_1 = NativeDistributionScanner(
                http_client=client_1,
                state_path=state_path,
                novelty_db_path=db_path,
                download_binaries=True,
            )
            cards_0 = scanner_1.scan()
            self.assertEqual(cards_0, [])
            self.assertEqual(len(scanner_1.last_alerts), 0)
            self.assertTrue(state_path.is_file())
            self.assertTrue(db_path.is_file())

            # Cycle 1: 2.1.355 lands with new unannounced model claude-nebula-6
            phase["ver"] = "2.1.355"
            cards_1 = scanner_1.scan()
            self.assertEqual(len(cards_1), 1)
            card = cards_1[0]
            self.assertEqual([m["id"] for m in card["models"]], ["claude-nebula-6"])

            # Verify persisted model-specific specs (no Opus 5.6 contamination)
            saved_state = json.loads(state_path.read_text(encoding="utf-8"))
            nebula_specs = saved_state["claude_code_native"]["manifests"]["2.1.355"]["analysis"]["models"]["claude-nebula-6"]["specs"]
            self.assertEqual(nebula_specs["context_window"]["value"], 1000000)
            self.assertEqual(nebula_specs["max_output_tokens"]["value"], 128000)
            self.assertEqual(nebula_specs["default_reasoning_effort"]["value"], "medium")
            self.assertIs(nebula_specs["fast_mode"]["value"], False)
            self.assertEqual(nebula_specs["data_retention"]["value"], "zero-data-retention")
            self.assertEqual(nebula_specs["safety_restrictions"]["value"], "standard")
            self.assertEqual(nebula_specs["input_price_per_mtok"]["value"], 3.0)
            self.assertEqual(nebula_specs["output_price_per_mtok"]["value"], 15.0)

            # Global novelty classification
            db_after_1 = load_novelty_db(db_path)
            self.assertEqual(
                classify_global_novelty("claude-nebula-6", source="claude-code-native-gcs", db=db_after_1),
                "NEW_UNANNOUNCED_FOUNDATION_MODEL",
            )
            self.assertIn("claude-code-native:2.1.355", db_after_1["findings"])
            mark_alerted(db_after_1, "claude-code-native:2.1.355", alert_status="alerted", statswire_status="drafted")
            save_novelty_db(db_after_1, db_path)

            # Dual-output private evidence + OPSEC-clean public summary + X post + Retina PNG
            self.assertEqual(len(scanner_1.last_alerts), 1)
            alert = scanner_1.last_alerts[0]
            self.assertEqual(alert["category"], "new_unannounced_model")
            self.assertEqual(alert["private_evidence"]["linux_x64_sha256"], sha_355)
            self.assertTrue(alert["opsec_clean"])
            for forbidden in ("storage.googleapis.com", ".rodata", "0x", "🚨", "BREAKING"):
                self.assertNotIn(forbidden, alert["public_summary"])
            x_post = build_publication_safe_x_post(alert)
            self.assertIn("Tracked by @StatsWire", x_post)
            self.assertIn("claude-nebula-6", x_post)

            png = render_alert_card_png(card)
            self.assertIsNotNone(png)
            self.assertTrue(png.startswith(b"\x89PNG\r\n\x1a\n"))

            # Cycle 2: Duplicate suppression on unchanged endpoints
            cards_2 = scanner_1.scan()
            self.assertEqual(cards_2, [])
            self.assertEqual(len(scanner_1.last_alerts), 0)

            # Cycle 3: Simulated runner restart (fresh client + scanner loading state_path & novelty_db_path)
            client_restarted = ConditionalHttpClient(cache_dir=cache_dir, opener=opener)
            scanner_restarted = NativeDistributionScanner(
                http_client=client_restarted,
                state_path=state_path,
                novelty_db_path=db_path,
                download_binaries=True,
            )
            cards_3 = scanner_restarted.scan()
            self.assertEqual(cards_3, [])
            self.assertEqual(len(scanner_restarted.last_alerts), 0)

            reloaded_db = load_novelty_db(db_path)
            self.assertFalse(should_alert(reloaded_db, "claude-code-native:2.1.355"))
            self.assertIn("2.1.355", json.loads(state_path.read_text(encoding="utf-8"))["claude_code_native"]["manifests"])


class TestHistoricalEvidenceReplays(unittest.TestCase):
    """Phase 9: Replay historical events using only evidence actually available at the time."""

    def test_replay_1_claude_opus_sonnet_5_6_native_gcs_before_npm(self) -> None:
        # Build synthetic Bun binaries for 2.1.353 (baseline) and 2.1.354 (Opus/Sonnet 5.6)
        bin_353 = (
            b"Bun!" + b"\x01\x00\x00\x80abc\x00"
            + b'const M=[{id:"claude-opus-5-5",family:"opus",contextWindow:200000,maxOutputTokens:64000,inputCost:15,outputCost:75,effortLevels:["low","medium","high"],defaultEffort:"medium"}];'
        )
        bin_354 = (
            b"Bun!" + b"\x01\x00\x00\x80abc\x00"
            + b'const M=[{id:"claude-opus-5-5",family:"opus",contextWindow:200000,maxOutputTokens:64000,inputCost:15,outputCost:75,effortLevels:["low","medium","high"],defaultEffort:"medium"},'
            + b'{id:"claude-opus-5-6",family:"opus",contextWindow:1000000,maxOutputTokens:128000,inputCost:4,outputCost:20,cacheReadCost:0.20,effortLevels:["low","medium","high","xhigh"],defaultEffort:"high",fastMode:true,dataRetention:"zero-data-retention"},'
            + b'{id:"claude-sonnet-5-6",family:"sonnet",contextWindow:1000000,maxOutputTokens:64000,inputCost:2,outputCost:10,cacheReadCost:0.10,effortLevels:["low","medium","high"],defaultEffort:"medium"}];'
            + b'const B="us.anthropic.claude-opus-5-6-v1:0";\n'
            + b'## Migration Guide: Opus 5.6\nDefault reasoning effort is now high with 1M context window.\n'
        )
        sha_353 = hashlib.sha256(bin_353).hexdigest()
        sha_354 = hashlib.sha256(bin_354).hexdigest()

        phase = {"ver": "2.1.353"}

        def opener(req, timeout=15.0):
            u = req.full_url
            if u.endswith("/stable"):
                return _FakeResponse(b"2.1.352", 200)
            if u.endswith("/latest"):
                # Artifact-analysis replay when native latest channel transitions 2.1.353 -> 2.1.354
                return _FakeResponse(phase["ver"].encode("utf-8"), 200)
            if u.endswith("/2.1.353/manifest.json"):
                return _FakeResponse(json.dumps({
                    "version": "2.1.353", "commit": "aaa111", "buildDate": "2026-12-20T18:00:00Z",
                    "platforms": {"linux-x64": {"binary": "claude", "checksum": sha_353, "size": len(bin_353)}},
                }).encode("utf-8"), 200)
            if u.endswith("/2.1.354/manifest.json"):
                return _FakeResponse(json.dumps({
                    "version": "2.1.354", "commit": "bbb222", "buildDate": "2026-12-21T16:00:00Z",
                    "platforms": {"linux-x64": {"binary": "claude", "checksum": sha_354, "size": len(bin_354)}},
                }).encode("utf-8"), 200)
            if u.endswith("/2.1.353/linux-x64/claude"):
                return _FakeResponse(bin_353, 200)
            if u.endswith("/2.1.354/linux-x64/claude"):
                return _FakeResponse(bin_354, 200)
            raise urllib.error.HTTPError(u, 404, "Not Found", {}, None)

        with tempfile.TemporaryDirectory() as td:
            client = ConditionalHttpClient(cache_dir=pathlib.Path(td), opener=opener)
            state: dict = {}
            db_path = pathlib.Path(td) / "novelty.json"
            scanner = NativeDistributionScanner(
                http_client=client, novelty_db_path=db_path, download_binaries=True, baseline_store=state
            )
            # Tick 1: Seed 2.1.353
            cards_1, _ = scanner.scan_claude_code_native(state, load_novelty_db(db_path))
            self.assertEqual(cards_1, [])

            # Tick 2: 2.1.354 lands in native distribution while latest/stable stay at 2.1.353
            phase["ver"] = "2.1.354"
            db = load_novelty_db(db_path)
            cards_2, changed = scanner.scan_claude_code_native(state, db)
            self.assertTrue(changed)
            self.assertEqual(len(cards_2), 1)
            ids = {m["id"] for m in cards_2[0]["models"]}
            self.assertIn("claude-opus-5-6", ids)
            self.assertIn("claude-sonnet-5-6", ids)
            manifest_analysis = state["claude_code_native"]["manifests"]["2.1.354"]["analysis"]
            self.assertEqual(manifest_analysis["models"]["claude-opus-5-6"]["specs"]["context_window"]["value"], 1000000)
            self.assertEqual(manifest_analysis["models"]["claude-opus-5-6"]["specs"]["input_price_per_mtok"]["value"], 4.0)
            self.assertEqual(manifest_analysis["models"]["claude-opus-5-6"]["specs"]["output_price_per_mtok"]["value"], 20.0)
            self.assertEqual(manifest_analysis["models"]["claude-opus-5-6"]["specs"]["cache_read_price_per_mtok"]["value"], 0.20)
            self.assertEqual(manifest_analysis["models"]["claude-sonnet-5-6"]["specs"]["input_price_per_mtok"]["value"], 2.0)
            self.assertEqual(manifest_analysis["models"]["claude-sonnet-5-6"]["specs"]["output_price_per_mtok"]["value"], 10.0)
            self.assertEqual(manifest_analysis["models"]["claude-sonnet-5-6"]["specs"]["cache_read_price_per_mtok"]["value"], 0.10)
            self.assertEqual(manifest_analysis["models"]["claude-opus-5-6"]["specs"]["data_retention"]["value"], "zero-data-retention")
            self.assertTrue(manifest_analysis["migration_docs"])

    def test_replay_2_gemini_helium_and_4_antigravity_cli_1_6_2(self) -> None:
        cli_161 = _build_synthetic_elf64(
            b'\x00{"id":"gemini-4-neon","contextWindow":1000000,"effortLevels":["low","medium","high"]}\x00'
        )
        cli_162 = _build_synthetic_elf64(
            b'\x00{"id":"gemini-4-neon","contextWindow":1000000,"effortLevels":["low","medium","high"]},'
            b'{"id":"gemini-helium-high","contextWindow":1000000,"maxOutputTokens":65536,'
            b'"effortLevels":["low","medium","high","xhigh"],"defaultEffort":"high"},'
            b'["gemini-helium-low","gemini-helium-medium","gemini-helium-high","gemini-helium-xhigh"]\x00'
        )
        a_old = analyze_artifact(cli_161, filename="agy-1.6.1", artifact_format="go_elf")
        a_new = analyze_artifact(cli_162, filename="agy-1.6.2", artifact_format="go_elf")
        diff = diff_artifact_analyses(a_old, a_new)
        self.assertTrue(diff["has_changes"])
        self.assertIn("gemini-helium-high", diff["added_models"])
        self.assertIn("gemini-helium-xhigh", diff["added_models"])

    def test_replay_3_antigravity_mobile_ios_launch(self) -> None:
        phase = {"listed": False}

        def opener(req, timeout=15.0):
            if "itunes.apple.com" in req.full_url:
                if not phase["listed"]:
                    return _FakeResponse(json.dumps({"resultCount": 0, "results": []}).encode("utf-8"), 200)
                return _FakeResponse(json.dumps({
                    "resultCount": 1,
                    "results": [{"trackId": 6825611661, "bundleId": "com.google.Antigravity", "version": "1.0", "sellerName": "Google LLC"}],
                }).encode("utf-8"), 200)
            raise urllib.error.HTTPError(req.full_url, 404, "Not Found", {}, None)

        with tempfile.TemporaryDirectory() as td:
            client = ConditionalHttpClient(cache_dir=pathlib.Path(td), opener=opener)
            state: dict = {}
            db = load_novelty_db(pathlib.Path(td) / "novelty.json")
            scanner = NativeDistributionScanner(http_client=client, baseline_store=state)

            # Before Dec 21 16:00 UTC: not listed
            scanner.scan_desktop_and_sdk_manifests(state, db)
            self.assertNotIn("antigravity_ios", state.get("native_manifests") or {})

            # At Dec 21 16:00 UTC: v1.0 goes live on iOS App Store
            phase["listed"] = True
            scanner.scan_desktop_and_sdk_manifests(state, db)
            self.assertEqual(state["native_manifests"]["antigravity_ios"]["version"], "1.0")
            self.assertIn("native-manifest:antigravity_ios:1.0", db["findings"])


    def test_rsa4096_signed_catalog_rejects_tampered_expired_rollback_and_diffs_5_surfaces(self) -> None:
        import base64
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import padding, rsa

        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pub_pem = priv.public_key().public_bytes(
            serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
        ).decode("ascii")
        pub_der_sha = hashlib.sha256(
            priv.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
            )
        ).hexdigest()

        def sign_cat(raw_bytes: bytes) -> bytes:
            sig = priv.sign(CLAUDE_MODEL_CATALOG_CONTEXT + b"\x00" + raw_bytes, padding.PKCS1v15(), hashes.SHA512())
            return json.dumps({
                "schema": 1,
                "algorithm": "RSASSA-PKCS1-v1_5-SHA512",
                "signature": base64.b64encode(sig).decode("ascii"),
                "publicKeySha256": pub_der_sha,
            }).encode("utf-8")

        def make_cat(version: int, *, expires: str = "2099-12-29T12:00:00Z", chat_fast: bool = True, cc_effort: str = "medium", extra_cc_model: bool = False) -> bytes:
            cc_models = [
                {
                    "id": "claude-opus-5-6",
                    "name": "Opus 5.6",
                    "section": "main",
                    "offered_on": ["first_party", "bedrock", "vertex"],
                    "runtime": {
                        "max_input_tokens": 1000000,
                        "max_output_tokens": 128000,
                        "effort_levels": ["low", "medium", "high", "xhigh", "max"],
                        "default_effort": cc_effort,
                        "capabilities": ["adaptive_thinking", "web_search"],
                    },
                }
            ]
            if extra_cc_model:
                cc_models.append({
                    "id": "claude-haiku-5-6",
                    "name": "Haiku 5.6",
                    "section": "main",
                    "offered_on": ["first_party"],
                    "runtime": {"max_input_tokens": 1000000, "max_output_tokens": 64000, "default_effort": "low", "capabilities": ["web_search"]},
                })
            chat_models = [
                {
                    "id": "claude-opus-5-6",
                    "name": "Opus 5.6",
                    "supports_fast_mode": chat_fast,
                    "offered_on": ["first_party"],
                    "runtime": {"max_input_tokens": 1000000, "max_output_tokens": 128000, "default_effort": "medium", "capabilities": ["adaptive_thinking"]},
                }
            ]
            doc = {
                "$schema": CLAUDE_SIGNED_MODEL_CATALOG_SCHEMA,
                "schema_version": 1,
                "version": version,
                "issued_at": "2026-12-22T12:00:00Z",
                "expires_at": expires,
                "key_id": "claude-code-release-signing-key",
                "surfaces": {
                    "cc": {"model_selector_state": [{"id": "cc", "model": "claude-opus-5-6", "thinking": {"type": "effort", "effort": cc_effort}}], "model_selector_config": [{"models": cc_models}]},
                    "ccd": {"model_selector_state": [], "model_selector_config": [{"models": cc_models[:1]}]},
                    "ccr": {"model_selector_state": [], "model_selector_config": [{"models": cc_models[:1]}]},
                    "chat": {"model_selector_state": [], "model_selector_config": [{"models": chat_models}]},
                    "cowork": {"model_selector_state": [], "model_selector_config": [{"models": chat_models}]},
                },
            }
            return json.dumps(doc).encode("utf-8")

        cur = {"cat": make_cat(8569), "sig": b""}
        cur["sig"] = sign_cat(cur["cat"])

        def opener(req, timeout=15.0):
            if req.full_url.endswith(".raw-sig.json"):
                return _FakeResponse(cur["sig"], 200)
            return _FakeResponse(cur["cat"], 200)

        with tempfile.TemporaryDirectory() as td:
            client = ConditionalHttpClient(cache_dir=pathlib.Path(td), opener=opener)
            state: dict = {}
            db = load_novelty_db(pathlib.Path(td) / "nov.json")
            scanner = NativeDistributionScanner(http_client=client, baseline_store=state)
            cfgs = [{
                "id": "claude-model-catalog-v1",
                "url": CLAUDE_SIGNED_MODEL_CATALOG,
                "signature_sidecar_url": CLAUDE_SIGNED_MODEL_CATALOG + ".raw-sig.json",
                "signature_context_prefix": CLAUDE_MODEL_CATALOG_CONTEXT,
                "public_key_pem": pub_pem,
                "expected_public_key_sha256": pub_der_sha,
                "provider": "Anthropic",
                "provider_slug": "anthropic",
                "parser": "claude_model_catalog",
            }]

            # 1. Valid baseline 8569 accepted & signature verified
            scanner.scan_signed_model_catalogs(state, db, catalogs=cfgs)
            self.assertEqual(state["signed_model_catalogs"]["claude-model-catalog-v1"]["catalog_version"], 8569)
            self.assertTrue(state["signed_model_catalogs"]["claude-model-catalog-v1"]["signature_status"]["signature_verified"])
            self.assertEqual(len(scanner.last_alerts), 0)

            # 2. Routine re-sign 8570 with identical surfaces -> persisted in history, ZERO alerts
            cur["cat"] = make_cat(8570)
            cur["sig"] = sign_cat(cur["cat"])
            scanner.scan_signed_model_catalogs(state, db, catalogs=cfgs)
            self.assertEqual(state["signed_model_catalogs"]["claude-model-catalog-v1"]["catalog_version"], 8570)
            self.assertEqual(len(state["signed_model_catalogs"]["claude-model-catalog-v1"]["version_history"]), 2)
            self.assertEqual(len(scanner.last_alerts), 0)

            # 3. Tampered payload rejected (fail closed -> PARSER_FAILURE)
            cur["cat"] = make_cat(8571, cc_effort="high")
            scanner.scan_signed_model_catalogs(state, db, catalogs=cfgs)
            self.assertEqual(scanner.last_probe_results["catalog:claude-model-catalog-v1"].state, ProbeState.PARSER_FAILURE)
            self.assertEqual(state["signed_model_catalogs"]["claude-model-catalog-v1"]["catalog_version"], 8570)

            # 4. Expired catalog rejected (fail closed)
            cur["cat"] = make_cat(8571, expires="2020-01-01T00:00:00Z")
            cur["sig"] = sign_cat(cur["cat"])
            scanner.scan_signed_model_catalogs(state, db, catalogs=cfgs)
            self.assertEqual(scanner.last_probe_results["catalog:claude-model-catalog-v1"].state, ProbeState.PARSER_FAILURE)
            self.assertEqual(state["signed_model_catalogs"]["claude-model-catalog-v1"]["catalog_version"], 8570)

            # 5. Rolled-back catalog version rejected (8568 < 8570 -> PARSER_FAILURE)
            cur["cat"] = make_cat(8568)
            cur["sig"] = sign_cat(cur["cat"])
            scanner.scan_signed_model_catalogs(state, db, catalogs=cfgs)
            self.assertEqual(scanner.last_probe_results["catalog:claude-model-catalog-v1"].state, ProbeState.PARSER_FAILURE)
            self.assertEqual(state["signed_model_catalogs"]["claude-model-catalog-v1"]["catalog_version"], 8570)

            # 6. Genuine 5-surface change alerts cleanly
            cur["cat"] = make_cat(8572, chat_fast=False, cc_effort="high", extra_cc_model=True)
            cur["sig"] = sign_cat(cur["cat"])
            scanner.scan_signed_model_catalogs(state, db, catalogs=cfgs)
            self.assertEqual(state["signed_model_catalogs"]["claude-model-catalog-v1"]["catalog_version"], 8572)
            self.assertEqual(len(scanner.last_alerts), 1)
            diff_ev = scanner.last_alerts[0]["private_evidence"]["diff"]
            self.assertIn("cc", diff_ev["surfaces"])
            self.assertIn("chat", diff_ev["surfaces"])
            self.assertIn("cowork", diff_ev["surfaces"])
            self.assertIn("claude-haiku-5-6", diff_ev["surfaces"]["cc"]["added_models"])

    def test_claude_code_native_initial_seed_both_channels_suppresses_backward_diff_and_alerts_forward_bump(self) -> None:
        """Initial seeding when BOTH latest (2.1.355) and stable (2.1.352) return HTTP 200 manifests
        and binaries must emit ZERO cards and ZERO alerts (no backward diff flood), while a subsequent
        forward bump (2.1.356) diffs against 2.1.355 and alerts cleanly.
        """
        bin_352 = (
            b"Bun!" + b"\x01\x00\x00\x80abc\x00"
            + b'const M=[{id:"claude-opus-5-5",family:"opus",contextWindow:200000,maxOutputTokens:64000,inputCost:15,outputCost:75}];'
        )
        bin_355 = (
            b"Bun!" + b"\x01\x00\x00\x80abc\x00"
            + b'const M=[{id:"claude-opus-5-5",family:"opus",contextWindow:200000,maxOutputTokens:64000,inputCost:15,outputCost:75},'
            + b'{id:"claude-opus-5-6",family:"opus",contextWindow:1000000,maxOutputTokens:128000,inputCost:4,outputCost:20}];'
        )
        bin_356 = (
            b"Bun!" + b"\x01\x00\x00\x80abc\x00"
            + b'const M=[{id:"claude-opus-5-5",family:"opus",contextWindow:200000,maxOutputTokens:64000,inputCost:15,outputCost:75},'
            + b'{id:"claude-opus-5-6",family:"opus",contextWindow:1000000,maxOutputTokens:128000,inputCost:4,outputCost:20},'
            + b'{id:"claude-sonnet-5-7",family:"sonnet",contextWindow:1000000,maxOutputTokens:128000,inputCost:3,outputCost:15}];'
        )
        bins = {"2.1.352": bin_352, "2.1.355": bin_355, "2.1.356": bin_356}
        shas = {v: hashlib.sha256(b).hexdigest() for v, b in bins.items()}
        phase = {"latest": "2.1.355", "stable": "2.1.352"}

        def opener(req, timeout=15.0):
            u = req.full_url
            if u.endswith("/latest"):
                return _FakeResponse(phase["latest"].encode("utf-8"), 200)
            if u.endswith("/stable"):
                return _FakeResponse(phase["stable"].encode("utf-8"), 200)
            for ver, payload in bins.items():
                if u.endswith(f"/{ver}/manifest.json"):
                    return _FakeResponse(json.dumps({
                        "version": ver,
                        "commit": f"commit-{ver}",
                        "buildDate": "2026-12-22T12:00:00Z",
                        "platforms": {"linux-x64": {"binary": "claude", "checksum": shas[ver], "size": len(payload)}},
                    }).encode("utf-8"), 200)
                if u.endswith(f"/{ver}/linux-x64/claude"):
                    return _FakeResponse(payload, 200, {"Content-Length": str(len(payload))})
            raise urllib.error.HTTPError(u, 404, "Not Found", {}, None)

        with tempfile.TemporaryDirectory() as td:
            client = ConditionalHttpClient(cache_dir=pathlib.Path(td), opener=opener)
            state: dict = {}
            db = load_novelty_db(pathlib.Path(td) / "nov.json")
            scanner = NativeDistributionScanner(http_client=client, baseline_store=state, download_binaries=True)

            # Cycle 1: Initial baseline with both latest=2.1.355 and stable=2.1.352 returning 200 -> 0 cards, 0 alerts
            cards_0, changed_0 = scanner.scan_claude_code_native(state, db)
            self.assertTrue(changed_0)
            self.assertEqual(cards_0, [])
            self.assertEqual(scanner.last_alerts, [])
            self.assertIn("2.1.355", state["claude_code_native"]["manifests"])
            self.assertIn("2.1.352", state["claude_code_native"]["manifests"])
            self.assertEqual(db["findings"]["claude-code-native:2.1.355"]["classification"], "NEWLY_DISCOVERED_HISTORICAL")
            self.assertEqual(db["findings"]["claude-code-native:2.1.352"]["classification"], "NEWLY_DISCOVERED_HISTORICAL")

            # Cycle 2: Real forward bump to 2.1.356 diffs against 2.1.355 and emits 1 card + 1 alert
            phase["latest"] = "2.1.356"
            scanner.last_alerts = []
            cards_1, changed_1 = scanner.scan_claude_code_native(state, db)
            self.assertTrue(changed_1)
            self.assertEqual(len(cards_1), 1)
            self.assertEqual(cards_1[0]["build_transition"], "2.1.355 -> 2.1.356")
            self.assertEqual([m["id"] for m in cards_1[0]["models"]], ["claude-sonnet-5-7"])
            self.assertEqual(len(scanner.last_alerts), 1)
            self.assertEqual(scanner.last_alerts[0]["category"], "new_unannounced_model")
            self.assertEqual(db["findings"]["claude-code-native:2.1.356"]["classification"], "NEW_IMPLEMENTATION")


    def test_bun_glued_string_boundaries_rejected_while_clean_ids_kept(self) -> None:
        raw_bun = (
            b"Bun!" + b"\x01\x00\x00\x80abc\x00"
            + b'us.anthropic.claude-opus-5-6May'
            + b' us.anthropic.claude-opus-4-7Claude'
            + b' us.anthropic.claude-sonnet-5-6original_works_guidanceus.anthropic.claude-opus-4-5-20251101-v1'
            + b' us.anthropic.claude-fable-5-2claude-opus-4-5'
            + b' allowForChatdeletes_rowsanthropic/bad-token'
            + b' "us.anthropic.claude-opus-5-6-v1:0"'
            + b' "us.anthropic.claude-sonnet-5-6-v1:0"'
        )
        res = analyze_artifact(raw_bun, filename="claude-2.1.355-linux-x64", artifact_format="bun")
        ids = set(res["models"].keys())
        self.assertIn("claude-opus-5-6-v1", ids)
        self.assertIn("claude-sonnet-5-6-v1", ids)
        for noisy in (
            "claude-opus-5-6May",
            "claude-opus-4-7Claude",
            "claude-fable-5-2claude-opus-4-5",
            "claude-sonnet-5-6original_works_guidanceus.anthropic.claude-opus-4-5-20251101-v1",
            "agent-taskf688f3fc-1d05-5bd1-9c48-9854ec083044",
            "allowForChatdeletes_rowsanthropic",
            "bad-token",
        ):
            self.assertNotIn(noisy, ids)
        self.assertFalse(is_plausible_model_id("claude-opus-5-6May"))
        self.assertFalse(is_plausible_model_id("agent-taskf688f3fc-1d05-5bd1-9c48-9854ec083044"))
        self.assertTrue(is_plausible_model_id("MAI-Code-1.1-Flash"))

    def test_p0_claude_glued_ids_rejected_valid_preserved_and_cleanup_no_alerts(self) -> None:
        """All 16+ confirmed glued Claude IDs rejected; valid/future/dated/provider IDs kept; cleanup emits 0 removal/rediscovery alerts."""
        invalid_glued_ids = (
            "claude-fable-5-2claude-opus-4-5",
            "claude-haiku-5-5us.anthropic.claude-fable-5-1Claude",
            "claude-mythos-5January",
            "claude-opus-4-6-v1context_changed_instruction_linesClaude",
            "claude-opus-4-6-v1context_changed_instruction_linesattached_pdf_by_pathclaude-mythos-5-1Claude",
            "claude-opus-4-7Claude",
            "claude-opus-4-7Sonnet",
            "claude-opus-5-5opus_5_6_prompt_bundleus.anthropic.claude-opus-4-1-20250805-v1",
            "claude-opus-5-5us.anthropic.claude-opus-4-1-20250805-v1",
            "claude-opus-5-6May",
            "claude-sonnet-5-5us.anthropic.claude-sonnet-4-6lean_promptopus_5_prompt_bundleClaude",
            "claude-sonnet-5-6original",
            "claude-sonnet-5-6original_works_guidanceus.anthropic.claude-opus-4-5-20251101-v1",
            "chromeReachedNoBrowserchrome-no-browserclaudecode",
            "claudeCodeSessionIdheadless_raised_jit_policytranscript_queued_agent_rowsauto_mod",
            "turnElapsedMsdoc_searchclaudecode",
            "audience1601185624273.8899143856786",
        )
        for bad in invalid_glued_ids:
            self.assertFalse(is_plausible_model_id(bad), f"Expected invalid ID to be rejected: {bad}")

        for non_model_hdr in (
            "chat-memory-empty",
            "files-by-reference",
            "mcp-poller",
            "remote-control-meta",
            "result-follows",
            "sources-relay",
        ):
            self.assertFalse(is_valid_provider_mapped_model_id(non_model_hdr))

        valid_ids = (
            "claude-3-5-haiku-20241022-v1",
            "claude-3-5-sonnet-20241022-v2",
            "claude-3-7-sonnet-20250219-v1",
            "claude-haiku-4-5-20251001-v1",
            "claude-opus-4-1-20250805-v1",
            "claude-opus-4-5-20251101-v1",
            "claude-opus-4-6-v1",
            "claude-opus-4-7",
            "claude-opus-4-8",
            "claude-sonnet-5",
            "claude-sonnet-5-6",
            "claude-opus-5-6",
            "claude-fable-5-2",
            "claude-fable-5-2-pre-efs-zdr",
            "claude-mythos-5-1",
            "claude-zephyr-7-0-20270501-v1",
            "us.anthropic.claude-opus-4-5-20251101-v1:0",
            "vertex_ai/claude-opus-5-6@20270115",
            "bedrock/claude-fable-5-2",
            "azure_ai/gpt-6.3-sol",
            "gemini-4-neon-2-qcd",
        )
        for good in valid_ids:
            self.assertTrue(is_plausible_model_id(good), f"Expected valid ID to be preserved: {good}")

        # Verify diff_artifact_analyses produces 0 removal/addition alerts when cleaning invalid IDs out of baseline
        dirty_old = {
            "models": {
                "claude-opus-4-8": {"id": "claude-opus-4-8", "discovery_methods": ["provider_mapping"], "specs": {}},
                "claude-sonnet-5-6original": {"id": "claude-sonnet-5-6original", "discovery_methods": ["provider_mapping"], "specs": {}},
                "claude-opus-5-6May": {"id": "claude-opus-5-6May", "discovery_methods": ["provider_mapping"], "specs": {}},
                "mcp-poller": {"id": "mcp-poller", "discovery_methods": ["provider_mapping"], "specs": {}},
            },
            "provider_mappings": {},
            "migration_docs": [],
        }
        cleaned_old, removed_ids = sanitize_artifact_analysis(dirty_old)
        self.assertEqual(set(removed_ids), {"claude-sonnet-5-6original", "claude-opus-5-6May", "mcp-poller"})
        self.assertEqual(list(cleaned_old["models"].keys()), ["claude-opus-4-8"])
        diff_clean = diff_artifact_analyses(dirty_old, cleaned_old)
        self.assertEqual(diff_clean["added_models"], [])
        self.assertEqual(diff_clean["removed_models"], [])

        # Replay Claude Code native releases: 2.1.355 (historical) -> 2.1.358 (no new valid models) -> 2.1.359 (new claude-zephyr-6-0)
        bun_358 = (
            b"Bun!\x01\x00\x00\x80abc\x00"
            b"us.anthropic.claude-opus-4-8"
            b" us.anthropic.claude-sonnet-5-6original_works_guidanceus.anthropic.claude-opus-4-5-20251101-v1"
            b" anthropic/mcp-poller anthropic/remote-control-meta"
        )
        bun_359 = bun_358 + b" us.anthropic.claude-zephyr-6-0-20270315-v1:0"
        shas = {
            "2.1.358": hashlib.sha256(bun_358).hexdigest(),
            "2.1.359": hashlib.sha256(bun_359).hexdigest(),
        }
        phase = {"latest": "2.1.358"}

        def opener(req, timeout=15.0):
            u = req.full_url
            if u.endswith("/latest") or u.endswith("/stable"):
                return _FakeResponse(phase["latest"].encode("utf-8"), 200)
            for ver, payload in (("2.1.358", bun_358), ("2.1.359", bun_359)):
                if u.endswith(f"/{ver}/manifest.json"):
                    return _FakeResponse(json.dumps({
                        "version": ver,
                        "commit": f"commit-{ver}",
                        "buildDate": "2026-12-31T05:00:00Z",
                        "platforms": {"linux-x64": {"binary": "claude", "checksum": shas[ver], "size": len(payload)}},
                    }).encode("utf-8"), 200)
                if u.endswith(f"/{ver}/linux-x64/claude"):
                    return _FakeResponse(payload, 200, {"Content-Length": str(len(payload))})
            raise urllib.error.HTTPError(u, 404, "Not Found", {}, None)

        with tempfile.TemporaryDirectory() as td:
            state_path = pathlib.Path(td) / "native_state.json"
            nov_path = pathlib.Path(td) / "nov.json"
            # Pre-seed persisted state matching cleaned historical 2.1.355 (containing claude-sonnet-5-6 & claude-opus-4-5-20251101-v1)
            seed_state = {
                "post_fix_observation_started_at": "2026-12-31T04:55:00+00:00",
                "claude_code_native": {
                    "channels": {"latest": "2.1.355", "stable": "2.1.355"},
                    "manifests": {
                        "2.1.355": {
                            "manifest": {"version": "2.1.355"},
                            "analysis": {
                                "models": {
                                    "claude-opus-4-8": {"id": "claude-opus-4-8", "discovery_methods": ["provider_mapping"], "specs": {"providers": {"value": ["aws_bedrock"], "provenance": "confirmed"}}},
                                    "claude-sonnet-5-6": {"id": "claude-sonnet-5-6", "discovery_methods": ["provider_mapping"], "specs": {"providers": {"value": ["aws_bedrock"], "provenance": "confirmed"}}},
                                    "claude-opus-4-5-20251101-v1": {"id": "claude-opus-4-5-20251101-v1", "discovery_methods": ["provider_mapping"], "specs": {"providers": {"value": ["aws_bedrock"], "provenance": "confirmed"}}},
                                    # Stale invalid ID left in an older manifest must NOT trigger removal/rediscovery alerts
                                    "claude-opus-5-6May": {"id": "claude-opus-5-6May", "discovery_methods": ["provider_mapping"], "specs": {}},
                                },
                                "provider_mappings": {},
                                "migration_docs": [],
                            },
                            "first_seen_at": "2026-12-30T05:00:00Z",
                            "channel": "latest",
                        }
                    },
                },
            }
            state_path.write_text(json.dumps(seed_state), encoding="utf-8")

            # Runner 1: 2.1.358 arrives with same valid models + glued garbage -> 0 model cards, 0 glued IDs stored
            client1 = ConditionalHttpClient(cache_dir=pathlib.Path(td) / "c1", opener=opener)
            sc1 = NativeDistributionScanner(http_client=client1, state_path=state_path, novelty_db_path=nov_path, download_binaries=True)
            st1 = sc1._load_state()
            db1 = load_novelty_db(nov_path)
            cards_358, _ = sc1.scan_claude_code_native(st1, db1)
            sc1._save_state(st1)
            self.assertEqual(cards_358, [], "Cleanup and glued strings must NOT generate model cards or rediscovery alerts")
            stored_358_models = set(st1["claude_code_native"]["manifests"]["2.1.358"]["analysis"]["models"].keys())
            self.assertEqual(stored_358_models, {"claude-opus-4-8", "claude-sonnet-5-6", "claude-opus-4-5-20251101-v1"})

            # Runner 2 (fresh restart, empty cache): 2.1.359 adds genuinely NEW future model claude-zephyr-6-0-20270315-v1
            phase["latest"] = "2.1.359"
            client2 = ConditionalHttpClient(cache_dir=pathlib.Path(td) / "c2", opener=opener)
            sc2 = NativeDistributionScanner(http_client=client2, state_path=state_path, novelty_db_path=nov_path, download_binaries=True)
            st2 = sc2._load_state()
            db2 = load_novelty_db(nov_path)
            cards_359, _ = sc2.scan_claude_code_native(st2, db2)
            sc2._save_state(st2)
            self.assertEqual(len(cards_359), 1)
            self.assertEqual([m["id"] for m in cards_359[0]["models"]], ["claude-zephyr-6-0-20270315-v1"])
            # Persisted observation metadata survives across runner restarts
            reloaded = json.loads(state_path.read_text(encoding="utf-8"))
            self.assertEqual(reloaded["post_fix_observation_started_at"], "2026-12-31T04:55:00+00:00")


if __name__ == "__main__":
    unittest.main()
