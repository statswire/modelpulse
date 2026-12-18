"""Offline replay of public technical artifacts and isolated observation state."""
import base64
import hashlib
import io
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
import tarfile
import tempfile
import unittest
from unittest.mock import Mock
from urllib.error import HTTPError

from tracker import observe
from tracker.technical_artifacts import parse_artifact

NOW = datetime(2026, 12, 18, tzinfo=timezone.utc)


def archive(files):
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as output:
        for name, data in files.items():
            entry = tarfile.TarInfo(name)
            entry.size = len(data)
            output.addfile(entry, io.BytesIO(data))
    return buf.getvalue()


class ArtifactTests(unittest.TestCase):
    def test_bedrock_profile_identifiers_are_structured_not_models(self):
        body = b"""static readonly CLAUDE = new FoundationModelIdentifier('anthropic.claude-sonnet');
        inference_profile_id = 'us.anthropic.claude-sonnet'; cross-region-profile: 'global.anthropic.claude'"""
        rows, proof = parse_artifact("bedrock-cdk", body, lambda url: b"", {})
        kinds = {row["kind"] for row in rows}
        self.assertIn("infrastructure_id", kinds)
        self.assertIn("inference_profile", kinds)
        self.assertTrue(all(row["scope"] == "bedrock" or row["kind"] == "infrastructure_id" for row in rows))
        self.assertEqual(proof["verification"], "public_source")
    def test_html_release_notices_are_parsed_as_subject_only(self):
        for source, body, kind in [
            ("xai-releases", b"<html><body><p>grok-voice-3.0 replaces grok-voice-latest</p></body></html>", "alias_transition"),
            ("mistral-releases", b"<html><body><h2>Workflows General Availability</h2></body></html>", "product_release"),
        ]:
            rows, proof = parse_artifact(source, body, lambda url: b"", {})
            self.assertTrue(rows)
            self.assertEqual({r["kind"] for r in rows}, {kind})
            self.assertEqual(proof["verification"], "public_source")
    def test_backlog_release_parsers_are_subject_only(self):
        cases = [
            ("xai-releases", b"November: grok-voice-3.0 replaced grok-voice-latest.", "xai", "alias_transition"),
            ("meta-models", b"Muse Wonder and Muse Spark Open provide 1M-token context.", "meta", "model_family"),
            ("mistral-releases", b"## Workflows General Availability\n## Studio release", "mistral", "product_release"),
        ]
        for source, body, scope, kind in cases:
            rows, proof = parse_artifact(source, body, lambda url: b"", {})
            self.assertTrue(rows)
            self.assertEqual({r["scope"] for r in rows}, {scope})
            self.assertEqual({r["kind"] for r in rows}, {kind})
            self.assertIn("public_source", proof["verification"])

    def test_genkit_digest_and_adapter_scope(self):
        data = archive({"package/src/googleai/gemini.ts": b"'gemini-3-pro-preview' 'gemini-3-pro-preview-customtools'",
                        "package/src/vertexai/gemini.ts": b"'gemini-3-pro-preview'"})
        manifest = json.dumps({"name": "@genkit-ai/google-genai", "version": "1.29.0",
                               "dist": {"tarball": "https://registry.npmjs.org/a.tgz",
                                        "integrity": "sha512-" + base64.b64encode(hashlib.sha512(data).digest()).decode()}}).encode()
        with self.assertRaisesRegex(ValueError, "checksum mismatch"):
            parse_artifact("genkit", manifest, lambda url: data + b"x", {})
        download = Mock(return_value=data)
        rows, proof = parse_artifact("genkit", manifest, download, {})
        self.assertEqual([r["scope"] for r in rows if r["id"].endswith("customtools")], ["googleai"])
        self.assertEqual({r["scope"] for r in rows if r["id"] == "gemini-3-pro-preview"}, {"googleai", "vertexai"})
        self.assertIsNone(parse_artifact("genkit", manifest, download, proof)[0])
        download.assert_called_once()

    def test_pypi_aliases_and_tokenizer_prefix_are_not_models(self):
        url = "https://example.org/" + "f" * 64 + "/a.pt"
        for source, name, member, text, kinds in [
            ("whisper", "openai-whisper", "whisper/__init__.py",
             f"_MODELS = {{'large-v3-turbo': '{url}', 'turbo': '{url}'}}", {"checkpoint_alias"}),
            ("tiktoken", "tiktoken", "tiktoken/model.py",
             "MODEL_TO_ENCODING={'gpt-4':'cl100k_base'}\nMODEL_PREFIX_TO_ENCODING={'gpt-5-':'o200k_base'}",
             {"tokenizer_prefix", "tokenizer"}),
        ]:
            data = archive({"dist/" + member: (text + "\nraise RuntimeError()").encode()})
            manifest = json.dumps({"info": {"name": name, "version": "1"}, "urls": [{
                "url": "https://files.pythonhosted.org/a.tar.gz", "packagetype": "sdist", "yanked": False,
                "digests": {"sha256": hashlib.sha256(data).hexdigest()}, "upload_time_iso_8601": NOW.isoformat()}]}).encode()
            rows, _ = parse_artifact(source, manifest, lambda url: data, {})
            self.assertEqual(len(rows), 2)
            self.assertEqual({r["kind"] for r in rows}, kinds)

    def test_versioned_client_selection_and_build_pins(self):
        payload = json.dumps({"models": [{"modelId": "lab/model", "modelFile": "m.litertlm",
                                         "maxContextLength": 32000, "commitHash": "a" * 40}]}).encode()
        sha = hashlib.sha1(f"blob {len(payload)}\0".encode() + payload).hexdigest()
        manifest = json.dumps([{"name": "1_0_9.json", "sha": "old"}, {"name": "1_0_11.json", "sha": sha}]).encode()
        rows, proof = parse_artifact("edge-gallery", manifest, lambda url: payload, {})
        self.assertTrue(proof["url"].endswith("/1_0_11.json"))
        self.assertEqual(rows[0]["metadata"]["settings"]["maxContextLength"], 32000)
        with self.assertRaises(ValueError):
            parse_artifact("edge-gallery", manifest, lambda url: payload + b" ", {})

    def test_fixed_xai_mistral_and_new_early_discovery_adapters_deduplicate_cleanly(self):
        # 1. Repeated xAI mentions and Mistral llms.txt bullets must deduplicate without Conflicting observations
        xai_md = (
            b"## November\n\n### grok-voice-3.0\n`grok-voice-3.0` released.\n"
            b"### grok-voice-2.0\nUpgrade to `grok-voice-3.0`.\n"
        )
        rows, _ = parse_artifact("xai-releases", xai_md, lambda url: b"", {})
        ids = [r["id"] for r in rows]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertIn("grok-voice-3.0", ids)

        mistral_llms = (
            b"- 2026-12-17 \xe2\x80\x94 [Workflows General Availability](/llms/resources/release-notes/workflows-ga/llms.txt) (Improvement \xc2\xb7 Studio)\n"
            b"- 2026-12-03 \xe2\x80\x94 [Workflows General Availability](/llms/resources/release-notes/workflows-ga/llms.txt) (Duplicate)\n"
        )
        mrows, _ = parse_artifact("mistral-releases", mistral_llms, lambda url: b"", {})
        self.assertEqual(len(mrows), 1)
        self.assertEqual(mrows[0]["metadata"]["published_at"], "2026-12-17")

        # 2. xai-models pricing table with long-context tiers avoids duplicate key conflicts
        xai_models_md = (
            b"### Text API Pricing\n"
            b"| Model | Context | Input / 1M tokens | Cached input / 1M tokens | Output / 1M tokens |\n"
            b"| --- | --- | --- | --- | --- |\n"
            b"| grok-4.7 (< 200k prompt tokens) | 500k | $2.00 | $0.50 | $6.00 |\n"
            b"| grok-4.7 (\xe2\x89\xa5 200k prompt tokens) | 500k | $4.00 | $1.00 | $12.00 |\n"
        )
        xm_rows, _ = parse_artifact("xai-models", xai_models_md, lambda url: b"", {})
        self.assertEqual(len(xm_rows), 2)
        self.assertEqual(len({(r["id"], r["scope"], r["kind"]) for r in xm_rows}), 2)

        # 3. mistral-models llms.txt extracts aliases, context window, and MoE parameter metadata
        mm_txt = (
            b"## Featured models\n"
            b"- [Mistral 5 Flash](/llms/models/mistral-5-flash/llms.txt) "
            b"(v5.0 \xc2\xb7 `mistral-5-flash`, `mistral-5-0-flash` \xc2\xb7 1M context): "
            b"422B (24B active) Mixture-of-Experts model.\n"
        )
        mm_rows, _ = parse_artifact("mistral-models", mm_txt, lambda url: b"", {})
        by_mid = {r["id"]: r for r in mm_rows}
        self.assertIn("mistral-5-flash", by_mid)
        self.assertIn("mistral-5-0-flash", by_mid)
        self.assertEqual(by_mid["mistral-5-flash"]["metadata"]["total_params"], "422B")
        self.assertEqual(by_mid["mistral-5-flash"]["metadata"]["active_params"], "24B")
        self.assertEqual(by_mid["mistral-5-flash"]["metadata"]["context_window"], "1M")

        # 4. Cross-language TS SDK unions and @google/genai ThinkingLevel enum
        ts_ant = b"export type Model = 'claude-opus-5-5' | 'claude-mythos-5-2' | (string & {});"
        ant_rows, _ = parse_artifact("anthropic-js-models", ts_ant, lambda url: b"", {})
        self.assertEqual({r["id"] for r in ant_rows}, {"claude-opus-5-5", "claude-mythos-5-2"})

        ts_xai = b'export type KnownModelId = "grok-4.7" | "grok-4.6";'
        xai_ts_rows, _ = parse_artifact("xai-ts-models", ts_xai, lambda url: b"", {})
        self.assertEqual({r["id"] for r in xai_ts_rows}, {"grok-4.7", "grok-4.6"})

        g_pkg = archive({
            "package/dist/vertex_internal/index.d.ts":
            b'enum ThinkingLevel { LOW = "LOW", HIGH = "HIGH", MAX = "MAX" }\nconst M = "gemini-4-helium-medium";'
        })
        g_manifest = json.dumps({
            "name": "@google/genai",
            "version": "3.12.0",
            "dist": {
                "tarball": "https://registry.npmjs.org/@google/genai/-/genai-3.12.0.tgz",
                "integrity": "sha512-" + base64.b64encode(hashlib.sha512(g_pkg).digest()).decode(),
            },
        }).encode()
        g_rows, _ = parse_artifact("google-genai-js", g_manifest, lambda url: g_pkg, {})
        self.assertEqual({r["id"] for r in g_rows}, {"LOW", "HIGH", "MAX", "gemini-4-helium-medium"})


class ObservationTests(unittest.TestCase):
    def test_promotion_requires_cycles_change_and_independent_card_overlap(self):
        source = "openai-go-chat"
        payload = b'type ChatModel = string\nconst (\nChatModelA ChatModel = "gpt-a"\n)\n'
        for hour in (0, 1, 2):
            observe.poll(self.db, source, Mock(return_value=(payload.replace(b"gpt-a", f"gpt-{hour}".encode()), "")),
                          NOW + timedelta(hours=hour))
        evaluation = observe.promotion_evaluation(self.db, [
            {"models": [{"id": "gpt-a"}]},
        ])
        gate = evaluation["sources"][source]
        self.assertEqual(gate["mode"], "observation")
        self.assertIn("requires 3", gate["reason"])

    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.db = observe._open_store(Path(directory.name))
        self.addCleanup(self.db.close)

    def test_sdk_provenance_across_checkpoint_and_failed_refresh(self):
        go = b'type ChatModel = string\nconst (\nChatModelA ChatModel = "gpt-a"\n)\n'
        js = b"export type ChatModel =\n | 'gpt-a';\nexport type Other = 'ignore';"
        source = "openai-go-chat"
        for name, payload in [(source, go), ("openai-js-chat", js)]:
            result = observe.poll(self.db, name, Mock(return_value=(payload, "")), NOW)
            self.assertEqual(result["records"], 1)
        directory = Path(self.db.execute("PRAGMA database_list").fetchone()["file"]).parent
        self.db.close()
        self.db = observe._open_store(directory)
        self.addCleanup(self.db.close)
        updated = go.replace(b"ChatModelA", b"// Deprecated: old\nChatModelA")
        for hour, body, status in [(6, updated, "ok"), (12, go.replace(b")", b""), "failed")]:
            result = observe.poll(self.db, source, Mock(return_value=(body, "")), NOW + timedelta(hours=hour))
            self.assertEqual(result["status"], status)
        report = observe.report(self.db, [], {})
        subject, = report["subjects"]
        self.assertEqual(subject["origins"], ["openai-sdk"])
        self.assertEqual(subject["evidence_statuses"], ["sdk_declared", "sdk_deprecated"])
        latest = next(r for r in subject["observations"] if r["source"] == source)
        self.assertEqual(latest["changed_fields"], ["deprecated"])
        self.assertEqual(latest["first_seen"], NOW.isoformat())
        self.assertEqual(latest["history"][0]["proof"]["sha256"], hashlib.sha256(go).hexdigest())
        self.assertEqual(report["health"][0]["proof"]["sha256"], hashlib.sha256(updated).hexdigest())
        self.assertEqual(report, observe.report(self.db, [], {}))
        editorial = observe.export_editorial(self.db, [], {})
        self.assertEqual(editorial["mode"], "observation_only")
        self.assertFalse(editorial["promotion"] == "enabled")
        exported_subject, = editorial["subjects"]
        self.assertTrue(all(r["identifier"] == exported_subject["identifier"]
                            for r in exported_subject["observations"]))

    def test_unchanged_failure_and_subsequent_observation(self):
        source = "openai-chat"
        responses = Mock(side_effect=[
            (b'ChatModel = Literal["gpt-4"]', "a"),
            (None, "a"),
            (b'ChatModel = str', "b"),
            (b'ChatModel = Literal["gpt-4", "gpt-5"]', "c")])
        statuses = []
        for hour in (0, 0, 1, 2, 3):
            result = observe.poll(self.db, source, responses, NOW + timedelta(hours=hour))
            statuses.append(result["status"])
        self.assertEqual(statuses, ["ok", "not_due", "ok", "failed", "ok"])
        self.assertEqual(responses.call_args.args[1], "a")
        events = self.db.execute("SELECT identifier,event FROM evidence ORDER BY seq")
        self.assertEqual([tuple(row) for row in events], [("gpt-4", "seed"), ("gpt-5", "first_observed")])

    def test_history_preserves_full_burst_and_exact_correlation(self):
        models = [f"gemini-{i}" for i in range(150)]
        def rows(limit):
            return [{"id": m, "scope": "lab", "kind": "capability",
                     "metadata": {"context": limit if i == 1 else 1024}} for i, m in enumerate(models)]
        with self.db:
            self.assertEqual(observe._save_rows(self.db, "lab", rows(4096), NOW.isoformat(), {}), 150)
            self.assertEqual(observe._save_rows(self.db, "lab", rows(8192), NOW.isoformat(), {}), 1)
        cards = [{"id": "a", "scanner": "models-dev-api", "models": [{"id": "gemini-1"}]},
                 {"id": "b", "scanner": "models-dev-git", "models": [{"id": "gemini-1"}]}]
        result = observe.report(self.db, cards, {"gemini-1": {"tiers": ["free"]}})
        subjects = {s["id"]: s for s in result["subjects"]}
        self.assertEqual(len(subjects), 150)
        self.assertEqual(subjects["gemini-1"]["origins"], ["lab", "models-dev"])
        self.assertEqual(subjects["gemini-1"]["quota_profile"]["tiers"], ["free"])
        self.assertEqual(subjects["gemini-1"]["observations"][0]["metadata"]["context"], 8192)
        self.assertFalse(subjects["gemini-10"]["matching_cards"])

    def test_rate_limit_blocks_sibling_on_same_host_and_restarts(self):
        fetch = Mock(side_effect=HTTPError("https://raw.githubusercontent.com/", 429, "wait", {"Retry-After": "7200"}, None))
        for hour, source in ((0, "openai-chat"), (1, "openai-responses")):
            self.assertEqual(observe.poll(self.db, source, fetch, NOW + timedelta(hours=hour))["status"], "failed")
        fetch.assert_called_once()
        self.assertEqual(self.db.execute("SELECT count(*) FROM evidence").fetchone()[0], 0)

    def test_poll_runs_promotion_export_and_durable_archive_roundtrip(self):
        source = "anthropic-models"
        v1 = b'ModelParam = Literal["claude-opus-4-7"]'
        v2 = b'ModelParam = Literal["claude-opus-4-7", "claude-mythos-5-2"]'
        responses = Mock(side_effect=[
            (v1, "e1"),
            (None, "e1"),
            (v2, "e2"),
        ])
        for hour in (0, 1, 2):
            res = observe.poll(self.db, source, responses, NOW + timedelta(hours=hour))
            self.assertEqual(res["status"], "ok")
        cards = [{"id": "c1", "scanner": "openrouter", "models": [{"id": "claude-opus-4-7"}]}]
        eval_out = observe.promotion_evaluation(self.db, cards)
        gate = eval_out["sources"][source]
        self.assertEqual(gate["mode"], "promote")
        self.assertEqual(gate["recommended_tier"], "alert_enabled")
        self.assertEqual(gate["successful_cycles"], 3)
        self.assertEqual(gate["observing_hours"], 3)
        self.assertEqual(gate["real_changes"], 1)

        editorial = observe.export_editorial(self.db, cards, {})
        promoted = editorial["promotable_events"]
        self.assertEqual(len(promoted), 1)
        self.assertEqual(promoted[0]["identifier"], "claude-mythos-5-2")
        self.assertEqual(promoted[0]["event"], "first_observed")

        with tempfile.TemporaryDirectory() as tmp2:
            arch_path = Path(tmp2) / "obs_archive.json.gz"
            observe.export_archive(self.db, arch_path)
            fresh_db = observe._open_store(Path(tmp2) / "recovered")
            try:
                restored = observe.restore_archive(fresh_db, arch_path)
                self.assertEqual(restored["restored_evidence"], 2)
                self.assertEqual(restored["restored_runs"], 3)
                ev2 = observe.promotion_evaluation(fresh_db, cards)
                self.assertEqual(ev2["sources"][source]["mode"], "promote")
            finally:
                fresh_db.close()

    def test_failed_poll_retry_respects_429_and_url_change(self):
        valid_xai = b"## November\n\n### grok-voice-3.0\n`grok-voice-3.0` released.\n"
        # (a) 24h adapter failing with ValueError stays not_due at +10m, retries & succeeds at +1h
        fetch_retry = Mock(side_effect=[
            (b"plain text without release notes", "etag-old"),
            (valid_xai, "etag-new"),
        ])
        self.assertEqual(observe.poll(self.db, "xai-releases", fetch_retry, NOW)["status"], "failed")
        self.assertEqual(observe.poll(self.db, "xai-releases", fetch_retry, NOW + timedelta(minutes=10)), {"status": "not_due", "last_status": "failed"})
        res_1h = observe.poll(self.db, "xai-releases", fetch_retry, NOW + timedelta(hours=1))
        self.assertEqual(res_1h["status"], "ok")
        self.assertEqual(fetch_retry.call_count, 2)

        # (b) HTTP 429 failure still stays not_due beyond 1h and respects Retry-After cooldown
        fetch_429 = Mock(side_effect=HTTPError("https://docs.mistral.ai/", 429, "limit", {"Retry-After": "10800"}, None))
        self.assertEqual(observe.poll(self.db, "mistral-releases", fetch_429, NOW)["status"], "failed")
        self.assertEqual(observe.poll(self.db, "mistral-releases", fetch_429, NOW + timedelta(hours=2)), {"status": "not_due", "last_status": "failed"})
        fetch_429.assert_called_once()

        # (c) Changing stored proof["source_url"] bypasses next_due and clears stale ETag
        with self.db:
            self.db.execute(
                "UPDATE polls SET etag='stale-etag', next_due=?, proof=? WHERE source='xai-releases'",
                ((NOW + timedelta(hours=20)).isoformat(), json.dumps({"source_url": "https://legacy.x.ai/changelog", "count": 1})),
            )
        fetch_url_change = Mock(return_value=(valid_xai, "etag-v2"))
        res_url = observe.poll(self.db, "xai-releases", fetch_url_change, NOW + timedelta(hours=2))
        self.assertEqual(res_url["status"], "ok")
        self.assertEqual(fetch_url_change.call_args.args[1], "")
