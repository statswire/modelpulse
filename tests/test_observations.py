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
