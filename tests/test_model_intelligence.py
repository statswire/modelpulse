import unittest
import tempfile
from pathlib import Path
import json

from tracker.model_intelligence import (
    build_model_intelligence,
    compare_subjects,
    editorial_discovery,
    verify_subject,
    write_editorial_exports,
    write_intelligence_pages,
)


class ModelIntelligenceTests(unittest.TestCase):
    def test_follow_up_requires_two_correlated_field_values_and_source(self):
        payload = build_model_intelligence([{
            "id": "card", "scanner": "catalog", "source_url": "https://example.test/model",
            "detected_at": "2026-12-18T00:00:00Z",
            "models": [{"id": "lab/model", "context_length": 32000}],
        }])
        subject = payload["subjects"][0]
        subject["fields"]["context_length"] = [
            {"value": 32000, "provenance": {"source_url": "https://example.test/a"}},
            {"value": 64000, "provenance": {"source_url": "https://example.test/b"}},
        ]
        subject["timeline"] = []
        from tracker.model_intelligence import verified_follow_ups
        follow = verified_follow_ups(payload)
        self.assertEqual(follow[0]["identifier"], "lab/model")
        self.assertEqual(follow[0]["availability"], "unknown")
        self.assertIn("context_length", follow[0]["changed_fields"])
    def test_editorial_verification_and_comparison_never_invent_availability(self):
        payload = build_model_intelligence([{
            "id": "a", "scanner": "catalog", "source_url": "https://example.test/a",
            "detected_at": "2026-12-18T00:00:00Z",
            "models": [{"id": "lab/a", "context_length": 32000}],
        }, {
            "id": "b", "scanner": "catalog", "source_url": "https://example.test/b",
            "detected_at": "2026-12-18T01:00:00Z",
            "models": [{"id": "lab/b", "context_length": 64000}],
        }])
        subject = payload["subjects"][0]
        verified = verify_subject(subject)
        editorial = editorial_discovery(subject, verified)
        comparison = compare_subjects(payload, ["lab/a", "lab/b"])
        self.assertEqual(verified["availability"], "unknown")
        self.assertIn("availability", editorial["follow_up"][1].lower())
        self.assertEqual([s["identifier"] for s in comparison["subjects"]],
                         ["lab/a", "lab/b"])

    def test_editorial_exports_are_source_linked_and_chart_ready(self):
        payload = build_model_intelligence([{
            "id": "card", "scanner": "catalog", "source_url": "https://example.test/model",
            "detected_at": "2026-12-18T00:00:00Z",
            "models": [{"id": "lab/model", "context_length": 32000}],
        }])
        with tempfile.TemporaryDirectory() as tmp:
            stats = write_editorial_exports(Path(tmp), payload)
            daily = json.loads((Path(tmp) / "daily-releases.json").read_text())
            chart = json.loads((Path(tmp) / "historical-chart-data.json").read_text())
            self.assertGreater(stats["editorial_count"], 0)
            self.assertEqual(daily["mode"], "editorial_research_only")
            self.assertEqual(chart["mode"], "editorial_research_only")
    def test_static_directory_is_searchable_and_source_linked(self):
        payload = build_model_intelligence([{
            "id": "card", "scanner": "catalog", "source_url": "https://example.test/model",
            "detected_at": "2026-12-18T00:00:00Z",
            "models": [{"id": "lab/model", "context_length": 64000}],
        }])
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "intelligence.html"
            write_intelligence_pages(path, payload)
            text = path.read_text(encoding="utf-8")
            self.assertIn("Model intelligence", text)
            self.assertIn("model-intelligence.json", text)
            self.assertIn("Search identifiers", text)
    def test_builds_source_linked_fields_and_change_timelines(self):
        cards = [{
            "id": "spec-1",
            "scanner": "catalog-diff",
            "source_url": "https://example.test/model",
            "detected_at": "2026-12-18T01:00:00Z",
            "is_metadata_diff": True,
            "models": [{
                "id": "lab/model",
                "name": "Model",
                "context_length": 64000,
                "input_modalities": ["text", "image"],
            }],
            "metadata_changes": [
                {"field": "pricing", "before": "$1 / $2", "after": "$0.5 / $1"},
                {"field": "context_length", "before": 32000, "after": 64000},
            ],
        }]

        result = build_model_intelligence(cards)
        subject, = result["subjects"]

        self.assertEqual(subject["identifier"], "lab/model")
        self.assertEqual(subject["evidence_statuses"], ["spec_diff_card_observed"])
        price = subject["fields"]["pricing"]
        self.assertEqual([(item["value"], item["phase"]) for item in price],
                         [("$0.5 / $1", "after"), ("$1 / $2", "before")])
        self.assertEqual(price[0]["provenance"]["source_url"], "https://example.test/model")
        self.assertEqual(price[0]["provenance"]["card_id"], "spec-1")
        self.assertEqual({event["category"] for event in subject["timeline"]},
                         {"pricing", "spec"})
        self.assertEqual(result["promotion"], "not_enabled")

    def test_observation_history_preserves_status_proof_and_alias_scope(self):
        observations = {"subjects": [{
            "id": "lab/model",
            "observations": [{
                "source": "official-table",
                "scope": "provider",
                "kind": "pricing",
                "observed": "2026-12-18T02:00:00Z",
                "metadata": {"input": 1.0, "output": 2.0},
                "proof": {"source_url": "https://example.test/prices", "sha256": "abc"},
                "evidence_status": "pricing_documented",
                "history": [{
                    "observed": "2026-12-17T02:00:00Z",
                    "event": "changed",
                    "metadata": {"input": 1.5, "output": 2.0},
                    "proof": {"source_url": "https://example.test/prices", "sha256": "old"},
                    "evidence_status": "pricing_documented",
                }],
            }],
        }, {
            "id": "whisper:large-v3-turbo",
            "observations": [{
                "source": "whisper",
                "scope": "whisper",
                "kind": "checkpoint_alias",
                "observed": "2026-12-18T02:00:00Z",
                "metadata": {"filename": "large-v3-turbo.pt"},
                "proof": {"source_url": "https://example.test/checkpoints"},
            }],
        }]}

        result = build_model_intelligence([], observations)
        subjects = {subject["identifier"]: subject for subject in result["subjects"]}
        model = subjects["lab/model"]
        self.assertEqual(model["evidence_statuses"], ["pricing_documented"])
        self.assertEqual(len(model["timeline"]), 2)
        self.assertEqual(model["timeline"][0]["provenance"]["observed_at"], "2026-12-17T02:00:00Z")
        self.assertEqual(model["fields"]["pricing.input"][0]["value"], 1.5)
        self.assertEqual(model["fields"]["pricing.input"][-1]["value"], 1.0)
        alias = subjects["whisper:large-v3-turbo"]["timeline"][0]
        self.assertEqual(alias["category"], "alias")
        self.assertEqual(alias["provenance"]["source_url"], "https://example.test/checkpoints")

    def test_grouped_card_does_not_spread_card_level_claims_or_changes(self):
        result = build_model_intelligence([{
            "id": "grouped",
            "scanner": "catalog",
            "context_length": 100000,
            "metadata_changes": [{"field": "pricing", "before": "old", "after": "new"}],
            "models": [{"id": "lab/a"}, {"id": "lab/b"}],
        }])

        self.assertEqual([subject["identifier"] for subject in result["subjects"]], ["lab/a", "lab/b"])
        for subject in result["subjects"]:
            self.assertEqual(subject["fields"], {})
            self.assertEqual(subject["timeline"], [])

    def test_export_is_deterministic_and_does_not_fill_missing_facts(self):
        cards = [{
            "id": "card", "detected_at": "2026-12-18T00:00:00Z",
            "models": [{"id": "lab/model", "name": "Model"}],
        }, {
            "id": "older-card", "detected_at": "2026-12-17T00:00:00Z",
            "models": [{"id": "lab/model", "name": "Earlier name"}],
        }]
        first = build_model_intelligence(cards)
        second = build_model_intelligence(list(reversed(cards)))

        self.assertEqual(first, second)
        subject, = first["subjects"]
        self.assertEqual(set(subject["fields"]), {"name"})
        self.assertEqual(subject["fields"]["name"][0]["value"], "Earlier name")
        self.assertEqual(subject["timeline"][0]["category"], "spec")
        self.assertEqual(subject["timeline"][0]["value"], "Earlier name")

    def test_removal_cards_are_lifecycle_evidence_not_service_state(self):
        subject, = build_model_intelligence([{
            "id": "removed-card",
            "is_removal": True,
            "models": [{"id": "lab/model"}],
        }])["subjects"]

        self.assertEqual(subject["evidence_statuses"], ["removal_card_observed"])
        self.assertEqual(subject["timeline"], [{
            "category": "lifecycle",
            "event": "removal_card_observed",
            "card_kind": None,
            "is_removal": True,
            "provenance": {
                "evidence_status": "removal_card_observed",
                "card_id": "removed-card",
            },
        }])

    def test_verify_subject_covers_all_classification_categories_and_release_follow_up(self):
        from tracker.model_intelligence import verified_follow_ups

        cards = [
            {
                "id": "sdk-1", "scanner": "anthropic-models", "source_url": "https://example.test/sdk",
                "detected_at": "2026-12-17T00:00:00Z", "kind": "sdk_declared",
                "models": [{"id": "claude-5-test", "pricing": "$3 / $15"}],
            },
            {
                "id": "rel-1", "scanner": "openrouter", "source_url": "https://example.test/or",
                "detected_at": "2026-12-18T01:00:00Z", "kind": "release",
                "models": [{"id": "claude-5-test", "pricing": "$2 / $10"}],
            },
        ]
        obs = {"subjects": [{
            "id": "claude-5-test",
            "observations": [{
                "source": "mistral-models", "scope": "mistral", "kind": "hosted_offer",
                "observed": "2026-12-18T02:00:00Z", "metadata": {"aliases": ["claude-5-alias"]},
                "proof": {"source_url": "https://example.test/host"},
            }],
        }]}
        payload = build_model_intelligence(cards, obs)
        subj = payload["subjects"][0]
        v = verify_subject(subj)
        self.assertEqual(v["availability"], "unknown")
        self.assertIn("official_release", v["classifications"])
        self.assertIn("pricing_change", v["classifications"])
        self.assertIn("hosted_offer", v["classifications"])
        self.assertIn("model_alias", v["classifications"])

        fus = verified_follow_ups(payload)
        self.assertEqual(len(fus), 1)
        self.assertEqual(fus[0]["follow_up_type"], "pricing_change")
        self.assertEqual(fus[0]["before_value"], "$3 / $15")
        self.assertEqual(fus[0]["after_value"], "$2 / $10")
        self.assertEqual(fus[0]["observed_at"], "2026-12-18T01:00:00Z")


if __name__ == "__main__":
    unittest.main()
