import unittest
import tempfile
from pathlib import Path

from tracker.model_intelligence import build_model_intelligence, write_intelligence_pages


class ModelIntelligenceTests(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
