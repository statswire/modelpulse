"""Deterministic unit tests for tracker.discovery_classifier."""

from __future__ import annotations

import unittest

from tracker.discovery_classifier import (
    DISCOVERY_CLASSES,
    DiscoveryCorrelator,
    classify_discovery,
    is_architecture_class_name,
    should_suppress_new_model_alert,
)


class DiscoveryClassifierTests(unittest.TestCase):
    def test_exact_twelve_discovery_classes(self) -> None:
        expected = (
            "new_model_checkpoint",
            "existing_model_in_new_code",
            "architecture_class",
            "model_family",
            "configuration_enum",
            "historical_identifier",
            "newly_documented_feature",
            "staged_feature",
            "confirmed_public_release",
            "metadata_only_update",
            "bug_fix_existing_model",
            "false_positive",
        )
        self.assertEqual(DISCOVERY_CLASSES, expected)
        self.assertEqual(len(DISCOVERY_CLASSES), 12)

    def test_architecture_class_detection_and_pr_suppression(self) -> None:
        for name in (
            "Gemma4AudioModel",
            "Qwen3VisionModel",
            "Llama4LanguageModel",
            "CohereAsrV2ForConditionalGeneration",
            "MistralForCausalLM",
            "WhisperTokenizer",
            "DeepseekProcessor",
            "CustomRenderer",
            "transformers.models.gemma4.Gemma4AudioModel",
        ):
            self.assertTrue(is_architecture_class_name(name), msg=name)

        for non_arch in ("gemini-4-argon", "claude-opus-5-5", "gpt-5.5", "MODEL_GPT_SOL", "Model"):
            self.assertFalse(is_architecture_class_name(non_arch), msg=non_arch)

        pr_res = classify_discovery(
            "Gemma4AudioModel",
            title="Add Gemma4AudioModel support in vLLM",
            source="github_pr",
        )
        self.assertEqual(pr_res["classification"], "architecture_class")
        self.assertFalse(pr_res["should_alert_new_model"])

    def test_bugfix_enum_staged_metadata_historical_and_new_models(self) -> None:
        bugfix = classify_discovery(
            "gemini-4-argon",
            title="Fix streaming crash in gemini-4-argon",
            is_known_model=True,
        )
        self.assertEqual(bugfix["classification"], "bug_fix_existing_model")
        self.assertFalse(bugfix["should_alert_new_model"])

        enum_res = classify_discovery("MODEL_GPT_SOL", is_proto_enum=True)
        self.assertEqual(enum_res["classification"], "configuration_enum")
        self.assertFalse(enum_res["should_alert_new_model"])

        cfg_res = classify_discovery("ModelFallbackConfig")
        self.assertEqual(cfg_res["classification"], "configuration_enum")
        self.assertFalse(cfg_res["should_alert_new_model"])

        staged = classify_discovery("gemini-4-argon-next", context="schema-only behind feature flag")
        self.assertEqual(staged["classification"], "staged_feature")
        self.assertFalse(staged["should_alert_new_model"])

        meta = classify_discovery("gemini-4-argon", is_metadata_only=True)
        self.assertEqual(meta["classification"], "metadata_only_update")
        self.assertFalse(meta["should_alert_new_model"])

        hist = classify_discovery("gemini-2.5-flash")
        self.assertEqual(hist["classification"], "historical_identifier")
        self.assertFalse(hist["should_alert_new_model"])

        docs = classify_discovery("gemini-4-argon-thinking", is_docs=True)
        self.assertEqual(docs["classification"], "newly_documented_feature")
        self.assertFalse(docs["should_alert_new_model"])

        existing = classify_discovery("gemini-4-argon", is_known_model=True)
        self.assertEqual(existing["classification"], "existing_model_in_new_code")
        self.assertFalse(existing["should_alert_new_model"])

        family = classify_discovery("gemini")
        self.assertEqual(family["classification"], "model_family")
        self.assertFalse(family["should_alert_new_model"])

        fp = classify_discovery("test_mock_model")
        self.assertEqual(fp["classification"], "false_positive")
        self.assertFalse(fp["should_alert_new_model"])

        new_ckpt = classify_discovery("gemini-4-zirconium", context="compiled into binary rodata")
        self.assertEqual(new_ckpt["classification"], "new_model_checkpoint")
        self.assertTrue(new_ckpt["should_alert_new_model"])

        pub = classify_discovery("gpt-6-preview", is_public_release=True)
        self.assertEqual(pub["classification"], "confirmed_public_release")
        self.assertTrue(pub["should_alert_new_model"])

    def test_should_suppress_fail_closed(self) -> None:
        self.assertFalse(should_suppress_new_model_alert("new_model_checkpoint"))
        self.assertFalse(should_suppress_new_model_alert("confirmed_public_release"))
        self.assertTrue(should_suppress_new_model_alert("unknown_class"))
        for cls in DISCOVERY_CLASSES:
            if cls not in ("new_model_checkpoint", "confirmed_public_release"):
                self.assertTrue(should_suppress_new_model_alert(cls), msg=cls)

    def test_discovery_correlator_preserves_first_seen_and_dedupes(self) -> None:
        correlator = DiscoveryCorrelator()
        first = correlator.record(
            "Gemini-4-Zirconium",
            surface="desktop_ls",
            version="2.43.1",
            observed_at="2026-12-28T10:00:00Z",
            classification="new_model_checkpoint",
        )
        self.assertTrue(first["is_first_seen"])
        self.assertFalse(first["is_duplicate"])
        self.assertEqual(first["first_seen_surface"], "desktop_ls")
        self.assertEqual(first["correlated_surfaces"], ["desktop_ls"])

        second = correlator.record(
            "gemini-4-zirconium",
            surface="cli_binary",
            version="1.6.5",
            observed_at="2026-12-29T08:00:00Z",
            classification="existing_model_in_new_code",
        )
        self.assertFalse(second["is_first_seen"])
        self.assertTrue(second["is_duplicate"])
        self.assertEqual(second["first_seen_at"], "2026-12-28T10:00:00Z")
        self.assertEqual(second["first_seen_surface"], "desktop_ls")
        self.assertEqual(second["correlated_surfaces"], ["desktop_ls", "cli_binary"])

        # Round-trip serialization preserves history and prevents duplicate alerts
        restored = DiscoveryCorrelator.from_dict(correlator.to_dict())
        third = restored.record(
            "gemini-4-zirconium",
            surface="web_bundle",
            version="20261229",
            observed_at="2026-12-29T12:00:00Z",
            classification="staged_feature",
        )
        self.assertTrue(third["is_duplicate"])
        self.assertEqual(third["correlated_surfaces"], ["desktop_ls", "cli_binary", "web_bundle"])

        # Out-of-order earlier backfill updates earliest first-seen provenance
        earlier = restored.record(
            "gemini-4-zirconium",
            surface="sdk_wheel",
            version="0.1.24",
            observed_at="2026-12-20T05:00:00Z",
            classification="staged_feature",
        )
        self.assertTrue(earlier["is_duplicate"])
        self.assertEqual(earlier["first_seen_at"], "2026-12-20T05:00:00Z")
        self.assertEqual(earlier["first_seen_surface"], "sdk_wheel")


if __name__ == "__main__":
    unittest.main()
