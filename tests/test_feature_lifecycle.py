import pathlib
import tempfile
import unittest

from tracker import feature_lifecycle as fl


class FeatureLifecycleTests(unittest.TestCase):
    def test_structured_proto_parser_prevents_go_string_concatenation_false_positives(self) -> None:
        # Simulate Go .rodata packing where ClaimBankedQuotaReset sits adjacent to SummaryToRecord:
        # Valid wire-prefixed descriptor: 0x0a <len=16> BankedQuotaReset 0x12 (next field)
        valid_proto = b"\x0a\x10BankedQuotaReset\x12\x08\x0a\x08reset_id\x18\x01"
        glued_noise = b"/PredictionService/ClaimBankedQuotaResetSummaryToRecord: failed to marshal"
        blob = b"\x00" + glued_noise + b"\x00" + valid_proto + b"\x00"

        syms = fl.extract_proto_descriptor_symbols(blob)
        self.assertIn("BankedQuotaReset", syms)
        self.assertIn("reset_id", syms)
        self.assertNotIn("ClaimBankedQuotaResetSummaryToRecord", syms)

    def test_lifecycle_progression_regression_idempotency_and_public_guard(self) -> None:
        store = {"schema_version": 1, "updated_at": "", "features": {}}

        # 1) Embedded flag alone MUST NOT promote to Stage 6/7
        ev1 = fl.update_feature_record(
            store,
            feature_id="bg-cua",
            display_name="Background CUA",
            observed_at="2026-12-19T04:00:00+00:00",
            stage=7,
            availability_status="public_release",
            externally_confirmed_availability=None,
            flag_values={"enable-agy-hub-cua-bg-input": True},
            summary="Flag enabled in embedded config only",
        )
        self.assertIsNotNone(ev1)
        self.assertEqual(store["features"]["bg-cua"]["current_stage"], 5)
        self.assertEqual(store["features"]["bg-cua"]["availability_status"], "rollout_prep")

        # 2) Idempotent repeat emits None (no duplicate alert)
        ev_dup = fl.update_feature_record(
            store,
            feature_id="bg-cua",
            display_name="Background CUA",
            observed_at="2026-12-19T05:00:00+00:00",
            stage=5,
            availability_status="rollout_prep",
            flag_values={"enable-agy-hub-cua-bg-input": True},
            summary="Unchanged",
        )
        self.assertIsNone(ev_dup)

        # 3) Rollout reversal / removal emits feature_regression_or_removal
        ev_reg = fl.update_feature_record(
            store,
            feature_id="bg-cua",
            display_name="Background CUA",
            observed_at="2026-12-19T06:00:00+00:00",
            stage=3,
            availability_status="regressed",
            flag_values={"enable-agy-hub-cua-bg-input": False},
            removed_symbols=["THINKING_LEVEL_MAX"],
            summary="Flag flipped off and symbol stripped",
        )
        self.assertIsNotNone(ev_reg)
        self.assertEqual(ev_reg["event_type"], "feature_regression_or_removal")
        self.assertEqual(store["features"]["bg-cua"]["current_stage"], 3)

        # 4) Explicit external confirmation allows Stage 7 public_release
        ev_pub = fl.update_feature_record(
            store,
            feature_id="bg-cua",
            display_name="Background CUA",
            observed_at="2026-12-19T07:00:00+00:00",
            stage=7,
            availability_status="public_release",
            externally_confirmed_availability="public_release",
            summary="Confirmed in official release notes",
        )
        self.assertIsNotNone(ev_pub)
        self.assertEqual(ev_pub["event_type"], "feature_progression")
        self.assertEqual(store["features"]["bg-cua"]["current_stage"], 7)

        # 5) Persistence round-trip
        with tempfile.TemporaryDirectory() as tmp:
            p = pathlib.Path(tmp) / "feature_lifecycle.json"
            fl.save_feature_lifecycle(store, p)
            reloaded = fl.load_feature_lifecycle(p)
            self.assertEqual(reloaded["features"]["bg-cua"]["current_stage"], 7)

    def test_seeded_feature_lifecycle_file_integrity(self) -> None:
        data = fl.load_feature_lifecycle()
        feats = data.get("features") or {}
        self.assertEqual(feats["custom-plugin-themes"]["current_stage"], 7)
        self.assertEqual(feats["helium-orchestrator-executor"]["current_stage"], 7)
        self.assertEqual(feats["antigravity-banked-resets"]["current_stage"], 3)
        self.assertEqual(feats["gemini-max-thinking"]["availability_status"], "regressed")


if __name__ == "__main__":
    unittest.main()
