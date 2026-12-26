"""Regression tests for Deep Antigravity Intelligence (protobuf enums, graduation lifecycle, changelogs, Range wheel inspection)."""

from datetime import datetime, timezone
import io
import json
import pathlib
import tempfile
import unittest
from unittest.mock import Mock, patch
import zipfile

from tracker import observe, scanners, stories
from tracker.changelog_watcher import parse_antigravity_changelog
from tracker.engine import AG_GRADUATION_ALERT_VERSION, _story_alert_marks
from tracker.notifiers import build_story_embed
from tracker.package_history import _extract_python_literals, _extract_wheel_members_via_range
from tracker.technical_artifacts import parse_artifact


class DeepAntigravityTests(unittest.TestCase):
    def test_extract_antigravity_proto_signals_gates_google_internal_and_placeholders(self) -> None:
        ro_old = (
            b'THINKING_LEVEL_UNSPECIFIED\x00THINKING_LEVEL_MINIMAL\x00THINKING_LEVEL_LOW\x00'
            b'THINKING_LEVEL_MEDIUM\x00THINKING_LEVEL_HIGH\x00THINKING_LEVEL_XHIGH\x00'
            b'GOOGLE_INTERNAL,THINKING_LEVEL_MAX\x00'
            b'MODEL_GOOGLE_GEMINI_2_5_PRO\x00MODEL_PLACEHOLDER_M1650\x00'
            b'GOOGLE_ONE_HELIUM\x00GDP_HELIUM\x00USER_TIER_UNSPECIFIED\x00'
            b'headergoogle/gca/aicode/v1main/prediction_service.proto\x00'
        )
        old_sig = scanners.extract_antigravity_proto_signals(ro_old)
        self.assertNotIn("THINKING_LEVEL_MAX", old_sig["thinking_levels"])
        self.assertIn("THINKING_LEVEL_XHIGH", old_sig["thinking_levels"])
        self.assertEqual(old_sig["named_model_enums"], ["MODEL_GOOGLE_GEMINI_2_5_PRO"])
        self.assertEqual(old_sig["tier_enums"], ["GDP_HELIUM", "GOOGLE_ONE_HELIUM"])
        self.assertEqual(old_sig["proto_files"], ["google/gca/aicode/v1main/prediction_service.proto"])

        # Promote THINKING_LEVEL_MAX out of GOOGLE_INTERNAL into the public enum
        ro_new = ro_old + b'THINKING_LEVEL_XHIGH\x10\x04\x12\x12THINKING_LEVEL_MAX\x00'
        new_sig = scanners.extract_antigravity_proto_signals(ro_new)
        self.assertIn("THINKING_LEVEL_MAX", new_sig["thinking_levels"])

    def test_insiders_to_stable_graduation_preserves_original_leak_story_and_renders_embed(self) -> None:
        scanner = scanners.AntigravityDesktopScanner()
        ro_base = b"gemini-4-neon\x00THINKING_LEVEL_XHIGH\x00"
        ro_ins = ro_base + b"gemini-helium-medium\x00"
        ro_stable_old = ro_base
        ro_stable_new = ro_base + b"gemini-helium-medium\x00THINKING_LEVEL_MAX\x00"

        b_stable_241 = {"version": "2.41.3", "channel": "stable", "binary_url": "https://ex/2.41.3", "feed_url": "https://ex/rel"}
        b_insiders = {"version": "1.0.202612170327 (Insiders)", "channel": "insiders", "binary_url": "https://ex/ins", "feed_url": "https://ex/yml"}
        b_stable_242 = {"version": "2.42.0", "channel": "stable", "binary_url": "https://ex/2.42.0", "feed_url": "https://ex/rel"}

        ro_map = {
            "2.41.3": ro_stable_old,
            "1.0.202612170327 (Insiders)": ro_ins,
            "2.42.0": ro_stable_new,
        }
        ts_map = {
            "2.41.3": "2026-12-17T01:00:00+00:00",
            "1.0.202612170327 (Insiders)": "2026-12-17T03:27:00+00:00",
            "2.42.0": "2026-12-17T22:56:00+00:00",
        }

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            bl_file = tmp_path / "baselines.json"
            with patch("tracker.scanners.BASELINES_FILE", bl_file), \
                 patch.object(scanners, "CACHE_DIR", tmp_path / "cache"), \
                 patch.object(scanner, "get_build_timestamp", side_effect=lambda b: ts_map[b["version"]]), \
                 patch.object(scanner, "get_rodata_for_build", side_effect=lambda b: ro_map[b["version"]]), \
                 patch.object(scanner, "get_full_rodata_for_build", side_effect=lambda b: ro_map[b["version"]]):
                # 1. Insiders detection emits normal leak card (never alters standard New Model format)
                ins_cards = scanner.diff_two_builds(b_stable_241, b_insiders)
                self.assertEqual(len(ins_cards), 1)
                self.assertFalse(ins_cards[0].get("is_channel_graduation"))

                # 2. Stable v2.42.0 graduation emits dedicated graduation card + ThinkingLevel insight
                grad_cards = scanner.diff_two_builds(b_stable_241, b_stable_242, include_feature_insights=True)
                grad = next(c for c in grad_cards if c.get("is_channel_graduation"))
                self.assertEqual(grad["id"], "ag-grad-gemini-helium-medium-stable-2.42.0")
                self.assertEqual(grad["first_seen_at"], "2026-12-17T03:27:00+00:00")
                self.assertAlmostEqual(grad["lifecycle_progression"]["elapsed_hours"], 19.48, places=2)

                ins_card = next(c for c in grad_cards if c.get("cli_insights"))
                self.assertTrue(any("THINKING_LEVEL_MAX" in row["text"] for row in ins_card["cli_insights"]))

                # 3. Authoritative re-scan of exact same Stable build remains idempotent
                grad_cards_repeat = scanner.diff_two_builds(b_stable_241, b_stable_242)
                grad2 = next(c for c in grad_cards_repeat if c.get("is_channel_graduation"))
                self.assertEqual(grad2["id"], grad["id"])

                # 4. Separate graduation story preserves original Insiders leak story untouched
                built = stories.build_stories([ins_cards[0], grad], now=datetime(2026, 12, 18, 0, 0, tzinfo=timezone.utc))
                by_id = {s["id"]: s for s in built}
                self.assertIn("story-gemini-helium", by_id)
                self.assertIn("story-graduation-gemini-helium-2.42.0", by_id)
                grad_story = by_id["story-graduation-gemini-helium-2.42.0"]
                self.assertTrue(grad_story["is_channel_graduation"])
                self.assertEqual(grad_story["detected_at"], "2026-12-17T22:56:00+00:00")
                self.assertEqual(grad_story["first_seen_at"], "2026-12-17T03:27:00+00:00")

                embed = build_story_embed(grad_story)
                self.assertIn("Antigravity Channel Graduation", embed["title"])
                self.assertIn("19.5h", embed["description"])
                x_copy = stories.story_x_text(grad_story)
                self.assertIn("Graduated to Antigravity Stable", x_copy)
                self.assertIn(grad_story["id"], _story_alert_marks(grad_story))
                self.assertTrue(AG_GRADUATION_ALERT_VERSION.startswith("alerts:"))

    def test_parse_antigravity_changelog_deduplicates_across_tabs(self) -> None:
        md = """
# Changelog

## Antigravity App

### [v2.42.0](/releases?tab=hub&version=2.42.0 "View release 2.42.0")

Latest

December 17, 2026

### Sectioned settings and pinch zoom

This release reorganizes desktop settings.

**Improvements:**

* Added cursor-anchored zoom in lightbox previews.

### Gemini 4 Neon

Gemini 4 Neon is now available on Google AI Pro.
[ Read on the Antigravity blog](/blog/gemini-4-neon)

## Antigravity CLI

### Gemini 4 Neon

Gemini 4 Neon is now available on Google AI Pro.
[ Read on the Antigravity blog](/blog/gemini-4-neon)
"""
        entries = parse_antigravity_changelog(md)
        titles = [e["title"] for e in entries]
        self.assertIn("Antigravity App v2.42.0: Sectioned settings and pinch zoom", titles)
        self.assertEqual(titles.count("Gemini 4 Neon"), 1)
        self.assertEqual(entries[0]["date"], "December 17, 2026")

    def test_antigravity_release_and_model_adapters_in_observe(self) -> None:
        releases_json = json.dumps({
            "contentHash": "sha256:abc",
            "latest": {
                "hub": {"version": "2.42.0", "date": "2026-12-17", "url": "/docs/changelog/#rel-hub-2.42.0"},
                "models": {"version": "gemini-4-neon", "date": "2026-11-18", "url": "/docs/changelog/#rel-models-gemini-4-neon"},
            },
            "releases": [
                {"product": "models", "version": "gemini-4-neon", "date": "2026-11-18", "isModelLaunch": True, "url": "/m"},
                {"product": "hub", "version": "2.42.0", "date": "2026-12-17", "isModelLaunch": False, "url": "/h"},
            ],
        }).encode()
        models_md = """
| Model | Free & Google AI Plus | Google AI Pro | Google AI Ultra | Enterprise |
| --- | --- | --- | --- | --- |
| ![](/img.png)[Gemini 4 Neon](/blog/neon) | ❌ | ✅† | ✅ | ✅ |
| Gemini 4 Hydrogen | ✅ | ✅ | ✅ | ✅ |

Thinking levels include `MINIMAL`, `LOW`, `MEDIUM`, `HIGH`, `EXTRA_HIGH`, `xhigh`, `MAX`.
""".encode()

        with tempfile.TemporaryDirectory() as tmp:
            db = observe._open_store(pathlib.Path(tmp))
            try:
                r1 = observe.poll(db, "antigravity-releases", Mock(return_value=(releases_json, "e1")))
                r2 = observe.poll(db, "antigravity-models", Mock(return_value=(models_md, "e2")))
                self.assertEqual(r1["status"], "ok")
                self.assertEqual(r2["status"], "ok")
                rep = observe.report(db, [], {})
                ids = {s["id"] for s in rep["subjects"]}
                self.assertIn("antigravity-hub", ids)
                self.assertIn("gemini-4-neon", ids)
                self.assertIn("antigravity-models:antigravity-thinking-levels", ids)
            finally:
                db.close()

    def test_wheel_range_extractor_fetches_only_target_py_files_with_crc_check(self) -> None:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("google/antigravity/huge_native.so", b"X" * 4096)
            zf.writestr(
                "google/antigravity/models.py",
                b'DEFAULT_MODEL = "gemini-4-hydrogen"\nclass ThinkingLevel:\n    EXTRA_HIGH = "xhigh"\n',
            )
        whl = buf.getvalue()
        members = _extract_wheel_members_via_range(
            "https://files.pythonhosted.org/packages/google_antigravity-0.1.24-py3-none-any.whl",
            ("google/antigravity/models.py",),
            head_size_fn=lambda _u: len(whl),
            range_fetcher=lambda _u, s, e: whl[s : e + 1],
        )
        self.assertEqual([m[0] for m in members], ["google/antigravity/models.py"])
        ids = _extract_python_literals(members[0][1])
        self.assertIn("gemini-4-hydrogen", ids)
        self.assertIn("ThinkingLevel:EXTRA_HIGH", ids)

    def test_insiders_removal_and_branch_cut_blocks_false_graduation(self) -> None:
        scanner = scanners.AntigravityDesktopScanner()
        ro_base = b"gemini-4-neon\x00gemini-4-hydrogen-medium\x00"
        ro_helium = ro_base + b"gemini-helium-medium\x00"

        b_ins_010050 = {"version": "1.0.20261217010050 (Insiders)", "channel": "insiders", "binary_url": "https://ex/010050", "feed_url": "https://ex/yml"}
        b_ins_110709 = {"version": "1.0.20261217110709 (Insiders)", "channel": "insiders", "binary_url": "https://ex/110709", "feed_url": "https://ex/yml"}
        b_stable_241 = {"version": "2.41.3", "channel": "stable", "binary_url": "https://ex/2.41.3", "feed_url": "https://ex/rel"}
        b_stable_242 = {"version": "2.42.0", "channel": "stable", "binary_url": "https://ex/2.42.0", "feed_url": "https://ex/rel"}

        ro_map = {
            "2.41.3": ro_base,
            "1.0.20261217010050 (Insiders)": ro_helium,
            "1.0.20261217110709 (Insiders)": ro_base,
            "2.42.0": ro_helium,
        }
        ts_map = {
            "1.0.20261217010050 (Insiders)": "2026-12-17T03:22:36+00:00",
            "1.0.20261217110709 (Insiders)": "2026-12-17T17:07:39+00:00",
            "2.41.3": "2026-12-17T20:06:47+00:00",
            "2.42.0": "2026-12-17T21:43:10+00:00",
        }

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            bl_file = tmp_path / "baselines.json"
            with patch("tracker.scanners.BASELINES_FILE", bl_file), \
                 patch.object(scanners, "CACHE_DIR", tmp_path / "cache"), \
                 patch.object(scanner, "get_build_timestamp", side_effect=lambda b: ts_map[b["version"]]), \
                 patch.object(scanner, "get_rodata_for_build", side_effect=lambda b: ro_map[b["version"]]):
                # 1. Early Insiders build adds gemini-helium-medium
                scanner.diff_two_builds(b_stable_241, b_ins_010050)
                # 2. Newer Insiders build removes it
                scanner._record_channel_removals(
                    "insiders",
                    b_ins_110709,
                    scanner.get_models_for_build(b_ins_110709),
                    ts_map[b_ins_110709["version"]],
                )
                # 3. Stable v2.42.0 branch-cut carries gemini-helium-medium -> must NOT classify as graduation
                cards_242 = scanner.diff_two_builds(
                    b_stable_241,
                    b_stable_242,
                    latest_insiders={
                        "version": b_ins_110709["version"],
                        "published_at": ts_map[b_ins_110709["version"]],
                        "binary_url": b_ins_110709["binary_url"],
                        "models": scanner.get_models_for_build(b_ins_110709),
                    },
                )
                self.assertEqual(len(cards_242), 1)
                card = cards_242[0]
                self.assertFalse(card.get("is_channel_graduation"))
                self.assertEqual(card["id"], "ag-2.41.3-2.42.0-gemini-helium-medium")
                self.assertEqual(card.get("lifecycle_classification"), "branch_cut_carryover_reverted_in_insiders")
                self.assertIn("reverted in newer Insiders build", card.get("disclaimer_1", ""))

                bl = json.loads(bl_file.read_text(encoding="utf-8"))
                entry = bl["antigravity_lifecycle"]["gemini-helium-medium"]
                self.assertEqual(entry["channels"]["insiders"]["removed_in"]["version"], "1.0.20261217110709 (Insiders)")
                self.assertEqual(entry["branch_cut_divergence"]["classification"], "branch_cut_carryover_reverted_in_insiders")
                ev_types = [e["event"] for e in entry.get("events", [])]
                self.assertIn("added", ev_types)
                self.assertIn("removed", ev_types)
                self.assertIn("branch_cut_carryover", ev_types)

    def test_forensic_lifecycle_dataset_integrity(self) -> None:
        ds_path = pathlib.Path(__file__).resolve().parents[1] / "data" / "antigravity_forensic_lifecycle.json"
        self.assertTrue(ds_path.is_file())
        data = json.loads(ds_path.read_text(encoding="utf-8"))
        for key in ("stable-2.41.3", "insiders-1.0.20261217010050", "insiders-1.0.20261217110709", "stable-2.42.0-linux-x64", "stable-2.42.0-linux-arm64"):
            self.assertIn(key, data["artifacts"])
        he = data["helium_forensic_record"]
        self.assertEqual(he["classification"], "branch_cut_carryover_reverted_in_insiders")
        self.assertFalse(he["confirmed_release_progression"])
        self.assertEqual(he["independent_commercialization_signal"]["card_id"], "cloud-billing-vertex-750ab832")
        self.assertEqual([ev["event"] for ev in he["timeline"]], ["added", "removed", "branch_cut_carryover"])
        self.assertEqual(he["independent_commercialization_signal"]["public_sku_count"], 81)
        self.assertEqual(data["geminimodels_catalog_bindings_242"]["M465"], "gemini-4-neon-low")

    def test_extract_and_diff_antigravity_embedded_config_emits_slot_and_flag_insights(self) -> None:
        cfg_old = {
            "base": {
                "computer-subagent-default-model": "inherit",
                "enable-browser-site-data-controls": True,
                "unrelated-ui-padding": 4,
            },
            "models": {
                "MODEL_PLACEHOLDER_M465": "MODEL_PLACEHOLDER_M465",
            },
            "model_profiles": {
                "MODEL_PLACEHOLDER_M465": {"retry_model_capacity_exhausted": True},
                "MODEL_PLACEHOLDER_M537": {
                    "plan-execute-config": "{\"executionModel\": \"MODEL_PLACEHOLDER_M669\"}"
                },
            },
            "subclients": {
                "CLI": {"cli-enable-transcript-mode": True},
            },
        }
        cfg_new = {
            "base": {
                **cfg_old["base"],
                "local-machine-webchannel-url": "aicode-webchannel.googleapis.com:443",
            },
            "models": {
                **cfg_old["models"],
                "MODEL_PLACEHOLDER_M568": "MODEL_PLACEHOLDER_M465",
                "MODEL_PLACEHOLDER_M573": "MODEL_PLACEHOLDER_M537",
            },
            "model_profiles": cfg_old["model_profiles"],
            "subclients": {
                "CLI": {"cli-enable-transcript-mode": True, "cli-enable-agent-view": True},
            },
        }
        ro_old = b"\x00" + json.dumps(cfg_old).encode("utf-8") + b"\x00"
        ro_new = b"\x00" + json.dumps(cfg_new).encode("utf-8") + b"\x00"

        parsed_old = scanners.extract_antigravity_embedded_config(ro_old)
        parsed_new = scanners.extract_antigravity_embedded_config(ro_new)
        self.assertEqual(parsed_old["plan_execute_targets"].get("MODEL_PLACEHOLDER_M537"), "MODEL_PLACEHOLDER_M669")
        self.assertNotIn("unrelated-ui-padding", parsed_old["base"])

        diff = scanners.diff_antigravity_embedded_configs(parsed_old, parsed_new)
        self.assertEqual(
            diff["added_placeholder_slots"],
            {"MODEL_PLACEHOLDER_M568": "MODEL_PLACEHOLDER_M465", "MODEL_PLACEHOLDER_M573": "MODEL_PLACEHOLDER_M537"},
        )
        self.assertEqual(
            diff["added_base_flags"],
            {"local-machine-webchannel-url": "aicode-webchannel.googleapis.com:443"},
        )
        self.assertEqual(diff["added_subclient_flags"], {"CLI": ["cli-enable-agent-view"]})

        scanner = scanners.AntigravityDesktopScanner()
        b_old = {"version": "2.42.0", "channel": "stable", "binary_url": "https://ex/2.42.0", "feed_url": "https://ex/rel"}
        b_new = {"version": "1.0.20261217110709 (Insiders)", "channel": "insiders", "binary_url": "https://ex/ins", "feed_url": "https://ex/yml"}
        ro_map = {"2.42.0": ro_old, "1.0.20261217110709 (Insiders)": ro_new}
        ts_map = {"2.42.0": "2026-12-17T21:43:10+00:00", "1.0.20261217110709 (Insiders)": "2026-12-17T17:07:39+00:00"}

        with tempfile.TemporaryDirectory() as tmp:
            tmp_path = pathlib.Path(tmp)
            bl_file = tmp_path / "baselines.json"
            with patch("tracker.scanners.BASELINES_FILE", bl_file), \
                 patch.object(scanners, "CACHE_DIR", tmp_path / "cache"), \
                 patch.object(scanner, "get_build_timestamp", side_effect=lambda b: ts_map[b["version"]]), \
                 patch.object(scanner, "get_rodata_for_build", side_effect=lambda b: ro_map[b["version"]]), \
                 patch.object(scanner, "get_full_rodata_for_build", side_effect=lambda b: ro_map[b["version"]]):
                cards = scanner.diff_two_builds(b_old, b_new, include_feature_insights=True)
                ins = next(c for c in cards if c.get("cli_insights"))
                topics = {row["topic"]: row["text"] for row in ins["cli_insights"]}
                self.assertIn("Model Slot Config", topics)
                self.assertIn("M568", topics["Model Slot Config"])
                self.assertIn("Feature Config", topics)
                self.assertIn("local-machine-webchannel-url", topics["Feature Config"])

    def test_embedded_config_noptrdata_fallback_and_removed_changed_diffs(self) -> None:
        cfg_1217 = {
            "base": {
                "orchestrator-model-roles": json.dumps(
                    {"orchestrators": ["gemini-4-neon"], "executors": ["gemini-4-hydrogen"]}
                ),
            },
            "models": {
                "MODEL_PLACEHOLDER_M465": "MODEL_PLACEHOLDER_M465",
                "MODEL_PLACEHOLDER_M471": "MODEL_PLACEHOLDER_M465",
                "MODEL_PLACEHOLDER_M556": "MODEL_PLACEHOLDER_M465",
            },
            "model_profiles": {},
            "subclients": {},
        }
        cfg_1219 = {
            "base": {
                "orchestrator-model-roles": json.dumps(
                    {"orchestrators": ["gemini-4-neon"], "executors": ["gemini-helium", "gemini-4-hydrogen"]}
                ),
            },
            "models": {
                "MODEL_PLACEHOLDER_M471": "MODEL_PLACEHOLDER_M471",
                "MODEL_PLACEHOLDER_M556": "MODEL_PLACEHOLDER_M471",
            },
            "model_profiles": {},
            "subclients": {},
        }
        p_old = scanners.extract_antigravity_embedded_config(json.dumps(cfg_1217).encode("utf-8"))
        p_new = scanners.extract_antigravity_embedded_config(json.dumps(cfg_1219).encode("utf-8"))
        diff = scanners.diff_antigravity_embedded_configs(p_old, p_new)
        self.assertEqual(diff["removed_placeholder_slots"], {"MODEL_PLACEHOLDER_M465": "MODEL_PLACEHOLDER_M465"})
        self.assertEqual(
            diff["changed_placeholder_slots"]["MODEL_PLACEHOLDER_M556"],
            {"before": "MODEL_PLACEHOLDER_M465", "after": "MODEL_PLACEHOLDER_M471"},
        )
        self.assertIn("orchestrator-model-roles", diff["changed_base_flags"])
        self.assertIn("gemini-helium", diff["changed_base_flags"]["orchestrator-model-roles"]["after"])

        scanner = scanners.AntigravityDesktopScanner()
        build = {
            "version": "1.0.20261219020012 (Insiders)",
            "channel": "insiders",
            "binary_url": f"{scanners.ANTIGRAVITY_GCS_BASE}/insiders/1.0.20261219020012/unsigned/language_server-linux-x64",
        }
        with tempfile.TemporaryDirectory() as tmp:
            with patch.object(scanners, "CACHE_DIR", pathlib.Path(tmp) / "cache"), \
                 patch.object(scanner, "get_full_rodata_for_build", return_value=b"\x00" * 1_000_010), \
                 patch.object(
                     scanners,
                     "find_in_elf_section",
                     return_value=json.dumps(cfg_1219).encode("utf-8"),
                 ) as mock_find:
                got = scanner.get_embedded_config_for_build(build)
                mock_find.assert_called_once()
                self.assertEqual(got["models"]["MODEL_PLACEHOLDER_M556"], "MODEL_PLACEHOLDER_M471")
                self.assertIn("gemini-helium", got["base"]["orchestrator-model-roles"])

    def test_elf_range_boundaries_malformed_multiple_configs_and_fail_closed(self) -> None:
        import re
        import struct
        from tracker import extractor

        def build_synthetic_elf(section_payload: bytes, *, section_name: bytes = b".noptrdata") -> bytes:
            ehdr_size = 64
            shstrtab = b"\x00.shstrtab\x00" + section_name + b"\x00"
            shstr_off = ehdr_size
            sec_off = shstr_off + len(shstrtab)
            sh_off = sec_off + len(section_payload)
            ehdr = bytearray(64)
            ehdr[0:4] = b"\x7fELF"
            ehdr[4] = 2  # 64-bit
            struct.pack_into("<Q", ehdr, 40, sh_off)
            struct.pack_into("<HHH", ehdr, 58, 64, 3, 1)  # shentsize=64, shnum=3, shstrndx=1

            def shdr(name_idx: int, off: int, sz: int) -> bytes:
                b = bytearray(64)
                struct.pack_into("<I", b, 0, name_idx)
                struct.pack_into("<QQ", b, 24, off, sz)
                return bytes(b)

            sh0 = shdr(0, 0, 0)
            sh1 = shdr(1, shstr_off, len(shstrtab))
            sh2 = shdr(1 + len(b".shstrtab\x00"), sec_off, len(section_payload))
            return bytes(ehdr) + shstrtab + section_payload + sh0 + sh1 + sh2

        # 1) Multiple embedded configs (decoy first, real pretty-printed second straddling chunk boundary)
        decoy = b'{"base":{"foo":1}}'
        real_cfg = json.dumps(
            {
                "base": {"orchestrator-model-roles": '{"executors":["gemini-helium"]}'},
                "models": {"MODEL_PLACEHOLDER_M471": "MODEL_PLACEHOLDER_M471"},
                "model_profiles": {},
                "subclients": {},
            },
            indent=2,
        ).encode("utf-8")
        # Place real_cfg header right across a 256-byte chunk boundary
        pad = b"\x00" * (252 - len(decoy) - 10)
        payload = b"\x00" * 10 + decoy + pad + real_cfg + b"\x00" * 32
        elf_bytes = build_synthetic_elf(payload)

        def fake_range(_url: str, start: int, end: int, timeout: int = 20) -> bytes:
            return elf_bytes[start : end + 1]

        with patch.object(extractor, "fetch_range", side_effect=fake_range):
            win = extractor.find_in_elf_section(
                "https://storage.googleapis.com/antigravity-public/test",
                ".noptrdata",
                re.compile(rb'\{\s*"base"\s*:\s*\{'),
                window_after=4096,
                chunk_size=256,
                validator=lambda w: bool(scanners.extract_antigravity_embedded_config(w).get("models")),
            )
        decoded = scanners.extract_antigravity_embedded_config(win)
        self.assertEqual(decoded["models"], {"MODEL_PLACEHOLDER_M471": "MODEL_PLACEHOLDER_M471"})

        # 2) Malformed ELF headers / out-of-range shstrndx / truncated header return b"" cleanly
        for bad_elf in (b"NOT_ELF", b"\x7fELF\x01" + b"\x00" * 59, b"\x7fELF\x02" + b"\x00" * 59):
            with patch.object(extractor, "fetch_range", side_effect=lambda _u, s, e, timeout=20, b=bad_elf: b[s : e + 1]):
                self.assertEqual(
                    extractor.find_in_elf_section("https://ex/bad", ".noptrdata", b'{"base":{'),
                    b"",
                )

        # 3) Failed extraction (empty new_cfg or old_cfg) MUST fail closed (0 false removals/additions)
        empty_cfg = scanners.extract_antigravity_embedded_config(b"")
        diff_fail_new = scanners.diff_antigravity_embedded_configs(decoded, empty_cfg)
        self.assertEqual(diff_fail_new["removed_placeholder_slots"], {})
        self.assertEqual(diff_fail_new["added_placeholder_slots"], {})
        diff_fail_old = scanners.diff_antigravity_embedded_configs(empty_cfg, decoded)
        self.assertEqual(diff_fail_old["added_placeholder_slots"], {})
        self.assertEqual(diff_fail_old["removed_placeholder_slots"], {})

    def test_cua_token_extraction_trims_go_rodata_concatenation(self) -> None:
        ro = (
            b"git clone failed: computer_use_readyenable-plugin-auth"
            b"computer_confirm:computer_use_turnrecoverable_errorstatfs failed: %v"
            b"\x00computer_use_parse_error\x00computer_use_auth_warning\x00"
            b"computer_use_browser_plugin\x00computer_use_step_failed\x00"
        )
        feats = scanners.extract_antigravity_upcoming_features(ro)
        flags = set(feats["flags"])
        self.assertIn("computer_use_ready", flags)
        self.assertIn("computer_use_turn", flags)
        self.assertNotIn("computer_use_readyenable", flags)
        self.assertNotIn("computer_use_turnrecoverable_errorstatfs", flags)
        # Ensure legitimate snake_case identifiers ending in error/warning/plugin/failed are preserved!
        self.assertIn("computer_use_parse_error", flags)
        self.assertIn("computer_use_auth_warning", flags)
        self.assertIn("computer_use_browser_plugin", flags)
        self.assertIn("computer_use_step_failed", flags)


if __name__ == "__main__":
    unittest.main()
