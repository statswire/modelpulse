"""Property-based regression suite: every bug we have ever fixed, as an invariant.

Deterministic (seeded RNG, no hypothesis dependency). Each test states the
invariant it proves over its generator space; failures print the minimal
counterexample inputs via assertion messages.

Invariants:
  I1 docker_tag_core is idempotent and invariant under infra-token mutation.
  I2 _is_glued_model_id flags concatenated family IDs, never org/model pairs.
  I3 Test-context masking: ids inside #[cfg(test)]/#[test] never surface.
  I4 Headline resolver is a fixed point: resolve(resolve(x)) == resolve(x).
  I5 Sanitizer output: no empty/glued bullets, no legacy headlines, no junk
     codenames, canonical-unique models per story, for ANY random card set.
  I6 Canonical key equates cross-spellings (slash vs hyphen, trailing .0).
  I7 Spec-diff gates: identity => no change; <5% pricing / <10% context
     wobble => no change; large moves => change.
  I8 Feed manifest hash is the sha256 of the exact feed bytes.
  I9 Humanized titles never leak hash/date build-noise segments.
  I10 CLI RPC novelty requires absence from ALL previous builds (lookback).
"""

from __future__ import annotations

import hashlib
import json
import pathlib
import random
import tempfile
import unittest
from datetime import datetime, timezone
from unittest.mock import patch

from tracker import scanners as scanners_module
from tracker.card_renderer import resolve_card_headline
from tracker.extractor import _is_glued_model_id, docker_tag_core, extract_models_from_text, humanize_model_id
from tracker.model_pages import write_feed_manifest
from tracker.pricing import PricingCatalog
from tracker.stories import _canonical_model_key, _is_special_story, build_stories

NOW = datetime(2026, 12, 13, tzinfo=timezone.utc)
LEGACY_HEADS = ("Model listing", "Registry listing")


def _stories(cards):
    return build_stories(cards, pricing_catalog=PricingCatalog({}), now=NOW)


class TestDockerCoreProperties(unittest.TestCase):
    BASES = ["kimi-k31", "qwen38-fn", "dev-glm53", "llama-3-8b", "deepseek-v4"]
    INFRA = ["mc", "arm64", "x86_64", "x86-64", "cu132", "cuda12", "fp8", "gguf", "nightly", "unlabelled", "unlabeled", "gb300", "h100"]

    def test_i1_idempotent_and_mutation_invariant(self) -> None:
        rng = random.Random(42)
        hashes = ["cbadf19", "d72a8848", "1cb9601", "7b6b75e", "c8fee7c"]
        for _ in range(300):
            base = rng.choice(self.BASES)
            muts = [base]
            for tok in rng.sample(self.INFRA, rng.randint(0, 3)):
                muts.append(muts[-1] + "-" + tok)
            if rng.random() < 0.7:
                muts.append(muts[-1] + "-" + rng.choice(hashes))
            cores = {docker_tag_core(m) for m in muts}
            self.assertEqual(len(cores), 1, f"mutation family diverged: {muts} -> {cores}")
            core = cores.pop()
            self.assertEqual(docker_tag_core(core), core, f"not idempotent: {core}")
        self.assertEqual(docker_tag_core("dsv41"), "deepseek-v41")
        self.assertEqual(docker_tag_core("deepseek-v41"), docker_tag_core("dsv41"))


class TestGlueProperties(unittest.TestCase):
    def test_i2_glued_pairs_flagged_legit_pairs_clean(self) -> None:
        fams = ["claude", "gpt", "gemini", "grok"]
        for a in fams:
            for b in fams:
                glued = f"{a}-fable-5-2{b}-opus-4-5"
                self.assertTrue(_is_glued_model_id(glued), glued)
        legit = [
            ("deepseek-ai", "DeepSeek-V4"), ("qwen", "Qwen3-32B"), ("openai", "gpt-5"),
            ("google", "gemini-4-neon"), ("moonshotai", "Kimi-K4"), ("mistralai", "mistral-large-3"),
            ("anthropic", "claude-opus-4-5"), ("xai-org", "grok-4.3"), ("zai-org", "GLM-5.4"),
        ]
        for org, model in legit:
            self.assertFalse(_is_glued_model_id(f"{org}/{model}"), f"{org}/{model}")


class TestMaskingProperties(unittest.TestCase):
    def test_i3_test_contexts_never_surface(self) -> None:
        rng = random.Random(7)
        for i in range(60):
            fake = f"gpt-9-fixture-{rng.randint(100, 999)}"
            legit = f"gpt-9-real-{rng.randint(100, 999)}"
            text = (
                f'#[cfg(test)]\nmod t {{ const X: &str = "{fake}"; }}\n'
                f'#[test]\nfn t() {{ let s = "{fake}"; }}\n'
                f"release notes ship {legit} today"
            )
            got = extract_models_from_text(text)
            self.assertNotIn(fake, got)
            self.assertIn(legit, got)


class TestHeadlineFixedPoint(unittest.TestCase):
    def test_i4_resolver_idempotent(self) -> None:
        scanners = ["live-api-diff", "docker-hub", "npm", "openrouter", "huggingface",
                    "litellm-intelligence", "vertex-ai-quotas", "engine-pr-leak",
                    "antigravity-cli", "vllm-registry", "openai-spec", "some-new-scanner"]
        kinds = ["leak", "release", "registry", "unverified", ""]
        legacy = ["New AGY CLI RPC", "Model listing", "Registry listing", "ID in Docker Hub",
                  "Listed on Live Provider API", "New Google Quota ID", "New Google Signal", ""]
        for scanner in scanners:
            for kind in kinds:
                for head in legacy:
                    story = {
                        "kind": kind, "card_headline": head,
                        "provider_slug": "google", "provider_name": "Google",
                        "scanner": scanner,
                        "sources": [{"scanner": scanner, "label": "Src", "detected_at": "2026-12-11T00:00:00Z"}],
                        "models": [{"id": "gemini-9-test"}],
                    }
                    once = resolve_card_headline(story)
                    twice = resolve_card_headline({**story, "card_headline": once})
                    self.assertEqual(once, twice, f"not fixed point: {scanner}/{kind}/{head!r} -> {once!r} -> {twice!r}")
                    self.assertNotIn(once, LEGACY_HEADS)
                    self.assertNotIn("AGY", once)


class TestSanitizerInvariants(unittest.TestCase):
    SCANNERS = ["npm", "docker-hub", "huggingface", "openrouter", "vllm-registry",
                "engine-pr-leak", "antigravity-cli", "live-api-diff", "openai-spec"]
    MODEL_POOL = [
        "gpt-9-test", "gemini-4-neon", "kimi-k31-mc-cu132-d72a8848", "qwen38-fn-gb300-1cb9601",
        "claude-fable-5-2claude-opus-4-5", "CohereAsrV2ForConditionalGeneration", "Qwen4ExpQSABackend.",
        "", "specter3-base", "specter3-small", "cohere-transcribe-2.0", "cohere/transcribe-2",
        "BattleMode", "/google.internal.cloud.code.v1internal.JetskiService/BattleMode",
        "gemini-4-models", "gpt-9-test.",
    ]
    CODENAMES = ["unlabelled", "cloud", "cbadf", "vllm", "neon", "fruitcake", "nonprod"]

    def _rand_card(self, rng, idx):
        scanner = rng.choice(self.SCANNERS)
        models = []
        for _ in range(rng.randint(1, 3)):
            m = rng.choice(self.MODEL_POOL)
            models.append({"id": m, "name": m})
        card = {
            "id": f"rand-{idx}", "scanner": scanner, "category": "test",
            "header": "TEST · X", "title": rng.choice(["Test", "Qwen4ExpQSABackend.", "OmniEVIEBackbone"]),
            "models": models,
            "detected_at": f"2026-12-{rng.randint(1, 12):02d}T{rng.randint(0, 23):02d}:00:00Z",
            "provider_name": "OpenAI", "provider_slug": "openai",
            "links": [{"label": "src", "url": "https://example.org/x"}],
            "codenames": rng.sample(self.CODENAMES, rng.randint(0, 2)),
        }
        if scanner == "antigravity-cli" and rng.random() < 0.5:
            card["is_feature_rpc"] = True
            card["card_headline"] = "New AGY CLI RPC"
        return card

    def test_i5_random_card_sets_sanitize_clean(self) -> None:
        rng = random.Random(1234)
        stoplist = {"unlabelled", "unlabeled", "vllm", "cloud", "internal", "service", "nonprod"}
        for trial in range(120):
            cards = [self._rand_card(rng, i) for i in range(rng.randint(1, 6))]
            for story in _stories(cards):
                ms = story.get("observed_models") or story.get("models") or []
                ids = [str(m.get("id") or m.get("name") or "") for m in ms]
                for mid in ids:
                    self.assertTrue(mid.strip(), f"empty bullet trial={trial} story={story.get('id')} cards={cards}")
                    self.assertFalse(_is_glued_model_id(mid), f"glued bullet {mid!r} trial={trial}")
                    self.assertFalse(mid.endswith("."), f"trailing-dot bullet {mid!r} trial={trial}")
                canon = [_canonical_model_key(x) for x in ids]
                self.assertEqual(len(canon), len(set(canon)), f"canonical dup in {story.get('id')}: {ids}")
                for cn in story.get("codenames") or []:
                    self.assertNotIn(str(cn).lower(), stoplist, f"junk codename {cn!r} trial={trial}")
                if not _is_special_story(story) and story.get("card_headline"):
                    h = story["card_headline"]
                    self.assertNotIn(h, LEGACY_HEADS)
                    self.assertNotIn("AGY", h)
                    self.assertFalse(h.startswith("ID in "), h)


class TestCanonicalProperties(unittest.TestCase):
    def test_i6_cross_spellings_converge(self) -> None:
        pairs = [
            ("cohere/transcribe-2", "cohere-transcribe-2.0"),
            ("openai/gpt-9-test", "openai-gpt-9-test"),
            ("google/gemini-4-neon", "google-gemini-4-neon"),
            ("Qwen4Moe", "Qwen4 Moe"),
        ]
        for a, b in pairs:
            self.assertEqual(_canonical_model_key(a), _canonical_model_key(b), f"{a} vs {b}")
        for _ in range(50):
            x = f"some-model-{random.Random().randint(1, 999)}"
            self.assertEqual(_canonical_model_key(x), _canonical_model_key(x))


class TestSpecGateProperties(unittest.TestCase):
    def test_i7_identity_and_thresholds(self) -> None:
        cls = scanners_module.KimiCodeAndRouterScanner
        rng = random.Random(99)
        for _ in range(200):
            ctx = rng.randint(1000, 2_000_000)
            self.assertFalse(cls._context_changed_substantive(ctx, ctx))
            small = max(1, int(ctx * rng.uniform(0.99, 1.05)))
            self.assertFalse(cls._context_changed_substantive(ctx, small), (ctx, small))
            big = int(ctx * rng.choice([0.5, 0.8, 1.2, 2.0]))
            self.assertTrue(cls._context_changed_substantive(ctx, big), (ctx, big))
            p = round(rng.uniform(0.01, 50), 4)
            s = f"${p} / $1.00 per 1M"
            self.assertFalse(cls._pricing_changed_substantive(s, s))
            tiny = f"${p * 1.03:.4f} / $1.00 per 1M"
            self.assertFalse(cls._pricing_changed_substantive(s, tiny), (s, tiny))
            bigp = f"${p * 1.5:.4f} / $1.00 per 1M"
            self.assertTrue(cls._pricing_changed_substantive(s, bigp), (s, bigp))


class TestManifestProperties(unittest.TestCase):
    def test_i8_hash_matches_bytes(self) -> None:
        rng = random.Random(3)
        with tempfile.TemporaryDirectory() as tmp:
            for _ in range(25):
                payload_bytes = bytes(rng.randrange(256) for _ in range(rng.randint(0, 2048)))
                out = pathlib.Path(tmp) / "feed-manifest.json"
                man = write_feed_manifest(payload_bytes, {"stats": {"stories": 1, "total_cards": 2}}, [out])
                self.assertEqual(man["hash"], hashlib.sha256(payload_bytes).hexdigest())
                self.assertEqual(man["bytes"], len(payload_bytes))
                self.assertEqual(json.loads(out.read_text(encoding="utf-8"))["hash"], man["hash"])


class TestHumanizeProperties(unittest.TestCase):
    def test_i9_no_hash_or_date_noise_leaks(self) -> None:
        bases = ["kimi-k31", "qwen3-32b", "glm-5.3-flash", "gemini-4-neon", "llama-3-8b"]
        noises = ["cbadf19", "d72a8848", "lgb6a0-2n-12-04-2026", "1cb9601"]
        for base in bases:
            want = humanize_model_id(base)
            for noise in noises:
                got = humanize_model_id(f"{base}-{noise}")
                self.assertEqual(got, want, f"{base}-{noise}: {got!r} != {want!r}")


class TestRpcLookbackProperties(unittest.TestCase):
    def _snap(self, rpcs):
        return {
            "models": [],
            "feature_rpcs": {k: [f"/svc/{k}"] for k in rpcs},
            "detected_at": "2026-12-12T00:00:00Z",
            "changelog_sections": {},
            "cli_features": {"subcommands": [], "slash_commands": [], "flags": []},
        }

    def test_i10_novelty_requires_absence_from_all_previous(self) -> None:
        rng = random.Random(2024)
        method = "BattleMode"
        for trial in range(40):
            # presence[0..4] for builds oldest..previous (5 lookback slots)
            presence = [rng.random() < 0.5 for _ in range(5)]
            versions = [f"0.{i}" for i in range(5)] + ["1.0", "1.1"]
            builds = [
                {"version": v, "execution_id": str(i), "archive_url": "https://x/a.tgz", "feed_url": "https://x/r"}
                for i, v in enumerate(versions)
            ]
            snaps = {}
            for b, present in zip(builds, presence + [False]):
                snaps[b["version"]] = self._snap([method] if present else [])
            snaps["1.1"] = self._snap([method])
            ordered = list(reversed(builds))  # newest first
            scanner = scanners_module.AntigravityCliScanner()
            with tempfile.TemporaryDirectory() as tmp:
                with patch.object(scanners_module, "CACHE_DIR", pathlib.Path(tmp)), \
                     patch.object(scanner, "get_snapshot_for_build", side_effect=lambda b: snaps[b["version"]]), \
                     patch.object(scanner, "list_available_builds", return_value=ordered):
                    cards = scanner.diff_two_builds(builds[-2], builds[-1], include_feature_rpcs=True)
            alerted = any(
                m.get("id") == method
                for c in cards if c.get("is_feature_rpc")
                for m in c.get("models", [])
            )
            expect = not any(presence)
            self.assertEqual(alerted, expect, f"trial={trial} presence={presence} expected alert={expect}")


if __name__ == "__main__":
    unittest.main()
