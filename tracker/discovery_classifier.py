"""Discovery classification, false-positive suppression, and cross-surface correlation."""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

from tracker.extractor import is_legacy_model_id

DISCOVERY_CLASSES: Tuple[str, ...] = (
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

_ALERTABLE_CLASSES = frozenset({"new_model_checkpoint", "confirmed_public_release"})

_ARCH_CLASS_SUFFIXES = (
    "ForConditionalGeneration",
    "ForSequenceClassification",
    "ForTokenClassification",
    "ForImageClassification",
    "ForAudioClassification",
    "ForQuestionAnswering",
    "ForSemanticSegmentation",
    "ForObjectDetection",
    "ForSpeechSeq2Seq",
    "ForPreTraining",
    "ForVision2Seq",
    "ForMaskedLM",
    "ForCausalLM",
    "CausalLM",
    "AudioModel",
    "VisionModel",
    "LanguageModel",
    "MultimodalModel",
    "EmbeddingModel",
    "RewardModel",
    "SpeechModel",
    "VideoModel",
    "ImageModel",
    "TextModel",
    "EncoderModel",
    "DecoderModel",
    "ImageProcessor",
    "FeatureExtractor",
    "Tokenizer",
    "Processor",
    "Renderer",
    "Parser",
    "Handler",
    "Kernel",
    "Backbone",
    "Adapter",
    "Mixin",
    "Wrapper",
    "Registry",
    "Pipeline",
    "Attention",
    "Projector",
    "Embedder",
    "Classifier",
    "Predictor",
    "Generator",
    "Discriminator",
    "Scheduler",
    "Sampler",
    "Deserializer",
    "Serializer",
    "Formatter",
    "Converter",
    "Controller",
    "Validator",
    "Model",
)
_ARCH_CLASS_SUFFIX_RE = re.compile(
    r"^[A-Z][A-Za-z0-9_]*(?:" + "|".join(_ARCH_CLASS_SUFFIXES) + r")$"
)
_CONFIG_SYMBOL_RE = re.compile(
    r"^(?:MODEL|GEMINI|CLAUDE|GPT|TASK|AGENT|TRIGGER|REMOTE_AGENT)_[A-Z0-9_]{2,}$|"
    r"^[A-Z][A-Za-z0-9]*(?:FallbackConfig|FallbackPolicy|QuotaPolicy|ModelConfig|Config|Policy)$"
)
_MODEL_FAMILY_NAMES = frozenset({
    "gemini", "gemma", "claude", "gpt", "openai", "grok", "llama", "qwen",
    "deepseek", "mistral", "kimi", "glm", "minimax", "imagen", "veo", "lyria",
    "gemini-pro", "gemini-flash", "gemini-ultra", "gemini-nano", "gemini-robotics",
    "gemini-api", "gemini-cli", "claude-opus", "claude-sonnet", "claude-haiku",
    "claude-fable", "claude-mythos", "claude-code", "gpt-image", "gpt-audio",
    "gpt-realtime", "gpt-live", "gpt-oss",
})
_BUGFIX_RE = re.compile(
    r"\b(?:fix|fixes|fixed|bugfix|bug\s+fix|hotfix|patch|typo|crash|regression|"
    r"panic|segfault|workaround|resolve[sd]?|null\s+pointer|memory\s+leak)\b",
    re.I,
)
_STAGED_RE = re.compile(
    r"\b(?:staged|behind\s+a?\s*flag|feature\s+flag|unreleased|canary|"
    r"schema[- ]only|internal[- ]only|dark\s+launch|shadow\s+mode|"
    r"rollout\s*0%|not\s+yet\s+enabled|disabled\s+by\s+default|wip|draft)\b",
    re.I,
)
_FIXTURE_RE = re.compile(
    r"\b(?:unit\s+test|test\s+fixture|fixture|mock\s+model|dummy\s+model|placeholder)\b",
    re.I,
)
_FILE_SUFFIX_RE = re.compile(
    r"\.(?:js|mjs|cjs|ts|tsx|jsx|json|ya?ml|toml|md|mdx|css|html?|png|jpe?g|svg|webp|ico|py|go|rs|txt|zip|gz)$",
    re.I,
)
_NOISE_ID_RE = re.compile(r"^(?:test[_-]|mock[_-]|dummy[_-]|example[_-]|placeholder)", re.I)


def is_architecture_class_name(identifier: str) -> bool:
    """Return True for PascalCase architecture/implementation class identifiers.

    Explicitly catches classes such as Gemma4AudioModel, *AudioModel, *VisionModel,
    *LanguageModel, *ForCausalLM, *ForConditionalGeneration, *Tokenizer, *Processor,
    *Renderer, and other PascalCase *Model classes.
    """
    raw = (identifier or "").strip()
    if not raw:
        return False
    # Handle qualified class paths (e.g. transformers.models.gemma4.Gemma4AudioModel or ns::Class)
    tail = raw.rsplit("::", 1)[-1].rsplit(".", 1)[-1].rsplit("/", 1)[-1]
    if "-" in tail or " " in tail:
        return False
    if tail.isupper():
        return False
    # Exclude bare "Model"
    if tail in _ARCH_CLASS_SUFFIXES:
        return False
    return bool(_ARCH_CLASS_SUFFIX_RE.fullmatch(tail))


def should_suppress_new_model_alert(classification: str) -> bool:
    """Fail-closed gate: only new_model_checkpoint and confirmed_public_release alert."""
    return (classification or "").strip() not in _ALERTABLE_CLASSES


def _result(classification: str, reason: str) -> Dict[str, Any]:
    if classification not in DISCOVERY_CLASSES:
        raise ValueError(f"Unknown discovery class: {classification!r}")
    return {
        "classification": classification,
        "should_alert_new_model": not should_suppress_new_model_alert(classification),
        "reason": reason,
    }


def classify_discovery(
    identifier: str,
    *,
    context: str = "",
    title: str = "",
    source: str = "",
    is_known_model: bool = False,
    is_public_release: bool = False,
    is_docs: bool = False,
    is_proto_enum: bool = False,
    is_metadata_only: bool = False,
    is_historical: bool = False,
) -> Dict[str, Any]:
    """Classify a candidate discovery into one of the 12 DISCOVERY_CLASSES labels."""
    ident = (identifier or "").strip()
    if not ident or len(ident) < 3 or _FILE_SUFFIX_RE.search(ident) or _NOISE_ID_RE.match(ident):
        return _result("false_positive", f"invalid or non-model identifier: {ident!r}")

    if is_metadata_only:
        return _result("metadata_only_update", "metadata/version/signing-only update without functional delta")

    if is_historical or is_legacy_model_id(ident):
        return _result("historical_identifier", f"historical or legacy identifier: {ident}")

    if is_architecture_class_name(ident):
        return _result("architecture_class", f"PascalCase architecture/engine class: {ident}")

    if is_proto_enum or _CONFIG_SYMBOL_RE.fullmatch(ident):
        return _result("configuration_enum", f"configuration enum or policy/config symbol: {ident}")

    combined_text = " ".join(part for part in (title, context, source) if part).strip()

    if is_known_model and combined_text and _BUGFIX_RE.search(combined_text):
        return _result("bug_fix_existing_model", f"bugfix referencing existing model {ident}")

    low_ident = ident.lower()
    if low_ident in _MODEL_FAMILY_NAMES:
        return _result("model_family", f"bare model family identifier: {ident}")

    if is_known_model:
        if is_public_release:
            return _result("confirmed_public_release", f"confirmed public release for {ident}")
        if is_docs:
            return _result("newly_documented_feature", f"documentation update referencing known model {ident}")
        return _result("existing_model_in_new_code", f"existing model {ident} referenced in new code path")

    if is_public_release:
        return _result("confirmed_public_release", f"confirmed public release: {ident}")

    if is_docs:
        return _result("newly_documented_feature", f"newly documented feature or identifier: {ident}")

    if combined_text and _FIXTURE_RE.search(combined_text):
        return _result("false_positive", f"test fixture/mock mention of {ident}")

    if combined_text and _STAGED_RE.search(combined_text):
        return _result("staged_feature", f"staged/flag-gated/schema-only reference: {ident}")

    return _result("new_model_checkpoint", f"previously unseen model checkpoint candidate: {ident}")


class DiscoveryCorrelator:
    """Preserves first-seen provenance across sources/versions and deduplicates alerts."""

    def __init__(self, state: Optional[Dict[str, Any]] = None) -> None:
        self._records: Dict[str, Dict[str, Any]] = {}
        if isinstance(state, dict):
            raw = state.get("records", state)
            if isinstance(raw, dict):
                for key, entry in raw.items():
                    if isinstance(entry, dict):
                        norm = str(key).strip().lower()
                        self._records[norm] = {
                            "first_seen_at": str(entry.get("first_seen_at") or ""),
                            "first_seen_surface": str(entry.get("first_seen_surface") or ""),
                            "first_seen_version": str(entry.get("first_seen_version") or ""),
                            "first_classification": str(entry.get("first_classification") or ""),
                            "surfaces": list(dict.fromkeys(str(s) for s in (entry.get("surfaces") or []) if s)),
                            "observations": list(entry.get("observations") or []),
                        }

    def record(
        self,
        key: str,
        *,
        surface: str,
        version: str,
        observed_at: str,
        classification: str,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        norm_key = str(key or "").strip().lower()
        if not norm_key:
            raise ValueError("DiscoveryCorrelator key must be non-empty")
        surf = str(surface or "").strip()
        ver = str(version or "").strip()
        obs_at = str(observed_at or "").strip()
        cls = str(classification or "").strip()

        observation = {
            "surface": surf,
            "version": ver,
            "observed_at": obs_at,
            "classification": cls,
            "metadata": dict(metadata or {}),
        }

        existing = self._records.get(norm_key)
        if existing is None:
            surfaces = [surf] if surf else []
            self._records[norm_key] = {
                "first_seen_at": obs_at,
                "first_seen_surface": surf,
                "first_seen_version": ver,
                "first_classification": cls,
                "surfaces": surfaces,
                "observations": [observation],
            }
            return {
                "key": norm_key,
                "is_first_seen": True,
                "first_seen_at": obs_at,
                "first_seen_surface": surf,
                "is_duplicate": False,
                "correlated_surfaces": list(surfaces),
            }

        # Preserve earliest first-seen timestamp & surface even across out-of-order replays
        if obs_at and (not existing["first_seen_at"] or obs_at < existing["first_seen_at"]):
            existing["first_seen_at"] = obs_at
            existing["first_seen_surface"] = surf
            existing["first_seen_version"] = ver
            existing["first_classification"] = cls

        if surf and surf not in existing["surfaces"]:
            existing["surfaces"].append(surf)

        sig = (surf, ver, cls)
        seen_sigs = {
            (o.get("surface", ""), o.get("version", ""), o.get("classification", ""))
            for o in existing["observations"]
        }
        if sig not in seen_sigs:
            existing["observations"].append(observation)

        return {
            "key": norm_key,
            "is_first_seen": False,
            "first_seen_at": existing["first_seen_at"],
            "first_seen_surface": existing["first_seen_surface"],
            "is_duplicate": True,
            "correlated_surfaces": list(existing["surfaces"]),
        }

    def get(self, key: str) -> Optional[Dict[str, Any]]:
        norm_key = str(key or "").strip().lower()
        entry = self._records.get(norm_key)
        if entry is None:
            return None
        return {
            "first_seen_at": entry["first_seen_at"],
            "first_seen_surface": entry["first_seen_surface"],
            "first_seen_version": entry["first_seen_version"],
            "first_classification": entry["first_classification"],
            "surfaces": list(entry["surfaces"]),
            "observations": list(entry["observations"]),
        }

    def to_dict(self) -> Dict[str, Any]:
        return {"records": {k: self.get(k) for k in sorted(self._records)}}

    @classmethod
    def from_dict(cls, data: Optional[Dict[str, Any]]) -> "DiscoveryCorrelator":
        return cls(state=data)
