"""Config-driven GitHub Intelligence Watch Scanner (`GitHubWatchScanner`).

Monitors verified high-signal, low-noise GitHub surfaces with ETag caching,
one-time silent baseline seeding, never-forget registries, and explicit evidence labels:
  1. New architecture directories/files only (Transformers, Diffusers, SGLang, llama.cpp, LiveKit plugins)
  2. High-signal scoped feature commits (LiveKit Agents realtime/voice/avatar, Azure AI Foundry data-plane)
  3. Launch-partner model catalog files (Vercel AI SDK, Zed IDE) cross-checked against known catalogs
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import os
import pathlib
import re
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from tracker.cli_insights import build_cli_insights_card
from tracker.scanners import _load_baselines as _locked_load_baselines, _save_baselines as _locked_save_baselines
from tracker.extractor import (
    extract_models_from_text,
    humanize_model_id,
    infer_family_title,
    infer_provider,
    is_legacy_model_id,
)


REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA_DIR = REPO_ROOT / "data"
BASELINES_FILE = DATA_DIR / "source_baselines.json"

# Infrastructure / internal helper names to exclude from architecture directory/file diffs
_ARCH_NOISE_RE = re.compile(
    r"^(?:__init__|__pycache__|base|common|config|utils?|helpers?|layers?|ops?|registry|"
    r"model_registry|loader|mapping|auto|deprecated|modular_|test_|tests?|conftest|types?|"
    r"modeling_utils|configuration_utils|image_processing|tokenization|feature_extraction|"
    r"models|graph|build|cmake|readme|license)$|"
    r"(?:renderer|parser|tokenizer|processor|config|handler|kernel|mixin|wrapper|adapter|"
    r"utils|helper|common|base|test|mock|stub|interface|protocol|schema|"
    r"indexer|loader|sampler|attention|weights?|quant|embedding|backbone)$",
    re.I,
)

# Classical pre-2026 encoder/backbone families whose late engine ports (e.g. Intel XPU nomic_bert.py) are not new models
_LEGACY_ARCH_STEM_RE = re.compile(
    r"^(?:nomic[-_]?bert|modern[-_]?bert|bert|roberta|xlm[-_]?roberta|deberta|electra|albert|"
    r"distilbert|camembert|ernie[-_]?m|bge|e5|gte|clip|siglip|vit|swin|convnext|resnet|"
    r"whisper|t5|mt5|bart|mbart|pegasus|opt|bloom|falcon|mpt|gpt2|gpt[-_]?neox|gptj|llama2|llama3)(?:[-_]|$)",
    re.I,
)


def is_noisy_arch_stem(stem: str) -> bool:
    """Return True when a repo directory/file stem is an internal helper or legacy pre-2026 architecture."""
    s = str(stem or "").strip()
    if len(s) < 2:
        return True
    if _ARCH_NOISE_RE.search(s) or _LEGACY_ARCH_STEM_RE.search(s):
        return True
    hyph = s.replace("_", "-")
    return is_legacy_model_id(s) or is_legacy_model_id(hyph)

_LIVEKIT_FEAT_RE = re.compile(
    r"^feat(?:\(([^)]+)\))?:\s*(.{10,160})$",
    re.I,
)
_LIVEKIT_SIGNAL_RE = re.compile(
    r"(?:realtime|avatar|voice|live|audio|tts|stt|transcribe|speech|gemini|openai|claude|"
    r"anthropic|grok|xai|fishaudio|deepgram|cartesia|elevenlabs|minimax|qwen|sarvam|google|video|multimodal)",
    re.I,
)
_FOUNDRY_NOISE_RE = re.compile(
    r"(?:linter|cspell|typo|emitter|formatting|lint rule|dependabot|bump |revert |merge branch|"
    r"naming guideline|\.net\b|c#|csharp|client\.tsp|clientname|rename |docstring|readme|suppress)",
    re.I,
)
_FOUNDRY_SIGNAL_RE = re.compile(
    r"(?:release|snap|openai|model|agent|preview|api.?version|responses|realtime|audio|video|image|reasoning|inference|deployment|capability|tool)",
    re.I,
)

# ---------------------------------------------------------------------------
# Declarative Target Registry (all paths live-verified HTTP 200)
# ---------------------------------------------------------------------------

DIR_WATCH_TARGETS: List[Dict[str, Any]] = [
    {
        "key": "transformers_models",
        "repo": "huggingface/transformers",
        "path": "src/transformers/models",
        "entry_type": "dir",
        "tool_slug": "gh-transformers",
        "tool_name": "Transformers Architectures",
        "provider_slug": "huggingface",
        "provider_name": "Hugging Face",
        "accent_color": "#facc15",
        "topic": "New Model Architecture",
        "evidence_label": "Merged Architecture Directory",
    },
    {
        "key": "diffusers_pipelines",
        "repo": "huggingface/diffusers",
        "path": "src/diffusers/pipelines",
        "entry_type": "dir",
        "tool_slug": "gh-diffusers",
        "tool_name": "Diffusers Pipelines",
        "provider_slug": "huggingface",
        "provider_name": "Hugging Face",
        "accent_color": "#f59e0b",
        "topic": "New Image / Video Pipeline",
        "evidence_label": "Merged Pipeline Directory",
    },
    {
        "key": "sglang_models",
        "repo": "sgl-project/sglang",
        "path": "python/sglang/srt/models",
        "entry_type": "file",
        "ext": ".py",
        "tool_slug": "gh-sglang",
        "tool_name": "SGLang Models",
        "provider_slug": "opensource",
        "provider_name": "Open Source",
        "accent_color": "#38bdf8",
        "topic": "New Inference Architecture",
        "evidence_label": "Merged SGLang Model File",
    },
    {
        "key": "llamacpp_models",
        "repo": "ggml-org/llama.cpp",
        "path": "src/models",
        "entry_type": "file",
        "ext": ".cpp",
        "tool_slug": "gh-llamacpp",
        "tool_name": "llama.cpp Models",
        "provider_slug": "opensource",
        "provider_name": "Open Source",
        "accent_color": "#22d3ee",
        "topic": "New Local / GGUF Architecture",
        "evidence_label": "Merged llama.cpp Model File",
    },
    {
        "key": "livekit_plugins",
        "repo": "livekit/agents",
        "path": "livekit-plugins",
        "entry_type": "dir",
        "prefix": "livekit-plugins-",
        "tool_slug": "gh-livekit",
        "tool_name": "LiveKit Realtime",
        "provider_slug": "opensource",
        "icon_slug": "livekit",
        "provider_name": "Realtime AI",
        "accent_color": "#a78bfa",
        "topic": "New Realtime / Voice Plugin",
        "evidence_label": "Merged LiveKit Plugin Directory",
    },
]

COMMIT_WATCH_TARGETS: List[Dict[str, Any]] = [
    {
        "key": "livekit_realtime_commits",
        "repo": "livekit/agents",
        "path": "",
        "mode": "livekit",
        "tool_slug": "gh-livekit",
        "tool_name": "LiveKit Realtime",
        "provider_slug": "opensource",
        "icon_slug": "livekit",
        "provider_name": "Realtime AI",
        "accent_color": "#a78bfa",
        "topic": "Realtime Voice & Avatar Integration",
        "evidence_label": "Merged Realtime Integration Commit",
        "skip_discord": True,
    },
]

PARTNER_CATALOG_FILES: List[Dict[str, str]] = [
    {"key": "vercel_openai", "repo": "vercel/ai", "branch": "main", "path": "packages/openai/src/openai-model-catalog.ts", "label": "Vercel AI SDK (OpenAI)", "provider_slug": "openai", "provider_name": "OpenAI", "color": "#10b981"},
    {"key": "vercel_anthropic", "repo": "vercel/ai", "branch": "main", "path": "packages/anthropic/src/anthropic-model-catalog.ts", "label": "Vercel AI SDK (Anthropic)", "provider_slug": "anthropic", "provider_name": "Anthropic", "color": "#f97316"},
    {"key": "vercel_google", "repo": "vercel/ai", "branch": "main", "path": "packages/google/src/google-model-catalog.ts", "label": "Vercel AI SDK (Google)", "provider_slug": "google", "provider_name": "Google", "color": "#4285F4"},
    {"key": "vercel_xai", "repo": "vercel/ai", "branch": "main", "path": "packages/xai/src/xai-model-catalog.ts", "label": "Vercel AI SDK (xAI)", "provider_slug": "xai", "provider_name": "xAI", "color": "#e2e8f0"},
    {"key": "zed_anthropic", "repo": "zed-industries/zed", "branch": "main", "path": "crates/anthropic/src/anthropic.rs", "label": "Zed IDE (Anthropic)", "provider_slug": "anthropic", "provider_name": "Anthropic", "color": "#f97316"},
    {"key": "zed_google", "repo": "zed-industries/zed", "branch": "main", "path": "crates/google_ai/src/google_ai.rs", "label": "Zed IDE (Google)", "provider_slug": "google", "provider_name": "Google", "color": "#4285F4"},
    {"key": "zed_xai", "repo": "zed-industries/zed", "branch": "main", "path": "crates/x_ai/src/x_ai.rs", "label": "Zed IDE (xAI)", "provider_slug": "xai", "provider_name": "xAI", "color": "#e2e8f0"},
]


def _load_baselines() -> Dict[str, Any]:
    return _locked_load_baselines()


def _save_baselines(baselines: Dict[str, Any]) -> None:
    _locked_save_baselines(baselines)


def _gh_headers(etag: str = "", is_api: bool = True) -> Dict[str, str]:
    hdrs = {"User-Agent": "ModelPulse-Tracker/2.0 (+https://github.com/statswire/modelpulse)"}
    if is_api:
        hdrs["Accept"] = "application/vnd.github+json"
        tok = (os.environ.get("GITHUB_TOKEN") or "").strip()
        if tok:
            hdrs["Authorization"] = f"Bearer {tok}"
    if etag:
        hdrs["If-None-Match"] = etag
    return hdrs


def _http_get(url: str, *, etag: str = "", is_api: bool = True, timeout: int = 18) -> Tuple[int, bytes, str]:
    req = urllib.request.Request(url, headers=_gh_headers(etag=etag, is_api=is_api))
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            new_etag = resp.headers.get("ETag") or resp.headers.get("etag") or ""
            return resp.status, resp.read(), new_etag
    except urllib.error.HTTPError as exc:
        if exc.code == 304:
            return 304, b"", etag
        raise


def _canonical_slug(mid: str) -> str:
    return re.sub(r"[^a-z0-9]+", "", str(mid or "").lower())


def filter_dir_entries(items: Sequence[Dict[str, Any]], cfg: Dict[str, Any]) -> List[str]:
    """Filter GitHub Contents API listing to clean model/pipeline/plugin entry names."""
    entry_type = cfg.get("entry_type", "dir")
    ext = cfg.get("ext", "")
    prefix = cfg.get("prefix", "")
    out: List[str] = []
    for it in items or []:
        if not isinstance(it, dict):
            continue
        if entry_type and it.get("type") != entry_type:
            continue
        name = str(it.get("name") or "").strip()
        if not name or name.startswith("."):
            continue
        if prefix and not name.startswith(prefix):
            continue
        if ext:
            if not name.endswith(ext):
                continue
            stem = name[: -len(ext)]
        else:
            stem = name[len(prefix) :] if prefix else name
        if is_noisy_arch_stem(stem):
            continue
        out.append(stem)
    return sorted(set(out))


def filter_high_signal_commits(commits: Sequence[Dict[str, Any]], mode: str) -> List[Dict[str, str]]:
    """Extract only high-signal feature/spec commits (never routine bugfixes or linter churn)."""
    kept: List[Dict[str, str]] = []
    for c in commits or []:
        if not isinstance(c, dict):
            continue
        sha = str(c.get("sha") or "")[:10]
        commit = c.get("commit") if isinstance(c.get("commit"), dict) else {}
        msg = str(commit.get("message") or "").splitlines()[0].strip()
        dt = str(((commit.get("committer") or {}).get("date")) or datetime.now(timezone.utc).isoformat())
        url = str(c.get("html_url") or "")
        if not sha or not msg:
            continue
        if mode == "livekit":
            m = _LIVEKIT_FEAT_RE.match(msg)
            if m and _LIVEKIT_SIGNAL_RE.search(msg):
                kept.append({"sha": sha, "msg": msg, "date": dt, "url": url})
        elif mode == "foundry":
            if not _FOUNDRY_NOISE_RE.search(msg) and _FOUNDRY_SIGNAL_RE.search(msg):
                kept.append({"sha": sha, "msg": msg, "date": dt, "url": url})
    return kept


class GitHubWatchScanner:
    """Unified, ETag-cached, silent-seeded GitHub path & catalog watch scanner."""

    def _scan_dir_target(
        self, cfg: Dict[str, Any], state: Dict[str, Any]
    ) -> Tuple[Optional[Dict[str, Any]], bool]:
        tstate: Dict[str, Any] = state.setdefault(cfg["key"], {})
        etag = str(tstate.get("etag") or "")
        url = f"https://api.github.com/repos/{cfg['repo']}/contents/{cfg['path']}"
        st, body, new_etag = _http_get(url, etag=etag, is_api=True)
        prev_card = tstate.get("latest_card")
        if isinstance(prev_card, dict):
            prev_added = prev_card.get("identifiers_added") or []
            if prev_added and all(is_noisy_arch_stem(x) for x in prev_added):
                prev_card = None
                tstate.pop("latest_card", None)
        if st == 304:
            return (prev_card if isinstance(prev_card, dict) and prev_card.get("cli_insights") else None), False
        items = json.loads(body.decode("utf-8", errors="replace"))
        if not isinstance(items, list):
            return (prev_card if isinstance(prev_card, dict) and prev_card.get("cli_insights") else None), False
        curr = filter_dir_entries(items, cfg)
        if not curr:
            return (prev_card if isinstance(prev_card, dict) and prev_card.get("cli_insights") else None), False

        prev_seen: Set[str] = set(tstate.get("seen") or [])
        changed = False
        if new_etag and new_etag != etag:
            tstate["etag"] = new_etag
            changed = True

        # One-time silent baseline seed
        if not prev_seen:
            tstate["seen"] = curr
            tstate["seeded_at"] = datetime.now(timezone.utc).isoformat()
            return None, True

        added = [x for x in curr if x not in prev_seen]
        if added:
            tstate["seen"] = sorted(prev_seen | set(curr))
            sample = ", ".join(f"`{x}`" for x in added[:5])
            extra = f" (+{len(added) - 5} more)" if len(added) > 5 else ""
            ver_tag = datetime.now(timezone.utc).strftime("%Y.%m.%d")
            prev_tag = str(tstate.get("latest_version") or "main")
            insights = [
                {
                    "topic": cfg["topic"],
                    "text": (
                        f"{cfg['evidence_label']}: {sample}{extra} **added to `{cfg['repo']}/{cfg['path']}`** "
                        "(verify public weights/API availability before treating as launched)."
                    ),
                }
            ]
            card = build_cli_insights_card(
                tool_slug=cfg["tool_slug"],
                tool_name=cfg["tool_name"],
                provider_slug=cfg["provider_slug"],
                provider_name=cfg["provider_name"],
                accent_color=cfg["accent_color"],
                old_version=prev_tag,
                new_version=ver_tag,
                insights=insights,
                evidence=f"{cfg['repo']} ({cfg['path']})",
                source_text=f"official {cfg['repo']} GitHub repository tree.",
                links=[{"label": f"{cfg['repo']}/{cfg['path']}", "url": f"https://github.com/{cfg['repo']}/tree/main/{cfg['path']}"}],
                detected_at=datetime.now(timezone.utc).isoformat(),
                skip_discord=bool(cfg.get("skip_discord")),
                icon_slug=cfg.get("icon_slug") or cfg["provider_slug"],
                scanner_name="github-watch",
            )
            card["identifiers_added"] = added
            tstate["latest_version"] = ver_tag
            tstate["latest_card"] = card
            return card, True

        return (prev_card if isinstance(prev_card, dict) and prev_card.get("cli_insights") else None), changed

    def _scan_commit_target(
        self, cfg: Dict[str, Any], state: Dict[str, Any]
    ) -> Tuple[Optional[Dict[str, Any]], bool]:
        tstate: Dict[str, Any] = state.setdefault(cfg["key"], {})
        etag = str(tstate.get("etag") or "")
        q = {"per_page": "12"}
        if cfg.get("path"):
            q["path"] = cfg["path"]
        url = f"https://api.github.com/repos/{cfg['repo']}/commits?{urllib.parse.urlencode(q)}"
        st, body, new_etag = _http_get(url, etag=etag, is_api=True)
        prev_card = tstate.get("latest_card")
        if isinstance(prev_card, dict):
            prev_added = prev_card.get("identifiers_added") or []
            if prev_added and all(is_noisy_arch_stem(x) for x in prev_added):
                prev_card = None
                tstate.pop("latest_card", None)
        if st == 304:
            return (prev_card if isinstance(prev_card, dict) and prev_card.get("cli_insights") else None), False
        commits = json.loads(body.decode("utf-8", errors="replace"))
        if not isinstance(commits, list):
            return (prev_card if isinstance(prev_card, dict) and prev_card.get("cli_insights") else None), False

        all_shas = [str(c.get("sha") or "")[:10] for c in commits if isinstance(c, dict) and c.get("sha")]
        prev_seen: Set[str] = set(tstate.get("seen_shas") or [])
        changed = False
        if new_etag and new_etag != etag:
            tstate["etag"] = new_etag
            changed = True

        if not prev_seen:
            tstate["seen_shas"] = sorted(set(all_shas))[-80:]
            tstate["seeded_at"] = datetime.now(timezone.utc).isoformat()
            return None, True

        unseen_commits = [c for c in commits if isinstance(c, dict) and str(c.get("sha") or "")[:10] not in prev_seen]
        if unseen_commits:
            tstate["seen_shas"] = sorted(prev_seen | set(all_shas))[-120:]
            changed = True
        sig = filter_high_signal_commits(unseen_commits, cfg["mode"])
        if sig:
            ver_tag = sig[0]["sha"][:7]
            prev_tag = str(tstate.get("latest_version") or "main")
            insights = [
                {
                    "topic": cfg["topic"],
                    "text": f"{cfg['evidence_label']}: {row['msg']} (`{row['sha'][:7]}`).",
                }
                for row in sig[:4]
            ]
            link_url = sig[0]["url"] or f"https://github.com/{cfg['repo']}/commits"
            card = build_cli_insights_card(
                tool_slug=cfg["tool_slug"],
                tool_name=cfg["tool_name"],
                provider_slug=cfg["provider_slug"],
                provider_name=cfg["provider_name"],
                accent_color=cfg["accent_color"],
                old_version=prev_tag,
                new_version=ver_tag,
                insights=insights,
                evidence=f"{cfg['repo']} ({cfg.get('path') or 'commits'})",
                source_text=f"official {cfg['repo']} commit history.",
                links=[{"label": f"{cfg['repo']} commit", "url": link_url}],
                detected_at=sig[0]["date"],
                skip_discord=bool(cfg.get("skip_discord")),
                icon_slug=cfg.get("icon_slug") or cfg["provider_slug"],
                scanner_name="github-watch",
            )
            tstate["latest_version"] = ver_tag
            tstate["latest_card"] = card
            return card, True

        return (prev_card if isinstance(prev_card, dict) and prev_card.get("cli_insights") else None), changed

    def _scan_partner_catalog(
        self, cfg: Dict[str, str], state: Dict[str, Any], known_litellm: Set[str]
    ) -> Tuple[Optional[Dict[str, Any]], bool]:
        tstate: Dict[str, Any] = state.setdefault(cfg["key"], {})
        etag = str(tstate.get("etag") or "")
        url = f"https://raw.githubusercontent.com/{cfg['repo']}/{cfg['branch']}/{cfg['path']}"
        st, body, new_etag = _http_get(url, etag=etag, is_api=False)
        if st == 304:
            return None, False
        txt = body.decode("utf-8", errors="replace")
        found = {m for m in extract_models_from_text(txt) if not is_legacy_model_id(m)}
        if not found:
            return None, False

        prev_seen: Set[str] = set(tstate.get("seen_models") or [])
        changed = False
        if new_etag and new_etag != etag:
            tstate["etag"] = new_etag
            changed = True

        if not prev_seen:
            tstate["seen_models"] = sorted(found)
            tstate["seeded_at"] = datetime.now(timezone.utc).isoformat()
            return None, True

        raw_added = sorted(found - prev_seen)
        if not raw_added:
            return None, changed

        tstate["seen_models"] = sorted(prev_seen | found)
        # Filter out already-known LiteLLM models so post-release partner syncs do not fire leak cards
        added = [
            m for m in raw_added
            if not known_litellm or _canonical_slug(m) not in known_litellm
        ]
        if not added:
            return None, True

        prov = infer_provider(added[0])
        title = infer_family_title(added)
        now_iso = datetime.now(timezone.utc).isoformat()
        blob_url = f"https://github.com/{cfg['repo']}/blob/{cfg['branch']}/{cfg['path']}"
        card: Dict[str, Any] = {
            "id": re.sub(r"[^a-zA-Z0-9._-]", "_", f"gh-partner-{cfg['key']}-{added[0]}"),
            "category": "cli-sdk-diff",
            "scanner": "github-watch",
            "header": f"PARTNER SDK CATALOG · {prov['name']}",
            "title": title,
            "subtitle": f"New model ID in {cfg['label']} (Partner SDK Catalog)",
            "build_label": "Partner SDK",
            "build_transition": cfg["repo"],
            "models": [{"id": mid, "name": humanize_model_id(mid)} for mid in added],
            "evidence": f"{cfg['repo']}/{cfg['path']}",
            "source_text": f"official {cfg['label']} source catalog.",
            "disclaimer_1": "Partner SDK Catalog: model identifier added to third-party launch-partner code.",
            "disclaimer_2": "Does not confirm public API availability on its own.",
            "provider_name": prov["name"],
            "provider_slug": prov["slug"],
            "accent_color": prov["color"],
            "links": [{"label": cfg["label"], "url": blob_url}],
            "detected_at": now_iso,
        }
        return card, True

    def scan(self) -> List[Dict[str, Any]]:
        baselines = _load_baselines()
        state: Dict[str, Any] = baselines.setdefault("github_watch", {})
        known_litellm = {_canonical_slug(k) for k in (baselines.get("litellm_keys") or [])}
        cards: List[Dict[str, Any]] = []
        any_changed = False

        for cfg in DIR_WATCH_TARGETS:
            try:
                card, ch = self._scan_dir_target(cfg, state)
                if ch:
                    any_changed = True
                if card:
                    cards.append(card)
            except Exception as exc:
                print(f"[GitHubWatch] dir target warning ({cfg['key']}): {exc}")

        for cfg in COMMIT_WATCH_TARGETS:
            try:
                card, ch = self._scan_commit_target(cfg, state)
                if ch:
                    any_changed = True
                if card:
                    cards.append(card)
            except Exception as exc:
                print(f"[GitHubWatch] commit target warning ({cfg['key']}): {exc}")

        for cfg in PARTNER_CATALOG_FILES:
            try:
                card, ch = self._scan_partner_catalog(cfg, state, known_litellm)
                if ch:
                    any_changed = True
                if card:
                    cards.append(card)
            except Exception as exc:
                print(f"[GitHubWatch] partner target warning ({cfg['key']}): {exc}")

        if any_changed:
            _save_baselines(baselines)
        return cards
