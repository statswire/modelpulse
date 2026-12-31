"""Core orchestration engine for ModelPulse."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import gzip
import hashlib
import json
import os
import pathlib
import re
import sys
import threading
import time
from typing import Any, Callable, Dict, FrozenSet, Iterator, List, Optional, Set, Tuple

from tracker import novelty, pricing as pricing_mod, stories as story_mod
from tracker.antigravity_docs import AntigravityDocsScanner
from tracker.antigravity_extensions import (
    AntigravityEclipseScanner,
    AntigravityExtensionsScanner,
    AntigravityJetBrainsScanner,
)
from tracker.antigravity_marketplace import AntigravityMarketplaceScanner
from tracker.antigravity_sdk import AntigravitySdkScanner
from tracker.antigravity_web import AntigravityWebScanner
from tracker.api_schema_diff import ApiSchemaCapabilityScanner
from tracker.artifact_extractor import scan_overlap_lock
from tracker.changelog_watcher import OfficialChangelogScanner
from tracker.deepseek_harness import DeepSeekHarnessScanner
from tracker.discovery_classifier import DiscoveryCorrelator, should_suppress_new_model_alert
from tracker.github_watch import GitHubWatchScanner, is_noisy_arch_stem
from tracker.native_distributions import NativeDistributionScanner
from tracker.history import run_daily_history_snapshot
from tracker.extractor import humanize_model_id, infer_provider, is_legacy_model_id
from tracker.intelligence import DevinCliScanner, DevinDesktopScanner, LiteLlmRegistryScanner, ModelsDevApiScanner, ModelsDevGitScanner, IdentityLedger, classify_known, dedupe_intelligence_cards, intelligence_metrics, reconcile_identities
from tracker.notifiers import (
    build_intelligence_embed,
    build_story_embed,
    build_verified_follow_up_embed,
    build_x_post_text,
    send_discord_webhook,
)
from tracker.feeds import write_syndication_feeds
from tracker.health import HEALTH_RECORD_FIELDS, merge_health, summarize, timestamp
from tracker.source_health import VALID_HEALTH_STATUSES, build_health_record
from tracker.state import exclusive, replace_text
from tracker.scanners import acknowledge_discoveries, pending_discoveries
from tracker.model_pages import write_feed_manifest, write_model_pages, write_outcomes_page
from tracker.discord_receipts import read_json as read_receipts, record_delivery
from tracker.scanners import (
    BASELINES_FILE,
    AntigravityAcpScanner,
    AntigravityAptScanner,
    AntigravityCliScanner,
    AntigravityCrossPlatformScanner,
    AntigravityDesktopScanner,
    AntigravityIdeScanner,
    CliInsightsScanner,
    CodeReferenceScanner,
    DocsAndGlobalRegistryScanner,
    HighAlphaLeakChannelsScanner,
    HuggingFaceOpenSourceScanner,
    KimiCodeAndRouterScanner,
    LmArenaScanner,
    NpmCliAndSdkScanner,
    OpenAiApiSpecScanner,
)

RETIRED_CARD_IDS: Set[str] = {
    # 2026-12-20 audit: vLLM internal schema artifact, Vertex -qcd alias of released Helium,
    # Antigravity window-shift re-triggers of Dec 10 gemini-transcribe-1, and duplicate standalone LEAK cards
    "vllm-arch-3cdbbd469b",
    "vertex-quota-google-658ec557",
    "ag-2.42.0-1.0.20261220110037__Insiders_-gemini-transcribe-1",
    "ag-2.42.0-1.0.20261220010728__Insiders_-gemini-transcribe-1",
    "ag-2.42.0-1.0.20261219110026__Insiders_-gemini-transcribe-1",
    "obs-antigravity-models-gemini-argon-f14dae8b",
    "docker-hub-vllm_vllm-openai-25da19d8",
    "cli-insights-google-aistudio-changelog-init-December_1__2026-1c2d34e7",
    "hf-kyutai_helium-1-fasttext-combined-classifier",
    "hf-kyutai_helium-1-fasttext-edu-classifier",
    "litellm-diff-25799099",
    "arena-stealth-codenames",
    "arena-scout-nano-banana-2.1",
    "docs-diff-cursor-docs-8c4ad9e1",
    "docs-diff-gcp-vertex-models-bd26de54",
    "docs-diff-gcp-vertex-versions-bd26de54",
    "npm-_xai-official_grok-linux-x64-0.1.220-1.0.69",
    "docs-diff-anthropic-platform-docs-d86bce0d",
    "docs-diff-azure-foundry-partners-c27df2eb",
    "docs-diff-cursor-docs-ad78a907",
    "docs-diff-gcp-vertex-models-d86bce0d",
    "docs-diff-gcp-vertex-versions-d86bce0d",
    "engine-pr-sgl-project_sglang-46514",
    "engine-pr-sgl-project_sglang-46546",
    "engine-pr-sgl-project_sglang-55763",
    "engine-pr-vllm-project_vllm-71965",
    "engine-pr-vllm-project_vllm-72837",
    "arena-ckpt-swap-700ebed5a4",
    "web-bundle-aistudio-models-e3d81658",
    "google-internal-registry-krypton",
    "devin-cli-3000.12.57-3000.13.4-openai",
    "vertex-quota-kimi-bc14cc95",
    "vertex-quota-google-f3afe98e",
    # 2026-12-14 false-positive over-trimming of existing FulfillAgentBrowserRequest RPC
    "cli-insights-antigravity-insiders-2.40.0-1.0.20261214110037__Insiders_",
    # 2026-12-14 legacy 2025 DeepSeek-V3.1-Think newly extracted from historical DeepSeek API News page
    "docs-diff-deepseek-api-news-642fa70a",
    # 2026-11-18 aggregator route/metadata syncs of old/already-tracked models (models-dev & litellm-intelligence)
    "intel-4ad4c1bab7fc82e03cda",
    "intel-9b0456e9d15ddcef4f33",
    "intel-2abf13489e0d4dc5b8a0",
    "intel-5c86b7c6266cb99073c6",
    "intel-b66a84eb72f7d9114144",
    "intel-42e71477662b03c3a2c6",
    "intel-3b1d856353caa61f8c1b",
    "intel-e8c22353e4f12bdcf3f8",
    "intel-0136f55572d98ec8c80f",
    "intel-7d3c7d4fb0b519fd27f3",
    "intel-492c4ee8fead716b68a8",
    "intel-c49e080e57e806dda351",
    "intel-08ef2fb8857160d3aa17",
    "intel-5d7dadc4e4a322f9238b",
    "intel-936f63c371b01bbad0ec",
    "intel-5c35a9848ab9dc462ead",
    "intel-e2dd2e17da5ab9aad6a5",
    "intel-c385b548213e6fffdadb",
    "intel-94a923745e50bf51ac0f",
    "intel-98a6d84ef84f8589e25f",
    "intel-c9780de0b72d985c03de",
    "intel-ca63235db45fba36bdbe",
    "intel-d2eff29d7acd9ba4d412",
    "intel-656f6b5c6bf6d43f9a5e",
    "intel-97f11ce462d2563cabaa",
    "intel-3f03c1df8b9257b23e71",
    "intel-849bd7f7e59226f36a5b",
    "intel-0d1d9285fcbfe948f976",
    "intel-d4b606d0fcd66e0ba617",
    "intel-5f142ca4239f98b94ec2",
    "intel-02013aa1ae3a49eb0e61",
    "intel-60d19a02b16ad44b2e04",
    "intel-501ffad87dacc940d231",
    "intel-d311ad7a71b32744c74e",
    "intel-1e844aa9325284afb7fc",
    "intel-c2fca4a95ecbf3b0d310",
    "intel-7d7856c62664277f7d1b",
    "intel-f96d43e64ab5c8172ad8",
    "intel-fc3e938aa6d523bfa2d6",
    "intel-c5cadd9a21fb1f7337e5",
    "intel-00e8129a7febdb9f1e8a",
    "intel-277f473c4e61bf78e1eb",
    "intel-0e5a00c77c1a085f2ff1",
    "intel-b1d84fe743d6259d790d",
    "intel-38b25ff67104134add73",
    "intel-c86e1bc490734e56c617",
    "intel-2fefbb483f70e0b8c495",
    "intel-bce809cb3aeb49f08493",
    "intel-5a39a4599e811f902a4f",
    # 2026-11-18 GCP Cloud Billing non-model tier/context/grounding SKUs & legacy Gemini 3/3.1 SKUs
    "cloud-billing-vertex-3a71508b",
    "cloud-billing-vertex-cee49b6c",
    "cloud-billing-vertex-84604e27",
    "cloud-billing-vertex-867aa146",
    "cloud-billing-vertex-3accefe3",
    "cloud-billing-vertex-443c55ca",
    "cloud-billing-vertex-98d84ad8",
    # 2026-12-17 GCP keyless Cloud Billing partial-pagination drift false new-SKU alerts
    "cloud-billing-skus-63a64813",
    "cloud-billing-skus-8e816269",
    "cloud-billing-skus-acaac187",
    "cloud-billing-skus-d6e9b31e",
    "cloud-billing-skus-a9f59099",
    "cloud-billing-skus-78df54b0",
    "cloud-billing-skus-e031fcd7",
    # 2026-11-18 Devin CLI concatenated .rodata neighbor false positive
    "devin-cli-3000.13.4-3000.14.30821-openai",
    # Carried Antigravity ACP diff with truncated/legacy gemini-for & gemini-pro-agent strings
    "ag-acp-1.4.4-1.4.5-diff",
    # Archival GPT-5 / GPT-5.5 system card sitemap re-index false flag
    "pre-release-openai_sitemap_routes-b5f809a6",
    # Archival Sora 2 system card matched when sitemap regex broadened on 2026-12-08
    "pre-release-openai_sitemap_routes-73224772",
    # Duplicate Codex Alpha cumulative insights emitted with identical bullets across alpha cuts
    "cli-insights-codex-alpha-0.176.0-alpha.38-0.176.0-alpha.39",
    "cli-insights-codex-alpha-0.176.0-alpha.40-0.176.0-alpha.41",
    "cli-insights-codex-alpha-0.176.0-alpha.41-0.176.0-alpha.42",
    "cli-insights-codex-alpha-0.176.0-alpha.42-0.176.0-alpha.43",
    # 2026-12-04 vLLM config refactor PR referencing Oct 2025 moonshotai/Kimi-Linear-48B-A3B
    "engine-pr-vllm-project_vllm-71860",
    # 2026-12-09 Antigravity Insiders mock quota-summary fixture (gemini-google-teamfood-wtu), not a model
    "ag-2.39.0-1.0.20261209054036__Insiders_-gemini-google-teamfood",
    # 2026-12-10 Antigravity Insiders Workspace entitlement tier (ws-gemini-teams-*-tier), not a model
    "ag-2.39.0-1.0.20261210010714__Insiders_-gemini-teams",
    # 2026-12-10 Antigravity CLI 1.5.28 Go .rodata string-gluing artifact (gemini-plugin + its...), not a model
    "ag-cli-1.5.27-1.5.28-gemini-pluginits",
    # 2026-12-25 post-release LMArena effort rows for Dec 21 Claude 5.6 (+ multi-model Seedance 2.6 bundle)
    # and SGLang Intel XPU port of 2024 nomic-embed-text-v1.5 (`nomic_bert.py`)
    "lmarena-lb-diff-3df932a4",
    "lmarena-lb-diff-2c4f0b5b",
    "lmarena-lb-diff-5b88f528",
    "cli-insights-gh-sglang-2026.12.24-2026.12.25",
    # 2026-12-31 misclassified antigravity-docs releases_api shadow card (CLI 1.6.7 already detected by antigravity-cli)
    "ag-docs-releases_updated-releases_api-a8a6972d42",
}

# Scanners that re-emit their complete card set on every successful run (previous cards are replaced, not retained)
AUTHORITATIVE_SCANNERS: Set[str] = {"antigravity", "antigravity-cli", "antigravity-acp", "antigravity-ide"}
# Status/radar cards that are never "new events" and never notify
SNAPSHOT_SCANNERS: Set[str] = set()
# Cards whose detected_at is the source's own publish timestamp (not first-seen time)
REFRESH_TIMESTAMP_SCANNERS: Set[str] = {"antigravity", "antigravity-cli", "antigravity-acp", "antigravity-ide"}
EXTENDED_SCANNER_NAMES: FrozenSet[str] = frozenset({
    "antigravity-cross-platform",
    "antigravity-apt-legacy",
    "antigravity-sdk",
    "antigravity-extensions",
    "antigravity-jetbrains",
    "antigravity-eclipse",
    "antigravity-web",
    "antigravity-marketplace",
    "antigravity-docs",
    "deepseek-harness",
})
_HEALTH_STATUS_TO_LEGACY = {
    "healthy": "ok",
    "degraded": "degraded",
    "stale": "stale",
    "unavailable": "failed",
}
_SCAN_LOCK_LOCAL = threading.local()
CARD_RETENTION = timedelta(days=14)
NOTIFY_MAX_AGE = timedelta(hours=48)
STORY_ALERT_VERSION = "alerts:evidence:v1"
FOLLOWUP_ALERT_VERSION = "alerts:followups:v1"
AG_GRADUATION_ALERT_VERSION = "alerts:ag-graduation:v1"
_ENGINE_WRITE_LOCK = threading.RLock()
_RETRACTED_MODEL_IDS = {"gemini-cw-1", "gemini-cw-200", "gemini-4-caching-pricing-changes"}


@contextmanager
def _reentrant_scan_overlap_lock(lock_path: pathlib.Path, scope: str = "scan") -> Iterator[None]:
    """Process-local re-entrant wrapper over cross-process scan_overlap_lock."""
    key = (str(lock_path.resolve()), scope)
    held: Optional[Dict[Tuple[str, str], int]] = getattr(_SCAN_LOCK_LOCAL, "held", None)
    if held is None:
        held = {}
        _SCAN_LOCK_LOCAL.held = held
    depth = held.get(key, 0)
    if depth > 0:
        held[key] = depth + 1
        try:
            yield
        finally:
            held[key] = depth
        return
    with scan_overlap_lock(lock_path, scope=scope):
        held[key] = 1
        try:
            yield
        finally:
            held.pop(key, None)


def _health_to_dict(record: Any) -> Dict[str, Any]:
    if record is None:
        return {}
    if hasattr(record, "to_dict"):
        data = record.to_dict()
        return dict(data) if isinstance(data, dict) else {}
    return dict(record) if isinstance(record, dict) else {}


def _normalize_child_health_map(raw_children: Dict[str, Any], default_interval: int = 0) -> Dict[str, Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}
    for key, raw in (raw_children or {}).items():
        row = _health_to_dict(raw)
        if not row:
            continue
        hs = str(row.get("health_status") or "").strip().lower()
        if hs in VALID_HEALTH_STATUSES:
            row.setdefault("status", _HEALTH_STATUS_TO_LEGACY[hs])
            row.setdefault("checked_at", row.get("last_attempted_check") or row.get("last_successful_check") or "")
            row.setdefault("last_success", row.get("last_successful_check") or "")
            row.setdefault("last_attempt", row.get("last_attempted_check") or "")
        if default_interval:
            row.setdefault("poll_interval_seconds", default_interval)
        out[str(key)] = row
    return out


def _aggregate_child_health(children: Dict[str, Dict[str, Any]], now_iso: str) -> Dict[str, Any]:
    if not children:
        return {}
    total = len(children)
    statuses = [str(c.get("health_status") or "").strip().lower() for c in children.values()]
    healthy_n = sum(1 for st in statuses if st == "healthy")
    unavail_n = sum(1 for st in statuses if st == "unavailable")
    degraded_n = sum(1 for st in statuses if st == "degraded")
    stale_n = sum(1 for st in statuses if st == "stale")
    anomalies: List[str] = []
    for k, c in children.items():
        for a in c.get("anomalies") or []:
            tag = f"{k}:{a}" if ":" not in str(a) else str(a)
            if tag not in anomalies:
                anomalies.append(tag)
    if unavail_n == total:
        agg_status = "unavailable"
    elif degraded_n > 0 or unavail_n > 0 or anomalies:
        agg_status = "degraded"
    elif stale_n > 0:
        agg_status = "stale"
    else:
        agg_status = "healthy"
    last_attempt = max((str(c.get("last_attempted_check") or "") for c in children.values()), default=now_iso) or now_iso
    last_success = max((str(c.get("last_successful_check") or "") for c in children.values()), default="")
    last_change = max((str(c.get("last_meaningful_change") or "") for c in children.values()), default="")
    cur_ver = next((str(c.get("current_observed_version") or "") for c in children.values() if c.get("current_observed_version")), "")
    proc_ver = next((str(c.get("last_successfully_processed_version") or "") for c in children.values() if c.get("last_successfully_processed_version")), "")
    err_cat = next((str(c.get("error_category") or "") for c in children.values() if c.get("error_category")), "")
    max_fail = max((int(c.get("consecutive_failures") or 0) for c in children.values()), default=0)
    cov = round(healthy_n / max(1, total), 4)
    rec = build_health_record(
        last_attempted_check=last_attempt,
        last_successful_check=last_success if healthy_n > 0 else "",
        last_meaningful_change=last_change,
        current_observed_version=cur_ver,
        last_successfully_processed_version=proc_ver,
        consecutive_failures=0 if healthy_n == total else max_fail,
        error_category="" if agg_status == "healthy" else err_cat,
        coverage_completeness=cov,
        health_status=agg_status,
        anomalies=anomalies,
    )
    out = rec.to_dict()
    out["subsources"] = children
    return out


def _apply_rich_health_record(
    health: Dict[str, Any],
    rich: Dict[str, Any],
    *,
    previous_row: Dict[str, Any],
) -> None:
    if not rich:
        return
    for field in HEALTH_RECORD_FIELDS:
        if field in rich:
            health[field] = rich[field]
    if "anomalies" in rich:
        health["anomalies"] = list(dict.fromkeys(str(a) for a in (rich.get("anomalies") or []) if a))
    rich_hs = str(rich.get("health_status") or "").strip().lower()
    deep_failed = bool(rich.get("deep_inspection_required")) and rich.get("deep_inspection_ok") is False
    if deep_failed:
        meta_ok = rich.get("metadata_check_ok") is True
        try:
            cov = float(rich["coverage_completeness"]) if rich.get("coverage_completeness") is not None else 1.0
        except (TypeError, ValueError):
            cov = 1.0
        health["coverage_completeness"] = min(cov, 0.5) if meta_ok else 0.0
        anoms = list(dict.fromkeys(str(a) for a in (health.get("anomalies") or []) if a))
        if "deep_inspection_failed" not in anoms:
            anoms.append("deep_inspection_failed")
        health["anomalies"] = anoms
        rich_hs = "degraded" if meta_ok else "unavailable"
        health["health_status"] = rich_hs
    if rich_hs not in VALID_HEALTH_STATUSES:
        return
    err_cat = str(rich.get("error_category") or "").strip()
    try:
        consec = int(rich.get("consecutive_failures") or 0)
    except (TypeError, ValueError):
        consec = 0

    if rich_hs == "unavailable":
        health["status"] = "failed"
        health["execution_status"] = "failed"
        health["health_status"] = "unavailable"
        health["last_success"] = previous_row.get("last_success")
        health["last_successful_check"] = (
            previous_row.get("last_successful_check") or rich.get("last_successful_check") or ""
        )
        health["last_successfully_processed_version"] = (
            previous_row.get("last_successfully_processed_version")
            or rich.get("last_successfully_processed_version")
            or ""
        )
        if err_cat:
            health["error_type"] = err_cat
    elif rich_hs == "degraded":
        health["status"] = "degraded"
        health["execution_status"] = "degraded"
        health["health_status"] = "degraded"
        if err_cat or consec > 0 or deep_failed:
            health["last_success"] = previous_row.get("last_success")
            health["last_successful_check"] = (
                previous_row.get("last_successful_check") or rich.get("last_successful_check") or ""
            )
            health["last_successfully_processed_version"] = (
                previous_row.get("last_successfully_processed_version")
                or rich.get("last_successfully_processed_version")
                or ""
            )
    elif rich_hs == "stale":
        health["status"] = "stale"
        health["execution_status"] = "stale"
        health["health_status"] = "stale"
    else:
        health["health_status"] = "healthy"
        if rich.get("last_successful_check"):
            health["last_successful_check"] = rich["last_successful_check"]


def _normalize_extended_scanner_output(
    scanner_name: str,
    raw_output: Any,
    completed_iso: str,
    *,
    allow_alerts: bool = False,
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    health_blob: Dict[str, Any] = {}
    if isinstance(raw_output, dict):
        if isinstance(raw_output.get("health"), dict):
            health_blob = dict(raw_output["health"])
        items = raw_output.get("cards") if isinstance(raw_output.get("cards"), list) else (
            raw_output.get("alerts") if isinstance(raw_output.get("alerts"), list) else []
        )
    elif isinstance(raw_output, list):
        items = raw_output
    else:
        items = []

    cards: List[Dict[str, Any]] = []
    for raw in items:
        if not isinstance(raw, dict):
            continue
        card = dict(raw)
        card.setdefault("scanner", scanner_name)
        card.setdefault("detected_at", card.get("observed_at") or card.get("published_at") or completed_iso)
        card.setdefault("provider_slug", "google")
        card.setdefault("provider_name", "Google")
        card.setdefault("title", card.get("subject") or f"{scanner_name} update")
        card.setdefault("models", [])
        if not card.get("id"):
            sig_src = "|".join([
                scanner_name,
                str(card.get("wheel_sha256") or card.get("sha256") or card.get("bundle_sha256") or ""),
                str(card.get("title") or ""),
                str(card.get("detected_at") or ""),
            ])
            card["id"] = f"{scanner_name}-{hashlib.sha1(sig_src.encode('utf-8')).hexdigest()[:12]}"
        suppress = (
            bool(card.get("backfill"))
            or bool(card.get("skip_discord"))
            or not allow_alerts
            or bool(card.get("is_metadata_only_change"))
            or bool(card.get("schema_only"))
            or (scanner_name == "deepseek-harness" and (not card.get("models") or card.get("model_leak_eligible") is False))
        )
        cls_name = str(card.get("classification") or "").strip()
        if cls_name and should_suppress_new_model_alert(cls_name):
            suppress = True
        cls_list = card.get("classifications")
        if isinstance(cls_list, list) and cls_list and all(
            isinstance(entry, dict) and should_suppress_new_model_alert(str(entry.get("classification") or ""))
            for entry in cls_list
        ):
            suppress = True
        if suppress:
            card["skip_discord"] = True
        if not allow_alerts:
            card["shadow_only"] = True
        cards.append(card)
    return cards, health_blob


_AG_PRODUCT_ALIASES: Dict[str, str] = {
    "cli": "cli",
    "antigravity-cli": "cli",
    "antigravity_cli": "cli",
    "antigravity-cli-insights": "cli",
    "ide": "ide",
    "antigravity-ide": "ide",
    "antigravity_ide": "ide",
    "antigravity-ide-insiders": "ide",
    "app": "desktop",
    "desktop": "desktop",
    "hub": "desktop",
    "antigravity": "desktop",
    "antigravity-2": "desktop",
    "antigravity-insiders": "desktop",
    "antigravity-hub": "desktop",
    "acp": "acp",
    "antigravity-acp": "acp",
    "sdk": "sdk",
    "antigravity-sdk": "sdk",
    "mobile": "mobile",
    "antigravity-mobile": "mobile",
}
_AG_VERSION_CORE_RE = re.compile(r"v?(\d+\.\d+(?:\.\d+)*(?:-[A-Za-z0-9._-]+)?)", re.I)


def _normalize_ag_product(raw: str) -> str:
    low = str(raw or "").strip().lower()
    if low in _AG_PRODUCT_ALIASES:
        return _AG_PRODUCT_ALIASES[low]
    if "cli" in low:
        return "cli"
    if "ide" in low:
        return "ide"
    if "acp" in low:
        return "acp"
    if "sdk" in low:
        return "sdk"
    if "mobile" in low:
        return "mobile"
    if "desktop" in low or "hub" in low or low == "app":
        return "desktop"
    return re.sub(r"[^a-z0-9]+", "-", low).strip("-")


def _extract_ag_version(raw: str) -> str:
    s = str(raw or "").strip()
    if not s:
        return ""
    if "->" in s:
        s = s.split("->")[-1].strip()
    elif "→" in s:
        s = s.split("→")[-1].strip()
    s = re.sub(r"\s*\([^)]*\)\s*$", "", s).strip()
    m = _AG_VERSION_CORE_RE.search(s)
    return m.group(1) if m else s.lstrip("vV")


def _harvest_known_ag_releases(
    cards: List[Dict[str, Any]],
    baselines: Optional[Dict[str, Any]] = None,
) -> Dict[Tuple[str, str], Tuple[str, str]]:
    """Harvest already-detected Antigravity (product, version) -> (surface, timestamp) from production cards & baselines."""
    known: Dict[Tuple[str, str], Tuple[str, str]] = {}

    def _add(prod_raw: str, ver_raw: str, surface: str, ts: str) -> None:
        prod = _normalize_ag_product(prod_raw)
        ver = _extract_ag_version(ver_raw)
        if not prod or not ver:
            return
        cur = known.get((prod, ver))
        if cur is None or (ts and (not cur[1] or ts < cur[1])):
            known[(prod, ver)] = (surface, ts)

    if isinstance(baselines, dict):
        cli_h = baselines.get("ag_cli_health")
        if isinstance(cli_h, dict):
            ts = str(cli_h.get("last_meaningful_change") or cli_h.get("last_successful_check") or "")
            for fld in ("current_observed_version", "last_successfully_processed_version"):
                _add("cli", str(cli_h.get(fld) or ""), "antigravity-cli", ts)
            gh_cache = cli_h.get("github_changelog_cache")
            if isinstance(gh_cache, dict):
                for ver_k in gh_cache:
                    _add("cli", str(ver_k), "antigravity-cli", ts)

        desk_roll = baselines.get("ag_desktop_rollout_state")
        if isinstance(desk_roll, dict):
            ts = str(desk_roll.get("last_checked_at") or "")
            _add("desktop", str(desk_roll.get("latest_version") or ""), "antigravity", ts)
            if isinstance(desk_roll.get("versions"), dict):
                for ver_k in desk_roll["versions"]:
                    _add("desktop", str(ver_k), "antigravity", ts)

        for key in ("ag_stable_seen_features", "ag_insiders_seen_features", "ag_desktop_health"):
            entry = baselines.get(key)
            if isinstance(entry, dict):
                ts = str(entry.get("last_meaningful_change") or entry.get("last_successful_check") or "")
                for fld in ("latest_version", "current_observed_version", "last_successfully_processed_version"):
                    _add("desktop", str(entry.get(fld) or ""), "antigravity", ts)

        for key in ("ag_ide_stable_seen_features", "ag_ide_insiders_seen_features", "ag_ide_health"):
            entry = baselines.get(key)
            if isinstance(entry, dict):
                ts = str(entry.get("last_meaningful_change") or entry.get("last_successful_check") or "")
                for fld in ("latest_version", "current_observed_version", "last_successfully_processed_version"):
                    _add("ide", str(entry.get(fld) or ""), "antigravity-ide", ts)

    primary_scanners = {
        "antigravity",
        "antigravity-cli",
        "antigravity-cli-insights",
        "antigravity-ide",
        "antigravity-acp",
    }
    for card in cards:
        sc = str(card.get("scanner") or "").strip().lower()
        tool = str(card.get("insights_tool_slug") or "").strip().lower()
        if sc not in primary_scanners and not tool.startswith("antigravity"):
            continue
        obs_at = str(card.get("detected_at") or card.get("observed_at") or card.get("published_at") or "")
        prod = _normalize_ag_product(tool or sc)
        surface = sc or tool or "antigravity"
        for fld in ("new_version", "version", "build_transition"):
            val = str(card.get(fld) or "").strip()
            if val:
                _add(prod, val, surface, obs_at)
        cid = str(card.get("id") or "")
        m_cid = re.search(r"(\d+\.\d+\.\d+(?:-[A-Za-z0-9._-]+)?)$", cid)
        if m_cid:
            _add(prod, m_cid.group(1), surface, obs_at)

    return known


def _extract_docs_release_pairs(card: Dict[str, Any]) -> List[Tuple[str, str]]:
    pairs: List[Tuple[str, str]] = []
    changed = card.get("changed_products")
    if isinstance(changed, dict):
        for prod, diff in sorted(changed.items()):
            ver = str(diff.get("new") or "") if isinstance(diff, dict) else str(diff or "")
            p_norm = _normalize_ag_product(str(prod))
            v_norm = _extract_ag_version(ver)
            if p_norm and v_norm:
                pairs.append((p_norm, v_norm))
    if not pairs:
        text = " ".join(str(card.get(k) or "") for k in ("subject", "summary", "title"))
        for m in re.finditer(r"antigravity\s+(cli|ide|desktop|hub|app|sdk|mobile|acp)\s*[: ]+\s*(?:[0-9.]+\s*->\s*)?v?(\d+\.\d+(?:\.\d+)*)", text, re.I):
            p_norm = _normalize_ag_product(m.group(1))
            v_norm = _extract_ag_version(m.group(2))
            if p_norm and v_norm and (p_norm, v_norm) not in pairs:
                pairs.append((p_norm, v_norm))
    return pairs


def _correlate_antigravity_cards(
    cards: List[Dict[str, Any]],
    correlator: DiscoveryCorrelator,
    *,
    baselines: Optional[Dict[str, Any]] = None,
) -> Tuple[List[Dict[str, Any]], bool]:
    """Deduplicate cross-surface Antigravity discoveries while preserving earliest first-seen."""
    ag_indices: List[int] = []
    for idx, card in enumerate(cards):
        tag = str(card.get("scanner") or card.get("source") or "").strip().lower()
        if tag.startswith("antigravity"):
            ag_indices.append(idx)
    if not ag_indices:
        return cards, False

    known_releases = _harvest_known_ag_releases(cards, baselines=baselines)

    def _sort_key(idx: int) -> Tuple[str, str, str]:
        c = cards[idx]
        obs = str(c.get("detected_at") or c.get("observed_at") or c.get("published_at") or "")
        tag = str(c.get("scanner") or c.get("source") or "")
        return (obs, tag, str(c.get("id") or ""))

    changed = False
    for idx in sorted(ag_indices, key=_sort_key):
        card = cards[idx]
        surface = str(card.get("scanner") or card.get("source") or "").strip().lower()
        obs_at = str(card.get("detected_at") or card.get("observed_at") or card.get("published_at") or "")
        version = str(card.get("new_version") or card.get("version") or card.get("build_transition") or "")
        cls_name = str(card.get("classification") or "new_model_checkpoint")

        if surface == "antigravity-docs" and (
            str(card.get("event_type") or "").lower() == "releases_updated"
            or "releases_updated" in str(card.get("id") or "").lower()
        ):
            rel_pairs = _extract_docs_release_pairs(card)
            if rel_pairs:
                all_rel_dup = True
                earliest_ts = obs_at
                earliest_surf = surface
                all_surfaces: List[str] = []
                for prod, ver in rel_pairs:
                    rel_key = f"ag-release:{prod}:{ver}"
                    prior = known_releases.get((prod, ver))
                    if prior and prior[0] != surface:
                        correlator.record(
                            rel_key,
                            surface=prior[0],
                            version=ver,
                            observed_at=prior[1] or obs_at,
                            classification="confirmed_public_release",
                            metadata={"source": "primary_production_scanner"},
                        )
                        changed = True
                    res = correlator.record(
                        rel_key,
                        surface=surface,
                        version=ver,
                        observed_at=obs_at,
                        classification="UPDATE",
                        metadata={"card_id": card.get("id", "")},
                    )
                    changed = True
                    fs_at = str(res.get("first_seen_at") or "")
                    fs_surf = str(res.get("first_seen_surface") or "")
                    if fs_at and (not earliest_ts or fs_at < earliest_ts):
                        earliest_ts = fs_at
                        earliest_surf = fs_surf
                    elif fs_surf and fs_surf != surface and earliest_surf == surface:
                        earliest_surf = fs_surf
                    for s in res.get("correlated_surfaces") or []:
                        if s not in all_surfaces:
                            all_surfaces.append(s)
                    is_cross_dup = bool(res.get("is_duplicate")) and bool(fs_surf) and fs_surf != surface
                    if not is_cross_dup:
                        all_rel_dup = False
                if all_surfaces:
                    card["correlated_surfaces"] = all_surfaces
                if earliest_ts:
                    card["first_seen_at"] = earliest_ts
                    card["first_seen_surface"] = earliest_surf
                if all_rel_dup:
                    card["skip_discord"] = True
                    card["shadow_only"] = True
                    card["duplicate_of_surface"] = earliest_surf
                continue

        keys: List[str] = []
        sha = str(card.get("sha256") or card.get("wheel_sha256") or card.get("bundle_sha256") or "").strip().lower()
        if sha:
            keys.append(f"artifact:{sha}")
        models = card.get("models") or []
        if not sha and models and not card.get("cli_insights") and not card.get("is_metadata_diff"):
            for m in models:
                if isinstance(m, dict) and m.get("id"):
                    keys.append(f"ag-model:{str(m['id']).strip().lower()}")
        if not keys:
            continue

        all_cross_dup = True
        earliest_ts = obs_at
        earliest_surf = surface
        all_surfaces = []
        for key in keys:
            res = correlator.record(
                key,
                surface=surface,
                version=version,
                observed_at=obs_at,
                classification=cls_name,
                metadata={"card_id": card.get("id", "")},
            )
            changed = True
            fs_at = str(res.get("first_seen_at") or "")
            fs_surf = str(res.get("first_seen_surface") or "")
            if fs_at and (not earliest_ts or fs_at < earliest_ts):
                earliest_ts = fs_at
                earliest_surf = fs_surf
            for s in res.get("correlated_surfaces") or []:
                if s not in all_surfaces:
                    all_surfaces.append(s)
            is_cross_dup = bool(res.get("is_duplicate")) and bool(fs_surf) and fs_surf != surface
            if not is_cross_dup:
                all_cross_dup = False

        if all_surfaces:
            card["correlated_surfaces"] = all_surfaces
        if earliest_ts:
            card["first_seen_at"] = earliest_ts
            card["first_seen_surface"] = earliest_surf
        if all_cross_dup:
            card["skip_discord"] = True
            card["duplicate_of_surface"] = earliest_surf
    return cards, changed


def _story_alert_marks(story: Dict[str, Any]) -> Set[str]:
    story_id = story["id"]
    marks = {story_id}
    marks.update(
        f"{story_id}#evidence:{card_id}"
        for card_id in story.get("card_ids", [])
        if not str(card_id).startswith("ag-rpc-")
    )
    marks.update(f"{story_id}#model:{model['id']}" for model in story.get("models", []) if model.get("id"))
    if story.get("kind") == "release":
        marks.add(story_id + "#release")
    return marks


def _carry_identity_marks(stories: List[Dict[str, Any]], previous: List[Dict[str, Any]], seen: Set[str]) -> None:
    """Transfer prior decisions, never fabricate a delivery or mark new evidence seen."""
    by_group = {s.get("group"): s for s in previous if s.get("group")}
    for story in stories:
        aliases = set(story.get("previous_groups", []))
        if story.get("previous_group"):
            aliases.add(story["previous_group"])
        if not aliases:
            continue
        old = [by_group[k] for k in aliases | {story["group"]} if k in by_group]
        ids = set(story.get("card_ids", []))
        prior = [s for s in old if s["id"] in seen and ids.intersection(s.get("card_ids", []))]
        if not prior:
            continue
        times = [s["discord_alerted_at"] for s in prior if s.get("discord_alerted_at")]
        if times:
            story.setdefault("discord_alerted_at", min(times))
        covered = {cid for s in prior for cid in s.get("card_ids", [])
                   if f"{s['id']}#evidence:{cid}" in seen}
        if not ids <= covered:
            continue
        if story.get("kind") == "release" and not any(s["id"] + "#release" in seen for s in prior):
            continue
        old_models = {m["id"] for s in prior for m in s.get("models", []) if m.get("id")}
        if all(m.get("id") in old_models for m in story.get("models", [])):
            seen.update(_story_alert_marks(story))


def _is_duplicate_insights_story(story: Dict[str, Any], previous_stories: List[Dict[str, Any]]) -> bool:
    """True when a CLI-insights story only re-reports model IDs already alerted
    for the same tool in a previous feed.

    CLI-insights scanners emit one story per version transition (every alpha
    bump), which otherwise alerts Discord every few hours with the same models.
    A transition carrying a genuinely new model ID still alerts.
    """
    if not (story.get("cli_insights") or story.get("is_cli_insights")):
        return False
    tool_key = str(story.get("insights_tool_slug") or story.get("insights_tool") or "").lower()
    if not tool_key:
        return False
    cur_ids = {str(m.get("id") or "") for m in (story.get("models") or []) if m.get("id")}
    if not cur_ids:
        return False
    prior_ids: Set[str] = set()
    prior_alerted = False
    for prev in previous_stories or []:
        if prev.get("id") == story.get("id"):
            continue
        if not (prev.get("cli_insights") or prev.get("is_cli_insights")):
            continue
        prev_tool = str(prev.get("insights_tool_slug") or prev.get("insights_tool") or "").lower()
        if prev_tool != tool_key:
            continue
        prior_ids.update(str(m.get("id") or "") for m in (prev.get("models") or []) if m.get("id"))
        if prev.get("discord_alerted_at"):
            prior_alerted = True
    return bool(prior_alerted and cur_ids <= prior_ids)


RETIRED_HEALTH_SUBSOURCES: FrozenSet[str] = frozenset({"github-pr-scrub", "github-code-leaks"})


def _prune_retired_source_health(source_health: Dict[str, Any]) -> None:
    """Drop permanently retired subsources so cached health snapshots cannot stay stale/degraded."""
    for key in list(source_health.keys()):
        if key in RETIRED_HEALTH_SUBSOURCES:
            source_health.pop(key, None)
            continue
        row = source_health.get(key)
        subs = row.get("subsources") if isinstance(row, dict) else None
        if isinstance(subs, dict):
            for sub_key in list(subs.keys()):
                if sub_key in RETIRED_HEALTH_SUBSOURCES:
                    subs.pop(sub_key, None)


def _is_retired_card(card: Dict[str, Any]) -> bool:
    """Snapshot-style or hardcoded cards produced by older tracker versions."""
    cid = card.get("id", "")
    scanner = card.get("scanner", "")
    return (
        cid in RETIRED_CARD_IDS
        # Subdomain (CT), AI Studio Angular UI routes, noisy OpenRouter removals, and third-party GitHub PR-scrub/code-search removed
        or scanner in (
            "cert-transparency",
            "cert-transparency-snapshot",
            "openrouter-removal",
            "github-pr-scrub",
            "github-code-leak",
        )
        or cid.startswith("openrouter-removed-")
        or cid.startswith("gh-scrub-")
        or cid.startswith("gh-code-leak-")
        or (
            (scanner == "provider-openapi" or cid.startswith("openapi-spec-"))
            and card.get("provider_evidence_kind") != "official_model_document_link"
        )
        or card.get("category") == "subdomain-ct"
        or cid.startswith("web-bundle-aistudio-routes-")
        or scanner == "models-dev-kimi"
        or cid.startswith(("models-dev-recent-", "vllm-arch-registry-"))
        or (scanner == "huggingface" and card.get("header", "").startswith("HUGGING FACE HUB"))
        or (scanner == "kimi-code" and card.get("title") == "Kimi K3.1 & Kimi Code Rules")
        or (scanner == "openrouter" and card.get("subtitle", "").startswith("Verified newly registered"))
        # Arena top-85-window diffs from before the full-table baseline: re-entries of long-released models
        or (cid.startswith("lmarena-lb-diff-") and (card.get("detected_at") or "") < "2026-10-27T12:00")
        # Antigravity /usage quota bucket mock fixture (gemini-google-teamfood-wtu) & Workspace entitlement tier (gemini-teams)
        or cid.endswith("-gemini-google-teamfood")
        or cid.endswith("-gemini-teams")
        or cid.endswith("-gemini-pluginits")
        # Go .rodata string-gluing artifact on existing ClaimBankedQuotaReset RPC ("Temporary..." adjacent literal)
        or cid == "ag-rpc-claimbankedquotaresettemporary"
        # Noisy internal OpenAI Codex alpha/feature-flag & Claude Code Binary Insights cards disabled
        or scanner in ("codex-features-insights", "claude-code-binary-insights")
        or cid.startswith(("cli-insights-codex-alpha-", "cli-insights-codex-features-", "cli-insights-claude-code-binary-"))
        or card.get("insights_tool_slug") in ("codex-alpha", "codex-features", "claude-code-binary")
        # Perplexity API Changelog disabled per user request
        or cid.startswith("cli-insights-perplexity-api-changelog-")
        or card.get("insights_tool_slug") == "perplexity-api-changelog"
        # Azure AI Foundry scanners & cards permanently retired (noisy legacy armSkuName codenames & routine TypeSpec churn)
        or cid.startswith(("cloud-catalog-azure-", "docs-diff-azure-foundry-", "cli-insights-gh-azure-foundry-"))
        or card.get("insights_tool_slug") == "gh-azure-foundry"
        # Promoted antigravity-releases client-build hash churn & s08 Vertex Locations heading rebrands (not model leaks)
        or scanner in ("obs-antigravity-releases", "obs-s08")
        or cid.startswith(("obs-antigravity-releases-", "obs-s08-"))
        # Go .rodata filename gluing, x86_64 NOP-byte (0x66='f'), & internal engine class/schema false positives
        or cid == "engine-pr-sgl-project_sglang-58942"
        or (
            (scanner == "github-watch" or cid.startswith("cli-insights-gh-"))
            and bool(card.get("identifiers_added"))
            and all(is_noisy_arch_stem(x) for x in (card.get("identifiers_added") or []))
        )
        or (
            (scanner == "vllm-registry" or cid.startswith("vllm-arch-"))
            and bool(card.get("models"))
            and all(
                re.search(r"(?:^|\s|_|-)(?:schema|config|registry|processor|tokenizer|handler|kernel|parser|renderer|mixin|adapter)$", str(m.get("id") or "").strip(), re.IGNORECASE)
                for m in (card.get("models") or [])
            )
        )
        or any(
            ".json" in str(model.get("id") or "").lower()
            or "credentials" in str(model.get("id") or "").lower()
            or str(model.get("id") or "").strip().lower() in {"gemini-4f", "gemini-dirlocations", "gemma4renoise"}
            for model in card.get("models") or []
            if isinstance(model, dict)
        )
        # Withhold the whole card: its title, evidence or rendered image can still repeat the claim.
        or any(
            str(model.get("id") or "").strip().lower().rsplit("/", 1)[-1] in _RETRACTED_MODEL_IDS
            for model in card.get("models") or []
            if isinstance(model, dict)
        )
        # Official Microsoft org mirror of 4-month-old Ruicheng/moge-3-* weights (Aug 18, 2026, byte-for-byte identical)
        or cid in ("hf-microsoft_moge-3-vitg", "hf-microsoft_moge-3-vitl")
        # SGLang dev/GPU Docker tags for already-released GLM-5.3 / GLM-5.3-Flash
        or (
            scanner == "docker-hub"
            and bool(card.get("models"))
            and all(
                str(m.get("id") or "").lower() in ("glm53-fp8kv-rubin-c569263", "dev-glm53-flash-agentx", "dev-cu13-glm53-flash-agentx")
                for m in card.get("models", [])
            )
        )
        # 2026-12-22 Devin Desktop 3.18.2 VS Code localization (nls.metadata.json) & UI/CSS noise flood
        or (
            scanner == "devin-desktop"
            and (
                (
                    bool(card.get("registry_evidence"))
                    and all(
                        bool(
                            re.search(
                                r"(?:^|/)(?:nls\.(?:metadata|messages)\.json|package\.nls(?:\.[^/]+)?\.json|[^/]+\.nls(?:\.[^/]+)?\.json|(?:i18n|l10n|locales)/|mermaid-markdown-features/)",
                                str(ev.get("file_path") or "").replace("\\", "/"),
                                re.IGNORECASE,
                            )
                        )
                        for ev in (card.get("registry_evidence") or [])
                        if isinstance(ev, dict)
                    )
                )
                or str(card.get("family") or card.get("title") or "").strip().lower()
                in {"ggufname", "edge-animation", "max-w", "dashboard", "speed", "sun", "voice"}
            )
        )
    )


def _load_json(path: pathlib.Path, default: Any) -> Any:
    try:
        if path.suffix == ".gz":
            with gzip.open(path, "rt", encoding="utf-8") as stream:
                return json.load(stream)
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return default


def _save_json(path: pathlib.Path, data: Any) -> None:
    replace_text(path, json.dumps(data, indent=2))


ROOT_DIR = pathlib.Path(__file__).resolve().parent.parent
DATA_DIR = ROOT_DIR / "data"
DOCS_DATA_DIR = ROOT_DIR / "docs" / "data"
FEED_FILE = DATA_DIR / "feed.json"
DOCS_FEED_FILE = DOCS_DATA_DIR / "feed.json"
SEEN_FILE = DATA_DIR / "seen_ids.json"
SCANNER_RUNS_FILE = ROOT_DIR / ".cache" / "scanner_runs.json"
# Baseline lists of model names that are already public (used as codename vocabulary, snapshotted BEFORE scanning
# so a codename that first shows up in this very scan is still flagged)
PUBLIC_NAME_BASELINES = (
    "litellm_keys", "models_dev", "arena_leaderboard_models", "arena_leaderboard_models_v2", "openrouter_models_v2",
    "vercel_gateway_models", "opencode_zen_models", "chutes_models",
)


def _public_names_snapshot() -> List[str]:
    base = _load_json(BASELINES_FILE, {})
    names: List[str] = []
    for key in PUBLIC_NAME_BASELINES:
        val = base.get(key)
        if isinstance(val, list):
            names.extend(str(v) for v in val)
    return names


class TrackerEngine:
    """Runs all model scanners, deduplicates cards, preserves first-seen timestamps, and triggers notifications."""

    def __init__(self, github_user: str = "statswire") -> None:
        self.github_user = github_user
        self.ag_scanner = AntigravityDesktopScanner()
        self.ag_ide_scanner = AntigravityIdeScanner()
        self.ag_cli_scanner = AntigravityCliScanner()
        self.ag_acp_scanner = AntigravityAcpScanner()
        self.ag_cross_platform_scanner = AntigravityCrossPlatformScanner()
        self.ag_apt_scanner = AntigravityAptScanner()
        self.ag_sdk_scanner = AntigravitySdkScanner(
            state_path=DATA_DIR / "antigravity_sdk_state.json",
            cache_dir=ROOT_DIR / ".cache" / "antigravity_sdk",
            skip_discord=True,
        )
        self.ag_extensions_scanner = AntigravityExtensionsScanner(
            state_path=DATA_DIR / "antigravity_extensions_state.json",
            cache_dir=ROOT_DIR / ".cache" / "antigravity_extensions",
        )
        self.ag_jetbrains_scanner = AntigravityJetBrainsScanner(
            state_path=DATA_DIR / "antigravity_jetbrains_state.json",
            cache_dir=ROOT_DIR / ".cache" / "antigravity_jetbrains",
        )
        self.ag_eclipse_scanner = AntigravityEclipseScanner(
            state_path=DATA_DIR / "antigravity_eclipse_state.json",
            cache_dir=ROOT_DIR / ".cache" / "antigravity_eclipse",
        )
        self.ag_web_scanner = AntigravityWebScanner(
            state_path=DATA_DIR / "antigravity_web_state.json",
            cache_dir=ROOT_DIR / ".cache" / "antigravity_web",
        )
        self.ag_marketplace_scanner = AntigravityMarketplaceScanner(
            state_path=DATA_DIR / "antigravity_marketplace_state.json",
        )
        self.ag_docs_scanner = AntigravityDocsScanner(
            state_path=DATA_DIR / "antigravity_docs_state.json",
            snapshot_dir=ROOT_DIR / ".cache" / "antigravity_docs_snapshots",
        )
        self.deepseek_harness_scanner = DeepSeekHarnessScanner(
            state_path=DATA_DIR / "deepseek_harness_state.json",
            cache_dir=ROOT_DIR / ".cache" / "deepseek_harness",
            skip_discord=True,
        )
        self.cli_insights_scanner = CliInsightsScanner()
        self.npm_scanner = NpmCliAndSdkScanner()
        self.kimi_router_scanner = KimiCodeAndRouterScanner()
        self.code_ref_scanner = CodeReferenceScanner()
        self.docs_scanner = DocsAndGlobalRegistryScanner()
        self.arena_scanner = LmArenaScanner()
        self.hf_scanner = HuggingFaceOpenSourceScanner()
        self.high_alpha_scanner = HighAlphaLeakChannelsScanner()
        self.openai_spec_scanner = OpenAiApiSpecScanner()
        self.api_schema_scanner = ApiSchemaCapabilityScanner()
        self.official_changelog_scanner = OfficialChangelogScanner()
        self.github_watch_scanner = GitHubWatchScanner()
        self.native_dist_scanner = NativeDistributionScanner(
            download_binaries=os.environ.get("GITHUB_ACTIONS", "").lower() == "true"
            or os.environ.get("MODELPULSE_NATIVE_BIN_DOWNLOAD", "") == "1"
        )
        self.intelligence_scanners = [ModelsDevApiScanner(), LiteLlmRegistryScanner(), ModelsDevGitScanner(), DevinCliScanner(), DevinDesktopScanner()]
        self._merge_lock = threading.RLock()
        self._feed_cache_meta: Optional[Tuple[pathlib.Path, int, int]] = None
        self._feed_cache_data: Optional[Dict[str, Any]] = None

    def _load_feed_cached(self) -> Dict[str, Any]:
        """Read and parse FEED_FILE at most once per mtime/size change across warm scans."""
        target = FEED_FILE
        if not target.exists():
            return {}
        try:
            st = target.stat()
            sig = (target, st.st_mtime_ns, st.st_size)
            if self._feed_cache_meta == sig and isinstance(self._feed_cache_data, dict):
                return self._feed_cache_data
            parsed = json.loads(target.read_text(encoding="utf-8"))
            if isinstance(parsed, dict):
                self._feed_cache_meta = sig
                self._feed_cache_data = parsed
                return parsed
        except Exception:
            pass
        return {}

    def notify_intelligence(self, cards: List[Dict[str, Any]], enabled: bool = True, catalog: Any = None) -> None:
        if not enabled:
            return
        seen = self.load_seen_ids()
        pending = []
        for card in cards:
            marker = f"intel-alert-{card['id']}"
            evidence_path = ROOT_DIR / card.get("evidence_path", "")
            if (
                marker in seen
                or _is_retired_card(card)
                or card.get("skip_discord")
                or card.get("backfill")
                or card.get("candidate_only")
                or card.get("timestamp_invalid")
                or card.get("registry_update")
                or card.get("event_label") == "Registry update"
                or not card.get("evidence_retained")
            ):
                continue
            models = card.get("models") or []
            if models:
                det = novelty._parse_dt(card.get("detected_at") or card.get("first_seen") or "")
                cutoff = (det - novelty.RELEASE_GRACE).strftime("%Y-%m-%d")
                if all(
                    is_legacy_model_id(novelty._model_label(m))
                    or novelty.is_old_model(novelty._model_label(m), det, catalog)
                    or (
                        re.match(r"^\d{4}-\d{2}-\d{2}$", str(m.get("released_on") or "")[:10])
                        and str(m.get("released_on"))[:10] < cutoff
                    )
                    or m.get("registry_update")
                    for m in models
                ):
                    continue
            if not evidence_path.is_file():
                continue
            evidence = _load_json(evidence_path, {})
            if evidence.get("artifact_sha256") != card.get("artifact_sha256"):
                continue
            if card.get("first_seen", "") < (datetime.now(timezone.utc) - NOTIFY_MAX_AGE).isoformat():
                continue
            pending.append(card)
        # Per-family alert budget: at most 3 intelligence alerts per canonical
        # family per batch. Deferred cards stay unseen and retry next scan
        # (scanners re-emit state events), so a burst of sightings for one
        # model cannot flood Discord in a single cycle.
        family_counts: Dict[str, int] = {}
        delivered = 0
        for card in pending:
            if delivered >= 20:
                break
            fam_key = str(card.get("family") or card.get("title") or card.get("id") or "").lower()
            if fam_key and family_counts.get(fam_key, 0) >= 3:
                continue
            family_counts[fam_key] = family_counts.get(fam_key, 0) + 1
            delivered += 1
            marks = {f"intel-alert-{card['id']}"}
            if self._deliver_item(card, marks, build_intelligence_embed):
                seen.update(marks)
                self.save_seen_ids(seen)

    def _deliver_item(self, item, marks, builder) -> bool:
        mid = send_discord_webhook([item], github_user=self.github_user, embed_builder=builder).get(item["id"])
        if not mid:
            return False
        delivered_at = datetime.now(timezone.utc).isoformat()
        record_delivery(DATA_DIR / "discord_receipts.json", mid, item, marks, delivered_at)
        item["discord_alerted_at"] = delivered_at
        return True

    def load_seen_ids(self) -> Set[str]:
        # A previous scan may have stopped after saving its receipt but before
        # publishing the feed and updating the legacy seen set.
        seen = {mark for r in read_receipts(DATA_DIR / "discord_receipts.json", {}).values() for mark in r["marks"]}
        if SEEN_FILE.exists():
            existing = json.loads(SEEN_FILE.read_bytes())
            if not isinstance(existing, list):
                raise ValueError("Invalid seen-ID history; refusing to reset")
            seen.update(existing)
        return seen

    def _load_promoted_observation_cards(self) -> List[Dict[str, Any]]:
        """Read non-seed delta events from promoted alert_enabled observation adapters only."""
        obs_path = DOCS_DATA_DIR / "observations.json"
        if not obs_path.is_file():
            return []
        try:
            payload = json.loads(obs_path.read_text(encoding="utf-8"))
        except Exception:
            return []
        events = payload.get("promotable_events") or []
        if not isinstance(events, list) or not events:
            return []
        source_hints = {
            "anthropic-models": ("anthropic", "Anthropic", "#f97316", "ANTHROPIC SDK"),
            "anthropic-js-models": ("anthropic", "Anthropic", "#f97316", "ANTHROPIC TS SDK"),
            "openai-chat": ("openai", "OpenAI", "#10b981", "OPENAI PYTHON SDK"),
            "openai-responses": ("openai", "OpenAI", "#10b981", "OPENAI RESPONSES SDK"),
            "openai-go-chat": ("openai", "OpenAI", "#10b981", "OPENAI GO SDK"),
            "openai-js-chat": ("openai", "OpenAI", "#10b981", "OPENAI NODE SDK"),
            "openai-reasoning": ("openai", "OpenAI", "#10b981", "OPENAI REASONING"),
            "google-genai-js": ("google", "Google", "#38bdf8", "GOOGLE GENAI SDK"),
            "edge-gallery": ("google", "Google", "#38bdf8", "GOOGLE AI EDGE"),
            "genkit": ("google", "Google", "#38bdf8", "FIREBASE GENKIT"),
            "antigravity-releases": ("google", "Google", "#38bdf8", "ANTIGRAVITY RELEASES"),
            "antigravity-models": ("google", "Google", "#38bdf8", "ANTIGRAVITY MODELS"),
            "xai-models": ("xai", "xAI", "#e2e8f0", "XAI MODELS DOCS"),
            "xai-releases": ("xai", "xAI", "#e2e8f0", "XAI RELEASE NOTES"),
            "xai-ts-models": ("xai", "xAI", "#e2e8f0", "XAI TS SDK"),
            "mistral-models": ("mistral", "Mistral", "#fa520f", "MISTRAL MODELS DOCS"),
            "mistral-releases": ("mistral", "Mistral", "#fa520f", "MISTRAL RELEASE NOTES"),
            "meta-models": ("meta", "Meta", "#3b82f6", "META AI DOCS"),
            "s05": ("azure", "Azure", "#38bdf8", "AZURE RETIREMENT SCHEDULE"),
            "s08": ("google", "Google", "#38bdf8", "GCP VERTEX LOCATIONS"),
            "s09": ("google", "Google", "#38bdf8", "AI STUDIO DEPRECATIONS"),
            "s11": ("google", "Google", "#38bdf8", "AI STUDIO PRICING"),
            "p16": ("opensource", "Inception Labs", "#34d399", "INCEPTION MODELS"),
            "p17": ("opensource", "Liquid AI", "#34d399", "LIQUID AI MODELS"),
            "p18": ("opensource", "Arcee AI", "#34d399", "ARCEE PRICING"),
        }
        cards: List[Dict[str, Any]] = []
        seen_obs_ids: Set[str] = set()
        for ev in events:
            if not isinstance(ev, dict):
                continue
            if ev.get("event") not in {"first_observed", "changed"}:
                continue
            src = str(ev.get("source") or "").strip()
            ident = str(ev.get("identifier") or "").strip()
            observed = str(ev.get("observed") or "").strip()
            if not src or not ident or not observed:
                continue
            # Never promote client-build hash deltas or s08 Vertex Locations display-name rebrands as model leak cards
            if src in ("antigravity-releases", "s08") or str(ev.get("kind") or "").strip().lower() == "client_build":
                continue
            sig = hashlib.sha256(f"{src}|{ident}|{ev.get('scope')}|{ev.get('kind')}|{observed}".encode()).hexdigest()[:8]
            cid = re.sub(r"[^a-zA-Z0-9._-]", "-", f"obs-{src}-{ident}-{sig}")
            if cid in seen_obs_ids:
                continue
            seen_obs_ids.add(cid)
            p_slug, p_name, accent, hdr_src = source_hints.get(src, ("unknown", "Unknown", "#38bdf8", src.upper()))
            inferred = infer_provider(ident)
            if inferred.get("slug") and inferred["slug"] not in {"unknown", "other", "openrouter"} and src not in {"s05"}:
                p_slug = inferred["slug"]
                p_name = inferred["name"]
                accent = inferred["color"]
            cat = str(ev.get("event_category") or "new_model")
            meta = ev.get("metadata") or {}
            if not isinstance(meta, dict):
                meta = {}
            ch_fields = ev.get("changed_fields") or []
            src_url = str(ev.get("source_url") or "")
            card_obj: Dict[str, Any] = {
                "id": cid,
                "category": "cli-sdk-diff",
                "scanner": f"obs-{src}",
                "header": f"{hdr_src} · {p_name.upper()}",
                "title": f"{ident} ({ev.get('event').replace('_', ' ')})" if cat == "new_model" else f"{cat.replace('_', ' ').title()}: {ident}",
                "subtitle": f"Promoted observation delta ({src}, {', '.join(ch_fields[:4]) or ev.get('kind')})",
                "build_label": "Observation",
                "build_transition": str(ev.get("event") or "first_observed"),
                "models": [{"id": ident, "name": humanize_model_id(ident)}],
                "evidence": f"{src} ({ev.get('kind')})",
                "source_text": f"promoted observation adapter {src}",
                "provider_name": p_name,
                "provider_slug": p_slug,
                "accent_color": accent,
                "links": [{"label": src, "url": src_url}] if src_url else [],
                "detected_at": observed,
            }
            if meta.get("context_window"):
                card_obj["evidence_diff"] = f"Context: {meta['context_window']}"
            if ev.get("event") == "changed" and ch_fields:
                card_obj["metadata_changes"] = [
                    {
                        "field": fld,
                        "before": (ev.get("previous_metadata") or {}).get(fld),
                        "after": meta.get(fld),
                    }
                    for fld in ch_fields[:6]
                ]
            if ev.get("kind") == "reasoning_capability" and ident.upper() == "MAX":
                card_obj["models"] = [{"id": "thinking-level-max", "name": "ThinkingLevel: MAX"}]
            cards.append(card_obj)
        return cards

    def notify_verified_follow_ups(self, notify_discord: bool, seen_ids: Set[str], now: datetime) -> None:
        """Deliver corroborated verified follow-ups without generating historical floods."""
        fu_path = DOCS_DATA_DIR / "editorial" / "follow-ups.json"
        if not fu_path.is_file():
            return
        try:
            payload = json.loads(fu_path.read_text(encoding="utf-8"))
        except Exception:
            return
        items = payload.get("follow_ups") or []
        if not isinstance(items, list):
            return
        cutoff = (now - NOTIFY_MAX_AGE).isoformat()
        first_activation = FOLLOWUP_ALERT_VERSION not in seen_ids
        if first_activation:
            # Migration guard: mark existing backlog as already seen so first deployment triggers zero flood
            seen_ids.add(FOLLOWUP_ALERT_VERSION)
            for fu in items:
                if not isinstance(fu, dict) or not fu.get("identifier"):
                    continue
                sig = hashlib.sha256(json.dumps(fu, sort_keys=True, default=str).encode()).hexdigest()[:8]
                seen_ids.add(f"followup:{fu['identifier']}:{fu.get('follow_up_type', 'update')}:{sig}")
            return
        if not notify_discord:
            return
        def _norm_fu_val(v: Any) -> str:
            s = re.sub(r"\s+", " ", str(v or "").strip().lower())
            s = re.sub(r"(\d),(\d{3})\b", r"\1\2", s)
            s = re.sub(r"\$(\d+)\.0+\b", r"$\1", s)
            return s

        delivered = 0
        for fu in items:
            if delivered >= 10:
                break
            if not isinstance(fu, dict) or not fu.get("identifier"):
                continue
            # Suppress noisy third-party OpenRouter reseller price/context jitter (openrouter-diff cards are skip_discord=True)
            fu_sources = {str(s).strip().lower() for s in (fu.get("sources") or []) if str(s).strip()}
            fu_type = str(fu.get("follow_up_type") or "").strip().lower()
            if fu_sources and fu_sources <= {"openrouter-diff", "openrouter"}:
                continue
            _third_party_aggregators = {
                "openrouter-diff",
                "openrouter",
                "gateway-radar",
                "models-dev-api",
                "models-dev-git",
                "litellm",
            }
            _first_party_pricing = {"cloud-billing", "official-pricing"}
            if fu_type in {"pricing_change", "context_window_change", "capability_change"}:
                if "openrouter-diff" in fu_sources and not (fu_sources & _first_party_pricing):
                    continue
                if fu_sources and fu_sources <= _third_party_aggregators:
                    continue
            if _norm_fu_val(fu.get("before_value")) == _norm_fu_val(fu.get("after_value")):
                continue
            obs = str(fu.get("observed_at") or "")
            if not obs or obs < cutoff:
                continue
            sig = hashlib.sha256(json.dumps(fu, sort_keys=True, default=str).encode()).hexdigest()[:8]
            mark = f"followup:{fu['identifier']}:{fu.get('follow_up_type', 'update')}:{sig}"
            if mark in seen_ids:
                continue
            deliverable = {**fu, "id": mark, "detected_at": obs}
            if self._deliver_item(deliverable, {mark}, build_verified_follow_up_embed):
                seen_ids.add(mark)
                delivered += 1

    def save_seen_ids(self, seen: Set[str]) -> None:
        DATA_DIR.mkdir(parents=True, exist_ok=True)
        with exclusive(SEEN_FILE):
            replace_text(SEEN_FILE, json.dumps(sorted(seen | self.load_seen_ids()), indent=2))

    @staticmethod
    def _extended_scanners_enabled() -> bool:
        raw = os.environ.get("MODELPULSE_EXTENDED_SCANNERS", "").strip().lower()
        if raw in {"1", "true", "yes", "on"}:
            return True
        if raw in {"0", "false", "no", "off"}:
            return False
        return "unittest" not in sys.modules and not os.environ.get("PYTEST_CURRENT_TEST")

    @staticmethod
    def _extended_alerts_enabled() -> bool:
        return os.environ.get("MODELPULSE_EXTENDED_ALERTS", "").strip().lower() in {"1", "true", "yes", "on"}

    def _extract_scanner_health(
        self,
        s_name: str,
        raw_health: Dict[str, Any],
        done_iso: str,
        min_interval: int,
    ) -> Tuple[Dict[str, Any], Dict[str, Dict[str, Any]]]:
        if s_name in {"antigravity", "antigravity-cli", "antigravity-acp", "antigravity-ide", "antigravity-cross-platform", "antigravity-apt-legacy"}:
            scanner_map = {
                "antigravity": self.ag_scanner,
                "antigravity-cli": self.ag_cli_scanner,
                "antigravity-acp": self.ag_acp_scanner,
                "antigravity-ide": self.ag_ide_scanner,
                "antigravity-cross-platform": self.ag_cross_platform_scanner,
                "antigravity-apt-legacy": self.ag_apt_scanner,
            }
            sc = scanner_map[s_name]
            rec = _health_to_dict(getattr(sc, "last_health", None)) or _health_to_dict(
                (getattr(sc, "source_health", None) or {}).get(s_name)
            )
            return rec, {}
        if s_name == "native-distributions":
            children = _normalize_child_health_map(
                getattr(self.native_dist_scanner, "last_health_records", None) or {},
                default_interval=min_interval,
            )
            if not children:
                return {}, {}
            return _aggregate_child_health(children, done_iso), children
        if s_name == "antigravity-sdk":
            blob = raw_health or dict(getattr(self.ag_sdk_scanner, "last_health_records", None) or {})
            agg = _health_to_dict(blob.get("antigravity_sdk"))
            children = _normalize_child_health_map(
                {k: v for k, v in blob.items() if k != "antigravity_sdk"},
                default_interval=min_interval,
            )
            if not agg and children:
                agg = _aggregate_child_health(children, done_iso)
            elif agg and children:
                agg["subsources"] = children
            return agg, children
        if s_name == "deepseek-harness":
            blob = raw_health or dict(getattr(self.deepseek_harness_scanner, "last_health_records", None) or {})
            agg = _health_to_dict(blob.get("deepseek-harness"))
            children = _normalize_child_health_map(
                {k: v for k, v in blob.items() if k != "deepseek-harness"},
                default_interval=min_interval,
            )
            if not agg and children:
                agg = _aggregate_child_health(children, done_iso)
            elif agg and children:
                agg["subsources"] = children
            return agg, children
        if s_name in {"antigravity-extensions", "antigravity-jetbrains", "antigravity-eclipse", "antigravity-web"}:
            sc_map = {
                "antigravity-extensions": self.ag_extensions_scanner,
                "antigravity-jetbrains": self.ag_jetbrains_scanner,
                "antigravity-eclipse": self.ag_eclipse_scanner,
                "antigravity-web": self.ag_web_scanner,
            }
            last_h = dict(getattr(sc_map[s_name], "last_health", None) or {})
            if not last_h:
                return {}, {}
            if len(last_h) == 1 and s_name in {"antigravity-eclipse", "antigravity-web"}:
                only = _health_to_dict(next(iter(last_h.values())))
                return only, {}
            children = _normalize_child_health_map(last_h, default_interval=min_interval)
            return _aggregate_child_health(children, done_iso), children
        if s_name in {"antigravity-marketplace", "antigravity-docs"}:
            agg = _health_to_dict(raw_health)
            if not agg:
                return {}, {}
            raw_subs = agg.get("subsources")
            children = (
                _normalize_child_health_map(raw_subs, default_interval=min_interval)
                if isinstance(raw_subs, dict)
                else {}
            )
            if children:
                agg["subsources"] = children
            return agg, children
        return {}, {}

    def run_all_scans(self, notify_discord: bool = True, fast_only: bool = False) -> Dict[str, Any]:
        lock_scope = "scan_fast" if fast_only else "scan_full"
        with _reentrant_scan_overlap_lock(SCANNER_RUNS_FILE, scope=lock_scope):
            return self._run_all_scans_locked(notify_discord=notify_discord, fast_only=fast_only)

    def _run_all_scans_locked(self, notify_discord: bool = True, fast_only: bool = False) -> Dict[str, Any]:
        previous_feed_data = self._load_feed_cached()
        raw_prev_cards = previous_feed_data.get("cards", [])
        prev_timestamps = {c["id"]: c["detected_at"] for c in raw_prev_cards if c.get("id") and c.get("detected_at")}
        prev_cards = [
            c for c in raw_prev_cards
            if not _is_retired_card(c) and not (c.get("intelligence") and c.get("backfill"))
        ]
        previous_cards_by_id = {card["id"]: card for card in prev_cards}
        prev_codenames = {c["id"]: c["codenames"] for c in prev_cards if c.get("codenames")}
        scanner_runs = _load_json(SCANNER_RUNS_FILE, {})
        health_path = DATA_DIR / "intelligence/source_health.json"
        source_health = _load_json(health_path, {})
        _prune_retired_source_health(source_health)
        public_names = _public_names_snapshot()
        now = datetime.now(timezone.utc)
        catalog = None
        early_intelligence_ids: Set[str] = set()
        early_delivery_times: Dict[str, str] = {}

        # (name, callable, min seconds between runs, scanner tags it owns)
        if fast_only:
            scanner_specs = [
                ("high-alpha-fast", self.high_alpha_scanner.scan_fast, 0, set()),
                ("openrouter-fast", self.kimi_router_scanner.scan_openrouter_only, 0, {"openrouter"}),
            ]
        else:
            scanner_specs = [
                ("npm", self.npm_scanner.scan, 0, {"npm", "claude-code-binary-insights", "grok-cli-binary-insights"}),
                ("antigravity-acp", self.ag_acp_scanner.scan, 0, {"antigravity-acp"}),
                ("docs-registries", self.docs_scanner.scan, 0, {"docs-radar", "models-dev", "litellm"}),
                ("high-alpha", self.high_alpha_scanner.scan, 0, set()),
            ] + [
                (scanner.source, scanner.scan, scanner.poll_interval, {scanner.source}) for scanner in self.intelligence_scanners
            ] + [
                ("antigravity", lambda: self.ag_scanner.scan(max_stable=8), 0, {"antigravity"}),
                ("antigravity-ide", lambda: self.ag_ide_scanner.scan(max_stable=2), 900, {"antigravity-ide"}),
                ("antigravity-cli", lambda: self.ag_cli_scanner.scan(max_builds=3), 300, {"antigravity-cli", "antigravity-cli-insights"}),
                ("cli-insights", self.cli_insights_scanner.scan, 600, {"claude-code-insights", "codex-insights", "codex-alpha-insights", "codex-features-insights", "cursor-insights", "gemini-cli-insights"}),
                ("kimi-vllm-openrouter", self.kimi_router_scanner.scan, 0, {"kimi-code", "vllm-registry", "openrouter"}),
                ("code-references", self.code_ref_scanner.scan, 900, {"code-references"}),
                ("arena", self.arena_scanner.scan, 180, {"lmarena"}),
                ("huggingface", self.hf_scanner.scan, 0, {"huggingface"}),
                ("openai-spec", self.openai_spec_scanner.scan, 0, {"openai-spec"}),
                ("api-schema-diff", self.api_schema_scanner.scan, 900, {"api-schema-diff"}),
                ("official-changelogs", self.official_changelog_scanner.scan, 300, {"official-changelogs"}),
                ("github-watch", self.github_watch_scanner.scan, 900, {"github-watch"}),
                ("native-distributions", self.native_dist_scanner.scan, 180, {"claude-code-native"}),
            ]
            if self._extended_scanners_enabled():
                scanner_specs.extend([
                    ("antigravity-cross-platform", lambda: self.ag_cross_platform_scanner.scan(skip_discord=not self._extended_alerts_enabled()), 1800, {"antigravity-cross-platform"}),
                    ("antigravity-apt-legacy", lambda: self.ag_apt_scanner.scan(skip_discord=not self._extended_alerts_enabled()), 604800, {"antigravity-apt-legacy"}),
                    ("antigravity-sdk", lambda: self.ag_sdk_scanner.scan(skip_discord=not self._extended_alerts_enabled()), 3600, {"antigravity-sdk"}),
                    ("antigravity-extensions", lambda: self.ag_extensions_scanner.scan(respect_interval=True), 21600, {"antigravity-extensions"}),
                    ("antigravity-jetbrains", lambda: self.ag_jetbrains_scanner.scan(respect_interval=True), 21600, {"antigravity-jetbrains"}),
                    ("antigravity-eclipse", lambda: self.ag_eclipse_scanner.scan(respect_interval=True), 86400, {"antigravity-eclipse"}),
                    ("antigravity-web", lambda: self.ag_web_scanner.scan(respect_interval=True), 86400, {"antigravity-web"}),
                    ("antigravity-marketplace", self.ag_marketplace_scanner.scan, 21600, {"antigravity-marketplace"}),
                    ("antigravity-docs", self.ag_docs_scanner.scan, 21600, {"antigravity-docs"}),
                    ("deepseek-harness", lambda: self.deepseek_harness_scanner.scan(skip_discord=not self._extended_alerts_enabled()), 900, {"deepseek-harness"}),
                ])

        fresh_cards: List[Dict[str, Any]] = []
        ran_ok_tags: Set[str] = set()
        intelligence_status: Dict[str, Any] = {name: dict(status) for name, status in source_health.items() if any(scanner.source == name for scanner in self.intelligence_scanners)}
        intelligence_by_source = {scanner.source: scanner for scanner in self.intelligence_scanners}

        runnable_specs: List[Tuple[str, Callable[[], List[Dict[str, Any]]], int, Set[str]]] = []
        for name, fn, min_interval, tags in scanner_specs:
            health = source_health.setdefault(name, {})
            health["poll_interval_seconds"] = min_interval or (25 if fast_only else 120)
            last_success = timestamp(health.get("last_success"))
            health["stale"] = not last_success or (now - last_success).total_seconds() > max(600, (min_interval or 120) * 3)
            last = scanner_runs.get(name, "")
            if min_interval and last and (now - datetime.fromisoformat(last)).total_seconds() < min_interval:
                print(f"[ModelPulse] {name}: throttled (last run {last})")
                if name in intelligence_by_source:
                    intelligence_status[name] = dict(health)
                continue
            runnable_specs.append((name, fn, min_interval, tags))

        def _exec_scanner(spec: Tuple[str, Callable[[], List[Dict[str, Any]]], int, Set[str]]):
            s_name, s_fn, s_min, s_tags = spec
            attempt_iso = datetime.now(timezone.utc).isoformat()
            t0 = time.monotonic()
            try:
                raw_out = s_fn()
                done_iso = datetime.now(timezone.utc).isoformat()
                dur = time.monotonic() - t0
                raw_ext_health: Dict[str, Any] = {}
                if s_name in EXTENDED_SCANNER_NAMES:
                    out_cards, raw_ext_health = _normalize_extended_scanner_output(
                        s_name,
                        raw_out,
                        done_iso,
                        allow_alerts=self._extended_alerts_enabled(),
                    )
                else:
                    out_cards = raw_out
                if notify_discord and s_name in {"devin-cli", "devin-desktop"} and out_cards:
                    non_bf = [
                        dict(c, models=[dict(m) for m in c.get("models", [])])
                        for c in out_cards
                        if not c.get("backfill") and not c.get("skip_discord") and not _is_retired_card(c)
                    ]
                    if non_bf:
                        for c in non_bf:
                            prev_c = previous_cards_by_id.get(c["id"])
                            if prev_c is None:
                                c.setdefault("tracker_observed_at", done_iso)
                            else:
                                for fld in ("tracker_observed_at", "discord_alerted_at", "artifact_modified_at"):
                                    if prev_c.get(fld):
                                        c.setdefault(fld, prev_c[fld])
                        non_bf = classify_known(non_bf, public_names)
                        with _ENGINE_WRITE_LOCK, exclusive(FEED_FILE):
                            nonlocal catalog
                            if catalog is None:
                                catalog = novelty.get_catalog(public_names)
                            early_c = novelty.apply(non_bf, catalog)
                            self.notify_intelligence(early_c, catalog=catalog)
                            early_intelligence_ids.update(c["id"] for c in early_c)
                            early_delivery_times.update({c["id"]: c["discord_alerted_at"] for c in early_c if c.get("discord_alerted_at")})
                children = {}
                if s_name in ("high-alpha", "high-alpha-fast"):
                    with self.high_alpha_scanner._health_lock:
                        children = {k: dict(v, last_attempt=v.get("last_attempt") or attempt_iso)
                                    for k, v in self.high_alpha_scanner.source_health.items()
                                    if not v.get("scheduled_at") or v["scheduled_at"] >= attempt_iso}
                elif s_name in ("openrouter-fast", "kimi-vllm-openrouter"):
                    for k, v in getattr(self.kimi_router_scanner, "source_health", {}).items():
                        children[k] = dict(v, last_attempt=attempt_iso, checked_at=done_iso)
                        if v["status"] == "ok":
                            children[k]["last_success"] = done_iso
                rich_health, rich_children = self._extract_scanner_health(s_name, raw_ext_health, done_iso, s_min)
                if rich_children:
                    children.update(rich_children)
                return s_name, s_tags, attempt_iso, done_iso, dur, out_cards, None, children, rich_health
            except Exception as exc:
                return s_name, s_tags, attempt_iso, datetime.now(timezone.utc).isoformat(), time.monotonic() - t0, [], exc, {}, {}

        # Keep devin-cli strictly sequenced ahead of devin-desktop so fast devin-cli alerts fire
        # before heavy 768MB desktop archive inspection begins, while all other scanners run in parallel.
        devin_specs = [sp for sp in runnable_specs if sp[0] in {"devin-cli", "devin-desktop"}]
        parallel_specs = [sp for sp in runnable_specs if sp[0] not in {"devin-cli", "devin-desktop"}]

        def _run_devin_chain() -> list:
            return [_exec_scanner(sp) for sp in devin_specs]

        results_by_name = {}
        if parallel_specs or devin_specs:
            total_units = len(parallel_specs) + (1 if devin_specs else 0)
            pool_sz = min(2 if fast_only else 8, max(1, total_units))
            if pool_sz <= 1:
                for sp in runnable_specs:
                    r = _exec_scanner(sp)
                    results_by_name[r[0]] = r
            else:
                with ThreadPoolExecutor(max_workers=pool_sz) as scan_pool:
                    futs = [scan_pool.submit(_exec_scanner, sp) for sp in parallel_specs]
                    devin_fut = scan_pool.submit(_run_devin_chain) if devin_specs else None
                    for fut in futs:
                        r = fut.result()
                        results_by_name[r[0]] = r
                    if devin_fut is not None:
                        for r in devin_fut.result():
                            results_by_name[r[0]] = r
        exec_results = [results_by_name[sp[0]] for sp in runnable_specs if sp[0] in results_by_name]

        with _ENGINE_WRITE_LOCK, exclusive(FEED_FILE):
            # Refresh latest on-disk state in case a concurrent fast-lane tick committed while scanners were in flight
            latest_feed = self._load_feed_cached()
            if latest_feed:
                previous_feed_data = latest_feed
                raw_prev_cards = previous_feed_data.get("cards", [])
                prev_timestamps = {c["id"]: c["detected_at"] for c in raw_prev_cards if c.get("id") and c.get("detected_at")}
                prev_cards = [
                    c for c in raw_prev_cards
                    if not _is_retired_card(c) and not (c.get("intelligence") and c.get("backfill"))
                ]
                previous_cards_by_id = {card["id"]: card for card in prev_cards}
                prev_codenames = {c["id"]: c["codenames"] for c in prev_cards if c.get("codenames")}
            disk_runs = _load_json(SCANNER_RUNS_FILE, {})
            if isinstance(disk_runs, dict):
                scanner_runs.update(disk_runs)
            disk_health = json.loads(health_path.read_bytes()) if health_path.exists() else {}
            source_health = merge_health(source_health, disk_health)
            attempts: Dict[str, Any] = {}

            for name, tags, attempt_iso, completed, dur_s, cards, exc, children, rich_health in exec_results:
                prev_row = dict(source_health.get(name, {}))
                health = attempts[name] = dict(prev_row)
                health.pop("subsources", None)
                health.pop("execution_status", None)
                health["last_attempt"] = attempt_iso
                if exc is not None:
                    print(f"[ModelPulse] {name}: FAILED after {dur_s:.1f}s: {type(exc).__name__}: {str(exc)[:140]}")
                    health.update(
                        status="failed",
                        error_type=type(exc).__name__,
                        error_detail=str(exc)[:140],
                        consecutive_failures=health.get("consecutive_failures", 0) + 1,
                        duration_seconds=round(dur_s, 3),
                        last_attempted_check=attempt_iso,
                        error_category=type(exc).__name__,
                        health_status="unavailable",
                    )
                    health["execution_status"] = "failed"
                    if name in intelligence_by_source:
                        intelligence_status[name] = dict(health)
                    continue
                for card in cards:
                    previous = previous_cards_by_id.get(card["id"])
                    if previous is None:
                        card.setdefault("tracker_observed_at", completed)
                    else:
                        for field in ("tracker_observed_at", "discord_alerted_at", "artifact_modified_at"):
                            if previous.get(field):
                                card.setdefault(field, previous[field])
                health.update(status="ok", last_success=completed, error_type=None, error_detail=None, consecutive_failures=0, stale=False, duration_seconds=round(dur_s, 3))
                if rich_health:
                    _apply_rich_health_record(health, rich_health, previous_row=prev_row)
                if children:
                    health["subsources"] = children
                    peer = {"high-alpha-fast": "high-alpha", "openrouter-fast": "kimi-vllm-openrouter"}.get(name)
                    if peer and peer in source_health:
                        attempts[peer] = {"subsources": children}
                print(f"[ModelPulse] {name}: {len(cards)} card(s) in {dur_s:.1f}s")
                if name in intelligence_by_source:
                    cards = [card for card in cards if not card.get("backfill")]
                    cards = classify_known(cards, public_names)
                    health.update(intelligence_by_source[name].status)
                    if health["status"] != "ok":
                        health["last_success"] = source_health.get(name, {}).get("last_success")
                    intelligence_status[name] = dict(health)
                    if name in {"devin-cli", "devin-desktop"}:
                        for c in cards:
                            if c["id"] in early_delivery_times:
                                c.setdefault("discord_alerted_at", early_delivery_times[c["id"]])
                elif name == "docs-registries":
                    cards = [card for card in cards if card.get("scanner") not in {"litellm", "models-dev"}]
                fresh_cards.extend(cards)
                health["execution_status"] = health["status"]
                if health["status"] == "ok":
                    ran_ok_tags |= tags
                if (timestamp(scanner_runs.get(name)) or now) <= now:
                    scanner_runs[name] = now.isoformat()
            source_health = merge_health(source_health, attempts)
            _prune_retired_source_health(source_health)
            health_counts = summarize(source_health, datetime.now(timezone.utc))
            intelligence_status = {name: source_health[name] for name in intelligence_by_source if name in source_health}
            _save_json(SCANNER_RUNS_FILE, scanner_runs)
            _save_json(health_path, source_health)

            pending = pending_discoveries()
            incoming = {c["id"] for c in fresh_cards}
            for cid, candidate in pending.items():
                if cid not in incoming and cid not in previous_cards_by_id:
                    fresh_cards.append(dict(candidate, tracker_observed_at=candidate["detected_at"]))

            if not fast_only:
                for obs_card in self._load_promoted_observation_cards():
                    if obs_card["id"] not in incoming and obs_card["id"] not in previous_cards_by_id:
                        fresh_cards.append(obs_card)
                        incoming.add(obs_card["id"])

            # Ultra-fast exit on quiet fast-lane polls: reuse in-memory feed & skip heavy catalog refreshes
            if fast_only and not fresh_cards and FEED_FILE.exists():
                existing = previous_feed_data or _load_json(FEED_FILE, None)
                if isinstance(existing, dict) and isinstance(existing.get("stats"), dict):
                    existing["scan_completed_at"] = datetime.now(timezone.utc).isoformat()
                    existing["stats"]["new_in_this_scan"] = 0
                    existing["stats"]["scan_mode"] = "fast"
                    existing["stats"].update(health_counts)
                    existing["intelligence_status"] = intelligence_status
                    existing["source_health"] = source_health
                    raw_fast = json.dumps(existing, indent=2, ensure_ascii=False)
                    replace_text(FEED_FILE, raw_fast)
                    replace_text(DOCS_FEED_FILE, raw_fast)
                    if pending:
                        acknowledge_discoveries(pending)
                    try:
                        write_feed_manifest(raw_fast.encode("utf-8"), existing, [DOCS_DATA_DIR / "feed-manifest.json", DATA_DIR / "feed-manifest.json"])
                    except Exception as exc:
                        print(f"[ModelPulse] Feed manifest warning: {exc}")
                    try:
                        st = FEED_FILE.stat()
                        self._feed_cache_meta = (FEED_FILE, st.st_mtime_ns, st.st_size)
                        self._feed_cache_data = existing
                    except Exception:
                        pass
                    return existing

            catalog = catalog or novelty.get_catalog(public_names)
            pricing_catalog = pricing_mod.get_pricing_catalog()

            # Carry previous cards forward: snapshot/authoritative scanners only when they did not run this time,
            # every other (event-diff) card for CARD_RETENTION so catches never vanish when a source hiccups.
            cutoff_iso = (now - CARD_RETENTION).isoformat()
            fresh_tags = {c.get("scanner", "") for c in fresh_cards}
            carried: List[Dict[str, Any]] = []
            for pc in prev_cards:
                tag = pc.get("scanner", "")
                if tag in AUTHORITATIVE_SCANNERS and not pc.get("cli_insights"):
                    if tag not in ran_ok_tags or tag not in fresh_tags:
                        carried.append(pc)
                elif tag == "git-forensics" or (pc.get("detected_at") or "") >= cutoff_iso:
                    # Commit evidence predates the rolling window even on its first observation.
                    carried.append(pc)

            # Deduplicate by card ID and by (scanner, header, model_ids); fresh cards win over carried ones
            previous_stories = previous_feed_data.get("stories", [])
            prev_story_card_alerted: Dict[str, str] = {}
            for ps in previous_stories:
                if not isinstance(ps, dict) or ps.get("kind") == "registry":
                    continue
                ps_alerted = ps.get("discord_alerted_at")
                if not ps_alerted:
                    continue
                for cid in ps.get("card_ids", []):
                    if cid and cid not in prev_story_card_alerted:
                        prev_story_card_alerted[cid] = ps_alerted

            all_cards: List[Dict[str, Any]] = []
            seen_card_keys: Set[str] = set()
            extended_alerts_live = self._extended_alerts_enabled()
            from tracker.identity import non_model_subject_type
            for card in [*fresh_cards, *carried]:
                cid = card["id"]
                if cid in RETIRED_CARD_IDS or _is_retired_card(card):
                    continue
                if card.get("scanner") in EXTENDED_SCANNER_NAMES and not extended_alerts_live:
                    card["shadow_only"] = True
                if card.get("scanner") == "cloud-billing" and card.get("models"):
                    card["models"] = [
                        m for m in card["models"]
                        if not HighAlphaLeakChannelsScanner._BILLING_NON_MODEL_SUFFIX_RE.search(str(m.get("id", "")).lower())
                    ]
                    if not card["models"]:
                        continue
                    bp_cur = card.get("billing_pricing")
                    needs_bp_refresh = (
                        not bp_cur
                        or (
                            isinstance(bp_cur, dict)
                            and int(bp_cur.get("schema_v") or 0) < 2
                            and any(
                                tok in (str(card.get("evidence_diff") or "") + " " + " ".join(card.get("sku_samples") or [])).lower()
                                for tok in ("deferred", "regional")
                            )
                        )
                    )
                    if not fast_only and needs_bp_refresh:
                        try:
                            from tracker.scanners import humanize_model_id

                            m_id = str(card["models"][0].get("id") or "").strip().lower()
                            pretty = humanize_model_id(m_id)
                            if pretty:
                                exact_skus = self.high_alpha_scanner._fetch_keyless_public_skus([pretty])
                                bp = HighAlphaLeakChannelsScanner._summarize_billing_skus(exact_skus, m_id)
                                if bp.get("rows"):
                                    card["billing_pricing"] = bp
                        except Exception:
                            pass
                if card.get("scanner") == "ide-build-diff" and card.get("models"):
                    kept_ide: List[Dict[str, Any]] = []
                    removed_ide: List[str] = []
                    for m in card["models"]:
                        mid_str = str(m.get("id", ""))
                        stem_toks = re.sub(r"-(?:minimal|low|medium|high|xhigh|max)$", "", mid_str.lower()).split("-")
                        if (
                            re.search(r"\.[a-z]", mid_str, re.I)
                            or is_legacy_model_id(mid_str)
                            or "persiste" in mid_str.lower()
                            or (stem_toks and stem_toks[0] in HighAlphaLeakChannelsScanner._GENERIC_TIER_STEMS)
                        ):
                            removed_ide.append(mid_str)
                        else:
                            kept_ide.append(m)
                    card["models"] = kept_ide
                    if not card["models"]:
                        continue
                    if removed_ide:
                        first_ide = str(kept_ide[0].get("id", ""))
                        for r_id in removed_ide:
                            if r_id and r_id in card.get("title", ""):
                                card["title"] = card["title"].replace(r_id, first_ide)
                models_sig = ",".join(sorted(m.get("id", "") for m in card.get("models", [])))
                content_key = (
                    cid
                    if card.get("cli_insights") or card.get("is_metadata_diff") or bool(non_model_subject_type(card))
                    else f"{card.get('scanner')}|{card.get('header')}|{models_sig}"
                )
                if cid in seen_card_keys or content_key in seen_card_keys:
                    continue
                seen_card_keys.add(cid)
                seen_card_keys.add(content_key)

                if cid in prev_timestamps and card.get("scanner") not in REFRESH_TIMESTAMP_SCANNERS:
                    card["detected_at"] = prev_timestamps[cid]
                if cid in prev_codenames:
                    card["codenames"] = sorted(set(card.get("codenames") or []) | set(prev_codenames[cid]))
                if cid in early_delivery_times:
                    card["discord_alerted_at"] = early_delivery_times[cid]
                elif not card.get("discord_alerted_at") and cid in prev_story_card_alerted:
                    card["discord_alerted_at"] = prev_story_card_alerted[cid]

                all_cards.append(card)

            # Drop models that were already public when the card was detected; flag unknown codename tokens
            n_before = len(all_cards)
            submitted = {c["id"] for c in all_cards}
            all_cards = novelty.apply(all_cards, catalog)
            excluded = submitted - {c["id"] for c in all_cards}
            # Collapse cross-scanner/gateway duplicates of the same canonical model
            # (e.g. models-dev-api + models-dev-git listings of one release) into a
            # single card with merged sightings before alerting/publishing.
            all_cards = dedupe_intelligence_cards(all_cards)
            correlator_path = DATA_DIR / "antigravity_discovery_correlator.json"
            correlator = DiscoveryCorrelator.from_dict(_load_json(correlator_path, {}))
            baselines_snapshot = _load_json(BASELINES_FILE, {})
            all_cards, correlator_changed = _correlate_antigravity_cards(
                all_cards,
                correlator,
                baselines=baselines_snapshot if isinstance(baselines_snapshot, dict) else {},
            )
            if correlator_changed:
                _save_json(correlator_path, correlator.to_dict())
            if len(all_cards) != n_before:
                print(f"[ModelPulse] novelty filter: {n_before} -> {len(all_cards)} card(s) after filters/dedupe")
            else:
                print(f"[ModelPulse] novelty filter: {n_before} -> {len(all_cards)} card(s)")
            self.notify_intelligence([c for c in all_cards if c.get("intelligence") and c["id"] not in early_intelligence_ids], notify_discord, catalog=catalog)

            # Attach live pricing from Official Docs, LiteLLM, models.dev & OpenRouter to every card and model
            ledger = IdentityLedger(DATA_DIR / "intelligence")
            ledger.enqueue(all_cards)
            reconciliation = _load_json(DATA_DIR / "intelligence/reconciliation.json", {})
            needs_reconcile = (
                not fast_only
                and (
                    not reconciliation.get("completed_at")
                    or (now - datetime.fromisoformat(reconciliation["completed_at"])).total_seconds() >= 86400
                )
            )
            pricing_mod.enrich_cards_with_pricing(all_cards, pricing_catalog)

            for card in all_cards:
                card["x_post_text"] = build_x_post_text(card)

            all_cards.sort(key=lambda c: c.get("detected_at", ""), reverse=True)

            # One story per model across all sources; notify once per story (and once more when a leak ships)
            stories = story_mod.build_stories(all_cards, catalog, now=now, pricing_catalog=pricing_catalog)
            shadow_cards = [c for c in all_cards if c.get("shadow_only")]
            shadow_stories = (
                story_mod.build_stories(
                    shadow_cards,
                    catalog,
                    now=now,
                    pricing_catalog=pricing_catalog,
                    include_shadow=True,
                )
                if shadow_cards
                else []
            )
            deliveries = {story["id"]: story["discord_alerted_at"] for story in previous_stories if story.get("discord_alerted_at")}
            for s in stories:
                if s["id"] in deliveries:
                    s["discord_alerted_at"] = deliveries[s["id"]]
                s["x_post_text"] = story_mod.story_x_text(s)

            seen_ids = self.load_seen_ids()
            first_run = not seen_ids
            story_migration = not any(i.startswith("story-") for i in seen_ids)
            if STORY_ALERT_VERSION not in seen_ids:
                for previous_story in previous_stories:
                    previous_id = previous_story["id"]
                    if previous_id in seen_ids:
                        seen_ids.update(_story_alert_marks(previous_story) - {previous_id, previous_id + "#release"})
                seen_ids.add(STORY_ALERT_VERSION)
            if AG_GRADUATION_ALERT_VERSION not in seen_ids:
                for previous_story in previous_stories:
                    if previous_story.get("is_channel_graduation"):
                        seen_ids.update(_story_alert_marks(previous_story))
                seen_ids.add(AG_GRADUATION_ALERT_VERSION)
            _carry_identity_marks(stories, previous_stories, seen_ids)
            intel_ids_in_feed = {c["id"] for c in all_cards if c.get("intelligence")}
            skip_discord_ids_in_feed = {
                c["id"]
                for c in all_cards
                if c.get("skip_discord")
                or c.get("publication_time_unknown")
                or c.get("timestamp_invalid")
                or c.get("is_same_version_rebuild")
            }
            backfill_ids_in_feed = {c["id"] for c in all_cards if c.get("backfill")}
            notify_cutoff = (now - NOTIFY_MAX_AGE).isoformat()
            notify_stories: List[Dict[str, Any]] = []
            story_seen_ids: Set[str] = set()
            for s in stories:
                marks = _story_alert_marks(s)
                story_seen_ids |= marks
                if marks <= seen_ids or s["backfill"] or s.get("candidate_only"):
                    continue
                if (
                    s.get("kind") == "registry"
                    or s.get("event_label") == "Registry update"
                    or s.get("skip_discord")
                    or s.get("is_metadata_diff")
                    or s.get("timestamp_invalid")
                    or s.get("publication_time_unknown")
                    or s.get("is_same_version_rebuild")
                ):
                    continue
                s_cids = list(s.get("card_ids") or [])
                if s_cids and all(cid in skip_discord_ids_in_feed or cid in backfill_ids_in_feed for cid in s_cids):
                    continue
                if _is_duplicate_insights_story(s, previous_stories):
                    continue
                s_models = s.get("models") or []
                # Prevent already-released stories from re-alerting Discord when secondary aggregator/arena cards append
                if s.get("kind") == "release" and (f"{s['id']}#release" in seen_ids or bool(s.get("discord_alerted_at"))):
                    seen_model_bases = {
                        novelty.strip_variants(novelty.normalize(mark.split("#model:", 1)[1]))
                        for mark in seen_ids
                        if mark.startswith(f"{s['id']}#model:")
                    }
                    all_models_seen = bool(s_models) and all(
                        f"{s['id']}#model:{m['id']}" in seen_ids
                        or novelty.strip_variants(novelty.normalize(str(m.get("id") or ""))) in seen_model_bases
                        for m in s_models
                        if m.get("id")
                    )
                    unseen_cids = [
                        cid for cid in s.get("card_ids", [])
                        if f"{s['id']}#evidence:{cid}" not in seen_ids
                    ]
                    only_secondary_arena = bool(unseen_cids) and all(
                        str(cid).startswith(("lmarena-lb-diff-", "design-arena-"))
                        for cid in unseen_cids
                    )
                    if all_models_seen or only_secondary_arena:
                        continue
                if s_models and not s.get("leaderboard_top20") and not s.get("cli_insights"):
                    s_det = novelty._parse_dt(s.get("detected_at") or "")
                    s_cutoff = (s_det - novelty.RELEASE_GRACE).strftime("%Y-%m-%d")
                    if all(
                        is_legacy_model_id(str(m.get("id") or ""))
                        or novelty.is_old_model(str(m.get("id") or ""), s_det, catalog)
                        or (
                            re.match(r"^\d{4}-\d{2}-\d{2}$", str(m.get("released_on") or "")[:10])
                            and str(m.get("released_on"))[:10] < s_cutoff
                        )
                        for m in s_models
                    ):
                        continue
                muted_cids = {
                    cid for cid in s.get("card_ids", [])
                    if cid in intel_ids_in_feed or cid in skip_discord_ids_in_feed or cid in backfill_ids_in_feed or f"intel-alert-{cid}" in seen_ids
                }
                if muted_cids:
                    non_muted_cids = [cid for cid in s.get("card_ids", []) if cid not in muted_cids]
                    has_unseen_non_muted = any(f"{s['id']}#evidence:{cid}" not in seen_ids for cid in non_muted_cids)
                    is_new_release = s.get("kind") == "release" and f"{s['id']}#release" not in seen_ids
                    if not has_unseen_non_muted and not is_new_release:
                        continue
                if (s.get("updated_at") or "") >= notify_cutoff:
                    notify_stories.append(s)
            new_cards = [
                c for c in all_cards
                if c["id"] not in seen_ids and c.get("scanner") not in SNAPSHOT_SCANNERS and not c.get("backfill")
            ]

            unsent = notify_stories[20:]
            if notify_discord and notify_stories and not first_run and not story_migration:
                card_by_id = {c["id"]: c for c in all_cards}
                for story in notify_stories[:20]:
                    if self._deliver_item(story, _story_alert_marks(story), build_story_embed):
                        for cid in story.get("card_ids", []):
                            if cid in card_by_id:
                                card_by_id[cid].setdefault("discord_alerted_at", story["discord_alerted_at"])
                    elif os.environ.get("DISCORD_WEBHOOK_URL"):
                        unsent.append(story)

            # Stories whose Discord alert failed, or didn't fit in this batch, stay unseen so the next scan sends them
            retry_ids: Set[str] = set()
            if not first_run and not story_migration:
                for s in unsent:
                    retry_ids |= _story_alert_marks(s)
            seen_ids.update(c["id"] for c in all_cards)
            seen_ids.update(story_seen_ids - retry_ids)
            self.notify_verified_follow_ups(
                bool(notify_discord and not first_run and not story_migration),
                seen_ids,
                now,
            )
            self.save_seen_ids(seen_ids)

            day_ago = (now - timedelta(hours=24)).isoformat()
            feed_payload: Dict[str, Any] = {
                "generated_at": now.isoformat(),
                "scan_completed_at": datetime.now(timezone.utc).isoformat(),
                "github_user": self.github_user,
                "stats": {
                    "stories": len(stories),
                    "leaks": sum(1 for s in stories if s["kind"] == "leak"),
                    "releases": sum(1 for s in stories if s["kind"] == "release"),
                    "stories_24h": sum(1 for s in stories if (s.get("updated_at") or "") >= day_ago),
                    **health_counts,
                    "total_cards": len(all_cards),
                    "shadow_cards": len(shadow_cards),
                    "new_in_this_scan": len(new_cards),
                    "scan_mode": "fast" if fast_only else "full",
                },
                "stories": stories,
                "shadow_stories": shadow_stories,
                "cards": all_cards,
                "intelligence_status": intelligence_status,
                "source_health": source_health,
                "identities": ledger.summarize(),
                "intelligence_metrics": intelligence_metrics(all_cards, source_health, DATA_DIR / "intelligence"),
            }

            DATA_DIR.mkdir(parents=True, exist_ok=True)
            DOCS_DATA_DIR.mkdir(parents=True, exist_ok=True)

            feed_json = json.dumps(feed_payload, indent=2, ensure_ascii=False)
            replace_text(FEED_FILE, feed_json)
            replace_text(DOCS_FEED_FILE, feed_json)
            if pending:
                published_ids = {cid for c in all_cards for cid in [c["id"], *c.get("merged_card_ids", [])]}
                acknowledge_discoveries({k: v for k, v in pending.items() if k in published_ids},
                                         excluded={k: v for k, v in pending.items() if k in excluded})
            try:
                st = FEED_FILE.stat()
                self._feed_cache_meta = (FEED_FILE, st.st_mtime_ns, st.st_size)
                self._feed_cache_data = feed_payload
            except Exception:
                pass
            try:
                write_syndication_feeds(feed_payload, DOCS_DATA_DIR.parent)
            except Exception as exc:
                print(f"[ModelPulse] Syndication feed generation warning: {exc}")
            try:
                write_feed_manifest(feed_json.encode("utf-8"), feed_payload, [DOCS_DATA_DIR / "feed-manifest.json", DATA_DIR / "feed-manifest.json"])
                write_model_pages(stories, DOCS_DATA_DIR.parent)
                write_outcomes_page(stories, DOCS_DATA_DIR.parent)
            except Exception as exc:
                print(f"[ModelPulse] Model pages generation warning: {exc}")
            if not fast_only and "unittest" not in sys.modules and not os.environ.get("PYTEST_CURRENT_TEST"):
                try:
                    run_daily_history_snapshot(stories)
                except Exception as exc:
                    print(f"[ModelPulse] Daily history snapshot warning: {exc}")

        if needs_reconcile:
            self._schedule_background_reconcile(DATA_DIR / "intelligence")

        return feed_payload

    _RECONCILE_GUARD = threading.Lock()
    _RECONCILE_ACTIVE = False

    @classmethod
    def _schedule_background_reconcile(cls, state_dir: pathlib.Path) -> None:
        """Run daily retained-evidence reconciliation off the engine write lock."""
        if "unittest" in sys.modules or os.environ.get("PYTEST_CURRENT_TEST"):
            try:
                reconcile_identities(state_dir)
            except Exception as exc:
                print(f"[ModelPulse] Retained evidence reconciliation: {type(exc).__name__}")
            return
        with cls._RECONCILE_GUARD:
            if cls._RECONCILE_ACTIVE:
                return
            cls._RECONCILE_ACTIVE = True

        def _worker() -> None:
            try:
                reconcile_identities(state_dir)
            except Exception as exc:
                print(f"[ModelPulse] Retained evidence reconciliation: {type(exc).__name__}")
            finally:
                with cls._RECONCILE_GUARD:
                    cls._RECONCILE_ACTIVE = False

        threading.Thread(target=_worker, name="modelpulse-reconcile", daemon=True).start()

    def custom_antigravity_diff(self, old_ver: str, new_ver: str) -> List[Dict[str, Any]]:
        """Diff any two Antigravity builds on demand by version string."""
        builds = self.ag_scanner.list_available_builds(max_stable=12)
        by_ver = {b["version"]: b for b in builds}
        for b in builds:
            if b.get("raw_version"):
                by_ver[b["raw_version"]] = b

        if old_ver not in by_ver or new_ver not in by_ver:
            raise ValueError(f"Unknown build version. Available: {list(by_ver.keys())}")

        cards = self.ag_scanner.diff_two_builds(by_ver[old_ver], by_ver[new_ver])
        for c in cards:
            c["x_post_text"] = build_x_post_text(c)
        return cards
