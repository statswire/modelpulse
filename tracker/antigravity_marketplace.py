"""Google Antigravity Plugin Marketplace scanner (`IMP-08`).

Monitors the live official and partner gstatic plugin catalogs and cross-compares
them against the embedded HTML JSON catalog on `/docs/marketplace/`:
  - Official: https://www.gstatic.com/antigravity/plugins/marketplace.json
  - Partner:  https://www.gstatic.com/antigravity/plugins-partners/marketplace.json
  - Docs:     https://antigravity.google/docs/marketplace/

Guarantees:
  - Conditional HTTP (`ETag` / `If-Modified-Since`) over verified HTTPS.
  - Silent historical baseline seeding (0 alerts on initial seed).
  - Explicit reconciliation separating `newly_discovered_in_feed` from
    `confirmed_published_in_docs` so catalog lag deltas (+12) are surfaced
    accurately without false "brand new launch" framing.
  - Never advances baseline on malformed JSON, truncated payload, unexpected
    empty catalog, or fetch errors; isolates per-feed failures so a single
    outage never emits false plugin removals.
  - Emits the full 10-field source-health record aligned with
    `tracker.source_health`.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import inspect
import json
import pathlib
import re
import ssl
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
import urllib.error
import urllib.parse
import urllib.request

from tracker.state import exclusive, replace_text

try:
    from tracker.source_health import (
        build_health_record as _ext_build_health_record,
        evaluate_scanner_anomalies as _ext_evaluate_anomalies,
        should_advance_baseline as _ext_should_advance_baseline,
    )
except ImportError:  # pragma: no cover - parallel Wave 1 fallback
    _ext_build_health_record = None
    _ext_evaluate_anomalies = None
    _ext_should_advance_baseline = None


REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_STATE_PATH = REPO_ROOT / "data" / "antigravity_marketplace_state.json"

OFFICIAL_MARKETPLACE_URL = "https://www.gstatic.com/antigravity/plugins/marketplace.json"
PARTNER_MARKETPLACE_URL = "https://www.gstatic.com/antigravity/plugins-partners/marketplace.json"
DOCS_MARKETPLACE_URL = "https://antigravity.google/docs/marketplace/"

REQUIRED_HEALTH_FIELDS: Tuple[str, ...] = (
    "last_attempted_check",
    "last_successful_check",
    "last_meaningful_change",
    "current_observed_version",
    "last_successfully_processed_version",
    "consecutive_failures",
    "error_category",
    "coverage_completeness",
    "baseline_age_seconds",
    "health_status",
)

_USER_AGENT = "ModelPulse-MarketplaceScanner/1.0 (+https://github.com/statswire/modelpulse)"
_SCRIPT_TAG_RE = re.compile(r"<script\b[^>]*>(.*?)</script>", re.I | re.S)
_WS_RE = re.compile(r"\s+")
_VOLATILE_QUERY_RE = re.compile(r"([?&])(?:v|hash|cb|t)=[^&]*", re.I)


@dataclass
class ConditionalFetchResult:
    """Normalized outcome of a conditional HTTPS request."""

    ok: bool
    status: int
    body: bytes = b""
    etag: str = ""
    last_modified: str = ""
    not_modified: bool = False
    truncated: bool = False
    error_category: str = ""
    error: str = ""
    content_type: str = ""


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat()


def _parse_iso(raw: Any) -> Optional[datetime]:
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _should_advance(
    *,
    ok: bool,
    complete: bool = True,
    truncated: bool = False,
    parse_error: str = "",
    error_category: str = "",
) -> bool:
    if _ext_should_advance_baseline is not None:
        return bool(
            _ext_should_advance_baseline(
                ok=ok,
                complete=complete,
                truncated=truncated,
                parse_error=parse_error,
                error_category=error_category,
            )
        )
    return bool(ok and complete and not truncated and not parse_error and not error_category)


def _normalize_text(value: Any) -> str:
    if not isinstance(value, str):
        return ""
    return _WS_RE.sub(" ", value.replace("\r\n", "\n").replace("\r", "\n")).strip()


def _strip_volatile_query(url: str) -> str:
    if not isinstance(url, str) or not url:
        return ""
    cleaned = _VOLATILE_QUERY_RE.sub("", url)
    cleaned = cleaned.replace("?&", "?").rstrip("?&")
    return cleaned


def _extract_string_list(value: Any) -> List[str]:
    out: Set[str] = set()
    if isinstance(value, dict):
        for k, v in value.items():
            name = _normalize_text(str(k))
            if name and v is not False and v is not None:
                out.add(name)
    elif isinstance(value, list):
        for item in value:
            if isinstance(item, str):
                text = _normalize_text(item)
                if text:
                    out.add(text)
            elif isinstance(item, dict):
                label = _normalize_text(
                    item.get("name") or item.get("id") or item.get("type") or item.get("title") or ""
                )
                if label:
                    out.add(label)
    elif isinstance(value, str):
        text = _normalize_text(value)
        if text:
            out.add(text)
    return sorted(out)


def _extract_author(raw: Any) -> str:
    if isinstance(raw, str):
        return _normalize_text(raw)
    if isinstance(raw, dict):
        return _normalize_text(raw.get("name") or raw.get("organization") or raw.get("email") or "")
    return ""


def _canonical_json_hash(payload: Dict[str, Any]) -> str:
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def _classify_http_status(status: int) -> str:
    if status in (401, 403):
        return "auth_error"
    if status in (404, 410):
        return "not_found"
    if status == 429:
        return "rate_limited"
    if 500 <= status <= 599:
        return "http_5xx"
    if 400 <= status <= 499:
        return f"http_{status}"
    return "http_error"


def fetch_conditional_https(
    url: str,
    *,
    etag: str = "",
    last_modified: str = "",
    timeout: float = 20.0,
    max_bytes: int = 16_000_000,
    headers: Optional[Dict[str, str]] = None,
) -> ConditionalFetchResult:
    """Perform a single verified-HTTPS conditional GET with truncation checks."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https":
        return ConditionalFetchResult(
            ok=False,
            status=0,
            error_category="insecure_url",
            error=f"Refusing non-HTTPS URL: {url}",
        )
    req_headers: Dict[str, str] = {"User-Agent": _USER_AGENT, "Accept-Encoding": "identity"}
    if headers:
        req_headers.update(headers)
    if etag:
        req_headers["If-None-Match"] = etag
    if last_modified:
        req_headers["If-Modified-Since"] = last_modified

    req = urllib.request.Request(url, headers=req_headers, method="GET")
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            status = int(getattr(resp, "status", 200) or 200)
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            data = resp.read(max_bytes + 1)
            truncated = len(data) > max_bytes
            if truncated:
                data = data[:max_bytes]
            else:
                expected_raw = resp_headers.get("content-length")
                encoding = (resp_headers.get("content-encoding") or "").strip().lower()
                if expected_raw and not encoding:
                    try:
                        expected_len = int(expected_raw)
                        if expected_len >= 0 and len(data) < expected_len:
                            truncated = True
                    except ValueError:
                        pass
            return ConditionalFetchResult(
                ok=not truncated,
                status=status,
                body=data,
                etag=resp_headers.get("etag", ""),
                last_modified=resp_headers.get("last-modified", ""),
                truncated=truncated,
                error_category="truncated_payload" if truncated else "",
                error="Response body truncated or exceeded max_bytes" if truncated else "",
                content_type=resp_headers.get("content-type", ""),
            )
    except urllib.error.HTTPError as exc:
        if exc.code == 304:
            resp_headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
            return ConditionalFetchResult(
                ok=True,
                status=304,
                not_modified=True,
                etag=resp_headers.get("etag", etag),
                last_modified=resp_headers.get("last-modified", last_modified),
            )
        cat = _classify_http_status(int(exc.code))
        return ConditionalFetchResult(ok=False, status=int(exc.code), error_category=cat, error=str(exc))
    except TimeoutError as exc:
        return ConditionalFetchResult(ok=False, status=0, error_category="timeout", error=str(exc))
    except ssl.SSLError as exc:
        return ConditionalFetchResult(ok=False, status=0, error_category="tls_error", error=str(exc))
    except urllib.error.URLError as exc:
        cat = "timeout" if isinstance(exc.reason, TimeoutError) else "network_error"
        return ConditionalFetchResult(ok=False, status=0, error_category=cat, error=str(exc))
    except OSError as exc:
        return ConditionalFetchResult(ok=False, status=0, error_category="network_error", error=str(exc))


def normalize_plugin_entry(raw: Dict[str, Any], *, tier: str) -> Optional[Dict[str, Any]]:
    """Normalize a gstatic plugin entry into a canonical, diff-stable dict."""
    if not isinstance(raw, dict):
        return None
    plugin_id = _normalize_text(raw.get("name") or raw.get("pluginId") or raw.get("id") or "")
    if not plugin_id:
        return None

    source = raw.get("source") if isinstance(raw.get("source"), dict) else {}
    capabilities: Set[str] = set()
    for field in ("capabilities", "surfaces", "tools", "skills", "hooks", "commands", "permissions"):
        capabilities.update(_extract_string_list(raw.get(field)))
    if raw.get("mcpServers"):
        capabilities.add("mcp")
    if isinstance(raw.get("suggestedPrompts"), list) and raw.get("suggestedPrompts"):
        capabilities.add("suggested_prompts")
    if isinstance(source.get("capabilities"), (list, dict)):
        capabilities.update(_extract_string_list(source.get("capabilities")))

    integrations: Set[str] = set()
    for field in ("integrations", "connectors", "services", "providers", "mcpServers", "platforms"):
        integrations.update(_extract_string_list(raw.get(field)))
    source_type = _normalize_text(source.get("type") or "")
    source_url = _strip_volatile_query(_normalize_text(source.get("url") or source.get("repository") or ""))
    if isinstance(raw.get("mcpServers"), dict):
        for srv_name in raw["mcpServers"].keys():
            clean = _normalize_text(str(srv_name))
            if clean:
                integrations.add(clean)

    keywords = _extract_string_list(raw.get("keywords"))
    semantic = {
        "id": plugin_id,
        "display_name": _normalize_text(raw.get("displayName") or raw.get("name") or plugin_id),
        "tier": tier,
        "version": _normalize_text(raw.get("version") or ""),
        "description": _normalize_text(raw.get("description") or ""),
        "author": _extract_author(raw.get("author")),
        "homepage": _strip_volatile_query(_normalize_text(raw.get("homepage") or "")),
        "license": _normalize_text(raw.get("license") or ""),
        "keywords": keywords,
        "capabilities": sorted(capabilities),
        "integrations": sorted(integrations),
        "source_type": source_type,
        "source_url": source_url,
        "logo_base": _strip_volatile_query(_normalize_text(raw.get("logo") or "")),
    }
    semantic["suggested_prompts_count"] = (
        len(raw["suggestedPrompts"]) if isinstance(raw.get("suggestedPrompts"), list) else 0
    )
    semantic["content_hash"] = _canonical_json_hash(
        {
            k: v
            for k, v in semantic.items()
            if k not in ("logo_base", "suggested_prompts_count")
        }
    )
    return semantic


def parse_marketplace_feed(raw_bytes: bytes, *, tier: str) -> Dict[str, Any]:
    """Parse an official or partner `marketplace.json` catalog strictly."""
    if not raw_bytes or not raw_bytes.strip():
        raise ValueError("Empty marketplace JSON payload")
    try:
        payload = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Malformed marketplace JSON: {exc}") from exc

    if isinstance(payload, dict):
        items = payload.get("plugins")
        if not isinstance(items, list):
            raise ValueError("Marketplace JSON missing 'plugins' list")
        marketplace_name = _normalize_text(payload.get("name") or f"antigravity-plugins-{tier}")
        description = _normalize_text(payload.get("description") or "")
        ext = payload.get("extensions") if isinstance(payload.get("extensions"), dict) else {}
        ag_ext = ext.get("com.google.antigravity") if isinstance(ext.get("com.google.antigravity"), dict) else {}
        raw_renames = ag_ext.get("renames") if isinstance(ag_ext.get("renames"), dict) else {}
        renames = {
            _normalize_text(str(k)): _normalize_text(str(v))
            for k, v in raw_renames.items()
            if _normalize_text(str(k)) and _normalize_text(str(v))
        }
        bundles = ag_ext.get("bundles") if isinstance(ag_ext.get("bundles"), list) else []
    elif isinstance(payload, list):
        items = payload
        marketplace_name = f"antigravity-plugins-{tier}"
        description = ""
        renames = {}
        bundles = []
    else:
        raise ValueError("Marketplace JSON must be an object or array")

    plugins: Dict[str, Dict[str, Any]] = {}
    for entry in items:
        if not isinstance(entry, dict):
            raise ValueError("Marketplace 'plugins' entry must be a JSON object")
        norm = normalize_plugin_entry(entry, tier=tier)
        if not norm:
            raise ValueError("Marketplace plugin entry missing name/pluginId")
        plugins[norm["id"]] = norm

    catalog_digest = hashlib.sha256(
        json.dumps(
            {pid: plugins[pid]["content_hash"] for pid in sorted(plugins)},
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()

    return {
        "tier": tier,
        "marketplace_name": marketplace_name,
        "description": description,
        "plugins": plugins,
        "count": len(plugins),
        "renames": renames,
        "bundles": [
            _normalize_text(b.get("name") or "")
            for b in bundles
            if isinstance(b, dict) and _normalize_text(b.get("name") or "")
        ],
        "catalog_hash": catalog_digest,
    }


def parse_docs_marketplace_html(html_text: str) -> Dict[str, Any]:
    """Extract the embedded JSON plugin catalog from `/docs/marketplace/` HTML."""
    if not isinstance(html_text, str) or not html_text.strip():
        raise ValueError("Empty docs marketplace HTML")

    candidates: List[List[Dict[str, Any]]] = []
    for match in _SCRIPT_TAG_RE.finditer(html_text):
        body = match.group(1).strip()
        if not body or ("pluginId" not in body and '"plugins"' not in body):
            continue
        if not (body.startswith("[") or body.startswith("{")):
            continue
        try:
            parsed = json.loads(body)
        except json.JSONDecodeError:
            continue
        if isinstance(parsed, list) and parsed and all(isinstance(x, dict) and x.get("pluginId") for x in parsed):
            candidates.append(parsed)
        elif isinstance(parsed, dict) and isinstance(parsed.get("plugins"), list):
            plist = parsed["plugins"]
            if plist and all(isinstance(x, dict) and (x.get("pluginId") or x.get("name")) for x in plist):
                candidates.append(plist)

    if not candidates:
        raise ValueError("No embedded plugin catalog JSON found in /docs/marketplace/ HTML")

    best = max(candidates, key=len)
    plugins: Dict[str, Dict[str, Any]] = {}
    for item in best:
        pid = _normalize_text(item.get("pluginId") or item.get("name") or "")
        if not pid:
            continue
        marketplace = _normalize_text(item.get("marketplace") or "")
        tier = "partner" if "partner" in marketplace.lower() else "official"
        plugins[pid] = {
            "id": pid,
            "display_name": _normalize_text(item.get("name") or item.get("displayName") or pid),
            "marketplace": marketplace,
            "tier": tier,
            "source": _normalize_text(item.get("source") or ""),
            "shelf": _normalize_text(item.get("shelf") or ""),
            "description": _normalize_text(item.get("description") or ""),
            "author": _extract_author(item.get("author")),
            "keywords": _extract_string_list(item.get("keywords")),
        }

    catalog_digest = hashlib.sha256(
        json.dumps(sorted(plugins.keys()), separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    return {
        "plugins": plugins,
        "count": len(plugins),
        "catalog_hash": catalog_digest,
    }


def _resolve_with_renames(plugin_id: str, target_set: Set[str], renames: Dict[str, str]) -> Optional[str]:
    if plugin_id in target_set:
        return plugin_id
    mapped = renames.get(plugin_id)
    if mapped and mapped in target_set:
        return mapped
    for old_id, new_id in renames.items():
        if new_id == plugin_id and old_id in target_set:
            return old_id
    return None


def reconcile_feed_and_docs(
    official_plugins: Dict[str, Dict[str, Any]],
    partner_plugins: Dict[str, Dict[str, Any]],
    docs_plugins: Optional[Dict[str, Dict[str, Any]]],
    *,
    renames: Optional[Dict[str, str]] = None,
    new_feed_ids: Optional[Set[str]] = None,
    docs_available: bool = True,
) -> Dict[str, Any]:
    """Cross-compare live gstatic catalog vs `/docs/marketplace/` HTML catalog."""
    rename_map = dict(renames or {})
    combined_ids = set(official_plugins.keys()) | set(partner_plugins.keys())
    official_count = len(official_plugins)
    partner_count = len(partner_plugins)
    combined_count = len(combined_ids)

    if not docs_available or docs_plugins is None:
        return {
            "status": "docs_unavailable",
            "official_count": official_count,
            "partner_count": partner_count,
            "feed_total": combined_count,
            "docs_total": None,
            "both_count": None,
            "feed_only_count": None,
            "docs_only_count": None,
            "feed_only_ids": [],
            "docs_only_ids": [],
            "renamed_aliases": rename_map,
            "newly_discovered_in_feed": sorted(new_feed_ids or set()),
            "confirmed_published_in_docs": [],
        }

    docs_ids = set(docs_plugins.keys())
    both_ids: Set[str] = set()
    feed_only_ids: Set[str] = set()
    matched_docs_ids: Set[str] = set()

    for pid in combined_ids:
        matched = _resolve_with_renames(pid, docs_ids, rename_map)
        if matched is not None:
            both_ids.add(pid)
            matched_docs_ids.add(matched)
        else:
            feed_only_ids.add(pid)

    docs_only_ids = docs_ids - matched_docs_ids

    added_set = set(new_feed_ids or set())
    newly_discovered_in_feed = sorted(pid for pid in added_set if pid in feed_only_ids)
    confirmed_new_in_docs = sorted(pid for pid in added_set if pid in both_ids)

    return {
        "status": "ok",
        "official_count": official_count,
        "partner_count": partner_count,
        "feed_total": combined_count,
        "docs_total": len(docs_ids),
        "both_count": len(both_ids),
        "feed_only_count": len(feed_only_ids),
        "docs_only_count": len(docs_only_ids),
        "feed_only_ids": sorted(feed_only_ids),
        "docs_only_ids": sorted(docs_only_ids),
        "renamed_aliases": rename_map,
        "newly_discovered_in_feed": newly_discovered_in_feed,
        "confirmed_published_in_docs": confirmed_new_in_docs,
    }


def _compact_plugin_for_state(entry: Dict[str, Any]) -> Dict[str, Any]:
    """Strip non-diffed volatile display extras so state JSON stays well under 250 KB."""
    return {
        k: v
        for k, v in entry.items()
        if k not in ("logo_base", "suggested_prompts_count") and v not in ("", [], None)
    }


def _compact_docs_for_state(docs_plugins: Dict[str, Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    """Keep only reconciliation keys for `/docs/marketplace/` entries."""
    return {
        pid: {
            "id": pid,
            "tier": str(entry.get("tier") or ""),
            "display_name": str(entry.get("display_name") or pid),
        }
        for pid, entry in docs_plugins.items()
    }


def _build_health_dict(
    *,
    prev_health: Dict[str, Any],
    now: datetime,
    ok: bool,
    complete: bool,
    observed_version: str,
    processed_version: str,
    error_category: str,
    meaningful_change: bool,
    baseline_seeded_at: str,
    anomalies: List[str],
    metadata_check_ok: Optional[bool] = None,
    deep_inspection_ok: Optional[bool] = None,
    deep_inspection_required: bool = True,
    fallback_events: int = 0,
    subsources: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    now_iso = _iso_utc(now)
    prev_failures = int(prev_health.get("consecutive_failures") or 0)
    consecutive_failures = 0 if (ok and complete) else (prev_failures + 1)

    last_successful_check = now_iso if ok else str(prev_health.get("last_successful_check") or "")
    last_meaningful_change = now_iso if meaningful_change else str(prev_health.get("last_meaningful_change") or "")
    last_processed = processed_version if (ok and processed_version) else str(
        prev_health.get("last_successfully_processed_version") or ""
    )

    seeded_dt = _parse_iso(baseline_seeded_at)
    baseline_age = max(0.0, (now - seeded_dt).total_seconds()) if seeded_dt else 0.0
    merged_anomalies = list(dict.fromkeys(str(a) for a in anomalies if a))

    resolved_meta_ok = ok if metadata_check_ok is None else bool(metadata_check_ok)
    resolved_deep_ok = (ok and complete) if deep_inspection_ok is None else bool(deep_inspection_ok)
    resolved_fallbacks = max(0, int(fallback_events))

    if subsources:
        total_sub = len(subsources)
        ok_sub = sum(1 for row in subsources.values() if row.get("health_status") == "healthy")
        coverage = round(ok_sub / total_sub, 4) if total_sub else 0.0
        resolved_meta_ok = all(row.get("metadata_check_ok") is True for row in subsources.values())
        resolved_deep_ok = all(row.get("deep_inspection_ok") is True for row in subsources.values())
        resolved_fallbacks = sum(int(row.get("fallback_events") or 0) for row in subsources.values())
        if ok_sub == 0:
            if resolved_meta_ok and deep_inspection_required and resolved_deep_ok is False:
                health_status = "degraded"
                coverage = 0.5
            else:
                health_status = "unavailable"
                coverage = 0.0
        elif ok_sub < total_sub or merged_anomalies:
            health_status = "degraded"
        else:
            health_status = "healthy"
    else:
        if not ok:
            if resolved_meta_ok and deep_inspection_required and resolved_deep_ok is False:
                health_status = "degraded"
                coverage = 0.5
            else:
                health_status = "unavailable"
                coverage = 0.0
        elif not complete:
            health_status = "degraded"
            coverage = 0.5 if resolved_meta_ok else 0.0
        else:
            health_status = "healthy"
            coverage = 1.0
        if merged_anomalies and health_status == "healthy":
            health_status = "degraded"

    # Strict P1 deep-inspection invariant: never report healthy / 1.0 when deep inspection fails.
    if deep_inspection_required and resolved_deep_ok is False:
        if "deep_inspection_failed" not in merged_anomalies:
            merged_anomalies.append("deep_inspection_failed")
        if resolved_meta_ok:
            coverage = min(coverage, 0.5)
            if health_status == "healthy":
                health_status = "degraded"
        else:
            coverage = 0.0
            health_status = "unavailable"

    effective_err = "" if health_status == "healthy" else error_category
    record: Dict[str, Any]
    if _ext_build_health_record is not None:
        sig_params = inspect.signature(_ext_build_health_record).parameters
        kwargs: Dict[str, Any] = {
            "last_attempted_check": now_iso,
            "last_successful_check": last_successful_check,
            "last_meaningful_change": last_meaningful_change,
            "current_observed_version": observed_version,
            "last_successfully_processed_version": last_processed,
            "consecutive_failures": consecutive_failures,
            "error_category": effective_err,
            "coverage_completeness": coverage,
            "baseline_age_seconds": round(baseline_age, 2),
            "health_status": health_status,
            "anomalies": sorted(set(merged_anomalies)),
        }
        if "metadata_check_ok" in sig_params:
            kwargs["metadata_check_ok"] = resolved_meta_ok
            kwargs["deep_inspection_ok"] = resolved_deep_ok
            kwargs["deep_inspection_required"] = deep_inspection_required
            kwargs["fallback_events"] = resolved_fallbacks
        record = _ext_build_health_record(**kwargs).to_dict()
        if "metadata_check_ok" not in record:
            record["metadata_check_ok"] = resolved_meta_ok
            record["deep_inspection_ok"] = resolved_deep_ok
            record["deep_inspection_required"] = deep_inspection_required
            record["fallback_events"] = resolved_fallbacks
    else:
        record = {
            "last_attempted_check": now_iso,
            "last_successful_check": last_successful_check,
            "last_meaningful_change": last_meaningful_change,
            "current_observed_version": observed_version,
            "last_successfully_processed_version": last_processed,
            "consecutive_failures": consecutive_failures,
            "error_category": effective_err,
            "coverage_completeness": coverage,
            "baseline_age_seconds": round(baseline_age, 2),
            "health_status": health_status,
            "anomalies": sorted(set(merged_anomalies)),
            "metadata_check_ok": resolved_meta_ok,
            "deep_inspection_ok": resolved_deep_ok,
            "deep_inspection_required": deep_inspection_required,
            "fallback_events": resolved_fallbacks,
        }
    record["anomalies"] = sorted(set(record.get("anomalies") or []))
    if subsources is not None:
        record["subsources"] = subsources
    return record


def _load_state(path: pathlib.Path) -> Dict[str, Any]:
    if not path.exists():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise RuntimeError(f"Refusing to overwrite corrupt marketplace state {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ValueError(f"Marketplace state {path} must be a JSON object")
    return raw


def _save_state(path: pathlib.Path, state: Dict[str, Any]) -> None:
    payload = json.dumps(state, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"
    with exclusive(path, scope="write"):
        replace_text(path, payload)


class AntigravityMarketplaceScanner:
    """Monitors Google Antigravity official + partner plugin catalogs vs docs."""

    def __init__(
        self,
        *,
        state_path: Optional[pathlib.Path] = None,
        fetcher: Optional[Callable[..., ConditionalFetchResult]] = None,
        official_url: str = OFFICIAL_MARKETPLACE_URL,
        partner_url: str = PARTNER_MARKETPLACE_URL,
        docs_url: str = DOCS_MARKETPLACE_URL,
        now_fn: Optional[Callable[[], datetime]] = None,
    ) -> None:
        self.state_path = pathlib.Path(state_path) if state_path is not None else DEFAULT_STATE_PATH
        self._fetcher = fetcher or fetch_conditional_https
        self.official_url = official_url
        self.partner_url = partner_url
        self.docs_url = docs_url
        self._now_fn = now_fn or _utc_now

    def _fetch_and_parse_feed(
        self,
        *,
        tier: str,
        url: str,
        prev_feed: Dict[str, Any],
        now: datetime,
    ) -> Tuple[Optional[Dict[str, Any]], Dict[str, Any], List[str], bool]:
        """Return `(parsed_or_cached_feed, subsource_health, anomalies, did_update)`."""
        prev_health = prev_feed.get("health") if isinstance(prev_feed.get("health"), dict) else {}
        prev_plugins = prev_feed.get("plugins") if isinstance(prev_feed.get("plugins"), dict) else {}
        prev_hash = str(prev_feed.get("catalog_hash") or "")
        baseline_seeded_at = str(prev_feed.get("seeded_at") or "")
        anomalies: List[str] = []

        resp = self._fetcher(
            url,
            etag=str(prev_feed.get("etag") or ""),
            last_modified=str(prev_feed.get("last_modified") or ""),
        )

        if resp.not_modified and prev_plugins:
            cached = {
                "tier": tier,
                "plugins": prev_plugins,
                "count": len(prev_plugins),
                "renames": dict(prev_feed.get("renames") or {}),
                "bundles": list(prev_feed.get("bundles") or []),
                "catalog_hash": prev_hash,
                "etag": resp.etag or str(prev_feed.get("etag") or ""),
                "last_modified": resp.last_modified or str(prev_feed.get("last_modified") or ""),
            }
            sub_health = _build_health_dict(
                prev_health=prev_health,
                now=now,
                ok=True,
                complete=True,
                observed_version=prev_hash[:12],
                processed_version=prev_hash[:12],
                error_category="",
                meaningful_change=False,
                baseline_seeded_at=baseline_seeded_at,
                anomalies=[],
                metadata_check_ok=True,
                deep_inspection_ok=True,
                deep_inspection_required=True,
            )
            return cached, sub_health, [], False

        if not resp.ok or resp.truncated:
            err_cat = resp.error_category or ("truncated_payload" if resp.truncated else "fetch_error")
            meta_ok = bool(resp.status == 200 and resp.truncated)
            if resp.truncated:
                anomalies.append(f"{tier}:truncated_payload")
            else:
                anomalies.append(f"{tier}:{err_cat}")
            sub_health = _build_health_dict(
                prev_health=prev_health,
                now=now,
                ok=False,
                complete=False,
                observed_version="",
                processed_version=prev_hash[:12],
                error_category=err_cat,
                meaningful_change=False,
                baseline_seeded_at=baseline_seeded_at,
                anomalies=anomalies,
                metadata_check_ok=meta_ok,
                deep_inspection_ok=False,
                deep_inspection_required=True,
            )
            return None, sub_health, anomalies, False

        try:
            parsed = parse_marketplace_feed(resp.body, tier=tier)
        except ValueError as exc:
            anomalies.append(f"{tier}:parse_error")
            sub_health = _build_health_dict(
                prev_health=prev_health,
                now=now,
                ok=False,
                complete=False,
                observed_version="",
                processed_version=prev_hash[:12],
                error_category="parse_error",
                meaningful_change=False,
                baseline_seeded_at=baseline_seeded_at,
                anomalies=anomalies,
                metadata_check_ok=True,
                deep_inspection_ok=False,
                deep_inspection_required=True,
            )
            _ = exc
            return None, sub_health, anomalies, False

        if prev_plugins and parsed["count"] == 0:
            anomalies.append(f"{tier}:unexpected_empty_catalog")
            sub_health = _build_health_dict(
                prev_health=prev_health,
                now=now,
                ok=False,
                complete=False,
                observed_version=parsed["catalog_hash"][:12],
                processed_version=prev_hash[:12],
                error_category="empty_catalog",
                meaningful_change=False,
                baseline_seeded_at=baseline_seeded_at,
                anomalies=anomalies,
                metadata_check_ok=True,
                deep_inspection_ok=False,
                deep_inspection_required=True,
            )
            return None, sub_health, anomalies, False

        advance = _should_advance(
            ok=True,
            complete=True,
            truncated=resp.truncated,
            parse_error="",
            error_category="",
        )
        if _ext_evaluate_anomalies is not None:
            post_rec = {
                "current_observed_version": parsed["catalog_hash"][:12],
                "last_successfully_processed_version": parsed["catalog_hash"][:12] if advance else prev_hash[:12],
                "error_category": "",
                "consecutive_failures": 0 if advance else int(prev_health.get("consecutive_failures") or 0),
                "coverage_completeness": 1.0,
            }
            anomalies.extend(
                _ext_evaluate_anomalies(
                    post_rec,
                    upstream_version=parsed["catalog_hash"][:12],
                    expected_format="json",
                    observed_format="json",
                    result_count=parsed["count"],
                    baseline_exists=True,
                    truncated=resp.truncated,
                )
            )

        if prev_plugins and parsed["count"] < max(1, int(len(prev_plugins) * 0.5)):
            anomalies.append(f"{tier}:sharp_count_drop:{len(prev_plugins)}->{parsed['count']}")

        parsed["etag"] = resp.etag
        parsed["last_modified"] = resp.last_modified
        meaningful_change = bool(prev_hash and parsed["catalog_hash"] != prev_hash)
        sub_health = _build_health_dict(
            prev_health=prev_health,
            now=now,
            ok=True,
            complete=True,
            observed_version=parsed["catalog_hash"][:12],
            processed_version=parsed["catalog_hash"][:12] if advance else prev_hash[:12],
            error_category="",
            meaningful_change=meaningful_change,
            baseline_seeded_at=baseline_seeded_at or _iso_utc(now),
            anomalies=anomalies,
            metadata_check_ok=True,
            deep_inspection_ok=True,
            deep_inspection_required=True,
        )
        return parsed, sub_health, anomalies, advance

    def _fetch_and_parse_docs(
        self,
        *,
        prev_docs: Dict[str, Any],
        now: datetime,
    ) -> Tuple[Optional[Dict[str, Any]], Dict[str, Any], List[str], bool]:
        prev_health = prev_docs.get("health") if isinstance(prev_docs.get("health"), dict) else {}
        prev_plugins = prev_docs.get("plugins") if isinstance(prev_docs.get("plugins"), dict) else {}
        prev_hash = str(prev_docs.get("catalog_hash") or "")
        baseline_seeded_at = str(prev_docs.get("seeded_at") or "")
        anomalies: List[str] = []

        resp = self._fetcher(
            self.docs_url,
            etag=str(prev_docs.get("etag") or ""),
            last_modified=str(prev_docs.get("last_modified") or ""),
        )

        if resp.not_modified and prev_plugins:
            cached = {
                "plugins": prev_plugins,
                "count": len(prev_plugins),
                "catalog_hash": prev_hash,
                "etag": resp.etag or str(prev_docs.get("etag") or ""),
                "last_modified": resp.last_modified or str(prev_docs.get("last_modified") or ""),
            }
            sub_health = _build_health_dict(
                prev_health=prev_health,
                now=now,
                ok=True,
                complete=True,
                observed_version=prev_hash[:12],
                processed_version=prev_hash[:12],
                error_category="",
                meaningful_change=False,
                baseline_seeded_at=baseline_seeded_at,
                anomalies=[],
                metadata_check_ok=True,
                deep_inspection_ok=True,
                deep_inspection_required=True,
            )
            return cached, sub_health, [], False

        if not resp.ok or resp.truncated:
            err_cat = resp.error_category or ("truncated_payload" if resp.truncated else "fetch_error")
            meta_ok = bool(resp.status == 200 and resp.truncated)
            anomalies.append(f"docs:{err_cat}")
            sub_health = _build_health_dict(
                prev_health=prev_health,
                now=now,
                ok=False,
                complete=False,
                observed_version="",
                processed_version=prev_hash[:12],
                error_category=err_cat,
                meaningful_change=False,
                baseline_seeded_at=baseline_seeded_at,
                anomalies=anomalies,
                metadata_check_ok=meta_ok,
                deep_inspection_ok=False,
                deep_inspection_required=True,
            )
            return None, sub_health, anomalies, False

        try:
            html_text = resp.body.decode("utf-8", errors="strict")
            parsed = parse_docs_marketplace_html(html_text)
        except (UnicodeDecodeError, ValueError):
            anomalies.append("docs:parse_error")
            sub_health = _build_health_dict(
                prev_health=prev_health,
                now=now,
                ok=False,
                complete=False,
                observed_version="",
                processed_version=prev_hash[:12],
                error_category="parse_error",
                meaningful_change=False,
                baseline_seeded_at=baseline_seeded_at,
                anomalies=anomalies,
                metadata_check_ok=True,
                deep_inspection_ok=False,
                deep_inspection_required=True,
            )
            return None, sub_health, anomalies, False

        parsed["etag"] = resp.etag
        parsed["last_modified"] = resp.last_modified
        meaningful_change = bool(prev_hash and parsed["catalog_hash"] != prev_hash)
        sub_health = _build_health_dict(
            prev_health=prev_health,
            now=now,
            ok=True,
            complete=True,
            observed_version=parsed["catalog_hash"][:12],
            processed_version=parsed["catalog_hash"][:12],
            error_category="",
            meaningful_change=meaningful_change,
            baseline_seeded_at=baseline_seeded_at or _iso_utc(now),
            anomalies=anomalies,
            metadata_check_ok=True,
            deep_inspection_ok=True,
            deep_inspection_required=True,
        )
        return parsed, sub_health, anomalies, True

    def _diff_tier(
        self,
        *,
        tier: str,
        old_plugins: Dict[str, Dict[str, Any]],
        new_plugins: Dict[str, Dict[str, Any]],
        renames: Dict[str, str],
        docs_ids: Set[str],
        docs_available: bool,
        now_iso: str,
    ) -> Tuple[List[Dict[str, Any]], Dict[str, List[str]]]:
        events: List[Dict[str, Any]] = []
        bucket: Dict[str, List[str]] = {
            "added": [],
            "removed": [],
            "renamed": [],
            "version_changed": [],
            "capabilities_changed": [],
            "integrations_changed": [],
            "description_changed": [],
            "newly_discovered_in_feed": [],
            "confirmed_published_in_docs": [],
        }

        added_ids = sorted(set(new_plugins) - set(old_plugins))
        removed_ids = sorted(set(old_plugins) - set(new_plugins))
        paired_old: Set[str] = set()
        paired_new: Set[str] = set()

        for old_id, new_id in renames.items():
            if old_id in removed_ids and new_id in added_ids:
                paired_old.add(old_id)
                paired_new.add(new_id)
                bucket["renamed"].append(f"{old_id}->{new_id}")
                events.append(
                    {
                        "event_type": "plugin_renamed",
                        "tier": tier,
                        "plugin_id": new_id,
                        "old_plugin_id": old_id,
                        "new_plugin_id": new_id,
                        "display_name": new_plugins[new_id]["display_name"],
                        "classification": "metadata_only_update",
                        "detected_at": now_iso,
                    }
                )

        for pid in added_ids:
            if pid in paired_new:
                continue
            entry = new_plugins[pid]
            in_docs = docs_available and _resolve_with_renames(pid, docs_ids, renames) is not None
            bucket["added"].append(pid)
            if in_docs:
                bucket["confirmed_published_in_docs"].append(pid)
                events.append(
                    {
                        "event_type": "plugin_added_docs_confirmed",
                        "publication_status": "confirmed_published_in_docs",
                        "classification": "confirmed_public_release",
                        "tier": tier,
                        "plugin_id": pid,
                        "display_name": entry["display_name"],
                        "version": entry["version"],
                        "description": entry["description"],
                        "capabilities": entry["capabilities"],
                        "integrations": entry["integrations"],
                        "detected_at": now_iso,
                    }
                )
            else:
                bucket["newly_discovered_in_feed"].append(pid)
                events.append(
                    {
                        "event_type": "plugin_added_feed_only",
                        "publication_status": "newly_discovered_in_feed",
                        "classification": "staged_feature",
                        "tier": tier,
                        "plugin_id": pid,
                        "display_name": entry["display_name"],
                        "version": entry["version"],
                        "description": entry["description"],
                        "capabilities": entry["capabilities"],
                        "integrations": entry["integrations"],
                        "note": "Observed in gstatic feed; not yet listed in /docs/marketplace/ catalog.",
                        "detected_at": now_iso,
                    }
                )

        for pid in removed_ids:
            if pid in paired_old:
                continue
            old_entry = old_plugins[pid]
            bucket["removed"].append(pid)
            events.append(
                {
                    "event_type": "plugin_removed",
                    "tier": tier,
                    "plugin_id": pid,
                    "display_name": old_entry["display_name"],
                    "version": old_entry["version"],
                    "classification": "metadata_only_update",
                    "detected_at": now_iso,
                }
            )

        for pid in sorted(set(old_plugins) & set(new_plugins)):
            old_e = old_plugins[pid]
            new_e = new_plugins[pid]
            if old_e.get("version") != new_e.get("version"):
                bucket["version_changed"].append(pid)
                events.append(
                    {
                        "event_type": "plugin_version_changed",
                        "tier": tier,
                        "plugin_id": pid,
                        "display_name": new_e["display_name"],
                        "old_version": old_e.get("version", ""),
                        "new_version": new_e.get("version", ""),
                        "classification": "metadata_only_update",
                        "detected_at": now_iso,
                    }
                )
            if old_e.get("capabilities", []) != new_e.get("capabilities", []):
                old_caps = set(old_e.get("capabilities") or [])
                new_caps = set(new_e.get("capabilities") or [])
                bucket["capabilities_changed"].append(pid)
                events.append(
                    {
                        "event_type": "plugin_capabilities_changed",
                        "tier": tier,
                        "plugin_id": pid,
                        "display_name": new_e["display_name"],
                        "added_capabilities": sorted(new_caps - old_caps),
                        "removed_capabilities": sorted(old_caps - new_caps),
                        "classification": "newly_documented_feature",
                        "detected_at": now_iso,
                    }
                )
            if old_e.get("integrations", []) != new_e.get("integrations", []):
                old_ints = set(old_e.get("integrations") or [])
                new_ints = set(new_e.get("integrations") or [])
                bucket["integrations_changed"].append(pid)
                events.append(
                    {
                        "event_type": "plugin_integrations_changed",
                        "tier": tier,
                        "plugin_id": pid,
                        "display_name": new_e["display_name"],
                        "added_integrations": sorted(new_ints - old_ints),
                        "removed_integrations": sorted(old_ints - new_ints),
                        "classification": "newly_documented_feature",
                        "detected_at": now_iso,
                    }
                )
            if old_e.get("description", "") != new_e.get("description", ""):
                bucket["description_changed"].append(pid)
                events.append(
                    {
                        "event_type": "plugin_description_changed",
                        "tier": tier,
                        "plugin_id": pid,
                        "display_name": new_e["display_name"],
                        "old_description": old_e.get("description", ""),
                        "new_description": new_e.get("description", ""),
                        "classification": "metadata_only_update",
                        "detected_at": now_iso,
                    }
                )

        return events, bucket

    def _events_to_cards(
        self,
        events: List[Dict[str, Any]],
        reconciliation: Dict[str, Any],
        now_iso: str,
    ) -> List[Dict[str, Any]]:
        cards: List[Dict[str, Any]] = []
        for ev in events:
            ev_type = ev["event_type"]
            pid = ev["plugin_id"]
            if ev_type == "plugin_added_feed_only":
                title = f"Antigravity Feed Plugin Discovered: {ev['display_name']}"
                summary = (
                    f"`{pid}` appeared in the live {ev['tier']} gstatic catalog "
                    f"(not yet confirmed in /docs/marketplace/; feed={reconciliation['feed_total']}, "
                    f"docs={reconciliation['docs_total']})."
                )
            elif ev_type in ("plugin_added_docs_confirmed", "plugin_confirmed_in_docs"):
                title = f"Antigravity Plugin Published in Docs: {ev['display_name']}"
                summary = f"`{pid}` is confirmed published in /docs/marketplace/ ({ev['tier']})."
            elif ev_type == "plugin_removed":
                title = f"Antigravity Plugin Removed: {ev['display_name']}"
                summary = f"`{pid}` was removed from the {ev['tier']} marketplace catalog."
            elif ev_type == "plugin_renamed":
                title = f"Antigravity Plugin Renamed: {ev['old_plugin_id']} -> {ev['new_plugin_id']}"
                summary = f"Official rename alias mapped `{ev['old_plugin_id']}` to `{ev['new_plugin_id']}`."
            elif ev_type == "plugin_version_changed":
                title = f"Antigravity Plugin Updated: {ev['display_name']} ({ev['new_version']})"
                summary = f"`{pid}` version changed `{ev['old_version']}` -> `{ev['new_version']}`."
            else:
                title = f"Antigravity Plugin Metadata Updated: {ev['display_name']}"
                summary = f"`{pid}` updated ({ev_type.replace('_', ' ')})."

            digest = hashlib.sha1(f"{ev_type}|{pid}|{now_iso}|{json.dumps(ev, sort_keys=True)}".encode("utf-8")).hexdigest()[:10]
            cards.append(
                {
                    "id": f"ag-mp-{ev_type}-{pid}-{digest}",
                    "category": "antigravity-marketplace",
                    "scanner": "antigravity-marketplace",
                    "event_type": ev_type,
                    "publication_status": ev.get("publication_status", ""),
                    "classification": ev.get("classification", "metadata_only_update"),
                    "title": title,
                    "summary": summary,
                    "plugin_id": pid,
                    "tier": ev.get("tier", ""),
                    "provider_slug": "google",
                    "provider_name": "Google",
                    "evidence": "gstatic.com/antigravity marketplace JSON vs /docs/marketplace/",
                    "detected_at": ev.get("detected_at", now_iso),
                    "links": [
                        {"label": "Antigravity Marketplace Docs", "url": self.docs_url},
                        {
                            "label": "Marketplace Catalog JSON",
                            "url": self.partner_url if ev.get("tier") == "partner" else self.official_url,
                        },
                    ],
                }
            )
        return cards

    def scan(self) -> Dict[str, Any]:
        """Run one conditional scan across official, partner, and docs catalogs."""
        now = self._now_fn()
        now_iso = _iso_utc(now)
        state = _load_state(self.state_path)

        prev_seeded = bool(state.get("seeded"))
        prev_official = state.get("official") if isinstance(state.get("official"), dict) else {}
        prev_partner = state.get("partner") if isinstance(state.get("partner"), dict) else {}
        prev_docs = state.get("docs") if isinstance(state.get("docs"), dict) else {}
        prev_health = state.get("health") if isinstance(state.get("health"), dict) else {}

        off_parsed, off_health, off_anomalies, off_updated = self._fetch_and_parse_feed(
            tier="official", url=self.official_url, prev_feed=prev_official, now=now
        )
        par_parsed, par_health, par_anomalies, par_updated = self._fetch_and_parse_feed(
            tier="partner", url=self.partner_url, prev_feed=prev_partner, now=now
        )
        docs_parsed, docs_health, docs_anomalies, docs_updated = self._fetch_and_parse_docs(
            prev_docs=prev_docs, now=now
        )

        all_anomalies = off_anomalies + par_anomalies + docs_anomalies
        subsources = {
            "official": off_health,
            "partner": par_health,
            "docs": docs_health,
        }

        effective_official = off_parsed["plugins"] if off_parsed is not None else dict(prev_official.get("plugins") or {})
        effective_partner = par_parsed["plugins"] if par_parsed is not None else dict(prev_partner.get("plugins") or {})
        effective_renames = (
            dict(off_parsed.get("renames") or {})
            if off_parsed is not None
            else dict(prev_official.get("renames") or {})
        )
        docs_available = docs_parsed is not None
        effective_docs = docs_parsed["plugins"] if docs_parsed is not None else (
            dict(prev_docs["plugins"]) if isinstance(prev_docs.get("plugins"), dict) and prev_docs.get("plugins") else None
        )
        docs_ids = set(effective_docs.keys()) if effective_docs is not None else set()

        events: List[Dict[str, Any]] = []
        changes: Dict[str, List[str]] = {
            "added": [],
            "removed": [],
            "renamed": [],
            "version_changed": [],
            "capabilities_changed": [],
            "integrations_changed": [],
            "description_changed": [],
            "newly_discovered_in_feed": [],
            "confirmed_published_in_docs": [],
        }

        seeded_this_run = False
        baseline_advanced = False

        if not prev_seeded:
            if off_parsed is not None and par_parsed is not None:
                seeded_this_run = True
                baseline_advanced = True
                state["seeded"] = True
                state["seeded_at"] = now_iso
                state["official"] = {
                    "plugins": {pid: _compact_plugin_for_state(e) for pid, e in off_parsed["plugins"].items()},
                    "count": off_parsed["count"],
                    "renames": off_parsed["renames"],
                    "bundles": off_parsed["bundles"],
                    "catalog_hash": off_parsed["catalog_hash"],
                    "etag": off_parsed.get("etag", ""),
                    "last_modified": off_parsed.get("last_modified", ""),
                    "seeded_at": now_iso,
                    "health": off_health,
                }
                state["partner"] = {
                    "plugins": {pid: _compact_plugin_for_state(e) for pid, e in par_parsed["plugins"].items()},
                    "count": par_parsed["count"],
                    "renames": par_parsed["renames"],
                    "bundles": par_parsed["bundles"],
                    "catalog_hash": par_parsed["catalog_hash"],
                    "etag": par_parsed.get("etag", ""),
                    "last_modified": par_parsed.get("last_modified", ""),
                    "seeded_at": now_iso,
                    "health": par_health,
                }
                if docs_parsed is not None:
                    state["docs"] = {
                        "plugins": _compact_docs_for_state(docs_parsed["plugins"]),
                        "count": docs_parsed["count"],
                        "catalog_hash": docs_parsed["catalog_hash"],
                        "etag": docs_parsed.get("etag", ""),
                        "last_modified": docs_parsed.get("last_modified", ""),
                        "seeded_at": now_iso,
                        "health": docs_health,
                    }
                else:
                    state["docs"] = {"health": docs_health}
                # Silent historical baseline seeding: always emit 0 alerts.
                events = []
            else:
                # Partial first run: preserve unseeded state so next healthy scan seeds cleanly.
                state["official"] = {**prev_official, "health": off_health}
                state["partner"] = {**prev_partner, "health": par_health}
                state["docs"] = {**prev_docs, "health": docs_health}
        else:
            prev_docs_ids = set((prev_docs.get("plugins") or {}).keys())
            docs_ready_for_confirmation = docs_available or bool(prev_docs_ids)

            if off_parsed is not None and off_updated:
                ev, bk = self._diff_tier(
                    tier="official",
                    old_plugins=dict(prev_official.get("plugins") or {}),
                    new_plugins=off_parsed["plugins"],
                    renames=effective_renames,
                    docs_ids=docs_ids,
                    docs_available=docs_ready_for_confirmation,
                    now_iso=now_iso,
                )
                events.extend(ev)
                for k, vals in bk.items():
                    changes[k].extend(vals)
                state["official"] = {
                    "plugins": {pid: _compact_plugin_for_state(e) for pid, e in off_parsed["plugins"].items()},
                    "count": off_parsed["count"],
                    "renames": off_parsed["renames"],
                    "bundles": off_parsed["bundles"],
                    "catalog_hash": off_parsed["catalog_hash"],
                    "etag": off_parsed.get("etag", ""),
                    "last_modified": off_parsed.get("last_modified", ""),
                    "seeded_at": str(prev_official.get("seeded_at") or state.get("seeded_at") or now_iso),
                    "health": off_health,
                }
                baseline_advanced = True
            else:
                state["official"] = {**prev_official, "health": off_health}

            if par_parsed is not None and par_updated:
                ev, bk = self._diff_tier(
                    tier="partner",
                    old_plugins=dict(prev_partner.get("plugins") or {}),
                    new_plugins=par_parsed["plugins"],
                    renames=effective_renames,
                    docs_ids=docs_ids,
                    docs_available=docs_ready_for_confirmation,
                    now_iso=now_iso,
                )
                events.extend(ev)
                for k, vals in bk.items():
                    changes[k].extend(vals)
                state["partner"] = {
                    "plugins": {pid: _compact_plugin_for_state(e) for pid, e in par_parsed["plugins"].items()},
                    "count": par_parsed["count"],
                    "renames": par_parsed["renames"],
                    "bundles": par_parsed["bundles"],
                    "catalog_hash": par_parsed["catalog_hash"],
                    "etag": par_parsed.get("etag", ""),
                    "last_modified": par_parsed.get("last_modified", ""),
                    "seeded_at": str(prev_partner.get("seeded_at") or state.get("seeded_at") or now_iso),
                    "health": par_health,
                }
                baseline_advanced = True
            else:
                state["partner"] = {**prev_partner, "health": par_health}

            if docs_parsed is not None and docs_updated:
                # Detect pre-existing feed-only plugins that just got published in /docs/marketplace/.
                already_added = set(changes["added"])
                combined_plugins = {**effective_partner, **effective_official}
                if prev_docs_ids:
                    newly_in_docs = sorted(set(docs_parsed["plugins"]) - prev_docs_ids)
                    for doc_id in newly_in_docs:
                        matched_feed_id = _resolve_with_renames(doc_id, set(combined_plugins), effective_renames)
                        if matched_feed_id and matched_feed_id not in already_added:
                            changes["confirmed_published_in_docs"].append(matched_feed_id)
                            entry = combined_plugins[matched_feed_id]
                            events.append(
                                {
                                    "event_type": "plugin_confirmed_in_docs",
                                    "publication_status": "confirmed_published_in_docs",
                                    "classification": "confirmed_public_release",
                                    "tier": entry["tier"],
                                    "plugin_id": matched_feed_id,
                                    "display_name": entry["display_name"],
                                    "version": entry["version"],
                                    "detected_at": now_iso,
                                }
                            )
                state["docs"] = {
                    "plugins": _compact_docs_for_state(docs_parsed["plugins"]),
                    "count": docs_parsed["count"],
                    "catalog_hash": docs_parsed["catalog_hash"],
                    "etag": docs_parsed.get("etag", ""),
                    "last_modified": docs_parsed.get("last_modified", ""),
                    "seeded_at": str(prev_docs.get("seeded_at") or state.get("seeded_at") or now_iso),
                    "health": docs_health,
                }
                baseline_advanced = True
            else:
                state["docs"] = {**prev_docs, "health": docs_health}

        reconciliation = reconcile_feed_and_docs(
            effective_official,
            effective_partner,
            effective_docs,
            renames=effective_renames,
            new_feed_ids=set(changes["added"]),
            docs_available=effective_docs is not None,
        )

        # Preserve sorted uniqueness across change buckets.
        for key in changes:
            changes[key] = sorted(set(changes[key]))

        observed_sig = hashlib.sha256(
            f"{off_health['current_observed_version']}|{par_health['current_observed_version']}|{docs_health['current_observed_version']}".encode("utf-8")
        ).hexdigest()[:12]
        processed_sig = hashlib.sha256(
            f"{off_health['last_successfully_processed_version']}|{par_health['last_successfully_processed_version']}|{docs_health['last_successfully_processed_version']}".encode("utf-8")
        ).hexdigest()[:12]
        any_error = next((sub["error_category"] for sub in subsources.values() if sub.get("error_category")), "")
        agg_ok = (off_parsed is not None) or (par_parsed is not None) or (docs_parsed is not None)
        agg_complete = (off_parsed is not None) and (par_parsed is not None) and (docs_parsed is not None)

        agg_health = _build_health_dict(
            prev_health=prev_health,
            now=now,
            ok=agg_ok,
            complete=agg_complete,
            observed_version=observed_sig if agg_ok else "",
            processed_version=processed_sig if baseline_advanced else str(prev_health.get("last_successfully_processed_version") or processed_sig),
            error_category=any_error,
            meaningful_change=bool(events),
            baseline_seeded_at=str(state.get("seeded_at") or ""),
            anomalies=all_anomalies,
            subsources=subsources,
        )

        state["health"] = agg_health
        state["last_reconciliation"] = reconciliation
        _save_state(self.state_path, state)

        cards = self._events_to_cards(events, reconciliation, now_iso) if not seeded_this_run else []
        counts = {
            "official": len(effective_official),
            "partner": len(effective_partner),
            "combined": len(set(effective_official) | set(effective_partner)),
            "docs": reconciliation["docs_total"] if reconciliation["docs_total"] is not None else 0,
            "feed_only": reconciliation["feed_only_count"] if reconciliation["feed_only_count"] is not None else 0,
            "docs_only": reconciliation["docs_only_count"] if reconciliation["docs_only_count"] is not None else 0,
        }
        return {
            "events": events,
            "cards": cards,
            "counts": counts,
            "reconciliation": reconciliation,
            "changes": changes,
            "seeded": seeded_this_run,
            "baseline_advanced": baseline_advanced,
            "health": agg_health,
        }

    def scan_cards(self) -> List[Dict[str, Any]]:
        """Convenience wrapper returning standardized ModelPulse card dicts."""
        return self.scan()["cards"]
