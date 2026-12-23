"""Google Cloud Quotas & Service Usage Metadata Intelligence (`data/gcp_quota_metadata.json`).

Captures structured, sanitized per-model quota metadata from authenticated Google Cloud APIs:
  - Cloud Quotas v1 (`cloudquotas.googleapis.com/v1/.../quotaInfos`)
  - Service Usage v1beta1 (`serviceusage.googleapis.com/v1beta1/.../consumerQuotaMetrics`)

Built-in safeguards:
  1. Historical snapshots: preserves per-model profile history & dated snapshots in `data/intelligence/gcp_quotas/`.
  2. Default vs. override separation: distinguishes `default_limit` from `effective_limit` and flags `has_project_override`.
  3. False-retirement prevention: never retires models unless all pages for their GCP service completed cleanly.
  4. Transparent similarity explanations: reports exact matched/differing endpoints, tiers, and metrics (and never claims identity).
  5. Privacy sanitization: strips GCP project IDs, project numbers, emails, and resource paths before persistence.
  6. Sanitized evidence preservation: saves sanitized raw metric snapshots under `data/intelligence/gcp_quotas/` for 90-day audit.
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import pathlib
import re
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Set, Tuple


REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
DATA_DIR = REPO_ROOT / "data"
QUOTA_METADATA_FILE = DATA_DIR / "gcp_quota_metadata.json"
QUOTA_FRESHNESS_FILE = DATA_DIR / "gcp_quota_freshness.json"
QUOTA_INTELLIGENCE_DIR = DATA_DIR / "intelligence" / "gcp_quotas"

_ENDPOINT_RULES: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("GenerateContent", re.compile(r"generate[_-]?content", re.I)),
    ("Batch", re.compile(r"\bbatch\b|batch[_-]|[_-]batch", re.I)),
    ("Live", re.compile(r"\blive\b|live[_-]|[_-]live|bidi", re.I)),
    ("EmbedContent", re.compile(r"embed", re.I)),
    ("Predict", re.compile(r"predict", re.I)),
    ("Decisions", re.compile(r"decision", re.I)),
    ("Music", re.compile(r"music|lyria", re.I)),
    ("Image", re.compile(r"image|imagen", re.I)),
    ("Video", re.compile(r"video|veo", re.I)),
    ("TTS", re.compile(r"\btts\b|text[_-]?to[_-]?speech", re.I)),
    ("STT", re.compile(r"\bstt\b|transcribe|speech[_-]?to[_-]?text", re.I)),
    ("Tuning", re.compile(r"tun(?:ing|ed)", re.I)),
    ("CountTokens", re.compile(r"count[_-]?token", re.I)),
    ("ContextCache", re.compile(r"cach(?:e|ed|ing)", re.I)),
)

_TIER_RULES: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("Free", re.compile(r"free[_-]?tier|\bfree\b", re.I)),
    ("Paid", re.compile(r"paid[_-]?tier", re.I)),
    ("PaidTier1", re.compile(r"(?:paid[_-]?)?tier[_-]?1\b", re.I)),
    ("PaidTier2", re.compile(r"(?:paid[_-]?)?tier[_-]?2\b", re.I)),
    ("PaidTier3", re.compile(r"(?:paid[_-]?)?tier[_-]?3\b", re.I)),
    ("Priority", re.compile(r"priority", re.I)),
    ("Flex", re.compile(r"\bflex\b|off[_-]?peak", re.I)),
    ("Enterprise", re.compile(r"enterprise", re.I)),
)

_TOKEN_TYPE_RULES: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("input", re.compile(r"(?<![a-z0-9])input(?![a-z0-9])|prompt", re.I)),
    ("output", re.compile(r"(?<![a-z0-9])output(?![a-z0-9])|completion|candidate", re.I)),
    ("cached", re.compile(r"cach(?:e|ed|ing)", re.I)),
    ("image", re.compile(r"image|imagen", re.I)),
    ("video", re.compile(r"video|veo", re.I)),
    ("audio", re.compile(r"audio|speech|voice|music|lyria|tts|stt|transcribe", re.I)),
    ("search", re.compile(r"grounding|search", re.I)),
)

_SERVING_MODE_RULES: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("batch", re.compile(r"\bbatch\b|batch[_-]|[_-]batch", re.I)),
    ("priority", re.compile(r"priority", re.I)),
    ("flex", re.compile(r"\bflex\b|off[_-]?peak", re.I)),
    ("live", re.compile(r"\blive\b|live[_-]|[_-]live|bidi|websocket|webrtc", re.I)),
    ("free", re.compile(r"free[_-]?tier|\bfree\b", re.I)),
    ("paid", re.compile(r"paid[_-]?tier|tier[_-]?[123]\b", re.I)),
    ("enterprise", re.compile(r"enterprise", re.I)),
)

_PROJECT_PATH_RE = re.compile(r"\bprojects/[A-Za-z0-9._-]+\b")
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_BEARER_TOKEN_RE = re.compile(r"(?i)\b(bearer\s+)[A-Za-z0-9._~+/=-]{8,}")
_SECRET_KV_RE = re.compile(
    r"(?i)\b(access_token|refresh_token|client_secret|private_key|api[_-]?key|x-api-key|token|key)\s*[:=]\s*['\"]?[A-Za-z0-9._~+/=-]{6,}['\"]?"
)
_KNOWN_TOKEN_PREFIX_RE = re.compile(
    r"\b(?:ya29\.[A-Za-z0-9._-]+|AIza[0-9A-Za-z_-]{12,}|sk-[A-Za-z0-9_-]{12,}|xai-[A-Za-z0-9_-]{12,}|gh[pousr]_[A-Za-z0-9]{12,})\b"
)


def sanitize_quota_text(value: Any, project_id: str = "") -> str:
    """Strip GCP project IDs, project numbers, emails, and credentials from strings before saving."""
    if value is None:
        return ""
    s = str(value).strip()
    if not s:
        return ""
    s = _PROJECT_PATH_RE.sub("projects/<redacted>", s)
    s = _EMAIL_RE.sub("<redacted-email>", s)
    s = _BEARER_TOKEN_RE.sub(r"\1<redacted-token>", s)
    s = _SECRET_KV_RE.sub(r"\1=<redacted>", s)
    s = _KNOWN_TOKEN_PREFIX_RE.sub("<redacted-token>", s)
    if project_id and len(project_id.strip()) >= 4:
        s = re.sub(re.escape(project_id.strip()), "<redacted-project>", s, flags=re.I)
    return s


def sanitize_quota_error(exc_or_msg: Any, project_id: str = "", max_len: int = 200) -> str:
    """Return a concise, credential-free error message safe for source_health persistence."""
    if exc_or_msg is None:
        return ""
    if isinstance(exc_or_msg, BaseException):
        code = getattr(exc_or_msg, "code", None)
        reason = getattr(exc_or_msg, "reason", None)
        if code is not None:
            raw = f"{type(exc_or_msg).__name__} HTTP {code}: {reason or exc_or_msg}"
        else:
            raw = f"{type(exc_or_msg).__name__}: {exc_or_msg}"
    else:
        raw = str(exc_or_msg)
    cleaned = re.sub(r"\s+", " ", sanitize_quota_text(raw, project_id=project_id)).strip()
    if len(cleaned) > max_len:
        cleaned = cleaned[: max_len - 3].rstrip() + "..."
    return cleaned


def sanitize_quota_object(obj: Any, project_id: str = "") -> Any:
    """Recursively sanitize any nested JSON structure so no project/account identifiers leak."""
    if isinstance(obj, str):
        return sanitize_quota_text(obj, project_id=project_id)
    if isinstance(obj, list):
        return [sanitize_quota_object(x, project_id=project_id) for x in obj]
    if isinstance(obj, dict):
        out: Dict[str, Any] = {}
        for k, v in obj.items():
            # Drop any consumer/admin override metadata objects that may carry account IDs/emails
            if str(k) in ("consumerOverride", "adminOverride", "producerOverride", "contactEmail"):
                continue
            out[str(k)] = sanitize_quota_object(v, project_id=project_id)
        return out
    return obj


def _clean_model_id(raw: Any) -> str:
    if not isinstance(raw, str):
        return ""
    v = raw.strip().lower().removeprefix("models/")
    if not v or v in {"*", "default"}:
        return ""
    return v


def _clean_limit(val: Any) -> str:
    if val is None or val == "":
        return ""
    return str(val).strip()


def classify_limit_kind(metric: str, quota_id: str, unit: str) -> str:
    """Classify a quota metric's rate dimension strictly from metric/quotaId/unit strings."""
    blob = f"{metric} {quota_id} {unit}".lower()
    is_token = "token" in blob
    is_req = "request" in blob or "query" in blob or "queries" in blob or (
        not is_token and ("1/min" in blob or "1/d" in blob or "/min/" in blob or "/d/" in blob)
    )
    if "concurrent" in blob or "concurrency" in blob or "active_session" in blob:
        return "Concurrency"
    if "per_minute" in blob or "perminute" in blob or "/min" in blob:
        return "TPM" if is_token else ("RPM" if is_req else "PerMin")
    if "per_day" in blob or "perday" in blob or "/d/" in blob or blob.endswith("/d"):
        return "TPD" if is_token else ("RPD" if is_req else "PerDay")
    if is_token:
        return "Tokens"
    if is_req:
        return "Requests"
    return "Other"


def classify_endpoints(texts: Iterable[str]) -> List[str]:
    joined = "\n".join(t for t in texts if t)
    return [label for label, pat in _ENDPOINT_RULES if pat.search(joined)]


def classify_tiers(texts: Iterable[str]) -> List[str]:
    joined = "\n".join(t for t in texts if t)
    return [label for label, pat in _TIER_RULES if pat.search(joined)]


def classify_token_types(texts: Iterable[str]) -> List[str]:
    joined = "\n".join(t for t in texts if t)
    return [label for label, pat in _TOKEN_TYPE_RULES if pat.search(joined)]


def classify_serving_modes(texts: Iterable[str]) -> List[str]:
    joined = "\n".join(t for t in texts if t)
    return [label for label, pat in _SERVING_MODE_RULES if pat.search(joined)]


def _record_raw_entry(
    accumulator: Dict[str, List[Dict[str, Any]]],
    *,
    model_id: str,
    service: str,
    metric: str,
    quota_id: str,
    display_name: str,
    unit: str,
    default_limit: str,
    effective_limit: str,
    has_project_override: bool,
    locations: Sequence[str],
    project_id: str = "",
    refresh_interval: str = "",
) -> None:
    clean_mid = _clean_model_id(model_id)
    if not clean_mid:
        return
    clean_locs = sorted({str(loc).strip().lower() for loc in locations if str(loc).strip()}) or ["global"]
    accumulator.setdefault(clean_mid, []).append(
        {
            "service": service,
            "metric": sanitize_quota_text(metric, project_id=project_id),
            "quota_id": sanitize_quota_text(quota_id, project_id=project_id),
            "display_name": sanitize_quota_text(display_name, project_id=project_id),
            "unit": sanitize_quota_text(unit, project_id=project_id),
            "default_limit": _clean_limit(default_limit),
            "effective_limit": _clean_limit(effective_limit),
            "has_project_override": bool(has_project_override),
            "locations": clean_locs,
            "refresh_interval": sanitize_quota_text(refresh_interval, project_id=project_id),
        }
    )


def collect_quota_metadata_from_json(
    doc: Any,
    service_name: str,
    accumulator: Dict[str, List[Dict[str, Any]]],
    *,
    project_id: str = "",
) -> int:
    """Extract sanitized per-model quota entries from Cloud Quotas v1 or Service Usage v1beta1 JSON.

    Returns the number of raw dimension rows captured.
    """
    if not isinstance(doc, dict):
        return 0
    captured = 0

    # 1. Cloud Quotas API v1 (`quotaInfos`)
    for qi in doc.get("quotaInfos") or []:
        if not isinstance(qi, dict):
            continue
        metric = str(qi.get("metric") or "")
        quota_id = str(qi.get("quotaId") or "")
        display_name = str(qi.get("quotaDisplayName") or qi.get("metricDisplayName") or "")
        unit = str(qi.get("metricUnit") or "")
        refresh = str(qi.get("refreshInterval") or "")
        for di in qi.get("dimensionsInfos") or []:
            if not isinstance(di, dict):
                continue
            dims = di.get("dimensions") if isinstance(di.get("dimensions"), dict) else {}
            model_id = dims.get("base_model") or dims.get("model") or ""
            if not model_id:
                continue
            locs: List[str] = []
            if dims.get("location"):
                locs.append(str(dims["location"]))
            if dims.get("region"):
                locs.append(str(dims["region"]))
            for ap in di.get("applicableLocations") or []:
                if isinstance(ap, str) and ap.strip():
                    locs.append(ap.strip())
            details = di.get("details") if isinstance(di.get("details"), dict) else {}
            val = _clean_limit(details.get("value"))
            _record_raw_entry(
                accumulator,
                model_id=model_id,
                service=service_name,
                metric=metric,
                quota_id=quota_id,
                display_name=display_name,
                unit=unit,
                default_limit=val,
                effective_limit=val,
                has_project_override=False,
                locations=locs or ["global"],
                project_id=project_id,
                refresh_interval=refresh,
            )
            captured += 1

    # 2. Service Usage API v1beta1 (`metrics` -> `consumerQuotaLimits` -> `quotaBuckets`)
    for m_obj in doc.get("metrics") or []:
        if not isinstance(m_obj, dict):
            continue
        metric = str(m_obj.get("metric") or "")
        display_name = str(m_obj.get("displayName") or "")
        for lim in m_obj.get("consumerQuotaLimits") or []:
            if not isinstance(lim, dict):
                continue
            lim_metric = str(lim.get("metric") or metric)
            unit = str(lim.get("unit") or "")
            lim_name = str(lim.get("name") or "")
            quota_id = lim_name.split("/limits/", 1)[-1] if "/limits/" in lim_name else ""
            for bucket in lim.get("quotaBuckets") or []:
                if not isinstance(bucket, dict):
                    continue
                dims = bucket.get("dimensions") if isinstance(bucket.get("dimensions"), dict) else {}
                model_id = dims.get("base_model") or dims.get("model") or ""
                if not model_id:
                    continue
                loc = str(dims.get("location") or dims.get("region") or "global")
                eff = _clean_limit(bucket.get("effectiveLimit"))
                dflt = _clean_limit(bucket.get("defaultLimit"))
                has_override = bool(
                    bucket.get("consumerOverride")
                    or bucket.get("adminOverride")
                    or (dflt and eff and dflt != eff)
                )
                _record_raw_entry(
                    accumulator,
                    model_id=model_id,
                    service=service_name,
                    metric=lim_metric,
                    quota_id=quota_id,
                    display_name=display_name,
                    unit=unit,
                    default_limit=dflt,
                    effective_limit=eff or dflt,
                    has_project_override=has_override,
                    locations=[loc],
                    project_id=project_id,
                )
                captured += 1

    return captured


def build_model_quota_profiles(
    accumulator: Mapping[str, Sequence[Mapping[str, Any]]],
    *,
    now_iso: str,
) -> Dict[str, Dict[str, Any]]:
    """Aggregate raw dimension rows into compact, deterministic per-model quota profiles."""
    profiles: Dict[str, Dict[str, Any]] = {}
    for model_id, rows in sorted(accumulator.items()):
        if not rows:
            continue
        services: Set[str] = set()
        regions: Set[str] = set()
        label_texts: List[str] = []
        any_override = False
        grouped: Dict[Tuple[str, str, str, str, str, str, bool], Dict[str, Any]] = {}
        for r in rows:
            svc = str(r.get("service") or "")
            metric = str(r.get("metric") or "")
            qid = str(r.get("quota_id") or "")
            unit = str(r.get("unit") or "")
            dflt = str(r.get("default_limit") or "")
            eff = str(r.get("effective_limit") or "")
            has_ov = bool(r.get("has_project_override"))
            disp = str(r.get("display_name") or "")
            locs = list(r.get("locations") or ([r["location"]] if r.get("location") else ["global"]))
            if svc:
                services.add(svc)
            for loc in locs:
                if loc:
                    regions.add(str(loc))
            if has_ov:
                any_override = True
            label_texts.extend([metric, qid, disp])

            key = (svc, metric, qid, unit, dflt, eff, has_ov)
            entry = grouped.get(key)
            if entry is None:
                entry = {
                    "service": svc,
                    "metric": metric,
                    "quota_id": qid,
                    "display_name": disp,
                    "unit": unit,
                    "kind": classify_limit_kind(metric, qid, unit),
                    "default_limit": dflt,
                    "effective_limit": eff,
                    "has_project_override": has_ov,
                    "_regions": set(),
                }
                grouped[key] = entry
            elif disp and not entry["display_name"]:
                entry["display_name"] = disp
            entry["_regions"].update(str(x) for x in locs if x)

        metrics_list: List[Dict[str, Any]] = []
        for k in sorted(grouped.keys()):
            item = grouped[k]
            reg_sorted = sorted(item.pop("_regions"))
            item["region_count"] = len(reg_sorted)
            item["regions"] = reg_sorted[:15]
            metrics_list.append(item)

        reg_all = sorted(regions)
        limit_kinds = sorted({str(m.get("kind") or "") for m in metrics_list if m.get("kind")})
        profiles[model_id] = {
            "first_seen_at": now_iso,
            "last_seen_at": now_iso,
            "services": sorted(services),
            "endpoints": classify_endpoints(label_texts),
            "tiers": classify_tiers(label_texts),
            "limit_kinds": limit_kinds,
            "token_types": classify_token_types(label_texts),
            "serving_modes": classify_serving_modes(label_texts),
            "has_project_overrides": any_override,
            "region_count": len(reg_all),
            "regions": reg_all[:25],
            "metric_count": len(metrics_list),
            "metrics": metrics_list[:80],
        }
    return profiles


def _metric_limit_map(entry: Mapping[str, Any]) -> Dict[str, Tuple[str, str]]:
    out: Dict[str, Tuple[str, str]] = {}
    for m in entry.get("metrics") or []:
        if not isinstance(m, dict):
            continue
        mkey = f"{m.get('service','')}|{m.get('metric','')}|{m.get('quota_id','')}|{m.get('unit','')}"
        dflt = str(m.get("default_limit") or "")
        eff = str(m.get("effective_limit") or "")
        if dflt or eff:
            out[mkey] = (dflt, eff)
    return out


def _compact_history_point(entry: Mapping[str, Any], ts: str) -> Dict[str, Any]:
    return {
        "observed_at": ts,
        "services": list(entry.get("services") or []),
        "endpoints": list(entry.get("endpoints") or []),
        "tiers": list(entry.get("tiers") or []),
        "region_count": int(entry.get("region_count") or 0),
        "metric_count": int(entry.get("metric_count") or 0),
    }


def merge_and_diff_quota_store(
    prev_store: Mapping[str, Any],
    live_profiles: Mapping[str, Dict[str, Any]],
    *,
    source_mode: str,
    now_iso: str,
    complete_services: Optional[Set[str]] = None,
    allow_retirement: bool = True,
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Merge live quota profiles into the historical store and return `(new_store, new_changes)`.

    Safeguards:
      - Preserves immutable `first_seen_at` and rolling per-model `history` (last 10 distinct states).
      - False-retirement prevention: a previously live model is ONLY moved to `retired_models` when
        EVERY GCP service it belonged to completed cleanly in `complete_services`. Otherwise, the
        previous model record is carried forward untouched so API failures/truncation never look like removals.
    """
    prev_models = prev_store.get("models") if isinstance(prev_store.get("models"), dict) else {}
    prev_retired = dict(prev_store.get("retired_models") or {}) if isinstance(prev_store.get("retired_models"), dict) else {}
    prev_changes = list(prev_store.get("changes") or []) if isinstance(prev_store.get("changes"), list) else []
    is_seed = len(prev_models) == 0

    merged_models: Dict[str, Dict[str, Any]] = {}
    new_changes: List[Dict[str, Any]] = []

    for mid, prof in sorted(live_profiles.items()):
        entry = dict(prof)
        if mid in prev_models and isinstance(prev_models[mid], dict):
            old = prev_models[mid]
            entry["first_seen_at"] = str(old.get("first_seen_at") or now_iso)
            history = list(old.get("history") or [])
            if not history:
                history.append(_compact_history_point(old, str(old.get("last_seen_at") or entry["first_seen_at"])))

            changed_this_model = False
            old_tiers = list(old.get("tiers") or [])
            new_tiers = list(entry.get("tiers") or [])
            if old_tiers != new_tiers:
                changed_this_model = True
                new_changes.append(
                    {
                        "detected_at": now_iso,
                        "type": "tiers_changed",
                        "model": mid,
                        "before": old_tiers,
                        "after": new_tiers,
                    }
                )
            old_eps = list(old.get("endpoints") or [])
            new_eps = list(entry.get("endpoints") or [])
            if old_eps != new_eps:
                changed_this_model = True
                new_changes.append(
                    {
                        "detected_at": now_iso,
                        "type": "endpoints_changed",
                        "model": mid,
                        "before": old_eps,
                        "after": new_eps,
                    }
                )
            old_lims = _metric_limit_map(old)
            new_lims = _metric_limit_map(entry)
            changed_lims = [
                {
                    "metric_key": mk,
                    "before_default": old_lims[mk][0],
                    "after_default": new_lims[mk][0],
                    "before_effective": old_lims[mk][1],
                    "after_effective": new_lims[mk][1],
                }
                for mk in sorted(set(old_lims) & set(new_lims))
                if old_lims[mk] != new_lims[mk]
            ]
            if changed_lims:
                changed_this_model = True
                new_changes.append(
                    {
                        "detected_at": now_iso,
                        "type": "limits_changed",
                        "model": mid,
                        "diffs": changed_lims,
                    }
                )
            old_regs = list(old.get("regions") or [])
            new_regs = list(entry.get("regions") or [])
            if old_regs and new_regs and old_regs != new_regs:
                changed_this_model = True
                new_changes.append(
                    {
                        "detected_at": now_iso,
                        "type": "regions_changed",
                        "model": mid,
                        "before": old_regs,
                        "after": new_regs,
                        "added_regions": sorted(set(new_regs) - set(old_regs)),
                        "removed_regions": sorted(set(old_regs) - set(new_regs)),
                    }
                )
            for dim_field, ch_type in (
                ("limit_kinds", "limit_kinds_changed"),
                ("serving_modes", "serving_modes_changed"),
                ("token_types", "token_types_changed"),
            ):
                if dim_field in old and dim_field in entry:
                    ov = list(old.get(dim_field) or [])
                    nv = list(entry.get(dim_field) or [])
                    if ov != nv:
                        changed_this_model = True
                        new_changes.append(
                            {
                                "detected_at": now_iso,
                                "type": ch_type,
                                "model": mid,
                                "before": ov,
                                "after": nv,
                            }
                        )
            if changed_this_model:
                history.append(_compact_history_point(entry, now_iso))
            entry["history"] = history[-10:]
        else:
            if mid in prev_retired and isinstance(prev_retired[mid], dict):
                old_ret = prev_retired.pop(mid)
                entry["first_seen_at"] = str(old_ret.get("first_seen_at") or now_iso)
                hist = list(old_ret.get("history") or [])
                hist.append(_compact_history_point(entry, now_iso))
                entry["history"] = hist[-10:]
            else:
                entry["history"] = [_compact_history_point(entry, now_iso)]
            if not is_seed:
                new_changes.append(
                    {
                        "detected_at": now_iso,
                        "type": "model_added",
                        "model": mid,
                        "services": entry.get("services") or [],
                        "endpoints": entry.get("endpoints") or [],
                        "tiers": entry.get("tiers") or [],
                        "metric_count": entry.get("metric_count") or 0,
                    }
                )
        merged_models[mid] = entry

    # False-retirement prevention: only retire a model if retirement is permitted,
    # completeness checks passed (non-empty complete_services when specified), and
    # every GCP service the model lived on polled completely.
    for old_mid, old_entry in prev_models.items():
        if old_mid in live_profiles or not isinstance(old_entry, dict):
            continue
        old_svcs = set(old_entry.get("services") or [])
        if not allow_retirement:
            can_retire = False
        elif complete_services is None:
            can_retire = bool(live_profiles)
        else:
            can_retire = bool(complete_services) and bool(old_svcs) and old_svcs.issubset(complete_services)
        if not can_retire:
            # Keep previous entry alive until its service polls cleanly
            merged_models[old_mid] = dict(old_entry)
            continue
        ret = dict(old_entry)
        ret["removed_at"] = now_iso
        prev_retired[old_mid] = ret
        if not is_seed:
            new_changes.append(
                {
                    "detected_at": now_iso,
                    "type": "model_removed",
                    "model": old_mid,
                    "services": old_entry.get("services") or [],
                    "endpoints": old_entry.get("endpoints") or [],
                    "tiers": old_entry.get("tiers") or [],
                }
            )

    combined_changes = (prev_changes + new_changes)[-250:]
    new_store = {
        "schema_version": 2,
        "updated_at": now_iso,
        "source_mode": source_mode,
        "complete_services": sorted(complete_services) if complete_services is not None else [],
        "model_count": len(merged_models),
        "models": merged_models,
        "retired_models": prev_retired,
        "changes": combined_changes,
    }
    return new_store, new_changes


def summarize_model_quota_evidence(model_id: str, profile: Optional[Mapping[str, Any]]) -> str:
    """Return a concise, strictly factual single-line evidence summary for a model's quota profile."""
    if not isinstance(profile, Mapping):
        return f"+ base_model:{model_id}"
    parts: List[str] = []
    svcs = profile.get("services") or []
    if svcs:
        parts.append(", ".join(svcs))
    eps = profile.get("endpoints") or []
    if eps:
        parts.append(f"endpoints: {', '.join(eps)}")
    tiers = profile.get("tiers") or []
    if tiers:
        parts.append(f"tiers: {', '.join(tiers)}")
    mc = int(profile.get("metric_count") or 0)
    if mc:
        parts.append(f"{mc} metric(s)")
    if not parts:
        return f"+ base_model:{model_id}"
    return f"+ base_model:{model_id} [{' | '.join(parts)}]"


def find_similar_quota_profiles(
    target_model: str,
    models_map: Mapping[str, Mapping[str, Any]],
    *,
    top_k: int = 5,
) -> List[Dict[str, Any]]:
    """Compare a model's quota signature against known models with explicit attribute explanations.

    Note: Quota profile similarity indicates shared provisioning structure only; it never
    establishes model identity, intelligence, or architecture.
    """
    target = models_map.get(target_model)
    if not isinstance(target, Mapping):
        return []

    def _sig_parts(entry: Mapping[str, Any]) -> Tuple[Set[str], Set[str], Set[str]]:
        eps = set(entry.get("endpoints") or [])
        tiers = set(entry.get("tiers") or [])
        metrics = {
            f"{m.get('metric','')}|{m.get('unit','')}"
            for m in (entry.get("metrics") or [])
            if isinstance(m, dict) and m.get("metric")
        }
        return eps, tiers, metrics

    t_eps, t_tiers, t_metrics = _sig_parts(target)
    t_all = {f"e:{x}" for x in t_eps} | {f"t:{x}" for x in t_tiers} | {f"m:{x}" for x in t_metrics}
    if not t_all:
        return []

    scored: List[Tuple[float, str, Dict[str, Any]]] = []
    for mid, entry in models_map.items():
        if mid == target_model or not isinstance(entry, Mapping):
            continue
        o_eps, o_tiers, o_metrics = _sig_parts(entry)
        o_all = {f"e:{x}" for x in o_eps} | {f"t:{x}" for x in o_tiers} | {f"m:{x}" for x in o_metrics}
        if not o_all:
            continue
        inter = len(t_all & o_all)
        union = len(t_all | o_all)
        score = round(inter / union, 4) if union else 0.0
        if score > 0:
            scored.append(
                (
                    score,
                    mid,
                    {
                        "model": mid,
                        "similarity": score,
                        "shared_features": inter,
                        "matched_endpoints": sorted(t_eps & o_eps),
                        "matched_tiers": sorted(t_tiers & o_tiers),
                        "matched_metric_count": len(t_metrics & o_metrics),
                        "only_in_target_metrics": sorted(t_metrics - o_metrics)[:6],
                        "only_in_candidate_metrics": sorted(o_metrics - t_metrics)[:6],
                        "metric_count": entry.get("metric_count") or 0,
                        "caveat": "Shared quota configuration only; does not establish model identity or capabilities.",
                    },
                )
            )
    scored.sort(key=lambda row: (-row[0], row[1]))
    return [row[2] for row in scored[:top_k]]


def load_quota_metadata_store(path: Optional[pathlib.Path] = None) -> Dict[str, Any]:
    target = path if path is not None else QUOTA_METADATA_FILE
    if target.is_file():
        data = json.loads(target.read_text(encoding="utf-8"))
        if not isinstance(data, dict):
            raise ValueError("Invalid quota metadata store; refusing reset")
        return data
    return {}


def save_quota_metadata_store(store: Mapping[str, Any], path: Optional[pathlib.Path] = None) -> None:
    from tracker.health import timestamp
    from tracker.state import exclusive, replace_text
    target = path if path is not None else QUOTA_METADATA_FILE
    with exclusive(target):
        current = load_quota_metadata_store(target)
        latest = timestamp(current.get("updated_at"))
        proposed = timestamp(store.get("updated_at"))
        if latest and (not proposed or proposed < latest or (latest == proposed and current != store)):
            raise ValueError("Stale quota metadata update")
        replace_text(target, json.dumps(store, indent=2, sort_keys=True))


def save_sanitized_evidence_snapshot(
    store: Mapping[str, Any],
    *,
    now_iso: str,
    evidence_dir: Optional[pathlib.Path] = None,
) -> Optional[pathlib.Path]:
    """Write a dated, sanitized snapshot under `data/intelligence/gcp_quotas/` for 90-day audit retention."""
    try:
        out_dir = evidence_dir if evidence_dir is not None else QUOTA_INTELLIGENCE_DIR
        out_dir.mkdir(parents=True, exist_ok=True)
        stamp = re.sub(r"[^0-9T]", "", now_iso[:19]).replace("T", "_") or "snapshot"
        out_path = out_dir / f"gcp_quotas_{stamp}.json"
        from tracker.state import replace_text
        replace_text(out_path, json.dumps(store, indent=2, sort_keys=True))
        # Keep the directory bounded to the latest 30 snapshots
        snaps = sorted(out_dir.glob("gcp_quotas_*.json"))
        for old in snaps[:-30]:
            try:
                old.unlink()
            except OSError:
                pass
        return out_path
    except Exception:
        return None


def load_quota_freshness_store(path: Optional[pathlib.Path] = None) -> Dict[str, Any]:
    """Load lightweight per-model freshness tracking (separate from the large metadata store)."""
    target = path if path is not None else QUOTA_FRESHNESS_FILE
    if target.is_file():
        try:
            data = json.loads(target.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except Exception:
            return {}
    return {}


def save_quota_freshness_store(
    freshness: Mapping[str, Any],
    path: Optional[pathlib.Path] = None,
) -> None:
    """Atomically persist lightweight quota freshness without rewriting gcp_quota_metadata.json."""
    from tracker.state import exclusive, replace_text

    target = path if path is not None else QUOTA_FRESHNESS_FILE
    target.parent.mkdir(parents=True, exist_ok=True)
    with exclusive(target):
        replace_text(target, json.dumps(freshness, indent=2, sort_keys=True))


def update_quota_freshness(
    prev_freshness: Mapping[str, Any],
    *,
    now_iso: str,
    complete_services: Iterable[str],
    live_models_by_service: Mapping[str, Iterable[str]],
    poll_succeeded: bool,
    last_structural_change_at: Optional[str] = None,
) -> Dict[str, Any]:
    """Return an updated lightweight freshness store distinguishing poll, presence, and structural change.

    Models present in any successfully polled service have their `last_confirmed_present` updated
    to `now_iso`. Models belonging to services that did NOT complete cleanly retain their prior
    `last_confirmed_present` timestamp untouched.
    """
    complete_sorted = sorted({str(s) for s in complete_services if s})
    svc_confirmed = dict(prev_freshness.get("service_last_confirmed_at") or {}) if isinstance(prev_freshness.get("service_last_confirmed_at"), dict) else {}
    for svc in complete_sorted:
        svc_confirmed[svc] = now_iso

    prev_models_map = prev_freshness.get("models") if isinstance(prev_freshness.get("models"), dict) else {}
    models_out: Dict[str, Dict[str, Any]] = {
        str(mid): dict(rec)
        for mid, rec in prev_models_map.items()
        if isinstance(rec, dict)
    }

    live_svcs_by_model: Dict[str, Set[str]] = {}
    for svc, mids in live_models_by_service.items():
        if not svc:
            continue
        for mid in mids:
            clean = _clean_model_id(mid)
            if clean:
                live_svcs_by_model.setdefault(clean, set()).add(str(svc))

    for mid, svcs in sorted(live_svcs_by_model.items()):
        models_out[mid] = {
            "last_confirmed_present": now_iso,
            "services": sorted(svcs),
        }

    prev_last_poll = prev_freshness.get("last_successful_source_poll")
    last_poll = now_iso if poll_succeeded else prev_last_poll
    last_change = last_structural_change_at or prev_freshness.get("last_structural_change")

    return {
        "schema_version": 1,
        "last_successful_source_poll": last_poll,
        "last_structural_change": last_change,
        "complete_services": complete_sorted if complete_sorted else list(prev_freshness.get("complete_services") or []),
        "service_last_confirmed_at": svc_confirmed,
        "active_model_count": len(live_svcs_by_model) if poll_succeeded else int(prev_freshness.get("active_model_count") or 0),
        "models": models_out,
    }


def get_model_quota_freshness(
    model_id: str,
    *,
    metadata_store: Optional[Mapping[str, Any]] = None,
    freshness_store: Optional[Mapping[str, Any]] = None,
    source_health: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Any]:
    """Report distinct freshness timestamps for a model without conflating historical presence with live poll confirmation.

    Returns:
      - first_observed: earliest timestamp the model was recorded in quota metadata
      - last_confirmed_present: latest timestamp the model was confirmed present in a live quota response
      - last_structural_change: latest structural change timestamp for this model (and store_last_structural_change)
      - last_successful_source_poll: latest successful vertex-ai-quotas source poll timestamp
      - present_in_latest_successful_poll: True/False when freshness confirmation is available, else None
    """
    mid = _clean_model_id(model_id)
    meta = metadata_store if metadata_store is not None else load_quota_metadata_store()
    fresh = freshness_store if freshness_store is not None else load_quota_freshness_store()
    models_meta = meta.get("models") if isinstance(meta.get("models"), dict) else {}
    retired_meta = meta.get("retired_models") if isinstance(meta.get("retired_models"), dict) else {}

    entry = models_meta.get(mid)
    status = "active" if isinstance(entry, dict) else ("retired" if isinstance(retired_meta.get(mid), dict) else "unknown")
    if not isinstance(entry, dict) and status == "retired":
        entry = retired_meta.get(mid)

    first_observed: Optional[str] = None
    last_structural_change: Optional[str] = None
    services: List[str] = []
    if isinstance(entry, dict):
        first_observed = entry.get("first_seen_at") or None
        services = list(entry.get("services") or [])
        hist = entry.get("history") if isinstance(entry.get("history"), list) else []
        if status == "retired" and entry.get("removed_at"):
            last_structural_change = entry.get("removed_at")
        elif hist and isinstance(hist[-1], dict) and hist[-1].get("observed_at"):
            last_structural_change = hist[-1].get("observed_at")
        else:
            last_structural_change = entry.get("first_seen_at") or meta.get("updated_at")

    store_last_structural_change = meta.get("updated_at") or fresh.get("last_structural_change")

    fresh_models = fresh.get("models") if isinstance(fresh.get("models"), dict) else {}
    fresh_rec = fresh_models.get(mid) if isinstance(fresh_models.get(mid), dict) else None
    last_confirmed_present: Optional[str] = fresh_rec.get("last_confirmed_present") if fresh_rec else None
    if fresh_rec and not services:
        services = list(fresh_rec.get("services") or [])

    last_successful_source_poll: Optional[str] = fresh.get("last_successful_source_poll") or None
    if isinstance(source_health, Mapping) and source_health.get("last_success_at"):
        from tracker.health import timestamp as _parse_ts

        h_ts = _parse_ts(source_health.get("last_success_at"))
        f_ts = _parse_ts(last_successful_source_poll)
        if h_ts and (not f_ts or h_ts > f_ts):
            last_successful_source_poll = str(source_health.get("last_success_at"))

    present_in_latest: Optional[bool] = None
    if last_successful_source_poll:
        from tracker.health import timestamp as _parse_ts

        poll_ts = _parse_ts(last_successful_source_poll)
        conf_ts = _parse_ts(last_confirmed_present)
        if poll_ts is not None:
            if conf_ts is not None and conf_ts >= poll_ts:
                present_in_latest = True
            elif fresh.get("last_successful_source_poll"):
                # Freshness store recorded a complete successful poll, and this model was not confirmed in it
                svc_conf = fresh.get("service_last_confirmed_at") if isinstance(fresh.get("service_last_confirmed_at"), dict) else {}
                svc_times = [_parse_ts(svc_conf.get(s)) for s in services]
                if services and all(t is not None and t >= poll_ts for t in svc_times):
                    present_in_latest = False
                elif not services and _parse_ts(fresh.get("last_successful_source_poll")) == poll_ts:
                    present_in_latest = False

    return {
        "model_id": mid,
        "status": status,
        "first_observed": first_observed,
        "last_confirmed_present": last_confirmed_present,
        "last_structural_change": last_structural_change,
        "store_last_structural_change": store_last_structural_change,
        "last_successful_source_poll": last_successful_source_poll,
        "present_in_latest_successful_poll": present_in_latest,
        "services": services,
    }
