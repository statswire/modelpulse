"""Google Cloud Quotas & Service Usage Metadata Intelligence (`data/gcp_quota_metadata.json`).

Captures structured per-model quota metadata from authenticated Google Cloud APIs:
  - Cloud Quotas v1 (`cloudquotas.googleapis.com/v1/.../quotaInfos`)
  - Service Usage v1beta1 (`serviceusage.googleapis.com/v1beta1/.../consumerQuotaMetrics`)

Preserves immutable `first_seen_at`, exact metric names, quota IDs, units, default/effective
limits (RPM, RPD, TPM, TPD, concurrency), tiers, endpoints, regions, and a rolling change log
so ModelPulse can verify stealth model capabilities and detect quota/tier/limit changes over time.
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


def _record_raw_entry(
    accumulator: Dict[str, List[Dict[str, str]]],
    *,
    model_id: str,
    service: str,
    metric: str,
    quota_id: str,
    display_name: str,
    unit: str,
    default_limit: str,
    effective_limit: str,
    location: str,
    refresh_interval: str = "",
) -> None:
    clean_mid = _clean_model_id(model_id)
    if not clean_mid:
        return
    accumulator.setdefault(clean_mid, []).append(
        {
            "service": service,
            "metric": metric.strip(),
            "quota_id": quota_id.strip(),
            "display_name": display_name.strip(),
            "unit": unit.strip(),
            "default_limit": _clean_limit(default_limit),
            "effective_limit": _clean_limit(effective_limit),
            "location": (location or "global").strip().lower(),
            "refresh_interval": refresh_interval.strip(),
        }
    )


def collect_quota_metadata_from_json(
    doc: Any,
    service_name: str,
    accumulator: Dict[str, List[Dict[str, str]]],
) -> int:
    """Extract structured per-model quota entries from Cloud Quotas v1 or Service Usage v1beta1 JSON.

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
            loc = str(dims.get("location") or dims.get("region") or "global")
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
                location=loc,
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
            # Derive compact quota_id suffix if present in resource name
            quota_id = ""
            if "/limits/" in lim_name:
                quota_id = lim_name.split("/limits/", 1)[-1]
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
                _record_raw_entry(
                    accumulator,
                    model_id=model_id,
                    service=service_name,
                    metric=lim_metric,
                    quota_id=quota_id,
                    display_name=display_name,
                    unit=unit,
                    default_limit=dflt or eff,
                    effective_limit=eff or dflt,
                    location=loc,
                )
                captured += 1

    return captured


def build_model_quota_profiles(
    accumulator: Mapping[str, Sequence[Mapping[str, str]]],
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
        # Deduplicate identical metric/limit configs across regions to keep JSON lean and scannable
        grouped: Dict[Tuple[str, str, str, str, str, str], Dict[str, Any]] = {}
        for r in rows:
            svc = str(r.get("service") or "")
            metric = str(r.get("metric") or "")
            qid = str(r.get("quota_id") or "")
            unit = str(r.get("unit") or "")
            dflt = str(r.get("default_limit") or "")
            eff = str(r.get("effective_limit") or "")
            disp = str(r.get("display_name") or "")
            loc = str(r.get("location") or "global")
            if svc:
                services.add(svc)
            if loc:
                regions.add(loc)
            label_texts.extend([metric, qid, disp])

            key = (svc, metric, qid, unit, dflt, eff)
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
                    "_regions": set(),
                }
                grouped[key] = entry
            elif disp and not entry["display_name"]:
                entry["display_name"] = disp
            entry["_regions"].add(loc)

        metrics_list: List[Dict[str, Any]] = []
        for k in sorted(grouped.keys()):
            item = grouped[k]
            reg_sorted = sorted(item.pop("_regions"))
            item["region_count"] = len(reg_sorted)
            item["regions"] = reg_sorted[:15]
            metrics_list.append(item)

        reg_all = sorted(regions)
        profiles[model_id] = {
            "first_seen_at": now_iso,
            "last_seen_at": now_iso,
            "services": sorted(services),
            "endpoints": classify_endpoints(label_texts),
            "tiers": classify_tiers(label_texts),
            "region_count": len(reg_all),
            "regions": reg_all[:25],
            "metric_count": len(metrics_list),
            "metrics": metrics_list[:80],
        }
    return profiles


def _metric_limit_map(entry: Mapping[str, Any]) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for m in entry.get("metrics") or []:
        if not isinstance(m, dict):
            continue
        mkey = f"{m.get('service','')}|{m.get('metric','')}|{m.get('quota_id','')}|{m.get('unit','')}"
        lim = str(m.get("effective_limit") or m.get("default_limit") or "")
        if lim:
            out[mkey] = lim
    return out


def merge_and_diff_quota_store(
    prev_store: Mapping[str, Any],
    live_profiles: Mapping[str, Dict[str, Any]],
    *,
    source_mode: str,
    now_iso: str,
) -> Tuple[Dict[str, Any], List[Dict[str, Any]]]:
    """Merge live quota profiles into the historical store and return `(new_store, new_changes)`.

    - Preserves immutable `first_seen_at` for every previously seen model.
    - Moves disappeared models into `retired_models` with `removed_at` (never destroys evidence).
    - Records `model_added`, `model_removed`, `tiers_changed`, `endpoints_changed`, `limits_changed`.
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
            old_tiers = list(old.get("tiers") or [])
            new_tiers = list(entry.get("tiers") or [])
            if old_tiers != new_tiers:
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
                {"metric_key": mk, "before": old_lims[mk], "after": new_lims[mk]}
                for mk in sorted(set(old_lims) & set(new_lims))
                if old_lims[mk] != new_lims[mk]
            ]
            if changed_lims:
                new_changes.append(
                    {
                        "detected_at": now_iso,
                        "type": "limits_changed",
                        "model": mid,
                        "diffs": changed_lims[:12],
                    }
                )
        else:
            if mid in prev_retired and isinstance(prev_retired[mid], dict):
                entry["first_seen_at"] = str(prev_retired[mid].get("first_seen_at") or now_iso)
                prev_retired.pop(mid, None)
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

    # Preserve disappeared models in `retired_models`
    for old_mid, old_entry in prev_models.items():
        if old_mid not in live_profiles and isinstance(old_entry, dict):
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
        "schema_version": 1,
        "updated_at": now_iso,
        "source_mode": source_mode,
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
    """Compare a model's normalized quota metric/tier/endpoint signature against known models."""
    target = models_map.get(target_model)
    if not isinstance(target, Mapping):
        return []

    def _sig_set(entry: Mapping[str, Any]) -> Set[str]:
        s: Set[str] = set()
        for m in entry.get("metrics") or []:
            if isinstance(m, dict):
                s.add(f"m:{m.get('metric','')}|{m.get('unit','')}")
        for t in entry.get("tiers") or []:
            s.add(f"t:{t}")
        for e in entry.get("endpoints") or []:
            s.add(f"e:{e}")
        return s

    t_sig = _sig_set(target)
    if not t_sig:
        return []

    scored: List[Tuple[float, str, Dict[str, Any]]] = []
    for mid, entry in models_map.items():
        if mid == target_model or not isinstance(entry, Mapping):
            continue
        o_sig = _sig_set(entry)
        if not o_sig:
            continue
        inter = len(t_sig & o_sig)
        union = len(t_sig | o_sig)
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
                        "endpoints": entry.get("endpoints") or [],
                        "tiers": entry.get("tiers") or [],
                        "metric_count": entry.get("metric_count") or 0,
                    },
                )
            )
    scored.sort(key=lambda row: (-row[0], row[1]))
    return [row[2] for row in scored[:top_k]]


def load_quota_metadata_store(path: pathlib.Path = QUOTA_METADATA_FILE) -> Dict[str, Any]:
    if path.is_file():
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except Exception:
            pass
    return {}


def save_quota_metadata_store(store: Mapping[str, Any], path: pathlib.Path = QUOTA_METADATA_FILE) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(store, indent=2, sort_keys=True), encoding="utf-8")
