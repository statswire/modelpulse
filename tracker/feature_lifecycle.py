"""Persistent Antigravity & model feature lifecycle tracker with structured proto parsing.

Tracks forward release-readiness progression (Stages 1-7) as well as regressions,
descriptor removals, and rollout reversals without inferring public availability
from compiled protocols or enabled embedded flags alone.
"""

from __future__ import annotations

import copy
from datetime import datetime, timezone
import json
import pathlib
import re
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

ROOT_DIR = pathlib.Path(__file__).resolve().parent.parent
FEATURE_LIFECYCLE_FILE = ROOT_DIR / "data" / "feature_lifecycle.json"

STAGE_LABELS: Dict[int, str] = {
    1: "Identifier discovered",
    2: "Configuration or protocol defined",
    3: "Client implementation present",
    4: "User interface implemented",
    5: "Rollout and eligibility preparation",
    6: "Confirmed limited user availability",
    7: "Confirmed public release",
}

VALID_AVAILABILITY_STATES = {
    "unreleased",
    "internal_gated",
    "rollout_prep",
    "limited_availability",
    "public_release",
    "regressed",
}

# Length-prefixed protobuf field #1 (tag 0x0a) followed by an ASCII identifier and
# a valid protobuf continuation tag (0x10 varint, 0x12 nested msg/value, 0x18 varint,
# 0x1a options/submsg, 0x22 type/field, 0x28 label, 0x32 json_name).
_PROTO_NAME_ANCHOR_RE = re.compile(rb"\x0a([\x03-\x50])([A-Za-z][A-Za-z0-9_./-]{2,79})")
_VALID_PROTO_NEXT_TAGS = {0x10, 0x12, 0x18, 0x1A, 0x20, 0x22, 0x28, 0x32, 0x3A}


def extract_proto_descriptor_symbols(blob: bytes, *, filter_pattern: Optional[re.Pattern] = None) -> Set[str]:
    """Extract clean protobuf descriptor names using wire-format length prefixes.

    Unlike naive ASCII regex scanning, this verifies the protobuf field-1 length byte
    and following wire tag so Go string-table adjacency (e.g. ``ClaimBankedQuotaReset``
    packed next to ``SummaryToRecord:``) cannot fabricate concatenated false positives.
    """
    if not blob:
        return set()
    found: Set[str] = set()
    blob_len = len(blob)
    for m in _PROTO_NAME_ANCHOR_RE.finditer(blob):
        nlen = m.group(1)[0]
        raw_name = m.group(2)
        if len(raw_name) < nlen:
            continue
        exact_bytes = raw_name[:nlen]
        end_pos = m.start() + 2 + nlen
        if end_pos < blob_len and blob[end_pos] not in _VALID_PROTO_NEXT_TAGS:
            continue
        try:
            name = exact_bytes.decode("ascii")
        except UnicodeDecodeError:
            continue
        if filter_pattern is not None and not filter_pattern.search(name):
            continue
        found.add(name)
    return found


def load_feature_lifecycle(path: pathlib.Path = FEATURE_LIFECYCLE_FILE) -> Dict[str, Any]:
    if not path.is_file():
        return {"schema_version": 1, "updated_at": "", "features": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("features"), dict):
            return data
    except Exception:
        pass
    return {"schema_version": 1, "updated_at": "", "features": {}}


def save_feature_lifecycle(store: Dict[str, Any], path: pathlib.Path = FEATURE_LIFECYCLE_FILE) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = copy.deepcopy(store)
    payload["schema_version"] = 1
    payload["updated_at"] = datetime.now(timezone.utc).isoformat()
    tmp = path.with_suffix(".json.tmp")
    tmp.write_text(json.dumps(payload, indent=2, sort_keys=False) + "\n", encoding="utf-8")
    tmp.replace(path)


def _clamp_stage_without_public_confirmation(
    proposed_stage: int,
    *,
    externally_confirmed_availability: Optional[str] = None,
) -> int:
    """Never allow compiled protocols or enabled embedded flags alone to claim Stage 6/7."""
    stage = max(1, min(7, int(proposed_stage)))
    if stage >= 6 and externally_confirmed_availability not in ("limited_availability", "public_release"):
        return 5
    return stage


def update_feature_record(
    store: Dict[str, Any],
    *,
    feature_id: str,
    display_name: str,
    observed_at: str,
    stage: int,
    summary: str,
    build_version: str = "",
    channel: str = "",
    availability_status: Optional[str] = None,
    externally_confirmed_availability: Optional[str] = None,
    associated_models: Optional[Iterable[str]] = None,
    config_keys: Optional[Iterable[str]] = None,
    eligibility_rules: Optional[Iterable[str]] = None,
    evidence_entry: Optional[Dict[str, Any]] = None,
    flag_values: Optional[Dict[str, Any]] = None,
    removed_symbols: Optional[Iterable[str]] = None,
) -> Optional[Dict[str, Any]]:
    """Update a single feature's lifecycle state and emit an alert dict ONLY on meaningful change.

    Tracks forward progress, stage regressions, symbol/descriptor removals, and rollout
    flag reversals while remaining strictly idempotent when nothing materially changes.
    """
    features = store.setdefault("features", {})
    safe_stage = _clamp_stage_without_public_confirmation(
        stage, externally_confirmed_availability=externally_confirmed_availability
    )
    safe_avail = availability_status
    if safe_avail in ("limited_availability", "public_release") and externally_confirmed_availability != safe_avail:
        safe_avail = "rollout_prep"
    if not safe_avail or safe_avail not in VALID_AVAILABILITY_STATES:
        if safe_stage >= 7:
            safe_avail = "public_release"
        elif safe_stage == 6:
            safe_avail = "limited_availability"
        elif safe_stage == 5:
            safe_avail = "rollout_prep"
        else:
            safe_avail = "unreleased"

    existing = features.get(feature_id)
    new_flags = dict(flag_values or {})
    rem_syms = sorted({str(s) for s in (removed_symbols or []) if s})

    if existing is None:
        rec = {
            "feature_id": feature_id,
            "display_name": display_name,
            "first_seen_at": observed_at,
            "latest_change_at": observed_at,
            "current_stage": safe_stage,
            "current_stage_label": STAGE_LABELS[safe_stage],
            "availability_status": safe_avail,
            "stage_history": [
                {
                    "event": "initial_observation",
                    "from_stage": None,
                    "to_stage": safe_stage,
                    "observed_at": observed_at,
                    "build_version": build_version,
                    "channel": channel,
                    "summary": summary,
                }
            ],
            "associated_models": sorted(set(associated_models or [])),
            "config_keys": sorted(set(config_keys or [])),
            "flag_values": new_flags,
            "eligibility_rules": sorted(set(eligibility_rules or [])),
            "evidence": [evidence_entry] if evidence_entry else [],
        }
        features[feature_id] = rec
        return {
            "event_type": "feature_discovered",
            "feature_id": feature_id,
            "display_name": display_name,
            "from_stage": None,
            "to_stage": safe_stage,
            "availability_status": safe_avail,
            "build_version": build_version,
            "summary": summary,
        }

    prev_stage = int(existing.get("current_stage", 1))
    prev_avail = str(existing.get("availability_status", "unreleased"))
    prev_flags = dict(existing.get("flag_values") or {})

    # Detect meaningful transitions
    stage_changed = safe_stage != prev_stage
    avail_changed = safe_avail != prev_avail
    flag_changes: Dict[str, Dict[str, Any]] = {}
    for fk, fv in new_flags.items():
        if fk in prev_flags and prev_flags[fk] != fv:
            flag_changes[fk] = {"before": prev_flags[fk], "after": fv}
        elif fk not in prev_flags:
            flag_changes[fk] = {"before": None, "after": fv}

    # Merge static metadata without creating duplicate alert noise
    if associated_models:
        existing["associated_models"] = sorted(set(existing.get("associated_models") or []) | set(associated_models))
    if config_keys:
        existing["config_keys"] = sorted(set(existing.get("config_keys") or []) | set(config_keys))
    if eligibility_rules:
        existing["eligibility_rules"] = sorted(set(existing.get("eligibility_rules") or []) | set(eligibility_rules))
    if evidence_entry:
        ev_list = existing.setdefault("evidence", [])
        if evidence_entry not in ev_list:
            ev_list.append(evidence_entry)

    if not stage_changed and not avail_changed and not flag_changes and not rem_syms:
        return None

    # Classify event type (forward vs regression/removal/rollout reversal)
    is_flag_reversal = any(
        (ch["before"] is True and ch["after"] is False)
        or (str(ch["before"]).lower() == "on" and str(ch["after"]).lower() == "off")
        for ch in flag_changes.values()
    )
    if safe_stage < prev_stage or is_flag_reversal or rem_syms:
        event_type = "feature_regression_or_removal"
    elif safe_stage > prev_stage or avail_changed:
        event_type = "feature_progression"
    else:
        event_type = "feature_config_change"

    existing["latest_change_at"] = observed_at
    existing["current_stage"] = safe_stage
    existing["current_stage_label"] = STAGE_LABELS[safe_stage]
    existing["availability_status"] = safe_avail
    existing["flag_values"] = {**prev_flags, **new_flags}
    existing.setdefault("stage_history", []).append(
        {
            "event": event_type,
            "from_stage": prev_stage,
            "to_stage": safe_stage,
            "observed_at": observed_at,
            "build_version": build_version,
            "channel": channel,
            "flag_changes": flag_changes,
            "removed_symbols": rem_syms,
            "summary": summary,
        }
    )

    return {
        "event_type": event_type,
        "feature_id": feature_id,
        "display_name": existing["display_name"],
        "from_stage": prev_stage,
        "to_stage": safe_stage,
        "availability_status": safe_avail,
        "build_version": build_version,
        "flag_changes": flag_changes,
        "removed_symbols": rem_syms,
        "summary": summary,
    }
