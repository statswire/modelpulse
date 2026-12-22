"""Persistent Historical Novelty Database for ModelPulse.

Maintains per-finding provenance, classification, value transitions, announcement
state, alert history, and StatsWire publication state with strict idempotency so
unchanged historical findings never re-alert.
"""

from __future__ import annotations

import copy
from datetime import datetime, timezone
import json
import pathlib
from typing import Any, Dict, List, Optional

from tracker.state import exclusive, replace_text

ROOT_DIR = pathlib.Path(__file__).resolve().parent.parent
NOVELTY_DB_FILE = ROOT_DIR / "data" / "novelty_db.json"

CLASSIFICATIONS = frozenset({
    "NEW_IMPLEMENTATION",
    "NEWLY_DISCOVERED_HISTORICAL",
    "FEATURE_PROGRESSION",
    "PUBLICLY_ANNOUNCED",
    "UNRESOLVED",
    "FALSE_POSITIVE",
})

VALID_CONFIDENCE = frozenset({"high", "medium", "low"})


def _canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, ensure_ascii=True, separators=(",", ":"), default=str)


def load_novelty_db(path: pathlib.Path = NOVELTY_DB_FILE) -> Dict[str, Any]:
    """Load the persistent historical novelty database."""
    if not path.is_file():
        return {"schema_version": 1, "updated_at": "", "findings": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict) and isinstance(data.get("findings"), dict):
            return data
    except Exception:
        pass
    return {"schema_version": 1, "updated_at": "", "findings": {}}


def save_novelty_db(db: Dict[str, Any], path: pathlib.Path = NOVELTY_DB_FILE) -> None:
    """Atomically persist the novelty database."""
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = copy.deepcopy(db)
    payload["schema_version"] = 1
    payload["updated_at"] = datetime.now(timezone.utc).isoformat()
    with exclusive(path):
        replace_text(path, json.dumps(payload, indent=2, sort_keys=False) + "\n")


def upsert_finding(
    db: Dict[str, Any],
    *,
    finding_id: str,
    subject: str,
    classification: str,
    observed_at: str,
    artifact: str,
    current_values: Dict[str, Any],
    provenance: Dict[str, Any],
    confidence: str = "medium",
    public_announcement_status: str = "unannounced",
    previous_alert_status: Optional[str] = None,
    statswire_publication_status: Optional[str] = None,
    note: str = "",
) -> Optional[Dict[str, Any]]:
    """Insert or update a finding. Returns a change event ONLY on genuine delta.

    Rules:
    - Unchanged historical findings return ``None`` (no duplicate alert).
    - ``FALSE_POSITIVE`` findings are stored/updated for auditability but never emit
      a new alert event.
    - Re-observing a previously ``FALSE_POSITIVE`` finding with identical values
      stays suppressed.
    """
    if classification not in CLASSIFICATIONS:
        raise ValueError(f"Unsupported novelty classification: {classification}")
    if confidence not in VALID_CONFIDENCE:
        confidence = "medium"

    findings = db.setdefault("findings", {})
    existing = findings.get(finding_id)
    prov_entry = {
        k: v
        for k, v in (provenance or {}).items()
        if v not in ("", None)
    }
    if observed_at and "observed_at" not in prov_entry:
        prov_entry["observed_at"] = observed_at

    if existing is None:
        record = {
            "finding_id": finding_id,
            "subject": subject,
            "classification": classification,
            "first_observed_at": observed_at,
            "first_verified_artifact": artifact,
            "latest_change_at": observed_at,
            "previous_values": {},
            "current_values": copy.deepcopy(current_values),
            "source_provenance": [prov_entry] if prov_entry else [],
            "confidence": confidence,
            "public_announcement_status": public_announcement_status,
            "previous_alert_status": previous_alert_status or "not_alerted",
            "statswire_publication_status": statswire_publication_status or "unpublished",
            "history": [
                {
                    "event": "created",
                    "classification": classification,
                    "observed_at": observed_at,
                    "artifact": artifact,
                    "note": note,
                }
            ],
        }
        findings[finding_id] = record
        if classification == "FALSE_POSITIVE":
            return None
        return {
            "event": "new_finding",
            "finding_id": finding_id,
            "subject": subject,
            "classification": classification,
            "observed_at": observed_at,
            "artifact": artifact,
            "previous_values": {},
            "current_values": copy.deepcopy(current_values),
            "confidence": confidence,
        }

    # Merge provenance without triggering alerts on mere re-observation
    if prov_entry:
        prov_list = existing.setdefault("source_provenance", [])
        prov_sig = _canonical_json({k: v for k, v in prov_entry.items() if k != "observed_at"})
        existing_sigs = {
            _canonical_json({k: v for k, v in p.items() if k != "observed_at"})
            for p in prov_list
            if isinstance(p, dict)
        }
        if prov_sig not in existing_sigs:
            prov_list.append(prov_entry)

    prev_class = str(existing.get("classification") or "UNRESOLVED")
    prev_vals = existing.get("current_values") or {}
    prev_ann = str(existing.get("public_announcement_status") or "unannounced")

    values_changed = _canonical_json(prev_vals) != _canonical_json(current_values)
    class_changed = prev_class != classification
    ann_changed = prev_ann != public_announcement_status

    if previous_alert_status:
        existing["previous_alert_status"] = previous_alert_status
    if statswire_publication_status:
        existing["statswire_publication_status"] = statswire_publication_status

    if not values_changed and not class_changed and not ann_changed:
        return None

    # Never alert if transitioning into or staying in FALSE_POSITIVE
    existing["previous_values"] = copy.deepcopy(prev_vals)
    existing["current_values"] = copy.deepcopy(current_values)
    existing["classification"] = classification
    existing["latest_change_at"] = observed_at
    existing["confidence"] = confidence
    existing["public_announcement_status"] = public_announcement_status
    existing.setdefault("history", []).append({
        "event": "updated",
        "from_classification": prev_class,
        "to_classification": classification,
        "observed_at": observed_at,
        "artifact": artifact,
        "note": note,
    })

    if classification == "FALSE_POSITIVE":
        return None

    return {
        "event": "updated_finding",
        "finding_id": finding_id,
        "subject": subject,
        "from_classification": prev_class,
        "classification": classification,
        "observed_at": observed_at,
        "artifact": artifact,
        "previous_values": copy.deepcopy(prev_vals),
        "current_values": copy.deepcopy(current_values),
        "confidence": confidence,
    }


def mark_alerted(
    db: Dict[str, Any],
    finding_id: str,
    *,
    alert_status: str = "alerted",
    statswire_status: Optional[str] = None,
) -> bool:
    rec = (db.get("findings") or {}).get(finding_id)
    if not isinstance(rec, dict):
        return False
    rec["previous_alert_status"] = alert_status
    if statswire_status:
        rec["statswire_publication_status"] = statswire_status
    return True


def should_alert(db: Dict[str, Any], finding_id: str) -> bool:
    """True only if finding exists, is not FALSE_POSITIVE, and has not already been alerted for its latest change."""
    rec = (db.get("findings") or {}).get(finding_id)
    if not isinstance(rec, dict):
        return False
    if rec.get("classification") == "FALSE_POSITIVE":
        return False
    return rec.get("previous_alert_status") in ("not_alerted", "pending", "", None)


def classify_global_novelty(
    model_id: str,
    *,
    source: str,
    db: Dict[str, Any],
    announced_models: Optional[set[str]] = None,
    has_spec_change: bool = False,
) -> str:
    """Distinguish a genuinely unannounced foundation model from client integration progression.

    For example, ``gemini-helium`` (GA Dec 18, 2026) appearing in Antigravity CLI 1.6.2
    on Dec 22 is ``CLIENT_INTEGRATION_PROGRESSION``, NOT a new unannounced foundation model.
    """
    from tracker.novelty import normalize, strip_variants

    norm = strip_variants(normalize(model_id))
    announced = announced_models or set()
    norm_announced = {strip_variants(normalize(m)) for m in announced if m}

    # Check if already recorded as FALSE_POSITIVE or PUBLICLY_ANNOUNCED in novelty DB
    for rec in (db.get("findings") or {}).values():
        if not isinstance(rec, dict):
            continue
        subj_norm = strip_variants(normalize(str(rec.get("subject") or "")))
        if subj_norm and subj_norm == norm:
            if rec.get("classification") == "FALSE_POSITIVE":
                return "FALSE_POSITIVE"
            if rec.get("public_announcement_status") == "announced" or rec.get("classification") == "PUBLICLY_ANNOUNCED":
                return "SPEC_OR_PRICING_UPDATE" if has_spec_change else "CLIENT_INTEGRATION_PROGRESSION"

    if norm and norm in norm_announced:
        return "SPEC_OR_PRICING_UPDATE" if has_spec_change else "CLIENT_INTEGRATION_PROGRESSION"

    return "NEW_UNANNOUNCED_FOUNDATION_MODEL"
