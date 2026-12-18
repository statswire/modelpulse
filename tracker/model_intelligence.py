"""Build deterministic, source-linked model research exports from retained data."""

from __future__ import annotations

import argparse
from contextlib import closing
import json
from pathlib import Path
import sqlite3
from typing import Any, Iterable

from tracker.intelligence import ROOT


_OBSERVATION_STATUSES = {
    "adapter_route": "adapter_referenced",
    "availability": "availability_documented",
    "capability": "capability_documented",
    "checkpoint_alias": "alias_mapped",
    "client_build": "client_listed",
    "hosted_offer": "binding_declared",
    "infrastructure_id": "infrastructure_declared",
    "lifecycle": "lifecycle_documented",
    "pricing": "pricing_documented",
    "reasoning_capability": "option_declared",
    "sdk_literal": "sdk_declared",
    "tokenizer": "encoding_mapped",
    "tokenizer_prefix": "prefix_mapped",
}


def _category(field: str, kind: str = "") -> str:
    value = f"{field} {kind}".lower().replace("-", "_")
    if "alias" in value or "canonical_model_id" in value or "base_model" in value:
        return "alias"
    if any(token in value for token in ("pricing", "price", "cost")):
        return "pricing"
    if any(token in value for token in ("lifecycle", "availability", "deprecated", "removal", "status")):
        return "lifecycle"
    return "spec"


def _status(kind: str, metadata: dict[str, Any]) -> str:
    if kind == "sdk_literal" and metadata.get("deprecated") is True:
        return "sdk_deprecated"
    return _OBSERVATION_STATUSES.get(kind, f"{kind}_documented" if kind else "observed")


def _provenance(
    *,
    source: str = "",
    source_url: str = "",
    source_text: str = "",
    observed: str = "",
    scope: str = "",
    kind: str = "",
    evidence_status: str = "",
    card_id: str = "",
    proof: Any = None,
) -> dict[str, Any]:
    result = {
        key: value for key, value in {
            "source": source, "source_url": source_url, "observed_at": observed,
            "source_text": source_text, "scope": scope, "kind": kind, "evidence_status": evidence_status,
            "card_id": card_id,
        }.items() if value not in ("", None)
    }
    if proof:
        result["proof"] = proof
    return result


def _json_key(value: Any) -> str:
    return json.dumps(value, sort_keys=True, ensure_ascii=False, separators=(",", ":"), default=str)


def _add_field(subject: dict[str, Any], field: str, value: Any, provenance: dict[str, Any],
               phase: str = "") -> None:
    if value is None or value == "":
        return
    assertion = {"value": value, "provenance": provenance}
    if phase:
        assertion["phase"] = phase
    subject["fields"].setdefault(field, []).append(assertion)


def _add_timeline(subject: dict[str, Any], event: dict[str, Any]) -> None:
    subject["timeline"].append(event)


def _feed_status(card: dict[str, Any]) -> str:
    if card.get("is_removal") is True:
        return "removal_card_observed"
    if card.get("is_metadata_diff") is True:
        return "spec_diff_card_observed"
    kind = card.get("kind")
    if isinstance(kind, str) and kind:
        return f"{kind}_card_observed"
    return "feed_card_observed"


def _iter_observation_versions(observations: Iterable[dict[str, Any]]):
    for subject in observations:
        if not isinstance(subject, dict):
            continue
        identifier = subject.get("id") or subject.get("identifier")
        for record in subject.get("observations") or []:
            if not isinstance(record, dict):
                continue
            snapshots = list(record.get("history") or [])
            snapshots.append(record)
            for snapshot in snapshots:
                if isinstance(snapshot, dict):
                    yield identifier or record.get("identifier"), record, snapshot


def build_model_intelligence(cards: list[dict[str, Any]],
                             observations: dict[str, Any] | list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Return exact-ID evidence, field provenance and non-promotional timelines."""
    if isinstance(observations, dict):
        observation_subjects = observations.get("subjects") or []
    else:
        observation_subjects = observations or []

    subjects: dict[str, dict[str, Any]] = {}

    def get_subject(identifier: Any) -> dict[str, Any] | None:
        if not isinstance(identifier, str) or not identifier.strip():
            return None
        return subjects.setdefault(identifier, {
            "identifier": identifier,
            "evidence_statuses": set(),
            "fields": {},
            "timeline": [],
        })

    for card in cards or []:
        if not isinstance(card, dict):
            continue
        models = [model for model in card.get("models") or []
                  if isinstance(model, dict) and isinstance(model.get("id"), str) and model["id"].strip()]
        if not models:
            continue
        status = _feed_status(card)
        detected = card.get("tracker_observed_at") or card.get("detected_at") or ""
        card_source = card.get("scanner") or ""
        card_url = card.get("source_url") or ""
        card_text = card.get("source_text") or ""
        for model in models:
            subject = get_subject(model["id"])
            subject["evidence_statuses"].add(status)
            provenance = _provenance(
                source=card_source, source_url=card_url, source_text=card_text, observed=detected,
                evidence_status=status, card_id=str(card.get("id") or ""),
            )
            for field, value in model.items():
                if field != "id":
                    _add_field(subject, field, value, provenance)
                    _add_timeline(subject, {
                        "category": _category(field),
                        "event": "feed_field_observed",
                        "field": field,
                        "value": value,
                        "provenance": provenance,
                    })

        # Card-level claims are only assigned to a model when the card identifies one
        # model; grouped cards are retained as evidence without spreading their claims.
        if len(models) == 1:
            subject = get_subject(models[0]["id"])
            for field in ("context_length", "pricing", "input_modalities", "output_modalities"):
                if field in card:
                    _add_field(subject, field, card[field], provenance)
                    _add_timeline(subject, {
                        "category": _category(field),
                        "event": "feed_field_observed",
                        "field": field,
                        "value": card[field],
                        "provenance": provenance,
                    })
            for field in ("provider_slug", "provider_name"):
                if field in card:
                    _add_field(subject, field, card[field], provenance)
                    _add_timeline(subject, {
                        "category": "spec",
                        "event": "feed_field_observed",
                        "field": field,
                        "value": card[field],
                        "provenance": provenance,
                    })

        for change in (card.get("metadata_changes") or []) if len(models) == 1 else []:
            if not isinstance(change, dict) or not isinstance(change.get("field"), str):
                continue
            if "before" not in change and "after" not in change:
                continue
            field = change["field"]
            category = _category(field)
            for model in models:
                subject = get_subject(model["id"])
                event = {
                    "category": category,
                    "event": "feed_metadata_change",
                    "field": field,
                    "provenance": provenance,
                }
                if "before" in change:
                    event["before"] = change["before"]
                    _add_field(subject, field, change["before"], provenance, "before")
                if "after" in change:
                    event["after"] = change["after"]
                    _add_field(subject, field, change["after"], provenance, "after")
                _add_timeline(subject, event)

        if (card.get("is_removal") is True or
                str(card.get("kind") or "").lower() in {"lifecycle", "release", "removal"}):
            for model in models:
                _add_timeline(get_subject(model["id"]), {
                    "category": "lifecycle",
                    "event": "removal_card_observed" if card.get("is_removal") is True else
                             f"{str(card.get('kind') or 'lifecycle').lower()}_card_observed",
                    "card_kind": card.get("kind"),
                    "is_removal": card.get("is_removal") is True,
                    "provenance": provenance,
                })

    for identifier, record, snapshot in _iter_observation_versions(observation_subjects):
        subject = get_subject(identifier)
        if subject is None:
            continue
        kind = str(record.get("kind") or "")
        scope = str(record.get("scope") or "")
        metadata = snapshot.get("metadata") or {}
        if not isinstance(metadata, dict):
            continue
        status = snapshot.get("evidence_status") or _status(kind, metadata)
        subject["evidence_statuses"].add(status)
        proof = snapshot.get("proof") or record.get("proof")
        proof_url = proof.get("source_url") or proof.get("url") if isinstance(proof, dict) else ""
        provenance = _provenance(
            source=str(record.get("source") or ""),
            source_url=proof_url or "",
            observed=str(snapshot.get("observed") or snapshot.get("last_seen") or ""),
            scope=scope, kind=kind, evidence_status=status, proof=proof,
        )
        for field, value in metadata.items():
            _add_field(subject, f"{kind}.{field}" if kind else str(field), value, provenance)
        category = _category(kind, kind)
        metadata_categories = {_category(str(field)) for field in metadata}
        if "alias" in metadata_categories:
            category = "alias"
        elif "pricing" in metadata_categories:
            category = "pricing"
        elif "lifecycle" in metadata_categories:
            category = "lifecycle"
        _add_timeline(subject, {
            "category": category,
            "event": snapshot.get("event") or "observation_recorded",
            "kind": kind,
            "scope": scope,
            "values": metadata,
            "provenance": provenance,
        })

    result_subjects = []
    for identifier in sorted(subjects):
        subject = subjects[identifier]
        fields = {}
        for field in sorted(subject["fields"]):
            assertions = subject["fields"][field]
            fields[field] = sorted(assertions, key=lambda item: (
                str(item["provenance"].get("observed_at") or ""),
                str(item["provenance"].get("source") or ""),
                _json_key(item["value"]), str(item.get("phase") or ""),
            ))
        timeline = sorted(subject["timeline"], key=lambda item: (
            str(item.get("provenance", {}).get("observed_at") or ""),
            item.get("category", ""), item.get("event", ""),
            item.get("field", ""), _json_key(item),
        ))
        result_subjects.append({
            "identifier": identifier,
            "evidence_statuses": sorted(subject["evidence_statuses"]),
            "fields": fields,
            "timeline": timeline,
        })
    return {
        "schema_version": "1",
        "mode": "editorial_research_only",
        "promotion": "not_enabled",
        "subjects": result_subjects,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path,
                        default=ROOT / ".cache" / "model-intelligence" / "editorial.json")
    parser.add_argument("--feed", type=Path, default=ROOT / "data" / "feed.json")
    parser.add_argument("--observations", type=Path,
                        default=ROOT / ".cache" / "observations" / "history.sqlite")
    args = parser.parse_args()

    feed = json.loads(args.feed.read_text(encoding="utf-8"))
    observation_report: dict[str, Any] = {"subjects": []}
    if args.observations.exists():
        from tracker.observe import report

        uri = f"{args.observations.resolve().as_uri()}?mode=ro"
        with closing(sqlite3.connect(uri, uri=True)) as db:
            db.row_factory = sqlite3.Row
            observation_report = report(db, feed.get("cards") or [], {})
    payload = build_model_intelligence(feed.get("cards") or [], observation_report)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True) + "\n",
                           encoding="utf-8")
    print(f"Editorial model intelligence written to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
