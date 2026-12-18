"""Build deterministic, source-linked model research exports from retained data."""

from __future__ import annotations

import argparse
from contextlib import closing
import html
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


def verify_subject(subject: dict[str, Any]) -> dict[str, Any]:
    """Return deterministic evidence classifications without inferring service availability."""
    statuses = set(subject.get("evidence_statuses") or [])
    fields = subject.get("fields") or {}
    timeline = subject.get("timeline") or []
    sources = sorted({p.get("source_url") or p.get("source")
                      for assertions in fields.values() for a in assertions
                      for p in [a.get("provenance") or {}] if p.get("source_url") or p.get("source")})
    source_names = {
        str((a.get("provenance") or {}).get("source") or "").lower()
        for assertions in fields.values() for a in assertions
    } | {
        str((ev.get("provenance") or {}).get("source") or "").lower()
        for ev in timeline if isinstance(ev, dict)
    }

    has_official_release = "release_card_observed" in statuses
    has_official_announcement = bool(
        "product_release_documented" in statuses
        or any(src in source_names for src in ("official-changelog", "newsroom-rss", "xai-releases", "mistral-releases"))
    )
    has_pre_release = any(s in statuses for s in (
        "spec_diff_card_observed", "sdk_declared", "sdk_deprecated", "client_listed",
        "adapter_referenced", "infrastructure_declared", "option_declared",
    ))
    release_status = (
        "official_release" if has_official_release
        else ("technical_pre_release" if has_pre_release else "unconfirmed_technical_signal")
    )

    unresolved = sorted({name for name, assertions in fields.items()
                         if not assertions or any(not a.get("provenance", {}).get("source") for a in assertions)})
    conflicts = sorted({name for name, assertions in fields.items()
                        if len({_json_key(a.get("value")) for a in assertions}) > 1})

    classifications: list[str] = []
    if has_official_release:
        classifications.append("official_release")
    if has_official_announcement:
        classifications.append("official_announcement")
    if has_pre_release and not has_official_release:
        classifications.append("technical_pre_release")
    if not has_official_release and not has_official_announcement and not has_pre_release:
        classifications.append("unconfirmed_signal")
    if (
        "alias_mapped" in statuses
        or any(k in fields for k in ("alias_transition", "aliases", "checkpoint_alias", "canonical_model_id", "weights_of"))
        or any(ev.get("category") == "alias" for ev in timeline if isinstance(ev, dict))
    ):
        classifications.append("model_alias")
    if "model_family_documented" in statuses or any(ev.get("kind") == "model_family" for ev in timeline if isinstance(ev, dict)):
        classifications.append("model_family")
    if any(k in conflicts or k in fields for k in ("pricing", "pricing.input", "pricing.output", "pricing.pricing_input", "pricing.pricing_output")) and (
        any(k in conflicts for k in ("pricing", "pricing.input", "pricing.output", "pricing.pricing_input", "pricing.pricing_output"))
        or any(a.get("phase") for k in ("pricing", "pricing.input", "pricing.output") for a in (fields.get(k) or []))
    ):
        classifications.append("pricing_change")
    if any(k in conflicts for k in ("context_length", "reasoning", "capability", "input_modalities", "output_modalities")) or (
        "option_declared" in statuses and len(fields) >= 1 and any(k in conflicts for k in fields)
    ):
        classifications.append("capability_change")
    if (
        "removal_card_observed" in statuses
        or "sdk_deprecated" in statuses
        or any(k in conflicts for k in ("availability", "lifecycle", "quota.regions", "regional_availability", "model_metadata.deprecated"))
    ):
        classifications.append("availability_change")
    if "binding_declared" in statuses or any(ev.get("kind") == "hosted_offer" for ev in timeline if isinstance(ev, dict)):
        classifications.append("hosted_offer")

    primary_classification = classifications[0] if classifications else "unconfirmed_signal"
    return {
        "identifier": subject["identifier"],
        "release_status": release_status,
        "primary_classification": primary_classification,
        "classifications": sorted(set(classifications)),
        "availability": "unknown",
        "corroboration": {"source_count": len(sources), "sources": sources},
        "verified_fields": sorted(set(fields) - set(unresolved)),
        "unverified_fields": unresolved,
        "conflicting_fields": conflicts,
    }


def _follow_up_category(changed_fields: list[str], lifecycle_events: list[dict], statuses: set[str]) -> str:
    if any(f in changed_fields for f in ("pricing", "pricing.input", "pricing.output", "pricing.pricing_input", "pricing.pricing_output")):
        return "pricing_change"
    if any("context" in f for f in changed_fields):
        return "context_window_change"
    if any("reasoning" in f for f in changed_fields):
        return "reasoning_level_change"
    if any("region" in f for f in changed_fields):
        return "regional_availability"
    if "removal_card_observed" in statuses or "sdk_deprecated" in statuses or any("lifecycle" in f or "deprecated" in f for f in changed_fields):
        return "model_retirement"
    if any(f in changed_fields for f in ("capability", "input_modalities", "output_modalities", "quota", "quota.endpoints")):
        return "capability_change"
    if "release_card_observed" in statuses:
        return "official_release_confirmation"
    return "cross_source_follow_up"


def verified_follow_ups(payload: dict[str, Any]) -> list[dict[str, Any]]:
    """Create only corroborated pricing/context/capability/lifecycle/region/release follow-ups."""
    out = []
    tracked_fields = (
        "pricing", "pricing.input", "pricing.output", "pricing.pricing_input", "pricing.pricing_output",
        "context_length", "model_metadata.context_window",
        "reasoning", "reasoning_capability.sdk_type",
        "availability", "lifecycle", "model_metadata.deprecated",
        "capability", "regional_availability", "quota", "quota.regions", "quota.endpoints",
    )
    for subject in payload.get("subjects", []):
        fields = subject.get("fields") or {}
        statuses = set(subject.get("evidence_statuses") or [])
        timeline = subject.get("timeline") or []
        qualifying = []
        before_val = None
        after_val = None
        latest_obs = ""
        for name in tracked_fields:
            assertions = fields.get(name) or []
            for a in assertions:
                ts = str((a.get("provenance") or {}).get("observed_at") or "")
                if ts > latest_obs:
                    latest_obs = ts
            if len(assertions) >= 2:
                values = [_json_key(a.get("value")) for a in assertions]
                if len(set(values)) > 1:
                    qualifying.append(name)
                    if before_val is None and after_val is None:
                        before_val = assertions[0].get("value")
                        after_val = assertions[-1].get("value")

        verification = verify_subject(subject)
        # Also emit cross-source official release confirmation when pre-release + official release both exist
        has_release_upgrade = (
            "release_card_observed" in statuses
            and any(s in statuses for s in ("spec_diff_card_observed", "sdk_declared", "client_listed", "adapter_referenced"))
            and verification["corroboration"]["source_count"] >= 2
        )
        if not qualifying and not has_release_upgrade:
            continue
        if verification["corroboration"]["source_count"] == 0:
            continue
        if not qualifying and has_release_upgrade:
            qualifying = ["release_status"]
        fu_type = _follow_up_category(qualifying, timeline, statuses)
        row: dict[str, Any] = {
            "identifier": subject["identifier"],
            "follow_up_type": fu_type,
            "changed_fields": qualifying,
            "release_status": verification["release_status"],
            "classifications": verification["classifications"],
            "availability": "unknown",
            "sources": verification["corroboration"]["sources"],
            "conflicting_fields": verification["conflicting_fields"],
        }
        if latest_obs:
            row["observed_at"] = latest_obs
        if before_val is not None:
            row["before_value"] = before_val
        if after_val is not None:
            row["after_value"] = after_val
        out.append(row)
    return sorted(out, key=lambda r: r["identifier"])


def editorial_discovery(subject: dict[str, Any], verification: dict[str, Any]) -> dict[str, Any]:
    """Create a factual, source-linked StatsWire research summary."""
    timeline = subject.get("timeline") or []
    latest = timeline[-1] if timeline else {}
    provenance = latest.get("provenance") or {}
    fields = subject.get("fields") or {}
    known = {name: [a["value"] for a in assertions[-3:]]
             for name, assertions in fields.items()}
    return {
        "identifier": subject["identifier"],
        "summary": f"{subject['identifier']}: {verification['release_status'].replace('_', ' ')}; availability unknown.",
        "first_observed": next((a["provenance"].get("observed_at") for assertions in fields.values()
                                for a in assertions if a.get("provenance", {}).get("observed_at")), None),
        "latest_observed": provenance.get("observed_at"),
        "release_status": verification["release_status"],
        "known_fields": known,
        "missing_or_unverified": verification["unverified_fields"],
        "conflicting_fields": verification["conflicting_fields"],
        "sources": verification["corroboration"]["sources"],
        "follow_up": ["Verify official announcement",
                      "Check independently hosted availability",
                      "Compare variant identity and context/pricing specifications"],
    }


def compare_subjects(payload: dict[str, Any], identifiers: Iterable[str]) -> dict[str, Any]:
    selected = {str(v) for v in identifiers}
    subjects = {s["identifier"]: s for s in payload.get("subjects", []) if s["identifier"] in selected}
    field_names = sorted({field for subject in subjects.values() for field in subject.get("fields", {})})
    return {
        "mode": "editorial_research_only",
        "identifiers": [v for v in payload.get("subjects", []) if v["identifier"] in selected],
        "field_names": field_names,
        "subjects": [subjects[v] for v in sorted(selected) if v in subjects],
    }


def write_editorial_exports(output_dir: Path, payload: dict[str, Any]) -> dict[str, Any]:
    output_dir.mkdir(parents=True, exist_ok=True)
    verified = [verify_subject(subject) for subject in payload.get("subjects", [])]
    editorials = [editorial_discovery(subject, verification)
                  for subject, verification in zip(payload.get("subjects", []), verified)]
    daily = {
        "mode": "editorial_research_only",
        "generated_at": None,
        "discoveries": editorials,
    }
    releases = {"mode": "editorial_research_only",
                "comparison": [], "chart": {
                    "pricing_history": [],
                    "context_history": [],
                    "capability_history": [],
                }}
    follow_ups = verified_follow_ups(payload)
    for subject in payload.get("subjects", []):
        for name in ("pricing", "context_length", "pricing.input", "pricing.output"):
            assertions = subject.get("fields", {}).get(name) or []
            for assertion in assertions:
                provenance = assertion.get("provenance") or {}
                releases["chart"]["pricing_history" if "pricing" in name else
                               "context_history" if "context" in name else "pricing_history"].append({
                    "identifier": subject["identifier"], "field": name, "value": assertion["value"],
                    "observed_at": provenance.get("observed_at"), "source": provenance.get("source_url"),
                })
    (output_dir / "editorial-discoveries.json").write_text(
        json.dumps({"mode": "editorial_research_only", "discoveries": editorials},
                   ensure_ascii=False, sort_keys=True, indent=2), encoding="utf-8")
    (output_dir / "daily-releases.json").write_text(
        json.dumps(daily, ensure_ascii=False, sort_keys=True, indent=2), encoding="utf-8")
    (output_dir / "historical-chart-data.json").write_text(
        json.dumps(releases, ensure_ascii=False, sort_keys=True, indent=2), encoding="utf-8")
    (output_dir / "follow-ups.json").write_text(
        json.dumps({"mode": "editorial_research_only", "follow_ups": follow_ups},
                   ensure_ascii=False, sort_keys=True, indent=2), encoding="utf-8")
    return {"editorial_count": len(editorials), "verified_count": len(verified),
            "chart_points": sum(len(v) for v in releases["chart"].values())}


def write_intelligence_pages(output: Path, payload: dict[str, Any]) -> None:
    """Write one searchable, source-linked HTML view without creating thousands of files."""
    css = """
:root{color-scheme:dark;--bg:#111318;--panel:#1a1d24;--line:#30343d;--text:#f4f6fa;--muted:#9ea6b2;--link:#91abff}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font-family:Inter,-apple-system,'Segoe UI',sans-serif}
.wrap{max-width:1180px;margin:auto;padding:24px}.top{display:flex;gap:12px;align-items:center;flex-wrap:wrap}.top a{color:var(--link)}
h1{margin:4px 0}input,select{background:var(--panel);color:var(--text);border:1px solid var(--line);border-radius:8px;padding:10px}
input{flex:1;min-width:260px}.layout{display:grid;grid-template-columns:minmax(240px,35%) 1fr;gap:18px;margin-top:18px}
.list,.detail{background:var(--panel);border:1px solid var(--line);border-radius:12px;min-height:280px}
.list{max-height:72vh;overflow:auto}.item{display:block;padding:10px 12px;border-bottom:1px solid var(--line);color:var(--text);text-decoration:none}
.item:hover,.item.active{background:#252936}.item small{display:block;color:var(--muted)}.detail{padding:18px}
.badge{display:inline-block;margin:2px;padding:3px 8px;border-radius:999px;background:#242938;color:#b9c8ff;font-size:12px}
table{border-collapse:collapse;width:100%;margin:10px 0}th,td{padding:7px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
th{color:var(--muted);font-size:12px;text-transform:uppercase}.source{color:var(--link);word-break:break-all}.empty{color:var(--muted)}
.timeline{max-height:260px;overflow:auto}.hidden{display:none}@media(max-width:780px){.layout{grid-template-columns:1fr}.list{max-height:38vh}}
.compare{display:flex;gap:8px;flex-wrap:wrap}.compare select{max-width:280px}.compare-out{margin-top:12px}
"""
    page = f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Model intelligence - Stats Wire</title><style>{css}</style></head><body><main class="wrap">
<div class="top"><a href="./">ModelPulse</a><h1>Model intelligence</h1><input id="q" type="search" placeholder="Search identifiers, fields, providers…" aria-label="Search model intelligence">
<select id="status"><option value="">All evidence statuses</option></select></div>
<div class="compare"><select id="compare-a" aria-label="First model"></select><select id="compare-b" aria-label="Second model"></select><button id="compare-run">Compare</button></div>
<div class="compare-out" id="compare-out"></div>
<div class="layout"><nav class="list" id="list"></nav><article class="detail" id="detail"></article></div>
</main><script>
const esc=v=>{{const d=document.createElement('div');d.textContent=v==null?'':String(v);return d.innerHTML}};
let data={{subjects:[]}};
async function load(){{
 const r=await fetch('./data/model-intelligence.json',{{cache:'no-store'}});
 if(!r.ok) throw new Error('Intelligence export unavailable');
 data=await r.json();
 const statuses=[...new Set(data.subjects.flatMap(s=>s.evidence_statuses||[]))].sort();
 const sel=document.getElementById('status');statuses.forEach(x=>{{const o=document.createElement('option');o.value=x;o.textContent=x;sel.append(o)}});
 const ids=[...data.subjects.map(s=>s.identifier)].sort();
 for(const selId of ['compare-a','compare-b']){{const c=document.getElementById(selId);ids.slice(0,500).forEach(id=>{{const o=document.createElement('option');o.value=id;o.textContent=id;c.append(o)}})}}
 renderList();openHash();
}}
function hay(s){{return (s.identifier+' '+(s.evidence_statuses||[]).join(' ')+' '+Object.keys(s.fields||{{}}).join(' ')).toLowerCase()}}
function renderList(){{
 const q=document.getElementById('q').value.toLowerCase().trim(),status=document.getElementById('status').value;
 const matches=data.subjects.filter(s=>(!q||hay(s).includes(q))&&(!status||(s.evidence_statuses||[]).includes(status))).slice(0,200);
 const list=document.getElementById('list');
 list.innerHTML=matches.length?matches.map(s=>`<a class="item" href="#${{encodeURIComponent(s.identifier)}}" data-id="${{esc(s.identifier)}}"><strong>${{esc(s.identifier)}}</strong><small>${{esc((s.evidence_statuses||[]).slice(0,3).join(' · '))}}</small></a>`).join(''):'<div class="empty" style="padding:12px">No matching subjects.</div>';
 openHash();
}}
function proof(p){{if(!p)return '';const u=p.source_url||p.source||'';return u?`<a class="source" href="${{esc(u)}}" target="_blank" rel="noopener">${{esc(u)}}</a>`:esc(p.source||'')}}
function compareRun(){{
 const ids=[document.getElementById('compare-a').value,document.getElementById('compare-b').value].filter(Boolean);
 const selected=data.subjects.filter(s=>ids.includes(s.identifier));
 const names=[...new Set(selected.flatMap(s=>Object.keys(s.fields||{{}})))].sort();
 const rows=names.map(name=>`<tr><th>${{esc(name)}}</th>${{selected.map(s=>`<td>${{(s.fields[name]||[]).slice(-3).map(a=>esc(a.value)).join('<br>')||'<span class="empty">No evidence</span>'}}</td>`).join('')}}</tr>`).join('');
 document.getElementById('compare-out').innerHTML=selected.length?`<table><thead><tr><th>Field</th>${{selected.map(s=>`<th>${{esc(s.identifier)}}`</th>}}</tr></thead><tbody>${{rows}}</tbody></table>`:'';
}}
function openHash(){{
 const id=decodeURIComponent(location.hash.slice(1));if(!id)return;
 const s=data.subjects.find(x=>x.identifier===id);if(!s)return;
 document.querySelectorAll('.item').forEach(a=>a.classList.toggle('active',a.dataset.id===id));
 const statuses=(s.evidence_statuses||[]).map(x=>`<span class="badge">${{esc(x)}}</span>`).join('');
 let fields='';
 for(const [name,assertions] of Object.entries(s.fields||{{}})){{
   fields+=`<tr><th>${{esc(name)}}</th><td>${{(assertions||[]).slice(-8).map(a=>`<div>${{esc(a.value)}}</div>${{a.phase?`<small>${{esc(a.phase)}}`:''}} <small>${{proof(a.provenance)}}</small>`).join('')}}</td></tr>`;
 }}
 const timeline=(s.timeline||[]).slice(-30).reverse().map(e=>`<li>${{esc(e.observed_at||e.provenance?.observed_at||'')}} · ${{esc(e.category)}} · ${{esc(e.event)}} · ${{esc(e.field||e.kind||e.status||'')}}${{e.value!==undefined?' = '+esc(e.value):''}}<br><small>${{proof(e.provenance)}}</small></li>`).join('');
 document.getElementById('detail').innerHTML=`<h2>${{esc(s.identifier)}}</h2><div>${{statuses||'<span class="empty">No evidence status</span>'}}</div><h3>Fields</h3>${{fields?`<table><tbody>${{fields}}</tbody></table>`:'<p class="empty">No structured fields in retained evidence.</p>'}}<h3>Timeline</h3><div class="timeline"><ul>${{timeline||'<li class="empty">No timeline entries.</li>'}}</ul></div>`;
}}
document.getElementById('q').addEventListener('input',renderList);
document.getElementById('status').addEventListener('change',renderList);
document.getElementById('compare-run').addEventListener('click',compareRun);
addEventListener('hashchange',openHash);
load().catch(e=>{{document.getElementById('detail').innerHTML=`<p class="empty">${{esc(e.message)}}.</p>`}});
</script></body></html>"""
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(page, encoding="utf-8")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path,
                        default=ROOT / ".cache" / "model-intelligence" / "editorial.json")
    parser.add_argument("--feed", type=Path, default=ROOT / "data" / "feed.json")
    parser.add_argument("--observations", type=Path,
                        default=ROOT / ".cache" / "observations" / "history.sqlite")
    parser.add_argument("--pages", type=Path,
                        help="Write a searchable static model intelligence directory")
    parser.add_argument("--editorial", type=Path,
                        help="Write daily, editorial and chart exports to a directory")
    parser.add_argument("--compare", nargs="+",
                        help="Include an exact-ID comparison in the editorial output")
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
    if args.pages:
        write_intelligence_pages(args.pages, payload)
    if args.editorial:
        stats = write_editorial_exports(args.editorial, payload)
        if args.compare:
            comparison = compare_subjects(payload, args.compare)
            (args.editorial / "comparison.json").write_text(
                json.dumps(comparison, ensure_ascii=False, sort_keys=True, indent=2), encoding="utf-8")
        print(f"Editorial exports written: {stats}")
    print(f"Editorial model intelligence written to {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
