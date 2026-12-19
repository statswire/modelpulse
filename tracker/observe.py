"""Opt-in evidence collection. No feed publication, baseline updates or notifications."""
import argparse
from contextlib import closing
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
import gzip
import hashlib
from http.client import HTTPException
import io
from itertools import groupby
import json
from operator import itemgetter
from pathlib import Path
import sqlite3
import tarfile
import time
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from tracker.health import timestamp
from tracker.intelligence import ROOT, provenance_group
from tracker.publisher_tables import TABLES, parse_table
from tracker.state import exclusive, replace_text
from tracker.technical_artifacts import ARTIFACTS, parse_artifact

SOURCES = {**ARTIFACTS, **TABLES}
STORE = ROOT / ".cache" / "observations"
HOSTS = {urlsplit(url).hostname for url, _ in SOURCES.values()} | {"files.pythonhosted.org"}
MAX_BODY = 16 << 20


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def public_get(url: str, etag: str = "") -> tuple[bytes | None, str]:
    parsed = urlsplit(url)
    if parsed.scheme != "https" or parsed.netloc not in HOSTS:
        raise ValueError("Unexpected observation origin")
    headers = {"User-Agent": "ModelPulse-Tracker/3.0", "Accept-Encoding": "identity"}
    if etag:
        headers["If-None-Match"] = etag
    try:
        response = build_opener(_NoRedirect).open(Request(url, headers=headers), timeout=15)
    except HTTPError as exc:
        if exc.code == 304 and etag:
            exc.close()
            return None, etag
        raise
    with response:
        if response.status != 200 or response.headers.get("Content-Range") or response.headers.get("Retry-After"):
            raise ValueError("Incomplete observation response")
        body = response.read(MAX_BODY + 1)
        if not body or len(body) > MAX_BODY or len(body) != int(response.headers.get("Content-Length", len(body))):
            raise ValueError("Invalid observation size")
        return body, response.headers.get("ETag", "")


def _open_store(directory: Path) -> sqlite3.Connection:
    directory.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(directory / "history.sqlite")
    db.row_factory = sqlite3.Row
    db.executescript("""
        CREATE TABLE IF NOT EXISTS polls (
            source TEXT PRIMARY KEY, next_due TEXT, status TEXT, checked TEXT, last_ok TEXT,
            etag TEXT, proof TEXT, detail TEXT
        );
        CREATE TABLE IF NOT EXISTS evidence (
            seq INTEGER PRIMARY KEY, source TEXT, identifier TEXT, scope TEXT, kind TEXT,
            observed TEXT, event TEXT, metadata TEXT, proof TEXT
        );
        CREATE INDEX IF NOT EXISTS by_subject ON evidence(source,identifier,scope,kind,seq);
        CREATE TABLE IF NOT EXISTS cooldown (host TEXT PRIMARY KEY, until_utc TEXT);
        CREATE TABLE IF NOT EXISTS poll_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            source TEXT NOT NULL,
            checked TEXT NOT NULL,
            status TEXT NOT NULL,
            http_status INTEGER,
            records INTEGER DEFAULT 0,
            changes INTEGER DEFAULT 0,
            latency_ms INTEGER DEFAULT 0,
            detail TEXT
        );
        CREATE INDEX IF NOT EXISTS poll_runs_by_source ON poll_runs(source, checked);
    """)
    return db


def _save_rows(db: sqlite3.Connection, source: str, rows: list[dict], observed: str, proof: dict) -> int:
    if not rows:
        raise ValueError("No structured observations")
    previous = {(r["identifier"], r["scope"], r["kind"]): r["metadata"] for r in db.execute(
        """SELECT identifier,scope,kind,metadata,max(seq) FROM evidence
           WHERE source=? GROUP BY identifier,scope,kind""", (source,))}
    batch = {}
    for row in rows:
        key = row["id"], row["scope"], row["kind"]
        if not all(isinstance(k, str) and k.strip() for k in key) or not isinstance(row["metadata"], dict):
            raise ValueError("Invalid subject")
        metadata = json.dumps(row["metadata"], sort_keys=True, allow_nan=False)
        if batch.setdefault(key, metadata) != metadata:
            raise ValueError("Conflicting observations")
    last = db.execute("SELECT proof FROM polls WHERE source=?", (source,)).fetchone()
    if last and last["proof"] and len(batch) * 2 < json.loads(last["proof"]).get("count", 0):
        raise ValueError("Unexpected coverage drop")
    proof["count"] = len(batch)
    changes = []
    for key, metadata in batch.items():
        if previous.get(key) != metadata:
            event = "seed" if not previous else ("changed" if key in previous else "first_observed")
            changes.append((source, *key, observed, event, metadata, json.dumps(proof)))
    db.executemany("""INSERT INTO evidence(source,identifier,scope,kind,observed,event,metadata,proof)
                      VALUES (?,?,?,?,?,?,?,?)""", changes)
    return len(changes)


def _retry_time(exc: HTTPError, now: datetime, due: datetime) -> datetime:
    retry = (exc.headers or {}).get("Retry-After")
    if not retry:
        return due
    try:
        delay = now + timedelta(seconds=int(retry)) if retry.isdecimal() else parsedate_to_datetime(retry)
        return max(delay, due)
    except (TypeError, ValueError, OverflowError):
        return due


def poll(db: sqlite3.Connection, source: str, fetch=public_get, now: datetime | None = None) -> dict:
    supplied_time = now
    now = now or datetime.now(timezone.utc)
    url, interval = SOURCES[source]
    due = now + timedelta(hours=interval)
    last = db.execute("SELECT * FROM polls WHERE source=?", (source,)).fetchone()
    previous = json.loads(last["proof"]) if last and last["proof"] else {}
    url_changed = bool(previous.get("source_url")) and previous.get("source_url") != url
    retry_failed = bool(
        last
        and last["status"] == "failed"
        and (last["detail"] or "") != "HTTP 429"
        and last["checked"]
        and now >= timestamp(last["checked"]) + timedelta(hours=min(interval, 1))
    )
    if last and timestamp(last["next_due"]) > now and not url_changed and not retry_failed:
        return {"status": "not_due", "last_status": last["status"]}
    etag = "" if url_changed else (last["etag"] if last and last["etag"] else "")
    with db:
        db.execute("""INSERT INTO polls(source,next_due,status,checked) VALUES(?,?,'started',?)
                      ON CONFLICT(source) DO UPDATE SET next_due=excluded.next_due,
                      checked=excluded.checked,status='started'""", (source, due.isoformat(), now.isoformat()))
    host = ""
    t0 = time.monotonic()

    def request(target: str, validator: str = "") -> tuple[bytes | None, str]:
        nonlocal host
        host = urlsplit(target).netloc
        blocked = db.execute("SELECT until_utc FROM cooldown WHERE host=?", (host,)).fetchone()
        if blocked and timestamp(blocked[0]) > now:
            raise ValueError("Host on cooldown")
        return fetch(target, validator)

    def download(target: str) -> bytes:
        payload, _ = request(target)
        if not payload:
            raise ValueError("Missing artifact")
        return payload

    try:
        body, new_etag = request(url, etag)
        http_status = 304 if body is None else 200
        if body is None:
            if not previous or not etag:
                raise ValueError("No successful snapshot for 304")
            rows, proof = None, previous
        elif source in ARTIFACTS:
            rows, proof = parse_artifact(source, body, download, previous)
        else:
            rows = parse_table(source, body)
            proof = {"url": url, "sha256": hashlib.sha256(body).hexdigest(), "verification": "public_table"}
        observed = (supplied_time or datetime.now(timezone.utc)).isoformat()
        proof = {**proof, "source_url": url}
        latency_ms = int((time.monotonic() - t0) * 1000)
        with db:
            count = _save_rows(db, source, rows, observed, proof) if rows is not None else 0
            db.execute("""UPDATE polls SET etag=?, proof=?, status='ok', last_ok=?, detail=NULL
                          WHERE source=?""", (new_etag, json.dumps(proof), observed, source))
            db.execute("""INSERT INTO poll_runs(source,checked,status,http_status,records,changes,latency_ms,detail)
                          VALUES (?,?,?,?,?,?,?,NULL)""",
                       (source, observed, "ok", http_status, int(proof["count"]), int(count), latency_ms))
        return {"status": "ok", "records": proof["count"], "changes": count, "latency_ms": latency_ms}
    except (HTTPException, OSError, ValueError, KeyError, TypeError, IndexError, SyntaxError, tarfile.TarError) as exc:
        detail = type(exc).__name__
        http_status = exc.code if isinstance(exc, HTTPError) else None
        latency_ms = int((time.monotonic() - t0) * 1000)
        with db:
            if isinstance(exc, HTTPError):
                detail = f"HTTP {exc.code}"
                if exc.code == 429 or (exc.headers or {}).get("Retry-After"):
                    due = _retry_time(exc, now, due)
                    db.execute("INSERT OR REPLACE INTO cooldown VALUES(?,?)", (host, due.isoformat()))
                exc.close()
            db.execute("UPDATE polls SET status='failed',detail=?,next_due=? WHERE source=?",
                       (detail, due.isoformat(), source))
            db.execute("""INSERT INTO poll_runs(source,checked,status,http_status,records,changes,latency_ms,detail)
                          VALUES (?,?,?,?,0,0,?,?)""",
                       (source, now.isoformat(), "failed", http_status, latency_ms, detail))
        return {"status": "failed", "detail": detail, "latency_ms": latency_ms}


def _status(kind: str, metadata: dict) -> str:
    """Describe the evidence itself, never infer service state from a sighting."""
    if kind == "sdk_literal":
        return "sdk_deprecated" if metadata.get("deprecated") is True else "sdk_declared"
    return {
        "adapter_route": "adapter_referenced", "hosted_offer": "binding_declared",
        "client_build": "client_listed", "infrastructure_id": "infrastructure_declared",
        "reasoning_capability": "option_declared", "checkpoint_alias": "alias_mapped",
        "tokenizer": "encoding_mapped", "tokenizer_prefix": "prefix_mapped",
    }.get(kind, f"{kind}_documented" if kind in {
        "quota", "pricing", "lifecycle", "availability", "capability", "integration", "weights", "metadata"
    } else "observed")


def _histories(db: sqlite3.Connection):
    records = db.execute("SELECT * FROM evidence ORDER BY source,identifier,scope,kind,seq")
    for (source, identifier, scope, kind), versions in groupby(
            records, itemgetter("source", "identifier", "scope", "kind")):
        history = []
        for record in versions:
            metadata = json.loads(record["metadata"])
            snapshot = {"seq": record["seq"], "observed": record["observed"], "event": record["event"],
                        "metadata": metadata, "proof": json.loads(record["proof"]),
                        "evidence_status": _status(record["kind"], metadata)}
            if history:
                before = history[-1]["metadata"]
                snapshot["changed_fields"] = sorted(k for k in before.keys() | metadata.keys()
                                                    if k not in before or k not in metadata
                                                    or json.dumps(before[k]) != json.dumps(metadata[k]))
            history.append(snapshot)
        latest = history[-1]
        yield {"source": source, "identifier": identifier, "scope": scope, "kind": kind,
               **latest, "first_seen": history[0]["observed"], "history": history[:-1]}


def report(db: sqlite3.Connection, cards: list[dict], quotas: dict) -> dict:
    """Correlate exact identifiers without transferring claims across adapters or providers."""
    evidence: dict[str, list[dict]] = {}
    for card in cards:
        for model in card.get("models") or []:
            mid = model.get("id")
            if mid:
                evidence.setdefault(mid, []).append({
                    "card_id": card["id"], "scanner": card.get("scanner"), "source_url": card.get("source_url"),
                    "origin": provenance_group(card.get("scanner", "")),
                    "detected_at": card.get("detected_at"), "tracker_observed_at": card.get("tracker_observed_at"),
                })
    groups: dict[str, list[dict]] = {}
    for row in _histories(db):
        mid = row.pop("identifier")
        if row["kind"] in {"reasoning_capability", "tokenizer_prefix", "checkpoint_alias"}:
            mid = f"{row['source']}:{mid}"
        groups.setdefault(mid, []).append(row)
    subjects = []
    for mid, records in sorted(groups.items()):
        matches = evidence.get(mid, [])
        entry = {"id": mid, "observations": records, "matching_cards": matches,
                 "evidence_statuses": sorted({r["evidence_status"] for r in records}),
                 "origins": sorted({r["origin"] for r in matches} |
                                   {"openai-sdk" if r["source"].startswith("openai-") else r["source"]
                                    for r in records})}
        if mid in quotas:
            entry["quota_profile"] = {
                k: quotas[mid][k]
                for k in (
                    "tiers", "regions", "endpoints", "limit_kinds",
                    "token_types", "serving_modes", "region_count", "metric_count", "last_seen_at",
                )
                if k in quotas[mid]
            }
        subjects.append(entry)
    health = db.execute("SELECT source,status,checked,last_ok,next_due,detail,proof FROM polls ORDER BY source")
    return {"mode": "observation_only", "basis": "Last known fields per scope; history excludes latest. "
            "First seen is local observation, not launch. Exact ID overlap does not verify availability.",
            "health": [{**dict(r), "proof": json.loads(r["proof"]) if r["proof"] else None} for r in health],
            "subjects": subjects}


SOURCE_DISCOVERY_PROFILES: dict[str, dict[str, str]] = {
    "anthropic-models": {
        "role": "alert_candidate",
        "event_category": "new_model",
        "evidence_quality": "high_first_party_sdk",
        "discovery_advantage": "First-party Python SDK ModelParam union catches Claude IDs & deprecations pre-announcement",
    },
    "anthropic-js-models": {
        "role": "alert_candidate",
        "event_category": "new_model",
        "evidence_quality": "high_first_party_sdk",
        "discovery_advantage": "TypeScript SDK Model union provides cross-language Claude parity",
    },
    "openai-chat": {
        "role": "alert_candidate",
        "event_category": "new_model",
        "evidence_quality": "high_first_party_sdk",
        "discovery_advantage": "First-party Python SDK ChatModel literal surfaces new GPT/reasoning IDs",
    },
    "openai-responses": {
        "role": "alert_candidate",
        "event_category": "new_model",
        "evidence_quality": "high_first_party_sdk",
        "discovery_advantage": "First-party Python SDK ResponsesModel literal surfaces new model IDs",
    },
    "openai-go-chat": {
        "role": "alert_candidate",
        "event_category": "new_model",
        "evidence_quality": "high_first_party_sdk",
        "discovery_advantage": "First-party Go SDK ChatModel constants + // Deprecated comments",
    },
    "openai-js-chat": {
        "role": "alert_candidate",
        "event_category": "new_model",
        "evidence_quality": "high_first_party_sdk",
        "discovery_advantage": "First-party TypeScript SDK ChatModel union parity",
    },
    "openai-reasoning": {
        "role": "alert_candidate",
        "event_category": "reasoning_change",
        "evidence_quality": "high_first_party_sdk",
        "discovery_advantage": "Tracks new OpenAI ReasoningEffort tiers (e.g. xhigh/max)",
    },
    "google-genai-js": {
        "role": "alert_candidate",
        "event_category": "reasoning_change",
        "evidence_quality": "high_first_party_sdk",
        "discovery_advantage": "Official @google/genai ThinkingLevel enum & Gemini SDK literals",
    },
    "edge-gallery": {
        "role": "alert_candidate",
        "event_category": "new_model",
        "evidence_quality": "high_first_party_artifact",
        "discovery_advantage": "Official Google AI Edge allowlists reveal on-device Gemma/Gemini artifacts",
    },
    "genkit": {
        "role": "alert_candidate",
        "event_category": "new_model",
        "evidence_quality": "high_first_party_sdk",
        "discovery_advantage": "Firebase Genkit GoogleAI & VertexAI adapter routes",
    },
    "antigravity-releases": {
        "role": "enrichment_only",
        "event_category": "official_announcement",
        "evidence_quality": "high_first_party_json",
        "discovery_advantage": "Official antigravity.google/api/releases.json tracks App, CLI, IDE, SDK client builds (non-model build hashes)",
    },
    "antigravity-models": {
        "role": "alert_candidate",
        "event_category": "availability_change",
        "evidence_quality": "high_first_party_docs",
        "discovery_advantage": "Official antigravity.google/docs/models.md plan tiers & thinking levels",
    },
    "xai-models": {
        "role": "alert_candidate",
        "event_category": "pricing_change",
        "evidence_quality": "high_first_party_docs",
        "discovery_advantage": "Official docs.grok.com models/pricing markdown table",
    },
    "xai-releases": {
        "role": "alert_candidate",
        "event_category": "official_announcement",
        "evidence_quality": "high_first_party_docs",
        "discovery_advantage": "Official xAI release notes and alias transition notices",
    },
    "xai-ts-models": {
        "role": "alert_candidate",
        "event_category": "new_model",
        "evidence_quality": "high_first_party_sdk",
        "discovery_advantage": "Official xai-org/xai-sdk-ts KnownModelId union",
    },
    "mistral-models": {
        "role": "alert_candidate",
        "event_category": "new_model",
        "evidence_quality": "high_first_party_docs",
        "discovery_advantage": "Official docs.mistral.ai/llms/models/llms.txt with aliases & MoE parameter counts",
    },
    "mistral-releases": {
        "role": "alert_candidate",
        "event_category": "official_announcement",
        "evidence_quality": "high_first_party_docs",
        "discovery_advantage": "Official Mistral dated release-note feed via llms.txt",
    },
    "meta-models": {
        "role": "alert_candidate",
        "event_category": "new_model",
        "evidence_quality": "high_first_party_docs",
        "discovery_advantage": "Official dev.meta.ai docs for Muse family editions and context changes",
    },
    "s05": {
        "role": "alert_candidate",
        "event_category": "model_retirement",
        "evidence_quality": "high_cloud_table",
        "discovery_advantage": "Official Azure Foundry model retirement dates",
    },
    "s08": {
        "role": "enrichment_only",
        "event_category": "regional_availability",
        "evidence_quality": "high_cloud_table",
        "discovery_advantage": "Official Google Cloud Vertex Gemini regional availability matrix (enrichment only; display-name rebrands are not leaks)",
    },
    "s09": {
        "role": "alert_candidate",
        "event_category": "model_retirement",
        "evidence_quality": "high_first_party_table",
        "discovery_advantage": "Official AI Studio Gemini deprecation schedule",
    },
    "s11": {
        "role": "alert_candidate",
        "event_category": "pricing_change",
        "evidence_quality": "high_first_party_table",
        "discovery_advantage": "Official AI Studio Gemini pricing table",
    },
    "p16": {
        "role": "alert_candidate",
        "event_category": "new_model",
        "evidence_quality": "high_first_party_table",
        "discovery_advantage": "Inception Labs official model table",
    },
    "p17": {
        "role": "alert_candidate",
        "event_category": "new_model",
        "evidence_quality": "high_first_party_table",
        "discovery_advantage": "Liquid AI official LFM model catalog",
    },
    "p18": {
        "role": "alert_candidate",
        "event_category": "new_model",
        "evidence_quality": "high_first_party_table",
        "discovery_advantage": "Arcee AI official pricing/model table",
    },
    "bedrock-cdk": {
        "role": "enrichment_only",
        "event_category": "enrichment",
        "evidence_quality": "high_cloud_sdk",
        "discovery_advantage": "AWS CDK foundation-model IDs & cross-region inference profiles",
    },
    "workers": {
        "role": "enrichment_only",
        "event_category": "enrichment",
        "evidence_quality": "high_cloud_sdk",
        "discovery_advantage": "Cloudflare Workers AI @cf/* hosted model bindings",
    },
    "s07": {
        "role": "enrichment_only",
        "event_category": "enrichment",
        "evidence_quality": "high_cloud_table",
        "discovery_advantage": "Azure Foundry quotas and rate limits table",
    },
    "s13": {
        "role": "enrichment_only",
        "event_category": "enrichment",
        "evidence_quality": "high_cloud_table",
        "discovery_advantage": "GitHub Copilot supported models catalog",
    },
    "p03": {
        "role": "enrichment_only",
        "event_category": "enrichment",
        "evidence_quality": "medium_reseller_table",
        "discovery_advantage": "NVIDIA NIM support matrix (high churn; enrich only)",
    },
    "tiktoken": {
        "role": "observation_only",
        "event_category": "enrichment",
        "evidence_quality": "medium_tokenizer_map",
        "discovery_advantage": "OpenAI tiktoken encoding & prefix mappings (non-model objects)",
    },
    "whisper": {
        "role": "observation_only",
        "event_category": "enrichment",
        "evidence_quality": "medium_checkpoint_map",
        "discovery_advantage": "OpenAI Whisper audio checkpoint SHA aliases",
    },
}


def promotion_evaluation(db: sqlite3.Connection, cards: list[dict] | None = None) -> dict:
    """Deterministic per-source promotion gate evaluating live cycles, novelty, corroboration, and noise."""
    out = {}
    successful = {}
    for row in db.execute("SELECT source,status,checked,last_ok,proof FROM polls"):
        proof = json.loads(row["proof"]) if row["proof"] else {}
        successful[row["source"]] = {
            "successful": row["status"] == "ok",
            "observed_records": int(proof.get("count", 0)),
        }
    card_ids = {
        str(model.get("id"))
        for card in (cards or [])
        for model in (card.get("models") or [])
        if isinstance(model, dict) and model.get("id")
    }
    for source, state in sorted(successful.items()):
        profile = SOURCE_DISCOVERY_PROFILES.get(source, {
            "role": "observation_only",
            "event_category": "observation",
            "evidence_quality": "standard",
            "discovery_advantage": "Public source adapter",
        })
        changes = db.execute(
            """SELECT count(*) FROM evidence WHERE source=? AND event IN ('changed','first_observed')""",
            (source,),
        ).fetchone()[0]
        run_cycles = db.execute(
            "SELECT count(*) FROM poll_runs WHERE source=? AND status='ok'", (source,)
        ).fetchone()[0]
        distinct_run_hours = {
            r[0] for r in db.execute(
                "SELECT DISTINCT substr(checked,1,13) FROM poll_runs WHERE source=? AND status='ok'", (source,)
            ) if r[0]
        }
        distinct_ev_hours = {
            r[0] for r in db.execute(
                "SELECT DISTINCT substr(observed,1,13) FROM evidence WHERE source=?", (source,)
            ) if r[0]
        }
        distinct_checks = len(distinct_run_hours | distinct_ev_hours)
        successful_cycles = max(run_cycles, len(distinct_ev_hours))
        source_ids = {row["identifier"] for row in db.execute(
            "SELECT DISTINCT identifier FROM evidence WHERE source=?", (source,)
        )}
        independent = bool(source_ids & card_ids)
        role = profile["role"]
        gates_met = bool(state["successful"] and distinct_checks >= 3 and changes >= 1 and independent)
        if role == "enrichment_only":
            recommended_tier = "enrichment_only"
            mode = "enrichment"
            reason = "multi-tenant or infrastructure catalog routed to enrichment_only to avoid reseller noise"
        elif role == "observation_only":
            recommended_tier = "observation_only"
            mode = "observation"
            reason = "tokenizer/checkpoint mapping retained as observation_only"
        elif gates_met:
            recommended_tier = "alert_enabled"
            mode = "promote"
            reason = "all gates met"
        else:
            recommended_tier = "observation_only"
            mode = "observation"
            reason = "requires 3 observing cycles, real change, independent evidence and duplicate review"
        out[source] = {
            "mode": mode,
            "recommended_tier": recommended_tier,
            "role": role,
            "event_category": profile["event_category"],
            "reason": reason,
            "success": state["successful"],
            "successful_cycles": successful_cycles,
            "observing_hours": distinct_checks,
            "real_changes": changes,
            "observed_records": state["observed_records"],
            "evidence_quality": profile["evidence_quality"],
            "novelty_capable": changes >= 1,
            "independent_corroboration": independent,
            "duplicate_prevention": "seed_suppressed_deterministic_key",
            "discovery_advantage": profile["discovery_advantage"],
        }
    return {"mode": "promoted_when_eligible", "sources": out}


def promotable_observation_events(db: sqlite3.Connection, evaluation: dict) -> list[dict]:
    """Extract ONLY post-seed delta events from sources promoted to alert_enabled."""
    promo_sources = {
        src for src, info in (evaluation.get("sources") or {}).items()
        if isinstance(info, dict) and (info.get("recommended_tier") == "alert_enabled" or info.get("mode") == "promote")
    }
    if not promo_sources:
        return []
    events: list[dict] = []
    # Walk all evidence ordered by seq so we can compute changed_fields & previous_metadata accurately
    latest_by_key: dict[tuple[str, str, str, str], dict] = {}
    for row in db.execute(
        "SELECT seq,source,identifier,scope,kind,observed,event,metadata,proof FROM evidence ORDER BY seq ASC"
    ):
        key = (row["source"], row["identifier"], row["scope"], row["kind"])
        meta = json.loads(row["metadata"]) if row["metadata"] else {}
        prev = latest_by_key.get(key)
        latest_by_key[key] = meta
        if row["source"] not in promo_sources or row["event"] not in {"first_observed", "changed"}:
            continue
        proof = json.loads(row["proof"]) if row["proof"] else {}
        changed_fields = (
            sorted(k for k in prev.keys() | meta.keys()
                   if k not in prev or k not in meta or json.dumps(prev[k], sort_keys=True) != json.dumps(meta[k], sort_keys=True))
            if prev is not None else sorted(meta.keys())
        )
        src_info = evaluation["sources"][row["source"]]
        events.append({
            "seq": row["seq"],
            "source": row["source"],
            "identifier": row["identifier"],
            "scope": row["scope"],
            "kind": row["kind"],
            "event": row["event"],
            "event_category": src_info.get("event_category", "new_model"),
            "observed": row["observed"],
            "metadata": meta,
            "previous_metadata": prev,
            "changed_fields": changed_fields,
            "source_url": proof.get("source_url") or proof.get("url") or "",
            "proof": proof,
        })
    return events


def export_editorial(db: sqlite3.Connection, cards: list[dict], quotas: dict) -> dict:
    """Create a source-linked research export plus promoted post-seed alert events."""
    summary = report(db, cards, quotas)
    exported = []
    for subject in summary["subjects"]:
        observations = []
        for record in subject["observations"]:
            observations.append({
                "source": record["source"], "identifier": subject["id"],
                "scope": record["scope"], "kind": record["kind"],
                "first_seen": record["first_seen"], "last_seen": record["observed"],
                "event": record["event"], "metadata": record["metadata"],
                "proof": record["proof"], "evidence_status": record["evidence_status"],
            })
        exported.append({
            "identifier": subject["id"], "evidence_statuses": subject["evidence_statuses"],
            "matching_feed_cards": subject["matching_cards"], "observations": observations,
        })
    evaluation = promotion_evaluation(db, cards)
    promoted = promotable_observation_events(db, evaluation)
    return {"mode": "observation_only", "purpose": "Source-linked StatsWire research export",
            "promotion": "not_enabled", "subjects": exported,
            "health": summary["health"], "promotable_events": promoted}


def export_archive(db: sqlite3.Connection, archive_path: Path) -> dict:
    """Persist cumulative observation SQLite state deterministically into compressed JSON for durable recovery."""
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    polls = [dict(r) for r in db.execute("SELECT source,next_due,status,checked,last_ok,etag,proof,detail FROM polls ORDER BY source")]
    cooldown = [dict(r) for r in db.execute("SELECT host,until_utc FROM cooldown ORDER BY host")]
    evidence = [
        dict(r) for r in db.execute(
            "SELECT seq,source,identifier,scope,kind,observed,event,metadata,proof FROM evidence ORDER BY seq ASC"
        )
    ]
    poll_runs = []
    for src_row in db.execute("SELECT DISTINCT source FROM poll_runs ORDER BY source"):
        src = src_row[0]
        rows = [
            dict(r) for r in db.execute(
                "SELECT source,checked,status,http_status,records,changes,latency_ms,detail "
                "FROM poll_runs WHERE source=? ORDER BY id DESC LIMIT 400",
                (src,),
            )
        ]
        poll_runs.extend(reversed(rows))
    payload = {
        "schema_version": 1,
        "polls": polls,
        "cooldown": cooldown,
        "poll_runs": poll_runs,
        "evidence": evidence,
    }
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    buf = io.BytesIO()
    with gzip.GzipFile(fileobj=buf, mode="wb", compresslevel=6, mtime=0) as gz:
        gz.write(raw)
    tmp = archive_path.with_suffix(archive_path.suffix + ".tmp")
    tmp.write_bytes(buf.getvalue())
    tmp.replace(archive_path)
    return {"evidence": len(evidence), "poll_runs": len(poll_runs), "polls": len(polls)}


def restore_archive(db: sqlite3.Connection, archive_path: Path) -> dict:
    """Hydrate missing cumulative observation rows from durable Git archive without clobbering newer state."""
    if not archive_path.is_file():
        return {"restored_evidence": 0, "restored_runs": 0, "restored_polls": 0}
    raw = gzip.decompress(archive_path.read_bytes())
    payload = json.loads(raw.decode("utf-8"))
    existing_ev = {
        (r[0], r[1], r[2], r[3], r[4], r[5])
        for r in db.execute("SELECT source,identifier,scope,kind,observed,event FROM evidence")
    }
    ev_to_insert = []
    for row in payload.get("evidence") or []:
        key = (row["source"], row["identifier"], row["scope"], row["kind"], row["observed"], row["event"])
        if key not in existing_ev:
            existing_ev.add(key)
            ev_to_insert.append((
                row["source"], row["identifier"], row["scope"], row["kind"],
                row["observed"], row["event"], row["metadata"], row["proof"],
            ))
    existing_polls = {r[0] for r in db.execute("SELECT source FROM polls")}
    polls_to_insert = [
        (r["source"], r["next_due"], r["status"], r["checked"], r["last_ok"], r["etag"], r["proof"], r["detail"])
        for r in (payload.get("polls") or [])
        if r["source"] not in existing_polls
    ]
    existing_runs = {
        (r[0], r[1], r[2])
        for r in db.execute("SELECT source,checked,status FROM poll_runs")
    }
    runs_to_insert = []
    for r in payload.get("poll_runs") or []:
        rk = (r["source"], r["checked"], r["status"])
        if rk not in existing_runs:
            existing_runs.add(rk)
            runs_to_insert.append((
                r["source"], r["checked"], r["status"], r.get("http_status"),
                int(r.get("records") or 0), int(r.get("changes") or 0), int(r.get("latency_ms") or 0), r.get("detail"),
            ))
    existing_cd = {r[0] for r in db.execute("SELECT host FROM cooldown")}
    cd_to_insert = [
        (r["host"], r["until_utc"])
        for r in (payload.get("cooldown") or [])
        if r["host"] not in existing_cd
    ]
    with db:
        if polls_to_insert:
            db.executemany(
                "INSERT INTO polls(source,next_due,status,checked,last_ok,etag,proof,detail) VALUES(?,?,?,?,?,?,?,?)",
                polls_to_insert,
            )
        if ev_to_insert:
            db.executemany(
                "INSERT INTO evidence(source,identifier,scope,kind,observed,event,metadata,proof) VALUES(?,?,?,?,?,?,?,?)",
                ev_to_insert,
            )
        if runs_to_insert:
            db.executemany(
                "INSERT INTO poll_runs(source,checked,status,http_status,records,changes,latency_ms,detail) VALUES(?,?,?,?,?,?,?,?)",
                runs_to_insert,
            )
        if cd_to_insert:
            db.executemany("INSERT OR IGNORE INTO cooldown(host,until_utc) VALUES(?,?)", cd_to_insert)
    return {"restored_evidence": len(ev_to_insert), "restored_runs": len(runs_to_insert), "restored_polls": len(polls_to_insert)}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", action="append", choices=sorted(SOURCES))
    parser.add_argument("--offline", action="store_true", help="Refresh correlation from retained observations only")
    parser.add_argument("--checkpoint", action="store_true", help="Validate the full scheduled observation checkpoint")
    parser.add_argument("--export-editorial", metavar="PATH", help="Write source-linked observation export")
    parser.add_argument("--restore-archive", metavar="PATH", help="Restore cumulative history from gzip archive")
    parser.add_argument("--archive", metavar="PATH", help="Persist cumulative history to deterministic gzip archive")
    args = parser.parse_args()
    if args.checkpoint and (args.offline or args.source):
        parser.error("--checkpoint requires an unfiltered scheduled run")
    results = {}
    with exclusive(STORE / "history.sqlite"), closing(_open_store(STORE)) as db:
        if args.restore_archive:
            restore_archive(db, Path(args.restore_archive))
        if not args.offline:
            for name in dict.fromkeys(args.source or SOURCES):
                results[name] = poll(db, name)
        cards = json.loads((ROOT / "data" / "feed.json").read_bytes())["cards"]
        quota = ROOT / "data" / "gcp_quota_metadata.json"
        profiles = json.loads(quota.read_bytes())["models"] if quota.exists() else {}
        summary = report(db, cards, profiles)
        replace_text(STORE / "review.json", json.dumps(summary, indent=2))
        if args.export_editorial:
            editorial = export_editorial(db, cards, profiles)
            editorial["promotion"] = promotion_evaluation(db, cards)
            replace_text(Path(args.export_editorial), json.dumps(editorial, indent=2))
        if args.archive:
            export_archive(db, Path(args.archive))
        if args.checkpoint:
            if db.execute("PRAGMA integrity_check").fetchone()[0] != "ok" or not summary["subjects"]:
                raise ValueError("Observation checkpoint is empty or unreadable")
            print("Cumulative evidence rows:", db.execute("SELECT count(*) FROM evidence").fetchone()[0])
    print(json.dumps({"mode": "observation_only", "subjects": len(summary["subjects"]), "sources": results}))
    failures = [name for name, r in results.items() if r.get("last_status", r["status"]) in {"failed", "started"}]
    if args.checkpoint and failures:
        # Persist partial progress and Retry-After deadlines even on a degraded cycle.
        print("::warning::Unavailable observation sources: " + ", ".join(failures))
    return int(bool(failures) and not args.checkpoint)


if __name__ == "__main__":
    raise SystemExit(main())
