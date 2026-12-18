"""Opt-in evidence collection. No feed publication, baseline updates or notifications."""
import argparse
from contextlib import closing
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
import hashlib
from http.client import HTTPException
from itertools import groupby
import json
from operator import itemgetter
from pathlib import Path
import sqlite3
import tarfile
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
    if last and timestamp(last["next_due"]) > now:
        return {"status": "not_due", "last_status": last["status"]}
    previous = json.loads(last["proof"]) if last and last["proof"] else {}
    etag = last["etag"] if last and last["etag"] else ""
    with db:
        db.execute("""INSERT INTO polls(source,next_due,status,checked) VALUES(?,?,'started',?)
                      ON CONFLICT(source) DO UPDATE SET next_due=excluded.next_due,
                      checked=excluded.checked,status='started'""", (source, due.isoformat(), now.isoformat()))
    host = ""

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
        with db:
            count = _save_rows(db, source, rows, observed, proof) if rows is not None else 0
            db.execute("""UPDATE polls SET etag=?, proof=?, status='ok', last_ok=?, detail=NULL
                          WHERE source=?""", (new_etag, json.dumps(proof), observed, source))
        return {"status": "ok", "records": proof["count"], "changes": count}
    except (HTTPException, OSError, ValueError, KeyError, TypeError, IndexError, SyntaxError, tarfile.TarError) as exc:
        detail = type(exc).__name__
        with db:
            if isinstance(exc, HTTPError):
                detail = f"HTTP {exc.code}"
                if exc.code == 429 or (exc.headers or {}).get("Retry-After"):
                    due = _retry_time(exc, now, due)
                    db.execute("INSERT OR REPLACE INTO cooldown VALUES(?,?)", (host, due.isoformat()))
                exc.close()
            db.execute("UPDATE polls SET status='failed',detail=?,next_due=? WHERE source=?",
                       (detail, due.isoformat(), source))
        return {"status": "failed", "detail": detail}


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
            entry["quota_profile"] = {k: quotas[mid][k] for k in ("tiers", "regions", "endpoints", "last_seen_at")
                                      if k in quotas[mid]}
        subjects.append(entry)
    health = db.execute("SELECT source,status,checked,last_ok,next_due,detail,proof FROM polls ORDER BY source")
    return {"mode": "observation_only", "basis": "Last known fields per scope; history excludes latest. "
            "First seen is local observation, not launch. Exact ID overlap does not verify availability.",
            "health": [{**dict(r), "proof": json.loads(r["proof"]) if r["proof"] else None} for r in health],
            "subjects": subjects}


def export_editorial(db: sqlite3.Connection, cards: list[dict], quotas: dict) -> dict:
    """Create a source-linked, unpromoted research export without changing public feeds."""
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
    return {"mode": "observation_only", "purpose": "Source-linked StatsWire research export",
            "promotion": "not_enabled", "subjects": exported,
            "health": summary["health"]}


def promotion_evaluation(db: sqlite3.Connection, cards: list[dict] | None = None) -> dict:
    """Conservative promotion criteria for observation-only sources."""
    out = {}
    successful = {}
    for row in db.execute("SELECT source,status,checked,last_ok,proof FROM polls"):
        proof = json.loads(row["proof"]) if row["proof"] else {}
        successful[row["source"]] = {
            "successful": row["status"] == "ok",
            "observed_records": int(proof.get("count", 0)),
        }
    for source, state in sorted(successful.items()):
        changes = db.execute(
            """SELECT count(*) FROM evidence WHERE source=? AND event IN ('changed','first_observed')""",
            (source,),
        ).fetchone()[0]
        distinct_checks = db.execute(
            "SELECT count(DISTINCT substr(observed,1,13)) FROM evidence WHERE source=?", (source,)
        ).fetchone()[0]
        source_ids = {row["identifier"] for row in db.execute(
            "SELECT DISTINCT identifier FROM evidence WHERE source=?", (source,)
        )}
        card_ids = {str(model.get("id")) for card in (cards or []) for model in (card.get("models") or [])
                    if isinstance(model, dict) and model.get("id")}
        independent = bool(source_ids & card_ids)
        eligible = bool(state["successful"] and distinct_checks >= 3 and changes >= 1 and independent)
        out[source] = {
            "mode": "promote" if eligible else "observation",
            "reason": "all gates met" if eligible else (
                "requires 3 observing cycles, real change, independent evidence and duplicate review"),
            "success": state["successful"],
            "observing_hours": distinct_checks,
            "real_changes": changes,
        }
    return {"mode": "observation-only", "sources": out}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", action="append", choices=sorted(SOURCES))
    parser.add_argument("--offline", action="store_true", help="Refresh correlation from retained observations only")
    parser.add_argument("--checkpoint", action="store_true", help="Validate the full scheduled observation checkpoint")
    parser.add_argument("--export-editorial", metavar="PATH", help="Write source-linked observation export")
    args = parser.parse_args()
    if args.checkpoint and (args.offline or args.source):
        parser.error("--checkpoint requires an unfiltered scheduled run")
    results = {}
    with exclusive(STORE / "history.sqlite"), closing(_open_store(STORE)) as db:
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
