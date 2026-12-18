"""Opt-in evidence collection. No feed publication, baseline updates or notifications."""
import argparse
from contextlib import closing
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
import hashlib
from http.client import HTTPException
import json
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
        observed = datetime.now(timezone.utc).isoformat()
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


def report(db: sqlite3.Connection, cards: list[dict], quotas: dict) -> dict:
    """Correlate exact identifiers without transferring claims across adapters or providers."""
    evidence: dict[str, list[dict]] = {}
    for card in cards:
        for model in card.get("models") or []:
            mid = model.get("id")
            if mid:
                evidence.setdefault(mid, []).append({
                    "card_id": card["id"], "origin": provenance_group(card.get("scanner", "")),
                    "detected_at": card.get("detected_at"), "tracker_observed_at": card.get("tracker_observed_at"),
                })
    groups: dict[str, list[dict]] = {}
    for record in db.execute("""SELECT e.*,f.first_seen FROM evidence e JOIN (
            SELECT max(seq) AS latest, min(observed) AS first_seen FROM evidence
            GROUP BY source,identifier,scope,kind) f ON f.latest=e.seq ORDER BY e.seq"""):
        row = dict(record)
        for key in ("metadata", "proof"):
            row[key] = json.loads(row[key])
        mid = row.pop("identifier")
        if row["kind"] in {"reasoning_capability", "tokenizer_prefix", "checkpoint_alias"}:
            mid = f"{row['source']}:{mid}"
        groups.setdefault(mid, []).append(row)
    subjects = []
    for mid, records in sorted(groups.items()):
        matches = evidence.get(mid, [])
        entry = {"id": mid, "observations": records, "matching_cards": matches,
                 "origins": sorted({r["origin"] for r in matches} |
                                   {"openai-sdk" if r["source"].startswith("openai-") else r["source"]
                                    for r in records})}
        if mid in quotas:
            entry["quota_profile"] = {k: quotas[mid][k] for k in ("tiers", "regions", "endpoints", "last_seen_at")
                                      if k in quotas[mid]}
        subjects.append(entry)
    return {"mode": "observation_only", "basis": "Last known fields per source; exact ID overlap is not verification of availability.",
            "health": [dict(r) for r in db.execute("SELECT source,status,checked,last_ok,next_due,detail FROM polls")],
            "subjects": subjects}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source", action="append", choices=sorted(SOURCES))
    parser.add_argument("--offline", action="store_true", help="Refresh correlation from retained observations only")
    parser.add_argument("--checkpoint", action="store_true", help="Validate the full scheduled observation checkpoint")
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
