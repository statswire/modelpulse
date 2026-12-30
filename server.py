"""ModelPulse CLI & Local Dashboard Server (zero external dependencies)."""

from __future__ import annotations

import argparse
import hashlib
import hmac
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import pathlib
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import parse_qs, urlparse

socket.setdefaulttimeout(45)

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")
if hasattr(sys.stderr, "reconfigure"):
    sys.stderr.reconfigure(encoding="utf-8", errors="replace")

from tracker.engine import DOCS_FEED_FILE, FEED_FILE, ROOT_DIR, TrackerEngine
from tracker.model_pages import write_feed_manifest
from tracker.scanners import BASELINES_FILE

DOCS_DIR = ROOT_DIR / "docs"

# Keys whose values churn on every scan without representing new findings.
# Stripped before hashing feed/baseline content for publish gating, so a
# timestamp-only rewrite does not produce an empty commit.
_VOLATILE_FEED_KEYS = {
    "generated_at", "scan_completed_at", "last_checked", "checked_at",
    "last_scan_at", "next_retry_at", "new_in_this_scan",
    "tracker_observed_at", "observed_at", "updated_at", "scheduled_at",
    "last_attempt", "last_attempt_at", "last_success_at", "duration_ms",
    "last_attempted_check", "last_successful_check", "baseline_age_seconds",
    "last_run_at", "last_poll_ts", "last_poll_at",
}

# Compact, non-sensitive scanner state files persisted durably in Git so
# runner restarts, cancelled workflows, and Actions cache evictions never
# lose baselines, ETag/Last-Modified validators, pending queues, dedupe keys,
# or cross-surface first-seen records (large binaries/ASTs stay in .cache/).
_PERSISTED_EXTENDED_STATE_PATHS = (
    "data/antigravity_sdk_state.json",
    "data/antigravity_extensions_state.json",
    "data/antigravity_jetbrains_state.json",
    "data/antigravity_eclipse_state.json",
    "data/antigravity_web_state.json",
    "data/antigravity_marketplace_state.json",
    "data/antigravity_docs_state.json",
    "data/deepseek_harness_state.json",
    "data/antigravity_discovery_correlator.json",
    "data/help_center_state.json",
    "data/feature_lifecycle.json",
)


def _strip_volatile(obj):
    if isinstance(obj, dict):
        return {k: _strip_volatile(v) for k, v in obj.items() if k not in _VOLATILE_FEED_KEYS}
    if isinstance(obj, list):
        return [_strip_volatile(v) for v in obj]
    return obj


def _feed_content_digest(root: pathlib.Path, rel_paths) -> str:
    """Stable digest of substantive feed/baseline content (volatile timestamps stripped)."""
    h = hashlib.sha256()
    for rel in rel_paths:
        p = root / rel
        if not p.is_file():
            continue
        h.update(str(rel).encode("utf-8"))
        if p.suffix == ".json":
            try:
                payload = _strip_volatile(json.loads(p.read_text(encoding="utf-8")))
                h.update(json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))
                continue
            except Exception:
                pass
        h.update(p.read_bytes())
    return h.hexdigest()


def _authorized_scan(headers, expected: str) -> bool:
    """Gate POST /api/scan when MODELPULSE_SCAN_TOKEN is set (local mode: always allowed)."""
    if not expected:
        return True
    token = ""
    try:
        token = headers.get("X-ModelPulse-Token") or ""
    except Exception:
        token = ""
    if not token:
        try:
            auth = headers.get("Authorization") or ""
        except Exception:
            auth = ""
        token = auth[7:].strip() if str(auth).lower().startswith("bearer ") else ""
    return hmac.compare_digest(str(token), str(expected))


def _data_only_conflict(paths) -> bool:
    """True when every rebase-conflicted path is generated feed/baseline/page data."""
    if not paths:
        return False
    prefixes = ("data/", "docs/data/", "docs/feeds/", "docs/models/")
    exact = {"docs/feed.json", "docs/feed.xml", "docs/outcomes.html", "docs/sitemap.xml", "docs/insights-outliers.json"}
    return all(p in exact or p.startswith(prefixes) for p in paths)


_OBSERVATION_OWNED_PREFIXES = ("docs/data/editorial/",)
_OBSERVATION_OWNED_EXACT = {
    "data/history/observations_archive.json.gz",
    "docs/data/observations.json",
    "docs/data/model-intelligence.json",
    "docs/intelligence.html",
    "docs/data/package-history.json",
}


def _is_observation_owned(path: str) -> bool:
    """True when path is exclusively maintained by the observations workflow."""
    norm = str(path or "").replace("\\", "/").lstrip("./")
    return norm in _OBSERVATION_OWNED_EXACT or norm.startswith(_OBSERVATION_OWNED_PREFIXES)


def _git_stage_bytes(wt: pathlib.Path, stage: int, rel_path: str, run_fn) -> bytes | None:
    res = run_fn(["git", "show", f":{stage}:{rel_path}"], timeout=30)
    if res.returncode != 0:
        return None
    return res.stdout


def _merge_feed_payloads(up: dict, loc: dict) -> dict:
    """Merge upstream and local feed JSON without dropping discoveries or alert marks."""
    merged = json.loads(json.dumps(loc))
    up_cards = up.get("cards") if isinstance(up.get("cards"), list) else []
    loc_cards = merged.get("cards") if isinstance(merged.get("cards"), list) else []
    loc_cards_by_id = {c["id"]: c for c in loc_cards if isinstance(c, dict) and c.get("id")}
    for uc in up_cards:
        if not isinstance(uc, dict) or not uc.get("id"):
            continue
        cid = uc["id"]
        if cid not in loc_cards_by_id:
            loc_cards.append(uc)
            loc_cards_by_id[cid] = uc
        elif uc.get("discord_alerted_at"):
            existing_ts = loc_cards_by_id[cid].get("discord_alerted_at")
            if not existing_ts or str(uc["discord_alerted_at"]) < str(existing_ts):
                loc_cards_by_id[cid]["discord_alerted_at"] = uc["discord_alerted_at"]
    loc_cards.sort(key=lambda c: str(c.get("detected_at") or ""), reverse=True)
    merged["cards"] = loc_cards

    up_stories = up.get("stories") if isinstance(up.get("stories"), list) else []
    loc_stories = merged.get("stories") if isinstance(merged.get("stories"), list) else []
    loc_stories_by_id = {s["id"]: s for s in loc_stories if isinstance(s, dict) and s.get("id")}
    for us in up_stories:
        if not isinstance(us, dict) or not us.get("id"):
            continue
        sid = us["id"]
        if sid not in loc_stories_by_id:
            loc_stories.append(us)
            loc_stories_by_id[sid] = us
        elif us.get("discord_alerted_at"):
            existing_ts = loc_stories_by_id[sid].get("discord_alerted_at")
            if not existing_ts or str(us["discord_alerted_at"]) < str(existing_ts):
                loc_stories_by_id[sid]["discord_alerted_at"] = us["discord_alerted_at"]
    merged["stories"] = loc_stories

    if isinstance(merged.get("stats"), dict):
        merged["stats"]["total_cards"] = len(loc_cards)
        merged["stats"]["stories"] = len(loc_stories)
    return merged


def _merge_baselines_payloads(up: dict, loc: dict) -> dict:
    """Merge source_baselines.json preserving cumulative SKU, quota, and lifecycle state."""
    merged = json.loads(json.dumps(up))
    for key, lval in loc.items():
        uval = merged.get(key)
        if key == "cloud_billing_skus" and isinstance(uval, dict) and isinstance(lval, dict):
            comb = json.loads(json.dumps(uval))
            for k, v in lval.items():
                if k in ("skus", "sku_counts") and isinstance(uval.get(k), dict) and isinstance(v, dict):
                    comb[k] = {**uval[k], **v}
                elif k == "seen_model_families" and isinstance(uval.get(k), list) and isinstance(v, list):
                    comb[k] = sorted(set(uval[k]) | set(v))
                elif v is not None:
                    comb[k] = v
            if uval.get("public_complete_at") and not comb.get("public_complete_at"):
                comb["public_complete_at"] = uval["public_complete_at"]
            merged[key] = comb
        elif key == "vertex_ai_quotas" and isinstance(uval, dict) and isinstance(lval, dict):
            comb = json.loads(json.dumps(uval))
            for k, v in lval.items():
                if k == "seen_base_models" and isinstance(uval.get(k), list) and isinstance(v, list):
                    comb[k] = sorted(set(uval[k]) | set(v))
                elif isinstance(uval.get(k), dict) and isinstance(v, dict):
                    comb[k] = {**uval[k], **v}
                else:
                    comb[k] = v
            merged[key] = comb
        elif key == "antigravity_lifecycle" and isinstance(uval, dict) and isinstance(lval, dict):
            comb = json.loads(json.dumps(uval))
            for mid, lentry in lval.items():
                uentry = comb.get(mid)
                if not isinstance(uentry, dict) or not isinstance(lentry, dict):
                    comb[mid] = lentry
                    continue
                entry_m = json.loads(json.dumps(uentry))
                uchans = entry_m.setdefault("channels", {})
                for ch, lrec in (lentry.get("channels") or {}).items():
                    if ch not in uchans or not isinstance(uchans[ch], dict):
                        uchans[ch] = lrec
                    elif isinstance(lrec, dict):
                        crec = dict(uchans[ch])
                        if not crec.get("removed_in") and lrec.get("removed_in"):
                            crec["removed_in"] = lrec["removed_in"]
                        uchans[ch] = crec
                if lentry.get("branch_cut_divergence"):
                    entry_m["branch_cut_divergence"] = lentry["branch_cut_divergence"]
                seen_ev = {
                    (e.get("event"), e.get("channel"), e.get("version"))
                    for e in (entry_m.get("events") or [])
                    if isinstance(e, dict)
                }
                events_m = list(entry_m.get("events") or [])
                for ev in (lentry.get("events") or []):
                    if isinstance(ev, dict):
                        sig = (ev.get("event"), ev.get("channel"), ev.get("version"))
                        if sig not in seen_ev:
                            seen_ev.add(sig)
                            events_m.append(ev)
                if events_m:
                    entry_m["events"] = events_m
                comb[mid] = entry_m
            merged[key] = comb
        elif key == "ai_security_corporate_news" and isinstance(uval, dict) and isinstance(lval, dict):
            comb = json.loads(json.dumps(lval))
            u_seen = uval.get("seen_ids") if isinstance(uval.get("seen_ids"), dict) else {}
            l_seen = comb.get("seen_ids") if isinstance(comb.get("seen_ids"), dict) else {}
            merged_seen: dict[str, list] = {}
            for sk in sorted(set(u_seen) | set(l_seen)):
                uv = u_seen.get(sk) if isinstance(u_seen.get(sk), list) else []
                lv = l_seen.get(sk) if isinstance(l_seen.get(sk), list) else []
                ordered: list = []
                seen_set: set[str] = set()
                for item in uv + lv:
                    s = str(item)
                    if s not in seen_set:
                        seen_set.add(s)
                        ordered.append(item)
                merged_seen[sk] = ordered[-250:]
            comb["seen_ids"] = merged_seen
            # Preserve pending body queue items from both sides without duplicates
            u_q = uval.get("pending_body_queue") if isinstance(uval.get("pending_body_queue"), list) else []
            l_q = comb.get("pending_body_queue") if isinstance(comb.get("pending_body_queue"), list) else []
            q_by_url: dict[str, dict] = {}
            for qi in u_q + l_q:
                if isinstance(qi, dict) and qi.get("url"):
                    q_by_url[str(qi["url"])] = qi
            comb["pending_body_queue"] = list(q_by_url.values())[:100]
            # Preserve cumulative seen incidents by incident_id
            u_inc = uval.get("seen_incidents") if isinstance(uval.get("seen_incidents"), list) else []
            l_inc = comb.get("seen_incidents") if isinstance(comb.get("seen_incidents"), list) else []
            inc_by_id: dict[str, dict] = {}
            for inc in u_inc + l_inc:
                if isinstance(inc, dict):
                    ik = str(inc.get("incident_id") or json.dumps(inc, sort_keys=True))
                    inc_by_id[ik] = inc
            comb["seen_incidents"] = list(inc_by_id.values())[-200:]
            merged[key] = comb
        elif key in ("ag_ide_health", "acp_health") and isinstance(uval, dict) and isinstance(lval, dict):
            comb = json.loads(json.dumps(lval))
            u_cd = uval.get("failed_extraction_cooldown") if isinstance(uval.get("failed_extraction_cooldown"), dict) else {}
            l_cd = comb.get("failed_extraction_cooldown") if isinstance(comb.get("failed_extraction_cooldown"), dict) else {}
            if u_cd or l_cd:
                comb["failed_extraction_cooldown"] = {**u_cd, **l_cd}
            merged[key] = comb
        else:
            merged[key] = lval
    return merged


def _resolve_rebased_conflict_file(wt: pathlib.Path, rel_path: str, run_fn) -> bool:
    """Resolve one data-only rebase conflict inside temporary worktree `wt`.

    During `git rebase origin/main`, stage 2 (--ours) is upstream `origin/main`
    and stage 3 (--theirs) is the local daemon commit being replayed.
    """
    norm = str(rel_path or "").replace("\\", "/").lstrip("./")
    if _is_observation_owned(norm):
        res = run_fn(["git", "checkout", "--ours", "--", rel_path], timeout=30)
        if res.returncode != 0:
            run_fn(["git", "rm", "--ignore-unmatch", "--", rel_path], timeout=30)
        return run_fn(["git", "add", "--", rel_path], timeout=30).returncode == 0

    up_raw = _git_stage_bytes(wt, 2, rel_path, run_fn)
    loc_raw = _git_stage_bytes(wt, 3, rel_path, run_fn)
    target = wt / rel_path
    target.parent.mkdir(parents=True, exist_ok=True)

    try:
        if norm == "data/seen_ids.json" and up_raw is not None and loc_raw is not None:
            up_list = json.loads(up_raw.decode("utf-8"))
            loc_list = json.loads(loc_raw.decode("utf-8"))
            if isinstance(up_list, list) and isinstance(loc_list, list):
                merged_ids = sorted({str(x) for x in up_list} | {str(x) for x in loc_list})
                target.write_text(json.dumps(merged_ids, indent=2, ensure_ascii=False), encoding="utf-8")
                return run_fn(["git", "add", "--", rel_path], timeout=30).returncode == 0

        if norm == "data/discord_receipts.json" and up_raw is not None and loc_raw is not None:
            up_map = json.loads(up_raw.decode("utf-8"))
            loc_map = json.loads(loc_raw.decode("utf-8"))
            if isinstance(up_map, dict) and isinstance(loc_map, dict):
                merged_map = {**up_map, **loc_map}
                target.write_text(json.dumps(merged_map, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
                return run_fn(["git", "add", "--", rel_path], timeout=30).returncode == 0

        if norm in ("data/feed.json", "docs/data/feed.json") and up_raw is not None and loc_raw is not None:
            up_feed = json.loads(up_raw.decode("utf-8"))
            loc_feed = json.loads(loc_raw.decode("utf-8"))
            if isinstance(up_feed, dict) and isinstance(loc_feed, dict):
                merged_feed = _merge_feed_payloads(up_feed, loc_feed)
                target.write_text(json.dumps(merged_feed, indent=2, ensure_ascii=False), encoding="utf-8")
                return run_fn(["git", "add", "--", rel_path], timeout=30).returncode == 0

        if norm == "data/source_baselines.json" and up_raw is not None and loc_raw is not None:
            up_bl = json.loads(up_raw.decode("utf-8"))
            loc_bl = json.loads(loc_raw.decode("utf-8"))
            if isinstance(up_bl, dict) and isinstance(loc_bl, dict):
                merged_bl = _merge_baselines_payloads(up_bl, loc_bl)
                target.write_text(json.dumps(merged_bl, indent=2), encoding="utf-8")
                return run_fn(["git", "add", "--", rel_path], timeout=30).returncode == 0

        if norm == "data/antigravity_discovery_correlator.json" and up_raw is not None and loc_raw is not None:
            up_c = json.loads(up_raw.decode("utf-8"))
            loc_c = json.loads(loc_raw.decode("utf-8"))
            if isinstance(up_c, dict) and isinstance(loc_c, dict):
                merged_c = json.loads(json.dumps(up_c))
                for k, lv in loc_c.items():
                    uv = merged_c.get(k)
                    if isinstance(uv, dict) and isinstance(lv, dict):
                        comb = dict(lv)
                        u_fs = str(uv.get("first_seen_at") or "")
                        l_fs = str(lv.get("first_seen_at") or "")
                        if u_fs and (not l_fs or u_fs < l_fs):
                            comb["first_seen_at"] = u_fs
                            if uv.get("first_seen_surface"):
                                comb["first_seen_surface"] = uv["first_seen_surface"]
                        u_surf = uv.get("correlated_surfaces") if isinstance(uv.get("correlated_surfaces"), list) else []
                        l_surf = lv.get("correlated_surfaces") if isinstance(lv.get("correlated_surfaces"), list) else []
                        comb["correlated_surfaces"] = sorted({str(s) for s in u_surf + l_surf if s})
                        merged_c[k] = comb
                    else:
                        merged_c[k] = lv
                target.write_text(json.dumps(merged_c, indent=2, sort_keys=True), encoding="utf-8")
                return run_fn(["git", "add", "--", rel_path], timeout=30).returncode == 0

        if norm == "data/novelty_db.json" and up_raw is not None and loc_raw is not None:
            up_db = json.loads(up_raw.decode("utf-8"))
            loc_db = json.loads(loc_raw.decode("utf-8"))
            if isinstance(up_db, dict) and isinstance(loc_db, dict):
                merged_db = json.loads(json.dumps(loc_db))
                u_f = up_db.get("findings") if isinstance(up_db.get("findings"), dict) else {}
                l_f = merged_db.setdefault("findings", {})
                if isinstance(l_f, dict):
                    for fid, urec in u_f.items():
                        if fid not in l_f:
                            l_f[fid] = urec
                        elif isinstance(urec, dict) and isinstance(l_f[fid], dict):
                            u_fs = str(urec.get("first_seen_at") or "")
                            l_fs = str(l_f[fid].get("first_seen_at") or "")
                            if u_fs and (not l_fs or u_fs < l_fs):
                                l_f[fid]["first_seen_at"] = u_fs
                target.write_text(json.dumps(merged_db, indent=2, sort_keys=True, ensure_ascii=False), encoding="utf-8")
                return run_fn(["git", "add", "--", rel_path], timeout=30).returncode == 0

        if norm == "data/help_center_state.json" and up_raw is not None and loc_raw is not None:
            up_hc = json.loads(up_raw.decode("utf-8"))
            loc_hc = json.loads(loc_raw.decode("utf-8"))
            if isinstance(up_hc, dict) and isinstance(loc_hc, dict):
                merged_hc = json.loads(json.dumps(loc_hc))
                merged_hc["seeded_sources"] = {
                    **(up_hc.get("seeded_sources") or {}),
                    **(loc_hc.get("seeded_sources") or {}),
                }
                merged_hc["known_articles"] = {
                    **(up_hc.get("known_articles") or {}),
                    **(loc_hc.get("known_articles") or {}),
                }
                for qkey, cap in (("pending_body_queue", 120), ("overflow_backlog", 500)):
                    uq = up_hc.get(qkey) if isinstance(up_hc.get(qkey), list) else []
                    lq = loc_hc.get(qkey) if isinstance(loc_hc.get(qkey), list) else []
                    by_url: dict[str, dict] = {}
                    for qi in uq + lq:
                        if isinstance(qi, dict) and qi.get("url"):
                            by_url[str(qi["url"])] = qi
                    merged_hc[qkey] = list(by_url.values())[:cap]
                target.write_text(json.dumps(merged_hc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
                return run_fn(["git", "add", "--", rel_path], timeout=30).returncode == 0

        if norm.startswith("data/history/") and norm.endswith(".jsonl") and up_raw is not None and loc_raw is not None:
            by_key: dict[str, dict] = {}
            for raw_blob in (up_raw, loc_raw):
                for line in raw_blob.decode("utf-8").splitlines():
                    s = line.strip()
                    if not s:
                        continue
                    row = json.loads(s)
                    k = str(row.get("date") or json.dumps(row, sort_keys=True, ensure_ascii=False))
                    by_key[k] = row
            lines = [json.dumps(by_key[k], ensure_ascii=False) for k in sorted(by_key.keys())]
            target.write_text("\n".join(lines) + ("\n" if lines else ""), encoding="utf-8")
            return run_fn(["git", "add", "--", rel_path], timeout=30).returncode == 0
    except Exception as exc:
        print(f"::warning::Structured conflict merge failed for {rel_path}: {exc}")
        return False

    res = run_fn(["git", "checkout", "--theirs", "--", rel_path], timeout=30)
    if res.returncode != 0:
        run_fn(["git", "rm", "--ignore-unmatch", "--", rel_path], timeout=30)
    return run_fn(["git", "add", "--", rel_path], timeout=30).returncode == 0


def _safe_rebase_push(root: pathlib.Path, attempts: int = 3) -> bool:
    """Push HEAD:main using an isolated temporary worktree for rebasing.

    Rebasing inside a detached worktree prevents unstaged/concurrent daemon writes
    in `root` from blocking `git rebase` or needing `--autostash`. Data-only
    conflicts merge structurally (preserving upstream observations, receipts,
    seen marks, and cards); code conflicts abort cleanly and never force-push.
    """
    env = {**os.environ, "GIT_EDITOR": "true", "GIT_TERMINAL_PROMPT": "0"}

    def run(cmd, cwd=root, timeout=120):
        return subprocess.run(cmd, cwd=str(cwd), capture_output=True, timeout=timeout, env=env)

    head_res = run(["git", "rev-parse", "HEAD"], timeout=30)
    if head_res.returncode != 0:
        return False
    local_head = head_res.stdout.decode("utf-8", "replace").strip()

    for _attempt in range(max(1, attempts)):
        fetch_res = run(["git", "fetch", "-q", "origin", "main"], timeout=60)
        if fetch_res.returncode != 0:
            err = fetch_res.stderr.decode("utf-8", "replace").strip()
            print(f"::warning::git fetch origin main failed: {err}")
            continue
        behind = run(["git", "rev-list", "--count", f"{local_head}..origin/main"], timeout=30)
        behind_n = (behind.stdout.decode("utf-8", "replace").strip() if behind.returncode == 0 else "0")
        if behind_n in ("0", ""):
            push_res = run(["git", "push", "-q", "origin", f"{local_head}:refs/heads/main"], timeout=120)
            if push_res.returncode == 0:
                return True
            err = push_res.stderr.decode("utf-8", "replace").strip()
            print(f"::warning::Fast-forward push failed (will retry with rebase): {err}")
            continue

        tmp_dir = pathlib.Path(tempfile.mkdtemp(prefix="mp-rebase-"))
        try:
            wt_add = run(["git", "worktree", "add", "--detach", "-q", str(tmp_dir), local_head], timeout=60)
            if wt_add.returncode != 0:
                err = wt_add.stderr.decode("utf-8", "replace").strip()
                print(f"::warning::git worktree add failed: {err}")
                return False

            def run_wt(cmd, timeout=120):
                return run(cmd, cwd=tmp_dir, timeout=timeout)

            reb = run_wt(["git", "rebase", "origin/main"], timeout=120)
            if reb.returncode != 0:
                conflicts = run_wt(["git", "diff", "--name-only", "--diff-filter=U"], timeout=30)
                conflict_paths = [
                    ln.strip()
                    for ln in conflicts.stdout.decode("utf-8", "replace").splitlines()
                    if ln.strip()
                ]
                if not conflict_paths or not _data_only_conflict(conflict_paths):
                    err = reb.stderr.decode("utf-8", "replace").strip()
                    print(f"::warning::Rebase aborted (non-data conflict or error): {conflict_paths or err}")
                    run_wt(["git", "rebase", "--abort"], timeout=30)
                    return False

                resolved = True
                for _round in range(5):
                    for p in conflict_paths:
                        if not _resolve_rebased_conflict_file(tmp_dir, p, run_wt):
                            resolved = False
                            break
                    if not resolved:
                        break
                    cont = run_wt(["git", "rebase", "--continue"], timeout=120)
                    if cont.returncode == 0:
                        break
                    remaining = run_wt(["git", "diff", "--name-only", "--diff-filter=U"], timeout=30)
                    conflict_paths = [
                        ln.strip()
                        for ln in remaining.stdout.decode("utf-8", "replace").splitlines()
                        if ln.strip()
                    ]
                    if not conflict_paths or not _data_only_conflict(conflict_paths):
                        resolved = False
                        break
                else:
                    resolved = False

                if not resolved:
                    run_wt(["git", "rebase", "--abort"], timeout=30)
                    return False

            rebased_res = run_wt(["git", "rev-parse", "HEAD"], timeout=30)
            if rebased_res.returncode != 0:
                return False
            rebased_sha = rebased_res.stdout.decode("utf-8", "replace").strip()

            push_res = run_wt(["git", "push", "-q", "origin", f"{rebased_sha}:refs/heads/main"], timeout=120)
            if push_res.returncode != 0:
                err = push_res.stderr.decode("utf-8", "replace").strip()
                print(f"::warning::Rebased push failed (will retry): {err}")
                continue

            # Sync root branch ref and index to the pushed commit without clobbering
            # any concurrent unstaged daemon writes already sitting in root's worktree.
            unstaged = run(["git", "diff", "--name-only"], timeout=30)
            staged = run(["git", "diff", "--cached", "--name-only"], timeout=30)
            dirty_now = {
                ln.strip().replace("\\", "/")
                for res in (unstaged, staged)
                for ln in res.stdout.decode("utf-8", "replace").splitlines()
                if ln.strip()
            }
            changed = run(["git", "diff", "--name-only", local_head, rebased_sha], timeout=30)
            rebased_changed = {
                ln.strip().replace("\\", "/")
                for ln in changed.stdout.decode("utf-8", "replace").splitlines()
                if ln.strip()
            }

            run(["git", "reset", "--mixed", "-q", rebased_sha], timeout=30)
            for p in sorted(rebased_changed - dirty_now):
                exists_in_target = run(["git", "cat-file", "-e", f"{rebased_sha}:{p}"], timeout=15).returncode == 0
                if exists_in_target:
                    run(["git", "checkout", rebased_sha, "--", p], timeout=30)
                else:
                    target_p = root / p
                    if target_p.is_file():
                        target_p.unlink()
            return True
        finally:
            run(["git", "worktree", "remove", "--force", str(tmp_dir)], timeout=30)
            shutil.rmtree(tmp_dir, ignore_errors=True)
            run(["git", "worktree", "prune"], timeout=30)
    return False


class ModelPulseHandler(SimpleHTTPRequestHandler):
    """Serves docs/ static files plus live /api/scan and /api/diff endpoints."""

    engine = TrackerEngine(github_user=os.environ.get("GITHUB_USER", "statswire"))

    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=str(DOCS_DIR), **kwargs)

    def _send_json(self, payload: dict, status: int = 200) -> None:
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/api/diff":
            qs = parse_qs(parsed.query)
            old_ver = (qs.get("old") or [""])[0]
            new_ver = (qs.get("new") or [""])[0]
            try:
                cards = self.engine.custom_antigravity_diff(old_ver, new_ver)
                self._send_json({"cards": cards})
            except Exception as exc:
                self._send_json({"error": str(exc)}, status=400)
            return
        super().do_GET()

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/api/scan":
            if not _authorized_scan(self.headers, os.environ.get("MODELPULSE_SCAN_TOKEN", "").strip()):
                self._send_json({"error": "Unauthorized"}, status=401)
                return
            try:
                feed = self.engine.run_all_scans(notify_discord=True)
                self._send_json(feed)
            except Exception as exc:
                self._send_json({"error": str(exc)}, status=500)
            return
        self._send_json({"error": "Not found"}, status=404)


def print_cards_cli(cards: list) -> None:
    for card in cards:
        print("=" * 72)
        print(f"  {card['header']}")
        print(f"  {card['title']}  ({card.get('build_label', 'Build')}: {card['build_transition']})")
        print("-" * 72)
        for m in card.get("models", []):
            print(f"  • {m['name']} — {m['id']}")
        print(f"\n  Evidence: {card['evidence']}")
        print(f"  Source:   {card['source_text']}")
        print("=" * 72 + "\n")


def _build_status_summary(feed: dict) -> str:
    stats = feed.get("stats") or {}
    sh = feed.get("source_health") or {}
    items = [
        v
        for val in sh.values()
        if isinstance(val, dict)
        for v in ([val] + list((val.get("subsources") or {}).values()))
    ]
    active = [v for v in items if v.get("status") not in ("disabled", "skipped")]
    ok_cnt = sum(1 for v in active if v.get("status") == "ok" and not v.get("stale"))
    return json.dumps(
        {
            "last_scan": feed.get("generated_at"),
            "scan_completed_at": feed.get("scan_completed_at"),
            "sources_ok": stats.get("sources_ok"),
            "health_ok": ok_cnt,
            "health_total": len(active),
            "stories": stats.get("stories"),
            "mode": stats.get("scan_mode", "full"),
        }
    )


def _heartbeat_files(feed_bytes: bytes) -> dict[str, bytes]:
    feed = json.loads(feed_bytes)
    manifest = write_feed_manifest(feed_bytes, feed, [])
    return {
        "status.json": _build_status_summary(feed).encode("utf-8"),
        "feed.json": feed_bytes,
        "feed-manifest.json": json.dumps(manifest).encode("utf-8"),
    }


def run_ci_daemon(
    github_user: str,
    loop_minutes: float = 335.0,
    fast_interval: float = 20.0,
    full_interval: float = 180.0,
    publish_interval: float = 1800.0,
) -> None:
    """
    Warm single-process dual-lane CI daemon:
      - Fast lane polls every `fast_interval` seconds on the main loop without cold Python startups.
      - Deep scan runs asynchronously in a background worker thread every `full_interval` seconds
        so fast-lane alerts experience a 0.0s blind window while deep scans are in flight.
    """
    git_lock = threading.Lock()
    state_lock = threading.Lock()
    state = {
        "pending_publish": False,
        "last_publish_ts": time.monotonic() - 240.0,
        "stop": False,
    }

    def _git_out(cmd: list[str], input_bytes: bytes | None = None) -> str:
        res = subprocess.run(cmd, cwd=str(ROOT_DIR), input=input_bytes, capture_output=True, timeout=60, check=True)
        return res.stdout.decode("utf-8", "replace").strip()

    try:
        start_sha = _git_out(["git", "rev-parse", "HEAD"])
    except Exception:
        start_sha = ""

    def _push_heartbeat() -> None:
        if not FEED_FILE.is_file():
            return
        with git_lock:
            try:
                entries = []
                for name, content in _heartbeat_files(FEED_FILE.read_bytes()).items():
                    blob = _git_out(["git", "hash-object", "-w", "--stdin"], input_bytes=content)
                    entries.append(f"100644 blob {blob}\t{name}\n")
                tree_spec = "".join(entries).encode("utf-8")
                tree_sha = _git_out(["git", "mktree"], input_bytes=tree_spec)
                commit_sha = _git_out(["git", "commit-tree", tree_sha, "-m", "scanner heartbeat"])
                subprocess.run(
                    ["git", "push", "-q", "-f", "origin", f"{commit_sha}:refs/heads/status"],
                    cwd=str(ROOT_DIR),
                    timeout=60,
                    check=True,
                )
            except Exception as exc:
                print(f"::warning::Heartbeat push failed: {type(exc).__name__}")

    def _publish_if_needed(force: bool = False) -> bool:
        """Commit & push feed/baseline updates to origin/main. Returns True if upstream code changed."""
        with state_lock:
            due = force or state["pending_publish"] or ((time.monotonic() - state["last_publish_ts"]) >= publish_interval)
        if not due:
            return False

        with git_lock:
            paths = [
                "data/feed.json",
                "data/feed-manifest.json",
                "data/seen_ids.json",
                "data/source_baselines.json",
                "data/hints.json",
                "docs/data/feed.json",
            ]
            for extra in (
                "data/discord_receipts.json",
                "data/gcp_quota_metadata.json",
                "data/gcp_quota_freshness.json",
                "data/native_distributions_state.json",
                "data/novelty_db.json",
                *_PERSISTED_EXTENDED_STATE_PATHS,
                "data/history/benchmarks_daily.jsonl",
                "data/history/openrouter_daily.jsonl",
                "data/history/pricing_daily.jsonl",
                "docs/feed.xml",
                "docs/feed.json",
                "docs/feeds",
                "docs/data/feed-manifest.json",
                "docs/models",
                "docs/outcomes.html",
                "docs/sitemap.xml",
                "docs/insights-outliers.json",
            ):
                if (ROOT_DIR / extra).exists():
                    paths.append(extra)
            existing_paths = [p for p in paths if (ROOT_DIR / p).exists() and not _is_observation_owned(p)]
            if not existing_paths:
                return False
            # Substantive-change gate: scans rewrite generated_at/last_checked on
            # every tick, which used to produce a near-empty commit every cycle.
            # Publish only when content (minus volatile timestamps) actually changed.
            digest_paths = [
                p for p in (
                    "data/feed.json", "data/seen_ids.json", "data/source_baselines.json",
                    "data/hints.json", "data/discord_receipts.json", "data/gcp_quota_metadata.json",
                    "data/native_distributions_state.json", "data/novelty_db.json",
                    *_PERSISTED_EXTENDED_STATE_PATHS,
                ) if (ROOT_DIR / p).exists()
            ]
            digest_file = ROOT_DIR / ".cache" / "last_published_digest"
            digest = _feed_content_digest(ROOT_DIR, digest_paths)
            if not force:
                try:
                    if digest_file.is_file() and digest_file.read_text(encoding="utf-8").strip() == digest:
                        with state_lock:
                            state["pending_publish"] = False
                            state["last_publish_ts"] = time.monotonic()
                        return False
                except Exception:
                    pass
            subprocess.run(["git", "add", *existing_paths], cwd=str(ROOT_DIR), timeout=30, check=False)
            diff_chk = subprocess.run(["git", "diff", "--cached", "--quiet"], cwd=str(ROOT_DIR), timeout=15)
            if diff_chk.returncode == 0:
                with state_lock:
                    state["pending_publish"] = False
                    state["last_publish_ts"] = time.monotonic()
                return False

            pre_sha = _git_out(["git", "rev-parse", "HEAD"])
            commit_res = subprocess.run(
                ["git", "commit", "-q", "-m", "chore(feed): update detected model diffs"],
                cwd=str(ROOT_DIR),
                capture_output=True,
                timeout=30,
                check=False,
            )
            if commit_res.returncode != 0:
                err = commit_res.stderr.decode("utf-8", "replace").strip()
                subprocess.run(["git", "reset", "--mixed", "-q", pre_sha], cwd=str(ROOT_DIR), capture_output=True, timeout=15)
                with state_lock:
                    state["pending_publish"] = True
                print(f"::warning::Feed commit failed: {err}")
                return False
            if not _safe_rebase_push(ROOT_DIR):
                subprocess.run(["git", "reset", "--mixed", "-q", pre_sha], cwd=str(ROOT_DIR), capture_output=True, timeout=15)
                with state_lock:
                    state["pending_publish"] = True
                print("::warning::Feed push failed; will retry next cycle.")
                return False

            with state_lock:
                state["pending_publish"] = False
                state["last_publish_ts"] = time.monotonic()
            try:
                digest_file.parent.mkdir(parents=True, exist_ok=True)
                digest_file.write_text(digest, encoding="utf-8")
            except Exception:
                pass

            if start_sha:
                code_diff = subprocess.run(
                    ["git", "diff", "--quiet", start_sha, "HEAD", "--", "tracker/", "server.py", ".github/"],
                    cwd=str(ROOT_DIR),
                    timeout=15,
                )
                if code_diff.returncode != 0:
                    print("Tracker code changed upstream; ending warm daemon so the next run uses the new code.")
                    return True
        return False

    fast_engine = TrackerEngine(github_user=github_user)
    full_engine = TrackerEngine(github_user=github_user)
    end_mono = time.monotonic() + (loop_minutes * 60.0)

    def _deep_scan_worker() -> None:
        next_full = 0.0
        while not state["stop"] and time.monotonic() < end_mono:
            now_m = time.monotonic()
            if now_m < next_full:
                time.sleep(min(1.0, next_full - now_m))
                continue
            t0 = time.monotonic()
            try:
                quota_meta_file = ROOT_DIR / "data" / "gcp_quota_metadata.json"
                quota_mtime_before = quota_meta_file.stat().st_mtime if quota_meta_file.is_file() else 0.0
                feed = full_engine.run_all_scans(notify_discord=True, fast_only=False)
                quota_mtime_after = quota_meta_file.stat().st_mtime if quota_meta_file.is_file() else 0.0
                print(f"[ModelPulse:daemon] Deep scan completed in {time.monotonic() - t0:.1f}s ({feed['stats']['new_in_this_scan']} new)", flush=True)
                _push_heartbeat()
                # Baselines mtime alone no longer triggers publishes: every scan
                # rewrites last_checked timestamps, which caused near-empty
                # commits every tick. Baselines flush on new-card publishes, real
                # GCP quota metadata deltas, the publish interval, and final force-publish.
                if feed["stats"]["new_in_this_scan"] > 0 or quota_mtime_after > quota_mtime_before:
                    with state_lock:
                        state["pending_publish"] = True
                if _publish_if_needed():
                    with state_lock:
                        state["stop"] = True
                    break
            except Exception as exc:
                print(f"::warning::Deep scan worker warning: {type(exc).__name__}: {exc}", flush=True)
            next_full = time.monotonic() + full_interval

    bg_thread = threading.Thread(target=_deep_scan_worker, name="modelpulse-deep-scan", daemon=True)
    bg_thread.start()

    try:
        while not state["stop"] and time.monotonic() < end_mono:
            iter_t0 = time.monotonic()
            try:
                feed_fast = fast_engine.run_all_scans(notify_discord=True, fast_only=True)
                if feed_fast["stats"]["new_in_this_scan"] > 0:
                    _push_heartbeat()
                    with state_lock:
                        state["pending_publish"] = True
                if _publish_if_needed():
                    with state_lock:
                        state["stop"] = True
                    break
            except Exception as exc:
                print(f"::warning::Fast scan tick warning: {type(exc).__name__}: {exc}", flush=True)

            elapsed = time.monotonic() - iter_t0
            sleep_s = max(1.0, fast_interval - elapsed)
            deadline = time.monotonic() + sleep_s
            while not state["stop"] and time.monotonic() < deadline and time.monotonic() < end_mono:
                time.sleep(min(1.0, deadline - time.monotonic()))
    finally:
        with state_lock:
            state["stop"] = True
        bg_thread.join(timeout=30.0)
        _publish_if_needed(force=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="Stats Wire Model Tracker — First-to-Report AI Model & Build Diff Tracker")
    parser.add_argument("--scan", action="store_true", help="Run all scanners once, update feed.json, and exit.")
    parser.add_argument("--fast", action="store_true", help="Run only the fast-lane JSON endpoints (OpenRouter, live /models APIs, public gateways) and exit.")
    parser.add_argument("--daemon", action="store_true", help="Run warm single-process dual-lane CI daemon loop.")
    parser.add_argument("--diff", nargs=2, metavar=("OLD_VER", "NEW_VER"), help="Diff two Antigravity build versions.")
    parser.add_argument("--serve", action="store_true", help="Start local web dashboard server.")
    parser.add_argument("--port", type=int, default=8787, help="Port for local web dashboard (default: 8787).")
    args = parser.parse_args()

    gh_user = os.environ.get("GITHUB_USER", "statswire")
    if args.daemon:
        run_ci_daemon(
            github_user=gh_user,
            loop_minutes=float(os.environ.get("LOOP_MINUTES", "335")),
            fast_interval=float(os.environ.get("FAST_INTERVAL_SECONDS", "20")),
            full_interval=float(os.environ.get("FULL_INTERVAL_SECONDS", "180")),
        )
        return

    engine = TrackerEngine(github_user=gh_user)

    if args.diff:
        cards = engine.custom_antigravity_diff(args.diff[0], args.diff[1])
        print_cards_cli(cards)
        return

    if args.fast:
        feed = engine.run_all_scans(notify_discord=True, fast_only=True)
        print(f"\n[ModelPulse] Fast-lane scan complete! ({feed['stats']['new_in_this_scan']} new, {len(feed['cards'])} total cards)")
        return

    if args.scan:
        feed = engine.run_all_scans(notify_discord=True)
        print(f"\n[ModelPulse] Scan complete! Generated {len(feed['cards'])} diff cards.")
        print_cards_cli(feed["cards"][:6])
        return

    # Default or --serve: ensure feed exists, then launch server
    if not DOCS_FEED_FILE.exists():
        engine.run_all_scans(notify_discord=False)

    server = ThreadingHTTPServer(("127.0.0.1", args.port), ModelPulseHandler)
    print(f"\n🚀 ModelPulse Live Dashboard running at: http://localhost:{args.port}")
    print("   Press Ctrl+C to stop.\n")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down server.")
        server.server_close()


if __name__ == "__main__":
    main()
