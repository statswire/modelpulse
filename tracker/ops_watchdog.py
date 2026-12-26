"""Independent scanner-health watchdog and workflow re-dispatch circuit breaker.

Keeps all policy decisions pure and deterministic (explicit ``now`` parameter)
so GitHub Actions workflows remain thin wrappers backed by unit tests.
"""

from __future__ import annotations

import argparse
from datetime import datetime, timedelta, timezone
import json
import os
import pathlib
import re
import subprocess
import sys
from typing import Any, Dict, Iterable, List, Optional, Tuple
import urllib.error
import urllib.request

from tracker.health import summarize, timestamp

ALERT_ISSUE_TITLE = "[ModelPulse Health Alert] Automated Diff Scanner unhealthy or stale"
ALERT_ISSUE_LABEL = "scanner-health"
DEFAULT_MAX_CONSECUTIVE_FAILURES = 2
DEFAULT_MAX_FAILURES_PER_HOUR = 3
DEFAULT_ALERT_CONSECUTIVE_FAILURES = 3
DEFAULT_STALE_MINUTES = 45
DEFAULT_ISSUE_REMINDER_HOURS = 6

_SECRET_PATTERNS = (
    re.compile(r"https://(?:ptb\.|canary\.)?discord(?:app)?\.com/api/webhooks/[^\s\"'<>]+", re.I),
    re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[A-Za-z0-9_]{12,}\b"),
    re.compile(r"\b(?:sk|AIza)[A-Za-z0-9_\-]{16,}\b"),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-]{12,}"),
)


def sanitize_ops_text(text: str) -> str:
    """Strip any accidental tokens, webhook URLs, or bearer secrets from ops messages."""
    clean = str(text or "")
    for pat in _SECRET_PATTERNS:
        clean = pat.sub("<redacted>", clean)
    return clean


def _count_failure_streak(
    completed_runs: Iterable[Dict[str, Any]],
    *,
    now: datetime,
    window_minutes: int = 60,
    ignore_run_id: Optional[int] = None,
) -> Tuple[int, int, Optional[str], Optional[datetime]]:
    """Return (consecutive_failures, failures_in_window, last_success_at_iso, latest_failure_ts).

    Cancelled runs (e.g., push-triggered supersedes) are ignored when computing
    the consecutive failure streak so routine deployments never trip alerts.
    """
    rows: List[Dict[str, Any]] = []
    for r in completed_runs or []:
        if not isinstance(r, dict):
            continue
        if ignore_run_id is not None and r.get("id") == ignore_run_id:
            continue
        if (r.get("status") or "").lower() not in ("", "completed"):
            continue
        rows.append(r)

    rows.sort(
        key=lambda r: timestamp(r.get("updated_at") or r.get("created_at"))
        or datetime.min.replace(tzinfo=timezone.utc),
        reverse=True,
    )

    consecutive = 0
    streak_broken = False
    failures_in_window = 0
    last_success_iso: Optional[str] = None
    latest_failure_ts: Optional[datetime] = None
    cutoff = now - timedelta(minutes=window_minutes)

    for r in rows:
        conc = str(r.get("conclusion") or "").lower()
        ts = timestamp(r.get("updated_at") or r.get("created_at"))
        if conc in ("cancelled", "skipped", "neutral", ""):
            continue
        if conc == "success":
            if last_success_iso is None:
                last_success_iso = r.get("updated_at") or r.get("created_at")
            streak_broken = True
        elif conc in ("failure", "timed_out", "startup_failure", "action_required"):
            if latest_failure_ts is None and ts is not None:
                latest_failure_ts = ts
            if not streak_broken:
                consecutive += 1
            if ts is not None and ts >= cutoff:
                failures_in_window += 1
        else:
            streak_broken = True

    return consecutive, failures_in_window, last_success_iso, latest_failure_ts


def evaluate_redispatch(
    *,
    job_status: str,
    tests_outcome: str,
    daemon_outcome: str,
    completed_runs: Iterable[Dict[str, Any]],
    now: Optional[datetime] = None,
    max_consecutive_failures: int = DEFAULT_MAX_CONSECUTIVE_FAILURES,
    max_failures_per_hour: int = DEFAULT_MAX_FAILURES_PER_HOUR,
    current_run_id: Optional[int] = None,
) -> Dict[str, Any]:
    """Decide whether model-tracker.yml should immediately re-dispatch itself.

    Prevents tight failure loops (hundreds of wasted GitHub Actions runs) while
    preserving uninterrupted 5.6-hour daemon chaining during healthy operation.
    """
    ref_now = now or datetime.now(timezone.utc)
    job = (job_status or "").strip().lower()
    tests = (tests_outcome or "").strip().lower()
    daemon = (daemon_outcome or "").strip().lower()

    prior_streak, prior_hour_failures, last_success, _ = _count_failure_streak(
        completed_runs, now=ref_now, window_minutes=60, ignore_run_id=current_run_id
    )

    if tests != "success":
        return {
            "allow": False,
            "reason": "unit_tests_failed",
            "consecutive_failures": prior_streak + 1,
            "failures_last_hour": prior_hour_failures + 1,
            "last_success_at": last_success,
            "message": (
                "Re-dispatch suppressed: unit/invariant tests failed. "
                "Hourly cron watchdog or the next fix push will resume scanning."
            ),
        }

    if job == "success" and daemon == "success":
        return {
            "allow": True,
            "reason": "healthy_loop_continuation",
            "consecutive_failures": 0,
            "failures_last_hour": prior_hour_failures,
            "last_success_at": ref_now.isoformat(),
            "message": "Healthy warm-daemon loop finished; re-dispatching next cycle.",
        }

    if job == "cancelled":
        return {
            "allow": False,
            "reason": "run_cancelled",
            "consecutive_failures": prior_streak,
            "failures_last_hour": prior_hour_failures,
            "last_success_at": last_success,
            "message": "Run was cancelled (superseded); skipping re-dispatch.",
        }

    total_streak = prior_streak + 1
    total_hour = prior_hour_failures + 1
    if total_streak >= max_consecutive_failures or total_hour >= max_failures_per_hour:
        return {
            "allow": False,
            "reason": "circuit_breaker_open",
            "consecutive_failures": total_streak,
            "failures_last_hour": total_hour,
            "last_success_at": last_success,
            "message": (
                f"Circuit breaker open ({total_streak} consecutive failure(s), "
                f"{total_hour} failure(s) in the last 60m). Skipping immediate re-dispatch; "
                "hourly cron watchdog will retry."
            ),
        }

    return {
        "allow": True,
        "reason": "transient_failure_retry",
        "consecutive_failures": total_streak,
        "failures_last_hour": total_hour,
        "last_success_at": last_success,
        "message": (
            f"Transient failure ({total_streak}/{max_consecutive_failures}); "
            "allowing one bounded immediate retry."
        ),
    }


def evaluate_scanner_health(
    *,
    completed_runs: Iterable[Dict[str, Any]],
    heartbeat_status: Optional[Dict[str, Any]],
    feed_manifest: Optional[Dict[str, Any]] = None,
    source_health: Optional[Dict[str, Any]] = None,
    now: Optional[datetime] = None,
    alert_consecutive_failures: int = DEFAULT_ALERT_CONSECUTIVE_FAILURES,
    stale_minutes: int = DEFAULT_STALE_MINUTES,
) -> Dict[str, Any]:
    """Evaluate independent scanner health from workflow history and heartbeat timestamps."""
    ref_now = now or datetime.now(timezone.utc)
    consecutive_failures, failures_last_hour, last_success_run, latest_failure_ts = _count_failure_streak(
        completed_runs, now=ref_now, window_minutes=60
    )

    hb = heartbeat_status if isinstance(heartbeat_status, dict) else {}
    man = feed_manifest if isinstance(feed_manifest, dict) else {}

    hb_ts = timestamp(hb.get("scan_completed_at") or hb.get("last_scan"))
    man_ts = timestamp(man.get("scan_completed_at") or man.get("generated_at"))
    latest_scan_ts = max((t for t in (hb_ts, man_ts) if t is not None), default=None)
    latest_scan_iso = latest_scan_ts.isoformat() if latest_scan_ts is not None else None
    scan_age_minutes: Optional[float] = (
        round((ref_now - latest_scan_ts).total_seconds() / 60.0, 1)
        if latest_scan_ts is not None
        else None
    )

    health_summary: Optional[Dict[str, Any]] = None
    if isinstance(source_health, dict) and source_health:
        cloned = json.loads(json.dumps(source_health))
        health_summary = summarize(cloned, ref_now)

    # A 5.6-hour warm daemon remains "in_progress" while actively scanning.
    # If a fresh scan heartbeat landed strictly AFTER the most recent failed run,
    # live scanning has already recovered and should not keep alerting on old failures.
    superseded_by_live_scan = (
        latest_scan_ts is not None
        and scan_age_minutes is not None
        and scan_age_minutes <= stale_minutes
        and latest_failure_ts is not None
        and latest_scan_ts > latest_failure_ts
    )

    reasons: List[str] = []
    if consecutive_failures >= alert_consecutive_failures and not superseded_by_live_scan:
        reasons.append(
            f"Repeated workflow failures: {consecutive_failures} consecutive failed runs "
            f"({failures_last_hour} in the last 60m)."
        )

    if latest_scan_ts is None:
        reasons.append("Missing scan timestamp in both heartbeat status and feed manifest.")
    elif scan_age_minutes is not None and scan_age_minutes > stale_minutes:
        reasons.append(
            f"Stale scan timestamp: last scan completed {scan_age_minutes:.1f} min ago "
            f"(threshold: {stale_minutes} min, last={latest_scan_iso})."
        )

    sources_ok = hb.get("sources_ok")
    if health_summary is not None:
        sources_ok = health_summary.get("sources_ok")
        if health_summary.get("sources_total", 0) > 0 and health_summary.get("sources_ok", 0) == 0:
            reasons.append(
                f"Zero healthy top-level scanners ({health_summary['sources_ok']}/"
                f"{health_summary['sources_total']} ok; children "
                f"{health_summary['children_ok']}/{health_summary['children_total']} ok)."
            )
    elif isinstance(sources_ok, int) and sources_ok == 0:
        reasons.append("Heartbeat reports 0 healthy top-level scanners.")

    return {
        "healthy": len(reasons) == 0,
        "checked_at": ref_now.isoformat(),
        "consecutive_failures": consecutive_failures,
        "failures_last_hour": failures_last_hour,
        "last_workflow_success_at": last_success_run,
        "latest_scan_completed_at": latest_scan_iso,
        "scan_age_minutes": scan_age_minutes,
        "sources_ok": sources_ok,
        "health_summary": health_summary,
        "reasons": reasons,
    }


def format_alert_markdown(report: Dict[str, Any], repo: str = "statswire/modelpulse") -> str:
    """Format a sanitized, credential-free health alert or recovery Markdown body."""
    healthy = bool(report.get("healthy"))
    status_word = "RECOVERED" if healthy else "UNHEALTHY / STALE"
    lines = [
        f"### ModelPulse Scanner Health — {status_word}",
        "",
        f"- **Checked at (UTC):** `{report.get('checked_at')}`",
        f"- **Consecutive workflow failures:** `{report.get('consecutive_failures')}` (`{report.get('failures_last_hour')}` in last 60m)",
        f"- **Latest scan completed (UTC):** `{report.get('latest_scan_completed_at') or 'unknown'}`",
        f"- **Scan age (minutes):** `{report.get('scan_age_minutes') if report.get('scan_age_minutes') is not None else 'unknown'}`",
    ]
    hs = report.get("health_summary")
    if isinstance(hs, dict):
        lines.append(
            f"- **Source freshness:** `{hs.get('sources_ok')}/{hs.get('sources_total')}` top-level scanners ok · "
            f"`{hs.get('children_ok')}/{hs.get('children_total')}` eligible subsources ok"
        )
    elif report.get("sources_ok") is not None:
        lines.append(f"- **Top-level scanners ok (heartbeat):** `{report.get('sources_ok')}`")

    if not healthy and report.get("reasons"):
        lines.append("")
        lines.append("**Detected issues:**")
        for r in report["reasons"]:
            lines.append(f"- {r}")

    lines.append("")
    lines.append(f"Workflow history: https://github.com/{repo}/actions/workflows/model-tracker.yml")
    return sanitize_ops_text("\n".join(lines))


def send_ops_webhook(report: Dict[str, Any], *, webhook_url: str, repo: str = "statswire/modelpulse") -> bool:
    """Send a sanitized ops notification to an explicit private OPS webhook only.

    Intentionally takes an explicit webhook_url and never falls back to the public
    DISCORD_WEBHOOK_URL so operational alerts cannot leak into public alert feeds.
    """
    url = (webhook_url or "").strip()
    if not url:
        return False
    healthy = bool(report.get("healthy"))
    title = (
        "ModelPulse Scanner Recovered"
        if healthy
        else "ModelPulse Scanner Health Alert"
    )
    color = 0x22C55E if healthy else 0xEF4444
    payload = {
        "username": "ModelPulse Ops Watchdog",
        "embeds": [
            {
                "title": title,
                "description": format_alert_markdown(report, repo=repo)[:3800],
                "color": color,
                "timestamp": report.get("checked_at"),
            }
        ],
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "User-Agent": "ModelPulse-OpsWatchdog/1.0"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return 200 <= resp.status < 300
    except Exception:
        # Never log the exception string directly because it can echo the webhook URL.
        print("[ops-watchdog] Optional ops webhook delivery failed.", flush=True)
        return False


def _gh_api_json(endpoint: str, *, method: str = "GET", body: Optional[Dict[str, Any]] = None) -> Any:
    cmd = ["gh", "api", endpoint, "-X", method]
    stdin_bytes: Optional[bytes] = None
    if body is not None:
        cmd.extend(["--input", "-"])
        stdin_bytes = json.dumps(body).encode("utf-8")
    res = subprocess.run(cmd, input=stdin_bytes, capture_output=True, timeout=30)
    if res.returncode != 0:
        raise RuntimeError(f"gh api {method} {endpoint} exited {res.returncode}")
    raw = res.stdout.decode("utf-8", "replace").strip()
    return json.loads(raw) if raw else {}


def _fetch_workflow_runs(repo: str, workflow: str = "model-tracker.yml", per_page: int = 15) -> List[Dict[str, Any]]:
    data = _gh_api_json(
        f"repos/{repo}/actions/workflows/{workflow}/runs?branch=main&status=completed&per_page={per_page}"
    )
    runs = data.get("workflow_runs") if isinstance(data, dict) else []
    return runs if isinstance(runs, list) else []


def _fetch_git_json(ref_path: str) -> Optional[Dict[str, Any]]:
    res = subprocess.run(["git", "show", ref_path], capture_output=True, timeout=20)
    if res.returncode != 0:
        return None
    try:
        obj = json.loads(res.stdout.decode("utf-8", "replace"))
        return obj if isinstance(obj, dict) else None
    except Exception:
        return None


def _ensure_label(repo: str, label: str = ALERT_ISSUE_LABEL) -> None:
    try:
        _gh_api_json(f"repos/{repo}/labels/{label}")
    except Exception:
        try:
            _gh_api_json(
                f"repos/{repo}/labels",
                method="POST",
                body={
                    "name": label,
                    "color": "d93f0b",
                    "description": "Automated ModelPulse scanner health alerts",
                },
            )
        except Exception:
            pass


def _sync_github_issue(
    repo: str,
    report: Dict[str, Any],
    *,
    now: datetime,
    ops_webhook: str = "",
) -> str:
    """Create/update/close a single deduplicated GitHub Issue for scanner health."""
    issues = _gh_api_json(
        f"repos/{repo}/issues?state=open&labels={ALERT_ISSUE_LABEL}&per_page=10"
    )
    open_issue = None
    if isinstance(issues, list):
        for iss in issues:
            if isinstance(iss, dict) and iss.get("title") == ALERT_ISSUE_TITLE:
                open_issue = iss
                break

    body = format_alert_markdown(report, repo=repo)
    if not report["healthy"]:
        if open_issue is None:
            _ensure_label(repo, ALERT_ISSUE_LABEL)
            created = _gh_api_json(
                f"repos/{repo}/issues",
                method="POST",
                body={"title": ALERT_ISSUE_TITLE, "body": body, "labels": [ALERT_ISSUE_LABEL]},
            )
            if ops_webhook:
                send_ops_webhook(report, webhook_url=ops_webhook, repo=repo)
            return f"opened_issue:#{created.get('number')}"

        updated_at = timestamp(open_issue.get("updated_at"))
        if updated_at is None or (now - updated_at) >= timedelta(hours=DEFAULT_ISSUE_REMINDER_HOURS):
            num = open_issue["number"]
            _gh_api_json(f"repos/{repo}/issues/{num}/comments", method="POST", body={"body": body})
            return f"commented_issue:#{num}"
        return f"existing_issue_within_cooldown:#{open_issue['number']}"

    if open_issue is not None:
        num = open_issue["number"]
        _gh_api_json(f"repos/{repo}/issues/{num}/comments", method="POST", body={"body": body})
        _gh_api_json(f"repos/{repo}/issues/{num}", method="PATCH", body={"state": "closed"})
        if ops_webhook:
            send_ops_webhook(report, webhook_url=ops_webhook, repo=repo)
        return f"closed_issue:#{num}"
    return "healthy_no_issue"


def _write_step_summary(markdown: str) -> None:
    summary_path = (os.environ.get("GITHUB_STEP_SUMMARY") or "").strip()
    if not summary_path:
        return
    try:
        with pathlib.Path(summary_path).open("a", encoding="utf-8") as fh:
            fh.write(markdown + "\n")
    except OSError:
        pass


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="ModelPulse ops watchdog & workflow retry guard")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_red = sub.add_parser("redispatch", help="Evaluate whether to immediately re-dispatch model-tracker.yml")
    p_red.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", "statswire/modelpulse"))
    p_red.add_argument("--job-status", required=True)
    p_red.add_argument("--tests-outcome", required=True)
    p_red.add_argument("--daemon-outcome", default="")
    p_red.add_argument("--run-id", type=int, default=None)
    p_red.add_argument("--max-consecutive-failures", type=int, default=DEFAULT_MAX_CONSECUTIVE_FAILURES)
    p_red.add_argument("--max-failures-per-hour", type=int, default=DEFAULT_MAX_FAILURES_PER_HOUR)
    p_red.add_argument("--dispatch", action="store_true", help="Invoke gh workflow run when allowed")

    p_chk = sub.add_parser("check", help="Run independent scanner health check and sync ops alert")
    p_chk.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", "statswire/modelpulse"))
    p_chk.add_argument("--alert-failures", type=int, default=DEFAULT_ALERT_CONSECUTIVE_FAILURES)
    p_chk.add_argument("--stale-minutes", type=int, default=DEFAULT_STALE_MINUTES)
    p_chk.add_argument("--sync-issue", action="store_true", help="Open/update/close GitHub Issue ops alert")
    p_chk.add_argument("--fail-on-unhealthy", action="store_true", help="Exit non-zero when unhealthy")

    args = parser.parse_args(argv)
    now = datetime.now(timezone.utc)

    if args.cmd == "redispatch":
        try:
            runs = _fetch_workflow_runs(args.repo)
        except Exception:
            runs = []
        decision = evaluate_redispatch(
            job_status=args.job_status,
            tests_outcome=args.tests_outcome,
            daemon_outcome=args.daemon_outcome,
            completed_runs=runs,
            now=now,
            max_consecutive_failures=args.max_consecutive_failures,
            max_failures_per_hour=args.max_failures_per_hour,
            current_run_id=args.run_id,
        )
        print(json.dumps(decision, sort_keys=True), flush=True)
        if not decision["allow"]:
            print(f"::warning::{sanitize_ops_text(decision['message'])}", flush=True)
            return 0
        if args.dispatch:
            res = subprocess.run(
                ["gh", "workflow", "run", "model-tracker.yml", "--ref", "main", "--repo", args.repo],
                capture_output=True,
                timeout=30,
            )
            if res.returncode != 0:
                print("::warning::Failed to re-dispatch model-tracker.yml.", flush=True)
                return res.returncode
        return 0

    if args.cmd == "check":
        runs = _fetch_workflow_runs(args.repo)
        subprocess.run(
            ["git", "fetch", "--quiet", "--no-tags", "--depth=1", "origin", "+status:refs/remotes/origin/status"],
            capture_output=True,
            timeout=30,
        )
        hb_status = _fetch_git_json("refs/remotes/origin/status:status.json")
        hb_feed = _fetch_git_json("refs/remotes/origin/status:feed.json")
        manifest: Optional[Dict[str, Any]] = None
        man_path = pathlib.Path("data/feed-manifest.json")
        if man_path.is_file():
            try:
                manifest = json.loads(man_path.read_text(encoding="utf-8"))
            except Exception:
                manifest = None
        source_health = hb_feed.get("source_health") if isinstance(hb_feed, dict) else None
        if not source_health:
            feed_path = pathlib.Path("data/feed.json")
            if feed_path.is_file():
                try:
                    source_health = json.loads(feed_path.read_text(encoding="utf-8")).get("source_health")
                except Exception:
                    source_health = None

        report = evaluate_scanner_health(
            completed_runs=runs,
            heartbeat_status=hb_status,
            feed_manifest=manifest,
            source_health=source_health,
            now=now,
            alert_consecutive_failures=args.alert_failures,
            stale_minutes=args.stale_minutes,
        )
        md = format_alert_markdown(report, repo=args.repo)
        _write_step_summary(md)
        print(json.dumps(report, indent=2, sort_keys=True), flush=True)

        if args.sync_issue:
            ops_webhook = (os.environ.get("OPS_DISCORD_WEBHOOK_URL") or "").strip()
            action = _sync_github_issue(args.repo, report, now=now, ops_webhook=ops_webhook)
            print(f"[ops-watchdog] alert_action={action}", flush=True)

        if not report["healthy"]:
            for reason in report["reasons"]:
                print(f"::error::{sanitize_ops_text(reason)}", flush=True)
            if args.fail_on_unhealthy:
                return 1
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
