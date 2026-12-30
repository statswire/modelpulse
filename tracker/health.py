"""Merge observations by attempt time, not worker completion order."""
from datetime import datetime, timezone
from typing import Any

from tracker.source_health import VALID_HEALTH_STATUSES

HEALTH_RECORD_FIELDS = (
    "last_attempted_check",
    "last_successful_check",
    "last_meaningful_change",
    "current_observed_version",
    "last_successfully_processed_version",
    "consecutive_failures",
    "error_category",
    "coverage_completeness",
    "baseline_age_seconds",
    "health_status",
    "metadata_check_ok",
    "deep_inspection_ok",
    "deep_inspection_required",
    "fallback_events",
)
_HS_TO_LEGACY_STATUS = {
    "healthy": "ok",
    "degraded": "degraded",
    "stale": "stale",
    "unavailable": "failed",
}


def timestamp(raw: Any) -> datetime | None:
    if not isinstance(raw, str):
        return None
    try:
        value = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    try:
        return value.astimezone(timezone.utc) if value.tzinfo else None
    except OverflowError:
        return None


def _order(row: dict) -> datetime:
    return (timestamp(row.get("last_attempt")) or timestamp(row.get("last_attempt_at"))
            or timestamp(row.get("last_attempted_check"))
            or timestamp(row.get("scheduled_at")) or timestamp(row.get("checked_at"))
            or timestamp(row.get("last_success")) or timestamp(row.get("last_success_at"))
            or timestamp(row.get("last_successful_check"))
            or datetime.min.replace(tzinfo=timezone.utc))


def _is_deep_inspection_failure(row: dict) -> bool:
    return bool(row.get("deep_inspection_required")) and row.get("deep_inspection_ok") is False


def _enforce_deep_inspection_guard(row: dict) -> bool:
    if not _is_deep_inspection_failure(row):
        return False
    meta_ok = row.get("metadata_check_ok") is True
    try:
        cov = float(row["coverage_completeness"]) if row.get("coverage_completeness") is not None else 1.0
    except (TypeError, ValueError):
        cov = 1.0
    row["coverage_completeness"] = min(cov, 0.5) if meta_ok else 0.0
    anomalies = _dedupe_anomalies(row.get("anomalies"))
    if "deep_inspection_failed" not in anomalies:
        anomalies.append("deep_inspection_failed")
    row["anomalies"] = anomalies
    row["health_status"] = "degraded" if meta_ok else "unavailable"
    return True


def _is_failed_row(row: dict) -> bool:
    if _is_deep_inspection_failure(row):
        return True
    st = str(row.get("execution_status") or row.get("status") or "").strip().lower()
    hs = str(row.get("health_status") or "").strip().lower()
    if st in {"failed", "error", "unavailable", "rate_limited"}:
        return True
    if hs == "unavailable":
        return True
    try:
        if int(row.get("consecutive_failures") or 0) > 0:
            return True
    except (TypeError, ValueError):
        pass
    if str(row.get("error_category") or "").strip():
        return True
    return False


def _dedupe_anomalies(raw: Any) -> list[str]:
    if not isinstance(raw, (list, tuple, set)):
        return []
    return list(dict.fromkeys(str(item) for item in raw if item))


def merge_health(previous: dict, updates: dict) -> dict:
    merged = dict(previous)
    for key, incoming in updates.items():
        old = previous.get(key, {})
        if not isinstance(incoming, dict) or not isinstance(old, dict):
            raise ValueError(f"Invalid source health: {key}")
        older, newer = (incoming, old) if _order(incoming) < _order(old) else (old, incoming)
        row = {**older, **newer}
        kept_old = newer is old and bool(old.get("last_attempt") or old.get("last_attempted_check"))
        if kept_old:
            row = dict(old)
        if not kept_old and "status" in newer:
            if "execution_status" not in newer:
                row.pop("execution_status", None)
            if "health_status" not in newer:
                # Never let a legacy scanner's fresh status inherit a sticky prior health_status (e.g. old "stale")
                row.pop("health_status", None)

        newer_failed = _is_failed_row(newer)
        if not kept_old and newer_failed:
            newer_attempt_ts = (
                timestamp(newer.get("last_attempt"))
                or timestamp(newer.get("last_attempt_at"))
                or timestamp(newer.get("last_attempted_check"))
            )
            for s_attr in ("last_successful_check", "last_success", "last_success_at"):
                if older.get(s_attr):
                    row[s_attr] = older[s_attr]
                elif newer_attempt_ts and s_attr in newer:
                    cand_ts = timestamp(newer.get(s_attr))
                    if cand_ts and cand_ts >= newer_attempt_ts:
                        row[s_attr] = "" if s_attr == "last_successful_check" else None
            if older.get("last_successfully_processed_version"):
                row["last_successfully_processed_version"] = older["last_successfully_processed_version"]
            elif "last_successfully_processed_version" in newer and not (
                timestamp(row.get("last_successful_check")) or timestamp(row.get("last_success"))
            ):
                row["last_successfully_processed_version"] = ""
            if not newer.get("current_observed_version") and older.get("current_observed_version"):
                row["current_observed_version"] = older["current_observed_version"]
            if older.get("last_meaningful_change"):
                row["last_meaningful_change"] = older["last_meaningful_change"]

        for attr in (
            "last_success",
            "checked_at",
            "last_success_at",
            "last_successful_check",
            "last_failure_at",
            "last_change_at",
            "last_meaningful_change",
        ):
            if kept_old and old.get(attr):
                continue
            if newer_failed and attr in {"last_success", "last_success_at", "last_successful_check", "last_meaningful_change"}:
                continue
            prior = timestamp(older.get(attr))
            current = timestamp(newer.get(attr))
            if prior and (not current or prior > current):
                row[attr] = older[attr]

        if not kept_old:
            if "anomalies" in newer:
                row["anomalies"] = _dedupe_anomalies(newer.get("anomalies"))
            elif newer_failed and older.get("anomalies"):
                row["anomalies"] = _dedupe_anomalies(older.get("anomalies"))
            elif "anomalies" in older:
                row["anomalies"] = []

        if old.get("subsources") or incoming.get("subsources"):
            row["subsources"] = merge_health(old.get("subsources", {}), incoming.get("subsources", {}))
        merged[key] = row
    return merged


def _derive_summary_health_status(row: dict, status: str) -> str:
    if _is_deep_inspection_failure(row):
        return "degraded" if row.get("metadata_check_ok") is True else "unavailable"
    raw_hs = str(row.get("health_status") or "").strip().lower()
    if raw_hs == "unavailable" or status in {"failed", "error", "unavailable"}:
        return "unavailable"
    if status == "rate_limited":
        return "degraded"
    cov = row.get("coverage_completeness")
    try:
        incomplete = cov is not None and float(cov) < 1.0
    except (TypeError, ValueError):
        incomplete = False
    anomalies = row.get("anomalies") or []
    if status == "degraded" or raw_hs == "degraded" or bool(anomalies) or incomplete:
        return "degraded"
    # Only treat raw_hs=="stale" as stale when row["stale"] is actually True or an explicit
    # version-stuck/aged-baseline signal is present (prevents sticky stale on recovered legacy scanners).
    explicit_stale_signal = "silently_stuck_old_version" in anomalies
    if not explicit_stale_signal and row.get("baseline_age_seconds") is not None:
        try:
            explicit_stale_signal = float(row["baseline_age_seconds"]) > (7 * 86400.0)
        except (TypeError, ValueError):
            explicit_stale_signal = False
    if status == "stale" or row.get("stale") or (raw_hs == "stale" and explicit_stale_signal):
        return "stale"
    if status == "ok":
        return "healthy"
    return raw_hs if raw_hs in VALID_HEALTH_STATUSES else "unavailable"


def summarize(health: dict, now: datetime) -> dict:
    detailed_keys = (
        "healthy",
        "degraded",
        "stale",
        "failed",
        "rate_limited",
        "unavailable",
        "skipped",
        "disabled",
    )
    counts: dict[str, Any] = {
        "sources_ok": 0,
        "sources_total": 0,
        "children_ok": 0,
        "children_total": 0,
        "health_version": 2,
        "health_status_counts": {name: 0 for name in VALID_HEALTH_STATUSES},
        "detailed_status_counts": {name: 0 for name in detailed_keys},
    }
    for row in health.values():
        interval = row.get("poll_interval_seconds") or 120
        success = timestamp(row.get("last_success")) or timestamp(row.get("last_successful_check"))
        row["stale"] = not success or not -60 <= (now - success).total_seconds() <= max(600, 3 * interval)
        raw_hs = str(row.get("health_status") or "").strip().lower()
        default_status = row.get("status") or _HS_TO_LEGACY_STATUS.get(raw_hs, "unknown")
        status = row.setdefault("execution_status", default_status)
        if status in {"skipped", "disabled"}:
            row["status"] = status
            counts["detailed_status_counts"][status] += 1
            continue
        if _enforce_deep_inspection_guard(row):
            status = "degraded" if row["health_status"] == "degraded" else "failed"
        elif status == "ok" and raw_hs == "unavailable":
            status = "failed"
        elif status == "ok" and raw_hs == "degraded":
            status = "degraded"
        children = row.get("subsources") or {}
        eligible = [
            c for c in children.values()
            if c.get("status") not in {"disabled", "skipped"}
            and str(c.get("health_status") or "").strip().lower() not in {"disabled", "skipped"}
        ]
        for child in eligible:
            last = (timestamp(child.get("checked_at")) or timestamp(child.get("last_success"))
                    or timestamp(child.get("last_successful_check"))
                    or timestamp(child.get("last_attempt")) or timestamp(child.get("last_attempt_at"))
                    or timestamp(child.get("last_attempted_check")))
            limit = max(600, 3 * (child.get("poll_interval_seconds") or interval))
            child["stale"] = not last or not -60 <= (now - last).total_seconds() <= limit
            if _enforce_deep_inspection_guard(child):
                child["status"] = "degraded" if child["health_status"] == "degraded" else "failed"
            elif "health_status" in child:
                c_hs = str(child.get("health_status") or "").strip().lower()
                c_st = child.get("status") or _HS_TO_LEGACY_STATUS.get(c_hs, "unknown")
                if c_hs not in VALID_HEALTH_STATUSES or (c_hs == "stale" and not child["stale"] and c_st == "ok"):
                    child["health_status"] = _derive_summary_health_status(child, str(c_st))
        good = sum(
            (
                c.get("status") == "ok"
                or (not c.get("status") and str(c.get("health_status") or "").strip().lower() == "healthy")
            )
            and str(c.get("health_status") or "").strip().lower() not in {"degraded", "unavailable", "stale"}
            and not c.get("stale")
            for c in eligible
        )
        counts["children_total"] += len(eligible)
        counts["children_ok"] += good
        counts["sources_total"] += 1
        if status == "ok" and eligible and good < len(eligible):
            status = "degraded" if good else "failed"
        if status == "ok" and row["stale"]:
            status = "stale"
        mapped_hs = _derive_summary_health_status(row, status)
        if status == "ok" and mapped_hs == "degraded":
            status = "degraded"
        elif status == "ok" and mapped_hs == "unavailable":
            status = "failed"
        elif status == "ok" and mapped_hs == "stale":
            status = "stale"
        row["status"] = status
        row["health_status"] = mapped_hs
        counts["health_status_counts"][mapped_hs] = counts["health_status_counts"].get(mapped_hs, 0) + 1
        det_bucket = "healthy" if status == "ok" else (status if status in counts["detailed_status_counts"] else mapped_hs)
        counts["detailed_status_counts"][det_bucket] = counts["detailed_status_counts"].get(det_bucket, 0) + 1
        if status == "ok":
            row["last_healthy_coverage"] = row.get("last_success") or row.get("last_successful_check")
        counts["sources_ok"] += int(status == "ok")
    return counts
