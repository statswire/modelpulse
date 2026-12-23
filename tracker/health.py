"""Merge observations by attempt time, not worker completion order."""
from datetime import datetime, timezone
from typing import Any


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
            or timestamp(row.get("scheduled_at")) or timestamp(row.get("checked_at"))
            or timestamp(row.get("last_success")) or timestamp(row.get("last_success_at"))
            or datetime.min.replace(tzinfo=timezone.utc))


def merge_health(previous: dict, updates: dict) -> dict:
    merged = dict(previous)
    for key, incoming in updates.items():
        old = previous.get(key, {})
        if not isinstance(incoming, dict) or not isinstance(old, dict):
            raise ValueError(f"Invalid source health: {key}")
        older, newer = (incoming, old) if _order(incoming) < _order(old) else (old, incoming)
        row = {**older, **newer}
        if newer is old and old.get("last_attempt"):
            row = dict(old)
        if "status" in newer and "execution_status" not in newer:
            row.pop("execution_status", None)
        for attr in ("last_success", "checked_at", "last_success_at", "last_failure_at", "last_change_at"):
            if newer is old and old.get("last_attempt") and old.get(attr):
                continue
            prior = timestamp(older.get(attr))
            current = timestamp(newer.get(attr))
            if prior and (not current or prior > current):
                row[attr] = older[attr]
        if old.get("subsources") or incoming.get("subsources"):
            row["subsources"] = merge_health(old.get("subsources", {}), incoming.get("subsources", {}))
        merged[key] = row
    return merged


def summarize(health: dict, now: datetime) -> dict:
    counts = {"sources_ok": 0, "sources_total": 0, "children_ok": 0, "children_total": 0,
              "health_version": 2}
    for row in health.values():
        interval = row.get("poll_interval_seconds") or 120
        success = timestamp(row.get("last_success"))
        row["stale"] = not success or not -60 <= (now - success).total_seconds() <= max(600, 3 * interval)
        status = row.setdefault("execution_status", row.get("status", "unknown"))
        if status in {"skipped", "disabled"}:
            continue
        children = row.get("subsources") or {}
        eligible = [c for c in children.values() if c.get("status") not in {"disabled", "skipped"}]
        for child in eligible:
            last = (timestamp(child.get("checked_at")) or timestamp(child.get("last_success"))
                    or timestamp(child.get("last_attempt")) or timestamp(child.get("last_attempt_at")))
            limit = max(600, 3 * (child.get("poll_interval_seconds") or interval))
            child["stale"] = not last or not -60 <= (now - last).total_seconds() <= limit
        good = sum(c.get("status") == "ok" and not c.get("stale") for c in eligible)
        counts["children_total"] += len(eligible)
        counts["children_ok"] += good
        counts["sources_total"] += 1
        if status == "ok" and (good < len(eligible) or (children and not eligible)):
            status = "degraded" if good or not eligible else "failed"
        if status == "ok" and row["stale"]:
            status = "stale"
        row["status"] = status
        if status == "ok":
            row["last_healthy_coverage"] = row["last_success"]
        counts["sources_ok"] += int(status == "ok")
    return counts
