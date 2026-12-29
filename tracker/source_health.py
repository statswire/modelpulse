"""Standardized 10-field source health records, anomaly detection, and baseline guards."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
import re
from typing import Any, Dict, List, Optional, Tuple

VALID_HEALTH_STATUSES: Tuple[str, ...] = ("healthy", "degraded", "stale", "unavailable")

_PARSE_ERROR_CATEGORIES = frozenset({
    "parse_error",
    "parser_failure",
    "malformed_json",
    "malformed_xml",
    "malformed_html",
    "decode_error",
})
_TRUNCATED_CATEGORIES = frozenset({"truncated", "truncated_download", "size_limit"})
_NETWORK_CATEGORIES = frozenset({
    "network_error",
    "timeout",
    "connection_error",
    "http_5xx",
    "rate_limited",
    "tls_error",
})
_UNAVAILABLE_CATEGORIES = frozenset({
    "auth_error",
    "network_error",
    "tls_error",
    "unavailable",
    "not_found",
})
_DEGRADED_ANOMALIES = frozenset({
    "truncated_download",
    "parser_failure",
    "distribution_format_migration",
    "unexpected_empty_results",
    "missing_baseline",
    "auth_failure",
    "repeated_auth_failure",
    "repeated_network_failure",
    "unchanged_state_behind_upstream",
    "incomplete_coverage",
    "deep_inspection_failed",
})


def _normalize_format(fmt: str) -> str:
    s = (fmt or "").strip().lower()
    if s.startswith("."):
        s = s[1:]
    return s


def _version_tuple(ver: str) -> Optional[Tuple[int, ...]]:
    s = (ver or "").strip().lstrip("vV")
    if not s or not re.fullmatch(r"\d+(?:\.\d+)*", s):
        return None
    return tuple(int(part) for part in s.split("."))


def _is_version_behind(processed: str, candidate: str) -> bool:
    p = (processed or "").strip()
    c = (candidate or "").strip()
    if not c:
        return False
    if not p:
        return True
    if p == c:
        return False
    pt = _version_tuple(p)
    ct = _version_tuple(c)
    if pt is not None and ct is not None:
        max_len = max(len(pt), len(ct))
        pt_pad = pt + (0,) * (max_len - len(pt))
        ct_pad = ct + (0,) * (max_len - len(ct))
        return pt_pad < ct_pad
    return True


@dataclass
class SourceHealthRecord:
    """Standardized 10-field health snapshot emitted by every ModelPulse scanner."""

    last_attempted_check: str = ""
    last_successful_check: str = ""
    last_meaningful_change: str = ""
    current_observed_version: str = ""
    last_successfully_processed_version: str = ""
    consecutive_failures: int = 0
    error_category: str = ""
    coverage_completeness: float = 1.0
    baseline_age_seconds: Optional[float] = None
    health_status: str = "healthy"
    anomalies: List[str] = field(default_factory=list)
    metadata_check_ok: Optional[bool] = None
    deep_inspection_ok: Optional[bool] = None
    deep_inspection_required: bool = False
    fallback_events: int = 0

    def __post_init__(self) -> None:
        self.consecutive_failures = max(0, int(self.consecutive_failures))
        self.coverage_completeness = max(0.0, min(1.0, float(self.coverage_completeness)))
        self.fallback_events = max(0, int(self.fallback_events))
        self.deep_inspection_required = bool(self.deep_inspection_required)
        if self.baseline_age_seconds is not None:
            self.baseline_age_seconds = max(0.0, float(self.baseline_age_seconds))
        self.error_category = str(self.error_category or "").strip()
        if self.health_status not in VALID_HEALTH_STATUSES:
            raise ValueError(
                f"Invalid health_status {self.health_status!r}; expected one of {VALID_HEALTH_STATUSES}"
            )
        self.anomalies = list(dict.fromkeys(str(a) for a in (self.anomalies or []) if a))
        # Strict invariant: failed required deep inspection can never report healthy or full coverage.
        if self.deep_inspection_required and self.deep_inspection_ok is False:
            if "deep_inspection_failed" not in self.anomalies:
                self.anomalies.append("deep_inspection_failed")
            if self.metadata_check_ok is True:
                self.coverage_completeness = min(self.coverage_completeness, 0.5)
                if self.health_status != "unavailable":
                    self.health_status = "degraded"
            else:
                self.coverage_completeness = 0.0
                self.health_status = "unavailable"

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


def evaluate_scanner_anomalies(
    record: Dict[str, Any],
    *,
    upstream_version: str = "",
    expected_format: str = "",
    observed_format: str = "",
    result_count: Optional[int] = None,
    baseline_exists: bool = True,
    truncated: bool = False,
    parse_error: str = "",
    auth_error: bool = False,
) -> List[str]:
    """Detect silent breakage, drift, truncation, auth/network failures, and stale baselines."""
    rec = record or {}
    anomalies: List[str] = []

    def add(code: str) -> None:
        if code not in anomalies:
            anomalies.append(code)

    current_ver = str(rec.get("current_observed_version") or "").strip()
    processed_ver = str(rec.get("last_successfully_processed_version") or "").strip()
    err_cat = str(rec.get("error_category") or "").strip().lower()
    failures = int(rec.get("consecutive_failures") or 0)
    completeness = float(rec.get("coverage_completeness", 1.0))

    # 1. Silently stuck on old version / unchanged local state despite newer upstream version
    if upstream_version and _is_version_behind(processed_ver, upstream_version):
        add("unchanged_state_behind_upstream")
        if current_ver and current_ver != upstream_version:
            add("silently_stuck_old_version")
        elif processed_ver and processed_ver != upstream_version:
            add("silently_stuck_old_version")
    elif current_ver and processed_ver and _is_version_behind(processed_ver, current_ver):
        add("silently_stuck_old_version")

    # 2. Distribution format migration (e.g., .zip -> .tar.gz)
    exp_fmt = _normalize_format(expected_format)
    obs_fmt = _normalize_format(observed_format)
    if exp_fmt and obs_fmt and exp_fmt != obs_fmt:
        add("distribution_format_migration")

    # 3. Unexpected empty results
    if result_count is not None and result_count == 0:
        add("unexpected_empty_results")

    # 4. Truncated downloads
    if truncated or err_cat in _TRUNCATED_CATEGORIES:
        add("truncated_download")

    # 5. Parser failures
    if (parse_error or "").strip() or err_cat in _PARSE_ERROR_CATEGORIES:
        add("parser_failure")

    # 6. Missing baseline files
    if not baseline_exists:
        add("missing_baseline")

    # 7. Repeated auth / network failures
    if auth_error or err_cat == "auth_error":
        if failures >= 2:
            add("repeated_auth_failure")
        else:
            add("auth_failure")
    elif err_cat in _NETWORK_CATEGORIES and failures >= 2:
        add("repeated_network_failure")

    # 8. Incomplete coverage & required deep inspection failure
    if bool(rec.get("deep_inspection_required")) and rec.get("deep_inspection_ok") is False:
        add("deep_inspection_failed")
    if completeness < 1.0:
        add("incomplete_coverage")

    return anomalies


def _derive_health_status(
    *,
    consecutive_failures: int,
    error_category: str,
    coverage_completeness: float,
    baseline_age_seconds: Optional[float],
    last_successful_check: str,
    anomalies: List[str],
    stale_after_seconds: float,
) -> str:
    err_cat = error_category.strip().lower()
    if consecutive_failures >= 3 and (not last_successful_check or err_cat in _UNAVAILABLE_CATEGORIES or err_cat):
        return "unavailable"
    if err_cat in _UNAVAILABLE_CATEGORIES and (not last_successful_check or coverage_completeness <= 0.0):
        return "unavailable"
    if (
        consecutive_failures > 0
        or bool(err_cat)
        or coverage_completeness < 1.0
        or any(a in _DEGRADED_ANOMALIES for a in anomalies)
    ):
        return "degraded"
    if "silently_stuck_old_version" in anomalies:
        return "stale"
    if baseline_age_seconds is not None and baseline_age_seconds > stale_after_seconds:
        return "stale"
    return "healthy"


def build_health_record(
    *,
    last_attempted_check: str = "",
    last_successful_check: str = "",
    last_meaningful_change: str = "",
    current_observed_version: str = "",
    last_successfully_processed_version: str = "",
    consecutive_failures: int = 0,
    error_category: str = "",
    coverage_completeness: float = 1.0,
    baseline_age_seconds: Optional[float] = None,
    health_status: str = "",
    anomalies: Optional[List[str]] = None,
    stale_after_seconds: float = 7 * 86400.0,
    upstream_version: str = "",
    expected_format: str = "",
    observed_format: str = "",
    result_count: Optional[int] = None,
    baseline_exists: bool = True,
    truncated: bool = False,
    parse_error: str = "",
    auth_error: bool = False,
    metadata_check_ok: Optional[bool] = None,
    deep_inspection_ok: Optional[bool] = None,
    deep_inspection_required: bool = False,
    fallback_events: int = 0,
) -> SourceHealthRecord:
    """Build a validated SourceHealthRecord, auto-evaluating anomalies and status when omitted."""
    eff_completeness = max(0.0, min(1.0, float(coverage_completeness)))
    if bool(deep_inspection_required) and deep_inspection_ok is False:
        eff_completeness = min(eff_completeness, 0.5) if metadata_check_ok is True else 0.0
    raw_dict: Dict[str, Any] = {
        "last_attempted_check": last_attempted_check,
        "last_successful_check": last_successful_check,
        "last_meaningful_change": last_meaningful_change,
        "current_observed_version": current_observed_version,
        "last_successfully_processed_version": last_successfully_processed_version,
        "consecutive_failures": max(0, int(consecutive_failures)),
        "error_category": str(error_category or "").strip(),
        "coverage_completeness": eff_completeness,
        "baseline_age_seconds": None if baseline_age_seconds is None else max(0.0, float(baseline_age_seconds)),
        "metadata_check_ok": metadata_check_ok,
        "deep_inspection_ok": deep_inspection_ok,
        "deep_inspection_required": bool(deep_inspection_required),
        "fallback_events": max(0, int(fallback_events)),
    }
    detected = evaluate_scanner_anomalies(
        raw_dict,
        upstream_version=upstream_version,
        expected_format=expected_format,
        observed_format=observed_format,
        result_count=result_count,
        baseline_exists=baseline_exists,
        truncated=truncated,
        parse_error=parse_error,
        auth_error=auth_error,
    )
    merged_anomalies = list(dict.fromkeys(list(anomalies or []) + detected))

    resolved_status = (health_status or "").strip().lower()
    if not resolved_status:
        resolved_status = _derive_health_status(
            consecutive_failures=raw_dict["consecutive_failures"],
            error_category=raw_dict["error_category"],
            coverage_completeness=raw_dict["coverage_completeness"],
            baseline_age_seconds=raw_dict["baseline_age_seconds"],
            last_successful_check=raw_dict["last_successful_check"],
            anomalies=merged_anomalies,
            stale_after_seconds=stale_after_seconds,
        )

    return SourceHealthRecord(
        last_attempted_check=raw_dict["last_attempted_check"],
        last_successful_check=raw_dict["last_successful_check"],
        last_meaningful_change=raw_dict["last_meaningful_change"],
        current_observed_version=raw_dict["current_observed_version"],
        last_successfully_processed_version=raw_dict["last_successfully_processed_version"],
        consecutive_failures=raw_dict["consecutive_failures"],
        error_category=raw_dict["error_category"],
        coverage_completeness=raw_dict["coverage_completeness"],
        baseline_age_seconds=raw_dict["baseline_age_seconds"],
        health_status=resolved_status,
        anomalies=merged_anomalies,
        metadata_check_ok=metadata_check_ok,
        deep_inspection_ok=deep_inspection_ok,
        deep_inspection_required=deep_inspection_required,
        fallback_events=fallback_events,
    )


def should_advance_baseline(
    *,
    ok: bool,
    complete: bool = True,
    truncated: bool = False,
    parse_error: str = "",
    error_category: str = "",
) -> bool:
    """Return True only when a scan completed cleanly without truncation or errors."""
    if not ok or not complete or truncated:
        return False
    if (parse_error or "").strip():
        return False
    if (error_category or "").strip():
        return False
    return True
