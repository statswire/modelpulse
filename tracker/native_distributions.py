"""Native distribution monitoring + intelligent alerting & OPSEC-safe public summaries.

Closes the gap exposed by Claude Code 2.1.354 by monitoring official native
distribution channels (GCS manifests, Electron Squirrel/RELEASES, Sparkle
appcasts, PyPI official SDKs, and mobile storefronts) independently of npm,
GitHub releases, and changelogs.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import html
import json
import pathlib
import re
import ssl
import time
import urllib.error
import xml.etree.ElementTree as ET
from typing import Any, Callable, Dict, List, Optional, Tuple

from tracker.extractor import humanize_model_id, infer_provider
from tracker.novelty_db import (
    NOVELTY_DB_FILE,
    load_novelty_db,
    save_novelty_db,
    upsert_finding,
)
from tracker.probe_reliability import (
    ConditionalHttpClient,
    ProbeResult,
    ProbeState,
    mark_parser_failure,
)
from tracker.static_analyzer import analyze_artifact, diff_artifact_analyses, sanitize_artifact_analysis
from tracker.state import exclusive, replace_text

ROOT_DIR = pathlib.Path(__file__).resolve().parent.parent
CACHE_DIR = ROOT_DIR / ".cache"
NATIVE_STATE_FILE = ROOT_DIR / "data" / "native_distributions_state.json"

# Official public native distribution endpoints (no auth bypass, read-only)
CLAUDE_CODE_GCS_BASE = (
    "https://storage.googleapis.com/"
    "claude-code-dist-86c565f3-f756-42ad-8dfa-d59b1c096819/claude-code-releases"
)
CLAUDE_CODE_CHANNELS = ("latest", "stable")

CLAUDE_DESKTOP_MAC_MANIFEST = "https://downloads.claude.ai/releases/darwin/universal/RELEASES.json"
CLAUDE_DESKTOP_WIN_RELEASES = "https://downloads.claude.ai/releases/win32/x64/RELEASES"
CHATGPT_MAC_APPCAST = "https://persistent.oaistatic.com/sidekick/public/sparkle_public_appcast.xml"

ANTIGRAVITY_IOS_BUNDLE_ID = "com.google.Antigravity"
ANTIGRAVITY_IOS_REGIONS = ("us", "in", "gb", "de", "pl", "jp", "au", "ca", "fr", "kr", "sg", "br")
ANTIGRAVITY_IOS_LOOKUP = f"https://itunes.apple.com/lookup?bundleId={ANTIGRAVITY_IOS_BUNDLE_ID}&country=us"
ANTIGRAVITY_ANDROID_PLAY_URL = "https://play.google.com/store/apps/details?id=com.google.android.apps.antigravity&hl=en&gl=US"
MOBILE_DEFAULT_TIMEOUT = 20.0
MOBILE_DEFAULT_MAX_RETRIES = 3
MOBILE_DEFAULT_BACKOFF_BASE = 0.5
MOBILE_STALE_AFTER_SECONDS = 86400.0

# Per-distribution streamed download size caps (bytes)
DISTRIBUTION_SIZE_LIMITS: Dict[str, int] = {
    "claude_code_native": 512 * 1024 * 1024,
    "claude_desktop_win": 512 * 1024 * 1024,
    "antigravity_cli_win": 512 * 1024 * 1024,
    "antigravity_cli_linux": 256 * 1024 * 1024,
    "default": 128 * 1024 * 1024,
}

CLAUDE_SIGNED_MODEL_CATALOG = "https://downloads.claude.ai/model-catalog/v1/catalog.json"
CLAUDE_SIGNED_MODEL_CATALOG_SCHEMA = "https://downloads.claude.ai/model-catalog/v1/schema.json"
CLAUDE_SIGNED_MODEL_CATALOG_SIG = "https://downloads.claude.ai/model-catalog/v1/catalog.json.raw-sig.json"
CLAUDE_MODEL_CATALOG_CONTEXT = b"claude-code-model-catalog-v1"
CLAUDE_CODE_RELEASE_SIGNING_KEY_SHA256 = "89a24e2e18d2f8fa4627a0a47cf76c3682aef237b60d2cd115d6f5202e2e9896"  # gitleaks:allow
# Public RSA-4096 SPKI key for `claude-code-release-signing-key` (DER SHA-256 matches live .raw-sig.json)
CLAUDE_CODE_RELEASE_SIGNING_KEY_PEM = (
    "-----BEGIN PUBLIC KEY-----\n"
    "MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAp28rSV5I8HmK8CK9GixB\n"
    "UZR/gtJxeOCsRXO4EJiej40jzBmQA3cWXGosVO82ZfFsRKVTtMC5iB/HH9sxjncr\n"
    "mYNWGroJNbx29m/FgYQBgkCXT4AfFl6rnnXqRGLZOerj/4AqE4yQ1GZbhBgR55Z7\n"
    "ro0ieKK8RHYUspBKAFHyWRhCCz6THW6YRbf0p/hG/08TOY6Sj3cJ7/AEoTRf9ZmV\n"
    "NX1k0KvbUSiVGpGY9OIHWgxRJUF2pArU4o/hk+sqGAgEUh8Bjvjwvz6+quLXPg+y\n"
    "0Y8Ugb1Fg6BUppam/zydYY/Q/+yNjnuF154gD1jEeeir8R5czs6zUHSbo2yXUpAs\n"
    "IdWYo5End8vGsluVmFExnUWm/fTVMGoM5Wm3v1VRepMydEnJ+atz4oQdmPQcKNAi\n"
    "p5GJO2uyk++xFr9CpKvlR5jral92toYV/m+mur3va8ydamWBo/qG7/wt0sdS81Iw\n"
    "H6lcu0SQ39rgKD+bdoPLv05EqVMYTFRI2QZEsWGYTMs0DOrfCIJFH50qyD0x4sWw\n"
    "1gEWeG3jDgY8cj2StZz+zjqzUd05CibcCzEAGm1EQg5y9D40tIsAU1OI7bpgQ9V0\n"
    "lC8lrqE7zJY66UK9Z1daA8jrdDi6migNjHFrXfT3V4QvMthCIO05q05SS3x2G3Zp\n"
    "IgmI+CePUPB1pDf+lhPkU1MCAwEAAQ==\n"
    "-----END PUBLIC KEY-----\n"
)

# Default public model catalog endpoints monitored independently of app binary version bumps
SIGNED_MODEL_CATALOGS = (
    # Official Anthropic signed Claude Code model catalog (versioned envelope + 5 surfaces + RSA-4096 detached signature)
    {
        "id": "claude-model-catalog-v1",
        "url": CLAUDE_SIGNED_MODEL_CATALOG,
        "schema_url": CLAUDE_SIGNED_MODEL_CATALOG_SCHEMA,
        "signature_sidecar_url": CLAUDE_SIGNED_MODEL_CATALOG_SIG,
        "signature_context_prefix": CLAUDE_MODEL_CATALOG_CONTEXT,
        "public_key_pem": CLAUDE_CODE_RELEASE_SIGNING_KEY_PEM,
        "expected_public_key_sha256": CLAUDE_CODE_RELEASE_SIGNING_KEY_SHA256,
        "provider": "Anthropic",
        "provider_slug": "anthropic",
        "parser": "claude_model_catalog",
    },
    # Official public models.dev catalog (monitored for independent catalog diffs & SHA-256 verification)
    {"id": "models-dev-catalog", "url": "https://models.dev/api.json", "provider": "Multi-Lab", "provider_slug": "opensource"},
)

PYPI_SDK_PACKAGES = (
    ("anthropic", "Anthropic", "anthropic", "#f97316"),
    ("openai", "OpenAI", "openai", "#10b981"),
    ("google-genai", "Google", "google", "#38bdf8"),
    ("google-antigravity", "Google", "google", "#38bdf8"),
    ("xai-sdk", "xAI", "xai", "#e2e8f0"),
)

ALERT_TRIGGER_CATEGORIES = frozenset({
    "new_unannounced_model",
    "new_native_release",
    "pricing_change",
    "context_or_output_limit_change",
    "model_catalog_change",
    "reasoning_config_change",
    "provider_registration",
})

# OPSEC sanitizer patterns — stripped from public summaries, retained in private evidence
_OPSEC_PRIVATE_PATTERNS = (
    re.compile(r"\b0x[0-9a-fA-F]{4,}\b"),
    re.compile(r"\.(?:rodata|noptrdata|lrodata|text|data)\b", re.I),
    re.compile(r"\bapp\.asar\b", re.I),
    re.compile(r"\b(?:offset|byte offset)\s+[0-9a-fA-Fx]+\b", re.I),
    re.compile(r"https?://storage\.googleapis\.com/[^\s]+", re.I),
    re.compile(r"\b(?:b/\d{6,}|go/[a-z0-9_-]+|[a-z0-9.-]+\.corp\.google\.com)\b", re.I),
    re.compile(r"🚨\s*"),
    re.compile(r"\bBREAKING\s*:?\s*", re.I),
)


def sanitize_public_summary(text: str) -> str:
    """Remove private extraction details, offsets, binary sections, and hype from public copy."""
    cleaned = text or ""
    for pat in _OPSEC_PRIVATE_PATTERNS:
        cleaned = pat.sub("", cleaned)
    cleaned = re.sub(r"[ \t]{2,}", " ", cleaned)
    cleaned = re.sub(r"\n{3,}", "\n\n", cleaned)
    return cleaned.strip()


def build_high_priority_alert(
    *,
    category: str,
    subject: str,
    provider_name: str,
    provider_slug: str,
    summary_headline: str,
    verified_facts: List[str],
    private_evidence: Dict[str, Any],
    confidence: str = "high",
    observed_at: Optional[str] = None,
) -> Dict[str, Any]:
    """Create a dual-output alert: rich private evidence + OPSEC-clean publication summary."""
    if category not in ALERT_TRIGGER_CATEGORIES:
        raise ValueError(f"Unknown alert category: {category}")
    ts = observed_at or datetime.now(timezone.utc).isoformat()
    public_lines = [sanitize_public_summary(summary_headline)]
    for fact in verified_facts[:6]:
        sf = sanitize_public_summary(fact)
        if sf:
            public_lines.append(f"- {sf}")
    public_summary = "\n".join(public_lines).strip()

    return {
        "category": category,
        "subject": subject,
        "provider_name": provider_name,
        "provider_slug": provider_slug,
        "confidence": confidence,
        "observed_at": ts,
        "private_evidence": dict(private_evidence),
        "public_summary": public_summary,
        "opsec_clean": True,
    }


def parse_claude_code_manifest(raw: bytes) -> Dict[str, Any]:
    """Parse Anthropic's official Claude Code native GCS manifest.json."""
    doc = json.loads(raw.decode("utf-8"))
    if not isinstance(doc, dict) or not doc.get("version"):
        raise ValueError("Invalid Claude Code manifest.json")
    platforms = doc.get("platforms") or {}
    linux_x64 = platforms.get("linux-x64") or {}
    return {
        "version": str(doc["version"]).strip(),
        "commit": str(doc.get("commit") or "").strip(),
        "build_date": str(doc.get("buildDate") or "").strip(),
        "platforms": sorted(platforms.keys()),
        "linux_x64_checksum": str(linux_x64.get("checksum") or "").strip(),
        "linux_x64_size": int(linux_x64.get("size") or 0),
        "linux_x64_binary": str(linux_x64.get("binary") or "claude").strip(),
    }


def parse_claude_desktop_mac_manifest(raw: bytes) -> Dict[str, Any]:
    """Parse Anthropic Claude Desktop macOS RELEASES.json."""
    doc = json.loads(raw.decode("utf-8"))
    if not isinstance(doc, dict) or not doc.get("currentRelease"):
        raise ValueError("Invalid Claude Desktop macOS RELEASES.json")
    cur = str(doc["currentRelease"]).strip()
    releases = doc.get("releases") or []
    match = next((r for r in releases if isinstance(r, dict) and str(r.get("version") or "") == cur), {})
    upd = match.get("updateTo") if isinstance(match, dict) else {}
    return {
        "version": cur,
        "pub_date": str((upd or {}).get("pub_date") or ""),
        "url": str((upd or {}).get("url") or ""),
        "notes": str((upd or {}).get("notes") or ""),
    }


def parse_claude_desktop_win_releases(raw: bytes) -> Dict[str, Any]:
    """Parse Squirrel RELEASES line: '<SHA1> <Filename> <Size>'."""
    text = raw.decode("utf-8-sig", "ignore").strip()
    lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
    if not lines:
        raise ValueError("Empty Squirrel RELEASES manifest")
    parts = lines[-1].split()
    if len(parts) < 3:
        raise ValueError("Malformed Squirrel RELEASES line")
    sha1, filename, size_str = parts[0], parts[1], parts[2]
    m_ver = re.search(r"(\d+\.\d+\.\d+(?:\.\d+)?)", filename)
    return {
        "version": m_ver.group(1) if m_ver else filename,
        "sha1": sha1.lower(),
        "filename": filename,
        "size": int(size_str) if size_str.isdigit() else 0,
    }


def parse_sparkle_appcast(raw: bytes) -> Dict[str, Any]:
    """Parse macOS Sparkle appcast.xml (e.g., ChatGPT Desktop)."""
    root = ET.fromstring(raw)
    ns = {"sparkle": "http://www.andymatuschak.org/xml-namespaces/sparkle"}
    channel = root.find("channel")
    if channel is None:
        raise ValueError("Sparkle appcast missing <channel>")
    items = channel.findall("item")
    if not items:
        raise ValueError("Sparkle appcast has no <item> entries")
    best: Dict[str, Any] = {}
    for item in items:
        enc = item.find("enclosure")
        short_ver = (
            item.findtext("sparkle:shortVersionString", default="", namespaces=ns)
            or (enc.attrib.get("{http://www.andymatuschak.org/xml-namespaces/sparkle}shortVersionString", "") if enc is not None else "")
        )
        build_ver = (
            item.findtext("sparkle:version", default="", namespaces=ns)
            or (enc.attrib.get("{http://www.andymatuschak.org/xml-namespaces/sparkle}version", "") if enc is not None else "")
        )
        pub_date = item.findtext("pubDate", default="")
        url = enc.attrib.get("url", "") if enc is not None else ""
        if short_ver or build_ver:
            best = {
                "version": short_ver or build_ver,
                "build": build_ver,
                "pub_date": pub_date,
                "url": url,
            }
            break
    if not best:
        raise ValueError("No versioned item found in Sparkle appcast")
    return best


def parse_pypi_release(raw: bytes) -> Dict[str, Any]:
    """Parse PyPI JSON API metadata for latest version & wheel URL + SHA-256."""
    doc = json.loads(raw.decode("utf-8"))
    info = doc.get("info") if isinstance(doc, dict) else None
    if not isinstance(info, dict) or not info.get("version"):
        raise ValueError("Invalid PyPI JSON response")
    ver = str(info["version"]).strip()
    urls = doc.get("urls") or []
    wheel = next((u for u in urls if isinstance(u, dict) and str(u.get("packagetype")) == "bdist_wheel"), None)
    sdist = next((u for u in urls if isinstance(u, dict) and str(u.get("packagetype")) == "sdist"), None)
    chosen = wheel or sdist or {}
    return {
        "version": ver,
        "artifact_url": str(chosen.get("url") or ""),
        "sha256": str(((chosen.get("digests") or {}).get("sha256")) or ""),
        "upload_time": str(chosen.get("upload_time_iso_8601") or ""),
    }


def _make_verified_ssl_context() -> ssl.SSLContext:
    """Create a standard TLS-verified SSLContext (never disables verification)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


def _make_verified_ssl_opener() -> Callable[..., Any]:
    """Return a urllib opener enforcing verified HTTPS certificates."""
    import urllib.request

    ctx = _make_verified_ssl_context()

    def _open(req: Any, timeout: float = MOBILE_DEFAULT_TIMEOUT) -> Any:
        return urllib.request.urlopen(req, timeout=timeout, context=ctx)

    return _open


def _strip_html_fragment(fragment: str) -> str:
    """Convert minimal HTML fragment (e.g. Play Store description) into clean text."""
    text = re.sub(r"<br\s*/?>", "\n", fragment or "", flags=re.I)
    text = re.sub(r"</p\s*>", "\n", text, flags=re.I)
    text = re.sub(r"<[^>]+>", " ", text)
    text = html.unescape(text)
    lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in text.splitlines()]
    return "\n".join(ln for ln in lines if ln).strip()


def _parse_int_safe(val: Any) -> int:
    try:
        if val is None or isinstance(val, bool):
            return 0
        s = str(val).strip()
        return int(s) if s.isdigit() else 0
    except (TypeError, ValueError):
        return 0


def _classify_mobile_error_category(probe: ProbeResult) -> str:
    err_l = (probe.error or "").lower()
    if probe.state == ProbeState.PARSER_FAILURE:
        if "max_bytes" in err_l or "truncat" in err_l:
            return "truncated"
        return "parse_error"
    if probe.state == ProbeState.ARTIFACT_NOT_FOUND:
        return "http_404"
    if probe.state == ProbeState.ACCESS_DENIED:
        if probe.http_status == 429:
            return "http_429"
        return "auth_error"
    if probe.http_status and probe.http_status >= 500:
        return f"http_{probe.http_status}"
    if "ssl" in err_l or "certificate" in err_l or "handshake" in err_l:
        return "ssl_error"
    if "timeout" in err_l or "timed out" in err_l:
        return "timeout"
    if probe.state == ProbeState.NETWORK_FAILURE:
        return "network_error"
    return ""


def _compute_baseline_age_seconds(last_successful_check: str, now_dt: datetime) -> Optional[float]:
    if not last_successful_check:
        return None
    try:
        dt = datetime.fromisoformat(str(last_successful_check).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return round(max(0.0, (now_dt - dt).total_seconds()), 3)
    except ValueError:
        return None


def _build_mobile_health_record(
    *,
    last_attempted_check: str,
    last_successful_check: str,
    last_meaningful_change: str,
    current_observed_version: str,
    last_successfully_processed_version: str,
    consecutive_failures: int,
    error_category: str,
    coverage_completeness: float,
    now_dt: datetime,
    metadata_status: str,
    anomalies: Optional[List[str]] = None,
    stale_after_seconds: float = MOBILE_STALE_AFTER_SECONDS,
    metadata_check_ok: Optional[bool] = None,
    deep_inspection_ok: Optional[bool] = None,
    deep_inspection_required: bool = False,
    fallback_events: int = 0,
) -> Dict[str, Any]:
    """Build a standardized source-health dict aligned with tracker.source_health."""
    age_s = _compute_baseline_age_seconds(last_successful_check, now_dt)
    anom_list = list(anomalies or [])
    eff_cov = round(float(coverage_completeness), 4)
    if deep_inspection_required and deep_inspection_ok is False:
        if "deep_inspection_failed" not in anom_list:
            anom_list.append("deep_inspection_failed")
        if metadata_check_ok is True:
            eff_cov = min(eff_cov, 0.5)
        else:
            eff_cov = 0.0

    if not last_successful_check:
        health_status = "unavailable"
    elif consecutive_failures >= 3 or error_category in ("auth_error", "http_404"):
        health_status = "unavailable"
    elif deep_inspection_required and deep_inspection_ok is False:
        health_status = "degraded" if metadata_check_ok is True else "unavailable"
    elif consecutive_failures > 0 or eff_cov < 1.0 or metadata_status == "unavailable":
        health_status = "degraded"
    elif age_s is not None and age_s > stale_after_seconds:
        health_status = "stale"
    else:
        health_status = "healthy"

    try:
        from tracker.source_health import build_health_record

        rec = build_health_record(
            last_attempted_check=last_attempted_check,
            last_successful_check=last_successful_check,
            last_meaningful_change=last_meaningful_change,
            current_observed_version=current_observed_version,
            last_successfully_processed_version=last_successfully_processed_version,
            consecutive_failures=consecutive_failures,
            error_category=error_category,
            coverage_completeness=eff_cov,
            baseline_age_seconds=age_s,
            health_status=health_status,
            anomalies=anom_list,
            metadata_check_ok=metadata_check_ok,
            deep_inspection_ok=deep_inspection_ok,
            deep_inspection_required=deep_inspection_required,
            fallback_events=fallback_events,
        )
        out = rec.to_dict() if hasattr(rec, "to_dict") else dict(rec)
    except Exception:
        out = {
            "last_attempted_check": last_attempted_check,
            "last_successful_check": last_successful_check,
            "last_meaningful_change": last_meaningful_change,
            "current_observed_version": current_observed_version,
            "last_successfully_processed_version": last_successfully_processed_version,
            "consecutive_failures": int(consecutive_failures),
            "error_category": str(error_category or ""),
            "coverage_completeness": eff_cov,
            "baseline_age_seconds": age_s,
            "health_status": health_status,
            "anomalies": anom_list,
            "metadata_check_ok": metadata_check_ok,
            "deep_inspection_ok": deep_inspection_ok,
            "deep_inspection_required": bool(deep_inspection_required),
            "fallback_events": max(0, int(fallback_events)),
        }
    out["metadata_status"] = metadata_status
    return out


def parse_itunes_lookup(raw: bytes) -> Dict[str, Any]:
    """Parse Apple iTunes Lookup API JSON for iOS app version & rich store metadata."""
    if not raw or not raw.strip():
        raise ValueError("Empty iTunes Lookup response")
    doc = json.loads(raw.decode("utf-8"))
    if not isinstance(doc, dict):
        raise ValueError("Invalid iTunes Lookup JSON")
    results = doc.get("results")
    if not isinstance(results, list):
        raise ValueError("Invalid iTunes Lookup JSON")
    result_count = doc.get("resultCount")
    if isinstance(result_count, int) and result_count > 0 and not results:
        raise ValueError("iTunes Lookup resultCount/results mismatch")
    if not results:
        return {
            "listed": False,
            "version": "",
            "track_id": "",
            "release_date": "",
            "initial_release_date": "",
            "release_notes": "",
            "minimum_os_version": "",
            "file_size_bytes": 0,
            "track_view_url": "",
            "description": "",
        }
    r0 = results[0]
    if not isinstance(r0, dict):
        raise ValueError("Invalid iTunes Lookup result entry")
    return {
        "listed": True,
        "version": str(r0.get("version") or ""),
        "track_id": str(r0.get("trackId") or ""),
        "bundle_id": str(r0.get("bundleId") or ""),
        "release_date": str(r0.get("currentVersionReleaseDate") or r0.get("releaseDate") or ""),
        "initial_release_date": str(r0.get("releaseDate") or ""),
        "seller": str(r0.get("sellerName") or ""),
        "release_notes": str(r0.get("releaseNotes") or ""),
        "minimum_os_version": str(r0.get("minimumOsVersion") or ""),
        "file_size_bytes": _parse_int_safe(r0.get("fileSizeBytes")),
        "track_view_url": str(r0.get("trackViewUrl") or ""),
        "description": str(r0.get("description") or ""),
    }


def parse_google_play_listing(raw: bytes) -> Dict[str, Any]:
    """Parse public Google Play app details HTML for listing status and metadata.

    Read-only public storefront metadata only; never retrieves APK/AAB packages.
    """
    if not raw or not raw.strip():
        raise ValueError("Empty Google Play HTML response")
    text = raw.decode("utf-8", "ignore")
    if "We're sorry, the requested URL was not found" in text:
        return {
            "listed": False,
            "title": "",
            "updated_on": "",
            "version_hint": "",
            "description": "",
            "whats_new": "",
        }
    text_l = text.lower()
    if "<html" not in text_l and "<title" not in text_l:
        raise ValueError("Invalid Google Play HTML response")
    if len(text) < 500 or ("<html" in text_l and "</html>" not in text_l and len(text) < 2000):
        raise ValueError("Truncated Google Play HTML response")

    m_title = re.search(r"<title\b[^>]*>([^<]{2,200})</title>", text, re.I)
    title = html.unescape(m_title.group(1)).strip() if m_title else ""

    m_upd = re.search(r"Updated on</div><div[^>]*>([^<]{4,40})</div>", text, re.I)
    if not m_upd:
        m_upd = re.search(r'"([A-Z][a-z]{2}\s+\d{1,2},\s+202\d)"', text)
    updated_on = html.unescape(m_upd.group(1)).strip() if m_upd else ""

    ld_doc: Dict[str, Any] = {}
    for blk in re.findall(r'<script[^>]*type=["\']application/ld\+json["\'][^>]*>(.*?)</script>', text, re.S | re.I):
        try:
            cand = json.loads(blk.strip())
            if isinstance(cand, dict) and cand.get("@type") == "SoftwareApplication":
                ld_doc = cand
                break
        except Exception:
            continue

    m_ver = re.search(r'\[\[\["(\d+\.\d+(?:\.\d+)*)"\]\]\]', text)
    version_hint = m_ver.group(1).strip() if m_ver else str(ld_doc.get("softwareVersion") or "").strip()

    description = ""
    m_desc = re.search(r'<div[^>]*data-g-id="description"[^>]*>(.*?)</div>', text, re.S | re.I)
    if m_desc:
        description = _strip_html_fragment(m_desc.group(1))
    if not description and ld_doc.get("description"):
        description = html.unescape(str(ld_doc["description"])).strip()
    if not description:
        m_og = re.search(r'<meta[^>]*property="og:description"[^>]*content="([^"]+)"', text, re.I)
        if not m_og:
            m_og = re.search(r'<meta[^>]*name="description"[^>]*content="([^"]+)"', text, re.I)
        if m_og:
            description = html.unescape(m_og.group(1)).strip()

    whats_new = ""
    m_wn_attr = re.search(r'<div[^>]*data-g-id="whats_new"[^>]*>(.*?)</div>', text, re.S | re.I)
    if m_wn_attr:
        whats_new = _strip_html_fragment(m_wn_attr.group(1))
    else:
        m_wn = re.search(r"What(?:'|&#39;|&#x27;|\\u0027)s new", text, re.I)
        if m_wn:
            window = text[m_wn.end():m_wn.end() + 2500]
            m_wn_body = re.search(r'<div[^>]*itemprop="description"[^>]*>(.*?)</div>', window, re.S | re.I)
            if not m_wn_body:
                m_wn_body = re.search(r'<div[^>]*class="[^"]*(?:SfzRHd|DWPxHb)[^"]*"[^>]*>(.*?)</div>', window, re.S | re.I)
            if m_wn_body:
                whats_new = _strip_html_fragment(m_wn_body.group(1))

    return {
        "listed": True,
        "title": title,
        "updated_on": updated_on,
        "version_hint": version_hint,
        "description": description,
        "whats_new": whats_new,
    }


def verify_signed_catalog_payload(
    payload: bytes,
    *,
    signature_b64: str = "",
    public_key_bytes: Optional[bytes] = None,
    public_key_pem: str = "",
    algorithm: str = "Ed25519",
    context_prefix: bytes = b"",
    expected_public_key_sha256: str = "",
    sidecar_public_key_sha256: str = "",
    expected_sha256: str = "",
) -> Dict[str, Any]:
    """Verify signed model catalog payload via RSASSA-PKCS1-v1_5-SHA512 or Ed25519 + SHA-256."""
    import base64

    digest = hashlib.sha256(payload).hexdigest()
    result: Dict[str, Any] = {
        "sha256": digest,
        "algorithm": algorithm,
        "signature_checked": False,
        "verified": True,
        "error": "",
    }
    if expected_sha256 and digest != expected_sha256.strip().lower():
        result["verified"] = False
        result["error"] = f"sha256 mismatch: expected {expected_sha256}, got {digest}"
        return result

    if signature_b64 and public_key_pem:
        try:
            from cryptography.hazmat.primitives import hashes, serialization
            from cryptography.hazmat.primitives.asymmetric import padding

            pub = serialization.load_pem_public_key(public_key_pem.encode("ascii"))
            der = pub.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            der_sha = hashlib.sha256(der).hexdigest()
            if expected_public_key_sha256 and der_sha != expected_public_key_sha256.strip().lower():
                raise ValueError(f"Pinned public key DER SHA-256 mismatch: {der_sha}")
            if sidecar_public_key_sha256 and der_sha != sidecar_public_key_sha256.strip().lower():
                raise ValueError(f"Sidecar publicKeySha256 mismatch: {sidecar_public_key_sha256} != {der_sha}")
            signed_bytes = (context_prefix + b"\x00" + payload) if context_prefix else payload
            pub.verify(base64.b64decode(signature_b64), signed_bytes, padding.PKCS1v15(), hashes.SHA512())
            result["signature_checked"] = True
            result["algorithm"] = "RSASSA-PKCS1-v1_5-SHA512"
            result["public_key_sha256"] = der_sha
        except Exception as exc:
            result["signature_checked"] = True
            result["verified"] = False
            result["error"] = f"RSASSA-PKCS1-v1_5-SHA512 signature verification failed: {exc}"
        return result

    if signature_b64 and public_key_bytes:
        try:
            from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
            pub = Ed25519PublicKey.from_public_bytes(public_key_bytes)
            signed_bytes = (context_prefix + b"\x00" + payload) if context_prefix else payload
            pub.verify(base64.b64decode(signature_b64), signed_bytes)
            result["signature_checked"] = True
        except Exception as exc:
            result["signature_checked"] = True
            result["verified"] = False
            result["error"] = f"Ed25519 signature verification failed: {exc}"
    return result


def extract_claude_catalog_surfaces(doc: Dict[str, Any]) -> Dict[str, Dict[str, Dict[str, Any]]]:
    """Extract normalized per-model configurations independently for all 5 Claude product surfaces."""
    surfaces_raw = doc.get("surfaces") if isinstance(doc.get("surfaces"), dict) else {}
    out: Dict[str, Dict[str, Dict[str, Any]]] = {}

    for sname, sbody in sorted(surfaces_raw.items()):
        if not isinstance(sbody, dict):
            continue
        smodels: Dict[str, Dict[str, Any]] = {}
        thinking_by_model: Dict[str, Dict[str, Any]] = {}
        for st in sbody.get("model_selector_state") or []:
            if not isinstance(st, dict):
                continue
            for entry in st.get("thinking_by_model") or []:
                if isinstance(entry, dict) and entry.get("id"):
                    thinking_by_model[str(entry["id"]).strip()] = dict(entry.get("thinking") or {})

        for cfg in sbody.get("model_selector_config") or []:
            if not isinstance(cfg, dict):
                continue
            for m in cfg.get("models") or []:
                if not isinstance(m, dict) or not m.get("id"):
                    continue
                mid = str(m["id"]).strip()
                rt = m.get("runtime") if isinstance(m.get("runtime"), dict) else {}
                t_state = thinking_by_model.get(mid) or {}
                efforts = rt.get("effort_levels")
                if not isinstance(efforts, list) and isinstance(m.get("thinking"), dict):
                    opts = m["thinking"].get("effort_options")
                    if isinstance(opts, list):
                        efforts = [str(o.get("id")) for o in opts if isinstance(o, dict) and o.get("id")]
                default_effort = rt.get("default_effort") or t_state.get("effort") or ""
                if "supports_fast_mode" in m and isinstance(m["supports_fast_mode"], bool):
                    fast_mode: Any = m["supports_fast_mode"]
                elif "fast_mode" in m:
                    fast_mode = bool(m.get("fast_mode"))
                else:
                    fast_mode = False
                caps = sorted(str(c) for c in (rt.get("capabilities") or [])) if isinstance(rt.get("capabilities"), list) else []
                provs = sorted(str(p) for p in (m.get("offered_on") or [])) if isinstance(m.get("offered_on"), list) else []
                pricing = m.get("pricing") or rt.get("pricing") or None
                smodels[mid] = {
                    "id": mid,
                    "name": str(m.get("name") or ""),
                    "section": str(m.get("section") or ""),
                    "context_window": rt.get("max_input_tokens") or m.get("context_window"),
                    "max_output_tokens": rt.get("max_output_tokens"),
                    "effort_levels": list(efforts) if isinstance(efforts, list) else [],
                    "default_reasoning_effort": str(default_effort) if default_effort else "",
                    "fast_mode": fast_mode,
                    "offered_on": provs,
                    "capabilities": caps,
                    "pricing": pricing,
                }
        out[str(sname)] = smodels
    return out


def diff_claude_catalog_surfaces(
    old_surfaces: Dict[str, Dict[str, Dict[str, Any]]],
    new_surfaces: Dict[str, Dict[str, Dict[str, Any]]],
) -> Dict[str, Any]:
    """Compare all product surfaces independently for additions, removals, and config changes."""
    tracked_fields = (
        "pricing",
        "default_reasoning_effort",
        "effort_levels",
        "fast_mode",
        "context_window",
        "max_output_tokens",
        "offered_on",
        "capabilities",
    )
    per_surface: Dict[str, Dict[str, Any]] = {}
    total_changes = 0
    for sname in sorted(set(old_surfaces.keys()) | set(new_surfaces.keys())):
        old_m = old_surfaces.get(sname) or {}
        new_m = new_surfaces.get(sname) or {}
        added = sorted(set(new_m.keys()) - set(old_m.keys()))
        removed = sorted(set(old_m.keys()) - set(new_m.keys()))
        field_changes: List[Dict[str, Any]] = []
        for mid in sorted(set(old_m.keys()) & set(new_m.keys())):
            om, nm = old_m[mid], new_m[mid]
            for fld in tracked_fields:
                if om.get(fld) != nm.get(fld):
                    field_changes.append({
                        "surface": sname,
                        "model_id": mid,
                        "field": fld,
                        "before": om.get(fld),
                        "after": nm.get(fld),
                    })
        if added or removed or field_changes:
            per_surface[sname] = {
                "added_models": added,
                "removed_models": removed,
                "field_changes": field_changes,
            }
            total_changes += len(added) + len(removed) + len(field_changes)
    return {
        "has_meaningful_changes": total_changes > 0,
        "total_changes": total_changes,
        "surfaces": per_surface,
    }


def parse_claude_model_catalog(
    raw: bytes,
    *,
    now: Optional[datetime] = None,
    signature_b64: str = "",
    public_key_bytes: Optional[bytes] = None,
    public_key_pem: str = "",
    context_prefix: bytes = CLAUDE_MODEL_CATALOG_CONTEXT,
    expected_public_key_sha256: str = "",
    sidecar_public_key_sha256: str = "",
) -> Dict[str, Any]:
    """Parse Anthropic's official versioned Claude model catalog (v1).

    Extracts envelope metadata (``version``, ``issued_at``, ``expires_at``, ``key_id``),
    ``surfaces.cc.model_selector_state`` and ``surfaces.cc.model_selector_config``
    model entries + runtime specs, and validates schema/expiration/signature status
    honestly. Per ``schema.json``, the detached signature is a sibling file (never an
    embedded field), and a past ``expires_at`` indicates staleness rather than invalidity.
    """
    doc = json.loads(raw.decode("utf-8"))
    if not isinstance(doc, dict):
        raise ValueError("Claude model catalog must be a JSON object")

    schema_errors: List[str] = []
    required_keys = ("$schema", "schema_version", "version", "issued_at", "expires_at", "key_id", "surfaces")
    for rk in required_keys:
        if rk not in doc:
            schema_errors.append(f"Missing required envelope field: {rk}")

    schema_url = str(doc.get("$schema") or "")
    if schema_url and schema_url != CLAUDE_SIGNED_MODEL_CATALOG_SCHEMA:
        schema_errors.append(f"Unexpected $schema URL: {schema_url}")

    schema_version = doc.get("schema_version")
    if schema_version != 1:
        schema_errors.append(f"Unsupported schema_version: {schema_version!r} (expected 1)")

    version = doc.get("version")
    if not isinstance(version, int) or isinstance(version, bool) or version < 1:
        schema_errors.append(f"Invalid catalog version: {version!r}")

    key_id = str(doc.get("key_id") or "").strip()
    if not key_id:
        schema_errors.append("Empty or missing key_id")

    issued_at = str(doc.get("issued_at") or "").strip()
    expires_at = str(doc.get("expires_at") or "").strip()
    now_dt = now or datetime.now(timezone.utc)
    is_expired = False

    def _parse_iso(ts: str, label: str) -> Optional[datetime]:
        if not ts:
            return None
        try:
            dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
        except ValueError:
            schema_errors.append(f"Invalid RFC 3339 timestamp for {label}: {ts}")
            return None

    issued_dt = _parse_iso(issued_at, "issued_at")
    expires_dt = _parse_iso(expires_at, "expires_at")
    if issued_dt and expires_dt and expires_dt <= issued_dt:
        schema_errors.append("expires_at must be after issued_at")
    if expires_dt is not None:
        is_expired = now_dt > expires_dt

    surfaces = doc.get("surfaces")
    if not isinstance(surfaces, dict) or not surfaces:
        schema_errors.append("surfaces must be a non-empty object")
        surfaces = {}

    cc = surfaces.get("cc") if isinstance(surfaces.get("cc"), dict) else {}
    raw_states = cc.get("model_selector_state") if isinstance(cc.get("model_selector_state"), list) else []
    raw_configs = cc.get("model_selector_config") if isinstance(cc.get("model_selector_config"), list) else []

    # Extract surfaces.cc.model_selector_state (default model + per-model thinking defaults)
    selector_state: Dict[str, Any] = {}
    thinking_by_model: Dict[str, Dict[str, Any]] = {}
    for st in raw_states:
        if not isinstance(st, dict):
            continue
        if not selector_state or st.get("id") == "cc":
            selector_state = {
                "id": str(st.get("id") or ""),
                "model": str(st.get("model") or ""),
                "thinking": dict(st.get("thinking") or {}) if isinstance(st.get("thinking"), dict) else {},
                "selection_source": str(st.get("selection_source") or ""),
                "thinking_by_model": [],
            }
        for entry in st.get("thinking_by_model") or []:
            if isinstance(entry, dict) and entry.get("id"):
                mid = str(entry["id"]).strip()
                tinfo = dict(entry.get("thinking") or {}) if isinstance(entry.get("thinking"), dict) else {}
                thinking_by_model[mid] = tinfo
                if selector_state:
                    selector_state["thinking_by_model"].append({"id": mid, "thinking": tinfo})

    # Extract surfaces.cc.model_selector_config models + runtime specs and merge with selector_state
    models: Dict[str, Dict[str, Any]] = {}
    provider_alias_targets: Dict[str, Any] = {}

    def _ensure_model(mid: str) -> Dict[str, Any]:
        return models.setdefault(mid, {
            "id": mid,
            "discovery_methods": ["claude_model_catalog"],
            "sources": ["surfaces.cc"],
            "specs": {},
        })

    for mid, tinfo in thinking_by_model.items():
        mrec = _ensure_model(mid)
        if tinfo.get("effort"):
            mrec["specs"]["default_reasoning_effort"] = {
                "value": str(tinfo["effort"]),
                "provenance": "confirmed",
            }
        if tinfo.get("type"):
            mrec["specs"]["thinking_type"] = {
                "value": str(tinfo["type"]),
                "provenance": "confirmed",
            }

    for cfg in raw_configs:
        if not isinstance(cfg, dict):
            continue
        if isinstance(cfg.get("provider_alias_targets"), dict):
            provider_alias_targets.update(cfg["provider_alias_targets"])
        for m in cfg.get("models") or []:
            if not isinstance(m, dict) or not m.get("id"):
                continue
            mid = str(m["id"]).strip()
            mrec = _ensure_model(mid)
            mrec["name"] = str(m.get("name") or "")
            mrec["section"] = str(m.get("section") or "")
            if m.get("offered_on"):
                mrec["offered_on"] = list(m["offered_on"])
            specs = mrec["specs"]

            runtime = m.get("runtime") if isinstance(m.get("runtime"), dict) else {}
            ctx = runtime.get("max_input_tokens") or m.get("context_window")
            if isinstance(ctx, int) and ctx > 0:
                specs["context_window"] = {"value": ctx, "provenance": "confirmed"}
            max_out = runtime.get("max_output_tokens")
            if isinstance(max_out, int) and max_out > 0:
                specs["max_output_tokens"] = {"value": max_out, "provenance": "confirmed"}
            def_out = runtime.get("default_output_tokens")
            if isinstance(def_out, int) and def_out > 0:
                specs["default_output_tokens"] = {"value": def_out, "provenance": "confirmed"}
            efforts = runtime.get("effort_levels")
            if isinstance(efforts, list) and efforts:
                specs["effort_levels"] = {"value": [str(e) for e in efforts], "provenance": "confirmed"}
            elif isinstance(m.get("thinking"), dict) and isinstance(m["thinking"].get("effort_options"), list):
                opts = [str(o.get("id")) for o in m["thinking"]["effort_options"] if isinstance(o, dict) and o.get("id")]
                if opts:
                    specs["effort_levels"] = {"value": opts, "provenance": "confirmed"}
            if runtime.get("default_effort"):
                specs["default_reasoning_effort"] = {
                    "value": str(runtime["default_effort"]),
                    "provenance": "confirmed",
                }
            if runtime.get("family"):
                specs["family"] = {"value": str(runtime["family"]), "provenance": "confirmed"}
            if runtime.get("knowledge_cutoff"):
                specs["knowledge_cutoff"] = {"value": str(runtime["knowledge_cutoff"]), "provenance": "confirmed"}
            if "supports_fast_mode" in m and isinstance(m["supports_fast_mode"], bool):
                specs["fast_mode"] = {"value": m["supports_fast_mode"], "provenance": "confirmed"}
            if isinstance(m.get("early_access"), bool):
                specs["early_access"] = {"value": m["early_access"], "provenance": "confirmed"}

    # Cryptographic signature validation reporting (RSA-4096 RSASSA-PKCS1-v1_5-SHA512 or Ed25519)
    sig_check = verify_signed_catalog_payload(
        raw,
        signature_b64=signature_b64,
        public_key_bytes=public_key_bytes,
        public_key_pem=public_key_pem,
        context_prefix=context_prefix,
        expected_public_key_sha256=expected_public_key_sha256,
        sidecar_public_key_sha256=sidecar_public_key_sha256,
    )
    has_key = bool(public_key_pem or public_key_bytes)
    if has_key and signature_b64:
        sig_state = "verified" if sig_check["verified"] else "verification_failed"
        sig_note = (
            f"Detached {sig_check.get('algorithm', 'cryptographic')} signature verified for key_id '{key_id}'."
            if sig_check["verified"]
            else sig_check["error"]
        )
    elif not has_key:
        sig_state = "pending_trusted_public_key"
        sig_note = (
            f"Detached sibling signature expected for key_id '{key_id}' (per schema.json); "
            "trusted public key not yet pinned locally."
        )
    else:
        sig_state = "pending_detached_signature"
        sig_note = (
            f"Trusted public key available for key_id '{key_id}', "
            "but no detached sibling signature was supplied."
        )

    signature_status = {
        "mode": "detached_sibling_file",
        "key_id": key_id,
        "algorithm": sig_check.get("algorithm", ""),
        "trusted_public_key_available": has_key,
        "signature_provided": bool(signature_b64),
        "signature_verified": bool(sig_check["signature_checked"] and sig_check["verified"]),
        "status": sig_state,
        "error": sig_check["error"],
        "note": sig_note,
    }

    surfaces_models = extract_claude_catalog_surfaces(doc)

    return {
        "schema_url": schema_url,
        "schema_version": schema_version,
        "version": version if isinstance(version, int) and not isinstance(version, bool) else 0,
        "issued_at": issued_at,
        "expires_at": expires_at,
        "is_expired": is_expired,
        "key_id": key_id,
        "surfaces": sorted(surfaces.keys()),
        "surfaces_models": surfaces_models,
        "default_model": selector_state.get("model", ""),
        "model_selector_state": selector_state,
        "provider_alias_targets": provider_alias_targets,
        "models": models,
        "model_count": len(models),
        "schema_valid": len(schema_errors) == 0,
        "schema_errors": schema_errors,
        "signature_status": signature_status,
        "sha256": sig_check["sha256"],
    }


def _semver_key(v: str) -> Tuple[int, ...]:
    """Parse numeric version components for monotonic semver comparisons."""
    return tuple(int(p) for p in re.findall(r"\d+", v or ""))


def prune_probe_cache(cache_dir: pathlib.Path, *, max_age_days: int = 7, max_files: int = 200) -> int:
    """Bound disk usage of cached probe payloads by age and file count."""
    if not cache_dir.is_dir():
        return 0
    now_ts = datetime.now(timezone.utc).timestamp()
    cutoff = now_ts - (max_age_days * 86400)
    files = sorted(
        (p for p in cache_dir.iterdir() if p.is_file()),
        key=lambda p: p.stat().st_mtime,
        reverse=True,
    )
    removed = 0
    for idx, fpath in enumerate(files):
        try:
            if idx >= max_files or fpath.stat().st_mtime < cutoff:
                fpath.unlink()
                removed += 1
        except OSError:
            pass
    return removed


class NativeDistributionScanner:
    """Monitors native release channels independently of npm/GitHub/CHANGELOG."""

    def __init__(
        self,
        *,
        http_client: Optional[ConditionalHttpClient] = None,
        novelty_db_path: pathlib.Path = NOVELTY_DB_FILE,
        state_path: Optional[pathlib.Path] = NATIVE_STATE_FILE,
        download_binaries: bool = False,
        baseline_store: Optional[Dict[str, Any]] = None,
        mobile_timeout: float = MOBILE_DEFAULT_TIMEOUT,
        mobile_max_retries: int = MOBILE_DEFAULT_MAX_RETRIES,
        mobile_backoff_base: float = MOBILE_DEFAULT_BACKOFF_BASE,
        sleep_fn: Optional[Callable[[float], None]] = None,
        now_fn: Optional[Callable[[], datetime]] = None,
    ) -> None:
        self.state_path = state_path
        self._baseline_store = baseline_store
        loaded_state = self._load_state() if baseline_store is None else baseline_store
        probe_state = loaded_state.setdefault("probe_state", {})
        self._now_fn = now_fn or (lambda: datetime.now(timezone.utc))
        self._sleep_fn = sleep_fn or time.sleep
        self.mobile_timeout = float(mobile_timeout)
        self.mobile_max_retries = max(1, int(mobile_max_retries))
        self.mobile_backoff_base = max(0.0, float(mobile_backoff_base))
        self.http = http_client or ConditionalHttpClient(
            state=probe_state,
            cache_dir=CACHE_DIR / "native_probes",
            opener=_make_verified_ssl_opener(),
            now_fn=self._now_fn,
        )
        self.novelty_db_path = novelty_db_path
        self.download_binaries = download_binaries
        self.last_probe_results: Dict[str, ProbeResult] = {}
        self.last_alerts: List[Dict[str, Any]] = []
        self.last_health_records: Dict[str, Dict[str, Any]] = {}

    def _load_state(self) -> Dict[str, Any]:
        if self.state_path is None or not self.state_path.is_file():
            return {}
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                return data
        except Exception:
            pass
        return {}

    def _save_state(self, state: Dict[str, Any]) -> None:
        if self.state_path is None:
            return
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        with exclusive(self.state_path):
            replace_text(self.state_path, json.dumps(state, indent=2, sort_keys=False) + "\n")

    def _record_probe(self, probe: ProbeResult) -> ProbeResult:
        self.last_probe_results[probe.source] = probe
        return probe

    def scan_claude_code_native(
        self,
        state: Dict[str, Any],
        novelty_db: Dict[str, Any],
    ) -> Tuple[List[Dict[str, Any]], bool]:
        """Monitor Claude Code native GCS channels (latest, stable, next) + manifest.json."""
        cards: List[Dict[str, Any]] = []
        changed = False
        cc_state = state.setdefault("claude_code_native", {})
        seen_versions: Dict[str, Any] = cc_state.setdefault("manifests", {})
        channel_vers: Dict[str, str] = cc_state.setdefault("channels", {})
        is_initial_seed = not bool(seen_versions)

        for ch in CLAUDE_CODE_CHANNELS:
            url = f"{CLAUDE_CODE_GCS_BASE}/{ch}"
            probe = self._record_probe(self.http.fetch(f"claude_code_native:{ch}", url, timeout=10))
            if not probe.is_healthy or not probe.payload:
                continue
            ver = probe.payload.decode("utf-8", "ignore").strip().splitlines()[0].strip()
            if not re.match(r"^\d+\.\d+\.\d+", ver):
                self._record_probe(mark_parser_failure(probe, f"Unexpected version token: {ver[:40]}"))
                continue

            prev_ch_ver = channel_vers.get(ch, "")
            if ver != prev_ch_ver:
                channel_vers[ch] = ver
                changed = True

            if ver in seen_versions:
                continue

            # Fetch per-version manifest.json for SHA-256 checksum & metadata
            m_url = f"{CLAUDE_CODE_GCS_BASE}/{ver}/manifest.json"
            m_probe = self._record_probe(self.http.fetch(f"claude_code_native:manifest:{ver}", m_url, timeout=10, use_conditional=False))
            if not m_probe.is_healthy or not m_probe.payload:
                continue
            try:
                manifest = parse_claude_code_manifest(m_probe.payload)
            except Exception as exc:
                self._record_probe(mark_parser_failure(m_probe, str(exc)))
                continue

            analysis: Dict[str, Any] = {"models": {}, "provider_mappings": {}, "migration_docs": []}
            if self.download_binaries and manifest.get("linux_x64_checksum"):
                bin_url = f"{CLAUDE_CODE_GCS_BASE}/{ver}/linux-x64/{manifest['linux_x64_binary']}"
                max_bin_bytes = DISTRIBUTION_SIZE_LIMITS.get("claude_code_native", DISTRIBUTION_SIZE_LIMITS["default"])
                b_probe, tmp_path = self.http.fetch_streamed_to_temp(
                    f"claude_code_native:bin:{ver}",
                    bin_url,
                    max_bytes=max_bin_bytes,
                    expected_sha256=manifest["linux_x64_checksum"],
                    timeout=60,
                )
                self._record_probe(b_probe)
                if b_probe.is_healthy and tmp_path is not None:
                    try:
                        raw_bin = tmp_path.read_bytes()
                        analysis = analyze_artifact(
                            raw_bin,
                            filename=f"claude-{ver}-linux-x64",
                            artifact_format="bun_or_elf",
                            expected_sha256=manifest["linux_x64_checksum"],
                        )
                    except Exception as exc:
                        self._record_probe(mark_parser_failure(b_probe, str(exc)))
                    finally:
                        try:
                            tmp_path.unlink(missing_ok=True)
                        except OSError:
                            pass

            # Compare against previous highest version if available (strictly forward semver bumps only)
            prev_vers = sorted(seen_versions.keys(), key=_semver_key)
            prev_ver = prev_vers[-1] if prev_vers else ""
            is_forward_bump = (
                bool(prev_ver)
                and (not is_initial_seed)
                and (_semver_key(ver) > _semver_key(prev_ver))
            )
            analysis, _ = sanitize_artifact_analysis(analysis)
            if is_forward_bump:
                prev_clean_analysis, _ = sanitize_artifact_analysis(seen_versions[prev_ver].get("analysis") or {})
                diff = diff_artifact_analyses(prev_clean_analysis, analysis)
                # Suppress rediscovery alerts for any valid model already observed in an earlier manifest version
                historical_valid_models = set()
                for pv in prev_vers:
                    pv_clean, _ = sanitize_artifact_analysis((seen_versions.get(pv) or {}).get("analysis") or {})
                    historical_valid_models.update((pv_clean.get("models") or {}).keys())
                if historical_valid_models and diff["added_models"]:
                    diff["added_models"] = [m for m in diff["added_models"] if m not in historical_valid_models]
                    diff["has_changes"] = bool(diff["added_models"] or diff["spec_changes"] or diff["added_migration_docs"])
            else:
                diff = {"added_models": [], "removed_models": [], "spec_changes": [], "added_migration_docs": [], "has_changes": False}

            seen_versions[ver] = {
                "manifest": manifest,
                "analysis": analysis,
                "first_seen_at": m_probe.checked_at,
                "channel": ch,
            }
            changed = True

            # Record in Historical Novelty DB
            ev = upsert_finding(
                novelty_db,
                finding_id=f"claude-code-native:{ver}",
                subject=f"Claude Code {ver} ({ch})",
                classification="NEW_IMPLEMENTATION" if is_forward_bump else "NEWLY_DISCOVERED_HISTORICAL",
                observed_at=m_probe.checked_at,
                artifact=f"claude-code-native:{ver}",
                current_values={
                    "version": ver,
                    "channel": ch,
                    "commit": manifest.get("commit", ""),
                    "build_date": manifest.get("build_date", ""),
                    "added_models": diff["added_models"],
                    "spec_changes": diff["spec_changes"],
                },
                provenance={
                    "source": "claude-code-native-gcs",
                    "url": m_url,
                    "artifact_sha256": manifest.get("linux_x64_checksum") or m_probe.payload_sha256,
                },
                confidence="high",
            )

            # Emit ModelPulse card when new models or material spec changes are found on a forward bump
            if is_forward_bump and (diff["added_models"] or diff["spec_changes"]):
                added_ids = diff["added_models"] or sorted({sc["model_id"] for sc in diff["spec_changes"]})
                inferred = infer_provider(added_ids[0])
                facts = [f"Version transition: {prev_ver} -> {ver} ({ch} channel)"]
                if diff["added_models"]:
                    facts.append(f"New model identifiers: {', '.join(diff['added_models'][:6])}")
                for sc in diff["spec_changes"][:4]:
                    facts.append(f"{sc['model_id']} {sc['field']}: {sc['before']} -> {sc['after']}")

                alert = build_high_priority_alert(
                    category="new_unannounced_model" if diff["added_models"] else "model_catalog_change",
                    subject=f"Claude Code {ver}",
                    provider_name=inferred["name"],
                    provider_slug=inferred["slug"],
                    summary_headline=f"Claude Code {ver} adds {', '.join(added_ids[:3])}",
                    verified_facts=facts,
                    private_evidence={
                        "manifest_url": m_url,
                        "linux_x64_sha256": manifest.get("linux_x64_checksum", ""),
                        "diff": diff,
                    },
                    confidence="high",
                    observed_at=m_probe.checked_at,
                )
                self.last_alerts.append(alert)

                card_payload = {
                    "id": re.sub(r"[^a-zA-Z0-9._-]", "_", f"claude-code-native-{prev_ver}-{ver}"),
                    "category": "desktop-diff",
                    "scanner": "claude-code-native",
                    "header": f"CLAUDE CODE NATIVE DISTRIBUTION DIFF · {inferred['name'].upper()}",
                    "title": f"Claude Code {ver}: {', '.join(humanize_model_id(m) for m in added_ids[:3])}",
                    "subtitle": f"Verified native distribution diff ({ch} channel, SHA-256 verified)",
                    "build_label": "Claude Code Native",
                    "build_transition": f"{prev_ver} -> {ver}",
                    "models": [{"id": m, "name": humanize_model_id(m)} for m in added_ids],
                    "evidence": f"Claude Code {ver} native release ({ch})",
                    "source_text": "official Anthropic Claude Code native distribution.",
                    "provider_name": inferred["name"],
                    "provider_slug": inferred["slug"],
                    "accent_color": inferred["color"],
                    "links": [{"label": "Claude Code Changelog", "url": "https://github.com/anthropics/claude-code/blob/main/CHANGELOG.md"}],
                    "detected_at": m_probe.checked_at,
                    "public_summary": alert["public_summary"],
                    "spec_changes": diff["spec_changes"],
                }
                if not diff["added_models"] and diff["spec_changes"]:
                    card_payload["is_metadata_diff"] = True
                cards.append(card_payload)
            elif ev is not None and is_forward_bump:
                self.last_alerts.append(
                    build_high_priority_alert(
                        category="new_native_release",
                        subject=f"Claude Code {ver}",
                        provider_name="Anthropic",
                        provider_slug="anthropic",
                        summary_headline=f"New Claude Code native build {ver} published ({ch})",
                        verified_facts=[f"Version: {prev_ver} -> {ver}", f"Build date: {manifest.get('build_date', 'unknown')}"],
                        private_evidence={"manifest_url": m_url, "manifest": manifest},
                        confidence="high",
                        observed_at=m_probe.checked_at,
                    )
                )

        return cards, changed

    def scan_desktop_and_sdk_manifests(
        self,
        state: Dict[str, Any],
        novelty_db: Dict[str, Any],
    ) -> Tuple[List[Dict[str, Any]], bool]:
        """Monitor Claude Desktop, ChatGPT Desktop Sparkle, Antigravity iOS, and PyPI SDKs."""
        changed = False
        manifests_state = state.setdefault("native_manifests", {})

        checks = [
            ("claude_desktop_mac", CLAUDE_DESKTOP_MAC_MANIFEST, parse_claude_desktop_mac_manifest, "Anthropic", "anthropic"),
            ("claude_desktop_win", CLAUDE_DESKTOP_WIN_RELEASES, parse_claude_desktop_win_releases, "Anthropic", "anthropic"),
            ("chatgpt_desktop_mac", CHATGPT_MAC_APPCAST, parse_sparkle_appcast, "OpenAI", "openai"),
            ("antigravity_ios", ANTIGRAVITY_IOS_LOOKUP, parse_itunes_lookup, "Google", "google"),
        ]
        for pkg, prov_name, prov_slug, _color in PYPI_SDK_PACKAGES:
            checks.append((f"pypi:{pkg}", f"https://pypi.org/pypi/{pkg}/json", parse_pypi_release, prov_name, prov_slug))

        for key, url, parser_fn, prov_name, prov_slug in checks:
            if self.http.in_backoff(key):
                continue
            probe = self._record_probe(self.http.fetch(key, url, timeout=10))
            if not probe.is_healthy or not probe.payload:
                continue
            try:
                parsed = parser_fn(probe.payload)
            except Exception as exc:
                self._record_probe(mark_parser_failure(probe, str(exc)))
                continue

            ver = str(parsed.get("version") or "").strip()
            prev = manifests_state.get(key) or {}
            prev_ver = str(prev.get("version") or "")
            if ver and ver != prev_ver:
                manifests_state[key] = {**parsed, "checked_at": probe.checked_at}
                changed = True
                upsert_finding(
                    novelty_db,
                    finding_id=f"native-manifest:{key}:{ver}",
                    subject=f"{key} {ver}",
                    classification="NEW_IMPLEMENTATION" if prev_ver else "NEWLY_DISCOVERED_HISTORICAL",
                    observed_at=probe.checked_at,
                    artifact=f"{key}@{ver}",
                    current_values=parsed,
                    provenance={"source": key, "url": url, "artifact_sha256": probe.payload_sha256},
                    confidence="high",
                )
                if prev_ver:
                    self.last_alerts.append(
                        build_high_priority_alert(
                            category="new_native_release",
                            subject=f"{key} {ver}",
                            provider_name=prov_name,
                            provider_slug=prov_slug,
                            summary_headline=f"New {key} release {ver} detected",
                            verified_facts=[f"Version: {prev_ver} -> {ver}"],
                            private_evidence={"url": url, "parsed": parsed},
                            confidence="high",
                            observed_at=probe.checked_at,
                        )
                    )

        return [], changed

    def scan_signed_model_catalogs(
        self,
        state: Dict[str, Any],
        novelty_db: Dict[str, Any],
        *,
        catalogs: Optional[List[Dict[str, Any]]] = None,
    ) -> Tuple[List[Dict[str, Any]], bool]:
        """Monitor signed/versioned model catalogs independently of app version bumps."""
        changed = False
        cat_state = state.setdefault("signed_model_catalogs", {})
        targets = catalogs if catalogs is not None else list(SIGNED_MODEL_CATALOGS)

        for cfg in targets:
            cid = str(cfg.get("id") or "catalog")
            url = str(cfg.get("url") or "")
            if not url or self.http.in_backoff(f"catalog:{cid}"):
                continue
            probe = self._record_probe(self.http.fetch(f"catalog:{cid}", url, timeout=12))
            if not probe.is_healthy or not probe.payload:
                continue

            # Fetch detached signature sidecar (.raw-sig.json) when configured
            sig_b64 = str(cfg.get("signature_b64") or "")
            sidecar_pub_sha = ""
            sidecar_url = str(cfg.get("signature_sidecar_url") or "")
            if sidecar_url and not sig_b64:
                s_probe = self._record_probe(
                    self.http.fetch(f"catalog:{cid}:sig", sidecar_url, timeout=10, use_conditional=False)
                )
                if not s_probe.is_healthy or not s_probe.payload:
                    self._record_probe(mark_parser_failure(probe, f"Detached signature sidecar unavailable: {s_probe.state}"))
                    continue
                try:
                    sdoc = json.loads(s_probe.payload.decode("utf-8"))
                    sig_b64 = str(sdoc.get("signature") or "").strip()
                    sidecar_pub_sha = str(sdoc.get("publicKeySha256") or "").strip()
                    if not sig_b64:
                        raise ValueError("Detached signature sidecar missing 'signature'")
                except Exception as exc:
                    self._record_probe(mark_parser_failure(probe, f"Invalid detached signature sidecar: {exc}"))
                    continue

            sig_res = verify_signed_catalog_payload(
                probe.payload,
                signature_b64=sig_b64,
                public_key_bytes=cfg.get("public_key_bytes"),
                public_key_pem=str(cfg.get("public_key_pem") or ""),
                context_prefix=cfg.get("signature_context_prefix") or b"",
                expected_public_key_sha256=str(cfg.get("expected_public_key_sha256") or ""),
                sidecar_public_key_sha256=sidecar_pub_sha,
                expected_sha256=str(cfg.get("expected_sha256") or ""),
            )
            if not sig_res["verified"]:
                self._record_probe(mark_parser_failure(probe, sig_res["error"]))
                continue

            prev = cat_state.get(cid)
            catalog_meta: Dict[str, Any] = {}
            is_claude_cat = cfg.get("parser") == "claude_model_catalog" or url == CLAUDE_SIGNED_MODEL_CATALOG
            surfaces_diff: Dict[str, Any] = {"has_meaningful_changes": False, "total_changes": 0, "surfaces": {}}
            try:
                if is_claude_cat:
                    parsed_cat = parse_claude_model_catalog(
                        probe.payload,
                        signature_b64=sig_b64,
                        public_key_bytes=cfg.get("public_key_bytes"),
                        public_key_pem=str(cfg.get("public_key_pem") or ""),
                        context_prefix=cfg.get("signature_context_prefix") or CLAUDE_MODEL_CATALOG_CONTEXT,
                        expected_public_key_sha256=str(cfg.get("expected_public_key_sha256") or ""),
                        sidecar_public_key_sha256=sidecar_pub_sha,
                    )
                    if not parsed_cat["schema_valid"]:
                        raise ValueError("; ".join(parsed_cat["schema_errors"]))
                    # Reject expired catalogs (fail closed)
                    if parsed_cat["is_expired"]:
                        raise ValueError(f"Catalog expired at {parsed_cat['expires_at']}")
                    # Anti-rollback: reject lower catalog version than previously accepted
                    prev_ver = int(prev.get("catalog_version") or 0) if isinstance(prev, dict) else 0
                    if prev_ver and parsed_cat["version"] < prev_ver:
                        raise ValueError(f"Catalog version rollback rejected: {parsed_cat['version']} < {prev_ver}")
                    analysis = {
                        "format": "claude_model_catalog",
                        "model_count": parsed_cat["model_count"],
                        "models": parsed_cat["models"],
                        "provider_mappings": {},
                        "migration_docs": [],
                    }
                    prev_surfaces = prev.get("surfaces_snapshot") if isinstance(prev, dict) else None
                    new_surfaces = parsed_cat["surfaces_models"]
                    if isinstance(prev_surfaces, dict):
                        surfaces_diff = diff_claude_catalog_surfaces(prev_surfaces, new_surfaces)
                    history = list(prev.get("version_history") or []) if isinstance(prev, dict) else []
                    if not history or history[-1].get("version") != parsed_cat["version"]:
                        history.append({
                            "version": parsed_cat["version"],
                            "issued_at": parsed_cat["issued_at"],
                            "expires_at": parsed_cat["expires_at"],
                            "sha256": sig_res["sha256"],
                            "signature_verified": bool(parsed_cat["signature_status"]["signature_verified"]),
                            "surface_change_count": surfaces_diff["total_changes"],
                        })
                        history = history[-30:]
                    catalog_meta = {
                        "catalog_version": parsed_cat["version"],
                        "issued_at": parsed_cat["issued_at"],
                        "expires_at": parsed_cat["expires_at"],
                        "is_expired": parsed_cat["is_expired"],
                        "key_id": parsed_cat["key_id"],
                        "default_model": parsed_cat["default_model"],
                        "signature_status": parsed_cat["signature_status"],
                        "surfaces_snapshot": new_surfaces,
                        "version_history": history,
                    }
                else:
                    analysis = analyze_artifact(probe.payload, filename=f"{cid}.json", artifact_format="text")
            except Exception as exc:
                self._record_probe(mark_parser_failure(probe, str(exc)))
                continue

            prev_analysis = prev.get("analysis") if isinstance(prev, dict) else None
            diff = (
                diff_artifact_analyses(prev_analysis, analysis)
                if prev_analysis
                else {"added_models": [], "removed_models": [], "spec_changes": [], "conflicting_specs": [], "added_migration_docs": [], "has_changes": False}
            )
            has_real_delta = surfaces_diff["has_meaningful_changes"] if is_claude_cat else bool(diff["added_models"] or diff["spec_changes"])
            if prev is None or has_real_delta or prev.get("sha256") != sig_res["sha256"]:
                cat_state[cid] = {
                    "sha256": sig_res["sha256"],
                    "signature_checked": sig_res["signature_checked"],
                    "checked_at": probe.checked_at,
                    **catalog_meta,
                    "analysis": analysis,
                }
                changed = True

            if prev_analysis and has_real_delta:
                if is_claude_cat:
                    changed_ids: List[str] = []
                    for sinfo in surfaces_diff["surfaces"].values():
                        changed_ids.extend(sinfo.get("added_models") or [])
                        changed_ids.extend(sinfo.get("removed_models") or [])
                        changed_ids.extend(fc["model_id"] for fc in (sinfo.get("field_changes") or []))
                    subject_ids = sorted(set(changed_ids)) or ["catalog"]
                    changed_surfaces = sorted(surfaces_diff["surfaces"].keys())
                    headline = f"Model catalog update on {', '.join(changed_surfaces)}: {', '.join(subject_ids[:3])}"
                    facts = [
                        f"Affected surfaces: {', '.join(changed_surfaces)}",
                        f"Total surface changes: {surfaces_diff['total_changes']}",
                        f"Signature verified: {sig_res['signature_checked']}",
                    ]
                    diff_payload: Dict[str, Any] = surfaces_diff
                else:
                    subject_ids = diff["added_models"] or sorted({sc["model_id"] for sc in diff["spec_changes"]})
                    headline = f"Model catalog update detected in {cid}: {', '.join(subject_ids[:3])}"
                    facts = [
                        f"Added models: {', '.join(diff['added_models'][:5])}" if diff["added_models"] else "Updated model specifications",
                        f"Signature verified: {sig_res['signature_checked']}",
                    ]
                    diff_payload = diff

                upsert_finding(
                    novelty_db,
                    finding_id=f"signed-catalog:{cid}:{sig_res['sha256'][:12]}",
                    subject=f"{cid}: {', '.join(subject_ids[:3])}",
                    classification="NEW_IMPLEMENTATION" if diff["added_models"] else "FEATURE_PROGRESSION",
                    observed_at=probe.checked_at,
                    artifact=f"{cid}@{sig_res['sha256'][:12]}",
                    current_values={
                        "added_models": diff["added_models"],
                        "spec_changes": diff["spec_changes"],
                        "surface_diff": surfaces_diff if is_claude_cat else {},
                        "signature_checked": sig_res["signature_checked"],
                    },
                    provenance={"source": f"signed-catalog:{cid}", "url": url, "artifact_sha256": sig_res["sha256"]},
                    confidence="high",
                )
                self.last_alerts.append(
                    build_high_priority_alert(
                        category="model_catalog_change",
                        subject=f"{cid} catalog update",
                        provider_name=str(cfg.get("provider") or "Unknown"),
                        provider_slug=str(cfg.get("provider_slug") or "opensource"),
                        summary_headline=headline,
                        verified_facts=facts,
                        private_evidence={"url": url, "sha256": sig_res["sha256"], "diff": diff_payload},
                        confidence="high",
                        observed_at=probe.checked_at,
                    )
                )

        return [], changed

    def _fetch_mobile_with_retry(self, key: str, url: str, *, timeout: Optional[float] = None) -> Tuple[ProbeResult, int]:
        """Fetch a mobile storefront endpoint with bounded retries and exponential backoff.

        Returns ``(probe_result, fallback_retry_count)``. Counts at most 1 logical
        failure per scan cycle in ``http.state[key]``.
        """
        eff_timeout = self.mobile_timeout if timeout is None else float(timeout)
        prev_entry = self.http.state.get(key)
        prev_failures = int(prev_entry.get("consecutive_failures") or 0) if isinstance(prev_entry, dict) else 0
        last_probe: Optional[ProbeResult] = None
        retries_used = 0

        for attempt in range(self.mobile_max_retries):
            probe = self.http.fetch(key, url, timeout=eff_timeout)
            last_probe = probe
            if probe.is_healthy:
                return self._record_probe(probe), retries_used
            retryable = (
                probe.state == ProbeState.NETWORK_FAILURE
                or (probe.http_status is not None and (probe.http_status == 429 or probe.http_status >= 500))
            )
            if not retryable or attempt + 1 >= self.mobile_max_retries:
                break
            retries_used += 1
            delay = min(10.0, self.mobile_backoff_base * (2 ** attempt))
            if delay > 0:
                self._sleep_fn(delay)

        assert last_probe is not None
        if last_probe.state != ProbeState.ARTIFACT_NOT_FOUND and isinstance(self.http.state.get(key), dict):
            self.http.state[key]["consecutive_failures"] = prev_failures + 1
        return self._record_probe(last_probe), retries_used

    def scan_mobile_storefronts(
        self,
        state: Dict[str, Any],
        novelty_db: Dict[str, Any],
        *,
        ios_regions: Tuple[str, ...] = ANTIGRAVITY_IOS_REGIONS,
    ) -> Tuple[List[Dict[str, Any]], bool]:
        """Monitor multi-region iOS App Store and Android Google Play storefronts.

        Distinguishes ``updated`` vs ``unchanged`` vs ``unavailable`` metadata,
        preserves prior good state on failure, and emits standardized health records
        under ``state["mobile_storefronts_health"]`` and ``self.last_health_records``.
        """
        changed = False
        now_dt = self._now_fn()
        now_iso = now_dt.isoformat()
        mob_state = state.setdefault("mobile_storefronts", {})
        ios_state = mob_state.setdefault("antigravity_ios_regions", {})
        health_state = state.setdefault("mobile_storefronts_health", {})

        ios_tracked_fields = (
            "listed",
            "version",
            "release_notes",
            "release_date",
            "minimum_os_version",
            "file_size_bytes",
            "description",
        )
        ios_ok_count = 0
        ios_meta_ok_count = 0
        ios_fallback_total = 0
        ios_any_updated = False
        ios_max_failures = 0
        ios_last_error_cat = ""
        ios_observed_ver = ""
        ios_processed_ver = ""
        ios_last_success_all = ""
        ios_last_change_all = ""

        for region in ios_regions:
            key = f"antigravity_ios:{region}"
            prev_h = health_state.get(key) if isinstance(health_state.get(key), dict) else {}
            prev = ios_state.get(region) if isinstance(ios_state.get(region), dict) else {}
            prev_success = str(prev_h.get("last_successful_check") or "")
            prev_change = str(prev_h.get("last_meaningful_change") or "")
            prev_processed = str(prev_h.get("last_successfully_processed_version") or prev.get("version") or "")
            prev_observed = str(prev_h.get("current_observed_version") or prev.get("version") or "")
            prev_failures = int(prev_h.get("consecutive_failures") or 0)

            if self.http.in_backoff(key):
                rec = _build_mobile_health_record(
                    last_attempted_check=now_iso,
                    last_successful_check=prev_success,
                    last_meaningful_change=prev_change,
                    current_observed_version=prev_observed,
                    last_successfully_processed_version=prev_processed,
                    consecutive_failures=prev_failures,
                    error_category="backoff",
                    coverage_completeness=0.0,
                    now_dt=now_dt,
                    metadata_status="unavailable",
                    metadata_check_ok=False,
                    deep_inspection_ok=None,
                    deep_inspection_required=True,
                    fallback_events=0,
                )
                health_state[key] = rec
                self.last_health_records[key] = rec
                ios_max_failures = max(ios_max_failures, prev_failures)
                ios_last_error_cat = ios_last_error_cat or "backoff"
                continue

            url = f"https://itunes.apple.com/lookup?bundleId={ANTIGRAVITY_IOS_BUNDLE_ID}&country={region}"
            probe, retries_used = self._fetch_mobile_with_retry(key, url, timeout=self.mobile_timeout)
            ios_fallback_total += retries_used
            if not probe.is_healthy or not probe.payload:
                err_cat = _classify_mobile_error_category(probe)
                new_failures = prev_failures + 1
                rec = _build_mobile_health_record(
                    last_attempted_check=probe.checked_at or now_iso,
                    last_successful_check=prev_success,
                    last_meaningful_change=prev_change,
                    current_observed_version=prev_observed,
                    last_successfully_processed_version=prev_processed,
                    consecutive_failures=new_failures,
                    error_category=err_cat,
                    coverage_completeness=0.0,
                    now_dt=now_dt,
                    metadata_status="unavailable",
                    metadata_check_ok=False,
                    deep_inspection_ok=None,
                    deep_inspection_required=True,
                    fallback_events=retries_used,
                )
                health_state[key] = rec
                self.last_health_records[key] = rec
                ios_max_failures = max(ios_max_failures, new_failures)
                ios_last_error_cat = ios_last_error_cat or err_cat
                continue

            ios_meta_ok_count += 1
            try:
                parsed = parse_itunes_lookup(probe.payload)
            except Exception as exc:
                pf = self._record_probe(mark_parser_failure(probe, str(exc)))
                err_cat = _classify_mobile_error_category(pf)
                new_failures = prev_failures + 1
                rec = _build_mobile_health_record(
                    last_attempted_check=pf.checked_at or now_iso,
                    last_successful_check=prev_success,
                    last_meaningful_change=prev_change,
                    current_observed_version=prev_observed,
                    last_successfully_processed_version=prev_processed,
                    consecutive_failures=new_failures,
                    error_category=err_cat,
                    coverage_completeness=0.5,
                    now_dt=now_dt,
                    metadata_status="unavailable",
                    anomalies=[f"parse_error:{type(exc).__name__}"],
                    metadata_check_ok=True,
                    deep_inspection_ok=False,
                    deep_inspection_required=True,
                    fallback_events=retries_used,
                )
                health_state[key] = rec
                self.last_health_records[key] = rec
                ios_max_failures = max(ios_max_failures, new_failures)
                ios_last_error_cat = ios_last_error_cat or err_cat
                continue

            ios_ok_count += 1
            is_initial_seed = region not in ios_state
            was_listed = bool(prev.get("listed"))
            now_listed = bool(parsed.get("listed"))
            prev_ver = str(prev.get("version") or "")
            now_ver = str(parsed.get("version") or "")
            first_seen = prev.get("first_seen_at") or (probe.checked_at if now_listed else "")
            meta_changed = is_initial_seed or any(prev.get(f) != parsed.get(f) for f in ios_tracked_fields)
            meta_status = "updated" if meta_changed else "unchanged"
            last_change_ts = probe.checked_at if meta_changed else (prev_change or str(prev.get("checked_at") or ""))

            if meta_changed:
                ios_state[region] = {
                    **parsed,
                    "first_seen_at": first_seen,
                    "checked_at": probe.checked_at,
                    "metadata_status": meta_status,
                }
                changed = True
                ios_any_updated = True
                if now_listed and (is_initial_seed or not was_listed or now_ver != prev_ver):
                    classification = "NEWLY_DISCOVERED_HISTORICAL" if is_initial_seed else "NEW_IMPLEMENTATION"
                    upsert_finding(
                        novelty_db,
                        finding_id=f"mobile:antigravity_ios:{region}:{now_ver}",
                        subject=f"Antigravity iOS ({region.upper()}) {now_ver}",
                        classification=classification,
                        observed_at=probe.checked_at,
                        artifact=f"antigravity-ios-{region}@{now_ver}",
                        current_values=ios_state[region],
                        provenance={"source": key, "url": url, "artifact_sha256": probe.payload_sha256},
                        confidence="high",
                    )
                    if not is_initial_seed and not was_listed:
                        self.last_alerts.append(
                            build_high_priority_alert(
                                category="new_native_release",
                                subject=f"Antigravity iOS ({region.upper()}) {now_ver}",
                                provider_name="Google",
                                provider_slug="google",
                                summary_headline=f"Antigravity iOS {now_ver} launched in {region.upper()} App Store",
                                verified_facts=[
                                    f"Region: {region.upper()} (previously unlisted -> listed)",
                                    f"Version: {now_ver}",
                                ],
                                private_evidence={"url": url, "region": region, "parsed": parsed},
                                confidence="high",
                                observed_at=probe.checked_at,
                            )
                        )

            rec = _build_mobile_health_record(
                last_attempted_check=probe.checked_at or now_iso,
                last_successful_check=probe.checked_at or now_iso,
                last_meaningful_change=last_change_ts,
                current_observed_version=now_ver,
                last_successfully_processed_version=now_ver,
                consecutive_failures=0,
                error_category="",
                coverage_completeness=1.0,
                now_dt=now_dt,
                metadata_status=meta_status,
                metadata_check_ok=True,
                deep_inspection_ok=True,
                deep_inspection_required=True,
                fallback_events=retries_used,
            )
            health_state[key] = rec
            self.last_health_records[key] = rec
            if now_ver and not ios_observed_ver:
                ios_observed_ver = now_ver
            if now_ver and not ios_processed_ver:
                ios_processed_ver = now_ver
            if (probe.checked_at or now_iso) > ios_last_success_all:
                ios_last_success_all = probe.checked_at or now_iso
            if last_change_ts > ios_last_change_all:
                ios_last_change_all = last_change_ts

        # Aggregate iOS storefront health across all requested regions
        prev_ios_agg = health_state.get("antigravity_ios") if isinstance(health_state.get("antigravity_ios"), dict) else {}
        ios_coverage = (ios_ok_count / len(ios_regions)) if ios_regions else 1.0
        ios_agg_meta_status = (
            "unavailable" if ios_ok_count == 0
            else ("updated" if ios_any_updated else "unchanged")
        )
        ios_all_ok = ios_ok_count == len(ios_regions)
        ios_agg_rec = _build_mobile_health_record(
            last_attempted_check=now_iso,
            last_successful_check=ios_last_success_all or str(prev_ios_agg.get("last_successful_check") or ""),
            last_meaningful_change=ios_last_change_all or str(prev_ios_agg.get("last_meaningful_change") or ""),
            current_observed_version=ios_observed_ver or str(prev_ios_agg.get("current_observed_version") or ""),
            last_successfully_processed_version=(
                ios_processed_ver if ios_ok_count > 0 else str(prev_ios_agg.get("last_successfully_processed_version") or "")
            ),
            consecutive_failures=0 if ios_all_ok else ios_max_failures,
            error_category="" if ios_all_ok else ios_last_error_cat,
            coverage_completeness=ios_coverage,
            now_dt=now_dt,
            metadata_status=ios_agg_meta_status,
            metadata_check_ok=(ios_meta_ok_count > 0),
            deep_inspection_ok=ios_all_ok if ios_meta_ok_count > 0 else None,
            deep_inspection_required=True,
            fallback_events=ios_fallback_total,
        )
        health_state["antigravity_ios"] = ios_agg_rec
        self.last_health_records["antigravity_ios"] = ios_agg_rec

        # Android Google Play Storefront (public metadata HTML only — never downloads APKs/AABs)
        akey = "antigravity_android_play"
        prev_ah = health_state.get(akey) if isinstance(health_state.get(akey), dict) else {}
        prev_a = mob_state.get(akey) if isinstance(mob_state.get(akey), dict) else {}
        prev_a_success = str(prev_ah.get("last_successful_check") or "")
        prev_a_change = str(prev_ah.get("last_meaningful_change") or "")
        prev_a_ver = str(prev_a.get("version_hint") or prev_a.get("updated_on") or "")
        prev_a_processed = str(prev_ah.get("last_successfully_processed_version") or prev_a_ver)
        prev_a_observed = str(prev_ah.get("current_observed_version") or prev_a_ver)
        prev_a_failures = int(prev_ah.get("consecutive_failures") or 0)
        play_tracked_fields = ("listed", "title", "updated_on", "version_hint", "description", "whats_new")

        if self.http.in_backoff(akey):
            arec = _build_mobile_health_record(
                last_attempted_check=now_iso,
                last_successful_check=prev_a_success,
                last_meaningful_change=prev_a_change,
                current_observed_version=prev_a_observed,
                last_successfully_processed_version=prev_a_processed,
                consecutive_failures=prev_a_failures,
                error_category="backoff",
                coverage_completeness=0.0,
                now_dt=now_dt,
                metadata_status="unavailable",
                metadata_check_ok=False,
                deep_inspection_ok=None,
                deep_inspection_required=True,
                fallback_events=0,
            )
            health_state[akey] = arec
            self.last_health_records[akey] = arec
        else:
            aprobe, a_retries = self._fetch_mobile_with_retry(akey, ANTIGRAVITY_ANDROID_PLAY_URL, timeout=self.mobile_timeout)
            if not aprobe.is_healthy or not aprobe.payload:
                err_cat = _classify_mobile_error_category(aprobe)
                arec = _build_mobile_health_record(
                    last_attempted_check=aprobe.checked_at or now_iso,
                    last_successful_check=prev_a_success,
                    last_meaningful_change=prev_a_change,
                    current_observed_version=prev_a_observed,
                    last_successfully_processed_version=prev_a_processed,
                    consecutive_failures=prev_a_failures + 1,
                    error_category=err_cat,
                    coverage_completeness=0.0,
                    now_dt=now_dt,
                    metadata_status="unavailable",
                    metadata_check_ok=False,
                    deep_inspection_ok=None,
                    deep_inspection_required=True,
                    fallback_events=a_retries,
                )
                health_state[akey] = arec
                self.last_health_records[akey] = arec
            else:
                try:
                    aparsed = parse_google_play_listing(aprobe.payload)
                except Exception as exc:
                    apf = self._record_probe(mark_parser_failure(aprobe, str(exc)))
                    err_cat = _classify_mobile_error_category(apf)
                    arec = _build_mobile_health_record(
                        last_attempted_check=apf.checked_at or now_iso,
                        last_successful_check=prev_a_success,
                        last_meaningful_change=prev_a_change,
                        current_observed_version=prev_a_observed,
                        last_successfully_processed_version=prev_a_processed,
                        consecutive_failures=prev_a_failures + 1,
                        error_category=err_cat,
                        coverage_completeness=0.5,
                        now_dt=now_dt,
                        metadata_status="unavailable",
                        anomalies=[f"parse_error:{type(exc).__name__}"],
                        metadata_check_ok=True,
                        deep_inspection_ok=False,
                        deep_inspection_required=True,
                        fallback_events=a_retries,
                    )
                    health_state[akey] = arec
                    self.last_health_records[akey] = arec
                else:
                    is_seed_a = akey not in mob_state
                    meta_changed_a = is_seed_a or any(prev_a.get(f) != aparsed.get(f) for f in play_tracked_fields)
                    meta_status_a = "updated" if meta_changed_a else "unchanged"
                    now_a_ver = str(aparsed.get("version_hint") or aparsed.get("updated_on") or "")
                    last_change_a = aprobe.checked_at if meta_changed_a else (prev_a_change or str(prev_a.get("checked_at") or ""))
                    if meta_changed_a:
                        first_seen_a = prev_a.get("first_seen_at") or (aprobe.checked_at if aparsed.get("listed") else "")
                        mob_state[akey] = {
                            **aparsed,
                            "first_seen_at": first_seen_a,
                            "checked_at": aprobe.checked_at,
                            "metadata_status": meta_status_a,
                        }
                        changed = True
                    arec = _build_mobile_health_record(
                        last_attempted_check=aprobe.checked_at or now_iso,
                        last_successful_check=aprobe.checked_at or now_iso,
                        last_meaningful_change=last_change_a,
                        current_observed_version=now_a_ver,
                        last_successfully_processed_version=now_a_ver,
                        consecutive_failures=0,
                        error_category="",
                        coverage_completeness=1.0,
                        now_dt=now_dt,
                        metadata_status=meta_status_a,
                        metadata_check_ok=True,
                        deep_inspection_ok=True,
                        deep_inspection_required=True,
                        fallback_events=a_retries,
                    )
                    health_state[akey] = arec
                    self.last_health_records[akey] = arec

        return [], changed

    def scan(self) -> List[Dict[str, Any]]:
        """Run all native distribution checks and persist state + novelty DB updates."""
        self.last_probe_results = {}
        self.last_alerts = []
        self.last_health_records = {}
        state = self._baseline_store if self._baseline_store is not None else self._load_state()
        state["probe_state"] = self.http.state
        novelty_db = load_novelty_db(self.novelty_db_path)

        cards: List[Dict[str, Any]] = []
        c1, ch1 = self.scan_claude_code_native(state, novelty_db)
        c2, ch2 = self.scan_desktop_and_sdk_manifests(state, novelty_db)
        c3, ch3 = self.scan_mobile_storefronts(state, novelty_db)
        c4, ch4 = self.scan_signed_model_catalogs(state, novelty_db)
        cards.extend(c1)
        cards.extend(c2)
        cards.extend(c3)
        cards.extend(c4)

        if self.http.cache_dir is not None:
            prune_probe_cache(self.http.cache_dir)

        if self._baseline_store is None and (ch1 or ch2 or ch3 or ch4 or self.last_probe_results or self.last_health_records):
            self._save_state(state)
        if ch1 or ch2 or ch3 or ch4:
            save_novelty_db(novelty_db, self.novelty_db_path)
        return cards
