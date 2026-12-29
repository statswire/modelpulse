"""IMP-07 / IMP-10 / IMP-11 scanners for Antigravity IDE extensions.

Covers:
- IMP-07 (`AntigravityExtensionsScanner`): VS Code Marketplace
  (`Google.google-antigravity`), OpenVSX (`Google/google-antigravity`), and
  Visual Studio Marketplace (`Google.GoogleAntigravity`) with cross-marketplace
  SHA-256 deduplication and version-triggered VSIX inspection (package.json,
  changelogs, commands, settings, JS base64 `fileDesc("...")` protobuf
  descriptors, UTF-16LE DLL strings, model refs, feature flags, backend URLs).
- IMP-10 (`AntigravityJetBrainsScanner`): JetBrains Marketplace plugins `35302`
  and `35301` with version-triggered recursive ZIP/JAR/`frontend.zip`
  inspection and conditional low-frequency polling.
- IMP-11 (`AntigravityEclipseScanner`): Eclipse p2 update site
  (`compositeContent.xml` -> child `content.xml` / `content.jar` /
  `artifacts.xml` -> plugin JAR metadata) with default >= 86400s polling.

All scanners enforce:
- Verified HTTPS (`ssl.create_default_context()`); never bypass TLS or auth.
- Size-guarded in-memory archive inspection (zero disk extraction of untrusted
  entries, cumulative uncompressed-byte and nesting-depth limits).
- Silent historical baseline seeding (zero historical alerts on first run).
- Preservation of prior baselines and HTTP validators on any failure,
  truncation, or parse error.
- 10-field `SourceHealthRecord` reporting per source.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import io
import json
from pathlib import Path
import re
import ssl
import time
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Set, Tuple
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
import zlib

from tracker.artifact_extractor import (
    ArtifactCacheManager,
    ConditionalFetcher,
    MetricsRecorder,
    diff_artifact_snapshots,
    diff_proto_asts,
    extract_all_protos_from_bytes,
    extract_base64_js_protos,
    extract_structured_artifact_snapshot,
    inspect_zip_bytes,
    scan_overlap_lock,
)
from tracker.discovery_classifier import (
    DiscoveryCorrelator,
    classify_discovery,
    should_suppress_new_model_alert,
)
from tracker.source_health import (
    build_health_record,
    evaluate_scanner_anomalies,
    should_advance_baseline,
)
from tracker.state import replace_text

# ---------------------------------------------------------------------------
# Official Public Endpoints & Defaults
# ---------------------------------------------------------------------------

VS_MARKETPLACE_QUERY_URL = (
    "https://marketplace.visualstudio.com/_apis/public/gallery/extensionquery"
)
VS_MARKETPLACE_API_VERSION = "3.0-preview.1"
VSCODE_EXTENSION_ID = "Google.google-antigravity"
VISUAL_STUDIO_EXTENSION_ID = "Google.GoogleAntigravity"
OPENVSX_API_URL = "https://open-vsx.org/api/Google/google-antigravity"

VS_QUERY_FLAGS = 0x1 | 0x2 | 0x10 | 0x100 | 0x200  # versions+files+props+latest

JETBRAINS_PLUGIN_IDS: Dict[str, str] = {
    "35302": "fleet.ai.agent.antigravity",
    "35301": "fleet.ai.agent.antigravity.jcp.cloudSetup",
}
JETBRAINS_UPDATES_URL_TMPL = (
    "https://plugins.jetbrains.com/api/plugins/{pid}/updates?size=10"
)
JETBRAINS_FILES_BASE = "https://plugins.jetbrains.com/files/"

ECLIPSE_COMPOSITE_URL = (
    "https://dl.google.com/agy-extensions/eclipse/releases/stable/compositeContent.xml"
)

SOURCE_VSCODE = "antigravity_vscode_marketplace"
SOURCE_OPENVSX = "antigravity_openvsx"
SOURCE_VISUAL_STUDIO = "antigravity_visual_studio"
SOURCE_JETBRAINS_TMPL = "antigravity_jetbrains_{pid}"
SOURCE_ECLIPSE = "antigravity_eclipse_p2"

DEFAULT_EXTENSIONS_POLL_SECONDS = 21600  # 6h
DEFAULT_JETBRAINS_POLL_SECONDS = 21600   # 6h
DEFAULT_ECLIPSE_POLL_SECONDS = 86400     # 24h (>= 86400s required)

DEFAULT_MAX_METADATA_BYTES = 2 * 1024 * 1024
DEFAULT_MAX_VSIX_BYTES = 64 * 1024 * 1024
DEFAULT_MAX_JETBRAINS_ZIP_BYTES = 32 * 1024 * 1024
DEFAULT_MAX_ECLIPSE_JAR_BYTES = 32 * 1024 * 1024
DEFAULT_MAX_MEMBER_BYTES = 24 * 1024 * 1024
DEFAULT_MAX_UNCOMPRESSED_BYTES = 128 * 1024 * 1024
DEFAULT_MAX_MEMBERS = 5000
DEFAULT_MAX_NESTED_DEPTH = 3

ALLOWED_EXTENSION_HOSTS: Tuple[str, ...] = (
    "marketplace.visualstudio.com",
    "open-vsx.org",
    "vsassets.io",
    "plugins.jetbrains.com",
    "dl.google.com",
    "storage.googleapis.com",
)

# ---------------------------------------------------------------------------
# Extraction Regexes
# ---------------------------------------------------------------------------

_MODEL_ID_RE = re.compile(
    r"\b(?:gemini-[a-z0-9][a-z0-9.\-]{1,48}|claude-[a-z0-9][a-z0-9.\-]{1,48}"
    r"|gpt-[a-z0-9][a-z0-9.\-]{1,48}|o[1-9]-[a-z0-9.\-]{1,24})\b",
    re.IGNORECASE,
)
_MODEL_ENUM_RE = re.compile(r"\bMODEL_[A-Z0-9_]{3,64}\b")
_CONFIG_MSG_RE = re.compile(
    r"\b[A-Z][A-Za-z0-9]{1,48}(?:FallbackConfig|FallbackPolicy|ModelConfig|QuotaPolicy|UserConfig)\b"
)
_FEATURE_FLAG_RE = re.compile(
    r"\b(?:enable|disable|use|allow|force|experiment|feature|flag)[_\-][a-z0-9][a-z0-9_\-]{3,56}\b",
    re.IGNORECASE,
)
_BACKEND_URL_RE = re.compile(
    r"https://(?:antigravity[a-z0-9\-]*\.run\.app|dl\.google\.com/agy-extensions"
    r"|storage\.googleapis\.com/antigravity-[a-z0-9\-]+|www\.gstatic\.com/antigravity)"
    r"[^\s\"'<>\\\)]{0,160}",
    re.IGNORECASE,
)
_UTF16LE_RUN_RE = re.compile(rb"(?:[\x20-\x7e]\x00){6,240}")
_ASCII_RUN_RE = re.compile(rb"[\x20-\x7e]{6,240}")
_CHANGELOG_HEADING_RE = re.compile(r"^#{1,3}\s+(.{2,120})$", re.MULTILINE)
_XML_UNSAFE_DECL_RE = re.compile(rb"<!(?:DOCTYPE|ENTITY)\b", re.IGNORECASE)
_SHA256_HEX_RE = re.compile(r"\b([0-9a-fA-F]{64})\b")
_ECLIPSE_VERSION_FROM_DIR_RE = re.compile(r"(20\d{6}[_\-]\d+(?:[_\-][A-Za-z0-9]+)?)")

_JS_EXTENSIONS = (".js", ".mjs", ".cjs")
_TEXT_EXTENSIONS = (".json", ".xml", ".properties", ".mf", ".txt", ".md", ".yml", ".yaml")
_DLL_EXTENSIONS = (".dll", ".exe")
_NESTED_ARCHIVE_EXTENSIONS = (".jar", ".zip")

_USER_AGENT = "ModelPulse/1.0 (+https://github.com/statswire/modelpulse)"
_SCHEMA_CAVEAT = (
    "Extension/archive descriptor presence does not prove live server-side "
    "routing or general availability (A5)."
)


# ---------------------------------------------------------------------------
# Internal Utilities
# ---------------------------------------------------------------------------


@dataclass
class _NormalizedResponse:
    status: int
    body: bytes
    headers: Dict[str, str]
    etag: str
    last_modified: str
    not_modified: bool
    truncated: bool
    error: str
    error_category: str
    final_url: str


def _utc_now(now_fn: Optional[Callable[[], datetime]] = None) -> datetime:
    dt = now_fn() if now_fn is not None else datetime.now(timezone.utc)
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def _iso_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _parse_iso_utc(raw: Any) -> Optional[datetime]:
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        dt = datetime.fromisoformat(raw.strip().replace("Z", "+00:00"))
        return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except (ValueError, OverflowError):
        return None


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _header_get(headers: Dict[str, str], key: str) -> str:
    target = key.lower()
    for k, v in headers.items():
        if str(k).lower() == target:
            return str(v or "").strip()
    return ""


def _normalize_headers(raw_headers: Any) -> Dict[str, str]:
    if raw_headers is None:
        return {}
    if isinstance(raw_headers, dict):
        return {str(k): str(v) for k, v in raw_headers.items()}
    if hasattr(raw_headers, "items"):
        return {str(k): str(v) for k, v in raw_headers.items()}
    return {}


def _is_body_truncated(
    body: bytes,
    headers: Dict[str, str],
    flagged: bool = False,
    *,
    status: int = 200,
    error_category: str = "",
) -> bool:
    if flagged:
        return True
    # Non-200 responses (e.g., 304, 404 expected fallback whose body is discarded)
    # often carry the origin's Content-Length header while returning empty body.
    if status != 200 or error_category == "expected_fallback":
        return False
    cl_raw = _header_get(headers, "Content-Length")
    enc = _header_get(headers, "Content-Encoding").lower()
    if cl_raw and not enc:
        try:
            expected = int(cl_raw)
        except ValueError:
            return False
        if expected > 0 and len(body) < expected:
            return True
    return False


def _normalize_fetch_response(resp: Any, requested_url: str) -> _NormalizedResponse:
    status = int(getattr(resp, "status", getattr(resp, "status_code", 0)) or 0)
    body_raw = getattr(resp, "body", getattr(resp, "content", b""))
    if isinstance(body_raw, str):
        body = body_raw.encode("utf-8", errors="replace")
    elif isinstance(body_raw, (bytes, bytearray)):
        body = bytes(body_raw)
    else:
        body = b""
    headers = _normalize_headers(getattr(resp, "headers", None))
    etag = str(getattr(resp, "etag", "") or _header_get(headers, "ETag")).strip()
    last_mod = str(
        getattr(resp, "last_modified", "") or _header_get(headers, "Last-Modified")
    ).strip()
    not_mod = bool(getattr(resp, "not_modified", status == 304))
    error = str(getattr(resp, "error", "") or "").strip()
    error_category = str(getattr(resp, "error_category", "") or "").strip()
    truncated = _is_body_truncated(
        body,
        headers,
        bool(getattr(resp, "truncated", False)),
        status=status,
        error_category=error_category,
    )
    final_url = str(getattr(resp, "final_url", getattr(resp, "url", requested_url)) or requested_url)
    if not error_category and not not_mod:
        if truncated:
            error_category = "truncated_download"
        elif status in (401, 403):
            error_category = "auth_error"
        elif status >= 400:
            error_category = f"http_{status}"
        elif error:
            error_category = "network_error"
    return _NormalizedResponse(
        status=status,
        body=body,
        headers=headers,
        etag=etag,
        last_modified=last_mod,
        not_modified=not_mod,
        truncated=truncated,
        error=error,
        error_category=error_category,
        final_url=final_url,
    )


def _validate_https_host(url: str, allowed_hosts: Sequence[str] = ALLOWED_EXTENSION_HOSTS) -> None:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() != "https":
        raise ValueError(f"Non-HTTPS URL rejected: {url}")
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError(f"Missing hostname in URL: {url}")
    if not any(host == h or host.endswith(f".{h}") for h in allowed_hosts):
        raise ValueError(f"Disallowed host rejected: {host}")


def _default_https_post_json(
    url: str,
    payload: Dict[str, Any],
    *,
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 20.0,
    max_retries: int = 3,
    max_bytes: int = DEFAULT_MAX_METADATA_BYTES,
    metrics: Optional[MetricsRecorder] = None,
) -> _NormalizedResponse:
    """Verified-TLS HTTPS POST JSON helper with bounded retries and size cap."""
    _validate_https_host(url)
    body_bytes = json.dumps(payload).encode("utf-8")
    req_headers = {
        "Content-Type": "application/json",
        "Accept": f"application/json;api-version={VS_MARKETPLACE_API_VERSION}",
        "User-Agent": _USER_AGENT,
    }
    if headers:
        req_headers.update(headers)
    ctx = ssl.create_default_context()
    last_err = ""
    last_cat = "network_error"
    for attempt in range(max(1, max_retries)):
        if metrics is not None:
            metrics.requests = getattr(metrics, "requests", 0) + 1
        req = urllib.request.Request(url, data=body_bytes, headers=req_headers, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                resp_headers = _normalize_headers(getattr(resp, "headers", None))
                data = resp.read(max_bytes + 1)
                if len(data) > max_bytes:
                    if metrics is not None:
                        metrics.errors = getattr(metrics, "errors", 0) + 1
                    return _NormalizedResponse(
                        status=int(getattr(resp, "status", 200)),
                        body=b"",
                        headers=resp_headers,
                        etag=_header_get(resp_headers, "ETag"),
                        last_modified=_header_get(resp_headers, "Last-Modified"),
                        not_modified=False,
                        truncated=True,
                        error=f"Response exceeded max_bytes={max_bytes}",
                        error_category="size_limit_exceeded",
                        final_url=str(getattr(resp, "url", url)),
                    )
                if metrics is not None:
                    metrics.bytes_downloaded = getattr(metrics, "bytes_downloaded", 0) + len(data)
                return _normalize_fetch_response(
                    type(
                        "_Resp",
                        (),
                        {
                            "status": int(getattr(resp, "status", 200)),
                            "body": data,
                            "headers": resp_headers,
                            "final_url": str(getattr(resp, "url", url)),
                        },
                    )(),
                    url,
                )
        except urllib.error.HTTPError as exc:
            err_headers = _normalize_headers(getattr(exc, "headers", None))
            cat = "auth_error" if exc.code in (401, 403) else f"http_{exc.code}"
            last_err = f"HTTP {exc.code}: {exc.reason}"
            last_cat = cat
            if metrics is not None:
                metrics.errors = getattr(metrics, "errors", 0) + 1
            if exc.code in (429, 500, 502, 503, 504) and attempt + 1 < max_retries:
                time.sleep(min(2.0 ** attempt, 4.0))
                continue
            return _NormalizedResponse(
                status=int(exc.code),
                body=b"",
                headers=err_headers,
                etag="",
                last_modified="",
                not_modified=False,
                truncated=False,
                error=last_err,
                error_category=cat,
                final_url=url,
            )
        except Exception as exc:
            last_err = f"{type(exc).__name__}: {exc}"
            last_cat = "network_error"
            if metrics is not None:
                metrics.errors = getattr(metrics, "errors", 0) + 1
            if attempt + 1 < max_retries:
                time.sleep(min(2.0 ** attempt, 4.0))
                continue
    return _NormalizedResponse(
        status=0,
        body=b"",
        headers={},
        etag="",
        last_modified="",
        not_modified=False,
        truncated=False,
        error=last_err or "request_failed",
        error_category=last_cat,
        final_url=url,
    )


def _safe_xml_fromstring(raw: bytes) -> ET.Element:
    if not raw or not raw.strip():
        raise ValueError("Empty XML payload")
    if _XML_UNSAFE_DECL_RE.search(raw):
        raise ValueError("Unsafe XML DOCTYPE/ENTITY declaration rejected")
    return ET.fromstring(raw)


def _xml_local_tag(tag: str) -> str:
    if "}" in tag:
        return tag.split("}", 1)[1]
    return tag


_HEAVY_EXT_KEYS = frozenset({
    "protos",
    "commands",
    "settings",
    "models",
    "model_enums",
    "config_messages",
    "feature_flags",
    "changelog_headings",
    "utf16_highlights",
    "files_sample",
    "xml_descriptors",
    "units",
    "artifacts",
})


def _compact_extension_snapshot(
    snapshot: Dict[str, Any],
    *,
    ast_cache_sha256: str = "",
    raw_bytes: int = 0,
    gz_bytes: int = 0,
) -> Dict[str, Any]:
    """Build a compact (<1 KB) JSON-serializable snapshot summary with cache pointer."""
    compact: Dict[str, Any] = {
        "sha256": str(snapshot.get("sha256") or ""),
        "byte_size": int(snapshot.get("byte_size") or 0),
        "member_count": int(snapshot.get("member_count") or 0),
        "archive_format": str(snapshot.get("archive_format") or ""),
        "package_meta": dict(snapshot.get("package_meta") or {})
        if isinstance(snapshot.get("package_meta"), dict)
        else {},
        "nested_archives": list(snapshot.get("nested_archives") or ())[:20],
        "proto_count": int(snapshot.get("proto_count") or 0),
        "commands_count": int(
            snapshot.get("commands_count")
            if "commands_count" in snapshot
            else len(snapshot.get("commands") or ())
        ),
        "settings_count": int(
            snapshot.get("settings_count")
            if "settings_count" in snapshot
            else len(snapshot.get("settings") or ())
        ),
        "models_count": int(
            snapshot.get("models_count")
            if "models_count" in snapshot
            else len(snapshot.get("models") or ())
        ),
        "model_enums_count": int(
            snapshot.get("model_enums_count")
            if "model_enums_count" in snapshot
            else len(snapshot.get("model_enums") or ())
        ),
        "config_messages_count": int(
            snapshot.get("config_messages_count")
            if "config_messages_count" in snapshot
            else len(snapshot.get("config_messages") or ())
        ),
        "feature_flags_count": int(
            snapshot.get("feature_flags_count")
            if "feature_flags_count" in snapshot
            else len(snapshot.get("feature_flags") or ())
        ),
        "backend_urls": list(snapshot.get("backend_urls") or ())[:20],
        "ast_cache_sha256": ast_cache_sha256 or str(snapshot.get("ast_cache_sha256") or ""),
        "ast_cache_raw_bytes": int(raw_bytes or snapshot.get("ast_cache_raw_bytes") or 0),
        "ast_cache_gz_bytes": int(gz_bytes or snapshot.get("ast_cache_gz_bytes") or 0),
    }
    for ekey in ("rc_dir", "child_url", "p2_timestamp", "child_p2_timestamp", "plugin_version"):
        if ekey in snapshot:
            compact[ekey] = str(snapshot.get(ekey) or "")
    if "units" in snapshot or "units_count" in snapshot:
        compact["units_count"] = int(
            snapshot.get("units_count")
            if "units_count" in snapshot
            else len(snapshot.get("units") or ())
        )
    if "artifacts" in snapshot or "artifacts_count" in snapshot:
        compact["artifacts_count"] = int(
            snapshot.get("artifacts_count")
            if "artifacts_count" in snapshot
            else len(snapshot.get("artifacts") or ())
        )
    return compact


def _store_ext_snapshot(
    cache: Optional[ArtifactCacheManager],
    mem_cache: Dict[str, Dict[str, Any]],
    snapshot: Dict[str, Any],
    *,
    meta: Optional[Dict[str, Any]] = None,
) -> Tuple[Dict[str, Any], str]:
    """Persist full AST snapshot in compressed `.cache/` JSON.gz and return compact summary."""
    if cache is not None:
        info = cache.put_json_gz(snapshot, meta=meta)
        ptr = str(info["sha256"])
        compact = _compact_extension_snapshot(
            snapshot,
            ast_cache_sha256=ptr,
            raw_bytes=int(info.get("raw_bytes") or 0),
            gz_bytes=int(info.get("gz_bytes") or 0),
        )
        return compact, ptr
    canonical = json.dumps(snapshot, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ptr = _sha256_hex(canonical)
    mem_cache[ptr] = json.loads(canonical.decode("utf-8"))
    compact = _compact_extension_snapshot(
        snapshot, ast_cache_sha256=ptr, raw_bytes=len(canonical), gz_bytes=len(canonical)
    )
    return compact, ptr


def _check_ext_cache_status(
    cache: Optional[ArtifactCacheManager],
    mem_cache: Dict[str, Dict[str, Any]],
    ptr: str,
) -> str:
    if not ptr:
        return "empty"
    if cache is not None:
        st = cache.inspect_json_gz_status(ptr)
        raw_st = str(st.get("status") or "")
        if raw_st in ("ok", "hit"):
            return "ok"
        if raw_st in ("missing", "evicted"):
            return "missing"
        if raw_st in ("corrupt", "corrupted", "invalid", "sha256_mismatch", "error"):
            return "corrupted"
        return raw_st or "missing"
    return "ok" if ptr in mem_cache else "missing"


def _load_ext_snapshot(
    cache: Optional[ArtifactCacheManager],
    mem_cache: Dict[str, Dict[str, Any]],
    src_state: Dict[str, Any],
) -> Tuple[Optional[Dict[str, Any]], str]:
    snap = src_state.get("snapshot") if isinstance(src_state.get("snapshot"), dict) else {}
    if snap and any(k in snap for k in _HEAVY_EXT_KEYS):
        return snap, "ok"
    ptr = str(src_state.get("ast_cache_sha256") or snap.get("ast_cache_sha256") or "")
    if not ptr:
        return None, "empty"
    if cache is not None:
        st = _check_ext_cache_status(cache, mem_cache, ptr)
        if st != "ok":
            return None, st
        loaded = cache.get_json_gz(ptr)
        if not isinstance(loaded, dict):
            post_st = _check_ext_cache_status(cache, mem_cache, ptr)
            return None, post_st if post_st != "ok" else "corrupted"
        return loaded, "ok"
    loaded = mem_cache.get(ptr)
    if isinstance(loaded, dict):
        return loaded, "ok"
    return None, "missing"


def _migrate_ext_state(
    state: Dict[str, Any],
    cache: Optional[ArtifactCacheManager],
    mem_cache: Dict[str, Dict[str, Any]],
) -> bool:
    """Migrate any legacy inline-AST state JSON into compressed `.cache/` pointers."""
    migrated = False
    for source_key, src_state in (state.get("sources") or {}).items():
        if not isinstance(src_state, dict):
            continue
        snap = src_state.get("snapshot")
        if isinstance(snap, dict) and any(k in snap for k in _HEAVY_EXT_KEYS):
            compact, ptr = _store_ext_snapshot(
                cache,
                mem_cache,
                snap,
                meta={"source": source_key, "migrated_from_inline": True},
            )
            src_state["snapshot"] = compact
            src_state["ast_cache_sha256"] = ptr
            migrated = True
    for vsix_sha, prov in (state.get("sha256_provenance") or {}).items():
        if not isinstance(prov, dict):
            continue
        snap = prov.get("snapshot")
        if isinstance(snap, dict) and snap:
            if any(k in snap for k in _HEAVY_EXT_KEYS):
                compact, ptr = _store_ext_snapshot(
                    cache,
                    mem_cache,
                    snap,
                    meta={"vsix_sha256": vsix_sha, "migrated_from_inline": True},
                )
                prov["ast_cache_sha256"] = ptr
                prov["snapshot_summary"] = compact
            else:
                prov.setdefault("snapshot_summary", snap)
                if snap.get("ast_cache_sha256"):
                    prov.setdefault("ast_cache_sha256", snap["ast_cache_sha256"])
            prov.pop("snapshot", None)
            migrated = True
    return migrated


def _load_state(state_path: Optional[Path]) -> Dict[str, Any]:
    if state_path is None or not state_path.is_file():
        return {"sources": {}, "sha256_provenance": {}, "correlator": {}}
    try:
        parsed = json.loads(state_path.read_text(encoding="utf-8"))
        if not isinstance(parsed, dict):
            raise ValueError("state root must be a dict")
        parsed.setdefault("sources", {})
        parsed.setdefault("sha256_provenance", {})
        parsed.setdefault("correlator", {})
        return parsed
    except Exception:
        # Preserve corrupt file on disk by raising so caller fails safely instead of wiping baselines
        raise


def _save_state(state_path: Optional[Path], state: Dict[str, Any]) -> None:
    if state_path is None:
        return
    replace_text(state_path, json.dumps(state, indent=2, sort_keys=True))


def _default_source_state() -> Dict[str, Any]:
    return {
        "last_attempted_check": "",
        "last_successful_check": "",
        "last_meaningful_change": "",
        "current_observed_version": "",
        "last_successfully_processed_version": "",
        "consecutive_failures": 0,
        "error_category": "",
        "coverage_completeness": 0.0,
        "etag": "",
        "last_modified": "",
        "last_sha256": "",
        "last_timestamp": "",
        "ast_cache_sha256": "",
        "snapshot": {},
        "health": {},
        "baseline_seeded": False,
    }


def _should_skip_by_interval(
    src_state: Dict[str, Any],
    now: datetime,
    poll_interval_seconds: int,
    respect_interval: bool,
) -> bool:
    if not respect_interval or not src_state.get("baseline_seeded"):
        return False
    last_ok = _parse_iso_utc(src_state.get("last_successful_check"))
    if last_ok is None:
        return False
    elapsed = (now - last_ok).total_seconds()
    return 0 <= elapsed < poll_interval_seconds


def _make_health_record(
    src_state: Dict[str, Any],
    *,
    now: datetime,
    ok: bool,
    observed_version: str = "",
    error_category: str = "",
    coverage_completeness: float = 1.0,
    meaningful_change: bool = False,
    poll_interval_seconds: int = DEFAULT_EXTENSIONS_POLL_SECONDS,
    truncated: bool = False,
    parse_error: str = "",
    auth_error: bool = False,
    expected_format: str = "",
    observed_format: str = "",
    result_count: Optional[int] = None,
    metadata_check_ok: Optional[bool] = None,
    deep_inspection_ok: Optional[bool] = None,
    deep_inspection_required: bool = False,
    fallback_events: int = 0,
    extra_anomalies: Optional[Sequence[str]] = None,
) -> Dict[str, Any]:
    attempted_iso = _iso_utc(now)
    last_ok_iso = attempted_iso if ok else str(src_state.get("last_successful_check") or "")
    last_chg_iso = (
        attempted_iso if meaningful_change else str(src_state.get("last_meaningful_change") or "")
    )
    prev_processed = str(src_state.get("last_successfully_processed_version") or "")
    baseline_dt = _parse_iso_utc(last_ok_iso) or _parse_iso_utc(
        src_state.get("last_meaningful_change")
    )
    baseline_age = max(0.0, (now - baseline_dt).total_seconds()) if baseline_dt else None
    consecutive_failures = 0 if ok else int(src_state.get("consecutive_failures") or 0)
    current_ver = observed_version or str(src_state.get("current_observed_version") or "")
    temp_rec = {
        "last_attempted_check": attempted_iso,
        "last_successful_check": last_ok_iso,
        "last_meaningful_change": last_chg_iso,
        "current_observed_version": current_ver,
        "last_successfully_processed_version": prev_processed,
        "consecutive_failures": consecutive_failures,
        "error_category": "" if ok else (error_category or "unknown_error"),
        "coverage_completeness": float(coverage_completeness if ok else 0.0),
        "baseline_age_seconds": baseline_age,
    }
    anomalies = evaluate_scanner_anomalies(
        temp_rec,
        upstream_version=current_ver,
        expected_format=expected_format,
        observed_format=observed_format,
        result_count=result_count,
        baseline_exists=bool(src_state.get("baseline_seeded") or prev_processed),
        truncated=truncated,
        parse_error=parse_error,
        auth_error=auth_error,
    )
    if extra_anomalies:
        for code in extra_anomalies:
            if code and code not in anomalies:
                anomalies.append(code)
    if not ok:
        if consecutive_failures >= 3 or auth_error:
            health_status = "unavailable"
        else:
            health_status = "degraded"
    elif anomalies:
        health_status = "degraded"
    elif baseline_age is not None and baseline_age > max(3600, 3 * poll_interval_seconds):
        health_status = "stale"
    else:
        health_status = "healthy"
    rec = build_health_record(
        last_attempted_check=attempted_iso,
        last_successful_check=last_ok_iso,
        last_meaningful_change=last_chg_iso,
        current_observed_version=current_ver,
        last_successfully_processed_version=prev_processed,
        consecutive_failures=consecutive_failures,
        error_category=error_category if (not ok or error_category) else "",
        coverage_completeness=float(coverage_completeness if ok else 0.0),
        baseline_age_seconds=baseline_age,
        health_status=health_status,
        anomalies=list(anomalies),
        metadata_check_ok=metadata_check_ok,
        deep_inspection_ok=deep_inspection_ok,
        deep_inspection_required=deep_inspection_required,
        fallback_events=int(fallback_events or 0),
    )
    return rec.to_dict() if hasattr(rec, "to_dict") else dict(rec)


def _canonical_proto_ast(protos: Dict[str, Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    """Keep canonical JSON-native FileDescriptorProto AST shape for `diff_proto_asts`."""
    cleaned: Dict[str, Dict[str, Any]] = {}
    for fname, p in sorted((protos or {}).items()):
        if not isinstance(p, dict):
            continue
        cleaned[str(fname)] = json.loads(
            json.dumps({k: v for k, v in p.items() if k not in ("_offset",)})
        )
    return cleaned


def _walk_proto_symbols(
    proto_def: Dict[str, Any],
    *,
    config_messages: Set[str],
    model_enums: Set[str],
) -> None:
    def _visit_enum(enum_def: Dict[str, Any]) -> None:
        for item in enum_def.get("values") or []:
            if isinstance(item, (list, tuple)) and len(item) == 2:
                ev = str(item[1])
                if ev.startswith("MODEL_"):
                    model_enums.add(ev)

    def _visit_msg(msg_def: Dict[str, Any]) -> None:
        mname = str(msg_def.get("name") or "")
        if mname and any(tok in mname for tok in ("Config", "Policy", "Fallback")):
            config_messages.add(mname)
        for ne in msg_def.get("enums") or []:
            if isinstance(ne, dict):
                _visit_enum(ne)
        for nm in msg_def.get("nested") or []:
            if isinstance(nm, dict):
                _visit_msg(nm)

    for e in proto_def.get("enums") or []:
        if isinstance(e, dict):
            _visit_enum(e)
    for m in proto_def.get("messages") or []:
        if isinstance(m, dict):
            _visit_msg(m)


def _extract_tokens_from_text(
    text: str,
    models: Set[str],
    model_enums: Set[str],
    config_messages: Set[str],
    feature_flags: Set[str],
    backend_urls: Set[str],
) -> None:
    if not text:
        return
    for m in _MODEL_ID_RE.findall(text):
        models.add(m.lower())
    for e in _MODEL_ENUM_RE.findall(text):
        model_enums.add(e)
    for c in _CONFIG_MSG_RE.findall(text):
        config_messages.add(c)
    for f in _FEATURE_FLAG_RE.findall(text):
        fl = f.lower()
        # Filter noisy CSS/JS words
        if not fl.endswith(("_color", "_style", "_class", "_icon", "_size")):
            feature_flags.add(fl)
    for u in _BACKEND_URL_RE.findall(text):
        backend_urls.add(u.rstrip(".,;:)'\""))


def _extract_configuration_keys(config_obj: Any, out: Set[str]) -> None:
    if isinstance(config_obj, list):
        for item in config_obj:
            _extract_configuration_keys(item, out)
    elif isinstance(config_obj, dict):
        props = config_obj.get("properties")
        if isinstance(props, dict):
            for key in props.keys():
                if isinstance(key, str) and key.strip():
                    out.add(key.strip())


def _is_safe_archive_member(name: str) -> bool:
    norm = name.replace("\\", "/")
    if norm.startswith("/") or ".." in norm.split("/"):
        return False
    return True


def _extract_utf16le_strings(raw: bytes, max_matches: int = 4000) -> List[str]:
    hits: List[str] = []
    for i, m in enumerate(_UTF16LE_RUN_RE.finditer(raw)):
        if i >= max_matches:
            break
        try:
            s = m.group(0).decode("utf-16-le", errors="ignore").strip()
            if len(s) >= 6:
                hits.append(s)
        except Exception:
            continue
    return hits


def _extract_ascii_strings(raw: bytes, max_matches: int = 4000) -> List[str]:
    hits: List[str] = []
    for i, m in enumerate(_ASCII_RUN_RE.finditer(raw)):
        if i >= max_matches:
            break
        hits.append(m.group(0).decode("ascii", errors="ignore").strip())
    return hits


def _inspect_zip_recursive(
    data: bytes,
    *,
    archive_name: str,
    version: str = "",
    max_uncompressed_bytes: int = DEFAULT_MAX_UNCOMPRESSED_BYTES,
    max_member_bytes: int = DEFAULT_MAX_MEMBER_BYTES,
    max_members: int = DEFAULT_MAX_MEMBERS,
    max_depth: int = DEFAULT_MAX_NESTED_DEPTH,
    inspect_nested: bool = True,
) -> Dict[str, Any]:
    """Safely inspect a VSIX/ZIP/JAR archive in memory with nested archive support."""
    if not data:
        raise ValueError("Empty archive payload")
    sha256 = _sha256_hex(data)
    models: Set[str] = set()
    model_enums: Set[str] = set()
    config_messages: Set[str] = set()
    feature_flags: Set[str] = set()
    backend_urls: Set[str] = set()
    commands: Set[str] = set()
    settings: Set[str] = set()
    changelog_headings: Set[str] = set()
    xml_descriptors: Set[str] = set()
    utf16_highlights: Set[str] = set()
    nested_archives: List[str] = []
    package_meta: Dict[str, Any] = {}
    all_protos: Dict[str, Dict[str, Any]] = {}
    totals = {"bytes": 0, "members": 0}
    archive_manifest_list: List[str] = []

    def _walk(blob: bytes, prefix: str, depth: int) -> None:
        if depth > max_depth:
            return
        try:
            # Verify via shared helper on root archive for contract parity
            if depth == 0:
                inspect_zip_bytes(blob)
            zf = zipfile.ZipFile(io.BytesIO(blob))
        except (zipfile.BadZipFile, zlib.error, ValueError, RuntimeError) as exc:
            if depth == 0:
                raise ValueError(f"Malformed archive {archive_name}: {exc}") from exc
            return
        with zf:
            infos = zf.infolist()
            if len(infos) + totals["members"] > max_members:
                raise ValueError(f"Archive member limit exceeded ({max_members})")
            for info in infos:
                if info.is_dir():
                    continue
                if not _is_safe_archive_member(info.filename):
                    raise ValueError(f"Unsafe archive member path: {info.filename}")
                if info.file_size > max_member_bytes:
                    continue
                totals["members"] += 1
                totals["bytes"] += int(info.file_size)
                if totals["bytes"] > max_uncompressed_bytes:
                    raise ValueError(
                        f"Archive uncompressed size limit exceeded ({max_uncompressed_bytes} B)"
                    )
                full_name = f"{prefix}{info.filename}" if prefix else info.filename
                low = info.filename.lower()
                archive_manifest_list.append(full_name)
                try:
                    raw = zf.read(info.filename)
                except (zipfile.BadZipFile, zlib.error, RuntimeError) as exc:
                    raise ValueError(
                        f"Corrupted/truncated archive entry {full_name}: {exc}"
                    ) from exc

                if len(raw) != info.file_size and info.file_size > 0:
                    raise ValueError(f"Truncated archive entry {full_name}")

                if inspect_nested and depth < max_depth and low.endswith(_NESTED_ARCHIVE_EXTENSIONS):
                    nested_archives.append(full_name)
                    _walk(raw, f"{full_name}!/", depth + 1)
                    continue

                if low.endswith("package.json") and ("extension/" in low or low == "package.json" or depth == 0):
                    try:
                        pkg = json.loads(raw.decode("utf-8", errors="replace"))
                        if isinstance(pkg, dict):
                            if not package_meta or low.endswith("extension/package.json"):
                                package_meta.clear()
                                package_meta.update(
                                    {
                                        "name": str(pkg.get("name") or ""),
                                        "display_name": str(pkg.get("displayName") or ""),
                                        "publisher": str(pkg.get("publisher") or ""),
                                        "version": str(pkg.get("version") or ""),
                                        "engines": dict(pkg.get("engines") or {})
                                        if isinstance(pkg.get("engines"), dict)
                                        else {},
                                    }
                                )
                            contributes = pkg.get("contributes")
                            if isinstance(contributes, dict):
                                for cmd in contributes.get("commands") or []:
                                    if isinstance(cmd, dict) and cmd.get("command"):
                                        commands.add(str(cmd["command"]))
                                _extract_configuration_keys(
                                    contributes.get("configuration"), settings
                                )
                    except Exception:
                        pass

                if low.endswith(("changelog.md", "release_notes.md", "releasenotes.md")):
                    txt = raw.decode("utf-8", errors="replace")
                    for h in _CHANGELOG_HEADING_RE.findall(txt):
                        changelog_headings.add(h.strip())
                    _extract_tokens_from_text(
                        txt, models, model_enums, config_messages, feature_flags, backend_urls
                    )
                elif low.endswith("plugin.xml") or low.endswith("extension.vsixmanifest"):
                    txt = raw.decode("utf-8", errors="replace")
                    xml_descriptors.add(full_name)
                    _extract_tokens_from_text(
                        txt, models, model_enums, config_messages, feature_flags, backend_urls
                    )
                    try:
                        root = _safe_xml_fromstring(raw)
                        for elem in root.iter():
                            ename = _xml_local_tag(elem.tag)
                            if ename in ("action", "extension", "id", "DisplayName"):
                                val = elem.attrib.get("id") or (elem.text or "").strip()
                                if val and ename == "action":
                                    commands.add(val[:120])
                    except Exception:
                        pass
                elif low.endswith("manifest.mf"):
                    txt = raw.decode("utf-8", errors="replace")
                    for line in txt.splitlines():
                        if ":" in line:
                            k, v = line.split(":", 1)
                            if k.strip() in (
                                "Bundle-SymbolicName",
                                "Bundle-Version",
                                "Bundle-Name",
                            ):
                                package_meta[k.strip()] = v.strip()
                    _extract_tokens_from_text(
                        txt, models, model_enums, config_messages, feature_flags, backend_urls
                    )
                elif low.endswith(_JS_EXTENSIONS):
                    txt = raw.decode("utf-8", errors="replace")
                    _extract_tokens_from_text(
                        txt, models, model_enums, config_messages, feature_flags, backend_urls
                    )
                    try:
                        b64_protos = extract_base64_js_protos(txt)
                        if isinstance(b64_protos, dict):
                            all_protos.update(b64_protos)
                    except Exception:
                        pass
                    try:
                        snap = extract_structured_artifact_snapshot(
                            raw, name=full_name, version=version, is_js=True
                        )
                        if isinstance(snap, dict):
                            models.update(str(x) for x in snap.get("models") or ())
                            model_enums.update(str(x) for x in snap.get("model_enums") or ())
                            config_messages.update(
                                str(x) for x in snap.get("config_messages") or ()
                            )
                            commands.update(str(x) for x in snap.get("commands") or ())
                            settings.update(str(x) for x in snap.get("settings") or ())
                    except Exception:
                        pass
                elif low.endswith(_DLL_EXTENSIONS):
                    u16_strings = _extract_utf16le_strings(raw)
                    ascii_strings = _extract_ascii_strings(raw)
                    for s in u16_strings:
                        before = (
                            len(models)
                            + len(model_enums)
                            + len(config_messages)
                            + len(feature_flags)
                            + len(backend_urls)
                        )
                        _extract_tokens_from_text(
                            s, models, model_enums, config_messages, feature_flags, backend_urls
                        )
                        after = (
                            len(models)
                            + len(model_enums)
                            + len(config_messages)
                            + len(feature_flags)
                            + len(backend_urls)
                        )
                        if after > before and len(utf16_highlights) < 200:
                            utf16_highlights.add(s[:160])
                    for s in ascii_strings:
                        _extract_tokens_from_text(
                            s, models, model_enums, config_messages, feature_flags, backend_urls
                        )
                    try:
                        bin_protos = extract_all_protos_from_bytes(raw, include_b64_js=False)
                        if isinstance(bin_protos, dict):
                            all_protos.update(bin_protos)
                    except Exception:
                        pass
                elif low.endswith(".class"):
                    for s in _extract_ascii_strings(raw):
                        _extract_tokens_from_text(
                            s, models, model_enums, config_messages, feature_flags, backend_urls
                        )
                elif low.endswith(_TEXT_EXTENSIONS):
                    txt = raw.decode("utf-8", errors="replace")
                    _extract_tokens_from_text(
                        txt, models, model_enums, config_messages, feature_flags, backend_urls
                    )
                    if low.endswith(".json"):
                        try:
                            jobj = json.loads(txt)
                            if isinstance(jobj, dict) and "properties" in jobj:
                                _extract_configuration_keys(jobj, settings)
                        except Exception:
                            pass

    _walk(data, "", 0)

    proto_ast = _canonical_proto_ast(all_protos)
    # Harvest MODEL_* enums & config messages recursively from canonical AST
    for _fname, pdef in proto_ast.items():
        _walk_proto_symbols(
            pdef, config_messages=config_messages, model_enums=model_enums
        )

    return {
        "sha256": sha256,
        "byte_size": len(data),
        "member_count": totals["members"],
        "nested_archives": sorted(set(nested_archives)),
        "archive_format": Path(archive_name).suffix.lower() or ".zip",
        "package_meta": package_meta,
        "commands": sorted(commands),
        "settings": sorted(settings),
        "changelog_headings": sorted(changelog_headings),
        "xml_descriptors": sorted(xml_descriptors),
        "models": sorted(models),
        "model_enums": sorted(model_enums),
        "config_messages": sorted(config_messages),
        "feature_flags": sorted(feature_flags),
        "backend_urls": sorted(backend_urls),
        "utf16_highlights": sorted(utf16_highlights),
        "protos": proto_ast,
        "proto_count": len(proto_ast),
        "files_sample": sorted(archive_manifest_list)[:50],
    }


def _diff_extension_snapshots(
    old_snap: Dict[str, Any], new_snap: Dict[str, Any]
) -> Dict[str, Any]:
    """Compute structured functional vs metadata-only diff between archive snapshots."""
    list_fields = (
        "commands",
        "settings",
        "changelog_headings",
        "models",
        "model_enums",
        "config_messages",
        "feature_flags",
        "backend_urls",
        "utf16_highlights",
        "nested_archives",
    )
    field_diffs: Dict[str, Dict[str, List[str]]] = {}
    has_functional_change = False
    for key in list_fields:
        old_set = set(old_snap.get(key) or ())
        new_set = set(new_snap.get(key) or ())
        added = sorted(new_set - old_set)
        removed = sorted(old_set - new_set)
        if added or removed:
            field_diffs[key] = {"added": added, "removed": removed}
            if key != "changelog_headings":
                has_functional_change = True

    old_protos = old_snap.get("protos") or {}
    new_protos = new_snap.get("protos") or {}
    proto_diff = diff_proto_asts(old_protos, new_protos) if (old_protos or new_protos) else {}
    proto_changed = bool(proto_diff.get("has_changes")) if isinstance(proto_diff, dict) else False
    if proto_changed:
        has_functional_change = True

    try:
        struct_diff = diff_artifact_snapshots(old_snap, new_snap)
    except Exception:
        struct_diff = {}

    is_metadata_only = not has_functional_change
    if isinstance(struct_diff, dict) and struct_diff.get("is_metadata_only_change") is False:
        is_metadata_only = False

    return {
        "field_diffs": field_diffs,
        "proto_diff": proto_diff,
        "structured_diff": struct_diff,
        "is_metadata_only_change": is_metadata_only,
    }


def _classify_added_identifiers(
    diff: Dict[str, Any], *, source: str
) -> Tuple[List[Dict[str, Any]], bool]:
    """Classify newly added identifiers via shared discovery classifier."""
    classifications: List[Dict[str, Any]] = []
    should_alert_model = False
    field_diffs = diff.get("field_diffs") or {}

    for model_id in (field_diffs.get("models") or {}).get("added", []):
        res = classify_discovery(
            model_id,
            context=f"{source} archive diff",
            source=source,
            is_metadata_only=bool(diff.get("is_metadata_only_change")),
        )
        cls_name = str(res.get("classification") or "staged_feature")
        suppressed = should_suppress_new_model_alert(cls_name)
        classifications.append(
            {
                "identifier": model_id,
                "kind": "model",
                "classification": cls_name,
                "should_alert_new_model": bool(res.get("should_alert_new_model")) and not suppressed,
                "reason": str(res.get("reason") or ""),
            }
        )
        if res.get("should_alert_new_model") and not suppressed:
            should_alert_model = True

    for enum_id in (field_diffs.get("model_enums") or {}).get("added", []):
        res = classify_discovery(
            enum_id,
            context=f"{source} protobuf/binary MODEL_* enum",
            source=source,
            is_proto_enum=True,
        )
        cls_name = str(res.get("classification") or "configuration_enum")
        classifications.append(
            {
                "identifier": enum_id,
                "kind": "model_enum",
                "classification": cls_name,
                "should_alert_new_model": False,
                "reason": str(res.get("reason") or ""),
            }
        )

    for cfg in (field_diffs.get("config_messages") or {}).get("added", []):
        res = classify_discovery(
            cfg,
            context=f"{source} config/policy message",
            source=source,
            is_proto_enum=True,
        )
        classifications.append(
            {
                "identifier": cfg,
                "kind": "config_message",
                "classification": str(res.get("classification") or "staged_feature"),
                "should_alert_new_model": False,
                "reason": str(res.get("reason") or ""),
            }
        )

    if not classifications and diff.get("is_metadata_only_change"):
        classifications.append(
            {
                "identifier": "metadata_update",
                "kind": "metadata",
                "classification": "metadata_only_update",
                "should_alert_new_model": False,
                "reason": "Version/timestamp/metadata changed with no functional delta.",
            }
        )
    return classifications, should_alert_model


def _load_correlator(state: Dict[str, Any]) -> DiscoveryCorrelator:
    return DiscoveryCorrelator(state.setdefault("correlator", {}))


def _parse_vs_marketplace_response(
    raw_bytes: bytes, expected_extension_id: str
) -> Dict[str, Any]:
    data = json.loads(raw_bytes.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("VS Marketplace response root must be a JSON object")
    results = data.get("results")
    if not isinstance(results, list) or not results:
        raise ValueError("VS Marketplace response missing results[]")
    target_low = expected_extension_id.lower()
    for result in results:
        if not isinstance(result, dict):
            continue
        for ext in result.get("extensions") or []:
            if not isinstance(ext, dict):
                continue
            pub = str((ext.get("publisher") or {}).get("publisherName") or "").strip()
            name = str(ext.get("extensionName") or "").strip()
            fqn = f"{pub}.{name}".lower()
            if fqn != target_low:
                continue
            versions = ext.get("versions") or []
            if not isinstance(versions, list) or not versions:
                raise ValueError(f"VS Marketplace extension {expected_extension_id} has no versions")
            v0 = versions[0]
            if not isinstance(v0, dict) or not v0.get("version"):
                raise ValueError(f"VS Marketplace version entry malformed for {expected_extension_id}")
            download_url = ""
            files = v0.get("files") or []
            preferred_types = (
                "Microsoft.VisualStudio.Services.VSIXPackage",
                "Microsoft.VisualStudio.Ide.Payload",
            )
            for ptype in preferred_types:
                for f in files:
                    if isinstance(f, dict) and f.get("assetType") == ptype and f.get("source"):
                        download_url = str(f["source"]).strip()
                        break
                if download_url:
                    break
            if not download_url:
                for f in files:
                    if isinstance(f, dict) and str(f.get("assetType") or "").lower().endswith(".vsix"):
                        download_url = str(f.get("source") or "").strip()
                        break
            if not download_url and v0.get("assetUri"):
                download_url = (
                    f"{str(v0['assetUri']).rstrip('/')}/Microsoft.VisualStudio.Services.VSIXPackage"
                )
            if not download_url:
                raise ValueError(f"No VSIX download URL for {expected_extension_id}")
            _validate_https_host(download_url)
            return {
                "extension_id": f"{pub}.{name}",
                "version": str(v0["version"]).strip(),
                "published_at": str(v0.get("lastUpdated") or "").strip(),
                "download_url": download_url,
                "sha256_url": "",
                "expected_size": 0,
                "all_versions": [
                    str(v.get("version")) for v in versions if isinstance(v, dict) and v.get("version")
                ],
            }
    raise ValueError(f"Extension {expected_extension_id} not found in VS Marketplace response")


def _parse_openvsx_response(raw_bytes: bytes) -> Dict[str, Any]:
    data = json.loads(raw_bytes.decode("utf-8"))
    if not isinstance(data, dict):
        raise ValueError("OpenVSX response root must be a JSON object")
    ns = str(data.get("namespace") or "").strip()
    name = str(data.get("name") or "").strip()
    version = str(data.get("version") or "").strip()
    files = data.get("files") or {}
    if not ns or not name or not version or not isinstance(files, dict):
        raise ValueError("OpenVSX response missing required namespace/name/version/files")
    download_url = str(files.get("download") or "").strip()
    if not download_url:
        raise ValueError("OpenVSX response missing files.download URL")
    _validate_https_host(download_url)
    sha_url = str(files.get("sha256") or "").strip()
    if sha_url:
        _validate_https_host(sha_url)
    all_vers = data.get("allVersions") or {}
    ver_list = (
        [k for k in all_vers.keys() if k != "latest"] if isinstance(all_vers, dict) else []
    )
    sizes = data.get("downloadSizes") or {}
    expected_size = 0
    if isinstance(sizes, dict):
        for v in sizes.values():
            if isinstance(v, (int, float)) and v > 0:
                expected_size = int(v)
                break
    return {
        "extension_id": f"{ns}.{name}",
        "version": version,
        "published_at": str(data.get("timestamp") or "").strip(),
        "download_url": download_url,
        "sha256_url": sha_url,
        "expected_size": expected_size,
        "all_versions": ver_list,
    }


def _extract_sha256_sidecar(raw: bytes) -> str:
    m = _SHA256_HEX_RE.search(raw.decode("utf-8", errors="replace"))
    return m.group(1).lower() if m else ""


def _build_vs_query_payload(extension_id: str) -> Dict[str, Any]:
    return {
        "filters": [
            {
                "criteria": [{"filterType": 7, "value": extension_id}],
                "pageNumber": 1,
                "pageSize": 5,
                "sortBy": 0,
                "sortOrder": 0,
            }
        ],
        "assetTypes": [],
        "flags": VS_QUERY_FLAGS,
    }


def _format_update_card(
    *,
    card_id: str,
    source_key: str,
    marketplace_label: str,
    extension_id: str,
    old_version: str,
    new_version: str,
    published_at: str,
    observed_at: str,
    sha256: str,
    marketplaces: Sequence[str],
    snapshot: Dict[str, Any],
    diff: Dict[str, Any],
    classifications: List[Dict[str, Any]],
    should_alert_new_model: bool,
    download_url: str,
) -> Dict[str, Any]:
    return {
        "id": card_id,
        "source": source_key,
        "channel": "extensions",
        "title": f"{marketplace_label}: {extension_id} {new_version}",
        "extension_id": extension_id,
        "old_version": old_version,
        "new_version": new_version,
        "published_at": published_at or observed_at,
        "observed_at": observed_at,
        "sha256": sha256,
        "marketplaces": sorted(set(marketplaces)),
        "provenance": {
            "marketplaces": sorted(set(marketplaces)),
            "sha256": sha256,
            "download_url": download_url,
            "first_seen_source": source_key,
        },
        "is_metadata_only_change": bool(diff.get("is_metadata_only_change")),
        "schema_only": bool(snapshot.get("proto_count", 0) > 0),
        "runtime_caveat": _SCHEMA_CAVEAT,
        "diff": diff,
        "classifications": classifications,
        "should_alert_new_model": should_alert_new_model,
        "snapshot_summary": {
            "byte_size": snapshot.get("byte_size", 0),
            "member_count": snapshot.get("member_count", 0),
            "nested_archives": snapshot.get("nested_archives", []),
            "proto_count": snapshot.get("proto_count", 0),
            "commands_count": len(snapshot.get("commands") or ()),
            "settings_count": len(snapshot.get("settings") or ()),
            "models_count": len(snapshot.get("models") or ()),
            "model_enums_count": len(snapshot.get("model_enums") or ()),
            "feature_flags_count": len(snapshot.get("feature_flags") or ()),
            "backend_urls": snapshot.get("backend_urls") or [],
        },
    }


# ---------------------------------------------------------------------------
# IMP-07: VS Code Marketplace, OpenVSX & Visual Studio Marketplace Scanner
# ---------------------------------------------------------------------------


class AntigravityExtensionsScanner:
    """Monitors VS Code Marketplace, OpenVSX, and Visual Studio extensions.

    Identical VSIX artifacts published across VS Code Marketplace and OpenVSX
    are deduplicated by SHA-256 so at most one logical update is emitted, with
    all matching marketplaces recorded in provenance.
    """

    def __init__(
        self,
        *,
        state_path: Optional[Path] = None,
        cache_dir: Optional[Path] = None,
        fetcher: Optional[Any] = None,
        post_fn: Optional[Callable[..., Any]] = None,
        metrics: Optional[MetricsRecorder] = None,
        now_fn: Optional[Callable[[], datetime]] = None,
        poll_interval_seconds: int = DEFAULT_EXTENSIONS_POLL_SECONDS,
        max_vsix_bytes: int = DEFAULT_MAX_VSIX_BYTES,
        max_uncompressed_bytes: int = DEFAULT_MAX_UNCOMPRESSED_BYTES,
        timeout: float = 20.0,
    ) -> None:
        self.state_path = Path(state_path) if state_path is not None else None
        self.metrics = metrics if metrics is not None else MetricsRecorder()
        self.fetcher = (
            fetcher
            if fetcher is not None
            else ConditionalFetcher(timeout=timeout, max_bytes=max_vsix_bytes, metrics=self.metrics)
        )
        self.post_fn = post_fn if post_fn is not None else _default_https_post_json
        resolved_cache = (
            Path(cache_dir)
            if cache_dir is not None
            else (self.state_path.parent / ".cache" / "artifacts" if self.state_path else None)
        )
        self.cache = ArtifactCacheManager(resolved_cache) if resolved_cache is not None else None
        self._mem_snapshots: Dict[str, Dict[str, Any]] = {}
        self.now_fn = now_fn
        self.poll_interval_seconds = int(poll_interval_seconds)
        self.max_vsix_bytes = int(max_vsix_bytes)
        self.max_uncompressed_bytes = int(max_uncompressed_bytes)
        self.timeout = float(timeout)
        self.last_health: Dict[str, Dict[str, Any]] = {}

    def _get(
        self,
        url: str,
        *,
        etag: str = "",
        last_modified: str = "",
        expected_fallback_statuses: Optional[Set[int]] = None,
    ) -> _NormalizedResponse:
        _validate_https_host(url)
        kwargs: Dict[str, Any] = {
            "etag": etag or None,
            "last_modified": last_modified or None,
            "headers": {"User-Agent": _USER_AGENT},
        }
        if expected_fallback_statuses is not None:
            kwargs["expected_fallback_statuses"] = expected_fallback_statuses
        raw_resp = self.fetcher.get_conditional(url, **kwargs)
        return _normalize_fetch_response(raw_resp, url)

    def _post_query(self, extension_id: str) -> _NormalizedResponse:
        _validate_https_host(VS_MARKETPLACE_QUERY_URL)
        payload = _build_vs_query_payload(extension_id)
        if self.post_fn is _default_https_post_json:
            return self.post_fn(
                VS_MARKETPLACE_QUERY_URL,
                payload,
                timeout=self.timeout,
                max_bytes=DEFAULT_MAX_METADATA_BYTES,
                metrics=self.metrics,
            )
        raw = self.post_fn(VS_MARKETPLACE_QUERY_URL, payload)
        return _normalize_fetch_response(raw, VS_MARKETPLACE_QUERY_URL)

    def _record_failure(
        self,
        src_state: Dict[str, Any],
        source_key: str,
        *,
        now: datetime,
        error_category: str,
        observed_version: str = "",
        truncated: bool = False,
        parse_error: str = "",
        auth_error: bool = False,
        expected_format: str = ".vsix",
        observed_format: str = "",
        metadata_check_ok: bool = False,
        deep_inspection_ok: Optional[bool] = None,
        deep_inspection_required: bool = False,
        fallback_events: int = 0,
        extra_anomalies: Optional[Sequence[str]] = None,
    ) -> None:
        src_state["last_attempted_check"] = _iso_utc(now)
        src_state["consecutive_failures"] = int(src_state.get("consecutive_failures") or 0) + 1
        src_state["error_category"] = error_category
        src_state["coverage_completeness"] = 0.0
        # IMPORTANT: Do NOT advance last_successfully_processed_version, etag,
        # last_modified, last_sha256, or snapshot on failure.
        health = _make_health_record(
            src_state,
            now=now,
            ok=False,
            observed_version=observed_version,
            error_category=error_category,
            coverage_completeness=0.5 if (metadata_check_ok and deep_inspection_ok is False) else 0.0,
            poll_interval_seconds=self.poll_interval_seconds,
            truncated=truncated,
            parse_error=parse_error,
            auth_error=auth_error,
            expected_format=expected_format,
            observed_format=observed_format,
            metadata_check_ok=metadata_check_ok,
            deep_inspection_ok=deep_inspection_ok,
            deep_inspection_required=deep_inspection_required,
            fallback_events=fallback_events,
            extra_anomalies=extra_anomalies,
        )
        src_state["coverage_completeness"] = float(health.get("coverage_completeness", 0.0))
        src_state["health"] = health
        self.last_health[source_key] = health

    def _record_success(
        self,
        src_state: Dict[str, Any],
        source_key: str,
        *,
        now: datetime,
        observed_version: str,
        meaningful_change: bool = False,
        result_count: Optional[int] = None,
        metadata_check_ok: bool = True,
        deep_inspection_ok: Optional[bool] = None,
        deep_inspection_required: bool = False,
        fallback_events: int = 0,
        error_category: str = "",
        extra_anomalies: Optional[Sequence[str]] = None,
    ) -> None:
        now_iso = _iso_utc(now)
        src_state["last_attempted_check"] = now_iso
        src_state["last_successful_check"] = now_iso
        if meaningful_change:
            src_state["last_meaningful_change"] = now_iso
        src_state["current_observed_version"] = observed_version
        src_state["consecutive_failures"] = 0
        src_state["error_category"] = error_category
        src_state["coverage_completeness"] = 1.0
        health = _make_health_record(
            src_state,
            now=now,
            ok=True,
            observed_version=observed_version,
            error_category=error_category,
            meaningful_change=meaningful_change,
            poll_interval_seconds=self.poll_interval_seconds,
            expected_format=".vsix",
            observed_format=".vsix",
            result_count=result_count,
            metadata_check_ok=metadata_check_ok,
            deep_inspection_ok=deep_inspection_ok,
            deep_inspection_required=deep_inspection_required,
            fallback_events=fallback_events,
            extra_anomalies=extra_anomalies,
        )
        src_state["coverage_completeness"] = float(health.get("coverage_completeness", 1.0))
        src_state["health"] = health
        self.last_health[source_key] = health

    def _scan_locked(self, *, respect_interval: bool = False) -> List[Dict[str, Any]]:
        now = _utc_now(self.now_fn)
        now_iso = _iso_utc(now)
        state = _load_state(self.state_path)
        _migrate_ext_state(state, self.cache, self._mem_snapshots)
        sources: Dict[str, Dict[str, Any]] = state.setdefault("sources", {})
        sha_prov: Dict[str, Dict[str, Any]] = state.setdefault("sha256_provenance", {})
        correlator = _load_correlator(state)
        cards: List[Dict[str, Any]] = []
        emitted_by_sha: Dict[str, Dict[str, Any]] = {}

        targets = (
            (SOURCE_VSCODE, "vscode_marketplace", "VS Code Marketplace", "vs_post", VSCODE_EXTENSION_ID),
            (SOURCE_OPENVSX, "openvsx", "OpenVSX", "openvsx_get", VSCODE_EXTENSION_ID),
            (
                SOURCE_VISUAL_STUDIO,
                "visual_studio_marketplace",
                "Visual Studio Marketplace",
                "vs_post",
                VISUAL_STUDIO_EXTENSION_ID,
            ),
        )

        for source_key, market_name, market_label, mode, ext_id in targets:
            src_state = sources.setdefault(source_key, _default_source_state())
            if _should_skip_by_interval(src_state, now, self.poll_interval_seconds, respect_interval):
                self.metrics.downloads_skipped = getattr(self.metrics, "downloads_skipped", 0) + 1
                self.last_health[source_key] = dict(src_state.get("health") or {})
                continue

            # 1) Fetch metadata
            try:
                if mode == "vs_post":
                    meta_resp = self._post_query(ext_id)
                else:
                    meta_resp = self._get(
                        OPENVSX_API_URL,
                        etag=str(src_state.get("etag") or ""),
                        last_modified=str(src_state.get("last_modified") or ""),
                    )
            except Exception as exc:
                self._record_failure(
                    src_state,
                    source_key,
                    now=now,
                    error_category="network_error",
                    parse_error=f"{type(exc).__name__}: {exc}",
                    metadata_check_ok=False,
                )
                continue

            if meta_resp.not_modified:
                if not src_state.get("baseline_seeded"):
                    self._record_failure(
                        src_state,
                        source_key,
                        now=now,
                        error_category="missing_baseline_on_304",
                        metadata_check_ok=False,
                    )
                    continue
                ptr = str(
                    src_state.get("ast_cache_sha256")
                    or (src_state.get("snapshot") or {}).get("ast_cache_sha256")
                    or ""
                )
                cache_st = _check_ext_cache_status(self.cache, self._mem_snapshots, ptr)
                if cache_st in ("missing", "corrupted"):
                    self._record_failure(
                        src_state,
                        source_key,
                        now=now,
                        error_category=f"cache_{cache_st}",
                        observed_version=str(src_state.get("last_successfully_processed_version") or ""),
                        metadata_check_ok=True,
                        deep_inspection_ok=False,
                        deep_inspection_required=True,
                        extra_anomalies=[f"cache_{cache_st}"],
                    )
                    continue
                self.metrics.downloads_skipped = getattr(self.metrics, "downloads_skipped", 0) + 1
                self._record_success(
                    src_state,
                    source_key,
                    now=now,
                    observed_version=str(src_state.get("last_successfully_processed_version") or ""),
                    metadata_check_ok=True,
                    deep_inspection_ok=None,
                    deep_inspection_required=False,
                )
                continue

            if meta_resp.status != 200 or meta_resp.truncated or meta_resp.error:
                self._record_failure(
                    src_state,
                    source_key,
                    now=now,
                    error_category=meta_resp.error_category or f"http_{meta_resp.status}",
                    truncated=meta_resp.truncated,
                    auth_error=meta_resp.status in (401, 403),
                    metadata_check_ok=False,
                )
                continue

            # 2) Parse metadata JSON
            try:
                if mode == "vs_post":
                    meta = _parse_vs_marketplace_response(meta_resp.body, ext_id)
                else:
                    meta = _parse_openvsx_response(meta_resp.body)
            except (json.JSONDecodeError, ValueError, KeyError) as exc:
                self._record_failure(
                    src_state,
                    source_key,
                    now=now,
                    error_category="parse_error",
                    parse_error=f"{type(exc).__name__}: {exc}",
                    metadata_check_ok=False,
                )
                continue

            new_ver = meta["version"]
            new_ts = meta["published_at"]
            dl_url = meta["download_url"]
            old_ver = str(src_state.get("last_successfully_processed_version") or "")
            old_ts = str(src_state.get("last_timestamp") or "")
            seeded = bool(src_state.get("baseline_seeded"))
            existing_ptr = str(
                src_state.get("ast_cache_sha256")
                or (src_state.get("snapshot") or {}).get("ast_cache_sha256")
                or ""
            )
            existing_cache_st = _check_ext_cache_status(self.cache, self._mem_snapshots, existing_ptr)

            # 3) Version/timestamp unchanged & cache intact -> skip VSIX download
            if (
                seeded
                and new_ver == old_ver
                and (not new_ts or new_ts == old_ts)
                and existing_cache_st in ("ok", "empty")
            ):
                self.metrics.downloads_skipped = getattr(self.metrics, "downloads_skipped", 0) + 1
                if meta.get("expected_size"):
                    self.metrics.bytes_skipped = getattr(self.metrics, "bytes_skipped", 0) + int(
                        meta["expected_size"]
                    )
                if mode == "openvsx_get":
                    if meta_resp.etag:
                        src_state["etag"] = meta_resp.etag
                    if meta_resp.last_modified:
                        src_state["last_modified"] = meta_resp.last_modified
                self._record_success(
                    src_state,
                    source_key,
                    now=now,
                    observed_version=new_ver,
                    metadata_check_ok=True,
                    deep_inspection_ok=None,
                    deep_inspection_required=False,
                )
                continue

            needs_cache_heal = seeded and new_ver == old_ver and existing_cache_st in ("missing", "corrupted")

            # 4) Optional OpenVSX SHA-256 sidecar check for zero-download cross-marketplace dedupe
            vsix_sha = ""
            vsix_bytes: Optional[bytes] = None
            skipped_via_sidecar = False
            if meta.get("sha256_url") and not needs_cache_heal:
                try:
                    side_resp = self._get(meta["sha256_url"])
                    if side_resp.status == 200 and not side_resp.truncated and side_resp.body:
                        cand_sha = _extract_sha256_sidecar(side_resp.body)
                        if cand_sha and cand_sha in sha_prov:
                            cand_ast_ptr = str(sha_prov[cand_sha].get("ast_cache_sha256") or "")
                            cand_ast_ok = (
                                _check_ext_cache_status(self.cache, self._mem_snapshots, cand_ast_ptr)
                                == "ok"
                            )
                            cached_bytes = self.cache.get(cand_sha) if self.cache else None
                            if cached_bytes is not None or cand_sha in emitted_by_sha or cand_ast_ok:
                                vsix_sha = cand_sha
                                vsix_bytes = cached_bytes
                                skipped_via_sidecar = True
                                self.metrics.downloads_skipped = (
                                    getattr(self.metrics, "downloads_skipped", 0) + 1
                                )
                                if meta.get("expected_size"):
                                    self.metrics.bytes_skipped = (
                                        getattr(self.metrics, "bytes_skipped", 0)
                                        + int(meta["expected_size"])
                                    )
                except Exception:
                    pass

            # 5) Download VSIX if not skipped via verified sidecar hit
            if not skipped_via_sidecar:
                try:
                    art_resp = self._get(dl_url)
                except Exception as exc:
                    self._record_failure(
                        src_state,
                        source_key,
                        now=now,
                        error_category="network_error",
                        observed_version=new_ver,
                        parse_error=f"{type(exc).__name__}: {exc}",
                        metadata_check_ok=True,
                        deep_inspection_ok=False,
                        deep_inspection_required=True,
                    )
                    continue

                if art_resp.status != 200 or art_resp.truncated or not art_resp.body:
                    self._record_failure(
                        src_state,
                        source_key,
                        now=now,
                        error_category=art_resp.error_category or "download_failed",
                        observed_version=new_ver,
                        truncated=art_resp.truncated or not art_resp.body,
                        auth_error=art_resp.status in (401, 403),
                        metadata_check_ok=True,
                        deep_inspection_ok=False,
                        deep_inspection_required=True,
                    )
                    continue
                if len(art_resp.body) > self.max_vsix_bytes:
                    self._record_failure(
                        src_state,
                        source_key,
                        now=now,
                        error_category="size_limit_exceeded",
                        observed_version=new_ver,
                        truncated=True,
                        metadata_check_ok=True,
                        deep_inspection_ok=False,
                        deep_inspection_required=True,
                    )
                    continue
                vsix_bytes = art_resp.body
                vsix_sha = _sha256_hex(vsix_bytes)

            # 6) Cross-marketplace SHA-256 deduplication check
            existing_prov = sha_prov.get(vsix_sha)
            already_inspected_same_cycle = vsix_sha in emitted_by_sha
            already_seen_prev_cycle = (
                existing_prov is not None and not already_inspected_same_cycle and not needs_cache_heal
            )

            if already_inspected_same_cycle or already_seen_prev_cycle:
                prov = sha_prov.setdefault(
                    vsix_sha,
                    {
                        "first_seen_at": now_iso,
                        "first_seen_marketplace": market_name,
                        "marketplaces": [],
                        "versions": {},
                        "ast_cache_sha256": "",
                        "snapshot_summary": {},
                    },
                )
                mp_set = set(prov.get("marketplaces") or ())
                mp_set.add(market_name)
                prov["marketplaces"] = sorted(mp_set)
                prov.setdefault("versions", {})[market_name] = new_ver
                if already_inspected_same_cycle:
                    card = emitted_by_sha[vsix_sha]
                    card["marketplaces"] = sorted(mp_set)
                    card["provenance"]["marketplaces"] = sorted(mp_set)

                compact_ref = dict(
                    prov.get("snapshot_summary")
                    if isinstance(prov.get("snapshot_summary"), dict)
                    else (src_state.get("snapshot") or {})
                )
                ast_ptr = str(prov.get("ast_cache_sha256") or compact_ref.get("ast_cache_sha256") or "")
                correlator.record(
                    f"ext:{vsix_sha}",
                    surface=source_key,
                    version=new_ver,
                    observed_at=now_iso,
                    classification="duplicate_sha256",
                    metadata={"marketplaces": sorted(mp_set)},
                )
                if should_advance_baseline(ok=True, complete=True, truncated=False):
                    src_state["last_successfully_processed_version"] = new_ver
                    src_state["last_timestamp"] = new_ts
                    src_state["last_sha256"] = vsix_sha
                    if ast_ptr:
                        src_state["ast_cache_sha256"] = ast_ptr
                    if compact_ref:
                        src_state["snapshot"] = compact_ref
                    if mode == "openvsx_get":
                        if meta_resp.etag:
                            src_state["etag"] = meta_resp.etag
                        if meta_resp.last_modified:
                            src_state["last_modified"] = meta_resp.last_modified
                    src_state["baseline_seeded"] = True
                self._record_success(
                    src_state,
                    source_key,
                    now=now,
                    observed_version=new_ver,
                    meaningful_change=False,
                    result_count=len(meta.get("all_versions") or ()) or 1,
                    metadata_check_ok=True,
                    deep_inspection_ok=True,
                    deep_inspection_required=not skipped_via_sidecar,
                )
                continue

            # 7) Inspect VSIX archive in memory (size-guarded, never extracted to disk)
            assert vsix_bytes is not None
            try:
                snapshot = _inspect_zip_recursive(
                    vsix_bytes,
                    archive_name=f"{ext_id}-{new_ver}.vsix",
                    version=new_ver,
                    max_uncompressed_bytes=self.max_uncompressed_bytes,
                )
            except Exception as exc:
                self._record_failure(
                    src_state,
                    source_key,
                    now=now,
                    error_category="parse_error",
                    observed_version=new_ver,
                    parse_error=f"{type(exc).__name__}: {exc}",
                    observed_format="invalid_zip",
                    metadata_check_ok=True,
                    deep_inspection_ok=False,
                    deep_inspection_required=True,
                )
                continue

            if self.cache is not None:
                self.cache.put(vsix_bytes, meta={"source": source_key, "version": new_ver})

            old_snapshot, old_cache_status = _load_ext_snapshot(
                self.cache, self._mem_snapshots, src_state
            )
            compact_snap, ast_ptr = _store_ext_snapshot(
                self.cache,
                self._mem_snapshots,
                snapshot,
                meta={"source": source_key, "version": new_ver, "vsix_sha256": vsix_sha},
            )

            if not should_advance_baseline(ok=True, complete=True, truncated=False):
                continue

            # Record compact SHA-256 provenance (zero duplicate ASTs in state JSON!)
            existing_mp = set((sha_prov.get(vsix_sha) or {}).get("marketplaces") or ())
            existing_mp.add(market_name)
            prev_vers = dict((sha_prov.get(vsix_sha) or {}).get("versions") or {})
            prev_vers[market_name] = new_ver
            sha_prov[vsix_sha] = {
                "first_seen_at": (sha_prov.get(vsix_sha) or {}).get("first_seen_at") or now_iso,
                "first_seen_marketplace": (sha_prov.get(vsix_sha) or {}).get("first_seen_marketplace")
                or market_name,
                "marketplaces": sorted(existing_mp),
                "versions": prev_vers,
                "extension_id": meta["extension_id"],
                "ast_cache_sha256": ast_ptr,
                "snapshot_summary": compact_snap,
            }
            correlator.record(
                f"ext:{vsix_sha}",
                surface=source_key,
                version=new_ver,
                observed_at=now_iso,
                classification="confirmed_public_release",
                metadata={"marketplaces": sorted(existing_mp)},
            )

            if not seeded or needs_cache_heal:
                # Silent baseline seeding or auto-heal of evicted/corrupted unchanged cache: ZERO alerts!
                src_state["last_successfully_processed_version"] = new_ver
                src_state["last_timestamp"] = new_ts
                src_state["last_sha256"] = vsix_sha
                src_state["ast_cache_sha256"] = ast_ptr
                src_state["snapshot"] = compact_snap
                if mode == "openvsx_get":
                    if meta_resp.etag:
                        src_state["etag"] = meta_resp.etag
                    if meta_resp.last_modified:
                        src_state["last_modified"] = meta_resp.last_modified
                src_state["baseline_seeded"] = True
                self._record_success(
                    src_state,
                    source_key,
                    now=now,
                    observed_version=new_ver,
                    meaningful_change=False,
                    result_count=len(meta.get("all_versions") or ()) or 1,
                    metadata_check_ok=True,
                    deep_inspection_ok=True,
                    deep_inspection_required=True,
                )
                continue

            if old_cache_status in ("missing", "corrupted") or old_snapshot is None:
                # Rebuild baseline forward safely without emitting bogus "everything added" alerts
                diff = {
                    "field_diffs": {},
                    "proto_diff": {},
                    "structured_diff": {},
                    "is_metadata_only_change": True,
                    "baseline_cache_status": old_cache_status,
                    "cache_rebuilt": True,
                }
                classifications = [
                    {
                        "identifier": "cache_rebuilt",
                        "kind": "metadata",
                        "classification": "metadata_only_update",
                        "should_alert_new_model": False,
                        "reason": f"Prior AST cache was {old_cache_status}; rebuilt baseline cleanly.",
                    }
                ]
                alert_new_model = False
            else:
                diff = _diff_extension_snapshots(old_snapshot, snapshot)
                classifications, alert_new_model = _classify_added_identifiers(
                    diff, source=source_key
                )

            card = _format_update_card(
                card_id=f"ext-{vsix_sha[:16]}",
                source_key=source_key,
                marketplace_label=market_label,
                extension_id=meta["extension_id"],
                old_version=old_ver,
                new_version=new_ver,
                published_at=new_ts,
                observed_at=now_iso,
                sha256=vsix_sha,
                marketplaces=sorted(existing_mp),
                snapshot=snapshot,
                diff=diff,
                classifications=classifications,
                should_alert_new_model=alert_new_model,
                download_url=dl_url,
            )
            if old_cache_status in ("missing", "corrupted"):
                card["cache_rebuilt"] = True
                card["baseline_cache_status"] = old_cache_status
            cards.append(card)
            emitted_by_sha[vsix_sha] = card

            src_state["last_successfully_processed_version"] = new_ver
            src_state["last_timestamp"] = new_ts
            src_state["last_sha256"] = vsix_sha
            src_state["ast_cache_sha256"] = ast_ptr
            src_state["snapshot"] = compact_snap
            if mode == "openvsx_get":
                if meta_resp.etag:
                    src_state["etag"] = meta_resp.etag
                if meta_resp.last_modified:
                    src_state["last_modified"] = meta_resp.last_modified
            src_state["baseline_seeded"] = True
            degraded_cache = old_cache_status in ("missing", "corrupted")
            self._record_success(
                src_state,
                source_key,
                now=now,
                observed_version=new_ver,
                meaningful_change=(not degraded_cache) and (not bool(diff.get("is_metadata_only_change"))),
                result_count=len(meta.get("all_versions") or ()) or 1,
                metadata_check_ok=True,
                deep_inspection_ok=False if degraded_cache else True,
                deep_inspection_required=True,
                error_category=f"cache_{old_cache_status}" if degraded_cache else "",
                extra_anomalies=[f"cache_{old_cache_status}"] if degraded_cache else None,
            )

        _save_state(self.state_path, state)
        return cards

    def scan(self, *, respect_interval: bool = False) -> List[Dict[str, Any]]:
        if self.state_path is not None:
            with scan_overlap_lock(self.state_path, scope="antigravity_extensions"):
                return self._scan_locked(respect_interval=respect_interval)
        return self._scan_locked(respect_interval=respect_interval)


# ---------------------------------------------------------------------------
# IMP-10: JetBrains Marketplace Plugins Scanner (35302 & 35301)
# ---------------------------------------------------------------------------


def _parse_jetbrains_updates(raw_bytes: bytes, plugin_id: str) -> List[Dict[str, Any]]:
    data = json.loads(raw_bytes.decode("utf-8"))
    if not isinstance(data, list) or not data:
        raise ValueError(f"JetBrains updates payload for {plugin_id} must be a non-empty list")
    parsed: List[Dict[str, Any]] = []
    for item in data:
        if not isinstance(item, dict):
            raise ValueError(f"JetBrains update entry malformed for {plugin_id}")
        uid = item.get("id")
        ver = str(item.get("version") or "").strip()
        rel_file = str(item.get("file") or "").strip()
        if uid is None or not str(uid).isdigit() or not ver or not rel_file:
            continue
        if ".." in rel_file.replace("\\", "/").split("/") or rel_file.startswith("/"):
            raise ValueError(f"Unsafe JetBrains file path: {rel_file}")
        dl_url = urllib.parse.urljoin(JETBRAINS_FILES_BASE, rel_file)
        _validate_https_host(dl_url)
        cdate_raw = str(item.get("cdate") or "0")
        cdate_ms = int(cdate_raw) if cdate_raw.isdigit() else 0
        published_at = ""
        if cdate_ms > 0:
            published_at = _iso_utc(datetime.fromtimestamp(cdate_ms / 1000.0, tz=timezone.utc))
        size_val = item.get("size")
        expected_size = int(size_val) if isinstance(size_val, (int, float)) and size_val > 0 else 0
        parsed.append(
            {
                "update_id": str(uid),
                "version": ver,
                "file": rel_file,
                "download_url": dl_url,
                "cdate_ms": cdate_ms,
                "published_at": published_at,
                "expected_size": expected_size,
            }
        )
    if not parsed:
        raise ValueError(f"No valid update entries in JetBrains payload for {plugin_id}")
    parsed.sort(key=lambda u: (u["cdate_ms"], int(u["update_id"])), reverse=True)
    return parsed


class AntigravityJetBrainsScanner:
    """Monitors JetBrains Marketplace plugins 35302 & 35301 with nested ZIP inspection."""

    def __init__(
        self,
        *,
        plugin_ids: Optional[Dict[str, str]] = None,
        state_path: Optional[Path] = None,
        cache_dir: Optional[Path] = None,
        fetcher: Optional[Any] = None,
        metrics: Optional[MetricsRecorder] = None,
        now_fn: Optional[Callable[[], datetime]] = None,
        poll_interval_seconds: int = DEFAULT_JETBRAINS_POLL_SECONDS,
        max_zip_bytes: int = DEFAULT_MAX_JETBRAINS_ZIP_BYTES,
        max_uncompressed_bytes: int = DEFAULT_MAX_UNCOMPRESSED_BYTES,
        timeout: float = 20.0,
    ) -> None:
        self.plugin_ids = dict(plugin_ids or JETBRAINS_PLUGIN_IDS)
        self.state_path = Path(state_path) if state_path is not None else None
        self.metrics = metrics if metrics is not None else MetricsRecorder()
        self.fetcher = (
            fetcher
            if fetcher is not None
            else ConditionalFetcher(timeout=timeout, max_bytes=max_zip_bytes, metrics=self.metrics)
        )
        resolved_cache = (
            Path(cache_dir)
            if cache_dir is not None
            else (self.state_path.parent / ".cache" / "artifacts" if self.state_path else None)
        )
        self.cache = ArtifactCacheManager(resolved_cache) if resolved_cache is not None else None
        self._mem_snapshots: Dict[str, Dict[str, Any]] = {}
        self.now_fn = now_fn
        self.poll_interval_seconds = int(poll_interval_seconds)
        self.max_zip_bytes = int(max_zip_bytes)
        self.max_uncompressed_bytes = int(max_uncompressed_bytes)
        self.last_health: Dict[str, Dict[str, Any]] = {}

    def _get(
        self,
        url: str,
        *,
        etag: str = "",
        last_modified: str = "",
        expected_fallback_statuses: Optional[Set[int]] = None,
    ) -> _NormalizedResponse:
        _validate_https_host(url)
        kwargs: Dict[str, Any] = {
            "etag": etag or None,
            "last_modified": last_modified or None,
            "headers": {"User-Agent": _USER_AGENT},
        }
        if expected_fallback_statuses is not None:
            kwargs["expected_fallback_statuses"] = expected_fallback_statuses
        raw_resp = self.fetcher.get_conditional(url, **kwargs)
        return _normalize_fetch_response(raw_resp, url)

    def _record_failure(
        self,
        src_state: Dict[str, Any],
        source_key: str,
        *,
        now: datetime,
        error_category: str,
        observed_version: str = "",
        truncated: bool = False,
        parse_error: str = "",
        auth_error: bool = False,
        metadata_check_ok: bool = False,
        deep_inspection_ok: Optional[bool] = None,
        deep_inspection_required: bool = False,
        fallback_events: int = 0,
        extra_anomalies: Optional[Sequence[str]] = None,
    ) -> None:
        src_state["last_attempted_check"] = _iso_utc(now)
        src_state["consecutive_failures"] = int(src_state.get("consecutive_failures") or 0) + 1
        src_state["error_category"] = error_category
        src_state["coverage_completeness"] = 0.0
        health = _make_health_record(
            src_state,
            now=now,
            ok=False,
            observed_version=observed_version,
            error_category=error_category,
            coverage_completeness=0.5 if (metadata_check_ok and deep_inspection_ok is False) else 0.0,
            poll_interval_seconds=self.poll_interval_seconds,
            truncated=truncated,
            parse_error=parse_error,
            auth_error=auth_error,
            expected_format=".zip",
            metadata_check_ok=metadata_check_ok,
            deep_inspection_ok=deep_inspection_ok,
            deep_inspection_required=deep_inspection_required,
            fallback_events=fallback_events,
            extra_anomalies=extra_anomalies,
        )
        src_state["coverage_completeness"] = float(health.get("coverage_completeness", 0.0))
        src_state["health"] = health
        self.last_health[source_key] = health

    def _record_success(
        self,
        src_state: Dict[str, Any],
        source_key: str,
        *,
        now: datetime,
        observed_version: str,
        meaningful_change: bool = False,
        result_count: Optional[int] = None,
        metadata_check_ok: bool = True,
        deep_inspection_ok: Optional[bool] = None,
        deep_inspection_required: bool = False,
        fallback_events: int = 0,
        error_category: str = "",
        extra_anomalies: Optional[Sequence[str]] = None,
    ) -> None:
        now_iso = _iso_utc(now)
        src_state["last_attempted_check"] = now_iso
        src_state["last_successful_check"] = now_iso
        if meaningful_change:
            src_state["last_meaningful_change"] = now_iso
        src_state["current_observed_version"] = observed_version
        src_state["consecutive_failures"] = 0
        src_state["error_category"] = error_category
        src_state["coverage_completeness"] = 1.0
        health = _make_health_record(
            src_state,
            now=now,
            ok=True,
            observed_version=observed_version,
            error_category=error_category,
            meaningful_change=meaningful_change,
            poll_interval_seconds=self.poll_interval_seconds,
            expected_format=".zip",
            observed_format=".zip",
            result_count=result_count,
            metadata_check_ok=metadata_check_ok,
            deep_inspection_ok=deep_inspection_ok,
            deep_inspection_required=deep_inspection_required,
            fallback_events=fallback_events,
            extra_anomalies=extra_anomalies,
        )
        src_state["coverage_completeness"] = float(health.get("coverage_completeness", 1.0))
        src_state["health"] = health
        self.last_health[source_key] = health

    def _scan_locked(self, *, respect_interval: bool = False) -> List[Dict[str, Any]]:
        now = _utc_now(self.now_fn)
        now_iso = _iso_utc(now)
        state = _load_state(self.state_path)
        _migrate_ext_state(state, self.cache, self._mem_snapshots)
        sources: Dict[str, Dict[str, Any]] = state.setdefault("sources", {})
        cards: List[Dict[str, Any]] = []

        for pid, plugin_slug in self.plugin_ids.items():
            source_key = SOURCE_JETBRAINS_TMPL.format(pid=pid)
            src_state = sources.setdefault(source_key, _default_source_state())
            if _should_skip_by_interval(src_state, now, self.poll_interval_seconds, respect_interval):
                self.metrics.downloads_skipped = getattr(self.metrics, "downloads_skipped", 0) + 1
                self.last_health[source_key] = dict(src_state.get("health") or {})
                continue

            url = JETBRAINS_UPDATES_URL_TMPL.format(pid=pid)
            try:
                meta_resp = self._get(
                    url,
                    etag=str(src_state.get("etag") or ""),
                    last_modified=str(src_state.get("last_modified") or ""),
                )
            except Exception as exc:
                self._record_failure(
                    src_state,
                    source_key,
                    now=now,
                    error_category="network_error",
                    parse_error=f"{type(exc).__name__}: {exc}",
                    metadata_check_ok=False,
                )
                continue

            if meta_resp.not_modified:
                if not src_state.get("baseline_seeded"):
                    self._record_failure(
                        src_state,
                        source_key,
                        now=now,
                        error_category="missing_baseline_on_304",
                        metadata_check_ok=False,
                    )
                    continue
                ptr = str(
                    src_state.get("ast_cache_sha256")
                    or (src_state.get("snapshot") or {}).get("ast_cache_sha256")
                    or ""
                )
                cache_st = _check_ext_cache_status(self.cache, self._mem_snapshots, ptr)
                if cache_st in ("missing", "corrupted"):
                    self._record_failure(
                        src_state,
                        source_key,
                        now=now,
                        error_category=f"cache_{cache_st}",
                        observed_version=str(src_state.get("last_successfully_processed_version") or ""),
                        metadata_check_ok=True,
                        deep_inspection_ok=False,
                        deep_inspection_required=True,
                        extra_anomalies=[f"cache_{cache_st}"],
                    )
                    continue
                self.metrics.downloads_skipped = getattr(self.metrics, "downloads_skipped", 0) + 1
                self._record_success(
                    src_state,
                    source_key,
                    now=now,
                    observed_version=str(src_state.get("last_successfully_processed_version") or ""),
                    metadata_check_ok=True,
                    deep_inspection_ok=None,
                    deep_inspection_required=False,
                )
                continue

            if meta_resp.status != 200 or meta_resp.truncated or meta_resp.error:
                self._record_failure(
                    src_state,
                    source_key,
                    now=now,
                    error_category=meta_resp.error_category or f"http_{meta_resp.status}",
                    truncated=meta_resp.truncated,
                    auth_error=meta_resp.status in (401, 403),
                    metadata_check_ok=False,
                )
                continue

            try:
                updates = _parse_jetbrains_updates(meta_resp.body, pid)
            except (json.JSONDecodeError, ValueError) as exc:
                self._record_failure(
                    src_state,
                    source_key,
                    now=now,
                    error_category="parse_error",
                    parse_error=f"{type(exc).__name__}: {exc}",
                    metadata_check_ok=False,
                )
                continue

            latest = updates[0]
            ver_token = f"{latest['version']}#{latest['update_id']}"
            old_ver_token = str(src_state.get("last_successfully_processed_version") or "")
            seeded = bool(src_state.get("baseline_seeded"))
            existing_ptr = str(
                src_state.get("ast_cache_sha256")
                or (src_state.get("snapshot") or {}).get("ast_cache_sha256")
                or ""
            )
            existing_cache_st = _check_ext_cache_status(self.cache, self._mem_snapshots, existing_ptr)

            if seeded and ver_token == old_ver_token and existing_cache_st in ("ok", "empty"):
                self.metrics.downloads_skipped = getattr(self.metrics, "downloads_skipped", 0) + 1
                if latest["expected_size"]:
                    self.metrics.bytes_skipped = (
                        getattr(self.metrics, "bytes_skipped", 0) + latest["expected_size"]
                    )
                if meta_resp.etag:
                    src_state["etag"] = meta_resp.etag
                if meta_resp.last_modified:
                    src_state["last_modified"] = meta_resp.last_modified
                self._record_success(
                    src_state,
                    source_key,
                    now=now,
                    observed_version=ver_token,
                    result_count=len(updates),
                    metadata_check_ok=True,
                    deep_inspection_ok=None,
                    deep_inspection_required=False,
                )
                continue

            needs_cache_heal = seeded and ver_token == old_ver_token and existing_cache_st in ("missing", "corrupted")

            # Download plugin ZIP
            try:
                zip_resp = self._get(latest["download_url"])
            except Exception as exc:
                self._record_failure(
                    src_state,
                    source_key,
                    now=now,
                    error_category="network_error",
                    observed_version=ver_token,
                    parse_error=f"{type(exc).__name__}: {exc}",
                    metadata_check_ok=True,
                    deep_inspection_ok=False,
                    deep_inspection_required=True,
                )
                continue

            if zip_resp.status != 200 or zip_resp.truncated or not zip_resp.body:
                self._record_failure(
                    src_state,
                    source_key,
                    now=now,
                    error_category=zip_resp.error_category or "download_failed",
                    observed_version=ver_token,
                    truncated=zip_resp.truncated or not zip_resp.body,
                    auth_error=zip_resp.status in (401, 403),
                    metadata_check_ok=True,
                    deep_inspection_ok=False,
                    deep_inspection_required=True,
                )
                continue

            if latest["expected_size"] > 0 and len(zip_resp.body) != latest["expected_size"]:
                self._record_failure(
                    src_state,
                    source_key,
                    now=now,
                    error_category="truncated_download",
                    observed_version=ver_token,
                    truncated=True,
                    metadata_check_ok=True,
                    deep_inspection_ok=False,
                    deep_inspection_required=True,
                )
                continue
            if len(zip_resp.body) > self.max_zip_bytes:
                self._record_failure(
                    src_state,
                    source_key,
                    now=now,
                    error_category="size_limit_exceeded",
                    observed_version=ver_token,
                    truncated=True,
                    metadata_check_ok=True,
                    deep_inspection_ok=False,
                    deep_inspection_required=True,
                )
                continue

            try:
                snapshot = _inspect_zip_recursive(
                    zip_resp.body,
                    archive_name=Path(latest["file"]).name,
                    version=latest["version"],
                    max_uncompressed_bytes=self.max_uncompressed_bytes,
                    inspect_nested=True,
                )
            except Exception as exc:
                self._record_failure(
                    src_state,
                    source_key,
                    now=now,
                    error_category="parse_error",
                    observed_version=ver_token,
                    parse_error=f"{type(exc).__name__}: {exc}",
                    metadata_check_ok=True,
                    deep_inspection_ok=False,
                    deep_inspection_required=True,
                )
                continue

            zip_sha = snapshot["sha256"]
            if self.cache is not None:
                self.cache.put(zip_resp.body, meta={"source": source_key, "version": latest["version"]})

            old_snapshot, old_cache_status = _load_ext_snapshot(
                self.cache, self._mem_snapshots, src_state
            )
            compact_snap, ast_ptr = _store_ext_snapshot(
                self.cache,
                self._mem_snapshots,
                snapshot,
                meta={"source": source_key, "version": latest["version"], "zip_sha256": zip_sha},
            )

            if not seeded or needs_cache_heal:
                # Silent historical baseline seeding or auto-heal
                if should_advance_baseline(ok=True, complete=True, truncated=False):
                    src_state["last_successfully_processed_version"] = ver_token
                    src_state["last_sha256"] = zip_sha
                    src_state["last_timestamp"] = latest["published_at"]
                    src_state["ast_cache_sha256"] = ast_ptr
                    src_state["snapshot"] = compact_snap
                    if meta_resp.etag:
                        src_state["etag"] = meta_resp.etag
                    if meta_resp.last_modified:
                        src_state["last_modified"] = meta_resp.last_modified
                    src_state["baseline_seeded"] = True
                self._record_success(
                    src_state,
                    source_key,
                    now=now,
                    observed_version=ver_token,
                    meaningful_change=False,
                    result_count=len(updates),
                    metadata_check_ok=True,
                    deep_inspection_ok=True,
                    deep_inspection_required=True,
                )
                continue

            if old_cache_status in ("missing", "corrupted") or old_snapshot is None:
                diff = {
                    "field_diffs": {},
                    "proto_diff": {},
                    "structured_diff": {},
                    "is_metadata_only_change": True,
                    "baseline_cache_status": old_cache_status,
                    "cache_rebuilt": True,
                }
                classifications = [
                    {
                        "identifier": "cache_rebuilt",
                        "kind": "metadata",
                        "classification": "metadata_only_update",
                        "should_alert_new_model": False,
                        "reason": f"Prior AST cache was {old_cache_status}; rebuilt baseline cleanly.",
                    }
                ]
                alert_new_model = False
            else:
                diff = _diff_extension_snapshots(old_snapshot, snapshot)
                classifications, alert_new_model = _classify_added_identifiers(diff, source=source_key)

            old_ver = old_ver_token.split("#", 1)[0]
            card = _format_update_card(
                card_id=f"jb-{pid}-{latest['update_id']}",
                source_key=source_key,
                marketplace_label=f"JetBrains ({pid})",
                extension_id=plugin_slug,
                old_version=old_ver,
                new_version=latest["version"],
                published_at=latest["published_at"],
                observed_at=now_iso,
                sha256=zip_sha,
                marketplaces=["jetbrains_marketplace"],
                snapshot=snapshot,
                diff=diff,
                classifications=classifications,
                should_alert_new_model=alert_new_model,
                download_url=latest["download_url"],
            )
            card["update_id"] = latest["update_id"]
            card["plugin_id"] = pid
            if old_cache_status in ("missing", "corrupted"):
                card["cache_rebuilt"] = True
                card["baseline_cache_status"] = old_cache_status
            cards.append(card)

            if should_advance_baseline(ok=True, complete=True, truncated=False):
                src_state["last_successfully_processed_version"] = ver_token
                src_state["last_sha256"] = zip_sha
                src_state["last_timestamp"] = latest["published_at"]
                src_state["ast_cache_sha256"] = ast_ptr
                src_state["snapshot"] = compact_snap
                if meta_resp.etag:
                    src_state["etag"] = meta_resp.etag
                if meta_resp.last_modified:
                    src_state["last_modified"] = meta_resp.last_modified
                src_state["baseline_seeded"] = True
            degraded_cache = old_cache_status in ("missing", "corrupted")
            self._record_success(
                src_state,
                source_key,
                now=now,
                observed_version=ver_token,
                meaningful_change=(not degraded_cache) and (not bool(diff.get("is_metadata_only_change"))),
                result_count=len(updates),
                metadata_check_ok=True,
                deep_inspection_ok=False if degraded_cache else True,
                deep_inspection_required=True,
                error_category=f"cache_{old_cache_status}" if degraded_cache else "",
                extra_anomalies=[f"cache_{old_cache_status}"] if degraded_cache else None,
            )

        _save_state(self.state_path, state)
        return cards

    def scan(self, *, respect_interval: bool = False) -> List[Dict[str, Any]]:
        if self.state_path is not None:
            with scan_overlap_lock(self.state_path, scope="antigravity_jetbrains"):
                return self._scan_locked(respect_interval=respect_interval)
        return self._scan_locked(respect_interval=respect_interval)


# ---------------------------------------------------------------------------
# IMP-11: Eclipse p2 Update Site Scanner
# ---------------------------------------------------------------------------


def _parse_eclipse_composite(raw_bytes: bytes, composite_url: str) -> Dict[str, Any]:
    root = _safe_xml_fromstring(raw_bytes)
    if _xml_local_tag(root.tag) != "repository":
        raise ValueError("Eclipse compositeContent.xml root must be <repository>")
    p2_timestamp = ""
    for prop in root.iter():
        if _xml_local_tag(prop.tag) == "property" and prop.attrib.get("name") == "p2.timestamp":
            p2_timestamp = str(prop.attrib.get("value") or "").strip()
    children: List[str] = []
    for child in root.iter():
        if _xml_local_tag(child.tag) == "child":
            loc = str(child.attrib.get("location") or "").strip()
            if loc:
                resolved = urllib.parse.urljoin(composite_url, loc)
                if not resolved.endswith("/"):
                    resolved = f"{resolved}/"
                _validate_https_host(resolved)
                children.append(resolved)
    if not children:
        raise ValueError("Eclipse compositeContent.xml contains no <child> repositories")
    child_url = children[0]
    rc_dir = child_url.rstrip("/").rsplit("/", 1)[-1]
    return {
        "p2_timestamp": p2_timestamp,
        "child_url": child_url,
        "all_children": children,
        "rc_dir": rc_dir,
    }


def _extract_xml_from_jar(jar_bytes: bytes, entry_name: str) -> bytes:
    with zipfile.ZipFile(io.BytesIO(jar_bytes)) as zf:
        if entry_name not in zf.namelist():
            raise ValueError(f"JAR missing expected entry {entry_name}")
        return zf.read(entry_name)


def _parse_eclipse_content_xml(raw_bytes: bytes) -> Dict[str, Any]:
    root = _safe_xml_fromstring(raw_bytes)
    if _xml_local_tag(root.tag) != "repository":
        raise ValueError("Eclipse content.xml root must be <repository>")
    p2_timestamp = ""
    units: List[Dict[str, Any]] = []
    for elem in root:
        tag = _xml_local_tag(elem.tag)
        if tag == "properties":
            for prop in elem:
                if _xml_local_tag(prop.tag) == "property" and prop.attrib.get("name") == "p2.timestamp":
                    p2_timestamp = str(prop.attrib.get("value") or "").strip()
        elif tag == "units":
            for unit in elem:
                if _xml_local_tag(unit.tag) != "unit":
                    continue
                uid = str(unit.attrib.get("id") or "").strip()
                uvar = str(unit.attrib.get("version") or "").strip()
                props: Dict[str, str] = {}
                for sub in unit:
                    if _xml_local_tag(sub.tag) == "properties":
                        for p in sub:
                            if _xml_local_tag(p.tag) == "property" and p.attrib.get("name"):
                                props[p.attrib["name"]] = str(p.attrib.get("value") or "")
                units.append(
                    {
                        "id": uid,
                        "version": uvar,
                        "name": props.get("org.eclipse.equinox.p2.name", ""),
                        "description": props.get("org.eclipse.equinox.p2.description", ""),
                    }
                )
    if not units:
        raise ValueError("Eclipse content.xml contains no <unit> entries")
    return {"p2_timestamp": p2_timestamp, "units": units}


def _parse_eclipse_artifacts_xml(raw_bytes: bytes, child_url: str) -> List[Dict[str, str]]:
    root = _safe_xml_fromstring(raw_bytes)
    if _xml_local_tag(root.tag) != "repository":
        raise ValueError("Eclipse artifacts.xml root must be <repository>")
    artifacts: List[Dict[str, str]] = []
    for elem in root.iter():
        if _xml_local_tag(elem.tag) != "artifact":
            continue
        classifier = str(elem.attrib.get("classifier") or "").strip()
        aid = str(elem.attrib.get("id") or "").strip()
        aver = str(elem.attrib.get("version") or "").strip()
        if not classifier or not aid or not aver:
            continue
        if classifier == "osgi.bundle":
            jar_url = urllib.parse.urljoin(child_url, f"plugins/{aid}_{aver}.jar")
        elif classifier == "org.eclipse.update.feature":
            jar_url = urllib.parse.urljoin(child_url, f"features/{aid}_{aver}.jar")
        else:
            continue
        _validate_https_host(jar_url)
        artifacts.append(
            {"classifier": classifier, "id": aid, "version": aver, "jar_url": jar_url}
        )
    return artifacts


class AntigravityEclipseScanner:
    """Monitors Eclipse p2 compositeContent.xml -> child content.xml & plugin JARs."""

    def __init__(
        self,
        *,
        composite_url: str = ECLIPSE_COMPOSITE_URL,
        state_path: Optional[Path] = None,
        cache_dir: Optional[Path] = None,
        fetcher: Optional[Any] = None,
        metrics: Optional[MetricsRecorder] = None,
        now_fn: Optional[Callable[[], datetime]] = None,
        poll_interval_seconds: int = DEFAULT_ECLIPSE_POLL_SECONDS,
        inspect_jar: bool = True,
        max_jar_bytes: int = DEFAULT_MAX_ECLIPSE_JAR_BYTES,
        max_uncompressed_bytes: int = DEFAULT_MAX_UNCOMPRESSED_BYTES,
        timeout: float = 20.0,
    ) -> None:
        if poll_interval_seconds < DEFAULT_ECLIPSE_POLL_SECONDS:
            raise ValueError(
                f"Eclipse poll_interval_seconds must be >= {DEFAULT_ECLIPSE_POLL_SECONDS}s"
            )
        self.composite_url = composite_url
        self.state_path = Path(state_path) if state_path is not None else None
        self.metrics = metrics if metrics is not None else MetricsRecorder()
        self.fetcher = (
            fetcher
            if fetcher is not None
            else ConditionalFetcher(timeout=timeout, max_bytes=max_jar_bytes, metrics=self.metrics)
        )
        resolved_cache = (
            Path(cache_dir)
            if cache_dir is not None
            else (self.state_path.parent / ".cache" / "artifacts" if self.state_path else None)
        )
        self.cache = ArtifactCacheManager(resolved_cache) if resolved_cache is not None else None
        self._mem_snapshots: Dict[str, Dict[str, Any]] = {}
        self.now_fn = now_fn
        self.poll_interval_seconds = int(poll_interval_seconds)
        self.inspect_jar = bool(inspect_jar)
        self.max_jar_bytes = int(max_jar_bytes)
        self.max_uncompressed_bytes = int(max_uncompressed_bytes)
        self.last_health: Dict[str, Dict[str, Any]] = {}

    def _get(
        self,
        url: str,
        *,
        etag: str = "",
        last_modified: str = "",
        expected_fallback_statuses: Optional[Set[int]] = None,
    ) -> _NormalizedResponse:
        _validate_https_host(url)
        kwargs: Dict[str, Any] = {
            "etag": etag or None,
            "last_modified": last_modified or None,
            "headers": {"User-Agent": _USER_AGENT},
        }
        if expected_fallback_statuses is not None:
            kwargs["expected_fallback_statuses"] = expected_fallback_statuses
        raw_resp = self.fetcher.get_conditional(url, **kwargs)
        return _normalize_fetch_response(raw_resp, url)

    def _fetch_xml_or_jar(self, base_url: str, xml_name: str, jar_name: str) -> Tuple[bytes, int]:
        xml_url = urllib.parse.urljoin(base_url, xml_name)
        prev_fb = int(getattr(self.metrics, "fallback_events", 0) or 0)
        resp = self._get(xml_url, expected_fallback_statuses={404})
        if resp.status == 200 and not resp.truncated and resp.body:
            return resp.body, 0
        # Check expected 404 fallback BEFORE truncation so a 404 Content-Length header
        # never blocks falling back to content.jar / artifacts.jar.
        fb_events = 0
        if resp.status == 404 or resp.error_category == "expected_fallback":
            fb_events = 1
            if int(getattr(self.metrics, "fallback_events", 0) or 0) == prev_fb:
                if hasattr(self.metrics, "record_fallback"):
                    self.metrics.record_fallback()
                else:
                    self.metrics.fallback_events = prev_fb + 1
        elif resp.truncated:
            raise ValueError(f"Truncated response for {xml_url}")
        jar_url = urllib.parse.urljoin(base_url, jar_name)
        jar_resp = self._get(jar_url)
        if jar_resp.status == 200 and not jar_resp.truncated and jar_resp.body:
            return _extract_xml_from_jar(jar_resp.body, xml_name), fb_events
        raise ValueError(
            f"Unable to fetch {xml_name} ({resp.status}) or {jar_name} ({jar_resp.status})"
        )

    def _record_failure(
        self,
        src_state: Dict[str, Any],
        *,
        now: datetime,
        error_category: str,
        observed_version: str = "",
        truncated: bool = False,
        parse_error: str = "",
        auth_error: bool = False,
        metadata_check_ok: bool = False,
        deep_inspection_ok: Optional[bool] = None,
        deep_inspection_required: bool = False,
        fallback_events: int = 0,
        extra_anomalies: Optional[Sequence[str]] = None,
    ) -> None:
        src_state["last_attempted_check"] = _iso_utc(now)
        src_state["consecutive_failures"] = int(src_state.get("consecutive_failures") or 0) + 1
        src_state["error_category"] = error_category
        src_state["coverage_completeness"] = 0.0
        health = _make_health_record(
            src_state,
            now=now,
            ok=False,
            observed_version=observed_version,
            error_category=error_category,
            coverage_completeness=0.5 if (metadata_check_ok and deep_inspection_ok is False) else 0.0,
            poll_interval_seconds=self.poll_interval_seconds,
            truncated=truncated,
            parse_error=parse_error,
            auth_error=auth_error,
            expected_format="p2_xml",
            metadata_check_ok=metadata_check_ok,
            deep_inspection_ok=deep_inspection_ok,
            deep_inspection_required=deep_inspection_required,
            fallback_events=fallback_events,
            extra_anomalies=extra_anomalies,
        )
        src_state["coverage_completeness"] = float(health.get("coverage_completeness", 0.0))
        src_state["health"] = health
        self.last_health[SOURCE_ECLIPSE] = health

    def _record_success(
        self,
        src_state: Dict[str, Any],
        *,
        now: datetime,
        observed_version: str,
        meaningful_change: bool = False,
        result_count: Optional[int] = None,
        metadata_check_ok: bool = True,
        deep_inspection_ok: Optional[bool] = None,
        deep_inspection_required: bool = False,
        fallback_events: int = 0,
        error_category: str = "",
        extra_anomalies: Optional[Sequence[str]] = None,
    ) -> None:
        now_iso = _iso_utc(now)
        src_state["last_attempted_check"] = now_iso
        src_state["last_successful_check"] = now_iso
        if meaningful_change:
            src_state["last_meaningful_change"] = now_iso
        src_state["current_observed_version"] = observed_version
        src_state["consecutive_failures"] = 0
        src_state["error_category"] = error_category
        src_state["coverage_completeness"] = 1.0
        health = _make_health_record(
            src_state,
            now=now,
            ok=True,
            observed_version=observed_version,
            error_category=error_category,
            meaningful_change=meaningful_change,
            poll_interval_seconds=self.poll_interval_seconds,
            expected_format="p2_xml",
            observed_format="p2_xml",
            result_count=result_count,
            metadata_check_ok=metadata_check_ok,
            deep_inspection_ok=deep_inspection_ok,
            deep_inspection_required=deep_inspection_required,
            fallback_events=fallback_events,
            extra_anomalies=extra_anomalies,
        )
        src_state["coverage_completeness"] = float(health.get("coverage_completeness", 1.0))
        src_state["health"] = health
        self.last_health[SOURCE_ECLIPSE] = health

    def _scan_locked(self, *, respect_interval: bool = False) -> List[Dict[str, Any]]:
        now = _utc_now(self.now_fn)
        now_iso = _iso_utc(now)
        state = _load_state(self.state_path)
        _migrate_ext_state(state, self.cache, self._mem_snapshots)
        sources: Dict[str, Dict[str, Any]] = state.setdefault("sources", {})
        src_state = sources.setdefault(SOURCE_ECLIPSE, _default_source_state())
        if _should_skip_by_interval(src_state, now, self.poll_interval_seconds, respect_interval):
            self.metrics.downloads_skipped = getattr(self.metrics, "downloads_skipped", 0) + 1
            self.last_health[SOURCE_ECLIPSE] = dict(src_state.get("health") or {})
            return []

        try:
            comp_resp = self._get(
                self.composite_url,
                etag=str(src_state.get("etag") or ""),
                last_modified=str(src_state.get("last_modified") or ""),
            )
        except Exception as exc:
            self._record_failure(
                src_state,
                now=now,
                error_category="network_error",
                parse_error=f"{type(exc).__name__}: {exc}",
                metadata_check_ok=False,
            )
            _save_state(self.state_path, state)
            return []

        if comp_resp.not_modified:
            if not src_state.get("baseline_seeded"):
                self._record_failure(
                    src_state,
                    now=now,
                    error_category="missing_baseline_on_304",
                    metadata_check_ok=False,
                )
                _save_state(self.state_path, state)
                return []
            ptr = str(
                src_state.get("ast_cache_sha256")
                or (src_state.get("snapshot") or {}).get("ast_cache_sha256")
                or ""
            )
            cache_st = _check_ext_cache_status(self.cache, self._mem_snapshots, ptr)
            if cache_st in ("missing", "corrupted"):
                self._record_failure(
                    src_state,
                    now=now,
                    error_category=f"cache_{cache_st}",
                    observed_version=str(src_state.get("last_successfully_processed_version") or ""),
                    metadata_check_ok=True,
                    deep_inspection_ok=False,
                    deep_inspection_required=True,
                    extra_anomalies=[f"cache_{cache_st}"],
                )
                _save_state(self.state_path, state)
                return []
            self.metrics.downloads_skipped = getattr(self.metrics, "downloads_skipped", 0) + 1
            self._record_success(
                src_state,
                now=now,
                observed_version=str(src_state.get("last_successfully_processed_version") or ""),
                metadata_check_ok=True,
                deep_inspection_ok=None,
                deep_inspection_required=False,
            )
            _save_state(self.state_path, state)
            return []

        if comp_resp.status != 200 or comp_resp.truncated or comp_resp.error:
            self._record_failure(
                src_state,
                now=now,
                error_category=comp_resp.error_category or f"http_{comp_resp.status}",
                truncated=comp_resp.truncated,
                auth_error=comp_resp.status in (401, 403),
                metadata_check_ok=False,
            )
            _save_state(self.state_path, state)
            return []

        try:
            comp = _parse_eclipse_composite(comp_resp.body, self.composite_url)
        except (ET.ParseError, ValueError) as exc:
            self._record_failure(
                src_state,
                now=now,
                error_category="parse_error",
                parse_error=f"{type(exc).__name__}: {exc}",
                metadata_check_ok=False,
            )
            _save_state(self.state_path, state)
            return []

        rc_dir = comp["rc_dir"]
        p2_ts = comp["p2_timestamp"]
        child_url = comp["child_url"]
        old_compact = src_state.get("snapshot") if isinstance(src_state.get("snapshot"), dict) else {}
        seeded = bool(src_state.get("baseline_seeded"))
        existing_ptr = str(
            src_state.get("ast_cache_sha256") or old_compact.get("ast_cache_sha256") or ""
        )
        existing_cache_st = _check_ext_cache_status(self.cache, self._mem_snapshots, existing_ptr)

        if (
            seeded
            and old_compact.get("rc_dir") == rc_dir
            and old_compact.get("p2_timestamp") == p2_ts
            and old_compact.get("child_url") == child_url
            and existing_cache_st in ("ok", "empty")
        ):
            self.metrics.downloads_skipped = getattr(self.metrics, "downloads_skipped", 0) + 1
            if comp_resp.etag:
                src_state["etag"] = comp_resp.etag
            if comp_resp.last_modified:
                src_state["last_modified"] = comp_resp.last_modified
            self._record_success(
                src_state,
                now=now,
                observed_version=str(src_state.get("last_successfully_processed_version") or rc_dir),
                metadata_check_ok=True,
                deep_inspection_ok=None,
                deep_inspection_required=False,
            )
            _save_state(self.state_path, state)
            return []

        needs_cache_heal = (
            seeded
            and old_compact.get("rc_dir") == rc_dir
            and old_compact.get("p2_timestamp") == p2_ts
            and old_compact.get("child_url") == child_url
            and existing_cache_st in ("missing", "corrupted")
        )

        # Fetch child content.xml (or expected 404 fallback -> content.jar)
        run_start_fb = int(getattr(self.metrics, "fallback_events", 0) or 0)
        fallback_events = 0

        def _fb_total() -> int:
            return max(
                fallback_events,
                int(getattr(self.metrics, "fallback_events", 0) or 0) - run_start_fb,
            )

        try:
            content_raw, fb = self._fetch_xml_or_jar(child_url, "content.xml", "content.jar")
            fallback_events += fb
            content = _parse_eclipse_content_xml(content_raw)
        except Exception as exc:
            # IMPORTANT: preserve prior composite ETag/Last-Modified so next poll retries child!
            self._record_failure(
                src_state,
                now=now,
                error_category="parse_error" if isinstance(exc, ET.ParseError) else "child_fetch_error",
                observed_version=rc_dir,
                parse_error=f"{type(exc).__name__}: {exc}",
                metadata_check_ok=True,
                deep_inspection_ok=False,
                deep_inspection_required=True,
                fallback_events=_fb_total(),
            )
            _save_state(self.state_path, state)
            return []

        # Optionally fetch artifacts.xml (or expected 404 fallback -> artifacts.jar)
        artifacts: List[Dict[str, str]] = []
        try:
            art_raw, fb2 = self._fetch_xml_or_jar(child_url, "artifacts.xml", "artifacts.jar")
            fallback_events += fb2
            artifacts = _parse_eclipse_artifacts_xml(art_raw, child_url)
        except Exception:
            fallback_events = _fb_total()
            artifacts = []

        # Pick canonical plugin version from bundle/feature units
        plugin_version = ""
        for u in content["units"]:
            if u["id"] == "com.google.agy.eclipse" or u["id"].endswith(".eclipse"):
                plugin_version = u["version"]
                break
        if not plugin_version:
            plugin_version = content["units"][0]["version"] if content["units"] else rc_dir
        ver_token = f"{plugin_version}|{rc_dir}"

        jar_snapshot: Dict[str, Any] = {}
        jar_sha = ""
        if self.inspect_jar and artifacts:
            bundle_arts = [a for a in artifacts if a["classifier"] == "osgi.bundle"]
            target_art = bundle_arts[0] if bundle_arts else artifacts[0]
            try:
                jar_resp = self._get(target_art["jar_url"])
                if (
                    jar_resp.status != 200
                    or jar_resp.truncated
                    or not jar_resp.body
                    or len(jar_resp.body) > self.max_jar_bytes
                ):
                    self._record_failure(
                        src_state,
                        now=now,
                        error_category=jar_resp.error_category
                        or ("size_limit_exceeded" if len(jar_resp.body) > self.max_jar_bytes else "jar_download_failed"),
                        observed_version=ver_token,
                        truncated=jar_resp.truncated or not jar_resp.body or len(jar_resp.body) > self.max_jar_bytes,
                        metadata_check_ok=True,
                        deep_inspection_ok=False,
                        deep_inspection_required=True,
                        fallback_events=fallback_events,
                    )
                    _save_state(self.state_path, state)
                    return []
                jar_snapshot = _inspect_zip_recursive(
                    jar_resp.body,
                    archive_name=f"{target_art['id']}_{target_art['version']}.jar",
                    version=target_art["version"],
                    max_uncompressed_bytes=self.max_uncompressed_bytes,
                    inspect_nested=True,
                )
                jar_sha = jar_snapshot["sha256"]
                if self.cache is not None:
                    self.cache.put(
                        jar_resp.body,
                        meta={"source": SOURCE_ECLIPSE, "version": target_art["version"]},
                    )
            except Exception as exc:
                self._record_failure(
                    src_state,
                    now=now,
                    error_category="jar_inspect_error",
                    observed_version=ver_token,
                    parse_error=f"{type(exc).__name__}: {exc}",
                    metadata_check_ok=True,
                    deep_inspection_ok=False,
                    deep_inspection_required=True,
                    fallback_events=fallback_events,
                )
                _save_state(self.state_path, state)
                return []

        rc_ts_iso = ""
        if p2_ts.isdigit() and int(p2_ts) > 0:
            rc_ts_iso = _iso_utc(datetime.fromtimestamp(int(p2_ts) / 1000.0, tz=timezone.utc))

        snapshot: Dict[str, Any] = {
            "rc_dir": rc_dir,
            "child_url": child_url,
            "p2_timestamp": p2_ts,
            "child_p2_timestamp": content["p2_timestamp"],
            "plugin_version": plugin_version,
            "units": content["units"],
            "artifacts": artifacts,
            "sha256": jar_sha or _sha256_hex(content_raw),
            "byte_size": jar_snapshot.get("byte_size", len(content_raw)),
            "member_count": jar_snapshot.get("member_count", 0),
            "nested_archives": jar_snapshot.get("nested_archives", []),
            "commands": jar_snapshot.get("commands", []),
            "settings": jar_snapshot.get("settings", []),
            "models": jar_snapshot.get("models", []),
            "model_enums": jar_snapshot.get("model_enums", []),
            "config_messages": jar_snapshot.get("config_messages", []),
            "feature_flags": jar_snapshot.get("feature_flags", []),
            "backend_urls": jar_snapshot.get("backend_urls", []),
            "protos": jar_snapshot.get("protos", {}),
            "proto_count": jar_snapshot.get("proto_count", 0),
            "package_meta": jar_snapshot.get("package_meta", {}),
        }

        old_full, old_cache_status = _load_ext_snapshot(
            self.cache, self._mem_snapshots, src_state
        )
        compact_snap, ast_ptr = _store_ext_snapshot(
            self.cache,
            self._mem_snapshots,
            snapshot,
            meta={"source": SOURCE_ECLIPSE, "version": plugin_version, "rc_dir": rc_dir},
        )

        if not seeded or needs_cache_heal:
            if should_advance_baseline(ok=True, complete=True, truncated=False):
                src_state["last_successfully_processed_version"] = ver_token
                src_state["last_timestamp"] = rc_ts_iso
                src_state["last_sha256"] = snapshot["sha256"]
                src_state["ast_cache_sha256"] = ast_ptr
                src_state["snapshot"] = compact_snap
                if comp_resp.etag:
                    src_state["etag"] = comp_resp.etag
                if comp_resp.last_modified:
                    src_state["last_modified"] = comp_resp.last_modified
                src_state["baseline_seeded"] = True
            self._record_success(
                src_state,
                now=now,
                observed_version=ver_token,
                meaningful_change=False,
                result_count=len(content["units"]),
                metadata_check_ok=True,
                deep_inspection_ok=True,
                deep_inspection_required=True,
                fallback_events=fallback_events,
            )
            _save_state(self.state_path, state)
            return []

        old_ver = str(old_compact.get("plugin_version") or src_state.get("last_successfully_processed_version") or "")
        if old_cache_status in ("missing", "corrupted") or old_full is None:
            diff: Dict[str, Any] = {
                "field_diffs": {},
                "proto_diff": {},
                "structured_diff": {},
                "is_metadata_only_change": True,
                "baseline_cache_status": old_cache_status,
                "cache_rebuilt": True,
            }
            classifications = [
                {
                    "identifier": "cache_rebuilt",
                    "kind": "metadata",
                    "classification": "metadata_only_update",
                    "should_alert_new_model": False,
                    "reason": f"Prior AST cache was {old_cache_status}; rebuilt baseline cleanly.",
                }
            ]
            alert_new_model = False
        else:
            diff = _diff_extension_snapshots(old_full, snapshot)
            if old_full.get("rc_dir") != rc_dir or old_full.get("plugin_version") != plugin_version:
                diff["rc_dir_changed"] = {"old": old_full.get("rc_dir", ""), "new": rc_dir}
                diff["is_metadata_only_change"] = False
            classifications, alert_new_model = _classify_added_identifiers(diff, source=SOURCE_ECLIPSE)

        card = _format_update_card(
            card_id=f"eclipse-{snapshot['sha256'][:16]}",
            source_key=SOURCE_ECLIPSE,
            marketplace_label="Eclipse p2",
            extension_id="com.google.agy.eclipse",
            old_version=old_ver,
            new_version=plugin_version,
            published_at=rc_ts_iso,
            observed_at=now_iso,
            sha256=snapshot["sha256"],
            marketplaces=["eclipse_p2"],
            snapshot=snapshot,
            diff=diff,
            classifications=classifications,
            should_alert_new_model=alert_new_model,
            download_url=child_url,
        )
        card["rc_dir"] = rc_dir
        card["p2_timestamp"] = p2_ts
        if old_cache_status in ("missing", "corrupted"):
            card["cache_rebuilt"] = True
            card["baseline_cache_status"] = old_cache_status

        if should_advance_baseline(ok=True, complete=True, truncated=False):
            src_state["last_successfully_processed_version"] = ver_token
            src_state["last_timestamp"] = rc_ts_iso
            src_state["last_sha256"] = snapshot["sha256"]
            src_state["ast_cache_sha256"] = ast_ptr
            src_state["snapshot"] = compact_snap
            if comp_resp.etag:
                src_state["etag"] = comp_resp.etag
            if comp_resp.last_modified:
                src_state["last_modified"] = comp_resp.last_modified
            src_state["baseline_seeded"] = True
        degraded_cache = old_cache_status in ("missing", "corrupted")
        self._record_success(
            src_state,
            now=now,
            observed_version=ver_token,
            meaningful_change=(not degraded_cache) and (not bool(diff.get("is_metadata_only_change"))),
            result_count=len(content["units"]),
            metadata_check_ok=True,
            deep_inspection_ok=False if degraded_cache else True,
            deep_inspection_required=True,
            fallback_events=fallback_events,
            error_category=f"cache_{old_cache_status}" if degraded_cache else "",
            extra_anomalies=[f"cache_{old_cache_status}"] if degraded_cache else None,
        )
        _save_state(self.state_path, state)
        return [card]

    def scan(self, *, respect_interval: bool = False) -> List[Dict[str, Any]]:
        if self.state_path is not None:
            with scan_overlap_lock(self.state_path, scope="antigravity_eclipse"):
                return self._scan_locked(respect_interval=respect_interval)
        return self._scan_locked(respect_interval=respect_interval)


__all__ = [
    "AntigravityExtensionsScanner",
    "AntigravityJetBrainsScanner",
    "AntigravityEclipseScanner",
    "VS_MARKETPLACE_QUERY_URL",
    "VSCODE_EXTENSION_ID",
    "VISUAL_STUDIO_EXTENSION_ID",
    "OPENVSX_API_URL",
    "JETBRAINS_PLUGIN_IDS",
    "ECLIPSE_COMPOSITE_URL",
    "SOURCE_VSCODE",
    "SOURCE_OPENVSX",
    "SOURCE_VISUAL_STUDIO",
    "SOURCE_ECLIPSE",
]
