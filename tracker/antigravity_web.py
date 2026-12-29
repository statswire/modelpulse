"""IMP-12 scanner for the unauthenticated public Antigravity Web Boq shell.

Monitors ONLY the unauthenticated public HTML shell at
`https://antigravity.google.com/` to extract:
- `cfb2h` Boq build label (`boq_antigravity-external-web_*`)
- Public `www.gstatic.com/_/mss/boq-jetski/_/js/.../m=_b` JS bundle URL

STRICT SECURITY & EPISTEMOLOGY BOUNDARIES:
- NEVER sends cookies, authorization headers, or API keys.
- NEVER follows redirects to login/SSO hosts (`accounts.google.com`, OAuth,
  signin/login paths) or attempts to bypass authentication.
- Conditional `ETag` / `If-Modified-Since` requests; skips downloading and
  parsing `m=_b` whenever `cfb2h` and bundle URL are unchanged.
- On change (or initial silent baseline seed), decodes base64
  `FileDescriptorProto` blobs via `tracker.artifact_extractor`, diffs
  structured definitions (messages, fields, enums, models, policies, flags),
  and explicitly labels each finding as `public_interface` vs
  `staged_development_reference` with Protocol v1.1 `A5` caveats (schema
  presence != runtime serving!).
- Never advances baseline or HTTP validators on failure, auth gate, malformed
  HTML, or truncated `m=_b` download.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import html as html_mod
import json
from pathlib import Path
import re
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple
import urllib.parse

from tracker.artifact_extractor import (
    ArtifactCacheManager,
    ConditionalFetcher,
    MetricsRecorder,
    diff_artifact_snapshots,
    diff_proto_asts,
    extract_base64_js_protos,
    extract_structured_artifact_snapshot,
    scan_overlap_lock,
)
from tracker.discovery_classifier import (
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
# Constants & Safety Allowlists
# ---------------------------------------------------------------------------

ANTIGRAVITY_WEB_URL = "https://antigravity.google.com/"
SOURCE_ANTIGRAVITY_WEB = "antigravity_web_boq"
DEFAULT_WEB_POLL_SECONDS = 86400  # Daily conditional poll
DEFAULT_MAX_HTML_BYTES = 2 * 1024 * 1024
DEFAULT_MAX_BUNDLE_BYTES = 32 * 1024 * 1024

_ALLOWED_SHELL_HOST = "antigravity.google.com"
_ALLOWED_BUNDLE_HOST = "www.gstatic.com"
_AUTH_REDIRECT_HOSTS = ("accounts.google.com", "login.google.com", "signin.google.com")
_AUTH_PATH_HINTS = ("/servicelogin", "/oauth", "/signin", "/login", "/accounts/")
_FORBIDDEN_AUTH_HEADERS = ("authorization", "cookie", "x-api-key", "x-goog-api-key")

_CFB2H_RE = re.compile(r'"cfb2h"\s*:\s*"(boq_[A-Za-z0-9_.\-]{4,120})"')
_CFB2H_FALLBACK_RE = re.compile(r'"cfb2h"\s*:\s*"([A-Za-z0-9_.\-]{6,120})"')
_BOQ_MB_URL_RE = re.compile(
    r"https://www\.gstatic\.com/_/mss/boq-jetski/_/js/[^\"'\s<>\\]*?/m=_b(?=[/\"'&\s<>]|$)"
)
_FLAG_RE = re.compile(
    r"\b(?:enable|disable|allow|force|experiment|feature|flag)[_\-][a-z0-9][a-z0-9_\-]{3,56}\b",
    re.IGNORECASE,
)
_MODEL_ENUM_RE = re.compile(r"\bMODEL_[A-Z0-9_]{3,64}\b")
_MODEL_ID_RE = re.compile(
    r"\b(?:gemini-[a-z0-9][a-z0-9.\-]{1,48}|claude-[a-z0-9][a-z0-9.\-]{1,48}"
    r"|gpt-[a-z0-9][a-z0-9.\-]{1,48})\b",
    re.IGNORECASE,
)
_STAGED_MARKER_RE = re.compile(
    r"(?:PLACEHOLDER|_NEXT\b|_STAGED|_INTERNAL|_DOGFOOD|_EXPERIMENTAL|_CANARY|_ALPHA|_BETA|_DRAFT|_DEV\b|_PREVIEW|FALLBACK|POLICY|QUOTA)",
    re.IGNORECASE,
)
_LOGIN_HTML_RE = re.compile(
    r"(?:<form[^>]+action=[\"'][^\"']*(?:ServiceLogin|signin|oauth)|<input[^>]+name=[\"'](?:identifier|Passwd)[\"'])",
    re.IGNORECASE,
)

_USER_AGENT = "ModelPulse/1.0 (+https://github.com/statswire/modelpulse)"
_RUNTIME_CAVEAT = (
    "Schema/descriptor presence in unauthenticated Boq web JS does not prove "
    "runtime serving, model routing, or public availability (A5)."
)


# ---------------------------------------------------------------------------
# Helpers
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
    if isinstance(raw_headers, dict) or hasattr(raw_headers, "items"):
        return {str(k): str(v) for k, v in raw_headers.items()}
    return {}


def _is_truncated(body: bytes, headers: Dict[str, str], flagged: bool = False) -> bool:
    if flagged:
        return True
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


def _normalize_response(resp: Any, requested_url: str) -> _NormalizedResponse:
    status = int(getattr(resp, "status", getattr(resp, "status_code", 0)) or 0)
    raw = getattr(resp, "body", getattr(resp, "content", b""))
    if isinstance(raw, str):
        body = raw.encode("utf-8", errors="replace")
    elif isinstance(raw, (bytes, bytearray)):
        body = bytes(raw)
    else:
        body = b""
    headers = _normalize_headers(getattr(resp, "headers", None))
    etag = str(getattr(resp, "etag", "") or _header_get(headers, "ETag")).strip()
    last_mod = str(
        getattr(resp, "last_modified", "") or _header_get(headers, "Last-Modified")
    ).strip()
    not_mod = bool(getattr(resp, "not_modified", status == 304))
    truncated = _is_truncated(body, headers, bool(getattr(resp, "truncated", False)))
    error = str(getattr(resp, "error", "") or "").strip()
    error_category = str(getattr(resp, "error_category", "") or "").strip()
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


def _is_auth_redirect_url(url: str) -> bool:
    parsed = urllib.parse.urlsplit(url)
    host = (parsed.hostname or "").lower()
    path = (parsed.path or "").lower()
    if any(host == h or host.endswith(f".{h}") for h in _AUTH_REDIRECT_HOSTS):
        return True
    if any(hint in path for hint in _AUTH_PATH_HINTS):
        return True
    return False


def _validate_shell_url(url: str) -> None:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() != "https":
        raise ValueError(f"Non-HTTPS shell URL rejected: {url}")
    host = (parsed.hostname or "").lower()
    if host != _ALLOWED_SHELL_HOST:
        raise ValueError(f"Unexpected web shell host rejected: {host}")
    if _is_auth_redirect_url(url):
        raise ValueError(f"Authenticated route rejected: {url}")
    if parsed.path not in ("", "/"):
        raise ValueError(f"Only unauthenticated root shell '/' is allowed, got: {parsed.path}")


def _validate_bundle_url(url: str) -> None:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() != "https":
        raise ValueError(f"Non-HTTPS bundle URL rejected: {url}")
    host = (parsed.hostname or "").lower()
    if host != _ALLOWED_BUNDLE_HOST:
        raise ValueError(f"Unexpected bundle host rejected: {host}")
    if "/boq-jetski/" not in parsed.path or not parsed.path.endswith("/m=_b"):
        raise ValueError(f"Bundle URL must be a public boq-jetski m=_b asset: {url}")


def _sanitize_unauthenticated_headers(headers: Optional[Dict[str, str]]) -> Dict[str, str]:
    clean = {"User-Agent": _USER_AGENT}
    if headers:
        for k, v in headers.items():
            if k.lower() in _FORBIDDEN_AUTH_HEADERS:
                continue
            clean[k] = v
    return clean


def extract_boq_shell_metadata(html_bytes: bytes) -> Dict[str, str]:
    """Extract `cfb2h` build label and public `boq-jetski` `m=_b` URL from HTML."""
    if not html_bytes or not html_bytes.strip():
        raise ValueError("Empty HTML shell")
    text = html_bytes.decode("utf-8", errors="replace")
    if _LOGIN_HTML_RE.search(text):
        raise ValueError("auth_gate_html_detected")

    m_label = _CFB2H_RE.search(text) or _CFB2H_FALLBACK_RE.search(text)
    if not m_label:
        raise ValueError("Missing cfb2h build label in HTML shell")
    cfb2h = m_label.group(1).strip()

    # Unescape JSON forward slashes & HTML entities on a copy to match escaped script tags cleanly
    normalized = html_mod.unescape(text).replace(r"\/", "/").replace(r"\u002f", "/")
    m_url = _BOQ_MB_URL_RE.search(normalized)
    if not m_url:
        raise ValueError("Missing public boq-jetski m=_b JS bundle URL in HTML shell")
    bundle_url = m_url.group(0).strip()
    _validate_bundle_url(bundle_url)
    return {"cfb2h": cfb2h, "bundle_url": bundle_url}


def _looks_like_error_html(body: bytes) -> bool:
    head = body[:512].lstrip().lower()
    return head.startswith((b"<!doctype html", b"<html", b"<?xml"))


def _canonical_proto_ast(protos: Dict[str, Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    """Keep canonical JSON-native FileDescriptorProto AST shape for `diff_proto_asts`."""
    return {
        str(fname): json.loads(
            json.dumps({k: v for k, v in p.items() if k not in ("_offset",)})
        )
        for fname, p in sorted((protos or {}).items())
        if isinstance(p, dict)
    }


def _label_reference_scope(identifier: str, *, kind: str, classification: str) -> str:
    """Explicitly distinguish public interface refs from staged dev references (A5)."""
    if classification in ("staged_feature", "configuration_enum", "historical_identifier"):
        return "staged_development_reference"
    if kind in ("policy", "model_enum", "field", "feature_flag"):
        if _STAGED_MARKER_RE.search(identifier):
            return "staged_development_reference"
    if _STAGED_MARKER_RE.search(identifier):
        return "staged_development_reference"
    if kind in ("message", "public_setting", "command"):
        return "public_interface"
    if classification in ("confirmed_public_release", "newly_documented_feature"):
        return "public_interface"
    return "staged_development_reference"


def _extract_web_bundle_snapshot(bundle_bytes: bytes, *, cfb2h: str, bundle_url: str) -> Dict[str, Any]:
    if not bundle_bytes:
        raise ValueError("Empty Boq JS bundle")
    if _looks_like_error_html(bundle_bytes):
        raise ValueError("Boq bundle returned HTML/XML instead of JavaScript")

    text = bundle_bytes.decode("utf-8", errors="replace")
    protos_raw = extract_base64_js_protos(text)
    if not isinstance(protos_raw, dict):
        raise ValueError("extract_base64_js_protos returned unexpected type")
    protos = _canonical_proto_ast(protos_raw)

    messages: Set[str] = set()
    fields: Set[str] = set()
    enums: Set[str] = set()
    enum_values: Set[str] = set()
    policies: Set[str] = set()
    model_enums: Set[str] = set()
    models: Set[str] = set()
    flags: Set[str] = set()

    def _visit_enum(fname: str, prefix: str, enum_def: Dict[str, Any]) -> None:
        ename = str(enum_def.get("name") or "")
        if not ename:
            return
        full = f"{prefix}.{ename}" if prefix else ename
        fq_enum = f"{fname}:{full}"
        enums.add(fq_enum)
        for item in enum_def.get("values") or []:
            if isinstance(item, (list, tuple)) and len(item) == 2:
                ev = str(item[1])
                enum_values.add(f"{fq_enum}.{ev}")
                if ev.startswith("MODEL_"):
                    model_enums.add(ev)

    def _visit_msg(fname: str, prefix: str, msg_def: Dict[str, Any]) -> None:
        mname = str(msg_def.get("name") or "")
        if not mname:
            return
        full = f"{prefix}.{mname}" if prefix else mname
        fq_msg = f"{fname}:{full}"
        messages.add(fq_msg)
        if any(tok in mname for tok in ("Policy", "Fallback", "Quota", "Config")):
            policies.add(fq_msg)
        for fobj in msg_def.get("fields") or []:
            if isinstance(fobj, dict) and fobj.get("name"):
                fl = str(fobj["name"])
                fields.add(f"{fq_msg}.{fl}")
                if any(tok in fl.lower() for tok in ("fallback", "quota", "model", "policy")):
                    policies.add(f"{fq_msg}.{fl}")
        for ne in msg_def.get("enums") or []:
            if isinstance(ne, dict):
                _visit_enum(fname, full, ne)
        for nm in msg_def.get("nested") or []:
            if isinstance(nm, dict):
                _visit_msg(fname, full, nm)

    for fname, pdef in protos.items():
        for e in pdef.get("enums") or []:
            if isinstance(e, dict):
                _visit_enum(fname, "", e)
        for m in pdef.get("messages") or []:
            if isinstance(m, dict):
                _visit_msg(fname, "", m)

    for ev in _MODEL_ENUM_RE.findall(text):
        model_enums.add(ev)
    for mid in _MODEL_ID_RE.findall(text):
        models.add(mid.lower())
    for fl in _FLAG_RE.findall(text):
        flags.add(fl.lower())

    try:
        struct_snap = extract_structured_artifact_snapshot(
            bundle_bytes, name="boq-jetski-m_b", version=cfb2h, is_js=True
        )
        if isinstance(struct_snap, dict):
            models.update(str(x) for x in struct_snap.get("models") or ())
            model_enums.update(str(x) for x in struct_snap.get("model_enums") or ())
            policies.update(str(x) for x in struct_snap.get("config_messages") or ())
    except Exception:
        struct_snap = {}

    return {
        "cfb2h": cfb2h,
        "bundle_url": bundle_url,
        "bundle_sha256": _sha256_hex(bundle_bytes),
        "bundle_bytes": len(bundle_bytes),
        "proto_count": len(protos),
        "protos": protos,
        "messages": sorted(messages),
        "fields": sorted(fields),
        "enums": sorted(enums),
        "enum_values": sorted(enum_values),
        "policies": sorted(policies),
        "models": sorted(models),
        "model_enums": sorted(model_enums),
        "feature_flags": sorted(flags),
    }


def _diff_web_snapshots(
    old_snap: Dict[str, Any], new_snap: Dict[str, Any]
) -> Tuple[Dict[str, Any], List[Dict[str, Any]], bool]:
    sections = (
        ("messages", "message"),
        ("fields", "field"),
        ("enums", "enum"),
        ("enum_values", "enum_value"),
        ("policies", "policy"),
        ("models", "model"),
        ("model_enums", "model_enum"),
        ("feature_flags", "feature_flag"),
    )
    field_diffs: Dict[str, Dict[str, List[str]]] = {}
    labeled_findings: List[Dict[str, Any]] = []
    has_meaningful_delta = False
    should_alert_new_model = False

    for key, kind in sections:
        old_set = set(old_snap.get(key) or ())
        new_set = set(new_snap.get(key) or ())
        added = sorted(new_set - old_set)
        removed = sorted(old_set - new_set)
        if added or removed:
            field_diffs[key] = {"added": added, "removed": removed}
            has_meaningful_delta = True
        for item in added:
            token = item.split(":")[-1].split(".")[-1]
            is_enum = kind in ("model_enum", "enum", "enum_value") or token.startswith("MODEL_")
            cls_res = classify_discovery(
                token,
                context=f"antigravity_web_boq {key}",
                source=SOURCE_ANTIGRAVITY_WEB,
                is_proto_enum=is_enum,
            )
            cls_name = str(cls_res.get("classification") or "staged_feature")
            suppressed = should_suppress_new_model_alert(cls_name)
            scope = _label_reference_scope(item, kind=kind, classification=cls_name)
            if kind == "model" and cls_res.get("should_alert_new_model") and not suppressed:
                # Web bundle schema refs still carry A5 caveat, never unlabelled runtime claim
                should_alert_new_model = True
            labeled_findings.append(
                {
                    "identifier": item,
                    "kind": kind,
                    "classification": cls_name,
                    "reference_scope": scope,
                    "schema_only": True,
                    "should_alert_new_model": bool(cls_res.get("should_alert_new_model"))
                    and not suppressed,
                    "reason": str(cls_res.get("reason") or ""),
                }
            )

    old_protos = old_snap.get("protos") or {}
    new_protos = new_snap.get("protos") or {}
    proto_diff = diff_proto_asts(old_protos, new_protos) if (old_protos or new_protos) else {}
    if isinstance(proto_diff, dict) and proto_diff.get("has_changes"):
        has_meaningful_delta = True
    try:
        struct_diff = diff_artifact_snapshots(old_snap, new_snap)
    except Exception:
        struct_diff = {}

    is_metadata_only = not has_meaningful_delta
    if not labeled_findings and is_metadata_only:
        labeled_findings.append(
            {
                "identifier": new_snap.get("cfb2h", ""),
                "kind": "build_label",
                "classification": "metadata_only_update",
                "reference_scope": "public_interface",
                "schema_only": True,
                "should_alert_new_model": False,
                "reason": "Boq build label or bundle URL changed without structured schema deltas.",
            }
        )

    diff = {
        "field_diffs": field_diffs,
        "proto_diff": proto_diff,
        "structured_diff": struct_diff,
        "is_metadata_only_change": is_metadata_only,
    }
    return diff, labeled_findings, should_alert_new_model


_HEAVY_WEB_KEYS = frozenset({
    "protos",
    "messages",
    "fields",
    "enums",
    "enum_values",
    "policies",
    "models",
    "model_enums",
    "feature_flags",
})


def _compact_web_snapshot(
    snapshot: Dict[str, Any],
    *,
    ast_cache_sha256: str = "",
    raw_bytes: int = 0,
    gz_bytes: int = 0,
) -> Dict[str, Any]:
    """Compact (<1 KB) web bundle metadata with pointer to compressed `.cache/` AST."""
    return {
        "cfb2h": str(snapshot.get("cfb2h") or ""),
        "bundle_url": str(snapshot.get("bundle_url") or ""),
        "bundle_sha256": str(snapshot.get("bundle_sha256") or ""),
        "bundle_bytes": int(snapshot.get("bundle_bytes") or 0),
        "proto_count": int(snapshot.get("proto_count") or 0),
        "messages_count": int(
            snapshot.get("messages_count")
            if "messages_count" in snapshot
            else len(snapshot.get("messages") or ())
        ),
        "fields_count": int(
            snapshot.get("fields_count")
            if "fields_count" in snapshot
            else len(snapshot.get("fields") or ())
        ),
        "enums_count": int(
            snapshot.get("enums_count")
            if "enums_count" in snapshot
            else len(snapshot.get("enums") or ())
        ),
        "enum_values_count": int(
            snapshot.get("enum_values_count")
            if "enum_values_count" in snapshot
            else len(snapshot.get("enum_values") or ())
        ),
        "policies_count": int(
            snapshot.get("policies_count")
            if "policies_count" in snapshot
            else len(snapshot.get("policies") or ())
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
        "feature_flags_count": int(
            snapshot.get("feature_flags_count")
            if "feature_flags_count" in snapshot
            else len(snapshot.get("feature_flags") or ())
        ),
        "ast_cache_sha256": ast_cache_sha256 or str(snapshot.get("ast_cache_sha256") or ""),
        "ast_cache_raw_bytes": int(raw_bytes or snapshot.get("ast_cache_raw_bytes") or 0),
        "ast_cache_gz_bytes": int(gz_bytes or snapshot.get("ast_cache_gz_bytes") or 0),
    }


def _store_web_snapshot(
    cache: Optional[ArtifactCacheManager],
    mem_cache: Dict[str, Dict[str, Any]],
    snapshot: Dict[str, Any],
    *,
    meta: Optional[Dict[str, Any]] = None,
) -> Tuple[Dict[str, Any], str]:
    if cache is not None:
        info = cache.put_json_gz(snapshot, meta=meta)
        ptr = str(info["sha256"])
        return (
            _compact_web_snapshot(
                snapshot,
                ast_cache_sha256=ptr,
                raw_bytes=int(info.get("raw_bytes") or 0),
                gz_bytes=int(info.get("gz_bytes") or 0),
            ),
            ptr,
        )
    raw = json.dumps(snapshot, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ptr = _sha256_hex(raw)
    mem_cache[ptr] = json.loads(raw.decode("utf-8"))
    return (
        _compact_web_snapshot(snapshot, ast_cache_sha256=ptr, raw_bytes=len(raw), gz_bytes=len(raw)),
        ptr,
    )


def _check_web_cache_status(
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


def _load_web_snapshot(
    cache: Optional[ArtifactCacheManager],
    mem_cache: Dict[str, Dict[str, Any]],
    src_state: Dict[str, Any],
) -> Tuple[Optional[Dict[str, Any]], str]:
    snap = src_state.get("snapshot") if isinstance(src_state.get("snapshot"), dict) else {}
    if snap and any(k in snap for k in _HEAVY_WEB_KEYS):
        return snap, "ok"
    ptr = str(src_state.get("ast_cache_sha256") or snap.get("ast_cache_sha256") or "")
    if not ptr:
        return None, "empty"
    if cache is not None:
        st = _check_web_cache_status(cache, mem_cache, ptr)
        if st != "ok":
            return None, st
        loaded = cache.get_json_gz(ptr)
        if not isinstance(loaded, dict):
            post_st = _check_web_cache_status(cache, mem_cache, ptr)
            return None, post_st if post_st != "ok" else "corrupted"
        return loaded, "ok"
    loaded = mem_cache.get(ptr)
    if isinstance(loaded, dict):
        return loaded, "ok"
    return None, "missing"


def _migrate_web_state(
    state: Dict[str, Any],
    cache: Optional[ArtifactCacheManager],
    mem_cache: Dict[str, Dict[str, Any]],
) -> bool:
    migrated = False
    for source_key, src_state in (state.get("sources") or {}).items():
        if not isinstance(src_state, dict):
            continue
        snap = src_state.get("snapshot")
        if isinstance(snap, dict) and any(k in snap for k in _HEAVY_WEB_KEYS):
            compact, ptr = _store_web_snapshot(
                cache,
                mem_cache,
                snap,
                meta={"source": source_key, "migrated_from_inline": True},
            )
            src_state["snapshot"] = compact
            src_state["ast_cache_sha256"] = ptr
            migrated = True
    return migrated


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
        "cfb2h": "",
        "bundle_url": "",
        "bundle_sha256": "",
        "bundle_bytes": 0,
        "ast_cache_sha256": "",
        "snapshot": {},
        "health": {},
        "baseline_seeded": False,
    }


def _load_state(state_path: Optional[Path]) -> Dict[str, Any]:
    if state_path is None or not state_path.is_file():
        return {"sources": {}}
    parsed = json.loads(state_path.read_text(encoding="utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("web scanner state root must be a dict")
    parsed.setdefault("sources", {})
    return parsed


def _save_state(state_path: Optional[Path], state: Dict[str, Any]) -> None:
    if state_path is None:
        return
    replace_text(state_path, json.dumps(state, indent=2, sort_keys=True))


# ---------------------------------------------------------------------------
# IMP-12 Scanner
# ---------------------------------------------------------------------------


class AntigravityWebScanner:
    """Monitors unauthenticated `https://antigravity.google.com/` Boq `m=_b`."""

    def __init__(
        self,
        *,
        shell_url: str = ANTIGRAVITY_WEB_URL,
        state_path: Optional[Path] = None,
        cache_dir: Optional[Path] = None,
        fetcher: Optional[Any] = None,
        metrics: Optional[MetricsRecorder] = None,
        now_fn: Optional[Callable[[], datetime]] = None,
        poll_interval_seconds: int = DEFAULT_WEB_POLL_SECONDS,
        max_html_bytes: int = DEFAULT_MAX_HTML_BYTES,
        max_bundle_bytes: int = DEFAULT_MAX_BUNDLE_BYTES,
        timeout: float = 30.0,
    ) -> None:
        _validate_shell_url(shell_url)
        self.shell_url = shell_url
        self.state_path = Path(state_path) if state_path is not None else None
        self.metrics = metrics if metrics is not None else MetricsRecorder()
        self.fetcher = (
            fetcher
            if fetcher is not None
            else ConditionalFetcher(timeout=timeout, max_bytes=max_bundle_bytes, metrics=self.metrics)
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
        self.max_html_bytes = int(max_html_bytes)
        self.max_bundle_bytes = int(max_bundle_bytes)
        self.last_health: Dict[str, Dict[str, Any]] = {}

    def _get_unauth(
        self, url: str, *, etag: str = "", last_modified: str = "", headers: Optional[Dict[str, str]] = None
    ) -> _NormalizedResponse:
        clean_headers = _sanitize_unauthenticated_headers(headers)
        raw_resp = self.fetcher.get_conditional(
            url,
            etag=etag or None,
            last_modified=last_modified or None,
            headers=clean_headers,
        )
        return _normalize_response(raw_resp, url)

    def _make_health(
        self,
        src_state: Dict[str, Any],
        *,
        now: datetime,
        ok: bool,
        observed_version: str = "",
        error_category: str = "",
        meaningful_change: bool = False,
        truncated: bool = False,
        parse_error: str = "",
        auth_error: bool = False,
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
        prev_proc = str(src_state.get("last_successfully_processed_version") or "")
        base_dt = _parse_iso_utc(last_ok_iso) or _parse_iso_utc(
            src_state.get("last_meaningful_change")
        )
        base_age = max(0.0, (now - base_dt).total_seconds()) if base_dt else None
        fails = 0 if ok else int(src_state.get("consecutive_failures") or 0)
        cur_ver = observed_version or str(src_state.get("current_observed_version") or "")
        cov = 1.0 if ok else (0.5 if (metadata_check_ok and deep_inspection_ok is False) else 0.0)
        temp = {
            "last_attempted_check": attempted_iso,
            "last_successful_check": last_ok_iso,
            "last_meaningful_change": last_chg_iso,
            "current_observed_version": cur_ver,
            "last_successfully_processed_version": prev_proc,
            "consecutive_failures": fails,
            "error_category": error_category if (not ok or error_category) else "",
            "coverage_completeness": cov,
            "baseline_age_seconds": base_age,
        }
        anomalies = evaluate_scanner_anomalies(
            temp,
            upstream_version=cur_ver,
            expected_format="boq_js",
            observed_format="boq_js" if ok else "",
            result_count=result_count,
            baseline_exists=bool(src_state.get("baseline_seeded") or prev_proc),
            truncated=truncated,
            parse_error=parse_error,
            auth_error=auth_error,
        )
        if extra_anomalies:
            for code in extra_anomalies:
                if code and code not in anomalies:
                    anomalies.append(code)
        if not ok:
            status = "unavailable" if (fails >= 3 or auth_error) else "degraded"
        elif anomalies:
            status = "degraded"
        elif base_age is not None and base_age > max(3600, 3 * self.poll_interval_seconds):
            status = "stale"
        else:
            status = "healthy"
        rec = build_health_record(
            last_attempted_check=attempted_iso,
            last_successful_check=last_ok_iso,
            last_meaningful_change=last_chg_iso,
            current_observed_version=cur_ver,
            last_successfully_processed_version=prev_proc,
            consecutive_failures=fails,
            error_category=error_category if (not ok or error_category) else "",
            coverage_completeness=cov,
            baseline_age_seconds=base_age,
            health_status=status,
            anomalies=list(anomalies),
            metadata_check_ok=metadata_check_ok,
            deep_inspection_ok=deep_inspection_ok,
            deep_inspection_required=deep_inspection_required,
            fallback_events=int(fallback_events or 0),
        )
        return rec.to_dict() if hasattr(rec, "to_dict") else dict(rec)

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
        # IMPORTANT: never touch etag, last_modified, cfb2h, bundle_url, snapshot,
        # or last_successfully_processed_version on failure!
        health = self._make_health(
            src_state,
            now=now,
            ok=False,
            observed_version=observed_version,
            error_category=error_category,
            truncated=truncated,
            parse_error=parse_error,
            auth_error=auth_error,
            metadata_check_ok=metadata_check_ok,
            deep_inspection_ok=deep_inspection_ok,
            deep_inspection_required=deep_inspection_required,
            fallback_events=fallback_events,
            extra_anomalies=extra_anomalies,
        )
        src_state["coverage_completeness"] = float(health.get("coverage_completeness", 0.0))
        src_state["health"] = health
        self.last_health[SOURCE_ANTIGRAVITY_WEB] = health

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
        health = self._make_health(
            src_state,
            now=now,
            ok=True,
            observed_version=observed_version,
            meaningful_change=meaningful_change,
            result_count=result_count,
            metadata_check_ok=metadata_check_ok,
            deep_inspection_ok=deep_inspection_ok,
            deep_inspection_required=deep_inspection_required,
            fallback_events=fallback_events,
            error_category=error_category,
            extra_anomalies=extra_anomalies,
        )
        src_state["coverage_completeness"] = float(health.get("coverage_completeness", 1.0))
        src_state["health"] = health
        self.last_health[SOURCE_ANTIGRAVITY_WEB] = health

    def _scan_locked(self, *, respect_interval: bool = False) -> List[Dict[str, Any]]:
        now = _utc_now(self.now_fn)
        now_iso = _iso_utc(now)
        state = _load_state(self.state_path)
        _migrate_web_state(state, self.cache, self._mem_snapshots)
        sources: Dict[str, Dict[str, Any]] = state.setdefault("sources", {})
        src_state = sources.setdefault(SOURCE_ANTIGRAVITY_WEB, _default_source_state())

        if respect_interval and src_state.get("baseline_seeded"):
            last_ok = _parse_iso_utc(src_state.get("last_successful_check"))
            if last_ok and 0 <= (now - last_ok).total_seconds() < self.poll_interval_seconds:
                self.metrics.downloads_skipped = getattr(self.metrics, "downloads_skipped", 0) + 1
                self.last_health[SOURCE_ANTIGRAVITY_WEB] = dict(src_state.get("health") or {})
                return []

        # 1) Conditional GET of unauthenticated HTML shell ONLY
        try:
            shell_resp = self._get_unauth(
                self.shell_url,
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

        if _is_auth_redirect_url(shell_resp.final_url):
            self._record_failure(
                src_state,
                now=now,
                error_category="auth_redirect",
                auth_error=True,
                metadata_check_ok=False,
            )
            _save_state(self.state_path, state)
            return []

        if shell_resp.not_modified:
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
            cache_st = _check_web_cache_status(self.cache, self._mem_snapshots, ptr)
            if cache_st in ("missing", "corrupted"):
                self._record_failure(
                    src_state,
                    now=now,
                    error_category=f"cache_{cache_st}",
                    observed_version=str(src_state.get("cfb2h") or ""),
                    metadata_check_ok=True,
                    deep_inspection_ok=False,
                    deep_inspection_required=True,
                    extra_anomalies=[f"cache_{cache_st}"],
                )
                _save_state(self.state_path, state)
                return []
            self.metrics.downloads_skipped = getattr(self.metrics, "downloads_skipped", 0) + 1
            self.metrics.bytes_skipped = getattr(self.metrics, "bytes_skipped", 0) + int(
                src_state.get("bundle_bytes") or 0
            )
            self._record_success(
                src_state,
                now=now,
                observed_version=str(src_state.get("cfb2h") or ""),
                metadata_check_ok=True,
                deep_inspection_ok=None,
                deep_inspection_required=False,
            )
            _save_state(self.state_path, state)
            return []

        if shell_resp.status in (401, 403):
            self._record_failure(
                src_state,
                now=now,
                error_category="auth_error",
                auth_error=True,
                metadata_check_ok=False,
            )
            _save_state(self.state_path, state)
            return []

        if shell_resp.status != 200 or shell_resp.truncated or shell_resp.error:
            self._record_failure(
                src_state,
                now=now,
                error_category=shell_resp.error_category or f"http_{shell_resp.status}",
                truncated=shell_resp.truncated,
                metadata_check_ok=False,
            )
            _save_state(self.state_path, state)
            return []

        if len(shell_resp.body) > self.max_html_bytes:
            self._record_failure(
                src_state,
                now=now,
                error_category="size_limit_exceeded",
                truncated=True,
                metadata_check_ok=False,
            )
            _save_state(self.state_path, state)
            return []

        # 2) Extract cfb2h + public m=_b URL
        try:
            shell_meta = extract_boq_shell_metadata(shell_resp.body)
        except ValueError as exc:
            is_auth = "auth_gate" in str(exc)
            self._record_failure(
                src_state,
                now=now,
                error_category="auth_gate" if is_auth else "parse_error",
                parse_error=str(exc),
                auth_error=is_auth,
                metadata_check_ok=False,
            )
            _save_state(self.state_path, state)
            return []

        cfb2h = shell_meta["cfb2h"]
        bundle_url = shell_meta["bundle_url"]
        seeded = bool(src_state.get("baseline_seeded"))
        existing_ptr = str(
            src_state.get("ast_cache_sha256")
            or (src_state.get("snapshot") or {}).get("ast_cache_sha256")
            or ""
        )
        existing_cache_st = _check_web_cache_status(self.cache, self._mem_snapshots, existing_ptr)

        # 3) Skip downloading/parsing m=_b when cfb2h, URL, and cache are unchanged & intact
        same_build = (
            seeded
            and cfb2h == str(src_state.get("cfb2h") or "")
            and bundle_url == str(src_state.get("bundle_url") or "")
        )
        if same_build and existing_cache_st in ("ok", "empty"):
            self.metrics.downloads_skipped = getattr(self.metrics, "downloads_skipped", 0) + 1
            self.metrics.bytes_skipped = getattr(self.metrics, "bytes_skipped", 0) + int(
                src_state.get("bundle_bytes") or 0
            )
            if shell_resp.etag:
                src_state["etag"] = shell_resp.etag
            if shell_resp.last_modified:
                src_state["last_modified"] = shell_resp.last_modified
            self._record_success(
                src_state,
                now=now,
                observed_version=cfb2h,
                metadata_check_ok=True,
                deep_inspection_ok=None,
                deep_inspection_required=False,
            )
            _save_state(self.state_path, state)
            return []

        needs_cache_heal = same_build and existing_cache_st in ("missing", "corrupted")

        # 4) Fetch changed m=_b bundle (or re-fetch to heal missing/corrupted cache)
        try:
            bundle_resp = self._get_unauth(bundle_url)
        except Exception as exc:
            self._record_failure(
                src_state,
                now=now,
                error_category="network_error",
                observed_version=cfb2h,
                parse_error=f"{type(exc).__name__}: {exc}",
                metadata_check_ok=True,
                deep_inspection_ok=False,
                deep_inspection_required=True,
            )
            _save_state(self.state_path, state)
            return []

        if _is_auth_redirect_url(bundle_resp.final_url) or bundle_resp.status in (401, 403):
            self._record_failure(
                src_state,
                now=now,
                error_category="auth_redirect" if _is_auth_redirect_url(bundle_resp.final_url) else "auth_error",
                observed_version=cfb2h,
                auth_error=True,
                metadata_check_ok=True,
                deep_inspection_ok=False,
                deep_inspection_required=True,
            )
            _save_state(self.state_path, state)
            return []

        if bundle_resp.status != 200 or bundle_resp.truncated or not bundle_resp.body:
            self._record_failure(
                src_state,
                now=now,
                error_category=bundle_resp.error_category or "bundle_download_failed",
                observed_version=cfb2h,
                truncated=bundle_resp.truncated or not bundle_resp.body,
                metadata_check_ok=True,
                deep_inspection_ok=False,
                deep_inspection_required=True,
            )
            _save_state(self.state_path, state)
            return []

        if len(bundle_resp.body) > self.max_bundle_bytes:
            self._record_failure(
                src_state,
                now=now,
                error_category="size_limit_exceeded",
                observed_version=cfb2h,
                truncated=True,
                metadata_check_ok=True,
                deep_inspection_ok=False,
                deep_inspection_required=True,
            )
            _save_state(self.state_path, state)
            return []

        # 5) Decode base64 FileDescriptorProto blobs & build structured snapshot
        try:
            snapshot = _extract_web_bundle_snapshot(
                bundle_resp.body, cfb2h=cfb2h, bundle_url=bundle_url
            )
        except Exception as exc:
            self._record_failure(
                src_state,
                now=now,
                error_category="parse_error",
                observed_version=cfb2h,
                parse_error=f"{type(exc).__name__}: {exc}",
                metadata_check_ok=True,
                deep_inspection_ok=False,
                deep_inspection_required=True,
            )
            _save_state(self.state_path, state)
            return []

        bundle_sha = snapshot["bundle_sha256"]
        if self.cache is not None:
            self.cache.put(bundle_resp.body, meta={"source": SOURCE_ANTIGRAVITY_WEB, "cfb2h": cfb2h})

        old_snap, old_cache_status = _load_web_snapshot(
            self.cache, self._mem_snapshots, src_state
        )
        compact_snap, ast_ptr = _store_web_snapshot(
            self.cache,
            self._mem_snapshots,
            snapshot,
            meta={"source": SOURCE_ANTIGRAVITY_WEB, "cfb2h": cfb2h, "bundle_sha256": bundle_sha},
        )

        if not should_advance_baseline(ok=True, complete=True, truncated=False):
            _save_state(self.state_path, state)
            return []

        old_cfb2h = str(src_state.get("cfb2h") or "")

        if not seeded or needs_cache_heal:
            # Silent baseline seeding or auto-heal of evicted/corrupted unchanged cache
            src_state["cfb2h"] = cfb2h
            src_state["bundle_url"] = bundle_url
            src_state["bundle_sha256"] = bundle_sha
            src_state["bundle_bytes"] = snapshot["bundle_bytes"]
            src_state["ast_cache_sha256"] = ast_ptr
            src_state["last_successfully_processed_version"] = cfb2h
            src_state["snapshot"] = compact_snap
            if shell_resp.etag:
                src_state["etag"] = shell_resp.etag
            if shell_resp.last_modified:
                src_state["last_modified"] = shell_resp.last_modified
            src_state["baseline_seeded"] = True
            self._record_success(
                src_state,
                now=now,
                observed_version=cfb2h,
                meaningful_change=False,
                result_count=snapshot["proto_count"],
                metadata_check_ok=True,
                deep_inspection_ok=True,
                deep_inspection_required=True,
            )
            _save_state(self.state_path, state)
            return []

        if old_cache_status in ("missing", "corrupted") or old_snap is None:
            diff: Dict[str, Any] = {
                "field_diffs": {},
                "proto_diff": {},
                "structured_diff": {},
                "is_metadata_only_change": True,
                "baseline_cache_status": old_cache_status,
                "cache_rebuilt": True,
            }
            labeled_findings = [
                {
                    "identifier": cfb2h,
                    "kind": "build_label",
                    "classification": "metadata_only_update",
                    "reference_scope": "public_interface",
                    "schema_only": True,
                    "should_alert_new_model": False,
                    "reason": f"Prior AST cache was {old_cache_status}; rebuilt baseline cleanly.",
                }
            ]
            alert_new_model = False
        else:
            diff, labeled_findings, alert_new_model = _diff_web_snapshots(old_snap, snapshot)

        public_refs = [f for f in labeled_findings if f["reference_scope"] == "public_interface"]
        staged_refs = [
            f for f in labeled_findings if f["reference_scope"] == "staged_development_reference"
        ]
        card = {
            "id": f"web-boq-{bundle_sha[:16]}",
            "source": SOURCE_ANTIGRAVITY_WEB,
            "channel": "web_public_shell",
            "title": f"Antigravity Web Boq: {cfb2h}",
            "old_version": old_cfb2h,
            "new_version": cfb2h,
            "observed_at": now_iso,
            "bundle_url": bundle_url,
            "bundle_sha256": bundle_sha,
            "bundle_bytes": snapshot["bundle_bytes"],
            "proto_count": snapshot["proto_count"],
            "schema_only": True,
            "runtime_caveat": _RUNTIME_CAVEAT,
            "is_metadata_only_change": bool(diff.get("is_metadata_only_change")),
            "reference_scopes": {
                "public_interface": public_refs,
                "staged_development_reference": staged_refs,
            },
            "findings": labeled_findings,
            "diff": diff,
            "should_alert_new_model": alert_new_model,
        }
        if old_cache_status in ("missing", "corrupted"):
            card["cache_rebuilt"] = True
            card["baseline_cache_status"] = old_cache_status

        src_state["cfb2h"] = cfb2h
        src_state["bundle_url"] = bundle_url
        src_state["bundle_sha256"] = bundle_sha
        src_state["bundle_bytes"] = snapshot["bundle_bytes"]
        src_state["ast_cache_sha256"] = ast_ptr
        src_state["last_successfully_processed_version"] = cfb2h
        src_state["snapshot"] = compact_snap
        if shell_resp.etag:
            src_state["etag"] = shell_resp.etag
        if shell_resp.last_modified:
            src_state["last_modified"] = shell_resp.last_modified
        src_state["baseline_seeded"] = True
        degraded_cache = old_cache_status in ("missing", "corrupted")
        self._record_success(
            src_state,
            now=now,
            observed_version=cfb2h,
            meaningful_change=(not degraded_cache) and (not bool(diff.get("is_metadata_only_change"))),
            result_count=snapshot["proto_count"],
            metadata_check_ok=True,
            deep_inspection_ok=False if degraded_cache else True,
            deep_inspection_required=True,
            error_category=f"cache_{old_cache_status}" if degraded_cache else "",
            extra_anomalies=[f"cache_{old_cache_status}"] if degraded_cache else None,
        )
        _save_state(self.state_path, state)
        return [card]

    def scan(self, *, respect_interval: bool = False) -> List[Dict[str, Any]]:
        if self.state_path is not None:
            with scan_overlap_lock(self.state_path, scope="antigravity_web"):
                return self._scan_locked(respect_interval=respect_interval)
        return self._scan_locked(respect_interval=respect_interval)


__all__ = [
    "AntigravityWebScanner",
    "ANTIGRAVITY_WEB_URL",
    "SOURCE_ANTIGRAVITY_WEB",
    "extract_boq_shell_metadata",
]
