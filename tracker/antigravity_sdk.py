"""Google Antigravity Python SDK scanner (IMP-06).

Monitors:
- PyPI: ``https://pypi.org/pypi/google-antigravity/json``
- GitHub: ``google-antigravity/antigravity-sdk-python`` (``CHANGELOG.md``,
  tags, and ``.proto`` file listings)

On version bumps (or uninspected versions), downloads at most ONE
``manylinux`` ``x86_64`` wheel (guarded by ``max_wheel_bytes`` and SHA-256
verification, cached in a content-addressed cache) and inspects:
1. ALL ``*_pb2.py`` protobuf descriptors (and ``*.proto`` files) via safe
   ``ast.parse`` — never executes wheel code.
2. Python model/config definitions (``models.py``, ``types.py``,
   ``workflows.py``, ``config*.py``, ``constants.py``, etc.).
3. Bundled ``localharness`` native binary (delegating to
   ``tracker.artifact_extractor`` when available, with a lightweight fallback).

Supports silent historical baseline seeding (``backfill=True``,
``skip_discord=True``, zero alerts emitted before a baseline exists) and
emits standardized 10-field source-health records without advancing baselines
on incomplete or failed scans.
"""

from __future__ import annotations

import ast
import base64
from dataclasses import dataclass
from datetime import datetime, timezone
import gzip
import hashlib
import io
import json
import pathlib
import re
import ssl
import time
import urllib.error
import urllib.request
import zipfile
from typing import Any, Callable, Dict, List, Optional, Tuple

from tracker.extractor import extract_models_from_bytes
from tracker.novelty_db import (
    NOVELTY_DB_FILE,
    load_novelty_db,
    save_novelty_db,
    upsert_finding,
)
from tracker.state import exclusive, replace_text

ROOT_DIR = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_CACHE_DIR = ROOT_DIR / ".cache" / "antigravity_sdk"
DEFAULT_STATE_FILE = ROOT_DIR / "data" / "antigravity_sdk_state.json"

PYPI_PACKAGE_NAME = "google-antigravity"
PYPI_PACKAGE_URL = f"https://pypi.org/pypi/{PYPI_PACKAGE_NAME}/json"

GITHUB_REPO = "google-antigravity/antigravity-sdk-python"
GITHUB_CHANGELOG_URL = f"https://raw.githubusercontent.com/{GITHUB_REPO}/main/CHANGELOG.md"
GITHUB_TAGS_URL = f"https://api.github.com/repos/{GITHUB_REPO}/tags?per_page=30"
GITHUB_TREE_URL = f"https://api.github.com/repos/{GITHUB_REPO}/git/trees/main?recursive=1"

DEFAULT_MAX_WHEEL_BYTES = 100_000_000
DEFAULT_MAX_UNCOMPRESSED_BYTES = 512_000_000
DEFAULT_WHEEL_CHUNK_BYTES = 4_194_304
DEFAULT_TIMEOUT = 20.0
DEFAULT_MAX_RETRIES = 3
DEFAULT_BACKOFF_BASE = 0.5
DEFAULT_STALE_AFTER_SECONDS = 86400.0
DEFAULT_HEADERS = {
    "User-Agent": "ModelPulse-Tracker/2.1 (+https://github.com/statswire/modelpulse)",
    "Accept": "*/*",
}

_MODEL_ENUM_RE = re.compile(r"\bMODEL_[A-Z0-9_]{3,80}\b")
_PROTO_PATH_RE = re.compile(r"[a-zA-Z0-9_./-]{3,120}\.proto\b")
_PY_DEF_NAME_RE = re.compile(r"(?:models?|types?|workflows?|configs?|constants?|settings?|schema|client)\.py$", re.I)


def _create_verified_ssl_context() -> ssl.SSLContext:
    """Create a verified TLS SSLContext (never disables certificate checks)."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED
    return ctx


@dataclass
class _SdkFetchResponse:
    ok: bool
    url: str
    status: Optional[int] = None
    body: bytes = b""
    etag: str = ""
    last_modified: str = ""
    not_modified: bool = False
    error: str = ""
    error_category: str = ""
    bytes_read: int = 0


def _classify_exc_error(exc: BaseException) -> Tuple[str, Optional[int]]:
    if isinstance(exc, urllib.error.HTTPError):
        code = int(getattr(exc, "code", 0) or 0)
        if code in (404, 410):
            return "http_404", code
        if code == 429:
            return "http_429", code
        if code in (401, 403):
            return "auth_error", code
        if code >= 500:
            return f"http_{code}", code
        return f"http_{code}", code
    msg = str(exc).lower()
    if "ssl" in msg or "certificate" in msg or "handshake" in msg:
        return "ssl_error", None
    if isinstance(exc, (TimeoutError,)) or "timed out" in msg or "timeout" in msg:
        return "timeout", None
    return "network_error", None


def _compute_baseline_age(last_successful_check: str, now_dt: datetime) -> Optional[float]:
    if not last_successful_check:
        return None
    try:
        dt = datetime.fromisoformat(str(last_successful_check).replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return round(max(0.0, (now_dt - dt).total_seconds()), 3)
    except ValueError:
        return None


def _build_health_dict(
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
    stale_after_seconds: float = DEFAULT_STALE_AFTER_SECONDS,
    metadata_check_ok: Optional[bool] = None,
    deep_inspection_ok: Optional[bool] = None,
    deep_inspection_required: bool = False,
    fallback_events: int = 0,
) -> Dict[str, Any]:
    """Build standardized source-health dict (uses tracker.source_health when present)."""
    age_s = _compute_baseline_age(last_successful_check, now_dt)
    anom_list = list(anomalies or [])
    eff_cov = round(float(coverage_completeness), 4)
    if deep_inspection_required and deep_inspection_ok is False:
        if "deep_inspection_failed" not in anom_list:
            anom_list.append("deep_inspection_failed")
        eff_cov = min(eff_cov, 0.5) if metadata_check_ok is True else 0.0

    if not last_successful_check:
        health_status = "unavailable"
    elif consecutive_failures >= 3 or error_category in ("auth_error", "http_404", "not_found"):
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


class _SimpleContentCache:
    """Fallback SHA-256 content-addressed cache matching ArtifactCacheManager's contract."""

    def __init__(self, cache_dir: pathlib.Path, max_bytes: int = 512_000_000) -> None:
        self.cache_dir = cache_dir
        self.max_bytes = max_bytes
        self.last_cache_error = ""

    def _path_for(self, sha256: str) -> Optional[pathlib.Path]:
        key = str(sha256 or "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", key):
            return None
        return self.cache_dir / f"{key}.bin"

    def _json_gz_path(self, sha256: str) -> Optional[pathlib.Path]:
        key = str(sha256 or "").strip().lower()
        if not re.fullmatch(r"[0-9a-f]{64}", key):
            return None
        return self.cache_dir / key[:2] / f"{key}.json.gz"

    def get(self, sha256: str) -> Optional[bytes]:
        p = self._path_for(sha256)
        if p is None or not p.is_file():
            return None
        try:
            return p.read_bytes()
        except OSError:
            return None

    def put(self, data: bytes, *, meta: Optional[Dict[str, Any]] = None) -> str:
        payload = bytes(data)
        digest = hashlib.sha256(payload).hexdigest()
        self.cache_dir.mkdir(parents=True, exist_ok=True)
        p = self.cache_dir / f"{digest}.bin"
        p.write_bytes(payload)
        if meta is not None:
            replace_text(self.cache_dir / f"{digest}.meta.json", json.dumps(meta, sort_keys=True))
        self.cleanup()
        return digest

    def put_json_gz(self, payload: Any, *, meta: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        raw_bytes = json.dumps(
            payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        ).encode("utf-8")
        digest = hashlib.sha256(raw_bytes).hexdigest()
        gz_bytes = gzip.compress(raw_bytes, mtime=0)
        shard = self.cache_dir / digest[:2]
        shard.mkdir(parents=True, exist_ok=True)
        path = shard / f"{digest}.json.gz"
        path.write_bytes(gz_bytes)
        if meta is not None:
            replace_text(shard / f"{digest}.json.gz.meta.json", json.dumps(meta, sort_keys=True))
        self.last_cache_error = ""
        self.cleanup()
        return {
            "sha256": digest,
            "raw_bytes": len(raw_bytes),
            "gz_bytes": len(gz_bytes),
            "path": str(path),
            "content_type": "application/json+gzip",
        }

    def inspect_json_gz_status(self, sha256: str) -> Dict[str, Any]:
        key = str(sha256 or "").strip().lower()
        path = self._json_gz_path(key)
        if path is None:
            self.last_cache_error = f"invalid_key: {sha256!r}"
            return {"status": "invalid_key", "payload": None, "error": self.last_cache_error, "path": ""}
        if not path.exists():
            self.last_cache_error = f"missing: {key}"
            return {"status": "missing", "payload": None, "error": self.last_cache_error, "path": str(path)}
        try:
            raw_bytes = gzip.decompress(path.read_bytes())
        except (OSError, EOFError, ValueError) as exc:
            self.last_cache_error = f"corrupt: {exc}"
            return {"status": "corrupt", "payload": None, "error": self.last_cache_error, "path": str(path)}
        if hashlib.sha256(raw_bytes).hexdigest() != key:
            self.last_cache_error = "integrity_mismatch"
            return {"status": "integrity_mismatch", "payload": None, "error": self.last_cache_error, "path": str(path)}
        try:
            payload = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            self.last_cache_error = f"corrupt: {exc}"
            return {"status": "corrupt", "payload": None, "error": self.last_cache_error, "path": str(path)}
        self.last_cache_error = ""
        return {"status": "ok", "payload": payload, "error": "", "path": str(path)}

    def get_json_gz(self, sha256: str) -> Optional[Any]:
        return self.inspect_json_gz_status(sha256)["payload"]

    def cleanup(self) -> int:
        if not self.cache_dir.is_dir():
            return 0
        files = sorted(
            (p for p in self.cache_dir.rglob("*") if p.is_file() and (p.suffix == ".bin" or p.name.endswith(".json.gz"))),
            key=lambda p: p.stat().st_mtime,
        )
        total = sum(p.stat().st_size for p in files)
        removed = 0
        while files and total > self.max_bytes:
            victim = files.pop(0)
            sz = victim.stat().st_size
            try:
                victim.unlink()
                total -= sz
                removed += 1
            except OSError:
                break
        return removed

    def stats(self) -> Dict[str, Any]:
        if not self.cache_dir.is_dir():
            return {"files": 0, "total_bytes": 0}
        files = [p for p in self.cache_dir.rglob("*") if p.is_file() and (p.suffix == ".bin" or p.name.endswith(".json.gz"))]
        return {"files": len(files), "total_bytes": sum(p.stat().st_size for p in files)}


def _build_cache(cache_dir: Optional[pathlib.Path]) -> Any:
    if cache_dir is None:
        return None
    try:
        from tracker.artifact_extractor import ArtifactCacheManager

        return ArtifactCacheManager(cache_dir)
    except Exception:
        return _SimpleContentCache(cache_dir)


def _semver_key(version: str) -> Tuple[int, ...]:
    return tuple(int(p) for p in re.findall(r"\d+", version or ""))


def parse_pypi_sdk_metadata(raw: bytes) -> Dict[str, Any]:
    """Parse PyPI JSON payload for ``google-antigravity``."""
    if not raw or not raw.strip():
        raise ValueError("Empty PyPI JSON response")
    doc = json.loads(raw.decode("utf-8"))
    if not isinstance(doc, dict):
        raise ValueError("PyPI response must be a JSON object")
    info = doc.get("info")
    if not isinstance(info, dict) or not str(info.get("version") or "").strip():
        raise ValueError("PyPI response missing info.version")
    version = str(info["version"]).strip()
    wheel = select_manylinux_x86_64_wheel(doc, version)
    releases = doc.get("releases") if isinstance(doc.get("releases"), dict) else {}
    return {
        "name": str(info.get("name") or PYPI_PACKAGE_NAME),
        "version": version,
        "summary": str(info.get("summary") or ""),
        "wheel": wheel,
        "release_count": len(releases) if releases else 1,
    }


def select_manylinux_x86_64_wheel(doc: Dict[str, Any], version: str = "") -> Optional[Dict[str, Any]]:
    """Select exactly one ``manylinux`` ``x86_64`` ``bdist_wheel`` entry from PyPI metadata."""
    candidates: List[Dict[str, Any]] = []
    releases = doc.get("releases") if isinstance(doc.get("releases"), dict) else {}
    urls = doc.get("urls") if isinstance(doc.get("urls"), list) else []
    source_list = urls
    if version and version in releases and isinstance(releases[version], list) and releases[version]:
        source_list = releases[version]
    for entry in source_list:
        if not isinstance(entry, dict):
            continue
        if str(entry.get("packagetype") or "") != "bdist_wheel":
            continue
        fname = str(entry.get("filename") or "")
        url = str(entry.get("url") or "")
        token = (fname or url).lower()
        if "manylinux" in token and "x86_64" in token:
            candidates.append(entry)
    if not candidates:
        return None
    # Prefer pure manylinux wheel if both pure-manylinux and musllinux-combo exist
    candidates.sort(key=lambda e: ("musllinux" in str(e.get("filename") or "").lower(), str(e.get("filename") or "")))
    chosen = candidates[0]
    digests = chosen.get("digests") if isinstance(chosen.get("digests"), dict) else {}
    return {
        "filename": str(chosen.get("filename") or ""),
        "url": str(chosen.get("url") or ""),
        "sha256": str(digests.get("sha256") or "").strip().lower(),
        "size": int(chosen.get("size") or 0),
        "upload_time": str(chosen.get("upload_time_iso_8601") or ""),
    }


def _extract_serialized_descriptor_bytes(tree: ast.AST) -> List[bytes]:
    """Safely extract serialized FileDescriptorProto bytes from ``*_pb2.py`` AST."""
    blobs: List[bytes] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call) or not node.args:
            continue
        fn = node.func
        fn_name = fn.attr if isinstance(fn, ast.Attribute) else (fn.id if isinstance(fn, ast.Name) else "")
        if fn_name != "AddSerializedFile":
            continue
        arg0 = node.args[0]
        if isinstance(arg0, ast.Constant) and isinstance(arg0.value, (bytes, bytearray)):
            blobs.append(bytes(arg0.value))
        elif isinstance(arg0, ast.Call) and arg0.args:
            inner_fn = arg0.func
            inner_name = inner_fn.attr if isinstance(inner_fn, ast.Attribute) else (
                inner_fn.id if isinstance(inner_fn, ast.Name) else ""
            )
            if inner_name == "b64decode" and isinstance(arg0.args[0], ast.Constant):
                raw_b64 = arg0.args[0].value
                if isinstance(raw_b64, (bytes, str)):
                    try:
                        blobs.append(base64.b64decode(raw_b64))
                    except Exception:
                        continue
    return blobs


def parse_pb2_source(filename: str, content: bytes) -> Dict[str, Any]:
    """Inspect a ``*_pb2.py`` file safely via AST and decode embedded descriptors when available."""
    sha = hashlib.sha256(content).hexdigest()
    text = content.decode("utf-8", "replace")
    model_enums = sorted(set(_MODEL_ENUM_RE.findall(text)))
    models = sorted(extract_models_from_bytes(content))
    source_proto = ""
    m_src = re.search(r"#\s*source:\s*([^\r\n]+)", text)
    if m_src:
        source_proto = m_src.group(1).strip()

    descriptors: List[Dict[str, Any]] = []
    descriptor_shas: List[str] = []
    messages: List[str] = []
    enums: List[str] = []
    fields: List[str] = []
    parse_error = ""

    try:
        tree = ast.parse(text, filename=filename)
        blobs = _extract_serialized_descriptor_bytes(tree)
    except SyntaxError as exc:
        blobs = []
        parse_error = f"SyntaxError: {exc}"

    decoder = None
    try:
        from tracker.artifact_extractor import decode_file_descriptor

        decoder = decode_file_descriptor
    except Exception:
        decoder = None

    for blob in blobs:
        bsha = hashlib.sha256(blob).hexdigest()
        descriptor_shas.append(bsha)
        if decoder is not None:
            try:
                decoded = decoder(blob)
                if isinstance(decoded, dict):
                    descriptors.append(decoded)
                    if not source_proto and decoded.get("name"):
                        source_proto = str(decoded["name"])
                    for m in decoded.get("messages") or []:
                        if isinstance(m, dict) and m.get("name"):
                            messages.append(str(m["name"]))
                            for f in m.get("fields") or []:
                                if isinstance(f, dict) and f.get("name"):
                                    fields.append(f"{m['name']}.{f['name']}")
                    for e in decoded.get("enums") or []:
                        if isinstance(e, dict) and e.get("name"):
                            enums.append(str(e["name"]))
                            for v in e.get("values") or []:
                                if isinstance(v, dict):
                                    vname = str(v.get("name") or "")
                                elif isinstance(v, (list, tuple)) and len(v) == 2:
                                    vname = str(v[1])
                                else:
                                    vname = str(v)
                                if vname.startswith("MODEL_"):
                                    model_enums.append(vname)
            except Exception:
                continue

    return {
        "path": filename,
        "sha256": sha,
        "size": len(content),
        "source_proto": source_proto,
        "descriptor_count": len(blobs),
        "descriptor_sha256s": sorted(set(descriptor_shas)),
        "messages": sorted(set(messages)),
        "enums": sorted(set(enums)),
        "fields": sorted(set(fields)),
        "models": models,
        "model_enums": sorted(set(model_enums)),
        "parse_error": parse_error,
        "ast_decoded": bool(descriptors),
    }


def parse_python_definitions(filename: str, content: bytes) -> Dict[str, Any]:
    """Safely inspect Python model/config definitions without executing module code."""
    sha = hashlib.sha256(content).hexdigest()
    text = content.decode("utf-8", "replace")
    model_enums = sorted(set(_MODEL_ENUM_RE.findall(text)))
    models = sorted(extract_models_from_bytes(content))
    classes: List[str] = []
    constants: List[str] = []

    try:
        tree = ast.parse(text, filename=filename)
        for node in ast.walk(tree):
            if isinstance(node, ast.ClassDef):
                classes.append(node.name)
            elif isinstance(node, ast.Assign):
                for tgt in node.targets:
                    if isinstance(tgt, ast.Name) and tgt.id.isupper() and len(tgt.id) >= 3:
                        constants.append(tgt.id)
    except SyntaxError:
        pass

    return {
        "path": filename,
        "sha256": sha,
        "size": len(content),
        "classes": sorted(set(classes)),
        "constants": sorted(set(constants)),
        "models": models,
        "model_enums": model_enums,
    }


def _inspect_localharness_binary(path: str, data: bytes, *, version: str = "") -> Dict[str, Any]:
    """Inspect bundled ``localharness`` native binary using artifact_extractor when available."""
    sha = hashlib.sha256(data).hexdigest()
    info: Dict[str, Any] = {
        "path": path,
        "size": len(data),
        "sha256": sha,
        "extractor_mode": "fallback",
        "models": [],
        "model_enums": [],
        "proto_names": [],
        "proto_hashes": {},
        "structured_snapshot": None,
    }
    try:
        from tracker.artifact_extractor import (
            extract_all_protos_from_bytes,
            extract_structured_artifact_snapshot,
        )

        snap = extract_structured_artifact_snapshot(data, name="localharness", version=version, is_js=False)
        protos = snap.get("protos")
        if not isinstance(protos, dict):
            protos = extract_all_protos_from_bytes(data, include_b64_js=False)
        info["extractor_mode"] = "artifact_extractor"
        info["structured_snapshot"] = snap
        info["models"] = sorted(set(snap.get("models") or []))
        info["model_enums"] = sorted(set(snap.get("model_enums") or []))
        info["proto_names"] = sorted(protos.keys())
        info["proto_hashes"] = {
            name: hashlib.sha256(json.dumps(ast_doc, sort_keys=True).encode("utf-8")).hexdigest()
            for name, ast_doc in sorted(protos.items())
        }
        return info
    except Exception:
        pass

    # Standalone fallback until core-extract lands tracker.artifact_extractor
    text_ascii = data.decode("ascii", "ignore")
    info["models"] = sorted(extract_models_from_bytes(data))
    info["model_enums"] = sorted(set(_MODEL_ENUM_RE.findall(text_ascii)))
    info["proto_names"] = sorted(set(_PROTO_PATH_RE.findall(text_ascii)))
    return info


def inspect_wheel_bytes(
    wheel_bytes: bytes,
    *,
    version: str = "",
    filename: str = "",
    max_uncompressed_bytes: int = DEFAULT_MAX_UNCOMPRESSED_BYTES,
) -> Dict[str, Any]:
    """Inspect a ``google-antigravity`` wheel archive in memory with strict safety caps."""
    if not wheel_bytes:
        raise ValueError("Empty wheel payload")
    wheel_sha = hashlib.sha256(wheel_bytes).hexdigest()
    try:
        zf = zipfile.ZipFile(io.BytesIO(wheel_bytes), mode="r")
    except zipfile.BadZipFile as exc:
        raise ValueError(f"Invalid wheel ZIP archive: {exc}") from exc

    pb2_files: Dict[str, Dict[str, Any]] = {}
    proto_files: Dict[str, str] = {}
    python_defs: Dict[str, Dict[str, Any]] = {}
    localharness_info: Optional[Dict[str, Any]] = None
    all_models: set[str] = set()
    all_model_enums: set[str] = set()

    with zf:
        infos = zf.infolist()
        total_uncompressed = sum(max(0, zi.file_size) for zi in infos)
        if total_uncompressed > max_uncompressed_bytes:
            raise ValueError(
                f"Wheel uncompressed size ({total_uncompressed}) exceeds max_uncompressed_bytes ({max_uncompressed_bytes})"
            )
        running_read = 0
        for zi in sorted(infos, key=lambda item: item.filename):
            name = zi.filename
            if zi.is_dir():
                continue
            if name.endswith("_pb2.py"):
                raw = zf.read(zi)
                running_read += len(raw)
                if running_read > max_uncompressed_bytes:
                    raise ValueError("Wheel extracted bytes exceeded max_uncompressed_bytes")
                parsed = parse_pb2_source(name, raw)
                pb2_files[name] = parsed
                all_models.update(parsed["models"])
                all_model_enums.update(parsed["model_enums"])
            elif name.endswith(".proto"):
                raw = zf.read(zi)
                running_read += len(raw)
                if running_read > max_uncompressed_bytes:
                    raise ValueError("Wheel extracted bytes exceeded max_uncompressed_bytes")
                proto_files[name] = hashlib.sha256(raw).hexdigest()
            elif (
                name.endswith(".py")
                and not name.endswith("_test.py")
                and _PY_DEF_NAME_RE.search(name)
            ):
                raw = zf.read(zi)
                running_read += len(raw)
                if running_read > max_uncompressed_bytes:
                    raise ValueError("Wheel extracted bytes exceeded max_uncompressed_bytes")
                parsed_py = parse_python_definitions(name, raw)
                python_defs[name] = parsed_py
                all_models.update(parsed_py["models"])
                all_model_enums.update(parsed_py["model_enums"])
            elif pathlib.PurePosixPath(name).name.startswith("localharness") and not name.endswith((".py", ".pyi")):
                raw = zf.read(zi)
                running_read += len(raw)
                if running_read > max_uncompressed_bytes:
                    raise ValueError("Wheel extracted bytes exceeded max_uncompressed_bytes")
                localharness_info = _inspect_localharness_binary(name, raw, version=version)
                all_models.update(localharness_info["models"])
                all_model_enums.update(localharness_info["model_enums"])

    return {
        "version": version,
        "filename": filename,
        "wheel_sha256": wheel_sha,
        "wheel_size_bytes": len(wheel_bytes),
        "pb2_files": pb2_files,
        "pb2_count": len(pb2_files),
        "proto_files": proto_files,
        "python_defs": python_defs,
        "localharness": localharness_info,
        "models": sorted(all_models),
        "model_enums": sorted(all_model_enums),
    }


def diff_sdk_snapshots(old_snap: Dict[str, Any], new_snap: Dict[str, Any]) -> Dict[str, Any]:
    """Compare two SDK wheel snapshots and flag functional vs metadata-only updates."""
    old_pb2 = old_snap.get("pb2_files") or {}
    new_pb2 = new_snap.get("pb2_files") or {}
    added_pb2 = sorted(set(new_pb2) - set(old_pb2))
    removed_pb2 = sorted(set(old_pb2) - set(new_pb2))
    modified_pb2 = sorted(
        k for k in (set(old_pb2) & set(new_pb2))
        if (old_pb2[k] or {}).get("sha256") != (new_pb2[k] or {}).get("sha256")
    )

    old_models = set(old_snap.get("models") or [])
    new_models = set(new_snap.get("models") or [])
    added_models = sorted(new_models - old_models)
    removed_models = sorted(old_models - new_models)

    old_enums = set(old_snap.get("model_enums") or [])
    new_enums = set(new_snap.get("model_enums") or [])
    added_enums = sorted(new_enums - old_enums)
    removed_enums = sorted(old_enums - new_enums)

    old_py = old_snap.get("python_defs") or {}
    new_py = new_snap.get("python_defs") or {}
    added_py = sorted(set(new_py) - set(old_py))
    removed_py = sorted(set(old_py) - set(new_py))
    modified_py = sorted(
        k for k in (set(old_py) & set(new_py))
        if (old_py[k] or {}).get("sha256") != (new_py[k] or {}).get("sha256")
    )

    old_lh = old_snap.get("localharness") or {}
    new_lh = new_snap.get("localharness") or {}
    lh_changed = bool(old_lh.get("sha256") != new_lh.get("sha256"))
    lh_diff: Dict[str, Any] = {}
    if lh_changed and isinstance(old_lh.get("structured_snapshot"), dict) and isinstance(new_lh.get("structured_snapshot"), dict):
        try:
            from tracker.artifact_extractor import diff_artifact_snapshots

            lh_diff = diff_artifact_snapshots(old_lh["structured_snapshot"], new_lh["structured_snapshot"])
        except Exception:
            lh_diff = {}

    lh_metadata_only = bool(lh_diff.get("is_metadata_only_change")) if lh_diff else False
    has_functional_change = bool(
        added_pb2 or removed_pb2 or modified_pb2
        or added_models or removed_models
        or added_enums or removed_enums
        or added_py or removed_py or modified_py
        or (lh_changed and not lh_metadata_only)
    )
    version_changed = str(old_snap.get("version") or "") != str(new_snap.get("version") or "")

    return {
        "has_changes": bool(has_functional_change or version_changed),
        "is_metadata_only_change": bool(version_changed and not has_functional_change),
        "added_pb2": added_pb2,
        "removed_pb2": removed_pb2,
        "modified_pb2": modified_pb2,
        "added_models": added_models,
        "removed_models": removed_models,
        "added_model_enums": added_enums,
        "removed_model_enums": removed_enums,
        "added_python_defs": added_py,
        "removed_python_defs": removed_py,
        "modified_python_defs": modified_py,
        "localharness_changed": lh_changed,
        "localharness_diff": lh_diff,
    }


def parse_github_tags(raw: bytes) -> List[Dict[str, str]]:
    doc = json.loads(raw.decode("utf-8"))
    if not isinstance(doc, list):
        raise ValueError("GitHub tags response must be a JSON list")
    out: List[Dict[str, str]] = []
    for item in doc:
        if not isinstance(item, dict) or not item.get("name"):
            continue
        commit = item.get("commit") if isinstance(item.get("commit"), dict) else {}
        out.append({"name": str(item["name"]), "sha": str(commit.get("sha") or "")})
    return out


def parse_github_proto_listing(raw: bytes) -> Dict[str, Dict[str, Any]]:
    doc = json.loads(raw.decode("utf-8"))
    if not isinstance(doc, dict) or not isinstance(doc.get("tree"), list):
        raise ValueError("GitHub tree response missing tree list")
    protos: Dict[str, Dict[str, Any]] = {}
    for item in doc["tree"]:
        if not isinstance(item, dict):
            continue
        path = str(item.get("path") or "")
        if path.endswith(".proto"):
            protos[path] = {
                "sha": str(item.get("sha") or ""),
                "size": int(item.get("size") or 0),
            }
    return protos


def _build_compact_snapshot_summary(snap: Dict[str, Any]) -> Dict[str, Any]:
    """Extract a tiny (<5 KB) state-safe summary while full ASTs live in compressed .cache/."""
    lh = snap.get("localharness") if isinstance(snap.get("localharness"), dict) else {}
    pb2_map = snap.get("pb2_files") if isinstance(snap.get("pb2_files"), dict) else {}
    return {
        "version": str(snap.get("version") or ""),
        "filename": str(snap.get("filename") or ""),
        "wheel_sha256": str(snap.get("wheel_sha256") or ""),
        "wheel_size_bytes": int(snap.get("wheel_size_bytes") or 0),
        "pb2_count": int(snap.get("pb2_count") or len(pb2_map)),
        "pb2_hashes": {str(k): str((v or {}).get("sha256") or "") for k, v in sorted(pb2_map.items())},
        "proto_count": len(snap.get("proto_files") or {}),
        "python_def_count": len(snap.get("python_defs") or {}),
        "models_count": len(snap.get("models") or []),
        "model_enums_count": len(snap.get("model_enums") or []),
        "localharness_sha256": str(lh.get("sha256") or ""),
        "localharness_proto_count": len(lh.get("proto_names") or []),
        "localharness_extractor_mode": str(lh.get("extractor_mode") or ""),
    }


def _strip_heavy_snapshot_fields(snap: Dict[str, Any]) -> Dict[str, Any]:
    """Compatibility helper returning a compact summary when full snapshot is cached."""
    return _build_compact_snapshot_summary(snap)


class AntigravitySdkScanner:
    """Monitors ``google-antigravity`` on PyPI and GitHub with wheel deep inspection."""

    def __init__(
        self,
        *,
        opener: Optional[Callable[..., Any]] = None,
        http_get: Optional[Callable[..., Any]] = None,
        conditional_fetcher: Optional[Any] = None,
        cache_dir: Optional[pathlib.Path] = DEFAULT_CACHE_DIR,
        cache_manager: Optional[Any] = None,
        state_path: Optional[pathlib.Path] = DEFAULT_STATE_FILE,
        novelty_db_path: pathlib.Path = NOVELTY_DB_FILE,
        baseline_store: Optional[Dict[str, Any]] = None,
        max_wheel_bytes: int = DEFAULT_MAX_WHEEL_BYTES,
        max_uncompressed_bytes: int = DEFAULT_MAX_UNCOMPRESSED_BYTES,
        wheel_chunk_bytes: int = DEFAULT_WHEEL_CHUNK_BYTES,
        timeout: float = DEFAULT_TIMEOUT,
        max_retries: int = DEFAULT_MAX_RETRIES,
        backoff_base: float = DEFAULT_BACKOFF_BASE,
        sleep_fn: Optional[Callable[[float], None]] = None,
        now_fn: Optional[Callable[[], datetime]] = None,
        skip_discord: bool = True,
        backfill: bool = False,
    ) -> None:
        self.state_path = state_path
        self._baseline_store = baseline_store
        self.novelty_db_path = novelty_db_path
        self.cache_dir = cache_dir
        self.cache = cache_manager if cache_manager is not None else _build_cache(cache_dir)
        self.max_wheel_bytes = int(max_wheel_bytes)
        self.max_uncompressed_bytes = int(max_uncompressed_bytes)
        self.wheel_chunk_bytes = max(1, int(wheel_chunk_bytes))
        self.timeout = float(timeout)
        self.max_retries = max(1, int(max_retries))
        self.backoff_base = max(0.0, float(backoff_base))
        self._sleep_fn = sleep_fn or time.sleep
        self._now_fn = now_fn or (lambda: datetime.now(timezone.utc))
        self.skip_discord = bool(skip_discord)
        self.backfill = bool(backfill)
        self._conditional_fetcher = conditional_fetcher
        self._http_get = http_get
        self._ssl_ctx: Optional[ssl.SSLContext] = None
        if opener is not None:
            self._opener = opener
        else:
            self._ssl_ctx = _create_verified_ssl_context()

            def _verified_opener(req: urllib.request.Request, timeout: float = DEFAULT_TIMEOUT) -> Any:
                return urllib.request.urlopen(req, timeout=timeout, context=self._ssl_ctx)

            self._opener = _verified_opener

        # Build reusable verified-TLS ConditionalFetcher for resumable wheel downloads
        self._wheel_fetcher: Optional[Any] = None
        if conditional_fetcher is not None and hasattr(conditional_fetcher, "download_resumable_verified"):
            self._wheel_fetcher = conditional_fetcher
        else:
            try:
                from tracker.artifact_extractor import ConditionalFetcher

                def _transport(req: urllib.request.Request, eff_timeout: float, ctx: ssl.SSLContext) -> Any:
                    if opener is not None:
                        return opener(req, timeout=eff_timeout)
                    if http_get is not None:
                        return http_get(req.full_url, dict(req.header_items()), eff_timeout)
                    return urllib.request.urlopen(req, timeout=eff_timeout, context=ctx)

                self._wheel_fetcher = ConditionalFetcher(
                    timeout=self.timeout,
                    max_retries=self.max_retries,
                    max_bytes=self.max_wheel_bytes,
                    transport=_transport,
                    sleep_fn=self._sleep_fn,
                    user_agent=DEFAULT_HEADERS["User-Agent"],
                )
            except Exception:
                self._wheel_fetcher = None

        self.last_alerts: List[Dict[str, Any]] = []
        self.last_health_records: Dict[str, Dict[str, Any]] = {}
        self.last_metrics: Dict[str, Any] = {
            "requests": 0,
            "hits_304": 0,
            "cache_hits": 0,
            "bytes_downloaded": 0,
            "bytes_skipped": 0,
            "fallback_events": 0,
            "errors": 0,
        }

    def _load_state(self) -> Dict[str, Any]:
        if self.state_path is None or not self.state_path.is_file():
            return {}
        try:
            doc = json.loads(self.state_path.read_text(encoding="utf-8"))
            return doc if isinstance(doc, dict) else {}
        except Exception:
            return {}

    def _save_state(self, state: Dict[str, Any]) -> None:
        if self.state_path is None:
            return
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        with exclusive(self.state_path):
            replace_text(self.state_path, json.dumps(state, indent=2, sort_keys=False) + "\n")

    def _fetch_conditional(
        self,
        url: str,
        *,
        etag: str = "",
        last_modified: str = "",
        max_bytes: int = 16_000_000,
        allow_optional_404: bool = False,
    ) -> _SdkFetchResponse:
        req_headers = dict(DEFAULT_HEADERS)
        if etag:
            req_headers["If-None-Match"] = etag
        if last_modified:
            req_headers["If-Modified-Since"] = last_modified

        if self._conditional_fetcher is not None:
            self.last_metrics["requests"] += 1
            try:
                resp = self._conditional_fetcher.get_conditional(
                    url, etag=etag or None, last_modified=last_modified or None, headers=DEFAULT_HEADERS
                )
                status = getattr(resp, "status", getattr(resp, "status_code", 200))
                if status == 304 or getattr(resp, "not_modified", False):
                    self.last_metrics["hits_304"] += 1
                    return _SdkFetchResponse(
                        ok=True, url=url, status=304, etag=etag, last_modified=last_modified, not_modified=True
                    )
                if allow_optional_404 and int(status or 0) == 404:
                    return _SdkFetchResponse(
                        ok=False, url=url, status=404, error="HTTP 404 (optional absent)", error_category="http_404"
                    )
                body = getattr(resp, "body", getattr(resp, "content", b"")) or b""
                if len(body) > max_bytes:
                    self.last_metrics["errors"] += 1
                    return _SdkFetchResponse(
                        ok=False, url=url, status=status, error=f"Payload exceeded max_bytes ({max_bytes})",
                        error_category="size_limit_exceeded",
                    )
                hdrs = getattr(resp, "headers", None) or {}
                self.last_metrics["bytes_downloaded"] += len(body)
                return _SdkFetchResponse(
                    ok=bool(200 <= int(status or 200) < 300),
                    url=url,
                    status=int(status or 200),
                    body=bytes(body),
                    etag=str(getattr(resp, "etag", "") or hdrs.get("ETag") or etag),
                    last_modified=str(getattr(resp, "last_modified", "") or hdrs.get("Last-Modified") or last_modified),
                    bytes_read=len(body),
                )
            except Exception as exc:
                self.last_metrics["errors"] += 1
                cat, code = _classify_exc_error(exc)
                return _SdkFetchResponse(ok=False, url=url, status=code, error=str(exc), error_category=cat)

        last_resp: Optional[_SdkFetchResponse] = None
        for attempt in range(self.max_retries):
            self.last_metrics["requests"] += 1
            try:
                if self._http_get is not None:
                    raw_resp = self._http_get(url, req_headers, self.timeout)
                    if isinstance(raw_resp, _SdkFetchResponse):
                        return raw_resp
                    with raw_resp as resp:
                        return self._consume_response(url, resp, etag, last_modified, max_bytes)
                req = urllib.request.Request(url, headers=req_headers)
                with self._opener(req, timeout=self.timeout) as resp:
                    return self._consume_response(url, resp, etag, last_modified, max_bytes)
            except urllib.error.HTTPError as exc:
                try:
                    code_raw = int(getattr(exc, "code", 0) or 0)
                    if code_raw == 304:
                        self.last_metrics["hits_304"] += 1
                        return _SdkFetchResponse(
                            ok=True, url=url, status=304, etag=etag, last_modified=last_modified, not_modified=True
                        )
                    cat, code = _classify_exc_error(exc)
                    last_resp = _SdkFetchResponse(ok=False, url=url, status=code, error=f"HTTP {code}: {exc.reason}", error_category=cat)
                    if allow_optional_404 and code == 404:
                        return last_resp
                    retryable = code is not None and (code == 429 or code >= 500)
                    if not retryable or attempt + 1 >= self.max_retries:
                        break
                finally:
                    try:
                        exc.close()
                    except Exception:
                        pass
            except Exception as exc:
                cat, code = _classify_exc_error(exc)
                last_resp = _SdkFetchResponse(ok=False, url=url, status=code, error=f"{type(exc).__name__}: {exc}", error_category=cat)
                if attempt + 1 >= self.max_retries:
                    break
            delay = min(10.0, self.backoff_base * (2 ** attempt))
            if delay > 0:
                self._sleep_fn(delay)

        self.last_metrics["errors"] += 1
        assert last_resp is not None
        return last_resp

    def _consume_response(
        self,
        url: str,
        resp: Any,
        prev_etag: str,
        prev_last_modified: str,
        max_bytes: int,
    ) -> _SdkFetchResponse:
        status = int(getattr(resp, "status", 200) or 200)
        hdrs = getattr(resp, "headers", None) or {}
        if status == 304:
            self.last_metrics["hits_304"] += 1
            return _SdkFetchResponse(
                ok=True, url=url, status=304, etag=prev_etag, last_modified=prev_last_modified, not_modified=True
            )
        cl_raw = hdrs.get("Content-Length") if hasattr(hdrs, "get") else None
        if cl_raw is not None and str(cl_raw).strip().isdigit() and int(str(cl_raw).strip()) > max_bytes:
            self.last_metrics["errors"] += 1
            return _SdkFetchResponse(
                ok=False,
                url=url,
                status=status,
                error=f"Content-Length ({cl_raw}) exceeds max_bytes ({max_bytes})",
                error_category="size_limit_exceeded",
            )
        chunks: List[bytes] = []
        total = 0
        chunk_size = 1024 * 1024
        while True:
            chunk = resp.read(chunk_size)
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                self.last_metrics["errors"] += 1
                return _SdkFetchResponse(
                    ok=False,
                    url=url,
                    status=status,
                    error=f"Streamed payload exceeded max_bytes ({max_bytes})",
                    error_category="size_limit_exceeded",
                    bytes_read=total,
                )
            chunks.append(chunk)
        body = b"".join(chunks)
        self.last_metrics["bytes_downloaded"] += len(body)
        return _SdkFetchResponse(
            ok=True,
            url=url,
            status=status,
            body=body,
            etag=str(hdrs.get("ETag") or prev_etag if hasattr(hdrs, "get") else prev_etag),
            last_modified=str(hdrs.get("Last-Modified") or prev_last_modified if hasattr(hdrs, "get") else prev_last_modified),
            bytes_read=len(body),
        )

    def _store_snapshot_gz(self, snap: Dict[str, Any]) -> Tuple[str, int]:
        """Persist full SDK snapshot ASTs compressed in .cache/ and return (sha256, gz_bytes)."""
        if self.cache is not None and hasattr(self.cache, "put_json_gz"):
            res = self.cache.put_json_gz(
                snap,
                meta={"version": snap.get("version", ""), "wheel_sha256": snap.get("wheel_sha256", "")},
            )
            return str(res.get("sha256") or ""), int(res.get("gz_bytes") or 0)
        raw = json.dumps(snap, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        return hashlib.sha256(raw).hexdigest(), len(raw)

    def _load_or_migrate_snapshot(self, pstate: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], str, str]:
        """Load previous full snapshot from .cache/ (auto-migrating legacy inline state).

        Returns ``(snapshot_or_none, cache_status, cache_error)``.
        """
        legacy = pstate.get("latest_snapshot")
        if isinstance(legacy, dict):
            # Auto-migrate inline AST snapshot into compressed .cache/ pointer
            if self.cache is not None and hasattr(self.cache, "put_json_gz"):
                sha, gz_bytes = self._store_snapshot_gz(legacy)
                pstate["ast_cache_sha256"] = sha
                pstate["ast_cache_gz_bytes"] = gz_bytes
                pstate["snapshot_summary"] = _build_compact_snapshot_summary(legacy)
                pstate.pop("latest_snapshot", None)
                return legacy, "migrated", ""
            return legacy, "inline", ""

        sha = str(pstate.get("ast_cache_sha256") or "").strip().lower()
        if not sha:
            return None, "none", ""
        if self.cache is None:
            return None, "missing", "no_cache_configured"
        if hasattr(self.cache, "inspect_json_gz_status"):
            st = self.cache.inspect_json_gz_status(sha)
            return st.get("payload"), str(st.get("status") or "missing"), str(st.get("error") or "")
        if hasattr(self.cache, "get_json_gz"):
            payload = self.cache.get_json_gz(sha)
            return payload, ("ok" if payload is not None else "missing"), ("" if payload is not None else "missing")
        return None, "missing", "cache_missing_json_gz_api"

    def _download_wheel_cached(self, wheel_meta: Dict[str, Any]) -> Tuple[Optional[bytes], str, str]:
        """Download wheel via resumable verified HTTPS + SHA-256 content cache.

        Returns ``(wheel_bytes, error_message, error_category)``.
        """
        wurl = str(wheel_meta.get("url") or "")
        expected_sha = str(wheel_meta.get("sha256") or "").strip().lower()
        declared_size = int(wheel_meta.get("size") or 0)
        if not wurl:
            return None, "Wheel metadata missing URL", "parse_error"
        if declared_size > self.max_wheel_bytes:
            return (
                None,
                f"Wheel declared size ({declared_size}) exceeds max_wheel_bytes ({self.max_wheel_bytes})",
                "size_limit",
            )
        if self.cache is not None and expected_sha:
            cached = self.cache.get(expected_sha)
            if isinstance(cached, (bytes, bytearray)) and hashlib.sha256(cached).hexdigest() == expected_sha:
                self.last_metrics["cache_hits"] += 1
                self.last_metrics["bytes_skipped"] += len(cached)
                return bytes(cached), "", ""

        if self._wheel_fetcher is not None:
            tmp_dest: Optional[pathlib.Path] = None
            if self.cache_dir is not None:
                self.cache_dir.mkdir(parents=True, exist_ok=True)
                tmp_dest = self.cache_dir / f".dl_{expected_sha[:16] or 'wheel'}_{time.monotonic_ns()}.whl"
            try:
                resp = self._wheel_fetcher.download_resumable_verified(
                    wurl,
                    dest_path=tmp_dest,
                    expected_sha256=expected_sha or None,
                    chunk_bytes=self.wheel_chunk_bytes,
                    max_bytes=self.max_wheel_bytes,
                    max_retries=self.max_retries,
                    timeout=self.timeout,
                    headers=DEFAULT_HEADERS,
                )
                self.last_metrics["requests"] += 1
                if not resp.ok:
                    self.last_metrics["errors"] += 1
                    cat = str(resp.error_category or "network_error")
                    return None, str(resp.error or "Wheel download failed"), cat
                wheel_data = pathlib.Path(resp.dest_path).read_bytes() if resp.dest_path else bytes(resp.body or b"")
                self.last_metrics["bytes_downloaded"] += len(wheel_data)
                if not wheel_data:
                    self.last_metrics["errors"] += 1
                    return None, "Empty wheel download", "truncated_download"
                if self.cache is not None:
                    try:
                        self.cache.put(wheel_data, meta={"filename": wheel_meta.get("filename", ""), "url": wurl})
                    except Exception:
                        pass
                return wheel_data, "", ""
            finally:
                if tmp_dest is not None:
                    tmp_dest.unlink(missing_ok=True)

        resp = self._fetch_conditional(wurl, max_bytes=self.max_wheel_bytes)
        if not resp.ok or not resp.body:
            cat = "size_limit" if resp.error_category == "size_limit_exceeded" else (resp.error_category or "network_error")
            return None, resp.error or "Empty wheel download", cat
        actual_sha = hashlib.sha256(resp.body).hexdigest()
        if expected_sha and actual_sha != expected_sha:
            return None, f"Wheel SHA-256 mismatch: expected {expected_sha}, got {actual_sha}", "checksum_mismatch"
        if self.cache is not None:
            try:
                self.cache.put(resp.body, meta={"filename": wheel_meta.get("filename", ""), "url": wurl})
            except Exception:
                pass
        return resp.body, "", ""

    def scan_pypi_and_wheel(
        self,
        state: Dict[str, Any],
        novelty_db: Dict[str, Any],
        *,
        backfill: bool = False,
        skip_discord: bool = True,
    ) -> Tuple[List[Dict[str, Any]], bool]:
        """Monitor PyPI ``google-antigravity`` and inspect one manylinux x86_64 wheel on change."""
        now_dt = self._now_fn()
        now_iso = now_dt.isoformat()
        pstate = state.setdefault("pypi", {})
        hstate = state.setdefault("health", {})
        prev_h = hstate.get(f"pypi:{PYPI_PACKAGE_NAME}") if isinstance(hstate.get(f"pypi:{PYPI_PACKAGE_NAME}"), dict) else {}
        prev_success = str(prev_h.get("last_successful_check") or "")
        prev_change = str(prev_h.get("last_meaningful_change") or "")
        prev_processed = str(prev_h.get("last_successfully_processed_version") or pstate.get("processed_version") or "")
        prev_observed = str(prev_h.get("current_observed_version") or pstate.get("observed_version") or "")
        prev_failures = int(prev_h.get("consecutive_failures") or 0)

        prev_snap, cache_status, cache_err = self._load_or_migrate_snapshot(pstate)
        migrated_legacy = cache_status == "migrated"
        cache_fallbacks = 0
        cache_anomalies: List[str] = []
        if cache_status in ("missing", "corrupt", "integrity_mismatch", "invalid_key"):
            cache_fallbacks += 1
            self.last_metrics["fallback_events"] += 1
            cache_anomalies.append(f"snapshot_cache_{cache_status}")

        def _fail(
            err_cat: str,
            observed_ver: str = "",
            anomaly: str = "",
            *,
            meta_ok: bool = False,
            deep_required: bool = True,
            deep_ok: Optional[bool] = None,
        ) -> Tuple[List[Dict[str, Any]], bool]:
            anoms = list(cache_anomalies)
            if anomaly:
                anoms.append(anomaly)
            rec = _build_health_dict(
                last_attempted_check=now_iso,
                last_successful_check=prev_success,
                last_meaningful_change=prev_change,
                current_observed_version=observed_ver or prev_observed,
                last_successfully_processed_version=prev_processed,
                consecutive_failures=prev_failures + 1,
                error_category=err_cat,
                coverage_completeness=0.5 if (meta_ok and deep_ok is False) else 0.0,
                now_dt=now_dt,
                metadata_status="unavailable",
                anomalies=anoms,
                metadata_check_ok=meta_ok,
                deep_inspection_ok=deep_ok,
                deep_inspection_required=deep_required,
                fallback_events=cache_fallbacks,
            )
            hstate[f"pypi:{PYPI_PACKAGE_NAME}"] = rec
            self.last_health_records[f"pypi:{PYPI_PACKAGE_NAME}"] = rec
            return [], migrated_legacy

        resp = self._fetch_conditional(
            PYPI_PACKAGE_URL,
            etag=str(pstate.get("etag") or ""),
            last_modified=str(pstate.get("last_modified") or ""),
            max_bytes=16_000_000,
        )
        if not resp.ok:
            return _fail(resp.error_category or "network_error", anomaly=resp.error[:120], meta_ok=False, deep_required=False)

        if resp.not_modified:
            if prev_snap is None and pstate.get("ast_cache_sha256"):
                # Snapshot pointer existed but .cache/ entry is missing/corrupt; cannot claim healthy 1.0
                return _fail(
                    "cache_unavailable",
                    observed_ver=prev_processed or prev_observed,
                    anomaly=f"snapshot_cache_{cache_status}:{cache_err[:80]}",
                    meta_ok=True,
                    deep_required=True,
                    deep_ok=False,
                )
            rec = _build_health_dict(
                last_attempted_check=now_iso,
                last_successful_check=now_iso,
                last_meaningful_change=prev_change,
                current_observed_version=prev_processed or prev_observed,
                last_successfully_processed_version=prev_processed,
                consecutive_failures=0,
                error_category="",
                coverage_completeness=1.0,
                now_dt=now_dt,
                metadata_status="unchanged",
                anomalies=cache_anomalies,
                metadata_check_ok=True,
                deep_inspection_ok=True if prev_snap is not None else None,
                deep_inspection_required=bool(pstate.get("ast_cache_sha256")),
                fallback_events=cache_fallbacks,
            )
            hstate[f"pypi:{PYPI_PACKAGE_NAME}"] = rec
            self.last_health_records[f"pypi:{PYPI_PACKAGE_NAME}"] = rec
            return [], migrated_legacy

        try:
            meta = parse_pypi_sdk_metadata(resp.body)
        except Exception as exc:
            return _fail("parse_error", anomaly=f"pypi_parse_error:{exc}", meta_ok=False, deep_required=False)

        version = meta["version"]
        wheel_meta = meta.get("wheel")

        # Same version already inspected AND its cached snapshot is intact -> skip wheel download
        if prev_snap is not None and prev_processed == version:
            pstate["etag"] = resp.etag or pstate.get("etag", "")
            pstate["last_modified"] = resp.last_modified or pstate.get("last_modified", "")
            self.last_metrics["bytes_skipped"] += int((wheel_meta or {}).get("size") or 0)
            rec = _build_health_dict(
                last_attempted_check=now_iso,
                last_successful_check=now_iso,
                last_meaningful_change=prev_change,
                current_observed_version=version,
                last_successfully_processed_version=version,
                consecutive_failures=0,
                error_category="",
                coverage_completeness=1.0,
                now_dt=now_dt,
                metadata_status="unchanged",
                anomalies=cache_anomalies,
                metadata_check_ok=True,
                deep_inspection_ok=True,
                deep_inspection_required=False,
                fallback_events=cache_fallbacks,
            )
            hstate[f"pypi:{PYPI_PACKAGE_NAME}"] = rec
            self.last_health_records[f"pypi:{PYPI_PACKAGE_NAME}"] = rec
            return [], migrated_legacy

        # Deep wheel inspection is REQUIRED (new version, unseeded baseline, or missing/corrupt cached snapshot)
        if not wheel_meta:
            return _fail(
                "missing_manylinux_wheel",
                observed_ver=version,
                anomaly="no_manylinux_x86_64_wheel",
                meta_ok=True,
                deep_required=True,
                deep_ok=False,
            )

        wheel_bytes, dl_err, dl_cat = self._download_wheel_cached(wheel_meta)
        if wheel_bytes is None:
            return _fail(
                dl_cat or "network_error",
                observed_ver=version,
                anomaly=dl_err[:160],
                meta_ok=True,
                deep_required=True,
                deep_ok=False,
            )

        try:
            new_snap = inspect_wheel_bytes(
                wheel_bytes,
                version=version,
                filename=wheel_meta.get("filename", ""),
                max_uncompressed_bytes=self.max_uncompressed_bytes,
            )
        except Exception as exc:
            return _fail(
                "parse_error",
                observed_ver=version,
                anomaly=f"wheel_inspect_error:{exc}",
                meta_ok=True,
                deep_required=True,
                deep_ok=False,
            )

        is_seed = bool(backfill or not pstate.get("baseline_seeded"))
        is_cache_heal = bool(prev_processed == version and prev_snap is None and pstate.get("baseline_seeded"))
        if prev_snap is not None:
            diff = diff_sdk_snapshots(prev_snap, new_snap)
        elif not is_seed and not is_cache_heal and prev_processed and prev_processed != version:
            # Prior AST cache was evicted/corrupted, but a NEW SDK version arrived between runner sessions:
            # diff against compact snapshot_summary persisted in state JSON so the new release is NEVER absorbed silently.
            prev_sum = pstate.get("snapshot_summary") if isinstance(pstate.get("snapshot_summary"), dict) else {}
            prev_lh_sha = str(prev_sum.get("localharness_sha256") or "")
            new_lh_sha = str((new_snap.get("localharness") or {}).get("sha256") or "")
            diff = {
                "has_changes": True,
                "is_metadata_only_change": False,
                "cache_rebuilt": True,
                "baseline_cache_status": cache_status,
                "added_pb2": [],
                "removed_pb2": [],
                "modified_pb2": [],
                "added_models": [],
                "removed_models": [],
                "added_model_enums": [],
                "removed_model_enums": [],
                "added_python_defs": [],
                "removed_python_defs": [],
                "modified_python_defs": [],
                "localharness_changed": bool(prev_lh_sha and new_lh_sha and prev_lh_sha != new_lh_sha),
                "localharness_diff": {},
            }
        else:
            diff = {
                "has_changes": False,
                "is_metadata_only_change": False,
                "added_pb2": [],
                "removed_pb2": [],
                "modified_pb2": [],
                "added_models": [],
                "removed_models": [],
                "added_model_enums": [],
                "removed_model_enums": [],
                "added_python_defs": [],
                "removed_python_defs": [],
                "modified_python_defs": [],
                "localharness_changed": False,
                "localharness_diff": {},
            }

        # Store full AST snapshot compressed in .cache/; keep ONLY compact pointer + summary in state JSON
        ast_sha, ast_gz_bytes = self._store_snapshot_gz(new_snap)
        pstate["etag"] = resp.etag
        pstate["last_modified"] = resp.last_modified
        pstate["observed_version"] = version
        pstate["processed_version"] = version
        pstate["wheel_sha256"] = new_snap["wheel_sha256"]
        pstate["wheel_filename"] = new_snap["filename"]
        pstate["ast_cache_sha256"] = ast_sha
        pstate["ast_cache_gz_bytes"] = ast_gz_bytes
        pstate["snapshot_summary"] = _build_compact_snapshot_summary(new_snap)
        pstate.pop("latest_snapshot", None)
        pstate["baseline_seeded"] = True
        history = list(pstate.get("version_history") or [])
        if not history or history[-1].get("version") != version:
            history.append({
                "version": version,
                "wheel_sha256": new_snap["wheel_sha256"],
                "ast_cache_sha256": ast_sha,
                "pb2_count": new_snap["pb2_count"],
                "localharness_sha256": (new_snap.get("localharness") or {}).get("sha256", ""),
                "observed_at": now_iso,
            })
            pstate["version_history"] = history[-50:]

        upsert_finding(
            novelty_db,
            finding_id=f"antigravity-sdk:{version}",
            subject=f"google-antigravity {version}",
            classification="NEWLY_DISCOVERED_HISTORICAL" if (is_seed or is_cache_heal) else "NEW_IMPLEMENTATION",
            observed_at=now_iso,
            artifact=f"google-antigravity@{version}",
            current_values={
                "version": version,
                "wheel_sha256": new_snap["wheel_sha256"],
                "pb2_count": new_snap["pb2_count"],
                "models_count": len(new_snap["models"]),
                "model_enums_count": len(new_snap["model_enums"]),
                "localharness_sha256": (new_snap.get("localharness") or {}).get("sha256", ""),
            },
            provenance={"source": f"pypi:{PYPI_PACKAGE_NAME}", "url": wheel_meta.get("url", ""), "artifact_sha256": new_snap["wheel_sha256"]},
            confidence="high",
        )

        emitted_alerts: List[Dict[str, Any]] = []
        if not is_seed and not is_cache_heal and diff["has_changes"] and not diff["is_metadata_only_change"]:
            alert = {
                "category": "new_unannounced_model" if (diff["added_models"] or diff["added_model_enums"]) else "sdk_wheel_change",
                "subject": f"google-antigravity {prev_processed} -> {version}",
                "provider_name": "Google",
                "provider_slug": "google",
                "observed_at": now_iso,
                "skip_discord": bool(skip_discord),
                "diff": diff,
                "wheel_sha256": new_snap["wheel_sha256"],
                "public_summary": (
                    f"google-antigravity {version} updated: "
                    f"{len(diff['added_pb2']) + len(diff['modified_pb2'])} pb2 changes, "
                    f"{len(diff['added_models'])} new models, "
                    f"{len(diff['added_model_enums'])} new MODEL_* enums, "
                    f"localharness_changed={diff['localharness_changed']}."
                ),
            }
            emitted_alerts.append(alert)
            self.last_alerts.append(alert)

        if is_cache_heal:
            cache_anomalies.append("snapshot_cache_recovered")
        rec = _build_health_dict(
            last_attempted_check=now_iso,
            last_successful_check=now_iso,
            last_meaningful_change=prev_change if is_cache_heal else now_iso,
            current_observed_version=version,
            last_successfully_processed_version=version,
            consecutive_failures=0,
            error_category="",
            coverage_completeness=1.0,
            now_dt=now_dt,
            metadata_status="unchanged" if is_cache_heal else "updated",
            anomalies=cache_anomalies,
            metadata_check_ok=True,
            deep_inspection_ok=True,
            deep_inspection_required=True,
            fallback_events=cache_fallbacks,
        )
        hstate[f"pypi:{PYPI_PACKAGE_NAME}"] = rec
        self.last_health_records[f"pypi:{PYPI_PACKAGE_NAME}"] = rec
        return emitted_alerts, True

    def scan_github_metadata(
        self,
        state: Dict[str, Any],
        novelty_db: Dict[str, Any],
        *,
        backfill: bool = False,
        skip_discord: bool = True,
    ) -> Tuple[List[Dict[str, Any]], bool]:
        """Monitor GitHub ``CHANGELOG.md``, tags, and ``.proto`` listings conditionally."""
        now_dt = self._now_fn()
        now_iso = now_dt.isoformat()
        gstate = state.setdefault("github", {})
        hstate = state.setdefault("health", {})
        gh_key = f"github:{GITHUB_REPO}"
        prev_h = hstate.get(gh_key) if isinstance(hstate.get(gh_key), dict) else {}
        prev_success = str(prev_h.get("last_successful_check") or "")
        prev_change = str(prev_h.get("last_meaningful_change") or "")
        prev_processed = str(prev_h.get("last_successfully_processed_version") or gstate.get("latest_tag") or "")
        prev_observed = str(prev_h.get("current_observed_version") or gstate.get("latest_tag") or "")
        prev_failures = int(prev_h.get("consecutive_failures") or 0)

        endpoints = (
            ("changelog", GITHUB_CHANGELOG_URL),
            ("tags", GITHUB_TAGS_URL),
            ("proto_tree", GITHUB_TREE_URL),
        )
        required_endpoints = ("tags", "proto_tree")
        required_ok = 0
        changelog_error = False
        changelog_present = bool(gstate.get("changelog_present", False))
        optional_endpoints: Dict[str, str] = {}
        any_changed = False
        first_err_cat = ""
        anoms: List[str] = []
        is_seed = bool(backfill or not gstate.get("baseline_seeded"))
        emitted: List[Dict[str, Any]] = []
        changes: Dict[str, Any] = {}

        for ek, url in endpoints:
            estate = gstate.setdefault(ek, {})
            is_optional = ek == "changelog"
            resp = self._fetch_conditional(
                url,
                etag=str(estate.get("etag") or ""),
                last_modified=str(estate.get("last_modified") or ""),
                max_bytes=8_000_000,
                allow_optional_404=is_optional,
            )
            if not resp.ok:
                if is_optional and (resp.status == 404 or resp.error_category in ("http_404", "not_found")):
                    estate["optional_missing"] = True
                    estate["present"] = False
                    changelog_present = False
                    optional_endpoints["changelog"] = "absent_404"
                    continue
                if is_optional:
                    changelog_error = True
                    optional_endpoints["changelog"] = "error"
                first_err_cat = first_err_cat or resp.error_category or "network_error"
                anoms.append(f"{ek}:{resp.error_category or 'error'}")
                continue
            if resp.not_modified:
                if is_optional:
                    estate["optional_missing"] = False
                    estate["present"] = True
                    changelog_present = True
                    optional_endpoints["changelog"] = "present"
                else:
                    required_ok += 1
                continue
            try:
                if ek == "changelog":
                    sha = hashlib.sha256(resp.body).hexdigest()
                    estate["optional_missing"] = False
                    estate["present"] = True
                    changelog_present = True
                    optional_endpoints["changelog"] = "present"
                    if sha != estate.get("sha256"):
                        changes["changelog_sha256"] = {"before": estate.get("sha256", ""), "after": sha}
                        estate["sha256"] = sha
                        estate["size"] = len(resp.body)
                        any_changed = True
                elif ek == "tags":
                    tags = parse_github_tags(resp.body)
                    tag_names = [t["name"] for t in tags]
                    prev_names = list(estate.get("names") or [])
                    added_tags = sorted(set(tag_names) - set(prev_names))
                    if added_tags or "names" not in estate:
                        if added_tags:
                            changes["added_tags"] = added_tags
                            any_changed = True
                        estate["names"] = tag_names
                        latest = sorted(tag_names, key=_semver_key)[-1] if tag_names else ""
                        if latest:
                            gstate["latest_tag"] = latest
                elif ek == "proto_tree":
                    protos = parse_github_proto_listing(resp.body)
                    prev_protos = estate.get("files") if isinstance(estate.get("files"), dict) else {}
                    added_p = sorted(set(protos) - set(prev_protos))
                    removed_p = sorted(set(prev_protos) - set(protos))
                    modified_p = sorted(k for k in (set(protos) & set(prev_protos)) if prev_protos[k] != protos[k])
                    if added_p or removed_p or modified_p or "files" not in estate:
                        if added_p or removed_p or modified_p:
                            changes["protos"] = {"added": added_p, "removed": removed_p, "modified": modified_p}
                            any_changed = True
                        estate["files"] = protos
                estate["etag"] = resp.etag
                estate["last_modified"] = resp.last_modified
                if not is_optional:
                    required_ok += 1
            except Exception as exc:
                if is_optional:
                    changelog_error = True
                    optional_endpoints["changelog"] = "error"
                first_err_cat = first_err_cat or "parse_error"
                anoms.append(f"{ek}:parse_error:{exc}")

        gstate["changelog_present"] = changelog_present
        gstate["optional_endpoints"] = dict(optional_endpoints)
        complete = (required_ok == len(required_endpoints)) and not changelog_error
        if changelog_error:
            coverage = required_ok / len(endpoints)
        else:
            coverage = required_ok / len(required_endpoints)

        if complete and is_seed:
            gstate["baseline_seeded"] = True

        latest_tag = str(gstate.get("latest_tag") or "")
        if not is_seed and any_changed and changes:
            alert = {
                "category": "sdk_github_change",
                "subject": f"{GITHUB_REPO} update",
                "provider_name": "Google",
                "provider_slug": "google",
                "observed_at": now_iso,
                "skip_discord": bool(skip_discord),
                "changes": changes,
                "public_summary": f"Updated {GITHUB_REPO} metadata: {', '.join(sorted(changes.keys()))}.",
            }
            emitted.append(alert)
            self.last_alerts.append(alert)

        meta_status = "unavailable" if (required_ok == 0 and not changelog_present) else ("updated" if any_changed else "unchanged")
        last_success_ts = now_iso if complete else prev_success
        last_processed_ver = latest_tag if complete else prev_processed
        last_change_ts = now_iso if any_changed else prev_change
        new_failures = 0 if complete else (prev_failures + 1)

        rec = _build_health_dict(
            last_attempted_check=now_iso,
            last_successful_check=last_success_ts,
            last_meaningful_change=last_change_ts,
            current_observed_version=latest_tag or prev_observed,
            last_successfully_processed_version=last_processed_ver,
            consecutive_failures=new_failures,
            error_category="" if complete else first_err_cat,
            coverage_completeness=coverage,
            now_dt=now_dt,
            metadata_status=meta_status,
            anomalies=anoms,
            metadata_check_ok=(required_ok > 0),
            deep_inspection_ok=complete if required_ok > 0 else None,
            deep_inspection_required=False,
            fallback_events=0,
        )
        rec["changelog_present"] = bool(gstate.get("changelog_present", False))
        rec["optional_endpoints"] = dict(optional_endpoints)
        hstate[gh_key] = rec
        self.last_health_records[gh_key] = rec
        return emitted, any_changed

    def scan(
        self,
        *,
        backfill: Optional[bool] = None,
        skip_discord: Optional[bool] = None,
    ) -> Dict[str, Any]:
        """Run PyPI wheel + GitHub SDK checks, persist state, and return structured report."""
        self.last_alerts = []
        self.last_health_records = {}
        eff_backfill = self.backfill if backfill is None else bool(backfill)
        eff_skip_discord = self.skip_discord if skip_discord is None else bool(skip_discord)

        state = self._baseline_store if self._baseline_store is not None else self._load_state()
        novelty_db = load_novelty_db(self.novelty_db_path)

        a1, ch1 = self.scan_pypi_and_wheel(state, novelty_db, backfill=eff_backfill, skip_discord=eff_skip_discord)
        a2, ch2 = self.scan_github_metadata(state, novelty_db, backfill=eff_backfill, skip_discord=eff_skip_discord)

        now_dt = self._now_fn()
        now_iso = now_dt.isoformat()
        pypi_rec = self.last_health_records.get(f"pypi:{PYPI_PACKAGE_NAME}", {})
        gh_rec = self.last_health_records.get(f"github:{GITHUB_REPO}", {})
        hstate = state.setdefault("health", {})
        prev_agg = hstate.get("antigravity_sdk") if isinstance(hstate.get("antigravity_sdk"), dict) else {}

        pypi_healthy = pypi_rec.get("health_status") == "healthy" and pypi_rec.get("coverage_completeness") == 1.0
        gh_healthy = gh_rec.get("health_status") == "healthy" and gh_rec.get("coverage_completeness") == 1.0
        cov = round((float(pypi_rec.get("coverage_completeness") or 0.0) + float(gh_rec.get("coverage_completeness") or 0.0)) / 2.0, 4)
        both_ok = pypi_healthy and gh_healthy
        statuses = (pypi_rec.get("metadata_status"), gh_rec.get("metadata_status"))
        agg_meta = (
            "unavailable" if statuses == ("unavailable", "unavailable")
            else ("updated" if "updated" in statuses else "unchanged")
        )
        agg_meta_ok = bool(pypi_rec.get("metadata_check_ok") or gh_rec.get("metadata_check_ok"))
        agg_deep_req = bool(pypi_rec.get("deep_inspection_required") or gh_rec.get("deep_inspection_required"))
        agg_deep_ok: Optional[bool]
        if pypi_rec.get("deep_inspection_required") and pypi_rec.get("deep_inspection_ok") is False:
            agg_deep_ok = False
        elif both_ok:
            agg_deep_ok = True
        else:
            agg_deep_ok = None
        agg_fallbacks = int(pypi_rec.get("fallback_events") or 0) + int(gh_rec.get("fallback_events") or 0)
        agg_err_cat = "" if both_ok else str(pypi_rec.get("error_category") or gh_rec.get("error_category") or "")
        agg_rec = _build_health_dict(
            last_attempted_check=now_iso,
            last_successful_check=now_iso if both_ok else str(prev_agg.get("last_successful_check") or ""),
            last_meaningful_change=now_iso if (ch1 or ch2) else str(prev_agg.get("last_meaningful_change") or ""),
            current_observed_version=str(pypi_rec.get("current_observed_version") or gh_rec.get("current_observed_version") or ""),
            last_successfully_processed_version=(
                str(pypi_rec.get("last_successfully_processed_version") or "")
                if both_ok
                else str(prev_agg.get("last_successfully_processed_version") or "")
            ),
            consecutive_failures=0 if both_ok else max(
                int(pypi_rec.get("consecutive_failures") or 0),
                int(gh_rec.get("consecutive_failures") or 0),
            ),
            error_category=agg_err_cat,
            coverage_completeness=1.0 if both_ok else cov,
            now_dt=now_dt,
            metadata_status=agg_meta,
            metadata_check_ok=agg_meta_ok,
            deep_inspection_ok=agg_deep_ok,
            deep_inspection_required=agg_deep_req,
            fallback_events=agg_fallbacks,
        )
        # Keep PyPI independence visible: if PyPI succeeded while GitHub has a genuine error, report degraded (not unavailable).
        if pypi_healthy and not both_ok and agg_rec["health_status"] == "unavailable":
            agg_rec["health_status"] = "degraded"
        agg_rec["changelog_present"] = bool(gh_rec.get("changelog_present", False))
        agg_rec["optional_endpoints"] = dict(gh_rec.get("optional_endpoints") or {})
        hstate["antigravity_sdk"] = agg_rec
        self.last_health_records["antigravity_sdk"] = agg_rec

        if self._baseline_store is None:
            self._save_state(state)
        if ch1 or ch2:
            save_novelty_db(novelty_db, self.novelty_db_path)

        return {
            "status": agg_rec["health_status"],
            "metadata_status": agg_meta,
            "version": str((state.get("pypi") or {}).get("processed_version") or ""),
            "changed": bool(ch1 or ch2),
            "alerts": list(a1 + a2),
            "health": dict(self.last_health_records),
            "metrics": dict(self.last_metrics),
        }
