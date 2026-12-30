"""DeepSeek Harness release & npm registry scanner.

Monitors official DeepSeek Harness release surfaces (read-only, verified TLS):
- GitHub Releases: ``https://api.github.com/repos/deepseek-ai/deepseek-harness/releases?per_page=100``
- npm Registry: ``https://registry.npmjs.org/@deepseek-ai%2Fdsh``

Tracks ALL release candidates (``rc.*``) plus ``alpha``, ``stage``, ``beta``,
and ``stable`` releases as well as npm ``dist-tags`` (``latest``, ``next``,
``alpha``, ``stage``). Stores full release payloads and optional read-only
tarball extraction snapshots gzipped and SHA-256 content-addressed in
``.cache/deepseek_harness/`` so ``data/deepseek_harness_state.json`` stays
compact (< 250 KB).

Shadow-mode safe by default (``skip_discord=True``) and supports silent
historical baseline seeding (``backfill=True`` or unseeded initial state)
with zero alerts emitted and ``NEWLY_DISCOVERED_HISTORICAL`` records persisted
to ``novelty_db``.
"""

from __future__ import annotations

import base64
from datetime import datetime, timezone
import hashlib
import io
import json
import os
import pathlib
import re
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

from tracker.artifact_extractor import (
    ArtifactCacheManager,
    ConditionalFetcher,
    FetchResponse,
    MetricsRecorder,
    inspect_tar_gz_stream,
)
from tracker.extractor import extract_models_from_text
from tracker.novelty_db import (
    NOVELTY_DB_FILE,
    load_novelty_db,
    save_novelty_db,
    upsert_finding,
)
from tracker.source_health import build_health_record, should_advance_baseline
from tracker.state import exclusive, replace_text

ROOT_DIR = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_STATE_FILE = ROOT_DIR / "data" / "deepseek_harness_state.json"
DEFAULT_CACHE_DIR = ROOT_DIR / ".cache" / "deepseek_harness"

GITHUB_REPO = "deepseek-ai/deepseek-harness"
GITHUB_RELEASES_URL = f"https://api.github.com/repos/{GITHUB_REPO}/releases?per_page=100"
NPM_PACKAGE_NAME = "@deepseek-ai/dsh"
NPM_REGISTRY_URL = "https://registry.npmjs.org/@deepseek-ai%2Fdsh"

GITHUB_HEALTH_KEY = f"github:{GITHUB_REPO}"
NPM_HEALTH_KEY = f"npm:{NPM_PACKAGE_NAME}"
AGGREGATE_HEALTH_KEY = "deepseek-harness"

DEFAULT_MAX_TARBALL_BYTES = 25_000_000
DEFAULT_MAX_TARBALL_UNCOMPRESSED_BYTES = 64_000_000
DEFAULT_MAX_TARBALL_CONTENT_BYTES = 24_000_000
DEFAULT_MAX_STATE_BYTES = 240_000
DEFAULT_TIMEOUT = 20.0
DEFAULT_MAX_RETRIES = 3
DEFAULT_STALE_AFTER_SECONDS = 7 * 86400.0
DEFAULT_USER_AGENT = "ModelPulse-Tracker/2.1 (+https://github.com/statswire/modelpulse)"
DEFAULT_MONITORED_DIST_TAGS = ("latest", "next", "alpha", "stage", "beta")

_CHANNEL_ORDER: Dict[str, int] = {
    "stage": 0,
    "alpha": 1,
    "beta": 2,
    "rc": 3,
    "stable": 4,
}
_VERSION_RE = re.compile(
    r"^(?:dsh-)?v?(?P<base>\d+\.\d+\.\d+)(?:-(?P<pre>[A-Za-z0-9.-]+))?$"
)
_PRE_CHANNEL_RE = re.compile(
    r"^(?P<chan>rc|alpha|beta|stage|canary|nightly|dev)(?:\.?(?P<num>\d+))?",
    re.IGNORECASE,
)
_PR_REF_RE = re.compile(r"#(\d{2,7})\b")
_HEADING_RE = re.compile(r"(?:^|\n)\s*(?:#{2,4}\s*|<h[2-4][^>]*>)\s*([^<\r\n#]+)", re.IGNORECASE)
_PROVIDER_CONFIG_RE = re.compile(
    r"\b(?:deepseek[-_ ]?(?:account|auth|api|chat|reasoner|provider)|"
    r"provider(?:s|[-_ ]?config)?|pi-ai|openrouter|openai|anthropic|bedrock|vertex|azure|"
    r"base[-_]?url|api[-_]?key|default[-_]?model|model[-_]?picker|model[-_]?config|"
    r"clientModelConfigs|endpoint|subagent|opencode|oar)\b",
    re.IGNORECASE,
)
_REASONING_CTRL_RE = re.compile(
    r"\b(?:reasoning[-_ ]?effort|reasoningEffort|effort[-_ ]?levels?|default[-_ ]?effort|"
    r"thinking[-_ ]?budget|thinkingBudget|thinking[-_ ]?level|thinkingLevel|"
    r"thinking[-_ ]?config|thinkingConfig|reasoning[-_ ]?config|extended[-_ ]?thinking|"
    r"max[-_ ]?thinking[-_ ]?tokens|max[-_ ]?output[-_ ]?tokens|auto[-_ ]?review)\b",
    re.IGNORECASE,
)
_TOOL_PLUGIN_RE = re.compile(
    r"(?:@deepseek-ai/dsh-[a-z0-9-]+|"
    r"\b(?:apply_patch|computer[-_ ]?use|cua|session[-_ ]?search|sandbox|landlock|"
    r"mcp|shell-local|powershell|bash|web_search|tool\.call\.[a-z_]+|plugin[-_ ]?manager)\b)",
    re.IGNORECASE,
)
_ENDPOINT_URL_RE = re.compile(
    r"https://(?:api\.deepseek\.com|chat\.deepseek\.com|openrouter\.ai|api\.openai\.com|"
    r"api\.anthropic\.com)[A-Za-z0-9_./:-]*",
    re.IGNORECASE,
)
_TARBALL_TEXT_SUFFIXES = (".json", ".js", ".mjs", ".cjs", ".ts", ".md", ".yaml", ".yml", ".txt")
_DIST_TAG_MAX_VERSIONS_STORED = 120


def _utcnow() -> datetime:
    return datetime.now(timezone.utc)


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


def _sha256_text(text: str) -> str:
    return hashlib.sha256((text or "").encode("utf-8")).hexdigest()


def parse_dsh_version(tag_or_version: str) -> Dict[str, Any]:
    """Parse a GitHub tag (e.g. ``dsh-v0.4.0-rc.2``) or npm version (``0.4.0-rc.2``)."""
    raw = str(tag_or_version or "").strip()
    m = _VERSION_RE.match(raw)
    if not m:
        return {
            "raw": raw,
            "version": raw,
            "base_version": "",
            "channel": "unknown",
            "prerelease": "",
            "prerelease_num": None,
            "valid": False,
            "sort_key": (0, 0, 0, -1, 0),
        }
    base = m.group("base")
    pre = (m.group("pre") or "").strip()
    maj, minor, patch = (int(p) for p in base.split("."))
    if not pre:
        channel = "stable"
        pre_num: Optional[int] = None
    else:
        pm = _PRE_CHANNEL_RE.match(pre)
        if pm:
            channel = pm.group("chan").lower()
            pre_num = int(pm.group("num")) if pm.group("num") is not None else 0
        else:
            channel = "prerelease"
            num_m = re.search(r"(\d+)", pre)
            pre_num = int(num_m.group(1)) if num_m else 0
    rank = _CHANNEL_ORDER.get(channel, 0)
    norm_ver = f"{base}-{pre}" if pre else base
    return {
        "raw": raw,
        "version": norm_ver,
        "base_version": base,
        "channel": channel,
        "prerelease": pre,
        "prerelease_num": pre_num,
        "valid": True,
        "sort_key": (maj, minor, patch, rank, pre_num or 0),
    }


def extract_release_signals(body: str) -> Dict[str, Any]:
    """Extract model IDs, provider/config keywords, reasoning controls, tools, and PR refs."""
    text = str(body or "")
    models = sorted(extract_models_from_text(text))
    provider_kw = sorted({m.group(0).lower() for m in _PROVIDER_CONFIG_RE.finditer(text)})
    reasoning_kw = sorted({m.group(0).lower() for m in _REASONING_CTRL_RE.finditer(text)})
    tools_plugins = sorted({m.group(0).lower() for m in _TOOL_PLUGIN_RE.finditer(text)})
    pr_refs = sorted({f"#{m.group(1)}" for m in _PR_REF_RE.finditer(text)}, key=lambda s: int(s[1:]))
    sections = []
    seen_sec: Set[str] = set()
    for m in _HEADING_RE.finditer(text):
        sec = m.group(1).strip()
        if sec and sec.lower() not in seen_sec:
            seen_sec.add(sec.lower())
            sections.append(sec)
    endpoints = sorted({m.group(0) for m in _ENDPOINT_URL_RE.finditer(text)})
    return {
        "models": models,
        "provider_config_keywords": provider_kw,
        "reasoning_controls": reasoning_kw,
        "tools_plugins": tools_plugins,
        "endpoints": endpoints,
        "pr_refs": pr_refs,
        "sections": sections[:20],
    }


def _diff_lists(old_items: Any, new_items: Any) -> Dict[str, List[str]]:
    old_set = {str(x) for x in (old_items or [])}
    new_set = {str(x) for x in (new_items or [])}
    return {
        "added": sorted(new_set - old_set),
        "removed": sorted(old_set - new_set),
    }


def diff_release_signals(
    old_signals: Optional[Dict[str, Any]],
    new_signals: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """Diff two extracted release-signal dictionaries."""
    old_s = old_signals or {}
    new_s = new_signals or {}
    out: Dict[str, Any] = {}
    keys = (
        "models",
        "provider_config_keywords",
        "reasoning_controls",
        "tools_plugins",
        "endpoints",
        "pr_refs",
    )
    has_added = False
    for key in keys:
        d = _diff_lists(old_s.get(key), new_s.get(key))
        out[key] = d
        if d["added"]:
            has_added = True
    out["has_added_signals"] = has_added
    return out


def _tarball_member_wanted(norm_path: str) -> bool:
    low = norm_path.lower()
    if "/node_modules/" in low or low.startswith("node_modules/"):
        return False
    return low.endswith(_TARBALL_TEXT_SUFFIXES)


def _verify_npm_integrity(raw: bytes, integrity: str) -> Tuple[bool, str]:
    """Verify npm SRI integrity string (sha512-... or sha256-...) when provided."""
    integ = str(integrity or "").strip()
    if not integ:
        return True, ""
    if integ.startswith("sha512-"):
        expected = integ[len("sha512-") :]
        actual = base64.b64encode(hashlib.sha512(raw).digest()).decode("ascii")
        if actual != expected:
            return False, "integrity_mismatch_sha512"
        return True, ""
    if integ.startswith("sha256-"):
        expected = integ[len("sha256-") :]
        actual = base64.b64encode(hashlib.sha256(raw).digest()).decode("ascii")
        if actual != expected:
            return False, "integrity_mismatch_sha256"
        return True, ""
    return True, ""


def inspect_dsh_tarball(
    raw_or_stream: Any,
    *,
    max_uncompressed_bytes: int = DEFAULT_MAX_TARBALL_UNCOMPRESSED_BYTES,
    max_members: int = 4000,
    max_content_bytes: int = DEFAULT_MAX_TARBALL_CONTENT_BYTES,
) -> Dict[str, Any]:
    """Read-only static inspection of an ``@deepseek-ai/dsh`` ``.tar.gz`` tarball.

    Extracts ``package.json`` metadata, model IDs, provider/config keywords,
    reasoning controls, tool/plugin references, and API endpoints without
    executing any code from the archive.
    """
    tar_res = inspect_tar_gz_stream(
        raw_or_stream,
        max_uncompressed_bytes=max_uncompressed_bytes,
        max_members=max_members,
        member_filter=_tarball_member_wanted,
        include_content=True,
        max_content_bytes=max_content_bytes,
    )
    contents: Dict[str, bytes] = tar_res.get("contents") or {}
    pkg_meta: Dict[str, Any] = {}
    models: Set[str] = set()
    providers: Set[str] = set()
    reasoning_controls: Set[str] = set()
    tools_plugins: Set[str] = set()
    endpoints: Set[str] = set()
    config_files: List[str] = []

    for mpath, mbytes in sorted(contents.items()):
        low = mpath.lower()
        if low.endswith("package.json") and not pkg_meta:
            try:
                parsed = json.loads(mbytes.decode("utf-8", "replace"))
                if isinstance(parsed, dict):
                    deps = parsed.get("dependencies") if isinstance(parsed.get("dependencies"), dict) else {}
                    pkg_meta = {
                        "name": str(parsed.get("name") or ""),
                        "version": str(parsed.get("version") or ""),
                        "description": str(parsed.get("description") or "")[:200],
                        "bin": list(parsed.get("bin").keys()) if isinstance(parsed.get("bin"), dict) else (
                            [str(parsed["bin"])] if isinstance(parsed.get("bin"), str) else []
                        ),
                        "dependencies_count": len(deps),
                        "deepseek_dependencies": sorted(k for k in deps if "deepseek" in k.lower())[:40],
                    }
            except (ValueError, TypeError):
                pass
        if re.search(r"(?:model|provider|config|auth|setting|reasoning)", low):
            config_files.append(mpath)
        text = mbytes.decode("utf-8", "ignore")
        if text:
            models.update(extract_models_from_text(text))
            providers.update(m.group(0).lower() for m in _PROVIDER_CONFIG_RE.finditer(text))
            reasoning_controls.update(m.group(0).lower() for m in _REASONING_CTRL_RE.finditer(text))
            tools_plugins.update(m.group(0).lower() for m in _TOOL_PLUGIN_RE.finditer(text))
            endpoints.update(m.group(0) for m in _ENDPOINT_URL_RE.finditer(text))

    omitted = list(tar_res.get("omitted_oversized_members") or [])
    partial = bool(tar_res.get("partial_content") or omitted)
    return {
        "ok": bool(tar_res.get("ok")),
        "error": str(tar_res.get("error") or ""),
        "truncated": bool(tar_res.get("truncated")),
        "partial_content": partial,
        "omitted_oversized_members": omitted,
        "member_count": int(tar_res.get("member_count") or 0),
        "total_bytes": int(tar_res.get("total_bytes") or 0),
        "package": pkg_meta,
        "models": sorted(models)[:500],
        "provider_config_keywords": sorted(providers)[:60],
        "reasoning_controls": sorted(reasoning_controls)[:40],
        "tools_plugins": sorted(tools_plugins)[:60],
        "endpoints": sorted(endpoints)[:40],
        "config_files": config_files[:40],
    }


def _empty_state() -> Dict[str, Any]:
    return {
        "schema_version": 1,
        "github": {
            "baseline_seeded": False,
            "etag": "",
            "last_modified": "",
            "latest_release_tag": "",
            "latest_rc_tag": "",
            "releases": {},
            "release_order": [],
        },
        "npm": {
            "baseline_seeded": False,
            "etag": "",
            "last_modified": "",
            "dist_tags": {},
            "latest_version": "",
            "latest_rc_version": "",
            "total_versions_seen": 0,
            "versions": {},
            "inspected_tarballs": {},
        },
        "health": {},
    }


def _pick_latest(items: List[Dict[str, Any]], *, channel: Optional[str] = None) -> Optional[Dict[str, Any]]:
    candidates = [
        item for item in items
        if item.get("valid", True) and (channel is None or item.get("channel") == channel)
    ]
    if not candidates:
        return None
    return max(
        candidates,
        key=lambda x: (tuple(x.get("sort_key") or (0, 0, 0, -1, 0)), str(x.get("published_at") or "")),
    )


def _trim_state_if_needed(state: Dict[str, Any], max_bytes: int) -> None:
    """Keep state JSON strictly under ``max_bytes`` by pruning oldest non-RC details first."""
    def _size() -> int:
        return len(json.dumps(state, separators=(",", ":"), ensure_ascii=False).encode("utf-8"))

    if _size() <= max_bytes:
        return

    # 1. Trim older non-RC npm version details while preserving dist-tags & RC versions
    npm_state = state.get("npm") or {}
    dist_vals = set((npm_state.get("dist_tags") or {}).values())
    vers_map = npm_state.get("versions") or {}
    removable_npm = sorted(
        (v for v, info in vers_map.items() if v not in dist_vals and info.get("channel") != "rc"),
        key=lambda v: str((vers_map.get(v) or {}).get("time") or ""),
    )
    for v in removable_npm:
        if _size() <= max_bytes:
            return
        vers_map.pop(v, None)

    # 2. Trim release list fields (keep tag, version, channel, published_at, sha256s)
    gh_state = state.get("github") or {}
    for rel in (gh_state.get("releases") or {}).values():
        if isinstance(rel, dict):
            rel.pop("models", None)
            rel.pop("pr_refs_sample", None)
    if _size() <= max_bytes:
        return

    # 3. Drop oldest non-RC release entries
    rel_map = gh_state.get("releases") or {}
    latest_tag = str(gh_state.get("latest_release_tag") or "")
    latest_rc = str(gh_state.get("latest_rc_tag") or "")
    removable_rel = sorted(
        (t for t, info in rel_map.items() if t not in (latest_tag, latest_rc) and info.get("channel") != "rc"),
        key=lambda t: str((rel_map.get(t) or {}).get("published_at") or ""),
    )
    for t in removable_rel:
        if _size() <= max_bytes:
            return
        rel_map.pop(t, None)


class DeepSeekHarnessScanner:
    """Scanner for ``deepseek-ai/deepseek-harness`` GitHub releases and ``@deepseek-ai/dsh`` npm."""

    def __init__(
        self,
        *,
        state_path: Optional[pathlib.Path] = None,
        cache_dir: Optional[pathlib.Path] = None,
        novelty_db_path: Optional[pathlib.Path] = None,
        fetcher: Optional[ConditionalFetcher] = None,
        transport: Optional[Callable[..., Any]] = None,
        github_token: Optional[str] = None,
        inspect_tarball: bool = False,
        max_tarball_bytes: int = DEFAULT_MAX_TARBALL_BYTES,
        max_tarball_uncompressed_bytes: int = DEFAULT_MAX_TARBALL_UNCOMPRESSED_BYTES,
        max_state_bytes: int = DEFAULT_MAX_STATE_BYTES,
        timeout: float = DEFAULT_TIMEOUT,
        max_retries: int = DEFAULT_MAX_RETRIES,
        stale_after_seconds: float = DEFAULT_STALE_AFTER_SECONDS,
        skip_discord: bool = True,
        backfill: bool = False,
        now_fn: Optional[Callable[[], datetime]] = None,
    ) -> None:
        self.state_path = pathlib.Path(state_path) if state_path is not None else DEFAULT_STATE_FILE
        self.cache_dir = pathlib.Path(cache_dir) if cache_dir is not None else DEFAULT_CACHE_DIR
        self.novelty_db_path = pathlib.Path(novelty_db_path) if novelty_db_path is not None else NOVELTY_DB_FILE
        self.cache = ArtifactCacheManager(self.cache_dir)
        self.metrics = MetricsRecorder()
        self.max_tarball_bytes = max(1, int(max_tarball_bytes))
        self.max_tarball_uncompressed_bytes = max(1, int(max_tarball_uncompressed_bytes))
        self.max_state_bytes = max(16_384, int(max_state_bytes))
        self.inspect_tarball = bool(inspect_tarball)
        self.stale_after_seconds = float(stale_after_seconds)
        self.skip_discord = bool(skip_discord)
        self.backfill = bool(backfill)
        self._now_fn = now_fn or _utcnow
        self._github_token = (
            github_token
            if github_token is not None
            else (os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN") or "").strip()
        )
        if fetcher is not None:
            self.fetcher = fetcher
            if self.fetcher.metrics is None:
                self.fetcher.metrics = self.metrics
        else:
            self.fetcher = ConditionalFetcher(
                timeout=timeout,
                max_retries=max_retries,
                max_bytes=max(self.max_tarball_bytes, 10_000_000),
                metrics=self.metrics,
                transport=transport,
                user_agent=DEFAULT_USER_AGENT,
            )
        self.last_alerts: List[Dict[str, Any]] = []
        self.last_health_records: Dict[str, Dict[str, Any]] = {}
        self.last_metrics: Dict[str, Any] = {}

    def _github_headers(self) -> Dict[str, str]:
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self._github_token:
            headers["Authorization"] = f"Bearer {self._github_token}"
        return headers

    def _load_state(self) -> Dict[str, Any]:
        if not self.state_path.is_file():
            return _empty_state()
        try:
            data = json.loads(self.state_path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and isinstance(data.get("github"), dict) and isinstance(data.get("npm"), dict):
                data.setdefault("health", {})
                return data
        except (OSError, ValueError, TypeError):
            pass
        return _empty_state()

    def _save_state(self, state: Dict[str, Any]) -> int:
        _trim_state_if_needed(state, self.max_state_bytes)
        payload = json.dumps(state, indent=2, sort_keys=False, ensure_ascii=False) + "\n"
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        with exclusive(self.state_path):
            replace_text(self.state_path, payload)
        return len(payload.encode("utf-8"))

    def _load_cached_signals(self, rel_entry: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        if not isinstance(rel_entry, dict):
            return {}
        cache_sha = str(rel_entry.get("cache_sha256") or "")
        if cache_sha:
            cached = self.cache.get_json_gz(cache_sha)
            if isinstance(cached, dict) and isinstance(cached.get("signals"), dict):
                return cached["signals"]
        # Fallback to compact model list persisted in state JSON if .cache/ was evicted or corrupted
        compact_models = [str(m) for m in (rel_entry.get("models") or []) if m]
        return {"models": compact_models} if compact_models else {}

    def _cache_release_payload(self, rel: Dict[str, Any], signals: Dict[str, Any]) -> str:
        stored = self.cache.put_json_gz(
            {
                "tag_name": rel.get("tag_name", ""),
                "name": rel.get("name", ""),
                "published_at": rel.get("published_at", ""),
                "html_url": rel.get("html_url", ""),
                "prerelease": bool(rel.get("prerelease")),
                "body": str(rel.get("body") or ""),
                "signals": signals,
            },
            meta={"source": GITHUB_HEALTH_KEY, "tag": str(rel.get("tag_name") or "")},
        )
        return str(stored.get("sha256") or "")

    def _build_compact_release_entry(
        self,
        raw_rel: Dict[str, Any],
        parsed: Dict[str, Any],
        signals: Dict[str, Any],
        cache_sha: str,
    ) -> Dict[str, Any]:
        body = str(raw_rel.get("body") or "")
        return {
            "tag": parsed["raw"],
            "version": parsed["version"],
            "base_version": parsed["base_version"],
            "channel": parsed["channel"],
            "prerelease_num": parsed["prerelease_num"],
            "sort_key": list(parsed["sort_key"]),
            "published_at": str(raw_rel.get("published_at") or raw_rel.get("created_at") or ""),
            "prerelease": bool(raw_rel.get("prerelease")),
            "html_url": str(raw_rel.get("html_url") or ""),
            "body_sha256": _sha256_text(body)[:16],
            "body_len": len(body),
            "cache_sha256": cache_sha,
            "signal_counts": {
                "models": len(signals.get("models") or []),
                "provider_config_keywords": len(signals.get("provider_config_keywords") or []),
                "reasoning_controls": len(signals.get("reasoning_controls") or []),
                "tools_plugins": len(signals.get("tools_plugins") or []),
                "pr_refs": len(signals.get("pr_refs") or []),
            },
            "models": list(signals.get("models") or [])[:30],
        }

    def _scan_github(
        self,
        state: Dict[str, Any],
        novelty_db: Dict[str, Any],
        *,
        backfill: bool,
        skip_discord: bool,
    ) -> Tuple[List[Dict[str, Any]], bool, Dict[str, Any], Dict[str, Any]]:
        now_dt = self._now_fn()
        now_iso = now_dt.isoformat()
        gh_state = state.setdefault("github", {})
        hstate = state.setdefault("health", {})
        prev_h = hstate.get(GITHUB_HEALTH_KEY) if isinstance(hstate.get(GITHUB_HEALTH_KEY), dict) else {}

        prev_success = str(prev_h.get("last_successful_check") or "")
        prev_change = str(prev_h.get("last_meaningful_change") or "")
        prev_observed = str(prev_h.get("current_observed_version") or gh_state.get("latest_release_tag") or "")
        prev_processed = str(prev_h.get("last_successfully_processed_version") or "")
        prev_failures = int(prev_h.get("consecutive_failures") or 0)

        is_seed = bool(backfill or not gh_state.get("baseline_seeded"))
        emitted: List[Dict[str, Any]] = []
        changed = False
        anomalies: List[str] = []

        resp: FetchResponse = self.fetcher.get_conditional(
            GITHUB_RELEASES_URL,
            etag=gh_state.get("etag") or None,
            last_modified=gh_state.get("last_modified") or None,
            headers=self._github_headers(),
        )

        if not resp.ok:
            err_cat = resp.error_category or "network_error"
            anomalies.append(f"github:{err_cat}")
            if resp.truncated:
                anomalies.append("truncated_download")
            rec = build_health_record(
                last_attempted_check=now_iso,
                last_successful_check=prev_success,
                last_meaningful_change=prev_change,
                current_observed_version=prev_observed,
                last_successfully_processed_version=prev_processed,
                consecutive_failures=prev_failures + 1,
                error_category=err_cat,
                coverage_completeness=0.0,
                baseline_age_seconds=_compute_baseline_age(prev_success, now_dt),
                anomalies=anomalies,
                baseline_exists=bool(gh_state.get("baseline_seeded")),
                truncated=bool(resp.truncated),
                metadata_check_ok=False,
                deep_inspection_ok=None,
                deep_inspection_required=False,
                stale_after_seconds=self.stale_after_seconds,
            ).to_dict()
            hstate[GITHUB_HEALTH_KEY] = rec
            self.last_health_records[GITHUB_HEALTH_KEY] = rec
            return emitted, False, rec, {
                "not_modified": False,
                "release_count": len(gh_state.get("releases") or {}),
            }

        if resp.not_modified and gh_state.get("baseline_seeded"):
            rec = build_health_record(
                last_attempted_check=now_iso,
                last_successful_check=now_iso,
                last_meaningful_change=prev_change,
                current_observed_version=prev_observed,
                last_successfully_processed_version=prev_processed or str(gh_state.get("latest_release_tag") or ""),
                consecutive_failures=0,
                error_category="",
                coverage_completeness=1.0,
                baseline_age_seconds=0.0,
                anomalies=[],
                baseline_exists=True,
                metadata_check_ok=True,
                deep_inspection_ok=True,
                deep_inspection_required=False,
                stale_after_seconds=self.stale_after_seconds,
            ).to_dict()
            hstate[GITHUB_HEALTH_KEY] = rec
            self.last_health_records[GITHUB_HEALTH_KEY] = rec
            return emitted, False, rec, {
                "not_modified": True,
                "release_count": len(gh_state.get("releases") or {}),
            }

        # Parse JSON releases payload
        try:
            raw_list = json.loads(resp.body.decode("utf-8"))
            if not isinstance(raw_list, list):
                raise ValueError("GitHub releases payload is not a JSON list")
            for item in raw_list:
                if not isinstance(item, dict) or not item.get("tag_name"):
                    raise ValueError("GitHub release entry missing tag_name")
        except Exception as exc:
            anomalies.append(f"github:parse_error:{exc}")
            rec = build_health_record(
                last_attempted_check=now_iso,
                last_successful_check=prev_success,
                last_meaningful_change=prev_change,
                current_observed_version=prev_observed,
                last_successfully_processed_version=prev_processed,
                consecutive_failures=prev_failures + 1,
                error_category="parse_error",
                coverage_completeness=0.0,
                baseline_age_seconds=_compute_baseline_age(prev_success, now_dt),
                anomalies=anomalies,
                baseline_exists=bool(gh_state.get("baseline_seeded")),
                parse_error=str(exc),
                metadata_check_ok=False,
                deep_inspection_ok=None,
                deep_inspection_required=False,
                stale_after_seconds=self.stale_after_seconds,
            ).to_dict()
            hstate[GITHUB_HEALTH_KEY] = rec
            self.last_health_records[GITHUB_HEALTH_KEY] = rec
            return emitted, False, rec, {"not_modified": False, "release_count": 0}

        published_rels = [r for r in raw_list if not r.get("draft")]
        if not published_rels:
            anomalies.append("unexpected_empty_results")

        releases_map: Dict[str, Dict[str, Any]] = dict(gh_state.get("releases") or {})
        prior_rc_entry = _pick_latest(list(releases_map.values()), channel="rc")
        prior_any_entry = _pick_latest(list(releases_map.values()))
        prior_rc_signals = self._load_cached_signals(prior_rc_entry)
        prior_any_signals = self._load_cached_signals(prior_any_entry)

        new_entries: List[Tuple[Dict[str, Any], Dict[str, Any], Dict[str, Any]]] = []
        parsed_all: List[Dict[str, Any]] = []

        for r in published_rels:
            tag = str(r.get("tag_name") or "").strip()
            parsed = parse_dsh_version(tag)
            pub_at = str(r.get("published_at") or r.get("created_at") or "")
            parsed_info = {**parsed, "published_at": pub_at}
            parsed_all.append(parsed_info)

            body = str(r.get("body") or "")
            body_sha16 = _sha256_text(body)[:16]
            existing = releases_map.get(tag)
            if existing is not None and existing.get("body_sha256") == body_sha16:
                continue

            signals = extract_release_signals(body)
            cache_sha = self._cache_release_payload(r, signals)
            entry = self._build_compact_release_entry(r, parsed, signals, cache_sha)
            if existing is None:
                new_entries.append((r, entry, signals))
            else:
                changed = True
            releases_map[tag] = entry

        # Process newly discovered releases in chronological/version order
        new_entries.sort(
            key=lambda tup: (tuple(tup[1].get("sort_key") or (0, 0, 0, -1, 0)), str(tup[1].get("published_at") or ""))
        )

        running_rc_entry = prior_rc_entry
        running_rc_signals = dict(prior_rc_signals)
        running_any_entry = prior_any_entry
        running_any_signals = dict(prior_any_signals)

        for raw_rel, entry, signals in new_entries:
            tag = entry["tag"]
            chan = entry["channel"]
            pub_at = entry["published_at"] or now_iso
            finding_id = f"deepseek-harness:release:{tag}"
            if is_seed:
                upsert_finding(
                    novelty_db,
                    finding_id=finding_id,
                    subject=f"DeepSeek Harness {tag}",
                    classification="NEWLY_DISCOVERED_HISTORICAL",
                    observed_at=pub_at,
                    artifact=entry.get("html_url") or GITHUB_RELEASES_URL,
                    current_values={
                        "tag": tag,
                        "version": entry["version"],
                        "channel": chan,
                        "body_sha256": entry["body_sha256"],
                        "models": entry["models"],
                    },
                    provenance={
                        "source": GITHUB_HEALTH_KEY,
                        "tag": tag,
                        "url": entry.get("html_url") or "",
                        "cache_sha256": entry["cache_sha256"],
                    },
                    confidence="high",
                    public_announcement_status="announced",
                    previous_alert_status="historical_baseline",
                    note="Silent initial baseline seed for deepseek-harness",
                )
            else:
                changed = True
                if chan == "rc":
                    prev_entry = running_rc_entry
                    prev_sig = running_rc_signals
                    category = "deepseek_harness_rc"
                    cls_name = "FEATURE_PROGRESSION"
                elif chan == "stable":
                    prev_entry = running_any_entry
                    prev_sig = running_any_signals
                    category = "deepseek_harness_release"
                    cls_name = "FEATURE_PROGRESSION"
                else:
                    prev_entry = running_any_entry
                    prev_sig = running_any_signals
                    category = "deepseek_harness_prerelease"
                    cls_name = "FEATURE_PROGRESSION"

                sig_diff = diff_release_signals(prev_sig, signals)
                added_models = sig_diff["models"]["added"]
                prev_tag = str(prev_entry.get("tag") or "") if isinstance(prev_entry, dict) else ""
                upsert_finding(
                    novelty_db,
                    finding_id=finding_id,
                    subject=f"DeepSeek Harness {tag}",
                    classification=cls_name,
                    observed_at=pub_at,
                    artifact=entry.get("html_url") or GITHUB_RELEASES_URL,
                    current_values={
                        "tag": tag,
                        "version": entry["version"],
                        "previous_tag": prev_tag,
                        "channel": chan,
                        "models_added": added_models,
                        "body_sha256": entry["body_sha256"],
                    },
                    provenance={
                        "source": GITHUB_HEALTH_KEY,
                        "tag": tag,
                        "url": entry.get("html_url") or "",
                        "cache_sha256": entry["cache_sha256"],
                    },
                    confidence="high",
                    public_announcement_status="announced",
                    previous_alert_status="not_alerted" if not skip_discord else "shadow_logged",
                    note=f"Detected {tag} (prior: {prev_tag or 'none'})",
                )
                model_dicts = [{"id": m, "name": m} for m in added_models]
                model_leak_eligible = bool(added_models)
                eff_skip = bool(skip_discord) or not model_leak_eligible
                summary_bits = [f"New {chan.upper()} release {tag}"]
                if prev_tag:
                    summary_bits[0] += f" (from {prev_tag})"
                if added_models:
                    summary_bits.append(f"new models: {', '.join(added_models[:5])}")
                if sig_diff["pr_refs"]["added"]:
                    summary_bits.append(f"{len(sig_diff['pr_refs']['added'])} PR ref(s)")
                alert_id = f"dsh-{chan}-{hashlib.sha1(tag.encode('utf-8')).hexdigest()[:10]}"
                alert: Dict[str, Any] = {
                    "id": alert_id,
                    "scanner": AGGREGATE_HEALTH_KEY,
                    "category": category,
                    "classification": cls_name,
                    "provider_slug": "deepseek",
                    "provider_name": "DeepSeek",
                    "title": f"DeepSeek Harness {tag}",
                    "subject": f"DeepSeek Harness {tag}",
                    "tag": tag,
                    "version": entry["version"],
                    "previous_version": str(prev_entry.get("version") or "") if isinstance(prev_entry, dict) else "",
                    "previous_tag": prev_tag,
                    "channel": chan,
                    "prerelease": bool(entry["prerelease"]),
                    "published_at": pub_at,
                    "observed_at": now_iso,
                    "detected_at": now_iso,
                    "url": entry.get("html_url") or "",
                    "body_sha256": entry["body_sha256"],
                    "cache_sha256": entry["cache_sha256"],
                    "models": model_dicts,
                    "model_ids_all": list(signals.get("models") or []),
                    "model_leak_eligible": model_leak_eligible,
                    "signal_diff": sig_diff,
                    "skip_discord": eff_skip,
                    "backfill": bool(backfill),
                    "public_summary": "; ".join(summary_bits) + ".",
                }
                emitted.append(alert)
                self.last_alerts.append(alert)

            if chan == "rc":
                running_rc_entry = entry
                running_rc_signals = signals
            running_any_entry = entry
            running_any_signals = signals

        all_entries = list(releases_map.values())
        latest_any = _pick_latest(all_entries)
        latest_rc = _pick_latest(all_entries, channel="rc")
        latest_tag = str(latest_any.get("tag") or "") if latest_any else ""
        latest_rc_tag = str(latest_rc.get("tag") or "") if latest_rc else ""

        ordered_tags = [
            e["tag"]
            for e in sorted(
                all_entries,
                key=lambda x: (tuple(x.get("sort_key") or (0, 0, 0, -1, 0)), str(x.get("published_at") or "")),
                reverse=True,
            )
        ]

        gh_state["releases"] = releases_map
        gh_state["release_order"] = ordered_tags
        gh_state["latest_release_tag"] = latest_tag
        gh_state["latest_rc_tag"] = latest_rc_tag
        gh_state["etag"] = resp.etag
        gh_state["last_modified"] = resp.last_modified
        if is_seed and published_rels:
            gh_state["baseline_seeded"] = True
            changed = True

        can_advance = should_advance_baseline(ok=True, complete=bool(published_rels))
        rec = build_health_record(
            last_attempted_check=now_iso,
            last_successful_check=now_iso if can_advance else prev_success,
            last_meaningful_change=now_iso if (changed and not is_seed) else (now_iso if is_seed else prev_change),
            current_observed_version=latest_tag or prev_observed,
            last_successfully_processed_version=latest_tag if can_advance else prev_processed,
            consecutive_failures=0 if can_advance else prev_failures + 1,
            error_category="" if can_advance else "empty_results",
            coverage_completeness=1.0 if can_advance else 0.0,
            baseline_age_seconds=0.0 if can_advance else _compute_baseline_age(prev_success, now_dt),
            anomalies=anomalies,
            result_count=len(published_rels),
            baseline_exists=bool(gh_state.get("baseline_seeded")),
            metadata_check_ok=True,
            deep_inspection_ok=can_advance,
            deep_inspection_required=False,
            stale_after_seconds=self.stale_after_seconds,
        ).to_dict()
        hstate[GITHUB_HEALTH_KEY] = rec
        self.last_health_records[GITHUB_HEALTH_KEY] = rec
        return emitted, changed, rec, {
            "not_modified": False,
            "release_count": len(releases_map),
            "new_release_count": len(new_entries),
        }

    def _inspect_target_tarball(
        self,
        npm_state: Dict[str, Any],
        target_version: str,
        versions_doc: Dict[str, Any],
    ) -> Tuple[Optional[Dict[str, Any]], bool, str]:
        """Download (bounded, verified) and statically inspect one npm version tarball."""
        inspected = npm_state.setdefault("inspected_tarballs", {})
        if target_version in inspected and isinstance(inspected[target_version], dict):
            return inspected[target_version], True, ""

        vdoc = versions_doc.get(target_version)
        if not isinstance(vdoc, dict):
            return None, False, f"tarball_metadata_missing:{target_version}"
        dist = vdoc.get("dist") if isinstance(vdoc.get("dist"), dict) else {}
        tarball_url = str(dist.get("tarball") or "").strip()
        integrity = str(dist.get("integrity") or "").strip()
        if not tarball_url:
            return None, False, f"tarball_url_missing:{target_version}"

        resp = self.fetcher.get_conditional(tarball_url)
        if not resp.ok:
            return None, False, resp.error_category or "tarball_fetch_failed"
        if len(resp.body) > self.max_tarball_bytes:
            return None, False, "size_limit"

        integ_ok, integ_err = _verify_npm_integrity(resp.body, integrity)
        if not integ_ok:
            return None, False, integ_err

        tar_sha = hashlib.sha256(resp.body).hexdigest()
        inspection = inspect_dsh_tarball(
            resp.body,
            max_uncompressed_bytes=self.max_tarball_uncompressed_bytes,
        )
        if not inspection.get("ok"):
            return inspection, False, "tarball_inspect_failed"

        cached = self.cache.put_json_gz(
            inspection,
            meta={"source": NPM_HEALTH_KEY, "version": target_version, "tarball_sha256": tar_sha},
        )
        summary = {
            "version": target_version,
            "tarball_url": tarball_url,
            "tarball_sha256": tar_sha[:16],
            "tarball_bytes": len(resp.body),
            "total_bytes": inspection["total_bytes"],
            "member_count": inspection["member_count"],
            "partial_content": inspection["partial_content"],
            "omitted_oversized_members": inspection["omitted_oversized_members"],
            "package": inspection["package"],
            "models": inspection["models"][:150],
            "provider_config_keywords": inspection["provider_config_keywords"][:30],
            "reasoning_controls": inspection["reasoning_controls"][:20],
            "endpoints": inspection["endpoints"][:20],
            "cache_sha256": str(cached.get("sha256") or ""),
        }
        inspected[target_version] = summary
        return summary, True, ""

    def _scan_npm(
        self,
        state: Dict[str, Any],
        novelty_db: Dict[str, Any],
        *,
        backfill: bool,
        skip_discord: bool,
    ) -> Tuple[List[Dict[str, Any]], bool, Dict[str, Any], Dict[str, Any]]:
        now_dt = self._now_fn()
        now_iso = now_dt.isoformat()
        npm_state = state.setdefault("npm", {})
        hstate = state.setdefault("health", {})
        prev_h = hstate.get(NPM_HEALTH_KEY) if isinstance(hstate.get(NPM_HEALTH_KEY), dict) else {}

        prev_success = str(prev_h.get("last_successful_check") or "")
        prev_change = str(prev_h.get("last_meaningful_change") or "")
        prev_observed = str(prev_h.get("current_observed_version") or npm_state.get("latest_version") or "")
        prev_processed = str(prev_h.get("last_successfully_processed_version") or "")
        prev_failures = int(prev_h.get("consecutive_failures") or 0)

        is_seed = bool(backfill or not npm_state.get("baseline_seeded"))
        emitted: List[Dict[str, Any]] = []
        changed = False
        anomalies: List[str] = []

        resp: FetchResponse = self.fetcher.get_conditional(
            NPM_REGISTRY_URL,
            etag=npm_state.get("etag") or None,
            last_modified=npm_state.get("last_modified") or None,
            headers={"Accept": "application/json"},
        )

        if not resp.ok:
            err_cat = resp.error_category or "network_error"
            anomalies.append(f"npm:{err_cat}")
            if resp.truncated:
                anomalies.append("truncated_download")
            rec = build_health_record(
                last_attempted_check=now_iso,
                last_successful_check=prev_success,
                last_meaningful_change=prev_change,
                current_observed_version=prev_observed,
                last_successfully_processed_version=prev_processed,
                consecutive_failures=prev_failures + 1,
                error_category=err_cat,
                coverage_completeness=0.0,
                baseline_age_seconds=_compute_baseline_age(prev_success, now_dt),
                anomalies=anomalies,
                baseline_exists=bool(npm_state.get("baseline_seeded")),
                truncated=bool(resp.truncated),
                metadata_check_ok=False,
                deep_inspection_ok=None,
                deep_inspection_required=bool(self.inspect_tarball),
                stale_after_seconds=self.stale_after_seconds,
            ).to_dict()
            hstate[NPM_HEALTH_KEY] = rec
            self.last_health_records[NPM_HEALTH_KEY] = rec
            return emitted, False, rec, {"not_modified": False, "tarball_inspection": None}

        if resp.not_modified and npm_state.get("baseline_seeded"):
            rec = build_health_record(
                last_attempted_check=now_iso,
                last_successful_check=now_iso,
                last_meaningful_change=prev_change,
                current_observed_version=prev_observed,
                last_successfully_processed_version=prev_processed or str(npm_state.get("latest_version") or ""),
                consecutive_failures=0,
                error_category="",
                coverage_completeness=1.0,
                baseline_age_seconds=0.0,
                anomalies=[],
                baseline_exists=True,
                metadata_check_ok=True,
                deep_inspection_ok=True,
                deep_inspection_required=bool(self.inspect_tarball),
                stale_after_seconds=self.stale_after_seconds,
            ).to_dict()
            hstate[NPM_HEALTH_KEY] = rec
            self.last_health_records[NPM_HEALTH_KEY] = rec
            return emitted, False, rec, {"not_modified": True, "tarball_inspection": None}

        try:
            doc = json.loads(resp.body.decode("utf-8"))
            if not isinstance(doc, dict) or not isinstance(doc.get("dist-tags"), dict) or not isinstance(doc.get("versions"), dict):
                raise ValueError("npm registry document missing dist-tags or versions dict")
        except Exception as exc:
            anomalies.append(f"npm:parse_error:{exc}")
            rec = build_health_record(
                last_attempted_check=now_iso,
                last_successful_check=prev_success,
                last_meaningful_change=prev_change,
                current_observed_version=prev_observed,
                last_successfully_processed_version=prev_processed,
                consecutive_failures=prev_failures + 1,
                error_category="parse_error",
                coverage_completeness=0.0,
                baseline_age_seconds=_compute_baseline_age(prev_success, now_dt),
                anomalies=anomalies,
                baseline_exists=bool(npm_state.get("baseline_seeded")),
                parse_error=str(exc),
                metadata_check_ok=False,
                deep_inspection_ok=None,
                deep_inspection_required=bool(self.inspect_tarball),
                stale_after_seconds=self.stale_after_seconds,
            ).to_dict()
            hstate[NPM_HEALTH_KEY] = rec
            self.last_health_records[NPM_HEALTH_KEY] = rec
            return emitted, False, rec, {"not_modified": False, "tarball_inspection": None}

        dist_tags: Dict[str, str] = {str(k): str(v) for k, v in (doc.get("dist-tags") or {}).items()}
        versions_doc: Dict[str, Any] = doc.get("versions") or {}
        times_doc: Dict[str, str] = doc.get("time") if isinstance(doc.get("time"), dict) else {}

        prev_dist_tags: Dict[str, str] = dict(npm_state.get("dist_tags") or {})
        prev_versions: Dict[str, Dict[str, Any]] = dict(npm_state.get("versions") or {})

        parsed_versions: List[Dict[str, Any]] = []
        new_versions_compact: Dict[str, Dict[str, Any]] = {}
        for ver, vinfo in versions_doc.items():
            if not isinstance(vinfo, dict):
                continue
            p = parse_dsh_version(ver)
            pub_t = str(times_doc.get(ver) or "")
            dist = vinfo.get("dist") if isinstance(vinfo.get("dist"), dict) else {}
            compact = {
                "version": ver,
                "channel": p["channel"],
                "base_version": p["base_version"],
                "prerelease_num": p["prerelease_num"],
                "sort_key": list(p["sort_key"]),
                "time": pub_t,
                "unpacked_size": dist.get("unpackedSize"),
                "file_count": dist.get("fileCount"),
            }
            new_versions_compact[ver] = compact
            parsed_versions.append({**p, "version": ver, "published_at": pub_t})

        # Keep stored versions map compact: always keep dist-tags, RC, stable, plus newest N others
        dist_val_set = set(dist_tags.values())
        ordered_vers = sorted(
            new_versions_compact.keys(),
            key=lambda v: (tuple(new_versions_compact[v].get("sort_key") or (0, 0, 0, -1, 0)), str(new_versions_compact[v].get("time") or "")),
            reverse=True,
        )
        kept_versions: Dict[str, Dict[str, Any]] = {}
        for v in ordered_vers:
            info = new_versions_compact[v]
            if (
                v in dist_val_set
                or info.get("channel") in ("rc", "stable")
                or len(kept_versions) < _DIST_TAG_MAX_VERSIONS_STORED
            ):
                kept_versions[v] = info

        latest_any = _pick_latest(parsed_versions)
        latest_rc = _pick_latest(parsed_versions, channel="rc")
        latest_ver = str(dist_tags.get("latest") or (latest_any["version"] if latest_any else ""))
        latest_rc_ver = str(latest_rc["version"]) if latest_rc else ""

        # Optional bounded read-only tarball inspection for target RC/latest version
        tarball_summary: Optional[Dict[str, Any]] = None
        deep_ok: Optional[bool] = True
        tarball_err = ""
        target_tar_ver = str(dist_tags.get("latest") or latest_rc_ver or "")
        if self.inspect_tarball and target_tar_ver:
            tarball_summary, deep_ok, tarball_err = self._inspect_target_tarball(
                npm_state, target_tar_ver, versions_doc
            )
            if not deep_ok:
                anomalies.append(f"npm:{tarball_err or 'tarball_inspect_failed'}")

        if is_seed:
            for dtag, dver in sorted(dist_tags.items()):
                if dtag not in DEFAULT_MONITORED_DIST_TAGS and dtag not in ("latest", "next"):
                    continue
                upsert_finding(
                    novelty_db,
                    finding_id=f"deepseek-harness:npm-dist-tag:{dtag}",
                    subject=f"{NPM_PACKAGE_NAME} dist-tag {dtag}",
                    classification="NEWLY_DISCOVERED_HISTORICAL",
                    observed_at=str(times_doc.get(dver) or now_iso),
                    artifact=NPM_REGISTRY_URL,
                    current_values={"dist_tag": dtag, "version": dver},
                    provenance={"source": NPM_HEALTH_KEY, "dist_tag": dtag, "version": dver},
                    confidence="high",
                    public_announcement_status="announced",
                    previous_alert_status="historical_baseline",
                    note="Silent initial baseline seed for npm dist-tags",
                )
        else:
            # Detect dist-tag promotions
            for dtag in sorted(set(dist_tags) | set(prev_dist_tags)):
                old_v = prev_dist_tags.get(dtag, "")
                new_v = dist_tags.get(dtag, "")
                if old_v == new_v or not new_v:
                    continue
                if dtag not in DEFAULT_MONITORED_DIST_TAGS and not old_v:
                    continue
                changed = True
                parsed_v = parse_dsh_version(new_v)
                pub_t = str(times_doc.get(new_v) or now_iso)
                upsert_finding(
                    novelty_db,
                    finding_id=f"deepseek-harness:npm-dist-tag:{dtag}",
                    subject=f"{NPM_PACKAGE_NAME} dist-tag {dtag}",
                    classification="FEATURE_PROGRESSION",
                    observed_at=pub_t,
                    artifact=NPM_REGISTRY_URL,
                    current_values={"dist_tag": dtag, "version": new_v, "previous_version": old_v},
                    provenance={"source": NPM_HEALTH_KEY, "dist_tag": dtag, "version": new_v},
                    confidence="high",
                    public_announcement_status="announced",
                    previous_alert_status="not_alerted" if not skip_discord else "shadow_logged",
                    note=f"npm dist-tag {dtag} moved {old_v or 'none'} -> {new_v}",
                )
                alert_id = f"dsh-disttag-{hashlib.sha1(f'{dtag}:{new_v}'.encode('utf-8')).hexdigest()[:10]}"
                models_from_tar = [
                    {"id": m, "name": m}
                    for m in ((tarball_summary or {}).get("models") or [])
                    if tarball_summary and tarball_summary.get("version") == new_v
                ]
                tag_model_leak_eligible = bool(models_from_tar)
                alert = {
                    "id": alert_id,
                    "scanner": AGGREGATE_HEALTH_KEY,
                    "category": "deepseek_harness_dist_tag",
                    "classification": "FEATURE_PROGRESSION",
                    "provider_slug": "deepseek",
                    "provider_name": "DeepSeek",
                    "title": f"{NPM_PACKAGE_NAME} {dtag} -> {new_v}",
                    "subject": f"{NPM_PACKAGE_NAME} dist-tag {dtag}",
                    "dist_tag": dtag,
                    "version": new_v,
                    "previous_version": old_v,
                    "channel": parsed_v["channel"],
                    "published_at": pub_t,
                    "observed_at": now_iso,
                    "detected_at": now_iso,
                    "url": f"https://www.npmjs.com/package/{NPM_PACKAGE_NAME}/v/{new_v}",
                    "models": models_from_tar,
                    "model_leak_eligible": tag_model_leak_eligible,
                    "tarball_inspection": tarball_summary if (tarball_summary and tarball_summary.get("version") == new_v) else None,
                    "skip_discord": bool(skip_discord) or not tag_model_leak_eligible,
                    "backfill": bool(backfill),
                    "public_summary": f"npm dist-tag '{dtag}' promoted {old_v or 'none'} -> {new_v}.",
                }
                emitted.append(alert)
                self.last_alerts.append(alert)

            if set(new_versions_compact) - set(prev_versions):
                changed = True

        npm_state["dist_tags"] = dist_tags
        npm_state["versions"] = kept_versions
        npm_state["total_versions_seen"] = len(versions_doc)
        npm_state["latest_version"] = latest_ver
        npm_state["latest_rc_version"] = latest_rc_ver
        npm_state["etag"] = resp.etag
        npm_state["last_modified"] = resp.last_modified
        if is_seed and versions_doc:
            npm_state["baseline_seeded"] = True
            changed = True

        can_advance = should_advance_baseline(
            ok=True,
            complete=bool(versions_doc) and (deep_ok is not False if self.inspect_tarball else True),
            error_category=tarball_err if (self.inspect_tarball and deep_ok is False) else "",
        )
        cov = 1.0 if can_advance else (0.5 if versions_doc else 0.0)
        rec = build_health_record(
            last_attempted_check=now_iso,
            last_successful_check=now_iso if can_advance else prev_success,
            last_meaningful_change=now_iso if changed else prev_change,
            current_observed_version=latest_ver or prev_observed,
            last_successfully_processed_version=latest_ver if can_advance else prev_processed,
            consecutive_failures=0 if can_advance else prev_failures + 1,
            error_category="" if can_advance else (tarball_err or "empty_results"),
            coverage_completeness=cov,
            baseline_age_seconds=0.0 if can_advance else _compute_baseline_age(prev_success, now_dt),
            anomalies=anomalies,
            result_count=len(versions_doc),
            baseline_exists=bool(npm_state.get("baseline_seeded")),
            metadata_check_ok=True,
            deep_inspection_ok=deep_ok,
            deep_inspection_required=bool(self.inspect_tarball),
            stale_after_seconds=self.stale_after_seconds,
        ).to_dict()
        hstate[NPM_HEALTH_KEY] = rec
        self.last_health_records[NPM_HEALTH_KEY] = rec
        return emitted, changed, rec, {
            "not_modified": False,
            "dist_tags": dist_tags,
            "version_count": len(versions_doc),
            "tarball_inspection": tarball_summary,
        }

    def scan(
        self,
        *,
        skip_discord: Optional[bool] = None,
        backfill: Optional[bool] = None,
    ) -> Dict[str, Any]:
        """Run GitHub Releases + npm registry checks and return engine-compatible result dict."""
        self.last_alerts = []
        self.last_health_records = {}
        eff_skip_discord = self.skip_discord if skip_discord is None else bool(skip_discord)
        eff_backfill = self.backfill if backfill is None else bool(backfill)

        # Reset per-scan metrics cleanly
        self.metrics = MetricsRecorder()
        self.fetcher.metrics = self.metrics

        state = self._load_state()
        novelty_db = load_novelty_db(self.novelty_db_path)

        with self.metrics.timer():
            gh_alerts, gh_changed, gh_rec, gh_meta = self._scan_github(
                state, novelty_db, backfill=eff_backfill, skip_discord=eff_skip_discord
            )
            npm_alerts, npm_changed, npm_rec, npm_meta = self._scan_npm(
                state, novelty_db, backfill=eff_backfill, skip_discord=eff_skip_discord
            )

        now_dt = self._now_fn()
        now_iso = now_dt.isoformat()
        hstate = state.setdefault("health", {})
        prev_agg = hstate.get(AGGREGATE_HEALTH_KEY) if isinstance(hstate.get(AGGREGATE_HEALTH_KEY), dict) else {}

        sub_recs = (gh_rec, npm_rec)
        cov = round(sum(float(r.get("coverage_completeness") or 0.0) for r in sub_recs) / 2.0, 4)
        both_healthy = all(r.get("health_status") == "healthy" for r in sub_recs)
        both_unavail = all(r.get("health_status") == "unavailable" for r in sub_recs)
        any_deep_fail = any(r.get("deep_inspection_required") and r.get("deep_inspection_ok") is False for r in sub_recs)
        agg_anoms: List[str] = []
        for sk, sr in ((GITHUB_HEALTH_KEY, gh_rec), (NPM_HEALTH_KEY, npm_rec)):
            for a in sr.get("anomalies") or []:
                tag = f"{sk}:{a}" if ":" not in str(a) else str(a)
                if tag not in agg_anoms:
                    agg_anoms.append(tag)

        agg_err = "" if both_healthy else str(gh_rec.get("error_category") or npm_rec.get("error_category") or "")
        agg_failures = 0 if both_healthy else max(
            int(gh_rec.get("consecutive_failures") or 0),
            int(npm_rec.get("consecutive_failures") or 0),
        )
        agg_status = "healthy" if both_healthy else ("unavailable" if both_unavail else "degraded")
        prev_agg_success = str(prev_agg.get("last_successful_check") or "")
        prev_agg_change = str(prev_agg.get("last_meaningful_change") or "")
        prev_agg_proc = str(prev_agg.get("last_successfully_processed_version") or "")
        gh_cur = str(gh_rec.get("current_observed_version") or "")
        npm_cur = str(npm_rec.get("current_observed_version") or "")

        agg_rec = build_health_record(
            last_attempted_check=now_iso,
            last_successful_check=now_iso if both_healthy else prev_agg_success,
            last_meaningful_change=now_iso if (gh_changed or npm_changed) else prev_agg_change,
            current_observed_version=gh_cur or npm_cur,
            last_successfully_processed_version=(
                str(gh_rec.get("last_successfully_processed_version") or npm_cur)
                if both_healthy
                else prev_agg_proc
            ),
            consecutive_failures=agg_failures,
            error_category=agg_err,
            coverage_completeness=cov,
            baseline_age_seconds=0.0 if both_healthy else _compute_baseline_age(prev_agg_success, now_dt),
            health_status=agg_status,
            anomalies=agg_anoms,
            metadata_check_ok=bool(gh_rec.get("metadata_check_ok") or npm_rec.get("metadata_check_ok")),
            deep_inspection_ok=False if any_deep_fail else (True if both_healthy else None),
            deep_inspection_required=bool(self.inspect_tarball),
            stale_after_seconds=self.stale_after_seconds,
        ).to_dict()
        hstate[AGGREGATE_HEALTH_KEY] = agg_rec
        self.last_health_records[AGGREGATE_HEALTH_KEY] = agg_rec

        state_bytes = self._save_state(state)
        if gh_changed or npm_changed:
            save_novelty_db(novelty_db, self.novelty_db_path)

        gh_state = state.get("github") or {}
        npm_state = state.get("npm") or {}
        rel_map = gh_state.get("releases") or {}
        rc_releases = [
            rel_map[t]
            for t in (gh_state.get("release_order") or [])
            if t in rel_map and (rel_map[t] or {}).get("channel") == "rc"
        ]
        latest_rc_tag = str(gh_state.get("latest_rc_tag") or "")
        latest_rel_tag = str(gh_state.get("latest_release_tag") or "")

        self.last_metrics = self.metrics.to_dict()
        self.last_metrics["state_bytes"] = state_bytes
        self.last_metrics["cache_stats"] = self.cache.stats()
        self.last_metrics["github_not_modified"] = bool(gh_meta.get("not_modified"))
        self.last_metrics["npm_not_modified"] = bool(npm_meta.get("not_modified"))

        return {
            "status": agg_rec["health_status"],
            "changed": bool(gh_changed or npm_changed),
            "alerts": list(gh_alerts + npm_alerts),
            "health": dict(self.last_health_records),
            "metrics": dict(self.last_metrics),
            "latest_rc": rel_map.get(latest_rc_tag),
            "latest_release": rel_map.get(latest_rel_tag),
            "rc_releases": rc_releases,
            "dist_tags": dict(npm_state.get("dist_tags") or {}),
            "tarball_inspection": npm_meta.get("tarball_inspection"),
        }
