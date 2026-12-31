"""Google Antigravity Documentation, Index & Enterprise Policy scanner (`IMP-09`).

Monitors official Antigravity web, Markdown, XML, and JSON surfaces:
  - https://antigravity.google/sitemap.xml
  - https://antigravity.google/llms.txt
  - https://antigravity.google/docs/llms.txt
  - https://antigravity.google/api/learning-index.json (hyphenated; NOT 404 /api/learning/index.json)
  - https://antigravity.google/api/releases.json
  - Product pages (/product/antigravity-2/, -cli/, -ide/, -mobile/, -sdk/, /download/)
  - Model docs (/docs/models.md)
  - Pricing/plans docs (/pricing/, /docs/plans.md)
  - Enterprise policies (/docs/business/gemini-admin-console.md, /docs/enterprise.md, /docs/business/models.md)
  - Official changelog (/docs/changelog.md)

Features:
  - Content-addressed gzipped snapshot archiving (`<snapshot_dir>/<sha256[:2]>/<sha256>.gz`).
  - Normalized semantic diffing that strictly ignores `<lastmod>` bumps, CRLF/LF
    differences, whitespace/formatting-only edits, shortcut-column markdown table
    reflows, Astro heading level tweaks (`###` -> `####`), and HTML script
    nonce/hash/asset churn.
  - Detects new/removed pages (flagging 301/302/307/308 consolidation vs deletion),
    new features/commands, model availability changes, pricing/quota changes, and
    enterprise policy reversals (e.g. Admin Console Plug-ins card, Anthropic Claude
    5.5 opt-in, dropped "during free trials" restriction wording).
  - Silent baseline seeding (0 alerts on initial seed).
  - Full 10-field source-health record; never advances baseline on failed,
    truncated, or malformed responses.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
import gzip
import hashlib
import html
import inspect
import json
import pathlib
import re
import ssl
from typing import Any, Callable, Dict, List, Optional, Set, Tuple
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import zlib

from tracker.state import exclusive, replace_text

try:
    from tracker.source_health import (
        build_health_record as _ext_build_health_record,
        evaluate_scanner_anomalies as _ext_evaluate_anomalies,
        should_advance_baseline as _ext_should_advance_baseline,
    )
except ImportError:  # pragma: no cover - parallel Wave 1 fallback
    _ext_build_health_record = None
    _ext_evaluate_anomalies = None
    _ext_should_advance_baseline = None


REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent
DEFAULT_STATE_PATH = REPO_ROOT / "data" / "antigravity_docs_state.json"
DEFAULT_SNAPSHOT_DIR = REPO_ROOT / ".cache" / "antigravity_docs_snapshots"

REQUIRED_HEALTH_FIELDS: Tuple[str, ...] = (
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
)

# Strictly hyphenated API route (the slash variant `/api/learning/index.json` returns 404).
LEARNING_INDEX_URL = "https://antigravity.google/api/learning-index.json"
FORBIDDEN_LEARNING_INDEX_PATH = "/api/learning/index.json"

DEFAULT_DOC_TARGETS: List[Dict[str, str]] = [
    {"key": "sitemap", "url": "https://antigravity.google/sitemap.xml", "kind": "sitemap_xml", "category": "index"},
    {"key": "llms_root", "url": "https://antigravity.google/llms.txt", "kind": "llms_txt", "category": "index"},
    {"key": "llms_docs", "url": "https://antigravity.google/docs/llms.txt", "kind": "llms_txt", "category": "index"},
    {"key": "learning_index", "url": LEARNING_INDEX_URL, "kind": "learning_index_json", "category": "index"},
    {"key": "releases_api", "url": "https://antigravity.google/api/releases.json", "kind": "releases_json", "category": "releases"},
    {"key": "changelog", "url": "https://antigravity.google/docs/changelog.md", "kind": "markdown_doc", "category": "changelog"},
    {"key": "models_doc", "url": "https://antigravity.google/docs/models.md", "kind": "markdown_doc", "category": "models"},
    {"key": "plans_doc", "url": "https://antigravity.google/docs/plans.md", "kind": "markdown_doc", "category": "pricing"},
    {"key": "pricing_page", "url": "https://antigravity.google/pricing/", "kind": "html_page", "category": "pricing"},
    {"key": "product_app", "url": "https://antigravity.google/product/antigravity-2/", "kind": "html_page", "category": "product"},
    {"key": "product_cli", "url": "https://antigravity.google/product/antigravity-cli/", "kind": "html_page", "category": "product"},
    {"key": "product_ide", "url": "https://antigravity.google/product/antigravity-ide/", "kind": "html_page", "category": "product"},
    {"key": "product_mobile", "url": "https://antigravity.google/product/antigravity-mobile/", "kind": "html_page", "category": "product"},
    {"key": "product_sdk", "url": "https://antigravity.google/product/antigravity-sdk/", "kind": "html_page", "category": "product"},
    {"key": "download_page", "url": "https://antigravity.google/download/", "kind": "html_page", "category": "product"},
    {
        "key": "enterprise_admin_console",
        "url": "https://antigravity.google/docs/business/gemini-admin-console.md",
        "kind": "markdown_doc",
        "category": "enterprise_policy",
    },
    {
        "key": "enterprise_doc",
        "url": "https://antigravity.google/docs/enterprise.md",
        "kind": "markdown_doc",
        "category": "enterprise_policy",
    },
    {
        "key": "enterprise_models",
        "url": "https://antigravity.google/docs/business/models.md",
        "kind": "markdown_doc",
        "category": "enterprise_policy",
    },
]

_USER_AGENT = "ModelPulse-DocsScanner/1.0 (+https://github.com/statswire/modelpulse)"
_WS_RE = re.compile(r"[ \t]+")
_HEADING_RE = re.compile(r"^(#{1,6})\s+(.*?)\s*#*\s*$")
_MD_SEP_ROW_RE = re.compile(r"^\|?\s*:?-{2,}:?\s*(?:\|\s*:?-{2,}:?\s*)+\|?$")
_KBD_TAG_RE = re.compile(r"</?kbd\b[^>]*>", re.I)
_HTML_COMMENT_RE = re.compile(r"<!--.*?-->", re.S)
_SCRIPT_TAG_RE = re.compile(r"<script\b([^>]*)>(.*?)</script>", re.I | re.S)
_STYLE_TAG_RE = re.compile(r"<style\b[^>]*>.*?</style>", re.I | re.S)
_TAG_RE = re.compile(r"<[^>]+>")
_ASTRO_ASSET_HASH_RE = re.compile(r"(/_astro/[A-Za-z0-9._-]+?)\.[A-Za-z0-9_-]{6,16}\.(js|css|mjs|woff2|svg|png)")
_NONCE_ATTR_RE = re.compile(r'\s(?:nonce|integrity|data-astro-cid-[a-z0-9-]+|uid)="[^"]*"', re.I)
_VOLATILE_QUERY_RE = re.compile(r"([?&])(?:v|hash|cb|ts|nonce)=[^&\"'\s>]*", re.I)
_URL_IN_TEXT_RE = re.compile(r"https?://[^\s)\]>\"']+")
_MD_LINK_URL_RE = re.compile(r"\((https://antigravity\.google/[^)\s]+|/docs/[^)\s]+)\)")
_SHORTCUT_HEADER_RE = re.compile(r"\b(?:shortcut|shortcuts|keybinding|keybindings|hotkey|hotkeys|keyboard)\b", re.I)
_XML_UNSAFE_DTD_RE = re.compile(r"<!\s*(?:DOCTYPE|ENTITY)\b", re.I)

_MODEL_ID_RE = re.compile(
    r"\b(?:gemini|claude|gpt|o[134]|codex|gemma)[-\s]?(?:\d+(?:\.\d+)*)?(?:[-\s](?:pro|flash|ultra|lite|mini|nano|opus|sonnet|haiku|thinking|helium|neon|carbon|hydrogen|marigold|saffron))*\b",
    re.I,
)
_PRICING_TOKEN_RE = re.compile(
    r"(?:\$\s?\d+(?:\.\d+)?(?:\s*/\s*(?:month|mo|year|yr|seat|user|1m|million|token|credits?))?|\b\d+(?:,\d{3})*\s+(?:credits?|requests?|rpm|tpm|rpd|seats?|free apps?)\b|\b(?:free tier|starter tier|pay-as-you-go|payg|quota|rate limit|billing|pricing|team standard|team premium|gemini ultra|gemini pro)\b)",
    re.I,
)
_COMMAND_TOKEN_RE = re.compile(r"(?:(?<!\w)/[a-z][a-z0-9_-]{2,24}|--[a-z][a-z0-9-]{2,32})")
_POLICY_KEYWORD_RE = re.compile(
    r"\b(?:opt[- ]in|opt[- ]out|enabled|disabled|default|allow(?:ed)?|prohibit(?:ed)?|restrict(?:ed)?|require[sd]?|optional|third[- ]party|partner models?|admin console|plug-?ins?|during free trials?|free trials?|anthropic|claude\s*5\.5|claude\s*4\.6|workspace|enterprise|policy|governance|audit|not available|available)\b",
    re.I,
)
_POLICY_POLARITY_PAIRS: Tuple[Tuple[re.Pattern[str], re.Pattern[str], str], ...] = (
    (re.compile(r"\bopt[- ]in\b", re.I), re.compile(r"\bopt[- ]out\b", re.I), "opt_in_vs_opt_out"),
    (re.compile(r"\benabled\b", re.I), re.compile(r"\bdisabled\b", re.I), "enabled_vs_disabled"),
    (re.compile(r"\ballowed\b", re.I), re.compile(r"\b(?:prohibited|blocked|disallowed|not allowed)\b", re.I), "allowed_vs_prohibited"),
    (re.compile(r"\brequired\b", re.I), re.compile(r"\boptional\b", re.I), "required_vs_optional"),
    (re.compile(r"\bnot available\b", re.I), re.compile(r"\bavailable\b", re.I), "availability_flip"),
)


@dataclass
class DocFetchResult:
    """Normalized outcome of a conditional HTTPS fetch."""

    ok: bool
    status: int
    body: bytes = b""
    etag: str = ""
    last_modified: str = ""
    not_modified: bool = False
    truncated: bool = False
    error_category: str = ""
    error: str = ""
    content_type: str = ""


@dataclass
class RedirectCheckResult:
    """Outcome of probing a disappeared URL for 301/302/307/308 consolidation."""

    status: int
    location: str = ""
    is_redirect: bool = False
    is_deleted: bool = False
    error: str = ""


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


def _utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _iso_utc(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).isoformat()


def _parse_iso(raw: Any) -> Optional[datetime]:
    if not isinstance(raw, str) or not raw.strip():
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    return dt.astimezone(timezone.utc) if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def validate_doc_url(url: str) -> str:
    """Validate HTTPS scheme and block the broken non-hyphenated learning-index route."""
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme != "https":
        raise ValueError(f"Refusing non-HTTPS documentation URL: {url}")
    if parsed.path.rstrip("/") == FORBIDDEN_LEARNING_INDEX_PATH:
        raise ValueError(
            f"Invalid learning-index path {FORBIDDEN_LEARNING_INDEX_PATH}; "
            f"use hyphenated {LEARNING_INDEX_URL}"
        )
    return url


def _classify_http_status(status: int) -> str:
    if status in (401, 403):
        return "auth_error"
    if status in (404, 410):
        return "not_found"
    if status == 429:
        return "rate_limited"
    if 500 <= status <= 599:
        return "http_5xx"
    if 400 <= status <= 499:
        return f"http_{status}"
    return "http_error"


def _should_advance(
    *,
    ok: bool,
    complete: bool = True,
    truncated: bool = False,
    parse_error: str = "",
    error_category: str = "",
) -> bool:
    if _ext_should_advance_baseline is not None:
        return bool(
            _ext_should_advance_baseline(
                ok=ok,
                complete=complete,
                truncated=truncated,
                parse_error=parse_error,
                error_category=error_category,
            )
        )
    return bool(ok and complete and not truncated and not parse_error and not error_category)


def fetch_doc_https(
    url: str,
    *,
    etag: str = "",
    last_modified: str = "",
    timeout: float = 20.0,
    max_bytes: int = 16_000_000,
) -> DocFetchResult:
    """Fetch an official Antigravity doc/index conditionally over verified HTTPS."""
    try:
        validate_doc_url(url)
    except ValueError as exc:
        return DocFetchResult(ok=False, status=0, error_category="invalid_url", error=str(exc))

    headers = {"User-Agent": _USER_AGENT, "Accept-Encoding": "identity"}
    if etag:
        headers["If-None-Match"] = etag
    if last_modified:
        headers["If-Modified-Since"] = last_modified

    req = urllib.request.Request(url, headers=headers, method="GET")
    ctx = ssl.create_default_context()
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
            status = int(getattr(resp, "status", 200) or 200)
            resp_headers = {k.lower(): v for k, v in resp.headers.items()}
            data = resp.read(max_bytes + 1)
            truncated = len(data) > max_bytes
            if truncated:
                data = data[:max_bytes]
            else:
                expected_raw = resp_headers.get("content-length")
                encoding = (resp_headers.get("content-encoding") or "").strip().lower()
                if expected_raw and not encoding:
                    try:
                        expected_len = int(expected_raw)
                        if expected_len >= 0 and len(data) < expected_len:
                            truncated = True
                    except ValueError:
                        pass
            return DocFetchResult(
                ok=not truncated,
                status=status,
                body=data,
                etag=resp_headers.get("etag", ""),
                last_modified=resp_headers.get("last-modified", ""),
                truncated=truncated,
                error_category="truncated_payload" if truncated else "",
                error="Response body truncated or exceeded max_bytes" if truncated else "",
                content_type=resp_headers.get("content-type", ""),
            )
    except urllib.error.HTTPError as exc:
        if exc.code == 304:
            resp_headers = {k.lower(): v for k, v in exc.headers.items()} if exc.headers else {}
            return DocFetchResult(
                ok=True,
                status=304,
                not_modified=True,
                etag=resp_headers.get("etag", etag),
                last_modified=resp_headers.get("last-modified", last_modified),
            )
        return DocFetchResult(
            ok=False,
            status=int(exc.code),
            error_category=_classify_http_status(int(exc.code)),
            error=str(exc),
        )
    except TimeoutError as exc:
        return DocFetchResult(ok=False, status=0, error_category="timeout", error=str(exc))
    except ssl.SSLError as exc:
        return DocFetchResult(ok=False, status=0, error_category="tls_error", error=str(exc))
    except urllib.error.URLError as exc:
        cat = "timeout" if isinstance(exc.reason, TimeoutError) else "network_error"
        return DocFetchResult(ok=False, status=0, error_category=cat, error=str(exc))
    except OSError as exc:
        return DocFetchResult(ok=False, status=0, error_category="network_error", error=str(exc))


def probe_url_redirect(url: str, *, timeout: float = 10.0) -> RedirectCheckResult:
    """Check whether a removed URL returns 301/302/307/308 consolidation or 404/410."""
    try:
        validate_doc_url(url)
    except ValueError as exc:
        return RedirectCheckResult(status=0, error=str(exc))
    ctx = ssl.create_default_context()
    opener = urllib.request.build_opener(
        urllib.request.HTTPSHandler(context=ctx),
        _NoRedirectHandler(),
    )
    req = urllib.request.Request(url, headers={"User-Agent": _USER_AGENT}, method="HEAD")
    try:
        with opener.open(req, timeout=timeout) as resp:
            return RedirectCheckResult(status=int(getattr(resp, "status", 200) or 200))
    except urllib.error.HTTPError as exc:
        code = int(exc.code)
        loc = exc.headers.get("Location", "") if exc.headers else ""
        if code in (301, 302, 307, 308):
            resolved = urllib.parse.urljoin(url, loc) if loc else ""
            return RedirectCheckResult(status=code, location=resolved, is_redirect=True)
        if code in (404, 410):
            return RedirectCheckResult(status=code, is_deleted=True)
        return RedirectCheckResult(status=code, error=str(exc))
    except Exception as exc:
        return RedirectCheckResult(status=0, error=str(exc))


class SnapshotIntegrityError(RuntimeError):
    """Raised when a content-addressed gzipped snapshot is missing or corrupted."""

    def __init__(self, reason: str, message: str) -> None:
        super().__init__(message)
        self.reason = reason


class ContentAddressedSnapshotStore:
    """Content-addressed gzipped archive (`<root>/<sha256[:2]>/<sha256>.gz`)."""

    def __init__(self, root_dir: pathlib.Path) -> None:
        self.root_dir = pathlib.Path(root_dir)

    def _path_for(self, digest: str) -> pathlib.Path:
        if not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise ValueError(f"Invalid sha256 digest: {digest}")
        return self.root_dir / digest[:2] / f"{digest}.gz"

    def store(self, content: bytes | str) -> Dict[str, Any]:
        raw = content.encode("utf-8") if isinstance(content, str) else bytes(content)
        digest = hashlib.sha256(raw).hexdigest()
        target = self._path_for(digest)
        needs_write = not target.exists()
        if not needs_write:
            _, err = self.try_load(digest)
            if err:
                needs_write = True
        if needs_write:
            target.parent.mkdir(parents=True, exist_ok=True)
            compressed = gzip.compress(raw, compresslevel=6, mtime=0)
            tmp = target.with_suffix(".gz.tmp")
            tmp.write_bytes(compressed)
            tmp.replace(target)
        return {
            "sha256": digest,
            "path": str(target),
            "raw_bytes": len(raw),
            "compressed_bytes": target.stat().st_size,
        }

    def load(self, digest: str) -> bytes:
        target = self._path_for(digest)
        if not target.exists():
            raise SnapshotIntegrityError("missing", f"Snapshot missing or evicted: {digest}")
        try:
            data = gzip.decompress(target.read_bytes())
        except (gzip.BadGzipFile, EOFError, OSError, zlib.error) as exc:
            raise SnapshotIntegrityError("corrupt", f"Snapshot gzip corrupt ({digest}): {exc}") from exc
        actual = hashlib.sha256(data).hexdigest()
        if actual != digest:
            raise SnapshotIntegrityError(
                "corrupt",
                f"Snapshot SHA-256 mismatch for {digest}: got {actual}",
            )
        return data

    def try_load(self, digest: str) -> Tuple[Optional[bytes], str]:
        """Load and verify a snapshot without crashing; returns `(bytes, '')` or `(None, reason)`."""
        if not digest:
            return None, "missing"
        try:
            return self.load(digest), ""
        except (SnapshotIntegrityError, ValueError) as exc:
            reason = getattr(exc, "reason", "corrupt")
            return None, reason

    def exists(self, digest: str) -> bool:
        try:
            return self._path_for(digest).exists()
        except ValueError:
            return False


def _split_md_table_row(line: str) -> List[str]:
    stripped = line.strip()
    if stripped.startswith("|"):
        stripped = stripped[1:]
    if stripped.endswith("|"):
        stripped = stripped[:-1]
    return [cell.strip() for cell in stripped.split("|")]


def _normalize_shortcut_cell(cell: str) -> str:
    """Normalize keybinding cell formatting (`<kbd>Ctrl</kbd> + <kbd>K</kbd>` vs `` `Ctrl+K` ``)."""
    s = _KBD_TAG_RE.sub("", cell)
    s = s.replace("`", "")
    s = re.sub(r"\s*\+\s*", "+", s)
    s = _WS_RE.sub(" ", s).strip()
    return s


def normalize_markdown(text: str) -> str:
    """Normalize Markdown so formatting, CRLF, heading-level & shortcut reflows are ignored."""
    text = text.replace("\r\n", "\n").replace("\r", "\n")
    lines = text.split("\n")
    out: List[str] = []
    shortcut_cols: Set[int] = set()
    in_table = False
    in_code_fence = False

    for raw_line in lines:
        line = raw_line.rstrip(" \t")
        stripped = line.strip()

        if stripped.startswith("```"):
            in_code_fence = not in_code_fence
            in_table = False
            shortcut_cols = set()
            out.append(stripped)
            continue

        if in_code_fence:
            out.append(line)
            continue

        if not stripped:
            in_table = False
            shortcut_cols = set()
            if out and out[-1] != "":
                out.append("")
            continue

        # Astro heading level tweaks: normalize `### Foo` and `#### Foo` identically.
        m_head = _HEADING_RE.match(stripped)
        if m_head:
            heading_text = _WS_RE.sub(" ", m_head.group(2)).strip()
            out.append(f"# {heading_text}")
            in_table = False
            shortcut_cols = set()
            continue

        # Markdown table handling (separator widths, padding, shortcut column reflows).
        if "|" in stripped and (stripped.startswith("|") or stripped.count("|") >= 2):
            if _MD_SEP_ROW_RE.match(stripped):
                in_table = True
                continue
            cells = _split_md_table_row(stripped)
            if not in_table:
                in_table = True
                shortcut_cols = {
                    idx for idx, cell in enumerate(cells) if _SHORTCUT_HEADER_RE.search(cell)
                }
                norm_cells = [_WS_RE.sub(" ", _KBD_TAG_RE.sub("", c)).strip() for c in cells]
            else:
                norm_cells = [
                    _normalize_shortcut_cell(c) if idx in shortcut_cols else _WS_RE.sub(" ", _KBD_TAG_RE.sub("", c)).strip()
                    for idx, c in enumerate(cells)
                ]
                if shortcut_cols and len(norm_cells) >= 2:
                    # Drop pure empty/reflow formatting in shortcut columns; keep semantic tokens.
                    for idx in shortcut_cols:
                        if idx < len(norm_cells):
                            norm_cells[idx] = re.sub(r"\s*[/,]\s*", "/", norm_cells[idx])
            out.append(" | ".join(norm_cells))
            continue

        in_table = False
        shortcut_cols = set()
        normalized_line = _WS_RE.sub(" ", _KBD_TAG_RE.sub("", stripped)).strip()
        # Normalize unordered list marker formatting (`*   foo` -> `- foo`).
        normalized_line = re.sub(r"^[*-]\s+", "- ", normalized_line)
        out.append(normalized_line)

    while out and out[-1] == "":
        out.pop()
    return "\n".join(out)


def normalize_html(html_text: str) -> str:
    """Normalize HTML page text, stripping script nonce/hash churn & Astro asset hashes."""
    text = html_text.replace("\r\n", "\n").replace("\r", "\n")
    text = _HTML_COMMENT_RE.sub("", text)
    text = _STYLE_TAG_RE.sub("", text)

    # Strip executable/inline scripts that carry nonce/build hashes while ignoring pure asset churn.
    def _clean_script(match: re.Match[str]) -> str:
        attrs = match.group(1) or ""
        if "ld+json" in attrs.lower():
            return match.group(0)
        return ""

    text = _SCRIPT_TAG_RE.sub(_clean_script, text)
    text = _ASTRO_ASSET_HASH_RE.sub(r"\1.\2", text)
    text = _NONCE_ATTR_RE.sub("", text)
    text = _VOLATILE_QUERY_RE.sub("", text)
    # Remove heading level churn (`<h2>` vs `<h3>` -> `<h>`).
    text = re.sub(r"</?h[1-6]\b[^>]*>", "\n# ", text, flags=re.I)
    text = re.sub(r"<(?:br|p|div|li|tr|section|article|main|header|footer)\b[^>]*>", "\n", text, flags=re.I)
    text = _TAG_RE.sub(" ", text)
    text = html.unescape(text)
    return normalize_markdown(text)


def parse_sitemap_xml(raw_bytes: bytes) -> Dict[str, Any]:
    """Parse sitemap XML safely, ignoring `<lastmod>`-only timestamp churn."""
    if not raw_bytes or not raw_bytes.strip():
        raise ValueError("Empty sitemap XML")
    decoded = raw_bytes.decode("utf-8", errors="strict")
    if _XML_UNSAFE_DTD_RE.search(decoded):
        raise ValueError("Unsafe XML DTD/ENTITY declaration rejected")
    try:
        root = ET.fromstring(decoded)
    except ET.ParseError as exc:
        raise ValueError(f"Malformed sitemap XML: {exc}") from exc

    tag_local = root.tag.rsplit("}", 1)[-1].lower()
    if tag_local not in ("urlset", "sitemapindex"):
        raise ValueError(f"Unexpected sitemap XML root element: {tag_local}")

    urls: List[str] = []
    lastmod_map: Dict[str, str] = {}
    for child in root:
        loc_val = ""
        lastmod_val = ""
        for sub in child:
            sub_tag = sub.tag.rsplit("}", 1)[-1].lower()
            if sub_tag == "loc" and sub.text:
                loc_val = sub.text.strip()
            elif sub_tag == "lastmod" and sub.text:
                lastmod_val = sub.text.strip()
        if loc_val:
            urls.append(loc_val)
            if lastmod_val:
                lastmod_map[loc_val] = lastmod_val

    unique_urls = sorted(set(urls))
    # Semantic representation intentionally excludes `<lastmod>` timestamps!
    semantic_text = "\n".join(unique_urls)
    return {
        "urls": unique_urls,
        "lastmod": lastmod_map,
        "semantic_text": semantic_text,
        "semantic_hash": hashlib.sha256(semantic_text.encode("utf-8")).hexdigest(),
    }


def parse_llms_txt(text: str) -> Dict[str, Any]:
    """Parse `llms.txt` or `docs/llms.txt` into normalized text + discovered doc URLs."""
    if not text or not text.strip():
        raise ValueError("Empty llms.txt payload")
    norm = normalize_markdown(text)
    urls: Set[str] = set()
    for match in _MD_LINK_URL_RE.finditer(text):
        u = match.group(1).strip()
        if u.startswith("/"):
            u = f"https://antigravity.google{u}"
        urls.add(u)
    for match in _URL_IN_TEXT_RE.finditer(text):
        urls.add(match.group(0).rstrip(".,;"))
    return {
        "urls": sorted(urls),
        "semantic_text": norm,
        "semantic_hash": hashlib.sha256(norm.encode("utf-8")).hexdigest(),
    }


def parse_learning_index_json(raw_bytes: bytes) -> Dict[str, Any]:
    """Parse hyphenated `/api/learning-index.json`, ignoring volatile `contentHash`."""
    if not raw_bytes or not raw_bytes.strip():
        raise ValueError("Empty learning-index.json payload")
    try:
        payload = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Malformed learning-index.json: {exc}") from exc
    if not isinstance(payload, dict):
        raise ValueError("learning-index.json must be a JSON object")

    docs = payload.get("docs")
    if not isinstance(docs, list):
        raise ValueError("learning-index.json missing 'docs' list")

    urls: Set[str] = set()
    doc_records: Dict[str, Dict[str, Any]] = {}
    for entry in docs:
        if not isinstance(entry, dict):
            continue
        doc_id = str(entry.get("id") or entry.get("url") or "").strip()
        raw_url = str(entry.get("url") or entry.get("markdownUrl") or "").strip()
        full_url = f"https://antigravity.google{raw_url}" if raw_url.startswith("/") else raw_url
        if full_url:
            urls.add(full_url)
        if doc_id:
            doc_records[doc_id] = {
                "title": _WS_RE.sub(" ", str(entry.get("title") or "")).strip(),
                "description": _WS_RE.sub(" ", str(entry.get("description") or "")).strip(),
                "section": _WS_RE.sub(" ", str(entry.get("section") or "")).strip(),
                "url": full_url,
                "markdown_url": str(entry.get("markdownUrl") or "").strip(),
                "surfaces": sorted(str(s) for s in (entry.get("surfaces") or [])),
            }

    endpoints = payload.get("endpoints") if isinstance(payload.get("endpoints"), dict) else {}
    semantic_obj = {
        "endpoints": {str(k): str(v) for k, v in sorted(endpoints.items())},
        "docs": {k: doc_records[k] for k in sorted(doc_records)},
        "useCases": payload.get("useCases") if isinstance(payload.get("useCases"), list) else [],
    }
    semantic_text = json.dumps(semantic_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return {
        "urls": sorted(urls),
        "endpoints": semantic_obj["endpoints"],
        "docs": doc_records,
        "semantic_text": semantic_text,
        "semantic_hash": hashlib.sha256(semantic_text.encode("utf-8")).hexdigest(),
    }


def parse_releases_json(raw_bytes: bytes) -> Dict[str, Any]:
    """Parse `/api/releases.json`, ignoring volatile `contentHash`."""
    if not raw_bytes or not raw_bytes.strip():
        raise ValueError("Empty releases.json payload")
    try:
        payload = json.loads(raw_bytes.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Malformed releases.json: {exc}") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("latest"), dict):
        raise ValueError("releases.json missing 'latest' object")

    latest_clean: Dict[str, str] = {}
    latest_dates: Dict[str, str] = {}
    version_dates: Dict[str, str] = {}
    for prod, info in sorted(payload["latest"].items()):
        if isinstance(info, dict):
            ver = str(info.get("version") or info.get("tag") or "").strip()
            dt_str = str(info.get("date") or info.get("releaseDate") or "").strip()
            latest_clean[str(prod)] = ver
            if dt_str:
                latest_dates[str(prod)] = dt_str
                if ver:
                    version_dates[ver.lstrip("vV")] = dt_str
        else:
            latest_clean[str(prod)] = str(info)
    # Also harvest official release dates from any historical releases list if present
    for rel in (payload.get("releases") or []):
        if isinstance(rel, dict):
            r_ver = str(rel.get("version") or rel.get("tag") or "").strip().lstrip("vV")
            r_dt = str(rel.get("date") or rel.get("releaseDate") or "").strip()
            if r_ver and r_dt and r_ver not in version_dates:
                version_dates[r_ver] = r_dt
    semantic_obj = {
        "products": sorted(str(p) for p in (payload.get("products") or [])),
        "latest": latest_clean,
    }
    semantic_text = json.dumps(semantic_obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return {
        "urls": [],
        "latest": latest_clean,
        "latest_dates": latest_dates,
        "version_dates": version_dates,
        "semantic_text": semantic_text,
        "semantic_hash": hashlib.sha256(semantic_text.encode("utf-8")).hexdigest(),
    }


def parse_document(target: Dict[str, str], raw_bytes: bytes) -> Dict[str, Any]:
    """Parse any configured Antigravity doc target into canonical semantic form."""
    kind = target["kind"]
    if kind == "sitemap_xml":
        return parse_sitemap_xml(raw_bytes)
    if kind == "learning_index_json":
        return parse_learning_index_json(raw_bytes)
    if kind == "releases_json":
        return parse_releases_json(raw_bytes)

    text = raw_bytes.decode("utf-8", errors="strict")
    if not text.strip():
        raise ValueError(f"Empty response for {target['key']}")

    if kind == "llms_txt":
        return parse_llms_txt(text)
    if kind == "html_page":
        norm = normalize_html(text)
        return {
            "urls": [],
            "semantic_text": norm,
            "semantic_hash": hashlib.sha256(norm.encode("utf-8")).hexdigest(),
        }
    norm = normalize_markdown(text)
    return {
        "urls": [],
        "semantic_text": norm,
        "semantic_hash": hashlib.sha256(norm.encode("utf-8")).hexdigest(),
    }


def _extract_enterprise_policy_signals(
    old_text: str,
    new_text: str,
    added_lines: List[str],
    removed_lines: List[str],
) -> List[Dict[str, Any]]:
    """Detect enterprise policy reversals, new Admin Console cards & dropped qualifiers."""
    findings: List[Dict[str, Any]] = []
    old_lower = old_text.lower()
    new_lower = new_text.lower()

    # 1. Dropped restrictive qualifier wording (e.g. "during free trials").
    for phrase in ("during free trials", "during free trial", "free trial only", "opt-in only", "by default"):
        if phrase in old_lower and phrase not in new_lower:
            findings.append(
                {
                    "signal": "policy_qualifier_removed",
                    "phrase": phrase,
                    "detail": f"Removed qualifier phrase '{phrase}'",
                }
            )

    # 2. New Gemini Admin Console / policy control cards or headings (e.g., Plug-ins card).
    for line in added_lines:
        if line.startswith("# ") and re.search(r"\b(?:plug-?ins?|admin console|anthropic|claude|third[- ]party|mcp|extensions?|policy|controls?|opt[- ]in)\b", line, re.I):
            findings.append(
                {
                    "signal": "new_policy_section",
                    "phrase": line[2:].strip(),
                    "detail": f"Added policy control section: {line[2:].strip()}",
                }
            )

    # 3. Polarity flips between removed and added lines (opt-in<->opt-out, enabled<->disabled, etc.).
    removed_joined = "\n".join(removed_lines)
    added_joined = "\n".join(added_lines)
    for pat_a, pat_b, label in _POLICY_POLARITY_PAIRS:
        if (pat_a.search(removed_joined) and pat_b.search(added_joined)) or (
            pat_b.search(removed_joined) and pat_a.search(added_joined)
        ):
            findings.append(
                {
                    "signal": "policy_polarity_flip",
                    "phrase": label,
                    "detail": f"Detected policy polarity change ({label})",
                }
            )

    # 4. Specific model/vendor policy lines added or changed (e.g., Anthropic Claude 5.5 opt-in).
    for line in added_lines + removed_lines:
        if _POLICY_KEYWORD_RE.search(line) and (
            "claude" in line.lower() or "anthropic" in line.lower() or "plug-in" in line.lower() or "plugin" in line.lower()
        ):
            role = "added" if line in added_lines else "removed"
            findings.append(
                {
                    "signal": f"policy_line_{role}",
                    "phrase": line[:160],
                    "detail": f"Enterprise policy line {role}: {line[:160]}",
                }
            )

    # Deduplicate while preserving order.
    deduped: List[Dict[str, Any]] = []
    seen: Set[Tuple[str, str]] = set()
    for item in findings:
        key = (item["signal"], item["phrase"])
        if key not in seen:
            seen.add(key)
            deduped.append(item)
    return deduped


def semantic_diff_documents(
    *,
    target: Dict[str, str],
    old_semantic_text: str,
    new_semantic_text: str,
    old_urls: Optional[List[str]] = None,
    new_urls: Optional[List[str]] = None,
    redirect_checker: Optional[Callable[[str], RedirectCheckResult]] = None,
    now_iso: str = "",
) -> List[Dict[str, Any]]:
    """Produce semantic change events between normalized document snapshots."""
    if old_semantic_text == new_semantic_text and sorted(old_urls or []) == sorted(new_urls or []):
        return []

    events: List[Dict[str, Any]] = []
    key = target["key"]
    category = target["category"]
    url = target["url"]

    # Index/sitemap page additions & removals (with 301 consolidation vs deletion).
    if old_urls is not None and new_urls is not None and (old_urls or new_urls):
        old_set = set(old_urls)
        new_set = set(new_urls)
        added_pages = sorted(new_set - old_set)
        removed_pages = sorted(old_set - new_set)

        for page_url in added_pages:
            events.append(
                {
                    "event_type": "page_added",
                    "target_key": key,
                    "source_url": url,
                    "page_url": page_url,
                    "category": category,
                    "classification": "newly_documented_feature",
                    "detected_at": now_iso,
                }
            )

        checker = redirect_checker
        for page_url in removed_pages:
            redirect_info: Optional[RedirectCheckResult] = None
            if checker is not None:
                redirect_info = checker(page_url)
            if redirect_info and redirect_info.is_redirect:
                events.append(
                    {
                        "event_type": "page_consolidated_redirect",
                        "target_key": key,
                        "source_url": url,
                        "page_url": page_url,
                        "redirect_status": redirect_info.status,
                        "redirect_target": redirect_info.location,
                        "category": category,
                        "classification": "metadata_only_update",
                        "detected_at": now_iso,
                    }
                )
            else:
                events.append(
                    {
                        "event_type": "page_removed",
                        "target_key": key,
                        "source_url": url,
                        "page_url": page_url,
                        "redirect_status": redirect_info.status if redirect_info else 0,
                        "category": category,
                        "classification": "metadata_only_update",
                        "detected_at": now_iso,
                    }
                )

    if target["kind"] == "sitemap_xml":
        return events

    if target["kind"] == "releases_json":
        try:
            old_obj = json.loads(old_semantic_text)
            new_obj = json.loads(new_semantic_text)
        except json.JSONDecodeError:
            old_obj, new_obj = {}, {}
        old_latest = old_obj.get("latest") or {}
        new_latest = new_obj.get("latest") or {}
        changed_products = {
            prod: {"old": old_latest.get(prod, ""), "new": new_latest.get(prod, "")}
            for prod in sorted(set(old_latest) | set(new_latest))
            if old_latest.get(prod) != new_latest.get(prod)
        }
        if changed_products:
            events.append(
                {
                    "event_type": "releases_updated",
                    "target_key": key,
                    "source_url": url,
                    "category": category,
                    "changed_products": changed_products,
                    "classification": "UPDATE",
                    "detected_at": now_iso,
                }
            )
        return events

    old_lines = [ln for ln in old_semantic_text.splitlines() if ln.strip()]
    new_lines = [ln for ln in new_semantic_text.splitlines() if ln.strip()]
    old_line_set = set(old_lines)
    new_line_set = set(new_lines)
    added_lines = [ln for ln in new_lines if ln not in old_line_set]
    removed_lines = [ln for ln in old_lines if ln not in new_line_set]

    if not added_lines and not removed_lines:
        return events

    # Enterprise policy reversals take highest precedence.
    policy_signals = _extract_enterprise_policy_signals(
        old_semantic_text, new_semantic_text, added_lines, removed_lines
    )
    if category == "enterprise_policy" and policy_signals:
        events.append(
            {
                "event_type": "enterprise_policy_reversal",
                "target_key": key,
                "source_url": url,
                "category": category,
                "classification": "newly_documented_feature",
                "signals": policy_signals,
                "added_lines": added_lines[:10],
                "removed_lines": removed_lines[:10],
                "detected_at": now_iso,
            }
        )
    elif any(s["signal"] in ("policy_qualifier_removed", "policy_polarity_flip") for s in policy_signals):
        events.append(
            {
                "event_type": "enterprise_policy_reversal",
                "target_key": key,
                "source_url": url,
                "category": category,
                "classification": "newly_documented_feature",
                "signals": policy_signals,
                "added_lines": added_lines[:10],
                "removed_lines": removed_lines[:10],
                "detected_at": now_iso,
            }
        )

    # Model availability changes.
    old_models = {m.group(0).lower().strip() for m in _MODEL_ID_RE.finditer(old_semantic_text)}
    new_models = {m.group(0).lower().strip() for m in _MODEL_ID_RE.finditer(new_semantic_text)}
    if old_models != new_models:
        events.append(
            {
                "event_type": "model_availability_changed",
                "target_key": key,
                "source_url": url,
                "category": category,
                "classification": "newly_documented_feature",
                "added_models": sorted(new_models - old_models),
                "removed_models": sorted(old_models - new_models),
                "detected_at": now_iso,
            }
        )

    # Pricing / quota changes.
    old_pricing = {m.group(0).lower().strip() for m in _PRICING_TOKEN_RE.finditer(old_semantic_text)}
    new_pricing = {m.group(0).lower().strip() for m in _PRICING_TOKEN_RE.finditer(new_semantic_text)}
    if category == "pricing" and old_pricing != new_pricing or (
        old_pricing != new_pricing and any("$" in tok or "credit" in tok or "quota" in tok for tok in (old_pricing ^ new_pricing))
    ):
        events.append(
            {
                "event_type": "pricing_or_quota_changed",
                "target_key": key,
                "source_url": url,
                "category": category,
                "classification": "newly_documented_feature",
                "added_terms": sorted(new_pricing - old_pricing),
                "removed_terms": sorted(old_pricing - new_pricing),
                "detected_at": now_iso,
            }
        )

    # Genuine new features / commands.
    old_cmds = {m.group(0) for m in _COMMAND_TOKEN_RE.finditer(old_semantic_text)}
    new_cmds = {m.group(0) for m in _COMMAND_TOKEN_RE.finditer(new_semantic_text)}
    added_cmds = sorted(new_cmds - old_cmds)
    new_headings = [ln[2:].strip() for ln in added_lines if ln.startswith("# ")]
    if added_cmds or new_headings:
        events.append(
            {
                "event_type": "feature_or_command_added",
                "target_key": key,
                "source_url": url,
                "category": category,
                "classification": "newly_documented_feature",
                "added_commands": added_cmds,
                "added_headings": new_headings[:10],
                "detected_at": now_iso,
            }
        )

    # Fallback substantive change when none of the specialized detectors fired.
    if not events:
        events.append(
            {
                "event_type": "doc_content_changed",
                "target_key": key,
                "source_url": url,
                "category": category,
                "classification": "newly_documented_feature",
                "added_lines": added_lines[:10],
                "removed_lines": removed_lines[:10],
                "detected_at": now_iso,
            }
        )

    return events


def _build_health_dict(
    *,
    prev_health: Dict[str, Any],
    now: datetime,
    ok: bool,
    complete: bool,
    observed_version: str,
    processed_version: str,
    error_category: str,
    meaningful_change: bool,
    baseline_seeded_at: str,
    anomalies: List[str],
    metadata_check_ok: Optional[bool] = None,
    deep_inspection_ok: Optional[bool] = None,
    deep_inspection_required: bool = True,
    fallback_events: int = 0,
    subsources: Optional[Dict[str, Dict[str, Any]]] = None,
) -> Dict[str, Any]:
    now_iso = _iso_utc(now)
    prev_failures = int(prev_health.get("consecutive_failures") or 0)
    consecutive_failures = 0 if (ok and complete) else (prev_failures + 1)

    last_successful_check = now_iso if ok else str(prev_health.get("last_successful_check") or "")
    last_meaningful_change = now_iso if meaningful_change else str(prev_health.get("last_meaningful_change") or "")
    last_processed = processed_version if (ok and processed_version) else str(
        prev_health.get("last_successfully_processed_version") or ""
    )
    seeded_dt = _parse_iso(baseline_seeded_at)
    baseline_age = max(0.0, (now - seeded_dt).total_seconds()) if seeded_dt else 0.0
    merged_anomalies = list(dict.fromkeys(str(a) for a in anomalies if a))

    resolved_meta_ok = ok if metadata_check_ok is None else bool(metadata_check_ok)
    resolved_deep_ok = (ok and complete) if deep_inspection_ok is None else bool(deep_inspection_ok)
    resolved_fallbacks = max(0, int(fallback_events))

    if subsources is not None:
        total_sub = len(subsources)
        ok_sub = sum(1 for row in subsources.values() if row.get("health_status") == "healthy")
        coverage = round(ok_sub / total_sub, 4) if total_sub else 0.0
        resolved_meta_ok = all(row.get("metadata_check_ok") is True for row in subsources.values()) if subsources else False
        resolved_deep_ok = all(row.get("deep_inspection_ok") is True for row in subsources.values()) if subsources else False
        resolved_fallbacks = sum(int(row.get("fallback_events") or 0) for row in subsources.values())
        if ok_sub == 0:
            if resolved_meta_ok and deep_inspection_required and resolved_deep_ok is False:
                health_status = "degraded"
                coverage = 0.5
            else:
                health_status = "unavailable"
                coverage = 0.0
        elif ok_sub < total_sub or merged_anomalies:
            health_status = "degraded"
        else:
            health_status = "healthy"
    else:
        if not ok:
            if resolved_meta_ok and deep_inspection_required and resolved_deep_ok is False:
                health_status = "degraded"
                coverage = 0.5
            else:
                health_status = "unavailable"
                coverage = 0.0
        elif not complete:
            health_status = "degraded"
            coverage = 0.5 if resolved_meta_ok else 0.0
        else:
            health_status = "healthy"
            coverage = 1.0
        if merged_anomalies and health_status == "healthy":
            health_status = "degraded"

    # Strict P1 deep-inspection invariant: never report healthy / 1.0 when deep inspection fails.
    if deep_inspection_required and resolved_deep_ok is False:
        if "deep_inspection_failed" not in merged_anomalies:
            merged_anomalies.append("deep_inspection_failed")
        if resolved_meta_ok:
            coverage = min(coverage, 0.5)
            if health_status == "healthy":
                health_status = "degraded"
        else:
            coverage = 0.0
            health_status = "unavailable"

    effective_err = "" if health_status == "healthy" else error_category
    record: Dict[str, Any]
    if _ext_build_health_record is not None:
        sig_params = inspect.signature(_ext_build_health_record).parameters
        kwargs: Dict[str, Any] = {
            "last_attempted_check": now_iso,
            "last_successful_check": last_successful_check,
            "last_meaningful_change": last_meaningful_change,
            "current_observed_version": observed_version,
            "last_successfully_processed_version": last_processed,
            "consecutive_failures": consecutive_failures,
            "error_category": effective_err,
            "coverage_completeness": coverage,
            "baseline_age_seconds": round(baseline_age, 2),
            "health_status": health_status,
            "anomalies": sorted(set(merged_anomalies)),
        }
        if "metadata_check_ok" in sig_params:
            kwargs["metadata_check_ok"] = resolved_meta_ok
            kwargs["deep_inspection_ok"] = resolved_deep_ok
            kwargs["deep_inspection_required"] = deep_inspection_required
            kwargs["fallback_events"] = resolved_fallbacks
        record = _ext_build_health_record(**kwargs).to_dict()
        if "metadata_check_ok" not in record:
            record["metadata_check_ok"] = resolved_meta_ok
            record["deep_inspection_ok"] = resolved_deep_ok
            record["deep_inspection_required"] = deep_inspection_required
            record["fallback_events"] = resolved_fallbacks
    else:
        record = {
            "last_attempted_check": now_iso,
            "last_successful_check": last_successful_check,
            "last_meaningful_change": last_meaningful_change,
            "current_observed_version": observed_version,
            "last_successfully_processed_version": last_processed,
            "consecutive_failures": consecutive_failures,
            "error_category": effective_err,
            "coverage_completeness": coverage,
            "baseline_age_seconds": round(baseline_age, 2),
            "health_status": health_status,
            "anomalies": sorted(set(merged_anomalies)),
            "metadata_check_ok": resolved_meta_ok,
            "deep_inspection_ok": resolved_deep_ok,
            "deep_inspection_required": deep_inspection_required,
            "fallback_events": resolved_fallbacks,
        }
    record["anomalies"] = sorted(set(record.get("anomalies") or []))
    if subsources is not None:
        record["subsources"] = subsources
    return record


def _load_state(path: pathlib.Path) -> Dict[str, Any]:
    if not path.exists():
        return {}
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except Exception as exc:
        raise RuntimeError(f"Refusing to overwrite corrupt docs state {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ValueError(f"Docs state {path} must be a JSON object")
    return raw


def _save_state(path: pathlib.Path, state: Dict[str, Any]) -> None:
    payload = json.dumps(state, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"
    with exclusive(path, scope="write"):
        replace_text(path, payload)


class AntigravityDocsScanner:
    """Monitors official Antigravity docs, indexes, pricing & enterprise policies."""

    def __init__(
        self,
        *,
        targets: Optional[List[Dict[str, str]]] = None,
        state_path: Optional[pathlib.Path] = None,
        snapshot_dir: Optional[pathlib.Path] = None,
        fetcher: Optional[Callable[..., DocFetchResult]] = None,
        redirect_checker: Optional[Callable[[str], RedirectCheckResult]] = None,
        now_fn: Optional[Callable[[], datetime]] = None,
    ) -> None:
        self.targets = [dict(t) for t in (targets if targets is not None else DEFAULT_DOC_TARGETS)]
        for t in self.targets:
            validate_doc_url(t["url"])
        self.state_path = pathlib.Path(state_path) if state_path is not None else DEFAULT_STATE_PATH
        self.snapshots = ContentAddressedSnapshotStore(
            pathlib.Path(snapshot_dir) if snapshot_dir is not None else DEFAULT_SNAPSHOT_DIR
        )
        self._fetcher = fetcher or fetch_doc_https
        if redirect_checker is not None:
            self._redirect_checker = redirect_checker
        elif fetcher is None:
            self._redirect_checker = probe_url_redirect
        else:
            self._redirect_checker = None
        self._now_fn = now_fn or _utc_now

    def load_snapshot(self, sha256_digest: str) -> bytes:
        """Retrieve a previously archived gzipped snapshot by content hash."""
        return self.snapshots.load(sha256_digest)

    _RELEASE_PRODUCT_NAMES: Dict[str, str] = {
        "cli": "Antigravity CLI",
        "antigravity-cli": "Antigravity CLI",
        "antigravity_cli": "Antigravity CLI",
        "ide": "Antigravity IDE",
        "antigravity-ide": "Antigravity IDE",
        "antigravity_ide": "Antigravity IDE",
        "app": "Antigravity Desktop",
        "desktop": "Antigravity Desktop",
        "hub": "Antigravity Desktop",
        "antigravity": "Antigravity Desktop",
        "antigravity-2": "Antigravity Desktop",
        "sdk": "Antigravity SDK",
        "antigravity-sdk": "Antigravity SDK",
        "mobile": "Antigravity Mobile",
        "antigravity-mobile": "Antigravity Mobile",
        "acp": "Antigravity ACP",
        "antigravity-acp": "Antigravity ACP",
    }

    @classmethod
    def _format_release_product_name(cls, prod: str) -> str:
        raw = str(prod or "").strip()
        low = raw.lower()
        if low in cls._RELEASE_PRODUCT_NAMES:
            return cls._RELEASE_PRODUCT_NAMES[low]
        pretty = raw.replace("-", " ").replace("_", " ").strip().title()
        if not pretty:
            return "Antigravity"
        return pretty if pretty.lower().startswith("antigravity") else f"Antigravity {pretty}"

    def _events_to_cards(self, events: List[Dict[str, Any]], now_iso: str) -> List[Dict[str, Any]]:
        cards: List[Dict[str, Any]] = []
        for ev in events:
            ev_type = ev["event_type"]
            tkey = ev["target_key"]
            subject_type = "doc_update"
            subject = ""
            classification = str(ev.get("classification") or "newly_documented_feature")
            extra: Dict[str, Any] = {}
            if ev_type == "releases_updated":
                subject_type = "release_metadata"
                classification = "UPDATE"
                changed = ev.get("changed_products") if isinstance(ev.get("changed_products"), dict) else {}
                subject_bits: List[str] = []
                summary_bits: List[str] = []
                for prod, diff in sorted(changed.items()):
                    prod_name = self._format_release_product_name(prod)
                    if isinstance(diff, dict):
                        old_v = str(diff.get("old") or "").strip()
                        new_v = str(diff.get("new") or "").strip()
                    else:
                        old_v, new_v = "", str(diff or "").strip()
                    ver_tok = new_v or old_v
                    subject_bits.append(f"{prod_name} {ver_tok}".strip())
                    if old_v and new_v:
                        summary_bits.append(f"{prod_name}: {old_v} -> {new_v}")
                    elif ver_tok:
                        summary_bits.append(f"{prod_name}: {ver_tok}")
                title = "Antigravity Release Metadata Updated"
                subject = ", ".join(subject_bits) or "Antigravity Release Metadata"
                summary = "; ".join(summary_bits) or f"Release metadata updated at `{ev['source_url']}`."
                if changed:
                    extra["changed_products"] = changed
            elif ev_type == "enterprise_policy_reversal":
                title = f"Antigravity Enterprise Policy Update ({tkey})"
                summary = "; ".join(s["detail"] for s in (ev.get("signals") or [])[:3])
                subject = summary or title
            elif ev_type == "page_consolidated_redirect":
                title = f"Antigravity Doc Consolidated ({ev.get('redirect_status')})"
                summary = f"`{ev['page_url']}` redirects to `{ev.get('redirect_target', '')}`."
                subject = str(ev.get("page_url") or "")
            elif ev_type == "page_removed":
                title = "Antigravity Doc Page Removed"
                summary = f"`{ev['page_url']}` removed from `{tkey}`."
                subject = str(ev.get("page_url") or "")
            elif ev_type == "page_added":
                title = "New Antigravity Doc Page"
                summary = f"`{ev['page_url']}` added to `{tkey}`."
                subject = str(ev.get("page_url") or "")
            elif ev_type == "model_availability_changed":
                title = f"Antigravity Model Availability Updated ({tkey})"
                summary = (
                    f"Added: {', '.join(ev.get('added_models') or []) or 'none'}; "
                    f"Removed: {', '.join(ev.get('removed_models') or []) or 'none'}."
                )
                subject = summary
            elif ev_type == "pricing_or_quota_changed":
                title = f"Antigravity Pricing / Quota Updated ({tkey})"
                summary = (
                    f"Added terms: {', '.join(ev.get('added_terms') or [])[:160]}; "
                    f"Removed terms: {', '.join(ev.get('removed_terms') or [])[:160]}."
                )
                subject = summary
            elif ev_type == "feature_or_command_added":
                title = f"Antigravity Feature / Command Added ({tkey})"
                bits = (ev.get("added_commands") or []) + (ev.get("added_headings") or [])
                summary = ", ".join(bits[:6])
                subject = summary or tkey
            else:
                title = f"Antigravity Doc Updated ({tkey})"
                summary = f"Semantic change detected at `{ev['source_url']}`."
                subject = tkey

            digest = hashlib.sha1(
                f"{ev_type}|{tkey}|{now_iso}|{json.dumps(ev, sort_keys=True)}".encode("utf-8")
            ).hexdigest()[:10]
            card: Dict[str, Any] = {
                "id": f"ag-docs-{ev_type}-{tkey}-{digest}",
                "category": "antigravity-docs",
                "scanner": "antigravity-docs",
                "event_type": ev_type,
                "classification": classification,
                "subject_type": subject_type,
                "subject": subject,
                "title": title,
                "card_headline": title,
                "summary": summary,
                "models": [],
                "provider_slug": "google",
                "provider_name": "Google",
                "evidence": ev["source_url"],
                "detected_at": ev.get("detected_at", now_iso),
                "links": [{"label": tkey, "url": ev.get("page_url") or ev["source_url"]}],
            }
            card.update(extra)
            cards.append(card)
        return cards

    def scan(self) -> Dict[str, Any]:
        """Fetch all configured targets conditionally, archive snapshots, and diff semantically."""
        now = self._now_fn()
        now_iso = _iso_utc(now)
        state = _load_state(self.state_path)

        prev_targets = state.get("targets") if isinstance(state.get("targets"), dict) else {}
        prev_health = state.get("health") if isinstance(state.get("health"), dict) else {}

        new_targets: Dict[str, Dict[str, Any]] = dict(prev_targets)
        subsources: Dict[str, Dict[str, Any]] = {}
        all_anomalies: List[str] = []
        events: List[Dict[str, Any]] = []
        seeded_targets: List[str] = []
        snapshots_written: List[str] = []
        baseline_advanced = False

        for target in self.targets:
            tkey = target["key"]
            url = target["url"]
            prev = prev_targets.get(tkey) if isinstance(prev_targets.get(tkey), dict) else {}
            prev_sub_health = prev.get("health") if isinstance(prev.get("health"), dict) else {}
            prev_sem_hash = str(prev.get("semantic_hash") or "")
            prev_raw_hash = str(prev.get("raw_hash") or "")
            prev_seeded = bool(prev.get("seeded"))
            prev_seeded_at = str(prev.get("seeded_at") or "")
            anomalies: List[str] = []

            resp = self._fetcher(
                url,
                etag=str(prev.get("etag") or ""),
                last_modified=str(prev.get("last_modified") or ""),
            )

            if resp.not_modified and prev_seeded:
                _, snap_err = self.snapshots.try_load(prev_sem_hash)
                if snap_err:
                    anomalies.append(f"{tkey}:snapshot_{snap_err}")
                    all_anomalies.extend(anomalies)
                sub_h = _build_health_dict(
                    prev_health=prev_sub_health,
                    now=now,
                    ok=True,
                    complete=not bool(snap_err),
                    observed_version=prev_sem_hash[:12],
                    processed_version=prev_sem_hash[:12],
                    error_category=f"snapshot_{snap_err}" if snap_err else "",
                    meaningful_change=False,
                    baseline_seeded_at=prev_seeded_at,
                    anomalies=anomalies,
                    metadata_check_ok=True,
                    deep_inspection_ok=not bool(snap_err),
                    deep_inspection_required=True,
                )
                subsources[tkey] = sub_h
                new_targets[tkey] = {
                    **prev,
                    "etag": resp.etag or str(prev.get("etag") or ""),
                    "last_modified": resp.last_modified or str(prev.get("last_modified") or ""),
                    "health": sub_h,
                }
                continue

            if not resp.ok or resp.truncated:
                err_cat = resp.error_category or ("truncated_payload" if resp.truncated else "fetch_error")
                meta_ok = bool(resp.status == 200 and resp.truncated)
                anomalies.append(f"{tkey}:{err_cat}")
                all_anomalies.extend(anomalies)
                sub_h = _build_health_dict(
                    prev_health=prev_sub_health,
                    now=now,
                    ok=False,
                    complete=False,
                    observed_version="",
                    processed_version=prev_sem_hash[:12],
                    error_category=err_cat,
                    meaningful_change=False,
                    baseline_seeded_at=prev_seeded_at,
                    anomalies=anomalies,
                    metadata_check_ok=meta_ok,
                    deep_inspection_ok=False,
                    deep_inspection_required=True,
                )
                subsources[tkey] = sub_h
                new_targets[tkey] = {**prev, "health": sub_h}
                continue

            try:
                parsed = parse_document(target, resp.body)
            except (UnicodeDecodeError, ValueError):
                anomalies.append(f"{tkey}:parse_error")
                all_anomalies.extend(anomalies)
                sub_h = _build_health_dict(
                    prev_health=prev_sub_health,
                    now=now,
                    ok=False,
                    complete=False,
                    observed_version="",
                    processed_version=prev_sem_hash[:12],
                    error_category="parse_error",
                    meaningful_change=False,
                    baseline_seeded_at=prev_seeded_at,
                    anomalies=anomalies,
                    metadata_check_ok=True,
                    deep_inspection_ok=False,
                    deep_inspection_required=True,
                )
                subsources[tkey] = sub_h
                new_targets[tkey] = {**prev, "health": sub_h}
                continue

            advance = _should_advance(
                ok=True,
                complete=True,
                truncated=resp.truncated,
                parse_error="",
                error_category="",
            )
            if _ext_evaluate_anomalies is not None:
                expected_fmt = (
                    "xml" if target["kind"] == "sitemap_xml"
                    else ("json" if target["kind"].endswith("_json") else "text")
                )
                post_rec = {
                    "current_observed_version": parsed["semantic_hash"][:12],
                    "last_successfully_processed_version": parsed["semantic_hash"][:12] if advance else prev_sem_hash[:12],
                    "error_category": "",
                    "consecutive_failures": 0 if advance else int(prev_sub_health.get("consecutive_failures") or 0),
                    "coverage_completeness": 1.0,
                }
                anomalies.extend(
                    _ext_evaluate_anomalies(
                        post_rec,
                        upstream_version=parsed["semantic_hash"][:12],
                        expected_format=expected_fmt,
                        observed_format=expected_fmt,
                        result_count=len(parsed.get("urls") or []) or None,
                        baseline_exists=True,
                        truncated=resp.truncated,
                    )
                )
            if not advance:
                sub_h = _build_health_dict(
                    prev_health=prev_sub_health,
                    now=now,
                    ok=False,
                    complete=False,
                    observed_version=parsed["semantic_hash"][:12],
                    processed_version=prev_sem_hash[:12],
                    error_category="incomplete_payload",
                    meaningful_change=False,
                    baseline_seeded_at=prev_seeded_at,
                    anomalies=anomalies,
                    metadata_check_ok=True,
                    deep_inspection_ok=False,
                    deep_inspection_required=True,
                )
                subsources[tkey] = sub_h
                new_targets[tkey] = {**prev, "health": sub_h}
                continue

            # Check prior cached snapshot integrity before diffing/overwriting so missing/corrupt
            # gzip files never crash the scan and are cleanly flagged + self-healed on disk.
            snap_err = ""
            old_sem_bytes: Optional[bytes] = None
            if prev_seeded and prev_sem_hash:
                old_sem_bytes, snap_err = self.snapshots.try_load(prev_sem_hash)
                if snap_err:
                    anomalies.append(f"{tkey}:snapshot_{snap_err}")

            # Content-addressed gzipped archiving for both raw and normalized snapshots (self-heals corrupt blobs).
            raw_snap = self.snapshots.store(resp.body)
            sem_snap = self.snapshots.store(parsed["semantic_text"])
            snapshots_written.append(raw_snap["sha256"])

            meaningful_change = False
            if not prev_seeded:
                seeded_targets.append(tkey)
                baseline_advanced = True
            else:
                if parsed["semantic_hash"] != prev_sem_hash:
                    if snap_err:
                        # Avoid emitting a bogus full-doc diff storm against a missing/corrupt baseline;
                        # fresh verified snapshot is now cached so the next scan recovers cleanly.
                        baseline_advanced = True
                    else:
                        old_sem_text = (old_sem_bytes or b"").decode("utf-8", errors="replace")
                        target_events = semantic_diff_documents(
                            target=target,
                            old_semantic_text=old_sem_text,
                            new_semantic_text=parsed["semantic_text"],
                            old_urls=list(prev.get("urls") or []) if "urls" in parsed else None,
                            new_urls=list(parsed.get("urls") or []) if "urls" in parsed else None,
                            redirect_checker=self._redirect_checker,
                            now_iso=now_iso,
                        )
                        if target_events:
                            meaningful_change = True
                            events.extend(target_events)
                        baseline_advanced = True
                elif raw_snap["sha256"] != prev_raw_hash:
                    # Raw bytes changed (e.g., <lastmod>, CRLF, Astro hash/nonce, shortcut reflow),
                    # semantic hash unchanged -> noise strictly suppressed!
                    baseline_advanced = True

            all_anomalies.extend(anomalies)
            sub_h = _build_health_dict(
                prev_health=prev_sub_health,
                now=now,
                ok=True,
                complete=not bool(snap_err),
                observed_version=parsed["semantic_hash"][:12],
                processed_version=prev_sem_hash[:12] if snap_err else parsed["semantic_hash"][:12],
                error_category=f"snapshot_{snap_err}" if snap_err else "",
                meaningful_change=meaningful_change,
                baseline_seeded_at=prev_seeded_at or now_iso,
                anomalies=anomalies,
                metadata_check_ok=True,
                deep_inspection_ok=not bool(snap_err),
                deep_inspection_required=True,
            )
            subsources[tkey] = sub_h
            new_targets[tkey] = {
                "url": url,
                "kind": target["kind"],
                "category": target["category"],
                "seeded": True,
                "seeded_at": prev_seeded_at or now_iso,
                "etag": resp.etag,
                "last_modified": resp.last_modified,
                "raw_hash": raw_snap["sha256"],
                "raw_snapshot_bytes": raw_snap["compressed_bytes"],
                "semantic_hash": sem_snap["sha256"],
                "semantic_snapshot_bytes": sem_snap["compressed_bytes"],
                "urls": list(parsed.get("urls") or []),
                "health": sub_h,
            }

        observed_sig = hashlib.sha256(
            "|".join(f"{k}:{subsources[k]['current_observed_version']}" for k in sorted(subsources)).encode("utf-8")
        ).hexdigest()[:12]
        processed_sig = hashlib.sha256(
            "|".join(f"{k}:{subsources[k]['last_successfully_processed_version']}" for k in sorted(subsources)).encode("utf-8")
        ).hexdigest()[:12]
        any_error = next((sub["error_category"] for sub in subsources.values() if sub.get("error_category")), "")
        agg_ok = any(sub["health_status"] in ("healthy", "degraded") and not sub["error_category"] for sub in subsources.values()) or any(
            bool(sub["last_successful_check"]) and sub["consecutive_failures"] == 0 for sub in subsources.values()
        )
        agg_complete = all(sub["health_status"] == "healthy" for sub in subsources.values()) if subsources else False

        agg_health = _build_health_dict(
            prev_health=prev_health,
            now=now,
            ok=agg_ok,
            complete=agg_complete,
            observed_version=observed_sig,
            processed_version=processed_sig if baseline_advanced else str(prev_health.get("last_successfully_processed_version") or processed_sig),
            error_category=any_error,
            meaningful_change=bool(events),
            baseline_seeded_at=str(state.get("seeded_at") or (now_iso if seeded_targets else "")),
            anomalies=all_anomalies,
            subsources=subsources,
        )

        if seeded_targets and not state.get("seeded_at"):
            state["seeded_at"] = now_iso
        state["targets"] = new_targets
        state["health"] = agg_health
        _save_state(self.state_path, state)

        cards = self._events_to_cards(events, now_iso)
        return {
            "events": events,
            "cards": cards,
            "seeded_targets": sorted(seeded_targets),
            "snapshots_written": sorted(set(snapshots_written)),
            "baseline_advanced": baseline_advanced,
            "health": agg_health,
        }

    def scan_cards(self) -> List[Dict[str, Any]]:
        """Convenience wrapper returning standardized ModelPulse card dicts."""
        return self.scan()["cards"]
