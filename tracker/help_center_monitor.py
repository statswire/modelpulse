"""
Official AI Provider Help-Center Monitoring Scanner (Shadow Mode by Default).

Monitors official, publicly accessible support and privacy help centers —
prioritizing Anthropic (`support.claude.com`, `privacy.claude.com`) and OpenAI
(`help.openai.com`), alongside Google Gemini (`support.google.com/gemini`) and
xAI (`docs.grok.com`) — for BOTH newly published articles AND meaningful changes
to existing articles covering 8 high-signal categories:
  - model_availability
  - usage_limits (including quota resets, caps, tiers)
  - pricing
  - subscriptions (plan/tier changes)
  - privacy (training opt-in/out, retention, ZDR, DPA)
  - security (disclosures, incidents, Trusted Access, SSO/SCIM, safeguards)
  - new_features
  - deprecated_features

Key guarantees:
- Strict SHADOW MODE by default (`MODELPULSE_ENABLE_HELP_CENTER_ALERTS=0`):
  returns `[]` live cards and never sends Discord notifications until explicit
  operator approval, while persisting structured shadow detections, historical
  article content snapshots, exact diffs, and per-source health.
- Authorized public sources only (no auth cookies, no bypassing access controls).
- Formatting/timestamp noise immunity: normalizes HTML, strips chrome and
  relative/absolute update timestamps before hashing and diffing so cosmetic
  or timestamp-only edits produce zero detections.
- Priority-preserving queue with durable `overflow_backlog`: when the active
  `pending_body_queue` reaches capacity, low-priority routine rechecks yield to
  high-priority changes and excess important items spill to `overflow_backlog`
  for automatic promotion on later cycles (never permanently dropped).
- Cross-domain Intercom article ID deduplication (e.g., identical Anthropic
  article IDs mirrored across `support.claude.com` and `privacy.claude.com`).
"""

from __future__ import annotations

import difflib
import gzip
import hashlib
import html
import json
import os
import re
import ssl
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Set, Tuple

from tracker.state import replace_text

SHADOW_ALERT_ENV_VAR = "MODELPULSE_ENABLE_HELP_CENTER_ALERTS"
NORMALIZER_VERSION = 2
POLL_INTERVAL_SECONDS = 1800
CONTENT_RECHECK_INTERVAL_SECONDS = 21600  # 6h rolling recheck for non-lastmod collections
MAX_BODY_FETCHES_PER_RUN = 16
MAX_BODY_FETCHES_PER_HOST_PER_RUN = 6
MAX_BODY_FETCH_RETRIES = 3
MAX_PENDING_QUEUE_SIZE = 120
MAX_OVERFLOW_BACKLOG_SIZE = 500
MAX_SNAPSHOTS_PER_ARTICLE = 5
MAX_SNAPSHOT_LINES = 100
MAX_INDEX_BYTES = 12_000_000
MAX_ARTICLE_BYTES = 260_000
DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36"
)


@dataclass(frozen=True)
class HelpCenterSourceSpec:
    key: str
    provider_upper: str
    provider_slug: str
    accent_color: str
    source_type: str  # "intercom_sitemap" | "intercom_collection" | "google_support_index" | "generic_sitemap"
    url: str
    label: str
    base_url: str
    default_topics: Tuple[str, ...] = ()


HELP_CENTER_SOURCES: Tuple[HelpCenterSourceSpec, ...] = (
    # --- Anthropic Official Help & Privacy Centers ---
    HelpCenterSourceSpec(
        key="anthropic-support-sitemap",
        provider_upper="ANTHROPIC",
        provider_slug="anthropic",
        accent_color="#d97706",
        source_type="intercom_sitemap",
        url="https://support.claude.com/sitemap.xml",
        label="Anthropic Support Center (support.claude.com)",
        base_url="https://support.claude.com",
    ),
    HelpCenterSourceSpec(
        key="anthropic-privacy-sitemap",
        provider_upper="ANTHROPIC",
        provider_slug="anthropic",
        accent_color="#d97706",
        source_type="intercom_sitemap",
        url="https://privacy.claude.com/sitemap.xml",
        label="Anthropic Privacy Center (privacy.claude.com)",
        base_url="https://privacy.claude.com",
        default_topics=("privacy",),
    ),
    # --- OpenAI Official Help Center Collections ---
    HelpCenterSourceSpec(
        key="openai-help-privacy-policies",
        provider_upper="OPENAI",
        provider_slug="openai",
        accent_color="#10b981",
        source_type="intercom_collection",
        url="https://help.openai.com/en/collections/6864268-privacy-and-policies",
        label="OpenAI Help — Privacy & Policies",
        base_url="https://help.openai.com",
        default_topics=("privacy",),
    ),
    HelpCenterSourceSpec(
        key="openai-help-billing",
        provider_upper="OPENAI",
        provider_slug="openai",
        accent_color="#10b981",
        source_type="intercom_collection",
        url="https://help.openai.com/en/collections/3943089-account-login-and-billing",
        label="OpenAI Help — Billing & Subscriptions",
        base_url="https://help.openai.com",
        default_topics=("pricing", "subscriptions"),
    ),
    HelpCenterSourceSpec(
        key="openai-help-api",
        provider_upper="OPENAI",
        provider_slug="openai",
        accent_color="#10b981",
        source_type="intercom_collection",
        url="https://help.openai.com/en/collections/3675931-api",
        label="OpenAI Help — API",
        base_url="https://help.openai.com",
    ),
    HelpCenterSourceSpec(
        key="openai-help-chatgpt",
        provider_upper="OPENAI",
        provider_slug="openai",
        accent_color="#10b981",
        source_type="intercom_collection",
        url="https://help.openai.com/en/collections/3742473-chatgpt",
        label="OpenAI Help — ChatGPT",
        base_url="https://help.openai.com",
    ),
    HelpCenterSourceSpec(
        key="openai-help-codex",
        provider_upper="OPENAI",
        provider_slug="openai",
        accent_color="#10b981",
        source_type="intercom_collection",
        url="https://help.openai.com/en/collections/14937394-codex",
        label="OpenAI Help — Codex",
        base_url="https://help.openai.com",
        default_topics=("usage_limits", "model_availability"),
    ),
    HelpCenterSourceSpec(
        key="openai-help-enterprise",
        provider_upper="OPENAI",
        provider_slug="openai",
        accent_color="#10b981",
        source_type="intercom_collection",
        url="https://help.openai.com/en/collections/5688074-chatgpt-enterprise-and-edu",
        label="OpenAI Help — Enterprise & Edu",
        base_url="https://help.openai.com",
        default_topics=("subscriptions",),
    ),
    HelpCenterSourceSpec(
        key="openai-help-business",
        provider_upper="OPENAI",
        provider_slug="openai",
        accent_color="#10b981",
        source_type="intercom_collection",
        url="https://help.openai.com/en/collections/7835004-chatgpt-business",
        label="OpenAI Help — ChatGPT Business",
        base_url="https://help.openai.com",
        default_topics=("subscriptions",),
    ),
    HelpCenterSourceSpec(
        key="openai-help-trusted-access",
        provider_upper="OPENAI",
        provider_slug="openai",
        accent_color="#10b981",
        source_type="intercom_collection",
        url="https://help.openai.com/en/collections/20001260-daybreak-trusted-access",
        label="OpenAI Help — Trusted Access",
        base_url="https://help.openai.com",
        default_topics=("security", "model_availability"),
    ),
    HelpCenterSourceSpec(
        key="openai-help-sso-security",
        provider_upper="OPENAI",
        provider_slug="openai",
        accent_color="#10b981",
        source_type="intercom_collection",
        url="https://help.openai.com/en/collections/11585137-sso-scim-and-user-management",
        label="OpenAI Help — SSO, SCIM & Security",
        base_url="https://help.openai.com",
        default_topics=("security",),
    ),
    HelpCenterSourceSpec(
        key="openai-help-open-weights",
        provider_upper="OPENAI",
        provider_slug="openai",
        accent_color="#10b981",
        source_type="intercom_collection",
        url="https://help.openai.com/en/collections/14446186-open-weight-models-gpt-oss",
        label="OpenAI Help — Open-Weight Models",
        base_url="https://help.openai.com",
        default_topics=("model_availability",),
    ),
    # --- Google Gemini Official Help Center ---
    HelpCenterSourceSpec(
        key="google-gemini-help",
        provider_upper="GOOGLE",
        provider_slug="google",
        accent_color="#eab308",
        source_type="google_support_index",
        url="https://support.google.com/gemini/?hl=en",
        label="Google Gemini Help Center",
        base_url="https://support.google.com",
    ),
    # --- xAI Official Docs / Policy & Billing Sitemap ---
    HelpCenterSourceSpec(
        key="xai-grok-docs-sitemap",
        provider_upper="XAI",
        provider_slug="xai",
        accent_color="#6366f1",
        source_type="generic_sitemap",
        url="https://docs.grok.com/sitemap.xml",
        label="xAI / Grok Official Documentation",
        base_url="https://docs.grok.com",
    ),
)

TOPIC_PATTERNS: Dict[str, re.Pattern[str]] = {
    "model_availability": re.compile(
        r"\b(?:"
        r"model\s+availability|supported\s+models?|available\s+models?|legacy\s+models?|"
        r"models?\s+and\s+limits|model\s+access|model\s+selector|model\s+routing|"
        r"release\s+notes|early\s+access|research\s+preview|open[\s-]?weight|"
        r"reasoning\s+(?:effort|level|model)|thinking\s+(?:budget|level|mode)|"
        r"claude\s+(?:opus|sonnet|haiku|fable|mythos)|"
        r"gpt[\s-]?[456](?:\.\d+)?|codex|o[134][\s-]?mini|"
        r"gemini\s+[234](?:\.\d+)?|grok[\s-]?[34](?:\.\d+)?|"
        r"supported\s+countr(?:y|ies)|region\s+availability"
        r")\b",
        re.IGNORECASE,
    ),
    "usage_limits": re.compile(
        r"\b(?:"
        r"usage\s+limits?|rate\s+limits?|message\s+limits?|message\s+caps?|quota|quotas|"
        r"context\s+window|token\s+limit|spend\s+limit|usage\s+tier|tier\s+[1-5]|"
        r"weekly\s+(?:limit|cap|quota)|5[\s-]?hour\s+(?:limit|window|reset)|"
        r"quota\s+reset|reset\s+window|banked\s+reset|extra\s+usage|overage|"
        r"models?\s+and\s+limits|throttl|fair\s+use|concurrency\s+limit|capacity\s+limit|"
        r"task\s+limit|cloud\s+task|session\s+limit|usage\s+multiplier"
        r")\b",
        re.IGNORECASE,
    ),
    "pricing": re.compile(
        r"(?:\b(?:"
        r"pricing|price\s+(?:change|increase|reduction|update)|billing|"
        r"api\s+credits?|prepaid\s+credits?|billing\s+group|fast\s+mode|"
        r"prompt\s+caching|batch\s+api|flex\s+processing|priority\s+tier|"
        r"discount|refund\s+policy|seat\s+pricing|per\s+million\s+tokens"
        r")\b|\$\d+(?:\.\d+)?\s*(?:/|per)\s*(?:month|mo|user|seat|1m|million)\b)",
        re.IGNORECASE,
    ),
    "subscriptions": re.compile(
        r"\b(?:"
        r"subscription|plan\s+(?:comparison|change|tier|upgrade|downgrade|benefit|limit)|"
        r"claude\s+(?:pro|max|team|enterprise)|"
        r"chatgpt\s+(?:plus|pro|go|team|business|enterprise|edu)|"
        r"google\s+ai\s+(?:pro|ultra|plus)|gemini\s+(?:advanced|ultra|pro\s+plan)|"
        r"supergrok|grok\s+heavy|builder\s+pass|workspace\s+plan|entitlement"
        r")\b",
        re.IGNORECASE,
    ),
    "privacy": re.compile(
        r"\b(?:"
        r"privacy|data\s+retention|data\s+processing|dpa|zero\s+data\s+retention|zdr|"
        r"model\s+training|train(?:ing)?\s+on\s+(?:your|my|user|customer)\s+data|"
        r"opt[\s-]?out|opt[\s-]?in|gdpr|ccpa|hipaa|baa|telemetry|temporary\s+chat|"
        r"delete\s+(?:my|your|organization|commercial|api)\s+(?:data|account)|"
        r"how\s+(?:your|my)\s+data\s+is\s+(?:used|handled|stored)|"
        r"sharing\s+feedback|data\s+controls|memory\s+and\s+privacy|ads\s+and\s+privacy|"
        r"umber\s+finch|consumer\s+terms|privacy\s+policy"
        r")\b",
        re.IGNORECASE,
    ),
    "security": re.compile(
        r"\b(?:"
        r"security|cyber\s*safeguard|trusted\s+access|sso|single\s+sign[\s-]?on|scim|"
        r"rbac|role[\s-]?based\s+access|audit\s+log|compliance|soc\s*2|iso\s*27001|"
        r"encryption|domain\s+verification|vulnerability|exfiltration|breach|"
        r"security\s+(?:incident|disclosure|advisory|bulletin)|"
        r"prompt\s+injection|sandbox|zero\s+trust|safeguards|mfa|two[\s-]?factor"
        r")\b",
        re.IGNORECASE,
    ),
    "new_features": re.compile(
        r"\b(?:"
        r"new\s+feature|now\s+available|introducing|rolling\s+out|public\s+beta|"
        r"mcp\s+app|remote\s+agent|computer\s+use|cowork|claude\s+code|connectors?|"
        r"deep\s+research|scheduled\s+task|native\s+memory|voice\s+mode|agent\s+mode"
        r")\b",
        re.IGNORECASE,
    ),
    "deprecated_features": re.compile(
        r"\b(?:"
        r"deprecat(?:ed|ion|ing)|retir(?:ed|ement|ing)|sunset(?:ting)?|"
        r"end[\s-]?of[\s-]?life|eol|discontinu(?:ed|ing)|"
        r"no\s+longer\s+(?:supported|available)|removed\s+from|legacy\s+feature"
        r")\b",
        re.IGNORECASE,
    ),
}

CRITICAL_TOPICS = frozenset({
    "security",
    "privacy",
    "usage_limits",
    "pricing",
    "subscriptions",
    "model_availability",
    "deprecated_features",
})

NOISE_PATTERNS: re.Pattern[str] = re.compile(
    r"\b(?:"
    r"consumption\s+tax|vat\s+(?:invoice|id|number)|w-9|receipt\s+copy|"
    r"forgot\s+(?:my\s+)?password|reset\s+(?:your\s+)?password|"
    r"dark\s+mode|keyboard\s+shortcuts?|change\s+(?:my\s+)?email\s+address|"
    r"update\s+(?:my\s+)?credit\s+card|phone[\s-]?only\s+signups?|"
    r"cancel\s+(?:my\s+)?apple\s+app\s+store|google\s+play\s+billing\s+error|"
    r"introduction\s+to\s+prompt\s+design|what\s+are\s+some\s+things\s+i\s+can\s+use|"
    r"my\s+prompt\s+isn'?t\s+giving\s+me\s+a\s+helpful\s+answer"
    r")\b",
    re.IGNORECASE,
)

# Boilerplate / timestamp / UI chrome lines stripped before content hashing, diffing, and topic classification
TIMESTAMP_BOILERPLATE_RE = re.compile(
    r"(?:"
    r"\b(?:last\s+)?updated(?:\s+on)?\s*:?\s*(?:over\s+|about\s+|less\s+than\s+)?(?:a\s+|an\s+|\d+\s+)?(?:second|minute|hour|day|week|month|year)s?\s+ago\b|"
    r"\b(?:last\s+)?updated(?:\s+on)?\s*:?\s*(?:yesterday|today|just\s+now|moments?\s+ago|recently)\b|"
    r"\b(?:last\s+)?updated(?:\s+on)?\s*:?\s*(?:jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|jun(?:e)?|jul(?:y)?|aug(?:ust)?|sep(?:tember)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?)\s+\d{1,2},?\s+\d{4}\b|"
    r"\b\d{4}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?(?:Z|[+-]\d{2}:?\d{2})?)?\b|"
    r"^\s*(?:table\s+of\s+contents|on\s+this\s+page|skip\s+to\s+(?:main\s+)?content|search\s+docs(?:\s*[⌘⌃]?k)?|"
    r"copy\s+for\s+llm(?:\s*[·•|]\s*view\s+as\s+markdown)?|view\s+as\s+markdown|copy\s+page|"
    r"did\s+this\s+answer\s+your\s+question\??|was\s+this\s+(?:article|page)\s+helpful\??|"
    r"related\s+articles|all\s+collections|written\s+by\s+.{1,60}|share|copy\s+link|print|previous|next)\s*$"
    r")",
    re.IGNORECASE,
)

INTERCOM_ARTICLE_ID_RE = re.compile(r"/articles/(\d+)(?:[-/]|$)", re.IGNORECASE)
GOOGLE_ANSWER_ID_RE = re.compile(r"/gemini/answer/(\d+)", re.IGNORECASE)
TITLE_TAG_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)
H1_TAG_RE = re.compile(r"<h1[^>]*>(.*?)</h1>", re.IGNORECASE | re.DOTALL)
META_DESC_RE = re.compile(
    r'<meta[^>]+(?:name|property)=["\'](?:description|og:description)["\'][^>]+content=["\']([^"\']+)["\']',
    re.IGNORECASE,
)
STRIP_NONCONTENT_RE = re.compile(
    r"<(?:script|style|noscript|svg|template)[^>]*>.*?</(?:script|style|noscript|svg|template)>",
    re.IGNORECASE | re.DOTALL,
)
STRIP_CHROME_RE = re.compile(
    r"<(?:script|style|noscript|svg|template|nav|footer|aside|header|form)[^>]*>.*?</(?:script|style|noscript|svg|template|nav|footer|aside|header|form)>",
    re.IGNORECASE | re.DOTALL,
)
CHROME_CONTAINER_ATTR_RE = re.compile(
    r"""(?:\brole\s*=\s*["'](?:navigation|banner|contentinfo|complementary|search|menu|menubar|dialog)["']"""
    r"""|\b(?:id|class)\s*=\s*["'][^"']*\b(?:sidebar|sidenav|side-nav|navbar|nav-bar|topbar|top-bar|"""
    r"""site-header|page-header|site-footer|page-footer|breadcrumb|breadcrumbs|table-of-contents|"""
    r"""on-this-page|toc-sidebar|docs-sidebar|cookie-banner|consent-banner|feedback-widget|"""
    r"""search-modal|skip-link|intercom-lightweight)\b[^"']*["'])""",
    re.IGNORECASE,
)
BLOCK_SPLIT_RE = re.compile(r"</?(?:p|div|li|h[1-6]|tr|br|section|article|blockquote)[^>]*>", re.IGNORECASE)
HTML_TAG_RE = re.compile(r"<[^>]+>")


def help_center_alerts_enabled() -> bool:
    """Return True ONLY when live help-center alerts are explicitly enabled."""
    return os.environ.get(SHADOW_ALERT_ENV_VAR, "0").strip().lower() in {"1", "true", "yes", "on"}


def canonicalize_help_url(url: str) -> str:
    """Normalize a help-center URL (drop query/fragment/trailing slash)."""
    parsed = urllib.parse.urlsplit(url.strip())
    scheme = (parsed.scheme or "https").lower()
    netloc = parsed.netloc.lower()
    path = re.sub(r"/{2,}", "/", parsed.path or "/").rstrip("/") or "/"
    return urllib.parse.urlunsplit((scheme, netloc, path, "", ""))


def extract_slug_title(url: str) -> str:
    """Derive a clean human-readable title fallback from a help-center URL slug."""
    path = urllib.parse.urlsplit(url).path.rstrip("/")
    seg = path.rsplit("/", 1)[-1] if "/" in path else path
    seg = re.sub(r"^\d+-", "", seg)
    seg = urllib.parse.unquote(seg).replace("-", " ").replace("_", " ").strip()
    return re.sub(r"\s+", " ", seg).title() if seg else url


def extract_dedup_key(provider_slug: str, url: str) -> str:
    """Group mirrored articles (e.g., Anthropic support + privacy Intercom IDs)."""
    m_ic = INTERCOM_ARTICLE_ID_RE.search(url)
    if m_ic:
        return f"{provider_slug}:intercom:{m_ic.group(1)}"
    m_g = GOOGLE_ANSWER_ID_RE.search(url)
    if m_g:
        return f"{provider_slug}:google-answer:{m_g.group(1)}"
    return f"{provider_slug}:url:{canonicalize_help_url(url)}"


def classify_help_article(
    title: str,
    url: str,
    body_text: str = "",
    default_topics: Sequence[str] = (),
) -> List[str]:
    """Classify a help-center article into our 8 high-signal topics.

    Returns an empty list for low-signal support articles (billing receipts,
    tax forms, basic prompting guides, etc.).
    """
    slug_text = extract_slug_title(url)
    header_text = f"{title} {slug_text}".strip()
    combined = f"{header_text}\n{body_text[:6000]}".strip()

    if NOISE_PATTERNS.search(header_text):
        strong_override = any(
            TOPIC_PATTERNS[t].search(header_text)
            for t in ("privacy", "security", "usage_limits", "model_availability", "deprecated_features")
        )
        if not strong_override:
            return []

    topics: List[str] = []
    for topic, pattern in TOPIC_PATTERNS.items():
        if pattern.search(combined):
            topics.append(topic)

    if not topics and default_topics:
        if not NOISE_PATTERNS.search(combined):
            topics.extend(t for t in default_topics if t in TOPIC_PATTERNS)

    return sorted(set(topics))


def _canonical_line_key(line: str) -> str:
    """Canonical key for comparing lines while ignoring punctuation/case/formatting jitter."""
    s = TIMESTAMP_BOILERPLATE_RE.sub("", line)
    # Strip non-decimal dots (sentence-ending periods) while preserving numbers like $249.99 or 4.7
    s = re.sub(r"(?<!\d)\.(?!\d)", " ", s.lower())
    s = re.sub(r"[^a-z0-9$%./+-]+", " ", s).strip()
    return re.sub(r"\s+", " ", s)


def _strip_balanced_tag(html_text: str, tag_name: str, attr_filter: Optional[re.Pattern[str]] = None) -> str:
    """Remove balanced `<tag_name ...>...</tag_name>` blocks (optionally filtered by opening attributes)."""
    token_re = re.compile(rf"<(/?){tag_name}\b([^>]*)>", re.IGNORECASE)
    out: List[str] = []
    pos = 0
    matches = list(token_re.finditer(html_text))
    idx = 0
    n = len(matches)
    while idx < n:
        m = matches[idx]
        is_close = bool(m.group(1))
        attrs = m.group(2) or ""
        if is_close:
            idx += 1
            continue
        if attr_filter is not None and not attr_filter.search(attrs):
            idx += 1
            continue
        out.append(html_text[pos : m.start()])
        # Self-closing tag
        if attrs.rstrip().endswith("/"):
            pos = m.end()
            idx += 1
            continue
        depth = 1
        idx += 1
        end_pos = len(html_text)
        while idx < n and depth > 0:
            cur = matches[idx]
            if cur.group(1):
                depth -= 1
                if depth == 0:
                    end_pos = cur.end()
            elif not (cur.group(2) or "").rstrip().endswith("/"):
                depth += 1
            idx += 1
        pos = end_pos
    out.append(html_text[pos:])
    return "".join(out)


def _extract_primary_container(html_text: str, tag_name: str) -> str:
    """Extract the most substantive `<tag_name>` block (handling truncation at MAX_ARTICLE_BYTES)."""
    token_re = re.compile(rf"<(/?){tag_name}\b([^>]*)>", re.IGNORECASE)
    matches = list(token_re.finditer(html_text))
    if not matches:
        return ""
    best = ""
    best_vis_len = 0
    idx = 0
    n = len(matches)
    while idx < n:
        m = matches[idx]
        if m.group(1) or (m.group(2) or "").rstrip().endswith("/"):
            idx += 1
            continue
        start = m.end()
        depth = 1
        idx += 1
        end = len(html_text)
        while idx < n and depth > 0:
            cur = matches[idx]
            if cur.group(1):
                depth -= 1
                if depth == 0:
                    end = cur.start()
            elif not (cur.group(2) or "").rstrip().endswith("/"):
                depth += 1
            idx += 1
        frag = html_text[start:end]
        vis = re.sub(r"\s+", " ", HTML_TAG_RE.sub(" ", frag)).strip()
        if len(vis) > best_vis_len:
            best_vis_len = len(vis)
            best = frag
    return best if best_vis_len >= 40 else ""


def _extract_primary_content_html(html_text: str) -> str:
    """Isolate main article body and strip nav/sidebar/header/footer/ARIA chrome."""
    cleaned = STRIP_NONCONTENT_RE.sub("\n", html_text)
    primary = _extract_primary_container(cleaned, "article") or _extract_primary_container(cleaned, "main")
    if primary:
        cleaned = primary
    # Strip semantic chrome containers (balanced to handle nested elements cleanly)
    for tag in ("nav", "header", "footer", "aside", "form"):
        cleaned = _strip_balanced_tag(cleaned, tag)
    # Strip div/section/ul containers marked as sidebars, navbars, TOC, breadcrumbs, or cookie widgets
    for tag in ("div", "section", "ul"):
        cleaned = _strip_balanced_tag(cleaned, tag, attr_filter=CHROME_CONTAINER_ATTR_RE)
    # Fallback pass for any residual non-content tags
    cleaned = STRIP_CHROME_RE.sub("\n", cleaned)
    return cleaned


def normalize_article_lines(html_text: str) -> List[str]:
    """Extract clean normalized content lines immune to page chrome, formatting, and timestamp jitter."""
    stripped = _extract_primary_content_html(html_text)
    blocks = BLOCK_SPLIT_RE.split(stripped)
    lines: List[str] = []
    seen_keys: Set[str] = set()
    for blk in blocks:
        txt = HTML_TAG_RE.sub(" ", blk)
        txt = html.unescape(txt)
        txt = TIMESTAMP_BOILERPLATE_RE.sub(" ", txt)
        txt = re.sub(r"\s+", " ", txt).strip(" \t\r\n-|•·")
        if len(txt) < 12:
            continue
        ck = _canonical_line_key(txt)
        if len(ck) < 10 or ck in seen_keys:
            continue
        seen_keys.add(ck)
        lines.append(txt[:400])
        if len(lines) >= MAX_SNAPSHOT_LINES:
            break
    return lines


def compute_meaningful_diff(prev_lines: Sequence[str], curr_lines: Sequence[str]) -> Dict[str, List[str]]:
    """Compute exact meaningful added/removed lines, ignoring formatting and timestamp-only changes."""
    prev_keys = [_canonical_line_key(x) for x in prev_lines]
    curr_keys = [_canonical_line_key(x) for x in curr_lines]
    if prev_keys == curr_keys:
        return {"added": [], "removed": []}

    prev_map = {k: v for k, v in zip(prev_keys, prev_lines) if k}
    curr_map = {k: v for k, v in zip(curr_keys, curr_lines) if k}
    sm = difflib.SequenceMatcher(a=prev_keys, b=curr_keys)
    added: List[str] = []
    removed: List[str] = []
    seen_add: Set[str] = set()
    seen_rem: Set[str] = set()

    for tag, i1, i2, j1, j2 in sm.get_opcodes():
        if tag in ("insert", "replace"):
            for k in curr_keys[j1:j2]:
                if k and k not in prev_map and k not in seen_add:
                    seen_add.add(k)
                    added.append(curr_map[k])
        if tag in ("delete", "replace"):
            for k in prev_keys[i1:i2]:
                if k and k not in curr_map and k not in seen_rem:
                    seen_rem.add(k)
                    removed.append(prev_map[k])

    return {"added": added[:20], "removed": removed[:20]}


def _default_http_get(url: str, timeout: float = 18.0, max_bytes: int = MAX_INDEX_BYTES) -> Tuple[int, str, str]:
    """Authorized read-only HTTP GET returning (status, final_url, decoded_text)."""
    req = urllib.request.Request(
        url,
        headers={
            "User-Agent": DEFAULT_UA,
            "Accept": "text/xml,application/xml,text/html,application/xhtml+xml,*/*;q=0.8",
            "Accept-Encoding": "gzip, identity",
        },
    )
    ctx = ssl.create_default_context()
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        raw = resp.read(max_bytes)
        if (resp.headers.get("Content-Encoding") or "").lower() == "gzip":
            try:
                raw = gzip.decompress(raw)
            except Exception:
                pass
        return int(resp.status), str(resp.geturl()), raw.decode("utf-8", "replace")


def parse_intercom_sitemap(xml_text: str, base_url: str) -> List[Dict[str, str]]:
    """Parse Intercom Help Center sitemap.xml for English `/en/articles/*` entries."""
    out: List[Dict[str, str]] = []
    seen: Set[str] = set()
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        for block in re.findall(r"<url>(.*?)</url>", xml_text, re.DOTALL):
            loc_m = re.search(r"<loc>(.*?)</loc>", block)
            if not loc_m:
                continue
            loc = html.unescape(loc_m.group(1).strip())
            if "/en/articles/" not in loc:
                continue
            canon = canonicalize_help_url(loc)
            if canon in seen:
                continue
            seen.add(canon)
            lm_m = re.search(r"<lastmod>(.*?)</lastmod>", block)
            out.append({
                "url": canon,
                "title": extract_slug_title(canon),
                "lastmod": lm_m.group(1).strip() if lm_m else "",
            })
        return out

    for elem in root.iter():
        if not elem.tag.endswith("url"):
            continue
        loc = ""
        lastmod = ""
        for child in elem:
            if child.tag.endswith("loc") and child.text:
                loc = child.text.strip()
            elif child.tag.endswith("lastmod") and child.text:
                lastmod = child.text.strip()
        if not loc or "/en/articles/" not in loc:
            continue
        canon = canonicalize_help_url(loc)
        if canon in seen:
            continue
        seen.add(canon)
        out.append({
            "url": canon,
            "title": extract_slug_title(canon),
            "lastmod": lastmod,
        })
    return out


def parse_intercom_collection(html_text: str, base_url: str) -> List[Dict[str, str]]:
    """Parse an Intercom Help Center collection HTML page for `/en/articles/*` links."""
    out: List[Dict[str, str]] = []
    seen: Set[str] = set()
    anchor_re = re.compile(
        r'<a[^>]+href=["\']((?:https?://[^"\']+)?/en/articles/[0-9a-zA-Z_-]+)["\'][^>]*>(.*?)</a>',
        re.IGNORECASE | re.DOTALL,
    )
    for m in anchor_re.finditer(html_text):
        raw_href = html.unescape(m.group(1).strip())
        full_url = urllib.parse.urljoin(base_url, raw_href)
        canon = canonicalize_help_url(full_url)
        if canon in seen:
            continue
        seen.add(canon)
        inner = HTML_TAG_RE.sub(" ", m.group(2))
        inner = re.sub(r"\s+", " ", html.unescape(inner)).strip()
        title = inner[:180] if len(inner) >= 4 else extract_slug_title(canon)
        out.append({"url": canon, "title": title, "lastmod": ""})

    for path in re.findall(r"/en/articles/\d+-[0-9a-zA-Z_-]+", html_text):
        canon = canonicalize_help_url(urllib.parse.urljoin(base_url, path))
        if canon in seen:
            continue
        seen.add(canon)
        out.append({"url": canon, "title": extract_slug_title(canon), "lastmod": ""})
    return out


def parse_google_support_index(html_text: str, base_url: str) -> List[Dict[str, str]]:
    """Parse Google Gemini Help Center HTML index for `/gemini/answer/<id>` articles."""
    out: List[Dict[str, str]] = []
    seen: Set[str] = set()
    anchor_re = re.compile(
        r'<a[^>]+href=["\']((?:https?://support\.google\.com)?/gemini/answer/\d+[^"\']*)["\'][^>]*>(.*?)</a>',
        re.IGNORECASE | re.DOTALL,
    )
    for m in anchor_re.finditer(html_text):
        raw_href = html.unescape(m.group(1).strip())
        full_url = urllib.parse.urljoin(base_url, raw_href)
        canon = canonicalize_help_url(full_url)
        if canon in seen:
            continue
        seen.add(canon)
        inner = HTML_TAG_RE.sub(" ", m.group(2))
        inner = re.sub(r"\s+", " ", html.unescape(inner)).strip()
        title = inner[:180] if len(inner) >= 4 else f"Gemini Help Answer {canon.rsplit('/', 1)[-1]}"
        out.append({"url": canon, "title": title, "lastmod": ""})
    return out


def parse_generic_sitemap(xml_text: str, base_url: str) -> List[Dict[str, str]]:
    """Parse a generic XML sitemap (e.g., docs.grok.com/sitemap.xml)."""
    out: List[Dict[str, str]] = []
    seen: Set[str] = set()
    for block in re.findall(r"<url>(.*?)</url>", xml_text, re.DOTALL):
        loc_m = re.search(r"<loc>(.*?)</loc>", block)
        if not loc_m:
            continue
        loc = html.unescape(loc_m.group(1).strip())
        canon = canonicalize_help_url(loc)
        if canon in seen:
            continue
        seen.add(canon)
        lm_m = re.search(r"<lastmod>(.*?)</lastmod>", block)
        out.append({
            "url": canon,
            "title": extract_slug_title(canon),
            "lastmod": lm_m.group(1).strip() if lm_m else "",
        })
    return out


def extract_article_metadata(html_text: str, url: str) -> Dict[str, Any]:
    """Extract clean title, description, normalized lines, and noise-immune content digest."""
    primary_html = _extract_primary_content_html(html_text)
    h1_m = H1_TAG_RE.search(primary_html) or H1_TAG_RE.search(html_text)
    title_m = TITLE_TAG_RE.search(html_text)
    raw_title = ""
    if h1_m:
        raw_title = re.sub(r"\s+", " ", html.unescape(HTML_TAG_RE.sub(" ", h1_m.group(1)))).strip()
    if not raw_title and title_m:
        raw_title = re.sub(r"\s+", " ", html.unescape(HTML_TAG_RE.sub(" ", title_m.group(1)))).strip()
        raw_title = re.sub(
            r"\s*\|\s*(?:OpenAI Help Center|Claude Help Center|Anthropic|Gemini Help|xAI Docs|Grok Docs).*$",
            "",
            raw_title,
            flags=re.IGNORECASE,
        ).strip()
    if not raw_title:
        raw_title = extract_slug_title(url)

    desc_m = META_DESC_RE.search(html_text)
    description = html.unescape(desc_m.group(1)).strip() if desc_m else ""

    lines = normalize_article_lines(html_text)
    canonical_payload = "\n".join(_canonical_line_key(ln) for ln in lines if _canonical_line_key(ln))
    digest = hashlib.sha256(canonical_payload.encode("utf-8", "ignore")).hexdigest()[:24]
    excerpt = "\n".join(lines)[:6000]

    return {
        "title": raw_title[:200],
        "description": description[:360],
        "lines": lines,
        "excerpt": excerpt,
        "content_hash": digest,
        "normalizer_version": NORMALIZER_VERSION,
    }


def _parse_source_index(spec: HelpCenterSourceSpec, text: str) -> List[Dict[str, str]]:
    if spec.source_type == "intercom_sitemap":
        return parse_intercom_sitemap(text, spec.base_url)
    if spec.source_type == "intercom_collection":
        return parse_intercom_collection(text, spec.base_url)
    if spec.source_type == "google_support_index":
        return parse_google_support_index(text, spec.base_url)
    return parse_generic_sitemap(text, spec.base_url)


def _enqueue_with_priority(
    pending_queue: List[Dict[str, Any]],
    overflow_backlog: List[Dict[str, Any]],
    item: Dict[str, Any],
    max_queue_size: int,
    max_backlog_size: int,
) -> None:
    """Insert an item into the priority queue without permanently dropping important changes."""
    canon = str(item.get("url") or "")
    prio = int(item.get("priority") or 1)

    # Upgrade priority in place if URL is already queued
    for container in (pending_queue, overflow_backlog):
        for idx, existing in enumerate(container):
            if existing.get("url") == canon:
                if prio > int(existing.get("priority") or 0):
                    container[idx] = item
                return

    if len(pending_queue) < max_queue_size:
        pending_queue.append(item)
        return

    # Queue at capacity: evict lowest-priority item if incoming has higher priority
    min_idx = min(range(len(pending_queue)), key=lambda i: (int(pending_queue[i].get("priority") or 0), str(pending_queue[i].get("queued_at") or "")))
    victim = pending_queue[min_idx]
    victim_prio = int(victim.get("priority") or 0)
    if prio > victim_prio:
        pending_queue[min_idx] = item
        if victim_prio >= 2 and len(overflow_backlog) < max_backlog_size:
            overflow_backlog.append(victim)
    elif prio >= 2:
        # Preserve important items in durable overflow backlog instead of dropping them
        if len(overflow_backlog) < max_backlog_size:
            overflow_backlog.append(item)
        else:
            b_min = min(range(len(overflow_backlog)), key=lambda i: int(overflow_backlog[i].get("priority") or 0))
            if prio > int(overflow_backlog[b_min].get("priority") or 0):
                overflow_backlog[b_min] = item


class HelpCenterMonitor:
    """Shadow-mode monitor for official AI provider help-center articles."""

    def __init__(
        self,
        state_path: Optional[Path] = None,
        mirror_path: Optional[Path] = None,
        snapshot_cache_dir: Optional[Path] = None,
        sources: Sequence[HelpCenterSourceSpec] = HELP_CENTER_SOURCES,
        http_get: Optional[Callable[[str, float, int], Tuple[int, str, str]]] = None,
        max_workers: int = 4,
        max_body_fetches: int = MAX_BODY_FETCHES_PER_RUN,
        max_body_fetches_per_host: int = MAX_BODY_FETCHES_PER_HOST_PER_RUN,
        max_pending_queue_size: int = MAX_PENDING_QUEUE_SIZE,
        content_recheck_interval_seconds: int = CONTENT_RECHECK_INTERVAL_SECONDS,
        now_fn: Optional[Callable[[], datetime]] = None,
    ) -> None:
        self.state_path = Path(state_path) if state_path else (Path(".cache") / "help_center_shadow_state.json")
        self.mirror_path = Path(mirror_path) if mirror_path else None
        self.snapshot_cache_dir = Path(snapshot_cache_dir) if snapshot_cache_dir else None
        self.sources = tuple(sources)
        self.http_get = http_get or _default_http_get
        self.max_workers = max(1, int(max_workers))
        self.max_body_fetches = max(1, int(max_body_fetches))
        self.max_body_fetches_per_host = max(1, int(max_body_fetches_per_host))
        self.max_pending_queue_size = max(1, int(max_pending_queue_size))
        self.content_recheck_interval_seconds = max(60, int(content_recheck_interval_seconds))
        self.now_fn = now_fn or (lambda: datetime.now(timezone.utc))
        self.last_source_health: Dict[str, Dict[str, Any]] = {}
        self.last_detections: List[Dict[str, Any]] = []
        self.last_queue_stats: Dict[str, int] = {}

    def _load_state(self) -> Dict[str, Any]:
        for cand in (self.state_path, self.mirror_path):
            if cand is not None and cand.is_file():
                try:
                    data = json.loads(cand.read_text(encoding="utf-8"))
                    if isinstance(data, dict):
                        return data
                except Exception:
                    continue
        return {
            "version": 2,
            "seeded_sources": {},
            "known_articles": {},
            "article_snapshots": {},
            "pending_body_queue": [],
            "overflow_backlog": [],
            "failed_body_fetches": [],
            "detections": [],
            "source_health": {},
        }

    def _compact_snapshots_for_git(self, article_snapshots: Dict[str, List[Dict[str, Any]]]) -> Dict[str, List[Dict[str, Any]]]:
        """Keep latest snapshot inline (bounded) for cache-free diffing; offload older full lines to .cache/."""
        if self.snapshot_cache_dir is None:
            return article_snapshots
        self.snapshot_cache_dir.mkdir(parents=True, exist_ok=True)
        out: Dict[str, List[Dict[str, Any]]] = {}
        for url, snaps in article_snapshots.items():
            if not isinstance(snaps, list) or not snaps:
                continue
            compact_list: List[Dict[str, Any]] = []
            last_idx = len(snaps) - 1
            for idx, snap in enumerate(snaps[-MAX_SNAPSHOTS_PER_ARTICLE:]):
                if not isinstance(snap, dict):
                    continue
                entry = dict(snap)
                lines = entry.get("lines")
                if isinstance(lines, list) and lines:
                    raw = json.dumps(lines, ensure_ascii=False).encode("utf-8")
                    sha = hashlib.sha256(raw).hexdigest()
                    gz_path = self.snapshot_cache_dir / f"{sha[:24]}.json.gz"
                    if not gz_path.is_file():
                        try:
                            gz_path.write_bytes(gzip.compress(raw, compresslevel=6))
                        except Exception:
                            pass
                    entry["lines_cache_sha256"] = sha
                    if idx == len(snaps[-MAX_SNAPSHOTS_PER_ARTICLE:]) - 1:
                        # Keep latest snapshot inline at full MAX_SNAPSHOT_LINES so diffs survive 100% cache eviction without tail truncation
                        entry["lines"] = lines[:MAX_SNAPSHOT_LINES]
                    else:
                        entry.pop("lines", None)
                compact_list.append(entry)
            if compact_list:
                out[url] = compact_list
        return out

    def _save_state(self, state: Dict[str, Any]) -> None:
        compact_state = dict(state)
        if self.snapshot_cache_dir is not None and isinstance(state.get("article_snapshots"), dict):
            compact_state["article_snapshots"] = self._compact_snapshots_for_git(state["article_snapshots"])
        payload = json.dumps(compact_state, indent=2, sort_keys=True) + "\n"
        self.state_path.parent.mkdir(parents=True, exist_ok=True)
        replace_text(self.state_path, payload)
        if self.mirror_path is not None and self.mirror_path != self.state_path:
            try:
                self.mirror_path.parent.mkdir(parents=True, exist_ok=True)
                replace_text(self.mirror_path, payload)
            except Exception:
                pass

    def _fetch_one_source(self, spec: HelpCenterSourceSpec, now_iso: str) -> Tuple[HelpCenterSourceSpec, List[Dict[str, str]], Dict[str, Any]]:
        try:
            status, final_url, body = self.http_get(spec.url, 18.0, MAX_INDEX_BYTES)
            articles = _parse_source_index(spec, body)
            health = {
                "status": "ok" if articles else "empty",
                "http_status": status,
                "url": spec.url,
                "final_url": final_url,
                "provider": spec.provider_slug,
                "article_count": len(articles),
                "checked_at": now_iso,
                "error": "",
            }
            return spec, articles, health
        except Exception as exc:
            health = {
                "status": "error",
                "http_status": 0,
                "url": spec.url,
                "final_url": spec.url,
                "provider": spec.provider_slug,
                "article_count": 0,
                "checked_at": now_iso,
                "error": f"{type(exc).__name__}: {str(exc)[:180]}",
            }
            return spec, [], health

    def scan(self, persist: bool = True) -> List[Dict[str, Any]]:
        """Run one polling cycle across official help-center sources.

        Returns `[]` in default shadow mode (`MODELPULSE_ENABLE_HELP_CENTER_ALERTS=0`),
        while persisting structured detections, historical snapshots, exact diffs,
        queue state, and per-source health.
        """
        now_dt = self.now_fn()
        now_iso = now_dt.isoformat()
        now_ts = now_dt.timestamp()
        state = self._load_state()
        seeded_sources: Dict[str, str] = dict(state.get("seeded_sources") or {})
        known_articles: Dict[str, Dict[str, Any]] = dict(state.get("known_articles") or {})
        article_snapshots: Dict[str, List[Dict[str, Any]]] = dict(state.get("article_snapshots") or {})
        pending_queue: List[Dict[str, Any]] = list(state.get("pending_body_queue") or [])
        overflow_backlog: List[Dict[str, Any]] = list(state.get("overflow_backlog") or [])
        failed_fetches: List[Dict[str, Any]] = list(state.get("failed_body_fetches") or [])
        stored_detections: List[Dict[str, Any]] = list(state.get("detections") or [])

        spec_by_key = {s.key: s for s in self.sources}
        source_health: Dict[str, Dict[str, Any]] = dict(state.get("source_health") or {})

        # 1. Fetch all help-center indexes in parallel
        fetched_results: List[Tuple[HelpCenterSourceSpec, List[Dict[str, str]], Dict[str, Any]]] = []
        with ThreadPoolExecutor(max_workers=self.max_workers) as pool:
            futs = [pool.submit(self._fetch_one_source, spec, now_iso) for spec in self.sources]
            for fut in futs:
                fetched_results.append(fut.result())

        # 2. Identify baseline seeds vs. new/updated candidate articles vs. rolling content checks
        baseline_seed_candidates: List[Dict[str, Any]] = []
        for spec, articles, health in fetched_results:
            source_health[spec.key] = health
            if health["status"] != "ok":
                continue

            is_seeded = spec.key in seeded_sources
            supports_lastmod = spec.source_type in ("intercom_sitemap", "generic_sitemap")

            for art in articles:
                canon = art["url"]
                lastmod = art.get("lastmod", "")
                title = art.get("title", "") or extract_slug_title(canon)
                dedup_key = extract_dedup_key(spec.provider_slug, canon)
                existing = known_articles.get(canon)
                pre_topics = classify_help_article(title, canon, default_topics=spec.default_topics)

                if not is_seeded:
                    if existing is None:
                        known_articles[canon] = {
                            "url": canon,
                            "title": title,
                            "provider": spec.provider_slug,
                            "source_key": spec.key,
                            "dedup_key": dedup_key,
                            "lastmod": lastmod,
                            "topics": pre_topics,
                            "content_hash": "",
                            "first_seen_at": now_iso,
                            "last_seen_at": now_iso,
                            "last_body_checked_ts": 0.0,
                        }
                    else:
                        existing["last_seen_at"] = now_iso
                        if lastmod and not existing.get("lastmod"):
                            existing["lastmod"] = lastmod
                    continue

                # Source already seeded: detect new articles, lastmod advances, or due rolling checks
                change_type = ""
                prev_lastmod = ""
                priority = 1

                if existing is None:
                    change_type = "new_article"
                    priority = 3 if (set(pre_topics) & CRITICAL_TOPICS) else 2
                elif lastmod and existing.get("lastmod") and lastmod != existing.get("lastmod"):
                    change_type = "updated_article"
                    prev_lastmod = str(existing.get("lastmod") or "")
                    priority = 3 if (set(pre_topics) & CRITICAL_TOPICS) else 2
                elif supports_lastmod and (set(pre_topics) & CRITICAL_TOPICS) and not existing.get("content_hash"):
                    # Candidate for silent spare-budget baseline seeding (never inflates pending_body_queue)
                    existing["last_seen_at"] = now_iso
                    if lastmod and not existing.get("lastmod"):
                        existing["lastmod"] = lastmod
                    baseline_seed_candidates.append({
                        "url": canon,
                        "title": title,
                        "source_key": spec.key,
                        "provider": spec.provider_slug,
                        "dedup_key": dedup_key,
                        "change_type": "baseline_seed",
                        "priority": 0,
                        "lastmod": lastmod,
                        "prev_lastmod": "",
                        "retries": 0,
                        "queued_at": now_iso,
                    })
                    continue
                elif (not supports_lastmod) and (set(pre_topics) & CRITICAL_TOPICS):
                    last_body_ts = float(existing.get("last_body_checked_ts") or 0.0)
                    if last_body_ts <= 0.0 or (now_ts - last_body_ts) >= self.content_recheck_interval_seconds:
                        change_type = "content_recheck"
                        priority = 1
                    else:
                        existing["last_seen_at"] = now_iso
                        continue
                else:
                    existing["last_seen_at"] = now_iso
                    if lastmod and not existing.get("lastmod"):
                        existing["lastmod"] = lastmod
                    continue

                # Skip obvious low-signal noise before queueing body fetches
                if not pre_topics and NOISE_PATTERNS.search(f"{title} {extract_slug_title(canon)}"):
                    known_articles[canon] = {
                        "url": canon,
                        "title": title,
                        "provider": spec.provider_slug,
                        "source_key": spec.key,
                        "dedup_key": dedup_key,
                        "lastmod": lastmod,
                        "topics": [],
                        "content_hash": existing.get("content_hash", "") if existing else "",
                        "first_seen_at": existing.get("first_seen_at", now_iso) if existing else now_iso,
                        "last_seen_at": now_iso,
                        "last_body_checked_ts": now_ts,
                    }
                    continue

                _enqueue_with_priority(
                    pending_queue,
                    overflow_backlog,
                    {
                        "url": canon,
                        "title": title,
                        "source_key": spec.key,
                        "provider": spec.provider_slug,
                        "dedup_key": dedup_key,
                        "change_type": change_type,
                        "priority": priority,
                        "lastmod": lastmod,
                        "prev_lastmod": prev_lastmod,
                        "retries": 0,
                        "queued_at": now_iso,
                    },
                    self.max_pending_queue_size,
                    MAX_OVERFLOW_BACKLOG_SIZE,
                )

            if not is_seeded:
                seeded_sources[spec.key] = now_iso

        # 3. Prioritize queue and process bounded batch with per-host rate cap
        pending_queue.sort(key=lambda x: (-int(x.get("priority") or 0), str(x.get("queued_at") or "")))
        batch: List[Dict[str, Any]] = []
        remaining_queue: List[Dict[str, Any]] = []
        host_counts: Dict[str, int] = {}
        queued_urls: Set[str] = set()
        for q_item in pending_queue:
            q_url = str(q_item.get("url") or "")
            if q_url:
                queued_urls.add(q_url)
            if len(batch) >= self.max_body_fetches:
                remaining_queue.append(q_item)
                continue
            host = urllib.parse.urlsplit(q_url).netloc.lower()
            if host and host_counts.get(host, 0) >= self.max_body_fetches_per_host:
                remaining_queue.append(q_item)
                continue
            if host:
                host_counts[host] = host_counts.get(host, 0) + 1
            batch.append(q_item)

        # Fill any spare per-cycle budget with silent initial baseline seeds for unsnapped critical sitemap articles
        if len(batch) < self.max_body_fetches and baseline_seed_candidates:
            baseline_seed_candidates.sort(key=lambda x: str(x.get("url") or ""))
            for cand in baseline_seed_candidates:
                if len(batch) >= self.max_body_fetches:
                    break
                c_url = str(cand.get("url") or "")
                if not c_url or c_url in queued_urls:
                    continue
                host = urllib.parse.urlsplit(c_url).netloc.lower()
                if host and host_counts.get(host, 0) >= self.max_body_fetches_per_host:
                    continue
                if host:
                    host_counts[host] = host_counts.get(host, 0) + 1
                queued_urls.add(c_url)
                batch.append(cand)

        raw_detections: List[Dict[str, Any]] = []
        processed_ok = 0
        retried_count = 0
        failed_count = 0

        for item in batch:
            canon = item["url"]
            spec = spec_by_key.get(item["source_key"])
            if spec is None:
                continue
            try:
                _st, _fin, html_body = self.http_get(canon, 18.0, MAX_ARTICLE_BYTES)
                meta = extract_article_metadata(html_body, canon)
            except Exception as exc:
                retries = int(item.get("retries", 0)) + 1
                if retries < MAX_BODY_FETCH_RETRIES:
                    item_copy = dict(item)
                    item_copy["retries"] = retries
                    item_copy["last_error"] = f"{type(exc).__name__}: {str(exc)[:120]}"
                    _enqueue_with_priority(
                        remaining_queue,
                        overflow_backlog,
                        item_copy,
                        self.max_pending_queue_size,
                        MAX_OVERFLOW_BACKLOG_SIZE,
                    )
                    retried_count += 1
                else:
                    failed_fetches.append({
                        "url": canon,
                        "source_key": spec.key,
                        "error": f"{type(exc).__name__}: {str(exc)[:120]}",
                        "failed_at": now_iso,
                    })
                    failed_count += 1
                continue

            processed_ok += 1
            topics = classify_help_article(
                meta["title"],
                canon,
                body_text=meta["excerpt"],
                default_topics=spec.default_topics,
            )
            existing = known_articles.get(canon)
            prev_hash = str(existing.get("content_hash") or "") if existing else ""
            prev_snaps = list(article_snapshots.get(canon) or [])
            prev_snap = prev_snaps[-1] if (prev_snaps and isinstance(prev_snaps[-1], dict)) else None
            prev_lines = list(prev_snap.get("lines") or []) if prev_snap else []
            prev_norm_ver = int(prev_snap.get("normalizer_version") or 1) if prev_snap else 0
            has_valid_prev_snapshot = bool(prev_hash and prev_lines)
            is_normalizer_migration = has_valid_prev_snapshot and (prev_norm_ver < NORMALIZER_VERSION)

            diff = (
                compute_meaningful_diff(prev_lines, meta["lines"])
                if (has_valid_prev_snapshot and not is_normalizer_migration)
                else {"added": [], "removed": []}
            )
            has_meaningful_diff = bool(diff["added"] or diff["removed"])

            # Persist historical content snapshot whenever content is first captured, migrated, or changed
            if (not prev_snaps) or is_normalizer_migration or (meta["content_hash"] != prev_hash):
                prev_snaps.append({
                    "captured_at": now_iso,
                    "content_hash": meta["content_hash"],
                    "lastmod": item.get("lastmod", ""),
                    "normalizer_version": NORMALIZER_VERSION,
                    "lines": meta["lines"],
                })
                article_snapshots[canon] = prev_snaps[-MAX_SNAPSHOTS_PER_ARTICLE:]

            known_articles[canon] = {
                "url": canon,
                "title": meta["title"],
                "provider": spec.provider_slug,
                "source_key": spec.key,
                "dedup_key": item["dedup_key"],
                "lastmod": item.get("lastmod", "") or (existing.get("lastmod", "") if existing else ""),
                "topics": topics,
                "content_hash": meta["content_hash"],
                "first_seen_at": existing.get("first_seen_at", now_iso) if existing else now_iso,
                "last_seen_at": now_iso,
                "last_body_checked_ts": now_ts,
            }

            if not topics:
                continue

            change_type = item["change_type"]
            if change_type == "baseline_seed":
                # Initial silent baseline seeding never emits alerts
                continue
            if is_normalizer_migration:
                # Re-baselining a pre-v2 snapshot under the upgraded chrome/timestamp normalizer is strictly silent
                continue
            if change_type in ("content_recheck", "updated_article"):
                # Never emit an updated_article alert without a valid previous content snapshot
                # AND a genuine meaningful normalized body-content difference.
                if not has_valid_prev_snapshot:
                    continue
                if prev_hash == meta["content_hash"] or not has_meaningful_diff:
                    continue
                change_type = "updated_article"

            raw_detections.append({
                "dedup_key": item["dedup_key"],
                "provider": spec.provider_slug,
                "provider_upper": spec.provider_upper,
                "accent_color": spec.accent_color,
                "source_key": spec.key,
                "source_label": spec.label,
                "change_type": change_type,
                "title": meta["title"],
                "description": meta["description"],
                "url": canon,
                "urls": [canon],
                "topics": topics,
                "lastmod": item.get("lastmod", ""),
                "prev_lastmod": item.get("prev_lastmod", ""),
                "content_hash": meta["content_hash"],
                "diff_added": diff["added"][:8],
                "diff_removed": diff["removed"][:8],
                "detected_at": now_iso,
            })

        # 4. Promote overflow backlog items back into pending_queue as capacity frees up
        promoted_count = 0
        if overflow_backlog and len(remaining_queue) < self.max_pending_queue_size:
            overflow_backlog.sort(key=lambda x: (-int(x.get("priority") or 1), str(x.get("queued_at") or "")))
            space = self.max_pending_queue_size - len(remaining_queue)
            promote = overflow_backlog[:space]
            overflow_backlog = overflow_backlog[space:]
            remaining_queue.extend(promote)
            promoted_count = len(promote)

        # 5. Cross-domain deduplication (e.g., Anthropic support.claude.com + privacy.claude.com same article ID)
        merged_by_key: Dict[str, Dict[str, Any]] = {}
        for det in raw_detections:
            dk = det["dedup_key"]
            if dk not in merged_by_key:
                merged_by_key[dk] = dict(det)
            else:
                cur = merged_by_key[dk]
                if det["url"] not in cur["urls"]:
                    cur["urls"].append(det["url"])
                cur["topics"] = sorted(set(cur["topics"]) | set(det["topics"]))
                if not cur["description"] and det["description"]:
                    cur["description"] = det["description"]
                if not cur["diff_added"] and det["diff_added"]:
                    cur["diff_added"] = det["diff_added"]
                if not cur["diff_removed"] and det["diff_removed"]:
                    cur["diff_removed"] = det["diff_removed"]

        cycle_detections = list(merged_by_key.values())
        stored_detections.extend(cycle_detections)
        stored_detections = stored_detections[-250:]
        failed_fetches = failed_fetches[-100:]

        queue_stats = {
            "processed": processed_ok,
            "retried": retried_count,
            "failed": failed_count,
            "pending": len(remaining_queue),
            "overflow_backlog": len(overflow_backlog),
            "promoted_from_backlog": promoted_count,
            "detections": len(cycle_detections),
        }

        state["version"] = 2
        state["seeded_sources"] = seeded_sources
        state["known_articles"] = known_articles
        state["article_snapshots"] = article_snapshots
        state["pending_body_queue"] = remaining_queue[: self.max_pending_queue_size]
        state["overflow_backlog"] = overflow_backlog[:MAX_OVERFLOW_BACKLOG_SIZE]
        state["failed_body_fetches"] = failed_fetches
        state["detections"] = stored_detections
        state["source_health"] = source_health
        state["queue_stats"] = queue_stats
        state["last_run_at"] = now_iso

        if persist:
            self._save_state(state)

        self.last_source_health = source_health
        self.last_detections = cycle_detections
        self.last_queue_stats = queue_stats

        if not help_center_alerts_enabled():
            return []

        return [self._to_card(det) for det in cycle_detections]

    @staticmethod
    def _to_card(det: Dict[str, Any]) -> Dict[str, Any]:
        topic_str = ", ".join(t.replace("_", " ").title() for t in det["topics"])
        verb = "New" if det["change_type"] == "new_article" else "Updated"
        card_id = f"help-center-{hashlib.sha256((det['dedup_key'] + ':' + det['content_hash']).encode('utf-8')).hexdigest()[:16]}"
        return {
            "id": card_id,
            "type": "help-center-update",
            "category": "help-center-update",
            "scanner": "official-help-centers",
            "subject_type": "help_center_update",
            "classification": "HELP CENTER",
            "subject": det["title"],
            "lab": det["provider"],
            "provider": det["provider_upper"],
            "provider_slug": det["provider"],
            "provider_name": det["provider_upper"],
            "accent": det["accent_color"],
            "accent_color": det["accent_color"],
            "title": f"{det['provider_upper']} Help Center — {verb} {topic_str} Article",
            "card_headline": f"{det['provider_upper']} Help Center — {verb} {topic_str} Article",
            "summary": det["title"],
            "description": det["description"] or f"{verb} official support article covering {topic_str.lower()}.",
            "models": [],
            "url": det["url"],
            "links": [{"label": det["source_label"], "url": det["url"]}],
            "corroborating_urls": det["urls"],
            "topics": det["topics"],
            "change_type": det["change_type"],
            "diff_added": det.get("diff_added") or [],
            "diff_removed": det.get("diff_removed") or [],
            "discovered_at": det["detected_at"],
            "detected_at": det["detected_at"],
            "source": det["source_label"],
            "shadow_only": False,
        }


def scan_official_help_centers(
    baselines: Dict[str, Any],
    *,
    state_path: Optional[Path] = None,
    shadow_log_path: Optional[Path] = None,
    snapshot_cache_dir: Optional[Path] = None,
    sources: Sequence[HelpCenterSourceSpec] = HELP_CENTER_SOURCES,
    http_get: Optional[Callable[[str, float, int], Tuple[int, str, str]]] = None,
    poll_interval_seconds: int = POLL_INTERVAL_SECONDS,
    now_fn: Optional[Callable[[], datetime]] = None,
    force: bool = False,
) -> Dict[str, Any]:
    """HighAlphaScanner adapter with poll-interval throttling and durable state persistence."""
    now_dt = (now_fn or (lambda: datetime.now(timezone.utc)))()
    now_ts = now_dt.timestamp()
    state_entry = baselines.setdefault("official_help_centers", {})
    last_ts = float(state_entry.get("last_poll_ts") or 0.0)
    if not force and last_ts > 0 and (now_ts - last_ts) < poll_interval_seconds:
        return {
            "cards": [],
            "changed": False,
            "aggregate_health": ("skipped", f"throttled ({int(now_ts - last_ts)}s < {poll_interval_seconds}s)"),
            "source_health": state_entry.get("source_health") or {},
            "detections": [],
            "queue_stats": state_entry.get("queue_stats") or {},
        }

    primary_state = state_path or shadow_log_path or (Path(".cache") / "help_center_shadow_state.json")
    mirror = shadow_log_path if (state_path is not None and shadow_log_path is not None and state_path != shadow_log_path) else None
    mon = HelpCenterMonitor(
        state_path=primary_state,
        mirror_path=mirror,
        snapshot_cache_dir=snapshot_cache_dir,
        sources=sources,
        http_get=http_get,
        now_fn=lambda: now_dt,
    )
    cards = mon.scan(persist=True)
    ok_count = sum(1 for v in mon.last_source_health.values() if v.get("status") == "ok")
    total_count = len(mon.last_source_health)
    agg_status = "ok" if ok_count == total_count and total_count > 0 else ("degraded" if ok_count > 0 else "failed")
    agg_detail = (
        f"shadow: {ok_count}/{total_count} help centers ok; "
        f"detections={len(mon.last_detections)}; pending={mon.last_queue_stats.get('pending', 0)}"
    )

    state_entry["last_poll_ts"] = now_ts
    state_entry["last_poll_at"] = now_dt.isoformat()
    state_entry["source_health"] = {k: v.get("status", "unknown") for k, v in mon.last_source_health.items()}
    state_entry["queue_stats"] = dict(mon.last_queue_stats)

    return {
        "cards": cards,
        "changed": True,
        "aggregate_health": (agg_status, agg_detail),
        "source_health": mon.last_source_health,
        "detections": mon.last_detections,
        "queue_stats": mon.last_queue_stats,
    }
