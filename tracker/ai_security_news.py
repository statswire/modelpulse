"""
Shadow-mode AI Security & Corporate News monitoring scanner for ModelPulse.

Covers official RSS/Atom feeds, Cloud Security Bulletins, official lab status
incident feeds, official HTML newsrooms (Anthropic, xAI), and SEC EDGAR
Form 8-K filings (especially Item 1.05 Material Cybersecurity Incidents)
across Google/Alphabet, OpenAI, Anthropic, Microsoft, Meta, xAI, AWS, and NVIDIA.

Key guarantees:
- Strict SHADOW MODE by default (`MODELPULSE_ENABLE_AI_SECURITY_NEWS_ALERTS=0`):
  returns `[]` live cards, preserves existing production alerts and dashboard UI,
  and persists structured detections + per-source health to shadow audit state.
- Persistent pending body-fetch queue (`pending_body_queue` + `queue_stats`):
  when >`max_body_fetches` (6) candidate articles require full-body inspection
  in one cycle, overflow items and transient fetch failures (up to 3 retries)
  remain queued and are processed on subsequent polling cycles so no relevant
  article is permanently dropped.
- Surgical cross-source deduplication: collapses duplicate RSS items and
  blog + SEC Form 8-K Item 1.05 filings covering the same incident while
  keeping unrelated security incidents at the same company within 72h strictly
  separate.
"""

from __future__ import annotations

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
from datetime import datetime, timedelta, timezone
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, MutableMapping, Optional, Sequence, Set, Tuple

from tracker.state import replace_text

POLL_INTERVAL_SECONDS = 900
MAX_BODY_FETCHES_PER_RUN = 6
MAX_BODY_FETCH_RETRIES = 3
MAX_PENDING_QUEUE_SIZE = 100
MAX_BODY_BYTES = 260_000
MAX_FEED_BYTES = 2_000_000
INCIDENT_MERGE_WINDOW_HOURS = 72
DEFAULT_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/134.0.0.0 Safari/537.36"
)
SEC_EDGAR_UA = "StatsWireModelPulse research@statswire.org"

SHADOW_ALERT_ENV_VAR = "MODELPULSE_ENABLE_AI_SECURITY_NEWS_ALERTS"


@dataclass(frozen=True)
class NewsSourceSpec:
    key: str
    provider_upper: str
    provider_slug: str
    accent_color: str
    source_type: str  # "rss" | "sec_edgar" | "status_json" | "html_news"
    url: str
    label: str
    pure_ai_lab: bool = False
    cik: str = ""
    base_url: str = ""


# Live-verified official public sources across Google/Alphabet, OpenAI, Anthropic,
# Microsoft, Meta, xAI, AWS, and NVIDIA.
AI_SECURITY_NEWS_SOURCES: Tuple[NewsSourceSpec, ...] = (
    # --- Google / Alphabet ---
    NewsSourceSpec(
        key="google-main-rss",
        provider_upper="GOOGLE",
        provider_slug="google",
        accent_color="#eab308",
        source_type="rss",
        url="https://blog.google/rss/",
        label="Google Official Blog (The Keyword)",
        pure_ai_lab=False,
    ),
    NewsSourceSpec(
        key="google-safety-security-rss",
        provider_upper="GOOGLE",
        provider_slug="google",
        accent_color="#eab308",
        source_type="rss",
        url="https://blog.google/technology/safety-security/rss/",
        label="Google Safety & Security Blog",
        pure_ai_lab=False,
    ),
    NewsSourceSpec(
        key="google-company-news-rss",
        provider_upper="GOOGLE",
        provider_slug="google",
        accent_color="#eab308",
        source_type="rss",
        url="https://blog.google/company-news/rss/",
        label="Google Company News",
        pure_ai_lab=False,
    ),
    NewsSourceSpec(
        key="google-cloud-blog-rss",
        provider_upper="GOOGLE",
        provider_slug="google",
        accent_color="#eab308",
        source_type="rss",
        url="https://cloudblog.withgoogle.com/rss/",
        label="Google Cloud Blog",
        pure_ai_lab=False,
    ),
    NewsSourceSpec(
        key="google-cloud-security-bulletins",
        provider_upper="GOOGLE",
        provider_slug="google",
        accent_color="#eab308",
        source_type="rss",
        url="https://cloud.google.com/feeds/google-cloud-security-bulletins.xml",
        label="Google Cloud Security Bulletins",
        pure_ai_lab=False,
    ),
    NewsSourceSpec(
        key="deepmind-blog-rss",
        provider_upper="GOOGLE",
        provider_slug="google",
        accent_color="#eab308",
        source_type="rss",
        url="https://deepmind.google/blog/rss.xml",
        label="Google DeepMind Blog",
        pure_ai_lab=True,
    ),
    NewsSourceSpec(
        key="sec-alphabet",
        provider_upper="GOOGLE",
        provider_slug="google",
        accent_color="#eab308",
        source_type="sec_edgar",
        url="https://data.sec.gov/submissions/CIK0001652044.json",
        label="Alphabet SEC EDGAR (Form 8-K)",
        pure_ai_lab=False,
        cik="0001652044",
    ),
    # --- OpenAI ---
    NewsSourceSpec(
        key="openai-news-rss",
        provider_upper="OPENAI",
        provider_slug="openai",
        accent_color="#10b981",
        source_type="rss",
        url="https://openai.com/news/rss.xml",
        label="OpenAI Newsroom",
        pure_ai_lab=True,
    ),
    NewsSourceSpec(
        key="openai-status-json",
        provider_upper="OPENAI",
        provider_slug="openai",
        accent_color="#10b981",
        source_type="status_json",
        url="https://status.openai.com/api/v2/incidents.json",
        label="OpenAI Service Status",
        pure_ai_lab=True,
    ),
    # --- Anthropic ---
    NewsSourceSpec(
        key="anthropic-news-html",
        provider_upper="ANTHROPIC",
        provider_slug="anthropic",
        accent_color="#f97316",
        source_type="html_news",
        url="https://www.anthropic.com/news",
        label="Anthropic Newsroom",
        pure_ai_lab=True,
        base_url="https://www.anthropic.com",
    ),
    NewsSourceSpec(
        key="claude-status-json",
        provider_upper="ANTHROPIC",
        provider_slug="anthropic",
        accent_color="#f97316",
        source_type="status_json",
        url="https://status.claude.com/api/v2/incidents.json",
        label="Anthropic / Claude Service Status",
        pure_ai_lab=True,
    ),
    # --- Microsoft ---
    NewsSourceSpec(
        key="msft-official-blog-rss",
        provider_upper="MICROSOFT",
        provider_slug="microsoft",
        accent_color="#38bdf8",
        source_type="rss",
        url="https://blogs.microsoft.com/feed/",
        label="Official Microsoft Blog",
        pure_ai_lab=False,
    ),
    NewsSourceSpec(
        key="msft-security-blog-rss",
        provider_upper="MICROSOFT",
        provider_slug="microsoft",
        accent_color="#38bdf8",
        source_type="rss",
        url="https://www.microsoft.com/en-us/security/blog/feed/",
        label="Microsoft Security Blog",
        pure_ai_lab=False,
    ),
    NewsSourceSpec(
        key="sec-microsoft",
        provider_upper="MICROSOFT",
        provider_slug="microsoft",
        accent_color="#38bdf8",
        source_type="sec_edgar",
        url="https://data.sec.gov/submissions/CIK0000789019.json",
        label="Microsoft SEC EDGAR (Form 8-K)",
        pure_ai_lab=False,
        cik="0000789019",
    ),
    # --- Meta ---
    NewsSourceSpec(
        key="meta-newsroom-rss",
        provider_upper="META",
        provider_slug="meta",
        accent_color="#60a5fa",
        source_type="rss",
        url="https://about.fb.com/news/feed/",
        label="Meta Newsroom",
        pure_ai_lab=False,
    ),
    NewsSourceSpec(
        key="meta-engineering-rss",
        provider_upper="META",
        provider_slug="meta",
        accent_color="#60a5fa",
        source_type="rss",
        url="https://engineering.fb.com/feed/",
        label="Meta Engineering Blog",
        pure_ai_lab=False,
    ),
    NewsSourceSpec(
        key="sec-meta",
        provider_upper="META",
        provider_slug="meta",
        accent_color="#60a5fa",
        source_type="sec_edgar",
        url="https://data.sec.gov/submissions/CIK0001326801.json",
        label="Meta SEC EDGAR (Form 8-K)",
        pure_ai_lab=False,
        cik="0001326801",
    ),
    # --- xAI ---
    NewsSourceSpec(
        key="xai-news-html",
        provider_upper="XAI",
        provider_slug="xai",
        accent_color="#e2e8f0",
        source_type="html_news",
        url="https://x.ai/news",
        label="xAI Newsroom",
        pure_ai_lab=True,
        base_url="https://x.ai",
    ),
    NewsSourceSpec(
        key="xai-status-rss",
        provider_upper="XAI",
        provider_slug="xai",
        accent_color="#e2e8f0",
        source_type="rss",
        url="https://status.x.ai/feed.xml",
        label="xAI Service Status",
        pure_ai_lab=True,
    ),
    # --- Amazon / AWS & NVIDIA ---
    NewsSourceSpec(
        key="aws-security-bulletins-rss",
        provider_upper="AMAZON",
        provider_slug="amazon",
        accent_color="#f59e0b",
        source_type="rss",
        url="https://aws.amazon.com/security/security-bulletins/rss/feed/",
        label="AWS Security Bulletins",
        pure_ai_lab=False,
    ),
    NewsSourceSpec(
        key="sec-amazon",
        provider_upper="AMAZON",
        provider_slug="amazon",
        accent_color="#f59e0b",
        source_type="sec_edgar",
        url="https://data.sec.gov/submissions/CIK0001018724.json",
        label="Amazon SEC EDGAR (Form 8-K)",
        pure_ai_lab=False,
        cik="0001018724",
    ),
    NewsSourceSpec(
        key="nvidia-blog-rss",
        provider_upper="NVIDIA",
        provider_slug="nvidia",
        accent_color="#22c55e",
        source_type="rss",
        url="https://blogs.nvidia.com/feed/",
        label="NVIDIA Official Blog",
        pure_ai_lab=False,
    ),
    NewsSourceSpec(
        key="sec-nvidia",
        provider_upper="NVIDIA",
        provider_slug="nvidia",
        accent_color="#22c55e",
        source_type="sec_edgar",
        url="https://data.sec.gov/submissions/CIK0001045810.json",
        label="NVIDIA SEC EDGAR (Form 8-K)",
        pure_ai_lab=False,
        cik="0001045810",
    ),
)

SOURCES_BY_KEY: Dict[str, NewsSourceSpec] = {s.key: s for s in AI_SECURITY_NEWS_SOURCES}


# --- Relevance & Noise-Suppression Patterns ---

AI_ANCHOR_RE = re.compile(
    r"\b(?:"
    r"gemini(?:\s+\d+(?:\.\d+)?(?:\s+[a-z0-9.\-]+)?)?|"
    r"gemma(?:\s+\d+(?:\.\d+)?)?|deepmind|vertex\s+ai|ai\s+studio|notebooklm|antigravity|"
    r"veo\s*\d|imagen\s*\d|lyria\s*\d|genie\s*\d|"
    r"openai|chatgpt|gpt-[4567](?:\.\d+)?|codex|sora|"
    r"anthropic|claude(?:\s+(?:opus|sonnet|haiku|fable|mythos|code|desktop))?|"
    r"xai|grok(?:\s*[345](?:\.\d+)?)?|"
    r"llama\s*[345]|meta\s+ai|copilot(?:\s+studio)?|azure\s+openai|azure\s+ai|"
    r"amazon\s+bedrock|aws\s+bedrock|sagemaker|amazon\s+nova|"
    r"nvidia\s+(?:nim|nemo|blackwell|rubin|inference)|"
    r"ai\s+models?|frontier\s+models?|foundation\s+models?|language\s+models?|large\s+language\s+models?|"
    r"generative\s+ai|artificial\s+intelligence|llm\b|model\s+weights?|training\s+data|"
    r"ai\s+agents?|coding\s+agents?|anti-distillation|model\s+distillation|prompt\s+injection"
    r")\b",
    re.IGNORECASE,
)

MODEL_ENTITY_RE = re.compile(
    r"\b("
    r"gemini[\s-]+\d+(?:\.\d+)?(?:[\s-]+(?:hydrogen|carbon|neon|argon|helium|titanium|silicon|krypton|cobalt|flash|pro|ultra|live)(?:[\s-]+\d+)?)*|"
    r"gemma[\s-]+\d+(?:\.\d+)?|"
    r"claude[\s-]+(?:opus|sonnet|haiku|fable|mythos)[\s-]+\d+(?:\.\d+)?|"
    r"gpt[\s-]+\d+(?:\.\d+)?(?:[\s-]+(?:astra|sol|luna|mini|nano|pro|codex|cyber))?|"
    r"grok[\s-]+\d+(?:\.\d+)?|"
    r"llama[\s-]+\d+(?:\.\d+)?|"
    r"deepseek[\s-]+[vr]\d+(?:\.\d+)?"
    r")\b",
    re.IGNORECASE,
)

CVE_ID_RE = re.compile(r"\bCVE-20\d{2}-\d{4,7}\b", re.IGNORECASE)

CATEGORY_PATTERNS: Dict[str, re.Pattern[str]] = {
    "model_theft": re.compile(
        r"\b(?:"
        r"unauthorized\s+exfiltration|exfiltrat(?:ed|ion|ing)|"
        r"copies\s+of\s+code\s+from\s+versions\s+of\s+[\w\s\-]{0,40}models?|"
        r"model\s+(?:theft|exfiltration|extraction|stealing|leak(?:ed)?)|"
        r"stolen\s+(?:model|weights?|checkpoints?|code)|"
        r"unauthorized\s+access\s+to\s+[\w\s\-]{0,40}(?:model|weights?|checkpoint|testing\s+environment)|"
        r"illicit\s+distillation|model\s+distillation\s+(?:attack|campaign|abuse)|"
        r"intellectual\s+property\s+theft\s+[\w\s\-]{0,30}model"
        r")\b",
        re.IGNORECASE,
    ),
    "security_incident": re.compile(
        r"\b(?:"
        r"cyber\s*intrusion|security\s+incident|material\s+cybersecurity\s+incident|"
        r"unauthorized\s+(?:access|exfiltration|disclosure)|data\s+breach|security\s+breach|"
        r"compromised\s+(?:credential|account|environment|endpoint|api\s+key)|"
        r"employee\s+credential|testing\s+environment\s+hosting|"
        r"zero-day|critical\s+vulnerability|remote\s+code\s+execution|rce\b|cve-20\d{2}-\d{4,7}|"
        r"prompt\s+injection\s+vulnerability|sandbox\s+escape|model\s+tampering|cryptanalysis\s+safeguards"
        r")\b",
        re.IGNORECASE,
    ),
    "privacy_controversy": re.compile(
        r"\b(?:"
        r"privacy\s+(?:incident|breach|violation|controversy|investigation|fine|settlement|lawsuit|backlash)|"
        r"unauthorized\s+(?:collection|use|scraping|training\s+on)\s+(?:of\s+)?(?:user|customer|personal)\s+data|"
        r"leaked\s+(?:chat\s+history|conversations?|prompts?|user\s+data)|"
        r"gdpr\s+(?:fine|investigation|complaint|order)|data\s+protection\s+(?:authority|order|fine)|"
        r"(?:device|system)\s+fingerprint(?:ing|s)?|"
        r"removing\s+a\s+fraud[\-\s]+prevention\s+test|"
        r"fraud[\-\s]+prevention\s+test\s+[\w\s\-]{0,40}(?:telemetry|fingerprint|collect|remove|disable)|"
        r"deleting\s+(?:the\s+)?collected\s+data|"
        r"undisclosed\s+(?:data\s+collection|telemetry|tracking|fingerprinting)|"
        r"umber\s+finch"
        r")\b",
        re.IGNORECASE,
    ),
    "service_disruption": re.compile(
        r"\b(?:"
        r"major\s+outage|critical\s+outage|widespread\s+outage|global\s+outage|"
        r"service\s+disruption|complete\s+service\s+outage|elevated\s+error\s+rates?\s+across\s+all|"
        r"api\s+outage|postmortem\s*[:\-]\s*.*outage"
        r")\b",
        re.IGNORECASE,
    ),
    "regulatory_disclosure": re.compile(
        r"\b(?:"
        r"item\s+1\.05|material\s+cybersecurity\s+incidents?|form\s+8-k|"
        r"antitrust\s+(?:lawsuit|ruling|investigation|settlement|order)|"
        r"ftc\s+(?:investigation|order|settlement|complaint)|doj\s+(?:antitrust|investigation|lawsuit)|"
        r"eu\s+ai\s+act\s+(?:enforcement|investigation|fine|compliance\s+order)|"
        r"regulatory\s+(?:filing|disclosure|investigation|enforcement|fine|order)|"
        r"consent\s+decree|export\s+control\s+(?:restriction|ban|license\s+revocation)"
        r")\b",
        re.IGNORECASE,
    ),
    "major_corporate": re.compile(
        r"\b(?:"
        r"(?:to\s+acquire|acquires|acquisition\s+of|definitive\s+agreement\s+to\s+acquire)\s+[\w\s\-]{2,40}|"
        r"multi-?billion[\s\-]dollar\s+(?:ai|compute|cloud|infrastructure)\s+(?:deal|partnership|investment|agreement)|"
        r"strategic\s+ai\s+partnership|board\s+restructuring|chief\s+ai\s+scientist|ceo\s+(?:steps\s+down|resigns|appointed)|"
        r"spin[\-\s]?off\s+[\w\s\-]{0,30}ai|ipo\s+filing|raises\s+\$[0-9]+(?:\.[0-9]+)?\s*(?:billion|b)\b"
        r")\b",
        re.IGNORECASE,
    ),
}

# Candidate pre-filter to trigger selective body fetch when the title/description
# omits AI keywords (e.g., "Unauthorized exfiltration from a testing environment",
# or "Removing a fraud prevention test from Claude").
BODY_FETCH_TRIGGER_RE = re.compile(
    r"\b(?:"
    r"exfiltrat\w*|intrusion|unauthorized\s+access|breach|cybersecurity|item\s+1\.05|"
    r"testing\s+environment|credential|vulnerability|tampering|distillation|"
    r"fraud[\-\s]+prevention\s+test|fingerprint\w*|telemetry|umber\s+finch|"
    r"antitrust|regulatory|ftc|doj|acquisition|acquires|definitive\s+agreement|"
    r"privacy\s+(?:incident|investigation|fine|settlement|update)|major\s+outage|service\s+disruption"
    r")\b",
    re.IGNORECASE,
)

ROUTINE_NOISE_RE = re.compile(
    r"\b(?:"
    r"new\s+year'?s?\s+resolutions?|ways\s+to\s+stick\s+to|helpful\s+tips\s+and\s+prompts|"
    r"champions\s+and\s+partners|partner\s+of\s+the\s+year|customer\s+spotlight|"
    r"how\s+to\s+use\s+|tips\s+for\s+|holiday\s+(?:guide|tips|gift)|"
    r"quarterly\s+dividend|cash\s+dividend|share\s+repurchase|stock\s+repurchase|"
    r"results\s+of\s+operations\s+and\s+financial\s+condition|earnings\s+release|"
    r"annual\s+meeting\s+of\s+stockholders|submission\s+of\s+matters\s+to\s+a\s+vote|"
    r"departure\s+of\s+directors\s+or\s+certain\s+officers|compensatory\s+arrangements|"
    r"apigee\s+hybrid"
    r")\b",
    re.IGNORECASE,
)

# Specific incident fingerprint stems used for surgical cross-source deduplication.
# Deliberately excludes generic legal boilerplate like "item-1.05" so two unrelated
# SEC Item 1.05 filings within 72h cannot merge on boilerplate alone.
INCIDENT_STEM_PATTERNS: Tuple[Tuple[str, re.Pattern[str]], ...] = (
    ("exfiltration", re.compile(r"\bexfiltrat\w*\b", re.I)),
    ("testing-environment", re.compile(r"\btesting\s+environment\b", re.I)),
    ("employee-credential", re.compile(r"\bemployee\s+credential\b", re.I)),
    ("copies-of-code", re.compile(r"\bcopies\s+of\s+code\b", re.I)),
    ("cyber-intrusion", re.compile(r"\b(?:cyber\s*)?intrusion\b", re.I)),
    ("model-weights", re.compile(r"\bmodel\s+weights?\b", re.I)),
    ("distillation", re.compile(r"\bdistillation\b", re.I)),
    ("cryptanalysis", re.compile(r"\bcryptanalysis\b", re.I)),
    ("data-breach", re.compile(r"\bdata\s+breach\b", re.I)),
    ("prompt-injection", re.compile(r"\bprompt\s+injection\b", re.I)),
    ("sandbox-escape", re.compile(r"\bsandbox\s+escape\b", re.I)),
    ("remote-code-execution", re.compile(r"\b(?:remote\s+code\s+execution|rce)\b", re.I)),
    ("device-fingerprinting", re.compile(r"\b(?:device|system)\s+fingerprint\w*\b", re.I)),
    ("fraud-prevention-test", re.compile(r"\bfraud[\-\s]+prevention\s+test\b", re.I)),
    ("umber-finch", re.compile(r"\bumber\s+finch\b", re.I)),
    ("major-outage", re.compile(r"\b(?:major|critical|widespread|global)\s+outage\b", re.I)),
    ("antitrust", re.compile(r"\bantitrust\b", re.I)),
    ("acquisition", re.compile(r"\b(?:acquir(?:e|es|ed|ing)|acquisition)\b", re.I)),
)

INCIDENT_COMPATIBLE_CATEGORIES = frozenset({"model_theft", "security_incident", "regulatory_disclosure"})
SEC_MATERIAL_ITEMS = frozenset({"1.05", "1.01", "2.01", "7.01", "8.01"})
SEC_ROUTINE_ONLY_ITEMS = frozenset({"2.02", "5.02", "5.03", "5.07", "9.01"})

_TRACKING_PARAM_PREFIXES = ("utm_", "fbclid", "gclid", "mc_", "ref", "source")
_TITLE_STOPWORDS = frozenset({
    "the", "and", "for", "from", "with", "into", "that", "this", "our", "your",
    "update", "official", "report", "blog", "news", "security", "incident",
    "google", "alphabet", "openai", "anthropic", "microsoft", "meta", "amazon", "nvidia",
    "sec", "form", "item", "inc", "corp",
})


@dataclass
class RawNewsEntry:
    source: NewsSourceSpec
    entry_id: str
    url: str
    title: str
    description: str = ""
    body: str = ""
    published_at: str = ""
    sec_form: str = ""
    sec_items: Tuple[str, ...] = ()
    sec_accession: str = ""
    status_impact: str = ""


@dataclass
class ClassifiedNewsItem:
    entry: RawNewsEntry
    categories: Tuple[str, ...]
    models: Tuple[str, ...]
    stems: Tuple[str, ...]
    cve_ids: Tuple[str, ...]
    matched_in: Tuple[str, ...]
    canonical_url: str
    summary: str


@dataclass
class ConsolidatedIncident:
    incident_id: str
    provider_upper: str
    provider_slug: str
    accent_color: str
    primary_category: str
    categories: Tuple[str, ...]
    title: str
    summary: str
    models: Tuple[str, ...]
    stems: Tuple[str, ...]
    cve_ids: Tuple[str, ...]
    published_at: str
    detected_at: str
    source_keys: Tuple[str, ...]
    links: List[Dict[str, str]]
    sec_accessions: Tuple[str, ...] = ()
    shadow_only: bool = True
    matched_in: Tuple[str, ...] = ()


def is_ai_security_news_live_enabled() -> bool:
    """Shadow mode is ON by default; live cards require explicit opt-in env flag."""
    return os.environ.get(SHADOW_ALERT_ENV_VAR, "").strip().lower() in ("1", "true", "yes")


def canonicalize_url(url: str) -> str:
    raw = (url or "").strip()
    if not raw:
        return ""
    try:
        parsed = urllib.parse.urlsplit(raw)
        scheme = (parsed.scheme or "https").lower()
        netloc = parsed.netloc.lower()
        path = re.sub(r"/{2,}", "/", parsed.path or "/").rstrip("/") or "/"
        qs_pairs = [
            (k, v)
            for k, v in urllib.parse.parse_qsl(parsed.query, keep_blank_values=False)
            if not any(k.lower().startswith(p) for p in _TRACKING_PARAM_PREFIXES)
        ]
        query = urllib.parse.urlencode(sorted(qs_pairs))
        fragment = (parsed.fragment or "").strip().lower()
        return urllib.parse.urlunsplit((scheme, netloc, path, query, fragment))
    except Exception:
        return raw.rstrip("/")


def normalize_timestamp(raw: str, fallback: str) -> str:
    txt = (raw or "").strip()
    if not txt:
        return fallback
    if re.fullmatch(r"\d{4}-\d{2}-\d{2}", txt):
        return f"{txt}T00:00:00+00:00"
    try:
        dt = datetime.fromisoformat(txt.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat()
    except ValueError:
        pass
    try:
        dt = parsedate_to_datetime(txt)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat()
    except Exception:
        return fallback


def parse_iso_utc(raw: str) -> Optional[datetime]:
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        return None


def strip_html_text(raw_html: str, max_chars: int = 18_000) -> str:
    if not raw_html:
        return ""
    cleaned = re.sub(
        r"<(script|style|noscript|svg|nav|footer|header)[^>]*>.*?</\1>",
        " ",
        raw_html,
        flags=re.IGNORECASE | re.DOTALL,
    )
    cleaned = re.sub(r"<[^>]+>", " ", cleaned)
    cleaned = html.unescape(cleaned)
    cleaned = re.sub(r"\s+", " ", cleaned).strip()
    return cleaned[:max_chars]


def _default_fetch(url: str, headers: Dict[str, str], timeout: int = 14, max_bytes: int = MAX_FEED_BYTES) -> bytes:
    ctx = ssl.create_default_context()
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
        raw = resp.read(max_bytes)
    if raw[:2] == b"\x1f\x8b":
        try:
            raw = gzip.decompress(raw)
        except Exception:
            pass
    return raw


def _sanitize_xml(text: str) -> str:
    cleaned = (text or "").lstrip("\ufeff \r\n\t")
    cleaned = re.sub(r"&(?!(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);)", "&amp;", cleaned)
    return cleaned


def parse_rss_or_atom(xml_text: str, source: NewsSourceSpec, now_iso: str, max_items: int = 40) -> List[RawNewsEntry]:
    cleaned = _sanitize_xml(xml_text)
    if not cleaned:
        return []
    root = ET.fromstring(cleaned)
    out: List[RawNewsEntry] = []
    seen_ids: Set[str] = set()

    for item in root.findall(".//item")[:max_items]:
        title = strip_html_text(item.findtext("title") or "", max_chars=300)
        link = (item.findtext("link") or item.findtext("guid") or "").strip()
        pub = (item.findtext("pubDate") or item.findtext("{http://purl.org/dc/elements/1.1/}date") or "").strip()
        desc = strip_html_text(item.findtext("description") or "", max_chars=4_000)
        content_encoded = strip_html_text(
            item.findtext("{http://purl.org/rss/1.0/modules/content/}encoded") or "",
            max_chars=12_000,
        )
        cats = [
            strip_html_text(c.text or "", max_chars=80)
            for c in item.findall("category")
            if (c.text or "").strip()
        ]
        if cats:
            desc = f"{desc} [{' | '.join(cats[:6])}]".strip() if desc else f"[{' | '.join(cats[:6])}]"
        if not title or not link:
            continue
        cid = canonicalize_url(link)
        if cid in seen_ids:
            continue
        seen_ids.add(cid)
        out.append(
            RawNewsEntry(
                source=source,
                entry_id=cid,
                url=link,
                title=title,
                description=desc,
                body=content_encoded,
                published_at=normalize_timestamp(pub, now_iso),
            )
        )

    atom_ns = "{http://www.w3.org/2005/Atom}"
    for entry in root.findall(f".//{atom_ns}entry")[:max_items]:
        title = strip_html_text(entry.findtext(f"{atom_ns}title") or "", max_chars=300)
        link = ""
        for lnk in entry.findall(f"{atom_ns}link"):
            rel = (lnk.attrib.get("rel") or "alternate").lower()
            href = (lnk.attrib.get("href") or "").strip()
            if href and rel in ("alternate", ""):
                link = href
                break
            if href and not link:
                link = href
        if not link:
            link = (entry.findtext(f"{atom_ns}id") or "").strip()
        pub = (
            entry.findtext(f"{atom_ns}published")
            or entry.findtext(f"{atom_ns}updated")
            or ""
        ).strip()
        summary = strip_html_text(entry.findtext(f"{atom_ns}summary") or "", max_chars=4_000)
        content = strip_html_text(entry.findtext(f"{atom_ns}content") or "", max_chars=12_000)
        if not title or not link:
            continue
        cid = canonicalize_url(link)
        if cid in seen_ids:
            continue
        seen_ids.add(cid)
        out.append(
            RawNewsEntry(
                source=source,
                entry_id=cid,
                url=link,
                title=title,
                description=summary,
                body=content,
                published_at=normalize_timestamp(pub, now_iso),
            )
        )

    return out


def parse_statuspage_incidents(raw_json: str, source: NewsSourceSpec, now_iso: str, max_items: int = 20) -> List[RawNewsEntry]:
    doc = json.loads(raw_json)
    incidents = doc.get("incidents") if isinstance(doc, dict) else []
    if not isinstance(incidents, list):
        return []
    out: List[RawNewsEntry] = []
    for inc in incidents[:max_items]:
        if not isinstance(inc, dict):
            continue
        inc_id = str(inc.get("id") or "").strip()
        name = str(inc.get("name") or "").strip()
        impact = str(inc.get("impact") or "").strip().lower()
        shortlink = str(inc.get("shortlink") or "").strip() or f"{source.url.split('/api/')[0]}/incidents/{inc_id}"
        created = str(inc.get("created_at") or inc.get("started_at") or inc.get("updated_at") or "").strip()
        updates = inc.get("incident_updates") or []
        latest_body = ""
        if isinstance(updates, list) and updates:
            latest_body = strip_html_text(str(updates[0].get("body") or ""), max_chars=2_500)
        if not inc_id or not name:
            continue
        if impact not in ("major", "critical"):
            continue
        desc = f"[{impact.upper()} outage] {latest_body}".strip()
        out.append(
            RawNewsEntry(
                source=source,
                entry_id=f"status:{source.key}:{inc_id}",
                url=shortlink,
                title=f"{source.provider_upper} {impact.capitalize()} Service Disruption: {name}",
                description=desc,
                body=latest_body,
                published_at=normalize_timestamp(created, now_iso),
                status_impact=impact,
            )
        )
    return out


def parse_html_news_index(raw_html: str, source: NewsSourceSpec, now_iso: str, max_items: int = 25) -> List[RawNewsEntry]:
    """Extract official /news/<slug> entries from Anthropic / xAI newsroom HTML pages."""
    out: List[RawNewsEntry] = []
    seen: Set[str] = set()
    base = source.base_url.rstrip("/")
    pattern = re.compile(
        r'<a[^>]+href="(/news/[a-zA-Z0-9_\-/]+)"[^>]*>(.*?)</a>',
        re.IGNORECASE | re.DOTALL,
    )
    for href, inner in pattern.findall(raw_html or ""):
        slug = href.strip().rstrip("/")
        if slug in ("/news", "/news/") or slug.count("/") < 2:
            continue
        full_url = f"{base}{slug}"
        cid = canonicalize_url(full_url)
        if cid in seen:
            continue
        text = strip_html_text(inner, max_chars=280)
        if len(text) < 8:
            text = slug.rsplit("/", 1)[-1].replace("-", " ").strip().title()
        seen.add(cid)
        out.append(
            RawNewsEntry(
                source=source,
                entry_id=cid,
                url=full_url,
                title=text[:200],
                description="",
                published_at=now_iso,
            )
        )
        if len(out) >= max_items:
            break
    return out


def parse_sec_edgar_submissions(
    raw_json: str,
    source: NewsSourceSpec,
    now_iso: str,
    max_filings: int = 25,
) -> List[RawNewsEntry]:
    """Extract Form 8-K / 8-K/A filings from SEC EDGAR submissions JSON."""
    doc = json.loads(raw_json)
    company_name = str(doc.get("name") or source.provider_upper).strip()
    recent = (doc.get("filings") or {}).get("recent") or {}
    forms = recent.get("form") or []
    accessions = recent.get("accessionNumber") or []
    filing_dates = recent.get("filingDate") or []
    acceptance_dts = recent.get("acceptanceDateTime") or []
    primary_docs = recent.get("primaryDocument") or []
    items_col = recent.get("items") or []
    primary_descs = recent.get("primaryDocDescription") or []

    cik_int = str(int(source.cik)) if source.cik.isdigit() else source.cik.lstrip("0")
    out: List[RawNewsEntry] = []
    for idx in range(min(len(forms), len(accessions), 150)):
        form = str(forms[idx] or "").strip().upper()
        if form not in ("8-K", "8-K/A"):
            continue
        acc = str(accessions[idx] or "").strip()
        if not acc:
            continue
        raw_items = items_col[idx] if idx < len(items_col) else []
        if isinstance(raw_items, str):
            sec_items = tuple(p.strip() for p in re.split(r"[,;\s]+", raw_items) if p.strip())
        elif isinstance(raw_items, list):
            sec_items = tuple(str(p).strip() for p in raw_items if str(p).strip())
        else:
            sec_items = ()
        if sec_items and not (set(sec_items) & SEC_MATERIAL_ITEMS):
            continue
        if sec_items and set(sec_items).issubset(SEC_ROUTINE_ONLY_ITEMS):
            continue

        pdoc = str(primary_docs[idx] if idx < len(primary_docs) else "").strip()
        acc_nodash = acc.replace("-", "")
        url = (
            f"https://www.sec.gov/Archives/edgar/data/{cik_int}/{acc_nodash}/{pdoc}"
            if pdoc
            else f"https://www.sec.gov/Archives/edgar/data/{cik_int}/{acc_nodash}/{acc}-index.html"
        )
        acc_dt = str(acceptance_dts[idx] if idx < len(acceptance_dts) else "").strip()
        fdate = str(filing_dates[idx] if idx < len(filing_dates) else "").strip()
        pub_iso = normalize_timestamp(acc_dt or fdate, now_iso)
        pdesc = str(primary_descs[idx] if idx < len(primary_descs) else "").strip()
        items_str = ", ".join(sec_items) if sec_items else "unspecified"
        item_label = "Item 1.05 Material Cybersecurity Incident" if "1.05" in sec_items else f"Items {items_str}"
        title = f"{company_name} SEC Form {form} ({item_label})"
        desc = f"SEC EDGAR Form {form} ({acc}) — {item_label}. {pdesc}".strip()
        out.append(
            RawNewsEntry(
                source=source,
                entry_id=f"sec:{source.cik}:{acc}",
                url=url,
                title=title,
                description=desc,
                published_at=pub_iso,
                sec_form=form,
                sec_items=sec_items,
                sec_accession=acc,
            )
        )
        if len(out) >= max_filings:
            break
    return out


def needs_body_fetch(entry: RawNewsEntry) -> bool:
    """
    Decide whether an entry requires fetching its full official article/filing body
    to confirm AI relevance (overflows persist cleanly in `pending_body_queue`).
    """
    if entry.body and len(entry.body) >= 240:
        return False
    if entry.source.source_type == "sec_edgar":
        return bool(set(entry.sec_items) & SEC_MATERIAL_ITEMS) or not entry.sec_items
    if entry.source.source_type == "status_json":
        return False
    meta_text = f"{entry.title} {entry.description}"
    if ROUTINE_NOISE_RE.search(meta_text) and not BODY_FETCH_TRIGGER_RE.search(meta_text):
        return False
    return bool(BODY_FETCH_TRIGGER_RE.search(meta_text))


def _extract_models(text: str) -> Tuple[str, ...]:
    found: Set[str] = set()
    for m in MODEL_ENTITY_RE.findall(text or ""):
        slug = re.sub(r"[\s_]+", "-", m.strip().lower()).strip("-")
        if slug:
            found.add(slug)
    return tuple(sorted(found))


def _extract_stems(text: str) -> Tuple[str, ...]:
    stems: List[str] = []
    for name, pat in INCIDENT_STEM_PATTERNS:
        if pat.search(text or ""):
            stems.append(name)
    return tuple(stems)


def _extract_cves(text: str) -> Tuple[str, ...]:
    return tuple(sorted({m.upper() for m in CVE_ID_RE.findall(text or "")}))


def _title_tokens(title: str) -> Set[str]:
    toks = {
        tok
        for tok in re.findall(r"[a-z0-9]{3,}", (title or "").lower())
        if tok not in _TITLE_STOPWORDS
    }
    return toks


def _title_jaccard(title_a: str, title_b: str) -> float:
    ta = _title_tokens(title_a)
    tb = _title_tokens(title_b)
    if len(ta) < 3 or len(tb) < 3:
        return 0.0
    union = ta | tb
    return (len(ta & tb) / len(union)) if union else 0.0


def classify_ai_news_item(entry: RawNewsEntry) -> Optional[ClassifiedNewsItem]:
    """
    Classify an official news/filing entry across the 6 target AI categories using
    title, description, and (when available) full article/filing body.
    Returns None for unrelated corporate news or non-AI items.
    """
    title = entry.title or ""
    desc = entry.description or ""
    body = entry.body or ""
    full_text = f"{title}\n{desc}\n{body}".strip()
    if not full_text:
        return None

    if entry.source.source_type == "status_json":
        if entry.status_impact not in ("major", "critical"):
            return None
        models = _extract_models(full_text)
        stems = tuple(sorted(set(_extract_stems(full_text)) | {"major-outage"}))
        return ClassifiedNewsItem(
            entry=entry,
            categories=("service_disruption",),
            models=models,
            stems=stems,
            cve_ids=_extract_cves(full_text),
            matched_in=("title", "description"),
            canonical_url=canonicalize_url(entry.url),
            summary=(desc or title)[:320],
        )

    has_explicit_ai = bool(AI_ANCHOR_RE.search(full_text))
    if not has_explicit_ai and not entry.source.pure_ai_lab:
        return None

    matched_categories: List[str] = []
    for cat, pat in CATEGORY_PATTERNS.items():
        if pat.search(full_text):
            matched_categories.append(cat)

    if entry.source.source_type == "sec_edgar" and "1.05" in entry.sec_items:
        for forced in ("regulatory_disclosure", "security_incident"):
            if forced not in matched_categories:
                matched_categories.append(forced)

    if not matched_categories:
        return None

    hard_incident = bool(
        set(matched_categories) & {"model_theft", "security_incident", "privacy_controversy"}
        or ("1.05" in entry.sec_items)
    )
    if not hard_incident and ROUTINE_NOISE_RE.search(f"{title} {desc}"):
        return None

    if entry.source.source_type == "sec_edgar" and "1.05" not in entry.sec_items:
        non_generic = set(matched_categories) - {"regulatory_disclosure"}
        if not non_generic:
            return None

    matched_in: List[str] = []
    for field_name, field_txt in (("title", title), ("description", desc), ("body", body)):
        if not field_txt:
            continue
        if AI_ANCHOR_RE.search(field_txt) or any(p.search(field_txt) for p in CATEGORY_PATTERNS.values()):
            matched_in.append(field_name)

    summary = desc or title
    if body and (len(summary) < 80 or entry.source.source_type == "sec_edgar"):
        sentences = re.split(r"(?<=[.!?])\s+", body)
        best = [
            s.strip()
            for s in sentences
            if len(s.strip()) >= 35 and (AI_ANCHOR_RE.search(s) or any(p.search(s) for p in CATEGORY_PATTERNS.values()))
        ]
        if best:
            summary = " ".join(best[:2])[:340]

    priority_order = (
        "model_theft",
        "security_incident",
        "regulatory_disclosure",
        "privacy_controversy",
        "service_disruption",
        "major_corporate",
    )
    ordered_cats = tuple(c for c in priority_order if c in matched_categories)

    return ClassifiedNewsItem(
        entry=entry,
        categories=ordered_cats,
        models=_extract_models(full_text),
        stems=_extract_stems(full_text),
        cve_ids=_extract_cves(full_text),
        matched_in=tuple(matched_in) or ("title",),
        canonical_url=canonicalize_url(entry.url),
        summary=summary[:340],
    )


def _categories_compatible(cats_a: Iterable[str], cats_b: Iterable[str]) -> bool:
    sa, sb = set(cats_a), set(cats_b)
    if sa & sb:
        return True
    if (sa & INCIDENT_COMPATIBLE_CATEGORIES) and (sb & INCIDENT_COMPATIBLE_CATEGORIES):
        return True
    return False


def _within_merge_window(iso_a: str, iso_b: str, window_hours: int = INCIDENT_MERGE_WINDOW_HOURS) -> bool:
    dt_a = parse_iso_utc(iso_a)
    dt_b = parse_iso_utc(iso_b)
    if dt_a is None or dt_b is None:
        return True
    return abs((dt_a - dt_b).total_seconds()) <= window_hours * 3600


def _items_represent_same_incident(
    provider_a: str,
    cats_a: Sequence[str],
    models_a: Sequence[str],
    stems_a: Sequence[str],
    cves_a: Sequence[str],
    title_a: str,
    urls_a: Set[str],
    pub_a: str,
    item_b: ClassifiedNewsItem,
) -> bool:
    """
    Surgical incident matching:
    - Always merge exact canonical URLs or matching explicit CVE IDs.
    - Never merge two incidents carrying disjoint explicit CVE IDs.
    - Never merge solely on a shared model name (which would wrongly collapse
      two unrelated security advisories for the same model within 72h).
    - Cross-surface merge within 72h requires compatible categories PLUS:
      (a) >=2 shared specific incident stems, OR
      (b) >=1 shared model AND >=1 shared specific incident stem, OR
      (c) high normalized title Jaccard similarity (>=0.60).
    """
    if provider_a != item_b.entry.source.provider_slug:
        return False
    if item_b.canonical_url and item_b.canonical_url in urls_a:
        return True
    if not _within_merge_window(pub_a, item_b.entry.published_at):
        return False

    set_cves_a = set(cves_a)
    set_cves_b = set(item_b.cve_ids)
    if set_cves_a and set_cves_b:
        return bool(set_cves_a & set_cves_b)
    # If one side is a specific CVE vulnerability advisory and the other is a non-CVE
    # incident without strong stem overlap, avoid over-merging.
    if not _categories_compatible(cats_a, item_b.categories):
        return False

    shared_stems = set(stems_a) & set(item_b.stems)
    shared_models = set(models_a) & set(item_b.models)

    # Distinct status outages (each having only generic "major-outage") should only merge
    # if they share the exact URL or have high title overlap (>=0.60).
    specific_shared_stems = shared_stems - {"major-outage"}

    if len(specific_shared_stems) >= 2:
        return True
    if shared_models and len(specific_shared_stems) >= 1 and not (set_cves_a ^ set_cves_b):
        return True
    if _title_jaccard(title_a, item_b.entry.title) >= 0.60:
        return True
    return False


def deduplicate_incidents(
    classified: Sequence[ClassifiedNewsItem],
    now_iso: str,
    shadow_only: bool = True,
) -> List[ConsolidatedIncident]:
    """
    Collapse duplicate RSS copies and cross-surface disclosures (official blog +
    SEC Form 8-K Item 1.05) into single consolidated incidents while preserving
    distinct incidents within the same 72h window separately.
    """
    clusters: List[Dict[str, Any]] = []
    source_rank = {"rss": 0, "html_news": 1, "status_json": 2, "sec_edgar": 3}
    ordered = sorted(
        classified,
        key=lambda x: (source_rank.get(x.entry.source.source_type, 9), x.entry.published_at, x.canonical_url),
    )

    for item in ordered:
        matched_cluster: Optional[Dict[str, Any]] = None
        for cl in clusters:
            if _items_represent_same_incident(
                cl["provider_slug"],
                cl["categories"],
                cl["models"],
                cl["stems"],
                cl["cve_ids"],
                cl["title"],
                cl["canonical_urls"],
                cl["published_at"],
                item,
            ):
                matched_cluster = cl
                break

        link_label = item.entry.source.label
        if item.entry.sec_form:
            link_label = f"SEC Form {item.entry.sec_form}" + (
                " (Item 1.05)" if "1.05" in item.entry.sec_items else ""
            )

        if matched_cluster is None:
            clusters.append(
                {
                    "provider_upper": item.entry.source.provider_upper,
                    "provider_slug": item.entry.source.provider_slug,
                    "accent_color": item.entry.source.accent_color,
                    "categories": list(item.categories),
                    "models": set(item.models),
                    "stems": set(item.stems),
                    "cve_ids": set(item.cve_ids),
                    "title": item.entry.title,
                    "summary": item.summary,
                    "published_at": item.entry.published_at,
                    "source_keys": [item.entry.source.key],
                    "canonical_urls": {item.canonical_url} if item.canonical_url else set(),
                    "links": [{"label": link_label, "url": item.entry.url}],
                    "sec_accessions": {item.entry.sec_accession} if item.entry.sec_accession else set(),
                    "matched_in": set(item.matched_in),
                }
            )
        else:
            for c in item.categories:
                if c not in matched_cluster["categories"]:
                    matched_cluster["categories"].append(c)
            matched_cluster["models"].update(item.models)
            matched_cluster["stems"].update(item.stems)
            matched_cluster["cve_ids"].update(item.cve_ids)
            if item.entry.source.key not in matched_cluster["source_keys"]:
                matched_cluster["source_keys"].append(item.entry.source.key)
            if item.canonical_url and item.canonical_url not in matched_cluster["canonical_urls"]:
                matched_cluster["canonical_urls"].add(item.canonical_url)
                matched_cluster["links"].append({"label": link_label, "url": item.entry.url})
            if item.entry.sec_accession:
                matched_cluster["sec_accessions"].add(item.entry.sec_accession)
            matched_cluster["matched_in"].update(item.matched_in)
            dt_old = parse_iso_utc(matched_cluster["published_at"])
            dt_new = parse_iso_utc(item.entry.published_at)
            if dt_new and (not dt_old or dt_new < dt_old):
                matched_cluster["published_at"] = item.entry.published_at

    priority_order = (
        "model_theft",
        "security_incident",
        "regulatory_disclosure",
        "privacy_controversy",
        "service_disruption",
        "major_corporate",
    )
    incidents: List[ConsolidatedIncident] = []
    for cl in clusters:
        ordered_cats = tuple(c for c in priority_order if c in cl["categories"])
        primary_cat = ordered_cats[0] if ordered_cats else "security_incident"
        sig_anchor = (
            ",".join(sorted(cl["cve_ids"]))
            or ",".join(sorted(cl["stems"])[:3])
            or ",".join(sorted(cl["models"]))
            or sorted(cl["canonical_urls"])[0]
        )
        sig_parts = [
            cl["provider_slug"],
            primary_cat,
            sig_anchor,
            (cl["published_at"] or "")[:10],
        ]
        inc_hash = hashlib.sha256("|".join(sig_parts).encode("utf-8")).hexdigest()[:10]
        incidents.append(
            ConsolidatedIncident(
                incident_id=f"ai-sec-{cl['provider_slug']}-{inc_hash}",
                provider_upper=cl["provider_upper"],
                provider_slug=cl["provider_slug"],
                accent_color=cl["accent_color"],
                primary_category=primary_cat,
                categories=ordered_cats,
                title=cl["title"][:140],
                summary=cl["summary"][:340],
                models=tuple(sorted(cl["models"])),
                stems=tuple(sorted(cl["stems"])),
                cve_ids=tuple(sorted(cl["cve_ids"])),
                published_at=cl["published_at"],
                detected_at=now_iso,
                source_keys=tuple(cl["source_keys"]),
                links=cl["links"],
                sec_accessions=tuple(sorted(cl["sec_accessions"])),
                shadow_only=shadow_only,
                matched_in=tuple(sorted(cl["matched_in"])),
            )
        )
    return incidents


def build_candidate_card(incident: ConsolidatedIncident) -> Dict[str, Any]:
    """
    Build a ModelPulse-compatible alert card payload (used only when live alerts
    are explicitly enabled, or stored inside shadow audit records for review).
    """
    category_labels = {
        "model_theft": "AI MODEL SECURITY INCIDENT",
        "security_incident": "AI SECURITY DISCLOSURE",
        "regulatory_disclosure": "AI REGULATORY DISCLOSURE",
        "privacy_controversy": "AI PRIVACY DISCLOSURE",
        "service_disruption": "MAJOR AI SERVICE DISRUPTION",
        "major_corporate": "MAJOR AI CORPORATE ANNOUNCEMENT",
    }
    header_prefix = category_labels.get(incident.primary_category, "AI SECURITY & CORPORATE NEWS")
    models_payload = (
        [{"id": m, "name": m.replace("-", " ").title()} for m in incident.models]
        if incident.models
        else []
    )
    return {
        "id": incident.incident_id,
        "category": "official-release",
        "scanner": "ai-security-corporate-news",
        "subject_type": "security_news",
        "classification": "SECURITY",
        "subject": incident.title[:120],
        "header": f"{header_prefix} · {incident.provider_upper}",
        "title": incident.title[:120],
        "card_headline": incident.title[:120],
        "summary": incident.summary[:220],
        "subtitle": incident.summary[:220],
        "build_label": header_prefix.title(),
        "build_transition": ", ".join(incident.categories),
        "models": models_payload,
        "evidence": ", ".join(incident.source_keys),
        "source_text": f"official {incident.provider_upper} disclosure ({len(incident.links)} corroborating source(s)).",
        "disclaimer_1": "",
        "disclaimer_2": "",
        "provider_name": incident.provider_upper,
        "provider_slug": incident.provider_slug,
        "accent_color": incident.accent_color,
        "links": incident.links,
        "detected_at": incident.detected_at,
        "shadow_only": incident.shadow_only,
    }


def _incident_to_record(incident: ConsolidatedIncident) -> Dict[str, Any]:
    return {
        "incident_id": incident.incident_id,
        "provider_upper": incident.provider_upper,
        "provider_slug": incident.provider_slug,
        "primary_category": incident.primary_category,
        "categories": list(incident.categories),
        "title": incident.title,
        "summary": incident.summary,
        "models": list(incident.models),
        "stems": list(incident.stems),
        "cve_ids": list(incident.cve_ids),
        "published_at": incident.published_at,
        "detected_at": incident.detected_at,
        "source_keys": list(incident.source_keys),
        "links": list(incident.links),
        "sec_accessions": list(incident.sec_accessions),
        "matched_in": list(incident.matched_in),
        "shadow_only": incident.shadow_only,
    }


def _entry_to_pending_dict(entry: RawNewsEntry, enqueued_at: str) -> Dict[str, Any]:
    return {
        "entry_id": entry.entry_id,
        "source_key": entry.source.key,
        "url": entry.url,
        "title": entry.title,
        "description": entry.description,
        "published_at": entry.published_at,
        "sec_form": entry.sec_form,
        "sec_items": list(entry.sec_items),
        "sec_accession": entry.sec_accession,
        "status_impact": entry.status_impact,
        "enqueued_at": enqueued_at,
        "last_attempt_at": "",
        "attempts": 0,
        "last_error": "",
    }


def _pending_dict_to_entry(
    row: Dict[str, Any],
    source_lookup: Dict[str, NewsSourceSpec],
) -> Optional[RawNewsEntry]:
    spec = source_lookup.get(str(row.get("source_key") or ""))
    if spec is None:
        return None
    return RawNewsEntry(
        source=spec,
        entry_id=str(row.get("entry_id") or ""),
        url=str(row.get("url") or ""),
        title=str(row.get("title") or ""),
        description=str(row.get("description") or ""),
        body="",
        published_at=str(row.get("published_at") or ""),
        sec_form=str(row.get("sec_form") or ""),
        sec_items=tuple(str(x) for x in (row.get("sec_items") or [])),
        sec_accession=str(row.get("sec_accession") or ""),
        status_impact=str(row.get("status_impact") or ""),
    )


def scan_ai_security_and_corporate_news(
    baselines: MutableMapping[str, Any],
    *,
    sources: Sequence[NewsSourceSpec] = AI_SECURITY_NEWS_SOURCES,
    fetch_fn: Optional[Callable[[str, Dict[str, str], int, int], bytes]] = None,
    now_dt: Optional[datetime] = None,
    shadow_mode: Optional[bool] = None,
    poll_seconds: int = POLL_INTERVAL_SECONDS,
    max_body_fetches: int = MAX_BODY_FETCHES_PER_RUN,
    max_body_retries: int = MAX_BODY_FETCH_RETRIES,
    shadow_log_path: Optional[Path] = None,
    max_workers: int = 4,
) -> Dict[str, Any]:
    """
    Execute a full AI security & corporate news scan with historical baseline
    suppression, persistent pending body-fetch queue, cross-source deduplication,
    per-source health tracking, and strict shadow-mode isolation.
    """
    eff_now = (now_dt or datetime.now(timezone.utc)).astimezone(timezone.utc)
    now_iso = eff_now.isoformat()
    is_shadow = (not is_ai_security_news_live_enabled()) if shadow_mode is None else bool(shadow_mode)
    fetcher = fetch_fn or _default_fetch
    source_lookup: Dict[str, NewsSourceSpec] = {**SOURCES_BY_KEY, **{s.key: s for s in sources}}

    state: Dict[str, Any] = dict(baselines.get("ai_security_corporate_news") or {})
    last_checked = str(state.get("last_checked") or "").strip()
    if last_checked and poll_seconds > 0:
        prev_dt = parse_iso_utc(last_checked)
        if prev_dt is not None and (eff_now - prev_dt).total_seconds() < poll_seconds:
            return {
                "cards": [],
                "changed": False,
                "shadow_mode": is_shadow,
                "incidents": [],
                "corroborated_incidents": [],
                "pending_body_queue": list(state.get("pending_body_queue") or []),
                "queue_stats": dict(state.get("queue_stats") or {}),
                "aggregate_health": ("skipped", "cooldown"),
                "source_health": dict(state.get("source_health") or {}),
            }

    seen_ids_by_source: Dict[str, List[str]] = {
        str(k): list(v)
        for k, v in (state.get("seen_ids") or {}).items()
        if isinstance(v, list)
    }
    prev_source_health: Dict[str, Dict[str, Any]] = {
        str(k): dict(v)
        for k, v in (state.get("source_health") or {}).items()
        if isinstance(v, dict)
    }
    prior_incidents: List[Dict[str, Any]] = [
        dict(row) for row in (state.get("seen_incidents") or []) if isinstance(row, dict)
    ]
    shadow_detections: List[Dict[str, Any]] = [
        dict(row) for row in (state.get("shadow_detections") or []) if isinstance(row, dict)
    ]
    pending_queue: List[Dict[str, Any]] = [
        dict(row) for row in (state.get("pending_body_queue") or []) if isinstance(row, dict)
    ]
    failed_body_fetches: List[Dict[str, Any]] = [
        dict(row) for row in (state.get("failed_body_fetches") or []) if isinstance(row, dict)
    ]
    queue_stats: Dict[str, int] = {
        "pending_count": len(pending_queue),
        "enqueued_total": int((state.get("queue_stats") or {}).get("enqueued_total") or 0),
        "fetched_ok_total": int((state.get("queue_stats") or {}).get("fetched_ok_total") or 0),
        "retries_total": int((state.get("queue_stats") or {}).get("retries_total") or 0),
        "failed_permanently_total": int((state.get("queue_stats") or {}).get("failed_permanently_total") or 0),
        "classified_relevant_total": int((state.get("queue_stats") or {}).get("classified_relevant_total") or 0),
        "classified_irrelevant_total": int((state.get("queue_stats") or {}).get("classified_irrelevant_total") or 0),
    }

    def _fetch_one_source(spec: NewsSourceSpec) -> Tuple[NewsSourceSpec, List[RawNewsEntry], Optional[str]]:
        hdrs = {
            "User-Agent": SEC_EDGAR_UA if spec.source_type == "sec_edgar" else DEFAULT_UA,
            "Accept": "application/json" if spec.source_type in ("sec_edgar", "status_json") else "*/*",
        }
        try:
            raw = fetcher(spec.url, hdrs, 14, MAX_FEED_BYTES)
            text = raw.decode("utf-8", "ignore")
            if spec.source_type == "rss":
                entries = parse_rss_or_atom(text, spec, now_iso)
            elif spec.source_type == "sec_edgar":
                entries = parse_sec_edgar_submissions(text, spec, now_iso)
            elif spec.source_type == "status_json":
                entries = parse_statuspage_incidents(text, spec, now_iso)
            elif spec.source_type == "html_news":
                entries = parse_html_news_index(text, spec, now_iso)
            else:
                entries = []
            return spec, entries, None
        except Exception as exc:
            code = getattr(exc, "code", None)
            err = f"{type(exc).__name__} (HTTP {code})" if code else f"{type(exc).__name__}: {str(exc)[:80]}"
            return spec, [], err

    workers = min(max(1, max_workers), max(1, len(sources)))
    if workers == 1 or len(sources) <= 1:
        fetch_results = [_fetch_one_source(s) for s in sources]
    else:
        with ThreadPoolExecutor(max_workers=workers) as pool:
            fetch_results = list(pool.map(_fetch_one_source, sources))

    changed = False
    ok_count = 0
    fail_count = 0
    new_entries: List[RawNewsEntry] = []
    source_health: Dict[str, Dict[str, Any]] = dict(prev_source_health)

    for spec, entries, err in fetch_results:
        prev_row = dict(source_health.get(spec.key) or {})
        if err is not None:
            fail_count += 1
            prev_row.update(
                {
                    "status": "failed",
                    "last_attempt": now_iso,
                    "last_failure_at": now_iso,
                    "error": err,
                    "provider": spec.provider_slug,
                    "source_type": spec.source_type,
                }
            )
            source_health[spec.key] = prev_row
            continue

        ok_count += 1
        had_seed = spec.key in seen_ids_by_source
        prev_seen = set(seen_ids_by_source.get(spec.key, []))
        curr_ids = [e.entry_id for e in entries]
        fresh = [e for e in entries if e.entry_id not in prev_seen]

        if not had_seed or fresh:
            seen_ids_by_source[spec.key] = sorted(prev_seen | set(curr_ids))[-400:]
            changed = True
        if had_seed and fresh:
            new_entries.extend(fresh)

        prev_row.update(
            {
                "status": "ok",
                "last_attempt": now_iso,
                "last_success": now_iso,
                "entries_count": len(entries),
                "new_entries_count": len(fresh) if had_seed else 0,
                "seeded": True,
                "error": "",
                "provider": spec.provider_slug,
                "source_type": spec.source_type,
            }
        )
        source_health[spec.key] = prev_row

    # Partition fresh entries into ready-to-classify vs. needing body inspection.
    ready_entries: List[RawNewsEntry] = []
    queued_keys: Set[Tuple[str, str]] = {
        (str(r.get("source_key") or ""), str(r.get("entry_id") or ""))
        for r in pending_queue
    }
    for entry in new_entries:
        if needs_body_fetch(entry):
            qkey = (entry.source.key, entry.entry_id)
            if qkey not in queued_keys:
                pending_queue.append(_entry_to_pending_dict(entry, now_iso))
                queued_keys.add(qkey)
                queue_stats["enqueued_total"] += 1
                changed = True
        else:
            ready_entries.append(entry)

    # Drain persistent pending_body_queue up to max_body_fetches (FIFO) so overflow
    # items and transient fetch failures are never permanently dropped.
    body_fetched = 0
    remaining_queue: List[Dict[str, Any]] = []
    for qrow in pending_queue:
        entry = _pending_dict_to_entry(qrow, source_lookup)
        if entry is None:
            changed = True
            continue
        if body_fetched >= max_body_fetches:
            remaining_queue.append(qrow)
            continue

        body_fetched += 1
        hdrs = {
            "User-Agent": SEC_EDGAR_UA if entry.source.source_type == "sec_edgar" else DEFAULT_UA,
            "Accept": "text/html,application/xhtml+xml,text/plain,*/*",
        }
        try:
            raw_body = fetcher(entry.url, hdrs, 12, MAX_BODY_BYTES)
            entry.body = strip_html_text(raw_body.decode("utf-8", "ignore"), max_chars=18_000)
            queue_stats["fetched_ok_total"] += 1
            ready_entries.append(entry)
            changed = True
        except Exception as exc:
            attempts = int(qrow.get("attempts") or 0) + 1
            code = getattr(exc, "code", None)
            err_msg = f"{type(exc).__name__} (HTTP {code})" if code else f"{type(exc).__name__}: {str(exc)[:80]}"
            qrow["attempts"] = attempts
            qrow["last_attempt_at"] = now_iso
            qrow["last_error"] = err_msg
            changed = True
            if attempts < max_body_retries:
                queue_stats["retries_total"] += 1
                remaining_queue.append(qrow)
            else:
                queue_stats["failed_permanently_total"] += 1
                failed_body_fetches.append(
                    {
                        "entry_id": qrow.get("entry_id"),
                        "source_key": qrow.get("source_key"),
                        "url": qrow.get("url"),
                        "title": qrow.get("title"),
                        "attempts": attempts,
                        "last_error": err_msg,
                        "failed_at": now_iso,
                    }
                )
                # Graceful fallback: classify using title + description after retries exhausted.
                ready_entries.append(entry)

    pending_queue = remaining_queue[-MAX_PENDING_QUEUE_SIZE:]
    queue_stats["pending_count"] = len(pending_queue)

    # Classify all ready entries (direct + successfully body-fetched + exhausted fallback).
    classified: List[ClassifiedNewsItem] = []
    for entry in ready_entries:
        item = classify_ai_news_item(entry)
        if item is not None:
            classified.append(item)
            if entry.body:
                queue_stats["classified_relevant_total"] += 1
        elif entry.body:
            queue_stats["classified_irrelevant_total"] += 1

    cycle_incidents = deduplicate_incidents(classified, now_iso=now_iso, shadow_only=is_shadow)

    # Cross-poll deduplication against recent incidents (14-day rolling window).
    truly_new_incidents: List[ConsolidatedIncident] = []
    corroborated_ids: List[str] = []
    cutoff_dt = eff_now - timedelta(days=14)

    active_prior: List[Dict[str, Any]] = []
    for row in prior_incidents:
        dt_row = parse_iso_utc(str(row.get("detected_at") or row.get("published_at") or ""))
        if dt_row is None or dt_row >= cutoff_dt:
            active_prior.append(row)

    for inc in cycle_incidents:
        matched_prior: Optional[Dict[str, Any]] = None
        inc_urls = {canonicalize_url(l.get("url", "")) for l in inc.links if l.get("url")}
        inc_cves = set(inc.cve_ids)
        inc_stems_spec = set(inc.stems) - {"major-outage"}
        inc_models = set(inc.models)

        for prow in active_prior:
            if prow.get("provider_slug") != inc.provider_slug:
                continue
            p_urls = {canonicalize_url(l.get("url", "")) for l in (prow.get("links") or []) if l.get("url")}
            if inc_urls & p_urls:
                matched_prior = prow
                break
            if not _within_merge_window(str(prow.get("published_at") or ""), inc.published_at):
                continue
            p_cves = set(prow.get("cve_ids") or [])
            if p_cves and inc_cves:
                if p_cves & inc_cves:
                    matched_prior = prow
                    break
                continue
            if not _categories_compatible(prow.get("categories") or [], inc.categories):
                continue
            p_stems_spec = set(prow.get("stems") or []) - {"major-outage"}
            p_models = set(prow.get("models") or [])
            shared_spec = p_stems_spec & inc_stems_spec
            if (
                len(shared_spec) >= 2
                or ((p_models & inc_models) and len(shared_spec) >= 1 and not (p_cves ^ inc_cves))
                or _title_jaccard(str(prow.get("title") or ""), inc.title) >= 0.60
            ):
                matched_prior = prow
                break

        if matched_prior is not None:
            existing_urls = {canonicalize_url(l.get("url", "")) for l in (matched_prior.get("links") or [])}
            for lnk in inc.links:
                cu = canonicalize_url(lnk.get("url", ""))
                if cu and cu not in existing_urls:
                    matched_prior.setdefault("links", []).append(lnk)
                    existing_urls.add(cu)
            for sk in inc.source_keys:
                if sk not in matched_prior.setdefault("source_keys", []):
                    matched_prior["source_keys"].append(sk)
            for cat in inc.categories:
                if cat not in matched_prior.setdefault("categories", []):
                    matched_prior["categories"].append(cat)
            for acc in inc.sec_accessions:
                if acc not in matched_prior.setdefault("sec_accessions", []):
                    matched_prior["sec_accessions"].append(acc)
            for cve in inc.cve_ids:
                if cve not in matched_prior.setdefault("cve_ids", []):
                    matched_prior["cve_ids"].append(cve)
            matched_prior["last_corroborated_at"] = now_iso
            corroborated_ids.append(str(matched_prior.get("incident_id") or ""))
            changed = True
            for srow in shadow_detections:
                if srow.get("incident_id") == matched_prior.get("incident_id"):
                    srow["links"] = list(matched_prior.get("links") or [])
                    srow["source_keys"] = list(matched_prior.get("source_keys") or [])
                    srow["categories"] = list(matched_prior.get("categories") or [])
                    srow["sec_accessions"] = list(matched_prior.get("sec_accessions") or [])
                    srow["cve_ids"] = list(matched_prior.get("cve_ids") or [])
                    srow["last_corroborated_at"] = now_iso
                    break
        else:
            truly_new_incidents.append(inc)
            rec = _incident_to_record(inc)
            active_prior.append(rec)
            shadow_detections.append({**rec, "candidate_card": build_candidate_card(inc)})
            changed = True

    cards: List[Dict[str, Any]] = []
    if not is_shadow:
        cards = [build_candidate_card(inc) for inc in truly_new_incidents]

    if ok_count > 0:
        state["last_checked"] = now_iso
        state.setdefault("initialized_at", now_iso)
        state["shadow_mode"] = is_shadow
        state["seen_ids"] = seen_ids_by_source
        state["seen_incidents"] = active_prior[-200:]
        state["shadow_detections"] = shadow_detections[-100:]
        state["pending_body_queue"] = pending_queue
        state["failed_body_fetches"] = failed_body_fetches[-50:]
        state["queue_stats"] = queue_stats
        state["source_health"] = source_health
        baselines["ai_security_corporate_news"] = state
        changed = True
        mode_lbl = "shadow" if is_shadow else "live"
        pend_suffix = f", {len(pending_queue)} pending body" if pending_queue else ""
        agg_detail = (
            f"{mode_lbl}: {ok_count}/{len(sources)} sources ok; "
            f"{len(truly_new_incidents)} new, {len(corroborated_ids)} corroborated{pend_suffix}"
        )
        aggregate_health = ("ok", agg_detail)
    else:
        state["pending_body_queue"] = pending_queue
        state["failed_body_fetches"] = failed_body_fetches[-50:]
        state["queue_stats"] = queue_stats
        state["source_health"] = source_health
        baselines["ai_security_corporate_news"] = state
        changed = True
        aggregate_health = ("failed", f"all {fail_count} sources failed")

    if shadow_log_path is not None and ok_count > 0:
        try:
            shadow_log_path.parent.mkdir(parents=True, exist_ok=True)
            payload = {
                "updated_at": now_iso,
                "shadow_mode": is_shadow,
                "sources_ok": ok_count,
                "sources_total": len(sources),
                "queue_stats": queue_stats,
                "pending_body_queue": pending_queue,
                "failed_body_fetches": failed_body_fetches[-50:],
                "source_health": source_health,
                "detections": shadow_detections[-100:],
            }
            replace_text(shadow_log_path, json.dumps(payload, indent=2, ensure_ascii=False))
        except Exception:
            pass

    return {
        "cards": cards,
        "changed": changed,
        "shadow_mode": is_shadow,
        "incidents": [_incident_to_record(i) for i in truly_new_incidents],
        "corroborated_incidents": corroborated_ids,
        "pending_body_queue": list(pending_queue),
        "failed_body_fetches": list(failed_body_fetches[-50:]),
        "queue_stats": dict(queue_stats),
        "aggregate_health": aggregate_health,
        "source_health": source_health,
    }
