"""Official Frontier & Open-Weight API Changelog Watcher (`OfficialChangelogScanner`).

Monitors clean official Markdown API changelogs and deprecation tables and emits
structured dark-mode cards (dashboard + Discord PNG) whenever a lab publishes a
new model launch, GA promotion, deprecation, shutdown, pricing/limit update, or
major API feature:
  - Frontier APIs: Google AI Studio, OpenAI, Anthropic, xAI
  - Frontier Deprecation Tables: OpenAI Upcoming Deprecations, Anthropic Model Deprecations
  - Open-Weight & Inference Labs: Perplexity, Fireworks AI, Cerebras, Cohere, ElevenLabs, Groq

Uses ETag caching, silent initial baseline seeding (no historical spam),
typo-tolerant per-entry deduplication, and atomic locked baseline persistence.
"""

from __future__ import annotations

from datetime import datetime, timezone
import hashlib
import re
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

from tracker.cli_insights import build_cli_insights_card
from tracker.scanners import _load_baselines, _save_baselines


OFFICIAL_API_CHANGELOGS: List[Dict[str, str]] = [
    {
        "key": "google-aistudio-changelog",
        "parser": "aistudio",
        "url": "https://aistudio.google.com/docs/changelog.md",
        "page_url": "https://aistudio.google.com/docs/changelog",
        "tool_slug": "google-aistudio-changelog",
        "tool_name": "Google AI Studio Changelog",
        "provider_slug": "google",
        "provider_name": "Google",
        "icon_slug": "google",
        "accent_color": "#4285F4",
        "evidence": "aistudio.google.com/docs/changelog.md",
        "source_text": "official Google AI Studio / Gemini API changelog.",
        "link_label": "Google AI Studio Changelog",
    },
    {
        "key": "antigravity-changelog",
        "parser": "antigravity",
        "url": "https://antigravity.google/docs/changelog.md",
        "page_url": "https://antigravity.google/docs/changelog",
        "tool_slug": "antigravity-changelog",
        "tool_name": "Google Antigravity Changelog",
        "provider_slug": "google",
        "provider_name": "Google",
        "icon_slug": "antigravity",
        "accent_color": "#4285F4",
        "evidence": "antigravity.google/docs/changelog.md",
        "source_text": "official Google Antigravity multi-surface changelog.",
        "link_label": "Antigravity Changelog",
    },
    {
        "key": "openai-api-changelog",
        "parser": "openai",
        "url": "https://developers.openai.com/api/docs/changelog.md",
        "page_url": "https://developers.openai.com/api/docs/changelog",
        "tool_slug": "openai-api-changelog",
        "tool_name": "OpenAI API Changelog",
        "provider_slug": "openai",
        "provider_name": "OpenAI",
        "icon_slug": "openai",
        "accent_color": "#10A37F",
        "evidence": "developers.openai.com/api/docs/changelog.md",
        "source_text": "official OpenAI API changelog.",
        "link_label": "OpenAI API Changelog",
    },
    {
        "key": "anthropic-api-changelog",
        "parser": "anthropic",
        "url": "https://platform.claude.com/docs/en/release-notes/overview.md",
        "page_url": "https://platform.claude.com/docs/en/release-notes/overview",
        "tool_slug": "anthropic-api-changelog",
        "tool_name": "Anthropic API Changelog",
        "provider_slug": "anthropic",
        "provider_name": "Anthropic",
        "icon_slug": "anthropic",
        "accent_color": "#D97757",
        "evidence": "platform.claude.com/docs/en/release-notes/overview.md",
        "source_text": "official Claude Platform release notes.",
        "link_label": "Claude Platform Release Notes",
    },
    {
        "key": "xai-api-changelog",
        "parser": "xai",
        "url": "https://docs.x.ai/docs/release-notes.md",
        "page_url": "https://docs.x.ai/docs/release-notes",
        "tool_slug": "xai-api-changelog",
        "tool_name": "xAI API Changelog",
        "provider_slug": "xai",
        "provider_name": "xAI",
        "icon_slug": "xai",
        "accent_color": "#E5E7EB",
        "evidence": "docs.x.ai/docs/release-notes.md",
        "source_text": "official xAI API release notes.",
        "link_label": "xAI Release Notes",
    },
    {
        "key": "perplexity-api-changelog",
        "parser": "perplexity",
        "url": "https://docs.perplexity.ai/changelog/changelog.md",
        "page_url": "https://docs.perplexity.ai/changelog/changelog",
        "tool_slug": "perplexity-api-changelog",
        "tool_name": "Perplexity API Changelog",
        "provider_slug": "perplexity",
        "provider_name": "Perplexity",
        "icon_slug": "perplexity",
        "accent_color": "#20B2AA",
        "evidence": "docs.perplexity.ai/changelog/changelog.md",
        "source_text": "official Perplexity API changelog.",
        "link_label": "Perplexity Changelog",
    },
    {
        "key": "fireworks-api-changelog",
        "parser": "fireworks",
        "url": "https://docs.fireworks.ai/changelog",
        "page_url": "https://docs.fireworks.ai/changelog",
        "tool_slug": "fireworks-api-changelog",
        "tool_name": "Fireworks AI Changelog",
        "provider_slug": "opensource",
        "provider_name": "Fireworks AI",
        "icon_slug": "opensource",
        "accent_color": "#7C3AED",
        "evidence": "docs.fireworks.ai/changelog",
        "source_text": "official Fireworks AI open-weight model changelog.",
        "link_label": "Fireworks AI Changelog",
    },
    {
        "key": "cerebras-api-changelog",
        "parser": "cerebras",
        "url": "https://inference-docs.cerebras.ai/changelog.md",
        "page_url": "https://inference-docs.cerebras.ai/changelog",
        "tool_slug": "cerebras-api-changelog",
        "tool_name": "Cerebras API Changelog",
        "provider_slug": "opensource",
        "provider_name": "Cerebras",
        "icon_slug": "opensource",
        "accent_color": "#F97316",
        "evidence": "inference-docs.cerebras.ai/changelog.md",
        "source_text": "official Cerebras Inference changelog.",
        "link_label": "Cerebras Changelog",
    },
    {
        "key": "cohere-api-changelog",
        "parser": "cohere",
        "url": "https://docs.cohere.com/v2/changelog.md",
        "page_url": "https://docs.cohere.com/v2/changelog",
        "tool_slug": "cohere-api-changelog",
        "tool_name": "Cohere API Changelog",
        "provider_slug": "cohere",
        "provider_name": "Cohere",
        "icon_slug": "cohere",
        "accent_color": "#39594D",
        "evidence": "docs.cohere.com/v2/changelog.md",
        "source_text": "official Cohere v2 release notes.",
        "link_label": "Cohere Release Notes",
    },
    {
        "key": "elevenlabs-api-changelog",
        "parser": "elevenlabs",
        "url": "https://elevenlabs.io/docs/changelog.md",
        "page_url": "https://elevenlabs.io/docs/changelog",
        "tool_slug": "elevenlabs-api-changelog",
        "tool_name": "ElevenLabs API Changelog",
        "provider_slug": "opensource",
        "provider_name": "ElevenLabs",
        "icon_slug": "opensource",
        "accent_color": "#E2E8F0",
        "evidence": "elevenlabs.io/docs/changelog.md",
        "source_text": "official ElevenLabs API changelog.",
        "link_label": "ElevenLabs Changelog",
    },
    {
        "key": "groq-api-changelog",
        "parser": "groq",
        "url": "https://console.groq.com/docs/changelog.md",
        "page_url": "https://console.groq.com/docs/changelog",
        "tool_slug": "groq-api-changelog",
        "tool_name": "Groq API Changelog",
        "provider_slug": "opensource",
        "provider_name": "Groq",
        "icon_slug": "opensource",
        "accent_color": "#F55036",
        "evidence": "console.groq.com/docs/changelog.md",
        "source_text": "official Groq open-weight API changelog.",
        "link_label": "Groq Changelog",
    },
    {
        "key": "openai-deprecations",
        "parser": "openai_deprecations",
        "url": "https://developers.openai.com/api/docs/deprecations.md",
        "page_url": "https://developers.openai.com/api/docs/deprecations",
        "tool_slug": "openai-deprecations",
        "tool_name": "OpenAI Model Deprecations",
        "provider_slug": "openai",
        "provider_name": "OpenAI",
        "icon_slug": "openai",
        "accent_color": "#10A37F",
        "evidence": "developers.openai.com/api/docs/deprecations.md",
        "source_text": "official OpenAI API deprecations schedule.",
        "link_label": "OpenAI Deprecations",
    },
    {
        "key": "anthropic-deprecations",
        "parser": "anthropic_deprecations",
        "url": "https://platform.claude.com/docs/en/about-claude/model-deprecations.md",
        "page_url": "https://platform.claude.com/docs/en/about-claude/model-deprecations",
        "tool_slug": "anthropic-deprecations",
        "tool_name": "Anthropic Model Deprecations",
        "provider_slug": "anthropic",
        "provider_name": "Anthropic",
        "icon_slug": "anthropic",
        "accent_color": "#D97757",
        "evidence": "platform.claude.com/docs/en/about-claude/model-deprecations.md",
        "source_text": "official Claude model deprecations table.",
        "link_label": "Claude Model Deprecations",
    },
]

_TOPIC_PRIORITY = {
    "Shutdown": 0,
    "Deprecation": 1,
    "GA Launch": 2,
    "New Launch": 3,
    "Pricing / Limits": 4,
    "API Update": 5,
}

_SHUTDOWN_RE = re.compile(
    r"\b(?:shut\s*down|shutdown|no longer available|end of life|\beol\b|discontinued|"
    r"turned off|permanently removed|removed from the api|sunsetted|^removed:)\b",
    re.I,
)
_DEPRECATION_RE = re.compile(
    r"\b(?:deprecat(?:ed|ion|ing)|retir(?:ed|ing|ement)|sunset(?:ting)?|scheduled for removal|"
    r"will be removed|migration required)\b",
    re.I,
)
_GA_RE = re.compile(
    r"\b(?:generally available|\(ga\)|now ga\b|out of beta|graduated from beta|general availability)\b",
    re.I,
)
_LAUNCH_RE = re.compile(
    r"(?:\b(?:released|introducing|launched|now available|is available in|public beta|private beta|"
    r"in beta|preview|new model)\b|\bmodel:\s*\S+)",
    re.I,
)
_PRICING_RE = re.compile(
    r"\b(?:pricing|price change|prices?|rate limits?|quotas?|billing|free tier|paid tier|"
    r"prompt caching|cost)\b",
    re.I,
)
_NEGATED_LIFECYCLE_RE = re.compile(
    r"\b(?:no\s+(?:announced\s+|planned\s+)?(?:shutdown|deprecation|retirement)|"
    r"not\s+(?:deprecated|shut\s*down|removed)|remains\s+active)\b",
    re.I,
)

# Matches markdown links: [text](url), including backticked link text [`foo`](url)
_MD_LINK_RE = re.compile(r"\[([^\]]+)\]\([^)]+\)")
_WS_RE = re.compile(r"\s+")


def _http_get_text_etag(
    url: str,
    *,
    etag: str = "",
    timeout: int = 18,
) -> Tuple[int, str, str]:
    headers = {
        "User-Agent": "ModelPulse-Tracker/2.0 (+https://github.com/statswire/modelpulse)",
        "Accept": "text/markdown, text/plain;q=0.9, */*;q=0.8",
    }
    if etag:
        headers["If-None-Match"] = etag
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", "replace")
            new_etag = str(resp.headers.get("ETag") or "").strip()
            return resp.status, raw, new_etag
    except urllib.error.HTTPError as exc:
        if exc.code == 304:
            return 304, "", etag
        raise


def _clean_markdown(text: str) -> str:
    """Strip Markdown links/bold/italics while preserving inline `code` spans."""
    s = _MD_LINK_RE.sub(r"\1", text or "")
    s = s.replace("**", "").replace("__", "")
    # Remove trailing "See ..." cross-reference sentences to keep bullets punchy
    s = re.sub(r"\s+See\s+(?:the\s+)?[^.]{1,120}\.\s*$", ".", s)
    s = _WS_RE.sub(" ", s).strip()
    return s


def _truncate_bullet(text: str, max_len: int = 185) -> str:
    s = text.strip()
    if len(s) <= max_len:
        return s
    # Prefer cutting at the end of the first sentence if it is reasonably informative
    sent_end = s.find(". ")
    if 45 <= sent_end <= max_len - 1:
        return s[: sent_end + 1]
    cut = s[: max_len - 1].rsplit(" ", 1)[0].rstrip(" ,;:-")
    # Balance backticks if we truncated inside an inline code span
    if cut.count("`") % 2 == 1:
        last_bt = cut.rfind("`")
        if last_bt > 20:
            cut = cut[:last_bt].rstrip(" ,;:-")
    return cut + "…"


def _norm_key(text: str) -> str:
    s = re.sub(r"`([^`]+)`", r"\1", text or "").lower()
    s = re.sub(r"[^a-z0-9]+", " ", s).strip()
    return s[:96]


def _make_entry_id(date_label: str, title: str, body: str) -> str:
    basis = f"{date_label.strip().lower()}|{_norm_key(title or body[:90])}"
    return hashlib.sha1(basis.encode("utf-8")).hexdigest()[:16]


def classify_changelog_entry(title: str, body: str, tag: str = "") -> str:
    """Assign a high-signal category label for Discord/dashboard rendering."""
    title_str = f"{tag} {title}".strip()
    clean_body = _NEGATED_LIFECYCLE_RE.sub("", body or "")

    # 1. Explicit title/tag signals always win over incidental body mentions
    if title_str:
        if _SHUTDOWN_RE.search(title_str):
            return "Shutdown"
        if _DEPRECATION_RE.search(title_str):
            return "Deprecation"
        if _GA_RE.search(title_str):
            return "GA Launch"
        if _PRICING_RE.search(title_str):
            return "Pricing / Limits"
        if _LAUNCH_RE.search(title_str):
            return "New Launch"

    # 2. Fall back to negated-safe body signals
    if _SHUTDOWN_RE.search(clean_body):
        return "Shutdown"
    if _DEPRECATION_RE.search(clean_body):
        return "Deprecation"
    if _GA_RE.search(clean_body):
        return "GA Launch"
    if _LAUNCH_RE.search(clean_body):
        return "New Launch"
    if _PRICING_RE.search(clean_body):
        return "Pricing / Limits"
    return "API Update"


def _collect_markdown_bullets(section_text: str) -> List[str]:
    """Collect top-level Markdown list items (* or -) with wrapped continuation lines."""
    bullets: List[str] = []
    cur: List[str] = []
    for raw_line in section_text.splitlines():
        line = raw_line.rstrip()
        if re.match(r"^(?:\*|-)\s+", line):
            if cur:
                bullets.append("\n".join(cur).strip())
            cur = [re.sub(r"^(?:\*|-)\s+", "", line, count=1).strip()]
        elif cur:
            if not line.strip():
                bullets.append("\n".join(cur).strip())
                cur = []
            elif re.match(r"^\s+\S", raw_line):
                cur.append(line.strip())
            else:
                bullets.append("\n".join(cur).strip())
                cur = []
    if cur:
        bullets.append("\n".join(cur).strip())
    return [b for b in bullets if b]


def parse_aistudio_changelog(md_text: str, max_sections: int = 10) -> List[Dict[str, str]]:
    """Parse dated sections and bullets from aistudio.google.com/docs/changelog.md."""
    entries: List[Dict[str, str]] = []
    heading_re = re.compile(
        r"(?m)^##\s+([A-Z][a-z]+\s+\d{1,2},\s+20\d{2})(?:\s+\{#([^}]+)\})?\s*$"
    )
    matches = list(heading_re.finditer(md_text or ""))
    for idx, m in enumerate(matches[:max_sections]):
        date_label = m.group(1).strip()
        anchor = (m.group(2) or "").strip()
        start = m.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(md_text)
        section_body = md_text[start:end]

        for raw_bullet in _collect_markdown_bullets(section_body):
            # Typical format: **Gemini 4 Argon deprecation**: `gemini-4-argon` is ...
            m_bold = re.match(r"^\*\*([^*]+)\*\*\s*:?\s*(.*)$", raw_bullet, re.S)
            if m_bold:
                title = _clean_markdown(m_bold.group(1))
                body = _clean_markdown(m_bold.group(2))
            else:
                title = ""
                body = _clean_markdown(raw_bullet)
            if not (title or body):
                continue
            combined = f"{title} — {body}" if (title and body) else (title or body)
            entries.append(
                {
                    "id": _make_entry_id(date_label, title, body),
                    "norm_title": _norm_key(title or body[:90]),
                    "date": date_label,
                    "anchor": anchor,
                    "title": title,
                    "body": body,
                    "topic": classify_changelog_entry(title, body),
                    "text": _truncate_bullet(combined, max_len=185),
                }
            )
    return entries


def parse_openai_changelog(md_text: str, max_sections: int = 12) -> List[Dict[str, str]]:
    """Parse dated entries from developers.openai.com/api/docs/changelog.md."""
    entries: List[Dict[str, str]] = []
    lines = (md_text or "").splitlines()
    cur_year = str(datetime.now(timezone.utc).year)
    blocks: List[Tuple[str, List[str]]] = []
    cur_date = ""
    cur_lines: List[str] = []

    for line in lines:
        m_month = re.match(r"^##\s+[A-Z][a-z]+,\s+(20\d{2})\s*$", line.strip())
        if m_month:
            if cur_date and cur_lines:
                blocks.append((cur_date, cur_lines))
                cur_date, cur_lines = "", []
            cur_year = m_month.group(1)
            continue
        m_day = re.match(r"^###\s+([A-Z][a-z]{2,8}\s+\d{1,2})\s*$", line.strip())
        if m_day:
            if cur_date and cur_lines:
                blocks.append((cur_date, cur_lines))
            cur_date = f"{m_day.group(1)}, {cur_year}"
            cur_lines = []
            continue
        if cur_date:
            cur_lines.append(line)

    if cur_date and cur_lines:
        blocks.append((cur_date, cur_lines))

    for date_label, blines in blocks[:max_sections]:
        # Separate paragraphs by blank lines
        paras: List[str] = []
        buf: List[str] = []
        for ln in blines:
            if ln.strip():
                buf.append(ln.strip())
            elif buf:
                paras.append(" ".join(buf))
                buf = []
        if buf:
            paras.append(" ".join(buf))
        if not paras:
            continue

        tag_line = ""
        body_paras = paras
        if "·" in paras[0] or re.match(r"^(?:Feature|Update|Deprecation|Fix|Model|Breaking)\b", paras[0], re.I):
            tag_line = _clean_markdown(paras[0])
            body_paras = paras[1:]
        body = _clean_markdown(" ".join(body_paras[:2]))
        if not body and not tag_line:
            continue

        # Build concise title from tag metadata (e.g., Model: gpt-6.3-astra / API: v1/fine_tuning)
        parts = [p.strip() for p in tag_line.split("·") if p.strip()]
        kind_tag = parts[0] if parts else ""
        scope_parts = parts[1:3]
        scope_str = ", ".join(f"`{p.split(':', 1)[1].strip()}`" if ":" in p else p for p in scope_parts)
        combined = f"{scope_str} — {body}" if (scope_str and body) else (body or tag_line)
        entries.append(
            {
                "id": _make_entry_id(date_label, tag_line, body[:90]),
                "norm_title": _norm_key(f"{tag_line} {body[:65]}"),
                "date": date_label,
                "anchor": "",
                "title": tag_line,
                "body": body,
                "topic": classify_changelog_entry(tag_line, body, tag=kind_tag),
                "text": _truncate_bullet(combined, max_len=185),
            }
        )
    return entries


def parse_anthropic_changelog(md_text: str, max_sections: int = 8) -> List[Dict[str, str]]:
    """Parse dated release note bullets from platform.claude.com/docs/en/release-notes/overview.md."""
    entries: List[Dict[str, str]] = []
    heading_re = re.compile(r"(?m)^###\s+([A-Z][a-z]+\s+\d{1,2},\s+20\d{2})\s*$")
    matches = list(heading_re.finditer(md_text or ""))
    for idx, m in enumerate(matches[:max_sections]):
        date_label = m.group(1).strip()
        start = m.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(md_text)
        section_body = md_text[start:end]

        for raw_bullet in _collect_markdown_bullets(section_body):
            body = _clean_markdown(raw_bullet)
            if len(body) < 16:
                continue
            entries.append(
                {
                    "id": _make_entry_id(date_label, "", body[:100]),
                    "norm_title": _norm_key(body[:95]),
                    "date": date_label,
                    "anchor": "",
                    "title": "",
                    "body": body,
                    "topic": classify_changelog_entry("", body),
                    "text": _truncate_bullet(body, max_len=185),
                }
            )
    return entries


def _strip_frontmatter(md_text: str) -> str:
    s = (md_text or "").lstrip()
    if s.startswith("---"):
        m = re.match(r"^---\s*\n.*?\n---\s*\n", s, re.S)
        if m:
            return s[m.end():]
    return s


def _strip_html_tags(text: str) -> str:
    return re.sub(r"<[^>]+>", "", text or "")


def _first_meaningful_paragraph(text: str) -> str:
    paras: List[str] = []
    buf: List[str] = []
    for raw in (text or "").splitlines():
        ln = raw.strip()
        if not ln or ln.startswith(("#", "---", "> [!", "|")):
            if buf:
                paras.append(" ".join(buf))
                buf = []
            continue
        if ln.startswith("> "):
            ln = ln[2:].strip()
        if ln.startswith(("* ", "- ")):
            ln = ln[2:].strip()
        buf.append(ln)
    if buf:
        paras.append(" ".join(buf))
    for p in paras:
        cleaned = _clean_markdown(_strip_html_tags(p))
        if len(cleaned) >= 18:
            return cleaned
    return _clean_markdown(_strip_html_tags(paras[0])) if paras else ""


def parse_xai_release_notes(md_text: str, max_entries: int = 16) -> List[Dict[str, str]]:
    """Parse `## Month` / `### Title` sections from docs.x.ai/docs/release-notes.md."""
    body_md = _strip_frontmatter(md_text)
    entries: List[Dict[str, str]] = []
    cur_month = ""
    cur_year = str(datetime.now(timezone.utc).year)
    blocks: List[Tuple[str, str, List[str]]] = []
    cur_title = ""
    cur_lines: List[str] = []

    for line in body_md.splitlines():
        s = line.strip()
        m_mon = re.match(
            r"^##\s+((?:January|February|March|April|May|June|July|August|September|October|November|December)(?:\s+20\d{2})?)\s*$",
            s,
        )
        if m_mon:
            if cur_title:
                blocks.append((cur_month, cur_title, cur_lines))
                cur_title, cur_lines = "", []
            val = m_mon.group(1).strip()
            cur_month = val if re.search(r"20\d{2}", val) else f"{val} {cur_year}"
            continue
        m_sub = re.match(r"^###\s+(.+)$", s)
        if m_sub and cur_month:
            if cur_title:
                blocks.append((cur_month, cur_title, cur_lines))
            cur_title = _clean_markdown(m_sub.group(1))
            cur_lines = []
            continue
        if cur_title:
            cur_lines.append(line)

    if cur_title:
        blocks.append((cur_month, cur_title, cur_lines))

    for date_label, title, blines in blocks[:max_entries]:
        summary = _first_meaningful_paragraph("\n".join(blines))
        combined = f"{title} — {summary}" if (title and summary) else (title or summary)
        entries.append(
            {
                "id": _make_entry_id(date_label, title, summary),
                "norm_title": _norm_key(title or summary[:90]),
                "date": date_label,
                "anchor": "",
                "title": title,
                "body": summary,
                "topic": classify_changelog_entry(title, summary),
                "text": _truncate_bullet(combined, max_len=185),
            }
        )
    return entries


def parse_bold_date_changelog(
    md_text: str,
    *,
    date_re: re.Pattern[str],
    max_entries: int = 16,
) -> List[Dict[str, str]]:
    """Parse Mintlify-style `**<date>**` changelogs (Cerebras, Perplexity, Fireworks)."""
    body_md = _strip_frontmatter(md_text)
    matches = list(date_re.finditer(body_md))
    entries: List[Dict[str, str]] = []

    for idx, m in enumerate(matches[:max_entries]):
        date_label = m.group(1).strip()
        start = m.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(body_md)
        chunk = body_md[start:end].strip()
        if not chunk:
            continue

        # Look for `# Title`, `## Title`, `### Title`, or `**Title**` lines inside chunk
        sub_blocks: List[Tuple[str, str, str]] = []
        tag_hint = ""
        cur_title = ""
        cur_lines: List[str] = []
        for ln in chunk.splitlines():
            s = ln.strip()
            if not s:
                if cur_title:
                    cur_lines.append("")
                continue
            m_h = re.match(r"^#{1,3}\s+(.+)$", s)
            m_b = re.match(r"^\*\*([^*]{4,140})\*\*\s*$", s)
            if m_h:
                if cur_title:
                    sub_blocks.append((tag_hint, cur_title, "\n".join(cur_lines)))
                cur_title = _clean_markdown(m_h.group(1))
                cur_lines = []
                continue
            if m_b and not cur_title:
                cur_title = _clean_markdown(m_b.group(1))
                cur_lines = []
                continue
            if not cur_title and len(s) <= 28 and s.isalpha():
                tag_hint = s
                continue
            if cur_title:
                cur_lines.append(ln)
            else:
                cur_lines.append(ln)

        if cur_title:
            sub_blocks.append((tag_hint, cur_title, "\n".join(cur_lines)))
        elif cur_lines:
            sub_blocks.append((tag_hint, "", "\n".join(cur_lines)))

        for tag, title, body_raw in sub_blocks:
            summary = _first_meaningful_paragraph(body_raw)
            if not (title or summary):
                continue
            combined = f"{title} — {summary}" if (title and summary) else (title or summary)
            entries.append(
                {
                    "id": _make_entry_id(date_label, title, summary),
                    "norm_title": _norm_key(title or summary[:90]),
                    "date": date_label,
                    "anchor": "",
                    "title": title,
                    "body": summary,
                    "topic": classify_changelog_entry(title, summary, tag=tag),
                    "text": _truncate_bullet(combined, max_len=185),
                }
            )
            if len(entries) >= max_entries:
                return entries
    return entries


def parse_cerebras_changelog(md_text: str, max_entries: int = 16) -> List[Dict[str, str]]:
    return parse_bold_date_changelog(
        md_text,
        date_re=re.compile(r"(?m)^\*\*(20\d{2}-\d{2}-\d{2})\*\*\s*$"),
        max_entries=max_entries,
    )


def parse_fireworks_changelog(md_text: str, max_entries: int = 16) -> List[Dict[str, str]]:
    return parse_bold_date_changelog(
        md_text,
        date_re=re.compile(r"(?m)^\*\*(20\d{2}-\d{2}-\d{2})\*\*\s*$"),
        max_entries=max_entries,
    )


def parse_perplexity_changelog(md_text: str, max_entries: int = 16) -> List[Dict[str, str]]:
    return parse_bold_date_changelog(
        md_text,
        date_re=re.compile(
            r"(?m)^\*\*((?:January|February|March|April|May|June|July|August|September|October|November|December)\s+20\d{2})\*\*\s*$"
        ),
        max_entries=max_entries,
    )


def parse_elevenlabs_changelog(md_text: str, max_entries: int = 16) -> List[Dict[str, str]]:
    """Parse `## December 14, 2026` / `### Feature` from elevenlabs.io/docs/changelog.md."""
    body_md = _strip_frontmatter(md_text)
    entries: List[Dict[str, str]] = []
    heading_re = re.compile(r"(?m)^##\s+([A-Z][a-z]+\s+\d{1,2},\s+20\d{2})\s*$")
    matches = list(heading_re.finditer(body_md))
    for idx, m in enumerate(matches[:8]):
        date_label = m.group(1).strip()
        start = m.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(body_md)
        sec = body_md[start:end]
        sub_re = re.compile(r"(?m)^###\s+(.+)$")
        subs = list(sub_re.finditer(sec))
        for j, sm in enumerate(subs):
            title = _clean_markdown(sm.group(1))
            s_start = sm.end()
            s_end = subs[j + 1].start() if j + 1 < len(subs) else len(sec)
            summary = _first_meaningful_paragraph(sec[s_start:s_end])
            if not (title or summary):
                continue
            combined = f"{title} — {summary}" if (title and summary) else (title or summary)
            entries.append(
                {
                    "id": _make_entry_id(date_label, title, summary),
                    "norm_title": _norm_key(title or summary[:90]),
                    "date": date_label,
                    "anchor": "",
                    "title": title,
                    "body": summary,
                    "topic": classify_changelog_entry(title, summary),
                    "text": _truncate_bullet(combined, max_len=185),
                }
            )
            if len(entries) >= max_entries:
                return entries
    return entries


def parse_cohere_changelog(md_text: str, max_entries: int = 12) -> List[Dict[str, str]]:
    """Parse top-level `## Announcement` entries from docs.cohere.com/v2/changelog.md."""
    body_md = _strip_frontmatter(md_text)
    entries: List[Dict[str, str]] = []
    skip_headings = {
        "what's new", "whats new", "migration", "getting started", "resources",
        "pricing", "benchmarks", "technical details", "overview", "details",
        "availability", "summary", "key features", "how to use", "next steps",
    }
    heading_re = re.compile(r"(?m)^##\s+(.+)$")
    matches = list(heading_re.finditer(body_md))
    today_label = datetime.now(timezone.utc).strftime("%b %d, %Y")
    for idx, m in enumerate(matches):
        title = _clean_markdown(m.group(1))
        if not title or title.lower().strip(":") in skip_headings:
            continue
        start = m.end()
        end = matches[idx + 1].start() if idx + 1 < len(matches) else len(body_md)
        chunk = body_md[start:end]
        summary = _first_meaningful_paragraph(chunk)
        m_date = re.search(
            r"\b((?:January|February|March|April|May|June|July|August|September|October|November|December)\s+\d{1,2},\s+20\d{2}|20\d{2}-\d{2}-\d{2})\b",
            chunk,
        )
        date_label = m_date.group(1) if m_date else today_label
        combined = f"{title} — {summary}" if summary else title
        entries.append(
            {
                "id": _make_entry_id("cohere", title, ""),
                "norm_title": _norm_key(title),
                "date": date_label,
                "anchor": "",
                "title": title,
                "body": summary,
                "topic": classify_changelog_entry(title, summary),
                "text": _truncate_bullet(combined, max_len=185),
            }
        )
        if len(entries) >= max_entries:
            break
    return entries


def parse_groq_changelog(md_text: str, max_entries: int = 16) -> List[Dict[str, str]]:
    """Parse `Sep 21` / `### Badge[Title](#anchor)` entries from console.groq.com/docs/changelog.md."""
    body_md = _strip_frontmatter(md_text)
    entries: List[Dict[str, str]] = []
    cur_date = datetime.now(timezone.utc).strftime("%b %d, %Y")
    cur_year = str(datetime.now(timezone.utc).year)
    blocks: List[Tuple[str, str, str, str, List[str]]] = []
    cur_tag = ""
    cur_title = ""
    cur_anchor = ""
    cur_lines: List[str] = []

    for line in body_md.splitlines():
        s = line.strip()
        m_d = re.match(r"^((?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{1,2}(?:,\s*20\d{2})?)$", s)
        if m_d:
            if cur_title:
                blocks.append((cur_date, cur_tag, cur_title, cur_anchor, cur_lines))
                cur_title, cur_lines = "", []
            raw_d = m_d.group(1)
            cur_date = raw_d if re.search(r"20\d{2}", raw_d) else f"{raw_d}, {cur_year}"
            continue
        m_h = re.match(r"^###\s+(?:(Deprecated|Removed|New|Added|Updated|Launch|Beta|GA)\s*)?\[([^\]]+)\]\(#([^)]+)\)", s, re.I)
        if m_h:
            if cur_title:
                blocks.append((cur_date, cur_tag, cur_title, cur_anchor, cur_lines))
            cur_tag = (m_h.group(1) or "").strip()
            cur_title = _clean_markdown(m_h.group(2))
            cur_anchor = (m_h.group(3) or "").strip()
            cur_lines = []
            continue
        if cur_title:
            cur_lines.append(line)

    if cur_title:
        blocks.append((cur_date, cur_tag, cur_title, cur_anchor, cur_lines))

    for date_label, tag, title, anchor, blines in blocks[:max_entries]:
        summary = _first_meaningful_paragraph("\n".join(blines))
        title_full = f"{tag}: {title}" if (tag and tag.lower() not in title.lower()) else title
        combined = f"{title_full} — {summary}" if summary else title_full
        entries.append(
            {
                "id": _make_entry_id(date_label, title, ""),
                "norm_title": _norm_key(title),
                "date": date_label,
                "anchor": anchor,
                "title": title_full,
                "body": summary,
                "topic": classify_changelog_entry(title_full, summary, tag=tag),
                "text": _truncate_bullet(combined, max_len=185),
            }
        )
    return entries


def parse_openai_deprecations(md_text: str, max_entries: int = 40) -> List[Dict[str, str]]:
    """Parse `## Upcoming deprecations` table rows from developers.openai.com/api/docs/deprecations.md."""
    body_md = _strip_frontmatter(md_text)
    m_sec = re.search(r"(?m)^##\s+Upcoming deprecations\s*$", body_md)
    if not m_sec:
        return []
    rest = body_md[m_sec.end():]
    m_next = re.search(r"(?m)^##\s+", rest)
    sec = rest[:m_next.start()] if m_next else rest

    entries: List[Dict[str, str]] = []
    for line in sec.splitlines():
        s = line.strip()
        if not s.startswith("|"):
            continue
        cols = [c.strip() for c in s.strip("|").split("|")]
        if len(cols) < 4:
            continue
        if cols[0].lower().startswith("shutdown") or set(cols[0].replace("-", "").replace(":", "").strip()) == set():
            continue
        shutdown_date = _clean_markdown(_strip_html_tags(cols[0]))
        model_id = _clean_markdown(_strip_html_tags(cols[1]))
        status = _clean_markdown(_strip_html_tags(cols[2]))
        replacement = _clean_markdown(_strip_html_tags(cols[3]))
        notice_date = _clean_markdown(_strip_html_tags(cols[4])) if len(cols) >= 5 else shutdown_date
        if not model_id or model_id.startswith("---"):
            continue
        repl_txt = f"; replacement: {replacement}" if replacement and replacement.lower() not in ("n/a", "none", "-") else ""
        text = f"{model_id} ({status}) — scheduled shutdown {shutdown_date}{repl_txt}."
        entries.append(
            {
                "id": _make_entry_id("openai-dep", f"{model_id}|{status}|{shutdown_date}", ""),
                "norm_title": _norm_key(f"{model_id} {status} {shutdown_date}"),
                "date": notice_date or shutdown_date,
                "anchor": "upcoming-deprecations",
                "title": f"{model_id} {status}",
                "body": text,
                "topic": "Shutdown" if "shutdown" in status.lower() else "Deprecation",
                "text": _truncate_bullet(text, max_len=185),
            }
        )
        if len(entries) >= max_entries:
            break
    return entries


def parse_anthropic_deprecations(md_text: str, max_entries: int = 50) -> List[Dict[str, str]]:
    """Parse `## Model status` Deprecated/Retired rows from platform.claude.com model-deprecations.md."""
    body_md = _strip_frontmatter(md_text)
    m_sec = re.search(r"(?m)^##\s+Model status\s*$", body_md)
    if not m_sec:
        return []
    rest = body_md[m_sec.end():]
    m_next = re.search(r"(?m)^##\s+", rest)
    sec = rest[:m_next.start()] if m_next else rest

    entries: List[Dict[str, str]] = []
    for line in sec.splitlines():
        s = line.strip()
        if not s.startswith("|"):
            continue
        cols = [c.strip() for c in s.strip("|").split("|")]
        if len(cols) < 4:
            continue
        model_id = _clean_markdown(_strip_html_tags(cols[0]))
        state = _clean_markdown(_strip_html_tags(cols[1]))
        dep_date = _clean_markdown(_strip_html_tags(cols[2]))
        retire_date = _clean_markdown(_strip_html_tags(cols[3]))
        if not model_id or model_id.lower().startswith("api model") or model_id.startswith(":--") or model_id.startswith("---"):
            continue
        if state.lower() not in ("deprecated", "retired"):
            continue
        topic = "Shutdown" if state.lower() == "retired" else "Deprecation"
        text = f"`{model_id}` marked {state} (deprecated {dep_date}; retirement: {retire_date})."
        entries.append(
            {
                "id": _make_entry_id("anthropic-dep", f"{model_id}|{state}", ""),
                "norm_title": _norm_key(f"{model_id} {state}"),
                "date": dep_date if dep_date and dep_date.upper() != "N/A" else retire_date,
                "anchor": "model-status",
                "title": f"{model_id} {state}",
                "body": text,
                "topic": topic,
                "text": _truncate_bullet(text, max_len=185),
            }
        )
        if len(entries) >= max_entries:
            break
    return entries


_AG_REL_HDR_RE = re.compile(
    r"^###\s+\[([^\]]+)\]\(([^)\s\"]+)(?:\s+\"[^\"]*\")?\)\s*$"
)
_AG_DATE_RE = re.compile(
    r"^(January|February|March|April|May|June|July|August|September|October|November|December)\s+\d{1,2},\s+20\d{2}$"
)


def parse_antigravity_changelog(md_text: str, max_entries: int = 60) -> List[Dict[str, str]]:
    """Parse versioned releases and unique model-launch blurbs from antigravity.google/docs/changelog.md."""
    body_md = _strip_frontmatter(md_text)
    if not body_md.strip():
        return []

    raw_items: List[Tuple[str, Dict[str, str]]] = []
    seen_dedupe: Set[str] = set()
    lines = body_md.splitlines()
    surface = "Antigravity"

    i = 0
    while i < len(lines):
        stripped = lines[i].strip()
        m_tab = re.match(r"^##\s+(.+?)\s*$", stripped)
        if m_tab and not stripped.startswith("###"):
            surface = _clean_markdown(m_tab.group(1))
            i += 1
            continue

        m_rel = _AG_REL_HDR_RE.match(stripped)
        if m_rel:
            version = m_rel.group(1).strip()
            rel_href = m_rel.group(2).strip()
            j = i + 1
            date_label = ""
            headline = ""
            body_parts: List[str] = []
            while j < len(lines):
                s2 = lines[j].strip()
                if s2 == "---" or re.match(r"^##\s+", s2) or _AG_REL_HDR_RE.match(s2):
                    break
                if s2 in ("Latest", ""):
                    j += 1
                    continue
                if not date_label and _AG_DATE_RE.match(s2):
                    date_label = s2
                    j += 1
                    continue
                if s2.startswith("### ") and not headline:
                    cand = _clean_markdown(s2[4:].strip())
                    if cand:
                        headline = cand
                    j += 1
                    continue
                if s2.startswith("### "):
                    # Reached next sub-header (e.g., repeated model card inside tab)
                    break
                if s2.startswith(("*", "-")):
                    clean_b = _clean_markdown(re.sub(r"^(?:\*|-)\s+", "", s2, count=1))
                    if clean_b and len(body_parts) < 3:
                        body_parts.append(clean_b)
                elif not s2.startswith("**Improvements") and not s2.startswith("**Fixes"):
                    clean_p = _clean_markdown(s2)
                    if clean_p and not headline:
                        headline = clean_p
                    elif clean_p and len(body_parts) < 1:
                        body_parts.append(clean_p)
                j += 1

            date_label = date_label or "Unknown date"
            title = f"{surface} {version}" + (f": {headline}" if headline else "")
            body = " ".join(body_parts[:2])
            norm = _norm_key(f"{surface} {version} {headline}")
            if norm and norm not in seen_dedupe:
                seen_dedupe.add(norm)
                anchor = rel_href.split("#", 1)[1] if "#" in rel_href else ""
                try:
                    sort_key = datetime.strptime(date_label, "%B %d, %Y").strftime("%Y-%m-%d")
                except ValueError:
                    sort_key = "0000-00-00"
                raw_items.append(
                    (
                        sort_key,
                        {
                            "id": _make_entry_id(date_label, f"{surface}|{version}", headline or body[:90]),
                            "norm_title": norm,
                            "date": date_label,
                            "anchor": anchor,
                            "title": title,
                            "body": body,
                            "topic": classify_changelog_entry(headline or title, body),
                            "text": _truncate_bullet(
                                f"{title} — {body}" if body else title,
                                max_len=185,
                            ),
                        },
                    )
                )
            i = j
            continue

        # Capture unique standalone model launch blurbs (e.g., `### Gemini 4 Neon`) once globally
        if stripped.startswith("### ") and re.search(r"\b(?:Gemini|Claude|Orchestrator)\b", stripped):
            title = _clean_markdown(stripped[4:].strip())
            norm = _norm_key(f"model-callout {title}")
            j = i + 1
            blurbs: List[str] = []
            while j < len(lines):
                s2 = lines[j].strip()
                if s2 == "---" or s2.startswith("## ") or s2.startswith("### "):
                    break
                if s2 and not s2.startswith("[ Read on") and not s2.startswith("[Read on"):
                    blurbs.append(_clean_markdown(s2))
                j += 1
            body = " ".join(b for b in blurbs if b)
            if title and norm not in seen_dedupe and body:
                seen_dedupe.add(norm)
                raw_items.append(
                    (
                        "0000-00-01",
                        {
                            "id": _make_entry_id("antigravity-model", title, ""),
                            "norm_title": norm,
                            "date": "Antigravity Models",
                            "anchor": re.sub(r"[^a-z0-9-]+", "-", title.lower()).strip("-"),
                            "title": title,
                            "body": body,
                            "topic": classify_changelog_entry(title, body),
                            "text": _truncate_bullet(f"{title} — {body}", max_len=185),
                        },
                    )
                )
            i = j
            continue

        i += 1

    raw_items.sort(key=lambda pair: pair[0], reverse=True)
    return [item for _, item in raw_items[:max_entries]]


_PARSERS = {
    "aistudio": parse_aistudio_changelog,
    "antigravity": parse_antigravity_changelog,
    "openai": parse_openai_changelog,
    "anthropic": parse_anthropic_changelog,
    "xai": parse_xai_release_notes,
    "perplexity": parse_perplexity_changelog,
    "fireworks": parse_fireworks_changelog,
    "cerebras": parse_cerebras_changelog,
    "cohere": parse_cohere_changelog,
    "elevenlabs": parse_elevenlabs_changelog,
    "groq": parse_groq_changelog,
    "openai_deprecations": parse_openai_deprecations,
    "anthropic_deprecations": parse_anthropic_deprecations,
}


class OfficialChangelogScanner:
    """Scans official Markdown API changelogs for new launches, deprecations, and platform updates."""

    def __init__(self, targets: Optional[Sequence[Dict[str, str]]] = None) -> None:
        self.targets = list(targets) if targets is not None else list(OFFICIAL_API_CHANGELOGS)

    def _scan_one(
        self,
        cfg: Dict[str, str],
        state: Dict[str, Any],
    ) -> Tuple[Optional[Dict[str, Any]], bool]:
        key = cfg["key"]
        entry_state: Dict[str, Any] = state.setdefault(key, {})
        prev_card = entry_state.get("latest_card")
        cached_etag = str(entry_state.get("etag") or "")

        status, md_text, new_etag = _http_get_text_etag(cfg["url"], etag=cached_etag, timeout=18)
        if status == 304:
            return (prev_card if isinstance(prev_card, dict) and prev_card.get("cli_insights") else None), False

        parser_fn = _PARSERS[cfg["parser"]]
        parsed = parser_fn(md_text)
        if not parsed:
            return (prev_card if isinstance(prev_card, dict) and prev_card.get("cli_insights") else None), False

        seen_ids: Set[str] = set(entry_state.get("seen_ids") or [])
        seen_titles: Set[str] = set(entry_state.get("seen_titles") or [])
        curr_ids = [e["id"] for e in parsed]
        curr_titles = [e["norm_title"] for e in parsed if e.get("norm_title")]

        # First run: silently seed baseline so historical changelog entries never spam Discord
        if not seen_ids:
            entry_state["seen_ids"] = sorted(set(curr_ids))
            entry_state["seen_titles"] = sorted(set(curr_titles))
            if new_etag:
                entry_state["etag"] = new_etag
            entry_state["seeded_at"] = datetime.now(timezone.utc).isoformat()
            return None, True

        def _parse_exact_day(raw_date: str) -> Optional[datetime]:
            s = re.sub(r"\s+", " ", (raw_date or "").strip())
            for fmt in ("%B %d, %Y", "%b %d, %Y", "%Y-%m-%d", "%d %B %Y", "%d %b %Y"):
                try:
                    return datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
                except ValueError:
                    continue
            return None

        parsed_days = [d for d in (_parse_exact_day(e.get("date", "")) for e in parsed) if d is not None]
        newest_doc_day = max(parsed_days) if parsed_days else None

        raw_new_entries = [
            e
            for e in parsed
            if e["id"] not in seen_ids and (not e.get("norm_title") or e["norm_title"] not in seen_titles)
        ]
        # Suppress retroactive wording/rebrand edits on historical changelog dates (>7 days older than newest date in doc)
        new_entries = []
        for e in raw_new_entries:
            eday = _parse_exact_day(e.get("date", ""))
            if newest_doc_day is not None and eday is not None and (newest_doc_day - eday).days > 7:
                continue
            new_entries.append(e)

        changed = bool(raw_new_entries) or (bool(new_etag) and new_etag != cached_etag)
        if new_etag:
            entry_state["etag"] = new_etag
        if raw_new_entries and not new_entries:
            # Silently absorb retroactive edits on old dates into baseline so they never re-trigger
            entry_state["seen_ids"] = sorted(seen_ids | set(curr_ids))[-500:]
            entry_state["seen_titles"] = sorted(seen_titles | set(curr_titles))[-500:]
        if new_entries:
            # Never-forget union (capped reasonably to last 500 entries so baseline stays compact)
            all_ids = sorted(seen_ids | set(curr_ids))[-500:]
            all_titles = sorted(seen_titles | set(curr_titles))[-500:]
            entry_state["seen_ids"] = all_ids
            entry_state["seen_titles"] = all_titles

            # Prioritize the newest date's entries, ordered by signal priority
            newest_date = new_entries[0]["date"]
            batch = [e for e in new_entries if e["date"] == newest_date]
            if len(batch) < 4:
                extras = [e for e in new_entries if e["date"] != newest_date]
                batch.extend(extras[: 4 - len(batch)])
            batch.sort(key=lambda e: _TOPIC_PRIORITY.get(e["topic"], 9))
            selected = batch[:4]

            insights = [{"topic": e["topic"], "text": e["text"]} for e in selected]
            batch_sig = hashlib.sha1("|".join(e["id"] for e in new_entries).encode("utf-8")).hexdigest()[:8]
            anchor = selected[0].get("anchor") or ""
            deep_url = f"{cfg['page_url']}#{anchor}" if anchor else cfg["page_url"]
            now_iso = datetime.now(timezone.utc).isoformat()

            card = build_cli_insights_card(
                tool_slug=cfg["tool_slug"],
                tool_name=cfg["tool_name"],
                provider_slug=cfg["provider_slug"],
                provider_name=cfg["provider_name"],
                accent_color=cfg["accent_color"],
                old_version="",
                new_version=newest_date,
                insights=insights,
                evidence=cfg["evidence"],
                source_text=cfg["source_text"],
                links=[{"label": f"{cfg['link_label']} ({newest_date})", "url": deep_url}],
                detected_at=now_iso,
                icon_slug=cfg["icon_slug"],
                scanner_name="official-changelogs",
                custom_title=cfg["tool_name"],
                build_label="Published",
                insights_subtitle="API Changelog",
                card_id_suffix=batch_sig,
            )
            card["changelog_entries"] = new_entries
            entry_state["latest_card"] = card
            entry_state["last_updated"] = now_iso
            return card, True

        return (prev_card if isinstance(prev_card, dict) and prev_card.get("cli_insights") else None), changed

    def scan(self) -> List[Dict[str, Any]]:
        baselines = _load_baselines()
        state: Dict[str, Any] = baselines.setdefault("official_api_changelogs", {})
        cards: List[Dict[str, Any]] = []
        any_changed = False

        for cfg in self.targets:
            try:
                card, changed = self._scan_one(cfg, state)
                if changed:
                    any_changed = True
                if card:
                    cards.append(card)
            except Exception as exc:
                print(f"[OfficialChangelog] warning ({cfg['key']}): {exc}")

        if any_changed:
            _save_baselines(baselines)
        return cards
